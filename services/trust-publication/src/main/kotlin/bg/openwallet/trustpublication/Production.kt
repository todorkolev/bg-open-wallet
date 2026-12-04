package bg.openwallet.trustpublication

import bg.openwallet.infra.keys.RemoteKeyBrokerClient
import bg.openwallet.infra.keys.WorkloadSvid
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import tools.jackson.databind.node.ArrayNode
import tools.jackson.databind.node.ObjectNode
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.attribute.FileTime
import java.security.KeyStore
import java.security.Principal
import java.security.PrivateKey
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.locks.ReentrantLock
import java.time.Clock
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509ExtendedKeyManager
import kotlin.concurrent.withLock

enum class TrustRuntimeMode { ACTIVE, ARCHIVE }

/**
 * Production composition deliberately has no source-fetch, catalogue or provider-registry client.
 * Supports both `BGOW_TRUST_MODE=active` (wiring typed mTLS CTR-036 [RemoteKeyBrokerClient] /
 * [OpsKeysProjectionSigner] instances, durable [FileChainPersistence] stores and optional status
 * finalization source) and `BGOW_TRUST_MODE=archive` (read-only finalized archive serving with
 * public verification keys only). External EU trust-list ingestion, egress credentials and the
 * bootstrap private signer remain absent from the service's representable runtime.
 */
object ProductionTrustRuntime {
    fun resolveMode(environment: Map<String, String>, readOnly: Boolean): TrustRuntimeMode {
        val declared = environment["BGOW_TRUST_MODE"]?.trim()?.lowercase()?.takeIf(String::isNotEmpty)
        return when (declared) {
            "active" -> {
                require(!readOnly) { "BGOW_TRUST_MODE=active conflicts with read-only mode" }
                TrustRuntimeMode.ACTIVE
            }
            "archive" -> TrustRuntimeMode.ARCHIVE
            null -> if (readOnly) TrustRuntimeMode.ARCHIVE else TrustRuntimeMode.ACTIVE
            else -> throw IllegalArgumentException("unsupported BGOW_TRUST_MODE: $declared")
        }
    }

    fun load(
        profile: CanonicalTrustProfile,
        environment: Map<String, String>,
        readOnly: Boolean,
        clock: Clock = Clock.systemUTC(),
    ): TrustRuntimeInputs {
        require(environment.keys.none { key ->
            key.contains("EU_TRUST", true) || key.contains("EU_LOTL", true) ||
                key.contains("CATALOG", true) || key.contains("PROVIDER_REGISTRY", true) ||
                key.contains("EGRESS_CREDENTIAL", true)
        }) {
            "external trust/catalogue/provider inputs are prohibited in the active profile"
        }
        return when (resolveMode(environment, readOnly)) {
            TrustRuntimeMode.ARCHIVE -> loadArchive(profile, environment, clock)
            TrustRuntimeMode.ACTIVE -> loadActive(profile, environment, clock)
        }
    }

    private fun loadArchive(
        profile: CanonicalTrustProfile,
        environment: Map<String, String>,
        clock: Clock,
    ): TrustRuntimeInputs {
        fun configured(key: String): String = requireNotNull(environment["BGOW_TRUST_$key"]?.takeIf(String::isNotBlank)) {
            "missing BGOW_TRUST_$key"
        }
        val verifier = BootstrapVerifier(profile)
        val bootstrapSpki = readExact(Path.of(configured("BOOTSTRAP_SIGNER_SPKI_PATH")), 1_024)
        val bootstrap = verifier.verify(readExact(Path.of(configured("BOOTSTRAP_PATH")), 262_144),
            configured("BOOTSTRAP_SIGNER_SPKI_SHA256"), publicKey(bootstrapSpki))
        val context = bootstrap.context
        require(configured("RUN_ID") == context.runId && clock.instant() >= context.teardown)
        val (projectionStore, projection) = archive(configured("PROJECTION_CHAIN_PATH"), profile.projection, context)
        val (timeStore, time) = archive(configured("TIME_CHAIN_PATH"), profile.trustedTime, context, allowPreparedFinal = true)
        val history = JSON.readTree(bootstrap.keyHistory.bytes()) as ArrayNode
        val initialSigner = signer(profile.projection.logicalKeyId, bootstrap.initialProjectionSignerKeyVersionId, history, verifier)
        val timeRow = history.filterIsInstance<ObjectNode>().single {
            it.text("logical_key_id") == profile.trustedTime.logicalKeyId && it.text("state") == "CURRENT"
        }
        val timeSigner = signer(profile.trustedTime.logicalKeyId, timeRow.text("key_version_id"), history, verifier)
        if (sha256Hex(time.objects.first().bytes()) != bootstrap.genesisDigests[profile.trustedTime.artifactId]) {
            throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        }
        val (initial, _) = ProjectionCodec(profile, profile.projection, listOf(initialSigner)).verify(projection.objects.first().bytes())
        val decision = initial["payload"] as? ObjectNode ?: throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        val projectionHistory = decision["key_history"] as? ArrayNode ?: throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        val next = projectionHistory.filterIsInstance<ObjectNode>().single {
            it.text("logical_key_id") == profile.projection.logicalKeyId && it.text("state") == "NEXT"
        }
        val successor = signer(profile.projection.logicalKeyId, next.text("key_version_id"), projectionHistory, verifier)
        val lastTime = time.objects.last()
        val timePayload = ProjectionCodec(profile, profile.trustedTime, listOf(timeSigner)).verify(lastTime.bytes()).first
        val finalPayload = ProjectionCodec(profile, profile.projection, listOf(successor))
            .verify(projection.objects.last().bytes()).first
        val finalDecision = finalPayload["payload"]?.get("final_teardown_publication") as? ObjectNode
            ?: throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        val expectedTime = finalDecision["final_trusted_time_anchor_digest"]
        if (timePayload.instant("issued_at") != context.teardown || finalDecision.instant("teardown_at") != context.teardown ||
            expectedTime?.asString() != sha256Hex(lastTime.bytes())) throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        return TrustRuntimeInputs(bootstrap, initialSigner, successor, timeSigner, decision, projectionStore, timeStore, clock)
    }

    private fun loadActive(
        profile: CanonicalTrustProfile,
        environment: Map<String, String>,
        clock: Clock,
    ): TrustRuntimeInputs {
        fun configured(key: String): String = requireNotNull(environment["BGOW_TRUST_$key"]?.takeIf(String::isNotBlank)) {
            "missing BGOW_TRUST_$key"
        }
        val verifier = BootstrapVerifier(profile)
        val bootstrapSpki = readExact(Path.of(configured("BOOTSTRAP_SIGNER_SPKI_PATH")), 1_024)
        val bootstrap = verifier.verify(readExact(Path.of(configured("BOOTSTRAP_PATH")), 262_144),
            configured("BOOTSTRAP_SIGNER_SPKI_SHA256"), publicKey(bootstrapSpki))
        val context = bootstrap.context
        require(configured("RUN_ID") == context.runId) { "BGOW_TRUST_RUN_ID does not match bootstrap run_id" }

        val projectionStore = FileChainPersistence(Path.of(configured("PROJECTION_CHAIN_PATH")))
        val timeStore = FileChainPersistence(Path.of(configured("TIME_CHAIN_PATH")))
        val projectionNamespace = ProjectionNamespace(profile.projection.artifactId, context.profileId, context.runId)
        val timeNamespace = ProjectionNamespace(profile.trustedTime.artifactId, context.profileId, context.runId)

        if (timeStore.load(timeNamespace) == null) {
            val genesisPath = Path.of(configured("TIME_GENESIS_PATH"))
            val genesisBytes = readExact(genesisPath, profile.chainObjectMaximumBytes)
            val expectedGenesis = bootstrap.genesisDigests.getValue(profile.trustedTime.artifactId)
            if (sha256Hex(genesisBytes) != expectedGenesis) {
                throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
            }
            check(timeStore.compareAndSwap(timeNamespace, null, null, PersistedChain(listOf(ExactBytes(genesisBytes))))) {
                "failed to seed pre-staged sequence-0 trusted-time anchor"
            }
        }

        val bootstrapHistory = JSON.readTree(bootstrap.keyHistory.bytes()) as ArrayNode
        val currentVersionId = bootstrap.initialProjectionSignerKeyVersionId
        val currentPublic = verifiedSignerPublic(profile.projection.logicalKeyId, currentVersionId, bootstrapHistory, verifier)
        val timeRow = bootstrapHistory.filterIsInstance<ObjectNode>().single {
            it.text("logical_key_id") == profile.trustedTime.logicalKeyId && it.text("state") == "CURRENT"
        }
        val timePublic = verifiedSignerPublic(profile.trustedTime.logicalKeyId, timeRow.text("key_version_id"), bootstrapHistory, verifier)

        val initialDecisionPath = environment["BGOW_TRUST_INITIAL_DECISION_PATH"]?.takeIf(String::isNotBlank)
        val initialDecision: ObjectNode = if (initialDecisionPath != null) {
            val raw = readExact(Path.of(initialDecisionPath), profile.chainObjectMaximumBytes)
            JSON.readTree(raw) as? ObjectNode ?: throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        } else {
            val persistedProjection = projectionStore.load(projectionNamespace)
                ?: throw IllegalArgumentException("missing BGOW_TRUST_INITIAL_DECISION_PATH")
            val firstBytes = persistedProjection.objects.firstOrNull()?.bytes()
                ?: throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
            val verifyOnlyCurrent = signer(profile.projection.logicalKeyId, currentVersionId, bootstrapHistory, verifier)
            val (firstEnvelope, _) = ProjectionCodec(profile, profile.projection, listOf(verifyOnlyCurrent)).verify(firstBytes)
            firstEnvelope["payload"] as? ObjectNode ?: throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        }

        val decisionHistory = initialDecision["key_history"] as? ArrayNode
            ?: throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        val nextRow = decisionHistory.filterIsInstance<ObjectNode>().singleOrNull {
            it.text("logical_key_id") == profile.projection.logicalKeyId &&
                it["activation_sequence"]?.asLong() == 2L
        } ?: throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        val nextPublic = verifiedSignerPublic(profile.projection.logicalKeyId, nextRow.text("key_version_id"), decisionHistory, verifier)

        val workloadMtls = ReloadingWorkloadMtls(
            keystorePath = Path.of(configured("WORKLOAD_TLS_KEYSTORE")),
            passwordPath = environment["BGOW_TRUST_WORKLOAD_TLS_PASSWORD_FILE"]?.takeIf(String::isNotBlank)?.let(Path::of),
            trustRootDerPath = Path.of(configured("WORKLOAD_TRUST_ROOT_DER")),
        )
        val spiffeTrustDomain = environment["BGOW_SPIFFE_TRUST_DOMAIN"]?.takeIf(String::isNotBlank)
            ?: "bg-open-wallet.test"
        val brokerServerSpiffeId = environment["BGOW_TRUST_BROKER_SERVER_SPIFFE_ID"]?.takeIf(String::isNotBlank)
            ?: "spiffe://$spiffeTrustDomain/ops-keys"
        val trustBroker = RemoteKeyBrokerClient(
            workloadMtls.sslContext,
            parseHostPort(configured("BROKER_TRUST_ADDRESS"), "BGOW_TRUST_BROKER_TRUST_ADDRESS"),
            brokerServerSpiffeId,
        )
        val timeBroker = RemoteKeyBrokerClient(
            workloadMtls.sslContext,
            parseHostPort(configured("BROKER_TIME_ADDRESS"), "BGOW_TRUST_BROKER_TIME_ADDRESS"),
            brokerServerSpiffeId,
        )

        val currentSigner = OpsKeysProjectionSigner(
            broker = trustBroker,
            svidProvider = workloadMtls::currentSvid,
            logicalKeyId = profile.projection.logicalKeyId,
            purpose = profile.keyPurposes.getValue(profile.projection.logicalKeyId),
            domain = "trust",
            keyVersionId = currentPublic.first,
            publicKeySpki = currentPublic.second,
        )
        val successorSigner = OpsKeysProjectionSigner(
            broker = trustBroker,
            svidProvider = workloadMtls::currentSvid,
            logicalKeyId = profile.projection.logicalKeyId,
            purpose = profile.keyPurposes.getValue(profile.projection.logicalKeyId),
            domain = "trust",
            keyVersionId = nextPublic.first,
            publicKeySpki = nextPublic.second,
        )
        val timeSigner = OpsKeysProjectionSigner(
            broker = timeBroker,
            svidProvider = workloadMtls::currentSvid,
            logicalKeyId = profile.trustedTime.logicalKeyId,
            purpose = profile.keyPurposes.getValue(profile.trustedTime.logicalKeyId),
            domain = "trusted-time",
            keyVersionId = timePublic.first,
            publicKeySpki = timePublic.second,
        )
        val finalStatus = RuntimeFinalStatusPublicationSource.fromEnvironmentOrNull(profile, context, environment)
        return TrustRuntimeInputs(
            bootstrap = bootstrap,
            currentTrustSigner = currentSigner,
            successorTrustSigner = successorSigner,
            trustedTimeSigner = timeSigner,
            initialTrustDecision = initialDecision,
            projectionPersistence = projectionStore,
            timePersistence = timeStore,
            clock = clock,
            finalStatus = finalStatus,
        )
    }

    private fun verifiedSignerPublic(
        logicalKeyId: String,
        versionId: String,
        history: ArrayNode,
        verifier: BootstrapVerifier,
    ): Pair<String, ByteArray> {
        val row = history.filterIsInstance<ObjectNode>().single {
            it.text("logical_key_id") == logicalKeyId && it.text("key_version_id") == versionId
        }
        val spki = verifier.verifyJwk(row["public_jwk"] as ObjectNode)
        require(sha256Hex(spki) == row.text("spki_sha256"))
        return versionId to spki
    }

    private fun parseHostPort(raw: String, label: String): InetSocketAddress {
        val trimmed = raw.trim()
        val split = trimmed.lastIndexOf(':')
        require(split > 0 && split < trimmed.lastIndex) { "$label must be host:port" }
        val host = trimmed.substring(0, split).removePrefix("[").removeSuffix("]")
        val port = trimmed.substring(split + 1).toIntOrNull()
            ?: throw IllegalArgumentException("$label has invalid port")
        require(host.isNotBlank() && port in 1..65_535) { "$label must have valid host and port" }
        return InetSocketAddress(host, port)
    }

    private fun signer(logicalKeyId: String, versionId: String, history: ArrayNode, verifier: BootstrapVerifier): ProjectionSigner {
        val (resolvedVersion, spki) = verifiedSignerPublic(logicalKeyId, versionId, history, verifier)
        return object : ProjectionSigner {
            override val logicalKeyId = logicalKeyId
            override val keyVersionId = resolvedVersion
            override fun publicKeySpki() = spki.copyOf()
            override fun signP1363(signingInput: ByteArray): ByteArray = throw TrustRefusal(RefusalCode.FINALIZED)
        }
    }

    private fun archive(path: String, contract: ArtifactContract, context: RunContext,
        allowPreparedFinal: Boolean = false): Pair<ChainPersistence, PersistedChain> {
        val expected = ProjectionNamespace(contract.artifactId, context.profileId, context.runId)
        val file = Path.of(path)
        require(file.isAbsolute)
        val archive = readArchive(file, expected, allowContainedSymlink = true) ?: invalidArchive()
        if (archive.objects.isEmpty()) invalidArchive()
        val state = if (archive.finalized) archive else {
            if (!allowPreparedFinal) invalidArchive()
            val prepared = readChainSidecar(
                file.resolveSibling("${file.fileName}.prepared-final"), expected, "compact", allowContainedSymlink = true,
            ) ?: invalidArchive()
            PersistedChain(archive.objects + decodeArchiveObject(prepared.toByteArray(Charsets.US_ASCII)), finalized = true)
        }
        val snapshot = object : ChainPersistence {
            override fun load(namespace: ProjectionNamespace): PersistedChain {
                require(namespace == expected)
                return state
            }
            override fun pending(namespace: ProjectionNamespace): PendingChainLink? = null
            override fun prepare(namespace: ProjectionNamespace, link: PendingChainLink): Boolean =
                throw TrustRefusal(RefusalCode.FINALIZED)
            override fun clearPending(namespace: ProjectionNamespace, link: PendingChainLink) =
                throw TrustRefusal(RefusalCode.FINALIZED)
            override fun compareAndSwap(namespace: ProjectionNamespace, expectedPriorDigest: String?,
                expected: PersistedChain?, next: PersistedChain, beforeCommit: () -> Unit): Boolean = throw TrustRefusal(RefusalCode.FINALIZED)
        }
        return snapshot to state
    }

    private fun readExact(path: Path, limit: Int): ByteArray = readBoundedRegularFile(path, limit)
}

private fun readBoundedRegularFile(path: Path, limit: Int): ByteArray {
    val resolved = resolveContainedRegularFile(path, allowContainedSymlink = true)
        ?: throw IllegalArgumentException("file absent: $path")
    return Files.newInputStream(resolved, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS).use { stream ->
        stream.readNBytes(limit + 1).also { require(it.size in 1..limit) }
    }
}

private data class FileStamp(
    val resolvedPath: Path,
    val fileKey: Any?,
    val lastModifiedTime: FileTime,
    val size: Long,
) {
    companion object {
        fun inspect(path: Path): FileStamp {
            val resolved = resolveContainedRegularFile(path, allowContainedSymlink = true)
                ?: throw IllegalArgumentException("file absent: $path")
            val attrs = Files.readAttributes(resolved, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
            require(attrs.isRegularFile) { "not a regular file: $path" }
            return FileStamp(resolved, attrs.fileKey(), attrs.lastModifiedTime(), attrs.size())
        }
    }
}

private data class LoadedWorkloadCredential(
    val keystoreStamp: FileStamp,
    val passwordStamp: FileStamp?,
    val keystoreSha256: String,
    val keyManager: X509ExtendedKeyManager,
    val svid: WorkloadSvid,
)

/**
 * Reloading TLS 1.3 mTLS credential provider for broker access across multi-day runs.
 * Watches the PKCS#12 workload SVID keystore (and optional password file) for on-disk rotation
 * (including Kubernetes atomic symlink flips), transparently updating both the TLS client
 * [X509ExtendedKeyManager] and [currentSvid] and invalidating cached TLS client sessions so
 * subsequent broker handshakes immediately present the rotated SVID.
 */
internal class ReloadingWorkloadMtls(
    private val keystorePath: Path,
    private val passwordPath: Path?,
    trustRootDerPath: Path,
) {
    private val lock = ReentrantLock()
    @Volatile private var cached: LoadedWorkloadCredential = loadCredential(null)

    private val keyManager = object : X509ExtendedKeyManager() {
        override fun getClientAliases(keyType: String?, issuers: Array<out Principal>?): Array<String>? =
            currentCredential().keyManager.getClientAliases(keyType, issuers)

        override fun chooseClientAlias(keyType: Array<out String>?, issuers: Array<out Principal>?, socket: Socket?): String? =
            currentCredential().keyManager.chooseClientAlias(keyType, issuers, socket)

        override fun chooseEngineClientAlias(keyType: Array<out String>?, issuers: Array<out Principal>?, engine: SSLEngine?): String? =
            currentCredential().keyManager.chooseEngineClientAlias(keyType, issuers, engine)

        override fun getServerAliases(keyType: String?, issuers: Array<out Principal>?): Array<String>? =
            currentCredential().keyManager.getServerAliases(keyType, issuers)

        override fun chooseServerAlias(keyType: String?, issuers: Array<out Principal>?, socket: Socket?): String? =
            currentCredential().keyManager.chooseServerAlias(keyType, issuers, socket)

        override fun chooseEngineServerAlias(keyType: String?, issuers: Array<out Principal>?, engine: SSLEngine?): String? =
            currentCredential().keyManager.chooseEngineServerAlias(keyType, issuers, engine)

        override fun getCertificateChain(alias: String?): Array<X509Certificate>? =
            currentCredential().keyManager.getCertificateChain(alias)

        override fun getPrivateKey(alias: String?): PrivateKey? =
            currentCredential().keyManager.getPrivateKey(alias)
    }

    val sslContext: SSLContext = run {
        val trustRootBytes = readBoundedRegularFile(trustRootDerPath, 65_536)
        val trustRoot = trustRootBytes.inputStream().use {
            CertificateFactory.getInstance("X.509").generateCertificate(it) as X509Certificate
        }
        val trustStore = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            setCertificateEntry("spiffe-root", trustRoot)
        }
        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(trustStore) }
        SSLContext.getInstance("TLSv1.3").apply { init(arrayOf(keyManager), tmf.trustManagers, null) }
    }

    fun currentSvid(): WorkloadSvid = currentCredential().svid

    private fun currentCredential(): LoadedWorkloadCredential {
        val existing = cached
        val currentKeystoreStamp = runCatching { FileStamp.inspect(keystorePath) }.getOrNull()
        val currentPasswordStamp = passwordPath?.let { runCatching { FileStamp.inspect(it) }.getOrNull() }
        if (currentKeystoreStamp != null &&
            currentKeystoreStamp == existing.keystoreStamp &&
            currentPasswordStamp == existing.passwordStamp
        ) {
            return existing
        }
        return lock.withLock {
            val latest = cached
            val ksStamp = FileStamp.inspect(keystorePath)
            val pwStamp = passwordPath?.let(FileStamp::inspect)
            if (ksStamp == latest.keystoreStamp && pwStamp == latest.passwordStamp) {
                latest
            } else {
                val reloaded = loadCredential(latest)
                cached = reloaded
                if (reloaded.keystoreSha256 != latest.keystoreSha256) {
                    invalidateClientSessions()
                }
                reloaded
            }
        }
    }

    private fun invalidateClientSessions() {
        val sessions = sslContext.clientSessionContext ?: return
        val ids = sessions.ids
        while (ids.hasMoreElements()) {
            sessions.getSession(ids.nextElement())?.invalidate()
        }
    }

    private fun loadCredential(previous: LoadedWorkloadCredential?): LoadedWorkloadCredential {
        val ksStamp = FileStamp.inspect(keystorePath)
        val pwStamp = passwordPath?.let(FileStamp::inspect)
        val keystoreBytes = Files.newInputStream(ksStamp.resolvedPath, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS).use { stream ->
            stream.readNBytes(65_537).also { require(it.size in 1..65_536) }
        }
        val digest = sha256Hex(keystoreBytes)
        if (previous != null && previous.keystoreSha256 == digest && pwStamp == previous.passwordStamp) {
            return previous.copy(keystoreStamp = ksStamp)
        }
        val password = pwStamp?.let { stamp ->
            Files.newInputStream(stamp.resolvedPath, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS).use { stream ->
                stream.readNBytes(1_025).also { require(it.size in 1..1_024) }
            }.toString(Charsets.UTF_8).trimEnd('\r', '\n').toCharArray()
        } ?: charArrayOf()
        val keyStore = KeyStore.getInstance("PKCS12").apply {
            keystoreBytes.inputStream().use { load(it, password) }
        }
        val alias = keyStore.aliases().asSequence().firstOrNull { keyStore.isKeyEntry(it) }
            ?: throw IllegalArgumentException("workload TLS keystore has no key entry: $keystorePath")
        val chain = keyStore.getCertificateChain(alias)
            ?.map { (it as? X509Certificate)?.encoded ?: throw IllegalArgumentException("non-X509 workload certificate") }
            ?.takeIf { it.isNotEmpty() }
            ?: throw IllegalArgumentException("workload TLS keystore missing certificate chain: $keystorePath")
        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(keyStore, password) }
        val x509Km = kmf.keyManagers.filterIsInstance<X509ExtendedKeyManager>().firstOrNull()
            ?: throw IllegalStateException("KeyManagerFactory did not provide an X509ExtendedKeyManager")
        return LoadedWorkloadCredential(ksStamp, pwStamp, digest, x509Km, WorkloadSvid(chain))
    }
}

class FileChainPersistence(private val path: Path) : ChainPersistence {
    private val lockPath = path.resolveSibling("${path.fileName}.lock")
    private val shutdownPath = path.resolveSibling("${path.fileName}.shutdown")
    private val preparedFinalPath = path.resolveSibling("${path.fileName}.prepared-final")
    private val pendingPath = path.resolveSibling("${path.fileName}.pending")
    private val brokerAckPath = path.resolveSibling("${path.fileName}.broker-ack")
    private val missedTeardownPath = path.resolveSibling("${path.fileName}.missed-teardown")

    init {
        require(path.isAbsolute)
        Files.createDirectories(requireNotNull(path.parent))
        require(listOf(path, lockPath, pendingPath, brokerAckPath, missedTeardownPath).none(Files::isSymbolicLink))
    }

    override fun load(namespace: ProjectionNamespace): PersistedChain? = locked { readArchive(path, namespace) }

    override fun pending(namespace: ProjectionNamespace): PendingChainLink? = locked { readPending(namespace) }

    override fun prepare(namespace: ProjectionNamespace, link: PendingChainLink): Boolean = locked {
        val existing = readPending(namespace)
        if (existing != null) return@locked existing == link
        var head: ExactBytes? = null
        val finalized = scanArchive(path, namespace) { head = it }
        val digest = head?.bytes()?.let(::sha256Hex) ?: "0".repeat(64)
        if (finalized == true || digest != link.previousDigest) return@locked false
        val bytes = link.signingInput.bytes()
        require(bytes.size in 1..ARCHIVE_OBJECT_MAX_BYTES - 87)
        atomicReplace(pendingPath) {
            it.write(Jcs.encode(JSON.createObjectNode()
                .set("namespace", archiveNamespace(namespace))
                .put("previous_digest", link.previousDigest)
                .put("signing_input", Base64.getEncoder().encodeToString(bytes))))
        }
        true
    }

    override fun clearPending(namespace: ProjectionNamespace, link: PendingChainLink) = locked {
        if (readPending(namespace) == link) {
            Files.delete(pendingPath)
            syncDirectory(path.parent)
        }
    }

    override fun earlyShutdownAt(namespace: ProjectionNamespace): java.time.Instant? = locked {
        readChainSidecar(shutdownPath, namespace, "sealed_at")?.let(java.time.Instant::parse)
    }

    override fun recordEarlyShutdown(namespace: ProjectionNamespace, at: java.time.Instant): Unit = locked {
        val existing = readChainSidecar(shutdownPath, namespace, "sealed_at")
        if (existing != null && existing != at.toString()) throw TrustRefusal(RefusalCode.FINALIZED)
        if (existing == null) writeSidecar(shutdownPath, namespace, "sealed_at", at.toString())
    }

    override fun preparedFinal(namespace: ProjectionNamespace): ExactBytes? = locked {
        readChainSidecar(preparedFinalPath, namespace, "compact")?.let {
            decodeArchiveObject(it.toByteArray(Charsets.US_ASCII))
        }
    }

    override fun storePreparedFinal(namespace: ProjectionNamespace, expectedPriorDigest: String,
        compact: ExactBytes): Boolean = locked {
        var head: ExactBytes? = null
        if (scanArchive(path, namespace) { head = it } != false ||
            head?.bytes()?.let(::sha256Hex) != expectedPriorDigest) return@locked false
        val bytes = compact.bytes()
        require(bytes.size in 1..ARCHIVE_OBJECT_MAX_BYTES)
        val encoded = Base64.getEncoder().encodeToString(bytes)
        val existing = readChainSidecar(preparedFinalPath, namespace, "compact")
        if (existing != null) return@locked existing == encoded
        writeSidecar(preparedFinalPath, namespace, "compact", encoded)
        true
    }

    override fun acknowledgedTimeDigest(namespace: ProjectionNamespace): String? = locked {
        readChainSidecar(brokerAckPath, namespace, "digest")?.also { digest ->
            if (!digest.matches(Regex("[0-9a-f]{64}"))) invalidArchive()
        }
    }

    override fun recordAcknowledgedTimeDigest(namespace: ProjectionNamespace, digest: String): Unit = locked {
        require(digest.matches(Regex("[0-9a-f]{64}")))
        writeSidecar(brokerAckPath, namespace, "digest", digest)
    }

    override fun missedTeardownFinding(namespace: ProjectionNamespace): MissedTeardownFinding? = locked {
        val resolved = resolveContainedRegularFile(missedTeardownPath, allowContainedSymlink = false) ?: return@locked null
        val raw = Files.newInputStream(resolved, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS).use { it.readNBytes(16_385) }
        if (raw.size > 16_384 || !raw.contentEquals(Jcs.encodeRaw(raw))) invalidArchive()
        val obj = parseExactObject(raw, setOf("namespace", "planned_teardown", "recorded_at", "reason"))
        if (obj["namespace"] != archiveNamespace(namespace)) invalidArchive()
        MissedTeardownFinding(
            plannedTeardown = obj.instant("planned_teardown"),
            recordedAt = obj.instant("recorded_at"),
            reason = obj.text("reason").also { if (it.isBlank() || it.length > 512) invalidArchive() },
        )
    }

    override fun recordMissedTeardownFinding(namespace: ProjectionNamespace, finding: MissedTeardownFinding): Unit = locked {
        if (resolveContainedRegularFile(missedTeardownPath, allowContainedSymlink = false) != null) return@locked
        val reason = finding.reason.trim().take(512).ifEmpty { "TEARDOWN_SECOND_MISSED" }
        atomicReplace(missedTeardownPath) {
            it.write(Jcs.encode(JSON.createObjectNode()
                .set("namespace", archiveNamespace(namespace))
                .put("planned_teardown", finding.plannedTeardown.toString())
                .put("recorded_at", finding.recordedAt.toString())
                .put("reason", reason)))
        }
    }

    private fun writeSidecar(sidecar: Path, namespace: ProjectionNamespace, field: String, value: String) {
        atomicReplace(sidecar) {
            it.write(Jcs.encode(JSON.createObjectNode().set("namespace", archiveNamespace(namespace)).put(field, value)))
        }
    }

    override fun compareAndSwap(namespace: ProjectionNamespace, expectedPriorDigest: String?, expected: PersistedChain?,
        next: PersistedChain, beforeCommit: () -> Unit): Boolean = locked {
        var index = 0
        var matched = true
        var head: ExactBytes? = null
        val finalized = scanArchive(path, namespace) { entry ->
            if (entry != expected?.objects?.getOrNull(index)) matched = false
            index++
            head = entry
        }
        if (!matched || index != (expected?.objects?.size ?: 0) || finalized != expected?.finalized ||
            head?.bytes()?.let(::sha256Hex) != expectedPriorDigest) return@locked false

        // Write the canonical archive a record at a time. Atomic replacement keeps the old archive
        // readable throughout the write, including readers that do not participate in the writer lock.
        atomicReplace(path, beforeCommit) { stream ->
            stream.write(archivePrefix(namespace, next.finalized))
            next.objects.forEachIndexed { index, objectBytes ->
                if (index != 0) stream.write(','.code)
                stream.write('"'.code)
                val bytes = objectBytes.bytes()
                require(bytes.size in 1..ARCHIVE_OBJECT_MAX_BYTES)
                stream.write(Base64.getEncoder().encode(bytes))
                stream.write('"'.code)
            }
            stream.write(archiveEnd)
        }
        true
    }

    private fun readPending(namespace: ProjectionNamespace): PendingChainLink? {
        if (!Files.exists(pendingPath, LinkOption.NOFOLLOW_LINKS)) return null
        require(Files.isRegularFile(pendingPath, LinkOption.NOFOLLOW_LINKS))
        val limit = ARCHIVE_OBJECT_MAX_BYTES * 2
        val raw = Files.newInputStream(pendingPath, LinkOption.NOFOLLOW_LINKS).use { it.readNBytes(limit + 1) }
        if (raw.size > limit || !raw.contentEquals(Jcs.encodeRaw(raw))) invalidArchive()
        val obj = parseExactObject(raw, setOf("namespace", "previous_digest", "signing_input"))
        if (obj["namespace"] != archiveNamespace(namespace)) invalidArchive()
        val digest = obj.text("previous_digest")
        if (!digest.matches(Regex("[0-9a-f]{64}"))) invalidArchive()
        val input = decodeArchiveObject(obj.text("signing_input").toByteArray(Charsets.US_ASCII))
        return PendingChainLink(input, digest)
    }

    private fun atomicReplace(target: Path, beforeMove: () -> Unit = {}, write: (OutputStream) -> Unit) {
        val staging = target.resolveSibling(".${target.fileName}.staging")
        require(!Files.isSymbolicLink(staging))
        try {
            Files.newOutputStream(staging, StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING,
                StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS).buffered().use(write)
            FileChannel.open(staging, StandardOpenOption.WRITE).use { it.force(true) }
            beforeMove()
            Files.move(staging, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
            syncDirectory(target.parent)
        } finally { Files.deleteIfExists(staging) }
    }

    private fun <T> locked(action: () -> T): T {
        val guard = locks.computeIfAbsent(lockPath.toAbsolutePath().normalize()) { ReentrantLock() }
        return guard.withLock {
            FileChannel.open(
                lockPath, StandardOpenOption.CREATE, StandardOpenOption.READ, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS,
            ).use { channel -> channel.lock().use { action() } }
        }
    }

    private companion object {
        private val locks = ConcurrentHashMap<Path, ReentrantLock>()
    }
}

/**
 * Resolves a regular file path safely. When [allowContainedSymlink] is true (for read-only
 * mounted volumes such as Kubernetes Secret `..data` projections), symlinks are allowed only when
 * their real/canonical target is a regular file contained strictly inside [path]'s canonical parent
 * directory. Path traversal outside the parent directory, dangling links and non-regular files fail.
 */
internal fun resolveContainedRegularFile(path: Path, allowContainedSymlink: Boolean): Path? {
    require(path.isAbsolute)
    if (!Files.exists(path, LinkOption.NOFOLLOW_LINKS)) return null
    if (!allowContainedSymlink) {
        require(Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS))
        return path
    }
    val parent = requireNotNull(path.parent)
    val canonicalParent = parent.toRealPath()
    val canonicalTarget = path.toRealPath()
    require(canonicalTarget.startsWith(canonicalParent) && canonicalTarget != canonicalParent)
    require(Files.isRegularFile(canonicalTarget, LinkOption.NOFOLLOW_LINKS))
    return canonicalTarget
}

private fun readChainSidecar(
    sidecar: Path,
    namespace: ProjectionNamespace,
    field: String,
    allowContainedSymlink: Boolean = false,
): String? {
    val resolved = resolveContainedRegularFile(sidecar, allowContainedSymlink) ?: return null
    val limit = MAX_BASE64_ARCHIVE_OBJECT_BYTES + 1024
    val raw = Files.newInputStream(resolved, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS).use { it.readNBytes(limit + 1) }
    if (raw.size > limit || !raw.contentEquals(Jcs.encodeRaw(raw))) invalidArchive()
    val obj = parseExactObject(raw, setOf("namespace", field))
    if (obj["namespace"] != archiveNamespace(namespace)) invalidArchive()
    return obj.text(field)
}


private const val ARCHIVE_OBJECT_MAX_BYTES = 262_144
private const val MAX_BASE64_ARCHIVE_OBJECT_BYTES = (ARCHIVE_OBJECT_MAX_BYTES + 2) / 3 * 4
private val archiveEnd = "]}".toByteArray(Charsets.US_ASCII)

private fun archiveNamespace(namespace: ProjectionNamespace): ObjectNode = JSON.createObjectNode()
    .put("artifact_id", namespace.artifactId).put("profile_id", namespace.profileId).put("run_id", namespace.runId)

private fun archivePrefix(namespace: ProjectionNamespace, finalized: Boolean) =
    """{"finalized":$finalized,"namespace":""".toByteArray(Charsets.US_ASCII) +
        Jcs.encode(archiveNamespace(namespace)) + ""","objects":[""".toByteArray(Charsets.US_ASCII)

private fun readArchive(
    path: Path,
    namespace: ProjectionNamespace,
    allowContainedSymlink: Boolean = false,
): PersistedChain? {
    val objects = ArrayList<ExactBytes>()
    val finalized = scanArchive(path, namespace, allowContainedSymlink, objects::add) ?: return null
    return PersistedChain(objects, finalized)
}

private fun scanArchive(
    path: Path,
    namespace: ProjectionNamespace,
    allowContainedSymlink: Boolean = false,
    accept: (ExactBytes) -> Unit,
): Boolean? {
    val resolved = resolveContainedRegularFile(path, allowContainedSymlink) ?: return null
    return Files.newInputStream(resolved, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS).buffered(64 * 1024).use { stream ->
        val finalPrefix = archivePrefix(namespace, true)
        val ordinaryPrefix = archivePrefix(namespace, false)
        val prefix = stream.readNBytes(finalPrefix.size)
        val finalized = when {
            prefix.contentEquals(finalPrefix) -> true
            prefix.contentEquals(ordinaryPrefix.copyOf(finalPrefix.size)) &&
                stream.read() == ordinaryPrefix.last().toInt() -> false
            else -> invalidArchive()
        }
        var delimiter = stream.read()
        val buffer = ByteArray(8 * 1024)
        if (delimiter != ']'.code) {
            while (true) {
                if (delimiter != '"'.code) invalidArchive()
                accept(decodeArchiveObject(stream.readArchiveRecord(buffer)))
                delimiter = stream.read()
                if (delimiter != ','.code) break
                delimiter = stream.read()
            }
        }
        if (delimiter != ']'.code || stream.read() != '}'.code || stream.read() != -1) invalidArchive()
        finalized
    }
}

private fun BufferedInputStream.readArchiveRecord(buffer: ByteArray): ByteArray {
    val record = ByteArrayOutputStream()
    while (true) {
        mark(buffer.size)
        val count = read(buffer)
        if (count < 0) invalidArchive()
        var end = 0
        while (end < count && buffer[end] != '"'.code.toByte()) end++
        if (end > MAX_BASE64_ARCHIVE_OBJECT_BYTES - record.size()) invalidArchive()
        record.write(buffer, 0, end)
        if (end < count) {
            reset()
            skipNBytes(end + 1L)
            return record.toByteArray()
        }
    }
}

private fun decodeArchiveObject(encoded: ByteArray): ExactBytes {
    val decoded = try { Base64.getDecoder().decode(encoded) }
    catch (failure: IllegalArgumentException) { throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID, failure) }
    if (decoded.size !in 1..ARCHIVE_OBJECT_MAX_BYTES || !Base64.getEncoder().encode(decoded).contentEquals(encoded)) {
        invalidArchive()
    }
    return ExactBytes(decoded)
}

private fun syncDirectory(path: Path) {
    FileChannel.open(path, StandardOpenOption.READ).use { it.force(true) }
}

private fun invalidArchive(): Nothing = throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
