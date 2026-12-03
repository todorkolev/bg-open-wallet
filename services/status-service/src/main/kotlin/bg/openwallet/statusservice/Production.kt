package bg.openwallet.statusservice

import bg.openwallet.infra.keys.OpaqueKeyOperations
import bg.openwallet.infra.keys.RemoteKeyBrokerClient
import bg.openwallet.infra.keys.WorkloadSvid
import org.springframework.r2dbc.core.DatabaseClient
import org.springframework.transaction.reactive.TransactionalOperator
import java.io.ByteArrayInputStream
import java.net.InetSocketAddress
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory

/**
 * Production composition of [StatusRuntimeInputs] from the sealed deployment environment.
 *
 * Every signer is an [OpsKeysProjectionSigner] reached through the SPIFFE mTLS
 * [RemoteKeyBrokerClient]: status private keys never enter this service and there is
 * intentionally no private-key or generic remote-signing environment fallback. Startup
 * fails closed, naming every missing variable, when any required input is absent.
 */
object ProductionStatusRuntime {
    const val FAIL_CLOSED_MESSAGE = "production composition must inject typed OPS-KEYS StatusRuntimeInputs"

    /** The PID status signer's OPS-KEYS domain (`pid-status`), fixed by the key catalogue. */
    const val PID_STATUS_DOMAIN = "pid-status"

    val REQUIRED_ENVIRONMENT: List<String> = listOf(
        "BGOW_STATUS_PROFILE_ID",
        "BGOW_STATUS_RUN_ID",
        "BGOW_STATUS_RUN_START",
        "BGOW_STATUS_PLANNED_TEARDOWN",
        "BGOW_STATUS_ISSUER",
        "BGOW_STATUS_OPS_KEYS_BROKER_ADDRESS",
        "BGOW_STATUS_OPS_KEYS_BROKER_SPIFFE_ID",
        "BGOW_STATUS_WORKLOAD_KEYSTORE",
        "BGOW_STATUS_WORKLOAD_KEYSTORE_PASSWORD_FILE",
        "BGOW_STATUS_WORKLOAD_TRUSTSTORE",
        "BGOW_STATUS_PID_SIGNER_PURPOSE",
        "BGOW_STATUS_PID_SIGNER_LEAF_CERT",
        "BGOW_STATUS_TRUSTED_KEY_VERSIONS",
        "BGOW_STATUS_PID_MDOC_LIST_URIS",
        "BGOW_STATUS_PID_SD_JWT_LIST_URIS",
        "BGOW_STATUS_UPSTREAM_SIGNERS",
    )

    fun missing(environment: Map<String, String>): List<String> =
        REQUIRED_ENVIRONMENT.filter { environment[it].isNullOrBlank() }

    /** Fails closed, naming every absent variable, unless the complete production environment is present. */
    fun requireComplete(environment: Map<String, String>) {
        val absent = missing(environment)
        if (absent.isNotEmpty()) error("$FAIL_CLOSED_MESSAGE: missing ${absent.joinToString(", ")}")
    }

    fun load(
        database: DatabaseClient,
        transactions: TransactionalOperator,
        pidLists: PidStatusListReader,
        environment: Map<String, String> = System.getenv(),
        clock: Clock = Clock.systemUTC(),
    ): StatusRuntimeInputs {
        requireComplete(environment)
        fun value(name: String): String = environment.getValue(name).trim()
        val profileId = value("BGOW_STATUS_PROFILE_ID")
        val runId = value("BGOW_STATUS_RUN_ID")
        val runStart = Instant.parse(value("BGOW_STATUS_RUN_START"))
        val plannedTeardown = Instant.parse(value("BGOW_STATUS_PLANNED_TEARDOWN"))
        require(runStart < plannedTeardown) { "$FAIL_CLOSED_MESSAGE: run start must precede planned teardown" }

        val password = Files.readString(Path.of(value("BGOW_STATUS_WORKLOAD_KEYSTORE_PASSWORD_FILE"))).trim().toCharArray()
        val keyStore = KeyStore.getInstance("PKCS12").apply {
            Files.newInputStream(Path.of(value("BGOW_STATUS_WORKLOAD_KEYSTORE"))).use { load(it, password) }
        }
        val trustStore = KeyStore.getInstance("PKCS12").apply {
            Files.newInputStream(Path.of(value("BGOW_STATUS_WORKLOAD_TRUSTSTORE"))).use { load(it, password) }
        }
        val alias = keyStore.aliases().toList().singleOrNull { keyStore.isKeyEntry(it) }
            ?: error("$FAIL_CLOSED_MESSAGE: the workload keystore must hold exactly one SVID key entry")
        val svid = WorkloadSvid(keyStore.getCertificateChain(alias).map { it.encoded })
        val tls = SSLContext.getInstance("TLSv1.3").apply {
            init(
                KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(keyStore, password) }.keyManagers,
                TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(trustStore) }.trustManagers,
                null,
            )
        }
        password.fill('\u0000')
        val broker: OpaqueKeyOperations = RemoteKeyBrokerClient(
            tls, brokerAddress(value("BGOW_STATUS_OPS_KEYS_BROKER_ADDRESS")), value("BGOW_STATUS_OPS_KEYS_BROKER_SPIFFE_ID"),
        )
        val pidSigner = OpsKeysProjectionSigner(
            broker, svid, "pid-status-signer", value("BGOW_STATUS_PID_SIGNER_PURPOSE"), PID_STATUS_DOMAIN,
            readCertificate(Path.of(value("BGOW_STATUS_PID_SIGNER_LEAF_CERT"))).encoded,
        )
        val poaSigner = environment["BGOW_STATUS_POA_SIGNER_LEAF_CERT"]?.takeIf(String::isNotBlank)?.let {
            OpsKeysProjectionSigner(broker, svid, "poa-status-signer", "PROOF_OF_AGE_STATUS_LIST_SIGNING", "poa-status",
                readCertificate(Path.of(it)).encoded)
        }
        val wiaSigner = environment["BGOW_STATUS_WIA_SIGNER_LEAF_CERT"]?.takeIf(String::isNotBlank)?.let {
            val purpose = environment["BGOW_STATUS_WIA_SIGNER_PURPOSE"]?.takeIf(String::isNotBlank) ?: "WIA_STATUS_LIST_SIGNING"
            OpsKeysProjectionSigner(broker, svid, "wia-status-signer", purpose, "wia-status",
                readCertificate(Path.of(it)).encoded)
        }
        val kaSigner = environment["BGOW_STATUS_KA_SIGNER_LEAF_CERT"]?.takeIf(String::isNotBlank)?.let {
            val purpose = environment["BGOW_STATUS_KA_SIGNER_PURPOSE"]?.takeIf(String::isNotBlank) ?: "KA_STATUS_LIST_SIGNING"
            OpsKeysProjectionSigner(broker, svid, "ka-status-signer", purpose, "ka-status",
                readCertificate(Path.of(it)).encoded)
        }
        val authority = PinnedTrustProjectionAuthority(csv(value("BGOW_STATUS_TRUSTED_KEY_VERSIONS")).toSet())
        val objectStore = R2dbcPublishedObjectStore(database)
        val issuer = value("BGOW_STATUS_ISSUER")
        val heartbeat = ProductionPairSnapshotHeartbeat(
            profileId, runId, issuer, pidSigner, authority, objectStore, pidLists,
            csv(value("BGOW_STATUS_PID_MDOC_LIST_URIS")), csv(value("BGOW_STATUS_PID_SD_JWT_LIST_URIS")),
            database = database,
            poaSigner = poaSigner,
            plannedTeardown = plannedTeardown,
        )
        val upstream = VerifiedHttpStatusListReader(
            parseUpstreamSigners(value("BGOW_STATUS_UPSTREAM_SIGNERS")),
            HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).followRedirects(HttpClient.Redirect.NEVER).build(),
            clock,
        )
        return StatusRuntimeInputs(
            profileId, runId, runStart, plannedTeardown, listOfNotNull(pidSigner, wiaSigner, kaSigner), authority,
            R2dbcSnapshotPersistence(profileId, runId, database, transactions), objectStore, heartbeat, upstream, clock, poaSigner, issuer,
        )
    }

    internal fun brokerAddress(value: String): InetSocketAddress {
        val separator = value.lastIndexOf(':')
        require(separator > 0) { "$FAIL_CLOSED_MESSAGE: broker address must be host:port" }
        val port = value.substring(separator + 1).toInt()
        require(port in 1..65_535) { "$FAIL_CLOSED_MESSAGE: broker port is out of range" }
        return InetSocketAddress(value.substring(0, separator).removeSurrounding("[", "]"), port)
    }

    internal fun parseUpstreamSigners(value: String): List<ProjectionSigner> = csv(value).map { entry ->
        val logical = entry.substringBefore('=', "")
        val path = entry.substringAfter('=', "")
        require(logical in UPSTREAM_SIGNERS && path.isNotBlank()) {
            "$FAIL_CLOSED_MESSAGE: upstream signer entries must be <wia|ka>-status-signer=<leaf certificate path>"
        }
        VerificationOnlySigner(logical, readCertificate(Path.of(path)))
    }.also { require(it.isNotEmpty()) }

    private val UPSTREAM_SIGNERS = setOf("wia-status-signer", "ka-status-signer")

    private fun csv(value: String): List<String> = value.split(',').map(String::trim).filter(String::isNotEmpty)

    private fun readCertificate(path: Path): X509Certificate =
        CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(Files.readAllBytes(path))) as X509Certificate
}

/** Accepts exactly the configured `logicalKeyId.keyVersionId` set as current publication authority. */
class PinnedTrustProjectionAuthority(private val allowedKeyVersions: Set<String>) : TrustProjectionAuthority {
    init { require(allowedKeyVersions.isNotEmpty()) }
    override fun requireCurrent(logicalKeyId: String, keyVersionId: String) {
        if (!keyVersionId.startsWith("$logicalKeyId.") || keyVersionId !in allowedKeyVersions) {
            throw StatusRefusal(RefusalCode.AUTHORITY_UNAVAILABLE)
        }
    }
}

/** A public-key-only [ProjectionSigner] used to verify an upstream signer's exact status lists. */
internal class VerificationOnlySigner(override val logicalKeyId: String, private val leaf: X509Certificate) : ProjectionSigner {
    private val spki = leaf.publicKey.encoded.copyOf()
    override val keyVersionId: String = "$logicalKeyId.${B64.encodeToString(sha256(spki))}"
    override fun publicKeySpki(): ByteArray = spki.copyOf()
    override fun leafCertificateDer(): ByteArray = leaf.encoded
    override fun signP1363(signingInput: ByteArray): ByteArray = throw StatusRefusal(RefusalCode.SIGNER_UNAVAILABLE)
}

/**
 * Reads WIA/KA token status lists over HTTPS and verifies them against pinned upstream signer
 * leaves. Anything that is not a fresh, exactly verified list yields UNVERIFIABLE (never VALID),
 * so a network or signature fault defers the association rather than vouching for it.
 */
class VerifiedHttpStatusListReader internal constructor(
    private val signers: List<ProjectionSigner>,
    private val clock: Clock,
    private val fetch: (URI) -> ByteArray?,
) : UpstreamStatusReader {
    internal constructor(signers: List<ProjectionSigner>, client: HttpClient, clock: Clock) :
        this(signers, clock, { uri -> fetchBounded(client, uri, FETCH_DEADLINE) })

    override fun status(reference: StatusReference): UpstreamState {
        val inferred = inferUpstreamType(reference.listUri) ?: return UpstreamState.UNVERIFIABLE
        return status(inferred, reference)
    }

    override fun status(expectedType: StatusListType, reference: StatusReference): UpstreamState =
        verifiedValues(expectedType, reference.listUri).stateOf(reference)

    /** One fetch and one verification per (namespace, status-list URI), including a failed or hanging one. */
    override fun sweep(): UpstreamStatusReader {
        val lists = HashMap<Pair<StatusListType, String>, IntArray?>()
        return object : UpstreamStatusReader {
            override fun status(reference: StatusReference): UpstreamState {
                val inferred = inferUpstreamType(reference.listUri) ?: return UpstreamState.UNVERIFIABLE
                return status(inferred, reference)
            }

            override fun status(expectedType: StatusListType, reference: StatusReference): UpstreamState {
                val key = expectedType to reference.listUri
                if (key !in lists) lists[key] = verifiedValues(expectedType, reference.listUri)
                return lists[key].stateOf(reference)
            }
        }
    }

    internal fun classify(compact: ByteArray, reference: StatusReference): UpstreamState {
        val inferred = inferUpstreamType(reference.listUri) ?: return UpstreamState.UNVERIFIABLE
        return classify(inferred, compact, reference)
    }

    internal fun classify(expectedType: StatusListType, compact: ByteArray, reference: StatusReference): UpstreamState =
        verify(expectedType, compact, reference.listUri).stateOf(reference)

    private fun inferUpstreamType(listUri: String): StatusListType? {
        val uri = runCatching { URI(listUri) }.getOrNull() ?: return null
        val path = uri.rawPath ?: return null
        return when {
            path.startsWith("/wia/") -> StatusListType.WIA_CLIENT_STATUS
            path.startsWith("/ka/") -> StatusListType.KA_KEY_STORAGE_STATUS
            else -> null
        }
    }

    private fun verifiedValues(expectedType: StatusListType, listUri: String): IntArray? = try {
        val uri = URI(listUri)
        require(uri.scheme == "https" && uri.rawQuery == null && uri.rawFragment == null)
        if (inferUpstreamType(listUri) != expectedType) return null
        fetch(uri)?.let { verify(expectedType, it, listUri) }
    } catch (_: InterruptedException) {
        Thread.currentThread().interrupt()
        null
    } catch (_: Exception) {
        null
    }

    private fun verify(expectedType: StatusListType, compact: ByteArray, listUri: String): IntArray? {
        if (expectedType != StatusListType.WIA_CLIENT_STATUS && expectedType != StatusListType.KA_KEY_STORAGE_STATUS) return null
        if (inferUpstreamType(listUri) != expectedType) return null
        val expectedLogicalSigner = expectedType.logicalSigner
        val payload = signers.filter { it.logicalKeyId == expectedLogicalSigner }.firstNotNullOfOrNull { signer ->
            runCatching {
                CompactJwsCodec(signer).verify(compact, "statuslist+jwt", STATUS_LIST_FIELDS, statusHeader = true)
            }.getOrNull()
        } ?: return null
        val now = clock.instant().epochSecond
        val list = payload["status_list"]
        if (payload["sub"]?.asString() != listUri || (payload["exp"]?.asLong() ?: 0L) <= now ||
            (payload["iat"]?.asLong() ?: Long.MAX_VALUE) > now + CLOCK_SKEW_SECONDS || list == null || !list.isObject
        ) return null
        val bits = list["bits"]?.asInt() ?: return null
        if (bits != expectedType.bits) return null
        return decodeStatusList(bits, list["lst"]?.asString() ?: return null)
    }

    private fun IntArray?.stateOf(reference: StatusReference): UpstreamState = when (this?.getOrNull(reference.statusIndex)) {
        StatusCode.VALID.code -> UpstreamState.VALID
        StatusCode.INVALID.code -> UpstreamState.INVALID
        else -> UpstreamState.UNVERIFIABLE
    }

    internal companion object {
        private const val MAX_STATUS_LIST_BYTES = 1_048_576
        private const val CLOCK_SKEW_SECONDS = 300L
        private val FETCH_DEADLINE: Duration = Duration.ofSeconds(10)

        /** [deadline] is total: connect, headers and the whole (bounded) body. */
        fun fetchBounded(client: HttpClient, uri: URI, deadline: Duration): ByteArray? {
            val request = HttpRequest.newBuilder(uri).timeout(deadline).header("Accept", "application/statuslist+jwt").GET().build()
            val task = FutureTask {
                val response = client.send(request, HttpResponse.BodyHandlers.ofInputStream())
                val body = response.body().use { it.readNBytes(MAX_STATUS_LIST_BYTES + 1) }
                body.takeIf { response.statusCode() == 200 && it.size <= MAX_STATUS_LIST_BYTES }
            }
            Thread.ofVirtual().start(task)
            return try {
                task.get(deadline.toMillis(), TimeUnit.MILLISECONDS)
            } finally {
                task.cancel(true)
            }
        }

        private val STATUS_LIST_FIELDS = setOf("iss", "sub", "iat", "exp", "ttl", "status_list", "profile_id", "run_id")
    }
}

/**
 * Republishes the PID pair snapshot from the authoritative status-owned PID layouts. The chain and
 * the durable publication seal are Spring beans that themselves depend on [StatusRuntimeInputs], so
 * they are bound once after construction; until then publication fails closed.
 */
class ProductionPairSnapshotHeartbeat(
    private val profileId: String,
    private val runId: String,
    private val issuer: String,
    private val pidSigner: ProjectionSigner,
    private val authority: TrustProjectionAuthority,
    private val objectStore: PublishedObjectStore,
    private val pidLists: PidStatusListReader,
    private val mdocUris: List<String>,
    private val sdJwtUris: List<String>,
    private val database: DatabaseClient? = null,
    private val poaSigner: ProjectionSigner? = null,
    private val plannedTeardown: Instant? = null,
) : PairSnapshotHeartbeatPublisher {
    init {
        require(mdocUris.isNotEmpty() && sdJwtUris.isNotEmpty() && (mdocUris + sdJwtUris).distinct().size == mdocUris.size + sdJwtUris.size)
        require(mdocUris.all(PidStatusLists::isPidListUri) && sdJwtUris.all(PidStatusLists::isPidListUri))
    }

    private class Bound(
        val chain: PairSnapshotChain,
        val list: StatusListPublisher,
        val snapshot: PairSnapshotPublisher,
        val poaLists: PoaStatusListService?,
        val seal: PrivateOperationSeal,
    )
    private data class PublishedBaseline(
        val headDigest: String,
        val packedDigests: Map<String, String>,
        val outboxWatermark: PidOutboxWatermark?,
    )
    @Volatile private var bound: Bound? = null
    @Volatile private var publishedBaseline: PublishedBaseline? = null

    @Synchronized
    fun bind(chain: PairSnapshotChain, seal: PrivateOperationSeal) {
        check(bound == null) { "production heartbeat is already bound" }
        val poaLists = if (poaSigner != null && database != null) {
            PoaStatusListService(profileId, runId, issuer, plannedTeardown, poaSigner, authority, objectStore, database, seal)
        } else null
        bound = Bound(
            chain,
            StatusListPublisher(profileId, runId, issuer, listOf(pidSigner), authority, seal),
            PairSnapshotPublisher(profileId, runId, pidSigner, authority, objectStore, chain, seal),
            poaLists,
            seal,
        )
    }

    /**
     * Publishes the genesis head when the durable chain is still empty, or republishes immediately
     * after an in-place upgrade when the current head references list objects absent from
     * `published_status_object`; a lost race converges cleanly.
     */
    fun publishGenesisIfAbsent(at: Instant) {
        val target = bound ?: throw StatusRefusal(RefusalCode.SIGNER_UNAVAILABLE)
        if (plannedTeardown != null && !at.isBefore(plannedTeardown)) {
            target.seal.seal()
            return
        }
        val existing = target.chain.currentOrNull()
        if (existing != null && !headMissingPublishedObjects(existing, target.chain.finalHeadOrNull() != null)) return
        try {
            publish(at)
        } catch (failure: StatusRefusal) {
            if (failure.code != RefusalCode.SNAPSHOT_CAS_CONFLICT) throw failure
        }
    }

    override fun hasPendingChanges(): Boolean {
        val target = bound ?: return false
        if (!target.seal.isOpen() || target.chain.finalHeadOrNull() != null) return false
        val head = target.chain.currentOrNull() ?: return true
        val headDigest = sha256Hex(head.compact.bytes())
        val baseline = publishedBaseline?.takeIf { it.headDigest == headDigest }
            ?: loadBaselineFromPublishedHead(head, headDigest)?.also { publishedBaseline = it }
            ?: return true
        val current = runCatching {
            pidLists.loadPairSnapshot(runId, mdocUris, sdJwtUris)
        }.getOrNull() ?: return false
        val effectiveMdocUris = (mdocUris + current.mdoc.keys).distinct().sorted()
        val effectiveSdJwtUris = (sdJwtUris + current.sdJwt.keys).distinct().sorted()
        val currentDigests = linkedMapOf<String, String>()
        for (uri in effectiveMdocUris) {
            val list = current.mdoc[uri] ?: return false
            currentDigests[uri] = sha256Hex(list.packed())
        }
        for (uri in effectiveSdJwtUris) {
            val list = current.sdJwt[uri] ?: return false
            currentDigests[uri] = sha256Hex(list.packed())
        }
        if (currentDigests != baseline.packedDigests) return true
        val currentWatermark = current.outboxWatermark
        if (currentWatermark != null) {
            val baselineWatermark = baseline.outboxWatermark
            if (baselineWatermark != null && currentWatermark != baselineWatermark) return true
            if (baselineWatermark == null && currentWatermark.latestCommittedAt?.isAfter(head.issuedAt) == true) return true
        }
        return false
    }

    override fun publish(at: Instant) {
        val target = bound ?: throw StatusRefusal(RefusalCode.SIGNER_UNAVAILABLE)
        if (plannedTeardown != null && !at.isBefore(plannedTeardown)) {
            target.seal.seal()
            throw StatusRefusal(RefusalCode.TEARDOWN_SEALED)
        }
        val pairSnapshot = pidLists.loadPairSnapshot(runId, mdocUris, sdJwtUris)
        val effectiveMdocUris = (mdocUris + pairSnapshot.mdoc.keys).distinct().sorted()
        val effectiveSdJwtUris = (sdJwtUris + pairSnapshot.sdJwt.keys).distinct().sorted()
        val mdocSources = effectiveMdocUris.map { uri ->
            StatusListSource(pairSnapshot.mdoc[uri] ?: throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE), uri)
        }
        val sdJwtSources = effectiveSdJwtUris.map { uri ->
            StatusListSource(pairSnapshot.sdJwt[uri] ?: throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE), uri)
        }
        RepublishingPairSnapshotHeartbeat(
            target.list, target.snapshot, objectStore, target.chain, mdocSources, sdJwtSources,
        ).publish(at)
        target.chain.currentOrNull()?.let { committedHead ->
            val packedDigests = linkedMapOf<String, String>()
            (mdocSources + sdJwtSources).forEach { source ->
                packedDigests[source.uri] = sha256Hex(source.list.packed())
            }
            publishedBaseline = PublishedBaseline(
                headDigest = sha256Hex(committedHead.compact.bytes()),
                packedDigests = packedDigests,
                outboxWatermark = pairSnapshot.outboxWatermark,
            )
        }
        target.poaLists?.publishAll(at)
    }

    private fun headMissingPublishedObjects(head: PairSnapshotHead, isFinal: Boolean): Boolean {
        if (isFinal) return false
        val rows = extractHeadListRows(head) ?: return true
        if (rows.isEmpty()) return true
        return rows.any { (_, digest) ->
            val stored = objectStore.get(digest) ?: return@any true
            sha256Hex(stored.bytes()) != digest
        }
    }

    private fun loadBaselineFromPublishedHead(head: PairSnapshotHead, headDigest: String): PublishedBaseline? {
        val rows = extractHeadListRows(head) ?: return null
        val packedDigests = linkedMapOf<String, String>()
        for ((uri, digest) in rows) {
            val stored = objectStore.get(digest) ?: return null
            val bytes = stored.bytes()
            if (sha256Hex(bytes) != digest) return null
            val segments = bytes.toString(Charsets.US_ASCII).split('.')
            if (segments.size != 3) return null
            val payload = runCatching { JSON.readTree(decodeB64(segments[1])) }.getOrNull() ?: return null
            val statusList = payload["status_list"] ?: return null
            val bits = statusList["bits"]?.asInt() ?: return null
            val lst = statusList["lst"]?.asString() ?: return null
            val values = runCatching { decodeStatusList(bits, lst) }.getOrNull() ?: return null
            packedDigests[uri] = sha256Hex(pack(bits, values))
        }
        return PublishedBaseline(headDigest, packedDigests, outboxWatermark = null)
    }

    private fun extractHeadListRows(head: PairSnapshotHead): List<Pair<String, String>>? {
        val segments = head.compact.bytes().toString(Charsets.US_ASCII).split('.')
        if (segments.size != 3) return null
        val payload = runCatching { JSON.readTree(decodeB64(segments[1])) }.getOrNull() ?: return null
        val result = mutableListOf<Pair<String, String>>()
        for (field in listOf("pid_mdoc_lists", "pid_sd_jwt_vc_lists")) {
            val rows = payload[field] ?: return null
            if (!rows.isArray) return null
            for (row in rows) {
                val uri = row["uri"]?.asString() ?: return null
                val digest = row["compact_jws_sha256"]?.asString() ?: return null
                result += uri to digest
            }
        }
        return result
    }
}

/**
 * Publishes and caches signed IETF Token Status Lists for WIA (`wia-status-signer`) and KA
 * (`ka-status-signer`) status URIs served on `GET /wia/v1/{run_id}/{list_id}` and
 * `GET /ka/v1/{run_id}/{list_id}`.
 *
 * Authoritative sources checked in order:
 * 1. Final tombstone bytes in `final_status_publication` once teardown is sealed.
 * 2. Status-service `status_list` + `status_index_allocation` rows when populated in the status DB.
 * 3. Wallet-provider database (`wp_status_index`, `wp_lifecycle_outbox`, `wp_issuance_leg`,
 *    `wp_issuance_process`/`wp_mobile_wia_status`/`wp_unit`) combined with the immutable decoy
 *    layout (from `layoutDirectory` matching `WalletStatusLayout` when configured, or persisted
 *    once in memory/status DB without colliding with assigned indices).
 */
class WalletStatusListService(
    private val profileId: String,
    private val runId: String,
    private val issuer: String,
    private val plannedTeardown: Instant?,
    signers: Collection<ProjectionSigner>,
    private val authority: TrustProjectionAuthority,
    private val objectStore: PublishedObjectStore,
    private val statusDatabase: DatabaseClient? = null,
    private val walletDatabase: DatabaseClient? = null,
    private val seal: PrivateOperationSeal,
    private val layoutDirectory: Path? = null,
) {
    private val signerByType = mapOf(
        StatusListType.WIA_CLIENT_STATUS to signers.firstOrNull { it.logicalKeyId == StatusListType.WIA_CLIENT_STATUS.logicalSigner },
        StatusListType.KA_KEY_STORAGE_STATUS to signers.firstOrNull { it.logicalKeyId == StatusListType.KA_KEY_STORAGE_STATUS.logicalSigner },
    )
    private val publisher = StatusListPublisher(
        profileId, runId, issuer,
        signers.filter { it.logicalKeyId == StatusListType.WIA_CLIENT_STATUS.logicalSigner || it.logicalKeyId == StatusListType.KA_KEY_STORAGE_STATUS.logicalSigner },
        authority, seal,
    )
    private data class CachedList(val packedSha256: String, val published: PublishedStatusList)
    private val cache = HashMap<String, CachedList>()
    private val fallbackDecoys = HashMap<String, java.util.BitSet>()
    private val random = java.security.SecureRandom()

    fun loadFinalTombstone(type: StatusListType, uri: String): ExactBytes? = statusDatabase?.sql(
        """SELECT exact_compact_jws FROM final_status_publication
           WHERE profile_id=:profile AND run_id=:run AND list_uri=:uri AND list_type=:type""",
    )?.bind("profile", profileId)?.bind("run", runId)?.bind("uri", uri)?.bind("type", type.name)
        ?.map { row, _ -> ExactBytes(row.get("exact_compact_jws", ByteArray::class.java)!!) }
        ?.one()?.block()

    fun publish(type: StatusListType, uri: String, listId: String, at: Instant): PublishedStatusList? {
        require(type == StatusListType.WIA_CLIENT_STATUS || type == StatusListType.KA_KEY_STORAGE_STATUS)
        if (signerByType[type] == null) throw StatusRefusal(RefusalCode.SIGNER_UNAVAILABLE)
        val list = loadFromStatusDatabase(type, uri)
            ?: loadFromWalletDatabase(type, uri, listId)
            ?: return null
        return signAndStore(list, uri, at)
    }

    private fun loadFromStatusDatabase(type: StatusListType, uri: String): StatusList? {
        val db = statusDatabase ?: return null
        val meta = db.sql(
            """SELECT list_id, assigned_count, allocation_frozen FROM status_list
               WHERE run_id=:run AND list_type=:type AND list_uri=:uri""",
        ).bind("run", runId).bind("type", type.name).bind("uri", uri).map { row, _ ->
            Triple(
                row.get("list_id", String::class.java)!!,
                row.get("assigned_count", Int::class.javaObjectType)!!,
                row.get("allocation_frozen", Boolean::class.javaObjectType)!!,
            )
        }.one().block() ?: return null
        val (dbListId, assignedCount, allocationFrozen) = meta
        val states = Array(STATUS_ENTRY_COUNT) { IndexState.UNUSED_ALLOCATABLE }
        val values = IntArray(STATUS_ENTRY_COUNT)
        val rows = db.sql(
            """SELECT status_index, index_state, status_value FROM status_index_allocation
               WHERE list_id=:id ORDER BY status_index""",
        ).bind("id", dbListId).map { row, _ ->
            Triple(
                row.get("status_index", Int::class.javaObjectType)!!,
                IndexState.valueOf(row.get("index_state", String::class.java)!!),
                row.get("status_value", Int::class.javaObjectType)!!,
            )
        }.all().collectList().block().orEmpty()
        if (rows.size != STATUS_ENTRY_COUNT) throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
        for ((index, state, value) in rows) {
            states[index] = state
            values[index] = value
        }
        return StatusList.restoreOneBit(dbListId, type, states, values, assignedCount, allocationFrozen)
    }

    private fun loadFromWalletDatabase(type: StatusListType, uri: String, listId: String): StatusList? {
        val db = walletDatabase ?: return null
        val kind = if (type == StatusListType.WIA_CLIENT_STATUS) "WIA" else "KA"
        val assigned = db.sql(
            "SELECT index_value FROM wp_status_index WHERE kind=:kind AND list_uri=:uri",
        ).bind("kind", kind).bind("uri", uri)
            .map { row, _ -> row.get("index_value", Int::class.javaObjectType)!! }
            .all().collectList().block().orEmpty().toSet()
        if (assigned.isEmpty() && listId != "list-1") return null
        val invalidated = linkedSetOf<Int>()
        val subjectPrefix = "${type.name}:$uri#"
        db.sql(
            """SELECT subject FROM wp_lifecycle_outbox
               WHERE row_kind IN ('STATUS_SOURCE', 'WIA_KA_CLEANUP') AND subject LIKE :prefix""",
        ).bind("prefix", "$subjectPrefix%")
            .map { row, _ -> row.get("subject", String::class.java)!! }
            .all().collectList().block().orEmpty().forEach { subject ->
                subject.removePrefix(subjectPrefix).toIntOrNull()?.takeIf { it in 0 until STATUS_ENTRY_COUNT }
                    ?.let(invalidated::add)
            }
        if (type == StatusListType.WIA_CLIENT_STATUS) {
            runCatching {
                db.sql(
                    """SELECT p.wia_status_index FROM wp_issuance_process p
                       JOIN wp_unit u ON u.unit_handle=p.unit_handle
                       WHERE p.wia_status_uri=:uri AND u.state='REVOKED'""",
                ).bind("uri", uri).map { row, _ -> row.get("wia_status_index", Int::class.javaObjectType)!! }
                    .all().collectList().block().orEmpty().forEach(invalidated::add)
            }
            runCatching {
                db.sql(
                    """SELECT m.wia_status_index FROM wp_mobile_wia_status m
                       JOIN wp_unit u ON u.unit_handle=m.unit_handle
                       WHERE m.wia_status_uri=:uri AND u.state='REVOKED'""",
                ).bind("uri", uri).map { row, _ -> row.get("wia_status_index", Int::class.javaObjectType)!! }
                    .all().collectList().block().orEmpty().forEach(invalidated::add)
            }
        } else {
            runCatching {
                db.sql(
                    """SELECT ka_status_index FROM wp_issuance_leg
                       WHERE ka_status_uri=:uri AND invalidated=true AND ka_status_index IS NOT NULL""",
                ).bind("uri", uri).map { row, _ -> row.get("ka_status_index", Int::class.javaObjectType)!! }
                    .all().collectList().block().orEmpty().forEach(invalidated::add)
            }
        }
        val decoys = resolveWalletDecoys(kind, uri, assigned + invalidated)
        val states = Array(STATUS_ENTRY_COUNT) { index ->
            when {
                decoys[index] -> IndexState.RESERVED_DECOY
                index in assigned || index in invalidated -> IndexState.ASSIGNED
                else -> IndexState.UNUSED_ALLOCATABLE
            }
        }
        val values = IntArray(STATUS_ENTRY_COUNT) { index ->
            if (decoys[index] || index in invalidated) StatusCode.INVALID.code else StatusCode.VALID.code
        }
        val assignedCount = states.count { it == IndexState.ASSIGNED }.coerceAtMost(STATUS_ROLLOVER_ASSIGNMENTS)
        return StatusList.restoreOneBit(uri, type, states, values, assignedCount, assignedCount == STATUS_ROLLOVER_ASSIGNMENTS)
    }

    @Synchronized
    private fun resolveWalletDecoys(kind: String, uri: String, excluded: Set<Int>): java.util.BitSet {
        layoutDirectory?.let { dir ->
            val digest = sha256Hex(uri.toByteArray(Charsets.UTF_8))
            val path = dir.resolve(".${kind.lowercase()}-$digest-layout")
            if (Files.isRegularFile(path)) {
                val bytes = Files.newInputStream(path).use { it.readNBytes(STATUS_ENTRY_COUNT / 8 + 1) }
                if (bytes.size == STATUS_ENTRY_COUNT / 8) {
                    val parsed = java.util.BitSet.valueOf(bytes)
                    if (parsed.cardinality() == STATUS_DECOY_COUNT && excluded.none { parsed[it] }) {
                        return parsed
                    }
                }
            }
        }
        val existing = fallbackDecoys[uri]
        if (existing != null && excluded.none { existing[it] }) return existing
        val generated = java.util.BitSet(STATUS_ENTRY_COUNT)
        StatusList.createWithDecoys(uri, StatusListType.WIA_CLIENT_STATUS, random, excluded)
            .decoySnapshot().keys.forEach(generated::set)
        fallbackDecoys[uri] = generated
        return generated
    }

    @Synchronized
    private fun signAndStore(list: StatusList, uri: String, at: Instant): PublishedStatusList {
        val packedDigest = sha256Hex(list.packed())
        val cached = cache[uri]
        if (cached != null && cached.packedSha256 == packedDigest &&
            !at.isBefore(cached.published.issuedAt) &&
            at.isBefore(cached.published.expiresAt) &&
            at.isBefore(Instant.ofEpochSecond(cached.published.issuedAt.epochSecond).plusSeconds(STATUS_TTL_SECONDS))
        ) {
            return cached.published
        }
        val baseExpiry = at.plusSeconds(STATUS_EXPIRY_SECONDS)
        val expiry = plannedTeardown?.let { minOf(baseExpiry, it) } ?: baseExpiry
        if (!expiry.isAfter(at)) throw StatusRefusal(RefusalCode.TEARDOWN_SEALED)
        val published = publisher.publish(list, uri, at, epoch = null, expiry = expiry)
        val digest = sha256Hex(published.compact.bytes())
        objectStore.putIfAbsent(digest, published.compact)
        cache[uri] = CachedList(packedDigest, published)
        return published
    }
}
