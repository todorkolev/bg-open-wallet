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
            profileId, runId, runStart, plannedTeardown, listOf(pidSigner), authority,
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
    @Volatile private var bound: Bound? = null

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

    /** Publishes the genesis head when the durable chain is still empty; a lost race converges. */
    fun publishGenesisIfAbsent(at: Instant) {
        val target = bound ?: throw StatusRefusal(RefusalCode.SIGNER_UNAVAILABLE)
        if (plannedTeardown != null && !at.isBefore(plannedTeardown)) {
            target.seal.seal()
            return
        }
        if (target.chain.currentOrNull() != null) return
        try {
            publish(at)
        } catch (failure: StatusRefusal) {
            if (failure.code != RefusalCode.SNAPSHOT_CAS_CONFLICT) throw failure
        }
    }

    override fun publish(at: Instant) {
        val target = bound ?: throw StatusRefusal(RefusalCode.SIGNER_UNAVAILABLE)
        if (plannedTeardown != null && !at.isBefore(plannedTeardown)) {
            target.seal.seal()
            throw StatusRefusal(RefusalCode.TEARDOWN_SEALED)
        }
        val effectiveMdocUris = (mdocUris + pidLists.listUris(runId, StatusListType.PID_MDOC)).distinct().sorted()
        val effectiveSdJwtUris = (sdJwtUris + pidLists.listUris(runId, StatusListType.PID_SD_JWT_VC)).distinct().sorted()
        fun sources(uris: List<String>) = uris.map { uri ->
            StatusListSource(pidLists.load(uri) ?: throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE), uri)
        }
        RepublishingPairSnapshotHeartbeat(
            target.list, target.snapshot, objectStore, target.chain, sources(effectiveMdocUris), sources(effectiveSdJwtUris),
        ).publish(at)
        target.poaLists?.publishAll(at)
    }
}
