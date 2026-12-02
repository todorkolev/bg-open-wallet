package bg.openwallet.verifier

import bg.openwallet.portal.PortalProxy
import bg.openwallet.validationservice.LocalStatus
import bg.openwallet.validationservice.PidSdJwtIssuerTrust
import bg.openwallet.validationservice.ValidationService
import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.charset.StandardCharsets.US_ASCII
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermission
import java.security.KeyFactory
import java.security.PublicKey
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.X509EncodedKeySpec
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.zip.Inflater
import kotlin.system.exitProcess

private const val DEFAULT_PID_ISSUER = "https://pid.bg-open-wallet.test"
private const val DEFAULT_PORT = 8080
private const val MAX_PROJECTION_FILE_BYTES = 9_000_000
private const val MAX_STATUS_FILE_BYTES = 524_288
private const val STATUS_ENTRY_COUNT = 16_384
private const val PID_STATUS_TYPE = "application/vnd.bg-open-wallet.demo-pid-status.v3+jws"
private const val PID_STATUS_SIGNER = "demo-pid-status"
private val RUN_ID = Regex("[A-Za-z0-9_-]{21}[AQgw]")
private val BEARER = Regex("[A-Za-z0-9_-]{32,256}")
private val PID_STATUS_LIST = Regex(
    "https://status\\.bg-open-wallet\\.test/(pid-sd-jwt|pid-mdoc)/v1/([A-Za-z0-9_-]{22})/list-[1-9][0-9]*",
)

/** A typed startup refusal. Its message names the offending variable and never echoes its value. */
class VerifierLaunchException(message: String) : IllegalArgumentException(message)

/** Environment-derived verifier composition. Secret values are never part of [toString]. */
class VerifierLauncherConfig internal constructor(
    val runId: String,
    val bindAddress: InetSocketAddress,
    internal val backendToken: String,
    val rpAccessCredential: Path,
    val pidRootCertificate: Path,
    val pidIssuer: String,
    val pidIssuerSpkis: List<Path>,
    val rpProjectionSigner: Path,
    val rpProjectionProfile: String,
    val rpProjectionPath: Path,
    val pidStatusSigner: Path,
    val pidStatusPath: Path,
    val pidStatusMaxLifetimeSeconds: Long,
    val trustedProxyCidrs: List<String>,
    val portalUseCases: Set<String>,
    val portalStateDirectory: Path?,
    val maxConcurrentRequests: Int,
) {
    override fun toString(): String = "VerifierLauncherConfig(runId=$runId, bind=$bindAddress)"

    companion object {
        fun fromEnvironment(environment: Map<String, String>): VerifierLauncherConfig {
            val env = LaunchEnvironment(environment)
            val runId = env.required("BGOW_RUN_ID").also { if (!RUN_ID.matches(it)) env.invalid("BGOW_RUN_ID") }
            val host = env.optional("BGOW_VERIFIER_HOST") ?: "127.0.0.1"
            val address = try {
                InetAddress.ofLiteral(host)
            } catch (_: IllegalArgumentException) {
                env.invalid("BGOW_VERIFIER_HOST")
            }
            // The verifier listener is loopback-only: TLS terminates at the co-located ingress.
            if (!address.isLoopbackAddress) env.invalid("BGOW_VERIFIER_HOST")
            val port = env.integer("BGOW_VERIFIER_PORT", DEFAULT_PORT, 0..65_535)
            val token = env.required("BGOW_VERIFIER_BACKEND_TOKEN")
            if (!BEARER.matches(token)) env.invalid("BGOW_VERIFIER_BACKEND_TOKEN")
            val accessCredential = env.file("BGOW_VERIFIER_RP_ACCESS_P12")
            requireOwnerOnly(accessCredential, "BGOW_VERIFIER_RP_ACCESS_P12")
            val issuer = env.optional("BGOW_VERIFIER_PID_ISSUER") ?: DEFAULT_PID_ISSUER
            if (!issuer.matches(Regex("https://[a-z0-9.-]+(/[A-Za-z0-9._~/-]*)?"))) env.invalid("BGOW_VERIFIER_PID_ISSUER")
            val issuerSpkis = env.required("BGOW_VERIFIER_PID_ISSUER_SPKI_FILES").split(',').map(String::trim)
                .also { if (it.isEmpty() || it.any(String::isEmpty)) env.invalid("BGOW_VERIFIER_PID_ISSUER_SPKI_FILES") }
                .map { env.existingFile(it, "BGOW_VERIFIER_PID_ISSUER_SPKI_FILES") }
            val profile = env.optional("BGOW_VERIFIER_RP_PROJECTION_PROFILE") ?: "onboarding-synthetic-v1"
            if (profile !in setOf("onboarding-synthetic-v1", "synthetic-full-v1")) env.invalid("BGOW_VERIFIER_RP_PROJECTION_PROFILE")
            val proxySetting = "BGOW_VERIFIER_TRUSTED_PROXY_CIDRS"
            val proxies = env.optional(proxySetting)?.split(',')?.map(String::trim).orEmpty()
            if (proxySetting in environment && (proxies.isEmpty() || proxies.any(String::isEmpty))) env.invalid(proxySetting)
            try {
                PortalProxy(proxies)
            } catch (_: Exception) {
                env.invalid(proxySetting)
            }
            val useCases = env.optional("BGOW_VERIFIER_PORTAL_USE_CASES")
                ?.split(',')?.map(String::trim)?.filter(String::isNotEmpty)?.toSet()
                ?: setOf("RP-SYN-EGOV-LOGIN")
            if (useCases.isEmpty() || !PORTAL_USE_CASE_IDS.containsAll(useCases)) env.invalid("BGOW_VERIFIER_PORTAL_USE_CASES")
            val stateDirectory = env.optional("BGOW_VERIFIER_PORTAL_STATE_DIR")?.let { env.directory(it, "BGOW_VERIFIER_PORTAL_STATE_DIR") }
            return VerifierLauncherConfig(
                runId = runId,
                bindAddress = InetSocketAddress(address, port),
                backendToken = token,
                rpAccessCredential = accessCredential,
                pidRootCertificate = env.file("BGOW_VERIFIER_PID_ROOT_CERT_DER"),
                pidIssuer = issuer,
                pidIssuerSpkis = issuerSpkis,
                rpProjectionSigner = env.file("BGOW_VERIFIER_RP_PROJECTION_SIGNER_SPKI"),
                rpProjectionProfile = profile,
                rpProjectionPath = env.file("BGOW_VERIFIER_RP_PROJECTION_PATH"),
                pidStatusSigner = env.file("BGOW_VERIFIER_PID_STATUS_SIGNER_SPKI"),
                pidStatusPath = env.path("BGOW_VERIFIER_PID_STATUS_PATH"),
                pidStatusMaxLifetimeSeconds = env.integer("BGOW_VERIFIER_PID_STATUS_MAX_LIFETIME_SECONDS", 10, 1..86_400).toLong(),
                trustedProxyCidrs = proxies,
                portalUseCases = useCases,
                portalStateDirectory = stateDirectory,
                maxConcurrentRequests = env.integer("BGOW_VERIFIER_MAX_CONCURRENT_REQUESTS",
                    VerifierHttpServer.DEFAULT_MAX_CONCURRENT_REQUESTS, 1..1_024),
            )
        }

        private fun requireOwnerOnly(path: Path, name: String) {
            val permissions = try {
                Files.getPosixFilePermissions(path)
            } catch (_: UnsupportedOperationException) {
                return
            }
            val shared = setOf(
                PosixFilePermission.GROUP_READ, PosixFilePermission.GROUP_WRITE, PosixFilePermission.GROUP_EXECUTE,
                PosixFilePermission.OTHERS_READ, PosixFilePermission.OTHERS_WRITE, PosixFilePermission.OTHERS_EXECUTE,
            )
            if (permissions.any(shared::contains)) throw VerifierLaunchException("$name must not be group or world accessible")
        }
    }
}

internal class LaunchEnvironment(private val environment: Map<String, String>) {
    fun optional(name: String): String? = environment[name]?.trim()?.takeIf(String::isNotEmpty)
    fun required(name: String): String = optional(name) ?: throw VerifierLaunchException("required environment variable is missing: $name")
    fun invalid(name: String): Nothing = throw VerifierLaunchException("invalid environment variable: $name")

    fun integer(name: String, default: Int, range: IntRange): Int {
        val raw = optional(name) ?: return default
        val value = raw.toIntOrNull() ?: invalid(name)
        if (value !in range) invalid(name)
        return value
    }

    fun path(name: String): Path {
        val path = try { Path.of(required(name)) } catch (_: java.nio.file.InvalidPathException) { invalid(name) }
        if (!path.isAbsolute) invalid(name)
        return path.normalize()
    }

    fun file(name: String): Path = existingFile(required(name), name)

    fun existingFile(raw: String, name: String): Path {
        val path = try { Path.of(raw) } catch (_: java.nio.file.InvalidPathException) { invalid(name) }
        if (!path.isAbsolute || !Files.isRegularFile(path) || !Files.isReadable(path)) invalid(name)
        return path.normalize()
    }

    fun directory(raw: String, name: String): Path {
        val path = try { Path.of(raw) } catch (_: java.nio.file.InvalidPathException) { invalid(name) }
        if (!path.isAbsolute || !Files.isDirectory(path)) invalid(name)
        return path.normalize()
    }
}

/**
 * Runnable SVC-VERIFIER composition: the run's RP access credential, the pinned PID trust root and issuer
 * signers, the signed RP registry projection and the signed local PID status projection.
 */
class VerifierLauncher internal constructor(
    config: VerifierLauncherConfig,
    clock: Clock,
    refreshPeriod: Duration,
) : AutoCloseable {
    constructor(config: VerifierLauncherConfig) : this(config, Clock.systemUTC(), Duration.ofSeconds(1))

    private val registry: RefreshingRpRegistryProjection
    private val backend: PresentationBackend
    private val server: VerifierHttpServer

    init {
        val credentials = launchStep("BGOW_VERIFIER_RP_ACCESS_P12") { loadSyntheticPidRpAccess(config.rpAccessCredential) }
        val root = launchStep("BGOW_VERIFIER_PID_ROOT_CERT_DER") {
            Files.newInputStream(config.pidRootCertificate).use {
                CertificateFactory.getInstance("X.509").generateCertificate(it) as X509Certificate
            }
        }
        val issuerSigners = launchStep("BGOW_VERIFIER_PID_ISSUER_SPKI_FILES") {
            config.pidIssuerSpkis.map { publicKey(Files.readAllBytes(it)).encoded }
        }
        val projectionSigner = launchStep("BGOW_VERIFIER_RP_PROJECTION_SIGNER_SPKI") {
            requireP256(publicKey(Files.readAllBytes(config.rpProjectionSigner)))
        }
        val statusSigner = launchStep("BGOW_VERIFIER_PID_STATUS_SIGNER_SPKI") {
            requireP256(publicKey(Files.readAllBytes(config.pidStatusSigner)))
        }
        val builder = launchStep("BGOW_VERIFIER_RP_ACCESS_P12") {
            OnlineRequestBuilder(clock, SystemEntropy(), credentials, sha256(root.publicKey.encoded).copyOf(20))
        }
        registry = RefreshingRpRegistryProjection(
            SignedRpRegistryProjection(config.runId, clock, projectionSigner, config.rpProjectionProfile),
            config.rpProjectionPath, refreshPeriod,
        )
        try {
            val validation = ValidationService(PidSdJwtIssuerTrust(config.pidIssuer, issuerSigners))
            val status = SignedPidStatusProjection(config.runId, statusSigner, config.pidStatusPath,
                config.pidStatusMaxLifetimeSeconds)
            backend = launchStep("BGOW_VERIFIER_PORTAL_STATE_DIR") {
                PresentationBackend(config.runId, clock, builder, registry,
                    ValidatedPidPresentation(clock, root.encoded, status, validation),
                    stateDirectory = config.portalStateDirectory)
            }
            try {
                server = VerifierHttpServer(config.bindAddress, backend, config.backendToken, config.trustedProxyCidrs,
                    config.portalUseCases, config.maxConcurrentRequests)
            } catch (failure: Throwable) {
                runCatching { backend.close() }
                throw failure
            }
        } catch (failure: Throwable) {
            registry.close()
            throw failure
        }
    }

    val port: Int get() = server.port

    fun start(): VerifierLauncher = apply { server.start() }

    override fun close() {
        try {
            server.close()
        } finally {
            try { backend.close() } finally { registry.close() }
        }
    }
}

private fun publicKey(spki: ByteArray): PublicKey = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spki))

private fun <T> launchStep(name: String, action: () -> T): T = try {
    action()
} catch (failure: VerifierLaunchException) {
    throw failure
} catch (_: Exception) {
    throw VerifierLaunchException("unusable configured input: $name")
}

/**
 * Reads the run's published RP registry projection chain (a JSON array of compact JWS) and accepts only
 * successors of the locally accepted head. The first load must succeed; a later unreadable or forked
 * publication makes every binding unavailable until a valid successor appears.
 */
internal class RefreshingRpRegistryProjection(
    private val delegate: SignedRpRegistryProjection,
    private val path: Path,
    period: Duration,
) : RpRegistryProjection, AutoCloseable {
    private val executor = Executors.newSingleThreadScheduledExecutor { task ->
        Thread.ofPlatform().daemon().name("verifier-rp-projection-refresh").unstarted(task)
    }
    private var accepted = emptyList<String>()
    @Volatile private var available = false

    init {
        try {
            refreshOrThrow()
        } catch (_: Exception) {
            executor.shutdownNow()
            throw VerifierLaunchException("unusable configured input: BGOW_VERIFIER_RP_PROJECTION_PATH")
        }
        executor.scheduleWithFixedDelay(::refresh, period.toMillis(), period.toMillis(), TimeUnit.MILLISECONDS)
    }

    private fun refresh() {
        try {
            refreshOrThrow()
        } catch (_: Exception) {
            available = false
        }
    }

    @Synchronized
    private fun refreshOrThrow() {
        val bytes = Files.newInputStream(path).use { it.readNBytes(MAX_PROJECTION_FILE_BYTES + 1) }
        require(bytes.size <= MAX_PROJECTION_FILE_BYTES)
        val chain = (StrictJson.value(bytes) as? List<*> ?: error("projection publication must be an array"))
            .map { it as? String ?: error("projection publication entries must be compact JWS strings") }
        require(chain.size in 1..1_025)
        require(chain.size >= accepted.size && chain.take(accepted.size) == accepted)
        if (chain.size > accepted.size) {
            delegate.accept(chain.drop(accepted.size).map { it.toByteArray(US_ASCII) })
            accepted = chain
        }
        available = true
    }

    override fun registeredBinding(runId: String, rpId: String): ProjectionBinding? =
        if (available) delegate.registeredBinding(runId, rpId) else null

    override fun close() { executor.shutdownNow() }
}

/**
 * Resolves PID status entries from the run's signed local status projection. Every lookup re-reads and
 * re-verifies the projection; any defect, rollback, staleness or unknown list resolves to UNKNOWN.
 */
internal class SignedPidStatusProjection(
    private val runId: String,
    private val key: PublicKey,
    private val path: Path,
    private val maxLifetimeSeconds: Long,
) : PidStatusProjection {
    private val header = mapOf("alg" to "ES256", "kid" to "$PID_STATUS_SIGNER.${b64Url(sha256(key.encoded))}",
        "typ" to PID_STATUS_TYPE)
    private var lastIssuedAt = Long.MIN_VALUE
    private var lastDigest: String? = null

    init { requireP256(key); require(maxLifetimeSeconds > 0) }

    @Synchronized
    override fun resolve(listUri: String, index: Int, now: Instant): LocalStatus {
        val match = PID_STATUS_LIST.matchEntire(listUri) ?: return LocalStatus.UNKNOWN
        if (index !in 0 until STATUS_ENTRY_COUNT || match.groupValues[2] != runId) return LocalStatus.UNKNOWN
        return try {
            val bytes = Files.newInputStream(path).use { it.readNBytes(MAX_STATUS_FILE_BYTES + 1) }
            require(bytes.size <= MAX_STATUS_FILE_BYTES)
            val parts = bytes.toString(US_ASCII).split('.')
            require(parts.size == 3 && StrictJson.objectValue(decode(parts[0])) == header)
            val signature = decode(parts[2])
            require(signature.size == 64 && Signature.getInstance("SHA256withECDSAinP1363Format").run {
                initVerify(key)
                update("${parts[0]}.${parts[1]}".toByteArray(US_ASCII))
                verify(signature)
            })
            val claims = StrictJson.objectValue(decode(parts[1]))
            require(claims.keys == setOf("run_id", "iat", "exp", "lists") && claims["run_id"] == runId)
            val issuedAt = claims["iat"] as? Long ?: error("iat")
            val expiresAt = claims["exp"] as? Long ?: error("exp")
            require(issuedAt in lastIssuedAt..now.epochSecond && expiresAt > now.epochSecond &&
                expiresAt - issuedAt in 1..maxLifetimeSeconds)
            val digest = sha256Hex(bytes)
            require(issuedAt != lastIssuedAt || digest == lastDigest)
            lastIssuedAt = issuedAt
            lastDigest = digest
            val list = (claims["lists"] as? Map<*, *> ?: error("lists"))[listUri] as? Map<*, *> ?: return LocalStatus.UNKNOWN
            require(list.keys == setOf("bits", "lst") && list["bits"] == 2L)
            when (decodeTwoBitStatusList(list["lst"] as? String ?: error("lst"))[index]) {
                0 -> LocalStatus.VALID
                1 -> LocalStatus.INVALID
                2 -> LocalStatus.SUSPENDED
                else -> LocalStatus.UNKNOWN
            }
        } catch (_: Exception) {
            LocalStatus.UNKNOWN
        }
    }

    private fun decode(value: String): ByteArray = Base64.getUrlDecoder().decode(value).also { require(b64Url(it) == value) }

    private fun decodeTwoBitStatusList(encoded: String): IntArray {
        val compressed = decode(encoded)
        val expected = STATUS_ENTRY_COUNT * 2 / 8
        val inflater = Inflater(false)
        try {
            inflater.setInput(compressed)
            val packed = ByteArrayOutputStream(expected)
            val buffer = ByteArray(4_096)
            while (!inflater.finished()) {
                val read = inflater.inflate(buffer)
                if (read == 0 && (inflater.needsInput() || inflater.needsDictionary())) break
                packed.write(buffer, 0, read)
                require(packed.size() <= expected)
            }
            require(inflater.finished() && inflater.remaining == 0 && packed.size() == expected)
            val bytes = packed.toByteArray()
            return IntArray(STATUS_ENTRY_COUNT) { entry ->
                val bit = entry * 2
                (bytes[bit / 8].toInt() ushr (bit % 8)) and 0x3
            }.also { values -> require(values.none { it == 3 }) }
        } finally {
            inflater.end()
        }
    }
}

fun main() {
    val launcher = try {
        VerifierLauncher(VerifierLauncherConfig.fromEnvironment(System.getenv())).start()
    } catch (failure: VerifierLaunchException) {
        System.err.println("svc-verifier: startup refused: ${failure.message}")
        exitProcess(2)
    } catch (failure: Exception) {
        System.err.println("svc-verifier: startup failed: ${failure.javaClass.simpleName}")
        exitProcess(1)
    }
    val stopped = CountDownLatch(1)
    Runtime.getRuntime().addShutdownHook(Thread {
        try { launcher.close() } finally { stopped.countDown() }
    })
    println("svc-verifier: listening on loopback port ${launcher.port}")
    stopped.await()
}
