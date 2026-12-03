package bg.openwallet.services.catalogue

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.file.Files
import java.nio.file.InvalidPathException
import java.nio.file.Path
import java.security.KeyFactory
import java.security.interfaces.ECPublicKey
import java.security.spec.X509EncodedKeySpec
import java.time.Clock
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.Semaphore
import kotlin.system.exitProcess

private const val DEFAULT_LAUNCH_PORT = 8080
private const val LAUNCH_EXCHANGE_SECONDS = "30"

/** A typed startup refusal. Its message names the offending variable and never echoes its value. */
class LaunchConfigurationException(message: String) : IllegalArgumentException(message)

/** Strict reader over the process environment shared by the catalogue-family launchers. */
class LaunchEnvironment(private val environment: Map<String, String>) {
    fun optional(name: String): String? = environment[name]?.trim()?.takeIf(String::isNotEmpty)
    fun required(name: String): String = optional(name)
        ?: throw LaunchConfigurationException("required environment variable is missing: $name")
    fun invalid(name: String): Nothing = throw LaunchConfigurationException("invalid environment variable: $name")

    fun long(name: String, default: Long, range: LongRange): Long {
        val value = (optional(name) ?: return default).toLongOrNull() ?: invalid(name)
        if (value !in range) invalid(name)
        return value
    }

    fun list(name: String): List<String> = required(name).split(',').map(String::trim)
        .also { values -> if (values.any(String::isEmpty)) invalid(name) }

    fun flag(name: String): Boolean = when (optional(name)) {
        null, "false" -> false
        "true" -> true
        else -> invalid(name)
    }

    /**
     * Literal IP address and port; the default bind address is loopback. These plain-HTTP listeners refuse any
     * other address unless [allowNonLoopbackName] is `true`, i.e. an authenticated ingress terminates TLS in front.
     */
    fun bindAddress(
        hostName: String, portName: String, allowNonLoopbackName: String, defaultPort: Int = DEFAULT_LAUNCH_PORT,
    ): InetSocketAddress {
        val address = try {
            InetAddress.ofLiteral(optional(hostName) ?: "127.0.0.1")
        } catch (_: IllegalArgumentException) {
            invalid(hostName)
        }
        if (!flag(allowNonLoopbackName) && !address.isLoopbackAddress) {
            throw LaunchConfigurationException("non-loopback bind requires $allowNonLoopbackName=true: $hostName")
        }
        return InetSocketAddress(address, long(portName, defaultPort.toLong(), 0L..65_535L).toInt())
    }

    fun directory(name: String): Path {
        val path = try { Path.of(required(name)) } catch (_: InvalidPathException) { invalid(name) }
        if (!path.isAbsolute || !Files.isDirectory(path)) invalid(name)
        return path.normalize()
    }

    /** Base64 (standard alphabet) X.509 SubjectPublicKeyInfo of a P-256 key. */
    fun p256PublicKey(name: String): ECPublicKey = try {
        val key = KeyFactory.getInstance("EC")
            .generatePublic(X509EncodedKeySpec(Base64.getDecoder().decode(required(name)))) as ECPublicKey
        check(key.params.curve.field.fieldSize == 256)
        key
    } catch (failure: LaunchConfigurationException) {
        throw failure
    } catch (_: Exception) {
        invalid(name)
    }
}

/** Builds the pinned release-manifest verifier from `BGOW_RUN_ID` and the `BGOW_CATALOGUE_*` trust inputs. */
fun catalogueVerifierFromEnvironment(environment: Map<String, String>): CatalogueVerifier {
    val env = LaunchEnvironment(environment)
    val runId = env.required("BGOW_RUN_ID").also { if (!opaqueId.matches(it)) env.invalid("BGOW_RUN_ID") }
    val releaseKey = env.p256PublicKey("BGOW_CATALOGUE_RELEASE_SIGNER_SPKI")
    val rulebooks = env.list("BGOW_CATALOGUE_RULEBOOKS").toSet()
    val pins = env.list("BGOW_CATALOGUE_STANDARD_PINS").toSet()
    if (!pins.all(hexDigest::matches)) env.invalid("BGOW_CATALOGUE_STANDARD_PINS")
    val keyId = "release-manifest-signer.${urlEncoder.encodeToString(
        java.security.MessageDigest.getInstance("SHA-256").digest(releaseKey.encoded))}"
    return CatalogueVerifier(runId, keyId, releaseKey, rulebooks, pins)
}

/**
 * Bounds how long one connection may take to send its request and to accept its response. The JDK server reads
 * these properties once, so every `main()` sets them before its first `HttpServer.create`.
 */
fun configureHttpServerTimeouts() {
    listOf("sun.net.httpserver.maxReqTime", "sun.net.httpserver.maxRspTime").forEach { name ->
        if (System.getProperty(name) == null) System.setProperty(name, LAUNCH_EXCHANGE_SECONDS)
    }
}

/** Requests one launcher handles at a time; further requests are refused with 503. */
const val LAUNCH_MAX_CONCURRENT_REQUESTS = 64

class CatalogueLauncherConfig internal constructor(
    val bindAddress: InetSocketAddress,
    val stateDirectory: Path,
    val minimumVersion: Long,
    internal val verifier: CatalogueVerifier,
) {
    override fun toString(): String = "CatalogueLauncherConfig(bind=$bindAddress, minimumVersion=$minimumVersion)"

    companion object {
        fun fromEnvironment(environment: Map<String, String>): CatalogueLauncherConfig {
            val env = LaunchEnvironment(environment)
            val primary = "BGOW_CATALOGUE_ALLOW_NON_LOOPBACK"
            val legacy = "BGOW_CATALOG_ALLOW_NON_LOOPBACK"
            val override = if (legacy in environment && primary !in environment) legacy else primary
            return CatalogueLauncherConfig(
                bindAddress = env.bindAddress("BGOW_CATALOGUE_HOST", "BGOW_CATALOGUE_PORT", override),
                stateDirectory = env.directory("BGOW_CATALOGUE_STATE_DIR"),
                minimumVersion = env.long("BGOW_CATALOGUE_MINIMUM_VERSION", 1, 1L..Long.MAX_VALUE),
                verifier = catalogueVerifierFromEnvironment(environment),
            )
        }
    }
}

/**
 * Read-only SVC-CATALOG listener over the shared append-only publication volume. Overlay publication stays
 * with the four-eyes ingestion path and is not exposed here. `GET /health` is liveness; `GET /ready` succeeds
 * only while the current publication verifies and is in effect.
 */
class CatalogueLauncher internal constructor(
    config: CatalogueLauncherConfig,
    clock: Clock,
    maxConcurrentRequests: Int = LAUNCH_MAX_CONCURRENT_REQUESTS,
) : AutoCloseable {
    constructor(config: CatalogueLauncherConfig) : this(config, Clock.systemUTC())

    private val publication = CataloguePublication(config.stateDirectory, config.verifier,
        FourEyes("catalogue-read-only", emptyList()), clock, config.minimumVersion)
    internal val permits = Semaphore(maxConcurrentRequests)
    private val executor = Executors.newVirtualThreadPerTaskExecutor()
    private val server = HttpServer.create(config.bindAddress, 64)

    init {
        val reads = CatalogueReadApi(publication)
        server.executor = executor
        server.createContext("/") { exchange ->
            exchange.use {
                if (!permits.tryAcquire()) return@use respond(exchange, 503, """{"error":"BACKEND_UNAVAILABLE"}""")
                try {
                    val path = exchange.requestURI.rawPath
                    when {
                        path.startsWith("/snapshots/") || path.startsWith("/catalogue/v1/releases/") -> reads.handle(exchange)
                        path == "/health" || path == "/ready" -> probe(exchange, path == "/ready")
                        else -> respond(exchange, 404, """{"error":"ROUTE_NOT_FOUND"}""")
                    }
                } finally {
                    permits.release()
                }
            }
        }
    }

    val port: Int get() = server.address.port

    fun start(): CatalogueLauncher = apply { server.start() }

    override fun close() {
        server.stop(0)
        executor.shutdownNow()
    }

    private fun probe(exchange: HttpExchange, readiness: Boolean) {
        if (exchange.requestMethod != "GET") {
            exchange.responseHeaders.set("Allow", "GET")
            return respond(exchange, 405, """{"error":"METHOD_NOT_ALLOWED"}""")
        }
        if (exchange.requestURI.rawQuery != null) return respond(exchange, 400, """{"error":"MALFORMED_INPUT_REJECTED"}""")
        if (!readiness) return respond(exchange, 200, """{"status":"UP"}""")
        try {
            publication.read()
            respond(exchange, 200, """{"status":"READY"}""")
        } catch (failure: CatalogueRefusal) {
            respond(exchange, 503, """{"status":"NOT_READY","reason":"${failure.reason.name}"}""")
        } catch (_: Exception) {
            respond(exchange, 503, """{"status":"NOT_READY","reason":"CATALOGUE_STORE_UNAVAILABLE"}""")
        }
    }

    private fun respond(exchange: HttpExchange, status: Int, body: String) {
        val bytes = body.toByteArray(Charsets.US_ASCII)
        exchange.responseHeaders.set("Content-Type", "application/json")
        exchange.responseHeaders.set("Cache-Control", "no-store")
        exchange.responseHeaders.set("X-Content-Type-Options", "nosniff")
        exchange.sendResponseHeaders(status, bytes.size.toLong())
        exchange.responseBody.write(bytes)
    }
}

fun main() {
    configureHttpServerTimeouts()
    val launcher = try {
        CatalogueLauncher(CatalogueLauncherConfig.fromEnvironment(System.getenv())).start()
    } catch (failure: LaunchConfigurationException) {
        System.err.println("svc-catalog: startup refused: ${failure.message}")
        exitProcess(2)
    } catch (failure: Exception) {
        System.err.println("svc-catalog: startup failed: ${failure.javaClass.simpleName}")
        exitProcess(1)
    }
    val stopped = CountDownLatch(1)
    Runtime.getRuntime().addShutdownHook(Thread {
        try { launcher.close() } finally { stopped.countDown() }
    })
    println("svc-catalog: listening on port ${launcher.port}")
    stopped.await()
}
