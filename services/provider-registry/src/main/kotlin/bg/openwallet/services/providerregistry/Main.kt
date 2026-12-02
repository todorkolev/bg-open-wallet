package bg.openwallet.services.providerregistry

import bg.openwallet.services.catalogue.ApprovalPrincipal
import bg.openwallet.services.catalogue.ApprovalRole
import bg.openwallet.services.catalogue.CatalogueCache
import bg.openwallet.services.catalogue.CataloguePublication
import bg.openwallet.services.catalogue.CatalogueReason
import bg.openwallet.services.catalogue.CatalogueRefusal
import bg.openwallet.services.catalogue.CatalogueVerifier
import bg.openwallet.services.catalogue.DetachedApproval
import bg.openwallet.services.catalogue.FourEyes
import bg.openwallet.services.catalogue.LAUNCH_MAX_CONCURRENT_REQUESTS
import bg.openwallet.services.catalogue.LaunchConfigurationException
import bg.openwallet.services.catalogue.LaunchEnvironment
import bg.openwallet.services.catalogue.ProviderProjection
import bg.openwallet.services.catalogue.ProviderRole
import bg.openwallet.services.catalogue.catalogueVerifierFromEnvironment
import bg.openwallet.services.catalogue.configureHttpServerTimeouts
import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import java.io.InputStream
import java.net.InetSocketAddress
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.interfaces.ECPublicKey
import java.security.spec.X509EncodedKeySpec
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.format.DateTimeParseException
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.FutureTask
import java.util.concurrent.Semaphore
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import kotlin.system.exitProcess
import tools.jackson.core.JacksonException
import tools.jackson.core.StreamReadFeature
import tools.jackson.core.json.JsonFactory
import tools.jackson.databind.DeserializationFeature
import tools.jackson.databind.json.JsonMapper
import tools.jackson.databind.node.ObjectNode

private const val MAX_CATALOGUE_BYTES = 2_500_000
private const val MAX_ADMISSION_BYTES = 16_384
private val CATALOGUE_REFRESH_DEADLINE: Duration = Duration.ofSeconds(15)
private val BEARER = Regex("[A-Za-z0-9_-]{32,256}")
private val PROVIDER_PATH = Regex("/v1/providers/([A-Za-z0-9_-]{22})")
private val LIFECYCLE_QUERY = Regex("after=(0|[1-9][0-9]{0,8})&limit=([1-9][0-9]?|100)")

/** Environment-derived SVC-PREG composition. Secret values are never part of [toString]. */
class ProviderRegistryLauncherConfig internal constructor(
    val bindAddress: InetSocketAddress,
    val catalogueSnapshotUri: URI,
    val catalogueMinimumVersion: Long,
    val refreshPeriod: Duration,
    val teardown: Instant,
    val catalogueWorkload: String,
    internal val consumerToken: String,
    internal val adminToken: String?,
    val approvalScope: String,
    internal val approvalPrincipals: List<ApprovalPrincipal>,
    internal val verifier: CatalogueVerifier,
) {
    override fun toString(): String =
        "ProviderRegistryLauncherConfig(bind=$bindAddress, catalogue=$catalogueSnapshotUri, workload=$catalogueWorkload)"

    companion object {
        fun fromEnvironment(environment: Map<String, String>): ProviderRegistryLauncherConfig {
            val env = LaunchEnvironment(environment)
            val snapshot = try {
                URI(env.required("BGOW_PREG_CATALOGUE_SNAPSHOT_URL"))
            } catch (_: java.net.URISyntaxException) {
                env.invalid("BGOW_PREG_CATALOGUE_SNAPSHOT_URL")
            }
            val loopbackHttp = snapshot.scheme == "http" && snapshot.host in setOf("127.0.0.1", "[::1]", "localhost")
            if (snapshot.rawUserInfo != null || snapshot.rawQuery != null || snapshot.rawFragment != null ||
                snapshot.host == null || !(snapshot.scheme == "https" || loopbackHttp) ||
                snapshot.rawPath?.startsWith("/snapshots/") != true) env.invalid("BGOW_PREG_CATALOGUE_SNAPSHOT_URL")
            val teardown = try {
                Instant.parse(env.required("BGOW_PLANNED_TEARDOWN"))
            } catch (_: DateTimeParseException) {
                env.invalid("BGOW_PLANNED_TEARDOWN")
            }
            val workload = env.required("BGOW_PREG_CATALOGUE_WORKLOAD")
            if (!workload.matches(Regex("spiffe://[a-z0-9.-]+(/[A-Za-z0-9._-]+)+"))) env.invalid("BGOW_PREG_CATALOGUE_WORKLOAD")
            val token = env.required("BGOW_PREG_CONSUMER_TOKEN")
            if (!BEARER.matches(token)) env.invalid("BGOW_PREG_CONSUMER_TOKEN")
            val adminToken = env.optional("BGOW_PREG_ADMIN_TOKEN")
            if (adminToken != null && (!BEARER.matches(adminToken) || adminToken == token)) env.invalid("BGOW_PREG_ADMIN_TOKEN")
            val scope = env.optional("BGOW_PREG_APPROVAL_SCOPE") ?: "REGISTRAR"
            if (!scope.matches(Regex("[A-Za-z0-9_-]{1,96}"))) env.invalid("BGOW_PREG_APPROVAL_SCOPE")
            val principals = env.optional("BGOW_PREG_APPROVAL_PRINCIPALS")?.let { approvalPrincipals(env, scope) }.orEmpty()
            try {
                FourEyes(scope, principals)
            } catch (_: IllegalArgumentException) {
                env.invalid("BGOW_PREG_APPROVAL_PRINCIPALS")
            }
            return ProviderRegistryLauncherConfig(
                bindAddress = env.bindAddress("BGOW_PREG_HOST", "BGOW_PREG_PORT", "BGOW_PREG_ALLOW_NON_LOOPBACK"),
                catalogueSnapshotUri = snapshot,
                catalogueMinimumVersion = env.long("BGOW_PREG_CATALOGUE_MINIMUM_VERSION", 1, 1L..Long.MAX_VALUE),
                refreshPeriod = Duration.ofSeconds(env.long("BGOW_PREG_CATALOGUE_REFRESH_SECONDS", 30, 1L..3_600L)),
                teardown = teardown,
                catalogueWorkload = workload,
                consumerToken = token,
                adminToken = adminToken,
                approvalScope = scope,
                approvalPrincipals = principals,
                verifier = catalogueVerifierFromEnvironment(environment),
            )
        }

        /** `id:MAKER|CHECKER:base64-spki` entries for the registrar four-eyes principals. */
        private fun approvalPrincipals(env: LaunchEnvironment, scope: String): List<ApprovalPrincipal> =
            env.list("BGOW_PREG_APPROVAL_PRINCIPALS").map { entry ->
                val parts = entry.split(':')
                if (parts.size != 3) env.invalid("BGOW_PREG_APPROVAL_PRINCIPALS")
                val role = ApprovalRole.entries.singleOrNull { it.name == parts[1] } ?: env.invalid("BGOW_PREG_APPROVAL_PRINCIPALS")
                val key = try {
                    KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(Base64.getDecoder().decode(parts[2]))) as ECPublicKey
                } catch (_: Exception) {
                    env.invalid("BGOW_PREG_APPROVAL_PRINCIPALS")
                }
                ApprovalPrincipal(parts[0], scope, role, key)
            }
    }
}

/**
 * Runnable SVC-PREG listener: `GET /health`, `GET /ready` (the verified catalogue policy projection is loaded and
 * current within the run) and the workload-authenticated CTR-040 provider projection and lifecycle feed. Standalone
 * admission is `POST /v1/providers`, present only when `BGOW_PREG_ADMIN_TOKEN` is configured. That token admits the
 * caller to the route and nothing more: every command still needs its detached four-eyes approval signatures.
 */
class ProviderRegistryLauncher internal constructor(
    private val config: ProviderRegistryLauncherConfig,
    private val clock: Clock,
    private val refreshDeadline: Duration = CATALOGUE_REFRESH_DEADLINE,
    maxConcurrentRequests: Int = LAUNCH_MAX_CONCURRENT_REQUESTS,
) : AutoCloseable {
    constructor(config: ProviderRegistryLauncherConfig) : this(config, Clock.systemUTC())

    private val catalogue = CatalogueCache(config.verifier, clock, config.catalogueMinimumVersion)
    val registry: ProviderRegistry = try {
        ProviderRegistry(catalogue, FourEyes(config.approvalScope, config.approvalPrincipals), clock, config.teardown,
            config.catalogueWorkload)
    } catch (_: IllegalArgumentException) {
        throw LaunchConfigurationException("invalid environment variable: BGOW_PLANNED_TEARDOWN")
    }
    private val bearer = "Bearer ${config.consumerToken}".toByteArray(Charsets.US_ASCII)
    private val adminBearer = config.adminToken?.let { "Bearer $it".toByteArray(Charsets.US_ASCII) }
    internal val permits = Semaphore(maxConcurrentRequests)
    private val client = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER)
        .connectTimeout(Duration.ofSeconds(5)).build()
    private val refresher = Executors.newSingleThreadScheduledExecutor { task ->
        Thread.ofPlatform().daemon().name("preg-catalogue-refresh").unstarted(task)
    }
    private val executor = Executors.newVirtualThreadPerTaskExecutor()
    private val server = HttpServer.create(config.bindAddress, 64)
    @Volatile private var loaded = false

    init {
        if (!clock.instant().isBefore(config.teardown)) {
            close()
            throw LaunchConfigurationException("invalid environment variable: BGOW_PLANNED_TEARDOWN")
        }
        server.executor = executor
        server.createContext("/") { exchange ->
            exchange.use {
                if (!permits.tryAcquire()) return@use json(exchange, 503, mapOf("error" to "BACKEND_UNAVAILABLE"))
                try { handle(exchange) } finally { permits.release() }
            }
        }
    }

    val port: Int get() = server.address.port

    fun start(): ProviderRegistryLauncher = apply {
        refreshCatalogue()
        val period = config.refreshPeriod.toMillis()
        refresher.scheduleWithFixedDelay(::refreshCatalogue, period, period, TimeUnit.MILLISECONDS)
        server.start()
    }

    /** Use-independent refresh. A transport failure keeps the last verified policy until it expires. */
    internal fun refreshCatalogue() {
        try {
            val bytes = fetchSnapshot() ?: return
            catalogue.refresh(CataloguePublication.decode(bytes))
            loaded = true
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        } catch (_: Exception) {
            // A refused or unreachable snapshot never replaces the verified policy; readiness reports it.
        } finally {
            runCatching { registry.purge() }
        }
    }

    /**
     * One snapshot exchange under a single total deadline. The HTTP client's own timeout ends with the response
     * headers, so a server dripping the body would otherwise hold the refresh thread indefinitely.
     */
    private fun fetchSnapshot(): ByteArray? {
        val body = AtomicReference<InputStream?>()
        val fetch = FutureTask {
            val request = HttpRequest.newBuilder(config.catalogueSnapshotUri).timeout(refreshDeadline).GET().build()
            val response = client.send(request, HttpResponse.BodyHandlers.ofInputStream())
            body.set(response.body())
            val bytes = response.body().use { it.readNBytes(MAX_CATALOGUE_BYTES + 1) }
            bytes.takeIf { response.statusCode() == 200 && it.size in 1..MAX_CATALOGUE_BYTES }
        }
        Thread.ofVirtual().name("preg-catalogue-fetch").start(fetch)
        return try {
            fetch.get(refreshDeadline.toMillis(), TimeUnit.MILLISECONDS)
        } finally {
            if (!fetch.isDone) {
                fetch.cancel(true)
                runCatching { body.get()?.close() }
            }
        }
    }

    override fun close() {
        server.stop(0)
        refresher.shutdownNow()
        executor.shutdownNow()
        client.close()
    }

    private fun handle(exchange: HttpExchange) {
        val path = exchange.requestURI.rawPath
        if (path == "/v1/providers" && adminBearer != null) return admission(exchange, adminBearer)
        val provider = PROVIDER_PATH.matchEntire(path)
        val known = path == "/health" || path == "/ready" || path == "/v1/lifecycle-events" || provider != null
        if (!known) return json(exchange, 404, mapOf("error" to "ROUTE_NOT_FOUND"))
        if (exchange.requestMethod != "GET") {
            exchange.responseHeaders.set("Allow", "GET")
            return json(exchange, 405, mapOf("error" to "METHOD_NOT_ALLOWED"))
        }
        if (exchange.requestHeaders.containsKey("Transfer-Encoding") ||
            exchange.requestHeaders["Content-Length"]?.any { it != "0" } == true ||
            (exchange.requestURI.rawQuery != null && path != "/v1/lifecycle-events")
        ) return json(exchange, 400, mapOf("error" to "MALFORMED_INPUT_REJECTED"))
        when {
            path == "/health" -> json(exchange, 200, mapOf("status" to "UP"))
            path == "/ready" -> readiness(exchange)
            !authorized(exchange) -> {
                exchange.responseHeaders.set("WWW-Authenticate", "Bearer")
                json(exchange, 401, mapOf("error" to "UNAUTHENTICATED"))
            }
            provider != null -> refusals(exchange) {
                json(exchange, 200, projection(registry.catalogueProjection(config.catalogueWorkload, provider.groupValues[1])))
            }
            else -> {
                val query = exchange.requestURI.rawQuery
                val match = query?.let(LIFECYCLE_QUERY::matchEntire)
                if (query != null && match == null) return json(exchange, 400, mapOf("error" to "MALFORMED_INPUT_REJECTED"))
                val after = match?.groupValues?.get(1)?.toInt() ?: 0
                val limit = match?.groupValues?.get(2)?.toInt() ?: 100
                refusals(exchange) {
                    val events = registry.lifecycleEvents(after, limit).map { event ->
                        projection(event.projection) + mapOf("action" to event.action.name,
                            "public_key_sha256" to event.keyDigest, "created_at" to event.createdAt.toString())
                    }
                    json(exchange, 200, mapOf("after" to after, "events" to events))
                }
            }
        }
    }

    private fun admission(exchange: HttpExchange, adminBearer: ByteArray) {
        if (exchange.requestMethod != "POST") {
            exchange.responseHeaders.set("Allow", "POST")
            return json(exchange, 405, mapOf("error" to "METHOD_NOT_ALLOWED"))
        }
        if (!authorized(exchange, adminBearer)) {
            exchange.responseHeaders.set("WWW-Authenticate", "Bearer")
            return json(exchange, 401, mapOf("error" to "UNAUTHENTICATED"))
        }
        if (exchange.requestURI.rawQuery != null) return json(exchange, 400, mapOf("error" to "MALFORMED_INPUT_REJECTED"))
        if (exchange.requestHeaders["Content-Type"]?.singleOrNull()?.trim() != "application/json") {
            return json(exchange, 415, mapOf("error" to "UNSUPPORTED_MEDIA_TYPE"))
        }
        val declared = exchange.requestHeaders["Content-Length"]?.singleOrNull()?.toLongOrNull()
        val body = if (declared != null && declared > MAX_ADMISSION_BYTES) null
            else exchange.requestBody.readNBytes(MAX_ADMISSION_BYTES + 1).takeIf { it.size <= MAX_ADMISSION_BYTES }
        if (body == null) return json(exchange, 413, mapOf("error" to "PAYLOAD_TOO_LARGE"))
        val admission = try {
            AdmissionRequest.parse(body)
        } catch (_: IllegalArgumentException) {
            return json(exchange, 400, mapOf("error" to "MALFORMED_INPUT_REJECTED"))
        }
        refusals(exchange) {
            val event = if (admission.checker == null) registry.apply(admission.command, admission.maker)
                else registry.decide(admission.command, admission.maker, admission.checker)
            json(exchange, if (event.action == RegistryAction.APPLY) 201 else 200, projection(event.projection) +
                mapOf("action" to event.action.name, "public_key_sha256" to event.keyDigest))
        }
    }

    private fun readiness(exchange: HttpExchange) {
        val reason = when {
            !clock.instant().isBefore(config.teardown) -> "RUN_EXPIRED"
            !loaded -> "CATALOGUE_NOT_LOADED"
            else -> try {
                catalogue.current()
                null
            } catch (failure: CatalogueRefusal) {
                failure.reason.name
            }
        }
        if (reason == null) json(exchange, 200, mapOf("status" to "READY"))
        else json(exchange, 503, mapOf("status" to "NOT_READY", "reason" to reason))
    }

    private fun refusals(exchange: HttpExchange, action: () -> Unit) {
        try {
            action()
        } catch (failure: RegistryRefusal) {
            val status = when (failure.reason) {
                RegistryReason.UNKNOWN_PROVIDER -> 404
                RegistryReason.UNAUTHORISED -> 403
                RegistryReason.EXPIRED -> 410
                RegistryReason.NOT_ADMITTED, RegistryReason.STALE_VERSION, RegistryReason.ROLE_CONFLICT,
                RegistryReason.INVALID_TRANSITION, RegistryReason.REPLAY -> 409
                RegistryReason.CAPACITY -> 503
            }
            json(exchange, status, mapOf("error" to failure.reason.name))
        } catch (failure: CatalogueRefusal) {
            if (failure.reason == CatalogueReason.APPROVAL_REQUIRED) json(exchange, 403, mapOf("error" to failure.reason.name))
            else json(exchange, 503, mapOf("error" to "CATALOGUE_UNAVAILABLE"))
        }
    }

    private fun authorized(exchange: HttpExchange, expected: ByteArray = bearer): Boolean {
        val values = exchange.requestHeaders["Authorization"] ?: return false
        return values.size == 1 && MessageDigest.isEqual(expected, values.single().toByteArray(Charsets.US_ASCII))
    }

    private fun projection(row: ProviderProjection): Map<String, Any> = mapOf(
        "provider_id" to row.providerId, "role" to row.role.name, "endpoint" to row.endpoint,
        "version" to row.version, "state" to row.state.name, "expires_at" to row.expiresAt.toString(),
    )

    private fun json(exchange: HttpExchange, status: Int, value: Map<String, Any>) {
        val bytes = buildString { appendJson(value) }.toByteArray(Charsets.UTF_8)
        exchange.responseHeaders.set("Content-Type", "application/json")
        exchange.responseHeaders.set("Cache-Control", "no-store")
        exchange.responseHeaders.set("X-Content-Type-Options", "nosniff")
        exchange.sendResponseHeaders(status, bytes.size.toLong())
        exchange.responseBody.write(bytes)
    }
}

/** One strictly parsed admission command with its detached approvals; only APPLY is submitted without a checker. */
internal class AdmissionRequest private constructor(
    val command: RegistryCommand,
    val maker: DetachedApproval,
    val checker: DetachedApproval?,
) {
    companion object {
        private val json = JsonMapper.builder(JsonFactory.builder().enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION).build())
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS).build()
        private val commandFields = setOf("command_id", "action", "expected_version", "provider_id", "role", "endpoint",
            "public_key_sha256", "maker")
        private val approvalFields = setOf("principal", "expires_at", "signature")

        fun parse(body: ByteArray): AdmissionRequest {
            val row = try { json.readTree(body) as? ObjectNode } catch (failure: JacksonException) {
                throw IllegalArgumentException("not JSON", failure)
            } ?: throw IllegalArgumentException("not a JSON object")
            val action = member<RegistryAction>(text(row, "action", 32))
            val expected = if (action == RegistryAction.APPLY) commandFields else commandFields + "checker"
            require(row.propertyNames().toSet() == expected) { "unexpected members" }
            val version = row["expected_version"]
            require(version.isIntegralNumber && version.canConvertToLong()) { "expected_version" }
            val command = RegistryCommand(text(row, "command_id", 22), action, version.asLong(), ProviderApplication(
                text(row, "provider_id", 22), member<ProviderRole>(text(row, "role", 64)), text(row, "endpoint", 2_048),
                text(row, "public_key_sha256", 64)))
            return AdmissionRequest(command, approval(row, "maker"), if (action == RegistryAction.APPLY) null else approval(row, "checker"))
        }

        private fun approval(parent: ObjectNode, name: String): DetachedApproval {
            val row = parent[name] as? ObjectNode ?: throw IllegalArgumentException(name)
            require(row.propertyNames().toSet() == approvalFields) { name }
            val text = text(row, "expires_at", 40)
            val expiry = try { Instant.parse(text) } catch (failure: DateTimeParseException) {
                throw IllegalArgumentException("expires_at", failure)
            }
            // The approval signs the canonical rendering, so no other spelling of the instant is admitted.
            require(expiry.toString() == text) { "expires_at" }
            val signature = text(row, "signature", 86)
            require(signature.matches(Regex("[A-Za-z0-9_-]{86}"))) { "signature" }
            return DetachedApproval(text(row, "principal", 96), expiry, Base64.getUrlDecoder().decode(signature))
        }

        private fun text(row: ObjectNode, name: String, maximum: Int): String {
            val value = row[name]?.takeIf { it.isString }?.asString() ?: throw IllegalArgumentException(name)
            require(value.length in 1..maximum) { name }
            return value
        }

        private inline fun <reified T : Enum<T>> member(value: String): T =
            enumValues<T>().singleOrNull { it.name == value } ?: throw IllegalArgumentException(value)
    }
}

private fun StringBuilder.appendJson(value: Any?) {
    when (value) {
        null -> append("null")
        is Number, is Boolean -> append(value.toString())
        is String -> {
            append('"')
            value.forEach { char ->
                when {
                    char == '"' -> append("\\\"")
                    char == '\\' -> append("\\\\")
                    char < ' ' -> append("\\u%04x".format(char.code))
                    else -> append(char)
                }
            }
            append('"')
        }
        is Map<*, *> -> {
            append('{')
            value.entries.forEachIndexed { index, (key, item) ->
                if (index > 0) append(',')
                appendJson(key as String)
                append(':')
                appendJson(item)
            }
            append('}')
        }
        is List<*> -> {
            append('[')
            value.forEachIndexed { index, item ->
                if (index > 0) append(',')
                appendJson(item)
            }
            append(']')
        }
        else -> error("unsupported JSON value")
    }
}

fun main() {
    configureHttpServerTimeouts()
    val launcher = try {
        ProviderRegistryLauncher(ProviderRegistryLauncherConfig.fromEnvironment(System.getenv())).start()
    } catch (failure: LaunchConfigurationException) {
        System.err.println("svc-preg: startup refused: ${failure.message}")
        exitProcess(2)
    } catch (failure: Exception) {
        System.err.println("svc-preg: startup failed: ${failure.javaClass.simpleName}")
        exitProcess(1)
    }
    val stopped = CountDownLatch(1)
    Runtime.getRuntime().addShutdownHook(Thread {
        try { launcher.close() } finally { stopped.countDown() }
    })
    println("svc-preg: listening on port ${launcher.port}")
    stopped.await()
}
