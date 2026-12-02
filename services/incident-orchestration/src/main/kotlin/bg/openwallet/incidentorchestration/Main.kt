package bg.openwallet.incidentorchestration

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.nio.file.Files
import java.nio.file.InvalidPathException
import java.nio.file.Path
import java.security.MessageDigest
import java.time.Instant
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.Semaphore
import java.util.concurrent.TimeUnit
import kotlin.system.exitProcess

private const val DEFAULT_INCIDENT_PORT = 8080
private const val MAX_INTAKE_BYTES = 16_384
private const val MAX_CONCURRENT_REQUESTS = 64
private const val EXCHANGE_SECONDS = "30"
private val INCIDENT_BEARER = Regex("[A-Za-z0-9_-]{32,256}")
private val CASE_ID = Regex("[A-Za-z0-9_-]{1,64}")
private val COMMAND_ID = Regex("[A-Za-z0-9_-]{1,128}")
private val CASE_PATH = Regex("/v1/incidents/([A-Za-z0-9_-]{1,64})")
private val INTAKE_FIELDS = setOf("commandId", "caseId", "affectedScope", "possibleCompromiseDescription")

/** A typed startup refusal. Its message names the offending variable and never echoes its value. */
class IncidentLaunchException(message: String) : IllegalArgumentException(message)

/** Environment-derived SVC-INCIDENT composition. Secret values are never part of [toString]. */
class IncidentLauncherConfig internal constructor(
    val bindAddress: InetSocketAddress,
    val statePath: Path,
    internal val intakeToken: String,
    val deadlineSweepSeconds: Long,
) {
    override fun toString(): String = "IncidentLauncherConfig(bind=$bindAddress, state=$statePath)"

    companion object {
        fun fromEnvironment(environment: Map<String, String>): IncidentLauncherConfig {
            fun optional(name: String) = environment[name]?.trim()?.takeIf(String::isNotEmpty)
            fun required(name: String) = optional(name)
                ?: throw IncidentLaunchException("required environment variable is missing: $name")
            fun invalid(name: String): Nothing = throw IncidentLaunchException("invalid environment variable: $name")
            fun number(name: String, default: Long, range: LongRange): Long {
                val value = (optional(name) ?: return default).toLongOrNull() ?: invalid(name)
                if (value !in range) invalid(name)
                return value
            }

            val address = try {
                InetAddress.ofLiteral(optional("BGOW_INCIDENT_HOST") ?: "127.0.0.1")
            } catch (_: IllegalArgumentException) {
                invalid("BGOW_INCIDENT_HOST")
            }
            // Plain HTTP: any other address needs an authenticated, TLS-terminating ingress in front.
            val allowNonLoopback = when (optional("BGOW_INCIDENT_ALLOW_NON_LOOPBACK")) {
                null, "false" -> false
                "true" -> true
                else -> invalid("BGOW_INCIDENT_ALLOW_NON_LOOPBACK")
            }
            if (!allowNonLoopback && !address.isLoopbackAddress) {
                throw IncidentLaunchException("non-loopback bind requires BGOW_INCIDENT_ALLOW_NON_LOOPBACK=true: BGOW_INCIDENT_HOST")
            }
            val port = number("BGOW_INCIDENT_PORT", DEFAULT_INCIDENT_PORT.toLong(), 0L..65_535L).toInt()
            val state = try { Path.of(required("BGOW_INCIDENT_STATE_PATH")) } catch (_: InvalidPathException) {
                invalid("BGOW_INCIDENT_STATE_PATH")
            }
            if (!state.isAbsolute || state.parent == null || !Files.isDirectory(state.parent) ||
                Files.isDirectory(state)) invalid("BGOW_INCIDENT_STATE_PATH")
            val token = required("BGOW_INCIDENT_INTAKE_TOKEN")
            if (!INCIDENT_BEARER.matches(token)) invalid("BGOW_INCIDENT_INTAKE_TOKEN")
            return IncidentLauncherConfig(InetSocketAddress(address, port), state.normalize(), token,
                number("BGOW_INCIDENT_DEADLINE_SWEEP_SECONDS", 60, 1L..3_600L))
        }
    }
}

/**
 * Runnable SVC-INCIDENT listener over the synthetic orchestration journal. `GET /health` is unauthenticated
 * liveness. `POST /v1/incidents` records a possible-compromise alert (never a breach verdict) and
 * `GET /v1/incidents/{caseId}` returns the case workflow state; both require the intake workload bearer.
 * Assessment, four-eyes decisions and actions stay with the named-authority workflow, not this listener.
 */
class IncidentLauncher internal constructor(
    config: IncidentLauncherConfig,
    clock: () -> Instant,
    maxConcurrentRequests: Int = MAX_CONCURRENT_REQUESTS,
) : AutoCloseable {
    constructor(config: IncidentLauncherConfig) : this(config, { Instant.now() })

    private val orchestration = SyntheticIncidentOrchestration(config.statePath, clock)
    private val bearer = "Bearer ${config.intakeToken}".toByteArray(Charsets.US_ASCII)
    internal val permits = Semaphore(maxConcurrentRequests)
    private val executor = Executors.newVirtualThreadPerTaskExecutor()
    private val sweeper = Executors.newSingleThreadScheduledExecutor { task ->
        Thread.ofPlatform().daemon().name("incident-deadline-sweep").unstarted(task)
    }
    private val sweepSeconds = config.deadlineSweepSeconds
    private val server: HttpServer = try {
        HttpServer.create(config.bindAddress, 64)
    } catch (failure: Exception) {
        orchestration.close()
        throw failure
    }

    init {
        server.executor = executor
        server.createContext("/") { exchange ->
            exchange.use {
                if (!permits.tryAcquire()) return@use json(exchange, 503, mapOf("error" to "BACKEND_UNAVAILABLE"))
                try {
                    handle(exchange)
                } catch (_: Exception) {
                    runCatching { json(exchange, 503, mapOf("error" to "BACKEND_UNAVAILABLE")) }
                } finally {
                    permits.release()
                }
            }
        }
    }

    val port: Int get() = server.address.port

    fun start(): IncidentLauncher = apply {
        sweeper.scheduleWithFixedDelay({
            try {
                orchestration.escalateDeadlines()
                orchestration.purgeExpiredData()
            } catch (_: Exception) {
                // The next sweep retries; journal state is unchanged by a refused append.
            }
        }, sweepSeconds, sweepSeconds, TimeUnit.SECONDS)
        server.start()
    }

    override fun close() {
        server.stop(0)
        sweeper.shutdownNow()
        executor.shutdownNow()
        orchestration.close()
    }

    private fun handle(exchange: HttpExchange) {
        val path = exchange.requestURI.rawPath
        val case = CASE_PATH.matchEntire(path)
        val allowed = when {
            path == "/health" -> "GET"
            path == "/v1/incidents" -> "POST"
            case != null -> "GET"
            else -> return json(exchange, 404, mapOf("error" to "ROUTE_NOT_FOUND"))
        }
        if (exchange.requestMethod != allowed) {
            exchange.responseHeaders.set("Allow", allowed)
            return json(exchange, 405, mapOf("error" to "METHOD_NOT_ALLOWED"))
        }
        if (exchange.requestURI.rawQuery != null) return json(exchange, 400, mapOf("error" to "MALFORMED_INPUT_REJECTED"))
        if (path == "/health") return json(exchange, 200, mapOf("status" to "UP"))
        if (!authorized(exchange)) {
            exchange.responseHeaders.set("WWW-Authenticate", "Bearer")
            return json(exchange, 401, mapOf("error" to "UNAUTHENTICATED"))
        }
        if (case != null) {
            if (exchange.requestHeaders.containsKey("Transfer-Encoding") ||
                exchange.requestHeaders["Content-Length"]?.any { it != "0" } == true
            ) return json(exchange, 400, mapOf("error" to "MALFORMED_INPUT_REJECTED"))
            val caseId = case.groupValues[1]
            val state = try { orchestration.state(caseId) } catch (_: IllegalArgumentException) {
                return json(exchange, 404, mapOf("error" to IncidentRefusal.UNKNOWN_CASE.name))
            }
            return json(exchange, 200, mapOf("caseId" to caseId, "state" to state.name))
        }
        intake(exchange)
    }

    private fun intake(exchange: HttpExchange) {
        val type = exchange.requestHeaders["Content-Type"]?.singleOrNull()?.substringBefore(';')?.trim()
        if (type != "application/json") return json(exchange, 415, mapOf("error" to "UNSUPPORTED_MEDIA_TYPE"))
        val body = readBody(exchange) ?: return json(exchange, 413, mapOf("error" to "PAYLOAD_TOO_LARGE"))
        val fields = try {
            StrictFlatJson.parse(body)
        } catch (_: IllegalArgumentException) {
            return json(exchange, 400, mapOf("error" to "MALFORMED_INPUT_REJECTED"))
        } finally {
            body.fill(0)
        }
        val commandId = fields["commandId"].orEmpty()
        val caseId = fields["caseId"].orEmpty()
        val scope = fields["affectedScope"].orEmpty()
        val description = fields["possibleCompromiseDescription"].orEmpty()
        if (fields.keys != INTAKE_FIELDS || !COMMAND_ID.matches(commandId) || !CASE_ID.matches(caseId) ||
            scope.isBlank() || scope.length > 512 || description.isBlank() || description.length > 4_096
        ) return json(exchange, 400, mapOf("error" to "MALFORMED_INPUT_REJECTED"))
        when (val result = orchestration.intake(commandId, IncidentAlert(caseId, scope, description))) {
            is CommandResult.Accepted -> json(exchange, 201, recorded(result.entry, replayed = false))
            is CommandResult.Replayed -> json(exchange, 200, recorded(result.entry, replayed = true))
            is CommandResult.Refused -> json(exchange, when (result.reason) {
                IncidentRefusal.CAPACITY -> 503
                else -> 409
            }, mapOf("error" to result.reason.name))
        }
    }

    /** Payload-free receipt: identifiers, workflow state and the evidence hash only. */
    private fun recorded(entry: JournalEntry, replayed: Boolean) = mapOf(
        "caseId" to entry.caseId,
        "commandId" to entry.commandId,
        "state" to orchestration.state(entry.caseId).name,
        "legalConclusion" to "NOT_DETERMINED",
        "evidenceHash" to entry.contentHash,
        "replayed" to replayed.toString(),
    )

    private fun readBody(exchange: HttpExchange): ByteArray? {
        val declared = exchange.requestHeaders["Content-Length"]?.singleOrNull()?.toLongOrNull()
        if (declared != null && declared > MAX_INTAKE_BYTES) return null
        val output = ByteArrayOutputStream()
        val chunk = ByteArray(4_096)
        while (true) {
            val read = exchange.requestBody.read(chunk, 0, minOf(chunk.size, MAX_INTAKE_BYTES + 1 - output.size()))
            if (read == -1) break
            output.write(chunk, 0, read)
            if (output.size() > MAX_INTAKE_BYTES) return null
        }
        return output.toByteArray()
    }

    private fun authorized(exchange: HttpExchange): Boolean {
        val values = exchange.requestHeaders["Authorization"] ?: return false
        return values.size == 1 && MessageDigest.isEqual(bearer, values.single().toByteArray(Charsets.US_ASCII))
    }

    private fun json(exchange: HttpExchange, status: Int, value: Map<String, String>) {
        val bytes = value.entries.joinToString(",", "{", "}") { (key, item) ->
            "${StrictFlatJson.quote(key)}:${StrictFlatJson.quote(item)}"
        }.toByteArray(Charsets.UTF_8)
        exchange.responseHeaders.set("Content-Type", "application/json")
        exchange.responseHeaders.set("Cache-Control", "no-store")
        exchange.responseHeaders.set("X-Content-Type-Options", "nosniff")
        exchange.sendResponseHeaders(status, bytes.size.toLong())
        exchange.responseBody.write(bytes)
    }
}

/** Strict parser for one flat JSON object whose members are all strings: no duplicates, no trailing data. */
internal object StrictFlatJson {
    fun parse(bytes: ByteArray): Map<String, String> {
        val text = try {
            Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT).decode(java.nio.ByteBuffer.wrap(bytes)).toString()
        } catch (_: CharacterCodingException) {
            throw IllegalArgumentException("invalid UTF-8")
        }
        var index = 0
        fun skip() { while (index < text.length && text[index] in " \t\r\n") index += 1 }
        fun expect(char: Char) {
            skip()
            require(index < text.length && text[index] == char) { "unexpected JSON token" }
            index += 1
        }
        fun string(): String {
            expect('"')
            val result = StringBuilder()
            while (true) {
                require(index < text.length) { "unterminated JSON string" }
                val char = text[index++]
                when {
                    char == '"' -> return result.toString()
                    char == '\\' -> {
                        require(index < text.length) { "unterminated JSON escape" }
                        when (val escape = text[index++]) {
                            '"', '\\', '/' -> result.append(escape)
                            'b' -> result.append('\b')
                            'f' -> result.append('\u000c')
                            'n' -> result.append('\n')
                            'r' -> result.append('\r')
                            't' -> result.append('\t')
                            'u' -> {
                                require(index + 4 <= text.length) { "short JSON unicode escape" }
                                val digits = text.substring(index, index + 4)
                                require(digits.all { it in "0123456789abcdefABCDEF" }) { "invalid JSON unicode escape" }
                                result.append(digits.toInt(16).toChar())
                                index += 4
                            }
                            else -> throw IllegalArgumentException("invalid JSON escape")
                        }
                    }
                    char < ' ' -> throw IllegalArgumentException("control character in JSON string")
                    else -> result.append(char)
                }
            }
        }
        val members = linkedMapOf<String, String>()
        expect('{')
        skip()
        if (index < text.length && text[index] == '}') {
            index += 1
        } else {
            while (true) {
                val key = string()
                expect(':')
                val value = string()
                require(members.put(key, value) == null) { "duplicate JSON member" }
                skip()
                require(index < text.length) { "unterminated JSON object" }
                if (text[index] == ',') { index += 1; continue }
                expect('}')
                break
            }
        }
        skip()
        require(index == text.length) { "trailing JSON input" }
        require(members.values.none(::hasLoneSurrogate)) { "lone surrogate in JSON string" }
        return members
    }

    private fun hasLoneSurrogate(value: String): Boolean {
        var index = 0
        while (index < value.length) {
            val char = value[index]
            if (Character.isHighSurrogate(char)) {
                if (index + 1 >= value.length || !Character.isLowSurrogate(value[index + 1])) return true
                index += 2
                continue
            }
            if (Character.isLowSurrogate(char)) return true
            index += 1
        }
        return false
    }

    fun quote(value: String): String = buildString {
        append('"')
        value.forEach { char ->
            when {
                char == '"' -> append("\\\"")
                char == '\\' -> append("\\\\")
                char < ' ' || Character.isSurrogate(char) -> append("\\u%04x".format(char.code))
                else -> append(char)
            }
        }
        append('"')
    }
}

/**
 * Bounds how long one connection may take to send its request and to accept its response. The JDK server reads
 * these properties once, so `main()` sets them before its first `HttpServer.create`.
 */
internal fun configureHttpServerTimeouts() {
    listOf("sun.net.httpserver.maxReqTime", "sun.net.httpserver.maxRspTime").forEach { name ->
        if (System.getProperty(name) == null) System.setProperty(name, EXCHANGE_SECONDS)
    }
}

fun main() {
    configureHttpServerTimeouts()
    val launcher = try {
        IncidentLauncher(IncidentLauncherConfig.fromEnvironment(System.getenv())).start()
    } catch (failure: IncidentLaunchException) {
        System.err.println("svc-incident: startup refused: ${failure.message}")
        exitProcess(2)
    } catch (failure: Exception) {
        System.err.println("svc-incident: startup failed: ${failure.javaClass.simpleName}")
        exitProcess(1)
    }
    val stopped = CountDownLatch(1)
    Runtime.getRuntime().addShutdownHook(Thread {
        try { launcher.close() } finally { stopped.countDown() }
    })
    println("svc-incident: listening on port ${launcher.port}")
    stopped.await()
}
