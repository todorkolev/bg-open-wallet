package bg.openwallet.incidentorchestration

import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.time.Instant

private const val INCIDENT_TOKEN = "incident-intake-token-AAAAAAAAAAAAAAAAAAAAAA"

internal val incidentLauncherTests = linkedMapOf<String, () -> Unit>(
    "incident-main-launcher-health-intake-status-and-refusal" to ::incidentLauncherServes,
    "incident-main-launcher-bounds-concurrency" to ::incidentLauncherBoundsConcurrency,
    "incident-main-launcher-config-fails-closed" to ::incidentLauncherConfigFailsClosed,
)

private fun incidentEnvironment(directory: Path) = linkedMapOf(
    "BGOW_INCIDENT_STATE_PATH" to directory.resolve("incident.state").toString(),
    "BGOW_INCIDENT_INTAKE_TOKEN" to INCIDENT_TOKEN,
    "BGOW_INCIDENT_HOST" to "127.0.0.1",
    "BGOW_INCIDENT_PORT" to "0",
)

private fun incidentLauncherServes() {
    val directory = Files.createTempDirectory("incident-launcher-")
    val now = Instant.parse("2026-08-01T12:00:00Z")
    try {
        val config = IncidentLauncherConfig.fromEnvironment(incidentEnvironment(directory))
        check(INCIDENT_TOKEN !in config.toString())
        val client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build()
        fun send(port: Int, path: String, method: String = "GET", body: String? = null, token: String? = INCIDENT_TOKEN,
                 type: String = "application/json"): HttpResponse<String> {
            val builder = HttpRequest.newBuilder(URI("http://127.0.0.1:$port$path")).timeout(Duration.ofSeconds(10))
                .method(method, body?.let(HttpRequest.BodyPublishers::ofString) ?: HttpRequest.BodyPublishers.noBody())
            if (body != null) builder.header("Content-Type", type)
            if (token != null) builder.header("Authorization", "Bearer $token")
            return client.send(builder.build(), HttpResponse.BodyHandlers.ofString())
        }
        val alert = """{"commandId":"intake-001","caseId":"case-001","affectedScope":"synthetic wallet solution",""" +
            """"possibleCompromiseDescription":"synthetic signing anomaly"}"""
        IncidentLauncher(config, { now }).start().use { launcher ->
            val port = launcher.port
            check(send(port, "/health", token = null).let { it.statusCode() == 200 && it.body() == """{"status":"UP"}""" })
            val accepted = send(port, "/v1/incidents", "POST", alert)
            check(accepted.statusCode() == 201) { "intake ${accepted.statusCode()} ${accepted.body()}" }
            check(accepted.body().contains(""""state":"ASSESSING"""") && accepted.body().contains(""""legalConclusion":"NOT_DETERMINED""""))
            check("synthetic signing anomaly" !in accepted.body() && "synthetic wallet solution" !in accepted.body())
            val replayed = send(port, "/v1/incidents", "POST", alert)
            check(replayed.statusCode() == 200 && replayed.body().contains(""""replayed":"true""""))
            val conflict = send(port, "/v1/incidents", "POST", alert.replace("intake-001", "intake-002"))
            check(conflict.statusCode() == 409 && conflict.body() == """{"error":"DUPLICATE_COMMAND_CONFLICT"}""")
            check(send(port, "/v1/incidents/case-001").let { it.statusCode() == 200 && it.body() == """{"caseId":"case-001","state":"ASSESSING"}""" })

            check(send(port, "/v1/incidents", "POST", alert, token = null).statusCode() == 401)
            check(send(port, "/v1/incidents/case-001", token = INCIDENT_TOKEN.reversed()).statusCode() == 401)
            check(send(port, "/v1/incidents/case-404").statusCode() == 404)
            check(send(port, "/v1/incidents", "POST", alert.replace("}", ""","extra":"x"}""")).statusCode() == 400)
            check(send(port, "/v1/incidents", "POST", alert.replace("{", """{"caseId":"case-009",""")).statusCode() == 400)
            check(send(port, "/v1/incidents", "POST", """{"commandId":1}""").statusCode() == 400)
            check(send(port, "/v1/incidents", "POST", "$alert trailing").statusCode() == 400)
            check(send(port, "/v1/incidents", "POST", alert, type = "text/plain").statusCode() == 415)
            check(send(port, "/v1/incidents", "POST", alert.replace("synthetic signing anomaly", "x".repeat(20_000))).statusCode() == 413)
            check(send(port, "/v1/incidents", "GET").statusCode() == 405)
            check(send(port, "/v1/incidents/case-001", "DELETE").statusCode() == 405)
            check(send(port, "/health", "PUT", "{}").statusCode() == 405)
            check(send(port, "/elsewhere").statusCode() == 404)
        }
        // The journal is durable across a launcher restart.
        IncidentLauncher(config, { now }).start().use { launcher ->
            check(send(launcher.port, "/v1/incidents/case-001").body() == """{"caseId":"case-001","state":"ASSESSING"}""")
        }
    } finally {
        directory.toFile().deleteRecursively()
    }
}

private fun incidentLauncherBoundsConcurrency() {
    configureHttpServerTimeouts()
    listOf("sun.net.httpserver.maxReqTime", "sun.net.httpserver.maxRspTime").forEach {
        check((System.getProperty(it)?.toIntOrNull() ?: 0) > 0) { "$it is not bounded" }
    }
    val directory = Files.createTempDirectory("incident-launcher-permits-")
    val now = Instant.parse("2026-08-01T12:00:00Z")
    try {
        val config = IncidentLauncherConfig.fromEnvironment(incidentEnvironment(directory))
        IncidentLauncher(config, { now }, maxConcurrentRequests = 1).start().use { launcher ->
            fun health(): HttpResponse<String> = HttpClient.newHttpClient().send(
                HttpRequest.newBuilder(URI("http://127.0.0.1:${launcher.port}/health")).timeout(Duration.ofSeconds(10)).build(),
                HttpResponse.BodyHandlers.ofString())
            check(health().statusCode() == 200)
            // Each finished request returns its permit just after the response is written.
            check(launcher.permits.tryAcquire(5, java.util.concurrent.TimeUnit.SECONDS))
            check(health().let { it.statusCode() == 503 && it.body() == """{"error":"BACKEND_UNAVAILABLE"}""" })
            launcher.permits.release()
            check(health().statusCode() == 200)
        }
    } finally {
        directory.toFile().deleteRecursively()
    }
}

private fun incidentLauncherConfigFailsClosed() {
    val directory = Files.createTempDirectory("incident-launcher-config-")
    try {
        fun refusal(mutate: MutableMap<String, String>.() -> Unit): String {
            val environment = incidentEnvironment(directory).apply(mutate)
            val failure = runCatching { IncidentLauncherConfig.fromEnvironment(environment) }.exceptionOrNull()
            check(failure is IncidentLaunchException) { "expected launch refusal, got $failure" }
            val message = checkNotNull(failure.message)
            environment.values.filter { it.length >= 8 }.forEach { check(it !in message) { "refusal echoed a value" } }
            return message
        }
        check(refusal { remove("BGOW_INCIDENT_INTAKE_TOKEN") }.endsWith("BGOW_INCIDENT_INTAKE_TOKEN"))
        check(refusal { put("BGOW_INCIDENT_INTAKE_TOKEN", "short-secret") }.endsWith("BGOW_INCIDENT_INTAKE_TOKEN"))
        check(refusal { remove("BGOW_INCIDENT_STATE_PATH") }.endsWith("BGOW_INCIDENT_STATE_PATH"))
        check(refusal { put("BGOW_INCIDENT_STATE_PATH", "relative/incident.state") }.endsWith("BGOW_INCIDENT_STATE_PATH"))
        check(refusal { put("BGOW_INCIDENT_STATE_PATH", directory.resolve("absent/incident.state").toString()) }
            .endsWith("BGOW_INCIDENT_STATE_PATH"))
        check(refusal { put("BGOW_INCIDENT_PORT", "65536") }.endsWith("BGOW_INCIDENT_PORT"))
        check(refusal { put("BGOW_INCIDENT_HOST", "incident.internal") }.endsWith("BGOW_INCIDENT_HOST"))
        // Non-loopback binds need the explicit override; a malformed override is itself refused.
        listOf("0.0.0.0", "::", "192.0.2.10").forEach { host ->
            check(refusal { put("BGOW_INCIDENT_HOST", host) }.contains("BGOW_INCIDENT_ALLOW_NON_LOOPBACK=true"))
            check(refusal { put("BGOW_INCIDENT_HOST", host); put("BGOW_INCIDENT_ALLOW_NON_LOOPBACK", "false") }
                .contains("BGOW_INCIDENT_ALLOW_NON_LOOPBACK=true"))
        }
        check(refusal { put("BGOW_INCIDENT_ALLOW_NON_LOOPBACK", "yes") }.endsWith("BGOW_INCIDENT_ALLOW_NON_LOOPBACK"))
        check(IncidentLauncherConfig.fromEnvironment(incidentEnvironment(directory) + mapOf("BGOW_INCIDENT_HOST" to "0.0.0.0",
            "BGOW_INCIDENT_ALLOW_NON_LOOPBACK" to "true")).bindAddress.address.isAnyLocalAddress)
        check(IncidentLauncherConfig.fromEnvironment(incidentEnvironment(directory) - "BGOW_INCIDENT_HOST" - "BGOW_INCIDENT_PORT")
            .bindAddress.let { it.address.isLoopbackAddress && it.port == 8080 })
    } finally {
        directory.toFile().deleteRecursively()
    }
}
