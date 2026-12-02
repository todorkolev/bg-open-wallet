package bg.openwallet.services.providerregistry

import bg.openwallet.services.catalogue.ApprovalRole
import bg.openwallet.services.catalogue.CatalogueFixture
import bg.openwallet.services.catalogue.CataloguePublication
import bg.openwallet.services.catalogue.DetachedApproval
import bg.openwallet.services.catalogue.FourEyes
import bg.openwallet.services.catalogue.LaunchConfigurationException
import bg.openwallet.services.catalogue.ProviderRole
import com.sun.net.httpserver.HttpServer
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.security.KeyPair
import java.time.Duration
import java.util.Base64
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

private const val PREG_ADMIN_TOKEN = "preg-admin-token-BBBBBBBBBBBBBBBBBBBBBBBBBBBB"
private const val PREG_TOKEN = "preg-consumer-token-AAAAAAAAAAAAAAAAAAAAAAAA"

private class PregLaunch {
    val fixture = CatalogueFixture()
    val maker: KeyPair = CatalogueFixture.keyPair()
    val checker: KeyPair = CatalogueFixture.keyPair()
    val snapshots: HttpServer = HttpServer.create(InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 8).apply {
        val encoded = CataloguePublication.encode(fixture.envelope())
        createContext("/snapshots/current") { exchange ->
            exchange.use {
                exchange.sendResponseHeaders(200, encoded.size.toLong())
                exchange.responseBody.write(encoded)
            }
        }
        createContext("/snapshots/drip") { exchange ->
            exchange.use {
                exchange.sendResponseHeaders(200, encoded.size.toLong())
                // Far slower than any sane refresh, yet never idle long enough for a per-read timeout.
                for (byte in encoded) {
                    if (runCatching { exchange.responseBody.write(byte.toInt()); exchange.responseBody.flush() }.isFailure) break
                    Thread.sleep(100)
                }
            }
        }
        createContext("/snapshots/missing") { exchange -> exchange.use { exchange.sendResponseHeaders(404, -1) } }
        executor = Executors.newVirtualThreadPerTaskExecutor()
        start()
    }

    fun environment(snapshot: String = "current"): MutableMap<String, String> {
        val encoder = Base64.getEncoder()
        return linkedMapOf(
            "BGOW_RUN_ID" to fixture.runId,
            "BGOW_CATALOGUE_RELEASE_SIGNER_SPKI" to encoder.encodeToString(fixture.releaseSigner.public.encoded),
            "BGOW_CATALOGUE_RULEBOOKS" to fixture.rulebook,
            "BGOW_CATALOGUE_STANDARD_PINS" to fixture.pin,
            "BGOW_PREG_CATALOGUE_SNAPSHOT_URL" to "http://127.0.0.1:${snapshots.address.port}/snapshots/$snapshot",
            "BGOW_PLANNED_TEARDOWN" to fixture.teardown.toString(),
            "BGOW_PREG_CATALOGUE_WORKLOAD" to "spiffe://project.test/catalogue",
            "BGOW_PREG_CONSUMER_TOKEN" to PREG_TOKEN,
            "BGOW_PREG_APPROVAL_PRINCIPALS" to "maker:MAKER:${encoder.encodeToString(maker.public.encoded)}," +
                "checker:CHECKER:${encoder.encodeToString(checker.public.encoded)}",
            "BGOW_PREG_HOST" to "127.0.0.1",
            "BGOW_PREG_PORT" to "0",
        )
    }

    fun signed(command: RegistryCommand, role: ApprovalRole): DetachedApproval {
        val id = role.name.lowercase()
        val expiry = fixture.clock.instant().plusSeconds(60)
        return DetachedApproval(id, expiry, CatalogueFixture.sign(if (role == ApprovalRole.MAKER) maker else checker,
            FourEyes.signingInput("REGISTRAR", role, id, command.digest(), expiry)))
    }
}

private fun get(port: Int, path: String, token: String? = PREG_TOKEN, method: String = "GET"): HttpResponse<String> {
    val builder = HttpRequest.newBuilder(URI("http://127.0.0.1:$port$path")).timeout(Duration.ofSeconds(10))
        .method(method, HttpRequest.BodyPublishers.noBody())
    if (token != null) builder.header("Authorization", "Bearer $token")
    return HttpClient.newHttpClient().send(builder.build(), HttpResponse.BodyHandlers.ofString())
}

internal fun providerRegistryLauncherServes() {
    val launch = PregLaunch()
    try {
        val config = ProviderRegistryLauncherConfig.fromEnvironment(launch.environment())
        check(PREG_TOKEN !in config.toString())
        ProviderRegistryLauncher(config, launch.fixture.clock).start().use { launcher ->
            val port = launcher.port
            check(get(port, "/health", token = null).let { it.statusCode() == 200 && it.body() == """{"status":"UP"}""" })
            check(get(port, "/ready", token = null).statusCode() == 200)

            val application = ProviderApplication("p".repeat(22), ProviderRole.PID_PROVIDER,
                "https://provider.bg-open-wallet.test", "a".repeat(64))
            val apply = RegistryCommand("c".repeat(21) + "1", RegistryAction.APPLY, 0, application)
            launcher.registry.apply(apply, launch.signed(apply, ApprovalRole.MAKER))
            val approve = RegistryCommand("c".repeat(21) + "2", RegistryAction.APPROVE, 1, application)
            launcher.registry.decide(approve, launch.signed(approve, ApprovalRole.MAKER), launch.signed(approve, ApprovalRole.CHECKER))

            val projection = get(port, "/v1/providers/${application.providerId}")
            check(projection.statusCode() == 200) { "projection ${projection.statusCode()} ${projection.body()}" }
            check(projection.body().contains(""""state":"REGISTERED"""") && projection.body().contains(""""version":2"""))
            val events = get(port, "/v1/lifecycle-events?after=0&limit=10")
            check(events.statusCode() == 200 && events.body().contains(""""action":"APPLY"""") &&
                events.body().contains(""""action":"APPROVE""""))

            check(get(port, "/v1/providers/${application.providerId}", token = null).statusCode() == 401)
            check(get(port, "/v1/providers/${application.providerId}", token = PREG_TOKEN.reversed()).statusCode() == 401)
            check(get(port, "/v1/providers/${application.providerId}", method = "DELETE").statusCode() == 405)
            check(get(port, "/health", method = "POST").statusCode() == 405)
            check(get(port, "/v1/providers/${"q".repeat(22)}").statusCode() == 404)
            check(get(port, "/v1/lifecycle-events?limit=1000").statusCode() == 400)
            check(get(port, "/v1/providers/short").statusCode() == 404)
        }
        ProviderRegistryLauncher(ProviderRegistryLauncherConfig.fromEnvironment(launch.environment("missing")),
            launch.fixture.clock).start().use { launcher ->
            val ready = get(launcher.port, "/ready", token = null)
            check(ready.statusCode() == 503 && ready.body().contains("CATALOGUE_NOT_LOADED"))
        }
    } finally {
        launch.snapshots.stop(0)
    }
}

internal fun providerRegistryLauncherBoundsConcurrency() {
    bg.openwallet.services.catalogue.configureHttpServerTimeouts()
    listOf("sun.net.httpserver.maxReqTime", "sun.net.httpserver.maxRspTime").forEach {
        check((System.getProperty(it)?.toIntOrNull() ?: 0) > 0) { "$it is not bounded" }
    }
    val launch = PregLaunch()
    try {
        ProviderRegistryLauncher(ProviderRegistryLauncherConfig.fromEnvironment(launch.environment()), launch.fixture.clock,
            maxConcurrentRequests = 1).start().use { launcher ->
            check(get(launcher.port, "/health", token = null).statusCode() == 200)
            // Each finished request returns its permit just after the response is written.
            check(launcher.permits.tryAcquire(5, TimeUnit.SECONDS))
            check(get(launcher.port, "/health", token = null).let {
                it.statusCode() == 503 && it.body() == """{"error":"BACKEND_UNAVAILABLE"}"""
            })
            launcher.permits.release()
            check(get(launcher.port, "/health", token = null).statusCode() == 200)
        }
    } finally {
        launch.snapshots.stop(0)
    }
}

internal fun providerRegistryLauncherRefreshDeadline() {
    val launch = PregLaunch()
    try {
        val started = System.nanoTime()
        ProviderRegistryLauncher(ProviderRegistryLauncherConfig.fromEnvironment(launch.environment("drip")), launch.fixture.clock,
            refreshDeadline = Duration.ofSeconds(1)).start().use { launcher ->
            val elapsed = Duration.ofNanos(System.nanoTime() - started)
            check(elapsed < Duration.ofSeconds(6)) { "a dripping snapshot held startup for $elapsed" }
            val ready = get(launcher.port, "/ready", token = null)
            check(ready.statusCode() == 503 && ready.body().contains("CATALOGUE_NOT_LOADED"))
        }
    } finally {
        launch.snapshots.stop(0)
    }
}

internal fun providerRegistryLauncherAdmission() {
    val launch = PregLaunch()
    try {
        val application = ProviderApplication("p".repeat(22), ProviderRole.PID_PROVIDER,
            "https://provider.bg-open-wallet.test", "a".repeat(64))
        val apply = RegistryCommand("c".repeat(21) + "1", RegistryAction.APPLY, 0, application)
        val approve = RegistryCommand("c".repeat(21) + "2", RegistryAction.APPROVE, 1, application)
        fun approval(command: RegistryCommand, role: ApprovalRole): String {
            val signed = launch.signed(command, role)
            val signature = CatalogueFixture.sign(if (role == ApprovalRole.MAKER) launch.maker else launch.checker,
                FourEyes.signingInput("REGISTRAR", role, signed.principal, command.digest(), signed.expiresAt))
            return """{"principal":"${signed.principal}","expires_at":"${signed.expiresAt}","signature":"${
                Base64.getUrlEncoder().withoutPadding().encodeToString(signature)}"}"""
        }
        fun body(command: RegistryCommand, checker: Boolean) =
            """{"command_id":"${command.commandId}","action":"${command.action}","expected_version":${command.expectedVersion},""" +
                """"provider_id":"${application.providerId}","role":"${application.role}","endpoint":"${application.endpoint}",""" +
                """"public_key_sha256":"${application.publicKeySha256}","maker":${approval(command, ApprovalRole.MAKER)}""" +
                (if (checker) ""","checker":${approval(command, ApprovalRole.CHECKER)}""" else "") + "}"
        fun post(port: Int, body: String, token: String? = PREG_ADMIN_TOKEN, type: String = "application/json"): HttpResponse<String> {
            val builder = HttpRequest.newBuilder(URI("http://127.0.0.1:$port/v1/providers")).timeout(Duration.ofSeconds(10))
                .header("Content-Type", type).POST(HttpRequest.BodyPublishers.ofString(body))
            if (token != null) builder.header("Authorization", "Bearer $token")
            return HttpClient.newHttpClient().send(builder.build(), HttpResponse.BodyHandlers.ofString())
        }
        // Without an admin token the listener stays read-only.
        ProviderRegistryLauncher(ProviderRegistryLauncherConfig.fromEnvironment(launch.environment()), launch.fixture.clock)
            .start().use { check(post(it.port, body(apply, checker = false)).statusCode() == 404) }

        val config = ProviderRegistryLauncherConfig.fromEnvironment(launch.environment().apply {
            put("BGOW_PREG_ADMIN_TOKEN", PREG_ADMIN_TOKEN)
        })
        check(PREG_ADMIN_TOKEN !in config.toString())
        ProviderRegistryLauncher(config, launch.fixture.clock).start().use { launcher ->
            val port = launcher.port
            val valid = body(apply, checker = false)
            check(post(port, valid, token = null).statusCode() == 401)
            check(post(port, valid, token = PREG_TOKEN).statusCode() == 401) { "the consumer token must not admit providers" }
            check(get(port, "/v1/providers", token = PREG_ADMIN_TOKEN).statusCode() == 405)
            check(post(port, valid, type = "text/plain").statusCode() == 415)
            check(post(port, valid + " ".repeat(20_000)).statusCode() == 413)
            listOf("", "[]", "{}", valid.dropLast(1), valid + "x", valid.replaceFirst("{", """{"extra":1,"""),
                valid.replaceFirst("{", """{"action":"APPLY","""), valid.replace(""""expected_version":0""", """"expected_version":"0""""),
                valid.replace("PID_PROVIDER", "pid_provider"), valid.replace("https://", "http://"),
                valid.replace(""""principal":"maker",""", ""), body(apply, checker = true), body(approve, checker = false),
            ).forEach { check(post(port, it).statusCode() == 400) { "malformed admission accepted: $it" } }
            // The admin token alone authorises nothing: the maker approval must verify.
            val signature = Regex(""""signature":"[^"]+"""")
            val forged = post(port, signature.replace(valid, """"signature":"${"A".repeat(86)}""""))
            check(forged.statusCode() == 403 && forged.body() == """{"error":"APPROVAL_REQUIRED"}""") { forged.body() }
            check(get(port, "/v1/providers/${application.providerId}").statusCode() == 404)

            val applied = post(port, valid)
            check(applied.statusCode() == 201 && applied.body().contains(""""state":"APPLIED"""")) { applied.body() }
            check(post(port, valid).let { it.statusCode() == 409 && it.body() == """{"error":"REPLAY"}""" })
            val approved = post(port, body(approve, checker = true))
            check(approved.statusCode() == 200 && approved.body().contains(""""state":"REGISTERED"""")) { approved.body() }
            check(get(port, "/v1/providers/${application.providerId}").body().contains(""""version":2"""))
        }
    } finally {
        launch.snapshots.stop(0)
    }
}

internal fun providerRegistryLauncherConfigFailsClosed() {
    val launch = PregLaunch()
    try {
        fun refusal(mutate: MutableMap<String, String>.() -> Unit): String {
            val environment = launch.environment().apply(mutate)
            val failure = runCatching { ProviderRegistryLauncherConfig.fromEnvironment(environment) }.exceptionOrNull()
            check(failure is LaunchConfigurationException) { "expected launch refusal, got $failure" }
            val message = checkNotNull(failure.message)
            environment.values.filter { it.length >= 8 }.forEach { check(it !in message) { "refusal echoed a value" } }
            return message
        }
        check(refusal { remove("BGOW_PREG_CONSUMER_TOKEN") }.endsWith("BGOW_PREG_CONSUMER_TOKEN"))
        check(refusal { put("BGOW_PREG_CONSUMER_TOKEN", "too-short-token") }.endsWith("BGOW_PREG_CONSUMER_TOKEN"))
        check(refusal { put("BGOW_PREG_CATALOGUE_SNAPSHOT_URL", "http://catalogue.internal/snapshots/current") }
            .endsWith("BGOW_PREG_CATALOGUE_SNAPSHOT_URL"))
        check(refusal { put("BGOW_PREG_ADMIN_TOKEN", "too-short-token") }.endsWith("BGOW_PREG_ADMIN_TOKEN"))
        check(refusal { put("BGOW_PREG_ADMIN_TOKEN", PREG_TOKEN) }.endsWith("BGOW_PREG_ADMIN_TOKEN"))
        // Non-loopback binds need the explicit override; a malformed override is itself refused.
        listOf("0.0.0.0", "::", "192.0.2.10").forEach { host ->
            check(refusal { put("BGOW_PREG_HOST", host) }.contains("BGOW_PREG_ALLOW_NON_LOOPBACK=true"))
            check(refusal { put("BGOW_PREG_HOST", host); put("BGOW_PREG_ALLOW_NON_LOOPBACK", "false") }
                .contains("BGOW_PREG_ALLOW_NON_LOOPBACK=true"))
        }
        check(refusal { put("BGOW_PREG_ALLOW_NON_LOOPBACK", "yes") }.endsWith("BGOW_PREG_ALLOW_NON_LOOPBACK"))
        check(ProviderRegistryLauncherConfig.fromEnvironment(launch.environment().apply {
            put("BGOW_PREG_HOST", "0.0.0.0"); put("BGOW_PREG_ALLOW_NON_LOOPBACK", "true")
        }).bindAddress.address.isAnyLocalAddress)
        check(refusal { put("BGOW_PLANNED_TEARDOWN", "tomorrow") }.endsWith("BGOW_PLANNED_TEARDOWN"))
        check(refusal { put("BGOW_PREG_APPROVAL_PRINCIPALS", "maker:OWNER:AAAA") }.endsWith("BGOW_PREG_APPROVAL_PRINCIPALS"))
        check(refusal { put("BGOW_PREG_CATALOGUE_WORKLOAD", "catalogue") }.endsWith("BGOW_PREG_CATALOGUE_WORKLOAD"))
        check(refusal { remove("BGOW_CATALOGUE_RULEBOOKS") }.endsWith("BGOW_CATALOGUE_RULEBOOKS"))
        val distant = launch.environment().apply {
            put("BGOW_PLANNED_TEARDOWN", launch.fixture.clock.instant().plusSeconds(40L * 86_400).toString())
        }
        val failure = runCatching {
            ProviderRegistryLauncher(ProviderRegistryLauncherConfig.fromEnvironment(distant), launch.fixture.clock).close()
        }.exceptionOrNull()
        check(failure is LaunchConfigurationException && failure.message!!.endsWith("BGOW_PLANNED_TEARDOWN"))
    } finally {
        launch.snapshots.stop(0)
    }
}
