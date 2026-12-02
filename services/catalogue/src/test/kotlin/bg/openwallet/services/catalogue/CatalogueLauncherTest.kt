package bg.openwallet.services.catalogue

import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.file.Files
import java.time.Duration
import java.util.Base64

internal fun catalogueLauncherEnvironment(f: CatalogueFixture, directory: java.nio.file.Path) = linkedMapOf(
    "BGOW_RUN_ID" to f.runId,
    "BGOW_CATALOGUE_RELEASE_SIGNER_SPKI" to Base64.getEncoder().encodeToString(f.releaseSigner.public.encoded),
    "BGOW_CATALOGUE_RULEBOOKS" to f.rulebook,
    "BGOW_CATALOGUE_STANDARD_PINS" to f.pin,
    "BGOW_CATALOGUE_STATE_DIR" to directory.toString(),
    "BGOW_CATALOGUE_HOST" to "127.0.0.1",
    "BGOW_CATALOGUE_PORT" to "0",
)

internal fun catalogueLauncherServes() {
    val f = CatalogueFixture()
    val directory = Files.createTempDirectory("catalogue-launcher-")
    try {
        val config = CatalogueLauncherConfig.fromEnvironment(catalogueLauncherEnvironment(f, directory))
        CatalogueLauncher(config, f.clock).start().use { launcher ->
            val client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build()
            fun send(path: String, method: String = "GET"): HttpResponse<ByteArray> = client.send(
                HttpRequest.newBuilder(URI("http://127.0.0.1:${launcher.port}$path")).timeout(Duration.ofSeconds(10))
                    .method(method, HttpRequest.BodyPublishers.noBody()).build(),
                HttpResponse.BodyHandlers.ofByteArray(),
            )
            val health = send("/health")
            check(health.statusCode() == 200 && health.body().decodeToString() == """{"status":"UP"}""")
            val notReady = send("/ready")
            check(notReady.statusCode() == 503 && notReady.body().decodeToString().contains("MISSING"))
            check(send("/snapshots/current").statusCode() == 404)

            val envelope = f.envelope()
            val admitted = CataloguePublication(directory, f.verifier(), FourEyes("CATALOGUE", emptyList()), f.clock, 1)
                .publishFixture(envelope)
            check(send("/ready").statusCode() == 200)
            val current = send("/snapshots/current")
            check(current.statusCode() == 200 && current.body().contentEquals(CataloguePublication.encode(envelope)))
            check(send("/snapshots/${admitted.reference}").statusCode() == 200)
            check(send("/snapshots/${"0".repeat(64)}").statusCode() == 404)
            check(send("/health", "POST").statusCode() == 405)
            check(send("/snapshots/current", "DELETE").statusCode() == 404)
            check(send("/other").statusCode() == 404)
        }
    } finally {
        directory.toFile().deleteRecursively()
    }
}

internal fun catalogueLauncherBoundsConcurrency() {
    configureHttpServerTimeouts()
    listOf("sun.net.httpserver.maxReqTime", "sun.net.httpserver.maxRspTime").forEach {
        check((System.getProperty(it)?.toIntOrNull() ?: 0) > 0) { "$it is not bounded" }
    }
    val f = CatalogueFixture()
    val directory = Files.createTempDirectory("catalogue-launcher-permits-")
    try {
        val config = CatalogueLauncherConfig.fromEnvironment(catalogueLauncherEnvironment(f, directory))
        CatalogueLauncher(config, f.clock, maxConcurrentRequests = 1).start().use { launcher ->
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

internal fun catalogueLauncherConfigFailsClosed() {
    val f = CatalogueFixture()
    val directory = Files.createTempDirectory("catalogue-launcher-config-")
    try {
        val base = catalogueLauncherEnvironment(f, directory)
        fun refusal(mutate: MutableMap<String, String>.() -> Unit): String {
            val environment = LinkedHashMap(base).apply(mutate)
            val failure = runCatching { CatalogueLauncherConfig.fromEnvironment(environment) }.exceptionOrNull()
            check(failure is LaunchConfigurationException) { "expected launch refusal, got $failure" }
            val message = checkNotNull(failure.message)
            environment.values.filter { it.length >= 8 }.forEach { check(it !in message) { "refusal echoed a value" } }
            return message
        }
        check(refusal { remove("BGOW_CATALOGUE_STATE_DIR") }.endsWith("BGOW_CATALOGUE_STATE_DIR"))
        check(refusal { put("BGOW_CATALOGUE_STATE_DIR", directory.resolve("absent").toString()) }.endsWith("BGOW_CATALOGUE_STATE_DIR"))
        check(refusal { put("BGOW_CATALOGUE_RELEASE_SIGNER_SPKI", "bm90LWEta2V5") }.endsWith("BGOW_CATALOGUE_RELEASE_SIGNER_SPKI"))
        check(refusal { put("BGOW_CATALOGUE_STANDARD_PINS", "abc") }.endsWith("BGOW_CATALOGUE_STANDARD_PINS"))
        check(refusal { put("BGOW_CATALOGUE_PORT", "-1") }.endsWith("BGOW_CATALOGUE_PORT"))
        check(refusal { put("BGOW_CATALOGUE_HOST", "catalogue.internal") }.endsWith("BGOW_CATALOGUE_HOST"))
        // Non-loopback binds need the explicit override; a malformed override is itself refused.
        listOf("0.0.0.0", "::", "192.0.2.10").forEach { host ->
            check(refusal { put("BGOW_CATALOGUE_HOST", host) }.contains("BGOW_CATALOGUE_ALLOW_NON_LOOPBACK=true"))
            check(refusal { put("BGOW_CATALOGUE_HOST", host); put("BGOW_CATALOG_ALLOW_NON_LOOPBACK", "false") }
                .contains("BGOW_CATALOG_ALLOW_NON_LOOPBACK=true"))
        }
        check(refusal { put("BGOW_CATALOG_ALLOW_NON_LOOPBACK", "yes") }.endsWith("BGOW_CATALOG_ALLOW_NON_LOOPBACK"))
        check(CatalogueLauncherConfig.fromEnvironment(base + mapOf("BGOW_CATALOGUE_HOST" to "0.0.0.0",
            "BGOW_CATALOG_ALLOW_NON_LOOPBACK" to "true")).bindAddress.address.isAnyLocalAddress)
        check(CatalogueLauncherConfig.fromEnvironment(base + mapOf("BGOW_CATALOGUE_HOST" to "0.0.0.0",
            "BGOW_CATALOGUE_ALLOW_NON_LOOPBACK" to "true",
            "BGOW_CATALOG_ALLOW_NON_LOOPBACK" to "false")).bindAddress.address.isAnyLocalAddress)
        check(refusal { remove("BGOW_RUN_ID") }.endsWith("BGOW_RUN_ID"))
        check(CatalogueLauncherConfig.fromEnvironment(base - "BGOW_CATALOGUE_HOST" - "BGOW_CATALOGUE_PORT")
            .bindAddress.let { it.address.isLoopbackAddress && it.port == 8080 })
    } finally {
        directory.toFile().deleteRecursively()
    }
}
