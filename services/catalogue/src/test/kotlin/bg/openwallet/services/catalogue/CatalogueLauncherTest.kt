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
            val store = CataloguePublication(directory, f.verifier(), FourEyes("CATALOGUE", emptyList()), f.clock, 1)
            val admitted = store.publishFixture(envelope)
            check(send("/ready").statusCode() == 200)
            val current = send("/snapshots/current")
            check(current.statusCode() == 200 && current.body().contentEquals(CataloguePublication.encode(envelope)))
            check(send("/snapshots/${admitted.reference}").statusCode() == 200)
            val renewed = f.envelope(releaseIssuedAt = admitted.releaseIssuedAt.plusNanos(1))
            store.publishFixture(renewed)
            val exact = catalogueSha256(envelope.releaseManifest.toByteArray(Charsets.US_ASCII))
            val old = send("/catalogue/v1/releases/by-digest/$exact")
            check(old.statusCode() == 200 && old.body().contentEquals(CataloguePublication.encode(envelope)))
            check(send("/snapshots/${admitted.reference}").body().contentEquals(CataloguePublication.encode(renewed)))
            store.publishFixture(f.envelope(2, admitted.reference, releaseIssuedAt = admitted.releaseIssuedAt.plusNanos(2)))
            check(send("/snapshots/${admitted.reference}").statusCode() == 410)
            listOf("1", admitted.reference).forEach { release ->
                val historical = send("/catalogue/v1/releases/$release")
                check(historical.statusCode() == 200 && historical.body().contentEquals(CataloguePublication.encode(renewed)))
            }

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

/** R16 #15: Catalogue readiness and snapshot serving succeed when the publication volume is mounted read-only. */
internal fun catalogueLauncherServesReadOnlyVolume() {
    val f = CatalogueFixture()
    val directory = Files.createTempDirectory("catalogue-launcher-ro-")
    val roDirPerms = java.nio.file.attribute.PosixFilePermissions.fromString("r-xr-xr-x")
    val rwDirPerms = java.nio.file.attribute.PosixFilePermissions.fromString("rwxr-xr-x")
    val roFilePerms = java.nio.file.attribute.PosixFilePermissions.fromString("r--r--r--")
    val rwFilePerms = java.nio.file.attribute.PosixFilePermissions.fromString("rw-r--r--")
    try {
        val envelope = f.envelope()
        val admitted = CataloguePublication(directory, f.verifier(), FourEyes("CATALOGUE", emptyList()), f.clock, 1)
            .publishFixture(envelope)
        val expectedBytes = CataloguePublication.encode(envelope)
        val lockFile = directory.resolve(".lock")
        val snapshots = Files.list(directory).use { stream -> stream.filter { it.fileName.toString().endsWith(".snapshot") }.toList() }
        check(snapshots.size == 1)

        // Case 1: Read-only mount WITHOUT .lock file (e.g. baked RO volume with only signed snapshots).
        Files.deleteIfExists(lockFile)
        Files.setPosixFilePermissions(snapshots.single(), roFilePerms)
        Files.setPosixFilePermissions(directory, roDirPerms)
        val config = CatalogueLauncherConfig.fromEnvironment(catalogueLauncherEnvironment(f, directory))
        CatalogueLauncher(config, f.clock).start().use { launcher ->
            val client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build()
            fun get(path: String): HttpResponse<ByteArray> = client.send(
                HttpRequest.newBuilder(URI("http://127.0.0.1:${launcher.port}$path")).timeout(Duration.ofSeconds(10)).GET().build(),
                HttpResponse.BodyHandlers.ofByteArray(),
            )
            check(get("/ready").statusCode() == 200) { "GET /ready must return 200 on read-only volume without .lock" }
            val current = get("/snapshots/current")
            check(current.statusCode() == 200 && current.body().contentEquals(expectedBytes))
            check(get("/snapshots/${admitted.reference}").statusCode() == 200)
            check(!Files.exists(lockFile)) { "read path must never create .lock on publication volume" }
        }

        // Case 2: Read-only mount WITH an existing read-only .lock file.
        Files.setPosixFilePermissions(directory, rwDirPerms)
        Files.write(lockFile, ByteArray(0))
        Files.setPosixFilePermissions(lockFile, roFilePerms)
        Files.setPosixFilePermissions(directory, roDirPerms)
        CatalogueLauncher(config, f.clock).start().use { launcher ->
            val client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build()
            fun get(path: String): HttpResponse<ByteArray> = client.send(
                HttpRequest.newBuilder(URI("http://127.0.0.1:${launcher.port}$path")).timeout(Duration.ofSeconds(10)).GET().build(),
                HttpResponse.BodyHandlers.ofByteArray(),
            )
            check(get("/ready").statusCode() == 200) { "GET /ready must return 200 on read-only volume with read-only .lock" }
            val current = get("/snapshots/current")
            check(current.statusCode() == 200 && current.body().contentEquals(expectedBytes))
        }
        println("PROOF R16-#15 catalogue-read-only-volume ready=200 snapshots=200 lock_absent=200 lock_ro=200")
    } finally {
        runCatching { Files.setPosixFilePermissions(directory, rwDirPerms) }
        runCatching {
            Files.list(directory).use { stream ->
                stream.forEach { file -> runCatching { Files.setPosixFilePermissions(file, rwFilePerms) } }
            }
        }
        directory.toFile().deleteRecursively()
    }
}
