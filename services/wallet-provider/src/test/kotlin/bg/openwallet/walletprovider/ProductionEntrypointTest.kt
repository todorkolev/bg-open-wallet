package bg.openwallet.walletprovider

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import java.io.File
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.time.Duration
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.Base64
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

private const val ENTRYPOINT_CLASS = "bg.openwallet.walletprovider.MainKt"

/**
 * Starts the deployed wallet-provider entrypoint as a separate JVM on the main classpath only,
 * with every input supplied by production environment variables.
 *
 * The hazard this discharges is a startability claim that no process ever proved. It is removed by
 * construction rather than detected: the child classpath contains no test classes, so no test
 * double, in-process bean registration or hand-built collaborator can reach the composition under
 * observation. Whatever answers on the port is what `main()` built from the environment alone.
 */
internal fun productionEntrypointStartability() {
    val mainClasspath = requireNotNull(System.getProperty("bgow.wallet-provider.main-classpath")) {
        "bgow.wallet-provider.main-classpath is required"
    }
    check(mainClasspath.split(File.pathSeparator).none { it.endsWith("/classes/test") }) {
        "production entrypoint probe accidentally included test classes"
    }
    val scratch = Path.of(requireNotNull(System.getProperty("bgow.wallet-provider.test-scratch")) {
        "bgow.wallet-provider.test-scratch is required"
    })
    deleteTree(scratch)
    Files.createDirectories(scratch)

    val java = Path.of(System.getProperty("java.home"), "bin", "java").toString()
    val reserved = listOf("pid.bg-open-wallet.test", "pid.example", "pid.invalid", "pid.localhost", "pid.example.org")
    for (host in listOf(null) + reserved) {
        val rejectedLog = scratch.resolve("invalid-pid-origin.log")
        val rejected = ProcessBuilder(java, "-cp", mainClasspath, ENTRYPOINT_CLASS)
            .redirectErrorStream(true).redirectOutput(rejectedLog.toFile()).also { builder ->
                builder.environment().apply {
                    clear()
                    put("BGOW_ENVIRONMENT", if (host == null) "prod" else "production")
                    host?.let { put("BGOW_PID_PUBLIC_ORIGIN", "https://$it") }
                }
            }.start()
        try {
            check(rejected.waitFor(5, TimeUnit.SECONDS) && rejected.exitValue() != 0)
            val reason = if (host == null) "is required in production" else "must use a public hostname"
            check("BGOW_PID_PUBLIC_ORIGIN $reason" in Files.readString(rejectedLog))
        } finally {
            if (rejected.isAlive) rejected.destroyForcibly()
        }
    }

    val keyProbes = AtomicInteger()
    val keyOperations = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).also { server ->
        server.createContext("/readyz") { exchange -> keyReadiness(exchange, keyProbes) }
        server.start()
    }
    val childLog = scratch.resolve("main.log")
    val servicePort = ephemeralPort()
    val unreachableDatabasePort = ephemeralPort()
    val runStart = Instant.now().truncatedTo(ChronoUnit.SECONDS)
    val child = ProcessBuilder(
        java, "-cp", mainClasspath, ENTRYPOINT_CLASS,
    ).redirectErrorStream(true).redirectOutput(childLog.toFile()).also { builder ->
        builder.environment().apply {
            clear()
            put("BGOW_ENVIRONMENT", "production")
            put("BGOW_PID_PUBLIC_ORIGIN", "https://pid.wallet.egov.bg:443")
            put("BGOW_SELFCARE_HOST", "selfcare.staging.wallet.egov.bg")
            put("BGOW_RUN_ID", "AAAAAAAAAAAAAAAAAAAAAA")
            put("BGOW_PLANNED_TEARDOWN", runStart.plus(Duration.ofDays(2)).toString())
            put("BGOW_STATUS_ROOT_NOT_AFTER", runStart.plus(Duration.ofDays(60)).toString())
            put("BGOW_WALLET_VERSION", "1.0.0-production-entrypoint")
            put("BGOW_WP_PORT", servicePort.toString())
            put("BGOW_WP_JDBC_URL", "jdbc:postgresql://127.0.0.1:$unreachableDatabasePort/wallet_provider")
            put("BGOW_WP_DATABASE_USER", "wallet_provider")
            put("BGOW_WP_DATABASE_PASSWORD", "production-entrypoint")
            put("BGOW_WP_OPS_KEYS_URL", "http://127.0.0.1:${keyOperations.address.port}")
            put("BGOW_WP_OPS_KEYS_TOKEN", "production-entrypoint-token")
            put("BGOW_WP_SYNTHETIC_ADAPTER_PUBLIC_KEY_X509", standardBase64(p256().public.encoded))
            put("BGOW_WP_WIA_SIGNING_X5C", TestSigningMaterial.wiaLeaf)
            put("BGOW_WP_WIA_SIGNING_TRUST_ROOT", TestSigningMaterial.wiaRoot)
            put("BGOW_WP_KA_SIGNING_X5C", TestSigningMaterial.kaLeaf)
            put("BGOW_WP_KA_SIGNING_TRUST_ROOT", TestSigningMaterial.kaRoot)
            put("BGOW_WP_ISSUER_CALLBACK_SECRET", Encoding.base64Url(ByteArray(32) { 1 }))
            put("BGOW_WP_LIFECYCLE_RECEIPT_SECRET", Encoding.base64Url(ByteArray(32) { 2 }))
            put("BGOW_WP_LIFECYCLE_WORKLOAD_AUTHORIZATIONS", workloadAuthorization())
        }
    }.start()

    try {
        val client = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(2))
            .version(HttpClient.Version.HTTP_1_1)
            .build()
        val base = URI("http://127.0.0.1:$servicePort")
        val live = awaitStart(client, base, child, childLog)
        check(live.body() == "{\"status\":\"live\"}") { "unexpected liveness body: ${live.body()}" }
        check(child.isAlive && child.pid() != ProcessHandle.current().pid())

        val ready = client.send(
            HttpRequest.newBuilder(base.resolve("/readyz")).timeout(Duration.ofSeconds(10)).GET().build(),
            HttpResponse.BodyHandlers.ofString(),
        )
        check(ready.statusCode() == 503 && ready.body() == "{\"status\":\"not-ready\"}") {
            "unexpected readiness outcome: ${ready.statusCode()} ${ready.body()}"
        }
        check(keyProbes.get() >= 1) {
            "the started entrypoint never contacted the configured BGOW_WP_OPS_KEYS_URL"
        }
        println(
            "PROOF production-entrypoint entrypoint=$ENTRYPOINT_CLASS process=separate-jvm " +
                "classpath=main-only-no-test-classes inputs=environment-only livez=${live.statusCode()} " +
                "readyz=${ready.statusCode()} ops_keys_probes=${keyProbes.get()} database=unreachable " +
                "readiness=fail-closed",
        )
    } finally {
        if (child.isAlive) {
            child.destroy()
            if (!child.waitFor(5, TimeUnit.SECONDS)) {
                child.destroyForcibly()
                child.waitFor(5, TimeUnit.SECONDS)
            }
        }
        keyOperations.stop(0)
        deleteTree(scratch)
    }
}

private fun awaitStart(
    client: HttpClient,
    base: URI,
    child: Process,
    childLog: Path,
): HttpResponse<String> {
    val request = HttpRequest.newBuilder(base.resolve("/livez")).timeout(Duration.ofSeconds(5)).GET().build()
    val deadline = System.nanoTime() + Duration.ofSeconds(60).toNanos()
    while (System.nanoTime() < deadline) {
        if (!child.isAlive) break
        val response = runCatching { client.send(request, HttpResponse.BodyHandlers.ofString()) }.getOrNull()
        if (response != null && response.statusCode() == 200) return response
        Thread.sleep(50)
    }
    error(
        "production $ENTRYPOINT_CLASS did not serve its production port; alive=${child.isAlive} " +
            "log=${runCatching { Files.readString(childLog) }.getOrDefault("")}",
    )
}

private fun keyReadiness(exchange: HttpExchange, probes: AtomicInteger) {
    exchange.requestBody.use { it.readAllBytes() }
    probes.incrementAndGet()
    exchange.sendResponseHeaders(200, -1)
    exchange.close()
}

private fun workloadAuthorization(): String {
    val key = p256().public as ECPublicKey
    val x = Encoding.base64Url(coordinate(key.w.affineX.toByteArray()))
    val y = Encoding.base64Url(coordinate(key.w.affineY.toByteArray()))
    return listOf(
        "production-entrypoint-credential", "production-entrypoint-workload",
        WalletLifecycleService.EXPECTED_RECIPIENT_AUDIENCE, "production-entrypoint-account",
        "production-entrypoint-unit", LifecycleWorkloadCapability.entries.joinToString(",") { it.name }, x, y,
    ).joinToString("|")
}

private fun coordinate(value: ByteArray): ByteArray {
    val trimmed = value.dropWhile { it == 0.toByte() }.toByteArray()
    check(trimmed.size <= 32)
    return ByteArray(32).also { trimmed.copyInto(it, 32 - trimmed.size) }
}

private fun p256(): KeyPair = KeyPairGenerator.getInstance("EC").run {
    initialize(ECGenParameterSpec("secp256r1"))
    generateKeyPair()
}

private fun standardBase64(value: ByteArray): String = Base64.getEncoder().encodeToString(value)

private fun ephemeralPort(): Int = ServerSocket(0).use { it.localPort }

private fun deleteTree(path: Path) {
    if (!Files.exists(path)) return
    Files.walk(path).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach(Files::delete) }
}
