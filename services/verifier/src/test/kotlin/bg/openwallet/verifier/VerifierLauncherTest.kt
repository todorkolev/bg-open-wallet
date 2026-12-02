package bg.openwallet.verifier

import bg.openwallet.validationservice.LocalStatus
import java.io.ByteArrayOutputStream
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.charset.StandardCharsets.US_ASCII
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.security.KeyPair
import java.security.KeyStore
import java.security.Signature
import java.time.Duration
import java.time.Instant
import java.util.zip.Deflater

private val LAUNCH_START = Instant.parse("2026-08-22T22:40:00Z")
private const val LAUNCH_TOKEN = "launcher-token-AAAAAAAAAAAAAAAAAAAAAAAAAAAA"

internal val verifierLauncherTests = linkedMapOf<String, () -> Unit>(
    "verifier-main-launcher-health-control-and-refusal" to ::verifierLauncherServes,
    "verifier-main-launcher-config-fails-closed" to ::verifierLauncherConfigFailsClosed,
    "verifier-main-signed-pid-status-projection" to ::verifierSignedPidStatusProjection,
)

private class LaunchMaterial(val directory: Path) {
    val entropy = SystemEntropy()
    val projectionKey: KeyPair = entropy.p256KeyPair()
    val statusKey: KeyPair = entropy.p256KeyPair()
    val issuer: KeyPair = entropy.p256KeyPair()
    val environment = linkedMapOf<String, String>()

    init {
        val root = entropy.p256KeyPair()
        val leaf = entropy.p256KeyPair()
        val trustRoot = certificate("Synthetic RP CA", "Synthetic RP CA", root, root, true, 31, LAUNCH_START)
        val accessLeaf = certificate("Synthetic RP CA", "Synthetic RP", leaf, root, false, 32, LAUNCH_START)
        val access = directory.resolve("rp-access.p12")
        val password = charArrayOf()
        KeyStore.getInstance("PKCS12").apply {
            load(null, password)
            setEntry("rp-access", KeyStore.PrivateKeyEntry(leaf.private, arrayOf(accessLeaf, trustRoot)),
                KeyStore.PasswordProtection(password))
            Files.newOutputStream(access).use { store(it, password) }
        }
        Files.setPosixFilePermissions(access, PosixFilePermissions.fromString("rw-------"))
        val pidRoot = entropy.p256KeyPair()
        val pidRootCert = certificate("PID root", "PID root", pidRoot, pidRoot, true, 33, LAUNCH_START)
        val binding = loadSyntheticPidRpAccess(access).projection
        val projection = registryProjection(binding, projectionKey, LAUNCH_START, "REGISTERED").toString(US_ASCII)
        environment += mapOf(
            "BGOW_RUN_ID" to LOOPBACK_RUN,
            "BGOW_VERIFIER_HOST" to "127.0.0.1",
            "BGOW_VERIFIER_PORT" to "0",
            "BGOW_VERIFIER_BACKEND_TOKEN" to LAUNCH_TOKEN,
            "BGOW_VERIFIER_RP_ACCESS_P12" to access.toString(),
            "BGOW_VERIFIER_PID_ROOT_CERT_DER" to write("pid-root.der", pidRootCert.encoded).toString(),
            "BGOW_VERIFIER_PID_ISSUER_SPKI_FILES" to write("pid-issuer.spki", issuer.public.encoded).toString(),
            "BGOW_VERIFIER_RP_PROJECTION_SIGNER_SPKI" to write("rp-projection.spki", projectionKey.public.encoded).toString(),
            "BGOW_VERIFIER_RP_PROJECTION_PATH" to write("rp-projection.json",
                CanonicalJson.bytes(listOf(projection))).toString(),
            "BGOW_VERIFIER_PID_STATUS_SIGNER_SPKI" to write("pid-status.spki", statusKey.public.encoded).toString(),
            "BGOW_VERIFIER_PID_STATUS_PATH" to directory.resolve("pid-status.jws").toString(),
        )
    }

    fun write(name: String, bytes: ByteArray): Path = directory.resolve(name).also { Files.write(it, bytes) }
}

private fun <T> withLaunchMaterial(action: (LaunchMaterial) -> T): T {
    val directory = Files.createTempDirectory("verifier-launcher-")
    try {
        return action(LaunchMaterial(directory))
    } finally {
        directory.toFile().deleteRecursively()
    }
}

private fun verifierLauncherServes() = withLaunchMaterial { material ->
    val config = VerifierLauncherConfig.fromEnvironment(material.environment)
    check(LAUNCH_TOKEN !in config.toString())
    VerifierLauncher(config, MutableClock(LAUNCH_START), Duration.ofSeconds(1)).start().use { launcher ->
        val client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build()
        fun send(path: String, method: String = "GET", body: String? = null, authorized: Boolean = false): HttpResponse<String> {
            val builder = HttpRequest.newBuilder(URI("http://127.0.0.1:${launcher.port}$path")).timeout(Duration.ofSeconds(10))
                .method(method, body?.let(HttpRequest.BodyPublishers::ofString) ?: HttpRequest.BodyPublishers.noBody())
            if (body != null) builder.header("Content-Type", "application/json")
            if (authorized) builder.header("Authorization", "Bearer $LAUNCH_TOKEN").header("X-BGOW-Run", LOOPBACK_RUN)
            return client.send(builder.build(), HttpResponse.BodyHandlers.ofString())
        }
        val health = send("/health")
        check(health.statusCode() == 200 && health.body() == """{"status":"UP"}""") { "health ${health.statusCode()}" }
        check(send("/health", "POST", "{}").statusCode() == 405)
        val start = """{"channel":"ONLINE_OPENID4VP","requestedClaims":["family_name","given_name","personal_administrative_number"]}"""
        val created = send("/v1/presentations", "POST", start, authorized = true)
        check(created.statusCode() == 201) { "start ${created.statusCode()} ${created.body()}" }
        val requestId = StrictJson.objectValue(created.body().toByteArray()).getValue("requestId") as String
        check(send("/oid4vp/request/$requestId").statusCode() == 200)
        val anonymous = send("/v1/presentations", "POST", start)
        check(anonymous.statusCode() == 403 && anonymous.body() == """{"error":"RP_REVOKED"}""")
        check(send("/v1/presentations/ready", authorized = true).statusCode() == 200)
        check(send("/unknown").statusCode() == 404)
    }
}

private fun verifierLauncherConfigFailsClosed() = withLaunchMaterial { material ->
    fun refusal(mutate: MutableMap<String, String>.() -> Unit): String {
        val environment = LinkedHashMap(material.environment).apply(mutate)
        val failure = runCatching { VerifierLauncherConfig.fromEnvironment(environment) }.exceptionOrNull()
        check(failure is VerifierLaunchException) { "expected launch refusal, got $failure" }
        val message = checkNotNull(failure.message)
        environment.values.filter { it.length >= 8 }.forEach { check(it !in message) { "refusal echoed a configured value" } }
        return message
    }
    check(refusal { remove("BGOW_VERIFIER_BACKEND_TOKEN") }.endsWith("BGOW_VERIFIER_BACKEND_TOKEN"))
    check(refusal { put("BGOW_VERIFIER_BACKEND_TOKEN", "short-secret-value") }.endsWith("BGOW_VERIFIER_BACKEND_TOKEN"))
    check(refusal { put("BGOW_RUN_ID", "not-a-run") }.endsWith("BGOW_RUN_ID"))
    check(refusal { put("BGOW_VERIFIER_HOST", "0.0.0.0") }.endsWith("BGOW_VERIFIER_HOST"))
    check(refusal { put("BGOW_VERIFIER_PORT", "70000") }.endsWith("BGOW_VERIFIER_PORT"))
    check(refusal { put("BGOW_VERIFIER_PORTAL_USE_CASES", "RP-UNKNOWN") }.endsWith("BGOW_VERIFIER_PORTAL_USE_CASES"))
    check(refusal { put("BGOW_VERIFIER_RP_PROJECTION_PATH", "relative.json") }.endsWith("BGOW_VERIFIER_RP_PROJECTION_PATH"))
    val access = Path.of(material.environment.getValue("BGOW_VERIFIER_RP_ACCESS_P12"))
    Files.setPosixFilePermissions(access, PosixFilePermissions.fromString("rw-r--r--"))
    check("BGOW_VERIFIER_RP_ACCESS_P12" in refusal { })
    Files.setPosixFilePermissions(access, PosixFilePermissions.fromString("rw-------"))

    // A well-formed environment over a malformed projection publication refuses startup instead of serving.
    material.write("rp-projection.json", "[\"not-a-jws\"]".toByteArray())
    val config = VerifierLauncherConfig.fromEnvironment(material.environment)
    val failure = runCatching { VerifierLauncher(config, MutableClock(LAUNCH_START), Duration.ofSeconds(1)).close() }
        .exceptionOrNull()
    check(failure is VerifierLaunchException && failure.message!!.endsWith("BGOW_VERIFIER_RP_PROJECTION_PATH"))
}

private fun verifierSignedPidStatusProjection() = withLaunchMaterial { material ->
    val path = material.directory.resolve("pid-status.jws")
    val uri = "https://status.bg-open-wallet.test/pid-sd-jwt/v1/$LOOPBACK_RUN/list-1"
    val now = LAUNCH_START
    val projection = SignedPidStatusProjection(LOOPBACK_RUN, material.statusKey.public, path, 10)
    check(projection.resolve(uri, 4, now) == LocalStatus.UNKNOWN) { "missing projection must be UNKNOWN" }
    val packed = ByteArray(16_384 * 2 / 8)
    packed[1] = 0b0000_0001 // entry 4 -> INVALID
    packed[2] = 0b0000_0010 // entry 8 -> SUSPENDED
    fun publish(issuedAt: Instant, key: KeyPair = material.statusKey, lists: Map<String, Any?> =
        mapOf(uri to mapOf("bits" to 2L, "lst" to b64Url(zlib(packed))))) {
        val header = mapOf("alg" to "ES256", "kid" to "demo-pid-status.${b64Url(sha256(material.statusKey.public.encoded))}",
            "typ" to "application/vnd.bg-open-wallet.demo-pid-status.v3+jws")
        val input = "${b64Url(CanonicalJson.bytes(header))}.${b64Url(CanonicalJson.bytes(mapOf("run_id" to LOOPBACK_RUN,
            "iat" to issuedAt.epochSecond, "exp" to issuedAt.epochSecond + 10, "lists" to lists)))}"
        val signature = Signature.getInstance("SHA256withECDSAinP1363Format").run {
            initSign(key.private)
            update(input.toByteArray(US_ASCII))
            sign()
        }
        Files.writeString(path, "$input.${b64Url(signature)}")
    }
    publish(now)
    check(projection.resolve(uri, 0, now) == LocalStatus.VALID)
    check(projection.resolve(uri, 4, now) == LocalStatus.INVALID)
    check(projection.resolve(uri, 8, now) == LocalStatus.SUSPENDED)
    check(projection.resolve(uri.replace(LOOPBACK_RUN, "BBBBBBBBBBBBBBBBBBBBBB"), 0, now) == LocalStatus.UNKNOWN)
    check(projection.resolve(uri, 0, now.plusSeconds(10)) == LocalStatus.UNKNOWN) { "expired projection must be UNKNOWN" }
    publish(now.minusSeconds(1))
    check(projection.resolve(uri, 0, now) == LocalStatus.UNKNOWN) { "rolled-back projection must be UNKNOWN" }
    publish(now.plusSeconds(1), key = material.entropy.p256KeyPair())
    check(projection.resolve(uri, 0, now.plusSeconds(1)) == LocalStatus.UNKNOWN) { "foreign signer must be UNKNOWN" }
}

private fun zlib(bytes: ByteArray): ByteArray {
    val deflater = Deflater(Deflater.DEFAULT_COMPRESSION, false)
    deflater.setInput(bytes)
    deflater.finish()
    val output = ByteArrayOutputStream()
    val buffer = ByteArray(4_096)
    while (!deflater.finished()) output.write(buffer, 0, deflater.deflate(buffer))
    deflater.end()
    return output.toByteArray()
}
