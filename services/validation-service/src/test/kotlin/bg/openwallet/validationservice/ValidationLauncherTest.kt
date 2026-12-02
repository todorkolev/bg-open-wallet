package bg.openwallet.validationservice

import bg.openwallet.infra.keys.CanonicalJson
import bg.openwallet.infra.keys.JsonArray
import bg.openwallet.infra.keys.JsonObject
import bg.openwallet.infra.keys.JsonString
import bg.openwallet.infra.keys.JsonValue
import bg.openwallet.infra.keys.StrictJson
import java.net.InetAddress
import java.net.Socket
import java.net.URI
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.time.Clock
import java.time.Duration
import java.time.ZoneOffset

private val fixedClock: Clock get() = Clock.fixed(NOW, ZoneOffset.UTC)

private class LauncherFixture : AutoCloseable {
    val ext = ExtFixture()
    val directory: Path = Files.createTempDirectory("svc-val-launcher")
    val mdlIaca: Path = write("mdl-iaca.der", ext.mdlPki.root.encoded)
    val mdlStatusRoot: Path = write("mdl-status-root.der", ext.mdlStatus.chain.root.encoded)
    val ehicRoot: Path = write("ehic-root.der", ext.ehicPki.root.encoded)
    val ehicSignerPin: Path = pin("ehic-signer.sha256", ext.ehicPki.leaf)
    val ehicStatusSignerPin: Path = pin("ehic-status-signer.sha256", ext.ehicStatus.chain.leaf)
    val ehicStatusRoot: Path = write("ehic-status-root.der", ext.ehicStatus.chain.root.encoded)

    fun write(name: String, bytes: ByteArray): Path = directory.resolve(name).also { Files.write(it, bytes) }

    fun pin(name: String, leaf: java.security.cert.X509Certificate): Path = write(name,
        "${java.util.HexFormat.of().formatHex(Oracle.sha(leaf.publicKey.encoded))}\n".toByteArray(StandardCharsets.US_ASCII))

    fun environment(): Map<String, String> = mapOf(
        ValidationLauncherConfig.PORT to "0",
        ValidationLauncherConfig.MDL_IACA_DER to mdlIaca.toString(),
        ValidationLauncherConfig.MDL_STATUS_ROOT_DER to mdlStatusRoot.toString(),
        ValidationLauncherConfig.MDL_STATUS_ISSUER to EXT_ISSUER,
        ValidationLauncherConfig.MDL_STATUS_SIGNER_ID to EXT_STATUS_LOGICAL_ID,
        ValidationLauncherConfig.MDL_STATUS_URI_PREFIX to EXT_STATUS_PREFIX,
        ValidationLauncherConfig.EHIC_ROOT_DER to ehicRoot.toString(),
        ValidationLauncherConfig.EHIC_ISSUER to EXT_ISSUER,
        ValidationLauncherConfig.EHIC_SIGNER_SPKI_FILES to ehicSignerPin.toString(),
        ValidationLauncherConfig.EHIC_STATUS_SIGNER_SPKI_FILES to ehicStatusSignerPin.toString(),
        ValidationLauncherConfig.EHIC_STATUS_ROOT_DER to ehicStatusRoot.toString(),
        ValidationLauncherConfig.EHIC_STATUS_ISSUER to EXT_ISSUER,
        ValidationLauncherConfig.EHIC_STATUS_SIGNER_ID to EXT_STATUS_LOGICAL_ID,
        ValidationLauncherConfig.EHIC_STATUS_URI_PREFIX to EXT_STATUS_PREFIX,
        "PATH" to "/usr/bin",
    )

    override fun close() {
        Files.list(directory).use { entries -> entries.forEach(Files::delete) }
        Files.delete(directory)
    }
}

private fun configRejected(environment: Map<String, String>, fragment: String) {
    val failure = runCatching { ValidationLauncherConfig.fromEnvironment(environment, fixedClock) }.exceptionOrNull()
    check(failure is ValidationLauncherConfigException && failure.message.orEmpty().contains(fragment)) {
        "expected config failure containing '$fragment', got $failure"
    }
}

private fun launcherConfigFailsClosed() {
    LauncherFixture().use { fixture ->
        val base = fixture.environment()
        val config = ValidationLauncherConfig.fromEnvironment(base, fixedClock)
        check(config.bindHost == "127.0.0.1" && config.port == 0 && config.trust.mdl != null && config.trust.ehic != null)
        // Only EHIC configured is admitted; mDL then stays unconfigured.
        val ehicOnly = base.filterKeys { !it.startsWith("BGOW_VAL_MDL_") }
        check(ValidationLauncherConfig.fromEnvironment(ehicOnly, fixedClock).trust.mdl == null)

        configRejected(base + ("BGOW_ENVIRONMENT" to "PrOdUcTiOn"), ValidationLauncherConfig.WORKLOAD_TOKEN)
        val prod = base + ("BGOW_ENVIRONMENT" to " pRoD ")
        configRejected(prod, ValidationLauncherConfig.WORKLOAD_TOKEN)
        check(ValidationLauncherConfig.fromEnvironment(prod + (ValidationLauncherConfig.WORKLOAD_TOKEN to "fixture-token"), fixedClock)
            .admits(listOf("Bearer fixture-token")))
        configRejected(base + ("BGOW_ENVIRONMENT" to "produciton"), "BGOW_ENVIRONMENT")
        configRejected(base + (ValidationLauncherConfig.WORKLOAD_TOKEN to "bad token"), ValidationLauncherConfig.WORKLOAD_TOKEN)
        configRejected(mapOf("PATH" to "/usr/bin"), "no credential trust configured")
        configRejected(base + ("BGOW_VAL_TRUST_ANCHOR_URL" to "https://evil.example/root.der"), "unknown configuration keys")
        configRejected(base - ValidationLauncherConfig.MDL_IACA_DER, ValidationLauncherConfig.MDL_IACA_DER)
        configRejected(base - ValidationLauncherConfig.EHIC_ISSUER, ValidationLauncherConfig.EHIC_ISSUER)
        configRejected(base - ValidationLauncherConfig.EHIC_STATUS_ROOT_DER, ValidationLauncherConfig.EHIC_STATUS_ROOT_DER)
        configRejected(base + (ValidationLauncherConfig.MDL_IACA_DER to "relative/iaca.der"), "absolute")
        configRejected(base + (ValidationLauncherConfig.MDL_IACA_DER to fixture.directory.resolve("absent.der").toString()),
            "regular file")
        val pem = fixture.write("iaca.pem", ("-----BEGIN CERTIFICATE-----\n" +
            java.util.Base64.getMimeEncoder().encodeToString(fixture.ext.mdlPki.root.encoded) +
            "\n-----END CERTIFICATE-----\n").toByteArray(StandardCharsets.US_ASCII))
        configRejected(base + (ValidationLauncherConfig.MDL_IACA_DER to pem.toString()), "exact DER")
        val garbage = fixture.write("garbage.der", byteArrayOf(0x30, 0x03, 0x02, 0x01, 0x01))
        configRejected(base + (ValidationLauncherConfig.EHIC_ROOT_DER to garbage.toString()), "X.509")
        val leaf = fixture.write("leaf.der", fixture.ext.mdlPki.leaf.encoded)
        configRejected(base + (ValidationLauncherConfig.MDL_IACA_DER to leaf.toString()), "CA")
        configRejected(base + (ValidationLauncherConfig.MDL_STATUS_URI_PREFIX to "http://attest.example/"), "https")
        configRejected(base + (ValidationLauncherConfig.MDL_STATUS_BITS to "3"), "1 or 2")
        configRejected(base + (ValidationLauncherConfig.MDL_REQUIRE_DS_CRL to "yes"), "true or false")
        configRejected(base + (ValidationLauncherConfig.EHIC_ISSUER to "http://attest.example"), "https")
        // The EHIC signer leaf must be pinned; a pin file holds exactly one lowercase hex digest.
        val signerPins = ValidationLauncherConfig.EHIC_SIGNER_SPKI_FILES
        configRejected(base - signerPins, "$signerPins is required")
        configRejected(base + (signerPins to "relative.sha256"), "absolute")
        configRejected(base + (signerPins to "${fixture.ehicSignerPin},"), signerPins)
        configRejected(base + (signerPins to fixture.directory.resolve("absent.sha256").toString()), "regular file")
        configRejected(base + (signerPins to List(17) { fixture.ehicSignerPin }.joinToString(",")), "more than")
        for (text in listOf("", "ab", "A".repeat(64), "a".repeat(64) + "\n\n")) {
            val file = fixture.write("bad.sha256", text.toByteArray(StandardCharsets.US_ASCII))
            configRejected(base + (signerPins to file.toString()), "lowercase hex SHA-256")
            configRejected(base + (ValidationLauncherConfig.EHIC_STATUS_SIGNER_SPKI_FILES to file.toString()),
                "lowercase hex SHA-256")
        }
        val pinned = checkNotNull(config.trust.ehic)
        check(pinned.signerSpkiSha256.single() in Files.readString(fixture.ehicSignerPin) &&
            pinned.status.signerSpkiSha256.single() in Files.readString(fixture.ehicStatusSignerPin))
        // Without its own pins the status list must be signed by a pinned document signer.
        val sharedPins = ValidationLauncherConfig.fromEnvironment(
            base - ValidationLauncherConfig.EHIC_STATUS_SIGNER_SPKI_FILES, fixedClock).trust.ehic
        check(sharedPins?.status?.signerSpkiSha256 == pinned.signerSpkiSha256)
        check(config.trust.mdl.status.signerSpkiSha256.isEmpty())
        configRejected(base + (ValidationLauncherConfig.PORT to "65536"), "out of range")
        configRejected(base + (ValidationLauncherConfig.PORT to "80a"), "decimal")
        configRejected(base + (ValidationLauncherConfig.BIND_HOST to "localhost"), "IP literal")
        configRejected(base + (ValidationLauncherConfig.BIND_HOST to "0.0.0.0"), "non-loopback")
        configRejected(base + (ValidationLauncherConfig.MDL_STATUS_ISSUER to " $EXT_ISSUER"), "blank or padded")
        check(ValidationLauncherConfig.fromEnvironment(base + mapOf(ValidationLauncherConfig.BIND_HOST to "0.0.0.0",
            ValidationLauncherConfig.ALLOW_NON_LOOPBACK to "true"), fixedClock).bindHost == "0.0.0.0")
        // An anchor outside its validity interval at startup is refused.
        val late = Clock.fixed(NOW.plusSeconds(365L * 86_400 * 10), ZoneOffset.UTC)
        val lateFailure = runCatching { ValidationLauncherConfig.fromEnvironment(base, late) }.exceptionOrNull()
        check(lateFailure is ValidationLauncherConfigException && lateFailure.message.orEmpty().contains("validity"))
    }
    println("PROOF launcher refuses unknown, partial, relative, PEM, non-CA, expired and non-loopback configuration")
}

private class Reply(val status: Int, val body: String, val headers: Map<String, List<String>>) {
    fun json(): JsonObject = StrictJson.parse(body.toByteArray(StandardCharsets.UTF_8)) as JsonObject
    fun text(name: String): String = (json().members[name] as JsonString).value
}

private fun send(
    port: Int, method: String, path: String, body: String? = null, contentType: String = "application/json",
    authorization: String? = null,
): Reply {
    val client = java.net.http.HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build()
    client.use { http ->
        val builder = HttpRequest.newBuilder(URI.create("http://127.0.0.1:$port$path")).timeout(Duration.ofSeconds(30))
        authorization?.let { builder.header("Authorization", it) }
        if (body != null) builder.header("Content-Type", contentType)
        builder.method(method, body?.let { HttpRequest.BodyPublishers.ofString(it) } ?: HttpRequest.BodyPublishers.noBody())
        val response = http.send(builder.build(), HttpResponse.BodyHandlers.ofString())
        return Reply(response.statusCode(), response.body(), response.headers().map())
    }
}

private fun rawStatus(port: Int, request: String, body: ByteArray = ByteArray(0)): Int =
    Socket(InetAddress.getLoopbackAddress(), port).use { socket ->
        socket.soTimeout = 15_000
        socket.getOutputStream().apply {
            write(request.toByteArray(StandardCharsets.US_ASCII))
            write(body)
            flush()
        }
        val line = socket.getInputStream().bufferedReader(StandardCharsets.US_ASCII).readLine().orEmpty()
        line.split(' ').getOrNull(1)?.toIntOrNull() ?: -1
    }

private fun json(vararg members: Pair<String, Any>): String {
    fun value(item: Any): JsonValue = when (item) {
        is JsonValue -> item
        is String -> JsonString(item)
        is Collection<*> -> JsonArray(item.map { value(it as Any) }.toMutableList())
        is Map<*, *> -> JsonObject(LinkedHashMap(item.entries.associate { (k, v) -> k as String to value(v as Any) }))
        else -> error("unsupported $item")
    }
    return CanonicalJson.bytes(JsonObject(LinkedHashMap(members.associate { (k, v) -> k to value(v) })))
        .toString(StandardCharsets.UTF_8)
}

private fun launcherHttpSurface() {
    LauncherFixture().use { fixture ->
        val config = ValidationLauncherConfig.fromEnvironment(fixture.environment(), fixedClock)
        ValidationHttpServer(config, fixedClock).start().use { server ->
            val port = server.port
            check(port > 0)
            val health = send(port, "GET", "/health")
            check(health.status == 200 && health.body == "{\"credential_types\":[\"EHIC_SD_JWT_VC\",\"MDL_MDOC\"],\"status\":\"UP\"}") {
                "health ${health.status} ${health.body}"
            }
            check(health.headers["cache-control"] == listOf("no-store"))

            val ext = fixture.ext
            fun mdlBody(
                deviceResponse: ByteArray = mdlDeviceResponse(issueMdl(ext.mdlPki, ext.device), ext.device),
                status: ByteArray = ext.mdlStatus.jwt(EXT_MDL_STATUS_URI),
                extra: Map<String, Any> = emptyMap(),
            ): String = json(
                "artefact_type" to "MDL_MDOC",
                "device_response" to Oracle.b64(deviceResponse),
                "document_signer_crl" to Oracle.b64(ext.mdlPki.crl()),
                "requested_elements" to ExtendedCredentialProfile.MDL_ELEMENTS,
                "session_binding" to mapOf("client_id" to EXT_CLIENT_ID, "kind" to "OPENID4VP", "nonce" to EXT_NONCE,
                    "response_uri" to EXT_RESPONSE_URI),
                "status_list_jwt" to status.toString(StandardCharsets.US_ASCII),
                *extra.toList().toTypedArray(),
            )
            fun ehicBody(
                presentation: ByteArray = ehicPresentation(issueEhic(ext.ehicPki, ext.device), ext.device),
                status: ByteArray = ext.ehicStatus.jwt(EXT_EHIC_STATUS_URI),
            ): String = json(
                "artefact_type" to "EHIC_SD_JWT_VC",
                "audience" to EXT_AUDIENCE,
                "nonce" to EXT_NONCE,
                "presentation" to presentation.toString(StandardCharsets.US_ASCII),
                "requested_claims" to ExtendedCredentialProfile.EHIC_CLAIMS,
                "status_list_jwt" to status.toString(StandardCharsets.US_ASCII),
            )

            val mdl = send(port, "POST", "/v1/validate", mdlBody())
            check(mdl.status == 200 && mdl.text("result") == "VALID") { "mdl ${mdl.status} ${mdl.body}" }
            check(mdl.text("policy_id") == ValidationService.MDL_POLICY_ID && mdl.text("validated_at") == NOW.toString())
            val ehic = send(port, "POST", "/v1/validate", ehicBody())
            check(ehic.status == 200 && ehic.text("result") == "VALID") { "ehic ${ehic.status} ${ehic.body}" }
            check(ehic.text("artefact_type") == "EHIC SD-JWT VC")

            val revoked = send(port, "POST", "/v1/validate", mdlBody(status = ext.mdlStatus.jwt(EXT_MDL_STATUS_URI, value = 1)))
            check(revoked.status == 200 && revoked.text("result") == "INVALID" && revoked.body.contains("\"REVOKED\""))
            val foreignIssuer = extIssuerPki("Foreign", null)
            val wrongAnchor = send(port, "POST", "/v1/validate",
                ehicBody(ehicPresentation(issueEhic(foreignIssuer, ext.device), ext.device)))
            check(wrongAnchor.status == 200 && wrongAnchor.text("result") == "INVALID" &&
                wrongAnchor.body.contains("CHAIN_FAILED")) { wrongAnchor.body }
            val unpinnedLeaf = extIssuerPki("EHIC", null, under = ext.ehicPki)
            val unpinned = send(port, "POST", "/v1/validate",
                ehicBody(ehicPresentation(issueEhic(unpinnedLeaf, ext.device), ext.device)))
            check(unpinned.status == 200 && unpinned.text("result") == "INVALID" &&
                unpinned.body.contains("WRONG_KEY")) { unpinned.body }
            val missingKb = send(port, "POST", "/v1/validate",
                ehicBody(ehicPresentation(issueEhic(ext.ehicPki, ext.device), ext.device, withKb = false)))
            check(missingKb.text("result") == "INVALID" && missingKb.body.contains("BINDING_FAILED"))

            // A caller-supplied trust anchor is a schema violation, never an input to validation.
            val injected = send(port, "POST", "/v1/validate",
                mdlBody(extra = mapOf("trust_anchor" to Oracle.b64(ext.mdlPki.root.encoded))))
            check(injected.status == 400 && injected.text("error") == "VALIDATION_SCHEMA_MISMATCH")
            val duplicate = mdlBody().replaceFirst("{", "{\"artefact_type\":\"MDL_MDOC\",")
            check(send(port, "POST", "/v1/validate", duplicate).status == 400)
            check(send(port, "POST", "/v1/validate", "{\"artefact_type\":").status == 400)
            check(send(port, "POST", "/v1/validate", "[]").status == 400)
            check(send(port, "POST", "/v1/validate", json("artefact_type" to "PID_SD_JWT")).let {
                it.status == 400 && it.text("error") == "VALIDATION_FORMAT_UNSUPPORTED"
            })
            // Standard-alphabet, padded or empty base64 is not the request's base64url-without-padding encoding.
            for (encoded in listOf("++++////", "AAAA=", "")) {
                check(send(port, "POST", "/v1/validate", mdlBody(extra = mapOf("document_signer_crl" to encoded)))
                    .let { it.status == 400 && it.text("error") == "VALIDATION_SCHEMA_MISMATCH" }) { "encoding $encoded" }
            }
            check(send(port, "POST", "/v1/validate", mdlBody(), "text/plain").status == 415)
            check(send(port, "GET", "/v1/validate").let { it.status == 405 && it.headers["allow"] == listOf("POST") })
            check(send(port, "POST", "/health", "{}").status == 405)
            check(send(port, "GET", "/v1/other").status == 404)
            check(send(port, "GET", "/health?trust=x").status == 400)

            val oversize = rawStatus(port, "POST /v1/validate HTTP/1.1\r\nHost: 127.0.0.1\r\n" +
                "Content-Type: application/json\r\nContent-Length: ${ValidationHttpServer.MAX_REQUEST_BYTES + 1}\r\n" +
                "Connection: close\r\n\r\n")
            check(oversize == 413) { "oversize status $oversize" }
            val chunked = rawStatus(port, "POST /v1/validate HTTP/1.1\r\nHost: 127.0.0.1\r\n" +
                "Content-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                "2\r\n{}\r\n0\r\n\r\n".toByteArray(StandardCharsets.US_ASCII))
            check(chunked == 411) { "chunked status $chunked" }
            // The server survives every rejection.
            check(send(port, "GET", "/health").status == 200)
        }
    }
    println("PROOF launcher serves /health and /v1/validate with server-pinned trust, strict JSON and bounded bodies")
}

private fun launcherWorkloadAdmission() {
    LauncherFixture().use { fixture ->
        val token = "test-validation-workload-token"
        val config = ValidationLauncherConfig.fromEnvironment(fixture.environment() + mapOf(
            "BGOW_ENVIRONMENT" to "production", ValidationLauncherConfig.WORKLOAD_TOKEN to token,
        ), fixedClock)
        ValidationHttpServer(config, fixedClock, maxConcurrentRequests = 1).start().use { server ->
            check(send(server.port, "GET", "/health").status == 200)
            check(send(server.port, "POST", "/v1/validate", "{}").status == 401)
            check(send(server.port, "POST", "/v1/validate", "{}", authorization = "Bearer wrong").status == 401)
            check(send(server.port, "POST", "/v1/validate", "{}", authorization = "Bearer $token").status == 400)
            java.net.Socket("127.0.0.1", server.port).use { held ->
                held.soTimeout = 5_000
                val headers = "POST /v1/validate HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n" +
                    "Authorization: Bearer $token\r\nContent-Length: 2\r\n\r\n"
                held.getOutputStream().write((headers + "{").toByteArray(StandardCharsets.US_ASCII))
                held.getOutputStream().flush()
                val deadline = System.nanoTime() + Duration.ofSeconds(5).toNanos()
                while (server.availablePermits() != 0 && System.nanoTime() < deadline) Thread.sleep(5)
                check(server.availablePermits() == 0)
                check(send(server.port, "GET", "/health").status == 503)
                held.getOutputStream().write('}'.code)
                held.getOutputStream().flush()
                check(held.getInputStream().bufferedReader().readLine().contains(" 400 "))
            }
        }
    }
}

internal val launcherTests: Map<String, () -> Unit> = linkedMapOf(
    "validation-launcher-config-fails-closed" to ::launcherConfigFailsClosed,
    "validation-launcher-http-surface" to ::launcherHttpSurface,
    "validation-launcher-workload-admission" to ::launcherWorkloadAdmission,
)
