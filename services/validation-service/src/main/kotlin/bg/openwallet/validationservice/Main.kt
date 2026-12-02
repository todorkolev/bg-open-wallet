package bg.openwallet.validationservice

import bg.openwallet.infra.keys.CanonicalJson
import bg.openwallet.infra.keys.JsonArray
import bg.openwallet.infra.keys.JsonNull
import bg.openwallet.infra.keys.JsonObject
import bg.openwallet.infra.keys.JsonString
import bg.openwallet.infra.keys.JsonValue
import bg.openwallet.infra.keys.StrictJson
import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Clock
import java.time.Instant
import java.util.Base64
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.Semaphore
import java.util.concurrent.TimeUnit
import kotlin.system.exitProcess

/** Startup configuration failure. The launcher never starts with partial or malformed trust. */
class ValidationLauncherConfigException(message: String) : RuntimeException(message)

/**
 * Environment-derived launcher configuration. Trust anchors are DER files pinned by the operator;
 * the HTTP request body can never introduce, replace or extend them.
 */
class ValidationLauncherConfig internal constructor(
    val bindHost: String,
    val port: Int,
    val trust: ExtendedCredentialTrust,
    private val workloadToken: String? = null,
) {
    internal fun admits(authorization: List<String>?): Boolean = workloadToken?.let {
        MessageDigest.isEqual("Bearer $it".toByteArray(StandardCharsets.US_ASCII),
            authorization?.singleOrNull()?.toByteArray(StandardCharsets.UTF_8))
    } ?: true

    companion object {
        const val PREFIX = "BGOW_VAL_"
        const val BIND_HOST = "BGOW_VAL_BIND_HOST"
        const val WORKLOAD_TOKEN = "BGOW_VAL_WORKLOAD_TOKEN"
        const val PORT = "BGOW_VAL_PORT"
        const val ALLOW_NON_LOOPBACK = "BGOW_VAL_ALLOW_NON_LOOPBACK"
        const val MDL_IACA_DER = "BGOW_VAL_MDL_IACA_DER"
        const val MDL_REQUIRE_DS_CRL = "BGOW_VAL_MDL_REQUIRE_DS_CRL"
        const val MDL_STATUS_ROOT_DER = "BGOW_VAL_MDL_STATUS_ROOT_DER"
        const val MDL_STATUS_ISSUER = "BGOW_VAL_MDL_STATUS_ISSUER"
        const val MDL_STATUS_SIGNER_ID = "BGOW_VAL_MDL_STATUS_SIGNER_ID"
        const val MDL_STATUS_URI_PREFIX = "BGOW_VAL_MDL_STATUS_URI_PREFIX"
        const val MDL_STATUS_BITS = "BGOW_VAL_MDL_STATUS_BITS"
        const val EHIC_ROOT_DER = "BGOW_VAL_EHIC_ROOT_DER"
        const val EHIC_ISSUER = "BGOW_VAL_EHIC_ISSUER"
        const val EHIC_SIGNER_SPKI_FILES = "BGOW_VAL_EHIC_SIGNER_SPKI_FILES"
        const val EHIC_STATUS_SIGNER_SPKI_FILES = "BGOW_VAL_EHIC_STATUS_SIGNER_SPKI_FILES"
        const val EHIC_STATUS_ROOT_DER = "BGOW_VAL_EHIC_STATUS_ROOT_DER"
        const val EHIC_STATUS_ISSUER = "BGOW_VAL_EHIC_STATUS_ISSUER"
        const val EHIC_STATUS_SIGNER_ID = "BGOW_VAL_EHIC_STATUS_SIGNER_ID"
        const val EHIC_STATUS_URI_PREFIX = "BGOW_VAL_EHIC_STATUS_URI_PREFIX"
        const val EHIC_STATUS_BITS = "BGOW_VAL_EHIC_STATUS_BITS"

        private val mdlKeys = setOf(MDL_IACA_DER, MDL_REQUIRE_DS_CRL, MDL_STATUS_ROOT_DER, MDL_STATUS_ISSUER,
            MDL_STATUS_SIGNER_ID, MDL_STATUS_URI_PREFIX, MDL_STATUS_BITS)
        private val ehicKeys = setOf(EHIC_ROOT_DER, EHIC_ISSUER, EHIC_SIGNER_SPKI_FILES,
            EHIC_STATUS_SIGNER_SPKI_FILES, EHIC_STATUS_ROOT_DER, EHIC_STATUS_ISSUER,
            EHIC_STATUS_SIGNER_ID, EHIC_STATUS_URI_PREFIX, EHIC_STATUS_BITS)
        private val knownKeys = setOf(BIND_HOST, PORT, ALLOW_NON_LOOPBACK, WORKLOAD_TOKEN) + mdlKeys + ehicKeys
        private const val MAX_SPKI_PINS = 16
        private val spkiSha256 = Regex("^[0-9a-f]{64}$")
        private val ipv4 = Regex("^(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}$")
        private val ipv6 = Regex("^[0-9A-Fa-f:]{2,39}$")

        /** Fails closed on any unknown `BGOW_VAL_` key, partial credential group or unusable anchor. */
        fun fromEnvironment(
            environment: Map<String, String> = System.getenv(),
            clock: Clock = Clock.systemUTC(),
        ): ValidationLauncherConfig {
            val env = environment.filterKeys { it.startsWith(PREFIX) }
            val unknown = env.keys - knownKeys
            if (unknown.isNotEmpty()) fail("unknown configuration keys: ${unknown.sorted()}")
            env.forEach { (key, value) -> if (value.isBlank() || value != value.trim()) fail("$key is blank or padded") }
            when (environment["BGOW_ENVIRONMENT"].orEmpty().trim().lowercase()) {
                "production", "prod" -> if (WORKLOAD_TOKEN !in env) fail("$WORKLOAD_TOKEN is required in production")
                "", "staging", "development", "dev", "synthetic", "test", "local" -> Unit
                else -> fail("Unrecognized BGOW_ENVIRONMENT")
            }
            if (env[WORKLOAD_TOKEN]?.matches(Regex("[A-Za-z0-9._~+/-]{1,2048}={0,2}")) == false) {
                fail("$WORKLOAD_TOKEN is invalid")
            }
            val host = env[BIND_HOST] ?: "127.0.0.1"
            if (!ipv4.matches(host) && !(host.contains(':') && ipv6.matches(host))) fail("$BIND_HOST must be an IP literal")
            val address = try { InetAddress.getByName(host) } catch (_: Exception) { fail("$BIND_HOST is invalid") }
            val allowNonLoopback = flag(env, ALLOW_NON_LOOPBACK, false)
            if (!address.isLoopbackAddress && !allowNonLoopback) {
                fail("non-loopback bind requires $ALLOW_NON_LOOPBACK=true behind an authenticated ingress")
            }
            val port = env[PORT]?.let { raw ->
                if (!raw.matches(Regex("^[0-9]{1,5}$"))) fail("$PORT must be decimal")
                raw.toInt().takeIf { it in 0..65_535 } ?: fail("$PORT out of range")
            } ?: 8_080
            val now = clock.instant()
            return try {
                build(env, host, port, now)
            } catch (failure: IllegalArgumentException) {
                fail(failure.message ?: "invalid trust configuration")
            }
        }

        private fun build(env: Map<String, String>, host: String, port: Int, now: Instant): ValidationLauncherConfig {
            val mdl = if (env.keys.any { it in mdlKeys }) {
                MdlIssuerTrust(
                    anchor(env, MDL_IACA_DER, now),
                    statusTrust(env, now, MDL_STATUS_ROOT_DER, MDL_STATUS_ISSUER, MDL_STATUS_SIGNER_ID,
                        MDL_STATUS_URI_PREFIX, MDL_STATUS_BITS),
                    flag(env, MDL_REQUIRE_DS_CRL, true),
                )
            } else null
            val ehic = if (env.keys.any { it in ehicKeys }) {
                val issuer = env[EHIC_ISSUER] ?: fail("$EHIC_ISSUER is required when EHIC validation is configured")
                if (!issuer.startsWith("https://")) fail("$EHIC_ISSUER must be an https:// identifier")
                val signerPins = spkiPins(env, EHIC_SIGNER_SPKI_FILES)
                // SVC-ATTEST signs its status lists with the document signer unless a dedicated signer is configured.
                val statusPins = if (EHIC_STATUS_SIGNER_SPKI_FILES in env) {
                    spkiPins(env, EHIC_STATUS_SIGNER_SPKI_FILES)
                } else {
                    signerPins
                }
                EhicIssuerTrust(
                    anchor(env, EHIC_ROOT_DER, now), issuer,
                    statusTrust(env, now, EHIC_STATUS_ROOT_DER, EHIC_STATUS_ISSUER, EHIC_STATUS_SIGNER_ID,
                        EHIC_STATUS_URI_PREFIX, EHIC_STATUS_BITS, statusPins),
                    admittedSignerSpkiSha256 = signerPins,
                )
            } else null
            if (mdl == null && ehic == null) fail("no credential trust configured; set the mDL and/or EHIC anchors")
            return ValidationLauncherConfig(host, port, ExtendedCredentialTrust(mdl, ehic), env[WORKLOAD_TOKEN])
        }

        private fun statusTrust(
            env: Map<String, String>,
            now: Instant,
            rootKey: String,
            issuerKey: String,
            signerKey: String,
            prefixKey: String,
            bitsKey: String,
            signerPins: Set<String> = emptySet(),
        ): ExtendedStatusTrust {
            val bits = env[bitsKey]?.let { if (it == "1" || it == "2") it.toInt() else fail("$bitsKey must be 1 or 2") }
            return try {
                ExtendedStatusTrust(anchor(env, rootKey, now), env[issuerKey], env[signerKey], env[prefixKey], bits, signerPins)
            } catch (failure: IllegalArgumentException) {
                fail("${failure.message} ($rootKey/$issuerKey/$signerKey/$prefixKey)")
            }
        }

        /** Comma-separated absolute files, each holding the lowercase hex SHA-256 of one signer leaf SPKI. */
        private fun spkiPins(env: Map<String, String>, key: String): Set<String> {
            val files = (env[key] ?: fail("$key is required when EHIC validation is configured")).split(',')
            if (files.size > MAX_SPKI_PINS) fail("$key names more than $MAX_SPKI_PINS files")
            return files.map { raw ->
                val path = try { Path.of(raw) } catch (_: Exception) { fail("$key is not a list of paths") }
                if (!path.isAbsolute) fail("$key must list absolute paths")
                if (!Files.isRegularFile(path)) fail("$key entry is not a regular file")
                val bytes = try {
                    Files.newInputStream(path).use { it.readNBytes(66) }
                } catch (_: IOException) {
                    fail("$key entry is not readable")
                }
                val pin = bytes.toString(Charsets.US_ASCII).removeSuffix("\n")
                if (!spkiSha256.matches(pin)) fail("$key entry is not one lowercase hex SHA-256 digest")
                pin
            }.toSet()
        }

        private fun flag(env: Map<String, String>, key: String, default: Boolean): Boolean = when (env[key]) {
            null -> default
            "true" -> true
            "false" -> false
            else -> fail("$key must be true or false")
        }

        private fun anchor(env: Map<String, String>, key: String, now: Instant): ByteArray {
            val raw = env[key] ?: fail("$key is required")
            val path = try { Path.of(raw) } catch (_: Exception) { fail("$key is not a path") }
            if (!path.isAbsolute) fail("$key must be an absolute path")
            if (!Files.isRegularFile(path)) fail("$key is not a regular file")
            val der = try {
                Files.newInputStream(path).use { it.readNBytes(Limits.CERTIFICATE + 1) }
            } catch (_: IOException) {
                fail("$key is not readable")
            }
            if (der.size !in 1..Limits.CERTIFICATE) fail("$key size is outside 1..${Limits.CERTIFICATE}")
            val certificate = try {
                CertificateFactory.getInstance("X.509").generateCertificate(der.inputStream()) as X509Certificate
            } catch (_: Exception) {
                fail("$key is not an X.509 certificate")
            }
            if (!certificate.encoded.contentEquals(der)) fail("$key must be exact DER (PEM is not accepted)")
            if (certificate.basicConstraints < 0) fail("$key is not a CA certificate")
            if (now.isBefore(certificate.notBefore.toInstant()) || !now.isBefore(certificate.notAfter.toInstant())) {
                fail("$key is outside its validity interval")
            }
            return der
        }

        private fun fail(message: String): Nothing = throw ValidationLauncherConfigException(message)
    }
}

/**
 * Stateless SVC-VAL HTTP launcher: `GET /health` and `POST /v1/validate`. Requests are bounded,
 * strictly parsed and never retained; `trustedNow` is the server clock.
 */
class ValidationHttpServer(
    private val config: ValidationLauncherConfig,
    private val clock: Clock = Clock.systemUTC(),
    maxConcurrentRequests: Int = 64,
) : AutoCloseable {
    private val service = ValidationService(config.trust)
    private val permits = Semaphore(maxConcurrentRequests.also { require(it > 0) })
    private val executor: ExecutorService = Executors.newVirtualThreadPerTaskExecutor()
    private val server: HttpServer = HttpServer.create(
        InetSocketAddress(InetAddress.getByName(config.bindHost), config.port), BACKLOG,
    ).also { http ->
        http.executor = executor
        http.createContext("/") { exchange ->
            try {
                if (!permits.tryAcquire()) {
                    error(exchange, 503, "VALIDATION_BUSY")
                } else {
                    try {
                        handle(exchange)
                    } finally {
                        permits.release()
                    }
                }
            } finally {
                exchange.close()
            }
        }
    }

    val port: Int get() = server.address.port
    internal fun availablePermits(): Int = permits.availablePermits()

    fun start(): ValidationHttpServer = apply { server.start() }

    override fun close() {
        server.stop(0)
        executor.shutdownNow()
        executor.awaitTermination(5, TimeUnit.SECONDS)
    }

    private fun handle(exchange: HttpExchange) {
        try {
            val path = exchange.requestURI.rawPath
            if (exchange.requestURI.rawQuery != null || exchange.requestURI.rawFragment != null) {
                return error(exchange, 400, "VALIDATION_CALLER_URL_PROHIBITED")
            }
            when (path) {
                "/health" -> if (exchange.requestMethod == "GET") health(exchange) else methodNotAllowed(exchange, "GET")
                "/v1/validate" -> if (exchange.requestMethod == "POST") validate(exchange) else methodNotAllowed(exchange, "POST")
                else -> error(exchange, 404, "NOT_FOUND")
            }
        } catch (_: Exception) {
            runCatching { error(exchange, 500, "INTERNAL") }
        }
    }

    private fun health(exchange: HttpExchange) {
        val types = listOfNotNull(
            config.trust.ehic?.let { EHIC_TYPE }, config.trust.mdl?.let { MDL_TYPE },
        ).map { JsonString(it) as JsonValue }
        send(exchange, 200, JsonObject(linkedMapOf(
            "credential_types" to JsonArray(types.toMutableList()),
            "status" to JsonString("UP"),
        )))
    }

    private fun validate(exchange: HttpExchange) {
        val headers = exchange.requestHeaders
        if (!config.admits(headers["Authorization"])) {
            exchange.responseHeaders.set("WWW-Authenticate", "Bearer")
            return error(exchange, 401, "WORKLOAD_AUTH_REQUIRED")
        }
        val contentType = headers["Content-Type"]?.singleOrNull()?.lowercase()?.replace(" ", "")
        if (contentType != "application/json" && contentType != "application/json;charset=utf-8") {
            return error(exchange, 415, "VALIDATION_FORMAT_UNSUPPORTED")
        }
        if (headers.containsKey("Content-Encoding")) return error(exchange, 415, "VALIDATION_FORMAT_UNSUPPORTED")
        if (headers.containsKey("Transfer-Encoding")) return error(exchange, 411, "VALIDATION_SCHEMA_MISMATCH")
        val length = headers["Content-Length"]?.singleOrNull()?.takeIf { it.matches(Regex("^[0-9]{1,10}$")) }?.toLong()
            ?: return error(exchange, 411, "VALIDATION_SCHEMA_MISMATCH")
        if (length > MAX_REQUEST_BYTES) return error(exchange, 413, "VALIDATION_INPUT_OVERSIZE")
        if (length == 0L) return error(exchange, 400, "VALIDATION_SCHEMA_MISMATCH")
        val body = exchange.requestBody.readNBytes(length.toInt())
        if (body.size.toLong() != length || exchange.requestBody.read() != -1) {
            return error(exchange, 400, "VALIDATION_SCHEMA_MISMATCH")
        }
        val request = try {
            parse(body)
        } catch (failure: RequestSchemaException) {
            return error(exchange, 400, failure.code)
        } catch (_: IllegalArgumentException) {
            return error(exchange, 400, "VALIDATION_SCHEMA_MISMATCH")
        }
        send(exchange, 200, encode(service.validate(request)))
    }

    private class RequestSchemaException(val code: String) : Exception(code)

    private fun schema(): Nothing = throw RequestSchemaException("VALIDATION_SCHEMA_MISMATCH")

    private fun parse(body: ByteArray): ValidationRequest {
        val parsed: JsonValue = try {
            StrictJson.parse(body)
        } catch (_: Exception) {
            schema()
        }
        val root = parsed as? JsonObject ?: schema()
        val now = clock.instant()
        return when (root.text("artefact_type", 32)) {
            MDL_TYPE -> {
                root.requireMembers(setOf("artefact_type", "device_response", "requested_elements", "session_binding",
                    "status_list_jwt"), setOf("document_signer_crl"))
                MdlValidationRequest(
                    context("mso_mdoc", ValidationService.MDL_POLICY_ID, now),
                    root.base64Url("device_response", Limits.MDOC),
                    root.ascii("status_list_jwt", Limits.JWT),
                    session(root.members["session_binding"] as? JsonObject ?: schema()),
                    root.stringSet("requested_elements", ExtendedCredentialProfile.MDL_ELEMENTS.size),
                    now,
                    root.members["document_signer_crl"]?.let { root.base64Url("document_signer_crl", Limits.CRL) },
                )
            }
            EHIC_TYPE -> {
                root.requireMembers(setOf("artefact_type", "audience", "nonce", "presentation", "requested_claims",
                    "status_list_jwt"), emptySet())
                EhicValidationRequest(
                    context(ExtendedCredentialProfile.EHIC_TYP, ValidationService.EHIC_POLICY_ID, now),
                    root.ascii("presentation", Limits.MDOC),
                    root.ascii("status_list_jwt", Limits.JWT),
                    root.text("audience", 2_048),
                    root.text("nonce", 512),
                    root.stringSet("requested_claims", ExtendedCredentialProfile.EHIC_CLAIMS.size),
                    now,
                )
            }
            else -> throw RequestSchemaException("VALIDATION_FORMAT_UNSUPPORTED")
        }
    }

    private fun session(binding: JsonObject): MdocSessionBinding = when (binding.text("kind", 32)) {
        "OPENID4VP" -> {
            binding.requireMembers(setOf("client_id", "kind", "nonce", "response_uri"), setOf("jwk_thumbprint"))
            OpenId4VpSessionBinding(
                binding.text("client_id", 2_048), binding.text("nonce", 512), binding.text("response_uri", 2_048),
                binding.members["jwk_thumbprint"]?.let {
                    binding.base64Url("jwk_thumbprint", 32).also { value -> if (value.size != 32) schema() }
                },
            )
        }
        "SESSION_TRANSCRIPT" -> {
            binding.requireMembers(setOf("kind", "session_transcript"), emptySet())
            ExactSessionTranscript(binding.base64Url("session_transcript", 65_536))
        }
        else -> schema()
    }

    private fun context(artefactVersion: String, policyId: String, now: Instant) = ValidationContext(
        artefactVersion, ValidationService.ACTIVE_PROFILE, "1", policyId, "1", now,
    )

    private fun JsonObject.requireMembers(required: Set<String>, optional: Set<String>) {
        if (!members.keys.containsAll(required) || !(required + optional).containsAll(members.keys)) schema()
    }

    private fun JsonObject.text(name: String, maximum: Int): String =
        (members[name] as? JsonString)?.value?.takeIf { it.isNotEmpty() && it.length <= maximum } ?: schema()

    private fun JsonObject.ascii(name: String, maximum: Int): ByteArray {
        val value = text(name, maximum)
        if (value.any { it.code !in 0x21..0x7e }) schema()
        return value.toByteArray(Charsets.US_ASCII)
    }

    private fun JsonObject.base64Url(name: String, maximumDecoded: Int): ByteArray {
        val value = text(name, (maximumDecoded / 3 + 1) * 4)
        if (!value.matches(Regex("^[A-Za-z0-9_-]+$"))) schema()
        val decoded = try { Base64.getUrlDecoder().decode(value) } catch (_: IllegalArgumentException) { schema() }
        if (decoded.isEmpty() || decoded.size > maximumDecoded ||
            Base64.getUrlEncoder().withoutPadding().encodeToString(decoded) != value) schema()
        return decoded
    }

    private fun JsonObject.stringSet(name: String, maximumItems: Int): Set<String> {
        val values = (members[name] as? JsonArray)?.values ?: schema()
        if (values.isEmpty() || values.size > maximumItems) schema()
        val strings = values.map { (it as? JsonString)?.value?.takeIf { s -> s.isNotEmpty() && s.length <= 64 } ?: schema() }
        if (strings.toSet().size != strings.size) schema()
        return strings.toSet()
    }

    private fun encode(report: ValidationReport): JsonObject {
        fun nullable(value: String?): JsonValue = value?.let(::JsonString) ?: JsonNull
        val findings = report.findings.map { finding ->
            JsonObject(linkedMapOf(
                "code" to JsonString(finding.code.name),
                "detail" to JsonString(finding.detail),
                "dimension" to JsonString(finding.dimension.name),
                "observation" to JsonString(finding.observation.name),
            )) as JsonValue
        }
        return JsonObject(linkedMapOf(
            "artefact_type" to JsonString(report.artefactType),
            "artefact_version" to JsonString(report.artefactVersion),
            "findings" to JsonArray(findings.toMutableList()),
            "policy_id" to nullable(report.policyId),
            "policy_version" to nullable(report.policyVersion),
            "profile_id" to nullable(report.profileId),
            "profile_version" to nullable(report.profileVersion),
            "result" to JsonString(report.result.name),
            "validated_at" to JsonString(report.validatedAt.toString()),
        ))
    }

    private fun methodNotAllowed(exchange: HttpExchange, allowed: String) {
        exchange.responseHeaders.set("Allow", allowed)
        error(exchange, 405, "METHOD_NOT_ALLOWED")
    }

    private fun error(exchange: HttpExchange, status: Int, code: String) =
        send(exchange, status, JsonObject(linkedMapOf("error" to JsonString(code))))

    private fun send(exchange: HttpExchange, status: Int, body: JsonObject) {
        val bytes = CanonicalJson.bytes(body)
        exchange.responseHeaders.set("Content-Type", "application/json")
        exchange.responseHeaders.set("Cache-Control", "no-store")
        exchange.responseHeaders.set("X-Content-Type-Options", "nosniff")
        // A rejected request may leave an unread body; never keep that connection alive.
        if (status >= 400) exchange.responseHeaders.set("Connection", "close")
        exchange.sendResponseHeaders(status, bytes.size.toLong())
        // Complete and flush the response before the exchange drains or discards any unread request body.
        exchange.responseBody.use { it.write(bytes) }
    }

    companion object {
        const val MDL_TYPE = "MDL_MDOC"
        const val EHIC_TYPE = "EHIC_SD_JWT_VC"
        const val MAX_REQUEST_BYTES = 2_097_152L
        private const val BACKLOG = 64
    }
}

fun main() {
    // Bound slow-loris style request/response time for the JDK server before its configuration loads.
    System.setProperty("sun.net.httpserver.maxReqTime", System.getProperty("sun.net.httpserver.maxReqTime") ?: "30")
    System.setProperty("sun.net.httpserver.maxRspTime", System.getProperty("sun.net.httpserver.maxRspTime") ?: "30")
    System.setProperty("sun.net.httpserver.maxReqHeaders", System.getProperty("sun.net.httpserver.maxReqHeaders") ?: "64")
    val config = try {
        ValidationLauncherConfig.fromEnvironment()
    } catch (failure: ValidationLauncherConfigException) {
        System.err.println("SVC-VAL startup refused: ${failure.message}")
        exitProcess(2)
    }
    val server = ValidationHttpServer(config).start()
    Runtime.getRuntime().addShutdownHook(Thread { server.close() })
    println("SVC-VAL listening on ${config.bindHost}:${server.port}")
}
