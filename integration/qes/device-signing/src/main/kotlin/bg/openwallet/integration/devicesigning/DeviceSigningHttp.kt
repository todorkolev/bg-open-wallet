package bg.openwallet.integration.devicesigning

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpHandler
import tools.jackson.core.StreamReadFeature
import tools.jackson.core.json.JsonFactory
import tools.jackson.databind.json.JsonMapper
import tools.jackson.databind.node.ObjectNode
import java.time.Clock
import java.time.Instant

/** CTR-044 handler for the PKG-TESTKIT upstream. The host supplies the SPIFFE TLS listener. */
class DeviceSigningHttpHandler(
    private val authority: SyntheticSigningAuthority,
    private val clock: Clock,
) : HttpHandler {
    private val prefix = "/device-signing/${authority.runId}/"

    init {
        publishDueCrl()
    }

    /** The upstream schedules this during the run, including when nobody is retrieving the CRL. */
    fun publishDueCrl() {
        authority.crl(clock.instant())
    }

    override fun handle(exchange: HttpExchange) {
        exchange.use {
            try {
                dispatch(exchange)
            } catch (failure: IllegalArgumentException) {
                val reason = failure.message
                val status = when (reason) {
                    "SIGNING_CA_RUN_MISMATCH_REJECTED" -> 404
                    "CHALLENGE_REPLAY_CONFLICT_REJECTED" -> 409
                    "SIGNING_CA_CAPACITY_EXCEEDED" -> 503
                    else -> 400
                }
                refuse(exchange, status, when (reason) {
                    "CHALLENGE_STALE_REJECTED" -> "SIGNING_CA_CHALLENGE_REPLAY"
                    "CSR_DER_REJECTED", "CSR_IDENTITY_REJECTED" -> "SIGNING_CA_CSR_NONCANONICAL"
                    "CSR_KEY_NOT_P256", "CERTIFICATE_SPKI_REJECTED" -> "SIGNING_CA_SPKI_MISMATCH"
                    "CSR_POP_REJECTED", "CHALLENGE_PROOF_COMPACT_REJECTED", "CHALLENGE_HEADER_REJECTED",
                    "CHALLENGE_SIGNATURE_NOT_LOW_S", "CHALLENGE_SIGNATURE_REJECTED" -> "SIGNING_CA_POP_FAILED"
                    "SIGNING_CA_QC_OR_PRODUCTION_CLAIM", "SIGNING_CA_CAPACITY_EXCEEDED" -> reason
                    "CRL_TIME_REJECTED" -> "SIGNING_CA_STATUS_STALE"
                    else -> "SIGNING_CA_BINDING_CONFLICT"
                })
            } catch (failure: RuntimeException) {
                val code = if (failure.message == "SIGNING_CA_TEST_ROOT_ESCAPE") failure.message!! else "SIGNING_CA_STATUS_STALE"
                refuse(exchange, 503, code)
            }
        }
    }

    private fun dispatch(exchange: HttpExchange) {
        val uri = exchange.requestURI
        require(uri.rawQuery == null) { "CHALLENGE_BINDING_REJECTED" }
        require(uri.rawPath.startsWith(prefix)) { "SIGNING_CA_RUN_MISMATCH_REJECTED" }
        val operation = uri.rawPath.removePrefix(prefix)
        if (operation !in OPERATIONS) {
            refuse(exchange, 404, "SIGNING_CA_BINDING_CONFLICT")
            return
        }
        val method = if (operation == "crl.crl") "GET" else "POST"
        if (exchange.requestMethod != method) {
            exchange.responseHeaders.set("Allow", method)
            refuse(exchange, 405, "SIGNING_CA_BINDING_CONFLICT")
            return
        }
        val now = clock.instant()
        if (operation == "crl.crl") {
            require(exchange.requestBody.read() == -1) { "CHALLENGE_BINDING_REJECTED" }
            send(exchange, 200, "application/pkix-crl", authority.crl(now), "no-cache, must-revalidate")
            return
        }
        val body = parseBody(exchange)
        require(body["run_id"]?.asString() == authority.runId) { "SIGNING_CA_RUN_MISMATCH_REJECTED" }
        require(body["profile_id"]?.asString() == DeviceSigningCanon.SIGNING_PROFILE_ID) { "SIGNING_CA_PROFILE_REJECTED" }
        val productionClaim = body.remove("production_claim")
        require((productionClaim == null || productionClaim.isBoolean && !productionClaim.asBoolean()) &&
            body.propertyNames().none { it in FORBIDDEN_CLAIMS }) { "SIGNING_CA_QC_OR_PRODUCTION_CLAIM" }
        val base = setOf("run_id", "profile_id")
        when (operation) {
            "challenge" -> {
                requireFields(body, base + setOf("request_id", "csr_sha256"))
                val challenge = authority.challenge(body["request_id"].asString(), body["csr_sha256"].asString(), now)
                val issued = Instant.ofEpochSecond(challenge.issuedAt)
                json(exchange, 200, "challenge" to jcsString(challenge.value),
                    "issued_at" to jcsString(issued.toString()),
                    "expires_at" to jcsString(Instant.ofEpochSecond(challenge.expiresAt).toString()),
                    "replay_expires_at" to jcsString(issued.plusSeconds(86_400).toString()),
                    "csr_sha256" to jcsString(body["csr_sha256"].asString()),
                    "request_id" to jcsString(body["request_id"].asString()),
                    "profile_id" to jcsString(DeviceSigningCanon.SIGNING_PROFILE_ID), "run_id" to jcsString(authority.runId))
            }
            "issue", "renew" -> {
                val extra = if (operation == "renew") setOf("revocation_handle") else emptySet()
                requireFields(body, base + setOf("request_id", "csr_der", "challenge", "compact_target_key_jws", "target_spki_digest") + extra)
                val csr = try { decodeB64Url(body["csr_der"].asString(), "CSR") } catch (failure: IllegalArgumentException) {
                    throw IllegalArgumentException("CSR_DER_REJECTED", failure)
                }
                val issued = authority.issue(csr, body["compact_target_key_jws"].asString().toByteArray(Charsets.UTF_8),
                    body["challenge"].asString(), body["request_id"].asString(), now,
                    body["revocation_handle"]?.asString(), body["target_spki_digest"].asString())
                json(exchange, 200, "leaf_der" to jcsString(b64Url(issued.chain.leafDer)),
                    "chain" to "[${jcsString(b64Url(issued.chain.rootDer))}]",
                    "revocation_handle" to jcsString(issued.revocationHandle))
            }
            "revoke" -> {
                requireFields(body, base + "revocation_handle")
                authority.revoke(body["revocation_handle"].asString(), now)
                json(exchange, 200, "status" to jcsString("REVOKED"))
            }
        }
    }

    private fun parseBody(exchange: HttpExchange): ObjectNode {
        require(exchange.requestHeaders["Content-Type"]?.singleOrNull() == "application/json" &&
            exchange.requestHeaders["Content-Encoding"] == null) { "CHALLENGE_BINDING_REJECTED" }
        val bytes = exchange.requestBody.readNBytes(MAX_BODY + 1)
        require(bytes.size in 1..MAX_BODY) { "CHALLENGE_BINDING_REJECTED" }
        return try {
            JSON.readTree(bytes) as? ObjectNode ?: throw IllegalArgumentException("CHALLENGE_BINDING_REJECTED")
        } catch (failure: tools.jackson.core.JacksonException) {
            throw IllegalArgumentException("CHALLENGE_BINDING_REJECTED", failure)
        }
    }

    private fun requireFields(body: ObjectNode, fields: Set<String>) {
        require(body.propertyNames().toSet() == fields &&
            fields.all { body[it].isString && body[it].asString().isNotEmpty() }) { "CHALLENGE_BINDING_REJECTED" }
    }

    private fun refuse(exchange: HttpExchange, status: Int, code: String) =
        json(exchange, status, "code" to jcsString(code))

    private fun json(exchange: HttpExchange, status: Int, vararg fields: Pair<String, String>) =
        send(exchange, status, "application/json", jcsObject(*fields), "no-store")

    private fun send(exchange: HttpExchange, status: Int, mediaType: String, body: ByteArray, cacheControl: String) {
        exchange.responseHeaders.set("Content-Type", mediaType)
        exchange.responseHeaders.set("Cache-Control", cacheControl)
        exchange.sendResponseHeaders(status, body.size.toLong())
        exchange.responseBody.use { it.write(body) }
    }

    companion object {
        private const val MAX_BODY = 24_576
        private val OPERATIONS = setOf("challenge", "issue", "renew", "revoke", "crl.crl")
        private val FORBIDDEN_CLAIMS = setOf("qc_statements", "qualified", "production", "qes")
        private val JSON = JsonMapper.builder(JsonFactory.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION).build())
            .enable(tools.jackson.databind.DeserializationFeature.FAIL_ON_TRAILING_TOKENS).build()
    }
}
