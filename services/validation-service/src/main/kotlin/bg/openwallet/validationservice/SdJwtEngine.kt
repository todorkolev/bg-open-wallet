package bg.openwallet.validationservice

import bg.openwallet.infra.keys.JsonArray
import bg.openwallet.infra.keys.JsonObject
import bg.openwallet.infra.keys.JsonString
import bg.openwallet.infra.keys.JsonValue
import java.time.Instant
import bg.openwallet.infra.keys.StrictJson
import org.erdtman.jcs.JsonCanonicalizer
import java.nio.charset.StandardCharsets

internal object SdJwtEngine {
    fun validate(request: SdJwtRequest, budget: Budget, issuerTrust: PidSdJwtIssuerTrust?): List<ValidationFinding> {
        budget.check()
        requireRule(request.context.artefactVersion == "dc+sd-jwt", FindingDimension.POLICY,
            FindingCode.WRONG_FORMAT, ValidationObservation.POLICY_INVALID, "only dc+sd-jwt is accepted")
        requireRule(request.presentation.isNotEmpty() && request.presentation.size <= Limits.MDOC,
            FindingDimension.POLICY, FindingCode.INPUT_OVERSIZE, ValidationObservation.POLICY_INVALID,
            "SD-JWT presentation empty or oversize")
        val text = try { request.presentation.toString(StandardCharsets.US_ASCII) } catch (_: Exception) {
            refuse(FindingDimension.SYNTAX, FindingCode.MALFORMED_ENCODING, ValidationObservation.SYNTAX_INVALID,
                "SD-JWT is not ASCII")
        }
        val parts = text.split('~')
        requireRule(parts.size >= 3 && parts.first().isNotEmpty() && parts.last().isNotEmpty(),
            FindingDimension.SYNTAX, FindingCode.MALFORMED_ENCODING, ValidationObservation.SYNTAX_INVALID,
            "SD-JWT presentation must contain issuer JWT, disclosures and KB-JWT")
        val issuer = decodeJws(parts.first().toByteArray(StandardCharsets.US_ASCII))
        issuer.header.exact("alg", "kid", "typ", "x5c")
        requireRule(issuer.header.string("alg") == "ES256", FindingDimension.SIGNATURE,
            FindingCode.WRONG_ALGORITHM, ValidationObservation.SIGNATURE_INVALID, "SD-JWT issuer requires ES256")
        requireRule(issuer.header.string("typ") == "dc+sd-jwt", FindingDimension.POLICY,
            FindingCode.WRONG_TYPE, ValidationObservation.POLICY_INVALID, "SD-JWT typ mismatch")
        val admitted = issuerTrust ?: refuse(FindingDimension.CHAIN, FindingCode.WRONG_KEY,
            ValidationObservation.TRUST_UNKNOWN, "PID SD-JWT issuer trust is unavailable")
        val root = parseCertificate(request.trustedRootDer)
        val signer = x5c(issuer.header, root, request.trustedNow).first().publicKey
        val spki = signer.encoded
        val admittedSpki = admitted.signerSpkis.firstOrNull { it.contentEquals(spki) }
            ?: refuse(FindingDimension.CHAIN, FindingCode.WRONG_KEY, ValidationObservation.CHAIN_INVALID,
                "PID SD-JWT signer SPKI is outside the admitted trust configuration")
        val expectedKid = "pid-sd-jwt-signer.${Encoding.b64Url(Digests.sha256(admittedSpki))}"
        requireRule(issuer.header.string("kid") == expectedKid, FindingDimension.SIGNATURE, FindingCode.WRONG_KEY_ID,
            ValidationObservation.SIGNATURE_INVALID, "SD-JWT immutable signer kid mismatch")
        verifyEs256(issuer, signer)

        issuer.payload.exact("_sd", "_sd_alg", "cnf", "exp", "iat", "iss", "nbf", "status", "vct")
        requireRule(issuer.payload.string("iss") == admitted.expectedIssuer, FindingDimension.BINDING,
            FindingCode.BINDING_FAILED, ValidationObservation.BINDING_INVALID, "PID SD-JWT issuer identity mismatch")
        requireRule(issuer.payload.string("vct") == "urn:eudi:pid:1" && issuer.payload.string("_sd_alg") == "sha-256",
            FindingDimension.POLICY, FindingCode.WRONG_PROFILE, ValidationObservation.POLICY_INVALID,
            "PID vct or _sd_alg mismatch")
        requireRule("sub" !in issuer.payload.members && "jti" !in issuer.payload.members,
            FindingDimension.POLICY, FindingCode.WRONG_PROFILE, ValidationObservation.POLICY_INVALID,
            "sub/jti are prohibited")
        val issued = epoch(issuer.payload.integer("iat"), "SD-JWT iat")
        val notBefore = epoch(issuer.payload.integer("nbf"), "SD-JWT nbf")
        val expires = epoch(issuer.payload.integer("exp"), "SD-JWT exp")
        requireRule(issued == notBefore && !request.trustedNow.isBefore(notBefore) && request.trustedNow.isBefore(expires),
            FindingDimension.TIME, FindingCode.EXPIRED, ValidationObservation.TIME_INVALID, "SD-JWT outside validity")

        validateStatus(issuer.payload.obj("status"), request.status)
        disclosures(issuer.payload, parts.subList(1, parts.lastIndex), budget)
        holderBinding(issuer.payload, text, parts.last(), request.expectedAudience, request.expectedNonce, request.trustedNow)
        return successFindings("PID SD-JWT VC issuer/disclosures/cnf/KB-JWT/status exact policy")
    }

    internal fun disclosures(issuer: JsonObject, disclosures: List<String>, budget: Budget): Map<String, JsonValue> {
        val sdDigests = issuer.array("_sd").strings()
        requireRule(sdDigests.isNotEmpty() && sdDigests == sdDigests.sorted() && sdDigests.distinct() == sdDigests &&
            sdDigests.all { it.matches(Regex("^[A-Za-z0-9_-]{43}$")) }, FindingDimension.BINDING,
            FindingCode.DISCLOSURE_DIGEST, ValidationObservation.BINDING_INVALID, "_sd digests are not sorted unique SHA-256")
        val disclosureClaims = linkedMapOf<String, JsonValue>()
        requireRule(disclosures.all(String::isNotEmpty), FindingDimension.SYNTAX, FindingCode.DISCLOSURE_DIGEST,
            ValidationObservation.SYNTAX_INVALID, "empty SD-JWT disclosure segment is prohibited")
        disclosures.forEach { encoded ->
            budget.check()
            val raw = Encoding.decodeB64Url(encoded, 65_536)
            val value = exactJcsArray(raw)
            requireRule(value.values.size == 3 && value.values[0] is JsonString && value.values[1] is JsonString,
                FindingDimension.SYNTAX, FindingCode.DISCLOSURE_DIGEST, ValidationObservation.SYNTAX_INVALID,
                "disclosure is not exact [salt,name,value]")
            val name = (value.values[1] as JsonString).value
            requireRule(name !in setOf("sub", "jti", "iss", "vct", "cnf", "status", "_sd", "_sd_alg"),
                FindingDimension.POLICY, FindingCode.WRONG_PROFILE, ValidationObservation.POLICY_INVALID,
                "disclosure contains prohibited/reserved claim")
            requireRule(disclosureClaims.putIfAbsent(name, value.values[2]) == null, FindingDimension.BINDING, FindingCode.DISCLOSURE_DIGEST,
                ValidationObservation.BINDING_INVALID, "duplicate disclosed claim")
            val digest = Encoding.b64Url(Digests.sha256(encoded.toByteArray(StandardCharsets.US_ASCII)))
            requireRule(digest in sdDigests, FindingDimension.BINDING, FindingCode.DISCLOSURE_DIGEST,
                ValidationObservation.BINDING_INVALID, "disclosure digest absent from issuer _sd")
        }

        return disclosureClaims
    }

    internal fun holderBinding(
        issuer: JsonObject,
        text: String,
        kbCompact: String,
        audience: String,
        nonce: String,
        now: Instant,
        additionalClaims: List<String> = emptyList(),
    ): JsonObject {
        val cnf = issuer.obj("cnf")
        cnf.exact("jwk")
        val holderKey = publicJwk(cnf.obj("jwk"))
        val kb = decodeJws(kbCompact.toByteArray(StandardCharsets.US_ASCII))
        kb.header.exact("alg", "typ")
        requireRule(kb.header.string("alg") == "ES256", FindingDimension.SIGNATURE, FindingCode.WRONG_ALGORITHM,
            ValidationObservation.SIGNATURE_INVALID, "KB-JWT requires ES256")
        requireRule(kb.header.string("typ") == "kb+jwt", FindingDimension.POLICY, FindingCode.WRONG_TYPE,
            ValidationObservation.POLICY_INVALID, "KB-JWT typ mismatch")
        verifyEs256(kb, holderKey)
        kb.payload.exact("aud", "iat", "nonce", "sd_hash", *additionalClaims.toTypedArray())
        requireRule(kb.payload.string("aud") == audience, FindingDimension.BINDING,
            FindingCode.AUDIENCE_MISMATCH, ValidationObservation.BINDING_INVALID, "KB-JWT audience mismatch")
        requireRule(kb.payload.string("nonce") == nonce, FindingDimension.BINDING,
            FindingCode.NONCE_MISMATCH, ValidationObservation.BINDING_INVALID, "KB-JWT nonce mismatch")
        val kbIssued = epoch(kb.payload.integer("iat"), "KB-JWT iat")
        requireRule(!kbIssued.isAfter(now.plusSeconds(5)) &&
            !kbIssued.isBefore(now.minusSeconds(300)), FindingDimension.TIME,
            FindingCode.EXPIRED, ValidationObservation.TIME_INVALID, "KB-JWT iat is stale")
        val sdInput = (text.substringBeforeLast('~') + "~").toByteArray(StandardCharsets.US_ASCII)
        requireRule(kb.payload.string("sd_hash") == Encoding.b64Url(Digests.sha256(sdInput)), FindingDimension.BINDING,
            FindingCode.SD_HASH, ValidationObservation.BINDING_INVALID, "KB-JWT sd_hash mismatch")
        return kb.payload
    }

    private fun validateStatus(status: JsonObject, local: LocalStatus) {
        status.exact("status_list")
        val reference = status.obj("status_list")
        reference.exact("idx", "uri")
        requireRule(reference.integer("idx") in 0 until 16_384 && reference.string("uri").isNotEmpty(),
            FindingDimension.STATUS, FindingCode.STATUS_INVALID, ValidationObservation.STATUS_INVALID,
            "PID 2-bit status reference invalid")
        when (local) {
            LocalStatus.VALID -> Unit
            LocalStatus.INVALID -> refuse(FindingDimension.STATUS, FindingCode.STATUS_INVALID,
                ValidationObservation.REVOKED, "PID status is INVALID")
            LocalStatus.SUSPENDED -> refuse(FindingDimension.STATUS, FindingCode.STATUS_SUSPENDED,
                ValidationObservation.STATUS_INVALID, "PID status is SUSPENDED")
            LocalStatus.UNKNOWN -> refuse(FindingDimension.STATUS, FindingCode.STATUS_UNKNOWN,
                ValidationObservation.STATUS_UNKNOWN, "PID status unavailable")
        }
    }

    private fun exactJcsArray(bytes: ByteArray): JsonArray {
        val canonical = try { JsonCanonicalizer(bytes.copyOf()).encodedUTF8 } catch (_: Exception) {
            refuse(FindingDimension.SYNTAX, FindingCode.MALFORMED_ENCODING, ValidationObservation.SYNTAX_INVALID,
                "disclosure JSON invalid")
        }
        requireRule(canonical.contentEquals(bytes), FindingDimension.SYNTAX, FindingCode.HEADER_NOT_JCS,
            ValidationObservation.SYNTAX_INVALID, "disclosure is not exact JCS")
        return try { StrictJson.parse(bytes.copyOf()) as? JsonArray } catch (_: Exception) { null }
            ?: refuse(FindingDimension.SYNTAX, FindingCode.MALFORMED_ENCODING,
                ValidationObservation.SYNTAX_INVALID, "disclosure is not an array")
    }
}
