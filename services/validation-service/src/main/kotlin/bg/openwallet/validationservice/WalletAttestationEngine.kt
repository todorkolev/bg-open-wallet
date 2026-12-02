package bg.openwallet.validationservice

import bg.openwallet.infra.keys.JsonObject
import java.nio.charset.StandardCharsets
import java.security.cert.X509Certificate
import java.time.Instant

enum class MinimumKeyAssurance(val wireValue: String, val rank: Int) {
    BASIC("iso_18045_basic", 1),
    ENHANCED_BASIC("iso_18045_enhanced-basic", 2),
    MODERATE("iso_18045_moderate", 3),
    HIGH("iso_18045_high", 4);

    companion object {
        fun parseOrNull(value: String): MinimumKeyAssurance? = entries.firstOrNull { it.wireValue == value }
    }
}

internal object WalletAttestationEngine {
    fun validate(
        request: WiaKaRequest,
        budget: Budget,
        minimumKeyAssurance: MinimumKeyAssurance = MinimumKeyAssurance.HIGH,
    ): List<ValidationFinding> {
        budget.check()
        requireUse(request.useState)
        val signerTrust = requireSignerTrust(request.signerTrust)
        val root = parseCertificate(request.trustedRootDer)
        val now = request.context.validatedAt
        val wia = decodeJws(request.wiaJwt)
        verifyAttestation(wia, "oauth-client-attestation+jwt", root, now, signerTrust.wiaSpkis)
        wia.payload.exact("client_status", "cnf", "exp", "sub", "wallet_link", "wallet_name",
            "wallet_solution_certification_information", "wallet_version")
        val cnf = wia.payload.obj("cnf")
        cnf.exact("jwk")
        publicJwk(cnf.obj("jwk"))
        requireRule(wia.payload.string("sub") == request.expectedClientId, FindingDimension.BINDING,
            FindingCode.BINDING_FAILED, ValidationObservation.BINDING_INVALID, "WIA client binding mismatch")
        requireRule("nonce" !in wia.payload.members && "iss" !in wia.payload.members, FindingDimension.POLICY,
            FindingCode.HEADER_NOT_EXACT, ValidationObservation.POLICY_INVALID, "WIA nonce/iss is prohibited")
        requireRule(now.isBefore(epoch(wia.payload.integer("exp"), "WIA exp")), FindingDimension.TIME,
            FindingCode.EXPIRED, ValidationObservation.TIME_INVALID, "WIA expired")
        val wiaStatusExpiry = statusExpiry(wia.payload.obj("client_status"))

        val ka = validateKa(
            request.kaJwt, root, request.expectedNonce, request.expectedKeyCount, now, signerTrust, minimumKeyAssurance,
        )
        val kaStatusExpiry = ka.statusExpiry
        val exactStatusExpiry = minOf(request.teardown.plusSeconds(31L * 86_400), request.statusRootNotAfter)
        requireRule(wiaStatusExpiry == exactStatusExpiry && kaStatusExpiry == exactStatusExpiry,
            FindingDimension.STATUS, FindingCode.STATUS_REFERENCE_EXPIRY, ValidationObservation.STATUS_INVALID,
            "WIA/KA nested status expiry is not teardown+31d capped by root")
        requireRule(exactStatusExpiry.isAfter(request.expectedTargetIssuerValidUntil), FindingDimension.STATUS,
            FindingCode.STATUS_REFERENCE_EXPIRY, ValidationObservation.STATUS_INVALID,
            "status reference does not outlive bound PID/PoA; equality is invalid")
        return successFindings("WIA and KA exact TS3 profiles, chain, nonce, lifetime, one-use and status binding")
    }

    internal data class KaValidation(
        val payload: JsonObject,
        val keys: List<JsonObject>,
        val statusExpiry: Instant,
    )

    internal fun validateKa(
        compact: ByteArray,
        root: X509Certificate,
        nonce: String,
        expectedKeyCount: Int,
        now: Instant,
        signerTrust: WalletAttestationSignerTrust,
        minimumKeyAssurance: MinimumKeyAssurance = MinimumKeyAssurance.HIGH,
    ): KaValidation {
        val ka = decodeJws(compact)
        verifyAttestation(ka, "key-attestation+jwt", root, now, signerTrust.kaSpkis)
        ka.payload.exact("attested_keys", "certification", "exp", "iat", "key_storage",
            "key_storage_status", "nonce", "user_authentication")
        val issued = epoch(ka.payload.integer("iat"), "KA iat")
        val expires = epoch(ka.payload.integer("exp"), "KA exp")
        requireRule(expires == issued.plusSeconds(900) && !now.isBefore(issued.minusSeconds(5)) && now.isBefore(expires),
            FindingDimension.TIME, FindingCode.EXPIRED, ValidationObservation.TIME_INVALID, "KA is not a fresh 15-minute attestation")
        requireRule(ka.payload.string("nonce") == nonce, FindingDimension.BINDING, FindingCode.NONCE_MISMATCH,
            ValidationObservation.BINDING_INVALID, "KA nonce does not equal target issuer c_nonce")
        val keys = ka.payload.array("attested_keys").values.map { it as? JsonObject
            ?: refuse(FindingDimension.SYNTAX, FindingCode.MALFORMED_ENCODING, ValidationObservation.SYNTAX_INVALID,
                "KA attested key is not an object") }
        requireRule(keys.size == expectedKeyCount && expectedKeyCount in setOf(1, 30), FindingDimension.BINDING,
            FindingCode.KEY_COUNT, ValidationObservation.BINDING_INVALID, "KA key count mismatch")
        keys.forEach(::publicJwk)
        requireRule(keys.map { Digests.sha256Hex(bg.openwallet.infra.keys.CanonicalJson.bytes(it)) }.distinct().size == keys.size,
            FindingDimension.BINDING, FindingCode.KEY_COUNT, ValidationObservation.BINDING_INVALID,
            "KA attested keys are not distinct")
        requireAssuranceArray(ka.payload, "key_storage", minimumKeyAssurance)
        requireAssuranceArray(ka.payload, "user_authentication", minimumKeyAssurance)
        val kaStatusExpiry = statusExpiry(ka.payload.obj("key_storage_status"))
        requireRule(now.isBefore(kaStatusExpiry), FindingDimension.STATUS,
            FindingCode.STATUS_REFERENCE_EXPIRY, ValidationObservation.STATUS_INVALID,
            "KA key_storage_status is expired")
        return KaValidation(ka.payload, keys, kaStatusExpiry)
    }

    private fun verifyAttestation(
        jws: CompactJws,
        typ: String,
        root: X509Certificate,
        now: Instant,
        admittedSpkis: List<ByteArray>,
    ) {
        jws.header.exact("alg", "typ", "x5c")
        requireRule(jws.header.string("alg") in ATTESTATION_ALGORITHMS, FindingDimension.SIGNATURE,
            FindingCode.WRONG_ALGORITHM, ValidationObservation.SIGNATURE_INVALID,
            "$typ algorithm is not ES256/ES384/ES512")
        requireRule(jws.header.string("typ") == typ, FindingDimension.POLICY, FindingCode.WRONG_TYPE,
            ValidationObservation.POLICY_INVALID,
            if (jws.header.string("typ") == "keyattestation+jwt") "no-hyphen TS3 erratum value rejects" else "$typ mismatch")
        val key = x5c(jws.header, root, now).first().publicKey
        val spki = key.encoded
        requireRule(admittedSpkis.any(spki::contentEquals), FindingDimension.CHAIN, FindingCode.WRONG_KEY,
            ValidationObservation.CHAIN_INVALID, "$typ leaf is not an admitted signer for this role")
        verifyEcJose(jws, key, ATTESTATION_ALGORITHMS)
    }

    private fun statusExpiry(node: JsonObject): Instant {
        node.exact("exp", "status")
        val status = node.obj("status")
        status.exact("status_list")
        status.obj("status_list").also { list ->
            list.exact("idx", "uri")
            val idx = list.integer("idx")
            val uri = list.string("uri")
            requireRule(idx >= 0L, FindingDimension.STATUS, FindingCode.STATUS_LIST_PROFILE,
                ValidationObservation.STATUS_INVALID, "status_list idx must be non-negative")
            requireRule(uri.isNotBlank(), FindingDimension.STATUS, FindingCode.STATUS_LIST_PROFILE,
                ValidationObservation.STATUS_INVALID, "status_list uri must not be blank")
        }
        return epoch(node.integer("exp"), "status reference exp")
    }

    private fun requireAssuranceArray(node: JsonObject, name: String, minimumKeyAssurance: MinimumKeyAssurance) {
        val values = node.array(name).strings()
        val parsed = values.singleOrNull()?.let(MinimumKeyAssurance::parseOrNull)
        requireRule(parsed != null && parsed.rank >= minimumKeyAssurance.rank, FindingDimension.POLICY,
            FindingCode.WRONG_PROFILE, ValidationObservation.POLICY_INVALID, "$name profile mismatch")
    }

    private fun requireUse(state: OneUseState) {
        when (state) {
            OneUseState.FRESH -> Unit
            OneUseState.REPLAYED -> refuse(FindingDimension.BINDING, FindingCode.REPLAYED,
                ValidationObservation.BINDING_INVALID, "attestation/proof was replayed")
            OneUseState.UNKNOWN -> refuse(FindingDimension.BINDING, FindingCode.REPLAYED,
                ValidationObservation.TRUST_UNKNOWN, "one-use state is unavailable")
        }
    }

    private val ATTESTATION_ALGORITHMS = setOf("ES256", "ES384", "ES512")
}

private fun requireSignerTrust(trust: WalletAttestationSignerTrust?): WalletAttestationSignerTrust =
    trust ?: refuse(FindingDimension.CHAIN, FindingCode.WRONG_KEY, ValidationObservation.TRUST_UNKNOWN,
        "admitted wallet attestation signers unavailable")

internal object PoaEngine {
    fun validate(
        request: PoaRequest,
        budget: Budget,
        minimumKeyAssurance: MinimumKeyAssurance = MinimumKeyAssurance.HIGH,
    ): List<ValidationFinding> {
        budget.check()
        when (request.useState) {
            OneUseState.FRESH -> Unit
            OneUseState.REPLAYED -> refuse(FindingDimension.BINDING, FindingCode.REPLAYED,
                ValidationObservation.BINDING_INVALID, "PoA proof replayed")
            OneUseState.UNKNOWN -> refuse(FindingDimension.BINDING, FindingCode.REPLAYED,
                ValidationObservation.TRUST_UNKNOWN, "PoA one-use state unknown")
        }
        val root = parseCertificate(request.trustedRootDer)
        val ka = WalletAttestationEngine.validateKa(request.kaJwt, root, request.expectedNonce,
            request.expectedKeyCount, request.context.validatedAt, requireSignerTrust(request.signerTrust),
            minimumKeyAssurance)
        val proof = decodeJws(request.proofJwt)
        proof.header.exact("alg", "jwk", "key_attestation", "typ")
        requireRule(proof.header.string("alg") == "ES256", FindingDimension.SIGNATURE, FindingCode.WRONG_ALGORITHM,
            ValidationObservation.SIGNATURE_INVALID, "PoA proof requires ES256")
        requireRule(proof.header.string("typ") == "openid4vci-proof+jwt", FindingDimension.POLICY,
            FindingCode.WRONG_TYPE, ValidationObservation.POLICY_INVALID, "PoA proof typ mismatch")
        val embeddedKa = proof.header.string("key_attestation").toByteArray(StandardCharsets.US_ASCII)
        requireRule(embeddedKa.contentEquals(request.kaJwt), FindingDimension.BINDING, FindingCode.BINDING_FAILED,
            ValidationObservation.BINDING_INVALID, "PoA key_attestation is not exact KA")
        val proofJwk = proof.header.obj("jwk")
        requireRule(bg.openwallet.infra.keys.CanonicalJson.bytes(proofJwk)
            .contentEquals(bg.openwallet.infra.keys.CanonicalJson.bytes(ka.keys.first())), FindingDimension.BINDING,
            FindingCode.DEVICE_KEY_BINDING, ValidationObservation.BINDING_INVALID,
            "PoA proof jwk is not KA attested_keys[0]")
        verifyEs256(proof, publicJwk(ka.keys.first()))
        proof.payload.exact("aud", "iat", "nonce")
        requireRule(proof.payload.string("aud") == request.expectedAudience, FindingDimension.BINDING,
            FindingCode.AUDIENCE_MISMATCH, ValidationObservation.BINDING_INVALID, "PoA proof audience mismatch")
        requireRule(proof.payload.string("nonce") == request.expectedNonce &&
            proof.payload.string("nonce") == ka.payload.string("nonce"), FindingDimension.BINDING,
            FindingCode.NONCE_MISMATCH, ValidationObservation.BINDING_INVALID, "PoA proof/KA/c_nonce mismatch")
        val issued = epoch(proof.payload.integer("iat"), "proof iat")
        requireRule(!issued.isAfter(request.context.validatedAt.plusSeconds(5)) &&
            !issued.isBefore(request.context.validatedAt.minusSeconds(60)), FindingDimension.TIME,
            FindingCode.EXPIRED, ValidationObservation.TIME_INVALID, "PoA proof iat outside 60-second window")
        return successFindings("PoA sole proof, embedded KA, attested key, audience, nonce and one-use binding")
    }
}
