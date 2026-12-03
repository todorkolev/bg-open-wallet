package bg.openwallet.pidprovider

import java.security.PublicKey
import java.time.Clock
import java.time.Instant
import java.time.temporal.ChronoUnit
import tools.jackson.databind.JsonNode
import tools.jackson.databind.node.ObjectNode
import tools.jackson.databind.node.StringNode

enum class PidKeyAssurance(val wireValue: String) {
    BASIC("iso_18045_basic"),
    ENHANCED_BASIC("iso_18045_enhanced-basic"),
    MODERATE("iso_18045_moderate"),
    HIGH("iso_18045_high");

    internal fun accepts(node: tools.jackson.databind.JsonNode?): Boolean =
        node != null && node.isArray && node.size() == 1 && node[0] is StringNode &&
            entries.any { it.ordinal >= ordinal && it.wireValue == node[0].asString() }

    internal fun acceptedWireValues(): List<String> = entries.drop(ordinal).map { it.wireValue }

    companion object {
        internal fun configured(value: String?): PidKeyAssurance =
            if (value == null) HIGH else entries.singleOrNull { it.wireValue == value.trim() || it.name == value.trim().uppercase() }
                ?: error("Invalid PID minimum key assurance")
    }
}

internal class PidCertificateVerifier(
    private val signerTrust: AttestationSignerTrust?,
    private val statusResolver: AttestationStatusResolver,
    private val poaTokenPublicKey: PublicKey,
    private val clock: Clock,
    private val attestationProfile: AttestationProfile,
    private val replaySeen: (ReplayReservation) -> Boolean,
    private val publicOrigin: String = CanonicalPidProfile.credentialIssuer,
    private val minimumKeyAssurance: PidKeyAssurance = PidKeyAssurance.HIGH,
) {
    data class VerifiedWia(val key: PublicJwk, val artifactExpiresAt: Instant, val validUntil: Instant)
    data class AttestationValidity(val artifactExpiresAt: Instant, val validUntil: Instant)
    data class VerifiedPoaDpop(val reservation: ReplayReservation, val digest: String)

    fun verifyPoaDpop(
        compact: String,
        endpoint: String,
        ordinaryJkt: String,
        dedicatedJkt: String,
        runId: String,
        clientId: String,
    ): VerifiedPoaDpop {
        val jws = Jose.decodeProjectWire(compact)
        Jose.exact(jws.header, setOf("alg", "jwk", "typ"), FailureReason.WRONG_HEADER)
        if (jws.header["alg"].requireText(FailureReason.WRONG_HEADER) != CanonicalPidProfile.poaDpopAlgorithm ||
            jws.header["typ"].requireText(FailureReason.WRONG_HEADER) != CanonicalPidProfile.poaDpopProofType) {
            throw ProtocolFailure(FailureReason.WRONG_HEADER)
        }
        val key = try { PublicJwk.from(jws.header["jwk"]) } catch (_: IllegalArgumentException) {
            throw ProtocolFailure(FailureReason.WRONG_HEADER)
        }
        if (key.crv != "P-256" || key.thumbprint() != dedicatedJkt) throw ProtocolFailure(FailureReason.WRONG_JKT)
        Jose.verify(jws, key.publicKey())
        Jose.exact(jws.payload, CanonicalPidProfile.poaDpopPayloadFields, FailureReason.WRONG_BODY)
        if (jws.payload["aud"].requireText(FailureReason.WRONG_ENDPOINT) != publicOrigin ||
            jws.payload["htm"].requireText(FailureReason.WRONG_ENDPOINT) != "POST" ||
            jws.payload["htu"].requireText(FailureReason.WRONG_ENDPOINT) != endpoint) {
            throw ProtocolFailure(FailureReason.WRONG_ENDPOINT)
        }
        if (jws.payload["ordinary_transaction_dpop_jkt"].requireText(FailureReason.WRONG_JKT) != ordinaryJkt ||
            jws.payload["proof_of_age_replenishment_dpop_jkt"].requireText(FailureReason.WRONG_JKT) != dedicatedJkt) {
            throw ProtocolFailure(FailureReason.WRONG_JKT)
        }
        if (jws.payload["profile_id"].requireText(FailureReason.WRONG_BODY) != CanonicalPidProfile.profileId ||
            jws.payload["client_id"].requireText(FailureReason.WRONG_BODY) != clientId ||
            jws.payload["scope"].requireText(FailureReason.WRONG_BODY) != CanonicalPidProfile.proofOfAgeScope) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
        if (jws.payload["run_id"].requireText(FailureReason.WRONG_RUN) != runId) throw ProtocolFailure(FailureReason.WRONG_RUN)
        val issuedAt = jws.payload["iat"].requireEpochInstant(FailureReason.WRONG_TIME)
        if (issuedAt.isBefore(clock.instant().minusSeconds(60)) || issuedAt.isAfter(clock.instant().plusSeconds(5))) {
            throw ProtocolFailure(FailureReason.WRONG_TIME)
        }
        val jti = jws.payload["jti"].requireText(FailureReason.WRONG_BODY)
        if (!isB64(jti, 16)) throw ProtocolFailure(FailureReason.WRONG_BODY)
        val reservation = ReplayReservation(dedicatedJkt, jti, issuedAt.plusSeconds(60), issuedAt.plusSeconds(65))
        if (replaySeen(reservation)) throw ProtocolFailure(FailureReason.REPLAY)
        return VerifiedPoaDpop(reservation, sha256Hex(compact.toByteArray(Charsets.US_ASCII)))
    }

    fun verifyWia(compact: String, runId: String): VerifiedWia {
        val jws = Jose.decode(compact)
        Jose.exact(jws.header, setOf("alg", "typ", "x5c"), FailureReason.WRONG_HEADER)
        Jose.exact(jws.payload, setOf("client_status", "cnf", "exp", "sub", "wallet_link", "wallet_name", "wallet_solution_certification_information", "wallet_version"), FailureReason.WRONG_BODY)
        if (jws.header["alg"].requireText(FailureReason.WRONG_HEADER) !in setOf("ES256", "ES384", "ES512") ||
            jws.header["typ"].requireText(FailureReason.WRONG_HEADER) != CanonicalPidProfile.wiaType) {
            throw ProtocolFailure(FailureReason.WRONG_HEADER)
        }
        val signerDeadline = verifyAttestationSignature(jws, AttestationSignerRole.WIA)
        if (jws.payload["sub"].requireText(FailureReason.WRONG_BODY) != CanonicalPidProfile.clientId) throw ProtocolFailure(FailureReason.WRONG_BODY)
        if (jws.payload["wallet_name"].requireText(FailureReason.WRONG_BODY) != CanonicalPidProfile.walletName ||
            jws.payload["wallet_version"].requireText(FailureReason.WRONG_BODY) != attestationProfile.walletVersion ||
            jws.payload["wallet_link"].requireText(FailureReason.WRONG_BODY) != CanonicalPidProfile.walletLink ||
            jws.payload["wallet_solution_certification_information"].requireText(FailureReason.WRONG_BODY) != attestationProfile.walletCertificationUri) throw ProtocolFailure(FailureReason.WRONG_BODY)
        val expires = jws.payload["exp"].requireEpochInstant(FailureReason.WRONG_TIME)
        if (!clock.instant().isBefore(expires) || expires.isAfter(clock.instant().plusSeconds(900))) throw ProtocolFailure(FailureReason.WRONG_TIME)
        val statusDeadline = verifyStatus(jws.payload["client_status"], AttestationSignerRole.WIA, attestationProfile.wiaStatusUri, runId)
        val cnf = jws.payload["cnf"] as? ObjectNode ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        Jose.exact(cnf, setOf("jwk"), FailureReason.WRONG_BODY)
        val artifactExpiresAt = minOf(expires, signerDeadline)
        val cnfJwk = try {
            PublicJwk.from(cnf["jwk"])
        } catch (_: IllegalArgumentException) {
            throw ProtocolFailure(FailureReason.WRONG_KEY)
        }
        if (cnfJwk.crv != "P-256") throw ProtocolFailure(FailureReason.WRONG_KEY)
        cnfJwk.publicKey()
        return VerifiedWia(cnfJwk, artifactExpiresAt, minOf(artifactExpiresAt, statusDeadline))
    }

    private fun verifyAttestationSignature(jws: CompactJws, role: AttestationSignerRole): Instant {
        val trust = signerTrust ?: throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
        val leaf = trust.verifyLeaf(jws.header, role, clock.instant())
        Jose.verify(jws, leaf.publicKey)
        return trust.validUntil(leaf)
    }

    private fun verifyStatus(node: JsonNode, role: AttestationSignerRole, expectedUri: String, runId: String): Instant {
        val now = clock.instant()
        if (!expectedUri.contains("/$runId/")) throw ProtocolFailure(FailureReason.WRONG_RUN)
        val reference = node as? ObjectNode ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        Jose.exact(reference, setOf("exp", "status"), FailureReason.WRONG_BODY)
        val expiry = reference["exp"].requireLong(FailureReason.WRONG_TIME)
        if (expiry != attestationProfile.statusExpiresAt.epochSecond ||
            !attestationProfile.statusExpiresAt.isAfter(now.plusSeconds(CanonicalPidProfile.preferredStatusPeriod))) {
            throw ProtocolFailure(FailureReason.WRONG_TIME)
        }
        val status = reference["status"] as? ObjectNode ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        Jose.exact(status, setOf("status_list"), FailureReason.WRONG_BODY)
        val list = status["status_list"] as? ObjectNode ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        Jose.exact(list, setOf("idx", "uri"), FailureReason.WRONG_BODY)
        val uri = list["uri"].requireText(FailureReason.WRONG_BODY)
        if (!uri.contains("/$runId/")) throw ProtocolFailure(FailureReason.WRONG_RUN)
        val index = list["idx"]?.takeIf { it.isIntegralNumber && it.canConvertToInt() }?.asInt()
        if (index == null || index !in 0 until CanonicalPidProfile.statusEntriesPerList || !isWalletStatusListUri(expectedUri, uri)) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
        val validUntil = statusResolver.requireValid(role, StatusReference(index, uri), runId, now)
        if (!now.isBefore(validUntil)) throw ProtocolFailure(FailureReason.WRONG_TIME)
        return minOf(validUntil, attestationProfile.statusExpiresAt)
    }

    private fun verifyKaProfile(
        payload: ObjectNode,
        runId: String,
        signerDeadline: Instant,
        minimumAssurance: PidKeyAssurance = PidKeyAssurance.HIGH,
    ): AttestationValidity {
        val claims = listOf(payload["key_storage"], payload["user_authentication"])
        if (payload["certification"].requireText(FailureReason.WRONG_BODY) != attestationProfile.keyCertificationUri ||
            claims.any { !PidKeyAssurance.BASIC.accepts(it) }) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
        if (claims.any { !minimumAssurance.accepts(it) }) {
            throw InsufficientKeyAssurance()
        }
        val issued = payload["iat"].requireEpochInstant(FailureReason.WRONG_TIME)
        val expires = payload["exp"].requireEpochInstant(FailureReason.WRONG_TIME)
        if (issued.isBefore(clock.instant().minusSeconds(60)) || issued.isAfter(clock.instant().plusSeconds(5)) ||
            !clock.instant().isBefore(expires) || expires.isAfter(issued.plusSeconds(900))) throw ProtocolFailure(FailureReason.WRONG_TIME)
        val statusDeadline = verifyStatus(payload["key_storage_status"], AttestationSignerRole.KA, attestationProfile.kaStatusUri, runId)
        val artifactExpiresAt = minOf(expires, signerDeadline)
        return AttestationValidity(artifactExpiresAt, minOf(artifactExpiresAt, statusDeadline))
    }

    fun verifyWiaPop(compact: String, jwk: PublicJwk, runId: String): ReplayReservation {
        val jws = Jose.decode(compact)
        Jose.exact(jws.header, setOf("alg", "typ"), FailureReason.WRONG_HEADER)
        Jose.exact(jws.payload, setOf("aud", "iat", "iss", "jti"), FailureReason.WRONG_BODY)
        if (jws.header["typ"].requireText(FailureReason.WRONG_HEADER) != CanonicalPidProfile.wiaPopType ||
            jws.header["alg"].requireText(FailureReason.WRONG_HEADER) != "ES256") throw ProtocolFailure(FailureReason.WRONG_HEADER)
        if (jws.payload["aud"].requireText(FailureReason.WRONG_BODY) != publicOrigin ||
            jws.payload["iss"].requireText(FailureReason.WRONG_BODY) != CanonicalPidProfile.clientId) throw ProtocolFailure(FailureReason.WRONG_BODY)
        val iat = jws.payload["iat"].requireEpochInstant(FailureReason.WRONG_TIME)
        if (iat.isBefore(clock.instant().minusSeconds(60)) || iat.isAfter(clock.instant().plusSeconds(5))) throw ProtocolFailure(FailureReason.WRONG_TIME)
        if (jwk.crv != "P-256") throw ProtocolFailure(FailureReason.WRONG_KEY)
        Jose.verify(jws, jwk.publicKey())
        val jti = jws.payload["jti"].requireText(FailureReason.WRONG_BODY)
        val reservation = ReplayReservation(jwk.thumbprint(), wiaPopReplayIdentity(runId, jti),
            iat.plusSeconds(60), iat.plusSeconds(65))
        if (replaySeen(reservation)) throw ProtocolFailure(FailureReason.REPLAY)
        return reservation
    }

    data class VerifiedCredentialProof(
        val key: PublicJwk,
        val nonce: String,
        val kaDigest: String,
        val proofDigest: String,
        val validUntil: Instant,
    )
    fun verifyPoaKa(compact: String, runId: String, keys: List<PublicJwk>): AttestationValidity {
        val ka = Jose.decode(compact)
        Jose.exact(ka.header, setOf("alg", "typ", "x5c"), FailureReason.WRONG_HEADER)
        Jose.exact(ka.payload, setOf("attested_keys", "certification", "exp", "iat", "key_storage", "key_storage_status", "nonce", "user_authentication"), FailureReason.WRONG_BODY)
        if (ka.header["alg"].requireText(FailureReason.WRONG_HEADER) !in setOf("ES256", "ES384", "ES512") ||
            ka.header["typ"].requireText(FailureReason.WRONG_HEADER) != CanonicalPidProfile.kaType) {
            throw ProtocolFailure(FailureReason.WRONG_HEADER)
        }
        val signerDeadline = verifyAttestationSignature(ka, AttestationSignerRole.KA)
        val validity = verifyKaProfile(ka.payload, runId, signerDeadline)
        val attested = ka.payload["attested_keys"]
        if (!attested.isArray || attested.size() != 30) throw ProtocolFailure(FailureReason.WRONG_KEY)
        (0 until 30).forEach { index ->
            val presented = attested[index] as? ObjectNode ?: throw ProtocolFailure(FailureReason.WRONG_KEY)
            Jose.exact(presented, setOf("crv", "kty", "x", "y"), FailureReason.WRONG_HEADER)
            val presentedJwk = try {
                PublicJwk.from(presented)
            } catch (_: IllegalArgumentException) {
                throw ProtocolFailure(FailureReason.WRONG_KEY)
            }
            if (presentedJwk.crv != "P-256") throw ProtocolFailure(FailureReason.WRONG_KEY)
            presentedJwk.publicKey()
            if (presentedJwk != keys[index]) throw ProtocolFailure(FailureReason.WRONG_KEY)
        }
        if (ka.payload["nonce"].requireText(FailureReason.WRONG_BODY).isBlank()) throw ProtocolFailure(FailureReason.WRONG_BODY)
        return validity
    }

    fun verifyCredentialProof(
        compact: String, runId: String, verifiesSignedNonce: (String) -> Boolean = { false },
    ): VerifiedCredentialProof {
        val jws = Jose.decode(compact)
        Jose.exact(jws.header, setOf("alg", "jwk", "key_attestation", "typ"), FailureReason.WRONG_HEADER)
        Jose.exact(jws.payload, setOf("aud", "iat", "nonce"), FailureReason.WRONG_BODY)
        if (jws.header["alg"].requireText(FailureReason.WRONG_HEADER) != "ES256" ||
            jws.header["typ"].requireText(FailureReason.WRONG_HEADER) != CanonicalPidProfile.credentialProofType) throw ProtocolFailure(FailureReason.WRONG_HEADER)
        if (jws.payload["aud"].requireText(FailureReason.WRONG_ENDPOINT) != publicOrigin) throw ProtocolFailure(FailureReason.WRONG_ENDPOINT)
        val proofJwk = try {
            PublicJwk.from(jws.header["jwk"])
        } catch (_: IllegalArgumentException) {
            throw ProtocolFailure(FailureReason.WRONG_HEADER)
        }
        if (proofJwk.crv != "P-256") throw ProtocolFailure(FailureReason.WRONG_KEY)
        val proofKey = try {
            proofJwk.publicKey()
        } catch (_: IllegalArgumentException) {
            throw ProtocolFailure(FailureReason.WRONG_KEY)
        }
        Jose.verify(jws, proofKey)
        val kaCompact = jws.header["key_attestation"].requireText(FailureReason.WRONG_HEADER)
        val ka = Jose.decode(kaCompact)
        Jose.exact(ka.header, setOf("alg", "typ", "x5c"), FailureReason.WRONG_HEADER)
        Jose.exact(ka.payload, setOf("attested_keys", "certification", "exp", "iat", "key_storage", "key_storage_status", "nonce", "user_authentication"), FailureReason.WRONG_BODY)
        if (ka.header["alg"].requireText(FailureReason.WRONG_HEADER) !in setOf("ES256", "ES384", "ES512") ||
            ka.header["typ"].requireText(FailureReason.WRONG_HEADER) != CanonicalPidProfile.kaType) throw ProtocolFailure(FailureReason.WRONG_HEADER)
        val signerDeadline = verifyAttestationSignature(ka, AttestationSignerRole.KA)
        val validity = verifyKaProfile(ka.payload, runId, signerDeadline, minimumKeyAssurance)
        val attestedKey = if (ka.payload["attested_keys"].isArray && ka.payload["attested_keys"].size() == 1) {
            try {
                PublicJwk.from(ka.payload["attested_keys"][0])
            } catch (_: IllegalArgumentException) {
                throw ProtocolFailure(FailureReason.WRONG_KEY)
            }
        } else {
            throw ProtocolFailure(FailureReason.WRONG_KEY)
        }
        if (attestedKey.crv != "P-256" || attestedKey != proofJwk) throw ProtocolFailure(FailureReason.WRONG_KEY)
        val proofNonce = jws.payload["nonce"].requireText(FailureReason.WRONG_BODY)
        val binding = ka.payload["nonce"].requireText(FailureReason.WRONG_BODY)
        val signedDigestBinding = '.' in proofNonce && binding == "sha256:${sha256B64(proofNonce)}" && verifiesSignedNonce(proofNonce)
        if (binding != proofNonce && !signedDigestBinding) throw ProtocolFailure(FailureReason.WRONG_BODY)
        val iat = jws.payload["iat"].requireEpochInstant(FailureReason.WRONG_TIME)
        if (iat.isBefore(clock.instant().minusSeconds(60)) || iat.isAfter(clock.instant().plusSeconds(5))) throw ProtocolFailure(FailureReason.WRONG_TIME)
        return VerifiedCredentialProof(proofJwk, proofNonce,
            sha256Hex(kaCompact.toByteArray(Charsets.US_ASCII)),
            sha256Hex(compact.toByteArray(Charsets.US_ASCII)),
            minOf(validity.validUntil, iat.plusSeconds(60)))
    }

    data class VerifiedBatchCredentialProofs(
        val keys: List<PublicJwk>,
        val nonce: String,
        val kaDigest: String,
        val proofDigests: List<String>,
        val validUntil: Instant,
    )

    fun verifyBatchCredentialProofs(
        proofs: List<String>,
        runId: String,
        minimumAssurance: PidKeyAssurance = PidKeyAssurance.HIGH,
    ): VerifiedBatchCredentialProofs {
        if (proofs.isEmpty()) throw ProtocolFailure(FailureReason.WRONG_BODY)
        val now = clock.instant()
        val parsedKeys = mutableListOf<PublicJwk>()
        val proofDigests = mutableListOf<String>()
        var batchNonce: String? = null
        var sharedKaCompact: String? = null
        var minProofValidUntil: Instant? = null

        for (compact in proofs) {
            val jws = Jose.decode(compact)
            Jose.exact(jws.header, setOf("alg", "jwk", "key_attestation", "typ"), FailureReason.WRONG_HEADER)
            Jose.exact(jws.payload, setOf("aud", "iat", "nonce"), FailureReason.WRONG_BODY)
            if (jws.header["alg"].requireText(FailureReason.WRONG_HEADER) != "ES256" ||
                jws.header["typ"].requireText(FailureReason.WRONG_HEADER) != CanonicalPidProfile.credentialProofType) {
                throw ProtocolFailure(FailureReason.WRONG_HEADER)
            }
            if (jws.payload["aud"].requireText(FailureReason.WRONG_ENDPOINT) != publicOrigin) {
                throw ProtocolFailure(FailureReason.WRONG_ENDPOINT)
            }
            val proofJwk = try {
                PublicJwk.from(jws.header["jwk"])
            } catch (_: IllegalArgumentException) {
                throw ProtocolFailure(FailureReason.WRONG_KEY)
            }
            if (proofJwk.crv != CanonicalPidProfile.deviceKeyCurve) throw ProtocolFailure(FailureReason.WRONG_KEY)
            val proofKey = try {
                proofJwk.publicKey()
            } catch (_: IllegalArgumentException) {
                throw ProtocolFailure(FailureReason.WRONG_KEY)
            }
            Jose.verify(jws, proofKey)
            val iat = jws.payload["iat"].requireEpochInstant(FailureReason.WRONG_TIME)
            if (iat.isBefore(now.minusSeconds(60)) || iat.isAfter(now.plusSeconds(5))) {
                throw ProtocolFailure(FailureReason.WRONG_TIME)
            }
            val proofNonce = jws.payload["nonce"].requireText(FailureReason.WRONG_BODY)
            if (proofNonce.isBlank()) throw ProtocolFailure(FailureReason.WRONG_BODY)
            if (batchNonce == null) batchNonce = proofNonce
            else if (batchNonce != proofNonce) throw ProtocolFailure(FailureReason.INVALID_NONCE)

            val kaCompact = jws.header["key_attestation"].requireText(FailureReason.WRONG_HEADER)
            if (sharedKaCompact == null) sharedKaCompact = kaCompact
            else if (sharedKaCompact != kaCompact) throw ProtocolFailure(FailureReason.WRONG_HEADER)

            parsedKeys.add(proofJwk)
            proofDigests.add(sha256Hex(compact.toByteArray(Charsets.US_ASCII)))
            val proofExpiry = iat.plusSeconds(60)
            minProofValidUntil = minProofValidUntil?.let { minOf(it, proofExpiry) } ?: proofExpiry
        }

        val kaCompact = sharedKaCompact!!
        val ka = Jose.decode(kaCompact)
        Jose.exact(ka.header, setOf("alg", "typ", "x5c"), FailureReason.WRONG_HEADER)
        Jose.exact(
            ka.payload,
            setOf("attested_keys", "certification", "exp", "iat", "key_storage", "key_storage_status", "nonce", "user_authentication"),
            FailureReason.WRONG_BODY,
        )
        if (ka.header["alg"].requireText(FailureReason.WRONG_HEADER) !in setOf("ES256", "ES384", "ES512") ||
            ka.header["typ"].requireText(FailureReason.WRONG_HEADER) != CanonicalPidProfile.kaType
        ) {
            throw ProtocolFailure(FailureReason.WRONG_HEADER)
        }
        val signerDeadline = verifyAttestationSignature(ka, AttestationSignerRole.KA)
        val validity = verifyKaProfile(ka.payload, runId, signerDeadline, minimumAssurance)
        val attested = ka.payload["attested_keys"]
        if (!attested.isArray || attested.size() != parsedKeys.size) {
            throw ProtocolFailure(FailureReason.WRONG_KEY)
        }
        val attestedJwks = (0 until attested.size()).map { idx ->
            val presented = attested[idx] as? ObjectNode ?: throw ProtocolFailure(FailureReason.WRONG_KEY)
            Jose.exact(presented, setOf("crv", "kty", "x", "y"), FailureReason.WRONG_HEADER)
            val jwk = try {
                PublicJwk.from(presented)
            } catch (_: IllegalArgumentException) {
                throw ProtocolFailure(FailureReason.WRONG_KEY)
            }
            if (jwk.crv != CanonicalPidProfile.deviceKeyCurve) throw ProtocolFailure(FailureReason.WRONG_KEY)
            jwk.publicKey()
            jwk
        }
        if (attestedJwks.map { it.thumbprint() }.distinct().size != attestedJwks.size) {
            throw ProtocolFailure(FailureReason.KEY_REUSE)
        }
        if (attestedJwks != parsedKeys) {
            throw ProtocolFailure(FailureReason.WRONG_KEY)
        }
        val nonce = checkNotNull(batchNonce)
        val binding = ka.payload["nonce"].requireText(FailureReason.INVALID_NONCE)
        if (binding != nonce && ('.' !in nonce || binding != "sha256:${sha256B64(nonce)}")) {
            throw ProtocolFailure(FailureReason.INVALID_NONCE)
        }
        return VerifiedBatchCredentialProofs(
            keys = parsedKeys,
            nonce = batchNonce,
            kaDigest = sha256Hex(kaCompact.toByteArray(Charsets.US_ASCII)),
            proofDigests = proofDigests,
            validUntil = minOf(validity.validUntil, minProofValidUntil!!),
        )
    }

    fun verifyActivationPayload(payload: ObjectNode, transaction: Transaction, challenge: ActivationChallenge) {
        Jose.exact(payload, setOf("activation_kind", "activation_request_id", "activation_challenge", "domain", "issuance_transaction_id", "ordered_pair_digest", "predecessor_pair_reference", "profile_id", "run_id"), FailureReason.WRONG_BODY)
        val expectedKind = when (transaction.reissuanceKind) {
            ReissuanceKind.INITIAL -> CanonicalPidProfile.initialActivationKind
            ReissuanceKind.ORDINARY_REISSUANCE -> CanonicalPidProfile.ordinaryReissuanceKind
            ReissuanceKind.LOST_UNIT_REPLACEMENT -> CanonicalPidProfile.lostUnitReplacementKind
        }
        if (payload["domain"].requireText(FailureReason.WRONG_BODY) != CanonicalPidProfile.activationDomain ||
            payload["profile_id"].requireText(FailureReason.WRONG_BODY) != CanonicalPidProfile.profileId ||
            payload["run_id"].requireText(FailureReason.WRONG_BODY) != transaction.runId ||
            payload["issuance_transaction_id"].requireText(FailureReason.WRONG_BODY) != transaction.issuanceId ||
            payload["activation_request_id"].requireText(FailureReason.WRONG_BODY) != challenge.requestId ||
            payload["activation_challenge"].requireText(FailureReason.WRONG_BODY) != challenge.challenge ||
            payload["activation_kind"].requireText(FailureReason.WRONG_BODY) != expectedKind ||
            payload["ordered_pair_digest"].requireText(FailureReason.WRONG_BODY) != challenge.orderedPairDigest ||
            payload["predecessor_pair_reference"].requireText(FailureReason.WRONG_BODY) != (transaction.predecessor ?: CanonicalPidProfile.initialStatusOutboxReference)) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
    }

    fun verifyPoaAccessToken(compact: String, transaction: Transaction): Instant {
        val token = Jose.decodeProjectWire(compact)
        Jose.exact(token.header, setOf("alg", "kid", "typ"), FailureReason.WRONG_HEADER)
        Jose.exact(token.payload, CanonicalPidProfile.poaAccessTokenClaims, FailureReason.WRONG_BODY)
        val expectedKid = deriveKeyVersionId(CanonicalPidProfile.poaAccessTokenKeyId, poaTokenPublicKey)
        if (token.header["alg"].requireText(FailureReason.SIGNER_REPLACED) != "ES256" ||
            token.header["kid"].requireText(FailureReason.SIGNER_REPLACED) != expectedKid ||
            token.header["typ"].requireText(FailureReason.SIGNER_REPLACED) != CanonicalPidProfile.poaAccessTokenType) {
            throw ProtocolFailure(FailureReason.SIGNER_REPLACED)
        }
        Jose.verify(token, PublicJwk.fromKey(poaTokenPublicKey).publicKey())
        val audience = token.payload["aud"]
        val expiresAt = token.payload["exp"].requireEpochInstant(FailureReason.WRONG_BODY)
        val issuedAt = token.payload["iat"].requireEpochInstant(FailureReason.WRONG_BODY)
        val cnf = token.payload["cnf"] as? ObjectNode ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        Jose.exact(cnf, setOf("jkt"), FailureReason.WRONG_BODY)
        if (!audience.isArray || (0 until audience.size()).map { audience[it].requireText(FailureReason.WRONG_BODY) } != listOf("SVC-ATTEST", "SVC-PID") ||
            token.payload["iss"].requireText(FailureReason.WRONG_BODY) != publicOrigin ||
            token.payload["profile_id"].requireText(FailureReason.WRONG_BODY) != CanonicalPidProfile.poaProfileId ||
            token.payload["run_id"].requireText(FailureReason.WRONG_BODY) != transaction.runId ||
            token.payload["epoch_id"].requireText(FailureReason.WRONG_BODY) != transaction.poaEpoch.toString() ||
            token.payload["scope"].requireText(FailureReason.WRONG_BODY) != CanonicalPidProfile.proofOfAgeScope ||
            cnf["jkt"].requireText(FailureReason.WRONG_BODY) != transaction.poaDpopJkt ||
            !isB64(token.payload["jti"].requireText(FailureReason.WRONG_BODY), 16) ||
            expiresAt != transaction.poaAccessTokenExpiresAt?.truncatedTo(ChronoUnit.SECONDS) ||
            issuedAt.isAfter(clock.instant().plusSeconds(5)) ||
            expiresAt.isAfter(issuedAt.plusSeconds(900))) throw ProtocolFailure(FailureReason.WRONG_BODY)
        return expiresAt
    }
}

internal fun isB64(value: String, bytes: Int): Boolean = try {
    value.length == (bytes * 8 + 5) / 6 && B64D.decode(value).size == bytes
} catch (_: IllegalArgumentException) { false }

internal const val LEGACY_WIA_POP_REPLAY_PATTERN = "^wia:https://[^/]+/oauth/([^/]+)/(?:par|token):(.*)$"

internal fun wiaPopReplayNamespace(): String = "wia:${CanonicalPidProfile.profileId}:${CanonicalPidProfile.clientId}:"

private fun wiaPopReplayIdentity(runId: String, jti: String): String = "${wiaPopReplayNamespace()}$runId:$jti"
