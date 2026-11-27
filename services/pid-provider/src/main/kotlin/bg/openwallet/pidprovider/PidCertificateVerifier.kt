package bg.openwallet.pidprovider

import java.security.InvalidKeyException
import java.security.PublicKey
import java.security.SignatureException
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Clock
import java.time.Instant
import java.util.Date
import tools.jackson.databind.JsonNode
import tools.jackson.databind.node.ObjectNode
import tools.jackson.databind.node.StringNode

internal class PidCertificateVerifier(
    private val walletAuthority: PublicKey,
    private val poaTokenPublicKey: PublicKey,
    private val clock: Clock,
    private val attestationProfile: AttestationProfile,
    private val replaySeen: (ReplayReservation) -> Boolean,
) {
    data class VerifiedWia(val key: PublicJwk, val validUntil: Instant)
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
        if (jws.header["alg"].asString() != CanonicalPidProfile.poaDpopAlgorithm ||
            jws.header["typ"].asString() != CanonicalPidProfile.poaDpopProofType) {
            throw ProtocolFailure(FailureReason.WRONG_HEADER)
        }
        val key = try { PublicJwk.from(jws.header["jwk"]) } catch (_: IllegalArgumentException) {
            throw ProtocolFailure(FailureReason.WRONG_HEADER)
        }
        if (key.crv != "P-256" || key.thumbprint() != dedicatedJkt) throw ProtocolFailure(FailureReason.WRONG_JKT)
        Jose.verify(jws, key.publicKey())
        Jose.exact(jws.payload, CanonicalPidProfile.poaDpopPayloadFields, FailureReason.WRONG_BODY)
        if (jws.payload["aud"].asString() != CanonicalPidProfile.authorizationServerIssuer ||
            jws.payload["htm"].asString() != "POST" || jws.payload["htu"].asString() != endpoint) {
            throw ProtocolFailure(FailureReason.WRONG_ENDPOINT)
        }
        if (jws.payload["ordinary_transaction_dpop_jkt"].asString() != ordinaryJkt ||
            jws.payload["proof_of_age_replenishment_dpop_jkt"].asString() != dedicatedJkt) {
            throw ProtocolFailure(FailureReason.WRONG_JKT)
        }
        if (jws.payload["profile_id"].asString() != CanonicalPidProfile.profileId ||
            jws.payload["client_id"].asString() != clientId ||
            jws.payload["scope"].asString() != CanonicalPidProfile.proofOfAgeScope) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
        if (jws.payload["run_id"].asString() != runId) throw ProtocolFailure(FailureReason.WRONG_RUN)
        val issuedAt = Instant.ofEpochSecond(jws.payload["iat"].longValue())
        if (issuedAt.isBefore(clock.instant().minusSeconds(60)) || issuedAt.isAfter(clock.instant().plusSeconds(5))) {
            throw ProtocolFailure(FailureReason.WRONG_TIME)
        }
        val jti = jws.payload["jti"].asString()
        if (!isB64(jti, 16)) throw ProtocolFailure(FailureReason.WRONG_BODY)
        val reservation = ReplayReservation(dedicatedJkt, jti, issuedAt.plusSeconds(60), issuedAt.plusSeconds(65))
        if (replaySeen(reservation)) throw ProtocolFailure(FailureReason.REPLAY)
        return VerifiedPoaDpop(reservation, sha256Hex(compact.toByteArray(Charsets.US_ASCII)))
    }

    fun verifyWia(compact: String, runId: String): VerifiedWia {
        val jws = Jose.decode(compact)
        Jose.exact(jws.header, setOf("alg", "typ", "x5c"), FailureReason.WRONG_HEADER)
        Jose.exact(jws.payload, setOf("client_status", "cnf", "exp", "sub", "wallet_link", "wallet_name", "wallet_solution_certification_information", "wallet_version"), FailureReason.WRONG_BODY)
        if (jws.header["alg"].asString() !in setOf("ES256", "ES384", "ES512") || jws.header["typ"].asString() != CanonicalPidProfile.wiaType) throw ProtocolFailure(FailureReason.WRONG_HEADER)
        Jose.verify(jws, verifyX5c(jws.header))
        if (jws.payload["sub"].asString() != CanonicalPidProfile.clientId) throw ProtocolFailure(FailureReason.WRONG_BODY)
        if (jws.payload["wallet_name"].asString() != CanonicalPidProfile.walletName ||
            jws.payload["wallet_version"].asString() != attestationProfile.walletVersion ||
            jws.payload["wallet_link"].asString() != CanonicalPidProfile.walletLink ||
            jws.payload["wallet_solution_certification_information"].asString() != attestationProfile.walletCertificationUri) throw ProtocolFailure(FailureReason.WRONG_BODY)
        val expires = Instant.ofEpochSecond(jws.payload["exp"].longValue())
        if (!clock.instant().isBefore(expires) || expires.isAfter(clock.instant().plusSeconds(900))) throw ProtocolFailure(FailureReason.WRONG_TIME)
        verifyStatus(jws.payload["client_status"], attestationProfile.wiaStatusUri, { it in 0 until CanonicalPidProfile.statusAllocatableCardinality }, runId)
        Jose.exact(jws.payload["cnf"] as ObjectNode, setOf("jwk"), FailureReason.WRONG_BODY)
        return VerifiedWia(PublicJwk.from(jws.payload["cnf"]["jwk"]), minOf(expires, attestationProfile.statusExpiresAt))
    }

    private fun verifyX5c(header: ObjectNode): PublicKey {
        val chain = header["x5c"]
        if (!chain.isArray || chain.size() != 1) throw ProtocolFailure(FailureReason.WRONG_HEADER)
        val certificateBytes = try {
            java.util.Base64.getDecoder().decode(chain[0].asString())
        } catch (_: IllegalArgumentException) {
            throw ProtocolFailure(FailureReason.WRONG_KEY)
        }
        val certificate = try {
            CertificateFactory.getInstance("X.509").generateCertificate(certificateBytes.inputStream()) as X509Certificate
        } catch (_: CertificateException) {
            throw ProtocolFailure(FailureReason.WRONG_KEY)
        }
        try {
            certificate.checkValidity(Date.from(clock.instant()))
            certificate.verify(walletAuthority)
        } catch (_: CertificateException) {
            throw ProtocolFailure(FailureReason.WRONG_KEY)
        } catch (_: InvalidKeyException) {
            throw ProtocolFailure(FailureReason.WRONG_KEY)
        } catch (_: SignatureException) {
            throw ProtocolFailure(FailureReason.WRONG_KEY)
        }
        if (certificate.subjectX500Principal == certificate.issuerX500Principal) throw ProtocolFailure(FailureReason.WRONG_KEY)
        return certificate.publicKey
    }

    private fun verifyStatus(node: JsonNode, expectedUri: String, indexAllowed: (Int) -> Boolean, runId: String) {
        if (!expectedUri.contains("/$runId/")) throw ProtocolFailure(FailureReason.WRONG_RUN)
        Jose.exact(node as ObjectNode, setOf("exp", "status"), FailureReason.WRONG_BODY)
        if (Instant.ofEpochSecond(node["exp"].longValue()) != attestationProfile.statusExpiresAt ||
            !attestationProfile.statusExpiresAt.isAfter(clock.instant().plusSeconds(CanonicalPidProfile.preferredStatusPeriod))) {
            throw ProtocolFailure(FailureReason.WRONG_TIME)
        }
        Jose.exact(node["status"] as ObjectNode, setOf("status_list"), FailureReason.WRONG_BODY)
        val status = node["status"]["status_list"]
        Jose.exact(status as ObjectNode, setOf("idx", "uri"), FailureReason.WRONG_BODY)
        if (!status["uri"].asString().contains("/$runId/")) throw ProtocolFailure(FailureReason.WRONG_RUN)
        if (!indexAllowed(status["idx"].asInt()) || status["uri"].asString() != expectedUri) throw ProtocolFailure(FailureReason.WRONG_BODY)
    }

    private fun verifyKaProfile(payload: ObjectNode, runId: String) {
        val keyStorage = payload["key_storage"]
        val userAuthentication = payload["user_authentication"]
        if (payload["certification"].asString() != attestationProfile.keyCertificationUri ||
            !keyStorage.isArray || keyStorage.size() != 1 || keyStorage[0] !is StringNode ||
            keyStorage[0].asString() != CanonicalPidProfile.keyStorage ||
            !userAuthentication.isArray || userAuthentication.size() != 1 || userAuthentication[0] !is StringNode ||
            userAuthentication[0].asString() != CanonicalPidProfile.userAuthentication) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
        val issued = Instant.ofEpochSecond(payload["iat"].longValue())
        val expires = Instant.ofEpochSecond(payload["exp"].longValue())
        if (issued.isBefore(clock.instant().minusSeconds(60)) || issued.isAfter(clock.instant().plusSeconds(5)) ||
            !clock.instant().isBefore(expires) || expires.isAfter(issued.plusSeconds(900))) throw ProtocolFailure(FailureReason.WRONG_TIME)
        verifyStatus(payload["key_storage_status"], attestationProfile.kaStatusUri,
            { it in 0 until CanonicalPidProfile.statusAllocatableCardinality }, runId)
    }

    fun verifyWiaPop(compact: String, jwk: PublicJwk, endpoint: String): ReplayReservation {
        val jws = Jose.decode(compact)
        Jose.exact(jws.header, setOf("alg", "typ"), FailureReason.WRONG_HEADER)
        Jose.exact(jws.payload, setOf("aud", "iat", "iss", "jti"), FailureReason.WRONG_BODY)
        if (jws.header["typ"].asString() != CanonicalPidProfile.wiaPopType || jws.header["alg"].asString() != "ES256") throw ProtocolFailure(FailureReason.WRONG_HEADER)
        if (jws.payload["aud"].asString() != CanonicalPidProfile.authorizationServerIssuer || jws.payload["iss"].asString() != CanonicalPidProfile.clientId) throw ProtocolFailure(FailureReason.WRONG_BODY)
        val iat = Instant.ofEpochSecond(jws.payload["iat"].longValue())
        if (iat.isBefore(clock.instant().minusSeconds(60)) || iat.isAfter(clock.instant().plusSeconds(5))) throw ProtocolFailure(FailureReason.WRONG_TIME)
        Jose.verify(jws, jwk.publicKey())
        val reservation = ReplayReservation(jwk.thumbprint(), "wia:${endpoint}:${jws.payload["jti"].asString()}",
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
    fun verifyPoaKa(compact: String, runId: String, keys: List<PublicJwk>): Instant {
        val ka = Jose.decode(compact)
        Jose.exact(ka.header, setOf("alg", "typ", "x5c"), FailureReason.WRONG_HEADER)
        Jose.exact(ka.payload, setOf("attested_keys", "certification", "exp", "iat", "key_storage", "key_storage_status", "nonce", "user_authentication"), FailureReason.WRONG_BODY)
        if (ka.header["alg"].asString() !in setOf("ES256", "ES384", "ES512") || ka.header["typ"].asString() != CanonicalPidProfile.kaType) {
            throw ProtocolFailure(FailureReason.WRONG_HEADER)
        }
        Jose.verify(ka, verifyX5c(ka.header))
        verifyKaProfile(ka.payload, runId)
        val attested = ka.payload["attested_keys"]
        if (!attested.isArray || attested.size() != 30) throw ProtocolFailure(FailureReason.WRONG_KEY)
        (0 until 30).forEach { index ->
            val presented = attested[index] as? ObjectNode ?: throw ProtocolFailure(FailureReason.WRONG_KEY)
            Jose.exact(presented, setOf("crv", "kty", "x", "y"), FailureReason.WRONG_HEADER)
            if (PublicJwk.from(presented) != keys[index]) throw ProtocolFailure(FailureReason.WRONG_KEY)
        }
        if (ka.payload["nonce"].asString().isBlank()) throw ProtocolFailure(FailureReason.WRONG_BODY)
        return minOf(Instant.ofEpochSecond(ka.payload["exp"].longValue()), attestationProfile.statusExpiresAt)
    }

    fun verifyCredentialProof(compact: String, runId: String): VerifiedCredentialProof {
        val jws = Jose.decode(compact)
        Jose.exact(jws.header, setOf("alg", "jwk", "key_attestation", "typ"), FailureReason.WRONG_HEADER)
        Jose.exact(jws.payload, setOf("aud", "iat", "nonce"), FailureReason.WRONG_BODY)
        if (jws.header["alg"].asString() != "ES256" || jws.header["typ"].asString() != CanonicalPidProfile.credentialProofType) throw ProtocolFailure(FailureReason.WRONG_HEADER)
        if (jws.payload["aud"].asString() != CanonicalPidProfile.credentialIssuer) throw ProtocolFailure(FailureReason.WRONG_ENDPOINT)
        val proofJwk = PublicJwk.from(jws.header["jwk"])
        Jose.verify(jws, proofJwk.publicKey())
        val ka = Jose.decode(jws.header["key_attestation"].asString())
        Jose.exact(ka.header, setOf("alg", "typ", "x5c"), FailureReason.WRONG_HEADER)
        Jose.exact(ka.payload, setOf("attested_keys", "certification", "exp", "iat", "key_storage", "key_storage_status", "nonce", "user_authentication"), FailureReason.WRONG_BODY)
        if (ka.header["alg"].asString() !in setOf("ES256", "ES384", "ES512") || ka.header["typ"].asString() != CanonicalPidProfile.kaType) throw ProtocolFailure(FailureReason.WRONG_HEADER)
        Jose.verify(ka, verifyX5c(ka.header))
        verifyKaProfile(ka.payload, runId)
        if (ka.payload["attested_keys"].size() != 1 || PublicJwk.from(ka.payload["attested_keys"][0]) != proofJwk) throw ProtocolFailure(FailureReason.WRONG_KEY)
        if (ka.payload["nonce"].asString() != jws.payload["nonce"].asString()) throw ProtocolFailure(FailureReason.WRONG_BODY)
        if (Instant.ofEpochSecond(ka.payload["exp"].longValue()).isBefore(clock.instant())) throw ProtocolFailure(FailureReason.WRONG_TIME)
        val iat = Instant.ofEpochSecond(jws.payload["iat"].longValue())
        if (iat.isBefore(clock.instant().minusSeconds(60)) || iat.isAfter(clock.instant().plusSeconds(5))) throw ProtocolFailure(FailureReason.WRONG_TIME)
        return VerifiedCredentialProof(proofJwk, jws.payload["nonce"].asString(),
            sha256Hex(jws.header["key_attestation"].asString().toByteArray(Charsets.US_ASCII)),
            sha256Hex(compact.toByteArray(Charsets.US_ASCII)),
            minOf(Instant.ofEpochSecond(ka.payload["exp"].longValue()), iat.plusSeconds(60), attestationProfile.statusExpiresAt))
    }

    fun verifyActivationPayload(payload: ObjectNode, transaction: Transaction, challenge: ActivationChallenge) {
        Jose.exact(payload, setOf("activation_kind", "activation_request_id", "activation_challenge", "domain", "issuance_transaction_id", "ordered_pair_digest", "predecessor_pair_reference", "profile_id", "run_id"), FailureReason.WRONG_BODY)
        val expectedKind = when (transaction.reissuanceKind) {
            ReissuanceKind.INITIAL -> CanonicalPidProfile.initialActivationKind
            ReissuanceKind.ORDINARY_REISSUANCE -> CanonicalPidProfile.ordinaryReissuanceKind
            ReissuanceKind.LOST_UNIT_REPLACEMENT -> CanonicalPidProfile.lostUnitReplacementKind
        }
        if (payload["domain"].asString() != CanonicalPidProfile.activationDomain || payload["profile_id"].asString() != CanonicalPidProfile.profileId ||
            payload["run_id"].asString() != transaction.runId || payload["issuance_transaction_id"].asString() != transaction.issuanceId ||
            payload["activation_request_id"].asString() != challenge.requestId || payload["activation_challenge"].asString() != challenge.challenge ||
            payload["activation_kind"].asString() != expectedKind ||
            payload["ordered_pair_digest"].asString() != challenge.orderedPairDigest ||
            payload["predecessor_pair_reference"].asString() != (transaction.predecessor ?: CanonicalPidProfile.initialStatusOutboxReference)) throw ProtocolFailure(FailureReason.WRONG_BODY)
    }

    fun verifyPoaAccessToken(compact: String, transaction: Transaction) {
        val token = Jose.decodeProjectWire(compact)
        Jose.exact(token.header, setOf("alg", "kid", "typ"), FailureReason.WRONG_HEADER)
        Jose.exact(token.payload, CanonicalPidProfile.poaAccessTokenClaims, FailureReason.WRONG_BODY)
        val expectedKid = deriveKeyVersionId(CanonicalPidProfile.poaAccessTokenKeyId, poaTokenPublicKey)
        if (token.header["alg"].asString() != "ES256" || token.header["kid"].asString() != expectedKid ||
            token.header["typ"].asString() != CanonicalPidProfile.poaAccessTokenType) throw ProtocolFailure(FailureReason.SIGNER_REPLACED)
        Jose.verify(token, PublicJwk.fromKey(poaTokenPublicKey).publicKey())
        val audience = token.payload["aud"]
        val expiresAt = Instant.ofEpochSecond(token.payload["exp"].longValue())
        val issuedAt = Instant.ofEpochSecond(token.payload["iat"].longValue())
        if (!audience.isArray || (0 until audience.size()).map { audience[it].asString() } != listOf("SVC-ATTEST", "SVC-PID") ||
            token.payload["iss"].asString() != CanonicalPidProfile.authorizationServerIssuer ||
            token.payload["profile_id"].asString() != CanonicalPidProfile.poaProfileId ||
            token.payload["run_id"].asString() != transaction.runId || token.payload["epoch_id"].longValue() != transaction.poaEpoch ||
            token.payload["scope"].asString() != CanonicalPidProfile.proofOfAgeScope ||
            token.payload["cnf"]["jkt"].asString() != transaction.poaDpopJkt || !isB64(token.payload["jti"].asString(), 16) ||
            expiresAt != transaction.poaAccessTokenExpiresAt || issuedAt.isAfter(clock.instant().plusSeconds(5)) ||
            expiresAt.isAfter(issuedAt.plusSeconds(900))) throw ProtocolFailure(FailureReason.WRONG_BODY)
    }
}

internal fun isB64(value: String, bytes: Int): Boolean = try {
    value.length == (bytes * 8 + 5) / 6 && B64D.decode(value).size == bytes
} catch (_: IllegalArgumentException) { false }
