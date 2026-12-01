package bg.openwallet.attestationprovider

import bg.openwallet.services.catalogue.CatalogueCache
import bg.openwallet.services.catalogue.CatalogueEnvelope
import bg.openwallet.services.catalogue.CatalogueRefusal
import bg.openwallet.services.catalogue.FULL_OVERLAY
import bg.openwallet.services.catalogue.MEMBERSHIP_ISSUER
import bg.openwallet.services.catalogue.MEMBERSHIP_PROFILE
import bg.openwallet.services.catalogue.MEMBERSHIP_VCT
import bg.openwallet.services.catalogue.MembershipPolicy
import bg.openwallet.services.catalogue.VerifiedCatalogue
import java.security.PublicKey
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Clock
import java.time.Instant
import java.util.Base64

data class MembershipStatusReference(val uri: String, val index: Int)

interface MembershipStatusCounterpart {
    /** Commit a distinct status reference per credential, atomically with successful production. */
    fun <T> allocate(count: Int, validUntil: Instant, produce: (List<MembershipStatusReference>) -> T): T
}

data class MembershipCredentialRequest(
    val accessToken: String, val dpop: String, val wia: String, val jwtProofs: List<String>,
)

sealed interface MembershipResult {
    class Issued internal constructor(credentials: List<String>) : MembershipResult {
        val credentials = java.util.List.copyOf(credentials)
    }
    data class Deferred(val transactionId: String, val interval: Int) : MembershipResult
}

data class MembershipOffer(val issuerState: String, val authorizationServer: String) {
    fun json(): ExactBytes = ExactBytes(Jcs.encode(JSON.createObjectNode()
        .put("credential_issuer", MEMBERSHIP_ISSUER)
        .set("credential_configuration_ids", JSON.createArrayNode().add(MEMBERSHIP_PROFILE))
        .set("grants", JSON.createObjectNode().set("authorization_code", JSON.createObjectNode()
            .put("issuer_state", issuerState).put("authorization_server", authorizationServer)))))
}

/** FULL-only credential issuer. Its cache refresh input contains policy metadata alone. */
class MembershipIssuer(
    executionOverlay: String,
    private val runId: String,
    private val clock: Clock,
    private val teardown: Instant,
    private val catalogue: CatalogueCache,
    private val signer: MembershipSigning,
    private val deferredCrypto: MembershipDeferredCryptography,
    private val statuses: MembershipStatusCounterpart,
    private val authorizationServer: String,
    authorizationKey: PublicKey,
    walletAuthority: PublicKey,
    walletSigners: MembershipAttestationSigners,
    walletStatus: MembershipWalletStatus,
    private val embeddedRulebook: String,
    private val embeddedStandardPin: String,
    embeddedClaims: Set<String>,
    private val random: SecureRandom = SecureRandom(),
    private val capacity: Int = 4096,
) {
    private data class Replay(
        val requestDigest: String, val result: MembershipResult, val expiresAt: Instant,
    )
    private data class Pending(
        val accessBinding: String, val expiresAt: Instant, val readyAt: Instant, val sealed: MembershipSealedState,
    )

    private val proofVerifier = MembershipProofs(authorizationServer, authorizationKey, walletAuthority, walletSigners, walletStatus,
        runId, teardown)
    private val signerKeyId = deriveKeyVersionId("membership-credential-signer", signer.publicKey)
    private val embeddedClaims = java.util.Set.copyOf(embeddedClaims)
    private val offerTokens = MembershipOfferTokens(runId, random)
    private val nonceTokens = MembershipNonceTokens(runId, teardown, random)
    private val consumedOffers = mutableMapOf<String, Instant>()
    private val consumedNonces = mutableMapOf<Long, Instant>()
    private val credentialReplays = mutableMapOf<String, Replay>()
    private val completionReplays = mutableMapOf<String, Replay>()
    private val pending = mutableMapOf<String, Pending>()
    private val dpopUses = mutableMapOf<String, Instant>()
    private val usedKeys = mutableSetOf<String>()

    private val signerX5c: List<String>

    init {
        require(executionOverlay == FULL_OVERLAY && capacity > 0)
        CanonicalAttestationProfile.requireRunId(runId)
        require(setOf(signer.publicKey, authorizationKey, walletAuthority).size == 3)
        require(embeddedClaims.all { it == "member" } && embeddedStandardPin.matches(Regex("[a-f0-9]{64}")))
        require(bg.openwallet.services.catalogue.syntheticHttpsEndpoint(authorizationServer))
        val chainDer = signer.certificateChainDer
        require(chainDer.isNotEmpty() && chainDer.all(ByteArray::isNotEmpty)) {
            "membership signer requires a non-empty DER certificate chain"
        }
        val factory = CertificateFactory.getInstance("X.509")
        val leaf = factory.generateCertificate(chainDer.first().inputStream()) as X509Certificate
        require(leaf.encoded.contentEquals(chainDer.first()) && leaf.publicKey.encoded.contentEquals(signer.publicKey.encoded)) {
            "membership signer leaf certificate must match signer public key"
        }
        signerX5c = chainDer.map { Base64.getEncoder().encodeToString(it) }
    }

    @Synchronized
    fun refreshCatalogue(envelope: CatalogueEnvelope?) { catalogue.refresh(envelope) }

    fun metadata(): ExactBytes = ExactBytes(Jcs.encode(JSON.createObjectNode()
        .put("credential_issuer", MEMBERSHIP_ISSUER).put("credential_endpoint", MEMBERSHIP_CREDENTIAL_ENDPOINT)
        .put("deferred_credential_endpoint", MEMBERSHIP_DEFERRED_ENDPOINT).put("nonce_endpoint", "$MEMBERSHIP_ISSUER/nonce")
        .set("authorization_servers", JSON.createArrayNode().add(authorizationServer))
        .set("batch_credential_issuance", JSON.createObjectNode().put("batch_size", 2))
        .set("credential_configurations_supported", JSON.createObjectNode().set(MEMBERSHIP_PROFILE,
            JSON.createObjectNode().put("format", "dc+sd-jwt").put("vct", MEMBERSHIP_VCT).put("scope", MEMBERSHIP_PROFILE)
                .set("cryptographic_binding_methods_supported", JSON.createArrayNode().add("jwk"))
                .set("credential_signing_alg_values_supported", JSON.createArrayNode().add("ES256"))
                .set("proof_types_supported", JSON.createObjectNode().set("jwt", JSON.createObjectNode()
                    .set("proof_signing_alg_values_supported", JSON.createArrayNode().add("ES256"))
                    .set("key_attestations_required", JSON.createObjectNode())))))))

    @Synchronized
    fun offer(mode: MembershipMode): MembershipOffer {
        val now = clock.instant()
        requireActive(now)
        val (snapshot, _) = policy(mode)
        val expiresAt = minOf(now.plusSeconds(MEMBERSHIP_OFFER_LIFETIME_SECONDS), snapshot.effectiveUntil, snapshot.releaseExpiry, teardown)
        return MembershipOffer(offerTokens.create(mode, snapshot.reference, now, expiresAt), authorizationServer)
    }

    fun nonce(): String {
        val now = clock.instant()
        requireActive(now)
        currentCatalogue()
        return nonceTokens.create(now)
    }

    @Synchronized
    fun credential(request: MembershipCredentialRequest): MembershipResult {
        val now = enter()
        val token = proofVerifier.token(request.accessToken, now)
        val (snapshot, policy) = policy(token.mode)
        requireSnapshot(token, snapshot, policy)
        val offer = offerTokens.verify(token.offer, token.mode, snapshot.reference, now)
        reserveDpop(proofVerifier.dpop(request.dpop, request.accessToken, token, MEMBERSHIP_CREDENTIAL_ENDPOINT, now), token, now)
        val proof = proofVerifier.binding(request.wia, request.jwtProofs, token, now)
        val requestDigest = sha256Hex((request.accessToken + "." + request.wia + "." + request.jwtProofs.joinToString("."))
            .toByteArray(Charsets.US_ASCII))
        credentialReplays[token.id]?.let {
            if (it.requestDigest != requestDigest) membershipRefusal(MembershipFailure.REPLAY)
            if (it.result is MembershipResult.Deferred && it.result.transactionId !in pending) {
                membershipRefusal(MembershipFailure.INVALID_TRANSACTION_ID)
            }
            return it.result
        }
        if (offer.id in consumedOffers) membershipRefusal(MembershipFailure.INVALID_OFFER)
        val nonce = nonceTokens.verify(proof.nonce, now)
        if (nonce.id in consumedNonces) membershipRefusal(MembershipFailure.INVALID_NONCE)
        val thumbprints = proof.keys.map(PublicJwk::thumbprint)
        if (thumbprints.any(usedKeys::contains)) membershipRefusal(MembershipFailure.REPLAY)
        room(consumedOffers.size)
        room(consumedNonces.size)
        room(credentialReplays.size)
        if (usedKeys.size + thumbprints.size > capacity * 2L) membershipRefusal(MembershipFailure.CAPACITY)

        val result = if (token.mode == MembershipMode.DEFERRED) {
            room(pending.size)
            val id = randomB64(16, random)
            val expiresAt = minOf(token.expires, proof.expiresAt, offer.expiresAt, now.plusSeconds(900), teardown)
            val readyAt = now.plusSeconds(1)
            if (readyAt >= expiresAt) membershipRefusal(MembershipFailure.EXPIRED_TRANSACTION)
            val statuses = JSON.createArrayNode()
            proof.statuses.forEach { statuses.add(JSON.createObjectNode().put("uri", it.uri).put("idx", it.index)) }
            val keys = Jcs.encode(JSON.createObjectNode().set("holder", proof.keys.single().node()).set("statuses", statuses))
            val accessBinding = sha256Hex(request.accessToken.toByteArray(Charsets.US_ASCII))
            val sealed = try {
                deferredCrypto.seal(deferredBinding(id, accessBinding, snapshot.reference), keys)
            } finally {
                keys.fill(0)
            }
            check(pending.putIfAbsent(id, Pending(accessBinding, expiresAt, readyAt, sealed)) == null)
            MembershipResult.Deferred(id, 1)
        } else {
            issue(proof.keys, snapshot, policy, now)
        }
        usedKeys.addAll(thumbprints)
        consumedNonces[nonce.id] = nonce.expiresAt
        consumedOffers[offer.id] = offer.expiresAt
        credentialReplays[token.id] = Replay(requestDigest, result, minOf(token.expires, nonce.expiresAt, proof.expiresAt, now.plusSeconds(60)))
        return result
    }

    @Synchronized
    fun complete(transactionId: String, accessToken: String, dpop: String): MembershipResult.Issued {
        val now = enter()
        val token = deferredToken(accessToken, dpop, now)
        val accessBinding = sha256Hex(accessToken.toByteArray(Charsets.US_ASCII))
        val (snapshot, policy) = try {
            policy(MembershipMode.DEFERRED).also { requireSnapshot(token, it.first, it.second) }
        } catch (failure: MembershipRefusal) {
            if (pending[transactionId]?.accessBinding == accessBinding) pending.remove(transactionId)
            throw failure
        }
        completionReplays[transactionId]?.let {
            if (it.requestDigest != accessBinding) membershipRefusal(MembershipFailure.INVALID_TRANSACTION_ID)
            return it.result as MembershipResult.Issued
        }
        val row = pending[transactionId] ?: membershipRefusal(MembershipFailure.INVALID_TRANSACTION_ID)
        if (row.accessBinding != accessBinding) membershipRefusal(MembershipFailure.INVALID_TRANSACTION_ID)
        if (now < row.readyAt) membershipRefusal(MembershipFailure.ISSUANCE_PENDING)

        room(completionReplays.size)
        val plaintext = try {
            deferredCrypto.open(deferredBinding(transactionId, accessBinding, snapshot.reference), row.sealed)
        } catch (_: Exception) {
            pending.remove(transactionId)
            membershipRefusal(MembershipFailure.INVALID_TRANSACTION_ID)
        }
        val key = try {
            val decoded = JSON.readTree(plaintext)
            val references = decoded["statuses"].also { check(it.isArray && it.size() == 2) }
            val statuses = (0 until references.size()).map { index ->
                val reference = references[index]
                MembershipStatusReference(reference.memberText("uri"), reference["idx"].asInt())
            }
            proofVerifier.recheckStatuses(statuses, now)
            PublicJwk.from(decoded["holder"]).also { it.publicKey() }
        } catch (_: Exception) {
            pending.remove(transactionId)
            membershipRefusal(MembershipFailure.INVALID_TRANSACTION_ID)
        } finally {
            plaintext.fill(0)
        }
        val issued = issue(listOf(key), snapshot, policy, now)
        pending.remove(transactionId)
        completionReplays[transactionId] = Replay(accessBinding, issued, minOf(row.expiresAt, now.plusSeconds(60)))
        return issued
    }

    @Synchronized
    fun cancel(transactionId: String, accessToken: String, dpop: String) {
        val now = enter()
        deferredToken(accessToken, dpop, now, "$MEMBERSHIP_DEFERRED_ENDPOINT/cancel")
        val row = pending[transactionId] ?: membershipRefusal(MembershipFailure.INVALID_TRANSACTION_ID)
        if (row.accessBinding != sha256Hex(accessToken.toByteArray(Charsets.US_ASCII))) {
            membershipRefusal(MembershipFailure.INVALID_TRANSACTION_ID)
        }
        pending.remove(transactionId)
    }

    @Synchronized
    fun purge() = purgeExpired(clock.instant())

    @Synchronized
    internal fun consumedNonceCount(): Int = consumedNonces.size

    private fun purgeExpired(now: Instant) {
        consumedOffers.entries.removeIf { now >= it.value }
        consumedNonces.entries.removeIf { now >= it.value }
        pending.entries.removeIf { now >= it.value.expiresAt }
        credentialReplays.entries.removeIf { now >= it.value.expiresAt }
        completionReplays.entries.removeIf { now >= it.value.expiresAt }
        dpopUses.entries.removeIf { now >= it.value }
        if (now >= teardown) usedKeys.clear()
    }

    private fun deferredToken(accessToken: String, dpop: String, now: Instant,
        endpoint: String = MEMBERSHIP_DEFERRED_ENDPOINT): MembershipToken {
        val token = proofVerifier.token(accessToken, now)
        if (token.mode != MembershipMode.DEFERRED) membershipRefusal(MembershipFailure.INVALID_TOKEN)
        reserveDpop(proofVerifier.dpop(dpop, accessToken, token, endpoint, now), token, now)
        return token
    }

    private fun reserveDpop(jti: String, token: MembershipToken, now: Instant) {
        room(dpopUses.size)
        if (dpopUses.putIfAbsent("${token.dpopJkt}.$jti", minOf(now.plusSeconds(66), token.expires)) != null) {
            membershipRefusal(MembershipFailure.REPLAY)
        }
    }

    private fun policy(mode: MembershipMode): Pair<VerifiedCatalogue, MembershipPolicy> {
        val snapshot = currentCatalogue()
        val policy = snapshot.membership ?: membershipRefusal(MembershipFailure.POLICY_REFUSED)
        if (policy.issuerKeyId != signerKeyId || policy.issuer != MEMBERSHIP_ISSUER || policy.rulebook != embeddedRulebook ||
            policy.standardPin != embeddedStandardPin || mode.name !in policy.modes ||
            "member" !in embeddedClaims.intersect(policy.disclosureClaims)) membershipRefusal(MembershipFailure.POLICY_REFUSED)
        return snapshot to policy
    }

    private fun requireSnapshot(token: MembershipToken, snapshot: VerifiedCatalogue, policy: MembershipPolicy) {
        if (token.snapshotReference != snapshot.reference ||
            token.trigger?.let { it.name !in policy.modes } == true) membershipRefusal(MembershipFailure.POLICY_REFUSED)
    }

    private fun currentCatalogue(): VerifiedCatalogue = try {
        catalogue.current()
    } catch (_: CatalogueRefusal) {
        membershipRefusal(MembershipFailure.POLICY_REFUSED)
    }

    private fun issue(keys: List<PublicJwk>, snapshot: VerifiedCatalogue, policy: MembershipPolicy, now: Instant): MembershipResult.Issued {
        val until = minOf(now.plusSeconds(86_400), teardown, signer.expiresAt)
        if (until.epochSecond <= now.epochSecond) membershipRefusal(MembershipFailure.UNAVAILABLE)
        return statuses.allocate(keys.size, Instant.ofEpochSecond(until.epochSecond)) { references ->
            val uriPattern = Regex("https://status\\.bg-open-wallet\\.test/membership/$runId/[A-Za-z0-9_-]{1,96}")
            if (references.size != keys.size || references.distinct().size != keys.size ||
                references.any { it.index !in 0..16383 || !uriPattern.matches(it.uri) }) {
                membershipRefusal(MembershipFailure.UNAVAILABLE)
            }
            MembershipResult.Issued(keys.zip(references).map { (key, status) ->
                credentialFor(key, status, snapshot, policy, now, until)
            })
        }
    }

    private fun credentialFor(key: PublicJwk, status: MembershipStatusReference, snapshot: VerifiedCatalogue,
        policy: MembershipPolicy, now: Instant, until: Instant): String {
        val disclosure = B64.encodeToString(Jcs.encode(JSON.createArrayNode()
            .add(randomB64(16, random)).add("member").add(true)))
        val payload = JSON.createObjectNode().put("iss", MEMBERSHIP_ISSUER).put("vct", MEMBERSHIP_VCT)
            .put("iat", now.epochSecond).put("nbf", now.epochSecond).put("exp", until.epochSecond).put("_sd_alg", "sha-256")
            .set("_sd", JSON.createArrayNode().add(sha256B64(disclosure)))
            .set("cnf", JSON.createObjectNode().set("jwk", key.node()))
            .set("status", JSON.createObjectNode().set("status_list", JSON.createObjectNode()
                .put("uri", status.uri).put("idx", status.index)))
            .set("disclosure_policy", JSON.createObjectNode().put("rulebook", policy.rulebook)
                .put("catalogue_reference", snapshot.reference).put("standard_pin", policy.standardPin)
                .set("claims", JSON.createArrayNode().add("member")))
        val x5c = JSON.createArrayNode().also { array -> signerX5c.forEach(array::add) }
        val header = JSON.createObjectNode().put("alg", "ES256").put("typ", "dc+sd-jwt").put("kid", signerKeyId)
            .set("x5c", x5c)
        val input = "${B64.encodeToString(Jcs.encode(header))}.${B64.encodeToString(Jcs.encode(payload))}"
        val compact = "$input.${B64.encodeToString(signer.sign(input.toByteArray(Charsets.US_ASCII)))}"
        Jose.verify(Jose.decode(compact), signer.publicKey)
        return "$compact~$disclosure~"
    }

    private fun deferredBinding(id: String, accessBinding: String, snapshot: String) =
        "BGOW_MEMBERSHIP_DEFERRED_V1\n$runId\n$id\n$accessBinding\n$snapshot".toByteArray(Charsets.US_ASCII)

    private fun enter() = clock.instant().also {
        purgeExpired(it)
        requireActive(it)
    }

    private fun requireActive(now: Instant) {
        if (now >= teardown) membershipRefusal(MembershipFailure.UNAVAILABLE)
    }

    private fun room(size: Int) { if (size >= capacity) membershipRefusal(MembershipFailure.CAPACITY) }
}
