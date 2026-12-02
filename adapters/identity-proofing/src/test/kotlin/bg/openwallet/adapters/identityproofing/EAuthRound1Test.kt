package bg.openwallet.adapters.identityproofing

import java.time.Duration
import java.time.Instant
import java.time.LocalDate

/** Round-1 audit regressions: L1 (replay cache capacity / store seam) and L2 (PII redaction). */
internal fun eAuthRound1Tests(): List<Pair<String, () -> Unit>> = listOf(
    "r1-l1-replay-store-capacity-fails-closed" to ::r1ReplayStoreCapacity,
    "r1-l1-adapter-replay-capacity-and-store-seam" to ::r1AdapterReplayCapacity,
    "r1-l2-verified-identity-tostring-redacted" to ::r1IdentityToStringRedacted,
)

private fun r1Check(condition: Boolean, message: () -> String) {
    if (!condition) throw AssertionError(message())
}

private fun r1Code(block: () -> Unit): String {
    try {
        block()
    } catch (ex: EAuth2Exception) {
        return ex.code
    }
    throw AssertionError("expected EAuth2Exception")
}

private fun tokens(i: Int) = mapOf(
    EAuthReplayTokenKind.REQUEST_ID to "_req_$i",
    EAuthReplayTokenKind.RESPONSE_ID to "_resp_$i",
    EAuthReplayTokenKind.ASSERTION_ID to "_assert_$i",
)

private fun r1ReplayStoreCapacity() {
    val store = InMemoryEAuthReplayStore()
    val now = BASE_NOW
    val expiry = now.plus(Duration.ofHours(1))
    repeat(InMemoryEAuthReplayStore.DEFAULT_CAPACITY) { i ->
        check(store.checkAndRecord(tokens(i), expiry, now) == EAuthReplayDecision.ACCEPTED)
    }
    check(store.liveEntries(EAuthReplayTokenKind.RESPONSE_ID, now) == 10_000)
    // 10,001st live entry: refused, and no unexpired entry was evicted to make room.
    check(store.checkAndRecord(tokens(10_000), expiry, now) == EAuthReplayDecision.CAPACITY_EXCEEDED)
    check(store.isSeen(EAuthReplayTokenKind.RESPONSE_ID, "_resp_0", now)) { "oldest live entry evicted" }
    check(!store.isSeen(EAuthReplayTokenKind.RESPONSE_ID, "_resp_10000", now)) { "refused entry partially recorded" }
    check(store.checkAndRecord(tokens(0), expiry, now) == EAuthReplayDecision.REPLAY)
    // Expired entries are pruned first, so capacity frees up once they expire.
    val later = expiry
    check(store.checkAndRecord(tokens(10_000), later.plus(Duration.ofHours(1)), later) == EAuthReplayDecision.ACCEPTED)
    check(store.liveEntries(EAuthReplayTokenKind.RESPONSE_ID, later) == 1)
}

private fun r1Adapter(store: EAuthReplayStore): Pair<EAuth2IdentityProofingAdapter, Pair<java.security.KeyPair, java.security.cert.X509Certificate>> {
    val sp = generateSelfSignedKeyAndCert("RSA", "CN=BG Open Wallet SP, C=BG")
    val idp = generateSelfSignedKeyAndCert("RSA", "CN=eAuth 2.0 BG IdP, C=BG")
    val config = EAuth2Config(
        idpSsoUrl = IDP_SSO_URL,
        idpEntityId = IDP_ENTITY_ID,
        spEntityId = SP_ENTITY_ID,
        assertionConsumerServiceUrl = ACS_URL,
        requestedServiceOid = SERVICE_OID,
        requestedProviderOid = PROVIDER_OID,
        spSigningKey = sp.first.private,
        spCertificate = sp.second,
        pinnedIdpCertificates = listOf(idp.second),
        clockSkew = Duration.ofSeconds(60),
        requireLoaHigh = true,
    )
    return EAuth2IdentityProofingAdapter(config, store) to idp
}

private fun r1AdapterReplayCapacity() {
    val (adapter, idp) = r1Adapter(InMemoryEAuthReplayStore(capacityPerKind = 1))
    fun response(i: Int, at: Instant = BASE_NOW) = buildSignedSamlResponse(
        idpKeyPair = idp.first,
        idpCert = idp.second,
        responseId = "_resp_cap_$i",
        assertionId = "_assert_cap_$i",
        inResponseTo = "_req_cap_$i",
        notBefore = at.minusSeconds(30),
        notOnOrAfter = at.plusSeconds(300),
        authnInstant = at.minusSeconds(5),
    )
    adapter.verifySamlResponse(response(1), "_req_cap_1", BASE_NOW)
    r1Check(r1Code { adapter.verifySamlResponse(response(2), "_req_cap_2", BASE_NOW) } == "REPLAY_CACHE_CAPACITY") {
        "full replay cache must fail closed"
    }
    r1Check(r1Code { adapter.verifySamlResponse(response(1), "_req_cap_1", BASE_NOW) } == "REPLAY_DETECTED") {
        "live replay entry must not be evicted"
    }
    // After the first entry expires, the slot is reclaimed by pruning.
    val later = BASE_NOW.plus(Duration.ofHours(2))
    adapter.verifySamlResponse(response(3, later), "_req_cap_3", later)

    // Store seam: a failing (e.g. unreachable shared) store fails closed.
    val broken = object : EAuthReplayStore {
        override fun isSeen(kind: EAuthReplayTokenKind, id: String, now: Instant): Boolean = false

        override fun checkAndRecord(
            tokens: Map<EAuthReplayTokenKind, String>,
            expiresAt: Instant,
            now: Instant,
        ): EAuthReplayDecision = throw IllegalStateException("store offline")
    }
    val (brokenAdapter, idp2) = r1Adapter(broken)
    val xml = buildSignedSamlResponse(idp2.first, idp2.second, responseId = "_r_b", assertionId = "_a_b", inResponseTo = "_q_b")
    r1Check(r1Code { brokenAdapter.verifySamlResponse(xml, "_q_b", BASE_NOW) } == "REPLAY_STORE_UNAVAILABLE") {
        "store failure must fail closed"
    }
}

private fun r1IdentityToStringRedacted() {
    val (adapter, idp) = r1Adapter(InMemoryEAuthReplayStore())
    val xml = buildSignedSamlResponse(
        idp.first,
        idp.second,
        responseId = "_resp_pii_secret",
        assertionId = "_assert_pii_secret",
        inResponseTo = "_req_pii_secret",
    )
    val identity = adapter.verifySamlResponse(xml, "_req_pii_secret", BASE_NOW)
    check(identity.nationalIdentifier == VALID_EGN && identity.dateOfBirth == LocalDate.of(1985, 6, 15))
    val rendered = identity.toString()
    for (secret in listOf(
        VALID_EGN, "PNOBG-$VALID_EGN", "ИВАН", "IVAN", "PETROV", "1985-06-15", "ivan.petrov@example.bg",
        "_resp_pii_secret", "_assert_pii_secret", "_req_pii_secret",
    )) {
        r1Check(secret !in rendered) { "VerifiedEAuthIdentity.toString leaked '$secret': $rendered" }
    }
    r1Check("[REDACTED]" in rendered && "EGN" in rendered) { "redacted toString should still be diagnosable: $rendered" }
}
