package bg.openwallet.verifier

import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PublicKey
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.time.Clock
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset
import java.util.Base64
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

private const val LEAF_DER = "MIIBtjCCAVygAwIBAgIUBsBPuPd4pgx/GXNAqfGYDVzdG+AwCgYIKoZIzj0EAwIwITEfMB0GA1UEAwwWQkdPVyBTeW50aGV0aWMgUlAgUm9vdDAeFw0yNjA4MjIyMjM4MzZaFw0yNjA5MjEyMjM4MzZaMB8xHTAbBgNVBAMMFHJwLXN5bi1lZ292LWxvZ2luLXYxMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEpjCNu3aZDvwb1Gucys7yyAbnuY1Q3j7VuA0iHBvhK6+BIPHe9JFeESgL7PGeUjsTvMtOHmbU8PBOpF1/n9VM3qN0MHIwDAYDVR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMCB4AwEgYDVR0lBAswCQYHKIGMXQUBBjAdBgNVHQ4EFgQU36abgTxSvECW4MTL7c6ZzdPxI+AwHwYDVR0jBBgwFoAUmx0xbUcIS0ktpFKslaRebg0wonswCgYIKoZIzj0EAwIDSAAwRQIhALu1d2x66fiTw2ZuZTzLlR88ebqxeQ+JrMusbKAAfBVLAiBtOemkvBrzeO1y72BiD5lKYV5EQmj8S2M4q9E53vltAg=="
private const val ROOT_DER = "MIIBljCCAT2gAwIBAgIUMB1MslqfMAXciJKOifCXlw/rFF0wCgYIKoZIzj0EAwIwITEfMB0GA1UEAwwWQkdPVyBTeW50aGV0aWMgUlAgUm9vdDAeFw0yNjA4MjIyMjM4MzZaFw0yNjA5MjEyMjM4MzZaMCExHzAdBgNVBAMMFkJHT1cgU3ludGhldGljIFJQIFJvb3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATJfhycfHk9SKM2AxZEp0/8J6mWaGwutdKPBIn8Mk8EbN2QFBkKpBIVxepmUeTvru5gttqwbejVxdazJxze7Tuho1MwUTAdBgNVHQ4EFgQUmx0xbUcIS0ktpFKslaRebg0wonswHwYDVR0jBBgwFoAUmx0xbUcIS0ktpFKslaRebg0wonswDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNHADBEAiBGmYeO7NRvlF2ZsiKtFh601G2Q8E1SyVJ2yPspoyO7gAIgFv1GNdUYxC3ag2KSlSH3QJFN93CSsHHfwRcvGspktp8="
private const val LEAF_PRIVATE_KEY = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgg4xgh+IUbb4CrlLQjh7kl95oZ++ad5TbxtAgzthwOIChRANCAASmMI27dpkO/BvUa5zKzvLIBue5jVDePtW4DSIcG+Err4Eg8d70kV4RKAvs8Z5SOxO8y04eZtTw8E6kXX+f1Uze"

private val TESTS: Map<String, () -> Unit> = linkedMapOf(
    "ac1-signed-request-idempotent-gone" to ::signedRequestIdempotentGone,
    "ac1-access-chain-and-projection-refusals" to ::accessChainAndProjectionRefusals,
    "ac2-one-time-retention-replay" to ::oneTimeRetentionReplay,
    "ac3-distinct-outcome-completeness" to ::distinctOutcomeCompleteness,
    "ac4-ac5-route-and-pseudonym-absence" to ::routeAndPseudonymAbsence,
    "obligation-map-completeness" to ::obligationMapCompleteness,
    "portal-loopback-smoke" to ::portalLoopbackSmoke,
    "portal-jvm-restart-resumes-pid-handoff-and-source-cap" to ::portalJvmRestart,
    "portal-offline-sweep-erases-expired-private-keys-and-claims" to ::portalOfflineExpiry,
    "portal-interactive-registry-refreshes-before-crl-expiry" to ::portalLoopbackRefreshesRegistry,
    "portal-kotlin-bff-pid-session-csrf-and-typed-results" to ::verifierBffPid,
    "portal-kotlin-bff-static-assets" to ::verifierBffStaticAssets,
    "result-expiry-governed-by-result-ttl" to ::resultExpiryGovernedByResultTtl,
    "svc01-strict-json-unicode-escape" to ::strictJsonUnicodeEscape,
) + fullPresentationTests + verifierLauncherTests

fun main(args: Array<String>) {
    val selected = when {
        args.isEmpty() -> TESTS
        args.size == 2 && args[0] == "--test" -> linkedMapOf(
            args[1] to requireNotNull(TESTS[args[1]]) { "unknown test ${args[1]}" },
        )
        else -> error("usage: VerifierTestKt [--test NAME]")
    }
    selected.forEach { (name, test) ->
        test()
        println("PASS $name")
    }
    println("PROOF svc-verifier tests=${selected.size} request_ttl=300 raw_ttl=900 result_ttl=900 replay_ttl=86400")
}

internal class MutableClock(@Volatile var now: Instant) : Clock() {
    override fun getZone(): ZoneId = ZoneOffset.UTC
    override fun withZone(zone: ZoneId): Clock = if (zone == ZoneOffset.UTC) this else Clock.fixed(now, zone)
    override fun instant(): Instant = now
    fun advance(seconds: Long) { now = now.plusSeconds(seconds) }
}

private class CountingEntropy : Entropy {
    var byteCalls = 0
    var keyCalls = 0
    private val counter = AtomicInteger(1)

    override fun bytes(size: Int): ByteArray {
        byteCalls += 1
        val marker = counter.getAndIncrement()
        return ByteArray(size) { index -> (marker + index).toByte() }
    }

    override fun p256KeyPair(): KeyPair {
        keyCalls += 1
        return KeyPairGenerator.getInstance("EC").run {
            initialize(ECGenParameterSpec("secp256r1"))
            generateKeyPair()
        }
    }
}

private data class Harness(
    val clock: MutableClock,
    val entropy: CountingEntropy,
    val store: EphemeralVerifierStore,
    val facade: VerifierFacade,
    val destructionObserver: DestructionObserver,
    val destroyed: MutableList<Pair<Boolean, Boolean>>,
)

internal fun verifierCredentials(): OnlineRequestCredentials {
    val leaf = canonicalBase64Decode(LEAF_DER)
    val root = canonicalBase64Decode(ROOT_DER)
    val leafCertificate = CertificateFactory.getInstance("X.509")
        .generateCertificate(ByteArrayInputStream(leaf)) as X509Certificate
    val signer = LocalEs256Signer.fromPkcs8(canonicalBase64Decode(LEAF_PRIVATE_KEY), leafCertificate.publicKey)
    val projection = ProjectionBinding(
        "rp-syn-egov-login",
        "urn:bgow:synthetic:service:egov-login",
        "rp-syn-egov-login-v1",
        "SYNTHETIC_EGOV_ACCOUNT_LOGIN",
        "rp-syn-egov-login-policy-v1",
        setOf("family_name", "given_name", "personal_administrative_number"),
        sha256Hex(leaf),
        sha256Hex(leafCertificate.publicKey.encoded),
    )
    return OnlineRequestCredentials(leaf, listOf(leaf), root, signer, projection)
}

private fun harness(): Harness {
    val clock = MutableClock(Instant.parse("2026-08-22T22:40:00Z"))
    val entropy = CountingEntropy()
    val destroyed = mutableListOf<Pair<Boolean, Boolean>>()
    val destructionObserver = DestructionObserver { raw, key -> destroyed += raw to key }
    val store = EphemeralVerifierStore(clock, destructionObserver)
    val builder = OnlineRequestBuilder(
        clock,
        entropy,
        verifierCredentials(),
        ByteArray(20) { (it + 1).toByte() },
    )
    return Harness(clock, entropy, store, VerifierFacade(builder, store), destructionObserver, destroyed)
}

private fun signedRequestIdempotentGone() {
    val subject = harness()
    val intent = PresentationIntent(
        "ONLINE_OPENID4VP",
        setOf("family_name", "given_name", "personal_administrative_number"),
    )
    val first = subject.facade.start(intent) as StartResult.Remote
    val fetched = subject.facade.fetch("GET", first.requestId)
    val duplicate = subject.facade.fetch("GET", first.requestId)
    check(fetched.status == 200 && fetched.contentType == "application/oauth-authz-req+jwt")
    check(fetched.body.contentEquals(duplicate.body)) { "pre-terminal GET changed bytes" }
    val compact = fetched.body.toString(Charsets.US_ASCII).split('.')
    check(compact.size == 3)
    val header = canonicalBase64UrlDecode(compact[0]).toString(Charsets.UTF_8)
    val payload = canonicalBase64UrlDecode(compact[1]).toString(Charsets.UTF_8)
    val signature = canonicalBase64UrlDecode(compact[2])
    check(topLevelKeys(header) == setOf("alg", "typ", "x5c"))
    check(topLevelKeys(payload) == setOf(
        "aud", "client_id", "client_metadata", "dcql_query", "exp", "iat", "nonce",
        "response_mode", "response_type", "response_uri", "state",
    ))
    check("\"alg\":\"ES256\"" in header && "\"typ\":\"oauth-authz-req+jwt\"" in header)
    check(LEAF_DER in header && ROOT_DER !in header) { "x5c did not contain only the leaf-to-root chain with root omitted" }
    val iat = numericClaim(payload, "iat")
    val exp = numericClaim(payload, "exp")
    check(exp - iat == 300L)
    check("\"response_mode\":\"direct_post.jwt\"" in payload)
    check("\"response_type\":\"vp_token\"" in payload)
    check("\"encrypted_response_enc_values_supported\":[\"A256GCM\",\"A128GCM\"]" in payload)
    check(first.clientId == "x509_hash:${b64Url(sha256(canonicalBase64Decode(LEAF_DER)))}")
    val leafCertificate = CertificateFactory.getInstance("X.509")
        .generateCertificate(ByteArrayInputStream(canonicalBase64Decode(LEAF_DER))) as X509Certificate
    val signingInput = "${compact[0]}.${compact[1]}".toByteArray(Charsets.US_ASCII)
    check(Signature.getInstance("SHA256withECDSAinP1363Format").run {
        initVerify(leafCertificate.publicKey)
        update(signingInput)
        verify(signature)
    })

    val second = subject.facade.start(intent) as StartResult.Remote
    val secondJar = subject.facade.fetch("GET", second.requestId).body
    val secondCompact = secondJar.toString(Charsets.US_ASCII).split('.')
    check(secondCompact.size == 3)
    val secondPayload = canonicalBase64UrlDecode(secondCompact[1]).toString(Charsets.UTF_8)
    check(first.requestId != second.requestId && !fetched.body.contentEquals(secondJar)) {
        "fresh request did not rotate its request and response-encryption binding"
    }
    check(stringClaim(payload, "nonce") != stringClaim(secondPayload, "nonce"))
    check(stringClaim(payload, "state") != stringClaim(secondPayload, "state"))
    check(stringClaim(payload, "kid") != stringClaim(secondPayload, "kid"))
    check(
        (stringClaim(payload, "x") to stringClaim(payload, "y")) !=
            (stringClaim(secondPayload, "x") to stringClaim(secondPayload, "y")),
    ) { "fresh request reused its P-256 response-encryption public key" }
    check(subject.entropy.byteCalls == 8 && subject.entropy.keyCalls == 2) {
        "request creation did not allocate fresh ID/nonce/state/kid/key material exactly once per request"
    }

    val firstPlaintext = "synthetic-valid-response".toByteArray(StandardCharsets.UTF_8)
    val firstEncrypted = encryptResponse(fetched.body, firstPlaintext)
    subject.facade.receive(first.requestId, sha256Hex(firstEncrypted), firstEncrypted)
    val goneAfterResponse = subject.facade.fetch("GET", first.requestId)
    val repeatedGone = subject.facade.fetch("GET", first.requestId)
    check(goneAfterResponse.status == 410 && goneAfterResponse.body.contentEquals(repeatedGone.body))
    check(goneAfterResponse.contentType == "application/json")
    check(goneAfterResponse.body.contentEquals("{\"error\":\"gone\"}".toByteArray(Charsets.US_ASCII))) {
        "post-terminal body is not the fixed disclosure-free GONE response"
    }
    val goneText = goneAfterResponse.body.toString(Charsets.US_ASCII).lowercase()
    check("session" !in goneText && "presentation" !in goneText && first.requestId !in goneText) {
        "post-terminal GONE response leaked session or presentation information"
    }

    val malformed = subject.facade.start(intent) as StartResult.Remote
    val notAJwe = "not-a-jwe".toByteArray(StandardCharsets.US_ASCII)
    subject.facade.receive(malformed.requestId, sha256Hex(notAJwe), notAJwe)
    expectRefusal(RefusalCode.RESPONSE_ENCRYPTION_INVALID) {
        subject.facade.process(malformed.requestId, emptySet()) { ValidationObservation.SUCCESS }
    }
    println("RESPONSE_BINDING_REJECTED input=not-a-jwe code=RESPONSE_ENCRYPTION_INVALID")

    val wrongRecipient = subject.facade.start(intent) as StartResult.Remote
    val wrongRecipientJar = subject.facade.fetch("GET", wrongRecipient.requestId).body
    val unrelatedKey = KeyPairGenerator.getInstance("EC").run {
        initialize(ECGenParameterSpec("secp256r1"))
        generateKeyPair()
    }
    val unrelatedEncrypted = encryptResponse(wrongRecipientJar, firstPlaintext, unrelatedKey.public)
    subject.facade.receive(wrongRecipient.requestId, sha256Hex(unrelatedEncrypted), unrelatedEncrypted)
    expectRefusal(RefusalCode.RESPONSE_ENCRYPTION_INVALID) {
        subject.facade.process(wrongRecipient.requestId, emptySet()) { ValidationObservation.SUCCESS }
    }
    println("RESPONSE_BINDING_REJECTED input=unrelated-key code=RESPONSE_ENCRYPTION_INVALID")

    subject.clock.advance(REQUEST_TTL_SECONDS)
    val goneAfterExpiry = subject.facade.fetch("GET", second.requestId)
    check(goneAfterExpiry.status == 410 && goneAfterExpiry.body.contentEquals(goneAfterResponse.body))
    check(subject.store.diagnostics().sessions == 0) { "expired request identifiers remained in the session store" }
    expectRefusal(RefusalCode.METHOD_NOT_ALLOWED) { subject.facade.fetch("POST", second.requestId) }
}

private fun accessChainAndProjectionRefusals() {
    val leaf = canonicalBase64Decode(LEAF_DER)
    val root = canonicalBase64Decode(ROOT_DER)
    val leafCertificate = CertificateFactory.getInstance("X.509")
        .generateCertificate(ByteArrayInputStream(leaf)) as X509Certificate
    val projection = ProjectionBinding(
        "rp-syn-egov-login",
        "urn:bgow:synthetic:service:egov-login",
        "rp-syn-egov-login-v1",
        "SYNTHETIC_EGOV_ACCOUNT_LOGIN",
        "rp-syn-egov-login-policy-v1",
        setOf("family_name", "given_name", "personal_administrative_number"),
        sha256Hex(leaf),
        sha256Hex(leafCertificate.publicKey.encoded),
    )
    val valid = OnlineRequestCredentials(
        leaf,
        listOf(leaf),
        root,
        LocalEs256Signer.fromPkcs8(canonicalBase64Decode(LEAF_PRIVATE_KEY), leafCertificate.publicKey),
        projection,
    )
    fun construct(credentials: OnlineRequestCredentials, at: Instant = Instant.parse("2026-08-22T22:40:00Z")) =
        OnlineRequestBuilder(Clock.fixed(at, ZoneOffset.UTC), CountingEntropy(), credentials, byteArrayOf(1))

    expectAnyFailure { construct(valid.copy(leafDer = byteArrayOf(0), chainWithoutRoot = listOf(byteArrayOf(0)))) }
    expectAnyFailure { construct(valid.copy(chainWithoutRoot = listOf(leaf, root))) }
    val unrelated = KeyPairGenerator.getInstance("EC").run {
        initialize(ECGenParameterSpec("secp256r1"))
        generateKeyPair()
    }
    val wrongSigner = object : Es256Signer {
        override val publicKey = unrelated.public
        override fun sign(signingInput: ByteArray): ByteArray =
            Signature.getInstance("SHA256withECDSAinP1363Format").run {
                initSign(unrelated.private)
                update(signingInput)
                sign()
            }
    }
    expectAnyFailure { construct(valid.copy(signer = wrongSigner)) }
    expectAnyFailure { construct(valid.copy(projection = projection.copy(intendedUse = ""))) }
    expectAnyFailure { construct(valid).create(setOf("family_name")) }
    expectAnyFailure { construct(valid, Instant.parse("2026-10-22T22:40:00Z")) }
}

private fun oneTimeRetentionReplay() {
    check(listOf(REQUEST_TTL_SECONDS, RAW_RESPONSE_TTL_SECONDS, RESULT_TTL_SECONDS, REPLAY_TTL_SECONDS) ==
        listOf(300L, 900L, 900L, 86_400L))
    val subject = harness()
    val intent = PresentationIntent(
        "ONLINE_OPENID4VP",
        setOf("family_name", "given_name", "personal_administrative_number"),
    )
    val first = subject.facade.start(intent) as StartResult.Remote
    val firstJar = subject.facade.fetch("GET", first.requestId).body
    val firstPlaintext = byteArrayOf(9, 8, 7)
    val firstEncrypted = encryptResponse(firstJar, firstPlaintext)
    subject.facade.receive(first.requestId, sha256Hex(firstEncrypted), firstEncrypted)
    lateinit var parserRaw: ByteArray
    val created = subject.facade.process(first.requestId, setOf("TRUST_UNKNOWN")) { raw ->
        check(raw.contentEquals(firstPlaintext))
        parserRaw = raw
        ValidationObservation.TRUST_UNKNOWN
    }
    check(created.outcome == ValidationOutcome.INDETERMINATE)
    check(created.expiresAt == created.createdAt.plusSeconds(900))
    check(parserRaw.all { it == 0.toByte() }) {
        "one-time parser working material survived validation"
    }
    check(subject.destroyed == listOf(true to true))
    check(subject.store.diagnostics().rawResponses == 0)
    expectRefusal(RefusalCode.RAW_RESPONSE_ALREADY_CONSUMED) {
        subject.facade.process(first.requestId, emptySet()) { ValidationObservation.SUCCESS }
    }
    val delivered = subject.facade.deliver(first.requestId)
    check(delivered == created)
    expectRefusal(RefusalCode.RESULT_ALREADY_DELIVERED) { subject.facade.deliver(first.requestId) }
    val evidence = subject.store.diagnostics().evidenceRecords.single()
    check(evidence == EvidenceRecord(created.resultDigest, ValidationOutcome.INDETERMINATE))
    check(EvidenceRecord::class.java.declaredFields.map { it.name }.toSet() == setOf("resultDigest", "outcome"))
    assertStoreStateAfterErasure(
        subject.store,
        subject.clock,
        subject.destructionObserver,
        sha256Hex(firstEncrypted),
        created.createdAt.plusSeconds(REPLAY_TTL_SECONDS),
        evidence,
    )

    val expiringRaw = subject.facade.start(intent) as StartResult.Remote
    val expiringRawEncrypted = encryptResponse(
        subject.facade.fetch("GET", expiringRaw.requestId).body,
        byteArrayOf(1),
    )
    subject.facade.receive(expiringRaw.requestId, sha256Hex(expiringRawEncrypted), expiringRawEncrypted)
    subject.clock.advance(RAW_RESPONSE_TTL_SECONDS)
    expectRefusal(RefusalCode.RAW_RESPONSE_EXPIRED) {
        subject.facade.process(expiringRaw.requestId, emptySet()) { ValidationObservation.SUCCESS }
    }

    val expiringResult = subject.facade.start(intent) as StartResult.Remote
    val expiringResultEncrypted = encryptResponse(
        subject.facade.fetch("GET", expiringResult.requestId).body,
        byteArrayOf(1),
    )
    subject.facade.receive(expiringResult.requestId, sha256Hex(expiringResultEncrypted), expiringResultEncrypted)
    subject.facade.process(expiringResult.requestId, emptySet()) { ValidationObservation.SUCCESS }
    subject.clock.advance(RESULT_TTL_SECONDS)
    expectRefusal(RefusalCode.RESULT_EXPIRED) { subject.facade.deliver(expiringResult.requestId) }

    val replaySource = subject.facade.start(intent) as StartResult.Remote
    val replayEncrypted = encryptResponse(
        subject.facade.fetch("GET", replaySource.requestId).body,
        byteArrayOf(1),
    )
    val replayDigest = sha256Hex(replayEncrypted)
    subject.facade.receive(replaySource.requestId, replayDigest, replayEncrypted)
    val replayTarget = subject.facade.start(intent) as StartResult.Remote
    expectRefusal(RefusalCode.RESPONSE_REPLAY) {
        subject.facade.receive(replayTarget.requestId, replayDigest, replayEncrypted)
    }
    check(subject.store.diagnostics().replayDigests >= 1)
    subject.clock.advance(REPLAY_TTL_SECONDS)
    subject.store.purgeExpired()
    check(subject.store.diagnostics().replayDigests == 0)
    check(subject.store.diagnostics().sessions == 0) { "purge retained expired request identifiers" }
    val gone = subject.facade.fetch("GET", replayTarget.requestId)
    check(gone.status == 410 && gone.body.contentEquals("{\"error\":\"gone\"}".toByteArray(Charsets.US_ASCII)))
    check(subject.store.diagnostics().sessions == 0) { "GONE lookup recreated an expired identifier" }
    println("REQUEST_RETENTION_PURGED request_id_retained=false after_seconds=$REQUEST_TTL_SECONDS")

    val publicMethods = EphemeralVerifierStore::class.java.declaredMethods
        .filter { java.lang.reflect.Modifier.isPublic(it.modifiers) }
        .map { it.name }.toSet()
    check(publicMethods == setOf(
        "createSession", "fetch", "receiveRaw", "processRaw", "deliver", "diagnostics", "purgeExpired",
        "cancel\$main", "claimRaw\$main", "validateRaw\$main", "commitVerified\$main", "hasResult\$main",
        "hasReceivedResponse\$main",
        "pendingArtifact\$main", "pendingResult\$main", "restoreResult\$main",
    )) {
        "ephemeral store surface drifted: $publicMethods"
    }
    check(publicMethods.none { Regex("backup|archive|snapshot|export", RegexOption.IGNORE_CASE).containsMatchIn(it) })
    check(EphemeralVerifierStore::class.java.declaredFields.none { field ->
        field.type.name.startsWith("java.nio.file") || field.type.name.startsWith("java.io.File")
    })
}

private fun distinctOutcomeCompleteness() {
    val literalObservations = setOf(
        "SUCCESS", "SYNTAX_INVALID", "SIGNATURE_INVALID", "CHAIN_INVALID", "TIME_INVALID", "STATUS_INVALID",
        "BINDING_INVALID", "POLICY_INVALID", "REVOKED", "TRUST_UNKNOWN", "STATUS_UNKNOWN", "TIME_UNCERTAIN",
        "DEPENDENCY_FAILURE", "STALE", "WARNING", "UNSUPPORTED_FORMAT", "UNSUPPORTED_PROFILE", "UNSUPPORTED_CHANNEL",
        "UNSUPPORTED_ZKP", "UNSUPPORTED_REPRESENTATION", "UNSUPPORTED_PAYMENT_SCA",
    )
    val literalOutcomes = setOf("VALID", "INVALID", "INDETERMINATE", "UNSUPPORTED")
    check(ValidationObservation.entries.map { it.name }.toSet() == literalObservations)
    check(ValidationOutcome.entries.map { it.name }.toSet() == literalOutcomes)
    val expected = linkedMapOf<ValidationObservation, ValidationOutcome>()
    expected[ValidationObservation.SUCCESS] = ValidationOutcome.VALID
    setOf(
        ValidationObservation.SYNTAX_INVALID, ValidationObservation.SIGNATURE_INVALID,
        ValidationObservation.CHAIN_INVALID, ValidationObservation.TIME_INVALID, ValidationObservation.STATUS_INVALID,
        ValidationObservation.BINDING_INVALID, ValidationObservation.POLICY_INVALID, ValidationObservation.REVOKED,
    ).forEach { expected[it] = ValidationOutcome.INVALID }
    setOf(
        ValidationObservation.TRUST_UNKNOWN, ValidationObservation.STATUS_UNKNOWN, ValidationObservation.TIME_UNCERTAIN,
        ValidationObservation.DEPENDENCY_FAILURE, ValidationObservation.STALE, ValidationObservation.WARNING,
    ).forEach { expected[it] = ValidationOutcome.INDETERMINATE }
    setOf(
        ValidationObservation.UNSUPPORTED_FORMAT, ValidationObservation.UNSUPPORTED_PROFILE,
        ValidationObservation.UNSUPPORTED_CHANNEL, ValidationObservation.UNSUPPORTED_ZKP,
        ValidationObservation.UNSUPPORTED_REPRESENTATION, ValidationObservation.UNSUPPORTED_PAYMENT_SCA,
    ).forEach { expected[it] = ValidationOutcome.UNSUPPORTED }
    check(expected.keys == ValidationObservation.entries.toSet())
    expected.forEach { (observation, outcome) -> check(mapValidation(observation) == outcome) }
    check(ValidationObservation.entries.filter { mapValidation(it) == ValidationOutcome.VALID } == listOf(ValidationObservation.SUCCESS))
    check(mapValidation(ValidationObservation.STALE) == ValidationOutcome.INDETERMINATE)
    check(mapValidation(ValidationObservation.WARNING) == ValidationOutcome.INDETERMINATE)
    check(mapValidation(ValidationObservation.DEPENDENCY_FAILURE) == ValidationOutcome.INDETERMINATE)
}

private fun routeAndPseudonymAbsence() {
    val subject = harness()
    val expectedActiveRoutes = setOf("ONLINE_OPENID4VP", "PROXIMITY_ISO_18013_5")
    val expectedActiveClaims = mapOf(
        "ONLINE_OPENID4VP" to setOf("family_name", "given_name", "personal_administrative_number"),
        "PROXIMITY_ISO_18013_5" to setOf("age_over_18"),
    )
    check(ACTIVE_ROUTE_POLICIES.keys == expectedActiveRoutes) {
        "active route set drifted: ${ACTIVE_ROUTE_POLICIES.keys}"
    }
    check(ACTIVE_ROUTE_POLICIES.mapValues { (_, policy) -> policy.claims } == expectedActiveClaims) {
        "active claim map drifted: ${ACTIVE_ROUTE_POLICIES.mapValues { (_, policy) -> policy.claims }}"
    }
    val disabledRoutes = listOf(
        "BROWSER_DC_API", "COMBINED_PRESENTATION", "INTERMEDIARY", "ZKP", "REPRESENTATION", "PAYMENT_SCA",
        "NEW_UNREVIEWED_ROUTE",
    )
    val initialEntropy = subject.entropy.byteCalls to subject.entropy.keyCalls
    val initialState = subject.store.diagnostics()
    disabledRoutes.forEach { route ->
        expectRefusal(RefusalCode.UNSUPPORTED_ROUTE) {
            subject.facade.start(PresentationIntent(route, setOf("family_name")))
        }
    }
    val substitutionClaims = listOf("pseudonym", "pid", "account_key", "unit_key", "protocol_metadata")
    substitutionClaims.forEach { claim ->
        expectRefusal(RefusalCode.CLAIM_NOT_ALLOWED) {
            subject.facade.start(
                PresentationIntent("ONLINE_OPENID4VP", expectedActiveClaims.getValue("ONLINE_OPENID4VP") + claim),
            )
        }
    }
    check(subject.entropy.byteCalls to subject.entropy.keyCalls == initialEntropy)
    check(subject.store.diagnostics() == initialState)

    val proximity = subject.facade.start(PresentationIntent("PROXIMITY_ISO_18013_5", setOf("age_over_18")))
    check(proximity == StartResult.Proximity("eu.europa.ec.av.1", "age_over_18", false))
    check(subject.store.diagnostics() == initialState) { "device-local proximity created verifier backend state" }

    val publicSurface = VerifierFacade::class.java.declaredMethods
        .filter { java.lang.reflect.Modifier.isPublic(it.modifiers) }
        .map { it.name }.toSet()
    check(publicSurface == setOf("start", "fetch", "receive", "process", "deliver")) { "facade surface drifted: $publicSurface" }
    val forbiddenTokens = listOf(
        "browser", "digitalcredential", "combined", "intermediary", "zkp", "representation", "payment", "pseudonym",
        "resolver", "catalogue",
    )
    check(publicSurface.none { method -> forbiddenTokens.any { token -> method.contains(token, ignoreCase = true) } })
    check(VerifierFacade::class.java.declaredFields.none { field ->
        field.type.name.startsWith("java.net") || field.name.contains("pseudonym", ignoreCase = true)
    })
}

private fun obligationMapCompleteness() {
    val expectedAcceptance = setOf("AC1", "AC2", "AC3", "AC4", "AC5")
    val obligations = mapOf(
        "AC1" to setOf("ac1-signed-request-idempotent-gone", "ac1-access-chain-and-projection-refusals"),
        "AC2" to setOf("ac2-one-time-retention-replay"),
        "AC3" to setOf("ac3-distinct-outcome-completeness"),
        "AC4" to setOf("ac4-ac5-route-and-pseudonym-absence"),
        "AC5" to setOf("ac4-ac5-route-and-pseudonym-absence"),
    )
    check(obligations.keys == expectedAcceptance)
    check(obligations.values.flatten().all { it in TESTS.keys && it != "obligation-map-completeness" })
    check(obligations.values.all { it.isNotEmpty() })
}

private fun expectRefusal(expected: RefusalCode, action: () -> Unit) {
    val refusal = try {
        action()
        throw AssertionError("expected refusal $expected")
    } catch (failure: VerifierRefusal) {
        failure
    }
    check(refusal.code == expected) { "expected $expected, got ${refusal.code}" }
}

private fun expectAnyFailure(action: () -> Unit) {
    try {
        action()
        throw AssertionError("expected a fail-closed refusal")
    } catch (failure: AssertionError) {
        throw failure
    } catch (_: Exception) {
        // Every malformed chain, signer, projection or time input must fail closed.
    }
}

internal fun encryptResponse(jar: ByteArray, plaintext: ByteArray, recipientOverride: PublicKey? = null): ByteArray {
    val compactRequest = jar.toString(StandardCharsets.US_ASCII).split('.')
    check(compactRequest.size == 3)
    val requestPayload = canonicalBase64UrlDecode(compactRequest[1]).toString(StandardCharsets.UTF_8)
    val kid = stringClaim(requestPayload, "kid")
    val parameters = AlgorithmParameters.getInstance("EC").run {
        init(ECGenParameterSpec("secp256r1"))
        getParameterSpec(java.security.spec.ECParameterSpec::class.java)
    }
    val advertisedRecipient = KeyFactory.getInstance("EC").generatePublic(
        ECPublicKeySpec(
            ECPoint(
                BigInteger(1, canonicalBase64UrlDecode(stringClaim(requestPayload, "x"))),
                BigInteger(1, canonicalBase64UrlDecode(stringClaim(requestPayload, "y"))),
            ),
            parameters,
        ),
    )
    val recipient = recipientOverride ?: advertisedRecipient
    val apu = ByteArray(16) { index -> (index + 21).toByte() }
    val apv = stringClaim(requestPayload, "nonce").toByteArray(StandardCharsets.UTF_8)
    val ephemeral = KeyPairGenerator.getInstance("EC").run {
        initialize(ECGenParameterSpec("secp256r1"))
        generateKeyPair()
    }
    val ephemeralPublic = requireP256(ephemeral.public)
    val protected = CanonicalJson.bytes(
        mapOf(
            "alg" to "ECDH-ES",
            "apu" to b64Url(apu),
            "apv" to b64Url(apv),
            "enc" to "A256GCM",
            "epk" to mapOf(
                "crv" to "P-256",
                "kty" to "EC",
                "x" to b64Url(fixedUnsigned(ephemeralPublic.w.affineX)),
                "y" to b64Url(fixedUnsigned(ephemeralPublic.w.affineY)),
            ),
            "kid" to kid,
        ),
    )
    val encodedProtected = b64Url(protected)
    val sharedSecret = KeyAgreement.getInstance("ECDH").run {
        init(ephemeral.private)
        doPhase(recipient, true)
        generateSecret()
    }
    val algorithm = "A256GCM".toByteArray(StandardCharsets.US_ASCII)
    val otherInfo = lengthPrefixedForTest(algorithm) + lengthPrefixedForTest(apu) +
        lengthPrefixedForTest(apv) + ByteBuffer.allocate(4).putInt(256).array()
    val cek = MessageDigest.getInstance("SHA-256").digest(
        ByteBuffer.allocate(4).putInt(1).array() + sharedSecret + otherInfo,
    )
    sharedSecret.fill(0)
    val iv = ByteArray(12) { index -> (index + 1).toByte() }
    val sealed = Cipher.getInstance("AES/GCM/NoPadding").run {
        init(Cipher.ENCRYPT_MODE, SecretKeySpec(cek, "AES"), GCMParameterSpec(128, iv))
        updateAAD(encodedProtected.toByteArray(StandardCharsets.US_ASCII))
        doFinal(plaintext)
    }
    cek.fill(0)
    val ciphertext = sealed.copyOfRange(0, sealed.size - 16)
    val tag = sealed.copyOfRange(sealed.size - 16, sealed.size)
    sealed.fill(0)
    return "$encodedProtected..${b64Url(iv)}.${b64Url(ciphertext)}.${b64Url(tag)}"
        .toByteArray(StandardCharsets.US_ASCII)
}

private fun lengthPrefixedForTest(value: ByteArray): ByteArray =
    ByteBuffer.allocate(4).putInt(value.size).array() + value

private fun assertStoreStateAfterErasure(
    store: EphemeralVerifierStore,
    expectedClock: Clock,
    expectedDestructionObserver: DestructionObserver,
    expectedReplayDigest: String,
    expectedReplayExpiry: Instant,
    expectedEvidence: EvidenceRecord,
) {
    val expectedStateInventory = setOf(
        "clock", "destructionObserver", "maxReplayDigests", "sessions", "rawResponses", "results", "replayDigests", "evidence",
    )
    val fields = EphemeralVerifierStore::class.java.declaredFields
    check(fields.map { it.name }.toSet() == expectedStateInventory) {
        "ephemeral store state inventory drifted: ${fields.map { it.name }.toSet()}"
    }
    val state = fields.associate { field ->
        check(field.trySetAccessible()) { "could not inspect ephemeral store field ${field.name}" }
        field.name to field.get(store)
    }
    check(state.getValue("clock").javaClass === expectedClock.javaClass) {
        "ephemeral store clock runtime class was not exact"
    }
    check(state.getValue("clock") === expectedClock) { "ephemeral store clock dependency changed" }
    check(state.getValue("destructionObserver").javaClass === expectedDestructionObserver.javaClass) {
        "ephemeral store destruction observer runtime class was not exact"
    }
    check(state.getValue("destructionObserver") === expectedDestructionObserver) {
        "ephemeral store destruction observer dependency changed"
    }
    check(state.getValue("sessions").javaClass === LinkedHashMap::class.java) {
        "ephemeral store sessions runtime class was not exact"
    }
    check((state.getValue("sessions") as Map<*, *>).isEmpty()) {
        "ephemeral store retained terminal request state"
    }
    check(state.getValue("rawResponses").javaClass === LinkedHashMap::class.java) {
        "ephemeral store rawResponses runtime class was not exact"
    }
    check((state.getValue("rawResponses") as Map<*, *>).isEmpty()) {
        "ephemeral store retained raw-response state after terminal processing"
    }
    check(state.getValue("results").javaClass === LinkedHashMap::class.java) {
        "ephemeral store results runtime class was not exact"
    }
    check((state.getValue("results") as Map<*, *>).isEmpty()) {
        "ephemeral store retained result state after committed delivery"
    }
    check(state.getValue("replayDigests").javaClass === LinkedHashMap::class.java) {
        "ephemeral store replayDigests runtime class was not exact"
    }
    check(state.getValue("replayDigests") == mapOf(expectedReplayDigest to expectedReplayExpiry)) {
        "ephemeral store replay state was not the exact digest/expiry inventory"
    }
    check(state.getValue("evidence").javaClass === ArrayList::class.java) {
        "ephemeral store evidence runtime class was not exact"
    }
    check(state.getValue("evidence") == listOf(expectedEvidence)) {
        "ephemeral store evidence was not the exact digest/outcome inventory"
    }
    println("RAW_RESPONSE_ERASURE_PROVED declared_state=$expectedStateInventory raw_or_result_state=false")
}

private fun canonicalBase64Decode(value: String): ByteArray = Base64.getDecoder().decode(value).also { decoded ->
    check(Base64.getEncoder().encodeToString(decoded) == value) { "non-canonical base64" }
}

private fun canonicalBase64UrlDecode(value: String): ByteArray = Base64.getUrlDecoder().decode(value).also { decoded ->
    check(Base64.getUrlEncoder().withoutPadding().encodeToString(decoded) == value) { "non-canonical base64url" }
}

private fun numericClaim(json: String, name: String): Long {
    val match = Regex("\\\"${Regex.escape(name)}\\\":([0-9]+)").find(json) ?: error("missing numeric claim $name")
    return match.groupValues[1].toLong()
}

private fun stringClaim(json: String, name: String): String {
    val match = Regex("\\\"${Regex.escape(name)}\\\":\\\"([^\\\"]+)\\\"").find(json)
        ?: error("missing string claim $name")
    return match.groupValues[1]
}

private fun topLevelKeys(json: String): Set<String> {
    require(json.startsWith('{') && json.endsWith('}'))
    val keys = linkedSetOf<String>()
    var index = 1
    var depth = 1
    var inString = false
    var escaped = false
    var previousSignificant = '{'
    while (index < json.lastIndex) {
        val character = json[index]
        if (inString) {
            when {
                escaped -> escaped = false
                character == '\\' -> escaped = true
                character == '"' -> inString = false
            }
            index += 1
            continue
        }
        when (character) {
            '"' -> {
                if (depth == 1 && previousSignificant in setOf('{', ',')) {
                    var end = index + 1
                    var keyEscaped = false
                    while (end < json.lastIndex) {
                        val current = json[end]
                        if (!keyEscaped && current == '"') break
                        keyEscaped = !keyEscaped && current == '\\'
                        if (current != '\\') keyEscaped = false
                        end += 1
                    }
                    require(end > index && json.getOrNull(end + 1) == ':')
                    keys += json.substring(index + 1, end)
                    index = end + 1
                } else {
                    inString = true
                }
            }
            '{', '[' -> depth += 1
            '}', ']' -> depth -= 1
        }
        if (!character.isWhitespace()) previousSignificant = character
        index += 1
    }
    return keys
}

private fun strictJsonUnicodeEscape() {
    check(StrictJson.value("\"\\u0041\\u00e9\\u00E9\"".toByteArray(StandardCharsets.UTF_8)) == "A\u00e9\u00e9") {
        "valid 4-hex-digit unicode escapes must be accepted"
    }
    for (malformed in listOf("\"\\u+041\"", "\"\\u-001\"", "\"\\u004g\"", "\"\\u 041\"")) {
        val failure = runCatching {
            StrictJson.value(malformed.toByteArray(StandardCharsets.UTF_8))
        }.exceptionOrNull()
        check(failure is IllegalArgumentException && failure.message == "invalid JSON unicode escape") {
            "expected invalid JSON unicode escape for $malformed, got $failure"
        }
    }
}
