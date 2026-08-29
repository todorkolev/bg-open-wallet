package bg.openwallet.integration.presentationonline

import bg.openwallet.androidwallet.PidPairActivationReceipt
import bg.openwallet.infra.keys.KeyCatalogue
import bg.openwallet.integration.truststatus.AtomicTrustStatusCache
import bg.openwallet.integration.truststatus.CacheRejected
import bg.openwallet.integration.truststatus.CacheRejectionReason
import bg.openwallet.integration.truststatus.HarnessClock as TrustHarnessClock
import bg.openwallet.integration.truststatus.RUN_START as TRUST_RUN_START
import bg.openwallet.integration.truststatus.StatusPairFixture
import bg.openwallet.integration.truststatus.TrustSeed
import bg.openwallet.integration.truststatus.candidate
import bg.openwallet.integration.truststatus.statusPairFixture
import bg.openwallet.integration.truststatus.trustedSeed
import bg.openwallet.pidprovider.ActivationResult
import bg.openwallet.pidprovider.CommitPremises
import bg.openwallet.pidprovider.MemoryPidPersistence
import bg.openwallet.pidprovider.PairState
import bg.openwallet.pidprovider.PidStateStore
import bg.openwallet.pidprovider.Transaction
import bg.openwallet.verifier.DestructionObserver
import bg.openwallet.verifier.Entropy
import bg.openwallet.verifier.EphemeralVerifierStore
import bg.openwallet.verifier.Es256Signer
import bg.openwallet.verifier.OnlineRequestBuilder
import bg.openwallet.verifier.OnlineRequestCredentials
import bg.openwallet.verifier.ProjectionBinding
import bg.openwallet.verifier.VerifierFacade
import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.nio.file.Path
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PublicKey
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.security.spec.PKCS8EncodedKeySpec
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

internal var currentTest = "<none>"
internal val assertionCounts = linkedMapOf<String, Int>()
internal val attackedReasons = linkedSetOf<String>()

internal fun checkThat(value: Boolean, message: String) {
    assertionCounts[currentTest] = (assertionCounts[currentTest] ?: 0) + 1
    if (!value) throw AssertionError("[$currentTest] $message")
}

internal inline fun <reified T : Throwable> expectFailure(
    reason: String,
    crossinline predicate: (T) -> Boolean = { true },
    block: () -> Unit,
): T {
    val failure = runCatching(block).exceptionOrNull()
    checkThat(failure is T && predicate(failure), "$reason: got ${failure?.javaClass?.simpleName}:${failure?.message}")
    attackedReasons += reason
    return failure as T
}

internal class MutableClock(@Volatile var now: Instant) : Clock() {
    override fun instant(): Instant = now
    override fun getZone(): ZoneId = ZoneOffset.UTC
    override fun withZone(zone: ZoneId): Clock = this
    fun advanceSeconds(seconds: Long) { now = now.plusSeconds(seconds) }
}

internal class CountingEntropy : Entropy {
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

internal data class VerifierHarness(
    val clock: MutableClock,
    val entropy: CountingEntropy,
    val store: EphemeralVerifierStore,
    val facade: VerifierFacade,
    val destroyed: MutableList<Pair<Boolean, Boolean>>,
)

private const val LEAF_DER = "MIIBtjCCAVygAwIBAgIUBsBPuPd4pgx/GXNAqfGYDVzdG+AwCgYIKoZIzj0EAwIwITEfMB0GA1UEAwwWQkdPVyBTeW50aGV0aWMgUlAgUm9vdDAeFw0yNjA4MjIyMjM4MzZaFw0yNjA5MjEyMjM4MzZaMB8xHTAbBgNVBAMMFHJwLXN5bi1lZ292LWxvZ2luLXYxMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEpjCNu3aZDvwb1Gucys7yyAbnuY1Q3j7VuA0iHBvhK6+BIPHe9JFeESgL7PGeUjsTvMtOHmbU8PBOpF1/n9VM3qN0MHIwDAYDVR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMCB4AwEgYDVR0lBAswCQYHKIGMXQUBBjAdBgNVHQ4EFgQU36abgTxSvECW4MTL7c6ZzdPxI+AwHwYDVR0jBBgwFoAUmx0xbUcIS0ktpFKslaRebg0wonswCgYIKoZIzj0EAwIDSAAwRQIhALu1d2x66fiTw2ZuZTzLlR88ebqxeQ+JrMusbKAAfBVLAiBtOemkvBrzeO1y72BiD5lKYV5EQmj8S2M4q9E53vltAg=="
private const val ROOT_DER = "MIIBljCCAT2gAwIBAgIUMB1MslqfMAXciJKOifCXlw/rFF0wCgYIKoZIzj0EAwIwITEfMB0GA1UEAwwWQkdPVyBTeW50aGV0aWMgUlAgUm9vdDAeFw0yNjA4MjIyMjM4MzZaFw0yNjA5MjEyMjM4MzZaMCExHzAdBgNVBAMMFkJHT1cgU3ludGhldGljIFJQIFJvb3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATJfhycfHk9SKM2AxZEp0/8J6mWaGwutdKPBIn8Mk8EbN2QFBkKpBIVxepmUeTvru5gttqwbejVxdazJxze7Tuho1MwUTAdBgNVHQ4EFgQUmx0xbUcIS0ktpFKslaRebg0wonswHwYDVR0jBBgwFoAUmx0xbUcIS0ktpFKslaRebg0wonswDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNHADBEAiBGmYeO7NRvlF2ZsiKtFh601G2Q8E1SyVJ2yPspoyO7gAIgFv1GNdUYxC3ag2KSlSH3QJFN93CSsHHfwRcvGspktp8="
private const val LEAF_PRIVATE_KEY = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgg4xgh+IUbb4CrlLQjh7kl95oZ++ad5TbxtAgzthwOIChRANCAASmMI27dpkO/BvUa5zKzvLIBue5jVDePtW4DSIcG+Err4Eg8d70kV4RKAvs8Z5SOxO8y04eZtTw8E6kXX+f1Uze"

internal fun verifierHarness(): VerifierHarness {
    val leaf = canonicalBase64Decode(LEAF_DER)
    val root = canonicalBase64Decode(ROOT_DER)
    val certificate = CertificateFactory.getInstance("X.509")
        .generateCertificate(ByteArrayInputStream(leaf)) as X509Certificate
    val privateKey = KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(canonicalBase64Decode(LEAF_PRIVATE_KEY)))
    val signer = object : Es256Signer {
        override val publicKey: PublicKey = certificate.publicKey
        override fun sign(signingInput: ByteArray): ByteArray = Signature.getInstance("SHA256withECDSAinP1363Format").run {
            initSign(privateKey)
            update(signingInput)
            sign()
        }
    }
    val projection = ProjectionBinding(
        Canon.RP_ID, Canon.SERVICE_ID, Canon.SERVICE_INSTANCE_ID, Canon.PURPOSE, Canon.POLICY_VERSION,
        Canon.ATTRIBUTES, sha256Hex(leaf), sha256Hex(certificate.publicKey.encoded),
    )
    val clock = MutableClock(TRUST_RUN_START)
    val entropy = CountingEntropy()
    val destroyed = mutableListOf<Pair<Boolean, Boolean>>()
    val store = EphemeralVerifierStore(clock, DestructionObserver { raw, key -> destroyed += raw to key })
    val builder = OnlineRequestBuilder(
        clock, entropy, OnlineRequestCredentials(leaf, listOf(leaf), root, signer, projection),
        ByteArray(20) { (it + 1).toByte() },
    )
    return VerifierHarness(clock, entropy, store, VerifierFacade(builder, store), destroyed)
}

internal fun preDisclosureReview(): PreDisclosureReview = PreDisclosureReview(
    VerifiedRpIdentity(Canon.RP_ID, Canon.LEGAL_NAME_EN),
    ReviewPurpose(Canon.PURPOSE, Canon.PURPOSE_EN),
    Canon.ATTRIBUTES,
    ReviewController(Canon.CONTROLLER_ID, Canon.CONTROLLER_NAME_EN),
    LawfulBasisField(Canon.LAWFUL_BASIS, Canon.LAWFUL_BASIS_SOURCE),
    listOf(ReviewRecipient(Canon.RECIPIENT_ID, Canon.RECIPIENT_NAME_EN)),
    RetentionDeclaration(Canon.RAW_RETENTION, Canon.RESULT_RETENTION),
    SyntheticTestMarker(Canon.LAWFUL_BASIS, Canon.TEST_MARKER_ROLE),
    Canon.POLICY_DIGEST,
)

internal fun realPidActivationReceipt(now: Instant): PidPairActivationReceipt {
    val store = PidStateStore(MemoryPidPersistence())
    val pending = Transaction(
        Canon.RUN_ID, "pid-pair-online-1", "wia", digestText("wia"), "wia-jkt", "ordinary-dpop", "poa-dpop",
        "wallet-client", "https://wallet.bg-open-wallet.test/oauth2/android/callback", "state", "challenge",
        "urn:request:pid-pair-online-1", null, null, PairState.ISSUED_PENDING_ACTIVATION,
    )
    store.create(pending)
    val current = requireNotNull(store.load(pending.issuanceId))
    val activation = ActivationResult("real-svc-pid-atomic-receipt", now, now.plusSeconds(86_400), false)
    current.state = PairState.ACTIVE
    current.receipt = activation
    current.activationBinding = digestText("activation-binding")
    store.activateAtomically(
        current, null, "online-activation-idempotency", digestText("activation-request"), activation,
        CommitPremises(now, now.plusSeconds(300)),
    )
    val active = requireNotNull(store.load(pending.issuanceId))
    checkThat(active.state == PairState.ACTIVE && store.receipt("online-activation-idempotency")?.result == activation, "real SVC-PID atomic activation committed one receipt")
    return PidPairActivationReceipt(
        active.issuanceId, Canon.RUN_ID, digestText("mdoc-credential"), digestText("sd-jwt-credential"),
        digestText("mdoc-target-key"), digestText("sd-jwt-target-key"), digestText("ordered-pair-binding"),
        digestText(activation.receipt), now.epochSecond, activation.expiresAt.epochSecond, 1,
    )
}

internal data class FreshTrustStatus(
    val clock: TrustHarnessClock,
    val seed: TrustSeed,
    val status: StatusPairFixture,
    val cache: AtomicTrustStatusCache,
    val validCredential: CachedCredentialReference,
    val revokedCredential: CachedCredentialReference,
)

internal fun freshTrustStatus(orchestrator: OnlinePresentationAuthorizationOrchestrator): FreshTrustStatus {
    val clock = TrustHarnessClock(TRUST_RUN_START)
    val seed = orchestrator.acquire(PresentationPeer.SVC_TRUST_TIME, "trust+trusted-time/publication-acquisition") {
        trustedSeed()
    }
    val status = statusPairFixture(clock)
    seed.client.bindStatus(status)
    orchestrator.acquire(PresentationPeer.SVC_STATUS, "status/pid-pair-snapshot/current") {
        val response = seed.client.statusCurrent()
        checkThat(response.status == 200 && response.body.contentEquals(status.head.compact.bytes()), "real status snapshot acquired")
    }
    val cache = AtomicTrustStatusCache(Canon.PROFILE_ID, Canon.RUN_ID, clock)
    orchestrator.commitTrustStatus(cache, status.candidate(seed))
    val validIndex = (0 until 16_384).first { status.mdocList.valueAt(it) == 0 }
    val revokedIndex = (0 until 16_384).first { status.mdocList.valueAt(it) == 1 }
    return FreshTrustStatus(
        clock, seed, status, cache,
        CachedCredentialReference(status.mdocPublished.uri, validIndex),
        CachedCredentialReference(status.mdocPublished.uri, revokedIndex),
    )
}

internal data class IosOnlinePresentationResult(
    val isValidated: Boolean,
    val requestBound: Boolean,
    val policyValidated: Boolean,
    val reviewCompletedBeforeDisclosure: Boolean,
    val singleUseAuthorizationValidated: Boolean,
    val rpId: String,
    val attributes: Set<String>,
    val reviewElements: Set<String>,
)

internal data class ValidatedIosOnlinePresentation(
    val rpId: String,
    val attributes: Set<String>,
    val reviewElements: Set<String>,
)

internal object IosOnlinePresentationAdapter {
    fun accept(result: IosOnlinePresentationResult): ValidatedIosOnlinePresentation {
        require(result.isValidated) { "IOS_PRESENTATION_NOT_VALIDATED" }
        require(result.requestBound) { "IOS_PRESENTATION_REQUEST_BINDING_REJECTED" }
        require(result.policyValidated) { "IOS_PRESENTATION_POLICY_REJECTED" }
        require(result.reviewCompletedBeforeDisclosure) { "IOS_PRE_DISCLOSURE_REVIEW_REJECTED" }
        require(result.singleUseAuthorizationValidated) { "IOS_SINGLE_USE_AUTHORIZATION_REJECTED" }
        require(result.rpId == Canon.RP_ID) { "IOS_RP_BINDING_REJECTED" }
        require(result.attributes == Canon.ATTRIBUTES) { "IOS_ATTRIBUTE_CONTRACT_REJECTED" }
        require(result.reviewElements == Canon.REVIEW_ELEMENTS) { "IOS_REVIEW_CONTRACT_REJECTED" }
        return ValidatedIosOnlinePresentation(result.rpId, result.attributes.toSet(), result.reviewElements.toSet())
    }
}

internal fun validIosResult() = IosOnlinePresentationResult(
    true, true, true, true, true, Canon.RP_ID, Canon.ATTRIBUTES, Canon.REVIEW_ELEMENTS,
)

internal object IndependentPresentationOracle {
    fun requestPayload(jar: ByteArray): String {
        val parts = jar.toString(StandardCharsets.US_ASCII).split('.')
        checkThat(parts.size == 3, "independent JAR compact shape")
        return canonicalBase64UrlDecode(parts[1]).toString(StandardCharsets.UTF_8)
    }

    fun assertRequest(jar: ByteArray) {
        val payload = requestPayload(jar)
        checkThat("\"response_mode\":\"direct_post.jwt\"" in payload, "independent response mode")
        checkThat("\"response_type\":\"vp_token\"" in payload, "independent response type")
        checkThat("\"encrypted_response_enc_values_supported\":[\"A256GCM\",\"A128GCM\"]" in payload, "independent encryption preference")
        checkThat(Canon.ATTRIBUTES.all { "\"id\":\"$it\"" in payload }, "independent exact attribute projection")
        checkThat(numericClaim(payload, "exp") - numericClaim(payload, "iat") == Canon.REQUEST_TTL_SECONDS, "independent request TTL")
    }

    fun assertPlaintext(value: ByteArray) {
        val expected = "family_name=PETROVA;given_name=IVANA;personal_administrative_number=9001010000"
        checkThat(value.toString(StandardCharsets.US_ASCII) == expected, "independent plaintext decoder exact disclosure")
    }
}

internal fun encryptResponse(jar: ByteArray, plaintext: ByteArray, enc: String = "A256GCM"): ByteArray {
    val payload = IndependentPresentationOracle.requestPayload(jar)
    val kid = stringClaim(payload, "kid")
    val parameters = AlgorithmParameters.getInstance("EC").run {
        init(ECGenParameterSpec("secp256r1"))
        getParameterSpec(java.security.spec.ECParameterSpec::class.java)
    }
    val recipient = KeyFactory.getInstance("EC").generatePublic(
        ECPublicKeySpec(
            ECPoint(
                BigInteger(1, canonicalBase64UrlDecode(stringClaim(payload, "x"))),
                BigInteger(1, canonicalBase64UrlDecode(stringClaim(payload, "y"))),
            ),
            parameters,
        ),
    )
    val ephemeral = KeyPairGenerator.getInstance("EC").run {
        initialize(ECGenParameterSpec("secp256r1"))
        generateKeyPair()
    }
    val ephemeralPublic = ephemeral.public as ECPublicKey
    val keyBits = when (enc) { "A128GCM" -> 128; "A256GCM" -> 256; else -> error("unsupported test enc") }
    val protectedJson = "{\"alg\":\"ECDH-ES\",\"enc\":\"$enc\",\"epk\":{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"${b64Url(fixedUnsigned(ephemeralPublic.w.affineX))}\",\"y\":\"${b64Url(fixedUnsigned(ephemeralPublic.w.affineY))}\"},\"kid\":\"$kid\"}"
    val encodedProtected = b64Url(protectedJson.toByteArray(StandardCharsets.US_ASCII))
    val sharedSecret = KeyAgreement.getInstance("ECDH").run {
        init(ephemeral.private)
        doPhase(recipient, true)
        generateSecret()
    }
    val algorithm = enc.toByteArray(StandardCharsets.US_ASCII)
    val otherInfo = lengthPrefixed(algorithm) + lengthPrefixed(byteArrayOf()) + lengthPrefixed(byteArrayOf()) +
        ByteBuffer.allocate(4).putInt(keyBits).array()
    val cek = MessageDigest.getInstance("SHA-256").digest(ByteBuffer.allocate(4).putInt(1).array() + sharedSecret + otherInfo)
        .copyOf(keyBits / 8)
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
    return "$encodedProtected..${b64Url(iv)}.${b64Url(ciphertext)}.${b64Url(tag)}".toByteArray(StandardCharsets.US_ASCII)
}

internal fun verifyOpsKeyBinding(repository: Path) {
    val catalogue = KeyCatalogue.load(repository.resolve("infra/key-management/catalogue.json"))
    val requestSigner = catalogue.static("verifier-request-signer")
    checkThat(requestSigner?.serviceOwner == "SVC-VERIFIER" && requestSigner.domain == "verifier-request", "real OPS-KEYS request signer binding")
    val responseKey = catalogue.pattern("syn-verifier-response-ecdh-online1")
    checkThat(responseKey?.serviceOwner == "SVC-VERIFIER" && responseKey.domains == setOf("verifier-response"), "real OPS-KEYS ephemeral response binding")
}

internal fun expectCache(reason: CacheRejectionReason, block: () -> Unit) =
    expectFailure<CacheRejected>(reason.name, { it.reason == reason }, block)

internal fun digestText(value: String): String = sha256Hex(value.toByteArray(StandardCharsets.US_ASCII))
internal fun sha256Hex(value: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(value)
    .joinToString("") { "%02x".format(it.toInt() and 0xff) }
internal fun b64Url(value: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(value)
internal fun canonicalBase64Decode(value: String): ByteArray = Base64.getDecoder().decode(value).also { decoded ->
    check(Base64.getEncoder().encodeToString(decoded) == value)
}
internal fun canonicalBase64UrlDecode(value: String): ByteArray = Base64.getUrlDecoder().decode(value).also { decoded ->
    check(Base64.getUrlEncoder().withoutPadding().encodeToString(decoded) == value)
}
private fun fixedUnsigned(value: BigInteger): ByteArray {
    val raw = value.toByteArray()
    return when {
        raw.size == 32 -> raw
        raw.size == 33 && raw[0] == 0.toByte() -> raw.copyOfRange(1, 33)
        raw.size < 32 -> ByteArray(32 - raw.size) + raw
        else -> error("invalid P-256 coordinate")
    }
}
private fun lengthPrefixed(value: ByteArray): ByteArray = ByteBuffer.allocate(4).putInt(value.size).array() + value
private fun numericClaim(json: String, name: String): Long = Regex("\\\"${Regex.escape(name)}\\\":([0-9]+)")
    .find(json)?.groupValues?.get(1)?.toLong() ?: error("missing numeric claim $name")
private fun stringClaim(json: String, name: String): String = Regex("\\\"${Regex.escape(name)}\\\":\\\"([^\\\"]+)\\\"")
    .find(json)?.groupValues?.get(1) ?: error("missing string claim $name")
