package bg.openwallet.integration.presentationproximity

import bg.openwallet.androidwallet.BooleanDisclosureValue
import bg.openwallet.androidwallet.CoseSign1
import bg.openwallet.androidwallet.DeviceAuthenticationKey
import bg.openwallet.androidwallet.DisclosureAuthorization
import bg.openwallet.androidwallet.HolderReaderBinding
import bg.openwallet.androidwallet.HolderReaderKeyPurpose
import bg.openwallet.androidwallet.LocalDisclosureCache
import bg.openwallet.androidwallet.PidPairActivationReceipt
import bg.openwallet.androidwallet.PoaGeneration
import bg.openwallet.androidwallet.PoolEntryState
import bg.openwallet.androidwallet.ProofOfAgeGenerationStore
import bg.openwallet.androidwallet.ProximityPresentationClient
import bg.openwallet.androidwallet.ProximityPresentationRequest
import bg.openwallet.androidwallet.ProximityResponseSnapshot
import bg.openwallet.androidwallet.ProximitySessionBinding
import bg.openwallet.androidwallet.ProximityTransport
import bg.openwallet.androidwallet.SyntheticLeafOptions
import bg.openwallet.androidwallet.SyntheticLeafPurpose
import bg.openwallet.androidwallet.X509Certificates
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
import java.security.spec.PKCS8EncodedKeySpec
import java.time.Clock
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset
import java.util.Base64
import java.util.concurrent.atomic.AtomicInteger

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
}

internal class CountingEntropy : Entropy {
    private val counter = AtomicInteger(1)
    override fun bytes(size: Int): ByteArray {
        val marker = counter.getAndIncrement()
        return ByteArray(size) { index -> (marker + index).toByte() }
    }
    override fun p256KeyPair(): KeyPair = p256Pair()
}

internal data class VerifierHarness(
    val clock: MutableClock,
    val store: EphemeralVerifierStore,
    val facade: VerifierFacade,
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
    val store = EphemeralVerifierStore(clock, DestructionObserver { _, _ -> })
    val builder = OnlineRequestBuilder(
        clock, CountingEntropy(), OnlineRequestCredentials(leaf, listOf(leaf), root, signer, projection),
        ByteArray(20) { (it + 1).toByte() },
    )
    return VerifierHarness(clock, store, VerifierFacade(builder, store))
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
        Canon.RUN_ID, "pid-pair-proximity-1", "wia", digestText("wia"), "wia-jkt", "ordinary-dpop", "poa-dpop",
        "wallet-client", "https://wallet.bg-open-wallet.test/oauth2/android/callback", "state", "challenge",
        "urn:request:pid-pair-proximity-1", null, null, PairState.ISSUED_PENDING_ACTIVATION,
    )
    store.create(pending)
    val current = requireNotNull(store.load(pending.issuanceId))
    val activation = ActivationResult("real-svc-pid-atomic-receipt", now, now.plusSeconds(86_400), false)
    current.state = PairState.ACTIVE
    current.receipt = activation
    current.activationBinding = digestText("activation-binding")
    store.activateAtomically(
        current, null, "proximity-activation-idempotency", digestText("activation-request"), activation,
        CommitPremises(now, now.plusSeconds(300)),
    )
    val active = requireNotNull(store.load(pending.issuanceId))
    checkThat(active.state == PairState.ACTIVE && store.receipt("proximity-activation-idempotency")?.result == activation, "real SVC-PID atomic activation committed one receipt")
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

internal fun freshTrustStatus(orchestrator: ProximityPresentationAuthorizationOrchestrator): FreshTrustStatus {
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

internal data class IosProximityPresentationResult(
    val isValidated: Boolean,
    val rpBound: Boolean,
    val readerAuthValidated: Boolean,
    val cipherSuiteOne: Boolean,
    val fourDistinctKeys: Boolean,
    val deviceSignatureValidated: Boolean,
    val minimalDerivedPredicateValidated: Boolean,
    val poaConsumedBeforeResponse: Boolean,
    val finalSessionStatus: Int,
    val deviceResponseStatus: Int,
    val rpId: String,
    val attributes: Set<String>,
)

internal data class ValidatedIosProximityPresentation(val rpId: String, val attributes: Set<String>)

internal object IosProximityPresentationAdapter {
    fun accept(result: IosProximityPresentationResult): ValidatedIosProximityPresentation {
        require(result.isValidated) { "IOS_PRESENTATION_NOT_VALIDATED" }
        require(result.rpBound) { "IOS_RP_BINDING_REJECTED" }
        require(result.readerAuthValidated) { "IOS_READER_AUTH_REJECTED" }
        require(result.cipherSuiteOne && result.fourDistinctKeys) { "IOS_SESSION_KEY_BINDING_REJECTED" }
        require(result.deviceSignatureValidated) { "IOS_DEVICE_SIGNATURE_REJECTED" }
        require(result.minimalDerivedPredicateValidated) { "IOS_MINIMIZATION_REJECTED" }
        require(result.poaConsumedBeforeResponse) { "IOS_POA_CONSUMPTION_REJECTED" }
        require(result.finalSessionStatus == Canon.FINAL_SESSION_STATUS && result.deviceResponseStatus == Canon.DEVICE_RESPONSE_STATUS) {
            "IOS_TERMINATION_STATUS_REJECTED"
        }
        require(result.rpId == Canon.RP_ID) { "IOS_RP_BINDING_REJECTED" }
        require(result.attributes == Canon.ATTRIBUTES) { "IOS_ATTRIBUTE_CONTRACT_REJECTED" }
        return ValidatedIosProximityPresentation(result.rpId, result.attributes.toSet())
    }
}

internal fun validIosResult() = IosProximityPresentationResult(
    true, true, true, true, true, true, true, true,
    Canon.FINAL_SESSION_STATUS, Canon.DEVICE_RESPONSE_STATUS, Canon.RP_ID, Canon.ATTRIBUTES,
)

internal data class ProximityReaderFixture(
    val walletSession: KeyPair,
    val readerSession: KeyPair,
    val readerAuth: KeyPair,
    val deviceAuth: KeyPair,
    val readerLeaf: X509Certificate,
    val readerRoot: X509Certificate,
    val transcript: ByteArray,
    val deviceAuthentication: ByteArray,
    val request: ProximityPresentationRequest,
    val deviceKey: DeviceAuthenticationKey,
)

internal fun proximityReaderFixture(): ProximityReaderFixture {
    val walletSession = p256Pair()
    val readerSession = p256Pair()
    val readerAuth = p256Pair()
    val deviceAuth = p256Pair()
    val chain = X509Certificates.issue(readerAuth.public, SyntheticLeafOptions(SyntheticLeafPurpose.READER_AUTH))
    val leaf = chain.leaf()
    val root = chain.root()
    val transcript = "ISO_READER_AUTHENTICATION_BYTES_SESSION_TRANSCRIPT_AND_ITEMS_REQUEST_RP_SYN_AGE_CHECK".toByteArray()
    val deviceAuthentication = "DeviceAuthentication(SessionTranscript,eu.europa.ec.av.1,DeviceNameSpaces(age_over_18=true))".toByteArray()
    val session = ProximitySessionBinding(walletSession.public, readerSession.public, leaf, deviceAuth.public)
    val binding = HolderReaderBinding(Canon.RP_ID, Canon.SERVICE_INSTANCE_ID, "reader-leaf-v1", HolderReaderKeyPurpose.READER_AUTH_ONLY)
    val request = ProximityPresentationRequest(
        session, binding, transcript, CoseSign1.signDetached(readerAuth.private, transcript), root, deviceAuthentication,
        ProximityTransport.QR_BLE_GATT, Canon.DOCUMENT_TYPE, Canon.DOCUMENT_TYPE, Canon.ATTRIBUTES, false,
        1, Canon.MAX_ROUND_TRIP_MILLIS, Canon.MIN_RELEASE_MILLIS,
        Canon.DEVICE_RESPONSE_STATUS, Canon.FINAL_SESSION_STATUS,
    )
    return ProximityReaderFixture(
        walletSession, readerSession, readerAuth, deviceAuth, leaf, root, transcript, deviceAuthentication, request,
        DeviceAuthenticationKey.fromKeyPair(deviceAuth),
    )
}

internal fun localDisclosureCache(now: Instant, values: Map<String, bg.openwallet.androidwallet.DisclosureValue> = mapOf(
    Canon.AGE_ATTRIBUTE to BooleanDisclosureValue(true),
)): LocalDisclosureCache = LocalDisclosureCache(realPidActivationReceipt(now), Canon.POLICY_DIGEST, values)

internal fun disclosureAuthorization(
    now: Long,
    chosen: Set<String> = Canon.ATTRIBUTES,
): DisclosureAuthorization = DisclosureAuthorization(
    "AQEBAQEBAQEBAQEBAQEBAQ", Canon.POLICY_DIGEST, chosen, now, now + 300, true,
)

internal fun poaPool(): ProofOfAgeGenerationStore = ProofOfAgeGenerationStore(
    PoaGeneration(
        1,
        (0 until 30).map { "status-$it" },
        (0 until 30).associateWith { PoolEntryState.AVAILABLE }.toMutableMap(),
    ),
)

internal fun poolEntryState(pool: ProofOfAgeGenerationStore, ordinal: Int): PoolEntryState {
    val active = ProofOfAgeGenerationStore::class.java.getDeclaredField("active").also { it.isAccessible = true }
        .get(pool) as PoaGeneration
    return active.entries.getValue(ordinal)
}

internal object IndependentProximityOracle {
    fun assertSessionAndReaderAuth(fixture: ProximityReaderFixture) {
        val keys = listOf(fixture.walletSession.public, fixture.readerSession.public, fixture.readerAuth.public, fixture.deviceAuth.public)
        checkThat(keys.all { it is ECPublicKey && it.params.curve.field.fieldSize == 256 }, "independent cipher-suite-1 P-256 oracle")
        checkThat(keys.map { sha256Hex(it.encoded) }.toSet().size == 4, "independent four pairwise-distinct SPKIs")
        checkThat(fixture.readerRoot.subjectX500Principal.name == "CN=rp-access-ca-v1", "independent RP access root CN")
        checkThat(fixture.readerLeaf.issuerX500Principal == fixture.readerRoot.subjectX500Principal, "independent ReaderAuth chain issuer")
        fixture.readerRoot.verify(fixture.readerRoot.publicKey)
        fixture.readerLeaf.verify(fixture.readerRoot.publicKey)
        checkThat(fixture.readerLeaf.extendedKeyUsage == listOf(Canon.READER_AUTH_EKU), "independent ReaderAuth EKU")
        checkThat(fixture.readerLeaf.keyUsage?.let { it[0] && it.drop(1).none { bit -> bit } } == true, "independent ReaderAuth digitalSignature-only")
        checkThat(
            fixture.readerLeaf.notAfter.time - fixture.readerLeaf.notBefore.time <= 30L * 86_400_000L,
            "independent ReaderAuth maximum 30-day validity",
        )
        verifyDetached(fixture.readerAuth.public, fixture.transcript, fixture.request.detachedReaderAuthCoseSign1)
    }

    fun assertResponse(fixture: ProximityReaderFixture, response: ProximityResponseSnapshot) {
        checkThat(response.documentType == Canon.DOCUMENT_TYPE, "independent exact document type")
        checkThat(response.disclosedAttributes == Canon.ATTRIBUTES, "independent exact disclosed element set")
        checkThat(response.deviceResponseStatus == 0 && response.finalSessionStatus == 20, "independent inner0 outer20")
        checkThat(response.readerAuthTranscriptDigest == sha256Hex(fixture.transcript), "independent transcript digest binding")
        verifyDetached(fixture.deviceAuth.public, fixture.deviceAuthentication, response.deviceSignatureCoseSign1)
    }

    fun verifyDetached(publicKey: PublicKey, payload: ByteArray, cose: ByteArray) {
        val reader = IndependentCborReader(cose)
        checkThat(reader.head(4) == 4L, "independent COSE four-item array")
        val protected = reader.bytes()
        checkThat(protected.contentEquals(byteArrayOf(0xa1.toByte(), 0x01, 0x26)), "independent COSE protected alg ES256")
        checkThat(reader.head(5) == 0L, "independent COSE empty unprotected header")
        checkThat(reader.byte() == 0xf6, "independent COSE detached payload")
        val signature = reader.bytes()
        checkThat(signature.size == 64 && reader.finished(), "independent COSE ES256 signature shape")
        val structure = cborArray(
            cborText("Signature1"), cborBytes(protected), cborBytes(ByteArray(0)), cborBytes(payload),
        )
        checkThat(Signature.getInstance("SHA256withECDSAinP1363Format").run {
            initVerify(publicKey)
            update(structure)
            verify(signature)
        }, "independent COSE signature verification")
    }
}

private class IndependentCborReader(private val input: ByteArray) {
    private var offset = 0
    fun head(major: Int): Long {
        val first = byte()
        check(first ushr 5 == major)
        return when (val additional = first and 31) {
            in 0..23 -> additional.toLong()
            24 -> byte().toLong()
            25 -> (byte().toLong() shl 8) or byte().toLong()
            26 -> (byte().toLong() shl 24) or (byte().toLong() shl 16) or (byte().toLong() shl 8) or byte().toLong()
            else -> error("unsupported independent CBOR length")
        }
    }
    fun bytes(): ByteArray {
        val size = head(2).toInt()
        check(size >= 0 && offset + size <= input.size)
        return input.copyOfRange(offset, offset + size).also { offset += size }
    }
    fun byte(): Int {
        check(offset < input.size)
        return input[offset++].toInt() and 0xff
    }
    fun finished() = offset == input.size
}

private fun cborHead(major: Int, size: Int): ByteArray = when {
    size <= 23 -> byteArrayOf(((major shl 5) or size).toByte())
    size <= 0xff -> byteArrayOf(((major shl 5) or 24).toByte(), size.toByte())
    size <= 0xffff -> byteArrayOf(((major shl 5) or 25).toByte(), (size ushr 8).toByte(), size.toByte())
    else -> ByteBuffer.allocate(5).put(((major shl 5) or 26).toByte()).putInt(size).array()
}
private fun cborBytes(value: ByteArray) = cborHead(2, value.size) + value
private fun cborText(value: String): ByteArray = value.toByteArray(StandardCharsets.UTF_8).let { cborHead(3, it.size) + it }
private fun cborArray(vararg values: ByteArray): ByteArray = cborHead(4, values.size) + values.fold(ByteArray(0), ByteArray::plus)

internal fun expectCache(reason: CacheRejectionReason, block: () -> Unit) =
    expectFailure<CacheRejected>(reason.name, { it.reason == reason }, block)

internal fun p256Pair(): KeyPair = KeyPairGenerator.getInstance("EC").run {
    initialize(ECGenParameterSpec("secp256r1"))
    generateKeyPair()
}
internal fun digestText(value: String): String = sha256Hex(value.toByteArray(StandardCharsets.US_ASCII))
internal fun sha256Hex(value: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(value)
    .joinToString("") { "%02x".format(it.toInt() and 0xff) }
internal fun canonicalBase64Decode(value: String): ByteArray = Base64.getDecoder().decode(value).also { decoded ->
    check(Base64.getEncoder().encodeToString(decoded) == value)
}
internal fun repositoryPath(value: String): Path = Path.of(value).toAbsolutePath().normalize()
