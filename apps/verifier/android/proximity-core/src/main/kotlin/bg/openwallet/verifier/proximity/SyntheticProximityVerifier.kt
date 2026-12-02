package bg.openwallet.verifier.proximity

import bg.openwallet.androidwallet.BooleanDisclosureValue
import bg.openwallet.androidwallet.DeviceAuthenticationKey
import bg.openwallet.androidwallet.DisclosureAuthorization
import bg.openwallet.androidwallet.Encoding
import bg.openwallet.androidwallet.LocalDisclosureCache
import bg.openwallet.androidwallet.PidPairActivationReceipt
import bg.openwallet.androidwallet.PoaGeneration
import bg.openwallet.androidwallet.PoolEntryState
import bg.openwallet.androidwallet.ProofOfAgeContract
import bg.openwallet.androidwallet.ProofOfAgeGenerationStore
import bg.openwallet.androidwallet.ProximityPresentationClient
import bg.openwallet.androidwallet.ProximityPresentationRequest
import bg.openwallet.androidwallet.ProximitySessionBinding
import bg.openwallet.androidwallet.ProximityTransport
import bg.openwallet.androidwallet.WalletOwnedMdocEngagement
import java.security.GeneralSecurityException
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import javax.crypto.Cipher

enum class ProximityFixture { ADULT, UNDER_18, READER_AUTH_UNSET, NULL_CERTIFICATE, FOREIGN_ROOT, EXPIRED_CERTIFICATE }

enum class RefusalCode {
    READER_AUTH_UNSET,
    READER_CERTIFICATE_MISSING,
    READER_CERTIFICATE_FOREIGN_ROOT,
    READER_CERTIFICATE_EXPIRED,
    READER_CERTIFICATE_NOT_YET_VALID,
    READER_CERTIFICATE_UNREGISTERED,
    READER_KEY_UNAVAILABLE,
    READER_KEY_MISMATCH,
    READER_AUTH_INVALID,
    /** The holder ended the session (status 20) without returning a DeviceResponse. */
    HOLDER_DECLINED,
    /** Supplied status-list evidence marks the presented credential as revoked or suspended. */
    CREDENTIAL_REVOKED,
    /** Credential status is mandatory and could not be established (no checker, no reference, stale or unverifiable list). */
    CREDENTIAL_STATUS_UNKNOWN,
    /** No IACA trust list is configured: the verifier refuses instead of trusting synthetic roots. */
    TRUST_UNCONFIGURED,
    EXCHANGE_FAILED,
}

enum class ExchangeStage { WAITING, ENGAGEMENT_PARSED, SESSION_ESTABLISHED, READER_AUTH_VERIFIED }

sealed interface CheckOutcome {
    data class Verified(val ageOver18: Boolean) : CheckOutcome
    data class Refused(val code: RefusalCode) : CheckOutcome
}

/** Only display-safe metadata crosses the exchange boundary. */
data class CompletedCheck(
    val outcome: CheckOutcome,
    val stage: ExchangeStage,
    val sessionBytesErased: Boolean,
)

class SyntheticProximityVerifier internal constructor(
    private val keys: ReaderAuthKeyStore,
    private val registration: SyntheticReaderRegistration,
    private val holder: SyntheticAgeHolder,
    private val admittedIaca: X509Certificate = holder.admittedIaca,
    private val newEraser: () -> ProximitySessionEraser = { ProximitySessionEraser() },
) {
    fun check(
        fixture: ProximityFixture,
        onProgress: (ExchangeStage) -> Unit = {},
    ): CompletedCheck {
        var stage = ExchangeStage.WAITING
        val buffers = newEraser()
        val committed = buffers.use { eraser ->
            try {
                exchange(fixture, eraser) { next ->
                    stage = next
                    onProgress(next)
                }
            } catch (refused: ReaderRefused) {
                CheckOutcome.Refused(refused.code)
            } catch (_: GeneralSecurityException) {
                CheckOutcome.Refused(RefusalCode.EXCHANGE_FAILED)
            } catch (_: IllegalArgumentException) {
                CheckOutcome.Refused(RefusalCode.EXCHANGE_FAILED)
            } catch (_: IllegalStateException) {
                CheckOutcome.Refused(RefusalCode.EXCHANGE_FAILED)
            }
        }
        // Commit only the Boolean or typed refusal above, then erase synchronously before returning it.
        return CompletedCheck(committed, stage, sessionBytesErased = true)
    }

    private fun exchange(
        fixture: ProximityFixture,
        eraser: ProximitySessionEraser,
        progress: (ExchangeStage) -> Unit,
    ): CheckOutcome {
        val wire = ProximityWire(eraser)
        val wallet = WalletOwnedMdocEngagement.start()
        val engagement = wire.parseQr(wallet.qrUri)
        require(engagement.publicKey.encoded.contentEquals(wallet.walletSessionPublicKey.encoded))
        progress(ExchangeStage.ENGAGEMENT_PARSED)

        val readerKey = p256KeyPair()
        val transcript = wire.transcript(engagement.encoded, readerKey.public as ECPublicKey)
        val holderChannel = eraser.own(wallet.establish(readerKey.public))
        require(holderChannel.sessionTranscript.contentEquals(transcript))
        val sessionKeys = wire.deriveKeys(readerKey, engagement.publicKey, transcript)
        progress(ExchangeStage.SESSION_ESTABLISHED)

        val items = wire.itemsRequest()
        val readerAuthentication = wire.readerAuthentication(transcript, items)
        val registration = registration.current
        val detached = ReaderAuthenticator(keys).authenticate(registration, certificateFor(fixture), readerAuthentication, eraser)
        val deviceKey = holder.deviceKey
        val binding = ProximitySessionBinding(engagement.publicKey, readerKey.public, registration.leaf, deviceKey.publicKey)
        progress(ExchangeStage.READER_AUTH_VERIFIED)

        val requestBytes = wire.deviceRequest(items, detached)
        val readerCiphertext = wire.crypt(Cipher.ENCRYPT_MODE, sessionKeys.reader, direction = 0, requestBytes)
        val holderRequest = holderChannel.encryptReaderRequest(requestBytes)
        eraser.own(holderRequest.encoded)
        require(eraser.own(holderRequest.ciphertextAndTag).contentEquals(readerCiphertext))

        val deviceAuthentication = wire.deviceAuthentication(transcript)
        val request = ProximityPresentationRequest(
            binding, registration.holderBinding, readerAuthentication, detached, registration.acceptedRoot,
            deviceAuthentication, ProximityTransport.QR_BLE_GATT, AGE_DOCUMENT, AGE_DOCUMENT, setOf(AGE_ATTRIBUTE),
            intentToRetain = false, roundTrips = 1,
            // Recorded synthetic profile timing. This loopback fixture is independent of radio scheduling.
            roundTripMillis = ProximityPresentationClient.MINIMUM_RELEASE_MILLIS,
            releaseMillis = ProximityPresentationClient.MINIMUM_RELEASE_MILLIS,
            requestedDeviceResponseStatus = ProximityPresentationClient.DEVICE_RESPONSE_STATUS,
            requestedFinalSessionStatus = ProximityPresentationClient.FINAL_SESSION_STATUS,
        )
        val signature = holderResponse(request, fixture, deviceKey)?.let(eraser::own)
        val proof = signature?.let { FixtureAgeProof(eraser.own(holder.issuerSigned()), it) }
        val response = holderChannel.encryptDeviceResponse(wire.fixtureResponse(proof))
        eraser.own(response.ciphertextAndTag)
        val ciphertext = wire.terminalCiphertext(eraser.own(response.encoded))
        val plaintext = wire.crypt(Cipher.DECRYPT_MODE, sessionKeys.device, direction = 1, ciphertext, BufferKind.RESPONSE)
        val received = wire.readFixtureResponse(plaintext)
        if (received != null) wire.verifyAgeProof(received, admittedIaca, deviceAuthentication, holder.verificationTime)
        return CheckOutcome.Verified(ageOver18 = received != null)
    }

    /** Signer for real-radio DeviceRequests bound to this verifier's registered reader key. */
    fun readerRequestSigner(): ReaderRequestSigner = ReaderRequestSigner(keys, registration.current)

    private fun certificateFor(fixture: ProximityFixture): PresentedReaderAuth = when (fixture) {
        ProximityFixture.ADULT, ProximityFixture.UNDER_18 -> PresentedReaderAuth.Certificate(registration.current.leaf)
        ProximityFixture.READER_AUTH_UNSET -> PresentedReaderAuth.Unset
        ProximityFixture.NULL_CERTIFICATE -> PresentedReaderAuth.Certificate(null)
        ProximityFixture.FOREIGN_ROOT -> PresentedReaderAuth.Certificate(registration.foreignLeaf)
        ProximityFixture.EXPIRED_CERTIFICATE -> PresentedReaderAuth.Certificate(registration.expiredLeaf)
    }

    private fun holderResponse(
        request: ProximityPresentationRequest,
        fixture: ProximityFixture,
        deviceKey: DeviceAuthenticationKey,
    ): ByteArray? {
        val ageOver18 = fixture != ProximityFixture.UNDER_18
        val pool = ProofOfAgeGenerationStore(
            PoaGeneration(
                1,
                (0 until ProofOfAgeContract.KEY_COUNT).map { "fixture-status-$it" },
                (0 until ProofOfAgeContract.KEY_COUNT).associateWith { PoolEntryState.AVAILABLE }.toMutableMap(),
            ),
        )
        val now = System.currentTimeMillis() / 1000
        val digest = Encoding.lowercaseHex(Encoding.sha256("synthetic-age-check-policy".toByteArray()))
        val fixtureId = Encoding.base64Url(ByteArray(16))
        val receipt = PidPairActivationReceipt(
            fixtureId, fixtureId, digest, digest, digest, digest, digest, digest,
            activatedAt = now - 60, expiresAt = now + 60, gateLiftCount = 1,
        )
        val cache = LocalDisclosureCache(receipt, digest, mapOf(AGE_ATTRIBUTE to BooleanDisclosureValue(ageOver18)))
        val authorization = DisclosureAuthorization(
            Encoding.base64Url(ByteArray(16).also(SecureRandom()::nextBytes)),
            digest, setOf(AGE_ATTRIBUTE), now - 1, now + 60, userSelected = true,
        )
        return try {
            val snapshot = ProximityPresentationClient().respond(request, cache, authorization, pool, 0, now, deviceKey)
            require(snapshot.disclosedAttributes == setOf(AGE_ATTRIBUTE))
            require(snapshot.deviceResponseStatus == 0 && snapshot.finalSessionStatus == 20)
            snapshot.deviceSignatureCoseSign1
        } catch (refusal: IllegalArgumentException) {
            // The shared profile deliberately prohibits disclosing the false claim as a successful response.
            if (ageOver18 || refusal.message != "age_over_18 false cannot be disclosed as success") throw refusal
            null
        }
    }

    companion object {
        fun prepareDemo(): SyntheticProximityVerifier {
            val keys = AndroidReaderAuthKeyStore()
            val alias = AndroidReaderAuthKeyStore.DEMO_ALIAS
            val registration = SyntheticReaderRegistration.issue(alias, keys.prepareDemoKey().publicKey)
            return SyntheticProximityVerifier(keys, registration, SyntheticAgeHolder.load())
        }

        /** Debug-only synthetic fixture IACA; throws where the debug fixture resource is not packaged. */
        fun fixtureIacaRoots(): List<X509Certificate> = listOf(SyntheticAgeHolder.load().admittedIaca)
    }
}
