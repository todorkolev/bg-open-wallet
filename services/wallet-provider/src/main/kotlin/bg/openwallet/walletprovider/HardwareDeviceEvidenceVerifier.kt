package bg.openwallet.walletprovider

import java.time.Instant

enum class HardwarePlatformVerdict {
    ANDROID_HARDWARE_KEY_VERIFIED,
    UNVERIFIED,
}

class VerifiedHardwareDeviceEvidence internal constructor(
    val platformVerdict: HardwarePlatformVerdict,
    val platformKeyEvidence: VerifiedAndroidKeyAttestation?,
    val appIntegritySignal: VerifiedAppleAppAttest?,
) {
    val assuranceClaim: String get() = "NONE"
}

/** Physical evidence adapter. Synthetic activation continues to use [DeviceEvidenceVerifier]. */
class HardwareDeviceEvidenceVerifier(
    private val android: AndroidKeyAttestationVerifier? = null,
    private val apple: AppleAppAttestVerifier? = null,
) {
    init {
        require(android != null || apple != null) { "configure at least one physical evidence verifier" }
    }

    fun verifyAndroid(
        chain: List<ByteArray>,
        expectedChallenge: ByteArray,
        expectedHolderPublicKeySpkiDer: ByteArray,
        now: Instant,
        expectedPurpose: AndroidKeyPurpose,
    ): VerifiedHardwareDeviceEvidence {
        val verifier = android ?: throw WalletProviderException("WUA_ANDROID_KEY_ATTESTATION_UNAVAILABLE")
        val evidence = verifier.verify(chain, expectedChallenge, now, expectedPurpose, expectedHolderPublicKeySpkiDer)
        if (!evidence.deviceLocked || evidence.verifiedBootState != AndroidVerifiedBootState.VERIFIED) {
            throw WalletProviderException("WUA_ANDROID_KEY_ATTESTATION_INVALID")
        }
        return VerifiedHardwareDeviceEvidence(HardwarePlatformVerdict.ANDROID_HARDWARE_KEY_VERIFIED, evidence, null)
    }

    fun verifyApple(
        attestationObject: ByteArray,
        clientDataHash: ByteArray,
        keyId: String,
        now: Instant,
    ): VerifiedHardwareDeviceEvidence {
        val verifier = requireApple()
        val signal = verifier.verifyAttestation(attestationObject, clientDataHash, keyId, now)
        return VerifiedHardwareDeviceEvidence(HardwarePlatformVerdict.UNVERIFIED, null, signal)
    }

    internal fun verifyAppleAssertion(
        assertionObject: ByteArray,
        clientDataHash: ByteArray,
        credential: AppleAppAttestCredential,
    ): Long {
        val verifier = requireApple()
        return verifier.verifyAssertion(assertionObject, clientDataHash, credential.publicKeySpkiDer, credential.signCount)
    }

    internal fun requireApple(): AppleAppAttestVerifier =
        apple ?: throw WalletProviderException("WUA_APP_ATTEST_UNAVAILABLE")
}
