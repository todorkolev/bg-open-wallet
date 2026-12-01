package bg.openwallet.walletprovider

import java.security.GeneralSecurityException
import java.security.Signature
import java.security.cert.CertPathValidator
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.Date

enum class KeyAssuranceLevel(val wireValue: String) {
    BASIC("iso_18045_basic"),
    ENHANCED_BASIC("iso_18045_enhanced-basic"),
    MODERATE("iso_18045_moderate"),
    HIGH("iso_18045_high"),
}

enum class AndroidSecurityLevel {
    SOFTWARE,
    TEE,
    STRONGBOX,
}

sealed interface HardwareKeyEvidence {
    data object SoftwareKeyEvidence : HardwareKeyEvidence

    data class AndroidKeyAttestationEvidence(
        val securityLevel: AndroidSecurityLevel,
        val verifiedBootLocked: Boolean,
        val biometricStrongRequired: Boolean,
        val osPatchLevel: Int,
    ) : HardwareKeyEvidence

    data class AppleAppAttestEvidence(
        val secureEnclaveBacked: Boolean,
        val biometricUserPresence: Boolean,
    ) : HardwareKeyEvidence

    class CertifiedRemoteHsmWscdEvidence(
        val wscdCertificate: X509Certificate,
        val wscdCertificationOid: String,
        hsmAttestationSignature: ByteArray,
        signedChallenge: ByteArray,
        hsmTrustAnchors: List<X509Certificate>,
        val fipsOrCcEal4PlusVerified: Boolean,
    ) : HardwareKeyEvidence {
        private val signatureBytes = hsmAttestationSignature.copyOf()
        private val challengeBytes = signedChallenge.copyOf()
        private val anchors = hsmTrustAnchors.toList()

        val hsmAttestationSignature: ByteArray get() = signatureBytes.copyOf()
        val signedChallenge: ByteArray get() = challengeBytes.copyOf()
        val hsmTrustAnchors: List<X509Certificate> get() = anchors.toList()
    }
}

data class EvaluatedKeyAssurance(
    val keyStorage: KeyAssuranceLevel,
    val userAuthentication: KeyAssuranceLevel,
    val wscdCertified: Boolean,
)

/**
 * Evaluates verified device or remote HSM hardware evidence into ISO/IEC 18045
 * key-attestation assurance levels (`key_storage` and `user_authentication`).
 *
 * Local consumer hardware (Android TEE / StrongBox, Apple Secure Enclave) never
 * over-claims `iso_18045_high`: only a cryptographically verified certified remote
 * HSM WSCD yields `KeyAssuranceLevel.HIGH`.
 */
object KeyAssuranceEvaluator {
    private val OID_PATTERN = Regex("^\\d+(\\.\\d+)+$")

    fun evaluate(evidence: HardwareKeyEvidence, now: Instant): EvaluatedKeyAssurance = when (evidence) {
        HardwareKeyEvidence.SoftwareKeyEvidence ->
            throw WalletProviderException("WUA_SOFTWARE_KEY_REJECTED")
        is HardwareKeyEvidence.AndroidKeyAttestationEvidence ->
            evaluateAndroid(evidence)
        is HardwareKeyEvidence.AppleAppAttestEvidence ->
            evaluateApple(evidence)
        is HardwareKeyEvidence.CertifiedRemoteHsmWscdEvidence ->
            evaluateRemoteHsmWscd(evidence, now)
    }

    private fun evaluateAndroid(evidence: HardwareKeyEvidence.AndroidKeyAttestationEvidence): EvaluatedKeyAssurance {
        if (evidence.securityLevel == AndroidSecurityLevel.SOFTWARE) {
            throw WalletProviderException("WUA_SOFTWARE_KEY_REJECTED")
        }
        if (!evidence.verifiedBootLocked) {
            throw WalletProviderException("WUA_UNVERIFIED_BOOT_REJECTED")
        }
        val month = evidence.osPatchLevel % 100
        if (evidence.osPatchLevel < 200001 || month !in 1..12) {
            throw WalletProviderException("WUA_OS_PATCH_LEVEL_INVALID")
        }
        return when (evidence.securityLevel) {
            AndroidSecurityLevel.TEE -> EvaluatedKeyAssurance(
                keyStorage = KeyAssuranceLevel.ENHANCED_BASIC,
                userAuthentication = if (evidence.biometricStrongRequired) {
                    KeyAssuranceLevel.ENHANCED_BASIC
                } else {
                    KeyAssuranceLevel.BASIC
                },
                wscdCertified = false,
            )
            AndroidSecurityLevel.STRONGBOX -> EvaluatedKeyAssurance(
                keyStorage = KeyAssuranceLevel.MODERATE,
                userAuthentication = if (evidence.biometricStrongRequired) {
                    KeyAssuranceLevel.MODERATE
                } else {
                    KeyAssuranceLevel.BASIC
                },
                wscdCertified = false,
            )
            AndroidSecurityLevel.SOFTWARE -> throw WalletProviderException("WUA_SOFTWARE_KEY_REJECTED")
        }
    }

    private fun evaluateApple(evidence: HardwareKeyEvidence.AppleAppAttestEvidence): EvaluatedKeyAssurance {
        if (!evidence.secureEnclaveBacked) {
            throw WalletProviderException("WUA_SOFTWARE_KEY_REJECTED")
        }
        return EvaluatedKeyAssurance(
            keyStorage = KeyAssuranceLevel.MODERATE,
            userAuthentication = if (evidence.biometricUserPresence) {
                KeyAssuranceLevel.MODERATE
            } else {
                KeyAssuranceLevel.BASIC
            },
            wscdCertified = false,
        )
    }

    private fun evaluateRemoteHsmWscd(
        evidence: HardwareKeyEvidence.CertifiedRemoteHsmWscdEvidence,
        now: Instant,
    ): EvaluatedKeyAssurance {
        if (!evidence.fipsOrCcEal4PlusVerified) {
            throw WalletProviderException("WUA_WSCD_CERTIFICATION_REQUIRED")
        }
        if (!OID_PATTERN.matches(evidence.wscdCertificationOid)) {
            throw WalletProviderException("WUA_WSCD_OID_INVALID")
        }
        val challenge = evidence.signedChallenge
        val signature = evidence.hsmAttestationSignature
        val anchors = evidence.hsmTrustAnchors
        if (challenge.isEmpty() || signature.isEmpty() || anchors.isEmpty()) {
            throw WalletProviderException("WUA_WSCD_EVIDENCE_INVALID")
        }

        val leaf = evidence.wscdCertificate
        val date = Date.from(now)
        try {
            leaf.checkValidity(date)
        } catch (_: CertificateException) {
            throw WalletProviderException("WUA_WSCD_CERTIFICATE_INVALID")
        }
        if (leaf.basicConstraints >= 0) {
            throw WalletProviderException("WUA_WSCD_CERTIFICATE_INVALID")
        }

        val hasCertificationOid = leaf.getExtensionValue(evidence.wscdCertificationOid) != null ||
            try {
                leaf.extendedKeyUsage?.contains(evidence.wscdCertificationOid) == true
            } catch (_: CertificateException) {
                false
            }
        if (!hasCertificationOid) {
            throw WalletProviderException("WUA_WSCD_OID_INVALID")
        }

        val eligibleAnchors = anchors.filter { anchor ->
            anchor.basicConstraints >= 0 &&
                anchor.subjectX500Principal == leaf.issuerX500Principal &&
                !date.before(anchor.notBefore) &&
                !date.after(anchor.notAfter)
        }
        if (eligibleAnchors.isEmpty()) {
            throw WalletProviderException("WUA_WSCD_UNTRUSTED_ANCHOR")
        }

        try {
            val factory = CertificateFactory.getInstance("X.509")
            val certPath = factory.generateCertPath(listOf(leaf))
            val params = PKIXParameters(eligibleAnchors.map { TrustAnchor(it, null) }.toSet()).apply {
                this.date = date
                isRevocationEnabled = false
            }
            CertPathValidator.getInstance("PKIX").validate(certPath, params)
        } catch (_: GeneralSecurityException) {
            throw WalletProviderException("WUA_WSCD_UNTRUSTED_ANCHOR")
        }

        val publicKey = try {
            leaf.publicKey.requireAttestationP256()
        } catch (_: IllegalArgumentException) {
            throw WalletProviderException("WUA_WSCD_CERTIFICATE_INVALID")
        }

        val verified = verifyEcdsaSignature(publicKey, challenge, signature)
        if (!verified) {
            throw WalletProviderException("WUA_WSCD_SIGNATURE_INVALID")
        }

        return EvaluatedKeyAssurance(
            keyStorage = KeyAssuranceLevel.HIGH,
            userAuthentication = KeyAssuranceLevel.HIGH,
            wscdCertified = true,
        )
    }

    private fun verifyEcdsaSignature(
        publicKey: java.security.PublicKey,
        payload: ByteArray,
        signature: ByteArray,
    ): Boolean {
        val derVerified = runCatching {
            Signature.getInstance("SHA256withECDSA").run {
                initVerify(publicKey)
                update(payload)
                verify(signature)
            }
        }.getOrDefault(false)
        if (derVerified) return true
        if (signature.size == 64) {
            return runCatching {
                Signature.getInstance("SHA256withECDSAinP1363Format").run {
                    initVerify(publicKey)
                    update(payload)
                    verify(signature)
                }
            }.getOrDefault(false)
        }
        return false
    }
}
