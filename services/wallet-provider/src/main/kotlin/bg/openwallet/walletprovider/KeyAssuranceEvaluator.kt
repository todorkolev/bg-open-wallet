package bg.openwallet.walletprovider

import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.GeneralSecurityException
import java.security.PublicKey
import java.security.Signature
import java.security.cert.CertPathValidator
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.PKIXCertPathValidatorResult
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509CRL
import java.security.cert.X509Certificate
import java.time.Instant
import java.time.YearMonth
import java.time.ZoneOffset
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

/**
 * Server-side trust and certification policy for Certified Remote HSM WSCDs.
 * Trust anchors, allowlisted certification OIDs, and CRLs are strictly server-controlled
 * and must never be supplied by untrusted clients.
 */
class RemoteHsmWscdPolicy(
    hsmTrustAnchors: List<X509Certificate>,
    allowlistedCertificationOids: Set<String>,
    crls: List<X509CRL> = emptyList(),
    /** HIGH assurance requires a current revocation answer; opting out must be explicit. */
    val requireCrl: Boolean = true,
) {
    private val anchors = hsmTrustAnchors.toList()
    private val allowedOids = allowlistedCertificationOids.toSet()
    private val configuredCrls = crls.toList()

    val hsmTrustAnchors: List<X509Certificate> get() = anchors.toList()
    val allowlistedCertificationOids: Set<String> get() = allowedOids.toSet()
    val crls: List<X509CRL> get() = configuredCrls.toList()

    init {
        require(anchors.isNotEmpty()) { "RemoteHsmWscdPolicy requires at least one trusted HSM anchor certificate" }
        require(allowedOids.isNotEmpty() && allowedOids.all { OID_PATTERN.matches(it) }) {
            "RemoteHsmWscdPolicy requires non-empty valid allowlisted certification OIDs"
        }
    }

    companion object {
        private val OID_PATTERN = Regex("^\\d+(\\.\\d+)+$")
    }
}

/**
 * Replay-store seam for single-use hardware evidence identifiers (Remote HSM challenge digests, App Attest
 * key IDs). [consume] returns false for a replay and throws `WUA_RATE_LIMITED` when the store cannot admit
 * a new identifier without forgetting a live one; implementations must never evict live entries.
 */
interface EvidenceReplayStore {
    fun isSeen(key: String): Boolean
    fun consume(key: String): Boolean
    fun release(key: String)
}

/**
 * Bounded thread-safe replay tracker enforcing single-use consumption of Remote HSM WSCD challenges.
 * Entries are retained for [retention] (longer than any challenge/nonce validity window, after which the
 * challenge binding itself refuses a replay) and the tracker fails closed at capacity instead of evicting
 * live entries.
 */
class HsmChallengeReplayGuard(
    private val maxEntries: Int = 16_384,
    private val retention: java.time.Duration = java.time.Duration.ofMinutes(30),
    private val clock: java.time.Clock = java.time.Clock.systemUTC(),
) : EvidenceReplayStore {
    private val seenDigests = LinkedHashMap<String, Instant>()

    init {
        require(maxEntries > 0) { "maxEntries must be positive" }
        require(!retention.isNegative && !retention.isZero) { "retention must be positive" }
    }

    private fun pruneExpired(now: Instant) {
        val iterator = seenDigests.entries.iterator()
        while (iterator.hasNext()) {
            if (now.isBefore(iterator.next().value)) break
            iterator.remove()
        }
    }

    @Synchronized
    override fun isSeen(key: String): Boolean {
        pruneExpired(clock.instant())
        return key in seenDigests
    }

    @Synchronized
    override fun consume(key: String): Boolean {
        val now = clock.instant()
        pruneExpired(now)
        if (key in seenDigests) return false
        if (seenDigests.size >= maxEntries) throw WalletProviderException("WUA_RATE_LIMITED")
        seenDigests[key] = now.plus(retention)
        return true
    }

    @Synchronized
    override fun release(key: String) {
        seenDigests.remove(key)
    }

    @Synchronized
    internal fun size(): Int = seenDigests.size
}

sealed interface HardwareKeyEvidence {
    data object SoftwareKeyEvidence : HardwareKeyEvidence

    /**
     * Cryptographically verified Android Key Attestation evidence produced by
     * [AndroidKeyAttestationVerifier] for a single credential-holder target key.
     */
    data class VerifiedAndroidKeyEvidence(
        val verified: VerifiedAndroidKeyAttestation,
    ) : HardwareKeyEvidence

    /**
     * Cryptographically verified Android Key Attestation evidence covering every key
     * in a multi-key issuance batch 1:1 in order.
     */
    data class VerifiedAndroidKeyBatchEvidence(
        val chains: List<VerifiedAndroidKeyAttestation>,
    ) : HardwareKeyEvidence

    /**
     * Cryptographically verified Apple App Attest evidence produced by
     * [AppleAppAttestVerifier] bound to a single target key and canonical issuance transcript.
     */
    data class VerifiedAppleAppAttestEvidence(
        val verified: VerifiedAppleAppAttest,
    ) : HardwareKeyEvidence

    /**
     * Cryptographically verified Apple App Attest evidence covering every key
     * in a multi-key issuance batch 1:1 in order.
     */
    data class VerifiedAppleAppAttestBatchEvidence(
        val attestations: List<VerifiedAppleAppAttest>,
    ) : HardwareKeyEvidence

    /**
     * Attribute-only Android evidence for pure evaluator unit testing; rejected by
     * [WalletProviderService] in production mode.
     */
    data class AndroidKeyAttestationEvidence(
        val securityLevel: AndroidSecurityLevel,
        val verifiedBootLocked: Boolean,
        val biometricStrongRequired: Boolean,
        val osPatchLevel: Int,
    ) : HardwareKeyEvidence

    /**
     * Attribute-only Apple evidence for pure evaluator unit testing; rejected by
     * [WalletProviderService] in production mode.
     */
    data class AppleAppAttestEvidence(
        val secureEnclaveBacked: Boolean,
        val biometricUserPresence: Boolean,
    ) : HardwareKeyEvidence

    /**
     * Certified Remote HSM WSCD attestation evidence. Trust anchors and allowlisted
     * certification OIDs are supplied exclusively via server-side [RemoteHsmWscdPolicy].
     */
    class CertifiedRemoteHsmWscdEvidence(
        val wscdCertificate: X509Certificate,
        hsmAttestationSignature: ByteArray,
        signedChallenge: ByteArray,
        intermediateCertificates: List<X509Certificate> = emptyList(),
    ) : HardwareKeyEvidence {
        private val signatureBytes = hsmAttestationSignature.copyOf()
        private val challengeBytes = signedChallenge.copyOf()
        private val intermediates = intermediateCertificates.toList()

        val hsmAttestationSignature: ByteArray get() = signatureBytes.copyOf()
        val signedChallenge: ByteArray get() = challengeBytes.copyOf()
        val intermediateCertificates: List<X509Certificate> get() = intermediates.toList()
    }
}

data class EvaluatedKeyAssurance(
    val keyStorage: KeyAssuranceLevel,
    val userAuthentication: KeyAssuranceLevel,
    val wscdCertified: Boolean,
    val verifiedStrongBox: Boolean = false,
)

/**
 * Evaluates verified device or remote HSM hardware evidence into ISO/IEC 18045
 * key-attestation assurance levels (`key_storage` and `user_authentication`).
 *
 * Verified StrongBox supports HIGH key storage and HIGH user authentication when
 * hardware enforces strong biometric authentication. Remote HSM certification
 * remains a separate property governed by [RemoteHsmWscdPolicy].
 */
object KeyAssuranceEvaluator {
    const val DEFAULT_MIN_OS_PATCH_LEVEL: Int = 202401
    private val P256_HALF_ORDER: BigInteger = P256_ORDER.shiftRight(1)

    /**
     * Canonical transcript that a Certified Remote HSM WSCD must sign to prove fresh
     * possession and binding to the exact run, wallet unit, issuance process, issuer c_nonce,
     * and ordered target public keys.
     */
    fun canonicalHsmChallenge(
        runId: String,
        unitHandle: String,
        processId: String,
        nonce: String,
        targetKeys: List<P256PublicJwk>,
    ): ByteArray {
        require(runId.isNotBlank() && unitHandle.isNotBlank() && processId.isNotBlank() && nonce.isNotBlank() && targetKeys.isNotEmpty()) {
            "Canonical HSM challenge inputs must be non-empty"
        }
        return Json.objectOf(
            "c_nonce" to Json.quote(nonce),
            "issuance_process_id" to Json.quote(processId),
            "ordered_target_spki_sha256" to Json.quote(orderedTargetSpkiDigest(targetKeys)),
            "purpose" to Json.quote("bgow-remote-hsm-wscd-attestation-v1"),
            "run_id" to Json.quote(runId),
            "unit_handle" to Json.quote(unitHandle),
        ).toByteArray(StandardCharsets.UTF_8)
    }

    /**
     * Canonical SHA-256 `clientDataHash` that an Apple App Attest object must bind to prove fresh
     * possession and binding to the exact run, wallet unit, issuance process, issuer c_nonce,
     * and ordered target public keys.
     */
    fun canonicalAppleAppAttestClientDataHash(
        runId: String,
        unitHandle: String,
        processId: String,
        nonce: String,
        targetKeys: List<P256PublicJwk>,
    ): ByteArray {
        require(runId.isNotBlank() && unitHandle.isNotBlank() && processId.isNotBlank() && nonce.isNotBlank() && targetKeys.isNotEmpty()) {
            "Canonical Apple App Attest transcript inputs must be non-empty"
        }
        val transcript = Json.objectOf(
            "c_nonce" to Json.quote(nonce),
            "issuance_process_id" to Json.quote(processId),
            "ordered_target_spki_sha256" to Json.quote(orderedTargetSpkiDigest(targetKeys)),
            "purpose" to Json.quote("bgow-apple-app-attest-ka-v1"),
            "run_id" to Json.quote(runId),
            "unit_handle" to Json.quote(unitHandle),
        ).toByteArray(StandardCharsets.UTF_8)
        return Encoding.sha256(transcript)
    }

    fun evaluate(
        evidence: HardwareKeyEvidence,
        now: Instant,
        minOsPatchLevel: Int = DEFAULT_MIN_OS_PATCH_LEVEL,
        remoteHsmPolicy: RemoteHsmWscdPolicy? = null,
        expectedHsmChallenge: ByteArray? = null,
        hsmChallengeReplayGuard: EvidenceReplayStore? = null,
        expectedAndroidChallenge: ByteArray? = null,
        expectedAppleClientDataHash: ByteArray? = null,
    ): EvaluatedKeyAssurance = when (evidence) {
        HardwareKeyEvidence.SoftwareKeyEvidence ->
            throw WalletProviderException("WUA_SOFTWARE_KEY_REJECTED")
        is HardwareKeyEvidence.VerifiedAndroidKeyEvidence ->
            evaluateVerifiedAndroid(evidence.verified, now, minOsPatchLevel, expectedAndroidChallenge)
        is HardwareKeyEvidence.VerifiedAndroidKeyBatchEvidence ->
            evaluateVerifiedAndroidBatch(evidence, now, minOsPatchLevel, expectedAndroidChallenge)
        is HardwareKeyEvidence.VerifiedAppleAppAttestEvidence ->
            evaluateVerifiedApple(evidence.verified, expectedAppleClientDataHash)
        is HardwareKeyEvidence.VerifiedAppleAppAttestBatchEvidence ->
            evaluateVerifiedAppleBatch(evidence, expectedAppleClientDataHash)
        is HardwareKeyEvidence.AndroidKeyAttestationEvidence ->
            evaluateAndroid(evidence, now, minOsPatchLevel)
        is HardwareKeyEvidence.AppleAppAttestEvidence ->
            evaluateApple(evidence)
        is HardwareKeyEvidence.CertifiedRemoteHsmWscdEvidence ->
            evaluateRemoteHsmWscd(
                evidence = evidence,
                now = now,
                policy = remoteHsmPolicy,
                expectedChallenge = expectedHsmChallenge,
                replayGuard = hsmChallengeReplayGuard,
            )
    }

    private fun evaluateVerifiedAndroid(
        verified: VerifiedAndroidKeyAttestation,
        now: Instant,
        minOsPatchLevel: Int,
        expectedChallenge: ByteArray?,
    ): EvaluatedKeyAssurance {
        if (verified.verifiedPurpose != AndroidKeyPurpose.CREDENTIAL_HOLDER) {
            throw WalletProviderException("WUA_ANDROID_KEY_ATTESTATION_INVALID")
        }
        if (expectedChallenge == null || expectedChallenge.isEmpty() ||
            !Encoding.constantTimeEqual(verified.challenge, expectedChallenge)
        ) {
            throw WalletProviderException("WUA_ANDROID_KEY_ATTESTATION_INVALID")
        }
        val mappedLevel = when (verified.securityLevel) {
            AndroidAttestationSecurityLevel.SOFTWARE -> AndroidSecurityLevel.SOFTWARE
            AndroidAttestationSecurityLevel.TRUSTED_ENVIRONMENT -> AndroidSecurityLevel.TEE
            AndroidAttestationSecurityLevel.STRONGBOX -> AndroidSecurityLevel.STRONGBOX
        }
        val patchLevel = verified.osPatchLevel
            ?: throw WalletProviderException("WUA_OS_PATCH_LEVEL_INVALID")
        val assurance = evaluateAndroid(
            HardwareKeyEvidence.AndroidKeyAttestationEvidence(
                securityLevel = mappedLevel,
                verifiedBootLocked = verified.deviceLocked && verified.verifiedBootState == AndroidVerifiedBootState.VERIFIED,
                biometricStrongRequired = verified.biometricStrongEnforced,
                osPatchLevel = patchLevel,
            ),
            now,
            minOsPatchLevel,
        )
        return if (mappedLevel == AndroidSecurityLevel.STRONGBOX) assurance.copy(
            keyStorage = KeyAssuranceLevel.HIGH,
            userAuthentication = if (verified.biometricStrongEnforced) KeyAssuranceLevel.HIGH else assurance.userAuthentication,
            verifiedStrongBox = true,
        ) else assurance
    }

    private fun evaluateVerifiedAndroidBatch(
        evidence: HardwareKeyEvidence.VerifiedAndroidKeyBatchEvidence,
        now: Instant,
        minOsPatchLevel: Int,
        expectedChallenge: ByteArray?,
    ): EvaluatedKeyAssurance {
        if (evidence.chains.isEmpty()) {
            throw WalletProviderException("WUA_ANDROID_KEY_ATTESTATION_INVALID")
        }
        val evaluated = evidence.chains.map { verified ->
            evaluateVerifiedAndroid(verified, now, minOsPatchLevel, expectedChallenge)
        }
        return minimumAssurance(evaluated)
    }

    private fun evaluateVerifiedApple(
        verified: VerifiedAppleAppAttest,
        expectedClientDataHash: ByteArray?,
    ): EvaluatedKeyAssurance {
        if (verified.environment != AppleAppAttestEnvironment.PRODUCTION) {
            throw WalletProviderException("WUA_APP_ATTEST_INVALID")
        }
        if (expectedClientDataHash == null || expectedClientDataHash.size != 32 ||
            !Encoding.constantTimeEqual(verified.clientDataHash, expectedClientDataHash)
        ) {
            throw WalletProviderException("WUA_APP_ATTEST_INVALID")
        }
        // Apple App Attest attests Secure Enclave key residency and app integrity, not per-use
        // biometric UV on credential-holder keys. Never accept client-claimed biometric booleans.
        return EvaluatedKeyAssurance(
            keyStorage = KeyAssuranceLevel.MODERATE,
            userAuthentication = KeyAssuranceLevel.BASIC,
            wscdCertified = false,
        )
    }

    private fun evaluateVerifiedAppleBatch(
        evidence: HardwareKeyEvidence.VerifiedAppleAppAttestBatchEvidence,
        expectedClientDataHash: ByteArray?,
    ): EvaluatedKeyAssurance {
        if (evidence.attestations.isEmpty()) {
            throw WalletProviderException("WUA_APP_ATTEST_INVALID")
        }
        val evaluated = evidence.attestations.map { verified ->
            evaluateVerifiedApple(verified, expectedClientDataHash)
        }
        return minimumAssurance(evaluated)
    }

    private fun minimumAssurance(results: List<EvaluatedKeyAssurance>): EvaluatedKeyAssurance = EvaluatedKeyAssurance(
        keyStorage = results.minBy { it.keyStorage.ordinal }.keyStorage,
        userAuthentication = results.minBy { it.userAuthentication.ordinal }.userAuthentication,
        wscdCertified = results.all { it.wscdCertified },
        verifiedStrongBox = results.all { it.verifiedStrongBox },
    )

    private fun evaluateAndroid(
        evidence: HardwareKeyEvidence.AndroidKeyAttestationEvidence,
        now: Instant,
        minOsPatchLevel: Int,
    ): EvaluatedKeyAssurance {
        if (evidence.securityLevel == AndroidSecurityLevel.SOFTWARE) {
            throw WalletProviderException("WUA_SOFTWARE_KEY_REJECTED")
        }
        if (!evidence.verifiedBootLocked) {
            throw WalletProviderException("WUA_UNVERIFIED_BOOT_REJECTED")
        }
        validateOsPatchLevel(evidence.osPatchLevel, now, minOsPatchLevel)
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

    private fun validateOsPatchLevel(osPatchLevel: Int, now: Instant, minOsPatchLevel: Int) {
        // Must be strictly a 6-digit YYYYMM integer (rejects 8-digit YYYYMMDD, negative, etc.).
        if (osPatchLevel !in 100001..999912) {
            throw WalletProviderException("WUA_OS_PATCH_LEVEL_INVALID")
        }
        val year = osPatchLevel / 100
        val month = osPatchLevel % 100
        if (month !in 1..12) {
            throw WalletProviderException("WUA_OS_PATCH_LEVEL_INVALID")
        }
        val effectiveFloor = minOsPatchLevel.coerceAtLeast(DEFAULT_MIN_OS_PATCH_LEVEL)
        if (osPatchLevel < effectiveFloor) {
            throw WalletProviderException("WUA_OS_PATCH_LEVEL_INVALID")
        }
        val maxAllowedYm = YearMonth.from(now.atZone(ZoneOffset.UTC)).plusMonths(1)
        val presentedYm = YearMonth.of(year, month)
        if (presentedYm.isAfter(maxAllowedYm)) {
            throw WalletProviderException("WUA_OS_PATCH_LEVEL_INVALID")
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
        policy: RemoteHsmWscdPolicy?,
        expectedChallenge: ByteArray?,
        replayGuard: EvidenceReplayStore?,
    ): EvaluatedKeyAssurance {
        if (policy == null) {
            throw WalletProviderException("WUA_WSCD_POLICY_UNAVAILABLE")
        }
        val challenge = evidence.signedChallenge
        val signature = evidence.hsmAttestationSignature
        if (challenge.isEmpty() || signature.isEmpty()) {
            throw WalletProviderException("WUA_WSCD_EVIDENCE_INVALID")
        }
        if (expectedChallenge == null || expectedChallenge.isEmpty() ||
            !Encoding.constantTimeEqual(challenge, expectedChallenge)
        ) {
            throw WalletProviderException("WUA_WSCD_CHALLENGE_MISMATCH")
        }
        val challengeDigest = Encoding.sha256Hex(challenge)
        if (replayGuard != null && replayGuard.isSeen(challengeDigest)) {
            throw WalletProviderException("WUA_WSCD_CHALLENGE_REPLAY")
        }

        val leaf = evidence.wscdCertificate
        val intermediates = evidence.intermediateCertificates
        val date = Date.from(now)
        try {
            leaf.checkValidity(date)
            intermediates.forEach { it.checkValidity(date) }
        } catch (_: CertificateException) {
            throw WalletProviderException("WUA_WSCD_CERTIFICATE_INVALID")
        }
        if (leaf.basicConstraints >= 0 || leaf.keyUsage?.getOrNull(0) != true) {
            throw WalletProviderException("WUA_WSCD_CERTIFICATE_INVALID")
        }
        if (intermediates.any { it.basicConstraints < 0 }) {
            throw WalletProviderException("WUA_WSCD_CERTIFICATE_INVALID")
        }

        val hasAllowlistedOid = policy.allowlistedCertificationOids.any { oid ->
            leaf.getExtensionValue(oid) != null ||
                try {
                    leaf.extendedKeyUsage?.contains(oid) == true
                } catch (_: CertificateException) {
                    false
                }
        }
        if (!hasAllowlistedOid) {
            throw WalletProviderException("WUA_WSCD_OID_INVALID")
        }

        val validAnchors = policy.hsmTrustAnchors.filter { anchor ->
            anchor.basicConstraints >= 0 &&
                !date.before(anchor.notBefore) &&
                !date.after(anchor.notAfter)
        }
        if (validAnchors.isEmpty()) {
            throw WalletProviderException("WUA_WSCD_UNTRUSTED_ANCHOR")
        }

        val chain = listOf(leaf) + intermediates
        val matchedAnchor = try {
            val factory = CertificateFactory.getInstance("X.509")
            val certPath = factory.generateCertPath(chain)
            val params = PKIXParameters(validAnchors.map { TrustAnchor(it, null) }.toSet()).apply {
                this.date = date
                isRevocationEnabled = false
            }
            val pkixResult = CertPathValidator.getInstance("PKIX").validate(certPath, params) as PKIXCertPathValidatorResult
            pkixResult.trustAnchor.trustedCert
                ?: throw WalletProviderException("WUA_WSCD_UNTRUSTED_ANCHOR")
        } catch (_: GeneralSecurityException) {
            throw WalletProviderException("WUA_WSCD_UNTRUSTED_ANCHOR")
        }

        if (policy.requireCrl || policy.crls.isNotEmpty()) {
            verifyCrlRevocation(chain, matchedAnchor, policy.crls, now)
        }

        val publicKey = try {
            leaf.publicKey.requireAttestationP256()
        } catch (_: IllegalArgumentException) {
            throw WalletProviderException("WUA_WSCD_CERTIFICATE_INVALID")
        }

        if (!verifyLowSEcdsaSignature(publicKey, challenge, signature)) {
            throw WalletProviderException("WUA_WSCD_SIGNATURE_INVALID")
        }

        if (replayGuard != null && !replayGuard.consume(challengeDigest)) {
            throw WalletProviderException("WUA_WSCD_CHALLENGE_REPLAY")
        }

        return EvaluatedKeyAssurance(
            keyStorage = KeyAssuranceLevel.HIGH,
            userAuthentication = KeyAssuranceLevel.HIGH,
            wscdCertified = true,
        )
    }

    private fun verifyCrlRevocation(
        chain: List<X509Certificate>,
        matchedAnchor: X509Certificate,
        crls: List<X509CRL>,
        now: Instant,
    ) {
        if (crls.isEmpty()) {
            throw WalletProviderException("WUA_WSCD_CRL_UNAVAILABLE")
        }
        for ((index, cert) in chain.withIndex()) {
            val exactIssuer = if (index + 1 < chain.size) chain[index + 1] else matchedAnchor
            if (exactIssuer.subjectX500Principal != cert.issuerX500Principal) {
                throw WalletProviderException("WUA_WSCD_CRL_UNAVAILABLE")
            }
            if (exactIssuer.keyUsage?.getOrNull(6) == false) {
                throw WalletProviderException("WUA_WSCD_CRL_UNAVAILABLE")
            }
            val matchingCrls = crls.filter { it.issuerX500Principal == exactIssuer.subjectX500Principal }
            if (matchingCrls.isEmpty()) {
                throw WalletProviderException("WUA_WSCD_CRL_UNAVAILABLE")
            }
            val validFreshCrls = matchingCrls.filter { crl ->
                val thisUpdate = crl.thisUpdate?.toInstant()
                val nextUpdate = crl.nextUpdate?.toInstant()
                val timeValid = thisUpdate != null && !thisUpdate.isAfter(now) &&
                    nextUpdate != null && now.isBefore(nextUpdate)
                val sigValid = timeValid && runCatching { crl.verify(exactIssuer.publicKey); true }.getOrDefault(false)
                if (sigValid && crl.hasUnsupportedCriticalExtension()) {
                    throw WalletProviderException("WUA_WSCD_CRL_UNAVAILABLE")
                }
                sigValid
            }
            if (validFreshCrls.isEmpty()) {
                throw WalletProviderException("WUA_WSCD_CRL_UNAVAILABLE")
            }
            if (validFreshCrls.any { it.isRevoked(cert) }) {
                throw WalletProviderException("WUA_WSCD_CERTIFICATE_REVOKED")
            }
        }
    }

    private fun verifyLowSEcdsaSignature(
        publicKey: PublicKey,
        payload: ByteArray,
        signature: ByteArray,
    ): Boolean {
        if (isCanonicalLowSDer(signature)) {
            return runCatching {
                Signature.getInstance("SHA256withECDSA").run {
                    initVerify(publicKey)
                    update(payload)
                    verify(signature)
                }
            }.getOrDefault(false)
        }
        if (signature.size == 64 && isLowSP1363(signature)) {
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

    private fun isCanonicalLowSDer(signature: ByteArray): Boolean = runCatching {
        val seq = AttestationDer(signature).single().sequence()
        val r = seq.read().unsignedInteger()
        val s = seq.read().unsignedInteger()
        seq.finish()
        r.signum() > 0 && r < P256_ORDER && s.signum() > 0 && s <= P256_HALF_ORDER
    }.getOrDefault(false)

    private fun isLowSP1363(signature: ByteArray): Boolean {
        if (signature.size != 64) return false
        val r = BigInteger(1, signature.copyOfRange(0, 32))
        val s = BigInteger(1, signature.copyOfRange(32, 64))
        return r.signum() > 0 && r < P256_ORDER && s.signum() > 0 && s <= P256_HALF_ORDER
    }
}
