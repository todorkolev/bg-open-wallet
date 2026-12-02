package bg.openwallet.walletprovider

import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509CRL
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.concurrent.atomic.AtomicLong
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import javax.security.auth.x500.X500Principal

internal fun runKeyAssuranceEvaluatorTests() {
    testSoftwareKeyRejected()
    testAndroidTeeAndStrongBoxAssurance()
    testAndroidAsymmetricKeymasterSecurityLevelDowngrade()
    testOsPatchLevelValidation()
    testAppleSecureEnclaveAssurance()
    testCertifiedRemoteHsmWscdAssurance()
    testWalletProviderConfigFailClosedDefaults()
    testEndToEndWalletProviderKaAssuranceLevels()
    testReplayStoreFailsClosedAndHighRequiresCrl()
}

private class ReplayTestClock(var now: Instant) : java.time.Clock() {
    override fun getZone(): java.time.ZoneId = ZoneOffset.UTC
    override fun withZone(zone: java.time.ZoneId): java.time.Clock = this
    override fun instant(): Instant = now
}

/** L5: replay stores never evict live entries (fail closed at capacity) and HIGH defaults to requiring CRLs. */
private fun testReplayStoreFailsClosedAndHighRequiresCrl() {
    val clock = ReplayTestClock(evalNow)
    val guard = HsmChallengeReplayGuard(maxEntries = 2, retention = Duration.ofSeconds(60), clock = clock)
    check(guard.consume("a") && guard.consume("b"))
    check(!guard.consume("a")) { "replay must be refused" }
    expectWpError("WUA_RATE_LIMITED") { guard.consume("c") }
    check(guard.isSeen("a") && guard.isSeen("b") && !guard.isSeen("c")) { "a live replay entry was evicted at capacity" }
    clock.now = evalNow.plusSeconds(60)
    check(guard.consume("c")) { "retention expiry must free capacity" }
    check(guard.size() == 1 && !guard.isSeen("a"))
    guard.release("c")
    check(!guard.isSeen("c"))
    val seam: EvidenceReplayStore = guard
    check(seam.consume("d"))

    val bundle = generateWscdCertBundle(evalNow, extensionOid = WSCD_CERT_OID)
    val defaultPolicy = RemoteHsmWscdPolicy(listOf(bundle.anchorCert), setOf(WSCD_CERT_OID))
    check(defaultPolicy.requireCrl) { "RemoteHsmWscdPolicy must default to requireCrl=true for HIGH" }
    val targetKeys = listOf(generateP256().public.toTestJwk())
    val challenge = KeyAssuranceEvaluator.canonicalHsmChallenge(
        runId = "BBBBBBBBBBBBBBBBBBBBBB",
        unitHandle = "unit-handle-l5",
        processId = "process-id-l5",
        nonce = "nonce-l5",
        targetKeys = targetKeys,
    )
    expectWpError("WUA_WSCD_CRL_UNAVAILABLE") {
        KeyAssuranceEvaluator.evaluate(
            evidence = HardwareKeyEvidence.CertifiedRemoteHsmWscdEvidence(
                wscdCertificate = bundle.wscdCert,
                hsmAttestationSignature = signLowSDer(bundle.wscdKey.private, challenge),
                signedChallenge = challenge,
            ),
            now = evalNow,
            remoteHsmPolicy = defaultPolicy,
            expectedHsmChallenge = challenge,
        )
    }
    println("PROOF replay-store capacity=fail-closed retention=expiring seam=EvidenceReplayStore remote-hsm-crl-default=required")
}

private const val WSCD_CERT_OID = "1.3.6.1.4.1.58442.1.1"
private const val NON_ALLOWLISTED_OID = "1.3.6.1.4.1.58442.9.9"
private val evalNow: Instant = Instant.parse("2026-08-24T12:00:00Z")
private val wscdCertSerial = AtomicLong(1000)
private val wscdUtcFormatter = DateTimeFormatter.ofPattern("yyMMddHHmmss'Z'").withZone(ZoneOffset.UTC)

private fun expectWpError(expectedCode: String, block: () -> Unit) {
    val err = try {
        block()
        error("expected WalletProviderException($expectedCode)")
    } catch (ex: WalletProviderException) {
        ex
    }
    check(err.code == expectedCode) { "expected=$expectedCode actual=${err.code}" }
}

private fun testSoftwareKeyRejected() {
    expectWpError("WUA_SOFTWARE_KEY_REJECTED") {
        KeyAssuranceEvaluator.evaluate(HardwareKeyEvidence.SoftwareKeyEvidence, evalNow)
    }
    expectWpError("WUA_SOFTWARE_KEY_REJECTED") {
        KeyAssuranceEvaluator.evaluate(
            HardwareKeyEvidence.AndroidKeyAttestationEvidence(
                securityLevel = AndroidSecurityLevel.SOFTWARE,
                verifiedBootLocked = true,
                biometricStrongRequired = true,
                osPatchLevel = 202608,
            ),
            evalNow,
        )
    }
    expectWpError("WUA_SOFTWARE_KEY_REJECTED") {
        KeyAssuranceEvaluator.evaluate(
            HardwareKeyEvidence.AppleAppAttestEvidence(
                secureEnclaveBacked = false,
                biometricUserPresence = true,
            ),
            evalNow,
        )
    }
}

private fun testAndroidTeeAndStrongBoxAssurance() {
    // Android TEE -> iso_18045_enhanced-basic (never HIGH)
    val tee = KeyAssuranceEvaluator.evaluate(
        HardwareKeyEvidence.AndroidKeyAttestationEvidence(
            securityLevel = AndroidSecurityLevel.TEE,
            verifiedBootLocked = true,
            biometricStrongRequired = true,
            osPatchLevel = 202608,
        ),
        evalNow,
    )
    check(tee.keyStorage == KeyAssuranceLevel.ENHANCED_BASIC)
    check(tee.keyStorage.wireValue == "iso_18045_enhanced-basic")
    check(tee.userAuthentication == KeyAssuranceLevel.ENHANCED_BASIC)
    check(!tee.wscdCertified)

    // Android StrongBox with unlocked boot -> rejected
    expectWpError("WUA_UNVERIFIED_BOOT_REJECTED") {
        KeyAssuranceEvaluator.evaluate(
            HardwareKeyEvidence.AndroidKeyAttestationEvidence(
                securityLevel = AndroidSecurityLevel.STRONGBOX,
                verifiedBootLocked = false,
                biometricStrongRequired = true,
                osPatchLevel = 202608,
            ),
            evalNow,
        )
    }

    // Android StrongBox with locked boot + strong biometric -> MODERATE (NOT HIGH!)
    val strongBox = KeyAssuranceEvaluator.evaluate(
        HardwareKeyEvidence.AndroidKeyAttestationEvidence(
            securityLevel = AndroidSecurityLevel.STRONGBOX,
            verifiedBootLocked = true,
            biometricStrongRequired = true,
            osPatchLevel = 202608,
        ),
        evalNow,
    )
    check(strongBox.keyStorage == KeyAssuranceLevel.MODERATE)
    check(strongBox.keyStorage.wireValue == "iso_18045_moderate")
    check(strongBox.userAuthentication == KeyAssuranceLevel.MODERATE)
    check(strongBox.userAuthentication.wireValue == "iso_18045_moderate")
    check(strongBox.keyStorage != KeyAssuranceLevel.HIGH)
    check(!strongBox.wscdCertified)

    // StrongBox without strong biometric -> user auth downgraded to BASIC
    val strongBoxNoBio = KeyAssuranceEvaluator.evaluate(
        HardwareKeyEvidence.AndroidKeyAttestationEvidence(
            securityLevel = AndroidSecurityLevel.STRONGBOX,
            verifiedBootLocked = true,
            biometricStrongRequired = false,
            osPatchLevel = 202608,
        ),
        evalNow,
    )
    check(strongBoxNoBio.keyStorage == KeyAssuranceLevel.MODERATE)
    check(strongBoxNoBio.userAuthentication == KeyAssuranceLevel.BASIC)
    check(!strongBoxNoBio.wscdCertified)
}

private fun testAndroidAsymmetricKeymasterSecurityLevelDowngrade() {
    // MEDIUM-3: attestationSecurityLevel = STRONGBOX (2), keymasterSecurityLevel = TRUSTED_ENVIRONMENT (1)
    // must record effective securityLevel = TRUSTED_ENVIRONMENT and downgrade assurance to iso_18045_enhanced-basic!
    val rootKey = generateP256()
    val rootCert = buildSelfOrIssuedCert(
        subjectCn = "BGOW Android Attestation Test Root",
        key = rootKey,
        issuerCert = null,
        issuerKey = rootKey,
        isCa = true,
        extensionOid = null,
        now = evalNow,
        keyUsageByteOverride = null,
    )
    val packageName = "bg.openwallet.wallet"
    val signingDigest = ByteArray(32) { (it + 0x17).toByte() }
    val verifier = AndroidKeyAttestationVerifier(
        trustedRoots = listOf(rootCert),
        expectedPackageNames = setOf(packageName),
        expectedSignatureDigestsSha256 = setOf(signingDigest),
    )
    val challenge = ByteArray(32) { (it + 0x33).toByte() }

    fun verifyAndEvaluate(attestationSecLevel: Int, keymasterSecLevel: Int): Pair<VerifiedAndroidKeyAttestation, EvaluatedKeyAssurance> {
        val leafKey = generateP256()
        val appIdDer = derSeq(
            derTag(0x31, derSeq(derOctets(packageName.toByteArray(StandardCharsets.UTF_8)), derInt(10400))),
            derTag(0x31, derOctets(signingDigest)),
        )
        val softwareEnforced = derSeq(derContextExplicit(709, derOctets(appIdDer)))
        val rootOfTrust = derSeq(
            derOctets(ByteArray(32) { 0x01 }),
            derBool(true),
            derTag(0x0A, byteArrayOf(0)), // VERIFIED
            derOctets(ByteArray(32) { 0x02 }),
        )
        val teeEnforced = derSeq(
            derContextExplicit(1, derTag(0x31, derInt(2))), // purpose SIGN
            derContextExplicit(2, derInt(3)), // EC
            derContextExplicit(3, derInt(256)), // P-256 size
            derContextExplicit(10, derInt(1)), // P-256 curve
            derContextExplicit(504, derInt(2)), // biometric strong
            derContextExplicit(702, derInt(0)), // KM_ORIGIN_GENERATED
            derContextExplicit(704, rootOfTrust),
            derContextExplicit(706, derInt(202608)), // osPatchLevel
            derContextExplicit(719, derInt(20260805)), // bootPatchLevel
        )
        val keyDescription = derSeq(
            derInt(300),
            derTag(0x0A, byteArrayOf(attestationSecLevel.toByte())),
            derInt(300),
            derTag(0x0A, byteArrayOf(keymasterSecLevel.toByte())),
            derOctets(challenge),
            derOctets(byteArrayOf()),
            softwareEnforced,
            teeEnforced,
        )
        val leafCert = buildSelfOrIssuedCertWithExtension(
            subjectCn = "Android Asymmetric Attested Key",
            key = leafKey,
            issuerCert = rootCert,
            issuerKey = rootKey,
            extOid = ANDROID_KEY_ATTESTATION_OID,
            extValue = keyDescription,
            now = evalNow,
        )
        val verified = verifier.verify(
            chain = listOf(leafCert.encoded, rootCert.encoded),
            expectedChallenge = challenge,
            now = evalNow,
            expectedPurpose = AndroidKeyPurpose.CREDENTIAL_HOLDER,
            expectedPublicKeySpkiDer = leafKey.public.encoded,
        )
        val evaluated = KeyAssuranceEvaluator.evaluate(
            evidence = HardwareKeyEvidence.VerifiedAndroidKeyEvidence(verified),
            now = evalNow,
            expectedAndroidChallenge = challenge,
        )
        return verified to evaluated
    }

    // Asymmetric downgrade: attestationSecurityLevel=STRONGBOX(2), keymasterSecurityLevel=TRUSTED_ENVIRONMENT(1)
    val (downgradedVerified, downgradedAssurance) = verifyAndEvaluate(attestationSecLevel = 2, keymasterSecLevel = 1)
    check(downgradedVerified.securityLevel == AndroidAttestationSecurityLevel.TRUSTED_ENVIRONMENT) {
        "Expected effective securityLevel=TRUSTED_ENVIRONMENT, got ${downgradedVerified.securityLevel}"
    }
    check(downgradedVerified.keymasterSecurityLevel == AndroidAttestationSecurityLevel.TRUSTED_ENVIRONMENT)
    check(downgradedAssurance.keyStorage == KeyAssuranceLevel.ENHANCED_BASIC) {
        "Expected keyStorage=ENHANCED_BASIC, got ${downgradedAssurance.keyStorage}"
    }
    check(downgradedAssurance.keyStorage.wireValue == "iso_18045_enhanced-basic")
    check(downgradedAssurance.keyStorage != KeyAssuranceLevel.MODERATE)
    check(downgradedAssurance.userAuthentication == KeyAssuranceLevel.ENHANCED_BASIC)
    check(downgradedAssurance.userAuthentication.wireValue == "iso_18045_enhanced-basic")

    // Reverse asymmetric: attestationSecurityLevel=TRUSTED_ENVIRONMENT(1), keymasterSecurityLevel=STRONGBOX(2) -> also TEE
    val (reverseVerified, reverseAssurance) = verifyAndEvaluate(attestationSecLevel = 1, keymasterSecLevel = 2)
    check(reverseVerified.securityLevel == AndroidAttestationSecurityLevel.TRUSTED_ENVIRONMENT)
    check(reverseAssurance.keyStorage == KeyAssuranceLevel.ENHANCED_BASIC)

    // Symmetric StrongBox (2, 2) -> STRONGBOX / HIGH
    val (strongBoxVerified, strongBoxAssurance) = verifyAndEvaluate(attestationSecLevel = 2, keymasterSecLevel = 2)
    check(strongBoxVerified.securityLevel == AndroidAttestationSecurityLevel.STRONGBOX)
    check(strongBoxAssurance.keyStorage == KeyAssuranceLevel.HIGH && strongBoxAssurance.verifiedStrongBox)
    check(strongBoxAssurance.keyStorage.wireValue == "iso_18045_high" && !strongBoxAssurance.wscdCertified)
}

private fun testOsPatchLevelValidation() {
    // M-2 regressions: 8-digit YYYYMMDD, ancient 200001, future 999912, invalid month 202613, below floor 202312 -> REJECTED
    for (invalid in listOf(20260824, 200001, 999912, 202613, 202600, 202312, 202610, -202608)) {
        expectWpError("WUA_OS_PATCH_LEVEL_INVALID") {
            KeyAssuranceEvaluator.evaluate(
                HardwareKeyEvidence.AndroidKeyAttestationEvidence(
                    securityLevel = AndroidSecurityLevel.STRONGBOX,
                    verifiedBootLocked = true,
                    biometricStrongRequired = true,
                    osPatchLevel = invalid,
                ),
                evalNow,
            )
        }
    }
    // Current month + 1 (202609 when evalNow is 2026-08-24) and floor (202401) are valid.
    for (valid in listOf(202401, 202608, 202609)) {
        val result = KeyAssuranceEvaluator.evaluate(
            HardwareKeyEvidence.AndroidKeyAttestationEvidence(
                securityLevel = AndroidSecurityLevel.STRONGBOX,
                verifiedBootLocked = true,
                biometricStrongRequired = true,
                osPatchLevel = valid,
            ),
            evalNow,
        )
        check(result.keyStorage == KeyAssuranceLevel.MODERATE)
    }
}

private fun testAppleSecureEnclaveAssurance() {
    val apple = KeyAssuranceEvaluator.evaluate(
        HardwareKeyEvidence.AppleAppAttestEvidence(
            secureEnclaveBacked = true,
            biometricUserPresence = true,
        ),
        evalNow,
    )
    check(apple.keyStorage == KeyAssuranceLevel.MODERATE)
    check(apple.keyStorage.wireValue == "iso_18045_moderate")
    check(apple.userAuthentication == KeyAssuranceLevel.MODERATE)
    check(apple.userAuthentication.wireValue == "iso_18045_moderate")
    check(apple.keyStorage != KeyAssuranceLevel.HIGH)
    check(!apple.wscdCertified)

    val appleNoBio = KeyAssuranceEvaluator.evaluate(
        HardwareKeyEvidence.AppleAppAttestEvidence(
            secureEnclaveBacked = true,
            biometricUserPresence = false,
        ),
        evalNow,
    )
    check(appleNoBio.keyStorage == KeyAssuranceLevel.MODERATE)
    check(appleNoBio.userAuthentication == KeyAssuranceLevel.BASIC)
    check(!appleNoBio.wscdCertified)
}

private data class WscdCertBundle(
    val anchorKey: KeyPair,
    val anchorCert: X509Certificate,
    val wscdKey: KeyPair,
    val wscdCert: X509Certificate,
)

private fun testCertifiedRemoteHsmWscdAssurance() {
    val bundle = generateWscdCertBundle(evalNow, extensionOid = WSCD_CERT_OID)
    val foreignBundle = generateWscdCertBundle(evalNow, extensionOid = WSCD_CERT_OID)
    val noOidBundle = generateWscdCertBundle(evalNow, extensionOid = null)
    val nonAllowlistedOidBundle = generateWscdCertBundle(evalNow, extensionOid = NON_ALLOWLISTED_OID)
    val noDigitalSigBundle = generateWscdCertBundle(evalNow, extensionOid = WSCD_CERT_OID, leafKeyUsageByte = 0x20)

    val validCrl = buildCrl(bundle.anchorCert, bundle.anchorKey, evalNow, revokedSerials = emptyList())
    val revokingCrl = buildCrl(bundle.anchorCert, bundle.anchorKey, evalNow, revokedSerials = listOf(bundle.wscdCert.serialNumber))

    val policy = RemoteHsmWscdPolicy(
        hsmTrustAnchors = listOf(bundle.anchorCert),
        allowlistedCertificationOids = setOf(WSCD_CERT_OID),
        crls = listOf(validCrl),
        requireCrl = true,
    )
    val targetKeys = listOf(generateP256().public.toTestJwk())
    val expectedChallenge = KeyAssuranceEvaluator.canonicalHsmChallenge(
        runId = "BBBBBBBBBBBBBBBBBBBBBB",
        unitHandle = "unit-handle-01",
        processId = "process-id-01",
        nonce = "nonce-01",
        targetKeys = targetKeys,
    )
    val validSignature = signLowSDer(bundle.wscdKey.private, expectedChallenge)
    val replayGuard = HsmChallengeReplayGuard()

    // 1. Valid certified Remote HSM WSCD against server-side RemoteHsmWscdPolicy -> HIGH (iso_18045_high)
    val high = KeyAssuranceEvaluator.evaluate(
        evidence = HardwareKeyEvidence.CertifiedRemoteHsmWscdEvidence(
            wscdCertificate = bundle.wscdCert,
            hsmAttestationSignature = validSignature,
            signedChallenge = expectedChallenge,
        ),
        now = evalNow,
        remoteHsmPolicy = policy,
        expectedHsmChallenge = expectedChallenge,
        hsmChallengeReplayGuard = replayGuard,
    )
    check(high.keyStorage == KeyAssuranceLevel.HIGH)
    check(high.keyStorage.wireValue == "iso_18045_high")
    check(high.userAuthentication == KeyAssuranceLevel.HIGH)
    check(high.userAuthentication.wireValue == "iso_18045_high")
    check(high.wscdCertified)

    // 2. Single-use challenge replay -> REJECTED
    expectWpError("WUA_WSCD_CHALLENGE_REPLAY") {
        KeyAssuranceEvaluator.evaluate(
            evidence = HardwareKeyEvidence.CertifiedRemoteHsmWscdEvidence(
                wscdCertificate = bundle.wscdCert,
                hsmAttestationSignature = validSignature,
                signedChallenge = expectedChallenge,
            ),
            now = evalNow,
            remoteHsmPolicy = policy,
            expectedHsmChallenge = expectedChallenge,
            hsmChallengeReplayGuard = replayGuard,
        )
    }

    // 3. Missing server policy -> REJECTED
    expectWpError("WUA_WSCD_POLICY_UNAVAILABLE") {
        KeyAssuranceEvaluator.evaluate(
            evidence = HardwareKeyEvidence.CertifiedRemoteHsmWscdEvidence(
                wscdCertificate = bundle.wscdCert,
                hsmAttestationSignature = validSignature,
                signedChallenge = expectedChallenge,
            ),
            now = evalNow,
            remoteHsmPolicy = null,
            expectedHsmChallenge = expectedChallenge,
        )
    }

    // 4. Mismatched challenge transcript -> REJECTED
    val wrongChallenge = KeyAssuranceEvaluator.canonicalHsmChallenge(
        runId = "BBBBBBBBBBBBBBBBBBBBBB",
        unitHandle = "unit-handle-01",
        processId = "process-id-02",
        nonce = "nonce-01",
        targetKeys = targetKeys,
    )
    expectWpError("WUA_WSCD_CHALLENGE_MISMATCH") {
        KeyAssuranceEvaluator.evaluate(
            evidence = HardwareKeyEvidence.CertifiedRemoteHsmWscdEvidence(
                wscdCertificate = bundle.wscdCert,
                hsmAttestationSignature = validSignature,
                signedChallenge = expectedChallenge,
            ),
            now = evalNow,
            remoteHsmPolicy = policy,
            expectedHsmChallenge = wrongChallenge,
        )
    }

    // 5. Tampered signature -> REJECTED
    val tamperedSig = validSignature.copyOf().also { it[it.lastIndex] = (it[it.lastIndex].toInt() xor 0xFF).toByte() }
    expectWpError("WUA_WSCD_SIGNATURE_INVALID") {
        KeyAssuranceEvaluator.evaluate(
            evidence = HardwareKeyEvidence.CertifiedRemoteHsmWscdEvidence(
                wscdCertificate = bundle.wscdCert,
                hsmAttestationSignature = tamperedSig,
                signedChallenge = expectedChallenge,
            ),
            now = evalNow,
            remoteHsmPolicy = policy,
            expectedHsmChallenge = expectedChallenge,
        )
    }

    // 6. High-S malleable signature -> REJECTED
    val highSSig = toHighSDer(validSignature)
    expectWpError("WUA_WSCD_SIGNATURE_INVALID") {
        KeyAssuranceEvaluator.evaluate(
            evidence = HardwareKeyEvidence.CertifiedRemoteHsmWscdEvidence(
                wscdCertificate = bundle.wscdCert,
                hsmAttestationSignature = highSSig,
                signedChallenge = expectedChallenge,
            ),
            now = evalNow,
            remoteHsmPolicy = policy,
            expectedHsmChallenge = expectedChallenge,
        )
    }

    // 7. Untrusted anchor (foreign cert presented against server policy) -> REJECTED
    val foreignSig = signLowSDer(foreignBundle.wscdKey.private, expectedChallenge)
    expectWpError("WUA_WSCD_UNTRUSTED_ANCHOR") {
        KeyAssuranceEvaluator.evaluate(
            evidence = HardwareKeyEvidence.CertifiedRemoteHsmWscdEvidence(
                wscdCertificate = foreignBundle.wscdCert,
                hsmAttestationSignature = foreignSig,
                signedChallenge = expectedChallenge,
            ),
            now = evalNow,
            remoteHsmPolicy = policy,
            expectedHsmChallenge = expectedChallenge,
        )
    }

    // 8. Missing WSCD certification OID -> REJECTED
    val noOidPolicy = RemoteHsmWscdPolicy(listOf(noOidBundle.anchorCert), setOf(WSCD_CERT_OID))
    val noOidSig = signLowSDer(noOidBundle.wscdKey.private, expectedChallenge)
    expectWpError("WUA_WSCD_OID_INVALID") {
        KeyAssuranceEvaluator.evaluate(
            evidence = HardwareKeyEvidence.CertifiedRemoteHsmWscdEvidence(
                wscdCertificate = noOidBundle.wscdCert,
                hsmAttestationSignature = noOidSig,
                signedChallenge = expectedChallenge,
            ),
            now = evalNow,
            remoteHsmPolicy = noOidPolicy,
            expectedHsmChallenge = expectedChallenge,
        )
    }

    // 9. Non-allowlisted OID -> REJECTED
    val nonAllowlistedPolicy = RemoteHsmWscdPolicy(listOf(nonAllowlistedOidBundle.anchorCert), setOf(WSCD_CERT_OID))
    val nonAllowlistedSig = signLowSDer(nonAllowlistedOidBundle.wscdKey.private, expectedChallenge)
    expectWpError("WUA_WSCD_OID_INVALID") {
        KeyAssuranceEvaluator.evaluate(
            evidence = HardwareKeyEvidence.CertifiedRemoteHsmWscdEvidence(
                wscdCertificate = nonAllowlistedOidBundle.wscdCert,
                hsmAttestationSignature = nonAllowlistedSig,
                signedChallenge = expectedChallenge,
            ),
            now = evalNow,
            remoteHsmPolicy = nonAllowlistedPolicy,
            expectedHsmChallenge = expectedChallenge,
        )
    }

    // 10. Leaf cert without digitalSignature keyUsage -> REJECTED
    val noDsPolicy = RemoteHsmWscdPolicy(listOf(noDigitalSigBundle.anchorCert), setOf(WSCD_CERT_OID))
    val noDsSig = signLowSDer(noDigitalSigBundle.wscdKey.private, expectedChallenge)
    expectWpError("WUA_WSCD_CERTIFICATE_INVALID") {
        KeyAssuranceEvaluator.evaluate(
            evidence = HardwareKeyEvidence.CertifiedRemoteHsmWscdEvidence(
                wscdCertificate = noDigitalSigBundle.wscdCert,
                hsmAttestationSignature = noDsSig,
                signedChallenge = expectedChallenge,
            ),
            now = evalNow,
            remoteHsmPolicy = noDsPolicy,
            expectedHsmChallenge = expectedChallenge,
        )
    }

    // 11. Revoked WSCD certificate on CRL -> REJECTED fail-closed
    val revokedPolicy = RemoteHsmWscdPolicy(
        hsmTrustAnchors = listOf(bundle.anchorCert),
        allowlistedCertificationOids = setOf(WSCD_CERT_OID),
        crls = listOf(revokingCrl),
        requireCrl = true,
    )
    expectWpError("WUA_WSCD_CERTIFICATE_REVOKED") {
        KeyAssuranceEvaluator.evaluate(
            evidence = HardwareKeyEvidence.CertifiedRemoteHsmWscdEvidence(
                wscdCertificate = bundle.wscdCert,
                hsmAttestationSignature = validSignature,
                signedChallenge = expectedChallenge,
            ),
            now = evalNow,
            remoteHsmPolicy = revokedPolicy,
            expectedHsmChallenge = expectedChallenge,
        )
    }

    // 12. MEDIUM-8: Multi-CRL — two unexpired valid CRLs where first doesn't list cert and second newer CRL revokes it -> REJECTED
    val olderCleanCrl = buildCrl(bundle.anchorCert, bundle.anchorKey, evalNow.minusSeconds(300), revokedSerials = emptyList())
    val newerRevokingCrl = buildCrl(bundle.anchorCert, bundle.anchorKey, evalNow, revokedSerials = listOf(bundle.wscdCert.serialNumber))
    val multiCrlPolicy = RemoteHsmWscdPolicy(
        hsmTrustAnchors = listOf(bundle.anchorCert),
        allowlistedCertificationOids = setOf(WSCD_CERT_OID),
        crls = listOf(olderCleanCrl, newerRevokingCrl),
        requireCrl = true,
    )
    expectWpError("WUA_WSCD_CERTIFICATE_REVOKED") {
        KeyAssuranceEvaluator.evaluate(
            evidence = HardwareKeyEvidence.CertifiedRemoteHsmWscdEvidence(
                wscdCertificate = bundle.wscdCert,
                hsmAttestationSignature = validSignature,
                signedChallenge = expectedChallenge,
            ),
            now = evalNow,
            remoteHsmPolicy = multiCrlPolicy,
            expectedHsmChallenge = expectedChallenge,
        )
    }

    // 13. MEDIUM-8: CA key rollover — two trust anchors sharing subject DN; first anchor issued leaf & CRL -> must not be overwritten
    val rolloverAnchorKey = generateP256()
    val rolloverAnchorCert = buildSelfOrIssuedCert(
        subjectCn = "BGOW Certified HSM WSCD Root CA",
        key = rolloverAnchorKey,
        issuerCert = null,
        issuerKey = rolloverAnchorKey,
        isCa = true,
        extensionOid = null,
        now = evalNow,
        keyUsageByteOverride = null,
    )
    val rolloverPolicy = RemoteHsmWscdPolicy(
        hsmTrustAnchors = listOf(bundle.anchorCert, rolloverAnchorCert),
        allowlistedCertificationOids = setOf(WSCD_CERT_OID),
        crls = listOf(validCrl),
        requireCrl = true,
    )
    val rolloverHigh = KeyAssuranceEvaluator.evaluate(
        evidence = HardwareKeyEvidence.CertifiedRemoteHsmWscdEvidence(
            wscdCertificate = bundle.wscdCert,
            hsmAttestationSignature = validSignature,
            signedChallenge = expectedChallenge,
        ),
        now = evalNow,
        remoteHsmPolicy = rolloverPolicy,
        expectedHsmChallenge = expectedChallenge,
    )
    check(rolloverHigh.keyStorage == KeyAssuranceLevel.HIGH && rolloverHigh.wscdCertified)

    // 14. MEDIUM-4: Sibling CA sharing subject DN (oldAnchor vs newAnchor) MUST NOT satisfy CRL check for oldAnchor's leaf!
    val oldAnchorKey = generateP256()
    val oldAnchorCert = buildSelfOrIssuedCert(
        subjectCn = "BGOW Shared Subject HSM Root CA",
        key = oldAnchorKey,
        issuerCert = null,
        issuerKey = oldAnchorKey,
        isCa = true,
        extensionOid = null,
        now = evalNow,
        keyUsageByteOverride = null,
    )
    val newAnchorKey = generateP256()
    val newAnchorCert = buildSelfOrIssuedCert(
        subjectCn = "BGOW Shared Subject HSM Root CA",
        key = newAnchorKey,
        issuerCert = null,
        issuerKey = newAnchorKey,
        isCa = true,
        extensionOid = null,
        now = evalNow,
        keyUsageByteOverride = null,
    )
    val oldIssuedLeafKey = generateP256()
    val oldIssuedLeafCert = buildSelfOrIssuedCert(
        subjectCn = "BGOW Old Anchor WSCD Leaf",
        key = oldIssuedLeafKey,
        issuerCert = oldAnchorCert,
        issuerKey = oldAnchorKey,
        isCa = false,
        extensionOid = WSCD_CERT_OID,
        now = evalNow,
        keyUsageByteOverride = 0x80,
    )
    val oldIssuedLeafSig = signLowSDer(oldIssuedLeafKey.private, expectedChallenge)
    val newAnchorFreshEmptyCrl = buildCrl(newAnchorCert, newAnchorKey, evalNow, revokedSerials = emptyList())
    val oldAnchorExpiredCrl = buildCrl(oldAnchorCert, oldAnchorKey, evalNow.minusSeconds(7200), revokedSerials = emptyList())

    // Case 14a: oldAnchor CRL missing, newAnchor has fresh empty CRL -> REJECTED
    val siblingCrlMissingOldPolicy = RemoteHsmWscdPolicy(
        hsmTrustAnchors = listOf(oldAnchorCert, newAnchorCert),
        allowlistedCertificationOids = setOf(WSCD_CERT_OID),
        crls = listOf(newAnchorFreshEmptyCrl),
        requireCrl = true,
    )
    expectWpError("WUA_WSCD_CRL_UNAVAILABLE") {
        KeyAssuranceEvaluator.evaluate(
            evidence = HardwareKeyEvidence.CertifiedRemoteHsmWscdEvidence(
                wscdCertificate = oldIssuedLeafCert,
                hsmAttestationSignature = oldIssuedLeafSig,
                signedChallenge = expectedChallenge,
            ),
            now = evalNow,
            remoteHsmPolicy = siblingCrlMissingOldPolicy,
            expectedHsmChallenge = expectedChallenge,
        )
    }

    // Case 14b: oldAnchor CRL expired, newAnchor has fresh empty CRL -> REJECTED
    val siblingCrlExpiredOldPolicy = RemoteHsmWscdPolicy(
        hsmTrustAnchors = listOf(oldAnchorCert, newAnchorCert),
        allowlistedCertificationOids = setOf(WSCD_CERT_OID),
        crls = listOf(oldAnchorExpiredCrl, newAnchorFreshEmptyCrl),
        requireCrl = true,
    )
    expectWpError("WUA_WSCD_CRL_UNAVAILABLE") {
        KeyAssuranceEvaluator.evaluate(
            evidence = HardwareKeyEvidence.CertifiedRemoteHsmWscdEvidence(
                wscdCertificate = oldIssuedLeafCert,
                hsmAttestationSignature = oldIssuedLeafSig,
                signedChallenge = expectedChallenge,
            ),
            now = evalNow,
            remoteHsmPolicy = siblingCrlExpiredOldPolicy,
            expectedHsmChallenge = expectedChallenge,
        )
    }

    // Case 14c: exact issuer lacks cRLSign KeyUsage bit (keyCertSign=0x04 only) -> REJECTED
    val noCrlSignKey = generateP256()
    val noCrlSignAnchor = buildSelfOrIssuedCert(
        subjectCn = "BGOW No cRLSign HSM Root CA",
        key = noCrlSignKey,
        issuerCert = null,
        issuerKey = noCrlSignKey,
        isCa = true,
        extensionOid = null,
        now = evalNow,
        keyUsageByteOverride = 0x04, // keyCertSign only, cRLSign (bit 6) = false
    )
    val noCrlSignLeafKey = generateP256()
    val noCrlSignLeaf = buildSelfOrIssuedCert(
        subjectCn = "BGOW No cRLSign Leaf",
        key = noCrlSignLeafKey,
        issuerCert = noCrlSignAnchor,
        issuerKey = noCrlSignKey,
        isCa = false,
        extensionOid = WSCD_CERT_OID,
        now = evalNow,
        keyUsageByteOverride = 0x80,
    )
    val noCrlSignCrl = buildCrl(noCrlSignAnchor, noCrlSignKey, evalNow, revokedSerials = emptyList())
    val noCrlSignPolicy = RemoteHsmWscdPolicy(
        hsmTrustAnchors = listOf(noCrlSignAnchor),
        allowlistedCertificationOids = setOf(WSCD_CERT_OID),
        crls = listOf(noCrlSignCrl),
        requireCrl = true,
    )
    expectWpError("WUA_WSCD_CRL_UNAVAILABLE") {
        KeyAssuranceEvaluator.evaluate(
            evidence = HardwareKeyEvidence.CertifiedRemoteHsmWscdEvidence(
                wscdCertificate = noCrlSignLeaf,
                hsmAttestationSignature = signLowSDer(noCrlSignLeafKey.private, expectedChallenge),
                signedChallenge = expectedChallenge,
            ),
            now = evalNow,
            remoteHsmPolicy = noCrlSignPolicy,
            expectedHsmChallenge = expectedChallenge,
        )
    }
}

private fun testWalletProviderConfigFailClosedDefaults() {
    // H-1: WalletProviderConfig.syntheticWireHighCompat MUST default to false
    val defaultProdConfig = WalletProviderConfig(
        profileId = "bg-open-wallet-production-v1",
        clientId = "https://wallet.bg-open-wallet.test/oauth-client/prod-v1",
        runId = "BBBBBBBBBBBBBBBBBBBBBB",
        plannedTeardown = evalNow.plus(Duration.ofDays(30)),
        statusRootNotAfter = evalNow.plus(Duration.ofDays(90)),
        wiaStatusUri = "https://status.bg-open-wallet.test/wia/v1/BBBBBBBBBBBBBBBBBBBBBB/list",
        kaStatusUri = "https://status.bg-open-wallet.test/ka/v1/BBBBBBBBBBBBBBBBBBBBBB/list",
        certificationUri = "https://certification.bg-open-wallet.test/key-storage/v1",
        walletCertificationUri = "https://certification.bg-open-wallet.test/wallet-solution/v1",
        walletVersion = "prod-test-v1",
        walletLink = "https://wallet.bg-open-wallet.test/info",
        wiaSigner = TestSigningMaterial.wiaSigner,
        kaSigner = TestSigningMaterial.kaSigner,
        cleanupSigner = TestSigningMaterial.cleanupSigner,
        expectedIssuers = mapOf(IssuanceKind.PID_MDOC to "https://pid.bg-open-wallet.test"),
        issuerCallbackSecret = ByteArray(32) { 1 },
    )
    check(!defaultProdConfig.syntheticWireHighCompat) { "syntheticWireHighCompat default must be false" }

    // Enabling syntheticWireHighCompat on a production profile must fail at construction time
    val rejected = runCatching {
        WalletProviderConfig(
            profileId = "bg-open-wallet-production-v1",
            clientId = "https://wallet.bg-open-wallet.test/oauth-client/prod-v1",
            runId = "BBBBBBBBBBBBBBBBBBBBBB",
            plannedTeardown = evalNow.plus(Duration.ofDays(30)),
            statusRootNotAfter = evalNow.plus(Duration.ofDays(90)),
            wiaStatusUri = "https://status.bg-open-wallet.test/wia/v1/BBBBBBBBBBBBBBBBBBBBBB/list",
            kaStatusUri = "https://status.bg-open-wallet.test/ka/v1/BBBBBBBBBBBBBBBBBBBBBB/list",
            certificationUri = "https://certification.bg-open-wallet.test/key-storage/v1",
            walletCertificationUri = "https://certification.bg-open-wallet.test/wallet-solution/v1",
            walletVersion = "prod-test-v1",
            walletLink = "https://wallet.bg-open-wallet.test/info",
            wiaSigner = TestSigningMaterial.wiaSigner,
            kaSigner = TestSigningMaterial.kaSigner,
            cleanupSigner = TestSigningMaterial.cleanupSigner,
            expectedIssuers = mapOf(IssuanceKind.PID_MDOC to "https://pid.bg-open-wallet.test"),
            issuerCallbackSecret = ByteArray(32) { 1 },
            syntheticWireHighCompat = true,
        )
    }.exceptionOrNull()
    check(rejected is IllegalArgumentException) { "Production profile must forbid syntheticWireHighCompat=true" }
}

private fun testEndToEndWalletProviderKaAssuranceLevels() {
    val clock = Clock.fixed(evalNow, ZoneOffset.UTC)
    val callbackSecret = ByteArray(32) { (it + 3).toByte() }
    val adapterKey = generateP256()
    val wscdBundle = generateWscdCertBundle(evalNow, extensionOid = WSCD_CERT_OID)
    val wscdPolicy = RemoteHsmWscdPolicy(
        hsmTrustAnchors = listOf(wscdBundle.anchorCert),
        allowlistedCertificationOids = setOf(WSCD_CERT_OID),
        crls = listOf(buildCrl(wscdBundle.anchorCert, wscdBundle.anchorKey, evalNow, revokedSerials = emptyList())),
    )
    val prodConfig = WalletProviderService.productionConfig(
        profileId = "bg-open-wallet-production-v1",
        clientId = "https://wallet.bg-open-wallet.test/oauth-client/prod-v1",
        runId = "BBBBBBBBBBBBBBBBBBBBBB",
        plannedTeardown = evalNow.plus(Duration.ofDays(30)),
        statusRootNotAfter = evalNow.plus(Duration.ofDays(90)),
        wiaStatusUri = "https://status.bg-open-wallet.test/wia/v1/BBBBBBBBBBBBBBBBBBBBBB/list",
        kaStatusUri = "https://status.bg-open-wallet.test/ka/v1/BBBBBBBBBBBBBBBBBBBBBB/list",
        certificationUri = "https://certification.bg-open-wallet.test/key-storage/v1",
        walletCertificationUri = "https://certification.bg-open-wallet.test/wallet-solution/v1",
        walletVersion = "prod-test-v1",
        walletLink = "https://wallet.bg-open-wallet.test/info",
        wiaSigner = TestSigningMaterial.wiaSigner,
        kaSigner = TestSigningMaterial.kaSigner,
        cleanupSigner = TestSigningMaterial.cleanupSigner,
        expectedIssuers = mapOf(
            IssuanceKind.PID_MDOC to "https://pid.bg-open-wallet.test",
            IssuanceKind.PID_SD_JWT_VC to "https://pid.bg-open-wallet.test",
            IssuanceKind.PROOF_OF_AGE to "https://attest.bg-open-wallet.test",
        ),
        issuerCallbackSecret = callbackSecret,
        remoteHsmWscdPolicy = wscdPolicy,
    )
    check(!prodConfig.syntheticWireHighCompat)

    val repository = InMemoryWalletRepository()
    val service = WalletProviderService(
        repository = repository,
        webAuthnVerifier = WebAuthnVerifier(clock),
        deviceEvidenceVerifier = DeviceEvidenceVerifier(adapterKey.public),
        keys = TestKeyOperations(),
        config = prodConfig,
        clock = clock,
        secureValues = SecureValues(),
    )

    // Bootstrap and activate a wallet unit
    val start = service.startBootstrap(StartBootstrapCommand())
    val recoveryKey = generateP256()
    val popKey = generateP256()
    val deviceEvidenceBytes = Json.objectOf(
        "assurance_claim" to Json.quote("NONE"),
        "challenge" to Json.quote(start.deviceChallenge),
        "keys" to "[${Json.objectOf(
            "crv" to Json.quote("P-256"),
            "handle" to Json.quote(WalletProviderService.WIA_POP_HANDLE),
            "kty" to Json.quote("EC"),
            "x" to Json.quote(popKey.public.toTestJwk().x),
            "y" to Json.quote(popKey.public.toTestJwk().y),
        )}]",
        "lane" to Json.quote("SYNTHETIC_TEST"),
        "unit_handle" to Json.quote(start.unitHandle),
        "user_control" to "true",
    ).toByteArray(StandardCharsets.UTF_8)
    val clientData = Json.objectOf(
        "challenge" to Json.quote(start.webauthnChallenge),
        "crossOrigin" to "false",
        "origin" to Json.quote("https://selfcare.bg-open-wallet.test"),
        "type" to Json.quote("webauthn.create"),
    ).toByteArray(StandardCharsets.UTF_8)
    val activation = service.activate(
        ActivateCommand(
            attemptId = start.attemptId,
            bindingSecret = start.bindingSecret,
            clientDataJson = clientData,
            attestationObject = buildTestWebAuthnAttestation(recoveryKey, SecureValues().id128()),
            deviceEvidence = deviceEvidenceBytes,
            deviceEvidenceSignature = signLowSDer(adapterKey.private, deviceEvidenceBytes),
        ),
    )

    fun registerNonce(kind: IssuanceKind = IssuanceKind.PID_MDOC): IssuerNonce {
        val issuer = if (kind == IssuanceKind.PROOF_OF_AGE) {
            "https://attest.bg-open-wallet.test"
        } else {
            "https://pid.bg-open-wallet.test"
        }
        val payload = Json.objectOf(
            "account_handle" to Json.quote(activation.accountHandle),
            "issuance_kind" to Json.quote(kind.name),
            "issuer" to Json.quote(issuer),
            "maximum_credential_valid_until" to Json.quote(evalNow.plus(Duration.ofDays(1)).toString()),
            "nonce" to Json.quote(SecureValues().challenge256()),
            "session_handle" to Json.quote(activation.sessionHandle!!),
            "unit_handle" to Json.quote(activation.unitHandle),
        ).toByteArray(StandardCharsets.UTF_8)
        val ts = evalNow.epochSecond.toString()
        val mac = Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(callbackSecret, "HmacSHA256"))
            doFinal(ts.toByteArray(StandardCharsets.US_ASCII) + byteArrayOf('.'.code.toByte()) + payload)
        }
        return service.registerIssuerNonce(payload, ts, mac)
    }

    fun buildIssueCommand(nonce: IssuerNonce, targetKeyPair: KeyPair = generateP256()): Pair<IssueCommand, KeyPair> {
        val processId = SecureValues().id128()
        val targetKeys = listOf(targetKeyPair.public.toTestJwk())
        val evidence = targetKeyEvidence(
            adapterKey, prodConfig.runId, nonce.unitHandle, processId, nonce.nonce, targetKeys, evalNow,
        )
        return IssueCommand(
            unitAuthorization = activation.sessionToken!!,
            processId = processId,
            kind = nonce.issuanceKind,
            issuer = nonce.issuer,
            nonce = nonce.nonce,
            targetKeys = targetKeys,
            requestDigest = Encoding.sha256Hex("req-$processId".toByteArray(StandardCharsets.UTF_8)),
            deviceEvidence = evidence,
        ) to targetKeyPair
    }

    fun buildPoaBatchCommand(nonce: IssuerNonce): Pair<IssueCommand, List<KeyPair>> {
        val processId = SecureValues().id128()
        val keyPairs = List(30) { generateP256() }
        val targetKeys = keyPairs.map { it.public.toTestJwk() }
        val evidence = targetKeyEvidence(
            adapterKey, prodConfig.runId, nonce.unitHandle, processId, nonce.nonce, targetKeys, evalNow,
        )
        return IssueCommand(
            unitAuthorization = activation.sessionToken!!,
            processId = processId,
            kind = IssuanceKind.PROOF_OF_AGE,
            issuer = nonce.issuer,
            nonce = nonce.nonce,
            targetKeys = targetKeys,
            requestDigest = Encoding.sha256Hex("req-$processId".toByteArray(StandardCharsets.UTF_8)),
            deviceEvidence = evidence,
        ) to keyPairs
    }

    fun decodeKaPayload(compactJwt: String): JsonValue.Object = Json.parse(
        Encoding.decodeBase64Url(compactJwt.split('.')[1]).toString(StandardCharsets.UTF_8),
    ) as JsonValue.Object

    // 1. Production mode WITHOUT evaluated assurance must fail closed (never silently emit iso_18045_high!)
    val nonceNoEvidence = registerNonce()
    expectWpError("WUA_KEY_ASSURANCE_EVIDENCE_REQUIRED") {
        service.issue(buildIssueCommand(nonceNoEvidence).first)
    }

    // 2. Forged uncertified HIGH EvaluatedKeyAssurance must fail closed!
    expectWpError("WUA_UNVERIFIED_HIGH_ASSURANCE_REJECTED") {
        service.issue(
            buildIssueCommand(nonceNoEvidence).first,
            evaluatedAssurance = EvaluatedKeyAssurance(
                keyStorage = KeyAssuranceLevel.HIGH,
                userAuthentication = KeyAssuranceLevel.HIGH,
                wscdCertified = false,
            ),
        )
    }

    // 3. Production mode rejects unverified raw AndroidKeyAttestationEvidence boolean structs!
    expectWpError("WUA_UNVERIFIED_HARDWARE_EVIDENCE_REJECTED") {
        service.issueWithHardwareEvidence(
            buildIssueCommand(nonceNoEvidence).first,
            HardwareKeyEvidence.AndroidKeyAttestationEvidence(
                securityLevel = AndroidSecurityLevel.STRONGBOX,
                verifiedBootLocked = true,
                biometricStrongRequired = true,
                osPatchLevel = 202608,
            ),
        )
    }

    // 4. Cryptographically verified Android StrongBox attestation bound to target key emits iso_18045_moderate!
    val (strongBoxCmd, strongBoxKey) = buildIssueCommand(nonceNoEvidence)
    val strongBoxChallenge = Encoding.decodeBase64Url(strongBoxCmd.nonce)
    val verifiedAndroid = VerifiedAndroidKeyAttestation(
        securityLevel = AndroidAttestationSecurityLevel.STRONGBOX,
        leafPublicKeySpkiDer = strongBoxKey.public.encoded,
        verifiedBootState = AndroidVerifiedBootState.VERIFIED,
        deviceLocked = true,
        osPatchLevel = 202608,
        bootPatchLevel = 202608,
        verifiedPurpose = AndroidKeyPurpose.CREDENTIAL_HOLDER,
        biometricStrongEnforced = true,
        challenge = strongBoxChallenge,
    )
    // CRITICAL-2: Wrong purpose (UNIT_POP) or wrong challenge must be rejected
    expectWpError("WUA_ANDROID_KEY_ATTESTATION_INVALID") {
        service.issueWithHardwareEvidence(
            strongBoxCmd,
            HardwareKeyEvidence.VerifiedAndroidKeyEvidence(
                VerifiedAndroidKeyAttestation(
                    securityLevel = AndroidAttestationSecurityLevel.STRONGBOX,
                    leafPublicKeySpkiDer = strongBoxKey.public.encoded,
                    verifiedBootState = AndroidVerifiedBootState.VERIFIED,
                    deviceLocked = true,
                    osPatchLevel = 202608,
                    bootPatchLevel = 202608,
                    verifiedPurpose = AndroidKeyPurpose.UNIT_POP,
                    biometricStrongEnforced = true,
                    challenge = strongBoxChallenge,
                ),
            ),
        )
    }
    expectWpError("WUA_ANDROID_KEY_ATTESTATION_INVALID") {
        service.issueWithHardwareEvidence(
            strongBoxCmd,
            HardwareKeyEvidence.VerifiedAndroidKeyEvidence(
                VerifiedAndroidKeyAttestation(
                    securityLevel = AndroidAttestationSecurityLevel.STRONGBOX,
                    leafPublicKeySpkiDer = strongBoxKey.public.encoded,
                    verifiedBootState = AndroidVerifiedBootState.VERIFIED,
                    deviceLocked = true,
                    osPatchLevel = 202608,
                    bootPatchLevel = 202608,
                    verifiedPurpose = AndroidKeyPurpose.CREDENTIAL_HOLDER,
                    biometricStrongEnforced = true,
                    challenge = ByteArray(32) { 0x42 },
                ),
            ),
        )
    }
    val strongBoxResult = service.issueWithHardwareEvidence(
        strongBoxCmd,
        HardwareKeyEvidence.VerifiedAndroidKeyEvidence(verifiedAndroid),
    )
    val strongBoxPayload = decodeKaPayload(strongBoxResult.ka.compactJwt)
    check(strongBoxPayload.fields["key_storage"] == JsonValue.Array(listOf(JsonValue.StringValue("iso_18045_high"))))
    check(strongBoxPayload.fields["user_authentication"] == JsonValue.Array(listOf(JsonValue.StringValue("iso_18045_high"))))

    // M-2: Replaying the exact same processId with a DIFFERENT assurance level must be rejected with WUA_ATTESTATION_REPLAY!
    expectWpError("WUA_ATTESTATION_REPLAY") {
        service.issue(
            strongBoxCmd,
            evaluatedAssurance = EvaluatedKeyAssurance(
                keyStorage = KeyAssuranceLevel.ENHANCED_BASIC,
                userAuthentication = KeyAssuranceLevel.ENHANCED_BASIC,
                wscdCertified = false,
            ),
        )
    }

    // 4b. CRITICAL-2: 30-key PoA batch with ONLY targetKeys[0] attested MUST BE REJECTED!
    val poaNonce = registerNonce(IssuanceKind.PROOF_OF_AGE)
    val (poaCmd, poaKeys) = buildPoaBatchCommand(poaNonce)
    val poaChallenge = Encoding.decodeBase64Url(poaCmd.nonce)
    val onlyFirstKeyAttested = VerifiedAndroidKeyAttestation(
        securityLevel = AndroidAttestationSecurityLevel.STRONGBOX,
        leafPublicKeySpkiDer = poaKeys[0].public.encoded,
        verifiedBootState = AndroidVerifiedBootState.VERIFIED,
        deviceLocked = true,
        osPatchLevel = 202608,
        bootPatchLevel = 202608,
        verifiedPurpose = AndroidKeyPurpose.CREDENTIAL_HOLDER,
        biometricStrongEnforced = true,
        challenge = poaChallenge,
    )
    expectWpError("WUA_KEY_BINDING_MISMATCH") {
        service.issueWithHardwareEvidence(
            poaCmd,
            HardwareKeyEvidence.VerifiedAndroidKeyEvidence(onlyFirstKeyAttested),
        )
    }
    // 30-key PoA batch where 29 keys are StrongBox and 1 key is TEE yields minimum assurance (ENHANCED_BASIC)
    val poaBatchChains = poaKeys.mapIndexed { idx, kp ->
        VerifiedAndroidKeyAttestation(
            securityLevel = if (idx == 29) AndroidAttestationSecurityLevel.TRUSTED_ENVIRONMENT else AndroidAttestationSecurityLevel.STRONGBOX,
            leafPublicKeySpkiDer = kp.public.encoded,
            verifiedBootState = AndroidVerifiedBootState.VERIFIED,
            deviceLocked = true,
            osPatchLevel = 202608,
            bootPatchLevel = 202608,
            verifiedPurpose = AndroidKeyPurpose.CREDENTIAL_HOLDER,
            biometricStrongEnforced = true,
            challenge = poaChallenge,
        )
    }
    val poaResult = service.issueWithHardwareEvidence(
        poaCmd,
        HardwareKeyEvidence.VerifiedAndroidKeyBatchEvidence(poaBatchChains),
    )
    val poaPayload = decodeKaPayload(poaResult.ka.compactJwt)
    check(poaPayload.fields["key_storage"] == JsonValue.Array(listOf(JsonValue.StringValue("iso_18045_enhanced-basic"))))
    check(poaPayload.fields["user_authentication"] == JsonValue.Array(listOf(JsonValue.StringValue("iso_18045_enhanced-basic"))))

    // 4c. CRITICAL-1: Unbound Apple App Attest object CANNOT obtain MODERATE over arbitrary software keys!
    val nonceApple = registerNonce()
    val (appleCmd, appleTargetKey) = buildIssueCommand(nonceApple)
    val unboundAppleKey = generateP256()
    val appleExpectedHash = KeyAssuranceEvaluator.canonicalAppleAppAttestClientDataHash(
        runId = prodConfig.runId,
        unitHandle = activation.unitHandle,
        processId = appleCmd.processId,
        nonce = appleCmd.nonce,
        targetKeys = appleCmd.targetKeys,
    )
    expectWpError("WUA_KEY_BINDING_MISMATCH") {
        service.issueWithHardwareEvidence(
            appleCmd,
            HardwareKeyEvidence.VerifiedAppleAppAttestEvidence(
                VerifiedAppleAppAttest(
                    keyId = "unbound-key-id-0000000000000000000000000000=",
                    leafPublicKeySpkiDer = unboundAppleKey.public.encoded,
                    environment = AppleAppAttestEnvironment.PRODUCTION,
                    clientDataHash = appleExpectedHash,
                ),
            ),
        )
    }
    // Wrong clientDataHash (not bound to canonical issuance transcript) must be rejected
    expectWpError("WUA_APP_ATTEST_INVALID") {
        service.issueWithHardwareEvidence(
            appleCmd,
            HardwareKeyEvidence.VerifiedAppleAppAttestEvidence(
                VerifiedAppleAppAttest(
                    keyId = "wrong-hash-key-0000000000000000000000000000=",
                    leafPublicKeySpkiDer = appleTargetKey.public.encoded,
                    environment = AppleAppAttestEnvironment.PRODUCTION,
                    clientDataHash = Encoding.sha256(appleCmd.nonce.toByteArray(StandardCharsets.US_ASCII)),
                ),
            ),
        )
    }
    // Bound Apple App Attest gets MODERATE key_storage and BASIC user_authentication (never MODERATE UV!)
    val boundAppleKeyId = "bound-apple-key-000000000000000000000000000="
    val boundAppleResult = service.issueWithHardwareEvidence(
        appleCmd,
        HardwareKeyEvidence.VerifiedAppleAppAttestEvidence(
            VerifiedAppleAppAttest(
                keyId = boundAppleKeyId,
                leafPublicKeySpkiDer = appleTargetKey.public.encoded,
                environment = AppleAppAttestEnvironment.PRODUCTION,
                clientDataHash = appleExpectedHash,
            ),
        ),
    )
    val applePayload = decodeKaPayload(boundAppleResult.ka.compactJwt)
    check(applePayload.fields["key_storage"] == JsonValue.Array(listOf(JsonValue.StringValue("iso_18045_moderate"))))
    check(applePayload.fields["user_authentication"] == JsonValue.Array(listOf(JsonValue.StringValue("iso_18045_basic"))))

    // Replaying the same Apple App Attest keyId on a new issuance MUST be rejected!
    val nonceAppleReplay = registerNonce()
    val (appleReplayCmd, _) = buildIssueCommand(nonceAppleReplay, targetKeyPair = appleTargetKey)
    val appleReplayHash = KeyAssuranceEvaluator.canonicalAppleAppAttestClientDataHash(
        runId = prodConfig.runId,
        unitHandle = activation.unitHandle,
        processId = appleReplayCmd.processId,
        nonce = appleReplayCmd.nonce,
        targetKeys = appleReplayCmd.targetKeys,
    )
    expectWpError("WUA_APP_ATTEST_REPLAY") {
        service.issueWithHardwareEvidence(
            appleReplayCmd,
            HardwareKeyEvidence.VerifiedAppleAppAttestEvidence(
                VerifiedAppleAppAttest(
                    keyId = boundAppleKeyId,
                    leafPublicKeySpkiDer = appleTargetKey.public.encoded,
                    environment = AppleAppAttestEnvironment.PRODUCTION,
                    clientDataHash = appleReplayHash,
                ),
            ),
        )
    }

    // 4d. MEDIUM-7: Unauthenticated bad-auth request MUST fail with WUA_BINDING_FAILED BEFORE hardware crypto/verifier!
    val badAuthCmd = appleCmd.copy(unitAuthorization = "invalid-session-token-not-registered-0000000")
    val maliciousAppleHttp = JsonValue.Object(
        mapOf(
            "type" to JsonValue.StringValue("apple_app_attest"),
            "attestation_object" to JsonValue.StringValue("not-valid-base64!!!"),
            "key_id" to JsonValue.StringValue("any"),
            "biometric_user_presence" to JsonValue.BooleanValue(true),
        ),
    )
    expectWpError("WUA_BINDING_FAILED") {
        service.issueWithHttpHardwareAttestation(badAuthCmd, maliciousAppleHttp)
    }
    expectWpError("WUA_BINDING_FAILED") {
        service.issueWithHardwareEvidence(badAuthCmd, HardwareKeyEvidence.SoftwareKeyEvidence)
    }

    // 5. Verified Certified Remote HSM WSCD with canonical transcript emits iso_18045_high!
    val nonceHsm = registerNonce()
    val (hsmCmd, _) = buildIssueCommand(nonceHsm)
    val hsmChallenge = KeyAssuranceEvaluator.canonicalHsmChallenge(
        runId = prodConfig.runId,
        unitHandle = activation.unitHandle,
        processId = hsmCmd.processId,
        nonce = hsmCmd.nonce,
        targetKeys = hsmCmd.targetKeys,
    )
    val hsmEvidence = HardwareKeyEvidence.CertifiedRemoteHsmWscdEvidence(
        wscdCertificate = wscdBundle.wscdCert,
        hsmAttestationSignature = signLowSDer(wscdBundle.wscdKey.private, hsmChallenge),
        signedChallenge = hsmChallenge,
    )
    val hsmResult = service.issueWithHardwareEvidence(hsmCmd, hsmEvidence)
    val hsmPayload = decodeKaPayload(hsmResult.ka.compactJwt)
    check(hsmPayload.fields["key_storage"] == JsonValue.Array(listOf(JsonValue.StringValue("iso_18045_high"))))
    check(hsmPayload.fields["user_authentication"] == JsonValue.Array(listOf(JsonValue.StringValue("iso_18045_high"))))

    // 5b. MEDIUM-7: Idempotent retry with exact same HSM evidence returns stored result (NOT WUA_WSCD_CHALLENGE_REPLAY!)
    val hsmRetryResult = service.issueWithHardwareEvidence(hsmCmd, hsmEvidence)
    check(hsmRetryResult.ka.compactJwt == hsmResult.ka.compactJwt)
    check(hsmRetryResult.wia.compactJwt == hsmResult.wia.compactJwt)

    // 5c. CRITICAL-1 HTTP regression: client "biometric_user_presence": true on apple_app_attest HTTP path
    // cannot escalate user_authentication to iso_18045_moderate or attest an unbound software key!
    val appleCaKey = generateP256()
    val appleRootCert = buildSelfOrIssuedCert(
        subjectCn = "BGOW Apple App Attest Test Root",
        key = appleCaKey,
        issuerCert = null,
        issuerKey = appleCaKey,
        isCa = true,
        extensionOid = null,
        now = evalNow,
        keyUsageByteOverride = null,
    )
    val appleVerifier = AppleAppAttestVerifier(
        trustedRoots = listOf(appleRootCert),
        expectedAppId = "TEAM123456.bg.openwallet.test",
    )
    val serviceWithApple = WalletProviderService(
        repository = repository,
        webAuthnVerifier = WebAuthnVerifier(clock),
        deviceEvidenceVerifier = DeviceEvidenceVerifier(adapterKey.public),
        keys = TestKeyOperations(),
        config = prodConfig,
        clock = clock,
        secureValues = SecureValues(),
        hardwareDeviceEvidenceVerifier = HardwareDeviceEvidenceVerifier(apple = appleVerifier),
    )
    val nonceHttpApple = registerNonce()
    val (httpAppleCmd, httpAppleTargetKey) = buildIssueCommand(nonceHttpApple)
    val httpAppleTranscriptHash = KeyAssuranceEvaluator.canonicalAppleAppAttestClientDataHash(
        runId = prodConfig.runId,
        unitHandle = activation.unitHandle,
        processId = httpAppleCmd.processId,
        nonce = httpAppleCmd.nonce,
        targetKeys = httpAppleCmd.targetKeys,
    )
    val (unboundAttObj, unboundKeyId) = buildSignedTestAppleAppAttest(
        rootCert = appleRootCert,
        rootKey = appleCaKey,
        leafKey = generateP256(),
        appId = "TEAM123456.bg.openwallet.test",
        clientDataHash = httpAppleTranscriptHash,
        now = evalNow,
    )
    expectWpError("WUA_KEY_BINDING_MISMATCH") {
        serviceWithApple.issueWithHttpHardwareAttestation(
            httpAppleCmd,
            JsonValue.Object(
                mapOf(
                    "type" to JsonValue.StringValue("apple_app_attest"),
                    "attestation_object" to JsonValue.StringValue(java.util.Base64.getEncoder().encodeToString(unboundAttObj)),
                    "key_id" to JsonValue.StringValue(unboundKeyId),
                    "biometric_user_presence" to JsonValue.BooleanValue(true),
                ),
            ),
        )
    }
    val (boundAttObj, boundKeyId) = buildSignedTestAppleAppAttest(
        rootCert = appleRootCert,
        rootKey = appleCaKey,
        leafKey = httpAppleTargetKey,
        appId = "TEAM123456.bg.openwallet.test",
        clientDataHash = httpAppleTranscriptHash,
        now = evalNow,
    )
    val httpAppleResult = serviceWithApple.issueWithHttpHardwareAttestation(
        httpAppleCmd,
        JsonValue.Object(
            mapOf(
                "type" to JsonValue.StringValue("apple_app_attest"),
                "attestation_object" to JsonValue.StringValue(java.util.Base64.getEncoder().encodeToString(boundAttObj)),
                "key_id" to JsonValue.StringValue(boundKeyId),
                "biometric_user_presence" to JsonValue.BooleanValue(true),
            ),
        ),
    )
    val httpApplePayload = decodeKaPayload(httpAppleResult.ka.compactJwt)
    check(httpApplePayload.fields["key_storage"] == JsonValue.Array(listOf(JsonValue.StringValue("iso_18045_moderate"))))
    check(httpApplePayload.fields["user_authentication"] == JsonValue.Array(listOf(JsonValue.StringValue("iso_18045_basic"))))
}

private fun buildSignedTestAppleAppAttest(
    rootCert: X509Certificate,
    rootKey: KeyPair,
    leafKey: KeyPair,
    appId: String,
    clientDataHash: ByteArray,
    now: Instant,
): Pair<ByteArray, String> {
    val jwk = leafKey.public.toTestJwk()
    val x = Encoding.decodeBase64Url(jwk.x)
    val y = Encoding.decodeBase64Url(jwk.y)
    val credId = Encoding.sha256(byteArrayOf(4) + x + y)
    val keyId = java.util.Base64.getEncoder().encodeToString(credId)
    val aaguid = "appattest".toByteArray(StandardCharsets.US_ASCII).copyOf(16)
    val cose = testCborMap(
        testCborInt(1) to testCborInt(2),
        testCborInt(3) to testCborInt(-7),
        testCborInt(-1) to testCborInt(1),
        testCborInt(-2) to testCborBytes(x),
        testCborInt(-3) to testCborBytes(y),
    )
    val rpHash = Encoding.sha256(appId.toByteArray(StandardCharsets.UTF_8))
    val authData = rpHash + byteArrayOf(0x40) + ByteArray(4) + aaguid +
        ByteBuffer.allocate(2).putShort(32).array() + credId + cose
    val nonce = Encoding.sha256(authData + clientDataHash)
    val nonceExtVal = derSeq(derExplicit(1, derOctets(nonce)))
    val leafCert = buildSelfOrIssuedCertWithExtension(
        subjectCn = "Apple App Attest Leaf",
        key = leafKey,
        issuerCert = rootCert,
        issuerKey = rootKey,
        extOid = APPLE_APP_ATTEST_NONCE_OID,
        extValue = nonceExtVal,
        now = now,
    )
    val x5c = byteArrayOf(0x82.toByte()) + testCborBytes(leafCert.encoded) + testCborBytes(rootCert.encoded)
    val attObj = testCborMap(
        testCborText("fmt") to testCborText("apple-appattest"),
        testCborText("attStmt") to testCborMap(
            testCborText("x5c") to x5c,
            testCborText("receipt") to testCborBytes(byteArrayOf(1, 2, 3)),
        ),
        testCborText("authData") to testCborBytes(authData),
    )
    return attObj to keyId
}

private fun buildSelfOrIssuedCertWithExtension(
    subjectCn: String,
    key: KeyPair,
    issuerCert: X509Certificate,
    issuerKey: KeyPair,
    extOid: String,
    extValue: ByteArray,
    now: Instant,
): X509Certificate {
    val subject = X500Principal("CN=$subjectCn").encoded
    val issuer = issuerCert.subjectX500Principal.encoded
    val sigAlg = derSeq(derOid("1.2.840.10045.4.3.2"))
    val keyUsage = derTag(0x03, byteArrayOf(7, 0x80.toByte()))
    val extBytes = listOf(
        derExtension("2.5.29.19", derSeq(), critical = true),
        derExtension("2.5.29.15", keyUsage, critical = true),
        derExtension(extOid, extValue, critical = false),
    )
    val tbs = derSeq(
        derExplicit(0, derInt(2)),
        derTag(0x02, BigInteger.valueOf(wscdCertSerial.getAndIncrement()).toByteArray()),
        sigAlg,
        issuer,
        derSeq(derUtcTime(now.minusSeconds(3600)), derUtcTime(now.plusSeconds(86400L * 30))),
        subject,
        key.public.encoded,
        derExplicit(3, derSeq(*extBytes.toTypedArray())),
    )
    val signature = signLowSDer(issuerKey.private, tbs)
    val certDer = derSeq(tbs, sigAlg, derTag(0x03, byteArrayOf(0) + signature))
    return CertificateFactory.getInstance("X.509").generateCertificate(certDer.inputStream()) as X509Certificate
}

private fun generateP256(): KeyPair = KeyPairGenerator.getInstance("EC").apply {
    initialize(ECGenParameterSpec("secp256r1"))
}.generateKeyPair()

private fun java.security.PublicKey.toTestJwk(): P256PublicJwk {
    val point = (this as ECPublicKey).w
    fun fixed32(value: BigInteger): ByteArray {
        val raw = value.toByteArray()
        return when {
            raw.size == 32 -> raw
            raw.size == 33 && raw[0] == 0.toByte() -> raw.copyOfRange(1, 33)
            raw.size < 32 -> ByteArray(32 - raw.size) + raw
            else -> error("P-256 coordinate overflow")
        }
    }
    return P256PublicJwk(Encoding.base64Url(fixed32(point.affineX)), Encoding.base64Url(fixed32(point.affineY)))
}

private fun signLowSDer(privateKey: PrivateKey, data: ByteArray): ByteArray {
    val der = Signature.getInstance("SHA256withECDSA").run {
        initSign(privateKey)
        update(data)
        sign()
    }
    val seq = AttestationDer(der).single().sequence()
    val r = seq.read().unsignedInteger()
    val s = seq.read().unsignedInteger()
    val half = P256_ORDER.shiftRight(1)
    val lowS = if (s > half) P256_ORDER.subtract(s) else s
    return derSeq(derTag(0x02, r.toByteArray()), derTag(0x02, lowS.toByteArray()))
}

private fun toHighSDer(lowSDer: ByteArray): ByteArray {
    val seq = AttestationDer(lowSDer).single().sequence()
    val r = seq.read().unsignedInteger()
    val s = seq.read().unsignedInteger()
    val highS = P256_ORDER.subtract(s)
    return derSeq(derTag(0x02, r.toByteArray()), derTag(0x02, highS.toByteArray()))
}

private fun generateWscdCertBundle(
    now: Instant,
    extensionOid: String?,
    leafKeyUsageByte: Int = 0x80,
): WscdCertBundle {
    val anchorKey = generateP256()
    val wscdKey = generateP256()
    val anchorCert = buildSelfOrIssuedCert(
        subjectCn = "BGOW Certified HSM WSCD Root CA",
        key = anchorKey,
        issuerCert = null,
        issuerKey = anchorKey,
        isCa = true,
        extensionOid = null,
        now = now,
        keyUsageByteOverride = null,
    )
    val wscdCert = buildSelfOrIssuedCert(
        subjectCn = "BGOW Remote HSM WSCD Signer",
        key = wscdKey,
        issuerCert = anchorCert,
        issuerKey = anchorKey,
        isCa = false,
        extensionOid = extensionOid,
        now = now,
        keyUsageByteOverride = leafKeyUsageByte,
    )
    return WscdCertBundle(anchorKey, anchorCert, wscdKey, wscdCert)
}

private fun buildSelfOrIssuedCert(
    subjectCn: String,
    key: KeyPair,
    issuerCert: X509Certificate?,
    issuerKey: KeyPair,
    isCa: Boolean,
    extensionOid: String?,
    now: Instant,
    keyUsageByteOverride: Int? = null,
): X509Certificate {
    val subject = X500Principal("CN=$subjectCn").encoded
    val issuer = issuerCert?.subjectX500Principal?.encoded ?: subject
    val sigAlg = derSeq(derOid("1.2.840.10045.4.3.2"))
    val keyUsageByte = keyUsageByteOverride ?: if (isCa) 0x06 else 0x80
    val keyUsage = derTag(0x03, byteArrayOf(Integer.numberOfTrailingZeros(keyUsageByte).toByte(), keyUsageByte.toByte()))
    val basicConstraints = if (isCa) derSeq(derBool(true), derInt(0)) else derSeq()
    val extBytes = buildList {
        add(derExtension("2.5.29.19", basicConstraints, critical = true))
        add(derExtension("2.5.29.15", keyUsage, critical = true))
        if (extensionOid != null) {
            add(derExtension(extensionOid, derOctets("WSCD-EAL4+".toByteArray(StandardCharsets.US_ASCII)), critical = false))
        }
    }
    val tbs = derSeq(
        derExplicit(0, derInt(2)),
        derTag(0x02, BigInteger.valueOf(wscdCertSerial.getAndIncrement()).toByteArray()),
        sigAlg,
        issuer,
        derSeq(derUtcTime(now.minusSeconds(3600)), derUtcTime(now.plusSeconds(86400L * 30))),
        subject,
        key.public.encoded,
        derExplicit(3, derSeq(*extBytes.toTypedArray())),
    )
    val signature = signLowSDer(issuerKey.private, tbs)
    val certDer = derSeq(tbs, sigAlg, derTag(0x03, byteArrayOf(0) + signature))
    return CertificateFactory.getInstance("X.509").generateCertificate(certDer.inputStream()) as X509Certificate
}

private fun buildCrl(
    issuerCert: X509Certificate,
    issuerKey: KeyPair,
    now: Instant,
    revokedSerials: List<BigInteger>,
): X509CRL {
    val sigAlg = derSeq(derOid("1.2.840.10045.4.3.2"))
    val items = mutableListOf(
        derInt(1), // v2
        sigAlg,
        issuerCert.subjectX500Principal.encoded,
        derUtcTime(now.minusSeconds(60)),
        derUtcTime(now.plusSeconds(3600)),
    )
    if (revokedSerials.isNotEmpty()) {
        val entries = revokedSerials.map { serial ->
            derSeq(derTag(0x02, serial.toByteArray()), derUtcTime(now.minusSeconds(30)))
        }
        items.add(derSeq(*entries.toTypedArray()))
    }
    val tbs = derSeq(*items.toTypedArray())
    val signature = signLowSDer(issuerKey.private, tbs)
    val crlDer = derSeq(tbs, sigAlg, derTag(0x03, byteArrayOf(0) + signature))
    return CertificateFactory.getInstance("X.509").generateCRL(crlDer.inputStream()) as X509CRL
}

private fun derSeq(vararg items: ByteArray): ByteArray = derTag(0x30, concat(*items))
private fun derExplicit(tagNum: Int, inner: ByteArray): ByteArray = derTag(0xA0 or tagNum, inner)
private fun derContextExplicit(tagNum: Int, inner: ByteArray): ByteArray {
    if (tagNum < 31) return derTag(0xA0 or tagNum, inner)
    val stack = ArrayList<Int>()
    var v = tagNum
    stack.add(v and 0x7F)
    v = v ushr 7
    while (v > 0) {
        stack.add((v and 0x7F) or 0x80)
        v = v ushr 7
    }
    val tagBytes = ByteArray(1 + stack.size)
    tagBytes[0] = 0xBF.toByte()
    for (i in stack.indices) {
        tagBytes[1 + i] = stack[stack.size - 1 - i].toByte()
    }
    val len = inner.size
    val lenBytes = when {
        len < 128 -> byteArrayOf(len.toByte())
        len < 256 -> byteArrayOf(0x81.toByte(), len.toByte())
        else -> byteArrayOf(0x82.toByte(), (len shr 8).toByte(), len.toByte())
    }
    return tagBytes + lenBytes + inner
}
private fun derInt(value: Int): ByteArray = derTag(0x02, BigInteger.valueOf(value.toLong()).toByteArray())
private fun derBool(value: Boolean): ByteArray = derTag(0x01, byteArrayOf(if (value) 0xFF.toByte() else 0x00))
private fun derOctets(value: ByteArray): ByteArray = derTag(0x04, value)
private fun derUtcTime(instant: Instant): ByteArray =
    derTag(0x17, wscdUtcFormatter.format(instant).toByteArray(StandardCharsets.US_ASCII))

private fun derExtension(oid: String, value: ByteArray, critical: Boolean): ByteArray =
    if (critical) derSeq(derOid(oid), derBool(true), derOctets(value))
    else derSeq(derOid(oid), derOctets(value))

private fun derOid(oid: String): ByteArray {
    val parts = oid.split('.').map { it.toInt() }
    val out = ByteArrayOutputStream()
    out.write(parts[0] * 40 + parts[1])
    for (i in 2 until parts.size) {
        var v = parts[i]
        val stack = ArrayList<Int>()
        stack.add(v and 0x7F)
        v = v ushr 7
        while (v > 0) {
            stack.add((v and 0x7F) or 0x80)
            v = v ushr 7
        }
        for (j in stack.indices.reversed()) out.write(stack[j])
    }
    return derTag(0x06, out.toByteArray())
}

private fun derTag(tag: Int, content: ByteArray): ByteArray {
    val len = content.size
    val lenBytes = when {
        len < 128 -> byteArrayOf(len.toByte())
        len < 256 -> byteArrayOf(0x81.toByte(), len.toByte())
        else -> byteArrayOf(0x82.toByte(), (len shr 8).toByte(), len.toByte())
    }
    return byteArrayOf(tag.toByte()) + lenBytes + content
}

private fun concat(vararg arrays: ByteArray): ByteArray {
    val total = arrays.sumOf { it.size }
    val out = ByteArray(total)
    var pos = 0
    for (a in arrays) {
        a.copyInto(out, pos)
        pos += a.size
    }
    return out
}

private fun buildTestWebAuthnAttestation(keyPair: KeyPair, credentialId: String): ByteArray {
    val rpHash = Encoding.sha256("selfcare.bg-open-wallet.test".toByteArray(StandardCharsets.UTF_8))
    val cred = Encoding.decodeBase64Url(credentialId)
    val jwk = keyPair.public.toTestJwk()
    val cose = testCborMap(
        testCborInt(1) to testCborInt(2),
        testCborInt(3) to testCborInt(-7),
        testCborInt(-1) to testCborInt(1),
        testCborInt(-2) to testCborBytes(Encoding.decodeBase64Url(jwk.x)),
        testCborInt(-3) to testCborBytes(Encoding.decodeBase64Url(jwk.y)),
    )
    val authData = rpHash + byteArrayOf(0x45) + ByteBuffer.allocate(4).putInt(0).array() +
        ByteArray(16) + ByteBuffer.allocate(2).putShort(cred.size.toShort()).array() + cred + cose
    return testCborMap(
        testCborText("fmt") to testCborText("none"),
        testCborText("attStmt") to testCborMap(),
        testCborText("authData") to testCborBytes(authData),
    )
}

private fun testCborMap(vararg entries: Pair<ByteArray, ByteArray>): ByteArray =
    testCborHead(5, entries.size.toLong()) + entries.fold(ByteArray(0)) { acc, (k, v) -> acc + k + v }
private fun testCborText(v: String): ByteArray = v.toByteArray(StandardCharsets.UTF_8).let { testCborHead(3, it.size.toLong()) + it }
private fun testCborBytes(v: ByteArray): ByteArray = testCborHead(2, v.size.toLong()) + v
private fun testCborInt(v: Long): ByteArray = if (v >= 0) testCborHead(0, v) else testCborHead(1, -1 - v)
private fun testCborHead(major: Int, value: Long): ByteArray = when {
    value < 24 -> byteArrayOf(((major shl 5) or value.toInt()).toByte())
    value <= 0xff -> byteArrayOf(((major shl 5) or 24).toByte(), value.toByte())
    else -> byteArrayOf(((major shl 5) or 25).toByte(), (value shr 8).toByte(), value.toByte())
}
