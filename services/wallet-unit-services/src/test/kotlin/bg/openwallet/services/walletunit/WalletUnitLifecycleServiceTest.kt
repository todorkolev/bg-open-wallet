package bg.openwallet.services.walletunit

import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.time.Instant
import java.util.Date
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder

private fun generateEcP256KeyPair(): KeyPair =
    KeyPairGenerator.getInstance("EC").apply {
        initialize(ECGenParameterSpec("secp256r1"), SecureRandom())
    }.generateKeyPair()

private fun issueX509Cert(
    subjectDn: String,
    subjectKeyPair: KeyPair,
    issuerDn: String,
    issuerPrivateKey: PrivateKey,
    notBefore: Instant,
    notAfter: Instant,
    isCa: Boolean,
    pathLenConstraint: Int? = null,
): X509Certificate {
    val serial = BigInteger(64, SecureRandom()).abs().add(BigInteger.ONE)
    val builder = JcaX509v3CertificateBuilder(
        X500Name(issuerDn),
        serial,
        Date.from(notBefore),
        Date.from(notAfter),
        X500Name(subjectDn),
        subjectKeyPair.public,
    )
    val bc = when {
        !isCa -> BasicConstraints(false)
        pathLenConstraint != null -> BasicConstraints(pathLenConstraint)
        else -> BasicConstraints(true)
    }
    builder.addExtension(Extension.basicConstraints, true, bc)
    val usage = if (isCa) {
        KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign)
    } else {
        KeyUsage(KeyUsage.digitalSignature)
    }
    builder.addExtension(Extension.keyUsage, true, usage)
    val signer = JcaContentSignerBuilder("SHA256withECDSA").build(issuerPrivateKey)
    return JcaX509CertificateConverter().getCertificate(builder.build(signer))
}

private fun signEc(privateKey: PrivateKey, payload: ByteArray): ByteArray {
    val sig = Signature.getInstance("SHA256withECDSA")
    sig.initSign(privateKey)
    sig.update(payload)
    return sig.sign()
}

private inline fun <reified T : Throwable> assertThrows(description: String, block: () -> Unit) {
    val thrown = try {
        block()
        null
    } catch (t: Throwable) {
        t
    }
    check(thrown != null) { "Expected ${T::class.simpleName} for '$description', but nothing was thrown" }
    check(thrown is T) {
        "Expected ${T::class.simpleName} for '$description', got ${thrown::class.simpleName}: ${thrown.message}"
    }
}

private data class TestPki(
    val androidRootKp: KeyPair,
    val androidRootCert: X509Certificate,
    val androidInterKp: KeyPair,
    val androidInterCert: X509Certificate,
    val iosRootKp: KeyPair,
    val iosRootCert: X509Certificate,
    val rogueRootKp: KeyPair,
    val rogueRootCert: X509Certificate,
    val serviceKp: KeyPair,
    val baseNow: Instant,
)

private fun createTestPki(): TestPki {
    val baseNow = Instant.parse("2026-11-20T12:00:00Z")
    val notBefore = baseNow.minusSeconds(86400)
    val notAfter = baseNow.plusSeconds(86400 * 365)

    val androidRootKp = generateEcP256KeyPair()
    val androidRootCert = issueX509Cert(
        subjectDn = "CN=Android Hardware Attestation Root,O=Google Test",
        subjectKeyPair = androidRootKp,
        issuerDn = "CN=Android Hardware Attestation Root,O=Google Test",
        issuerPrivateKey = androidRootKp.private,
        notBefore = notBefore,
        notAfter = notAfter,
        isCa = true,
        pathLenConstraint = 1,
    )
    val androidInterKp = generateEcP256KeyPair()
    val androidInterCert = issueX509Cert(
        subjectDn = "CN=Android StrongBox Intermediate,O=Google Test",
        subjectKeyPair = androidInterKp,
        issuerDn = "CN=Android Hardware Attestation Root,O=Google Test",
        issuerPrivateKey = androidRootKp.private,
        notBefore = notBefore,
        notAfter = notAfter,
        isCa = true,
        pathLenConstraint = 0,
    )
    val iosRootKp = generateEcP256KeyPair()
    val iosRootCert = issueX509Cert(
        subjectDn = "CN=Apple App Attestation Root,O=Apple Test",
        subjectKeyPair = iosRootKp,
        issuerDn = "CN=Apple App Attestation Root,O=Apple Test",
        issuerPrivateKey = iosRootKp.private,
        notBefore = notBefore,
        notAfter = notAfter,
        isCa = true,
        pathLenConstraint = 1,
    )
    val rogueRootKp = generateEcP256KeyPair()
    val rogueRootCert = issueX509Cert(
        subjectDn = "CN=Rogue Untrusted Root,O=Attacker",
        subjectKeyPair = rogueRootKp,
        issuerDn = "CN=Rogue Untrusted Root,O=Attacker",
        issuerPrivateKey = rogueRootKp.private,
        notBefore = notBefore,
        notAfter = notAfter,
        isCa = true,
        pathLenConstraint = 1,
    )
    return TestPki(
        androidRootKp = androidRootKp,
        androidRootCert = androidRootCert,
        androidInterKp = androidInterKp,
        androidInterCert = androidInterCert,
        iosRootKp = iosRootKp,
        iosRootCert = iosRootCert,
        rogueRootKp = rogueRootKp,
        rogueRootCert = rogueRootCert,
        serviceKp = generateEcP256KeyPair(),
        baseNow = baseNow,
    )
}

private fun newService(pki: TestPki): WalletUnitLifecycleService =
    WalletUnitLifecycleService(
        pinnedPlatformRoots = mapOf(
            WalletPlatform.ANDROID_STRONGBOX to setOf(pki.androidRootCert),
            WalletPlatform.IOS_SECURE_ENCLAVE to setOf(pki.iosRootCert),
        ),
        serviceSigningKeyPair = pki.serviceKp,
        initialStatusListIndex = 100,
    )

private fun issueAndroidDeviceChain(pki: TestPki, leafKp: KeyPair): List<X509Certificate> {
    val leaf = issueX509Cert(
        subjectDn = "CN=Android StrongBox Device Leaf,O=BGOW Device",
        subjectKeyPair = leafKp,
        issuerDn = "CN=Android StrongBox Intermediate,O=Google Test",
        issuerPrivateKey = pki.androidInterKp.private,
        notBefore = pki.baseNow.minusSeconds(3600),
        notAfter = pki.baseNow.plusSeconds(86400 * 30),
        isCa = false,
    )
    return listOf(leaf, pki.androidInterCert, pki.androidRootCert)
}

private fun testFullLifecyclePositiveFlow(pki: TestPki) {
    val service = newService(pki)
    val t0 = pki.baseNow
    val wuaKey1 = generateEcP256KeyPair()
    val deviceChain = issueAndroidDeviceChain(pki, wuaKey1)

    // 1. Register -> transitions through REGISTERED to ACTIVE.
    val registered = service.registerWalletUnit(
        deviceAttestationCertChain = deviceChain,
        platform = WalletPlatform.ANDROID_STRONGBOX,
        walletVersion = "1.4.0",
        initialKeyPublicDer = wuaKey1.public.encoded,
        now = t0,
    )
    check(registered.walletUnitId.startsWith("wua-")) { "Expected wua- prefix, got ${registered.walletUnitId}" }
    check(registered.state == WalletUnitState.ACTIVE) { "Expected ACTIVE after registration, got ${registered.state}" }
    check(registered.statusListIndex == 100) { "Expected statusListIndex 100, got ${registered.statusListIndex}" }
    check(registered.activeKey.publicKeyDer.contentEquals(wuaKey1.public.encoded)) { "Initial key mismatch" }
    check(registered.retiredKeys.isEmpty()) { "Expected no retired keys initially" }

    val initialAudit = service.getAuditLog(registered.walletUnitId)
    check(initialAudit.map { it.toState } == listOf(WalletUnitState.REGISTERED, WalletUnitState.ACTIVE)) {
        "Audit trail must capture REGISTERED -> ACTIVE: $initialAudit"
    }

    // 2. Rotate key with valid PoP from key1.
    val t1 = t0.plusSeconds(60)
    val wuaKey2 = generateEcP256KeyPair()
    val popPayload = WalletUnitLifecycleService.buildKeyRotationPopPayload(
        walletUnitId = registered.walletUnitId,
        oldKeySha256Hex = registered.activeKey.publicKeySha256Hex,
        newKeyPublicDer = wuaKey2.public.encoded,
    )
    val popSig = signEc(wuaKey1.private, popPayload)
    val rotated = service.rotateUnitKey(
        walletUnitId = registered.walletUnitId,
        newKeyPublicDer = wuaKey2.public.encoded,
        proofOfPossessionByOldKey = popSig,
        now = t1,
    )
    check(rotated.activeKey.publicKeyDer.contentEquals(wuaKey2.public.encoded)) { "Rotated key not promoted" }
    check(rotated.retiredKeys.size == 1) { "Expected 1 retired key, got ${rotated.retiredKeys.size}" }
    check(rotated.retiredKeys.first().publicKeyDer.contentEquals(wuaKey1.public.encoded)) { "Retired key mismatch" }
    check(rotated.retiredKeys.first().retiredAt == t1) { "Retired timestamp mismatch" }

    // 3. Suspend wallet unit.
    val t2 = t1.plusSeconds(60)
    val suspended = service.suspendWalletUnit(
        walletUnitId = registered.walletUnitId,
        reason = "User reported temporary device misplacement",
        actorId = "operator-sofia-01",
        now = t2,
    )
    check(suspended.state == WalletUnitState.SUSPENDED) { "Expected SUSPENDED, got ${suspended.state}" }

    // Key rotation must be blocked while suspended.
    val wuaKeyBlocked = generateEcP256KeyPair()
    val blockedPop = signEc(
        wuaKey2.private,
        WalletUnitLifecycleService.buildKeyRotationPopPayload(
            registered.walletUnitId,
            suspended.activeKey.publicKeySha256Hex,
            wuaKeyBlocked.public.encoded,
        ),
    )
    assertThrows<InvalidStateTransitionException>("rotate key while SUSPENDED") {
        service.rotateUnitKey(registered.walletUnitId, wuaKeyBlocked.public.encoded, blockedPop, t2.plusSeconds(5))
    }

    // 4. Reinstate suspended unit back to ACTIVE.
    val t3 = t2.plusSeconds(120)
    val reinstated = service.reinstateWalletUnit(
        walletUnitId = registered.walletUnitId,
        actorId = "operator-sofia-01",
        now = t3,
    )
    check(reinstated.state == WalletUnitState.ACTIVE) { "Expected ACTIVE after reinstate, got ${reinstated.state}" }

    // 5. Revoke and request remote wipe.
    val t4 = t3.plusSeconds(120)
    val revocationResult = service.revokeAndRequestRemoteWipe(
        walletUnitId = registered.walletUnitId,
        reason = "Confirmed device theft",
        actorId = "incident-responder-07",
        now = t4,
    )
    check(revocationResult.record.state == WalletUnitState.REVOKED) { "Expected REVOKED" }
    check(revocationResult.statusListInstruction.statusListIndex == 100) { "Status list index mismatch" }
    check(revocationResult.statusListInstruction.revoked) { "Expected revoked=true instruction" }
    check(service.verifyWipeDirectiveSignature(revocationResult.wipeDirective)) {
        "Service signature on RemoteWipeDirective must verify"
    }

    // 6. Confirm remote wipe with hardware-key signed receipt -> terminally WIPED.
    val t5 = t4.plusSeconds(30)
    val receiptPayload = WalletUnitLifecycleService.buildWipeReceiptPayload(
        walletUnitId = registered.walletUnitId,
        directiveId = revocationResult.wipeDirective.directiveId,
        nonceHex = revocationResult.wipeDirective.nonceHex,
    )
    val receiptSig = signEc(wuaKey2.private, receiptPayload)
    val wiped = service.confirmRemoteWipe(
        walletUnitId = registered.walletUnitId,
        wipeReceiptSignature = receiptSig,
        now = t5,
    )
    check(wiped.state == WalletUnitState.WIPED) { "Expected WIPED, got ${wiped.state}" }
    check(wiped.wipedAt == t5) { "Expected wipedAt == t5" }
    check(wiped.pendingWipeDirective == null) { "Pending wipe directive should be cleared after wipe confirmation" }

    val fullAuditStates = service.getAuditLog(registered.walletUnitId).map { it.toState }
    check(
        fullAuditStates == listOf(
            WalletUnitState.REGISTERED,
            WalletUnitState.ACTIVE,
            WalletUnitState.ACTIVE,
            WalletUnitState.SUSPENDED,
            WalletUnitState.ACTIVE,
            WalletUnitState.REVOKED,
            WalletUnitState.WIPED,
        ),
    ) { "Unexpected full audit state sequence: $fullAuditStates" }
}

private fun testNegativeUntrustedAttestationAndDoubleRegistration(pki: TestPki) {
    val service = newService(pki)
    val t0 = pki.baseNow

    // Untrusted rogue root chain rejected.
    val rogueLeafKp = generateEcP256KeyPair()
    val rogueLeafCert = issueX509Cert(
        subjectDn = "CN=Rogue Leaf,O=Attacker",
        subjectKeyPair = rogueLeafKp,
        issuerDn = "CN=Rogue Untrusted Root,O=Attacker",
        issuerPrivateKey = pki.rogueRootKp.private,
        notBefore = t0.minusSeconds(3600),
        notAfter = t0.plusSeconds(3600),
        isCa = false,
    )
    assertThrows<UntrustedAttestationException>("untrusted rogue root chain") {
        service.registerWalletUnit(
            deviceAttestationCertChain = listOf(rogueLeafCert, pki.rogueRootCert),
            platform = WalletPlatform.ANDROID_STRONGBOX,
            walletVersion = "1.4.0",
            initialKeyPublicDer = rogueLeafKp.public.encoded,
            now = t0,
        )
    }

    // Cross-platform root mismatch (iOS cert chain presented as ANDROID_STRONGBOX) rejected.
    val iosLeafKp = generateEcP256KeyPair()
    val iosLeafCert = issueX509Cert(
        subjectDn = "CN=iOS Secure Enclave Leaf,O=Apple Test",
        subjectKeyPair = iosLeafKp,
        issuerDn = "CN=Apple App Attestation Root,O=Apple Test",
        issuerPrivateKey = pki.iosRootKp.private,
        notBefore = t0.minusSeconds(3600),
        notAfter = t0.plusSeconds(3600),
        isCa = false,
    )
    assertThrows<UntrustedAttestationException>("iOS cert presented for Android platform") {
        service.registerWalletUnit(
            deviceAttestationCertChain = listOf(iosLeafCert),
            platform = WalletPlatform.ANDROID_STRONGBOX,
            walletVersion = "1.4.0",
            initialKeyPublicDer = iosLeafKp.public.encoded,
            now = t0,
        )
    }

    // Expired leaf certificate rejected.
    val expiredKp = generateEcP256KeyPair()
    val expiredLeaf = issueX509Cert(
        subjectDn = "CN=Expired Leaf,O=BGOW Device",
        subjectKeyPair = expiredKp,
        issuerDn = "CN=Android StrongBox Intermediate,O=Google Test",
        issuerPrivateKey = pki.androidInterKp.private,
        notBefore = t0.minusSeconds(7200),
        notAfter = t0.minusSeconds(60),
        isCa = false,
    )
    assertThrows<UntrustedAttestationException>("expired attestation leaf certificate") {
        service.registerWalletUnit(
            deviceAttestationCertChain = listOf(expiredLeaf, pki.androidInterCert),
            platform = WalletPlatform.ANDROID_STRONGBOX,
            walletVersion = "1.4.0",
            initialKeyPublicDer = expiredKp.public.encoded,
            now = t0,
        )
    }

    // Valid iOS registration succeeds, then double-registration of the same key is rejected.
    val iosUnit = service.registerWalletUnit(
        deviceAttestationCertChain = listOf(iosLeafCert),
        platform = WalletPlatform.IOS_SECURE_ENCLAVE,
        walletVersion = "1.4.0",
        initialKeyPublicDer = iosLeafKp.public.encoded,
        now = t0,
    )
    check(iosUnit.statusListIndex == 100) { "Expected first valid registration to get statusListIndex 100" }

    val secondChain = issueAndroidDeviceChain(pki, generateEcP256KeyPair())
    assertThrows<KeyReuseException>("double-registration of same initial key") {
        service.registerWalletUnit(
            deviceAttestationCertChain = secondChain,
            platform = WalletPlatform.ANDROID_STRONGBOX,
            walletVersion = "1.4.0",
            initialKeyPublicDer = iosLeafKp.public.encoded,
            now = t0.plusSeconds(5),
        )
    }
}

private fun testNegativeKeyRotationPopAndRetiredKeyReuseAndTerminalStates(pki: TestPki) {
    val service = newService(pki)
    val t0 = pki.baseNow
    val key1 = generateEcP256KeyPair()
    val key2 = generateEcP256KeyPair()
    val wrongSignerKey = generateEcP256KeyPair()
    val chain = issueAndroidDeviceChain(pki, key1)

    val unit = service.registerWalletUnit(
        deviceAttestationCertChain = chain,
        platform = WalletPlatform.ANDROID_STRONGBOX,
        walletVersion = "1.4.0",
        initialKeyPublicDer = key1.public.encoded,
        now = t0,
    )

    // Key rotation with wrong PoP signer rejected.
    val popPayload = WalletUnitLifecycleService.buildKeyRotationPopPayload(
        walletUnitId = unit.walletUnitId,
        oldKeySha256Hex = unit.activeKey.publicKeySha256Hex,
        newKeyPublicDer = key2.public.encoded,
    )
    val wrongPopSig = signEc(wrongSignerKey.private, popPayload)
    assertThrows<InvalidProofOfPossessionException>("key rotation with wrong PoP key") {
        service.rotateUnitKey(unit.walletUnitId, key2.public.encoded, wrongPopSig, t0.plusSeconds(10))
    }

    // Legitimate rotation key1 -> key2 succeeds.
    val validPopSig = signEc(key1.private, popPayload)
    val rotated = service.rotateUnitKey(unit.walletUnitId, key2.public.encoded, validPopSig, t0.plusSeconds(20))

    // Attempt to reuse retired key1 in a subsequent rotation is rejected.
    val reusePayload = WalletUnitLifecycleService.buildKeyRotationPopPayload(
        walletUnitId = unit.walletUnitId,
        oldKeySha256Hex = rotated.activeKey.publicKeySha256Hex,
        newKeyPublicDer = key1.public.encoded,
    )
    val reusePopSig = signEc(key2.private, reusePayload)
    assertThrows<KeyReuseException>("reuse of retired key1") {
        service.rotateUnitKey(unit.walletUnitId, key1.public.encoded, reusePopSig, t0.plusSeconds(30))
    }

    // Revoke unit, verify reinstatement of REVOKED unit is refused.
    val revResult = service.revokeAndRequestRemoteWipe(
        walletUnitId = unit.walletUnitId,
        reason = "Compromised device",
        actorId = "sec-ops-02",
        now = t0.plusSeconds(40),
    )
    assertThrows<InvalidStateTransitionException>("reinstate REVOKED unit") {
        service.reinstateWalletUnit(unit.walletUnitId, "sec-ops-02", t0.plusSeconds(45))
    }

    // Wrong signature on remote wipe confirmation is rejected.
    val receiptPayload = WalletUnitLifecycleService.buildWipeReceiptPayload(
        walletUnitId = unit.walletUnitId,
        directiveId = revResult.wipeDirective.directiveId,
        nonceHex = revResult.wipeDirective.nonceHex,
    )
    val forgedReceipt = signEc(key1.private, receiptPayload) // Retired key1 must NOT be accepted!
    assertThrows<InvalidProofOfPossessionException>("wipe receipt signed by retired key1") {
        service.confirmRemoteWipe(unit.walletUnitId, forgedReceipt, t0.plusSeconds(50))
    }

    // Confirm wipe with active key2 -> WIPED, then verify reinstate & re-revoke are refused.
    val validReceipt = signEc(key2.private, receiptPayload)
    service.confirmRemoteWipe(unit.walletUnitId, validReceipt, t0.plusSeconds(55))

    assertThrows<InvalidStateTransitionException>("reinstate WIPED unit") {
        service.reinstateWalletUnit(unit.walletUnitId, "sec-ops-02", t0.plusSeconds(60))
    }
    assertThrows<InvalidStateTransitionException>("revoke already WIPED unit") {
        service.revokeAndRequestRemoteWipe(unit.walletUnitId, "duplicate", "sec-ops-02", t0.plusSeconds(65))
    }
}

fun main() {
    val pki = createTestPki()
    testFullLifecyclePositiveFlow(pki)
    testNegativeUntrustedAttestationAndDoubleRegistration(pki)
    testNegativeKeyRotationPopAndRetiredKeyReuseAndTerminalStates(pki)
    println("WalletUnitLifecycleServiceTest: ALL PASSED")
}
