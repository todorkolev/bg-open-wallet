package bg.openwallet.services.walletunit

import org.bouncycastle.asn1.ASN1Boolean
import org.bouncycastle.asn1.ASN1EncodableVector
import org.bouncycastle.asn1.ASN1Enumerated
import org.bouncycastle.asn1.ASN1InputStream
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.DERSet
import org.bouncycastle.asn1.DERTaggedObject
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.time.Instant
import java.util.Date

private val testRandom = SecureRandom()

private fun generateEcP256KeyPair(): KeyPair =
    KeyPairGenerator.getInstance("EC").apply {
        initialize(ECGenParameterSpec("secp256r1"), testRandom)
    }.generateKeyPair()

private const val TEST_WALLET_PACKAGE = "bg.openwallet.wallet"
private val TEST_WALLET_SIGNING_DIGEST = ByteArray(32) { (it + 0x21).toByte() }

private fun buildAndroidAppIdOctets(
    packageName: String = TEST_WALLET_PACKAGE,
    signingDigest: ByteArray = TEST_WALLET_SIGNING_DIGEST,
): ByteArray {
    val pkgInfo = DERSequence(
        ASN1EncodableVector().apply {
            add(DEROctetString(packageName.toByteArray(Charsets.UTF_8)))
            add(ASN1Integer(10400))
        },
    )
    return DERSequence(
        ASN1EncodableVector().apply {
            add(DERSet(pkgInfo))
            add(DERSet(DEROctetString(signingDigest)))
        },
    ).encoded
}

private fun buildAndroidKeyDescription(
    challenge: ByteArray,
    attestationSecurityLevel: Int,
    keymasterSecurityLevel: Int = attestationSecurityLevel,
    origin: Int = WalletUnitLifecycleService.ANDROID_KM_ORIGIN_GENERATED,
    purposes: List<Int> = listOf(WalletUnitLifecycleService.ANDROID_KM_PURPOSE_SIGN),
    deviceLocked: Boolean = true,
    verifiedBootState: Int = WalletUnitLifecycleService.ANDROID_VERIFIED_BOOT_VERIFIED,
    packageName: String? = TEST_WALLET_PACKAGE,
    signingDigest: ByteArray = TEST_WALLET_SIGNING_DIGEST,
): DERSequence {
    val softwareVec = ASN1EncodableVector()
    if (packageName != null) {
        softwareVec.add(
            DERTaggedObject(
                true,
                WalletUnitLifecycleService.ANDROID_TAG_ATTESTATION_APPLICATION_ID,
                DEROctetString(buildAndroidAppIdOctets(packageName, signingDigest)),
            ),
        )
    }
    val purposeVec = ASN1EncodableVector().apply { purposes.forEach { add(ASN1Integer(it.toLong())) } }
    val rootOfTrust = DERSequence(
        ASN1EncodableVector().apply {
            add(DEROctetString(ByteArray(32) { 0xAA.toByte() })) // verifiedBootKey
            add(ASN1Boolean.getInstance(deviceLocked))
            add(ASN1Enumerated(verifiedBootState))
            add(DEROctetString(ByteArray(32) { 0xBB.toByte() })) // verifiedBootHash
        },
    )
    val teeVec = ASN1EncodableVector().apply {
        add(DERTaggedObject(true, WalletUnitLifecycleService.ANDROID_TAG_PURPOSE, DERSet(purposeVec)))
        add(DERTaggedObject(true, WalletUnitLifecycleService.ANDROID_TAG_ORIGIN, ASN1Integer(origin.toLong())))
        add(DERTaggedObject(true, WalletUnitLifecycleService.ANDROID_TAG_ROOT_OF_TRUST, rootOfTrust))
    }
    val v = ASN1EncodableVector()
    v.add(ASN1Integer(4)) // attestationVersion
    v.add(ASN1Enumerated(attestationSecurityLevel))
    v.add(ASN1Integer(41)) // keymasterVersion
    v.add(ASN1Enumerated(keymasterSecurityLevel))
    v.add(DEROctetString(challenge))
    v.add(DEROctetString(ByteArray(0))) // uniqueId
    v.add(DERSequence(softwareVec)) // softwareEnforced
    v.add(DERSequence(teeVec)) // teeEnforced
    return DERSequence(v)
}

private fun buildAppleAppAttestExtension(challenge: ByteArray): DERSequence {
    val nonce = WalletUnitLifecycleService.expectedAppleAttestNonce(challenge)
    return DERSequence(DERTaggedObject(true, 1, DEROctetString(nonce)))
}

private fun issueX509Cert(
    subjectDn: String,
    subjectKeyPair: KeyPair,
    issuerDn: String,
    issuerPrivateKey: PrivateKey,
    notBefore: Instant,
    notAfter: Instant,
    isCa: Boolean,
    pathLenConstraint: Int? = null,
    keyUsageBits: Int? = null,
    extraExtensions: List<Pair<String, ByteArray>> = emptyList(),
): X509Certificate {
    val serial = BigInteger(64, testRandom).abs().add(BigInteger.ONE)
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
    val usage = keyUsageBits ?: if (isCa) {
        KeyUsage.keyCertSign or KeyUsage.cRLSign
    } else {
        KeyUsage.digitalSignature
    }
    builder.addExtension(Extension.keyUsage, true, KeyUsage(usage))
    extraExtensions.forEach { (oid, derValue) ->
        builder.addExtension(ASN1ObjectIdentifier(oid), false, derValue)
    }
    val signer = JcaContentSignerBuilder("SHA256withECDSA").build(issuerPrivateKey)
    return JcaX509CertificateConverter().getCertificate(builder.build(signer))
}

private fun signEcLowS(keyPair: KeyPair, payload: ByteArray): ByteArray =
    WalletUnitLifecycleService.signLowSEcdsa(keyPair.private, keyPair.public, payload)

private fun toHighSDer(lowSDer: ByteArray, publicKey: PublicKey): ByteArray {
    val ecKey = publicKey as ECPublicKey
    val order = ecKey.params.order
    val seq = ASN1InputStream(lowSDer).readObject() as ASN1Sequence
    val r = (seq.getObjectAt(0) as ASN1Integer).value
    val s = (seq.getObjectAt(1) as ASN1Integer).value
    val highS = order.subtract(s)
    val vec = ASN1EncodableVector().apply {
        add(ASN1Integer(r))
        add(ASN1Integer(highS))
    }
    return DERSequence(vec).encoded
}

private fun randomNonceHex(): String {
    val bytes = ByteArray(32).also { testRandom.nextBytes(it) }
    return WalletUnitLifecycleService.bytesToHex(bytes)
}

private fun makeActorAuth(
    actorId: String,
    actorKp: KeyPair,
    role: LifecycleOperatorRole,
    action: String,
    walletUnitId: String,
    reason: String,
    issuedAt: Instant,
    nonceHex: String = randomNonceHex(),
): ActorAuthorization {
    val payload = WalletUnitLifecycleService.buildActorAuthorizationPayload(
        action = action,
        walletUnitId = walletUnitId,
        actorId = actorId,
        role = role,
        reason = reason,
        nonceHex = nonceHex,
        issuedAt = issuedAt,
    )
    return ActorAuthorization(
        actorId = actorId,
        role = role,
        nonceHex = nonceHex,
        issuedAt = issuedAt,
        signature = signEcLowS(actorKp, payload),
    )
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
    val operatorKp: KeyPair,
    val responderKp: KeyPair,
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
        operatorKp = generateEcP256KeyPair(),
        responderKp = generateEcP256KeyPair(),
        baseNow = baseNow,
    )
}

private fun newService(
    pki: TestPki,
    statusListCapacity: Int = 1024,
    maxSeenActorNonces: Int = 16_384,
    allowedAndroidPackageNames: Set<String> = setOf(TEST_WALLET_PACKAGE),
    allowedAndroidSigningCertDigestsSha256: Set<ByteArray> = setOf(TEST_WALLET_SIGNING_DIGEST),
    revokedAttestationSerials: Set<BigInteger> = emptySet(),
): WalletUnitLifecycleService =
    WalletUnitLifecycleService(
        pinnedPlatformRoots = mapOf(
            WalletPlatform.ANDROID_STRONGBOX to setOf(pki.androidRootCert),
            WalletPlatform.ANDROID_TEE to setOf(pki.androidRootCert),
            WalletPlatform.IOS_SECURE_ENCLAVE to setOf(pki.iosRootCert),
        ),
        serviceSigningKeyPair = pki.serviceKp,
        authorizedActors = mapOf(
            "operator-sofia-01" to AuthorizedActor(
                "operator-sofia-01",
                pki.operatorKp.public,
                setOf(LifecycleOperatorRole.OPERATOR),
            ),
            "incident-responder-07" to AuthorizedActor(
                "incident-responder-07",
                pki.responderKp.public,
                setOf(LifecycleOperatorRole.INCIDENT_RESPONDER),
            ),
        ),
        statusListCapacity = statusListCapacity,
        maxSeenActorNonces = maxSeenActorNonces,
        allowedAndroidPackageNames = allowedAndroidPackageNames,
        allowedAndroidSigningCertDigestsSha256 = allowedAndroidSigningCertDigestsSha256,
        revokedAttestationSerials = revokedAttestationSerials,
    )

private fun issueAndroidDeviceChain(
    pki: TestPki,
    leafKp: KeyPair,
    challenge: ByteArray,
    securityLevel: Int = WalletUnitLifecycleService.ANDROID_SECURITY_LEVEL_STRONGBOX,
    includeExtension: Boolean = true,
    keyUsageBits: Int? = null,
    isCa: Boolean = false,
    origin: Int = WalletUnitLifecycleService.ANDROID_KM_ORIGIN_GENERATED,
    purposes: List<Int> = listOf(WalletUnitLifecycleService.ANDROID_KM_PURPOSE_SIGN),
    deviceLocked: Boolean = true,
    verifiedBootState: Int = WalletUnitLifecycleService.ANDROID_VERIFIED_BOOT_VERIFIED,
    packageName: String? = TEST_WALLET_PACKAGE,
    signingDigest: ByteArray = TEST_WALLET_SIGNING_DIGEST,
    trailingExtensionBytes: ByteArray = ByteArray(0),
): List<X509Certificate> {
    val exts = if (includeExtension) {
        val der = buildAndroidKeyDescription(
            challenge = challenge,
            attestationSecurityLevel = securityLevel,
            origin = origin,
            purposes = purposes,
            deviceLocked = deviceLocked,
            verifiedBootState = verifiedBootState,
            packageName = packageName,
            signingDigest = signingDigest,
        ).encoded + trailingExtensionBytes
        listOf(WalletUnitLifecycleService.ANDROID_KEY_ATTESTATION_OID to der)
    } else emptyList()
    val leaf = issueX509Cert(
        subjectDn = "CN=Android Device Leaf,O=BGOW Device",
        subjectKeyPair = leafKp,
        issuerDn = "CN=Android StrongBox Intermediate,O=Google Test",
        issuerPrivateKey = pki.androidInterKp.private,
        notBefore = pki.baseNow.minusSeconds(3600),
        notAfter = pki.baseNow.plusSeconds(86400 * 30),
        isCa = isCa,
        keyUsageBits = keyUsageBits,
        extraExtensions = exts,
    )
    return listOf(leaf, pki.androidInterCert, pki.androidRootCert)
}

private fun issueIosDeviceChain(
    pki: TestPki,
    leafKp: KeyPair,
    challenge: ByteArray,
    includeExtension: Boolean = true,
): List<X509Certificate> {
    val exts = if (includeExtension) {
        listOf(
            WalletUnitLifecycleService.APPLE_APP_ATTEST_OID to
                buildAppleAppAttestExtension(challenge).encoded,
        )
    } else emptyList()
    val leaf = issueX509Cert(
        subjectDn = "CN=iOS Secure Enclave Leaf,O=Apple Test",
        subjectKeyPair = leafKp,
        issuerDn = "CN=Apple App Attestation Root,O=Apple Test",
        issuerPrivateKey = pki.iosRootKp.private,
        notBefore = pki.baseNow.minusSeconds(3600),
        notAfter = pki.baseNow.plusSeconds(86400 * 30),
        isCa = false,
        extraExtensions = exts,
    )
    return listOf(leaf)
}

private fun registerValidAndroidUnit(
    service: WalletUnitLifecycleService,
    pki: TestPki,
    keyPair: KeyPair,
    now: Instant,
    platform: WalletPlatform = WalletPlatform.ANDROID_STRONGBOX,
    walletVersion: String = "1.4.0",
): WalletUnitRecord {
    val regChallenge = service.issueRegistrationChallenge(now)
    val secLevel = if (platform == WalletPlatform.ANDROID_STRONGBOX) {
        WalletUnitLifecycleService.ANDROID_SECURITY_LEVEL_STRONGBOX
    } else {
        WalletUnitLifecycleService.ANDROID_SECURITY_LEVEL_TEE
    }
    val chain = issueAndroidDeviceChain(pki, keyPair, regChallenge.challenge, secLevel)
    val pop = signEcLowS(
        keyPair,
        WalletUnitLifecycleService.buildRegistrationPopPayload(
            challengeId = regChallenge.challengeId,
            challengeHex = regChallenge.challengeHex,
            platform = platform,
            walletVersion = walletVersion,
            initialKeyPublicDer = keyPair.public.encoded,
        ),
    )
    return service.registerWalletUnit(
        challengeId = regChallenge.challengeId,
        deviceAttestationCertChain = chain,
        platform = platform,
        walletVersion = walletVersion,
        initialKeyPublicDer = keyPair.public.encoded,
        proofOfPossession = pop,
        now = now,
    )
}

private fun testFullLifecyclePositiveFlow(pki: TestPki) {
    val service = newService(pki)
    val t0 = pki.baseNow
    val wuaKey1 = generateEcP256KeyPair()

    // 1. Register -> transitions through REGISTERED to ACTIVE with randomized status index.
    val registered = registerValidAndroidUnit(service, pki, wuaKey1, t0)
    check(registered.walletUnitId.startsWith("wua-")) { "Expected wua- prefix, got ${registered.walletUnitId}" }
    check(registered.state == WalletUnitState.ACTIVE) { "Expected ACTIVE after registration, got ${registered.state}" }
    check(registered.statusListIndex in 0 until 1024) { "Status index out of bounds: ${registered.statusListIndex}" }
    check(registered.activeKey.publicKeyDer.contentEquals(wuaKey1.public.encoded)) { "Initial key mismatch" }
    check(registered.retiredKeys.isEmpty()) { "Expected no retired keys initially" }

    // Defensive copy verification: mutating returned ByteArray must not mutate internal record.
    val leakedBytes = registered.activeKey.publicKeyDer
    leakedBytes.fill(0)
    check(service.getWalletUnit(registered.walletUnitId).activeKey.publicKeyDer.contentEquals(wuaKey1.public.encoded)) {
        "Internal publicKeyDer was mutated through returned copy"
    }

    val initialAudit = service.getAuditLog(registered.walletUnitId)
    check(initialAudit.map { it.toState } == listOf(WalletUnitState.REGISTERED, WalletUnitState.ACTIVE)) {
        "Audit trail must capture REGISTERED -> ACTIVE: $initialAudit"
    }

    // 2. Rotate key with server-issued rotation challenge, old-key PoP, new-key PoP, and fresh attestation chain.
    val t1 = t0.plusSeconds(60)
    val rotChallenge = service.issueKeyRotationChallenge(registered.walletUnitId, t1)
    val wuaKey2 = generateEcP256KeyPair()
    val rotChain = issueAndroidDeviceChain(pki, wuaKey2, rotChallenge.challenge)
    val popPayload = WalletUnitLifecycleService.buildKeyRotationPopPayload(
        walletUnitId = registered.walletUnitId,
        challengeId = rotChallenge.challengeId,
        challengeHex = rotChallenge.challengeHex,
        oldKeySha256Hex = registered.activeKey.publicKeySha256Hex,
        newKeyPublicDer = wuaKey2.public.encoded,
    )
    val rotated = service.rotateUnitKey(
        walletUnitId = registered.walletUnitId,
        challengeId = rotChallenge.challengeId,
        newKeyPublicDer = wuaKey2.public.encoded,
        newKeyAttestationCertChain = rotChain,
        proofOfPossessionByOldKey = signEcLowS(wuaKey1, popPayload),
        proofOfPossessionByNewKey = signEcLowS(wuaKey2, popPayload),
        now = t1,
    )
    check(rotated.activeKey.publicKeyDer.contentEquals(wuaKey2.public.encoded)) { "Rotated key not promoted" }
    check(rotated.retiredKeys.size == 1) { "Expected 1 retired key, got ${rotated.retiredKeys.size}" }
    check(rotated.retiredKeys.first().publicKeyDer.contentEquals(wuaKey1.public.encoded)) { "Retired key mismatch" }
    check(rotated.retiredKeys.first().retiredAt == t1) { "Retired timestamp mismatch" }

    // 3. Suspend wallet unit with authenticated operator -> emits SUSPENDED status-list instruction.
    val t2 = t1.plusSeconds(60)
    val suspendReason = "User reported temporary device misplacement"
    val suspendAuth = makeActorAuth(
        "operator-sofia-01", pki.operatorKp, LifecycleOperatorRole.OPERATOR,
        "SUSPEND_WALLET_UNIT", registered.walletUnitId, suspendReason, t2,
    )
    val suspendResult = service.suspendWalletUnit(registered.walletUnitId, suspendReason, suspendAuth, t2)
    check(suspendResult.record.state == WalletUnitState.SUSPENDED)
    check(suspendResult.statusListInstruction.statusListIndex == registered.statusListIndex)
    check(suspendResult.statusListInstruction.revoked)
    check(suspendResult.statusListInstruction.targetState == StatusListEntryState.SUSPENDED)

    // Issuing a key rotation challenge while SUSPENDED must be blocked.
    assertThrows<InvalidStateTransitionException>("issue rotation challenge while SUSPENDED") {
        service.issueKeyRotationChallenge(registered.walletUnitId, t2.plusSeconds(5))
    }

    // 4. Reinstate suspended unit back to ACTIVE with authenticated operator -> emits VALID status-list instruction.
    val t3 = t2.plusSeconds(120)
    val reinstateAuth = makeActorAuth(
        "operator-sofia-01", pki.operatorKp, LifecycleOperatorRole.OPERATOR,
        "REINSTATE_WALLET_UNIT", registered.walletUnitId, "Reinstated from suspension", t3,
    )
    val reinstateResult = service.reinstateWalletUnit(registered.walletUnitId, reinstateAuth, t3)
    check(reinstateResult.record.state == WalletUnitState.ACTIVE)
    check(!reinstateResult.statusListInstruction.revoked)
    check(reinstateResult.statusListInstruction.targetState == StatusListEntryState.VALID)
    check(reinstateResult.statusListInstruction.statusListIndex == registered.statusListIndex)

    // 5. Revoke and request remote wipe with incident responder (including pipe chars in reason to prove no delimiter collision).
    val t4 = t3.plusSeconds(120)
    val revokeReason = "Confirmed device theft|case=BG-2026|severity=HIGH"
    val revokeAuth = makeActorAuth(
        "incident-responder-07", pki.responderKp, LifecycleOperatorRole.INCIDENT_RESPONDER,
        "REVOKE_AND_REQUEST_REMOTE_WIPE", registered.walletUnitId, revokeReason, t4,
    )
    val revocationResult = service.revokeAndRequestRemoteWipe(registered.walletUnitId, revokeReason, revokeAuth, t4)
    check(revocationResult.record.state == WalletUnitState.REVOKED)
    check(revocationResult.statusListInstruction.statusListIndex == registered.statusListIndex)
    check(revocationResult.statusListInstruction.revoked)
    check(revocationResult.statusListInstruction.targetState == StatusListEntryState.REVOKED)
    check(service.verifyWipeDirectiveSignature(revocationResult.wipeDirective)) {
        "Service signature on RemoteWipeDirective must verify"
    }

    // Defensive copy on RemoteWipeDirective
    val leakedSig = revocationResult.wipeDirective.serviceSignature
    leakedSig.fill(0)
    check(service.verifyWipeDirectiveSignature(revocationResult.wipeDirective)) {
        "RemoteWipeDirective signature was mutated externally"
    }

    // Delimiter collision / field tampering in RemoteWipeDirective must fail verification
    val tamperedDirective = revocationResult.wipeDirective.copy(reason = "Confirmed device theft")
    check(!service.verifyWipeDirectiveSignature(tamperedDirective)) {
        "Tampered directive reason must fail signature verification"
    }
    val badFormatDirective = revocationResult.wipeDirective.copy(nonceHex = "not-64-hex")
    check(!service.verifyWipeDirectiveSignature(badFormatDirective)) {
        "Malformed nonceHex directive must fail verification"
    }

    // 6. Confirm remote wipe with hardware-key signed receipt -> terminally WIPED.
    val t5 = t4.plusSeconds(30)
    val receiptPayload = WalletUnitLifecycleService.buildWipeReceiptPayload(
        walletUnitId = registered.walletUnitId,
        directiveId = revocationResult.wipeDirective.directiveId,
        nonceHex = revocationResult.wipeDirective.nonceHex,
    )
    val wiped = service.confirmRemoteWipe(
        walletUnitId = registered.walletUnitId,
        wipeReceiptSignature = signEcLowS(wuaKey2, receiptPayload),
        now = t5,
    )
    check(wiped.state == WalletUnitState.WIPED)
    check(wiped.wipedAt == t5)
    check(wiped.pendingWipeDirective == null)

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

private fun testC3RegistrationHardening(pki: TestPki) {
    val service = newService(pki)
    val t0 = pki.baseNow

    // 1. Unknown challenge rejected
    val kp1 = generateEcP256KeyPair()
    val fakeChallengeBytes = ByteArray(32) { 0x11 }
    val fakeChain = issueAndroidDeviceChain(pki, kp1, fakeChallengeBytes)
    assertThrows<InvalidChallengeException>("unknown registration challenge") {
        service.registerWalletUnit(
            challengeId = "reg-unknown",
            deviceAttestationCertChain = fakeChain,
            platform = WalletPlatform.ANDROID_STRONGBOX,
            walletVersion = "1.4.0",
            initialKeyPublicDer = kp1.public.encoded,
            proofOfPossession = signEcLowS(kp1, byteArrayOf(1, 2, 3)),
            now = t0,
        )
    }

    // 2. Expired registration challenge rejected
    val expChallenge = service.issueRegistrationChallenge(t0, ttlSeconds = 10)
    val expChain = issueAndroidDeviceChain(pki, kp1, expChallenge.challenge)
    val expPop = signEcLowS(
        kp1,
        WalletUnitLifecycleService.buildRegistrationPopPayload(
            expChallenge.challengeId, expChallenge.challengeHex, WalletPlatform.ANDROID_STRONGBOX, "1.4.0", kp1.public.encoded,
        ),
    )
    assertThrows<InvalidChallengeException>("expired registration challenge") {
        service.registerWalletUnit(
            expChallenge.challengeId, expChain, WalletPlatform.ANDROID_STRONGBOX, "1.4.0", kp1.public.encoded, expPop, t0.plusSeconds(11),
        )
    }

    // 3. Key binding mismatch: initialKeyPublicDer != leafCert.publicKey -> rejected
    val mismatchChallenge = service.issueRegistrationChallenge(t0)
    val otherKp = generateEcP256KeyPair()
    val mismatchChain = issueAndroidDeviceChain(pki, kp1, mismatchChallenge.challenge)
    val mismatchPop = signEcLowS(
        otherKp,
        WalletUnitLifecycleService.buildRegistrationPopPayload(
            mismatchChallenge.challengeId, mismatchChallenge.challengeHex, WalletPlatform.ANDROID_STRONGBOX, "1.4.0", otherKp.public.encoded,
        ),
    )
    assertThrows<UntrustedAttestationException>("initial key != leaf cert public key") {
        service.registerWalletUnit(
            mismatchChallenge.challengeId, mismatchChain, WalletPlatform.ANDROID_STRONGBOX, "1.4.0", otherKp.public.encoded, mismatchPop, t0,
        )
    }

    // 4. Replayed registration challenge rejected (even after failed attempt!)
    assertThrows<InvalidChallengeException>("replayed registration challenge") {
        service.registerWalletUnit(
            mismatchChallenge.challengeId, mismatchChain, WalletPlatform.ANDROID_STRONGBOX, "1.4.0", kp1.public.encoded, mismatchPop, t0,
        )
    }

    // 5. TEE / Software security level masquerading as StrongBox -> rejected
    val teeChallenge = service.issueRegistrationChallenge(t0)
    val teeChain = issueAndroidDeviceChain(
        pki, kp1, teeChallenge.challenge,
        securityLevel = WalletUnitLifecycleService.ANDROID_SECURITY_LEVEL_TEE,
    )
    val teePop = signEcLowS(
        kp1,
        WalletUnitLifecycleService.buildRegistrationPopPayload(
            teeChallenge.challengeId, teeChallenge.challengeHex, WalletPlatform.ANDROID_STRONGBOX, "1.4.0", kp1.public.encoded,
        ),
    )
    assertThrows<UntrustedAttestationException>("TEE masquerading as StrongBox") {
        service.registerWalletUnit(
            teeChallenge.challengeId, teeChain, WalletPlatform.ANDROID_STRONGBOX, "1.4.0", kp1.public.encoded, teePop, t0,
        )
    }

    // 6. Missing Android Key Attestation extension -> rejected
    val noExtChallenge = service.issueRegistrationChallenge(t0)
    val noExtChain = issueAndroidDeviceChain(pki, kp1, noExtChallenge.challenge, includeExtension = false)
    val noExtPop = signEcLowS(
        kp1,
        WalletUnitLifecycleService.buildRegistrationPopPayload(
            noExtChallenge.challengeId, noExtChallenge.challengeHex, WalletPlatform.ANDROID_STRONGBOX, "1.4.0", kp1.public.encoded,
        ),
    )
    assertThrows<UntrustedAttestationException>("missing Android Key Attestation extension") {
        service.registerWalletUnit(
            noExtChallenge.challengeId, noExtChain, WalletPlatform.ANDROID_STRONGBOX, "1.4.0", kp1.public.encoded, noExtPop, t0,
        )
    }

    // 7. Wrong challenge embedded in Android Key Attestation extension -> rejected
    val wrongExtChallenge = service.issueRegistrationChallenge(t0)
    val wrongExtChain = issueAndroidDeviceChain(pki, kp1, ByteArray(32) { 0x55 })
    val wrongExtPop = signEcLowS(
        kp1,
        WalletUnitLifecycleService.buildRegistrationPopPayload(
            wrongExtChallenge.challengeId, wrongExtChallenge.challengeHex, WalletPlatform.ANDROID_STRONGBOX, "1.4.0", kp1.public.encoded,
        ),
    )
    assertThrows<UntrustedAttestationException>("mismatched Android extension challenge") {
        service.registerWalletUnit(
            wrongExtChallenge.challengeId, wrongExtChain, WalletPlatform.ANDROID_STRONGBOX, "1.4.0", kp1.public.encoded, wrongExtPop, t0,
        )
    }

    // 8. Leaf missing digitalSignature KeyUsage -> rejected
    val badKuChallenge = service.issueRegistrationChallenge(t0)
    val badKuChain = issueAndroidDeviceChain(pki, kp1, badKuChallenge.challenge, keyUsageBits = KeyUsage.keyEncipherment)
    val badKuPop = signEcLowS(
        kp1,
        WalletUnitLifecycleService.buildRegistrationPopPayload(
            badKuChallenge.challengeId, badKuChallenge.challengeHex, WalletPlatform.ANDROID_STRONGBOX, "1.4.0", kp1.public.encoded,
        ),
    )
    assertThrows<UntrustedAttestationException>("leaf without digitalSignature KeyUsage") {
        service.registerWalletUnit(
            badKuChallenge.challengeId, badKuChain, WalletPlatform.ANDROID_STRONGBOX, "1.4.0", kp1.public.encoded, badKuPop, t0,
        )
    }

    // 9. High-S malleable registration PoP signature -> rejected
    val highSChallenge = service.issueRegistrationChallenge(t0)
    val highSChain = issueAndroidDeviceChain(pki, kp1, highSChallenge.challenge)
    val lowSPop = signEcLowS(
        kp1,
        WalletUnitLifecycleService.buildRegistrationPopPayload(
            highSChallenge.challengeId, highSChallenge.challengeHex, WalletPlatform.ANDROID_STRONGBOX, "1.4.0", kp1.public.encoded,
        ),
    )
    val highSPop = toHighSDer(lowSPop, kp1.public)
    assertThrows<InvalidProofOfPossessionException>("high-S registration PoP") {
        service.registerWalletUnit(
            highSChallenge.challengeId, highSChain, WalletPlatform.ANDROID_STRONGBOX, "1.4.0", kp1.public.encoded, highSPop, t0,
        )
    }

    // 10. Valid iOS Secure Enclave registration with Apple App Attest extension succeeds,
    //     and replaying the same key or leaf cert fails!
    val iosKp = generateEcP256KeyPair()
    val iosChallenge = service.issueRegistrationChallenge(t0)
    val iosChain = issueIosDeviceChain(pki, iosKp, iosChallenge.challenge)
    val iosPop = signEcLowS(
        iosKp,
        WalletUnitLifecycleService.buildRegistrationPopPayload(
            iosChallenge.challengeId, iosChallenge.challengeHex, WalletPlatform.IOS_SECURE_ENCLAVE, "1.4.0", iosKp.public.encoded,
        ),
    )
    val iosUnit = service.registerWalletUnit(
        iosChallenge.challengeId, iosChain, WalletPlatform.IOS_SECURE_ENCLAVE, "1.4.0", iosKp.public.encoded, iosPop, t0,
    )
    check(iosUnit.state == WalletUnitState.ACTIVE)

    // Reusing the same key with a fresh cert + fresh challenge -> KeyReuseException
    val reuseChallenge = service.issueRegistrationChallenge(t0.plusSeconds(1))
    val reuseChain = issueIosDeviceChain(pki, iosKp, reuseChallenge.challenge)
    val reusePop = signEcLowS(
        iosKp,
        WalletUnitLifecycleService.buildRegistrationPopPayload(
            reuseChallenge.challengeId, reuseChallenge.challengeHex, WalletPlatform.IOS_SECURE_ENCLAVE, "1.4.0", iosKp.public.encoded,
        ),
    )
    assertThrows<KeyReuseException>("double-registration of same initial key") {
        service.registerWalletUnit(
            reuseChallenge.challengeId, reuseChain, WalletPlatform.IOS_SECURE_ENCLAVE, "1.4.0", iosKp.public.encoded, reusePop, t0.plusSeconds(1),
        )
    }

    // 11. RSA key rejected (only NIST EC curves permitted)
    val rsaKp = KeyPairGenerator.getInstance("RSA").apply { initialize(2048, testRandom) }.generateKeyPair()
    assertThrows<IllegalArgumentException>("RSA key rejected") {
        WalletUnitLifecycleService.parseAndValidatePublicKey(rsaKp.public.encoded)
    }

    // 12. Pinned root validity checked at `now`: expired root rejected
    val expiredRootService = WalletUnitLifecycleService(
        pinnedPlatformRoots = mapOf(WalletPlatform.ANDROID_STRONGBOX to setOf(pki.androidRootCert)),
        serviceSigningKeyPair = pki.serviceKp,
        allowedAndroidPackageNames = setOf(TEST_WALLET_PACKAGE),
        allowedAndroidSigningCertDigestsSha256 = setOf(TEST_WALLET_SIGNING_DIGEST),
    )
    val futureNow = pki.baseNow.plusSeconds(86400 * 400)
    val futureChallenge = expiredRootService.issueRegistrationChallenge(futureNow)
    val futureKp = generateEcP256KeyPair()
    val futureChain = issueAndroidDeviceChain(pki, futureKp, futureChallenge.challenge)
    val futurePop = signEcLowS(
        futureKp,
        WalletUnitLifecycleService.buildRegistrationPopPayload(
            futureChallenge.challengeId, futureChallenge.challengeHex, WalletPlatform.ANDROID_STRONGBOX, "1.4.0", futureKp.public.encoded,
        ),
    )
    assertThrows<UntrustedAttestationException>("expired pinned root at now") {
        expiredRootService.registerWalletUnit(
            futureChallenge.challengeId, futureChain, WalletPlatform.ANDROID_STRONGBOX, "1.4.0", futureKp.public.encoded, futurePop, futureNow,
        )
    }
}

private fun testH5RotationAndActorAuthorization(pki: TestPki) {
    val service = newService(pki)
    val t0 = pki.baseNow
    val key1 = generateEcP256KeyPair()
    val key2 = generateEcP256KeyPair()
    val wrongKey = generateEcP256KeyPair()

    val unit = registerValidAndroidUnit(service, pki, key1, t0)

    // 1. Key rotation with wrong old-key PoP rejected
    val c1 = service.issueKeyRotationChallenge(unit.walletUnitId, t0.plusSeconds(5))
    val p1 = WalletUnitLifecycleService.buildKeyRotationPopPayload(
        unit.walletUnitId, c1.challengeId, c1.challengeHex, unit.activeKey.publicKeySha256Hex, key2.public.encoded,
    )
    val chain1 = issueAndroidDeviceChain(pki, key2, c1.challenge)
    assertThrows<InvalidProofOfPossessionException>("rotation with wrong old-key PoP") {
        service.rotateUnitKey(
            unit.walletUnitId, c1.challengeId, key2.public.encoded, chain1,
            proofOfPossessionByOldKey = signEcLowS(wrongKey, p1),
            proofOfPossessionByNewKey = signEcLowS(key2, p1),
            now = t0.plusSeconds(5),
        )
    }

    // 2. Key rotation with wrong new-key PoP rejected
    val c2 = service.issueKeyRotationChallenge(unit.walletUnitId, t0.plusSeconds(10))
    val p2 = WalletUnitLifecycleService.buildKeyRotationPopPayload(
        unit.walletUnitId, c2.challengeId, c2.challengeHex, unit.activeKey.publicKeySha256Hex, key2.public.encoded,
    )
    val chain2 = issueAndroidDeviceChain(pki, key2, c2.challenge)
    assertThrows<InvalidProofOfPossessionException>("rotation with wrong new-key PoP") {
        service.rotateUnitKey(
            unit.walletUnitId, c2.challengeId, key2.public.encoded, chain2,
            proofOfPossessionByOldKey = signEcLowS(key1, p2),
            proofOfPossessionByNewKey = signEcLowS(wrongKey, p2),
            now = t0.plusSeconds(10),
        )
    }

    // 3. Key rotation with TEE attestation on a StrongBox unit rejected
    val c3 = service.issueKeyRotationChallenge(unit.walletUnitId, t0.plusSeconds(15))
    val p3 = WalletUnitLifecycleService.buildKeyRotationPopPayload(
        unit.walletUnitId, c3.challengeId, c3.challengeHex, unit.activeKey.publicKeySha256Hex, key2.public.encoded,
    )
    val teeChain = issueAndroidDeviceChain(pki, key2, c3.challenge, WalletUnitLifecycleService.ANDROID_SECURITY_LEVEL_TEE)
    assertThrows<UntrustedAttestationException>("rotation downgrading StrongBox to TEE") {
        service.rotateUnitKey(
            unit.walletUnitId, c3.challengeId, key2.public.encoded, teeChain,
            proofOfPossessionByOldKey = signEcLowS(key1, p3),
            proofOfPossessionByNewKey = signEcLowS(key2, p3),
            now = t0.plusSeconds(15),
        )
    }

    // 4. Legitimate rotation succeeds, then retired key1 reuse is rejected
    val c4 = service.issueKeyRotationChallenge(unit.walletUnitId, t0.plusSeconds(20))
    val p4 = WalletUnitLifecycleService.buildKeyRotationPopPayload(
        unit.walletUnitId, c4.challengeId, c4.challengeHex, unit.activeKey.publicKeySha256Hex, key2.public.encoded,
    )
    val validChain = issueAndroidDeviceChain(pki, key2, c4.challenge)
    val rotated = service.rotateUnitKey(
        unit.walletUnitId, c4.challengeId, key2.public.encoded, validChain,
        proofOfPossessionByOldKey = signEcLowS(key1, p4),
        proofOfPossessionByNewKey = signEcLowS(key2, p4),
        now = t0.plusSeconds(20),
    )

    val c5 = service.issueKeyRotationChallenge(unit.walletUnitId, t0.plusSeconds(25))
    val p5 = WalletUnitLifecycleService.buildKeyRotationPopPayload(
        unit.walletUnitId, c5.challengeId, c5.challengeHex, rotated.activeKey.publicKeySha256Hex, key1.public.encoded,
    )
    val reuseKey1Chain = issueAndroidDeviceChain(pki, key1, c5.challenge)
    assertThrows<KeyReuseException>("reuse of retired key1") {
        service.rotateUnitKey(
            unit.walletUnitId, c5.challengeId, key1.public.encoded, reuseKey1Chain,
            proofOfPossessionByOldKey = signEcLowS(key2, p5),
            proofOfPossessionByNewKey = signEcLowS(key1, p5),
            now = t0.plusSeconds(25),
        )
    }

    // 5. Unauthorized actor / wrong key / wrong role / replayed nonce rejected
    val tAuth = t0.plusSeconds(30)
    val unknownActorAuth = makeActorAuth(
        "rogue-admin", wrongKey, LifecycleOperatorRole.OPERATOR,
        "SUSPEND_WALLET_UNIT", unit.walletUnitId, "spoofed", tAuth,
    )
    assertThrows<UnauthorizedActorException>("unknown actor") {
        service.suspendWalletUnit(unit.walletUnitId, "spoofed", unknownActorAuth, tAuth)
    }

    val forgedSigAuth = makeActorAuth(
        "operator-sofia-01", wrongKey, LifecycleOperatorRole.OPERATOR,
        "SUSPEND_WALLET_UNIT", unit.walletUnitId, "forged", tAuth,
    )
    assertThrows<UnauthorizedActorException>("forged operator signature") {
        service.suspendWalletUnit(unit.walletUnitId, "forged", forgedSigAuth, tAuth)
    }

    val staleAuth = makeActorAuth(
        "operator-sofia-01", pki.operatorKp, LifecycleOperatorRole.OPERATOR,
        "SUSPEND_WALLET_UNIT", unit.walletUnitId, "stale", tAuth.minusSeconds(120),
    )
    assertThrows<UnauthorizedActorException>("stale actor authorization") {
        service.suspendWalletUnit(unit.walletUnitId, "stale", staleAuth, tAuth)
    }

    // Suspend validly with incident responder, then verify incident responder CANNOT reinstate (OPERATOR role required)
    val sharedNonce = randomNonceHex()
    val validSuspendAuth = makeActorAuth(
        "incident-responder-07", pki.responderKp, LifecycleOperatorRole.INCIDENT_RESPONDER,
        "SUSPEND_WALLET_UNIT", unit.walletUnitId, "triage", tAuth, nonceHex = sharedNonce,
    )
    service.suspendWalletUnit(unit.walletUnitId, "triage", validSuspendAuth, tAuth)

    val wrongRoleReinstate = makeActorAuth(
        "incident-responder-07", pki.responderKp, LifecycleOperatorRole.INCIDENT_RESPONDER,
        "REINSTATE_WALLET_UNIT", unit.walletUnitId, "Reinstated from suspension", tAuth.plusSeconds(1),
    )
    assertThrows<UnauthorizedActorException>("incident responder cannot reinstate") {
        service.reinstateWalletUnit(unit.walletUnitId, wrongRoleReinstate, tAuth.plusSeconds(1))
    }

    // Reinstate validly, then replay the exact suspend ActorAuthorization -> rejected!
    val validReinstate = makeActorAuth(
        "operator-sofia-01", pki.operatorKp, LifecycleOperatorRole.OPERATOR,
        "REINSTATE_WALLET_UNIT", unit.walletUnitId, "Reinstated from suspension", tAuth.plusSeconds(2),
    )
    service.reinstateWalletUnit(unit.walletUnitId, validReinstate, tAuth.plusSeconds(2))
    assertThrows<UnauthorizedActorException>("replayed actor authorization nonce") {
        service.suspendWalletUnit(unit.walletUnitId, "triage", validSuspendAuth, tAuth.plusSeconds(3))
    }

    // 6. Revoke and confirm wipe rejects retired key1 and accepts active key2; terminal states block transitions
    val revokeAuth = makeActorAuth(
        "incident-responder-07", pki.responderKp, LifecycleOperatorRole.INCIDENT_RESPONDER,
        "REVOKE_AND_REQUEST_REMOTE_WIPE", unit.walletUnitId, "Compromised device", tAuth.plusSeconds(10),
    )
    val revResult = service.revokeAndRequestRemoteWipe(unit.walletUnitId, "Compromised device", revokeAuth, tAuth.plusSeconds(10))

    val reinstateRevokedAuth = makeActorAuth(
        "operator-sofia-01", pki.operatorKp, LifecycleOperatorRole.OPERATOR,
        "REINSTATE_WALLET_UNIT", unit.walletUnitId, "Reinstated from suspension", tAuth.plusSeconds(15),
    )
    assertThrows<InvalidStateTransitionException>("reinstate REVOKED unit") {
        service.reinstateWalletUnit(unit.walletUnitId, reinstateRevokedAuth, tAuth.plusSeconds(15))
    }

    val receiptPayload = WalletUnitLifecycleService.buildWipeReceiptPayload(
        unit.walletUnitId, revResult.wipeDirective.directiveId, revResult.wipeDirective.nonceHex,
    )
    assertThrows<InvalidProofOfPossessionException>("wipe receipt signed by retired key1") {
        service.confirmRemoteWipe(unit.walletUnitId, signEcLowS(key1, receiptPayload), tAuth.plusSeconds(20))
    }

    service.confirmRemoteWipe(unit.walletUnitId, signEcLowS(key2, receiptPayload), tAuth.plusSeconds(25))

    val revokeWipedAuth = makeActorAuth(
        "incident-responder-07", pki.responderKp, LifecycleOperatorRole.INCIDENT_RESPONDER,
        "REVOKE_AND_REQUEST_REMOTE_WIPE", unit.walletUnitId, "duplicate", tAuth.plusSeconds(30),
    )
    assertThrows<InvalidStateTransitionException>("revoke already WIPED unit") {
        service.revokeAndRequestRemoteWipe(unit.walletUnitId, "duplicate", revokeWipedAuth, tAuth.plusSeconds(30))
    }
}

private fun testRandomizedStatusIndexAllocation(pki: TestPki) {
    val service = newService(pki, statusListCapacity = 16_384)
    val indices = (0 until 15).map { idx ->
        registerValidAndroidUnit(service, pki, generateEcP256KeyPair(), pki.baseNow.plusSeconds(idx.toLong())).statusListIndex
    }
    check(indices.distinct().size == 15) { "All status indices must be unique" }
    check(indices.all { it in 0 until 16_384 }) { "Status indices out of capacity range" }
    check(indices != (0 until 15).toList()) { "Status indices must be randomized, not sequential 0..14" }
}

private fun testHigh5AndroidTeeEnforcedAndRevokedSerial(pki: TestPki) {
    val service = newService(pki)
    val t0 = pki.baseNow

    fun attemptRegister(
        targetService: WalletUnitLifecycleService = service,
        buildChain: (KeyPair, ByteArray) -> List<X509Certificate>,
    ) {
        val kp = generateEcP256KeyPair()
        val ch = targetService.issueRegistrationChallenge(t0)
        val chain = buildChain(kp, ch.challenge)
        val pop = signEcLowS(
            kp,
            WalletUnitLifecycleService.buildRegistrationPopPayload(
                ch.challengeId, ch.challengeHex, WalletPlatform.ANDROID_STRONGBOX, "1.4.0", kp.public.encoded,
            ),
        )
        targetService.registerWalletUnit(
            ch.challengeId, chain, WalletPlatform.ANDROID_STRONGBOX, "1.4.0", kp.public.encoded, pop, t0,
        )
    }

    // 1. Imported software key (origin = 2) -> rejected
    assertThrows<UntrustedAttestationException>("origin=IMPORTED") {
        attemptRegister { kp, ch -> issueAndroidDeviceChain(pki, kp, ch, origin = 2) }
    }

    // 2. Unlocked bootloader (deviceLocked = false) -> rejected
    assertThrows<UntrustedAttestationException>("unlocked bootloader") {
        attemptRegister { kp, ch -> issueAndroidDeviceChain(pki, kp, ch, deviceLocked = false) }
    }

    // 3. Unverified boot state (verifiedBootState = 2) -> rejected
    assertThrows<UntrustedAttestationException>("unverified boot state") {
        attemptRegister { kp, ch -> issueAndroidDeviceChain(pki, kp, ch, verifiedBootState = 2) }
    }

    // 4. Missing KM_PURPOSE_SIGN in teeEnforced[1] -> rejected
    assertThrows<UntrustedAttestationException>("missing KM_PURPOSE_SIGN") {
        attemptRegister { kp, ch -> issueAndroidDeviceChain(pki, kp, ch, purposes = listOf(0, 1)) }
    }

    // 5. Rogue Android app package name -> rejected
    assertThrows<UntrustedAttestationException>("rogue app package") {
        attemptRegister { kp, ch -> issueAndroidDeviceChain(pki, kp, ch, packageName = "com.evil.spoofed.wallet") }
    }

    // 6. Rogue APK signing cert digest -> rejected
    assertThrows<UntrustedAttestationException>("rogue APK signing digest") {
        attemptRegister { kp, ch -> issueAndroidDeviceChain(pki, kp, ch, signingDigest = ByteArray(32) { 0x99.toByte() }) }
    }

    // 7. Unknown/out-of-range security level (3) -> rejected
    assertThrows<UntrustedAttestationException>("out-of-range security level 3") {
        attemptRegister { kp, ch -> issueAndroidDeviceChain(pki, kp, ch, securityLevel = 3) }
    }

    // 8. Trailing DER bytes in Android KeyDescription -> rejected
    assertThrows<UntrustedAttestationException>("trailing DER bytes in KeyDescription") {
        attemptRegister { kp, ch -> issueAndroidDeviceChain(pki, kp, ch, trailingExtensionBytes = byteArrayOf(0x05, 0x00)) }
    }

    // 9. Revoked attestation certificate serial (intermediate serial revoked) -> rejected
    val revokedService = newService(pki, revokedAttestationSerials = setOf(pki.androidInterCert.serialNumber))
    assertThrows<UntrustedAttestationException>("revoked intermediate attestation serial") {
        attemptRegister(revokedService) { kp, ch -> issueAndroidDeviceChain(pki, kp, ch) }
    }

    // 10. MEDIUM-2: Omitting a revoked pinned root from deviceAttestationCertChain must NOT bypass revokedAttestationSerials
    val revokedRootService = newService(pki, revokedAttestationSerials = setOf(pki.androidRootCert.serialNumber))
    assertThrows<UntrustedAttestationException>("revoked root omitted from deviceAttestationCertChain") {
        attemptRegister(revokedRootService) { kp, ch -> issueAndroidDeviceChain(pki, kp, ch).dropLast(1) }
    }

    // 11. HIGH-1: Android roots MUST fail closed if allowedAndroidPackageNames or allowedAndroidSigningCertDigestsSha256 is empty
    assertThrows<IllegalArgumentException>("ANDROID_STRONGBOX root with empty allowedAndroidPackageNames") {
        WalletUnitLifecycleService(
            pinnedPlatformRoots = mapOf(WalletPlatform.ANDROID_STRONGBOX to setOf(pki.androidRootCert)),
            serviceSigningKeyPair = pki.serviceKp,
            allowedAndroidPackageNames = emptySet(),
            allowedAndroidSigningCertDigestsSha256 = setOf(TEST_WALLET_SIGNING_DIGEST),
        )
    }
    assertThrows<IllegalArgumentException>("ANDROID_STRONGBOX root with empty allowedAndroidSigningCertDigestsSha256") {
        WalletUnitLifecycleService(
            pinnedPlatformRoots = mapOf(WalletPlatform.ANDROID_STRONGBOX to setOf(pki.androidRootCert)),
            serviceSigningKeyPair = pki.serviceKp,
            allowedAndroidPackageNames = setOf(TEST_WALLET_PACKAGE),
            allowedAndroidSigningCertDigestsSha256 = emptySet(),
        )
    }
    assertThrows<IllegalArgumentException>("ANDROID_TEE root with empty Android allowlists") {
        WalletUnitLifecycleService(
            pinnedPlatformRoots = mapOf(WalletPlatform.ANDROID_TEE to setOf(pki.androidRootCert)),
            serviceSigningKeyPair = pki.serviceKp,
        )
    }
    // iOS-only configuration without Android roots may omit Android allowlists
    val iosOnlyService = WalletUnitLifecycleService(
        pinnedPlatformRoots = mapOf(WalletPlatform.IOS_SECURE_ENCLAVE to setOf(pki.iosRootCert)),
        serviceSigningKeyPair = pki.serviceKp,
    )
    check(iosOnlyService.servicePublicKey == pki.serviceKp.public)
}

private fun testHigh6FailClosedActorNonceCapacity(pki: TestPki) {
    val service = newService(pki, maxSeenActorNonces = 2)
    val t0 = pki.baseNow
    val unit = registerValidAndroidUnit(service, pki, generateEcP256KeyPair(), t0)

    // Consume capacity = 2 with two live unexpired nonces (suspend -> reinstate)
    val nonce1 = randomNonceHex()
    val auth1 = makeActorAuth(
        "operator-sofia-01", pki.operatorKp, LifecycleOperatorRole.OPERATOR,
        "SUSPEND_WALLET_UNIT", unit.walletUnitId, "cap-1", t0, nonceHex = nonce1,
    )
    service.suspendWalletUnit(unit.walletUnitId, "cap-1", auth1, t0)

    val nonce2 = randomNonceHex()
    val auth2 = makeActorAuth(
        "operator-sofia-01", pki.operatorKp, LifecycleOperatorRole.OPERATOR,
        "REINSTATE_WALLET_UNIT", unit.walletUnitId, "Reinstated from suspension", t0.plusSeconds(1), nonceHex = nonce2,
    )
    service.reinstateWalletUnit(unit.walletUnitId, auth2, t0.plusSeconds(1))

    // 3rd live request while 2 unexpired nonces fill cache MUST fail closed (NOT evict nonce1!)
    val auth3 = makeActorAuth(
        "operator-sofia-01", pki.operatorKp, LifecycleOperatorRole.OPERATOR,
        "SUSPEND_WALLET_UNIT", unit.walletUnitId, "cap-3", t0.plusSeconds(2),
    )
    assertThrows<UnauthorizedActorException>("fail closed on seenActorNonces capacity") {
        service.suspendWalletUnit(unit.walletUnitId, "cap-3", auth3, t0.plusSeconds(2))
    }

    // Verify nonce1 is STILL rejected as a replay (was NOT evicted)
    assertThrows<UnauthorizedActorException>("nonce1 still blocked from replay") {
        service.suspendWalletUnit(unit.walletUnitId, "cap-1", auth1, t0.plusSeconds(2))
    }

    // Once time advances past the freshness + skew window (66s), expired entries prune and new auth succeeds
    val tLater = t0.plusSeconds(70)
    val authAfterExpiry = makeActorAuth(
        "operator-sofia-01", pki.operatorKp, LifecycleOperatorRole.OPERATOR,
        "SUSPEND_WALLET_UNIT", unit.walletUnitId, "cap-after-prune", tLater,
    )
    val suspended = service.suspendWalletUnit(unit.walletUnitId, "cap-after-prune", authAfterExpiry, tLater)
    check(suspended.record.state == WalletUnitState.SUSPENDED)
}

fun main() {
    val pki = createTestPki()
    testFullLifecyclePositiveFlow(pki)
    testC3RegistrationHardening(pki)
    testH5RotationAndActorAuthorization(pki)
    testRandomizedStatusIndexAllocation(pki)
    testHigh5AndroidTeeEnforcedAndRevokedSerial(pki)
    testHigh6FailClosedActorNonceCapacity(pki)
    println("WalletUnitLifecycleServiceTest: ALL PASSED")
}
