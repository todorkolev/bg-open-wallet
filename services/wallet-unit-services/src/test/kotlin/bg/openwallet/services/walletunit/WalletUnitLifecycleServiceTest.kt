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
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.time.Instant
import java.util.UUID
import java.util.Date
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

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

private const val TEST_APPLE_APP_ID = "ABCDE12345.bg.openwallet.wallet"
private const val TEST_REQUESTER_BINDING = "wallet-session-0001"

private fun sha256(bytes: ByteArray): ByteArray = java.security.MessageDigest.getInstance("SHA-256").digest(bytes)

private fun uncompressedPoint(key: PublicKey): ByteArray {
    val ec = key as ECPublicKey
    return byteArrayOf(0x04) +
        WalletUnitLifecycleService.fixedWidthCoordinate(ec.w.affineX) +
        WalletUnitLifecycleService.fixedWidthCoordinate(ec.w.affineY)
}

/** Builds App Attest attestation authData: rpIdHash | flags | signCount | AAGUID | credIdLen | credId | COSE key. */
private fun buildAppleAuthenticatorData(
    leafKey: PublicKey,
    appId: String = TEST_APPLE_APP_ID,
    flags: Int = 0x40,
    signCount: Int = 0,
    aaguid: ByteArray = AppleAppAttestEnvironment.PRODUCTION.aaguid,
    credentialId: ByteArray = sha256(uncompressedPoint(leafKey)),
    coseKey: PublicKey = leafKey,
): ByteArray {
    val point = uncompressedPoint(coseKey)
    val cose = byteArrayOf(0xa5.toByte(), 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20) +
        point.copyOfRange(1, 33) + byteArrayOf(0x22, 0x58, 0x20) + point.copyOfRange(33, 65)
    return sha256(appId.toByteArray(Charsets.UTF_8)) +
        byteArrayOf(flags.toByte()) +
        java.nio.ByteBuffer.allocate(4).putInt(signCount).array() +
        aaguid +
        byteArrayOf((credentialId.size shr 8).toByte(), credentialId.size.toByte()) +
        credentialId +
        cose
}

private fun buildAppleAppAttestExtension(authenticatorData: ByteArray, challenge: ByteArray): DERSequence {
    val nonce = WalletUnitLifecycleService.expectedAppleAttestNonce(authenticatorData, challenge)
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
    allowedAppleAppIds: Set<String> = setOf(TEST_APPLE_APP_ID),
    allowedAppleAppAttestEnvironments: Set<AppleAppAttestEnvironment> = setOf(AppleAppAttestEnvironment.PRODUCTION),
    maxOutstandingChallenges: Int = 4_096,
    maxPendingChallengesPerSubject: Int = 8,
    stateStore: WalletUnitStateStore = InMemoryWalletUnitStateStore(),
    maxKeyRotationsPerUnit: Int = 256,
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
        allowedAppleAppIds = allowedAppleAppIds,
        allowedAppleAppAttestEnvironments = allowedAppleAppAttestEnvironments,
        maxOutstandingChallenges = maxOutstandingChallenges,
        maxPendingChallengesPerSubject = maxPendingChallengesPerSubject,
        stateStore = stateStore,
        maxKeyRotationsPerUnit = maxKeyRotationsPerUnit,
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
    authenticatorData: ByteArray = buildAppleAuthenticatorData(leafKp.public),
    includeExtension: Boolean = true,
): List<X509Certificate> {
    val exts = if (includeExtension) {
        listOf(
            WalletUnitLifecycleService.APPLE_APP_ATTEST_OID to
                buildAppleAppAttestExtension(authenticatorData, challenge).encoded,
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
    val regChallenge = service.issueRegistrationChallenge(now, TEST_REQUESTER_BINDING)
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
        requesterBinding = TEST_REQUESTER_BINDING,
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
            requesterBinding = TEST_REQUESTER_BINDING,
            deviceAttestationCertChain = fakeChain,
            platform = WalletPlatform.ANDROID_STRONGBOX,
            walletVersion = "1.4.0",
            initialKeyPublicDer = kp1.public.encoded,
            proofOfPossession = signEcLowS(kp1, byteArrayOf(1, 2, 3)),
            now = t0,
        )
    }

    // 2. Expired registration challenge rejected
    val expChallenge = service.issueRegistrationChallenge(t0, TEST_REQUESTER_BINDING, ttlSeconds = 10)
    val expChain = issueAndroidDeviceChain(pki, kp1, expChallenge.challenge)
    val expPop = signEcLowS(
        kp1,
        WalletUnitLifecycleService.buildRegistrationPopPayload(
            expChallenge.challengeId, expChallenge.challengeHex, WalletPlatform.ANDROID_STRONGBOX, "1.4.0", kp1.public.encoded,
        ),
    )
    assertThrows<InvalidChallengeException>("expired registration challenge") {
        service.registerWalletUnit(
            expChallenge.challengeId, TEST_REQUESTER_BINDING, expChain, WalletPlatform.ANDROID_STRONGBOX, "1.4.0", kp1.public.encoded, expPop, t0.plusSeconds(11),
        )
    }

    // 3. Key binding mismatch: initialKeyPublicDer != leafCert.publicKey -> rejected
    val mismatchChallenge = service.issueRegistrationChallenge(t0, TEST_REQUESTER_BINDING)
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
            mismatchChallenge.challengeId, TEST_REQUESTER_BINDING, mismatchChain, WalletPlatform.ANDROID_STRONGBOX, "1.4.0", otherKp.public.encoded, mismatchPop, t0,
        )
    }

    // 4. Replayed registration challenge rejected (even after failed attempt!)
    assertThrows<InvalidChallengeException>("replayed registration challenge") {
        service.registerWalletUnit(
            mismatchChallenge.challengeId, TEST_REQUESTER_BINDING, mismatchChain, WalletPlatform.ANDROID_STRONGBOX, "1.4.0", kp1.public.encoded, mismatchPop, t0,
        )
    }

    // 5. TEE / Software security level masquerading as StrongBox -> rejected
    val teeChallenge = service.issueRegistrationChallenge(t0, TEST_REQUESTER_BINDING)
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
            teeChallenge.challengeId, TEST_REQUESTER_BINDING, teeChain, WalletPlatform.ANDROID_STRONGBOX, "1.4.0", kp1.public.encoded, teePop, t0,
        )
    }

    // 6. Missing Android Key Attestation extension -> rejected
    val noExtChallenge = service.issueRegistrationChallenge(t0, TEST_REQUESTER_BINDING)
    val noExtChain = issueAndroidDeviceChain(pki, kp1, noExtChallenge.challenge, includeExtension = false)
    val noExtPop = signEcLowS(
        kp1,
        WalletUnitLifecycleService.buildRegistrationPopPayload(
            noExtChallenge.challengeId, noExtChallenge.challengeHex, WalletPlatform.ANDROID_STRONGBOX, "1.4.0", kp1.public.encoded,
        ),
    )
    assertThrows<UntrustedAttestationException>("missing Android Key Attestation extension") {
        service.registerWalletUnit(
            noExtChallenge.challengeId, TEST_REQUESTER_BINDING, noExtChain, WalletPlatform.ANDROID_STRONGBOX, "1.4.0", kp1.public.encoded, noExtPop, t0,
        )
    }

    // 7. Wrong challenge embedded in Android Key Attestation extension -> rejected
    val wrongExtChallenge = service.issueRegistrationChallenge(t0, TEST_REQUESTER_BINDING)
    val wrongExtChain = issueAndroidDeviceChain(pki, kp1, ByteArray(32) { 0x55 })
    val wrongExtPop = signEcLowS(
        kp1,
        WalletUnitLifecycleService.buildRegistrationPopPayload(
            wrongExtChallenge.challengeId, wrongExtChallenge.challengeHex, WalletPlatform.ANDROID_STRONGBOX, "1.4.0", kp1.public.encoded,
        ),
    )
    assertThrows<UntrustedAttestationException>("mismatched Android extension challenge") {
        service.registerWalletUnit(
            wrongExtChallenge.challengeId, TEST_REQUESTER_BINDING, wrongExtChain, WalletPlatform.ANDROID_STRONGBOX, "1.4.0", kp1.public.encoded, wrongExtPop, t0,
        )
    }

    // 8. Leaf missing digitalSignature KeyUsage -> rejected
    val badKuChallenge = service.issueRegistrationChallenge(t0, TEST_REQUESTER_BINDING)
    val badKuChain = issueAndroidDeviceChain(pki, kp1, badKuChallenge.challenge, keyUsageBits = KeyUsage.keyEncipherment)
    val badKuPop = signEcLowS(
        kp1,
        WalletUnitLifecycleService.buildRegistrationPopPayload(
            badKuChallenge.challengeId, badKuChallenge.challengeHex, WalletPlatform.ANDROID_STRONGBOX, "1.4.0", kp1.public.encoded,
        ),
    )
    assertThrows<UntrustedAttestationException>("leaf without digitalSignature KeyUsage") {
        service.registerWalletUnit(
            badKuChallenge.challengeId, TEST_REQUESTER_BINDING, badKuChain, WalletPlatform.ANDROID_STRONGBOX, "1.4.0", kp1.public.encoded, badKuPop, t0,
        )
    }

    // 9. High-S malleable registration PoP signature -> rejected
    val highSChallenge = service.issueRegistrationChallenge(t0, TEST_REQUESTER_BINDING)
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
            highSChallenge.challengeId, TEST_REQUESTER_BINDING, highSChain, WalletPlatform.ANDROID_STRONGBOX, "1.4.0", kp1.public.encoded, highSPop, t0,
        )
    }

    // 10. Valid iOS Secure Enclave registration with Apple App Attest extension succeeds,
    //     and replaying the same key or leaf cert fails!
    val iosKp = generateEcP256KeyPair()
    val iosChallenge = service.issueRegistrationChallenge(t0, TEST_REQUESTER_BINDING)
    val iosAuthData = buildAppleAuthenticatorData(iosKp.public)
    val iosChain = issueIosDeviceChain(pki, iosKp, iosChallenge.challenge, iosAuthData)
    val iosPop = signEcLowS(
        iosKp,
        WalletUnitLifecycleService.buildRegistrationPopPayload(
            iosChallenge.challengeId, iosChallenge.challengeHex, WalletPlatform.IOS_SECURE_ENCLAVE, "1.4.0", iosKp.public.encoded,
        ),
    )
    val iosUnit = service.registerWalletUnit(
        iosChallenge.challengeId, TEST_REQUESTER_BINDING, iosChain, WalletPlatform.IOS_SECURE_ENCLAVE, "1.4.0", iosKp.public.encoded, iosPop, t0,
        appleAuthenticatorData = iosAuthData,
    )
    check(iosUnit.state == WalletUnitState.ACTIVE)

    // Reusing the same key with a fresh cert + fresh challenge -> KeyReuseException
    val reuseChallenge = service.issueRegistrationChallenge(t0.plusSeconds(1), TEST_REQUESTER_BINDING)
    val reuseAuthData = buildAppleAuthenticatorData(iosKp.public)
    val reuseChain = issueIosDeviceChain(pki, iosKp, reuseChallenge.challenge, reuseAuthData)
    val reusePop = signEcLowS(
        iosKp,
        WalletUnitLifecycleService.buildRegistrationPopPayload(
            reuseChallenge.challengeId, reuseChallenge.challengeHex, WalletPlatform.IOS_SECURE_ENCLAVE, "1.4.0", iosKp.public.encoded,
        ),
    )
    assertThrows<KeyReuseException>("double-registration of same initial key") {
        service.registerWalletUnit(
            reuseChallenge.challengeId, TEST_REQUESTER_BINDING, reuseChain, WalletPlatform.IOS_SECURE_ENCLAVE, "1.4.0", iosKp.public.encoded, reusePop, t0.plusSeconds(1),
            appleAuthenticatorData = reuseAuthData,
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
    val futureChallenge = expiredRootService.issueRegistrationChallenge(futureNow, TEST_REQUESTER_BINDING)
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
            futureChallenge.challengeId, TEST_REQUESTER_BINDING, futureChain, WalletPlatform.ANDROID_STRONGBOX, "1.4.0", futureKp.public.encoded, futurePop, futureNow,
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
        val ch = targetService.issueRegistrationChallenge(t0, TEST_REQUESTER_BINDING)
        val chain = buildChain(kp, ch.challenge)
        val pop = signEcLowS(
            kp,
            WalletUnitLifecycleService.buildRegistrationPopPayload(
                ch.challengeId, ch.challengeHex, WalletPlatform.ANDROID_STRONGBOX, "1.4.0", kp.public.encoded,
            ),
        )
        targetService.registerWalletUnit(
            ch.challengeId, TEST_REQUESTER_BINDING, chain, WalletPlatform.ANDROID_STRONGBOX, "1.4.0", kp.public.encoded, pop, t0,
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
        allowedAppleAppIds = setOf(TEST_APPLE_APP_ID),
    )
    // M6: iOS roots MUST fail closed without an App ID allowlist (rpIdHash pinning).
    assertThrows<IllegalArgumentException>("IOS_SECURE_ENCLAVE root with empty allowedAppleAppIds") {
        WalletUnitLifecycleService(
            pinnedPlatformRoots = mapOf(WalletPlatform.IOS_SECURE_ENCLAVE to setOf(pki.iosRootCert)),
            serviceSigningKeyPair = pki.serviceKp,
        )
    }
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

private fun testM6AppleAppAttestFullVerification(pki: TestPki) {
    val service = newService(pki)
    var t = pki.baseNow

    fun attempt(
        target: WalletUnitLifecycleService = service,
        keyPair: KeyPair = generateEcP256KeyPair(),
        authData: (KeyPair) -> ByteArray = { buildAppleAuthenticatorData(it.public) },
        submittedAuthData: ((ByteArray) -> ByteArray?)? = null,
        platform: WalletPlatform = WalletPlatform.IOS_SECURE_ENCLAVE,
    ): WalletUnitRecord {
        t = t.plusSeconds(1)
        val challenge = target.issueRegistrationChallenge(t, TEST_REQUESTER_BINDING)
        val signedAuthData = authData(keyPair)
        val chain = issueIosDeviceChain(pki, keyPair, challenge.challenge, signedAuthData)
        val pop = signEcLowS(
            keyPair,
            WalletUnitLifecycleService.buildRegistrationPopPayload(
                challenge.challengeId, challenge.challengeHex, platform, "1.4.0", keyPair.public.encoded,
            ),
        )
        return target.registerWalletUnit(
            challenge.challengeId, TEST_REQUESTER_BINDING, chain, platform, "1.4.0", keyPair.public.encoded, pop, t,
            appleAuthenticatorData = submittedAuthData?.invoke(signedAuthData) ?: signedAuthData,
        )
    }

    // Valid production attestation is accepted.
    check(attempt().state == WalletUnitState.ACTIVE)

    // rpIdHash for a different App ID is rejected even though the certificate nonce covers it.
    assertThrows<UntrustedAttestationException>("rpIdHash outside the App ID allowlist") {
        attempt(authData = { buildAppleAuthenticatorData(it.public, appId = "ZZZZZ99999.evil.wallet") })
    }
    // AAGUID: development attestations are rejected unless explicitly allowed; unknown AAGUIDs always are.
    assertThrows<UntrustedAttestationException>("appattestdevelop AAGUID in production-only service") {
        attempt(authData = { buildAppleAuthenticatorData(it.public, aaguid = AppleAppAttestEnvironment.DEVELOPMENT.aaguid) })
    }
    assertThrows<UntrustedAttestationException>("non-appattest AAGUID") {
        attempt(authData = { buildAppleAuthenticatorData(it.public, aaguid = ByteArray(16)) })
    }
    val devService = newService(
        pki,
        allowedAppleAppAttestEnvironments = setOf(AppleAppAttestEnvironment.PRODUCTION, AppleAppAttestEnvironment.DEVELOPMENT),
    )
    check(
        attempt(target = devService, authData = {
            buildAppleAuthenticatorData(it.public, aaguid = AppleAppAttestEnvironment.DEVELOPMENT.aaguid)
        }).state == WalletUnitState.ACTIVE,
    )
    // signCount must be exactly zero for an attestation.
    assertThrows<UntrustedAttestationException>("attestation signCount != 0") {
        attempt(authData = { buildAppleAuthenticatorData(it.public, signCount = 1) })
    }
    // credentialId must be SHA-256 of the attested public key.
    assertThrows<UntrustedAttestationException>("credentialId != SHA-256(publicKey)") {
        attempt(authData = { buildAppleAuthenticatorData(it.public, credentialId = sha256(byteArrayOf(1, 2, 3))) })
    }
    assertThrows<UntrustedAttestationException>("credentialId of a different key") {
        attempt(authData = {
            buildAppleAuthenticatorData(it.public, credentialId = sha256(uncompressedPoint(generateEcP256KeyPair().public)))
        })
    }
    // COSE key in authData must be the attested leaf key.
    assertThrows<UntrustedAttestationException>("COSE key differs from leaf key") {
        attempt(authData = { buildAppleAuthenticatorData(it.public, coseKey = generateEcP256KeyPair().public) })
    }
    // Attested-credential flag is required.
    assertThrows<UntrustedAttestationException>("missing AT flag") {
        attempt(authData = { buildAppleAuthenticatorData(it.public, flags = 0x00) })
    }
    // nonce = SHA-256(authData || clientDataHash): submitting different authData than the certificate covers fails.
    assertThrows<UntrustedAttestationException>("authData not covered by certificate nonce") {
        attempt(submittedAuthData = { signed -> signed.copyOf().also { it[it.lastIndex] = (it.last() + 1).toByte() } })
    }
    // Missing authData for iOS fails closed; authData on an Android platform is rejected.
    assertThrows<UntrustedAttestationException>("missing App Attest authData") {
        t = t.plusSeconds(1)
        val kp = generateEcP256KeyPair()
        val challenge = service.issueRegistrationChallenge(t, TEST_REQUESTER_BINDING)
        val chain = issueIosDeviceChain(pki, kp, challenge.challenge)
        val pop = signEcLowS(
            kp,
            WalletUnitLifecycleService.buildRegistrationPopPayload(
                challenge.challengeId, challenge.challengeHex, WalletPlatform.IOS_SECURE_ENCLAVE, "1.4.0", kp.public.encoded,
            ),
        )
        service.registerWalletUnit(challenge.challengeId, TEST_REQUESTER_BINDING, chain, WalletPlatform.IOS_SECURE_ENCLAVE, "1.4.0", kp.public.encoded, pop, t)
    }
    assertThrows<UntrustedAttestationException>("App Attest authData for Android platform") {
        t = t.plusSeconds(1)
        val kp = generateEcP256KeyPair()
        val challenge = service.issueRegistrationChallenge(t, TEST_REQUESTER_BINDING)
        val chain = issueAndroidDeviceChain(pki, kp, challenge.challenge)
        val pop = signEcLowS(
            kp,
            WalletUnitLifecycleService.buildRegistrationPopPayload(
                challenge.challengeId, challenge.challengeHex, WalletPlatform.ANDROID_STRONGBOX, "1.4.0", kp.public.encoded,
            ),
        )
        service.registerWalletUnit(
            challenge.challengeId, TEST_REQUESTER_BINDING, chain, WalletPlatform.ANDROID_STRONGBOX, "1.4.0", kp.public.encoded, pop, t,
            appleAuthenticatorData = buildAppleAuthenticatorData(kp.public),
        )
    }
}

private fun testM8ChallengeCapacityFailsClosed(pki: TestPki) {
    val store = InMemoryWalletUnitStateStore()
    val capacity = 4
    val service = WalletUnitLifecycleService(
        pinnedPlatformRoots = mapOf(
            WalletPlatform.ANDROID_STRONGBOX to setOf(pki.androidRootCert),
            WalletPlatform.ANDROID_TEE to setOf(pki.androidRootCert),
        ),
        serviceSigningKeyPair = pki.serviceKp,
        maxOutstandingChallenges = capacity,
        maxPendingChallengesPerSubject = 2,
        allowedAndroidPackageNames = setOf(TEST_WALLET_PACKAGE),
        allowedAndroidSigningCertDigestsSha256 = setOf(TEST_WALLET_SIGNING_DIGEST),
        stateStore = store,
    )
    val t0 = pki.baseNow
    val live = (0 until capacity).map { service.issueRegistrationChallenge(t0, "requester-$it", ttlSeconds = 60) }
    check(store.pendingRegistrationChallengeIds().size == capacity) { "state store seam does not hold issued challenges" }
    // At capacity with only live challenges: fail closed instead of evicting the oldest live challenge.
    assertThrows<ChallengeCapacityExceededException>("registration challenge capacity") {
        service.issueRegistrationChallenge(t0.plusSeconds(1), "requester-overflow", ttlSeconds = 60)
    }
    check(live.all { it.challengeId in store.pendingRegistrationChallengeIds() }) { "a live challenge was evicted at capacity" }
    // The oldest live challenge is still redeemable.
    val kp = generateEcP256KeyPair()
    val oldest = live.first()
    val chain = issueAndroidDeviceChain(pki, kp, oldest.challenge)
    val pop = signEcLowS(
        kp,
        WalletUnitLifecycleService.buildRegistrationPopPayload(
            oldest.challengeId, oldest.challengeHex, WalletPlatform.ANDROID_STRONGBOX, "1.4.0", kp.public.encoded,
        ),
    )
    val unit = service.registerWalletUnit(
        oldest.challengeId, "requester-0", chain, WalletPlatform.ANDROID_STRONGBOX, "1.4.0", kp.public.encoded, pop, t0.plusSeconds(2),
    )
    // Pruning expired challenges frees capacity.
    val afterExpiry = t0.plusSeconds(61)
    service.issueRegistrationChallenge(afterExpiry, "requester-after-expiry", ttlSeconds = 60)
    check(store.pendingRegistrationChallengeIds().size == 1)

    // Per-requester bound on pending registration challenges.
    service.issueRegistrationChallenge(afterExpiry, requesterBinding = "device-a")
    service.issueRegistrationChallenge(afterExpiry, requesterBinding = "device-a")
    assertThrows<ChallengeCapacityExceededException>("per-requester registration challenge bound") {
        service.issueRegistrationChallenge(afterExpiry, requesterBinding = "device-a")
    }
    service.issueRegistrationChallenge(afterExpiry, requesterBinding = "device-b")

    // Per-unit bound on pending rotation challenges, then global fail-closed capacity.
    val r1 = service.issueKeyRotationChallenge(unit.walletUnitId, afterExpiry, ttlSeconds = 60)
    service.issueKeyRotationChallenge(unit.walletUnitId, afterExpiry, ttlSeconds = 60)
    assertThrows<ChallengeCapacityExceededException>("per-unit rotation challenge bound") {
        service.issueKeyRotationChallenge(unit.walletUnitId, afterExpiry, ttlSeconds = 60)
    }
    check(r1.challengeId in store.pendingRotationChallengeIds()) { "live rotation challenge evicted" }
    check(service.issueKeyRotationChallenge(unit.walletUnitId, afterExpiry.plusSeconds(61)).walletUnitId == unit.walletUnitId)
}

private class AndroidRegistrationAttempt(
    val challenge: RegistrationChallenge,
    val keyPair: KeyPair,
    val chain: List<X509Certificate>,
    val pop: ByteArray,
)

private fun prepareAndroidRegistration(
    service: WalletUnitLifecycleService,
    pki: TestPki,
    requesterBinding: String,
    now: Instant,
    keyPair: KeyPair = generateEcP256KeyPair(),
): AndroidRegistrationAttempt {
    val challenge = service.issueRegistrationChallenge(now, requesterBinding)
    val chain = issueAndroidDeviceChain(pki, keyPair, challenge.challenge)
    val pop = signEcLowS(
        keyPair,
        WalletUnitLifecycleService.buildRegistrationPopPayload(
            challenge.challengeId, challenge.challengeHex, WalletPlatform.ANDROID_STRONGBOX, "1.4.0", keyPair.public.encoded,
        ),
    )
    return AndroidRegistrationAttempt(challenge, keyPair, chain, pop)
}

private fun WalletUnitLifecycleService.redeem(
    attempt: AndroidRegistrationAttempt,
    requesterBinding: String,
    now: Instant,
): WalletUnitRecord = registerWalletUnit(
    attempt.challenge.challengeId, requesterBinding, attempt.chain, WalletPlatform.ANDROID_STRONGBOX, "1.4.0",
    attempt.keyPair.public.encoded, attempt.pop, now,
)

private fun <T> withTempDirectory(block: (Path) -> T): T {
    val dir = Files.createTempDirectory("wus-state-")
    try {
        return block(dir)
    } finally {
        Files.walk(dir).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach(Files::delete) }
    }
}

/** Runs [attempt] on [threads] threads released together; returns (successes, InvalidChallengeException count). */
private fun raceSingleUse(threads: Int, attempt: () -> Unit): Pair<Int, Int> {
    val pool = Executors.newFixedThreadPool(threads)
    try {
        val ready = CountDownLatch(threads)
        val start = CountDownLatch(1)
        val successes = AtomicInteger()
        val rejections = AtomicInteger()
        val unexpected = ConcurrentLinkedQueue<Throwable>()
        val futures = (0 until threads).map {
            pool.submit(
                Runnable {
                    ready.countDown()
                    start.await()
                    try {
                        attempt()
                        successes.incrementAndGet()
                    } catch (_: InvalidChallengeException) {
                        rejections.incrementAndGet()
                    } catch (t: Throwable) {
                        unexpected.add(t)
                    }
                },
            )
        }
        check(ready.await(30, TimeUnit.SECONDS)) { "race threads did not start" }
        start.countDown()
        futures.forEach { it.get(60, TimeUnit.SECONDS) }
        check(unexpected.isEmpty()) { "unexpected failures during race: ${unexpected.map { "${it::class.simpleName}: ${it.message}" }}" }
        return successes.get() to rejections.get()
    } finally {
        pool.shutdownNow()
    }
}

private fun testAM12MandatoryRequesterBinding(pki: TestPki) {
    val service = newService(pki)
    val t0 = pki.baseNow
    // Issuance refuses blank or malformed requester bindings.
    for (bad in listOf("", " ", "has space", "line\nbreak", "tab\tbinding", "x".repeat(257), "non-ascii-ü")) {
        assertThrows<IllegalArgumentException>("invalid requester binding '${bad.take(16)}'") {
            service.issueRegistrationChallenge(t0, bad)
        }
    }
    // The store contract itself refuses an unbound reservation.
    assertThrows<IllegalArgumentException>("store reservation without binding") {
        InMemoryWalletUnitStateStore().reserveRegistrationChallenge(
            RegistrationChallenge("reg-direct", ByteArray(32), t0, t0.plusSeconds(60)), " ", t0, 4, 4,
        )
    }

    val attempt = prepareAndroidRegistration(service, pki, "session-alice", t0)
    // Redeeming under another binding is refused WITHOUT consuming the challenge (no third-party burn).
    assertThrows<InvalidChallengeException>("challenge redeemed under another requester binding") {
        service.redeem(attempt, "session-mallory", t0)
    }
    assertThrows<IllegalArgumentException>("blank requester binding on redemption") {
        service.redeem(attempt, "", t0)
    }
    val unit = service.redeem(attempt, "session-alice", t0.plusSeconds(1))
    check(unit.state == WalletUnitState.ACTIVE) { "bound challenge must be redeemable by its requester" }
    assertThrows<InvalidChallengeException>("bound challenge is single-use") {
        service.redeem(attempt, "session-alice", t0.plusSeconds(2))
    }
}

private fun testAM12ConcurrentSingleUseConsume(pki: TestPki) {
    val t0 = pki.baseNow
    val threads = 16

    fun raceStore(store: WalletUnitStateStore, label: String) {
        repeat(10) { round ->
            val challenge = RegistrationChallenge("reg-race-$label-$round", ByteArray(32) { it.toByte() }, t0, t0.plusSeconds(60))
            store.reserveRegistrationChallenge(challenge, "racer", t0, 64, 64)
            val (successes, rejections) = raceSingleUse(threads) {
                store.consumeRegistrationChallenge(challenge.challengeId, "racer", t0.plusSeconds(1))
            }
            check(successes == 1 && rejections == threads - 1) {
                "$label round $round: registration challenge consumed $successes times ($rejections rejections)"
            }
        }
    }

    raceStore(InMemoryWalletUnitStateStore(), "memory")
    withTempDirectory { dir ->
        FileWalletUnitStateStore(dir.resolve("race.state")).use { raceStore(it, "file") }
    }

    // Service level: concurrent registrations racing on one challenge produce exactly one unit.
    val store = InMemoryWalletUnitStateStore()
    val service = newService(pki, stateStore = store)
    val attempt = prepareAndroidRegistration(service, pki, TEST_REQUESTER_BINDING, t0)
    val units = ConcurrentLinkedQueue<WalletUnitRecord>()
    val (successes, rejections) = raceSingleUse(8) {
        units.add(service.redeem(attempt, TEST_REQUESTER_BINDING, t0.plusSeconds(1)))
    }
    check(successes == 1 && rejections == 7 && units.size == 1) {
        "registration challenge redeemed $successes times concurrently ($rejections rejections)"
    }

    // Rotation challenges are equally single-use under concurrency.
    val unitId = units.single().walletUnitId
    val rotation = service.issueKeyRotationChallenge(unitId, t0.plusSeconds(2))
    val (rotSuccesses, rotRejections) = raceSingleUse(threads) {
        store.consumeRotationChallenge(rotation.challengeId, unitId, t0.plusSeconds(3)) { }
    }
    check(rotSuccesses == 1 && rotRejections == threads - 1) {
        "rotation challenge consumed $rotSuccesses times concurrently ($rotRejections rejections)"
    }
}

private fun testAM12FileStoreRestartDurability(pki: TestPki) {
    val t0 = pki.baseNow
    withTempDirectory { dir ->
        val file = dir.resolve("wallet-units.state")
        val key1 = generateEcP256KeyPair()

        // Session 1: register, suspend (consumes an actor nonce), leave a bound challenge pending.
        lateinit var unitBefore: WalletUnitRecord
        lateinit var auditBefore: List<LifecycleAuditEntry>
        lateinit var auth: ActorAuthorization
        lateinit var pending: AndroidRegistrationAttempt
        FileWalletUnitStateStore(file).use { store ->
            val service = newService(pki, stateStore = store)
            val unit = registerValidAndroidUnit(service, pki, key1, t0)
            auth = makeActorAuth(
                "operator-sofia-01", pki.operatorKp, LifecycleOperatorRole.OPERATOR,
                "SUSPEND_WALLET_UNIT", unit.walletUnitId, "durability check", t0.plusSeconds(1),
            )
            unitBefore = service.suspendWalletUnit(unit.walletUnitId, "durability check", auth, t0.plusSeconds(1)).record
            auditBefore = service.getAuditLog(unit.walletUnitId)
            pending = prepareAndroidRegistration(service, pki, "session-restart", t0.plusSeconds(2))
        }
        check(Files.isRegularFile(file)) { "state file must exist after commits" }
        Files.list(dir).use { entries ->
            check(entries.noneMatch { it.fileName.toString().endsWith(".tmp") }) { "temporary state files must not linger" }
        }

        // Session 2: everything survives the restart.
        lateinit var secondUnit: WalletUnitRecord
        FileWalletUnitStateStore(file).use { store ->
            val service = newService(pki, stateStore = store)
            val reloaded = service.getWalletUnit(unitBefore.walletUnitId)
            check(reloaded == unitBefore) { "unit record changed across restart: $reloaded vs $unitBefore" }
            check(service.getAuditLog(unitBefore.walletUnitId) == auditBefore) { "audit log changed across restart" }
            // Actor nonce replay protection is durable.
            assertThrows<UnauthorizedActorException>("actor nonce replay after restart") {
                service.suspendWalletUnit(unitBefore.walletUnitId, "durability check", auth, t0.plusSeconds(3))
            }
            // Key fingerprints are durable.
            assertThrows<KeyReuseException>("initial key reuse after restart") {
                registerValidAndroidUnit(service, pki, key1, t0.plusSeconds(4))
            }
            // The pending challenge survives, stays bound, and is redeemable exactly once.
            check(pending.challenge.challengeId in store.pendingRegistrationChallengeIds()) { "pending challenge lost on restart" }
            assertThrows<InvalidChallengeException>("binding still enforced after restart") {
                service.redeem(pending, "session-other", t0.plusSeconds(5))
            }
            secondUnit = service.redeem(pending, "session-restart", t0.plusSeconds(5))
            check(secondUnit.statusListIndex != unitBefore.statusListIndex) { "status index reused after restart" }
        }

        // Session 3: the consumed challenge stays consumed; the second unit persisted.
        FileWalletUnitStateStore(file).use { store ->
            check(pending.challenge.challengeId !in store.pendingRegistrationChallengeIds()) { "consumed challenge resurrected" }
            val service = newService(pki, stateStore = store)
            assertThrows<InvalidChallengeException>("challenge replay after restart") {
                service.redeem(pending, "session-restart", t0.plusSeconds(6))
            }
            check(service.getWalletUnit(secondUnit.walletUnitId) == secondUnit) { "second unit not durable" }
            // A second writer on the same state file is refused while the first is open.
            assertThrows<IllegalStateException>("second writer on the same state file") {
                FileWalletUnitStateStore(file).close()
            }
        }
    }
}

private fun testAM12FileStoreCorruptionFailsClosed(pki: TestPki) {
    withTempDirectory { dir ->
        val file = dir.resolve("wallet-units.state")
        lateinit var unitId: String
        FileWalletUnitStateStore(file).use { store ->
            unitId = registerValidAndroidUnit(newService(pki, stateStore = store), pki, generateEcP256KeyPair(), pki.baseNow).walletUnitId
        }
        val good = Files.readAllBytes(file)
        val goodText = String(good, Charsets.US_ASCII)

        fun reseal(body: String): ByteArray =
            (body + "END\t" + WalletUnitLifecycleService.sha256Hex(body.toByteArray(Charsets.US_ASCII)) + "\n").toByteArray(Charsets.US_ASCII)

        val goodBody = goodText.substring(0, goodText.lastIndexOf("END\t"))

        fun expectCorrupt(description: String, bytes: ByteArray) {
            Files.write(file, bytes)
            assertThrows<WalletUnitStateCorruptedException>(description) {
                FileWalletUnitStateStore(file).close()
            }
            check(Files.readAllBytes(file).contentEquals(bytes)) { "$description: corrupt state must not be overwritten" }
        }

        expectCorrupt("empty file", ByteArray(0))
        expectCorrupt("garbage", "not a wallet unit state file\n".toByteArray(Charsets.US_ASCII))
        expectCorrupt("truncated", good.copyOf(good.size - 10))
        val flipAt = (good.size / 2 until good.size).first { good[it].toInt().toChar().isLetter() }
        expectCorrupt("flipped byte", good.copyOf().also { it[flipAt] = if (it[flipAt] == 'A'.code.toByte()) 'B'.code.toByte() else 'A'.code.toByte() })
        expectCorrupt("unknown version", goodText.replaceFirst("BGOW-WUS-STATE\t1\n", "BGOW-WUS-STATE\t2\n").toByteArray(Charsets.US_ASCII))
        expectCorrupt("unknown record type (resealed)", reseal(goodBody + "BOGUS\tAA\n"))
        expectCorrupt(
            "inconsistent status allocations (resealed)",
            reseal(goodBody.lines().filterNot { it.startsWith("IDX\t") }.joinToString("\n")),
        )

        // Restoring the intact file loads cleanly again.
        Files.write(file, good)
        FileWalletUnitStateStore(file).use { store ->
            check(newService(pki, stateStore = store).getWalletUnit(unitId).state == WalletUnitState.ACTIVE)
        }
    }
}

private fun rotateKey(
    service: WalletUnitLifecycleService,
    pki: TestPki,
    unit: WalletUnitRecord,
    oldKey: KeyPair,
    newKey: KeyPair,
    now: Instant,
): WalletUnitRecord {
    val challenge = service.issueKeyRotationChallenge(unit.walletUnitId, now)
    val payload = WalletUnitLifecycleService.buildKeyRotationPopPayload(
        unit.walletUnitId, challenge.challengeId, challenge.challengeHex, unit.activeKey.publicKeySha256Hex, newKey.public.encoded,
    )
    return service.rotateUnitKey(
        unit.walletUnitId, challenge.challengeId, newKey.public.encoded, issueAndroidDeviceChain(pki, newKey, challenge.challenge),
        proofOfPossessionByOldKey = signEcLowS(oldKey, payload),
        proofOfPossessionByNewKey = signEcLowS(newKey, payload),
        now = now,
    )
}

private fun testL5KeyRotationsAreBounded(pki: TestPki) {
    val rotationLimit = 18
    val service = newService(pki, maxKeyRotationsPerUnit = rotationLimit)
    val t0 = pki.baseNow
    val keys = List(rotationLimit + 1) { generateEcP256KeyPair() }
    var unit = registerValidAndroidUnit(service, pki, keys[0], t0)
    // A challenge issued below the limit cannot be redeemed past it either.
    val early = service.issueKeyRotationChallenge(unit.walletUnitId, t0.plusSeconds(1))
    repeat(rotationLimit) { i -> unit = rotateKey(service, pki, unit, keys[i], keys[i + 1], t0.plusSeconds(2L + i)) }
    check(unit.retiredKeys.size == 16)
    check(unit.retiredKeys.first().publicKeyDer.contentEquals(keys[2].public.encoded))
    check(unit.activeKey.keyId.startsWith("key-19-"))
    assertThrows<InvalidStateTransitionException>("challenge past the rotation limit") {
        service.issueKeyRotationChallenge(unit.walletUnitId, t0.plusSeconds(30))
    }
    val extra = generateEcP256KeyPair()
    assertThrows<InvalidStateTransitionException>("rotation past the rotation limit") {
        service.rotateUnitKey(
            unit.walletUnitId, early.challengeId, extra.public.encoded, issueAndroidDeviceChain(pki, extra, early.challenge),
            ByteArray(8), ByteArray(8), t0.plusSeconds(30),
        )
    }
    check(service.getWalletUnit(unit.walletUnitId) == unit) { "a refused rotation must change nothing" }
}

private fun testFullUnitCapacityFitsStateFile(pki: TestPki) {
    val now = pki.baseNow
    val service = newService(pki)
    val sample = registerValidAndroidUnit(service, pki, generateEcP256KeyPair(), now)
    val state = WalletUnitStateData()
    val limit = WalletUnitLifecycleService.DEFAULT_STATUS_LIST_CAPACITY
    repeat(limit) { index ->
        val id = "wua-${UUID(0, index.toLong())}"
        val der = sample.activeKey.publicKeyDer.also { bytes ->
            java.nio.ByteBuffer.wrap(bytes).putInt(bytes.size - Int.SIZE_BYTES, index)
        }
        val fingerprint = WalletUnitLifecycleService.sha256Hex(der)
        val leaf = WalletUnitLifecycleService.sha256Hex("leaf-$index".toByteArray())
        val key = WalletUnitKeyRecord("key-1-${fingerprint.take(12)}", der, fingerprint, now)
        state.units[id] = sample.copy(walletUnitId = id, statusListIndex = index, activeKey = key, attestationLeafSha256Hex = leaf)
        state.seenKeyFingerprints += fingerprint
        state.seenAttestationLeafFingerprints += leaf
        state.allocatedStatusIndices += index
    }
    val encoded = WalletUnitStateCodec.encode(state)
    check(encoded.size + 3072L * limit < FileWalletUnitStateStore.MAX_STATE_FILE_BYTES)
    val recovered = WalletUnitStateCodec.decode(encoded)
    check(recovered.units.size == limit)
    val store = WalletUnitStateEngine(recovered)
    assertThrows<WalletUnitStateCapacityException>("one beyond the maximum wallet unit count") {
        store.registerUnit(StatusIndexAllocator { _, _ -> error("capacity check must precede allocation") }, 1) {
            error("capacity check must precede record creation")
        }
    }
}

private fun testL5RevocationHeadroom(pki: TestPki) {
    val t0 = pki.baseNow
    fun auth(action: String, unit: WalletUnitRecord, reason: String) = makeActorAuth(
        "operator-sofia-01", pki.operatorKp, LifecycleOperatorRole.OPERATOR, action, unit.walletUnitId, reason, t0.plusSeconds(5),
    )
    withTempDirectory { dir ->
        val file = dir.resolve("wallet-units.state")
        val maxBytes = 64L * 1024
        val units = mutableListOf<WalletUnitRecord>()
        val keys = mutableListOf<KeyPair>()
        FileWalletUnitStateStore(file, maxBytes, minimumHeadroomBytes = 8L * 1024).use { store ->
            val service = newService(pki, stateStore = store)
            var refused = false
            while (!refused) {
                val key = generateEcP256KeyPair()
                try {
                    units += registerValidAndroidUnit(service, pki, key, t0)
                    keys += key
                } catch (_: WalletUnitStateCapacityException) {
                    refused = true
                }
                check(units.size < 100) { "the soft cap never refused a registration" }
            }
            check(units.size >= 2) { "expected several units below the soft cap, got ${units.size}" }
            // Fill what is left below the soft cap, then every other growing mutation fails closed.
            var filled = 0
            assertThrows<WalletUnitStateCapacityException>("challenge growth at the soft cap") {
                while (true) {
                    service.issueRegistrationChallenge(t0, "filler-${filled++}")
                }
            }
            val before = Files.readAllBytes(file)
            val full = units.first()
            assertThrows<WalletUnitStateCapacityException>("rotation at the soft cap") {
                rotateKey(service, pki, full, keys.first(), generateEcP256KeyPair(), t0.plusSeconds(5))
            }
            assertThrows<WalletUnitStateCapacityException>("suspension at the soft cap") {
                service.suspendWalletUnit(full.walletUnitId, "full", auth("SUSPEND_WALLET_UNIT", full, "full"), t0.plusSeconds(5))
            }
            check(Files.readAllBytes(file).contentEquals(before)) { "a refused mutation must not change durable state" }

            // Every unit can still be revoked, each with the largest admitted reason.
            val longest = "\"".repeat(WalletUnitLifecycleService.MAX_REVOCATION_REASON_BYTES)
            assertThrows<IllegalArgumentException>("oversized revocation reason") {
                service.revokeAndRequestRemoteWipe(
                    full.walletUnitId, longest + "x", auth("REVOKE_AND_REQUEST_REMOTE_WIPE", full, longest + "x"), t0.plusSeconds(5),
                )
            }
            units.forEach { unit ->
                val previous = Files.size(file)
                val result = service.revokeAndRequestRemoteWipe(
                    unit.walletUnitId, longest, auth("REVOKE_AND_REQUEST_REMOTE_WIPE", unit, longest), t0.plusSeconds(5),
                )
                check(result.record.state == WalletUnitState.REVOKED)
                val growth = Files.size(file) - previous
                check(growth <= 3_072) { "one revocation grew the state by $growth bytes, above its reserve" }
            }
            check(Files.size(file) <= maxBytes)
            // A repeated revocation is no revocation: it must not spend the reserve on nonces.
            val atEnd = Files.size(file)
            repeat(3) {
                val repeated = runCatching {
                    service.revokeAndRequestRemoteWipe(
                        full.walletUnitId, "again", auth("REVOKE_AND_REQUEST_REMOTE_WIPE", full, "again"), t0.plusSeconds(5),
                    )
                }.exceptionOrNull()
                check(repeated is WalletUnitStateCapacityException || repeated is InvalidStateTransitionException) { "got $repeated" }
            }
            check(Files.size(file) == atEnd || Files.size(file) <= maxBytes - 8L * 1024)
        }
        FileWalletUnitStateStore(file, maxBytes, minimumHeadroomBytes = 8L * 1024).use { store ->
            val service = newService(pki, stateStore = store)
            check(units.all { service.getWalletUnit(it.walletUnitId).state == WalletUnitState.REVOKED }) { "revocations not durable" }
        }
    }
}

fun main() {
    val pki = createTestPki()
    testFullLifecyclePositiveFlow(pki)
    testC3RegistrationHardening(pki)
    testH5RotationAndActorAuthorization(pki)
    testRandomizedStatusIndexAllocation(pki)
    testHigh5AndroidTeeEnforcedAndRevokedSerial(pki)
    testHigh6FailClosedActorNonceCapacity(pki)
    testM6AppleAppAttestFullVerification(pki)
    testM8ChallengeCapacityFailsClosed(pki)
    testAM12MandatoryRequesterBinding(pki)
    testAM12ConcurrentSingleUseConsume(pki)
    testAM12FileStoreRestartDurability(pki)
    testAM12FileStoreCorruptionFailsClosed(pki)
    testL5KeyRotationsAreBounded(pki)
    testFullUnitCapacityFitsStateFile(pki)
    testL5RevocationHeadroom(pki)
    println("WalletUnitLifecycleServiceTest: ALL PASSED")
}
