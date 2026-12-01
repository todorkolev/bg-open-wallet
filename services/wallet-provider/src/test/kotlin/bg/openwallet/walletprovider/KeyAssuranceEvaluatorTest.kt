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
    testAppleSecureEnclaveAssurance()
    testCertifiedRemoteHsmWscdAssurance()
    testEndToEndWalletProviderKaAssuranceLevels()
}

private const val WSCD_CERT_OID = "1.3.6.1.4.1.58442.1.1"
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

    val challenge = "bgow-remote-hsm-wscd-challenge-2026-08-24".toByteArray(StandardCharsets.UTF_8)
    val validSignature = signDer(bundle.wscdKey.private, challenge)

    // 1. Valid certified Remote HSM WSCD -> HIGH (iso_18045_high)
    val high = KeyAssuranceEvaluator.evaluate(
        HardwareKeyEvidence.CertifiedRemoteHsmWscdEvidence(
            wscdCertificate = bundle.wscdCert,
            wscdCertificationOid = WSCD_CERT_OID,
            hsmAttestationSignature = validSignature,
            signedChallenge = challenge,
            hsmTrustAnchors = listOf(bundle.anchorCert),
            fipsOrCcEal4PlusVerified = true,
        ),
        evalNow,
    )
    check(high.keyStorage == KeyAssuranceLevel.HIGH)
    check(high.keyStorage.wireValue == "iso_18045_high")
    check(high.userAuthentication == KeyAssuranceLevel.HIGH)
    check(high.userAuthentication.wireValue == "iso_18045_high")
    check(high.wscdCertified)

    // 2. Tampered signature -> rejected
    val tamperedSig = validSignature.copyOf().also { it[it.lastIndex] = (it[it.lastIndex].toInt() xor 0xFF).toByte() }
    expectWpError("WUA_WSCD_SIGNATURE_INVALID") {
        KeyAssuranceEvaluator.evaluate(
            HardwareKeyEvidence.CertifiedRemoteHsmWscdEvidence(
                wscdCertificate = bundle.wscdCert,
                wscdCertificationOid = WSCD_CERT_OID,
                hsmAttestationSignature = tamperedSig,
                signedChallenge = challenge,
                hsmTrustAnchors = listOf(bundle.anchorCert),
                fipsOrCcEal4PlusVerified = true,
            ),
            evalNow,
        )
    }

    // 3. Untrusted anchor -> rejected
    expectWpError("WUA_WSCD_UNTRUSTED_ANCHOR") {
        KeyAssuranceEvaluator.evaluate(
            HardwareKeyEvidence.CertifiedRemoteHsmWscdEvidence(
                wscdCertificate = bundle.wscdCert,
                wscdCertificationOid = WSCD_CERT_OID,
                hsmAttestationSignature = validSignature,
                signedChallenge = challenge,
                hsmTrustAnchors = listOf(foreignBundle.anchorCert),
                fipsOrCcEal4PlusVerified = true,
            ),
            evalNow,
        )
    }

    // 4. Missing WSCD certification OID in certificate -> rejected
    val noOidSig = signDer(noOidBundle.wscdKey.private, challenge)
    expectWpError("WUA_WSCD_OID_INVALID") {
        KeyAssuranceEvaluator.evaluate(
            HardwareKeyEvidence.CertifiedRemoteHsmWscdEvidence(
                wscdCertificate = noOidBundle.wscdCert,
                wscdCertificationOid = WSCD_CERT_OID,
                hsmAttestationSignature = noOidSig,
                signedChallenge = challenge,
                hsmTrustAnchors = listOf(noOidBundle.anchorCert),
                fipsOrCcEal4PlusVerified = true,
            ),
            evalNow,
        )
    }

    // 5. FIPS / CC EAL4+ not verified -> rejected
    expectWpError("WUA_WSCD_CERTIFICATION_REQUIRED") {
        KeyAssuranceEvaluator.evaluate(
            HardwareKeyEvidence.CertifiedRemoteHsmWscdEvidence(
                wscdCertificate = bundle.wscdCert,
                wscdCertificationOid = WSCD_CERT_OID,
                hsmAttestationSignature = validSignature,
                signedChallenge = challenge,
                hsmTrustAnchors = listOf(bundle.anchorCert),
                fipsOrCcEal4PlusVerified = false,
            ),
            evalNow,
        )
    }
}

private fun testEndToEndWalletProviderKaAssuranceLevels() {
    val clock = Clock.fixed(evalNow, ZoneOffset.UTC)
    val callbackSecret = ByteArray(32) { (it + 3).toByte() }
    val adapterKey = generateP256()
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
            deviceEvidenceSignature = signDer(adapterKey.private, deviceEvidenceBytes),
        ),
    )

    fun registerNonce(): IssuerNonce {
        val payload = Json.objectOf(
            "account_handle" to Json.quote(activation.accountHandle),
            "issuance_kind" to Json.quote(IssuanceKind.PID_MDOC.name),
            "issuer" to Json.quote("https://pid.bg-open-wallet.test"),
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

    fun buildIssueCommand(nonce: IssuerNonce): IssueCommand {
        val processId = SecureValues().id128()
        val targetKeys = listOf(generateP256().public.toTestJwk())
        val evidence = targetKeyEvidence(
            adapterKey, prodConfig.runId, nonce.unitHandle, processId, nonce.nonce, targetKeys, evalNow,
        )
        return IssueCommand(
            unitAuthorization = activation.sessionToken!!,
            processId = processId,
            kind = IssuanceKind.PID_MDOC,
            issuer = nonce.issuer,
            nonce = nonce.nonce,
            targetKeys = targetKeys,
            requestDigest = Encoding.sha256Hex("req-$processId".toByteArray(StandardCharsets.UTF_8)),
            deviceEvidence = evidence,
        )
    }

    fun decodeKaPayload(compactJwt: String): JsonValue.Object = Json.parse(
        Encoding.decodeBase64Url(compactJwt.split('.')[1]).toString(StandardCharsets.UTF_8),
    ) as JsonValue.Object

    // 1. Production mode WITHOUT evaluated assurance must fail closed (never silently emit iso_18045_high!)
    val nonceNoEvidence = registerNonce()
    expectWpError("WUA_KEY_ASSURANCE_EVIDENCE_REQUIRED") {
        service.issue(buildIssueCommand(nonceNoEvidence))
    }

    // 2. Forged uncertified HIGH EvaluatedKeyAssurance must fail closed!
    expectWpError("WUA_UNVERIFIED_HIGH_ASSURANCE_REJECTED") {
        service.issue(
            buildIssueCommand(nonceNoEvidence),
            evaluatedAssurance = EvaluatedKeyAssurance(
                keyStorage = KeyAssuranceLevel.HIGH,
                userAuthentication = KeyAssuranceLevel.HIGH,
                wscdCertified = false,
            ),
        )
    }

    // 3. StrongBox hardware evidence emits iso_18045_moderate (NOT iso_18045_high!)
    val strongBoxResult = service.issueWithHardwareEvidence(
        buildIssueCommand(nonceNoEvidence),
        HardwareKeyEvidence.AndroidKeyAttestationEvidence(
            securityLevel = AndroidSecurityLevel.STRONGBOX,
            verifiedBootLocked = true,
            biometricStrongRequired = true,
            osPatchLevel = 202608,
        ),
    )
    val strongBoxPayload = decodeKaPayload(strongBoxResult.ka.compactJwt)
    check(strongBoxPayload.fields["key_storage"] == JsonValue.Array(listOf(JsonValue.StringValue("iso_18045_moderate"))))
    check(strongBoxPayload.fields["user_authentication"] == JsonValue.Array(listOf(JsonValue.StringValue("iso_18045_moderate"))))

    // 4. Verified Certified Remote HSM WSCD emits iso_18045_high!
    val nonceHsm = registerNonce()
    val wscdBundle = generateWscdCertBundle(evalNow, extensionOid = WSCD_CERT_OID)
    val hsmChallenge = "hsm-attest-${nonceHsm.nonce}".toByteArray(StandardCharsets.UTF_8)
    val hsmResult = service.issueWithHardwareEvidence(
        buildIssueCommand(nonceHsm),
        HardwareKeyEvidence.CertifiedRemoteHsmWscdEvidence(
            wscdCertificate = wscdBundle.wscdCert,
            wscdCertificationOid = WSCD_CERT_OID,
            hsmAttestationSignature = signDer(wscdBundle.wscdKey.private, hsmChallenge),
            signedChallenge = hsmChallenge,
            hsmTrustAnchors = listOf(wscdBundle.anchorCert),
            fipsOrCcEal4PlusVerified = true,
        ),
    )
    val hsmPayload = decodeKaPayload(hsmResult.ka.compactJwt)
    check(hsmPayload.fields["key_storage"] == JsonValue.Array(listOf(JsonValue.StringValue("iso_18045_high"))))
    check(hsmPayload.fields["user_authentication"] == JsonValue.Array(listOf(JsonValue.StringValue("iso_18045_high"))))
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

private fun signDer(privateKey: PrivateKey, data: ByteArray): ByteArray = Signature.getInstance("SHA256withECDSA").run {
    initSign(privateKey)
    update(data)
    sign()
}

private fun generateWscdCertBundle(now: Instant, extensionOid: String?): WscdCertBundle {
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
    )
    val wscdCert = buildSelfOrIssuedCert(
        subjectCn = "BGOW Remote HSM WSCD Signer",
        key = wscdKey,
        issuerCert = anchorCert,
        issuerKey = anchorKey,
        isCa = false,
        extensionOid = extensionOid,
        now = now,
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
): X509Certificate {
    val subject = X500Principal("CN=$subjectCn").encoded
    val issuer = issuerCert?.subjectX500Principal?.encoded ?: subject
    val sigAlg = derSeq(derOid("1.2.840.10045.4.3.2"))
    val keyUsageByte = if (isCa) 0x06 else 0x80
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
    val signature = signDer(issuerKey.private, tbs)
    val certDer = derSeq(tbs, sigAlg, derTag(0x03, byteArrayOf(0) + signature))
    return CertificateFactory.getInstance("X.509").generateCertificate(certDer.inputStream()) as X509Certificate
}

private fun derSeq(vararg items: ByteArray): ByteArray = derTag(0x30, concat(*items))
private fun derExplicit(tagNum: Int, inner: ByteArray): ByteArray = derTag(0xA0 or tagNum, inner)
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
