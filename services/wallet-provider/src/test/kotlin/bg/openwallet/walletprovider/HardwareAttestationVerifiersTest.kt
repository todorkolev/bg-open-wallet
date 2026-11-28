package bg.openwallet.walletprovider

import java.math.BigInteger
import java.nio.ByteBuffer
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Base64
import java.util.concurrent.atomic.AtomicLong
import javax.security.auth.x500.X500Principal

internal fun hardwareAttestationTests(): Map<String, () -> Unit> = linkedMapOf(
    "hardware-android-keymaster-and-keymint" to ::androidVersions,
    "hardware-android-software-and-key-policy" to ::androidKeyPolicy,
    "hardware-android-boot-and-binding" to ::androidBootAndBinding,
    "hardware-android-certificate-path" to ::androidCertificatePath,
    "hardware-android-strict-der" to ::androidStrictDer,
    "hardware-apple-environments" to ::appleEnvironments,
    "hardware-apple-attestation-binding" to ::appleAttestationBinding,
    "hardware-apple-attestation-chain-and-encoding" to ::appleAttestationChainAndEncoding,
    "hardware-apple-assertion" to ::appleAssertions,
    "hardware-apple-assertion-refusals" to ::appleAssertionRefusals,
    "hardware-device-evidence-separation" to ::hardwareEvidenceSeparation,
)

private val verificationTime = Instant.parse("2026-08-24T12:00:00Z")
private val challenge = ByteArray(32) { it.toByte() }
private val clientDataHash = sha256(challenge)
private const val APP_ID = "TEAM123456.bg.openwallet.test"
private const val ANDROID_INVALID = "WUA_ANDROID_KEY_ATTESTATION_INVALID"
private const val APPLE_INVALID = "WUA_APP_ATTEST_INVALID"
private const val ASSERTION_INVALID = "WUA_APP_ATTEST_ASSERTION_INVALID"
private val productionAaguid = "appattest".toByteArray().copyOf(16)
private val developmentAaguid = "appattestdevelop".toByteArray()
private const val androidExtension = "1.3.6.1.4.1.11129.2.1.17"
private const val appleExtension = "1.2.840.113635.100.8.2"

private fun androidVersions() {
    val ca = AttestationTestChain()
    val verifier = AndroidKeyAttestationVerifier(listOf(ca.root.certificate))
    for ((schema, keymaster) in listOf(1 to 2, 2 to 3, 3 to 4, 4 to 41, 100 to 100, 200 to 200, 300 to 300, 400 to 400)) {
        val level = if (schema == 3 || schema == 300) 2 else 1
        val chain = ca.android(androidDescription(schema, keymaster, level))
        val result = verifier.verify(chain, challenge, verificationTime, ca.spki)
        check(result.securityLevel == AndroidAttestationSecurityLevel.entries[level])
        check(result.verifiedBootState == AndroidVerifiedBootState.VERIFIED && result.deviceLocked)
        check(result.osPatchLevel == 202608 && result.bootPatchLevel == 20260805.takeIf { schema >= 3 })
        check(result.assuranceClaim == "NONE")
        check(result.leafPublicKeySpkiDer.contentEquals(ca.spki))
        result.leafPublicKeySpkiDer.fill(0)
        check(result.leafPublicKeySpkiDer.contentEquals(ca.spki))
    }
    val chainWithRoot = ca.android() + listOf(ca.root.certificate.encoded)
    check(verifier.verify(chainWithRoot, challenge, verificationTime).deviceLocked)
}

private fun androidKeyPolicy() {
    val ca = AttestationTestChain()
    val verifier = AndroidKeyAttestationVerifier(listOf(ca.root.certificate))
    val invalidDescriptions = mapOf(
        "software attestation" to androidDescription(level = 0, keymasterLevel = 1),
        "software key" to androidDescription(keymasterLevel = 0),
        "unknown level" to androidDescription(level = 3),
        "imported key" to androidDescription(origin = 2),
        "no signing purpose" to androidDescription(purpose = 1),
        "algorithm" to androidDescription(algorithm = 1),
        "key size" to androidDescription(size = 384),
        "curve" to androidDescription(curve = 2),
        "inconsistent version" to androidDescription(schema = 3, keymaster = 300),
        "unsupported schema" to androidDescription(schema = 500, keymaster = 500),
        "software authorization substitution" to androidDescription(hardwareEnforced = false),
    )
    invalidDescriptions.forEach { (scenario, description) ->
        hardwareRejected(ANDROID_INVALID, scenario) { verifier.verify(ca.android(description), challenge, verificationTime) }
    }
    val strongBoxOnly = AndroidKeyAttestationVerifier(
        listOf(ca.root.certificate), allowedSecurityLevels = setOf(AndroidAttestationSecurityLevel.STRONGBOX),
    )
    hardwareRejected(ANDROID_INVALID, "TEE excluded by policy") {
        strongBoxOnly.verify(ca.android(), challenge, verificationTime)
    }
    val p384 = AttestationTestChain(leafKey = attestationKeyPair("secp384r1"))
    hardwareRejected(ANDROID_INVALID, "actual leaf curve") {
        AndroidKeyAttestationVerifier(listOf(p384.root.certificate)).verify(p384.android(), challenge, verificationTime)
    }
}

private fun androidBootAndBinding() {
    val ca = AttestationTestChain()
    val verifier = AndroidKeyAttestationVerifier(listOf(ca.root.certificate))
    val unlocked = ca.android(androidDescription(locked = false))
    hardwareRejected(ANDROID_INVALID, "unlocked bootloader") { verifier.verify(unlocked, challenge, verificationTime) }
    for (state in 1..3) {
        hardwareRejected(ANDROID_INVALID, "boot state $state") {
            verifier.verify(ca.android(androidDescription(boot = state)), challenge, verificationTime)
        }
    }
    val chain = ca.android()
    hardwareRejected(ANDROID_INVALID, "challenge mismatch") {
        verifier.verify(chain, ByteArray(32), verificationTime)
    }
    hardwareRejected(ANDROID_INVALID, "holder key mismatch") {
        verifier.verify(chain, challenge, verificationTime, attestationKeyPair().public.encoded)
    }
}

private fun androidCertificatePath() {
    val ca = AttestationTestChain()
    val chain = ca.android()
    val verifier = AndroidKeyAttestationVerifier(listOf(ca.root.certificate))
    val foreign = AttestationTestChain()
    val invalidPaths = mapOf(
        "untrusted root" to foreign.android(),
        "tampered leaf" to listOf(chain.first().flipLastBit(), chain[1]),
        "tampered intermediate" to listOf(chain.first(), chain[1].flipLastBit()),
        "wrong order" to chain.reversed(),
        "duplicate cert" to chain + listOf(chain.last()),
        "different included root" to chain + listOf(foreign.root.certificate.encoded),
        "trailing certificate bytes" to listOf(chain.first() + 0.toByte(), chain[1]),
        "expired leaf" to ca.android(leafNotAfter = verificationTime.minusSeconds(1)),
        "leaf key usage" to ca.android(leafUsage = 0x20),
        "chain size" to List(9) { chain.first() },
        "chain byte budget" to listOf(ByteArray(65536), chain[1]),
    )
    invalidPaths.forEach { (scenario, invalidPath) ->
        hardwareRejected(ANDROID_INVALID, scenario) { verifier.verify(invalidPath, challenge, verificationTime) }
    }
    val restricted = AttestationTestChain(rootPathLength = 0)
    hardwareRejected(ANDROID_INVALID, "pinned root pathLen") {
        AndroidKeyAttestationVerifier(listOf(restricted.root.certificate))
            .verify(restricted.android(), challenge, verificationTime)
    }
    val revoked = AndroidKeyAttestationVerifier(listOf(ca.root.certificate), setOf(ca.intermediate.certificate.serialNumber))
    hardwareRejected(ANDROID_INVALID, "revoked intermediate") { revoked.verify(chain, challenge, verificationTime) }
    val repeatedExtension = AttestationTestChain(intermediateAttestation = androidExtension to androidDescription())
    hardwareRejected(ANDROID_INVALID, "attestation extension repeated in intermediate") {
        AndroidKeyAttestationVerifier(listOf(repeatedExtension.root.certificate))
            .verify(repeatedExtension.android(), challenge, verificationTime)
    }
}

private fun androidStrictDer() {
    val ca = AttestationTestChain()
    val verifier = AndroidKeyAttestationVerifier(listOf(ca.root.certificate))
    val valid = androidDescription()
    val invalidExtensions = mapOf(
        "truncated sequence" to valid.copyOf(valid.size - 1),
        "trailing bytes" to valid + 0.toByte(),
        "non-minimal integer" to androidDescription(encodedSchema = byteArrayOf(2, 3, 0, 1, 44)),
        "non-minimal length" to androidDescription(encodedSchema = byteArrayOf(2, 0x81.toByte(), 2, 1, 44)),
        "non-canonical boolean" to androidDescription(encodedLocked = byteArrayOf(1, 1, 1)),
        "duplicate explicit tag" to androidDescription(extraParameters = explicit(719, integer(20260805))),
        "invalid field in software list" to androidDescription(software = sequence(explicit(701, octets(byteArrayOf(1))))),
        "trailing explicit data" to androidDescription(extraParameters = explicit(720, byteArrayOf(5, 0, 5, 0))),
        "SET OF not in DER order" to androidDescription(encodedPurpose = der(0x31, integer(3) + integer(2))),
        "wrong sequence shape" to octets(valid),
    )
    invalidExtensions.forEach { (scenario, extension) ->
        hardwareRejected(ANDROID_INVALID, scenario) { verifier.verify(ca.android(extension), challenge, verificationTime) }
    }
}

private fun appleEnvironments() {
    val ca = AttestationTestChain()
    val verifier = AppleAppAttestVerifier(listOf(ca.root.certificate), APP_ID, AppleAppAttestEnvironment.entries.toSet())
    val developmentAuthData = ca.appleAuthData(aaguid = developmentAaguid, flags = 0xc0) + cborMap(
        "apple_validation_category_01" to byteArrayOf(3),
        "apple_bundle_version_01" to cborText("1"),
    )
    val fixtures = listOf(
        AppleAppAttestEnvironment.PRODUCTION to ca.apple(),
        AppleAppAttestEnvironment.DEVELOPMENT to ca.apple(developmentAuthData),
    )
    for ((environment, attestation) in fixtures) {
        val result = verifier.verifyAttestation(attestation, clientDataHash, ca.appleKeyId, verificationTime)
        check(result.environment == environment && result.signCount == 0L)
        check(result.signalRole == "APP_INTEGRITY_RISK_SIGNAL" && result.assuranceClaim == "NONE")
        check(result.keyId == ca.appleKeyId && result.leafPublicKeySpkiDer.contentEquals(ca.spki))
        result.leafPublicKeySpkiDer.fill(0)
        check(result.leafPublicKeySpkiDer.contentEquals(ca.spki))
    }
    hardwareRejected(APPLE_INVALID, "development credential in production") {
        AppleAppAttestVerifier(listOf(ca.root.certificate), APP_ID)
            .verifyAttestation(fixtures.last().second, clientDataHash, ca.appleKeyId, verificationTime)
    }
}

private fun appleAttestationBinding() {
    val ca = AttestationTestChain()
    val verifier = AppleAppAttestVerifier(listOf(ca.root.certificate), APP_ID)
    val invalidAttestations = mapOf(
        "RP ID hash" to ca.apple(ca.appleAuthData(appId = "TEAM123456.bg.openwallet.wrong")),
        "AAGUID" to ca.apple(ca.appleAuthData(aaguid = ByteArray(16))),
        "initial counter" to ca.apple(ca.appleAuthData(signCount = 1)),
        "missing attested-credential flag" to ca.apple(ca.appleAuthData(flags = 0)),
        "credential ID binding" to ca.apple(ca.appleAuthData(credentialId = ByteArray(32))),
        "credential ID length" to ca.apple(ca.appleAuthData(credentialId = ByteArray(31))),
        "COSE key binding" to ca.apple(ca.appleAuthData(coseKey = AttestationTestChain().coseKey())),
        "trailing authenticator data" to ca.apple(ca.appleAuthData() + 0.toByte()),
        "nonce" to ca.apple(nonce = ByteArray(32)),
        "nonce extension DER" to ca.apple(nonceExtension = sequence(explicit(1, octets(ByteArray(32)) + byteArrayOf(5, 0)))),
    )
    invalidAttestations.forEach { (scenario, attestation) ->
        hardwareRejected(APPLE_INVALID, scenario) {
            verifier.verifyAttestation(attestation, clientDataHash, ca.appleKeyId, verificationTime)
        }
    }
    hardwareRejected(APPLE_INVALID, "keyId mismatch") {
        verifier.verifyAttestation(ca.apple(), clientDataHash, Base64.getEncoder().encodeToString(ByteArray(32)), verificationTime)
    }
    hardwareRejected(APPLE_INVALID, "client challenge mismatch") {
        verifier.verifyAttestation(ca.apple(), ByteArray(32), ca.appleKeyId, verificationTime)
    }
}

private fun appleAttestationChainAndEncoding() {
    val ca = AttestationTestChain()
    val verifier = AppleAppAttestVerifier(listOf(ca.root.certificate), APP_ID)
    val valid = ca.apple()
    val invalidAttestations = mapOf(
        "untrusted root" to AttestationTestChain(leafKey = ca.leafKey).apple(),
        "trailing CBOR" to valid + 0.toByte(),
        "truncated CBOR" to valid.copyOf(valid.size - 1),
        "nonminimal map length" to byteArrayOf(0xb8.toByte(), 3) + valid.copyOfRange(1, valid.size),
        "duplicate fmt" to byteArrayOf(0xa4.toByte()) + valid.copyOfRange(1, valid.size) + cborText("fmt") + cborText("apple-appattest"),
        "indefinite map" to byteArrayOf(0xbf.toByte()) + valid.copyOfRange(1, valid.size) + 0xff.toByte(),
        "excessive nesting" to ByteArray(20) { 0x81.toByte() } + valid,
        "attestation byte budget" to ByteArray(128 * 1024 + 1),
        "malformed format field" to cborMap("fmt" to cborBytes(byteArrayOf(1)), "attStmt" to cborMap(), "authData" to cborBytes(challenge)),
    )
    invalidAttestations.forEach { (scenario, attestation) ->
        hardwareRejected(APPLE_INVALID, scenario) {
            verifier.verifyAttestation(attestation, clientDataHash, ca.appleKeyId, verificationTime)
        }
    }
}

private fun appleAssertions() {
    val ca = AttestationTestChain()
    val verifier = AppleAppAttestVerifier(listOf(ca.root.certificate), APP_ID)
    val enrollment = verifier.verifyAttestation(ca.apple(), clientDataHash, ca.appleKeyId, verificationTime)
    // Use different challenge hashes and cross the signed Int boundary.
    val counters = listOf(1L, 2L, 0x80000000L, 0xffffffffL)
    var previous = enrollment.signCount
    for (counter in counters) {
        val hash = sha256(ByteBuffer.allocate(8).putLong(counter).array())
        val authenticatorData = assertionHeader(counter, flags = 0x80) + cborMap("bundleVersion" to cborText("2"))
        val assertion = ca.appleAssertion(authenticatorData, hash = hash)
        previous = verifier.verifyAssertion(assertion, hash, enrollment.leafPublicKeySpkiDer, previous)
        check(previous == counter)
    }
}

private fun appleAssertionRefusals() {
    val ca = AttestationTestChain()
    val verifier = AppleAppAttestVerifier(listOf(ca.root.certificate), APP_ID)
    val valid = ca.appleAssertion(assertionHeader(2))
    val invalidAssertions = mapOf(
        "counter replay" to (valid to 2L),
        "counter rollback" to (valid to 3L),
        "zero counter" to (ca.appleAssertion(assertionHeader(0)) to 0L),
        "wrong RP ID" to (ca.appleAssertion(assertionHeader(2, appId = "TEAM123456.bg.openwallet.wrong")) to 1L),
        "attested-credential flag" to (ca.appleAssertion(assertionHeader(2, flags = 0x40)) to 1L),
        "invalid extension encoding" to (ca.appleAssertion(assertionHeader(2, flags = 0x80) + cborText("not-map")) to 1L),
        "authenticator data with trailing bytes" to (ca.appleAssertion(assertionHeader(2) + 0.toByte()) to 1L),
        "forged signature" to (ca.appleAssertion(assertionHeader(2), signingKey = attestationKeyPair().private) to 1L),
        "trailing CBOR" to ((valid + 0.toByte()) to 1L),
        "previous counter out of range" to (valid to -1L),
    )
    invalidAssertions.forEach { (scenario, fixture) ->
        hardwareRejected(ASSERTION_INVALID, scenario) {
            verifier.verifyAssertion(fixture.first, clientDataHash, ca.spki, fixture.second)
        }
    }
    hardwareRejected(ASSERTION_INVALID, "wrong challenge") {
        verifier.verifyAssertion(valid, ByteArray(32), ca.spki, 1L)
    }
    hardwareRejected(ASSERTION_INVALID, "wrong enrolled key") {
        verifier.verifyAssertion(valid, clientDataHash, attestationKeyPair().public.encoded, 1L)
    }
}

private fun hardwareEvidenceSeparation() {
    val ca = AttestationTestChain()
    val android = AndroidKeyAttestationVerifier(listOf(ca.root.certificate))
    val apple = AppleAppAttestVerifier(listOf(ca.root.certificate), APP_ID)
    val verifier = HardwareDeviceEvidenceVerifier(android, apple)
    val keyEvidence = verifier.verifyAndroid(ca.android(), challenge, ca.spki, verificationTime)
    check(keyEvidence.platformVerdict == HardwarePlatformVerdict.ANDROID_HARDWARE_KEY_VERIFIED)
    check(keyEvidence.platformKeyEvidence != null && keyEvidence.appIntegritySignal == null)
    check(keyEvidence.assuranceClaim == "NONE")
    val signal = verifier.verifyApple(ca.apple(), clientDataHash, ca.appleKeyId, verificationTime)
    check(signal.platformVerdict == HardwarePlatformVerdict.UNVERIFIED && signal.platformKeyEvidence == null)
    check(signal.appIntegritySignal?.signalRole == "APP_INTEGRITY_RISK_SIGNAL" && signal.assuranceClaim == "NONE")
    hardwareRejected("WUA_ANDROID_KEY_ATTESTATION_UNAVAILABLE", "Apple-only configuration") {
        HardwareDeviceEvidenceVerifier(apple = apple).verifyAndroid(ca.android(), challenge, ca.spki, verificationTime)
    }
    hardwareRejected("WUA_APP_ATTEST_UNAVAILABLE", "Android-only configuration") {
        HardwareDeviceEvidenceVerifier(android = android).verifyApple(ca.apple(), clientDataHash, ca.appleKeyId, verificationTime)
    }
    val diagnostic = AndroidKeyAttestationVerifier(listOf(ca.root.certificate), requireLockedVerifiedBoot = false)
    val unlocked = ca.android(androidDescription(locked = false))
    check(!diagnostic.verify(unlocked, challenge, verificationTime).deviceLocked)
    hardwareRejected(ANDROID_INVALID, "physical adapter requires locked verified boot") {
        HardwareDeviceEvidenceVerifier(android = diagnostic).verifyAndroid(unlocked, challenge, ca.spki, verificationTime)
    }
}

private fun hardwareRejected(code: String, scenario: String, verify: () -> Unit) {
    try {
        verify()
        error("accepted $scenario")
    } catch (failure: WalletProviderException) {
        check(failure.code == code) { "$scenario returned ${failure.code}, expected $code" }
    }
}

private class AttestationTestChain(
    val leafKey: KeyPair = attestationKeyPair(),
    rootPathLength: Int = 1,
    intermediateAttestation: Pair<String, ByteArray>? = null,
) {
    val root = issue("Attestation Root", attestationKeyPair(), pathLength = rootPathLength)
    val intermediate = issue("Attestation Intermediate", attestationKeyPair(), root, pathLength = 0, evidence = intermediateAttestation)
    val spki: ByteArray get() = leafKey.public.encoded
    private val point = (leafKey.public as ECPublicKey).w
    private val coordinateX = point.affineX.coordinate()
    private val coordinateY = point.affineY.coordinate()
    private val credentialId = sha256(byteArrayOf(4) + coordinateX + coordinateY)
    val appleKeyId: String = Base64.getEncoder().encodeToString(credentialId)

    fun android(
        description: ByteArray = androidDescription(),
        leafNotAfter: Instant = verificationTime.plusSeconds(3600),
        leafUsage: Int = 0x80,
    ): List<ByteArray> = chain(androidExtension, description, leafNotAfter, leafUsage)

    fun appleAuthData(
        aaguid: ByteArray = productionAaguid,
        signCount: Long = 0L,
        appId: String = APP_ID,
        flags: Int = 0x40,
        credentialId: ByteArray = this.credentialId,
        coseKey: ByteArray = coseKey(),
    ): ByteArray = assertionHeader(signCount, appId, flags) + aaguid +
        ByteBuffer.allocate(2).putShort(credentialId.size.toShort()).array() + credentialId + coseKey

    fun coseKey(): ByteArray = byteArrayOf(0xa5.toByte(), 1, 2, 3, 0x26, 0x20, 1, 0x21) +
        cborBytes(coordinateX) + byteArrayOf(0x22) + cborBytes(coordinateY)

    fun apple(
        authData: ByteArray = appleAuthData(),
        nonce: ByteArray = sha256(authData + clientDataHash),
        nonceExtension: ByteArray = sequence(explicit(1, octets(nonce))),
    ): ByteArray {
        val certificates = chain(appleExtension, nonceExtension)
        val x5c = byteArrayOf(0x82.toByte()) + cborBytes(certificates[0]) + cborBytes(certificates[1])
        return cborMap(
            "fmt" to cborText("apple-appattest"),
            "attStmt" to cborMap("x5c" to x5c, "receipt" to cborBytes(byteArrayOf(1, 2, 3))),
            "authData" to cborBytes(authData),
        )
    }

    fun appleAssertion(
        authData: ByteArray,
        hash: ByteArray = clientDataHash,
        signingKey: PrivateKey = leafKey.private,
    ): ByteArray = cborMap(
        "signature" to cborBytes(sign(signingKey, sha256(authData + hash))),
        "authenticatorData" to cborBytes(authData),
    )

    private fun chain(
        oid: String,
        extension: ByteArray,
        notAfter: Instant = verificationTime.plusSeconds(3600),
        leafUsage: Int = 0x80,
    ): List<ByteArray> = listOf(
        issue("Attested Key", leafKey, intermediate, evidence = oid to extension, notAfter = notAfter, usage = leafUsage)
            .certificate.encoded,
        intermediate.certificate.encoded,
    )

    private fun BigInteger.coordinate(): ByteArray {
        val width = ((leafKey.public as ECPublicKey).params.curve.field.fieldSize + 7) / 8
        val bytes = toByteArray().let { if (it.size > width) it.copyOfRange(1, it.size) else it }
        return ByteArray(width).also { bytes.copyInto(it, destinationOffset = width - bytes.size) }
    }
}

private fun androidDescription(
    schema: Int = 300,
    keymaster: Int = 300,
    level: Int = 1,
    keymasterLevel: Int = level,
    locked: Boolean = true,
    boot: Int = 0,
    origin: Int = 0,
    purpose: Int = 2,
    algorithm: Int = 3,
    size: Int = 256,
    curve: Int = 1,
    encodedSchema: ByteArray = integer(schema),
    encodedLocked: ByteArray = bool(locked),
    encodedPurpose: ByteArray = der(0x31, integer(purpose)),
    software: ByteArray = sequence(explicit(701, integer(123456))),
    hardwareEnforced: Boolean = true,
    extraParameters: ByteArray = byteArrayOf(),
): ByteArray {
    val rootData = listOf(octets(ByteArray(32) { 1 }), encodedLocked, enumerated(boot)) +
        listOf(octets(ByteArray(32) { 2 })).filter { schema >= 3 }
    val parameters = sequence(
        explicit(1, encodedPurpose), explicit(2, integer(algorithm)), explicit(3, integer(size)),
        explicit(10, integer(curve)), explicit(702, integer(origin)), explicit(704, sequence(*rootData.toTypedArray())),
        explicit(706, integer(202608)),
        (if (schema >= 3) explicit(719, integer(20260805)) else byteArrayOf()) + extraParameters,
    )
    return sequence(
        encodedSchema, enumerated(level), integer(keymaster), enumerated(keymasterLevel), octets(challenge), octets(byteArrayOf()),
        if (hardwareEnforced) software else parameters, if (hardwareEnforced) parameters else sequence(),
    )
}

private fun assertionHeader(count: Long, appId: String = APP_ID, flags: Int = 0): ByteArray =
    sha256(appId.toByteArray()) + byteArrayOf(flags.toByte()) +
        ByteBuffer.allocate(4).putInt(count.toInt()).array()

private data class TestCertificate(val certificate: X509Certificate, val key: KeyPair)

private val certificateSerial = AtomicLong(1)
private val utcTime = DateTimeFormatter.ofPattern("yyMMddHHmmss'Z'").withZone(ZoneOffset.UTC)

private fun issue(
    name: String,
    key: KeyPair,
    issuer: TestCertificate? = null,
    pathLength: Int? = null,
    evidence: Pair<String, ByteArray>? = null,
    notAfter: Instant = verificationTime.plusSeconds(7200),
    usage: Int = if (pathLength == null) 0x80 else 0x06,
): TestCertificate {
    val subject = X500Principal("CN=$name").encoded
    val algorithm = sequence(oid("1.2.840.10045.4.3.2"))
    val keyUsage = der(3, byteArrayOf(Integer.numberOfTrailingZeros(usage).toByte(), usage.toByte()))
    val extensions = sequence(
        extension("2.5.29.19", if (pathLength == null) sequence() else sequence(bool(true), integer(pathLength)), critical = true),
        extension("2.5.29.15", keyUsage, critical = true),
        evidence?.let { extension(it.first, it.second) } ?: byteArrayOf(),
    )
    val tbs = sequence(
        explicit(0, integer(2)),
        der(2, BigInteger.valueOf(certificateSerial.getAndIncrement()).toByteArray()),
        algorithm,
        issuer?.certificate?.subjectX500Principal?.encoded ?: subject,
        sequence(time(verificationTime.minusSeconds(7200)), time(notAfter)),
        subject,
        key.public.encoded,
        explicit(3, extensions),
    )
    val encoded = sequence(tbs, algorithm, der(3, byteArrayOf(0) + sign(issuer?.key?.private ?: key.private, tbs)))
    val certificate = CertificateFactory.getInstance("X.509").generateCertificate(encoded.inputStream()) as X509Certificate
    return TestCertificate(certificate, key)
}

private fun attestationKeyPair(curve: String = "secp256r1"): KeyPair = KeyPairGenerator.getInstance("EC").run {
    initialize(ECGenParameterSpec(curve))
    generateKeyPair()
}

private fun sign(key: PrivateKey, data: ByteArray): ByteArray = Signature.getInstance("SHA256withECDSA").run {
    initSign(key)
    update(data)
    sign()
}

private fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)

private fun extension(id: String, value: ByteArray, critical: Boolean = false): ByteArray =
    sequence(oid(id), if (critical) bool(true) else byteArrayOf(), octets(value))

private fun time(instant: Instant): ByteArray = der(0x17, utcTime.format(instant).toByteArray())
private fun sequence(vararg fields: ByteArray): ByteArray = der(0x30, fields.flatMap { it.asIterable() }.toByteArray())
private fun integer(value: Int): ByteArray = der(2, BigInteger.valueOf(value.toLong()).toByteArray())
private fun enumerated(value: Int): ByteArray = der(10, byteArrayOf(value.toByte()))
private fun octets(value: ByteArray): ByteArray = der(4, value)
private fun bool(value: Boolean): ByteArray = der(1, byteArrayOf(if (value) -1 else 0))

private fun explicit(tag: Int, value: ByteArray): ByteArray =
    if (tag < 31) der(0xa0 + tag, value) else byteArrayOf(0xbf.toByte()) + base128(tag) + derLength(value.size) + value

private fun oid(value: String): ByteArray {
    val parts = value.split('.').map(String::toInt)
    return der(6, (listOf(parts[0] * 40 + parts[1]) + parts.drop(2)).flatMap { base128(it).asIterable() }.toByteArray())
}

private fun base128(value: Int): ByteArray =
    if (value < 128) byteArrayOf(value.toByte())
    else base128(value ushr 7).let { prefix ->
        prefix[prefix.lastIndex] = (prefix.last().toInt() or 0x80).toByte()
        prefix + (value and 0x7f).toByte()
    }

private fun der(tag: Int, value: ByteArray): ByteArray = byteArrayOf(tag.toByte()) + derLength(value.size) + value

private fun derLength(length: Int): ByteArray = when (length) {
    in 0..127 -> byteArrayOf(length.toByte())
    in 128..255 -> byteArrayOf(0x81.toByte(), length.toByte())
    else -> byteArrayOf(0x82.toByte(), (length ushr 8).toByte(), length.toByte())
}

private fun ByteArray.flipLastBit(): ByteArray = copyOf().also { it[lastIndex] = (last().toInt() xor 1).toByte() }

private fun cborMap(vararg fields: Pair<String, ByteArray>): ByteArray =
    cborHeader(5, fields.size) + fields.flatMap { (key, value) -> (cborText(key) + value).asIterable() }.toByteArray()

private fun cborText(value: String): ByteArray = value.toByteArray().let { cborHeader(3, it.size) + it }
private fun cborBytes(value: ByteArray): ByteArray = cborHeader(2, value.size) + value
private fun cborHeader(major: Int, count: Int): ByteArray = when (count) {
    in 0..23 -> byteArrayOf(((major shl 5) or count).toByte())
    in 24..255 -> byteArrayOf(((major shl 5) or 24).toByte(), count.toByte())
    else -> byteArrayOf(((major shl 5) or 25).toByte(), (count ushr 8).toByte(), count.toByte())
}
