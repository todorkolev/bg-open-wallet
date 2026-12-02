package bg.openwallet.walletprovider

import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.file.Files
import java.nio.file.Path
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
    "hardware-android-environment-revocation" to ::androidEnvironmentRevocation,
    "hardware-android-app-identity" to ::androidApplicationIdentity,
    "hardware-android-holder-key-biometrics" to ::androidHolderKeyBiometrics,
    "hardware-android-strict-der" to ::androidStrictDer,
    "hardware-apple-environments" to ::appleEnvironments,
    "hardware-apple-published-enrollment" to ::applePublishedEnrollment,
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
private const val ANDROID_PACKAGE = "bg.openwallet.test"
private val androidSigningDigest = sha256("wallet signing certificate".toByteArray())
private const val ANDROID_INVALID = "WUA_ANDROID_KEY_ATTESTATION_INVALID"
private const val APPLE_INVALID = "WUA_APP_ATTEST_INVALID"
private const val ASSERTION_INVALID = "WUA_APP_ATTEST_ASSERTION_INVALID"
private val productionAaguid = "appattest".toByteArray().copyOf(16)
private val developmentAaguid = "appattestdevelop".toByteArray()
private const val androidExtension = "1.3.6.1.4.1.11129.2.1.17"
private const val appleExtension = "1.2.840.113635.100.8.2"

private fun androidVerifier(
    ca: AttestationTestChain,
    revoked: Set<BigInteger> = emptySet(),
    allowedSecurityLevels: Set<AndroidAttestationSecurityLevel> =
        setOf(AndroidAttestationSecurityLevel.TRUSTED_ENVIRONMENT, AndroidAttestationSecurityLevel.STRONGBOX),
    requireLockedVerifiedBoot: Boolean = true,
) = AndroidKeyAttestationVerifier(
    listOf(ca.root.certificate), setOf(ANDROID_PACKAGE), setOf(androidSigningDigest),
    revoked, allowedSecurityLevels, requireLockedVerifiedBoot,
)

private fun androidVersions() {
    val ca = AttestationTestChain()
    val verifier = androidVerifier(ca)
    for ((schema, keymaster) in listOf(1 to 2, 2 to 3, 3 to 4, 4 to 41, 100 to 100, 200 to 200, 300 to 300, 400 to 400, 500 to 500)) {
        val level = if (schema == 3 || schema == 300) 2 else 1
        val chain = ca.android(androidDescription(schema, keymaster, level))
        val result = verifier.verify(chain, challenge, verificationTime, AndroidKeyPurpose.UNIT_POP, ca.spki)
        check(result.securityLevel == AndroidAttestationSecurityLevel.entries[level])
        check(result.verifiedBootState == AndroidVerifiedBootState.VERIFIED && result.deviceLocked)
        check(result.osPatchLevel == 202608 && result.bootPatchLevel == 20260805.takeIf { schema >= 3 })
        check(result.assuranceClaim == "NONE")
        check(result.leafPublicKeySpkiDer.contentEquals(ca.spki))
        result.leafPublicKeySpkiDer.fill(0)
        check(result.leafPublicKeySpkiDer.contentEquals(ca.spki))
    }
    val chainWithRoot = ca.android() + listOf(ca.root.certificate.encoded)
    check(verifier.verify(chainWithRoot, challenge, verificationTime, AndroidKeyPurpose.UNIT_POP).deviceLocked)
}

private fun androidKeyPolicy() {
    val ca = AttestationTestChain()
    val verifier = androidVerifier(ca)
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
        "unsupported schema" to androidDescription(schema = 999, keymaster = 999),
        "software authorization substitution" to androidDescription(hardwareEnforced = false),
    )
    invalidDescriptions.forEach { (scenario, description) ->
        hardwareRejected(ANDROID_INVALID, scenario) { verifier.verify(ca.android(description), challenge, verificationTime, AndroidKeyPurpose.UNIT_POP) }
    }
    val strongBoxOnly = androidVerifier(
        ca, allowedSecurityLevels = setOf(AndroidAttestationSecurityLevel.STRONGBOX),
    )
    hardwareRejected(ANDROID_INVALID, "TEE excluded by policy") {
        strongBoxOnly.verify(ca.android(), challenge, verificationTime, AndroidKeyPurpose.UNIT_POP)
    }
    val p384 = AttestationTestChain(leafKey = attestationKeyPair("secp384r1"))
    hardwareRejected(ANDROID_INVALID, "actual leaf curve") {
        androidVerifier(p384).verify(p384.android(), challenge, verificationTime, AndroidKeyPurpose.UNIT_POP)
    }
}

private fun androidBootAndBinding() {
    val ca = AttestationTestChain()
    val verifier = androidVerifier(ca)
    val unlocked = ca.android(androidDescription(locked = false))
    hardwareRejected(ANDROID_INVALID, "unlocked bootloader") { verifier.verify(unlocked, challenge, verificationTime, AndroidKeyPurpose.UNIT_POP) }
    for (state in 1..3) {
        hardwareRejected(ANDROID_INVALID, "boot state $state") {
            verifier.verify(ca.android(androidDescription(boot = state)), challenge, verificationTime, AndroidKeyPurpose.UNIT_POP)
        }
    }
    val chain = ca.android()
    hardwareRejected(ANDROID_INVALID, "challenge mismatch") {
        verifier.verify(chain, ByteArray(32), verificationTime, AndroidKeyPurpose.UNIT_POP)
    }
    hardwareRejected(ANDROID_INVALID, "holder key mismatch") {
        verifier.verify(chain, challenge, verificationTime, AndroidKeyPurpose.UNIT_POP, attestationKeyPair().public.encoded)
    }
}

private fun androidCertificatePath() {
    val ca = AttestationTestChain()
    val chain = ca.android()
    val verifier = androidVerifier(ca)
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
        hardwareRejected(ANDROID_INVALID, scenario) { verifier.verify(invalidPath, challenge, verificationTime, AndroidKeyPurpose.UNIT_POP) }
    }
    val restricted = AttestationTestChain(rootPathLength = 0)
    hardwareRejected(ANDROID_INVALID, "pinned root pathLen") {
        androidVerifier(restricted)
            .verify(restricted.android(), challenge, verificationTime, AndroidKeyPurpose.UNIT_POP)
    }
    val revoked = androidVerifier(ca, revoked = setOf(ca.intermediate.certificate.serialNumber))
    hardwareRejected(ANDROID_INVALID, "revoked intermediate") { revoked.verify(chain, challenge, verificationTime, AndroidKeyPurpose.UNIT_POP) }
    val repeatedExtension = AttestationTestChain(intermediateAttestation = androidExtension to androidDescription())
    hardwareRejected(ANDROID_INVALID, "attestation extension repeated in intermediate") {
        androidVerifier(repeatedExtension)
            .verify(repeatedExtension.android(), challenge, verificationTime, AndroidKeyPurpose.UNIT_POP)
    }
}

private fun androidStrictDer() {
    val ca = AttestationTestChain()
    val verifier = androidVerifier(ca)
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
        hardwareRejected(ANDROID_INVALID, scenario) { verifier.verify(ca.android(extension), challenge, verificationTime, AndroidKeyPurpose.UNIT_POP) }
    }
}

private fun androidApplicationIdentity() {
    val ca = AttestationTestChain()
    val verifier = androidVerifier(ca)
    val hardwareIdentity = androidDescription(software = sequence(), hardwareAppId = androidAppId())
    check(verifier.verify(ca.android(hardwareIdentity), challenge, verificationTime, AndroidKeyPurpose.UNIT_POP).deviceLocked)
    val invalid = mapOf(
        "missing identity" to sequence(),
        "wrong package" to sequence(androidAppId(packageName = "bg.openwallet.foreign")),
        "wrong signing certificate" to sequence(androidAppId(digest = ByteArray(32))),
        "wrong digest width" to sequence(androidAppId(digest = ByteArray(31))),
        "trailing DER" to sequence(androidAppId(trailing = byteArrayOf(0))),
    )
    for ((scenario, software) in invalid) {
        hardwareRejected(ANDROID_INVALID, scenario) {
            verifier.verify(ca.android(androidDescription(software = software)), challenge, verificationTime, AndroidKeyPurpose.UNIT_POP)
        }
    }
    val root = listOf(ca.root.certificate)
    check(runCatching { AndroidKeyAttestationVerifier(root, emptySet(), setOf(androidSigningDigest)) }.isFailure)
    check(runCatching { AndroidKeyAttestationVerifier(root, setOf(ANDROID_PACKAGE), emptySet()) }.isFailure)
}

private fun androidHolderKeyBiometrics() {
    val ca = AttestationTestChain()
    val verifier = androidVerifier(ca)
    fun verify(auth: ByteArray, purpose: AndroidKeyPurpose) = verifier.verify(
        ca.android(androidDescription(hardwareAuth = auth)), challenge, verificationTime, purpose,
    )
    val none = byteArrayOf()
    val biometric = explicit(504, integer(2))
    check(verify(none, AndroidKeyPurpose.UNIT_POP).deviceLocked)
    check(verify(biometric, AndroidKeyPurpose.CREDENTIAL_HOLDER).deviceLocked)
    val invalid = mapOf(
        "missing userAuthType" to none,
        "noAuthRequired" to (explicit(503, der(5, none)) + biometric),
        "authTimeout" to (biometric + explicit(505, integer(0))),
        "password only" to explicit(504, integer(1)),
        "password or biometric" to explicit(504, integer(3)),
    )
    for ((scenario, auth) in invalid) {
        hardwareRejected(ANDROID_INVALID, scenario) { verify(auth, AndroidKeyPurpose.CREDENTIAL_HOLDER) }
    }
    hardwareRejected(ANDROID_INVALID, "biometrics only software-enforced") {
        val software = sequence(biometric, androidAppId())
        verifier.verify(
            ca.android(androidDescription(software = software)), challenge, verificationTime, AndroidKeyPurpose.CREDENTIAL_HOLDER,
        )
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
        AppleAppAttestEnvironment.DEVELOPMENT to ca.apple(ca.appleAuthData(aaguid = "appattestsandbox".toByteArray())),
    )
    for ((environment, attestation) in fixtures) {
        val result = verifier.verifyAttestation(attestation, clientDataHash, ca.appleKeyId, verificationTime)
        check(result.environment == environment && result.signCount == 0L)
        check(result.signalRole == "APP_INTEGRITY_RISK_SIGNAL" && result.assuranceClaim == "NONE")
        check(result.keyId == ca.appleKeyId && result.leafPublicKeySpkiDer.contentEquals(ca.spki))
        result.leafPublicKeySpkiDer.fill(0)
        check(result.leafPublicKeySpkiDer.contentEquals(ca.spki))
    }
    for ((_, attestation) in fixtures.drop(1)) {
        hardwareRejected(APPLE_INVALID, "development credential in production") {
            AppleAppAttestVerifier(listOf(ca.root.certificate), APP_ID)
                .verifyAttestation(attestation, clientDataHash, ca.appleKeyId, verificationTime)
        }
    }
    val enrolled = verifier.verifyAttestation(fixtures[1].second, clientDataHash, ca.appleKeyId, verificationTime)
    val assertion = ca.appleAssertion(assertionHeader(1))
    check(verifier.verifyAssertion(
        assertion, clientDataHash, enrolled.leafPublicKeySpkiDer, enrolled.signCount, enrolled.environment,
    ) == 1L)
    hardwareRejected(APPLE_INVALID, "previously enrolled development assertion after disabling development") {
        AppleAppAttestVerifier(listOf(ca.root.certificate), APP_ID).verifyAssertion(
            assertion, clientDataHash, enrolled.leafPublicKeySpkiDer, enrolled.signCount, enrolled.environment,
        )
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

private fun applePublishedEnrollment() {
    // https://developer.apple.com/documentation/devicecheck/attestation-object-validation-guide
    val fixtures = Path.of("src/test/resources/apple-app-attest")
    val published = Files.readAllBytes(fixtures.resolve("attestation.cbor"))
    val root = Files.newInputStream(fixtures.resolve("root.pem")).use {
        CertificateFactory.getInstance("X.509").generateCertificate(it) as X509Certificate
    }
    val sample = CborReader(published, strict = true).read() as CborValue.MapValue
    val authData = (sample.entries.getValue(CborValue.Text("authData")) as CborValue.Bytes).value
    check(authData[32].toInt() == 0x40)
    val trailingOffset = 37 + 16 + 2 + 32
    val tail = CborReader(authData.copyOfRange(trailingOffset, authData.size), strict = true)
    check(tail.readNext() is CborValue.MapValue) // credential public key
    val extensions = tail.readNext() as CborValue.MapValue
    check(extensions.entries.keys == setOf(
        CborValue.Text("apple_bundle_version_01"), CborValue.Text("apple_validation_category_01"),
    ))
    tail.finish()
    val publishedP256CoseKeyBytes = 77
    val extensionBytes = authData.copyOfRange(trailingOffset + publishedP256CoseKeyBytes, authData.size)
    check(CborReader(extensionBytes, strict = true).read() == extensions)

    // The published certificate binds the raw 24-byte sample challenge. The production
    // verifier accepts only 32-byte client-data hashes, so this sample must reach nonce rejection.
    val sampleVerifier = AppleAppAttestVerifier(listOf(root), "1234567890.com.example.myapp")
    val error = runCatching {
        sampleVerifier.verifyAttestation(
            published, sha256("example_server_challenge".toByteArray()),
            "zgSY9YSD+7TaDXssY6WlOPVS1K3Lmk+pFhlcSWE+ZV0=", Instant.parse("2026-04-21T00:00:00Z"),
        )
    }.exceptionOrNull()
    check(error is WalletProviderException && error.code == APPLE_INVALID && error.cause?.message == "App Attest nonce mismatch") {
        "published sample failed before its nonce check: ${error?.cause ?: error}"
    }

    val ca = AttestationTestChain()
    val verifier = AppleAppAttestVerifier(listOf(ca.root.certificate), APP_ID)
    val fixtureAuthData = ca.appleAuthData(flags = 0x40) + extensionBytes
    val result = verifier.verifyAttestation(ca.apple(fixtureAuthData), clientDataHash, ca.appleKeyId, verificationTime)
    check(result.leafPublicKeySpkiDer.contentEquals(ca.spki))
    hardwareRejected(APPLE_INVALID, "garbage after an enrollment extensions map") {
        verifier.verifyAttestation(ca.apple(fixtureAuthData + 0.toByte()), clientDataHash, ca.appleKeyId, verificationTime)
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
        val authenticatorData = if (counter == 1L) {
            assertionHeader(counter, flags = 0x40).also { check(it.size == 37) }
        } else {
            assertionHeader(counter, flags = 0x80) + cborMap("bundleVersion" to cborText("2"))
        }
        val assertion = ca.appleAssertion(authenticatorData, hash = hash)
        previous = verifier.verifyAssertion(assertion, hash, enrollment.leafPublicKeySpkiDer, previous, enrollment.environment)
        check(previous == counter)
        hardwareRejected("WUA_APP_ATTEST_REPLAY", "same signed counter") {
            verifier.verifyAssertion(assertion, hash, enrollment.leafPublicKeySpkiDer, previous, enrollment.environment)
        }
    }
}

private fun appleAssertionRefusals() {
    val ca = AttestationTestChain()
    val verifier = AppleAppAttestVerifier(listOf(ca.root.certificate), APP_ID)
    val environment = AppleAppAttestEnvironment.PRODUCTION
    val valid = ca.appleAssertion(assertionHeader(2))
    val invalidAssertions = mapOf(
        "wrong RP ID" to (ca.appleAssertion(assertionHeader(2, appId = "TEAM123456.bg.openwallet.wrong")) to 1L),
        "unflagged extension map" to (ca.appleAssertion(assertionHeader(2, flags = 0x40) + cborMap()) to 1L),
        "invalid extension encoding" to (ca.appleAssertion(assertionHeader(2, flags = 0x80) + cborText("not-map")) to 1L),
        "authenticator data with trailing bytes" to (ca.appleAssertion(assertionHeader(2) + 0.toByte()) to 1L),
        "forged signature" to (ca.appleAssertion(assertionHeader(2), signingKey = attestationKeyPair().private) to 1L),
        "trailing CBOR" to ((valid + 0.toByte()) to 1L),
        "previous counter out of range" to (valid to -1L),
    )
    invalidAssertions.forEach { (scenario, fixture) ->
        hardwareRejected(ASSERTION_INVALID, scenario) {
            verifier.verifyAssertion(fixture.first, clientDataHash, ca.spki, fixture.second, environment)
        }
    }
    hardwareRejected(ASSERTION_INVALID, "wrong challenge") {
        verifier.verifyAssertion(valid, ByteArray(32), ca.spki, 1L, environment)
    }
    hardwareRejected(ASSERTION_INVALID, "wrong enrolled key") {
        verifier.verifyAssertion(valid, clientDataHash, attestationKeyPair().public.encoded, 1L, environment)
    }
}

private fun attestationEnvironment(ca: AttestationTestChain) = mapOf(
    "BGOW_WP_HARDWARE_ATTESTATION_ENABLED" to "true",
    "BGOW_WP_ANDROID_ATTESTATION_TRUST_ROOTS" to Base64.getEncoder().encodeToString(ca.root.certificate.encoded),
    "BGOW_WP_ANDROID_ATTESTATION_PACKAGE_NAMES" to ANDROID_PACKAGE,
    "BGOW_WP_ANDROID_ATTESTATION_SIGNING_CERT_SHA256" to java.util.HexFormat.of().formatHex(androidSigningDigest),
    "BGOW_WP_APPLE_APP_ATTEST_TRUST_ROOTS" to Base64.getEncoder().encodeToString(ca.root.certificate.encoded),
    "BGOW_WP_APPLE_APP_ATTEST_APP_ID" to APP_ID,
)

private fun androidEnvironmentRevocation() {
    val ca = AttestationTestChain()
    val deployment = attestationEnvironment(ca)
    val serialsKey = "BGOW_WP_ANDROID_ATTESTATION_REVOKED_SERIALS"
    val pathKey = "BGOW_WP_ANDROID_ATTESTATION_REVOKED_SERIALS_PATH"
    check(hardwareDeviceEvidenceVerifierFromEnvironment(deployment - "BGOW_WP_HARDWARE_ATTESTATION_ENABLED") == null)
    check(runCatching { hardwareDeviceEvidenceVerifierFromEnvironment(deployment) }.isFailure)
    check(runCatching { hardwareDeviceEvidenceVerifierFromEnvironment(deployment + (serialsKey to "")) }.isFailure)

    fun serial(chain: List<ByteArray>): String = (
        CertificateFactory.getInstance("X.509").generateCertificate(chain.first().inputStream()) as X509Certificate
    ).serialNumber.toString(16)
    val revoked = ca.android()
    val valid = ca.android()
    val statusList = Files.createTempFile("wp-android-attestation-status", ".json")
    val fileEnvironment = deployment + (pathKey to statusList.toString())
    fun verify(verifier: HardwareDeviceEvidenceVerifier, chain: List<ByteArray>) =
        verifier.verifyAndroid(chain, challenge, ca.spki, verificationTime, AndroidKeyPurpose.UNIT_POP)
    try {
        Files.writeString(statusList, """{"entries":{"${serial(revoked)}":{"status":"REVOKED","reason":"KEY_COMPROMISE"},"${serial(valid)}":{"status":"OK"}}}""")
        val fileVerifier = checkNotNull(hardwareDeviceEvidenceVerifierFromEnvironment(fileEnvironment))
        hardwareRejected(ANDROID_INVALID, "configured revoked leaf") { verify(fileVerifier, revoked) }
        check(verify(fileVerifier, valid).platformVerdict == HardwarePlatformVerdict.ANDROID_HARDWARE_KEY_VERIFIED)

        val intermediate = ca.intermediate.certificate.serialNumber.toString(16)
        for (status in listOf("SUSPENDED", "UNKNOWN_STATUS")) {
            Files.writeString(statusList, """{"entries":{"$intermediate":{"status":"$status"}}}""")
            val verifier = checkNotNull(hardwareDeviceEvidenceVerifierFromEnvironment(fileEnvironment))
            hardwareRejected(ANDROID_INVALID, "configured $status intermediate") { verify(verifier, valid) }
        }

        Files.writeString(statusList, """{"entries":{"$intermediate":{"status":"VALID"}}}""")
        val combined = checkNotNull(hardwareDeviceEvidenceVerifierFromEnvironment(
            fileEnvironment + (serialsKey to " ${serial(revoked).uppercase()}, ${serial(valid)} "),
        ))
        hardwareRejected(ANDROID_INVALID, "inline revoked serial combined with file") { verify(combined, valid) }
        val inlineVerifier = checkNotNull(hardwareDeviceEvidenceVerifierFromEnvironment(
            deployment + (serialsKey to serial(revoked)),
        ))
        hardwareRejected(ANDROID_INVALID, "inline revoked leaf") { verify(inlineVerifier, revoked) }
        check(verify(inlineVerifier, valid).platformKeyEvidence != null)

        for (malformed in listOf("{", """{"entries":{}}""", """{"entries":{"wrong":{"status":"OK"}}}""",
            """{"entries":{"$intermediate":{}}}""")
        ) {
            Files.writeString(statusList, malformed)
            check(runCatching { hardwareDeviceEvidenceVerifierFromEnvironment(fileEnvironment) }.isFailure)
        }
    } finally {
        Files.deleteIfExists(statusList)
    }
}

private fun hardwareEvidenceSeparation() {
    val ca = AttestationTestChain()
    val android = androidVerifier(ca)
    val apple = AppleAppAttestVerifier(listOf(ca.root.certificate), APP_ID)
    val verifier = HardwareDeviceEvidenceVerifier(android, apple)
    val keyEvidence = verifier.verifyAndroid(ca.android(), challenge, ca.spki, verificationTime, AndroidKeyPurpose.UNIT_POP)
    check(keyEvidence.platformVerdict == HardwarePlatformVerdict.ANDROID_HARDWARE_KEY_VERIFIED)
    check(keyEvidence.platformKeyEvidence != null && keyEvidence.appIntegritySignal == null)
    check(keyEvidence.assuranceClaim == "NONE")
    val signal = verifier.verifyApple(ca.apple(), clientDataHash, ca.appleKeyId, verificationTime)
    check(signal.platformVerdict == HardwarePlatformVerdict.UNVERIFIED && signal.platformKeyEvidence == null)
    check(signal.appIntegritySignal?.signalRole == "APP_INTEGRITY_RISK_SIGNAL" && signal.assuranceClaim == "NONE")
    hardwareRejected("WUA_ANDROID_KEY_ATTESTATION_UNAVAILABLE", "Apple-only configuration") {
        HardwareDeviceEvidenceVerifier(apple = apple).verifyAndroid(ca.android(), challenge, ca.spki, verificationTime, AndroidKeyPurpose.UNIT_POP)
    }
    hardwareRejected("WUA_APP_ATTEST_UNAVAILABLE", "Android-only configuration") {
        HardwareDeviceEvidenceVerifier(android = android).verifyApple(ca.apple(), clientDataHash, ca.appleKeyId, verificationTime)
    }
    val diagnostic = androidVerifier(ca, requireLockedVerifiedBoot = false)
    val unlocked = ca.android(androidDescription(locked = false))
    check(!diagnostic.verify(unlocked, challenge, verificationTime, AndroidKeyPurpose.UNIT_POP).deviceLocked)
    hardwareRejected(ANDROID_INVALID, "physical adapter requires locked verified boot") {
        HardwareDeviceEvidenceVerifier(android = diagnostic).verifyAndroid(unlocked, challenge, ca.spki, verificationTime, AndroidKeyPurpose.UNIT_POP)
    }
    val pinnedAndroid = HardwareDeviceEvidenceVerifier(android = android)
    val androidOrigin = pinnedAndroid.androidWebAuthnOrigins.single()
    check(androidOrigin == "android:apk-key-hash:${Encoding.base64Url(androidSigningDigest)}")
    val pinnedClient = Json.parse(
        """{"type":"webauthn.create","challenge":"c1","origin":"$androidOrigin","androidPackageName":"$ANDROID_PACKAGE"}""",
    ) as JsonValue.Object
    check(pinnedClient.hasWebAuthnClientData(allowBrowserExtension = false, allowAndroidOriginFields = true))
    check(pinnedClient.verifyWebAuthnOrigin(SELFCARE_ORIGIN, pinnedAndroid.androidWebAuthnOrigins, pinnedAndroid.androidPackageNames))
    val wrongPackage = Json.parse(
        """{"type":"webauthn.create","challenge":"c1","origin":"$androidOrigin","androidPackageName":"bg.other.app"}""",
    ) as JsonValue.Object
    check(!wrongPackage.verifyWebAuthnOrigin(SELFCARE_ORIGIN, pinnedAndroid.androidWebAuthnOrigins, pinnedAndroid.androidPackageNames))
    val missingPackage = Json.parse(
        """{"type":"webauthn.create","challenge":"c1","origin":"$androidOrigin"}""",
    ) as JsonValue.Object
    check(!missingPackage.verifyWebAuthnOrigin(SELFCARE_ORIGIN, pinnedAndroid.androidWebAuthnOrigins, pinnedAndroid.androidPackageNames))
    val unpinnedOrigin = Json.parse(
        """{"type":"webauthn.create","challenge":"c1","origin":"android:apk-key-hash:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}""",
    ) as JsonValue.Object
    check(!unpinnedOrigin.verifyWebAuthnOrigin(SELFCARE_ORIGIN, pinnedAndroid.androidWebAuthnOrigins, pinnedAndroid.androidPackageNames))
    check(!pinnedClient.verifyWebAuthnOrigin(SELFCARE_ORIGIN, emptySet(), emptySet()))
}

internal class PhysicalActivationFixture(now: Instant = verificationTime) {
    private val ca = AttestationTestChain(now = now)
    private val unitKey = attestationKeyPair()
    val verifier = HardwareDeviceEvidenceVerifier(androidVerifier(ca), AppleAppAttestVerifier(listOf(ca.root.certificate), APP_ID))
    val appleKeyId: String get() = ca.appleKeyId

    fun android(start: StartBootstrapResult, signedChallenge: String = start.deviceChallenge): JsonValue.Object {
        val chain = ca.android(androidDescription(expectedChallenge = start.deviceChallenge.toByteArray(Charsets.US_ASCII)))
        return evidence(
            start, "ANDROID_KEY_ATTESTATION", ca.leafKey,
            "bgow-physical-activate-v1\n${start.unitHandle}\n$signedChallenge",
            "key_purpose" to Json.quote("UNIT_POP"),
            "certificate_chain" to chain.joinToString(",", "[", "]") { Json.quote(it.base64()) },
        )
    }

    fun apple(start: StartBootstrapResult): JsonValue.Object {
        val transcript = "bgow-user-authorization-v1\n${start.unitHandle}\n${start.deviceChallenge}"
        val requestData = "bgow-apple-enrollment-v1\n${start.unitHandle}\n${start.deviceChallenge}\n${Encoding.sha256Hex(unitKey.public.encoded)}"
        val clientData = """{"challenge":"${start.deviceChallenge}","domain":"BGOW_APP_INTEGRITY_V1","operation":"enrollment","request_sha256":"${Encoding.sha256Hex(requestData.toByteArray())}","unit_handle":"${start.unitHandle}"}"""
        val authData = ca.appleAuthData()
        val attestation = ca.apple(authData, nonce = sha256(authData + sha256(clientData.toByteArray())))
        return evidence(
            start, "IOS_APP_ATTEST", unitKey, transcript,
            "app_integrity" to Json.objectOf(
                "assurance_claim" to Json.quote("NONE"), "key_id" to Json.quote(appleKeyId),
                "attestation_object" to Json.quote(attestation.base64()),
            ),
        )
    }

    fun substituteAppleUnitKey(start: StartBootstrapResult, original: JsonValue.Object): JsonValue.Object {
        val replacement = attestationKeyPair()
        val transcript = "bgow-user-authorization-v1\n${start.unitHandle}\n${start.deviceChallenge}"
        return JsonValue.Object(original.fields + mapOf(
            "public_key_spki_der" to JsonValue.StringValue(replacement.public.encoded.base64()),
            "proof_signature" to JsonValue.StringValue(sign(replacement.private, transcript.toByteArray()).base64()),
        ))
    }

    fun androidHolderAttestation(keys: List<KeyPair>, challenge: ByteArray, strongBox: Boolean = false): String = Json.objectOf(
        "type" to Json.quote("android_key_attestation"),
        "certificate_chains" to keys.joinToString(",", "[", "]") { key ->
            val level = if (strongBox) 2 else 1
            val description = androidDescription(level = level, expectedChallenge = challenge, hardwareAuth = explicit(504, integer(2)))
            ca.android(description, attestedKey = key).joinToString(",", "[", "]") { Json.quote(it.base64()) }
        },
    )

    fun appleHolderKey(): KeyPair = ca.leafKey

    fun appleHolderAttestation(clientDataHash: ByteArray): String {
        val authData = ca.appleAuthData()
        val attestation = ca.apple(authData, nonce = sha256(authData + clientDataHash))
        return Json.objectOf("type" to Json.quote("apple_app_attest"), "key_id" to Json.quote(ca.appleKeyId),
            "attestation_object" to Json.quote(attestation.base64()))
    }

    fun sessionProof(unitHandle: String, challengeId: String, challenge: String): String =
        sign(unitKey.private, "bgow-unit-session-v1\n$unitHandle\n$challengeId\n$challenge".toByteArray()).base64()

    fun assertion(challenge: String, unitHandle: String, counter: Long, requestSha256: String): String {
        val clientData = """{"challenge":"$challenge","domain":"BGOW_APP_INTEGRITY_V1","operation":"assertion","request_sha256":"$requestSha256","unit_handle":"$unitHandle"}"""
        return ca.appleAssertion(assertionHeader(counter, flags = 0x40), hash = sha256(clientData.toByteArray())).base64()
    }

    private fun evidence(
        bootstrap: StartBootstrapResult,
        platform: String,
        key: KeyPair,
        transcript: String,
        vararg fields: Pair<String, String>,
    ): JsonValue.Object = Json.parse(Json.objectOf(
        "platform" to Json.quote(platform),
        "assurance_claim" to Json.quote("NONE"),
        "unit_handle" to Json.quote(bootstrap.unitHandle),
        "key_id" to Json.quote("verified-unit-key"),
        "public_key_spki_der" to Json.quote(key.public.encoded.base64()),
        "proof_signature" to Json.quote(sign(key.private, transcript.toByteArray()).base64()),
        "user_control" to "true",
        *fields,
    )) as JsonValue.Object

    private fun ByteArray.base64(): String = Base64.getEncoder().encodeToString(this)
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
    private val now: Instant = verificationTime,
) {
    val root = issue("Attestation Root", attestationKeyPair(), pathLength = rootPathLength, now = now)
    val intermediate = issue("Attestation Intermediate", attestationKeyPair(), root, pathLength = 0,
        evidence = intermediateAttestation, now = now)
    val spki: ByteArray get() = leafKey.public.encoded
    private val point = (leafKey.public as ECPublicKey).w
    private val coordinateX = point.affineX.coordinate()
    private val coordinateY = point.affineY.coordinate()
    private val credentialId = sha256(byteArrayOf(4) + coordinateX + coordinateY)
    val appleKeyId: String = Base64.getEncoder().encodeToString(credentialId)

    fun android(
        description: ByteArray = androidDescription(),
        leafNotAfter: Instant = now.plusSeconds(3600),
        leafUsage: Int = 0x80,
        attestedKey: KeyPair = leafKey,
    ): List<ByteArray> = chain(androidExtension, description, leafNotAfter, leafUsage, attestedKey)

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
        notAfter: Instant = now.plusSeconds(3600),
        leafUsage: Int = 0x80,
        attestedKey: KeyPair = leafKey,
    ): List<ByteArray> = listOf(
        issue("Attested Key", attestedKey, intermediate, evidence = oid to extension, notAfter = notAfter, usage = leafUsage, now = now)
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
    software: ByteArray = sequence(explicit(701, integer(123456)), androidAppId()),
    hardwareAuth: ByteArray = byteArrayOf(),
    hardwareAppId: ByteArray = byteArrayOf(),
    expectedChallenge: ByteArray = challenge,
    hardwareEnforced: Boolean = true,
    extraParameters: ByteArray = byteArrayOf(),
): ByteArray {
    val rootData = listOf(octets(ByteArray(32) { 1 }), encodedLocked, enumerated(boot)) +
        listOf(octets(ByteArray(32) { 2 })).filter { schema >= 3 }
    val parameters = sequence(
        explicit(1, encodedPurpose), explicit(2, integer(algorithm)), explicit(3, integer(size)),
        explicit(10, integer(curve)), hardwareAuth, explicit(702, integer(origin)), explicit(704, sequence(*rootData.toTypedArray())),
        explicit(706, integer(202608)), hardwareAppId,
        (if (schema >= 3) explicit(719, integer(20260805)) else byteArrayOf()) + extraParameters,
    )
    return sequence(
        encodedSchema, enumerated(level), integer(keymaster), enumerated(keymasterLevel), octets(expectedChallenge), octets(byteArrayOf()),
        if (hardwareEnforced) software else parameters, if (hardwareEnforced) parameters else sequence(),
    )
}

private fun androidAppId(
    packageName: String = ANDROID_PACKAGE,
    digest: ByteArray = androidSigningDigest,
    trailing: ByteArray = byteArrayOf(),
): ByteArray = explicit(
    709, octets(sequence(der(0x31, sequence(octets(packageName.toByteArray()), integer(9))), der(0x31, octets(digest))) + trailing),
)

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
    now: Instant = verificationTime,
    notAfter: Instant = now.plusSeconds(7200),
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
        sequence(time(now.minusSeconds(7200)), time(notAfter)),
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
