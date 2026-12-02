package bg.openwallet.walletprovider

import java.math.BigInteger
import java.security.cert.X509Certificate
import java.time.Instant

internal const val ANDROID_KEY_ATTESTATION_OID = "1.3.6.1.4.1.11129.2.1.17"

enum class AndroidKeyPurpose { UNIT_POP, CREDENTIAL_HOLDER }

enum class AndroidAttestationSecurityLevel {
    SOFTWARE,
    TRUSTED_ENVIRONMENT,
    STRONGBOX,
}

enum class AndroidVerifiedBootState {
    VERIFIED,
    SELF_SIGNED,
    UNVERIFIED,
    FAILED,
}

class VerifiedAndroidKeyAttestation internal constructor(
    val securityLevel: AndroidAttestationSecurityLevel,
    leafPublicKeySpkiDer: ByteArray,
    val verifiedBootState: AndroidVerifiedBootState,
    val deviceLocked: Boolean,
    val osPatchLevel: Int?,
    val bootPatchLevel: Int?,
    val verifiedPurpose: AndroidKeyPurpose,
    val biometricStrongEnforced: Boolean,
    challenge: ByteArray,
    val keymasterSecurityLevel: AndroidAttestationSecurityLevel = securityLevel,
) {
    private val spki = leafPublicKeySpkiDer.copyOf()
    private val challengeBytes = challenge.copyOf()
    val leafPublicKeySpkiDer: ByteArray get() = spki.copyOf()
    val challenge: ByteArray get() = challengeBytes.copyOf()
    val assuranceClaim: String get() = "NONE"
}

class AndroidKeyAttestationVerifier(
    trustedRoots: List<X509Certificate>,
    expectedPackageNames: Set<String>,
    expectedSignatureDigestsSha256: Set<ByteArray>,
    revokedSerials: Set<BigInteger> = emptySet(),
    allowedSecurityLevels: Set<AndroidAttestationSecurityLevel> = setOf(
        AndroidAttestationSecurityLevel.TRUSTED_ENVIRONMENT,
        AndroidAttestationSecurityLevel.STRONGBOX,
    ),
    private val requireLockedVerifiedBoot: Boolean = true,
    revokedSerialsProvider: () -> Set<BigInteger> = { revokedSerials.toSet() },
) {
    private val certificates = AttestationCertificates(trustedRoots, revokedSerials, revokedSerialsProvider)
    private val securityLevels = allowedSecurityLevels.toSet()
    private val packageNames = expectedPackageNames.map { it.toByteArray(Charsets.UTF_8) }
    private val signatureDigests = expectedSignatureDigestsSha256.map(ByteArray::copyOf)
    internal val androidPackageNameStrings: Set<String> = expectedPackageNames.toSet()
    internal val androidWebAuthnOrigins: Set<String> =
        signatureDigests.map { "android:apk-key-hash:${Encoding.base64Url(it)}" }.toSet()

    init {
        require(packageNames.isNotEmpty() && packageNames.all { it.isNotEmpty() } &&
            signatureDigests.isNotEmpty() && signatureDigests.all { it.size == 32 }
        ) { "Android attestation requires package names and SHA-256 signing certificate digests" }
        require(securityLevels.isNotEmpty() && AndroidAttestationSecurityLevel.SOFTWARE !in securityLevels) {
            "Android attestation requires hardware security levels"
        }
    }

    fun verify(
        chain: List<ByteArray>,
        expectedChallenge: ByteArray,
        now: Instant,
        expectedPurpose: AndroidKeyPurpose,
        expectedPublicKeySpkiDer: ByteArray? = null,
    ): VerifiedAndroidKeyAttestation = verifyHardwareEvidence("WUA_ANDROID_KEY_ATTESTATION_INVALID") {
        require(expectedChallenge.size in 1..128) { "invalid Android attestation challenge size" }
        val leaf = certificates.verify(chain, now, ANDROID_KEY_ATTESTATION_OID)
        val spki = leaf.publicKey.requireAttestationP256().encoded
        require(expectedPublicKeySpkiDer == null || Encoding.constantTimeEqual(spki, expectedPublicKeySpkiDer)) {
            "Android attestation key mismatch"
        }

        val description = AttestationDer(leaf.attestationExtension(ANDROID_KEY_ATTESTATION_OID)).single().sequence()
        val version = description.read().int()
        val attestationLevel = securityLevel(description.read().enumerated(), version)
        val keymasterVersion = description.read().int()
        require(keymasterVersion == KEYMASTER_VERSIONS[version]) { "unsupported Android attestation version" }
        val keymasterLevel = securityLevel(description.read().enumerated(), version)
        val effectiveSecurityLevel =
            if (keymasterLevel.ordinal < attestationLevel.ordinal) keymasterLevel else attestationLevel
        val attestationChallenge = description.read().octets()
        require(Encoding.constantTimeEqual(attestationChallenge, expectedChallenge)) {
            "Android attestation challenge mismatch"
        }
        description.read().octets() // uniqueId
        val software = readAuthorizations(description.read(), version)
        val hardware = readAuthorizations(description.read(), version)
        description.finish()
        val appIds = listOfNotNull(software[709], hardware[709])
        require(appIds.isNotEmpty()) { "missing Android attestation application ID" }
        appIds.forEach(::verifyApplicationId)

        require(BigInteger.TWO in hardware.getValueOrReject(1).integers()) { "SIGN is not hardware-enforced" }
        require(hardware.getValueOrReject(2).int() == 3 && hardware.getValueOrReject(3).int() == 256 &&
            hardware.getValueOrReject(10).int() == 1 && hardware.getValueOrReject(702).int() == 0
        ) { "hardware must generate the P-256 signing key" }
        val biometricStrongEnforced = 503 !in hardware && 503 !in software &&
            505 !in hardware && 505 !in software &&
            hardware[504]?.unsignedInteger() == BigInteger.TWO
        if (expectedPurpose == AndroidKeyPurpose.CREDENTIAL_HOLDER) {
            require(biometricStrongEnforced) { "hardware must enforce per-use biometric authentication" }
        }

        val boot = readRootOfTrust(hardware.getValueOrReject(704), version)
        require(!requireLockedVerifiedBoot || boot.deviceLocked && boot.state == AndroidVerifiedBootState.VERIFIED) {
            "Android verified boot is required"
        }
        VerifiedAndroidKeyAttestation(
            securityLevel = effectiveSecurityLevel,
            leafPublicKeySpkiDer = spki,
            verifiedBootState = boot.state,
            deviceLocked = boot.deviceLocked,
            osPatchLevel = hardware[706]?.int(),
            bootPatchLevel = hardware[719]?.int(),
            verifiedPurpose = expectedPurpose,
            biometricStrongEnforced = biometricStrongEnforced,
            challenge = attestationChallenge,
            keymasterSecurityLevel = keymasterLevel,
        )
    }

    private fun verifyApplicationId(field: AttestationDer.Element) {
        val appId = AttestationDer(field.octets()).single().sequence()
        val packages = appId.read().set().map { element ->
            val info = element.sequence()
            val name = info.read().octets()
            info.read().unsignedInteger() // version
            info.finish()
            require(name.isNotEmpty()) { "empty Android package name" }
            name
        }
        val digests = appId.read().set().map { it.octets().also { digest -> require(digest.size == 32) } }
        appId.finish()
        require(packages.any { name -> packageNames.any(name::contentEquals) } &&
            digests.any { digest -> signatureDigests.any { Encoding.constantTimeEqual(it, digest) } }
        ) { "Android attestation application ID mismatch" }
    }

    private fun securityLevel(value: Int, version: Int): AndroidAttestationSecurityLevel {
        val level = requireNotNull(AndroidAttestationSecurityLevel.entries.getOrNull(value))
        require(level in securityLevels && (version >= 3 || level != AndroidAttestationSecurityLevel.STRONGBOX)) {
            "unsupported Android hardware security level"
        }
        return level
    }
}

private val KEYMASTER_VERSIONS = mapOf(
    1 to 2, 2 to 3, 3 to 4, 4 to 41, 100 to 100, 200 to 200, 300 to 300, 400 to 400, 500 to 500,
)

private fun Map<Int, AttestationDer.Element>.getValueOrReject(tag: Int): AttestationDer.Element =
    requireNotNull(this[tag]) { "missing hardware authorization" }

private fun readAuthorizations(sequence: AttestationDer.Element, version: Int): Map<Int, AttestationDer.Element> {
    val list = sequence.sequence()
    val fields = mutableMapOf<Int, AttestationDer.Element>()
    var previousTag = -1
    while (!list.exhausted) {
        val tagged = list.read()
        val tag = tagged.tag
        require(tag > previousTag) { "duplicate or out-of-order Android authorization" }
        val field = tagged.explicit().single()
        // Validate optional and software-enforced values even when they do not contribute evidence.
        when (tag) {
            1, 4, 5, 6, 203, 502 -> field.integers()
            2, 3, 8, 10, 200, 400, 401, 402, 405, 504, 505, 701, 702, 705, 706, 718, 719 ->
                field.unsignedInteger()
            7, 303, 305, 503, 506, 507, 508, 509, 600, 703, 720 -> field.nullValue()
            in 709..717, 723, 724 -> field.octets()
            704 -> readRootOfTrust(field, version)
            else -> throw IllegalArgumentException("unknown Android authorization tag")
        }
        fields[tag] = field
        previousTag = tag
    }
    return fields
}

private data class AndroidRootOfTrust(val deviceLocked: Boolean, val state: AndroidVerifiedBootState)

private fun readRootOfTrust(element: AttestationDer.Element, version: Int): AndroidRootOfTrust {
    val root = element.sequence()
    root.read().octets() // verifiedBootKey
    val locked = root.read().boolean()
    val state = requireNotNull(AndroidVerifiedBootState.entries.getOrNull(root.read().enumerated())) {
        "unknown Android verified boot state"
    }
    if (version >= 3) root.read().octets() // verifiedBootHash
    root.finish()
    return AndroidRootOfTrust(locked, state)
}
