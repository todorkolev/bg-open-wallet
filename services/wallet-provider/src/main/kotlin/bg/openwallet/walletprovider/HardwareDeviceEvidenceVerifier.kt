package bg.openwallet.walletprovider

import java.math.BigInteger
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.attribute.FileTime
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.HexFormat

public fun hardwareDeviceEvidenceVerifierFromEnvironment(environment: Map<String, String>): HardwareDeviceEvidenceVerifier? {
    if (environment["BGOW_WP_HARDWARE_ATTESTATION_ENABLED"] != "true") return null
    fun required(name: String) = requireNotNull(environment[name]?.takeIf(String::isNotBlank)) { "Missing $name" }
    fun values(name: String) = required(name).split(',').map(String::trim).also { entries ->
        require(entries.none(String::isEmpty)) { "Empty value in $name" }
    }
    fun roots(name: String): List<X509Certificate> {
        val factory = CertificateFactory.getInstance("X.509")
        return values(name).map { value ->
            val der = decodeAttestationBase64(value, maxBytes = 16 * 1024)
            val certificate = factory.generateCertificate(der.inputStream()) as X509Certificate
            require(certificate.encoded.contentEquals(der)) { "$name must contain DER certificates" }
            certificate
        }
    }
    val appleEnvironments = if (environment["BGOW_WP_APPLE_APP_ATTEST_ALLOW_DEVELOPMENT"] == "true") {
        AppleAppAttestEnvironment.entries.toSet()
    } else setOf(AppleAppAttestEnvironment.PRODUCTION)
    val revokedSerialsProvider = androidRevokedSerialsProvider(environment)
    return HardwareDeviceEvidenceVerifier(
        android = AndroidKeyAttestationVerifier(
            roots("BGOW_WP_ANDROID_ATTESTATION_TRUST_ROOTS"),
            expectedPackageNames = values("BGOW_WP_ANDROID_ATTESTATION_PACKAGE_NAMES").toSet(),
            expectedSignatureDigestsSha256 = values("BGOW_WP_ANDROID_ATTESTATION_SIGNING_CERT_SHA256").map {
                HexFormat.of().parseHex(it)
            }.toSet(),
            revokedSerialsProvider = revokedSerialsProvider,
        ),
        apple = AppleAppAttestVerifier(
            roots("BGOW_WP_APPLE_APP_ATTEST_TRUST_ROOTS"), required("BGOW_WP_APPLE_APP_ATTEST_APP_ID"), appleEnvironments,
        ),
    )
}

private const val ANDROID_REVOKED_SERIALS = "BGOW_WP_ANDROID_ATTESTATION_REVOKED_SERIALS"
private const val ANDROID_REVOKED_SERIALS_PATH = "BGOW_WP_ANDROID_ATTESTATION_REVOKED_SERIALS_PATH"
private val hexSerialPattern = Regex("[0-9a-fA-F]+")

private fun parseAndroidRevocationFile(filePath: Path): Set<BigInteger> {
    val content = try {
        Files.readString(filePath)
    } catch (error: Exception) {
        throw IllegalArgumentException("Failed to read $ANDROID_REVOKED_SERIALS_PATH", error)
    }
    val document = Json.parse(content) as? JsonValue.Object
    val entries = document?.fields?.get("entries") as? JsonValue.Object
    require(entries != null && entries.fields.isNotEmpty()) { "Expected non-empty entries in $ANDROID_REVOKED_SERIALS_PATH" }
    return buildSet {
        entries.fields.forEach { (hex, entry) ->
            val serial = parseAndroidSerial(hex)
            val status = (entry as? JsonValue.Object)?.fields?.get("status") as? JsonValue.StringValue
            require(status != null) { "Missing or invalid status in $ANDROID_REVOKED_SERIALS_PATH" }
            if (status.value != "VALID" && status.value != "OK") add(serial)
        }
    }
}

private fun androidRevokedSerialsProvider(environment: Map<String, String>): () -> Set<BigInteger> {
    val path = environment[ANDROID_REVOKED_SERIALS_PATH]?.takeIf(String::isNotBlank)?.let(Path::of)
    val inlineSerials = environment[ANDROID_REVOKED_SERIALS]?.takeIf(String::isNotBlank)
    require(path != null || inlineSerials != null) { "Missing $ANDROID_REVOKED_SERIALS_PATH or $ANDROID_REVOKED_SERIALS" }
    val staticSerials = buildSet {
        inlineSerials?.split(',')?.forEach { add(parseAndroidSerial(it.trim())) }
    }
    if (path == null) {
        return { staticSerials }
    }
    val lock = Any()
    fun readStamp(): Pair<FileTime, Long> = try {
        val attrs = Files.readAttributes(path, BasicFileAttributes::class.java)
        attrs.lastModifiedTime() to attrs.size()
    } catch (error: Exception) {
        throw IllegalArgumentException("Failed to stat $ANDROID_REVOKED_SERIALS_PATH", error)
    }
    var cachedStamp = readStamp()
    var cachedSerials = staticSerials + parseAndroidRevocationFile(path)
    return {
        synchronized(lock) {
            val currentStamp = readStamp()
            if (currentStamp != cachedStamp) {
                cachedSerials = staticSerials + parseAndroidRevocationFile(path)
                cachedStamp = currentStamp
            }
            cachedSerials
        }
    }
}

private fun parseAndroidSerial(hex: String): BigInteger {
    require(hexSerialPattern.matches(hex)) { "Expected a hexadecimal Android attestation certificate serial" }
    return BigInteger(hex, 16)
}

enum class HardwarePlatformVerdict {
    ANDROID_HARDWARE_KEY_VERIFIED,
    UNVERIFIED,
}

class VerifiedHardwareDeviceEvidence internal constructor(
    val platformVerdict: HardwarePlatformVerdict,
    val platformKeyEvidence: VerifiedAndroidKeyAttestation?,
    val appIntegritySignal: VerifiedAppleAppAttest?,
) {
    val assuranceClaim: String get() = "NONE"
}

/** Physical evidence adapter. Synthetic activation continues to use [DeviceEvidenceVerifier]. */
class HardwareDeviceEvidenceVerifier(
    private val android: AndroidKeyAttestationVerifier? = null,
    private val apple: AppleAppAttestVerifier? = null,
) {
    init {
        require(android != null || apple != null) { "configure at least one physical evidence verifier" }
    }

    fun verifyAndroid(
        chain: List<ByteArray>,
        expectedChallenge: ByteArray,
        expectedHolderPublicKeySpkiDer: ByteArray,
        now: Instant,
        expectedPurpose: AndroidKeyPurpose,
    ): VerifiedHardwareDeviceEvidence {
        val verifier = android ?: throw WalletProviderException("WUA_ANDROID_KEY_ATTESTATION_UNAVAILABLE")
        val evidence = verifier.verify(chain, expectedChallenge, now, expectedPurpose, expectedHolderPublicKeySpkiDer)
        if (!evidence.deviceLocked || evidence.verifiedBootState != AndroidVerifiedBootState.VERIFIED) {
            throw WalletProviderException("WUA_ANDROID_KEY_ATTESTATION_INVALID")
        }
        return VerifiedHardwareDeviceEvidence(HardwarePlatformVerdict.ANDROID_HARDWARE_KEY_VERIFIED, evidence, null)
    }

    fun verifyApple(
        attestationObject: ByteArray,
        clientDataHash: ByteArray,
        keyId: String,
        now: Instant,
    ): VerifiedHardwareDeviceEvidence {
        val verifier = requireApple()
        val signal = verifier.verifyAttestation(attestationObject, clientDataHash, keyId, now)
        return VerifiedHardwareDeviceEvidence(HardwarePlatformVerdict.UNVERIFIED, null, signal)
    }

    internal fun verifyAppleAssertion(
        assertionObject: ByteArray,
        clientDataHash: ByteArray,
        enrolledLeafPublicKeySpkiDer: ByteArray,
        previousSignCount: Long,
        enrolledEnvironment: AppleAppAttestEnvironment,
    ): Long {
        val verifier = requireApple()
        return verifier.verifyAssertion(
            assertionObject, clientDataHash, enrolledLeafPublicKeySpkiDer, previousSignCount, enrolledEnvironment,
        )
    }

    internal fun requireApple(): AppleAppAttestVerifier =
        apple ?: throw WalletProviderException("WUA_APP_ATTEST_UNAVAILABLE")

    internal val androidWebAuthnOrigins: Set<String> get() = android?.androidWebAuthnOrigins.orEmpty()
    internal val androidPackageNames: Set<String> get() = android?.androidPackageNameStrings.orEmpty()
}
