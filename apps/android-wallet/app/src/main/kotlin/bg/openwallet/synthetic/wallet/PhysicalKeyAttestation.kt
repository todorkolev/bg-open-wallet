package bg.openwallet.synthetic.wallet

import bg.openwallet.androidwallet.AssuranceClaim
import java.io.ByteArrayInputStream
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Base64

internal enum class HardwareSecurityLevel(val attestationValue: Int) {
    STRONGBOX(2),
    TRUSTED_ENVIRONMENT(1),
}

internal data class HardwareKeyAttestation(
    val keyId: String,
    val publicKeySpkiDer: ByteArray,
    val securityLevel: HardwareSecurityLevel,
    val attestationChallenge: ByteArray,
    val certificateChainDer: List<ByteArray>,
) {
    val certificateChainBase64: List<String> get() = certificateChainDer.map(Base64.getEncoder()::encodeToString)
    val assuranceClaim: AssuranceClaim get() = AssuranceClaim.NONE
}

/** Checks Android's KeyDescription binding locally. The relying service owns trust and admission. */
internal object PhysicalKeyAttestationParser {
    private const val KEY_DESCRIPTION_OID = "1.3.6.1.4.1.11129.2.1.17"

    fun read(
        keyId: String,
        spki: ByteArray,
        level: HardwareSecurityLevel,
        challenge: ByteArray,
        chainDer: List<ByteArray>,
    ): HardwareKeyAttestation {
        require(chainDer.isNotEmpty()) { "Android key attestation certificate chain is empty" }
        val factory = CertificateFactory.getInstance("X.509")
        val chain = chainDer.map { der ->
            val input = der.inputStream()
            (factory.generateCertificate(input) as X509Certificate).also { certificate ->
                require(input.available() == 0 && certificate.encoded.contentEquals(der)) { "Invalid X.509 DER" }
            }
        }
        val leaf = chain.first()
        require(leaf.publicKey.encoded.contentEquals(spki)) { "Android key attestation leaf does not match the key" }
        val extension = requireNotNull(leaf.getExtensionValue(KEY_DESCRIPTION_OID)) { "Missing Android KeyDescription" }
        val outer = extension.inputStream()
        val inner = outer.readDer(0x04).inputStream()
        val description = inner.readDer(0x30).inputStream()
        require(outer.available() == 0 && inner.available() == 0) { "Invalid Android KeyDescription encoding" }
        description.readDer(0x02) // attestationVersion
        description.readDer(0x0a) // attestationSecurityLevel
        description.readDer(0x02) // keymasterVersion or keyMintVersion
        val keySecurityLevel = description.readDer(0x0a)
        require(keySecurityLevel.contentEquals(byteArrayOf(level.attestationValue.toByte()))) {
            "Android key attestation hardware level mismatch"
        }
        require(description.readDer(0x04).contentEquals(challenge)) { "Android key attestation challenge mismatch" }
        description.readDer(0x04) // uniqueId
        description.readDer(0x30) // softwareEnforced
        description.readDer(0x30) // hardwareEnforced
        require(description.available() == 0) { "Unexpected Android KeyDescription data" }
        return HardwareKeyAttestation(keyId, spki.copyOf(), level, challenge.copyOf(), chainDer.map(ByteArray::copyOf))
    }

    private fun ByteArrayInputStream.readDer(tag: Int): ByteArray {
        require(read() == tag) { "Unexpected Android KeyDescription tag" }
        val first = read()
        require(first >= 0) { "Missing DER length" }
        val length = if (first < 128) first.toLong() else {
            val count = first and 0x7f
            require(count in 1..4 && count <= available()) { "Invalid DER length" }
            var size = 0L
            repeat(count) { index ->
                val octet = read()
                require(index > 0 || octet != 0) { "Non-canonical DER length" }
                size = (size shl 8) + octet
            }
            require(size >= 128) { "Non-canonical DER length" }
            size
        }
        require(length <= available()) { "Truncated Android KeyDescription" }
        // The SDK's InputStream.readNBytes overloads are newer than API 29.
        if (length == 0L) return byteArrayOf()
        return ByteArray(length.toInt()).also { check(read(it, 0, it.size) == it.size) }
    }
}
