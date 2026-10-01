package bg.openwallet.infra.keys

import java.security.MessageDigest
import java.time.Instant
import java.util.Base64
import java.util.concurrent.atomic.AtomicReference

/** Run-local metadata; the agreement private key is retained only by the broker backend. */
internal class AgreementLease(
    expectedPartyV: ByteArray,
    val advertisedEnc: Set<String>,
    val createdAt: Instant,
) {
    val partyV = expectedPartyV.clone()
    val digest = AtomicReference<String?>(null)

    fun expired(now: Instant): Boolean = !now.isBefore(createdAt.plusSeconds(15 * 60))

    fun bind(candidate: String) {
        if (!digest.compareAndSet(null, candidate) && digest.get() != candidate) {
            throw KeyBrokerRefusalException(KeyBrokerRefusalReason.CIPHERTEXT_ALREADY_BOUND)
        }
    }
}

/** The only admitted direct ECDH-ES response format is compact JWE with no encrypted key. */
internal class JoseAgreementEnvelope private constructor(
    val enc: String,
    val peerSpki: ByteArray,
    val apu: ByteArray,
    val apv: ByteArray,
    val iv: ByteArray,
    val aad: ByteArray,
    val ciphertextAndTag: ByteArray,
    val ciphertextDigestHex: String,
) {
    companion object {
        private val p256SpkiPrefix = java.util.HexFormat.of()
            .parseHex("3059301306072a8648ce3d020106082a8648ce3d030107034200")

        private fun base64Url(value: String): ByteArray {
            require(value.matches(Regex("[A-Za-z0-9_-]*")) && value.length % 4 != 1) {
                "noncanonical JWE base64url"
            }
            val decoded = Base64.getUrlDecoder().decode(value)
            require(Base64.getUrlEncoder().withoutPadding().encodeToString(decoded) == value) {
                "noncanonical JWE base64url"
            }
            return decoded
        }

        fun parse(compact: ByteArray, keyId: String, expectedApv: ByteArray, advertisedEnc: Set<String>): JoseAgreementEnvelope {
            require(compact.size in 1..16_777_216 && compact.all { it.toInt() in 33..126 }) {
                "invalid compact JWE octets"
            }
            require(advertisedEnc.isNotEmpty() && advertisedEnc.all { it in setOf("A128GCM", "A256GCM") }) {
                "invalid advertised content encryption"
            }
            val parts = compact.toString(Charsets.US_ASCII).split('.')
            require(parts.size == 5 && parts[1].isEmpty()) { "direct ECDH-ES requires an empty encrypted key" }
            val protectedHeader = base64Url(parts[0])
            val header = StrictJson.parse(protectedHeader).objectValue().members
            require(header.keys == setOf("alg", "enc", "epk", "apu", "apv", "kid")) { "unexpected JWE header" }
            require(header.getValue("alg").stringValue() == "ECDH-ES" && header.getValue("kid").stringValue() == keyId) {
                "wrong JWE key agreement or key ID"
            }
            val enc = header.getValue("enc").stringValue()
            require(enc in advertisedEnc) { "unadvertised JWE content encryption" }
            val epk = header.getValue("epk").objectValue().members
            require(epk.keys == setOf("kty", "crv", "x", "y") &&
                epk.getValue("kty").stringValue() == "EC" && epk.getValue("crv").stringValue() == "P-256") {
                "wrong JWE ephemeral key type or curve"
            }
            val x = base64Url(epk.getValue("x").stringValue())
            val y = base64Url(epk.getValue("y").stringValue())
            require(x.size == 32 && y.size == 32) { "wrong P-256 coordinate length" }
            val peerSpki = p256SpkiPrefix + byteArrayOf(4) + x + y
            val apu = base64Url(header.getValue("apu").stringValue())
            val apv = base64Url(header.getValue("apv").stringValue())
            require(apu.size == 16 && apv.contentEquals(expectedApv)) { "wrong JWE agreement party binding" }
            val iv = base64Url(parts[2])
            val ciphertext = base64Url(parts[3])
            val tag = base64Url(parts[4])
            require(iv.size == 12 && tag.size == 16 && ciphertext.size <= 16_777_200) { "invalid JWE GCM parameters" }
            val digest = MessageDigest.getInstance("SHA-256").digest(compact)
                .joinToString("") { "%02x".format(it.toInt() and 0xff) }
            return JoseAgreementEnvelope(enc, peerSpki, apu, apv, iv,
                parts[0].toByteArray(Charsets.US_ASCII), ciphertext + tag, digest)
        }

        fun publicCoordinates(spki: ByteArray): Pair<ByteArray, ByteArray> {
            require(spki.size == p256SpkiPrefix.size + 65 &&
                spki.copyOfRange(0, p256SpkiPrefix.size).contentEquals(p256SpkiPrefix) &&
                spki[p256SpkiPrefix.size] == 4.toByte()) { "not a P-256 public key" }
            return spki.copyOfRange(p256SpkiPrefix.size + 1, p256SpkiPrefix.size + 33) to
                spki.copyOfRange(p256SpkiPrefix.size + 33, spki.size)
        }
    }
}
