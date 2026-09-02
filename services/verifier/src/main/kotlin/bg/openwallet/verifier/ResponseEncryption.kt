package bg.openwallet.verifier

import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.security.spec.PKCS8EncodedKeySpec
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

internal object ResponseEncryption {
    fun decrypt(
        compactJwe: ByteArray,
        expectedKid: String,
        expectedNonce: String,
        privateKeyPkcs8: ByteArray,
    ): ByteArray {
        try {
            val compact = compactJwe.toString(StandardCharsets.US_ASCII)
            require(compact.toByteArray(StandardCharsets.US_ASCII).contentEquals(compactJwe)) { "JWE must be ASCII" }
            val parts = compact.split('.', limit = 6)
            require(parts.size == 5 && parts[1].isEmpty()) { "ECDH-ES compact JWE must have five parts and no encrypted key" }
            val protected = canonicalBase64Url(parts[0])
            val header = StrictJson.objectValue(protected)
            require(header.keys == setOf("alg", "apu", "apv", "enc", "epk", "kid")) { "unexpected protected header" }
            require(header["alg"] == "ECDH-ES") { "response alg must be ECDH-ES" }
            val enc = header["enc"] as? String ?: error("response enc is required")
            val keyBits = when (enc) {
                "A128GCM" -> 128
                "A256GCM" -> 256
                else -> error("unsupported response enc")
            }
            require(header["kid"] == expectedKid) { "response key identifier mismatch" }
            val apu = canonicalBase64Url(header["apu"] as? String ?: error("response apu is required"))
            val apv = canonicalBase64Url(header["apv"] as? String ?: error("response apv is required"))
            require(apu.size == 16) { "response apu must be 16 octets" }
            require(apv.contentEquals(expectedNonce.toByteArray(StandardCharsets.UTF_8))) { "response apv does not bind the request nonce" }
            val epk = header["epk"] as? Map<*, *> ?: error("ephemeral key is required")
            require(epk.keys == setOf("crv", "kty", "x", "y")) { "unexpected ephemeral key member" }
            require(epk["crv"] == "P-256" && epk["kty"] == "EC") { "ephemeral key must be P-256" }
            val x = canonicalBase64Url(epk["x"] as? String ?: error("ephemeral x is required"))
            val y = canonicalBase64Url(epk["y"] as? String ?: error("ephemeral y is required"))
            require(x.size == 32 && y.size == 32) { "ephemeral coordinates must be 32 octets" }

            val parameters = AlgorithmParameters.getInstance("EC").run {
                init(ECGenParameterSpec("secp256r1"))
                getParameterSpec(java.security.spec.ECParameterSpec::class.java)
            }
            val ephemeralPublic = KeyFactory.getInstance("EC").generatePublic(
                ECPublicKeySpec(ECPoint(x.toPositiveBigInteger(), y.toPositiveBigInteger()), parameters),
            ) as ECPublicKey
            requireP256(ephemeralPublic)
            val privateKey = KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(privateKeyPkcs8))
            val sharedSecret = KeyAgreement.getInstance("ECDH").run {
                init(privateKey)
                doPhase(ephemeralPublic, true)
                generateSecret()
            }
            val cek = concatKdf(sharedSecret, enc, apu, apv, keyBits)
            sharedSecret.fill(0)
            val iv = canonicalBase64Url(parts[2])
            val ciphertext = canonicalBase64Url(parts[3])
            val tag = canonicalBase64Url(parts[4])
            require(iv.size == 12 && tag.size == 16) { "invalid AES-GCM parameters" }
            return try {
                Cipher.getInstance("AES/GCM/NoPadding").run {
                    init(Cipher.DECRYPT_MODE, SecretKeySpec(cek, "AES"), GCMParameterSpec(128, iv))
                    updateAAD(parts[0].toByteArray(StandardCharsets.US_ASCII))
                    doFinal(ciphertext + tag)
                }
            } finally {
                cek.fill(0)
            }
        } catch (failure: VerifierRefusal) {
            throw failure
        } catch (_: Exception) {
            throw VerifierRefusal(RefusalCode.RESPONSE_ENCRYPTION_INVALID)
        }
    }

    private fun concatKdf(
        sharedSecret: ByteArray,
        algorithm: String,
        apu: ByteArray,
        apv: ByteArray,
        keyBits: Int,
    ): ByteArray {
        val algorithmBytes = algorithm.toByteArray(StandardCharsets.US_ASCII)
        val otherInfo = lengthPrefixed(algorithmBytes) + lengthPrefixed(apu) +
            lengthPrefixed(apv) + ByteBuffer.allocate(4).putInt(keyBits).array()
        return sha256(ByteBuffer.allocate(4).putInt(1).array() + sharedSecret + otherInfo).copyOf(keyBits / 8)
    }

    private fun lengthPrefixed(value: ByteArray): ByteArray = ByteBuffer.allocate(4).putInt(value.size).array() + value

    private fun canonicalBase64Url(value: String): ByteArray {
        require(value.isNotEmpty()) { "base64url value is required" }
        val decoded = java.util.Base64.getUrlDecoder().decode(value)
        require(b64Url(decoded) == value) { "non-canonical base64url" }
        return decoded
    }

    private fun ByteArray.toPositiveBigInteger(): java.math.BigInteger = java.math.BigInteger(1, this)
}
