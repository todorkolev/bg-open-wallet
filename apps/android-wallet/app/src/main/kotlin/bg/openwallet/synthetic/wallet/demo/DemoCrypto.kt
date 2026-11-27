package bg.openwallet.synthetic.wallet.demo

import bg.openwallet.androidwallet.OsCsprng
import bg.openwallet.androidwallet.demo.SyntheticCorePrimitives
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.time.Instant
import java.util.Base64

internal fun p256(): KeyPair = KeyPairGenerator.getInstance("EC").run {
    initialize(ECGenParameterSpec("secp256r1"))
    generateKeyPair()
}

internal fun publicKey(spki: ByteArray): PublicKey =
    KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spki))

internal fun privateKey(pkcs8: ByteArray): PrivateKey =
    KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(pkcs8))

internal fun b64(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
internal fun unb64(value: String): ByteArray = Base64.getUrlDecoder().decode(value)
internal fun sha(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)
internal fun digest(bytes: ByteArray): String = sha(bytes).joinToString("") { "%02x".format(it) }
internal fun reference(size: Int = 16): String = b64(OsCsprng.next(size))
internal fun utc(epochSeconds: Long): String = Instant.ofEpochSecond(epochSeconds).toString()
internal fun json(value: Any): ByteArray = SyntheticCorePrimitives.json(value)

@Suppress("UNCHECKED_CAST")
internal fun objectOf(bytes: ByteArray): Map<String, Any> =
    SyntheticCorePrimitives.decode(bytes) as Map<String, Any>

internal fun ecJwk(key: PublicKey): Map<String, String> {
    key as ECPublicKey
    fun coordinate(value: BigInteger): String {
        val bytes = value.toByteArray().takeLast(32).toByteArray()
        return b64(ByteArray(32 - bytes.size) + bytes)
    }
    return mapOf("crv" to "P-256", "kty" to "EC", "x" to coordinate(key.w.affineX), "y" to coordinate(key.w.affineY))
}

internal fun thumbprint(key: PublicKey): String = b64(sha(json(ecJwk(key))))

internal fun jws(header: Map<String, Any>, claims: Map<String, Any>, key: PrivateKey): String {
    val input = "${b64(json(header))}.${b64(json(claims))}"
    return "$input.${b64(SyntheticCorePrimitives.sign(key, input.toByteArray()))}"
}

internal fun verifyJws(compact: String, key: PublicKey, type: String): Map<String, Any> {
    val parts = compact.split('.')
    require(parts.size == 3)
    val header = objectOf(unb64(parts[0]))
    require(header["typ"] == type && header["alg"] == "ES256")
    require(SyntheticCorePrimitives.verify(key, "${parts[0]}.${parts[1]}".toByteArray(), unb64(parts[2])))
    return objectOf(unb64(parts[1]))
}
