package bg.openwallet.synthetic.wallet.demo

import bg.openwallet.androidwallet.demo.SyntheticCorePrimitives
import bg.openwallet.synthetic.wallet.b64
import bg.openwallet.synthetic.wallet.json
import bg.openwallet.synthetic.wallet.objectOf
import bg.openwallet.synthetic.wallet.sha
import bg.openwallet.synthetic.wallet.unb64
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.PublicKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.security.spec.PKCS8EncodedKeySpec
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneOffset

internal fun p256(): KeyPair = KeyPairGenerator.getInstance("EC").run {
    initialize(ECGenParameterSpec("secp256r1"))
    generateKeyPair()
}

internal fun privateKey(pkcs8: ByteArray): PrivateKey =
    KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(pkcs8))

private val HOLDER_KEY_PROBE = "bgow-holder-key-binding-v1".toByteArray(Charsets.US_ASCII)

internal fun requireHolderKeyMatch(holderPrivatePkcs8: ByteArray, expectedPublic: PublicKey) {
    val private = try {
        privateKey(holderPrivatePkcs8)
    } catch (failure: Exception) {
        throw IllegalArgumentException("Invalid holder private key", failure)
    }
    val signature = SyntheticCorePrimitives.sign(private, HOLDER_KEY_PROBE)
    require(SyntheticCorePrimitives.verify(expectedPublic, HOLDER_KEY_PROBE, signature)) {
        "Holder private key does not match embedded credential public key"
    }
}

internal fun utc(epochSeconds: Long): String = Instant.ofEpochSecond(epochSeconds).toString()

internal fun utcDate(epochSeconds: Long): LocalDate =
    Instant.ofEpochSecond(epochSeconds).atOffset(ZoneOffset.UTC).toLocalDate()

internal fun ecPublicKeyFromCoordinates(x: ByteArray, y: ByteArray): PublicKey {
    val curve = AlgorithmParameters.getInstance("EC").run {
        init(ECGenParameterSpec("secp256r1"))
        getParameterSpec(ECParameterSpec::class.java)
    }
    return KeyFactory.getInstance("EC").generatePublic(
        ECPublicKeySpec(ECPoint(BigInteger(1, x), BigInteger(1, y)), curve),
    )
}

internal fun ecPublicKeyFromJwk(jwk: Map<*, *>): PublicKey {
    require(jwk["kty"] == "EC" && jwk["crv"] == "P-256")
    return ecPublicKeyFromCoordinates(unb64(jwk["x"] as String), unb64(jwk["y"] as String))
}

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
