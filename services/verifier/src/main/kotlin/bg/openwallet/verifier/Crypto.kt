package bg.openwallet.verifier

import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Base64

private val P256_ORDER = BigInteger("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)
internal val B64_URL: Base64.Encoder = Base64.getUrlEncoder().withoutPadding()
internal val B64_STANDARD: Base64.Encoder = Base64.getEncoder()

internal fun sha256(value: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(value)
internal fun sha256Hex(value: ByteArray): String = sha256(value).joinToString("") { "%02x".format(it) }
internal fun b64Url(value: ByteArray): String = B64_URL.encodeToString(value)

internal fun requireP256(key: java.security.PublicKey): ECPublicKey {
    val ec = key as? ECPublicKey ?: throw IllegalArgumentException("ES256 key must be EC")
    require(ec.params.curve.field.fieldSize == 256 && ec.params.order == P256_ORDER && ec.params.cofactor == 1) {
        "ES256 key must use P-256"
    }
    return ec
}

internal fun fixedUnsigned(value: BigInteger): ByteArray {
    val raw = value.toByteArray()
    val withoutSign = if (raw.size == 33 && raw[0] == 0.toByte()) raw.copyOfRange(1, raw.size) else raw
    require(withoutSign.size <= 32) { "P-256 coordinate is too large" }
    return ByteArray(32 - withoutSign.size) + withoutSign
}

class SystemEntropy : Entropy {
    private val random = SecureRandom()

    override fun bytes(size: Int): ByteArray = ByteArray(size).also(random::nextBytes)

    override fun p256KeyPair(): KeyPair = KeyPairGenerator.getInstance("EC").run {
        initialize(ECGenParameterSpec("secp256r1"), random)
        generateKeyPair()
    }
}

class LocalEs256Signer private constructor(
    private val privateKey: PrivateKey,
    override val publicKey: java.security.PublicKey,
) : Es256Signer {
    init {
        requireP256(publicKey)
    }

    override fun sign(signingInput: ByteArray): ByteArray = Signature.getInstance("SHA256withECDSAinP1363Format").run {
        initSign(privateKey)
        update(signingInput)
        sign().also { require(it.size == 64) { "ES256 signature must be 64 octets" } }
    }

    companion object {
        fun fromPkcs8(encoded: ByteArray, publicKey: java.security.PublicKey): LocalEs256Signer = LocalEs256Signer(
            KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(encoded.copyOf())),
            publicKey,
        )
    }
}
