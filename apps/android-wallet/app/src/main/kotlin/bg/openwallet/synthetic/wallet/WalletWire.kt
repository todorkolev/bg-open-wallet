package bg.openwallet.synthetic.wallet

import bg.openwallet.androidwallet.OsCsprng
import bg.openwallet.androidwallet.WalletWireJson
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PublicKey
import java.security.spec.X509EncodedKeySpec
import java.util.Base64

internal fun publicKey(spki: ByteArray): PublicKey =
    KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spki))

internal fun b64(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
internal fun unb64(value: String): ByteArray = Base64.getUrlDecoder().decode(value)
internal fun sha(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)
internal fun digest(bytes: ByteArray): String = sha(bytes).joinToString("") { "%02x".format(it) }
internal fun reference(size: Int = 16): String = b64(OsCsprng.next(size))
internal fun json(value: Any): ByteArray = WalletWireJson.json(value)

@Suppress("UNCHECKED_CAST")
internal fun objectOf(bytes: ByteArray): Map<String, Any> =
    WalletWireJson.decode(bytes) as Map<String, Any>
