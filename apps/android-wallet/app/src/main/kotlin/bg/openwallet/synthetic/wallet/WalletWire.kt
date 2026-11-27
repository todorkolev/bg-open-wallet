package bg.openwallet.synthetic.wallet

import bg.openwallet.androidwallet.OsCsprng
import bg.openwallet.androidwallet.WalletWireEncoding
import bg.openwallet.androidwallet.WalletWireJson
import java.security.KeyFactory
import java.security.PublicKey
import java.security.spec.X509EncodedKeySpec

internal fun publicKey(spki: ByteArray): PublicKey =
    KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spki))

internal fun b64(bytes: ByteArray): String = WalletWireEncoding.base64Url(bytes)
internal fun unb64(value: String): ByteArray = WalletWireEncoding.decodeBase64Url(value)
internal fun sha(bytes: ByteArray): ByteArray = WalletWireEncoding.sha256(bytes)
internal fun digest(bytes: ByteArray): String = WalletWireEncoding.sha256Hex(bytes)
internal fun reference(size: Int = 16): String = b64(OsCsprng.next(size))
internal fun json(value: Any): ByteArray = WalletWireJson.json(value)

@Suppress("UNCHECKED_CAST")
internal fun objectOf(bytes: ByteArray): Map<String, Any> =
    WalletWireJson.decode(bytes) as Map<String, Any>
