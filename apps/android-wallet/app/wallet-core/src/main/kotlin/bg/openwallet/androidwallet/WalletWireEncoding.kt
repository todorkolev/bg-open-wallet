package bg.openwallet.androidwallet

/** Byte encodings used by the Android application. */
object WalletWireEncoding {
    fun base64Url(bytes: ByteArray): String = Encoding.base64Url(bytes)
    fun decodeBase64Url(value: String): ByteArray = Encoding.decodeBase64Url(value)
    fun sha256(bytes: ByteArray): ByteArray = Encoding.sha256(bytes)
    fun sha256Hex(bytes: ByteArray): String = Encoding.lowercaseHex(Encoding.sha256(bytes))
}
