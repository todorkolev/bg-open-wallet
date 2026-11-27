package bg.openwallet.androidwallet

import java.security.GeneralSecurityException

internal object Ts10CompactJwe {
    private const val TAG_BYTES = 16
    private const val KEY_BYTES = 16

    fun encrypt(plaintext: ByteArray, password: ByteArray, random: RandomOctets): ByteArray {
        require(plaintext.size <= Ts10Migration.MAX_BYTES)
        val salt = random.next(16).also { require(it.size == 16) }
        val iv = random.next(12).also { require(it.size == 12) }
        val header = Encoding.base64Url(CanonicalJson.encode(CanonicalJson.obj(
            "alg" to JsonString(SyntheticHistoryExport.ALG), "enc" to JsonString(SyntheticHistoryExport.ENC),
            "p2c" to JsonNumber(SyntheticHistoryExport.P2C.toLong()), "p2s" to JsonString(Encoding.base64Url(salt)),
        )))
        val kek = SyntheticHistoryExport.deriveKey(password, salt)
        try {
            val cek = random.next(KEY_BYTES)
            try {
                require(cek.size == KEY_BYTES)
                val wrapped = SyntheticHistoryExport.aesWrap(kek, cek)
                val encrypted = SyntheticHistoryExport.aesGcmEncrypt(cek, iv, header.toByteArray(Charsets.US_ASCII), plaintext)
                val tagStart = encrypted.size - TAG_BYTES
                return listOf(header, Encoding.base64Url(wrapped), Encoding.base64Url(iv),
                    Encoding.base64Url(encrypted.copyOfRange(0, tagStart)),
                    Encoding.base64Url(encrypted.copyOfRange(tagStart, encrypted.size)),
                ).joinToString(".").toByteArray(Charsets.US_ASCII).also { require(it.size <= Ts10Migration.MAX_BYTES) }
            } finally {
                cek.fill(0)
            }
        } finally {
            kek.fill(0)
        }
    }

    fun decrypt(compact: ByteArray, password: ByteArray): ByteArray {
        require(compact.size in 1..Ts10Migration.MAX_BYTES && compact.all { it in 0x21..0x7e })
        val segments = compact.toString(Charsets.US_ASCII).split('.', limit = 6)
        require(segments.size == 5 && segments[0].length <= 1024)
        val header = CanonicalJson.parse(Encoding.decodeBase64Url(segments[0], "JWE header"), "JWE header")
            .objectFields().exact("alg", "enc", "p2c", "p2s")
        require(header.text("alg") == SyntheticHistoryExport.ALG && header.text("enc") == SyntheticHistoryExport.ENC &&
            header["p2c"] == JsonNumber(SyntheticHistoryExport.P2C.toLong()))
        val salt = Encoding.decodeBase64Url(header.text("p2s"), "JWE salt").also { require(it.size == 16) }
        val wrapped = Encoding.decodeBase64Url(segments[1], "wrapped key").also { require(it.size == 24) }
        val iv = Encoding.decodeBase64Url(segments[2], "IV").also { require(it.size == 12) }
        val encrypted = Encoding.decodeBase64Url(segments[3], "ciphertext")
        val tag = Encoding.decodeBase64Url(segments[4], "tag").also { require(it.size == TAG_BYTES) }

        val kek = SyntheticHistoryExport.deriveKey(password, salt)
        try {
            val cek = SyntheticHistoryExport.aesUnwrap(kek, wrapped)
            try {
                if (cek.size != KEY_BYTES) failMigration(MigrationReason.AUTHENTICATION_FAILED)
                return SyntheticHistoryExport.aesGcmDecrypt(cek, iv, segments[0].toByteArray(Charsets.US_ASCII), encrypted + tag)
            } finally {
                cek.fill(0)
            }
        } catch (_: GeneralSecurityException) {
            failMigration(MigrationReason.AUTHENTICATION_FAILED)
        } finally {
            kek.fill(0)
        }
    }
}
