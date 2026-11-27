package bg.openwallet.androidwallet

import java.io.ByteArrayInputStream
import java.io.InputStream
import java.io.OutputStream
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.text.Normalizer
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

data class HistoryExportMetadata(
    val profileId: String,
    val schemaVersion: Int,
    val createdAt: String,
    val selectedRecordIds: List<String>,
)

fun interface RandomOctets {
    fun next(size: Int): ByteArray
}

object OsCsprng : RandomOctets {
    private val random = SecureRandom()
    override fun next(size: Int): ByteArray = ByteArray(size).also(random::nextBytes)
}

object SyntheticHistoryExport {
    const val PROFILE_ID = "synthetic-history-export-v1"
    const val ACTIVE_PROFILE_ID = "onboarding-synthetic-v1"
    const val SCHEMA_VERSION = 1
    const val ALG = "PBES2-HS256+A128KW"
    const val ENC = "A128GCM"
    const val P2C = 600_000
    const val TYPE = "application/vnd.bg-open-wallet.synthetic-history-export.v1+jwe"
    const val MAXIMUM_HEADER_BYTES = 4_096
    const val MAXIMUM_PLAINTEXT_BYTES = 1_048_576
    const val MAXIMUM_FILE_BYTES = 2_097_152
    private const val SCOPE_DOMAIN = "BGOW_HISTORY_EXPORT_SCOPE_V1"
    private val exactHeaderFields = setOf(
        "alg", "enc", "p2s", "p2c", "typ", "crit", "profile_id", "schema_version", "created_at", "scope_digest",
    )
    private val exactPlaintextFields = setOf("schema_version", "profile_id", "created_at", "selected_record_ids")
    private val exactCrit = listOf("profile_id", "schema_version", "created_at", "scope_digest")

    fun export(
        metadata: HistoryExportMetadata,
        passwordUtf8: ByteArray,
        output: OutputStream,
        random: RandomOctets = OsCsprng,
    ) {
        validateMetadata(metadata)
        val password = validatePassword(passwordUtf8)
        try {
            val p2s = random.next(16).also { require(it.size == 16) { "CSPRNG returned wrong salt size" } }
            val iv = random.next(12).also { require(it.size == 12) { "CSPRNG returned wrong IV size" } }
            val contentKey = random.next(16).also { require(it.size == 16) { "CSPRNG returned wrong CEK size" } }
            val scopeDigest = scopeDigest(metadata.selectedRecordIds)
            val header = header(metadata, Encoding.base64Url(p2s), scopeDigest)
            require(header.size <= MAXIMUM_HEADER_BYTES) { "protected header exceeds limit" }
            val protectedSegment = Encoding.base64Url(header)
            val plaintext = plaintext(metadata)
            require(plaintext.size <= MAXIMUM_PLAINTEXT_BYTES) { "plaintext exceeds limit" }
            val saltInput = pbes2SaltInput(p2s)
            val keyEncryptionKey = pbkdf2HmacSha256(password, saltInput, P2C, 16)
            try {
                val wrappedKey = aesWrap(keyEncryptionKey, contentKey)
                val encrypted = aesGcmEncrypt(contentKey, iv, protectedSegment.toByteArray(StandardCharsets.US_ASCII), plaintext)
                val ciphertext = encrypted.copyOfRange(0, encrypted.size - 16)
                val tag = encrypted.copyOfRange(encrypted.size - 16, encrypted.size)
                val compact = listOf(
                    protectedSegment,
                    Encoding.base64Url(wrappedKey),
                    Encoding.base64Url(iv),
                    Encoding.base64Url(ciphertext),
                    Encoding.base64Url(tag),
                ).joinToString(".").toByteArray(StandardCharsets.US_ASCII)
                require(compact.size <= MAXIMUM_FILE_BYTES) { "compact JWE exceeds limit" }
                output.write(compact)
            } finally {
                keyEncryptionKey.fill(0)
                contentKey.fill(0)
                plaintext.fill(0)
            }
        } finally {
            password.fill(0)
        }
    }

    fun exportBytes(
        metadata: HistoryExportMetadata,
        passwordUtf8: ByteArray,
        random: RandomOctets = OsCsprng,
    ): ByteArray = java.io.ByteArrayOutputStream().also { export(metadata, passwordUtf8, it, random) }.toByteArray()

    fun import(
        input: InputStream,
        passwordProvider: () -> ByteArray,
    ): HistoryExportMetadata {
        val compactBytes = Encoding.readBounded(input, MAXIMUM_FILE_BYTES, "compact JWE")
        require(compactBytes.all { (it.toInt() and 0xff) in 0x21..0x7e }) { "compact JWE must be visible ASCII" }
        val compact = compactBytes.toString(StandardCharsets.US_ASCII)
        val segments = compact.split(".", ignoreCase = false, limit = 0)
        require(segments.size == 5 && segments.none(String::isEmpty)) { "compact JWE must contain exactly five segments" }

        val headerBytes = Encoding.decodeBase64Url(segments[0], "protected header")
        require(headerBytes.size <= MAXIMUM_HEADER_BYTES) { "protected header exceeds limit" }
        val header = CanonicalJson.parseCanonical(headerBytes, "protected header").asObject("protected header")
        require(header.keys == exactHeaderFields) { "protected header fields are not exact" }
        require(header.string("alg") == ALG) { "wrong JWE alg" }
        require(header.string("enc") == ENC) { "wrong JWE enc" }
        require(header.number("p2c") == P2C.toLong()) { "wrong JWE p2c" }
        require(header.string("typ") == TYPE) { "wrong JWE typ" }
        require(header.strings("crit") == exactCrit) { "wrong JWE crit" }
        require(header.string("profile_id") == ACTIVE_PROFILE_ID) { "wrong profile_id" }
        require(header.number("schema_version") == SCHEMA_VERSION.toLong()) { "wrong schema_version" }
        Encoding.requireUtcSeconds(header.string("created_at"))
        require(Regex("^[0-9a-f]{64}$").matches(header.string("scope_digest"))) { "invalid scope_digest" }

        val p2s = Encoding.decodeBase64Url(header.string("p2s"), "p2s")
        require(p2s.size == 16) { "p2s must decode to exactly 16 octets" }
        val wrappedKey = Encoding.decodeBase64Url(segments[1], "encrypted key")
        require(wrappedKey.size == 24) { "encrypted key has wrong size" }
        val iv = Encoding.decodeBase64Url(segments[2], "IV")
        require(iv.size == 12) { "IV must be 96 bits" }
        val ciphertext = Encoding.decodeBase64Url(segments[3], "ciphertext")
        require(ciphertext.size <= MAXIMUM_PLAINTEXT_BYTES) { "ciphertext exceeds plaintext limit" }
        val tag = Encoding.decodeBase64Url(segments[4], "authentication tag")
        require(tag.size == 16) { "authentication tag must be 128 bits" }

        val password = validatePassword(passwordProvider())
        try {
            val keyEncryptionKey = pbkdf2HmacSha256(password, pbes2SaltInput(p2s), P2C, 16)
            val contentKey = try {
                aesUnwrap(keyEncryptionKey, wrappedKey)
            } catch (exception: Exception) {
                throw IllegalArgumentException("wrong password or wrapped key", exception)
            } finally {
                keyEncryptionKey.fill(0)
            }
            try {
                val plaintextBytes = try {
                    aesGcmDecrypt(
                        contentKey,
                        iv,
                        segments[0].toByteArray(StandardCharsets.US_ASCII),
                        ciphertext + tag,
                    )
                } catch (exception: AEADBadTagException) {
                    throw IllegalArgumentException("wrong password or tampered JWE", exception)
                }
                require(plaintextBytes.size <= MAXIMUM_PLAINTEXT_BYTES) { "plaintext exceeds limit" }
                try {
                    val plaintext = CanonicalJson.parseCanonical(plaintextBytes, "plaintext").asObject("plaintext")
                    require(plaintext.keys == exactPlaintextFields) { "plaintext fields are not exact" }
                    val metadata = HistoryExportMetadata(
                        profileId = plaintext.string("profile_id"),
                        schemaVersion = plaintext.number("schema_version").toInt(),
                        createdAt = plaintext.string("created_at"),
                        selectedRecordIds = plaintext.strings("selected_record_ids"),
                    )
                    validateMetadata(metadata)
                    require(metadata.profileId == header.string("profile_id")) { "profile metadata mismatch" }
                    require(metadata.schemaVersion.toLong() == header.number("schema_version")) { "schema metadata mismatch" }
                    require(metadata.createdAt == header.string("created_at")) { "created_at metadata mismatch" }
                    require(scopeDigest(metadata.selectedRecordIds) == header.string("scope_digest")) { "scope digest mismatch" }
                    return metadata
                } finally {
                    plaintextBytes.fill(0)
                }
            } finally {
                contentKey.fill(0)
            }
        } finally {
            password.fill(0)
        }
    }

    fun importBytes(compact: ByteArray, passwordProvider: () -> ByteArray): HistoryExportMetadata =
        import(ByteArrayInputStream(compact), passwordProvider)

    fun pbes2SaltInput(p2s: ByteArray): ByteArray {
        require(p2s.size == 16) { "p2s must be exactly 16 octets" }
        return ALG.toByteArray(StandardCharsets.US_ASCII) + byteArrayOf(0) + p2s
    }

    fun deriveFixtureKey(passwordUtf8: ByteArray, p2s: ByteArray): ByteArray {
        return deriveKey(passwordUtf8, p2s)
    }

    internal fun deriveKey(passwordUtf8: ByteArray, p2s: ByteArray): ByteArray {
        val password = validatePassword(passwordUtf8)
        return try {
            pbkdf2HmacSha256(password, pbes2SaltInput(p2s), P2C, 16)
        } finally {
            password.fill(0)
        }
    }

    private fun validatePassword(passwordUtf8: ByteArray): ByteArray {
        val decoded = Encoding.strictUtf8(passwordUtf8, "password")
        val normalized = Normalizer.normalize(decoded, Normalizer.Form.NFC)
        val scalarCount = normalized.codePointCount(0, normalized.length)
        require(scalarCount in 14..128) { "password must contain 14..128 Unicode scalar values after NFC" }
        normalized.codePoints().forEach { codePoint ->
            require(codePoint !in 0x00..0x1f && codePoint !in 0x7f..0x9f) { "password contains C0/C1 control" }
        }
        val bytes = normalized.toByteArray(StandardCharsets.UTF_8)
        require(bytes.size <= 512) { "password exceeds 512 UTF-8 bytes" }
        return bytes
    }

    private fun validateMetadata(metadata: HistoryExportMetadata) {
        require(metadata.profileId == ACTIVE_PROFILE_ID) { "profile_id must be $ACTIVE_PROFILE_ID" }
        require(metadata.schemaVersion == SCHEMA_VERSION) { "schema_version must be $SCHEMA_VERSION" }
        Encoding.requireUtcSeconds(metadata.createdAt)
        require(metadata.selectedRecordIds.size in 1..10_000) { "selected_record_ids count out of range" }
        metadata.selectedRecordIds.forEachIndexed { index, id ->
            Encoding.requireVisibleAscii(id, 1, 128, "selected_record_ids[$index]")
        }
        val sorted = metadata.selectedRecordIds.sortedWith { left, right ->
            compareUnsignedUtf8(left.toByteArray(StandardCharsets.UTF_8), right.toByteArray(StandardCharsets.UTF_8))
        }
        require(metadata.selectedRecordIds == sorted && sorted.toSet().size == sorted.size) {
            "selected_record_ids must be unique and UTF-8 lexicographically ascending"
        }
    }

    private fun compareUnsignedUtf8(left: ByteArray, right: ByteArray): Int {
        for (index in 0 until minOf(left.size, right.size)) {
            val difference = (left[index].toInt() and 0xff) - (right[index].toInt() and 0xff)
            if (difference != 0) return difference
        }
        return left.size - right.size
    }

    private fun scopeDigest(ids: List<String>): String {
        val objectBytes = CanonicalJson.encode(
            CanonicalJson.obj(
                "domain" to JsonString(SCOPE_DOMAIN),
                "selected_record_ids" to JsonArray(ids.map(::JsonString)),
            ),
        )
        return Encoding.lowercaseHex(Encoding.sha256(objectBytes))
    }

    private fun header(metadata: HistoryExportMetadata, p2s: String, scopeDigest: String): ByteArray =
        CanonicalJson.encode(
            CanonicalJson.obj(
                "alg" to JsonString(ALG),
                "enc" to JsonString(ENC),
                "p2s" to JsonString(p2s),
                "p2c" to JsonNumber(P2C.toLong()),
                "typ" to JsonString(TYPE),
                "crit" to JsonArray(exactCrit.map(::JsonString)),
                "profile_id" to JsonString(metadata.profileId),
                "schema_version" to JsonNumber(metadata.schemaVersion.toLong()),
                "created_at" to JsonString(metadata.createdAt),
                "scope_digest" to JsonString(scopeDigest),
            ),
        )

    private fun plaintext(metadata: HistoryExportMetadata): ByteArray = CanonicalJson.encode(
        CanonicalJson.obj(
            "schema_version" to JsonNumber(metadata.schemaVersion.toLong()),
            "profile_id" to JsonString(metadata.profileId),
            "created_at" to JsonString(metadata.createdAt),
            "selected_record_ids" to JsonArray(metadata.selectedRecordIds.map(::JsonString)),
        ),
    )

    private fun pbkdf2HmacSha256(password: ByteArray, salt: ByteArray, iterations: Int, length: Int): ByteArray {
        require(iterations > 0 && length in 1..32) { "unsupported PBKDF2 parameters" }
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(password, "HmacSHA256"))
        val blockIndex = byteArrayOf(0, 0, 0, 1)
        var current = mac.doFinal(salt + blockIndex)
        var next = ByteArray(current.size)
        val result = current.copyOf()
        try {
            repeat(iterations - 1) {
                mac.update(current)
                mac.doFinal(next, 0)
                for (index in result.indices) result[index] = (result[index].toInt() xor next[index].toInt()).toByte()
                val previous = current
                current = next
                next = previous
            }
            return result.copyOf(length)
        } finally {
            current.fill(0)
            next.fill(0)
            result.fill(0)
        }
    }

    internal fun aesWrap(keyEncryptionKey: ByteArray, contentKey: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AESWrap")
        cipher.init(Cipher.WRAP_MODE, SecretKeySpec(keyEncryptionKey, "AES"))
        return cipher.wrap(SecretKeySpec(contentKey, "AES"))
    }

    internal fun aesUnwrap(keyEncryptionKey: ByteArray, wrappedKey: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AESWrap")
        cipher.init(Cipher.UNWRAP_MODE, SecretKeySpec(keyEncryptionKey, "AES"))
        return cipher.unwrap(wrappedKey, "AES", Cipher.SECRET_KEY).encoded
    }

    internal fun aesGcmEncrypt(key: ByteArray, iv: ByteArray, aad: ByteArray, plaintext: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
        cipher.updateAAD(aad)
        return cipher.doFinal(plaintext)
    }

    internal fun aesGcmDecrypt(key: ByteArray, iv: ByteArray, aad: ByteArray, encrypted: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
        cipher.updateAAD(aad)
        return cipher.doFinal(encrypted)
    }
}

private fun JsonValue.asObject(label: String): JsonFields =
    JsonFields((this as? JsonObject)?.values ?: throw IllegalArgumentException("$label must be an object"))

private class JsonFields(private val values: LinkedHashMap<String, JsonValue>) {
    val keys: Set<String> get() = values.keys

    fun string(name: String): String = (values[name] as? JsonString)?.value
        ?: throw IllegalArgumentException("$name must be a string")

    fun number(name: String): Long = (values[name] as? JsonNumber)?.value
        ?: throw IllegalArgumentException("$name must be an integer")

    fun strings(name: String): List<String> = ((values[name] as? JsonArray)?.values
        ?: throw IllegalArgumentException("$name must be an array")).map {
        (it as? JsonString)?.value ?: throw IllegalArgumentException("$name must contain strings")
    }
}
