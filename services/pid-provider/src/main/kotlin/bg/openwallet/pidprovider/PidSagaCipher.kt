package bg.openwallet.pidprovider

import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

internal class PidSagaCipher(keyBytes: ByteArray) {
    private val key = SecretKeySpec(keyBytes.also { require(it.size == 32) { "PID saga encryption requires a 32-byte key" } }, "AES")
    private val random = SecureRandom()

    fun encrypt(transaction: Transaction): ByteArray {
        val iv = ByteArray(IV_BYTES).also(random::nextBytes)
        val cipher = cipher(Cipher.ENCRYPT_MODE, iv, transaction.runId, transaction.issuanceId)
        return MAGIC + iv + cipher.doFinal(JSON.writeValueAsBytes(transaction.toNode()))
    }

    fun decrypt(envelope: ByteArray, runId: String, issuanceId: String, revision: Long): Transaction {
        require(envelope.size >= MAGIC.size + IV_BYTES + TAG_BITS / Byte.SIZE_BITS &&
            envelope.copyOfRange(0, MAGIC.size).contentEquals(MAGIC)) { "Invalid PID saga envelope" }
        val start = MAGIC.size + IV_BYTES
        val cipher = cipher(Cipher.DECRYPT_MODE, envelope.copyOfRange(MAGIC.size, start), runId, issuanceId)
        val transaction = Transaction.fromNode(JSON.readTree(cipher.doFinal(envelope, start, envelope.size - start)))
        check(transaction.runId == runId && transaction.issuanceId == issuanceId && transaction.revision == revision) {
            "PID saga metadata mismatch"
        }
        return transaction
    }

    private fun cipher(mode: Int, iv: ByteArray, runId: String, issuanceId: String): Cipher {
        val aad = ByteArrayOutputStream()
        DataOutputStream(aad).use { output ->
            output.write(MAGIC)
            for (id in listOf(runId, issuanceId)) {
                val bytes = id.toByteArray(Charsets.UTF_8)
                output.writeInt(bytes.size)
                output.write(bytes)
            }
        }
        return Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(mode, key, GCMParameterSpec(TAG_BITS, iv))
            updateAAD(aad.toByteArray())
        }
    }

    private companion object {
        val MAGIC = byteArrayOf(0x42, 0x47, 0x53, 0x01)
        const val IV_BYTES = 12
        const val TAG_BITS = 128
    }
}
