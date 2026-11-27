package bg.openwallet.synthetic.wallet.storage

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import java.io.File
import java.io.FileNotFoundException
import java.io.IOException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import bg.openwallet.androidwallet.EncryptedStoreContract
import bg.openwallet.androidwallet.EncryptedStorePolicy

/** An atomic, no-backup vault using authenticated encryption with a device-local key. */
internal class EncryptedWalletStorage(
    val read: () -> ByteArray?,
    val write: (ByteArray) -> Unit,
    private val cipher: WalletStorageCipher,
) {
    init {
        EncryptedStorePolicy.requireSecure(EncryptedStoreContract(
            encryptedAtRest = true, integrityProtected = true, noBackup = true, noDefaultSync = true,
            excludedFromPlatformIndexing = true, hasPlaintextSidecar = false,
        ))
    }

    fun seal(plaintext: ByteArray, aad: ByteArray): ByteArray = try {
        cipher.seal(plaintext, aad)
    } finally {
        plaintext.fill(0)
    }

    fun open(ciphertext: ByteArray, aad: ByteArray): ByteArray = cipher.open(ciphertext, aad)

    companion object {
        @Synchronized
        fun android(context: Context, directoryName: String, alias: String): EncryptedWalletStorage {
            val directory = File(context.noBackupFilesDir, directoryName).apply { mkdirs() }
            val baseFile = File(directory, "vault-v1")
            val file = AtomicFile(baseFile)
            fun hasVault() = baseFile.exists() || File(directory, "vault-v1.bak").exists()
            val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            val key = keyStore.getKey(alias, null)?.let { it as SecretKey } ?: run {
                check(!hasVault()) { "Local vault key is unavailable" }
                KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
                    init(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                        .setKeySize(256)
                        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                        .setRandomizedEncryptionRequired(true)
                        .build())
                    generateKey()
                }
            }
            return EncryptedWalletStorage(
                read = {
                    try {
                        file.readFully()
                    } catch (_: FileNotFoundException) {
                        if (hasVault()) throw IOException("Local vault is unreadable")
                        null
                    }
                },
                write = { bytes ->
                    val out = file.startWrite()
                    try {
                        out.write(bytes)
                        out.fd.sync()
                    } catch (failure: Exception) {
                        file.failWrite(out)
                        throw failure
                    }
                    file.finishWrite(out)
                    if (!file.readFully().contentEquals(bytes)) throw IOException("Local vault commit did not persist")
                },
                cipher = AesGcmWalletCipher(key),
            )
        }
    }
}

internal interface WalletStorageCipher {
    fun seal(plaintext: ByteArray, aad: ByteArray): ByteArray
    fun open(ciphertext: ByteArray, aad: ByteArray): ByteArray
}

internal class AesGcmWalletCipher(private val key: SecretKey) : WalletStorageCipher {
    override fun seal(plaintext: ByteArray, aad: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        // Android Keystore generates the IV and refuses one supplied by the caller.
        cipher.init(Cipher.ENCRYPT_MODE, key)
        check(cipher.iv.size == IV_BYTES)
        cipher.updateAAD(aad)
        return cipher.iv + cipher.doFinal(plaintext)
    }

    override fun open(ciphertext: ByteArray, aad: ByteArray): ByteArray {
        require(ciphertext.size >= IV_BYTES + TAG_BITS / Byte.SIZE_BITS)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, ciphertext, 0, IV_BYTES))
        cipher.updateAAD(aad)
        return cipher.doFinal(ciphertext, IV_BYTES, ciphertext.size - IV_BYTES)
    }

    private companion object {
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val IV_BYTES = 12
        const val TAG_BITS = 128
    }
}
