package bg.openwallet.synthetic.wallet.demo

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import bg.openwallet.androidwallet.*
import bg.openwallet.androidwallet.demo.SyntheticCorePrimitives
import java.io.File
import java.io.FileNotFoundException
import java.io.IOException
import java.security.KeyStore
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** One atomic commit binds wallet and history updates. Each section has its own AEAD boundary. */
internal class EncryptedWalletStorage(
    private val read: () -> ByteArray?,
    private val write: (ByteArray) -> Unit,
    private val cipher: WalletStorageCipher,
) : DemoStorage {
    private data class Sections(val wallet: String, val history: String, val quarantine: String?)

    init {
        EncryptedStorePolicy.requireSecure(EncryptedStoreContract(
            encryptedAtRest = true, integrityProtected = true, noBackup = true, noDefaultSync = true,
            excludedFromPlatformIndexing = true, hasPlaintextSidecar = false,
        ))
    }

    @Synchronized
    override fun load(): DemoData {
        val sections = readSections() ?: return DemoData()
        val wallet = decodeWallet(open("wallet", sections.wallet))
        val history = readHistory(sections)
            ?: return DemoData(wallet, quarantine = quarantine(sections))
        return DemoData(wallet, history, sections.quarantine?.let(::evidence))
    }

    @Synchronized
    override fun save(data: DemoData) {
        val previous = readSections()
        if (previous != null) {
            open("wallet", previous.wallet).fill(0)
            if (readHistory(previous) == null) {
                quarantine(previous)
                throw HistoryQuarantined()
            }
        }
        val records = data.history.map { b64(SyntheticCorePrimitives.history(it)) }
        writeSections(Sections(
            seal("wallet", encodeWallet(data.wallet)), seal("history", json(records)), previous?.quarantine,
        ))
    }

    @Synchronized
    override fun simulateCorruption(): DemoData {
        val current = requireNotNull(readSections())
        val damaged = unb64(current.history)
        damaged[damaged.lastIndex] = (damaged.last().toInt() xor 1).toByte()
        writeSections(current.copy(history = b64(damaged)))
        return load()
    }

    private fun readHistory(sections: Sections): List<LocalHistoryRecord>? = try {
        decodeHistory(open("history", sections.history))
    } catch (_: AEADBadTagException) {
        null
    } catch (_: IllegalArgumentException) {
        null
    }

    private fun quarantine(sections: Sections): QuarantineEvidence {
        writeSections(sections.copy(history = seal("history", json(emptyList<Any>())), quarantine = sections.history))
        return evidence(sections.history)
    }

    private fun evidence(value: String): QuarantineEvidence {
        val bytes = try {
            unb64(value)
        } catch (_: IllegalArgumentException) {
            value.toByteArray(Charsets.UTF_8)
        }
        return QuarantineEvidence(digest(bytes), bytes.size)
    }

    private fun readSections(): Sections? = read()?.let {
        val fields = objectOf(it)
        require(fields["schema"] == SCHEMA.toLong())
        Sections(fields.getValue("wallet") as String, fields.getValue("history") as String, fields["quarantine"] as? String)
    }

    private fun writeSections(value: Sections) = write(json(buildMap {
        put("schema", SCHEMA)
        put("wallet", value.wallet)
        put("history", value.history)
        value.quarantine?.let { put("quarantine", it) }
    }))

    private fun seal(section: String, plaintext: ByteArray): String {
        try {
            return b64(cipher.seal(plaintext, aad(section)))
        } finally {
            plaintext.fill(0)
        }
    }

    private fun open(section: String, encoded: String): ByteArray =
        cipher.open(unb64(encoded), aad(section))

    private fun aad(section: String) = "BGOW-ANDROID-DEMO:v$SCHEMA:$section".toByteArray(Charsets.UTF_8)

    private fun encodeWallet(value: DemoWalletData): ByteArray = json(buildMap {
        put("state", value.activationState.name)
        value.receipt?.let { put("activation", listOf(it.activationRequestId, it.activationBindingDigest, it.receiptDigest)) }
        put("full", with(value.full) {
            mapOf(
                "units" to unitKeys, "account" to account.orEmpty(), "consumedAgeOrdinal" to consumedAgeOrdinal,
                "reminders" to migrationPreferences.reminders.toString(), "selectedState" to selectedState,
                "receipt" to migrationReceipt.orEmpty(), "replay" to paymentReplay, "verifierUses" to verifierUses,
                "migrationItems" to migrationItems.mapValues { (_, entry) -> encodeMigrationItem(entry) },
            )
        })
        put("credentials", value.credentials.map { credential ->
            when (credential) {
                is StoredCredential.Membership -> with(credential) {
                    mapOf("kind" to kind.name, "issuerId" to issuer.name, "issuer" to b64(issuerSpki),
                        "attestations" to attestations, "receivedAt" to receivedAt)
                }
                is StoredCredential.Pid -> with(credential) {
                    mapOf(
                        "kind" to kind.name, "issuer" to b64(issuerSpki), "mdoc" to b64(mdoc.encoded), "mdocRoot" to b64(mdoc.issuerRoot),
                        "sdJwt" to sdJwt, "holder" to b64(holderPrivate), "pair" to with(receipt) {
                            listOf(issuanceTransactionId, runId, mdocCredentialDigest, sdJwtCredentialDigest, mdocTargetKeyJkt,
                                sdJwtTargetKeyJkt, pairBindingDigest, receiptDigest, activatedAt, expiresAt, gateLiftCount)
                        },
                    )
                }
                is StoredCredential.Age -> with(credential) {
                    mapOf("kind" to kind.name, "issuer" to b64(issuerSpki), "credentials" to credentials,
                        "holders" to privateKeys.map(::b64), "holderPublic" to holderPublicKeys.map(::b64),
                        "ageMdocs" to ageMdocs.map(::b64))
                }
            }
        })
    })

    private fun decodeWallet(bytes: ByteArray): DemoWalletData = try {
        val fields = objectOf(bytes)
        val state = WalletUnitActivationState.valueOf(fields.getValue("state") as String)
        val receipt = (fields["activation"] as? List<*>)?.let {
            ActivationReceipt(it[0] as String, it[1] as String, it[2] as String, state)
        }
        require((receipt != null) == (state == WalletUnitActivationState.OPERATIONAL))
        val credentials = (fields.getValue("credentials") as List<*>).map { raw ->
            val item = raw as Map<*, *>
            fun text(name: String) = item[name] as String
            when (CredentialKind.valueOf(text("kind"))) {
                CredentialKind.PID -> {
                    val pair = item["pair"] as List<*>
                    StoredCredential.Pid(
                        unb64(text("issuer")), StoredMdoc(unb64(text("mdoc")), unb64(text("mdocRoot"))), text("sdJwt"), unb64(text("holder")),
                        PidPairActivationReceipt(
                            pair[0] as String, pair[1] as String, pair[2] as String, pair[3] as String, pair[4] as String,
                            pair[5] as String, pair[6] as String, pair[7] as String, pair[8] as Long, pair[9] as Long,
                            (pair[10] as Long).toInt(),
                        ),
                    )
                }
                CredentialKind.MEMBERSHIP -> StoredCredential.Membership(
                    FullIssuer.valueOf(text("issuerId")), unb64(text("issuer")),
                    (item["attestations"] as List<*>).map { it as String },
                    item["receivedAt"] as? Long ?: 0,
                )
                CredentialKind.AGE -> StoredCredential.Age(
                    unb64(text("issuer")), (item["credentials"] as List<*>).map { it as String },
                    (item["holders"] as List<*>).map { unb64(it as String) },
                    (item["holderPublic"] as? List<*>)?.map { unb64(it as String) }.orEmpty(),
                    (item["ageMdocs"] as? List<*>)?.map { unb64(it as String) }.orEmpty(),
                )
            }
        }
        require(credentials.distinctBy { it.project().id }.size == credentials.size)
        val full = (fields["full"] as? Map<*, *>)?.let {
            FullWalletState(
                (it["units"] as List<*>).map { id -> id as String },
                (it["account"] as? String)?.ifEmpty { null },
                (it["consumedAgeOrdinal"] as Long).toInt(),
                MigrationPreferences((it["reminders"] as String).toBooleanStrict()),
                (it["selectedState"] as List<*>).map { id -> id as String },
                (it["receipt"] as String).ifEmpty { null },
                (it["replay"] as Map<*, *>).entries.associate { (id, time) -> id as String to time as Long },
                (it["verifierUses"] as List<*>).map { time -> time as Long },
                (it["migrationItems"] as? Map<*, *>)?.entries?.associate { (key, entry) ->
                    key as String to decodeMigrationItem(entry as Map<*, *>)
                }.orEmpty(),
            )
        } ?: FullWalletState()
        DemoWalletData(state, receipt, credentials, full)
    } finally {
        bytes.fill(0)
    }

    private fun encodeMigrationItem(entry: StoredMigrationItem) = buildMap<String, Any> {
        put("position", entry.result.position)
        put("disposition", entry.result.disposition.name)
        entry.result.credentialType?.let { put("type", it) }
        entry.result.reason?.let { put("reason", it.name) }
        entry.reissuance?.let { info ->
            put("reissuance", listOf(info.credentialIdentifier, info.format, info.issuerType, info.issuerName,
                info.supplyPointURL, info.issuerIdentifier.map { listOf(it.type, it.identifier) }))
        }
    }

    private fun decodeMigrationItem(fields: Map<*, *>): StoredMigrationItem {
        val item = MigrationImportedItem(
            (fields["position"] as Long).toInt(), fields["type"] as? String,
            MigrationDisposition.valueOf(fields["disposition"] as String),
            (fields["reason"] as? String)?.let(MigrationReason::valueOf),
        )
        val info = (fields["reissuance"] as? List<*>)?.let { row ->
            MigrationCredentialInfo(row[0] as String, row[1] as String, (row[5] as List<*>).map {
                val (type, identifier) = it as List<*>
                MigrationIssuerIdentifier(type as String, identifier as String)
            }, row[2] as String, row[3] as String, row[4] as String)
        }
        return StoredMigrationItem(item, info)
    }

    private fun decodeHistory(bytes: ByteArray): List<LocalHistoryRecord> = try {
        val store = LocalHistoryStore(MinimumRetentionPolicy.Unknown)
        val records = requireNotNull(SyntheticCorePrimitives.decode(bytes) as? List<*>)
        records.forEach { store.write(DemoHistoryCodec.decode(unb64(requireNotNull(it as? String)))) }
        store.records()
    } finally {
        bytes.fill(0)
    }

    companion object {
        private const val SCHEMA = 1

        @Synchronized
        fun android(context: Context): EncryptedWalletStorage {
            val directory = File(context.noBackupFilesDir, "synthetic-demo").apply { mkdirs() }
            val baseFile = File(directory, "vault-v1")
            val file = AtomicFile(baseFile)
            fun hasVault() = baseFile.exists() || File(directory, "vault-v1.bak").exists()
            val alias = "bgow.synthetic.demo.storage.v1"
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

internal class HistoryQuarantined : IOException("History integrity check failed and the ciphertext was quarantined")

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
