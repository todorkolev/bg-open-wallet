package bg.openwallet.synthetic.wallet.demo

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import bg.openwallet.androidwallet.*
import bg.openwallet.androidwallet.demo.SyntheticCorePrimitives
import java.io.File
import java.io.FileNotFoundException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

internal data class DemoWalletData(
    val activationState: WalletUnitActivationState = WalletUnitActivationState.INSTALLED,
    val receipt: ActivationReceipt? = null,
    val credentials: List<StoredCredential> = emptyList(),
    val full: FullWalletState = FullWalletState(),
)

internal data class DemoData(
    val wallet: DemoWalletData = DemoWalletData(),
    val history: List<LocalHistoryRecord> = emptyList(),
    val quarantine: QuarantineEvidence? = null,
)

internal interface DemoStorage {
    fun load(): DemoData
    fun save(data: DemoData)
    fun simulateCorruption(): DemoData
}

/** One atomic commit binds wallet and history updates. Each section has its own AEAD boundary. */
internal class EncryptedDemoStorage(
    private val read: () -> ByteArray?,
    private val write: (ByteArray) -> Unit,
    private val key: SecretKey,
) : DemoStorage {
    private data class Sections(val wallet: String, val history: String, val quarantine: String?)

    init {
        EncryptedStorePolicy.requireSecure(EncryptedStoreContract(
            encryptedAtRest = true, integrityProtected = true, noBackup = true, noDefaultSync = true,
            excludedFromPlatformIndexing = true, hasPlaintextSidecar = false,
        ))
    }

    override fun load(): DemoData {
        val sections = readSections() ?: return DemoData()
        val wallet = decodeWallet(open("wallet", sections.wallet))
        val history = try {
            decodeHistory(open("history", sections.history))
        } catch (_: javax.crypto.AEADBadTagException) {
            null
        } catch (_: IllegalArgumentException) {
            null
        }
        if (history != null) return DemoData(wallet, history, evidence(sections.quarantine))
        writeSections(sections.copy(history = seal("history", json(emptyList<Any>())), quarantine = sections.history))
        return DemoData(wallet, quarantine = evidence(sections.history))
    }

    override fun save(data: DemoData) {
        val previous = readSections()
        val records = data.history.map { b64(SyntheticCorePrimitives.history(it)) }
        writeSections(Sections(
            seal("wallet", encodeWallet(data.wallet)), seal("history", json(records)), previous?.quarantine,
        ))
    }

    override fun simulateCorruption(): DemoData {
        val current = requireNotNull(readSections())
        val damaged = unb64(current.history)
        damaged[damaged.lastIndex] = (damaged.last().toInt() xor 1).toByte()
        writeSections(current.copy(history = b64(damaged)))
        return load()
    }

    private fun evidence(value: String?): QuarantineEvidence? = value?.let {
        val bytes = unb64(it)
        QuarantineEvidence(digest(bytes), bytes.size)
    }

    private fun readSections(): Sections? = read()?.let {
        val fields = objectOf(it)
        require(fields["schema"] == 1L)
        Sections(fields.getValue("wallet") as String, fields.getValue("history") as String, fields["quarantine"] as? String)
    }

    private fun writeSections(value: Sections) = write(json(buildMap {
        put("schema", 1)
        put("wallet", value.wallet)
        put("history", value.history)
        value.quarantine?.let { put("quarantine", it) }
    }))

    private fun seal(section: String, plaintext: ByteArray): String {
        try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, key)
            check(cipher.iv.size == 12)
            cipher.updateAAD("BGOW-ANDROID-DEMO:v1:$section".toByteArray())
            return b64(cipher.iv + cipher.doFinal(plaintext))
        } finally {
            plaintext.fill(0)
        }
    }

    private fun open(section: String, encoded: String): ByteArray {
        val ciphertext = unb64(encoded)
        require(ciphertext.size >= 28)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, ciphertext, 0, 12))
        cipher.updateAAD("BGOW-ANDROID-DEMO:v1:$section".toByteArray())
        return cipher.doFinal(ciphertext, 12, ciphertext.size - 12)
    }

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
                        "holders" to privateKeys.map(::b64), "holderPublic" to holderPublicKeys.map(::b64))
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
        (SyntheticCorePrimitives.decode(bytes) as List<*>).forEach {
            store.write(DemoHistoryCodec.decode(unb64(it as String)))
        }
        store.records()
    } finally {
        bytes.fill(0)
    }

    companion object {
        fun android(context: Context): EncryptedDemoStorage {
            val directory = File(context.noBackupFilesDir, "synthetic-demo").apply { mkdirs() }
            val file = AtomicFile(File(directory, "vault-v1"))
            val alias = "bgow.synthetic.demo.storage.v1"
            val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            val key = keyStore.getKey(alias, null) as? SecretKey ?: KeyGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore",
            ).run {
                init(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                    .setKeySize(256)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .build())
                generateKey()
            }
            return EncryptedDemoStorage(
                read = {
                    try {
                        file.readFully()
                    } catch (_: FileNotFoundException) {
                        if (file.baseFile.exists()) throw java.io.IOException("Local vault is unreadable")
                        null
                    }
                },
                write = { bytes ->
                    val out = file.startWrite()
                    try {
                        out.write(bytes)
                        file.finishWrite(out)
                    } catch (failure: Exception) {
                        file.failWrite(out)
                        throw failure
                    }
                },
                key = key,
            )
        }
    }
}
