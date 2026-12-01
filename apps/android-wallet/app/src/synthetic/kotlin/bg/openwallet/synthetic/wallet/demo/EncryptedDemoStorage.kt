package bg.openwallet.synthetic.wallet.demo

import android.content.Context
import bg.openwallet.androidwallet.*
import bg.openwallet.androidwallet.demo.SyntheticCorePrimitives
import bg.openwallet.synthetic.wallet.b64
import bg.openwallet.synthetic.wallet.digest
import bg.openwallet.synthetic.wallet.gateway.*
import bg.openwallet.synthetic.wallet.json
import bg.openwallet.synthetic.wallet.objectOf
import bg.openwallet.synthetic.wallet.unb64
import java.io.IOException
import javax.crypto.AEADBadTagException

import bg.openwallet.synthetic.wallet.storage.EncryptedWalletStorage

/** One atomic commit binds wallet and history updates. Each section has its own AEAD boundary. */
internal class EncryptedDemoStorage(private val vault: EncryptedWalletStorage) : DemoStorage {
    private data class Sections(val wallet: String, val history: String, val quarantine: String?)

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

    private fun readSections(): Sections? = vault.read()?.let {
        val fields = objectOf(it)
        require(fields["schema"] == SCHEMA.toLong())
        Sections(fields.getValue("wallet") as String, fields.getValue("history") as String, fields["quarantine"] as? String)
    }

    private fun writeSections(value: Sections) = vault.write(json(buildMap {
        put("schema", SCHEMA)
        put("wallet", value.wallet)
        put("history", value.history)
        value.quarantine?.let { put("quarantine", it) }
    }))

    private fun seal(section: String, plaintext: ByteArray): String = b64(vault.seal(plaintext, aad(section)))

    private fun open(section: String, encoded: String): ByteArray =
        vault.open(unb64(encoded), aad(section))

    private fun aad(section: String) = "BGOW-ANDROID-DEMO:v$SCHEMA:$section".toByteArray(Charsets.UTF_8)

    private fun encodeWallet(value: DemoWalletData): ByteArray = json(buildMap {
        put("state", value.activationState.name)
        value.receipt?.let { put("activation", listOf(it.activationRequestId, it.activationBindingDigest, it.receiptDigest)) }
        put("full", with(value.full) {
            buildMap {
                put("units", unitKeys)
                put("account", account.orEmpty())
                put("consumedAgeOrdinal", consumedAgeOrdinal)
                put("reminders", migrationPreferences.reminders.toString())
                put("selectedState", selectedState)
                put("receipt", migrationReceipt.orEmpty())
                put("replay", paymentReplay)
                put("verifierUses", verifierUses)
                put("migrationItems", migrationItems.mapValues { (_, entry) -> encodeMigrationItem(entry) })
                put("paymentPinFailures", paymentPinFailures)
                paymentPinHash?.let { pin ->
                    put("paymentPinHash", mapOf("salt" to pin.salt, "hash" to pin.hash, "iterations" to pin.iterations))
                }
            }
        })
        put("credentials", value.credentials.map { credential ->
            when (credential) {
                is StoredCredential.Membership -> with(credential) {
                    mapOf("kind" to kind.name, "issuerId" to DemoIssuer.entries.single { it.descriptor == issuer }.name, "issuer" to b64(issuerSpki),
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
                is StoredCredential.Mdl -> with(credential) {
                    mapOf(
                        "kind" to kind.name, "issuer" to b64(issuerSpki),
                        "mdoc" to b64(mdoc.encoded), "mdocRoot" to b64(mdoc.issuerRoot),
                        "holder" to b64(holderPrivate),
                    )
                }
                is StoredCredential.Ehic -> with(credential) {
                    mapOf(
                        "kind" to kind.name, "issuer" to b64(issuerSpki),
                        "sdJwt" to sdJwt, "holder" to b64(holderPrivate),
                    )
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
                    DemoIssuer.valueOf(text("issuerId")).descriptor, unb64(text("issuer")),
                    (item["attestations"] as List<*>).map { it as String },
                    item["receivedAt"] as? Long ?: 0,
                )
                CredentialKind.AGE -> StoredCredential.Age(
                    unb64(text("issuer")), (item["credentials"] as List<*>).map { it as String },
                    (item["holders"] as List<*>).map { unb64(it as String) },
                    (item["holderPublic"] as? List<*>)?.map { unb64(it as String) }.orEmpty(),
                    (item["ageMdocs"] as? List<*>)?.map { unb64(it as String) }.orEmpty(),
                )
                CredentialKind.MDL -> StoredCredential.Mdl(
                    unb64(text("issuer")),
                    StoredMdoc(unb64(text("mdoc")), unb64(text("mdocRoot"))),
                    unb64(text("holder")),
                )
                CredentialKind.EHIC -> StoredCredential.Ehic(
                    unb64(text("issuer")),
                    text("sdJwt"),
                    unb64(text("holder")),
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
                paymentPinFailures = it["paymentPinFailures"]?.let { timestamps ->
                    (timestamps as List<*>).map { time -> time as Long }.also { failures ->
                        require(failures.size <= 5)
                    }
                }.orEmpty(),
                paymentPinHash = (it["paymentPinHash"] as? Map<*, *>)?.let { pin ->
                    val iterations = (pin["iterations"] as? Long)?.toInt() ?: LEGACY_PIN_PBKDF2_ITERATIONS
                    require(iterations >= LEGACY_PIN_PBKDF2_ITERATIONS)
                    StoredPinHash(pin["salt"] as String, pin["hash"] as String, iterations)
                },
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

        fun android(context: Context) = EncryptedDemoStorage(
            EncryptedWalletStorage.android(context, "synthetic-demo", "bgow.synthetic.demo.storage.v1"),
        )
    }
}

internal class HistoryQuarantined : IOException("History integrity check failed and the ciphertext was quarantined")
