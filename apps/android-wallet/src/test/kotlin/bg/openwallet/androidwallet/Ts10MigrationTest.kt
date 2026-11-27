package bg.openwallet.androidwallet

import java.io.ByteArrayInputStream
import java.nio.file.Files
import java.security.KeyPairGenerator
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.time.Clock
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset

internal val ts10MigrationRegressions = listOf(
    Regression("TS10 device-bound entries are metadata-only", 201) {
        val fixture = Ts10Fixture()
        val source = byteArrayOf(17, 21, 38)
        val result = fixture.export(listOf(MigrationExportItem(fixture.mdoc, true, credential = source)))
        val fields = fixture.decrypt(result)
        check((fields["listOfCredentials"] as JsonArray).values.size == 1)
        check((fields["nonDeviceBoundCredentials"] as JsonArray).values.isEmpty())
        check(source.contentEquals(byteArrayOf(17, 21, 38)))
        check(fixture.import(result).items.single().reason == MigrationReason.REISSUANCE_REQUIRED)
    },
    Regression("TS10 full transfer versus explicit metadata choice", 202) {
        val fixture = Ts10Fixture()
        val token = fixture.credential()
        val metadata = fixture.export(listOf(MigrationExportItem(fixture.info, false, credential = token)))
        check((fixture.decrypt(metadata)["nonDeviceBoundCredentials"] as JsonArray).values.isEmpty())
        val full = fixture.export(listOf(MigrationExportItem(fixture.info, false, MigrationChoice.FULL_TRANSFER, token)))
        val fields = fixture.decrypt(full)
        check((fields["listOfCredentials"] as JsonArray).values.isEmpty())
        val entry = (fields["nonDeviceBoundCredentials"] as JsonArray).values.single().objectFields()
        check(entry.keys == setOf("format", "credential") && entry.text("credential").toByteArray().contentEquals(token))
        check(fixture.import(full).disposition == MigrationDisposition.SUCCESS)
        check(fixture.destination.stored.values.single().contentEquals(token))
        check(fixture.destination.borrowed.single().all { it == 0.toByte() })
        val parts = full.encryptedBytes().toString(Charsets.US_ASCII).split('.')
        val header = CanonicalJson.parse(Encoding.decodeBase64Url(parts[0], "header"), "header").objectFields()
        check(header.keys == setOf("alg", "enc", "p2c", "p2s"))
        check(header["p2c"] == JsonNumber(600000) && Encoding.decodeBase64Url(header.text("p2s"), "salt").size == 16)
        check(Encoding.decodeBase64Url(parts[1], "wrapped key").size == 24 &&
            Encoding.decodeBase64Url(parts[2], "IV").size == 12 && Encoding.decodeBase64Url(parts[4], "tag").size == 16)
    },
    Regression("TS10 rejects unsupported profile before reading", 203) {
        val f = Ts10Fixture()
        val encrypted = f.export(emptyList())
        val password = migrationPassword()
        val lock = encrypted.ownerLock.copy(profileId = "ts10")
        expectMigration(MigrationReason.UNSUPPORTED_PROFILE) { f.import(encrypted, lock, password) }
        check(password.all { it == 0.toByte() } && f.destination.items.isEmpty())
        val disabled = Ts10Fixture(migrationEnabled = false)
        expectMigration(MigrationReason.UNSUPPORTED_PROFILE) { disabled.export(emptyList()) }
    },
    Regression("TS10 rejects duplicate and extra fields", 203) {
        val f = Ts10Fixture()
        listOf(
            """{"transactionLog":[],"transactionLog":[],"listOfCredentials":[],"nonDeviceBoundCredentials":[]}""",
            """{"transactionLog":[],"listOfCredentials":[],"nonDeviceBoundCredentials":[],"privateKey":"blocked"}""",
        ).forEach { raw ->
            expectMigration(MigrationReason.MALFORMED) { f.import(f.encrypt(raw)) }
        }
        check(f.destination.items.isEmpty())
    },
    Regression("TS10 rejects metadata and full-transfer conflicts atomically", 203) {
        val f = Ts10Fixture()
        val metadata = f.decrypt(f.export(listOf(MigrationExportItem(f.info, false))))["listOfCredentials"]!!
        val full = f.full(f.credential())
        val data = CanonicalJson.obj(
            "transactionLog" to JsonArray(emptyList()), "listOfCredentials" to metadata,
            "nonDeviceBoundCredentials" to JsonArray(listOf(full)),
        )
        expectMigration(MigrationReason.CONFLICT) { f.import(f.encrypt(CanonicalJson.encode(data).toString(Charsets.UTF_8))) }
        check(f.destination.items.isEmpty())
    },
    Regression("TS10 unavailable issuer and status remain pending", 204) {
        val f = Ts10Fixture()
        val objectBytes = f.encryptFull(f.credential())
        f.issuerUnavailable = true
        val issuerPending = f.import(objectBytes).items.single()
        check(issuerPending.disposition == MigrationDisposition.PENDING && issuerPending.reason == MigrationReason.ISSUER_UNAVAILABLE)
        f.issuerUnavailable = false
        f.status = MigrationCredentialStatus.UNAVAILABLE
        val result = f.import(objectBytes)
        check(result.disposition == MigrationDisposition.PENDING && result.items.single().reason == MigrationReason.STATUS_UNAVAILABLE)
        check(f.destination.stored.isEmpty())
    },
    Regression("TS10 expired full-transfer credentials fail without storage", 204) {
        val f = Ts10Fixture()
        val result = f.import(f.encryptFull(f.credential(expiry = f.clock.instant().epochSecond)))
        check(result.disposition == MigrationDisposition.FAILURE)
        check(result.items.single().reason == MigrationReason.EXPIRED_CREDENTIAL && f.destination.stored.isEmpty())
    },
    Regression("TS10 tampered ciphertext fails even with updated owner lock", 203) {
        val f = Ts10Fixture()
        val exported = f.export(emptyList())
        val compact = exported.encryptedBytes()
        val ciphertextStart = compact.indices.filter { compact[it] == '.'.code.toByte() }[2] + 1
        compact[ciphertextStart] = if (compact[ciphertextStart] == 'A'.code.toByte()) 'B'.code.toByte() else 'A'.code.toByte()
        expectMigration(MigrationReason.OWNER_LOCK_MISMATCH) { f.import(MigrationExport(compact, exported.ownerLock)) }
        expectMigration(MigrationReason.AUTHENTICATION_FAILED) {
            f.import(MigrationExport(compact, exported.ownerLock.copy(objectSha256 = digest(compact))))
        }
        check(f.destination.items.isEmpty())
    },
    Regression("TS10 signature status issuer and schema checks precede sibling storage", 205) {
        val f = Ts10Fixture()
        val invalid = f.credential(keyId = "unknown")
        val full = f.credential()
        val result = f.import(f.encryptFull(full, invalid))
        check(result.disposition == MigrationDisposition.PENDING)
        check(result.items.map { it.disposition } == listOf(MigrationDisposition.SUCCESS, MigrationDisposition.FAILURE))
        check(result.items[1].reason == MigrationReason.UNAUTHORIZED_ISSUER)
        check(f.destination.stored.values.single().contentEquals(full))
        val badSignature = f.credential(signWithAlternateKey = true)
        check(f.import(f.encryptFull(badSignature)).items.single().reason == MigrationReason.INVALID_SIGNATURE)
        val badSchema = f.credential(includeExtraClaim = true)
        check(f.import(f.encryptFull(badSchema)).items.single().reason == MigrationReason.INVALID_SCHEMA)
        f.status = MigrationCredentialStatus.INVALID
        check(f.import(f.encryptFull(full)).items.single().reason == MigrationReason.STATUS_INVALID)
        check(f.destination.stored.size == 1)
        check(f.history.records().any {
            it.payload.nonCompletionReason == MigrationReason.PARTIAL_IMPORT.name &&
                (it.payload as? OtherTransactionPayload)?.projectFields?.get("project_event")?.endsWith(".import.pending") == true
        })
    },
    Regression("TS10 cancel wrong password and failure clear owned buffers", 206) {
        val f = Ts10Fixture()
        val cancelledPassword = migrationPassword()
        expectMigration(MigrationReason.CANCELLED) {
            f.migration.export(f.nextId(), emptyList(), cancelledPassword) { false }
        }
        check(cancelledPassword.all { it == 0.toByte() })
        val exported = f.encryptFull(f.credential())
        val wrongPassword = "different migration password".toByteArray()
        expectMigration(MigrationReason.AUTHENTICATION_FAILED) { f.import(exported, password = wrongPassword) }
        check(wrongPassword.all { it == 0.toByte() })
        var cancelChecks = 0
        val cancelledImportPassword = migrationPassword()
        expectMigration(MigrationReason.CANCELLED) {
            f.migration.import(f.nextId(), exported.encryptedBytes().inputStream(), exported.ownerLock, cancelledImportPassword) {
                ++cancelChecks == 3
            }
        }
        check(cancelledImportPassword.all { it == 0.toByte() } && f.destination.items.isEmpty())
        val badPassword = migrationPassword()
        expectMigration(MigrationReason.MALFORMED) { f.import(f.encrypt("""{"privateKey":"fixture"}"""), password = badPassword) }
        check(badPassword.all { it == 0.toByte() } && f.destination.items.isEmpty())
        val oversized = ByteArray(Ts10Migration.MAX_BYTES + 1)
        expectMigration(MigrationReason.MALFORMED) {
            f.migration.import(f.nextId(), ByteArrayInputStream(oversized), exported.ownerLock, migrationPassword())
        }
    },
    Regression("TS10 local migration and reissuance use minimized history", 207) {
        val f = Ts10Fixture()
        f.import(f.export(listOf(MigrationExportItem(f.mdoc, true))))
        val provider = HistoryParty("issuer-reference", "PIDProvider", "Synthetic issuer", "contact@example.test", "BG")
        MigrationDisposition.entries.forEach {
            val record = f.migration.recordReissuance(f.nextId(), provider, f.mdoc.credentialIdentifier,
                "https://registrar.example.test", it, true)
            val fields = HistoryProjection.fields(record)
            check(record.envelope.transactionType == TransactionType.CredentialReissuance)
            check(fields.keys.containsAll(LocalHistoryFieldOracle.REQUIRED.getValue(TransactionType.CredentialReissuance)))
        }
        check(f.history.count() == 5)
        f.history.records().forEach(LocalHistoryFieldOracle::verify)
        check(f.history.records().map { it.envelope.transactionResult }.toSet() == TransactionResult.entries.toSet())
    },
    Regression("catalogue release signature and digests are verified before document parse", 208) {
        val f = Ts10Fixture()
        val input = f.snapshot()
        val wire = CanonicalJson.encode(CanonicalJson.obj(
            "release_manifest" to JsonString(input.releaseManifest), "profile_index" to JsonString(Encoding.base64Url(input.index)),
            *input.documents.map { (name, bytes) -> name to JsonString(Encoding.base64Url(bytes)) }.toTypedArray(),
        ))
        val admitted = f.catalogue.refreshFrom(wire.inputStream())
        check(admitted.version == 1L)
        check(f.catalogue.currentDocument("definition").contentEquals(input.documents.getValue("definition")))
        val malformed = input.documents + ("definition" to "!!".toByteArray())
        val forged = input.releaseManifest.substringBeforeLast('.') + "." + Encoding.base64Url(ByteArray(64))
        expectCatalogue(CatalogueAdmissionReason.INVALID_SIGNATURE) {
            f.catalogue.refresh(CatalogueSnapshotInput(forged, input.index, malformed))
        }
        expectCatalogue(CatalogueAdmissionReason.DIGEST_MISMATCH) {
            f.catalogue.refresh(CatalogueSnapshotInput(input.releaseManifest, input.index, malformed))
        }
        expectCatalogue(CatalogueAdmissionReason.MISSING) {
            f.catalogue.refresh(CatalogueSnapshotInput(input.releaseManifest, input.index, input.documents - "state"))
        }
        expectCatalogue(CatalogueAdmissionReason.MISSING) { f.catalogue.current() }
    },
    Regression("catalogue missing expired unknown conflict and rollback fail closed", 208) {
        val f = Ts10Fixture()
        val first = f.catalogue.current()
        expectCatalogue(CatalogueAdmissionReason.MISSING) { f.catalogue.refresh(null) }
        expectCatalogue(CatalogueAdmissionReason.UNKNOWN) { f.catalogue.refresh(f.snapshot(overlay = "SYNTHETIC_E2E_V1")) }
        expectCatalogue(CatalogueAdmissionReason.CONFLICT) { f.catalogue.refresh(f.snapshot(source = "other")) }
        expectCatalogue(CatalogueAdmissionReason.CONFLICT) { f.catalogue.refresh(f.snapshot(version = 2, previous = "0".repeat(64))) }
        check(f.checkpoints.read()?.version == 1L)
        f.catalogue.refresh(f.snapshot(version = 2, previous = first.digest))
        expectCatalogue(CatalogueAdmissionReason.ROLLBACK) { f.catalogue.refresh(f.snapshot()) }
        expectCatalogue(CatalogueAdmissionReason.ROLLBACK) { f.catalogue.current() }
        f.catalogue.refresh(f.snapshot(version = 2, previous = first.digest))
        f.clock.now = f.clock.now.plusSeconds(900)
        expectCatalogue(CatalogueAdmissionReason.EXPIRED) { f.catalogue.current() }
    },
    Regression("remote age proof requires a current exact FULL catalogue policy", 209) {
        withRemotePool { _, journal, pool, _ ->
            fun rejected(expected: CatalogueAdmissionReason, catalogue: CatalogueAdmission, build: RemoteAgeProofBuild) {
                val consumer = RemoteAgeProofConsumer(pool, catalogue, build)
                expectCatalogue(expected) {
                    consumer.present(1, 0, { _, _ -> error("must not access credential") }) {}
                }
                check(!journal.wasConsuming(1, 0))
            }
            rejected(CatalogueAdmissionReason.MISSING, Ts10Fixture().catalogue, remoteProofBuild)
            val f = Ts10Fixture(proofEnabled = true)
            rejected(CatalogueAdmissionReason.UNKNOWN, f.catalogue, remoteProofBuild.copy(parameterSet = "mismatch"))
            val previous = f.catalogue.current().digest
            f.catalogue.refresh(f.snapshot(version = 2, previous = previous, proofLifecycle = "BLOCKED"))
            rejected(CatalogueAdmissionReason.PROOF_BLOCKED, f.catalogue, remoteProofBuild)
        }
    },
    Regression("remote age proof commits consuming before the first response byte", 209) {
        withRemotePool { _, journal, pool, consumer ->
            consumer.present(1, 0, { _, _ ->
                check(!journal.wasConsuming(1, 0))
                byteArrayOf(12)
            }) { response ->
                check(journal.wasConsuming(1, 0))
                check(runCatching { pool.reserve(0) }.isFailure && response.single() == 12.toByte())
            }
        }
    },
    Regression("remote age proof ambiguous send is terminal", 209) {
        withRemotePool { _, journal, pool, consumer ->
            val failure = runCatching {
                consumer.present(1, 0, { _, _ -> byteArrayOf(12) }) { throw java.io.IOException("after write") }
            }.exceptionOrNull()
            check(failure is java.io.IOException && journal.wasConsuming(1, 0))
            check(runCatching { pool.cancelBeforeConsuming(0) }.isFailure)
            check(runCatching { pool.reserve(0) }.isFailure)
        }
    },
    Regression("remote age proof crash marker recovers terminal and prevents retry", 209) {
        withRemotePool { generation, journal, _, consumer ->
            consumer.present(1, 0, { _, _ -> byteArrayOf(12) }) {
                // Reopen while the original process is still in CONSUMING.
                val recovered = ProofOfAgeGenerationStore(generation, journal)
                var prepared = false
                check(runCatching {
                    RemoteAgeProofConsumer(recovered, Ts10Fixture(proofEnabled = true).catalogue, remoteProofBuild).present(1, 0, { _, _ -> prepared = true; byteArrayOf(1) }) {}
                }.isFailure)
                check(!prepared)
            }
            check(runCatching { consumer.present(1, 0, { _, _ -> error("must never prepare") }) {} }
                .exceptionOrNull() is IllegalArgumentException)
        }
    },
)

private val migrationTestTime = Instant.parse("2026-08-01T12:00:00Z")
private fun migrationPassword() = "test migration password".toByteArray()

private class MigrationTestClock(var now: Instant = migrationTestTime) : Clock() {
    override fun getZone(): ZoneId = ZoneOffset.UTC
    override fun withZone(zone: ZoneId): Clock = fixed(now, zone)
    override fun instant(): Instant = now
}

private class TestMigrationDestination : MigrationDestination {
    val items = linkedMapOf<Pair<String, Int>, MigrationImportedItem>()
    val stored = linkedMapOf<Pair<String, Int>, ByteArray>()
    val borrowed = mutableListOf<ByteArray>()
    override fun record(migrationDigest: String, item: MigrationImportedItem, reissuance: MigrationCredentialInfo?,
        verifiedCredential: ByteArray?): MigrationImportedItem {
        val key = migrationDigest to item.position
        items[key] = item
        if (verifiedCredential != null) {
            stored[key] = verifiedCredential.copyOf()
            borrowed += verifiedCredential
        }
        return item
    }
}

private class Ts10Fixture(
    private val migrationEnabled: Boolean = true,
    private val proofEnabled: Boolean = false,
) {
    val clock = MigrationTestClock()
    private val releaseKey = ephemeralKey()
    private val issuerKey = ephemeralKey()
    private val issuer = "https://migration.issuer.bg-open-wallet.test"
    private val run = "migration-test-run"
    private var sequence = 0
    val checkpoints = object : CatalogueCheckpointStore {
        private var value: CatalogueCheckpoint? = null
        override fun read() = value
        override fun commit(expected: CatalogueCheckpoint?, checkpoint: CatalogueCheckpoint): Boolean {
            if (value != expected) return false
            value = checkpoint
            return true
        }
    }
    val catalogue = CatalogueAdmission(run, releaseKey.public as ECPublicKey, clock, checkpoints)
    val info = MigrationCredentialInfo("SyntheticMembershipCredential", "jwt_vc_json",
        listOf(MigrationIssuerIdentifier("test", "fixture-issuer")), "NonQEAAProvider", "Synthetic test issuer", issuer)
    val mdoc = info.copy(credentialIdentifier = "eu.europa.ec.av.1", format = "mso_mdoc")
    val history = LocalHistoryStore(MinimumRetentionPolicy.Pinned(60))
    val destination = TestMigrationDestination()
    var issuerUnavailable = false
    var status = MigrationCredentialStatus.VALID
    val migration = Ts10Migration(catalogue, object : MigrationTrustView {
        override fun issuer(issuer: String, keyId: String): MigrationIssuerTrust = when {
            issuer != this@Ts10Fixture.issuer || keyId != "test-issuer" -> MigrationIssuerTrust.Unauthorized
            issuerUnavailable -> MigrationIssuerTrust.Unavailable
            else -> MigrationIssuerTrust.Authorized(issuerKey.public as ECPublicKey, info)
        }
        override fun status(issuer: String, credentialId: String, now: Instant) = status
    }, destination, history, clock)
    init { catalogue.refresh(snapshot()) }

    fun nextId() = "migration-${++sequence}"
    fun export(items: List<MigrationExportItem>) = migration.export(nextId(), items, migrationPassword()) { true }
    fun import(export: MigrationExport, lock: MigrationOwnerLock = export.ownerLock,
        password: ByteArray = migrationPassword()) = migration.import(nextId(), export.encryptedBytes().inputStream(), lock, password)

    fun decrypt(export: MigrationExport): Map<String, JsonValue> {
        val password = migrationPassword()
        val bytes = try { Ts10CompactJwe.decrypt(export.encryptedBytes(), password) } finally { password.fill(0) }
        return try { CanonicalJson.parse(bytes, "fixture").objectFields() } finally { bytes.fill(0) }
    }

    fun encrypt(raw: String): MigrationExport {
        val plaintext = raw.toByteArray()
        val password = migrationPassword()
        val encrypted = try { Ts10CompactJwe.encrypt(plaintext, password, OsCsprng) }
        finally { plaintext.fill(0); password.fill(0) }
        return MigrationExport(encrypted, MigrationOwnerLock(TS10_MIGRATION_PROFILE, ts10MigrationSchemaDigest, digest(encrypted)))
    }

    fun full(credential: ByteArray) = CanonicalJson.obj("format" to JsonString(info.format),
        "credential" to JsonString(credential.toString(Charsets.UTF_8)))

    fun encryptFull(vararg credentials: ByteArray) = encrypt(CanonicalJson.encode(CanonicalJson.obj(
        "transactionLog" to JsonArray(emptyList()), "listOfCredentials" to JsonArray(emptyList()),
        "nonDeviceBoundCredentials" to JsonArray(credentials.map(::full)),
    )).toString(Charsets.UTF_8))

    fun credential(
        expiry: Long = clock.instant().epochSecond + 60, keyId: String = "test-issuer",
        signWithAlternateKey: Boolean = false, includeExtraClaim: Boolean = false,
    ): ByteArray {
        val subject = CanonicalJson.obj("member" to JsonBoolean(true))
        if (includeExtraClaim) subject.values["extra"] = JsonBoolean(true)
        val header = segment("alg" to JsonString("ES256"), "typ" to JsonString("JWT"), "kid" to JsonString(keyId))
        val payload = segment("iss" to JsonString(issuer), "jti" to JsonString("credential"), "exp" to JsonNumber(expiry),
            "vc" to CanonicalJson.obj("type" to JsonArray(listOf(JsonString("VerifiableCredential"), JsonString(info.credentialIdentifier))),
                "credentialSubject" to subject))
        val input = "$header.$payload"
        val key = if (signWithAlternateKey) ephemeralKey() else issuerKey
        return "$input.${Encoding.base64Url(EcdsaP1363.sign(key.private, input.toByteArray()))}".toByteArray()
    }

    fun snapshot(version: Long = 1, previous: String = "NONE_INITIAL", source: String = "fixture",
        overlay: String = "SYNTHETIC_FULL_V1", proofLifecycle: String = "EXPERIMENTAL"): CatalogueSnapshotInput {
        val definition = CanonicalJson.encode(CanonicalJson.obj("membership" to JsonNull,
            "provider_roles" to JsonArray(emptyList()), "source_profiles" to JsonArray(listOf(JsonString(source)))))
        val state = CanonicalJson.encode(CanonicalJson.obj("definition_sha256" to JsonString(digest(definition)),
            "state" to JsonString("APPROVED"), "effective_from" to JsonString(migrationTestTime.minusSeconds(30).toString()),
            "effective_until" to JsonString(migrationTestTime.plusSeconds(900).toString())))
        val deployment = CanonicalJson.encode(CanonicalJson.obj("definition_sha256" to JsonString(digest(definition)),
            "profile_id" to JsonString("synthetic-full-v1"), "execution_overlay" to JsonString("SYNTHETIC_FULL_V1")))
        val documents = mutableMapOf("definition" to definition, "state" to state, "deployment" to deployment)
        val indexObject = CanonicalJson.obj("namespace" to JsonString("urn:bg-open-wallet:synthetic:catalogue:1"),
            "snapshot_version" to JsonNumber(version), "previous_snapshot_reference" to JsonString(previous),
            *documents.map { (name, bytes) -> "${name}_sha256" to JsonString(digest(bytes)) }.toTypedArray())
        if (proofEnabled) {
            val proof = proofDocuments(proofLifecycle)
            proof.forEach { (name, bytes) -> documents["proof_$name"] = bytes }
            indexObject.values["proof_profile"] = CanonicalJson.obj(
                *proof.map { (name, bytes) -> "${name}_sha256" to JsonString(digest(bytes)) }.toTypedArray(),
            )
        }
        if (migrationEnabled) {
            indexObject.values["migration_profile"] = CanonicalJson.obj(
                "profile_id" to JsonString(TS10_MIGRATION_PROFILE), "schema_sha256" to JsonString(ts10MigrationSchemaDigest),
            )
        }
        val index = CanonicalJson.encode(indexObject)
        val fields = listOf("run_id" to JsonString(run), "execution_overlay" to JsonString(overlay),
            "profile_id" to JsonString("synthetic-full-v1"), "active_local_profile_manifest_digest" to JsonString(digest(index)),
            "issued_at" to JsonString(migrationTestTime.minusSeconds(60).toString()),
            "expires_at" to JsonString(migrationTestTime.plusSeconds(3600).toString()))
        val header = segment("alg" to JsonString("ES256"),
            "kid" to JsonString("release-manifest-signer." + Encoding.base64Url(Encoding.sha256(releaseKey.public.encoded))),
            "typ" to JsonString("application/vnd.bg-open-wallet.release-manifest.v1+jws"))
        val signed = "$header.${segment(*fields.toTypedArray())}"
        return CatalogueSnapshotInput("$signed.${Encoding.base64Url(EcdsaP1363.sign(releaseKey.private, signed.toByteArray()))}",
            index, documents)
    }

    private fun proofDocuments(lifecycle: String): Map<String, ByteArray> {
        fun artifact(kind: String, vararg fields: Pair<String, JsonValue>) = CanonicalJson.encode(CanonicalJson.obj(
            "kind" to JsonString(kind), "profile_id" to JsonString("bg.openwallet.zkp.age-over-18.mdoc"),
            "version" to JsonNumber(1), *fields,
        ))
        val definition = artifact("ProfileDefinition", "cryptography" to CanonicalJson.obj(
            "circuit_sha256" to JsonString(remoteProofBuild.circuitSha256),
            "proof_system_version" to JsonString(remoteProofBuild.proofSystemVersion),
            "parameter_set" to JsonString(remoteProofBuild.parameterSet),
        ))
        val state = artifact("ProfileState", "definition_sha256" to JsonString(digest(definition)),
            "lifecycle" to JsonString(lifecycle),
            "effective_from" to JsonString(migrationTestTime.minusSeconds(10).toString()),
            "effective_until" to JsonString(migrationTestTime.plusSeconds(60).toString()))
        val deployment = artifact("ProfileDeploymentPolicy", "definition_sha256" to JsonString(digest(definition)),
            "state_sha256" to JsonString(digest(state)), "mode" to JsonString("ZKP_REQUIRED"),
            "execution_overlay" to JsonString("SYNTHETIC_FULL_V1"),
            "allowed_builds" to JsonArray(listOf(CanonicalJson.obj(
                "platform" to JsonString("ANDROID"), "build_sha256" to JsonString(remoteProofBuild.buildSha256),
                "sdk" to JsonNumber(remoteProofBuild.sdk.toLong()), "abi" to JsonString(remoteProofBuild.abi),
            ))), "limits" to CanonicalJson.obj("max_proof_bytes" to JsonNumber(1024)))
        return mapOf("definition" to definition, "state" to state, "deployment" to deployment)
    }

    private fun segment(vararg fields: Pair<String, JsonValue>) = Encoding.base64Url(CanonicalJson.encode(CanonicalJson.obj(*fields)))
    private fun ephemeralKey() = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
}

private fun expectMigration(reason: MigrationReason, operation: () -> Unit) {
    val failure = runCatching(operation).exceptionOrNull()
    check(failure is MigrationFailure && failure.reason == reason) { "expected $reason, got $failure" }
}
private fun expectCatalogue(reason: CatalogueAdmissionReason, operation: () -> Unit) {
    val failure = runCatching(operation).exceptionOrNull()
    check(failure is CatalogueAdmissionFailure && failure.reason == reason) { "expected $reason, got $failure" }
}

private val remoteProofBuild = RemoteAgeProofBuild("a".repeat(64), 29, "arm64-v8a", "b".repeat(64),
    "longfellow-zk-v0.9/circuits-v7", "v7-rate7-cols132")

private fun withRemotePool(action: (PoaGeneration, FilePoaRemoteConsumptionJournal, ProofOfAgeGenerationStore,
    RemoteAgeProofConsumer) -> Unit) {
    val directory = Files.createTempDirectory("bgow-remote-age")
    try {
        val generation = PoaGeneration(1, List(30) { "reference-$it" },
            (0 until 30).associateWith { PoolEntryState.AVAILABLE }.toMutableMap())
        val journal = FilePoaRemoteConsumptionJournal(directory)
        val pool = ProofOfAgeGenerationStore(generation, journal)
        action(generation, journal, pool, RemoteAgeProofConsumer(pool, Ts10Fixture(proofEnabled = true).catalogue,
            remoteProofBuild))
    } finally {
        Files.list(directory).use { files -> files.forEach { Files.delete(it) } }
        Files.delete(directory)
    }
}
