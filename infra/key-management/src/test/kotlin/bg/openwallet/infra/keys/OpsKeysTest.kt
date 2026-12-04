package bg.openwallet.infra.keys

import org.yaml.snakeyaml.LoaderOptions
import org.yaml.snakeyaml.Yaml
import org.yaml.snakeyaml.constructor.SafeConstructor
import org.yaml.snakeyaml.error.YAMLException
import java.io.ByteArrayInputStream
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.net.URI
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.X509EncodedKeySpec
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger

private val moduleRoot: Path = Path.of("").toAbsolutePath().normalize()
private val repositoryRoot: Path = Path.of("/workspace")

private fun checkThat(value: Boolean, label: String) {
    if (!value) throw AssertionError(label)
}

private fun expectFailure(label: String, operation: () -> Unit) {
    try {
        operation()
        throw AssertionError(label)
    } catch (_: IllegalArgumentException) {
        // expected
    } catch (_: IllegalStateException) {
        // expected
    }
}

private fun testEnvelopeDecryptOverlapPolicy() {
    fun row(policy: Map<String, JsonValue>) = PatternKeyDefinition(
        "syn-data-test", "TEST_DATA_ENCRYPTION", KeyClass.ENVELOPE_AEAD_AES256,
        "PKG-TESTKIT", setOf("testkit-data"), policy,
    )
    checkThat(row(emptyMap()).decryptOverlapMinutes() == 15L, "AEAD-30 class default is 15 minutes")
    checkThat(row(mapOf("decrypt_overlap_minutes" to JsonInteger(60))).decryptOverlapMinutes() == 60L,
        "minute override replaces default")
    checkThat(row(mapOf("decrypt_overlap_hours" to JsonInteger(24))).decryptOverlapMinutes() == 1440L,
        "24-hour upper bound is accepted")
    expectFailure("ambiguous overlap") {
        row(mapOf("decrypt_overlap_minutes" to JsonInteger(60),
            "decrypt_overlap_hours" to JsonInteger(24))).decryptOverlapMinutes()
    }
    expectFailure("excess overlap") {
        row(mapOf("decrypt_overlap_hours" to JsonInteger(25))).decryptOverlapMinutes()
    }
    expectFailure("zero overlap") {
        row(mapOf("decrypt_overlap_minutes" to JsonInteger(0))).decryptOverlapMinutes()
    }
}

/** AC 1: the instantiated key's lifetime comes only from its catalogue row or class; a row without one is refused at admission. */
private fun testRecordLifetimeBinding() {
    fun row(keyClass: KeyClass, policy: Map<String, JsonValue>) = PatternKeyDefinition(
        "syn-test-{item}", "TEST_RECORD_ENCRYPTION", keyClass, "PKG-TESTKIT", setOf("testkit-data"), policy,
    )
    val record = KeyClass.PER_RECORD_AEAD_AES256
    checkThat(row(record, mapOf("lifetime_minutes" to JsonInteger(15))).lifetime() == Duration.ofMinutes(15), "minute row")
    checkThat(row(record, mapOf("lifetime_hours" to JsonInteger(24))).lifetime() == Duration.ofHours(24), "hour row")
    checkThat(row(record, mapOf("lifetime_days" to JsonInteger(180))).lifetime() == Duration.ofDays(180), "day row")
    checkThat(row(KeyClass.EPHEMERAL_P256, emptyMap()).lifetime() == Duration.ofMinutes(15), "EPHEMERAL-P256 class lifetime")
    expectFailure("no lifetime") { row(record, emptyMap()).lifetime() }
    expectFailure("ambiguous lifetime") {
        row(record, mapOf("lifetime_minutes" to JsonInteger(15), "lifetime_hours" to JsonInteger(1))).lifetime()
    }
    expectFailure("zero lifetime") { row(record, mapOf("lifetime_minutes" to JsonInteger(0))).lifetime() }
    expectFailure("negative lifetime") { row(record, mapOf("lifetime_days" to JsonInteger(-1))).lifetime() }
    expectFailure("non-integer lifetime") { row(record, mapOf("lifetime_minutes" to JsonString("15"))).lifetime() }
    expectFailure("unrepresentable lifetime") { row(record, mapOf("lifetime_days" to JsonInteger(Long.MAX_VALUE))).lifetime() }
    expectFailure("an envelope row has no lifetime") { row(KeyClass.ENVELOPE_AEAD_AES256, emptyMap()).lifetime() }

    // The twelve catalogue rows, against the stated lifetimes (an oracle independent of the code under test).
    val catalogue = KeyCatalogue.load(moduleRoot.resolve("catalogue.json"))
    val expected = mapOf(
        "syn-pid-transient-{transaction}" to Duration.ofMinutes(15),
        "syn-attestation-transient-{transaction}" to Duration.ofMinutes(15),
        "syn-verifier-transient-{transaction}" to Duration.ofMinutes(15),
        "syn-selfcare-session-{session}" to Duration.ofMinutes(15),
        "syn-notification-handoff-{request}" to Duration.ofHours(24),
        "syn-rights-handoff-{request}" to Duration.ofHours(24),
        "syn-dpa-handoff-{request}" to Duration.ofHours(24),
        "syn-support-handoff-{request}" to Duration.ofHours(24),
        "syn-incident-handoff-{request}" to Duration.ofHours(24),
        "syn-ops-audit-{batch}" to Duration.ofDays(180),
        "syn-evidence-object-{object}" to Duration.ofDays(180),
        "syn-verifier-response-ecdh-{transaction}" to Duration.ofMinutes(15),
    )
    val observed = catalogue.patternKeys.filter { it.keyClass != KeyClass.ENVELOPE_AEAD_AES256 }
        .associate { it.keyIdPattern to it.lifetime() }
    checkThat(observed == expected, "the twelve catalogue rows are bound to their stated lifetimes: $observed")

    // Admission refuses a record row without exactly one positive lifetime before any cryptographic operation.
    val original = Files.readString(moduleRoot.resolve("catalogue.json"))
    val field = "\"domain\":\"pid-transient\",\"lifetime_minutes\":15,"
    checkThat(original.split(field).size == 2, "the fixture edit hits exactly one row")
    fun admission(name: String, replacement: String): Path {
        val directory = moduleRoot.resolve("build/lifetime-catalogue-fixtures/$name")
        Files.createDirectories(directory)
        return directory.resolve("catalogue.json").also { Files.writeString(it, original.replace(field, replacement)) }
    }
    checkThat(KeyCatalogue.load(admission("control", field)).patternKeys.size == 29, "unmutated fixture control loads")
    expectFailure("row without a lifetime") { KeyCatalogue.load(admission("missing", "\"domain\":\"pid-transient\",")) }
    expectFailure("row with two lifetimes") {
        KeyCatalogue.load(admission("two", "\"domain\":\"pid-transient\",\"lifetime_minutes\":15,\"lifetime_hours\":1,"))
    }
    expectFailure("row with a zero lifetime") {
        KeyCatalogue.load(admission("zero", "\"domain\":\"pid-transient\",\"lifetime_minutes\":0,"))
    }
    expectFailure("row with a string lifetime") {
        KeyCatalogue.load(admission("string", "\"domain\":\"pid-transient\",\"lifetime_minutes\":\"15\","))
    }
}

private fun expectAssertionFailure(label: String, expectedDiagnostic: String, operation: () -> Unit) {
    val failure = try {
        operation()
        null
    } catch (caught: AssertionError) {
        caught
    }
    val observed = failure ?: throw AssertionError(label)
    checkThat(observed.message?.contains(expectedDiagnostic) == true, "$label diagnostic")
}

private fun assertBrokerRefusal(expected: KeyBrokerRefusalReason, operation: () -> Unit) {
    val refusal = try {
        operation()
        throw AssertionError("broker accepted a request expected to produce $expected")
    } catch (failure: KeyBrokerRefusalException) {
        failure
    }
    checkThat(refusal.reason == expected, "broker produced ${refusal.reason}, expected $expected")
    println("PROOF broker refusal reason: ${refusal.reason}")
}

private data class CanonicalWorkloadPolicy(
    val trustPrefix: String,
    val exactKeyIdentities: Map<String, String>,
    val protectedReleaseIdentities: Set<String>,
) {
    fun expectedIdentity(definition: StaticKeyDefinition): String =
        exactKeyIdentities[definition.keyId] ?: "$trustPrefix${definition.serviceOwner.lowercase()}"

    companion object {
        fun load(): CanonicalWorkloadPolicy {
            val lines = Files.readAllLines(repositoryRoot.resolve("baseline/test-profiles/onboarding-synthetic-v1.yaml"))
            fun scalarAfter(section: String, key: String): String {
                val start = lines.indexOfFirst { it.trim() == "$section:" }
                checkThat(start >= 0, "canonical section exists: $section")
                val sectionIndent = lines[start].indexOfFirst { !it.isWhitespace() }
                return lines.drop(start + 1).takeWhile { line ->
                    line.isBlank() || line.indexOfFirst { !it.isWhitespace() } > sectionIndent
                }.first { it.trim().startsWith("$key:") }.substringAfter(':').trim().removeSurrounding("\"")
            }

            val exact = linkedMapOf<String, String>()
            val transparencyIdentity = scalarAfter("transparency_log_authorization_boundary", "workload_identity")
            exact[scalarAfter("transparency_log_authorization_boundary", "project_key_id")] = transparencyIdentity
            exact[scalarAfter("transparency_log_authorization_boundary", "external_c2sp_key_id")] = transparencyIdentity

            val witnessStart = lines.indexOfFirst { it.trim() == "witness_authorization_boundaries:" }
            checkThat(witnessStart >= 0, "canonical witness authorization section exists")
            val witnessLines = lines.drop(witnessStart).takeWhile { line ->
                line.isBlank() || line.indexOfFirst { !it.isWhitespace() } >= 2
            }
            val entries = witnessLines.indices.filter { witnessLines[it].trim().startsWith("- witness_domain:") }
            checkThat(entries.size == 3, "canonical witness identity count")
            entries.forEach { index ->
                val rowIndent = witnessLines[index].indexOfFirst { !it.isWhitespace() }
                val row = witnessLines.drop(index).takeWhile { line ->
                    line.isBlank() || line.indexOfFirst { !it.isWhitespace() } >= rowIndent
                }
                fun field(name: String): String = row.first { it.trim().startsWith("$name:") }
                    .substringAfter(':').trim().removeSurrounding("\"")
                val identity = field("workload_identity")
                exact[field("project_key_id")] = identity
                exact[field("external_c2sp_key_id")] = identity
            }

            val releaseStart = lines.indexOfFirst { it.trim() == "allowed_workload_identities_ordered_exact:" }
            checkThat(releaseStart >= 0, "canonical protected release identities exist")
            val releaseIndent = lines[releaseStart].indexOfFirst { !it.isWhitespace() }
            val releaseIdentities = lines.drop(releaseStart + 1).takeWhile { line ->
                line.isBlank() || line.indexOfFirst { !it.isWhitespace() } > releaseIndent
            }.mapNotNull { line ->
                line.trim().takeIf { it.startsWith("- ") }?.removePrefix("- ")?.removeSurrounding("\"")
            }.toSet()
            checkThat(releaseIdentities.size == 2, "canonical protected release identity count")

            val trustPrefix = transparencyIdentity.substringBefore("transparency/log")
            checkThat(URI(transparencyIdentity).scheme == "spiffe", "canonical workload identity is a SPIFFE URI")
            return CanonicalWorkloadPolicy(trustPrefix, exact, releaseIdentities)
        }
    }
}

private fun pins(): List<RuntimePin> = RuntimePinId.entries.map { id ->
    RuntimePin(id, Digests.sha256("component-test-artifact:${id.name}".toByteArray()))
}

private fun providerSchemaObject(): JsonObject = StrictJson.parse(
    Files.readAllBytes(repositoryRoot.resolve("packages/contracts/generated/implementation-locks/synthetic-key-provider-v1.schema.json")),
).objectValue()

private fun transportSchemaObject(): JsonObject = StrictJson.parse(
    Files.readAllBytes(repositoryRoot.resolve("packages/contracts/generated/implementation-locks/synthetic-run-transport-v1.schema.json")),
).objectValue()

private fun requireNondeployableSchemaFixture(scope: String, lock: JsonObject? = null) {
    require(scope == "NONDEPLOYABLE_G1_SEMANTIC_SELF_TEST_ONLY") { "active provider-lock fixture refused" }
    if (lock != null) {
        require(Digests.isResolvedSha256(lock.members.getValue("baseline_versions_lock_sha256").stringValue())) {
            "unresolved fixture baseline digest"
        }
        require(Digests.isResolvedSha256(lock.members.getValue("transport_lock_sha256").stringValue())) {
            "unresolved fixture transport digest"
        }
        lock.members.getValue("runtime_pins").arrayValue().values.forEach { row ->
            require(Digests.isResolvedSha256(row.objectValue().members.getValue("sha256").stringValue())) {
                "unresolved fixture runtime pin digest"
            }
        }
    }
}

private fun providerControl(): JsonObject {
    val bundle = StrictJson.parse(
        Files.readAllBytes(
            repositoryRoot.resolve("packages/testkit/onboarding/reference-traces/canonical-delta-positive-fixtures-v1.json"),
        ),
    ).objectValue()
    val control = bundle.members.getValue("bundle").objectValue()
        .members.getValue("artifacts").objectValue()
        .members.getValue("packages/contracts/generated/implementation-locks/synthetic-key-provider-v1.schema.json")
        .objectValue()
    requireNondeployableSchemaFixture(bundle.members.getValue("fixture_scope").stringValue(), control)
    return control
}

private fun JsonValue.copyValue(): JsonValue = when (this) {
    is JsonObject -> JsonObject(members.mapValuesTo(LinkedHashMap()) { it.value.copyValue() })
    is JsonArray -> JsonArray(values.mapTo(mutableListOf()) { it.copyValue() })
    is JsonString -> copy()
    is JsonInteger -> copy()
    is JsonBoolean -> copy()
    JsonNull -> JsonNull
}

private data class SchemaProof(
    val identifier: String,
    val disabledToken: String,
    val mutate: (JsonValue) -> JsonValue,
)

private fun objectMutation(block: (JsonObject) -> Unit): (JsonValue) -> JsonValue = { original ->
    val copied = original.copyValue().objectValue()
    block(copied)
    copied
}

private fun runtimePin(root: JsonObject): JsonObject =
    root.members.getValue("runtime_pins").arrayValue().values.first().objectValue()

private fun schemaProofs(): List<SchemaProof> {
    val proofs = mutableListOf<SchemaProof>()
    proofs += SchemaProof("S-4", "#/additionalProperties", objectMutation { it.members["unexpected"] = JsonBoolean(true) })
    proofs += SchemaProof("S-7", "#/properties/baseline_versions_lock_sha256/pattern", objectMutation {
        it.members["baseline_versions_lock_sha256"] = JsonString("G".repeat(64))
    })
    proofs += SchemaProof("S-65", "#/properties/runtime_pins/items/additionalProperties", objectMutation {
        runtimePin(it).members["unexpected"] = JsonBoolean(true)
    })
    proofs += SchemaProof("S-68", "#/properties/runtime_pins/items/properties/pin_id/pattern", objectMutation {
        runtimePin(it).members["pin_id"] = JsonString("lowercase")
    })
    proofs += SchemaProof("S-72", "#/properties/runtime_pins/items/properties/sha256/pattern", objectMutation {
        runtimePin(it).members["sha256"] = JsonString("x")
    })
    proofs += SchemaProof("S-76", "#/properties/runtime_pins/items/properties/state/const", objectMutation {
        runtimePin(it).members["state"] = JsonString("PENDING")
    })
    listOf("pin_id", "sha256", "state").forEachIndexed { index, name ->
        proofs += SchemaProof("S-${81 + index}", "#/properties/runtime_pins/items/required/$index", objectMutation {
            runtimePin(it).members.remove(name)
        })
    }
    proofs += SchemaProof("S-85", "#/properties/runtime_pins/items/type", objectMutation {
        it.members.getValue("runtime_pins").arrayValue().values[0] = JsonString("not-an-object")
    })
    proofs += SchemaProof("S-87", "#/properties/runtime_pins/maxItems", objectMutation { root ->
        root.members["runtime_pins"] = JsonArray((0..1000).mapTo(mutableListOf()) { index ->
            JsonObject(linkedMapOf(
                "pin_id" to JsonString("PIN_$index"),
                "sha256" to JsonString(Digests.sha256("pin-$index".toByteArray())),
                "state" to JsonString("RESOLVED"),
            ))
        })
    })
    proofs += SchemaProof("S-88", "#/properties/runtime_pins/minItems", objectMutation {
        it.members["runtime_pins"] = JsonArray(mutableListOf())
    })
    proofs += SchemaProof("S-89", "#/properties/runtime_pins/type", objectMutation {
        it.members["runtime_pins"] = JsonString("not-an-array")
    })
    proofs += SchemaProof("S-90", "#/properties/runtime_pins/uniqueItems", objectMutation { root ->
        val values = root.members.getValue("runtime_pins").arrayValue().values
        values += values.first().copyValue()
    })
    (94..102).forEachIndexed { index, line ->
        proofs += SchemaProof("S-$line", "#/properties/runtime_test_registry/const/$index", objectMutation { root ->
            root.members.getValue("runtime_test_registry").arrayValue().values[index] = JsonString("MUTATED_$index")
        })
    }
    val requiredNames = listOf(
        "schema_version", "profile_id", "execution_overlay", "owner_task", "status",
        "baseline_versions_lock_sha256", "provider_profile_id", "transport_lock_sha256",
        "runtime_pins", "stage_ownership", "negative_oracle_registry", "runtime_test_registry",
    )
    (143..154).forEachIndexed { index, line ->
        proofs += SchemaProof("S-$line", "#/required/$index", objectMutation { root ->
            root.members.remove(requiredNames[index])
        })
    }
    proofs += SchemaProof("S-156", "#/type") { JsonArray(mutableListOf()) }
    return proofs
}

private data class DeferralRow(
    val identifier: String,
    val ownerTask: String,
    val settlingArtefact: String,
)

private data class BacklogTask(
    val id: String,
    val status: String,
    val modifiedFiles: List<String>,
    val summaryFields: Map<String, String?>,
    val managerDischargeRecorded: Boolean,
) {
    val hasDeclaredScope: Boolean = modifiedFiles.isNotEmpty()
}

private val dischargeFieldLabels = listOf(
    "Attempt",
    "Assigned base",
    "Candidate commit",
    "Reviewed candidate",
    "Review verdict",
    "Verification result",
    "Integration commit",
)

private fun parseConformingFrontMatter(frontMatter: String): Map<String, Any?> {
    val options = LoaderOptions().apply {
        setAllowDuplicateKeys(false)
        setAllowRecursiveKeys(false)
        setMaxAliasesForCollections(0)
    }
    val loaded = try {
        Yaml(SafeConstructor(options)).load<Any?>(frontMatter)
    } catch (caught: YAMLException) {
        throw AssertionError("backlog task front matter resolves unambiguously", caught)
    }
    checkThat(loaded is Map<*, *>, "backlog task front matter resolves to a mapping")
    val fields = linkedMapOf<String, Any?>()
    for ((rawName, value) in loaded as Map<*, *>) {
        checkThat(rawName is String, "backlog task front matter keys resolve to strings")
        fields[rawName as String] = value
    }
    return fields
}

private fun parseBacklogTask(text: String): BacklogTask {
    val lines = text.lines()
    checkThat(lines.firstOrNull() == "---", "backlog task front matter starts")
    val end = lines.withIndex().firstOrNull { (index, line) -> index > 0 && line == "---" }?.index ?: -1
    checkThat(end > 1, "backlog task front matter ends")
    val frontMatter = lines.subList(1, end).joinToString("\n")
    val fields = parseConformingFrontMatter(frontMatter)
    fun scalar(name: String): String {
        checkThat(name in fields && fields[name] is String, "backlog task has one string $name")
        return fields[name] as String
    }

    val modifiedFiles = when (val value = fields["modified_files"]) {
        null -> emptyList()
        is List<*> -> {
            checkThat(value.all { it is String }, "modified_files resolves to a string sequence")
            @Suppress("UNCHECKED_CAST")
            value as List<String>
        }
        else -> throw AssertionError("modified_files uses a resolvable sequence")
    }
    fun section(heading: String): List<String>? {
        val starts = lines.indices.filter { lines[it] == "## $heading" }
        if (starts.size != 1) return null
        val start = starts.single() + 1
        val next = (start until lines.size).firstOrNull { lines[it].startsWith("## ") } ?: lines.size
        return lines.subList(start, next)
    }

    fun allChecked(section: List<String>?): Boolean {
        if (section == null) return false
        val itemLines = section.filter { it.startsWith("- [") }
        val items = itemLines.mapNotNull { Regex("^- \\[([^]]+)\\] #\\d+ .+$").matchEntire(it) }
        return items.isNotEmpty() && items.size == itemLines.size &&
            items.all { it.groupValues[1].equals("x", ignoreCase = true) }
    }

    val summary = section("Final Summary")
    val summaryFields = dischargeFieldLabels.associateWith { label ->
        val candidates = summary?.filter { it.startsWith("$label:") }.orEmpty()
        if (candidates.size != 1) null else candidates.single().removePrefix("$label:").trim().let { raw ->
            when {
                raw.startsWith("`") && raw.endsWith("`") && raw.length >= 2 -> raw.substring(1, raw.length - 1)
                '`' in raw -> null
                else -> raw
            }
        }
    }

    fun managerDischargeRecorded(): Boolean {
        if (scalar("status") != "Done") return false
        if (!allChecked(section("Acceptance Criteria")) || !allChecked(section("Definition of Done"))) return false
        fun field(label: String, valuePattern: String): String? {
            val value = summaryFields[label] ?: return null
            return value.takeIf { Regex(valuePattern).matches(it) }
        }
        val attempt = field("Attempt", "[1-9][0-9]*") ?: return false
        val assignedBase = field("Assigned base", "[0-9a-f]{40}") ?: return false
        val candidate = field("Candidate commit", "[0-9a-f]{40}") ?: return false
        val reviewed = field("Reviewed candidate", "[0-9a-f]{40}") ?: return false
        val review = field("Review verdict", "PASS") ?: return false
        val verification = field("Verification result", "PASS") ?: return false
        val integration = field("Integration commit", "[0-9a-f]{40}") ?: return false
        return attempt.isNotBlank() && assignedBase.isNotBlank() && review == "PASS" && verification == "PASS" &&
            candidate == reviewed && candidate == integration
    }

    return BacklogTask(scalar("id"), scalar("status"), modifiedFiles, summaryFields, managerDischargeRecorded())
}

private fun backlogTaskFixture(
    id: String,
    status: String,
    modifiedFiles: List<String> = listOf("candidate/output"),
    managerDischarge: Boolean = false,
    newline: String = "\n",
): String {
    val sha = "1".repeat(40)
    val checks = if (managerDischarge) "x" else " "
    val lines = mutableListOf(
        "---",
        "id: '$id'",
        "title: Fixture",
        "status: '$status'",
        "modified_files:",
    )
    lines += modifiedFiles.map { "  - '$it'" }
    lines += listOf(
        "---",
        "",
        "## Acceptance Criteria",
        "- [$checks] #1 Fixture acceptance",
        "",
        "## Definition of Done",
        "- [$checks] #1 Fixture done",
    )
    if (managerDischarge) {
        lines += listOf(
            "",
            "## Final Summary",
            "",
            "Attempt: 2",
            "Assigned base: $sha",
            "Candidate commit: $sha",
            "Reviewed candidate: $sha",
            "Review verdict: PASS",
            "Verification result: PASS",
            "Integration commit: $sha",
        )
    }
    return lines.joinToString(newline)
}

private fun testYamlEquivalentKeyRefusal(label: String, equivalentStatusKey: String) {
    val control = backlogTaskFixture("BGOW-001.47", "Done", managerDischarge = true)
        .replace("status: 'Done'", "status: Done")
    checkThat(parseBacklogTask(control).managerDischargeRecorded, "$label control declined")
    println("CONTROL $label canonical status key admitted")
    val malformed = control.replace("status: Done", "status: Done\n$equivalentStatusKey: Cancelled")
    expectAssertionFailure("$label accepted", "backlog task front matter resolves unambiguously") {
        parseBacklogTask(malformed)
    }
    println("PROOF $label declined; canonical status key control admitted")
}

private fun testFoldedModifiedFiles() {
    val taskPath = Files.list(repositoryRoot.resolve("backlog/tasks")).use { stream ->
        stream.filter { it.fileName.toString().startsWith("bgow-001.46 ") }.toList().single()
    }
    val taskText = Files.readString(taskPath)
    checkThat(
        taskText.contains("  - >-\n    docs/evidence/artifacts/synthetic-e2e-v1/"),
        "BGOW-001.46 folded modified_files scalar exists",
    )
    checkThat(
        parseBacklogTask(taskText).modifiedFiles == listOf(
            "docs/evidence/artifacts/synthetic-e2e-v1/implementation-evidence-index.json",
            "docs/evidence/artifacts/synthetic-e2e-v1/implementation-evidence-index.dsse.json",
            "docs/evidence/artifacts/synthetic-e2e-v1/implementation-evidence-release-binding.dsse.json",
        ),
        "BGOW-001.46 folded modified_files values parse",
    )
    println("PROOF BGOW-001.46 folded modified_files resolves to all three declared paths")
}

private fun differentialToken(value: String?): String =
    value?.let { Base64.getUrlEncoder().withoutPadding().encodeToString(it.toByteArray()) } ?: "-"

private fun differentialFields(task: BacklogTask): String = buildList {
    add(differentialToken(task.id))
    add(differentialToken(task.status))
    add(differentialToken(task.modifiedFiles.joinToString("\u001f")))
    dischargeFieldLabels.forEach { add(differentialToken(task.summaryFields[it])) }
}.joinToString("\t")

private class BacklogCorpus(
    val files: List<Path>,
    val tasks: List<BacklogTask>,
    val resolvedFields: Int,
)

private const val backlogTasksPrefix = "backlog/tasks/"

/**
 * Tracked paths of the sealed workspace, as derived by scripts/build/run-target.sh.
 *
 * The workspace is bound read-only and a linked worktree's `.git` is a file
 * pointing at a common Git directory outside that bind, so nothing running in
 * the lane can tell a tracked file from a stray one. The runner derives the
 * inventory where Git resolves that indirection and supplies it as its own
 * read-only input. It is required rather than optional on purpose: an optional
 * inventory degrades silently to a physical directory scan, which is exactly the
 * provenance this exists to establish.
 */
private fun trackedWorkspacePaths(): Set<String> {
    val inventory = Path.of("/workspace-tracked-paths")
    checkThat(Files.isRegularFile(inventory), "sealed lane supplies the tracked path inventory")
    val entries = Files.readString(inventory).split('\u0000').filter { it.isNotEmpty() }
    checkThat(entries.isNotEmpty(), "tracked path inventory is not empty")
    return entries.toSet()
}

/** Names of the tracked backlog task files, taken from the tracked inventory. */
private fun trackedBacklogTaskNames(): Set<String> = trackedWorkspacePaths()
    .filter { it.startsWith(backlogTasksPrefix) && it.endsWith(".md") }
    .map { it.removePrefix(backlogTasksPrefix) }
    .filterNot { it.contains('/') }
    .toSet()

/**
 * Read one backlog task corpus and assert what a corpus must always satisfy.
 *
 * The corpus is [trackedNames], the tracked task files of [directory]; a
 * `.gitkeep` placeholder is not a task and an untracked `.md` is not admitted
 * silently - the present and tracked sets have to agree. How many tasks exist is
 * deliberately not asserted: every ledger commit adds or retires task files, so
 * a retyped cardinality is invalidated by the next commit and states nothing
 * about the corpus. What is asserted is that every task file is nonempty,
 * parses, resolves every admitted differential field and declares an id no other
 * file declares. The observed size is reported so a reader still sees what was
 * covered.
 */
private fun backlogTaskCorpus(directory: Path, trackedNames: Set<String>): BacklogCorpus {
    checkThat(trackedNames.isNotEmpty(), "backlog task corpus has at least one tracked task file")
    val present = Files.list(directory).use { stream ->
        stream.filter { Files.isRegularFile(it) && it.fileName.toString().endsWith(".md") }
            .map { path -> path.fileName.toString() }
            .toList()
    }.toSet()
    checkThat(present == trackedNames, "backlog task files present are exactly the tracked task files")
    val files = trackedNames.sorted().map { directory.resolve(it) }
    val tasks = mutableListOf<BacklogTask>()
    var resolvedFields = 0
    files.forEach { path ->
        checkThat(Files.size(path) > 0L, "backlog task file is not empty: ${path.fileName}")
        val task = parseBacklogTask(Files.readString(path))
        resolvedFields += differentialFields(task).split('\t').count { it != "-" }
        tasks.add(task)
    }
    val identifiers = tasks.map { it.id }
    checkThat(identifiers.toSet().size == identifiers.size, "backlog task ids are unique across the corpus")
    return BacklogCorpus(files, tasks, resolvedFields)
}

private fun testCurrentFrontMatterDifferentialCorpus() {
    val corpus = backlogTaskCorpus(repositoryRoot.resolve("backlog/tasks"), trackedBacklogTaskNames())
    corpus.files.zip(corpus.tasks).forEach { (path, task) ->
        println("YAML_CURRENT\t${differentialToken(path.fileName.toString())}\t${differentialFields(task)}")
    }
    println(
        "PROOF YAML current corpus emitted ${corpus.files.size} admitted files " +
            "and ${corpus.resolvedFields} resolved fields",
    )
    testCorruptedCorpusStillFails()
}

/**
 * An unparsable, empty, duplicated or untracked task file has to fail the corpus
 * rather than be filtered out of it. The live corpus is read-only under the
 * sealed mount, so the demonstration runs over a staged copy of the same bytes
 * with its own tracked-name set: an unmutated control passes first, then each
 * defect is introduced on its own and reverted.
 */
private fun testCorruptedCorpusStillFails() {
    val staged = moduleRoot.resolve("build/backlog-corpus-negative")
    staged.toFile().deleteRecursively()
    Files.createDirectories(staged)
    try {
        val trackedNames = trackedBacklogTaskNames()
        val live = backlogTaskCorpus(repositoryRoot.resolve("backlog/tasks"), trackedNames)
        live.files.forEach { source ->
            Files.copy(source, staged.resolve(source.fileName.toString()), StandardCopyOption.REPLACE_EXISTING)
        }
        val control = backlogTaskCorpus(staged, trackedNames)
        checkThat(control.files.size == live.files.size, "staged control corpus equals the live corpus")

        val victimName = live.files.first().fileName.toString()
        val victim = staged.resolve(victimName)
        val original = Files.readString(victim)

        Files.writeString(victim, original.replaceFirst("---", "id: [unterminated"))
        expectAssertionFailure("unparsable task file accepted", "backlog task front matter starts") {
            backlogTaskCorpus(staged, trackedNames)
        }

        Files.writeString(victim, "")
        expectAssertionFailure("empty task file accepted", "backlog task file is not empty") {
            backlogTaskCorpus(staged, trackedNames)
        }
        Files.writeString(victim, original)

        val stray = staged.resolve("zz-untracked-stray.md")
        Files.writeString(stray, original)
        expectAssertionFailure(
            "untracked task file accepted",
            "backlog task files present are exactly the tracked task files",
        ) {
            backlogTaskCorpus(staged, trackedNames)
        }
        expectAssertionFailure(
            "duplicate task id accepted",
            "backlog task ids are unique across the corpus",
        ) {
            backlogTaskCorpus(staged, trackedNames + stray.fileName.toString())
        }
        Files.delete(stray)

        Files.delete(victim)
        expectAssertionFailure(
            "missing tracked task file accepted",
            "backlog task files present are exactly the tracked task files",
        ) {
            backlogTaskCorpus(staged, trackedNames)
        }
        Files.writeString(victim, original)

        backlogTaskCorpus(staged, trackedNames)
        println(
            "PROOF unparsable, empty, untracked, duplicated and missing task files each fail " +
                "the corpus after a passing control",
        )
    } finally {
        staged.toFile().deleteRecursively()
    }
}

private data class SyntheticYamlCase(
    val label: String,
    val text: String,
    val expectedModifiedFiles: List<String>? = null,
)

private fun syntheticYamlCases(): List<SyntheticYamlCase> {
    val control = backlogTaskFixture("BGOW-001.47", "Done", managerDischarge = true)
    fun replaceModified(replacement: String): String =
        control.replace("modified_files:\n  - 'candidate/output'", replacement)
    return listOf(
        SyntheticYamlCase("canonical mapping sequence and single quotes", control, listOf("candidate/output")),
        SyntheticYamlCase("plain scalar sequence item", replaceModified("modified_files:\n  - candidate/output"),
            listOf("candidate/output")),
        SyntheticYamlCase("single-quoted doubled quote", replaceModified("modified_files:\n  - 'candidate/manager''s-output'"),
            listOf("candidate/manager's-output")),
        SyntheticYamlCase("folded sequence scalar", replaceModified("modified_files:\n  - >-\n    candidate/folded\n    output"),
            listOf("candidate/folded output")),
        SyntheticYamlCase("folded mapping scalar", control.replace("title: Fixture", "title: >-\n  Fixture\n  title"),
            listOf("candidate/output")),
        SyntheticYamlCase("empty flow sequence", replaceModified("modified_files: []"), emptyList()),
        SyntheticYamlCase("CRLF document", control.replace("\n", "\r\n"), listOf("candidate/output")),
        SyntheticYamlCase("double-quoted escape",
            replaceModified("modified_files:\n  - \"candidate/\\x6futput\""), listOf("candidate/output")),
        SyntheticYamlCase("simple double quote",
            replaceModified("modified_files:\n  - \"candidate/output\""), listOf("candidate/output")),
        SyntheticYamlCase("inline comment",
            replaceModified("modified_files:\n  - candidate/output # manager comment"), listOf("candidate/output")),
        SyntheticYamlCase("null sequence item declined", replaceModified("modified_files:\n  - null")),
        SyntheticYamlCase("boolean sequence item declined", replaceModified("modified_files:\n  - true")),
        SyntheticYamlCase("numeric sequence item declined", replaceModified("modified_files:\n  - 123")),
        SyntheticYamlCase("whole-line comment",
            control.replace("status: 'Done'", "# manager comment\nstatus: 'Done'"), listOf("candidate/output")),
        SyntheticYamlCase("quoted key",
            control.replace("status: 'Done'", "'status': Done"), listOf("candidate/output")),
        SyntheticYamlCase("duplicate key declined",
            control.replace("status: 'Done'", "status: Done\nstatus: Done")),
        SyntheticYamlCase("space-before-colon key",
            control.replace("status: 'Done'", "status : Done"), listOf("candidate/output")),
        SyntheticYamlCase("alternate sequence indent",
            replaceModified("modified_files:\n   - candidate/output"), listOf("candidate/output")),
        SyntheticYamlCase("flow sequence with content",
            replaceModified("modified_files: [candidate/output]"), listOf("candidate/output")),
        SyntheticYamlCase("literal block indicator",
            replaceModified("modified_files:\n  - |-\n    candidate/output"), listOf("candidate/output")),
        SyntheticYamlCase("non-stripping folded indicator",
            replaceModified("modified_files:\n  - >\n    candidate/output"), listOf("candidate/output")),
        SyntheticYamlCase("explicit null id declined", control.replace("id: 'BGOW-001.47'", "id: null")),
        SyntheticYamlCase("mapping separator in plain scalar declined",
            replaceModified("modified_files:\n  - candidate: output")),
        SyntheticYamlCase("malformed single quote declined",
            replaceModified("modified_files:\n  - 'candidate/output")),
        SyntheticYamlCase("positive infinity modified_files declined",
            replaceModified("modified_files:\n  - .inf")),
        SyntheticYamlCase("negative infinity modified_files declined",
            replaceModified("modified_files:\n  - -.inf")),
        SyntheticYamlCase("not-a-number modified_files declined",
            replaceModified("modified_files:\n  - .nan")),
        SyntheticYamlCase("positive infinity status declined", control.replace("status: 'Done'", "status: .inf")),
        SyntheticYamlCase("negative infinity status declined", control.replace("status: 'Done'", "status: -.inf")),
        SyntheticYamlCase("not-a-number status declined", control.replace("status: 'Done'", "status: .nan")),
    )
}

private fun testSyntheticFrontMatterDifferentialCorpus() {
    val cases = syntheticYamlCases()
    checkThat(cases.map { it.label }.toSet().size == cases.size, "synthetic YAML labels are unique")
    cases.forEach { case ->
        val outcome = try {
            parseBacklogTask(case.text)
        } catch (_: AssertionError) {
            null
        }
        val expected = case.expectedModifiedFiles
        if (expected == null) {
            checkThat(outcome == null, "synthetic YAML case was not declined: ${case.label}")
            println("YAML_SYNTHETIC\t${differentialToken(case.label)}\t${differentialToken(case.text)}\tDECLINE")
        } else {
            checkThat(outcome != null, "synthetic YAML agreement case declined: ${case.label}")
            checkThat(outcome?.modifiedFiles == expected, "synthetic YAML value disagreement: ${case.label}")
            println(
                "YAML_SYNTHETIC\t${differentialToken(case.label)}\t${differentialToken(case.text)}\tAGREE\t" +
                    differentialFields(requireNotNull(outcome)),
            )
        }
    }
    println("PROOF synthetic YAML corpus covered ${cases.size} syntax cases with agreement or explicit decline")
}

private fun testReviewedScalarAgreement(label: String, replacement: String, expected: String) {
    val control = backlogTaskFixture("BGOW-001.47", "Done", managerDischarge = true)
    checkThat(parseBacklogTask(control).modifiedFiles == listOf("candidate/output"), "$label control declined")
    println("CONTROL $label single-quoted scalar admitted as candidate/output")
    val resolved = parseBacklogTask(control.replace("  - 'candidate/output'", "  - $replacement"))
    checkThat(resolved.modifiedFiles == listOf(expected), "$label resolved differently")
    println("PROOF $label resolved as $expected; single-quoted scalar control admitted")
}

private fun testReviewedScalarDecline(label: String, replacement: String, diagnostic: String) {
    val control = backlogTaskFixture("BGOW-001.47", "Done", managerDischarge = true)
    checkThat(parseBacklogTask(control).modifiedFiles == listOf("candidate/output"), "$label control declined")
    println("CONTROL $label single-quoted scalar admitted as candidate/output")
    val malformed = control.replace("  - 'candidate/output'", "  - $replacement")
    expectAssertionFailure("$label accepted", diagnostic) { parseBacklogTask(malformed) }
    println("PROOF $label declined; single-quoted scalar control admitted")
}

private fun testSpecialYamlFloatsDecline() {
    val control = backlogTaskFixture("BGOW-001.47", "Done", managerDischarge = true)
    checkThat(parseBacklogTask(control).managerDischargeRecorded, "special float control declined")
    println("CONTROL special floats string status and modified_files admitted")
    listOf(".inf", "-.inf", ".nan").forEach { scalar ->
        val modifiedFilesFloat = control.replace("  - 'candidate/output'", "  - $scalar")
        expectAssertionFailure("$scalar modified_files accepted", "modified_files resolves to a string sequence") {
            parseBacklogTask(modifiedFilesFloat)
        }
        val statusFloat = control.replace("status: 'Done'", "status: $scalar")
        expectAssertionFailure("$scalar status accepted", "backlog task has one string status") {
            parseBacklogTask(statusFloat)
        }
        println("PROOF YAML special float $scalar resolves as typed non-string for modified_files and status; both declined")
    }
}

private fun validateDeferrals(
    deferrals: List<DeferralRow>,
    tasks: List<BacklogTask>,
    currentTaskId: String = "BGOW-001.22",
) {
    for (row in deferrals) {
        val owner = row.ownerTask
        checkThat(owner != currentTaskId, "deferral owner is not this task")
        val matches = tasks.filter { it.id == owner }
        checkThat(matches.size == 1, "deferral owner exists: $owner")
        val task = matches.singleOrNull() ?: continue
        checkThat(task.hasDeclaredScope, "deferral owner has one nonempty modified_files: $owner")
        when (task.status) {
            "Done" -> checkThat(task.managerDischargeRecorded, "completed deferral owner discharge is present: $owner")
            "Cancelled" -> checkThat(false, "cancelled deferral owner cannot settle: $owner")
            "To Do", "In Progress", "Rework", "Blocked" -> Unit
            else -> checkThat(false, "deferral owner status is recognised: $owner")
        }
        checkThat(row.settlingArtefact.isNotBlank(), "settling artefact is named")
    }
}

private fun testConditionLedgerAndDeferrals() {
    val rows = Files.readAllLines(moduleRoot.resolve("condition-ledger.tsv")).drop(1).map { it.split('\t') }
    checkThat(rows.size == 763 && rows.map { it[0] }.toSet().size == 763, "763 unique obligations")
    val counts = rows.groupingBy { it[1] }.eachCount()
    checkThat(counts == mapOf(
        "baseline/test-profiles/onboarding-synthetic-v1.yaml" to 688,
        "packages/contracts/generated/implementation-locks/synthetic-key-provider-v1.schema.json" to 36,
        "docs/requirements/acceptance-criteria.md" to 20,
        "docs/requirements/cross-cutting.md" to 10,
        "docs/architecture/implementation-technology-stack.md" to 7,
        "docs/requirements/services.md" to 2,
    ), "per-source obligation counts")

    for (row in rows) {
        val sourceLines = Files.readAllLines(repositoryRoot.resolve(row[1]))
        val start = row[2].toInt()
        val end = row[3].toInt()
        checkThat(start in 1..sourceLines.size && end in start..sourceLines.size, "live canon anchor ${row[0]}")
        checkThat(sourceLines.subList(start - 1, end).any { it.isNotBlank() }, "nonempty canon anchor ${row[0]}")
    }

    val deferrals = Files.readAllLines(moduleRoot.resolve("deferrals.tsv")).drop(1).map { line ->
        val fields = line.split('\t', limit = 3)
        DeferralRow(fields[0], fields[1], fields[2])
    }
    val deferralIds = deferrals.map { it.identifier }.toSet()
    checkThat(deferrals.size == 763 && deferralIds == rows.map { it[0] }.toSet(), "763 named deferrals")

    val corpus = backlogTaskCorpus(repositoryRoot.resolve("backlog/tasks"), trackedBacklogTaskNames())
    val taskFiles = corpus.files
    val tasks = corpus.tasks
    checkThat(tasks.size == taskFiles.size, "every nonempty backlog task front matter parses")
    testFoldedModifiedFiles()
    validateDeferrals(deferrals, tasks)

    val control = deferrals.first()
    val openSelf = parseBacklogTask(backlogTaskFixture("BGOW-001.22", "To Do"))
    expectAssertionFailure("nonexistent owner accepted", "deferral owner exists") {
        validateDeferrals(listOf(control.copy(ownerTask = "BGOW-999.99")), tasks)
    }
    expectAssertionFailure("self owner accepted", "deferral owner is not this task") {
        validateDeferrals(listOf(control.copy(ownerTask = openSelf.id)), tasks.filterNot { it.id == openSelf.id } + openSelf)
    }
    val completedWithoutDischarge = parseBacklogTask(backlogTaskFixture(control.ownerTask, "Done"))
    expectAssertionFailure("completed owner without artefact accepted", "completed deferral owner discharge is present") {
        validateDeferrals(listOf(control), tasks.filterNot { it.id == control.ownerTask } + completedWithoutDischarge)
    }
    val completedWithDischarge = parseBacklogTask(backlogTaskFixture(control.ownerTask, "Done", managerDischarge = true))
    validateDeferrals(listOf(control), tasks.filterNot { it.id == control.ownerTask } + completedWithDischarge)

    val ownerIds = deferrals.map { it.ownerTask }.toSet()
    checkThat(ownerIds == setOf(
        "BGOW-001.08", "BGOW-001.09", "BGOW-001.44", "BGOW-001.47",
        "BGOW-001.52", "BGOW-001.56", "BGOW-001.70",
    ), "seven exact deferral owners")
    val terminalTasks = tasks.filterNot { it.id in ownerIds } + ownerIds.map { owner ->
        parseBacklogTask(backlogTaskFixture(owner, "Done", managerDischarge = true))
    }
    validateDeferrals(deferrals, terminalTasks)
    val terminalWithoutOne = terminalTasks.filterNot { it.id == "BGOW-001.44" } +
        parseBacklogTask(backlogTaskFixture("BGOW-001.44", "Done"))
    expectAssertionFailure("terminal state accepted without one discharge", "completed deferral owner discharge is present") {
        validateDeferrals(deferrals, terminalWithoutOne)
    }

    val bgow47Rows = deferrals.filter { it.ownerTask == "BGOW-001.47" }
    checkThat(bgow47Rows.size == 6, "BGOW-001.47 owns six deferrals")
    val bgow47TwoByteAttack = parseBacklogTask(backlogTaskFixture(
        "BGOW-001.47",
        "Done",
        listOf(
            "docs/evidence/artifacts/synthetic-e2e-v1/real-teardown-observation.json",
            "docs/evidence/artifacts/synthetic-e2e-v1/final-review-request.json",
        ),
    ))
    expectAssertionFailure("BGOW-001.47 x-newline files accepted", "completed deferral owner discharge is present") {
        validateDeferrals(bgow47Rows, tasks.filterNot { it.id == "BGOW-001.47" } + bgow47TwoByteAttack)
    }
    val bgow47Control = parseBacklogTask(backlogTaskFixture("BGOW-001.47", "Done", managerDischarge = true))
    validateDeferrals(bgow47Rows, tasks.filterNot { it.id == "BGOW-001.47" } + bgow47Control)

    val bgow70Rows = deferrals.filter { it.ownerTask == "BGOW-001.70" }
    checkThat(bgow70Rows.size == 4, "BGOW-001.70 owns four deferrals")
    val bgow70TwoByteAttack = parseBacklogTask(backlogTaskFixture(
        "BGOW-001.70", "Done", listOf("infra/key-management/unrelated-two-byte-file"),
    ))
    expectAssertionFailure("BGOW-001.70 unrelated two-byte file accepted", "completed deferral owner discharge is present") {
        validateDeferrals(bgow70Rows, tasks.filterNot { it.id == "BGOW-001.70" } + bgow70TwoByteAttack)
    }

    val quotedCrLf = parseBacklogTask(backlogTaskFixture("BGOW-001.47", "Done", managerDischarge = true, newline = "\r\n"))
    checkThat(quotedCrLf.managerDischargeRecorded, "quoted front matter and CRLF admitted")
    val parserControl = backlogTaskFixture("BGOW-001.47", "Done", managerDischarge = true)
    val flowModifiedFiles = parseBacklogTask(parserControl.replace(
        "modified_files:\n  - 'candidate/output'",
        "modified_files: ['candidate/output']",
    ))
    checkThat(flowModifiedFiles.hasDeclaredScope, "flow modified_files declined")
    listOf(
        "duplicate modified_files" to parserControl.replace(
            "modified_files:\n  - 'candidate/output'",
            "modified_files:\n  - 'candidate/output'\nmodified_files:\n  - 'missing/output'",
        ),
        "duplicate id" to parserControl.replace("id: 'BGOW-001.47'", "id: 'BGOW-001.47'\nid: BGOW-001.47"),
        "duplicate status" to parserControl.replace("status: 'Done'", "status: 'Done'\nstatus: Done"),
        "duplicate title" to parserControl.replace("title: Fixture", "title: Fixture\ntitle: Duplicate"),
        "folded modified_files" to parserControl.replace("modified_files:\n  - 'candidate/output'", "modified_files: >-\n  candidate/output"),
        "empty modified_files" to parserControl.replace("modified_files:\n  - 'candidate/output'", "modified_files: []"),
        "missing modified_files" to parserControl.replace("modified_files:\n  - 'candidate/output'\n", ""),
    ).forEach { (label, malformed) ->
        expectAssertionFailure("$label accepted", "") {
            val parsed = parseBacklogTask(malformed)
            checkThat(parsed.hasDeclaredScope, "$label accepted")
        }
    }
    val dischargeMutants = listOf(
        "unchecked acceptance" to parserControl.replace("- [x] #1 Fixture acceptance", "- [ ] #1 Fixture acceptance"),
        "unchecked definition of done" to parserControl.replace("- [x] #1 Fixture done", "- [ ] #1 Fixture done"),
        "malformed acceptance" to parserControl.replace("- [x] #1 Fixture acceptance", "- [] #1 Fixture acceptance"),
        "duplicate final summary" to parserControl.replace("## Final Summary", "## Final Summary\n## Final Summary"),
        "missing attempt" to parserControl.replace("Attempt: 2\n", ""),
        "invalid assigned base" to parserControl.replace("Assigned base: ${"1".repeat(40)}", "Assigned base: short"),
        "invalid candidate" to parserControl.replace("Candidate commit: ${"1".repeat(40)}", "Candidate commit: short"),
        "mismatched reviewed candidate" to parserControl.replace(
            "Reviewed candidate: ${"1".repeat(40)}",
            "Reviewed candidate: ${"2".repeat(40)}",
        ),
        "failed review" to parserControl.replace("Review verdict: PASS", "Review verdict: FAIL"),
        "duplicate review" to parserControl.replace("Review verdict: PASS", "Review verdict: PASS\nReview verdict: PASS"),
        "failed verification" to parserControl.replace("Verification result: PASS", "Verification result: FAIL"),
        "mismatched integration" to parserControl.replace(
            "Integration commit: ${"1".repeat(40)}",
            "Integration commit: ${"2".repeat(40)}",
        ),
    )
    dischargeMutants.forEach { (label, malformed) ->
        checkThat(!parseBacklogTask(malformed).managerDischargeRecorded, "$label discharge accepted")
    }
    println("PROOF parsed ${tasks.size} backlog tasks including BGOW-001.46 folded modified_files scalars")
    println("PROOF deferrals refuse nonexistent, self, completed-without-discharge and both two-byte-file attacks")
    println("PROOF all seven manager-discharged owners settle; one absent discharge fails; front matter fails closed")
}

private fun testProviderSchemaFourStepProofs() {
    val schema = JsonSchema(providerSchemaObject())
    val control = providerControl()
    checkThat(schema.validate(control).isEmpty(), "provider schema control")
    val proofs = schemaProofs()
    checkThat(proofs.size == 36 && proofs.map { it.identifier }.toSet().size == 36, "36 isolated schema proofs")
    for (proof in proofs) {
        val mutant = proof.mutate(control)
        checkThat(schema.validate(mutant).isNotEmpty(), "${proof.identifier} mutated artefact refused")
        checkThat(schema.validate(mutant, setOf(proof.disabledToken)).isEmpty(), "${proof.identifier} disable only enforcement")
        checkThat(schema.validate(mutant).isNotEmpty(), "${proof.identifier} restore enforcement")
    }
}

private fun transportLock(baselineBytes: ByteArray, root: TransportRootProjection): JsonObject {
    val properties = transportSchemaObject().members.getValue("properties").objectValue()
    val lock = JsonObject(properties.members.mapValuesTo(LinkedHashMap()) { (_, ruleValue) ->
        val rule = ruleValue.objectValue()
        rule.members["const"]?.copyValue() ?: JsonString("1".repeat(64))
    })
    lock.members["baseline_versions_lock_sha256"] = JsonString(Digests.sha256(baselineBytes))
    lock.members["transport_root_der_sha256"] = JsonString(root.derSha256)
    lock.members["transport_root_spki_sha256"] = JsonString(root.spkiSha256)
    lock.members["edge_image_manifest_sha256"] = JsonString(Digests.sha256("edge image manifest".toByteArray()))
    lock.members["openssl_provider_module_sha256"] = JsonString(Digests.sha256("provider module".toByteArray()))
    return lock
}

private fun testProviderLockMaterializationRejectsPlaceholders() {
    val runStart = Instant.parse("2026-09-01T00:00:00Z")
    val root = TransportRootCustody(runStart, runStart.plus(Duration.ofDays(30))).root
    val materializer = ProviderLockMaterializer(providerSchemaObject(), transportSchemaObject(), root)
    val baselineBytes = Files.readAllBytes(repositoryRoot.resolve("baseline/versions.lock"))
    val controlTransport = transportLock(baselineBytes, root)
    val control = materializer.materialize(baselineBytes, CanonicalJson.bytes(controlTransport), pins())
    checkThat(JsonSchema(providerSchemaObject()).validate(StrictJson.parse(control)).isEmpty(), "materialization control")

    val reviewEscape = controlTransport.copyValue().objectValue()
    reviewEscape.members["edge_image_manifest_sha256"] = JsonString("0".repeat(64))
    reviewEscape.members["openssl_provider_module_sha256"] = JsonString("0".repeat(64))
    expectFailure("materialization refuses the review escape") {
        materializer.materialize(
            baselineBytes,
            CanonicalJson.bytes(reviewEscape),
            pins(),
        )
    }

    listOf(
        "baseline_versions_lock_sha256",
        "transport_root_der_sha256",
        "transport_root_spki_sha256",
        "edge_image_manifest_sha256",
        "openssl_provider_module_sha256",
    ).forEach { field ->
        val unresolvedTransport = controlTransport.copyValue().objectValue()
        unresolvedTransport.members[field] = JsonString("0".repeat(64))
        expectFailure("materialization refuses unresolved $field") {
            materializer.materialize(baselineBytes, CanonicalJson.bytes(unresolvedTransport), pins())
        }
    }

    RuntimePinId.entries.forEach { pinId ->
        val unresolvedPins = pins().map { pin ->
            if (pin.id == pinId) pin.copy(sha256 = "0".repeat(64)) else pin
        }
        expectFailure("materialization refuses unresolved $pinId") {
            materializer.materialize(baselineBytes, CanonicalJson.bytes(controlTransport), unresolvedPins)
        }
    }
}

private data class AdmissionFixture(
    val root: Path,
    val transportRoot: TransportRootProjection,
    val baselineBytes: ByteArray,
    val transport: JsonObject,
    val provider: JsonObject,
) {
    fun write(transportCandidate: JsonObject, providerCandidate: JsonObject, bindTransport: Boolean = true) {
        val transportBytes = CanonicalJson.bytes(transportCandidate)
        if (bindTransport) {
            providerCandidate.members["transport_lock_sha256"] = JsonString(Digests.sha256(transportBytes))
        }
        Files.write(root.resolve("infra/platform/local/locks/synthetic-run-transport-v1.lock.json"), transportBytes)
        Files.write(
            root.resolve("infra/key-management/locks/synthetic-key-provider-v1.lock.json"),
            CanonicalJson.bytes(providerCandidate),
        )
    }
}

private fun admissionFixture(name: String): AdmissionFixture {
    val fixtureRoot = moduleRoot.resolve("build/nondeployable-admission-fixtures/$name")
    val providerSchemaPath = Path.of("packages/contracts/generated/implementation-locks/synthetic-key-provider-v1.schema.json")
    val transportSchemaPath = Path.of("packages/contracts/generated/implementation-locks/synthetic-run-transport-v1.schema.json")
    val baselinePath = Path.of("baseline/versions.lock")
    listOf(providerSchemaPath, transportSchemaPath, baselinePath).forEach { relative ->
        val target = fixtureRoot.resolve(relative)
        Files.createDirectories(target.parent)
        Files.copy(repositoryRoot.resolve(relative), target, StandardCopyOption.REPLACE_EXISTING)
    }
    Files.createDirectories(fixtureRoot.resolve("infra/key-management/locks"))
    Files.createDirectories(fixtureRoot.resolve("infra/platform/local/locks"))
    val runStart = Instant.parse("2026-09-01T00:00:00Z")
    val root = TransportRootCustody(runStart, runStart.plus(Duration.ofDays(30))).root
    val baselineBytes = Files.readAllBytes(fixtureRoot.resolve(baselinePath))
    val transport = transportLock(baselineBytes, root)
    val transportBytes = CanonicalJson.bytes(transport)
    val providerBytes = ProviderLockMaterializer(providerSchemaObject(), transportSchemaObject(), root)
        .materialize(baselineBytes, transportBytes, pins())
    return AdmissionFixture(fixtureRoot, root, baselineBytes, transport, StrictJson.parse(providerBytes).objectValue())
}

private fun testProviderLockAdmissionRejectsPlaceholders() {
    val fixture = admissionFixture("placeholder-refusal")
    fixture.write(fixture.transport.copyValue().objectValue(), fixture.provider.copyValue().objectValue())
    checkThat(ProviderLockAdmission(fixture.root, fixture.transportRoot).admit().accepted, "production admission control")

    val reviewEscapeTransport = fixture.transport.copyValue().objectValue()
    reviewEscapeTransport.members["edge_image_manifest_sha256"] = JsonString("0".repeat(64))
    reviewEscapeTransport.members["openssl_provider_module_sha256"] = JsonString("0".repeat(64))
    val reviewEscapeProvider = fixture.provider.copyValue().objectValue()
    fixture.write(reviewEscapeTransport, reviewEscapeProvider)
    checkThat(
        JsonSchema(transportSchemaObject()).validate(reviewEscapeTransport).isEmpty(),
        "review escape transport remains schema-valid",
    )
    checkThat(
        JsonSchema(providerSchemaObject()).validate(reviewEscapeProvider).isEmpty(),
        "review escape provider remains schema-valid",
    )
    checkThat(
        reviewEscapeProvider.members.getValue("baseline_versions_lock_sha256").stringValue() ==
            Digests.sha256(fixture.baselineBytes),
        "review escape keeps the baseline binding",
    )
    checkThat(!ProviderLockAdmission(fixture.root, fixture.transportRoot).admit().accepted, "production admission review escape")

    listOf(
        "baseline_versions_lock_sha256",
        "transport_root_der_sha256",
        "transport_root_spki_sha256",
        "edge_image_manifest_sha256",
        "openssl_provider_module_sha256",
    ).forEach { field ->
        val unresolvedTransport = fixture.transport.copyValue().objectValue()
        unresolvedTransport.members[field] = JsonString("0".repeat(64))
        val boundProvider = fixture.provider.copyValue().objectValue()
        fixture.write(unresolvedTransport, boundProvider)
        checkThat(
            JsonSchema(transportSchemaObject()).validate(unresolvedTransport).isEmpty(),
            "unresolved $field transport lock remains schema-valid",
        )
        checkThat(!ProviderLockAdmission(fixture.root, fixture.transportRoot).admit().accepted, "production admission unresolved $field")
    }

    listOf("baseline_versions_lock_sha256", "transport_lock_sha256").forEach { field ->
        val unresolvedProvider = fixture.provider.copyValue().objectValue()
        unresolvedProvider.members[field] = JsonString("0".repeat(64))
        fixture.write(
            fixture.transport.copyValue().objectValue(),
            unresolvedProvider,
            bindTransport = field != "transport_lock_sha256",
        )
        checkThat(
            JsonSchema(providerSchemaObject()).validate(unresolvedProvider).isEmpty(),
            "unresolved $field provider lock remains schema-valid",
        )
        checkThat(!ProviderLockAdmission(fixture.root, fixture.transportRoot).admit().accepted, "production admission unresolved $field")
    }

    RuntimePinId.entries.forEach { pinId ->
        val unresolvedProvider = fixture.provider.copyValue().objectValue()
        val pin = unresolvedProvider.members.getValue("runtime_pins").arrayValue().values
            .map { it.objectValue() }
            .single { it.members.getValue("pin_id").stringValue() == pinId.name }
        pin.members["sha256"] = JsonString("0".repeat(64))
        fixture.write(fixture.transport.copyValue().objectValue(), unresolvedProvider)
        checkThat(
            JsonSchema(providerSchemaObject()).validate(unresolvedProvider).isEmpty(),
            "unresolved $pinId provider lock remains schema-valid",
        )
        checkThat(!ProviderLockAdmission(fixture.root, fixture.transportRoot).admit().accepted, "production admission unresolved $pinId")
    }
}

private fun testProviderSchemaFixtureRejectsPlaceholders() {
    expectFailure("active provider-lock fixture scope") { requireNondeployableSchemaFixture("ACTIVE_OWNER_LOCK") }
    listOf("baseline_versions_lock_sha256", "transport_lock_sha256").forEach { field ->
        val placeholder = providerControl().copyValue().objectValue()
        placeholder.members[field] = JsonString("0".repeat(64))
        expectFailure("schema fixture refuses unresolved $field") {
            requireNondeployableSchemaFixture("NONDEPLOYABLE_G1_SEMANTIC_SELF_TEST_ONLY", placeholder)
        }
    }
    val placeholderPin = providerControl().copyValue().objectValue()
    placeholderPin.members.getValue("runtime_pins").arrayValue().values.first().objectValue()
        .members["sha256"] = JsonString("0".repeat(64))
    expectFailure("schema fixture refuses unresolved runtime pin") {
        requireNondeployableSchemaFixture("NONDEPLOYABLE_G1_SEMANTIC_SELF_TEST_ONLY", placeholderPin)
    }
}

private const val PROVIDER_LOCK = "infra/key-management/locks/synthetic-key-provider-v1.lock.json"
private const val TRANSPORT_LOCK = "infra/platform/local/locks/synthetic-run-transport-v1.lock.json"

/** The committed owner locks are admitted for their committed root; a foreign root, a tampered or reordered lock is not. */
private fun testCommittedOwnerLocksAreAdmitted() {
    val root = transportRootProjection(Files.readAllBytes(repositoryRoot.resolve("infra/platform/local/locks/transport-root.der")))
    checkThat(ProviderLockAdmission(repositoryRoot, root).admit().accepted, "committed transport and provider locks are admitted")
    val runStart = Instant.parse("2026-09-01T00:00:00Z")
    val foreign = TransportRootCustody(runStart, runStart.plus(Duration.ofDays(30))).root
    checkThat(!ProviderLockAdmission(repositoryRoot, foreign).admit().accepted, "foreign transport root refused")

    val copy = moduleRoot.resolve("build/nondeployable-admission-fixtures/committed-locks")
    listOf(
        "packages/contracts/generated/implementation-locks/synthetic-key-provider-v1.schema.json",
        "packages/contracts/generated/implementation-locks/synthetic-run-transport-v1.schema.json",
        "baseline/versions.lock", PROVIDER_LOCK, TRANSPORT_LOCK,
    ).forEach { relative ->
        Files.createDirectories(copy.resolve(relative).parent)
        Files.copy(repositoryRoot.resolve(relative), copy.resolve(relative), StandardCopyOption.REPLACE_EXISTING)
    }
    checkThat(ProviderLockAdmission(copy, root).admit().accepted, "copied committed locks control")
    val transport = StrictJson.parse(Files.readAllBytes(copy.resolve(TRANSPORT_LOCK))).objectValue()
    val edge = transport.members.getValue("edge_image_manifest_sha256").stringValue()
    transport.members["edge_image_manifest_sha256"] = JsonString((if (edge[0] == 'a') "b" else "a") + edge.drop(1))
    Files.write(copy.resolve(TRANSPORT_LOCK), CanonicalJson.bytes(transport))
    checkThat(!ProviderLockAdmission(copy, root).admit().accepted, "tampered transport lock no longer bound by the provider lock")
    // The reversed order: a provider lock materialized before (and so without) this transport lock is refused.
    expectFailure("provider lock cannot be materialized from absent transport bytes") {
        ProviderLockMaterializer(providerSchemaObject(), transportSchemaObject(), root)
            .materialize(Files.readAllBytes(copy.resolve("baseline/versions.lock")), ByteArray(0), pins())
    }
}

/** A disposable copy of the committed owner locks, schemas and baseline under this module's build directory. */
private fun copyCommittedOwnerLocks(name: String): Path {
    val copy = moduleRoot.resolve("build/nondeployable-admission-fixtures/$name")
    listOf(
        "packages/contracts/generated/implementation-locks/synthetic-key-provider-v1.schema.json",
        "packages/contracts/generated/implementation-locks/synthetic-run-transport-v1.schema.json",
        "baseline/versions.lock", PROVIDER_LOCK, TRANSPORT_LOCK,
    ).forEach { relative ->
        Files.createDirectories(copy.resolve(relative).parent)
        Files.copy(repositoryRoot.resolve(relative), copy.resolve(relative), StandardCopyOption.REPLACE_EXISTING)
    }
    return copy
}

private fun committedTransportRoot(): TransportRootProjection =
    transportRootProjection(Files.readAllBytes(repositoryRoot.resolve("infra/platform/local/locks/transport-root.der")))

/** An all-zero CoreDNS digest is schema-valid but unresolved: admission refuses it on its own, the provider lock rebound to it. */
private fun testProviderLockAdmissionRefusesZeroCoreDnsDigest() {
    val root = committedTransportRoot()
    val copy = copyCommittedOwnerLocks("zero-coredns-admission")
    val transport = StrictJson.parse(Files.readAllBytes(copy.resolve(TRANSPORT_LOCK))).objectValue()
    val provider = StrictJson.parse(Files.readAllBytes(copy.resolve(PROVIDER_LOCK))).objectValue()
    val committed = transport.members.getValue("coredns_image_manifest_sha256").stringValue()
    fun admitWithCoreDns(digest: String): Boolean {
        transport.members["coredns_image_manifest_sha256"] = JsonString(digest)
        val transportBytes = CanonicalJson.bytes(transport)
        provider.members["transport_lock_sha256"] = JsonString(Digests.sha256(transportBytes))
        Files.write(copy.resolve(TRANSPORT_LOCK), transportBytes)
        Files.write(copy.resolve(PROVIDER_LOCK), CanonicalJson.bytes(provider))
        checkThat(JsonSchema(transportSchemaObject()).validate(transport).isEmpty(), "CoreDNS $digest transport lock is schema-valid")
        checkThat(JsonSchema(providerSchemaObject()).validate(provider).isEmpty(), "rebound provider lock is schema-valid")
        return ProviderLockAdmission(copy, root).admit().accepted
    }
    checkThat(admitWithCoreDns(committed), "rebound control with the committed CoreDNS digest is admitted")
    checkThat(!admitWithCoreDns("0".repeat(64)), "admission refuses an all-zero CoreDNS digest")
}

/** The same all-zero CoreDNS digest is refused on its own by the provider-lock materializer. */
private fun testProviderLockMaterializationRefusesZeroCoreDnsDigest() {
    val materializer = ProviderLockMaterializer(providerSchemaObject(), transportSchemaObject(), committedTransportRoot())
    val baselineBytes = Files.readAllBytes(repositoryRoot.resolve("baseline/versions.lock"))
    val transport = StrictJson.parse(Files.readAllBytes(repositoryRoot.resolve(TRANSPORT_LOCK))).objectValue()
    val control = materializer.materialize(baselineBytes, CanonicalJson.bytes(transport), pins())
    checkThat(JsonSchema(providerSchemaObject()).validate(StrictJson.parse(control)).isEmpty(), "committed transport lock materializes")
    transport.members["coredns_image_manifest_sha256"] = JsonString("0".repeat(64))
    checkThat(JsonSchema(transportSchemaObject()).validate(transport).isEmpty(), "all-zero CoreDNS transport lock is schema-valid")
    val failure = runCatching { materializer.materialize(baselineBytes, CanonicalJson.bytes(transport), pins()) }.exceptionOrNull()
    checkThat(
        failure is IllegalArgumentException && failure.message == "unresolved transport digest",
        "materialization refuses an all-zero CoreDNS digest",
    )
}

/** The PKCS#11 edge key is certified from its SPKI alone, for the exact selected SAN list, once. */
private fun testTransportRootCertifiesExternalEdgeSpki() {
    val runStart = Instant.parse("2026-09-01T00:00:00Z")
    val teardown = runStart.plus(Duration.ofDays(30))
    val profile = Yaml(SafeConstructor(LoaderOptions())).load<Map<String, Any?>>(
        Files.readString(repositoryRoot.resolve("baseline/test-profiles/synthetic-full-v1.yaml")),
    )
    @Suppress("UNCHECKED_CAST")
    val authorities = (profile.getValue("demo_delta") as Map<String, Any?>).getValue("exact_https_dns_authorities") as List<String>
    checkThat(authorities.size == 37, "FULL authority list")
    val generator = java.security.KeyPairGenerator.getInstance("EC")
    generator.initialize(java.security.spec.ECGenParameterSpec("secp256r1"))
    val edgeKey = generator.generateKeyPair().public.encoded
    fun keyId(spki: ByteArray) = MessageDigest.getInstance("SHA-256").digest(spki.copyOfRange(spki.size - 65, spki.size)).copyOf(20)
    fun octets(value: ByteArray?): ByteArray = value!!.copyOfRange(value.size - 20, value.size)

    // Each inventory breaks exactly one rule: order, uniqueness, lowercase zone name, wildcard, zone, wallet authority.
    val refusals = listOf(
        authorities.reversed(), authorities + authorities.last(), listOf("A" + authorities[0].drop(1)) + authorities.drop(1),
        listOf("*.bg-open-wallet.test") + authorities, (authorities + "attest.example.test").sorted(),
        authorities - "wallet.bg-open-wallet.test", emptyList(),
    )
    val custody = TransportRootCustody(runStart, teardown)
    refusals.forEach { list -> expectFailure("undeclared SAN inventory $list") { custody.certifyExactEdge(edgeKey, list) } }
    val p384 = java.security.KeyPairGenerator.getInstance("EC").apply {
        initialize(java.security.spec.ECGenParameterSpec("secp384r1"))
    }.generateKeyPair().public.encoded
    expectFailure("non-P-256 edge key") { custody.certifyExactEdge(p384, authorities) }
    expectFailure("off-curve edge point") {
        custody.certifyExactEdge(edgeKey.copyOf().also { it[it.size - 1] = (it[it.size - 1] + 1).toByte() }, authorities)
    }
    checkThat(!custody.sealed(), "refused inputs do not consume the single issuance")

    val leafDer = custody.certifyExactEdge(edgeKey, authorities)
    val factory = CertificateFactory.getInstance("X.509")
    val root = factory.generateCertificate(custody.root.certificateDer().inputStream()) as X509Certificate
    val leaf = factory.generateCertificate(leafDer.inputStream()) as X509Certificate
    leaf.verify(root.publicKey)
    checkThat(leaf.publicKey.encoded.contentEquals(edgeKey), "leaf certifies the exact external SPKI")
    checkThat(leaf.basicConstraints == -1 && leaf.keyUsage.toList() == listOf(true) + List(8) { false }, "leaf CA false, digitalSignature only")
    checkThat(leaf.extendedKeyUsage == listOf("1.3.6.1.5.5.7.3.1"), "leaf serverAuth only")
    checkThat(leaf.subjectAlternativeNames.map { it[0] to it[1] } == authorities.map { 2 to it }, "leaf SAN is exactly the ordered authority list")
    checkThat(leaf.subjectX500Principal.name == "CN=BGOW_SYNTHETIC_RUN_EDGE_NON_AUTHORITATIVE_NAME_ONLY", "leaf non-authoritative CN")
    checkThat(octets(leaf.getExtensionValue("2.5.29.14")).contentEquals(keyId(edgeKey)), "leaf subject key identifier")
    checkThat(octets(leaf.getExtensionValue("2.5.29.35")).contentEquals(keyId(root.publicKey.encoded)), "leaf authority key identifier")
    checkThat(octets(root.getExtensionValue("2.5.29.14")).contentEquals(keyId(root.publicKey.encoded)), "root subject key identifier")
    checkThat(leaf.notBefore == root.notBefore && leaf.notAfter == root.notAfter && root.notBefore.toInstant() == runStart &&
        root.notAfter.toInstant() == teardown.plus(Duration.ofDays(31)), "leaf and root validity run start to teardown+31d")
    checkThat(custody.sealed(), "root sealed after the PKCS#11 edge certification")
    expectFailure("second certification") { custody.certifyExactEdge(edgeKey, authorities) }
    expectFailure("JCA edge after PKCS#11 edge") { custody.issueExactEdge() }
}

private fun testCatalogueAndTypedBroker() {
    val catalogue = KeyCatalogue.load(moduleRoot.resolve("catalogue.json"))
    checkThat(catalogue.staticKeys.size == 45 && catalogue.patternKeys.size == 29, "complete catalogue")
    checkThat(catalogue.static("supply-chain-tool-signer")?.domain == "supply-chain-tooling", "supply-chain domain")
    checkThat(catalogue.supplyChainBinding.artefactId == "RELEASE_SUPPLY_CHAIN_TOOL_IMAGE", "supply-chain binding")
    checkThat(catalogue.pattern("syn-verifier-transient-AAAAAAAAAAAAAAAAAAAAAA")?.serviceOwner == "SVC-VERIFIER", "pattern resolution")
    checkThat(catalogue.pattern("syn-unknown-value") == null, "unknown pattern refused")

    val approver = TestOperatorApprover()
    val broker = TypedKeyBroker("run-1", catalogue, operatorApprovalKeys = approver.publicKeys)
    val issuer = broker.provisionStaticCatalogue()
    checkThat(broker.status("transport-tls-root-ca") == null, "generic broker does not duplicate transport root")
    checkThat(broker.status("transport-tls-edge-signer") == null, "generic broker does not duplicate certified edge key")
    val definition = catalogue.static("supply-chain-tool-signer") ?: error("missing signer")
    val policy = CanonicalWorkloadPolicy.load()
    val svid = issuer.issue(policy.expectedIdentity(definition))
    val payload = "release-supply-chain-tool-image".toByteArray()
    val signed = broker.sign(svid, definition.keyId, definition.purpose, definition.domain, payload)
    val publicKey = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(signed.publicKeySpki))
    val verifier = Signature.getInstance("SHA256withECDSA")
    verifier.initVerify(publicKey)
    verifier.update(payload)
    checkThat(verifier.verify(signed.signature), "typed P-256 sign/verify")
    expectFailure("wrong purpose") { broker.sign(svid, definition.keyId, "WRONG", definition.domain, payload) }
    expectFailure("wrong domain") { broker.sign(svid, definition.keyId, definition.purpose, "wrong-domain", payload) }

    val approvals = approver.makerChecker(
        action = "REVOKE",
        domain = definition.domain,
        keyId = definition.keyId,
        runId = "run-1",
        keyVersionId = signed.keyVersionId,
        makerSubject = "maker-1",
        checkerSubject = "checker-1",
    )
    checkThat(broker.revoke(svid, definition.keyId, definition.domain, approvals), "distinct approval revokes")
    expectFailure("revoked key") { broker.sign(svid, definition.keyId, definition.purpose, definition.domain, payload) }

    val publicReturnTypes = TypedKeyBroker::class.java.methods.map { it.returnType.name }
    checkThat(publicReturnTypes.none { it.contains("PrivateKey") || it.contains("SecretKey") }, "no private return type")
    checkThat(TypedKeyBroker::class.java.methods.none { it.name.contains("export", ignoreCase = true) }, "no export operation")
}

private fun testPerObjectAeadCustody() {
    val catalogue = KeyCatalogue.load(moduleRoot.resolve("catalogue.json"))
    val definition = requireNotNull(catalogue.pattern("syn-evidence-object-object_A"))
    checkThat(definition.keyIdPattern == "syn-evidence-object-{object}", "exact evidence pattern resolves")
    checkThat(definition.keyClass == KeyClass.PER_RECORD_AEAD_AES256, "evidence pattern is per-record AES-256")
    checkThat(definition.domains == setOf("evidence"), "evidence pattern has one exact domain")

    val broker = TypedKeyBroker("per-object-custody-run", catalogue)
    val issuer = broker.provisionStaticCatalogue()
    val svid = issuer.issue("spiffe://bg-open-wallet.test/ops-evidence")
    val plaintext = "synthetic protected IPA bytes".toByteArray()
    val digest = MessageDigest.getInstance("SHA-256").digest(plaintext).joinToString("") {
        "%02x".format(it.toInt() and 0xff)
    }
    val keyId = "syn-evidence-object-$digest"
    val aad = "$digest\u0000run_A\u0000PHYSICAL_IOS_IPA".toByteArray()
    val wrapped = broker.wrap(
        svid,
        keyId,
        definition.purpose,
        "evidence",
        aad,
        ByteArrayInputStream(plaintext),
        digest,
        1024,
    )
    checkThat(broker.status(keyId) == KeyStatus.CURRENT, "pattern key materialised current")
    checkThat(wrapped.objectNonce.size == 12 && wrapped.wrappingNonce.size == 12, "both GCM nonces are 96 bit")
    checkThat(!wrapped.objectNonce.contentEquals(wrapped.wrappingNonce), "object and wrapping nonces differ")
    checkThat(!wrapped.ciphertext.contentEquals(plaintext), "plaintext did not escape as ciphertext")
    checkThat(wrapped.wrappedDek.size == 48, "wrapped AES-256 DEK has ciphertext plus one GCM tag")
    checkThat(
        broker.unwrap(svid, wrapped, definition.purpose, "evidence", aad, 1024).contentEquals(plaintext),
        "opaque unwrap recovers the exact object",
    )
    assertBrokerRefusal(KeyBrokerRefusalReason.KEY_REUSE) {
        broker.wrap(
            svid,
            keyId,
            definition.purpose,
            "evidence",
            aad,
            ByteArrayInputStream(plaintext),
            digest,
            1024,
        )
    }
    assertBrokerRefusal(KeyBrokerRefusalReason.AUTHENTICATION_FAILED) {
        broker.unwrap(svid, wrapped, definition.purpose, "evidence", "wrong-aad".toByteArray(), 1024)
    }

    checkThat(
        broker.destroyForCryptoErasure(svid, keyId, definition.purpose, "evidence"),
        "per-object custody destroyed",
    )
    checkThat(broker.status(keyId) == KeyStatus.DESTROYED, "destruction tombstone survives key removal")
    assertBrokerRefusal(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS) {
        broker.unwrap(svid, wrapped, definition.purpose, "evidence", aad, 1024)
    }
    assertBrokerRefusal(KeyBrokerRefusalReason.KEY_REUSE) {
        broker.wrap(
            svid,
            keyId,
            definition.purpose,
            "evidence",
            aad,
            ByteArrayInputStream(plaintext),
            digest,
            1024,
        )
    }

    val publicMethods = TypedKeyBroker::class.java.methods
    checkThat(publicMethods.any { it.name == "wrap" } && publicMethods.any { it.name == "unwrap" }, "typed wrap/unwrap surface exists")
    checkThat(
        publicMethods.none { method ->
            method.returnType.name.contains("SecretKey") || method.parameterTypes.any { it.name.contains("SecretKey") }
        },
        "broker surface exports no plaintext key type",
    )
    println("PROOF per-object custody key=$keyId version=${wrapped.keyVersionId}")
}

private fun testVerifiedWorkloadIdentityFourStepAuthorisation() {
    val catalogue = KeyCatalogue.load(moduleRoot.resolve("catalogue.json"))
    val policy = CanonicalWorkloadPolicy.load()
    val broker = TypedKeyBroker("verified-identity-run", catalogue)
    val issuer = broker.provisionStaticCatalogue()
    val definition = requireNotNull(catalogue.static("supply-chain-tool-signer"))
    val payload = "verified-workload-request".toByteArray()
    val authorised = issuer.issue(policy.expectedIdentity(definition))
    broker.sign(authorised, definition.keyId, definition.purpose, definition.domain, payload)
    println("PROOF authorised valid X.509 SVID signed on the real broker request path")

    val unrecognisedName = "${policy.trustPrefix}untrusted-caller"
    val unrecognised = issuer.issue(unrecognisedName)
    assertBrokerRefusal(KeyBrokerRefusalReason.WRONG_IDENTITY) {
        broker.sign(unrecognised, definition.keyId, definition.purpose, definition.domain, payload)
    }

    broker.signWithEnforcement(
        unrecognised,
        definition.keyId,
        definition.purpose,
        definition.domain,
        payload,
        KeyBrokerEnforcement(workloadAuthorisation = false),
    )
    println("PROOF identical unauthorised request signed with only workload authorisation disabled")

    assertBrokerRefusal(KeyBrokerRefusalReason.WRONG_IDENTITY) {
        broker.sign(unrecognised, definition.keyId, definition.purpose, definition.domain, payload)
    }
    println("PROOF restored workload authorisation refused the identical request")
}

private fun testNamedBrokerRefusalReasons() {
    val catalogue = KeyCatalogue.load(moduleRoot.resolve("catalogue.json"))
    val policy = CanonicalWorkloadPolicy.load()
    val now = Instant.parse("2026-08-13T12:00:00Z")
    val broker = TypedKeyBroker("refusal-reason-run", catalogue, clock = { now })
    val issuer = broker.provisionStaticCatalogue()
    val definition = requireNotNull(catalogue.static("supply-chain-tool-signer"))
    val identity = policy.expectedIdentity(definition)
    val valid = issuer.issue(identity)
    val payload = "named-broker-refusal".toByteArray()
    val foreignBroker = TypedKeyBroker("foreign-run", catalogue, clock = { now })
    val foreignIssuer = foreignBroker.provisionStaticCatalogue()

    fun unchecked(
        uriSans: List<String>? = listOf(identity),
        notBefore: Instant = now.minus(Duration.ofMinutes(1)),
        notAfter: Instant = now.plus(Duration.ofHours(1)),
        ca: Boolean = false,
        digitalSignature: Boolean = true,
    ): WorkloadSvid = issuer.issueUnchecked(
        WorkloadSvidLeafProfile(uriSans, notBefore, notAfter, ca, digitalSignature),
    )

    val expired = unchecked(
        notBefore = now.minus(Duration.ofHours(23)),
        notAfter = now.minus(Duration.ofMinutes(1)),
    )
    val notYetValid = unchecked(
        notBefore = now.plus(Duration.ofMinutes(1)),
        notAfter = now.plus(Duration.ofHours(1)),
    )
    val missingUriSan = unchecked(uriSans = null)
    val multipleUriSans = unchecked(uriSans = listOf(identity, "${policy.trustPrefix}second-uri"))
    val caLeaf = unchecked(ca = true)
    val excessiveLifetime = unchecked(
        notBefore = now.minus(Duration.ofMinutes(1)),
        notAfter = now.plus(Duration.ofHours(24)),
    )
    val missingDigitalSignature = unchecked(digitalSignature = false)
    val validLeafDer = valid.certificateChainDer().single()
    val reversedChain = WorkloadSvid(listOf(issuer.trustRootDer(), validLeafDer))
    val selfSigned = WorkloadSvid(listOf(issuer.trustRootDer()))

    fun parsed(svid: WorkloadSvid): X509Certificate = CertificateFactory.getInstance("X.509")
        .generateCertificate(svid.certificateChainDer().first().inputStream()) as X509Certificate

    checkThat(parsed(expired).notAfter.toInstant().isBefore(now), "real parser observes expired credential")
    checkThat(parsed(notYetValid).notBefore.toInstant().isAfter(now), "real parser observes not-yet-valid credential")
    checkThat(parsed(missingUriSan).subjectAlternativeNames.orEmpty().none { it[0] == 6 }, "real parser observes missing URI SAN")
    checkThat(parsed(multipleUriSans).subjectAlternativeNames.count { it[0] == 6 } == 2, "real parser observes two URI SANs")
    checkThat(parsed(caLeaf).basicConstraints >= 0, "real parser observes CA leaf")
    checkThat(
        Duration.between(parsed(excessiveLifetime).notBefore.toInstant(), parsed(excessiveLifetime).notAfter.toInstant()) >
            Duration.ofHours(24),
        "real parser observes excessive credential lifetime",
    )
    checkThat(parsed(missingDigitalSignature).keyUsage?.getOrNull(0) != true, "real parser observes missing digital-signature usage")
    checkThat(parsed(reversedChain).basicConstraints >= 0, "real parser observes root-first chain")
    checkThat(parsed(selfSigned).subjectX500Principal == parsed(selfSigned).issuerX500Principal, "real parser observes self-signed credential")
    checkThat(
        !foreignIssuer.trustRootDer().contentEquals(issuer.trustRootDer()),
        "foreign trust root differs at parsed DER boundary",
    )

    val hmac = requireNotNull(catalogue.static("pid-provider-abca-mac"))
    val hmacSvid = issuer.issue(policy.expectedIdentity(hmac))
    val evidencePattern = requireNotNull(catalogue.pattern("syn-evidence-object-refusal"))
    val evidenceSvid = issuer.issue("spiffe://bg-open-wallet.test/ops-evidence")
    val custodyPlaintext = "broker-refusal-custody".toByteArray()
    val custodyDigest = MessageDigest.getInstance("SHA-256").digest(custodyPlaintext).joinToString("") {
        "%02x".format(it.toInt() and 0xff)
    }
    val custodyAad = "custody-aad".toByteArray()
    fun custodyKey(suffix: String): String = "syn-evidence-object-$suffix"
    fun wrapCustody(keyId: String, expectedDigest: String = custodyDigest, maximum: Long = 1024): OpaqueWrappedObject =
        broker.wrap(
            evidenceSvid,
            keyId,
            evidencePattern.purpose,
            "evidence",
            custodyAad,
            ByteArrayInputStream(custodyPlaintext),
            expectedDigest,
            maximum,
        )
    val reusedCustody = wrapCustody(custodyKey("named-reuse"))
    val authenticatedCustody = wrapCustody(custodyKey("named-authentication"))
    val malformedCustody = OpaqueWrappedObject(
        reusedCustody.logicalKeyId,
        reusedCustody.keyVersionId,
        byteArrayOf(1),
        reusedCustody.ciphertext,
        reusedCustody.wrappingNonce,
        reusedCustody.wrappedDek,
    )
    data class RefusalCase(
        val cause: String,
        val expected: KeyBrokerRefusalReason,
        val operation: () -> Unit,
    )
    val cases = listOf(
        RefusalCase("unknown key", KeyBrokerRefusalReason.UNKNOWN_KEY) {
            broker.sign(valid, "unknown-key", definition.purpose, definition.domain, payload)
        },
        RefusalCase("empty certificate chain", KeyBrokerRefusalReason.EMPTY_CERTIFICATE_CHAIN) {
            broker.sign(WorkloadSvid(emptyList()), definition.keyId, definition.purpose, definition.domain, payload)
        },
        RefusalCase("malformed certificate", KeyBrokerRefusalReason.MALFORMED_CERTIFICATE) {
            broker.sign(WorkloadSvid(listOf(byteArrayOf(0x30, 0x00))), definition.keyId, definition.purpose, definition.domain, payload)
        },
        RefusalCase("reversed certificate chain", KeyBrokerRefusalReason.REVERSED_CERTIFICATE_CHAIN) {
            broker.sign(reversedChain, definition.keyId, definition.purpose, definition.domain, payload)
        },
        RefusalCase("self-signed certificate", KeyBrokerRefusalReason.SELF_SIGNED_CERTIFICATE) {
            broker.sign(selfSigned, definition.keyId, definition.purpose, definition.domain, payload)
        },
        RefusalCase("expired credential", KeyBrokerRefusalReason.EXPIRED_CREDENTIAL) {
            broker.sign(expired, definition.keyId, definition.purpose, definition.domain, payload)
        },
        RefusalCase("not-yet-valid credential", KeyBrokerRefusalReason.NOT_YET_VALID_CREDENTIAL) {
            broker.sign(notYetValid, definition.keyId, definition.purpose, definition.domain, payload)
        },
        RefusalCase("CA leaf credential", KeyBrokerRefusalReason.CA_LEAF_CREDENTIAL) {
            broker.sign(caLeaf, definition.keyId, definition.purpose, definition.domain, payload)
        },
        RefusalCase("excessive credential lifetime", KeyBrokerRefusalReason.EXCESSIVE_CREDENTIAL_LIFETIME) {
            broker.sign(excessiveLifetime, definition.keyId, definition.purpose, definition.domain, payload)
        },
        RefusalCase("missing digital-signature usage", KeyBrokerRefusalReason.MISSING_DIGITAL_SIGNATURE_USAGE) {
            broker.sign(missingDigitalSignature, definition.keyId, definition.purpose, definition.domain, payload)
        },
        RefusalCase("missing URI SAN", KeyBrokerRefusalReason.MISSING_URI_SAN) {
            broker.sign(missingUriSan, definition.keyId, definition.purpose, definition.domain, payload)
        },
        RefusalCase("multiple URI SANs", KeyBrokerRefusalReason.MULTIPLE_URI_SANS) {
            broker.sign(multipleUriSans, definition.keyId, definition.purpose, definition.domain, payload)
        },
        RefusalCase("non-SPIFFE URI SAN", KeyBrokerRefusalReason.INVALID_SPIFFE_ID) {
            broker.sign(unchecked(uriSans = listOf("https://bg-open-wallet.test/not-spiffe")), definition.keyId, definition.purpose, definition.domain, payload)
        },
        RefusalCase("foreign trust root", KeyBrokerRefusalReason.UNVERIFIABLE_CREDENTIAL) {
            broker.sign(foreignIssuer.issue(identity), definition.keyId, definition.purpose, definition.domain, payload)
        },
        RefusalCase("wrong workload identity", KeyBrokerRefusalReason.WRONG_IDENTITY) {
            broker.sign(issuer.issue("${identity}-near-miss"), definition.keyId, definition.purpose, definition.domain, payload)
        },
        RefusalCase("wrong domain", KeyBrokerRefusalReason.WRONG_DOMAIN) {
            broker.sign(valid, definition.keyId, definition.purpose, "wrong-domain", payload)
        },
        RefusalCase("wrong purpose", KeyBrokerRefusalReason.WRONG_PURPOSE) {
            broker.sign(valid, definition.keyId, "WRONG_PURPOSE", definition.domain, payload)
        },
        RefusalCase("wrong operation", KeyBrokerRefusalReason.WRONG_OPERATION) {
            broker.sign(hmacSvid, hmac.keyId, hmac.purpose, hmac.domain, payload)
        },
        RefusalCase("per-object key reuse", KeyBrokerRefusalReason.KEY_REUSE) {
            wrapCustody(reusedCustody.logicalKeyId)
        },
        RefusalCase("invalid plaintext size", KeyBrokerRefusalReason.INVALID_PLAINTEXT_SIZE) {
            wrapCustody(custodyKey("named-invalid-size"), maximum = 0)
        },
        RefusalCase("plaintext digest mismatch", KeyBrokerRefusalReason.PLAINTEXT_DIGEST_MISMATCH) {
            wrapCustody(custodyKey("named-digest-mismatch"), expectedDigest = "0".repeat(64))
        },
        RefusalCase("malformed wrapped key", KeyBrokerRefusalReason.MALFORMED_WRAPPED_KEY) {
            broker.unwrap(evidenceSvid, malformedCustody, evidencePattern.purpose, "evidence", custodyAad, 1024)
        },
        RefusalCase("authenticated data mismatch", KeyBrokerRefusalReason.AUTHENTICATION_FAILED) {
            broker.unwrap(
                evidenceSvid,
                authenticatedCustody,
                evidencePattern.purpose,
                "evidence",
                "wrong-aad".toByteArray(),
                1024,
            )
        },
    )
    checkThat(cases.map { it.cause }.toSet().size == cases.size, "refusal causes are unique")
    checkThat(cases.map { it.expected }.toSet().size == cases.size, "two refusal causes never share a typed reason")
    cases.forEach { refusal -> assertBrokerRefusal(refusal.expected, refusal.operation) }

    val witnessOperator = requireNotNull(catalogue.static("witness-release-operator"))
    val witnessAudit = requireNotNull(catalogue.static("witness-audit"))
    val recognisedWitness = issuer.issue(policy.expectedIdentity(witnessOperator))
    assertBrokerRefusal(KeyBrokerRefusalReason.WRONG_IDENTITY) {
        broker.sign(
            recognisedWitness,
            witnessAudit.keyId,
            witnessAudit.purpose,
            witnessAudit.domain,
            payload,
        )
    }
    assertBrokerRefusal(KeyBrokerRefusalReason.WRONG_DOMAIN) {
        broker.sign(
            recognisedWitness,
            witnessOperator.keyId,
            witnessOperator.purpose,
            witnessAudit.domain,
            payload,
        )
    }

    val revocableApprover = TestOperatorApprover()
    val revocableBroker = TypedKeyBroker(
        "non-current-run",
        catalogue,
        clock = { now },
        operatorApprovalKeys = revocableApprover.publicKeys,
    )
    val revocableIssuer = revocableBroker.provisionStaticCatalogue()
    val revocableSvid = revocableIssuer.issue(policy.expectedIdentity(definition))
    val revocableVersion = revocableBroker.signingPublicKeys(definition.keyId).keys.single()
    val approvals = revocableApprover.makerChecker(
        action = "REVOKE",
        domain = definition.domain,
        keyId = definition.keyId,
        runId = "non-current-run",
        keyVersionId = revocableVersion,
        now = now,
        makerSubject = "maker-1",
        checkerSubject = "checker-1",
    )
    checkThat(revocableBroker.revoke(revocableSvid, definition.keyId, definition.domain, approvals), "key becomes non-current")
    assertBrokerRefusal(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS) {
        revocableBroker.sign(revocableSvid, definition.keyId, definition.purpose, definition.domain, payload)
    }
    val agreementNow = arrayOf(now)
    val agreementBroker = TypedKeyBroker("agreement-expiry-run", catalogue, clock = { agreementNow[0] })
    val agreementSvid = agreementBroker.provisionStaticCatalogue().issue("spiffe://bg-open-wallet.test/svc-verifier")
    val agreementKey = "syn-verifier-response-ecdh-named_expiry"
    val agreementPurpose = "OPENID4VP_RESPONSE_DECRYPTION"
    agreementBroker.agreementPublic(agreementSvid, agreementKey, agreementPurpose, "verifier-response",
        "bgow-expiry".toByteArray(), setOf("A128GCM"))
    agreementNow[0] = now.plus(Duration.ofMinutes(16))
    assertBrokerRefusal(KeyBrokerRefusalReason.AGREEMENT_EXPIRED) {
        agreementBroker.decryptAgreement(agreementSvid, agreementKey, agreementPurpose, "verifier-response",
            "expired.lease.request".toByteArray())
    }
    // Reasons only a token-backed broker or the temporal state can produce are
    // asserted in these task-owned tests; each file must hold its exact assertion.
    val provenElsewhere = mapOf(
        "LiveTokenBrokerSmoke.kt" to setOf(KeyBrokerRefusalReason.ROTATION_NOT_DUE,
            KeyBrokerRefusalReason.ROTATION_REQUIRED, KeyBrokerRefusalReason.MISSING_DISTINCT_APPROVAL,
            KeyBrokerRefusalReason.DECRYPT_OVERLAP_EXPIRED, KeyBrokerRefusalReason.NONCE_REUSE,
            KeyBrokerRefusalReason.UNPROVEN_VERIFICATION_HORIZON),
        "LiveRemoteClientSmoke.kt" to setOf(KeyBrokerRefusalReason.INVALID_AGREEMENT,
            KeyBrokerRefusalReason.CIPHERTEXT_ALREADY_BOUND),
        "TemporalContractTest.kt" to setOf(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON,
            KeyBrokerRefusalReason.TEMPORAL_REPLAY, KeyBrokerRefusalReason.MISSED_EXACT_TIME,
            KeyBrokerRefusalReason.INVALID_REFERENCE, KeyBrokerRefusalReason.REFERENCE_HORIZON_ACTIVE,
            KeyBrokerRefusalReason.UNAUTHENTICATED_TIME, KeyBrokerRefusalReason.INVALID_GENESIS_OBJECT),
    )
    provenElsewhere.forEach { (file, reasons) ->
        val source = Files.readString(moduleRoot.resolve("src/test/kotlin/bg/openwallet/infra/keys/$file"))
        reasons.forEach { reason ->
            checkThat(Regex("(refuse[sd]?\\(|reason == )KeyBrokerRefusalReason\\.${reason.name}\\b").containsMatchIn(source),
                "$file asserts ${reason.name}")
        }
    }
    checkThat(
        cases.map { it.expected }.toSet() + KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS +
            KeyBrokerRefusalReason.AGREEMENT_EXPIRED + provenElsewhere.values.flatten() ==
            KeyBrokerRefusalReason.entries.toSet(),
        "every broker refusal reason has an exact assertion",
    )
    println("PROOF every broker refusal cause produced its own typed reason")
}

private fun testCanonicalWorkloadIdentityPolicyAndAllConsumers() {
    val catalogue = KeyCatalogue.load(moduleRoot.resolve("catalogue.json"))
    val policy = CanonicalWorkloadPolicy.load()
    checkThat(policy.protectedReleaseIdentities.none { it in policy.exactKeyIdentities.values }, "release retrieval identity is not silently assigned a key")
    val broker = TypedKeyBroker("catalogue-policy-run", catalogue)
    val issuer = broker.provisionStaticCatalogue()
    val payload = "catalogue-workload-policy".toByteArray()
    catalogue.staticKeys.forEach { definition ->
        if (broker.status(definition.keyId) == null) return@forEach
        val svid = issuer.issue(policy.expectedIdentity(definition))
        when (definition.keyClass) {
            KeyClass.HMAC_SHA256 -> broker.mac(svid, definition.keyId, definition.purpose, definition.domain, payload)
            KeyClass.SYNTHETIC_CA_P256, KeyClass.ONLINE_SIGNER_P256, KeyClass.ONLINE_C2SP_COSIGNER_ED25519 ->
                broker.sign(svid, definition.keyId, definition.purpose, definition.domain, payload)
            else -> Unit
        }
    }
    println("PROOF every existing static broker consumer class signed or MACed with its independently derived SVID")
}

private fun testWorkloadBoundaryDefensiveCopies() {
    val catalogue = KeyCatalogue.load(moduleRoot.resolve("catalogue.json"))
    val policy = CanonicalWorkloadPolicy.load()
    val broker = TypedKeyBroker("copy-boundary-run", catalogue)
    val issuer = broker.provisionStaticCatalogue()
    val definition = requireNotNull(catalogue.static("supply-chain-tool-signer"))
    val issued = issuer.issue(policy.expectedIdentity(definition))
    val sourceLeaf = issued.certificateChainDer().single()
    val svid = WorkloadSvid(listOf(sourceLeaf))
    sourceLeaf.fill(0)
    val escapedChain = svid.certificateChainDer()
    escapedChain.single().fill(0)
    val root = issuer.trustRootDer().clone()
    issuer.trustRootDer().fill(0)
    checkThat(issuer.trustRootDer().contentEquals(root), "trust-root output is copied")

    val payload = "defensive-copy".toByteArray()
    val signature = broker.sign(svid, definition.keyId, definition.purpose, definition.domain, payload)
    val signatureSnapshot = signature.signature.clone()
    val spkiSnapshot = signature.publicKeySpki.clone()
    signature.signature.fill(0)
    signature.publicKeySpki.fill(0)
    checkThat(signature.signature.contentEquals(signatureSnapshot), "signature output is copied")
    checkThat(signature.publicKeySpki.contentEquals(spkiSnapshot), "SPKI output is copied")
}

private fun testTransportRootAndDigests() {
    val runStart = Instant.parse("2026-09-01T00:00:00Z")
    val teardown = runStart.plus(Duration.ofDays(30))
    val custody = TransportRootCustody(runStart, teardown)
    val rootDer = custody.root.certificateDer()
    val root = CertificateFactory.getInstance("X.509").generateCertificate(rootDer.inputStream()) as X509Certificate
    checkThat(Digests.sha256(rootDer) == custody.root.derSha256, "root DER digest")
    checkThat(Digests.sha256(root.publicKey.encoded) == custody.root.spkiSha256, "root SPKI digest")
    checkThat(root.basicConstraints == 0, "root path length zero")
    checkThat(root.notBefore.toInstant() == runStart && root.notAfter.toInstant() == teardown.plus(Duration.ofDays(31)), "root validity")
    val edgeProjection = custody.issueExactEdge()
    val edge = CertificateFactory.getInstance("X.509")
        .generateCertificate(edgeProjection.certificateDer().inputStream()) as X509Certificate
    edge.verify(root.publicKey)
    checkThat(edge.subjectAlternativeNames.any { it[0] == 2 && it[1] == "wallet.bg-open-wallet.test" }, "edge exact SAN")
    checkThat(edge.publicKey.encoded.contentEquals(edgeProjection.publicKeySpki()), "certificate retains exact edge SPKI")
    val transcriptHash = MessageDigest.getInstance("SHA-256").digest("component handshake transcript".toByteArray())
    val certificateVerifyInput = ByteArray(64) { 0x20 } +
        "TLS 1.3, server CertificateVerify".toByteArray(Charsets.US_ASCII) + byteArrayOf(0) + transcriptHash
    val certificateVerify = edgeProjection.signTls13CertificateVerify(transcriptHash)
    checkThat(certificateVerify.scheme == "ecdsa_secp256r1_sha256", "exact TLS 1.3 signature scheme")
    val verifier = Signature.getInstance("SHA256withECDSA")
    verifier.initVerify(edge.publicKey)
    verifier.update(certificateVerifyInput)
    checkThat(verifier.verify(certificateVerify.signature()), "certified edge key performs CertificateVerify")
    expectFailure("non-SHA-256 CertificateVerify transcript") {
        edgeProjection.signTls13CertificateVerify(ByteArray(31))
    }
    val publicReturnTypes = EdgeCertificateCustody::class.java.methods.map { it.returnType.name }
    checkThat(publicReturnTypes.none { it.contains("PrivateKey") || it.contains("KeyPair") }, "edge private key has no return path")
    checkThat(custody.sealed(), "root sealed after edge issuance")
    expectFailure("second edge issuance") { custody.issueExactEdge() }
}

private fun testTransportRootConcurrencyOneHundredRuns() {
    var multipleSuccesses = 0
    var multipleRootSignatures = 0
    repeat(100) { iteration ->
        val entered = CountDownLatch(2)
        val release = CountDownLatch(1)
        val signatures = AtomicInteger()
        val runStart = Instant.parse("2026-09-01T00:00:00Z").plusSeconds(iteration.toLong())
        val custody = TransportRootCustody(
            runStart,
            runStart.plus(Duration.ofDays(30)),
            issuanceRendezvous = RootIssuanceRendezvous {
                entered.countDown()
                release.await()
            },
            rootSignatureObserver = RootSignatureObserver { signatures.incrementAndGet() },
        )
        val executor = Executors.newFixedThreadPool(2)
        try {
            val results = listOf(
                executor.submit<Boolean> { runCatching { custody.issueExactEdge() }.isSuccess },
                executor.submit<Boolean> { runCatching { custody.issueExactEdge() }.isSuccess },
            )
            entered.await()
            release.countDown()
            if (results.count { it.get() } != 1) multipleSuccesses++
            if (signatures.get() != 1) multipleRootSignatures++
        } finally {
            executor.shutdownNow()
        }
    }
    checkThat(multipleSuccesses == 0, "concurrent edge issuance success violations: $multipleSuccesses/100")
    checkThat(multipleRootSignatures == 0, "concurrent root signature violations: $multipleRootSignatures/100")
}

private fun testBootstrapConcurrencyOneHundredRuns() {
    var multipleSuccesses = 0
    var endpointSurvivals = 0
    var replaySuccesses = 0
    repeat(100) { iteration ->
        val credential = "bootstrap-$iteration".toByteArray()
        val scope = BootstrapScope("run-$iteration", "onboarding-synthetic-v1", "spire-server")
        val authority = OneUseBootstrapAuthority(credential, scope)
        val entered = CountDownLatch(2)
        val release = CountDownLatch(1)
        val rendezvous = RaceRendezvous {
            entered.countDown()
            release.await()
        }
        val executor = Executors.newFixedThreadPool(2)
        try {
            val results = listOf(
                executor.submit<Boolean> { authority.consumeFirstSvid(credential, scope, rendezvous) },
                executor.submit<Boolean> { authority.consumeFirstSvid(credential, scope, rendezvous) },
            )
            entered.await()
            release.countDown()
            if (results.count { it.get() } != 1) multipleSuccesses++
            if (authority.endpointEnabled()) endpointSurvivals++
            if (authority.consumeFirstSvid(credential, scope)) replaySuccesses++
        } finally {
            executor.shutdownNow()
        }
    }
    checkThat(multipleSuccesses == 0, "bootstrap multiple-success mutant kill rate: $multipleSuccesses/100")
    checkThat(endpointSurvivals == 0, "bootstrap endpoint-survival mutant kill rate: $endpointSurvivals/100")
    checkThat(replaySuccesses == 0, "bootstrap replay mutant kill rate: $replaySuccesses/100")
}

// The complete SYNTHETIC_FULL_V1 catalogue addition set, written here as an
// independent expectation. It is not read from the delta it checks.
private data class SelectedKeyRow(
    val keyId: String,
    val purpose: String,
    val serviceOwner: String,
    val namespace: String,
)

private val fullCatalogueAdditions = listOf(
    SelectedKeyRow(
        "browser-intermediary-request-signer",
        "BROWSER_INTERMEDIARY_REMOTE_JAR_REQUEST_SIGNING",
        "SVC-RPREG",
        "browser-intermediary-request",
    ),
    SelectedKeyRow("membership-credential-signer", "DEMO_MEMBERSHIP_SD_JWT_VC_SIGNING", "SVC-ATTEST", "membership-issuer"),
    SelectedKeyRow(
        "membership-rp-a-request-signer",
        "MEMBERSHIP_RP_A_REMOTE_JAR_REQUEST_SIGNING",
        "SVC-VERIFIER",
        "membership-rp-a-request",
    ),
    SelectedKeyRow(
        "membership-rp-b-request-signer",
        "MEMBERSHIP_RP_B_REMOTE_JAR_REQUEST_SIGNING",
        "SVC-VERIFIER",
        "membership-rp-b-request",
    ),
    SelectedKeyRow("membership-status-signer", "DEMO_MEMBERSHIP_STATUS_LIST_SIGNING", "SVC-STATUS", "membership-status"),
    SelectedKeyRow(
        "payment-rp-request-signer",
        "TS12_PAYMENT_RP_REMOTE_JAR_REQUEST_SIGNING",
        "ADP-SCA",
        "payment-rp-request",
    ),
    SelectedKeyRow("provider-status-signer", "PROVIDER_LIFECYCLE_STATUS_LIST_SIGNING", "SVC-STATUS", "provider-status"),
)

// Independent actor expectation: the four FULL online RP request-object/JAR
// signing leaves, each bound to exactly one registered actor and RP record.
private val fullOnlineActorLeaves = listOf(
    Triple("RP-SYN-BROWSER-INTERMEDIARY", "rp-syn-browser-intermediary", "browser-intermediary-request-signer"),
    Triple("RP-SYN-DEMO-MEMBERSHIP-A", "rp-syn-demo-membership-a", "membership-rp-a-request-signer"),
    Triple("RP-SYN-DEMO-MEMBERSHIP-B", "rp-syn-demo-membership-b", "membership-rp-b-request-signer"),
    Triple("RP-SYN-TS12-PAYMENT", "rp-syn-ts12-payment", "payment-rp-request-signer"),
)

private val fullIssuerPublications = listOf(
    "ISS-SYN-DEMO-MEMBERSHIP" to "membership-credential-signer",
    "ISS-SYN-DEMO-MEMBERSHIP-STATUS" to "membership-status-signer",
    "ISS-SYN-PROVIDER-STATUS" to "provider-status-signer",
)

private fun e2eCatalogue(): KeyCatalogue = KeyCatalogue.load(moduleRoot.resolve("catalogue.json"))

private fun fullCatalogue(root: Path = moduleRoot): KeyCatalogue =
    KeyCatalogue.load(root.resolve("catalogue.json"), KeySelection.SYNTHETIC_FULL_V1)

private fun fullCatalogueFixture(name: String): Path {
    val root = moduleRoot.resolve("build/full-catalogue-fixtures/$name")
    Files.createDirectories(root)
    listOf("catalogue.json", "catalogue-full-v1.json").forEach { file ->
        Files.copy(moduleRoot.resolve(file), root.resolve(file), StandardCopyOption.REPLACE_EXISTING)
    }
    return root
}

private fun JsonObject.rowsOf(name: String): JsonArray = members.getValue(name).arrayValue()

private fun expectSelectedRefusal(
    name: String,
    expected: SelectedCatalogueRefusal,
    mutate: (JsonObject, JsonObject) -> Unit,
) {
    val root = fullCatalogueFixture(name)
    val parent = StrictJson.parse(Files.readAllBytes(root.resolve("catalogue.json"))).objectValue()
    val delta = StrictJson.parse(Files.readAllBytes(root.resolve("catalogue-full-v1.json"))).objectValue()
    mutate(parent, delta)
    Files.write(root.resolve("catalogue.json"), CanonicalJson.bytes(parent))
    Files.write(root.resolve("catalogue-full-v1.json"), CanonicalJson.bytes(delta))
    val observed = try {
        fullCatalogue(root)
        null
    } catch (refused: SelectedCatalogueRefused) {
        refused.reason
    }
    checkThat(observed == expected, "$name produced $observed, expected $expected")
    println("PROOF selected-catalogue refusal: $name -> $expected")
}

private fun keyRow(keyId: String, purpose: String, owner: String, domain: String): JsonObject = JsonObject(
    linkedMapOf(
        "key_id" to JsonString(keyId),
        "purpose" to JsonString(purpose),
        "key_class" to JsonString("online_signer_p256"),
        "service_owner" to JsonString(owner),
        "domain" to JsonString(domain),
    ),
)

private fun testSelectedFullCatalogue() {
    val e2e = e2eCatalogue()
    val full = fullCatalogue()
    checkThat(e2e.selection == KeySelection.SYNTHETIC_E2E_V1 && full.selection == KeySelection.SYNTHETIC_FULL_V1, "selections")

    // The parent selection is inherited row for row, and the nine roots are unchanged.
    checkThat(e2e.staticKeys.size == 45 && e2e.patternKeys.size == 29, "inherited E2E catalogue cardinality")
    checkThat(full.parentStaticKeys == e2e.staticKeys, "FULL inherits every parent static row unchanged")
    checkThat(full.patternKeys == e2e.patternKeys, "FULL inherits the pattern catalogue unchanged")
    val e2eRoots = e2e.staticKeys.filter { it.keyClass == KeyClass.SYNTHETIC_CA_P256 }
    val fullRoots = full.staticKeys.filter { it.keyClass == KeyClass.SYNTHETIC_CA_P256 }
    checkThat(e2eRoots.size == 9 && fullRoots == e2eRoots, "FULL adds no trust root and preserves the nine E2E roots")
    checkThat(full.publishedTrustRootAdditions.isEmpty(), "FULL publishes no additional trust root")
    checkThat(e2e.negativeOracles.size == 33 && full.negativeOracles.take(33) == e2e.negativeOracles, "E2E negative oracles preserved")

    // The complete selected addition set, compared against the independent expectation.
    val observed = full.selectedStaticKeyAdditions.map {
        SelectedKeyRow(it.keyId, it.purpose, it.serviceOwner, it.domain)
    }
    checkThat(observed == fullCatalogueAdditions, "FULL catalogue additions: $observed")
    checkThat(full.staticKeys.size == 45 + fullCatalogueAdditions.size, "FULL static cardinality")
    checkThat(
        full.selectedStaticKeyAdditions.all { it.keyClass == KeyClass.ONLINE_SIGNER_P256 },
        "every FULL addition is an online signer, not a root",
    )
    checkThat(
        full.selectedStaticKeyAdditions.map { it.domain }.none { it in e2e.staticKeys.map { row -> row.domain } },
        "every FULL addition is namespace separated from the parent catalogue",
    )
    checkThat(
        full.artefactBindings.size == 1 + fullCatalogueAdditions.size &&
            full.artefactBindings.first() == e2e.supplyChainBinding &&
            full.artefactBindings.drop(1).map { it.keyId }.sorted() == fullCatalogueAdditions.map { it.keyId }.sorted(),
        "FULL artefact-binding allowlist covers exactly the added keys",
    )
    checkThat(e2e.artefactBindings == listOf(e2e.supplyChainBinding), "E2E artefact-binding allowlist unchanged")

    // The accepted handoff is provisioned from the catalogue: no consumer generates a key on demand.
    val broker = TypedKeyBroker("full-selected-run", full)
    val issuer = broker.provisionStaticCatalogue()
    val policy = CanonicalWorkloadPolicy.load()
    full.selectedStaticKeyAdditions.forEach { definition ->
        val svid = issuer.issue(policy.expectedIdentity(definition))
        val payload = "full-selected-${definition.keyId}".toByteArray()
        val signed = broker.sign(svid, definition.keyId, definition.purpose, definition.domain, payload)
        val verifier = Signature.getInstance("SHA256withECDSA")
        verifier.initVerify(KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(signed.publicKeySpki)))
        verifier.update(payload)
        checkThat(verifier.verify(signed.signature), "FULL ${definition.keyId} signs through the typed broker")
        assertBrokerRefusal(KeyBrokerRefusalReason.WRONG_PURPOSE) {
            broker.sign(svid, definition.keyId, "WRONG_PURPOSE", definition.domain, payload)
        }
        assertBrokerRefusal(KeyBrokerRefusalReason.WRONG_DOMAIN) {
            broker.sign(svid, definition.keyId, definition.purpose, "wrong-namespace", payload)
        }
    }
    checkThat(
        KeyCatalogue.load(moduleRoot.resolve("catalogue.json")).static("membership-credential-signer") == null,
        "the E2E selection never resolves a FULL key",
    )
    println("PROOF selected FULL catalogue: 45 inherited + ${fullCatalogueAdditions.size} implementation-lock rows, nine roots unchanged")
}

private fun testSelectedFullActorLeaves() {
    val full = fullCatalogue()
    val observed = full.onlineActorLeaves.map { Triple(it.actorId, it.rpId, it.keyId) }
    checkThat(observed == fullOnlineActorLeaves, "four distinct FULL online actor leaves: $observed")
    checkThat(
        full.issuerPublications.map { it.actorId to it.keyId } == fullIssuerPublications,
        "FULL issuer and status publications",
    )
    val leafKeys = full.onlineActorLeaves.map { it.keyId }
    checkThat(leafKeys.none { it == "verifier-request-signer" }, "no FULL actor reuses the E2E verifier request signer")
    val purposes = full.onlineActorLeaves.map { leaf ->
        requireNotNull(full.static(leaf.keyId)).purpose
    }
    checkThat(purposes.toSet().size == 4, "four distinct actor purposes")
    val namespaces = full.onlineActorLeaves.map { leaf -> requireNotNull(full.static(leaf.keyId)).domain }
    checkThat(namespaces.toSet().size == 4, "four distinct actor namespaces")
    checkThat(
        full.onlineActorLeaves.all {
            it.trustDomainId == "RP_ACCESS" &&
                it.issuerRootLogicalKeyId == "rp-access-ca" &&
                it.chainKind == PublicationChainKind.X509_UNDER_PUBLISHED_ROOT &&
                it.publicationPurpose == "VERIFY_REMOTE_JAR_ACCESS_CERTIFICATE"
        },
        "every FULL actor leaf chains to the already published RP access root",
    )
    checkThat(
        full.issuerPublications.all {
            it.chainKind == PublicationChainKind.SIGNED_TRUST_PROJECTION_KEY_HISTORY && it.issuerRootLogicalKeyId == "NONE"
        },
        "the accepted membership issuer chain requires no additional trust anchor",
    )
    checkThat(full.onlineActorLeaf("RP-SYN-DEMO-MEMBERSHIP-A")?.keyId == "membership-rp-a-request-signer", "actor lookup")
    checkThat(full.onlineActorLeaf("RP-SYN-UNKNOWN") == null, "unknown actor resolves no leaf")
    println("PROOF four actor-separated FULL JAR signing leaves, distinct from the E2E verifier-request-signer")
}

private fun testSelectedFullCatalogueRefusals() {
    expectSelectedRefusal("missing-actor-leaf", SelectedCatalogueRefusal.MISSING_ACTOR_LEAF) { _, delta ->
        delta.rowsOf("online_rp_actor_leaves").values.removeAt(0)
    }
    expectSelectedRefusal("extra-actor-leaf", SelectedCatalogueRefusal.EXTRA_ACTOR_LEAF) { _, delta ->
        delta.rowsOf("key_catalog_additions").values.add(
            keyRow("extra-rp-request-signer", "EXTRA_RP_REMOTE_JAR_REQUEST_SIGNING", "SVC-VERIFIER", "extra-rp-request"),
        )
        delta.rowsOf("online_rp_actor_leaves").values.add(
            JsonObject(
                linkedMapOf(
                    "actor_id" to JsonString("RP-SYN-EXTRA"),
                    "rp_id" to JsonString("rp-syn-extra"),
                    "key_id" to JsonString("extra-rp-request-signer"),
                    "dns_authority" to JsonString("membership.rp.bg-open-wallet.test"),
                    "trust_domain_id" to JsonString("RP_ACCESS"),
                    "issuer_root_logical_key_id" to JsonString("rp-access-ca"),
                    "publication_purpose" to JsonString("VERIFY_REMOTE_JAR_ACCESS_CERTIFICATE"),
                    "chain_kind" to JsonString("X509_UNDER_PUBLISHED_ROOT"),
                ),
            ),
        )
    }
    expectSelectedRefusal("cross-actor-key-reuse", SelectedCatalogueRefusal.CROSS_ACTOR_REUSE) { _, delta ->
        val rows = delta.rowsOf("online_rp_actor_leaves").values
        rows[1].objectValue().members["key_id"] = rows[0].objectValue().members.getValue("key_id")
    }
    expectSelectedRefusal("e2e-signer-on-full-actor", SelectedCatalogueRefusal.E2E_SIGNER_ON_FULL_ACTOR) { _, delta ->
        delta.rowsOf("online_rp_actor_leaves").values[0].objectValue().members["key_id"] =
            JsonString("verifier-request-signer")
    }
    expectSelectedRefusal("unpublished-root-reference", SelectedCatalogueRefusal.UNPUBLISHED_ROOT_REFERENCE) { _, delta ->
        delta.rowsOf("online_rp_actor_leaves").values[0].objectValue().members["issuer_root_logical_key_id"] =
            JsonString("membership-root-ca")
    }
    expectSelectedRefusal("added-trust-root-row", SelectedCatalogueRefusal.TRUST_ROOT_SET_EXTENDED) { _, delta ->
        val row = keyRow("membership-root-ca", "DEMO_MEMBERSHIP_SYNTHETIC_TRUST_ROOT", "SVC-ATTEST", "membership-root")
        row.members["key_class"] = JsonString("synthetic_ca_p256")
        delta.rowsOf("key_catalog_additions").values.add(row)
    }
    expectSelectedRefusal("declared-extra-published-root", SelectedCatalogueRefusal.TRUST_ROOT_SET_EXTENDED) { _, delta ->
        delta.rowsOf("published_trust_root_additions").values.add(JsonString("membership-root-ca"))
    }
    expectSelectedRefusal("cross-purpose-reuse", SelectedCatalogueRefusal.CROSS_PURPOSE_REUSE) { _, delta ->
        delta.rowsOf("key_catalog_additions").values[1].objectValue().members["purpose"] =
            JsonString("REMOTE_JAR_REQUEST_SIGNING")
    }
    expectSelectedRefusal("namespace-reuse", SelectedCatalogueRefusal.NAMESPACE_REUSE) { _, delta ->
        delta.rowsOf("key_catalog_additions").values[1].objectValue().members["domain"] = JsonString("pid-issuer")
    }
    expectSelectedRefusal("duplicate-logical-key-id", SelectedCatalogueRefusal.DUPLICATE_LOGICAL_KEY_ID) { _, delta ->
        delta.rowsOf("key_catalog_additions").values[1].objectValue().members["key_id"] =
            JsonString("verifier-request-signer")
    }
    expectSelectedRefusal("wrong-owner", SelectedCatalogueRefusal.UNKNOWN_OWNER_OR_CLASS) { _, delta ->
        delta.rowsOf("key_catalog_additions").values[1].objectValue().members["service_owner"] = JsonString("SVC-WP")
    }
    expectSelectedRefusal("unknown-bound-key", SelectedCatalogueRefusal.UNKNOWN_BOUND_KEY) { _, delta ->
        delta.rowsOf("artefact_binding_additions").values[0].objectValue().members["key_id"] =
            JsonString("absent-signer")
    }
    expectSelectedRefusal("duplicate-artefact-binding", SelectedCatalogueRefusal.DUPLICATE_ARTEFACT_BINDING) { _, delta ->
        delta.rowsOf("artefact_binding_additions").values[1].objectValue().members["artefact_id"] =
            delta.rowsOf("artefact_binding_additions").values[0].objectValue().members.getValue("artefact_id")
    }
    expectSelectedRefusal("wrong-delta-profile", SelectedCatalogueRefusal.WRONG_DELTA_PROFILE) { _, delta ->
        delta.members["profile_id"] = JsonString("onboarding-synthetic-v1")
    }
    expectSelectedRefusal("parent-row-removed", SelectedCatalogueRefusal.PARENT_ROW_MUTATED) { parent, _ ->
        parent.rowsOf("key_catalog").values.removeAt(0)
    }
    // Control: the unmutated fixture loads.
    val control = fullCatalogueFixture("unmutated-control")
    checkThat(fullCatalogue(control).staticKeys.size == 52, "unmutated FULL fixture loads")
    println("PROOF every selected-catalogue mutation produced its own typed refusal")
}

private fun refusalMessage(operation: () -> Unit): String? =
    runCatching(operation).exceptionOrNull()?.let { it.message ?: it.javaClass.simpleName }

/**
 * The running broker's explicit build/deployment selection (DEC-030, runtime_fallback PROHIBITED): it loads the
 * catalogue of exactly the selected profile, refuses a missing or unknown selection, never defaults to the parent,
 * and refuses any FULL row under an E2E selection or an extra/unbound FULL row under the FULL selection.
 */
private fun testSelectedProfileStart() {
    val missing = "missing broker configuration: BGOW_PROFILE_ID"
    val refused = "synthetic key provider refused outside the synthetic profile"
    // No default: a missing or blank selection is refused by the selection parser and by the broker's loader.
    listOf(null, "", " ").forEach { value ->
        checkThat(refusalMessage { KeySelection.fromProfileId(value) } == missing, "selection '$value' must be refused as missing")
        checkThat(refusalMessage { KeyCatalogue.loadSelected(moduleRoot, value) } == missing, "load without a selection '$value' must refuse")
    }
    listOf("production", "SYNTHETIC_FULL_V1", "SYNTHETIC_E2E_V1", "synthetic-full-v2", "Onboarding-Synthetic-V1",
        "onboarding-synthetic-v1 ", "synthetic-full-v1\n").forEach { value ->
        checkThat(refusalMessage { KeySelection.fromProfileId(value) } == refused, "selection '$value' must be refused as unknown")
        checkThat(refusalMessage { KeyCatalogue.loadSelected(moduleRoot, value) } == refused, "load with selection '$value' must refuse")
    }
    checkThat(KeySelection.fromProfileId("onboarding-synthetic-v1") == KeySelection.SYNTHETIC_E2E_V1, "E2E profile id selects E2E")
    checkThat(KeySelection.fromProfileId("synthetic-full-v1") == KeySelection.SYNTHETIC_FULL_V1, "FULL profile id selects FULL")

    val fullKeys = fullCatalogueAdditions.map { it.keyId }
    checkThat(KeyCatalogue.REQUIRED_FULL_KEY_ADDITIONS.sorted() == fullKeys.sorted(), "the broker's FULL key set is the independent expectation")

    // E2E: exactly the parent catalogue and no FULL row, and it never reads the FULL file.
    val e2e = KeyCatalogue.loadSelected(moduleRoot, "onboarding-synthetic-v1")
    checkThat(e2e.selection == KeySelection.SYNTHETIC_E2E_V1 && e2e.staticKeys.size == 45, "E2E loads the 45 parent keys")
    checkThat(e2e.negativeOracles.size == 33 && e2e.artefactBindings == listOf(e2e.supplyChainBinding), "E2E parent oracles and bindings")
    checkThat(fullKeys.all { e2e.static(it) == null }, "no FULL key resolves under E2E")
    checkThat(fullCatalogueAdditions.none { e2e.declaresDomain(it.namespace) }, "no FULL token domain is declared under E2E")
    checkThat(e2e.declaresDomain("supply-chain-tooling"), "a parent domain is declared under E2E")
    val parentOnly = moduleRoot.resolve("build/full-catalogue-fixtures/e2e-parent-only")
    Files.createDirectories(parentOnly)
    Files.deleteIfExists(parentOnly.resolve("catalogue-full-v1.json"))
    Files.copy(moduleRoot.resolve("catalogue.json"), parentOnly.resolve("catalogue.json"), StandardCopyOption.REPLACE_EXISTING)
    checkThat(KeyCatalogue.loadSelected(parentOnly, "onboarding-synthetic-v1").staticKeys == e2e.staticKeys,
        "an E2E start needs no FULL file")
    checkThat(refusalMessage { KeyCatalogue.loadSelected(parentOnly, "synthetic-full-v1") } != null,
        "a FULL start without the FULL additions is refused")

    // FULL: the parent plus the seven added keys, each alone in its own domain (one token per domain).
    val full = KeyCatalogue.loadSelected(moduleRoot, "synthetic-full-v1")
    checkThat(full.selection == KeySelection.SYNTHETIC_FULL_V1 && full.staticKeys.size == 52, "FULL loads 45 + 7 keys")
    checkThat(full.parentStaticKeys == e2e.staticKeys, "FULL inherits the parent rows unchanged")
    checkThat(full.selectedStaticKeyAdditions.map { it.keyId }.sorted() == fullKeys.sorted(), "FULL adds exactly the seven keys")
    fullCatalogueAdditions.forEach { row ->
        checkThat(full.declaresDomain(row.namespace), "FULL declares ${row.namespace}")
        checkThat(full.staticKeys.filter { it.domain == row.namespace }.map { it.keyId } == listOf(row.keyId),
            "${row.keyId} is alone in its own domain")
    }
    checkThat(full.artefactBindings.size == 8 && full.artefactBindings.drop(1).all { it.operation == "SIGN" }, "FULL bindings")

    // Any FULL row under an E2E selection is refused with its own typed reason.
    val e2eWithFullRow = fullCatalogueFixture("e2e-with-full-row")
    val parent = StrictJson.parse(Files.readAllBytes(e2eWithFullRow.resolve("catalogue.json"))).objectValue()
    parent.rowsOf("key_catalog").values.add(
        keyRow("membership-credential-signer", "DEMO_MEMBERSHIP_SD_JWT_VC_SIGNING", "SVC-ATTEST", "membership-issuer"),
    )
    Files.write(e2eWithFullRow.resolve("catalogue.json"), CanonicalJson.bytes(parent))
    val e2eReason = try {
        KeyCatalogue.load(e2eWithFullRow.resolve("catalogue.json"))
        null
    } catch (failure: SelectedCatalogueRefused) {
        failure.reason
    }
    checkThat(e2eReason == SelectedCatalogueRefusal.FULL_ROW_UNDER_E2E_SELECTION, "FULL row under E2E produced $e2eReason")

    // Under FULL: an absent key row, an extra key row and an extra, missing or non-SIGN binding are each refused.
    expectSelectedRefusal("absent-key-row", SelectedCatalogueRefusal.UNKNOWN_BOUND_KEY) { _, delta ->
        val rows = delta.rowsOf("key_catalog_additions").values
        rows.removeAt(rows.indexOfFirst { it.objectValue().members.getValue("key_id").stringValue() == "membership-credential-signer" })
    }
    expectSelectedRefusal("extra-key-row", SelectedCatalogueRefusal.EXTRA_SELECTED_KEY_ROW) { _, delta ->
        delta.rowsOf("key_catalog_additions").values.add(
            keyRow("extra-unbound-signer", "EXTRA_UNBOUND_SIGNING", "SVC-ATTEST", "extra-unbound"),
        )
    }
    expectSelectedRefusal("unknown-key-row-name", SelectedCatalogueRefusal.EXTRA_SELECTED_KEY_ROW) { _, delta ->
        // A renamed row keeps every other shape check (owner, class, purpose, namespace) satisfied.
        delta.rowsOf("key_catalog_additions").values[1].objectValue().members["key_id"] = JsonString("renamed-signer")
        delta.rowsOf("artefact_binding_additions").values.first { binding ->
            binding.objectValue().members.getValue("key_id").stringValue() == "membership-credential-signer"
        }.objectValue().members["key_id"] = JsonString("renamed-signer")
        delta.rowsOf("issuer_publications").values.first { publication ->
            publication.objectValue().members.getValue("key_id").stringValue() == "membership-credential-signer"
        }.objectValue().members["key_id"] = JsonString("renamed-signer")
    }
    expectSelectedRefusal("extra-artefact-binding", SelectedCatalogueRefusal.UNBOUND_OR_EXTRA_ARTEFACT_BINDING) { _, delta ->
        delta.rowsOf("artefact_binding_additions").values.add(
            JsonObject(
                linkedMapOf(
                    "artefact_id" to JsonString("EXTRA_ARTEFACT"),
                    "key_id" to JsonString("verifier-request-signer"),
                    "operation" to JsonString("SIGN"),
                ),
            ),
        )
    }
    expectSelectedRefusal("missing-artefact-binding", SelectedCatalogueRefusal.UNBOUND_OR_EXTRA_ARTEFACT_BINDING) { _, delta ->
        delta.rowsOf("artefact_binding_additions").values.removeAt(0)
    }
    expectSelectedRefusal("non-sign-artefact-binding", SelectedCatalogueRefusal.UNBOUND_OR_EXTRA_ARTEFACT_BINDING) { _, delta ->
        delta.rowsOf("artefact_binding_additions").values[0].objectValue().members["operation"] = JsonString("VERIFY")
    }

    // The run triple of either selection is a valid horizon; a mixed pair is not.
    val generated = Instant.parse("2030-01-01T00:00:00Z")
    fun horizon(profile: String, overlay: String) =
        RunHorizon(profile, overlay, "run-1", generated, generated.plusSeconds(60), generated.plusSeconds(60 + 25 * 3600))
    horizon("onboarding-synthetic-v1", "SYNTHETIC_E2E_V1").validate()
    horizon("synthetic-full-v1", "SYNTHETIC_FULL_V1").validate()
    checkThat(refusalMessage { horizon("onboarding-synthetic-v1", "SYNTHETIC_FULL_V1").validate() } != null, "mixed E2E/FULL horizon refused")
    checkThat(refusalMessage { horizon("synthetic-full-v1", "SYNTHETIC_E2E_V1").validate() } != null, "mixed FULL/E2E horizon refused")
    checkThat(refusalMessage { horizon("production", "SYNTHETIC_FULL_V1").validate() } != null, "unknown horizon profile refused")

    // The image entry point and the Dockerfile wire exactly this selection: no default, both catalogues shipped.
    val entry = Files.readString(moduleRoot.resolve("src/main/kotlin/bg/openwallet/infra/keys/BrokerMain.kt"))
    checkThat(
        "KeySelection.fromProfileId(" in entry && "KeyCatalogue.loadSelected(" in entry &&
            "declaresDomain(domain)" in entry && !entry.contains("KeyCatalogue.load("),
        "BrokerMain selects the catalogue through the explicit selection only",
    )
    val image = Files.readString(moduleRoot.resolve("Dockerfile"))
    checkThat(!Regex("(?m)^\\s*(ENV|ARG)\\s+BGOW_PROFILE_ID").containsMatchIn(image), "the image ships no default profile selection")
    checkThat("catalogue.json" in image && "catalogue-full-v1.json" in image, "the image ships both selectable catalogues")
    println("PROOF selected-profile start: explicit E2E/FULL selection, no default, FULL rows only under FULL")
}

private fun testJoseConcatKdfAppendixC() {
    // RFC 7518 Appendix C, Alice/Bob direct ECDH-ES A128GCM published vector.
    val z = java.util.HexFormat.of().parseHex(
        "9e56d91d817135d372834283bf84269cfb316ea3da806a48f6daa7798cfe90c4",
    )
    val otherInfo = SoftHsmToken.joseConcatOtherInfo(
        "A128GCM", "Alice".toByteArray(Charsets.US_ASCII), "Bob".toByteArray(Charsets.US_ASCII), 128,
    )
    val result = MessageDigest.getInstance("SHA-256")
        .digest(byteArrayOf(0, 0, 0, 1) + z + otherInfo).copyOf(16)
    checkThat(java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(result) ==
        "VqqN6vgjbSBcIijNcacQGg", "RFC 7518 Appendix C direct Concat KDF vector")
    checkThat(runCatching {
        SoftHsmToken.joseConcatOtherInfo("A128GCM", byteArrayOf(), byteArrayOf(), 256)
    }.isFailure, "direct agreement refuses an enc/CEK-length mismatch")
}

private val tests = linkedMapOf<String, () -> Unit>(
    "temporal-non-live-contract" to ::temporalNonLiveContractTest,
    "temporal-trusted-clock" to ::temporalTrustedClockTest,
    "temporal-genesis-and-catch-up" to ::temporalGenesisAndCatchUpTest,
    "temporal-exact-validity" to ::temporalExactValidityTest,
    "temporal-complete-recovery" to ::temporalCompleteRecoveryTest,
    "run-certificate-state" to ::temporalRunCertificateStateTest,
    "run-certificate-intent" to ::testRunCertificateIntent,
    "run-certificate-oracle" to ::testRunCertificateOracle,
    "condition-ledger" to ::testConditionLedgerAndDeferrals,
    "front-matter-folded-modified-files" to ::testFoldedModifiedFiles,
    "front-matter-current-yaml-differential" to ::testCurrentFrontMatterDifferentialCorpus,
    "front-matter-synthetic-yaml-differential" to ::testSyntheticFrontMatterDifferentialCorpus,
    "front-matter-double-quoted-escape" to {
        testReviewedScalarAgreement("double-quoted escape", "\"candidate/\\x6futput\"", "candidate/output")
    },
    "front-matter-inline-comment" to {
        testReviewedScalarAgreement("inline comment", "candidate/output # manager comment", "candidate/output")
    },
    "front-matter-null-scalar" to {
        testReviewedScalarDecline("null scalar", "null", "modified_files resolves to a string sequence")
    },
    "front-matter-special-floats" to ::testSpecialYamlFloatsDecline,
    "front-matter-reviewer-single-quoted-key" to {
        testYamlEquivalentKeyRefusal("reviewer single-quoted duplicate status key", "'status'")
    },
    "front-matter-double-quoted-key" to {
        testYamlEquivalentKeyRefusal("double-quoted duplicate status key", "\"status\"")
    },
    "front-matter-space-before-colon-key" to {
        testYamlEquivalentKeyRefusal("space-before-colon duplicate status key", "status ")
    },
    "front-matter-escaped-double-quoted-key" to {
        testYamlEquivalentKeyRefusal("escaped double-quoted duplicate status key", "\"\\x73tatus\"")
    },
    "provider-schema-four-step" to ::testProviderSchemaFourStepProofs,
    "provider-lock-materialization-placeholder" to ::testProviderLockMaterializationRejectsPlaceholders,
    "provider-lock-admission-placeholder" to ::testProviderLockAdmissionRejectsPlaceholders,
    "provider-lock-fixture-placeholder" to ::testProviderSchemaFixtureRejectsPlaceholders,
    "provider-lock-committed" to ::testCommittedOwnerLocksAreAdmitted,
    "provider-lock-admission-zero-coredns" to ::testProviderLockAdmissionRefusesZeroCoreDnsDigest,
    "provider-lock-materialization-zero-coredns" to ::testProviderLockMaterializationRefusesZeroCoreDnsDigest,
    "catalogue-broker" to ::testCatalogueAndTypedBroker,
    "envelope-decrypt-overlap-policy" to ::testEnvelopeDecryptOverlapPolicy,
    "record-lifetime-binding" to ::testRecordLifetimeBinding,
    "typed-mtls-broker" to { testBrokerRpc(moduleRoot) },
    "jose-ecdh-es-rfc7518-appendix-c" to ::testJoseConcatKdfAppendixC,
    "deployable-client-boundary" to { testDeployableClientBoundary(moduleRoot) },
    "deployable-boundary-guard-regression" to { testDeliveryBoundaryGuardRegression(moduleRoot) },
    "selected-full-catalogue" to ::testSelectedFullCatalogue,
    "selected-full-actor-leaves" to ::testSelectedFullActorLeaves,
    "selected-full-catalogue-refusals" to ::testSelectedFullCatalogueRefusals,
    "selected-profile-start" to ::testSelectedProfileStart,
    "per-object-aead-custody" to ::testPerObjectAeadCustody,
    "verified-workload-identity-four-step" to ::testVerifiedWorkloadIdentityFourStepAuthorisation,
    "named-broker-refusal-reasons" to ::testNamedBrokerRefusalReasons,
    "canonical-workload-policy-consumers" to ::testCanonicalWorkloadIdentityPolicyAndAllConsumers,
    "workload-boundary-defensive-copies" to ::testWorkloadBoundaryDefensiveCopies,
    "transport-root" to ::testTransportRootAndDigests,
    "transport-root-concurrency-100" to ::testTransportRootConcurrencyOneHundredRuns,
    "transport-root-pkcs11-edge" to ::testTransportRootCertifiesExternalEdgeSpki,
    "bootstrap-concurrency-100" to ::testBootstrapConcurrencyOneHundredRuns,
    "four-eyes-approvals-and-pins" to ::testDistinctFourEyesApprovalsAndCryptographicPins,
    "softhsm-low-s-ecdsa-normalization" to ::testSoftHsmTokenLowSEcdsaNormalization,
    "broker-rpc-preread-auth-and-limits" to { testBrokerRpcPreReadAuthAndWrappedLimits(moduleRoot) },
    "pkcs11-destroy-ordering-and-rpc-checked-exception" to { testPkcs11DestroyOrderingAndRpcCheckedException(moduleRoot) },
    "temporal-trust-final-requires-cutover" to ::temporalTrustFinalRequiresCutoverTest,
    "final-status-and-ordinary-time-inputs" to { testFinalStatusAndOrdinaryTimeInputs(e2eCatalogue()) },
    "temporal-close-fences-writers" to { testTemporalCloseFencesWriters(e2eCatalogue()) },
    "final-rpc-pre-read-and-limits" to { testFinalPreReadAndLimits(e2eCatalogue()) },
    "sealed-trust-successor-erasure" to { testTrustSuccessorErasure(e2eCatalogue()) },
    "final-token-volume-ownership" to { testFinalVolumeOwnership(e2eCatalogue()) },
    "final-signing-exact-second" to { testFinalSigningTime(e2eCatalogue()) },
    "final-artifact-validation" to { testFinalArtifactValidation(e2eCatalogue()) },
    "pid-published-head-and-static-signer-erasure" to { testPidPublishedHeadAndStaticErasure(e2eCatalogue()) },
    "final-time-anchor-interleaving" to ::testFinalTimeAnchorInterleaving,
    "final-rpc-capacity-and-defensive-copies" to { testFinalRpcCapacityAndDefensiveCopies(e2eCatalogue()) },
    "run-bootstrap-short-der-to-jose" to ::testRunBootstrapShortDerToJose,
    "rotate-envelope-approvals-not-burned-early" to { testRotateEnvelopeDoesNotBurnApprovalsBeforeDue(moduleRoot) },
    "round22-pid-crash-recovery" to { testRound22PidCrashRecovery(e2eCatalogue()) },
    "round22-final-status-per-index-layout" to ::testRound22FinalStatusPerIndexLayout,
    "round22-trusted-time-restart-and-forks" to { testRound22TrustedTimeRestartAndForks(e2eCatalogue()) },
    "round22-delayed-anchor-cutover-and-early-shutdown" to { testRound22DelayedAnchorCutoverAndEarlyShutdown(e2eCatalogue()) },
    "round22-trust-genesis-cutover-pinning-schema-expiry" to { testRound22TrustGenesisCutoverPinningSchemaAndExpiry(e2eCatalogue()) },
    "round22-genesis-and-cert-revoke-under-monitor" to { testRound22GenesisAndCertRevokeUnderMonitor(e2eCatalogue()) },
    "round23-final-list-decoy-layout" to ::testRound23FinalListDecoyLayout,
    "round23-trusted-time-expired-head-recovery" to { testRound23TrustedTimeExpiredHeadRecovery(e2eCatalogue()) },
    "round23-spire-ca-signing-horizon-gate" to { testRound23SpireCaSigningHorizonGate(e2eCatalogue()) },
    "round23-trust-successor-validity-and-bootstrap-catalogue" to ::testRound23TrustSuccessorValidityAndBootstrapCatalogue,
    "round23-per-record-aead-restart-persistence" to { testRound23PerRecordAeadRestartPersistence(e2eCatalogue()) },
    "round23-clock-checks-before-irreversible-work" to { testRound23ClockChecksBeforeIrreversibleWork(e2eCatalogue()) },
    "round23-cutover-missed-teardown-reaper-and-state-size-bound" to { testRound23CutoverMissedTeardownReaperAndStateSizeBound(e2eCatalogue()) },
    "round24-bootstrap-roots-catalogue-and-successor-horizon" to ::testRound24BootstrapRootsCatalogueAndSuccessorHorizon,
    "round24-wrap-rechecks-horizon-before-token-encryption" to { testRound24WrapReChecksHorizonBeforeTokenEncryption(e2eCatalogue()) },
    "round25-cloudhsm-eddsa-mechanism-resolution" to ::testRound25CloudHsmEdDsaMechanismResolution,
)

fun main() {
    val filter = System.getenv("BGOW_OPS_KEYS_TEST_FILTER")
    val selected = if (filter.isNullOrBlank()) tests else tests.filterKeys { it == filter }
    checkThat(selected.isNotEmpty(), "test filter selected no test")
    selected.forEach { (name, test) ->
        test()
        println("OPS-KEYS test passed: $name")
    }
}
