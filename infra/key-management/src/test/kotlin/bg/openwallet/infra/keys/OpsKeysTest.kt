package bg.openwallet.infra.keys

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

    val deferrals = Files.readAllLines(moduleRoot.resolve("deferrals.tsv")).drop(1).map { it.split('\t', limit = 3) }
    val deferralIds = deferrals.map { it[0] }.toSet()
    checkThat(deferrals.size == 763 && deferralIds == rows.map { it[0] }.toSet(), "763 named deferrals")

    val tasks = Files.list(repositoryRoot.resolve("backlog/tasks")).use { stream ->
        stream.filter { Files.isRegularFile(it) }.map { path -> Files.readString(path) }.toList()
    }
    for (row in deferrals) {
        val owner = row[1]
        checkThat(owner != "BGOW-001.22", "deferral owner is not this task")
        val matches = tasks.filter { text -> text.lineSequence().any { it == "id: $owner" } }
        checkThat(matches.size == 1, "deferral owner exists: $owner")
        val status = matches.single().lineSequence().first { it.startsWith("status: ") }.removePrefix("status: ")
        checkThat(status !in setOf("Done", "Cancelled"), "deferral owner is open: $owner")
        checkThat(row[2].isNotBlank(), "settling artefact is named")
    }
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

private fun testProviderLockMissingFailsClosed() {
    val runStart = Instant.parse("2026-09-01T00:00:00Z")
    val root = TransportRootCustody(runStart, runStart.plus(Duration.ofDays(30))).root
    checkThat(!ProviderLockAdmission(repositoryRoot, root).admit().accepted, "missing transport/provider lock fails closed")
    checkThat(!Files.exists(repositoryRoot.resolve("infra/key-management/locks/synthetic-key-provider-v1.lock.json")), "no provider lock instance")
    checkThat(!Files.exists(repositoryRoot.resolve("infra/platform/local/locks/synthetic-run-transport-v1.lock.json")), "no transport lock instance")
}

private fun testCatalogueAndTypedBroker() {
    val catalogue = KeyCatalogue.load(moduleRoot.resolve("catalogue.json"))
    checkThat(catalogue.staticKeys.size == 45 && catalogue.patternKeys.size == 29, "complete catalogue")
    checkThat(catalogue.static("supply-chain-tool-signer")?.domain == "supply-chain-tooling", "supply-chain domain")
    checkThat(catalogue.supplyChainBinding.artefactId == "RELEASE_SUPPLY_CHAIN_TOOL_IMAGE", "supply-chain binding")
    checkThat(catalogue.pattern("syn-verifier-transient-AAAAAAAAAAAAAAAAAAAAAA")?.serviceOwner == "SVC-VERIFIER", "pattern resolution")
    checkThat(catalogue.pattern("syn-unknown-value") == null, "unknown pattern refused")

    val broker = TypedKeyBroker("run-1", catalogue)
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

    val approvals = setOf(Approval("MAKER", "maker-1"), Approval("CHECKER", "checker-1"))
    checkThat(broker.revoke(svid, definition.keyId, definition.domain, approvals), "distinct approval revokes")
    expectFailure("revoked key") { broker.sign(svid, definition.keyId, definition.purpose, definition.domain, payload) }

    val publicReturnTypes = TypedKeyBroker::class.java.methods.map { it.returnType.name }
    checkThat(publicReturnTypes.none { it.contains("PrivateKey") || it.contains("SecretKey") }, "no private return type")
    checkThat(TypedKeyBroker::class.java.methods.none { it.name.contains("export", ignoreCase = true) }, "no export operation")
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

    val revocableBroker = TypedKeyBroker("non-current-run", catalogue, clock = { now })
    val revocableIssuer = revocableBroker.provisionStaticCatalogue()
    val revocableSvid = revocableIssuer.issue(policy.expectedIdentity(definition))
    val approvals = setOf(Approval("MAKER", "maker-1"), Approval("CHECKER", "checker-1"))
    checkThat(revocableBroker.revoke(revocableSvid, definition.keyId, definition.domain, approvals), "key becomes non-current")
    assertBrokerRefusal(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS) {
        revocableBroker.sign(revocableSvid, definition.keyId, definition.purpose, definition.domain, payload)
    }
    checkThat(
        cases.map { it.expected }.toSet() + KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS == KeyBrokerRefusalReason.entries.toSet(),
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

private val tests = linkedMapOf<String, () -> Unit>(
    "condition-ledger" to ::testConditionLedgerAndDeferrals,
    "provider-schema-four-step" to ::testProviderSchemaFourStepProofs,
    "provider-lock-materialization-placeholder" to ::testProviderLockMaterializationRejectsPlaceholders,
    "provider-lock-admission-placeholder" to ::testProviderLockAdmissionRejectsPlaceholders,
    "provider-lock-fixture-placeholder" to ::testProviderSchemaFixtureRejectsPlaceholders,
    "provider-lock-missing" to ::testProviderLockMissingFailsClosed,
    "catalogue-broker" to ::testCatalogueAndTypedBroker,
    "verified-workload-identity-four-step" to ::testVerifiedWorkloadIdentityFourStepAuthorisation,
    "named-broker-refusal-reasons" to ::testNamedBrokerRefusalReasons,
    "canonical-workload-policy-consumers" to ::testCanonicalWorkloadIdentityPolicyAndAllConsumers,
    "workload-boundary-defensive-copies" to ::testWorkloadBoundaryDefensiveCopies,
    "transport-root" to ::testTransportRootAndDigests,
    "transport-root-concurrency-100" to ::testTransportRootConcurrencyOneHundredRuns,
    "bootstrap-concurrency-100" to ::testBootstrapConcurrencyOneHundredRuns,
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
