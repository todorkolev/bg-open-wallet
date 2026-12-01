package bg.openwallet.adapters.authenticsources

import java.nio.file.Files
import java.nio.file.Path
import java.time.Instant
import java.util.Base64
import java.util.Locale

private const val SOURCE_ID = "SYN-PERSON-0001"
private val NOW: Instant = Instant.parse("2026-08-08T12:00:00Z")

private class MutableClock(var now: Instant = NOW) : () -> Instant {
    override fun invoke(): Instant = now
}

private fun request(
    freshUntil: Instant = Instant.parse("2026-08-09T00:00:00Z"),
    purpose: String = "PID_ISSUANCE",
    profile: String = SyntheticRegistry.PROFILE,
    schema: String = SyntheticRegistry.SCHEMA_VERSION,
    snapshotDigest: String = SyntheticAuthenticSourceAdapter.sha256Hex(
        Jcs.encode(SyntheticRegistry.snapshot(SyntheticRegistry.generate().first())),
    ),
    transactionId: String = "TRANSACTION__________1",
    binding: ContractBinding = ContractBinding(
        requestId = "REQUEST______________1",
        runId = "RUN__________________1",
    ),
    privacyContext: PrivacyContext = PrivacyContext(),
    productionClaim: Boolean = false,
): LookupEnvelope = LookupEnvelope(
    binding = binding,
    messageId = "MESSAGE______________1",
    payload = LookupPayload(
        authorizationDigest = "a".repeat(64),
        freshUntil = freshUntil,
        purpose = purpose,
        sourceProfileId = profile,
        sourceSchemaVersion = schema,
        sourceSnapshotDigest = snapshotDigest,
        transactionId = transactionId,
    ),
    privacyContext = privacyContext,
    productionClaim = productionClaim,
)

private fun requireThat(
    value: Boolean,
    message: () -> String = { "assertion failed" },
) {
    if (!value) {
        throw AssertionError(message())
    }
}

private fun requireEquals(expected: Any?, actual: Any?) {
    requireThat(expected == actual) { "expected <$expected>, got <$actual>" }
}

private fun requireRefusal(expected: String, decision: AdapterDecision) {
    requireThat(!decision.accepted) { "expected refusal $expected, got accepted" }
    requireEquals(expected, decision.refusalReason)
    requireEquals(null, decision.envelope)
    requireEquals(null, decision.snapshotJcs)
}

private fun verifyWithPublishedSchema(document: Map<String, Any>) {
    val process = ProcessBuilder("python3", "-B", "scripts/contract_oracle.py")
        .redirectErrorStream(true)
        .start()
    process.outputStream.use { it.write(Jcs.encode(document)) }
    val output = process.inputStream.bufferedReader().readText()
    requireThat(process.waitFor() == 0) { output }
    requireThat(output.contains("CTR-003 schema valid")) { output }
}

private fun testGeneratedRegistryIsByteReproducibleJcs() {
    val generated = Jcs.encode(SyntheticRegistry.document(SyntheticRegistry.generate()))
    val stored = Files.readAllBytes(Path.of("registry/synthetic-registry-v1.jcs"))
    requireThat(generated.contentEquals(stored)) {
        val index = generated.indices.firstOrNull { it >= stored.size || generated[it] != stored[it] }
        "stored registry differs from Kotlin generation at $index; generated=${generated.size} stored=${stored.size}; " +
            "generated=${generated.decodeToString().take(160)} stored=${stored.decodeToString().take(160)}"
    }
    requireEquals(3, SyntheticRegistry.generate().size)
    requireThat(SyntheticRegistry.generate().all(SyntheticRecord::isSynthetic))
}

private fun testExactMatchReturnsSchemaValidCtr003AndRecomputableSnapshot() {
    val lookup = request()
    val decision = SyntheticAuthenticSourceAdapter { NOW }.lookup(lookup, SOURCE_ID)
    requireThat(decision.accepted) { decision.refusalReason ?: "unknown refusal" }
    val envelope = requireNotNull(decision.envelope)
    val snapshot = requireNotNull(decision.snapshotJcs)
    requireEquals("EXACT_MATCH", envelope.payload.decision)
    requireEquals(lookup.payload.transactionId, envelope.payload.transactionId)
    requireEquals(lookup.binding, envelope.binding)
    requireEquals(lookup.payload.sourceSnapshotDigest, SyntheticAuthenticSourceAdapter.sha256Hex(snapshot))
    requireEquals(
        SyntheticAuthenticSourceAdapter.issuanceBindingDigest(lookup.payload, lookup.payload.sourceSnapshotDigest),
        envelope.payload.issuanceBindingDigest,
    )
    verifyWithPublishedSchema(lookup.document())
    verifyWithPublishedSchema(envelope.document())
}

private fun testEmitsIndependentConditionObservationArtifact() {
    val lookup = request()
    val decision = SyntheticAuthenticSourceAdapter { NOW }.lookup(lookup, SOURCE_ID)
    requireThat(decision.accepted) { decision.refusalReason ?: "unknown refusal" }
    val result = requireNotNull(decision.envelope)
    val snapshot = requireNotNull(decision.snapshotJcs)
    val artifact = linkedMapOf(
        "request" to lookup.document(),
        "result" to result.document(),
        "snapshot_jcs_base64" to Base64.getEncoder().encodeToString(snapshot),
    )
    val line = "BGOW_CONDITION_OBSERVATION ${Jcs.encode(artifact).decodeToString()}\n"
    val output = System.getenv("BGOW_CONDITION_OBSERVATION_OUTPUT")
    if (output == null) {
        print(line)
    } else {
        Files.writeString(Path.of(output), line)
    }
}

private fun testNotFoundIsNormalizedWithoutFallback() {
    val decision = SyntheticAuthenticSourceAdapter { NOW }.lookup(request(), "SYN-PERSON-9999")
    requireThat(decision.accepted)
    requireEquals("NO_MATCH", requireNotNull(decision.envelope).payload.decision)
    requireEquals(null, decision.snapshotJcs)
}

private fun testPartialFailsClosed() {
    val record = SyntheticRegistry.generate().first()
    val partial = record.copy(claims = record.claims - "portrait", provenance = record.provenance - "portrait")
    val adapter = SyntheticAuthenticSourceAdapter.withTestRecords({ NOW }, listOf(partial))
    requireRefusal("SOURCE_PARTIAL_MATCH", adapter.lookup(request(), SOURCE_ID))
}

private fun testDuplicateSubjectIsAmbiguousAndFailsClosed() {
    val record = SyntheticRegistry.generate().first()
    val adapter = SyntheticAuthenticSourceAdapter.withTestRecords({ NOW }, listOf(record, record.copy()))
    requireRefusal("SOURCE_AMBIGUOUS_MATCH", adapter.lookup(request(), SOURCE_ID))
}

private fun testFreshnessBoundariesFailClosed() {
    requireRefusal(
        "SOURCE_RESULT_STALE",
        SyntheticAuthenticSourceAdapter { NOW }.lookup(request(freshUntil = NOW), SOURCE_ID),
    )
    val record = SyntheticRegistry.generate().first().copy(validUntil = NOW)
    val adapter = SyntheticAuthenticSourceAdapter.withTestRecords({ NOW }, listOf(record))
    requireRefusal("SOURCE_RESULT_STALE", adapter.lookup(request(), SOURCE_ID))
}

private fun testWrongAuthorityFailsClosed() {
    val record = SyntheticRegistry.generate().first().copy(authority = "WRONG_AUTHORITY")
    val adapter = SyntheticAuthenticSourceAdapter.withTestRecords({ NOW }, listOf(record))
    requireRefusal("SOURCE_AUTHORITY_MISMATCH", adapter.lookup(request(), SOURCE_ID))
}

private fun testWrongSchemaProfilePurposeAndSnapshotBindingFailClosed() {
    val adapter = SyntheticAuthenticSourceAdapter { NOW }
    requireRefusal("SOURCE_SCHEMA_MISMATCH", adapter.lookup(request(schema = "WRONG-SCHEMA-VERSION"), SOURCE_ID))
    requireRefusal("SOURCE_PROFILE_UNKNOWN", adapter.lookup(request(profile = "wrong-profile-v1"), SOURCE_ID))
    requireRefusal("SOURCE_PURPOSE_MISMATCH", adapter.lookup(request(purpose = "OTHER"), SOURCE_ID))
    requireRefusal("SOURCE_SNAPSHOT_BINDING_MISMATCH", adapter.lookup(request(snapshotDigest = "b".repeat(64)), SOURCE_ID))
}

private fun testResultBindingSubstitutionAndFailureDecisionsFailClosed() {
    val lookup = request()
    val adapter = SyntheticAuthenticSourceAdapter { NOW }
    val valid = requireNotNull(adapter.lookup(lookup, SOURCE_ID).envelope)
    requireThat(adapter.validateResult(lookup, valid).accepted)
    requireRefusal(
        "SOURCE_TRANSACTION_BINDING_MISMATCH",
        adapter.validateResult(lookup, valid.copy(payload = valid.payload.copy(transactionId = "SUBSTITUTED__________1"))),
    )
    requireRefusal(
        "SOURCE_ISSUANCE_BINDING_MISMATCH",
        adapter.validateResult(lookup, valid.copy(payload = valid.payload.copy(issuanceBindingDigest = "b".repeat(64)))),
    )
    requireRefusal(
        "SOURCE_ENVELOPE_BINDING_MISMATCH",
        adapter.validateResult(
            lookup,
            valid.copy(binding = valid.binding.copy(runId = "ANOTHER_RUN__________1")),
        ),
    )
    requireRefusal(
        "SOURCE_ENVELOPE_BINDING_MISMATCH",
        adapter.validateResult(
            lookup,
            valid.copy(messageId = "OTHER_MESSAGE________1"),
        ),
    )
    requireRefusal(
        "SOURCE_PARTIAL_MATCH",
        adapter.validateResult(lookup, valid.copy(payload = valid.payload.copy(decision = "PARTIAL_MATCH"))),
    )
    requireRefusal(
        "SOURCE_AMBIGUOUS_MATCH",
        adapter.validateResult(lookup, valid.copy(payload = valid.payload.copy(decision = "AMBIGUOUS"))),
    )

    // ADP-09: validateResult enforces freshness against clock().
    val clock = MutableClock()
    val timedAdapter = SyntheticAuthenticSourceAdapter(clock)
    val timedLookup = request(freshUntil = NOW.plusSeconds(60))
    val timedValid = requireNotNull(timedAdapter.lookup(timedLookup, SOURCE_ID).envelope)
    requireThat(timedAdapter.validateResult(timedLookup, timedValid).accepted)
    clock.now = timedLookup.payload.freshUntil
    requireRefusal("SOURCE_RESULT_STALE", timedAdapter.validateResult(timedLookup, timedValid))
}

private fun testClosedEnvelopeRejectsProductionAndPrivacySubstitution() {
    val adapter = SyntheticAuthenticSourceAdapter { NOW }
    requireRefusal("SOURCE_PRODUCTION_CLAIM_FORBIDDEN", adapter.lookup(request(productionClaim = true), SOURCE_ID))
    requireRefusal(
        "SOURCE_PRIVACY_CONTEXT_MISMATCH",
        adapter.lookup(request(privacyContext = PrivacyContext(telemetry = "OPTIONAL")), SOURCE_ID),
    )
    requireRefusal(
        "SOURCE_CONTRACT_BINDING_MISMATCH",
        adapter.lookup(
            request(binding = ContractBinding(requestId = "REQUEST______________1", runId = "SHORT")),
            SOURCE_ID,
        ),
    )
}

private fun testTs11RejectsWithoutCallOrState() {
    val adapter = SyntheticAuthenticSourceAdapter { NOW }
    requireRefusal("CATALOGUE_ROUTE_DISABLED", adapter.invokeCatalogue(Any()))
    requireEquals(null, adapter.persisted("TRANSACTION__________1"))
}

private fun testPersistenceIsBoundedIdempotentAndDeletable() {
    val clock = MutableClock()
    val adapter = SyntheticAuthenticSourceAdapter(clock)
    val lookup = request(freshUntil = NOW.plusSeconds(3600))
    requireThat(adapter.lookup(lookup, SOURCE_ID).accepted)
    val persisted = requireNotNull(adapter.persisted(lookup.payload.transactionId))
    requireEquals(NOW.plusSeconds(900), persisted.expiresAt)
    requireThat(adapter.lookup(lookup, SOURCE_ID).accepted) { "identical replay must be idempotent" }
    requireThat(adapter.deleteTransaction(lookup.payload.transactionId))
    requireEquals(null, adapter.persisted(lookup.payload.transactionId))
    requireThat(!adapter.deleteTransaction(lookup.payload.transactionId))
}

private fun testExpiryPurgeDoesNotResurrectState() {
    val clock = MutableClock()
    val adapter = SyntheticAuthenticSourceAdapter(clock)
    val lookup = request(freshUntil = NOW.plusSeconds(60))
    requireThat(adapter.lookup(lookup, SOURCE_ID).accepted)
    clock.now = NOW.plusSeconds(60)
    requireEquals(null, adapter.persisted(lookup.payload.transactionId))
    requireEquals(1, adapter.purgeExpired())
    clock.now = NOW
    requireEquals(null, adapter.persisted(lookup.payload.transactionId))
}

private fun testResultStoreCapacityCapAndInlineEviction() {
    val clock = MutableClock()
    val adapter = SyntheticAuthenticSourceAdapter.withTestRecords(
        clock,
        SyntheticRegistry.generate(),
        BoundedResultStore(clock, maxEntries = 2),
    )
    val req1 = request(transactionId = "TRANSACTION__________1", freshUntil = NOW.plusSeconds(60))
    val req2 = request(transactionId = "TRANSACTION__________2", freshUntil = NOW.plusSeconds(60))
    val req3 = request(transactionId = "TRANSACTION__________3", freshUntil = NOW.plusSeconds(120))
    requireThat(adapter.lookup(req1, SOURCE_ID).accepted)
    requireThat(adapter.lookup(req2, SOURCE_ID).accepted)
    // Idempotent replay still succeeds at capacity.
    requireThat(adapter.lookup(req1, SOURCE_ID).accepted)
    // New distinct transaction at capacity fails closed.
    requireRefusal("PERSISTENCE_CAPACITY_EXCEEDED", adapter.lookup(req3, SOURCE_ID))
    // Once prior entries expire, inline eviction on write frees slots.
    clock.now = NOW.plusSeconds(60)
    requireThat(adapter.lookup(req3, SOURCE_ID).accepted)
    requireEquals(null, adapter.persisted(req1.payload.transactionId))
    requireEquals(null, adapter.persisted(req2.payload.transactionId))
    requireThat(adapter.persisted(req3.payload.transactionId) != null)
}

private fun testRegistryFormattingIsLocaleInvariant() {
    val previous = Locale.getDefault()
    try {
        Locale.setDefault(Locale.forLanguageTag("ar-SA-u-nu-arab"))
        val generated = SyntheticRegistry.generate()
        requireEquals("SYN-PERSON-0001", generated.first().sourceId)
        requireEquals("SYN-PAN-0001", generated.first().claims["personal_administrative_number"])
    } finally {
        Locale.setDefault(previous)
    }
}

private fun testGeneratedOnlyAndSyntheticOnlyConstruction() {
    val record = SyntheticRegistry.generate().first()
    val changed = record.copy(claims = record.claims + ("given_name" to "chosen"))
    requireThat(runCatching { SyntheticAuthenticSourceAdapter.withTestRecords({ NOW }, listOf(changed)) }.isSuccess)
    val nonSynthetic = record.copy(sourceId = "REAL-123")
    requireThat(runCatching { SyntheticAuthenticSourceAdapter.withTestRecords({ NOW }, listOf(nonSynthetic)) }.isFailure)
    requireRefusal("SOURCE_IDENTIFIER_NOT_SYNTHETIC", SyntheticAuthenticSourceAdapter { NOW }.lookup(request(), "REAL-123"))
    val source = Files.readString(
        Path.of("src/main/kotlin/bg/openwallet/adapters/authenticsources/SyntheticAuthenticSourceAdapter.kt"),
    )
    requireThat(source.contains("class SyntheticAuthenticSourceAdapter private constructor("))
}

private fun testComposeProfileIsClosedAndHasNoCredentialOrRouteSurface() {
    val compose = Files.readString(Path.of("compose.yaml"))
    listOf(
        "build:",
        "context: \".\"",
        "dockerfile: \"Dockerfile\"",
        "- \"scaffold\"",
        "network_mode: \"none\"",
        "read_only: true",
        "user: \"1000:1000\"",
        "- \"ALL\"",
        "- \"no-new-privileges:true\"",
    ).forEach { required ->
        requireThat(compose.contains(required)) { "missing Compose guard: $required" }
    }
    listOf("image:", "pull_policy:", "ports:", "volumes:", "secrets:", "http://", "https://").forEach { forbidden ->
        requireThat(!compose.contains(forbidden)) { "forbidden Compose surface: $forbidden" }
    }
}

private fun testSourceContainsNoTransportCredentialOrOverrideSurface() {
    val source = Files.readString(
        Path.of("src/main/kotlin/bg/openwallet/adapters/authenticsources/SyntheticAuthenticSourceAdapter.kt"),
    )
    listOf("HttpClient", "java.net", "javax.net", "java.sql", "operatorOverride", "jdbc:", "https://").forEach { forbidden ->
        requireThat(!source.contains(forbidden)) { "forbidden surface found: $forbidden" }
    }
}

private val tests = linkedMapOf(
    "registry-bytes" to ::testGeneratedRegistryIsByteReproducibleJcs,
    "condition-observation" to ::testEmitsIndependentConditionObservationArtifact,
    "exact-decision" to ::testExactMatchReturnsSchemaValidCtr003AndRecomputableSnapshot,
    "not-found-decision" to ::testNotFoundIsNormalizedWithoutFallback,
    "partial-guard" to ::testPartialFailsClosed,
    "ambiguity-guard" to ::testDuplicateSubjectIsAmbiguousAndFailsClosed,
    "freshness-guard" to ::testFreshnessBoundariesFailClosed,
    "authority-guard" to ::testWrongAuthorityFailsClosed,
    "schema-binding-guards" to ::testWrongSchemaProfilePurposeAndSnapshotBindingFailClosed,
    "result-binding-guards" to ::testResultBindingSubstitutionAndFailureDecisionsFailClosed,
    "closed-envelope" to ::testClosedEnvelopeRejectsProductionAndPrivacySubstitution,
    "ts11-gate" to ::testTs11RejectsWithoutCallOrState,
    "persistence-bound" to ::testPersistenceIsBoundedIdempotentAndDeletable,
    "expiry-purge" to ::testExpiryPurgeDoesNotResurrectState,
    "result-store-capacity-cap" to ::testResultStoreCapacityCapAndInlineEviction,
    "locale-invariant-registry" to ::testRegistryFormattingIsLocaleInvariant,
    "synthetic-only" to ::testGeneratedOnlyAndSyntheticOnlyConstruction,
    "compose-surface" to ::testComposeProfileIsClosedAndHasNoCredentialOrRouteSurface,
    "no-transport-surface" to ::testSourceContainsNoTransportCredentialOrOverrideSurface,
)

fun main(arguments: Array<String>) {
    val selected = if (arguments.isEmpty()) tests else arguments.associateWith { name ->
        requireNotNull(tests[name]) { "unknown test: $name" }
    }
    selected.forEach { (name, test) ->
        println("RUNNING $name")
        test()
        println("PASS $name")
    }
    println("PASS ${selected.size} Kotlin adapter tests")
}
