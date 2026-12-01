package bg.openwallet.adapters.identityproofing

import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPairGenerator
import java.time.Instant
import java.util.concurrent.CyclicBarrier
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

private val NOW: Instant = Instant.parse("2026-08-08T12:00:00Z")

private class MutableClock(var now: Instant = NOW) : () -> Instant {
    override fun invoke(): Instant = now
}

private fun request(
    routeId: String = SyntheticIdentityProofingAdapter.ROUTE,
    providerId: String = "SYN-PROVIDER-LOCAL",
    providerVersion: String = "1.0.0",
    profileId: String = SyntheticIdentityProofingAdapter.PROFILE,
    purpose: String = SyntheticIdentityProofingAdapter.PURPOSE,
    audience: String = SyntheticIdentityProofingAdapter.AUDIENCE,
    oauthState: String = "S".repeat(43),
    nonce: String = "N".repeat(43),
    issuerTransactionId: String = "ISSUER_TX____________1",
    proofingTransactionId: String = "PROOFING_TX__________1",
    opaqueSubjectReference: String = "SYN-SUBJECT-LOCAL-0001",
    issuedAt: Instant = NOW,
    expiresAt: Instant = NOW.plusSeconds(900),
    binding: ContractBinding = ContractBinding(
        requestId = "REQUEST______________1",
        runId = "RUN__________________1",
    ),
): ProofingRequest = ProofingRequest(
    binding = binding,
    messageId = "MESSAGE______________1",
    routeId = routeId,
    providerId = providerId,
    providerVersion = providerVersion,
    profileId = profileId,
    purpose = purpose,
    audience = audience,
    oauthState = oauthState,
    nonce = nonce,
    issuerTransactionId = issuerTransactionId,
    proofingTransactionId = proofingTransactionId,
    opaqueSubjectReference = opaqueSubjectReference,
    issuedAt = issuedAt,
    expiresAt = expiresAt,
)

private fun requireThat(value: Boolean, message: () -> String = { "assertion failed" }) {
    if (!value) throw AssertionError(message())
}

private fun requireEquals(expected: Any?, actual: Any?) {
    requireThat(expected == actual) { "expected <$expected>, got <$actual>" }
}

private fun requireRefused(decision: AdapterDecision) {
    requireThat(!decision.accepted)
    requireEquals(null, decision.result)
}

private fun verifyWithContractSchema(document: Map<String, Any>) {
    val process = ProcessBuilder("python3", "-B", "scripts/contract_oracle.py")
        .redirectErrorStream(true)
        .start()
    process.outputStream.use { it.write(Jcs.encode(document)) }
    val output = process.inputStream.bufferedReader().readText()
    requireThat(process.waitFor() == 0) { output }
    requireThat(output.contains("CTR-004 schema valid")) { output }
}

private fun testVerifiedResultCarriesEveryBindingAndValidSignature() {
    val harness = SyntheticProofingHarness.create { NOW }
    val input = request()
    val callback = harness.provider.callback(input)
    val decision = harness.adapter.normalize(input, callback)
    requireThat(decision.accepted)
    val result = requireNotNull(decision.result)
    requireEquals(input.routeId, result.routeId)
    requireEquals(input.providerId, result.providerId)
    requireEquals(input.providerVersion, result.providerVersion)
    requireEquals(input.profileId, result.profileId)
    requireEquals(input.purpose, result.purpose)
    requireEquals(input.audience, result.audience)
    requireEquals(input.oauthState, result.oauthState)
    requireEquals(input.nonce, result.nonce)
    requireEquals(input.issuerTransactionId, result.issuerTransactionId)
    requireEquals(input.proofingTransactionId, result.proofingTransactionId)
    requireEquals(input.opaqueSubjectReference, result.opaqueSubjectReference)
    requireEquals(input.issuedAt, result.issuedAt)
    requireEquals(input.expiresAt, result.expiresAt)
    requireEquals(SyntheticIdentityProofingAdapter.ASSURANCE, result.assuranceClaim)
    requireThat(result.opaqueEvidenceReference.startsWith("SYN-"))
    requireThat(result.sourceReference.startsWith("SYN-"))
    requireThat(result.providerSigningKeyId.startsWith("SYN-"))
    requireThat(result.resultSigningKeyId.startsWith("SYN-"))
    requireEquals(sha256Hex(Jcs.encode(callback.bindingDocument())), result.bindingDigest)
    requireEquals(
        sha256Hex(
            Jcs.encode(
                linkedMapOf(
                    "evidence_reference" to callback.opaqueEvidenceReference,
                    "signing_key_id" to callback.signingKeyId,
                    "source_reference" to callback.sourceReference,
                ),
            ),
        ),
        result.evidenceDigest,
    )
    requireThat(result.verify(harness.resultVerificationKey))
    verifyWithContractSchema(input.contractDocument())
    verifyWithContractSchema(result.contractDocument(input))
}

private fun testCtr004OutcomeAssuranceIsRequired() {
    val harness = SyntheticProofingHarness.create { NOW }
    val input = request()
    val result = requireNotNull(harness.adapter.normalize(input, harness.provider.callback(input)).result)
    val document = result.contractDocument(input).toMutableMap()
    @Suppress("UNCHECKED_CAST")
    val payload = (document.getValue("payload") as Map<String, Any>).toMutableMap()
    payload.remove("assurance_claim")
    document["payload"] = payload
    val process = ProcessBuilder("python3", "-B", "scripts/contract_oracle.py")
        .redirectErrorStream(true)
        .start()
    process.outputStream.use { it.write(Jcs.encode(document)) }
    process.inputStream.readAllBytes()
    requireThat(process.waitFor() != 0)
}

private fun testTerminalOutcomeMatrixFailsClosed() {
    listOf(
        ProviderOutcome.CANCELLED,
        ProviderOutcome.FAILED,
        ProviderOutcome.AMBIGUOUS,
        ProviderOutcome.DOWNGRADED,
        ProviderOutcome.EXPIRED,
        ProviderOutcome.REMEDIATION_REQUIRED,
    ).forEach { outcome ->
        val harness = SyntheticProofingHarness.create { NOW }
        val input = request()
        requireRefused(harness.adapter.normalize(input, harness.provider.callback(input, outcome = outcome)))
    }
}

private fun testLivenessDeviceEvidenceAndCompletenessMatrixFailsClosed() {
    val callbacks: List<(SyntheticProviderFixture, ProofingRequest) -> ProviderCallback> = listOf(
        { provider, input -> provider.callback(input, livenessPassed = false) },
        { provider, input -> provider.callback(input, devicePassed = false) },
        { provider, input -> provider.callback(input, evidencePassed = false) },
        { provider, input -> provider.callback(input, complete = false) },
    )
    callbacks.forEach { callback ->
        val harness = SyntheticProofingHarness.create { NOW }
        val input = request()
        requireRefused(harness.adapter.normalize(input, callback(harness.provider, input)))
    }
}

private fun testEveryCallbackBindingMismatchFailsClosed() {
    val callbacks: List<(SyntheticProviderFixture, ProofingRequest) -> ProviderCallback> = listOf(
        { provider, input -> provider.callback(input, routeId = "REAL_ROUTE") },
        { provider, input -> provider.callback(input, providerId = "SYN-OTHER-PROVIDER") },
        { provider, input -> provider.callback(input, providerVersion = "2.0.0") },
        { provider, input -> provider.callback(input, profileId = "other-profile") },
        { provider, input -> provider.callback(input, purpose = "OTHER") },
        { provider, input -> provider.callback(input, audience = "SVC-ATTEST") },
        { provider, input -> provider.callback(input, oauthState = "X".repeat(43)) },
        { provider, input -> provider.callback(input, nonce = "X".repeat(43)) },
        { provider, input -> provider.callback(input, issuerTransactionId = "OTHER_TX____________1") },
        { provider, input -> provider.callback(input, proofingTransactionId = "OTHER_PROOFING_TX___1") },
        { provider, input -> provider.callback(input, opaqueSubjectReference = "SYN-SUBJECT-OTHER-0001") },
        { provider, input -> provider.callback(input, issuedAt = input.issuedAt.minusSeconds(1)) },
        { provider, input -> provider.callback(input, expiresAt = input.expiresAt.minusSeconds(1)) },
        { provider, input -> provider.callback(input, sourceReference = "SYN-SOURCE-OTHER-00001") },
        { provider, input -> provider.callback(input, signingKeyId = "SYN-PROVIDER-KEY-OTHER0001") },
        { provider, input -> provider.callback(input, assuranceClaim = "LOA_HIGH") },
    )
    callbacks.forEach { callback ->
        val harness = SyntheticProofingHarness.create { NOW }
        val input = request()
        requireRefused(harness.adapter.normalize(input, callback(harness.provider, input)))
    }
}

private fun testInvalidRequestMatrixFailsBeforeSuccess() {
    val requests = listOf(
        request(routeId = "REAL_ROUTE"),
        request(providerId = "REAL_PROVIDER"),
        request(providerVersion = "2.0.0"),
        request(profileId = "other-profile"),
        request(purpose = "OTHER"),
        request(audience = "SVC-ATTEST"),
        request(oauthState = "short"),
        request(nonce = "short"),
        request(issuerTransactionId = "short"),
        request(proofingTransactionId = "short"),
        request(opaqueSubjectReference = "REAL-SUBJECT-0000000001"),
        request(issuedAt = NOW.plusSeconds(1)),
        request(expiresAt = NOW),
        request(expiresAt = NOW.plusSeconds(901)),
        request(binding = ContractBinding(requestId = "short", runId = "RUN__________________1")),
    )
    requests.forEach { input ->
        val harness = SyntheticProofingHarness.create { NOW }
        requireThat(!input.isAdmissible(NOW))
        requireRefused(harness.adapter.normalize(input, harness.provider.callback(input)))
        requireEquals(0, harness.adapter.transactionCount())
    }
}

private fun testReplayFailsClosedWithoutReturningStoredSuccess() {
    val harness = SyntheticProofingHarness.create { NOW }
    val input = request()
    val callback = harness.provider.callback(input)
    requireThat(harness.adapter.normalize(input, callback).accepted)
    requireRefused(harness.adapter.normalize(input, callback))
    requireEquals(1, harness.adapter.transactionCount())
}

private fun testMisroutedCallbackLeavesPendingTransactionAvailable() {
    val harness = SyntheticProofingHarness.create { NOW }
    val pending = request()
    val other = pending.copy(
        proofingTransactionId = "PROOFING_TX__________2",
        issuerTransactionId = "ISSUER_TX____________2",
        opaqueSubjectReference = "SYN-SUBJECT-OTHER-0001",
        oauthState = "X".repeat(43),
        nonce = "Y".repeat(43),
    )
    val misrouted = harness.adapter.normalize(pending, harness.provider.callback(other))
    requireRefused(misrouted)
    requireEquals(Failure.BINDING_MISMATCH, misrouted.failure)
    requireEquals(0, harness.adapter.transactionCount())

    val genuine = harness.provider.callback(pending)
    requireThat(harness.adapter.normalize(pending, genuine).accepted)
    requireEquals(Failure.REPLAY, harness.adapter.normalize(pending, genuine).failure)
    requireEquals(1, harness.adapter.transactionCount())
}

private fun testCallbackExpiringDuringVerificationLeavesNoRecord() {
    val pending = request(expiresAt = NOW.plusSeconds(1))
    var clockReads = 0
    val harness = SyntheticProofingHarness.create { if (clockReads++ == 0) NOW else pending.expiresAt }
    val decision = harness.adapter.normalize(pending, harness.provider.callback(pending))
    requireEquals(Failure.REQUEST_INVALID, decision.failure)
    requireEquals(0, harness.adapter.transactionCount())
}

private fun testSignatureTamperFailsBeforeState() {
    val harness = SyntheticProofingHarness.create { NOW }
    val input = request()
    val callback = harness.provider.callback(input)
    val tampered = callback.copy(signature = callback.signature.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() })
    requireRefused(harness.adapter.normalize(input, tampered))
    requireEquals(0, harness.adapter.transactionCount())
}

private fun testNonSyntheticProvenanceMatrixFailsClosed() {
    val callbacks: List<(SyntheticProviderFixture, ProofingRequest) -> ProviderCallback> = listOf(
        { provider, input -> provider.callback(input, opaqueEvidenceReference = "REAL-EVIDENCE-0000000001") },
        { provider, input -> provider.callback(input, sourceReference = "REAL-SOURCE-00000000001") },
        { provider, input -> provider.callback(input, signingKeyId = "REAL-KEY-000000000000001") },
    )
    callbacks.forEach { callback ->
        val harness = SyntheticProofingHarness.create { NOW }
        val input = request()
        requireRefused(harness.adapter.normalize(input, callback(harness.provider, input)))
    }
}

private fun testRemediationRequiresSeparateAuthenticationIsRateLimitedAndNeverSucceedsIssuance() {
    val ineligibleHarness = SyntheticProofingHarness.create { NOW }
    val ineligibleInput = request()
    requireThat(
        ineligibleHarness.adapter.normalize(
            ineligibleInput,
            ineligibleHarness.provider.callback(ineligibleInput),
        ).accepted,
    )
    val ineligibleActor = "SYN-REMEDIATOR-LOCAL-01"
    requireThat(
        !ineligibleHarness.adapter.requestRemediation(
            RemediationRequest(
                ineligibleInput.proofingTransactionId,
                ineligibleActor,
                ineligibleHarness.remediationProof(ineligibleActor),
            ),
        ).admitted,
    )

    val harness = SyntheticProofingHarness.create { NOW }
    val input = request()
    val actor = "SYN-REMEDIATOR-LOCAL-01"
    val proof = harness.remediationProof(actor)
    requireThat(
        !harness.adapter.requestRemediation(RemediationRequest(input.proofingTransactionId, actor, proof)).admitted,
    )
    requireRefused(
        harness.adapter.normalize(
            input,
            harness.provider.callback(input, outcome = ProviderOutcome.REMEDIATION_REQUIRED),
        ),
    )
    requireThat(
        !harness.adapter.requestRemediation(RemediationRequest(input.proofingTransactionId, actor, byteArrayOf(1))).admitted,
    )
    repeat(3) {
        val decision = harness.adapter.requestRemediation(RemediationRequest(input.proofingTransactionId, actor, proof))
        requireThat(decision.admitted)
        requireThat(!decision.issuanceSuccess)
        requireThat(decision.auditDigest?.matches(Regex("^[0-9a-f]{64}$")) == true)
    }
    requireThat(
        !harness.adapter.requestRemediation(RemediationRequest(input.proofingTransactionId, actor, proof)).admitted,
    )
    requireEquals(3, harness.adapter.remediationAudit(input.proofingTransactionId).size)
}

private fun testConcurrentRemediationNeverAdmitsMoreThanThreeAttempts() {
    val contenders = 32
    val rendezvousEnabled = AtomicBoolean(false)
    val postCheckRendezvous = CyclicBarrier(contenders)
    val store = BoundedTransactionStore(
        clock = { NOW },
        afterRemediationLimitCheck = { guard ->
            if (rendezvousEnabled.get() && !Thread.holdsLock(guard)) {
                postCheckRendezvous.await(10, TimeUnit.SECONDS)
            }
        }
    )
    val transactionId = "PROOFING_TX__________1"
    val actor = "SYN-REMEDIATOR-LOCAL-01"
    requireEquals(Failure.NON_SUCCESS_OUTCOME, store.recordOutcome(
        transactionId, "callback-digest", NOW.plusSeconds(900), remediationRequested = true,
    ) { AdapterDecision.refused(Failure.NON_SUCCESS_OUTCOME) }.failure)
    val admittedBeforeContention = List(2) { index ->
        store.recordRemediationAttempt(
            transactionId,
            actor,
            RemediationAudit("before-contention-$index", NOW),
        )
    }
    requireThat(admittedBeforeContention.all { it })
    rendezvousEnabled.set(true)

    val executor = Executors.newFixedThreadPool(contenders)
    val concurrentDecisions = try {
        val futures = List(contenders) { index ->
            executor.submit<Boolean> {
                store.recordRemediationAttempt(
                    transactionId,
                    actor,
                    RemediationAudit("contender-$index", NOW),
                )
            }
        }
        futures.map { it.get(15, TimeUnit.SECONDS) }
    } finally {
        executor.shutdownNow()
        requireThat(executor.awaitTermination(10, TimeUnit.SECONDS))
    }

    val allDecisions = admittedBeforeContention + concurrentDecisions
    requireThat(allDecisions.count { it } <= 3) { "a fourth remediation attempt was admitted" }
    requireEquals(3, allDecisions.count { it })
    requireEquals(1, concurrentDecisions.count { it })
    requireEquals(3, store.audit(transactionId).size)
}

private fun testRealAndMatchingRoutesRejectWithoutStateOrEffectSurface() {
    val harness = SyntheticProofingHarness.create { NOW }
    requireEquals(0, harness.adapter.transactionCount())
    requireRefused(harness.adapter.invokeRealProvider(Any()))
    requireRefused(harness.adapter.invokeEAuthentication(Any()))
    requireRefused(harness.adapter.invokeLoaHigh(Any()))
    requireRefused(harness.adapter.invokeMatching(Any()))
    requireEquals(0, harness.adapter.transactionCount())
    requireEquals(emptyList<RemediationAudit>(), harness.adapter.remediationAudit("PROOFING_TX__________1"))
}

private fun testConstructionRejectsEveryNonSyntheticProviderConfiguration() {
    val providerKeys = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
    val resultKeys = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
    val validIdentity = ProviderIdentity(
        providerId = "SYN-PROVIDER-LOCAL",
        providerVersion = "1.0.0",
        sourceReference = "SYN-SOURCE-LOCAL-00001",
        signingKeyId = "SYN-PROVIDER-KEY-000000000001",
    )
    fun construct(identity: ProviderIdentity, resultKeyId: String = "SYN-RESULT-KEY-0000000000001") =
        SyntheticIdentityProofingAdapter(
            clock = { NOW },
            providerIdentity = identity,
            providerVerificationKey = providerKeys.public,
            resultSigningKey = resultKeys.private,
            resultSigningKeyId = resultKeyId,
            remediationAuthenticator = RemediationAuthenticator { _, _ -> false },
        )
    requireThat(runCatching { construct(validIdentity) }.isSuccess)
    listOf(
        { construct(validIdentity.copy(providerId = "REAL-PROVIDER")) },
        { construct(validIdentity.copy(providerVersion = "2.0.0")) },
        { construct(validIdentity.copy(sourceReference = "REAL-SOURCE")) },
        { construct(validIdentity.copy(signingKeyId = "REAL-KEY")) },
        { construct(validIdentity, resultKeyId = "REAL-KEY") },
    ).forEach { invalid -> requireThat(runCatching(invalid).isFailure) }
}

private fun testBoundedStateExpiresAndCannotResurrect() {
    val clock = MutableClock()
    val harness = SyntheticProofingHarness.create(clock = clock)
    val input = request(expiresAt = NOW.plusSeconds(60))
    requireThat(harness.adapter.normalize(input, harness.provider.callback(input)).accepted)
    clock.now = NOW.plusSeconds(60)
    requireEquals(1, harness.adapter.purgeExpired())
    requireEquals(0, harness.adapter.transactionCount())
    clock.now = NOW
    requireEquals(0, harness.adapter.transactionCount())
}

private fun testRemediationRefusedWhenExpiredOrPurgedBeforeAdmission() {
    val clock = MutableClock()
    val input = request(expiresAt = NOW.plusSeconds(60))
    val actor = "SYN-REMEDIATOR-LOCAL-01"
    lateinit var harness: SyntheticProofingHarness
    harness = SyntheticProofingHarness.create(
        authenticatorOverride = RemediationAuthenticator { _, _ ->
            // Simulate expiry + purge occurring between authentication and admission.
            clock.now = input.expiresAt
            harness.adapter.purgeExpired()
            true
        },
        clock = clock,
    )
    requireRefused(
        harness.adapter.normalize(
            input,
            harness.provider.callback(input, outcome = ProviderOutcome.REMEDIATION_REQUIRED),
        ),
    )
    val decision = harness.adapter.requestRemediation(
        RemediationRequest(input.proofingTransactionId, actor, byteArrayOf(1)),
    )
    requireThat(!decision.admitted) { "remediation was admitted after expiry/purge race" }
    requireEquals(emptyList<RemediationAudit>(), harness.adapter.remediationAudit(input.proofingTransactionId))

    // Also verify direct store rejects a pre-expiry audit once clock reaches expiresAt.
    val directClock = MutableClock()
    val store = BoundedTransactionStore(directClock)
    store.recordOutcome(
        input.proofingTransactionId,
        "callback-digest",
        input.expiresAt,
        remediationRequested = true,
    ) { AdapterDecision.refused(Failure.NON_SUCCESS_OUTCOME) }
    directClock.now = input.expiresAt
    requireThat(
        !store.recordRemediationAttempt(
            input.proofingTransactionId,
            actor,
            RemediationAudit("stale-pre-expiry-audit", NOW),
        ),
    ) { "direct store admitted remediation after clock reached expiresAt" }
    requireEquals(emptyList<RemediationAudit>(), store.audit(input.proofingTransactionId))
}

private fun testNonSyntheticAssuranceFailsProvenanceAndBlocksRemediation() {
    val harness = SyntheticProofingHarness.create { NOW }
    val input = request()
    val callback = harness.provider.callback(
        input,
        outcome = ProviderOutcome.REMEDIATION_REQUIRED,
        assuranceClaim = "LOA_HIGH",
    )
    val decision = harness.adapter.normalize(input, callback)
    requireRefused(decision)
    requireEquals(Failure.PROVENANCE_INVALID, decision.failure)
    val actor = "SYN-REMEDIATOR-LOCAL-01"
    val remediation = harness.adapter.requestRemediation(
        RemediationRequest(input.proofingTransactionId, actor, harness.remediationProof(actor)),
    )
    requireThat(!remediation.admitted) { "non-synthetic assurance callback was marked remediationEligible" }
    requireEquals(emptyList<RemediationAudit>(), harness.adapter.remediationAudit(input.proofingTransactionId))
}

private fun testTransactionStoreCapacityCapAndInlineEviction() {
    val clock = MutableClock()
    val harness = SyntheticProofingHarness.create(maxEntries = 2, clock = clock)
    val req1 = request(proofingTransactionId = "PROOFING_TX__________1", expiresAt = NOW.plusSeconds(60))
    val req2 = request(proofingTransactionId = "PROOFING_TX__________2", expiresAt = NOW.plusSeconds(60))
    val req3 = request(proofingTransactionId = "PROOFING_TX__________3", expiresAt = NOW.plusSeconds(120))
    requireThat(harness.adapter.normalize(req1, harness.provider.callback(req1)).accepted)
    requireThat(harness.adapter.normalize(req2, harness.provider.callback(req2)).accepted)
    requireEquals(2, harness.adapter.transactionCount())

    // At capacity with unexpired entries -> fail closed.
    val fullDecision = harness.adapter.normalize(req3, harness.provider.callback(req3))
    requireRefused(fullDecision)
    requireEquals(Failure.REQUEST_INVALID, fullDecision.failure)
    requireEquals(2, harness.adapter.transactionCount())

    // Once earlier entries expire, inline eviction on write frees capacity.
    clock.now = NOW.plusSeconds(60)
    requireThat(harness.adapter.normalize(req3, harness.provider.callback(req3)).accepted)
    requireEquals(1, harness.adapter.transactionCount())
}

private fun testSourceHasNoTransportCredentialRealRouteOrRawCeremonySurface() {
    val source = Files.readString(
        Path.of("src/main/kotlin/bg/openwallet/adapters/identityproofing/SyntheticIdentityProofingAdapter.kt"),
    )
    listOf(
        "HttpClient", "java.net", "javax.net", "java.sql", "jdbc:", "http://", "https://",
        "password", "clientSecret", "apiKey", "rawDocument", "rawBiometric", "birthDate",
        "loaHighEndpoint", "matchingQueue", "operatorOverride",
    ).forEach { forbidden ->
        requireThat(!source.contains(forbidden)) { "forbidden surface found: $forbidden" }
    }
}

private fun testComposeIsClosedAndHasNoCredentialOrRouteSurface() {
    val compose = Files.readString(Path.of("compose.yaml"))
    listOf(
        "build:", "context: \".\"", "dockerfile: \"Dockerfile\"", "- \"scaffold\"",
        "network_mode: \"none\"", "read_only: true", "user: \"1000:1000\"",
        "- \"ALL\"", "- \"no-new-privileges:true\"", "BGOW_REAL_PROVIDER_ROUTE: \"DISABLED\"",
        "BGOW_MATCHING_ROUTE: \"DISABLED\"",
    ).forEach { required -> requireThat(compose.contains(required)) }
    listOf("image:", "pull_policy:", "ports:", "volumes:", "secrets:", "http://", "https://").forEach { forbidden ->
        requireThat(!compose.contains(forbidden))
    }
}

private val tests = linkedMapOf(
    "verified-bindings" to ::testVerifiedResultCarriesEveryBindingAndValidSignature,
    "ctr004-assurance" to ::testCtr004OutcomeAssuranceIsRequired,
    "terminal-matrix" to ::testTerminalOutcomeMatrixFailsClosed,
    "evidence-matrix" to ::testLivenessDeviceEvidenceAndCompletenessMatrixFailsClosed,
    "binding-matrix" to ::testEveryCallbackBindingMismatchFailsClosed,
    "request-matrix" to ::testInvalidRequestMatrixFailsBeforeSuccess,
    "replay" to ::testReplayFailsClosedWithoutReturningStoredSuccess,
    "misrouted-callback" to ::testMisroutedCallbackLeavesPendingTransactionAvailable,
    "callback-expiry-during-verification" to ::testCallbackExpiringDuringVerificationLeavesNoRecord,
    "signature" to ::testSignatureTamperFailsBeforeState,
    "synthetic-provenance" to ::testNonSyntheticProvenanceMatrixFailsClosed,
    "remediation" to ::testRemediationRequiresSeparateAuthenticationIsRateLimitedAndNeverSucceedsIssuance,
    "remediation-concurrency" to ::testConcurrentRemediationNeverAdmitsMoreThanThreeAttempts,
    "disabled-routes" to ::testRealAndMatchingRoutesRejectWithoutStateOrEffectSurface,
    "construction" to ::testConstructionRejectsEveryNonSyntheticProviderConfiguration,
    "bounded-state" to ::testBoundedStateExpiresAndCannotResurrect,
    "remediation-expiry-toctou" to ::testRemediationRefusedWhenExpiredOrPurgedBeforeAdmission,
    "non-synthetic-assurance-no-remediation" to ::testNonSyntheticAssuranceFailsProvenanceAndBlocksRemediation,
    "transaction-store-capacity-cap" to ::testTransactionStoreCapacityCapAndInlineEviction,
    "no-surface" to ::testSourceHasNoTransportCredentialRealRouteOrRawCeremonySurface,
    "compose" to ::testComposeIsClosedAndHasNoCredentialOrRouteSurface,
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
