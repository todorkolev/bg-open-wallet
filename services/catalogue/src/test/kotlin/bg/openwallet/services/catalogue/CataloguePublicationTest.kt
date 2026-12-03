package bg.openwallet.services.catalogue

import java.net.URI
import java.nio.file.Files
import java.security.interfaces.ECPublicKey

fun main() {
    val cases = linkedMapOf(
        "durable signed exact read" to ::durableRead,
        "unsigned release and tampering" to ::tampering,
        "missing, expired and unknown" to ::unusable,
        "conflict, rollback, supersession and withdrawal" to ::lifecycle,
        "same-version sub-second renewal" to ::sameSecondRenewal,
        "backward clock adjustment rejects before releaseIssuedAt" to ::backwardClockBeforeReleaseIssuedAt,
        "four-eyes command and source isolation" to ::approvalAndEgress,
        "provider projection version and lifecycle" to ::projection,
        "AgeAtLeast18V1 exact release-bound publication" to ::ageProofPublication,
        "AgeAtLeast18V1 missing, expired, and incompatible refused" to ::ageProofRefusals,
        "AgeAtLeast18V1 state changes require a verified successor" to ::ageProofStateChain,
        "runnable launcher health, readiness, read and refusal" to ::catalogueLauncherServes,
        "runnable launcher serves read-only publication volume" to ::catalogueLauncherServesReadOnlyVolume,
        "runnable launcher bounds concurrent requests" to ::catalogueLauncherBoundsConcurrency,
        "runnable launcher configuration fails closed" to ::catalogueLauncherConfigFailsClosed,
    )
    cases.forEach { (name, run) -> run(); println("PASS catalogue $name") }
}

private fun durableRead() = withPublication { fixture, approval, publication, directory ->
    val input = fixture.envelope()
    val raw = CataloguePublication.encode(input)
    val uri = URI("https://catalogue.fixture.bg-open-wallet.test/approved")
    val worker = CatalogueIngestionWorker(publication, { raw }, mapOf(uri to catalogueSha256(raw)))
    val admitted = worker.ingest(uri)
    val reopened = CataloguePublication(directory, fixture.verifier(), approval, fixture.clock, 1)
    val read = reopened.read(admitted.reference)
    check(CataloguePublication.encode(read).contentEquals(raw))
    read.definition().fill(0)
    check(read.definition().contentEquals(input.definition()))
    check(Files.list(directory).use { it.filter { file -> file.toString().endsWith(".snapshot") }.count() } == 1L)
    worker.ingest(uri)
}

private fun tampering() {
    val f = CatalogueFixture()
    val envelope = f.envelope()
    fun substitute(signature: String, definition: ByteArray) = CatalogueEnvelope(signature, envelope.profileIndex(),
        definition, envelope.state(), envelope.deployment())
    refusal(CatalogueReason.UNSIGNED) { f.cache().refresh(substitute("", envelope.definition())) }
    val pieces = envelope.releaseManifest.split('.')
    val forgedSignature = (if (pieces[2][0] == 'A') "B" else "A") + pieces[2].drop(1)
    refusal(CatalogueReason.RELEASE_SIGNATURE) {
        f.cache().refresh(substitute("${pieces[0]}.${pieces[1]}.$forgedSignature", envelope.definition()))
    }
    refusal(CatalogueReason.DIGEST_MISMATCH) {
        f.cache().refresh(substitute(envelope.releaseManifest, envelope.definition() + byteArrayOf(10)))
    }
    refusal(CatalogueReason.INVALID_DOCUMENT) { f.cache().refresh(f.envelope(canonicalDefinition = false)) }
}

private fun unusable() = withPublication { f, _, store, _ ->
    refusal(CatalogueReason.MISSING) { store.read() }
    refusal(CatalogueReason.UNKNOWN) { f.cache().refresh(f.envelope(manifestOverlay = "SYNTHETIC_E2E_V1")) }
    refusal(CatalogueReason.UNKNOWN) { f.cache().refresh(f.envelope(issuer = "https://other.bg-open-wallet.test")) }
    refusal(CatalogueReason.UNKNOWN) { f.cache().refresh(f.envelope(standardPin = "b".repeat(64))) }
    refusal(CatalogueReason.UNKNOWN) { f.cache().refresh(f.envelope(rule = "urn:unknown")) }
    val snapshot = f.envelope(until = f.clock.instant().plusSeconds(1))
    store.publishFixture(snapshot)
    refusal(CatalogueReason.UNKNOWN) { store.read("unknown") }
    f.clock.advance(1)
    refusal(CatalogueReason.EXPIRED) { store.read() }
}

private fun lifecycle() = withPublication { f, _, store, _ ->
    val first = f.envelope()
    val start = store.publishFixture(first)
    refusal(CatalogueReason.CONFLICT) {
        store.publishFixture(f.envelope(sourceProfiles = "[]"))
    }
    val next = store.publishFixture(f.envelope(2, start.reference))
    refusal(CatalogueReason.ROLLBACK) { store.publishFixture(first) }
    refusal(CatalogueReason.SUPERSEDED) { store.read(start.reference) }
    check(CataloguePublication.encode(store.readHistorical(start.reference)).contentEquals(CataloguePublication.encode(first)))
    check(CataloguePublication.encode(store.readHistorical("1")).contentEquals(CataloguePublication.encode(first)))
    store.publishFixture(f.envelope(3, next.reference, state = "WITHDRAWN"))
    refusal(CatalogueReason.WITHDRAWN) { store.read() }
}

private fun sameSecondRenewal() = withPublication { f, approvals, store, directory ->
    val baseIssuedAt = java.time.Instant.parse("2026-08-01T11:59:00Z")
    val renewedIssuedAt = java.time.Instant.parse("2026-08-01T11:59:00.100Z")
    val first = f.envelope(releaseIssuedAt = baseIssuedAt, releaseExpiresAt = baseIssuedAt.plusSeconds(3600))
    val initial = store.publishFixture(first)
    val cache = f.cache()
    check(cache.refresh(first).releaseIssuedAt == baseIssuedAt)
    // Idempotent exact manifest replay succeeds in both publication and consumer cache.
    check(store.publishFixture(first).releaseIssuedAt == baseIssuedAt)
    check(cache.refresh(first).releaseIssuedAt == baseIssuedAt)

    // Equal issued_at with a different expires_at (different manifest) MUST be refused identically with CONFLICT
    // in BOTH CataloguePublication and CatalogueCache.
    val equalTimestampDifferentExpiry = f.envelope(releaseIssuedAt = baseIssuedAt, releaseExpiresAt = baseIssuedAt.plusSeconds(7200))
    refusal(CatalogueReason.CONFLICT) { store.publishFixture(equalTimestampDifferentExpiry) }
    refusal(CatalogueReason.CONFLICT) { cache.refresh(equalTimestampDifferentExpiry) }

    val renewed = f.envelope(releaseIssuedAt = renewedIssuedAt, releaseExpiresAt = baseIssuedAt.plusSeconds(7200))
    val accepted = store.publishFixture(renewed)
    check(accepted.version == initial.version && accepted.reference == initial.reference)
    check(accepted.releaseIssuedAt == renewedIssuedAt)
    check(cache.refresh(renewed).releaseIssuedAt == renewedIssuedAt)

    val reopened = CataloguePublication(directory, f.verifier(), approvals, f.clock, 1)
    val read = reopened.read(initial.reference)
    check(read.releaseManifest == renewed.releaseManifest)

    // Re-publishing the exact same sub-second renewal is idempotent; an earlier instant in the same second is rejected.
    check(reopened.publishFixture(renewed).releaseIssuedAt == renewedIssuedAt)
    check(cache.refresh(renewed).releaseIssuedAt == renewedIssuedAt)
    val earlierSameSecond = f.envelope(
        releaseIssuedAt = java.time.Instant.parse("2026-08-01T11:59:00.050Z"),
        releaseExpiresAt = baseIssuedAt.plusSeconds(7200),
    )
    refusal(CatalogueReason.ROLLBACK) { reopened.publishFixture(earlierSameSecond) }
    refusal(CatalogueReason.ROLLBACK) { cache.refresh(earlierSameSecond) }
}

private fun backwardClockBeforeReleaseIssuedAt() = withPublication { f, _, store, _ ->
    val issuedAt = f.clock.instant().plusSeconds(30)
    // effective_from is already 60s before initial clock (so effective_from < issuedAt - 1s).
    val envelope = f.envelope(releaseIssuedAt = issuedAt, releaseExpiresAt = issuedAt.plusSeconds(3600))
    f.clock.time = issuedAt
    store.publishFixture(envelope)
    val cache = f.cache()
    check(cache.refresh(envelope).releaseIssuedAt == issuedAt)
    check(cache.current().releaseIssuedAt == issuedAt)
    check(store.read().releaseManifest == envelope.releaseManifest)

    // Step the clock 1 second earlier than releaseIssuedAt (still >= effectiveFrom):
    // BOTH CataloguePublication.read() and CatalogueCache.current() must refuse with NOT_YET_EFFECTIVE.
    f.clock.advance(-1)
    refusal(CatalogueReason.NOT_YET_EFFECTIVE) { store.read() }
    refusal(CatalogueReason.NOT_YET_EFFECTIVE) { cache.current() }
}

private fun approvalAndEgress() = withPublication { f, _, store, _ ->
    var calls = 0
    val uri = URI("https://catalogue.fixture.bg-open-wallet.test/admitted")
    val worker = CatalogueIngestionWorker(store, { calls++; byteArrayOf(1) }, mapOf(uri to "a".repeat(64)))
    refusal(CatalogueReason.SOURCE_NOT_ALLOWED) { worker.ingest(uri.resolve("/other")) }
    check(calls == 0)
    refusal(CatalogueReason.DIGEST_MISMATCH) { worker.ingest(uri) }
    check(calls == 1)
    val env = f.envelope()
    val reference = catalogueSha256(env.profileIndex())
    val digest = CataloguePublication.overlayCommand(reference)
    fun approval(pair: java.security.KeyPair, role: ApprovalRole): DetachedApproval {
        val expiry = f.clock.instant().plusSeconds(60)
        return DetachedApproval(role.name, expiry, CatalogueFixture.sign(pair,
            FourEyes.signingInput("CATALOGUE", role, role.name, digest, expiry)))
    }
    val maker = approval(makerKey, ApprovalRole.MAKER)
    refusal(CatalogueReason.APPROVAL_REQUIRED) { store.publishOverlay(env, maker, maker) }
    check(store.publishOverlay(env, maker, approval(checkerKey, ApprovalRole.CHECKER)).reference == reference)
}

private fun projection() {
    val f = CatalogueFixture()
    val cache = f.cache()
    cache.refresh(f.envelope())
    val peer = "spiffe://project.test/provider-registry"
    val view = CatalogueProviderView(peer, f.clock, cache, f.teardown)
    val row = ProviderProjection("provider", ProviderRole.PID_PROVIDER, "https://pid.bg-open-wallet.test",
        1, ProviderState.REGISTERED, f.teardown)
    refusal(CatalogueReason.PROJECTION_UNAUTHORISED) { view.accept("spiffe://project.test/other", row) }
    view.accept(peer, row)
    check(view.read("provider") == row)
    val suspended = row.copy(version = 2, state = ProviderState.SUSPENDED)
    view.accept(peer, suspended)
    refusal(CatalogueReason.WITHDRAWN) { view.read("provider") }
    refusal(CatalogueReason.ROLLBACK) { view.accept(peer, row) }
    refusal(CatalogueReason.ROLLBACK) { view.read("provider") }
    refusal(CatalogueReason.CONFLICT) { view.accept(peer, suspended.copy(role = ProviderRole.WRP_REGISTRAR)) }
}

private val makerKey = CatalogueFixture.keyPair()
private val checkerKey = CatalogueFixture.keyPair()

private fun withPublication(test: (CatalogueFixture, FourEyes, CataloguePublication, java.nio.file.Path) -> Unit) {
    val f = CatalogueFixture()
    val dir = Files.createTempDirectory("catalogue-proof-")
    val approvals = FourEyes("CATALOGUE", listOf(
        ApprovalPrincipal("MAKER", "CATALOGUE", ApprovalRole.MAKER, makerKey.public as ECPublicKey),
        ApprovalPrincipal("CHECKER", "CATALOGUE", ApprovalRole.CHECKER, checkerKey.public as ECPublicKey),
    ))
    try {
        test(f, approvals, CataloguePublication(dir, f.verifier(), approvals, f.clock, 1), dir)
    } finally {
        dir.toFile().deleteRecursively()
    }
}

private fun refusal(expected: CatalogueReason, block: () -> Unit) {
    val failure = runCatching(block).exceptionOrNull() as? CatalogueRefusal
    check(failure?.reason == expected) { "Expected $expected, got ${failure?.reason}" }
}

private val androidProofBuild = ProofDeploymentContext(ProofPlatform.ANDROID, "a".repeat(64), 29, "arm64-v8a")
private val jvmProofBuild = ProofDeploymentContext(ProofPlatform.JVM, "b".repeat(64), 25, "x86_64")
private val proofSelection = AgeProofSelection(AGE_AT_LEAST_18_PROFILE, 1, "c".repeat(64), "d".repeat(64),
    "longfellow-zk-v0.9/circuits-v7", "v7-rate7-cols132", androidProofBuild)

private fun ageDocuments(
    f: CatalogueFixture,
    lifecycle: ProofAssuranceState = ProofAssuranceState.EXPERIMENTAL,
    previous: String? = null,
): ProofProfileDocuments {
    val definition = ProofProfileRegistry.definition(proofSelection.circuitSha256, proofSelection.verifierSha256,
        "e".repeat(64), "f".repeat(64))
    val definitionDigest = catalogueSha256(definition)
    val state = ProofProfileRegistry.state(definitionDigest, lifecycle, f.clock.instant().minusSeconds(60),
        f.clock.instant().plusSeconds(180), previous, "review:crypto", "review:privacy", "1".repeat(64))
    val deployment = ProofProfileRegistry.deployment(definitionDigest, catalogueSha256(state),
        ProofReleaseMode.ZKP_REQUIRED, listOf(androidProofBuild, jvmProofBuild), "2".repeat(64))
    return ProofProfileDocuments(definition, state, deployment)
}

private fun ageProofPublication() = withPublication { f, _, publication, _ ->
    val proof = ageDocuments(f)
    val envelope = f.envelope(proof = proof)
    publication.publishFixture(envelope)
    val published = publication.read()
    check(published.releaseManifest == envelope.releaseManifest)
    val docs = requireNotNull(published.proofProfile)
    check(docs.definition().contentEquals(proof.definition()) && docs.state().contentEquals(proof.state()) &&
        docs.deployment().contentEquals(proof.deployment()))
    val cache = f.cache()
    cache.refresh(published)
    check(cache.ageProof(proofSelection).stateSha256 == catalogueSha256(proof.state()))
    check(cache.ageProof(proofSelection.copy(context = jvmProofBuild)).mode == ProofReleaseMode.ZKP_REQUIRED)
    refusal(CatalogueReason.DIGEST_MISMATCH) {
        cache.refresh(CatalogueEnvelope(envelope.releaseManifest, envelope.profileIndex(), envelope.definition(),
            envelope.state(), envelope.deployment(), ProofProfileDocuments(proof.definition() + 10.toByte(),
                proof.state(), proof.deployment())))
    }
}

private fun ageProofRefusals() {
    val f = CatalogueFixture()
    val cache = f.cache()
    cache.refresh(f.envelope())
    refusal(CatalogueReason.MISSING) { cache.ageProof(proofSelection) }
    cache.refresh(f.envelope(2, catalogueSha256(f.envelope().profileIndex()), proof = ageDocuments(f)))
    listOf(proofSelection.copy(version = 2), proofSelection.copy(circuitSha256 = "0".repeat(64)),
        proofSelection.copy(parameterSet = "other"), proofSelection.copy(context = androidProofBuild.copy(sdk = 30)))
        .forEach { selection -> refusal(CatalogueReason.UNKNOWN) { cache.ageProof(selection) } }
    f.clock.advance(180)
    refusal(CatalogueReason.EXPIRED) { cache.ageProof(proofSelection) }
}

private fun ageProofStateChain() {
    val f = CatalogueFixture()
    val cache = f.cache()
    val first = ageDocuments(f)
    val head = cache.refresh(f.envelope(proof = first))
    val blocked = ageDocuments(f, ProofAssuranceState.BLOCKED, catalogueSha256(first.state()))
    refusal(CatalogueReason.CONFLICT) { cache.refresh(f.envelope(proof = blocked)) }
    cache.refresh(f.envelope(2, head.reference, proof = blocked))
    refusal(CatalogueReason.PROFILE_BLOCKED) { cache.ageProof(proofSelection) }
    refusal(CatalogueReason.ROLLBACK) { cache.refresh(f.envelope(proof = first)) }
}
