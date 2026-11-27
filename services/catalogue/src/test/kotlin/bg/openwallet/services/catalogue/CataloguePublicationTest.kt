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
        "four-eyes command and source isolation" to ::approvalAndEgress,
        "provider projection version and lifecycle" to ::projection,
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
    store.publishFixture(f.envelope(3, next.reference, state = "WITHDRAWN"))
    refusal(CatalogueReason.WITHDRAWN) { store.read() }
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
