package bg.openwallet.adapters.incidentnotif

import java.net.URI
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.time.Instant
import java.util.UUID

private class MutableClock(var now: Instant) { fun read(): Instant = now }

private data class Fixture(val clock: MutableClock, val adapter: SyntheticIncidentNotification)

private fun fixture(): Fixture {
    val clock = MutableClock(Instant.parse("2026-03-01T09:00:00Z"))
    return Fixture(clock, SyntheticIncidentNotification(INCIDENT_NOTIFICATION_PROFILE_ID, "synthetic-run-0001", clock::read))
}

private fun minimumFields(now: Instant, deadline: Instant = now.plus(Duration.ofDays(7))) = IncidentMinimumFields(
    provider = "BG Open Wallet synthetic provider",
    solutionId = "solution-synthetic-001",
    solutionVersion = "3.2.1",
    detectionTime = now.minusSeconds(60),
    effectiveTime = now,
    suspensionTime = now,
    contacts = "opaque-contact-run-001",
    breachDescription = "synthetic possible-compromise facts approved for this drill",
    compromisedDataDescription = "generated credential-class estimate",
    approximateAffectedUsers = 17,
    impacts = "generated wallet availability impact",
    userMitigations = "continue secure portability and follow synthetic notice",
    remedy = "isolated synthetic control replacement",
    deadline = deadline,
    transitionPlan = "synthetic transition plan version 1",
)

private fun request(
    fixture: Fixture,
    recipient: String = Recipient.COMMISSION.name,
    version: Int = 1,
    kind: NoticeKind = NoticeKind.ORIGINAL,
    originalPackageId: String? = null,
    approval: NamedApproval? = NamedApproval("approver-a", "INCIDENT_NOTICE_APPROVER", "approval-001"),
    keyExpiresAt: Instant = fixture.clock.now.plus(Duration.ofDays(1)),
    fields: IncidentMinimumFields = minimumFields(fixture.clock.now),
) = PackageRequest(
    requestId = "request-$recipient-$version-$kind",
    profileId = INCIDENT_NOTIFICATION_PROFILE_ID,
    runId = "synthetic-run-0001",
    recipientCode = recipient,
    version = version,
    kind = kind,
    originalPackageId = originalPackageId,
    approval = approval,
    recipientKeyExpiresAt = keyExpiresAt,
    fields = fields,
)

private fun accepted(result: SubmissionResult): SubmissionResult.Accepted {
    check(result is SubmissionResult.Accepted) { "expected accepted submission, got $result" }
    return result
}

private fun refused(expected: IncidentRefusal, result: SubmissionResult) {
    check(result == SubmissionResult.Refused(expected)) { "expected $expected, got $result" }
}

private fun handoffRefused(expected: IncidentRefusal, result: HandoffResult): HandoffResult.Refused {
    check(result is HandoffResult.Refused && result.reason == expected) { "expected $expected, got $result" }
    return result
}

private fun ac2SevenStatesTransitionMatrixAndIdempotency() {
    check(HandoffState.entries.map { it.name } == listOf(
        "QUEUED", "HANDED_OFF", "RECEIVED", "FAILED_RETRYABLE", "FAILED_FINAL", "EXPIRED", "DELETED",
    ))
    val f = fixture()
    val queued = accepted(f.adapter.submit(request(f)))
    check(queued.receipt is QueuedReceipt)
    val retryable = f.adapter.handoff(
        queued.reference.handle, INCIDENT_NOTIFICATION_PROFILE_ID, "synthetic-run-0001", SyntheticSinkBehavior.RETRYABLE_FAILURE,
    )
    check(retryable is HandoffResult.Accepted)
    check(retryable.receipts.map { it.state } == listOf(HandoffState.HANDED_OFF, HandoffState.FAILED_RETRYABLE))
    val received = f.adapter.handoff(queued.reference.handle, INCIDENT_NOTIFICATION_PROFILE_ID, "synthetic-run-0001")
    check(received is HandoffResult.Accepted)
    check(received.receipts.map { it.state } == listOf(HandoffState.HANDED_OFF, HandoffState.RECEIVED))
    val protocolReceipt = received.receipts.last() as ReceivedReceipt
    check(protocolReceipt.meaning == SyntheticReceiptMeaning.TEST_SINK_PROTOCOL_ACCEPTED_ONLY)
    handoffRefused(
        IncidentRefusal.REPLAY_CONFLICT,
        f.adapter.handoff(queued.reference.handle, INCIDENT_NOTIFICATION_PROFILE_ID, "synthetic-run-0001"),
    )
    val replay = accepted(f.adapter.submit(request(f)))
    check(replay.replayed && replay.reference == queued.reference && replay.receipt.state == HandoffState.RECEIVED)
    val finalFailure = accepted(f.adapter.submit(request(f, recipient = Recipient.NATIONAL_SPOC.name, version = 2)))
    val finalResult = f.adapter.handoff(
        finalFailure.reference.handle, INCIDENT_NOTIFICATION_PROFILE_ID, "synthetic-run-0001", SyntheticSinkBehavior.FINAL_FAILURE,
    )
    check(finalResult is HandoffResult.Accepted && finalResult.receipts.last().state == HandoffState.FAILED_FINAL)
    f.clock.now = queued.let { f.adapter.snapshot(it.reference.handle)!!.payloadExpiresAt }
    check(f.adapter.expireAndPurge().map { it.state }.toSet() == setOf(HandoffState.EXPIRED))
    f.clock.now = f.clock.now.plus(Duration.ofHours(24))
    check(f.adapter.expireAndPurge().map { it.state }.toSet() == setOf(HandoffState.DELETED))
    check(f.adapter.auditRecords().map { it.toState }.toSet() == HandoffState.entries.toSet())
}

private fun ac2RecipientVersionPackagesAndCorrections() {
    val f = fixture()
    val originalByRecipient = Recipient.entries.associateWith { recipient ->
        accepted(f.adapter.submit(request(f, recipient = recipient.name, version = 1)))
    }
    check(originalByRecipient.values.map { it.reference.packageId }.toSet().size == 4)
    check(originalByRecipient.values.map { it.protection.encryptedPayloadDigest }.toSet().size == 4)
    originalByRecipient.forEach { (recipient, submission) ->
        check(submission.reference.recipient == recipient)
        check(submission.reference.originalPackageId == submission.reference.packageId)
        check(submission.protection.schemaValidated)
        check(submission.protection.classification == "GENERATED_PROTECTED_INCIDENT")
        check(submission.protection.signatureDigest.matches(Regex("^[0-9a-f]{64}${'$'}")))
    }
    val original = originalByRecipient.getValue(Recipient.COMMISSION).reference
    val correction = accepted(f.adapter.submit(request(
        f, recipient = Recipient.COMMISSION.name, version = 2, kind = NoticeKind.CORRECTION, originalPackageId = original.packageId,
    )))
    val supplement = accepted(f.adapter.submit(request(
        f, recipient = Recipient.COMMISSION.name, version = 3, kind = NoticeKind.SUPPLEMENT, originalPackageId = original.packageId,
    )))
    check(correction.reference.originalPackageId == original.packageId)
    check(supplement.reference.originalPackageId == original.packageId)
    val replay = accepted(f.adapter.submit(request(
        f, recipient = Recipient.COMMISSION.name, version = 2, kind = NoticeKind.CORRECTION, originalPackageId = original.packageId,
    )))
    check(replay.replayed && replay.reference == correction.reference)
    refused(
        IncidentRefusal.REPLAY_CONFLICT,
        f.adapter.submit(request(
            f,
            recipient = Recipient.COMMISSION.name,
            version = 2,
            kind = NoticeKind.CORRECTION,
            originalPackageId = original.packageId,
            fields = minimumFields(f.clock.now).copy(remedy = "conflicting correction"),
        )),
    )
    val expectedFields = setOf(
        "provider", "solutionId", "solutionVersion", "detectionTime", "effectiveTime", "suspensionTime", "contacts",
        "breachDescription", "compromisedDataDescription", "approximateAffectedUsers", "impacts", "userMitigations",
        "remedy", "deadline", "transitionPlan",
    )
    check(IncidentMinimumFields::class.java.declaredFields.map { it.name }.toSet() == expectedFields)
}

private fun ac4TypedRefusalMatrix() {
    val f = fixture()
    refused(IncidentRefusal.UNKNOWN_RECIPIENT, f.adapter.submit(request(f, recipient = "UNKNOWN_OFFICIAL")))
    refused(IncidentRefusal.MISSING_APPROVAL, f.adapter.submit(request(f, approval = null)))
    refused(
        IncidentRefusal.SCHEMA_ERROR,
        f.adapter.submit(request(f, fields = minimumFields(f.clock.now).copy(provider = ""))),
    )
    refused(
        IncidentRefusal.EXPIRED_KEY,
        f.adapter.submit(request(f, keyExpiresAt = f.clock.now)),
    )
    refused(
        IncidentRefusal.MISSED_DEADLINE_RISK,
        f.adapter.submit(request(f, fields = minimumFields(f.clock.now, deadline = f.clock.now))),
    )
    val rejected = accepted(f.adapter.submit(request(f, recipient = Recipient.NATIONAL_SPOC.name, version = 10)))
    val rejectedResult = handoffRefused(
        IncidentRefusal.REJECTED_UPLOAD,
        f.adapter.handoff(
            rejected.reference.handle, INCIDENT_NOTIFICATION_PROFILE_ID, "synthetic-run-0001", SyntheticSinkBehavior.REJECT_UPLOAD,
        ),
    )
    check(rejectedResult.receipts.last().state == HandoffState.FAILED_FINAL)
    val timeout = accepted(f.adapter.submit(request(f, recipient = Recipient.AFFECTED_USERS.name, version = 11)))
    val timeoutResult = handoffRefused(
        IncidentRefusal.TIMEOUT,
        f.adapter.handoff(timeout.reference.handle, INCIDENT_NOTIFICATION_PROFILE_ID, "synthetic-run-0001", SyntheticSinkBehavior.TIMEOUT),
    )
    check(timeoutResult.receipts.last().state == HandoffState.FAILED_RETRYABLE)
    check(!f.adapter.storagePolicy.alternateRouteEnabled)
}

private fun ac4NoRealDispatchByConstruction() {
    val f = fixture()
    check(f.adapter.sinkEndpoint == URI.create(INCIDENT_TEST_ENDPOINT))
    check(f.adapter.sinkEndpoint.host.endsWith(".test"))
    check(SyntheticReceiptMeaning.entries.map { it.name } == listOf("TEST_SINK_PROTOCOL_ACCEPTED_ONLY"))
    val route = f.adapter.attemptRealProvider(URI.create("https://ciras.example.invalid"))
    check(route == RouteAttempt.Refused(IncidentRefusal.REAL_PROVIDER_ROUTE_ABSENT, URI.create("https://ciras.example.invalid")))
    val source = Files.readString(Path.of("src/main/kotlin/bg/openwallet/adapters/incidentnotif/IncidentNotification.kt"))
    listOf("java.net.http", "java.net.Socket", "java.net.URLConnection", "HttpClient", "Socket(", "openConnection(").forEach {
        check(it !in source) { "real transport surface present: $it" }
    }
    listOf("determineSeverity", "suspendWallet", "withdrawWallet", "revokeWallet").forEach {
        check(it !in source) { "lifecycle decision surface present: $it" }
    }
    check("private object SyntheticTestSink" in source)
    check("REAL_PROVIDER_ROUTE_ABSENT" in source)
    check(!f.adapter.storagePolicy.providerCredentialStorageEnabled)
}

private fun ac4PayloadFreeAuditAndRetention() {
    val f = fixture()
    val submission = accepted(f.adapter.submit(request(f)))
    check(AuditRecord::class.java.declaredFields.map { it.name }.toSet() == setOf(
        "packageDigest", "handleDigest", "recipient", "version", "fromState", "toState", "occurredAt",
    ))
    check(f.adapter.auditRecords().single().toState == HandoffState.QUEUED)
    val snapshot = f.adapter.snapshot(submission.reference.handle)!!
    check(snapshot.payloadPresent)
    check(Duration.between(f.clock.now, snapshot.payloadExpiresAt) == Duration.ofHours(24))
    check(Duration.between(f.clock.now, snapshot.metadataExpiresAt) == Duration.ofDays(30))
    check(f.adapter.storagePolicy.payloadRetention == Duration.ofHours(24))
    check(f.adapter.storagePolicy.metadataRetention == Duration.ofDays(30))
    check(!f.adapter.storagePolicy.backupEnabled && !f.adapter.storagePolicy.archiveEnabled)
    f.clock.now = snapshot.payloadExpiresAt
    f.adapter.expireAndPurge()
    check(!f.adapter.snapshot(submission.reference.handle)!!.payloadPresent)
    f.clock.now = snapshot.metadataExpiresAt
    f.adapter.expireAndPurge()
    check(f.adapter.metadataCount() == 0)

    // ADP-11: capacity cap and inline expired-entry eviction on write.
    val capClock = MutableClock(Instant.parse("2026-03-01T09:00:00Z"))
    val capFixture = Fixture(
        capClock,
        SyntheticIncidentNotification(INCIDENT_NOTIFICATION_PROFILE_ID, "synthetic-run-0001", capClock::read, maxEntries = 2),
    )
    accepted(capFixture.adapter.submit(request(capFixture, recipient = Recipient.COMMISSION.name, version = 1)))
    accepted(capFixture.adapter.submit(request(capFixture, recipient = Recipient.NATIONAL_SPOC.name, version = 1)))
    check(capFixture.adapter.metadataCount() == 2)
    refused(
        IncidentRefusal.REJECTED_UPLOAD,
        capFixture.adapter.submit(request(capFixture, recipient = Recipient.AFFECTED_USERS.name, version = 1)),
    )
    check(capFixture.adapter.metadataCount() == 2)
    // Advance past 30-day metadata retention: inline eviction frees capacity on submit.
    capClock.now = capClock.now.plus(Duration.ofDays(30))
    accepted(capFixture.adapter.submit(request(capFixture, recipient = Recipient.AFFECTED_USERS.name, version = 1)))
    check(capFixture.adapter.metadataCount() == 1)
}

private fun fullGovernedDispatch() {
    val now = Instant.parse("2026-11-27T10:00:00Z")
    var calls = 0
    var behavior = SyntheticSinkBehavior.TIMEOUT
    val adapter = GovernedIncidentNotification("full-incident-run-001", { now }) { calls++; behavior }
    val notice = GovernedNotice(UUID.randomUUID(), Recipient.COMMISSION, 1, now, now, now.plusSeconds(900))
    check(adapter.dispatch(notice) == GovernedHandoff.Failed(IncidentRefusal.TIMEOUT, true))
    behavior = SyntheticSinkBehavior.RETRYABLE_FAILURE
    check(adapter.dispatch(notice) == GovernedHandoff.Pending(HandoffState.FAILED_RETRYABLE))
    behavior = SyntheticSinkBehavior.ACCEPT_PROTOCOL
    check(adapter.dispatch(notice) == GovernedHandoff.Committed)
    check(adapter.dispatch(notice) == GovernedHandoff.Committed && calls == 3)
    check(adapter.dispatch(notice.copy(recipient = Recipient.NATIONAL_SPOC)) ==
        GovernedHandoff.Failed(IncidentRefusal.REPLAY_CONFLICT, false))
    check(adapter.dispatch(notice.copy(dispatchId = UUID.randomUUID())) == GovernedHandoff.Committed)
    val audit = adapter.auditRecords()
    check(audit.filter { it.toState == HandoffState.RECEIVED }.map { it.handleDigest }.distinct().size == 2)
    check(notice.dispatchId.toString() !in audit.toString())
    val elapsed = notice.copy(dispatchId = UUID.randomUUID(), deadline = now)
    check(adapter.dispatch(elapsed) == GovernedHandoff.Failed(IncidentRefusal.MISSED_DEADLINE_RISK, false))
}

private val tests = linkedMapOf<String, () -> Unit>(
    "full-governed-dispatch-replay-and-hop-isolation" to ::fullGovernedDispatch,
    "ac2-seven-states-transition-idempotency" to ::ac2SevenStatesTransitionMatrixAndIdempotency,
    "ac2-recipient-version-packages-corrections" to ::ac2RecipientVersionPackagesAndCorrections,
    "ac4-typed-refusal-matrix" to ::ac4TypedRefusalMatrix,
    "ac4-no-real-dispatch-by-construction" to ::ac4NoRealDispatchByConstruction,
    "ac4-payload-free-audit-retention" to ::ac4PayloadFreeAuditAndRetention,
)

private fun verifyObligationMap() {
    val rows = Files.readAllLines(Path.of("verification-obligations.tsv")).filter { it.isNotBlank() && !it.startsWith("#") }
    check(rows.isNotEmpty())
    val mapped = rows.map { row ->
        val columns = row.split('\t')
        check(columns.size == 3 && columns.all(String::isNotBlank)) { "invalid obligation row: $row" }
        check(columns[1] in tests) { "obligation maps unknown test ${columns[1]}" }
        columns[1]
    }.toSet()
    check(mapped == tests.keys) { "obligation map and executable tests differ" }
}

fun main(args: Array<String>) {
    verifyObligationMap()
    val requested = if (args.size == 2 && args[0] == "--test") args[1] else null
    val selected = requested?.let { name -> mapOf(name to requireNotNull(tests[name]) { "unknown test $name" }) } ?: tests
    selected.forEach { (name, test) -> test(); println("PASS $name") }
    println("PASS obligation-map")
}
