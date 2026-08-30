package bg.openwallet.adapters.support

import java.net.URI
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.time.Instant
import java.util.Base64

private val NOW: Instant = Instant.parse("2026-08-30T00:00:00Z")
private const val RUN_ID = "support-run-0000000000000001"
private const val EXPECTED_PROFILE_ID = "synthetic-institutional-handoffs-v1"
private const val EXPECTED_TEST_ENDPOINT = "https://support.bg-open-wallet.test"
private const val EXPECTED_MAX_PAYLOAD_BYTES = 1_048_576
private const val BAD_SIGNATURE =
    "X5O!P%@AP[4\\PZX54(P^)7CC)7}${'$'}EICAR-STANDARD-ANTIVIRUS-TEST-FILE!${'$'}H+H*"

private class MutableClock(var now: Instant = NOW) : () -> Instant {
    override fun invoke(): Instant = now
}

private fun requireThat(condition: Boolean, lazyMessage: () -> String = { "requirement failed" }) {
    if (!condition) error(lazyMessage())
}

private fun service(clock: MutableClock = MutableClock()): SyntheticSupportReporting =
    SyntheticSupportReporting(EXPECTED_PROFILE_ID, RUN_ID, clock)

private fun fields(description: String = "Synthetic screen issue with no personal data"): List<SuppliedField> = listOf(
    SuppliedField("category", SuppliedContentClass.USER_SELECTED_REPORT, "TECHNICAL_SUPPORT"),
    SuppliedField("summary", SuppliedContentClass.USER_SELECTED_REPORT, "Synthetic support fixture"),
    SuppliedField("description", SuppliedContentClass.USER_SELECTED_REPORT, description),
    SuppliedField("reply_channel", SuppliedContentClass.USER_REPLY_CHANNEL, "reply-01@support.bg-open-wallet.test"),
)

private fun attachment(
    id: String = "screen.txt",
    mediaType: String = "text/plain",
    content: String = "synthetic attachment",
    metadata: Map<String, String> = mapOf("author" to "fixture", "gps" to "42,23"),
    contentClass: SuppliedContentClass = SuppliedContentClass.USER_SELECTED_ATTACHMENT,
): SuppliedAttachment = SuppliedAttachment(
    id = id,
    mediaType = mediaType,
    content = content.toByteArray(Charsets.ISO_8859_1),
    metadata = metadata,
    contentClass = contentClass,
)

private fun request(
    support: SyntheticSupportReporting,
    requestId: String,
    suppliedFields: List<SuppliedField> = fields(),
    suppliedAttachments: List<SuppliedAttachment> = listOf(attachment()),
    selectedFieldIds: Set<String> = suppliedFields.map { it.id }.toSet(),
    selectedAttachmentIds: Set<String> = suppliedAttachments.map { it.id }.toSet(),
    submittedFields: List<SuppliedField> = suppliedFields,
    submittedAttachments: List<SuppliedAttachment> = suppliedAttachments,
    profileId: String = EXPECTED_PROFILE_ID,
    runId: String = RUN_ID,
): SubmissionRequest {
    val preview = support.preview(
        suppliedFields,
        suppliedAttachments,
        selectedFieldIds,
        selectedAttachmentIds,
    )
    return SubmissionRequest(
        requestId = requestId,
        profileId = profileId,
        runId = runId,
        preview = preview,
        attachmentAuthorization = support.authorizeAttachments(preview),
        fields = submittedFields,
        attachments = submittedAttachments,
    )
}

private fun accepted(result: SubmissionResult): SubmissionResult.Accepted {
    requireThat(result is SubmissionResult.Accepted) { "expected accepted submission, got $result" }
    return result as SubmissionResult.Accepted
}

private fun refused(result: SubmissionResult, reason: SupportRefusal) {
    requireThat(result is SubmissionResult.Refused && result.reason == reason) {
        "expected $reason, got $result"
    }
}

private fun handoffAccepted(result: HandoffResult): HandoffResult.Accepted {
    requireThat(result is HandoffResult.Accepted) { "expected accepted handoff, got $result" }
    return result as HandoffResult.Accepted
}

private fun handoffRefused(result: HandoffResult, reason: SupportRefusal) {
    requireThat(result is HandoffResult.Refused && result.reason == reason) {
        "expected $reason, got $result"
    }
}

private fun sourceText(): String = Files.readString(
    Path.of("src/main/kotlin/bg/openwallet/adapters/support/SupportReporting.kt"),
)

private fun testAc1PipelineContentAndHandle() {
    requireThat(SUPPORT_PROFILE_ID == EXPECTED_PROFILE_ID)
    requireThat(SUPPORT_TEST_ENDPOINT == EXPECTED_TEST_ENDPOINT)
    requireThat(MAX_SUPPORT_PAYLOAD_BYTES == EXPECTED_MAX_PAYLOAD_BYTES)
    val support = service()
    val embeddedContact = "reporter@example.test"
    val redactableDescription = "Synthetic screen issue reported by $embeddedContact"
    val selectedAttachment = attachment(content = "JPEG EXIF{camera=fixture;gps=42,23} visible pixels")
    val ac1Fields = fields(redactableDescription)
    val ac1Request = request(
        support,
        "request-ac1",
        suppliedFields = ac1Fields,
        suppliedAttachments = listOf(selectedAttachment),
    )
    requireThat(ac1Request.preview.notice == SyntheticSupportNotice(
        owner = "BG Open Wallet synthetic support fixture",
        contact = EXPECTED_TEST_ENDPOINT,
        status = "SYNTHETIC_ONLY",
        expectedResponse = "NO_HUMAN_RESPONSE",
    ))
    requireThat(ac1Request.preview.renderedFields.map { it.id } == ac1Fields.map { it.id })
    requireThat(ac1Request.preview.renderedFields.single { it.id == "description" }.value == redactableDescription)
    requireThat(ac1Request.preview.renderedAttachments.single().id == selectedAttachment.id)
    (ac1Request.preview.renderedFields as? MutableList<PreviewField>)?.let { exposed ->
        runCatching { exposed.clear() }
    }
    (ac1Request.preview.selectedAttachmentIds as? MutableSet<String>)?.let { exposed ->
        runCatching { exposed.clear() }
    }
    requireThat(ac1Request.preview.renderedFields.size == ac1Fields.size)
    requireThat(ac1Request.preview.selectedAttachmentIds == setOf(selectedAttachment.id))
    val submission = accepted(support.submit(ac1Request))
    val expectedPipeline = listOf(
        PipelineStage.PREVIEW_AND_ATTACHMENT_AUTHORIZATION,
        PipelineStage.ALLOWLIST,
        PipelineStage.SYNTHETIC_MALWARE_SCAN,
        PipelineStage.REDACT,
        PipelineStage.STRIP_METADATA,
        PipelineStage.SECRET_CHECK,
        PipelineStage.HANDLE_CREATED,
    )
    requireThat(submission.pipeline == expectedPipeline) { "pipeline order drifted: ${submission.pipeline}" }
    requireThat(submission.receipt.state == HandoffState.QUEUED)
    requireThat(submission.handle.toString() == "SupportHandle(opaque)")
    requireThat(Base64.getUrlDecoder().decode(submission.handle.value()).size == 16) { "handle is not opaque 128-bit" }

    val snapshot = requireNotNull(support.snapshot(submission.handle))
    val storedPayload = requireNotNull(snapshot.payload)
    val redactedDescription = requireNotNull(storedPayload.fields["description"])
    requireThat(embeddedContact !in redactedDescription && "[REDACTED]" in redactedDescription) {
        "redactable contact survived in handed-off description: $redactedDescription"
    }
    requireThat(storedPayload.fields["reply_channel"] == "reply-01@support.bg-open-wallet.test") {
        "the separately selected reply channel was not preserved as contact metadata"
    }
    val handoffReceipts = handoffAccepted(
        support.handoff(submission.handle, EXPECTED_PROFILE_ID, RUN_ID),
    ).receipts
    requireThat(handoffReceipts.map { it.state } == listOf(HandoffState.HANDED_OFF, HandoffState.RECEIVED)) {
        "redacted description did not proceed through handoff: $handoffReceipts"
    }

    val storedAttachment = storedPayload.attachments.single()
    val storedText = storedAttachment.content().toString(Charsets.ISO_8859_1)
    requireThat("EXIF{" !in storedText && "camera" !in storedText && "gps" !in storedText) {
        "synthetic EXIF-equivalent metadata survived"
    }
    requireThat(StoredAttachment::class.java.declaredFields.map { it.name }.none { it.contains("metadata", true) })

    val handles = mutableSetOf(submission.handle.value())
    repeat(63) { index ->
        val next = accepted(support.submit(request(support, "request-random-$index", suppliedAttachments = emptyList())))
        requireThat(Base64.getUrlDecoder().decode(next.handle.value()).size == 16)
        requireThat(handles.add(next.handle.value())) { "runtime handle collision" }
    }

    val hiddenSupport = service()
    val visible = attachment("visible.txt")
    val hidden = attachment("hidden.txt", content = "not authorized in preview")
    val hiddenRequest = request(
        hiddenSupport,
        "request-hidden",
        suppliedAttachments = listOf(visible, hidden),
        selectedAttachmentIds = setOf(visible.id),
        submittedAttachments = listOf(visible, hidden),
    )
    refused(hiddenSupport.submit(hiddenRequest), SupportRefusal.HIDDEN_ATTACHMENT)

    val authorizationSupport = service()
    val authorizedRequest = request(authorizationSupport, "request-authorization")
    val forgedAuthorization = authorizedRequest.copy(
        attachmentAuthorization = AttachmentAuthorization(
            previewDigest = Sha256Digest("0".repeat(64)),
            selectedAttachmentIds = authorizedRequest.preview.selectedAttachmentIds,
        ),
    )
    refused(authorizationSupport.submit(forgedAuthorization), SupportRefusal.ATTACHMENT_AUTHORIZATION_REQUIRED)

    val contentClasses = listOf(
        SuppliedContentClass.RECOVERY_SECRET,
        SuppliedContentClass.PRIVATE_KEY,
        SuppliedContentClass.FULL_CREDENTIAL,
        SuppliedContentClass.DEVICE_FINGERPRINT,
        SuppliedContentClass.AUTOMATIC_DIAGNOSTICS,
        SuppliedContentClass.PRESENTATION_HISTORY,
    )
    contentClasses.forEachIndexed { index, contentClass ->
        val candidate = service()
        val prohibitedFields = fields().map {
            if (it.id == "description") it.copy(contentClass = contentClass, value = "forbidden-$index") else it
        }
        refused(candidate.submit(request(candidate, "request-prohibited-$index", suppliedFields = prohibitedFields)), SupportRefusal.PROHIBITED_CONTENT)
        requireThat(candidate.metadataRecordCount() == 0) { "prohibited content reached storage" }
    }
    listOf(
        "{\"credentialSubject\":{\"given_name\":\"Synthetic\"}}",
        "device_fingerprint: synthetic-device-01",
        "automatic_diagnostics: synthetic-log-bundle",
        "presentation_history: synthetic-presentation-01",
    ).forEachIndexed { index, marker ->
        val candidate = service()
        refused(
            candidate.submit(request(candidate, "request-marker-$index", suppliedFields = fields(marker))),
            SupportRefusal.PROHIBITED_CONTENT,
        )
        requireThat(candidate.metadataRecordCount() == 0)
    }

    val malwareSupport = service()
    refused(
        malwareSupport.submit(
            request(malwareSupport, "request-malware", suppliedAttachments = listOf(attachment(content = BAD_SIGNATURE))),
        ),
        SupportRefusal.PROHIBITED_CONTENT,
    )
    requireThat(malwareSupport.metadataRecordCount() == 0)

    val secretSupport = service()
    val secretResult = secretSupport.submit(request(secretSupport, "request-secret", suppliedFields = fields("password=hunter2")))
    refused(secretResult, SupportRefusal.PROHIBITED_CONTENT)
    val secretRefusal = secretResult as SubmissionResult.Refused
    requireThat(secretRefusal.pipeline == expectedPipeline.take(5)) {
        "secret was not rejected after redact then strip-metadata: ${secretRefusal.pipeline}"
    }
    requireThat(secretSupport.metadataRecordCount() == 0)

    val privateKeySupport = service()
    val privateKey = "-----BEGIN PRIVATE KEY-----\nSYNTHETIC_FIXTURE_ONLY\n-----END PRIVATE KEY-----"
    val privateKeyResult = privateKeySupport.submit(
        request(privateKeySupport, "request-private-key", suppliedFields = fields(privateKey)),
    )
    refused(privateKeyResult, SupportRefusal.PROHIBITED_CONTENT)
    requireThat((privateKeyResult as SubmissionResult.Refused).pipeline == expectedPipeline.take(5)) {
        "private key was not rejected by the prohibited-secret check: ${privateKeyResult.pipeline}"
    }
    requireThat(privateKeySupport.metadataRecordCount() == 0) { "private key reached storage" }

    val source = sourceText()
    requireThat("private val handleRandom = SecureRandom()" in source)
    requireThat(source.split("SecureRandom(").size - 1 == 1) { "runtime randomness became seeded/injectable" }
    requireThat("SYNTHETIC_BAD_SIGNATURE" in source && "syntheticMalwareScan" in source)
}

private fun testAc2SevenStatesAndReceivedSemantics() {
    val expected = listOf(
        "QUEUED",
        "HANDED_OFF",
        "RECEIVED",
        "FAILED_RETRYABLE",
        "FAILED_FINAL",
        "EXPIRED",
        "DELETED",
    )
    requireThat(HandoffState.entries.map { it.name } == expected)
    requireThat(HandoffState.QUEUED != HandoffState.HANDED_OFF)
    requireThat(HandoffState.HANDED_OFF != HandoffState.RECEIVED)

    val support = service()
    val queued = accepted(support.submit(request(support, "request-ac2")))
    val receipts = handoffAccepted(support.handoff(queued.handle, EXPECTED_PROFILE_ID, RUN_ID)).receipts
    requireThat(receipts.map { it.state } == listOf(HandoffState.HANDED_OFF, HandoffState.RECEIVED))
    val received = receipts.last()
    requireThat(received is ReceivedReceipt)
    received as ReceivedReceipt
    requireThat(received.meaning == SyntheticReceiptMeaning.TEST_SINK_PROTOCOL_ACCEPTED_ONLY)
    requireThat(SyntheticReceiptMeaning.entries.map { it.name } == listOf("TEST_SINK_PROTOCOL_ACCEPTED_ONLY")) {
        "RECEIVED acquired a human/action/authority/resolution meaning"
    }
    val forbiddenClaimWords = Regex("human|authority|action|resolution", RegexOption.IGNORE_CASE)
    requireThat(ReceivedReceipt::class.java.declaredFields.none { forbiddenClaimWords.containsMatchIn(it.name) })

    val retryableSupport = service()
    val retryable = accepted(retryableSupport.submit(request(retryableSupport, "request-retryable")))
    val retryableReceipts = handoffAccepted(
        retryableSupport.handoff(retryable.handle, EXPECTED_PROFILE_ID, RUN_ID, SyntheticSinkBehavior.RETRYABLE_FAILURE),
    ).receipts
    requireThat(retryableReceipts.last().state == HandoffState.FAILED_RETRYABLE)
    val retriedReceipts = handoffAccepted(retryableSupport.handoff(retryable.handle, EXPECTED_PROFILE_ID, RUN_ID)).receipts
    requireThat(retriedReceipts.map { it.state } == listOf(HandoffState.HANDED_OFF, HandoffState.RECEIVED))
    handoffRefused(retryableSupport.handoff(retryable.handle, EXPECTED_PROFILE_ID, RUN_ID), SupportRefusal.REPLAY)

    val finalSupport = service()
    val final = accepted(finalSupport.submit(request(finalSupport, "request-final")))
    val finalReceipts = handoffAccepted(
        finalSupport.handoff(final.handle, EXPECTED_PROFILE_ID, RUN_ID, SyntheticSinkBehavior.FINAL_FAILURE),
    ).receipts
    requireThat(finalReceipts.last().state == HandoffState.FAILED_FINAL)
}

private fun testAc3RetentionAndPurge() {
    val clock = MutableClock()
    val support = service(clock)
    val accepted = accepted(support.submit(request(support, "request-ac3")))
    val initial = requireNotNull(support.snapshot(accepted.handle))
    requireThat(initial.expiresAt == NOW.plus(Duration.ofHours(24)))
    requireThat(initial.purgeAt == NOW.plus(Duration.ofHours(48)))
    requireThat(initial.metadataExpiresAt == NOW.plus(Duration.ofDays(30)))
    requireThat(initial.payload != null)

    val policy = support.storagePolicy
    requireThat(policy.payloadRetention == Duration.ofHours(24))
    requireThat(policy.metadataRetention == Duration.ofDays(30))
    requireThat(policy.purgeWithin == Duration.ofHours(24))
    requireThat(!policy.backupEnabled && !policy.archiveEnabled)
    requireThat(!policy.credentialStorageEnabled && !policy.presentationHistoryStorageEnabled)
    requireThat(!policy.automaticDiagnosticsEnabled)

    clock.now = NOW.plus(Duration.ofHours(24))
    handoffRefused(support.handoff(accepted.handle, EXPECTED_PROFILE_ID, RUN_ID), SupportRefusal.EXPIRED_HANDLE)
    val expired = requireNotNull(support.snapshot(accepted.handle))
    requireThat(expired.state == HandoffState.EXPIRED && expired.payload == null)

    clock.now = NOW.plus(Duration.ofHours(48))
    val deletedReceipts = support.expireAndPurge()
    requireThat(deletedReceipts.single().state == HandoffState.DELETED)
    requireThat(requireNotNull(support.snapshot(accepted.handle)).state == HandoffState.DELETED)

    clock.now = NOW.plus(Duration.ofDays(30))
    support.expireAndPurge()
    requireThat(support.snapshot(accepted.handle) == null)
    requireThat(support.metadataRecordCount() == 0)
    requireThat(support.auditRecords().isEmpty())
}

private fun testAc4RefusalReceiptsAuditAndNoRoute() {
    val replaySupport = service()
    val replayRequest = request(replaySupport, "request-replay")
    val first = accepted(replaySupport.submit(replayRequest))
    refused(replaySupport.submit(replayRequest), SupportRefusal.REPLAY)
    val alteredReplay = request(replaySupport, "request-replay", suppliedFields = fields("altered duplicate body"))
    refused(replaySupport.submit(alteredReplay), SupportRefusal.REPLAY)
    handoffAccepted(replaySupport.handoff(first.handle, EXPECTED_PROFILE_ID, RUN_ID))
    handoffRefused(replaySupport.handoff(first.handle, EXPECTED_PROFILE_ID, RUN_ID), SupportRefusal.REPLAY)

    val oversizeSupport = service()
    val oversized = fields("x".repeat(EXPECTED_MAX_PAYLOAD_BYTES + 1))
    refused(oversizeSupport.submit(request(oversizeSupport, "request-oversize", suppliedFields = oversized, suppliedAttachments = emptyList())), SupportRefusal.OVERSIZE)

    val hiddenSupport = service()
    val shown = attachment("shown.txt")
    val hidden = attachment("hidden.txt")
    refused(
        hiddenSupport.submit(
            request(
                hiddenSupport,
                "request-hidden-ac4",
                suppliedAttachments = listOf(shown, hidden),
                selectedAttachmentIds = setOf(shown.id),
                submittedAttachments = listOf(shown, hidden),
            ),
        ),
        SupportRefusal.HIDDEN_ATTACHMENT,
    )

    val wrongScopeSupport = service()
    val scoped = accepted(wrongScopeSupport.submit(request(wrongScopeSupport, "request-scope")))
    handoffRefused(wrongScopeSupport.handoff(scoped.handle, EXPECTED_PROFILE_ID, "wrong-run-000000000000"), SupportRefusal.WRONG_PROFILE_RUN)

    val expiredClock = MutableClock()
    val expiredSupport = service(expiredClock)
    val expiring = accepted(expiredSupport.submit(request(expiredSupport, "request-expired-ac4")))
    expiredClock.now = NOW.plus(Duration.ofHours(24))
    handoffRefused(expiredSupport.handoff(expiring.handle, EXPECTED_PROFILE_ID, RUN_ID), SupportRefusal.EXPIRED_HANDLE)

    val providerAttempt = wrongScopeSupport.attemptRealProvider(URI.create("https://support.example.invalid"))
    requireThat(providerAttempt is RouteAttempt.Refused)
    providerAttempt as RouteAttempt.Refused
    requireThat(providerAttempt.reason == SupportRefusal.REAL_PROVIDER_ROUTE_ABSENT)
    requireThat(wrongScopeSupport.sinkEndpoint.host.endsWith(".test"))

    val auditSupport = service()
    val auditSubmission = accepted(auditSupport.submit(request(auditSupport, "request-audit", suppliedFields = fields("unique report body sentinel"))))
    val auditReceipts = handoffAccepted(auditSupport.handoff(auditSubmission.handle, EXPECTED_PROFILE_ID, RUN_ID)).receipts
    requireThat(auditReceipts.map { it.state } == listOf(HandoffState.HANDED_OFF, HandoffState.RECEIVED))
    val audit = auditSupport.auditRecords()
    requireThat(audit.map { it.fromState to it.toState } == listOf(
        null to HandoffState.QUEUED,
        HandoffState.QUEUED to HandoffState.HANDED_OFF,
        HandoffState.HANDED_OFF to HandoffState.RECEIVED,
    ))
    val auditFieldNames = AuditRecord::class.java.declaredFields.map { it.name.lowercase() }
    requireThat(auditFieldNames.all { name ->
        listOf("transitionid", "requestdigest", "handledigest", "fromstate", "tostate").any { allowed -> name.startsWith(allowed) }
    }) { "audit schema gained a non-id/digest/state field: $auditFieldNames" }
    val forbidden = listOf("unique report body sentinel", "attachment", "fingerprint", "timestamp", "profile", "runid", "userid", "caseid")
    requireThat(audit.none { record -> forbidden.any { token -> token in record.toString().lowercase() } })

    val source = sourceText()
    requireThat("java.net.http" !in source && "HttpClient" !in source && ".openConnection(" !in source)
    requireThat("DPAReport" !in source && "DataDeletionRequest" !in source && "TS7" !in source)
    requireThat("attemptRealProvider" in source && "REAL_PROVIDER_ROUTE_ABSENT" in source)
}

private data class TestCase(
    val name: String,
    val acceptanceCriterion: String,
    val body: () -> Unit,
)

private val TESTS = listOf(
    TestCase("ac1-pipeline-content-handle", "AC1", ::testAc1PipelineContentAndHandle),
    TestCase("ac2-seven-states-received-semantics", "AC2", ::testAc2SevenStatesAndReceivedSemantics),
    TestCase("ac3-retention-purge", "AC3", ::testAc3RetentionAndPurge),
    TestCase("ac4-refusal-receipt-audit-no-route", "AC4", ::testAc4RefusalReceiptsAuditAndNoRoute),
)

private fun testControlMatrixClosure() {
    val required = setOf("AC1", "AC2", "AC3", "AC4")
    requireThat(TESTS.map { it.acceptanceCriterion }.toSet() == required)
    requireThat(TESTS.map { it.name }.toSet().size == TESTS.size)
}

fun main(arguments: Array<String>) {
    val all = TESTS + TestCase("control-matrix-closure", "MATRIX", ::testControlMatrixClosure)
    val selected = when {
        arguments.isEmpty() -> all
        arguments.size == 2 && arguments[0] == "--test" -> all.filter { it.name == arguments[1] }
        else -> error("usage: [--test NAME]")
    }
    requireThat(selected.isNotEmpty()) { "no matching tests" }
    selected.forEach { test ->
        test.body()
        println("PASS ${test.name} ${test.acceptanceCriterion}")
    }
}
