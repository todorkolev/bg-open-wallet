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

private fun service(
    clock: MutableClock = MutableClock(),
    intakeRateLimit: IntakeRateLimit = IntakeRateLimit(),
): SyntheticSupportReporting =
    SyntheticSupportReporting(EXPECTED_PROFILE_ID, RUN_ID, clock, intakeRateLimit)

private fun fields(
    description: String = "Synthetic screen issue with no personal data",
    replyChannel: String = "reply-01@support.bg-open-wallet.test",
): List<SuppliedField> = listOf(
    SuppliedField("category", SuppliedContentClass.USER_SELECTED_REPORT, "TECHNICAL_SUPPORT"),
    SuppliedField("summary", SuppliedContentClass.USER_SELECTED_REPORT, "Synthetic support fixture"),
    SuppliedField("description", SuppliedContentClass.USER_SELECTED_REPORT, description),
    SuppliedField("reply_channel", SuppliedContentClass.USER_REPLY_CHANNEL, replyChannel),
)

/** The BGOW-001.41 accepted stage order. The abuse limit adds no stage to it. */
private val EXPECTED_PIPELINE: List<PipelineStage> = listOf(
    PipelineStage.PREVIEW_AND_ATTACHMENT_AUTHORIZATION,
    PipelineStage.ALLOWLIST,
    PipelineStage.SYNTHETIC_MALWARE_SCAN,
    PipelineStage.REDACT,
    PipelineStage.STRIP_METADATA,
    PipelineStage.SECRET_CHECK,
    PipelineStage.HANDLE_CREATED,
)

/** The instant `n` whole coarse intake windows after the fixture instant. */
private fun window(count: Long): Instant = NOW.plus(INTAKE_RATE_LIMIT_WINDOW.multipliedBy(count))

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
    val clock = MutableClock()
    val support = service(clock)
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
        // The property under test is runtime handle uniqueness, not intake rate.
        // Step into a distinct coarse window per submission so the BGOW-001.157
        // abuse limit can neither mask this BGOW-001.41 proof nor be hidden by
        // it. 63 windows is 5h15m, far inside the 24-hour payload bound, so no
        // record expires and every earlier assertion above still holds.
        clock.now = window((index + 1).toLong())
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

private fun test157Ac1RateLimitedRefusalAndTriggerPrecedence() {
    val support = service(intakeRateLimit = IntakeRateLimit(maxAdmittedPerWindow = 2))
    accepted(support.submit(request(support, "request-157-budget-1")))
    accepted(support.submit(request(support, "request-157-budget-2")))
    val overRate = support.submit(request(support, "request-157-budget-3"))
    refused(overRate, SupportRefusal.RATE_LIMITED)
    requireThat((overRate as SubmissionResult.Refused).pipeline == EXPECTED_PIPELINE.take(1)) {
        "the abuse limit did not decide at the intake gateway: ${overRate.pipeline}"
    }

    // Every existing refusal still fires on its own causal trigger while the
    // intake budget is unspent; the abuse limit replaces none of them.
    val generous = IntakeRateLimit(maxAdmittedPerWindow = 8)

    val replaySupport = service(intakeRateLimit = generous)
    val replayRequest = request(replaySupport, "request-157-replay")
    accepted(replaySupport.submit(replayRequest))
    refused(replaySupport.submit(replayRequest), SupportRefusal.REPLAY)

    val oversizeSupport = service(intakeRateLimit = generous)
    refused(
        oversizeSupport.submit(
            request(
                oversizeSupport,
                "request-157-oversize",
                suppliedFields = fields("x".repeat(EXPECTED_MAX_PAYLOAD_BYTES + 1)),
                suppliedAttachments = emptyList(),
            ),
        ),
        SupportRefusal.OVERSIZE,
    )

    val prohibitedSupport = service(intakeRateLimit = generous)
    refused(
        prohibitedSupport.submit(
            request(prohibitedSupport, "request-157-prohibited", suppliedFields = fields("password=hunter2")),
        ),
        SupportRefusal.PROHIBITED_CONTENT,
    )

    val hiddenSupport = service(intakeRateLimit = generous)
    val shown = attachment("shown.txt")
    val hidden = attachment("hidden.txt")
    refused(
        hiddenSupport.submit(
            request(
                hiddenSupport,
                "request-157-hidden",
                suppliedAttachments = listOf(shown, hidden),
                selectedAttachmentIds = setOf(shown.id),
                submittedAttachments = listOf(shown, hidden),
            ),
        ),
        SupportRefusal.HIDDEN_ATTACHMENT,
    )

    val scopeSupport = service(intakeRateLimit = generous)
    val scoped = accepted(scopeSupport.submit(request(scopeSupport, "request-157-scope")))
    handoffRefused(
        scopeSupport.handoff(scoped.handle, EXPECTED_PROFILE_ID, "wrong-run-000000000000"),
        SupportRefusal.WRONG_PROFILE_RUN,
    )

    val expiryClock = MutableClock()
    val expirySupport = service(expiryClock, generous)
    val expiring = accepted(expirySupport.submit(request(expirySupport, "request-157-expired")))
    expiryClock.now = NOW.plus(Duration.ofHours(24))
    handoffRefused(
        expirySupport.handoff(expiring.handle, EXPECTED_PROFILE_ID, RUN_ID),
        SupportRefusal.EXPIRED_HANDLE,
    )

    val routeAttempt = scopeSupport.attemptRealProvider(URI.create("https://support.example.invalid"))
    requireThat(routeAttempt is RouteAttempt.Refused)
    routeAttempt as RouteAttempt.Refused
    requireThat(routeAttempt.reason == SupportRefusal.REAL_PROVIDER_ROUTE_ABSENT)
}

private fun test157Ac2CoarseWindowWithoutReporterOrTimestampState() {
    // A reporter-partitioned budget would admit all three of these: they differ
    // in request id, reply channel, report text and attachment bytes, which is
    // every reporter-visible signal the adapter can observe at all. A single
    // purpose-local counter refuses the third.
    val reporterSupport = service(intakeRateLimit = IntakeRateLimit(maxAdmittedPerWindow = 2))
    listOf("alpha", "bravo").forEach { reporter ->
        accepted(
            reporterSupport.submit(
                request(
                    reporterSupport,
                    "reporter-$reporter",
                    suppliedFields = fields(
                        "Synthetic report from $reporter",
                        "reply-$reporter@support.bg-open-wallet.test",
                    ),
                    suppliedAttachments = listOf(attachment(content = "attachment for $reporter")),
                ),
            ),
        )
    }
    refused(
        reporterSupport.submit(
            request(
                reporterSupport,
                "reporter-charlie",
                suppliedFields = fields(
                    "Synthetic report from charlie",
                    "reply-charlie@support.bg-open-wallet.test",
                ),
                suppliedAttachments = listOf(attachment(content = "attachment for charlie")),
            ),
        ),
        SupportRefusal.RATE_LIMITED,
    )

    // The window is an absolute coarse bucket, not an interval anchored on the
    // first observed request. An implementation that stored the request instant
    // and reset at "first admission plus window" would still refuse below.
    requireThat(Math.floorMod(NOW.epochSecond, INTAKE_RATE_LIMIT_WINDOW.seconds) == 0L) {
        "the fixture instant must sit on a coarse window boundary for this proof"
    }
    val boundaryClock = MutableClock(window(1).minusSeconds(1))
    val boundarySupport = service(boundaryClock, IntakeRateLimit(maxAdmittedPerWindow = 1))
    accepted(boundarySupport.submit(request(boundarySupport, "boundary-late-in-window")))
    refused(
        boundarySupport.submit(request(boundarySupport, "boundary-still-in-window")),
        SupportRefusal.RATE_LIMITED,
    )
    boundaryClock.now = window(1)
    accepted(boundarySupport.submit(request(boundarySupport, "boundary-next-window")))

    // Exactly one coarse window is ever retained, so no cross-window identifier
    // accumulates. A per-window map would grow to twelve here.
    val sweepClock = MutableClock()
    val sweepSupport = service(sweepClock, IntakeRateLimit(maxAdmittedPerWindow = 1))
    requireThat(sweepSupport.intakeWindowsRetained() == 0) {
        "the limiter held window state before any submission"
    }
    repeat(12) { index ->
        sweepClock.now = window((index + 1).toLong())
        accepted(sweepSupport.submit(request(sweepSupport, "sweep-$index")))
        requireThat(sweepSupport.intakeWindowsRetained() == 1) {
            "the limiter retained more than one coarse window after ${index + 1} rolls"
        }
    }
}

private fun test157Ac3WindowTtlDistinctFromRetentionBounds() {
    // The limiter TTL cannot be configured into the retention bounds at all.
    requireThat(runCatching { IntakeRateLimit(window = Duration.ofHours(24)) }.isFailure) {
        "an intake window at the payload retention bound was accepted"
    }
    requireThat(runCatching { IntakeRateLimit(window = Duration.ofDays(30)) }.isFailure) {
        "an intake window at the metadata retention bound was accepted"
    }

    val clock = MutableClock()
    val support = service(clock, IntakeRateLimit(maxAdmittedPerWindow = 1))
    requireThat(support.intakeRateLimit.window < support.storagePolicy.payloadRetention)
    val first = accepted(support.submit(request(support, "ttl-first")))
    refused(support.submit(request(support, "ttl-over-rate")), SupportRefusal.RATE_LIMITED)

    // Rolling only the limiter window restores the budget and moves nothing in
    // the 24-hour payload or 30-day metadata bounds.
    clock.now = window(1)
    accepted(support.submit(request(support, "ttl-next-window")))
    val snapshot = requireNotNull(support.snapshot(first.handle))
    requireThat(snapshot.state == HandoffState.QUEUED) { "the limiter TTL moved a handoff state" }
    requireThat(snapshot.payload != null) { "the limiter TTL purged a payload" }
    requireThat(snapshot.expiresAt == NOW.plus(Duration.ofHours(24)))
    requireThat(snapshot.purgeAt == NOW.plus(Duration.ofHours(48)))
    requireThat(snapshot.metadataExpiresAt == NOW.plus(Duration.ofDays(30)))
    requireThat(support.expireAndPurge().isEmpty()) { "a retention sweep fired at the limiter TTL" }
    requireThat(support.metadataRecordCount() == 2)

    // The converse holds too: a retention sweep is not a limiter reset.
    val sweepSupport = service(intakeRateLimit = IntakeRateLimit(maxAdmittedPerWindow = 1))
    accepted(sweepSupport.submit(request(sweepSupport, "sweep-ttl-first")))
    requireThat(sweepSupport.expireAndPurge().isEmpty())
    refused(sweepSupport.submit(request(sweepSupport, "sweep-ttl-second")), SupportRefusal.RATE_LIMITED)
}

private fun test157Ac4PreviewReachableAndRefusalRetryable() {
    val clock = MutableClock()
    val support = service(clock, IntakeRateLimit(maxAdmittedPerWindow = 1))
    accepted(support.submit(request(support, "ac4-spends-the-budget")))

    // The deliberate preview and its attachment authorization stay reachable and
    // operable while the limit is active.
    val retryFields = fields("Synthetic accessible retry report")
    val retryAttachments = listOf(attachment("retry.txt", content = "synthetic retry attachment"))
    val preview = support.preview(
        retryFields,
        retryAttachments,
        retryFields.map { it.id }.toSet(),
        retryAttachments.map { it.id }.toSet(),
    )
    requireThat(preview.notice == SyntheticSupportNotice()) { "the purpose notice became unreachable under the limit" }
    requireThat(preview.renderedFields.map { it.id } == retryFields.map { it.id })
    requireThat(preview.renderedAttachments.single().id == "retry.txt")
    val retryRequest = SubmissionRequest(
        requestId = "ac4-retryable-request",
        profileId = EXPECTED_PROFILE_ID,
        runId = RUN_ID,
        preview = preview,
        attachmentAuthorization = support.authorizeAttachments(preview),
        fields = retryFields,
        attachments = retryAttachments,
    )

    val refusal = support.submit(retryRequest)
    refused(refusal, SupportRefusal.RATE_LIMITED)
    requireThat((refusal as SubmissionResult.Refused).pipeline == EXPECTED_PIPELINE.take(1)) {
        "the refusal was not decided at the intake gateway: ${refusal.pipeline}"
    }

    // The refused attempt claimed no request key, so the very same preview,
    // authorization and request id complete once the window rolls.
    clock.now = window(1)
    val retried = accepted(support.submit(retryRequest))
    requireThat(
        handoffAccepted(support.handoff(retried.handle, EXPECTED_PROFILE_ID, RUN_ID))
            .receipts.map { it.state } == listOf(HandoffState.HANDED_OFF, HandoffState.RECEIVED),
    ) { "the retried submission did not complete the handoff" }

    // Repeated over-rate attempts neither extend the window nor escalate into a
    // longer lockout, so the retry path stays predictable.
    val penaltyClock = MutableClock()
    val penaltySupport = service(penaltyClock, IntakeRateLimit(maxAdmittedPerWindow = 1))
    accepted(penaltySupport.submit(request(penaltySupport, "penalty-first")))
    repeat(5) { index ->
        penaltyClock.now = NOW.plusSeconds(10L * (index + 1))
        refused(
            penaltySupport.submit(request(penaltySupport, "penalty-retry-$index")),
            SupportRefusal.RATE_LIMITED,
        )
    }
    penaltyClock.now = window(1)
    accepted(penaltySupport.submit(request(penaltySupport, "penalty-after-window")))
}

private fun test157Ac5HandoffBehaviorPreservedUnderActiveLimit() {
    val clock = MutableClock()
    val support = service(clock, IntakeRateLimit(maxAdmittedPerWindow = 2))
    val sentinel = "unique ac5 report body sentinel"
    val first = accepted(support.submit(request(support, "ac5-first", suppliedFields = fields(sentinel))))
    requireThat(first.pipeline == EXPECTED_PIPELINE) {
        "the abuse limit changed the accepted stage order: ${first.pipeline}"
    }
    requireThat(Base64.getUrlDecoder().decode(first.handle.value()).size == 16)

    val receipts = handoffAccepted(support.handoff(first.handle, EXPECTED_PROFILE_ID, RUN_ID)).receipts
    requireThat(receipts.map { it.state } == listOf(HandoffState.HANDED_OFF, HandoffState.RECEIVED))
    requireThat(receipts.last() is ReceivedReceipt)
    // One-time handle semantics survive with intake budget still available.
    handoffRefused(support.handoff(first.handle, EXPECTED_PROFILE_ID, RUN_ID), SupportRefusal.REPLAY)

    val audit = support.auditRecords()
    requireThat(audit.map { it.fromState to it.toState } == listOf(
        null to HandoffState.QUEUED,
        HandoffState.QUEUED to HandoffState.HANDED_OFF,
        HandoffState.HANDED_OFF to HandoffState.RECEIVED,
    ))
    requireThat(
        audit.none { record ->
            listOf(sentinel, "rate", "window", "reporter", "admitted")
                .any { token -> token in record.toString().lowercase() }
        },
    ) { "the abuse limit leaked intake state into the payload-free audit" }

    accepted(support.submit(request(support, "ac5-second")))
    refused(support.submit(request(support, "ac5-over-rate")), SupportRefusal.RATE_LIMITED)

    // The full seven-state lifecycle of the admitted records is untouched.
    clock.now = NOW.plus(Duration.ofHours(24))
    requireThat(support.expireAndPurge().map { it.state }.toSet() == setOf(HandoffState.EXPIRED))
    clock.now = NOW.plus(Duration.ofHours(48))
    requireThat(support.expireAndPurge().map { it.state }.toSet() == setOf(HandoffState.DELETED))
    clock.now = NOW.plus(Duration.ofDays(30))
    support.expireAndPurge()
    requireThat(support.metadataRecordCount() == 0 && support.auditRecords().isEmpty())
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
    TestCase(
        "intake-rate-limited-refusal-and-trigger-precedence",
        "157-AC1",
        ::test157Ac1RateLimitedRefusalAndTriggerPrecedence,
    ),
    TestCase(
        "intake-coarse-window-without-reporter-or-timestamp-state",
        "157-AC2",
        ::test157Ac2CoarseWindowWithoutReporterOrTimestampState,
    ),
    TestCase(
        "intake-window-ttl-distinct-from-retention-bounds",
        "157-AC3",
        ::test157Ac3WindowTtlDistinctFromRetentionBounds,
    ),
    TestCase(
        "intake-preview-reachable-and-refusal-retryable",
        "157-AC4",
        ::test157Ac4PreviewReachableAndRefusalRetryable,
    ),
    TestCase(
        "handoff-behavior-preserved-under-active-limit",
        "157-AC5",
        ::test157Ac5HandoffBehaviorPreservedUnderActiveLimit,
    ),
    TestCase(
        "linear-redaction-and-early-oversize-rejection",
        "AC4",
        ::testLinearRedactionAndEarlyOversizeRejection,
    ),
    TestCase(
        "exif-stripping-pipeline-bypass-regression",
        "AC1",
        ::testExifStrippingPipelineBypassRegression,
    ),
    TestCase(
        "preview-digest-attachment-smuggling-regression",
        "AC1",
        ::testPreviewDigestAttachmentSmugglingRegression,
    ),
    TestCase(
        "broad-private-key-pem-headers-regression",
        "AC1",
        ::testBroadPrivateKeyPemHeadersRegression,
    ),
    TestCase(
        "store-capacity-cap-and-inline-eviction-regression",
        "AC3",
        ::testStoreCapacityCapAndInlineEvictionRegression,
    ),
    TestCase(
        "expire-purge-replay-key-race-regression",
        "AC3",
        ::testExpirePurgeReplayKeyRaceRegression,
    ),
    TestCase(
        "attachment-metadata-key-secret-and-bulgarian-email-redaction-regression",
        "AC1",
        ::testAttachmentMetadataKeySecretAndBulgarianEmailRedactionRegression,
    ),
    TestCase(
        "utf8-plain-text-attachment-redaction-regression",
        "AC1",
        ::testUtf8PlainTextAttachmentRedactionRegression,
    ),
)

private fun testExifStrippingPipelineBypassRegression() {
    // 1. Split email across EXIF{} is redacted after stripping and 7-stage pipeline is preserved.
    val emailSupport = service()
    val emailAttachment = attachment(content = "contact reporter@exEXIF{}ample.com for follow-up")
    val emailAccepted = accepted(
        emailSupport.submit(
            request(emailSupport, "request-split-email", suppliedAttachments = listOf(emailAttachment)),
        ),
    )
    requireThat(emailAccepted.pipeline == EXPECTED_PIPELINE) {
        "pipeline drifted: ${emailAccepted.pipeline}"
    }
    val emailStored = requireNotNull(emailSupport.snapshot(emailAccepted.handle)?.payload)
        .attachments.single().content().toString(Charsets.ISO_8859_1)
    requireThat("reporter@example.com" !in emailStored && "[REDACTED]" in emailStored && "EXIF{" !in emailStored) {
        "split email survived EXIF stripping: $emailStored"
    }

    // 2. Nested EXEXIF{}IF{gps=42,23} is stripped to fixed point.
    val nestedSupport = service()
    val nestedAttachment = attachment(content = "JPEG EXEXIF{}IF{gps=42,23} visible pixels")
    val nestedAccepted = accepted(
        nestedSupport.submit(
            request(nestedSupport, "request-nested-exif", suppliedAttachments = listOf(nestedAttachment)),
        ),
    )
    requireThat(nestedAccepted.pipeline == EXPECTED_PIPELINE)
    val nestedStored = requireNotNull(nestedSupport.snapshot(nestedAccepted.handle)?.payload)
        .attachments.single().content().toString(Charsets.ISO_8859_1)
    requireThat("EXIF{" !in nestedStored && "gps" !in nestedStored && "visible pixels" in nestedStored) {
        "nested EXIF survived stripping: $nestedStored"
    }

    // 3. Unclosed EXIF{ and deeply nested (>16 layers) EXIF fail closed with PROHIBITED_CONTENT.
    val unclosedSupport = service()
    refused(
        unclosedSupport.submit(
            request(unclosedSupport, "request-unclosed-exif", suppliedAttachments = listOf(attachment(content = "JPEG EXIF{gps=42,23"))),
        ),
        SupportRefusal.PROHIBITED_CONTENT,
    )
    requireThat(unclosedSupport.metadataRecordCount() == 0)

    val deepPrefix = "EX".repeat(20)
    val deepSuffix = "IF{}".repeat(20)
    val deepSupport = service()
    refused(
        deepSupport.submit(
            request(deepSupport, "request-deep-exif", suppliedAttachments = listOf(attachment(content = "${deepPrefix}EXIF{}$deepSuffix"))),
        ),
        SupportRefusal.PROHIBITED_CONTENT,
    )
    requireThat(deepSupport.metadataRecordCount() == 0)

    // 4. Split prohibited marker (credentialEXIF{}subject) is rejected with PROHIBITED_CONTENT.
    val markerSupport = service()
    val markerResult = markerSupport.submit(
        request(
            markerSupport,
            "request-split-marker",
            suppliedAttachments = listOf(attachment(content = "{\"credentialEXIF{}subject\":{\"given_name\":\"Synthetic\"}}")),
        ),
    )
    refused(markerResult, SupportRefusal.PROHIBITED_CONTENT)
    requireThat((markerResult as SubmissionResult.Refused).pipeline == EXPECTED_PIPELINE.take(5)) {
        "split marker was not caught at secretCheck: ${markerResult.pipeline}"
    }
    requireThat(markerSupport.metadataRecordCount() == 0)

    // 5. Split SYNTHETIC_BAD_SIGNATURE across EXIF{} is rejected with PROHIBITED_CONTENT.
    val splitBadSignature = BAD_SIGNATURE.substring(0, 15) + "EXIF{}" + BAD_SIGNATURE.substring(15)
    val malwareSupport = service()
    val malwareResult = malwareSupport.submit(
        request(
            malwareSupport,
            "request-split-malware",
            suppliedAttachments = listOf(attachment(content = splitBadSignature)),
        ),
    )
    refused(malwareResult, SupportRefusal.PROHIBITED_CONTENT)
    requireThat((malwareResult as SubmissionResult.Refused).pipeline == EXPECTED_PIPELINE.take(5)) {
        "split malware signature was not caught at secretCheck: ${malwareResult.pipeline}"
    }
    requireThat(malwareSupport.metadataRecordCount() == 0)
}

private fun testLinearRedactionAndEarlyOversizeRejection() {
    requireThat(redactText("contact alice.test+1@sub.example.org and bob@example.co.uk.") == "contact [REDACTED] and [REDACTED].")
    requireThat(redactText("invalid a@.com and @example.com") == "invalid a@.com and @example.com")
    val hostile = "a".repeat(600_000)
    val startNanos = System.nanoTime()
    requireThat(redactText(hostile) == hostile)
    val elapsedMs = (System.nanoTime() - startNanos) / 1_000_000L
    requireThat(elapsedMs < 100L) { "linear email redaction took ${elapsedMs}ms" }

    val support = service()
    val smallPreview = support.preview(fields("small"), emptyList(), fields("small").map { it.id }.toSet(), emptySet())
    val oversizedWithMarker = fields("full_credential:" + "x".repeat(EXPECTED_MAX_PAYLOAD_BYTES + 1))
    val oversizedRequest = SubmissionRequest(
        requestId = "request-oversize-early",
        profileId = EXPECTED_PROFILE_ID,
        runId = RUN_ID,
        preview = smallPreview,
        attachmentAuthorization = support.authorizeAttachments(smallPreview),
        fields = oversizedWithMarker,
        attachments = emptyList(),
    )
    // Size check must fire before marker scanning and preview digest hashing.
    refused(support.submit(oversizedRequest), SupportRefusal.OVERSIZE)
}

private fun testPreviewDigestAttachmentSmugglingRegression() {
    val support = service()
    val suppliedFields = fields()
    val previewAttachments = listOf(
        attachment(
            id = "A1",
            mediaType = "text/plain",
            content = "clean-1",
            metadata = mapOf("A2" to "text/plain", "USER_SELECTED_ATTACHMENT" to "smuggled-body"),
        ),
        attachment(
            id = "A2",
            mediaType = "text/plain",
            content = "clean-2",
            metadata = emptyMap(),
        ),
    )
    val smuggledAttachments = listOf(
        attachment(
            id = "A1",
            mediaType = "text/plain",
            content = "clean-1",
            metadata = emptyMap(),
        ),
        attachment(
            id = "A2",
            mediaType = "text/plain",
            content = "smuggled-body",
            metadata = mapOf("A2" to "text/plain", "USER_SELECTED_ATTACHMENT" to "clean-2"),
        ),
    )
    val preview = support.preview(
        suppliedFields,
        previewAttachments,
        suppliedFields.map { it.id }.toSet(),
        setOf("A1", "A2"),
    )
    val smuggledPreview = support.preview(
        suppliedFields,
        smuggledAttachments,
        suppliedFields.map { it.id }.toSet(),
        setOf("A1", "A2"),
    )
    requireThat(preview.digest != smuggledPreview.digest) {
        "previewDigest collided across attachment metadata/content smuggling boundary"
    }
    val smuggledRequest = SubmissionRequest(
        requestId = "request-smuggle-adp01",
        profileId = EXPECTED_PROFILE_ID,
        runId = RUN_ID,
        preview = preview,
        attachmentAuthorization = support.authorizeAttachments(preview),
        fields = suppliedFields,
        attachments = smuggledAttachments,
    )
    refused(support.submit(smuggledRequest), SupportRefusal.HIDDEN_ATTACHMENT)
    requireThat(support.metadataRecordCount() == 0) { "smuggled request reached storage" }
}

private fun testBroadPrivateKeyPemHeadersRegression() {
    val headers = listOf(
        "-----BEGIN ENCRYPTED PRIVATE KEY-----\nSYNTHETIC_FIXTURE_ONLY\n-----END ENCRYPTED PRIVATE KEY-----",
        "-----BEGIN DSA PRIVATE KEY-----\nSYNTHETIC_FIXTURE_ONLY\n-----END DSA PRIVATE KEY-----",
        "-----BEGIN PGP PRIVATE KEY BLOCK-----\nSYNTHETIC_FIXTURE_ONLY\n-----END PGP PRIVATE KEY BLOCK-----",
        "-----BEGIN SSH2 ENCRYPTED PRIVATE KEY-----\nSYNTHETIC_FIXTURE_ONLY\n-----END SSH2 ENCRYPTED PRIVATE KEY-----",
        "-----begin private key-----\nSYNTHETIC_FIXTURE_ONLY\n-----end private key-----",
    )
    headers.forEachIndexed { index, pem ->
        val candidate = service()
        val result = candidate.submit(
            request(candidate, "request-pem-$index", suppliedFields = fields(pem)),
        )
        refused(result, SupportRefusal.PROHIBITED_CONTENT)
        requireThat(candidate.metadataRecordCount() == 0) { "PEM header $index reached storage" }
    }
}

private fun testStoreCapacityCapAndInlineEvictionRegression() {
    val clock = MutableClock()
    val support = SyntheticSupportReporting(
        EXPECTED_PROFILE_ID,
        RUN_ID,
        clock,
        intakeRateLimit = IntakeRateLimit(maxAdmittedPerWindow = 10),
        maxEntries = 2,
    )
    accepted(support.submit(request(support, "cap-1")))
    accepted(support.submit(request(support, "cap-2")))
    refused(support.submit(request(support, "cap-3-full")), SupportRefusal.RATE_LIMITED)
    requireThat(support.metadataRecordCount() == 2) { "store exceeded maxEntries" }

    // Advance past 30-day metadata retention: inline eviction frees slots so the next submission succeeds.
    clock.now = NOW.plus(Duration.ofDays(30))
    accepted(support.submit(request(support, "cap-3-full")))
    requireThat(support.metadataRecordCount() == 1) {
        "inline eviction did not purge expired metadata entries: count=${support.metadataRecordCount()}"
    }
}

private fun testExpirePurgeReplayKeyRaceRegression() {
    val clock = MutableClock()
    val support = SyntheticSupportReporting(
        EXPECTED_PROFILE_ID,
        RUN_ID,
        clock,
        intakeRateLimit = IntakeRateLimit(maxAdmittedPerWindow = 1000),
    )
    val executor = java.util.concurrent.Executors.newFixedThreadPool(4)
    try {
        repeat(40) { round ->
            val reqId = "race-req-$round"
            val firstReq = request(support, reqId, suppliedFields = fields("first body $round"), suppliedAttachments = emptyList())
            accepted(support.submit(firstReq))
            clock.now = clock.now.plus(Duration.ofDays(30))
            val secondReq = request(support, reqId, suppliedFields = fields("second body $round"), suppliedAttachments = emptyList())

            val startLatch = java.util.concurrent.CountDownLatch(1)
            val purger1 = executor.submit<List<HandoffReceipt>> {
                startLatch.await()
                support.expireAndPurge()
            }
            val purger2 = executor.submit<List<HandoffReceipt>> {
                startLatch.await()
                support.expireAndPurge()
            }
            val resubmitter = executor.submit<SubmissionResult> {
                startLatch.await()
                support.submit(secondReq)
            }
            startLatch.countDown()
            purger1.get()
            purger2.get()
            val secondOutcome = resubmitter.get()
            if (secondOutcome is SubmissionResult.Accepted) {
                // Once the new submission succeeded, its live replay key must still block replays.
                refused(support.submit(secondReq), SupportRefusal.REPLAY)
            }
            // Advance past retention of round's live record and clean up.
            clock.now = clock.now.plus(Duration.ofDays(31))
            support.expireAndPurge()
        }
    } finally {
        executor.shutdownNow()
    }
}

private fun testAttachmentMetadataKeySecretAndBulgarianEmailRedactionRegression() {
    // 1. Secret embedded in attachment metadata KEY (not just value) is refused with PROHIBITED_CONTENT.
    val keySecretSupport = service()
    val keySecretAttachment = attachment(
        id = "meta-key-secret.txt",
        content = "harmless body",
        metadata = mapOf("password=hunter2" to "benign-value"),
    )
    val keySecretResult = keySecretSupport.submit(
        request(keySecretSupport, "request-meta-key-secret", suppliedAttachments = listOf(keySecretAttachment)),
    )
    refused(keySecretResult, SupportRefusal.PROHIBITED_CONTENT)
    requireThat(keySecretSupport.metadataRecordCount() == 0) { "secret in metadata key reached storage" }

    val pemKeySupport = service()
    val pemKeyAttachment = attachment(
        id = "meta-pem-key.txt",
        content = "harmless body",
        metadata = mapOf("-----BEGIN EC PRIVATE KEY-----" to "x"),
    )
    refused(
        pemKeySupport.submit(
            request(pemKeySupport, "request-meta-pem-key", suppliedAttachments = listOf(pemKeyAttachment)),
        ),
        SupportRefusal.PROHIBITED_CONTENT,
    )
    requireThat(pemKeySupport.metadataRecordCount() == 0)

    // 2. Bulgarian Unicode (.бг) and Punycode (.xn--90ae) emails are completely redacted.
    requireThat(redactText("contact user@пример.бг now") == "contact [REDACTED] now") {
        "Unicode .бг email not redacted: ${redactText("contact user@пример.бг now")}"
    }
    requireThat(redactText("contact иван@пример.бг.") == "contact [REDACTED].") {
        "Unicode local+.бг email not redacted: ${redactText("contact иван@пример.бг.")}"
    }
    requireThat(redactText("contact user@example.xn--90ae now") == "contact [REDACTED] now") {
        "Punycode .xn--90ae email not redacted: ${redactText("contact user@example.xn--90ae now")}"
    }
    requireThat(redactText("contact user@xn--e1afmkfd.xn--90ae.") == "contact [REDACTED].") {
        "Punycode domain+TLD email not redacted: ${redactText("contact user@xn--e1afmkfd.xn--90ae.")}"
    }
    val bgSupport = service()
    val bgAccepted = accepted(
        bgSupport.submit(
            request(
                bgSupport,
                "request-bg-email-redaction",
                suppliedFields = fields("Подател: user@пример.бг и user@example.xn--90ae"),
                suppliedAttachments = emptyList(),
            ),
        ),
    )
    val bgStoredDesc = requireNotNull(bgSupport.snapshot(bgAccepted.handle)?.payload?.fields?.get("description"))
    requireThat("пример.бг" !in bgStoredDesc && "xn--90ae" !in bgStoredDesc && bgStoredDesc == "Подател: [REDACTED] и [REDACTED]") {
        "Bulgarian/Punycode emails survived redaction in stored report: $bgStoredDesc"
    }
}

private fun testUtf8PlainTextAttachmentRedactionRegression() {
    // 1. UTF-8 text/plain attachment containing Bulgarian/Cyrillic emails is fully redacted.
    val utf8Support = service()
    val utf8Attachment = SuppliedAttachment(
        id = "contacts-bg.txt",
        mediaType = "text/plain",
        content = "Податели: user@пример.бг, user@example.бг и иван@example.com. Скрит: user@приEXIF{gps=42}мер.бг"
            .toByteArray(Charsets.UTF_8),
        metadata = emptyMap(),
        contentClass = SuppliedContentClass.USER_SELECTED_ATTACHMENT,
    )
    val utf8Accepted = accepted(
        utf8Support.submit(
            request(
                utf8Support,
                "request-utf8-plain-text-attachment",
                suppliedAttachments = listOf(utf8Attachment),
            ),
        ),
    )
    val storedUtf8Text = requireNotNull(utf8Support.snapshot(utf8Accepted.handle)?.payload)
        .attachments.single().content().toString(Charsets.UTF_8)
    requireThat(
        storedUtf8Text == "Податели: [REDACTED], [REDACTED] и [REDACTED]. Скрит: [REDACTED]",
    ) {
        "UTF-8 text/plain attachment emails were not fully redacted: $storedUtf8Text"
    }
    listOf("user@пример.бг", "user@example.бг", "иван@example.com", "пример.бг", "example.бг", "иван@", "EXIF{").forEach { token ->
        requireThat(token !in storedUtf8Text) { "residual token '$token' survived in UTF-8 text/plain attachment: $storedUtf8Text" }
    }

    // 2. Binary media types (image/jpeg) preserve raw non-UTF-8 bytes losslessly via ISO-8859-1 round-trip.
    val binarySupport = service()
    val rawJpegBytes = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte(), 0xE0.toByte(), 0x80.toByte(), 0xFE.toByte())
    val binaryAttachment = SuppliedAttachment(
        id = "photo.jpg",
        mediaType = "image/jpeg",
        content = rawJpegBytes,
        metadata = emptyMap(),
        contentClass = SuppliedContentClass.USER_SELECTED_ATTACHMENT,
    )
    val binaryAccepted = accepted(
        binarySupport.submit(
            request(
                binarySupport,
                "request-binary-jpeg-preserve",
                suppliedAttachments = listOf(binaryAttachment),
            ),
        ),
    )
    val storedBinaryBytes = requireNotNull(binarySupport.snapshot(binaryAccepted.handle)?.payload)
        .attachments.single().content()
    requireThat(storedBinaryBytes.contentEquals(rawJpegBytes)) {
        "binary image/jpeg bytes did not round-trip losslessly"
    }

    // 3. Invalid UTF-8 bytes in text/plain fall back to ISO-8859-1 without failing and still redact ASCII emails.
    val fallbackSupport = service()
    val malformedUtf8Bytes = byteArrayOf(0xFF.toByte(), 0xFE.toByte(), 0x20) + "user@example.com".toByteArray(Charsets.US_ASCII)
    val fallbackAttachment = SuppliedAttachment(
        id = "latin1.txt",
        mediaType = "text/plain",
        content = malformedUtf8Bytes,
        metadata = emptyMap(),
        contentClass = SuppliedContentClass.USER_SELECTED_ATTACHMENT,
    )
    val fallbackAccepted = accepted(
        fallbackSupport.submit(
            request(
                fallbackSupport,
                "request-invalid-utf8-fallback",
                suppliedAttachments = listOf(fallbackAttachment),
            ),
        ),
    )
    val storedFallback = requireNotNull(fallbackSupport.snapshot(fallbackAccepted.handle)?.payload)
        .attachments.single().content()
    val expectedFallback = byteArrayOf(0xFF.toByte(), 0xFE.toByte(), 0x20) + "[REDACTED]".toByteArray(Charsets.US_ASCII)
    requireThat(storedFallback.contentEquals(expectedFallback)) {
        "malformed UTF-8 text/plain fallback did not preserve prefix or redact ASCII email"
    }

    // 4. Re-decode as UTF-8 after EXIF stripping when non-UTF-8 bytes lived inside EXIF{...} or split a multi-byte char.
    val exifInvalidBytes = "user@пример.бг EXIF{".toByteArray(Charsets.UTF_8) +
        byteArrayOf(0xFF.toByte()) +
        "}".toByteArray(Charsets.UTF_8)
    val exifSplitCharBytes = "user@".toByteArray(Charsets.UTF_8) +
        byteArrayOf(0xD0.toByte()) +
        "EXIF{gps=1}".toByteArray(Charsets.US_ASCII) +
        byteArrayOf(0xBF.toByte()) +
        "ример.бг".toByteArray(Charsets.UTF_8)
    val exifCorruptedLeadBytes = "a@b.comб user@пример.бг EXIF{".toByteArray(Charsets.UTF_8) +
        byteArrayOf(0xFF.toByte()) +
        "}".toByteArray(Charsets.UTF_8)
    val exifSubDomainLeakBytes = "user@sub.bg.пример.бг EXIF{".toByteArray(Charsets.UTF_8) +
        byteArrayOf(0xFF.toByte()) +
        "}".toByteArray(Charsets.UTF_8)
    val exifLocalLeakBytes = "иван.petrov@example.com EXIF{".toByteArray(Charsets.UTF_8) +
        byteArrayOf(0xFF.toByte()) +
        "}".toByteArray(Charsets.UTF_8)
    val exifDotTldBypassBytes = "a@b.EXIF{".toByteArray(Charsets.UTF_8) +
        byteArrayOf(0xFF.toByte()) +
        "} user@пример.бг".toByteArray(Charsets.UTF_8)
    listOf(
        "exif-invalid.txt" to exifInvalidBytes,
        "exif-split.txt" to exifSplitCharBytes,
        "exif-corrupted-lead.txt" to exifCorruptedLeadBytes,
        "exif-subdomain-leak.txt" to exifSubDomainLeakBytes,
        "exif-local-leak.txt" to exifLocalLeakBytes,
        "exif-dot-tld.txt" to exifDotTldBypassBytes,
    ).forEachIndexed { idx, (name, raw) ->
        val s = service()
        val att = SuppliedAttachment(
            id = name,
            mediaType = "text/plain",
            content = raw,
            metadata = emptyMap(),
            contentClass = SuppliedContentClass.USER_SELECTED_ATTACHMENT,
        )
        val acc = accepted(s.submit(request(s, "request-post-strip-utf8-$idx", suppliedAttachments = listOf(att))))
        val stored = requireNotNull(s.snapshot(acc.handle)?.payload).attachments.single().content().toString(Charsets.UTF_8)
        listOf("пример.бг", "user@", "иван", "EXIF{").forEach { leaked ->
            requireThat(leaked !in stored) {
                "post-EXIF-strip UTF-8 email bypass leaked '$leaked' in $name: $stored"
            }
        }
        requireThat("[REDACTED]" in stored) { "missing redaction marker in $name: $stored" }
    }
}

private fun testControlMatrixClosure() {
    // The BGOW-001.41 criteria keep their original labels; the BGOW-001.157
    // criteria are labelled separately so neither task's obligations can be
    // discharged by the other task's test.
    val required = setOf(
        "AC1",
        "AC2",
        "AC3",
        "AC4",
        "157-AC1",
        "157-AC2",
        "157-AC3",
        "157-AC4",
        "157-AC5",
    )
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
