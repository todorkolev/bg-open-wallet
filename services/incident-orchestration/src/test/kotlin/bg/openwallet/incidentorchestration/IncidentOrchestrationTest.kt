package bg.openwallet.incidentorchestration

import java.io.BufferedOutputStream
import java.io.DataOutputStream
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset
import java.util.concurrent.TimeUnit

private class MutableClock(var now: Instant) { fun read(): Instant = now }

private data class Fixture(
    val directory: Path,
    val statePath: Path,
    val clock: MutableClock,
    val service: SyntheticIncidentOrchestration,
) : AutoCloseable {
    override fun close() {
        service.close()
        Files.deleteIfExists(directory.resolve(JOURNAL_LOCK_FILE))
        Files.deleteIfExists(statePath)
        Files.deleteIfExists(directory)
    }
}

private fun fixture(at: Instant = Instant.parse("2026-01-31T10:00:00Z")): Fixture {
    val directory = Files.createTempDirectory("svc-incident-")
    val statePath = directory.resolve("state.snapshot")
    val clock = MutableClock(at)
    return Fixture(directory, statePath, clock, SyntheticIncidentOrchestration(statePath, clock::read))
}

private fun seedDecisionPending(fixture: Fixture): FourEyesApproval {
    check(fixture.service.intake("cmd-detect", IncidentAlert("case-001", "wallet-solution-v3", "possible compromise")) is CommandResult.Accepted)
    check(fixture.service.assess(
        "cmd-assess",
        "case-001",
        IncidentAssessment(ReliabilityImpact.UNDETERMINED, "solution-and-validation-mechanism", NamedRole("reviewer-a", "ASSESSOR"), true),
    ) is CommandResult.Accepted)
    return FourEyesApproval("synthetic-owner-a", NamedRole("maker-a", "INCIDENT_MAKER"), NamedRole("checker-b", "INCIDENT_CHECKER"))
}

private fun expectRefusal(expected: IncidentRefusal, result: CommandResult) {
    check(result == CommandResult.Refused(expected)) { "expected refusal $expected, got $result" }
}

private fun ac1ImmutableTimelineAlertNeverBreach() = fixture().use { f ->
    val alert = IncidentAlert("case-001", "wallet-solution-v3", "alert facts, not a conclusion")
    check(f.service.intake("cmd-detect", alert) is CommandResult.Accepted)
    check(f.service.state("case-001") == WorkflowState.ASSESSING)
    val detection = f.service.journal().first()
    check(detection.metadata["alert_class"] == "POSSIBLE_COMPROMISE_ALERT")
    check(detection.metadata["legal_conclusion"] == "NOT_DETERMINED")
    check(f.service.journal().none { it.metadata["project_state"] == "BREACH" })
    check(f.service.assess(
        "cmd-assess",
        "case-001",
        IncidentAssessment(ReliabilityImpact.AFFECTED, "solution and validation mechanism", NamedRole("reviewer-a", "ASSESSOR"), true),
    ) is CommandResult.Accepted)
    check(f.service.journal().single { it.kind == "ASSESSMENT" }.metadata["breach_verdict"] == "NOT_REPRESENTABLE")
    check(f.service.intake("cmd-detect", alert) is CommandResult.Replayed)
    expectRefusal(
        IncidentRefusal.DUPLICATE_COMMAND_CONFLICT,
        f.service.intake("cmd-detect", alert.copy(possibleCompromiseDescription = "different facts")),
    )
    check(SyntheticIncidentOrchestration::class.java.methods.none { it.name.contains("deleteCase", ignoreCase = true) })
    check(f.service.verifyEvidenceLineage())
}

private fun ac2NamedDistinctFourEyes() = fixture().use { f ->
    val valid = seedDecisionPending(f)
    expectRefusal(
        IncidentRefusal.MISSING_NAMED_AUTHORITY,
        f.service.decide("missing-owner", "case-001", "decision-x", SyntheticDecisionValue.SYNTHETIC_ONLY_SUSPEND, valid.copy(decisionOwner = "")),
    )
    expectRefusal(
        IncidentRefusal.FOUR_EYES_ROLE_COLLISION,
        f.service.decide(
            "same-role", "case-001", "decision-x", SyntheticDecisionValue.SYNTHETIC_ONLY_SUSPEND,
            valid.copy(checker = NamedRole("checker-b", "INCIDENT_MAKER")),
        ),
    )
    expectRefusal(
        IncidentRefusal.FOUR_EYES_ACTOR_COLLISION,
        f.service.decide(
            "same-actor", "case-001", "decision-x", SyntheticDecisionValue.SYNTHETIC_ONLY_SUSPEND,
            valid.copy(checker = NamedRole("maker-a", "INCIDENT_CHECKER")),
        ),
    )
    check(f.service.decide("valid-decision", "case-001", "decision-001", SyntheticDecisionValue.SYNTHETIC_ONLY_SUSPEND, valid) is CommandResult.Accepted)
    check(f.service.state("case-001") == WorkflowState.SUSPENDED)
    check(f.service.decide("valid-decision", "case-001", "decision-001", SyntheticDecisionValue.SYNTHETIC_ONLY_SUSPEND, valid) is CommandResult.Replayed)
    val record = f.service.journal().single { it.kind == "DECISION" }
    check(record.metadata["decision_owner"] == "synthetic-owner-a")
    check(record.metadata["maker_role"] != record.metadata["checker_role"])
    check(record.metadata["authority_scope"] == "SYNTHETIC_ONLY")

    // Exact replay of prior assessment succeeds after suspension, while new assessments
    // cannot bypass four-eyes / workflow state machine from SUSPENDED, WITHDRAWAL_PENDING,
    // REESTABLISHED, or WITHDRAWN.
    val initialAssessment = IncidentAssessment(ReliabilityImpact.UNDETERMINED, "solution-and-validation-mechanism", NamedRole("reviewer-a", "ASSESSOR"), true)
    check(f.service.assess("cmd-assess", "case-001", initialAssessment) is CommandResult.Replayed)
    val bypassAttempt = IncidentAssessment(ReliabilityImpact.NOT_AFFECTED, "solution-and-validation-mechanism", NamedRole("reviewer-a", "ASSESSOR"), false)
    expectRefusal(
        IncidentRefusal.INVALID_WORKFLOW_TRANSITION,
        f.service.assess("bypass-suspended", "case-001", bypassAttempt),
    )
    check(f.service.state("case-001") == WorkflowState.SUSPENDED)
    val drill = f.service.runCompressedDrill("case-001", f.clock.now)
    f.clock.now = drill.remediationDeadline
    check(f.service.escalateDeadlines().any { it.kind == EscalationTaskKind.WITHDRAWAL_DECISION_REQUIRED })
    check(f.service.state("case-001") == WorkflowState.WITHDRAWAL_PENDING)
    expectRefusal(
        IncidentRefusal.INVALID_WORKFLOW_TRANSITION,
        f.service.assess("bypass-withdrawal-pending", "case-001", bypassAttempt),
    )
    check(f.service.state("case-001") == WorkflowState.WITHDRAWAL_PENDING)
    check(f.service.decide("withdraw-case-001", "case-001", "decision-withdraw", SyntheticDecisionValue.SYNTHETIC_ONLY_WITHDRAW, valid) is CommandResult.Accepted)
    check(f.service.state("case-001") == WorkflowState.WITHDRAWN)
    expectRefusal(
        IncidentRefusal.INVALID_WORKFLOW_TRANSITION,
        f.service.assess("bypass-withdrawn", "case-001", bypassAttempt),
    )
    check(f.service.state("case-001") == WorkflowState.WITHDRAWN)

    fixture().use { f2 ->
        val approval2 = seedDecisionPending(f2)
        check(f2.service.decide("suspend-2", "case-001", "decision-suspend-2", SyntheticDecisionValue.SYNTHETIC_ONLY_SUSPEND, approval2) is CommandResult.Accepted)
        check(f2.service.decide("reestablish-2", "case-001", "decision-reestablish-2", SyntheticDecisionValue.SYNTHETIC_ONLY_REESTABLISH, approval2) is CommandResult.Accepted)
        check(f2.service.state("case-001") == WorkflowState.REESTABLISHED)
        expectRefusal(
            IncidentRefusal.INVALID_WORKFLOW_TRANSITION,
            f2.service.assess("bypass-reestablished", "case-001", bypassAttempt),
        )
        check(f2.service.state("case-001") == WorkflowState.REESTABLISHED)
    }
}

private fun ac3DrillRestartReplayEscalation() = fixture().use { f ->
    val approval = seedDecisionPending(f)
    check(f.service.decide("suspend", "case-001", "decision-001", SyntheticDecisionValue.SYNTHETIC_ONLY_SUSPEND, approval) is CommandResult.Accepted)
    val drill = f.service.runCompressedDrill("case-001", f.clock.now)
    check(Duration.between(f.clock.now, drill.noticeDeadline) == Duration.ofHours(24))
    val exactThreeMonths = f.clock.now.atZone(ZoneOffset.UTC).plusMonths(3).toInstant()
    check(drill.remediationDeadline == exactThreeMonths)
    check(Duration.between(drill.remediationDeadline, drill.withdrawalActionDeadline) == Duration.ofHours(72))
    check(drill.recipientPackageReferences.size == 4 && drill.recipientPackageReferences.values.toSet().size == 4)
    check(drill.cirasShapedFields.size == 15)
    check(!drill.authorityContacted && !drill.memberStateDecisionClaimed)
    val hashes = f.service.journal().map { it.contentHash }
    f.service.close()
    SyntheticIncidentOrchestration(f.statePath, f.clock::read).use { restored ->
        check(restored.state("case-001") == WorkflowState.SUSPENDED)
        check(restored.journal().map { it.contentHash } == hashes)
        check(restored.verifyEvidenceLineage())
        check(restored.decide("suspend", "case-001", "decision-001", SyntheticDecisionValue.SYNTHETIC_ONLY_SUSPEND, approval) is CommandResult.Replayed)
        f.clock.now = drill.withdrawalActionDeadline.plusSeconds(1)
        val tasks = restored.escalateDeadlines()
        check(tasks.map { it.kind }.toSet() == EscalationTaskKind.entries.toSet())
        check(tasks.all { it.authorityOutcome == "NONE_AUTOMATION_PROHIBITED" })
        check(restored.escalateDeadlines().isEmpty())
        check(restored.journal().filter { it.kind == "ESCALATION" }.all {
            it.metadata["authority_outcome"] == "NONE_AUTOMATION_PROHIBITED"
        })
    }
}

private fun ac3AuditLineageRetentionAndTamper() = fixture().use { f ->
    seedDecisionPending(f)
    check(f.service.payloadPresent("case-001"))
    val audit = f.service.auditRecords()
    check(audit.isNotEmpty())
    check(AuditRecord::class.java.declaredFields.map { it.name }.toSet() ==
        setOf("sequence", "caseDigest", "entryDigest", "eventKind", "occurredAt"))
    check(f.service.storagePolicy.payloadRetention == Duration.ofHours(24))
    check(f.service.storagePolicy.metadataRetention == Duration.ofDays(30))
    check(!f.service.storagePolicy.backupEnabled && !f.service.storagePolicy.archiveEnabled)
    f.clock.now = Instant.parse("2026-02-01T10:00:00Z")
    f.service.purgeExpiredData()
    check(!f.service.payloadPresent("case-001"))
    check(f.service.verifyEvidenceLineage())
    val bytes = Files.readAllBytes(f.statePath)
    val mutationIndex = bytes.size / 2
    bytes[mutationIndex] = (bytes[mutationIndex].toInt() xor 1).toByte()
    f.service.close()
    Files.write(f.statePath, bytes, StandardOpenOption.TRUNCATE_EXISTING)
    val rejected = runCatching { SyntheticIncidentOrchestration(f.statePath, f.clock::read) }.exceptionOrNull()
    check(rejected != null) { "tampered snapshot was accepted" }
}

private fun journalPrunesIndividualEntriesAndPreservesLineage() = fixture().use { f ->
    val oldTime = f.clock.now
    val purgeTime = oldTime.plus(Duration.ofDays(31))
    val old = IncidentAlert("expired-case", "expired scope", "expired narrative")
    val live = IncidentAlert("live-case", "current scope", "current narrative")
    check(f.service.intake("old-intake", old) is CommandResult.Accepted)
    f.clock.now = oldTime.plus(Duration.ofHours(24))
    check(f.service.escalateDeadlines().single().caseId == old.caseId)
    val expiredPrefixHash = f.service.journal().last().contentHash

    f.clock.now = purgeTime.minus(Duration.ofHours(1))
    check(f.service.intake("live-intake", live) is CommandResult.Accepted)
    val assessment = IncidentAssessment(ReliabilityImpact.UNDETERMINED, "solution", NamedRole("reviewer", "ASSESSOR"), false)
    f.clock.now = oldTime
    check(f.service.assess("old-assessment", old.caseId, assessment) is CommandResult.Accepted)
    f.clock.now = purgeTime.minusSeconds(1)
    check(f.service.assess("live-assessment", live.caseId, assessment) is CommandResult.Accepted)

    val retained = f.service.journal().filter { it.caseId == live.caseId }
    f.clock.now = purgeTime
    f.service.purgeExpiredData()
    check(f.service.journal().map { it.sequence to it.contentHash } == retained.map { it.sequence to it.contentHash })
    check(f.service.payloadPresent(live.caseId) && !f.service.payloadPresent(old.caseId))
    check(f.service.state(live.caseId) == WorkflowState.MONITORING)
    check(f.service.verifyEvidenceLineage())
    check(old.caseId !in Files.readAllBytes(f.statePath).toString(Charsets.ISO_8859_1))

    f.service.close()
    SyntheticIncidentOrchestration(f.statePath, f.clock::read).use { restored ->
        check(restored.verifyEvidenceLineage())
        check(restored.journal().map { it.contentHash } == retained.map { it.contentHash })
        check(restored.intake("live-intake", live) is CommandResult.Replayed)
        val appended = restored.assess("next-assessment", live.caseId, assessment) as CommandResult.Accepted
        check(appended.entry.sequence == retained.last().sequence + 1)
        check(appended.entry.previousHash == retained.last().contentHash)
        check(restored.verifyEvidenceLineage())
    }

    val bytes = Files.readAllBytes(f.statePath)
    val anchorHashOffset = bytes.toString(Charsets.ISO_8859_1).indexOf(expiredPrefixHash)
    check(anchorHashOffset >= 0)
    bytes[anchorHashOffset] = if (bytes[anchorHashOffset] == 'a'.code.toByte()) 'b'.code.toByte() else 'a'.code.toByte()
    Files.write(f.statePath, bytes, StandardOpenOption.TRUNCATE_EXISTING)
    check(runCatching { SyntheticIncidentOrchestration(f.statePath, f.clock::read).use { } }.isFailure)
}

private fun caseSurvivesExpiredDetection() = fixture().use { f ->
    val start = f.clock.now
    val alert = IncidentAlert("active-case", "solution", "initial observations")
    val assessment = IncidentAssessment(ReliabilityImpact.AFFECTED, "solution", NamedRole("reviewer", "ASSESSOR"), true)
    check(f.service.intake("original-intake", alert) is CommandResult.Accepted)
    f.clock.now = start.plus(Duration.ofDays(1))
    check(f.service.escalateDeadlines().single().kind == EscalationTaskKind.NOTICE_DEADLINE_OVERDUE)
    f.clock.now = start.plus(Duration.ofDays(29))
    check(f.service.assess("later-assessment", alert.caseId, assessment) is CommandResult.Accepted)
    f.clock.now = start.plus(Duration.ofDays(31))
    f.service.purgeExpiredData()
    check(f.service.journal().single().kind == "ASSESSMENT")
    f.service.close()

    SyntheticIncidentOrchestration(f.statePath, f.clock::read).use { restored ->
        check(restored.state(alert.caseId) == WorkflowState.DECISION_PENDING)
        expectRefusal(IncidentRefusal.DUPLICATE_COMMAND_CONFLICT, restored.intake("original-intake", alert))
        expectRefusal(IncidentRefusal.DUPLICATE_COMMAND_CONFLICT, restored.intake("repeat-intake", alert))
        check(restored.assess("new-assessment", alert.caseId, assessment) is CommandResult.Accepted)
    }
}

private fun pendingDeadlinesSurviveJournalExpiry() = fixture().use { f ->
    val start = f.clock.now
    val approval = seedDecisionPending(f)
    val caseId = "case-001"
    check(f.service.decide("suspension", caseId, "suspension-decision", SyntheticDecisionValue.SYNTHETIC_ONLY_SUSPEND, approval)
        is CommandResult.Accepted)
    val drill = f.service.runCompressedDrill(caseId, start)
    f.clock.now = start.plus(Duration.ofDays(31))
    f.service.purgeExpiredData()
    check(f.service.journal().isEmpty() && !f.service.payloadPresent(caseId))
    f.service.close()

    SyntheticIncidentOrchestration(f.statePath, f.clock::read).use { restored ->
        check(restored.state(caseId) == WorkflowState.SUSPENDED)
        check(restored.escalateDeadlines().single().kind == EscalationTaskKind.NOTICE_DEADLINE_OVERDUE)
        f.clock.now = drill.remediationDeadline.minusSeconds(1)
        restored.purgeExpiredData()
        check(restored.escalateDeadlines().isEmpty())
        f.clock.now = drill.remediationDeadline
        check(restored.escalateDeadlines() == listOf(
            DeadlineEscalationTask(caseId, EscalationTaskKind.WITHDRAWAL_DECISION_REQUIRED, drill.remediationDeadline),
        ))
        check(restored.state(caseId) == WorkflowState.WITHDRAWAL_PENDING)
    }
    SyntheticIncidentOrchestration(f.statePath, f.clock::read).use { restored ->
        f.clock.now = drill.withdrawalActionDeadline.minusSeconds(1)
        check(restored.escalateDeadlines().isEmpty())
        f.clock.now = drill.withdrawalActionDeadline
        check(restored.escalateDeadlines() == listOf(
            DeadlineEscalationTask(caseId, EscalationTaskKind.WITHDRAWAL_ACTION_OVERDUE, drill.withdrawalActionDeadline),
        ))
        f.clock.now = drill.withdrawalActionDeadline.plus(Duration.ofDays(30))
        restored.purgeExpiredData()
        check(restored.journal().isEmpty() && restored.escalateDeadlines().isEmpty() && restored.verifyEvidenceLineage())
    }
}

private fun ac4SyntheticOnlyNoExternalAuthority() = fixture().use { f ->
    seedDecisionPending(f)
    check(SyntheticDecisionValue.entries.all { it.name.startsWith("SYNTHETIC_ONLY_") })
    val source = Files.readString(Path.of("src/main/kotlin/bg/openwallet/incidentorchestration/IncidentOrchestration.kt"))
    listOf("java.net.http", "java.net.Socket", "java.net.URLConnection", "contactAuthority(").forEach {
        check(it !in source) { "external authority surface present: $it" }
    }
    check("bg.openwallet.adapters.incidentnotif" !in source)
    check(!f.service.runCompressedDrill("case-001", f.clock.now).authorityContacted)
}

private fun ac5FourDistinctCompleteActionTypes() = fixture().use { f ->
    val approval = seedDecisionPending(f)
    check(f.service.decide("suspend", "case-001", "decision-001", SyntheticDecisionValue.SYNTHETIC_ONLY_SUSPEND, approval) is CommandResult.Accepted)
    val permitted = IncidentAction::class.java.permittedSubclasses.map { it.simpleName }.toSet()
    check(permitted == setOf("PortabilityAction", "StatusAction", "ContainmentAction", "RecipientNoticeAction")) {
        "merged or missing action kind: $permitted"
    }
    IncidentAction::class.java.permittedSubclasses.forEach { actionClass ->
        val fields = actionClass.declaredFields.map { it.name }.toSet()
        check(setOf("actor", "deadline", "outcome").all(fields::contains)) { "${actionClass.simpleName} lacks actor/deadline/outcome: $fields" }
    }
    val actor = NamedRole("executor-c", "INCIDENT_EXECUTOR")
    val deadline = f.clock.now.plusSeconds(3600)
    expectRefusal(
        IncidentRefusal.UNAUTHORIZED_ACTION,
        f.service.recordStatus(
            "action-s-rejected",
            "case-001",
            "decision-001",
            StatusAction(actor, deadline, ActionOutcome.PENDING, StatusWorkKind.ASSOCIATED_UNIT_REVOCATION),
        ),
    )
    check(f.service.decide(
        "unit-decision",
        "case-001",
        "decision-unit-001",
        SyntheticDecisionValue.SYNTHETIC_ONLY_ASSOCIATED_UNIT_REVOCATION,
        approval,
    ) is CommandResult.Accepted)
    val actions = listOf(
        f.service.recordPortability("action-p", "case-001", "decision-001", PortabilityAction(actor, deadline, ActionOutcome.SUCCEEDED)),
        f.service.recordStatus("action-s", "case-001", "decision-unit-001", StatusAction(actor, deadline, ActionOutcome.PENDING, StatusWorkKind.ASSOCIATED_UNIT_REVOCATION)),
        f.service.recordContainment("action-c", "case-001", "decision-001", ContainmentAction(actor, deadline, ActionOutcome.SUCCEEDED, "isolated-control-7")),
        f.service.recordRecipientNotice("action-n", "case-001", "decision-001", RecipientNoticeAction(actor, deadline, ActionOutcome.PENDING, RecipientScope.COMMISSION, 1)),
    )
    check(actions.all { it is CommandResult.Accepted })
    val records = f.service.journal().filter { it.kind.startsWith("ACTION_") }
    check(records.map { it.kind }.toSet() == setOf("ACTION_PORTABILITY", "ACTION_STATUS", "ACTION_CONTAINMENT", "ACTION_RECIPIENT_NOTICE"))
    check(records.all { it.metadata.keys.containsAll(setOf("actor", "deadline", "outcome")) })
    check(records.single { it.kind == "ACTION_STATUS" }.metadata["status_work"] == "ASSOCIATED_UNIT_REVOCATION")
    check(records.single { it.kind == "ACTION_PORTABILITY" }.metadata["available"] == "true")
}

private fun ac5DeliveryStatusCannotBecomeDecision() = fixture().use { f ->
    seedDecisionPending(f)
    expectRefusal(
        IncidentRefusal.DELIVERY_STATUS_NOT_AUTHORITY_DECISION,
        f.service.attemptDeliveryStatusAsDecision("case-001", SyntheticDeliveryState.RECEIVED),
    )
    check(f.service.journal().none { it.kind == "DECISION" })
}

private fun journalRootContentionAndRecovery() = fixture().use { f ->
    val alert = IncidentAlert("case-lock", "wallet-solution", "possible compromise")
    check(f.service.intake("detect-lock", alert) is CommandResult.Accepted)
    val contention = runCatching { SyntheticIncidentOrchestration(f.statePath, f.clock::read) }.exceptionOrNull()
    check(contention is IllegalStateException && contention.message == "incident journal root is already in use")
    check(runCatching { IncidentStateStore(f.directory.resolve("alternate.snapshot")) }.isFailure)
    val checkProcess = ProcessBuilder(
        Path.of(System.getProperty("java.home"), "bin", "java").toString(),
        "-cp", System.getProperty("java.class.path"),
        "bg.openwallet.incidentorchestration.IncidentOrchestrationTestKt", "--check-journal-lock", f.statePath.toString(),
    ).inheritIO().start()
    try {
        check(checkProcess.waitFor(10, TimeUnit.SECONDS) && checkProcess.exitValue() == 0)
    } finally {
        checkProcess.destroyForcibly()
    }

    val abandoned = f.directory.resolve(".${f.statePath.fileName}.stage-abandoned.new")
    Files.writeString(abandoned, "partial snapshot")
    val committed = f.service.journal().map { it.contentHash }
    f.service.close()
    SyntheticIncidentOrchestration(f.statePath, f.clock::read).use { reopened ->
        check(reopened.journal().map { it.contentHash } == committed)
        check(reopened.intake("detect-lock", alert) is CommandResult.Replayed)
        check(reopened.verifyEvidenceLineage())
        check(runCatching { f.service.intake("closed-writer", alert) }.isFailure)
    }
    Files.list(f.directory).use { files ->
        check(files.noneMatch { it.fileName.toString().endsWith(".new") })
    }
}

private fun snapshotCapacityPreservesPreviousFile() = fixture().use { f ->
    f.service.close()
    // A valid full snapshot of compacted ranges avoids enqueuing 100,000 separate file rewrites.
    DataOutputStream(BufferedOutputStream(Files.newOutputStream(f.statePath))).use { output ->
        fun text(value: String) {
            val bytes = value.toByteArray(Charsets.UTF_8)
            output.writeInt(bytes.size)
            output.write(bytes)
        }
        text("BGOW_INCIDENT_STATE_V3")
        output.writeInt(100_000)
        val zero = "0".repeat(64)
        val hash = "a".repeat(64)
        repeat(100_000) { i ->
            output.writeByte(1)
            output.writeLong(i.toLong())
            output.writeLong(i.toLong())
            text(if (i == 0) zero else hash)
            text(hash)
        }
        output.writeInt(0)
        output.writeInt(0)
    }
    val previous = Files.readAllBytes(f.statePath)
    repeat(2) {
        IncidentStateStore(f.statePath).use { store ->
            check(store.verifyLineage())
            check(store.append("cap-case", "new-command", "INTAKE", f.clock.now, emptyMap()) ==
                CommandResult.Refused(IncidentRefusal.CAPACITY))
            check(store.verifyLineage() && store.entries().isEmpty())
        }
        check(Files.readAllBytes(f.statePath).contentEquals(previous))
    }
}

private val tests = linkedMapOf<String, () -> Unit>(
    "full-incident-four-eyes-authority-and-safe-audit" to ::fullIncidentFourEyesAndAuthority,
    "full-incident-partial-dispatch-replay-and-deadline" to ::fullIncidentPartialDispatchReplayAndDeadline,
    "full-incident-dispatch-after-intake-pruning" to ::fullIncidentDispatchAfterIntakePruning,
    "full-incident-reserves-dispatch-outcome-capacity" to ::fullIncidentReservesDispatchOutcomeCapacity,
    "snapshot-capacity-preserves-previous-file" to ::snapshotCapacityPreservesPreviousFile,
    "journal-root-contention-and-recovery" to ::journalRootContentionAndRecovery,
    "journal-entry-retention-and-lineage" to ::journalPrunesIndividualEntriesAndPreservesLineage,
    "case-survives-expired-detection" to ::caseSurvivesExpiredDetection,
    "pending-deadlines-survive-journal-expiry" to ::pendingDeadlinesSurviveJournalExpiry,
    "ac1-immutable-timeline-alert-never-breach" to ::ac1ImmutableTimelineAlertNeverBreach,
    "ac2-named-distinct-four-eyes" to ::ac2NamedDistinctFourEyes,
    "ac3-drill-restart-replay-escalation" to ::ac3DrillRestartReplayEscalation,
    "ac3-audit-lineage-retention-tamper" to ::ac3AuditLineageRetentionAndTamper,
    "ac4-synthetic-only-no-external-authority" to ::ac4SyntheticOnlyNoExternalAuthority,
    "ac5-four-distinct-complete-action-types" to ::ac5FourDistinctCompleteActionTypes,
    "ac5-delivery-status-not-decision" to ::ac5DeliveryStatusCannotBecomeDecision,
)

private fun verifyObligationMap() {
    val rows = Files.readAllLines(Path.of("verification-obligations.tsv")).filter { it.isNotBlank() && !it.startsWith("#") }
    check(rows.isNotEmpty())
    val mappedTests = rows.map { row ->
        val columns = row.split('\t')
        check(columns.size == 3 && columns.all(String::isNotBlank)) { "invalid obligation row: $row" }
        check(columns[1] in tests) { "obligation maps unknown test ${columns[1]}" }
        columns[1]
    }.toSet()
    check(mappedTests == tests.keys) { "obligation map and executable tests differ" }
}

fun main(args: Array<String>) {
    if (args.size == 2 && args[0] == "--check-journal-lock") {
        val error = runCatching { IncidentStateStore(Path.of(args[1])).use { } }.exceptionOrNull()
        check(error is IllegalStateException && error.message == "incident journal root is already in use")
        return
    }
    verifyObligationMap()
    val requested = if (args.size == 2 && args[0] == "--test") args[1] else null
    val runnable = tests + incidentLauncherTests
    val selected = requested?.let { name -> mapOf(name to requireNotNull(runnable[name]) { "unknown test $name" }) } ?: runnable
    selected.forEach { (name, test) -> test(); println("PASS $name") }
    println("PASS obligation-map")
}
