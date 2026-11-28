package bg.openwallet.incidentorchestration

import bg.openwallet.adapters.incidentnotif.GovernedHandoff
import bg.openwallet.adapters.incidentnotif.GovernedIncidentNotification
import bg.openwallet.adapters.incidentnotif.GovernedNotificationPort
import bg.openwallet.adapters.incidentnotif.Recipient
import bg.openwallet.adapters.incidentnotif.SyntheticSinkBehavior
import java.io.BufferedOutputStream
import java.io.DataOutputStream
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.file.Files
import java.time.Instant
import java.util.UUID

private class SimulatedDispatchCrash : Error()

private class FullFixture : AutoCloseable {
    val root = Files.createTempDirectory("full-incident-")
    val state = root.resolve("incident.bin")
    val run = "full-incident-run-001"
    var now = Instant.parse("2026-11-27T10:00:00Z")
    val maker = VerifiedIncidentPrincipal("maker-private-subject", "maker-private-key", IncidentApprovalRole.MAKER, now.plusSeconds(900))
    val checker = VerifiedIncidentPrincipal("checker-private-subject", "checker-private-key", IncidentApprovalRole.CHECKER, now.plusSeconds(900))
    val proofs = mutableMapOf<String, Pair<String, VerifiedIncidentPrincipal>>()
    val authority = IncidentAuthority { digest, proof -> proofs[proof]?.takeIf { it.first == digest }?.second }
    var containmentOutcome = ActionOutcome.SUCCEEDED
    val containmentHops = mutableListOf<UUID>()
    val containment = SyntheticContainmentPort { id, _ -> containmentHops += id; containmentOutcome }
    var sinkBehavior = SyntheticSinkBehavior.ACCEPT_PROTOCOL
    val adapter = GovernedIncidentNotification(run, { now }) { sinkBehavior }
    val dispatchHops = mutableListOf<UUID>()
    var timeoutAfterDispatch = false
    var crashAfterDispatch = false
    var durableReceiver = false
    private fun receipt(id: UUID) = root.resolve("$id.receipt")
    val dispatch = GovernedNotificationPort {
        dispatchHops += it.dispatchId
        val response = adapter.dispatch(it)
        if (durableReceiver && response == GovernedHandoff.Committed) {
            Files.writeString(receipt(it.dispatchId), it.recipient.name)
        }
        if (crashAfterDispatch) {
            check(response == GovernedHandoff.Committed)
            throw SimulatedDispatchCrash()
        }
        if (timeoutAfterDispatch) throw IOException("uncertain synthetic handoff")
        response
    }
    var service = newService()

    fun newService() = FullIncidentOrchestration(state, run, { now }, authority, containment, dispatch) { id, recipient ->
        val file = receipt(id)
        Files.exists(file) && Files.readString(file) == recipient.name
    }

    fun recorded(result: FullIncidentResult, phase: IncidentPhase, state: IncidentProgressState): IncidentProgress {
        check(result is FullIncidentResult.Recorded && result.progress.phase == phase && result.progress.state == state) { result }
        return result.progress
    }

    fun authorize(phase: IncidentPhase, caseId: UUID, commandId: UUID, target: String, principal: VerifiedIncidentPrincipal): String {
        val proof = "private-proof-secret-${UUID.randomUUID()}"
        proofs[proof] = FullIncidentOrchestration.binding(phase, caseId, commandId, target) to principal
        return proof
    }

    fun prepare(): Pair<UUID, UUID> {
        val intake = UUID.randomUUID()
        val result = service.intake(intake, IncidentFinding.POSSIBLE_COMPROMISE)
        val case = recorded(result, IncidentPhase.INTAKE, IncidentProgressState.COMMITTED).caseId
        check(service.intake(intake, IncidentFinding.POSSIBLE_COMPROMISE) == (result as FullIncidentResult.Recorded).copy(replayed = true))
        check(service.intake(intake, IncidentFinding.CONTROL_DEGRADATION) == FullIncidentResult.Refused(IncidentProgressReason.REPLAY_CONFLICT))
        val triage = UUID.randomUUID()
        val impact = ReliabilityImpact.AFFECTED
        recorded(service.triage(triage, case, impact, authorize(IncidentPhase.TRIAGE, case, triage, impact.name, maker)),
            IncidentPhase.TRIAGE, IncidentProgressState.COMMITTED)
        val proposal = UUID.randomUUID()
        val decision = ContainmentDecision.ISOLATE_SYNTHETIC_CONTROL
        recorded(service.propose(proposal, case, decision, authorize(IncidentPhase.PROPOSAL, case, proposal, decision.name, maker)),
            IncidentPhase.PROPOSAL, IncidentProgressState.PENDING)
        return case to proposal
    }

    fun approve(case: UUID, proposal: UUID, principal: VerifiedIncidentPrincipal = checker): FullIncidentResult {
        val command = UUID.randomUUID()
        val hash = service.audit().single { it.caseId == case && it.phase == IncidentPhase.PROPOSAL }.reference
        return service.approve(command, case, proposal, authorize(IncidentPhase.APPROVAL, case, command, hash, principal))
    }

    override fun close() {
        service.close()
        Files.deleteIfExists(root.resolve(JOURNAL_LOCK_FILE))
        Files.deleteIfExists(state)
        dispatchHops.forEach { Files.deleteIfExists(receipt(it)) }
        Files.delete(root)
    }
}

internal fun fullIncidentFourEyesAndAuthority() = FullFixture().use { f ->
    val (case, proposal) = f.prepare()
    check(f.service.contain(UUID.randomUUID(), case) == FullIncidentResult.Refused(IncidentProgressReason.INVALID_TRANSITION))
    check(f.service.approve(UUID.randomUUID(), case, proposal, "unverified") == FullIncidentResult.Refused(IncidentProgressReason.MISSING_AUTHORITY))
    check(f.approve(case, proposal, f.maker) == FullIncidentResult.Refused(IncidentProgressReason.ROLE_DENIED))
    check(f.approve(case, proposal, f.checker.copy(subject = f.maker.subject)) == FullIncidentResult.Refused(IncidentProgressReason.SAME_PERSON))
    check(f.approve(case, proposal, f.checker.copy(keyThumbprint = f.maker.keyThumbprint)) == FullIncidentResult.Refused(IncidentProgressReason.SAME_KEY))
    check(f.approve(case, proposal, f.checker.copy(expiresAt = f.now)) == FullIncidentResult.Refused(IncidentProgressReason.APPROVAL_EXPIRED))
    f.recorded(f.approve(case, proposal), IncidentPhase.APPROVAL, IncidentProgressState.COMMITTED)
    check(f.dispatchHops.isEmpty() && f.containmentHops.isEmpty())
    val snapshot = Files.readAllBytes(f.state).toString(Charsets.ISO_8859_1)
    for (forbidden in listOf(f.maker.subject, f.maker.keyThumbprint, f.checker.subject, f.checker.keyThumbprint, "private-proof-secret-")) {
        check(forbidden !in snapshot && forbidden !in f.service.audit().toString())
    }
}

internal fun fullIncidentPartialDispatchReplayAndDeadline() = FullFixture().use { f ->
    val (case, proposal) = f.prepare()
    f.recorded(f.approve(case, proposal), IncidentPhase.APPROVAL, IncidentProgressState.COMMITTED)
    val containment = UUID.randomUUID()
    val notice = UUID.randomUUID()
    val originalDeadline = f.now.plusSeconds(86_400)
    f.containmentOutcome = ActionOutcome.PENDING
    f.recorded(f.service.contain(containment, case), IncidentPhase.CONTAINMENT, IncidentProgressState.PENDING)
    check(f.service.dispatch(notice, case, Recipient.COMMISSION) == FullIncidentResult.Refused(IncidentProgressReason.INVALID_TRANSITION))
    f.service.close()
    f.service = f.newService()
    f.containmentOutcome = ActionOutcome.SUCCEEDED
    f.recorded(f.service.contain(containment, case), IncidentPhase.CONTAINMENT, IncidentProgressState.COMMITTED)
    check(f.containmentHops.size == 2 && f.containmentHops.distinct().size == 1)
    f.sinkBehavior = SyntheticSinkBehavior.RETRYABLE_FAILURE
    f.recorded(f.service.dispatch(notice, case, Recipient.COMMISSION), IncidentPhase.DISPATCH, IncidentProgressState.PENDING)
    f.now = f.now.plusSeconds(600)
    f.sinkBehavior = SyntheticSinkBehavior.ACCEPT_PROTOCOL
    f.timeoutAfterDispatch = true
    val lostReceipt = f.recorded(f.service.dispatch(notice, case, Recipient.COMMISSION), IncidentPhase.DISPATCH, IncidentProgressState.FAILED)
    check(lostReceipt.reason == IncidentProgressReason.BACKEND_TIMEOUT)
    f.service.close()
    f.service = f.newService()
    f.timeoutAfterDispatch = false
    val committed = f.service.dispatch(notice, case, Recipient.COMMISSION) as FullIncidentResult.Recorded
    check(committed.progress.state == IncidentProgressState.COMMITTED)
    check(f.service.dispatch(notice, case, Recipient.COMMISSION) == committed.copy(replayed = true))
    check(f.service.dispatch(UUID.randomUUID(), case, Recipient.COMMISSION) == FullIncidentResult.Refused(IncidentProgressReason.REPLAY_CONFLICT))
    check(f.dispatchHops.size == 3 && f.dispatchHops.distinct().size == 1)
    check(f.dispatchHops.singleDistinct() != case && f.dispatchHops.singleDistinct() != notice)
    check(f.dispatchHops.singleDistinct().toString() !in f.service.audit().toString())
    f.now = originalDeadline
    val expired = f.recorded(f.service.dispatch(UUID.randomUUID(), case, Recipient.NATIONAL_SPOC),
        IncidentPhase.DISPATCH, IncidentProgressState.FAILED)
    check(expired.reason == IncidentProgressReason.DEADLINE_EXPIRED && f.dispatchHops.size == 3)
    f.service.close()
    check(runCatching {
        FullIncidentOrchestration(f.state, "different-run-0000", { f.now }, f.authority, f.containment, f.dispatch)
    }.isFailure)
}

internal fun fullIncidentDispatchAfterIntakePruning() = FullFixture().use { f ->
    val startedAt = f.now
    val (case, proposal) = f.prepare()
    f.recorded(f.approve(case, proposal), IncidentPhase.APPROVAL, IncidentProgressState.COMMITTED)
    f.now = startedAt.plusSeconds(60)
    f.recorded(f.service.contain(UUID.randomUUID(), case), IncidentPhase.CONTAINMENT, IncidentProgressState.COMMITTED)
    val command = UUID.randomUUID()
    val committed = f.service.dispatch(command, case, Recipient.COMMISSION) as FullIncidentResult.Recorded
    check(committed.progress.state == IncidentProgressState.COMMITTED)
    f.now = startedAt.plusSeconds(30L * 86_400)
    f.service.purgeExpiredData()
    check(f.service.audit().none { it.phase == IncidentPhase.INTAKE })
    f.service.close()
    f.service = f.newService()
    check(f.service.dispatch(command, case, Recipient.COMMISSION) == committed.copy(replayed = true))
    check(f.service.dispatch(command, case, Recipient.NATIONAL_SPOC) == FullIncidentResult.Refused(IncidentProgressReason.REPLAY_CONFLICT))
    check(f.service.dispatch(UUID.randomUUID(), case, Recipient.NATIONAL_SPOC) ==
        FullIncidentResult.Refused(IncidentProgressReason.DEADLINE_EXPIRED))
    check(f.dispatchHops.size == 1)
}

internal fun fullIncidentReservesDispatchOutcomeCapacity() {
    for (entryCount in listOf(99_999, 100_000)) {
        FullFixture().use { f ->
            val (case, proposal) = f.prepare()
            f.recorded(f.approve(case, proposal), IncidentPhase.APPROVAL, IncidentProgressState.COMMITTED)
            f.recorded(f.service.contain(UUID.randomUUID(), case), IncidentPhase.CONTAINMENT, IncidentProgressState.COMMITTED)
            val pending = UUID.randomUUID()
            f.sinkBehavior = SyntheticSinkBehavior.RETRYABLE_FAILURE
            f.recorded(f.service.dispatch(pending, case, Recipient.COMMISSION), IncidentPhase.DISPATCH, IncidentProgressState.PENDING)
            f.padJournal(entryCount)
            f.service = f.newService()
            f.sinkBehavior = SyntheticSinkBehavior.ACCEPT_PROTOCOL
            val beforeRefusal = Files.readAllBytes(f.state)
            val capacity = FullIncidentResult.Refused(IncidentProgressReason.CAPACITY)
            check(f.service.dispatch(UUID.randomUUID(), case, Recipient.NATIONAL_SPOC) == capacity)
            check(f.dispatchHops.size == 1 && Files.readAllBytes(f.state).contentEquals(beforeRefusal))
            val resumed = f.service.dispatch(pending, case, Recipient.COMMISSION)
            if (entryCount == 100_000) {
                check(resumed == capacity)
                check(f.dispatchHops.size == 1 && Files.readAllBytes(f.state).contentEquals(beforeRefusal))
            } else {
                f.recorded(resumed, IncidentPhase.DISPATCH, IncidentProgressState.COMMITTED)
                check(f.dispatchHops.size == 2 && f.dispatchHops.distinct().size == 1)
                f.service.close()
                f.service = f.newService()
                check(f.service.dispatch(pending, case, Recipient.COMMISSION) == (resumed as FullIncidentResult.Recorded).copy(replayed = true))
                check(f.dispatchHops.size == 2)
            }
        }
    }
    fullIncidentRecoversReservedOutcomeAfterCrash()
    fullIncidentReconcilesDurableReceiptAfterDeadline()
}

private fun fullIncidentReconcilesDurableReceiptAfterDeadline() = FullFixture().use { f ->
    val (case, proposal) = f.prepare()
    f.recorded(f.approve(case, proposal), IncidentPhase.APPROVAL, IncidentProgressState.COMMITTED)
    f.recorded(f.service.contain(UUID.randomUUID(), case), IncidentPhase.CONTAINMENT, IncidentProgressState.COMMITTED)
    f.durableReceiver = true
    f.crashAfterDispatch = true
    val command = UUID.randomUUID()
    check(runCatching { f.service.dispatch(command, case, Recipient.COMMISSION) }.exceptionOrNull() is SimulatedDispatchCrash)
    check(f.service.audit().filter { it.phase == IncidentPhase.DISPATCH }.map { it.state } == listOf(IncidentProgressState.PENDING))
    f.service.close()
    f.now = f.now.plusSeconds(86_401)
    f.service = f.newService()

    val delivered = f.service.dispatch(command, case, Recipient.COMMISSION) as FullIncidentResult.Recorded
    check(delivered.progress.state == IncidentProgressState.COMMITTED && !delivered.replayed)
    check(f.service.dispatch(command, case, Recipient.COMMISSION) == delivered.copy(replayed = true))
    f.recorded(f.service.dispatch(UUID.randomUUID(), case, Recipient.NATIONAL_SPOC),
        IncidentPhase.DISPATCH, IncidentProgressState.FAILED).also { check(it.reason == IncidentProgressReason.DEADLINE_EXPIRED) }
    check(f.dispatchHops.size == 1)
}

private fun fullIncidentRecoversReservedOutcomeAfterCrash() = FullFixture().use { f ->
    val (case, proposal) = f.prepare()
    f.recorded(f.approve(case, proposal), IncidentPhase.APPROVAL, IncidentProgressState.COMMITTED)
    f.recorded(f.service.contain(UUID.randomUUID(), case), IncidentPhase.CONTAINMENT, IncidentProgressState.COMMITTED)
    f.padJournal(99_998)
    f.service = f.newService()

    val command = UUID.randomUUID()
    f.crashAfterDispatch = true
    check(runCatching { f.service.dispatch(command, case, Recipient.COMMISSION) }.exceptionOrNull() is SimulatedDispatchCrash)
    check(journalEntryCount(Files.readAllBytes(f.state)) == 99_999 && f.dispatchHops.size == 1)
    f.service.close()
    f.service = f.newService()

    val afterCrash = Files.readAllBytes(f.state)
    val capacity = FullIncidentResult.Refused(IncidentProgressReason.CAPACITY)
    check(f.service.intake(UUID.randomUUID(), IncidentFinding.POSSIBLE_COMPROMISE) == capacity)
    check(Files.readAllBytes(f.state).contentEquals(afterCrash))
    f.crashAfterDispatch = false
    val resumed = f.service.dispatch(command, case, Recipient.COMMISSION) as FullIncidentResult.Recorded
    check(resumed.progress.state == IncidentProgressState.COMMITTED && !resumed.replayed)
    check(journalEntryCount(Files.readAllBytes(f.state)) == 100_000 && f.dispatchHops.size == 2)
    check(f.dispatchHops.distinct().size == 1)
    f.service.close()
    f.service = f.newService()
    check(f.service.dispatch(command, case, Recipient.COMMISSION) == resumed.copy(replayed = true))
    check(f.dispatchHops.size == 2)
}

private fun journalEntryCount(snapshot: ByteArray): Int = ByteBuffer.wrap(snapshot).run { getInt(Int.SIZE_BYTES + int) }

private fun FullFixture.padJournal(entryCount: Int) {
    val lastHash = service.audit().last().reference
    service.close()

    // Pad the real snapshot with valid compacted segments to reach the exact boundary cheaply.
    val original = Files.readAllBytes(state)
    val input = ByteBuffer.wrap(original)
    val countOffset = Int.SIZE_BYTES + input.int
    val originalCount = input.getInt(countOffset)
    val tailOffset = original.size - 2 * Int.SIZE_BYTES
    check(input.getLong(tailOffset) == 0L) // No payloads or deadline rows in the FULL workflow.
    DataOutputStream(BufferedOutputStream(Files.newOutputStream(state))).use { output ->
        output.write(original, 0, countOffset)
        output.writeInt(entryCount)
        val entryOffset = countOffset + Int.SIZE_BYTES
        output.write(original, entryOffset, tailOffset - entryOffset)
        val prunedHash = "a".repeat(64).toByteArray()
        for (sequence in originalCount until entryCount) {
            output.writeByte(1)
            output.writeLong(sequence.toLong())
            output.writeLong(sequence.toLong())
            val predecessor = if (sequence == originalCount) lastHash.toByteArray() else prunedHash
            output.writeInt(predecessor.size)
            output.write(predecessor)
            output.writeInt(prunedHash.size)
            output.write(prunedHash)
        }
        output.write(original, tailOffset, original.size - tailOffset)
    }
}

private fun List<UUID>.singleDistinct() = distinct().single()
