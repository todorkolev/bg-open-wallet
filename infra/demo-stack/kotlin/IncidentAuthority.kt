package bg.openwallet.demostack

import bg.openwallet.adapters.incidentnotif.GovernedHandoff
import bg.openwallet.adapters.incidentnotif.GovernedIncidentNotification
import bg.openwallet.adapters.incidentnotif.Recipient
import bg.openwallet.apps.operatorportal.JsonObject
import bg.openwallet.apps.operatorportal.OperatorRefusal
import bg.openwallet.apps.operatorportal.jsonObject
import bg.openwallet.apps.operatorportal.parseJson
import bg.openwallet.incidentorchestration.ActionOutcome
import bg.openwallet.incidentorchestration.ContainmentDecision
import bg.openwallet.incidentorchestration.FullIncidentAudit
import bg.openwallet.incidentorchestration.FullIncidentOrchestration
import bg.openwallet.incidentorchestration.FullIncidentResult
import bg.openwallet.incidentorchestration.IncidentApprovalRole
import bg.openwallet.incidentorchestration.IncidentFinding
import bg.openwallet.incidentorchestration.IncidentPhase
import bg.openwallet.incidentorchestration.IncidentProgress
import bg.openwallet.incidentorchestration.IncidentProgressReason
import bg.openwallet.incidentorchestration.IncidentProgressState
import bg.openwallet.incidentorchestration.ReliabilityImpact
import bg.openwallet.incidentorchestration.VerifiedIncidentPrincipal
import java.nio.file.Files
import java.nio.file.Path
import java.time.Clock
import java.time.temporal.ChronoUnit
import java.util.UUID

internal class TerminalIncidentDispatch : RuntimeException()

internal class DemoIncidentAuthority(private val directory: Path, timeSource: Clock) : AutoCloseable {
    private val caseRefs = directory.resolve("incident-references.json")
    private val finding = IncidentFinding.POSSIBLE_COMPROMISE
    private val impact = ReliabilityImpact.AFFECTED
    private val containmentDecision = ContainmentDecision.ISOLATE_SYNTHETIC_CONTROL
    private val proofBindings = mutableMapOf<String, Pair<String, VerifiedIncidentPrincipal>>()
    private val notification = GovernedIncidentNotification(run, timeSource::instant)
    private val service = FullIncidentOrchestration(directory.resolve("incident-orchestration.log"), run, timeSource::instant,
        { digest, proof -> proofBindings[proof]?.takeIf { it.first == digest }?.second },
        { execution, decision ->
            val receipt = directory.resolve("containment/$execution.receipt")
            if (!Files.exists(receipt)) replaceProjection(receipt, decision.name, durable = true)
            check(Files.readString(receipt) == decision.name)
            ActionOutcome.SUCCEEDED
        },
        { notice ->
            notification.dispatch(notice).also { result ->
                if (result == GovernedHandoff.Committed) {
                    replaceProjection(deliveryReceipt(notice.dispatchId), notice.recipient.name, durable = true)
                }
            }
        },
        { dispatchId, recipient ->
            val receipt = deliveryReceipt(dispatchId)
            if (Files.notExists(receipt)) false
            else {
                check(Files.readString(receipt) == recipient.name)
                true
            }
        },
    )

    private fun deliveryReceipt(dispatchId: UUID): Path {
        val receiver = directory.resolve("notifications")
        if (!Files.isDirectory(receiver)) throw java.io.IOException("Synthetic receiver unavailable")
        return receiver.resolve("$dispatchId.receipt")
    }

    fun execute(action: String, reference: String, changeRef: String, previous: JsonObject?, approval: CheckedApproval): JsonObject {
        fun command(phase: IncidentPhase) = id(changeRef, phase.name)
        if (action == "TRIAGE" && previous != null) throw OperatorRefusal("STALE_VERSION")
        if (action != "TRIAGE" && previous == null) throw OperatorRefusal("AUTHORITY_REQUIRED")
        val intake = requireCommitted(service.intake(id(reference, IncidentPhase.INTAKE.name), finding))
        val case = intake.caseId
        fun audit(phase: IncidentPhase) = service.audit().lastOrNull { it.caseId == case && it.phase == phase }
        val refs = references()
        val intakeRecord = mapOf("caseId" to case.toString(), "intake" to checkNotNull(audit(IncidentPhase.INTAKE)).reference,
            "finding" to finding.name, "assessment" to impact.name)
        val recorded = refs[reference]?.let(::jsonObject)
        if (recorded == null) saveReference(refs, reference, intakeRecord)
        else check(intakeRecord.all { (key, value) -> recorded[key] == value })
        fun proof(phase: IncidentPhase, target: String, role: IncidentApprovalRole): String {
            val isMaker = role == IncidentApprovalRole.MAKER
            val proofId = if (isMaker) approval.makerProof else approval.checkerProof
            val binding = FullIncidentOrchestration.binding(phase, case, command(phase), target)
            val principal = VerifiedIncidentPrincipal(
                if (isMaker) approval.maker else approval.checker,
                if (isMaker) approval.makerKey else approval.checkerKey, role, approval.expiry,
            )
            return "$proofId.${phase.name}".also { proofBindings[it] = binding to principal }
        }
        try {
            when (action) {
                "TRIAGE" -> requireCommitted(service.triage(command(IncidentPhase.TRIAGE), case, impact,
                    proof(IncidentPhase.TRIAGE, impact.name, IncidentApprovalRole.MAKER)))
                "CONTAIN" -> {
                    val proposal = command(IncidentPhase.PROPOSAL)
                    // The submitted decision is durable before the journal can refer to it.
                    // Readers expose it only once the authoritative proposal is recorded.
                    saveReference(refs, reference, checkNotNull(recorded) + ("decision" to containmentDecision.name))
                    progress(service.propose(proposal, case, containmentDecision,
                        proof(IncidentPhase.PROPOSAL, containmentDecision.name, IncidentApprovalRole.MAKER)))
                    val target = checkNotNull(audit(IncidentPhase.PROPOSAL)).reference
                    requireCommitted(service.approve(command(IncidentPhase.APPROVAL), case, proposal,
                        proof(IncidentPhase.APPROVAL, target, IncidentApprovalRole.CHECKER)))
                    requireCommitted(service.contain(command(IncidentPhase.CONTAINMENT), case))
                }
                "REQUEST_REVOCATION_NOTICE" ->
                    requireCommitted(service.dispatch(command(IncidentPhase.DISPATCH), case, Recipient.REGISTERED_RPS), dispatch = true)
                else -> throw OperatorRefusal("ACTION_REFUSED")
            }
        } finally {
            proofBindings.clear()
        }
        return checkNotNull(find(reference))
    }

    fun find(reference: String): JsonObject? {
        val recorded = references()[reference]?.let(::jsonObject) ?: return null
        val caseId = UUID.fromString(recorded.getValue("caseId") as String)
        val timeline = service.audit().filter { it.caseId == caseId }
        return if (timeline.any { it.phase == IncidentPhase.TRIAGE && it.state == IncidentProgressState.COMMITTED }) {
            row(reference, recorded, timeline)
        } else null
    }

    fun rows(): List<JsonObject> {
        val cases = service.audit().groupBy { it.caseId }
        return references().mapNotNull { (reference, value) ->
            val recorded = jsonObject(value)
            val timeline = cases[UUID.fromString(recorded.getValue("caseId") as String)].orEmpty()
            if (timeline.none { it.phase == IncidentPhase.TRIAGE && it.state == IncidentProgressState.COMMITTED }) null
            else row(reference, recorded, timeline)
        }
    }

    private fun references(): JsonObject = if (Files.exists(caseRefs)) parseJson(Files.readAllBytes(caseRefs)) else emptyMap()

    private fun saveReference(refs: JsonObject, reference: String, record: JsonObject) =
        replaceProjection(caseRefs, json.writeValueAsString(refs + (reference to record)), durable = true)

    private fun row(reference: String, recorded: JsonObject, timeline: List<FullIncidentAudit>): JsonObject {
        val completed = timeline.filter { it.state == IncidentProgressState.COMMITTED }.associateBy { it.phase }
        fun state(phase: IncidentPhase) = completed[phase]?.state?.name ?: "PENDING"
        val intake = completed.getValue(IncidentPhase.INTAKE)
        check(recorded["intake"] == intake.reference)
        val decision = if (timeline.any { it.phase == IncidentPhase.PROPOSAL }) recorded.getValue("decision")
            else "DECISION_PENDING"
        val dispatched = IncidentPhase.DISPATCH in completed
        val version = listOf(IncidentPhase.TRIAGE, IncidentPhase.CONTAINMENT, IncidentPhase.DISPATCH).count { it in completed }
        return mapOf("reference" to reference, "version" to version, "finding" to recorded.getValue("finding"),
            "assessment" to recorded.getValue("assessment"), "decision" to decision,
            "approval" to state(IncidentPhase.APPROVAL), "execution" to state(IncidentPhase.CONTAINMENT),
            "dispatch" to if (dispatched) "RECEIVED" else "NOT_SENT",
            "deadline" to intake.occurredAt.plusSeconds(86_400).truncatedTo(ChronoUnit.SECONDS).toString())
    }

    private fun id(reference: String, phase: String): UUID = UUID.nameUUIDFromBytes(canonical(listOf(run, reference, phase)))

    private fun progress(result: FullIncidentResult): IncidentProgress = when (result) {
        is FullIncidentResult.Recorded -> result.progress
        is FullIncidentResult.Refused -> throw OperatorRefusal(when (result.reason) {
            IncidentProgressReason.APPROVAL_EXPIRED -> "APPROVAL_EXPIRED"
            IncidentProgressReason.REPLAY_CONFLICT -> "IDEMPOTENCY_CONFLICT"
            IncidentProgressReason.SAME_PERSON -> "SAME_PRINCIPAL"
            IncidentProgressReason.SAME_KEY -> "SAME_KEY"
            else -> "AUTHORITY_REQUIRED"
        })
    }

    private fun requireCommitted(result: FullIncidentResult, dispatch: Boolean = false): IncidentProgress = progress(result).also {
        if (it.state != IncidentProgressState.COMMITTED) {
            if (it.reason in setOf(IncidentProgressReason.DEADLINE_EXPIRED, IncidentProgressReason.FINAL_FAILURE)) {
                if (dispatch) throw TerminalIncidentDispatch()
                throw OperatorRefusal("PACKAGE_REJECTED")
            }
            throw OperatorRefusal("RECEIVER_OUTCOME_UNKNOWN", 503)
        }
    }

    override fun close() = service.close()
}
