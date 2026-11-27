package bg.openwallet.infra.iam

import java.time.Instant

internal enum class PrivilegedState {
    AUTHENTICATED,
    APPROVAL_PENDING,
    AUTHORIZED,
    DENIED,
    BREAK_GLASS_ACTIVE,
    BREAK_GLASS_EXPIRED,
    REVIEWED,
}

internal enum class HumanRole { MAKER, CHECKER, KEY_CUSTODIAN, AUDITOR, REGISTRAR }

internal data class HumanIdentity(
    val subjectId: String,
    val role: HumanRole,
    val oidcSessionDigest: String,
    val pamLeaseDigest: String,
    val expiresAt: Instant,
)

internal data class PrivilegedRequest(
    val actionId: String,
    val maker: HumanIdentity,
    val action: String,
    val resourceScope: String,
    val exactChange: ByteArray,
    val requestedAt: Instant,
)

internal data class Approval(
    val actionId: String,
    val checker: HumanIdentity,
    val approvedAction: String,
    val approvedScope: String,
    val exactChangeDigest: String,
    val expiresAt: Instant,
)

internal data class BreakGlassGrant(
    val actionId: String,
    val principal: HumanIdentity,
    val incidentId: String,
    val action: String,
    val resourceScope: String,
    val exactChange: ByteArray,
    val expiresAt: Instant,
    val reviewDueAt: Instant,
    val reviewerId: String,
)

internal data class AuditRecord(
    val sequence: Int,
    val state: PrivilegedState,
    val actionId: String,
    val principalId: String,
    val action: String,
    val scope: String,
    val exactChangeDigest: String,
    val previousRecordDigest: String,
) {
    fun canonicalBytes(): ByteArray = (
        "{\"action\":\"${escape(action)}\",\"action_id\":\"${escape(actionId)}\"," +
            "\"exact_change_digest\":\"$exactChangeDigest\",\"previous_record_digest\":\"$previousRecordDigest\"," +
            "\"principal_id\":\"${escape(principalId)}\",\"scope\":\"${escape(scope)}\"," +
            "\"sequence\":$sequence,\"state\":\"${state.name}\"}"
        ).toByteArray(Charsets.UTF_8)

    companion object {
        private fun escape(value: String): String = value
            .replace("\\", "\\\\")
            .replace("\"", "\\\"")
    }
}

internal class GovernanceFailure(val reason: String) : IllegalArgumentException(reason)

internal class GovernanceEngine {
    private val usedActionIds = mutableSetOf<String>()
    private val activeBreakGlass = mutableMapOf<String, String>()
    private val records = mutableListOf<AuditRecord>()

    fun execute(request: PrivilegedRequest, approval: Approval?, now: Instant): List<AuditRecord> {
        requireIdentity(request.maker, now)
        requireId(request.actionId, "IAM_ACTION_ID_INVALID")
        reject(request.action.isBlank() || request.resourceScope.isBlank() || request.exactChange.isEmpty(), "IAM_ACTION_INVALID")
        reject(request.requestedAt.isAfter(now), "IAM_ACTION_TIME_INVALID")
        reject(request.maker.role != HumanRole.MAKER, "IAM_ROLE_DENIED")
        reject(request.actionId in usedActionIds, "IAM_SESSION_REUSE")
        reject(approval == null, "IAM_APPROVAL_MISSING")
        approval!!
        requireIdentity(approval.checker, now)
        reject(approval.checker.subjectId == request.maker.subjectId, "IAM_MAKER_CHECKER_SAME")
        reject(approval.checker.role != HumanRole.CHECKER, "IAM_ROLE_DENIED")
        reject(approval.actionId != request.actionId, "IAM_APPROVAL_ACTION_MISMATCH")
        reject(approval.approvedAction != request.action, "IAM_APPROVAL_UNSCOPED_ACTION")
        reject(approval.approvedScope != request.resourceScope, "IAM_APPROVAL_UNSCOPED_RESOURCE")
        reject(approval.exactChangeDigest != Canon.hex(Canon.sha256(request.exactChange)), "IAM_APPROVAL_CHANGE_MISMATCH")
        reject(!now.isBefore(approval.expiresAt), "IAM_APPROVAL_EXPIRED")
        usedActionIds += request.actionId
        append(PrivilegedState.AUTHENTICATED, request.actionId, request.maker.subjectId, request.action, request.resourceScope, request.exactChange)
        append(PrivilegedState.APPROVAL_PENDING, request.actionId, approval.checker.subjectId, request.action, request.resourceScope, request.exactChange)
        append(PrivilegedState.AUTHORIZED, request.actionId, request.maker.subjectId, request.action, request.resourceScope, request.exactChange)
        return records.takeLast(3)
    }

    fun activateBreakGlass(grant: BreakGlassGrant, now: Instant): AuditRecord {
        requireIdentity(grant.principal, now)
        requireId(grant.actionId, "IAM_ACTION_ID_INVALID")
        requireId(grant.incidentId, "IAM_INCIDENT_ID_INVALID")
        requireId(grant.reviewerId, "IAM_REVIEWER_ID_INVALID")
        reject(grant.action.isBlank() || grant.resourceScope.isBlank() || grant.exactChange.isEmpty(), "IAM_ACTION_INVALID")
        reject(grant.actionId in usedActionIds, "IAM_SESSION_REUSE")
        reject(!now.isBefore(grant.expiresAt), "IAM_BREAK_GLASS_EXPIRED")
        reject(!grant.expiresAt.isBefore(grant.reviewDueAt), "IAM_BREAK_GLASS_REVIEW_DUE_INVALID")
        reject(grant.reviewerId == grant.principal.subjectId, "IAM_MAKER_CHECKER_SAME")
        usedActionIds += grant.actionId
        activeBreakGlass[grant.actionId] = breakGlassBinding(grant)
        return append(
            PrivilegedState.BREAK_GLASS_ACTIVE, grant.actionId, grant.principal.subjectId,
            grant.action, grant.resourceScope, grant.exactChange,
        )
    }

    fun expireAndReview(grant: BreakGlassGrant, reviewer: HumanIdentity?, now: Instant): List<AuditRecord> {
        reject(activeBreakGlass[grant.actionId] != breakGlassBinding(grant), "IAM_BREAK_GLASS_NOT_ACTIVE")
        reject(now.isBefore(grant.expiresAt), "IAM_BREAK_GLASS_NOT_EXPIRED")
        reject(!now.isBefore(grant.reviewDueAt), "IAM_BREAK_GLASS_REVIEW_OVERDUE")
        reject(reviewer == null, "IAM_BREAK_GLASS_REVIEW_MISSING")
        reviewer!!
        requireIdentity(reviewer, now)
        reject(reviewer.subjectId != grant.reviewerId, "IAM_BREAK_GLASS_REVIEWER_MISMATCH")
        reject(reviewer.subjectId == grant.principal.subjectId, "IAM_MAKER_CHECKER_SAME")
        reject(reviewer.role != HumanRole.AUDITOR, "IAM_ROLE_DENIED")
        append(
            PrivilegedState.BREAK_GLASS_EXPIRED, grant.actionId, grant.principal.subjectId,
            grant.action, grant.resourceScope, grant.exactChange,
        )
        append(
            PrivilegedState.REVIEWED, grant.actionId, reviewer.subjectId,
            grant.action, grant.resourceScope, grant.exactChange,
        )
        activeBreakGlass.remove(grant.actionId)
        return records.takeLast(2)
    }

    private fun requireIdentity(identity: HumanIdentity, now: Instant) {
        reject(!idPattern.matches(identity.subjectId), "IAM_IDENTITY_INVALID")
        reject(!digestPattern.matches(identity.oidcSessionDigest), "IAM_IDENTITY_INVALID")
        reject(!digestPattern.matches(identity.pamLeaseDigest) || !now.isBefore(identity.expiresAt), "IAM_IDENTITY_INVALID")
    }

    private fun requireId(value: String, reason: String) = reject(!idPattern.matches(value), reason)

    private fun breakGlassBinding(grant: BreakGlassGrant): String = Canon.hex(Canon.sha256(
        listOf(
            grant.actionId, grant.principal.subjectId, grant.incidentId, grant.action, grant.resourceScope,
            Canon.hex(Canon.sha256(grant.exactChange)), grant.expiresAt.toString(), grant.reviewDueAt.toString(),
            grant.reviewerId,
        ).joinToString("\u0000").toByteArray(),
    ))

    private fun append(
        state: PrivilegedState,
        actionId: String,
        principalId: String,
        action: String,
        scope: String,
        change: ByteArray,
    ): AuditRecord {
        val previous = records.lastOrNull()?.canonicalBytes()?.let(Canon::sha256)?.let(Canon::hex) ?: "0".repeat(64)
        return AuditRecord(
            records.size + 1, state, actionId, principalId, action, scope,
            Canon.hex(Canon.sha256(change)), previous,
        ).also(records::add)
    }

    private fun reject(condition: Boolean, reason: String) {
        if (condition) throw GovernanceFailure(reason)
    }

    private companion object {
        val idPattern = Regex("^[A-Za-z0-9_-]{22}$")
        val digestPattern = Regex("^[0-9a-f]{64}$")
    }
}
