package bg.openwallet.integration.controlplane

import bg.openwallet.infra.keys.Digests
import java.time.Instant

enum class PrivilegedRejectionReason {
    UNKNOWN_OPERATION,
    WRONG_SCOPE,
    WRONG_ROLE_SET,
    MERGED_ROLE_OR_SUBJECT,
    EXPIRED_APPROVAL,
}

class PrivilegedRejection(val reason: PrivilegedRejectionReason) :
    RuntimeException("privileged operation rejected: ${reason.name}")

enum class PrivilegedOperation(val wireName: String, val scope: String, val roles: Set<String>) {
    SERVICE_RESTART(
        "SERVICE_RESTART",
        "service:OPS-PLATFORM:restart",
        setOf("MAKER", "CHECKER"),
    ),
    KEY_REVOKE(
        "KEY_REVOKE",
        "key:operations-audit:audit-dsse-signer:revoke",
        setOf("MAKER", "CHECKER"),
    ),
    KEY_DESTROY(
        "KEY_DESTROY",
        "key:operations-audit:audit-dsse-signer:destroy",
        setOf("KEY_CUSTODIAN", "CHECKER"),
    ),
    WITNESS_RELEASE_OPERATOR_ADMIN(
        "WITNESS_RELEASE_OPERATOR_ADMIN",
        "witness:release-operator:admin",
        setOf("WITNESS_RELEASE_OPERATOR_ADMIN", "CHECKER"),
    ),
    WITNESS_INDEPENDENT_REVIEW_ADMIN(
        "WITNESS_INDEPENDENT_REVIEW_ADMIN",
        "witness:independent-review:admin",
        setOf("WITNESS_INDEPENDENT_REVIEW_ADMIN", "CHECKER"),
    ),
    WITNESS_AUDIT_ADMIN(
        "WITNESS_AUDIT_ADMIN",
        "witness:audit:admin",
        setOf("WITNESS_AUDIT_ADMIN", "CHECKER"),
    ),
}

data class ScopedApproval(val role: String, val subject: String, val scope: String, val expiresAt: Instant)

class PrivilegedAuditRecord internal constructor(
    val operation: String,
    val scope: String,
    val subjects: Set<String>,
    val roles: Set<String>,
    val executedAt: Instant,
    val exactChangeDigest: String,
) {
    init {
        require(subjects.size == 2 && roles.size == 2)
    }
}

object PrivilegedOperationGate {
    fun execute(
        operationName: String,
        approvals: Collection<ScopedApproval>,
        exactChange: ByteArray,
        now: Instant,
    ): PrivilegedAuditRecord {
        val operation = PrivilegedOperation.entries.singleOrNull { it.wireName == operationName }
            ?: throw PrivilegedRejection(PrivilegedRejectionReason.UNKNOWN_OPERATION)
        val snapshot = approvals.toList()
        if (snapshot.size != 2 || snapshot.any { it.scope != operation.scope }) {
            throw PrivilegedRejection(PrivilegedRejectionReason.WRONG_SCOPE)
        }
        if (snapshot.map { it.role }.toSet() != operation.roles) {
            throw PrivilegedRejection(PrivilegedRejectionReason.WRONG_ROLE_SET)
        }
        if (snapshot.map { it.role }.toSet().size != 2 || snapshot.map { it.subject }.toSet().size != 2) {
            throw PrivilegedRejection(PrivilegedRejectionReason.MERGED_ROLE_OR_SUBJECT)
        }
        if (snapshot.any { !it.expiresAt.isAfter(now) }) {
            throw PrivilegedRejection(PrivilegedRejectionReason.EXPIRED_APPROVAL)
        }
        return PrivilegedAuditRecord(
            operation.wireName,
            operation.scope,
            snapshot.map { it.subject }.toSet(),
            snapshot.map { it.role }.toSet(),
            now,
            Digests.sha256(exactChange.clone()),
        )
    }
}
