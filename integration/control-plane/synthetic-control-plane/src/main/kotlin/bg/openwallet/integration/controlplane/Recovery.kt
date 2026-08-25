package bg.openwallet.integration.controlplane

enum class FailureDomain { KEY, TOKEN, IAM, DATABASE, TELEMETRY, EVIDENCE, WITNESS }
enum class RecoveryAction { REBUILD_RUN, RESEED_SYNTHETIC_STATE, REGENERATE_IDENTITIES, REGENERATE_KEYS, REGENERATE_EVIDENCE }

data class RecoveryOutcome(
    val failedClosed: Boolean,
    val oldRunId: String,
    val recoveredRunId: String,
    val actions: Set<RecoveryAction>,
    val applicationBackupUsed: Boolean,
    val keyBackupUsed: Boolean,
)

object SyntheticRecoveryDrill {
    fun injectAndRecover(failure: FailureDomain, oldRunId: String, recoveredRunId: String): RecoveryOutcome {
        require(oldRunId.isNotBlank() && recoveredRunId.isNotBlank() && oldRunId != recoveredRunId)
        val domainAction = when (failure) {
            FailureDomain.KEY -> RecoveryAction.REGENERATE_KEYS
            FailureDomain.TOKEN, FailureDomain.IAM -> RecoveryAction.REGENERATE_IDENTITIES
            FailureDomain.DATABASE -> RecoveryAction.RESEED_SYNTHETIC_STATE
            FailureDomain.TELEMETRY, FailureDomain.EVIDENCE, FailureDomain.WITNESS -> RecoveryAction.REGENERATE_EVIDENCE
        }
        return RecoveryOutcome(
            failedClosed = true,
            oldRunId = oldRunId,
            recoveredRunId = recoveredRunId,
            actions = setOf(RecoveryAction.REBUILD_RUN, RecoveryAction.RESEED_SYNTHETIC_STATE, RecoveryAction.REGENERATE_KEYS, domainAction),
            applicationBackupUsed = false,
            keyBackupUsed = false,
        )
    }
}

class RestoreRejection(message: String) : RuntimeException(message)

data class SyntheticPlaneSnapshot(
    val objects: Map<String, String>,
    val deletedObjectIds: Set<String>,
    val stateClasses: Set<String>,
    val regions: Set<String>,
    val processors: Set<String>,
    val egressDestinations: Set<String>,
    val productionClaims: Set<String>,
)

object SyntheticRestoreBoundary {
    private val allowedStateClasses = setOf(
        "DELETION_JOURNAL",
        "PUBLIC_RELEASE_HISTORY",
        "SECURITY_AUDIT_EVIDENCE",
        "SYNTHETIC_RESEED_INPUTS",
    )
    private val allowedRegions = setOf("LOCAL_SYNTHETIC")
    private val allowedEgress = setOf(
        "CTR-013:SVC-TLOG",
        "CTR-014:SVC-WIT",
        "CTR-035:OPS-IAM",
        "CTR-036:OPS-KEYS",
        "CTR-037:OPS-OBS",
        "CTR-038:OPS-EVIDENCE",
        "CTR-042:LOCAL_SYNTHETIC_STORES",
    )

    fun restore(snapshot: SyntheticPlaneSnapshot): Map<String, String> {
        if (
            snapshot.stateClasses != allowedStateClasses || snapshot.regions != allowedRegions ||
            snapshot.processors.isNotEmpty() || snapshot.egressDestinations != allowedEgress ||
            snapshot.productionClaims.isNotEmpty()
        ) {
            throw RestoreRejection("snapshot crosses the exact synthetic restore allowlist")
        }
        return snapshot.objects.filterKeys { it !in snapshot.deletedObjectIds }.toMap()
    }
}
