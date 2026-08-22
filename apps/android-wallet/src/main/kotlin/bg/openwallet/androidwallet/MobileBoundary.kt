package bg.openwallet.androidwallet

enum class SensitiveClass { CREDENTIAL, PRIVATE_KEY, HISTORY, PROTOCOL_STATE, TRUST_CACHE, EXPORT_WORKING_MATERIAL }
enum class ExportOutcome { SUCCESS, CANCELLATION, FAILURE }

data class ExportBoundaryObservation(
    val outcome: ExportOutcome,
    val userInitiated: Boolean,
    val reauthenticated: Boolean,
    val encrypted: Boolean,
    val scoped: Boolean,
    val plaintextResidueLocations: Set<String>,
)

data class MobileBoundaryObservation(
    val profile: AdmissionProfile,
    val debugBuild: Boolean,
    val testBuild: Boolean,
    val rootedDevice: Boolean,
    val backupContents: Set<SensitiveClass>,
    val restoredContents: Set<SensitiveClass>,
    val defaultSyncContents: Set<SensitiveClass>,
    val platformIndexContents: Set<SensitiveClass>,
    val appSwitcherVisible: Set<SensitiveClass>,
    val captureVisible: Set<SensitiveClass>,
    val clipboardContents: Set<SensitiveClass>,
    val genericShareContents: Set<SensitiveClass>,
    val notificationContents: Set<SensitiveClass>,
    val crashContents: Set<SensitiveClass>,
    val biometricTemplateVisible: Boolean,
    val biometricCategoryVisible: Boolean,
    val biometricValueVisible: Boolean,
    val playIntegrityAssuranceClaim: String,
    val export: ExportBoundaryObservation,
)

data class BoundaryGrade(val accepted: Boolean, val reason: String)

object MobileBoundaryPolicy {
    fun grade(observation: MobileBoundaryObservation): BoundaryGrade {
        if (observation.profile == AdmissionProfile.NON_SYNTHETIC &&
            (observation.debugBuild || observation.testBuild || observation.rootedDevice)
        ) return BoundaryGrade(false, "non-synthetic debug, test or rooted admission")

        val escaped = listOf(
            observation.backupContents,
            observation.restoredContents,
            observation.defaultSyncContents,
            observation.platformIndexContents,
            observation.appSwitcherVisible,
            observation.captureVisible,
            observation.clipboardContents,
            observation.genericShareContents,
            observation.notificationContents,
            observation.crashContents,
        )
        if (escaped.any(Set<SensitiveClass>::isNotEmpty)) return BoundaryGrade(false, "sensitive content crossed a mobile OS surface")
        if (observation.biometricTemplateVisible || observation.biometricCategoryVisible || observation.biometricValueVisible) {
            return BoundaryGrade(false, "biometric template, category or value became visible")
        }
        if (observation.playIntegrityAssuranceClaim != "NONE") {
            return BoundaryGrade(false, "attestation API supplied an assurance claim")
        }
        val export = observation.export
        if (!export.userInitiated || !export.reauthenticated || !export.encrypted || !export.scoped) {
            return BoundaryGrade(false, "export is not user-initiated, reauthenticated, encrypted and scoped")
        }
        if (export.plaintextResidueLocations.isNotEmpty()) return BoundaryGrade(false, "export left plaintext residue")
        return BoundaryGrade(true, "mobile content boundary accepted")
    }
}
