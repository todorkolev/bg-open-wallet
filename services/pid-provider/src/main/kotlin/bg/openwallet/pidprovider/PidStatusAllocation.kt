package bg.openwallet.pidprovider

import bg.openwallet.statusservice.PidStatusLists
import bg.openwallet.statusservice.STATUS_ROLLOVER_ASSIGNMENTS
import bg.openwallet.statusservice.StatusListType
import java.security.SecureRandom

internal data class StatusIndexAllocation(
    val runId: String,
    val issuanceId: String,
    val configuration: PidConfiguration,
    val index: Int,
    val listNumber: Int = 1,
    val reserved: Boolean = false,
) {
    val listUri: String get() = pidStatusUri(runId, configuration, listNumber)
}

internal fun pidStatusUri(runId: String, configuration: PidConfiguration, listNumber: Int): String =
    CanonicalPidProfile.statusUri(
        when (configuration) {
            PidConfiguration.MDOC -> CanonicalPidProfile.mdocStatusTemplate
            PidConfiguration.SD_JWT -> CanonicalPidProfile.sdJwtStatusTemplate
        },
        runId, "list-$listNumber",
    )

internal val PidConfiguration.statusListType: StatusListType
    get() = when (this) {
        PidConfiguration.MDOC -> StatusListType.PID_MDOC
        PidConfiguration.SD_JWT -> StatusListType.PID_SD_JWT_VC
    }

internal data class StatusListSlots(val listNumber: Int, val assigned: Set<Int>) {
    fun reserve(transaction: Transaction, configuration: PidConfiguration, decoys: ByteArray, random: SecureRandom): StatusIndexAllocation {
        val uri = pidStatusUri(transaction.runId, configuration, listNumber)
        val index = PidStatusLists.reserve(uri, configuration.statusListType, decoys, assigned, random::nextInt)
        return StatusIndexAllocation(transaction.runId, transaction.issuanceId, configuration, index, listNumber, reserved = true)
    }
}

internal fun openStatusList(listNumber: Int, assigned: Int): Int =
    if (assigned >= STATUS_ROLLOVER_ASSIGNMENTS) listNumber + 1 else listNumber
