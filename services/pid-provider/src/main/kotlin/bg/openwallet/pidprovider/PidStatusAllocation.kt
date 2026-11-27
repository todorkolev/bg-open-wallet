package bg.openwallet.pidprovider

import java.security.SecureRandom

internal data class StatusIndexAllocation(
    val runId: String,
    val issuanceId: String,
    val configuration: PidConfiguration,
    val index: Int,
    val listNumber: Int = 1,
) {
    val listUri: String
        get() = CanonicalPidProfile.statusUri(
            when (configuration) {
                PidConfiguration.MDOC -> CanonicalPidProfile.mdocStatusTemplate
                PidConfiguration.SD_JWT -> CanonicalPidProfile.sdJwtStatusTemplate
            },
            runId, "list-$listNumber",
        )
}

internal data class StatusListSlots(val listNumber: Int, val assigned: Set<Int>) {
    fun choose(transaction: Transaction, configuration: PidConfiguration, random: SecureRandom): StatusIndexAllocation {
        // Select a uniformly random rank among the free slots in the allocatable range.
        var index = random.nextInt(CanonicalPidProfile.statusAllocatableCardinality - assigned.size)
        for (occupied in assigned.sorted()) {
            if (occupied > index) break
            index += 1
        }
        return StatusIndexAllocation(transaction.runId, transaction.issuanceId, configuration, index, listNumber)
    }
}

internal fun openStatusList(listNumber: Int, assigned: Int): Int =
    if (assigned >= CanonicalPidProfile.statusAllocatableCardinality * 3 / 4) listNumber + 1 else listNumber
