package bg.openwallet.androidwallet

enum class HandoffChannel { SELF_CARE, SUPPORT, CONTROLLER_RIGHTS }
enum class HandoffTransportState { QUEUED, HANDED_OFF, RECEIVED, FAILED_RETRYABLE, FAILED_FINAL, EXPIRED, DELETED }
enum class RightsRequestDisposition(val wireValue: String) {
    HAND_OFF("hand-off"),
    ACCEPTED("accepted"),
    PARTIAL("partial"),
    RETAINED("retained"),
    PROCESSOR_PENDING("processor-pending"),
    COMPLETED("completed"),
}
enum class HandoffPurpose { LOST_UNIT_RECOVERY, TECHNICAL_SUPPORT, CONTROLLER_RIGHTS_ACTION }

data class PurposeBoundHandoffRequest(
    val channel: HandoffChannel,
    val purpose: HandoffPurpose,
    val authority: String,
    val oneTimeReference: String,
    val selectedScope: Set<String>,
)

data class PurposeBoundHandoffReceipt(
    val channel: HandoffChannel,
    val purpose: HandoffPurpose,
    val authority: String,
    val oneTimeReferenceDigest: String,
    val selectedScope: Set<String>,
    val transportState: HandoffTransportState,
)

data class RightsRequestReceipt(
    val handoff: PurposeBoundHandoffReceipt,
    val disposition: RightsRequestDisposition,
) {
    init {
        require(handoff.channel == HandoffChannel.CONTROLLER_RIGHTS) { "rights receipt is not controller-scoped" }
    }
}

class PurposeBoundHandoffPolicy {
    companion object {
        private val purposeByChannel = mapOf(
            HandoffChannel.SELF_CARE to HandoffPurpose.LOST_UNIT_RECOVERY,
            HandoffChannel.SUPPORT to HandoffPurpose.TECHNICAL_SUPPORT,
            HandoffChannel.CONTROLLER_RIGHTS to HandoffPurpose.CONTROLLER_RIGHTS_ACTION,
        )
        private val authorityByChannel = mapOf(
            HandoffChannel.SELF_CARE to "selfcare.bg-open-wallet.test",
            HandoffChannel.SUPPORT to "support.bg-open-wallet.test",
            HandoffChannel.CONTROLLER_RIGHTS to "rights.bg-open-wallet.test",
        )
        private val exactScopeByPurpose = mapOf(
            HandoffPurpose.LOST_UNIT_RECOVERY to setOf("unit_reference"),
            HandoffPurpose.TECHNICAL_SUPPORT to setOf("case_summary"),
            HandoffPurpose.CONTROLLER_RIGHTS_ACTION to setOf("action", "controller_reference"),
        )
    }

    private val consumedReferences = mutableSetOf<String>()

    fun admit(request: PurposeBoundHandoffRequest): PurposeBoundHandoffReceipt {
        require(purposeByChannel[request.channel] == request.purpose) { "handoff purpose/channel mismatch" }
        require(authorityByChannel[request.channel] == request.authority) { "handoff authority is not allowlisted for purpose" }
        require(request.authority in NetworkSecurityConfigPolicy.exactAuthorities) { "handoff authority is outside closed egress policy" }
        requireId128(request.oneTimeReference, "handoff one-time reference")
        require(request.selectedScope == exactScopeByPurpose[request.purpose]) { "handoff scope is not the exact minimum" }
        val referenceDigest = Encoding.lowercaseHex(Encoding.sha256(request.oneTimeReference.toByteArray()))
        require(consumedReferences.add(referenceDigest)) { "handoff reference was already used" }
        return PurposeBoundHandoffReceipt(
            request.channel,
            request.purpose,
            request.authority,
            referenceDigest,
            request.selectedScope.toSet(),
            HandoffTransportState.QUEUED,
        )
    }

    fun advanceTransport(receipt: PurposeBoundHandoffReceipt, state: HandoffTransportState): PurposeBoundHandoffReceipt {
        val allowed = when (receipt.transportState) {
            HandoffTransportState.QUEUED -> setOf(
                HandoffTransportState.HANDED_OFF,
                HandoffTransportState.FAILED_RETRYABLE,
                HandoffTransportState.FAILED_FINAL,
                HandoffTransportState.EXPIRED,
            )
            HandoffTransportState.HANDED_OFF -> setOf(
                HandoffTransportState.RECEIVED,
                HandoffTransportState.FAILED_RETRYABLE,
                HandoffTransportState.FAILED_FINAL,
                HandoffTransportState.EXPIRED,
            )
            HandoffTransportState.FAILED_RETRYABLE -> setOf(
                HandoffTransportState.QUEUED,
                HandoffTransportState.FAILED_FINAL,
                HandoffTransportState.EXPIRED,
            )
            HandoffTransportState.RECEIVED,
            HandoffTransportState.FAILED_FINAL,
            HandoffTransportState.EXPIRED,
            -> setOf(HandoffTransportState.DELETED)
            HandoffTransportState.DELETED -> emptySet()
        }
        require(state in allowed) { "handoff transport transition is not truthful" }
        return receipt.copy(transportState = state)
    }

    fun beginRights(receipt: PurposeBoundHandoffReceipt): RightsRequestReceipt {
        require(receipt.transportState == HandoffTransportState.HANDED_OFF ||
            receipt.transportState == HandoffTransportState.RECEIVED) { "rights hand-off is not transport-ready" }
        return RightsRequestReceipt(receipt, RightsRequestDisposition.HAND_OFF)
    }

    fun advanceRights(receipt: RightsRequestReceipt, disposition: RightsRequestDisposition): RightsRequestReceipt {
        val allowed = when (receipt.disposition) {
            RightsRequestDisposition.HAND_OFF -> setOf(
                RightsRequestDisposition.ACCEPTED,
                RightsRequestDisposition.PARTIAL,
                RightsRequestDisposition.RETAINED,
            )
            RightsRequestDisposition.ACCEPTED -> setOf(
                RightsRequestDisposition.PROCESSOR_PENDING,
                RightsRequestDisposition.PARTIAL,
                RightsRequestDisposition.RETAINED,
                RightsRequestDisposition.COMPLETED,
            )
            RightsRequestDisposition.PROCESSOR_PENDING -> setOf(
                RightsRequestDisposition.PARTIAL,
                RightsRequestDisposition.RETAINED,
                RightsRequestDisposition.COMPLETED,
            )
            RightsRequestDisposition.PARTIAL,
            RightsRequestDisposition.RETAINED,
            RightsRequestDisposition.COMPLETED,
            -> emptySet()
        }
        require(disposition in allowed) { "rights disposition transition is not truthful" }
        return receipt.copy(disposition = disposition)
    }
}
