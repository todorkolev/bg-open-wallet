import Foundation

public enum HandoffChannel: CaseIterable, Sendable { case selfCare, support, controllerRights }
public enum HandoffTransportState: String, CaseIterable, Sendable {
    case queued = "QUEUED"
    case handedOff = "HANDED_OFF"
    case received = "RECEIVED"
    case failedRetryable = "FAILED_RETRYABLE"
    case failedFinal = "FAILED_FINAL"
    case expired = "EXPIRED"
    case deleted = "DELETED"
}
public enum RightsRequestDisposition: String, CaseIterable, Sendable {
    case handOff = "hand-off"
    case accepted
    case partial
    case retained
    case processorPending = "processor-pending"
    case completed
}
public enum HandoffPurpose: CaseIterable, Sendable { case lostUnitRecovery, technicalSupport, controllerRightsAction }

public struct PurposeBoundHandoffRequest: Sendable {
    public let channel: HandoffChannel
    public let purpose: HandoffPurpose
    public let authority: String
    public let oneTimeReference: String
    public let selectedScope: Set<String>

    public init(
        channel: HandoffChannel, purpose: HandoffPurpose, authority: String,
        oneTimeReference: String, selectedScope: Set<String>
    ) {
        self.channel = channel
        self.purpose = purpose
        self.authority = authority
        self.oneTimeReference = oneTimeReference
        self.selectedScope = selectedScope
    }
}

public struct PurposeBoundHandoffReceipt: Sendable {
    public let channel: HandoffChannel
    public let purpose: HandoffPurpose
    public let authority: String
    public let oneTimeReferenceDigest: String
    public let selectedScope: Set<String>
    public let transportState: HandoffTransportState

    fileprivate func with(state: HandoffTransportState) -> PurposeBoundHandoffReceipt {
        PurposeBoundHandoffReceipt(
            channel: channel, purpose: purpose, authority: authority,
            oneTimeReferenceDigest: oneTimeReferenceDigest,
            selectedScope: selectedScope, transportState: state
        )
    }
}

public struct RightsRequestReceipt: Sendable {
    public let handoff: PurposeBoundHandoffReceipt
    public let disposition: RightsRequestDisposition

    fileprivate init(handoff: PurposeBoundHandoffReceipt, disposition: RightsRequestDisposition) throws {
        try requireContract(handoff.channel == .controllerRights, "rights receipt is not controller-scoped")
        self.handoff = handoff
        self.disposition = disposition
    }
}

public final class PurposeBoundHandoffPolicy {
    private static let purposeByChannel: [HandoffChannel: HandoffPurpose] = [
        .selfCare: .lostUnitRecovery,
        .support: .technicalSupport,
        .controllerRights: .controllerRightsAction,
    ]
    private static let authorityByChannel: [HandoffChannel: String] = [
        .selfCare: "selfcare.bg-open-wallet.test",
        .support: "support.bg-open-wallet.test",
        .controllerRights: "rights.bg-open-wallet.test",
    ]
    private static let exactScopeByPurpose: [HandoffPurpose: Set<String>] = [
        .lostUnitRecovery: ["unit_reference"],
        .technicalSupport: ["case_summary"],
        .controllerRightsAction: ["action", "controller_reference"],
    ]
    private var consumedReferences = Set<String>()

    public init() {}

    public func admit(_ request: PurposeBoundHandoffRequest) throws -> PurposeBoundHandoffReceipt {
        try requireContract(Self.purposeByChannel[request.channel] == request.purpose, "handoff purpose/channel mismatch")
        try requireContract(Self.authorityByChannel[request.channel] == request.authority, "handoff authority is not allowlisted for purpose")
        try requireContract(SyntheticTransportTrust.authorities.contains(request.authority), "handoff authority is outside closed egress policy")
        try requireID128(request.oneTimeReference, field: "handoff one-time reference")
        try requireContract(request.selectedScope == Self.exactScopeByPurpose[request.purpose], "handoff scope is not the exact minimum")
        let digest = WalletEncoding.lowercaseHex(try WalletCrypto.sha256(Data(request.oneTimeReference.utf8)))
        try requireContract(consumedReferences.insert(digest).inserted, "handoff reference was already used")
        return PurposeBoundHandoffReceipt(
            channel: request.channel, purpose: request.purpose, authority: request.authority,
            oneTimeReferenceDigest: digest, selectedScope: request.selectedScope,
            transportState: .queued
        )
    }

    public func advanceTransport(
        _ receipt: PurposeBoundHandoffReceipt, to state: HandoffTransportState
    ) throws -> PurposeBoundHandoffReceipt {
        let allowed: Set<HandoffTransportState> = switch receipt.transportState {
        case .queued: [.handedOff, .failedRetryable, .failedFinal, .expired]
        case .handedOff: [.received, .failedRetryable, .failedFinal, .expired]
        case .failedRetryable: [.queued, .failedFinal, .expired]
        case .received, .failedFinal, .expired: [.deleted]
        case .deleted: []
        }
        try requireContract(allowed.contains(state), "handoff transport transition is not truthful")
        return receipt.with(state: state)
    }

    public func beginRights(_ receipt: PurposeBoundHandoffReceipt) throws -> RightsRequestReceipt {
        try requireContract(
            receipt.transportState == .handedOff || receipt.transportState == .received,
            "rights hand-off is not transport-ready"
        )
        return try RightsRequestReceipt(handoff: receipt, disposition: .handOff)
    }

    public func advanceRights(
        _ receipt: RightsRequestReceipt, to disposition: RightsRequestDisposition
    ) throws -> RightsRequestReceipt {
        let allowed: Set<RightsRequestDisposition> = switch receipt.disposition {
        case .handOff: [.accepted, .partial, .retained]
        case .accepted: [.processorPending, .partial, .retained, .completed]
        case .processorPending: [.partial, .retained, .completed]
        case .partial, .retained, .completed: []
        }
        try requireContract(allowed.contains(disposition), "rights disposition transition is not truthful")
        return try RightsRequestReceipt(handoff: receipt.handoff, disposition: disposition)
    }
}
