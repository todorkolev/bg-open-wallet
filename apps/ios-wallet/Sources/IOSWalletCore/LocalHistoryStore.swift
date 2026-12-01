import Foundation

/// What the user was shown before an early deletion.
public struct ConsequenceWarning: Equatable, Sendable {
    public let shown: Bool
    public let text: String

    public init(shown: Bool, text: String) {
        self.shown = shown
        self.text = text
    }
}

/// What a capacity deletion must supply before it removes anything.
public struct CapacityDeletionNotice: Equatable, Sendable {
    public let advanceNoticeShown: Bool
    public let exportGuidanceShown: Bool

    public init(advanceNoticeShown: Bool, exportGuidanceShown: Bool) {
        self.advanceNoticeShown = advanceNoticeShown
        self.exportGuidanceShown = exportGuidanceShown
    }
}

/// The minimum retention period, which this core does not know.
///
/// The canonical contract requires a visible minimum retention period and a
/// consequence warning before a deletion inside it. It does not state the
/// length, and no approved profile in this repository states one either, so
/// this core refuses to invent a number: the period is injected by whoever owns
/// the profile, and `unknown` is what it looks like until someone does.
///
/// `unknown` is deliberately not a silent zero. While no period is pinned every
/// deletion counts as early, so the mandated warning is always required. That is
/// the conservative direction: the alternative would let a made-up boundary
/// switch a user protection off.
public struct MinimumRetentionPolicy: Equatable, Sendable {
    private let seconds: Int64?

    private init(seconds: Int64?) { self.seconds = seconds }

    /// No period is pinned, so every user deletion needs its warning.
    public static let unknown = MinimumRetentionPolicy(seconds: nil)

    /// A period supplied by the caller that owns the profile.
    public static func pinned(seconds: Int64) throws -> MinimumRetentionPolicy {
        try requireContract(seconds > 0, "pinned minimum retention must be positive")
        return MinimumRetentionPolicy(seconds: seconds)
    }

    func isEarly(writtenAt: Int64, observedAt: Int64) -> Bool {
        guard let seconds else { return true }
        let (deadline, overflow) = writtenAt.addingReportingOverflow(seconds)
        return overflow || observedAt < deadline
    }
}

/// Whether a capacity-driven deletion is authorised at all.
///
/// Naming `.capacityPolicy` as the actor says who is asking; it does not say
/// that a capacity policy has been approved for this wallet. No capacity profile
/// is pinned anywhere in this repository, so the authorization is a separate
/// decision the trusted in-process caller injects, and its absence refuses.
/// Nothing here consults a service, a signature, a clock or an authentication
/// framework: the caller IS the policy boundary, and this type only records
/// which of its two states that boundary is in.
public enum CapacityDeletionAuthorization: Equatable, Sendable {
    /// No capacity policy is configured. Every capacity deletion is refused.
    case unconfigured

    /// An explicitly authorised capacity policy, named by its owner.
    case authorized(policyLabel: String)

    var isAuthorized: Bool {
        switch self {
        case .unconfigured: false
        case let .authorized(label): !label.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }
    }
}

/// The device-local history store and its deletion boundary.
///
/// It is in-process by construction: there is no client, no address and no
/// synchronisation hook anywhere on this path, so "no backend history store,
/// sync path or central index" is a property of the type rather than a policy
/// the caller is asked to respect. Records are validated by the independent
/// oracle on write, so an incomplete record cannot enter the store at all.
public final class LocalHistoryStore {
    private let minimumRetention: MinimumRetentionPolicy
    private var storage: [String: LocalHistoryRecord] = [:]
    private var order: [String] = []

    public init(minimumRetention: MinimumRetentionPolicy) {
        self.minimumRetention = minimumRetention
    }

    @discardableResult
    public func write(_ record: LocalHistoryRecord) throws -> LocalHistoryRecord {
        try LocalHistoryFieldOracle.verify(record)
        let identifier = record.envelope.transactionIdentifier
        try requireContract(storage[identifier] == nil, "duplicate local-history identifier")
        storage[identifier] = record
        order.append(identifier)
        return record
    }

    public func record(_ identifier: String) -> LocalHistoryRecord? { storage[identifier] }

    public func records() -> [LocalHistoryRecord] { order.compactMap { storage[$0] } }

    public func count() -> Int { storage.count }

    /// The identifier list a later export may carry, in the exact shape
    /// `SyntheticHistoryExport` requires. A deleted record is absent here, which
    /// is what makes it absent from every later export.
    public func exportableIdentifiers() -> [String] {
        storage.keys.sorted { left, right in
            Array(left.utf8).lexicographicallyPrecedes(Array(right.utf8))
        }
    }

    public func deleteByUser(
        _ identifier: String, observedAtEpochSeconds: Int64, warning: ConsequenceWarning?
    ) throws -> HistoryDeletionOutcome {
        guard let record = storage[identifier] else { return .refusedUnknownRecord }
        let writtenAt = try WalletEncoding.utcSecondsToEpoch(record.envelope.time)
        // With no pinned period every deletion is inside it, so the warning is
        // always required. A blank warning is not a warning: the trim refuses
        // whitespace-only text as well as the empty string, exactly as the
        // Kotlin core's `isBlank` does.
        let early = minimumRetention.isEarly(writtenAt: writtenAt, observedAt: observedAtEpochSeconds)
        let warningText = (warning?.text ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        if early, warning == nil || !(warning?.shown ?? false) || warningText.isEmpty {
            return .refusedMissingConsequenceWarning
        }
        remove(identifier)
        return .deleted
    }

    /// The only admitted non-user deletion: a size-driven capacity policy the
    /// caller has explicitly authorised, and only with advance notice and export
    /// guidance. Every other non-user actor is refused first, and an
    /// unconfigured authorization is refused next - being named
    /// `.capacityPolicy` is not itself permission to delete. Nothing is removed
    /// before all four gates pass.
    public func deleteWithoutUser(
        _ identifier: String, actor: HistoryDeletionActor,
        authorization: CapacityDeletionAuthorization, notice: CapacityDeletionNotice?
    ) -> HistoryDeletionOutcome {
        guard storage[identifier] != nil else { return .refusedUnknownRecord }
        guard actor == .capacityPolicy else { return .refusedNonUserDeletion }
        guard authorization.isAuthorized else { return .refusedUnconfiguredCapacityPolicy }
        guard let notice, notice.advanceNoticeShown else { return .refusedMissingAdvanceNotice }
        guard notice.exportGuidanceShown else { return .refusedMissingExportGuidance }
        remove(identifier)
        return .deleted
    }

    private func remove(_ identifier: String) {
        storage.removeValue(forKey: identifier)
        order.removeAll { $0 == identifier }
    }
}

/// Writers that turn the cores' ACTUAL flow outcomes into records.
///
/// Each producer-driven writer takes the type its flow already produces and
/// derives the envelope result from that observed output, so the caller cannot
/// declare an outcome the flow did not reach. The presentation writers are the
/// clearest case: they receive the structures that HOLD attribute values -
/// `MinimizedDisclosure` online, `ProximityResponseSnapshot` in proximity - and
/// record only identifiers, so the "no attribute values" property is exercised
/// against structures that could violate it.
///
/// Four types have no upstream producer anywhere in this core: `DPAReport`,
/// `CredentialDeletion`, `CredentialReissuance` and `OtherTransaction`. Their
/// writers are explicitly caller-composed and say so. They activate no flow, no
/// backend and no application shell, and the real DPA surface and the FULL
/// reissuance producers stay with their existing owners.
public enum LocalHistoryWriters {
    /// An online presentation, written from the client's own observable state
    /// and the disclosure it actually produced.
    public static func onlinePresentation(
        transactionIdentifier: String, time: String, state: OnlinePresentationState,
        authorization: DisclosureAuthorization, minimized: MinimizedDisclosure?,
        relyingParty: HistoryParty, intermediary: HistoryIntermediary?, registrarURL: String,
        intendedPurposes: [String], privacyPolicyReferences: [String],
        supervisingAuthority: SupervisingAuthority, credentialTypes: [String],
        nonCompletionReason: String?
    ) -> LocalHistoryRecord {
        let completed = state == .responded && minimized != nil
        return LocalHistoryRecord(
            envelope: HistoryEnvelope(
                transactionIdentifier: transactionIdentifier, time: time,
                transactionType: .presentation, transactionResult: result(completed)
            ),
            payload: .presentation(PresentationPayload(
                relyingParty: relyingParty,
                intermediaryPresent: intermediary != nil,
                intermediary: intermediary,
                registrarURL: registrarURL,
                intendedPurposes: intendedPurposes,
                privacyPolicyReferences: privacyPolicyReferences,
                supervisingAuthority: supervisingAuthority,
                credentialTypes: credentialTypes,
                // Requested identifiers come from the authorised choice; presented
                // identifiers are the KEYS of what actually left the wallet. The
                // values that key map holds are deliberately not read.
                requestedClaimIdentifiers: authorization.chosenAttributes.sorted(),
                presentedClaimIdentifiers: (minimized?.attributes.keys).map { Array($0).sorted() } ?? [],
                nonCompletionReason: cause(completed, nonCompletionReason)
            ))
        )
    }

    /// A proximity presentation, written from the reader's request and the
    /// device response the client actually returned.
    ///
    /// It is a separate writer rather than a reuse of the online one: proximity
    /// has no `OnlinePresentationState`, its requested identifiers come from the
    /// reader's own request instead of an online authorisation, and its
    /// credential type is the mdoc document type the exchange named. A refused
    /// proximity exchange returns no snapshot at all, which is exactly what a
    /// non-completed proximity record is written from.
    public static func proximityPresentation(
        transactionIdentifier: String, time: String, request: ProximityPresentationRequest,
        snapshot: ProximityResponseSnapshot?, relyingParty: HistoryParty,
        intermediary: HistoryIntermediary?, registrarURL: String, intendedPurposes: [String],
        privacyPolicyReferences: [String], supervisingAuthority: SupervisingAuthority,
        nonCompletionReason: String?
    ) -> LocalHistoryRecord {
        let completed = snapshot != nil
        return LocalHistoryRecord(
            envelope: HistoryEnvelope(
                transactionIdentifier: transactionIdentifier, time: time,
                transactionType: .presentation, transactionResult: result(completed)
            ),
            payload: .presentation(PresentationPayload(
                relyingParty: relyingParty,
                intermediaryPresent: intermediary != nil,
                intermediary: intermediary,
                registrarURL: registrarURL,
                intendedPurposes: intendedPurposes,
                privacyPolicyReferences: privacyPolicyReferences,
                supervisingAuthority: supervisingAuthority,
                credentialTypes: [request.documentType],
                requestedClaimIdentifiers: request.requestedAttributes.sorted(),
                // The snapshot names what the device response disclosed. Its
                // values never enter this core's history at all.
                presentedClaimIdentifiers: snapshot.map { $0.disclosedAttributes.sorted() } ?? [],
                nonCompletionReason: cause(completed, nonCompletionReason)
            ))
        )
    }

    /// A synthetic signing operation, written from the signing client's own
    /// state and the receipt it actually returned.
    public static func signingSealing(
        transactionIdentifier: String, time: String, state: SyntheticSigningState,
        receipt: SyntheticSigningReceipt?, provider: HistoryParty,
        signingTransactionIdentifier: String, certificateIdentifier: String, dtbsrDigest: String,
        fileIdentifier: String?, fileName: String?, fileSizeBytes: Int?,
        testCertificateReference: String, testCertificateStatus: SyntheticTestCertificateStatus,
        nonCompletionReason: String?
    ) -> LocalHistoryRecord {
        let completed = state == .finalized && receipt != nil
        return LocalHistoryRecord(
            envelope: HistoryEnvelope(
                transactionIdentifier: transactionIdentifier, time: time,
                transactionType: .signingSealing, transactionResult: result(completed)
            ),
            payload: .signingSealing(SigningSealingPayload(
                provider: provider,
                signingTransactionIdentifier: signingTransactionIdentifier,
                certificateIdentifier: certificateIdentifier,
                dtbsrDigest: dtbsrDigest,
                fileIdentifier: fileIdentifier,
                fileName: fileName,
                fileSizeBytes: fileSizeBytes,
                syntheticMarker: syntheticSigningMarker,
                testCertificateReference: testCertificateReference,
                testCertificateStatus: testCertificateStatus,
                finalValidationOutcome: receipt?.validation ?? .indeterminate,
                nonCompletionReason: cause(completed, nonCompletionReason)
            ))
        )
    }

    /// A data deletion request. The local dispatch state and therefore the
    /// envelope result are PRODUCER-DRIVEN: they come from the transport state
    /// the purpose-bound hand-off policy actually reached.
    ///
    /// The claim identifiers are supplied by the caller, and deliberately not
    /// read off the receipt. A purpose-bound hand-off carries its own minimum
    /// scope - the fields the hand-off itself needs - which is a different set
    /// from the claims the user asked a relying party to erase. Recording the
    /// one as the other would make the record untruthful, so the two stay apart
    /// until a flow that models an erasure scope exists.
    public static func dataDeletionRequest(
        transactionIdentifier: String, time: String, receipt: PurposeBoundHandoffReceipt,
        claimIdentifiers: [String], relyingPartyIdentifier: String, relyingPartyName: String,
        destinationChannel: DPAContactChannel, destinationContact: String, nonCompletionReason: String?
    ) -> LocalHistoryRecord {
        let dispatch = dispatchState(receipt.transportState)
        // Completed is the LOCAL operation finishing, which for a hand-off is
        // the wallet actually handing control to the pinned channel. A request
        // still sitting in the transport queue has been admitted, not handed
        // off, so it is NOT completed. And a hand-off that DID reach the
        // transport is still not delivery, acknowledgement or erasure, which is
        // why the dispatch state is recorded beside the result and never folded
        // into it.
        let completed = dispatch == .handedOff
        return LocalHistoryRecord(
            envelope: HistoryEnvelope(
                transactionIdentifier: transactionIdentifier, time: time,
                transactionType: .dataDeletionRequest, transactionResult: result(completed)
            ),
            payload: .dataDeletionRequest(DataDeletionRequestPayload(
                relyingPartyIdentifier: relyingPartyIdentifier,
                relyingPartyName: relyingPartyName,
                claimIdentifiers: claimIdentifiers.sorted(),
                destinationChannel: destinationChannel,
                destinationContact: destinationContact,
                localDispatchState: dispatch,
                nonCompletionReason: cause(completed, nonCompletionReason)
            ))
        )
    }

    /// A DPA report. CALLER-COMPOSED: no core in this repository initiates one,
    /// so there is no producer output to derive from and nothing here starts a
    /// report, opens a channel or reaches a supervisory authority. The real DPA
    /// initiation surface stays with its existing owner.
    public static func dpaReport(
        transactionIdentifier: String, time: String, authorityName: String, authorityCountry: String,
        channel: DPAContactChannel, initiationTarget: String, subjectRelyingPartyIdentifier: String,
        subjectIntermediaryIdentifier: String?, requestedClaimIdentifiers: [String],
        dispatch: LocalDispatchState, recipientAcknowledgementReference: String?, nonCompletionReason: String?
    ) -> LocalHistoryRecord {
        // Same rule as the hand-off above: only an actually dispatched report
        // has finished its local operation. A report still queued has not.
        let completed = dispatch == .handedOff
        return LocalHistoryRecord(
            envelope: HistoryEnvelope(
                transactionIdentifier: transactionIdentifier, time: time,
                transactionType: .dpaReport, transactionResult: result(completed)
            ),
            payload: .dpaReport(DPAReportPayload(
                authorityName: authorityName,
                authorityCountry: authorityCountry,
                channel: channel,
                initiationTarget: initiationTarget,
                subjectRelyingPartyIdentifier: subjectRelyingPartyIdentifier,
                subjectIntermediaryIdentifier: subjectIntermediaryIdentifier,
                requestedClaimIdentifiers: requestedClaimIdentifiers.sorted(),
                localDispatchState: dispatch,
                recipientAcknowledgementReference: recipientAcknowledgementReference,
                nonCompletionReason: cause(completed, nonCompletionReason)
            ))
        )
    }

    /// A PID credential issuance, written from what the issuance client's own
    /// state says actually happened.
    ///
    /// Completion is the DELTA in the client's held credentials across the
    /// submit, not an outcome word the caller supplies: a credential either
    /// arrived or it did not. This is also why there is no `reissuance`
    /// parameter. An `authenticatedInvalidNonceNoSideEffects` submit re-attempts
    /// the same still-unissued credential, so the recovery submit that follows
    /// is the SAME issuance operation reaching its end - never a reissuance of
    /// something already issued.
    public static func credentialIssuance(
        transactionIdentifier: String, time: String, before: PIDClientSnapshot,
        after: PIDClientSnapshot, exchange: PIDCredentialExchange, provider: HistoryParty,
        registrarURL: String, userTriggered: Bool, nonCompletionReason: String?
    ) throws -> LocalHistoryRecord {
        let held = { (snapshot: PIDClientSnapshot) in
            snapshot.pendingCredentialCount + snapshot.activeCredentialCount
        }
        let completed = held(after) > held(before)
        return LocalHistoryRecord(
            envelope: HistoryEnvelope(
                transactionIdentifier: transactionIdentifier, time: time,
                transactionType: .credentialIssuance, transactionResult: result(completed)
            ),
            payload: .credentialIssuance(try CredentialIssuancePayload(
                kind: .issuance,
                provider: provider,
                requestedCount: exchange.proofCount,
                issuedCount: completed ? exchange.credentialCount : 0,
                requestedCredentialTypes: [exchange.configurationID],
                issuedCredentialTypes: completed ? [exchange.configurationID] : [],
                userTriggered: userTriggered,
                registrarURL: registrarURL,
                nonCompletionReason: cause(completed, nonCompletionReason)
            ))
        )
    }

    /// The approved hidden single-use proof-of-age pool issuance, recorded as
    /// the ONE batch operation it is.
    ///
    /// BOTH counts are read off the snapshot the epoch produced, and both are
    /// the epoch's ISSUANCE-OPERATION facts rather than its live key inventory.
    /// `targetKeyCount` is inventory: retirement and teardown are supposed to
    /// empty it, and reading a history count from it would let cleanup rewrite
    /// history - an epoch that really sent a 30-key request and got none back
    /// would be recorded as having asked for nothing. So the requested count is
    /// the epoch's own `requestedCredentialCount`, latched when the operation
    /// was stated, and the issued count is its `issuedCredentialCount`, latched
    /// when the batch actually committed. Neither survives as key material, and
    /// the caller supplies no count at all, so a count the epoch never had is
    /// not expressible here.
    ///
    /// Completion is that same latched fact and not a later lifecycle state: an
    /// issuance that committed and was afterwards torn down or cancelled stays
    /// completed, because AC1 completion is the local operation finishing, not
    /// the absence of a later erasure. An epoch that never committed issued
    /// nothing, which is what its `issuedCount` says.
    ///
    /// Nothing per-credential reaches the record - no ordinal, no status
    /// reference, no generation identifier - so the history of this pool exposes
    /// no offer, no management surface and no generic credential route.
    public static func proofOfAgeIssuance(
        transactionIdentifier: String, time: String, epoch: ProofOfAgeEpochSnapshot,
        credentialType: String, provider: HistoryParty,
        registrarURL: String, nonCompletionReason: String?
    ) throws -> LocalHistoryRecord {
        let completed = epoch.issuedCredentialCount > 0
        return LocalHistoryRecord(
            envelope: HistoryEnvelope(
                transactionIdentifier: transactionIdentifier, time: time,
                transactionType: .credentialIssuance, transactionResult: result(completed)
            ),
            payload: .credentialIssuance(try CredentialIssuancePayload(
                kind: .issuance,
                provider: provider,
                requestedCount: epoch.requestedCredentialCount,
                issuedCount: epoch.issuedCredentialCount,
                requestedCredentialTypes: [credentialType],
                issuedCredentialTypes: completed ? [credentialType] : [],
                // The pool refills itself on its own schedule; no user asked.
                userTriggered: false,
                registrarURL: registrarURL,
                nonCompletionReason: cause(completed, nonCompletionReason)
            ))
        )
    }

    /// A credential reissuance. CALLER-COMPOSED: neither core performs one, so
    /// this writer derives nothing and activates nothing. The actual FULL
    /// reissuance producers stay with their existing owners. It is deliberately
    /// unreachable from any producer path, which is what keeps a retry inside an
    /// issuance flow from ever being recorded as a reissuance.
    public static func credentialReissuance(
        transactionIdentifier: String, time: String, completed: Bool, provider: HistoryParty,
        requestedCount: Int, issuedCount: Int, requestedCredentialTypes: [String],
        issuedCredentialTypes: [String], userTriggered: Bool, registrarURL: String,
        nonCompletionReason: String?
    ) throws -> LocalHistoryRecord {
        LocalHistoryRecord(
            envelope: HistoryEnvelope(
                transactionIdentifier: transactionIdentifier, time: time,
                transactionType: .credentialReissuance, transactionResult: result(completed)
            ),
            payload: .credentialIssuance(try CredentialIssuancePayload(
                kind: .reissuance,
                provider: provider,
                requestedCount: requestedCount,
                issuedCount: issuedCount,
                requestedCredentialTypes: requestedCredentialTypes,
                issuedCredentialTypes: issuedCredentialTypes,
                userTriggered: userTriggered,
                registrarURL: registrarURL,
                nonCompletionReason: cause(completed, nonCompletionReason)
            ))
        )
    }

    /// A local credential deletion. CALLER-COMPOSED: this core holds no
    /// credential store to delete from, and the record is a LOCAL deletion, not
    /// issuer revocation.
    public static func credentialDeletion(
        transactionIdentifier: String, time: String, completed: Bool, credentialType: String,
        issuerIdentifier: String, issuerName: String, nonCompletionReason: String?
    ) -> LocalHistoryRecord {
        LocalHistoryRecord(
            envelope: HistoryEnvelope(
                transactionIdentifier: transactionIdentifier, time: time,
                transactionType: .credentialDeletion, transactionResult: result(completed)
            ),
            payload: .credentialDeletion(CredentialDeletionPayload(
                credentialType: credentialType,
                issuerIdentifier: issuerIdentifier,
                issuerName: issuerName,
                nonCompletionReason: cause(completed, nonCompletionReason)
            ))
        )
    }

    /// A project event with no pinned type. CALLER-COMPOSED, and never a way to
    /// record one of the pinned types under another name - the oracle refuses
    /// that separately.
    public static func otherTransaction(
        transactionIdentifier: String, time: String, completed: Bool, description: String,
        projectFields: [String: String], nonCompletionReason: String?
    ) -> LocalHistoryRecord {
        LocalHistoryRecord(
            envelope: HistoryEnvelope(
                transactionIdentifier: transactionIdentifier, time: time,
                transactionType: .otherTransaction, transactionResult: result(completed)
            ),
            payload: .otherTransaction(OtherTransactionPayload(
                description: description,
                projectFields: projectFields,
                nonCompletionReason: cause(completed, nonCompletionReason)
            ))
        )
    }

    private static func result(_ completed: Bool) -> TransactionResult { completed ? .completed : .notCompleted }

    private static func cause(_ completed: Bool, _ reason: String?) -> String? { completed ? nil : reason }

    private static func dispatchState(_ state: HandoffTransportState) -> LocalDispatchState {
        switch state {
        case .queued: .initiated
        case .handedOff, .received: .handedOff
        case .failedRetryable, .failedFinal: .failed
        case .expired, .deleted: .cancelled
        }
    }
}
