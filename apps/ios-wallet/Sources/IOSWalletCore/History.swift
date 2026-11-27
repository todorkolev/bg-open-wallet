import Foundation

/// The canonical local-history record contract and its user deletion controls.
///
/// The project contract for these records is
/// docs/architecture/security-and-privacy.md, "Local history и GDPR действия":
/// every record carries the common envelope and exactly one type-specific
/// payload holding that type's whole mandatory set, not a display summary.
///
/// Four properties are removed by construction rather than detected:
///
///  * No attribute value is representable. A payload holds claim IDENTIFIERS
///    only, each constrained to a lowercase token shape, so a value such as a
///    name or a birth date cannot be written into one of these lists at all.
///  * No transport exists. Nothing in this file can reach a socket, a backend
///    history store, a synchronisation path or a central index: the store is an
///    in-process structure and the only egress in this module stays the
///    separately gated, fresh-authorised `SyntheticHistoryExport`.
///  * `completed` cannot silently mean delivery. It is defined on the local
///    operation only, and every hand-off type carries its own dispatch state
///    beside the envelope result, so the two can never collapse into one.
///  * The TYPED ASSURANCE SURFACE of a synthetic signing record is closed. Its
///    marker is pinned by equality to SYNTHETIC TEST, its status is a closed
///    enum whose every member names the synthetic test lane, its final outcome
///    is the existing `TypedValidationResult`, and its certificate reference
///    must be an opaque token. None of those four can state an
///    УЕП/AdES/QES/QC/qseal/timestamp/legal-effect claim, so there is no prose
///    to scan on that surface. This is NOT a claim that the whole payload is
///    closed: `fileName`, `fileIdentifier`, `signingTransactionIdentifier`,
///    `certificateIdentifier` and `dtbsrDigest` are free text by contract -
///    ordinary file and transaction metadata must stay free, and a document
///    named after a qualified decision is a document name, not an assurance
///    claim. No prose scanner is added for them, because one that could catch a
///    determined caller would also refuse legitimate metadata.
///
/// This file adds the baseline types BGOW-001.159 owns. W2W, pseudonym,
/// certificate and the conditional TS12 SCA presentation extension stay with
/// their existing owners and are deliberately absent here.

/// The pinned TS10 transaction types this task owns.
public enum TransactionType: String, CaseIterable, Sendable {
    case presentation = "Presentation"
    case signingSealing = "SigningSealing"
    case dataDeletionRequest = "DataDeletionRequest"
    case dpaReport = "DPAReport"
    case credentialIssuance = "CredentialIssuance"
    case credentialReissuance = "CredentialReissuance"
    case credentialDeletion = "CredentialDeletion"
    case otherTransaction = "OtherTransaction"
}

/// The pinned TS10 result enum. `completed` states only that the local wallet
/// operation for this type finished; for an external hand-off it is never
/// recipient delivery, recipient action or completed erasure.
public enum TransactionResult: String, CaseIterable, Sendable {
    case completed = "Completed"
    case notCompleted = "NotCompleted"
}

/// The pinned DPA contact channel vocabulary.
public enum DPAContactChannel: String, CaseIterable, Sendable {
    case web, email, phone
}

/// Local dispatch state of an external hand-off. Never an acknowledgement.
public enum LocalDispatchState: String, CaseIterable, Sendable {
    case initiated = "INITIATED"
    case handedOff = "HANDED_OFF"
    case cancelled = "CANCELLED"
    case failed = "FAILED"
}

/// Who asked for a record to be removed.
public enum HistoryDeletionActor: CaseIterable, Sendable { case user, capacityPolicy, automatic }

/// The typed answer of the deletion boundary.
public enum HistoryDeletionOutcome: String, CaseIterable, Sendable {
    case deleted = "DELETED"
    case refusedUnknownRecord = "REFUSED_UNKNOWN_RECORD"
    case refusedMissingConsequenceWarning = "REFUSED_MISSING_CONSEQUENCE_WARNING"
    case refusedNonUserDeletion = "REFUSED_NON_USER_DELETION"
    case refusedUnconfiguredCapacityPolicy = "REFUSED_UNCONFIGURED_CAPACITY_POLICY"
    case refusedMissingAdvanceNotice = "REFUSED_MISSING_ADVANCE_NOTICE"
    case refusedMissingExportGuidance = "REFUSED_MISSING_EXPORT_GUIDANCE"
}

/// A claim identifier. Deliberately narrower than the visible-ASCII bound the
/// disclosure surfaces use: this shape admits `family_name` and rejects
/// `Синтетичен` or `1990-02-03`, which is what makes "no attribute values"
/// a property of the type rather than an instruction to the caller.
let claimIdentifierPattern = "^[a-z][a-z0-9_]{0,63}$"

/// The exact marker active synthetic signing records, and nothing stronger.
public let syntheticSigningMarker = "SYNTHETIC TEST"

/// The closed status vocabulary of the synthetic test certificate.
///
/// Every member names the synthetic test lane. A legal-effect assertion is not
/// a value this type has, so it cannot be written into a record and does not
/// have to be searched for afterwards. The canonical contract asks a signing
/// record for a test certificate reference and status and a TYPED final
/// validation outcome; this is that status, kept typed.
public enum SyntheticTestCertificateStatus: String, CaseIterable, Sendable {
    case accepted = "SYNTHETIC_TEST_ACCEPTED"
    case rejected = "SYNTHETIC_TEST_REJECTED"
    case indeterminate = "SYNTHETIC_TEST_INDETERMINATE"
}

/// The shape a test certificate reference must have: an opaque lowercase token,
/// never prose. Together with the pinned marker, the closed status above and the
/// already typed `TypedValidationResult`, this closes the record's TYPED
/// ASSURANCE SURFACE - the four fields a reader would look to for an assurance
/// level. It does not close the rest of the payload, and is not claimed to:
/// `fileName`, `fileIdentifier`, `signingTransactionIdentifier`,
/// `certificateIdentifier` and `dtbsrDigest` stay free text by contract.
let opaqueReferencePattern = "^[a-z0-9][a-z0-9-]{0,63}$"

/// `range(of:options:.regularExpression)` treats `$` as matching before a
/// single final line terminator, so `"family_name\n"` satisfies an anchored
/// pattern that the Kotlin core rejects. Requiring the match to span the whole
/// string closes that one-newline gap and makes both cores answer identically.
func fullyMatches(_ text: String, _ pattern: String) -> Bool {
    guard let found = text.range(of: pattern, options: .regularExpression) else { return false }
    return found == text.startIndex..<text.endIndex
}

/// The closed set of project fields an `otherTransaction` may carry.
public let approvedOtherTransactionFields: Set<String> = ["project_event", "component_id", "run_identifier"]

public struct HistoryEnvelope: Equatable, Sendable {
    public let transactionIdentifier: String
    public let time: String
    public let transactionType: TransactionType
    public let transactionResult: TransactionResult

    public init(
        transactionIdentifier: String, time: String,
        transactionType: TransactionType, transactionResult: TransactionResult
    ) {
        self.transactionIdentifier = transactionIdentifier
        self.time = time
        self.transactionType = transactionType
        self.transactionResult = transactionResult
    }
}

public struct HistoryParty: Equatable, Sendable {
    public let identifier: String
    public let partyType: String
    public let name: String
    public let contact: String
    public let country: String

    public init(identifier: String, partyType: String, name: String, contact: String, country: String) {
        self.identifier = identifier
        self.partyType = partyType
        self.name = name
        self.contact = contact
        self.country = country
    }
}

public struct HistoryIntermediary: Equatable, Sendable {
    public let identifier: String
    public let name: String
    public let contact: String

    public init(identifier: String, name: String, contact: String) {
        self.identifier = identifier
        self.name = name
        self.contact = contact
    }
}

public struct SupervisingAuthority: Equatable, Sendable {
    public let name: String
    public let country: String
    public let contact: String

    public init(name: String, country: String, contact: String) {
        self.name = name
        self.country = country
        self.contact = contact
    }
}

public enum HistoryPayload: Sendable {
    case presentation(PresentationPayload)
    case signingSealing(SigningSealingPayload)
    case dataDeletionRequest(DataDeletionRequestPayload)
    case dpaReport(DPAReportPayload)
    case credentialIssuance(CredentialIssuancePayload)
    case credentialDeletion(CredentialDeletionPayload)
    case otherTransaction(OtherTransactionPayload)

    public var transactionType: TransactionType {
        switch self {
        case .presentation: .presentation
        case .signingSealing: .signingSealing
        case .dataDeletionRequest: .dataDeletionRequest
        case .dpaReport: .dpaReport
        case let .credentialIssuance(payload): payload.kind.transactionType
        case .credentialDeletion: .credentialDeletion
        case .otherTransaction: .otherTransaction
        }
    }

    public var nonCompletionReason: String? {
        switch self {
        case let .presentation(payload): payload.nonCompletionReason
        case let .signingSealing(payload): payload.nonCompletionReason
        case let .dataDeletionRequest(payload): payload.nonCompletionReason
        case let .dpaReport(payload): payload.nonCompletionReason
        case let .credentialIssuance(payload): payload.nonCompletionReason
        case let .credentialDeletion(payload): payload.nonCompletionReason
        case let .otherTransaction(payload): payload.nonCompletionReason
        }
    }
}

public struct PresentationPayload: Equatable, Sendable {
    public let relyingParty: HistoryParty
    public let intermediaryPresent: Bool
    public let intermediary: HistoryIntermediary?
    public let registrarURL: String
    public let intendedPurposes: [String]
    public let privacyPolicyReferences: [String]
    public let supervisingAuthority: SupervisingAuthority
    public let credentialTypes: [String]
    public let requestedClaimIdentifiers: [String]
    public let presentedClaimIdentifiers: [String]
    public let nonCompletionReason: String?

    public init(
        relyingParty: HistoryParty, intermediaryPresent: Bool, intermediary: HistoryIntermediary?,
        registrarURL: String, intendedPurposes: [String], privacyPolicyReferences: [String],
        supervisingAuthority: SupervisingAuthority, credentialTypes: [String],
        requestedClaimIdentifiers: [String], presentedClaimIdentifiers: [String],
        nonCompletionReason: String?
    ) {
        self.relyingParty = relyingParty
        self.intermediaryPresent = intermediaryPresent
        self.intermediary = intermediary
        self.registrarURL = registrarURL
        self.intendedPurposes = intendedPurposes
        self.privacyPolicyReferences = privacyPolicyReferences
        self.supervisingAuthority = supervisingAuthority
        self.credentialTypes = credentialTypes
        self.requestedClaimIdentifiers = requestedClaimIdentifiers
        self.presentedClaimIdentifiers = presentedClaimIdentifiers
        self.nonCompletionReason = nonCompletionReason
    }
}

public struct SigningSealingPayload: Equatable, Sendable {
    public let provider: HistoryParty
    public let signingTransactionIdentifier: String
    public let certificateIdentifier: String
    public let dtbsrDigest: String
    public let fileIdentifier: String?
    public let fileName: String?
    public let fileSizeBytes: Int?
    public let syntheticMarker: String
    public let testCertificateReference: String
    public let testCertificateStatus: SyntheticTestCertificateStatus
    public let finalValidationOutcome: TypedValidationResult
    public let nonCompletionReason: String?

    public init(
        provider: HistoryParty, signingTransactionIdentifier: String, certificateIdentifier: String,
        dtbsrDigest: String, fileIdentifier: String?, fileName: String?, fileSizeBytes: Int?,
        syntheticMarker: String, testCertificateReference: String,
        testCertificateStatus: SyntheticTestCertificateStatus,
        finalValidationOutcome: TypedValidationResult, nonCompletionReason: String?
    ) {
        self.provider = provider
        self.signingTransactionIdentifier = signingTransactionIdentifier
        self.certificateIdentifier = certificateIdentifier
        self.dtbsrDigest = dtbsrDigest
        self.fileIdentifier = fileIdentifier
        self.fileName = fileName
        self.fileSizeBytes = fileSizeBytes
        self.syntheticMarker = syntheticMarker
        self.testCertificateReference = testCertificateReference
        self.testCertificateStatus = testCertificateStatus
        self.finalValidationOutcome = finalValidationOutcome
        self.nonCompletionReason = nonCompletionReason
    }
}

public struct DataDeletionRequestPayload: Equatable, Sendable {
    public let relyingPartyIdentifier: String
    public let relyingPartyName: String
    public let claimIdentifiers: [String]
    public let destinationChannel: DPAContactChannel
    public let destinationContact: String
    public let localDispatchState: LocalDispatchState
    public let nonCompletionReason: String?

    public init(
        relyingPartyIdentifier: String, relyingPartyName: String, claimIdentifiers: [String],
        destinationChannel: DPAContactChannel, destinationContact: String,
        localDispatchState: LocalDispatchState, nonCompletionReason: String?
    ) {
        self.relyingPartyIdentifier = relyingPartyIdentifier
        self.relyingPartyName = relyingPartyName
        self.claimIdentifiers = claimIdentifiers
        self.destinationChannel = destinationChannel
        self.destinationContact = destinationContact
        self.localDispatchState = localDispatchState
        self.nonCompletionReason = nonCompletionReason
    }
}

public struct DPAReportPayload: Equatable, Sendable {
    public let authorityName: String
    public let authorityCountry: String
    public let channel: DPAContactChannel
    public let initiationTarget: String
    public let subjectRelyingPartyIdentifier: String
    public let subjectIntermediaryIdentifier: String?
    public let requestedClaimIdentifiers: [String]
    public let localDispatchState: LocalDispatchState
    public let recipientAcknowledgementReference: String?
    public let nonCompletionReason: String?

    public init(
        authorityName: String, authorityCountry: String, channel: DPAContactChannel,
        initiationTarget: String, subjectRelyingPartyIdentifier: String,
        subjectIntermediaryIdentifier: String?, requestedClaimIdentifiers: [String],
        localDispatchState: LocalDispatchState, recipientAcknowledgementReference: String?,
        nonCompletionReason: String?
    ) {
        self.authorityName = authorityName
        self.authorityCountry = authorityCountry
        self.channel = channel
        self.initiationTarget = initiationTarget
        self.subjectRelyingPartyIdentifier = subjectRelyingPartyIdentifier
        self.subjectIntermediaryIdentifier = subjectIntermediaryIdentifier
        self.requestedClaimIdentifiers = requestedClaimIdentifiers
        self.localDispatchState = localDispatchState
        self.recipientAcknowledgementReference = recipientAcknowledgementReference
        self.nonCompletionReason = nonCompletionReason
    }
}

/// Which of the two issuance types a record is.
///
/// Reissuance is a different operation, not a retry: an invalid-nonce recovery
/// inside an issuance flow re-attempts the SAME still-unissued credential and
/// never becomes a reissuance record. `.reissuance` is therefore reachable only
/// from the explicit caller-composed writer, because no producer in this core
/// performs a reissuance at all.
public enum CredentialIssuanceKind: CaseIterable, Sendable {
    case issuance
    case reissuance

    public var transactionType: TransactionType {
        switch self {
        case .issuance: .credentialIssuance
        case .reissuance: .credentialReissuance
        }
    }
}

/// The shared issuance/reissuance payload.
public struct CredentialIssuancePayload: Equatable, Sendable {
    public let kind: CredentialIssuanceKind
    public let provider: HistoryParty
    public let requestedCount: Int
    public let issuedCount: Int
    public let requestedCredentialTypes: [String]
    public let issuedCredentialTypes: [String]
    public let userTriggered: Bool
    public let registrarURL: String
    public let nonCompletionReason: String?

    public init(
        kind: CredentialIssuanceKind, provider: HistoryParty, requestedCount: Int, issuedCount: Int,
        requestedCredentialTypes: [String], issuedCredentialTypes: [String],
        userTriggered: Bool, registrarURL: String, nonCompletionReason: String?
    ) throws {
        // A record cannot claim more credentials arrived than were asked for.
        guard issuedCount >= 0, issuedCount <= requestedCount else {
            throw WalletContractError.rejected("IMPOSSIBLE_ISSUED_COUNT: \(issuedCount) of \(requestedCount)")
        }
        self.kind = kind
        self.provider = provider
        self.requestedCount = requestedCount
        self.issuedCount = issuedCount
        self.requestedCredentialTypes = requestedCredentialTypes
        self.issuedCredentialTypes = issuedCredentialTypes
        self.userTriggered = userTriggered
        self.registrarURL = registrarURL
        self.nonCompletionReason = nonCompletionReason
    }
}

public struct CredentialDeletionPayload: Equatable, Sendable {
    public let credentialType: String
    public let issuerIdentifier: String
    public let issuerName: String
    public let nonCompletionReason: String?

    public init(credentialType: String, issuerIdentifier: String, issuerName: String, nonCompletionReason: String?) {
        self.credentialType = credentialType
        self.issuerIdentifier = issuerIdentifier
        self.issuerName = issuerName
        self.nonCompletionReason = nonCompletionReason
    }
}

public struct OtherTransactionPayload: Equatable, Sendable {
    public let description: String
    public let projectFields: [String: String]
    public let nonCompletionReason: String?

    public init(description: String, projectFields: [String: String], nonCompletionReason: String?) {
        self.description = description
        self.projectFields = projectFields
        self.nonCompletionReason = nonCompletionReason
    }
}

public struct LocalHistoryRecord: Sendable {
    public let envelope: HistoryEnvelope
    public let payload: HistoryPayload

    public init(envelope: HistoryEnvelope, payload: HistoryPayload) {
        self.envelope = envelope
        self.payload = payload
    }
}
