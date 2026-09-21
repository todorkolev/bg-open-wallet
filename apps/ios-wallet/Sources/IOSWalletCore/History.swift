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

/// Flattens a record into canonical name/value pairs. This is the PRODUCER
/// side: it says what a record carries, never what a record must carry. The
/// oracle below holds that second table independently, which is the whole
/// point of keeping them apart.
enum HistoryProjection {
    static func fields(_ record: LocalHistoryRecord) -> [String: Any] {
        var out: [String: Any] = [
            "transactionIdentifier": record.envelope.transactionIdentifier,
            "time": record.envelope.time,
            "transactionType": record.envelope.transactionType.rawValue,
            "transactionResult": record.envelope.transactionResult.rawValue,
        ]
        for (name, value) in payloadFields(record.payload) { out[name] = value }
        if let reason = record.payload.nonCompletionReason { out["nonCompletionReason"] = reason }
        return out
    }

    static func canonicalBytes(_ record: LocalHistoryRecord) throws -> Data {
        try CanonicalJSON.encode(fields(record))
    }

    /// The typed final-validation outcome, spelled the same way both cores
    /// spell it, so a record read on one core is legible against the other.
    static func validationToken(_ value: TypedValidationResult) -> String {
        switch value {
        case .valid: "VALID"
        case .invalid: "INVALID"
        case .indeterminate: "INDETERMINATE"
        case .invalidRevoked: "INVALID_REVOKED"
        }
    }

    private static func party(_ prefix: String, _ value: HistoryParty) -> [String: Any] {
        [
            "\(prefix)Identifier": value.identifier,
            "\(prefix)Type": value.partyType,
            "\(prefix)Name": value.name,
            "\(prefix)Contact": value.contact,
            "\(prefix)Country": value.country,
        ]
    }

    private static func payloadFields(_ payload: HistoryPayload) -> [String: Any] {
        switch payload {
        case let .presentation(value):
            var out = party("relyingParty", value.relyingParty)
            out["intermediaryPresent"] = value.intermediaryPresent ? "true" : "false"
            if let intermediary = value.intermediary {
                out["intermediaryIdentifier"] = intermediary.identifier
                out["intermediaryName"] = intermediary.name
                out["intermediaryContact"] = intermediary.contact
            }
            out["registrarUrl"] = value.registrarURL
            out["intendedPurposes"] = value.intendedPurposes
            out["privacyPolicyReferences"] = value.privacyPolicyReferences
            out["supervisingAuthorityName"] = value.supervisingAuthority.name
            out["supervisingAuthorityCountry"] = value.supervisingAuthority.country
            out["supervisingAuthorityContact"] = value.supervisingAuthority.contact
            out["credentialTypes"] = value.credentialTypes
            out["requestedClaimIdentifiers"] = value.requestedClaimIdentifiers
            out["presentedClaimIdentifiers"] = value.presentedClaimIdentifiers
            return out
        case let .signingSealing(value):
            var out = party("provider", value.provider)
            out["signingTransactionIdentifier"] = value.signingTransactionIdentifier
            out["certificateIdentifier"] = value.certificateIdentifier
            out["dtbsrDigest"] = value.dtbsrDigest
            if let identifier = value.fileIdentifier { out["fileIdentifier"] = identifier }
            if let name = value.fileName { out["fileName"] = name }
            if let size = value.fileSizeBytes { out["fileSizeBytes"] = size }
            out["syntheticMarker"] = value.syntheticMarker
            out["testCertificateReference"] = value.testCertificateReference
            out["testCertificateStatus"] = value.testCertificateStatus.rawValue
            out["finalValidationOutcome"] = validationToken(value.finalValidationOutcome)
            return out
        case let .dataDeletionRequest(value):
            return [
                "relyingPartyIdentifier": value.relyingPartyIdentifier,
                "relyingPartyName": value.relyingPartyName,
                "claimIdentifiers": value.claimIdentifiers,
                "destinationChannel": value.destinationChannel.rawValue,
                "destinationContact": value.destinationContact,
                "localDispatchState": value.localDispatchState.rawValue,
            ]
        case let .dpaReport(value):
            var out: [String: Any] = [
                "authorityName": value.authorityName,
                "authorityCountry": value.authorityCountry,
                "channel": value.channel.rawValue,
                "initiationTarget": value.initiationTarget,
                "subjectRelyingPartyIdentifier": value.subjectRelyingPartyIdentifier,
                "requestedClaimIdentifiers": value.requestedClaimIdentifiers,
                "localDispatchState": value.localDispatchState.rawValue,
            ]
            if let identifier = value.subjectIntermediaryIdentifier { out["subjectIntermediaryIdentifier"] = identifier }
            if let reference = value.recipientAcknowledgementReference {
                out["recipientAcknowledgementReference"] = reference
            }
            return out
        case let .credentialIssuance(value):
            var out = party("provider", value.provider)
            out["requestedCount"] = value.requestedCount
            out["issuedCount"] = value.issuedCount
            out["requestedCredentialTypes"] = value.requestedCredentialTypes
            out["issuedCredentialTypes"] = value.issuedCredentialTypes
            out["userTriggered"] = value.userTriggered ? "true" : "false"
            out["registrarUrl"] = value.registrarURL
            return out
        case let .credentialDeletion(value):
            return [
                "credentialType": value.credentialType,
                "issuerIdentifier": value.issuerIdentifier,
                "issuerName": value.issuerName,
            ]
        case let .otherTransaction(value):
            var out: [String: Any] = ["description": value.description]
            for (name, field) in value.projectFields { out[name] = field }
            return out
        }
    }
}

/// The independent required-field oracle.
///
/// It holds its own table of what each type must carry, written from the
/// canonical contract rather than derived from the payload types, and it
/// decides from the projected name/value pairs alone. Removing a field from a
/// producer therefore makes a record fail here; teaching the producer a new
/// field never teaches the oracle to expect it.
public enum LocalHistoryFieldOracle {
    private static let envelopeFields: Set<String> = [
        "transactionIdentifier", "time", "transactionType", "transactionResult",
    ]

    /// The relying party's canonical minimum, which includes its country.
    private static func party(_ prefix: String) -> Set<String> {
        Set(["Identifier", "Type", "Name", "Contact", "Country"].map { prefix + $0 })
    }

    /// The PROVIDER's canonical minimum, which does not. The contract asks a
    /// signing or issuance record for provider identifier, type, name and
    /// contact; only the presentation relying party is required to carry a
    /// country. The projection still emits `providerCountry`, so nothing is
    /// lost - it simply stops being mandatory, which is the difference between
    /// enforcing the contract and enforcing more than the contract.
    private static func providerParty(_ prefix: String) -> Set<String> {
        Set(["Identifier", "Type", "Name", "Contact"].map { prefix + $0 })
    }

    public static let required: [TransactionType: Set<String>] = [
        .presentation: party("relyingParty").union([
            "intermediaryPresent", "registrarUrl", "intendedPurposes", "privacyPolicyReferences",
            "supervisingAuthorityName", "supervisingAuthorityCountry", "supervisingAuthorityContact",
            "credentialTypes", "requestedClaimIdentifiers", "presentedClaimIdentifiers",
        ]),
        .signingSealing: providerParty("provider").union([
            "signingTransactionIdentifier", "certificateIdentifier", "dtbsrDigest", "syntheticMarker",
            "testCertificateReference", "testCertificateStatus", "finalValidationOutcome",
        ]),
        .dataDeletionRequest: [
            "relyingPartyIdentifier", "relyingPartyName", "claimIdentifiers",
            "destinationChannel", "destinationContact", "localDispatchState",
        ],
        .dpaReport: [
            "authorityName", "authorityCountry", "channel", "initiationTarget",
            "subjectRelyingPartyIdentifier", "requestedClaimIdentifiers", "localDispatchState",
        ],
        .credentialIssuance: providerParty("provider").union([
            "requestedCount", "issuedCount", "requestedCredentialTypes", "issuedCredentialTypes",
            "userTriggered", "registrarUrl",
        ]),
        .credentialReissuance: providerParty("provider").union([
            "requestedCount", "issuedCount", "requestedCredentialTypes", "issuedCredentialTypes",
            "userTriggered", "registrarUrl",
        ]),
        .credentialDeletion: ["credentialType", "issuerIdentifier", "issuerName"],
        .otherTransaction: ["description"],
    ]

    private static let claimLists: Set<String> = [
        "requestedClaimIdentifiers", "presentedClaimIdentifiers", "claimIdentifiers",
    ]

    /// Fields whose emptiness is an outcome rather than an omission: a
    /// presentation that never responded presented nothing, and an issuance
    /// that did not complete issued nothing. They stay mandatory - the name
    /// must be there, and the non-completion cause must be there with it - and
    /// they must be non-empty whenever the result is `completed`, which is what
    /// stops this from becoming a hole a completed record could fall through.
    private static let outcomeScoped: Set<String> = ["presentedClaimIdentifiers", "issuedCredentialTypes"]

    /// The pinned type names an `otherTransaction` may not impersonate.
    private static let pinnedTypeTokens: Set<String> = Set(
        TransactionType.allCases.filter { $0 != .otherTransaction }.map { $0.rawValue.lowercased() }
    )

    public static func verify(_ record: LocalHistoryRecord) throws {
        let envelope = record.envelope
        let fields = HistoryProjection.fields(record)

        try requireContract(
            envelope.transactionType == record.payload.transactionType,
            "TYPE_WIDENING: envelope \(envelope.transactionType.rawValue) carries a "
                + "\(record.payload.transactionType.rawValue) payload"
        )
        for name in envelopeFields.sorted() {
            try requireContract(fields[name] != nil, "MISSING_ENVELOPE_FIELD: \(name)")
        }
        try WalletEncoding.requireVisibleASCII(envelope.transactionIdentifier, bytes: 1...128, field: "transactionIdentifier")
        try WalletEncoding.requireUTCSeconds(envelope.time)

        guard let mandatory = required[envelope.transactionType] else {
            throw WalletContractError.rejected("UNKNOWN_TYPE: \(envelope.transactionType.rawValue)")
        }
        for name in mandatory.sorted() {
            guard let value = fields[name] else {
                throw WalletContractError.rejected(
                    "MISSING_MANDATORY_FIELD: \(envelope.transactionType.rawValue).\(name)"
                )
            }
            let emptinessIsTheOutcome = outcomeScoped.contains(name) && envelope.transactionResult == .notCompleted
            try requireContract(
                emptinessIsTheOutcome || !isEmpty(value),
                "EMPTY_MANDATORY_FIELD: \(envelope.transactionType.rawValue).\(name)"
            )
        }

        for name in claimLists.sorted() {
            guard let identifiers = fields[name] as? [String] else { continue }
            for text in identifiers {
                try requireContract(
                    fullyMatches(text, claimIdentifierPattern),
                    "FORBIDDEN_ATTRIBUTE_VALUE: \(name) carries \"\(text)\""
                )
            }
        }

        let reason = record.payload.nonCompletionReason
        switch envelope.transactionResult {
        case .notCompleted:
            try requireContract(
                !(reason ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                "MISSING_NON_COMPLETION_REASON: \(envelope.transactionType.rawValue)"
            )
        case .completed:
            try requireContract(
                reason == nil, "COMPLETED_CARRIES_A_CAUSE: \(envelope.transactionType.rawValue)"
            )
        }

        try verifyTypeSpecific(record, fields)
    }

    private static func verifyTypeSpecific(_ record: LocalHistoryRecord, _ fields: [String: Any]) throws {
        switch record.payload {
        case let .presentation(payload):
            try requireContract(
                payload.intermediaryPresent == (payload.intermediary != nil),
                "INTERMEDIARY_FLAG_MISMATCH: flag=\(payload.intermediaryPresent)"
            )
            if payload.intermediaryPresent {
                for name in ["intermediaryIdentifier", "intermediaryName", "intermediaryContact"] {
                    guard let value = fields[name], !isEmpty(value) else {
                        throw WalletContractError.rejected("MISSING_MANDATORY_FIELD: Presentation.\(name)")
                    }
                }
            }
        case let .signingSealing(payload):
            try requireContract(
                payload.syntheticMarker == syntheticSigningMarker,
                "SIGNING_MARKER_DRIFT: \(payload.syntheticMarker)"
            )
            // The TYPED assurance surface is closed by the types themselves, so
            // there is nothing to scan there: the status is an enum naming the
            // synthetic test lane and the final outcome is
            // `TypedValidationResult`. The one field on that surface that is
            // still a `String` is the certificate reference, so the only check
            // left is that it really is an opaque token. The payload's
            // free-text metadata fields are deliberately not examined here.
            try requireContract(
                fullyMatches(payload.testCertificateReference, opaqueReferencePattern),
                "NON_OPAQUE_TEST_CERTIFICATE_REFERENCE: \(payload.testCertificateReference)"
            )
        case let .otherTransaction(payload):
            let unapproved = Set(payload.projectFields.keys).subtracting(approvedOtherTransactionFields)
            try requireContract(
                unapproved.isEmpty, "UNAPPROVED_PROJECT_FIELD: \(unapproved.sorted().joined(separator: ","))"
            )
            let haystack = (payload.description + " " + payload.projectFields.values.joined(separator: " ")).lowercased()
            for token in pinnedTypeTokens.sorted() {
                try requireContract(!haystack.contains(token), "OTHER_TRANSACTION_BYPASS: \(token)")
            }
        default:
            break
        }
    }

    private static func isEmpty(_ value: Any) -> Bool {
        if let text = value as? String { return text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
        if let list = value as? [String] { return list.isEmpty }
        if let list = value as? [Any] { return list.isEmpty }
        return false
    }
}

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
        return observedAt < writtenAt + seconds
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
