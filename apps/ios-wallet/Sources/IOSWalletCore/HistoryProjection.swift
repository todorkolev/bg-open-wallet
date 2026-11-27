import Foundation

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
