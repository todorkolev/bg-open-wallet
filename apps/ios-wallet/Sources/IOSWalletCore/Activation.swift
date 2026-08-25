import Foundation

public enum WalletUnitActivationState: CaseIterable, Equatable {
    case installed
    case operational
    case cancelledNonOperational
    case failedNonOperational
}

public struct ActivationWireRequest: Equatable {
    public let fields: [String: String]

    public init(fields: [String: String]) {
        self.fields = fields
    }
}

public struct ActivationReceipt: Equatable {
    public let activationRequestID: String
    public let activationBindingDigest: String
    public let receiptDigest: String
    public let state: WalletUnitActivationState

    public init(
        activationRequestID: String,
        activationBindingDigest: String,
        receiptDigest: String,
        state: WalletUnitActivationState
    ) {
        self.activationRequestID = activationRequestID
        self.activationBindingDigest = activationBindingDigest
        self.receiptDigest = receiptDigest
        self.state = state
    }
}

/// Portable boundary for independent WebAuthn and fresh iOS
/// keystore/user-control evidence. BGOW-001.49 owns physical Secure Enclave,
/// Keychain and LocalAuthentication execution evidence.
public protocol IOSActivationEvidenceBridge: AnyObject {
    func independentWebAuthnEvidence() throws -> [String: String]
    func freshKeystoreUserControlEvidence() throws -> [String: String]
}

public enum ActivationContract {
    public static let contractID = "CTR-001"

    /// Exact allowlisting removes any activation-time credential WIA/KA
    /// extension point instead of trying to detect one after decoding.
    public static let exactActivationFields: Set<String> = [
        "account_handle",
        "unit_handle",
        "activation_request_id",
        "activation_binding_digest",
        "activation_attempt",
        "challenge_issued_at",
        "challenge_expires_at",
        "webauthn_credential_id",
        "webauthn_rp_id",
        "webauthn_origin",
        "webauthn_user_verification",
        "webauthn_confirmation_digest",
        "independent_recovery_enrollment",
        "recovery_enrollment_receipt_digest",
        "keystore_key_digest",
        "selected_keystore_evidence_digest",
        "selected_keystore_result",
        "user_control_challenge",
        "user_control_proof_digest",
        "user_control_result",
        "future_attestation_capability",
        "idempotency_disposition",
        "project_activation_phase",
        "arf_resulting_state",
        "activation_receipt_digest",
        "credential_flow_wia_count",
        "credential_flow_ka_count",
        "cancelled",
        "abandoned",
    ]
}

public final class WalletUnitActivationClient {
    public private(set) var state = WalletUnitActivationState.installed
    private var committed: ActivationReceipt?

    public init() {}

    public func activate(
        _ request: ActivationWireRequest,
        trustedNowEpochSecond: Int64
    ) throws -> ActivationReceipt {
        try requireContract(state == .installed || committed != nil, "activation is terminal")
        try requireContract(
            Set(request.fields.keys) == ActivationContract.exactActivationFields,
            "activation wire fields are not exact"
        )
        let fields = request.fields
        try requireID128(fields.required("account_handle"), field: "account_handle")
        try requireID128(fields.required("unit_handle"), field: "unit_handle")
        try requireID128(fields.required("activation_request_id"), field: "activation_request_id")
        try requireDigest(fields.required("activation_binding_digest"), field: "activation_binding_digest")
        try requireCanonicalNonNegativeInteger(fields.required("activation_attempt"), field: "activation_attempt")
        try requireID128(fields.required("webauthn_credential_id"), field: "webauthn_credential_id")
        try requireContract(fields.required("webauthn_rp_id") == "selfcare.bg-open-wallet.test", "wrong WebAuthn RP")
        try requireContract(
            fields.required("webauthn_origin") == "https://selfcare.bg-open-wallet.test",
            "wrong WebAuthn origin"
        )
        try requireContract(fields.required("webauthn_user_verification") == "VERIFIED", "WebAuthn user verification missing")
        try requireDigest(fields.required("webauthn_confirmation_digest"), field: "WebAuthn confirmation")
        try requireContract(fields.required("independent_recovery_enrollment") == "CONFIRMED", "independent recovery missing")
        try requireDigest(fields.required("recovery_enrollment_receipt_digest"), field: "recovery receipt")
        try requireDigest(fields.required("keystore_key_digest"), field: "keystore key")
        try requireDigest(fields.required("selected_keystore_evidence_digest"), field: "keystore evidence")
        try requireContract(fields.required("selected_keystore_result") == "PASS", "fresh keystore evidence failed")
        try requireChallenge256(fields.required("user_control_challenge"), field: "user control challenge")
        try requireDigest(fields.required("user_control_proof_digest"), field: "user control proof")
        try requireContract(fields.required("user_control_result") == "PASS", "fresh user control failed")
        try requireContract(fields.required("future_attestation_capability") == "AUTHORIZED", "future attestation not authorized")
        try requireContract(fields.required("project_activation_phase") == "COMMITTED", "activation project phase is not committed")
        try requireContract(fields.required("arf_resulting_state") == "OPERATIONAL", "activation result is not operational")
        try requireDigest(fields.required("activation_receipt_digest"), field: "activation receipt")
        try requireContract(fields.required("credential_flow_wia_count") == "0", "activation-time WIA is prohibited")
        try requireContract(fields.required("credential_flow_ka_count") == "0", "activation-time KA is prohibited")
        try requireContract(
            fields.required("cancelled") == "false" && fields.required("abandoned") == "false",
            "cancelled or abandoned activation"
        )

        let issuedAt = try utcEpochSecond(fields.required("challenge_issued_at"), field: "challenge_issued_at")
        let expiresAt = try utcEpochSecond(fields.required("challenge_expires_at"), field: "challenge_expires_at")
        try requireContract(
            issuedAt <= trustedNowEpochSecond && trustedNowEpochSecond < expiresAt && expiresAt - issuedAt <= 300,
            "keystore/user-control challenge is stale"
        )

        if let prior = committed {
            try requireContract(
                fields.required("idempotency_disposition") == "SAME_COMMITTED_RESULT",
                "committed activation replay lacks idempotency disposition"
            )
            try requireContract(
                prior.activationRequestID == fields.required("activation_request_id") &&
                    prior.activationBindingDigest == fields.required("activation_binding_digest") &&
                    prior.receiptDigest == fields.required("activation_receipt_digest"),
                "conflicting activation replay"
            )
            return prior
        }

        try requireContract(fields.required("idempotency_disposition") == "FIRST_COMMIT", "first activation is not FIRST_COMMIT")
        let receipt = ActivationReceipt(
            activationRequestID: fields.required("activation_request_id"),
            activationBindingDigest: fields.required("activation_binding_digest"),
            receiptDigest: fields.required("activation_receipt_digest"),
            state: .operational
        )
        committed = receipt
        state = .operational
        return receipt
    }

    public func cancel() throws {
        try requireContract(committed == nil, "committed activation cannot be cancelled")
        state = .cancelledNonOperational
    }

    @discardableResult
    public func recoverAfterCrash(committedReceipt: ActivationReceipt?) throws -> WalletUnitActivationState {
        guard let committedReceipt else {
            committed = nil
            state = .failedNonOperational
            return state
        }
        try requireContract(committedReceipt.state == .operational, "invalid activation receipt")
        committed = committedReceipt
        state = .operational
        return state
    }
}

extension Dictionary where Key == String, Value == String {
    func required(_ name: String) -> String {
        // Callers establish an exact key set before using this accessor.
        self[name]!
    }
}

func requireID128(_ value: String, field: String) throws {
    let decoded = try WalletEncoding.decodeBase64URL(value, field: field)
    try requireContract(decoded.count == 16, "\(field) must be 128 bits")
}

func requireChallenge256(_ value: String, field: String) throws {
    let decoded = try WalletEncoding.decodeBase64URL(value, field: field)
    try requireContract(decoded.count == 32, "\(field) must be 256 bits")
}

func requireDigest(_ value: String, field: String) throws {
    try requireContract(value.utf8.count == 64, "\(field) must be lowercase SHA-256")
    _ = try WalletEncoding.decodeHex(value, field: field)
}

private func requireCanonicalNonNegativeInteger(_ value: String, field: String) throws {
    let expression = try NSRegularExpression(pattern: #"^(0|[1-9][0-9]*)$"#)
    let range = NSRange(value.startIndex..<value.endIndex, in: value)
    try requireContract(expression.firstMatch(in: value, range: range) != nil, "\(field) is not canonical")
    try requireContract(Int64(value) != nil, "\(field) is out of range")
}

private func utcEpochSecond(_ value: String, field: String) throws -> Int64 {
    do {
        try WalletEncoding.requireUTCSeconds(value)
    } catch {
        throw WalletContractError.rejected("\(field) is not a valid UTC-second timestamp")
    }
    let formatter = ISO8601DateFormatter()
    formatter.formatOptions = [.withInternetDateTime]
    guard let date = formatter.date(from: value) else {
        throw WalletContractError.rejected("\(field) is not a valid UTC-second timestamp")
    }
    return Int64(date.timeIntervalSince1970)
}
