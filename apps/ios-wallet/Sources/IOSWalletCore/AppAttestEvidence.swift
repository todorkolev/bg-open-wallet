import Foundation

public enum AppAttestEnvironment: String, Sendable {
    case development
    case production

    /// Read the environment from the returned authenticator data's fixed AAGUID field.
    public init(attestationObject: Data) throws {
        var reader = CoseReader(attestationObject)
        guard try reader.readHead(major: 5) == 3 else { throw AppAttestError.invalidEvidence }
        var authData: Data?
        var fields: Set<String> = []
        for _ in 0..<3 {
            let name = String(decoding: try reader.readString(major: 3), as: UTF8.self)
            guard fields.insert(name).inserted else { throw AppAttestError.invalidEvidence }
            switch name {
            case "fmt":
                guard try reader.readString(major: 3) == Data("apple-appattest".utf8)
                else { throw AppAttestError.invalidEvidence }
            case "authData": authData = try reader.readBytes()
            case "attStmt":
                guard try reader.readHead(major: 5) == 2 else { throw AppAttestError.invalidEvidence }
                var statementFields: Set<String> = []
                for _ in 0..<2 {
                    let field = String(decoding: try reader.readString(major: 3), as: UTF8.self)
                    guard statementFields.insert(field).inserted else { throw AppAttestError.invalidEvidence }
                    switch field {
                    case "receipt": _ = try reader.readBytes()
                    case "x5c":
                        let length = try reader.readHead(major: 4)
                        guard (1...8).contains(length) else { throw AppAttestError.invalidEvidence }
                        for _ in 0..<length { _ = try reader.readBytes() }
                    default: throw AppAttestError.invalidEvidence
                    }
                }
            default: throw AppAttestError.invalidEvidence
            }
        }
        guard reader.offset == attestationObject.count, let authData, authData.count >= 55,
              authData[32] & 0x40 != 0 else { throw AppAttestError.invalidEvidence }
        switch Data(authData[37..<53]) {
        case Data("appattestdevelop".utf8), Data("appattestsandbox".utf8): self = .development
        case Data("appattest".utf8) + Data(repeating: 0, count: 7): self = .production
        default: throw AppAttestError.invalidEvidence
        }
    }
}

public struct AppAttestAttestation: Encodable, Equatable, Sendable {
    public let keyId: String
    public let attestationObjectBase64: String
    public let clientDataHashBase64: String
    public let environment: String
    public let signalRole = "APP_INTEGRITY_RISK_SIGNAL"
}

public struct AppAttestAssertion: Encodable, Equatable, Sendable {
    public let keyId: String
    public let assertionObjectBase64: String
    public let clientDataHashBase64: String
}

/// DEC-023. This structure carries only app integrity risk evidence.
public struct AppIntegritySignal: Encodable, Equatable, Sendable {
    public var assuranceClaim: AssuranceClaim { .none }
    public let attestation: AppAttestAttestation?
    public let assertion: AppAttestAssertion?

    fileprivate init(attestation: AppAttestAttestation? = nil, assertion: AppAttestAssertion? = nil) {
        self.attestation = attestation
        self.assertion = assertion
    }

    private enum CodingKeys: String, CodingKey { case assuranceClaim, attestation, assertion }

    public func encode(to encoder: any Encoder) throws {
        var fields = encoder.container(keyedBy: CodingKeys.self)
        try fields.encode(assuranceClaim.rawValue, forKey: .assuranceClaim)
        try fields.encodeIfPresent(attestation, forKey: .attestation)
        try fields.encodeIfPresent(assertion, forKey: .assertion)
    }
}

public protocol AppAttestProvider: Sendable {
    func isSupported() async -> Bool
    func generateKey() async throws -> String
    func attestKey(_ keyId: String, clientDataHash: Data) async throws -> (object: Data, environment: AppAttestEnvironment)
    func generateAssertion(_ keyId: String, clientDataHash: Data) async throws -> Data
}

public protocol AppAttestKeyStore: Sendable {
    func keyId(for unitHandle: String) throws -> String?
    /// Create a record, rejecting any existing enrollment for the same unit.
    func save(keyId: String, for unitHandle: String) throws
    func removeKeyId(for unitHandle: String) throws
}

public enum AppAttestError: Error, Equatable, Sendable {
    case unsupported, notEnrolled, alreadyEnrolled, operationInProgress, invalidEvidence
}

public enum AppAttestRequest {
    public enum Operation: String, Sendable { case enrollment, assertion }

    public static func enrollmentRequestData(challenge: String, unitHandle: String, unitPublicKeySpkiDer: Data) throws -> Data {
        try WalletEncoding.requireVisibleASCII(challenge, bytes: 1...2048, field: "app integrity challenge")
        try WalletEncoding.requireVisibleASCII(unitHandle, bytes: 1...128, field: "app integrity unit handle")
        let spkiDigest = try WalletEncoding.sha256Hex(unitPublicKeySpkiDer)
        return Data(("bgow-apple-enrollment-v1\n" + unitHandle + "\n" + challenge + "\n" + spkiDigest).utf8)
    }

    public static func clientDataHash(
        operation: Operation, challenge: String, unitHandle: String, requestData: Data = Data()
    ) throws -> Data {
        try WalletEncoding.requireVisibleASCII(challenge, bytes: 1...2048, field: "app integrity challenge")
        try WalletEncoding.requireVisibleASCII(unitHandle, bytes: 1...128, field: "app integrity unit handle")
        let canonical = try CanonicalJSON.encode([
            "domain": "BGOW_APP_INTEGRITY_V1", "operation": operation.rawValue,
            "challenge": challenge, "unit_handle": unitHandle,
            "request_sha256": WalletEncoding.sha256Hex(requestData),
        ])
        return try WalletCrypto.sha256(canonical)
    }
}

public actor AppAttestEnrollment {
    private let provider: any AppAttestProvider
    private let keys: any AppAttestKeyStore
    private var busy: Set<String> = []

    public init(provider: any AppAttestProvider, keys: any AppAttestKeyStore) {
        self.provider = provider
        self.keys = keys
    }

    public func enroll(
        challenge: String, unitHandle: String, unitPublicKeySpkiDer: Data,
        staging: EnrollmentKeyStaging? = nil
    ) async throws -> AppIntegritySignal {
        let requestData = try AppAttestRequest.enrollmentRequestData(
            challenge: challenge, unitHandle: unitHandle, unitPublicKeySpkiDer: unitPublicKeySpkiDer
        )
        let hash = try AppAttestRequest.clientDataHash(
            operation: .enrollment, challenge: challenge, unitHandle: unitHandle, requestData: requestData
        )
        guard busy.insert(unitHandle).inserted else { throw AppAttestError.operationInProgress }
        defer { busy.remove(unitHandle) }
        guard await provider.isSupported() else { throw AppAttestError.unsupported }
        guard try keys.keyId(for: unitHandle) == nil else { throw AppAttestError.alreadyEnrolled }
        try Task.checkCancellation()
        let keyId = try await provider.generateKey()
        guard !keyId.isEmpty else { throw AppAttestError.invalidEvidence }
        let evidence = try await provider.attestKey(keyId, clientDataHash: hash)
        guard !evidence.object.isEmpty else { throw AppAttestError.invalidEvidence }
        try Task.checkCancellation()
        // Publish the identifier only after successful attestation. If the wallet
        // rolls back the staged unit, its journal also removes this identifier.
        if let staging {
            try staging.withStagedKey(unitHandle) { try keys.save(keyId: keyId, for: unitHandle) }
        } else {
            try keys.save(keyId: keyId, for: unitHandle)
        }
        return AppIntegritySignal(attestation: AppAttestAttestation(
            keyId: keyId, attestationObjectBase64: evidence.object.base64EncodedString(),
            clientDataHashBase64: hash.base64EncodedString(), environment: evidence.environment.rawValue
        ))
    }

    public func assertion(challenge: String, unitHandle: String, requestData: Data = Data()) async throws -> AppIntegritySignal {
        let hash = try AppAttestRequest.clientDataHash(
            operation: .assertion, challenge: challenge, unitHandle: unitHandle, requestData: requestData
        )
        guard busy.insert(unitHandle).inserted else { throw AppAttestError.operationInProgress }
        defer { busy.remove(unitHandle) }
        guard await provider.isSupported() else { throw AppAttestError.unsupported }
        guard let keyId = try keys.keyId(for: unitHandle) else { throw AppAttestError.notEnrolled }
        try Task.checkCancellation()
        let object = try await provider.generateAssertion(keyId, clientDataHash: hash)
        try Task.checkCancellation()
        guard !object.isEmpty, try keys.keyId(for: unitHandle) == keyId else { throw AppAttestError.invalidEvidence }
        return AppIntegritySignal(assertion: AppAttestAssertion(
            keyId: keyId, assertionObjectBase64: object.base64EncodedString(),
            clientDataHashBase64: hash.base64EncodedString()
        ))
    }

    /// An existing wallet can enroll App Attest after proving possession of its stored Secure Enclave key.
    public func authorizeUnit(challenge: String, unit: WalletUnitSummary,
                              hardware: any PhysicalSecureEnclaveBridge) async throws -> WalletDeviceEvidence {
        guard let reference = unit.keyReference else { throw WalletIssue.reauthentication }
        let message = WalletDeviceEvidence.message(challenge: challenge, keyReference: reference)
        let signing = Task.detached(priority: .userInitiated) {
            let handle = try hardware.openUnitKey(id: reference, expectedDigest: unit.keyDigest)
            let publicKey = try WalletECDSA.publicKey(fromSPKI: hardware.publicKey(for: handle))
            return (publicKey, try hardware.signFresh(message, with: handle))
        }
        let (publicKey, signature) = try await withTaskCancellationHandler {
            try await signing.value
        } onCancel: {
            signing.cancel()
        }
        let integrity: AppIntegritySignal
        do {
            integrity = try await assertion(challenge: challenge, unitHandle: reference, requestData: message)
        } catch AppAttestError.notEnrolled {
            _ = try await enroll(challenge: challenge, unitHandle: reference, unitPublicKeySpkiDer: publicKey.spkiDER)
            integrity = try await assertion(challenge: challenge, unitHandle: reference, requestData: message)
        }
        return WalletDeviceEvidence(publicKey: publicKey, signature: signature, keyReference: reference,
                                    keyLane: .physicalSecureEnclave, appIntegrity: integrity)
    }
}
