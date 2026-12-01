import Foundation

public struct LiveWebAuthnRegistration: Codable, Sendable {
    public let clientDataJSON: Data
    public let attestationObject: Data

    public init(clientDataJSON: Data, attestationObject: Data) {
        self.clientDataJSON = clientDataJSON
        self.attestationObject = attestationObject
    }

    func requireChallenge(_ challenge: String) throws {
        guard (1...16_384).contains(clientDataJSON.count), (1...65_536).contains(attestationObject.count),
              let client = try? JSONSerialization.jsonObject(with: clientDataJSON) as? [String: Any],
              client["type"] as? String == "webauthn.create",
              client["challenge"] as? String == challenge
        else { throw WalletIssue.reauthentication }
    }
}

public protocol LiveRecoveryRegistrar: Sendable {
    func enroll(attemptID: String, unitHandle: String, webauthnChallenge: String) async throws -> LiveWebAuthnRegistration
    /// Return only after the self-care provider has confirmed enrollment for this bootstrap.
    func confirmSelfCareEnrollment(attemptID: String, accountHandle: String, bindingSecret: String) async throws
}

public enum LiveSelfCareEnrollmentStart: Decodable, Sendable {
    public struct Challenge: Decodable, Sendable {
        public let challenge: String
        public let confirmation: String
        public let csrfToken: String
        public let expiresAt: Int64
    }

    case enrolled
    case challenge(Challenge)

    private enum CodingKeys: String, CodingKey { case state }

    public init(from decoder: any Decoder) throws {
        let fields = try decoder.container(keyedBy: CodingKeys.self)
        if fields.contains(.state) {
            guard try fields.decode(String.self, forKey: .state) == "ENROLLED" else { throw WalletIssue.reauthentication }
            self = .enrolled
        } else {
            self = .challenge(try Challenge(from: decoder))
        }
    }
}

public protocol LiveActivationStateStore: Sendable {
    func load() throws -> Data?
    /// Replace the pending attempt and operational identity together in one durable write.
    func save(_ data: Data) throws
}

public final class MemoryLiveActivationStateStore: LiveActivationStateStore, @unchecked Sendable {
    private let lock = NSLock()
    private var data: Data?

    public init() {}

    public func load() throws -> Data? { lock.withLock { data } }
    public func save(_ data: Data) throws { lock.withLock { self.data = data } }
}

public struct PartitionedLiveActivationStateStore: LiveActivationStateStore {
    private let storage: any DemoWalletStorage

    public init(storage: any DemoWalletStorage) { self.storage = storage }

    public func load() throws -> Data? { try storage.load(.liveActivation) }
    public func save(_ data: Data) throws { try storage.save(data, partition: .liveActivation) }
}

struct LiveActivationState: Codable {
    var pending: Pending?
    var unit: Unit?
    var revoked: Bool?

    struct Bootstrap: Codable {
        let attemptId: String
        let bindingSecret: String
        let deviceChallenge: String
        let unitHandle: String
        let accountHandle: String
        let webauthnChallenge: String
        let expiresAt: Date
    }

    struct Pending: Codable {
        let bootstrap: Bootstrap
        var stagedEvidence: StagedEvidence?
        var recovery: Recovery?
        // Save the exact bytes before dispatch in case the response never arrives.
        var submittedBody: Data?

        var submitted: Bool { submittedBody != nil }
    }

    enum Recovery: Codable {
        case webAuthn(LiveWebAuthnRegistration)
        case selfCare
    }

    struct StagedEvidence: Codable {
        let keyReference: String
        let keyDigest: String
        let spkiDER: Data
        let signature: Data
        let appAttestKeyID: String
        let attestationObject: String
    }

    struct Unit: Codable {
        let unitHandle: String
        let accountHandle: String
        let keyReference: String
        let keyDigest: String

        var summary: WalletUnitSummary {
            WalletUnitSummary(id: unitHandle, keyDigest: keyDigest, keyReference: keyReference)
        }
    }
}
