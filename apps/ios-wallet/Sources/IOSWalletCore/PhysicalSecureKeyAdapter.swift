import Foundation

public enum WalletKeyPurpose: String, Sendable, CaseIterable {
    case unit
    case holder
    case transport
    case signing = "sign"
}

public protocol PhysicalSecureEnclaveBridge: SecureKeyAdapter, Sendable {
    func createKey(id: String, purpose: WalletKeyPurpose) throws -> OpaqueKeyHandle
    func openKey(id: String, purpose: WalletKeyPurpose) throws -> OpaqueKeyHandle
    func openUnitKey(id: String, expectedDigest: String) throws -> OpaqueKeyHandle
    func removeKey(id: String, purpose: WalletKeyPurpose) throws
    func signFresh(_ payload: Data, with handle: OpaqueKeyHandle) throws -> Data
}

public extension PhysicalSecureEnclaveBridge {
    func openUnitKey(id: String, expectedDigest: String) throws -> OpaqueKeyHandle {
        let handle = try openKey(id: id, purpose: .unit)
        try requireUnitKeyDigest(publicKey(for: handle), expected: expectedDigest)
        return handle
    }
}

public enum SecureEnclaveKeyLookupError: Error, Equatable, Sendable { case notFound }

private func requireUnitKeyDigest(_ spki: Data, expected: String) throws {
    let digest = try WalletEncoding.sha256Hex(spki)
    try requireContract(digest == expected, "hardware unit key binding mismatch")
}

/// Platform operations expose public material and signatures only. The key purpose controls
/// the hardware access policy for signing.
public protocol SecureEnclaveKeyOperations: Sendable {
    func create(tag: String) throws -> Data
    func readPublicKey(tag: String) throws -> Data
    func sign(_ payload: Data, tag: String) throws -> Data
    func remove(tag: String) throws
}

open class PhysicalSecureKeyAdapter: PhysicalSecureEnclaveBridge, @unchecked Sendable {
    public final let lane = KeyLane.physicalSecureEnclave
    public final let assuranceClaim = AssuranceClaim.none

    private struct Key {
        let handle = OpaqueKeyHandle(UUID().uuidString)
        let publicKey: WalletECPublicKey
        var sequence: UInt64 = 0
        var authorization: (value: FreshAuthorization, deadline: Duration)?
    }

    private let operations: any SecureEnclaveKeyOperations
    private let elapsed: @Sendable () -> Duration
    private let lock = NSLock()
    private var keys: [String: Key] = [:]
    private var tags: [OpaqueKeyHandle: String] = [:]
    private var pendingRemoval: Set<String> = []
    private var inFlightSigns: [String: Set<UUID>] = [:]

    public init(operations: any SecureEnclaveKeyOperations) {
        let clock = ContinuousClock()
        let start = clock.now
        self.operations = operations
        elapsed = { start.duration(to: clock.now) }
    }

    init(operations: any SecureEnclaveKeyOperations, elapsed: @escaping @Sendable () -> Duration) {
        self.operations = operations
        self.elapsed = elapsed
    }

    public final func createSigningKey(id: String) throws -> OpaqueKeyHandle {
        try createKey(id: id, purpose: .signing)
    }

    public final func createKey(id: String, purpose: WalletKeyPurpose) throws -> OpaqueKeyHandle {
        let tag = try Self.tag(id: id, purpose: purpose)
        return try lock.withLock {
            try requireContract(keys[tag] == nil && !pendingRemoval.contains(tag), "hardware key already exists or is being removed")
            let spki = try operations.create(tag: tag)
            do { return try register(tag: tag, spki: spki) }
            catch {
                try remove(tag: tag)
                throw error
            }
        }
    }

    public final func openKey(id: String, purpose: WalletKeyPurpose) throws -> OpaqueKeyHandle {
        let tag = try Self.tag(id: id, purpose: purpose)
        return try lock.withLock { try open(tag: tag) }
    }

    public final func openUnitKey(id: String, expectedDigest: String) throws -> OpaqueKeyHandle {
        let tag = try Self.tag(id: id, purpose: .unit)
        return try lock.withLock {
            do { return try open(tag: tag, expectedDigest: expectedDigest) }
            catch SecureEnclaveKeyLookupError.notFound {
                return try open(tag: "bg.openwallet.unit." + id, expectedDigest: expectedDigest)
            }
        }
    }

    private func open(tag: String, expectedDigest: String? = nil) throws -> OpaqueKeyHandle {
        try requireContract(!pendingRemoval.contains(tag), "hardware key is being removed")
        let existing = keys[tag]
        let spki = try existing?.publicKey.spkiDER ?? operations.readPublicKey(tag: tag)
        if let expectedDigest { try requireUnitKeyDigest(spki, expected: expectedDigest) }
        if let existing { return existing.handle }
        return try register(tag: tag, spki: spki)
    }

    public final func publicKey(for handle: OpaqueKeyHandle) throws -> Data {
        try lock.withLock { try keyTag(for: handle).key.publicKey.spkiDER }
    }

    public final func freshAuthorization(for handle: OpaqueKeyHandle, operation: String,
                                         sequence: UInt64) throws -> FreshAuthorization {
        try lock.withLock { try authorize(handle: handle, operation: operation, sequence: sequence) }
    }

    public final func sign(_ payload: Data, with handle: OpaqueKeyHandle,
                           authorization: FreshAuthorization) throws -> Data {
        let prepared = try lock.withLock { try beginConsume(handle: handle, authorization: authorization) }
        return try finishConsume(payload, handle: handle, prepared: prepared) { try operations.sign($0, tag: $1) }
    }

    public final func signFresh(_ payload: Data, with handle: OpaqueKeyHandle) throws -> Data {
        let prepared: PreparedSign = try lock.withLock {
            let sequence = try keyTag(for: handle).key.sequence
            try requireContract(sequence < UInt64.max, "hardware key authorization exhausted")
            let authorization = try authorize(handle: handle, operation: "SIGN", sequence: sequence + 1)
            return try beginConsume(handle: handle, authorization: authorization)
        }
        return try finishConsume(payload, handle: handle, prepared: prepared) { try operations.sign($0, tag: $1) }
    }

    public final func signUnitFresh(
        _ payload: Data,
        unitID: String,
        expectedDigest: String,
        performSign: (Data, String) throws -> Data
    ) throws -> (publicKey: WalletECPublicKey, signature: Data) {
        let primaryTag = try Self.tag(id: unitID, purpose: .unit)
        let legacyTag = "bg.openwallet.unit." + unitID
        let (handle, prepared): (OpaqueKeyHandle, PreparedSign) = try lock.withLock {
            let handle: OpaqueKeyHandle
            do {
                handle = try open(tag: primaryTag, expectedDigest: expectedDigest)
            } catch SecureEnclaveKeyLookupError.notFound {
                handle = try open(tag: legacyTag, expectedDigest: expectedDigest)
            }
            let sequence = try keyTag(for: handle).key.sequence
            try requireContract(sequence < UInt64.max, "hardware key authorization exhausted")
            let authorization = try authorize(handle: handle, operation: "SIGN", sequence: sequence + 1)
            let prepared = try beginConsume(handle: handle, authorization: authorization)
            return (handle, prepared)
        }
        let signature = try finishConsume(payload, handle: handle, prepared: prepared, performSign: performSign)
        return (prepared.publicKey, signature)
    }

    public final func destroy(_ handle: OpaqueKeyHandle) throws {
        let tag = try lock.withLock { try beginRemove(tag: keyTag(for: handle).tag) }
        try finishRemove(tag: tag)
    }

    public final func removeKey(id: String, purpose: WalletKeyPurpose) throws {
        let primaryTag = try Self.tag(id: id, purpose: purpose)
        let tagsToRemove = purpose == .unit ? [primaryTag, "bg.openwallet.unit." + id] : [primaryTag]
        lock.withLock {
            for tag in tagsToRemove {
                beginRemove(tag: tag)
            }
        }
        var firstError: (any Error)?
        for tag in tagsToRemove {
            do {
                try finishRemove(tag: tag)
            } catch {
                if firstError == nil { firstError = error }
            }
        }
        if let firstError { throw firstError }
    }

    private static func tag(id: String, purpose: WalletKeyPurpose) throws -> String {
        try WalletEncoding.requireVisibleASCII(id, bytes: 1...128, field: "key id")
        return "bg.openwallet.se.\(purpose.rawValue).\(id)"
    }

    private func register(tag: String, spki: Data) throws -> OpaqueKeyHandle {
        let key = try Key(publicKey: WalletECDSA.publicKey(fromSPKI: spki))
        keys[tag] = key
        tags[key.handle] = tag
        return key.handle
    }

    private func keyTag(for handle: OpaqueKeyHandle) throws -> (tag: String, key: Key) {
        guard let tag = tags[handle], let key = keys[tag] else {
            throw WalletContractError.rejected("unknown hardware key")
        }
        return (tag, key)
    }

    private func authorize(handle: OpaqueKeyHandle, operation: String, sequence: UInt64) throws -> FreshAuthorization {
        let (tag, existing) = try keyTag(for: handle)
        var key = existing
        try requireContract(operation == "SIGN" && sequence > key.sequence, "hardware authorization is not fresh")
        let value = FreshAuthorization(handle: handle, operation: operation, sequence: sequence, token: UUID().uuidString)
        key.sequence = sequence
        key.authorization = (value, elapsed() + .seconds(30))
        keys[tag] = key
        return value
    }

    private struct PreparedSign {
        let tag: String
        let publicKey: WalletECPublicKey
        let deadline: Duration
        let token: UUID
    }

    private func beginConsume(handle: OpaqueKeyHandle, authorization: FreshAuthorization) throws -> PreparedSign {
        let (tag, key) = try keyTag(for: handle)
        guard !pendingRemoval.contains(tag) else {
            throw WalletContractError.rejected("hardware key is being removed")
        }
        guard let pending = key.authorization, pending.value == authorization else {
            throw WalletContractError.rejected("hardware authorization is stale or mismatched")
        }
        keys[tag]?.authorization = nil
        try requireContract(elapsed() < pending.deadline, "hardware authorization expired")
        let token = UUID()
        inFlightSigns[tag, default: []].insert(token)
        return PreparedSign(tag: tag, publicKey: key.publicKey, deadline: pending.deadline, token: token)
    }

    private func finishConsume(
        _ payload: Data,
        handle: OpaqueKeyHandle,
        prepared: PreparedSign,
        performSign: (Data, String) throws -> Data
    ) throws -> Data {
        defer {
            lock.withLock {
                if var tokens = inFlightSigns[prepared.tag] {
                    tokens.remove(prepared.token)
                    inFlightSigns[prepared.tag] = tokens.isEmpty ? nil : tokens
                }
            }
        }
        try Task.checkCancellation()
        // Never hold `lock` across `operations.sign`, which blocks synchronously on OS biometric / passcode prompts.
        let signature: Data
        do {
            signature = try performSign(payload, prepared.tag)
        } catch {
            try Task.checkCancellation()
            throw error
        }
        try lock.withLock {
            let stillValid = !pendingRemoval.contains(prepared.tag)
                && keys[prepared.tag]?.handle == handle
                && inFlightSigns[prepared.tag]?.contains(prepared.token) == true
            try requireContract(stillValid, "hardware key was removed while signing")
        }
        try Task.checkCancellation()
        try requireContract(elapsed() < prepared.deadline, "hardware authorization expired")
        try requireContract(WalletECDSA.verifyDER(signature, data: payload, publicKey: prepared.publicKey),
                            "hardware signature did not verify under the bound key")
        return signature
    }

    @discardableResult
    private func beginRemove(tag: String) -> String {
        // Refuse existing handles and invalidate any in-flight signing immediately even if underlying delete needs a retry.
        if let removed = keys.removeValue(forKey: tag) { tags[removed.handle] = nil }
        inFlightSigns[tag] = nil
        pendingRemoval.insert(tag)
        return tag
    }

    private func finishRemove(tag: String) throws {
        try operations.remove(tag: tag)
        lock.withLock { _ = pendingRemoval.remove(tag) }
    }

    private func remove(tag: String) throws {
        beginRemove(tag: tag)
        try operations.remove(tag: tag)
        pendingRemoval.remove(tag)
    }
}
