import Foundation

public enum ProofOfAgeEpochKind: CaseIterable, Equatable, Sendable { case initial, daily }
public enum ProofOfAgeLeg: CaseIterable, Equatable, Sendable {
    case svcAttestCNonce
    case svcWPWIAKA
    case svcPIDTokenRefresh
    case svcPIDDerivationGrant
    case svcAttestCredential
    case svcStatusRetirement
}
public enum ProofOfAgeExchangeOutcome: Equatable, Sendable {
    case success
    case authenticatedInvalidNonceNoSideEffects
    case ambiguousAfterSend
}
public enum ProofOfAgeEpochState: Equatable, Sendable {
    case running
    case waitingNonceRestart
    case waitingAmbiguityRecovery
    case waitingRetirementBarrier
    case committed
    case terminated
}
public enum ProofOfAgePoolEntryState: Equatable, Sendable { case available, reserved, consuming, consumed }

public struct ProofOfAgeTargetKey: Equatable {
    public let ordinal: Int
    public let jkt: String

    public init(ordinal: Int, jkt: String) {
        self.ordinal = ordinal
        self.jkt = jkt
    }
}

public struct ProofOfAgeExchange: Equatable {
    public let leg: ProofOfAgeLeg
    public let epochID: String
    public let runID: String
    public let dedicatedFamilyDPoPJKT: String
    public let orderedTargetKeys: [ProofOfAgeTargetKey]
    public let remainingSeconds: Int64
    public let requestBody: Data
    public let responseBody: Data
    public let bindingDigest: String

    public init(
        leg: ProofOfAgeLeg, epochID: String, runID: String,
        dedicatedFamilyDPoPJKT: String, orderedTargetKeys: [ProofOfAgeTargetKey],
        remainingSeconds: Int64, requestBody: Data, responseBody: Data,
        bindingDigest: String
    ) {
        self.leg = leg
        self.epochID = epochID
        self.runID = runID
        self.dedicatedFamilyDPoPJKT = dedicatedFamilyDPoPJKT
        self.orderedTargetKeys = orderedTargetKeys
        self.remainingSeconds = remainingSeconds
        self.requestBody = requestBody
        self.responseBody = responseBody
        self.bindingDigest = bindingDigest
    }
}

/// `targetKeyCount` is LIVE INVENTORY: how many target keys the epoch still
/// holds. Retirement and teardown are supposed to drive it to zero.
///
/// `requestedCredentialCount` and `issuedCredentialCount` are the ISSUANCE
/// OPERATION's own facts - how many credentials this epoch asked for, and how
/// many it had actually issued. They are latched by the producer when the
/// operation states them and cleanup never rewrites them, so the two kinds of
/// number deliberately diverge once the keys are destroyed. Both are plain
/// counts: no key, thumbprint, ordinal or per-credential mechanic is retained
/// by them.
public struct ProofOfAgeEpochSnapshot: Equatable {
    public let state: ProofOfAgeEpochState
    public let nextLeg: ProofOfAgeLeg?
    public let normalConnectionCount: Int
    public let recoveryConnectionCount: Int
    public let invalidNonceRestartCount: Int
    public let targetKeyCount: Int
    public let requestedCredentialCount: Int
    public let issuedCredentialCount: Int
}

public enum ProofOfAgeContract {
    public static let contractID = "CTR-026"
    public static let statusContractID = "CTR-010"
    public static let keyCount = 30
    public static let maximumInvalidNonceRestarts = 1
    public static let dailyDrainingBarrierSeconds: Int64 = 120
    public static let batchRequestBytes = 65_536
    public static let batchResponseBytes = 1_048_576
    public static let initialLegs: [ProofOfAgeLeg] = [
        .svcAttestCNonce,
        .svcWPWIAKA,
        .svcPIDTokenRefresh,
        .svcPIDDerivationGrant,
        .svcAttestCredential,
    ]
    public static let dailyLegs = initialLegs + [.svcStatusRetirement]
    public static let initialRemainingTimeGates: [Int64] = [150, 120, 90, 60, 30]
    public static let dailyRemainingTimeGates: [Int64] = [300, 270, 240, 210, 180, 30]
}

/// Reference storage makes the zeroization oracle observe the same byte cells
/// that the epoch used, even after the owning collection drops its references.
public final class EphemeralSecretBuffer {
    private var bytes: [UInt8]

    fileprivate init(_ bytes: [UInt8]) {
        self.bytes = bytes
    }

    fileprivate func zeroize() {
        for index in bytes.indices {
            bytes[index] = 0
        }
    }

    func bytesForTest() -> [UInt8] {
        bytes
    }
}

/// Owns the actual 30 target private-key byte buffers used by a PoA epoch.
/// Destruction overwrites those buffers before removing the epoch's references.
public final class EphemeralProtocolSecrets {
    private var material: [EphemeralSecretBuffer]
    private let destructionWitness: [EphemeralSecretBuffer]

    public init(material: [Data]) {
        let buffers = material.map { EphemeralSecretBuffer(Array($0)) }
        self.material = buffers
        self.destructionWitness = buffers
    }

    public func destroy() {
        material.forEach { $0.zeroize() }
        material.removeAll(keepingCapacity: false)
    }

    public var retainedMaterialCount: Int { material.count }

    func destructionWitnessForTest() -> [EphemeralSecretBuffer] {
        destructionWitness
    }
}

public final class ProofOfAgeEpochClient {
    private let kind: ProofOfAgeEpochKind
    private let epochID: String
    private let runID: String
    private let ordinaryDPoPJKT: String
    private let dedicatedFamilyDPoPJKT: String
    private var keys: [ProofOfAgeTargetKey] = []
    // The issuance operation's own numbers, kept apart from `keys` on purpose:
    // `keys` is inventory that retirement and teardown destroy, while these two
    // record what this epoch asked for and what it had already issued. Nothing
    // outside the producer can set them - there is no caller-supplied count.
    private var requestedCredentialKeys = 0
    private var issuedCredentialKeys = 0
    private var targetKeyMaterial: EphemeralProtocolSecrets?
    private var retiredTargetJKTs: Set<String> = []
    private var legIndex = 0
    private var normalConnections = 0
    private var recoveryConnections = 0
    private var restartCount = 0
    private var recoveryMode = false
    private var ambiguousRequest: Data?
    private var committedAmbiguousResponse: Data?
    private var cutoverAt: Int64?
    public private(set) var state = ProofOfAgeEpochState.running

    public init(
        kind: ProofOfAgeEpochKind,
        epochID: String,
        runID: String,
        ordinaryDPoPJKT: String,
        dedicatedFamilyDPoPJKT: String,
        initialTargetKeys: [ProofOfAgeTargetKey],
        initialTargetKeyMaterial: EphemeralProtocolSecrets,
        startRemainingSeconds: Int64
    ) throws {
        self.kind = kind
        self.epochID = epochID
        self.runID = runID
        self.ordinaryDPoPJKT = ordinaryDPoPJKT
        self.dedicatedFamilyDPoPJKT = dedicatedFamilyDPoPJKT
        self.targetKeyMaterial = initialTargetKeyMaterial
        do {
            try terminalValidation { try requireID128(epochID, field: "PoA epoch_id") }
            try terminalValidation { try requireID128(runID, field: "run_id") }
            try terminalValidation { try requireChallenge256(ordinaryDPoPJKT, field: "ordinary DPoP JKT") }
            try terminalValidation { try requireChallenge256(dedicatedFamilyDPoPJKT, field: "dedicated PoA DPoP JKT") }
            try terminalCheck(ordinaryDPoPJKT != dedicatedFamilyDPoPJKT, "PoA requires a dedicated DPoP family key")
            keys = try validateKeys(initialTargetKeys)
            // The validated operation input, latched once the keys are accepted.
            requestedCredentialKeys = keys.count
            try terminalCheck(
                initialTargetKeyMaterial.retainedMaterialCount == ProofOfAgeContract.keyCount,
                "PoA epoch must own exactly 30 target private keys"
            )
            let worstCase: Int64 = kind == .initial ? 150 : 300
            try terminalCheck(startRemainingSeconds > worstCase, "insufficient teardown time to start PoA epoch")
        } catch {
            terminate()
            throw error
        }
    }

    public func submit(
        _ exchange: ProofOfAgeExchange,
        outcome: ProofOfAgeExchangeOutcome,
        monotonicNow: Int64 = 0
    ) throws {
        try terminalCheck(
            state == .running || state == .waitingRetirementBarrier,
            "PoA epoch is not runnable"
        )
        try terminalCheck(legs.indices.contains(legIndex), "PoA epoch has no remaining leg")
        let expectedLeg = legs[legIndex]
        try terminalCheck(exchange.leg == expectedLeg, "PoA exchange order violation")
        try validate(exchange)
        try terminalCheck(
            exchange.remainingSeconds >= gates[legIndex],
            "insufficient teardown time for PoA leg"
        )
        if expectedLeg == .svcStatusRetirement {
            guard let barrierStart = cutoverAt else {
                try terminalFailure("retirement has no cutover")
            }
            try terminalCheck(
                monotonicNow == barrierStart + ProofOfAgeContract.dailyDrainingBarrierSeconds,
                "retirement must occur at exact cutover plus 120 seconds"
            )
        }
        if recoveryMode { recoveryConnections += 1 } else { normalConnections += 1 }

        switch outcome {
        case .authenticatedInvalidNonceNoSideEffects:
            try terminalCheck(
                expectedLeg == .svcAttestCredential,
                "invalid_nonce recovery applies only to Credential Endpoint"
            )
            try terminalCheck(
                restartCount < ProofOfAgeContract.maximumInvalidNonceRestarts,
                "second PoA invalid_nonce terminates epoch"
            )
            retireTargetKeys()
            state = .waitingNonceRestart
            return
        case .ambiguousAfterSend:
            try terminalCheck(expectedLeg == .svcAttestCredential, "only credential ambiguity has byte recovery")
            ambiguousRequest = Data(exchange.requestBody)
            state = .waitingAmbiguityRecovery
            return
        case .success:
            break
        }

        legIndex += 1
        if expectedLeg == .svcAttestCredential && kind == .daily {
            cutoverAt = monotonicNow
            state = .waitingRetirementBarrier
        }
        if legIndex == legs.count {
            commitEpoch()
        } else if state != .waitingRetirementBarrier {
            state = .running
        }
    }

    public func restartAfterInvalidNonce(
        newTargetKeys: [ProofOfAgeTargetKey],
        newTargetKeyMaterial: EphemeralProtocolSecrets,
        remainingSeconds: Int64
    ) throws {
        do {
            try terminalCheck(state == .waitingNonceRestart, "no authenticated invalid_nonce restart pending")
            try terminalCheck(
                restartCount < ProofOfAgeContract.maximumInvalidNonceRestarts,
                "second PoA invalid_nonce terminates epoch"
            )
            let replacement = try validateKeys(newTargetKeys)
            try terminalCheck(
                newTargetKeyMaterial.retainedMaterialCount == ProofOfAgeContract.keyCount,
                "PoA nonce restart must own exactly 30 replacement private keys"
            )
            try terminalCheck(
                Set(replacement.map(\.jkt)).isDisjoint(with: retiredTargetJKTs),
                "PoA nonce restart reused old target key material"
            )
            let required: Int64 = kind == .initial ? 150 : 300
            try terminalCheck(remainingSeconds >= required, "insufficient teardown time for full PoA nonce restart")
            keys = replacement
            // A restart re-states the SAME operation with fresh key material,
            // so the requested count is re-latched from the replacement rather
            // than reset. A restart is only reachable before the batch commits,
            // so nothing already issued can be reached from here.
            requestedCredentialKeys = replacement.count
            targetKeyMaterial = newTargetKeyMaterial
            retiredTargetJKTs.removeAll(keepingCapacity: false)
            restartCount += 1
            recoveryMode = true
            legIndex = 0
            state = .running
        } catch {
            newTargetKeyMaterial.destroy()
            throw error
        }
    }

    public func recoverAmbiguousBatch(
        originalRequest: Data,
        committedResponse: Data,
        monotonicNow: Int64 = 0
    ) throws -> Data {
        try terminalCheck(
            state == .waitingAmbiguityRecovery || committedAmbiguousResponse != nil,
            "no ambiguous PoA batch to recover"
        )
        guard let expectedRequest = ambiguousRequest else {
            try terminalFailure("missing durable ambiguous request")
        }
        try terminalCheck(originalRequest == expectedRequest, "PoA ambiguity retry changed request bytes")
        try terminalCheck(originalRequest.count == ProofOfAgeContract.batchRequestBytes, "wrong PoA recovery request size")
        try terminalCheck(committedResponse.count == ProofOfAgeContract.batchResponseBytes, "wrong PoA recovery response size")
        if let prior = committedAmbiguousResponse {
            try terminalCheck(prior == committedResponse, "PoA ambiguity retry changed committed response bytes")
            return Data(prior)
        }
        committedAmbiguousResponse = Data(committedResponse)
        recoveryConnections += 1
        legIndex += 1
        if kind == .initial {
            commitEpoch()
        } else {
            cutoverAt = monotonicNow
            state = .waitingRetirementBarrier
        }
        return Data(committedResponse)
    }

    public func snapshot() -> ProofOfAgeEpochSnapshot {
        ProofOfAgeEpochSnapshot(
            state: state,
            nextLeg: state == .committed || state == .terminated ? nil : legs.indices.contains(legIndex) ? legs[legIndex] : nil,
            normalConnectionCount: normalConnections,
            recoveryConnectionCount: recoveryConnections,
            invalidNonceRestartCount: restartCount,
            targetKeyCount: keys.count,
            requestedCredentialCount: requestedCredentialKeys,
            issuedCredentialCount: issuedCredentialKeys
        )
    }

    /// The epoch commits the whole batch it asked for, so the issued count
    /// becomes the requested count at exactly this point and never moves again.
    /// Cleanup afterwards destroys key material and live inventory; it does not
    /// un-issue credentials this epoch had already issued.
    private func commitEpoch() {
        issuedCredentialKeys = requestedCredentialKeys
        state = .committed
    }

    func failClosed() {
        terminate()
    }

    public func terminate() {
        targetKeyMaterial?.destroy()
        targetKeyMaterial = nil
        keys.removeAll(keepingCapacity: false)
        wipe(&ambiguousRequest)
        wipe(&committedAmbiguousResponse)
        state = .terminated
    }

    private func validate(_ exchange: ProofOfAgeExchange) throws {
        try terminalCheck(exchange.epochID == epochID && exchange.runID == runID, "PoA epoch/run binding mismatch")
        try terminalCheck(exchange.dedicatedFamilyDPoPJKT == dedicatedFamilyDPoPJKT, "PoA exchange used wrong DPoP family key")
        try terminalCheck(exchange.orderedTargetKeys == keys, "PoA ordered target-key set mismatch")
        try terminalValidation { try requireDigest(exchange.bindingDigest, field: "PoA exchange binding") }
        if exchange.leg == .svcAttestCredential {
            try terminalCheck(
                exchange.requestBody.count == ProofOfAgeContract.batchRequestBytes,
                "PoA batch request must be 65536 bytes"
            )
            try terminalCheck(
                exchange.responseBody.count == ProofOfAgeContract.batchResponseBytes,
                "PoA batch response must be 1048576 bytes"
            )
        }
    }

    private func validateKeys(_ candidate: [ProofOfAgeTargetKey]) throws -> [ProofOfAgeTargetKey] {
        try terminalCheck(candidate.count == ProofOfAgeContract.keyCount, "PoA batch requires exactly 30 keys")
        try terminalCheck(candidate.map(\.ordinal) == Array(0..<ProofOfAgeContract.keyCount), "PoA keys must be ordered 0...29")
        for key in candidate {
            try terminalValidation { try requireChallenge256(key.jkt, field: "PoA key JKT") }
        }
        try terminalCheck(Set(candidate.map(\.jkt)).count == ProofOfAgeContract.keyCount, "PoA target keys must be distinct")
        return candidate
    }

    /// Destroys the target key material and empties the live inventory. It
    /// deliberately leaves `requestedCredentialKeys` and `issuedCredentialKeys`
    /// alone: a request that was really made, and credentials that were really
    /// issued, remain facts after their keys are gone. The same holds for
    /// `terminate()`.
    private func retireTargetKeys() {
        retiredTargetJKTs = Set(keys.map(\.jkt))
        targetKeyMaterial?.destroy()
        targetKeyMaterial = nil
        keys.removeAll(keepingCapacity: false)
    }

    private func terminalCheck(_ condition: @autoclosure () -> Bool, _ message: String) throws {
        guard condition() else { try terminalFailure(message) }
    }

    private func terminalValidation(_ validation: () throws -> Void) throws {
        do {
            try validation()
        } catch {
            failClosed()
            throw error
        }
    }

    private func terminalFailure(_ message: String) throws -> Never {
        failClosed()
        throw WalletContractError.rejected(message)
    }

    private var legs: [ProofOfAgeLeg] {
        kind == .initial ? ProofOfAgeContract.initialLegs : ProofOfAgeContract.dailyLegs
    }

    private var gates: [Int64] {
        kind == .initial ? ProofOfAgeContract.initialRemainingTimeGates : ProofOfAgeContract.dailyRemainingTimeGates
    }
}

public struct ProofOfAgeGeneration: Equatable {
    public let generationID: UInt64
    public let statusReferences: [String]
    public var entries: [Int: ProofOfAgePoolEntryState]

    public init(generationID: UInt64, statusReferences: [String], entries: [Int: ProofOfAgePoolEntryState]) {
        self.generationID = generationID
        self.statusReferences = statusReferences
        self.entries = entries
    }
}

public struct ProofOfAgeRetirementBinding: Equatable {
    public let predecessorGenerationID: UInt64
    public let successorGenerationID: UInt64
    public let orderedStatusReferences: [String]
    public let targetStatus: String
    public let familyDPoPJKT: String
    public let receiptDigest: String
    public let responseBytes: Data

    public init(
        predecessorGenerationID: UInt64, successorGenerationID: UInt64,
        orderedStatusReferences: [String], targetStatus: String,
        familyDPoPJKT: String, receiptDigest: String, responseBytes: Data
    ) {
        self.predecessorGenerationID = predecessorGenerationID
        self.successorGenerationID = successorGenerationID
        self.orderedStatusReferences = orderedStatusReferences
        self.targetStatus = targetStatus
        self.familyDPoPJKT = familyDPoPJKT
        self.receiptDigest = receiptDigest
        self.responseBytes = responseBytes
    }
}

public struct ProofOfAgeGenerationSnapshot: Equatable {
    public let activeGenerationID: UInt64
    public let drainingGenerationID: UInt64?
    public let selectableGenerationCount: Int
    public let retirementConfirmed: Bool
}

public final class ProofOfAgeGenerationStore {
    private var active: ProofOfAgeGeneration
    private var draining: ProofOfAgeGeneration?
    private var cutoverAt: Int64 = 0
    private var retirementResponse: Data?
    private var committedRetirement: ProofOfAgeRetirementBinding?

    public init(initial: ProofOfAgeGeneration) throws {
        self.active = try Self.validate(initial)
    }

    public func cutover(successor: ProofOfAgeGeneration, monotonicNow: Int64) throws {
        try requireContract(draining == nil, "prior generation retirement still pending")
        let staged = try Self.validate(successor)
        try requireContract(staged.generationID == active.generationID + 1, "generation IDs must be monotonic")
        let predecessor = active
        active = staged
        draining = predecessor
        cutoverAt = monotonicNow
        retirementResponse = nil
        committedRetirement = nil
    }

    public func reserve(ordinal: Int) throws {
        try requireContract(active.entries[ordinal] == .available, "credential is not available")
        active.entries[ordinal] = .reserved
    }

    public func cancelBeforeConsuming(ordinal: Int) throws {
        try requireContract(active.entries[ordinal] == .reserved, "only reserved credential can be released")
        active.entries[ordinal] = .available
    }

    public func beginConsuming(ordinal: Int) throws {
        try requireContract(active.entries[ordinal] == .reserved, "credential is not reserved")
        active.entries[ordinal] = .consuming
    }

    public func crashRecovery(ordinal: Int) throws {
        try requireContract(active.entries[ordinal] == .consuming, "crash recovery requires consuming state")
        active.entries[ordinal] = .consumed
    }

    public func retirePrior(
        binding: ProofOfAgeRetirementBinding,
        monotonicNow: Int64
    ) throws -> Data {
        if let priorBinding = committedRetirement, let priorResponse = retirementResponse {
            try requireContract(binding == priorBinding, "retirement replay changed committed binding")
            return Data(priorResponse)
        }
        guard var predecessor = draining else { throw WalletContractError.rejected("no draining generation") }
        try requireContract(
            monotonicNow == cutoverAt + ProofOfAgeContract.dailyDrainingBarrierSeconds,
            "wrong retirement barrier"
        )
        try requireContract(
            binding.predecessorGenerationID == predecessor.generationID &&
                binding.successorGenerationID == active.generationID,
            "retirement generation binding mismatch"
        )
        try requireContract(
            binding.orderedStatusReferences == predecessor.statusReferences &&
                binding.orderedStatusReferences.count == ProofOfAgeContract.keyCount,
            "retirement must bind all 30 predecessor status references"
        )
        try requireContract(binding.targetStatus == "INVALID", "retirement target must be INVALID")
        try requireChallenge256(binding.familyDPoPJKT, field: "retirement family DPoP JKT")
        try requireDigest(binding.receiptDigest, field: "retirement receipt")
        try requireContract(binding.responseBytes.count == 32_768, "retirement response must be 32768 bytes")
        try requireContract(
            !predecessor.entries.values.contains(.reserved) && !predecessor.entries.values.contains(.consuming),
            "old generation has nonterminal leases"
        )
        for ordinal in predecessor.entries.keys { predecessor.entries[ordinal] = .consumed }
        committedRetirement = binding
        retirementResponse = Data(binding.responseBytes)
        draining = nil
        return Data(binding.responseBytes)
    }

    public func snapshot() -> ProofOfAgeGenerationSnapshot {
        ProofOfAgeGenerationSnapshot(
            activeGenerationID: active.generationID,
            drainingGenerationID: draining?.generationID,
            selectableGenerationCount: 1,
            retirementConfirmed: committedRetirement != nil
        )
    }

    private static func validate(_ generation: ProofOfAgeGeneration) throws -> ProofOfAgeGeneration {
        try requireContract(generation.generationID > 0, "generation ID must be positive")
        try requireContract(generation.statusReferences.count == ProofOfAgeContract.keyCount, "generation requires 30 status references")
        try requireContract(Set(generation.statusReferences).count == ProofOfAgeContract.keyCount, "status references must be distinct")
        try requireContract(generation.entries.keys.sorted() == Array(0..<ProofOfAgeContract.keyCount), "generation requires ordinals 0...29")
        return generation
    }
}

public enum BGOWPadV1 {
    private static let magic = Data("BGOWPAD1".utf8)

    public static func encode(inner: Data, exactSize: Int, padding: Data) throws -> Data {
        try requireContract(exactSize >= 12 + inner.count, "padded envelope is too small")
        try requireContract(padding.count == exactSize - 12 - inner.count, "wrong padding length")
        let length = UInt32(inner.count).bigEndian
        var result = magic
        withUnsafeBytes(of: length) { result.append(contentsOf: $0) }
        result.append(inner)
        result.append(padding)
        return result
    }

    public static func decode(envelope: Data, exactSize: Int) throws -> Data {
        try requireContract(envelope.count == exactSize, "wrong padded envelope size")
        try requireContract(envelope.prefix(8) == magic, "wrong padded envelope magic")
        let length = envelope[8..<12].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
        try requireContract(Int(length) <= envelope.count - 12, "wrong padded inner length")
        return Data(envelope[12..<(12 + Int(length))])
    }
}

private func wipe(_ data: inout Data?) {
    guard var value = data else { return }
    value.resetBytes(in: 0..<value.count)
    data = nil
}
