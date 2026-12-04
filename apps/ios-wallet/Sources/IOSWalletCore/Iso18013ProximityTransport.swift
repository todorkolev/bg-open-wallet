import Foundation

/// Official ISO/IEC 18013-5 §8.3.3.1.1.4 Peripheral Server Mode GATT UUIDs and framing constants.
public enum Iso18013BleConstants {
    public static let stateUUIDString = "00000001-A123-48CE-896B-4C76973373E6"
    public static let client2ServerUUIDString = "00000002-A123-48CE-896B-4C76973373E6"
    public static let server2ClientUUIDString = "00000003-A123-48CE-896B-4C76973373E6"
    public static let identUUIDString = "00000005-A123-48CE-896B-4C76973373E6"

    public static let stateStart: UInt8 = 0x01
    public static let stateEnd: UInt8 = 0x02

    public static let chunkMore: UInt8 = 0x01
    public static let chunkLast: UInt8 = 0x00

    public static let minMTU = 23
    public static let maxATTPayload = 512
    public static let maxMessageBytes = 256 * 1024
    public static let identLength = 16
}

public enum Iso18013ProximityError: Error, Sendable, Equatable {
    case emptyPayload
    case payloadTooLarge(maxBytes: Int)
    case invalidMTU(Int)
    case invalidIdentLength(Int)
    case malformedFrame
    case invalidFrameMarker(UInt8)
    case malformedNdef(String)
    case bleUnavailable(String)
}

/// Pure-Swift ISO/IEC 18013-5 BLE framing (chunking, reassembly, and BLE Ident HKDF-SHA256 derivation).
public struct Iso18013BleFramer: Sendable {
    private static let bleIdentInfo = Data("BLEIdent".utf8)

    public static func chunk(_ payload: Data, mtu: Int = 512) throws -> [Data] {
        guard !payload.isEmpty else { throw Iso18013ProximityError.emptyPayload }
        guard payload.count <= Iso18013BleConstants.maxMessageBytes else {
            throw Iso18013ProximityError.payloadTooLarge(maxBytes: Iso18013BleConstants.maxMessageBytes)
        }
        guard mtu >= Iso18013BleConstants.minMTU else {
            throw Iso18013ProximityError.invalidMTU(mtu)
        }

        let maxFrameBytes = min(mtu - 3, Iso18013BleConstants.maxATTPayload)
        let maxDataBytes = maxFrameBytes - 1
        var frames: [Data] = []
        frames.reserveCapacity((payload.count + maxDataBytes - 1) / maxDataBytes)

        var index = payload.startIndex
        while index < payload.endIndex {
            let remaining = payload.distance(from: index, to: payload.endIndex)
            let length = min(maxDataBytes, remaining)
            let nextIndex = payload.index(index, offsetBy: length)
            let isLast = nextIndex >= payload.endIndex
            var frame = Data(capacity: 1 + length)
            frame.append(isLast ? Iso18013BleConstants.chunkLast : Iso18013BleConstants.chunkMore)
            frame.append(payload[index..<nextIndex])
            frames.append(frame)
            index = nextIndex
        }
        return frames
    }

    /// Derives the 16-byte ISO/IEC 18013-5 §8.3.3.1.1.3 BLE `Ident` value using HKDF-SHA256.
    public static func deriveBleIdent(eDeviceKeyBytes: Data) throws -> Data {
        guard !eDeviceKeyBytes.isEmpty else { throw Iso18013ProximityError.emptyPayload }
        let zeroSalt = Data(repeating: 0, count: 32)
        var prk = try WalletCrypto.hmacSHA256(key: zeroSalt, data: eDeviceKeyBytes)
        defer { prk.resetBytes(in: prk.indices) }
        var expandInput = bleIdentInfo
        expandInput.append(0x01)
        var okm = try WalletCrypto.hmacSHA256(key: prk, data: expandInput)
        defer { okm.resetBytes(in: okm.indices) }
        return Data(okm.prefix(Iso18013BleConstants.identLength))
    }

    public struct Reassembler: Sendable {
        private let maxBytes: Int
        private var buffer = Data()

        public init(maxBytes: Int = Iso18013BleConstants.maxMessageBytes) {
            self.maxBytes = max(1, min(maxBytes, Iso18013BleConstants.maxMessageBytes))
        }

        public mutating func append(_ frame: Data) throws -> Data? {
            guard frame.count >= 2 else {
                reset()
                throw Iso18013ProximityError.malformedFrame
            }
            let marker = frame[frame.startIndex]
            guard marker == Iso18013BleConstants.chunkMore || marker == Iso18013BleConstants.chunkLast else {
                reset()
                throw Iso18013ProximityError.invalidFrameMarker(marker)
            }
            let dataStart = frame.index(after: frame.startIndex)
            let dataCount = frame.count - 1
            guard buffer.count + dataCount <= maxBytes else {
                reset()
                throw Iso18013ProximityError.payloadTooLarge(maxBytes: maxBytes)
            }
            buffer.append(frame[dataStart...])
            if marker == Iso18013BleConstants.chunkLast {
                let complete = buffer
                reset()
                return complete
            }
            return nil
        }

        public mutating func reset() {
            buffer.removeAll(keepingCapacity: false)
        }
    }
}

/// Pure-Swift NFC Forum Connection Handover v1.5 Handover Select (`Hs`) encoder and decoder.
public struct Iso18013NdefHandover: Sendable {
    private static let handoverVersion15: UInt8 = 0x15
    private static let carrierPowerActive: UInt8 = 0x01
    private static let typeHandoverSelect = Data("Hs".utf8)
    private static let typeAlternativeCarrier = Data("ac".utf8)
    private static let typeBleOob = Data("application/vnd.bluetooth.le.oob".utf8)
    private static let typeDeviceEngagement = Data("iso.org:18013:deviceengagement".utf8)
    private static let bleCarrierID = Data("0".utf8)
    private static let mdocRecordID = Data("mdoc".utf8)

    public struct HandoverSelectPayload: Sendable, Equatable {
        public let bleServiceUUID: UUID
        public let deviceEngagementCBOR: Data

        public init(bleServiceUUID: UUID, deviceEngagementCBOR: Data) {
            self.bleServiceUUID = bleServiceUUID
            self.deviceEngagementCBOR = deviceEngagementCBOR
        }
    }

    public static func encodeHandoverSelect(bleServiceUUID: UUID, deviceEngagementCBOR: Data) throws -> Data {
        guard !deviceEngagementCBOR.isEmpty else {
            throw Iso18013ProximityError.emptyPayload
        }

        var acPayload = Data()
        acPayload.append(carrierPowerActive)
        acPayload.append(UInt8(bleCarrierID.count))
        acPayload.append(bleCarrierID)
        acPayload.append(1) // 1 auxiliary data reference ("mdoc")
        acPayload.append(UInt8(mdocRecordID.count))
        acPayload.append(mdocRecordID)
        let acRecord = encodeRecord(
            messageBegin: true,
            messageEnd: true,
            tnf: 0x01,
            type: typeAlternativeCarrier,
            id: Data(),
            payload: acPayload
        )

        var hsPayload = Data([handoverVersion15])
        hsPayload.append(acRecord)
        let hsRecord = encodeRecord(
            messageBegin: true,
            messageEnd: false,
            tnf: 0x01,
            type: typeHandoverSelect,
            id: Data(),
            payload: hsPayload
        )

        let uuidBigEndian = withUnsafeBytes(of: bleServiceUUID.uuid) { Data($0) }
        let uuidLittleEndian = Data(uuidBigEndian.reversed())
        var bleOobPayload = Data([0x02, 0x1C, 0x00, 0x11, 0x07])
        bleOobPayload.append(uuidLittleEndian)
        let bleRecord = encodeRecord(
            messageBegin: false,
            messageEnd: false,
            tnf: 0x02,
            type: typeBleOob,
            id: bleCarrierID,
            payload: bleOobPayload
        )

        let engagementRecord = encodeRecord(
            messageBegin: false,
            messageEnd: true,
            tnf: 0x04,
            type: typeDeviceEngagement,
            id: mdocRecordID,
            payload: deviceEngagementCBOR
        )

        var message = Data()
        message.append(hsRecord)
        message.append(bleRecord)
        message.append(engagementRecord)
        return message
    }

    public static func decodeHandoverSelect(_ ndefMessage: Data) throws -> HandoverSelectPayload {
        let records = try parseRecords(ndefMessage)
        guard let first = records.first, first.tnf == 0x01, first.type == typeHandoverSelect else {
            throw Iso18013ProximityError.malformedNdef("Missing Handover Select (Hs) record")
        }
        guard !first.payload.isEmpty else {
            throw Iso18013ProximityError.malformedNdef("Empty Handover Select payload")
        }
        guard let bleRecord = records.first(where: { $0.tnf == 0x02 && $0.type == typeBleOob }) else {
            throw Iso18013ProximityError.malformedNdef("Missing BLE OOB carrier record")
        }
        let serviceUUID = try extractBleServiceUUID(from: bleRecord.payload)

        guard let engagementRecord = records.first(where: { $0.tnf == 0x04 && $0.type == typeDeviceEngagement }),
              !engagementRecord.payload.isEmpty else {
            throw Iso18013ProximityError.malformedNdef("Missing ISO 18013-5 DeviceEngagement record")
        }

        return HandoverSelectPayload(
            bleServiceUUID: serviceUUID,
            deviceEngagementCBOR: engagementRecord.payload
        )
    }

    private struct RawNdefRecord {
        let tnf: UInt8
        let type: Data
        let id: Data
        let payload: Data
    }

    private static func encodeRecord(
        messageBegin: Bool,
        messageEnd: Bool,
        tnf: UInt8,
        type: Data,
        id: Data,
        payload: Data
    ) -> Data {
        let shortRecord = payload.count <= 0xFF
        let hasID = !id.isEmpty
        var header = tnf & 0x07
        if messageBegin { header |= 0x80 }
        if messageEnd { header |= 0x40 }
        if shortRecord { header |= 0x10 }
        if hasID { header |= 0x08 }

        var out = Data()
        out.append(header)
        out.append(UInt8(type.count))
        if shortRecord {
            out.append(UInt8(payload.count))
        } else {
            let count = UInt32(payload.count)
            out.append(UInt8((count >> 24) & 0xFF))
            out.append(UInt8((count >> 16) & 0xFF))
            out.append(UInt8((count >> 8) & 0xFF))
            out.append(UInt8(count & 0xFF))
        }
        if hasID {
            out.append(UInt8(id.count))
        }
        out.append(type)
        if hasID {
            out.append(id)
        }
        out.append(payload)
        return out
    }

    private static func parseRecords(_ data: Data) throws -> [RawNdefRecord] {
        var records: [RawNdefRecord] = []
        let bytes = Array(data)
        var offset = 0
        var sawEnd = false

        while offset < bytes.count {
            let header = bytes[offset]
            offset += 1
            let tnf = header & 0x07
            let shortRecord = (header & 0x10) != 0
            let hasID = (header & 0x08) != 0
            let messageEnd = (header & 0x40) != 0

            guard offset < bytes.count else {
                throw Iso18013ProximityError.malformedNdef("Truncated NDEF type length")
            }
            let typeLength = Int(bytes[offset])
            offset += 1

            let payloadLength64: Int64
            if shortRecord {
                guard offset < bytes.count else {
                    throw Iso18013ProximityError.malformedNdef("Truncated NDEF short payload length")
                }
                payloadLength64 = Int64(bytes[offset])
                offset += 1
            } else {
                guard offset + 4 <= bytes.count else {
                    throw Iso18013ProximityError.malformedNdef("Truncated NDEF payload length")
                }
                payloadLength64 = (Int64(bytes[offset]) << 24)
                    | (Int64(bytes[offset + 1]) << 16)
                    | (Int64(bytes[offset + 2]) << 8)
                    | Int64(bytes[offset + 3])
                offset += 4
            }
            guard payloadLength64 >= 0, payloadLength64 <= 32_765 else {
                throw Iso18013ProximityError.malformedNdef("NDEF payload length out of bounds")
            }
            let payloadLength = Int(payloadLength64)

            let idLength: Int
            if hasID {
                guard offset < bytes.count else {
                    throw Iso18013ProximityError.malformedNdef("Truncated NDEF ID length")
                }
                idLength = Int(bytes[offset])
                offset += 1
            } else {
                idLength = 0
            }

            let totalNeed64 = Int64(offset) + Int64(typeLength) + Int64(idLength) + payloadLength64
            guard totalNeed64 <= Int64(bytes.count) else {
                throw Iso18013ProximityError.malformedNdef("Truncated NDEF record body")
            }
            let type = Data(bytes[offset..<(offset + typeLength)])
            offset += typeLength
            let id = Data(bytes[offset..<(offset + idLength)])
            offset += idLength
            let payload = Data(bytes[offset..<(offset + payloadLength)])
            offset += payloadLength

            records.append(RawNdefRecord(tnf: tnf, type: type, id: id, payload: payload))
            if messageEnd {
                sawEnd = true
                break
            }
        }

        guard sawEnd else {
            throw Iso18013ProximityError.malformedNdef("NDEF message missing ME flag")
        }
        return records
    }

    private static func extractBleServiceUUID(from bleOobPayload: Data) throws -> UUID {
        let bytes = Array(bleOobPayload)
        var offset = 0
        while offset < bytes.count {
            let length = Int(bytes[offset])
            offset += 1
            if length == 0 { break }
            guard offset + length <= bytes.count else {
                throw Iso18013ProximityError.malformedNdef("Truncated BLE OOB AD structure")
            }
            let adType = bytes[offset]
            if (adType == 0x06 || adType == 0x07), length >= 17 {
                let raw = Array(bytes[(offset + 1)..<(offset + 17)].reversed())
                let tuple: uuid_t = (
                    raw[0], raw[1], raw[2], raw[3],
                    raw[4], raw[5], raw[6], raw[7],
                    raw[8], raw[9], raw[10], raw[11],
                    raw[12], raw[13], raw[14], raw[15]
                )
                return UUID(uuid: tuple)
            }
            offset += length
        }
        throw Iso18013ProximityError.malformedNdef("BLE OOB carrier missing 128-bit Service UUID")
    }
}

/// Single-use unlinkable PID credential instance bound to an isolated Secure Enclave key alias.
public struct SingleUsePidInstance: Sendable, Equatable, Codable {
    public let instanceID: String
    public let keyAlias: String
    public let statusIndex: Int
    public let statusURI: String?
    public let encodedCredential: Data
    public let validUntil: Date

    public init(
        instanceID: String,
        keyAlias: String,
        statusIndex: Int,
        encodedCredential: Data,
        validUntil: Date = .distantFuture,
        statusURI: String? = nil
    ) {
        self.instanceID = instanceID
        self.keyAlias = keyAlias
        self.statusIndex = statusIndex
        self.statusURI = statusURI
        self.encodedCredential = encodedCredential
        self.validUntil = validUntil
    }

    public func isExpired(at now: Date) -> Bool {
        validUntil <= now
    }
}

/// Verified activation and companion credential committed in the same encrypted snapshot as its mdoc.
public struct PIDPairBinding: Sendable, Equatable, Codable {
    public let issuanceID: String
    public let issuer: String
    public let activatedAt: Date
    public let receiptDigest: String
    public let orderedPairDigest: String
    public let mdocID: String
    public let mdocAlias: String
    public let mdocDigest: String
    public let sdJwt: String
    public let sdJwtAlias: String

    fileprivate func covers(_ mdoc: SingleUsePidInstance) -> Bool {
        mdocID == mdoc.instanceID && mdocAlias == mdoc.keyAlias &&
            (try? WalletEncoding.sha256Hex(mdoc.encodedCredential)) == mdocDigest
    }
}

/// Serializable snapshot of unconsumed PID instances plus durable burn-list across restarts.
public struct PidBatchPoolSnapshot: Sendable, Equatable, Codable {
    public let available: [SingleUsePidInstance]
    public let consumedInstanceIDs: Set<String>
    public let consumedKeyAliases: Set<String>
    public let activatedPairs: [PIDPairBinding]?
    public let pendingKeyDeletions: Set<String>?
    public let poaEpochID: String?
    public let poaDrainingAliases: Set<String>?
    public let poaRetirementRecoveryBlocked: Bool?
    public let poaCutoverAtEpochMillis: Int64?
    public let poaRetiredEpochID: String?

    public init(
        available: [SingleUsePidInstance],
        consumedInstanceIDs: Set<String>,
        consumedKeyAliases: Set<String>,
        activatedPairs: [PIDPairBinding]? = nil,
        pendingKeyDeletions: Set<String>? = nil,
        poaEpochID: String? = nil,
        poaDrainingAliases: Set<String>? = nil,
        poaRetirementRecoveryBlocked: Bool? = nil,
        poaCutoverAtEpochMillis: Int64? = nil,
        poaRetiredEpochID: String? = nil
    ) {
        self.available = available
        self.consumedInstanceIDs = consumedInstanceIDs
        self.consumedKeyAliases = consumedKeyAliases
        self.activatedPairs = activatedPairs
        self.pendingKeyDeletions = pendingKeyDeletions
        self.poaEpochID = poaEpochID
        self.poaDrainingAliases = poaDrainingAliases
        self.poaRetirementRecoveryBlocked = poaRetirementRecoveryBlocked
        self.poaCutoverAtEpochMillis = poaCutoverAtEpochMillis
        self.poaRetiredEpochID = poaRetiredEpochID
    }
}

/// Persistence contract for durable PID pool + burn-list storage across app restarts.
public protocol PidBatchPoolPersistence: Sendable {
    func load() throws -> PidBatchPoolSnapshot?
    func save(_ snapshot: PidBatchPoolSnapshot) throws
}

public enum PidBatchPoolError: Error, Sendable, Equatable {
    case emptyBatch
    case invalidInstance(String)
    case duplicateOrBurnedInstance(String)
    case duplicateOrBurnedKeyAlias(String)
    case exhausted
}

/// Active single-use PID presentation lease whose Secure Enclave key alias stays usable for
/// signing until `finish()` (or `deinit`) wipes credential bytes and destroys the key alias.
public final class ConsumedSingleUsePid: @unchecked Sendable {
    private let lock = NSLock()
    private var storedInstance: SingleUsePidInstance
    private let onDestroyKeyAlias: (@Sendable (String) -> Void)?
    private var finished = false

    init(instance: SingleUsePidInstance, onDestroyKeyAlias: (@Sendable (String) -> Void)?) {
        self.storedInstance = instance
        self.onDestroyKeyAlias = onDestroyKeyAlias
    }

    public var instance: SingleUsePidInstance {
        lock.withLock { storedInstance }
    }

    public var instanceID: String { storedInstance.instanceID }
    public var keyAlias: String { storedInstance.keyAlias }
    public var statusIndex: Int { storedInstance.statusIndex }
    public var encodedCredential: Data { lock.withLock { storedInstance.encodedCredential } }
    public var validUntil: Date { storedInstance.validUntil }

    public func finish() {
        let aliasToDestroy: String? = lock.withLock {
            guard !finished else { return nil }
            finished = true
            var bytes = storedInstance.encodedCredential
            if !bytes.isEmpty {
                bytes.resetBytes(in: bytes.indices)
            }
            storedInstance = SingleUsePidInstance(
                instanceID: storedInstance.instanceID,
                keyAlias: storedInstance.keyAlias,
                statusIndex: storedInstance.statusIndex,
                encodedCredential: Data(),
                validUntil: storedInstance.validUntil
            )
            return storedInstance.keyAlias
        }
        if let aliasToDestroy {
            onDestroyKeyAlias?(aliasToDestroy)
        }
    }

    deinit {
        finish()
    }
}

/// Thread-safe single-use PID batch pool enforcing zero credential/key reuse, expiry filtering,
/// durable burn-list persistence, key-alias destruction, and credential zeroization.
public final class PidBatchPool: @unchecked Sendable {
    public static let defaultLowWaterMark = 3

    private struct StoredInstance {
        let instanceID: String
        let keyAlias: String
        let statusIndex: Int
        let statusURI: String?
        var encodedCredential: Data
        let validUntil: Date

        func detachedCopy() -> SingleUsePidInstance {
            let copiedBytes = encodedCredential.withUnsafeBytes { Data($0) }
            return SingleUsePidInstance(
                instanceID: instanceID,
                keyAlias: keyAlias,
                statusIndex: statusIndex,
                encodedCredential: copiedBytes,
                validUntil: validUntil, statusURI: statusURI
            )
        }

        mutating func wipe() {
            if !encodedCredential.isEmpty {
                encodedCredential.resetBytes(in: encodedCredential.indices)
            }
        }
    }

    private let lock = NSLock()
    private let lowWaterMark: Int
    private let requiresPairActivation: Bool
    private var activatedPairs: [PIDPairBinding] = []
    private var pendingKeyDeletions: Set<String> = []
    private var poaEpochID: String?
    private var poaDrainingAliases: Set<String>?
    private var poaCutoverAtEpochMillis: Int64?
    private var poaRetiredEpochID: String?
    private let persistence: (any PidBatchPoolPersistence)?
    private let onDestroyKeyAlias: (@Sendable (String) throws -> Void)?
    private var available: [StoredInstance] = []
    private var queuedInstanceIDs: Set<String> = []
    private var queuedKeyAliases: Set<String> = []
    private var consumedInstanceIDs: Set<String> = []
    private var consumedKeyAliases: Set<String> = []

    public init(
        lowWaterMark: Int = PidBatchPool.defaultLowWaterMark,
        onDestroyKeyAlias: (@Sendable (String) -> Void)? = nil
    ) {
        self.lowWaterMark = max(0, lowWaterMark)
        self.requiresPairActivation = false
        self.persistence = nil
        self.onDestroyKeyAlias = onDestroyKeyAlias
    }

    public init(
        lowWaterMark: Int = PidBatchPool.defaultLowWaterMark,
        persistence: any PidBatchPoolPersistence,
        requiresPairActivation: Bool = true,
        onDestroyKeyAlias: (@Sendable (String) throws -> Void)? = nil
    ) throws {
        self.lowWaterMark = max(0, lowWaterMark)
        self.requiresPairActivation = requiresPairActivation
        self.persistence = persistence
        self.onDestroyKeyAlias = onDestroyKeyAlias
        if let restored = try persistence.load() {
            lock.withLock {
                consumedInstanceIDs.formUnion(restored.consumedInstanceIDs)
                consumedKeyAliases.formUnion(restored.consumedKeyAliases)
                activatedPairs = restored.activatedPairs ?? []
                pendingKeyDeletions = restored.pendingKeyDeletions ?? []
                poaEpochID = restored.poaEpochID
                poaDrainingAliases = restored.poaDrainingAliases
                poaRetirementRecoveryBlocked = restored.poaRetirementRecoveryBlocked ?? false
                poaCutoverAtEpochMillis = restored.poaCutoverAtEpochMillis
                poaRetiredEpochID = restored.poaRetiredEpochID
                for item in restored.available {
                    if isAdmitted(item),
                       !consumedInstanceIDs.contains(item.instanceID),
                       !consumedKeyAliases.contains(item.keyAlias),
                       !queuedInstanceIDs.contains(item.instanceID),
                       !queuedKeyAliases.contains(item.keyAlias) {
                        queuedInstanceIDs.insert(item.instanceID)
                        queuedKeyAliases.insert(item.keyAlias)
                        let copied = item.encodedCredential.withUnsafeBytes { Data($0) }
                        available.append(StoredInstance(
                            instanceID: item.instanceID,
                            keyAlias: item.keyAlias,
                            statusIndex: item.statusIndex, statusURI: item.statusURI,
                            encodedCredential: copied,
                            validUntil: item.validUntil
                        ))
                    }
                }
            }
        }
        try retryPendingKeyDeletions()
    }

    func retryPendingKeyDeletions() throws {
        try lock.withLock { try deletePendingKeysLocked() }
    }

    private func deletePendingKeysLocked() throws {
        guard let onDestroyKeyAlias, !pendingKeyDeletions.isEmpty else { return }
        for alias in pendingKeyDeletions { try onDestroyKeyAlias(alias) }
        try persistSnapshotLocked(availableItems: available, consumedIDs: consumedInstanceIDs,
                                  consumedAliases: consumedKeyAliases, keyDeletions: [])
        pendingKeyDeletions = []
    }

    private var poaRetirementRecoveryBlocked: Bool = false

    public var isPoaRetirementRecoveryBlocked: Bool {
        lock.withLock { poaRetirementRecoveryBlocked }
    }

    public func poaCutoverAt(epochID: String) -> Date? {
        lock.withLock {
            guard poaEpochID == epochID, let millis = poaCutoverAtEpochMillis else { return nil }
            return Date(timeIntervalSince1970: Double(millis) / 1_000.0)
        }
    }

    public func isPoaRetirementFinished(epochID: String) -> Bool {
        lock.withLock {
            poaEpochID == epochID && poaRetiredEpochID == epochID && poaDrainingAliases == nil
        }
    }

    func markPoaRetirementRecoveryBlocked(_ blocked: Bool) throws {
        try lock.withLock {
            guard poaRetirementRecoveryBlocked != blocked else { return }
            try persistSnapshotLocked(
                availableItems: available,
                consumedIDs: consumedInstanceIDs,
                consumedAliases: consumedKeyAliases,
                retirementBlocked: blocked
            )
            poaRetirementRecoveryBlocked = blocked
        }
    }

    func finishPoaRetirement(epochID: String) throws {
        try lock.withLock {
            guard poaEpochID == epochID else { throw WalletIssue.invalidTransition }
            if poaRetiredEpochID == epochID && poaDrainingAliases == nil && !poaRetirementRecoveryBlocked {
                try deletePendingKeysLocked()
                return
            }
            let deletions = pendingKeyDeletions.union(poaDrainingAliases ?? [])
            try persistSnapshotLocked(
                availableItems: available,
                consumedIDs: consumedInstanceIDs,
                consumedAliases: consumedKeyAliases,
                keyDeletions: deletions,
                ageEpoch: poaEpochID,
                drainingAliases: .some(nil),
                retirementBlocked: false,
                cutoverAtMillis: .some(nil),
                retiredEpochID: .some(epochID)
            )
            poaRetirementRecoveryBlocked = false
            poaDrainingAliases = nil
            poaCutoverAtEpochMillis = nil
            poaRetiredEpochID = epochID
            pendingKeyDeletions = deletions
            try deletePendingKeysLocked()
        }
    }

    private func canPresent(_ item: StoredInstance) -> Bool {
        if (try? MdocDeviceResponseBuilder.issuerSignedDocType(item.encodedCredential)) != MdocIssuerSignedVerifier.ageDocType {
            return true
        }
        if poaRetirementRecoveryBlocked { return false }
        return poaDrainingAliases?.contains(item.keyAlias) != true
    }

    private func isAdmitted(_ item: SingleUsePidInstance) -> Bool {
        !requiresPairActivation ||
            (try? MdocDeviceResponseBuilder.issuerSignedDocType(item.encodedCredential)) == MdocIssuerSignedVerifier.ageDocType ||
            activatedPairs.contains { $0.covers(item) }
    }

    private func isAdmitted(_ item: StoredInstance) -> Bool {
        isAdmitted(item.detachedCopy())
    }

    /// Count of queued unused instances that are unexpired (`validUntil > now`) at `now`.
    public func availableCount(at now: Date) -> Int {
        lock.withLock { available.filter { $0.validUntil > now }.count }
    }

    func pidProjection(at now: Date) -> (count: Int, latestExpiry: Date?) {
        lock.withLock {
            let entries = available.filter {
                $0.validUntil > now &&
                    (try? MdocDeviceResponseBuilder.issuerSignedDocType($0.encodedCredential)) == MdocIssuerSignedVerifier.pidDocType
            }
            return (entries.count, entries.map(\.validUntil).max())
        }
    }

    public var remainingCount: Int {
        availableCount(at: Date())
    }

    /// Latest `validUntil` among queued instances, or `nil` when the pool is empty.
    public var latestValidUntil: Date? {
        lock.withLock { available.map(\.validUntil).max() }
    }

    public var consumedCount: Int {
        lock.withLock { consumedInstanceIDs.count }
    }

    /// `true` when the number of queued unexpired instances at `now` is at or below `lowWaterMark`.
    public func needsReplenishment(at now: Date) -> Bool {
        lock.withLock { available.filter { $0.validUntil > now }.count <= lowWaterMark }
    }

    public var needsReplenishment: Bool {
        needsReplenishment(at: Date())
    }

    /// `true` when at least one queued instance is still valid at `now`. Callers MUST check this
    /// before consuming so that an empty or fully expired pool fails closed with status 20.
    public func hasAvailable(at now: Date) -> Bool {
        lock.withLock { available.contains { $0.validUntil > now } }
    }

    /// Non-consuming look at the instance `withNextForPresentation(now:matching:)` would select, used
    /// to refuse an unsatisfiable request before consent. The detached copy is wiped afterwards.
    public func peekNextAvailable<T>(
        at now: Date, matching: ((Data) -> Bool)? = nil, _ body: (SingleUsePidInstance) throws -> T
    ) throws -> T? {
        guard let stored = lock.withLock({
            available.first { canPresent($0) && isAdmitted($0) && $0.validUntil > now && (matching?($0.encodedCredential) ?? true) }
        }) else { return nil }
        var copy = stored.encodedCredential.withUnsafeBytes { Data($0) }
        defer { copy.resetBytes(in: copy.indices) }
        return try body(SingleUsePidInstance(
            instanceID: stored.instanceID, keyAlias: stored.keyAlias, statusIndex: stored.statusIndex,
            encodedCredential: copy, validUntil: stored.validUntil, statusURI: stored.statusURI))
    }

    public func snapshot() -> PidBatchPoolSnapshot {
        lock.withLock { snapshotLocked() }
    }

    @discardableResult
    public func addBatch(_ instances: [SingleUsePidInstance]) throws -> Int {
        try addBatch(instances, verifiedPair: nil)
    }

    var latestActivatedPair: PIDPairBinding? { lock.withLock { activatedPairs.last } }

    func hasActivatedPair(_ issuanceID: String) -> Bool {
        lock.withLock { activatedPairs.contains { $0.issuanceID == issuanceID } }
    }

    func addBatch(_ instances: [SingleUsePidInstance], verifiedPair: PIDPairBinding?, supersedePID: Bool = false,
                  agePack: Bool = false, epochID: String? = nil, retirePoaBatch: Bool = false,
                  cutoverAt: Date? = nil) throws -> Int {
        try lock.withLock {
            try deletePendingKeysLocked()
            let ageDocType = MdocIssuerSignedVerifier.ageDocType
            func isAge(_ data: Data) -> Bool { (try? MdocDeviceResponseBuilder.issuerSignedDocType(data)) == ageDocType }
            if agePack {
                guard verifiedPair == nil, !supersedePID, instances.allSatisfy({ isAge($0.encodedCredential) })
                else { throw PidBatchPoolError.invalidInstance(instances.first?.instanceID ?? "") }
                if let epochID, epochID == poaEpochID { return instances.count }
                guard !poaRetirementRecoveryBlocked, poaDrainingAliases == nil, (!retirePoaBatch || epochID != nil)
                else { throw PidBatchPoolError.invalidInstance(instances.first?.instanceID ?? "") }
            }
            let predecessorPairs = supersedePID ? activatedPairs : []
            var nextPairs = supersedePID ? [] : activatedPairs
            if let verifiedPair {
                guard instances.count == 1, verifiedPair.covers(instances[0]) else {
                    throw PidBatchPoolError.invalidInstance(verifiedPair.mdocID)
                }
                if let existing = activatedPairs.first(where: { $0.issuanceID == verifiedPair.issuanceID }) {
                    guard existing == verifiedPair else { throw PidBatchPoolError.invalidInstance(verifiedPair.mdocID) }
                    return 1
                }
                nextPairs.append(verifiedPair)
            } else if !instances.allSatisfy(isAdmitted) {
                throw PidBatchPoolError.invalidInstance(instances.first?.instanceID ?? "")
            }
            guard !instances.isEmpty else { throw PidBatchPoolError.emptyBatch }
            let supersedeExistingPoa = supersedePID || (agePack && !retirePoaBatch)
            let supersededPoa = supersedeExistingPoa ? available.filter { isAge($0.encodedCredential) } : []
            let draining = retirePoaBatch ? available.filter { isAge($0.encodedCredential) } : []
            let drainedAliases = draining.map(\.keyAlias)
            let nextDraining: Set<String>? = retirePoaBatch ? Set(drainedAliases) : (supersedePID ? nil : poaDrainingAliases)
            let nextPoaEpoch: String? = agePack ? epochID : (supersedePID ? nil : poaEpochID)
            let nextRetirementBlocked: Bool = (supersedePID || (agePack && !retirePoaBatch)) ? false : poaRetirementRecoveryBlocked
            let nextCutoverAtMillis: Int64?
            if agePack && retirePoaBatch {
                nextCutoverAtMillis = Int64(((cutoverAt ?? Date()).timeIntervalSince1970 * 1_000.0).rounded())
            } else if supersedePID || (agePack && !retirePoaBatch) {
                nextCutoverAtMillis = nil
            } else {
                nextCutoverAtMillis = poaCutoverAtEpochMillis
            }
            let nextRetiredEpochID: String? = (supersedePID || agePack) ? nil : poaRetiredEpochID
            let retired = available.filter { item in predecessorPairs.contains { $0.covers(item.detachedCopy()) } } + draining + supersededPoa
            let retiredIDs = Set(retired.map(\.instanceID))
            let remaining = available.filter { !retiredIDs.contains($0.instanceID) }
            let aliases = predecessorPairs.flatMap { [$0.mdocAlias, $0.sdJwtAlias] }
                + supersededPoa.map(\.keyAlias)
                + (supersedePID ? Array(poaDrainingAliases ?? []) : [])
            let nextConsumedIDs = consumedInstanceIDs.union(retiredIDs)
            let nextConsumedAliases = consumedKeyAliases.union(aliases).union(drainedAliases)
            var seenIDs: Set<String> = []
            var seenAliases: Set<String> = []
            for item in instances {
                guard !item.instanceID.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                      !item.keyAlias.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                      item.statusIndex >= 0,
                      !item.encodedCredential.isEmpty else {
                    throw PidBatchPoolError.invalidInstance(item.instanceID)
                }
                guard seenIDs.insert(item.instanceID).inserted,
                      !queuedInstanceIDs.contains(item.instanceID),
                      !consumedInstanceIDs.contains(item.instanceID) else {
                    throw PidBatchPoolError.duplicateOrBurnedInstance(item.instanceID)
                }
                guard seenAliases.insert(item.keyAlias).inserted,
                      !queuedKeyAliases.contains(item.keyAlias),
                      !consumedKeyAliases.contains(item.keyAlias) else {
                    throw PidBatchPoolError.duplicateOrBurnedKeyAlias(item.keyAlias)
                }
            }
            var candidateCopies: [StoredInstance] = instances.map { item in
                let copied = item.encodedCredential.withUnsafeBytes { Data($0) }
                return StoredInstance(
                    instanceID: item.instanceID,
                    keyAlias: item.keyAlias,
                    statusIndex: item.statusIndex, statusURI: item.statusURI,
                    encodedCredential: copied,
                    validUntil: item.validUntil
                )
            }
            do {
                try persistSnapshotLocked(
                    availableItems: remaining + candidateCopies,
                    consumedIDs: nextConsumedIDs,
                    consumedAliases: nextConsumedAliases,
                    pairs: nextPairs, keyDeletions: pendingKeyDeletions.union(aliases),
                    ageEpoch: nextPoaEpoch, drainingAliases: .some(nextDraining),
                    retirementBlocked: nextRetirementBlocked,
                    cutoverAtMillis: .some(nextCutoverAtMillis),
                    retiredEpochID: .some(nextRetiredEpochID)
                )
            } catch {
                for index in candidateCopies.indices {
                    candidateCopies[index].wipe()
                }
                throw error
            }
            for index in available.indices where retiredIDs.contains(available[index].instanceID) {
                queuedInstanceIDs.remove(available[index].instanceID)
                queuedKeyAliases.remove(available[index].keyAlias)
                available[index].wipe()
            }
            available = remaining
            consumedInstanceIDs = nextConsumedIDs
            consumedKeyAliases = nextConsumedAliases
            pendingKeyDeletions.formUnion(aliases)
            activatedPairs = nextPairs
            poaEpochID = nextPoaEpoch
            poaDrainingAliases = nextDraining
            poaRetirementRecoveryBlocked = nextRetirementBlocked
            poaCutoverAtEpochMillis = nextCutoverAtMillis
            poaRetiredEpochID = nextRetiredEpochID
            for copy in candidateCopies {
                available.append(copy)
                queuedInstanceIDs.insert(copy.instanceID)
                queuedKeyAliases.insert(copy.keyAlias)
            }
            try deletePendingKeysLocked()
            return instances.count
        }
    }

    func withAgePresentation<T>(at now: Date, matching: (Data) -> Bool,
                                _ body: (SingleUsePidInstance) throws -> T) throws -> T? {
        try lock.withLock {
            try deletePendingKeysLocked()
            guard let item = available.first(where: { canPresent($0) && $0.validUntil > now && matching($0.encodedCredential) })
            else { return nil }
            var copy = item.encodedCredential.withUnsafeBytes { Data($0) }
            defer { copy.resetBytes(in: copy.indices) }
            let response = try body(SingleUsePidInstance(instanceID: item.instanceID, keyAlias: item.keyAlias,
                statusIndex: item.statusIndex, encodedCredential: copy, validUntil: item.validUntil, statusURI: item.statusURI))
            try removeLocked(items: [item], pairs: [], clearPID: false)
            return response
        }
    }

    func removeCredentials(docType: String) throws {
        try lock.withLock {
            try deletePendingKeysLocked()
            let clearPID = docType == MdocIssuerSignedVerifier.pidDocType
            let items = available.filter { (try? MdocDeviceResponseBuilder.issuerSignedDocType($0.encodedCredential)) == docType }
            try removeLocked(items: items, pairs: clearPID ? activatedPairs : [], clearPID: clearPID,
                             clearPoa: docType == MdocIssuerSignedVerifier.ageDocType)
        }
    }

    private func removeLocked(items: [StoredInstance], pairs: [PIDPairBinding], clearPID: Bool, clearPoa: Bool = false) throws {
        let ids = Set(items.map(\.instanceID))
        let aliases = Set(items.map(\.keyAlias) + pairs.flatMap { [$0.mdocAlias, $0.sdJwtAlias] })
        let remaining = available.filter { !ids.contains($0.instanceID) }
        let deletions = pendingKeyDeletions.union(aliases).union(clearPoa ? (poaDrainingAliases ?? []) : [])
        try persistSnapshotLocked(availableItems: remaining, consumedIDs: consumedInstanceIDs.union(ids),
            consumedAliases: consumedKeyAliases.union(aliases), pairs: clearPID ? [] : activatedPairs, keyDeletions: deletions,
            ageEpoch: clearPoa ? nil : poaEpochID, drainingAliases: .some(clearPoa ? nil : poaDrainingAliases),
            retirementBlocked: clearPoa ? false : poaRetirementRecoveryBlocked,
            cutoverAtMillis: clearPoa ? .some(nil) : nil,
            retiredEpochID: clearPoa ? .some(nil) : nil)
        for index in available.indices where ids.contains(available[index].instanceID) { available[index].wipe() }
        available = remaining
        queuedInstanceIDs.subtract(ids)
        queuedKeyAliases.subtract(aliases)
        consumedInstanceIDs.formUnion(ids)
        consumedKeyAliases.formUnion(aliases)
        pendingKeyDeletions = deletions
        if clearPID { activatedPairs = [] }
        if clearPoa {
            poaEpochID = nil
            poaDrainingAliases = nil
            poaRetirementRecoveryBlocked = false
            poaCutoverAtEpochMillis = nil
            poaRetiredEpochID = nil
        }
        try deletePendingKeysLocked()
    }

    /// Atomically burns the next non-expired PID instance and persists the burn-list BEFORE
    /// invoking `body` (so hardware signing can use `instance.keyAlias`), then wipes credential
    /// bytes and destroys `instance.keyAlias` in `defer` immediately after `body` completes.
    public func withNextForPresentation<T>(
        now: Date = Date(),
        matching: ((Data) -> Bool)? = nil,
        _ body: (SingleUsePidInstance) throws -> T
    ) throws -> T {
        let lease = try consumeNextForPresentation(now: now, matching: matching)
        defer { lease.finish() }
        return try body(lease.instance)
    }

    /// Atomically burns the next non-expired single-use PID instance, immediately destroys skipped
    /// expired key aliases, and returns a `ConsumedSingleUsePid` lease whose `finish()` / `deinit`
    /// wipes bytes and destroys `selected.keyAlias` after signing. With `matching`, valid instances
    /// whose credential does not match (e.g. another docType) are skipped and stay queued.
    public func consumeNextForPresentation(
        now: Date = Date(), matching: ((Data) -> Bool)? = nil
    ) throws -> ConsumedSingleUsePid {
        var expiredAliases: [String] = []
        let selected: SingleUsePidInstance? = try lock.withLock {
            try deletePendingKeysLocked()
            var burned: [Int] = []
            var chosen: SingleUsePidInstance?
            var nextConsumedIDs = consumedInstanceIDs
            var nextConsumedAliases = consumedKeyAliases
            for (index, candidate) in available.enumerated() {
                if !canPresent(candidate) { continue }
                let expired = !isAdmitted(candidate) || candidate.validUntil <= now
                if !expired, let matching, !matching(candidate.encodedCredential) { continue }
                burned.append(index)
                nextConsumedIDs.insert(candidate.instanceID)
                nextConsumedAliases.insert(candidate.keyAlias)
                if expired {
                    expiredAliases.append(candidate.keyAlias)
                } else {
                    chosen = candidate.detachedCopy()
                    break
                }
            }
            if !burned.isEmpty {
                let burnedSet = Set(burned)
                let remainingAfter = available.enumerated().filter { !burnedSet.contains($0.offset) }.map(\.element)
                try persistSnapshotLocked(
                    availableItems: remainingAfter,
                    consumedIDs: nextConsumedIDs,
                    consumedAliases: nextConsumedAliases
                )
                for index in burned.reversed() {
                    var removed = available.remove(at: index)
                    queuedInstanceIDs.remove(removed.instanceID)
                    queuedKeyAliases.remove(removed.keyAlias)
                    consumedInstanceIDs.insert(removed.instanceID)
                    consumedKeyAliases.insert(removed.keyAlias)
                    removed.wipe()
                }
            }
            return chosen
        }
        for alias in expiredAliases {
            try onDestroyKeyAlias?(alias)
        }
        guard let selected else {
            throw PidBatchPoolError.exhausted
        }
        let destroy = onDestroyKeyAlias
        return ConsumedSingleUsePid(instance: selected, onDestroyKeyAlias: { alias in try? destroy?(alias) })
    }

    public func isConsumed(_ instanceID: String) -> Bool {
        lock.withLock { consumedInstanceIDs.contains(instanceID) }
    }

    public func clear() {
        lock.withLock {
            try? persistSnapshotLocked(
                availableItems: [],
                consumedIDs: consumedInstanceIDs,
                consumedAliases: consumedKeyAliases
            )
            for index in available.indices {
                available[index].wipe()
            }
            available.removeAll(keepingCapacity: false)
            queuedInstanceIDs.removeAll(keepingCapacity: false)
            queuedKeyAliases.removeAll(keepingCapacity: false)
        }
    }

    private func snapshotLocked() -> PidBatchPoolSnapshot {
        PidBatchPoolSnapshot(
            available: available.map { $0.detachedCopy() },
            consumedInstanceIDs: consumedInstanceIDs,
            consumedKeyAliases: consumedKeyAliases, activatedPairs: activatedPairs, pendingKeyDeletions: pendingKeyDeletions,
            poaEpochID: poaEpochID, poaDrainingAliases: poaDrainingAliases,
            poaRetirementRecoveryBlocked: poaRetirementRecoveryBlocked,
            poaCutoverAtEpochMillis: poaCutoverAtEpochMillis,
            poaRetiredEpochID: poaRetiredEpochID
        )
    }

    private func persistSnapshotLocked(
        availableItems: [StoredInstance],
        consumedIDs: Set<String>,
        consumedAliases: Set<String>,
        pairs: [PIDPairBinding]? = nil,
        keyDeletions: Set<String>? = nil,
        ageEpoch: String? = nil,
        drainingAliases: Set<String>?? = nil,
        retirementBlocked: Bool? = nil,
        cutoverAtMillis: Int64?? = nil,
        retiredEpochID: String?? = nil
    ) throws {
        guard let persistence else { return }
        let snap = PidBatchPoolSnapshot(
            available: availableItems.map { $0.detachedCopy() },
            consumedInstanceIDs: consumedIDs,
            consumedKeyAliases: consumedAliases, activatedPairs: pairs ?? activatedPairs,
            pendingKeyDeletions: keyDeletions ?? pendingKeyDeletions,
            poaEpochID: drainingAliases == nil ? poaEpochID : ageEpoch,
            poaDrainingAliases: drainingAliases ?? poaDrainingAliases,
            poaRetirementRecoveryBlocked: retirementBlocked ?? poaRetirementRecoveryBlocked,
            poaCutoverAtEpochMillis: cutoverAtMillis ?? poaCutoverAtEpochMillis,
            poaRetiredEpochID: retiredEpochID ?? poaRetiredEpochID
        )
        try persistence.save(snap)
    }
}

/// Pure-Swift ISO/IEC 18013-5 BLE peripheral GATT session binding and write-validation state machine.
/// Enforces that `activeCentralID` is bound exclusively when a subscribed central writes 1-byte
/// `STATE_START` (`0x01`) while no session is active, and rejects `CLIENT2SERVER`, `STATE_END`,
/// and invalid `STATE` writes from non-active centrals without disrupting an active session.
public struct Iso18013BlePeripheralSessionState: Sendable {
    public enum WriteRejection: Equatable, Sendable {
        case writeNotPermitted
        case invalidAttributeValueLength
    }

    public enum Event: Equatable, Sendable {
        case sessionStarted(centralID: UUID)
        case messageReceived(Data)
        case sessionEnded
        case error(Iso18013ProximityError)
    }

    public enum WriteOutcome: Equatable, Sendable {
        case accepted([Event])
        case rejected(WriteRejection)
    }

    public struct WriteRequest: Equatable, Sendable {
        public let centralID: UUID
        public let characteristicUUID: String
        public let value: Data

        public init(centralID: UUID, characteristicUUID: String, value: Data) {
            self.centralID = centralID
            self.characteristicUUID = characteristicUUID
            self.value = value
        }
    }

    public private(set) var subscribedCentrals: Set<UUID> = []
    public private(set) var activeCentralID: UUID?
    private var reassembler: Iso18013BleFramer.Reassembler

    public init(maxMessageBytes: Int = Iso18013BleConstants.maxMessageBytes) {
        self.reassembler = Iso18013BleFramer.Reassembler(maxBytes: maxMessageBytes)
    }

    public mutating func didSubscribe(centralID: UUID, characteristicUUID: String) {
        if characteristicUUID.uppercased() == Iso18013BleConstants.server2ClientUUIDString {
            subscribedCentrals.insert(centralID)
        }
    }

    @discardableResult
    public mutating func didUnsubscribe(centralID: UUID, characteristicUUID: String) -> Bool {
        guard characteristicUUID.uppercased() == Iso18013BleConstants.server2ClientUUIDString else {
            return false
        }
        subscribedCentrals.remove(centralID)
        guard activeCentralID == centralID else {
            return false
        }
        activeCentralID = nil
        reassembler.reset()
        return true
    }

    public mutating func handleWrites(_ requests: [WriteRequest]) -> WriteOutcome {
        let stateUUID = Iso18013BleConstants.stateUUIDString
        let c2sUUID = Iso18013BleConstants.client2ServerUUIDString

        // Atomic validation pass before mutating state (matches CoreBluetooth didReceiveWrite contract).
        var simulatedActive = activeCentralID
        for request in requests {
            let uuid = request.characteristicUUID.uppercased()
            let value = request.value
            if uuid == stateUUID {
                if value.count == 1, value[value.startIndex] == Iso18013BleConstants.stateStart {
                    guard subscribedCentrals.contains(request.centralID), simulatedActive == nil else {
                        return .rejected(.writeNotPermitted)
                    }
                    simulatedActive = request.centralID
                } else if value.count == 1, value[value.startIndex] == Iso18013BleConstants.stateEnd {
                    guard simulatedActive == request.centralID else {
                        return .rejected(.writeNotPermitted)
                    }
                    simulatedActive = nil
                } else {
                    guard simulatedActive == request.centralID else {
                        return .rejected(.writeNotPermitted)
                    }
                    return .rejected(.invalidAttributeValueLength)
                }
            } else if uuid == c2sUUID {
                guard simulatedActive == request.centralID else {
                    return .rejected(.writeNotPermitted)
                }
                guard value.count >= 2 else {
                    return .rejected(.invalidAttributeValueLength)
                }
            } else {
                return .rejected(.writeNotPermitted)
            }
        }

        // Mutation pass: all requests in this batch are authorized and well-formed.
        var events: [Event] = []
        for request in requests {
            let uuid = request.characteristicUUID.uppercased()
            let value = request.value
            if uuid == stateUUID {
                let stateByte = value[value.startIndex]
                if stateByte == Iso18013BleConstants.stateStart {
                    activeCentralID = request.centralID
                    reassembler.reset()
                    events.append(.sessionStarted(centralID: request.centralID))
                } else if stateByte == Iso18013BleConstants.stateEnd {
                    activeCentralID = nil
                    reassembler.reset()
                    events.append(.sessionEnded)
                }
            } else if uuid == c2sUUID {
                do {
                    if let message = try reassembler.append(value) {
                        events.append(.messageReceived(message))
                    }
                } catch let error as Iso18013ProximityError {
                    events.append(.error(error))
                } catch {
                    events.append(.error(.malformedFrame))
                }
            }
        }
        return .accepted(events)
    }

    public mutating func reset() {
        subscribedCentrals.removeAll()
        activeCentralID = nil
        reassembler.reset()
    }
}

#if canImport(CoreBluetooth)
@preconcurrency import CoreBluetooth

/// iOS CoreBluetooth GATT Peripheral Server Mode controller for ISO/IEC 18013-5 presentation.
public final class Iso18013BlePeripheralController: NSObject, @unchecked Sendable, CBPeripheralManagerDelegate {
    private let serviceUUID: CBUUID
    private var identValue: Data
    private let queue: DispatchQueue
    private let onSessionStarted: @Sendable () -> Void
    private let onMessageReceived: @Sendable (Data) -> Void
    private let onSessionEnded: @Sendable () -> Void
    private let onError: @Sendable (Error) -> Void

    private var peripheralManager: CBPeripheralManager?
    private var stateCharacteristic: CBMutableCharacteristic?
    private var server2ClientCharacteristic: CBMutableCharacteristic?
    private var subscribedCentrals: Set<UUID> = []
    private var activeCentral: CBCentral?
    private var sessionState = Iso18013BlePeripheralSessionState()
    private var pendingChunks: [Data] = []
    private var stopped = false
    private var stopWhenFlushed = false

    public init(
        serviceUUID: UUID,
        identValue: Data,
        queue: DispatchQueue = DispatchQueue(label: "bg.openwallet.iso18013.ble"),
        onSessionStarted: @escaping @Sendable () -> Void,
        onMessageReceived: @escaping @Sendable (Data) -> Void,
        onSessionEnded: @escaping @Sendable () -> Void,
        onError: @escaping @Sendable (Error) -> Void
    ) throws {
        guard identValue.count == Iso18013BleConstants.identLength else {
            throw Iso18013ProximityError.invalidIdentLength(identValue.count)
        }
        self.serviceUUID = CBUUID(nsuuid: serviceUUID)
        self.identValue = identValue.withUnsafeBytes { Data($0) }
        self.queue = queue
        self.onSessionStarted = onSessionStarted
        self.onMessageReceived = onMessageReceived
        self.onSessionEnded = onSessionEnded
        self.onError = onError
        super.init()
    }

    public func start() {
        queue.async { [weak self] in
            guard let self, !self.stopped else { return }
            self.peripheralManager = CBPeripheralManager(delegate: self, queue: self.queue)
        }
    }

    public func sendMessage(_ payload: Data) {
        queue.async { [weak self] in
            guard let self, !self.stopped, let central = self.activeCentral else { return }
            let mtu = max(Iso18013BleConstants.minMTU, central.maximumUpdateValueLength + 3)
            do {
                let chunks = try Iso18013BleFramer.chunk(payload, mtu: mtu)
                self.pendingChunks.append(contentsOf: chunks)
                self.flushPendingChunks()
            } catch {
                self.onError(error)
            }
        }
    }

    public func stop() {
        queue.async { [weak self] in
            self?.stopNow()
        }
    }

    /// Stops once every queued outbound chunk (for example a `SessionData` termination) has been
    /// handed to CoreBluetooth, or after `timeout` seconds at the latest, so a final status message
    /// is not discarded by an immediate teardown.
    public func stopAfterFlush(timeout: TimeInterval = 2) {
        queue.async { [weak self] in
            guard let self, !self.stopped else { return }
            self.flushPendingChunks()
            guard !self.pendingChunks.isEmpty, self.activeCentral != nil else {
                self.stopNow()
                return
            }
            self.stopWhenFlushed = true
            self.queue.asyncAfter(deadline: .now() + max(0, timeout)) { [weak self] in
                self?.stopNow()
            }
        }
    }

    /// Must run on `queue`.
    private func stopNow() {
        guard !stopped else { return }
        stopped = true
        stopWhenFlushed = false
        if let manager = peripheralManager {
            if let stateChar = stateCharacteristic, let central = activeCentral {
                _ = manager.updateValue(Data([Iso18013BleConstants.stateEnd]), for: stateChar, onSubscribedCentrals: [central])
            }
            manager.stopAdvertising()
            manager.removeAllServices()
        }
        wipePendingChunks()
        sessionState.reset()
        subscribedCentrals.removeAll()
        activeCentral = nil
        stateCharacteristic = nil
        server2ClientCharacteristic = nil
        peripheralManager = nil
        if !identValue.isEmpty {
            identValue.resetBytes(in: identValue.indices)
        }
    }

    public func peripheralManagerDidUpdateState(_ peripheral: CBPeripheralManager) {
        guard !stopped else { return }
        switch peripheral.state {
        case .poweredOn:
            let stateChar = CBMutableCharacteristic(
                type: CBUUID(string: Iso18013BleConstants.stateUUIDString),
                properties: [.notify, .writeWithoutResponse],
                value: nil,
                permissions: [.writeable]
            )
            let c2sChar = CBMutableCharacteristic(
                type: CBUUID(string: Iso18013BleConstants.client2ServerUUIDString),
                properties: [.writeWithoutResponse],
                value: nil,
                permissions: [.writeable]
            )
            let s2cChar = CBMutableCharacteristic(
                type: CBUUID(string: Iso18013BleConstants.server2ClientUUIDString),
                properties: [.notify],
                value: nil,
                permissions: [.readable]
            )
            let identChar = CBMutableCharacteristic(
                type: CBUUID(string: Iso18013BleConstants.identUUIDString),
                properties: [.read],
                value: nil,
                permissions: [.readable]
            )
            let service = CBMutableService(type: serviceUUID, primary: true)
            service.characteristics = [stateChar, c2sChar, s2cChar, identChar]
            stateCharacteristic = stateChar
            server2ClientCharacteristic = s2cChar
            peripheral.add(service)
        case .poweredOff:
            onError(Iso18013ProximityError.bleUnavailable("poweredOff"))
        case .unauthorized:
            onError(Iso18013ProximityError.bleUnavailable("unauthorized"))
        case .unsupported:
            onError(Iso18013ProximityError.bleUnavailable("unsupported"))
        case .unknown, .resetting:
            break
        @unknown default:
            onError(Iso18013ProximityError.bleUnavailable("unknown"))
        }
    }

    public func peripheralManager(_ peripheral: CBPeripheralManager, didAdd service: CBService, error: Error?) {
        guard !stopped else { return }
        if let error {
            onError(error)
            return
        }
        peripheral.startAdvertising([CBAdvertisementDataServiceUUIDsKey: [serviceUUID]])
    }

    public func peripheralManager(
        _ peripheral: CBPeripheralManager,
        central: CBCentral,
        didSubscribeTo characteristic: CBCharacteristic
    ) {
        sessionState.didSubscribe(centralID: central.identifier, characteristicUUID: characteristic.uuid.uuidString)
        subscribedCentrals = sessionState.subscribedCentrals
    }

    public func peripheralManager(
        _ peripheral: CBPeripheralManager,
        central: CBCentral,
        didUnsubscribeFrom characteristic: CBCharacteristic
    ) {
        let endedActive = sessionState.didUnsubscribe(
            centralID: central.identifier,
            characteristicUUID: characteristic.uuid.uuidString
        )
        subscribedCentrals = sessionState.subscribedCentrals
        if endedActive {
            activeCentral = nil
            wipePendingChunks()
            onSessionEnded()
        }
    }

    public func peripheralManager(_ peripheral: CBPeripheralManager, didReceiveRead request: CBATTRequest) {
        guard !stopped else {
            peripheral.respond(to: request, withResult: .unlikelyError)
            return
        }
        if request.characteristic.uuid == CBUUID(string: Iso18013BleConstants.identUUIDString) {
            guard request.offset <= identValue.count else {
                peripheral.respond(to: request, withResult: .invalidOffset)
                return
            }
            request.value = identValue.subdata(in: request.offset..<identValue.count)
            peripheral.respond(to: request, withResult: .success)
        } else {
            peripheral.respond(to: request, withResult: .readNotPermitted)
        }
    }

    public func peripheralManager(_ peripheral: CBPeripheralManager, didReceiveWrite requests: [CBATTRequest]) {
        guard let firstRequest = requests.first else { return }
        guard !stopped else {
            peripheral.respond(to: firstRequest, withResult: .unlikelyError)
            return
        }
        let batch = requests.map {
            Iso18013BlePeripheralSessionState.WriteRequest(
                centralID: $0.central.identifier,
                characteristicUUID: $0.characteristic.uuid.uuidString,
                value: $0.value ?? Data()
            )
        }
        let centralsByID = Dictionary(
            requests.map { ($0.central.identifier, $0.central) },
            uniquingKeysWith: { first, _ in first }
        )
        switch sessionState.handleWrites(batch) {
        case .rejected(.writeNotPermitted):
            peripheral.respond(to: firstRequest, withResult: .writeNotPermitted)
        case .rejected(.invalidAttributeValueLength):
            peripheral.respond(to: firstRequest, withResult: .invalidAttributeValueLength)
        case let .accepted(events):
            for event in events {
                switch event {
                case let .sessionStarted(centralID):
                    activeCentral = centralsByID[centralID]
                    wipePendingChunks()
                    onSessionStarted()
                case let .messageReceived(message):
                    onMessageReceived(message)
                case .sessionEnded:
                    activeCentral = nil
                    wipePendingChunks()
                    onSessionEnded()
                case let .error(error):
                    onError(error)
                }
            }
            peripheral.respond(to: firstRequest, withResult: .success)
        }
    }

    public func peripheralManagerIsReady(toUpdateSubscribers peripheral: CBPeripheralManager) {
        flushPendingChunks()
    }

    private func wipePendingChunks() {
        for index in pendingChunks.indices {
            pendingChunks[index].resetBytes(in: pendingChunks[index].indices)
        }
        pendingChunks.removeAll()
    }

    private func flushPendingChunks() {
        guard !stopped, let manager = peripheralManager, let s2cChar = server2ClientCharacteristic,
              let central = activeCentral else { return }
        while !pendingChunks.isEmpty {
            let chunk = pendingChunks[0]
            if manager.updateValue(chunk, for: s2cChar, onSubscribedCentrals: [central]) {
                var sent = pendingChunks.removeFirst()
                sent.resetBytes(in: sent.indices)
            } else {
                break
            }
        }
        if stopWhenFlushed, pendingChunks.isEmpty { stopNow() }
    }
}
#endif

/// PID issuance helper: admits a freshly issued single-use PID batch into the presentation pool
/// only when every instance is cryptographically valid — an ES256 `issuerAuth` over a Document
/// Signer chaining to a trusted issuer (IACA) root with the mdoc DS EKU, a current MSO validity
/// window, matching value digests, an admitted docType, and an MSO deviceKey equal to the Secure
/// Enclave key at the instance's alias. Each expiry is clamped to the MSO `validUntil`. Any
/// failure rejects the whole batch.
public enum PidBatchIssuance {
    public static let pidMdocDocType = DisclosureMinimizer.ageDocumentType
    /// Single-use proximity PID instances may carry the full PID or the age-verification docType.
    public static let admittedDocTypes: Set<String> = [MdocIssuerSignedVerifier.pidDocType, MdocIssuerSignedVerifier.ageDocType]

    @discardableResult
    public static func admit(
        _ instances: [SingleUsePidInstance],
        into pool: PidBatchPool,
        trustedIssuerRoots: [Data],
        deviceKeyFor: (String) -> WalletECPublicKey?,
        admittedDocTypes: Set<String> = admittedDocTypes,
        now: Date = Date()
    ) throws -> Int {
        guard !instances.isEmpty else { throw PidBatchPoolError.emptyBatch }
        var instanceIDs: Set<String> = []
        var aliases: Set<String> = []
        var admitted: [SingleUsePidInstance] = []
        for instance in instances {
            guard instanceIDs.insert(instance.instanceID).inserted, aliases.insert(instance.keyAlias).inserted,
                  !instance.isExpired(at: now), let deviceKey = deviceKeyFor(instance.keyAlias),
                  let verified = try? MdocIssuerSignedVerifier.verify(
                      instance.encodedCredential, trustedIssuerRoots: trustedIssuerRoots,
                      expectedDeviceKey: deviceKey, admittedDocTypes: admittedDocTypes, now: now),
                  let statusURI = instance.statusURI, let signedStatusURI = verified.statusURI,
                  signedStatusURI.utf8.elementsEqual(statusURI.utf8), verified.statusIndex == Int64(instance.statusIndex)
            else { throw PidBatchPoolError.invalidInstance(instance.instanceID) }
            admitted.append(SingleUsePidInstance(
                instanceID: instance.instanceID, keyAlias: instance.keyAlias, statusIndex: instance.statusIndex,
                encodedCredential: instance.encodedCredential, validUntil: min(instance.validUntil, verified.validUntil),
                statusURI: statusURI
            ))
        }
        return try pool.addBatch(admitted)
    }
}
