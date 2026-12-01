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
    case malformedFrame
    case invalidFrameMarker(UInt8)
    case malformedNdef(String)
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

        var offset = 0
        while offset < payload.count {
            let remaining = payload.count - offset
            let length = min(maxDataBytes, remaining)
            let isLast = (offset + length) >= payload.count
            var frame = Data(capacity: 1 + length)
            frame.append(isLast ? Iso18013BleConstants.chunkLast : Iso18013BleConstants.chunkMore)
            frame.append(payload[offset..<(offset + length)])
            frames.append(frame)
            offset += length
        }
        return frames
    }

    /// Derives the 16-byte ISO/IEC 18013-5 §8.3.3.1.1.3 BLE `Ident` value using HKDF-SHA256.
    public static func deriveBleIdent(eDeviceKeyBytes: Data) throws -> Data {
        guard !eDeviceKeyBytes.isEmpty else { throw Iso18013ProximityError.emptyPayload }
        let zeroSalt = Data(repeating: 0, count: 32)
        let prk = try WalletCrypto.hmacSHA256(key: zeroSalt, data: eDeviceKeyBytes)
        var expandInput = bleIdentInfo
        expandInput.append(0x01)
        let okm = try WalletCrypto.hmacSHA256(key: prk, data: expandInput)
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

            let payloadLength: Int
            if shortRecord {
                guard offset < bytes.count else {
                    throw Iso18013ProximityError.malformedNdef("Truncated NDEF short payload length")
                }
                payloadLength = Int(bytes[offset])
                offset += 1
            } else {
                guard offset + 4 <= bytes.count else {
                    throw Iso18013ProximityError.malformedNdef("Truncated NDEF payload length")
                }
                payloadLength = (Int(bytes[offset]) << 24)
                    | (Int(bytes[offset + 1]) << 16)
                    | (Int(bytes[offset + 2]) << 8)
                    | Int(bytes[offset + 3])
                offset += 4
            }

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

            guard offset + typeLength + idLength + payloadLength <= bytes.count else {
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
public struct SingleUsePidInstance: Sendable, Equatable {
    public let instanceID: String
    public let keyAlias: String
    public let statusIndex: Int
    public let encodedCredential: Data

    public init(instanceID: String, keyAlias: String, statusIndex: Int, encodedCredential: Data) {
        self.instanceID = instanceID
        self.keyAlias = keyAlias
        self.statusIndex = statusIndex
        self.encodedCredential = encodedCredential
    }
}

public enum PidBatchPoolError: Error, Sendable, Equatable {
    case emptyBatch
    case invalidInstance(String)
    case duplicateOrBurnedInstance(String)
    case duplicateOrBurnedKeyAlias(String)
    case exhausted
}

/// Thread-safe single-use PID batch pool enforcing zero credential/key reuse and low-water replenishment.
public final class PidBatchPool: @unchecked Sendable {
    public static let defaultLowWaterMark = 3

    private let lock = NSLock()
    private let lowWaterMark: Int
    private var available: [SingleUsePidInstance] = []
    private var queuedInstanceIDs: Set<String> = []
    private var queuedKeyAliases: Set<String> = []
    private var consumedInstanceIDs: Set<String> = []
    private var consumedKeyAliases: Set<String> = []

    public init(lowWaterMark: Int = PidBatchPool.defaultLowWaterMark) {
        self.lowWaterMark = max(0, lowWaterMark)
    }

    public var remainingCount: Int {
        lock.withLock { available.count }
    }

    public var consumedCount: Int {
        lock.withLock { consumedInstanceIDs.count }
    }

    public var needsReplenishment: Bool {
        lock.withLock { available.count <= lowWaterMark }
    }

    @discardableResult
    public func addBatch(_ instances: [SingleUsePidInstance]) throws -> Int {
        try lock.withLock {
            guard !instances.isEmpty else { throw PidBatchPoolError.emptyBatch }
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
            for item in instances {
                available.append(item)
                queuedInstanceIDs.insert(item.instanceID)
                queuedKeyAliases.insert(item.keyAlias)
            }
            return instances.count
        }
    }

    public func consumeNextForPresentation() throws -> SingleUsePidInstance {
        try lock.withLock {
            guard !available.isEmpty else { throw PidBatchPoolError.exhausted }
            let next = available.removeFirst()
            queuedInstanceIDs.remove(next.instanceID)
            queuedKeyAliases.remove(next.keyAlias)
            consumedInstanceIDs.insert(next.instanceID)
            consumedKeyAliases.insert(next.keyAlias)
            return next
        }
    }

    public func isConsumed(_ instanceID: String) -> Bool {
        lock.withLock { consumedInstanceIDs.contains(instanceID) }
    }

    public func clear() {
        lock.withLock {
            available.removeAll(keepingCapacity: false)
            queuedInstanceIDs.removeAll(keepingCapacity: false)
            queuedKeyAliases.removeAll(keepingCapacity: false)
        }
    }
}

#if canImport(CoreBluetooth)
@preconcurrency import CoreBluetooth

/// iOS CoreBluetooth GATT Peripheral Server Mode controller for ISO/IEC 18013-5 presentation.
public final class Iso18013BlePeripheralController: NSObject, @unchecked Sendable, CBPeripheralManagerDelegate {
    private let serviceUUID: CBUUID
    private let identValue: Data
    private let queue: DispatchQueue
    private let onSessionStarted: @Sendable () -> Void
    private let onMessageReceived: @Sendable (Data) -> Void
    private let onSessionEnded: @Sendable () -> Void
    private let onError: @Sendable (Error) -> Void

    private var peripheralManager: CBPeripheralManager?
    private var stateCharacteristic: CBMutableCharacteristic?
    private var server2ClientCharacteristic: CBMutableCharacteristic?
    private var subscribedCentral: CBCentral?
    private var reassembler = Iso18013BleFramer.Reassembler()
    private var pendingChunks: [Data] = []

    public init(
        serviceUUID: UUID,
        identValue: Data,
        queue: DispatchQueue = DispatchQueue(label: "bg.openwallet.iso18013.ble"),
        onSessionStarted: @escaping @Sendable () -> Void,
        onMessageReceived: @escaping @Sendable (Data) -> Void,
        onSessionEnded: @escaping @Sendable () -> Void,
        onError: @escaping @Sendable (Error) -> Void
    ) {
        self.serviceUUID = CBUUID(nsuuid: serviceUUID)
        self.identValue = identValue
        self.queue = queue
        self.onSessionStarted = onSessionStarted
        self.onMessageReceived = onMessageReceived
        self.onSessionEnded = onSessionEnded
        self.onError = onError
        super.init()
    }

    public func start() {
        queue.async { [weak self] in
            guard let self else { return }
            self.peripheralManager = CBPeripheralManager(delegate: self, queue: self.queue)
        }
    }

    public func sendMessage(_ payload: Data) {
        queue.async { [weak self] in
            guard let self, let central = self.subscribedCentral else { return }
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
            guard let self else { return }
            if let manager = self.peripheralManager, let stateChar = self.stateCharacteristic {
                _ = manager.updateValue(Data([Iso18013BleConstants.stateEnd]), for: stateChar, onSubscribedCentrals: nil)
                manager.stopAdvertising()
                manager.removeAllServices()
            }
            self.pendingChunks.removeAll()
            self.reassembler.reset()
            self.subscribedCentral = nil
            self.peripheralManager = nil
        }
    }

    public func peripheralManagerDidUpdateState(_ peripheral: CBPeripheralManager) {
        guard peripheral.state == .poweredOn else { return }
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
            value: identValue,
            permissions: [.readable]
        )
        let service = CBMutableService(type: serviceUUID, primary: true)
        service.characteristics = [stateChar, c2sChar, s2cChar, identChar]
        stateCharacteristic = stateChar
        server2ClientCharacteristic = s2cChar
        peripheral.add(service)
        peripheral.startAdvertising([CBAdvertisementDataServiceUUIDsKey: [serviceUUID]])
    }

    public func peripheralManager(
        _ peripheral: CBPeripheralManager,
        central: CBCentral,
        didSubscribeTo characteristic: CBCharacteristic
    ) {
        if characteristic.uuid == CBUUID(string: Iso18013BleConstants.server2ClientUUIDString) {
            subscribedCentral = central
        }
    }

    public func peripheralManager(_ peripheral: CBPeripheralManager, didReceiveRead request: CBATTRequest) {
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
        for request in requests {
            let value = request.value ?? Data()
            if request.characteristic.uuid == CBUUID(string: Iso18013BleConstants.stateUUIDString) {
                if value.first == Iso18013BleConstants.stateStart {
                    reassembler.reset()
                    onSessionStarted()
                } else if value.first == Iso18013BleConstants.stateEnd {
                    reassembler.reset()
                    onSessionEnded()
                }
            } else if request.characteristic.uuid == CBUUID(string: Iso18013BleConstants.client2ServerUUIDString) {
                do {
                    if let message = try reassembler.append(value) {
                        onMessageReceived(message)
                    }
                } catch {
                    onError(error)
                }
            }
            peripheral.respond(to: request, withResult: .success)
        }
    }

    public func peripheralManagerIsReady(toUpdateSubscribers peripheral: CBPeripheralManager) {
        flushPendingChunks()
    }

    private func flushPendingChunks() {
        guard let manager = peripheralManager, let s2cChar = server2ClientCharacteristic else { return }
        while !pendingChunks.isEmpty {
            let chunk = pendingChunks[0]
            let targets = subscribedCentral.map { [$0] }
            if manager.updateValue(chunk, for: s2cChar, onSubscribedCentrals: targets) {
                pendingChunks.removeFirst()
            } else {
                break
            }
        }
    }
}
#endif

#if canImport(CoreNFC)
@preconcurrency import CoreNFC

/// iOS CoreNFC NDEF reader session controller for ISO/IEC 18013-5 NFC handover.
public final class Iso18013NfcHandoverController: NSObject, @unchecked Sendable, NFCNDEFReaderSessionDelegate {
    private let alertMessage: String
    private let onHandover: @Sendable (Iso18013NdefHandover.HandoverSelectPayload) -> Void
    private let onError: @Sendable (Error) -> Void
    private var session: NFCNDEFReaderSession?

    public init(
        alertMessage: String,
        onHandover: @escaping @Sendable (Iso18013NdefHandover.HandoverSelectPayload) -> Void,
        onError: @escaping @Sendable (Error) -> Void
    ) {
        self.alertMessage = alertMessage
        self.onHandover = onHandover
        self.onError = onError
        super.init()
    }

    public func start() {
        guard NFCNDEFReaderSession.readingAvailable else {
            onError(Iso18013ProximityError.malformedNdef("NFC reading unavailable on this device"))
            return
        }
        let reader = NFCNDEFReaderSession(delegate: self, queue: nil, invalidateAfterFirstRead: true)
        reader.alertMessage = alertMessage
        session = reader
        reader.begin()
    }

    public func stop() {
        session?.invalidate()
        session = nil
    }

    public func readerSession(_ session: NFCNDEFReaderSession, didInvalidateWithError error: Error) {
        self.session = nil
        onError(error)
    }

    public func readerSession(_ session: NFCNDEFReaderSession, didDetectNDEFs messages: [NFCNDEFMessage]) {
        guard let first = messages.first else {
            onError(Iso18013ProximityError.malformedNdef("No NDEF messages detected"))
            return
        }
        do {
            var encoded = Data()
            for (index, record) in first.records.enumerated() {
                let mb: UInt8 = index == 0 ? 0x80 : 0x00
                let me: UInt8 = index == first.records.count - 1 ? 0x40 : 0x00
                let sr: UInt8 = record.payload.count <= 0xFF ? 0x10 : 0x00
                let il: UInt8 = record.identifier.isEmpty ? 0x00 : 0x08
                encoded.append(mb | me | sr | il | (record.typeNameFormat.rawValue & 0x07))
                encoded.append(UInt8(record.type.count))
                if sr != 0 {
                    encoded.append(UInt8(record.payload.count))
                } else {
                    let count = UInt32(record.payload.count)
                    encoded.append(UInt8((count >> 24) & 0xFF))
                    encoded.append(UInt8((count >> 16) & 0xFF))
                    encoded.append(UInt8((count >> 8) & 0xFF))
                    encoded.append(UInt8(count & 0xFF))
                }
                if il != 0 {
                    encoded.append(UInt8(record.identifier.count))
                }
                encoded.append(record.type)
                encoded.append(record.identifier)
                encoded.append(record.payload)
            }
            let payload = try Iso18013NdefHandover.decodeHandoverSelect(encoded)
            onHandover(payload)
        } catch {
            onError(error)
        }
    }
}
#endif
