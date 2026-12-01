import Foundation
import Testing
@testable import IOSWalletCore

@Test func bleFramerChunksAndReassemblesAcrossMtus() throws {
    let payload = Data((0..<1537).map { UInt8(($0 * 31) & 0xFF) })
    for mtu in [23, 185, 512] {
        let frames = try Iso18013BleFramer.chunk(payload, mtu: mtu)
        #expect(frames.count >= 3)
        let maxFrameSize = min(mtu - 3, Iso18013BleConstants.maxATTPayload)
        for (index, frame) in frames.enumerated() {
            #expect(frame.count >= 2 && frame.count <= maxFrameSize)
            let expectedMarker = index == frames.count - 1
                ? Iso18013BleConstants.chunkLast
                : Iso18013BleConstants.chunkMore
            #expect(frame[frame.startIndex] == expectedMarker)
        }

        var reassembler = Iso18013BleFramer.Reassembler()
        var assembled: Data?
        for (index, frame) in frames.enumerated() {
            let result = try reassembler.append(frame)
            if index < frames.count - 1 {
                #expect(result == nil)
            } else {
                assembled = result
            }
        }
        #expect(assembled == payload)
    }
}

@Test func bleFramerRejectsOversizedAndMalformedFramesAndDerivesIdent() throws {
    #expect(throws: Iso18013ProximityError.emptyPayload) {
        _ = try Iso18013BleFramer.chunk(Data(), mtu: 512)
    }
    #expect(throws: Iso18013ProximityError.payloadTooLarge(maxBytes: Iso18013BleConstants.maxMessageBytes)) {
        _ = try Iso18013BleFramer.chunk(Data(repeating: 0xAA, count: Iso18013BleConstants.maxMessageBytes + 1), mtu: 512)
    }
    #expect(throws: Iso18013ProximityError.invalidMTU(22)) {
        _ = try Iso18013BleFramer.chunk(Data([1, 2, 3]), mtu: 22)
    }

    var reassembler = Iso18013BleFramer.Reassembler(maxBytes: 8)
    #expect(throws: Iso18013ProximityError.malformedFrame) {
        _ = try reassembler.append(Data())
    }
    #expect(throws: Iso18013ProximityError.invalidFrameMarker(0x02)) {
        _ = try reassembler.append(Data([0x02, 0x41]))
    }
    #expect(try reassembler.append(Data([Iso18013BleConstants.chunkMore, 1, 2, 3, 4, 5])) == nil)
    #expect(throws: Iso18013ProximityError.payloadTooLarge(maxBytes: 8)) {
        _ = try reassembler.append(Data([Iso18013BleConstants.chunkLast, 6, 7, 8, 9]))
    }

    let eDeviceKey = Data((0..<65).map { UInt8($0 + 5) })
    let ident = try Iso18013BleFramer.deriveBleIdent(eDeviceKeyBytes: eDeviceKey)
    #expect(ident.count == Iso18013BleConstants.identLength)
    let prk = try WalletCrypto.hmacSHA256(key: Data(repeating: 0, count: 32), data: eDeviceKey)
    var info = Data("BLEIdent".utf8)
    info.append(0x01)
    let expected = try WalletCrypto.hmacSHA256(key: prk, data: info).prefix(16)
    #expect(ident == Data(expected))
}

@Test func ndefHandoverSelectRoundTripsBleUuidAndDeviceEngagementCbor() throws {
    let serviceUUID = try #require(UUID(uuidString: "45EFEF74-2B2C-4837-A9A3-B0E1D05A6917"))
    let engagementCBOR = Data([0xA3, 0x00, 0x63, 0x31, 0x2E, 0x30, 0x01, 0x44, 0xDE, 0xAD, 0xBE, 0xEF])

    let encoded = try Iso18013NdefHandover.encodeHandoverSelect(
        bleServiceUUID: serviceUUID,
        deviceEngagementCBOR: engagementCBOR
    )
    let decoded = try Iso18013NdefHandover.decodeHandoverSelect(encoded)
    #expect(decoded.bleServiceUUID == serviceUUID)
    #expect(decoded.deviceEngagementCBOR == engagementCBOR)

    #expect(throws: Iso18013ProximityError.self) {
        _ = try Iso18013NdefHandover.decodeHandoverSelect(Data([0xD1, 0x01, 0x01, 0x54, 0x00]))
    }
}

@Test func pidBatchPoolEnforcesSingleUseZeroReuseAndReplenishment() throws {
    let pool = PidBatchPool(lowWaterMark: 3)
    #expect(pool.remainingCount == 0)
    #expect(pool.needsReplenishment)
    #expect(throws: PidBatchPoolError.exhausted) {
        _ = try pool.consumeNextForPresentation()
    }

    let batch = (1...5).map { idx in
        SingleUsePidInstance(
            instanceID: "pid-ios-\(idx)",
            keyAlias: "bgow.ios.pid.\(idx)",
            statusIndex: idx * 7,
            encodedCredential: Data("pid-credential-\(idx)".utf8)
        )
    }
    #expect(try pool.addBatch(batch) == 5)
    #expect(pool.remainingCount == 5)
    #expect(!pool.needsReplenishment)

    let first = try pool.consumeNextForPresentation()
    #expect(first.instanceID == "pid-ios-1")
    #expect(pool.isConsumed("pid-ios-1"))
    #expect(pool.remainingCount == 4)
    #expect(!pool.needsReplenishment)

    let second = try pool.consumeNextForPresentation()
    #expect(second.instanceID == "pid-ios-2")
    #expect(pool.remainingCount == 3)
    #expect(pool.needsReplenishment)

    // Cannot re-add consumed instanceID or keyAlias
    #expect(throws: PidBatchPoolError.duplicateOrBurnedInstance(first.instanceID)) {
        _ = try pool.addBatch([first])
    }
    #expect(throws: PidBatchPoolError.duplicateOrBurnedKeyAlias(first.keyAlias)) {
        _ = try pool.addBatch([
            SingleUsePidInstance(
                instanceID: "pid-ios-new",
                keyAlias: first.keyAlias,
                statusIndex: 99,
                encodedCredential: Data([1, 2, 3])
            ),
        ])
    }

    var seen: Set<String> = [first.instanceID, second.instanceID]
    for _ in 0..<3 {
        let next = try pool.consumeNextForPresentation()
        #expect(seen.insert(next.instanceID).inserted)
    }
    #expect(seen.count == 5)
    #expect(pool.remainingCount == 0)
    #expect(pool.consumedCount == 5)
    #expect(throws: PidBatchPoolError.exhausted) {
        _ = try pool.consumeNextForPresentation()
    }

    // Refill clears low-water replenishment flag
    let refill = (6...10).map { idx in
        SingleUsePidInstance(
            instanceID: "pid-ios-\(idx)",
            keyAlias: "bgow.ios.pid.\(idx)",
            statusIndex: idx * 7,
            encodedCredential: Data("pid-credential-\(idx)".utf8)
        )
    }
    #expect(try pool.addBatch(refill) == 5)
    #expect(pool.remainingCount == 5)
    #expect(!pool.needsReplenishment)
}
