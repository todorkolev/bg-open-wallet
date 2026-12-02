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
        _ = try pool.addBatch([first.instance])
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
    first.finish()
    second.finish()

    var seen: Set<String> = [first.instanceID, second.instanceID]
    for _ in 0..<3 {
        let next = try pool.consumeNextForPresentation()
        #expect(seen.insert(next.instanceID).inserted)
        next.finish()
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

@Test func bleFramerHandlesNonZeroStartIndexDataSlices() throws {
    let buf = Data((0..<128).map { UInt8($0 & 0xFF) })
    let slice = buf[8..<100]
    #expect(slice.startIndex == 8)
    let frames = try Iso18013BleFramer.chunk(slice, mtu: 23)
    #expect(frames.count >= 5)

    var reassembler = Iso18013BleFramer.Reassembler()
    var assembled: Data?
    for frame in frames {
        assembled = try reassembler.append(frame)
    }
    #expect(assembled == Data(slice))
}

@Test func walletEngagementExposesTag24EDeviceKeyBytesForBleIdentAndNfcHandover() throws {
    let engagement = try WalletOwnedMdocEngagement.start()
    let eDeviceKey = engagement.eDeviceKeyBytes
    #expect(eDeviceKey.count > 4)
    #expect(eDeviceKey[eDeviceKey.startIndex] == 0xD8)
    #expect(eDeviceKey[eDeviceKey.index(after: eDeviceKey.startIndex)] == 0x18)

    let ident = try Iso18013BleFramer.deriveBleIdent(eDeviceKeyBytes: eDeviceKey)
    #expect(ident.count == Iso18013BleConstants.identLength)

    let serviceUUID = try #require(UUID(uuidString: engagement.bleServiceUUID))
    let hs = try Iso18013NdefHandover.encodeHandoverSelect(
        bleServiceUUID: serviceUUID,
        deviceEngagementCBOR: engagement.encodedDeviceEngagement
    )
    let handoverCBOR = try WalletOwnedMdocEngagement.nfcStaticHandoverCBOR(handoverSelectMessage: hs)
    let readerKey = try WalletECDSA.generate()
    let session = try engagement.establish(readerSessionPublicKey: readerKey.publicKey, handoverCBOR: handoverCBOR)
    #expect(session.sessionTranscript.count > hs.count)
}

@Test func ndefHandoverRejectsMaliciousPayloadLengthOverflow() {
    let malicious = Data([0xC1, 0x02, 0x7F, 0xFF, 0xFF, 0x00, 0x48, 0x73])
    #expect(throws: Iso18013ProximityError.self) {
        _ = try Iso18013NdefHandover.decodeHandoverSelect(malicious)
    }
}

private final class InMemoryPidPoolStore: PidBatchPoolPersistence, @unchecked Sendable {
    private let lock = NSLock()
    private var stored: PidBatchPoolSnapshot?

    func load() throws -> PidBatchPoolSnapshot? {
        lock.withLock { stored }
    }

    func save(_ snapshot: PidBatchPoolSnapshot) throws {
        lock.withLock { stored = snapshot }
    }
}

private final class DestroyedAliasRecorder: @unchecked Sendable {
    private let lock = NSLock()
    private var aliases: [String] = []

    func record(_ alias: String) {
        lock.withLock { aliases.append(alias) }
    }

    var values: [String] {
        lock.withLock { aliases }
    }
}

@Test func pidBatchPoolFiltersExpiredPersistsBurnListAndDestroysKeyAliases() throws {
    let store = InMemoryPidPoolStore()
    let destroyed = DestroyedAliasRecorder()
    let now = Date(timeIntervalSince1970: 1_800_000_000)

    let pool1 = try PidBatchPool(
        lowWaterMark: 1,
        persistence: store,
        onDestroyKeyAlias: { destroyed.record($0) }
    )
    try pool1.addBatch([
        SingleUsePidInstance(
            instanceID: "pid-expired",
            keyAlias: "alias-expired",
            statusIndex: 1,
            encodedCredential: Data("expired-pid".utf8),
            validUntil: now.addingTimeInterval(-60)
        ),
        SingleUsePidInstance(
            instanceID: "pid-fresh-1",
            keyAlias: "alias-fresh-1",
            statusIndex: 2,
            encodedCredential: Data("fresh-pid-1".utf8),
            validUntil: now.addingTimeInterval(3600)
        ),
        SingleUsePidInstance(
            instanceID: "pid-fresh-2",
            keyAlias: "alias-fresh-2",
            statusIndex: 3,
            encodedCredential: Data("fresh-pid-2".utf8),
            validUntil: now.addingTimeInterval(3600)
        ),
    ])

    // Scoped withNextForPresentation keeps selected keyAlias alive during signing and destroys in defer
    let signedID = try pool1.withNextForPresentation(now: now) { active in
        #expect(active.instanceID == "pid-fresh-1")
        #expect(destroyed.values == ["alias-expired"])
        #expect(pool1.isConsumed("pid-fresh-1"))
        return active.instanceID
    }
    #expect(signedID == "pid-fresh-1")
    #expect(destroyed.values == ["alias-expired", "alias-fresh-1"])
    #expect(pool1.remainingCount == 1)

    // Restart with fresh pool backed by same store: burned IDs remain rejected
    let pool2 = try PidBatchPool(
        lowWaterMark: 1,
        persistence: store,
        onDestroyKeyAlias: { destroyed.record($0) }
    )
    #expect(pool2.remainingCount == 1)
    #expect(pool2.isConsumed("pid-expired"))
    #expect(pool2.isConsumed("pid-fresh-1"))
    #expect(throws: PidBatchPoolError.duplicateOrBurnedInstance("pid-fresh-1")) {
        _ = try pool2.addBatch([
            SingleUsePidInstance(
                instanceID: "pid-fresh-1",
                keyAlias: "alias-replay",
                statusIndex: 99,
                encodedCredential: Data("replay".utf8)
            ),
        ])
    }
    let next = try pool2.consumeNextForPresentation(now: now)
    #expect(next.instanceID == "pid-fresh-2")
    #expect(destroyed.values == ["alias-expired", "alias-fresh-1"])
    next.finish()
    #expect(destroyed.values == ["alias-expired", "alias-fresh-1", "alias-fresh-2"])
}

private struct FailingPidPoolStore: PidBatchPoolPersistence {
    struct SaveFailure: Error {}
    let failOnLoad: Bool

    func load() throws -> PidBatchPoolSnapshot? {
        if failOnLoad { throw SaveFailure() }
        return nil
    }

    func save(_ snapshot: PidBatchPoolSnapshot) throws {
        throw SaveFailure()
    }
}

@Test func pidBatchPoolRollsBackOnSaveFailureAndFailsClosedOnCorruptLoad() throws {
    let pool = try PidBatchPool(lowWaterMark: 1, persistence: FailingPidPoolStore(failOnLoad: false))
    #expect(throws: FailingPidPoolStore.SaveFailure.self) {
        _ = try pool.addBatch([
            SingleUsePidInstance(
                instanceID: "pid-rollback",
                keyAlias: "alias-rollback",
                statusIndex: 1,
                encodedCredential: Data("secret".utf8)
            ),
        ])
    }
    #expect(pool.remainingCount == 0)

    #expect(throws: FailingPidPoolStore.SaveFailure.self) {
        _ = try PidBatchPool(lowWaterMark: 1, persistence: FailingPidPoolStore(failOnLoad: true))
    }
}

@Test func walletEngagementOpensIncomingSessionEstablishmentAndEncryptsSessionDataOnConsent() throws {
    let engagement = try WalletOwnedMdocEngagement.start()
    let readerKey = try WalletECDSA.generate()

    // Build an ISO/IEC 18013-5 DeviceRequest requesting age_over_18
    let itemsRequest = CborEncoding.map([
        (CborEncoding.text("docType"), CborEncoding.text(DisclosureMinimizer.ageDocumentType)),
        (CborEncoding.text("nameSpaces"), CborEncoding.map([
            (CborEncoding.text(DisclosureMinimizer.ageDocumentType), CborEncoding.map([
                (CborEncoding.text(DisclosureMinimizer.ageAttribute), Data([0xF4])),
            ])),
        ])),
    ])
    let deviceRequest = CborEncoding.map([
        (CborEncoding.text("version"), CborEncoding.text("1.0")),
        (CborEncoding.text("docRequests"), CborEncoding.array(
            CborEncoding.map([
                (CborEncoding.text("itemsRequest"), Data([0xD8, 0x18]) + CborEncoding.bytes(itemsRequest)),
            ])
        )),
    ])

    // Reader derives SKReader matching WalletOwnedMdocEngagement
    let readerCoseKey = CborEncoding.map([
        (CborEncoding.integer(1), CborEncoding.integer(2)),
        (CborEncoding.integer(-1), CborEncoding.integer(1)),
        (CborEncoding.integer(-2), CborEncoding.bytes(readerKey.publicKey.x)),
        (CborEncoding.integer(-3), CborEncoding.bytes(readerKey.publicKey.y)),
    ])
    let transcript = CborEncoding.array(
        Data([0xD8, 0x18]) + CborEncoding.bytes(engagement.encodedDeviceEngagement),
        Data([0xD8, 0x18]) + CborEncoding.bytes(readerCoseKey),
        CborEncoding.null
    )
    let secret = try WalletECDSA.sharedSecret(privateKey: readerKey, peerPublicKey: engagement.walletSessionPublicKey)
    let salt = try WalletCrypto.sha256(Data([0xD8, 0x18]) + CborEncoding.bytes(transcript))
    let prk = try WalletCrypto.hmacSHA256(key: salt, data: secret)
    let skReader = try WalletCrypto.hmacSHA256(key: prk, data: Data("SKReader".utf8) + Data([0x01]))
    let nonce = Data([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
    let (cipher, tag) = try WalletCrypto.aesGCMEncrypt(key: skReader, iv: nonce, aad: Data(), plaintext: deviceRequest)
    let sessionEstablishment = try WalletOwnedMdocEngagement.encodeSessionEstablishment(
        readerSessionPublicKey: readerKey.publicKey,
        encryptedData: cipher + tag
    )

    // Opening SessionEstablishment parses request for user consent WITHOUT consuming PID pool
    let pool = PidBatchPool(lowWaterMark: 1)
    try pool.addBatch([
        SingleUsePidInstance(instanceID: "pid-ble-1", keyAlias: "alias-ble-1", statusIndex: 1, encodedCredential: Data("cred".utf8)),
    ])
    let pending = try engagement.openIncomingSessionEstablishment(sessionEstablishment)
    #expect(pending.parsedRequest.docType == DisclosureMinimizer.ageDocumentType)
    #expect(pending.parsedRequest.allElementIdentifiers == [DisclosureMinimizer.ageAttribute])
    #expect(pool.remainingCount == 1)

    // Only after explicit consent encrypt SessionData
    let replyPayload = CborEncoding.map([
        (CborEncoding.text("version"), CborEncoding.text("1.0")),
        (CborEncoding.text("status"), CborEncoding.integer(0)),
    ])
    let sessionData = try pending.encryptResponse(replyPayload)
    #expect(!sessionData.isEmpty)
    pending.close()
}

@Test @MainActor func blePresentationSignsRealDeviceAuthenticationAndFailsClosedOnSigningFailure() async throws {
    let baseDate = Date(timeIntervalSince1970: 1_800_000_000)
    let gateway = try SyntheticDemoGateway(clock: { baseDate })
    let destroyed = DestroyedAliasRecorder()
    let pool = PidBatchPool(lowWaterMark: 1, onDestroyKeyAlias: { destroyed.record($0) })
    let fakeIssuerSigned = CborEncoding.map([
        (CborEncoding.text("nameSpaces"), CborEncoding.map([])),
        (CborEncoding.text("issuerAuth"), CborEncoding.bytes(Data("issuer-auth-marker".utf8))),
    ])
    try pool.addBatch([
        SingleUsePidInstance(
            instanceID: "pid-sign-ok",
            keyAlias: "alias-sign-ok",
            statusIndex: 1,
            encodedCredential: fakeIssuerSigned,
            validUntil: baseDate.addingTimeInterval(3600)
        ),
        SingleUsePidInstance(
            instanceID: "pid-sign-fail",
            keyAlias: "alias-sign-fail",
            statusIndex: 2,
            encodedCredential: fakeIssuerSigned,
            validUntil: baseDate.addingTimeInterval(3600)
        ),
    ])
    let model = WalletViewModel(demo: gateway, live: gateway, locale: .en, clock: { baseDate }, pidBatchPool: pool)

    func makeIncoming() throws -> (pending: IncomingMdocSessionRequest, skDevice: Data) {
        let engagement = try WalletOwnedMdocEngagement.start()
        let readerKey = try WalletECDSA.generate()
        let itemsRequest = CborEncoding.map([
            (CborEncoding.text("docType"), CborEncoding.text(DisclosureMinimizer.ageDocumentType)),
            (CborEncoding.text("nameSpaces"), CborEncoding.map([
                (CborEncoding.text(DisclosureMinimizer.ageDocumentType), CborEncoding.map([
                    (CborEncoding.text(DisclosureMinimizer.ageAttribute), Data([0xF4])),
                ])),
            ])),
        ])
        let deviceRequest = CborEncoding.map([
            (CborEncoding.text("version"), CborEncoding.text("1.0")),
            (CborEncoding.text("docRequests"), CborEncoding.array(
                CborEncoding.map([
                    (CborEncoding.text("itemsRequest"), Data([0xD8, 0x18]) + CborEncoding.bytes(itemsRequest)),
                ])
            )),
        ])
        let readerCoseKey = CborEncoding.map([
            (CborEncoding.integer(1), CborEncoding.integer(2)),
            (CborEncoding.integer(-1), CborEncoding.integer(1)),
            (CborEncoding.integer(-2), CborEncoding.bytes(readerKey.publicKey.x)),
            (CborEncoding.integer(-3), CborEncoding.bytes(readerKey.publicKey.y)),
        ])
        let transcript = CborEncoding.array(
            Data([0xD8, 0x18]) + CborEncoding.bytes(engagement.encodedDeviceEngagement),
            Data([0xD8, 0x18]) + CborEncoding.bytes(readerCoseKey),
            CborEncoding.null
        )
        let secret = try WalletECDSA.sharedSecret(privateKey: readerKey, peerPublicKey: engagement.walletSessionPublicKey)
        let salt = try WalletCrypto.sha256(Data([0xD8, 0x18]) + CborEncoding.bytes(transcript))
        let prk = try WalletCrypto.hmacSHA256(key: salt, data: secret)
        let skReader = try WalletCrypto.hmacSHA256(key: prk, data: Data("SKReader".utf8) + Data([0x01]))
        let skDevice = try WalletCrypto.hmacSHA256(key: prk, data: Data("SKDevice".utf8) + Data([0x01]))
        let nonce = Data([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
        let (cipher, tag) = try WalletCrypto.aesGCMEncrypt(key: skReader, iv: nonce, aad: Data(), plaintext: deviceRequest)
        let establishment = try WalletOwnedMdocEngagement.encodeSessionEstablishment(
            readerSessionPublicKey: readerKey.publicKey,
            encryptedData: cipher + tag
        )
        let pending = try engagement.openIncomingSessionEstablishment(establishment)
        return (pending, skDevice)
    }

    // 1. Happy path: signs real DeviceAuthentication COSE_Sign1 (ES256 low-S) and never emits empty deviceAuth: {}
    let holderKey = try WalletECDSA.generate()
    let (pending1, skDevice1) = try makeIncoming()
    defer { pending1.close() }
    let transcript1 = pending1.sessionTranscript
    var sentMessages1: [Data] = []
    var signedAliases: [String] = []
    try model.approveIncomingBlePresentation(
        pending1,
        signDeviceAuth: { alias, sigStructure in
            signedAliases.append(alias)
            let der = try WalletECDSA.signDER(sigStructure, with: holderKey)
            return try ECDSASignatureCodec.derToRawLowS(der)
        },
        sendMessage: { sentMessages1.append($0) }
    )
    #expect(signedAliases == ["alias-sign-ok"])
    #expect(sentMessages1.count == 1)

    // Reader decrypts SessionData with SKDevice and verifies detached deviceSignature over DeviceAuthenticationBytes
    var sessionDataReader = CoseReader(sentMessages1[0])
    let sdMapCount = try sessionDataReader.readHead(major: 5)
    var encryptedPayload: Data?
    for _ in 0..<sdMapCount {
        let key = try sessionDataReader.readText()
        if key == "data" {
            encryptedPayload = try sessionDataReader.readBytes()
        } else {
            _ = try sessionDataReader.readRawItem()
        }
    }
    let encryptedData = try #require(encryptedPayload)
    #expect(encryptedData.count > 16)
    let deviceNonce = Data([0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1])
    let deviceResponse = try WalletCrypto.aesGCMDecrypt(
        key: skDevice1,
        iv: deviceNonce,
        aad: Data(),
        ciphertext: Data(encryptedData.dropLast(16)),
        tag: Data(encryptedData.suffix(16))
    )

    // Parse DeviceResponse -> documents[0].deviceSigned.deviceAuth.deviceSignature
    var drReader = CoseReader(deviceResponse)
    let drCount = try drReader.readHead(major: 5)
    var docsBytes: Data?
    for _ in 0..<drCount {
        let k = try drReader.readText()
        let v = try drReader.readRawItem()
        if k == "documents" { docsBytes = v }
    }
    var docsReader = CoseReader(try #require(docsBytes))
    #expect(try docsReader.readHead(major: 4) == 1)
    let docCount = try docsReader.readHead(major: 5)
    var deviceSignedBytes: Data?
    for _ in 0..<docCount {
        let k = try docsReader.readText()
        let v = try docsReader.readRawItem()
        if k == "deviceSigned" { deviceSignedBytes = v }
    }
    var dsReader = CoseReader(try #require(deviceSignedBytes))
    let dsCount = try dsReader.readHead(major: 5)
    var nameSpacesBytes: Data?
    var deviceAuthBytesField: Data?
    for _ in 0..<dsCount {
        let k = try dsReader.readText()
        let v = try dsReader.readRawItem()
        if k == "nameSpaces" { nameSpacesBytes = v }
        if k == "deviceAuth" { deviceAuthBytesField = v }
    }
    var daReader = CoseReader(try #require(deviceAuthBytesField))
    let daCount = try daReader.readHead(major: 5)
    #expect(daCount == 1)
    #expect(try daReader.readText() == "deviceSignature")
    let deviceSignature = try daReader.readRawItem()

    let expectedDeviceAuthPayload = CborEncoding.tag(
        24,
        CborEncoding.bytes(
            CborEncoding.array(
                CborEncoding.text("DeviceAuthentication"),
                transcript1,
                CborEncoding.text(DisclosureMinimizer.ageDocumentType),
                try #require(nameSpacesBytes)
            )
        )
    )
    #expect(CoseSign1.verifyDetached(deviceSignature, payload: expectedDeviceAuthPayload, publicKey: holderKey.publicKey))

    // 2. Fail-closed path: signing failure throws, transmits ONLY ISO 18013-5 termination (status=20),
    // and NEVER transmits issuerSigned or empty deviceAuth: {}.
    let (pending2, _) = try makeIncoming()
    defer { pending2.close() }
    var sentMessages2: [Data] = []
    #expect(throws: WalletIssue.reauthentication) {
        try model.approveIncomingBlePresentation(
            pending2,
            signDeviceAuth: { _, _ in throw WalletIssue.reauthentication },
            sendMessage: { sentMessages2.append($0) }
        )
    }
    #expect(sentMessages2 == [EstablishedMdocSession.encodeSessionTermination()])
    #expect(!sentMessages2[0].contains("issuer-auth-marker".data(using: .utf8)!))
    #expect(destroyed.values == ["alias-sign-ok", "alias-sign-fail"])
}

@Test func blePeripheralSessionStateBindsActiveCentralOnlyOnStateStartAndRejectsNonActiveWrites() throws {
    let centralA = UUID()
    let centralB = UUID()
    let unsubscribedCentral = UUID()
    let s2c = Iso18013BleConstants.server2ClientUUIDString
    let stateUUID = Iso18013BleConstants.stateUUIDString
    let c2s = Iso18013BleConstants.client2ServerUUIDString

    var state = Iso18013BlePeripheralSessionState()

    // Subscribing tracks centrals without binding activeCentralID.
    state.didSubscribe(centralID: centralA, characteristicUUID: s2c)
    state.didSubscribe(centralID: centralB, characteristicUUID: s2c)
    #expect(state.subscribedCentrals == [centralA, centralB])
    #expect(state.activeCentralID == nil)

    // Before STATE_START, CLIENT2SERVER, STATE_END, and invalid STATE writes are rejected.
    #expect(state.handleWrites([.init(centralID: centralA, characteristicUUID: c2s, value: Data([0x00, 0x41]))]) == .rejected(.writeNotPermitted))
    #expect(state.handleWrites([.init(centralID: centralA, characteristicUUID: stateUUID, value: Data([Iso18013BleConstants.stateEnd]))]) == .rejected(.writeNotPermitted))
    #expect(state.handleWrites([.init(centralID: centralA, characteristicUUID: stateUUID, value: Data([0xFF]))]) == .rejected(.writeNotPermitted))

    // Unsubscribed central cannot bind session via STATE_START.
    #expect(state.handleWrites([.init(centralID: unsubscribedCentral, characteristicUUID: stateUUID, value: Data([Iso18013BleConstants.stateStart]))]) == .rejected(.writeNotPermitted))
    #expect(state.activeCentralID == nil)

    // Subscribed centralA writing 1-byte STATE_START binds activeCentralID.
    #expect(state.handleWrites([.init(centralID: centralA, characteristicUUID: stateUUID, value: Data([Iso18013BleConstants.stateStart]))]) == .accepted([.sessionStarted(centralID: centralA)]))
    #expect(state.activeCentralID == centralA)

    // centralA starts sending a multi-chunk message.
    #expect(state.handleWrites([.init(centralID: centralA, characteristicUUID: c2s, value: Data([Iso18013BleConstants.chunkMore, 0xDE, 0xAD]))]) == .accepted([]))

    // Non-active subscribed centralB cannot hijack with STATE_START, inject CLIENT2SERVER, end with STATE_END,
    // or disrupt with invalid STATE (0xFF).
    #expect(state.handleWrites([.init(centralID: centralB, characteristicUUID: stateUUID, value: Data([Iso18013BleConstants.stateStart]))]) == .rejected(.writeNotPermitted))
    #expect(state.handleWrites([.init(centralID: centralB, characteristicUUID: c2s, value: Data([Iso18013BleConstants.chunkLast, 0x99]))]) == .rejected(.writeNotPermitted))
    #expect(state.handleWrites([.init(centralID: centralB, characteristicUUID: stateUUID, value: Data([Iso18013BleConstants.stateEnd]))]) == .rejected(.writeNotPermitted))
    #expect(state.handleWrites([.init(centralID: centralB, characteristicUUID: stateUUID, value: Data([0xFF]))]) == .rejected(.writeNotPermitted))
    #expect(state.activeCentralID == centralA)

    // Non-active centralB unsubscribing removes B from subscribedCentrals without ending centralA's session.
    #expect(state.didUnsubscribe(centralID: centralB, characteristicUUID: s2c) == false)
    #expect(state.subscribedCentrals == [centralA])
    #expect(state.activeCentralID == centralA)

    // centralA finishes sending its message cleanly despite B's interference.
    #expect(state.handleWrites([.init(centralID: centralA, characteristicUUID: c2s, value: Data([Iso18013BleConstants.chunkLast, 0xBE, 0xEF]))]) == .accepted([.messageReceived(Data([0xDE, 0xAD, 0xBE, 0xEF]))]))

    // Active central writing invalid STATE gets invalidAttributeValueLength.
    #expect(state.handleWrites([.init(centralID: centralA, characteristicUUID: stateUUID, value: Data([0xFF]))]) == .rejected(.invalidAttributeValueLength))
    #expect(state.activeCentralID == centralA)

    // Active central writing STATE_END terminates cleanly and unbinds activeCentralID.
    #expect(state.handleWrites([.init(centralID: centralA, characteristicUUID: stateUUID, value: Data([Iso18013BleConstants.stateEnd]))]) == .accepted([.sessionEnded]))
    #expect(state.activeCentralID == nil)

    // New session starts on STATE_START, and active central unsubscribe reports session ended.
    #expect(state.handleWrites([.init(centralID: centralA, characteristicUUID: stateUUID, value: Data([Iso18013BleConstants.stateStart]))]) == .accepted([.sessionStarted(centralID: centralA)]))
    #expect(state.didUnsubscribe(centralID: centralA, characteristicUUID: s2c) == true)
    #expect(state.activeCentralID == nil)
    #expect(state.subscribedCentrals.isEmpty)
}
