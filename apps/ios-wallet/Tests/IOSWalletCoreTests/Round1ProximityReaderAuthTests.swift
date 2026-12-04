import Foundation
import Testing
@testable import IOSWalletCore

// Round-1 Zone 3 regressions for the iOS holder radio path:
// H1 (mandatory ReaderAuth), H2 (request strictness and response filtering), M1 (fail closed on
// an empty pool), L1 (exact EReaderKeyBytes) and L2 (screen lock required).

private let termination = EstablishedMdocSession.encodeSessionTermination()

private func refusal(_ body: () throws -> Void) -> MdocRefusalReason? {
    do {
        try body()
        return nil
    } catch let refused as MdocRequestRefused {
        return refused.reason
    } catch {
        return nil
    }
}

private func pidInstance(_ id: String, issuerSigned: Data = testIssuerSigned(), validFor: TimeInterval = 3600) -> SingleUsePidInstance {
    SingleUsePidInstance(
        instanceID: id, keyAlias: "alias-" + id, statusIndex: 1, encodedCredential: issuerSigned,
        validUntil: Date().addingTimeInterval(validFor))
}

@MainActor
private func makeModel(pool: PidBatchPool, roots: [Data], policy: ProximityReaderAccessPolicy? = nil) throws -> WalletViewModel {
    let gateway = try SyntheticDemoGateway()
    return WalletViewModel(demo: gateway, live: gateway, locale: .en, trustedTime: Date.init, pidBatchPool: pool,
                           readerTrustRoots: roots, readerAccessPolicy: policy)
}

@Test func round1H1TerminationIsTheExactStatus20Map() {
    #expect(termination == CborEncoding.map([(CborEncoding.text("status"), CborEncoding.integer(20))]))
}

@Test func round1H1ReaderAuthIsMandatoryAndVerifiedAgainstConfiguredRoots() throws {
    let pki = try TestReaderPKI()
    let policy = try pki.accessPolicy()

    // Valid signed request: identity comes from the verified leaf.
    let engagement = try WalletOwnedMdocEngagement.start()
    let reader = try TestReaderSession(engagement: engagement)
    let parsed = try MdocDeviceRequestVerifier.parse(
        reader.signedRequest(pki), sessionTranscript: reader.transcript,
        trustedReaderRoots: [pki.rootDER], readerAccessPolicy: policy)
    #expect(parsed.readerAuthVerified)
    #expect(parsed.readerIdentity == pki.identity)

    // Unsigned, unconfigured, foreign root, wrong EKU, expired, replayed transcript, tampered items.
    #expect(refusal { _ = try MdocDeviceRequestVerifier.parse(
        TestReaderSession.unsignedRequest(), sessionTranscript: reader.transcript,
        trustedReaderRoots: [pki.rootDER], readerAccessPolicy: policy) } == .readerAuthAbsent)
    #expect(refusal { _ = try MdocDeviceRequestVerifier.parse(
        reader.signedRequest(pki), sessionTranscript: reader.transcript,
        trustedReaderRoots: [], readerAccessPolicy: policy) } == .readerTrustUnconfigured)
    #expect(refusal { _ = try MdocDeviceRequestVerifier.parse(
        reader.signedRequest(pki), sessionTranscript: reader.transcript,
        trustedReaderRoots: [pki.rootDER], readerAccessPolicy: nil) } == .readerTrustUnconfigured)
    let foreign = try TestReaderPKI()
    #expect(refusal { _ = try MdocDeviceRequestVerifier.parse(
        reader.signedRequest(pki), sessionTranscript: reader.transcript,
        trustedReaderRoots: [foreign.rootDER], readerAccessPolicy: policy) } == .readerAuthInvalid)
    let signingLeaf = try TestReaderPKI(purpose: .documentSigning)
    #expect(refusal { _ = try MdocDeviceRequestVerifier.parse(
        reader.signedRequest(signingLeaf), sessionTranscript: reader.transcript,
        trustedReaderRoots: [signingLeaf.rootDER], readerAccessPolicy: try signingLeaf.accessPolicy()) } == .readerAuthInvalid)
    #expect(refusal { _ = try MdocDeviceRequestVerifier.parse(
        reader.signedRequest(pki), sessionTranscript: reader.transcript,
        trustedReaderRoots: [pki.rootDER], readerAccessPolicy: policy,
        now: Date().addingTimeInterval(90 * 86_400)) } == .readerAuthInvalid)
    let otherSession = try TestReaderSession(engagement: try WalletOwnedMdocEngagement.start())
    #expect(refusal { _ = try MdocDeviceRequestVerifier.parse(
        reader.signedRequest(pki, transcriptOverride: otherSession.transcript),
        sessionTranscript: reader.transcript, trustedReaderRoots: [pki.rootDER], readerAccessPolicy: policy) } == .readerAuthInvalid)
    let signedForAge = try reader.signedRequest(pki)
    let tampered = try #require(String(data: signedForAge, encoding: .isoLatin1)?
        .replacingOccurrences(of: DisclosureMinimizer.ageAttribute, with: "age_over_21")
        .data(using: .isoLatin1))
    #expect(refusal { _ = try MdocDeviceRequestVerifier.parse(
        tampered, sessionTranscript: reader.transcript,
        trustedReaderRoots: [pki.rootDER], readerAccessPolicy: policy) } == .readerAuthInvalid)

    // Trust root MUST be omitted from ReaderAuth x5chain (Finding 8).
    let withRoot = try MdocReaderRequestBuilder.signedDeviceRequest(
        sessionTranscript: reader.transcript, itemsRequestBytes: TestReaderSession.ageItems(),
        x5chainDER: [pki.leafDER, pki.rootDER], signRaw: pki.signRaw)
    #expect(refusal { _ = try MdocDeviceRequestVerifier.parse(
        withRoot, sessionTranscript: reader.transcript,
        trustedReaderRoots: [pki.rootDER], readerAccessPolicy: policy) } == .readerAuthInvalid)
}

@Test func round1H1RefusedEstablishmentWipesSessionSendsStatus20AndShowsNoConsent() async throws {
    let pki = try TestReaderPKI()
    let policy = try pki.accessPolicy()
    let pool = PidBatchPool(lowWaterMark: 0)
    try pool.addBatch([pidInstance("h1")])
    for (roots, signed, expected) in [
        ([pki.rootDER], false, MdocRefusalReason.readerAuthAbsent),
        ([], true, .readerTrustUnconfigured),
        ([try TestReaderPKI().rootDER], true, .readerAuthInvalid),
    ] {
        let engagement = try WalletOwnedMdocEngagement.start()
        let reader = try TestReaderSession(engagement: engagement)
        let request = signed ? try reader.signedRequest(pki) : TestReaderSession.unsignedRequest()
        let establishment = try reader.establishment(request)
        let sent = SentMessages()
        let reason = await MainActor.run { () -> MdocRefusalReason? in
            guard let model = try? makeModel(pool: pool, roots: roots, policy: policy) else { return nil }
            return refusal {
                _ = try model.openIncomingBlePresentation(engagement, sessionEstablishment: establishment, sendMessage: sent.append)
            }
        }
        #expect(reason == expected)
        #expect(sent.values == [termination])
        #expect(engagement.isConsumed)
        #expect(pool.remainingCount == 1)
    }
}

@Test func round1H2RequestMustCarryExactlyOneDocRequestAndNoRetention() throws {
    let pki = try TestReaderPKI()
    let policy = try pki.accessPolicy()
    let reader = try TestReaderSession(engagement: try WalletOwnedMdocEngagement.start())
    #expect(refusal { _ = try MdocDeviceRequestVerifier.parse(
        reader.twoDocRequests(pki), sessionTranscript: reader.transcript,
        trustedReaderRoots: [pki.rootDER], readerAccessPolicy: policy) } == .multipleDocRequests)
    let retaining = try reader.signedRequest(pki, items: TestReaderSession.ageItems(intentToRetain: true))
    let inspected = try MdocDeviceRequestVerifier.inspect(
        retaining, sessionTranscript: reader.transcript,
        trustedReaderRoots: [pki.rootDER], readerAccessPolicy: policy)
    #expect(inspected.anyIntentToRetain)
    #expect(inspected.intentToRetain[DisclosureMinimizer.ageDocumentType]?[DisclosureMinimizer.ageAttribute] == true)
    #expect(refusal { _ = try MdocDeviceRequestVerifier.parse(
        retaining, sessionTranscript: reader.transcript,
        trustedReaderRoots: [pki.rootDER], readerAccessPolicy: policy) } == .intentToRetain)
    let unknownKey = CborEncoding.map([
        (CborEncoding.text("version"), CborEncoding.text("1.0")),
        (CborEncoding.text("docRequests"), CborEncoding.array()),
        (CborEncoding.text("extra"), CborEncoding.integer(1)),
    ])
    #expect(refusal { _ = try MdocDeviceRequestVerifier.parse(
        unknownKey, sessionTranscript: reader.transcript,
        trustedReaderRoots: [pki.rootDER], readerAccessPolicy: policy) } == .malformed)
}

@Test func round1H2ResponseUsesMsoDocTypeAndReleasesOnlyRequestedConsentedItems() throws {
    let pki = try TestReaderPKI()
    let policy = try pki.accessPolicy()
    let engagement = try WalletOwnedMdocEngagement.start()
    let reader = try TestReaderSession(engagement: engagement)
    let pending = try engagement.openIncomingSessionEstablishment(
        reader.establishment(reader.signedRequest(pki)), trustedReaderRoots: [pki.rootDER], readerAccessPolicy: policy)
    defer { pending.close() }
    let richIssuerSigned = testIssuerSigned(elements: [
        (DisclosureMinimizer.ageAttribute, Data([0xF5])),
        ("resident_marker", CborEncoding.text("resident-secret-marker")),
    ])
    let holderKey = try WalletECDSA.generate()
    let response = try pending.buildSignedDeviceResponse(issuerSigned: richIssuerSigned) {
        try WalletECDSA.signRaw($0, with: holderKey)
    }
    #expect(!response.contains(Data("resident-secret-marker".utf8)))
    #expect(!response.contains(Data("resident_marker".utf8)))
    #expect(response.contains(Data(DisclosureMinimizer.ageAttribute.utf8)))
    #expect(response.contains(Data("issuer-auth-marker".utf8)))

    // No consent for the requested item: nothing is released.
    #expect(refusal { _ = try pending.buildSignedDeviceResponse(issuerSigned: richIssuerSigned, consentedElements: [:]) {
        try WalletECDSA.signRaw($0, with: holderKey)
    } } == .elementNotAvailable)

    // The reader's docType is never echoed: a mismatching MSO docType is refused.
    let mdlRequest = ParsedMdocDeviceRequest(
        version: "1.0", docType: "org.iso.18013.5.1.mDL",
        requestedElements: ["org.iso.18013.5.1": ["age_over_18"]],
        readerAuthPresent: true, readerAuthVerified: true, readerIdentity: "Reader")
    #expect(refusal { _ = try MdocDeviceResponseBuilder.build(
        request: mdlRequest, issuerSigned: testIssuerSigned(), sessionTranscript: reader.transcript
    ) { try WalletECDSA.signRaw($0, with: holderKey) } } == .docTypeMismatch)
    #expect(try MdocDeviceResponseBuilder.issuerSignedDocType(testIssuerSigned(docType: "org.iso.18013.5.1.mDL")) == "org.iso.18013.5.1.mDL")

    // An unverified request can never produce a response.
    let unverified = ParsedMdocDeviceRequest(
        version: "1.0", docType: DisclosureMinimizer.ageDocumentType,
        requestedElements: [DisclosureMinimizer.ageDocumentType: [DisclosureMinimizer.ageAttribute]],
        readerAuthPresent: false, readerAuthVerified: false, readerAuthFailure: .readerAuthAbsent)
    #expect(refusal { _ = try MdocDeviceResponseBuilder.build(
        request: unverified, issuerSigned: testIssuerSigned(), sessionTranscript: reader.transcript
    ) { try WalletECDSA.signRaw($0, with: holderKey) } } == .readerAuthAbsent)

    // A malformed signature is a typed signing failure.
    #expect(refusal { _ = try MdocDeviceResponseBuilder.build(
        request: pending.parsedRequest, issuerSigned: testIssuerSigned(), sessionTranscript: reader.transcript
    ) { _ in Data(repeating: 1, count: 12) } } == .signingFailed)
}

@Test @MainActor func round1M1PoolIsCheckedBeforeConsentAndNeverYieldsAnEmptyResponse() async throws {
    let pki = try TestReaderPKI()

    func open(_ model: WalletViewModel, items: Data = TestReaderSession.ageItems()) throws -> (IncomingMdocSessionRequest?, MdocRefusalReason?, [Data]) {
        let engagement = try WalletOwnedMdocEngagement.start()
        let reader = try TestReaderSession(engagement: engagement)
        let establishment = try reader.establishment(reader.signedRequest(pki, items: items))
        let sent = SentMessages()
        do {
            let pending = try model.openIncomingBlePresentation(engagement, sessionEstablishment: establishment, sendMessage: sent.append)
            return (pending, nil, sent.values)
        } catch let refused as MdocRequestRefused {
            return (nil, refused.reason, sent.values)
        }
    }

    // Empty pool: refused before consent.
    let policy = try pki.accessPolicy(allowedAttributes: [DisclosureMinimizer.ageAttribute, "family_name"])
    let empty = try makeModel(pool: PidBatchPool(lowWaterMark: 0), roots: [pki.rootDER], policy: policy)
    let (none, emptyReason, emptySent) = try open(empty)
    #expect(none == nil)
    #expect(emptyReason == .credentialUnavailable)
    #expect(emptySent == [termination])

    // Expired-only pool behaves as empty.
    let expiredPool = PidBatchPool(lowWaterMark: 0)
    try expiredPool.addBatch([pidInstance("expired", validFor: -60)])
    #expect(!expiredPool.hasAvailable(at: Date()))
    #expect(try open(try makeModel(pool: expiredPool, roots: [pki.rootDER], policy: policy)).1 == .credentialUnavailable)

    // Wider request and a different docType are refused before consent.
    let pool = PidBatchPool(lowWaterMark: 0)
    try pool.addBatch([pidInstance("m1")])
    let model = try makeModel(pool: pool, roots: [pki.rootDER], policy: policy)
    let wider = TestReaderSession.ageItems(elements: [DisclosureMinimizer.ageAttribute, "family_name"])
    #expect(try open(model, items: wider).1 == .elementNotAvailable)
    let mdl = TestReaderSession.ageItems(docType: "org.iso.18013.5.1.mDL")
    #expect(try open(model, items: mdl).1 == .docTypeMismatch)
    #expect(pool.remainingCount == 1)

    // Pool drained between consent and Allow: termination only, no `{version, status: 0}`.
    let (pendingOptional, openReason, openSent) = try open(model)
    #expect(openReason == nil && openSent.isEmpty)
    let pending = try #require(pendingOptional)
    defer { pending.close() }
    pool.clear()
    var sent: [Data] = []
    var signed = false
    #expect(refusal {
        try model.approveIncomingBlePresentation(
            pending, deviceSecured: true,
            signDeviceAuth: { _, _ in signed = true; return Data(repeating: 1, count: 64) },
            sendMessage: { sent.append($0) })
    } == .credentialUnavailable)
    #expect(sent == [termination])
    #expect(!signed)
}

@Test @MainActor func round1L2AllowWithoutScreenLockIsRefusedWithoutConsumingThePid() async throws {
    let pki = try TestReaderPKI()
    let pool = PidBatchPool(lowWaterMark: 0)
    try pool.addBatch([pidInstance("l2")])
    let model = try makeModel(pool: pool, roots: [pki.rootDER], policy: try pki.accessPolicy())
    let engagement = try WalletOwnedMdocEngagement.start()
    let reader = try TestReaderSession(engagement: engagement)
    let pending = try model.openIncomingBlePresentation(
        engagement, sessionEstablishment: try reader.establishment(reader.signedRequest(pki)), sendMessage: { _ in })
    defer { pending.close() }
    var sent: [Data] = []
    #expect(refusal {
        try model.approveIncomingBlePresentation(
            pending, deviceSecured: false,
            signDeviceAuth: { _, _ in Data(repeating: 1, count: 64) },
            sendMessage: { sent.append($0) })
    } == .screenLockRequired)
    #expect(sent == [termination])
    #expect(pool.remainingCount == 1)
    #expect(pool.consumedCount == 0)
}

@Test func round1L1SessionTranscriptKeepsReceivedEReaderKeyBytesWithKidAndAlg() throws {
    let pki = try TestReaderPKI()
    let engagement = try WalletOwnedMdocEngagement.start()
    let reader = try TestReaderSession(engagement: engagement) { key in
        [
            (CborEncoding.integer(1), CborEncoding.integer(2)),
            (CborEncoding.integer(2), CborEncoding.bytes(Data("reader-kid".utf8))),
            (CborEncoding.integer(3), CborEncoding.integer(-25)),
            (CborEncoding.integer(-1), CborEncoding.integer(1)),
            (CborEncoding.integer(-2), CborEncoding.bytes(key.x)),
            (CborEncoding.integer(-3), CborEncoding.bytes(key.y)),
        ]
    }
    let pending = try engagement.openIncomingSessionEstablishment(
        reader.establishment(reader.signedRequest(pki)), trustedReaderRoots: [pki.rootDER], readerAccessPolicy: try pki.accessPolicy())
    defer { pending.close() }
    #expect(pending.sessionTranscript == reader.transcript)
    #expect(pending.sessionTranscript.contains(Data("reader-kid".utf8)))
    let holderKey = try WalletECDSA.generate()
    let response = try pending.buildSignedDeviceResponse(issuerSigned: testIssuerSigned()) {
        try WalletECDSA.signRaw($0, with: holderKey)
    }
    #expect(try reader.decryptDeviceResponse(pending.encryptResponse(response)) == response)

    // Duplicate COSE_Key labels are refused before any session is established.
    let duplicateEngagement = try WalletOwnedMdocEngagement.start()
    let duplicate = try TestReaderSession(engagement: duplicateEngagement) { key in
        [
            (CborEncoding.integer(1), CborEncoding.integer(2)),
            (CborEncoding.integer(-1), CborEncoding.integer(1)),
            (CborEncoding.integer(-2), CborEncoding.bytes(key.x)),
            (CborEncoding.integer(-2), CborEncoding.bytes(key.x)),
            (CborEncoding.integer(-3), CborEncoding.bytes(key.y)),
        ]
    }
    #expect(refusal { _ = try duplicateEngagement.openIncomingSessionEstablishment(
        duplicate.establishment(duplicate.signedRequest(pki)), trustedReaderRoots: [pki.rootDER]) } == .malformed)
    #expect(!duplicateEngagement.isConsumed)
}

@Test @MainActor func round1H2PidIssuanceHelperAdmitsOnlyValidPidBatchesIntoThePool() async throws {
    let issuer = try TestMdocIssuer()
    let keys = MemoryCredentialKeys()
    let statusURI = "https://status.example/pid"
    func instance(_ id: String, validFor: TimeInterval = 3600,
                  sign: (WalletECPublicKey) throws -> Data) throws -> SingleUsePidInstance {
        let key = try keys.generate(alias: "alias-" + id)
        return SingleUsePidInstance(instanceID: id, keyAlias: "alias-" + id, statusIndex: 1,
                                    encodedCredential: try sign(key), validUntil: Date().addingTimeInterval(validFor),
                                    statusURI: statusURI)
    }
    let pool = PidBatchPool(lowWaterMark: 0)
    let gateway = try SyntheticDemoGateway()
    let model = WalletViewModel(demo: gateway, live: gateway, locale: .en, pidBatchPool: pool,
                                issuerTrustRoots: [issuer.rootDER], pidDeviceKey: { keys.publicKey(alias: $0) })
    #expect(try model.storeIssuedPidBatch([
        instance("issued-1") { try issuer.issuerSigned(deviceKey: $0, status: (1, statusURI)) },
        instance("issued-2") { try issuer.issuerSigned(deviceKey: $0, status: (1, statusURI)) },
    ]) == 2)
    #expect(pool.remainingCount == 2)

    // Wrong docType, stale, fake signature, foreign issuer, DS without the mdoc EKU, MSO bound to
    // another key, tampered element value and a missing hardware key are each refused.
    #expect(throws: PidBatchPoolError.invalidInstance("wrong-doc")) {
        try model.storeIssuedPidBatch([try instance("wrong-doc") {
            try issuer.issuerSigned(docType: MdocIssuerSignedVerifier.mdlDocType, deviceKey: $0, status: (1, statusURI)) }])
    }
    #expect(throws: PidBatchPoolError.invalidInstance("stale")) {
        try model.storeIssuedPidBatch([try instance("stale", validFor: -1) { try issuer.issuerSigned(deviceKey: $0, status: (1, statusURI)) }])
    }
    #expect(throws: PidBatchPoolError.invalidInstance("fake")) {
        try model.storeIssuedPidBatch([try instance("fake") { _ in testIssuerSigned() }])
    }
    let foreign = try TestMdocIssuer()
    #expect(throws: PidBatchPoolError.invalidInstance("foreign")) {
        try model.storeIssuedPidBatch([try instance("foreign") { try foreign.issuerSigned(deviceKey: $0, status: (1, statusURI)) }])
    }
    let noEKU = try TestMdocIssuer(documentSignerEKU: false)
    let noEKUModel = WalletViewModel(demo: gateway, live: gateway, locale: .en, pidBatchPool: pool,
                                     issuerTrustRoots: [noEKU.rootDER], pidDeviceKey: { keys.publicKey(alias: $0) })
    #expect(throws: PidBatchPoolError.invalidInstance("no-eku")) {
        try noEKUModel.storeIssuedPidBatch([try instance("no-eku") { try noEKU.issuerSigned(deviceKey: $0, status: (1, statusURI)) }])
    }
    let other = try WalletECDSA.generate()
    #expect(throws: PidBatchPoolError.invalidInstance("other-key")) {
        try model.storeIssuedPidBatch([try instance("other-key") { _ in try issuer.issuerSigned(deviceKey: other.publicKey, status: (1, statusURI)) }])
    }
    #expect(throws: PidBatchPoolError.invalidInstance("tampered")) {
        try model.storeIssuedPidBatch([try instance("tampered") { try issuer.issuerSigned(deviceKey: $0, status: (1, statusURI), tamperElement: true) }])
    }
    let orphan = SingleUsePidInstance(instanceID: "orphan", keyAlias: "missing", statusIndex: 1,
                                      encodedCredential: try issuer.issuerSigned(deviceKey: other.publicKey, status: (1, statusURI)),
                                      validUntil: Date().addingTimeInterval(3600), statusURI: statusURI)
    #expect(throws: PidBatchPoolError.invalidInstance("orphan")) { try model.storeIssuedPidBatch([orphan]) }
    // One bad instance rejects the whole batch.
    #expect(throws: PidBatchPoolError.invalidInstance("bad")) {
        try model.storeIssuedPidBatch([
            try instance("good") { try issuer.issuerSigned(deviceKey: $0, status: (1, statusURI)) },
            try instance("bad") { _ in testIssuerSigned() },
        ])
    }
    // No configured issuer root admits nothing.
    let untrusted = WalletViewModel(demo: gateway, live: gateway, locale: .en, pidBatchPool: pool,
                                    pidDeviceKey: { keys.publicKey(alias: $0) })
    #expect(throws: PidBatchPoolError.invalidInstance("unrooted")) {
        try untrusted.storeIssuedPidBatch([try instance("unrooted") { try issuer.issuerSigned(deviceKey: $0, status: (1, statusURI)) }])
    }
    #expect(throws: PidBatchPoolError.emptyBatch) { try model.storeIssuedPidBatch([]) }
    #expect(pool.remainingCount == 2)
}


@Test func readerX5ChainRejectsSingletonArray() throws {
    let signer = try TestMdocIssuer()
    #expect(try MdocDeviceRequestVerifier.parseX5Chain(CborEncoding.bytes(signer.leafDER)) == [signer.leafDER])
    #expect(throws: WalletContractError.self) {
        try MdocDeviceRequestVerifier.parseX5Chain(CborEncoding.array(CborEncoding.bytes(signer.leafDER)))
    }
}
