import Foundation
import Testing
@testable import IOSWalletCore

@Test func mdocEngagementCanEstablishOnlyOnce() throws {
    let engagement = try WalletOwnedMdocEngagement.start()
    let reader = try WalletECDSA.generate().publicKey
    let session = try engagement.establish(readerSessionPublicKey: reader)
    _ = try session.encryptDeviceResponse(Data("device response".utf8))
    #expect(throws: WalletContractError.self) {
        try engagement.establish(readerSessionPublicKey: reader)
    }
    let differentReader = try WalletECDSA.generate().publicKey
    #expect(throws: WalletContractError.self) {
        try engagement.establish(readerSessionPublicKey: differentReader)
    }
}

@Test func concurrentMdocEstablishmentHasExactlyOneWinner() async throws {
    let engagement = try WalletOwnedMdocEngagement.start()
    let reader = try WalletECDSA.generate().publicKey
    let successes = await withTaskGroup(of: Bool.self, returning: Int.self) { group in
        for _ in 0..<32 {
            group.addTask {
                do {
                    let session = try engagement.establish(readerSessionPublicKey: reader)
                    _ = try session.encryptReaderRequest(Data("reader request".utf8))
                    return true
                } catch { return false }
            }
        }
        var successes = 0
        for await succeeded in group where succeeded { successes += 1 }
        return successes
    }
    #expect(successes == 1)
}

#if os(Linux)
@_silgen_name("d2i_ESS_SIGNING_CERT_V2")
private func decodeESSCertificateV2(_ result: UnsafeMutablePointer<OpaquePointer?>?,
                                    _ input: UnsafeMutablePointer<UnsafePointer<UInt8>?>, _ length: Int) -> OpaquePointer?

@_silgen_name("ESS_SIGNING_CERT_V2_free")
private func freeESSCertificateV2(_ decoded: OpaquePointer)

private func opensslAcceptsESSCertificateV2(_ der: Data) -> Bool {
    der.withUnsafeBytes { bytes in
        guard let start = bytes.bindMemory(to: UInt8.self).baseAddress else { return false }
        var cursor: UnsafePointer<UInt8>? = start
        guard let value = decodeESSCertificateV2(nil, &cursor, der.count) else { return false }
        defer { freeESSCertificateV2(value) }
        return cursor == start.advanced(by: der.count)
    }
}

@Test func exportedPadesSigningCertificateV2DecodesWithOpenSSL() async throws {
    let date = Date(timeIntervalSince1970: 1_800_000_000)
    let gateway = try SyntheticDemoGateway(clock: { date })
    let signer = try await activate(gateway)
    let review = try await gateway.reviewSigning()
    let result = try await gateway.sign(reviewID: review.id, authorization: signer.evidence(review.id))
    let parsed = try inspectPades(result.pdf, expectedDate: "20270115080000")
    #expect(opensslAcceptsESSCertificateV2(parsed.signingCertificateV2DER))
    let oldStructure = DerEncoding.sequence(DerEncoding.sequence(DerEncoding.octetString(Data(repeating: 1, count: 32))))
    #expect(!opensslAcceptsESSCertificateV2(oldStructure))
}
#endif

private let auditDate = Date(timeIntervalSince1970: 1_800_000_000)

private final class EnrollmentKeyFixture: @unchecked Sendable {
    private let lock = NSLock()
    private var keys: Set<String> = []

    func enroll(_ reference: String, staging: EnrollmentKeyStaging) throws -> WalletDeviceEvidence {
        try staging.withStagedKey(reference) {
            let evidence = try TestWalletSigner(reference: reference).evidence(reference)
            _ = lock.withLock { keys.insert(reference) }
            return evidence
        }
    }

    func delete(_ reference: String) {
        _ = lock.withLock { keys.remove(reference) }
    }

    func contains(_ reference: String) -> Bool {
        lock.withLock { keys.contains(reference) }
    }
}

@Test func abandonedActivationDeletesStagedKeysOnCancelAndBootstrapFailure() async throws {
    let storage = MemoryWalletStorage()
    let keychain = EnrollmentKeyFixture()
    let staging = EnrollmentKeyStaging(storage: storage, deleteKey: keychain.delete)
    let gateway = try SyntheticDemoGateway(storage: storage, enrollmentKeys: staging, clock: { auditDate })

    let cancelled = try await gateway.beginActivation()
    try await gateway.submitDeviceEvidence(keychain.enroll(cancelled, staging: staging))
    try await gateway.cancelActivation()
    #expect(!keychain.contains(cancelled))
    #expect(throws: WalletIssue.requestExpired) { try keychain.enroll(cancelled, staging: staging) }

    let failed = try await gateway.beginActivation()
    try await gateway.submitDeviceEvidence(keychain.enroll(failed, staging: staging))
    try await gateway.confirmRecovery()
    await #expect(throws: WalletIssue.bootstrapFailed) { try await gateway.finishActivation(failBootstrap: true) }
    #expect(!keychain.contains(failed))

    let interrupted = try await gateway.beginActivation()
    try await gateway.submitDeviceEvidence(keychain.enroll(interrupted, staging: staging))
    await gateway.clearSession()
    #expect(!keychain.contains(interrupted))

    let uncommitted = try await gateway.beginActivation()
    try await gateway.submitDeviceEvidence(keychain.enroll(uncommitted, staging: staging))
    try await gateway.confirmRecovery()
    storage.failSave(.vault, true)
    await #expect(throws: WalletIssue.storage) { try await gateway.finishActivation(failBootstrap: false) }
    #expect(!keychain.contains(uncommitted))
    #expect(await gateway.snapshot().units.isEmpty)
    let markers = try #require(try storage.load(.enrollmentKeys))
    #expect(try JSONDecoder().decode([String].self, from: markers).isEmpty)
}

@Test func enrolledKeysSurviveReconciliationAndAbandonedKeysAreRemoved() async throws {
    let storage = MemoryWalletStorage()
    let keychain = EnrollmentKeyFixture()
    let staging = EnrollmentKeyStaging(storage: storage, deleteKey: keychain.delete)
    let gateway = try SyntheticDemoGateway(storage: storage, enrollmentKeys: staging, clock: { auditDate })
    let committed = try await gateway.beginActivation()
    try await gateway.submitDeviceEvidence(keychain.enroll(committed, staging: staging))
    try await gateway.confirmRecovery()
    storage.failSave(.enrollmentKeys, true)
    try await gateway.finishActivation(failBootstrap: false)
    storage.failSave(.enrollmentKeys, false)

    let cancelled = try await gateway.beginSecondDevice().challenge
    _ = try keychain.enroll(cancelled, staging: staging)
    await gateway.cancelSecondDevice(challenge: cancelled)
    #expect(!keychain.contains(cancelled))

    let orphan = try await gateway.beginSecondDevice().challenge
    _ = try keychain.enroll(orphan, staging: staging)
    let oldMarkers = try #require(try storage.load(.enrollmentKeys))
    #expect(Set(try JSONDecoder().decode([String].self, from: oldMarkers)) == [committed, orphan])

    let reopenedStaging = EnrollmentKeyStaging(storage: storage, deleteKey: keychain.delete)
    let reopened = try SyntheticDemoGateway(storage: storage, enrollmentKeys: reopenedStaging, clock: { auditDate })
    #expect(await reopened.snapshot().units.compactMap(\.keyReference) == [committed])
    #expect(keychain.contains(committed))
    #expect(!keychain.contains(orphan))
    let markers = try #require(try storage.load(.enrollmentKeys))
    #expect(try JSONDecoder().decode([String].self, from: markers).isEmpty)
}

@Test func committedWalletMutationRecoversItsReceiptAfterHistoryWriteFailure() async throws {
    let storage = MemoryWalletStorage()
    let gateway = try SyntheticDemoGateway(storage: storage, clock: { auditDate })
    try await activate(gateway)
    let prior = await gateway.snapshot().history
    #expect(prior.count == 1)
    let deferred = try await gateway.startMembership(issuer: .membershipA, mode: .deferred)

    storage.failHistorySave(true)
    let installed = try await gateway.finishMembership(reference: deferred.reference)
    #expect(installed.count == 1 && !installed.pending)
    #expect(try JSONDecoder().decode(DemoActivityJournal.self, from: #require(try storage.load(.history))).entries == prior)
    let pending = try JSONDecoder().decode(DemoVault.self, from: #require(try storage.load(.vault))).pendingActivity
    #expect(pending?.map(\.id) == [deferred.reference])
    let unavailable = try SyntheticDemoGateway(storage: storage, clock: { auditDate })
    #expect(await unavailable.snapshot().history.count == 2)

    storage.failHistorySave(false)
    let reopened = try SyntheticDemoGateway(storage: storage, clock: { auditDate })
    #expect(try await reopened.finishMembership(reference: deferred.reference) == installed)
    let snapshot = await reopened.snapshot()
    #expect(snapshot.documents.map(\.id) == [deferred.reference])
    #expect(Array(snapshot.history.dropFirst()) == prior)
    #expect(snapshot.history.first?.id == deferred.reference)
    #expect(snapshot.history.first?.kind == .issuance)
    #expect(snapshot.history.first?.disposition == .success)
    let reopenedAgain = try SyntheticDemoGateway(storage: storage, clock: { auditDate })
    #expect(await reopenedAgain.snapshot().history == snapshot.history)
}

final class AuditClock: @unchecked Sendable {
    private let lock = NSLock()
    private var now = auditDate

    func read() -> Date { lock.withLock { now } }
    func set(_ date: Date) { lock.withLock { now = date } }
}

private final class CapturedPresentation: @unchecked Sendable {
    private let lock = NSLock()
    private var wire: Data?
    let recipient: WalletECDSAKey

    init() throws { recipient = try WalletECDSA.generate() }

    func capture(_ consent: WalletConsent, _ selected: Set<String>) throws {
        let encrypted = try DemoPresentation.encrypt(consent, selected: selected, recipient: recipient.publicKey)
        lock.withLock { wire = encrypted }
    }

    func ciphertext() -> Data? { lock.withLock { wire } }
}

@Test @MainActor func consentDisplaysCredentialValuesInBothLanguagesAndRejectsExpiredOrAlteredPID() async throws {
    let storage = MemoryWalletStorage()
    let clock = AuditClock()
    let captured = try CapturedPresentation()
    let gateway = try SyntheticDemoGateway(storage: storage, clock: clock.read, consumePresentation: captured.capture)
    try await activate(gateway)
    try await issuePID(gateway)
    let model = WalletViewModel(demo: gateway, live: gateway)

    for locale in WalletLocale.allCases {
        model.state.locale = locale
        await model.beginDisclosure(.standard)
        let consent = try #require(model.state.disclosure)
        for claim in consent.claims.keys { model.setClaim(claim, enabled: true) }
        #expect(await model.decideDisclosure(allow: true))
        let wire = try #require(captured.ciphertext())
        let decrypted = try decryptAuditPresentation(wire, recipient: captured.recipient)
        #expect(consent.claims.mapValues { $0.displayValue(locale: locale) } == decrypted)
        let pid = try #require(model.state.snapshot.documents.first)
        let fullPIDClaims = try #require(model.state.snapshot.documentClaims[pid.id])
        #expect(Set(fullPIDClaims.keys) == DemoPIDIssuer.allClaims)
        #expect(Set(consent.claims.keys) == DemoPIDIssuer.disclosureClaims)
        for (key, value) in consent.claims {
            #expect(fullPIDClaims[key] == value)
        }
    }

    let pid = try #require(await gateway.snapshot().documents.first)
    clock.set(pid.expires.addingTimeInterval(-1))
    let expiring = try await gateway.requestDisclosure(.standard)
    clock.set(pid.expires)
    #expect(!pid.isValid(at: clock.read()))
    await #expect(throws: WalletIssue.requestExpired) {
        try await gateway.decideDisclosure(id: expiring.id, selected: Set(expiring.claims.keys), allow: true)
    }
    #expect(try await gateway.beginPID(.standard) == .mdocPending)
    #expect(try await gateway.advancePID() == .sdJWTPending)
    #expect(try await gateway.advancePID() == .pairPending)
    #expect(await gateway.snapshot().documents.first(where: { $0.kind == .pid })?.id == pid.id)
    #expect(try await gateway.advancePID() == .active)
    #expect(await gateway.snapshot().documents.map(\.kind) == [.pid, .age])
    let refreshedPID = try #require(await gateway.snapshot().documents.first(where: { $0.kind == .pid }))
    #expect(refreshedPID.id != pid.id)

    let configuration = try #require(PIDContract.configurationByFormat[.sdJWTVC])
    var vault = try JSONDecoder().decode(DemoVault.self, from: #require(try storage.load(.vault)))
    let original = try #require(vault.pidFormats[configuration])
    var segments = String(decoding: original, as: UTF8.self).components(separatedBy: "~")
    segments[1] = try WalletEncoding.base64URL(CanonicalJSON.encode(["salt", "family_name", "Altered"]))
    let altered = Data(segments.joined(separator: "~").utf8)
    let issuer = try #require(vault.pidIssuerSPKI)
    #expect(throws: WalletIssue.invalidSignature) { try DemoCredentialProjection.pid(altered, issuerSPKI: issuer) }
    vault.pidFormats[configuration] = altered
    try storage.save(JSONEncoder().encode(vault), partition: .vault)
    let disturbed = try SyntheticDemoGateway(storage: storage, clock: clock.read)
    await #expect(throws: WalletIssue.invalidSignature) { try await disturbed.requestDisclosure(.standard) }
    #expect(await disturbed.snapshot().documentClaims[refreshedPID.id] == nil)
}

private func decryptAuditPresentation(_ compact: Data, recipient: WalletECDSAKey) throws -> [String: String] {
    let parts = String(decoding: compact, as: UTF8.self).components(separatedBy: ".")
    try #require(parts.count == 5 && parts[1].isEmpty)
    func decode(_ value: String) throws -> Data {
        try WalletEncoding.decodeBase64URL(value, field: "audit response")
    }
    func bigEndian(_ value: Int) -> Data {
        withUnsafeBytes(of: UInt32(value).bigEndian) { Data($0) }
    }
    let header = try CanonicalJSON.parseObject(decode(parts[0]), field: "JWE header")
    let coordinates = try #require(header["epk"] as? [String: String])
    let peer = try WalletECDSA.publicKey(x: decode(#require(coordinates["x"])), y: decode(#require(coordinates["y"])))
    let secret = try WalletECDSA.sharedSecret(privateKey: recipient, peerPublicKey: peer)
    let fields = try [Data("A256GCM".utf8), decode(CanonicalJSON.string(header, "apu")),
                      decode(CanonicalJSON.string(header, "apv"))]
    let other = fields.reduce(into: Data()) { $0.append(bigEndian($1.count) + $1) }
    let key = try WalletCrypto.sha256(bigEndian(1) + secret + other + bigEndian(256))
    let plaintext = try WalletCrypto.aesGCMDecrypt(
        key: key, iv: decode(parts[2]), aad: Data(parts[0].utf8), ciphertext: decode(parts[3]), tag: decode(parts[4])
    )
    let response = try CanonicalJSON.parseObject(plaintext, field: "presentation response")
    let tokens = try #require(response["vp_token"] as? [String: [String]])
    let token = try #require(tokens["pid"]?.first)
    let segments = token.components(separatedBy: ".")
    try #require(segments.count == 3)
    let claims = try CanonicalJSON.parseObject(decode(segments[1]), field: "disclosed claims")
    return try #require(claims["claims"] as? [String: String])
}

@Test func signedGatewayPDFPassesIndependentInspectionAndRejectsTampering() async throws {
    let gateway = try SyntheticDemoGateway(clock: { auditDate })
    let signer = try await activate(gateway)
    let review = try await gateway.reviewSigning()
    let result = try await gateway.sign(reviewID: review.id, authorization: signer.evidence(review.id))
    let date = "20270115080000"
    #expect(result.validation == .valid && result.assurance == .none)
    #expect(result.digest == (try WalletEncoding.sha256Hex(result.pdf)))
    #expect(try inspectPades(result.pdf, expectedDate: date).signatureVerified)

    let text = String(decoding: result.pdf, as: UTF8.self)
    #expect(text.contains("/AcroForm 6 0 R") && text.contains("/Annots [7 0 R]"))
    #expect(text.contains("/Fields [7 0 R]") && text.contains("/Subtype /Widget /FT /Sig"))
    var alteredRange = result.pdf
    let rangeMarker = try #require(alteredRange.range(of: Data("/ByteRange [".utf8)))
    alteredRange[rangeMarker.upperBound + 9] = 0x31
    #expect(throws: (any Error).self) { try inspectPades(alteredRange, expectedDate: date) }

    var alteredContent = result.pdf
    let sample = try #require(alteredContent.range(of: Data("Sample document".utf8)))
    alteredContent[sample.lowerBound] = 0x73
    #expect(throws: (any Error).self) { try inspectPades(alteredContent, expectedDate: date) }

    var alteredCMS = result.pdf
    let contents = try #require(alteredCMS.range(of: Data("/Contents <".utf8)))
    let end = try #require(alteredCMS[contents.upperBound...].firstIndex(of: 0x3e))
    let paddedHex = String(decoding: alteredCMS[contents.upperBound..<end], as: UTF8.self)
    let cms = try WalletEncoding.decodeHex(paddedHex, field: "inspection CMS")
    var reader = DERReader(cms)
    _ = try reader.read(tag: 0x30)
    let lastCMSNibble = contents.upperBound + 2 * reader.offset - 1
    alteredCMS[lastCMSNibble] = alteredCMS[lastCMSNibble] == 0x30 ? 0x31 : 0x30
    #expect(throws: (any Error).self) { try inspectPades(alteredCMS, expectedDate: date) }
}

@Test func enrolledKeySurvivesRestartAndRejectsForeignKeysAndOldChallenges() async throws {
    let storage = MemoryWalletStorage()
    let gateway = try SyntheticDemoGateway(storage: storage, clock: { auditDate })
    let enrolled = try await activate(gateway)
    let reopened = try SyntheticDemoGateway(storage: storage, clock: { auditDate })
    let units = await reopened.snapshot().units
    #expect(units.first?.keyReference == enrolled.reference)
    let foreign = try TestWalletSigner()
    let first = try await reopened.reviewSigning()
    await #expect(throws: WalletIssue.reauthentication) {
        try await reopened.sign(reviewID: first.id, authorization: foreign.evidence(first.id))
    }
    let oldProof = try enrolled.evidence(first.id)
    #expect(try await reopened.sign(reviewID: first.id, authorization: oldProof).validation == .valid)
    let next = try await reopened.reviewSigning()
    await #expect(throws: WalletIssue.reauthentication) {
        try await reopened.sign(reviewID: next.id, authorization: oldProof)
    }
    #expect(try await reopened.sign(reviewID: next.id, authorization: enrolled.evidence(next.id)).validation == .valid)
}

@Test func cborRetainsEightByteIntegerBoundariesAndCOSEAcceptsSlicedData() throws {
    for (integer, hex): (Int64, String) in [
        (4_294_967_295, "1affffffff"),
        (4_294_967_296, "1b0000000100000000"),
        (.max, "1b7fffffffffffffff"),
        (-4_294_967_296, "3affffffff"),
        (-4_294_967_297, "3b0000000100000000"),
        (.min, "3b7fffffffffffffff"),
    ] {
        #expect(WalletEncoding.lowercaseHex(CborEncoding.integer(integer)) == hex)
    }
    let key = try WalletECDSA.generate()
    let message = CborEncoding.integer(.max)
    let signed = try CoseSign1.signDetached(message, key: key)
    let prefixed = Data([0x00, 0x01]) + signed
    let slice = prefixed.dropFirst(2)
    #expect(slice.startIndex == 2)
    #expect(CoseSign1.verifyDetached(slice, payload: message, publicKey: key.publicKey))
    #expect(!CoseSign1.verifyDetached(slice.dropLast(), payload: message, publicKey: key.publicKey))
    #expect(!CoseSign1.verifyDetached(slice, payload: CborEncoding.integer(.min), publicKey: key.publicKey))
}

private actor SlowDisclosureGateway: WalletFlowGateway {
    private var request: CheckedContinuation<WalletConsent, Never>?
    private var waitingForStart: CheckedContinuation<Void, Never>?
    private(set) var cancellations = 0

    func requestDisclosure(_ scenario: DisclosureScenario) async throws -> WalletConsent {
        await withCheckedContinuation {
            request = $0
            waitingForStart?.resume()
            waitingForStart = nil
        }
    }

    func waitForDisclosure() async {
        guard request == nil else { return }
        await withCheckedContinuation { waitingForStart = $0 }
    }

    func completeDisclosure() throws {
        let consent = try WalletConsent(id: "test-request", relyingParty: "service.example", purpose: "testing",
                                        controller: "service.example", recipients: ["service.example"], retentionSeconds: 1,
                                        claims: ["given_name": .text("Elena")], intermediary: nil, expires: auditDate,
                                        credentialExpiresAt: auditDate)
        request?.resume(returning: consent)
        request = nil
    }

    func cancelDisclosure() async { cancellations += 1 }
    func beginPID(_ scenario: PIDScenario) async throws -> PIDTransactionState { .mdocPending }
}

@Test @MainActor func disclosureCancellationDiscardsLateResultsWhileIssuanceCanContinue() async throws {
    let gateway = SlowDisclosureGateway()
    let model = WalletViewModel(demo: gateway, live: gateway)
    let review = Task { await model.beginDisclosure(.standard) }
    await gateway.waitForDisclosure()
    #expect(model.state.isRunning(.disclosure))
    #expect(await model.perform(.issuance, { try await $0.beginPID(.standard) }) == .mdocPending)
    await model.cancelDisclosure()
    #expect(await gateway.cancellations == 1)
    #expect(!model.state.isRunning(.disclosure))
    try await gateway.completeDisclosure()
    await review.value
    #expect(model.state.disclosure == nil)
    #expect(model.state.issueCode == nil)
}
