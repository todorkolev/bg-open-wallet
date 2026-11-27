import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
import Testing
@testable import IOSWalletCore

private let now = Date(timeIntervalSince1970: 1_800_000_000)

private func demo(_ storage: any DemoWalletStorage = EphemeralDemoWalletStorage()) throws -> any WalletFlowGateway {
    try SyntheticDemoGateway(storage: storage, clock: { now })
}

struct TestWalletSigner: Sendable {
    let key: WalletECDSAKey
    let reference: String

    init(reference: String? = nil) throws {
        key = try WalletECDSA.generate()
        self.reference = try reference ?? walletReference()
    }

    func evidence(_ challenge: String) throws -> WalletDeviceEvidence {
        let message = WalletDeviceEvidence.message(challenge: challenge, keyReference: reference)
        return try WalletDeviceEvidence(publicKey: key.publicKey, signature: WalletECDSA.signDER(message, with: key),
                                        keyReference: reference)
    }

    func authorize(_ scope: WalletAuthorizationScope, on gateway: any WalletFlowGateway) async throws -> WalletDeviceEvidence {
        try await evidence(gateway.authorizationChallenge(for: scope))
    }
}

@discardableResult
func activate(_ gateway: any WalletFlowGateway) async throws -> TestWalletSigner {
    let signer = try TestWalletSigner()
    let challenge = try await gateway.beginActivation()
    try await gateway.submitDeviceEvidence(signer.evidence(challenge))
    try await gateway.confirmRecovery()
    try await gateway.finishActivation(failBootstrap: false)
    return signer
}

func issuePID(_ gateway: any WalletFlowGateway) async throws {
    #expect(try await gateway.beginPID(.standard) == .mdocPending)
    #expect(try await gateway.advancePID() == .sdJWTPending)
    #expect(try await gateway.advancePID() == .pairPending)
    #expect(await gateway.snapshot().documents.isEmpty)
    #expect(try await gateway.advancePID() == .active)
}

private func catalogue(_ key: WalletECDSAKey, issuer: DemoMembershipIssuer,
                       clock: @escaping @Sendable () -> Date = { now }) -> CatalogueAdmission {
    CatalogueAdmission(runID: "ios-wallet-demo", releaseKey: key.publicKey,
                       checkpoints: LocalCatalogueCheckpoints(), clock: clock)
}

@Test func catalogueAdmitsSignedBytesThenEnforcesCheckpointAndFailClosedRefresh() async throws {
    let key = try WalletECDSA.generate()
    let issuer = try DemoMembershipIssuer()
    let admission = catalogue(key, issuer: issuer)
    let first = try DemoCatalogue.input(releaseKey: key, membershipKeyID: issuer.keyID)
    let accepted = try await admission.refresh(first)
    #expect(accepted.checkpoint.version == 1)
    #expect(try accepted.migrationSchemaDigest == TS10Migration.schemaDigest)
    #expect(try accepted.document("state") == first.documents["state"])
    #expect(throws: CatalogueAdmissionError.unknown) { try accepted.document("unknown") }

    var mutated = first.documents
    mutated["definition"] = Data("not even JSON".utf8)
    let badDigest = CatalogueSnapshotInput(releaseManifest: first.releaseManifest, profileIndex: first.profileIndex, documents: mutated)
    await #expect(throws: CatalogueAdmissionError.digestMismatch) { try await admission.refresh(badDigest) }
    await #expect(throws: CatalogueAdmissionError.digestMismatch) { try await admission.current() }

    let unrelated = try WalletECDSA.generate()
    let invalid = try DemoCatalogue.input(releaseKey: unrelated, membershipKeyID: issuer.keyID)
    await #expect(throws: CatalogueAdmissionError.invalidSignature) { try await admission.refresh(invalid) }
    let unsupported = try DemoCatalogue.input(releaseKey: key, membershipKeyID: issuer.keyID, runID: "different")
    await #expect(throws: CatalogueAdmissionError.unknown) { try await admission.refresh(unsupported) }

    let jump = try DemoCatalogue.input(releaseKey: key, membershipKeyID: issuer.keyID, version: 3, previous: accepted.checkpoint.digest)
    await #expect(throws: CatalogueAdmissionError.conflict) { try await admission.refresh(jump) }
    let successor = try DemoCatalogue.input(releaseKey: key, membershipKeyID: issuer.keyID, version: 2, previous: accepted.checkpoint.digest)
    let second = try await admission.refresh(successor)
    await #expect(throws: CatalogueAdmissionError.rollback) { try await admission.refresh(first) }
    let withdraw = try DemoCatalogue.input(releaseKey: key, membershipKeyID: issuer.keyID, version: 3,
                                           previous: second.checkpoint.digest, state: "WITHDRAWN")
    await #expect(throws: CatalogueAdmissionError.withdrawn) { try await admission.refresh(withdraw) }
    await #expect(throws: CatalogueAdmissionError.withdrawn) { try await admission.current() }
    await #expect(throws: CatalogueAdmissionError.rollback) { try await admission.refresh(successor) }
    await #expect(throws: CatalogueAdmissionError.missing) { try await admission.refresh(nil) }
    let expired = try DemoCatalogue.input(releaseKey: key, membershipKeyID: issuer.keyID, expiresAt: "2025-01-01T00:00:00Z")
    await #expect(throws: CatalogueAdmissionError.expired) { try await admission.refresh(expired) }
}

@Test func catalogueRejectsUncommittedSnapshotAndUnknownOrMissingDocument() async throws {
    struct ConflictStore: CatalogueCheckpointStore {
        func read() throws -> CatalogueCheckpoint? { nil }
        func commit(expected: CatalogueCheckpoint?, next: CatalogueCheckpoint) throws -> Bool { false }
    }
    let key = try WalletECDSA.generate()
    let issuer = try DemoMembershipIssuer()
    let valid = try DemoCatalogue.input(releaseKey: key, membershipKeyID: issuer.keyID)
    let blocked = CatalogueAdmission(runID: "ios-wallet-demo", releaseKey: key.publicKey,
                                     checkpoints: ConflictStore(), clock: { now })
    await #expect(throws: CatalogueAdmissionError.conflict) { try await blocked.refresh(valid) }
    await #expect(throws: CatalogueAdmissionError.conflict) { try await blocked.current() }
    let policy = catalogue(key, issuer: issuer)
    var missing = valid.documents
    missing["state"] = nil
    await #expect(throws: CatalogueAdmissionError.missing) {
        try await policy.refresh(.init(releaseManifest: valid.releaseManifest, profileIndex: valid.profileIndex, documents: missing))
    }
    var extra = valid.documents
    extra["unknown"] = Data("{}".utf8)
    await #expect(throws: CatalogueAdmissionError.unknown) {
        try await policy.refresh(.init(releaseManifest: valid.releaseManifest, profileIndex: valid.profileIndex, documents: extra))
    }
}

@Test func ts10CompactWireRoundTripRecordsFullAndMetadataOutcomes() async throws {
    let key = try WalletECDSA.generate()
    let issuer = try DemoMembershipIssuer()
    let policy = catalogue(key, issuer: issuer)
    let admitted = try await policy.refresh(DemoCatalogue.input(releaseKey: key, membershipKeyID: issuer.keyID))
    let store = LocalMigrationInventory()
    let history = LocalHistoryStore(minimumRetention: .unknown)
    let migration = TS10Migration(catalogue: admitted, trust: issuer, destination: store, history: history, clock: { now })
    let bound = MigrationCredentialInfo(credentialIdentifier: "eu.europa.ec.eudi.pid.1", format: "mso_mdoc",
        issuerIdentifier: [.init(type: "issuer_uri", identifier: "https://pid.bg-open-wallet.test")],
        issuerType: "PIDProvider", issuerName: "Synthetic PID", supplyPointURL: "https://pid.bg-open-wallet.test")
    let jwt = try issuer.issue(issuer: .membershipA, expires: now.addingTimeInterval(3_600))
    var pass = Data("synthetic migration password".utf8)
    let originalPassword = pass
    var random = OSRandomOctets()
    let exported = try migration.export(transactionID: walletReference(), items: [
        .init(info: bound, deviceBound: true, credential: Data("PRIVATE-KEY-SENTINEL".utf8)),
        .init(info: issuer.info(for: .membershipA), deviceBound: false, choice: .fullTransfer, credential: jwt),
    ], password: &pass, random: &random, authorize: { $0.count == 2 })
    #expect(pass.isEmpty)
    #expect(try exported.ownerLock.objectSHA256 == WalletEncoding.sha256Hex(exported.encryptedBytes))
    let parts = String(decoding: exported.encryptedBytes, as: UTF8.self).split(separator: ".").map(String.init)
    #expect(parts.count == 5)
    let header = try CanonicalJSON.parseObject(WalletEncoding.decodeBase64URL(parts[0], field: "header"), field: "header")
    #expect(Set(header.keys) == ["alg", "enc", "p2s", "p2c"])
    #expect(header["alg"] as? String == "PBES2-HS256+A128KW")
    #expect(header["enc"] as? String == "A128GCM")
    #expect(try CanonicalJSON.integer(header, "p2c") == 600_000)
    let salt = try WalletEncoding.decodeBase64URL(CanonicalJSON.string(header, "p2s"), field: "salt")
    let kek = try SyntheticHistoryExport.deriveFixtureKey(passwordUTF8: originalPassword, p2s: salt)
    let wire = try parts.dropFirst().map { try WalletEncoding.decodeBase64URL($0, field: "wire") }
    let clear = try WalletCrypto.aesGCMDecrypt(key: WalletCrypto.aesUnwrap(key: kek, wrappedKey: wire[0]),
                                              iv: wire[1], aad: Data(parts[0].utf8), ciphertext: wire[2], tag: wire[3])
    #expect(!String(decoding: clear, as: UTF8.self).contains("PRIVATE-KEY-SENTINEL"))
    let payload = try CanonicalJSON.parseObject(clear, field: "migration")
    #expect(Set(payload.keys) == ["listOfCredentials", "nonDeviceBoundCredentials", "transactionLog"])
    #expect((payload["transactionLog"] as? [String])?.isEmpty == true)

    pass = originalPassword
    let result = try migration.importBytes(transactionID: walletReference(), compact: exported.encryptedBytes,
                                           ownerLock: exported.ownerLock, password: &pass)
    #expect(pass.isEmpty)
    #expect(result.disposition == .pending)
    #expect(result.items.map(\.disposition) == [.pending, .success])
    #expect(result.items.first?.reason == .reissuanceRequired)
    #expect(store.reissuance(for: exported.ownerLock.objectSHA256, position: 0) == bound)
    #expect(store.credential(for: exported.ownerLock.objectSHA256, position: 0) == nil)
    #expect(store.credential(for: exported.ownerLock.objectSHA256, position: 1) == jwt)
    #expect(history.count() == 2)
    #expect(history.records().last?.payload.nonCompletionReason == MigrationReason.partialImport.rawValue)
}

@Test func ts10RejectsIncorrectPasswordOwnerLockBoundTransferOversizeAndCancellation() async throws {
    let key = try WalletECDSA.generate()
    let issuer = try DemoMembershipIssuer()
    let admitted = try await catalogue(key, issuer: issuer).refresh(DemoCatalogue.input(releaseKey: key, membershipKeyID: issuer.keyID))
    let inventory = LocalMigrationInventory()
    let history = LocalHistoryStore(minimumRetention: .unknown)
    let codec = TS10Migration(catalogue: admitted, trust: issuer, destination: inventory, history: history, clock: { now })
    var rng = OSRandomOctets()
    let good = Data("migration passphrase".utf8)
    var pass = good
    let x = try codec.export(transactionID: walletReference(), items: [], password: &pass, random: &rng, authorize: { _ in true })
    pass = Data("another wrong passphrase".utf8)
    #expect(throws: MigrationReason.authenticationFailed) {
        try codec.importBytes(transactionID: walletReference(), compact: x.encryptedBytes, ownerLock: x.ownerLock, password: &pass)
    }
    #expect(pass.isEmpty)
    pass = good
    #expect(throws: MigrationReason.ownerLockMismatch) {
        try codec.importBytes(transactionID: walletReference(), compact: Data([0]), ownerLock: x.ownerLock, password: &pass)
    }
    #expect(pass.isEmpty)
    pass = good
    #expect(throws: MigrationReason.tooLarge) {
        try codec.importStream(transactionID: walletReference(), ownerLock: x.ownerLock, password: &pass, read: { limit in
            #expect(limit == 2_097_153)
            return Data(count: limit)
        })
    }
    #expect(pass.isEmpty)
    pass = good
    #expect(throws: MigrationReason.cancelled) {
        try codec.importBytes(transactionID: walletReference(), compact: x.encryptedBytes,
                              ownerLock: x.ownerLock, password: &pass, cancelled: { true })
    }
    #expect(pass.isEmpty)
    pass = good
    #expect(throws: MigrationReason.invalidSchema) {
        try codec.export(transactionID: walletReference(),
            items: [.init(info: issuer.info(for: .membershipA), deviceBound: true, choice: .fullTransfer)],
            password: &pass, random: &rng, authorize: { _ in true })
    }
    #expect(pass.isEmpty)
    #expect(inventory.items(for: x.ownerLock.objectSHA256).isEmpty)
    #expect(history.count() == 6)
}

@Test func activationGatePIDRetrySigningAndScopedHistoryBehaveEndToEnd() async throws {
    let gateway = try demo()
    await #expect(throws: WalletIssue.activationRequired) { try await gateway.beginPID(.standard) }
    let challenge = try await gateway.beginActivation()
    try await gateway.submitDeviceEvidence(TestWalletSigner().evidence(challenge))
    await #expect(throws: WalletIssue.recoveryRequired) { try await gateway.finishActivation(failBootstrap: false) }
    try await gateway.confirmRecovery()
    await #expect(throws: WalletIssue.bootstrapFailed) { try await gateway.finishActivation(failBootstrap: true) }
    let signer = try await activate(gateway)
    #expect(try await gateway.beginPID(.invalidNonce) == .mdocPending)
    await #expect(throws: WalletIssue.invalidNonce) { try await gateway.advancePID() }
    #expect(try await gateway.advancePID() == .sdJWTPending)
    #expect(try await gateway.advancePID() == .pairPending)
    #expect(await gateway.snapshot().documents.isEmpty)
    #expect(try await gateway.advancePID() == .active)
    let age = try await gateway.issueAge()
    #expect(age.kind == .age && age.count == 30)

    let review = try await gateway.reviewSigning()
    #expect(review.pdf.starts(with: Data("%PDF-".utf8)))
    #expect(try WalletEncoding.sha256Hex(review.pdf) == review.digest)
    let result = try await gateway.sign(reviewID: review.id, authorization: signer.evidence(review.id))
    #expect(result.validation == .valid && result.assurance == .none && result.digest != review.digest)
    let record = try #require(await gateway.snapshot().history.first)
    let pass = Data("history export passphrase".utf8)
    let scope = Set([record.id])
    let cipher = try await gateway.exportHistory(scope: scope, passphrase: pass,
                                                  authorization: signer.authorize(.history(scope), on: gateway))
    #expect(try SyntheticHistoryExport.importBytes(cipher) { pass }.selectedRecordIDs == [record.id])
    await #expect(throws: WalletIssue.invalidTransition) {
        try await gateway.deleteActivity(record.id, warning: .init(shown: false, text: "warning"))
    }
    try await gateway.deleteActivity(record.id, warning: .init(shown: true, text: "consequence shown"))
    #expect(!((await gateway.snapshot()).history.contains { $0.id == record.id }))
    let handoff = try await gateway.handoff(.controller)
    #expect(handoff.disposition == .handOff && handoff.transport == .handedOff)
    #expect(try await gateway.handoff(.blockedRequest).transport == .queued)
}

@Test func signedIssuerPickerBlocksForeignAndHandlesDeferredBatchAndReissue() async throws {
    let gateway = try demo()
    #expect(Set(try await gateway.issuers()) == Set(FullIssuer.allCases))
    await #expect(throws: WalletIssue.crossBorderBlocked) {
        try await gateway.startMembership(issuer: .crossBorder, mode: .immediate)
    }
    try await activate(gateway)
    let deferred = try await gateway.startMembership(issuer: .membershipA, mode: .deferred)
    #expect(deferred.pending && deferred.count == 0)
    #expect(await gateway.snapshot().documents.isEmpty)
    #expect(try await gateway.finishMembership(reference: deferred.reference).count == 1)
    #expect(try await gateway.finishMembership(reference: deferred.reference).count == 1)
    #expect(try await gateway.startMembership(issuer: .membershipB, mode: .batch).count == 2)
    #expect(try await gateway.startMembership(issuer: .membershipB, mode: .reissue).count == 1)
    #expect(await gateway.snapshot().documents.count == 2)
}

@Test func peerHolderAndVerifierRejectReplayRevocationAndEraseRawSession() async throws {
    let gateway = try demo()
    try await activate(gateway)
    await #expect(throws: WalletIssue.ageRequired) { try await gateway.startPeer() }
    try await issuePID(gateway)
    _ = try await gateway.issueAge()
    let engagement = try await gateway.startPeer()
    #expect(engagement.qrURI.hasPrefix("mdoc:"))
    #expect(try await gateway.authorizePeer(qrURI: engagement.qrURI, trust: .current, consent: true)?.ageOver18 == true)
    await #expect(throws: WalletIssue.replay) {
        try await gateway.authorizePeer(qrURI: engagement.qrURI, trust: .current, consent: true)
    }
    #expect(try await gateway.verifyFixturePeer(trust: .current).ageOver18)
    await #expect(throws: WalletIssue.peerRevoked) { try await gateway.verifyFixturePeer(trust: .revoked) }
    var peer = try PeerFlow()
    var raw = try peer.fixture(trust: .untrusted, now: now)
    #expect(!raw.isEmpty)
    #expect(throws: WalletIssue.peerUntrusted) { try peer.verify(&raw, now: now) }
    #expect(raw.isEmpty)
    var accepted = try peer.fixture(trust: .current, now: now)
    let replay = accepted
    #expect(try peer.verify(&accepted, now: now).ageOver18 && accepted.isEmpty)
    var reused = replay
    #expect(throws: WalletIssue.replay) { try peer.verify(&reused, now: now) }
    #expect(reused.isEmpty)
}

@Test func agePredicateConsumesOnceAndRespectsDenialAndPoolExhaustion() async throws {
    let gateway = try demo()
    try await activate(gateway)
    try await issuePID(gateway)
    _ = try await gateway.issueAge()
    let denied = try await gateway.beginAgePredicate()
    #expect(try await gateway.finishAgePredicate(id: denied.id, consent: false) == nil)
    for _ in 0..<30 {
        let request = try await gateway.beginAgePredicate()
        let proof = try await gateway.finishAgePredicate(id: request.id, consent: true)
        #expect(proof?.predicate == "AgeAtLeast18V1" && proof?.satisfied == true)
        await #expect(throws: WalletIssue.predicateReplay) { try await gateway.finishAgePredicate(id: request.id, consent: true) }
    }
    await #expect(throws: WalletIssue.predicateReplay) { try await gateway.beginAgePredicate() }
}

@Test func paymentSupportsFourTypesAndSeparateAuthenticationAcceptanceAndRefusal() async throws {
    let gateway = try demo()
    let signer = try await activate(gateway)
    for (index, type) in PaymentType.allCases.enumerated() {
        let scenario: PaymentScenario = index == 3 ? .unsigned : .signed
        let review = try await gateway.beginPayment(type: type, scenario: scenario)
        #expect(review.type == type && !review.fields.isEmpty)
        if scenario == .unsigned {
            await #expect(throws: WalletIssue.unsignedConfirmation) {
                try await gateway.authorizePayment(review: review, possession: signer.authorize(.payment(review.id), on: gateway),
                                                   pin: Data("482619".utf8), unsignedConfirmed: false)
            }
        }
        await #expect(throws: WalletIssue.missingFactor) {
            try await gateway.authorizePayment(review: review, possession: signer.authorize(.payment(review.id), on: gateway),
                                               pin: Data("000000".utf8), unsignedConfirmed: true)
        }
        let token = try await gateway.authorizePayment(review: review, possession: signer.authorize(.payment(review.id), on: gateway),
                                                       pin: Data("482619".utf8), unsignedConfirmed: true)
        #expect(token.reviewID == review.id)
        let status: PaymentStatus = index.isMultiple(of: 2) ? .current : .stale
        let outcome = try await gateway.acceptPayment(token, status: status)
        #expect(outcome == (status == .current ? .verifierAccepted : .verifierRefused(.stale)))
        await #expect(throws: WalletIssue.duplicateJTI) { try await gateway.acceptPayment(token, status: .current) }
    }
    await #expect(throws: WalletIssue.invalidSignature) {
        try await gateway.beginPayment(type: .payment, scenario: .invalidSignature)
    }
}

@Test func secondDeviceRejectsClonesAndThirdUnitAndDoesNotDuplicateCredentials() async throws {
    let gateway = try demo()
    let signer = try await activate(gateway)
    let newDevice = try TestWalletSigner()
    try await issuePID(gateway)
    let second = try await gateway.beginSecondDevice()
    await #expect(throws: WalletIssue.cloningForbidden) {
        try await gateway.enrollSecondDevice(challenge: second.challenge, evidence: signer.evidence(second.challenge), confirmedRecovery: true)
    }
    await #expect(throws: WalletIssue.recoveryRequired) {
        try await gateway.enrollSecondDevice(challenge: second.challenge, evidence: newDevice.evidence(second.challenge),
                                             confirmedRecovery: false)
    }
    try await gateway.enrollSecondDevice(challenge: second.challenge, evidence: newDevice.evidence(second.challenge), confirmedRecovery: true)
    let snapshot = await gateway.snapshot()
    #expect(snapshot.units.count == 2 && Set(snapshot.units.map(\.keyDigest)).count == 2 && snapshot.documents.count == 1)
    await #expect(throws: WalletIssue.maxUnits) { try await gateway.beginSecondDevice() }
}

@Test @MainActor func walletStateConsentStartsUncheckedAndBrowserUsesSeparateClaims() async throws {
    let gateway = try demo()
    try await activate(gateway)
    try await issuePID(gateway)
    let model = WalletViewModel(demo: gateway, live: LiveSyntheticHTTPGateway(transport: RefusingTransport()))
    model.open(.disclosure)
    await model.beginDisclosure(.browser)
    let request = try #require(model.state.disclosure)
    #expect(request.intermediary?.relyingPartyClaims == ["family_name", "given_name"])
    #expect(request.intermediary?.intermediaryClaims.isEmpty == true)
    #expect(model.state.selection.selected.isEmpty)
    #expect(!model.state.selection.allows)
    model.setClaim("unrequested", enabled: true)
    model.setClaim("given_name", enabled: true)
    #expect(!model.state.selection.allows)
    #expect(!(await model.decideDisclosure(allow: true)))
    model.setClaim("family_name", enabled: true)
    #expect(model.state.selection.allows)
    #expect(await model.decideDisclosure(allow: true))
    #expect(model.state.disclosure == nil)
    await model.beginDisclosure(.intermediaryMismatch)
    #expect(model.state.issueCode == "INTERMEDIARY_UNVERIFIED")
    #expect(model.state.selection.selected.isEmpty)
    await model.changeMode(.live)
    #expect(model.state.snapshot.documents.isEmpty && model.state.routes.isEmpty)
    await model.changeMode(.demo)
    #expect(model.state.snapshot.documents.count == 1)
}

@Test func migrationIntegratesAcrossIndependentWalletsAndRecordsHistory() async throws {
    let sender = try demo()
    let receiver = try demo()
    let signer = try await activate(sender)
    try await activate(receiver)
    try await issuePID(sender)
    _ = try await sender.startMembership(issuer: .membershipA, mode: .immediate)
    let docs = await sender.snapshot().documents
    let choices = Dictionary(uniqueKeysWithValues: docs.map { ($0.id, $0.kind == .membership ? MigrationChoice.fullTransfer : .metadataAndReissue) })
    let pass = Data("two separate wallets passphrase".utf8)
    let packet = try await sender.exportMigration(choices: choices, passphrase: pass,
        authorization: signer.authorize(.migration(choices), on: sender))
    let imported = try await receiver.importMigration(compact: packet.encryptedBytes, lock: packet.ownerLock, passphrase: pass)
    #expect(imported.items.map(\.disposition) == [.pending, .success])
    #expect(await sender.snapshot().history.first?.kind == .migrationExport)
    #expect(await receiver.snapshot().history.first?.kind == .migrationImport)
    #expect(await receiver.snapshot().documents.map(\.kind) == [.membership])
    _ = try await receiver.importMigration(compact: packet.encryptedBytes, lock: packet.ownerLock, passphrase: pass)
    #expect(await receiver.snapshot().documents.count == 1)
}

final class MemoryWalletStorage: DemoWalletStorage {
    private let lock = NSLock()
    nonisolated(unsafe) private var values: [DemoWalletPartition: Data] = [:]
    func load(_ partition: DemoWalletPartition) throws -> Data? { lock.withLock { values[partition] } }
    nonisolated(unsafe) private var rejectedSaves: Set<DemoWalletPartition> = []

    func failHistorySave(_ fail: Bool) { failSave(.history, fail) }

    func failSave(_ partition: DemoWalletPartition, _ fail: Bool) {
        lock.withLock {
            if fail { rejectedSaves.insert(partition) } else { rejectedSaves.remove(partition) }
        }
    }

    func save(_ bytes: Data, partition: DemoWalletPartition) throws {
        try lock.withLock {
            if rejectedSaves.contains(partition) { throw WalletIssue.storage }
            values[partition] = bytes
        }
    }
    func quarantineHistory() throws -> WalletQuarantine? {
        try lock.withLock {
            guard let bytes = values.removeValue(forKey: .history) else { return nil }
            return WalletQuarantine(digest: try WalletEncoding.sha256Hex(bytes), size: bytes.count)
        }
    }
}

@Test func corruptHistoryQuarantinesSeparatelyAcrossRestartAndPreservesCredentials() async throws {
    let storage = MemoryWalletStorage()
    let gateway = try demo(storage)
    try await activate(gateway)
    try await issuePID(gateway)
    try storage.save(Data([0x00, 0x01]), partition: .history)
    let reopened = try demo(storage)
    let snapshot = await reopened.snapshot()
    #expect(snapshot.quarantine?.size == 2)
    #expect(snapshot.history.isEmpty)
    #expect(snapshot.documents.map(\.kind) == [.pid])
}

private struct RefusingTransport: WalletHTTPTransport {
    func exchange(_ request: URLRequest, limit: Int) async throws -> WalletHTTPResponse { throw WalletIssue.liveUnavailable }
}

@Test func liveModeRefusesMissingTrustAndNeverFallsBackToDemo() async throws {
    let gateway: any WalletFlowGateway = LiveSyntheticHTTPGateway(transport: RefusingTransport())
    #expect(await gateway.snapshot() == .empty)
    await #expect(throws: WalletIssue.liveUnavailable) { try await gateway.beginActivation() }
    await #expect(throws: LiveWalletError.trustRequired) { try await gateway.issuers() }
    await #expect(throws: LiveWalletError.authorizationRequired) { try await gateway.requestDisclosure(.standard) }
}


@Test func ts10MatchesIndependentCompactVectorWithAndroidMembershipPin() async throws {
    // Independent Python cryptography fixture, using the Android DemoMigration issuer and exact TS10 JSON.
    let compact = Data("""
        eyJhbGciOiJQQkVTMi1IUzI1NitBMTI4S1ciLCJlbmMiOiJBMTI4R0NNIiwicDJjIjo2MDAwMDAsInAycyI6IkFBRUNBd1FGQmdjSUNRb0xEQTBPRHcifQ.khlOoLZ7ntfux6naBun_PFUIjWaL77Y-.EBESExQVFhcYGRob.XoyalMuAa1s3mPBHL168oa-0MPui-epA1zszptaQwA_eNm4p1Qc6iSmbSYagvT9V-fM8hZIju5NuGuP8OVu_J6KcGJOwze11VQDN3kIdqSF_j2TWXwl3B-i-l8_a7SagUBqIey-2Fp9bpY2a3W_psxU8p5BX6tYC33mybK4UxFbyGFerg4_XoXTnkn3pTo10nwyJrZLkkU_70vTZrAmSunhoeyDfKJQz2tpfouarVITT0WcxA_HQwLfNY-4IxcivhaX3eJjT6PC5y4J6m7eTaqVNdAQw5Yf8PbA00wr6aMiwu2u0tXhq96QQ0YsesEtKVtpmhe4xdE31FdHGwtQYfEEIyL1AeaMTZAuAfMEMo4cfyria82XmYLmpHkJFHpvExjj06BrL12OAYpcs5LdCVnYjY6M-nACWpAgbU4aHucKXGiBBhjMCEUBTV0x15j_xiRdMqg2htTvJ9Zksml2VDHCwlnqfrhwxl6dOsobdbP52QAAQvrGuwl2sqoH3U0eDHo_1qYhx-YmrWWVs2KUiA5BgZ3jK6k4ItZH47eeZk-9ITA91N4lnUXO9SA16uLc4kmcJlCtBS2yzeOnISeI9rRB2md_HNmXREjyepjRivjEyag28LzEfZ01hT-ny3ClFmPOOhad7SpSYlcnmCYKNOpZmjpwfuffV88IgjohqS0vj_xsewXIv4AJiQUxGblm6ffgP30-RjXQKfY8RVa-bklSSOKYtUpQkPR8mLWeg1GeQhtdGnJgUtnNSul2BQg0uRKGgLaBAZOpRsYMVjS4pi7dSHCpmG_AyqxH1BQCHvezkGWwmixAmbe1V2HW1YLEnyRpsFFA9nEpJe7oUuV7b9eTzLi--xmHqXv7Kj9O5ejgpSVZJEq32qlj19KiLe8Zmq1Qreq8ktuX1uUZxc6JGW15WG0mtSgoTrBhX4D8S9ZBQ7udy-4r76Ej4CdBQToF9t2SBdVUtWF5UAeY2TqNioaoop1rg3RBeq_h-eWpt1gDcEOQSxQI5DgQ7gHIyh6kGZ3I6No72XdiUAw91PXyri3QpMqo_KvROMLqJ9qq_kuSgHIbK44hfpnqMBOtCMWMJKNoBUeH9dPPpbUbhv1p5ZyODb4cZf_Z43yM4RVeyyeX48y3BbwLssu4vO1qLT-an-2WIZ9V3eTbjSL91HoHOKji4jHt1ezWr4vcOCfnmHDPODvqp9weZar0suF882qjI0yU.oPjUta2-oazlOmzbitd7DQ
        """.utf8)
    let jwt = Data("""
        eyJhbGciOiJFUzI1NiIsImtpZCI6Im1lbWJlcnNoaXAtY3JlZGVudGlhbC1zaWduZXIubWNnV2o1a0FRRUwwZDhUSjlPN2VfRThZcGJkRmxpYXh4dXRDNWlXRXRhQSIsInR5cCI6IkpXVCJ9.eyJleHAiOjE5MDAwMDAwMDAsImlzcyI6Imh0dHBzOi8vbWVtYmVyc2hpcC5pc3N1ZXIuYmctb3Blbi13YWxsZXQudGVzdC9zeW50aGV0aWMtbWVtYmVyc2hpcC1hIiwianRpIjoiaW9zLWFuZHJvaWQtdHMxMC12ZWN0b3IiLCJ2YyI6eyJjcmVkZW50aWFsU3ViamVjdCI6eyJtZW1iZXIiOnRydWV9LCJ0eXBlIjpbIlZlcmlmaWFibGVDcmVkZW50aWFsIiwiU3ludGhldGljTWVtYmVyc2hpcENyZWRlbnRpYWwiXX19.tUC6YdpPgfSW4PmM2l6L9hJ2cV6ctSPo5nkWdmA0TI58scyDzG8vYQafyoAPbWIS81bMtFBA6G52xPYIvzSsLQ
        """.utf8)
    let issuer = try DemoMembershipIssuer()
    #expect(issuer.keyID == "membership-credential-signer.mcgWj5kAQEL0d8TJ9O7e_E8YpbdFliaxxutC5iWEtaA")
    let key = try WalletECDSA.generate()
    let admitted = try await catalogue(key, issuer: issuer).refresh(DemoCatalogue.input(releaseKey: key, membershipKeyID: issuer.keyID))
    let inventory = LocalMigrationInventory()
    let history = LocalHistoryStore(minimumRetention: .unknown)
    let codec = TS10Migration(catalogue: admitted, trust: issuer, destination: inventory, history: history, clock: { now })
    let metadata = MigrationCredentialInfo(credentialIdentifier: "eu.europa.ec.eudi.pid.1", format: "mso_mdoc",
        issuerIdentifier: [.init(type: "synthetic", identifier: "pid")], issuerType: "PIDProvider",
        issuerName: "Synthetic Bulgarian PID Issuer", supplyPointURL: "https://pid.bg-open-wallet.test")
    var random = SequenceOctets()
    var pass = Data("TS10 sample phrase 01".utf8)
    let exported = try codec.export(transactionID: walletReference(), items: [
        .init(info: metadata, deviceBound: true),
        .init(info: issuer.info(for: .membershipA), deviceBound: false, choice: .fullTransfer, credential: jwt),
    ], password: &pass, random: &random, authorize: { _ in true })
    #expect(exported.encryptedBytes == compact && pass.isEmpty)
    pass = Data("TS10 sample phrase 01".utf8)
    let imported = try codec.importBytes(transactionID: walletReference(), compact: compact,
                                         ownerLock: exported.ownerLock, password: &pass)
    #expect(imported.items.map(\.disposition) == [.pending, .success])
    #expect(inventory.credential(for: exported.ownerLock.objectSHA256, position: 1) == jwt)
}

private struct SequenceOctets: RandomOctets {
    var offset = 0
    mutating func next(count: Int) throws -> Data {
        defer { offset += count }
        return Data((offset..<(offset + count)).map(UInt8.init))
    }
}

private actor ScriptedLiveTransport: WalletHTTPTransport {
    struct Step: Sendable {
        let service: LiveWalletService
        let path: String
        let method: String
        let status: Int
        let body: Data
        var failure: URLError.Code? = nil
    }

    private var steps: [Step]
    init(_ steps: [Step]) { self.steps = steps }

    func exchange(_ request: URLRequest, limit: Int) throws -> WalletHTTPResponse {
        let step = try #require(steps.first)
        steps.removeFirst()
        #expect(request.url?.scheme == "https")
        #expect(request.url?.host == step.service.rawValue)
        #expect(request.url?.path == step.path)
        #expect(request.httpMethod == step.method)
        #expect(step.body.count <= limit)
        if ["/credential", "/deferred_credential"].contains(step.path) {
            #expect(request.value(forHTTPHeaderField: "Authorization") == "DPoP synthetic-access")
            #expect(request.value(forHTTPHeaderField: "DPoP") == "synthetic-dpop")
        }
        if let failure = step.failure { throw URLError(failure) }
        let type = step.path.hasPrefix("/oid4vp/request/") ? "application/oauth-authz-req+jwt" : "application/json; charset=utf-8"
        return WalletHTTPResponse(status: step.status, contentType: type, body: step.body)
    }

    var isEmpty: Bool { steps.isEmpty }
}

private actor ScriptedMembership: LiveMembershipAuthorizer {
    private(set) var installed: [String] = []
    private(set) var installationAttempts = 0
    private var committed: Set<String> = []

    func authorize(offer: Data, nonce: String, mode: MembershipMode) throws -> LiveMembershipProofs {
        #expect(mode == .deferred)
        #expect(nonce == "synthetic-nonce")
        #expect(offer == Data("{\"issuer\":\"synthetic\"}".utf8))
        return LiveMembershipProofs(accessToken: "synthetic-access", dpop: "synthetic-dpop",
                                    attestation: "synthetic-wia", credentialProofs: ["synthetic-proof"])
    }

    func authorizeDeferred(reference: String) throws -> (accessToken: String, dpop: String) {
        #expect(reference == "transaction-reference")
        return ("synthetic-access", "synthetic-dpop")
    }

    func install(transactionID: String, credentials: [String], catalogue: AdmittedCatalogueSnapshot) throws {
        #expect(transactionID == "transaction-reference")
        #expect(catalogue.membershipIssuer == DemoMembershipIssuer.origin)
        installationAttempts += 1
        if committed.insert(transactionID).inserted {
            installed += credentials
            // Simulate a lost local acknowledgement after the atomic installer committed.
            throw WalletIssue.storage
        }
    }
}

private actor ScriptedPresentation: LivePresentationAuthorizer {
    private static let reference = "disclosure-request-reference"
    private(set) var cancelled: [String] = []

    func requestReference() -> String { Self.reference }

    func admit(reference: String, requestObject: Data) throws -> WalletConsent {
        #expect(reference == Self.reference && requestObject == Data("verified-request".utf8))
        return try WalletConsent(id: walletReference(), relyingParty: LiveWalletService.verifier.rawValue,
                                 purpose: "synthetic_egov_login", controller: LiveWalletService.verifier.rawValue,
                                 recipients: [LiveWalletService.verifier.rawValue], retentionSeconds: 300,
                                 claims: ["given_name": .text("Elena")], intermediary: nil,
                                 expires: now.addingTimeInterval(120), credentialExpiresAt: now.addingTimeInterval(300))
    }

    func encrypt(id: String, claims: Set<String>) -> Data { Data("test.response".utf8) }
    func cancel(id: String) { cancelled.append(id) }
}

@Test @MainActor func liveMembershipSurvivesNavigationAndHonorsPollingIntervalsAndRetries() async throws {
    let key = try WalletECDSA.generate()
    let issuer = try DemoMembershipIssuer()
    let source = try DemoCatalogue.input(releaseKey: key, membershipKeyID: issuer.keyID)
    var fields = source.documents.filter { !$0.key.hasPrefix("proof_") }.mapValues(WalletEncoding.base64URL).mapValues { $0 as Any }
    fields["proof_profile"] = Dictionary(uniqueKeysWithValues: source.documents.filter { $0.key.hasPrefix("proof_") }
        .map { (String($0.key.dropFirst("proof_".count)), WalletEncoding.base64URL($0.value)) })
    fields["release_manifest"] = source.releaseManifest
    fields["profile_index"] = WalletEncoding.base64URL(source.profileIndex)
    let release = try CanonicalJSON.encode(fields)
    let catalogueStep = ScriptedLiveTransport.Step(service: .catalogue, path: "/snapshots/current",
                                                     method: "GET", status: 200, body: release)
    let transport = ScriptedLiveTransport([
        catalogueStep, catalogueStep,
        .init(service: .membership, path: "/credential-offer", method: "POST", status: 200, body: Data("{\"issuer\":\"synthetic\"}".utf8)),
        .init(service: .membership, path: "/nonce", method: "POST", status: 200, body: Data("{\"c_nonce\":\"synthetic-nonce\"}".utf8)),
        .init(service: .membership, path: "/credential", method: "POST", status: 202,
              body: Data("{\"transaction_id\":\"transaction-reference\",\"interval\":5}".utf8)),
        .init(service: .verifier, path: "/oid4vp/request/disclosure-request-reference", method: "GET", status: 200,
              body: Data("verified-request".utf8)),
        .init(service: .verifier, path: "/oid4vp/request/disclosure-request-reference", method: "GET", status: 200,
              body: Data("verified-request".utf8)),
        catalogueStep,
        .init(service: .membership, path: "/deferred_credential", method: "POST", status: 202,
              body: Data("{\"transaction_id\":\"transaction-reference\",\"interval\":7}".utf8)),
        catalogueStep,
        .init(service: .membership, path: "/deferred_credential", method: "POST", status: 400,
              body: Data("{\"error\":\"issuance_pending\"}".utf8)),
        catalogueStep,
        .init(service: .membership, path: "/deferred_credential", method: "POST", status: 0,
              body: Data(), failure: .networkConnectionLost),
        catalogueStep,
        .init(service: .membership, path: "/deferred_credential", method: "POST", status: 200,
              body: Data("{\"credentials\":[{\"credential\":\"synthetic-transfer\"}]}".utf8)),
    ])
    let authorizer = ScriptedMembership()
    let presenter = ScriptedPresentation()
    let clock = AuditClock()
    let gateway = LiveSyntheticHTTPGateway(transport: transport, catalogue: catalogue(key, issuer: issuer),
                                          authorizer: presenter, membership: authorizer, clock: clock.read)
    #expect(try await gateway.issuers() == [.membershipA, .crossBorder])
    await #expect(throws: WalletIssue.crossBorderBlocked) {
        try await gateway.startMembership(issuer: .crossBorder, mode: .deferred)
    }
    let model = WalletViewModel(demo: try demo(), live: gateway)
    await model.changeMode(.live)
    model.open(.feature(.issuers))
    await model.startMembership(issuer: .membershipA, mode: .deferred)
    let transaction = try #require(model.state.membershipProgress)
    #expect(transaction.pending)
    #expect(transaction.nextPollAt == now.addingTimeInterval(5))
    await model.finishMembership()
    #expect(model.state.membershipProgress == transaction)
    model.state.routes[.home] = []
    model.clearCompletedMembership()
    await model.changeMode(.demo)
    #expect(model.state.membershipProgress == nil)
    await model.changeMode(.live)
    model.open(.feature(.issuers))
    await model.restoreMembership()
    #expect(model.state.membershipProgress == transaction)
    let priorConsent = try await gateway.requestDisclosure(.standard)
    let currentConsent = try await gateway.requestDisclosure(.standard)
    #expect(await presenter.cancelled == [priorConsent.id])
    #expect(try await gateway.decideDisclosure(id: currentConsent.id, selected: [], allow: false) == false)
    #expect(await presenter.cancelled == [priorConsent.id, currentConsent.id])
    clock.set(now.addingTimeInterval(5))
    await model.finishMembership()
    #expect(model.state.membershipProgress?.nextPollAt == now.addingTimeInterval(12))
    clock.set(now.addingTimeInterval(11))
    await model.finishMembership()
    #expect(model.state.membershipProgress?.nextPollAt == now.addingTimeInterval(12))
    clock.set(now.addingTimeInterval(12))
    await model.finishMembership()
    #expect(model.state.membershipProgress?.nextPollAt == now.addingTimeInterval(19))
    #expect(model.state.issueCode == nil)
    clock.set(now.addingTimeInterval(19))
    await model.finishMembership()
    #expect(model.state.membershipProgress?.reference == transaction.reference)
    #expect(model.state.membershipProgress?.nextPollAt == now.addingTimeInterval(26))
    #expect(model.state.issueCode == WalletIssuePresentation.networkCode)
    await model.finishMembership()
    #expect(model.state.membershipProgress?.nextPollAt == now.addingTimeInterval(26))
    clock.set(now.addingTimeInterval(26))
    await model.finishMembership()
    #expect(model.state.issueCode == WalletIssue.storage.rawValue)
    #expect(model.state.membershipProgress?.reference == transaction.reference)
    await model.finishMembership()
    #expect(model.state.membershipProgress?.count == 1)
    #expect(model.state.membershipProgress?.pending == false)
    #expect(await gateway.pendingMembership() == nil)
    #expect(await authorizer.installed == ["synthetic-transfer"])
    #expect(await transport.isEmpty)
    #expect(try await gateway.finishMembership(reference: transaction.reference).count == 1)
    #expect(await authorizer.installationAttempts == 2)
    #expect(await authorizer.installed == ["synthetic-transfer"])
}
