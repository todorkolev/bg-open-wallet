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
        let authKind: PaymentDeviceAuthKind = index.isMultiple(of: 2) ? .biometric : .deviceCredential
        let review = try await gateway.beginPayment(type: type, scenario: scenario)
        #expect(review.type == type && !review.fields.isEmpty)
        if scenario == .unsigned {
            await #expect(throws: WalletIssue.unsignedConfirmation) {
                try await gateway.confirmPaymentWithDevice(
                    review: review, authKind: authKind,
                    authorization: signer.authorize(.payment(review.id), on: gateway),
                    unsignedConfirmed: false
                )
            }
        }
        let token = try await gateway.confirmPaymentWithDevice(
            review: review, authKind: authKind,
            authorization: signer.authorize(.payment(review.id), on: gateway),
            unsignedConfirmed: scenario == .unsigned
        )
        #expect(token.reviewID == review.id && token.authKind == authKind)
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
    #expect(snapshot.units.count == 2 && Set(snapshot.units.map(\.keyDigest)).count == 2 && snapshot.documents.map(\.kind) == [.pid, .age])
    await #expect(throws: WalletIssue.maxUnits) { try await gateway.beginSecondDevice() }
}

@Test @MainActor func walletStateConsentStartsUncheckedAndBrowserUsesSeparateClaims() async throws {
    let gateway = try demo()
    try await activate(gateway)
    try await issuePID(gateway)
    let model = WalletViewModel(demo: gateway, live: LiveWalletHTTPGateway(transport: RefusingTransport(), domains: .synthetic))
    model.open(.disclosure)
    await model.beginDisclosure(.browser)
    let request = try #require(model.state.disclosure)
    #expect(request.intermediary?.relyingPartyClaims == ["family_name", "given_name", "personal_administrative_number"])
    #expect(request.intermediary?.intermediaryClaims.isEmpty == true)
    #expect(model.state.selection.selected.isEmpty)
    #expect(!model.state.selection.allows)
    model.setClaim("unrequested", enabled: true)
    model.setClaim("given_name", enabled: true)
    #expect(!model.state.selection.allows)
    #expect(!(await model.decideDisclosure(allow: true)))
    model.setClaim("family_name", enabled: true)
    #expect(!model.state.selection.allows)
    model.setClaim("personal_administrative_number", enabled: true)
    #expect(model.state.selection.allows)
    #expect(await model.decideDisclosure(allow: true))
    #expect(model.state.disclosure == nil)
    await model.beginDisclosure(.intermediaryMismatch)
    #expect(model.state.issueCode == "INTERMEDIARY_UNVERIFIED")
    #expect(model.state.selection.selected.isEmpty)
    await model.changeMode(.live)
    #expect(model.state.snapshot.documents.isEmpty && model.state.routes.isEmpty)
    await model.changeMode(.demo)
    #expect(model.state.snapshot.documents.map(\.kind) == [.pid, .age])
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
    #expect(imported.items.map(\.disposition) == [.pending, .pending, .success])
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

@Test @MainActor func activeLanguageLocalizesBrowserIntermediaryAndSigningPreview() async throws {
    let gateway = try demo()
    _ = try await activate(gateway)
    try await issuePID(gateway)
    let model = WalletViewModel(demo: gateway, live: gateway, locale: .en)
    await model.beginDisclosure(.browser)
    #expect(model.state.disclosure?.intermediary?.name == "Identity Request Intermediary")
    let english = try #require(await model.perform(.signing) { try await $0.reviewSigning() })
    #expect(String(decoding: english.pdf, as: UTF8.self).contains("Sample document for signing"))

    model.state.locale = .bg
    await model.beginDisclosure(.browser)
    #expect(model.state.disclosure?.intermediary?.name == "Посредник при заявки за самоличност")
    let bulgarian = try #require(await model.perform(.signing) { try await $0.reviewSigning() })
    let wire = String(decoding: bulgarian.pdf, as: UTF8.self)
    #expect(wire.contains("/ToUnicode"))
    #expect(wire.contains(DemoSigningCyrillicFont.hexText("Примерен документ за подписване")))
    #expect(!wire.contains("Sample document for signing"))
    #expect(bulgarian.digest != english.digest)
    #expect(try DemoSigning.sign(bulgarian.pdf, now: now).validation == .valid)
}

@Test func corruptHistoryIsQuarantinedAcrossRestartAndCredentialsSurvive() async throws {
    let storage = MemoryWalletStorage()
    let gateway = try demo(storage)
    try await activate(gateway)
    try await issuePID(gateway)
    try storage.save(Data([0x00, 0x01]), partition: .history)
    let reopened = try demo(storage)
    let snapshot = await reopened.snapshot()
    #expect(snapshot.quarantine?.size == 2)
    #expect(snapshot.history.isEmpty)
    #expect(snapshot.documents.map(\.kind) == [.pid, .age])
}

@Test func pidActivationAutomaticallyPreparesProofOfAgePoolAndIssueAgeIsIdempotent() async throws {
    let gateway = try demo()
    try await activate(gateway)
    await #expect(throws: WalletIssue.ageRequired) { try await gateway.beginAgePredicate() }

    try await issuePID(gateway)
    let snapshot = await gateway.snapshot()
    #expect(snapshot.documents.map(\.kind) == [.pid, .age])
    let autoAge = try #require(snapshot.documents.first(where: { $0.kind == .age }))
    #expect(autoAge.count == 30 && autoAge.remainingCount == 30)

    let request = try await gateway.beginAgePredicate()
    let proof = try await gateway.finishAgePredicate(id: request.id, consent: true)
    #expect(proof?.satisfied == true)
    let afterOne = try #require(await gateway.snapshot().documents.first(where: { $0.kind == .age }))
    #expect(afterOne.remainingCount == 29)

    let idempotent = try await gateway.issueAge()
    #expect(idempotent.id == autoAge.id && idempotent.remainingCount == 29)

    try await gateway.deleteDocument(autoAge.id)
    #expect(await gateway.snapshot().documents.map(\.kind) == [.pid])
    let refreshed = try await gateway.issueAge()
    #expect(refreshed.id != autoAge.id && refreshed.count == 30 && refreshed.remainingCount == 30)
}

@Test func mdlAndEhicIssuePersistAndSelectivelyDiscloseWithRefusalBeforeIssuance() async throws {
    let storage = MemoryWalletStorage()
    let gateway = try demo(storage)
    try await activate(gateway)

    await #expect(throws: WalletIssue.mdlRequired) { try await gateway.requestDisclosure(.mdlCarRental) }
    await #expect(throws: WalletIssue.ehicRequired) { try await gateway.requestDisclosure(.ehicHealthcare) }

    let mdl = try await gateway.issueMDL()
    let ehic = try await gateway.issueEHIC()
    #expect(mdl.kind == .mdl && mdl.formats == ["ISO/IEC 18013-5 mDoc"])
    #expect(ehic.kind == .ehic && ehic.formats == ["SD-JWT VC"])
    await #expect(throws: WalletIssue.invalidTransition) { try await gateway.issueMDL() }
    await #expect(throws: WalletIssue.invalidTransition) { try await gateway.issueEHIC() }

    let reopened = try demo(storage)
    let snapshot = await reopened.snapshot()
    #expect(Set(snapshot.documents.map(\.kind)) == [.mdl, .ehic])

    let mdlClaims = try #require(snapshot.documentClaims[mdl.id])
    #expect(Set(mdlClaims.keys) == DemoMDLIssuer.allClaims)
    #expect(mdlClaims["family_name"] == .text("Петров"))
    #expect(mdlClaims["given_name"] == .text("Иван Георгиев"))
    #expect(mdlClaims["birth_date"] == .text("1990-05-14"))
    #expect(mdlClaims["birth_place"] == .text("София, България"))
    #expect(mdlClaims["personal_administrative_number"] == .text("9099990001"))
    #expect(mdlClaims["document_number"] == .text("284910375"))
    #expect(mdlClaims["driving_privileges"] == .text("AM, B1, B"))
    #expect(mdlClaims["issue_date"] == .text("2022-06-01"))
    #expect(mdlClaims["expiry_date"] == .text("2032-06-01"))
    #expect(mdlClaims["issuing_authority"] == .text("МВР София"))
    #expect(mdlClaims["issuing_country"] == .text("BG"))
    #expect(mdlClaims["un_distinguishing_sign"] == .text("BG"))

    let ehicClaims = try #require(snapshot.documentClaims[ehic.id])
    #expect(Set(ehicClaims.keys) == DemoEHICIssuer.allClaims)
    #expect(ehicClaims["family_name"] == .text("Петров"))
    #expect(ehicClaims["given_name"] == .text("Иван Георгиев"))
    #expect(ehicClaims["birth_date"] == .text("1990-05-14"))
    #expect(ehicClaims["personal_administrative_number"] == .text("9099990001"))
    #expect(ehicClaims["document_number"] == .text("80100100009099990001"))
    #expect(ehicClaims["authentic_source"] == .text("BG-NHIF-1000"))
    #expect(ehicClaims["starting_date"] == .text("2026-01-01"))
    #expect(ehicClaims["ending_date"] == .text("2028-01-01"))
    #expect(ehicClaims["issuing_country"] == .text("BG"))

    let carRental = try await reopened.requestDisclosure(.mdlCarRental)
    #expect(Set(carRental.claims.keys) == [
        "family_name", "given_name", "document_number", "driving_privileges", "expiry_date",
    ])
    #expect(carRental.claims["driving_privileges"] == .text("AM, B1, B"))
    #expect(carRental.claims["personal_administrative_number"] == nil)
    #expect(carRental.claims["birth_date"] == nil)
    #expect(try await reopened.decideDisclosure(id: carRental.id, selected: Set(carRental.claims.keys), allow: true))

    let healthcare = try await reopened.requestDisclosure(.ehicHealthcare)
    #expect(Set(healthcare.claims.keys) == [
        "document_number", "authentic_source", "personal_administrative_number", "ending_date",
    ])
    #expect(healthcare.claims["authentic_source"] == .text("BG-NHIF-1000"))
    #expect(healthcare.claims["family_name"] == nil)
    #expect(healthcare.claims["birth_date"] == nil)
    #expect(try await reopened.decideDisclosure(id: healthcare.id, selected: Set(healthcare.claims.keys), allow: true))

    let tamperedVault = try JSONDecoder().decode(DemoVault.self, from: #require(try storage.load(.vault)))
    var badMDL = try #require(tamperedVault.mdlCredential)
    badMDL[badMDL.count - 1] ^= 0xff
    #expect(throws: WalletIssue.invalidSignature) {
        try DemoCredentialProjection.mdl(document: mdl, credential: badMDL, issuerSPKI: #require(tamperedVault.mdlIssuerSPKI))
    }
    var badEHIC = try #require(tamperedVault.ehicCredential)
    badEHIC[0] ^= 0x01
    #expect(throws: WalletIssue.invalidSignature) {
        try DemoCredentialProjection.ehic(document: ehic, credential: badEHIC, issuerSPKI: #require(tamperedVault.ehicIssuerSPKI))
    }

    try await reopened.deleteDocument(mdl.id)
    try await reopened.deleteDocument(ehic.id)
    await #expect(throws: WalletIssue.mdlRequired) { try await reopened.requestDisclosure(.mdlCarRental) }
    await #expect(throws: WalletIssue.ehicRequired) { try await reopened.requestDisclosure(.ehicHealthcare) }
}

private struct RefusingTransport: WalletHTTPTransport {
    func exchange(_ request: URLRequest, limit: Int) async throws -> WalletHTTPResponse { throw WalletIssue.liveUnavailable }
}

@Test func liveModeRefusesMissingTrustAndNeverFallsBackToDemo() async throws {
    let gateway: any WalletFlowGateway = LiveWalletHTTPGateway(transport: RefusingTransport(), domains: .synthetic)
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
        var query: String? = nil
        let method: String
        let status: Int
        let body: Data
        var failure: URLError.Code? = nil
        var beforeResponse: (@Sendable () -> Void)? = nil
    }

    private var steps: [Step]
    private(set) var deferredPolls = 0
    private(set) var seenURLs: [String] = []
    init(_ steps: [Step]) { self.steps = steps }

    func exchange(_ request: URLRequest, limit: Int) throws -> WalletHTTPResponse {
        if let absolute = request.url?.absoluteString { seenURLs.append(absolute) }
        if request.url?.path == "/deferred_credential" { deferredPolls += 1 }
        let step = try #require(steps.first)
        steps.removeFirst()
        #expect(request.url?.scheme == "https")
        #expect(request.url?.host == step.service.authority(in: .synthetic))
        #expect(request.url?.port == nil)
        #expect(request.url?.path == step.path)
        if let expectedQuery = step.query {
            #expect(request.url?.query == expectedQuery)
        }
        #expect(request.httpMethod == step.method)
        #expect(step.body.count <= limit)
        if ["/credential", "/deferred_credential"].contains(step.path) {
            #expect(request.value(forHTTPHeaderField: "Authorization") == "DPoP synthetic-access")
            let expectedDPoP = try testDPoPJWT(htu: "https://\(LiveWalletService.membership.authority(in: .synthetic))\(step.path)")
            #expect(request.value(forHTTPHeaderField: "DPoP") == expectedDPoP)
        }
        step.beforeResponse?()
        if let failure = step.failure { throw URLError(failure) }
        let type = step.path.hasPrefix("/oid4vp/request/") ? "application/oauth-authz-req+jwt" : "application/json; charset=utf-8"
        return WalletHTTPResponse(status: step.status, contentType: type, body: step.body)
    }

    var isEmpty: Bool { steps.isEmpty }
}

private let defaultMembershipHolderKey = try! WalletECDSA.generate()

private actor ScriptedMembership: LiveMembershipAuthorizer {
    enum InstallationFailure { case none, beforeCommit, afterCommit }

    let keys: [String: WalletECPublicKey]
    let holderKeys: [WalletECPublicKey]
    let expiresIn: Int
    let failure: InstallationFailure
    let storage: MemoryWalletStorage
    let onDeferredAuthorization: (@Sendable () async throws -> Void)?
    private(set) var authorizationAttempts = 0
    private(set) var installationAttempts = 0
    private(set) var deferredAuthorizationAttempts = 0
    private(set) var seenAuthorizeDestinations: [URL] = []
    private(set) var seenDeferredDestinations: [URL] = []

    init(keys: [String: WalletECPublicKey],
         holderKeys: [WalletECPublicKey] = [defaultMembershipHolderKey.publicKey],
         expiresIn: Int = 120, failure: InstallationFailure = .none,
         storage: MemoryWalletStorage = MemoryWalletStorage(),
         onDeferredAuthorization: (@Sendable () async throws -> Void)? = nil) {
        self.keys = keys
        self.holderKeys = holderKeys
        self.expiresIn = expiresIn
        self.failure = failure
        self.storage = storage
        self.onDeferredAuthorization = onDeferredAuthorization
    }

    func authorize(offer: Data, nonce: String, mode: MembershipMode, destination: URL) throws -> LiveMembershipProofs {
        authorizationAttempts += 1
        seenAuthorizeDestinations.append(destination)
        #expect(nonce == "synthetic-nonce")
        #expect(offer == Data("{\"credential_issuer\":\"\(DemoMembershipIssuer.origin)\"}".utf8))
        let htu = try LiveWalletHTTPGateway.dpopHTU(for: destination)
        let dpop = try testDPoPJWT(htu: htu)
        let proofs = try holderKeys.map { holderKey -> String in
            let header = WalletEncoding.base64URL(try CanonicalJSON.encode([
                "alg": "ES256", "typ": "openid4vci-proof+jwt",
                "jwk": LiveCredentialWire.jwk(holderKey),
            ] as [String: Any]))
            let payload = WalletEncoding.base64URL(try CanonicalJSON.encode([
                "aud": DemoMembershipIssuer.origin, "iat": Int(now.timeIntervalSince1970), "nonce": nonce,
            ] as [String: Any]))
            return "\(header).\(payload).sig"
        }
        return LiveMembershipProofs(accessToken: "synthetic-access", dpop: dpop,
                                    attestation: "synthetic-wia", credentialProofs: proofs,
                                    expiresIn: expiresIn, tokenReceivedAt: now,
                                    deferredAuthorizationReference: mode == .deferred ? "authorization-reference" : nil)
    }

    func authorizeDeferred(reference: String, authorizationReference: String, destination: URL) async throws -> (accessToken: String, dpop: String) {
        deferredAuthorizationAttempts += 1
        seenDeferredDestinations.append(destination)
        #expect(reference == "transaction-reference")
        #expect(authorizationReference == "authorization-reference")
        try await onDeferredAuthorization?()
        let htu = try LiveWalletHTTPGateway.dpopHTU(for: destination)
        let dpop = try testDPoPJWT(htu: htu)
        return ("synthetic-access", dpop)
    }

    func credentialSigningKey(issuer: FullIssuer, keyID: String) throws -> WalletECPublicKey {
        #expect(issuer == .membershipA)
        return try #require(keys[keyID])
    }

    func hasInstalled(transactionID: String) throws -> Bool { try installed()[transactionID] != nil }

    func installed() throws -> [String: [String]] {
        guard let data = try storage.load(.vault) else { return [:] }
        return try JSONDecoder().decode([String: [String]].self, from: data)
    }

    func install(transactionID: String, credentials: [String], catalogue: AdmittedCatalogueSnapshot) throws {
        #expect(catalogue.membershipIssuer == DemoMembershipIssuer.origin)
        installationAttempts += 1
        var next = try installed()
        guard next[transactionID] == nil else { return }
        if installationAttempts == 1, failure == .beforeCommit { throw WalletIssue.storage }
        next[transactionID] = credentials
        try storage.save(JSONEncoder().encode(next), partition: .vault)
        if installationAttempts == 1, failure == .afterCommit { throw WalletIssue.storage }
    }
}

private actor ScriptedPresentation: LivePresentationAuthorizer {
    private static let reference = "disclosure-request-reference"
    private(set) var cancelled: [String] = []

    func requestReference() -> String { Self.reference }

    func admit(reference: String, requestObject: Data) throws -> WalletConsent {
        #expect(reference == Self.reference && requestObject == Data("verified-request".utf8))
        return try WalletConsent(id: walletReference(), relyingParty: LiveWalletService.verifier.authority(in: .synthetic),
                                 purpose: "synthetic_egov_login", controller: LiveWalletService.verifier.authority(in: .synthetic),
                                 recipients: [LiveWalletService.verifier.authority(in: .synthetic)], retentionSeconds: 300,
                                 claims: ["given_name": .text("Elena")], intermediary: nil,
                                 expires: now.addingTimeInterval(120), credentialExpiresAt: now.addingTimeInterval(300))
    }

    func encrypt(id: String, claims: Set<String>) -> Data { Data("test.response".utf8) }
    func cancel(id: String) { cancelled.append(id) }
}

private func liveCatalogueStep(_ source: CatalogueSnapshotInput) throws -> ScriptedLiveTransport.Step {
    var fields = source.documents.filter { !$0.key.hasPrefix("proof_") }.mapValues(WalletEncoding.base64URL).mapValues { $0 as Any }
    fields["proof_profile"] = Dictionary(uniqueKeysWithValues: source.documents.filter { $0.key.hasPrefix("proof_") }
        .map { (String($0.key.dropFirst("proof_".count)), WalletEncoding.base64URL($0.value)) })
    fields["release_manifest"] = source.releaseManifest
    fields["profile_index"] = WalletEncoding.base64URL(source.profileIndex)
    return .init(service: .catalogue, path: "/snapshots/current", method: "GET", status: 200,
                 body: try CanonicalJSON.encode(fields))
}

private func testDPoPJWT(htu: String) throws -> String {
    let header = WalletEncoding.base64URL(try CanonicalJSON.encode(["alg": "ES256", "typ": "dpop+jwt"]))
    let payload = WalletEncoding.base64URL(try CanonicalJSON.encode(["htm": "POST", "htu": htu]))
    return "\(header).\(payload).sig"
}

private final class MembershipTestPKI: @unchecked Sendable {
    static let shared = MembershipTestPKI()
    private let lock = NSLock()
    private var chains: [Data: SyntheticCertificateChain] = [:]

    func chain(for key: WalletECDSAKey) throws -> SyntheticCertificateChain {
        try lock.withLock {
            let spki = key.publicKey.spkiDER
            if let chain = chains[spki] { return chain }
            let chain = try X509SyntheticIssuer.issue(publicKey: key.publicKey,
                options: SyntheticLeafOptions(purpose: .documentSigning, validityDays: 30, documentSignerEKU: false,
                    sanURIs: [DemoMembershipIssuer.origin]), now: now)
            chains[spki] = chain
            return chain
        }
    }
}

private func membershipRoots(_ issuer: DemoMembershipIssuer) throws -> [Data] {
    [try MembershipTestPKI.shared.chain(for: issuer.key).root.der]
}

private func liveCredential(key: WalletECDSAKey, keyID: String, issuer: String = DemoMembershipIssuer.origin,
                            holderKey: WalletECPublicKey? = defaultMembershipHolderKey.publicKey,
                            iat: Int? = Int(now.timeIntervalSince1970),
                            exp: Int? = Int(now.timeIntervalSince1970) + 3_600,
                            includeStatus: Bool = true, includePolicy: Bool = true,
                            policyReference: String? = nil, extraClaim: Bool = false) throws -> String {
    let salt = WalletEncoding.base64URL(Data(repeating: 1, count: 16))
    let disclosure = try WalletEncoding.base64URL(CanonicalJSON.encode([salt, "member", true] as [Any]))
    var claims: [String: Any] = [
        "iss": issuer, "vct": DemoMembershipIssuer.credentialType, "_sd_alg": "sha-256",
        "_sd": [WalletEncoding.base64URL(try WalletCrypto.sha256(Data(disclosure.utf8)))],
    ]
    if let holderKey { claims["cnf"] = ["jwk": LiveCredentialWire.jwk(holderKey)] }
    if let iat {
        claims["iat"] = iat
        claims["nbf"] = iat
    }
    if let exp { claims["exp"] = exp }
    if includeStatus {
        claims["status"] = ["status_list": ["idx": 1, "uri": "https://status.bg-open-wallet.test/membership/run-1/shard-1"]]
    }
    if includePolicy {
        let index = try DemoCatalogue.input(releaseKey: key, membershipKeyID: keyID).profileIndex
        claims["disclosure_policy"] = try [
            "rulebook": "synthetic-membership-v1",
            "catalogue_reference": policyReference ?? WalletEncoding.sha256Hex(index),
            "standard_pin": WalletEncoding.sha256Hex(Data("synthetic-membership-v1".utf8)),
            "claims": ["member"],
        ] as [String: Any]
    }
    if extraClaim { claims["given_name"] = "Unauthorised" }
    let chain = try MembershipTestPKI.shared.chain(for: key)
    let header = try CanonicalJSON.encode(["alg": "ES256", "typ": "dc+sd-jwt", "kid": keyID,
        "x5c": [chain.leaf.der.base64EncodedString()]] as [String: Any])
    let payload = try CanonicalJSON.encode(claims)
    let input = WalletEncoding.base64URL(header) + "." + WalletEncoding.base64URL(payload)
    let signature = try WalletECDSA.signRaw(Data(input.utf8), with: key)
    return input + "." + WalletEncoding.base64URL(signature) + "~" + disclosure + "~"
}

private func liveMembershipMetadataStep(issuer: String = DemoMembershipIssuer.origin,
                                        endpointAuthority: String = DemoMembershipIssuer.origin,
                                        credentialPath: String = "/credential",
                                        deferredPath: String = "/deferred_credential",
                                        query: String = "",
                                        batchMetadataJSON: String? = nil) -> ScriptedLiveTransport.Step {
    let batchField = batchMetadataJSON.map { ",\"batch_credential_issuance\":\($0)" } ?? ""
    let body = """
    {"credential_issuer":"\(issuer)","nonce_endpoint":"\(endpointAuthority)/nonce\(query)","credential_endpoint":"\(endpointAuthority)\(credentialPath)\(query)","deferred_credential_endpoint":"\(endpointAuthority)\(deferredPath)\(query)"\(batchField)}
    """
    return .init(service: .membership, path: "/.well-known/openid-credential-issuer", method: "GET", status: 200,
                 body: Data(body.utf8))
}

private func liveMembershipStart(_ catalogueStep: ScriptedLiveTransport.Step, status: Int,
                                 body: String, nonce: String = "synthetic-nonce",
                                 offeredIssuer: String = DemoMembershipIssuer.origin,
                                 endpointAuthority: String = DemoMembershipIssuer.origin,
                                 credentialPath: String = "/credential",
                                 deferredPath: String = "/deferred_credential",
                                 query: String = "",
                                 batchMetadataJSON: String? = nil) -> [ScriptedLiveTransport.Step] {
    let expectedQuery = query.hasPrefix("?") ? String(query.dropFirst()) : (query.isEmpty ? nil : query)
    return [catalogueStep,
            liveMembershipMetadataStep(endpointAuthority: endpointAuthority, credentialPath: credentialPath,
                                       deferredPath: deferredPath, query: query, batchMetadataJSON: batchMetadataJSON),
            .init(service: .membership, path: "/credential-offer", method: "POST", status: 200,
                  body: Data("{\"credential_issuer\":\"\(offeredIssuer)\"}".utf8)),
            .init(service: .membership, path: "/nonce", query: expectedQuery, method: "POST", status: 200,
                  body: Data("{\"c_nonce\":\"\(nonce)\"}".utf8)),
            .init(service: .membership, path: credentialPath, query: expectedQuery, method: "POST", status: status,
                  body: Data(body.utf8))]
}

@Test func liveMembershipRejectsNonExactCredentialIssuerWithExplicitDefaultPort() async throws {
    let key = try WalletECDSA.generate()
    let issuer = try DemoMembershipIssuer()
    let catalogueStep = try liveCatalogueStep(DemoCatalogue.input(releaseKey: key, membershipKeyID: issuer.keyID))
    let steps = liveMembershipStart(
        catalogueStep, status: 202, body: #"{"transaction_id":"transaction-reference","interval":5}"#,
        offeredIssuer: DemoMembershipIssuer.origin + ":443")
    let transport = ScriptedLiveTransport(Array(steps.prefix(3)))
    let authorizer = ScriptedMembership(keys: [issuer.keyID: issuer.key.publicKey])
    let gateway = LiveWalletHTTPGateway(transport: transport, domains: .synthetic, catalogue: catalogue(key, issuer: issuer),
                                        membership: authorizer, storage: MemoryWalletStorage(), eaaIssuerTrustRoots: try membershipRoots(issuer), clock: { now })
    await #expect(throws: LiveWalletError.unexpectedResponse) {
        try await gateway.startMembership(issuer: .membershipA, mode: .deferred)
    }
    #expect(await authorizer.authorizationAttempts == 0)
    #expect(await transport.isEmpty)
}

@Test func liveMembershipUsesAdvertisedEndpointURLsWithQueryWhileDpopHtuOmitsQuery() async throws {
    let key = try WalletECDSA.generate()
    let issuer = try DemoMembershipIssuer()
    let catalogueStep = try liveCatalogueStep(DemoCatalogue.input(releaseKey: key, membershipKeyID: issuer.keyID))
    let credential = try liveCredential(key: issuer.key, keyID: issuer.keyID)
    let endpointAuthority = DemoMembershipIssuer.origin + ":443"
    let query = "?tenant=bg"
    let startSteps = liveMembershipStart(
        catalogueStep, status: 202, body: #"{"transaction_id":"transaction-reference","interval":5}"#,
        endpointAuthority: endpointAuthority, query: query)
    let pollSteps = [catalogueStep] + livePoll(
        status: 200, body: "{\"credentials\":[{\"credential\":\"\(credential)\"}]}",
        endpointAuthority: endpointAuthority, query: query)
    let transport = ScriptedLiveTransport(startSteps + pollSteps)
    let clock = AuditClock()
    let authorizer = ScriptedMembership(keys: [issuer.keyID: issuer.key.publicKey])
    let gateway = LiveWalletHTTPGateway(transport: transport, domains: .synthetic, catalogue: catalogue(key, issuer: issuer),
                                        membership: authorizer, storage: MemoryWalletStorage(), eaaIssuerTrustRoots: try membershipRoots(issuer), clock: clock.read)
    let pending = try await gateway.startMembership(issuer: .membershipA, mode: .deferred)
    #expect(pending.pending && pending.reference == "transaction-reference")
    clock.set(now.addingTimeInterval(5))
    let finished = try await gateway.finishMembership(reference: pending.reference)
    #expect(!finished.pending && finished.count == 1)
    #expect(await transport.isEmpty)
    let urls = await transport.seenURLs
    #expect(urls.contains("\(DemoMembershipIssuer.origin)/nonce?tenant=bg"))
    #expect(urls.contains("\(DemoMembershipIssuer.origin)/credential?tenant=bg"))
    #expect(urls.contains("\(DemoMembershipIssuer.origin)/deferred_credential?tenant=bg"))
}

private func liveDeferredStart(_ catalogueStep: ScriptedLiveTransport.Step, reference: String = "transaction-reference",
                               interval: Int = 5) -> [ScriptedLiveTransport.Step] {
    liveMembershipStart(catalogueStep, status: 202, body: "{\"transaction_id\":\"\(reference)\",\"interval\":\(interval)}")
}

private func livePoll(status: Int, body: String, endpointAuthority: String = DemoMembershipIssuer.origin,
                      credentialPath: String = "/credential",
                      deferredPath: String = "/deferred_credential",
                      query: String = "", failure: URLError.Code? = nil,
                      beforeResponse: (@Sendable () -> Void)? = nil) -> [ScriptedLiveTransport.Step] {
    let expectedQuery = query.hasPrefix("?") ? String(query.dropFirst()) : (query.isEmpty ? nil : query)
    return [
        liveMembershipMetadataStep(endpointAuthority: endpointAuthority, credentialPath: credentialPath,
                                   deferredPath: deferredPath, query: query),
        .init(service: .membership, path: deferredPath, query: expectedQuery, method: "POST", status: status,
              body: Data(body.utf8), failure: failure, beforeResponse: beforeResponse),
    ]
}

@Test func liveMembershipRejectsOversizedNonceBeforeAuthorization() async throws {
    let key = try WalletECDSA.generate()
    let issuer = try DemoMembershipIssuer()
    let catalogueStep = try liveCatalogueStep(DemoCatalogue.input(releaseKey: key, membershipKeyID: issuer.keyID))
    let steps = liveMembershipStart(catalogueStep, status: 200, body: "{}",
                                    nonce: String(repeating: "a", count: 1_025))
    let transport = ScriptedLiveTransport(Array(steps.dropLast()))
    let authorizer = ScriptedMembership(keys: [issuer.keyID: issuer.key.publicKey])
    let gateway = LiveWalletHTTPGateway(transport: transport, domains: .synthetic, catalogue: catalogue(key, issuer: issuer),
                                        membership: authorizer, storage: MemoryWalletStorage(), eaaIssuerTrustRoots: try membershipRoots(issuer), clock: { now })
    await #expect(throws: WalletContractError.rejected("c_nonce length is out of range")) {
        try await gateway.startMembership(issuer: .membershipA, mode: .immediate)
    }
    #expect(await authorizer.authorizationAttempts == 0)
    #expect(await transport.isEmpty)
}

@Test @MainActor func liveMembershipSurvivesNavigationAndHonorsPollingIntervalsAndRetries() async throws {
    let key = try WalletECDSA.generate()
    let issuer = try DemoMembershipIssuer()
    let catalogueStep = try liveCatalogueStep(DemoCatalogue.input(releaseKey: key, membershipKeyID: issuer.keyID))
    let credential = try liveCredential(key: issuer.key, keyID: issuer.keyID)
    let transport = ScriptedLiveTransport([
        catalogueStep,
    ] + liveDeferredStart(catalogueStep) + [
        .init(service: .verifier, path: "/oid4vp/request/disclosure-request-reference", method: "GET", status: 200,
              body: Data("verified-request".utf8)),
        .init(service: .verifier, path: "/oid4vp/request/disclosure-request-reference", method: "GET", status: 200,
              body: Data("verified-request".utf8)),
        catalogueStep,
    ] + livePoll(status: 202, body: "{\"transaction_id\":\"transaction-reference\",\"interval\":7}") + [
        catalogueStep,
    ] + livePoll(status: 400, body: "{\"error\":\"issuance_pending\"}") + [
        catalogueStep,
    ] + livePoll(status: 0, body: "", failure: .networkConnectionLost) + [
        catalogueStep,
    ] + livePoll(status: 200, body: "{\"credentials\":[{\"credential\":\"\(credential)\"}]}") + [
        catalogueStep,
    ])
    let authorizer = ScriptedMembership(keys: [issuer.keyID: issuer.key.publicKey], failure: .beforeCommit)
    let presenter = ScriptedPresentation()
    let clock = AuditClock()
    let gateway = LiveWalletHTTPGateway(transport: transport, domains: .synthetic, catalogue: catalogue(key, issuer: issuer),
                                          authorizer: presenter, membership: authorizer, eaaIssuerTrustRoots: try membershipRoots(issuer), clock: clock.read)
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
    #expect(transaction.issuer == .membershipA)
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
    #expect(try await authorizer.installed() == [transaction.reference: [credential]])
    #expect(await transport.isEmpty)
    #expect(try await gateway.finishMembership(reference: transaction.reference).count == 1)
    #expect(await authorizer.installationAttempts == 2)
    #expect(try await authorizer.installed() == [transaction.reference: [credential]])
}

@Test(arguments: [false, true])
func liveDeferredAuthorizationExpiresAndAllowsFreshIssuance(inFlightAtExpiry: Bool) async throws {
    let key = try WalletECDSA.generate()
    let issuer = try DemoMembershipIssuer()
    let snapshot = try liveCatalogueStep(DemoCatalogue.input(releaseKey: key, membershipKeyID: issuer.keyID))
    let clock = AuditClock()
    let storage = MemoryWalletStorage()
    let keys = [issuer.keyID: issuer.key.publicKey]
    let authorizer = ScriptedMembership(keys: keys, expiresIn: 12)
    let expired = "{\"error\":\"invalid_token\"}"
    var steps = liveDeferredStart(snapshot) + [snapshot] + livePoll(status: 401, body: expired)
    if inFlightAtExpiry {
        steps += [snapshot] + livePoll(status: 401, body: expired) { clock.set(now.addingTimeInterval(12)) }
    }
    let transport = ScriptedLiveTransport(steps)
    let gateway = LiveWalletHTTPGateway(transport: transport, domains: .synthetic, catalogue: catalogue(key, issuer: issuer),
                                          membership: authorizer, storage: storage, eaaIssuerTrustRoots: try membershipRoots(issuer), clock: clock.read)
    let pending = try await gateway.startMembership(issuer: .membershipA, mode: .deferred)
    #expect(pending.authorizationExpiresAt == now.addingTimeInterval(12))
    clock.set(now.addingTimeInterval(5))
    await #expect(throws: LiveWalletError.authorizationRequired) { try await gateway.finishMembership(reference: pending.reference) }
    #expect(await gateway.pendingMembership()?.nextPollAt == now.addingTimeInterval(10))
    if inFlightAtExpiry {
        clock.set(now.addingTimeInterval(10))
        await #expect(throws: WalletIssue.requestExpired) { try await gateway.finishMembership(reference: pending.reference) }
        #expect(await gateway.pendingMembership() == nil)
    } else {
        clock.set(now.addingTimeInterval(12))
    }
    #expect(await transport.isEmpty)

    let freshTransport = ScriptedLiveTransport(liveDeferredStart(snapshot, reference: "fresh-reference"))
    let reopened = LiveWalletHTTPGateway(transport: freshTransport, domains: .synthetic, catalogue: catalogue(key, issuer: issuer),
                                           membership: ScriptedMembership(keys: keys), storage: storage, eaaIssuerTrustRoots: try membershipRoots(issuer), clock: clock.read)
    let fresh = try await reopened.startMembership(issuer: .membershipA, mode: .deferred)
    #expect(fresh.reference == "fresh-reference")
    #expect(await reopened.pendingMembership() == fresh)
    await #expect(throws: WalletIssue.requestExpired) { try await reopened.finishMembership(reference: pending.reference) }
    #expect(await freshTransport.isEmpty)
}

@Test(arguments: [false, true])
func liveMembershipRetryRefusesChangedCatalogueAuthority(withdrawn: Bool) async throws {
    let key = try WalletECDSA.generate()
    let issuer = try DemoMembershipIssuer()
    let replacement = try WalletECDSA.generate()
    let replacementID = "membership-credential-signer." + WalletEncoding.base64URL(try WalletCrypto.sha256(replacement.publicKey.spkiDER))
    let original = try DemoCatalogue.input(releaseKey: key, membershipKeyID: issuer.keyID)
    let admission = catalogue(key, issuer: issuer)
    let accepted = try await admission.refresh(original)
    let successor = try DemoCatalogue.input(releaseKey: key, membershipKeyID: withdrawn ? issuer.keyID : replacementID,
        version: 2, previous: accepted.checkpoint.digest, state: withdrawn ? "WITHDRAWN" : "APPROVED")
    let snapshot = try liveCatalogueStep(original)
    let credential = try liveCredential(key: issuer.key, keyID: issuer.keyID)
    let transport = ScriptedLiveTransport(liveDeferredStart(snapshot) + [
        snapshot,
    ] + livePoll(status: 200, body: "{\"credentials\":[{\"credential\":\"\(credential)\"}]}") + [
        try liveCatalogueStep(successor),
    ])
    let clock = AuditClock()
    let storage = MemoryWalletStorage()
    let authorizer = ScriptedMembership(keys: [issuer.keyID: issuer.key.publicKey, replacementID: replacement.publicKey],
                                        failure: .beforeCommit)
    let gateway = LiveWalletHTTPGateway(transport: transport, domains: .synthetic, catalogue: admission,
                                          membership: authorizer, storage: storage, eaaIssuerTrustRoots: try membershipRoots(issuer), clock: clock.read)
    let pending = try await gateway.startMembership(issuer: .membershipA, mode: .deferred)
    clock.set(now.addingTimeInterval(5))
    await #expect(throws: WalletIssue.storage) { try await gateway.finishMembership(reference: pending.reference) }
    if withdrawn {
        await #expect(throws: CatalogueAdmissionError.withdrawn) { try await gateway.finishMembership(reference: pending.reference) }
    } else {
        await #expect(throws: WalletIssue.invalidSignature) { try await gateway.finishMembership(reference: pending.reference) }
    }
    #expect(await authorizer.installationAttempts == 1)
    #expect(try await authorizer.installed().isEmpty)
    let stored = try #require(try storage.load(.liveMembership))
    if withdrawn {
        #expect(await gateway.pendingMembership()?.reference == pending.reference)
        #expect(stored.range(of: Data(credential.utf8)) != nil)
    } else {
        #expect(await gateway.pendingMembership() == nil)
        #expect(stored.range(of: Data(credential.utf8)) == nil)
    }
    #expect(await transport.isEmpty)
}

@Test(arguments: [false, true])
func liveDeferredPollRetiresWithdrawnMode(duringAuthorization: Bool) async throws {
    let key = try WalletECDSA.generate()
    let issuer = try DemoMembershipIssuer()
    let original = try DemoCatalogue.input(releaseKey: key, membershipKeyID: issuer.keyID)
    let admission = catalogue(key, issuer: issuer)
    let accepted = try await admission.refresh(original)
    let successor = try DemoCatalogue.input(releaseKey: key, membershipKeyID: issuer.keyID,
        version: 2, previous: accepted.checkpoint.digest, membershipModes: [.immediate])
    let originalStep = try liveCatalogueStep(original)
    let pollSnapshot = try liveCatalogueStep(duringAuthorization ? original : successor)
    let pollMetaSteps = duringAuthorization ? [liveMembershipMetadataStep()] : []
    let transport = ScriptedLiveTransport(liveDeferredStart(originalStep) + [pollSnapshot] + pollMetaSteps)
    let clock = AuditClock()
    let storage = MemoryWalletStorage()
    let authorizer = ScriptedMembership(keys: [issuer.keyID: issuer.key.publicKey]) {
        if duringAuthorization { _ = try await admission.refresh(successor) }
    }
    let gateway = LiveWalletHTTPGateway(transport: transport, domains: .synthetic, catalogue: admission,
                                          membership: authorizer, storage: storage, eaaIssuerTrustRoots: try membershipRoots(issuer), clock: clock.read)
    let pending = try await gateway.startMembership(issuer: .membershipA, mode: .deferred)
    clock.set(now.addingTimeInterval(5))
    await #expect(throws: WalletIssue.invalidIssuanceMode) { try await gateway.finishMembership(reference: pending.reference) }
    #expect(await authorizer.deferredAuthorizationAttempts == (duringAuthorization ? 1 : 0))
    #expect(await transport.deferredPolls == 0)
    #expect(await transport.isEmpty)
    #expect(await gateway.pendingMembership() == nil)
    let reopened = LiveWalletHTTPGateway(transport: transport, domains: .synthetic, catalogue: admission,
                                           membership: authorizer, storage: storage, eaaIssuerTrustRoots: try membershipRoots(issuer), clock: clock.read)
    #expect(await reopened.pendingMembership() == nil)
    await #expect(throws: WalletIssue.requestExpired) { try await reopened.finishMembership(reference: pending.reference) }
    #expect(await transport.deferredPolls == 0)
}

@Test(arguments: [MembershipMode.immediate, .deferred])
func liveMembershipRetryRechecksPersistedMode(removedMode: MembershipMode) async throws {
    let key = try WalletECDSA.generate()
    let issuer = try DemoMembershipIssuer()
    let original = try DemoCatalogue.input(releaseKey: key, membershipKeyID: issuer.keyID)
    let admission = catalogue(key, issuer: issuer)
    let accepted = try await admission.refresh(original)
    let successor = try DemoCatalogue.input(releaseKey: key, membershipKeyID: issuer.keyID,
        version: 2, previous: accepted.checkpoint.digest, membershipModes: MembershipMode.allCases.filter { $0 != removedMode })
    let snapshot = try liveCatalogueStep(original)
    let currentSnapshot = try liveCatalogueStep(successor)
    let credential = try liveCredential(key: issuer.key, keyID: issuer.keyID)
    let body = "{\"credentials\":[{\"credential\":\"\(credential)\"}]}"
    var steps = liveDeferredStart(snapshot) + [snapshot] + livePoll(status: 200, body: body) + [currentSnapshot]
    let renewedCredential = try liveCredential(key: issuer.key, keyID: issuer.keyID,
        policyReference: WalletEncoding.sha256Hex(successor.profileIndex))
    if removedMode == .deferred {
        let renewedBody = "{\"credentials\":[{\"credential\":\"\(renewedCredential)\"}]}"
        steps += [currentSnapshot] + liveMembershipStart(currentSnapshot, status: 200, body: renewedBody)
    }
    let transport = ScriptedLiveTransport(steps)
    let clock = AuditClock()
    let storage = MemoryWalletStorage()
    let authorizer = ScriptedMembership(keys: [issuer.keyID: issuer.key.publicKey], failure: .beforeCommit)
    let gateway = LiveWalletHTTPGateway(transport: transport, domains: .synthetic, catalogue: admission,
                                          membership: authorizer, storage: storage, eaaIssuerTrustRoots: try membershipRoots(issuer), clock: clock.read)
    let pending = try await gateway.startMembership(issuer: .membershipA, mode: .deferred)
    clock.set(now.addingTimeInterval(5))
    await #expect(throws: WalletIssue.storage) { try await gateway.finishMembership(reference: pending.reference) }

    let reopened = LiveWalletHTTPGateway(transport: transport, domains: .synthetic, catalogue: admission,
                                           membership: authorizer, storage: storage, eaaIssuerTrustRoots: try membershipRoots(issuer), clock: clock.read)
    let stagedProgress = try #require(await reopened.pendingMembership())
    #expect(stagedProgress.reference == pending.reference)
    if removedMode == .deferred {
        let staged = try #require(try storage.load(.liveMembership))
        storage.failSave(.liveMembership, true)
        await #expect(throws: WalletIssue.storage) { try await reopened.finishMembership(reference: pending.reference) }
        #expect(await reopened.pendingMembership() == stagedProgress)
        #expect(try storage.load(.liveMembership) == staged)
        storage.failSave(.liveMembership, false)
        await #expect(throws: WalletIssue.invalidIssuanceMode) { try await reopened.finishMembership(reference: pending.reference) }
        #expect(await authorizer.installationAttempts == 1)
        #expect(try await authorizer.installed().isEmpty)
        let cleared = try #require(try storage.load(.liveMembership))
        #expect(cleared.range(of: Data(credential.utf8)) == nil)

        let relaunched = LiveWalletHTTPGateway(transport: transport, domains: .synthetic, catalogue: admission,
                                                  membership: authorizer, storage: storage, eaaIssuerTrustRoots: try membershipRoots(issuer), clock: clock.read)
        #expect(await relaunched.pendingMembership() == nil)
        let fresh = try await relaunched.startMembership(issuer: .membershipA, mode: .immediate)
        #expect(fresh.reference != pending.reference && !fresh.pending && fresh.count == 1)
        #expect(try await authorizer.installed() == [fresh.reference: [renewedCredential]])
    } else {
        #expect(try await reopened.finishMembership(reference: pending.reference).count == 1)
        #expect(try await authorizer.installed() == [pending.reference: [credential]])
    }
    let current = try await admission.current()
    #expect(current.checkpoint.version == 2)
    #expect(current.membershipIssuer == accepted.membershipIssuer && current.membershipKeyID == accepted.membershipKeyID)
    #expect(current.membershipModes == accepted.membershipModes.subtracting([removedMode.rawValue]))
    #expect(await transport.isEmpty)
}

@Test(arguments: [false, true], [false, true])
func liveMembershipRecoversPendingAndStagedCredentialsAcrossRelaunch(committedBeforeRelaunch: Bool, legacyMode: Bool) async throws {
    let key = try WalletECDSA.generate()
    let issuer = try DemoMembershipIssuer()
    let snapshot = try liveCatalogueStep(DemoCatalogue.input(releaseKey: key, membershipKeyID: issuer.keyID))
    let credential = try liveCredential(key: issuer.key, keyID: issuer.keyID)
    let keys = [issuer.keyID: issuer.key.publicKey]
    let clock = AuditClock()
    let storage = MemoryWalletStorage()
    func saveLegacyMembershipState() throws {
        let bytes = try #require(try storage.load(.liveMembership))
        var state = try #require(try JSONSerialization.jsonObject(with: bytes) as? [String: Any])
        var pending = try #require(state["pending"] as? [String: Any])
        #expect(pending.removeValue(forKey: "mode") as? String == MembershipMode.deferred.rawValue)
        state["pending"] = pending
        try storage.save(CanonicalJSON.encode(state), partition: .liveMembership)
    }
    let installedStorage = MemoryWalletStorage()
    let startTransport = ScriptedLiveTransport(liveDeferredStart(snapshot))
    let start = LiveWalletHTTPGateway(transport: startTransport, domains: .synthetic, catalogue: catalogue(key, issuer: issuer),
        membership: ScriptedMembership(keys: keys), storage: storage, eaaIssuerTrustRoots: try membershipRoots(issuer), clock: clock.read)
    let pending = try await start.startMembership(issuer: .membershipA, mode: .deferred)
    #expect(await startTransport.isEmpty)
    if legacyMode { try saveLegacyMembershipState() }

    let pollTransport = ScriptedLiveTransport([snapshot] + livePoll(status: 200,
        body: "{\"credentials\":[{\"credential\":\"\(credential)\"}]}"))
    let failingAuthorizer = ScriptedMembership(keys: keys, failure: committedBeforeRelaunch ? .afterCommit : .beforeCommit,
                                              storage: installedStorage)
    let polling = LiveWalletHTTPGateway(transport: pollTransport, domains: .synthetic, catalogue: catalogue(key, issuer: issuer),
        membership: failingAuthorizer, storage: storage, eaaIssuerTrustRoots: try membershipRoots(issuer), clock: clock.read)
    #expect(await polling.pendingMembership() == pending)
    #expect(try await polling.finishMembership(reference: pending.reference) == pending)
    clock.set(now.addingTimeInterval(5))
    await #expect(throws: WalletIssue.storage) { try await polling.finishMembership(reference: pending.reference) }
    #expect(await pollTransport.isEmpty)
    let staged = try #require(try storage.load(.liveMembership))
    #expect(staged.range(of: Data(credential.utf8)) != nil)
    #expect(staged.range(of: Data("synthetic-access".utf8)) == nil)
    if legacyMode { try saveLegacyMembershipState() }

    clock.set(now.addingTimeInterval(120))
    let retryTransport = ScriptedLiveTransport(committedBeforeRelaunch ? [] : [snapshot])
    let retryAuthorizer = ScriptedMembership(keys: keys, storage: installedStorage)
    let retry = LiveWalletHTTPGateway(transport: retryTransport, domains: .synthetic, catalogue: catalogue(key, issuer: issuer),
        membership: retryAuthorizer, storage: storage, eaaIssuerTrustRoots: try membershipRoots(issuer), clock: clock.read)
    let recovered = try #require(await retry.pendingMembership())
    #expect(recovered.reference == pending.reference && recovered.issuer == .membershipA)
    #expect(recovered.nextPollAt == nil && recovered.authorizationExpiresAt == nil)
    let installed = try await retry.finishMembership(reference: recovered.reference)
    #expect(!installed.pending && installed.count == 1 && installed.issuer == .membershipA)
    #expect(await retry.pendingMembership() == nil)
    #expect(await retryTransport.isEmpty)
    #expect(await retryAuthorizer.installationAttempts == (committedBeforeRelaunch ? 0 : 1))
    #expect(try await retryAuthorizer.installed() == [pending.reference: [credential]])
    let receipt = try #require(try storage.load(.liveMembership))
    #expect(receipt.range(of: Data(credential.utf8)) == nil)

    let final = LiveWalletHTTPGateway(transport: RefusingTransport(), domains: .synthetic, membership: retryAuthorizer, storage: storage)
    #expect(await final.pendingMembership() == nil)
    #expect(try await final.finishMembership(reference: pending.reference) == installed)
}

@Test @MainActor func demoDeferredMembershipBindsIssuerAndCommitsWithPendingRemoval() async throws {
    let storage = MemoryWalletStorage()
    let clock = AuditClock()
    let first = try SyntheticDemoGateway(storage: storage, clock: clock.read)
    try await activate(first)
    let pending = try await first.startMembership(issuer: .membershipA, mode: .deferred)
    #expect(pending.issuer == .membershipA)
    #expect(pending.authorizationExpiresAt == now.addingTimeInterval(120))

    let restored = try SyntheticDemoGateway(storage: storage, clock: clock.read)
    let model = WalletViewModel(demo: restored, live: LiveWalletHTTPGateway(transport: RefusingTransport(), domains: .synthetic))
    await model.restoreMembership()
    #expect(model.state.membershipProgress == pending)
    await model.startMembership(issuer: .membershipB, mode: .deferred)
    #expect(model.state.issueCode == WalletIssue.invalidTransition.rawValue)
    #expect(model.state.membershipProgress == pending)
    await model.finishMembership(reference: "stale-ui-reference")
    #expect(await restored.snapshot().documents.isEmpty)
    storage.failSave(.vault, true)
    await model.finishMembership(reference: pending.reference)
    #expect(model.state.membershipProgress == pending)
    #expect(await restored.snapshot().documents.isEmpty)
    storage.failSave(.vault, false)

    let retry = try SyntheticDemoGateway(storage: storage, clock: clock.read)
    #expect(await retry.pendingMembership() == pending)
    let installed = try await retry.finishMembership(reference: pending.reference)
    #expect(!installed.pending && installed.count == 1 && installed.issuer == .membershipA)
    let committed = try SyntheticDemoGateway(storage: storage, clock: clock.read)
    #expect(await committed.pendingMembership() == nil)
    #expect(try await committed.finishMembership(reference: pending.reference) == installed)
    #expect(await committed.snapshot().documents.map(\.issuer) == [FullIssuer.membershipA.rawValue])
    #expect(await committed.snapshot().history.filter { $0.id == pending.reference }.count == 1)

    let second = try await committed.startMembership(issuer: .membershipB, mode: .deferred)
    clock.set(now.addingTimeInterval(120))
    let expired = try SyntheticDemoGateway(storage: storage, clock: clock.read)
    #expect(await expired.pendingMembership() == nil)
    await #expect(throws: WalletIssue.requestExpired) { try await expired.finishMembership(reference: second.reference) }
    let new = try await expired.startMembership(issuer: .membershipB, mode: .deferred)
    #expect(new.issuer == .membershipB && new.reference != second.reference)
}

@Test func liveMembershipDoesNotInstallUntilCredentialStagingCommits() async throws {
    let key = try WalletECDSA.generate()
    let issuer = try DemoMembershipIssuer()
    let snapshot = try liveCatalogueStep(DemoCatalogue.input(releaseKey: key, membershipKeyID: issuer.keyID))
    let credential = try liveCredential(key: issuer.key, keyID: issuer.keyID)
    let clock = AuditClock()
    let storage = MemoryWalletStorage()
    let transport = ScriptedLiveTransport(liveDeferredStart(snapshot) + [
        snapshot,
    ] + livePoll(status: 200, body: "{\"credentials\":[{\"credential\":\"\(credential)\"}]}") {
        storage.failSave(.liveMembership, true)
    } + [
        snapshot,
    ])
    let authorizer = ScriptedMembership(keys: [issuer.keyID: issuer.key.publicKey])
    let gateway = LiveWalletHTTPGateway(transport: transport, domains: .synthetic, catalogue: catalogue(key, issuer: issuer),
                                          membership: authorizer, storage: storage, eaaIssuerTrustRoots: try membershipRoots(issuer), clock: clock.read)
    let pending = try await gateway.startMembership(issuer: .membershipA, mode: .deferred)
    clock.set(now.addingTimeInterval(5))
    await #expect(throws: WalletIssue.storage) { try await gateway.finishMembership(reference: pending.reference) }
    #expect(await authorizer.installationAttempts == 0)
    #expect(await gateway.pendingMembership()?.nextPollAt == nil)
    storage.failSave(.liveMembership, false)
    #expect(try await gateway.finishMembership(reference: pending.reference).count == 1)
    #expect(try await authorizer.installed() == [pending.reference: [credential]])
    #expect(await transport.isEmpty)
}

@Test func demoDeferredMembershipRefusesFinishAfterModeRemoval() async throws {
    let storage = MemoryWalletStorage()
    let original = try SyntheticDemoGateway(storage: storage, clock: { now })
    try await activate(original)
    let pending = try await original.startMembership(issuer: .membershipA, mode: .deferred)
    let accepted = try await original.admittedCatalogue()

    let reopened = try SyntheticDemoGateway(storage: storage, clock: { now },
        membershipModes: MembershipMode.allCases.filter { $0 != .deferred }, consumePresentation: DemoPresentation.consume)
    let current = try await reopened.admittedCatalogue()
    #expect(current.membershipIssuer == accepted.membershipIssuer && current.membershipKeyID == accepted.membershipKeyID)
    #expect(current.membershipModes == accepted.membershipModes.subtracting([MembershipMode.deferred.rawValue]))
    #expect(await reopened.pendingMembership() == pending)
    await #expect(throws: WalletIssue.requestExpired) { try await reopened.finishMembership(reference: pending.reference) }
    #expect(await reopened.snapshot().documents.isEmpty)
}

@Test func liveMembershipRetainsStagedCredentialWhileCatalogueIsUnavailable() async throws {
    let key = try WalletECDSA.generate()
    let issuer = try DemoMembershipIssuer()
    let snapshot = try liveCatalogueStep(DemoCatalogue.input(releaseKey: key, membershipKeyID: issuer.keyID))
    let credential = try liveCredential(key: issuer.key, keyID: issuer.keyID)
    var unavailable = snapshot
    unavailable.failure = .notConnectedToInternet
    let transport = ScriptedLiveTransport(liveMembershipStart(snapshot, status: 200,
        body: "{\"credentials\":[{\"credential\":\"\(credential)\"}]}") + [unavailable, snapshot])
    let storage = MemoryWalletStorage()
    let authorizer = ScriptedMembership(keys: [issuer.keyID: issuer.key.publicKey], failure: .beforeCommit)
    let gateway = LiveWalletHTTPGateway(transport: transport, domains: .synthetic, catalogue: catalogue(key, issuer: issuer),
                                          membership: authorizer, storage: storage, eaaIssuerTrustRoots: try membershipRoots(issuer), clock: { now })
    await #expect(throws: WalletIssue.storage) { try await gateway.startMembership(issuer: .membershipA, mode: .immediate) }
    let pending = try #require(await gateway.pendingMembership())
    let staged = try #require(try storage.load(.liveMembership))
    #expect(staged.range(of: Data(credential.utf8)) != nil)
    await #expect(throws: URLError(.notConnectedToInternet)) { try await gateway.finishMembership(reference: pending.reference) }
    #expect(await gateway.pendingMembership() == pending)
    #expect(try storage.load(.liveMembership) == staged)
    #expect(await authorizer.installationAttempts == 1)
    #expect(try await gateway.finishMembership(reference: pending.reference).count == 1)
    #expect(try await authorizer.installed() == [pending.reference: [credential]])
    #expect(await transport.isEmpty)
}

@Test func liveMembershipRetiresStagedResponseWhenAnApprovedCatalogueRemovesTheIssuer() async throws {
    let key = try WalletECDSA.generate()
    let issuer = try DemoMembershipIssuer()
    let admission = catalogue(key, issuer: issuer)
    let original = try DemoCatalogue.input(releaseKey: key, membershipKeyID: issuer.keyID)
    let accepted = try await admission.refresh(original)
    let removed = try DemoCatalogue.input(releaseKey: key, membershipKeyID: issuer.keyID,
        version: 2, previous: accepted.checkpoint.digest, membershipAdmitted: false)
    let restored = try DemoCatalogue.input(releaseKey: key, membershipKeyID: issuer.keyID,
        version: 3, previous: WalletEncoding.sha256Hex(removed.profileIndex))
    let source = try liveCatalogueStep(original)
    let absent = try liveCatalogueStep(removed)
    let credential = try liveCredential(key: issuer.key, keyID: issuer.keyID)
    let body = "{\"credentials\":[{\"credential\":\"\(credential)\"}]}"
    let steps = liveMembershipStart(source, status: 200, body: body) + [absent, absent]
    let transport = ScriptedLiveTransport(steps + (try liveDeferredStart(liveCatalogueStep(restored), reference: "fresh-transaction")))
    let storage = MemoryWalletStorage()
    let authorizer = ScriptedMembership(keys: [issuer.keyID: issuer.key.publicKey], failure: .beforeCommit)
    let gateway = LiveWalletHTTPGateway(transport: transport, domains: .synthetic, catalogue: admission,
                                          membership: authorizer, storage: storage, eaaIssuerTrustRoots: try membershipRoots(issuer), clock: { now })

    await #expect(throws: WalletIssue.storage) { try await gateway.startMembership(issuer: .membershipA, mode: .immediate) }
    let pending = try #require(await gateway.pendingMembership())
    let staged = try storage.load(.liveMembership)
    storage.failSave(.liveMembership, true)
    await #expect(throws: WalletIssue.storage) { try await gateway.finishMembership(reference: pending.reference) }
    #expect(try storage.load(.liveMembership) == staged)

    storage.failSave(.liveMembership, false)
    await #expect(throws: LiveWalletError.trustRequired) { try await gateway.finishMembership(reference: pending.reference) }
    #expect(await authorizer.installationAttempts == 1)
    #expect(await gateway.pendingMembership() == nil)

    let relaunched = LiveWalletHTTPGateway(transport: transport, domains: .synthetic, catalogue: admission,
                                               membership: authorizer, storage: storage, eaaIssuerTrustRoots: try membershipRoots(issuer), clock: { now })
    #expect(await relaunched.pendingMembership() == nil)
    #expect(try await relaunched.startMembership(issuer: .membershipA, mode: .deferred).reference == "fresh-transaction")
    #expect(await transport.isEmpty)
}

@Test func liveMembershipRetiresValidlySignedCredentialWithAnAlteredDisclosure() async throws {
    let key = try WalletECDSA.generate()
    let issuer = try DemoMembershipIssuer()
    let snapshot = try liveCatalogueStep(DemoCatalogue.input(releaseKey: key, membershipKeyID: issuer.keyID))
    let credential = try liveCredential(key: issuer.key, keyID: issuer.keyID)
    let jwt = credential.split(separator: "~")[0]
    // Alter only the salt. The signature, claim name, disclosed value and disclosure shape stay valid.
    let salt = WalletEncoding.base64URL(Data(repeating: 2, count: 16))
    let modified = try WalletEncoding.base64URL(CanonicalJSON.encode([salt, "member", true] as [Any]))
    let body = "{\"credentials\":[{\"credential\":\"\(jwt)~\(modified)~\"}]}"
    let clock = AuditClock()
    let storage = MemoryWalletStorage()
    let transport = ScriptedLiveTransport(liveDeferredStart(snapshot) + [snapshot] + livePoll(status: 200, body: body))
    let authorizer = ScriptedMembership(keys: [issuer.keyID: issuer.key.publicKey])
    let gateway = LiveWalletHTTPGateway(transport: transport, domains: .synthetic, catalogue: catalogue(key, issuer: issuer),
                                          membership: authorizer, storage: storage, eaaIssuerTrustRoots: try membershipRoots(issuer), clock: clock.read)
    let pending = try await gateway.startMembership(issuer: .membershipA, mode: .deferred)
    clock.set(now.addingTimeInterval(5))
    await #expect(throws: WalletIssue.invalidSignature) { try await gateway.finishMembership(reference: pending.reference) }
    #expect(await gateway.pendingMembership() == nil)
    #expect(await authorizer.installationAttempts == 0)
    let stored = try #require(try storage.load(.liveMembership))
    #expect(stored.range(of: Data(modified.utf8)) == nil)
    #expect(await transport.isEmpty)
}

@Test(arguments: [MembershipMode.immediate, .deferred], [false, true])
func liveMembershipClearsRejectedCredentialAndAllowsFreshIssuance(mode: MembershipMode, wrongIssuer: Bool) async throws {
    let key = try WalletECDSA.generate()
    let issuer = try DemoMembershipIssuer()
    let snapshot = try liveCatalogueStep(DemoCatalogue.input(releaseKey: key, membershipKeyID: issuer.keyID))
    let credential = try liveCredential(key: wrongIssuer ? issuer.key : WalletECDSA.generate(), keyID: issuer.keyID,
        issuer: wrongIssuer ? "https://pid.bg-open-wallet.test" : DemoMembershipIssuer.origin)
    let body = "{\"credentials\":[{\"credential\":\"\(credential)\"}]}"
    let steps = mode == .deferred ? liveDeferredStart(snapshot) + [snapshot] + livePoll(status: 200, body: body) :
        liveMembershipStart(snapshot, status: 200, body: body)
    let clock = AuditClock()
    let storage = MemoryWalletStorage()
    let transport = ScriptedLiveTransport(steps + liveDeferredStart(snapshot, reference: "fresh-transaction"))
    let authorizer = ScriptedMembership(keys: [issuer.keyID: issuer.key.publicKey])
    let gateway = LiveWalletHTTPGateway(transport: transport, domains: .synthetic, catalogue: catalogue(key, issuer: issuer),
                                          membership: authorizer, storage: storage, eaaIssuerTrustRoots: try membershipRoots(issuer), clock: clock.read)
    if mode == .deferred {
        let pending = try await gateway.startMembership(issuer: .membershipA, mode: mode)
        clock.set(now.addingTimeInterval(5))
        await #expect(throws: WalletIssue.invalidSignature) { try await gateway.finishMembership(reference: pending.reference) }
        await #expect(throws: WalletIssue.requestExpired) { try await gateway.finishMembership(reference: pending.reference) }
    } else {
        await #expect(throws: WalletIssue.invalidSignature) { try await gateway.startMembership(issuer: .membershipA, mode: mode) }
    }
    #expect(await authorizer.installationAttempts == 0)
    #expect(await gateway.pendingMembership() == nil)
    let stored = try #require(try storage.load(.liveMembership))
    #expect(stored.range(of: Data(credential.utf8)) == nil)
    let reopened = LiveWalletHTTPGateway(transport: transport, domains: .synthetic, catalogue: catalogue(key, issuer: issuer),
                                           membership: authorizer, storage: storage, eaaIssuerTrustRoots: try membershipRoots(issuer), clock: clock.read)
    #expect(await reopened.pendingMembership() == nil)
    #expect(try await reopened.startMembership(issuer: .membershipA, mode: .deferred).reference == "fresh-transaction")
    #expect(await transport.isEmpty)
}

@Test func liveMembershipEnforcesCnfHolderBindingStatusIatAnd24HourValidityLimit() async throws {
    // Finding 2 (DEC-022): missing/mismatched cnf, missing status, missing/future iat, and >24h validity MUST fail.
    let key = try WalletECDSA.generate()
    let issuer = try DemoMembershipIssuer()
    let snapshot = try liveCatalogueStep(DemoCatalogue.input(releaseKey: key, membershipKeyID: issuer.keyID))
    let otherHolder = try WalletECDSA.generate().publicKey
    let nowSec = Int(now.timeIntervalSince1970)
    let badCredentials: [(String, String)] = [
        ("missing_policy", try liveCredential(key: issuer.key, keyID: issuer.keyID, includePolicy: false)),
        ("wrong_policy_reference", try liveCredential(key: issuer.key, keyID: issuer.keyID, policyReference: String(repeating: "0", count: 64))),
        ("extra_clear_personal_claim", try liveCredential(key: issuer.key, keyID: issuer.keyID, extraClaim: true)),
        ("missing_cnf", try liveCredential(key: issuer.key, keyID: issuer.keyID, holderKey: nil)),
        ("mismatched_cnf", try liveCredential(key: issuer.key, keyID: issuer.keyID, holderKey: otherHolder)),
        ("missing_status", try liveCredential(key: issuer.key, keyID: issuer.keyID, includeStatus: false)),
        ("missing_iat", try liveCredential(key: issuer.key, keyID: issuer.keyID, iat: nil)),
        ("future_iat", try liveCredential(key: issuer.key, keyID: issuer.keyID, iat: nowSec + 60, exp: nowSec + 3_600)),
        ("exceeds_24h", try liveCredential(key: issuer.key, keyID: issuer.keyID, iat: nowSec, exp: nowSec + 86_401)),
    ]
    for (label, badCredential) in badCredentials {
        let body = "{\"credentials\":[{\"credential\":\"\(badCredential)\"}]}"
        let transport = ScriptedLiveTransport(liveMembershipStart(snapshot, status: 200, body: body))
        let authorizer = ScriptedMembership(keys: [issuer.keyID: issuer.key.publicKey])
        let gateway = LiveWalletHTTPGateway(transport: transport, domains: .synthetic, catalogue: catalogue(key, issuer: issuer),
                                            membership: authorizer, storage: MemoryWalletStorage(), eaaIssuerTrustRoots: try membershipRoots(issuer), clock: { now })
        await #expect(throws: WalletIssue.invalidSignature, "expected rejection for \(label)") {
            try await gateway.startMembership(issuer: .membershipA, mode: .immediate)
        }
        #expect(await authorizer.installationAttempts == 0)
        #expect(await gateway.pendingMembership() == nil)
    }

    // Control: exact 24-hour validity with matching cnf, status, and iat succeeds.
    let exact24h = try liveCredential(key: issuer.key, keyID: issuer.keyID, iat: nowSec, exp: nowSec + 86_400)
    let okTransport = ScriptedLiveTransport(liveMembershipStart(snapshot, status: 200, body: "{\"credentials\":[{\"credential\":\"\(exact24h)\"}]}"))
    let okAuthorizer = ScriptedMembership(keys: [issuer.keyID: issuer.key.publicKey])
    let okGateway = LiveWalletHTTPGateway(transport: okTransport, domains: .synthetic, catalogue: catalogue(key, issuer: issuer),
                                          membership: okAuthorizer, storage: MemoryWalletStorage(), eaaIssuerTrustRoots: try membershipRoots(issuer), clock: { now })
    let result = try await okGateway.startMembership(issuer: .membershipA, mode: .immediate)
    #expect(!result.pending && result.count == 1)
}

@Test func liveMembershipEnforcesBatchCredentialIssuanceAndPassesDiscoveredEndpointsToDpopSigner() async throws {
    let key = try WalletECDSA.generate()
    let issuer = try DemoMembershipIssuer()
    let snapshot = try liveCatalogueStep(DemoCatalogue.input(releaseKey: key, membershipKeyID: issuer.keyID))

    // Finding 7: malformed or batch_size < 2 MUST fail closed before authorization.
    for badBatch in [#"{"batch_size":1}"#, #"{"batch_size":0}"#, #"{"batch_size":-2}"#, #"{"batch_size":1.5}"#, #"{"batch_size":"2"}"#, "null"] {
        let transport = ScriptedLiveTransport([snapshot, liveMembershipMetadataStep(batchMetadataJSON: badBatch)])
        let authorizer = ScriptedMembership(keys: [issuer.keyID: issuer.key.publicKey])
        let gateway = LiveWalletHTTPGateway(transport: transport, domains: .synthetic, catalogue: catalogue(key, issuer: issuer),
                                            membership: authorizer, storage: MemoryWalletStorage(), eaaIssuerTrustRoots: try membershipRoots(issuer), clock: { now })
        await #expect(throws: LiveWalletError.unexpectedResponse) {
            try await gateway.startMembership(issuer: .membershipA, mode: .immediate)
        }
        #expect(await authorizer.authorizationAttempts == 0)
    }

    // Finding 7: omitted batch_credential_issuance caps proof count to 1 (2 proofs MUST fail).
    let holder1 = try WalletECDSA.generate().publicKey
    let holder2 = try WalletECDSA.generate().publicKey
    do {
        let steps = Array(liveMembershipStart(snapshot, status: 200, body: "{}").dropLast())
        let transport = ScriptedLiveTransport(steps)
        let authorizer = ScriptedMembership(keys: [issuer.keyID: issuer.key.publicKey], holderKeys: [holder1, holder2])
        let gateway = LiveWalletHTTPGateway(transport: transport, domains: .synthetic, catalogue: catalogue(key, issuer: issuer),
                                            membership: authorizer, storage: MemoryWalletStorage(), eaaIssuerTrustRoots: try membershipRoots(issuer), clock: { now })
        await #expect(throws: WalletIssue.invalidIssuanceMode) {
            try await gateway.startMembership(issuer: .membershipA, mode: .batch)
        }
    }

    // Finding 7: advertised batch_size=2 allows 2 holder-bound proofs and installs both verified credentials.
    do {
        let cred1 = try liveCredential(key: issuer.key, keyID: issuer.keyID, holderKey: holder1)
        let cred2 = try liveCredential(key: issuer.key, keyID: issuer.keyID, holderKey: holder2)
        let body = "{\"credentials\":[{\"credential\":\"\(cred1)\"},{\"credential\":\"\(cred2)\"}]}"
        let transport = ScriptedLiveTransport(liveMembershipStart(snapshot, status: 200, body: body,
                                                                  batchMetadataJSON: #"{"batch_size":2}"#))
        let authorizer = ScriptedMembership(keys: [issuer.keyID: issuer.key.publicKey], holderKeys: [holder1, holder2])
        let gateway = LiveWalletHTTPGateway(transport: transport, domains: .synthetic, catalogue: catalogue(key, issuer: issuer),
                                            membership: authorizer, storage: MemoryWalletStorage(), eaaIssuerTrustRoots: try membershipRoots(issuer), clock: { now })
        let progress = try await gateway.startMembership(issuer: .membershipA, mode: .batch)
        #expect(!progress.pending && progress.count == 2)
    }

    // Finding 8: non-default advertised /issue and /collect endpoints (with query) are discovered BEFORE DPoP signing.
    do {
        let cred = try liveCredential(key: issuer.key, keyID: issuer.keyID)
        let query = "?tenant=bg"
        let startSteps = liveMembershipStart(
            snapshot, status: 202, body: #"{"transaction_id":"transaction-reference","interval":5}"#,
            credentialPath: "/issue", deferredPath: "/collect", query: query)
        let pollSteps = [snapshot] + livePoll(
            status: 200, body: "{\"credentials\":[{\"credential\":\"\(cred)\"}]}",
            credentialPath: "/issue", deferredPath: "/collect", query: query)
        let transport = ScriptedLiveTransport(startSteps + pollSteps)
        let clock = AuditClock()
        let authorizer = ScriptedMembership(keys: [issuer.keyID: issuer.key.publicKey])
        let gateway = LiveWalletHTTPGateway(transport: transport, domains: .synthetic, catalogue: catalogue(key, issuer: issuer),
                                            membership: authorizer, storage: MemoryWalletStorage(), eaaIssuerTrustRoots: try membershipRoots(issuer), clock: clock.read)
        let pending = try await gateway.startMembership(issuer: .membershipA, mode: .deferred)
        #expect(pending.pending)
        clock.set(now.addingTimeInterval(5))
        let finished = try await gateway.finishMembership(reference: pending.reference)
        #expect(!finished.pending && finished.count == 1)
        #expect(await authorizer.seenAuthorizeDestinations.map(\.absoluteString) == ["\(DemoMembershipIssuer.origin)/issue?tenant=bg"])
        #expect(await authorizer.seenDeferredDestinations.map(\.absoluteString) == ["\(DemoMembershipIssuer.origin)/collect?tenant=bg"])
        #expect(await transport.isEmpty)
    }
}

@Test func liveMembershipRejectsWrongBatchProofAndResultCardinality() async throws {
    let releaseKey = try WalletECDSA.generate()
    let issuer = try DemoMembershipIssuer()
    let snapshot = try liveCatalogueStep(DemoCatalogue.input(releaseKey: releaseKey, membershipKeyID: issuer.keyID))
    let first = try WalletECDSA.generate().publicKey
    let second = try WalletECDSA.generate().publicKey
    let signer = [issuer.keyID: issuer.key.publicKey]
    let validResponse = try liveCredential(key: issuer.key, keyID: issuer.keyID, holderKey: first)
    let oneCredential = "{\"credentials\":[{\"credential\":\"\(validResponse)\"}]}"
    let batch = #"{"batch_size":2}"#

    for keys in [[first], [first, first]] {
        let steps = liveMembershipStart(snapshot, status: 200, body: oneCredential, batchMetadataJSON: batch)
        let authorizer = ScriptedMembership(keys: signer, holderKeys: keys)
        let gateway = LiveWalletHTTPGateway(transport: ScriptedLiveTransport(Array(steps.dropLast())),
            domains: .synthetic, catalogue: catalogue(releaseKey, issuer: issuer), membership: authorizer,
            eaaIssuerTrustRoots: try membershipRoots(issuer), clock: { now })
        await #expect(throws: LiveWalletError.authorizationRequired) {
            try await gateway.startMembership(issuer: .membershipA, mode: .batch)
        }
        #expect(await authorizer.installationAttempts == 0)
    }

    let authorizer = ScriptedMembership(keys: signer, holderKeys: [first, second])
    let steps = liveMembershipStart(snapshot, status: 200, body: oneCredential, batchMetadataJSON: batch)
    let gateway = LiveWalletHTTPGateway(transport: ScriptedLiveTransport(steps), domains: .synthetic,
        catalogue: catalogue(releaseKey, issuer: issuer), membership: authorizer,
        eaaIssuerTrustRoots: try membershipRoots(issuer), clock: { now })
    await #expect(throws: LiveWalletError.unexpectedResponse) {
        try await gateway.startMembership(issuer: .membershipA, mode: .batch)
    }
    #expect(await authorizer.installationAttempts == 0)
}

@Test func liveMembershipDeferredCompletionRejectsTwoCredentials() async throws {
    let releaseKey = try WalletECDSA.generate()
    let issuer = try DemoMembershipIssuer()
    let snapshot = try liveCatalogueStep(DemoCatalogue.input(releaseKey: releaseKey, membershipKeyID: issuer.keyID))
    let credential = try liveCredential(key: issuer.key, keyID: issuer.keyID)
    let result = "{\"credentials\":[{\"credential\":\"\(credential)\"},{\"credential\":\"\(credential)\"}]}"
    let steps = liveDeferredStart(snapshot) + [snapshot] + livePoll(status: 200, body: result)
    let authorizer = ScriptedMembership(keys: [issuer.keyID: issuer.key.publicKey])
    let clock = AuditClock()
    let gateway = LiveWalletHTTPGateway(transport: ScriptedLiveTransport(steps), domains: .synthetic,
        catalogue: catalogue(releaseKey, issuer: issuer), membership: authorizer,
        eaaIssuerTrustRoots: try membershipRoots(issuer), clock: clock.read)
    let pending = try await gateway.startMembership(issuer: .membershipA, mode: .deferred)
    clock.set(now.addingTimeInterval(5))
    await #expect(throws: LiveWalletError.unexpectedResponse) { try await gateway.finishMembership(reference: pending.reference) }
    #expect(await authorizer.installationAttempts == 0)
}
