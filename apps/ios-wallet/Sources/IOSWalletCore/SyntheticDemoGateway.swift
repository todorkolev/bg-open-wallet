import Foundation

public enum DemoWalletPartition: String, Sendable { case vault, history, catalogue }
public enum DemoWalletStorageError: Error, Sendable { case corruptPartition }

public protocol DemoWalletStorage: Sendable {
    func load(_ partition: DemoWalletPartition) throws -> Data?
    func save(_ bytes: Data, partition: DemoWalletPartition) throws
    func quarantineHistory() throws -> WalletQuarantine?
}

public struct EphemeralDemoWalletStorage: DemoWalletStorage {
    public init() {}
    public func load(_ partition: DemoWalletPartition) throws -> Data? { nil }
    public func save(_ bytes: Data, partition: DemoWalletPartition) throws {}
    public func quarantineHistory() throws -> WalletQuarantine? { nil }
}

struct DemoVault: Codable {
    var units: [WalletUnitSummary] = []
    var documents: [WalletDocument] = []
    var membership: [String: [Data]] = [:]
    var pidFormats: [String: Data] = [:]
    var ageUses = 0
    var ageProofs: [DemoAgeProof.Entry] = []
    var paymentReplay: [String: Date] = [:]
    var migrationItems: [String: MigrationImportedItem] = [:]
    var migrationReissuance: [String: MigrationCredentialInfo] = [:]
}

struct DemoActivityJournal: Codable {
    var entries: [WalletActivity] = []
    var quarantine: WalletQuarantine?
}

public actor SyntheticDemoGateway: WalletFlowGateway {
    let storage: any DemoWalletStorage
    let clock: @Sendable () -> Date
    let catalogue: CatalogueAdmission
    let catalogueInput: CatalogueSnapshotInput
    let membershipIssuer: DemoMembershipIssuer
    var vault: DemoVault
    var journal: DemoActivityJournal
    var activation: WalletActivationStep
    var activationAttempt: (id: String, at: Date, device: String?, recovery: String?)?
    var pid: DemoPIDTransaction?
    var consent: WalletConsent?
    var signing: (review: WalletSigningReview, expires: Date)?
    var deferred: (reference: String, issuer: FullIssuer, expires: Date)?
    var secondDevice = SecondDeviceFlow()
    var peer: PeerFlow
    var predicate = AgePredicateFlow()
    var payment: PaymentFlow
    let handoffPolicy = PurposeBoundHandoffPolicy()
    let migrationHistory = LocalHistoryStore(minimumRetention: .unknown)
    var usedUserProofs: [String: Date] = [:]
    var sessionRevision = 0

    public init(storage: any DemoWalletStorage = EphemeralDemoWalletStorage(),
                clock: @escaping @Sendable () -> Date = Date.init) throws {
        self.storage = storage
        self.clock = clock
        let releaseKey = try WalletECDSA.generate()
        let issuer = try DemoMembershipIssuer()
        catalogue = CatalogueAdmission(runID: "ios-wallet-demo", releaseKey: releaseKey.publicKey,
                                       checkpoints: LocalCatalogueCheckpoints(), clock: clock)
        catalogueInput = try DemoCatalogue.input(releaseKey: releaseKey, membershipKeyID: issuer.keyID)
        membershipIssuer = issuer
        peer = try PeerFlow()
        payment = try PaymentFlow()
        let decoder = JSONDecoder()
        if let data = try storage.load(.vault) { vault = try decoder.decode(DemoVault.self, from: data) }
        else { vault = DemoVault() }
        activation = vault.units.isEmpty ? .device : .active
        journal = try Self.loadJournal(from: storage)
    }

    private static func loadJournal(from storage: any DemoWalletStorage) throws -> DemoActivityJournal {
        do {
            guard let data = try storage.load(.history) else { return DemoActivityJournal() }
            return try JSONDecoder().decode(DemoActivityJournal.self, from: data)
        } catch DemoWalletStorageError.corruptPartition {
            return try recoverJournal(storage)
        } catch is DecodingError {
            return try recoverJournal(storage)
        }
    }

    private static func recoverJournal(_ storage: any DemoWalletStorage) throws -> DemoActivityJournal {
        let recovered = try DemoActivityJournal(quarantine: storage.quarantineHistory())
        try storage.save(JSONEncoder().encode(recovered), partition: .history)
        return recovered
    }

    public func snapshot() -> WalletSnapshot {
        WalletSnapshot(activation: activation, documents: vault.documents,
                       history: journal.entries.reversed(), units: vault.units, quarantine: journal.quarantine)
    }

    public func clearSession() {
        sessionRevision += 1
        if activation != .active { activation = .device }
        activationAttempt = nil
        cancelPID()
        consent = nil
        signing = nil
        deferred = nil
        peer.clear()
        predicate.clear()
        secondDevice.cancel()
        payment.clear()
    }

    public func beginActivation() throws -> String {
        guard activation != .active else { throw WalletIssue.invalidTransition }
        let id = try walletReference()
        activationAttempt = (id, clock(), nil, nil)
        activation = .device
        return id
    }

    public func submitDeviceEvidence(_ evidence: WalletDeviceEvidence) throws {
        guard activation == .device, let attempt = activationAttempt, clock() < attempt.at.addingTimeInterval(120)
        else { throw WalletIssue.requestExpired }
        activationAttempt?.device = try evidence.verify(challenge: attempt.id)
        activation = .recovery
    }

    public func confirmRecovery() throws {
        guard activation == .recovery, let attempt = activationAttempt, clock() < attempt.at.addingTimeInterval(120)
        else { throw WalletIssue.recoveryRequired }
        // Independent provider fixture. The recovery reference is minted separately from the device proof.
        activationAttempt?.recovery = try walletReference()
        activation = .ready
    }

    public func finishActivation(failBootstrap: Bool) throws {
        guard activation == .ready, let attempt = activationAttempt,
              let device = attempt.device, let recovery = attempt.recovery else { throw WalletIssue.recoveryRequired }
        activationAttempt = nil
        guard !failBootstrap, clock() < attempt.at.addingTimeInterval(120) else {
            activation = .failed
            try record(.activation, .failure, reason: WalletIssue.bootstrapFailed.rawValue)
            throw WalletIssue.bootstrapFailed
        }
        let unit = try DemoActivation.commit(attempt: attempt.id, issued: attempt.at, key: device, recovery: recovery, now: clock())
        try updateVault { $0.units = [unit] }
        activation = .active
        try record(.activation)
    }

    public func cancelActivation() throws {
        guard activation != .active else { throw WalletIssue.invalidTransition }
        activationAttempt = nil
        activation = .cancelled
        try record(.activation, .failure, reason: MigrationReason.cancelled.rawValue)
    }

    public func beginPID(_ scenario: PIDScenario) throws -> PIDTransactionState {
        try requireActive()
        guard !vault.documents.contains(where: { $0.kind == .pid }) else { throw WalletIssue.invalidTransition }
        cancelPID()
        if scenario == .deniedAuthorization {
            try record(.issuance, .failure, reason: WalletIssue.deniedAuthorization.rawValue)
            throw WalletIssue.deniedAuthorization
        }
        if scenario == .expiredAttestation {
            try record(.issuance, .failure, reason: WalletIssue.expiredAttestation.rawValue)
            throw WalletIssue.expiredAttestation
        }
        let transaction = try DemoPIDTransaction(now: clock(), simulateNonce: scenario == .invalidNonce)
        pid = transaction
        return transaction.client.state
    }

    public func advancePID() throws -> PIDTransactionState {
        try requireActive()
        guard let pid else { throw WalletIssue.invalidTransition }
        do {
            if let completed = try pid.advance(now: clock()) {
                try updateVault {
                    $0.documents.append(completed.document)
                    $0.pidFormats = completed.formats
                }
                self.pid = nil
                try record(.issuance)
            }
            return pid.client.state
        } catch let issue as WalletIssue where issue == .invalidNonce {
            throw issue
        } catch {
            cancelPID()
            try record(.issuance, .failure, reason: (error as? WalletIssue)?.rawValue ?? WalletIssue.invalidTransition.rawValue)
            throw error
        }
    }

    public func cancelPID() {
        pid?.client.cancelOrCrash()
        pid = nil
    }

    public func issueAge() throws -> WalletDocument {
        try requireActive()
        let now = clock()
        guard vault.documents.contains(where: { $0.kind == .pid && $0.expires > now }) else { throw WalletIssue.pidRequired }
        guard !vault.documents.contains(where: { $0.kind == .age && $0.expires > now }) else { throw WalletIssue.invalidTransition }
        let document = WalletDocument(id: try walletReference(), kind: .age, issuer: "attest.bg-open-wallet.test",
                                      issuedAt: now, expires: now.addingTimeInterval(86_400), formats: ["mDoc"],
                                      receipt: nil, count: 30)
        let pool = try DemoAgeProof.issue(for: document, issuer: membershipIssuer.key)
        try updateVault {
            $0.documents.removeAll { $0.kind == .age }
            $0.documents.append(document)
            $0.ageUses = 0
            $0.ageProofs = pool
        }
        try record(.issuance)
        return document
    }

    public func deleteDocument(_ id: String) throws {
        try requireActive()
        guard let document = vault.documents.first(where: { $0.id == id }) else { throw WalletIssue.invalidTransition }
        try updateVault {
            $0.documents.removeAll { $0.id == id }
            $0.membership[id] = nil
            if document.kind == .pid { $0.pidFormats = [:] }
            if document.kind == .age { $0.ageUses = 0; $0.ageProofs = [] }
        }
        consent = nil
        peer.clear()
        predicate.clear()
        try record(.deletion)
    }

    public func requestDisclosure(_ scenario: DisclosureScenario) throws -> WalletConsent {
        try requireActive()
        consent = nil
        let refusal: WalletIssue? = switch scenario {
        case .outsideRegistration: .outsideRegistration
        case .excessiveRetention: .retentionMismatch
        case .downgrade: .downgrade
        case .untrusted: .untrusted
        case .intermediaryMismatch: .intermediaryUnverified
        default: nil
        }
        if let refusal {
            try record(.disclosure, .failure, reason: refusal.rawValue)
            throw refusal
        }
        let now = clock()
        let claims: [String: DisclosureValue]
        if scenario == .proximity {
            _ = try activeAge()
            claims = ["age_over_18": .boolean(true)]
        } else {
            guard vault.documents.contains(where: { $0.kind == .pid && $0.expires > now }) else { throw WalletIssue.pidRequired }
            claims = ["family_name": .text("Ivanova"), "given_name": .text("Elena")]
        }
        let isBrowser = scenario == .browser
        let relyingParty = scenario == .proximity ? "assisted.age-check.rp.bg-open-wallet.test" : "egov-login.rp.bg-open-wallet.test"
        let request = WalletConsent(id: try walletReference(), relyingParty: relyingParty,
                                    purpose: scenario == .proximity ? "verify_age" : "synthetic_egov_login",
                                    controller: relyingParty, recipients: [relyingParty], retentionSeconds: 300,
                                    claims: claims, intermediary: isBrowser ? BrowserIntermediary(
                                        browserOrigin: "https://egov-login.rp.bg-open-wallet.test",
                                        name: "Synthetic Civic Intermediary", authority: "wallet.bg-open-wallet.test",
                                        purpose: "forward_authorized_response", relyingPartyClaims: Set(claims.keys),
                                        intermediaryClaims: []
                                    ) : nil, expires: now.addingTimeInterval(120))
        consent = request
        return request
    }

    public func decideDisclosure(id: String, selected: Set<String>, allow: Bool) throws -> Bool {
        guard let consent, consent.id == id, clock() < consent.expires else { throw WalletIssue.requestExpired }
        guard !allow || (!selected.isEmpty && selected == Set(consent.claims.keys)) else { throw WalletIssue.outsideRegistration }
        self.consent = nil
        if !allow {
            try record(.disclosure, .failure, reason: WalletIssue.denied.rawValue)
            return false
        }
        try DemoPresentation.consume(consent, selected: selected)
        try record(.disclosure)
        return true
    }

    public func reviewSigning() throws -> WalletSigningReview {
        try requireActive()
        let pdf = DemoSigning.pdf()
        let review = WalletSigningReview(id: try walletReference(), pdf: pdf, digest: try WalletEncoding.sha256Hex(pdf))
        signing = (review, clock().addingTimeInterval(120))
        return review
    }

    public func sign(reviewID: String, authorization: WalletDeviceEvidence) throws -> WalletSigningResult {
        guard let signing, signing.review.id == reviewID, clock() < signing.expires else { throw WalletIssue.requestExpired }
        try verifyUserProof(authorization, challenge: reviewID)
        self.signing = nil
        let result = try DemoSigning.sign(signing.review.pdf, now: clock())
        try record(.signing)
        return result
    }

    public func cancelSigning() { signing = nil }

    public func deleteActivity(_ id: String, warning: ConsequenceWarning) throws {
        guard journal.entries.contains(where: { $0.id == id }), warning.shown,
              !warning.text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { throw WalletIssue.invalidTransition }
        try updateJournal { $0.entries.removeAll { $0.id == id } }
    }

    public func exportHistory(scope: Set<String>, passphrase: Data, authorization: WalletDeviceEvidence) throws -> Data {
        guard !scope.isEmpty, scope.isSubset(of: Set(journal.entries.map(\.id))) else { throw WalletIssue.invalidTransition }
        try verifyUserProof(authorization, challenge: WalletAuthorizationScope.history(scope))
        var secure = passphrase.withUnsafeBytes { Data($0) }
        defer { secure.eraseWalletBytes() }
        let metadata = HistoryExportMetadata(profileID: SyntheticHistoryExport.activeProfileID, schemaVersion: 1,
                                             createdAt: ISO8601DateFormatter().string(from: clock()), selectedRecordIDs: scope.sorted())
        var random = OSRandomOctets()
        return try SyntheticHistoryExport.exportBytes(metadata: metadata, passwordUTF8: secure, random: &random)
    }

    public func quarantineHistory() throws -> WalletQuarantine {
        if let existing = journal.quarantine { return existing }
        // This operation explicitly demonstrates corruption using the history partition.
        let original = try storage.load(.history)
        let corrupt = Data("BGOW_DEMO_DAMAGED_HISTORY".utf8)
        do {
            try storage.save(corrupt, partition: .history)
            let evidence = try storage.quarantineHistory() ??
                WalletQuarantine(digest: WalletEncoding.sha256Hex(corrupt), size: corrupt.count)
            try updateJournal { $0 = DemoActivityJournal(quarantine: evidence) }
            return evidence
        } catch {
            if let original { try? storage.save(original, partition: .history) }
            throw error
        }
    }

    public func handoff(_ kind: WalletHandoff) throws -> WalletHandoffResult {
        let reference = try walletReference()
        let settings: (HandoffChannel, HandoffPurpose, String, Set<String>, ActivityKind)
        switch kind {
        case .recovery: settings = (.selfCare, .lostUnitRecovery, "selfcare.bg-open-wallet.test", ["unit_reference"], .recovery)
        case .support: settings = (.support, .technicalSupport, "support.bg-open-wallet.test", ["case_summary"], .support)
        case .controller: settings = (.controllerRights, .controllerRightsAction, "rights.bg-open-wallet.test",
                                      ["action", "controller_reference"], .rights)
        case .dpa, .blockedRequest:
            let host = kind == .dpa ? "dpa.bg-open-wallet.test" : "report.egov-login.rp.bg-open-wallet.test"
            let plan = try SyntheticTransportTrust.plan(for: host)
            try record(.report, .pending)
            return WalletHandoffResult(reference: reference, authority: plan.authority, transport: .queued, disposition: nil)
        }
        let admitted = try handoffPolicy.admit(.init(channel: settings.0, purpose: settings.1, authority: settings.2,
                                                     oneTimeReference: reference, selectedScope: settings.3))
        let handedOff = try handoffPolicy.advanceTransport(admitted, to: .handedOff)
        let disposition = kind == .controller ? try handoffPolicy.beginRights(handedOff).disposition : nil
        try record(settings.4, .pending)
        return WalletHandoffResult(reference: reference, authority: handedOff.authority, transport: handedOff.transportState,
                                   disposition: disposition)
    }

    func requireActive() throws {
        guard activation == .active else { throw WalletIssue.activationRequired }
    }

    func activeAge() throws -> WalletDocument {
        let now = clock()
        guard let document = vault.documents.first(where: { $0.kind == .age && $0.issuedAt <= now && $0.expires > now })
        else { throw WalletIssue.ageRequired }
        return document
    }

    func admittedCatalogue() async throws -> AdmittedCatalogueSnapshot {
        let epoch = sessionRevision
        let admitted = try await catalogue.refresh(catalogueInput)
        guard epoch == sessionRevision else { throw WalletIssue.requestExpired }
        return admitted
    }

    func verifyUserProof(_ proof: WalletDeviceEvidence, challenge: String) throws {
        _ = try proof.verify(challenge: challenge)
        let now = clock()
        usedUserProofs = usedUserProofs.filter { $0.value > now }
        let digest = try WalletEncoding.sha256Hex(proof.signature)
        guard usedUserProofs[digest] == nil else { throw WalletIssue.replay }
        usedUserProofs[digest] = now.addingTimeInterval(86_400)
    }

    func updateVault(_ change: (inout DemoVault) -> Void) throws {
        var next = vault
        change(&next)
        try storage.save(JSONEncoder().encode(next), partition: .vault)
        vault = next
    }

    func updateJournal(_ change: (inout DemoActivityJournal) -> Void) throws {
        var next = journal
        change(&next)
        try storage.save(JSONEncoder().encode(next), partition: .history)
        journal = next
    }

    func record(_ kind: ActivityKind, _ disposition: MigrationDisposition = .success, reason: String? = nil,
                transactionID: String? = nil) throws {
        let entry = WalletActivity(id: try transactionID ?? walletReference(), date: clock(), kind: kind,
                                   disposition: disposition, reason: reason)
        try updateJournal { $0.entries.append(entry) }
    }
}

public enum WalletAuthorizationScope {
    public static func history(_ identifiers: Set<String>) -> String {
        "history-export:" + identifiers.sorted().joined(separator: ",")
    }

    public static func migration(_ choices: [String: MigrationChoice]) -> String {
        "migration-export:" + choices.keys.sorted().compactMap { id in choices[id].map { id + "=" + $0.rawValue } }.joined(separator: ",")
    }
}
