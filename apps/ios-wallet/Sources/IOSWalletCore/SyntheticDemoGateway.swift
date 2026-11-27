import Foundation

public enum DemoWalletPartition: String, Sendable { case vault, history, catalogue, enrollmentKeys, liveMembership }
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

public final class EnrollmentKeyStaging: @unchecked Sendable {
    private let storage: any DemoWalletStorage
    private let deleteKey: @Sendable (String) throws -> Void
    private let lock = NSLock()
    private var active: Set<String> = []

    public init(storage: any DemoWalletStorage, deleteKey: @escaping @Sendable (String) throws -> Void) {
        self.storage = storage
        self.deleteKey = deleteKey
    }

    func stage(_ reference: String) throws {
        try lock.withLock {
            var staged = try load()
            try requireContract(staged.insert(reference).inserted, "duplicate enrollment reference")
            try save(staged)
            active.insert(reference)
        }
    }

    public func withStagedKey<T>(_ reference: String, operation: () throws -> T) throws -> T {
        try lock.withLock {
            guard active.contains(reference) else { throw WalletIssue.requestExpired }
            return try operation()
        }
    }

    func resolve(_ reference: String, committed: Bool) throws {
        try lock.withLock {
            active.remove(reference)
            var staged = try load()
            guard staged.remove(reference) != nil else { return }
            if !committed { try deleteKey(reference) }
            try save(staged)
        }
    }

    func reconcile(committed: Set<String>) throws {
        try lock.withLock {
            active.removeAll()
            let staged = try load()
            guard !staged.isEmpty else { return }
            for reference in staged.subtracting(committed).sorted() { try deleteKey(reference) }
            try save([])
        }
    }

    private func load() throws -> Set<String> {
        guard let data = try storage.load(.enrollmentKeys) else { return [] }
        return try JSONDecoder().decode(Set<String>.self, from: data)
    }

    private func save(_ staged: Set<String>) throws {
        try storage.save(JSONEncoder().encode(staged.sorted()), partition: .enrollmentKeys)
    }
}

struct DemoVault: Codable {
    var units: [WalletUnitSummary] = []
    var documents: [WalletDocument] = []
    var membership: [String: [Data]] = [:]
    var deferredMembership: DemoDeferredMembership?
    var pidFormats: [String: Data] = [:]
    var pidIssuerSPKI: Data?
    var pendingActivity: [WalletActivity]?
    var ageUses = 0
    var ageProofs: [DemoAgeProof.Entry] = []
    var paymentReplay: [String: Date] = [:]
    var paymentPINFailures: [Date]?
    var migrationItems: [String: MigrationImportedItem] = [:]
    var migrationReissuance: [String: MigrationCredentialInfo] = [:]
}

struct DemoDeferredMembership: Codable {
    let reference: String
    let issuer: FullIssuer
    let expires: Date
}

struct DemoActivityJournal: Codable {
    var entries: [WalletActivity] = []
    var quarantine: WalletQuarantine?
}

public actor SyntheticDemoGateway: WalletFlowGateway {
    let storage: any DemoWalletStorage
    let enrollmentKeys: EnrollmentKeyStaging?
    let clock: @Sendable () -> Date
    private let consumePresentation: @Sendable (WalletConsent, Set<String>) throws -> Void
    let catalogue: CatalogueAdmission
    let catalogueInput: CatalogueSnapshotInput
    let membershipIssuer: DemoMembershipIssuer
    var vault: DemoVault
    var journal: DemoActivityJournal
    var activation: WalletActivationStep
    var activationAttempt: (id: String, at: Date, device: (digest: String, reference: String)?, recovery: String?)?
    var pid: DemoPIDTransaction?
    var consent: (request: WalletConsent, subject: String)?
    var signing: (review: WalletSigningReview, expires: Date)?
    var secondDevice = SecondDeviceFlow()
    var peer: PeerFlow
    var predicate = AgePredicateFlow()
    var payment: PaymentFlow
    let handoffPolicy = PurposeBoundHandoffPolicy()
    let migrationHistory = LocalHistoryStore(minimumRetention: .unknown)
    var authorizations: [WalletAuthorizationScope: (challenge: String, expires: Date)] = [:]
    var sessionRevision = 0

    public init(storage: any DemoWalletStorage = EphemeralDemoWalletStorage(),
                enrollmentKeys: EnrollmentKeyStaging? = nil,
                clock: @escaping @Sendable () -> Date = Date.init) throws {
        try self.init(storage: storage, enrollmentKeys: enrollmentKeys, clock: clock, consumePresentation: DemoPresentation.consume)
    }

    init(storage: any DemoWalletStorage, enrollmentKeys: EnrollmentKeyStaging? = nil, clock: @escaping @Sendable () -> Date,
         membershipModes: [MembershipMode] = MembershipMode.allCases,
         consumePresentation: @escaping @Sendable (WalletConsent, Set<String>) throws -> Void) throws {
        self.storage = storage
        self.enrollmentKeys = enrollmentKeys
        self.clock = clock
        self.consumePresentation = consumePresentation
        let releaseKey = try WalletECDSA.generate()
        let issuer = try DemoMembershipIssuer()
        catalogue = CatalogueAdmission(runID: "ios-wallet-demo", releaseKey: releaseKey.publicKey,
                                       checkpoints: LocalCatalogueCheckpoints(), clock: clock)
        catalogueInput = try DemoCatalogue.input(releaseKey: releaseKey, membershipKeyID: issuer.keyID,
                                                  membershipModes: membershipModes)
        membershipIssuer = issuer
        peer = try PeerFlow()
        payment = try PaymentFlow()
        let decoder = JSONDecoder()
        if let data = try storage.load(.vault) {
            var loaded = try decoder.decode(DemoVault.self, from: data)
            // Older versions used the activation receipt's lifetime in the UI. The issued token
            // can expire slightly earlier when the user took time to activate the completed pair.
            if loaded.pidIssuerSPKI == nil, let index = loaded.documents.firstIndex(where: { $0.kind == .pid }) {
                let pid = loaded.documents[index]
                if let verified = try? DemoCredentialProjection.pid(document: pid, formats: loaded.pidFormats, issuerSPKI: nil),
                   verified.expires < pid.expires {
                    loaded.documents[index] = WalletDocument(id: pid.id, kind: pid.kind, issuer: pid.issuer,
                        issuedAt: pid.issuedAt, expires: verified.expires, formats: pid.formats, receipt: pid.receipt, count: pid.count)
                }
            }
            vault = loaded
        } else {
            vault = DemoVault()
        }
        activation = vault.units.first?.keyReference == nil ? .device : .active
        journal = try Self.loadJournal(from: storage)
        try enrollmentKeys?.reconcile(committed: Set(vault.units.compactMap(\.keyReference)))
        try? Self.flushActivity(storage: storage, vault: &vault, journal: &journal)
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

    public func snapshot() async -> WalletSnapshot {
        try? flushActivity()
        let projections = vault.documents.compactMap { document in
            (try? credentialProjection(for: document)).map { (document.id, $0.claims) }
        }
        return WalletSnapshot(activation: activation, documents: vault.documents,
                              history: activityEntries.reversed(), units: vault.units, quarantine: journal.quarantine,
                              documentClaims: Dictionary(uniqueKeysWithValues: projections))
    }

    public func clearSession() async {
        sessionRevision += 1
        if activation != .active { activation = .device }
        if let reference = activationAttempt?.id { try? enrollmentKeys?.resolve(reference, committed: false) }
        activationAttempt = nil
        authorizations.removeAll()
        resetPID()
        consent = nil
        signing = nil
        peer.clear()
        predicate.clear()
        if let reference = secondDevice.pendingChallenge { try? abandonSecondDevice(reference) }
        payment.clear()
    }

    public func beginActivation() async throws -> String {
        guard activation != .active else { throw WalletIssue.invalidTransition }
        if let reference = activationAttempt?.id { try enrollmentKeys?.resolve(reference, committed: false) }
        activationAttempt = nil
        let id = try walletReference()
        try enrollmentKeys?.stage(id)
        activationAttempt = (id, clock(), nil, nil)
        activation = .device
        return id
    }

    public func submitDeviceEvidence(_ evidence: WalletDeviceEvidence) async throws {
        guard activation == .device, let attempt = activationAttempt, clock() < attempt.at.addingTimeInterval(120)
        else { throw WalletIssue.requestExpired }
        guard enrollmentKeys == nil || evidence.keyReference == attempt.id else { throw WalletIssue.reauthentication }
        activationAttempt?.device = (try evidence.verify(challenge: attempt.id), evidence.keyReference)
        activation = .recovery
    }

    public func confirmRecovery() async throws {
        guard activation == .recovery, let attempt = activationAttempt, clock() < attempt.at.addingTimeInterval(120)
        else { throw WalletIssue.recoveryRequired }
        // Independent provider fixture. The recovery reference is minted separately from the device proof.
        activationAttempt?.recovery = try walletReference()
        activation = .ready
    }

    public func finishActivation(failBootstrap: Bool) async throws {
        guard activation == .ready, let attempt = activationAttempt,
              let device = attempt.device, let recovery = attempt.recovery else { throw WalletIssue.recoveryRequired }
        do {
            guard !failBootstrap, clock() < attempt.at.addingTimeInterval(120) else { throw WalletIssue.bootstrapFailed }
            let result = try DemoActivation.commit(attempt: attempt.id, issued: attempt.at, key: device.digest,
                                                   recovery: recovery, now: clock())
            let unit = WalletUnitSummary(id: result.id, keyDigest: device.digest, keyReference: device.reference)
            try updateVault(.activation) { $0.units = [unit] }
        } catch {
            activationAttempt = nil
            activation = .failed
            try? enrollmentKeys?.resolve(attempt.id, committed: false)
            try? record(.activation, .failure, reason: WalletIssuePresentation.code(for: error))
            throw error
        }
        activationAttempt = nil
        activation = .active
        // A marker left after the vault commits is reconciled against the committed unit.
        try? enrollmentKeys?.resolve(attempt.id, committed: true)
    }

    public func cancelActivation() async throws {
        guard activation != .active else { throw WalletIssue.invalidTransition }
        let reference = activationAttempt?.id
        activationAttempt = nil
        activation = .cancelled
        if let reference { try enrollmentKeys?.resolve(reference, committed: false) }
        try record(.activation, .failure, reason: MigrationReason.cancelled.rawValue)
    }

    public func discardActivation(challenge: String) async {
        guard activationAttempt?.id == challenge else { return }
        try? await cancelActivation()
    }

    public func beginPID(_ scenario: PIDScenario) async throws -> PIDTransactionState {
        try requireActive()
        let now = clock()
        guard !vault.documents.contains(where: { $0.kind == .pid && $0.isValid(at: now) }) else { throw WalletIssue.invalidTransition }
        resetPID()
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

    public func advancePID() async throws -> PIDTransactionState {
        try requireActive()
        guard let pid else { throw WalletIssue.invalidTransition }
        do {
            if let completed = try pid.advance(now: clock()) {
                try updateVault(.issuance, transactionID: completed.document.id) {
                    $0.documents.removeAll { $0.kind == .pid }
                    $0.documents.append(completed.document)
                    $0.pidFormats = completed.formats
                    $0.pidIssuerSPKI = completed.issuerSPKI
                }
                self.pid = nil
            }
            return pid.client.state
        } catch let issue as WalletIssue where issue == .invalidNonce {
            throw issue
        } catch {
            resetPID()
            try record(.issuance, .failure, reason: WalletIssuePresentation.code(for: error))
            throw error
        }
    }

    public func cancelPID() async { resetPID() }

    private func resetPID() {
        pid?.client.cancelOrCrash()
        pid = nil
    }

    public func issueAge() async throws -> WalletDocument {
        try requireActive()
        let now = clock()
        guard vault.documents.contains(where: { $0.kind == .pid && $0.isValid(at: now) }) else { throw WalletIssue.pidRequired }
        guard !vault.documents.contains(where: { $0.kind == .age && $0.isValid(at: now) }) else { throw WalletIssue.invalidTransition }
        let document = WalletDocument(id: try walletReference(), kind: .age, issuer: "attest.bg-open-wallet.test",
                                      issuedAt: now, expires: Date(timeIntervalSince1970: floor(now.timeIntervalSince1970) + 86_400), formats: ["mDoc"],
                                      receipt: nil, count: 30)
        let pool = try DemoAgeProof.issue(for: document, issuer: membershipIssuer.key)
        try updateVault(.issuance, transactionID: document.id) {
            $0.documents.removeAll { $0.kind == .age }
            $0.documents.append(document)
            $0.ageUses = 0
            $0.ageProofs = pool
        }
        return document
    }

    public func deleteDocument(_ id: String) async throws {
        try requireActive()
        guard let document = vault.documents.first(where: { $0.id == id }) else { throw WalletIssue.invalidTransition }
        try updateVault(.deletion) {
            $0.documents.removeAll { $0.id == id }
            $0.membership[id] = nil
            if document.kind == .pid { $0.pidFormats = [:]; $0.pidIssuerSPKI = nil }
            if document.kind == .age { $0.ageUses = 0; $0.ageProofs = [] }
        }
        consent = nil
        peer.clear()
        predicate.clear()
    }

    public func requestDisclosure(_ scenario: DisclosureScenario) async throws -> WalletConsent {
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
        let document: WalletDocument
        if scenario == .proximity {
            document = try activeAge()
        } else {
            guard let pid = vault.documents.first(where: { $0.kind == .pid && $0.isValid(at: now) })
            else { throw WalletIssue.pidRequired }
            document = pid
        }
        let projection = try credentialProjection(for: document)
        guard now < projection.expires else { throw WalletIssue.requestExpired }
        let claims = projection.claims
        let isBrowser = scenario == .browser
        let relyingParty = scenario == .proximity ? "assisted.age-check.rp.bg-open-wallet.test" : "egov-login.rp.bg-open-wallet.test"
        let request = try WalletConsent(id: walletReference(), relyingParty: relyingParty,
                                    purpose: scenario == .proximity ? "verify_age" : "synthetic_egov_login",
                                    controller: relyingParty, recipients: [relyingParty], retentionSeconds: 300,
                                    claims: claims, intermediary: isBrowser ? BrowserIntermediary(
                                        browserOrigin: "https://egov-login.rp.bg-open-wallet.test",
                                        name: WalletOperationLocale.current == .bg
                                            ? "Посредник при заявки за самоличност" : "Identity Request Intermediary",
                                        authority: "wallet.bg-open-wallet.test",
                                        purpose: "forward_authorized_response", relyingPartyClaims: Set(claims.keys),
                                        intermediaryClaims: []
                                    ) : nil, expires: now.addingTimeInterval(120), credentialExpiresAt: projection.expires)
        consent = (request, document.id)
        return request
    }

    public func cancelDisclosure() async { consent = nil }

    public func decideDisclosure(id: String, selected: Set<String>, allow: Bool) async throws -> Bool {
        let now = clock()
        guard let pending = consent, pending.request.id == id else { throw WalletIssue.requestExpired }
        let request = pending.request
        self.consent = nil
        guard allow else {
            try record(.disclosure, .failure, reason: WalletIssue.denied.rawValue)
            return false
        }
        guard request.isCurrent(at: now),
              vault.documents.contains(where: { $0.id == pending.subject && $0.isValid(at: now) })
        else { throw WalletIssue.requestExpired }
        try consumePresentation(request, selected)
        try record(.disclosure)
        return true
    }

    private func credentialProjection(for document: WalletDocument) throws -> DemoCredentialProjection {
        switch document.kind {
        case .pid:
            return try .pid(document: document, formats: vault.pidFormats, issuerSPKI: vault.pidIssuerSPKI)
        case .age:
            guard let attestation = vault.ageProofs.first?.attestation else { throw WalletIssue.invalidSignature }
            return try .age(attestation, document: document, issuer: membershipIssuer.key.publicKey)
        case .membership:
            guard let token = vault.membership[document.id]?.first else { throw WalletIssue.invalidSignature }
            return try membershipIssuer.projection(token, document: document)
        }
    }

    public func reviewSigning() async throws -> WalletSigningReview {
        try requireActive()
        let pdf = DemoSigning.pdf(locale: WalletOperationLocale.current)
        let review = WalletSigningReview(id: try walletReference(), pdf: pdf, digest: try WalletEncoding.sha256Hex(pdf))
        signing = (review, clock().addingTimeInterval(120))
        return review
    }

    public func sign(reviewID: String, authorization: WalletDeviceEvidence) async throws -> WalletSigningResult {
        guard let signing, signing.review.id == reviewID, clock() < signing.expires else { throw WalletIssue.requestExpired }
        try verifyUserProof(authorization, challenge: reviewID)
        self.signing = nil
        let result = try DemoSigning.sign(signing.review.pdf, now: clock())
        try record(.signing)
        return result
    }

    public func cancelSigning() async { signing = nil }

    public func deleteActivity(_ id: String, warning: ConsequenceWarning) async throws {
        guard activityEntries.contains(where: { $0.id == id }), warning.shown,
              !warning.text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { throw WalletIssue.invalidTransition }
        try updateJournal { $0.entries.removeAll { $0.id == id } }
    }

    public func exportHistory(scope: Set<String>, passphrase: Data, authorization: WalletDeviceEvidence) async throws -> Data {
        guard !scope.isEmpty, scope.isSubset(of: Set(activityEntries.map(\.id))) else { throw WalletIssue.invalidTransition }
        try verifyUserProof(authorization, scope: .history(scope))
        var secure = passphrase.withUnsafeBytes { Data($0) }
        defer { secure.eraseWalletBytes() }
        let metadata = HistoryExportMetadata(profileID: SyntheticHistoryExport.activeProfileID, schemaVersion: 1,
                                             createdAt: ISO8601DateFormatter().string(from: clock()), selectedRecordIDs: scope.sorted())
        var random = OSRandomOctets()
        return try SyntheticHistoryExport.exportBytes(metadata: metadata, passwordUTF8: secure, random: &random)
    }

    public func handoff(_ kind: WalletHandoff) async throws -> WalletHandoffResult {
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
        guard let document = vault.documents.first(where: { $0.kind == .age && $0.isValid(at: now) })
        else { throw WalletIssue.ageRequired }
        return document
    }

    func admittedCatalogue() async throws -> AdmittedCatalogueSnapshot {
        let epoch = sessionRevision
        let admitted = try await catalogue.refresh(catalogueInput)
        guard epoch == sessionRevision else { throw WalletIssue.requestExpired }
        return admitted
    }

    public func authorizationChallenge(for scope: WalletAuthorizationScope) async throws -> String {
        try requireActive()
        let now = clock()
        authorizations = authorizations.filter { now < $0.value.expires }
        let challenge = try walletReference()
        authorizations[scope] = (challenge, now.addingTimeInterval(120))
        return challenge
    }

    func verifyUserProof(_ proof: WalletDeviceEvidence, scope: WalletAuthorizationScope) throws {
        guard let pending = authorizations[scope], clock() < pending.expires else { throw WalletIssue.requestExpired }
        try verifyUserProof(proof, challenge: pending.challenge)
        authorizations[scope] = nil
    }

    func verifyUserProof(_ proof: WalletDeviceEvidence, challenge: String) throws {
        let digest = try proof.verify(challenge: challenge)
        guard vault.units.contains(where: { $0.keyReference == proof.keyReference && $0.keyDigest == digest })
        else { throw WalletIssue.reauthentication }
    }
}

public enum WalletAuthorizationScope: Hashable, Sendable {
    case history(Set<String>)
    case migration([String: MigrationChoice])
    case payment(String)
}
