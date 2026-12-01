import Foundation

public enum DemoWalletPartition: String, Sendable {
    case vault, history, catalogue, enrollmentKeys, liveMembership, liveActivation, liveEnrollmentKeys
}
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
    private let partition: DemoWalletPartition
    private let lock = NSLock()
    private var active: Set<String> = []

    public init(storage: any DemoWalletStorage, partition: DemoWalletPartition = .enrollmentKeys,
                deleteKey: @escaping @Sendable (String) throws -> Void) {
        self.storage = storage
        self.partition = partition
        self.deleteKey = deleteKey
    }

    func stage(_ reference: String) throws {
        try stage([reference])
    }

    func stage(_ references: [String]) throws {
        guard !references.isEmpty else { return }
        try lock.withLock {
            var staged = try load()
            for reference in references {
                try requireContract(staged.insert(reference).inserted, "duplicate staged key reference")
            }
            try save(staged)
            active.formUnion(references)
        }
    }

    public func withStagedKey<T>(_ reference: String, operation: () throws -> T) throws -> T {
        try lock.withLock {
            guard active.contains(reference) else { throw WalletIssue.requestExpired }
            return try operation()
        }
    }

    func resolve(_ reference: String, committed: Bool) throws {
        try resolve([reference], committed: committed)
    }

    func resolve(_ references: [String], committed: Bool) throws {
        guard !references.isEmpty else { return }
        try lock.withLock {
            active.subtract(references)
            var staged = try load()
            let resolving = staged.intersection(references)
            guard !resolving.isEmpty else { return }
            if !committed {
                for reference in resolving.sorted() { try deleteKey(reference) }
            }
            staged.subtract(resolving)
            try save(staged)
        }
    }

    func reconcile(committed: Set<String>, retaining pending: Set<String> = []) throws {
        try lock.withLock {
            active.removeAll()
            let staged = try load()
            guard !staged.isEmpty else { return }
            for reference in staged.subtracting(committed).subtracting(pending).sorted() { try deleteKey(reference) }
            try save(staged.intersection(pending))
        }
    }

    private func load() throws -> Set<String> {
        guard let data = try storage.load(partition) else { return [] }
        return try JSONDecoder().decode(Set<String>.self, from: data)
    }

    private func save(_ staged: Set<String>) throws {
        try storage.save(JSONEncoder().encode(staged.sorted()), partition: partition)
    }
}

struct StoredPINHash: Codable, Equatable, Sendable {
    let salt: Data
    let hash: Data
    let iterations: Int

    init(salt: Data, hash: Data, iterations: Int = PaymentFlow.pinPBKDF2Iterations) {
        self.salt = salt
        self.hash = hash
        self.iterations = iterations
    }

    init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        salt = try container.decode(Data.self, forKey: .salt)
        hash = try container.decode(Data.self, forKey: .hash)
        iterations = try container.decodeIfPresent(Int.self, forKey: .iterations) ?? PaymentFlow.legacyPINPBKDF2Iterations
        guard iterations >= PaymentFlow.legacyPINPBKDF2Iterations else {
            throw DecodingError.dataCorruptedError(
                forKey: .iterations, in: container, debugDescription: "PIN PBKDF2 iterations below minimum"
            )
        }
    }
}

struct DemoVault: Codable {
    var units: [WalletUnitSummary] = []
    var documents: [WalletDocument] = []
    var membership: [String: [Data]] = [:]
    var deferredMembership: DemoDeferredMembership?
    var pidFormats: [String: Data] = [:]
    var pidIssuerSPKI: Data?
    var pidHolderKeyIDs: [String]?
    var mdlCredential: Data?
    var mdlIssuerSPKI: Data?
    var mdlHolderKeyID: String?
    var mdlHolderPrivateKey: Data?
    var ehicCredential: Data?
    var ehicIssuerSPKI: Data?
    var ehicHolderKeyID: String?
    var ehicHolderPrivateKey: Data?
    var pendingActivity: [WalletActivity]?
    var ageUses = 0
    var ageProofs: [DemoAgeProof.Entry] = []
    var paymentReplay: [String: Date] = [:]
    var paymentPINFailures: [Date]?
    var paymentPINHash: StoredPINHash?
    var migrationItems: [String: MigrationImportedItem] = [:]
    var migrationReissuance: [String: MigrationCredentialInfo] = [:]

    var protectedKeyReferences: Set<String> {
        let holderIDs = (pidHolderKeyIDs ?? [])
            + (mdlHolderKeyID.map { [$0] } ?? [])
            + (ehicHolderKeyID.map { [$0] } ?? [])
            + ageProofs.compactMap(\.hardwareKeyID)
        return Set(units.compactMap(\.keyReference))
            .union(holderIDs.map { WalletKeyPurpose.holder.rawValue + ":" + $0 })
    }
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
    let hardware: (any PhysicalSecureEnclaveBridge)?
    let clock: @Sendable () -> Date
    private let consumePresentation: @Sendable (WalletConsent, Set<String>) throws -> Void
    private let issueAgePool: @Sendable (WalletDocument, WalletECDSAKey, (any PhysicalSecureEnclaveBridge)?, [String]) throws -> [DemoAgeProof.Entry]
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
                hardware: (any PhysicalSecureEnclaveBridge)? = nil,
                clock: @escaping @Sendable () -> Date = Date.init) throws {
        try self.init(storage: storage, enrollmentKeys: enrollmentKeys, hardware: hardware, clock: clock,
                      consumePresentation: DemoPresentation.consume)
    }

    init(storage: any DemoWalletStorage, enrollmentKeys: EnrollmentKeyStaging? = nil,
         hardware: (any PhysicalSecureEnclaveBridge)? = nil, clock: @escaping @Sendable () -> Date,
         membershipModes: [MembershipMode] = MembershipMode.allCases,
         consumePresentation: @escaping @Sendable (WalletConsent, Set<String>) throws -> Void = DemoPresentation.consume,
         issueAgePool: @escaping @Sendable (WalletDocument, WalletECDSAKey, (any PhysicalSecureEnclaveBridge)?, [String]) throws -> [DemoAgeProof.Entry] = DemoAgeProof.issue) throws {
        self.storage = storage
        self.enrollmentKeys = enrollmentKeys
        self.hardware = hardware
        if let hardware {
            guard enrollmentKeys != nil, hardware.lane == .physicalSecureEnclave, hardware.assuranceClaim == .none
            else { throw WalletIssue.storage }
        }
        self.clock = clock
        self.consumePresentation = consumePresentation
        self.issueAgePool = issueAgePool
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
            vault = try decoder.decode(DemoVault.self, from: data)
        } else {
            vault = DemoVault()
        }
        if let unit = vault.units.first, let reference = unit.keyReference {
            if let hardware, (try? hardware.openUnitKey(id: reference, expectedDigest: unit.keyDigest)) == nil {
                activation = .reenrollmentRequired
            } else {
                activation = .active
            }
        } else {
            activation = .device
        }
        journal = try Self.loadJournal(from: storage)
        try enrollmentKeys?.reconcile(committed: vault.protectedKeyReferences)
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
        let documents = vault.documents.map { document -> WalletDocument in
            guard document.kind == .age else { return document }
            return WalletDocument(
                id: document.id, kind: document.kind, issuer: document.issuer,
                issuedAt: document.issuedAt, expires: document.expires,
                formats: document.formats, receipt: document.receipt,
                count: document.count, remainingCount: max(0, document.count - vault.ageUses)
            )
        }
        let projections = vault.documents.compactMap { document in
            (try? credentialProjection(for: document)).map { (document.id, $0.claims) }
        }
        return WalletSnapshot(activation: activation, documents: documents,
                              history: activityEntries.reversed(), units: vault.units, quarantine: journal.quarantine,
                              documentClaims: Dictionary(projections, uniquingKeysWith: { first, _ in first }),
                              hasPaymentPIN: vault.paymentPINHash != nil)
    }

    public func clearSession() async {
        sessionRevision += 1
        if activation != .active, activation != .reenrollmentRequired { activation = .device }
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
        try verifyEnrollmentKey(evidence, challenge: attempt.id)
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
        let transaction = try DemoPIDTransaction(now: clock(), simulateNonce: scenario == .invalidNonce, usesHardware: hardware != nil)
        try stageHardwareKeys(transaction.holderKeyIDs, purpose: .holder)
        pid = transaction
        return transaction.client.state
    }

    public func advancePID() async throws -> PIDTransactionState {
        try requireActive()
        guard let pid else { throw WalletIssue.invalidTransition }
        var stagedAgeKeys: [String] = []
        do {
            if let completed = try pid.advance(now: clock(), hardware: hardware, unit: vault.units.first) {
                let now = clock()
                let hasUsableAge = vault.documents.contains {
                    $0.kind == .age && $0.isValid(at: now) && vault.ageUses < $0.count
                }
                let preparedAge: (document: WalletDocument, pool: [DemoAgeProof.Entry], addedKeys: [String])?
                if !hasUsableAge {
                    let ageDocument = WalletDocument(
                        id: try walletReference(), kind: .age, issuer: "attest.bg-open-wallet.test",
                        issuedAt: now, expires: Date(timeIntervalSince1970: floor(now.timeIntervalSince1970) + 86_400),
                        formats: ["ISO/IEC 18013-5 mDoc"], receipt: nil, count: 30, remainingCount: 30
                    )
                    let addedAgeKeys = hardware == nil ? [] : (0..<ageDocument.count).map { "\(ageDocument.id).\($0)" }
                    try stageHardwareKeys(addedAgeKeys, purpose: .holder)
                    stagedAgeKeys = addedAgeKeys
                    let pool = try issueAgePool(ageDocument, membershipIssuer.key, hardware, addedAgeKeys)
                    preparedAge = (ageDocument, pool, addedAgeKeys)
                } else {
                    preparedAge = nil
                }

                let pidHolders = pid.holderKeyIDs
                let retired = (vault.pidHolderKeyIDs ?? []) + (preparedAge != nil ? vault.ageProofs.compactMap(\.hardwareKeyID) : [])
                let keeping = pidHolders + (preparedAge?.addedKeys ?? [])
                var activities: [(kind: ActivityKind, disposition: MigrationDisposition, reason: String?, transactionID: String?)] = [
                    (.issuance, .success, nil, completed.document.id),
                ]
                if let preparedAge {
                    activities.append((.issuance, .success, nil, preparedAge.document.id))
                }
                try replacingHolderKeys(retiring: retired, keeping: keeping) {
                    try updateVault(activities: activities) {
                        $0.documents.removeAll { $0.kind == .pid }
                        $0.documents.append(completed.document)
                        $0.pidFormats = completed.formats
                        $0.pidIssuerSPKI = completed.issuerSPKI
                        $0.pidHolderKeyIDs = pidHolders
                        if let preparedAge {
                            $0.documents.removeAll { $0.kind == .age }
                            $0.documents.append(preparedAge.document)
                            $0.ageUses = 0
                            $0.ageProofs = preparedAge.pool
                        }
                    }
                }
                stagedAgeKeys = []
            }
            if pid.client.state == .active { self.pid = nil }
            return pid.client.state
        } catch let issue as WalletIssue where issue == .invalidNonce {
            throw issue
        } catch {
            if !stagedAgeKeys.isEmpty {
                try? resolveHardwareKeys(stagedAgeKeys, purpose: .holder, committed: false)
            }
            resetPID()
            try record(.issuance, .failure, reason: WalletIssuePresentation.code(for: error))
            throw error
        }
    }

    public func cancelPID() async { resetPID() }

    private func resetPID() {
        if let pid {
            pid.client.cancelOrCrash()
            try? resolveHardwareKeys(pid.holderKeyIDs, purpose: .holder, committed: false)
        }
        pid = nil
    }

    public func issueMDL() async throws -> WalletDocument {
        try requireActive()
        let now = clock()
        guard !vault.documents.contains(where: { $0.kind == .mdl && $0.isValid(at: now) }) else {
            throw WalletIssue.invalidTransition
        }
        let id = try walletReference()
        let holderKeyID = hardware == nil ? nil : "\(id).mdl"
        let added = holderKeyID.map { [$0] } ?? []
        let retired = vault.mdlHolderKeyID.map { [$0] } ?? []
        try stageHardwareKeys(added, purpose: .holder)
        let issued: (document: WalletDocument, credential: Data, issuerSPKI: Data, holderPrivateKey: Data?)
        do {
            issued = try DemoMDLIssuer.issue(id: id, now: now, hardware: hardware, holderKeyID: holderKeyID)
            try replacingHolderKeys(retiring: retired, keeping: added) {
                try updateVault(.issuance, transactionID: issued.document.id) {
                    $0.documents.removeAll { $0.kind == .mdl }
                    $0.documents.append(issued.document)
                    $0.mdlCredential = issued.credential
                    $0.mdlIssuerSPKI = issued.issuerSPKI
                    $0.mdlHolderKeyID = holderKeyID
                    $0.mdlHolderPrivateKey = issued.holderPrivateKey
                }
            }
        } catch {
            try? resolveHardwareKeys(added, purpose: .holder, committed: false)
            throw error
        }
        return issued.document
    }

    public func issueEHIC() async throws -> WalletDocument {
        try requireActive()
        let now = clock()
        guard !vault.documents.contains(where: { $0.kind == .ehic && $0.isValid(at: now) }) else {
            throw WalletIssue.invalidTransition
        }
        let id = try walletReference()
        let holderKeyID = hardware == nil ? nil : "\(id).ehic"
        let added = holderKeyID.map { [$0] } ?? []
        let retired = vault.ehicHolderKeyID.map { [$0] } ?? []
        try stageHardwareKeys(added, purpose: .holder)
        let issued: (document: WalletDocument, credential: Data, issuerSPKI: Data, holderPrivateKey: Data?)
        do {
            issued = try DemoEHICIssuer.issue(id: id, now: now, hardware: hardware, holderKeyID: holderKeyID)
            try replacingHolderKeys(retiring: retired, keeping: added) {
                try updateVault(.issuance, transactionID: issued.document.id) {
                    $0.documents.removeAll { $0.kind == .ehic }
                    $0.documents.append(issued.document)
                    $0.ehicCredential = issued.credential
                    $0.ehicIssuerSPKI = issued.issuerSPKI
                    $0.ehicHolderKeyID = holderKeyID
                    $0.ehicHolderPrivateKey = issued.holderPrivateKey
                }
            }
        } catch {
            try? resolveHardwareKeys(added, purpose: .holder, committed: false)
            throw error
        }
        return issued.document
    }

    public func issueAge() async throws -> WalletDocument {
        try requireActive()
        let now = clock()
        guard vault.documents.contains(where: { $0.kind == .pid && $0.isValid(at: now) }) else { throw WalletIssue.pidRequired }
        if let existing = vault.documents.first(where: { $0.kind == .age && $0.isValid(at: now) && vault.ageUses < $0.count }) {
            return WalletDocument(
                id: existing.id, kind: existing.kind, issuer: existing.issuer,
                issuedAt: existing.issuedAt, expires: existing.expires,
                formats: existing.formats, receipt: existing.receipt,
                count: existing.count, remainingCount: max(0, existing.count - vault.ageUses)
            )
        }
        return try issueAgeInternal(now: now)
    }

    private func issueAgeInternal(now: Date) throws -> WalletDocument {
        let document = WalletDocument(id: try walletReference(), kind: .age, issuer: "attest.bg-open-wallet.test",
                                      issuedAt: now, expires: Date(timeIntervalSince1970: floor(now.timeIntervalSince1970) + 86_400),
                                      formats: ["ISO/IEC 18013-5 mDoc"], receipt: nil, count: 30, remainingCount: 30)
        let added = hardware == nil ? [] : (0..<document.count).map { "\(document.id).\($0)" }
        let retired = vault.ageProofs.compactMap(\.hardwareKeyID)
        try stageHardwareKeys(added, purpose: .holder)
        do {
            try replacingHolderKeys(retiring: retired, keeping: added) {
                let pool = try issueAgePool(document, membershipIssuer.key, hardware, added)
                try updateVault(.issuance, transactionID: document.id) {
                    $0.documents.removeAll { $0.kind == .age }
                    $0.documents.append(document)
                    $0.ageUses = 0
                    $0.ageProofs = pool
                }
            }
        } catch {
            try? resolveHardwareKeys(added, purpose: .holder, committed: false)
            throw error
        }
        return document
    }

    public func deleteDocument(_ id: String) async throws {
        try requireActive()
        guard let document = vault.documents.first(where: { $0.id == id }) else { throw WalletIssue.invalidTransition }
        let retired: [String] = switch document.kind {
        case .pid: vault.pidHolderKeyIDs ?? []
        case .mdl: vault.mdlHolderKeyID.map { [$0] } ?? []
        case .ehic: vault.ehicHolderKeyID.map { [$0] } ?? []
        case .age: vault.ageProofs.compactMap(\.hardwareKeyID)
        case .membership: []
        }
        try replacingHolderKeys(retiring: retired, keeping: []) {
            try updateVault(.deletion) {
                $0.documents.removeAll { $0.id == id }
                $0.membership[id] = nil
                if document.kind == .pid { $0.pidFormats = [:]; $0.pidIssuerSPKI = nil; $0.pidHolderKeyIDs = nil }
                if document.kind == .mdl {
                    $0.mdlCredential = nil; $0.mdlIssuerSPKI = nil; $0.mdlHolderKeyID = nil
                    $0.mdlHolderPrivateKey?.eraseWalletBytes(); $0.mdlHolderPrivateKey = nil
                }
                if document.kind == .ehic {
                    $0.ehicCredential = nil; $0.ehicIssuerSPKI = nil; $0.ehicHolderKeyID = nil
                    $0.ehicHolderPrivateKey?.eraseWalletBytes(); $0.ehicHolderPrivateKey = nil
                }
                if document.kind == .age { $0.ageUses = 0; $0.ageProofs = [] }
            }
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
        let requestedClaimsFilter: Set<String>?
        let relyingParty: String
        let purpose: String
        switch scenario {
        case .proximity:
            document = try activeAge()
            requestedClaimsFilter = nil
            relyingParty = "assisted.age-check.rp.bg-open-wallet.test"
            purpose = "verify_age"
        case .mdlCarRental:
            guard let mdl = vault.documents.first(where: { $0.kind == .mdl && $0.isValid(at: now) })
            else { throw WalletIssue.mdlRequired }
            document = mdl
            requestedClaimsFilter = DemoMDLIssuer.disclosureClaims
            relyingParty = "car-rental.rp.bg-open-wallet.test"
            purpose = "car_rental_licence_check"
        case .ehicHealthcare:
            guard let ehic = vault.documents.first(where: { $0.kind == .ehic && $0.isValid(at: now) })
            else { throw WalletIssue.ehicRequired }
            document = ehic
            requestedClaimsFilter = DemoEHICIssuer.disclosureClaims
            relyingParty = "eu-healthcare.rp.bg-open-wallet.test"
            purpose = "eu_healthcare_coverage"
        default:
            guard let pid = vault.documents.first(where: { $0.kind == .pid && $0.isValid(at: now) })
            else { throw WalletIssue.pidRequired }
            document = pid
            requestedClaimsFilter = DemoPIDIssuer.disclosureClaims
            relyingParty = "egov-login.rp.bg-open-wallet.test"
            purpose = "synthetic_egov_login"
        }
        let projection = try credentialProjection(for: document)
        guard now < projection.expires else { throw WalletIssue.requestExpired }
        let claims: [String: DisclosureValue]
        if let filter = requestedClaimsFilter {
            claims = projection.claims.filter { filter.contains($0.key) }
            guard Set(claims.keys) == filter else { throw WalletIssue.invalidSignature }
        } else {
            claims = projection.claims
        }
        let isBrowser = scenario == .browser
        let request = try WalletConsent(id: walletReference(), relyingParty: relyingParty,
                                    purpose: purpose,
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
              let document = vault.documents.first(where: { $0.id == pending.subject && $0.isValid(at: now) })
        else { throw WalletIssue.requestExpired }
        if let hardware {
            try discloseWithHolderKey(document, request: request, selected: selected, now: now, hardware: hardware)
        } else if document.kind == .mdl {
            guard let credential = vault.mdlCredential, let issuerSPKI = vault.mdlIssuerSPKI,
                  let privateKeyBytes = vault.mdlHolderPrivateKey else { throw WalletIssue.invalidSignature }
            let holderKey = try WalletECDSA.fixtureKey(from: privateKeyBytes)
            try DemoPresentation.consumeMDL(request, selected: selected, credential: credential,
                                            issuerSPKI: issuerSPKI, now: now) {
                try WalletECDSA.signRaw($0, with: holderKey)
            }
            try record(.disclosure)
        } else if document.kind == .ehic {
            guard let credential = vault.ehicCredential, let issuerSPKI = vault.ehicIssuerSPKI,
                  let privateKeyBytes = vault.ehicHolderPrivateKey else { throw WalletIssue.invalidSignature }
            let holderKey = try WalletECDSA.fixtureKey(from: privateKeyBytes)
            try DemoPresentation.consumeEHIC(request, selected: selected, credential: credential,
                                             issuerSPKI: issuerSPKI, now: now) {
                try WalletECDSA.signRaw($0, with: holderKey)
            }
            try record(.disclosure)
        } else if document.kind == .age {
            let ordinal = vault.ageUses
            guard vault.ageProofs.indices.contains(ordinal) else { throw WalletIssue.predicateReplay }
            try consumePresentation(request, selected)
            try updateVault(.disclosure) { $0.ageUses += 1 }
        } else {
            try consumePresentation(request, selected)
            try record(.disclosure)
        }
        return true
    }

    private func discloseWithHolderKey(_ document: WalletDocument, request: WalletConsent, selected: Set<String>,
                                       now: Date, hardware: any PhysicalSecureEnclaveBridge) throws {
        switch document.kind {
        case .pid:
            guard let keyID = vault.pidHolderKeyIDs?.last else { throw WalletIssue.reauthentication }
            let projection = try credentialProjection(for: document)
            try DemoPresentation.consume(request, selected: selected, holderKeyID: keyID,
                                         holderThumbprint: projection.holderThumbprint, hardware: hardware)
            try record(.disclosure)
        case .mdl:
            guard let keyID = vault.mdlHolderKeyID,
                  let credential = vault.mdlCredential, let issuerSPKI = vault.mdlIssuerSPKI
            else { throw WalletIssue.reauthentication }
            let handle = try hardware.openKey(id: keyID, purpose: .holder)
            let projection = try credentialProjection(for: document)
            let boundKey = try WalletECDSA.publicKey(fromSPKI: hardware.publicKey(for: handle))
            guard try boundKey.rfc7638Thumbprint == projection.holderThumbprint else { throw WalletIssue.invalidSignature }
            try DemoPresentation.consumeMDL(request, selected: selected, credential: credential,
                                            issuerSPKI: issuerSPKI, now: now) {
                try ECDSASignatureCodec.derToRawLowS(hardware.signFresh($0, with: handle))
            }
            try record(.disclosure)
        case .ehic:
            guard let keyID = vault.ehicHolderKeyID,
                  let credential = vault.ehicCredential, let issuerSPKI = vault.ehicIssuerSPKI
            else { throw WalletIssue.reauthentication }
            let handle = try hardware.openKey(id: keyID, purpose: .holder)
            let projection = try credentialProjection(for: document)
            let boundKey = try WalletECDSA.publicKey(fromSPKI: hardware.publicKey(for: handle))
            guard try boundKey.rfc7638Thumbprint == projection.holderThumbprint else { throw WalletIssue.invalidSignature }
            try DemoPresentation.consumeEHIC(request, selected: selected, credential: credential,
                                             issuerSPKI: issuerSPKI, now: now) {
                try ECDSASignatureCodec.derToRawLowS(hardware.signFresh($0, with: handle))
            }
            try record(.disclosure)
        case .age:
            try consumeAgeHolder(activity: .disclosure) { _, entry, keyID in
                let projection = try DemoCredentialProjection.age(entry.attestation, document: document,
                                                                   issuer: membershipIssuer.key.publicKey)
                try DemoPresentation.consume(request, selected: selected, holderKeyID: keyID,
                                             holderThumbprint: projection.holderThumbprint, hardware: hardware)
            }
        case .membership: throw WalletIssue.invalidTransition
        }
    }

    func consumeAgeHolder<T>(activity: ActivityKind, use: (Int, DemoAgeProof.Entry, String) throws -> T) throws -> T {
        let ordinal = vault.ageUses
        guard vault.ageProofs.indices.contains(ordinal), let keyID = vault.ageProofs[ordinal].hardwareKeyID
        else { throw WalletIssue.predicateReplay }
        let result = try use(ordinal, vault.ageProofs[ordinal], keyID)
        try replacingHolderKeys(retiring: [keyID], keeping: []) {
            try updateVault(activity) {
                $0.ageProofs[ordinal].hardwareKeyID = nil
                $0.ageUses += 1
            }
        }
        return result
    }

    private func credentialProjection(for document: WalletDocument) throws -> DemoCredentialProjection {
        switch document.kind {
        case .pid:
            return try .pid(document: document, formats: vault.pidFormats, issuerSPKI: vault.pidIssuerSPKI)
        case .mdl:
            guard let credential = vault.mdlCredential, let spki = vault.mdlIssuerSPKI else { throw WalletIssue.invalidSignature }
            return try .mdl(document: document, credential: credential, issuerSPKI: spki,
                            holderPrivateKey: hardware == nil ? vault.mdlHolderPrivateKey : nil)
        case .ehic:
            guard let credential = vault.ehicCredential, let spki = vault.ehicIssuerSPKI else { throw WalletIssue.invalidSignature }
            return try .ehic(document: document, credential: credential, issuerSPKI: spki,
                             holderPrivateKey: hardware == nil ? vault.ehicHolderPrivateKey : nil)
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
        let signingKeys = hardware == nil ? [] : [reviewID]
        try stageHardwareKeys(signingKeys, purpose: .signing)
        defer { try? resolveHardwareKeys(signingKeys, purpose: .signing, committed: false) }
        let result = try DemoSigning.sign(signing.review.pdf, now: clock(), keyID: reviewID, hardware: hardware)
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
        if hardware != nil { try proof.requireAppIntegrity(challenge: challenge, operation: .assertion) }
        let digest = try proof.verify(challenge: challenge)
        guard vault.units.contains(where: { $0.keyReference == proof.keyReference && $0.keyDigest == digest })
        else { throw WalletIssue.reauthentication }
    }

    func verifyEnrollmentKey(_ proof: WalletDeviceEvidence, challenge: String) throws {
        guard let hardware else { return }
        try proof.requireAppIntegrity(challenge: challenge, operation: .enrollment)
        let handle = try hardware.openKey(id: proof.keyReference, purpose: .unit)
        guard try hardware.publicKey(for: handle) == proof.publicKey.spkiDER else { throw WalletIssue.reauthentication }
    }

    private func stageHardwareKeys(_ ids: [String], purpose: WalletKeyPurpose) throws {
        try enrollmentKeys?.stage(ids.map { purpose.rawValue + ":" + $0 })
    }

    private func resolveHardwareKeys(_ ids: [String], purpose: WalletKeyPurpose, committed: Bool) throws {
        try enrollmentKeys?.resolve(ids.map { purpose.rawValue + ":" + $0 }, committed: committed)
    }

    func replacingHolderKeys(retiring: [String], keeping: [String], commit: () throws -> Void) throws {
        try stageHardwareKeys(retiring, purpose: .holder)
        do { try commit() }
        catch {
            try? resolveHardwareKeys(retiring, purpose: .holder, committed: true)
            throw error
        }
        // The vault decides which keys to keep if cleanup is interrupted.
        try? resolveHardwareKeys(keeping, purpose: .holder, committed: true)
        try? resolveHardwareKeys(retiring, purpose: .holder, committed: false)
    }
}

public enum WalletAuthorizationScope: Hashable, Sendable {
    case history(Set<String>)
    case migration([String: MigrationChoice])
    case payment(String)
    case pinConfiguration
}
