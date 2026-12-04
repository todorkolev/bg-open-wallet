import Foundation
import CoreFoundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

public protocol WalletFlowGateway: Sendable {
    func snapshot() async -> WalletSnapshot
    func clearSession() async
    func beginActivation() async throws -> String
    func activationKeyReference(challenge: String) async throws -> String
    func submitDeviceEvidence(_ evidence: WalletDeviceEvidence) async throws
    func confirmRecovery() async throws
    func finishActivation(failBootstrap: Bool) async throws
    func cancelActivation() async throws
    func discardActivation(challenge: String) async
    func beginPID(_ scenario: PIDScenario) async throws -> PIDTransactionState
    func advancePID() async throws -> PIDTransactionState
    func cancelPID() async
    func issueMDL() async throws -> WalletDocument
    func issueEHIC() async throws -> WalletDocument
    func issueAge() async throws -> WalletDocument
    func deleteDocument(_ id: String) async throws
    func cancelDisclosure() async
    func requestDisclosure(_ scenario: DisclosureScenario) async throws -> WalletConsent
    func decideDisclosure(id: String, selected: Set<String>, allow: Bool) async throws -> Bool
    func reviewSigning() async throws -> WalletSigningReview
    func sign(reviewID: String, authorization: WalletDeviceEvidence) async throws -> WalletSigningResult
    func cancelSigning() async
    func deleteActivity(_ id: String, warning: ConsequenceWarning) async throws
    func authorizationChallenge(for scope: WalletAuthorizationScope) async throws -> String
    func exportHistory(scope: Set<String>, passphrase: Data, authorization: WalletDeviceEvidence) async throws -> Data
    func handoff(_ kind: WalletHandoff) async throws -> WalletHandoffResult
    func issuers() async throws -> [FullIssuer]
    func startMembership(issuer: FullIssuer, mode: MembershipMode) async throws -> MembershipProgress
    func pendingMembership() async -> MembershipProgress?
    func finishMembership(reference: String) async throws -> MembershipProgress
    func startPeer() async throws -> PeerEngagement
    func authorizePeer(qrURI: String, trust: PeerTrust, consent: Bool) async throws -> PeerDisclosure?
    func verifyFixturePeer(trust: PeerTrust) async throws -> PeerDisclosure
    func beginAgePredicate() async throws -> AgePredicateRequest
    func finishAgePredicate(id: String, consent: Bool) async throws -> AgePredicateProof?
    func beginPayment(type: PaymentType, scenario: PaymentScenario) async throws -> PaymentReview
    func confirmPaymentWithDevice(review: PaymentReview, authKind: PaymentDeviceAuthKind,
                                  authorization: WalletDeviceEvidence,
                                  unsignedConfirmed: Bool) async throws -> PaymentAuthorization
    func acceptPayment(_ response: PaymentAuthorization, status: PaymentStatus) async throws -> PaymentOutcome
    func cancelPayment(reviewID: String) async throws
    func beginSecondDevice() async throws -> SecondDeviceEnrollment
    func enrollSecondDevice(challenge: String, evidence: WalletDeviceEvidence, confirmedRecovery: Bool) async throws
    func cancelSecondDevice(challenge: String) async
    func exportMigration(choices: [String: MigrationChoice], passphrase: Data,
                         authorization: WalletDeviceEvidence) async throws -> MigrationExport
    func importMigration(compact: Data, lock: MigrationOwnerLock, passphrase: Data) async throws -> MigrationImportResult
}

public extension WalletFlowGateway {
    func snapshot() async -> WalletSnapshot { .empty }
    func clearSession() async {}
    func beginActivation() async throws -> String { throw WalletIssue.liveUnavailable }
    func activationKeyReference(challenge: String) async throws -> String { challenge }
    func submitDeviceEvidence(_ evidence: WalletDeviceEvidence) async throws { throw WalletIssue.liveUnavailable }
    func confirmRecovery() async throws { throw WalletIssue.liveUnavailable }
    func finishActivation(failBootstrap: Bool) async throws { throw WalletIssue.liveUnavailable }
    func cancelActivation() async throws { throw WalletIssue.liveUnavailable }
    func discardActivation(challenge: String) async {}
    func beginPID(_ scenario: PIDScenario) async throws -> PIDTransactionState { throw WalletIssue.liveUnavailable }
    func advancePID() async throws -> PIDTransactionState { throw WalletIssue.liveUnavailable }
    func cancelPID() async {}
    func issueMDL() async throws -> WalletDocument { throw WalletIssue.liveUnavailable }
    func issueEHIC() async throws -> WalletDocument { throw WalletIssue.liveUnavailable }
    func issueAge() async throws -> WalletDocument { throw WalletIssue.liveUnavailable }
    func deleteDocument(_ id: String) async throws { throw WalletIssue.liveUnavailable }
    func cancelDisclosure() async {}
    func requestDisclosure(_ scenario: DisclosureScenario) async throws -> WalletConsent { throw WalletIssue.liveUnavailable }
    func decideDisclosure(id: String, selected: Set<String>, allow: Bool) async throws -> Bool { throw WalletIssue.liveUnavailable }
    func reviewSigning() async throws -> WalletSigningReview { throw WalletIssue.liveUnavailable }
    func sign(reviewID: String, authorization: WalletDeviceEvidence) async throws -> WalletSigningResult { throw WalletIssue.liveUnavailable }
    func cancelSigning() async {}
    func deleteActivity(_ id: String, warning: ConsequenceWarning) async throws { throw WalletIssue.liveUnavailable }
    func authorizationChallenge(for scope: WalletAuthorizationScope) async throws -> String { throw WalletIssue.liveUnavailable }
    func exportHistory(scope: Set<String>, passphrase: Data, authorization: WalletDeviceEvidence) async throws -> Data { throw WalletIssue.liveUnavailable }
    func handoff(_ kind: WalletHandoff) async throws -> WalletHandoffResult { throw WalletIssue.liveUnavailable }
    func issuers() async throws -> [FullIssuer] { throw WalletIssue.liveUnavailable }
    func startMembership(issuer: FullIssuer, mode: MembershipMode) async throws -> MembershipProgress { throw WalletIssue.liveUnavailable }
    func pendingMembership() async -> MembershipProgress? { nil }
    func finishMembership(reference: String) async throws -> MembershipProgress { throw WalletIssue.liveUnavailable }
    func startPeer() async throws -> PeerEngagement { throw WalletIssue.liveUnavailable }
    func authorizePeer(qrURI: String, trust: PeerTrust, consent: Bool) async throws -> PeerDisclosure? { throw WalletIssue.liveUnavailable }
    func verifyFixturePeer(trust: PeerTrust) async throws -> PeerDisclosure { throw WalletIssue.liveUnavailable }
    func beginAgePredicate() async throws -> AgePredicateRequest { throw WalletIssue.liveUnavailable }
    func finishAgePredicate(id: String, consent: Bool) async throws -> AgePredicateProof? { throw WalletIssue.liveUnavailable }
    func beginPayment(type: PaymentType, scenario: PaymentScenario) async throws -> PaymentReview { throw WalletIssue.liveUnavailable }
    func confirmPaymentWithDevice(review: PaymentReview, authKind: PaymentDeviceAuthKind,
                                  authorization: WalletDeviceEvidence,
                                  unsignedConfirmed: Bool) async throws -> PaymentAuthorization { throw WalletIssue.liveUnavailable }
    func confirmPaymentWithDevice(review: PaymentReview, authKind: PaymentDeviceAuthKind,
                                  authorization: WalletDeviceEvidence) async throws -> PaymentAuthorization {
        try await confirmPaymentWithDevice(review: review, authKind: authKind,
                                           authorization: authorization, unsignedConfirmed: false)
    }
    func acceptPayment(_ response: PaymentAuthorization, status: PaymentStatus) async throws -> PaymentOutcome { throw WalletIssue.liveUnavailable }
    func cancelPayment(reviewID: String) async throws { throw WalletIssue.liveUnavailable }
    func beginSecondDevice() async throws -> SecondDeviceEnrollment { throw WalletIssue.liveUnavailable }
    func enrollSecondDevice(challenge: String, evidence: WalletDeviceEvidence, confirmedRecovery: Bool) async throws { throw WalletIssue.liveUnavailable }
    func cancelSecondDevice(challenge: String) async {}
    func exportMigration(choices: [String: MigrationChoice], passphrase: Data,
                         authorization: WalletDeviceEvidence) async throws -> MigrationExport { throw WalletIssue.liveUnavailable }
    func importMigration(compact: Data, lock: MigrationOwnerLock, passphrase: Data) async throws -> MigrationImportResult { throw WalletIssue.liveUnavailable }
}

/// Live services. The raw value is the service label; the host is `<label>.<configured base domain>`.
public enum LiveWalletService: String, CaseIterable, Sendable {
    case catalogue = "catalogue"
    case membership = "membership.issuer"
    case membershipAuthorization = "auth.membership"
    case pid = "pid"
    case verifier = "egov-login.rp"
    case walletProvider = "wallet-provider"
    /// Extended (mDL / EHIC) credential issuer on the attestation provider.
    case attestation = "attest"

    public func authority(in domains: LiveServiceDomains) -> String { domains.authority(rawValue) }
}

public protocol WalletHTTPTransport: Sendable {
    func exchange(_ request: URLRequest, limit: Int) async throws -> WalletHTTPResponse
}

public struct WalletHTTPResponse: Sendable {
    public let status: Int
    public let contentType: String?
    public let body: Data
    public let headers: [String: String]

    public init(status: Int, contentType: String?, body: Data, headers: [String: String] = [:]) {
        self.status = status
        self.contentType = contentType
        self.body = body
        self.headers = headers
    }

    func issuanceTransactionID() throws -> String? {
        let values = headers.filter { $0.key.caseInsensitiveCompare(LiveCredentialWire.issuanceTransactionHeader) == .orderedSame }
        guard values.count <= 1 else { throw LiveWalletError.unexpectedResponse }
        guard let value = values.values.first else { return nil }
        _ = try LiveCredentialWire.canonicalBase64URL(value, bytes: 16)
        return value
    }

    public var mediaType: String? {
        guard let contentType else { return nil }
        let raw = contentType.split(separator: ";", maxSplits: 1, omittingEmptySubsequences: false).first ?? ""
        let trimmed = raw.trimmingCharacters(in: CharacterSet(charactersIn: " \t"))
        return trimmed.isEmpty ? nil : trimmed.lowercased()
    }
}

public enum LiveWalletError: String, Error, Sendable, CaseIterable {
    case trustRequired = "LIVE_TRUST_REQUIRED"
    case authorizationRequired = "LIVE_AUTHORIZATION_REQUIRED"
    case insufficientKeyAssurance = "LIVE_INSUFFICIENT_KEY_ASSURANCE"
    case missingMobileNonceEndpoint = "LIVE_MISSING_MOBILE_NONCE_ENDPOINT"
    case unexpectedResponse = "LIVE_UNEXPECTED_RESPONSE"
    case predicateNotSatisfied = "LIVE_PREDICATE_NOT_SATISFIED"
}

public struct LiveMembershipProofs: Sendable {
    public let accessToken: String
    public let dpop: String
    public let attestation: String
    public let credentialProofs: [String]
    public let accessTokenExpiresAt: Date
    /// Durable handle for the original access token and its DPoP key.
    public let deferredAuthorizationReference: String?

    /// `tokenReceivedAt` is the receipt time of the token response that supplied `expiresIn`.
    public init(accessToken: String, dpop: String, attestation: String, credentialProofs: [String],
                expiresIn: Int, tokenReceivedAt: Date, deferredAuthorizationReference: String? = nil) {
        self.accessToken = accessToken
        self.dpop = dpop
        self.attestation = attestation
        self.credentialProofs = credentialProofs
        accessTokenExpiresAt = tokenReceivedAt.addingTimeInterval(TimeInterval(max(0, expiresIn)))
        self.deferredAuthorizationReference = deferredAuthorizationReference
    }
}

public protocol LiveMembershipAuthorizer: Sendable {
    func authorize(offer: Data, nonce: String, mode: MembershipMode, destination: URL) async throws -> LiveMembershipProofs
    func bindDeferred(reference: String, authorizationReference: String) async throws
    /// Resolve the durable authorization reference to the original access token and a fresh DPoP proof.
    func authorizeDeferred(reference: String, authorizationReference: String, destination: URL) async throws -> (accessToken: String, dpop: String)
    func credentialSigningKey(issuer: FullIssuer, keyID: String) async throws -> WalletECPublicKey
    /// Read the durable receipt written atomically with the installed credentials.
    func hasInstalled(transactionID: String) async throws -> Bool
    /// Atomically commit the credentials and transaction receipt. Repeating a committed transaction succeeds.
    func install(transactionID: String, credentials: [String], catalogue: AdmittedCatalogueSnapshot) async throws
}

public extension LiveMembershipAuthorizer {
    func bindDeferred(reference: String, authorizationReference: String) async throws {}
}

public protocol LivePresentationAuthorizer: Sendable {
    func requestReference() async throws -> String
    func admit(reference: String, requestObject: Data) async throws -> WalletConsent
    /// Recheck the admitted credential's validity before using the immutable consent projection.
    func encrypt(id: String, claims: Set<String>) async throws -> Data
    func cancel(id: String) async
}

/// Live transport is injected so the app can enforce its anchors-only URLSession policy.
public actor LiveWalletHTTPGateway: WalletFlowGateway {
    private let transport: any WalletHTTPTransport
    private let catalogue: CatalogueAdmission?
    private let authorizer: (any LivePresentationAuthorizer)?
    private let membership: (any LiveMembershipAuthorizer)?
    private let lostUnitReplacement: PIDLostUnitReplacement?
    private let proofOfAge: (any LiveProofOfAgeTransport)?
    private let poaTransport: (any WalletHTTPTransport)?
    private let poaIssuerTrust: LivePoaIssuerTrust?
    private let poaHardwareAttester: (any LiveHolderHardwareAttester)?
    private let storage: any DemoWalletStorage
    private let clock: @Sendable () -> Date
    private let enrollmentKeys: EnrollmentKeyStaging?
    private let activationStore: any LiveActivationStateStore
    private let recoveryRegistrar: (any LiveRecoveryRegistrar)?
    private let fullSelfCareEnabled: Bool
    nonisolated let domains: LiveServiceDomains
    private let sessionKeys: (any PhysicalSecureEnclaveBridge)?
    private let credentialAuthorizer: (any LiveCredentialAuthorizer)?
    private let credentialKeys: (any LiveCredentialKeys)?
    private let pidBatchPool: PidBatchPool?
    private let issuerTrustRoots: [Data]
    private let eaaIssuerTrustRoots: [Data]
    private let pidActivationReceiptKey: WalletECPublicKey?
    private let pidSdJwtTrustRoots: [Data]
    private let pidSigningHistory: PIDSigningHistory?
    private let pidStatusOrigin: String
    private var issuanceBusy = false

    public static let defaultPIDBatch = 10
    static let maxPIDBatch = 12
    private static let maxPIDBatchRequestBytes = 131_072
    private static let maxBatchResponseBytes = 4 * 1024 * 1024

    private struct ActivationReply: Decodable {
        let state: String
        let unitHandle: String
        let accountHandle: String
        let sessionToken: String?
        let sessionHandle: String?
        let sessionExpiresAt: Date?
        let idempotentReplay: Bool
    }

    private struct ProviderChallenge: Decodable {
        let challengeId: String
        let challenge: String
        let expiresAt: Date
    }

    private struct Session: Decodable {
        let sessionToken: String
        let sessionHandle: String
        let sessionExpiresAt: Date
    }

    private struct AssertionReply: Decodable {
        let assuranceClaim: String
        let platformVerdict: String
        let signalRole: String
        let signCount: Int
    }

    private var storedActivation: LiveActivationState?
    private var inactiveStep: WalletActivationStep = .device
    private var providerSession: Session?
    private var sessionRevision = 0
    private var activationBusy = false
    private var sessionBusy = false
    private var assertionBusy = false

    private struct MembershipPoll: Codable {
        let authorizationReference: String
        let expiresAt: Date
        var interval: Int
        var nextPollAt: Date
    }

    private struct PendingMembership: Codable {
        enum Phase: Codable {
            case awaiting(MembershipPoll)
            case received([String])
        }

        let reference: String
        let issuer: FullIssuer
        let mode: MembershipMode?
        let holderKeys: [[String: String]]?
        let catalogueReference: String?
        var phase: Phase

        var poll: MembershipPoll? {
            if case let .awaiting(poll) = phase { return poll }
            return nil
        }

        var progress: MembershipProgress {
            MembershipProgress(reference: reference, issuer: issuer, pending: true, count: 0,
                               nextPollAt: poll?.nextPollAt, authorizationExpiresAt: poll?.expiresAt)
        }
    }

    private struct MembershipState: Codable {
        struct Receipt: Codable {
            let issuer: FullIssuer
            let count: Int
            let issuedAt: Date?
            let expires: Date?

            init(issuer: FullIssuer, count: Int, issuedAt: Date? = nil, expires: Date? = nil) {
                self.issuer = issuer
                self.count = count
                self.issuedAt = issuedAt
                self.expires = expires
            }
        }

        var pending: PendingMembership?
        var installed: [String: Receipt] = [:]
    }

    private let plannedTeardown: Date?
    private let trustedTime: (@Sendable () -> Date?)?
    private let trustedTimeClient: WalletTrustedTime?
    private let trustedTimeOrigin: String
    private var poaSchedulerTask: Task<Void, Never>?

    private var storedMembership: MembershipState?
    private var membershipStageNeedsSave = false
    private var membershipBusy = false
    private var active: (reference: String, consent: WalletConsent)?
    private var revision = 0
    private var disclosureRevision = 0

    public init(transport: any WalletHTTPTransport, domains: LiveServiceDomains, catalogue: CatalogueAdmission? = nil,
                authorizer: (any LivePresentationAuthorizer)? = nil, membership: (any LiveMembershipAuthorizer)? = nil,
                storage: any DemoWalletStorage = EphemeralDemoWalletStorage(),
                enrollmentKeys: EnrollmentKeyStaging? = nil,
                activationStore: any LiveActivationStateStore = MemoryLiveActivationStateStore(),
                recoveryRegistrar: (any LiveRecoveryRegistrar)? = nil, fullSelfCareEnabled: Bool = false,
                sessionKeys: (any PhysicalSecureEnclaveBridge)? = nil,
                credentialAuthorizer: (any LiveCredentialAuthorizer)? = nil,
                credentialKeys: (any LiveCredentialKeys)? = nil,
                pidBatchPool: PidBatchPool? = nil,
                issuerTrustRoots: [Data] = [],
                eaaIssuerTrustRoots: [Data] = [],
                pidActivationReceiptKey: WalletECPublicKey? = nil,
                pidSdJwtTrustRoots: [Data] = [],
                pidSigningHistory: PIDSigningHistory? = nil,
                pidStatusOrigin: String? = nil,
                lostUnitReplacement: PIDLostUnitReplacement? = nil,
                proofOfAge: (any LiveProofOfAgeTransport)? = nil,
                poaTransport: (any WalletHTTPTransport)? = nil,
                poaIssuerTrust: LivePoaIssuerTrust? = nil,
                poaHardwareAttester: (any LiveHolderHardwareAttester)? = nil,
                plannedTeardown: Date? = nil,
                trustedTime: (@Sendable () -> Date?)? = nil,
                trustedTimeClient: WalletTrustedTime? = nil,
                trustedTimeOrigin: String? = nil,
                clock: @escaping @Sendable () -> Date = Date.init) {
        self.transport = transport
        self.domains = domains
        self.catalogue = catalogue
        self.authorizer = authorizer
        self.membership = membership
        self.lostUnitReplacement = lostUnitReplacement
        self.proofOfAge = proofOfAge
        self.poaTransport = poaTransport
        self.poaIssuerTrust = poaIssuerTrust
        self.poaHardwareAttester = poaHardwareAttester
        self.plannedTeardown = plannedTeardown ?? poaIssuerTrust?.plannedTeardown ?? pidSigningHistory?.plannedTeardown
        self.trustedTimeClient = trustedTimeClient
        self.trustedTime = trustedTime ?? trustedTimeClient.map { client in { @Sendable in client.now() } }
        self.trustedTimeOrigin = trustedTimeOrigin ?? domains.issuerIdentifier("trust")
        self.storage = storage
        self.enrollmentKeys = enrollmentKeys
        self.activationStore = activationStore
        self.recoveryRegistrar = recoveryRegistrar
        self.fullSelfCareEnabled = fullSelfCareEnabled
        self.sessionKeys = sessionKeys
        self.credentialAuthorizer = credentialAuthorizer
        self.credentialKeys = credentialKeys
        self.pidBatchPool = pidBatchPool
        self.issuerTrustRoots = issuerTrustRoots.filter { !$0.isEmpty }
        self.eaaIssuerTrustRoots = eaaIssuerTrustRoots.filter { !$0.isEmpty }
        self.pidActivationReceiptKey = pidActivationReceiptKey
        self.pidSdJwtTrustRoots = pidSdJwtTrustRoots.filter { !$0.isEmpty }
        self.pidSigningHistory = pidSigningHistory
        self.pidStatusOrigin = pidStatusOrigin ?? domains.issuerIdentifier("status")
        self.clock = clock
    }

    deinit {
        poaSchedulerTask?.cancel()
    }

    public func clearSession() async {
        revision += 1
        sessionRevision += 1
        providerSession = nil
        await cancelDisclosure()
    }

    public func snapshot() async -> WalletSnapshot {
        await reconcilePoaRetirementBlockOnStartup()
        let state = try? activationState()
        let step: WalletActivationStep
        if state?.unit != nil { step = .active }
        else if state?.pending?.recovery != nil { step = .ready }
        else if state?.pending?.stagedEvidence != nil { step = .recovery }
        else if state?.revoked == true { step = .reenrollmentRequired }
        else { step = inactiveStep }
        return WalletSnapshot(activation: step, documents: storedDocuments(), history: [],
                              units: state?.unit.map { [$0.summary] } ?? [], quarantine: nil)
    }

    public func beginActivation() async throws -> String {
        guard !activationBusy else { throw WalletIssue.invalidTransition }
        let state = try activationState()
        guard state.unit == nil, state.pending?.submitted != true else { throw WalletIssue.invalidTransition }
        if state.pending != nil {
            try discardPending(state, to: .device)
        }
        activationBusy = true
        defer { activationBusy = false }

        let response = try await request(.walletProvider, path: "/v1/bootstrap", body: Data("{}".utf8))
        try Task.checkCancellation()
        let bootstrap = try Self.decodeProviderReply(LiveActivationState.Bootstrap.self, response)
        guard clock() < bootstrap.expiresAt,
              fullyMatches(bootstrap.unitHandle, "[A-Za-z0-9_-]{1,128}"),
              [bootstrap.attemptId, bootstrap.bindingSecret, bootstrap.deviceChallenge, bootstrap.accountHandle,
               bootstrap.webauthnChallenge].allSatisfy({ !$0.isEmpty })
        else { throw LiveWalletError.unexpectedResponse }
        try enrollmentKeys?.stage(bootstrap.unitHandle)
        do {
            try saveActivation(LiveActivationState(pending: .init(bootstrap: bootstrap)))
            inactiveStep = .device
        } catch {
            try? enrollmentKeys?.resolve(bootstrap.unitHandle, committed: false)
            throw error
        }
        return bootstrap.deviceChallenge
    }

    public func activationKeyReference(challenge: String) async throws -> String {
        guard let bootstrap = try activationState().pending?.bootstrap,
              bootstrap.deviceChallenge == challenge, clock() < bootstrap.expiresAt
        else { throw WalletIssue.requestExpired }
        return bootstrap.unitHandle
    }

    public func submitDeviceEvidence(_ evidence: WalletDeviceEvidence) async throws {
        guard !activationBusy else { throw WalletIssue.invalidTransition }
        var state = try activationState()
        guard var pending = state.pending, pending.stagedEvidence == nil, clock() < pending.bootstrap.expiresAt
        else { throw WalletIssue.requestExpired }
        let bootstrap = pending.bootstrap
        guard evidence.keyLane == .physicalSecureEnclave, evidence.keyReference == bootstrap.unitHandle,
              let attestation = evidence.appIntegrity?.attestation
        else { throw WalletIssue.reauthentication }
        let digest = try evidence.verify(challenge: bootstrap.deviceChallenge)
        try evidence.requireAppIntegrity(challenge: bootstrap.deviceChallenge, operation: .enrollment)
        pending.stagedEvidence = .init(keyReference: evidence.keyReference, keyDigest: digest,
                                       spkiDER: evidence.publicKey.spkiDER, signature: evidence.signature,
                                       appAttestKeyID: attestation.keyId, attestationObject: attestation.attestationObjectBase64)
        state.pending = pending
        try saveActivation(state)
    }

    public func confirmRecovery() async throws {
        guard !activationBusy else { throw WalletIssue.invalidTransition }
        var state = try activationState()
        guard var pending = state.pending, pending.stagedEvidence != nil, pending.recovery == nil
        else { throw WalletIssue.invalidTransition }
        let bootstrap = pending.bootstrap
        guard clock() < bootstrap.expiresAt else {
            try discardPending(state, to: .failed)
            throw WalletIssue.requestExpired
        }
        guard let recoveryRegistrar else { throw LiveWalletError.authorizationRequired }
        activationBusy = true
        defer { activationBusy = false }

        if fullSelfCareEnabled {
            try await recoveryRegistrar.confirmSelfCareEnrollment(
                attemptID: bootstrap.attemptId, accountHandle: bootstrap.accountHandle, bindingSecret: bootstrap.bindingSecret
            )
            pending.recovery = .selfCare
        } else {
            let registration = try await recoveryRegistrar.enroll(
                attemptID: bootstrap.attemptId, unitHandle: bootstrap.unitHandle, webauthnChallenge: bootstrap.webauthnChallenge
            )
            try registration.requireChallenge(bootstrap.webauthnChallenge)
            pending.recovery = .webAuthn(registration)
        }
        state.pending = pending
        try saveActivation(state)
    }

    public func finishActivation(failBootstrap: Bool) async throws {
        guard !activationBusy else { throw WalletIssue.invalidTransition }
        var state = try activationState()
        guard var pending = state.pending, let evidence = pending.stagedEvidence, let recovery = pending.recovery
        else { throw WalletIssue.invalidTransition }
        if failBootstrap {
            guard !pending.submitted else { throw WalletIssue.invalidTransition }
            try discardPending(state, to: .failed)
            throw WalletIssue.bootstrapFailed
        }
        let bootstrap = pending.bootstrap
        guard pending.submitted || clock() < bootstrap.expiresAt else {
            try discardPending(state, to: .failed)
            throw WalletIssue.requestExpired
        }

        try Task.checkCancellation()
        let body: Data
        if let submittedBody = pending.submittedBody {
            body = submittedBody
        } else {
            body = try activationBody(bootstrap, evidence: evidence, recovery: recovery)
            pending.submittedBody = body
            state.pending = pending
            try saveActivation(state)
        }

        activationBusy = true
        defer { activationBusy = false }
        let epoch = sessionRevision
        let response = try await exchange(.walletProvider, path: "/v1/bootstrap/activate", body: body,
                                          allowActivationRejection: true)
        if response.status != 200 {
            let error = try? parseResponse(response.body)
            let code = (error?["code"] as? String).flatMap { $0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : $0 }
                ?? (error?["error"] as? String).flatMap { $0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : $0 }
            guard Self.isActivationRejection(response.status), let code, code != "WUA_AMBIGUOUS_RESULT" else {
                throw LiveWalletError.unexpectedResponse
            }
            try discardPending(state, to: .failed)
            throw LiveWalletError.unexpectedResponse
        }
        let reply = try Self.decodeProviderReply(ActivationReply.self, response.body)
        guard reply.unitHandle == bootstrap.unitHandle, reply.accountHandle == bootstrap.accountHandle
        else { throw LiveWalletError.unexpectedResponse }
        if reply.state == "REVOKED" {
            try discardPending(state, to: .reenrollmentRequired)
            return
        }
        guard ["OPERATIONAL", "VALID"].contains(reply.state) else { throw LiveWalletError.unexpectedResponse }
        let session: Session?
        if let token = reply.sessionToken, let handle = reply.sessionHandle, let expires = reply.sessionExpiresAt {
            session = try validatedSession(.init(sessionToken: token, sessionHandle: handle, sessionExpiresAt: expires))
        } else {
            guard reply.idempotentReplay, reply.sessionToken == nil else { throw LiveWalletError.unexpectedResponse }
            session = nil
        }

        let unit = LiveActivationState.Unit(unitHandle: reply.unitHandle, accountHandle: reply.accountHandle,
                                            keyReference: evidence.keyReference, keyDigest: evidence.keyDigest)
        try saveActivation(LiveActivationState(unit: unit))
        try? enrollmentKeys?.resolve(unit.keyReference, committed: true)
        try requireSessionRevision(epoch)
        if let session {
            providerSession = session
        } else {
            _ = try await sessionForUnit(unit, epoch: epoch)
        }
    }

    private func activationBody(_ bootstrap: LiveActivationState.Bootstrap, evidence: LiveActivationState.StagedEvidence,
                                recovery: LiveActivationState.Recovery) throws -> Data {
        var fields: [String: Any] = [
            "attempt_id": bootstrap.attemptId,
            "binding_secret": bootstrap.bindingSecret,
            "physical_device_evidence": [
                "platform": "IOS_APP_ATTEST",
                "assurance_claim": "NONE",
                "unit_handle": bootstrap.unitHandle,
                "key_id": evidence.keyReference,
                "public_key_spki_der": evidence.spkiDER.base64EncodedString(),
                "proof_signature": evidence.signature.base64EncodedString(),
                "user_control": true,
                "app_integrity": [
                    "assurance_claim": "NONE",
                    "key_id": evidence.appAttestKeyID,
                    "attestation_object": evidence.attestationObject,
                ],
            ],
        ]
        if case let .webAuthn(registration) = recovery {
            fields["client_data_json"] = WalletEncoding.base64URL(registration.clientDataJSON)
            fields["attestation_object"] = WalletEncoding.base64URL(registration.attestationObject)
        }
        return try CanonicalJSON.encode(fields)
    }

    public func cancelActivation() async throws {
        guard !activationBusy else { throw WalletIssue.invalidTransition }
        let state = try activationState()
        guard state.unit == nil, state.pending?.submitted != true else { throw WalletIssue.invalidTransition }
        try discardPending(state, to: .cancelled)
    }

    public func discardActivation(challenge: String) async {
        guard !activationBusy, let state = try? activationState(), let pending = state.pending,
              pending.bootstrap.deviceChallenge == challenge, pending.stagedEvidence == nil
        else { return }
        try? discardPending(state, to: .cancelled)
    }

    private func activationState() throws -> LiveActivationState {
        if let storedActivation { return storedActivation }
        let state = try activationStore.load().map { try JSONDecoder().decode(LiveActivationState.self, from: $0) }
            ?? LiveActivationState()
        let committed = state.unit.map { Set([$0.keyReference]) } ?? []
        let pending = state.pending?.stagedEvidence.map { Set([$0.keyReference]) } ?? []
        try enrollmentKeys?.reconcile(committed: committed, retaining: pending)
        storedActivation = state
        return state
    }

    private func saveActivation(_ state: LiveActivationState) throws {
        try activationStore.save(JSONEncoder().encode(state))
        storedActivation = state
    }

    private func discardPending(_ state: LiveActivationState, to step: WalletActivationStep) throws {
        let revoked: Bool? = step == .reenrollmentRequired ? true : nil
        if let pending = state.pending {
            try saveActivation(LiveActivationState(revoked: revoked))
            inactiveStep = step
            try enrollmentKeys?.resolve(pending.bootstrap.unitHandle, committed: false)
        } else {
            if state.revoked != revoked {
                try saveActivation(LiveActivationState(revoked: revoked))
            }
            inactiveStep = step
        }
    }

    private static func isActivationRejection(_ status: Int) -> Bool {
        // Only recognized provider rejection statuses conclusively resolve an attempt; route 404s and timeouts leave it unknown.
        [400, 401, 403, 409, 410, 422].contains(status)
    }

    private func validatedSession(_ session: Session) throws -> Session {
        try WalletEncoding.requireVisibleASCII(session.sessionToken, bytes: 1...16_384, field: "session token")
        try WalletEncoding.requireVisibleASCII(session.sessionHandle, bytes: 1...128, field: "session handle")
        guard clock() < session.sessionExpiresAt else { throw WalletIssue.requestExpired }
        return session
    }

    private func requireSessionRevision(_ epoch: Int) throws {
        try Task.checkCancellation()
        guard sessionRevision == epoch else { throw WalletIssue.requestExpired }
    }

    private func sessionForUnit(_ unit: LiveActivationState.Unit, epoch: Int) async throws -> Session {
        try requireSessionRevision(epoch)
        if let providerSession, clock() < providerSession.sessionExpiresAt { return providerSession }
        providerSession = nil
        guard let sessionKeys, sessionKeys.lane == .physicalSecureEnclave, !sessionBusy
        else { throw LiveWalletError.authorizationRequired }
        sessionBusy = true
        defer { sessionBusy = false }

        let response = try await request(.walletProvider, path: "/v1/unit/session/challenge",
                                         body: CanonicalJSON.encode(["unit_handle": unit.unitHandle]))
        try requireSessionRevision(epoch)
        let challenge = try Self.decodeProviderReply(ProviderChallenge.self, response)
        try WalletEncoding.requireVisibleASCII(challenge.challengeId, bytes: 1...128, field: "session challenge ID")
        try WalletEncoding.requireVisibleASCII(challenge.challenge, bytes: 1...2048, field: "session challenge")
        guard clock() < challenge.expiresAt else { throw WalletIssue.requestExpired }

        let message = Data("bgow-unit-session-v1\n\(unit.unitHandle)\n\(challenge.challengeId)\n\(challenge.challenge)".utf8)
        let signing = Task.detached(priority: .userInitiated) {
            let handle = try sessionKeys.openUnitKey(id: unit.keyReference, expectedDigest: unit.keyDigest)
            return try sessionKeys.signFresh(message, with: handle)
        }
        let signature = try await withTaskCancellationHandler {
            try await signing.value
        } onCancel: {
            signing.cancel()
        }
        try requireSessionRevision(epoch)
        guard clock() < challenge.expiresAt else { throw WalletIssue.requestExpired }
        let body = try CanonicalJSON.encode([
            "unit_handle": unit.unitHandle, "challenge_id": challenge.challengeId,
            "key_id": unit.keyReference, "proof_signature": signature.base64EncodedString(),
        ])
        let result = try await request(.walletProvider, path: "/v1/unit/session/reauthenticate", body: body)
        try requireSessionRevision(epoch)
        let session = try validatedSession(Self.decodeProviderReply(Session.self, result))
        providerSession = session
        return session
    }

    public func submitAppAttestAssertion(using enrollment: AppAttestEnrollment, requestData: Data = Data()) async throws {
        guard !assertionBusy else { throw WalletIssue.invalidTransition }
        guard let unit = try activationState().unit else { throw LiveWalletError.authorizationRequired }
        assertionBusy = true
        defer { assertionBusy = false }
        let epoch = sessionRevision
        let session = try await sessionForUnit(unit, epoch: epoch)
        let headers = ["Authorization": "Bearer " + session.sessionToken]
        let route = "/v1/device-evidence/apple-assertion"
        let response = try await exchange(.walletProvider, path: route + "/challenge", body: Data("{}".utf8), headers: headers)
        let challenge = try Self.decodeProviderReply(ProviderChallenge.self, response.body)
        try requireAssertionSession(epoch, session: session, challenge: challenge)
        let signal = try await enrollment.assertion(challenge: challenge.challenge, unitHandle: unit.unitHandle,
                                                     requestData: requestData)
        try requireAssertionSession(epoch, session: session, challenge: challenge)
        guard let assertion = signal.assertion else { throw AppAttestError.invalidEvidence }
        let body = try CanonicalJSON.encode([
            "challenge_id": challenge.challengeId,
            "key_id": assertion.keyId,
            "assertion_object": assertion.assertionObjectBase64,
            "request_sha256": WalletEncoding.sha256Hex(requestData),
        ])
        let result = try await exchange(.walletProvider, path: route, body: body, headers: headers)
        try requireAssertionSession(epoch, session: session, challenge: challenge)
        let verdict = try Self.decodeProviderReply(AssertionReply.self, result.body)
        guard verdict.assuranceClaim == "NONE", verdict.platformVerdict == "UNVERIFIED",
              verdict.signalRole == "APP_INTEGRITY_RISK_SIGNAL", verdict.signCount >= 1
        else { throw LiveWalletError.unexpectedResponse }
    }

    private func requireAssertionSession(_ epoch: Int, session: Session, challenge: ProviderChallenge) throws {
        try requireSessionRevision(epoch)
        guard clock() < challenge.expiresAt, clock() < session.sessionExpiresAt, !challenge.challengeId.isEmpty
        else { throw WalletIssue.requestExpired }
    }

    private static func decodeProviderReply<T: Decodable>(_ type: T.Type, _ body: Data) throws -> T {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        decoder.dateDecodingStrategy = .custom { decoder in
            let value = try decoder.singleValueContainer().decode(String.self)
            let formatter = ISO8601DateFormatter()
            formatter.formatOptions.insert(.withFractionalSeconds)
            if let date = formatter.date(from: value) { return date }
            formatter.formatOptions.remove(.withFractionalSeconds)
            guard let date = formatter.date(from: value) else { throw LiveWalletError.unexpectedResponse }
            return date
        }
        return try LiveResponseJSON.decodeObject(type, from: body, using: decoder)
    }

    public func cancelDisclosure() async {
        disclosureRevision += 1
        let id = active?.consent.id
        active = nil
        if let id { await authorizer?.cancel(id: id) }
    }

    public func issuers() async throws -> [FullIssuer] {
        let admitted = try await refreshCatalogue()
        return FullIssuer.admitted(by: admitted, domains: domains).filter { $0 != .membershipB }
    }

    private func refreshCatalogue() async throws -> AdmittedCatalogueSnapshot {
        guard let catalogue else { throw LiveWalletError.trustRequired }
        let body: Data
        do { body = try await request(.catalogue, path: "/snapshots/current", limit: 2_500_000) }
        catch {
            _ = try? await catalogue.refresh(nil)
            throw error
        }
        return try await catalogue.refresh(envelope: body)
    }

    public func startMembership(issuer: FullIssuer, mode: MembershipMode) async throws -> MembershipProgress {
        guard issuer.country == "BG" else { throw WalletIssue.crossBorderBlocked }
        guard let membership else { throw LiveWalletError.authorizationRequired }
        guard !membershipBusy else { throw WalletIssue.invalidTransition }
        membershipBusy = true
        defer { membershipBusy = false }
        _ = try await retireExpiredMembership()
        guard try membershipState().pending == nil else { throw WalletIssue.invalidTransition }

        let epoch = revision
        let snapshot = try await refreshCatalogue()
        let issuerOrigin = "https://" + issuer.authority(in: domains)
        guard issuer == .membershipA, snapshot.membershipIssuer == issuerOrigin,
              snapshot.membershipModes.contains(mode.rawValue) else { throw WalletIssue.invalidIssuanceMode }
        let metadata = try parseResponse(await request(.membership, path: "/.well-known/openid-credential-issuer"))
        guard let advertisedIssuer = metadata["credential_issuer"] as? String,
              Self.matchesDiscoveryIssuer(advertisedIssuer, target: issuerOrigin) else {
            throw LiveWalletError.unexpectedResponse
        }
        // OpenID4VCI §12.2.4: reject batch_size < 2 or malformed batch_credential_issuance; omitted caps to 1.
        let maxBatchProofs: Int
        if let advertisedBatch = metadata["batch_credential_issuance"] {
            guard let batch = advertisedBatch as? [String: Any],
                  let size = try? LiveCredentialWire.integer(batch["batch_size"]), size >= 2
            else { throw LiveWalletError.unexpectedResponse }
            maxBatchProofs = Int(min(2, size))
        } else {
            maxBatchProofs = 1
        }
        let expectedCount = mode == .batch ? 2 : 1
        guard expectedCount <= maxBatchProofs else { throw WalletIssue.invalidIssuanceMode }
        let offerURL = try metadata["credential_offer_endpoint"].map {
            try membershipEndpoint($0)
        } ?? serviceURL(.membership, path: "/credential-offer")
        let nonceURL = try membershipEndpoint(metadata["nonce_endpoint"])
        let credentialURL = try membershipEndpoint(metadata["credential_endpoint"])
        if mode == .deferred {
            _ = try membershipEndpoint(metadata["deferred_credential_endpoint"])
        }
        var offer = try await exchange(.membership, url: offerURL,
                                       body: CanonicalJSON.encode(["mode": mode.rawValue]),
                                       requestType: "application/json").body
        defer { offer.eraseWalletBytes() }
        let offerFields = try parseResponse(offer)
        guard let offeredIssuer = offerFields["credential_issuer"] as? String,
              Self.matchesDiscoveryIssuer(offeredIssuer, target: issuerOrigin) else {
            throw LiveWalletError.unexpectedResponse
        }
        let nonce = try parseCredentialNonce(
            await exchange(.membership, url: nonceURL, body: Data(), requestType: "application/json").body
        )
        if let configured = membership as? LiveFullMembershipAuthorizer { await configured.bind(gateway: self) }
        let proofs = try await membership.authorize(offer: offer, nonce: nonce, mode: mode, destination: credentialURL)
        try requireMembershipSession(epoch)
        guard proofs.credentialProofs.count == expectedCount, clock() < proofs.accessTokenExpiresAt,
              proofs.accessTokenExpiresAt.timeIntervalSinceReferenceDate.isFinite
        else { throw LiveWalletError.authorizationRequired }
        let holderKeys = try Self.extractMembershipHolderKeys(from: proofs.credentialProofs)
        guard Set(holderKeys).count == expectedCount else { throw LiveWalletError.authorizationRequired }
        if mode == .deferred {
            guard let authorization = proofs.deferredAuthorizationReference,
                  fullyMatches(authorization, "[A-Za-z0-9_-]{1,128}") else { throw LiveWalletError.authorizationRequired }
        }
        var headers = try Self.membershipHeaders(
            accessToken: proofs.accessToken, dpop: proofs.dpop,
            expectedHtu: try Self.dpopHTU(for: credentialURL)
        )
        try WalletEncoding.requireVisibleASCII(proofs.attestation, bytes: 1...32_768, field: "wallet attestation")
        headers["OAuth-Client-Attestation"] = proofs.attestation
        let response = try await exchange(.membership, url: credentialURL,
            body: CanonicalJSON.encode(["credential_configuration_id": "synthetic-generic-attestation-v1",
                                        "proofs": ["jwt": proofs.credentialProofs]]),
            requestType: "application/json",
            headers: headers, statuses: [200, 202])
        let fields = try parseResponse(response.body)
        if response.status == 202 {
            let reference = try CanonicalJSON.string(fields, "transaction_id")
            guard mode == .deferred, let authorization = proofs.deferredAuthorizationReference,
                  fullyMatches(reference, "[A-Za-z0-9_-]{1,128}"), try membershipState().installed[reference] == nil
            else { throw LiveWalletError.unexpectedResponse }
            let now = clock()
            guard now < proofs.accessTokenExpiresAt else { throw WalletIssue.requestExpired }
            // DEC-022: deferred membership transaction/polling lifetime is capped at 15 minutes (900s).
            let cappedExpiresAt = min(proofs.accessTokenExpiresAt, now.addingTimeInterval(900))
            guard now < cappedExpiresAt else { throw WalletIssue.requestExpired }
            let interval = try Self.pollInterval(fields)
            let poll = MembershipPoll(authorizationReference: authorization, expiresAt: cappedExpiresAt,
                                      interval: interval, nextPollAt: min(now.addingTimeInterval(TimeInterval(interval)),
                                                                          cappedExpiresAt))
            let pending = PendingMembership(reference: reference, issuer: issuer, mode: mode,
                                            holderKeys: holderKeys, catalogueReference: snapshot.checkpoint.digest, phase: .awaiting(poll))
            try await membership.bindDeferred(reference: reference, authorizationReference: authorization)
            try requireMembershipSession(epoch)
            try setPendingMembership(pending)
            return pending.progress
        }
        let credentials = try parseCredentials(fields)
        guard mode != .deferred, credentials.count == expectedCount else { throw LiveWalletError.unexpectedResponse }
        let pending = PendingMembership(reference: try walletReference(), issuer: issuer, mode: mode,
                                        holderKeys: holderKeys, catalogueReference: snapshot.checkpoint.digest, phase: .received(credentials))
        try stageReceivedMembership(pending)
        return try await installMembership(pending, credentials: credentials, admission: snapshot, authorizer: membership, epoch: epoch)
    }

    public func pendingMembership() async -> MembershipProgress? {
        if !membershipBusy { _ = try? await retireExpiredMembership() }
        guard let pending = try? membershipState().pending,
              pending.poll.map({ clock() < $0.expiresAt }) != false else { return nil }
        return pending.progress
    }

    public func finishMembership(reference: String) async throws -> MembershipProgress {
        guard let membership else { throw LiveWalletError.authorizationRequired }
        guard !membershipBusy else { throw WalletIssue.invalidTransition }
        membershipBusy = true
        defer { membershipBusy = false }

        _ = try await retireExpiredMembership()
        let state = try membershipState()
        if let receipt = state.installed[reference] {
            return MembershipProgress(reference: reference, issuer: receipt.issuer, pending: false, count: receipt.count)
        }
        guard let pending = state.pending, pending.reference == reference else { throw WalletIssue.requestExpired }
        let epoch = revision
        switch pending.phase {
        case let .awaiting(poll):
            do {
                return try await pollMembership(pending, poll: poll, authorizer: membership, epoch: epoch)
            } catch {
                if try await retireExpiredMembership() { throw WalletIssue.requestExpired }
                throw error
            }
        case let .received(credentials):
            try persistStagedMembership()
            // A relaunch can land between the installer's atomic commit and removal of the staging entry.
            if try await membership.hasInstalled(transactionID: reference) {
                return try completeMembership(pending, count: credentials.count)
            }
            try requireMembershipSession(epoch)
            let snapshot = try await refreshCatalogue()
            return try await installMembership(pending, credentials: credentials,
                                               admission: snapshot, authorizer: membership, epoch: epoch)
        }
    }

    private func pollMembership(_ pending: PendingMembership, poll: MembershipPoll,
                                authorizer: any LiveMembershipAuthorizer, epoch: Int) async throws -> MembershipProgress {
        guard clock() < poll.expiresAt else { throw WalletIssue.requestExpired }
        if clock() < poll.nextPollAt { return pending.progress }

        _ = try await refreshCatalogue()
        guard let catalogue else { throw LiveWalletError.trustRequired }
        let snapshot = try await catalogue.current()
        try requireMembershipSession(epoch)
        let keyID = try requireDeferredMembership(pending, in: snapshot)
        guard clock() < poll.expiresAt else { throw WalletIssue.requestExpired }
        let reference = pending.reference
        let issuerOrigin = "https://" + pending.issuer.authority(in: domains)
        let metadata = try parseResponse(await request(.membership, path: "/.well-known/openid-credential-issuer"))
        try requireMembershipSession(epoch)
        guard let advertisedIssuer = metadata["credential_issuer"] as? String,
              Self.matchesDiscoveryIssuer(advertisedIssuer, target: issuerOrigin) else {
            throw LiveWalletError.unexpectedResponse
        }
        let deferredURL = try membershipEndpoint(metadata["deferred_credential_endpoint"])
        let approved = try await authorizer.authorizeDeferred(reference: reference,
                                                               authorizationReference: poll.authorizationReference,
                                                               destination: deferredURL)
        let current = try await catalogue.current()
        try requireMembershipSession(epoch)
        guard try requireDeferredMembership(pending, in: current) == keyID else { throw LiveWalletError.trustRequired }
        let now = clock()
        guard now < poll.expiresAt else { throw WalletIssue.requestExpired }
        let headers = try Self.membershipHeaders(
            accessToken: approved.accessToken, dpop: approved.dpop,
            expectedHtu: try Self.dpopHTU(for: deferredURL)
        )
        var nextPoll = poll
        nextPoll.nextPollAt = min(now.addingTimeInterval(TimeInterval(poll.interval)), poll.expiresAt)
        var next = pending
        next.phase = .awaiting(nextPoll)
        try setPendingMembership(next)
        let response = try await exchange(.membership, url: deferredURL,
                                          body: CanonicalJSON.encode(["transaction_id": reference]),
                                          requestType: "application/json",
                                          headers: headers, statuses: [200, 202, 400, 401])
        if response.status == 401 {
            guard clock() < poll.expiresAt else { throw WalletIssue.requestExpired }
            if !response.body.isEmpty, let bodyFields = try? parseResponse(response.body),
               let code = bodyFields["error"] as? String, code != "invalid_token" {
                throw LiveWalletError.unexpectedResponse
            }
            throw LiveWalletError.authorizationRequired
        }
        let fields = try parseResponse(response.body)
        if response.status == 200 {
            let credentials = try parseCredentials(fields)
            guard credentials.count == 1 else { throw LiveWalletError.unexpectedResponse }
            let received = PendingMembership(reference: reference, issuer: pending.issuer, mode: pending.mode ?? .deferred,
                                             holderKeys: pending.holderKeys, catalogueReference: pending.catalogueReference, phase: .received(credentials))
            try stageReceivedMembership(received)
            return try await installMembership(received, credentials: credentials,
                                               admission: current, authorizer: authorizer, epoch: epoch)
        }

        let error = fields["error"] as? String
        if response.status == 400, error == "invalid_transaction_id" {
            if let configured = membership as? LiveFullMembershipAuthorizer {
                try await configured.remove(transactionID: reference, pendingHolderKeys: pending.holderKeys ?? [])
            }
            try setPendingMembership(nil)
            throw WalletIssue.requestExpired
        }
        guard clock() < poll.expiresAt else { throw WalletIssue.requestExpired }
        if response.status == 401, error == "invalid_token" { throw LiveWalletError.authorizationRequired }
        if response.status == 202 {
            guard fields["transaction_id"] as? String == reference, fields["error"] == nil
            else { throw LiveWalletError.unexpectedResponse }
            nextPoll.interval = try Self.pollInterval(fields)
        } else {
            guard response.status == 400, error == "issuance_pending" else { throw LiveWalletError.unexpectedResponse }
            if fields["interval"] != nil { nextPoll.interval = try Self.pollInterval(fields) }
        }
        nextPoll.nextPollAt = min(clock().addingTimeInterval(TimeInterval(nextPoll.interval)), poll.expiresAt)
        next.phase = .awaiting(nextPoll)
        try setPendingMembership(next)
        try requireMembershipSession(epoch)
        return next.progress
    }

    private func installMembership(_ pending: PendingMembership, credentials: [String], admission: AdmittedCatalogueSnapshot,
                                   authorizer: any LiveMembershipAuthorizer, epoch: Int) async throws -> MembershipProgress {
        try requireMembershipSession(epoch)
        let issuer = "https://" + pending.issuer.authority(in: domains)
        let keyID = try requireMembershipIssuer(issuer, in: admission)
        guard let catalogue else { throw LiveWalletError.trustRequired }
        let key = try await authorizer.credentialSigningKey(issuer: pending.issuer, keyID: keyID)
        let current = try await catalogue.current()
        try requireMembershipSession(epoch)
        let fingerprint = try WalletEncoding.base64URL(WalletCrypto.sha256(key.spkiDER))
        let currentKeyID = try requireMembershipIssuer(issuer, in: current)
        guard currentKeyID == keyID, keyID == "membership-credential-signer." + fingerprint
        else { throw LiveWalletError.trustRequired }
        // Older staged records lack a mode. Require admission for every possible original mode.
        let modes = pending.mode.map { [$0] } ?? MembershipMode.allCases
        guard modes.allSatisfy({ current.membershipModes.contains($0.rawValue) }) else {
            try setPendingMembership(nil)
            throw WalletIssue.invalidIssuanceMode
        }
        let now = clock()
        let membershipRunID = try? await credentialAuthorizer?.runID()
        let effectiveTeardown = plannedTeardown ?? poaIssuerTrust?.plannedTeardown ?? pidSigningHistory?.plannedTeardown ?? (authorizer as? LiveFullMembershipAuthorizer)?.plannedTeardown
        if authorizer is LiveFullMembershipAuthorizer, effectiveTeardown == nil {
            try setPendingMembership(nil)
            throw LiveWalletError.trustRequired
        }
        var earliestIssuedAt: Date?
        var earliestExpires: Date?
        do {
            let expectedCount = pending.mode == .batch ? 2 : 1
            guard let holderKeys = pending.holderKeys, let catalogueReference = pending.catalogueReference,
                  Set(holderKeys).count == expectedCount,
                  credentials.count == expectedCount else {
                throw WalletIssue.invalidSignature
            }
            for (credential, expectedHolderKey) in zip(credentials, holderKeys) {
                let validity = try Self.verifyMembershipCredential(
                    credential, issuer: issuer, expectedHolderKey: expectedHolderKey, key: key, keyID: keyID,
                    roots: eaaIssuerTrustRoots, catalogue: current, catalogueReference: catalogueReference, now: now,
                    statusOrigin: pidStatusOrigin, runID: membershipRunID, plannedTeardown: effectiveTeardown)
                earliestIssuedAt = earliestIssuedAt.map { min($0, validity.issuedAt) } ?? validity.issuedAt
                earliestExpires = earliestExpires.map { min($0, validity.expires) } ?? validity.expires
            }
        } catch {
            try setPendingMembership(nil)
            throw WalletIssue.invalidSignature
        }
        try await authorizer.install(transactionID: pending.reference, credentials: credentials, catalogue: current)
        return try completeMembership(pending, count: credentials.count, issuedAt: earliestIssuedAt, expires: earliestExpires)
    }

    private func requireDeferredMembership(_ pending: PendingMembership, in admitted: AdmittedCatalogueSnapshot) throws -> String {
        let keyID = try requireMembershipIssuer("https://" + pending.issuer.authority(in: domains), in: admitted)
        guard admitted.membershipModes.contains(MembershipMode.deferred.rawValue) else {
            try setPendingMembership(nil)
            throw WalletIssue.invalidIssuanceMode
        }
        return keyID
    }

    private func requireMembershipIssuer(_ issuer: String, in admitted: AdmittedCatalogueSnapshot) throws -> String {
        // A nil issuer is admitted only for an approved definition with an explicit membership: null.
        if admitted.membershipIssuer == nil {
            try setPendingMembership(nil)
            throw LiveWalletError.trustRequired
        }
        guard admitted.membershipIssuer == issuer, let keyID = admitted.membershipKeyID
        else { throw LiveWalletError.trustRequired }
        return keyID
    }

    private static func extractMembershipHolderKeys(from proofs: [String]) throws -> [[String: String]] {
        try proofs.map { proof in
            try WalletEncoding.requireVisibleASCII(proof, bytes: 1...32_768, field: "membership proof")
            let parts = proof.split(separator: ".", omittingEmptySubsequences: false)
            guard parts.count == 3,
                  let headerBytes = try? WalletEncoding.decodeBase64URL(String(parts[0]), field: "membership proof header"),
                  let header = try? LiveResponseJSON.object(headerBytes),
                  header["alg"] as? String == "ES256",
                  header["typ"] as? String == LiveCredentialWire.proofType,
                  let jwk = header["jwk"] as? [String: Any], Set(jwk.keys) == ["kty", "crv", "x", "y"],
                  jwk["kty"] as? String == "EC", jwk["crv"] as? String == "P-256",
                  let x = jwk["x"] as? String, let y = jwk["y"] as? String,
                  let xBytes = try? WalletEncoding.decodeBase64URL(x, field: "holder jwk x"), xBytes.count == 32,
                  let yBytes = try? WalletEncoding.decodeBase64URL(y, field: "holder jwk y"), yBytes.count == 32
            else { throw LiveWalletError.authorizationRequired }
            return ["kty": "EC", "crv": "P-256", "x": x, "y": y]
        }
    }

    static func validateMembershipValidity(_ claims: [String: Any], now: Date, plannedTeardown: Date? = nil) throws {
        // DEC-022: require iat, enforce 24-hour maximum validity (exp - iat <= 86,400), teardown cap, and valid window at now.
        let nowEpoch = Int(now.timeIntervalSince1970)
        let iat = try CanonicalJSON.integer(claims, "iat")
        let exp = try CanonicalJSON.integer(claims, "exp")
        let nbf = try CanonicalJSON.integer(claims, "nbf")
        let (lifetime, overflow) = exp.subtractingReportingOverflow(iat)
        guard iat >= 0, iat == nbf, iat <= nowEpoch + 5, !overflow, (1...86_400).contains(lifetime)
        else { throw WalletIssue.invalidSignature }
        if let plannedTeardown {
            guard Int64(exp) <= Int64(plannedTeardown.timeIntervalSince1970) else { throw WalletIssue.invalidSignature }
        }
        guard nowEpoch < exp else { throw WalletIssue.requestExpired }
    }

    private static func parseTeardownDate(_ raw: Any?) -> Date? {
        if let seconds = try? LiveCredentialWire.integer(raw) {
            return Date(timeIntervalSince1970: TimeInterval(seconds))
        }
        if let text = raw as? String {
            return LivePIDPairActivation.parseRFC3339(text)
        }
        return nil
    }

    private static func verifyMembershipCredential(_ credential: String, issuer: String,
                                                    expectedHolderKey: [String: String],
                                                    key: WalletECPublicKey, keyID: String, roots: [Data],
                                                    catalogue: AdmittedCatalogueSnapshot, catalogueReference: String, now: Date,
                                                    statusOrigin: String, runID: String? = nil,
                                                    plannedTeardown: Date? = nil) throws -> (issuedAt: Date, expires: Date) {
        let parts = credential.split(separator: "~", omittingEmptySubsequences: false)
        // The membership profile issues exactly one disclosed Boolean and no key-binding JWT at issuance.
        guard parts.count == 3, parts[2].isEmpty else { throw WalletIssue.invalidSignature }
        let claims = try HolderSdJwtVerifier.verifyIssuerJWS(
            String(parts[0]), roots: roots, issuer: issuer, now: now, keyID: keyID, pinnedKey: key)
        let definition = try LiveResponseJSON.object(catalogue.document("definition"))
        guard Set(claims.keys) == ["iss", "vct", "iat", "nbf", "exp", "_sd_alg", "_sd", "cnf", "status", "disclosure_policy"],
              let policy = claims["disclosure_policy"] as? [String: Any],
              Set(policy.keys) == ["rulebook", "catalogue_reference", "standard_pin", "claims"],
              let cataloguePolicy = definition["membership"] as? [String: Any],
              let rulebook = cataloguePolicy["rulebook"] as? String,
              let standardPin = cataloguePolicy["standard_pin"] as? String,
              policy["rulebook"] as? String == rulebook, policy["standard_pin"] as? String == standardPin,
              policy["catalogue_reference"] as? String == catalogueReference,
              policy["claims"] as? [String] == ["member"],
              (cataloguePolicy["disclosure_claims"] as? [String])?.contains("member") == true
        else { throw WalletIssue.invalidSignature }
        let digest = try WalletEncoding.base64URL(WalletCrypto.sha256(Data(parts[1].utf8)))
        guard claims["iss"] as? String == issuer,
              claims["vct"] as? String == DemoMembershipIssuer.credentialType,
              claims["_sd_alg"] as? String == "sha-256", claims["_sd"] as? [String] == [digest],
              claims["member"] == nil
        else { throw WalletIssue.invalidSignature }

        let teardownCandidates = [plannedTeardown, parseTeardownDate(cataloguePolicy["planned_teardown"]),
                                  parseTeardownDate(definition["planned_teardown"])].compactMap { $0 }
        try validateMembershipValidity(claims, now: now, plannedTeardown: teardownCandidates.min())

        // DEC-022: require cnf.jwk matching the exact holder public key bound in the issuance proof.
        guard let cnf = claims["cnf"] as? [String: Any], Set(cnf.keys) == ["jwk"],
              let jwk = cnf["jwk"] as? [String: Any], Set(jwk.keys) == ["kty", "crv", "x", "y"],
              jwk["kty"] as? String == expectedHolderKey["kty"],
              jwk["crv"] as? String == expectedHolderKey["crv"],
              jwk["x"] as? String == expectedHolderKey["x"],
              jwk["y"] as? String == expectedHolderKey["y"]
        else { throw WalletIssue.invalidSignature }

        // DEC-022: require exact membership status namespace, no query/fragment, and index in 0..<16_384.
        guard let status = claims["status"] as? [String: Any], Set(status.keys) == ["status_list"],
              let statusList = status["status_list"] as? [String: Any],
              Set(statusList.keys) == ["idx", "uri"],
              let statusIdx = try? LiveCredentialWire.integer(statusList["idx"]), (0..<16_384).contains(statusIdx),
              let statusURI = try? LiveCredentialWire.httpsURI(statusList["uri"]),
              let components = URLComponents(string: statusURI),
              components.user == nil, components.password == nil,
              components.percentEncodedQuery == nil, components.percentEncodedFragment == nil,
              let originComponents = URLComponents(string: statusOrigin),
              components.scheme == "https",
              components.host?.lowercased() == originComponents.host?.lowercased(),
              (components.port ?? 443) == (originComponents.port ?? 443)
        else { throw WalletIssue.invalidSignature }
        let runPattern = runID.flatMap { $0.isEmpty ? nil : NSRegularExpression.escapedPattern(for: $0) } ?? "[A-Za-z0-9_-]{1,64}"
        guard fullyMatches(components.percentEncodedPath, "/membership/\(runPattern)/[A-Za-z0-9_-]{1,96}")
        else { throw WalletIssue.invalidSignature }

        let disclosure = try WalletEncoding.decodeBase64URL(String(parts[1]), field: "membership disclosure")
        let item = try LiveResponseJSON.array(disclosure)
        guard item.count == 3,
              let salt = item[0] as? String,
              (try WalletEncoding.decodeBase64URL(salt, field: "membership salt")).count == 16,
              item[1] as? String == "member",
              let value = item[2] as? NSNumber, CFGetTypeID(value) == CFBooleanGetTypeID(), value.boolValue
        else { throw WalletIssue.invalidSignature }
        let iat = try CanonicalJSON.integer(claims, "iat")
        let exp = try CanonicalJSON.integer(claims, "exp")
        return (Date(timeIntervalSince1970: TimeInterval(iat)), Date(timeIntervalSince1970: TimeInterval(exp)))
    }

    private func requireMembershipSession(_ epoch: Int) throws {
        guard epoch == revision else { throw WalletIssue.requestExpired }
        try Task.checkCancellation()
    }

    private func membershipState() throws -> MembershipState {
        if let storedMembership { return storedMembership }
        let state: MembershipState
        if let data = try storage.load(.liveMembership) {
            do { state = try JSONDecoder().decode(MembershipState.self, from: data) }
            catch { throw DemoWalletStorageError.corruptPartition }
        } else {
            state = MembershipState()
        }
        storedMembership = state
        return state
    }

    private func saveMembership(_ state: MembershipState) throws {
        try storage.save(JSONEncoder().encode(state), partition: .liveMembership)
        storedMembership = state
    }

    private func setPendingMembership(_ pending: PendingMembership?) throws {
        var state = try membershipState()
        state.pending = pending
        try saveMembership(state)
    }

    private func retireExpiredMembership() async throws -> Bool {
        guard let pending = try membershipState().pending, let poll = pending.poll, clock() >= poll.expiresAt else { return false }
        if let configured = membership as? LiveFullMembershipAuthorizer {
            try await configured.remove(transactionID: pending.reference, pendingHolderKeys: pending.holderKeys ?? [])
        }
        try setPendingMembership(nil)
        return true
    }

    private func stageReceivedMembership(_ pending: PendingMembership) throws {
        var state = try membershipState()
        state.pending = pending
        // Keep the response available in this process if the write fails. Installation waits for persistence.
        storedMembership = state
        membershipStageNeedsSave = true
        try persistStagedMembership()
    }

    private func persistStagedMembership() throws {
        guard membershipStageNeedsSave else { return }
        try saveMembership(membershipState())
        membershipStageNeedsSave = false
    }

    private func completeMembership(_ pending: PendingMembership, count: Int, issuedAt: Date? = nil, expires: Date? = nil) throws -> MembershipProgress {
        var state = try membershipState()
        state.installed[pending.reference] = .init(issuer: pending.issuer, count: count, issuedAt: issuedAt, expires: expires)
        state.pending = nil
        try saveMembership(state)
        return MembershipProgress(reference: pending.reference, issuer: pending.issuer, pending: false, count: count)
    }

    private static func pollInterval(_ fields: [String: Any]) throws -> Int {
        guard let interval = try? CanonicalJSON.integer(fields, "interval"), (1...86_400).contains(interval)
        else { throw LiveWalletError.unexpectedResponse }
        return interval
    }

    private static func membershipHeaders(accessToken: String, dpop: String, expectedHtu: String) throws -> [String: String] {
        try WalletEncoding.requireVisibleASCII(accessToken, bytes: 1...16_384, field: "access token")
        try WalletEncoding.requireVisibleASCII(dpop, bytes: 1...32_768, field: "DPoP proof")
        let parts = dpop.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3 else { throw LiveWalletError.authorizationRequired }
        let payload = try CanonicalJSON.parseObject(
            WalletEncoding.decodeBase64URL(String(parts[1]), field: "DPoP payload"),
            field: "DPoP payload"
        )
        guard (try? CanonicalJSON.string(payload, "htm")) == "POST",
              (try? CanonicalJSON.string(payload, "htu")) == expectedHtu
        else { throw LiveWalletError.authorizationRequired }
        return ["Authorization": "DPoP " + accessToken, "DPoP": dpop]
    }

    private func parseResponse(_ data: Data) throws -> [String: Any] {
        try LiveResponseJSON.object(data)
    }

    private func parseCredentials(_ row: [String: Any]) throws -> [String] {
        guard let items = row["credentials"] as? [[String: Any]], (1...2).contains(items.count)
        else { throw LiveWalletError.unexpectedResponse }
        return try items.map {
            let credential = try CanonicalJSON.string($0, "credential")
            try WalletEncoding.requireVisibleASCII(credential, bytes: 1...65_536, field: "credential")
            return credential
        }
    }

    public func requestDisclosure(_ scenario: DisclosureScenario) async throws -> WalletConsent {
        guard scenario == .standard, let authorizer else { throw LiveWalletError.authorizationRequired }
        let epoch = disclosureRevision + 1
        await cancelDisclosure()
        guard disclosureRevision == epoch else { throw WalletIssue.requestExpired }
        let reference = try await authorizer.requestReference()
        guard fullyMatches(reference, "[A-Za-z0-9_-]{16,128}") else { throw LiveWalletError.authorizationRequired }
        var body = try await request(.verifier, path: "/oid4vp/request/\(reference)",
                                     accept: "application/oauth-authz-req+jwt")
        defer { body.eraseWalletBytes() }
        let consent = try await authorizer.admit(reference: reference, requestObject: body)
        guard disclosureRevision == epoch, !Task.isCancelled, consent.isCurrent(at: clock()) else {
            await authorizer.cancel(id: consent.id)
            throw WalletIssue.requestExpired
        }
        active = (reference, consent)
        return consent
    }

    public func decideDisclosure(id: String, selected: Set<String>, allow: Bool) async throws -> Bool {
        guard let authorizer, let active, active.consent.id == id else { throw WalletIssue.requestExpired }
        self.active = nil
        guard allow else { await authorizer.cancel(id: id); return false }
        guard active.consent.isCurrent(at: clock()) else {
            await authorizer.cancel(id: id)
            throw WalletIssue.requestExpired
        }
        guard selected == Set(active.consent.claims.keys) else {
            await authorizer.cancel(id: id)
            throw WalletIssue.outsideRegistration
        }
        let epoch = disclosureRevision
        var compact: Data
        do {
            compact = try await authorizer.encrypt(id: id, claims: selected)
        } catch {
            await authorizer.cancel(id: id)
            throw error
        }
        defer { compact.eraseWalletBytes() }
        guard disclosureRevision == epoch, !Task.isCancelled, active.consent.isCurrent(at: clock()) else {
            throw WalletIssue.requestExpired
        }
        guard (1...65_527).contains(compact.count),
              compact.allSatisfy({ (48...57).contains($0) || (65...90).contains($0) ||
                  (97...122).contains($0) || [45, 46, 95].contains($0) })
        else { throw LiveWalletError.unexpectedResponse }
        _ = try await request(.verifier, path: "/oid4vp/response/\(active.reference)",
                              body: Data("response=".utf8) + compact, requestType: "application/x-www-form-urlencoded")
        return true
    }

    public func providerReady() async throws {
        _ = try await request(.walletProvider, path: "/readyz", accept: nil, limit: 16_384)
    }

    public func issuerMetadata(_ service: LiveWalletService) async throws -> Data {
        guard service == .pid || service == .membership else { throw LiveWalletError.unexpectedResponse }
        return try await request(service, path: "/.well-known/openid-credential-issuer")
    }

    private func request(_ service: LiveWalletService, path: String, body: Data? = nil,
                         requestType: String? = "application/json", accept: String? = "application/json",
                         limit: Int = 65_536) async throws -> Data {
        try await exchange(service, path: path, body: body, requestType: requestType, accept: accept, limit: limit).body
    }

    private func exchange(_ service: LiveWalletService, path: String, body: Data? = nil,
                          requestType: String? = "application/json", accept: String? = "application/json",
                          limit: Int = 65_536, headers: [String: String] = [:], statuses: Set<Int> = [200],
                          allowActivationRejection: Bool = false, credentialIssuance: Bool = false)
        async throws -> WalletHTTPResponse {
        let url = try serviceURL(service, path: path)
        return try await exchange(service, url: url, body: body, requestType: requestType, accept: accept,
                                  limit: limit, headers: headers, statuses: statuses,
                                  allowActivationRejection: allowActivationRejection, credentialIssuance: credentialIssuance)
    }

    private func exchange(_ service: LiveWalletService, url: URL, body: Data?, requestType: String?,
                          accept: String? = "application/json", limit: Int = 65_536, headers: [String: String] = [:],
                          statuses: Set<Int> = [200], allowActivationRejection: Bool = false,
                          credentialIssuance: Bool = false) async throws -> WalletHTTPResponse {
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 15)
        request.httpMethod = body == nil ? "GET" : "POST"
        request.httpBody = body
        if body != nil { request.setValue(requestType, forHTTPHeaderField: "Content-Type") }
        request.setValue(accept, forHTTPHeaderField: "Accept")
        for (name, value) in headers { request.setValue(value, forHTTPHeaderField: name) }
        let result = try await transport.exchange(request, limit: limit)
        if service == .walletProvider && result.status == 401 { providerSession = nil }
        if allowActivationRejection, Self.isActivationRejection(result.status) { return result }
        let actual = result.mediaType
        if credentialIssuance, (400..<500).contains(result.status), result.status != 429,
           actual == "application/json", result.body.count <= 4_096,
           (try? parseResponse(result.body)["error"] as? String) == "INSUFFICIENT_KEY_ASSURANCE" {
            throw LiveWalletError.insufficientKeyAssurance
        }
        let allowEmptyUnauthorized = result.status == 401 && statuses.contains(401) && result.body.isEmpty
        guard statuses.contains(result.status), result.body.count <= limit,
              accept == nil || actual == accept || allowEmptyUnauthorized || result.status == 404
        else { throw LiveWalletError.unexpectedResponse }
        return result
    }
}

// MARK: - Live proximity engagement and OpenID4VCI issuance

extension LiveWalletHTTPGateway {
    /// Wallet-owned ISO/IEC 18013-5 QR device engagement for the forward BLE peripheral flow. The
    /// engagement (fresh session key + BLE service UUID) is consumed by the platform BLE transport.
    public func startPeer() async throws -> PeerEngagement {
        let engagement = try WalletOwnedMdocEngagement.start()
        let expiry = clock().addingTimeInterval(120)
        return PeerEngagement(qrURI: engagement.qrURI, expires: expiry, bleServiceUUID: engagement.bleServiceUUID,
                              eDeviceKeyBytes: engagement.eDeviceKeyBytes, mdocEngagement: engagement)
    }

    public func deleteDocument(_ id: String) async throws {
        guard !issuanceBusy, let keys = credentialKeys else { throw WalletIssue.invalidTransition }
        issuanceBusy = true
        defer { issuanceBusy = false }
        let vault = LiveCredentialVault(storage: storage)
        if id == "pid-batch" || id == "proof-of-age" {
            guard let pidBatchPool else { throw WalletIssue.liveUnavailable }
            if let issuanceID = pidBatchPool.latestActivatedPair?.issuanceID {
                try await (credentialAuthorizer as? LiveWalletCredentialAuthorizer)?.retirePoaFamily(issuanceID: issuanceID)
            }
            try pidBatchPool.removeCredentials(docType: MdocIssuerSignedVerifier.ageDocType)
            if id == "pid-batch" {
                if let pending = try vault.load().pendingPIDPair {
                    try await (credentialAuthorizer as? LiveWalletCredentialAuthorizer)?.retirePoaFamily(issuanceID: pending.issuanceID)
                }
                try pidBatchPool.removeCredentials(docType: MdocIssuerSignedVerifier.pidDocType)
            }
        }
        if let configured = membership as? LiveFullMembershipAuthorizer {
            var state = try membershipState()
            if state.installed[id] != nil || state.pending?.reference == id {
                let pendingKeys = state.pending?.reference == id ? (state.pending?.holderKeys ?? []) : []
                try await configured.remove(transactionID: id, pendingHolderKeys: pendingKeys)
                state.installed.removeValue(forKey: id)
                if state.pending?.reference == id { state.pending = nil }
                try saveMembership(state)
            }
        }
        try vault.remove(id: id, keys: keys)
    }

    public func issueAge() async throws -> WalletDocument {
        guard !issuanceBusy else { throw WalletIssue.invalidTransition }
        issuanceBusy = true
        defer { issuanceBusy = false }
        return try await issueAgeLocked()
    }

    private func issueAgeLocked() async throws -> WalletDocument {
        guard let credentialKeys, let pidBatchPool, let pair = pidBatchPool.latestActivatedPair
        else { throw WalletIssue.liveUnavailable }
        let authorizer = try await boundAuthorizer()
        guard let persisted = try await authorizer.replenishmentGrant(issuanceID: pair.issuanceID)
        else { throw LiveWalletError.authorizationRequired }
        guard let trust = poaIssuerTrust else { throw LiveWalletError.trustRequired }
        guard let lane = proofOfAge ?? poaTransport.map({ transport in
            HTTPProofOfAgeTransport(
                transport: transport,
                attestKeys: { run, nonce, holders in
                    let process = LiveWalletCredentialAuthorizer.random(16)
                    let raw = try await self.prepareProofOfAgeAttestBody(run: run, nonce: nonce, processID: process, holders: holders)
                    var generator = SystemRandomNumberGenerator()
                    let pad = Data((0..<(65_536 - 12 - raw.count)).map { _ in UInt8.random(in: .min ... .max, using: &generator) })
                    let padded = try BGOWPadV1.encode(inner: raw, exactSize: 65_536, padding: pad)
                    return try await self.sendProofOfAgeAttest(transport: transport, authorizer: authorizer, run: run, processID: process, paddedBody: padded)
                },
                prepareBody: { run, nonce, process, holders in
                    try await self.prepareProofOfAgeAttestBody(run: run, nonce: nonce, processID: process, holders: holders)
                },
                sendPrepared: { run, process, padded in
                    try await self.sendProofOfAgeAttest(transport: transport, authorizer: authorizer, run: run, processID: process, paddedBody: padded)
                }
            )
        }) else { throw WalletIssue.liveUnavailable }
        return try await issueLiveProofOfAge(
            lane, authorization: authorizer, keys: credentialKeys, pool: pidBatchPool,
            grant: persisted, pidIssuer: domains.issuerIdentifier("pid"), attestationIssuer: domains.issuerIdentifier("attest"),
            statusOrigin: pidStatusOrigin, trust: trust, clock: clock,
            trustedTime: trustedTime,
            plannedTeardown: plannedTeardown,
            refreshCRL: { targetRun in
                try await self.refreshPoaDocumentSignerCRL(trust: trust, run: targetRun)
            }
        )
    }

    public func refreshPoaDocumentSignerCRL(trust: LivePoaIssuerTrust, run: String) async throws {
        guard let endpoint = trust.crlEndpoint(run: run) else { return }
        var request = URLRequest(url: endpoint)
        request.httpMethod = "GET"
        let response = try await transport.exchange(request, limit: 1_048_576)
        guard response.status == 200 else { throw LiveWalletError.trustRequired }
        try trust.updateDocumentSignerCRL(response.body, run: run, now: clock())
    }

    /// Completes the initial PID pair using the issuer's two ordered single-credential requests.
    public func beginPID(_ scenario: PIDScenario) async throws -> PIDTransactionState {
        guard scenario == .standard else { throw LiveWalletError.authorizationRequired }
        try await issuePIDBatch(lostUnitReplacement: lostUnitReplacement)
        return .active
    }

    public func issueMDL() async throws -> WalletDocument { try await issueExtended(.mdl) }
    public func issueEHIC() async throws -> WalletDocument { try await issueExtended(.ehic) }

    @discardableResult
    public func issuePIDBatch(count: Int = LiveWalletHTTPGateway.defaultPIDBatch,
                              lostUnitReplacement: PIDLostUnitReplacement? = nil) async throws -> Int {
        guard (1...Self.maxPIDBatch).contains(count), !issuanceBusy else { throw WalletIssue.invalidTransition }
        guard let keys = credentialKeys, let pool = pidBatchPool else { throw WalletIssue.liveUnavailable }
        guard let receiptKey = pidActivationReceiptKey else { throw LiveWalletError.trustRequired }
        issuanceBusy = true
        defer { issuanceBusy = false }

        let vault = LiveCredentialVault(storage: storage)
        guard let authorizer = credentialAuthorizer else { throw LiveWalletError.authorizationRequired }
        let runID = try await credentialRunID(authorizer)
        if let pending = try vault.load().pendingPIDPair {
            guard pending.runID == runID else {
                if pending.requestBody == nil {
                    try discardPendingPIDPair(pending, keys: keys, pool: pool, vault: vault)
                }
                throw LiveWalletError.authorizationRequired
            }
            return try await completePIDActivation(pending, runID: runID, receiptKey: receiptKey, keys: keys, pool: pool, vault: vault)
        }
        guard let pidSigningHistory, pidSigningHistory.runID == runID,
              !issuerTrustRoots.isEmpty, !pidSdJwtTrustRoots.isEmpty,
              !pidSdJwtTrustRoots.contains(where: issuerTrustRoots.contains)
        else { throw LiveWalletError.trustRequired }
        await authorizer.bind(channel: self)
        try await authorizer.requireAuthorized(configurationID: LiveCredentialWire.pidConfiguration)
        let tokenIssuanceID = try await authorizer.pidIssuanceTransactionID()
        let lineage: PIDActivationLineage
        if let predecessor = pool.latestActivatedPair {
            _ = try LiveCredentialWire.canonicalBase64URL(predecessor.issuanceID, bytes: 16)
            lineage = PIDActivationLineage(kind: .ordinaryReissuance, predecessor: predecessor.issuanceID)
        } else if let lostUnitReplacement {
            lineage = PIDActivationLineage(kind: .lostUnitReplacement, predecessor: lostUnitReplacement.predecessor,
                                           lostUnitStatusCommit: lostUnitReplacement.statusCommit)
        } else {
            lineage = .initial
        }
        let metadata = try parseResponse(await request(.pid, path: "/.well-known/openid-credential-issuer"))
        let issuer = try CanonicalJSON.string(metadata, "credential_issuer")
        guard Self.matchesDiscoveryIssuer(issuer, target: domains.issuerIdentifier(LiveWalletService.pid.rawValue))
        else { throw LiveWalletError.unexpectedResponse }
        let destination = try sameOriginEndpoint(metadata["credential_endpoint"], service: .pid)
        let signedNonceEndpoint = metadata["signed_nonce_endpoint"] ?? metadata["mobile_nonce_endpoint"]
        let nonceEndpoint = try sameOriginEndpoint(signedNonceEndpoint ?? metadata["nonce_endpoint"], service: .pid)
        let activation = try serviceURL(.pid, path: "/openid4vci/\(runID)/pid-pair-activation")

        let mdocAlias = "pid." + (try walletReference())
        let sdJwtAlias = "pid." + (try walletReference())
        var staged = false
        defer {
            if !staged {
                if keys.publicKey(alias: mdocAlias) != nil { try? keys.delete(alias: mdocAlias) }
                if keys.publicKey(alias: sdJwtAlias) != nil { try? keys.delete(alias: sdJwtAlias) }
            }
        }

        let (mdoc, mdocKey, mdocIssuanceID) = try await issueSinglePIDCredential(LiveCredentialWire.pidConfiguration,
            alias: mdocAlias, issuer: issuer,
            nonceEndpoint: nonceEndpoint, signedNonce: signedNonceEndpoint != nil, destination: destination, keys: keys, authorizer: authorizer)
        let mdocBytes = try WalletEncoding.decodeBase64URL(mdoc, field: "PID mdoc")
        guard WalletEncoding.base64URL(mdocBytes) == mdoc else { throw WalletIssue.invalidSignature }
        let verifiedMdoc = try MdocIssuerSignedVerifier.verify(mdocBytes, trustedIssuerRoots: issuerTrustRoots,
            expectedDeviceKey: mdocKey, admittedDocTypes: [MdocIssuerSignedVerifier.pidDocType], now: clock())
        guard verifiedMdoc.issuerSigningKeySPKI != receiptKey.spkiDER,
              let index = verifiedMdoc.statusIndex, let statusURI = verifiedMdoc.statusURI else { throw WalletIssue.invalidSignature }
        try LiveCredentialWire.pidStatusReference(statusURI, index: index, format: "pid-mdoc", runID: runID, origin: pidStatusOrigin)
        let pidSignerRow = try pidSigningHistory.requireAuthorizedRow(
            runID: runID, role: .mdoc, certificate: verifiedMdoc.issuerSigningCertificate,
            spki: verifiedMdoc.issuerSigningKeySPKI, issuedAt: verifiedMdoc.validFrom
        )
        try MdocIssuerSignedVerifier.requireDeterministicValidity(
            validFrom: verifiedMdoc.validFrom,
            validUntil: verifiedMdoc.validUntil,
            expectedActivation: pidSignerRow.signingNotBefore,
            signerCertificate: verifiedMdoc.issuerSigningCertificate,
            rootCertificate: verifiedMdoc.matchedRootCertificate,
            plannedTeardown: plannedTeardown ?? pidSigningHistory.plannedTeardown
        )

        let (sdJwt, sdJwtKey, sdJwtIssuanceID) = try await issueSinglePIDCredential(LiveCredentialWire.pidSdJwtConfiguration,
            alias: sdJwtAlias, issuer: issuer,
            nonceEndpoint: nonceEndpoint, signedNonce: signedNonceEndpoint != nil, destination: destination, keys: keys, authorizer: authorizer)
        guard mdocKey != sdJwtKey else { throw WalletIssue.invalidSignature }
        let ids = Set([tokenIssuanceID, mdocIssuanceID, sdJwtIssuanceID].compactMap { $0 })
        guard ids.count == 1, let issuanceID = ids.first else { throw LiveWalletError.unexpectedResponse }
        _ = try LiveCredentialWire.canonicalBase64URL(issuanceID, bytes: 16)
        _ = try HolderSdJwtVerifier.verify(sdJwt, expectedVCT: LiveCredentialWire.pidSdJwtVCT,
            expectedIssuer: issuer, deviceKey: sdJwtKey, roots: pidSdJwtTrustRoots, now: clock(), forbidSubAndJti: true,
            excludedSignerSPKI: verifiedMdoc.issuerSigningKeySPKI, pidRunID: runID, receiptSignerSPKI: receiptKey.spkiDER,
            pidSigningHistory: pidSigningHistory, pidStatusOrigin: pidStatusOrigin)
        let digest = try LivePIDPairActivation.orderedPairDigest(mdocBytes: mdocBytes, mdocKey: mdocKey,
            sdJwtBytes: Data(sdJwt.utf8), sdJwtKey: sdJwtKey)
        let mdocInstance = SingleUsePidInstance(instanceID: issuanceID, keyAlias: mdocAlias, statusIndex: Int(index),
            encodedCredential: mdocBytes, validUntil: verifiedMdoc.validUntil, statusURI: statusURI)
        let pending = PendingPIDPair(runID: runID, issuer: issuer, endpoint: activation, issuanceID: issuanceID,
            orderedPairDigest: digest, lineage: lineage, mdoc: mdocInstance, sdJwt: sdJwt, sdJwtAlias: sdJwtAlias)
        try vault.savePendingPIDPair(pending)
        staged = true
        return try await completePIDActivation(pending, runID: runID, receiptKey: receiptKey, keys: keys, pool: pool, vault: vault)
    }

    private func issueSinglePIDCredential(_ configuration: String, alias: String, issuer: String,
                                          nonceEndpoint: URL, signedNonce: Bool, destination: URL, keys: any LiveCredentialKeys,
                                          authorizer: any LiveCredentialAuthorizer) async throws -> (String, WalletECPublicKey, String?) {
        func freshNonce() async throws -> String {
            let response = try await exchange(.pid, url: nonceEndpoint, body: Data(), requestType: nil)
            let nonce = try parseCredentialNonce(response.body)
            guard !signedNonce || fullyMatches(nonce, "[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+")
            else { throw LiveWalletError.unexpectedResponse }
            return nonce
        }
        var nonce = try await freshNonce()
        let holder = LiveHolderKey(alias: alias, publicKey: try keys.generate(alias: alias))
        for attempt in 0..<2 {
            let attestation = if attempt == 0 {
                try await authorizer.keyAttestation(holders: [holder], nonce: nonce)
            } else {
                try await authorizer.replacementKeyAttestation(holder: holder, nonce: nonce)
            }
            let proof = try LiveCredentialWire.proof(keys: keys, alias: holder.alias, publicKey: holder.publicKey,
                keyAttestation: attestation, audience: issuer, nonce: nonce, issuedAt: clock())
            let body = try CanonicalJSON.encode([
                "credential_configuration_id": configuration, "proofs": ["jwt": [proof]],
            ] as [String: Any])
            guard body.count <= 65_536 else { throw LiveWalletError.unexpectedResponse }
            let headers = try await credentialHeaders(authorizer, configurationID: LiveCredentialWire.pidConfiguration, url: destination)
            let response = try await exchange(.pid, url: destination, body: body, requestType: "application/json",
                limit: Self.maxBatchResponseBytes, headers: headers, statuses: [200, 400], credentialIssuance: true)
            let fields = try parseResponse(response.body)
            if response.status == 200 {
                return (try LiveCredentialWire.singlePIDCredential(fields), holder.publicKey, try response.issuanceTransactionID())
            }
            guard attempt == 0, response.body.count <= 4_096,
                  ["invalid_nonce", "INVALID_NONCE"].contains(fields["error"] as? String ?? "")
            else { throw LiveWalletError.unexpectedResponse }
            let replacement = try await freshNonce()
            guard replacement != nonce else { throw LiveWalletError.unexpectedResponse }
            nonce = replacement
        }
        throw LiveWalletError.unexpectedResponse
    }

    private func preparePIDActivation(_ pending: PendingPIDPair, mdocKey: WalletECPublicKey, sdJwtKey: WalletECPublicKey,
                                      keys: any LiveCredentialKeys, pool: PidBatchPool, vault: LiveCredentialVault) async throws -> PendingPIDPair {
        let challengeURL = try Self.appendPathSegment(pending.issuanceID, to: pending.endpoint)
        let response = try await exchange(.pid, url: challengeURL, body: nil, requestType: nil, statuses: [200, 400])
        let fields = try parseResponse(response.body)
        if response.status == 400, fields["error"] as? String == "EXPIRED" {
            try discardPendingPIDPair(pending, keys: keys, pool: pool, vault: vault)
        }
        guard response.status == 200 else { throw LiveWalletError.unexpectedResponse }
        let requestID = try CanonicalJSON.string(fields, "activation_request_id")
        let challenge = try CanonicalJSON.string(fields, "activation_challenge")
        _ = try LiveCredentialWire.canonicalBase64URL(challenge, bytes: 32)
        let expiry = try CanonicalJSON.string(fields, "expires_at")
        guard let expiresAt = LivePIDPairActivation.parseRFC3339(expiry),
              fields["ordered_pair_digest"] as? String == pending.orderedPairDigest else { throw WalletIssue.invalidSignature }
        guard clock() < expiresAt else {
            try discardPendingPIDPair(pending, keys: keys, pool: pool, vault: vault)
            throw WalletIssue.invalidSignature
        }
        let payload = try LivePIDPairActivation.activationPayloadBytes(runID: pending.runID, issuanceTransactionID: pending.issuanceID,
            activationRequestID: requestID, activationChallenge: challenge, orderedPairDigest: pending.orderedPairDigest,
            lineage: pending.lineage ?? .initial)
        let proofs = try [
            LivePIDPairActivation.signProof(keys: keys, alias: pending.mdoc.keyAlias, publicKey: mdocKey, payloadBytes: payload),
            LivePIDPairActivation.signProof(keys: keys, alias: pending.sdJwtAlias, publicKey: sdJwtKey, payloadBytes: payload),
        ]
        let idempotencyKey = WalletEncoding.base64URL(try WalletCrypto.sha256(payload))
        var prepared = pending
        prepared.requestID = requestID
        prepared.challenge = challenge
        prepared.proofDigests = try proofs.map { try WalletEncoding.sha256Hex(Data($0.utf8)) }
        prepared.challengeExpiresAt = expiresAt
        prepared.requestBody = try CanonicalJSON.encode([
            "idempotency_key": idempotencyKey, "issuance_transaction_id": pending.issuanceID, "proofs": proofs,
        ] as [String: Any])
        try vault.savePendingPIDPair(prepared)
        return prepared
    }

    private func completePIDActivation(_ pending: PendingPIDPair, runID: String, receiptKey: WalletECPublicKey,
                                       keys: any LiveCredentialKeys, pool: PidBatchPool, vault: LiveCredentialVault) async throws -> Int {
        guard pending.runID == runID else { throw LiveWalletError.authorizationRequired }
        if pool.hasActivatedPair(pending.issuanceID) {
            try pool.retryPendingKeyDeletions()
            try await retirePredecessorFamily(pending)
            try vault.savePendingPIDPair(nil)
            return 1
        }
        if pending.discarding == true {
            try discardPendingPIDPair(pending, keys: keys, pool: pool, vault: vault)
            throw LiveWalletError.unexpectedResponse
        }
        guard pending.endpoint == (try serviceURL(.pid, path: "/openid4vci/\(pending.runID)/pid-pair-activation")),
              let mdocKey = keys.publicKey(alias: pending.mdoc.keyAlias),
              let sdJwtKey = keys.publicKey(alias: pending.sdJwtAlias),
              try LivePIDPairActivation.orderedPairDigest(mdocBytes: pending.mdoc.encodedCredential, mdocKey: mdocKey,
                sdJwtBytes: Data(pending.sdJwt.utf8), sdJwtKey: sdJwtKey) == pending.orderedPairDigest
        else { throw WalletIssue.invalidSignature }
        let prepared: PendingPIDPair
        if pending.requestBody == nil {
            prepared = try await preparePIDActivation(pending, mdocKey: mdocKey, sdJwtKey: sdJwtKey, keys: keys, pool: pool, vault: vault)
        } else {
            prepared = pending
        }
        guard let requestID = prepared.requestID, let challenge = prepared.challenge,
              let proofDigests = prepared.proofDigests, let body = prepared.requestBody
        else { throw WalletIssue.invalidSignature }
        _ = try LiveCredentialWire.canonicalBase64URL(challenge, bytes: 32)
        // An idempotent replay can retrieve the receipt after the challenge expires.
        let response = try await exchange(.pid, url: pending.endpoint, body: body, requestType: "application/json",
            statuses: [200, 400, 404, 409])
        if response.status == 404 {
            try discardPendingPIDPair(pending, keys: keys, pool: pool, vault: vault)
            throw LiveWalletError.unexpectedResponse
        }
        let result = try parseResponse(response.body)
        if response.status == 409 {
            if result["error"] as? String == "CONFLICT" {
                try discardPendingPIDPair(pending, keys: keys, pool: pool, vault: vault)
            }
            throw LiveWalletError.unexpectedResponse
        }
        if response.status == 400 {
            let code = result["error"] as? String
            if ["EXPIRED", "CONFLICT", "WRONG_KEY", "WRONG_HEADER", "WRONG_BODY", "WRONG_RUN", "PARTIAL_ACTIVATION"].contains(code ?? "") {
                try discardPendingPIDPair(pending, keys: keys, pool: pool, vault: vault)
            }
            throw LiveWalletError.unexpectedResponse
        }
        let activatedAtText = try CanonicalJSON.string(result, "activatedAt")
        let expiresAtText = try CanonicalJSON.string(result, "expiresAt")
        guard let idempotent = result["idempotent"] as? NSNumber, CFGetTypeID(idempotent) == CFBooleanGetTypeID(),
              let activatedAt = LivePIDPairActivation.parseRFC3339(activatedAtText)
        else { throw LiveWalletError.unexpectedResponse }
        let receiptDigest = try LivePIDPairActivation.verifyReceipt(try CanonicalJSON.string(result, "receipt"),
            expectedRunID: pending.runID, expectedIssuanceID: pending.issuanceID, expectedRequestID: requestID,
            expectedChallenge: challenge, expectedOrderedPairDigest: pending.orderedPairDigest,
            expectedProofDigests: proofDigests, expectedActivatedAt: activatedAtText,
            expectedExpiresAt: expiresAtText, pinnedReceiptKey: receiptKey, now: clock(), lineage: pending.lineage ?? .initial)
        guard let pidSigningHistory else { throw LiveWalletError.trustRequired }
        try pidSigningHistory.requireAuthorized(runID: pending.runID, role: .receipt, spki: receiptKey.spkiDER, issuedAt: activatedAt)
        let pair = PIDPairBinding(issuanceID: pending.issuanceID, issuer: pending.issuer, activatedAt: activatedAt,
            receiptDigest: receiptDigest, orderedPairDigest: pending.orderedPairDigest, mdocID: pending.mdoc.instanceID,
            mdocAlias: pending.mdoc.keyAlias, mdocDigest: try WalletEncoding.sha256Hex(pending.mdoc.encodedCredential),
            sdJwt: pending.sdJwt, sdJwtAlias: pending.sdJwtAlias)
        let admitted = try pool.addBatch([pending.mdoc], verifiedPair: pair,
                                        supersedePID: pending.lineage?.kind == .ordinaryReissuance)
        try await retirePredecessorFamily(pending)
        try vault.savePendingPIDPair(nil)
        await autoBootstrapProofOfAgeAfterPIDActivation(issuanceID: pending.issuanceID)
        return admitted
    }

    public func refreshTrustedTime() async throws -> Date? {
        guard let client = trustedTimeClient else { return trustedTime?() }
        let base = trustedTimeOrigin.hasSuffix("/") ? String(trustedTimeOrigin.dropLast()) : trustedTimeOrigin
        let anchorLinks = try await fetchSignedChain(
            origin: base,
            prefix: "trusted-time",
            runID: client.runID,
            artifactID: "TRUSTED_TIME_SIGNED_ANCHOR",
            acceptedHead: client.acceptedHead
        )
        try client.captureChain(anchorLinks)
        let requestBody = try client.begin()
        guard let refreshURL = URL(string: "\(base)/trusted-time/\(client.runID)/refresh") else {
            throw LiveWalletError.trustRequired
        }
        var refreshRequest = URLRequest(url: refreshURL, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 15)
        refreshRequest.httpMethod = "POST"
        refreshRequest.httpBody = requestBody
        refreshRequest.setValue(WalletTrustedTime.refreshRequestMediaType, forHTTPHeaderField: "Content-Type")
        refreshRequest.setValue(WalletTrustedTime.refreshProofMediaType, forHTTPHeaderField: "Accept")
        refreshRequest.setValue("no-store", forHTTPHeaderField: "Cache-Control")
        let proofResponse = try await transport.exchange(refreshRequest, limit: 16_384)
        guard proofResponse.status == 200,
              proofResponse.mediaType == WalletTrustedTime.refreshProofMediaType,
              let proofText = String(data: proofResponse.body, encoding: .utf8) else {
            throw LiveWalletError.trustRequired
        }
        try client.accept(proofText)
        return client.now()
    }

    public func refreshRPRegistryProjection(
        policy: ProximityReaderAccessPolicy
    ) async throws -> ProximityReaderAccessPolicy {
        var acceptedNow = trustedTime?()
        if acceptedNow == nil {
            acceptedNow = try await refreshTrustedTime()
        }
        guard let now = acceptedNow else { throw LiveWalletError.trustRequired }
        let resolvedRunID = try resolveRPProjectionRunID(policy: policy)
        let prior = try policy.projectionCheckpointStore.load(runID: resolvedRunID)
        let base = trustedTimeOrigin.hasSuffix("/") ? String(trustedTimeOrigin.dropLast()) : trustedTimeOrigin
        let chain = try await fetchSignedChain(
            origin: base,
            prefix: "rp-registry",
            runID: resolvedRunID,
            artifactID: "PROJECTION_RP_REGISTRY",
            acceptedHead: prior.map { ($0.sequence, $0.envelopeSHA256) }
        )
        let verified = try MdocDeviceRequestVerifier.verifyRPProjectionChain(
            chain,
            policy: policy,
            now: now,
            commitCheckpoint: false
        )
        var crlDER = policy.accessCertificateCRLDER
        if let expectedCRLSHA256 = verified.expectedCRLSHA256,
           (crlDER.isEmpty || (try? WalletEncoding.sha256Hex(crlDER)) != expectedCRLSHA256),
           let dp = verified.crlDistributionPoint,
           let crlURL = URL(string: dp),
           let originURL = URL(string: base),
           crlURL.scheme?.lowercased() == originURL.scheme?.lowercased(),
           crlURL.host?.lowercased() == originURL.host?.lowercased(),
           crlURL.port == originURL.port,
           crlURL.query == nil, crlURL.fragment == nil {
            var crlReq = URLRequest(url: crlURL, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 15)
            crlReq.httpMethod = "GET"
            crlReq.setValue("application/pkix-crl", forHTTPHeaderField: "Accept")
            let crlResp = try await transport.exchange(crlReq, limit: 262_144)
            guard crlResp.status == 200,
                  !crlResp.body.isEmpty,
                  (try? WalletEncoding.sha256Hex(crlResp.body)) == expectedCRLSHA256 else {
                throw LiveWalletError.trustRequired
            }
            crlDER = crlResp.body
        }
        try PartitionedRPRegistryStateStore(storage: storage).save(
            PersistedRPRegistryState(
                rpRegistryProjectionJWS: verified.headJWS,
                accessCertificateCRLDER: crlDER,
                signersSPKIDER: policy.trustedProjectionSigners.map(\.spkiDER)
            )
        )
        if prior == nil || verified.checkpoint.sequence > (prior?.sequence ?? -1) {
            try policy.projectionCheckpointStore.save(verified.checkpoint)
        }
        return ProximityReaderAccessPolicy(
            accessCertificateCRLDER: crlDER,
            rpRegistryProjectionJWS: verified.headJWS,
            trustedProjectionSigners: policy.trustedProjectionSigners,
            runID: verified.runID,
            expectedGenesisDigest: policy.expectedGenesisDigest,
            rpRegistryProjectionChain: [],
            expectedRPID: policy.expectedRPID,
            expectedServiceID: policy.expectedServiceID,
            expectedServiceInstanceID: policy.expectedServiceInstanceID,
            expectedIntendedUse: policy.expectedIntendedUse,
            crlCheckpointStore: policy.crlCheckpointStore,
            projectionCheckpointStore: policy.projectionCheckpointStore
        )
    }

    private func resolveRPProjectionRunID(policy: ProximityReaderAccessPolicy) throws -> String {
        if let runID = policy.runID, !runID.isEmpty { return runID }
        if let clientRunID = trustedTimeClient?.runID, !clientRunID.isEmpty { return clientRunID }
        let parts = policy.rpRegistryProjectionJWS.trimmingCharacters(in: .whitespacesAndNewlines)
            .split(separator: ".", omittingEmptySubsequences: false)
        if parts.count == 3,
           let payloadBytes = try? WalletEncoding.decodeBase64URL(String(parts[1]), field: "RP projection payload"),
           let obj = try? LiveResponseJSON.object(payloadBytes),
           let runID = obj["run_id"] as? String, !runID.isEmpty {
            return runID
        }
        throw LiveWalletError.trustRequired
    }

    private func fetchSignedChain(
        origin: String,
        prefix: String,
        runID: String,
        artifactID: String,
        acceptedHead: (sequence: Int64, digest: String)?
    ) async throws -> [String] {
        _ = try LiveCredentialWire.canonicalBase64URL(runID, bytes: 16)
        guard let currentURL = URL(string: "\(origin)/\(prefix)/\(runID)/current.jws") else {
            throw LiveWalletError.trustRequired
        }
        var currentReq = URLRequest(url: currentURL, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 15)
        currentReq.httpMethod = "GET"
        currentReq.setValue(WalletTrustedTime.signedChainObjectMediaType, forHTTPHeaderField: "Accept")
        let currentResp = try await transport.exchange(currentReq, limit: 262_144)
        guard currentResp.status == 200,
              currentResp.mediaType == WalletTrustedTime.signedChainObjectMediaType,
              let currentRaw = String(data: currentResp.body, encoding: .utf8) else {
            throw LiveWalletError.trustRequired
        }
        let currentCompact = currentRaw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !currentCompact.isEmpty, !currentCompact.contains("\n"), !currentCompact.contains("\r") else {
            throw LiveWalletError.trustRequired
        }
        let currentParts = currentCompact.split(separator: ".", omittingEmptySubsequences: false)
        guard currentParts.count == 3,
              let currentPayloadBytes = try? WalletEncoding.decodeBase64URL(String(currentParts[1]), field: "chain head payload"),
              let currentPayload = try? LiveResponseJSON.object(currentPayloadBytes),
              currentPayload["profile_id"] as? String == WalletTrustedTime.profileID,
              currentPayload["run_id"] as? String == runID else {
            throw LiveWalletError.trustRequired
        }
        let targetSequence = try LiveCredentialWire.integer(currentPayload["sequence"])
        guard targetSequence >= 0 else { throw LiveWalletError.trustRequired }
        let targetDigest = try WalletEncoding.sha256Hex(Data(currentCompact.utf8))

        if let accepted = acceptedHead {
            if targetSequence < accepted.sequence { throw LiveWalletError.trustRequired }
            if targetSequence == accepted.sequence {
                guard targetDigest == accepted.digest else { throw LiveWalletError.trustRequired }
                return [currentCompact]
            }
        }

        let expectedPageFields: Set<String> = [
            "schema_version", "artifact_id", "profile_id", "run_id",
            "first_sequence", "last_sequence", "target_head_sequence",
            "target_head_digest", "has_more", "objects",
        ]
        var expectedFirst: Int64 = acceptedHead.map { $0.sequence + 1 } ?? 0
        var assembled: [String] = []
        var firstPage = true
        let maxPages = 32
        let maxObjects = 3_000
        for _ in 0..<maxPages {
            let pagePath: String
            if firstPage, let accepted = acceptedHead {
                pagePath = "/\(prefix)/\(runID)/successors-after/\(accepted.sequence)/through/\(targetSequence).json"
            } else {
                pagePath = "/\(prefix)/\(runID)/chain-page/\(expectedFirst)/through/\(targetSequence).json"
            }
            firstPage = false
            guard let pageURL = URL(string: origin + pagePath) else {
                throw LiveWalletError.trustRequired
            }
            var pageReq = URLRequest(url: pageURL, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 15)
            pageReq.httpMethod = "GET"
            pageReq.setValue(WalletTrustedTime.signedChainMediaType, forHTTPHeaderField: "Accept")
            let pageResp = try await transport.exchange(pageReq, limit: 33_554_432)
            guard pageResp.status == 200,
                  pageResp.mediaType == WalletTrustedTime.signedChainMediaType else {
                throw LiveWalletError.trustRequired
            }
            let page = try LiveResponseJSON.object(pageResp.body)
            guard Set(page.keys) == expectedPageFields,
                  try LiveCredentialWire.integer(page["schema_version"]) == 1,
                  page["artifact_id"] as? String == artifactID,
                  page["profile_id"] as? String == WalletTrustedTime.profileID,
                  page["run_id"] as? String == runID,
                  try LiveCredentialWire.integer(page["first_sequence"]) == expectedFirst,
                  try LiveCredentialWire.integer(page["target_head_sequence"]) == targetSequence,
                  page["target_head_digest"] as? String == targetDigest,
                  let objects = page["objects"] as? [String],
                  (1...120).contains(objects.count),
                  let hasMoreNum = page["has_more"] as? NSNumber,
                  CFGetTypeID(hasMoreNum) == CFBooleanGetTypeID() else {
                throw LiveWalletError.trustRequired
            }
            let lastSeq = try LiveCredentialWire.integer(page["last_sequence"])
            let hasMore = hasMoreNum.boolValue
            guard lastSeq == expectedFirst + Int64(objects.count) - 1,
                  lastSeq <= targetSequence,
                  hasMore == (lastSeq < targetSequence),
                  assembled.count + objects.count <= maxObjects else {
                throw LiveWalletError.trustRequired
            }
            for item in objects {
                let trimmed = item.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !trimmed.isEmpty, trimmed.utf8.count <= 262_144 else {
                    throw LiveWalletError.trustRequired
                }
                assembled.append(trimmed)
            }
            if !hasMore {
                guard lastSeq == targetSequence,
                      let lastObject = assembled.last,
                      lastObject == currentCompact,
                      (try? WalletEncoding.sha256Hex(Data(lastObject.utf8))) == targetDigest else {
                    throw LiveWalletError.trustRequired
                }
                return assembled
            }
            expectedFirst = lastSeq + 1
        }
        throw LiveWalletError.trustRequired
    }

    public func reconcilePoaRetirementBlockOnStartup() async {
        guard let pool = pidBatchPool,
              let pair = pool.latestActivatedPair,
              let authorizer = credentialAuthorizer as? LiveWalletCredentialAuthorizer,
              let grant = try? await authorizer.replenishmentGrant(issuanceID: pair.issuanceID) else { return }
        await enforcePoaRetirementBlockIfPending(authorization: authorizer, grant: grant, pool: pool, clock: clock)
    }

    public func nextScheduledPoaEpochSecond() async -> Int64? {
        guard let pool = pidBatchPool,
              let pair = pool.latestActivatedPair,
              let authorizer = credentialAuthorizer as? LiveWalletCredentialAuthorizer,
              let grant = try? await authorizer.replenishmentGrant(issuanceID: pair.issuanceID),
              let accepted = trustedTime?() else { return nil }
        return await nextPoaScheduledEpochSecond(
            authorization: authorizer,
            grant: grant,
            trustedNow: accepted,
            plannedTeardown: plannedTeardown
        )
    }

    @discardableResult
    public func runScheduledPoaSlotIfDue() async -> Bool {
        await reconcilePoaRetirementBlockOnStartup()
        guard !issuanceBusy else { return false }
        if trustedTime?() == nil {
            _ = try? await refreshTrustedTime()
        }
        guard let accepted = trustedTime?(),
              let dueSec = await nextScheduledPoaEpochSecond() else { return false }
        let nowSec = Int64(accepted.timeIntervalSince1970)
        guard nowSec >= dueSec else { return false }
        do {
            _ = try await issueAge()
            return true
        } catch {
            return false
        }
    }

    public func startPoaReplenishmentScheduler(pollIntervalSeconds: UInt64 = 15) {
        poaSchedulerTask?.cancel()
        let intervalNanos = max(1, pollIntervalSeconds) * 1_000_000_000
        poaSchedulerTask = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else { return }
                _ = await self.runScheduledPoaSlotIfDue()
                try? await Task.sleep(nanoseconds: intervalNanos)
            }
        }
    }

    public func stopPoaReplenishmentScheduler() {
        poaSchedulerTask?.cancel()
        poaSchedulerTask = nil
    }

    private func autoBootstrapProofOfAgeAfterPIDActivation(issuanceID: String) async {
        guard let authorizer = credentialAuthorizer as? LiveWalletCredentialAuthorizer else { return }
        guard let grant = try? await authorizer.replenishmentGrant(issuanceID: issuanceID) else { return }
        let scheduleClock: @Sendable () -> Date
        if trustedTime != nil || trustedTimeClient != nil {
            var accepted = trustedTime?()
            if accepted == nil {
                accepted = try? await refreshTrustedTime()
            }
            guard let verifiedNow = accepted else { return }
            let provider = trustedTime
            scheduleClock = { provider?() ?? verifiedNow }
        } else {
            scheduleClock = clock
        }
        _ = try? await armInitialPoaBootstrap(authorization: authorizer, grant: grant, clock: scheduleClock, armOfflineSlot: false)
        guard (proofOfAge != nil || poaTransport != nil), poaIssuerTrust != nil else { return }
        do {
            _ = try await issueAgeLocked()
        } catch {
            _ = try? await armInitialPoaBootstrap(authorization: authorizer, grant: grant, clock: scheduleClock, armOfflineSlot: true)
        }
    }

    private func retirePredecessorFamily(_ pending: PendingPIDPair) async throws {
        guard let lineage = pending.lineage, lineage.kind == .ordinaryReissuance else { return }
        guard lineage.predecessor != pending.issuanceID else { throw WalletIssue.invalidSignature }
        try await (credentialAuthorizer as? LiveWalletCredentialAuthorizer)?.retirePoaFamily(issuanceID: lineage.predecessor)
    }

    public func hasPendingPIDActivation() throws -> Bool {
        try LiveCredentialVault(storage: storage).load().pendingPIDPair != nil
    }

    private func discardPendingPIDPair(_ pending: PendingPIDPair, keys: any LiveCredentialKeys,
                                       pool: PidBatchPool?, vault: LiveCredentialVault) throws {
        if pool?.hasActivatedPair(pending.issuanceID) != true {
            if pending.discarding != true {
                var obsolete = pending
                obsolete.discarding = true
                obsolete.requestBody = nil
                try vault.savePendingPIDPair(obsolete)
            }
            try keys.delete(alias: pending.mdoc.keyAlias)
            try keys.delete(alias: pending.sdJwtAlias)
        }
        try vault.savePendingPIDPair(nil)
    }

    public func cancelPID() async {
        guard !issuanceBusy, let keys = credentialKeys else { return }
        let vault = LiveCredentialVault(storage: storage)
        guard let pending = try? vault.load().pendingPIDPair, pending.requestBody == nil else { return }
        try? discardPendingPIDPair(pending, keys: keys, pool: pidBatchPool, vault: vault)
    }

    private func issueExtended(_ kind: CredentialKind) async throws -> WalletDocument {
        guard let authorizer = credentialAuthorizer else { throw LiveWalletError.authorizationRequired }
        guard let keys = credentialKeys else { throw WalletIssue.liveUnavailable }
        guard !eaaIssuerTrustRoots.isEmpty else { throw LiveWalletError.trustRequired }
        guard !issuanceBusy else { throw WalletIssue.invalidTransition }
        issuanceBusy = true
        defer { issuanceBusy = false }

        let configurationID = kind == .mdl ? LiveCredentialWire.mdlConfiguration : LiveCredentialWire.ehicConfiguration
        await authorizer.bind(channel: self)
        try await authorizer.requireAuthorized(configurationID: configurationID)
        let runID = try await credentialRunID(authorizer)
        let metadata = try parseResponse(
            await request(.attestation, path: "/openid4vci/\(runID)/extended-credential-configurations"))
        let expectedAttestIssuer = domains.issuerIdentifier(LiveWalletService.attestation.rawValue)
        guard let issuer = metadata["credential_issuer"] as? String,
              Self.matchesDiscoveryIssuer(issuer, target: expectedAttestIssuer),
              (metadata["credential_configurations_supported"] as? [String: Any])?[configurationID] != nil
        else { throw LiveWalletError.unexpectedResponse }
        let endpointURL = try sameOriginEndpoint(
            metadata[kind == .mdl ? "mdl_credential_endpoint" : "ehic_credential_endpoint"],
            service: .attestation, allowQuery: true)
        guard let endpointComponents = URLComponents(url: endpointURL, resolvingAgainstBaseURL: false),
              !endpointComponents.percentEncodedPath.isEmpty
        else { throw LiveWalletError.unexpectedResponse }
        // The extended profile may advertise a different nonce endpoint from the issuer's default profile.
        let nonceMetadata: [String: Any]
        if metadata["nonce_endpoint"] != nil {
            nonceMetadata = metadata
        } else {
            nonceMetadata = try parseResponse(await request(.attestation, path: "/.well-known/openid-credential-issuer"))
        }
        guard let nonceIssuer = nonceMetadata["credential_issuer"] as? String,
              Self.matchesDiscoveryIssuer(nonceIssuer, target: expectedAttestIssuer)
        else { throw LiveWalletError.unexpectedResponse }
        let nonce = try await credentialNonce(nonceMetadata["nonce_endpoint"], service: .attestation)

        let alias = kind.rawValue + "." + (try walletReference())
        var stored = false
        defer { if !stored { try? keys.delete(alias: alias) } }
        let publicKey = try keys.generate(alias: alias)
        let keyAttestation = try await authorizer.keyAttestation(holders: [LiveHolderKey(alias: alias, publicKey: publicKey)], nonce: nonce)
        let now = clock()
        let proof = try LiveCredentialWire.proof(keys: keys, alias: alias, publicKey: publicKey,
                                                 keyAttestation: keyAttestation, audience: issuer, nonce: nonce,
                                                 issuedAt: now)
        var headers = try await credentialHeaders(authorizer, configurationID: configurationID, url: endpointURL)
        headers.merge(try await clientAttestationHeaders(
            authorizer, configurationID: configurationID, audience: issuer)) { $1 }
        let response = try await exchange(
            .attestation, url: endpointURL,
            body: CanonicalJSON.encode(["credential_configuration_id": configurationID,
                                        "proofs": ["jwt": [proof]]] as [String: Any]),
            requestType: "application/json",
            limit: Self.maxBatchResponseBytes, headers: headers, credentialIssuance: true)
        let body = try parseResponse(response.body)
        let id = kind.rawValue + "-" + alias
        let credential = kind == .mdl
            ? try LiveCredentialWire.mdl(body, id: id, issuer: issuer, keyAlias: alias, deviceKey: publicKey,
                                         roots: eaaIssuerTrustRoots, now: now)
            : try LiveCredentialWire.ehic(body, id: id, issuer: issuer, keyAlias: alias, deviceKey: publicKey,
                                          roots: eaaIssuerTrustRoots, now: now)
        try LiveCredentialVault(storage: storage).append(credential)
        stored = true
        return credential.document
    }

    /// Verified credentials held by this wallet: the PID pool (remaining single-use instances), the
    /// encrypted mDL / EHIC store, and installed memberships.
    func storedDocuments() -> [WalletDocument] {
        let contents = (try? LiveCredentialVault(storage: storage).load()) ?? LiveCredentialVault.Contents()
        var documents = contents.credentials.map(\.document)
        let now = clock()
        if let state = try? membershipState() {
            for (reference, receipt) in state.installed.sorted(by: { $0.key < $1.key }) {
                documents.append(WalletDocument(
                    id: reference,
                    kind: .membership,
                    issuer: receipt.issuer.rawValue,
                    issuedAt: receipt.issuedAt ?? now,
                    expires: receipt.expires ?? now,
                    formats: ["dc+sd-jwt"],
                    receipt: nil,
                    count: receipt.count,
                    remainingCount: receipt.count
                ))
            }
        }
        if let pool = pidBatchPool, let pair = pool.latestActivatedPair {
            let (remaining, latestExpiry) = pool.pidProjection(at: now)
            if let expires = latestExpiry {
                documents.insert(WalletDocument(
                    id: "pid-batch", kind: .pid, issuer: pair.issuer, issuedAt: pair.activatedAt,
                    expires: expires, formats: ["mso_mdoc", "dc+sd-jwt"],
                    receipt: pair.receiptDigest, count: remaining, remainingCount: remaining), at: 0)
            }
        }
        return documents
    }

    private func credentialRunID(_ authorizer: any LiveCredentialAuthorizer) async throws -> String {
        let runID = try await authorizer.runID()
        guard fullyMatches(runID, "[A-Za-z0-9_-]{1,64}") else { throw LiveWalletError.authorizationRequired }
        return runID
    }

    private func credentialHeaders(_ authorizer: any LiveCredentialAuthorizer, configurationID: String,
                                   service: LiveWalletService, path: String) async throws -> [String: String] {
        try await credentialHeaders(authorizer, configurationID: configurationID, url: try serviceURL(service, path: path))
    }

    private func credentialHeaders(_ authorizer: any LiveCredentialAuthorizer, configurationID: String,
                                   url: URL) async throws -> [String: String] {
        let htu = try Self.dpopHTU(for: url)
        let granted = try await authorizer.headers(configurationID: configurationID, destination: htu)
        return try Self.membershipHeaders(accessToken: granted.accessToken, dpop: granted.dpop, expectedHtu: htu)
    }

    private func clientAttestationHeaders(_ authorizer: any LiveCredentialAuthorizer, configurationID: String,
                                          audience: String) async throws -> [String: String] {
        let attestation = try await authorizer.clientAttestation(configurationID: configurationID)
        try WalletEncoding.requireVisibleASCII(attestation, bytes: 1...32_768, field: "wallet attestation")
        var headers = ["OAuth-Client-Attestation": attestation]
        if let pop = try await authorizer.clientAttestationPoP(configurationID: configurationID, audience: audience) {
            try WalletEncoding.requireVisibleASCII(pop, bytes: 1...32_768, field: "wallet attestation proof")
            headers["OAuth-Client-Attestation-PoP"] = pop
        }
        return headers
    }

    /// Starts the OpenID4VCI authorization for `kind` and returns the URL to open in the browser.
    public func beginCredentialAuthorization(_ kind: CredentialKind) async throws -> URL {
        let authorizer = try await boundAuthorizer()
        switch kind {
        case .pid: return try await authorizer.begin(configurationID: LiveCredentialWire.pidConfiguration)
        case .mdl: return try await authorizer.begin(configurationID: LiveCredentialWire.mdlConfiguration)
        case .ehic: return try await authorizer.begin(configurationID: LiveCredentialWire.ehicConfiguration)
        default: throw WalletIssue.liveUnavailable
        }
    }

    /// Completes the authorization redirect; returns the granted credential configuration.
    @discardableResult
    public func completeCredentialAuthorization(callback: URL) async throws -> String {
        try await boundAuthorizer().complete(callback: callback)
    }

    /// Redeems the scope returned by a validated browser callback.
    public func issueAuthorizedCredential(configurationID: String) async throws {
        switch configurationID {
        case LiveCredentialWire.pidConfiguration: _ = try await beginPID(.standard)
        case LiveCredentialWire.mdlConfiguration: _ = try await issueMDL()
        case LiveCredentialWire.ehicConfiguration: _ = try await issueEHIC()
        default: throw LiveWalletError.authorizationRequired
        }
    }

    private func boundAuthorizer() async throws -> LiveWalletCredentialAuthorizer {
        guard let authorizer = credentialAuthorizer as? LiveWalletCredentialAuthorizer
        else { throw LiveWalletError.authorizationRequired }
        await authorizer.bind(channel: self)
        return authorizer
    }

    private func credentialNonce(_ value: Any?, service: LiveWalletService) async throws -> String {
        let endpoint = try sameOriginEndpoint(value, service: service, allowQuery: true)
        guard let path = URLComponents(url: endpoint, resolvingAgainstBaseURL: false)?.percentEncodedPath, !path.isEmpty
        else { throw LiveWalletError.unexpectedResponse }
        let response = try await exchange(service, url: endpoint, body: Data(), requestType: nil)
        return try parseCredentialNonce(response.body)
    }

    private func parseCredentialNonce(_ body: Data) throws -> String {
        let nonce = try CanonicalJSON.string(parseResponse(body), "c_nonce")
        try WalletEncoding.requireVisibleASCII(nonce, bytes: 1...1_024, field: "c_nonce")
        return nonce
    }

    private func serviceURL(_ service: LiveWalletService, path: String, allowQuery: Bool = false) throws -> URL {
        let authority = service.authority(in: domains)
        guard path.isEmpty || path.hasPrefix("/"),
              let components = URLComponents(string: "https://\(authority)\(path)"),
              components.scheme == "https",
              components.host?.lowercased() == authority.lowercased(),
              components.port == nil, components.user == nil, components.password == nil,
              (allowQuery || components.percentEncodedQuery == nil), components.fragment == nil,
              !hasDotPathSegment(components)
        else { throw LiveWalletError.unexpectedResponse }
        let reconstructed = components.percentEncodedPath + (components.percentEncodedQuery.map { "?\($0)" } ?? "")
        guard reconstructed == path, let url = components.url else { throw LiveWalletError.unexpectedResponse }
        return url
    }

    /// OpenID4VCI §12.2.4: metadata `credential_issuer` must match the discovery target identifier
    /// verbatim (UTF-8 byte equality without host-case folding, port stripping, or path normalization).
    internal static func matchesDiscoveryIssuer(_ advertised: String, target: String) -> Bool {
        guard (1...2_048).contains(advertised.utf8.count),
              advertised.utf8.elementsEqual(target.utf8),
              let components = URLComponents(string: advertised),
              components.scheme == "https",
              let host = components.host, !host.isEmpty,
              components.user == nil, components.password == nil,
              components.percentEncodedQuery == nil, components.percentEncodedFragment == nil,
              !hasDotPathSegment(components)
        else { return false }
        return true
    }

    private func membershipEndpoint(_ value: Any?) throws -> URL {
        let url = try sameOriginEndpoint(value, service: .membership, allowQuery: true)
        guard let path = URLComponents(url: url, resolvingAgainstBaseURL: false)?.percentEncodedPath,
              path.hasPrefix("/"), path.count > 1
        else { throw LiveWalletError.unexpectedResponse }
        return url
    }

    /// RFC 9449 §4.2: DPoP `htu` omits query and fragment parts while keeping the canonical HTTPS origin and path.
    internal static func dpopHTU(for url: URL) throws -> String {
        guard var components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              components.scheme?.lowercased() == "https",
              let host = components.host, !host.isEmpty,
              components.user == nil, components.password == nil,
              components.fragment == nil
        else { throw LiveWalletError.unexpectedResponse }
        components.scheme = "https"
        components.host = host.lowercased()
        if components.port == 443 { components.port = nil }
        components.percentEncodedQuery = nil
        components.percentEncodedFragment = nil
        guard let htu = components.string else { throw LiveWalletError.unexpectedResponse }
        return htu
    }

    /// An issuer-advertised endpoint must be on the admitted HTTPS origin.
    private func sameOriginEndpoint(_ value: Any?, service: LiveWalletService, allowQuery: Bool = false) throws -> URL {
        guard let text = value as? String, (1...2_048).contains(text.utf8.count),
              let components = URLComponents(string: text), components.scheme?.lowercased() == "https",
              components.host?.lowercased() == service.authority(in: domains).lowercased(),
              (components.port ?? 443) == 443, components.user == nil,
              components.password == nil, (allowQuery || components.percentEncodedQuery == nil), components.fragment == nil,
              !hasDotPathSegment(components)
        else { throw LiveWalletError.unexpectedResponse }
        var canonical = components
        canonical.scheme = "https"
        canonical.host = service.authority(in: domains)
        canonical.port = nil
        guard let url = canonical.url else { throw LiveWalletError.unexpectedResponse }
        return url
    }

    private static func appendPathSegment(_ segment: String, to base: URL) throws -> URL {
        guard var components = URLComponents(url: base, resolvingAgainstBaseURL: false)
        else { throw LiveWalletError.unexpectedResponse }
        let trimmed = components.percentEncodedPath.hasSuffix("/")
            ? String(components.percentEncodedPath.dropLast())
            : components.percentEncodedPath
        components.percentEncodedPath = trimmed + "/" + segment
        guard let url = components.url else { throw LiveWalletError.unexpectedResponse }
        return url
    }
}

/// Returns `true` if any path segment is an RFC 3986 dot-segment (`.` or `..`), checking both
/// raw segments (after case-insensitive `%2e` decoding and full percent-decoding) and decoded segments.
internal func hasDotPathSegment(_ components: URLComponents) -> Bool {
    let rawSegments = components.percentEncodedPath.split(separator: "/", omittingEmptySubsequences: false)
    for raw in rawSegments {
        let segment = String(raw)
        if segment == "." || segment == ".." { return true }
        let dotsDecoded = segment
            .replacingOccurrences(of: "%2e", with: ".")
            .replacingOccurrences(of: "%2E", with: ".")
        if dotsDecoded == "." || dotsDecoded == ".." { return true }
        guard let decoded = segment.removingPercentEncoding else { return true }
        if decoded == "." || decoded == ".." { return true }
    }
    let decodedSegments = components.path.split(separator: "/", omittingEmptySubsequences: false)
    for segment in decodedSegments {
        if segment == "." || segment == ".." { return true }
    }
    return false
}

extension LiveWalletHTTPGateway: LiveCredentialAuthorizationChannel {
    public func authorizationServerGet(path: String) async throws -> Data { try await request(.pid, path: path) }

    public func authorizationServerPost(path: String, form: Data, headers: [String: String]) async throws -> Data {
        try await authorizationServerForm(path: path, form: form, headers: headers).body
    }

    public func authorizationServerForm(path: String, form: Data, headers: [String: String]) async throws -> WalletHTTPResponse {
        let url = try serviceURL(.pid, path: path, allowQuery: true)
        return try await exchange(.pid, url: url, body: form, requestType: "application/x-www-form-urlencoded",
                                  headers: headers, statuses: [200, 201])
    }

    func membershipAuthorizationGet(path: String) async throws -> Data {
        try await request(.membershipAuthorization, path: path)
    }

    func membershipAuthorizationForm(path: String, form: Data, headers: [String: String]) async throws -> WalletHTTPResponse {
        let url = try serviceURL(.membershipAuthorization, path: path, allowQuery: true)
        return try await exchange(.membershipAuthorization, url: url, body: form, requestType: "application/x-www-form-urlencoded",
                                  headers: headers, statuses: [200, 201])
    }

    private func prepareProofOfAgeAttestBody(run: String, nonce: String, processID: String, holders: [LiveHolderKey]) async throws -> Data {
        guard let unit = try activationState().unit, holders.count == 30,
              let poaHardwareAttester, poaHardwareAttester.isSupported else { throw LiveWalletError.insufficientKeyAssurance }
        let epoch = sessionRevision
        let session = try await sessionForUnit(unit, epoch: epoch)
        let sessionHash = WalletEncoding.base64URL(try WalletCrypto.sha256(Data(session.sessionToken.utf8)))
        let context = LiveHolderAttestationContext(unitHandle: unit.unitHandle, processID: processID, sessionHash: sessionHash)
        let evidence = try await poaHardwareAttester.attest(holders: holders, runID: run, nonce: nonce, context: context)
        guard evidence.count == holders.count else { throw LiveWalletError.insufficientKeyAssurance }
        try requireSessionRevision(epoch)
        return try CanonicalJSON.encode([
            "c_nonce": nonce, "credential_format": "PROOF_OF_AGE", "issuance_process_id": processID,
            "ordered_target_public_keys": holders.map { LiveCredentialWire.jwk($0.publicKey) },
            "profile_id": "onboarding-synthetic-v1", "target_issuer": domains.issuerIdentifier("attest"),
            "device_evidence": "", "device_evidence_signature": "",
            "hardware_attestation": ["type": "apple_app_attest", "attestations": evidence.map {
                ["key_id": $0.keyID, "attestation_object": $0.attestationObject.base64EncodedString()]
            }],
        ] as [String: Any])
    }

    private func sendProofOfAgeAttest(
        transport: any WalletHTTPTransport,
        authorizer: LiveWalletCredentialAuthorizer,
        run: String,
        processID: String,
        paddedBody: Data
    ) async throws -> (LiveClientAttestation, String) {
        guard let unit = try activationState().unit, let sessionKeys else { throw LiveWalletError.insufficientKeyAssurance }
        let epoch = sessionRevision
        let handle = try sessionKeys.openUnitKey(id: unit.keyReference, expectedDigest: unit.keyDigest)
        let publicKey = try WalletECDSA.publicKey(fromSPKI: sessionKeys.publicKey(for: handle))
        let key = LiveUnitPopKey(unitHandle: unit.unitHandle, keyID: unit.keyReference, publicKey: publicKey)
        let session = try await sessionForUnit(unit, epoch: epoch)
        let sessionHash = WalletEncoding.base64URL(try WalletCrypto.sha256(Data(session.sessionToken.utf8)))
        let destination = try serviceURL(.walletProvider, path: "/proof-of-age/v1/\(run)/wallet-attestations")
        let innerBody = try BGOWPadV1.decode(envelope: paddedBody, exactSize: 65_536)
        let now = Int(clock().timeIntervalSince1970)
        let input = try LiveWalletCredentialAuthorizer.signingInput(header: ["alg": "ES256", "typ": "bgow-wallet-unit-authorization+jwt"],
            claims: ["ath": sessionHash, "body_sha256": WalletEncoding.sha256Hex(innerBody), "htm": "POST",
                     "htu": destination.absoluteString, "iat": now, "exp": now + 60, "jti": LiveWalletCredentialAuthorizer.random(16)])
        let signature = try await signUnitPop(key: key, payload: Data(input.utf8))
        let authorization = try LiveWalletCredentialAuthorizer.compactProof(input, signature: signature, publicKey: publicKey)
        let result = try await coverPadded(
            transport, destination: destination, padded: paddedBody, responseSize: 65_536,
            requestType: "application/vnd.bg-open-wallet.wallet-attestation-request.v1+json",
            responseType: "application/vnd.bg-open-wallet.wallet-attestation-response.v1+json",
            headers: ["Wallet-Unit-Authorization": authorization]
        )
        try requireSessionRevision(epoch)
        guard Set(result.keys) == ["issuance_process_id", "wia_compact_jwt", "ka_compact_jwt"],
              result["issuance_process_id"] as? String == processID,
              let wia = result["wia_compact_jwt"] as? String, let ka = result["ka_compact_jwt"] as? String
        else { throw LiveWalletError.unexpectedResponse }
        return (try await authorizer.admitClientAttestation(key: key, compact: wia), ka)
    }

    public func walletInstanceAttestation() async throws -> (key: LiveUnitPopKey, response: Data) {
        guard let unit = try activationState().unit, let sessionKeys, sessionKeys.lane == .physicalSecureEnclave
        else { throw LiveWalletError.authorizationRequired }
        let epoch = sessionRevision
        let handle = try sessionKeys.openUnitKey(id: unit.keyReference, expectedDigest: unit.keyDigest)
        let publicKey = try WalletECDSA.publicKey(fromSPKI: sessionKeys.publicKey(for: handle))
        let session = try await sessionForUnit(unit, epoch: epoch)
        let response = try await exchange(.walletProvider, path: LiveWalletCredentialAuthorizer.instanceAttestationPath,
                                          body: CanonicalJSON.encode(["jwk": LiveCredentialWire.jwk(publicKey)]),
                                          headers: ["Authorization": "Bearer " + session.sessionToken]).body
        try requireSessionRevision(epoch)
        return (LiveUnitPopKey(unitHandle: unit.unitHandle, keyID: unit.keyReference, publicKey: publicKey), response)
    }

    public func signUnitPop(key: LiveUnitPopKey, payload: Data) async throws -> Data {
        guard let unit = try activationState().unit, unit.unitHandle == key.unitHandle, unit.keyReference == key.keyID,
              let sessionKeys, sessionKeys.lane == .physicalSecureEnclave
        else { throw LiveWalletError.authorizationRequired }
        let epoch = sessionRevision
        let signing = Task.detached(priority: .userInitiated) {
            let handle = try sessionKeys.openUnitKey(id: unit.keyReference, expectedDigest: unit.keyDigest)
            return try ECDSASignatureCodec.derToRawLowS(sessionKeys.signFresh(payload, with: handle))
        }
        let signature = try await withTaskCancellationHandler {
            try await signing.value
        } onCancel: {
            signing.cancel()
        }
        try requireSessionRevision(epoch)
        return signature
    }

    public func holderKeyAttestation(request: @Sendable (LiveHolderAttestationContext) async throws -> Data) async throws -> Data {
        guard let unit = try activationState().unit else { throw LiveWalletError.authorizationRequired }
        let epoch = sessionRevision
        let session = try await sessionForUnit(unit, epoch: epoch)
        let sessionHash = WalletEncoding.base64URL(try WalletCrypto.sha256(Data(session.sessionToken.utf8)))
        let context = LiveHolderAttestationContext(unitHandle: unit.unitHandle, processID: session.sessionHandle, sessionHash: sessionHash)
        let body = try await request(context)
        try requireSessionRevision(epoch)
        let response = try await exchange(.walletProvider, path: LiveWalletCredentialAuthorizer.keyAttestationPath, body: body,
                                          headers: ["Authorization": "Bearer " + session.sessionToken]).body
        try requireSessionRevision(epoch)
        return response
    }
}
