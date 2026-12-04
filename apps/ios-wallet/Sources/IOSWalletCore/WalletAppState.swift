import Foundation
import Observation

public enum WalletMode: String, CaseIterable, Sendable { case demo, live }
public enum WalletTab: String, CaseIterable, Hashable, Sendable { case home, documents, history, settings }
public enum WalletRightsFocus: String, Hashable, Sendable {
    case overview, replacement, recovery, rightsAndSupport
}
public enum WalletRoute: Hashable, Sendable {
    case activation, issuance, document(String), disclosure, signing, activity(String), historyExport
    case rights(WalletRightsFocus)
    case fullHub, feature(FullFeature)
}

public enum WalletActivationStep: String, Sendable { case device, recovery, ready, active, cancelled, failed, reenrollmentRequired }
public enum CredentialKind: String, Codable, CaseIterable, Sendable { case pid, mdl, ehic, age, membership }
public enum PIDScenario: String, CaseIterable, Sendable { case standard, invalidNonce, deniedAuthorization, expiredAttestation }

public struct WalletDocument: Identifiable, Equatable, Codable, Sendable {
    public let id: String
    public let kind: CredentialKind
    public let issuer: String
    public let issuedAt: Date
    public let expires: Date
    public let formats: [String]
    public let receipt: String?
    public let count: Int
    public let remainingCount: Int?

    public init(id: String, kind: CredentialKind, issuer: String, issuedAt: Date, expires: Date,
                formats: [String], receipt: String?, count: Int, remainingCount: Int? = nil) {
        self.id = id
        self.kind = kind
        self.issuer = issuer
        self.issuedAt = issuedAt
        self.expires = expires
        self.formats = formats
        self.receipt = receipt
        self.count = count
        self.remainingCount = remainingCount
    }

    public func isValid(at now: Date) -> Bool { issuedAt <= now && now < expires }

    public var issuerLocalizationKey: String? {
        if kind == .membership, let issuer = FullIssuer(rawValue: issuer), issuer != .crossBorder {
            return issuer.localizationKey
        }
        switch issuer {
        case "pid.bg-open-wallet.test": return "issuer.host.pid"
        case "mdl.bg-open-wallet.test": return "issuer.host.mdl"
        case "ehic.bg-open-wallet.test": return "issuer.host.ehic"
        default: return nil
        }
    }
}

public enum ActivityKind: String, Codable, Sendable {
    case activation, issuance, deletion, disclosure, signing, rights, recovery, support, report
    case peer, predicate, payment, secondDevice, migrationExport, migrationImport
}

public struct WalletActivity: Identifiable, Equatable, Codable, Sendable {
    public let id: String
    public let date: Date
    public let kind: ActivityKind
    public let disposition: MigrationDisposition
    public let reason: String?
}

public struct WalletQuarantine: Equatable, Codable, Sendable {
    public let digest: String
    public let size: Int

    public init(digest: String, size: Int) {
        self.digest = digest
        self.size = size
    }
}

public struct WalletSnapshot: Equatable, Sendable {
    public let activation: WalletActivationStep
    public let documents: [WalletDocument]
    public let history: [WalletActivity]
    public let units: [WalletUnitSummary]
    public let quarantine: WalletQuarantine?
    public let documentClaims: [String: [String: DisclosureValue]]

    public init(activation: WalletActivationStep, documents: [WalletDocument], history: [WalletActivity],
                units: [WalletUnitSummary], quarantine: WalletQuarantine?,
                documentClaims: [String: [String: DisclosureValue]] = [:]) {
        self.activation = activation
        self.documents = documents
        self.history = history
        self.units = units
        self.quarantine = quarantine
        self.documentClaims = documentClaims
    }

    public static let empty = WalletSnapshot(activation: .device, documents: [], history: [], units: [], quarantine: nil)
    public var isActive: Bool { activation == .active }
}

public struct WalletSigningReview: Equatable, Sendable {
    public let id: String
    public let pdf: Data
    public let digest: String
    public var profile: String { SyntheticDeviceSigningClient.profileID }
}

public struct WalletSigningResult: Sendable {
    public let pdf: Data
    public let digest: String
    public let validation: TypedValidationResult
    public let assurance: AssuranceClaim
}

public enum WalletHandoff: String, CaseIterable, Sendable { case recovery, support, controller, dpa, blockedRequest }

public struct WalletHandoffResult: Sendable {
    public let reference: String
    public let authority: String
    public let transport: HandoffTransportState
    public let disposition: RightsRequestDisposition?
}

public struct WalletDeviceEvidence: Encodable, Sendable {
    public let publicKey: WalletECPublicKey
    public let signature: Data
    public let keyReference: String
    public let keyLane: KeyLane
    public let appIntegrity: AppIntegritySignal?

    public init(publicKey: WalletECPublicKey, signature: Data, keyReference: String,
                keyLane: KeyLane = .syntheticOpaque, appIntegrity: AppIntegritySignal? = nil) {
        self.publicKey = publicKey
        self.signature = signature
        self.keyReference = keyReference
        self.keyLane = keyLane
        self.appIntegrity = appIntegrity
    }

    private enum CodingKeys: String, CodingKey {
        case publicKeySPKIBase64, signatureBase64, keyReference, keyLane, assuranceClaim
        case appIntegrity = "app_integrity"
    }

    public func encode(to encoder: any Encoder) throws {
        var fields = encoder.container(keyedBy: CodingKeys.self)
        try fields.encode(publicKey.spkiDER.base64EncodedString(), forKey: .publicKeySPKIBase64)
        try fields.encode(signature.base64EncodedString(), forKey: .signatureBase64)
        try fields.encode(keyReference, forKey: .keyReference)
        try fields.encode(keyLane.rawValue, forKey: .keyLane)
        try fields.encode(AssuranceClaim.none.rawValue, forKey: .assuranceClaim)
        try fields.encodeIfPresent(appIntegrity, forKey: .appIntegrity)
    }

    func requireAppIntegrity(challenge: String, operation: AppAttestRequest.Operation) throws {
        let reported: String?
        let requestData: Data
        switch operation {
        case .enrollment:
            reported = appIntegrity?.attestation?.clientDataHashBase64
            requestData = try AppAttestRequest.enrollmentRequestData(
                challenge: challenge, unitHandle: keyReference, unitPublicKeySpkiDer: publicKey.spkiDER
            )
        case .assertion:
            reported = appIntegrity?.assertion?.clientDataHashBase64
            requestData = Self.message(challenge: challenge, keyReference: keyReference)
        }
        let expected = try AppAttestRequest.clientDataHash(operation: operation, challenge: challenge,
                                                           unitHandle: keyReference, requestData: requestData)
        guard keyLane == .physicalSecureEnclave, reported == expected.base64EncodedString()
        else { throw WalletIssue.reauthentication }
    }

    func verify(challenge: String) throws -> String {
        guard fullyMatches(keyReference, "[A-Za-z0-9_-]{1,128}"),
              WalletECDSA.verifyDER(signature, data: Self.message(challenge: challenge, keyReference: keyReference), publicKey: publicKey)
        else { throw WalletIssue.reauthentication }
        return try WalletEncoding.sha256Hex(publicKey.spkiDER)
    }

    public static func message(challenge: String, keyReference: String) -> Data {
        Data(("bgow-user-authorization-v1\n" + keyReference + "\n" + challenge).utf8)
    }
}

public struct WalletAppState {
    public var tab: WalletTab = .home
    public var routes: [WalletTab: [WalletRoute]] = [:]
    public var locale: WalletLocale
    public var mode: WalletMode
    public internal(set) var snapshot: WalletSnapshot = .empty
    public internal(set) var disclosure: WalletConsent?
    public internal(set) var selection = DisclosureSelection(required: [])
    public internal(set) var issueCode: String?
    public internal(set) var membershipProgress: MembershipProgress?
    public internal(set) var runningOperations: Set<WalletOperation> = []
    public func isRunning(_ operation: WalletOperation = .general) -> Bool { runningOperations.contains(operation) }

    #if PRODUCTION_BUILD
    public static let defaultMode: WalletMode = .live
    #else
    public static let defaultMode: WalletMode = .demo
    #endif

    public init(locale: WalletLocale = .en, mode: WalletMode = WalletAppState.defaultMode) {
        self.locale = locale
        #if PRODUCTION_BUILD
        self.mode = .live
        #else
        self.mode = mode
        #endif
    }
}

enum WalletOperationLocale {
    @TaskLocal static var current: WalletLocale = .en
}

public enum WalletOperation: Hashable, Sendable { case general, refresh, disclosure, issuance, signing, membership }

@MainActor @Observable
public final class WalletViewModel {
    public static let backgroundGraceInterval: TimeInterval = 120
    public var state: WalletAppState
    @ObservationIgnored public let pidBatchPool: PidBatchPool
    @ObservationIgnored private let demo: any WalletFlowGateway
    @ObservationIgnored private let live: any WalletFlowGateway
    @ObservationIgnored private let clock: @Sendable () -> Date
    @ObservationIgnored private let trustedTime: (@Sendable () -> Date?)?
    @ObservationIgnored private var revision = 0
    @ObservationIgnored private var operations: [WalletOperation: (id: UUID, cancel: () -> Void)] = [:]
    @ObservationIgnored private var backgroundedAt: Date?
    @ObservationIgnored private var backgroundClearTask: Task<Void, Never>?

    /// DER trust anchors for proximity ReaderAuth. Empty means "not configured": every incoming
    /// request is refused with `READER_TRUST_UNCONFIGURED`.
    @ObservationIgnored public let readerTrustRoots: [Data]

    /// Whether the synthetic demo gateway may ever be selected. The app target injects `false` for
    /// Xcode Release builds inject `false` at runtime because the package does not inherit the
    /// app target's compilation conditions. Standalone package builds can define
    /// `PRODUCTION_BUILD` directly to enforce the same restriction at compile time.
    @ObservationIgnored public let allowsDemoMode: Bool

    /// DER issuer (IACA) roots from the signed trust list; issued PID batches must chain to one.
    @ObservationIgnored public let issuerTrustRoots: [Data]
    /// Active proximity reader access-certificate CRL & signed RP registration policy; nil fails closed.
    @ObservationIgnored public var readerAccessPolicy: ProximityReaderAccessPolicy?
    @ObservationIgnored private let pidDeviceKey: @Sendable (String) -> WalletECPublicKey?

    public init(demo: any WalletFlowGateway, live: any WalletFlowGateway, locale: WalletLocale = .en,
                clock: @escaping @Sendable () -> Date = Date.init,
                trustedTime: (@Sendable () -> Date?)? = nil,
                pidBatchPool: PidBatchPool = PidBatchPool(),
                readerTrustRoots: [Data] = [],
                readerAccessPolicy: ProximityReaderAccessPolicy? = nil,
                issuerTrustRoots: [Data] = [],
                pidDeviceKey: @escaping @Sendable (String) -> WalletECPublicKey? = { _ in nil },
                allowsDemoMode: Bool = WalletAppState.defaultMode == .demo) {
        #if PRODUCTION_BUILD
        self.allowsDemoMode = false
        self.demo = live
        self.state = WalletAppState(locale: locale, mode: .live)
        #else
        self.allowsDemoMode = allowsDemoMode
        self.demo = allowsDemoMode ? demo : live
        self.state = WalletAppState(locale: locale, mode: allowsDemoMode ? WalletAppState.defaultMode : .live)
        #endif
        self.live = live
        self.clock = clock
        self.trustedTime = trustedTime
        self.pidBatchPool = pidBatchPool
        self.readerTrustRoots = readerTrustRoots.filter { !$0.isEmpty }
        self.readerAccessPolicy = readerAccessPolicy
        self.issuerTrustRoots = issuerTrustRoots.filter { !$0.isEmpty }
        self.pidDeviceKey = pidDeviceKey
    }

    public func issuerAuthority(_ issuer: FullIssuer) -> String? {
        #if !PRODUCTION_BUILD
        if allowsDemoMode && state.mode == .demo { return issuer.authority(in: .synthetic) }
        #endif
        return (live as? LiveWalletHTTPGateway).map { issuer.authority(in: $0.domains) }
    }

    /// Manual user-triggered PoA replenishment is restricted to synthetic demo mode; live mode
    /// follows the trusted-time daily/bootstrap schedule exclusively.
    public var canTriggerManualPoaReplenishment: Bool {
        #if PRODUCTION_BUILD
        return false
        #else
        return allowsDemoMode && state.mode == .demo
        #endif
    }

    /// Builds a live non-nil proximity reader access policy from persisted refreshed state (when
    /// present) or bundled configuration and durable rollback checkpoint stores; fails closed when
    /// unprovisioned or malformed.
    public static func makeLiveReaderAccessPolicy(
        storage: any DemoWalletStorage,
        runID: String? = nil,
        crlBase64: String? = nil,
        rpRegistryProjectionJWS: String? = nil,
        projectionSignersSPKIBase64: String? = nil,
        expectedGenesisDigest: String? = nil
    ) -> ProximityReaderAccessPolicy {
        let crlStore = PartitionedReaderAccessCRLCheckpointStore(storage: storage)
        let projStore = PartitionedRPProjectionCheckpointStore(storage: storage)
        let stateStore = PartitionedRPRegistryStateStore(storage: storage)
        if let persisted = try? stateStore.load(),
           !persisted.rpRegistryProjectionJWS.isEmpty,
           !persisted.accessCertificateCRLDER.isEmpty {
            let persistedSigners = persisted.signersSPKIDER.compactMap { try? WalletECDSA.publicKey(fromSPKI: $0) }
            if !persistedSigners.isEmpty, persistedSigners.count == persisted.signersSPKIDER.count {
                return ProximityReaderAccessPolicy(
                    accessCertificateCRLDER: persisted.accessCertificateCRLDER,
                    rpRegistryProjectionJWS: persisted.rpRegistryProjectionJWS,
                    trustedProjectionSigners: persistedSigners,
                    runID: runID,
                    expectedGenesisDigest: expectedGenesisDigest,
                    crlCheckpointStore: crlStore,
                    projectionCheckpointStore: projStore
                )
            }
        }
        guard let crlText = crlBase64, !crlText.isEmpty,
              let crlDER = Data(base64Encoded: crlText), crlDER.base64EncodedString() == crlText,
              let projection = rpRegistryProjectionJWS, !projection.isEmpty,
              let signersText = projectionSignersSPKIBase64, !signersText.isEmpty else {
            return .unprovisioned(runID: runID, crlCheckpointStore: crlStore, projectionCheckpointStore: projStore)
        }
        let entries = signersText.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        let signers = entries.compactMap { entry -> WalletECPublicKey? in
            guard let der = Data(base64Encoded: entry), der.base64EncodedString() == entry else { return nil }
            return try? WalletECDSA.publicKey(fromSPKI: der)
        }
        guard !signers.isEmpty, signers.count == entries.count else {
            return .unprovisioned(runID: runID, crlCheckpointStore: crlStore, projectionCheckpointStore: projStore)
        }
        return ProximityReaderAccessPolicy(
            accessCertificateCRLDER: crlDER,
            rpRegistryProjectionJWS: projection,
            trustedProjectionSigners: signers,
            runID: runID,
            expectedGenesisDigest: expectedGenesisDigest,
            crlCheckpointStore: crlStore,
            projectionCheckpointStore: projStore
        )
    }

    /// Refreshes the live RP registry projection chain (and updated access-certificate CRL when
    /// rotated) from the trust origin so proximity ReaderAuth stays valid beyond the initial 24h
    /// packaged projection window. Fails closed on error, leaving the prior policy intact.
    @discardableResult
    public func refreshReaderAccessPolicy() async -> Bool {
        guard state.mode == .live,
              let liveGateway = live as? LiveWalletHTTPGateway,
              let currentPolicy = readerAccessPolicy,
              !currentPolicy.trustedProjectionSigners.isEmpty else {
            return false
        }
        guard let updated = try? await liveGateway.refreshRPRegistryProjection(policy: currentPolicy) else {
            return false
        }
        readerAccessPolicy = updated
        return true
    }

    public func withSingleUsePidForPresentation<T>(
        docType: String? = nil, at now: Date? = nil, _ body: (SingleUsePidInstance) throws -> T
    ) throws -> T? {
        let verifiedNow = try now ?? requireProximityTrustedTime()
        let matching = docType.map(Self.credentialMatching(docType:))
        if docType == MdocIssuerSignedVerifier.ageDocType, let matching {
            return try pidBatchPool.withAgePresentation(at: verifiedNow, matching: matching, body)
        }
        guard (try pidBatchPool.peekNextAvailable(at: verifiedNow, matching: matching) { _ in () }) != nil else { return nil }
        return try pidBatchPool.withNextForPresentation(now: verifiedNow, matching: matching, body)
    }

    /// Selects pool instances whose issuer-signed MSO docType equals the requested docType, so a
    /// PID request is answered from a PID instance and an av.1 request from an av.1 instance.
    static func credentialMatching(docType: String) -> (Data) -> Bool {
        { (try? MdocDeviceResponseBuilder.issuerSignedDocType($0)) == docType }
    }

    /// Admits a newly issued single-use PID batch into the presentation pool after verifying every
    /// instance against `issuerTrustRoots` and its Secure Enclave device key.
    @discardableResult
    public func storeIssuedPidBatch(_ instances: [SingleUsePidInstance]) throws -> Int {
        try PidBatchIssuance.admit(
            instances, into: pidBatchPool, trustedIssuerRoots: issuerTrustRoots, deviceKeyFor: pidDeviceKey, now: clock())
    }

    /// Fails closed unless the request is the exact age profile and the next valid single-use PID
    /// can satisfy it (MSO docType and every requested element) — checked BEFORE any consent.
    public func requireProximityRequestSatisfiable(_ request: ParsedMdocDeviceRequest, at now: Date? = nil) throws {
        try MdocDeviceRequestVerifier.requireAgeProfile(request)
        let matching = Self.credentialMatching(docType: request.docType)
        let checkNow = try now ?? requireProximityTrustedTime()
        let checked: Void? = try pidBatchPool.peekNextAvailable(at: checkNow, matching: matching) { next in
            try MdocDeviceResponseBuilder.requireSatisfiable(request, issuerSigned: next.encodedCredential)
        }
        guard checked != nil else {
            throw MdocRequestRefused(.credentialUnavailable, "No single-use PID is available")
        }
    }

    /// Opens an incoming `SessionEstablishment` with mandatory ReaderAuth against
    /// `readerTrustRoots`, then checks the request against the PID pool. On ANY refusal the
    /// session keys are wiped, ISO/IEC 18013-5 termination (`status = 20`) is sent, and a typed
    /// `MdocRequestRefused` is thrown so the UI can show the reason without a consent screen.
    private func requireProximityTrustedTime() throws -> Date {
        guard let accepted = trustedTime?() else {
            throw MdocRequestRefused(.readerTrustUnconfigured, "Accepted trusted time is unavailable")
        }
        return accepted
    }

    public func openIncomingBlePresentation(
        _ engagement: WalletOwnedMdocEngagement,
        sessionEstablishment: Data,
        handoverCBOR: Data? = nil,
        sendMessage: (Data) -> Void
    ) throws -> IncomingMdocSessionRequest {
        var pending: IncomingMdocSessionRequest?
        do {
            let verifiedNow = try requireProximityTrustedTime()
            let opened = try engagement.openIncomingSessionEstablishment(
                sessionEstablishment, handoverCBOR: handoverCBOR,
                trustedReaderRoots: readerTrustRoots,
                readerAccessPolicy: readerAccessPolicy,
                now: verifiedNow)
            pending = opened
            try requireProximityRequestSatisfiable(opened.parsedRequest, at: verifiedNow)
            return opened
        } catch {
            pending?.close()
            var termination = EstablishedMdocSession.encodeSessionTermination()
            defer { termination.resetBytes(in: termination.indices) }
            sendMessage(termination)
            throw (error as? MdocRequestRefused) ?? MdocRequestRefused(.malformed, "Incoming request was refused")
        }
    }

    /// Approves a pending incoming ISO/IEC 18013-5 BLE presentation using a single-use PID and
    /// real ES256 `DeviceAuthentication` signing. Fails closed by transmitting ISO 18013-5
    /// session termination (`status = 20`) and rethrowing if signing fails; never transmits
    /// `issuerSigned` with an empty `deviceAuth: {}`.
    ///
    /// Allow is refused (`SCREEN_LOCK_REQUIRED`) unless the device has a passcode / biometric
    /// owner authentication, refused (`READER_TRUST_UNCONFIGURED`) if accepted trusted time has
    /// expired during consent, and refused (`CREDENTIAL_UNAVAILABLE`) when the pool is empty or
    /// cannot satisfy the request; a response without documents is never sent.
    public func approveIncomingBlePresentation(
        _ pending: IncomingMdocSessionRequest,
        deviceSecured: Bool,
        signDeviceAuth: (_ keyAlias: String, _ sigStructure: Data) throws -> Data,
        sendMessage: (Data) -> Void
    ) throws {
        do {
            guard deviceSecured else {
                throw MdocRequestRefused(.screenLockRequired, "A device passcode is required to share nearby")
            }
            let verifiedNow = try requireProximityTrustedTime()
            try requireProximityRequestSatisfiable(pending.parsedRequest, at: verifiedNow)
            guard var encryptedSessionData: Data = try withSingleUsePidForPresentation(
                docType: pending.parsedRequest.docType, at: verifiedNow, { pid in
                var response = try pending.buildSignedDeviceResponse(issuerSigned: pid.encodedCredential) { sigStructure in
                    try signDeviceAuth(pid.keyAlias, sigStructure)
                }
                defer { response.resetBytes(in: response.indices) }
                return try pending.encryptResponse(response)
            }) else {
                throw MdocRequestRefused(.credentialUnavailable, "No single-use credential is available")
            }
            defer { encryptedSessionData.resetBytes(in: encryptedSessionData.indices) }
            sendMessage(encryptedSessionData)
        } catch {
            var termination = EstablishedMdocSession.encodeSessionTermination()
            defer { termination.resetBytes(in: termination.indices) }
            sendMessage(termination)
            throw error
        }
    }

    public func refresh() async {
        await perform(.refresh) { _ in true }
    }

    public func open(_ route: WalletRoute) {
        state.issueCode = nil
        state.routes[state.tab, default: []].append(route)
    }

    public func popToRoot(_ tab: WalletTab? = nil) {
        state.routes[tab ?? state.tab] = []
    }

    public func selectTab(_ tab: WalletTab) {
        state.tab = tab
        state.issueCode = nil
    }

    public func changeMode(_ mode: WalletMode) async {
        #if PRODUCTION_BUILD
        guard mode == .live else { return }
        #endif
        guard mode == .live || allowsDemoMode else { return }
        guard state.mode != mode else { return }
        let previous = gateway
        revision += 1
        state.mode = mode
        state.routes = [:]
        state.snapshot = .empty
        state.membershipProgress = nil
        cancelAll()
        clearConsent()
        await previous.clearSession()
        await refresh()
        await refreshReaderAccessPolicy()
    }

    public func beginDisclosure(_ scenario: DisclosureScenario) async {
        guard !state.isRunning(.disclosure) else { return }
        clearConsent()
        let epoch = revision
        if let request = await perform(.disclosure, { try await $0.requestDisclosure(scenario) }), epoch == revision {
            state.disclosure = request
            state.selection = DisclosureSelection(required: Set(request.claims.keys))
        }
    }

    public func setClaim(_ claim: String, enabled: Bool) {
        state.selection.set(claim, selected: enabled)
    }

    public func decideDisclosure(allow: Bool) async -> Bool {
        guard let request = state.disclosure, !allow || state.selection.allows else { return false }
        let wasRunning = state.isRunning(.disclosure)
        if wasRunning, !allow {
            await cancelDisclosure()
            return false
        }
        guard !wasRunning else { return false }
        let chosen = allow ? state.selection.selected : []
        let result = await perform(.disclosure) {
            try await $0.decideDisclosure(id: request.id, selected: chosen, allow: allow)
        }
        if state.disclosure?.id == request.id { clearConsent(keepIssue: true) }
        return result == true
    }

    public func cancelDisclosure() async {
        cancel(.disclosure)
        clearConsent(keepIssue: true)
        await gateway.cancelDisclosure()
    }

    public func cancelIssuance() async {
        cancel(.issuance)
        await gateway.cancelPID()
    }

    public func cancelSigning() async {
        cancel(.signing)
        await gateway.cancelSigning()
    }

    public func cancelPayment(reviewID: String) async {
        cancel(.general)
        try? await gateway.cancelPayment(reviewID: reviewID)
        await refresh()
    }

    public func discardActivation(challenge: String) async {
        await gateway.discardActivation(challenge: challenge)
        await refresh()
    }

    public func cancelSecondDevice(challenge: String) async {
        await gateway.cancelSecondDevice(challenge: challenge)
    }

    public func restoreMembership() async {
        await perform(.membership) { _ in true }
    }

    public func startMembership(issuer: FullIssuer, mode: MembershipMode) async {
        let epoch = revision
        if let progress = await perform(.membership, { try await $0.startMembership(issuer: issuer, mode: mode) }),
           epoch == revision {
            state.membershipProgress = progress
        }
    }

    public func finishMembership(reference: String? = nil) async {
        guard let progress = state.membershipProgress, progress.pending,
              reference == nil || reference == progress.reference else { return }
        let epoch = revision
        if let result = await perform(.membership, { try await $0.finishMembership(reference: progress.reference) }),
           epoch == revision {
            state.membershipProgress = result
        }
    }

    public func clearCompletedMembership() {
        if state.membershipProgress?.pending == false { state.membershipProgress = nil }
    }

    public func confirmPaymentWithDevice(
        review: PaymentReview,
        authKind: PaymentDeviceAuthKind,
        authorization: WalletDeviceEvidence,
        unsignedConfirmed: Bool = false
    ) async -> PaymentAuthorization? {
        await perform {
            try await $0.confirmPaymentWithDevice(
                review: review,
                authKind: authKind,
                authorization: authorization,
                unsignedConfirmed: unsignedConfirmed
            )
        }
    }

    public func noteEnteredBackground(graceInterval: TimeInterval = WalletViewModel.backgroundGraceInterval) {
        if backgroundedAt == nil { backgroundedAt = clock() }
        backgroundClearTask?.cancel()
        backgroundClearTask = Task { [weak self] in
            if graceInterval > 0 {
                try? await Task.sleep(nanoseconds: UInt64(graceInterval * 1_000_000_000))
            }
            guard !Task.isCancelled, let self, self.backgroundedAt != nil else { return }
            self.backgroundedAt = nil
            self.backgroundClearTask = nil
            await self.clearSession()
        }
    }

    public func handleReturnedToActive(graceInterval: TimeInterval = WalletViewModel.backgroundGraceInterval) async {
        backgroundClearTask?.cancel()
        backgroundClearTask = nil
        if let started = backgroundedAt {
            backgroundedAt = nil
            let elapsed = clock().timeIntervalSince(started)
            if elapsed >= graceInterval || elapsed < 0 {
                await clearSession()
            }
        }
        await refresh()
        await refreshReaderAccessPolicy()
    }

    public func clearSession() async {
        backgroundClearTask?.cancel()
        backgroundClearTask = nil
        backgroundedAt = nil
        revision += 1
        cancelAll()
        state.routes.removeAll()
        clearConsent()
        await gateway.clearSession()
    }

    public func clearIssue() { state.issueCode = nil }
    public func reportIssue(_ error: any Error) { state.issueCode = WalletIssuePresentation.code(for: error) }

    @discardableResult
    public func perform<T: Sendable>(_ kind: WalletOperation = .general,
                                     _ operation: @escaping @MainActor (any WalletFlowGateway) async throws -> T) async -> T? {
        guard operations[kind] == nil else { return nil }
        let epoch = revision
        let active = gateway
        let id = UUID()
        let locale = state.locale
        let task = Task {
            try Task.checkCancellation()
            return try await WalletOperationLocale.$current.withValue(locale) {
                try await operation(active)
            }
        }
        operations[kind] = (id, { task.cancel() })
        state.runningOperations.insert(kind)
        if kind != .refresh { state.issueCode = nil }
        defer {
            if operations[kind]?.id == id {
                operations[kind] = nil
                state.runningOperations.remove(kind)
            }
        }

        let result = await withTaskCancellationHandler { await task.result } onCancel: { task.cancel() }
        let projection = await active.snapshot()
        let pending = kind == .membership ? await active.pendingMembership() : nil
        guard revision == epoch, operations[kind]?.id == id, !Task.isCancelled else { return nil }
        state.snapshot = projection
        if kind == .membership, pending != nil || state.membershipProgress?.pending == true {
            state.membershipProgress = pending
        }
        switch result {
        case let .success(value): return value
        case let .failure(error):
            if !(error is CancellationError) { reportIssue(error) }
            return nil
        }
    }

    private func cancel(_ kind: WalletOperation) {
        operations.removeValue(forKey: kind)?.cancel()
        state.runningOperations.remove(kind)
    }

    private func cancelAll() {
        for operation in operations.values { operation.cancel() }
        operations.removeAll()
        state.runningOperations.removeAll()
    }

    #if PRODUCTION_BUILD
    private var gateway: any WalletFlowGateway { live }
    #else
    private var gateway: any WalletFlowGateway { allowsDemoMode && state.mode == .demo ? demo : live }
    #endif

    private func clearConsent(keepIssue: Bool = false) {
        state.disclosure = nil
        state.selection = DisclosureSelection(required: [])
        if !keepIssue { state.issueCode = nil }
    }

}
