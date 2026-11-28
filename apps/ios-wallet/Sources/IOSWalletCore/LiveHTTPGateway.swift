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
    func authorizePayment(review: PaymentReview, possession: WalletDeviceEvidence, pin: Data,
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
    func authorizePayment(review: PaymentReview, possession: WalletDeviceEvidence, pin: Data,
                          unsignedConfirmed: Bool) async throws -> PaymentAuthorization { throw WalletIssue.liveUnavailable }
    func acceptPayment(_ response: PaymentAuthorization, status: PaymentStatus) async throws -> PaymentOutcome { throw WalletIssue.liveUnavailable }
    func cancelPayment(reviewID: String) async throws { throw WalletIssue.liveUnavailable }
    func beginSecondDevice() async throws -> SecondDeviceEnrollment { throw WalletIssue.liveUnavailable }
    func enrollSecondDevice(challenge: String, evidence: WalletDeviceEvidence, confirmedRecovery: Bool) async throws { throw WalletIssue.liveUnavailable }
    func cancelSecondDevice(challenge: String) async {}
    func exportMigration(choices: [String: MigrationChoice], passphrase: Data,
                         authorization: WalletDeviceEvidence) async throws -> MigrationExport { throw WalletIssue.liveUnavailable }
    func importMigration(compact: Data, lock: MigrationOwnerLock, passphrase: Data) async throws -> MigrationImportResult { throw WalletIssue.liveUnavailable }
}

public enum LiveWalletService: String, CaseIterable, Sendable {
    case catalogue = "catalogue.bg-open-wallet.test"
    case membership = "membership.issuer.bg-open-wallet.test"
    case pid = "pid.bg-open-wallet.test"
    case verifier = "egov-login.rp.bg-open-wallet.test"
    case walletProvider = "wallet-provider.bg-open-wallet.test"
}

public protocol WalletHTTPTransport: Sendable {
    func exchange(_ request: URLRequest, limit: Int) async throws -> WalletHTTPResponse
}

public struct WalletHTTPResponse: Sendable {
    public let status: Int
    public let contentType: String?
    public let body: Data

    public init(status: Int, contentType: String?, body: Data) {
        self.status = status
        self.contentType = contentType
        self.body = body
    }
}

public enum LiveWalletError: String, Error, Sendable, CaseIterable {
    case trustRequired = "LIVE_TRUST_REQUIRED"
    case authorizationRequired = "LIVE_AUTHORIZATION_REQUIRED"
    case unexpectedResponse = "LIVE_UNEXPECTED_RESPONSE"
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
    func authorize(offer: Data, nonce: String, mode: MembershipMode) async throws -> LiveMembershipProofs
    /// Resolve the durable authorization reference to the original access token and a fresh DPoP proof.
    func authorizeDeferred(reference: String, authorizationReference: String) async throws -> (accessToken: String, dpop: String)
    func credentialSigningKey(issuer: FullIssuer, keyID: String) async throws -> WalletECPublicKey
    /// Read the durable receipt written atomically with the installed credentials.
    func hasInstalled(transactionID: String) async throws -> Bool
    /// Atomically commit the credentials and transaction receipt. Repeating a committed transaction succeeds.
    func install(transactionID: String, credentials: [String], catalogue: AdmittedCatalogueSnapshot) async throws
}

public protocol LivePresentationAuthorizer: Sendable {
    func requestReference() async throws -> String
    func admit(reference: String, requestObject: Data) async throws -> WalletConsent
    /// Recheck the admitted credential's validity before using the immutable consent projection.
    func encrypt(id: String, claims: Set<String>) async throws -> Data
    func cancel(id: String) async
}

/// Live transport is injected so the app can enforce its anchors-only URLSession policy.
public actor LiveSyntheticHTTPGateway: WalletFlowGateway {
    private let transport: any WalletHTTPTransport
    private let catalogue: CatalogueAdmission?
    private let authorizer: (any LivePresentationAuthorizer)?
    private let membership: (any LiveMembershipAuthorizer)?
    private let storage: any DemoWalletStorage
    private let clock: @Sendable () -> Date
    private let enrollmentKeys: EnrollmentKeyStaging?

    private struct Bootstrap: Decodable {
        let attemptId: String
        let bindingSecret: String
        let deviceChallenge: String
        let unitHandle: String
        let accountHandle: String
        let webauthnChallenge: String
        let expiresAt: Date
    }

    private struct ActivationReply: Decodable {
        let state: String
        let unitHandle: String
        let accountHandle: String
        let sessionToken: String?
        let sessionHandle: String?
        let sessionExpiresAt: Date?
    }

    private struct AssertionChallenge: Decodable {
        let challengeId: String
        let challenge: String
        let expiresAt: Date
    }

    private struct AssertionReply: Decodable {
        let assuranceClaim: String
        let platformVerdict: String
        let signalRole: String
        let signCount: Int
    }

    private var bootstrap: Bootstrap?
    private var activationEvidence: (proof: WalletDeviceEvidence, attestation: AppAttestAttestation, digest: String)?
    private var registration: (clientDataJSON: Data, attestationObject: Data)?
    private var liveActivation: (reply: ActivationReply, unit: WalletUnitSummary)?
    private var activationStep: WalletActivationStep = .device
    private var activationRevision = 0
    private var activationBusy = false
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
        }

        var pending: PendingMembership?
        var installed: [String: Receipt] = [:]
    }

    private var storedMembership: MembershipState?
    private var membershipStageNeedsSave = false
    private var membershipBusy = false
    private var active: (reference: String, consent: WalletConsent)?
    private var revision = 0
    private var disclosureRevision = 0

    public init(transport: any WalletHTTPTransport, catalogue: CatalogueAdmission? = nil,
                authorizer: (any LivePresentationAuthorizer)? = nil, membership: (any LiveMembershipAuthorizer)? = nil,
                storage: any DemoWalletStorage = EphemeralDemoWalletStorage(),
                enrollmentKeys: EnrollmentKeyStaging? = nil,
                clock: @escaping @Sendable () -> Date = Date.init) {
        self.transport = transport
        self.catalogue = catalogue
        self.authorizer = authorizer
        self.membership = membership
        self.storage = storage
        self.enrollmentKeys = enrollmentKeys
        self.clock = clock
    }

    public func clearSession() async {
        revision += 1
        try? resetActivation(to: .device)
        liveActivation = nil
        await cancelDisclosure()
    }

    public func snapshot() async -> WalletSnapshot {
        WalletSnapshot(activation: activationStep, documents: [], history: [],
                       units: liveActivation.map { [$0.unit] } ?? [], quarantine: nil)
    }

    public func beginActivation() async throws -> String {
        guard !activationBusy, liveActivation == nil else { throw WalletIssue.invalidTransition }
        try resetActivation(to: .device)
        activationBusy = true
        defer { activationBusy = false }
        let epoch = activationRevision
        let response = try await request(.walletProvider, path: "/v1/bootstrap", body: Data("{}".utf8))
        try Task.checkCancellation()
        guard activationRevision == epoch else { throw WalletIssue.requestExpired }
        let next = try Self.decodeProviderReply(Bootstrap.self, response)
        guard clock() < next.expiresAt,
              fullyMatches(next.unitHandle, "[A-Za-z0-9_-]{1,128}"),
              [next.attemptId, next.bindingSecret, next.deviceChallenge, next.accountHandle, next.webauthnChallenge]
                .allSatisfy({ !$0.isEmpty })
        else { throw LiveWalletError.unexpectedResponse }
        try enrollmentKeys?.stage(next.unitHandle)
        bootstrap = next
        return next.deviceChallenge
    }

    public func activationKeyReference(challenge: String) async throws -> String {
        try currentBootstrap(deviceChallenge: challenge).unitHandle
    }

    public func activationWebAuthnChallenge(deviceChallenge: String) throws -> String {
        try currentBootstrap(deviceChallenge: deviceChallenge).webauthnChallenge
    }

    private func currentBootstrap(deviceChallenge: String) throws -> Bootstrap {
        guard let bootstrap, bootstrap.deviceChallenge == deviceChallenge, clock() < bootstrap.expiresAt
        else { throw WalletIssue.requestExpired }
        return bootstrap
    }

    public func submitDeviceEvidence(_ evidence: WalletDeviceEvidence) async throws {
        guard activationStep == .device, let bootstrap, clock() < bootstrap.expiresAt
        else { throw WalletIssue.requestExpired }
        guard evidence.keyLane == .physicalSecureEnclave, evidence.keyReference == bootstrap.unitHandle,
              let attestation = evidence.appIntegrity?.attestation
        else { throw WalletIssue.reauthentication }
        let digest = try evidence.verify(challenge: bootstrap.deviceChallenge)
        try evidence.requireAppIntegrity(challenge: bootstrap.deviceChallenge, operation: .enrollment)
        activationEvidence = (evidence, attestation, digest)
        activationStep = .ready
    }

    public func submitWebAuthnRegistration(challenge: String, clientDataJSON: Data, attestationObject: Data) throws {
        guard !activationBusy, let bootstrap, bootstrap.webauthnChallenge == challenge, clock() < bootstrap.expiresAt
        else { throw WalletIssue.requestExpired }
        guard !clientDataJSON.isEmpty, !attestationObject.isEmpty else { throw WalletIssue.invalidTransition }
        registration = (clientDataJSON, attestationObject)
    }

    public func finishActivation(failBootstrap: Bool) async throws {
        guard !activationBusy, liveActivation == nil else { throw WalletIssue.invalidTransition }
        if failBootstrap {
            try resetActivation(to: .failed)
            throw WalletIssue.bootstrapFailed
        }
        activationBusy = true
        defer { activationBusy = false }
        let epoch = activationRevision
        do {
            guard let bootstrap, let evidence = activationEvidence else { throw WalletIssue.invalidTransition }
            guard clock() < bootstrap.expiresAt else { throw WalletIssue.requestExpired }
            var fields: [String: Any] = [
                "attempt_id": bootstrap.attemptId,
                "binding_secret": bootstrap.bindingSecret,
                "physical_device_evidence": [
                    "platform": "IOS_APP_ATTEST",
                    "assurance_claim": "NONE",
                    "unit_handle": bootstrap.unitHandle,
                    "key_id": evidence.proof.keyReference,
                    "public_key_spki_der": evidence.proof.publicKey.spkiDER.base64EncodedString(),
                    "proof_signature": evidence.proof.signature.base64EncodedString(),
                    "user_control": true,
                    "app_integrity": [
                        "assurance_claim": "NONE",
                        "key_id": evidence.attestation.keyId,
                        "attestation_object": evidence.attestation.attestationObjectBase64,
                    ],
                ],
            ]
            if let registration {
                fields["client_data_json"] = WalletEncoding.base64URL(registration.clientDataJSON)
                fields["attestation_object"] = WalletEncoding.base64URL(registration.attestationObject)
            }
            let response = try await request(.walletProvider, path: "/v1/bootstrap/activate", body: CanonicalJSON.encode(fields))
            try Task.checkCancellation()
            guard activationRevision == epoch else { throw WalletIssue.requestExpired }
            let reply = try Self.decodeProviderReply(ActivationReply.self, response)
            guard ["OPERATIONAL", "VALID"].contains(reply.state),
                  reply.unitHandle == bootstrap.unitHandle, reply.accountHandle == bootstrap.accountHandle
            else { throw LiveWalletError.unexpectedResponse }
            if let token = reply.sessionToken {
                try WalletEncoding.requireVisibleASCII(token, bytes: 1...16_384, field: "session token")
            }
            let unit = WalletUnitSummary(id: reply.unitHandle, keyDigest: evidence.digest, keyReference: reply.unitHandle)
            try? resetActivation(to: .active, committed: true)
            liveActivation = (reply, unit)
        } catch {
            if activationRevision == epoch { try? resetActivation(to: .failed) }
            throw error
        }
    }

    public func cancelActivation() async throws {
        guard liveActivation == nil else { throw WalletIssue.invalidTransition }
        try resetActivation(to: .cancelled)
    }

    public func discardActivation(challenge: String) async {
        guard bootstrap?.deviceChallenge == challenge else { return }
        try? resetActivation(to: .cancelled)
    }

    private func resetActivation(to step: WalletActivationStep, committed: Bool = false) throws {
        let unit = bootstrap?.unitHandle
        activationRevision += 1
        bootstrap = nil
        activationEvidence = nil
        registration = nil
        activationStep = step
        if let unit { try enrollmentKeys?.resolve(unit, committed: committed) }
    }

    public func submitAppAttestAssertion(using enrollment: AppAttestEnrollment, requestData: Data = Data()) async throws {
        guard !assertionBusy else { throw WalletIssue.invalidTransition }
        guard let reply = liveActivation?.reply, let token = reply.sessionToken,
              reply.sessionExpiresAt.map({ clock() < $0 }) != false
        else { throw LiveWalletError.authorizationRequired }
        assertionBusy = true
        defer { assertionBusy = false }
        let epoch = activationRevision
        let headers = ["Authorization": "Bearer " + token]
        let route = "/v1/device-evidence/apple-assertion"
        let response = try await exchange(.walletProvider, path: route + "/challenge", body: Data("{}".utf8), headers: headers)
        let challenge = try Self.decodeProviderReply(AssertionChallenge.self, response.body)
        try requireAssertionSession(epoch, reply: reply, challenge: challenge)
        let signal = try await enrollment.assertion(challenge: challenge.challenge, unitHandle: reply.unitHandle,
                                                     requestData: requestData)
        try requireAssertionSession(epoch, reply: reply, challenge: challenge)
        guard let assertion = signal.assertion else { throw AppAttestError.invalidEvidence }
        let body = try CanonicalJSON.encode([
            "challenge_id": challenge.challengeId,
            "key_id": assertion.keyId,
            "assertion_object": assertion.assertionObjectBase64,
            "request_sha256": WalletEncoding.sha256Hex(requestData),
        ])
        let result = try await exchange(.walletProvider, path: route, body: body, headers: headers)
        try requireAssertionSession(epoch, reply: reply, challenge: challenge)
        let verdict = try Self.decodeProviderReply(AssertionReply.self, result.body)
        guard verdict.assuranceClaim == "NONE", verdict.platformVerdict == "UNVERIFIED",
              verdict.signalRole == "APP_INTEGRITY_RISK_SIGNAL", verdict.signCount >= 1
        else { throw LiveWalletError.unexpectedResponse }
    }

    private func requireAssertionSession(_ epoch: Int, reply: ActivationReply, challenge: AssertionChallenge) throws {
        try Task.checkCancellation()
        guard activationRevision == epoch, clock() < challenge.expiresAt,
              reply.sessionExpiresAt.map({ clock() < $0 }) != false, !challenge.challengeId.isEmpty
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
        do { return try decoder.decode(type, from: body) }
        catch { throw LiveWalletError.unexpectedResponse }
    }

    public func cancelDisclosure() async {
        disclosureRevision += 1
        let id = active?.consent.id
        active = nil
        if let id { await authorizer?.cancel(id: id) }
    }

    public func issuers() async throws -> [FullIssuer] {
        let admitted = try await refreshCatalogue()
        return FullIssuer.admitted(by: admitted).filter { $0 != .membershipB }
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
        _ = try retireExpiredMembership()
        guard try membershipState().pending == nil else { throw WalletIssue.invalidTransition }

        let epoch = revision
        let snapshot = try await refreshCatalogue()
        guard issuer == .membershipA, snapshot.membershipIssuer == "https://" + issuer.authority,
              snapshot.membershipModes.contains(mode.rawValue) else { throw WalletIssue.invalidIssuanceMode }
        var offer = try await request(.membership, path: "/credential-offer", body: CanonicalJSON.encode(["mode": mode.rawValue]))
        defer { offer.eraseWalletBytes() }
        let nonce = try parseResponse(await request(.membership, path: "/nonce", body: Data()))
        let proofs = try await membership.authorize(offer: offer, nonce: CanonicalJSON.string(nonce, "c_nonce"), mode: mode)
        try requireMembershipSession(epoch)
        guard (1...2).contains(proofs.credentialProofs.count), clock() < proofs.accessTokenExpiresAt,
              proofs.accessTokenExpiresAt.timeIntervalSinceReferenceDate.isFinite
        else { throw LiveWalletError.authorizationRequired }
        if mode == .deferred {
            guard let authorization = proofs.deferredAuthorizationReference,
                  fullyMatches(authorization, "[A-Za-z0-9_-]{1,128}") else { throw LiveWalletError.authorizationRequired }
        }
        var headers = try Self.membershipHeaders(accessToken: proofs.accessToken, dpop: proofs.dpop)
        try WalletEncoding.requireVisibleASCII(proofs.attestation, bytes: 1...32_768, field: "wallet attestation")
        headers["OAuth-Client-Attestation"] = proofs.attestation
        let response = try await exchange(.membership, path: "/credential",
            body: CanonicalJSON.encode(["credential_configuration_id": "synthetic-generic-attestation-v1",
                                        "proofs": ["jwt": proofs.credentialProofs]]),
            headers: headers, statuses: [200, 202])
        let fields = try parseResponse(response.body)
        if response.status == 202 {
            let reference = try CanonicalJSON.string(fields, "transaction_id")
            guard mode == .deferred, let authorization = proofs.deferredAuthorizationReference,
                  fullyMatches(reference, "[A-Za-z0-9_-]{1,128}"), try membershipState().installed[reference] == nil
            else { throw LiveWalletError.unexpectedResponse }
            let now = clock()
            guard now < proofs.accessTokenExpiresAt else { throw WalletIssue.requestExpired }
            let interval = try Self.pollInterval(fields)
            let poll = MembershipPoll(authorizationReference: authorization, expiresAt: proofs.accessTokenExpiresAt,
                                      interval: interval, nextPollAt: min(now.addingTimeInterval(TimeInterval(interval)),
                                                                          proofs.accessTokenExpiresAt))
            let pending = PendingMembership(reference: reference, issuer: issuer, mode: mode, phase: .awaiting(poll))
            try setPendingMembership(pending)
            try requireMembershipSession(epoch)
            return pending.progress
        }
        let credentials = try parseCredentials(fields)
        let pending = PendingMembership(reference: try walletReference(), issuer: issuer, mode: mode, phase: .received(credentials))
        try stageReceivedMembership(pending)
        return try await installMembership(pending, credentials: credentials, admission: snapshot, authorizer: membership, epoch: epoch)
    }

    public func pendingMembership() async -> MembershipProgress? {
        if !membershipBusy { _ = try? retireExpiredMembership() }
        guard let pending = try? membershipState().pending,
              pending.poll.map({ clock() < $0.expiresAt }) != false else { return nil }
        return pending.progress
    }

    public func finishMembership(reference: String) async throws -> MembershipProgress {
        guard let membership else { throw LiveWalletError.authorizationRequired }
        guard !membershipBusy else { throw WalletIssue.invalidTransition }
        membershipBusy = true
        defer { membershipBusy = false }

        _ = try retireExpiredMembership()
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
                if try retireExpiredMembership() { throw WalletIssue.requestExpired }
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
        if clock() < poll.nextPollAt { return pending.progress }

        _ = try await refreshCatalogue()
        guard let catalogue else { throw LiveWalletError.trustRequired }
        let snapshot = try await catalogue.current()
        try requireMembershipSession(epoch)
        let keyID = try requireDeferredMembership(pending, in: snapshot)
        guard clock() < poll.expiresAt else { throw WalletIssue.requestExpired }
        let reference = pending.reference
        let approved = try await authorizer.authorizeDeferred(reference: reference,
                                                               authorizationReference: poll.authorizationReference)
        let current = try await catalogue.current()
        try requireMembershipSession(epoch)
        guard try requireDeferredMembership(pending, in: current) == keyID else { throw LiveWalletError.trustRequired }
        let now = clock()
        guard now < poll.expiresAt else { throw WalletIssue.requestExpired }
        let headers = try Self.membershipHeaders(accessToken: approved.accessToken, dpop: approved.dpop)
        var nextPoll = poll
        nextPoll.nextPollAt = min(now.addingTimeInterval(TimeInterval(poll.interval)), poll.expiresAt)
        var next = pending
        next.phase = .awaiting(nextPoll)
        try setPendingMembership(next)
        let response = try await exchange(.membership, path: "/deferred_credential",
                                          body: CanonicalJSON.encode(["transaction_id": reference]),
                                          headers: headers, statuses: [200, 202, 400, 401])
        let fields = try parseResponse(response.body)
        if response.status == 200 {
            let credentials = try parseCredentials(fields)
            let received = PendingMembership(reference: reference, issuer: pending.issuer, mode: pending.mode ?? .deferred,
                                             phase: .received(credentials))
            try stageReceivedMembership(received)
            return try await installMembership(received, credentials: credentials,
                                               admission: current, authorizer: authorizer, epoch: epoch)
        }

        let error = fields["error"] as? String
        if response.status == 400, error == "invalid_transaction_id" {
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
        let issuer = "https://" + pending.issuer.authority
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
        do {
            for credential in credentials {
                try Self.verifyMembershipCredential(credential, issuer: issuer, key: key, keyID: keyID)
            }
        } catch {
            try setPendingMembership(nil)
            throw WalletIssue.invalidSignature
        }
        try await authorizer.install(transactionID: pending.reference, credentials: credentials, catalogue: current)
        return try completeMembership(pending, count: credentials.count)
    }

    private func requireDeferredMembership(_ pending: PendingMembership, in admitted: AdmittedCatalogueSnapshot) throws -> String {
        let keyID = try requireMembershipIssuer("https://" + pending.issuer.authority, in: admitted)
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

    private static func verifyMembershipCredential(_ credential: String, issuer: String,
                                                    key: WalletECPublicKey, keyID: String) throws {
        let parts = credential.split(separator: "~", omittingEmptySubsequences: false)
        // The membership profile issues exactly one disclosed Boolean and no key-binding JWT at issuance.
        guard parts.count == 3, parts[2].isEmpty else { throw WalletIssue.invalidSignature }
        let claims = try WalletFixtureJWS.verify(Data(parts[0].utf8), type: "dc+sd-jwt", key: key, kid: keyID)
        let digest = try WalletEncoding.base64URL(WalletCrypto.sha256(Data(parts[1].utf8)))
        guard claims["iss"] as? String == issuer,
              claims["vct"] as? String == DemoMembershipIssuer.credentialType,
              claims["_sd_alg"] as? String == "sha-256", claims["_sd"] as? [String] == [digest],
              claims["member"] == nil
        else { throw WalletIssue.invalidSignature }

        let disclosure = try WalletEncoding.decodeBase64URL(String(parts[1]), field: "membership disclosure")
        guard let item = try JSONSerialization.jsonObject(with: disclosure) as? [Any], item.count == 3,
              let salt = item[0] as? String,
              (try WalletEncoding.decodeBase64URL(salt, field: "membership salt")).count == 16,
              item[1] as? String == "member",
              let value = item[2] as? NSNumber, CFGetTypeID(value) == CFBooleanGetTypeID(), value.boolValue
        else { throw WalletIssue.invalidSignature }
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

    private func retireExpiredMembership() throws -> Bool {
        guard let poll = try membershipState().pending?.poll, clock() >= poll.expiresAt else { return false }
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

    private func completeMembership(_ pending: PendingMembership, count: Int) throws -> MembershipProgress {
        var state = try membershipState()
        state.installed[pending.reference] = .init(issuer: pending.issuer, count: count)
        state.pending = nil
        try saveMembership(state)
        return MembershipProgress(reference: pending.reference, issuer: pending.issuer, pending: false, count: count)
    }

    private static func pollInterval(_ fields: [String: Any]) throws -> Int {
        guard let interval = try? CanonicalJSON.integer(fields, "interval"), (1...86_400).contains(interval)
        else { throw LiveWalletError.unexpectedResponse }
        return interval
    }

    private static func membershipHeaders(accessToken: String, dpop: String) throws -> [String: String] {
        try WalletEncoding.requireVisibleASCII(accessToken, bytes: 1...16_384, field: "access token")
        try WalletEncoding.requireVisibleASCII(dpop, bytes: 1...32_768, field: "DPoP proof")
        return ["Authorization": "DPoP " + accessToken, "DPoP": dpop]
    }

    private func parseResponse(_ data: Data) throws -> [String: Any] {
        guard let json = try JSONSerialization.jsonObject(with: data) as? [String: Any]
        else { throw LiveWalletError.unexpectedResponse }
        return json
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
                         requestType: String = "application/json", accept: String? = "application/json",
                         limit: Int = 65_536) async throws -> Data {
        try await exchange(service, path: path, body: body, requestType: requestType, accept: accept, limit: limit).body
    }

    private func exchange(_ service: LiveWalletService, path: String, body: Data? = nil,
                          requestType: String = "application/json", accept: String? = "application/json",
                          limit: Int = 65_536, headers: [String: String] = [:], statuses: Set<Int> = [200])
        async throws -> WalletHTTPResponse {
        var components = URLComponents()
        components.scheme = "https"
        components.host = service.rawValue
        components.path = path
        guard let url = components.url else { throw LiveWalletError.unexpectedResponse }
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 15)
        request.httpMethod = body == nil ? "GET" : "POST"
        request.httpBody = body
        if body != nil { request.setValue(requestType, forHTTPHeaderField: "Content-Type") }
        request.setValue(accept, forHTTPHeaderField: "Accept")
        for (name, value) in headers { request.setValue(value, forHTTPHeaderField: name) }
        let result = try await transport.exchange(request, limit: limit)
        let actual = result.contentType?.split(separator: ";").first.map { $0.lowercased() }
        guard statuses.contains(result.status), result.body.count <= limit, accept == nil || actual == accept
        else { throw LiveWalletError.unexpectedResponse }
        return result
    }
}
