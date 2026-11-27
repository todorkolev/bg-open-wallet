import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

public protocol WalletFlowGateway: Sendable {
    func snapshot() async -> WalletSnapshot
    func clearSession() async
    func beginActivation() async throws -> String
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

    public init(accessToken: String, dpop: String, attestation: String, credentialProofs: [String]) {
        self.accessToken = accessToken
        self.dpop = dpop
        self.attestation = attestation
        self.credentialProofs = credentialProofs
    }
}

public protocol LiveMembershipAuthorizer: Sendable {
    func authorize(offer: Data, nonce: String, mode: MembershipMode) async throws -> LiveMembershipProofs
    func authorizeDeferred(reference: String) async throws -> (accessToken: String, dpop: String)
    /// A retry with the same transaction ID must return success if installation already committed.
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
    private let clock: @Sendable () -> Date
    private enum DeferredMembership {
        case awaiting(interval: Int, nextPollAt: Date)
        case received([String], AdmittedCatalogueSnapshot)
        case installed(Int)
    }

    private var deferred: [String: DeferredMembership] = [:]
    private var pendingMembershipReference: String?
    private var startingMembership = false
    private var finishing: Set<String> = []
    private var active: (reference: String, consent: WalletConsent)?
    private var revision = 0
    private var disclosureRevision = 0

    public init(transport: any WalletHTTPTransport, catalogue: CatalogueAdmission? = nil,
                authorizer: (any LivePresentationAuthorizer)? = nil, membership: (any LiveMembershipAuthorizer)? = nil,
                clock: @escaping @Sendable () -> Date = Date.init) {
        self.transport = transport
        self.catalogue = catalogue
        self.authorizer = authorizer
        self.membership = membership
        self.clock = clock
    }

    public func clearSession() async {
        revision += 1
        await cancelDisclosure()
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
        guard !startingMembership, pendingMembershipReference == nil else { throw WalletIssue.invalidTransition }
        startingMembership = true
        defer { startingMembership = false }
        let epoch = revision
        let snapshot = try await refreshCatalogue()
        guard issuer == .membershipA, snapshot.membershipIssuer == "https://" + issuer.authority,
              snapshot.membershipModes.contains(mode.rawValue) else { throw WalletIssue.invalidIssuanceMode }
        var offer = try await request(.membership, path: "/credential-offer", body: CanonicalJSON.encode(["mode": mode.rawValue]))
        defer { offer.eraseWalletBytes() }
        let nonce = try await request(.membership, path: "/nonce", body: Data())
        let options = try parseResponse(nonce)
        let proofs = try await membership.authorize(offer: offer, nonce: CanonicalJSON.string(options, "c_nonce"), mode: mode)
        guard (1...2).contains(proofs.credentialProofs.count), epoch == revision
        else { throw LiveWalletError.authorizationRequired }
        var headers = try Self.membershipHeaders(accessToken: proofs.accessToken, dpop: proofs.dpop)
        try WalletEncoding.requireVisibleASCII(proofs.attestation, bytes: 1...32_768, field: "wallet attestation")
        headers["OAuth-Client-Attestation"] = proofs.attestation
        let response = try await exchange(.membership, path: "/credential",
            body: CanonicalJSON.encode(["credential_configuration_id": "synthetic-generic-attestation-v1",
                                        "proofs": ["jwt": proofs.credentialProofs]]),
            headers: headers, statuses: [200, 202])
        let fields = try parseResponse(response.body)
        if response.status == 202 {
            let id = try CanonicalJSON.string(fields, "transaction_id")
            guard mode == .deferred, fullyMatches(id, "[A-Za-z0-9_-]{1,128}"), deferred[id] == nil
            else { throw LiveWalletError.unexpectedResponse }
            let interval = try Self.pollInterval(fields)
            let nextPollAt = clock().addingTimeInterval(TimeInterval(interval))
            deferred[id] = .awaiting(interval: interval, nextPollAt: nextPollAt)
            pendingMembershipReference = id
            return MembershipProgress(reference: id, pending: true, count: 0, nextPollAt: nextPollAt)
        }
        guard epoch == revision else { throw WalletIssue.requestExpired }
        let credentials = try parseCredentials(fields)
        let id = try walletReference()
        try await membership.install(transactionID: id, credentials: credentials, catalogue: snapshot)
        return MembershipProgress(reference: id, pending: false, count: credentials.count)
    }

    public func pendingMembership() async -> MembershipProgress? {
        guard let reference = pendingMembershipReference, let item = deferred[reference] else { return nil }
        switch item {
        case let .awaiting(_, nextPollAt):
            return MembershipProgress(reference: reference, pending: true, count: 0, nextPollAt: nextPollAt)
        case .received:
            return MembershipProgress(reference: reference, pending: true, count: 0)
        case .installed:
            return nil
        }
    }

    public func finishMembership(reference: String) async throws -> MembershipProgress {
        guard let membership else { throw LiveWalletError.authorizationRequired }
        guard let item = deferred[reference] else { throw WalletIssue.requestExpired }
        if case let .installed(count) = item {
            return MembershipProgress(reference: reference, pending: false, count: count)
        }
        guard finishing.insert(reference).inserted else { throw WalletIssue.invalidTransition }
        defer { finishing.remove(reference) }

        let epoch = revision
        let credentials: [String]
        let snapshot: AdmittedCatalogueSnapshot
        switch item {
        case let .awaiting(interval, nextPollAt):
            if clock() < nextPollAt {
                return MembershipProgress(reference: reference, pending: true, count: 0, nextPollAt: nextPollAt)
            }
            snapshot = try await refreshCatalogue()
            let approved = try await membership.authorizeDeferred(reference: reference)
            let headers = try Self.membershipHeaders(accessToken: approved.accessToken, dpop: approved.dpop)
            guard epoch == revision else { throw WalletIssue.requestExpired }
            let subsequentPollAt = clock().addingTimeInterval(TimeInterval(interval))
            deferred[reference] = .awaiting(interval: interval, nextPollAt: subsequentPollAt)
            let response = try await exchange(.membership, path: "/deferred_credential",
                                              body: CanonicalJSON.encode(["transaction_id": reference]),
                                              headers: headers, statuses: [200, 202, 400])
            let fields = try parseResponse(response.body)
            if response.status != 200 {
                if response.status == 400, fields["error"] as? String == "invalid_transaction_id" {
                    deferred[reference] = nil
                    pendingMembershipReference = nil
                    throw WalletIssue.requestExpired
                }
                let delay: Int
                if response.status == 202 {
                    guard fields["transaction_id"] as? String == reference, fields["error"] == nil
                    else { throw LiveWalletError.unexpectedResponse }
                    delay = try Self.pollInterval(fields)
                } else {
                    guard fields["error"] as? String == "issuance_pending" else { throw LiveWalletError.unexpectedResponse }
                    delay = if fields["interval"] != nil { try Self.pollInterval(fields) } else { interval }
                }
                let retryAt = clock().addingTimeInterval(TimeInterval(delay))
                deferred[reference] = .awaiting(interval: delay, nextPollAt: retryAt)
                return MembershipProgress(reference: reference, pending: true, count: 0, nextPollAt: retryAt)
            }
            credentials = try parseCredentials(fields)
            deferred[reference] = .received(credentials, snapshot)
        case let .received(staged, admitted):
            credentials = staged
            snapshot = admitted
        case .installed:
            throw WalletIssue.invalidTransition
        }
        guard epoch == revision else { throw WalletIssue.requestExpired }
        try await membership.install(transactionID: reference, credentials: credentials, catalogue: snapshot)
        deferred[reference] = .installed(credentials.count)
        pendingMembershipReference = nil
        return MembershipProgress(reference: reference, pending: false, count: credentials.count)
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
