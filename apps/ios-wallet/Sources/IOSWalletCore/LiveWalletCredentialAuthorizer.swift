import Foundation

/// Transport the live gateway lends to the credential authorizer: exchanges with the pinned PID
/// authorization server, and session-authenticated Wallet Provider requests.
public protocol LiveCredentialAuthorizationChannel: AnyObject, Sendable {
    func authorizationServerGet(path: String) async throws -> Data
    func authorizationServerPost(path: String, form: Data, headers: [String: String]) async throws -> Data
    func authorizationServerForm(path: String, form: Data, headers: [String: String]) async throws -> WalletHTTPResponse
    func walletInstanceAttestation() async throws -> (key: LiveUnitPopKey, response: Data)
    func signUnitPop(key: LiveUnitPopKey, payload: Data) async throws -> Data
    func holderKeyAttestation(request: @Sendable (LiveHolderAttestationContext) async throws -> Data) async throws -> Data
}

public extension LiveCredentialAuthorizationChannel {
    func authorizationServerForm(path: String, form: Data, headers: [String: String]) async throws -> WalletHTTPResponse {
        WalletHTTPResponse(status: 200, contentType: "application/json",
                           body: try await authorizationServerPost(path: path, form: form, headers: headers))
    }
}

public struct LiveHolderAttestationContext: Sendable {
    public let unitHandle: String
    public let processID: String
    public let sessionHash: String

    public init(unitHandle: String, processID: String, sessionHash: String) {
        self.unitHandle = unitHandle
        self.processID = processID
        self.sessionHash = sessionHash
    }
}

public struct LiveAppleHolderAttestation: Sendable {
    public let keyID: String
    public let attestationObject: Data

    public init(keyID: String, attestationObject: Data) {
        self.keyID = keyID
        self.attestationObject = attestationObject
    }

    fileprivate var fields: [String: String] {
        ["key_id": keyID, "attestation_object": attestationObject.base64EncodedString()]
    }
}

/// Evidence must attest the exact holder key, with the run, session and nonce in its transcript.
public protocol LiveHolderHardwareAttester: Sendable {
    var isSupported: Bool { get }
    func attest(holders: [LiveHolderKey], runID: String, nonce: String,
                context: LiveHolderAttestationContext) async throws -> [LiveAppleHolderAttestation]
}

public extension LiveHolderHardwareAttester {
    var isSupported: Bool { true }
}

/// The enrolled key used to request the attestation and sign its OAuth proofs.
public struct LiveUnitPopKey: Sendable, Equatable {
    public let unitHandle: String
    public let keyID: String
    public let publicKey: WalletECPublicKey

    public init(unitHandle: String, keyID: String, publicKey: WalletECPublicKey) {
        self.unitHandle = unitHandle
        self.keyID = keyID
        self.publicKey = publicKey
    }
}

/// Wallet Instance Attestation bound to the active unit's hardware key.
public struct LiveClientAttestation: Sendable, Equatable {
    public let jwt: String
    public let clientID: String
    public let expiresAt: Date
    let key: LiveUnitPopKey

    public init(jwt: String, clientID: String, expiresAt: Date, key: LiveUnitPopKey) {
        self.jwt = jwt
        self.clientID = clientID
        self.expiresAt = expiresAt
        self.key = key
    }
}

/// DPoP-bound access token of one credential configuration, with the WIA its grant was pushed with.
public struct LiveCredentialToken: Sendable, Equatable {
    public let accessToken: String
    public let expiresAt: Date
    public let attestation: LiveClientAttestation?
    public let issuanceTransactionID: String?
    let pidKeys: PIDOAuthKeys?
}

struct PIDOAuthKeys: Sendable, Equatable, Codable {
    let ordinaryAlias: String
    let replenishmentAlias: String
}

struct PIDReplenishmentGrant: Sendable, Equatable, Codable {
    let runID: String
    let issuanceTransactionID: String
    let refreshToken: String
    let keyAlias: String
    let ordinaryAlias: String?
}

/// A bounded, digest-only record that a PoA family ended NON_ENROLLED; it holds no run or issuance identifier.
public struct TerminalNonEnrolledReceipt: Sendable, Equatable, Codable {
    public let bindingSHA256: String
    public let outcome: String
    public let expiresAt: Int64

    /// Retention never exceeds one day, nor the planned teardown when that comes first.
    static let maxRetention: TimeInterval = 86_400

    static func boundedExpiry(now: Date, plannedTeardown: Date?) -> Int64 {
        let ceiling = now.addingTimeInterval(maxRetention)
        return Int64((plannedTeardown.map { min($0, ceiling) } ?? ceiling).timeIntervalSince1970)
    }

    func isActive(at epochSecond: Int64) -> Bool { expiresAt > epochSecond }
}

private struct PIDOAuthJournal: Sendable, Codable {
    var pending: [String: PIDOAuthKeys] = [:]
    var grants: [String: PIDReplenishmentGrant] = [:]
    var nonEnrolledReceipts: [TerminalNonEnrolledReceipt]?
    var poaFlows: [String: [String: String]]?
    var pendingRetiredKeys: Set<String>?
}

public protocol LiveCredentialTokenStore: Sendable {
    func load(_ configurationID: String) -> LiveCredentialToken?
    func save(_ token: LiveCredentialToken, for configurationID: String)
    func clear()
}

/// Access tokens live only in process memory: they are short-lived and re-obtained after a restart.
public final class MemoryLiveCredentialTokenStore: LiveCredentialTokenStore, @unchecked Sendable {
    private let lock = NSLock()
    private var tokens: [String: LiveCredentialToken] = [:]

    public init() {}
    public func load(_ configurationID: String) -> LiveCredentialToken? { lock.withLock { tokens[configurationID] } }
    public func save(_ token: LiveCredentialToken, for configurationID: String) {
        lock.withLock { tokens[configurationID] = token }
    }
    public func clear() { lock.withLock { tokens.removeAll() } }
}

/// Production OpenID4VCI authorization: PAR with PKCE (S256) and attestation-based client
/// authentication, `state`/`iss` checked redirect, DPoP-bound tokens, and Wallet Provider instance and
/// key attestations. DPoP and instance keys are non-exportable holder keys. Without a valid token
/// every credential request fails closed with `authorizationRequired`.
public actor LiveWalletCredentialAuthorizer: LiveCredentialAuthorizer {
    static let dpopAlias = "credential.dpop"
    static let pidScope = "pid_mdoc pid_sd_jwt_vc proof_of_age_replenishment"
    private static let poaJKT = "proof_of_age_replenishment_dpop_jkt"
    private static let poaProof = "proof_of_age_replenishment_dpop_proof"
    static let instanceAttestationPath = "/v1/unit/credential-attestations/wallet-instance"
    static let keyAttestationPath = "/v1/unit/credential-attestations/key"
    static let metadataPath = "/.well-known/oauth-authorization-server"

    public nonisolated static func keyPurpose(for alias: String) -> WalletKeyPurpose {
        alias == dpopAlias || alias.hasPrefix(dpopAlias + ".") ? .transport : .holder
    }

    private struct Pending {
        let configurationID: String
        let verifier: String
        let issuer: String
        let tokenPath: String
        let expiresAt: Date
        let attestation: LiveClientAttestation
        let pidKeys: PIDOAuthKeys?
    }

    private let keys: any LiveCredentialKeys
    private let run: String
    private let authorizationServer: String
    private let redirect: String
    private let tokens: any LiveCredentialTokenStore
    private let clock: @Sendable () -> Date
    private let oauthStorage: (any DemoWalletStorage)?
    private let holderHardwareAttester: (any LiveHolderHardwareAttester)?
    private let requiresHolderHardware: Bool
    private var memoryJournal = PIDOAuthJournal()
    private var recoveredPendingKeys = false
    private weak var channel: (any LiveCredentialAuthorizationChannel)?
    private var pending: [String: Pending] = [:]
    private var attestation: LiveClientAttestation?

    public init(keys: any LiveCredentialKeys, runID: String, domains: LiveServiceDomains,
                tokens: any LiveCredentialTokenStore = MemoryLiveCredentialTokenStore(),
                oauthStorage: (any DemoWalletStorage)? = nil,
                holderHardwareAttester: (any LiveHolderHardwareAttester)? = nil,
                requiresHolderHardware: Bool = false,
                authorizationServerHost: String? = nil,
                clock: @escaping @Sendable () -> Date = Date.init) {
        self.keys = keys
        run = runID
        authorizationServer = authorizationServerHost ?? LiveWalletService.pid.authority(in: domains)
        redirect = "https://" + domains.authority("wallet") + "/oauth2/ios/callback"
        self.tokens = tokens
        self.oauthStorage = oauthStorage
        self.holderHardwareAttester = holderHardwareAttester
        self.requiresHolderHardware = requiresHolderHardware
        self.clock = clock
    }

    // `async` like the protocol requirement: otherwise async callers resolve to the extension's no-op default.
    public func bind(channel: any LiveCredentialAuthorizationChannel) async { self.channel = channel }

    public func requireAuthorized(configurationID: String) async throws { _ = try token(configurationID) }

    public func isAuthorized(configurationID: String) -> Bool { (try? token(configurationID)) != nil }

    public func pidIssuanceTransactionID() async throws -> String? {
        try token(LiveCredentialWire.pidConfiguration).issuanceTransactionID
    }

    public func runID() throws -> String {
        guard fullyMatches(run, "[A-Za-z0-9_-]{1,64}") else { throw LiveWalletError.authorizationRequired }
        return run
    }

    public func headers(configurationID: String, destination: String) throws -> (accessToken: String, dpop: String) {
        let token = try token(configurationID)
        return (token.accessToken, try dpopProof(destination: destination, accessToken: token.accessToken,
                                                alias: token.pidKeys?.ordinaryAlias ?? Self.dpopAlias))
    }

    public func clientAttestation(configurationID: String) async throws -> String {
        try await attestation(for: configurationID).jwt
    }

    public func clientAttestationPoP(configurationID: String, audience: String) async throws -> String? {
        let bound = try await attestation(for: configurationID)
        return try await proofOfPossession(bound, audience: audience)
    }

    public func keyAttestation(holders: [LiveHolderKey], nonce: String) async throws -> String {
        let hardware = holderHardwareAttester.flatMap { $0.isSupported ? $0 : nil }
        if requiresHolderHardware && hardware == nil { throw LiveWalletError.insufficientKeyAssurance }
        return try await requestKeyAttestation(holders: holders, nonce: nonce, holderHardwareAttester: hardware)
    }

    public func replacementKeyAttestation(holder: LiveHolderKey, nonce: String) async throws -> String {
        try await requestKeyAttestation(holders: [holder], nonce: nonce, holderHardwareAttester: nil)
    }

    private func requestKeyAttestation(holders: [LiveHolderKey], nonce: String,
                                       holderHardwareAttester: (any LiveHolderHardwareAttester)?) async throws -> String {
        guard !holders.isEmpty, !nonce.isEmpty else { throw LiveWalletError.unexpectedResponse }
        let response = try await requireChannel().holderKeyAttestation { [keys, clock, holderHardwareAttester, run] context in
            let proofs = try holders.map { holder in
                try Task.checkCancellation()
                let now = Int(clock().timeIntervalSince1970)
                let input = try Self.signingInput(header: ["alg": "ES256", "typ": "bgow-wallet-key-proof+jwt"], claims: [
                    "ath": context.sessionHash, "iat": now, "exp": now + 60, "nonce": nonce,
                ])
                let signature = try keys.sign(alias: holder.alias, payload: Data(input.utf8))
                return try Self.compactProof(input, signature: signature, publicKey: holder.publicKey)
            }
            var fields: [String: Any] = [
                "nonce": nonce, "keys": holders.map { LiveCredentialWire.jwk($0.publicKey) }, "key_proofs": proofs,
            ]
            if let holderHardwareAttester {
                let attestations = try await holderHardwareAttester.attest(holders: holders, runID: run, nonce: nonce, context: context)
                guard attestations.count == holders.count, attestations.allSatisfy({
                    !$0.keyID.isEmpty && !$0.attestationObject.isEmpty && $0.attestationObject.count <= 131_072
                }) else { throw LiveWalletError.insufficientKeyAssurance }
                if let attestation = attestations.first, attestations.count == 1 {
                    fields["hardware_attestation"] = attestation.fields.merging(["type": "apple_app_attest"]) { first, _ in first }
                } else {
                    fields["hardware_attestation"] = ["type": "apple_app_attest", "attestations": attestations.map(\.fields)]
                }
            }
            return try CanonicalJSON.encode(fields)
        }
        return try compactJWS(object(response)["key_attestation"])
    }

    /// Pushes the authorization request for one configuration and returns the URL to open in the browser.
    public func begin(configurationID: String) async throws -> URL {
        try await begin(configurationID: configurationID, issuerState: nil, keyAttestations: [])
    }

    func begin(configurationID: String, issuerState: String?, keyAttestations: [String]) async throws -> URL {
        if !recoveredPendingKeys {
            try updateJournal { journal in
                for material in journal.pending.values {
                    try keys.delete(alias: material.ordinaryAlias)
                    try keys.delete(alias: material.replenishmentAlias)
                    journal.pending.removeValue(forKey: material.ordinaryAlias)
                }
                for alias in journal.pendingRetiredKeys ?? [] { try keys.delete(alias: alias) }
            for flow in journal.poaFlows?.values.map({ $0 }) ?? [] {
                for alias in flow["aliases"]?.split(separator: ",") ?? [] { try keys.delete(alias: String(alias)) }
            }
            for grant in journal.grants.values {
                    if let alias = grant.ordinaryAlias { try keys.delete(alias: alias) }
                }
            }
            recoveredPendingKeys = true
        }
        let now = clock()
        let expired = pending.filter { now >= $0.value.expiresAt }
        for (state, request) in expired {
            try discardPending(request.pidKeys)
            pending.removeValue(forKey: state)
        }
        guard fullyMatches(configurationID, "[A-Za-z0-9._:-]{1,128}")
        else { throw LiveWalletError.unexpectedResponse }
        let channel = try requireChannel()
        let metadata = try object(await channel.authorizationServerGet(path: Self.metadataPath))
        let issuer = try text(metadata["issuer"])
        // RFC 8414 §3.3: authorization server metadata issuer must match the target verbatim (no case/:443 folding).
        let expectedIssuer = "https://\(authorizationServer)"
        guard LiveWalletHTTPGateway.matchesDiscoveryIssuer(issuer, target: expectedIssuer),
              try authorizationServerResource(issuer).percentEncodedPath.isEmpty
        else { throw LiveWalletError.unexpectedResponse }
        if let methods = metadata["code_challenge_methods_supported"] as? [String], !methods.contains("S256") {
            throw LiveWalletError.unexpectedResponse
        }
        let par = try endpoint(metadata["pushed_authorization_request_endpoint"], allowQuery: true)
        let authorize = try endpoint(metadata["authorization_endpoint"], allowQuery: true)
        let tokenPath = try endpoint(metadata["token_endpoint"], allowQuery: true)
        let verifier = Self.random(32)
        let state = Self.random(32)
        // A WIA is admitted for one pushed request only.
        let attestation = try await fetchAttestation()
        let pidKeys: PIDOAuthKeys?
        if configurationID == LiveCredentialWire.pidConfiguration {
            _ = try LiveCredentialWire.canonicalBase64URL(run, bytes: 16)
            pidKeys = PIDOAuthKeys(ordinaryAlias: Self.dpopAlias + ".pid." + state,
                                   replenishmentAlias: Self.dpopAlias + ".poa." + state)
        } else {
            pidKeys = nil
        }
        let requestURI: String
        do {
            if let pidKeys {
                try updateJournal { $0.pending[pidKeys.ordinaryAlias] = pidKeys }
                _ = try keys.generate(alias: pidKeys.ordinaryAlias)
                _ = try keys.generate(alias: pidKeys.replenishmentAlias)
            }
            var fields = [
                "client_id": attestation.clientID, "code_challenge": try Self.digest(verifier),
                "code_challenge_method": "S256", "dpop_jkt": try Self.thumbprint(dpopKey(alias: pidKeys?.ordinaryAlias ?? Self.dpopAlias)),
                "redirect_uri": redirect, "response_type": "code",
                "scope": pidKeys == nil ? configurationID : Self.pidScope, "state": state,
            ]
            if let issuerState {
                guard configurationID == LiveFullMembershipAuthorizer.scope,
                      (1...2).contains(keyAttestations.count) else { throw LiveWalletError.authorizationRequired }
                fields["issuer_state"] = try text(issuerState, limit: 16_384)
                _ = try keyAttestations.map { try compactJWS($0) }
                fields["key_attestations"] = String(decoding: try CanonicalJSON.encode(keyAttestations), as: UTF8.self)
            }
            if let pidKeys {
                fields[Self.poaJKT] = try Self.thumbprint(dpopKey(alias: pidKeys.replenishmentAlias))
                fields[Self.poaProof] = try replenishmentProof(pidKeys, issuer: issuer, path: par, clientID: attestation.clientID)
            }
            let reply = try object(await channel.authorizationServerPost(
                path: par, form: Self.form(fields), headers: clientAuthentication(attestation, audience: issuer)))
            guard let resource = reply["request_uri"] as? String, resource.utf8.count <= 2_048
            else { throw LiveWalletError.unexpectedResponse }
            requestURI = resource
            let prefix = "urn:ietf:params:oauth:request_uri:"
            guard requestURI.hasPrefix(prefix),
                  requestURI.dropFirst(prefix.count).wholeMatch(of: /(?:[A-Za-z0-9._~!$&'()*+,;=:@\/-]|%[A-Fa-f0-9]{2})+/) != nil
            else { throw LiveWalletError.unexpectedResponse }
            let lifetime = try positiveInteger(reply["expires_in"], range: 300...300)
            let now = clock()
            pending[state] = Pending(
                configurationID: configurationID, verifier: verifier, issuer: issuer, tokenPath: tokenPath,
                expiresAt: now.addingTimeInterval(TimeInterval(lifetime) + 300), attestation: attestation, pidKeys: pidKeys)
        } catch {
            try discardPending(pidKeys)
            throw error
        }
        let query = String(decoding: Self.form(["client_id": attestation.clientID, "request_uri": requestURI]), as: UTF8.self)
        guard let authorizeComponents = URLComponents(string: "https://\(authorizationServer)\(authorize)")
        else { throw LiveWalletError.unexpectedResponse }
        let separator: String
        if let existingQuery = authorizeComponents.percentEncodedQuery {
            separator = existingQuery.isEmpty ? "" : "&"
        } else {
            separator = "?"
        }
        guard let url = URL(string: "https://\(authorizationServer)\(authorize)\(separator)\(query)")
        else { throw LiveWalletError.unexpectedResponse }
        return url
    }

    /// Completes the claimed-HTTPS redirect and stores the DPoP-bound token; returns its configuration.
    @discardableResult
    public func complete(callback: URL) async throws -> String {
        guard let components = URLComponents(url: callback, resolvingAgainstBaseURL: false),
              components.fragment == nil, components.percentEncodedQuery != nil,
              callback.absoluteString.split(separator: "?", maxSplits: 1).first == redirect[...]
        else { throw LiveWalletError.unexpectedResponse }
        let items = components.queryItems ?? []
        let query = Dictionary(items.map { ($0.name, $0.value ?? "") }, uniquingKeysWith: { first, _ in first })
        guard query.count == items.count, let state = query["state"],
              let request = pending.removeValue(forKey: state) else { throw LiveWalletError.unexpectedResponse }
        do {
            guard clock() < request.expiresAt, query["error"] == nil else { throw LiveWalletError.authorizationRequired }
            guard query["iss"] == request.issuer, let code = query["code"]
            else { throw LiveWalletError.unexpectedResponse }
            _ = try LiveCredentialWire.canonicalBase64URL(code, bytes: 32)
            var headers = try await clientAuthentication(request.attestation, audience: request.issuer)
            headers["DPoP"] = try dpopProof(destination: "https://\(authorizationServer)\(request.tokenPath)", accessToken: nil,
                                            alias: request.pidKeys?.ordinaryAlias ?? Self.dpopAlias)
            var fields = [
                "client_id": request.attestation.clientID, "code": code, "code_verifier": request.verifier,
                "grant_type": "authorization_code", "redirect_uri": redirect,
            ]
            if let pidKeys = request.pidKeys {
                fields[Self.poaProof] = try replenishmentProof(pidKeys, issuer: request.issuer, path: request.tokenPath,
                                                               clientID: request.attestation.clientID)
            }
            let http = try await requireChannel().authorizationServerForm(path: request.tokenPath, form: Self.form(fields), headers: headers)
            let reply = try object(http.body)
            guard (reply["token_type"] as? String)?.lowercased() == "dpop" else { throw LiveWalletError.unexpectedResponse }
            if request.pidKeys != nil {
                guard (reply["token_type"] as? String) == "DPoP",
                      Set(reply.keys) == ["access_token", "expires_in", "refresh_token", "token_type"]
                else { throw LiveWalletError.unexpectedResponse }
            } else if let scope = reply["scope"], (scope as? String) != request.configurationID {
                throw LiveWalletError.unexpectedResponse
            }
            let lifetimeRange: ClosedRange<Int64>
            if request.pidKeys != nil {
                lifetimeRange = 900...900
            } else if request.configurationID == LiveFullMembershipAuthorizer.scope {
                lifetimeRange = 1...900
            } else {
                lifetimeRange = 1...86_400
            }
            let lifetime = try positiveInteger(reply["expires_in"], range: lifetimeRange)
            let accessToken = try text(reply["access_token"], limit: 16_384)
            let issuanceID = try http.issuanceTransactionID()
            if let material = request.pidKeys {
                guard let issuanceID else { throw LiveWalletError.unexpectedResponse }
                let refreshToken = try text(reply["refresh_token"], limit: 43)
                _ = try LiveCredentialWire.canonicalBase64URL(refreshToken, bytes: 32)
                let grant = PIDReplenishmentGrant(runID: run, issuanceTransactionID: issuanceID,
                    refreshToken: refreshToken, keyAlias: material.replenishmentAlias, ordinaryAlias: material.ordinaryAlias)
                var previous: PIDReplenishmentGrant?
                try updateJournal { journal in
                    guard journal.pending.removeValue(forKey: material.ordinaryAlias) == material
                    else { throw LiveWalletError.authorizationRequired }
                    previous = journal.grants.updateValue(grant, forKey: issuanceID)
                }
                if let previous { try? keys.delete(alias: previous.keyAlias) }
            }
            try store(accessToken, lifetime: TimeInterval(lifetime),
                      configurationID: request.configurationID, attestation: request.attestation,
                      issuanceTransactionID: issuanceID, pidKeys: request.pidKeys)
            return request.configurationID
        } catch {
            try discardPending(request.pidKeys)
            throw error
        }
    }

    func recognizesMembershipCallback(_ callback: URL) -> Bool {
        guard let components = URLComponents(url: callback, resolvingAgainstBaseURL: false),
              components.fragment == nil, components.percentEncodedQuery != nil,
              callback.absoluteString.split(separator: "?", maxSplits: 1).first == redirect[...],
              let state = components.queryItems?.first(where: { $0.name == "state" })?.value
        else { return false }
        return pending[state]?.configurationID == LiveFullMembershipAuthorizer.scope
    }

    func membershipToken() throws -> LiveCredentialToken { try token(LiveFullMembershipAuthorizer.scope) }

    func deferredMembershipHeaders(accessToken: String, alias: String, destination: URL) throws -> (accessToken: String, dpop: String) {
        guard keys.publicKey(alias: alias) != nil else { throw LiveWalletError.authorizationRequired }
        return (accessToken, try dpopProof(destination: destination.absoluteString, accessToken: accessToken, alias: alias))
    }

    func poaFlow(_ grant: PIDReplenishmentGrant) throws -> [String: String] {
        try journal().poaFlows?[grant.issuanceTransactionID] ?? [:]
    }

    func savePoaFlow(_ grant: PIDReplenishmentGrant, fields: [String: String], rotatedToken: String? = nil) throws {
        try updateJournal { journal in
            guard let family = journal.grants[grant.issuanceTransactionID], family.keyAlias == grant.keyAlias,
                  family.runID == run else { throw LiveWalletError.authorizationRequired }
            if let rotatedToken {
                _ = try LiveCredentialWire.canonicalBase64URL(rotatedToken, bytes: 32)
                guard family.refreshToken == grant.refreshToken, rotatedToken != grant.refreshToken
                else { throw LiveWalletError.unexpectedResponse }
                journal.grants[grant.issuanceTransactionID] = PIDReplenishmentGrant(runID: run,
                    issuanceTransactionID: grant.issuanceTransactionID, refreshToken: rotatedToken,
                    keyAlias: family.keyAlias, ordinaryAlias: family.ordinaryAlias)
            }
            var flows = journal.poaFlows ?? [:]
            flows[grant.issuanceTransactionID] = fields
            journal.poaFlows = flows
        }
    }

    func retirePoaFamily(
        issuanceID: String,
        nonEnrolled: Bool = false,
        terminalRequestBinding: Data? = nil,
        terminalRequestBindingDigest: String? = nil,
        firstAttemptAt: Date? = nil,
        plannedTeardown: Date? = nil
    ) throws {
        let now = clock()
        let nowSec = Int64(now.timeIntervalSince1970)
        try updateJournal { journal in
            journal.nonEnrolledReceipts = journal.nonEnrolledReceipts?.filter { $0.isActive(at: nowSec) }
            if let grant = journal.grants[issuanceID], grant.runID == run {
                let pending = journal.poaFlows?[issuanceID]?["aliases"]?.split(separator: ",") ?? []
                journal.pendingRetiredKeys = (journal.pendingRetiredKeys ?? []).union(pending.map(String.init) + [grant.keyAlias])
                journal.poaFlows?.removeValue(forKey: issuanceID)
                journal.grants.removeValue(forKey: issuanceID)
            }
            if nonEnrolled {
                let digest: String
                if let terminalRequestBindingDigest, fullyMatches(terminalRequestBindingDigest, "[0-9a-f]{64}") {
                    digest = terminalRequestBindingDigest
                } else {
                    let rawBinding = terminalRequestBinding ?? Data("\(run):\(issuanceID)".utf8)
                    digest = try WalletEncoding.sha256Hex(rawBinding)
                }
                let retentionAnchor = firstAttemptAt ?? now
                let receipt = TerminalNonEnrolledReceipt(
                    bindingSHA256: digest,
                    outcome: "NON_ENROLLED",
                    expiresAt: TerminalNonEnrolledReceipt.boundedExpiry(now: retentionAnchor, plannedTeardown: plannedTeardown)
                )
                if receipt.isActive(at: nowSec) {
                    journal.nonEnrolledReceipts = (journal.nonEnrolledReceipts ?? []).filter { $0.bindingSHA256 != digest } + [receipt]
                }
            }
        }
        try finishRetirementDeletions()
    }

    func terminalNonEnrolledReceipts() throws -> [TerminalNonEnrolledReceipt] {
        let nowSec = Int64(clock().timeIntervalSince1970)
        let current = try journal().nonEnrolledReceipts ?? []
        let active = current.filter { $0.isActive(at: nowSec) }
        if active.count != current.count {
            try updateJournal { journal in
                journal.nonEnrolledReceipts = journal.nonEnrolledReceipts?.filter { $0.isActive(at: nowSec) }
            }
        }
        return active
    }

    private func finishRetirementDeletions() throws {
        guard let aliases = try journal().pendingRetiredKeys, !aliases.isEmpty else { return }
        for alias in aliases { try keys.delete(alias: alias) }
        try updateJournal { $0.pendingRetiredKeys = nil }
    }

    /// Handoff of a token another authenticated wallet flow obtained for this wallet's DPoP key.
    public func accept(accessToken: String, expiresIn: TimeInterval, configurationID: String,
                       attestation: LiveClientAttestation? = nil, issuanceTransactionID: String? = nil) throws {
        try store(accessToken, lifetime: expiresIn, configurationID: configurationID, attestation: attestation,
                  issuanceTransactionID: issuanceTransactionID)
    }

    func replenishmentGrant(issuanceID: String) throws -> PIDReplenishmentGrant? {
        try finishRetirementDeletions()
        guard let grant = try journal().grants[issuanceID], grant.runID == run,
              keys.publicKey(alias: grant.keyAlias) != nil else { return nil }
        return grant
    }

    func poaRefreshHeaders(_ grant: PIDReplenishmentGrant, attestation: LiveClientAttestation,
                           issuer: String, destination: URL) async throws -> [String: String] {
        var headers = try await clientAuthentication(attestation, audience: issuer)
        headers["DPoP"] = try dpopProof(destination: destination.absoluteString, accessToken: nil, alias: grant.keyAlias)
        return headers
    }

    func poaHeaders(_ grant: PIDReplenishmentGrant, accessToken: String, destination: URL) throws -> [String: String] {
        let dpop = try dpopProof(destination: destination.absoluteString, accessToken: accessToken, alias: grant.keyAlias)
        return ["Authorization": "DPoP " + accessToken, "DPoP": dpop]
    }

    func rotatePoaRefreshToken(_ grant: PIDReplenishmentGrant, replacement: String) throws {
        _ = try LiveCredentialWire.canonicalBase64URL(replacement, bytes: 32)
        guard replacement != grant.refreshToken else { throw LiveWalletError.unexpectedResponse }
        try updateJournal { journal in
            guard journal.grants[grant.issuanceTransactionID] == grant else { throw LiveWalletError.authorizationRequired }
            journal.grants[grant.issuanceTransactionID] = PIDReplenishmentGrant(
                runID: grant.runID, issuanceTransactionID: grant.issuanceTransactionID,
                refreshToken: replacement, keyAlias: grant.keyAlias, ordinaryAlias: grant.ordinaryAlias)
        }
    }

    public func signOut() {
        if let material = tokens.load(LiveCredentialWire.pidConfiguration)?.pidKeys {
            try? keys.delete(alias: material.ordinaryAlias)
        }
        tokens.clear()
        try? updateJournal { journal in
            for material in journal.pending.values {
                try keys.delete(alias: material.ordinaryAlias)
                try keys.delete(alias: material.replenishmentAlias)
            }
            for alias in journal.pendingRetiredKeys ?? [] { try keys.delete(alias: alias) }
            for flow in journal.poaFlows?.values.map({ $0 }) ?? [] {
                for alias in flow["aliases"]?.split(separator: ",") ?? [] { try keys.delete(alias: String(alias)) }
            }
            for grant in journal.grants.values {
                try keys.delete(alias: grant.keyAlias)
                if let alias = grant.ordinaryAlias { try keys.delete(alias: alias) }
            }
            journal = PIDOAuthJournal()
        }
        pending.removeAll()
        attestation = nil
    }

    private func store(_ accessToken: String, lifetime: TimeInterval, configurationID: String,
                       attestation: LiveClientAttestation?, issuanceTransactionID: String?, pidKeys: PIDOAuthKeys? = nil) throws {
        try WalletEncoding.requireVisibleASCII(accessToken, bytes: 1...16_384, field: "access token")
        guard (1...86_400).contains(lifetime) else { throw LiveWalletError.unexpectedResponse }
        let previous = tokens.load(configurationID)
        tokens.save(LiveCredentialToken(accessToken: accessToken, expiresAt: clock().addingTimeInterval(lifetime),
                                        attestation: attestation, issuanceTransactionID: issuanceTransactionID, pidKeys: pidKeys), for: configurationID)
        if let material = previous?.pidKeys { try? keys.delete(alias: material.ordinaryAlias) }
    }

    private func token(_ configurationID: String) throws -> LiveCredentialToken {
        guard let token = tokens.load(configurationID), clock() < token.expiresAt
        else { throw LiveWalletError.authorizationRequired }
        return token
    }

    private func attestation(for configurationID: String) async throws -> LiveClientAttestation {
        if let bound = tokens.load(configurationID)?.attestation { return bound }
        if let attestation, clock().addingTimeInterval(60) < attestation.expiresAt { return attestation }
        let fresh = try await fetchAttestation()
        attestation = fresh
        return fresh
    }

    private func fetchAttestation() async throws -> LiveClientAttestation {
        let (key, response) = try await requireChannel().walletInstanceAttestation()
        let reply = try object(response)
        return try admitClientAttestation(key: key, compact: text(reply["wallet_instance_attestation"], limit: 32_768))
    }

    func admitClientAttestation(key: LiveUnitPopKey, compact: String) throws -> LiveClientAttestation {
        let expected = LiveCredentialWire.jwk(key.publicKey)
        let jwt = try compactJWS(compact)
        let claims = try object(WalletEncoding.decodeBase64URL(String(jwt.split(separator: ".")[1]), field: "attestation"))
        let clientID = try text(claims["sub"], limit: 256)
        // The attestation must confirm exactly this wallet's hardware instance key.
        let expiry = TimeInterval(try positiveInteger(claims["exp"], range: 1...Int64.max))
        guard let confirmed = (claims["cnf"] as? [String: Any])?["jwk"] as? [String: Any],
              expected.allSatisfy({ confirmed[$0.key] as? String == $0.value }),
              clock().timeIntervalSince1970 < expiry
        else { throw LiveWalletError.unexpectedResponse }
        return LiveClientAttestation(jwt: jwt, clientID: clientID, expiresAt: Date(timeIntervalSince1970: expiry), key: key)
    }

    private func clientAuthentication(_ attestation: LiveClientAttestation, audience: String) async throws -> [String: String] {
        ["OAuth-Client-Attestation": attestation.jwt,
         "OAuth-Client-Attestation-PoP": try await proofOfPossession(attestation, audience: audience)]
    }

    private func proofOfPossession(_ attestation: LiveClientAttestation, audience: String) async throws -> String {
        // Exactly these claims: the authorization server refuses any additional member.
        let input = try Self.signingInput(header: ["alg": "ES256", "typ": "oauth-client-attestation-pop+jwt"], claims: [
            "aud": audience, "iat": Int(clock().timeIntervalSince1970), "iss": attestation.clientID, "jti": Self.random(16),
        ])
        let signature = try await requireChannel().signUnitPop(key: attestation.key, payload: Data(input.utf8))
        return try Self.compactProof(input, signature: signature, publicKey: attestation.key.publicKey)
    }

    private func dpopProof(destination: String, accessToken: String?, alias: String) throws -> String {
        guard var url = URLComponents(string: destination), url.scheme?.lowercased() == "https",
              let host = url.host, url.user == nil, url.password == nil, url.fragment == nil
        else { throw LiveWalletError.unexpectedResponse }
        url.scheme = "https"
        url.host = host.lowercased()
        if url.port == 443 { url.port = nil }
        url.percentEncodedQuery = nil
        url.percentEncodedFragment = nil
        guard let htu = url.string else { throw LiveWalletError.unexpectedResponse }
        var claims: [String: Any] = ["htm": "POST", "htu": htu, "iat": Int(clock().timeIntervalSince1970),
                                     "jti": Self.random(16)]
        if let accessToken { claims["ath"] = try Self.digest(accessToken) }
        let publicKey = try dpopKey(alias: alias)
        let input = try Self.signingInput(header: [
            "alg": "ES256", "jwk": LiveCredentialWire.jwk(publicKey), "typ": "dpop+jwt",
        ], claims: claims)
        let signature = try keys.sign(alias: alias, payload: Data(input.utf8))
        return try Self.compactProof(input, signature: signature, publicKey: publicKey)
    }

    static func signingInput(header: [String: Any], claims: [String: Any]) throws -> String {
        try WalletEncoding.base64URL(CanonicalJSON.encode(header)) + "."
            + WalletEncoding.base64URL(CanonicalJSON.encode(claims))
    }

    static func compactProof(_ input: String, signature: Data, publicKey: WalletECPublicKey) throws -> String {
        guard signature.count == 64, WalletECDSA.verifyRaw(signature, data: Data(input.utf8), publicKey: publicKey)
        else { throw LiveWalletError.authorizationRequired }
        return input + "." + WalletEncoding.base64URL(signature)
    }

    private func replenishmentProof(_ material: PIDOAuthKeys, issuer: String, path: String, clientID: String) throws -> String {
        let publicKey = try dpopKey(alias: material.replenishmentAlias)
        let input = try Self.signingInput(header: [
            "alg": "ES256", "jwk": LiveCredentialWire.jwk(publicKey),
            "typ": "application/vnd.bg-open-wallet.proof-of-age-replenishment-dpop-proof+jwt",
        ], claims: [
            "aud": issuer, "client_id": clientID, "htm": "POST", "htu": "https://\(authorizationServer)\(path)",
            "iat": Int(clock().timeIntervalSince1970), "jti": Self.random(16),
            "ordinary_transaction_dpop_jkt": try Self.thumbprint(dpopKey(alias: material.ordinaryAlias)),
            "profile_id": "onboarding-synthetic-v1", Self.poaJKT: try Self.thumbprint(publicKey),
            "run_id": run, "scope": "proof_of_age_replenishment",
        ])
        return try Self.compactProof(input, signature: keys.sign(alias: material.replenishmentAlias, payload: Data(input.utf8)),
                                     publicKey: publicKey)
    }

    private func dpopKey(alias: String) throws -> WalletECPublicKey {
        if let key = keys.publicKey(alias: alias) { return key }
        guard alias == Self.dpopAlias else { throw LiveWalletError.authorizationRequired }
        return try keys.generate(alias: alias)
    }

    private func discardPending(_ material: PIDOAuthKeys?) throws {
        guard let material else { return }
        try updateJournal { journal in
            guard journal.pending[material.ordinaryAlias] != nil else { return }
            try keys.delete(alias: material.ordinaryAlias)
            try keys.delete(alias: material.replenishmentAlias)
            journal.pending.removeValue(forKey: material.ordinaryAlias)
        }
    }

    private func journal() throws -> PIDOAuthJournal {
        guard let oauthStorage else { return memoryJournal }
        guard var bytes = try oauthStorage.load(.pidOAuth) else { return PIDOAuthJournal() }
        defer { bytes.resetBytes(in: bytes.indices) }
        return try JSONDecoder().decode(PIDOAuthJournal.self, from: bytes)
    }

    private func updateJournal(_ change: (inout PIDOAuthJournal) throws -> Void) throws {
        var next = try journal()
        try change(&next)
        if let oauthStorage {
            var bytes = try JSONEncoder().encode(next)
            defer { bytes.resetBytes(in: bytes.indices) }
            try oauthStorage.save(bytes, partition: .pidOAuth)
        } else {
            memoryJournal = next
        }
    }

    private func requireChannel() throws -> any LiveCredentialAuthorizationChannel {
        guard let channel else { throw LiveWalletError.authorizationRequired }
        return channel
    }

    /// An advertised endpoint must be an https URL on the authorization server itself; returns its percent-encoded path (plus query when allowed).
    private func endpoint(_ value: Any?, allowQuery: Bool = false) throws -> String {
        let components = try authorizationServerResource(value, allowQuery: allowQuery)
        let path = components.percentEncodedPath
        guard path.hasPrefix("/"), !hasDotPathSegment(components)
        else { throw LiveWalletError.unexpectedResponse }
        return path + (components.percentEncodedQuery.map { "?\($0)" } ?? "")
    }

    private func positiveInteger(_ value: Any?, range: ClosedRange<Int64>) throws -> Int64 {
        let parsed = try LiveCredentialWire.integer(value)
        guard range.contains(parsed) else { throw LiveWalletError.unexpectedResponse }
        return parsed
    }

    private func authorizationServerResource(_ value: Any?, allowQuery: Bool = false) throws -> URLComponents {
        guard let components = URLComponents(string: try text(value)), components.scheme == "https",
              components.host?.lowercased() == authorizationServer, (components.port ?? 443) == 443,
              components.user == nil, components.password == nil,
              (allowQuery || components.percentEncodedQuery == nil), components.fragment == nil
        else { throw LiveWalletError.unexpectedResponse }
        return components
    }

    private func object(_ data: Data) throws -> [String: Any] {
        try LiveResponseJSON.object(data)
    }

    private func text(_ value: Any?, limit: Int = 2_048) throws -> String {
        guard let value = value as? String, (1...limit).contains(value.utf8.count) else { throw LiveWalletError.unexpectedResponse }
        try WalletEncoding.requireVisibleASCII(value, bytes: 1...limit, field: "authorization value")
        return value
    }

    private func compactJWS(_ value: Any?) throws -> String {
        guard let jws = value as? String, jws.utf8.count <= 32_768,
              fullyMatches(jws, "[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+")
        else { throw LiveWalletError.unexpectedResponse }
        return jws
    }

    static func random(_ count: Int) -> String {
        var generator = SystemRandomNumberGenerator()
        return WalletEncoding.base64URL(Data((0..<count).map { _ in UInt8.random(in: .min ... .max, using: &generator) }))
    }

    private static func digest(_ value: String) throws -> String {
        WalletEncoding.base64URL(try WalletCrypto.sha256(Data(value.utf8)))
    }

    /// RFC 7638 JWK SHA-256 thumbprint.
    static func thumbprint(_ key: WalletECPublicKey) throws -> String {
        let jwk = LiveCredentialWire.jwk(key)
        return try digest("{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"\(jwk["x"] ?? "")\",\"y\":\"\(jwk["y"] ?? "")\"}")
    }

    /// Form fields in name order: the token endpoint admits exactly that order.
    static func form(_ fields: [String: String]) -> Data {
        let allowed = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
        let escape = { (value: String) in value.addingPercentEncoding(withAllowedCharacters: allowed) ?? "" }
        return Data(fields.sorted { $0.key < $1.key }.map { escape($0.key) + "=" + escape($0.value) }
            .joined(separator: "&").utf8)
    }
}
