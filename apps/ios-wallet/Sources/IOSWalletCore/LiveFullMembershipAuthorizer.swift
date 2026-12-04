import Foundation

/// FULL membership uses a browser authorization code grant on the configured membership authorization server.
public actor LiveFullMembershipAuthorizer: LiveMembershipAuthorizer {
    static let scope = "synthetic-generic-attestation-v1"

    private let keys: any LiveCredentialKeys
    private let authorization: LiveWalletCredentialAuthorizer
    private let storage: any DemoWalletStorage
    private let signingKey: WalletECPublicKey
    private let issuer: String
    private let authorizationIssuer: String
    private let openBrowser: @Sendable (URL) async -> Bool
    private let clock: @Sendable () -> Date
    public let plannedTeardown: Date?
    private var browser: AsyncStream<URL>.Continuation?
    private var channel: MembershipAuthorizationChannel?

    private struct DeferredToken: Codable {
        let accessToken: String
        let keyAlias: String
        let expiresAt: Date
    }

    private var preparedToken: DeferredToken?
    private var preparedHolderThumbprints: [String] = []

    private struct Store: Codable {
        var deferredTokens: [String: DeferredToken]?
        var pendingAliases: [String: [String]]?
        var aliases: [String: String] = [:]
        var installed: [String: [String]] = [:]
    }

    public init(keys: any LiveCredentialKeys, runID: String, domains: LiveServiceDomains,
                storage: any DemoWalletStorage, signingKey: WalletECPublicKey,
                holderHardwareAttester: any LiveHolderHardwareAttester,
                openBrowser: @escaping @Sendable (URL) async -> Bool,
                plannedTeardown: Date? = nil,
                clock: @escaping @Sendable () -> Date = Date.init) {
        self.keys = keys
        self.storage = storage
        self.signingKey = signingKey
        self.openBrowser = openBrowser
        self.plannedTeardown = plannedTeardown
        self.clock = clock
        let host = LiveWalletService.membershipAuthorization.authority(in: domains)
        authorizationIssuer = "https://" + host
        issuer = domains.issuerIdentifier(LiveWalletService.membership.rawValue)
        authorization = LiveWalletCredentialAuthorizer(keys: keys, runID: runID, domains: domains,
            holderHardwareAttester: holderHardwareAttester, requiresHolderHardware: true, authorizationServerHost: host, clock: clock)
    }

    func bind(gateway: LiveWalletHTTPGateway) async {
        let bound = MembershipAuthorizationChannel(gateway: gateway)
        channel = bound
        await authorization.bind(channel: bound)
    }

    public func completeBrowser(_ callback: URL) async -> Bool {
        guard let browser, await authorization.recognizesMembershipCallback(callback) else { return false }
        browser.yield(callback)
        browser.finish()
        return true
    }

    public func authorize(offer: Data, nonce: String, mode: MembershipMode, destination: URL) async throws -> LiveMembershipProofs {
        guard browser == nil else { throw WalletIssue.invalidTransition }
        let fields = try LiveResponseJSON.object(offer)
        guard fields["credential_issuer"] as? String == issuer,
              fields["credential_configuration_ids"] as? [String] == [Self.scope],
              let grant = (fields["grants"] as? [String: Any])?["authorization_code"] as? [String: String],
              grant["authorization_server"] == authorizationIssuer, let issuerState = grant["issuer_state"]
        else { throw LiveWalletError.authorizationRequired }
        let aliases = (0..<(mode == .batch ? 2 : 1)).map { _ in "credential.membership." + UUID().uuidString.lowercased() }
        var issued = false
        defer {
            browser?.finish()
            browser = nil
            if !issued { for alias in aliases { try? keys.delete(alias: alias) } }
        }
        let holders = try aliases.map { LiveHolderKey(alias: $0, publicKey: try keys.generate(alias: $0)) }
        var attestations: [String] = []
        for holder in holders { attestations.append(try await authorization.keyAttestation(holders: [holder], nonce: nonce)) }
        let url = try await authorization.begin(configurationID: Self.scope, issuerState: issuerState, keyAttestations: attestations)
        let (callbacks, continuation) = AsyncStream<URL>.makeStream(bufferingPolicy: .bufferingOldest(1))
        browser = continuation
        let timeout = Task {
            try? await Task.sleep(for: .seconds(300))
            continuation.finish()
        }
        defer { timeout.cancel() }
        guard await openBrowser(url) else { throw LiveWalletError.authorizationRequired }
        var iterator = callbacks.makeAsyncIterator()
        guard let callback = await iterator.next(), try await authorization.complete(callback: callback) == Self.scope
        else { throw LiveWalletError.authorizationRequired }
        let token = try await authorization.membershipToken()
        let now = clock()
        let proofs = try zip(holders, attestations).map { holder, attestation in
            try LiveCredentialWire.proof(keys: keys, alias: holder.alias, publicKey: holder.publicKey,
                keyAttestation: attestation, audience: issuer, nonce: nonce, issuedAt: now)
        }
        var stored = try load()
        for holder in holders { stored.aliases[try holder.publicKey.rfc7638Thumbprint] = holder.alias }
        try save(stored)
        let headers = try await authorization.headers(configurationID: Self.scope, destination: destination.absoluteString)
        let wia = try await authorization.clientAttestation(configurationID: Self.scope)
        if mode == .deferred {
            let cappedExpires = min(token.expiresAt, now.addingTimeInterval(900))
            preparedToken = DeferredToken(accessToken: token.accessToken,
                keyAlias: token.pidKeys?.ordinaryAlias ?? LiveWalletCredentialAuthorizer.dpopAlias,
                expiresAt: cappedExpires)
            preparedHolderThumbprints = try holders.map { try $0.publicKey.rfc7638Thumbprint }
        }
        issued = true
        let effectiveExpires = mode == .deferred ? min(token.expiresAt, now.addingTimeInterval(900)) : token.expiresAt
        return LiveMembershipProofs(accessToken: headers.accessToken, dpop: headers.dpop, attestation: wia,
            credentialProofs: proofs, expiresIn: Int(effectiveExpires.timeIntervalSince(now)), tokenReceivedAt: now,
            deferredAuthorizationReference: mode == .deferred ? try tokenReference(headers.accessToken) : nil)
    }

    public func authorizeDeferred(reference: String, authorizationReference: String, destination: URL) async throws ->
        (accessToken: String, dpop: String) {
        var state = try load()
        guard let token = state.deferredTokens?[reference] else {
            throw LiveWalletError.authorizationRequired
        }
        let now = clock()
        if now >= token.expiresAt {
            state.deferredTokens = (state.deferredTokens ?? [:]).filter { $0.value.expiresAt > now }
            try save(state)
            throw LiveWalletError.authorizationRequired
        }
        guard try tokenReference(token.accessToken) == authorizationReference else {
            throw LiveWalletError.authorizationRequired
        }
        return try await authorization.deferredMembershipHeaders(accessToken: token.accessToken,
            alias: token.keyAlias, destination: destination)
    }

    public func bindDeferred(reference: String, authorizationReference: String) async throws {
        guard let token = preparedToken, clock() < token.expiresAt,
              try tokenReference(token.accessToken) == authorizationReference
        else { throw LiveWalletError.authorizationRequired }
        var state = try load()
        var tokens = (state.deferredTokens ?? [:]).filter { $0.value.expiresAt > clock() }
        guard tokens[reference] == nil else { throw LiveWalletError.authorizationRequired }
        tokens[reference] = token
        state.deferredTokens = tokens
        var pendingAliases = state.pendingAliases ?? [:]
        if !preparedHolderThumbprints.isEmpty {
            pendingAliases[reference] = preparedHolderThumbprints
        }
        state.pendingAliases = pendingAliases
        try save(state)
        preparedToken = nil
        preparedHolderThumbprints = []
    }

    public func credentialSigningKey(issuer: FullIssuer, keyID: String) throws -> WalletECPublicKey {
        guard issuer == .membershipA, try keyID == "membership-credential-signer." +
            WalletEncoding.base64URL(WalletCrypto.sha256(signingKey.spkiDER)) else { throw LiveWalletError.trustRequired }
        return signingKey
    }

    public func hasInstalled(transactionID: String) throws -> Bool { try load().installed[transactionID] != nil }

    public func install(transactionID: String, credentials: [String], catalogue: AdmittedCatalogueSnapshot) throws {
        guard let teardown = plannedTeardown else { throw LiveWalletError.trustRequired }
        let now = clock()
        guard now < teardown else { throw WalletIssue.requestExpired }
        var stored = try load()
        if let prior = stored.installed[transactionID] {
            guard prior == credentials else { throw WalletIssue.invalidSignature }
            return
        }
        let teardownEpoch = Int64(teardown.timeIntervalSince1970)
        for credential in credentials {
            let jws = credential.prefix { $0 != "~" }.split(separator: ".").map(String.init)
            guard jws.count == 3 else { throw WalletIssue.invalidSignature }
            let claims = try LiveResponseJSON.object(WalletEncoding.decodeBase64URL(jws[1], field: "credential claims"))
            let exp = try LiveCredentialWire.integer(claims["exp"])
            guard exp <= teardownEpoch else { throw WalletIssue.invalidSignature }
            guard let jwk = (claims["cnf"] as? [String: Any])?["jwk"] as? [String: String],
                  let x = jwk["x"], let y = jwk["y"] else { throw WalletIssue.invalidSignature }
            let holder = try WalletECDSA.publicKey(x: WalletEncoding.decodeBase64URL(x, field: "x"),
                                                   y: WalletEncoding.decodeBase64URL(y, field: "y"))
            let thumbprint = try holder.rfc7638Thumbprint
            guard let alias = stored.aliases[thumbprint], keys.publicKey(alias: alias) == holder else { throw WalletIssue.invalidSignature }
        }
        stored.installed[transactionID] = credentials
        stored.deferredTokens?.removeValue(forKey: transactionID)
        stored.pendingAliases?.removeValue(forKey: transactionID)
        try save(stored)
    }

    func remove(transactionID: String, pendingHolderKeys: [[String: String]] = []) throws {
        var state = try load()
        var thumbprintsToDelete: Set<String> = []
        for credential in state.installed[transactionID] ?? [] {
            let parts = credential.prefix { $0 != "~" }.split(separator: ".").map(String.init)
            guard parts.count == 3 else { throw WalletIssue.invalidSignature }
            let claims = try LiveResponseJSON.object(WalletEncoding.decodeBase64URL(parts[1], field: "credential claims"))
            guard let jwk = (claims["cnf"] as? [String: Any])?["jwk"] as? [String: String],
                  let x = jwk["x"], let y = jwk["y"] else { throw WalletIssue.invalidSignature }
            let key = try WalletECDSA.publicKey(x: WalletEncoding.decodeBase64URL(x, field: "x"),
                                                y: WalletEncoding.decodeBase64URL(y, field: "y"))
            thumbprintsToDelete.insert(try key.rfc7638Thumbprint)
        }
        for thumbprint in state.pendingAliases?[transactionID] ?? [] {
            thumbprintsToDelete.insert(thumbprint)
        }
        for jwk in pendingHolderKeys {
            if let x = jwk["x"], let y = jwk["y"],
               let xBytes = try? WalletEncoding.decodeBase64URL(x, field: "x"),
               let yBytes = try? WalletEncoding.decodeBase64URL(y, field: "y"),
               let key = try? WalletECDSA.publicKey(x: xBytes, y: yBytes),
               let thumbprint = try? key.rfc7638Thumbprint {
                thumbprintsToDelete.insert(thumbprint)
            }
        }
        for thumbprint in thumbprintsToDelete {
            if let alias = state.aliases[thumbprint] {
                try keys.delete(alias: alias)
                state.aliases.removeValue(forKey: thumbprint)
            }
        }
        state.installed.removeValue(forKey: transactionID)
        state.deferredTokens?.removeValue(forKey: transactionID)
        state.pendingAliases?.removeValue(forKey: transactionID)
        try save(state)
    }

    private func tokenReference(_ accessToken: String) throws -> String {
        WalletEncoding.base64URL(try WalletCrypto.sha256(Data(accessToken.utf8)))
    }

    private func load() throws -> Store {
        guard let bytes = try storage.load(.liveMembershipCredentials) else { return Store() }
        return try JSONDecoder().decode(Store.self, from: bytes)
    }

    private func save(_ store: Store) throws {
        var bytes = try JSONEncoder().encode(store)
        defer { bytes.eraseWalletBytes() }
        try storage.save(bytes, partition: .liveMembershipCredentials)
    }
}

/// Delegates shared Wallet Provider operations to the active gateway and OAuth to the FULL origin.
private final class MembershipAuthorizationChannel: LiveCredentialAuthorizationChannel, @unchecked Sendable {
    private weak var gateway: LiveWalletHTTPGateway?

    init(gateway: LiveWalletHTTPGateway) { self.gateway = gateway }

    private func liveGateway() throws -> LiveWalletHTTPGateway {
        guard let gateway else { throw LiveWalletError.authorizationRequired }
        return gateway
    }

    func authorizationServerGet(path: String) async throws -> Data {
        try await liveGateway().membershipAuthorizationGet(path: path)
    }

    func authorizationServerPost(path: String, form: Data, headers: [String: String]) async throws -> Data {
        try await authorizationServerForm(path: path, form: form, headers: headers).body
    }

    func authorizationServerForm(path: String, form: Data, headers: [String: String]) async throws -> WalletHTTPResponse {
        try await liveGateway().membershipAuthorizationForm(path: path, form: form, headers: headers)
    }

    func walletInstanceAttestation() async throws -> (key: LiveUnitPopKey, response: Data) {
        try await liveGateway().walletInstanceAttestation()
    }

    func signUnitPop(key: LiveUnitPopKey, payload: Data) async throws -> Data {
        try await liveGateway().signUnitPop(key: key, payload: payload)
    }

    func holderKeyAttestation(request: @Sendable (LiveHolderAttestationContext) async throws -> Data) async throws -> Data {
        try await liveGateway().holderKeyAttestation(request: request)
    }
}
