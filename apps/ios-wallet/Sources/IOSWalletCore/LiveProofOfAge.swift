import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// Runs the release-bound cover exchange and obtains Wallet Provider attestations through its trusted evidence adapter.
public protocol LiveProofOfAgeTransport: WalletHTTPTransport {
    func attest(runID: String, nonce: String, holders: [LiveHolderKey]) async throws -> (LiveClientAttestation, String)
}

func issueLiveProofOfAge(
    _ transport: any LiveProofOfAgeTransport, authorization: LiveWalletCredentialAuthorizer,
    keys: any LiveCredentialKeys, pool: PidBatchPool, grant persisted: PIDReplenishmentGrant,
    pidIssuer: String, attestationIssuer: String, statusOrigin: String, roots: [Data],
    clock: @Sendable () -> Date
) async throws -> WalletDocument {
    guard !roots.isEmpty else { throw LiveWalletError.trustRequired }
    let run = persisted.runID
    _ = try LiveCredentialWire.canonicalBase64URL(run, bytes: 16)
    func endpoint(_ issuer: String, _ path: String) throws -> URL {
        guard let resource = URL(string: issuer + path) else { throw LiveWalletError.unexpectedResponse }
        return resource
    }
    let nonceEndpoint = try endpoint(attestationIssuer, "/openid4vci/\(run)/nonce")
    let nonceFields = try await cover(transport, destination: nonceEndpoint,
        inner: Data(), requestSize: 16_384, responseSize: 16_384, requestType: nil)
    guard Set(nonceFields.keys) == ["c_nonce"], let nonce = nonceFields["c_nonce"] as? String
    else { throw LiveWalletError.unexpectedResponse }
    _ = try LiveCredentialWire.canonicalBase64URL(nonce, bytes: 32)

    let aliases = (0..<30).map { _ in "credential.poa." + UUID().uuidString.lowercased() }
    var committed = false
    defer {
        if !committed { for alias in aliases { try? keys.delete(alias: alias) } }
    }
    let holders = try aliases.map { LiveHolderKey(alias: $0, publicKey: try keys.generate(alias: $0)) }
    guard Set(holders.map(\.publicKey)).count == aliases.count,
          let first = holders.first else { throw LiveWalletError.insufficientKeyAssurance }
    let (wia, ka) = try await transport.attest(runID: run, nonce: nonce, holders: holders)
    _ = try compact(ka)
    guard clock() < wia.expiresAt else { throw LiveWalletError.authorizationRequired }

    let tokenEndpoint = try endpoint(pidIssuer, "/oauth/\(run)/token")
    let refreshBody = LiveWalletCredentialAuthorizer.form([
        "client_id": wia.clientID, "grant_type": "refresh_token",
        "refresh_token": persisted.refreshToken, "scope": poaScope,
    ])
    let tokenFields = try await cover(transport, destination: tokenEndpoint, inner: refreshBody,
        requestSize: 65_536, responseSize: 32_768, requestType: "application/x-www-form-urlencoded",
        headers: authorization.poaRefreshHeaders(persisted, attestation: wia, issuer: pidIssuer, destination: tokenEndpoint))
    guard Set(tokenFields.keys) == ["access_token", "refresh_token", "token_type", "expires_in", "scope"],
          tokenFields["token_type"] as? String == "DPoP", tokenFields["scope"] as? String == poaScope,
          let rotated = tokenFields["refresh_token"] as? String,
          (1...900).contains(try LiveCredentialWire.integer(tokenFields["expires_in"]))
    else { throw LiveWalletError.unexpectedResponse }
    let access = try compact(tokenFields["access_token"])
    try await authorization.rotatePoaRefreshToken(persisted, replacement: rotated)

    let grantEndpoint = try endpoint(pidIssuer, "/proof-of-age/v1/\(run)/derivation-grants")
    var generator = SystemRandomNumberGenerator()
    let requestID = WalletEncoding.base64URL(Data((0..<16).map { _ in UInt8.random(in: .min ... .max, using: &generator) }))
    let grantFields = try await cover(transport, destination: grantEndpoint, inner: CanonicalJSON.encode([
        "issuance_request_id": requestID, "ka_compact_jwt": ka, "ordered_target_public_keys": holders.map { LiveCredentialWire.jwk($0.publicKey) },
        "profile_id": "onboarding-synthetic-v1", "run_id": run, "wia_compact_jwt": wia.jwt,
    ] as [String: Any]), requestSize: 16_384, responseSize: 16_384,
        requestType: "application/vnd.bg-open-wallet.proof-of-age-derivation-grant-request.v1+json",
        responseType: "application/vnd.bg-open-wallet.proof-of-age-derivation-grant.v1+json",
        headers: authorization.poaHeaders(persisted, accessToken: access, destination: grantEndpoint))
    guard Set(grantFields.keys) == ["derivation_grant"] else { throw LiveWalletError.unexpectedResponse }
    let grant = try compact(grantFields["derivation_grant"])
    let issuanceEndpoint = try endpoint(attestationIssuer, "/openid4vci/\(run)/credential")
    let proof = try LiveCredentialWire.proof(keys: keys, alias: first.alias, publicKey: first.publicKey,
        keyAttestation: ka, audience: attestationIssuer, nonce: nonce, issuedAt: clock())
    let fields = try await cover(transport, destination: issuanceEndpoint, inner: CanonicalJSON.encode([
        "credential_configuration_id": "synthetic_proof_of_age_mdoc_v1", "proof_of_age_derivation_grant": grant,
        "proofs": ["jwt": [proof]],
    ] as [String: Any]), requestSize: 65_536, responseSize: 1_048_576, requestType: "application/json",
        headers: authorization.poaHeaders(persisted, accessToken: access, destination: issuanceEndpoint))
    guard fields["retirement_authorization_receipt"] as? String == "NONE",
          let rows = fields["credentials"] as? [[String: Any]], rows.count == holders.count
    else { throw LiveWalletError.unexpectedResponse }

    let now = clock()
    let age = MdocIssuerSignedVerifier.ageDocType
    let prefix = statusOrigin + "/poa/v1/\(run)/list-"
    var statusReferences: Set<String> = []
    let instances = try zip(rows, holders).map { row, holder in
        let encoded = try CanonicalJSON.string(row, "credential")
        let bytes = try WalletEncoding.decodeBase64URL(encoded, field: "proof-of-age mdoc")
        let verified = try MdocIssuerSignedVerifier.verify(bytes, trustedIssuerRoots: roots,
            expectedDeviceKey: holder.publicKey, admittedDocTypes: [age], now: now)
        guard let index = verified.statusIndex, (0..<16_384).contains(index), let uri = verified.statusURI,
              uri.hasPrefix(prefix), fullyMatches(String(uri.dropFirst(prefix.count)), "[1-9][0-9]*"),
              statusReferences.insert(uri + "#" + String(index)).inserted
        else { throw LiveWalletError.unexpectedResponse }
        return SingleUsePidInstance(instanceID: UUID().uuidString.lowercased(), keyAlias: holder.alias, statusIndex: Int(index),
            encodedCredential: bytes, validUntil: verified.validUntil, statusURI: uri)
    }
    guard let expiry = instances.map(\.validUntil).min() else { throw LiveWalletError.unexpectedResponse }
    try Task.checkCancellation()
    let count = try pool.addBatch(instances, verifiedPair: nil, agePack: true)
    committed = true
    return WalletDocument(id: "proof-of-age", kind: .age, issuer: attestationIssuer, issuedAt: now, expires: expiry,
                          formats: ["mso_mdoc"], receipt: nil, count: count, remainingCount: count)
}

private let poaScope = "proof_of_age_replenishment"
private let encoding = "bgow-pad-v1"

private func compact(_ value: Any?) throws -> String {
    guard let value = value as? String, value.utf8.count <= 32_768,
          fullyMatches(value, "[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+")
    else { throw LiveWalletError.unexpectedResponse }
    return value
}

private func cover(_ transport: any WalletHTTPTransport, destination: URL, inner: Data,
                   requestSize: Int, responseSize: Int, requestType: String?,
                   responseType: String = "application/json", headers: [String: String] = [:]) async throws -> [String: Any] {
    guard inner.count <= requestSize - 12 else { throw LiveWalletError.unexpectedResponse }
    var generator = SystemRandomNumberGenerator()
    let padding = Data((0..<(requestSize - 12 - inner.count)).map { _ in UInt8.random(in: .min ... .max, using: &generator) })
    var request = URLRequest(url: destination)
    request.httpMethod = "POST"
    request.httpBody = try BGOWPadV1.encode(inner: inner, exactSize: requestSize, padding: padding)
    request.setValue(requestType, forHTTPHeaderField: "Content-Type")
    request.setValue(encoding, forHTTPHeaderField: "Content-Encoding")
    request.setValue(encoding, forHTTPHeaderField: "Accept-Encoding")
    request.setValue(String(requestSize), forHTTPHeaderField: "Content-Length")
    request.setValue("no-store", forHTTPHeaderField: "Cache-Control")
    for (name, value) in headers { request.setValue(value, forHTTPHeaderField: name) }
    let response = try await transport.exchange(request, limit: responseSize)
    let encodings = response.headers.filter { $0.key.caseInsensitiveCompare("Content-Encoding") == .orderedSame }
    guard response.status == 200, response.mediaType == responseType, encodings.values.elementsEqual([encoding])
    else { throw LiveWalletError.unexpectedResponse }
    return try LiveResponseJSON.object(BGOWPadV1.decode(envelope: response.body, exactSize: responseSize))
}
