import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
import Testing
@testable import IOSWalletCore

// Round-2 regressions: live OpenID4VCI issuance (batch PID, mDL, EHIC) with holder-side
// verification and encrypted storage, live wallet-owned proximity engagement, scanned engagement
// URI validation and the runtime demo-mode boundary.

private let fixtureRunID = "run-1"
private let pidIssuer = "https://pid.bg-open-wallet.test"
private let attestIssuer = "https://attest.bg-open-wallet.test"

private func json(_ value: Any) -> Data {
    (try? JSONSerialization.data(withJSONObject: value, options: [.sortedKeys, .withoutEscapingSlashes])) ?? Data()
}

private func object(_ data: Data) -> [String: Any] {
    ((try? JSONSerialization.jsonObject(with: data)) as? [String: Any]) ?? [:]
}

private func jwt(_ header: [String: Any], _ payload: [String: Any], sign: (Data) throws -> Data) throws -> String {
    try jwt(json(header), json(payload), sign: sign)
}

private func jwt(_ header: Data, _ payload: Data, sign: (Data) throws -> Data) throws -> String {
    let input = WalletEncoding.base64URL(header) + "." + WalletEncoding.base64URL(payload)
    return input + "." + WalletEncoding.base64URL(try sign(Data(input.utf8)))
}

private struct GrantedAuthorizer: LiveCredentialAuthorizer {
    var keyAttestationPadding = 0

    func runID() async throws -> String { fixtureRunID }
    func headers(configurationID: String, destination: String) async throws -> (accessToken: String, dpop: String) {
        let dpop = WalletEncoding.base64URL(json(["typ": "dpop+jwt"])) + "." +
            WalletEncoding.base64URL(json(["htm": "POST", "htu": destination, "jti": configurationID])) + ".c2ln"
        return ("access-token", dpop)
    }
    func clientAttestation(configurationID: String) async throws -> String { "wia.header.sig" }
    func keyAttestation(holders: [LiveHolderKey], nonce: String) async throws -> String {
        "key-attestation-\(holders.count)-\(nonce)" + String(repeating: "a", count: keyAttestationPadding)
    }
}

private enum Tamper {
    case none, foreignIssuer, shortBatch, wrongDeviceKey, editedDisclosure, statusMismatch
    case pidStatusIndex, pidStatusURI, pidStatusMissing, canonicallyEquivalentStatusURI
}

enum EHICJSONPart: CaseIterable {
    case header, payload, disclosure
}

enum WireJSONFault: CaseIterable {
    case duplicateMember, bom

    func corrupt(_ data: Data, duplicating member: String) -> Data {
        switch self {
        case .duplicateMember:
            Data(data.dropLast()) + Data(",\(member)}".utf8)
        case .bom:
            Data([0xEF, 0xBB, 0xBF]) + data
        }
    }
}

/// In-process PID issuer + attestation provider. It verifies every `openid4vci-proof+jwt` and
/// issues real signed credentials bound to the presented keys (unless told to tamper).
private actor IssuerFixture: WalletHTTPTransport {
    nonisolated let domains: LiveServiceDomains
    let mdoc: TestMdocIssuer
    private let nonceInProfile: Bool
    private let explicitExtendedPort: Bool
    private let extendedEndpointPrefix: String
    private let endpointQuery: String
    private var pidHost: String { LiveWalletService.pid.authority(in: domains) }
    private var attestHost: String { LiveWalletService.attestation.authority(in: domains) }
    private var pidIssuer: String { "https://" + pidHost }
    private var pidEndpointBase: String { "https://" + pidHost + (explicitPIDPort ? ":443" : "") }
    private var attestIssuer: String { "https://" + attestHost }
    private var advertisedAttestIssuer: String { attestIssuer + (explicitExtendedPort ? ":443" : "") }
    var advertisedAttestAudience: String { advertisedAttestIssuer }
    private var extendedNoncePath: String {
        nonceInProfile ? "\(extendedEndpointPrefix)/extended/nonce" : "/advertised/extended/nonce"
    }
    let ehicSigner: TestMdocIssuer
    let foreign: TestMdocIssuer
    var tamper: Tamper = .none
    private var ehicJSONFault: (EHICJSONPart, WireJSONFault)?
    private(set) var paths: [String] = []
    private(set) var rawRequestURLs: [String] = []
    private(set) var proofAudiences: [String] = []
    private(set) var proofCount = 0
    private(set) var pidBatchRequestBytes: [Int] = []
    private var batches = 0
    private var advertiseMobileNonce = true
    private var explicitPIDPort = false
    private var pidIssuerOverride: String?
    private var pidNonceEndpoint: String?
    private var pidNonce: String?
    private var pidNonceResponse: Data?
    private var advertisedPIDBatchSize: Int? = LiveWalletHTTPGateway.defaultPIDBatch
    private var advertiseBatchMetadata = true
    private var rawBatchMetadataOverride: Data?
    private var rejectKeyAssurance = false

    init(domains: LiveServiceDomains = .synthetic, nonceInProfile: Bool = false, explicitExtendedPort: Bool = false,
         extendedEndpointPrefix: String = "/openid4vci/\(fixtureRunID)", endpointQuery: String = "") throws {
        self.domains = domains
        self.nonceInProfile = nonceInProfile
        self.explicitExtendedPort = explicitExtendedPort
        self.extendedEndpointPrefix = extendedEndpointPrefix
        self.endpointQuery = endpointQuery
        mdoc = try TestMdocIssuer()
        ehicSigner = try TestMdocIssuer(documentSignerEKU: false, sanDNSNames: [LiveWalletService.attestation.authority(in: domains)])
        foreign = try TestMdocIssuer(sanDNSNames: [LiveWalletService.attestation.authority(in: domains)])
    }

    var roots: [Data] { [mdoc.rootDER, ehicSigner.rootDER] }

    func set(_ tamper: Tamper) { self.tamper = tamper }

    func corruptEHIC(_ part: EHICJSONPart, with fault: WireJSONFault) { ehicJSONFault = (part, fault) }

    func configurePIDNonce(mobile: Bool, endpoint: String? = nil, batchSize: Int? = LiveWalletHTTPGateway.defaultPIDBatch,
                           advertiseBatch: Bool = true, rawBatchMetadata: Data? = nil, explicitPort: Bool = false,
                           issuerOverride: String? = nil) {
        advertiseMobileNonce = mobile
        explicitPIDPort = explicitPort
        pidNonceEndpoint = endpoint
        advertisedPIDBatchSize = batchSize
        advertiseBatchMetadata = advertiseBatch
        rawBatchMetadataOverride = rawBatchMetadata
        pidIssuerOverride = issuerOverride
    }

    func signPIDNonce(padding: Int) throws -> Int {
        let token = try jwt(["alg": "ES256"], ["jti": String(repeating: "a", count: padding)]) {
            try WalletECDSA.signRaw($0, with: mdoc.key)
        }
        pidNonce = token
        return token.utf8.count
    }

    func overridePIDNonceResponse(_ data: Data) { pidNonceResponse = data }

    func requireHigherKeyAssurance() { rejectKeyAssurance = true }

    func exchange(_ request: URLRequest, limit: Int) async throws -> WalletHTTPResponse {
        guard let url = request.url, let host = url.host else { throw WalletIssue.liveUnavailable }
        let path = URLComponents(url: url, resolvingAgainstBaseURL: false)?.percentEncodedPath ?? url.path
        if host == attestHost, explicitExtendedPort, url.port != nil { throw WalletIssue.invalidSignature }
        paths.append(host + path)
        rawRequestURLs.append(url.absoluteString)
        let ok = { (body: Any) in WalletHTTPResponse(status: 200, contentType: "application/json", body: json(body)) }
        switch (host, path) {
        case (pidHost, "/.well-known/openid-credential-issuer"):
            if let rawBatchMetadataOverride {
                return WalletHTTPResponse(status: 200, contentType: "application/json", body: rawBatchMetadataOverride)
            }
            var metadata: [String: Any] = ["credential_issuer": pidIssuerOverride ?? pidIssuer,
                                            "nonce_endpoint": pidEndpointBase + "/advertised/nonce" + endpointQuery]
            if advertiseMobileNonce {
                metadata["mobile_nonce_endpoint"] = pidNonceEndpoint ?? pidEndpointBase + "/advertised/mobile-nonce" + endpointQuery
            }
            if advertiseBatchMetadata, let advertisedPIDBatchSize {
                metadata["batch_credential_issuance"] = ["batch_size": advertisedPIDBatchSize]
            }
            return ok(metadata)
        case (pidHost, "/advertised/mobile-nonce"), (pidHost, "/advertised/nonce"):
            guard request.httpMethod == "POST", request.httpBody?.isEmpty == true else { throw WalletIssue.invalidSignature }
            if let pidNonceResponse {
                return WalletHTTPResponse(status: 200, contentType: "application/json", body: pidNonceResponse)
            }
            return ok(["c_nonce": pidNonce ?? "nonce-\(paths.count)"])
        case (attestHost, extendedNoncePath):
            guard request.httpMethod == "POST", request.httpBody?.isEmpty == true,
                  request.value(forHTTPHeaderField: "Content-Type") == nil,
                  request.value(forHTTPHeaderField: "Authorization") == nil
            else { throw WalletIssue.invalidSignature }
            return ok(["c_nonce": "nonce-\(paths.count)"])
        case (pidHost, "/openid4vci/\(fixtureRunID)/pid-batch-credential"):
            pidBatchRequestBytes.append(request.httpBody?.count ?? 0)
            if rejectKeyAssurance {
                return WalletHTTPResponse(status: 403, contentType: "application/json",
                                          body: json(["error": "INSUFFICIENT_KEY_ASSURANCE"]))
            }
            return ok(try pidBatch(request, nonce: pidNonce ?? lastNonce()))
        case (attestHost, "/openid4vci/\(fixtureRunID)/extended-credential-configurations"):
            var metadata: [String: Any] = [
                "credential_issuer": advertisedAttestIssuer,
                "mdl_credential_endpoint": "\(advertisedAttestIssuer)\(extendedEndpointPrefix)/mdl-credential\(endpointQuery)",
                "ehic_credential_endpoint": "\(advertisedAttestIssuer)\(extendedEndpointPrefix)/ehic-credential\(endpointQuery)",
                "credential_configurations_supported": [
                    MdocIssuerSignedVerifier.mdlDocType: ["format": "mso_mdoc"],
                    "eu.europa.ec.eudi.ehic.1": ["format": "dc+sd-jwt"],
                ],
            ]
            if nonceInProfile { metadata["nonce_endpoint"] = advertisedAttestIssuer + extendedNoncePath + endpointQuery }
            return ok(metadata)
        case (attestHost, "/.well-known/openid-credential-issuer"):
            return ok(["credential_issuer": advertisedAttestIssuer, "nonce_endpoint": advertisedAttestIssuer + extendedNoncePath + endpointQuery])
        case (attestHost, "\(extendedEndpointPrefix)/mdl-credential"):
            return ok(try mdl(request, nonce: lastNonce()))
        case (attestHost, "\(extendedEndpointPrefix)/ehic-credential"):
            return ok(try ehic(request, nonce: lastNonce()))
        default:
            return WalletHTTPResponse(status: 404, contentType: "application/json", body: json(["error": "not_found"]))
        }
    }

    private func lastNonce() -> String { "nonce-\(paths.count - 1)" }

    /// Verifies DPoP headers, then each proof's signature, `aud` and `nonce`; returns the bound keys.
    private func provenKeys(_ request: URLRequest, audience: String, nonce: String, configuration: String) throws -> [WalletECPublicKey] {
        guard request.value(forHTTPHeaderField: "Authorization") == "DPoP access-token",
              request.value(forHTTPHeaderField: "DPoP") != nil,
              let body = request.httpBody,
              object(body)["credential_configuration_id"] as? String == configuration,
              let proofs = (object(body)["proofs"] as? [String: Any])?["jwt"] as? [String]
        else { throw WalletIssue.invalidSignature }
        return try proofs.map { proof in
            let parts = proof.split(separator: ".").map(String.init)
            let header = object(try WalletEncoding.decodeBase64URL(parts[0], field: "h"))
            let payload = object(try WalletEncoding.decodeBase64URL(parts[1], field: "p"))
            guard header["typ"] as? String == "openid4vci-proof+jwt", header["key_attestation"] is String,
                  let jwk = header["jwk"] as? [String: String], let x = jwk["x"], let y = jwk["y"],
                  payload["aud"] as? String == audience, payload["nonce"] as? String == nonce
            else { throw WalletIssue.invalidSignature }
            let key = try WalletECDSA.publicKey(x: WalletEncoding.decodeBase64URL(x, field: "x"),
                                                y: WalletEncoding.decodeBase64URL(y, field: "y"))
            guard WalletECDSA.verifyRaw(try WalletEncoding.decodeBase64URL(parts[2], field: "s"),
                                        data: Data("\(parts[0]).\(parts[1])".utf8), publicKey: key)
            else { throw WalletIssue.invalidSignature }
            proofAudiences.append(audience)
            proofCount += 1
            return key
        }
    }

    private func pidBatch(_ request: URLRequest, nonce: String) throws -> [String: Any] {
        guard request.value(forHTTPHeaderField: "OAuth-Client-Attestation") == "wia.header.sig"
        else { throw WalletIssue.invalidSignature }
        var keys = try provenKeys(request, audience: pidIssuer, nonce: nonce, configuration: "bgow_pid_mdoc")
        if tamper == .shortBatch { keys.removeLast() }
        batches += 1
        let batch = batches
        let other = try WalletECDSA.generate().publicKey
        let credentials = try keys.enumerated().map { index, key -> [String: Any] in
            let signer = tamper == .foreignIssuer && index == 0 ? foreign : mdoc
            let bound = tamper == .wrongDeviceKey && index == 0 ? other : key
            let statusURI = "https://status.bg-open-wallet.test/pid"
            let status: (Int64, String)? = tamper == .pidStatusMissing ? nil : (Int64(index), statusURI)
            return [
                "instance_id": "pid-\(batch)-\(index)", "max_uses": 1,
                "status_index": tamper == .pidStatusIndex && index == 0 ? index + 1 : index,
                "status_uri": tamper == .pidStatusURI && index == 0 ? statusURI + "/other" : statusURI,
                "credential": try signer.issuerSigned(deviceKey: bound, status: status).base64EncodedString(),
            ]
        }
        return ["batch_id": "batch-1", "format": "mso_mdoc", "single_use": true,
                "issued_count": credentials.count, "credentials": credentials]
    }

    private func mdl(_ request: URLRequest, nonce: String) throws -> [String: Any] {
        let key = try provenKeys(request, audience: advertisedAttestIssuer, nonce: nonce,
                                 configuration: MdocIssuerSignedVerifier.mdlDocType)[0]
        let signer = tamper == .foreignIssuer ? foreign : mdoc
        let (signedURI, replyURI) = statusURIs("mdl")
        let credential = try signer.issuerSigned(
            docType: MdocIssuerSignedVerifier.mdlDocType, namespace: "org.iso.18013.5.1",
            elements: [("family_name", CborEncoding.text("Example"))],
            deviceKey: tamper == .wrongDeviceKey ? try WalletECDSA.generate().publicKey : key,
            status: (7, signedURI))
        return ["format": "mso_mdoc", "doctype": MdocIssuerSignedVerifier.mdlDocType,
                "credential": credential.base64EncodedString(),
                "status": ["idx": tamper == .statusMismatch ? 8 : 7, "uri": replyURI]]
    }

    private func ehic(_ request: URLRequest, nonce: String) throws -> [String: Any] {
        let key = try provenKeys(request, audience: advertisedAttestIssuer, nonce: nonce, configuration: "eu.europa.ec.eudi.ehic.1")[0]
        let disclosures = ["holder_name", "card_number"].map { name in
            let salt = WalletEncoding.base64URL(Data(repeating: 7, count: 16))
            var bytes = json([salt, name, "value-" + name])
            if let (part, fault) = ehicJSONFault, part == .disclosure, name == "holder_name" {
                if fault == .duplicateMember {
                    bytes = Data(#"["\#(salt)","\#(name)",{"value":"same","value":"same"}]"#.utf8)
                } else {
                    bytes = Data([0xEF, 0xBB, 0xBF]) + bytes
                }
            }
            return WalletEncoding.base64URL(bytes)
        }
        let digests = try disclosures.map { WalletEncoding.base64URL(try WalletCrypto.sha256(Data($0.utf8))) }
        let now = Int(Date().timeIntervalSince1970)
        let signer = tamper == .foreignIssuer ? foreign : ehicSigner
        let (signedURI, replyURI) = statusURIs("ehic")
        var header = json(["alg": "ES256", "typ": "dc+sd-jwt", "x5c": [signer.leafDER.base64EncodedString()]])
        var payload = json(["iss": advertisedAttestIssuer, "vct": "eu.europa.ec.eudi.ehic.1", "_sd_alg": "sha-256", "_sd": digests,
             "iat": now - 60, "exp": now + 86_400,
             "cnf": ["jwk": LiveCredentialWire.jwk(tamper == .wrongDeviceKey ? try WalletECDSA.generate().publicKey : key)],
             "status": ["status_list": ["idx": 3, "uri": signedURI]]] as [String: Any])
        if let (part, fault) = ehicJSONFault {
            if part == .header { header = fault.corrupt(header, duplicating: #""alg":"ES256""#) }
            if part == .payload { payload = fault.corrupt(payload, duplicating: #""_sd_alg":"sha-256""#) }
        }
        let token = try jwt(header, payload) { try WalletECDSA.signRaw($0, with: signer.key) }
        var presented = disclosures
        if tamper == .editedDisclosure {
            presented[0] = WalletEncoding.base64URL(json([WalletEncoding.base64URL(Data(repeating: 7, count: 16)),
                                                         "holder_name", "edited"]))
        }
        return ["format": "dc+sd-jwt", "vct": "eu.europa.ec.eudi.ehic.1",
                "credential": token + "~" + presented.joined(separator: "~") + "~",
                "status": ["idx": 3, "uri": replyURI]]
    }

    private func statusURIs(_ kind: String) -> (String, String) {
        let baseURI = "https://status.bg-open-wallet.test/\(kind)"
        guard tamper == .canonicallyEquivalentStatusURI else { return (baseURI, baseURI) }
        return (baseURI + "/café", baseURI + "/cafe\u{0301}")
    }
}

private func liveGateway(_ fixture: IssuerFixture, keys: MemoryCredentialKeys, pool: PidBatchPool,
                         storage: MemoryWalletStorage, roots: [Data], eaaRoots: [Data]? = nil,
                         authorizer: (any LiveCredentialAuthorizer)? = GrantedAuthorizer()) -> LiveWalletHTTPGateway {
    LiveWalletHTTPGateway(transport: fixture, domains: fixture.domains, storage: storage, credentialAuthorizer: authorizer,
                          credentialKeys: keys, pidBatchPool: pool, issuerTrustRoots: roots,
                          eaaIssuerTrustRoots: eaaRoots ?? roots)
}

@Test func round2PidBatchIssuesVerifiedSingleUseInstancesBoundToFreshHardwareKeys() async throws {
    let fixture = try IssuerFixture()
    let keys = MemoryCredentialKeys()
    let pool = PidBatchPool(lowWaterMark: 0)
    let gateway = liveGateway(fixture, keys: keys, pool: pool, storage: MemoryWalletStorage(), roots: await fixture.roots)

    #expect(try await gateway.issuePIDBatch(count: 3) == 3)
    #expect(pool.remainingCount == 3)
    #expect(keys.liveAliases.count == 3)
    #expect(keys.deletedAliases.isEmpty)
    #expect(await fixture.proofCount == 3)
    let documents = await gateway.snapshot().documents
    #expect(documents.map(\.kind) == [.pid])
    #expect(documents.first?.remainingCount == 3)
    #expect(documents.first?.issuer == pidIssuer)

    // The standard live PID flow issues the default batch through the same verified path.
    #expect(try await gateway.beginPID(.standard) == .active)
    #expect(pool.remainingCount == 3 + LiveWalletHTTPGateway.defaultPIDBatch)
}

@Test func round2PidBatchRefusesForgedOrIncompleteBatchesAndDestroysEveryFreshKey() async throws {
    for tamper in [Tamper.foreignIssuer, .shortBatch, .wrongDeviceKey, .pidStatusIndex, .pidStatusURI, .pidStatusMissing] {
        let fixture = try IssuerFixture()
        await fixture.set(tamper)
        let keys = MemoryCredentialKeys()
        let pool = PidBatchPool(lowWaterMark: 0)
        let gateway = liveGateway(fixture, keys: keys, pool: pool, storage: MemoryWalletStorage(), roots: await fixture.roots)
        await #expect(throws: (any Error).self) { try await gateway.issuePIDBatch(count: 3) }
        #expect(pool.remainingCount == 0)
        #expect(keys.liveAliases.isEmpty)
        #expect(keys.deletedAliases.count == 3)
        #expect(await gateway.snapshot().documents.isEmpty)
    }
}

@Test func pidBatchAcceptsExplicitDefaultPortAndHonorsIssuerBatchLimit() async throws {
    let fixture = try IssuerFixture()
    let keys = MemoryCredentialKeys()
    let pool = PidBatchPool(lowWaterMark: 0)
    let gateway = liveGateway(fixture, keys: keys, pool: pool, storage: MemoryWalletStorage(), roots: await fixture.roots)
    await fixture.configurePIDNonce(mobile: true, batchSize: 2, explicitPort: true)
    #expect(try await gateway.issuePIDBatch(count: 12) == 2)
    #expect(await fixture.paths.filter { $0.contains("/advertised/") } == [
        "pid.bg-open-wallet.test/advertised/mobile-nonce",
    ])
    #expect(keys.liveAliases.count == 2)
}

@Test func credentialNonceRejectsDuplicateMembersBeforeGeneratingKeys() async throws {
    let fixture = try IssuerFixture()
    await fixture.overridePIDNonceResponse(Data(#"{"c_nonce":"first","c_nonce":"second"}"#.utf8))
    let keys = MemoryCredentialKeys()
    let gateway = liveGateway(fixture, keys: keys, pool: PidBatchPool(lowWaterMark: 0),
                              storage: MemoryWalletStorage(), roots: await fixture.roots)
    await #expect(throws: LiveWalletError.unexpectedResponse) { try await gateway.issuePIDBatch(count: 1) }
    #expect(keys.liveAliases.isEmpty)
    #expect(await fixture.proofCount == 0)
}

@Test func pidBatchChecksSerializedSizeBeforePosting() async throws {
    let fixture = try IssuerFixture()
    let withinLimit = liveGateway(fixture, keys: MemoryCredentialKeys(), pool: PidBatchPool(lowWaterMark: 0),
                                  storage: MemoryWalletStorage(), roots: await fixture.roots,
                                  authorizer: GrantedAuthorizer(keyAttestationPadding: 96_000))
    #expect(try await withinLimit.issuePIDBatch(count: 1) == 1)
    let posted = await fixture.pidBatchRequestBytes
    let size = try #require(posted.first)
    #expect((128_000...131_072).contains(size))

    let keys = MemoryCredentialKeys()
    let oversized = liveGateway(fixture, keys: keys, pool: PidBatchPool(lowWaterMark: 0),
                                 storage: MemoryWalletStorage(), roots: await fixture.roots,
                                 authorizer: GrantedAuthorizer(keyAttestationPadding: 100_000))
    await #expect(throws: LiveWalletError.unexpectedResponse) { try await oversized.issuePIDBatch(count: 1) }
    #expect(await fixture.pidBatchRequestBytes == posted)
    #expect(keys.liveAliases.isEmpty && keys.deletedAliases.count == 1)
}

@Test func pidBatchRequiresMobileNonceBeforeRequestingANonceOrGeneratingKeys() async throws {
    let fixture = try IssuerFixture()
    let keys = MemoryCredentialKeys()
    let gateway = liveGateway(fixture, keys: keys, pool: PidBatchPool(lowWaterMark: 0),
                              storage: MemoryWalletStorage(), roots: await fixture.roots)
    await fixture.configurePIDNonce(mobile: false)
    await #expect(throws: LiveWalletError.missingMobileNonceEndpoint) { try await gateway.issuePIDBatch(count: 1) }
    #expect(await fixture.paths == ["pid.bg-open-wallet.test/.well-known/openid-credential-issuer"])
    #expect(keys.liveAliases.isEmpty)
    #expect(keys.deletedAliases.isEmpty)
}

@Test func pidBatchRejectsCrossOriginOrInsecureNonceBeforeGeneratingKeys() async throws {
    let fixture = try IssuerFixture()
    let keys = MemoryCredentialKeys()
    let gateway = liveGateway(fixture, keys: keys, pool: PidBatchPool(lowWaterMark: 0),
                              storage: MemoryWalletStorage(), roots: await fixture.roots)
    for endpoint in [
        "https://foreign.example/nonce", "https://pid.bg-open-wallet.test:444/nonce",
        "http://pid.bg-open-wallet.test/advertised/mobile-nonce",
    ] {
        await fixture.configurePIDNonce(mobile: true, endpoint: endpoint)
        await #expect(throws: LiveWalletError.unexpectedResponse) { try await gateway.issuePIDBatch(count: 1) }
    }
    #expect(await fixture.paths == Array(repeating: "pid.bg-open-wallet.test/.well-known/openid-credential-issuer", count: 3))
    #expect(keys.liveAliases.isEmpty)
    #expect(keys.deletedAliases.isEmpty)
}

@Test func pidBatchRejectsInvalidCountsBeforeAnyRequestOrKeyGeneration() async throws {
    let fixture = try IssuerFixture()
    let keys = MemoryCredentialKeys()
    let gateway = liveGateway(fixture, keys: keys, pool: PidBatchPool(lowWaterMark: 0),
                              storage: MemoryWalletStorage(), roots: await fixture.roots)
    for count in [-1, 0, 13, Int.max] {
        await #expect(throws: WalletIssue.invalidTransition) { try await gateway.issuePIDBatch(count: count) }
    }
    #expect(await fixture.paths.isEmpty)
    #expect(keys.liveAliases.isEmpty)
    #expect(keys.deletedAliases.isEmpty)
}

@Test func pidBatchAcceptsLongSignedNonceAndRejectsNonceAboveOneKilobyteBeforeGeneratingKeys() async throws {
    let fixture = try IssuerFixture()
    let keys = MemoryCredentialKeys()
    let gateway = liveGateway(fixture, keys: keys, pool: PidBatchPool(lowWaterMark: 0),
                              storage: MemoryWalletStorage(), roots: await fixture.roots)
    #expect(try await fixture.signPIDNonce(padding: 360) == 602)
    #expect(try await gateway.issuePIDBatch(count: 1) == 1)
    #expect(try await fixture.signPIDNonce(padding: 677) == 1_024)
    #expect(try await gateway.issuePIDBatch(count: 1) == 1)
    let aliases = keys.liveAliases
    #expect(try await fixture.signPIDNonce(padding: 690) > 1_024)
    await #expect(throws: WalletContractError.rejected("c_nonce length is out of range")) {
        try await gateway.issuePIDBatch(count: 1)
    }
    #expect(keys.liveAliases == aliases)
    #expect(keys.deletedAliases.isEmpty)
    #expect(await fixture.proofCount == 2)
}

@Test func issuerKeyAssuranceRefusalIsShownAndDestroysOnlyFreshKeysWithoutRetry() async throws {
    let fixture = try IssuerFixture()
    await fixture.requireHigherKeyAssurance()
    let keys = MemoryCredentialKeys()
    _ = try keys.generate(alias: "existing")
    let pool = PidBatchPool(lowWaterMark: 0)
    let gateway = liveGateway(fixture, keys: keys, pool: pool, storage: MemoryWalletStorage(), roots: await fixture.roots)
    await #expect(throws: LiveWalletError.insufficientKeyAssurance) { try await gateway.beginPID(.standard) }
    let code = WalletIssuePresentation.code(for: LiveWalletError.insufficientKeyAssurance)
    #expect(WalletIssuePresentation.localizationKey(for: code) == "error.LIVE_INSUFFICIENT_KEY_ASSURANCE")
    #expect(keys.liveAliases == ["existing"])
    #expect(keys.deletedAliases.count == LiveWalletHTTPGateway.defaultPIDBatch)
    #expect(await fixture.paths.filter { $0.hasSuffix("/pid-batch-credential") }.count == 1)
    #expect(pool.remainingCount == 0)
}

@Test(arguments: EHICJSONPart.allCases, WireJSONFault.allCases)
func liveEHICRejectsMalformedSignedJSON(_ part: EHICJSONPart, _ fault: WireJSONFault) async throws {
    let fixture = try IssuerFixture()
    await fixture.corruptEHIC(part, with: fault)
    let keys = MemoryCredentialKeys()
    let gateway = liveGateway(fixture, keys: keys, pool: PidBatchPool(lowWaterMark: 0),
                              storage: MemoryWalletStorage(), roots: await fixture.roots)
    await #expect(throws: WalletIssue.invalidSignature) { _ = try await gateway.issueEHIC() }
    #expect(keys.liveAliases.isEmpty)
    #expect(await gateway.snapshot().documents.isEmpty)
}

@Test(arguments: [true, false])
func liveExtendedCredentialsRejectCanonicallyEquivalentButByteDifferentStatusURI(issuesMDL: Bool) async throws {
    let fixture = try IssuerFixture()
    await fixture.set(.canonicallyEquivalentStatusURI)
    let keys = MemoryCredentialKeys()
    let gateway = liveGateway(fixture, keys: keys, pool: PidBatchPool(lowWaterMark: 0),
                              storage: MemoryWalletStorage(), roots: await fixture.roots)
    await #expect(throws: LiveWalletError.unexpectedResponse) {
        if issuesMDL { _ = try await gateway.issueMDL() } else { _ = try await gateway.issueEHIC() }
    }
    #expect(keys.liveAliases.isEmpty)
    #expect(await gateway.snapshot().documents.isEmpty)
}

@Test func round2MdlAndEhicAreVerifiedStoredEncryptedAndReportedBySnapshot() async throws {
    let fixture = try IssuerFixture()
    let keys = MemoryCredentialKeys()
    let storage = MemoryWalletStorage()
    let gateway = liveGateway(fixture, keys: keys, pool: PidBatchPool(lowWaterMark: 0), storage: storage,
                              roots: await fixture.roots)

    let mdl = try await gateway.issueMDL()
    #expect(mdl.kind == .mdl && mdl.issuer == attestIssuer && mdl.formats == ["mso_mdoc"])
    let ehic = try await gateway.issueEHIC()
    #expect(ehic.kind == .ehic && ehic.formats == ["dc+sd-jwt"])
    #expect(try storage.load(.liveCredentials) != nil)
    #expect(keys.liveAliases.count == 2)

    // A fresh gateway over the same storage reports the persisted credentials.
    let reopened = liveGateway(fixture, keys: keys, pool: PidBatchPool(lowWaterMark: 0), storage: storage,
                               roots: await fixture.roots)
    let documents = await reopened.snapshot().documents
    #expect(documents.map(\.kind) == [.mdl, .ehic])
    #expect(documents.map(\.id) == [mdl.id, ehic.id])
    #expect(await fixture.paths.contains("attest.bg-open-wallet.test/advertised/extended/nonce"))
}

@Test func round2ExtendedIssuanceRefusesUnboundForgedOrMisattributedCredentials() async throws {
    let cases: [(Tamper, Bool)] = [(.foreignIssuer, true), (.foreignIssuer, false), (.wrongDeviceKey, true),
                                   (.wrongDeviceKey, false), (.editedDisclosure, false), (.statusMismatch, true)]
    for (tamper, isMDL) in cases {
        let fixture = try IssuerFixture()
        await fixture.set(tamper)
        let keys = MemoryCredentialKeys()
        let storage = MemoryWalletStorage()
        let gateway = liveGateway(fixture, keys: keys, pool: PidBatchPool(lowWaterMark: 0), storage: storage,
                                  roots: await fixture.roots)
        await #expect(throws: (any Error).self) {
            if isMDL { _ = try await gateway.issueMDL() } else { _ = try await gateway.issueEHIC() }
        }
        #expect(keys.liveAliases.isEmpty)
        #expect(keys.deletedAliases.count == 1)
        #expect(try storage.load(.liveCredentials) == nil)
        #expect(await gateway.snapshot().documents.isEmpty)
    }
}

@Test func round2WithoutGrantedAuthorizationOrTrustNothingIsIssued() async throws {
    let fixture = try IssuerFixture()
    let keys = MemoryCredentialKeys()
    let pool = PidBatchPool(lowWaterMark: 0)
    let ungranted = liveGateway(fixture, keys: keys, pool: pool, storage: MemoryWalletStorage(),
                                roots: await fixture.roots, authorizer: nil)
    await #expect(throws: LiveWalletError.authorizationRequired) { _ = try await ungranted.beginPID(.standard) }
    await #expect(throws: LiveWalletError.authorizationRequired) { _ = try await ungranted.issueMDL() }
    await #expect(throws: LiveWalletError.authorizationRequired) { _ = try await ungranted.issueEHIC() }
    let untrusted = liveGateway(fixture, keys: keys, pool: pool, storage: MemoryWalletStorage(), roots: [])
    await #expect(throws: LiveWalletError.trustRequired) { _ = try await untrusted.issuePIDBatch(count: 1) }
    await #expect(throws: LiveWalletError.trustRequired) { _ = try await untrusted.issueEHIC() }
    #expect(await fixture.paths.isEmpty)
    #expect(keys.liveAliases.isEmpty && pool.remainingCount == 0)
}

@Test func round2MdocIssuerSignedVerifierReportsSignedStatusAndRefusesForgeries() throws {
    let issuer = try TestMdocIssuer()
    let device = try WalletECDSA.generate().publicKey
    let encoded = try issuer.issuerSigned(docType: MdocIssuerSignedVerifier.mdlDocType, namespace: "org.iso.18013.5.1",
                                          elements: [("family_name", CborEncoding.text("Example"))], deviceKey: device,
                                          status: (5, "https://status.bg-open-wallet.test/mdl"))
    let verified = try MdocIssuerSignedVerifier.verify(
        encoded, trustedIssuerRoots: [issuer.rootDER], expectedDeviceKey: device,
        admittedDocTypes: [MdocIssuerSignedVerifier.mdlDocType])
    #expect(verified.statusIndex == 5 && verified.statusURI == "https://status.bg-open-wallet.test/mdl")
    #expect(verified.elements == ["org.iso.18013.5.1": ["family_name"]])
    #expect(throws: (any Error).self) {
        _ = try MdocIssuerSignedVerifier.verify(encoded, trustedIssuerRoots: [], expectedDeviceKey: device,
                                                admittedDocTypes: [MdocIssuerSignedVerifier.mdlDocType])
    }
    #expect(throws: (any Error).self) {
        _ = try MdocIssuerSignedVerifier.verify(encoded, trustedIssuerRoots: [issuer.rootDER], expectedDeviceKey: device,
                                                admittedDocTypes: [MdocIssuerSignedVerifier.pidDocType])
    }
    let expired = try issuer.issuerSigned(deviceKey: device, validFrom: Date().addingTimeInterval(-7_200),
                                          validUntil: Date().addingTimeInterval(-3_600))
    #expect(throws: (any Error).self) {
        _ = try MdocIssuerSignedVerifier.verify(expired, trustedIssuerRoots: [issuer.rootDER], expectedDeviceKey: device,
                                                admittedDocTypes: PidBatchIssuance.admittedDocTypes)
    }
}

@Test func round2LiveStartPeerReturnsAWalletOwnedBleEngagement() async throws {
    let gateway = LiveWalletHTTPGateway(transport: IssuerFixtureRefusing(), domains: .synthetic)
    let engagement = try await gateway.startPeer()
    let owned = try #require(engagement.mdocEngagement)
    #expect(engagement.qrURI == owned.qrURI && engagement.qrURI.hasPrefix("mdoc:"))
    #expect(engagement.bleServiceUUID == owned.bleServiceUUID)
    #expect(engagement.eDeviceKeyBytes == owned.eDeviceKeyBytes)
    #expect(engagement.expires > Date())
    #expect(try await gateway.startPeer().qrURI != engagement.qrURI)
    guard case let .mdocDeviceEngagement(raw, cbor) = try EngagementURIParser.parse(engagement.qrURI) else {
        Issue.record("wallet engagement must parse as an mdoc engagement")
        return
    }
    #expect(raw == engagement.qrURI && cbor == owned.encodedDeviceEngagement)
}

private struct IssuerFixtureRefusing: WalletHTTPTransport {
    func exchange(_ request: URLRequest, limit: Int) async throws -> WalletHTTPResponse { throw WalletIssue.liveUnavailable }
}

@Test func round2ScannedEngagementURIsAreStrictlyValidated() throws {
    let parsed = try EngagementURIParser.parse(
        "openid4vp://?client_id=x509_san_dns:rp.example&request_uri=https%3A%2F%2Frp.example%2Frequest%2F1")
    #expect(parsed == .openID4VPRequest(
        rawURI: "openid4vp://?client_id=x509_san_dns:rp.example&request_uri=https%3A%2F%2Frp.example%2Frequest%2F1",
        clientID: "x509_san_dns:rp.example", requestURI: "https://rp.example/request/1", hasRequestObject: false))
    #expect(throws: (any Error).self) { _ = try EngagementURIParser.parse("https://example.test/") }
    #expect(throws: (any Error).self) { _ = try EngagementURIParser.parse("mdoc:") }
    #expect(throws: (any Error).self) { _ = try EngagementURIParser.parse("mdoc:not+base64") }
    #expect(throws: (any Error).self) { _ = try EngagementURIParser.parse("mdoc:" + WalletEncoding.base64URL(Data([0x01]))) }
    #expect(throws: (any Error).self) { _ = try EngagementURIParser.parse("openid4vp://?request_uri=https%3A%2F%2Frp.example") }
    #expect(throws: (any Error).self) {
        _ = try EngagementURIParser.parse("openid4vp://?client_id=a&request_uri=http%3A%2F%2Frp.example%2Fr")
    }
    #expect(throws: (any Error).self) {
        _ = try EngagementURIParser.parse("openid4vp://?client_id=a&client_id=b&request=a.b.c")
    }
    #expect(throws: (any Error).self) {
        _ = try EngagementURIParser.parse("mdoc:" + String(repeating: "A", count: EngagementURIParser.maxURILength))
    }
}

@Test @MainActor func round2ProductionModelNeverSelectsTheDemoGateway() async throws {
    let demo = try SyntheticDemoGateway()
    let live = LiveWalletHTTPGateway(transport: IssuerFixtureRefusing(), domains: .synthetic)
    let model = WalletViewModel(demo: demo, live: live, locale: .en, allowsDemoMode: false)
    #expect(!model.allowsDemoMode)
    #expect(model.state.mode == .live)
    await model.changeMode(.demo)
    #expect(model.state.mode == .live)
}

// MARK: - Round-3 H2: the production authorizer over the in-process services (no authorizer doubles)

private let walletClientID = "https://wallet.bg-open-wallet.test/oauth-client/synthetic-v1"

private final class UnitKeyOperations: SecureEnclaveKeyOperations, @unchecked Sendable {
    private let lock = NSLock()
    private var keys: [String: WalletECDSAKey] = [:]

    func create(tag: String) throws -> Data {
        let key = try WalletECDSA.generate()
        lock.withLock { keys[tag] = key }
        return key.publicKey.spkiDER
    }
    func readPublicKey(tag: String) throws -> Data {
        guard let key = lock.withLock({ keys[tag] }) else { throw SecureEnclaveKeyLookupError.notFound }
        return key.publicKey.spkiDER
    }
    func sign(_ payload: Data, tag: String) throws -> Data {
        guard let key = lock.withLock({ keys[tag] }) else { throw WalletIssue.reauthentication }
        return try WalletECDSA.signDER(payload, with: key)
    }
    func remove(tag: String) throws { lock.withLock { keys[tag] = nil } }
}

/// Authorization server with the request rules of `services/pid-provider` (exact form order, 32-octet
/// state, exact PoP/DPoP claim sets, single-use WIA repeated at the token and credential requests)
/// plus the Wallet Provider session. Issuer requests are verified, then served by `IssuerFixture`.
private actor OAuthServices: WalletHTTPTransport {
    private struct Par { let form: [String: String]; let wia: String }

    nonisolated let issuer: IssuerFixture
    nonisolated let unitKeys: PhysicalSecureKeyAdapter
    nonisolated let enrolledKey: WalletECPublicKey
    private let explicitDefaultPort: Bool
    private let oauthPathPrefix: String
    private let providerChallengeFault: WireJSONFault?
    private var parExpiresInJSON: String? = "60"
    private var tokenExpiresInJSON: String? = "600"
    private var domains: LiveServiceDomains { issuer.domains }
    private var pidHost: String { LiveWalletService.pid.authority(in: domains) }
    private var providerHost: String { LiveWalletService.walletProvider.authority(in: domains) }
    private var pidIssuer: String { "https://" + pidHost + (explicitDefaultPort ? ":443" : "") }
    private var pars: [String: Par] = [:]
    private var codes: [String: Par] = [:]
    private var usedWIAs: Set<String> = []
    private var grants: [String: (jkt: String, wia: String)] = [:]
    private(set) var providerPaths: [String] = []
    private(set) var tokenKeys: Set<String> = []
    private(set) var attestedHolderKeys: [[WalletECPublicKey]] = []
    private(set) var requestedHosts: Set<String> = []
    private(set) var oauthRequestURLs: [String] = []
    private(set) var dpopHTUs: [String] = []
    private let oauthQuery: String

    init(issuer: IssuerFixture, explicitDefaultPort: Bool = false, providerChallengeFault: WireJSONFault? = nil,
         oauthPathPrefix: String = "/oauth/\(fixtureRunID)", oauthQuery: String = "") throws {
        self.issuer = issuer
        self.explicitDefaultPort = explicitDefaultPort
        self.providerChallengeFault = providerChallengeFault
        self.oauthPathPrefix = oauthPathPrefix
        self.oauthQuery = oauthQuery
        let unitKeys = PhysicalSecureKeyAdapter(operations: UnitKeyOperations())
        let handle = try unitKeys.createKey(id: "unit", purpose: .unit)
        self.unitKeys = unitKeys
        enrolledKey = try WalletECDSA.publicKey(fromSPKI: unitKeys.publicKey(for: handle))
    }

    func setPARExpiresInJSON(_ value: String?) { parExpiresInJSON = value }
    func setTokenExpiresInJSON(_ value: String?) { tokenExpiresInJSON = value }

    func exchange(_ request: URLRequest, limit: Int) async throws -> WalletHTTPResponse {
        guard let url = request.url, let host = url.host else { throw WalletIssue.liveUnavailable }
        let rawPath = URLComponents(url: url, resolvingAgainstBaseURL: false)?.percentEncodedPath ?? url.path
        requestedHosts.insert(host)
        let ok = { (body: Any) in WalletHTTPResponse(status: 200, contentType: "application/json", body: json(body)) }
        switch (host, rawPath) {
        case (pidHost, "/.well-known/oauth-authorization-server"):
            return ok(["issuer": pidIssuer, "authorization_endpoint": "\(pidIssuer)\(oauthPathPrefix)/authorize\(oauthQuery)",
                       "pushed_authorization_request_endpoint": "\(pidIssuer)\(oauthPathPrefix)/par\(oauthQuery)",
                       "token_endpoint": "\(pidIssuer)\(oauthPathPrefix)/token\(oauthQuery)",
                       "code_challenge_methods_supported": ["S256"]])
        case (pidHost, "\(oauthPathPrefix)/par"):
            oauthRequestURLs.append(url.absoluteString)
            let (names, form) = try parse(request)
            let wia = try verifyWIA(request, audience: pidIssuer)
            guard names == ["client_id", "code_challenge", "code_challenge_method", "dpop_jkt", "redirect_uri",
                            "response_type", "scope", "state"],
                  form["client_id"] == walletClientID, form["code_challenge_method"] == "S256",
                  form["response_type"] == "code",
                  form["redirect_uri"] == "https://" + domains.authority("wallet") + "/oauth2/ios/callback",
                  try WalletEncoding.decodeBase64URL(form["state"] ?? "", field: "state").count == 32,
                  usedWIAs.insert(wia).inserted
            else { throw WalletIssue.invalidSignature }
            let uri = "urn:ietf:params:oauth:request_uri:\(usedWIAs.count)"
            pars[uri] = Par(form: form, wia: wia)
            let expiresField = parExpiresInJSON.map { ",\"expires_in\":\($0)" } ?? ""
            return WalletHTTPResponse(status: 201, contentType: "application/json",
                                      body: Data("{\"request_uri\":\"\(uri)\"\(expiresField)}".utf8))
        case (pidHost, "\(oauthPathPrefix)/token"):
            oauthRequestURLs.append(url.absoluteString)
            let (names, form) = try parse(request)
            guard names == ["client_id", "code", "code_verifier", "grant_type", "redirect_uri"],
                  form["grant_type"] == "authorization_code", let code = form["code"],
                  let par = codes.removeValue(forKey: code), form["redirect_uri"] == par.form["redirect_uri"],
                  WalletEncoding.base64URL(try WalletCrypto.sha256(Data((form["code_verifier"] ?? "").utf8)))
                    == par.form["code_challenge"],
                  try verifyWIA(request, audience: pidIssuer) == par.wia,
                  try verifyDPoP(request, url: url, accessToken: nil) == par.form["dpop_jkt"],
                  let scope = par.form["scope"], let jkt = par.form["dpop_jkt"]
            else { throw WalletIssue.invalidSignature }
            grants["token-" + scope] = (jkt, par.wia)
            tokenKeys.insert(jkt)
            let expiresField = tokenExpiresInJSON.map { ",\"expires_in\":\($0)" } ?? ""
            return WalletHTTPResponse(
                status: 200, contentType: "application/json",
                body: Data("{\"access_token\":\"token-\(scope)\",\"token_type\":\"DPoP\",\"scope\":\"\(scope)\"\(expiresField)}".utf8))
        case (providerHost, "/v1/unit/session/challenge"):
            let reply = ok(["challenge_id": "c", "challenge": "challenge", "expires_at": "2099-01-01T00:00:00Z"])
            guard let providerChallengeFault else { return reply }
            return WalletHTTPResponse(status: reply.status, contentType: reply.contentType,
                                      body: providerChallengeFault.corrupt(reply.body, duplicating: #""challenge_id":"c""#))
        case (providerHost, "/v1/unit/session/reauthenticate"):
            let body = object(request.httpBody ?? Data())
            guard body["key_id"] as? String == "unit",
                  let signature = Data(base64Encoded: body["proof_signature"] as? String ?? ""),
                  WalletECDSA.verifyDER(signature, data: Data("bgow-unit-session-v1\nunit\nc\nchallenge".utf8),
                                        publicKey: enrolledKey)
            else { throw WalletIssue.invalidSignature }
            return ok(["session_token": "unit-session", "session_handle": "handle",
                       "session_expires_at": "2099-01-01T00:00:00Z"])
        case (providerHost, LiveWalletCredentialAuthorizer.instanceAttestationPath):
            try requireSession(request)
            providerPaths.append("instance")
            let body = object(request.httpBody ?? Data())
            let jwk = body["jwk"] as? [String: String] ?? [:]
            guard Set(body.keys) == ["jwk"], try key(jwk) == enrolledKey else { throw WalletIssue.invalidSignature }
            let claims: [String: Any] = ["sub": walletClientID, "exp": Int(Date().timeIntervalSince1970) + 900,
                                         "cnf": ["jwk": jwk], "n": providerPaths.count]
            return ok(["wallet_instance_attestation": "e30." + WalletEncoding.base64URL(json(claims)) + ".c2ln"])
        case (providerHost, LiveWalletCredentialAuthorizer.keyAttestationPath):
            try requireSession(request)
            providerPaths.append("key")
            let body = object(request.httpBody ?? Data())
            guard Set(body.keys) == ["nonce", "keys", "key_proofs"], let nonce = body["nonce"] as? String,
                  let jwks = body["keys"] as? [[String: String]], let proofs = body["key_proofs"] as? [String],
                  !jwks.isEmpty, jwks.count == proofs.count
            else { throw WalletIssue.invalidSignature }
            let ath = WalletEncoding.base64URL(try WalletCrypto.sha256(Data("unit-session".utf8)))
            let holders = try zip(jwks, proofs).map { jwk, proof in
                let holder = try key(jwk)
                let (header, claims) = try verified(proof) { _ in holder }
                guard holder != enrolledKey, Set(header.keys) == ["alg", "typ"],
                      header["alg"] as? String == "ES256", header["typ"] as? String == "bgow-wallet-key-proof+jwt",
                      Set(claims.keys) == ["ath", "iat", "exp", "nonce"], claims["nonce"] as? String == nonce,
                      claims["ath"] as? String == ath, let issued = claims["iat"] as? Int,
                      claims["exp"] as? Int == issued + 60
                else { throw WalletIssue.invalidSignature }
                return holder
            }
            attestedHolderKeys.append(holders)
            return ok(["key_attestation": "e30.e30.c2ln"])
        default:
            return try await issuer.exchange(try await verifiedCredentialRequest(request, url: url), limit: limit)
        }
    }

    /// The browser leg: consumes the request URI and returns the server's redirect.
    func authorize(_ url: URL) throws -> URL {
        let components = URLComponents(url: url, resolvingAgainstBaseURL: false)
        let query = components?.queryItems ?? []
        guard components?.percentEncodedPath == "\(oauthPathPrefix)/authorize",
              query.first(where: { $0.name == "client_id" })?.value == walletClientID,
              let uri = query.first(where: { $0.name == "request_uri" })?.value, let par = pars.removeValue(forKey: uri)
        else { throw WalletIssue.invalidSignature }
        let code = "code-\(usedWIAs.count)"
        codes[code] = par
        var redirect = try #require(URLComponents(string: par.form["redirect_uri"] ?? ""))
        redirect.queryItems = [.init(name: "code", value: code), .init(name: "state", value: par.form["state"]),
                               .init(name: "iss", value: pidIssuer)]
        return try #require(redirect.url)
    }

    /// Verifies token binding and the grant's WIA on a credential request before it is served.
    private func verifiedCredentialRequest(_ request: URLRequest, url: URL) async throws -> URLRequest {
        guard let authorization = request.value(forHTTPHeaderField: "Authorization") else { return request }
        let token = String(authorization.dropFirst("DPoP ".count))
        let audience: String
        if url.host == LiveWalletService.attestation.authority(in: domains) {
            audience = await issuer.advertisedAttestAudience
        } else {
            audience = "https://" + (url.host ?? "")
        }
        guard let grant = grants[token], try verifyDPoP(request, url: url, accessToken: token) == grant.jkt,
              try verifyWIA(request, audience: audience) == grant.wia,
              token == "token-" + (object(request.httpBody ?? Data())["credential_configuration_id"] as? String ?? "")
        else { throw WalletIssue.invalidSignature }
        var served = request
        served.setValue("DPoP access-token", forHTTPHeaderField: "Authorization")
        served.setValue("wia.header.sig", forHTTPHeaderField: "OAuth-Client-Attestation")
        return served
    }

    private func requireSession(_ request: URLRequest) throws {
        guard request.value(forHTTPHeaderField: "Authorization") == "Bearer unit-session" else { throw WalletIssue.invalidSignature }
    }

    private func key(_ jwk: [String: Any]) throws -> WalletECPublicKey {
        try WalletECDSA.publicKey(x: WalletEncoding.decodeBase64URL(jwk["x"] as? String ?? "", field: "x"),
                                  y: WalletEncoding.decodeBase64URL(jwk["y"] as? String ?? "", field: "y"))
    }

    private func parse(_ request: URLRequest) throws -> ([String], [String: String]) {
        let rows = String(decoding: request.httpBody ?? Data(), as: UTF8.self).split(separator: "&").map { row -> (String, String) in
            let parts = row.split(separator: "=", maxSplits: 1).map(String.init)
            return (parts[0], parts[1].removingPercentEncoding ?? "")
        }
        guard request.value(forHTTPHeaderField: "Content-Type") == "application/x-www-form-urlencoded"
        else { throw WalletIssue.invalidSignature }
        return (rows.map(\.0), Dictionary(uniqueKeysWithValues: rows))
    }

    private func verified(_ jws: String, _ key: ([String: Any]) throws -> WalletECPublicKey) throws -> ([String: Any], [String: Any]) {
        let parts = jws.split(separator: ".").map(String.init)
        let header = object(try WalletEncoding.decodeBase64URL(parts[0], field: "h"))
        guard WalletECDSA.verifyRaw(try WalletEncoding.decodeBase64URL(parts[2], field: "s"),
                                    data: Data("\(parts[0]).\(parts[1])".utf8), publicKey: try key(header))
        else { throw WalletIssue.invalidSignature }
        return (header, object(try WalletEncoding.decodeBase64URL(parts[1], field: "p")))
    }

    private func verifyWIA(_ request: URLRequest, audience: String) throws -> String {
        guard let wia = request.value(forHTTPHeaderField: "OAuth-Client-Attestation"),
              let pop = request.value(forHTTPHeaderField: "OAuth-Client-Attestation-PoP")
        else { throw WalletIssue.invalidSignature }
        let (header, claims) = try verified(pop) { _ in enrolledKey }
        guard header["typ"] as? String == "oauth-client-attestation-pop+jwt",
              Set(claims.keys) == ["aud", "iat", "iss", "jti"], claims["aud"] as? String == audience,
              claims["iss"] as? String == walletClientID
        else { throw WalletIssue.invalidSignature }
        return wia
    }

    private func verifyDPoP(_ request: URLRequest, url: URL, accessToken: String?) throws -> String {
        let proof = request.value(forHTTPHeaderField: "DPoP") ?? ""
        var jkt = ""
        let (header, claims) = try verified(proof) { header in
            let presented = try key(header["jwk"] as? [String: Any] ?? [:])
            jkt = try LiveWalletCredentialAuthorizer.thumbprint(presented)
            return presented
        }
        let ath = try accessToken.map { WalletEncoding.base64URL(try WalletCrypto.sha256(Data($0.utf8))) }
        let expectedHTU = try LiveWalletHTTPGateway.dpopHTU(for: url)
        guard header["typ"] as? String == "dpop+jwt", claims["htm"] as? String == "POST",
              let htu = claims["htu"] as? String, htu == expectedHTU, claims["ath"] as? String == ath,
              Set(claims.keys) == Set(["htm", "htu", "iat", "jti"] + (ath == nil ? [] : ["ath"]))
        else { throw WalletIssue.invalidSignature }
        dpopHTUs.append(htu)
        return jkt
    }
}

private func authorizedGateway(_ services: OAuthServices, keys: MemoryCredentialKeys, pool: PidBatchPool,
                               roots: [Data], eaaRoots: [Data]? = nil) throws -> LiveWalletHTTPGateway {
    let store = MemoryLiveActivationStateStore()
    try store.save(JSONEncoder().encode(LiveActivationState(unit: .init(
        unitHandle: "unit", accountHandle: "account", keyReference: "unit",
        keyDigest: WalletEncoding.sha256Hex(services.enrolledKey.spkiDER)))))
    return LiveWalletHTTPGateway(
        transport: services, domains: services.issuer.domains, storage: MemoryWalletStorage(),
        activationStore: store, sessionKeys: services.unitKeys,
        credentialAuthorizer: LiveWalletCredentialAuthorizer(keys: keys, runID: fixtureRunID, domains: services.issuer.domains),
        credentialKeys: keys, pidBatchPool: pool, issuerTrustRoots: roots,
        eaaIssuerTrustRoots: eaaRoots ?? roots)
}

@Test(arguments: [false, true])
func round3H2ProductionAuthorizerIssuesPidMdlAndEhicEndToEnd(production: Bool) async throws {
    let domains = production ? try LiveServiceDomains(
        base: "bg-open-wallet.bg", attestationAuthority: "issuer.bg-open-wallet.bg:443"
    ) : .synthetic
    if production { #expect(domains.authority("attest") == "issuer.bg-open-wallet.bg") }
    let issuer = try IssuerFixture(domains: domains, nonceInProfile: production, explicitExtendedPort: production)
    let services = try OAuthServices(issuer: issuer, explicitDefaultPort: production)
    let keys = MemoryCredentialKeys()
    let pool = PidBatchPool(lowWaterMark: 0)
    let gateway = try authorizedGateway(services, keys: keys, pool: pool, roots: await issuer.roots)

    // Without a token nothing is requested and no key is generated.
    await #expect(throws: LiveWalletError.authorizationRequired) { _ = try await gateway.beginPID(.standard) }
    await #expect(throws: LiveWalletError.authorizationRequired) { _ = try await gateway.issueMDL() }
    #expect(await issuer.paths.isEmpty && keys.liveAliases.isEmpty)

    for kind in [CredentialKind.pid, .mdl, .ehic] {
        let callback = try await services.authorize(await gateway.beginCredentialAuthorization(kind))
        let configuration = try await gateway.completeCredentialAuthorization(callback: callback)
        try await gateway.issueAuthorizedCredential(configurationID: configuration)
        // A redirect is single-use.
        await #expect(throws: LiveWalletError.unexpectedResponse) {
            try await gateway.completeCredentialAuthorization(callback: callback)
        }
    }
    #expect(await services.tokenKeys.count == 1)
    #expect(Set(await gateway.snapshot().documents.map(\.kind)) == [.pid, .mdl, .ehic])
    #expect(pool.remainingCount == LiveWalletHTTPGateway.defaultPIDBatch)
    #expect(await services.providerPaths == ["instance", "key", "instance", "key", "instance", "key"])
    #expect(keys.liveAliases.count == LiveWalletHTTPGateway.defaultPIDBatch + 2 + 1)
    let holderKeys = await services.attestedHolderKeys
    #expect(holderKeys.map(\.count) == [LiveWalletHTTPGateway.defaultPIDBatch, 1, 1])
    #expect(Set(holderKeys.flatMap { $0.map(\.spkiDER) }).count == LiveWalletHTTPGateway.defaultPIDBatch + 2)
    let paths = await issuer.paths
    let attest = LiveWalletService.attestation.authority(in: domains)
    let noncePath = production ? "/openid4vci/\(fixtureRunID)/extended/nonce" : "/advertised/extended/nonce"
    #expect(paths.filter { $0 == attest + noncePath }.count == 2)
    #expect(paths.contains(attest + "/.well-known/openid-credential-issuer") == !production)
    let hosts = await services.requestedHosts
    #expect(hosts == Set([LiveWalletService.pid, .attestation, .walletProvider].map { $0.authority(in: domains) }))
    if production { #expect(hosts.allSatisfy { !$0.hasSuffix(".test") }) }
}

@Test(arguments: WireJSONFault.allCases)
func walletProviderRefusesDuplicateMembersAndBOM(_ fault: WireJSONFault) async throws {
    let issuer = try IssuerFixture()
    let services = try OAuthServices(issuer: issuer, providerChallengeFault: fault)
    let gateway = try authorizedGateway(services, keys: MemoryCredentialKeys(), pool: PidBatchPool(lowWaterMark: 0),
                                        roots: await issuer.roots)
    await #expect(throws: LiveWalletError.unexpectedResponse) { _ = try await gateway.walletInstanceAttestation() }
    #expect(await services.providerPaths.isEmpty)
}

@Test func round3H2ProductionAuthorizerRefusesForgedRedirectsAndExpiredTokens() async throws {
    let issuer = try IssuerFixture()
    let services = try OAuthServices(issuer: issuer)
    let keys = MemoryCredentialKeys()
    let gateway = try authorizedGateway(services, keys: keys, pool: PidBatchPool(lowWaterMark: 0), roots: await issuer.roots)
    let genuine = try await services.authorize(await gateway.beginCredentialAuthorization(.mdl)).absoluteString
    for forged in [genuine.replacingOccurrences(of: "/oauth2/ios/", with: "/oauth2/android/"),
                   genuine.replacingOccurrences(of: "wallet.bg", with: "attacker.bg"),
                   genuine.replacingOccurrences(of: "/callback", with: "/%63allback"),
                   genuine.replacingOccurrences(of: "https://", with: "https://user@"),
                   genuine.replacingOccurrences(of: "state=", with: "state=x"),
                   genuine + "&iss=twice", genuine + "#fragment"] {
        let url = try #require(URL(string: forged))
        await #expect(throws: LiveWalletError.unexpectedResponse) {
            try await gateway.completeCredentialAuthorization(callback: url)
        }
    }
    // A mixed-up issuer is refused and burns the pending request.
    let mixedUp = try #require(URL(string: genuine.replacingOccurrences(of: "iss=https", with: "iss=http")))
    await #expect(throws: LiveWalletError.unexpectedResponse) { try await gateway.completeCredentialAuthorization(callback: mixedUp) }
    #expect(await services.tokenKeys.isEmpty)

    let tokens = MemoryLiveCredentialTokenStore()
    let start = Date()
    let now = LiveWalletCredentialAuthorizer(keys: keys, runID: fixtureRunID, domains: .synthetic, tokens: tokens, clock: { start })
    try await now.accept(accessToken: "handed-off", expiresIn: 5, configurationID: "bgow_pid_mdoc")
    #expect(await now.isAuthorized(configurationID: "bgow_pid_mdoc"))
    let later = LiveWalletCredentialAuthorizer(keys: keys, runID: fixtureRunID, domains: .synthetic, tokens: tokens,
                                               clock: { start.addingTimeInterval(6) })
    await #expect(throws: LiveWalletError.authorizationRequired) {
        _ = try await later.headers(configurationID: "bgow_pid_mdoc", destination: pidIssuer)
    }
}

@Test func extendedIssuanceRetainsExactAdvertisedCredentialIssuerInProofAud() async throws {
    let domains = try LiveServiceDomains(base: "bg-open-wallet.bg", attestationAuthority: "issuer.bg-open-wallet.bg:443")
    let issuer = try IssuerFixture(domains: domains, nonceInProfile: true, explicitExtendedPort: true)
    let services = try OAuthServices(issuer: issuer, explicitDefaultPort: true)
    let keys = MemoryCredentialKeys()
    let gateway = try authorizedGateway(services, keys: keys, pool: PidBatchPool(lowWaterMark: 0), roots: await issuer.roots)
    for kind in [CredentialKind.mdl, .ehic] {
        let callback = try await services.authorize(await gateway.beginCredentialAuthorization(kind))
        let configuration = try await gateway.completeCredentialAuthorization(callback: callback)
        try await gateway.issueAuthorizedCredential(configurationID: configuration)
    }
    #expect(await issuer.proofAudiences == ["https://issuer.bg-open-wallet.bg:443", "https://issuer.bg-open-wallet.bg:443"])
    let urls = await issuer.rawRequestURLs
    #expect(urls.allSatisfy { !$0.contains(":443") })
}

@Test func endpointNormalizationRetainsPercentEncodedSlashes() async throws {
    let domains = try LiveServiceDomains(base: "bg-open-wallet.bg", attestationAuthority: "issuer.bg-open-wallet.bg:443")
    let issuer = try IssuerFixture(domains: domains, nonceInProfile: true, explicitExtendedPort: true,
                                   extendedEndpointPrefix: "/a%2Fb")
    let services = try OAuthServices(issuer: issuer, explicitDefaultPort: true, oauthPathPrefix: "/a%2Fb")
    let keys = MemoryCredentialKeys()
    let gateway = try authorizedGateway(services, keys: keys, pool: PidBatchPool(lowWaterMark: 0), roots: await issuer.roots)
    for kind in [CredentialKind.mdl, .ehic] {
        let authorizeURL = try await gateway.beginCredentialAuthorization(kind)
        #expect(authorizeURL.absoluteString.hasPrefix("https://pid.bg-open-wallet.bg/a%2Fb/authorize?"))
        let callback = try await services.authorize(authorizeURL)
        let configuration = try await gateway.completeCredentialAuthorization(callback: callback)
        try await gateway.issueAuthorizedCredential(configurationID: configuration)
    }
    let oauthURLs = await services.oauthRequestURLs
    #expect(oauthURLs.contains("https://pid.bg-open-wallet.bg/a%2Fb/par"))
    #expect(oauthURLs.contains("https://pid.bg-open-wallet.bg/a%2Fb/token"))
    let issuerURLs = await issuer.rawRequestURLs
    #expect(issuerURLs.contains("https://issuer.bg-open-wallet.bg/a%2Fb/extended/nonce"))
    #expect(issuerURLs.contains("https://issuer.bg-open-wallet.bg/a%2Fb/mdl-credential"))
    #expect(issuerURLs.contains("https://issuer.bg-open-wallet.bg/a%2Fb/ehic-credential"))
}

@Test func oauthExpiresInRejectsMalformedBooleanAndNonPositiveValues() async throws {
    let invalidValues: [String?] = [#""abc""#, "true", "false", "1.5", "1.0", "0", "-5", "86401", "null", nil]
    for bad in invalidValues {
        let issuer = try IssuerFixture()
        let services = try OAuthServices(issuer: issuer)
        await services.setPARExpiresInJSON(bad)
        let gateway = try authorizedGateway(services, keys: MemoryCredentialKeys(), pool: PidBatchPool(lowWaterMark: 0),
                                            roots: await issuer.roots)
        await #expect(throws: LiveWalletError.unexpectedResponse) {
            _ = try await gateway.beginCredentialAuthorization(.pid)
        }
    }
    for bad in invalidValues {
        let issuer = try IssuerFixture()
        let services = try OAuthServices(issuer: issuer)
        await services.setTokenExpiresInJSON(bad)
        let gateway = try authorizedGateway(services, keys: MemoryCredentialKeys(), pool: PidBatchPool(lowWaterMark: 0),
                                            roots: await issuer.roots)
        let callback = try await services.authorize(await gateway.beginCredentialAuthorization(.pid))
        await #expect(throws: LiveWalletError.unexpectedResponse) {
            _ = try await gateway.completeCredentialAuthorization(callback: callback)
        }
    }
    // Positive integer PAR and token lifetimes above 600s succeed.
    let issuer = try IssuerFixture()
    let services = try OAuthServices(issuer: issuer)
    await services.setPARExpiresInJSON("601")
    await services.setTokenExpiresInJSON("601")
    let gateway = try authorizedGateway(services, keys: MemoryCredentialKeys(), pool: PidBatchPool(lowWaterMark: 0),
                                        roots: await issuer.roots)
    let callback = try await services.authorize(await gateway.beginCredentialAuthorization(.pid))
    #expect(try await gateway.completeCredentialAuthorization(callback: callback) == LiveCredentialWire.pidConfiguration)
}

@Test func walletHTTPResponseMediaTypeTrimsOWSBeforeSemicolon() {
    #expect(WalletHTTPResponse(status: 200, contentType: "application/json ; charset=utf-8", body: Data()).mediaType == "application/json")
    #expect(WalletHTTPResponse(status: 200, contentType: "  APPLICATION/JSON\t ; charset=utf-8", body: Data()).mediaType == "application/json")
    #expect(WalletHTTPResponse(status: 200, contentType: "application/json", body: Data()).mediaType == "application/json")
    #expect(WalletHTTPResponse(status: 200, contentType: "text/html; charset=utf-8", body: Data()).mediaType == "text/html")
    #expect(WalletHTTPResponse(status: 200, contentType: "; application/json", body: Data()).mediaType == nil)
    #expect(WalletHTTPResponse(status: 200, contentType: nil, body: Data()).mediaType == nil)
}

@Test func ehicVerifierRejectsReservedAndConflictingDisclosureNames() throws {
    let signer = try TestMdocIssuer(documentSignerEKU: false, sanDNSNames: ["attest.bg-open-wallet.test"])
    let holder = try WalletECDSA.generate()
    let now = Date()
    let epoch = Int(now.timeIntervalSince1970)
    let issuer = "https://attest.bg-open-wallet.test"
    let vct = "eu.europa.ec.eudi.ehic.1"

    func buildSdJWT(disclosures: [String], extraPayload: [String: Any] = [:]) throws -> String {
        let digests = try disclosures.map { WalletEncoding.base64URL(try WalletCrypto.sha256(Data($0.utf8))) }
        var payload: [String: Any] = [
            "iss": issuer, "vct": vct, "_sd_alg": "sha-256", "_sd": digests,
            "iat": epoch - 60, "exp": epoch + 86_400,
            "cnf": ["jwk": LiveCredentialWire.jwk(holder.publicKey)],
            "status": ["status_list": ["idx": 3, "uri": "https://status.bg-open-wallet.test/ehic"]],
        ]
        for (key, value) in extraPayload { payload[key] = value }
        let header: [String: Any] = ["alg": "ES256", "typ": "dc+sd-jwt", "x5c": [signer.leafDER.base64EncodedString()]]
        let token = try jwt(header, payload) { try WalletECDSA.signRaw($0, with: signer.key) }
        return ([token] + disclosures).joined(separator: "~") + "~"
    }

    let salt = WalletEncoding.base64URL(Data(repeating: 9, count: 16))
    let validDisclosure = WalletEncoding.base64URL(json([salt, "holder_name", "Example"]))
    let verified = try HolderSdJwtVerifier.verify(
        try buildSdJWT(disclosures: [validDisclosure]),
        expectedVCT: vct, expectedIssuer: issuer, deviceKey: holder.publicKey, roots: [signer.rootDER], now: now)
    #expect(verified.claims == ["holder_name"])

    // Disclosure duplicating a plaintext claim in the payload (both standard `iss` and custom plaintext `holder_name`).
    let dupIss = WalletEncoding.base64URL(json([salt, "iss", "https://attacker.test"]))
    #expect(throws: WalletIssue.invalidSignature) {
        _ = try HolderSdJwtVerifier.verify(
            try buildSdJWT(disclosures: [dupIss]),
            expectedVCT: vct, expectedIssuer: issuer, deviceKey: holder.publicKey, roots: [signer.rootDER], now: now)
    }
    #expect(throws: WalletIssue.invalidSignature) {
        _ = try HolderSdJwtVerifier.verify(
            try buildSdJWT(disclosures: [validDisclosure], extraPayload: ["holder_name": "Plaintext"]),
            expectedVCT: vct, expectedIssuer: issuer, deviceKey: holder.publicKey, roots: [signer.rootDER], now: now)
    }

    // Reserved SD-JWT disclosure claim names `_sd` and `...` must be rejected (RFC 9901 §7.1).
    for reserved in ["_sd", "..."] {
        let disclosure = WalletEncoding.base64URL(json([salt, reserved, "bad"]))
        #expect(throws: WalletIssue.invalidSignature) {
            _ = try HolderSdJwtVerifier.verify(
                try buildSdJWT(disclosures: [disclosure]),
                expectedVCT: vct, expectedIssuer: issuer, deviceKey: holder.publicKey, roots: [signer.rootDER], now: now)
        }
    }

    // Empty salt string must also be rejected.
    let emptySaltDisclosure = WalletEncoding.base64URL(json(["", "holder_name", "Example"]))
    #expect(throws: WalletIssue.invalidSignature) {
        _ = try HolderSdJwtVerifier.verify(
            try buildSdJWT(disclosures: [emptySaltDisclosure]),
            expectedVCT: vct, expectedIssuer: issuer, deviceKey: holder.publicKey, roots: [signer.rootDER], now: now)
    }
}

@Test func advertisedEndpointsAllowInlineDoubleDotsAndRejectDotSegments() async throws {
    let domains = try LiveServiceDomains(base: "bg-open-wallet.bg", attestationAuthority: "issuer.bg-open-wallet.bg:443")
    let issuer = try IssuerFixture(domains: domains, nonceInProfile: true, explicitExtendedPort: true,
                                   extendedEndpointPrefix: "/oauth/v1..2")
    let services = try OAuthServices(issuer: issuer, explicitDefaultPort: true, oauthPathPrefix: "/oauth/v1..2")
    let keys = MemoryCredentialKeys()
    let gateway = try authorizedGateway(services, keys: keys, pool: PidBatchPool(lowWaterMark: 0), roots: await issuer.roots)

    // Inline `..` inside a path segment (`/oauth/v1..2/token`, etc.) is valid and accepted end-to-end.
    for kind in [CredentialKind.mdl, .ehic] {
        let authorizeURL = try await gateway.beginCredentialAuthorization(kind)
        #expect(authorizeURL.absoluteString.hasPrefix("https://pid.bg-open-wallet.bg/oauth/v1..2/authorize?"))
        let callback = try await services.authorize(authorizeURL)
        let configuration = try await gateway.completeCredentialAuthorization(callback: callback)
        try await gateway.issueAuthorizedCredential(configurationID: configuration)
    }
    let oauthURLs = await services.oauthRequestURLs
    #expect(oauthURLs.contains("https://pid.bg-open-wallet.bg/oauth/v1..2/par"))
    #expect(oauthURLs.contains("https://pid.bg-open-wallet.bg/oauth/v1..2/token"))
    let issuerURLs = await issuer.rawRequestURLs
    #expect(issuerURLs.contains("https://issuer.bg-open-wallet.bg/oauth/v1..2/extended/nonce"))
    #expect(issuerURLs.contains("https://issuer.bg-open-wallet.bg/oauth/v1..2/mdl-credential"))
    #expect(issuerURLs.contains("https://issuer.bg-open-wallet.bg/oauth/v1..2/ehic-credential"))

    // Actual dot-segments (raw or percent-encoded) are rejected by both authorizer and issuer endpoint checks.
    for badPrefix in ["/oauth/..", "/oauth/.", "/oauth/%2e%2e", "/oauth/%2E%2E", "/oauth/.%2e", "/oauth/%2e", "/oauth/a%2F..%2Fb"] {
        let badOAuthServices = try OAuthServices(issuer: issuer, explicitDefaultPort: true, oauthPathPrefix: badPrefix)
        let badOAuthGateway = try authorizedGateway(badOAuthServices, keys: MemoryCredentialKeys(),
                                                    pool: PidBatchPool(lowWaterMark: 0), roots: await issuer.roots)
        await #expect(throws: LiveWalletError.unexpectedResponse) {
            _ = try await badOAuthGateway.beginCredentialAuthorization(.mdl)
        }

        let badIssuer = try IssuerFixture(domains: domains, nonceInProfile: true, explicitExtendedPort: true,
                                          extendedEndpointPrefix: badPrefix)
        let badIssuerServices = try OAuthServices(issuer: badIssuer, explicitDefaultPort: true, oauthPathPrefix: "/oauth/v1..2")
        let badIssuerGateway = try authorizedGateway(badIssuerServices, keys: MemoryCredentialKeys(),
                                                     pool: PidBatchPool(lowWaterMark: 0), roots: await badIssuer.roots)
        let cb = try await badIssuerServices.authorize(await badIssuerGateway.beginCredentialAuthorization(.mdl))
        let cfg = try await badIssuerGateway.completeCredentialAuthorization(callback: cb)
        await #expect(throws: LiveWalletError.unexpectedResponse) {
            try await badIssuerGateway.issueAuthorizedCredential(configurationID: cfg)
        }
    }

    // Direct dot-segment checks on URLComponents.
    #expect(!hasDotPathSegment(try #require(URLComponents(string: "https://pid.bg-open-wallet.bg/oauth/v1..2/token"))))
    #expect(hasDotPathSegment(try #require(URLComponents(string: "https://pid.bg-open-wallet.bg/oauth/../token"))))
    #expect(hasDotPathSegment(try #require(URLComponents(string: "https://pid.bg-open-wallet.bg/oauth/%2e%2e/token"))))
    #expect(hasDotPathSegment(try #require(URLComponents(string: "https://pid.bg-open-wallet.bg/oauth/%2E%2E/token"))))
    #expect(hasDotPathSegment(try #require(URLComponents(string: "https://pid.bg-open-wallet.bg/oauth/./token"))))
}

@Test func ehicVerifierSupportsDefaultSdAlgAndRecursiveNestedDisclosures() throws {
    let signer = try TestMdocIssuer(documentSignerEKU: false, sanDNSNames: ["attest.bg-open-wallet.test"])
    let holder = try WalletECDSA.generate()
    let now = Date()
    let epoch = Int(now.timeIntervalSince1970)
    let issuer = "https://attest.bg-open-wallet.test"
    let vct = "eu.europa.ec.eudi.ehic.1"

    func digestOf(_ disclosure: String) throws -> String {
        WalletEncoding.base64URL(try WalletCrypto.sha256(Data(disclosure.utf8)))
    }

    func signRawPayload(_ payloadData: Data, disclosures: [String]) throws -> String {
        let header = json(["alg": "ES256", "typ": "dc+sd-jwt", "x5c": [signer.leafDER.base64EncodedString()]])
        let token = try jwt(header, payloadData) { try WalletECDSA.signRaw($0, with: signer.key) }
        return ([token] + disclosures).joined(separator: "~") + "~"
    }

    func signPayload(_ payload: [String: Any], disclosures: [String]) throws -> String {
        try signRawPayload(json(payload), disclosures: disclosures)
    }

    func basePayload(includeSdAlg: Bool = true) -> [String: Any] {
        var payload: [String: Any] = [
            "iss": issuer, "vct": vct, "iat": epoch - 60, "exp": epoch + 86_400,
            "cnf": ["jwk": LiveCredentialWire.jwk(holder.publicKey)],
            "status": ["status_list": ["idx": 3, "uri": "https://status.bg-open-wallet.test/ehic"]],
        ]
        if includeSdAlg { payload["_sd_alg"] = "sha-256" }
        return payload
    }

    func verify(_ sdJWT: String) throws -> HolderSdJwtVerifier.Verified {
        try HolderSdJwtVerifier.verify(
            sdJWT, expectedVCT: vct, expectedIssuer: issuer,
            deviceKey: holder.publicKey, roots: [signer.rootDER], now: now)
    }

    // RFC 9901 §4.1.1: omitted _sd_alg defaults to sha-256.
    let salt1 = WalletEncoding.base64URL(Data(repeating: 1, count: 16))
    let countryDisclosure = WalletEncoding.base64URL(json([salt1, "issuing_country", "BG"]))
    var omittedAlgPayload = basePayload(includeSdAlg: false)
    omittedAlgPayload["_sd"] = [try digestOf(countryDisclosure)]
    let omittedVerified = try verify(try signPayload(omittedAlgPayload, disclosures: [countryDisclosure]))
    #expect(omittedVerified.claims == ["issuing_country"])

    // Explicit null, non-string, or unsupported _sd_alg must be rejected.
    let omittedRaw = String(decoding: json(omittedAlgPayload), as: UTF8.self)
    for badAlgJSON in ["null", #""sha-512""#, #""md5""#, "256", "true"] {
        let mutated = String(omittedRaw.dropLast()) + ",\"_sd_alg\":\(badAlgJSON)}"
        #expect(throws: WalletIssue.invalidSignature) {
            _ = try verify(try signRawPayload(Data(mutated.utf8), disclosures: [countryDisclosure]))
        }
    }

    // RFC 9901 §7.1: valid nested disclosures inside insurance._sd, inside a disclosed object, and in an array.
    let salt2 = WalletEncoding.base64URL(Data(repeating: 2, count: 16))
    let salt3 = WalletEncoding.base64URL(Data(repeating: 3, count: 16))
    let salt4 = WalletEncoding.base64URL(Data(repeating: 4, count: 16))
    let salt5 = WalletEncoding.base64URL(Data(repeating: 5, count: 16))
    let nestedInstID = WalletEncoding.base64URL(json([salt2, "institution_id", "BG-NHIF-1000"]))
    let nestedInner = WalletEncoding.base64URL(json([salt3, "code", "EU-EHIC"]))
    let nestedDetails = WalletEncoding.base64URL(json([salt4, "details", ["_sd": [try digestOf(nestedInner)]]]))
    let arrayElem = WalletEncoding.base64URL(json([salt5, "emergency_care"]))
    var nestedPayload = basePayload(includeSdAlg: false)
    nestedPayload["insurance"] = ["_sd": [try digestOf(nestedInstID), try digestOf(nestedDetails)]]
    nestedPayload["benefits"] = [["...": try digestOf(arrayElem)]]
    let nestedVerified = try verify(try signPayload(nestedPayload, disclosures: [nestedInstID, nestedDetails, nestedInner, arrayElem]))
    #expect(nestedVerified.claims == ["insurance.institution_id", "insurance.details", "insurance.details.code", "benefits[0]"])

    // Duplicate digest across root _sd and nested insurance._sd must be rejected.
    var dupAcrossLevels = basePayload()
    dupAcrossLevels["_sd"] = [try digestOf(nestedInstID)]
    dupAcrossLevels["insurance"] = ["_sd": [try digestOf(nestedInstID)]]
    #expect(throws: WalletIssue.invalidSignature) {
        _ = try verify(try signPayload(dupAcrossLevels, disclosures: [nestedInstID]))
    }

    // Plaintext collision inside nested object must be rejected.
    var nestedCollision = basePayload()
    nestedCollision["insurance"] = ["institution_id": "BG-PLAIN", "_sd": [try digestOf(nestedInstID)]]
    #expect(throws: WalletIssue.invalidSignature) {
        _ = try verify(try signPayload(nestedCollision, disclosures: [nestedInstID]))
    }

    // Reserved claim names _sd and ... inside nested object must be rejected.
    for reserved in ["_sd", "..."] {
        let badNested = WalletEncoding.base64URL(json([salt2, reserved, "bad"]))
        var payload = basePayload()
        payload["insurance"] = ["_sd": [try digestOf(badNested)]]
        #expect(throws: WalletIssue.invalidSignature) {
            _ = try verify(try signPayload(payload, disclosures: [badNested]))
        }
    }

    // Unreferenced disclosure presented in the SD-JWT must be rejected.
    let unusedDisclosure = WalletEncoding.base64URL(json([salt2, "unused", "x"]))
    #expect(throws: WalletIssue.invalidSignature) {
        _ = try verify(try signPayload(nestedPayload, disclosures: [nestedInstID, nestedDetails, nestedInner, arrayElem, unusedDisclosure]))
    }
}

@Test func ehicVerifierRequiresLeafSANBindingToIssuerAndSeparatesTrustRoots() async throws {
    let holder = try WalletECDSA.generate()
    let now = Date()
    let epoch = Int(now.timeIntervalSince1970)
    let issuer = "https://attest.bg-open-wallet.test"
    let issuerWithPort = "https://attest.bg-open-wallet.test:443"
    let vct = "eu.europa.ec.eudi.ehic.1"

    func signEHIC(signer: TestMdocIssuer, iss: String) throws -> String {
        let salt = WalletEncoding.base64URL(Data(repeating: 3, count: 16))
        let disclosure = WalletEncoding.base64URL(json([salt, "issuing_country", "BG"]))
        let digest = WalletEncoding.base64URL(try WalletCrypto.sha256(Data(disclosure.utf8)))
        let header: [String: Any] = ["alg": "ES256", "typ": "dc+sd-jwt", "x5c": [signer.leafDER.base64EncodedString()]]
        let payload: [String: Any] = [
            "iss": iss, "vct": vct, "_sd_alg": "sha-256", "_sd": [digest],
            "iat": epoch - 60, "exp": epoch + 86_400,
            "cnf": ["jwk": LiveCredentialWire.jwk(holder.publicKey)],
            "status": ["status_list": ["idx": 3, "uri": "https://status.bg-open-wallet.test/ehic"]],
        ]
        let token = try jwt(header, payload) { try WalletECDSA.signRaw($0, with: signer.key) }
        return "\(token)~\(disclosure)~"
    }

    // Matching dNSName (case-insensitive) and URI SAN (canonicalized HTTPS :443) succeed.
    let dnsSigner = try TestMdocIssuer(documentSignerEKU: false, sanDNSNames: ["ATTEST.bg-open-wallet.test"], now: now)
    let verifiedDNS = try HolderSdJwtVerifier.verify(
        try signEHIC(signer: dnsSigner, iss: issuer),
        expectedVCT: vct, expectedIssuer: issuer, deviceKey: holder.publicKey, roots: [dnsSigner.rootDER], now: now)
    #expect(verifiedDNS.claims == ["issuing_country"])

    let uriSigner = try TestMdocIssuer(documentSignerEKU: false, sanURIs: ["https://attest.bg-open-wallet.test"], now: now)
    let verifiedURI = try HolderSdJwtVerifier.verify(
        try signEHIC(signer: uriSigner, iss: issuerWithPort),
        expectedVCT: vct, expectedIssuer: issuerWithPort, deviceKey: holder.publicKey, roots: [uriSigner.rootDER], now: now)
    #expect(verifiedURI.claims == ["issuing_country"])

    // (a) Trusted leaf with no SAN must be rejected.
    let noSAN = try TestMdocIssuer(documentSignerEKU: false, now: now)
    #expect(throws: WalletIssue.invalidSignature) {
        _ = try HolderSdJwtVerifier.verify(
            try signEHIC(signer: noSAN, iss: issuer),
            expectedVCT: vct, expectedIssuer: issuer, deviceKey: holder.publicKey, roots: [noSAN.rootDER], now: now)
    }

    // (b) Trusted leaf with wrong host, wrong URI path, or wildcard dNSName must be rejected.
    for badSigner in [
        try TestMdocIssuer(documentSignerEKU: false, sanDNSNames: ["other.bg-open-wallet.test"], now: now),
        try TestMdocIssuer(documentSignerEKU: false, sanDNSNames: ["*.bg-open-wallet.test"], now: now),
        try TestMdocIssuer(documentSignerEKU: false, sanURIs: ["https://attest.bg-open-wallet.test/other"], now: now),
        try TestMdocIssuer(documentSignerEKU: false, sanURIs: ["https://evil.bg-open-wallet.test"], now: now),
    ] {
        #expect(throws: WalletIssue.invalidSignature) {
            _ = try HolderSdJwtVerifier.verify(
                try signEHIC(signer: badSigner, iss: issuer),
                expectedVCT: vct, expectedIssuer: issuer, deviceKey: holder.publicKey, roots: [badSigner.rootDER], now: now)
        }
    }

    // Separated PID vs EAA trust roots refuse cross-role issuance, including when eaaIssuerTrustRoots is omitted (default []).
    let fixture = try IssuerFixture()
    let pidOnlyDefaultGateway = LiveWalletHTTPGateway(
        transport: fixture, domains: fixture.domains, storage: MemoryWalletStorage(),
        credentialAuthorizer: GrantedAuthorizer(), credentialKeys: MemoryCredentialKeys(),
        pidBatchPool: PidBatchPool(lowWaterMark: 0),
        issuerTrustRoots: [fixture.mdoc.rootDER])
    await #expect(throws: LiveWalletError.trustRequired) { _ = try await pidOnlyDefaultGateway.issueMDL() }
    await #expect(throws: LiveWalletError.trustRequired) { _ = try await pidOnlyDefaultGateway.issueEHIC() }
    #expect(try await pidOnlyDefaultGateway.issuePIDBatch(count: 1) == 1)
}

@Test func pidDiscoveryRejectsDifferentIssuerPathOrSpelling() async throws {
    // Direct OpenID4VCI §12.2.4 exact UTF-8 string equality checks (no host-case folding or :443 stripping).
    #expect(LiveWalletHTTPGateway.matchesDiscoveryIssuer(
        "https://issuer.bg-open-wallet.bg:443", target: "https://issuer.bg-open-wallet.bg:443"))
    #expect(!LiveWalletHTTPGateway.matchesDiscoveryIssuer(
        "https://PID.EXAMPLE:443/tenant-a", target: "https://pid.example/tenant-a"))
    #expect(!LiveWalletHTTPGateway.matchesDiscoveryIssuer(
        "https://pid.example:443/tenant-a", target: "https://pid.example/tenant-a"))
    #expect(!LiveWalletHTTPGateway.matchesDiscoveryIssuer(
        "https://PID.EXAMPLE/tenant-a", target: "https://pid.example/tenant-a"))
    #expect(!LiveWalletHTTPGateway.matchesDiscoveryIssuer(
        "https://pid.example/tenant-b", target: "https://pid.example/tenant-a"))
    #expect(!LiveWalletHTTPGateway.matchesDiscoveryIssuer(
        "https://pid.example/tenant-a/", target: "https://pid.example/tenant-a"))
    #expect(!LiveWalletHTTPGateway.matchesDiscoveryIssuer(
        "https://pid.example/", target: "https://pid.example"))

    // End-to-end PID discovery rejects metadata claiming a different path, host case, or explicit :443 on the PID host.
    for wrongIssuer in [pidIssuer + "/tenant-b", pidIssuer + ":443", "https://PID.bg-open-wallet.test"] {
        let fixture = try IssuerFixture()
        await fixture.configurePIDNonce(mobile: true, issuerOverride: wrongIssuer)
        let keys = MemoryCredentialKeys()
        let pool = PidBatchPool(lowWaterMark: 0)
        let gateway = liveGateway(fixture, keys: keys, pool: pool, storage: MemoryWalletStorage(), roots: await fixture.roots)
        await #expect(throws: LiveWalletError.unexpectedResponse) {
            _ = try await gateway.issuePIDBatch(count: 1)
        }
        #expect(keys.liveAliases.isEmpty)
        #expect(pool.remainingCount == 0)
    }
}

@Test func pidBatchRejectsInvalidBatchSizeAndCapsOmittedBatchMetadataToSingleProof() async throws {
    let invalidPayloads = [
        #"{"credential_issuer":"\#(pidIssuer)","mobile_nonce_endpoint":"\#(pidIssuer)/advertised/mobile-nonce","batch_credential_issuance":{"batch_size":1}}"#,
        #"{"credential_issuer":"\#(pidIssuer)","mobile_nonce_endpoint":"\#(pidIssuer)/advertised/mobile-nonce","batch_credential_issuance":{"batch_size":0}}"#,
        #"{"credential_issuer":"\#(pidIssuer)","mobile_nonce_endpoint":"\#(pidIssuer)/advertised/mobile-nonce","batch_credential_issuance":{"batch_size":-2}}"#,
        #"{"credential_issuer":"\#(pidIssuer)","mobile_nonce_endpoint":"\#(pidIssuer)/advertised/mobile-nonce","batch_credential_issuance":{"batch_size":2.5}}"#,
        #"{"credential_issuer":"\#(pidIssuer)","mobile_nonce_endpoint":"\#(pidIssuer)/advertised/mobile-nonce","batch_credential_issuance":{"batch_size":"2"}}"#,
        #"{"credential_issuer":"\#(pidIssuer)","mobile_nonce_endpoint":"\#(pidIssuer)/advertised/mobile-nonce","batch_credential_issuance":null}"#,
    ]
    for raw in invalidPayloads {
        let fixture = try IssuerFixture()
        await fixture.configurePIDNonce(mobile: true, rawBatchMetadata: Data(raw.utf8))
        let keys = MemoryCredentialKeys()
        let pool = PidBatchPool(lowWaterMark: 0)
        let gateway = liveGateway(fixture, keys: keys, pool: pool, storage: MemoryWalletStorage(), roots: await fixture.roots)
        await #expect(throws: LiveWalletError.unexpectedResponse) {
            _ = try await gateway.issuePIDBatch(count: 2)
        }
        #expect(keys.liveAliases.isEmpty)
        #expect(await fixture.proofCount == 0)
    }

    // When batch_credential_issuance is omitted, cap requested proofs to 1 (never 10).
    let singleFixture = try IssuerFixture()
    await singleFixture.configurePIDNonce(mobile: true, batchSize: nil, advertiseBatch: false)
    let singleKeys = MemoryCredentialKeys()
    let singlePool = PidBatchPool(lowWaterMark: 0)
    let singleGateway = liveGateway(singleFixture, keys: singleKeys, pool: singlePool, storage: MemoryWalletStorage(),
                                    roots: await singleFixture.roots)
    #expect(try await singleGateway.issuePIDBatch(count: LiveWalletHTTPGateway.defaultPIDBatch) == 1)
    #expect(await singleFixture.proofCount == 1)
    #expect(singleKeys.liveAliases.count == 1)
    #expect(singlePool.remainingCount == 1)
}

@Test func advertisedEndpointsRetainQueryParametersWhileDpopHtuOmitsQuery() async throws {
    let sampleURL = try #require(URL(string: "https://ISSUER.EXAMPLE:443/credential?tenant=bg"))
    #expect(try LiveWalletHTTPGateway.dpopHTU(for: sampleURL) == "https://issuer.example/credential")

    let domains = try LiveServiceDomains(base: "bg-open-wallet.bg", attestationAuthority: "issuer.bg-open-wallet.bg:443")
    let issuer = try IssuerFixture(domains: domains, nonceInProfile: true, explicitExtendedPort: true,
                                   endpointQuery: "?tenant=bg")
    let services = try OAuthServices(issuer: issuer, explicitDefaultPort: true, oauthQuery: "?tenant=bg")
    let keys = MemoryCredentialKeys()
    let pool = PidBatchPool(lowWaterMark: 0)
    let gateway = try authorizedGateway(services, keys: keys, pool: pool, roots: await issuer.roots)

    for kind in [CredentialKind.pid, .mdl, .ehic] {
        let authorizeURL = try await gateway.beginCredentialAuthorization(kind)
        #expect(authorizeURL.absoluteString.hasPrefix(
            "https://pid.bg-open-wallet.bg/oauth/\(fixtureRunID)/authorize?tenant=bg&client_id="))
        let callback = try await services.authorize(authorizeURL)
        let configuration = try await gateway.completeCredentialAuthorization(callback: callback)
        try await gateway.issueAuthorizedCredential(configurationID: configuration)
    }

    let oauthURLs = await services.oauthRequestURLs
    #expect(oauthURLs.contains("https://pid.bg-open-wallet.bg/oauth/\(fixtureRunID)/par?tenant=bg"))
    #expect(oauthURLs.contains("https://pid.bg-open-wallet.bg/oauth/\(fixtureRunID)/token?tenant=bg"))
    let issuerURLs = await issuer.rawRequestURLs
    #expect(issuerURLs.contains("https://pid.bg-open-wallet.bg/advertised/mobile-nonce?tenant=bg"))
    #expect(issuerURLs.contains("https://issuer.bg-open-wallet.bg/openid4vci/\(fixtureRunID)/extended/nonce?tenant=bg"))
    #expect(issuerURLs.contains("https://issuer.bg-open-wallet.bg/openid4vci/\(fixtureRunID)/mdl-credential?tenant=bg"))
    #expect(issuerURLs.contains("https://issuer.bg-open-wallet.bg/openid4vci/\(fixtureRunID)/ehic-credential?tenant=bg"))

    let dpopHTUs = await services.dpopHTUs
    #expect(!dpopHTUs.isEmpty)
    #expect(dpopHTUs.allSatisfy { !$0.contains("?") && !$0.contains("#") })
    #expect(dpopHTUs.contains("https://pid.bg-open-wallet.bg/oauth/\(fixtureRunID)/token"))
    #expect(dpopHTUs.contains("https://issuer.bg-open-wallet.bg/openid4vci/\(fixtureRunID)/mdl-credential"))
    #expect(dpopHTUs.contains("https://issuer.bg-open-wallet.bg/openid4vci/\(fixtureRunID)/ehic-credential"))

    // Fragments and userinfo must still be rejected on advertised endpoints.
    for badEndpoint in [
        pidIssuer + "/advertised/mobile-nonce?tenant=bg#frag",
        "https://user@pid.bg-open-wallet.test/advertised/mobile-nonce?tenant=bg",
    ] {
        let badFixture = try IssuerFixture()
        await badFixture.configurePIDNonce(mobile: true, endpoint: badEndpoint)
        let badGateway = liveGateway(badFixture, keys: MemoryCredentialKeys(), pool: PidBatchPool(lowWaterMark: 0),
                                     storage: MemoryWalletStorage(), roots: await badFixture.roots)
        await #expect(throws: LiveWalletError.unexpectedResponse) {
            _ = try await badGateway.issuePIDBatch(count: 1)
        }
    }
}

@Test func missingPidSummaryVaultStillMarksUsablePooledPidValid() async throws {
    let now = Date()
    let pool = PidBatchPool(lowWaterMark: 0)
    try pool.addBatch([
        SingleUsePidInstance(
            instanceID: "pid-1", keyAlias: "alias-1", statusIndex: 1,
            encodedCredential: Data("mdoc-1".utf8), validUntil: now.addingTimeInterval(3_600)),
        SingleUsePidInstance(
            instanceID: "pid-2", keyAlias: "alias-2", statusIndex: 2,
            encodedCredential: Data("mdoc-2".utf8), validUntil: now.addingTimeInterval(7_200)),
    ])
    let emptyStorage = MemoryWalletStorage()
    let gateway = LiveWalletHTTPGateway(
        transport: IssuerFixtureRefusing(), domains: .synthetic, storage: emptyStorage,
        pidBatchPool: pool, clock: { now })
    let documents = await gateway.snapshot().documents
    let pidDoc = try #require(documents.first { $0.kind == .pid })
    #expect(pidDoc.remainingCount == 2)
    #expect(pidDoc.issuedAt <= now)
    #expect(pidDoc.expires == now.addingTimeInterval(7_200))
    #expect(pidDoc.isValid(at: now))
}
