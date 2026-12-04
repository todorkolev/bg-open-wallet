import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
import Testing
@testable import IOSWalletCore

// Round-2 regressions: live OpenID4VCI issuance (batch PID, mDL, EHIC) with holder-side
// verification and encrypted storage, live wallet-owned proximity engagement, scanned engagement
// URI validation and the runtime demo-mode boundary.

private let fixtureRunID = WalletEncoding.base64URL(Data(repeating: 1, count: 16))
private let fixtureIssuanceID = WalletEncoding.base64URL(Data(repeating: 2, count: 16))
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

    var run = fixtureRunID
    var transactionID: String? = nil
    func runID() async throws -> String { run }
    func pidIssuanceTransactionID() async throws -> String? { transactionID }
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
    case ageOnlyPID, extraPID, pidStatusMissing, canonicallyEquivalentStatusURI, wrongPIDSigner, missingPIDClaim, clearPIDClaim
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
    private struct PendingPairBatch {
        let batchID: String
        let mdocBytes: Data
        let mdocKey: WalletECPublicKey
        var sdJwtBytes: Data?
        var sdJwtKey: WalletECPublicKey?
        let requestID: String
        let challenge: String
    }

    nonisolated let domains: LiveServiceDomains
    let mdoc: TestMdocIssuer
    let pidSdJwt: TestMdocIssuer
    let receiptKey: WalletECDSAKey
    nonisolated let signingHistory: PIDSigningHistory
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
    private var advertiseBatchEndpoint = true
    private var pidBatchEndpointOverride: String?
    private var explicitPIDPort = false
    private var pidIssuerOverride: String?
    private var pidNonceEndpoint: String?
    private var pidNonce: String?
    private var issuedPIDNonce: String?
    private var pidNonceResponse: Data?
    private var advertisedPIDBatchSize: Int? = LiveWalletHTTPGateway.defaultPIDBatch
    private var advertiseBatchMetadata = true
    private var rawBatchMetadataOverride: Data?
    private var rejectKeyAssurance = false
    private var failCompanionSdJwt = false
    private var invalidCompanionNonce = false
    private var activationExpired = false
    private var activationRevoked = false
    private var malformedChallenge: String?
    private var credentialTransactionHeader = true
    private var statusFormatOverride: String?
    private var statusRunOverride: String?
    private(set) var companionAttemptKeys: [WalletECPublicKey] = []

    func configureRound18(invalidNonce: Bool = false, expired: Bool = false, challenge: String? = nil,
                          transactionHeader: Bool = true, statusFormat: String? = nil, statusRun: String? = nil) {
        invalidCompanionNonce = invalidNonce
        activationExpired = expired
        malformedChallenge = challenge
        credentialTransactionHeader = transactionHeader
        statusFormatOverride = statusFormat
        statusRunOverride = statusRun
    }
    private var activationLineage = PIDActivationLineage.initial
    private var statusOriginOverride: String?
    func setActivationLineage(_ lineage: PIDActivationLineage) { activationLineage = lineage }
    func setStatusOrigin(_ origin: String) { statusOriginOverride = origin }

    private var failPairActivationChallenge = false
    private var tamperActivationChallengeDigest = false
    private var omitActivationReceipt = false
    private var tamperActivationReceiptSignature = false
    private var tamperActivationReceiptHighS = false
    private var tamperActivationReceiptProofDigests = false
    private var pendingPairBatches: [String: PendingPairBatch] = [:]
    private var lastPidBatchID: String?
    private var loseActivationResponse = false
    private var documentSignerReceipt = false
    private var fractionalReceipt = false
    private var committedActivation: (Data, [String: Any])?
    private(set) var activationRequests: [Data] = []

    func revokeCommittedActivation() { activationRevoked = true }

    func configureReceipt(lost: Bool = false, documentSigner: Bool = false, fractional: Bool = false) {
        loseActivationResponse = lost
        documentSignerReceipt = documentSigner
        fractionalReceipt = fractional
    }

    init(domains: LiveServiceDomains = .synthetic, nonceInProfile: Bool = false, explicitExtendedPort: Bool = false,
         extendedEndpointPrefix: String = "/openid4vci/\(fixtureRunID)", endpointQuery: String = "") throws {
        self.domains = domains
        self.nonceInProfile = nonceInProfile
        self.explicitExtendedPort = explicitExtendedPort
        self.extendedEndpointPrefix = extendedEndpointPrefix
        self.endpointQuery = endpointQuery
        mdoc = try TestMdocIssuer(sanDNSNames: [LiveWalletService.pid.authority(in: domains)])
        pidSdJwt = try TestMdocIssuer(documentSignerEKU: false, sanDNSNames: [LiveWalletService.pid.authority(in: domains)])
        receiptKey = try WalletECDSA.generate()
        signingHistory = try PIDSigningHistory(runID: fixtureRunID, rows: [(PIDSigningHistory.Role.mdoc, mdoc), (.sdJwt, pidSdJwt)].map { role, issuer in
            let spki = issuer.key.publicKey.spkiDER
            let notBefore = Date(timeIntervalSince1970: floor(issuer.chain.leaf.notBefore.timeIntervalSince1970))
            return PIDSigningHistory.Row(role: role,
                keyVersionID: role.rawValue + "." + WalletEncoding.base64URL(try WalletCrypto.sha256(spki)),
                certificateDigest: try WalletEncoding.sha256Hex(issuer.leafDER), spkiDigest: try WalletEncoding.sha256Hex(spki),
                state: "CURRENT", signingNotBefore: role == .mdoc ? notBefore : .distantPast, signingNotAfter: .distantFuture)
        } + [PIDSigningHistory.Row(role: .receipt,
            keyVersionID: LivePIDPairActivation.keyVersionID(for: receiptKey.publicKey.spkiDER),
            certificateDigest: "", spkiDigest: WalletEncoding.sha256Hex(receiptKey.publicKey.spkiDER),
            state: "CURRENT", signingNotBefore: .distantPast, signingNotAfter: .distantFuture)])
        ehicSigner = try TestMdocIssuer(documentSignerEKU: false, sanDNSNames: [LiveWalletService.attestation.authority(in: domains)])
        foreign = try TestMdocIssuer(sanDNSNames: [LiveWalletService.attestation.authority(in: domains)])
    }

    var roots: [Data] { [mdoc.rootDER, ehicSigner.rootDER] }

    func set(_ tamper: Tamper) { self.tamper = tamper }

    func corruptEHIC(_ part: EHICJSONPart, with fault: WireJSONFault) { ehicJSONFault = (part, fault) }

    func configurePIDNonce(mobile: Bool, endpoint: String? = nil, batchSize: Int? = LiveWalletHTTPGateway.defaultPIDBatch,
                           advertiseBatch: Bool = true, rawBatchMetadata: Data? = nil, explicitPort: Bool = false,
                           issuerOverride: String? = nil, advertiseBatchEndpoint: Bool = true,
                           batchEndpointOverride: String? = nil) {
        advertiseMobileNonce = mobile
        explicitPIDPort = explicitPort
        pidNonceEndpoint = endpoint
        advertisedPIDBatchSize = batchSize
        advertiseBatchMetadata = advertiseBatch
        rawBatchMetadataOverride = rawBatchMetadata
        pidIssuerOverride = issuerOverride
        self.advertiseBatchEndpoint = advertiseBatchEndpoint
        pidBatchEndpointOverride = batchEndpointOverride
    }

    func configurePIDPairActivation(
        failCompanionSdJwt: Bool = false, failChallenge: Bool = false, tamperChallengeDigest: Bool = false,
        omitReceipt: Bool = false, tamperReceiptSignature: Bool = false, tamperReceiptHighS: Bool = false,
        tamperReceiptProofDigests: Bool = false
    ) {
        self.failCompanionSdJwt = failCompanionSdJwt
        failPairActivationChallenge = failChallenge
        tamperActivationChallengeDigest = tamperChallengeDigest
        omitActivationReceipt = omitReceipt
        tamperActivationReceiptSignature = tamperReceiptSignature
        tamperActivationReceiptHighS = tamperReceiptHighS
        tamperActivationReceiptProofDigests = tamperReceiptProofDigests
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
                                            "batch_credential_endpoint": pidEndpointBase + "/openid4vci/\(fixtureRunID)/pid-batch-credential"]
            if advertiseMobileNonce {
                metadata["nonce_endpoint"] = pidEndpointBase + "/openid4vci/\(fixtureRunID)/nonce"
                metadata["signed_nonce_endpoint"] = pidNonceEndpoint ?? pidEndpointBase + "/openid4vci/\(fixtureRunID)/signed-nonce"
            }
            if advertiseBatchEndpoint {
                metadata["credential_endpoint"] = pidBatchEndpointOverride ??
                    (pidEndpointBase + "/openid4vci/\(fixtureRunID)/credential")
            }
            if advertiseBatchMetadata, let advertisedPIDBatchSize {
                metadata["batch_credential_issuance"] = ["batch_size": advertisedPIDBatchSize]
            }
            return ok(metadata)
        case (pidHost, "/openid4vci/\(fixtureRunID)/nonce"), (pidHost, "/openid4vci/\(fixtureRunID)/signed-nonce"):
            guard request.httpMethod == "POST", request.httpBody?.isEmpty == true else { throw WalletIssue.invalidSignature }
            if let pidNonceResponse {
                return WalletHTTPResponse(status: 200, contentType: "application/json", body: pidNonceResponse)
            }
            let nonce = try pidNonce ?? jwt(["alg": "ES256"], ["jti": "nonce-\(paths.count)"]) {
                try WalletECDSA.signRaw($0, with: mdoc.key)
            }
            issuedPIDNonce = nonce
            return ok(["c_nonce": nonce])
        case (attestHost, extendedNoncePath):
            guard request.httpMethod == "POST", request.httpBody?.isEmpty == true,
                  request.value(forHTTPHeaderField: "Content-Type") == nil,
                  request.value(forHTTPHeaderField: "Authorization") == nil
            else { throw WalletIssue.invalidSignature }
            return ok(["c_nonce": "nonce-\(paths.count)"])
        case (pidHost, "/openid4vci/\(fixtureRunID)/credential"), (pidHost, "/custom/pid-credential"):
            pidBatchRequestBytes.append(request.httpBody?.count ?? 0)
            if rejectKeyAssurance {
                return WalletHTTPResponse(status: 403, contentType: "application/json",
                                          body: json(["error": "INSUFFICIENT_KEY_ASSURANCE"]))
            }
            let configID = object(request.httpBody ?? Data())["credential_configuration_id"] as? String
            if configID == LiveCredentialWire.pidSdJwtConfiguration {
                if failCompanionSdJwt {
                    return WalletHTTPResponse(status: 503, contentType: "application/json",
                                              body: json(["error": "companion_sd_jwt_unavailable"]))
                }
                let nonce = try #require(issuedPIDNonce)
                if invalidCompanionNonce {
                    invalidCompanionNonce = false
                    companionAttemptKeys += try provenKeys(request, audience: pidIssuer, nonce: nonce,
                                                           configuration: LiveCredentialWire.pidSdJwtConfiguration)
                    return WalletHTTPResponse(status: 400, contentType: "application/json", body: json(["error": "invalid_nonce"]))
                }
                let body = try pidSdJwtBatch(request, nonce: nonce)
                return pidCredentialResponse(body)
            }
            return try pidCredentialResponse(pidBatch(request, nonce: #require(issuedPIDNonce)))
        case (pidHost, "/openid4vci/\(fixtureRunID)/pid-pair-activation"):
            let body = request.httpBody ?? Data()
            activationRequests.append(body)
            if activationExpired {
                return WalletHTTPResponse(status: 400, contentType: "application/json", body: json(["error": "EXPIRED"]))
            }
            if let (prior, receipt) = committedActivation {
                guard body == prior else { throw WalletIssue.invalidSignature }
                if activationRevoked {
                    return WalletHTTPResponse(status: 409, contentType: "application/json", body: json(["error": "CONFLICT"]))
                }
                return ok(receipt.merging(["idempotent": true]) { _, new in new })
            }
            let receipt = try completePIDPairActivation(request)
            if loseActivationResponse {
                committedActivation = (body, receipt)
                throw URLError(.networkConnectionLost)
            }
            return ok(receipt)
        case (pidHost, let p) where p.hasPrefix("/openid4vci/\(fixtureRunID)/pid-pair-activation/"):
            if failPairActivationChallenge {
                return WalletHTTPResponse(status: 503, contentType: "application/json",
                                          body: json(["error": "activation_challenge_unavailable"]))
            }
            let issuanceID = String(p.dropFirst("/openid4vci/\(fixtureRunID)/pid-pair-activation/".count))
            return ok(try pidPairActivationChallenge(issuanceID: issuanceID))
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

    private func pidCredentialResponse(_ body: [String: Any]) -> WalletHTTPResponse {
        WalletHTTPResponse(status: 200, contentType: "application/json", body: json(body),
                           headers: credentialTransactionHeader ? ["bgow-issuance-transaction-id": fixtureIssuanceID] : [:])
    }

    private func pidBatch(_ request: URLRequest, nonce: String) throws -> [String: Any] {
        let keys = try provenKeys(request, audience: pidIssuer, nonce: nonce, configuration: LiveCredentialWire.pidConfiguration)
        guard keys.count == 1, let key = keys.first, lastPidBatchID == nil,
              request.value(forHTTPHeaderField: "OAuth-Client-Attestation") == nil
        else { throw WalletIssue.invalidSignature }
        if tamper == .shortBatch { return ["credentials": [] as [[String: String]]] }
        batches += 1
        let signer = tamper == .foreignIssuer ? foreign : mdoc
        let bound = tamper == .wrongDeviceKey ? try WalletECDSA.generate().publicKey : key
        let docType = tamper == .ageOnlyPID ? MdocIssuerSignedVerifier.ageDocType : MdocIssuerSignedVerifier.pidDocType
        let status: (Int64, String)? = tamper == .pidStatusMissing ? nil : (1, (statusOriginOverride ?? domains.issuerIdentifier("status")) + "/pid-mdoc/v1/\(fixtureRunID)/list-1")
        let elements = docType == MdocIssuerSignedVerifier.pidDocType
            ? TestMdocIssuer.pidElements : [(DisclosureMinimizer.ageAttribute, Data([0xf5]))]
        let validFrom = Date(timeIntervalSince1970: floor(signer.chain.leaf.notBefore.timeIntervalSince1970))
        let leafNotAfter = Date(timeIntervalSince1970: floor(signer.chain.leaf.notAfter.timeIntervalSince1970))
        let rootNotAfter = Date(timeIntervalSince1970: floor(signer.chain.root.notAfter.timeIntervalSince1970))
        let validUntil = min(validFrom.addingTimeInterval(MdocIssuerSignedVerifier.maxMsoValiditySeconds), min(leafNotAfter, rootNotAfter))
        let bytes = try signer.issuerSigned(
            docType: docType, elements: elements, deviceKey: bound,
            validFrom: validFrom, validUntil: validUntil, status: status
        )
        pendingPairBatches[fixtureIssuanceID] = PendingPairBatch(
            batchID: fixtureIssuanceID, mdocBytes: bytes, mdocKey: key, sdJwtBytes: nil, sdJwtKey: nil,
            requestID: "act-req-\(batches)", challenge: WalletEncoding.base64URL(Data(repeating: UInt8(batches), count: 32)))
        lastPidBatchID = fixtureIssuanceID
        let row = ["credential": WalletEncoding.base64URL(bytes)]
        return ["credentials": tamper == .extraPID ? [row, row] : [row]]
    }

    private func pidSdJwtBatch(_ request: URLRequest, nonce: String) throws -> [String: Any] {
        let keys = try provenKeys(request, audience: pidIssuer, nonce: nonce,
                                  configuration: LiveCredentialWire.pidSdJwtConfiguration)
        guard keys.count == 1, let holderKey = keys.first, let id = lastPidBatchID,
              var entry = pendingPairBatches[id], holderKey != entry.mdocKey, entry.sdJwtBytes == nil,
              request.value(forHTTPHeaderField: "OAuth-Client-Attestation") == nil
        else { throw WalletIssue.invalidSignature }
        var attributes: [String: Any] = [
            "family_name": "Ivanova", "given_name": "Elena", "birthdate": "2000-01-01",
            "place_of_birth": ["country": "BG"], "nationalities": ["BG"], "issuing_authority": "Synthetic issuer",
            "issuing_country": "BG", "personal_administrative_number": "SYN-1234",
        ]
        if tamper == .missingPIDClaim { attributes["birthdate"] = nil }
        let disclosures = attributes.keys.sorted().enumerated().map { index, name in
            let salt = WalletEncoding.base64URL(Data(repeating: UInt8(index + 11), count: 16))
            return WalletEncoding.base64URL(json([salt, name, attributes[name]!] as [Any]))
        }
        let digests = try disclosures.map { WalletEncoding.base64URL(try WalletCrypto.sha256(Data($0.utf8))) }.sorted()
        let now = Int(Date().timeIntervalSince1970)
        let signer = tamper == .wrongPIDSigner ? mdoc : pidSdJwt
        let kid = "pid-sd-jwt-signer." + WalletEncoding.base64URL(try WalletCrypto.sha256(signer.key.publicKey.spkiDER))
        let header: [String: Any] = ["alg": "ES256", "typ": "dc+sd-jwt", "kid": kid, "x5c": [signer.leafDER.base64EncodedString()]]
        var claims: [String: Any] = [
            "iss": pidIssuer, "vct": LiveCredentialWire.pidSdJwtVCT, "_sd_alg": "sha-256", "_sd": digests,
            "iat": now - 60, "nbf": now - 60, "exp": now + 86_400,
            "cnf": ["jwk": LiveCredentialWire.jwk(holderKey)],
            "status": ["status_list": ["idx": 100, "uri": "\(statusOriginOverride ?? domains.issuerIdentifier("status"))/\(statusFormatOverride ?? "pid-sd-jwt")/v1/\(statusRunOverride ?? fixtureRunID)/list-1"]],
        ]
        if tamper == .clearPIDClaim { claims["given_name"] = "Elena" }
        let token = try jwt(header, claims) { try WalletECDSA.signRaw($0, with: signer.key) }
        let sdJwt = ([token] + disclosures + [""]).joined(separator: "~")
        entry.sdJwtBytes = Data(sdJwt.utf8)
        entry.sdJwtKey = holderKey
        companionAttemptKeys.append(holderKey)
        pendingPairBatches[id] = entry
        return ["credentials": [["credential": sdJwt]]]
    }

    private func pidPairActivationChallenge(issuanceID: String) throws -> [String: Any] {
        guard let entry = pendingPairBatches[issuanceID],
              let sdJwtBytes = entry.sdJwtBytes, let sdJwtKey = entry.sdJwtKey
        else { throw WalletIssue.invalidSignature }
        let digest = try LivePIDPairActivation.orderedPairDigest(
            mdocBytes: entry.mdocBytes, mdocKey: entry.mdocKey, sdJwtBytes: sdJwtBytes, sdJwtKey: sdJwtKey)
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        return [
            "activation_request_id": entry.requestID,
            "activation_challenge": malformedChallenge ?? entry.challenge,
            "ordered_pair_digest": tamperActivationChallengeDigest ? String(repeating: "0", count: 64) : digest,
            "expires_at": formatter.string(from: Date().addingTimeInterval(300)),
        ]
    }

    private func completePIDPairActivation(_ request: URLRequest) throws -> [String: Any] {
        let body = object(request.httpBody ?? Data())
        guard let issuanceID = body["issuance_transaction_id"] as? String,
              let proofs = body["proofs"] as? [String], proofs.count == 2,
              let entry = pendingPairBatches[issuanceID],
              let sdJwtBytes = entry.sdJwtBytes, let sdJwtKey = entry.sdJwtKey
        else { throw WalletIssue.invalidSignature }
        let orderedPairDigest = try LivePIDPairActivation.orderedPairDigest(
            mdocBytes: entry.mdocBytes, mdocKey: entry.mdocKey, sdJwtBytes: sdJwtBytes, sdJwtKey: sdJwtKey)
        let expectedPayload = try LivePIDPairActivation.activationPayloadBytes(
            runID: fixtureRunID, issuanceTransactionID: issuanceID,
            activationRequestID: entry.requestID, activationChallenge: entry.challenge,
            orderedPairDigest: orderedPairDigest, lineage: activationLineage)
        for (proof, key) in zip(proofs, [entry.mdocKey, sdJwtKey]) {
            let parts = proof.split(separator: ".").map(String.init)
            guard parts.count == 3,
                  let payloadBytes = try? WalletEncoding.decodeBase64URL(parts[1], field: "p"),
                  payloadBytes == expectedPayload,
                  let sig = try? WalletEncoding.decodeBase64URL(parts[2], field: "s"),
                  LivePIDPairActivation.isLowSRaw(sig),
                  WalletECDSA.verifyRaw(sig, data: Data("\(parts[0]).\(parts[1])".utf8), publicKey: key)
            else { throw WalletIssue.invalidSignature }
        }
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        let activatedAt = Date().addingTimeInterval(-1)
        let expiresAt = activatedAt.addingTimeInterval(86_400)
        let activatedAtText = formatter.string(from: activatedAt)
        let expiresAtText = fractionalReceipt
            ? String(formatter.string(from: expiresAt).dropLast()) + ".500Z"
            : formatter.string(from: expiresAt)
        if omitActivationReceipt {
            return ["activatedAt": activatedAtText, "expiresAt": expiresAtText, "idempotent": false]
        }
        var proofDigests = try proofs.map { try WalletEncoding.sha256Hex(Data($0.utf8)) }
        if tamperActivationReceiptProofDigests { proofDigests.reverse() }
        let signer = documentSignerReceipt ? mdoc.key : receiptKey
        var header: [String: Any] = [
            "alg": "ES256",
            "kid": try LivePIDPairActivation.keyVersionID(for: signer.publicKey.spkiDER),
            "typ": LivePIDPairActivation.activationReceiptType,
        ]
        if documentSignerReceipt { header["x5c"] = [mdoc.leafDER.base64EncodedString()] }
        let receiptHeader = try CanonicalJSON.encode(header)
        let receiptPayload = try CanonicalJSON.encode([
            "activated_at": activatedAtText,
            "activation_challenge": entry.challenge,
            "activation_kind": activationLineage.kind.rawValue,
            "activation_request_id": entry.requestID,
            "domain": LivePIDPairActivation.activationReceiptDomain,
            "expires_at": expiresAtText,
            "issuance_transaction_id": issuanceID,
            "ordered_pair_digest": orderedPairDigest,
            "ordered_proof_digests": proofDigests,
            "predecessor_disposition": activationLineage.disposition,
            "predecessor_pair_reference": activationLineage.predecessor,
            "predecessor_status_outbox_commit_reference": activationLineage.kind == .initial ? "NONE_INITIAL" :
                activationLineage.lostUnitStatusCommit ?? WalletEncoding.base64URL(Data(repeating: 31, count: 16)),
            "profile_id": LivePIDPairActivation.profileID,
            "run_id": fixtureRunID,
        ] as [String: Any])
        let signingInput = WalletEncoding.base64URL(receiptHeader) + "." + WalletEncoding.base64URL(receiptPayload)
        var rawSig = try WalletECDSA.signRaw(Data(signingInput.utf8), with: signer)
        if tamperActivationReceiptSignature {
            var bytes = Array(rawSig)
            bytes[0] ^= 0xFF
            rawSig = Data(bytes)
        } else if tamperActivationReceiptHighS {
            rawSig = Self.makeHighSRaw(rawSig)
        }
        let receipt = signingInput + "." + WalletEncoding.base64URL(rawSig)
        return ["receipt": receipt, "activatedAt": activatedAtText, "expiresAt": expiresAtText, "idempotent": false]
    }

    private static func makeHighSRaw(_ rawLowS: Data) -> Data {
        let order: [UInt8] = [
            0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
        ]
        let bytes = Array(rawLowS)
        let s = Array(bytes[32..<64])
        var highS = [UInt8](repeating: 0, count: 32)
        var borrow = 0
        for index in stride(from: 31, through: 0, by: -1) {
            let diff = Int(order[index]) - Int(s[index]) - borrow
            if diff < 0 {
                highS[index] = UInt8(diff + 256)
                borrow = 1
            } else {
                highS[index] = UInt8(diff)
                borrow = 0
            }
        }
        return Data(bytes[0..<32]) + Data(highS)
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
                         authorizer: (any LiveCredentialAuthorizer)? = GrantedAuthorizer(),
                         receiptKey: WalletECPublicKey? = nil, signingHistory: PIDSigningHistory? = nil,
                         lostUnitReplacement: PIDLostUnitReplacement? = nil,
                         clock: @escaping @Sendable () -> Date = Date.init) -> LiveWalletHTTPGateway {
    LiveWalletHTTPGateway(transport: fixture, domains: fixture.domains, storage: storage, credentialAuthorizer: authorizer,
                          credentialKeys: keys, pidBatchPool: pool, issuerTrustRoots: roots,
                          eaaIssuerTrustRoots: eaaRoots ?? roots, pidActivationReceiptKey: receiptKey ?? fixture.receiptKey.publicKey,
                          pidSdJwtTrustRoots: [fixture.pidSdJwt.rootDER], pidSigningHistory: signingHistory ?? fixture.signingHistory,
                          lostUnitReplacement: lostUnitReplacement, clock: clock)
}

@Test func initialPIDUsesTwoOrderedSingleCredentialRequestsAndOneReceipt() async throws {
    let fixture = try IssuerFixture()
    let keys = MemoryCredentialKeys()
    let pool = PidBatchPool(lowWaterMark: 0)
    let gateway = liveGateway(fixture, keys: keys, pool: pool, storage: MemoryWalletStorage(), roots: await fixture.roots)
    #expect(try await gateway.issuePIDBatch(count: 3) == 1)
    #expect(pool.remainingCount == 1)
    #expect(keys.liveAliases.count == 2 && keys.deletedAliases.isEmpty)
    #expect(await fixture.proofCount == 2)
    let prefix = "pid.bg-open-wallet.test/openid4vci/\(fixtureRunID)"
    #expect(await fixture.paths.dropFirst() == [
        prefix + "/signed-nonce", prefix + "/credential", prefix + "/signed-nonce", prefix + "/credential",
        prefix + "/pid-pair-activation/" + fixtureIssuanceID, prefix + "/pid-pair-activation",
    ])
    let document = try #require(await gateway.snapshot().documents.first)
    #expect(document.remainingCount == 1 && document.issuer == pidIssuer && document.receipt != nil)
}

@Test func round2PidBatchRefusesForgedOrIncompleteBatchesAndDestroysEveryFreshKey() async throws {
    for tamper in [Tamper.foreignIssuer, .shortBatch, .extraPID, .wrongDeviceKey, .ageOnlyPID, .pidStatusMissing, .wrongPIDSigner, .missingPIDClaim, .clearPIDClaim] {
        let fixture = try IssuerFixture()
        await fixture.set(tamper)
        let keys = MemoryCredentialKeys()
        let pool = PidBatchPool(lowWaterMark: 0)
        let gateway = liveGateway(fixture, keys: keys, pool: pool, storage: MemoryWalletStorage(), roots: await fixture.roots)
        await #expect(throws: (any Error).self) { try await gateway.issuePIDBatch(count: 3) }
        #expect(pool.remainingCount == 0)
        #expect(keys.liveAliases.isEmpty)
        #expect(keys.deletedAliases.count == 1 || keys.deletedAliases.count == 2)
        #expect(await gateway.snapshot().documents.isEmpty)
    }
}

@Test func initialPIDIgnoresAdvertisedBatchSizeAndAcceptsDefaultPort() async throws {
    let fixture = try IssuerFixture()
    let keys = MemoryCredentialKeys()
    let pool = PidBatchPool(lowWaterMark: 0)
    let gateway = liveGateway(fixture, keys: keys, pool: pool, storage: MemoryWalletStorage(), roots: await fixture.roots)
    await fixture.configurePIDNonce(mobile: true, batchSize: 2, explicitPort: true)
    #expect(try await gateway.issuePIDBatch(count: 12) == 1)
    #expect(await fixture.paths.filter { $0.hasSuffix("/signed-nonce") }.count == 2)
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
                                  authorizer: GrantedAuthorizer(keyAttestationPadding: 48_000))
    #expect(try await withinLimit.issuePIDBatch(count: 1) == 1)
    let posted = await fixture.pidBatchRequestBytes
    let size = try #require(posted.first)
    #expect((64_000...65_536).contains(size))

    let keys = MemoryCredentialKeys()
    let oversized = liveGateway(fixture, keys: keys, pool: PidBatchPool(lowWaterMark: 0),
                                 storage: MemoryWalletStorage(), roots: await fixture.roots,
                                 authorizer: GrantedAuthorizer(keyAttestationPadding: 50_000))
    await #expect(throws: LiveWalletError.unexpectedResponse) { try await oversized.issuePIDBatch(count: 1) }
    #expect(await fixture.pidBatchRequestBytes == posted)
    #expect(keys.liveAliases.isEmpty && keys.deletedAliases.count == 1)
}

@Test func initialPIDRequiresNonceEndpointBeforeGeneratingKeys() async throws {
    let fixture = try IssuerFixture()
    let keys = MemoryCredentialKeys()
    let gateway = liveGateway(fixture, keys: keys, pool: PidBatchPool(lowWaterMark: 0),
                              storage: MemoryWalletStorage(), roots: await fixture.roots)
    await fixture.configurePIDNonce(mobile: false)
    await #expect(throws: LiveWalletError.unexpectedResponse) { try await gateway.issuePIDBatch(count: 1) }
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

@Test func pidNonceRejectsOversizeValueBeforeGeneratingKeys() async throws {
    let fixture = try IssuerFixture()
    let keys = MemoryCredentialKeys()
    let gateway = liveGateway(fixture, keys: keys, pool: PidBatchPool(lowWaterMark: 0),
                              storage: MemoryWalletStorage(), roots: await fixture.roots)
    #expect(try await fixture.signPIDNonce(padding: 690) > 1_024)
    await #expect(throws: WalletContractError.rejected("c_nonce length is out of range")) {
        try await gateway.issuePIDBatch(count: 1)
    }
    #expect(keys.liveAliases.isEmpty && keys.deletedAliases.isEmpty)
    #expect(await fixture.proofCount == 0)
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
    #expect(keys.deletedAliases.count == 1)
    #expect(await fixture.paths.filter { $0.hasSuffix("/credential") }.count == 1)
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
    private let issuerOverride: String?
    private let authorizeEndpointOverride: String?
    private var parExpiresInJSON: String? = "300"
    private var parURIOverride: String?
    private var expectHardwareEvidence = false

    func requireHardwareEvidence() { expectHardwareEvidence = true }
    private var tokenExpiresInJSON: String? = "900"
    private var refreshTokenFixture = String(repeating: "A", count: 43)
    private var domains: LiveServiceDomains { issuer.domains }
    private var pidHost: String { LiveWalletService.pid.authority(in: domains) }
    private var providerHost: String { LiveWalletService.walletProvider.authority(in: domains) }
    private var pidIssuer: String { issuerOverride ?? ("https://" + pidHost) }
    private var pidEndpointBase: String { "https://" + pidHost + (explicitDefaultPort ? ":443" : "") }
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
         oauthPathPrefix: String = "/oauth/\(fixtureRunID)", oauthQuery: String = "",
         issuerOverride: String? = nil, authorizeEndpointOverride: String? = nil) throws {
        self.issuer = issuer
        self.explicitDefaultPort = explicitDefaultPort
        self.providerChallengeFault = providerChallengeFault
        self.oauthPathPrefix = oauthPathPrefix
        self.oauthQuery = oauthQuery
        self.issuerOverride = issuerOverride
        self.authorizeEndpointOverride = authorizeEndpointOverride
        let unitKeys = PhysicalSecureKeyAdapter(operations: UnitKeyOperations())
        let handle = try unitKeys.createKey(id: "unit", purpose: .unit)
        self.unitKeys = unitKeys
        enrolledKey = try WalletECDSA.publicKey(fromSPKI: unitKeys.publicKey(for: handle))
    }

    func setRefreshToken(_ value: String) { refreshTokenFixture = value }
    func setPARURI(_ value: String?) { parURIOverride = value }
    func setPARExpiresInJSON(_ value: String?) { parExpiresInJSON = value }
    func setTokenExpiresInJSON(_ value: String?) { tokenExpiresInJSON = value }

    func exchange(_ request: URLRequest, limit: Int) async throws -> WalletHTTPResponse {
        guard let url = request.url, let host = url.host else { throw WalletIssue.liveUnavailable }
        let rawPath = URLComponents(url: url, resolvingAgainstBaseURL: false)?.percentEncodedPath ?? url.path
        requestedHosts.insert(host)
        let ok = { (body: Any) in WalletHTTPResponse(status: 200, contentType: "application/json", body: json(body)) }
        switch (host, rawPath) {
        case (pidHost, "/.well-known/oauth-authorization-server"):
            return ok([
                "issuer": pidIssuer,
                "authorization_endpoint": authorizeEndpointOverride ?? "\(pidEndpointBase)\(oauthPathPrefix)/authorize\(oauthQuery)",
                "pushed_authorization_request_endpoint": "\(pidEndpointBase)\(oauthPathPrefix)/par\(oauthQuery)",
                "token_endpoint": "\(pidEndpointBase)\(oauthPathPrefix)/token\(oauthQuery)",
                "code_challenge_methods_supported": ["S256"],
            ])
        case (pidHost, "\(oauthPathPrefix)/par"):
            oauthRequestURLs.append(url.absoluteString)
            let (names, form) = try parse(request)
            let wia = try verifyWIA(request, audience: pidIssuer)
            let isPID = form["scope"] == LiveWalletCredentialAuthorizer.pidScope
            let extra = isPID ? ["proof_of_age_replenishment_dpop_jkt", "proof_of_age_replenishment_dpop_proof"] : []
            guard names == (["client_id", "code_challenge", "code_challenge_method", "dpop_jkt", "redirect_uri",
                             "response_type", "scope", "state"] + extra).sorted(),
                  isPID || [LiveCredentialWire.mdlConfiguration, LiveCredentialWire.ehicConfiguration].contains(form["scope"] ?? ""),
                  request.value(forHTTPHeaderField: "DPoP") == nil,
                  form["client_id"] == walletClientID, form["code_challenge_method"] == "S256",
                  form["response_type"] == "code",
                  form["redirect_uri"] == "https://" + domains.authority("wallet") + "/oauth2/ios/callback",
                  try WalletEncoding.decodeBase64URL(form["state"] ?? "", field: "state").count == 32,
                  usedWIAs.insert(wia).inserted
            else { throw WalletIssue.invalidSignature }
            if isPID { try verifyReplenishment(form, binding: form, url: url) }
            let uri = parURIOverride ?? "urn:ietf:params:oauth:request_uri:\(usedWIAs.count)"
            pars[uri] = Par(form: form, wia: wia)
            let expiresField = parExpiresInJSON.map { ",\"expires_in\":\($0)" } ?? ""
            return WalletHTTPResponse(status: 201, contentType: "application/json",
                                      body: Data("{\"request_uri\":\"\(uri)\"\(expiresField)}".utf8))
        case (pidHost, "\(oauthPathPrefix)/token"):
            oauthRequestURLs.append(url.absoluteString)
            let (names, form) = try parse(request)
            guard form["grant_type"] == "authorization_code", let code = form["code"],
                  let par = codes.removeValue(forKey: code), form["redirect_uri"] == par.form["redirect_uri"],
                  WalletEncoding.base64URL(try WalletCrypto.sha256(Data((form["code_verifier"] ?? "").utf8)))
                    == par.form["code_challenge"],
                  try verifyWIA(request, audience: pidIssuer) == par.wia,
                  try verifyDPoP(request, url: url, accessToken: nil) == par.form["dpop_jkt"],
                  let scope = par.form["scope"], let jkt = par.form["dpop_jkt"]
            else { throw WalletIssue.invalidSignature }
            let isPID = scope == LiveWalletCredentialAuthorizer.pidScope
            let extra = isPID ? ["proof_of_age_replenishment_dpop_proof"] : []
            guard names == (["client_id", "code", "code_verifier", "grant_type", "redirect_uri"] + extra).sorted()
            else { throw WalletIssue.invalidSignature }
            if isPID {
                try verifyReplenishment(form, binding: par.form, url: url)
                grants["pid-access"] = (jkt, par.wia)
                tokenKeys.insert(jkt)
                let expiresField = tokenExpiresInJSON.map { ",\"expires_in\":\($0)" } ?? ""
                return WalletHTTPResponse(status: 200, contentType: "application/json",
                    body: Data("{\"access_token\":\"pid-access\",\"token_type\":\"DPoP\",\"refresh_token\":\"\(refreshTokenFixture)\"\(expiresField)}".utf8),
                    headers: ["BgOw-IsSuAnCe-TrAnSaCtIoN-Id": fixtureIssuanceID])
            }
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
            let expectedFields = Set(["nonce", "keys", "key_proofs"] + (expectHardwareEvidence ? ["hardware_attestation"] : []))
            if expectHardwareEvidence {
                guard let evidence = body["hardware_attestation"] as? [String: String],
                      evidence == ["type": "apple_app_attest", "key_id": "test-key",
                                   "attestation_object": Data([1, 2, 3]).base64EncodedString()]
                else { throw WalletIssue.invalidSignature }
            }
            guard Set(body.keys) == expectedFields, let nonce = body["nonce"] as? String,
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
        let code = WalletEncoding.base64URL(Data(repeating: UInt8(usedWIAs.count), count: 32))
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
        let requestedConfig = object(request.httpBody ?? Data())["credential_configuration_id"] as? String ?? ""
        let isPID = [LiveCredentialWire.pidConfiguration, LiveCredentialWire.pidSdJwtConfiguration].contains(requestedConfig)
        let matchesGrant = isPID ? token == "pid-access" : token == "token-" + requestedConfig
        guard let grant = grants[token], try verifyDPoP(request, url: url, accessToken: token) == grant.jkt,
              isPID ? request.value(forHTTPHeaderField: "OAuth-Client-Attestation") == nil : try verifyWIA(request, audience: audience) == grant.wia,
              matchesGrant
        else { throw WalletIssue.invalidSignature }
        var served = request
        served.setValue("DPoP access-token", forHTTPHeaderField: "Authorization")
        if !isPID { served.setValue("wia.header.sig", forHTTPHeaderField: "OAuth-Client-Attestation") }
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

    private func verifyReplenishment(_ form: [String: String], binding: [String: String], url: URL) throws {
        let jktField = "proof_of_age_replenishment_dpop_jkt"
        let proofField = "proof_of_age_replenishment_dpop_proof"
        guard let proof = form[proofField], let dedicated = binding[jktField],
              let ordinary = binding["dpop_jkt"], ordinary != dedicated
        else { throw WalletIssue.invalidSignature }
        let (header, claims) = try verified(proof) { header in
            let publicKey = try key(header["jwk"] as? [String: Any] ?? [:])
            guard try LiveWalletCredentialAuthorizer.thumbprint(publicKey) == dedicated else { throw WalletIssue.invalidSignature }
            return publicKey
        }
        guard Set(header.keys) == ["alg", "jwk", "typ"], header["alg"] as? String == "ES256",
              header["typ"] as? String == "application/vnd.bg-open-wallet.proof-of-age-replenishment-dpop-proof+jwt",
              Set(claims.keys) == ["aud", "client_id", "htm", "htu", "iat", "jti", "ordinary_transaction_dpop_jkt",
                                    "profile_id", jktField, "run_id", "scope"],
              claims["aud"] as? String == pidIssuer, claims["client_id"] as? String == walletClientID,
              claims["htm"] as? String == "POST", claims["htu"] as? String == url.absoluteString,
              claims["ordinary_transaction_dpop_jkt"] as? String == ordinary, claims[jktField] as? String == dedicated,
              claims["run_id"] as? String == fixtureRunID, claims["profile_id"] as? String == "onboarding-synthetic-v1",
              claims["scope"] as? String == "proof_of_age_replenishment",
              let jti = claims["jti"] as? String, try LiveCredentialWire.canonicalBase64URL(jti, bytes: 16).count == 16,
              replenishmentJTIs.insert(jti).inserted
        else { throw WalletIssue.invalidSignature }
    }

    private var replenishmentJTIs = Set<String>()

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
                               roots: [Data], eaaRoots: [Data]? = nil,
                               liveAuthorizer: LiveWalletCredentialAuthorizer? = nil,
                               proofOfAge: (any LiveProofOfAgeTransport)? = nil) throws -> LiveWalletHTTPGateway {
    let store = MemoryLiveActivationStateStore()
    try store.save(JSONEncoder().encode(LiveActivationState(unit: .init(
        unitHandle: "unit", accountHandle: "account", keyReference: "unit",
        keyDigest: WalletEncoding.sha256Hex(services.enrolledKey.spkiDER)))))
    return LiveWalletHTTPGateway(
        transport: services, domains: services.issuer.domains, storage: MemoryWalletStorage(),
        activationStore: store, sessionKeys: services.unitKeys,
        credentialAuthorizer: liveAuthorizer ?? LiveWalletCredentialAuthorizer(keys: keys, runID: fixtureRunID, domains: services.issuer.domains),
        credentialKeys: keys, pidBatchPool: pool, issuerTrustRoots: roots,
        eaaIssuerTrustRoots: eaaRoots ?? roots, pidActivationReceiptKey: services.issuer.receiptKey.publicKey,
        pidSdJwtTrustRoots: [services.issuer.pidSdJwt.rootDER], pidSigningHistory: services.issuer.signingHistory, proofOfAge: proofOfAge,
        poaIssuerTrust: LivePoaIssuerTrust(plannedTeardown: Date().addingTimeInterval(40 * 86_400)) { encoded, target, _, at in
            try MdocIssuerSignedVerifier.verify(encoded, trustedIssuerRoots: roots,
                expectedDeviceKey: target, admittedDocTypes: [MdocIssuerSignedVerifier.ageDocType], now: at)
        })
}

@Test(arguments: [false, true])
func round3H2ProductionAuthorizerIssuesMdlAndEhicEndToEnd(production: Bool) async throws {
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

    for kind in [CredentialKind.mdl, .ehic] {
        let callback = try await services.authorize(await gateway.beginCredentialAuthorization(kind))
        let configuration = try await gateway.completeCredentialAuthorization(callback: callback)
        try await gateway.issueAuthorizedCredential(configurationID: configuration)
        // A redirect is single-use.
        await #expect(throws: LiveWalletError.unexpectedResponse) {
            try await gateway.completeCredentialAuthorization(callback: callback)
        }
    }
    #expect(await services.tokenKeys.count == 1)
    #expect(Set(await gateway.snapshot().documents.map(\.kind)) == [.mdl, .ehic])
    #expect(pool.remainingCount == 0)
    #expect(await services.providerPaths == ["instance", "key", "instance", "key"])
    #expect(keys.liveAliases.count == 3)
    let holderKeys = await services.attestedHolderKeys
    #expect(holderKeys.map(\.count) == [1, 1])
    #expect(Set(holderKeys.flatMap { $0.map(\.spkiDER) }).count == 2)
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
    let invalidValues: [String?] = [#""abc""#, "true", "false", "1.5", "1.0", "0", "-5", "299", "301", "86401", "null", nil]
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
    // The PID token response carries the profile lifetime.
    let issuer = try IssuerFixture()
    let services = try OAuthServices(issuer: issuer)
    await services.setPARExpiresInJSON("300")
    await services.setTokenExpiresInJSON("900")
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
        issuerTrustRoots: [fixture.mdoc.rootDER], pidActivationReceiptKey: fixture.receiptKey.publicKey,
        pidSdJwtTrustRoots: [fixture.pidSdJwt.rootDER], pidSigningHistory: fixture.signingHistory)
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
    let batchEndpoint = "\(pidIssuer)/openid4vci/\(fixtureRunID)/pid-batch-credential"
    let invalidPayloads = [
        #"{"credential_issuer":"\#(pidIssuer)","mobile_nonce_endpoint":"\#(pidIssuer)/advertised/mobile-nonce","batch_credential_endpoint":"\#(batchEndpoint)","batch_credential_issuance":{"batch_size":1}}"#,
        #"{"credential_issuer":"\#(pidIssuer)","mobile_nonce_endpoint":"\#(pidIssuer)/advertised/mobile-nonce","batch_credential_endpoint":"\#(batchEndpoint)","batch_credential_issuance":{"batch_size":0}}"#,
        #"{"credential_issuer":"\#(pidIssuer)","mobile_nonce_endpoint":"\#(pidIssuer)/advertised/mobile-nonce","batch_credential_endpoint":"\#(batchEndpoint)","batch_credential_issuance":{"batch_size":-2}}"#,
        #"{"credential_issuer":"\#(pidIssuer)","mobile_nonce_endpoint":"\#(pidIssuer)/advertised/mobile-nonce","batch_credential_endpoint":"\#(batchEndpoint)","batch_credential_issuance":{"batch_size":2.5}}"#,
        #"{"credential_issuer":"\#(pidIssuer)","mobile_nonce_endpoint":"\#(pidIssuer)/advertised/mobile-nonce","batch_credential_endpoint":"\#(batchEndpoint)","batch_credential_issuance":{"batch_size":"2"}}"#,
        #"{"credential_issuer":"\#(pidIssuer)","mobile_nonce_endpoint":"\#(pidIssuer)/advertised/mobile-nonce","batch_credential_endpoint":"\#(batchEndpoint)","batch_credential_issuance":null}"#,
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

    // When batch_credential_issuance is omitted, cap requested mdoc proofs to 1 (plus 1 companion SD-JWT proof).
    let singleFixture = try IssuerFixture()
    await singleFixture.configurePIDNonce(mobile: true, batchSize: nil, advertiseBatch: false)
    let singleKeys = MemoryCredentialKeys()
    let singlePool = PidBatchPool(lowWaterMark: 0)
    let singleGateway = liveGateway(singleFixture, keys: singleKeys, pool: singlePool, storage: MemoryWalletStorage(),
                                    roots: await singleFixture.roots)
    #expect(try await singleGateway.issuePIDBatch(count: LiveWalletHTTPGateway.defaultPIDBatch) == 1)
    #expect(await singleFixture.proofCount == 2)
    #expect(singleKeys.liveAliases.count == 2)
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

    for kind in [CredentialKind.mdl, .ehic] {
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

private final class Round17PIDPoolStore: PidBatchPoolPersistence, @unchecked Sendable {
    private let lock = NSLock()
    private var snapshot: PidBatchPoolSnapshot?
    private var fails = false
    func load() throws -> PidBatchPoolSnapshot? { lock.withLock { snapshot } }
    func save(_ snapshot: PidBatchPoolSnapshot) throws {
        try lock.withLock {
            if fails { throw WalletIssue.storage }
            self.snapshot = snapshot
        }
    }
    func failWrites() { lock.withLock { fails = true } }
}

@Test func receiptlessPIDFromOlderWalletCannotBePresentedAfterReopen() async throws {
    let store = Round17PIDPoolStore()
    let legacy = SingleUsePidInstance(instanceID: "legacy", keyAlias: "legacy-key", statusIndex: 1,
        encodedCredential: Data("old mdoc".utf8))
    try store.save(PidBatchPoolSnapshot(available: [legacy], consumedInstanceIDs: [], consumedKeyAliases: []))
    let pool = try PidBatchPool(persistence: store)
    #expect(pool.remainingCount == 0)
    #expect(try pool.peekNextAvailable(at: Date()) { $0.instanceID } == nil)
    #expect(throws: PidBatchPoolError.exhausted) { try pool.consumeNextForPresentation() }
    let gateway = LiveWalletHTTPGateway(transport: IssuerFixtureRefusing(), domains: .synthetic, pidBatchPool: pool)
    #expect(await gateway.snapshot().documents.isEmpty)
}

@Test func lostPIDActivationResponseResendsExactRequestAndRestoresCompanionBinding() async throws {
    let fixture = try IssuerFixture()
    await fixture.configureReceipt(lost: true)
    let store = Round17PIDPoolStore()
    let vault = MemoryWalletStorage()
    let keys = MemoryCredentialKeys()
    let pool = try PidBatchPool(persistence: store)
    let first = liveGateway(fixture, keys: keys, pool: pool, storage: vault, roots: await fixture.roots)
    await #expect(throws: URLError.self) { try await first.issuePIDBatch() }
    #expect(keys.liveAliases.count == 2 && keys.deletedAliases.isEmpty)
    #expect(try pool.peekNextAvailable(at: Date()) { $0.instanceID } == nil)
    let pending = try #require(try LiveCredentialVault(storage: vault).load().pendingPIDPair)
    let reopened = try PidBatchPool(persistence: store)
    let afterExpiry = try #require(pending.challengeExpiresAt).addingTimeInterval(1)
    let retry = liveGateway(fixture, keys: keys, pool: reopened, storage: vault, roots: await fixture.roots,
                            authorizer: GrantedAuthorizer(), clock: { afterExpiry })
    #expect(try await retry.issuePIDBatch() == 1)
    let submittedBody = try #require(pending.requestBody)
    #expect(await fixture.activationRequests == [submittedBody, submittedBody])
    #expect(try LiveCredentialVault(storage: vault).load().pendingPIDPair == nil)
    let restored = try PidBatchPool(persistence: store)
    let pair = try #require(restored.latestActivatedPair)
    #expect(pair.issuanceID == fixtureIssuanceID && pair.orderedPairDigest == pending.orderedPairDigest)
    #expect(pair.sdJwt == pending.sdJwt && pair.sdJwtAlias == pending.sdJwtAlias)
    #expect(keys.publicKey(alias: pair.sdJwtAlias) != nil)
    #expect(pair.receiptDigest == (await retry.snapshot().documents.first?.receipt))
    let extra = SingleUsePidInstance(instanceID: "outside-pair", keyAlias: "outside", statusIndex: 2,
        encodedCredential: Data("extra".utf8))
    #expect(throws: PidBatchPoolError.self) { try restored.addBatch([extra], verifiedPair: pair) }
}

@Test func failedPIDPoolAdmissionDoesNotChangeTheExistingReceipt() async throws {
    let fixture = try IssuerFixture()
    let keys = MemoryCredentialKeys()
    let store = Round17PIDPoolStore()
    let pool = try PidBatchPool(persistence: store)
    let predecessor = WalletEncoding.base64URL(Data(repeating: 77, count: 16))
    await fixture.setActivationLineage(PIDActivationLineage(kind: .ordinaryReissuance, predecessor: predecessor))
    let priorKey = try WalletECDSA.generate()
    let priorMdoc = try fixture.mdoc.issuerSigned(docType: MdocIssuerSignedVerifier.pidDocType,
        elements: TestMdocIssuer.pidElements, deviceKey: priorKey.publicKey)
    let prior = SingleUsePidInstance(instanceID: predecessor, keyAlias: "prior", statusIndex: 3,
        encodedCredential: priorMdoc)
    let receipt = String(repeating: "a", count: 64)
    let binding = PIDPairBinding(issuanceID: predecessor, issuer: pidIssuer, activatedAt: Date(),
        receiptDigest: receipt, orderedPairDigest: String(repeating: "b", count: 64), mdocID: prior.instanceID,
        mdocAlias: prior.keyAlias, mdocDigest: try WalletEncoding.sha256Hex(prior.encodedCredential),
        sdJwt: "prior-sd-jwt", sdJwtAlias: "prior-sd-jwt-key")
    _ = try pool.addBatch([prior], verifiedPair: binding)
    store.failWrites()
    let gateway = liveGateway(fixture, keys: keys, pool: pool, storage: MemoryWalletStorage(), roots: await fixture.roots)
    await #expect(throws: WalletIssue.storage) { try await gateway.issuePIDBatch() }
    #expect(await gateway.snapshot().documents.first?.receipt == receipt)
    #expect(try PidBatchPool(persistence: store).latestActivatedPair == binding)
}

@Test func pidIssuanceRefusesMdocOnlyAndInvalidPairActivationReceiptsWithoutAdmittingToPool() async throws {
    let failureCases: [(String, (IssuerFixture) async -> Void)] = [
        ("companion_sd_jwt_failed", { await $0.configurePIDPairActivation(failCompanionSdJwt: true) }),
        ("activation_challenge_failed", { await $0.configurePIDPairActivation(failChallenge: true) }),
        ("challenge_digest_mismatch", { await $0.configurePIDPairActivation(tamperChallengeDigest: true) }),
        ("missing_receipt", { await $0.configurePIDPairActivation(omitReceipt: true) }),
        ("forged_receipt_signature", { await $0.configurePIDPairActivation(tamperReceiptSignature: true) }),
        ("high_s_receipt_signature", { await $0.configurePIDPairActivation(tamperReceiptHighS: true) }),
        ("wrong_proof_digests", { await $0.configurePIDPairActivation(tamperReceiptProofDigests: true) }),
        ("document_signer", { await $0.configureReceipt(documentSigner: true) }),
        ("fractional_lifetime", { await $0.configureReceipt(fractional: true) }),
    ]
    for (name, configure) in failureCases {
        let fixture = try IssuerFixture()
        await configure(fixture)
        let keys = MemoryCredentialKeys()
        let pool = PidBatchPool(lowWaterMark: 0)
        let gateway = liveGateway(fixture, keys: keys, pool: pool, storage: MemoryWalletStorage(), roots: await fixture.roots)
        await #expect(throws: (any Error).self) { _ = try await gateway.beginPID(.standard) }
        #expect(pool.remainingCount == 0)
        #expect(keys.liveAliases.count == (name == "companion_sd_jwt_failed" ? 0 : 2))
        #expect(await gateway.snapshot().documents.isEmpty)
    }
}

@Test func initialPIDRejectsMissingForeignOrInsecureCredentialEndpoint() async throws {
    for (advertise, override) in [(false, nil), (true, "https://foreign.example/credential"), (true, "http://pid.bg-open-wallet.test/credential")] {
        let fixture = try IssuerFixture()
        await fixture.configurePIDNonce(mobile: true, advertiseBatchEndpoint: advertise, batchEndpointOverride: override)
        let keys = MemoryCredentialKeys()
        let pool = PidBatchPool(lowWaterMark: 0)
        let gateway = liveGateway(fixture, keys: keys, pool: pool, storage: MemoryWalletStorage(), roots: await fixture.roots)
        await #expect(throws: LiveWalletError.unexpectedResponse) { try await gateway.issuePIDBatch(count: 1) }
        #expect(keys.liveAliases.isEmpty && pool.remainingCount == 0)
    }
}

@Test func ehicRejectsNoncriticalTlsServerAuthEkuWhileAcceptingDocumentSignerAndAbsentEku() throws {
    func buildChain(ekuOID: String?, sanDNS: String, now: Date) throws -> (rootDER: Data, leafDER: Data, leafKey: WalletECDSAKey) {
        let alg = DerEncoding.sequence(DerEncoding.oid(X509SyntheticIssuer.ecdsaSHA256OID))
        let rootKey = try WalletECDSA.generate()
        let leafKey = try WalletECDSA.generate()
        func dn(_ cn: String) -> Data {
            DerEncoding.sequence(DerEncoding.set(DerEncoding.sequence(DerEncoding.oid("2.5.4.3"), DerEncoding.utf8(cn))))
        }
        func ext(_ oid: String, critical: Bool, _ inner: Data) -> Data {
            critical
                ? DerEncoding.sequence(DerEncoding.oid(oid), DerEncoding.boolean(true), DerEncoding.octetString(inner))
                : DerEncoding.sequence(DerEncoding.oid(oid), DerEncoding.octetString(inner))
        }
        func signCert(publicKey: WalletECPublicKey, signingKey: WalletECDSAKey, issuer: String, subject: String,
                      serialByte: UInt8, extensions: [Data]) throws -> Data {
            let tbs = DerEncoding.sequence(
                DerEncoding.context(0, DerEncoding.integer(2)),
                DerEncoding.unsignedInteger(Data([serialByte, 0x01])), alg,
                dn(issuer),
                DerEncoding.sequence(DerEncoding.utcTime(now.addingTimeInterval(-60)),
                                     DerEncoding.utcTime(now.addingTimeInterval(30 * 86_400))),
                dn(subject), publicKey.spkiDER,
                DerEncoding.context(3, DerEncoding.value(tag: 0x30, DerEncoding.join(extensions)))
            )
            let sig = try WalletECDSA.signDER(tbs, with: signingKey)
            return DerEncoding.sequence(tbs, alg, DerEncoding.bitString(sig))
        }
        let rootDER = try signCert(
            publicKey: rootKey.publicKey, signingKey: rootKey, issuer: "ehic-eku-ca", subject: "ehic-eku-ca",
            serialByte: 0x01, extensions: [
                ext("2.5.29.19", critical: true, DerEncoding.sequence(DerEncoding.boolean(true))),
                ext("2.5.29.15", critical: true, DerEncoding.bitString(Data([0x04]), unusedBits: 2)),
            ])
        var leafExts = [
            ext("2.5.29.19", critical: true, DerEncoding.sequence()),
            ext("2.5.29.15", critical: true, DerEncoding.bitString(Data([0x80]), unusedBits: 7)),
            ext("2.5.29.17", critical: false, DerEncoding.value(tag: 0x30, DerEncoding.value(tag: 0x82, Data(sanDNS.utf8)))),
        ]
        if let ekuOID {
            leafExts.append(ext("2.5.29.37", critical: false, DerEncoding.sequence(DerEncoding.oid(ekuOID))))
        }
        let leafDER = try signCert(
            publicKey: leafKey.publicKey, signingKey: rootKey, issuer: "ehic-eku-ca", subject: "ehic-leaf",
            serialByte: 0x02, extensions: leafExts)
        return (rootDER, leafDER, leafKey)
    }

    let now = Date()
    let epoch = Int(now.timeIntervalSince1970)
    let holder = try WalletECDSA.generate()
    let issuer = "https://attest.bg-open-wallet.test"
    let vct = "eu.europa.ec.eudi.ehic.1"

    func signEHIC(leafDER: Data, leafKey: WalletECDSAKey) throws -> String {
        let salt = WalletEncoding.base64URL(Data(repeating: 4, count: 16))
        let disclosure = WalletEncoding.base64URL(json([salt, "issuing_country", "BG"]))
        let digest = WalletEncoding.base64URL(try WalletCrypto.sha256(Data(disclosure.utf8)))
        let header: [String: Any] = ["alg": "ES256", "typ": "dc+sd-jwt", "x5c": [leafDER.base64EncodedString()]]
        let payload: [String: Any] = [
            "iss": issuer, "vct": vct, "_sd_alg": "sha-256", "_sd": [digest],
            "iat": epoch - 60, "exp": epoch + 86_400,
            "cnf": ["jwk": LiveCredentialWire.jwk(holder.publicKey)],
            "status": ["status_list": ["idx": 3, "uri": "https://status.bg-open-wallet.test/ehic"]],
        ]
        let token = try jwt(header, payload) { try WalletECDSA.signRaw($0, with: leafKey) }
        return "\(token)~\(disclosure)~"
    }

    // Noncritical TLS serverAuth EKU (1.3.6.1.5.5.7.3.1) MUST be rejected per RFC 5280 §4.2.1.12.
    let tlsChain = try buildChain(ekuOID: "1.3.6.1.5.5.7.3.1", sanDNS: "attest.bg-open-wallet.test", now: now)
    #expect(throws: WalletIssue.invalidSignature) {
        _ = try HolderSdJwtVerifier.verify(
            try signEHIC(leafDER: tlsChain.leafDER, leafKey: tlsChain.leafKey),
            expectedVCT: vct, expectedIssuer: issuer, deviceKey: holder.publicKey, roots: [tlsChain.rootDER], now: now)
    }

    // Absent EKU and mdoc Document Signer EKU (1.0.18013.5.1.2) succeed.
    for allowedOID in [nil, "1.0.18013.5.1.2"] as [String?] {
        let okChain = try buildChain(ekuOID: allowedOID, sanDNS: "attest.bg-open-wallet.test", now: now)
        let verified = try HolderSdJwtVerifier.verify(
            try signEHIC(leafDER: okChain.leafDER, leafKey: okChain.leafKey),
            expectedVCT: vct, expectedIssuer: issuer, deviceKey: holder.publicKey, roots: [okChain.rootDER], now: now)
        #expect(verified.claims == ["issuing_country"])
    }
}

@Test func oauthMetadataRejectsNonExactIssuerSpellingAndAppendsAuthorizeQueryCorrectly() async throws {
    // RFC 8414 §3.3 exact byte-for-byte issuer equality: reject uppercase host or explicit :443.
    for wrongIssuer in ["https://PID.BG-OPEN-WALLET.TEST", "https://pid.bg-open-wallet.test:443"] {
        let issuer = try IssuerFixture()
        let services = try OAuthServices(issuer: issuer, issuerOverride: wrongIssuer)
        let gateway = try authorizedGateway(services, keys: MemoryCredentialKeys(), pool: PidBatchPool(lowWaterMark: 0),
                                            roots: await issuer.roots)
        await #expect(throws: LiveWalletError.unexpectedResponse) {
            _ = try await gateway.beginCredentialAuthorization(.pid)
        }
    }

    // Finding 15: authorization_endpoint ending with `?return=why?` must append `&client_id=`, not duplicate `?`.
    let issuer = try IssuerFixture()
    let services = try OAuthServices(
        issuer: issuer,
        authorizeEndpointOverride: "https://pid.bg-open-wallet.test/oauth/\(fixtureRunID)/authorize?return=why?")
    let gateway = try authorizedGateway(services, keys: MemoryCredentialKeys(), pool: PidBatchPool(lowWaterMark: 0),
                                        roots: await issuer.roots)
    let authURL = try await gateway.beginCredentialAuthorization(.pid)
    #expect(authURL.absoluteString.hasPrefix(
        "https://pid.bg-open-wallet.test/oauth/\(fixtureRunID)/authorize?return=why?&client_id="))
    let queryItems = URLComponents(url: authURL, resolvingAgainstBaseURL: false)?.queryItems ?? []
    #expect(queryItems.first(where: { $0.name == "return" })?.value == "why?")
    #expect(queryItems.first(where: { $0.name == "client_id" })?.value == walletClientID)

    // Empty `?` query delimiter appends `client_id=` directly without a leading `&`.
    let emptyQueryServices = try OAuthServices(
        issuer: issuer,
        authorizeEndpointOverride: "https://pid.bg-open-wallet.test/oauth/\(fixtureRunID)/authorize?")
    let emptyQueryGateway = try authorizedGateway(
        emptyQueryServices, keys: MemoryCredentialKeys(), pool: PidBatchPool(lowWaterMark: 0), roots: await issuer.roots)
    let emptyQueryURL = try await emptyQueryGateway.beginCredentialAuthorization(.pid)
    #expect(emptyQueryURL.absoluteString.hasPrefix(
        "https://pid.bg-open-wallet.test/oauth/\(fixtureRunID)/authorize?client_id="))
}

@Test func mdocVerifierRejectsBareMsoMapMissingSignedAndMismatchedSigned() throws {
    let issuer = try TestMdocIssuer()
    let device = try WalletECDSA.generate().publicKey
    let now = Date()
    let validFrom = now.addingTimeInterval(-60)
    let validUntil = now.addingTimeInterval(3_600)
    let docType = MdocIssuerSignedVerifier.mdlDocType
    let namespace = "org.iso.18013.5.1"

    func buildRawIssuerSigned(wrapTag24: Bool, validityPairs: [(Data, Data)]) throws -> Data {
        let item = testTag24(CborEncoding.map([
            (CborEncoding.text("digestID"), CborEncoding.integer(0)),
            (CborEncoding.text("random"), CborEncoding.bytes(Data(repeating: 1, count: 16))),
            (CborEncoding.text("elementIdentifier"), CborEncoding.text("family_name")),
            (CborEncoding.text("elementValue"), CborEncoding.text("Example")),
        ]))
        let digests = CborEncoding.map([(CborEncoding.integer(0), CborEncoding.bytes(try WalletCrypto.sha256(item)))])
        let msoMap = CborEncoding.map([
            (CborEncoding.text("version"), CborEncoding.text("1.0")),
            (CborEncoding.text("digestAlgorithm"), CborEncoding.text("SHA-256")),
            (CborEncoding.text("docType"), CborEncoding.text(docType)),
            (CborEncoding.text("valueDigests"), CborEncoding.map([(CborEncoding.text(namespace), digests)])),
            (CborEncoding.text("deviceKeyInfo"), CborEncoding.map([(CborEncoding.text("deviceKey"), TestMdocIssuer.coseKey(device))])),
            (CborEncoding.text("validityInfo"), CborEncoding.map(validityPairs)),
        ])
        let payload = wrapTag24 ? testTag24(msoMap) : msoMap
        let protected = CborEncoding.map([(CborEncoding.integer(1), CborEncoding.integer(-7))])
        let sigStructure = CborEncoding.array(
            CborEncoding.text("Signature1"), CborEncoding.bytes(protected), CborEncoding.bytes(Data()), CborEncoding.bytes(payload))
        let signature = try WalletECDSA.signRaw(sigStructure, with: issuer.key)
        let issuerAuth = CborEncoding.array(
            CborEncoding.bytes(protected),
            CborEncoding.map([(CborEncoding.integer(33), CborEncoding.bytes(issuer.leafDER))]),
            CborEncoding.bytes(payload),
            CborEncoding.bytes(signature))
        return CborEncoding.map([
            (CborEncoding.text("nameSpaces"), CborEncoding.map([(CborEncoding.text(namespace), CborEncoding.array(item))])),
            (CborEncoding.text("issuerAuth"), issuerAuth),
        ])
    }

    let validPairs = [
        (CborEncoding.text("signed"), TestMdocIssuer.tdate(validFrom)),
        (CborEncoding.text("validFrom"), TestMdocIssuer.tdate(validFrom)),
        (CborEncoding.text("validUntil"), TestMdocIssuer.tdate(validUntil)),
    ]
    let validMdoc = try buildRawIssuerSigned(wrapTag24: true, validityPairs: validPairs)
    _ = try MdocIssuerSignedVerifier.verify(
        validMdoc, trustedIssuerRoots: [issuer.rootDER], expectedDeviceKey: device,
        admittedDocTypes: [docType], now: now)

    // 1. Bare MSO map without CBOR Tag 24 MUST be rejected.
    let bareMso = try buildRawIssuerSigned(wrapTag24: false, validityPairs: validPairs)
    #expect(throws: (any Error).self) {
        _ = try MdocIssuerSignedVerifier.verify(
            bareMso, trustedIssuerRoots: [issuer.rootDER], expectedDeviceKey: device,
            admittedDocTypes: [docType], now: now)
    }

    // 2. Missing validityInfo.signed MUST be rejected.
    let missingSigned = try buildRawIssuerSigned(wrapTag24: true, validityPairs: [
        (CborEncoding.text("validFrom"), TestMdocIssuer.tdate(validFrom)),
        (CborEncoding.text("validUntil"), TestMdocIssuer.tdate(validUntil)),
    ])
    #expect(throws: (any Error).self) {
        _ = try MdocIssuerSignedVerifier.verify(
            missingSigned, trustedIssuerRoots: [issuer.rootDER], expectedDeviceKey: device,
            admittedDocTypes: [docType], now: now)
    }

    // 3. validityInfo.signed != validityInfo.validFrom MUST be rejected.
    let mismatchedSigned = try buildRawIssuerSigned(wrapTag24: true, validityPairs: [
        (CborEncoding.text("signed"), TestMdocIssuer.tdate(validFrom.addingTimeInterval(-30))),
        (CborEncoding.text("validFrom"), TestMdocIssuer.tdate(validFrom)),
        (CborEncoding.text("validUntil"), TestMdocIssuer.tdate(validUntil)),
    ])
    #expect(throws: (any Error).self) {
        _ = try MdocIssuerSignedVerifier.verify(
            mismatchedSigned, trustedIssuerRoots: [issuer.rootDER], expectedDeviceKey: device,
            admittedDocTypes: [docType], now: now)
    }
}

@Test func ehicRejectsNestedSdAlgDirectlyAndInsideDisclosures() throws {
    let signer = try TestMdocIssuer(documentSignerEKU: false, sanDNSNames: ["attest.bg-open-wallet.test"])
    let holder = try WalletECDSA.generate()
    let now = Date()
    let epoch = Int(now.timeIntervalSince1970)
    let issuer = "https://attest.bg-open-wallet.test"
    let vct = "eu.europa.ec.eudi.ehic.1"

    func sign(_ payload: [String: Any], disclosures: [String]) throws -> String {
        let header: [String: Any] = ["alg": "ES256", "typ": "dc+sd-jwt", "x5c": [signer.leafDER.base64EncodedString()]]
        let token = try jwt(header, payload) { try WalletECDSA.signRaw($0, with: signer.key) }
        return ([token] + disclosures).joined(separator: "~") + "~"
    }

    func basePayload() -> [String: Any] {
        [
            "iss": issuer, "vct": vct, "_sd_alg": "sha-256",
            "iat": epoch - 60, "exp": epoch + 86_400,
            "cnf": ["jwk": LiveCredentialWire.jwk(holder.publicKey)],
            "status": ["status_list": ["idx": 3, "uri": "https://status.bg-open-wallet.test/ehic"]],
        ]
    }

    let salt = WalletEncoding.base64URL(Data(repeating: 6, count: 16))
    let countryDisclosure = WalletEncoding.base64URL(json([salt, "issuing_country", "BG"]))
    let countryDigest = WalletEncoding.base64URL(try WalletCrypto.sha256(Data(countryDisclosure.utf8)))

    // 1. Nested object directly containing `_sd_alg` must be rejected (RFC 9901 §4.1.1).
    var nestedDirectPayload = basePayload()
    nestedDirectPayload["insurance"] = ["_sd_alg": "sha-256", "_sd": [countryDigest]]
    #expect(throws: WalletIssue.invalidSignature) {
        _ = try HolderSdJwtVerifier.verify(
            try sign(nestedDirectPayload, disclosures: [countryDisclosure]),
            expectedVCT: vct, expectedIssuer: issuer, deviceKey: holder.publicKey, roots: [signer.rootDER], now: now)
    }

    // 2. Disclosure claim name `_sd_alg` at root or nested level must be rejected.
    let sdAlgDisclosure = WalletEncoding.base64URL(json([salt, "_sd_alg", "sha-256"]))
    let sdAlgDigest = WalletEncoding.base64URL(try WalletCrypto.sha256(Data(sdAlgDisclosure.utf8)))
    var disclosedRootPayload = basePayload()
    disclosedRootPayload["_sd"] = [sdAlgDigest]
    #expect(throws: WalletIssue.invalidSignature) {
        _ = try HolderSdJwtVerifier.verify(
            try sign(disclosedRootPayload, disclosures: [sdAlgDisclosure]),
            expectedVCT: vct, expectedIssuer: issuer, deviceKey: holder.publicKey, roots: [signer.rootDER], now: now)
    }

    // 3. Disclosed object value containing `_sd_alg` must be rejected.
    let disclosedObjWithSdAlg = WalletEncoding.base64URL(json([salt, "insurance", ["_sd_alg": "sha-256", "code": "BG"]]))
    let disclosedObjDigest = WalletEncoding.base64URL(try WalletCrypto.sha256(Data(disclosedObjWithSdAlg.utf8)))
    var disclosedNestedPayload = basePayload()
    disclosedNestedPayload["_sd"] = [disclosedObjDigest]
    #expect(throws: WalletIssue.invalidSignature) {
        _ = try HolderSdJwtVerifier.verify(
            try sign(disclosedNestedPayload, disclosures: [disclosedObjWithSdAlg]),
            expectedVCT: vct, expectedIssuer: issuer, deviceKey: holder.publicKey, roots: [signer.rootDER], now: now)
    }
}

@Test func pidOAuthBindsNewKeysAndReadsTransactionHeader() async throws {
    let fixture = try IssuerFixture()
    await fixture.configureRound18(transactionHeader: false)
    let services = try OAuthServices(issuer: fixture)
    let keys = MemoryCredentialKeys()
    let gateway = try authorizedGateway(services, keys: keys, pool: PidBatchPool(), roots: await fixture.roots)
    for _ in 0..<2 {
        let authorize = try await gateway.beginCredentialAuthorization(.pid)
        let callback = try await services.authorize(authorize)
        #expect(try await gateway.completeCredentialAuthorization(callback: callback) == LiveCredentialWire.pidConfiguration)
    }
    #expect(await services.tokenKeys.count == 2)
    #expect(try await gateway.issuePIDBatch() == 1)
    #expect(await services.providerPaths == ["instance", "instance", "key", "key"])
    #expect(await fixture.paths.filter { $0.hasSuffix("/signed-nonce") }.count == 2)
}

@Test func pidPairRequiresTransactionHeaderFromAtLeastOneResponse() async throws {
    let fixture = try IssuerFixture()
    await fixture.configureRound18(transactionHeader: false)
    let keys = MemoryCredentialKeys()
    let storage = MemoryWalletStorage()
    let gateway = liveGateway(fixture, keys: keys, pool: PidBatchPool(), storage: storage, roots: await fixture.roots)
    await #expect(throws: LiveWalletError.unexpectedResponse) { _ = try await gateway.issuePIDBatch() }
    #expect(keys.liveAliases.isEmpty)
    #expect(try LiveCredentialVault(storage: storage).load().pendingPIDPair == nil)
}

@Test func pidCompanionRetriesWithFreshNonceAndSameHolder() async throws {
    let fixture = try IssuerFixture()
    await fixture.configureRound18(invalidNonce: true)
    let keys = MemoryCredentialKeys()
    let gateway = liveGateway(fixture, keys: keys, pool: PidBatchPool(), storage: MemoryWalletStorage(), roots: await fixture.roots)
    #expect(try await gateway.issuePIDBatch() == 1)
    let attempts = await fixture.companionAttemptKeys
    #expect(attempts.count == 2 && Set(attempts).count == 1)
    #expect(await fixture.paths.filter { $0.hasSuffix("/signed-nonce") }.count == 3)
    #expect(keys.liveAliases.count == 2 && keys.deletedAliases.isEmpty)
}

@Test func pidChallengeOutageRecoversFromDurablePairWithoutReissuance() async throws {
    let fixture = try IssuerFixture()
    await fixture.configurePIDPairActivation(failChallenge: true)
    let keys = MemoryCredentialKeys()
    let storage = MemoryWalletStorage()
    let pool = PidBatchPool()
    let gateway = liveGateway(fixture, keys: keys, pool: pool, storage: storage, roots: await fixture.roots)
    await #expect(throws: LiveWalletError.unexpectedResponse) { _ = try await gateway.issuePIDBatch() }
    let pending = try #require(try LiveCredentialVault(storage: storage).load().pendingPIDPair)
    #expect(pending.requestBody == nil && keys.liveAliases.count == 2 && pool.remainingCount == 0)
    await fixture.configurePIDPairActivation()
    let restarted = liveGateway(fixture, keys: keys, pool: pool, storage: storage, roots: await fixture.roots)
    #expect(try await restarted.issuePIDBatch() == 1)
    #expect(await fixture.pidBatchRequestBytes.count == 2)
    #expect(keys.deletedAliases.isEmpty && pool.remainingCount == 1)
}

@Test func expiredPIDActivationEvictsPendingPairAndKeys() async throws {
    let fixture = try IssuerFixture()
    await fixture.configureRound18(expired: true)
    let keys = MemoryCredentialKeys()
    let storage = MemoryWalletStorage()
    let gateway = liveGateway(fixture, keys: keys, pool: PidBatchPool(), storage: storage, roots: await fixture.roots)
    await #expect(throws: LiveWalletError.unexpectedResponse) { _ = try await gateway.issuePIDBatch() }
    #expect(keys.liveAliases.isEmpty && keys.deletedAliases.count == 2)
    #expect(try LiveCredentialVault(storage: storage).load().pendingPIDPair == nil)
}

@Test func pendingPIDActivationFromAnotherRunIsDiscardedBeforeNetworkRequests() async throws {
    let fixture = try IssuerFixture()
    await fixture.configurePIDPairActivation(failChallenge: true)
    let keys = MemoryCredentialKeys()
    let storage = MemoryWalletStorage()
    let pool = PidBatchPool()
    let original = liveGateway(fixture, keys: keys, pool: pool, storage: storage, roots: await fixture.roots)
    await #expect(throws: LiveWalletError.unexpectedResponse) { _ = try await original.issuePIDBatch() }
    let calls = await fixture.paths
    let otherRun = WalletEncoding.base64URL(Data(repeating: 2, count: 16))
    let changed = liveGateway(fixture, keys: keys, pool: pool, storage: storage, roots: await fixture.roots,
                              authorizer: GrantedAuthorizer(run: otherRun))
    await #expect(throws: LiveWalletError.authorizationRequired) { _ = try await changed.issuePIDBatch() }
    #expect(await fixture.paths == calls)
    #expect(keys.liveAliases.isEmpty && pool.remainingCount == 0)
    #expect(try LiveCredentialVault(storage: storage).load().pendingPIDPair == nil)
}

@Test(arguments: ["short", String(repeating: "A", count: 43) + "=", String(repeating: "A", count: 42) + "B"])
func invalidPIDChallengeIsNeverSubmitted(challenge: String) async throws {
    let fixture = try IssuerFixture()
    await fixture.configureRound18(challenge: challenge)
    let storage = MemoryWalletStorage()
    let gateway = liveGateway(fixture, keys: MemoryCredentialKeys(), pool: PidBatchPool(), storage: storage, roots: await fixture.roots)
    await #expect(throws: LiveWalletError.unexpectedResponse) { _ = try await gateway.issuePIDBatch() }
    #expect(await fixture.activationRequests.isEmpty)
    #expect(try LiveCredentialVault(storage: storage).load().pendingPIDPair?.requestBody == nil)
}

@Test func pidMdocRequiresTypedClaimsAndThirtyTwoByteSalts() throws {
    let issuer = try TestMdocIssuer()
    let key = try WalletECDSA.generate().publicKey
    let docType = MdocIssuerSignedVerifier.pidDocType
    let good = TestMdocIssuer.pidElements
    func verify(_ elements: [(String, Data)], salt: Int, namespace: String = docType) throws -> VerifiedIssuerSigned {
        let mdoc = try issuer.issuerSigned(docType: docType, namespace: namespace, elements: elements, deviceKey: key, saltBytes: salt)
        return try MdocIssuerSignedVerifier.verify(mdoc, trustedIssuerRoots: [issuer.rootDER], expectedDeviceKey: key,
                                                   admittedDocTypes: [docType])
    }
    #expect(try verify(good, salt: 32).elements[docType] == Set(good.map { $0.0 }))
    #expect(throws: (any Error).self) { try verify(good.dropFirst().map { $0 }, salt: 32) }
    #expect(throws: (any Error).self) { try verify(good, salt: 16) }
    #expect(throws: (any Error).self) { try verify(good, salt: 32, namespace: "other") }
    let wrongBirthDate = good.map { $0.0 == "birth_date" ? ($0.0, CborEncoding.text("2000-01-01")) : $0 }
    #expect(throws: (any Error).self) { try verify(wrongBirthDate, salt: 32) }
}

@Test func standaloneAgeCredentialCanBePresentedWithPIDPairGateEnabled() throws {
    let issuer = try TestMdocIssuer()
    let key = try WalletECDSA.generate().publicKey
    let store = Round17PIDPoolStore()
    let pool = try PidBatchPool(persistence: store)
    let status = (Int64(1), "https://status.bg-open-wallet.test/list-1")
    let expires = Date().addingTimeInterval(60)
    let age = try issuer.issuerSigned(deviceKey: key, status: status)
    let pid = try issuer.issuerSigned(docType: MdocIssuerSignedVerifier.pidDocType, elements: TestMdocIssuer.pidElements,
                                     deviceKey: key, status: status)
    func instance(_ label: String, _ bytes: Data) -> SingleUsePidInstance {
        SingleUsePidInstance(instanceID: label, keyAlias: label, statusIndex: 1, encodedCredential: bytes,
                             validUntil: expires, statusURI: status.1)
    }
    #expect(throws: PidBatchPoolError.self) {
        try PidBatchIssuance.admit([instance("pid", pid)], into: pool, trustedIssuerRoots: [issuer.rootDER], deviceKeyFor: { _ in key })
    }
    #expect(try PidBatchIssuance.admit([instance("age", age)], into: pool, trustedIssuerRoots: [issuer.rootDER],
                                      deviceKeyFor: { _ in key }) == 1)
    let reopened = try PidBatchPool(persistence: store)
    #expect(try reopened.consumeNextForPresentation().instance.instanceID == "age")
}

@Test(arguments: [true, false])
func pidStatusRejectsWrongFormatOrRun(wrongFormat: Bool) async throws {
    let fixture = try IssuerFixture()
    await fixture.configureRound18(statusFormat: wrongFormat ? "pid-mdoc" : nil,
                                   statusRun: wrongFormat ? nil : "other-run")
    let gateway = liveGateway(fixture, keys: MemoryCredentialKeys(), pool: PidBatchPool(),
                              storage: MemoryWalletStorage(), roots: await fixture.roots)
    await #expect(throws: WalletIssue.invalidSignature) { _ = try await gateway.issuePIDBatch() }
    #expect(await fixture.activationRequests.isEmpty)
}

@Test func pidSigningHistoryAndReceiptSignerBothBindThePair() async throws {
    let sameSigner = try IssuerFixture()
    let reused = liveGateway(sameSigner, keys: MemoryCredentialKeys(), pool: PidBatchPool(),
        storage: MemoryWalletStorage(), roots: await sameSigner.roots, receiptKey: sameSigner.pidSdJwt.key.publicKey)
    await #expect(throws: WalletIssue.invalidSignature) { _ = try await reused.issuePIDBatch() }

    for role in [PIDSigningHistory.Role.mdoc, .sdJwt] {
        let fixture = try IssuerFixture()
        let rows = fixture.signingHistory.rows.map { row in
            guard row.role == role else { return row }
            return PIDSigningHistory.Row(role: row.role, keyVersionID: row.keyVersionID, certificateDigest: row.certificateDigest,
                spkiDigest: row.spkiDigest, state: row.state, signingNotBefore: Date(), signingNotAfter: .distantFuture)
        }
        let gateway = liveGateway(fixture, keys: MemoryCredentialKeys(), pool: PidBatchPool(), storage: MemoryWalletStorage(),
                                  roots: await fixture.roots, signingHistory: PIDSigningHistory(runID: fixtureRunID, rows: rows))
        await #expect(throws: LiveWalletError.trustRequired) { _ = try await gateway.issuePIDBatch() }
        #expect(await fixture.activationRequests.isEmpty)
    }
}

@Test func membershipValidityRejectsOverflowingSignedTimestamps() {
    #expect(throws: WalletIssue.invalidSignature) {
        try LiveWalletHTTPGateway.validateMembershipValidity(["iat": Int.min, "nbf": Int.min, "exp": Int.max], now: Date())
    }
}

@Test func pidStatusRejectsAValidPathOnAnUnrelatedOrigin() async throws {
    let fixture = try IssuerFixture()
    await fixture.setStatusOrigin("https://foreign.example")
    let gateway = liveGateway(fixture, keys: MemoryCredentialKeys(), pool: PidBatchPool(),
                              storage: MemoryWalletStorage(), roots: await fixture.roots)
    await #expect(throws: WalletIssue.invalidSignature) { _ = try await gateway.issuePIDBatch() }
    #expect(await fixture.activationRequests.isEmpty)
}

@Test(arguments: [false, true])
func receiptSigningHistoryRejectsAnUnauthorizedSigner(revoked: Bool) async throws {
    let fixture = try IssuerFixture()
    let rows = fixture.signingHistory.rows.map { row in
        guard row.role == .receipt else { return row }
        return PIDSigningHistory.Row(role: row.role, keyVersionID: row.keyVersionID, certificateDigest: row.certificateDigest,
            spkiDigest: row.spkiDigest, state: revoked ? "REVOKED" : "CURRENT",
            signingNotBefore: revoked ? .distantPast : Date().addingTimeInterval(60), signingNotAfter: .distantFuture)
    }
    let pool = PidBatchPool()
    let gateway = liveGateway(fixture, keys: MemoryCredentialKeys(), pool: pool,
        storage: MemoryWalletStorage(), roots: await fixture.roots, signingHistory: PIDSigningHistory(runID: fixtureRunID, rows: rows))
    await #expect(throws: LiveWalletError.trustRequired) { _ = try await gateway.issuePIDBatch() }
    #expect(await fixture.activationRequests.count == 1)
    #expect(pool.latestActivatedPair == nil)
}

@Test(arguments: [false, true])
func pidActivationBindsTheExpectedPredecessor(lostUnit: Bool) async throws {
    let fixture = try IssuerFixture()
    let keys = MemoryCredentialKeys()
    let pool = PidBatchPool(onDestroyKeyAlias: { try? keys.delete(alias: $0) })
    let predecessor = WalletEncoding.base64URL(Data(repeating: 77, count: 16))
    let statusCommit = WalletEncoding.base64URL(Data(repeating: 31, count: 16))
    if !lostUnit {
        let mdoc = SingleUsePidInstance(instanceID: predecessor, keyAlias: "prior", statusIndex: 3,
            encodedCredential: Data("prior-mdoc".utf8))
        let pair = PIDPairBinding(issuanceID: predecessor, issuer: pidIssuer, activatedAt: Date(),
            receiptDigest: String(repeating: "a", count: 64), orderedPairDigest: String(repeating: "b", count: 64),
            mdocID: mdoc.instanceID, mdocAlias: mdoc.keyAlias, mdocDigest: try WalletEncoding.sha256Hex(mdoc.encodedCredential),
            sdJwt: "prior-sd-jwt", sdJwtAlias: "prior-sd-jwt-key")
        _ = try keys.generate(alias: pair.mdocAlias)
        _ = try keys.generate(alias: pair.sdJwtAlias)
        _ = try pool.addBatch([mdoc], verifiedPair: pair)
    }
    let lineage = PIDActivationLineage(kind: lostUnit ? .lostUnitReplacement : .ordinaryReissuance,
        predecessor: predecessor, lostUnitStatusCommit: lostUnit ? statusCommit : nil)
    await fixture.setActivationLineage(lineage)
    let replacement = try lostUnit ? PIDLostUnitReplacement(predecessor: predecessor, statusCommit: statusCommit) : nil
    let gateway = liveGateway(fixture, keys: keys, pool: pool, storage: MemoryWalletStorage(), roots: await fixture.roots,
                              lostUnitReplacement: replacement)
    _ = try await gateway.beginPID(.standard)
    #expect(pool.latestActivatedPair?.issuanceID == fixtureIssuanceID)
    #expect(!pool.hasActivatedPair(predecessor))
    #expect(try pool.peekNextAvailable(at: Date()) { $0.instanceID } == fixtureIssuanceID)
    #expect(keys.publicKey(alias: "prior") == nil && keys.publicKey(alias: "prior-sd-jwt-key") == nil)
}

@Test func parAndAuthorizationCodeRejectMalformedWireValues() async throws {
    let issuer = try IssuerFixture()
    let services = try OAuthServices(issuer: issuer)
    let gateway = try authorizedGateway(services, keys: MemoryCredentialKeys(), pool: PidBatchPool(), roots: await issuer.roots)
    for value in ["urn:ietf:params:oauth:request_uri:", "urn:other:request:1",
                  "urn:ietf:params:oauth:request_uri:a%G0", "urn:ietf:params:oauth:request_uri:a#x",
                  "urn:ietf:params:oauth:request_uri:a?+x", "urn:ietf:params:oauth:request_uri:a b"] {
        await services.setPARURI(value)
        await #expect(throws: LiveWalletError.unexpectedResponse) { _ = try await gateway.beginCredentialAuthorization(.pid) }
    }
    await services.setPARURI(nil)
    for token in [String(repeating: "A", count: 42), String(repeating: "A", count: 42) + "B",
                  String(repeating: "A", count: 43) + "="] {
        await services.setRefreshToken(token)
        let callback = try await services.authorize(await gateway.beginCredentialAuthorization(.pid))
        await #expect(throws: LiveWalletError.unexpectedResponse) { _ = try await gateway.completeCredentialAuthorization(callback: callback) }
    }
    await services.setRefreshToken(String(repeating: "A", count: 43))
    for code in ["code-1", String(repeating: "A", count: 42) + "B", String(repeating: "A", count: 43) + "="] {
        let callback = try await services.authorize(await gateway.beginCredentialAuthorization(.pid))
        var components = try #require(URLComponents(url: callback, resolvingAgainstBaseURL: false))
        components.queryItems = components.queryItems?.map { $0.name == "code" ? URLQueryItem(name: "code", value: code) : $0 }
        let tampered = try #require(components.url)
        await #expect(throws: (any Error).self) { _ = try await gateway.completeCredentialAuthorization(callback: tampered) }
    }
}

@Test func pidOAuthJournalRetainsTheDedicatedRefreshKeyAndSweepsAbandonedParKeys() async throws {
    let issuer = try IssuerFixture()
    let services = try OAuthServices(issuer: issuer)
    let keys = MemoryCredentialKeys()
    let oauthStorage = MemoryWalletStorage()
    let first = LiveWalletCredentialAuthorizer(keys: keys, runID: fixtureRunID, domains: issuer.domains, oauthStorage: oauthStorage)
    let original = try authorizedGateway(services, keys: keys, pool: PidBatchPool(), roots: await issuer.roots, liveAuthorizer: first)
    let callback = try await services.authorize(await original.beginCredentialAuthorization(.pid))
    _ = try await original.completeCredentialAuthorization(callback: callback)
    #expect(try await original.issuePIDBatch() == 1)
    let before = try #require(await first.replenishmentGrant(issuanceID: fixtureIssuanceID))
    #expect(before.refreshToken == String(repeating: "A", count: 43))
    #expect(before.keyAlias.contains(".poa."))
    _ = try await original.beginCredentialAuthorization(.pid)
    let abandoned = keys.liveAliases.filter { $0.hasPrefix("credential.dpop.") && $0 != before.keyAlias }
    #expect(abandoned.count == 3)
    let restarted = LiveWalletCredentialAuthorizer(keys: keys, runID: fixtureRunID, domains: issuer.domains, oauthStorage: oauthStorage)
    let reopened = try authorizedGateway(services, keys: keys, pool: PidBatchPool(), roots: await issuer.roots, liveAuthorizer: restarted)
    #expect(try await restarted.replenishmentGrant(issuanceID: fixtureIssuanceID) == before)
    keys.failNextDeletion()
    await #expect(throws: WalletIssue.storage) { _ = try await reopened.beginCredentialAuthorization(.pid) }
    #expect(abandoned.allSatisfy { keys.liveAliases.contains($0) })
    _ = try await reopened.beginCredentialAuthorization(.pid)
    #expect(abandoned.allSatisfy { !keys.liveAliases.contains($0) })
    #expect(keys.liveAliases.contains(before.keyAlias))
}

@Test func standaloneAgeRequiresThirtyTwoByteSaltAndDigestZero() throws {
    let signer = try TestMdocIssuer()
    let holder = try WalletECDSA.generate().publicKey
    let docType = MdocIssuerSignedVerifier.ageDocType
    for (salt, digestID) in [(16, 0), (32, 1)] {
        let signed = try signer.issuerSigned(docType: docType, elements: [("age_over_18", Data([0xf5]))],
            deviceKey: holder, saltBytes: salt, firstDigestID: digestID)
        #expect(throws: (any Error).self) {
            _ = try MdocIssuerSignedVerifier.verify(signed, trustedIssuerRoots: [signer.rootDER], expectedDeviceKey: holder,
                admittedDocTypes: [docType])
        }
    }
}

@Test func pidClaimsRejectUnassignedCountryAndNonJPEGData() throws {
    #expect(!HolderSdJwtVerifier.validPIDDisclosure("issuing_country", "ZZ"))
    #expect(!HolderSdJwtVerifier.validPIDDisclosure("nationalities", ["QQ"]))
    #expect(!HolderSdJwtVerifier.validPIDDisclosure("picture", "data:image/jpeg;base64,AQ=="))
    #expect(!HolderSdJwtVerifier.validPIDDisclosure("picture", "data:image/jpeg;base64,/9gA/9k="))
    let signer = try TestMdocIssuer()
    let holder = try WalletECDSA.generate().publicKey
    let docType = MdocIssuerSignedVerifier.pidDocType
    for (field, invalid) in [
        ("issuing_country", CborEncoding.text("ZZ")),
        ("nationality", CborEncoding.array([CborEncoding.text("QQ")])),
        ("portrait", CborEncoding.bytes(Data([1]))),
    ] {
        let fields = TestMdocIssuer.pidElements.filter { $0.0 != field } + [(field, invalid)]
        let signed = try signer.issuerSigned(docType: docType, elements: fields, deviceKey: holder)
        #expect(throws: (any Error).self) {
            _ = try MdocIssuerSignedVerifier.verify(signed, trustedIssuerRoots: [signer.rootDER], expectedDeviceKey: holder,
                admittedDocTypes: [docType])
        }
    }
}

private struct FixtureAppleHolderAttester: LiveHolderHardwareAttester {
    func attest(holders: [LiveHolderKey], runID: String, nonce: String,
                context: LiveHolderAttestationContext) async throws -> [LiveAppleHolderAttestation] {
        #expect(holders.count == 1 && runID == fixtureRunID && !nonce.isEmpty)
        #expect(context.unitHandle == "unit" && context.processID == "handle")
        return [LiveAppleHolderAttestation(keyID: "test-key", attestationObject: Data([1, 2, 3]))]
    }
}

@Test func liveHolderAttestationSerializesAppleEvidenceAndFailsClosedWithoutIt() async throws {
    let issuer = try IssuerFixture()
    let services = try OAuthServices(issuer: issuer)
    await services.requireHardwareEvidence()
    let keys = MemoryCredentialKeys()
    let capable = LiveWalletCredentialAuthorizer(keys: keys, runID: fixtureRunID, domains: issuer.domains,
        holderHardwareAttester: FixtureAppleHolderAttester(), requiresHolderHardware: true)
    let gateway = try authorizedGateway(services, keys: keys, pool: PidBatchPool(), roots: await issuer.roots, liveAuthorizer: capable)
    let callback = try await services.authorize(await gateway.beginCredentialAuthorization(.pid))
    _ = try await gateway.completeCredentialAuthorization(callback: callback)
    #expect(try await gateway.issuePIDBatch() == 1)
    #expect(await services.attestedHolderKeys.count == 2)

    let unavailable = LiveWalletCredentialAuthorizer(keys: keys, runID: fixtureRunID, domains: issuer.domains, requiresHolderHardware: true)
    let holder = LiveHolderKey(alias: "unavailable", publicKey: try keys.generate(alias: "unavailable"))
    await #expect(throws: LiveWalletError.insufficientKeyAssurance) {
        _ = try await unavailable.keyAttestation(holders: [holder], nonce: "nonce")
    }
}

@Test func revokedPIDActivationReplayClearsPendingKeys() async throws {
    let fixture = try IssuerFixture()
    let keys = MemoryCredentialKeys()
    let pool = PidBatchPool()
    let storage = MemoryWalletStorage()
    let gateway = liveGateway(fixture, keys: keys, pool: pool, storage: storage, roots: await fixture.roots)
    await fixture.configureReceipt(lost: true)
    await #expect(throws: URLError.self) { _ = try await gateway.beginPID(.standard) }
    let pending = try #require(LiveCredentialVault(storage: storage).load().pendingPIDPair)
    #expect(keys.publicKey(alias: pending.mdoc.keyAlias) != nil)
    await fixture.revokeCommittedActivation()
    await #expect(throws: LiveWalletError.unexpectedResponse) { _ = try await gateway.beginPID(.standard) }
    #expect(try LiveCredentialVault(storage: storage).load().pendingPIDPair == nil)
    #expect(keys.liveAliases.isEmpty && pool.availableCount(at: Date()) == 0)
}

@Test func standaloneAgeRejectsExtraDigestsClaimsAndEmbeddedIACA() throws {
    let signer = try TestMdocIssuer()
    let holder = try WalletECDSA.generate().publicKey
    let docType = MdocIssuerSignedVerifier.ageDocType
    let age = [("age_over_18", Data([0xf5]))]
    let extra = age + [("family_name", CborEncoding.text("Ivanova"))]
    for (fields, omit, root) in [(extra, false, false), (extra, true, false), (age, false, true)] {
        let signed = try signer.issuerSigned(elements: fields, deviceKey: holder, omitLastItem: omit, appendIACA: root)
        #expect(throws: (any Error).self) {
            _ = try MdocIssuerSignedVerifier.verify(signed, trustedIssuerRoots: [signer.rootDER], expectedDeviceKey: holder,
                admittedDocTypes: [docType])
        }
    }
}

private actor AgePackHTTPFixture: LiveProofOfAgeTransport {
    private let signer: TestMdocIssuer
    private let unitKey: WalletECPublicKey
    private let nonce = WalletEncoding.base64URL(Data(repeating: 1, count: 32))
    private let access = "e30.e30.c2ln"
    private let ka = "e30.e30.a2E"
    private let grant = "e30.e30.Z3JhbnQ"
    private let wia = "e30.e30.d2lh"
    private let negative: Bool
    private let loseRefresh: Bool
    private(set) var refreshRequest: Data?
    private var holders: [LiveHolderKey] = []
    private(set) var dpopKeys: [WalletECPublicKey] = []
    private(set) var requestSizes: [Int] = []
    private(set) var responseSizes: [Int] = []

    init(signer: TestMdocIssuer, unitKey: WalletECPublicKey, negative: Bool = false, loseRefresh: Bool = false) {
        self.signer = signer
        self.unitKey = unitKey
        self.negative = negative
        self.loseRefresh = loseRefresh
    }

    func attest(runID: String, nonce: String, holders: [LiveHolderKey]) throws -> (LiveClientAttestation, String) {
        #expect(runID == fixtureRunID && nonce == self.nonce && holders.count == 30)
        self.holders = holders
        return (LiveClientAttestation(jwt: wia, clientID: "test-client", expiresAt: Date().addingTimeInterval(900),
            key: LiveUnitPopKey(unitHandle: "unit", keyID: "unit", publicKey: unitKey)), ka)
    }

    func exchange(_ request: URLRequest, limit: Int) async throws -> WalletHTTPResponse {
        let path = try #require(request.url?.path)
        let requestSize = path.hasSuffix("/nonce") || path.hasSuffix("/derivation-grants") ? 16_384 : 65_536
        let body = try BGOWPadV1.decode(envelope: #require(request.httpBody), exactSize: requestSize)
        #expect(request.httpMethod == "POST")
        for field in ["Content-Encoding", "Accept-Encoding"] {
            #expect(request.value(forHTTPHeaderField: field) == "bgow-pad-v1")
        }
        let response: [String: Any]
        let media: String
        let responseSize: Int
        switch path {
        case "/openid4vci/\(fixtureRunID)/nonce":
            #expect(body.isEmpty)
            response = ["c_nonce": nonce]
            responseSize = 16_384
            media = "application/json"
        case "/oauth/\(fixtureRunID)/token":
            try verifyDPoP(request, token: nil)
            refreshRequest = request.httpBody
            if loseRefresh { throw URLError(.networkConnectionLost) }
            #expect(request.value(forHTTPHeaderField: "OAuth-Client-Attestation") == wia)
            #expect(String(decoding: body, as: UTF8.self) ==
                "client_id=test-client&grant_type=refresh_token&refresh_token=\(String(repeating: "A", count: 43))&scope=proof_of_age_replenishment")
            response = ["access_token": access, "refresh_token": WalletEncoding.base64URL(Data(repeating: 4, count: 32)),
                        "token_type": "DPoP", "expires_in": 900, "scope": "proof_of_age_replenishment"]
            responseSize = 32_768
            media = "application/json"
        case "/proof-of-age/v1/\(fixtureRunID)/derivation-grants":
            try verifyDPoP(request, token: access)
            let fields = try LiveResponseJSON.object(body)
            let wiaValue = fields["wia_compact_jwt"] as? String
            let kaValue = fields["ka_compact_jwt"] as? String
            let jwkValues = fields["ordered_target_public_keys"] as? [[String: String]]
            #expect(wiaValue == wia && kaValue == ka)
            #expect(jwkValues == holders.map { LiveCredentialWire.jwk($0.publicKey) })
            if negative {
                let request = try LiveResponseJSON.object(body)
                response = ["outcome": "PREDICATE_NOT_SATISFIED", "issuance_request_id": try CanonicalJSON.string(request, "issuance_request_id")]
            } else {
                response = ["derivation_grant": grant]
            }
            responseSize = 16_384
            media = "application/vnd.bg-open-wallet.proof-of-age-derivation-grant.v1+json"
        case "/openid4vci/\(fixtureRunID)/credential":
            try verifyDPoP(request, token: access)
            let fields = try LiveResponseJSON.object(body)
            let configuration = fields["credential_configuration_id"] as? String
            let presentedGrant = fields["proof_of_age_derivation_grant"] as? String
            let proofs = try #require(fields["proofs"] as? [String: [String]])
            #expect(configuration == "synthetic_proof_of_age_mdoc_v1")
            #expect(presentedGrant == grant)
            let proof = try #require(proofs["jwt"]?.first)
            #expect(proofs["jwt"]?.count == 1)
            let parts = proof.split(separator: ".").map(String.init)
            let proofSignature = try WalletEncoding.decodeBase64URL(parts[2], field: "credential proof")
            #expect(try WalletECDSA.verifyRaw(proofSignature, data: Data(parts.prefix(2).joined(separator: ".").utf8),
                                              publicKey: #require(holders.first).publicKey))
            let rows = try holders.enumerated().map { index, holder in
                let credential = try signer.issuerSigned(deviceKey: holder.publicKey,
                    status: (Int64(index), "https://status.bg-open-wallet.test/poa/v1/\(fixtureRunID)/list-1"))
                return ["credential": WalletEncoding.base64URL(credential)]
            }
            response = ["credentials": rows, "retirement_authorization_receipt": "NONE"]
            responseSize = 1_048_576
            media = "application/json"
        default: throw LiveWalletError.unexpectedResponse
        }
        #expect(limit == responseSize)
        requestSizes.append(requestSize)
        responseSizes.append(responseSize)
        let inner = try CanonicalJSON.encode(response)
        let envelope = try BGOWPadV1.encode(inner: inner, exactSize: responseSize,
                                            padding: Data(count: responseSize - 12 - inner.count))
        return WalletHTTPResponse(status: 200, contentType: media, body: envelope, headers: ["Content-Encoding": "bgow-pad-v1"])
    }

    private func verifyDPoP(_ request: URLRequest, token: String?) throws {
        let proof = try #require(request.value(forHTTPHeaderField: "DPoP"))
        let parts = proof.split(separator: ".").map(String.init)
        let header = try LiveResponseJSON.object(WalletEncoding.decodeBase64URL(parts[0], field: "DPoP header"))
        let claims = try LiveResponseJSON.object(WalletEncoding.decodeBase64URL(parts[1], field: "DPoP claims"))
        let jwk = try #require(header["jwk"] as? [String: String])
        let holderKey = try WalletECDSA.publicKey(
            x: WalletEncoding.decodeBase64URL(#require(jwk["x"]), field: "x"),
            y: WalletEncoding.decodeBase64URL(#require(jwk["y"]), field: "y"))
        let signature = try WalletEncoding.decodeBase64URL(parts[2], field: "DPoP signature")
        #expect(WalletECDSA.verifyRaw(signature, data: Data(parts.prefix(2).joined(separator: ".").utf8), publicKey: holderKey))
        #expect(claims["ath"] as? String == (try token.map { WalletEncoding.base64URL(try WalletCrypto.sha256(Data($0.utf8))) }))
        dpopKeys.append(holderKey)
    }
}

@Test func initialAgePackUsesDedicatedDPoPAndStoresTheRotatedRefreshToken() async throws {
    let issuer = try IssuerFixture()
    let services = try OAuthServices(issuer: issuer)
    let keys = MemoryCredentialKeys()
    let oauth = MemoryWalletStorage()
    let pool = PidBatchPool()
    let auth = LiveWalletCredentialAuthorizer(keys: keys, runID: fixtureRunID, domains: issuer.domains, oauthStorage: oauth)
    let fixture = AgePackHTTPFixture(signer: issuer.mdoc, unitKey: services.enrolledKey)
    let gateway = try authorizedGateway(services, keys: keys, pool: pool, roots: await issuer.roots,
                                       liveAuthorizer: auth, proofOfAge: fixture)
    let callback = try await services.authorize(await gateway.beginCredentialAuthorization(.pid))
    _ = try await gateway.completeCredentialAuthorization(callback: callback)
    _ = try await gateway.beginPID(.standard)
    let afterBootstrap = try #require(await auth.replenishmentGrant(issuanceID: fixtureIssuanceID))
    let dedicated = try #require(keys.publicKey(alias: afterBootstrap.keyAlias))

    // Automatic bootstrap already ran on PID activation; immediate unscheduled renewal is rejected.
    await #expect(throws: LiveWalletError.authorizationRequired) { _ = try await gateway.issueAge() }
    #expect(await fixture.dpopKeys == [dedicated, dedicated, dedicated])
    #expect(await fixture.requestSizes == [16_384, 65_536, 16_384, 65_536])
    #expect(await fixture.responseSizes == [16_384, 32_768, 16_384, 1_048_576])
    let reopened = LiveWalletCredentialAuthorizer(keys: keys, runID: fixtureRunID, domains: issuer.domains, oauthStorage: oauth)
    #expect(try await reopened.replenishmentGrant(issuanceID: fixtureIssuanceID)?.refreshToken ==
            WalletEncoding.base64URL(Data(repeating: 4, count: 32)))
    let ageDocType = MdocIssuerSignedVerifier.ageDocType
    let admitted = try pool.peekNextAvailable(at: Date(), matching: { (try? MdocDeviceResponseBuilder.issuerSignedDocType($0)) == ageDocType }) {
        try MdocDeviceResponseBuilder.issuerSignedDocType($0.encodedCredential)
    }
    #expect(admitted == ageDocType)
}

private actor FullMembershipOAuthFixture: WalletHTTPTransport {
    let services: OAuthServices
    let catalogue: Data
    private(set) var postedPAR = false
    private(set) var browserURL: URL?

    init(services: OAuthServices, catalogue: Data) {
        self.services = services
        self.catalogue = catalogue
    }

    func openBrowser(_ url: URL) -> Bool {
        browserURL = url
        return false
    }

    func exchange(_ request: URLRequest, limit: Int) async throws -> WalletHTTPResponse {
        let url = try #require(request.url)
        let domains = services.issuer.domains
        let membershipIssuer = domains.issuerIdentifier("membership.issuer")
        let authorizationIssuer = domains.issuerIdentifier("auth.membership")
        let fields: [String: Any]
        switch (url.host, url.path) {
        case (domains.authority("catalogue"), "/snapshots/current"):
            return WalletHTTPResponse(status: 200, contentType: "application/json", body: catalogue)
        case (domains.authority("membership.issuer"), "/.well-known/openid-credential-issuer"):
            fields = ["credential_issuer": membershipIssuer, "nonce_endpoint": membershipIssuer + "/nonce",
                      "credential_endpoint": membershipIssuer + "/credential"]
        case (domains.authority("membership.issuer"), "/credential-offer"):
            fields = [
                "credential_issuer": membershipIssuer, "credential_configuration_ids": [LiveFullMembershipAuthorizer.scope],
                "grants": ["authorization_code": ["issuer_state": "offer-state", "authorization_server": authorizationIssuer]],
            ]
        case (domains.authority("membership.issuer"), "/nonce"):
            fields = ["c_nonce": WalletEncoding.base64URL(Data(repeating: 1, count: 32))]
        case (domains.authority("auth.membership"), "/.well-known/oauth-authorization-server"):
            fields = ["issuer": authorizationIssuer, "authorization_endpoint": authorizationIssuer + "/authorize",
                      "pushed_authorization_request_endpoint": authorizationIssuer + "/par", "token_endpoint": authorizationIssuer + "/token"]
        case (domains.authority("auth.membership"), "/par"):
            let form = String(decoding: try #require(request.httpBody), as: UTF8.self)
            #expect(form.contains("issuer_state=offer-state") && form.contains("scope=synthetic-generic-attestation-v1"))
            #expect(form.contains("code_challenge_method=S256") && form.contains("dpop_jkt=") && form.contains("key_attestations="))
            #expect(request.value(forHTTPHeaderField: "OAuth-Client-Attestation") != nil)
            #expect(request.value(forHTTPHeaderField: "OAuth-Client-Attestation-PoP") != nil)
            postedPAR = true
            fields = ["request_uri": "urn:ietf:params:oauth:request_uri:membership-par", "expires_in": 300]
        default:
            return try await services.exchange(request, limit: limit)
        }
        return WalletHTTPResponse(status: 200, contentType: "application/json", body: try CanonicalJSON.encode(fields))
    }
}

@Test func configuredFullMembershipStartReachesLiveOAuth() async throws {
    let issuer = try IssuerFixture()
    let services = try OAuthServices(issuer: issuer)
    await services.requireHardwareEvidence()
    let membershipIssuer = try DemoMembershipIssuer()
    let releaseKey = try WalletECDSA.generate()
    let input = try DemoCatalogue.input(releaseKey: releaseKey, membershipKeyID: membershipIssuer.keyID, runID: fixtureRunID)
    var fields = input.documents.filter { !$0.key.hasPrefix("proof_") }.mapValues(WalletEncoding.base64URL).mapValues { $0 as Any }
    fields["proof_profile"] = Dictionary(uniqueKeysWithValues: input.documents.filter { $0.key.hasPrefix("proof_") }
        .map { (String($0.key.dropFirst("proof_".count)), WalletEncoding.base64URL($0.value)) })
    fields["release_manifest"] = input.releaseManifest
    fields["profile_index"] = WalletEncoding.base64URL(input.profileIndex)
    let transport = try FullMembershipOAuthFixture(services: services, catalogue: CanonicalJSON.encode(fields))
    let storage = MemoryWalletStorage()
    let membership = LiveFullMembershipAuthorizer(keys: MemoryCredentialKeys(), runID: fixtureRunID, domains: issuer.domains,
        storage: storage, signingKey: membershipIssuer.key.publicKey, holderHardwareAttester: FixtureAppleHolderAttester(),
        openBrowser: { await transport.openBrowser($0) })
    let activation = MemoryLiveActivationStateStore()
    try activation.save(JSONEncoder().encode(LiveActivationState(unit: .init(
        unitHandle: "unit", accountHandle: "account", keyReference: "unit",
        keyDigest: WalletEncoding.sha256Hex(services.enrolledKey.spkiDER)))))
    let gateway = LiveWalletHTTPGateway(transport: transport, domains: issuer.domains,
        catalogue: CatalogueAdmission(runID: fixtureRunID, releaseKey: releaseKey.publicKey, checkpoints: LocalCatalogueCheckpoints()),
        membership: membership, storage: storage, activationStore: activation, sessionKeys: services.unitKeys)

    await #expect(throws: LiveWalletError.authorizationRequired) {
        _ = try await gateway.startMembership(issuer: .membershipA, mode: .immediate)
    }
    #expect(await transport.postedPAR)
    #expect(await transport.browserURL?.host == "auth.membership.bg-open-wallet.test")
    #expect(await services.attestedHolderKeys.count == 1)
}


@Test func terminalAgeDenialErasesFamilyAndTargetKeysAcrossRestart() async throws {
    let issuer = try IssuerFixture()
    let services = try OAuthServices(issuer: issuer)
    let keys = MemoryCredentialKeys()
    let journal = MemoryWalletStorage()
    let pool = PidBatchPool()
    let authorization = LiveWalletCredentialAuthorizer(keys: keys, runID: fixtureRunID, domains: issuer.domains, oauthStorage: journal)
    let fixture = AgePackHTTPFixture(signer: issuer.mdoc, unitKey: services.enrolledKey, negative: true)
    let gateway = try authorizedGateway(services, keys: keys, pool: pool, roots: await issuer.roots,
                                       liveAuthorizer: authorization, proofOfAge: fixture)
    let callback = try await services.authorize(await gateway.beginCredentialAuthorization(.pid))
    _ = try await gateway.completeCredentialAuthorization(callback: callback)
    _ = try await gateway.beginPID(.standard)
    // Automatic bootstrap received PREDICATE_NOT_SATISFIED and retired the family with a bounded digest receipt.
    let reopened = LiveWalletCredentialAuthorizer(keys: keys, runID: fixtureRunID, domains: issuer.domains, oauthStorage: journal)
    #expect(try await reopened.replenishmentGrant(issuanceID: fixtureIssuanceID) == nil)
    #expect(!keys.liveAliases.contains(where: { $0.hasPrefix("credential.poa.") }))
    #expect(await fixture.requestSizes == [16_384, 65_536, 16_384])
    let receipts = try await reopened.terminalNonEnrolledReceipts()
    #expect(receipts.count == 1 && receipts[0].outcome == "NON_ENROLLED" && receipts[0].bindingSHA256.count == 64)
}

@Test func ageMdocAdmissionRejectsFalseAndOutOfProfileValidityAndFields() throws {
    let now = Date()
    let issuer = try TestMdocIssuer(now: now)
    let holder = try WalletECDSA.generate()
    let document = MdocIssuerSignedVerifier.ageDocType
    func verify(_ value: UInt8 = 0xf5, field: String? = nil, end: Date = Date().addingTimeInterval(60)) throws -> VerifiedIssuerSigned {
        let bytes = try issuer.issuerSigned(elements: [("age_over_18", Data([value]))], deviceKey: holder.publicKey,
                                            validFrom: now, validUntil: end, forbiddenMSOField: field)
        return try MdocIssuerSignedVerifier.verify(bytes, trustedIssuerRoots: [issuer.rootDER],
                                                   expectedDeviceKey: holder.publicKey, admittedDocTypes: [document], now: now)
    }
    #expect(try verify().docType == document)
    #expect(throws: WalletContractError.self) { try verify(0xf4) }
    #expect(throws: WalletContractError.self) { try verify(end: now.addingTimeInterval(90 * 86_400)) }
    for field in ["keyInfo", "keyAuthorizations", "expectedUpdate"] {
        #expect(throws: WalletContractError.self) { try verify(field: field) }
    }
}

@Test func liveCredentialDeletionClearsDocumentsAndTheirHolderKeys() async throws {
    let issuer = try IssuerFixture()
    let services = try OAuthServices(issuer: issuer)
    let keys = MemoryCredentialKeys()
    let pool = PidBatchPool(onDestroyKeyAlias: { try? keys.delete(alias: $0) })
    let gateway = try authorizedGateway(services, keys: keys, pool: pool, roots: await issuer.roots)
    let callback = try await services.authorize(await gateway.beginCredentialAuthorization(.pid))
    _ = try await gateway.completeCredentialAuthorization(callback: callback)
    _ = try await gateway.beginPID(.standard)
    let pair = try #require(pool.latestActivatedPair)
    try await gateway.deleteDocument("pid-batch")
    #expect(!(await gateway.snapshot()).documents.contains { $0.kind == .pid })
    #expect(keys.publicKey(alias: pair.mdocAlias) == nil)
    #expect(keys.publicKey(alias: pair.sdJwtAlias) == nil)
}


@Test func ambiguousRefreshRetainsThePaddedRequestAndHardwareAliasesAcrossRelaunch() async throws {
    let issuer = try IssuerFixture()
    let services = try OAuthServices(issuer: issuer)
    let keys = MemoryCredentialKeys()
    let journal = MemoryWalletStorage()
    let pool = PidBatchPool()
    let authorization = LiveWalletCredentialAuthorizer(keys: keys, runID: fixtureRunID, domains: issuer.domains, oauthStorage: journal)
    let fixture = AgePackHTTPFixture(signer: issuer.mdoc, unitKey: services.enrolledKey, loseRefresh: true)
    let gateway = try authorizedGateway(services, keys: keys, pool: pool, roots: await issuer.roots,
                                       liveAuthorizer: authorization, proofOfAge: fixture)
    let callback = try await services.authorize(await gateway.beginCredentialAuthorization(.pid))
    _ = try await gateway.completeCredentialAuthorization(callback: callback)
    _ = try await gateway.beginPID(.standard)
    let grant = try #require(await authorization.replenishmentGrant(issuanceID: fixtureIssuanceID))
    // Automatic bootstrap attempted refresh and experienced URLError; the padded request & 30 keys are journaled across relaunch.
    let reopened = LiveWalletCredentialAuthorizer(keys: keys, runID: fixtureRunID, domains: issuer.domains, oauthStorage: journal)
    let fields = try await reopened.poaFlow(grant)
    let body = try #require(await fixture.refreshRequest)
    #expect(fields["refresh_request"] == body.base64EncodedString())
    let aliases = try #require(fields["aliases"]).split(separator: ",").map(String.init)
    #expect(aliases.count == 30)
    #expect(aliases.allSatisfy { keys.publicKey(alias: $0) != nil })
    #expect(try await reopened.replenishmentGrant(issuanceID: fixtureIssuanceID) == grant)
}

@Test func dailyCutoverRetainsDrainingKeysAndRecoversDeletionAfterConfirmation() throws {
    let store = Round17PIDPoolStore()
    let keys = MemoryCredentialKeys()
    let pool = try PidBatchPool(persistence: store, onDestroyKeyAlias: { try keys.delete(alias: $0) })
    let signer = try TestMdocIssuer()
    let now = Date()
    func batch(_ generation: Int) throws -> [SingleUsePidInstance] {
        try (0..<30).map { ordinal in
            let alias = "generation-\(generation)-\(ordinal)"
            let key = try keys.generate(alias: alias)
            return SingleUsePidInstance(instanceID: alias, keyAlias: alias, statusIndex: ordinal,
                encodedCredential: try signer.issuerSigned(deviceKey: key), validUntil: now.addingTimeInterval(600))
        }
    }
    let predecessor = try batch(1)
    let successor = try batch(2)
    _ = try pool.addBatch(predecessor, verifiedPair: nil, agePack: true, epochID: "one")
    _ = try pool.addBatch(successor, verifiedPair: nil, agePack: true, epochID: "two", retirePoaBatch: true)
    // Newly active successor generation is immediately presentable while predecessor drains (Finding 15).
    #expect(try pool.withAgePresentation(at: now, matching: { _ in true }) { $0.instanceID.hasPrefix("generation-2-") } == true)
    #expect(predecessor.allSatisfy { keys.publicKey(alias: $0.keyAlias) != nil })
    keys.failNextDeletion()
    #expect(throws: WalletIssue.storage) { try pool.finishPoaRetirement(epochID: "two") }
    #expect(pool.snapshot().pendingKeyDeletions?.count == 30)
    let reopened = try PidBatchPool(persistence: store, onDestroyKeyAlias: { try keys.delete(alias: $0) })
    #expect(predecessor.allSatisfy { keys.publicKey(alias: $0.keyAlias) == nil })
    #expect(try reopened.withAgePresentation(at: now, matching: { _ in true }) { _ in true } == true)
}


@Test func reopenedMembershipAuthorizerUsesTheTokenBoundToEachTransaction() async throws {
    struct Token: Encodable {
        let accessToken: String
        let keyAlias: String
        let expiresAt: Date
    }
    let storage = MemoryWalletStorage()
    let keys = MemoryCredentialKeys()
    let alias = LiveWalletCredentialAuthorizer.dpopAlias
    let signer = try keys.generate(alias: alias)
    let expiresAt = Date().addingTimeInterval(600)
    let tokens = ["first": Token(accessToken: "first-token", keyAlias: alias, expiresAt: expiresAt),
                  "second": Token(accessToken: "second-token", keyAlias: alias, expiresAt: expiresAt)]
    struct MembershipFixtureStore: Encodable {
        var aliases: [String: String] = [:]
        var installed: [String: [String]] = [:]
        let deferredTokens: [String: Token]
    }
    try storage.save(JSONEncoder().encode(MembershipFixtureStore(deferredTokens: tokens)), partition: .liveMembershipCredentials)
    let reopened = LiveFullMembershipAuthorizer(keys: keys, runID: fixtureRunID, domains: .synthetic, storage: storage,
        signingKey: signer, holderHardwareAttester: FixtureAppleHolderAttester(), openBrowser: { _ in false })
    let destination = try #require(URL(string: "https://membership.issuer.bg-open-wallet.test/deferred"))
    for (transaction, token) in tokens {
        let digest = WalletEncoding.base64URL(try WalletCrypto.sha256(Data(token.accessToken.utf8)))
        let headers = try await reopened.authorizeDeferred(reference: transaction, authorizationReference: digest, destination: destination)
        #expect(headers.accessToken == token.accessToken)
        let parts = headers.dpop.split(separator: ".").map(String.init)
        let claims = try LiveResponseJSON.object(WalletEncoding.decodeBase64URL(parts[1], field: "DPoP claims"))
        #expect(claims["ath"] as? String == digest)
        #expect(try WalletECDSA.verifyRaw(WalletEncoding.decodeBase64URL(parts[2], field: "DPoP signature"),
            data: Data(parts.prefix(2).joined(separator: ".").utf8), publicKey: signer))
    }
}
