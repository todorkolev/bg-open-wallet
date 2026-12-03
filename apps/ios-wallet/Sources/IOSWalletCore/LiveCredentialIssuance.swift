import CoreFoundation
import Foundation

/// Authorization material for live OpenID4VCI credential requests, supplied by the live
/// authorization flow. Without a granted authorizer the live gateway issues nothing.
public protocol LiveCredentialAuthorizer: Sendable {
    /// The transport and Wallet Provider session the live gateway lends to the authorizer.
    func bind(channel: any LiveCredentialAuthorizationChannel) async
    /// Refuses before any request is sent or key generated when no token is held for `configurationID`.
    func requireAuthorized(configurationID: String) async throws
    /// Opaque run identifier of the granted OpenID4VCI authorization (one URL path segment).
    func runID() async throws -> String
    /// DPoP-bound access token and a fresh DPoP proof (`htm=POST`, `htu=destination`) for `configurationID`.
    func headers(configurationID: String, destination: String) async throws -> (accessToken: String, dpop: String)
    /// Wallet Instance Attestation of the grant for `configurationID`, sent as `OAuth-Client-Attestation`.
    func clientAttestation(configurationID: String) async throws -> String
    /// `OAuth-Client-Attestation-PoP` by the attested instance key for `audience`; nil when unavailable.
    func clientAttestationPoP(configurationID: String, audience: String) async throws -> String?
    /// Wallet-Provider key attestation JWT covering exactly the holder keys, bound to the nonce.
    func keyAttestation(holders: [LiveHolderKey], nonce: String) async throws -> String
}

public extension LiveCredentialAuthorizer {
    func bind(channel: any LiveCredentialAuthorizationChannel) async {}
    func requireAuthorized(configurationID: String) async throws {}
    func clientAttestationPoP(configurationID: String, audience: String) async throws -> String? { nil }
}

public struct LiveHolderKey: Sendable {
    public let alias: String
    public let publicKey: WalletECPublicKey
}

/// Non-exportable holder keys: one fresh key per issued credential instance.
public protocol LiveCredentialKeys: Sendable {
    func generate(alias: String) throws -> WalletECPublicKey
    func publicKey(alias: String) -> WalletECPublicKey?
    /// Raw 64-byte IEEE P1363 ES256 signature over `payload`.
    func sign(alias: String, payload: Data) throws -> Data
    func delete(alias: String)
}

/// A verified, holder-bound extended credential (mDL or EHIC) kept in the encrypted wallet partition.
public struct StoredLiveCredential: Codable, Equatable, Sendable {
    public let id: String
    public let kind: CredentialKind
    public let issuer: String
    public let validFrom: Date
    public let validUntil: Date
    public let keyAlias: String
    public let format: String
    public let credential: String
    public let statusIndex: Int64
    public let statusURI: String

    public var document: WalletDocument {
        WalletDocument(id: id, kind: kind, issuer: issuer, issuedAt: validFrom, expires: validUntil,
                       formats: [format], receipt: nil, count: 1)
    }
}

/// Encrypted (via the injected `DemoWalletStorage`) store of verified extended credentials and the
/// receipt of the last admitted single-use PID batch (the instances themselves live in `PidBatchPool`).
struct LiveCredentialVault: Sendable {
    struct Contents: Codable, Equatable {
        var credentials: [StoredLiveCredential] = []
        var pidIssuer: String?
        var pidIssuedAt: Date?
        var pidBatchID: String?
        var pidReceiptDigest: String?
    }

    let storage: any DemoWalletStorage

    func load() throws -> Contents {
        guard var bytes = try storage.load(.liveCredentials) else { return Contents() }
        defer { bytes.resetBytes(in: bytes.indices) }
        do { return try JSONDecoder().decode(Contents.self, from: bytes) }
        catch { throw DemoWalletStorageError.corruptPartition }
    }

    func append(_ credential: StoredLiveCredential) throws {
        var contents = try load()
        try requireContract(!contents.credentials.contains { $0.id == credential.id || $0.keyAlias == credential.keyAlias },
                            "Credential is already stored")
        contents.credentials.append(credential)
        try save(contents)
    }

    func recordPIDBatch(issuer: String, at date: Date, batchID: String? = nil, receiptDigest: String? = nil) throws {
        var contents = try load()
        contents.pidIssuer = issuer
        contents.pidIssuedAt = date
        if let batchID { contents.pidBatchID = batchID }
        if let receiptDigest { contents.pidReceiptDigest = receiptDigest }
        try save(contents)
    }

    private func save(_ contents: Contents) throws {
        var encoded = try JSONEncoder().encode(contents)
        defer { encoded.resetBytes(in: encoded.indices) }
        try storage.save(encoded, partition: .liveCredentials)
    }
}

/// Builds OpenID4VCI requests and verifies credential responses before anything is stored.
enum LiveCredentialWire {
    static let pidConfiguration = "bgow_pid_mdoc"
    static let pidSdJwtConfiguration = "bgow_pid_sd_jwt"
    static let pidSdJwtVCT = "urn:eudi:pid:1"
    static let mdlConfiguration = MdocIssuerSignedVerifier.mdlDocType
    static let ehicConfiguration = "eu.europa.ec.eudi.ehic.1"
    static let ehicFormat = "dc+sd-jwt"
    static let proofType = "openid4vci-proof+jwt"
    static let maxCredentialChars = 512 * 1024
    /// Upper bound before admission clamps each instance to its MSO `validUntil`.
    static let maxInstanceSeconds: TimeInterval = 400 * 86_400

    struct ParsedPidBatch {
        let batchID: String
        let instances: [SingleUsePidInstance]
    }

    struct VerifiedPidSdJwt {
        let batchID: String
        let instanceID: String
        let credential: String
        let statusIndex: Int64
        let statusURI: String
        let validFrom: Date
        let validUntil: Date
    }

    /// `openid4vci-proof+jwt` signed by the fresh hardware key it presents.
    static func proof(keys: any LiveCredentialKeys, alias: String, publicKey: WalletECPublicKey,
                      keyAttestation: String, audience: String, nonce: String, issuedAt: Date) throws -> String {
        let header = try CanonicalJSON.encode([
            "alg": "ES256", "typ": proofType, "jwk": jwk(publicKey), "key_attestation": keyAttestation,
        ] as [String: Any])
        let payload = try CanonicalJSON.encode([
            "aud": audience, "iat": Int(issuedAt.timeIntervalSince1970), "nonce": nonce,
        ] as [String: Any])
        let input = WalletEncoding.base64URL(header) + "." + WalletEncoding.base64URL(payload)
        let signature = try keys.sign(alias: alias, payload: Data(input.utf8))
        guard signature.count == 64, WalletECDSA.verifyRaw(signature, data: Data(input.utf8), publicKey: publicKey)
        else { throw LiveWalletError.authorizationRequired }
        return input + "." + WalletEncoding.base64URL(signature)
    }

    static func jwk(_ key: WalletECPublicKey) -> [String: String] {
        ["kty": "EC", "crv": "P-256", "x": WalletEncoding.base64URL(key.x), "y": WalletEncoding.base64URL(key.y)]
    }

    /// `{batch_id, format, single_use, issued_count, credentials:[{instance_id, max_uses, credential, status_index, status_uri}]}`.
    /// Instances map to the fresh keys in request order; admission then proves each MSO binds its key.
    static func pidBatch(_ body: [String: Any], aliases: [String], now: Date) throws -> [SingleUsePidInstance] {
        try pidBatchParsed(body, aliases: aliases, now: now).instances
    }

    static func pidBatchParsed(_ body: [String: Any], aliases: [String], now: Date) throws -> ParsedPidBatch {
        try refuseUnless(Set(body.keys) == ["batch_id", "format", "single_use", "issued_count", "credentials"])
        guard let batchID = body["batch_id"] as? String,
              fullyMatches(batchID, "[A-Za-z0-9_.:-]{1,128}") else { throw LiveWalletError.unexpectedResponse }
        try refuseUnless(body["format"] as? String == "mso_mdoc" && isTrue(body["single_use"]))
        guard let credentials = body["credentials"] as? [[String: Any]] else { throw LiveWalletError.unexpectedResponse }
        try refuseUnless(credentials.count == aliases.count && integer(body["issued_count"]) == Int64(aliases.count))
        let instances = try credentials.enumerated().map { index, item in
            try refuseUnless(Set(item.keys) == ["instance_id", "max_uses", "credential", "status_index", "status_uri"])
            try refuseUnless(integer(item["max_uses"]) == 1)
            guard let instanceID = item["instance_id"] as? String,
                  fullyMatches(instanceID, "[A-Za-z0-9_.:-]{1,128}") else { throw LiveWalletError.unexpectedResponse }
            let statusIndex = try integer(item["status_index"])
            try refuseUnless((0...Int64(Int32.max)).contains(statusIndex))
            let statusURI = try httpsURI(item["status_uri"])
            return SingleUsePidInstance(
                instanceID: instanceID, keyAlias: aliases[index], statusIndex: Int(statusIndex),
                encodedCredential: try decodeBase64(item["credential"]),
                validUntil: now.addingTimeInterval(maxInstanceSeconds), statusURI: statusURI
            )
        }
        return ParsedPidBatch(batchID: batchID, instances: instances)
    }

    /// Companion single-use PID SD-JWT VC response, verified against `roots` and `deviceKey` before pair activation.
    static func pidSdJwtBatch(
        _ body: [String: Any], issuer: String, deviceKey: WalletECPublicKey, roots: [Data], now: Date
    ) throws -> VerifiedPidSdJwt {
        try refuseUnless(Set(body.keys) == ["batch_id", "format", "single_use", "issued_count", "credentials"])
        guard let batchID = body["batch_id"] as? String,
              fullyMatches(batchID, "[A-Za-z0-9_.:-]{1,128}") else { throw LiveWalletError.unexpectedResponse }
        try refuseUnless(body["format"] as? String == ehicFormat && isTrue(body["single_use"]))
        guard let credentials = body["credentials"] as? [[String: Any]], credentials.count == 1,
              try integer(body["issued_count"]) == 1
        else { throw LiveWalletError.unexpectedResponse }
        let item = credentials[0]
        try refuseUnless(Set(item.keys) == ["instance_id", "max_uses", "credential", "status_index", "status_uri"])
        try refuseUnless(integer(item["max_uses"]) == 1)
        guard let instanceID = item["instance_id"] as? String,
              fullyMatches(instanceID, "[A-Za-z0-9_.:-]{1,128}") else { throw LiveWalletError.unexpectedResponse }
        let statusIndex = try integer(item["status_index"])
        try refuseUnless((0...Int64(Int32.max)).contains(statusIndex))
        let statusURI = try httpsURI(item["status_uri"])
        guard let sdJWT = item["credential"] as? String, (1...maxCredentialChars).contains(sdJWT.utf8.count)
        else { throw LiveWalletError.unexpectedResponse }
        let verified = try HolderSdJwtVerifier.verify(
            sdJWT, expectedVCT: pidSdJwtVCT, expectedIssuer: issuer, deviceKey: deviceKey,
            roots: roots, now: now, forbidSubAndJti: true)
        guard let signedURI = verified.statusURI, verified.statusIndex == statusIndex,
              statusURI.utf8.elementsEqual(signedURI.utf8)
        else { throw WalletIssue.invalidSignature }
        return VerifiedPidSdJwt(
            batchID: batchID, instanceID: instanceID, credential: sdJWT, statusIndex: statusIndex,
            statusURI: signedURI, validFrom: verified.validFrom, validUntil: verified.validUntil)
    }

    /// mDL: `{format: mso_mdoc, doctype, credential, status:{idx, uri}}`, verified against `roots` and `deviceKey`.
    static func mdl(_ body: [String: Any], id: String, issuer: String, keyAlias: String, deviceKey: WalletECPublicKey,
                    roots: [Data], now: Date) throws -> StoredLiveCredential {
        try refuseUnless(Set(body.keys) == ["format", "doctype", "credential", "status"])
        try refuseUnless(body["format"] as? String == "mso_mdoc" && body["doctype"] as? String == mdlConfiguration)
        let (index, uri) = try status(body["status"])
        var encoded = try decodeBase64(body["credential"])
        defer { encoded.resetBytes(in: encoded.indices) }
        let verified: VerifiedIssuerSigned
        do {
            verified = try MdocIssuerSignedVerifier.verify(
                encoded, trustedIssuerRoots: roots, expectedDeviceKey: deviceKey,
                admittedDocTypes: [mdlConfiguration], now: now)
        } catch { throw WalletIssue.invalidSignature }
        guard let signedURI = verified.statusURI, verified.statusIndex == index,
              uri.utf8.elementsEqual(signedURI.utf8) else { throw LiveWalletError.unexpectedResponse }
        return StoredLiveCredential(
            id: id, kind: .mdl, issuer: issuer, validFrom: verified.validFrom, validUntil: verified.validUntil,
            keyAlias: keyAlias, format: "mso_mdoc", credential: encoded.base64EncodedString(),
            statusIndex: index, statusURI: signedURI)
    }

    /// EHIC: `{format: dc+sd-jwt, vct, credential, status:{idx, uri}}`, verified as an issuer-signed SD-JWT VC.
    static func ehic(_ body: [String: Any], id: String, issuer: String, keyAlias: String, deviceKey: WalletECPublicKey,
                     roots: [Data], now: Date) throws -> StoredLiveCredential {
        try refuseUnless(Set(body.keys) == ["format", "vct", "credential", "status"])
        try refuseUnless(body["format"] as? String == ehicFormat && body["vct"] as? String == ehicConfiguration)
        let (index, uri) = try status(body["status"])
        guard let sdJWT = body["credential"] as? String, (1...maxCredentialChars).contains(sdJWT.utf8.count)
        else { throw LiveWalletError.unexpectedResponse }
        let verified = try HolderSdJwtVerifier.verify(
            sdJWT, expectedVCT: ehicConfiguration, expectedIssuer: issuer, deviceKey: deviceKey, roots: roots, now: now)
        guard let signedURI = verified.statusURI, verified.statusIndex == index,
              uri.utf8.elementsEqual(signedURI.utf8) else { throw LiveWalletError.unexpectedResponse }
        return StoredLiveCredential(
            id: id, kind: .ehic, issuer: issuer, validFrom: verified.validFrom, validUntil: verified.validUntil,
            keyAlias: keyAlias, format: ehicFormat, credential: sdJWT, statusIndex: index, statusURI: signedURI)
    }

    private static func status(_ value: Any?) throws -> (Int64, String) {
        guard let status = value as? [String: Any], Set(status.keys) == ["idx", "uri"]
        else { throw LiveWalletError.unexpectedResponse }
        let index = try integer(status["idx"])
        try refuseUnless(index >= 0)
        return (index, try httpsURI(status["uri"]))
    }

    static func httpsURI(_ value: Any?) throws -> String {
        guard let text = value as? String, (1...2_048).contains(text.utf8.count),
              let components = URLComponents(string: text), components.scheme == "https",
              let host = components.host, !host.isEmpty, components.user == nil, components.password == nil,
              components.fragment == nil
        else { throw LiveWalletError.unexpectedResponse }
        return text
    }

    static func decodeBase64(_ value: Any?) throws -> Data {
        guard let text = value as? String, (1...maxCredentialChars).contains(text.utf8.count)
        else { throw LiveWalletError.unexpectedResponse }
        if text.contains("-") || text.contains("_") || !text.hasSuffix("=") && text.utf8.count % 4 != 0 {
            guard let decoded = try? WalletEncoding.decodeBase64URL(text, field: "credential")
            else { throw LiveWalletError.unexpectedResponse }
            return decoded
        }
        guard let decoded = Data(base64Encoded: text), !decoded.isEmpty else { throw LiveWalletError.unexpectedResponse }
        return decoded
    }

    static func integer(_ value: Any?) throws -> Int64 {
        guard let raw = value else { throw LiveWalletError.unexpectedResponse }
        if type(of: raw) == Bool.self || type(of: raw) == Double.self || type(of: raw) == Float.self {
            throw LiveWalletError.unexpectedResponse
        }
        if let int = raw as? Int, type(of: raw) == Int.self {
            return Int64(int)
        }
        if let int64 = raw as? Int64, type(of: raw) == Int64.self {
            return int64
        }
        guard let number = raw as? NSNumber,
              CFGetTypeID(number) != CFBooleanGetTypeID()
        else { throw LiveWalletError.unexpectedResponse }
        let objCType = String(cString: number.objCType)
        guard objCType != "B", objCType != "c", objCType != "d", objCType != "f",
              NSNumber(value: number.int64Value) == number
        else { throw LiveWalletError.unexpectedResponse }
        return number.int64Value
    }

    static func isTrue(_ value: Any?) -> Bool {
        guard let number = value as? NSNumber, CFGetTypeID(number) == CFBooleanGetTypeID() else { return false }
        return number.boolValue
    }

    static func refuseUnless(_ condition: Bool) throws {
        guard condition else { throw LiveWalletError.unexpectedResponse }
    }
}

/// Holder-side verification of an issuer-signed SD-JWT VC (`dc+sd-jwt`, ES256, `x5c`) before storage:
/// the issuer chain reaches a trusted root at `now`, the signature verifies, `vct`/`iss`/validity match,
/// `cnf.jwk` is exactly the fresh holder key, and every disclosure digest is committed in `_sd`.
enum HolderSdJwtVerifier {
    struct Verified: Equatable {
        let validFrom: Date
        let validUntil: Date
        let claims: Set<String>
        let statusIndex: Int64?
        let statusURI: String?
    }

    private enum ParsedDisclosure {
        case objectClaim(name: String, value: Any)
        case arrayElement(value: Any)
    }

    private static let maxNestingDepth = 16

    static func verifyIssuerChain(_ chain: [Data], roots: [Data], expectedIssuer: String, now: Date) -> Data? {
        let trusted = roots.filter { !$0.isEmpty }
        guard !trusted.isEmpty, !chain.isEmpty,
              let spki = try? MdocIssuerSignedVerifier.documentSignerSPKI(chain, roots: trusted, now: now, leafEKU: nil),
              matchesIssuerSAN(leafDER: chain[0], expectedIssuer: expectedIssuer)
        else { return nil }
        return spki
    }

    static func verify(_ sdJWT: String, expectedVCT: String, expectedIssuer: String, deviceKey: WalletECPublicKey,
                       roots: [Data], now: Date, forbidSubAndJti: Bool = false) throws -> Verified {
        let refused = WalletIssue.invalidSignature
        let trusted = roots.filter { !$0.isEmpty }
        guard !trusted.isEmpty else { throw LiveWalletError.trustRequired }
        guard sdJWT.hasSuffix("~") else { throw refused }
        let parts = sdJWT.split(separator: "~", omittingEmptySubsequences: false).map(String.init)
        let jws = parts[0].split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        let disclosures = Array(parts.dropFirst().dropLast())
        guard jws.count == 3, disclosures.allSatisfy({ !$0.isEmpty }), disclosures.count <= 128 else { throw refused }
        guard let headerBytes = try? WalletEncoding.decodeBase64URL(jws[0], field: "SD-JWT header"),
              let payloadBytes = try? WalletEncoding.decodeBase64URL(jws[1], field: "SD-JWT payload"),
              let signature = try? WalletEncoding.decodeBase64URL(jws[2], field: "SD-JWT signature"),
              let header = try? LiveResponseJSON.object(headerBytes),
              let payload = try? LiveResponseJSON.object(payloadBytes)
        else { throw refused }
        guard header["alg"] as? String == "ES256", header["typ"] as? String == LiveCredentialWire.ehicFormat,
              let x5c = header["x5c"] as? [String], (1...4).contains(x5c.count)
        else { throw refused }
        let chain = try x5c.map { entry -> Data in
            guard let der = Data(base64Encoded: entry), !der.isEmpty else { throw refused }
            return der
        }
        guard let spki = try? MdocIssuerSignedVerifier.documentSignerSPKI(chain, roots: trusted, now: now, leafEKU: nil),
              matchesIssuerSAN(leafDER: chain[0], expectedIssuer: expectedIssuer),
              let signer = try? WalletECDSA.publicKey(fromSPKI: spki),
              signature.count == 64,
              WalletECDSA.verifyRaw(signature, data: Data("\(jws[0]).\(jws[1])".utf8), publicKey: signer)
        else { throw refused }
        guard payload["vct"] as? String == expectedVCT, payload["iss"] as? String == expectedIssuer else { throw refused }
        if forbidSubAndJti, payload["sub"] != nil || payload["jti"] != nil { throw refused }
        // RFC 9901 §4.1.1: when _sd_alg is omitted, the default hash algorithm is "sha-256".
        if let sdAlg = payload["_sd_alg"] {
            guard sdAlg as? String == "sha-256" else { throw refused }
        }
        guard let notBefore = try? LiveCredentialWire.integer(payload["nbf"] ?? payload["iat"]),
              let expiry = try? LiveCredentialWire.integer(payload["exp"])
        else { throw refused }
        let validFrom = Date(timeIntervalSince1970: TimeInterval(notBefore))
        let validUntil = Date(timeIntervalSince1970: TimeInterval(expiry))
        guard validFrom <= now, now < validUntil else { throw refused }
        guard let jwk = (payload["cnf"] as? [String: Any])?["jwk"] as? [String: Any] else { throw refused }
        let expected = LiveCredentialWire.jwk(deviceKey)
        guard jwk["kty"] as? String == "EC", jwk["crv"] as? String == "P-256",
              jwk["x"] as? String == expected["x"], jwk["y"] as? String == expected["y"]
        else { throw refused }

        var disclosuresByDigest: [String: ParsedDisclosure] = [:]
        disclosuresByDigest.reserveCapacity(disclosures.count)
        for disclosure in disclosures {
            guard let digestBytes = try? WalletCrypto.sha256(Data(disclosure.utf8)),
                  let decoded = try? WalletEncoding.decodeBase64URL(disclosure, field: "SD-JWT disclosure"),
                  let array = try? LiveResponseJSON.array(decoded),
                  array.count == 2 || array.count == 3,
                  let salt = array[0] as? String, !salt.isEmpty
            else { throw refused }
            let digest = WalletEncoding.base64URL(digestBytes)
            let parsed: ParsedDisclosure
            if array.count == 3 {
                guard let name = array[1] as? String, name != "_sd", name != "...", name != "_sd_alg" else { throw refused }
                if forbidSubAndJti, name == "sub" || name == "jti" { throw refused }
                parsed = .objectClaim(name: name, value: array[2])
            } else {
                parsed = .arrayElement(value: array[1])
            }
            guard disclosuresByDigest[digest] == nil else { throw refused }
            disclosuresByDigest[digest] = parsed
        }

        var seenDigests = Set<String>()
        var usedDigests = Set<String>()
        var claims = Set<String>()
        _ = try resolveObject(payload, depth: 0, pathPrefix: "", disclosuresByDigest: disclosuresByDigest,
                              seenDigests: &seenDigests, usedDigests: &usedDigests, claims: &claims)
        guard usedDigests.count == disclosuresByDigest.count else { throw refused }

        let statusList = (payload["status"] as? [String: Any])?["status_list"] as? [String: Any]
        return Verified(validFrom: validFrom, validUntil: validUntil, claims: claims,
                        statusIndex: try? LiveCredentialWire.integer(statusList?["idx"]),
                        statusURI: statusList?["uri"] as? String)
    }

    private static func resolveObject(
        _ raw: [String: Any], depth: Int, pathPrefix: String,
        disclosuresByDigest: [String: ParsedDisclosure],
        seenDigests: inout Set<String>, usedDigests: inout Set<String>, claims: inout Set<String>
    ) throws -> [String: Any] {
        let refused = WalletIssue.invalidSignature
        guard depth <= maxNestingDepth else { throw refused }
        // RFC 9901 §4.1.1: _sd_alg is permitted only at the top level of the SD-JWT payload.
        if depth > 0, raw["_sd_alg"] != nil { throw refused }
        var result: [String: Any] = [:]
        for (key, value) in raw where key != "_sd" {
            let childPath = pathPrefix.isEmpty ? key : "\(pathPrefix).\(key)"
            result[key] = try resolveValue(value, depth: depth + 1, pathPrefix: childPath,
                                           disclosuresByDigest: disclosuresByDigest,
                                           seenDigests: &seenDigests, usedDigests: &usedDigests, claims: &claims)
        }
        if let rawSd = raw["_sd"] {
            guard let sdEntries = rawSd as? [Any] else { throw refused }
            for entry in sdEntries {
                guard let digest = entry as? String, seenDigests.insert(digest).inserted else { throw refused }
                guard let disclosure = disclosuresByDigest[digest] else { continue }
                guard case let .objectClaim(name, value) = disclosure else { throw refused }
                guard usedDigests.insert(digest).inserted else { throw refused }
                guard name != "_sd", name != "...", name != "_sd_alg", result[name] == nil else { throw refused }
                let childPath = pathPrefix.isEmpty ? name : "\(pathPrefix).\(name)"
                claims.insert(childPath)
                result[name] = try resolveValue(value, depth: depth + 1, pathPrefix: childPath,
                                                disclosuresByDigest: disclosuresByDigest,
                                                seenDigests: &seenDigests, usedDigests: &usedDigests, claims: &claims)
            }
        }
        return result
    }

    private static func resolveArray(
        _ raw: [Any], depth: Int, pathPrefix: String,
        disclosuresByDigest: [String: ParsedDisclosure],
        seenDigests: inout Set<String>, usedDigests: inout Set<String>, claims: inout Set<String>
    ) throws -> [Any] {
        let refused = WalletIssue.invalidSignature
        guard depth <= maxNestingDepth else { throw refused }
        var result: [Any] = []
        result.reserveCapacity(raw.count)
        for element in raw {
            if let dict = element as? [String: Any], dict["..."] != nil {
                guard dict.count == 1, let digest = dict["..."] as? String,
                      seenDigests.insert(digest).inserted
                else { throw refused }
                guard let disclosure = disclosuresByDigest[digest] else { continue }
                guard case let .arrayElement(value) = disclosure else { throw refused }
                guard usedDigests.insert(digest).inserted else { throw refused }
                let elemPath = pathPrefix.isEmpty ? "[\(result.count)]" : "\(pathPrefix)[\(result.count)]"
                claims.insert(elemPath)
                result.append(try resolveValue(value, depth: depth + 1, pathPrefix: elemPath,
                                               disclosuresByDigest: disclosuresByDigest,
                                               seenDigests: &seenDigests, usedDigests: &usedDigests, claims: &claims))
            } else {
                let elemPath = pathPrefix.isEmpty ? "[\(result.count)]" : "\(pathPrefix)[\(result.count)]"
                result.append(try resolveValue(element, depth: depth + 1, pathPrefix: elemPath,
                                               disclosuresByDigest: disclosuresByDigest,
                                               seenDigests: &seenDigests, usedDigests: &usedDigests, claims: &claims))
            }
        }
        return result
    }

    private static func resolveValue(
        _ value: Any, depth: Int, pathPrefix: String,
        disclosuresByDigest: [String: ParsedDisclosure],
        seenDigests: inout Set<String>, usedDigests: inout Set<String>, claims: inout Set<String>
    ) throws -> Any {
        if let dict = value as? [String: Any] {
            return try resolveObject(dict, depth: depth, pathPrefix: pathPrefix,
                                     disclosuresByDigest: disclosuresByDigest,
                                     seenDigests: &seenDigests, usedDigests: &usedDigests, claims: &claims)
        }
        if let array = value as? [Any] {
            return try resolveArray(array, depth: depth, pathPrefix: pathPrefix,
                                    disclosuresByDigest: disclosuresByDigest,
                                    seenDigests: &seenDigests, usedDigests: &usedDigests, claims: &claims)
        }
        return value
    }

    /// RFC 9901 §7.1 / SD-JWT VC §3.5: the verified leaf certificate must bind the signing key to
    /// `expectedIssuer` via a SAN `uniformResourceIdentifier` (tag 6, HTTPS `:443` canonicalized)
    /// or exact case-insensitive `dNSName` (tag 2, no wildcards).
    private static func matchesIssuerSAN(leafDER: Data, expectedIssuer: String) -> Bool {
        guard let expectedCanonical = canonicalIssuerURI(expectedIssuer),
              let expectedComponents = URLComponents(string: expectedCanonical),
              let expectedHost = expectedComponents.host?.lowercased(),
              !expectedHost.isEmpty, !expectedHost.contains("*"),
              let sanExtension = try? subjectAltNameExtensionValue(from: leafDER)
        else { return false }
        do {
            var outer = DERReader(sanExtension)
            var names = DERReader(try outer.read(tag: 0x30))
            guard outer.isAtEnd, !names.isAtEnd else { return false }
            while !names.isAtEnd {
                guard let tag = names.nextTag else { return false }
                let raw = try names.read(tag: tag)
                if tag == 0x82 {
                    guard !raw.isEmpty, raw.allSatisfy({ $0 >= 0x21 && $0 <= 0x7E }) else { continue }
                    let dns = String(decoding: raw, as: UTF8.self)
                    if !dns.contains("*"), dns.lowercased() == expectedHost { return true }
                } else if tag == 0x86 {
                    guard !raw.isEmpty, raw.allSatisfy({ $0 >= 0x21 && $0 <= 0x7E }) else { continue }
                    let uri = String(decoding: raw, as: UTF8.self)
                    if canonicalIssuerURI(uri) == expectedCanonical { return true }
                }
            }
            return false
        } catch {
            return false
        }
    }

    private static func canonicalIssuerURI(_ raw: String) -> String? {
        guard (1...2_048).contains(raw.utf8.count),
              var components = URLComponents(string: raw),
              components.scheme?.lowercased() == "https",
              let host = components.host, !host.isEmpty,
              components.user == nil, components.password == nil,
              components.percentEncodedQuery == nil, components.percentEncodedFragment == nil
        else { return nil }
        components.scheme = "https"
        components.host = host.lowercased()
        if components.port == 443 { components.port = nil }
        return components.string
    }

    private static func subjectAltNameExtensionValue(from der: Data) throws -> Data? {
        var envelope = DERReader(der)
        var certificate = DERReader(try envelope.read(tag: 0x30))
        var tbs = DERReader(try certificate.read(tag: 0x30))
        if tbs.nextTag == 0xA0 { _ = try tbs.read(tag: 0xA0) }
        _ = try tbs.read(tag: 0x02) // serialNumber
        for _ in 0..<5 { _ = try tbs.read(tag: 0x30) } // signature, issuer, validity, subject, spki
        for optional in [UInt8(0x81), 0x82] where tbs.nextTag == optional {
            _ = try tbs.read(tag: optional)
        }
        guard tbs.nextTag == 0xA3 else { return nil }
        var wrapper = DERReader(try tbs.read(tag: 0xA3))
        var extensions = DERReader(try wrapper.read(tag: 0x30))
        guard wrapper.isAtEnd, tbs.isAtEnd else { return nil }
        let sanOID = DerEncoding.oid("2.5.29.17")
        var found: Data?
        while !extensions.isAtEnd {
            var item = DERReader(try extensions.read(tag: 0x30))
            let oid = DerEncoding.value(tag: 0x06, try item.read(tag: 0x06))
            if item.nextTag == 0x01 { _ = try item.read(tag: 0x01) }
            let value = try item.read(tag: 0x04)
            guard item.isAtEnd else { return nil }
            if oid == sanOID {
                guard found == nil else { return nil }
                found = value
            }
        }
        return found
    }
}

/// Atomic PID pair-activation proof builder and receipt verifier (WAL-003, WAL-017, CTR-002).
enum LivePIDPairActivation {
    static let activationProofType = "application/vnd.bg-open-wallet.pid-pair-activation-proof.v1+jws"
    static let activationReceiptType = "application/vnd.bg-open-wallet.pid-pair-activation-receipt.v1+jws"
    static let orderedPairDomain = "BGOW_PID_ORDERED_PAIR_V1"
    static let activationDomain = "BGOW_PID_PAIR_ACTIVATION_V1"
    static let activationReceiptDomain = "BGOW_PID_PAIR_ACTIVATION_RECEIPT_V1"
    static let profileID = "onboarding-synthetic-v1"
    static let initialActivationKind = "INITIAL_ACTIVATION"
    static let initialPredecessorReference = "NONE_INITIAL"
    static let initialPredecessorDisposition = "NOT_APPLICABLE"
    static let receiptKeyIDPrefix = "pid-activation-receipt-signer."
    private static let receiptLifetimeSeconds: TimeInterval = 86_400
    private static let p256Order: [UInt8] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
    ]
    private static let p256HalfOrder: [UInt8] = [
        0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42, 0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31, 0x92, 0xa8,
    ]

    static func keyVersionID(for spkiDER: Data) throws -> String {
        receiptKeyIDPrefix + WalletEncoding.base64URL(try WalletCrypto.sha256(spkiDER))
    }

    static func orderedPairDigest(
        mdocBytes: Data, mdocKey: WalletECPublicKey, sdJwtBytes: Data, sdJwtKey: WalletECPublicKey
    ) throws -> String {
        let payload: [String: Any] = [
            "credentials": [
                [
                    "credential_configuration": "PID_MDOC",
                    "credential_digest": try WalletEncoding.sha256Hex(mdocBytes),
                    "wallet_key_thumbprint": try LiveWalletCredentialAuthorizer.thumbprint(mdocKey),
                ],
                [
                    "credential_configuration": "PID_SD_JWT_VC",
                    "credential_digest": try WalletEncoding.sha256Hex(sdJwtBytes),
                    "wallet_key_thumbprint": try LiveWalletCredentialAuthorizer.thumbprint(sdJwtKey),
                ],
            ],
            "domain": orderedPairDomain,
        ]
        return try WalletEncoding.sha256Hex(CanonicalJSON.encode(payload))
    }

    static func activationPayloadBytes(
        runID: String, issuanceTransactionID: String, activationRequestID: String,
        activationChallenge: String, orderedPairDigest: String
    ) throws -> Data {
        try CanonicalJSON.encode([
            "activation_challenge": activationChallenge,
            "activation_kind": initialActivationKind,
            "activation_request_id": activationRequestID,
            "domain": activationDomain,
            "issuance_transaction_id": issuanceTransactionID,
            "ordered_pair_digest": orderedPairDigest,
            "predecessor_pair_reference": initialPredecessorReference,
            "profile_id": profileID,
            "run_id": runID,
        ])
    }

    static func signProof(
        keys: any LiveCredentialKeys, alias: String, publicKey: WalletECPublicKey, payloadBytes: Data
    ) throws -> String {
        let header = try CanonicalJSON.encode([
            "alg": "ES256",
            "kid": try LiveWalletCredentialAuthorizer.thumbprint(publicKey),
            "typ": activationProofType,
        ])
        let input = WalletEncoding.base64URL(header) + "." + WalletEncoding.base64URL(payloadBytes)
        let signature = try keys.sign(alias: alias, payload: Data(input.utf8))
        guard isLowSRaw(signature),
              WalletECDSA.verifyRaw(signature, data: Data(input.utf8), publicKey: publicKey)
        else { throw LiveWalletError.authorizationRequired }
        return input + "." + WalletEncoding.base64URL(signature)
    }

    static func verifyReceipt(
        _ receiptCompactJWS: String,
        expectedRunID: String,
        expectedIssuanceID: String,
        expectedRequestID: String,
        expectedChallenge: String,
        expectedOrderedPairDigest: String,
        expectedProofDigests: [String],
        expectedActivatedAt: Date,
        expectedExpiresAt: Date,
        expectedIssuer: String,
        pinnedReceiptKey: WalletECPublicKey?,
        pidRoots: [Data],
        now: Date
    ) throws -> String {
        let refused = WalletIssue.invalidSignature
        guard expectedProofDigests.count == 2 else { throw refused }
        let parts = receiptCompactJWS.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 3, parts.allSatisfy({ !$0.isEmpty && fullyMatches($0, "[A-Za-z0-9_-]+") })
        else { throw refused }
        guard let headerBytes = try? WalletEncoding.decodeBase64URL(parts[0], field: "receipt header"),
              let payloadBytes = try? WalletEncoding.decodeBase64URL(parts[1], field: "receipt payload"),
              let signatureBytes = try? WalletEncoding.decodeBase64URL(parts[2], field: "receipt signature"),
              WalletEncoding.base64URL(headerBytes) == parts[0],
              WalletEncoding.base64URL(payloadBytes) == parts[1],
              WalletEncoding.base64URL(signatureBytes) == parts[2],
              isLowSRaw(signatureBytes),
              let header = try? LiveResponseJSON.object(headerBytes),
              let payload = try? LiveResponseJSON.object(payloadBytes)
        else { throw refused }
        guard header["alg"] as? String == "ES256",
              header["typ"] as? String == activationReceiptType,
              let kid = header["kid"] as? String, kid.hasPrefix(receiptKeyIDPrefix)
        else { throw refused }

        let signerKey: WalletECPublicKey
        if let pinnedReceiptKey {
            guard Set(header.keys) == ["alg", "kid", "typ"],
                  (try? CanonicalJSON.encode(header)) == headerBytes,
                  (try? keyVersionID(for: pinnedReceiptKey.spkiDER)) == kid
            else { throw refused }
            signerKey = pinnedReceiptKey
        } else if let x5c = header["x5c"] as? [String], (1...4).contains(x5c.count) {
            guard Set(header.keys) == ["alg", "kid", "typ", "x5c"],
                  (try? CanonicalJSON.encode(header)) == headerBytes
            else { throw refused }
            let chain = try x5c.map { entry -> Data in
                guard let der = Data(base64Encoded: entry), !der.isEmpty else { throw refused }
                return der
            }
            guard let spki = HolderSdJwtVerifier.verifyIssuerChain(chain, roots: pidRoots, expectedIssuer: expectedIssuer, now: now),
                  (try? keyVersionID(for: spki)) == kid,
                  let key = try? WalletECDSA.publicKey(fromSPKI: spki)
            else { throw refused }
            signerKey = key
        } else {
            throw refused
        }

        guard WalletECDSA.verifyRaw(signatureBytes, data: Data("\(parts[0]).\(parts[1])".utf8), publicKey: signerKey)
        else { throw refused }

        let expectedFields: Set<String> = [
            "domain", "profile_id", "run_id", "issuance_transaction_id",
            "activation_request_id", "activation_challenge", "activation_kind",
            "predecessor_pair_reference", "ordered_pair_digest", "ordered_proof_digests",
            "predecessor_disposition", "predecessor_status_outbox_commit_reference",
            "activated_at", "expires_at",
        ]
        guard Set(payload.keys) == expectedFields,
              (try? CanonicalJSON.encode(payload)) == payloadBytes,
              let activatedAtText = payload["activated_at"] as? String,
              let expiresAtText = payload["expires_at"] as? String,
              let activatedAt = parseRFC3339(activatedAtText),
              let expiresAt = parseRFC3339(expiresAtText)
        else { throw refused }
        guard abs(activatedAt.timeIntervalSince(expectedActivatedAt)) < 1,
              abs(expiresAt.timeIntervalSince(expectedExpiresAt)) < 1,
              activatedAt <= now.addingTimeInterval(5),
              now < expiresAt,
              abs(expiresAt.timeIntervalSince(activatedAt) - receiptLifetimeSeconds) < 1
        else { throw refused }

        guard payload["domain"] as? String == activationReceiptDomain,
              payload["profile_id"] as? String == profileID,
              payload["run_id"] as? String == expectedRunID,
              payload["issuance_transaction_id"] as? String == expectedIssuanceID,
              payload["activation_request_id"] as? String == expectedRequestID,
              payload["activation_challenge"] as? String == expectedChallenge,
              payload["activation_kind"] as? String == initialActivationKind,
              payload["predecessor_pair_reference"] as? String == initialPredecessorReference,
              payload["ordered_pair_digest"] as? String == expectedOrderedPairDigest,
              payload["ordered_proof_digests"] as? [String] == expectedProofDigests,
              payload["predecessor_disposition"] as? String == initialPredecessorDisposition,
              payload["predecessor_status_outbox_commit_reference"] as? String == initialPredecessorReference
        else { throw refused }
        return try WalletEncoding.sha256Hex(Data(receiptCompactJWS.utf8))
    }

    static func parseRFC3339(_ raw: String) -> Date? {
        let plain = ISO8601DateFormatter()
        plain.formatOptions = [.withInternetDateTime]
        if let date = plain.date(from: raw) { return date }
        let fractional = ISO8601DateFormatter()
        fractional.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return fractional.date(from: raw)
    }

    static func isLowSRaw(_ raw: Data) -> Bool {
        guard raw.count == 64 else { return false }
        let bytes = Array(raw)
        let r = Array(bytes[0..<32])
        let s = Array(bytes[32..<64])
        return r.contains(where: { $0 != 0 }) && compare(r, p256Order) == .orderedAscending &&
            s.contains(where: { $0 != 0 }) && compare(s, p256HalfOrder) != .orderedDescending
    }

    private static func compare(_ left: [UInt8], _ right: [UInt8]) -> ComparisonResult {
        for (a, b) in zip(left, right) {
            if a < b { return .orderedAscending }
            if a > b { return .orderedDescending }
        }
        return .orderedSame
    }
}
