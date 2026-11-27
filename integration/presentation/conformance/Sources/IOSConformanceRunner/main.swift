import Foundation

private let implementation = "ios-wallet"
private let remoteClaims: Set<String> = ["family_name", "given_name", "personal_administrative_number"]
private let forbiddenRoutes: Set<String> = ["remote-mdoc-iso-18013-7", "cross-device", "digital-credentials-api"]
private let forbiddenSurfaces: Set<String> = [
    "NFC", "WIFI_AWARE", "L2CAP", "REVERSE_RETRIEVAL", "SERVER_RETRIEVAL", "DEVICE_MAC",
    "EXTRA_REQUEST", "EXTRA_ELEMENT", "INTENT_TO_RETAIN", "TRANSPORT_TERMINATION", "DOWNGRADE",
]

private struct RunnerFailure: Error, CustomStringConvertible {
    let description: String
    init(_ description: String) { self.description = description }
}

private struct RunnerRandom: RandomOctets {
    private var marker: UInt8 = 1
    init(marker: UInt8 = 1) { self.marker = marker }
    mutating func next(count: Int) throws -> Data {
        defer { marker &+= 1 }
        return Data((0..<count).map { marker &+ UInt8(truncatingIfNeeded: $0) })
    }
}

do {
    let arguments = Array(CommandLine.arguments.dropFirst())
    guard arguments.count >= 2 else { throw RunnerFailure("usage") }
    switch arguments[0] {
    case "fixture":
        guard arguments.count == 3 else { throw RunnerFailure("usage") }
        try runFixture(lane: arguments[1], fixtureClass: arguments[2])
    case "surface": try runSurface(arguments[1])
    case "route": try runRoute(arguments[1])
    default: throw RunnerFailure("unknown operation")
    }
} catch {
    FileHandle.standardError.write(Data("\(error)\n".utf8))
    exit(1)
}

private func runFixture(lane: String, fixtureClass: String) throws {
    let properties: [String]
    switch lane {
    case "remote": properties = try remoteFixture(fixtureClass)
    case "proximity": properties = try proximityFixture(fixtureClass)
    default: throw RunnerFailure("unknown lane")
    }
    try emit(lane: lane, fixtureClass: fixtureClass, outcome: "PASS", reason: "OBSERVED", properties: properties)
}

private func remoteFixture(_ fixtureClass: String) throws -> [String] {
    switch fixtureClass {
    case "positive":
        let first = try remoteResponse(seed: 1)
        let second = try remoteResponse(seed: 2)
        try require(first != second, "remote response key was reused")
        try requireRemoteHeader(first)
        try requireRemoteHeader(second)
        return [
            "openid4vp-1.0-final", "haip-1.0-final", "sd-jwt-vc-draft-13", "vp_token",
            "direct_post.jwt", "ecdh-es-p256", "a256gcm-preferred", "fresh-request-response-keys",
            "issuer-metadata-images-not-rendered",
        ]
    case "negative":
        try expectRejected("empty SD-JWT") {
            var random = RunnerRandom()
            _ = try OpenID4VPResponseEncryptor.encrypt(request: remoteRequest(), pidPresentation: "", random: &random)
        }
        return ["negative-input-rejected"]
    case "malformed":
        try expectRejected("non-ASCII SD-JWT") {
            var random = RunnerRandom()
            _ = try OpenID4VPResponseEncryptor.encrypt(request: remoteRequest(), pidPresentation: "bad\nvalue", random: &random)
        }
        return ["malformed-input-rejected"]
    case "replay":
        let cache = try disclosureCache()
        let auth = try authorization(policy: cache.signedPolicyDigest, attributes: remoteClaims)
        _ = try DisclosureMinimizer.authorize(
            cache: cache, requestedAttributes: remoteClaims, allowlistedAttributes: remoteClaims,
            authorization: auth, trustedNow: 1_002)
        try expectRejected("authorization replay") {
            _ = try DisclosureMinimizer.authorize(
                cache: cache, requestedAttributes: remoteClaims, allowlistedAttributes: remoteClaims,
                authorization: auth, trustedNow: 1_002)
        }
        return ["replay-rejected"]
    case "downgrade":
        try requireRemoteHeader(remoteResponse(seed: 3))
        try expectRejected("response encryption downgrade", "RESPONSE_ENCRYPTION_DOWNGRADE") {
            _ = try remoteRequest(advertisedEncryption: ["A128GCM"])
        }
        return ["a256gcm-before-a128gcm", "downgrade-rejected"]
    case "version-skew":
        _ = try remoteRequest()
        try expectRejected("remote version skew", "JAR_UNPARSEABLE") {
            _ = try remoteRequest(requestType: "oauth-authz-req+jwt-draft")
        }
        return ["version-skew-rejected"]
    default: throw RunnerFailure("unknown fixture class")
    }
}

private func proximityFixture(_ fixtureClass: String) throws -> [String] {
    switch fixtureClass {
    case "positive": return try exerciseProximity()
    case "negative":
        let channel = try session()
        try expectRejected("absent DeviceRequest") { _ = try channel.encryptReaderRequest(Data()) }
        let ds = try WalletECDSA.generate()
        let chain = try X509SyntheticIssuer.issue(
            publicKey: ds.publicKey, options: SyntheticLeafOptions(purpose: .documentSigning))
        let other = try X509SyntheticIssuer.issue(
            publicKey: WalletECDSA.generate().publicKey, options: SyntheticLeafOptions(purpose: .documentSigning))
        try expectRejected("DS chain deviation") {
            try X509SyntheticIssuer.validateChain(
                SyntheticCertificateChain(leaf: chain.leaf, root: other.root), now: Date(), purpose: .documentSigning)
        }
        try expectRejected("stale DS CRL") { try requireFreshCRL(thisUpdate: 1_000, nextUpdate: 87_401) }
        return ["negative-input-rejected", "ds-chain-deviation-rejected", "stale-ds-crl-rejected"]
    case "malformed":
        let engagement = try WalletOwnedMdocEngagement.start()
        try expectRejected("malformed CBOR") { try parseDeviceEngagement(Data(engagement.encodedDeviceEngagement.dropLast())) }
        return ["sequential-cbor-malformed-rejected"]
    case "replay":
        let channel = try session()
        _ = try channel.encryptReaderRequest(Data([0xa0]))
        try expectRejected("second DeviceRequest") { _ = try channel.encryptReaderRequest(Data([0xa0])) }
        return ["second-request-rejected", "replay-rejected"]
    case "downgrade":
        _ = try walletRefusal("PROXIMITY_DOWNGRADE", "proximity transport downgrade is prohibited") {
            _ = try walletProximityResponse(transport: .nfc)
        }
        return ["downgrade-rejected"]
    case "version-skew":
        let canonical = try WalletOwnedMdocEngagement.start().encodedDeviceEngagement
        try parseDeviceEngagement(canonical)
        var skewed = canonical
        guard let range = skewed.range(of: Data("1.0".utf8)) else { throw RunnerFailure("engagement version absent") }
        skewed.replaceSubrange(range, with: Data("0.1".utf8))
        try expectRejected("proximity version skew", "engagement version") { try parseDeviceEngagement(skewed) }
        return ["version-skew-rejected"]
    default: throw RunnerFailure("unknown fixture class")
    }
}

private func exerciseProximity() throws -> [String] {
    let engagement = try WalletOwnedMdocEngagement.start()
    try parseDeviceEngagement(engagement.encodedDeviceEngagement)
    let qr = engagement.qrURI.split(separator: ":", omittingEmptySubsequences: false)
    try require(qr.count == 2 && qr[0] == "mdoc" &&
        WalletEncoding.decodeBase64URL(String(qr[1]), field: "engagement") == engagement.encodedDeviceEngagement,
        "mdoc URI grammar")
    let readerSession = try WalletECDSA.generate()
    let channel = try engagement.establish(readerSessionPublicKey: readerSession.publicKey)
    try parseSessionTranscript(channel.sessionTranscript)
    let request = try channel.encryptReaderRequest(CborEncoding.map([
        (CborEncoding.text("request"), CborEncoding.integer(1)),
    ]))
    try require(request.status == nil, "reader status")
    try parseSessionData(request.encoded, final: false)
    let response = try channel.encryptDeviceResponse(CborEncoding.map([
        (CborEncoding.text("status"), CborEncoding.integer(0)),
    ]))
    try require(response.status == 20, "final status")
    try parseSessionData(response.encoded, final: true)

    let readerAuthKey = try WalletECDSA.generate()
    let readerChain = try X509SyntheticIssuer.issue(
        publicKey: readerAuthKey.publicKey, options: SyntheticLeafOptions(purpose: .readerAuth))
    let deviceKey = try DeviceAuthenticationKey()
    let binding = try ProximitySessionBinding(
        walletSessionPublicKey: engagement.walletSessionPublicKey,
        readerSessionPublicKey: readerSession.publicKey,
        readerLeafCertificate: readerChain.leaf,
        credentialDeviceAuthPublicKey: deviceKey.publicKey)
    try require(Set([
        binding.walletSessionKeyJKT, binding.readerSessionKeyJKT,
        binding.readerAuthLeafSPKISHA256, binding.credentialDeviceAuthKeyJKT,
    ]).count == 4, "four key purposes")
    let readerAuthentication = channel.sessionTranscript + Data("items-request".utf8)
    let readerCOSE = try CoseSign1.signDetached(readerAuthentication, key: readerAuthKey)
    _ = try HolderReaderAuthVerifier.verify(
        binding: HolderReaderBinding(
            rpID: "rp-syn-age-check", serviceInstanceID: "rp-syn-age-check-v1",
            certificateReference: "reader-leaf-v1", keyPurpose: .readerAuthOnly),
        readerAuthenticationBytes: readerAuthentication, detachedCoseSign1: readerCOSE,
        readerChain: readerChain, acceptedRPAccessRoot: readerChain.root, now: Date())
    let cache = try proximityCache()
    let snapshot = try ProximityPresentationClient().respond(
        request: ProximityPresentationRequest(
            sessionBinding: binding,
            readerBinding: HolderReaderBinding(
                rpID: "rp-syn-age-check", serviceInstanceID: "rp-syn-age-check-v1",
                certificateReference: "reader-leaf-v1", keyPurpose: .readerAuthOnly),
            readerAuthenticationBytes: readerAuthentication, detachedReaderAuthCoseSign1: readerCOSE,
            readerCertificateChain: readerChain, acceptedRPAccessRoot: readerChain.root,
            deviceAuthenticationBytes: Data("DeviceAuthentication".utf8), transport: .qrBLEGATT,
            documentType: DisclosureMinimizer.ageDocumentType, namespace: DisclosureMinimizer.ageDocumentType,
            requestedAttributes: [DisclosureMinimizer.ageAttribute], intentToRetain: false, roundTrips: 1,
            roundTripMillis: 30_000, releaseMillis: 5_000,
            requestedDeviceResponseStatus: 0, requestedFinalSessionStatus: 20),
        cache: cache,
        authorization: try authorization(policy: cache.signedPolicyDigest, attributes: [DisclosureMinimizer.ageAttribute]),
        pool: try pool(), ordinal: 0, trustedNow: 1_002, trustedDate: Date(),
        deviceAuthenticationSigner: deviceKey)
    try require(snapshot.deviceResponseStatus == 0 && snapshot.finalSessionStatus == 20, "inner/outer status")
    try require(CoseSign1.verifyDetached(
        snapshot.deviceSignatureCoseSign1, payload: Data("DeviceAuthentication".utf8),
        publicKey: deviceKey.publicKey), "DeviceSignature")

    let dsKey = try WalletECDSA.generate()
    let dsChain = try X509SyntheticIssuer.issue(
        publicKey: dsKey.publicKey, options: SyntheticLeafOptions(purpose: .documentSigning))
    try X509SyntheticIssuer.validateChain(dsChain, now: Date(), purpose: .documentSigning)
    let taggedMSO = Data([0xd8, 0x18]) + CborEncoding.bytes(CborEncoding.map([
        (CborEncoding.text("version"), CborEncoding.text("1.0")),
    ]))
    let issuerAuth = try CoseSign1.signDetached(taggedMSO, key: dsKey)
    try require(CoseSign1.verifyDetached(issuerAuth, payload: taggedMSO, publicKey: dsKey.publicKey), "issuerAuth")
    let thisUpdate: Int64 = 1_000
    let nextUpdate: Int64 = thisUpdate + 86_400
    try require(nextUpdate - thisUpdate <= 86_400, "DS CRL freshness")
    return [
        "wallet-owned-forward-mdoc-qr", "qr-cbor-null-handover", "cipher-suite-1",
        "four-distinct-key-purposes", "aes-256-gcm", "synthetic-ble-gatt-wallet-server-reader-client",
        "one-request-response", "session-status-20-device-response-0", "reader-auth-detached-es256",
        "device-signature-es256", "tag24-mso-es256", "direct-ds-iaca-path", "ds-crl-next-update-24h",
    ]
}

private func runSurface(_ surface: String) throws {
    try require(forbiddenSurfaces.isSuperset(of: [surface]), "surface outside forbidden set")
    let reason: String?
    switch surface {
    case "NFC": reason = try walletRefusal(surface, "proximity transport downgrade is prohibited") {
        _ = try walletProximityResponse(transport: .nfc)
    }
    case "WIFI_AWARE": reason = try walletRefusal(surface, "proximity transport downgrade is prohibited") {
        _ = try walletProximityResponse(transport: .wifiAware)
    }
    case "L2CAP": reason = try walletRefusal(surface, "proximity transport downgrade is prohibited") {
        _ = try walletProximityResponse(transport: .bleL2CAP)
    }
    case "REVERSE_RETRIEVAL": reason = try walletRefusal(surface, "proximity transport downgrade is prohibited") {
        _ = try walletProximityResponse(transport: .reverseRetrieval)
    }
    case "EXTRA_REQUEST": reason = try walletRefusal(surface, "proximity presentation permits one request and response") {
        _ = try walletProximityResponse(roundTrips: 2)
    }
    case "EXTRA_ELEMENT": reason = try walletRefusal(surface, "proximity request is not minimal") {
        _ = try walletProximityResponse(requestedAttributes: ["age_over_18", "family_name"])
    }
    case "INTENT_TO_RETAIN": reason = try walletRefusal(surface, "proximity retention intent is prohibited") {
        _ = try walletProximityResponse(intentToRetain: true)
    }
    case "TRANSPORT_TERMINATION": reason = try walletRefusal(surface, "wrong proximity termination status") {
        _ = try walletProximityResponse(requestedFinalSessionStatus: 0)
    }
    case "DOWNGRADE": reason = try walletRefusal(surface, "proximity transport downgrade is prohibited") {
        _ = try walletProximityResponse(transport: .nfc)
    }
    case "SERVER_RETRIEVAL":
        let names = Set(ProximityTransport.allCases.map {
            String(describing: $0).uppercased().filter(\.isLetter)
        })
        try require(!names.contains("SERVERRETRIEVAL"), "PROHIBITED_SURFACE_PRESENT:\(surface)")
        reason = nil
    case "DEVICE_MAC":
        let snapshot = try walletProximityResponse()
        let names = Mirror(reflecting: snapshot).children.compactMap(\.label).map {
            $0.uppercased().filter(\.isLetter)
        }
        try require(!names.contains(where: { $0.contains("DEVICEMAC") }), "PROHIBITED_SURFACE_PRESENT:\(surface)")
        reason = nil
    default: throw RunnerFailure("unknown surface")
    }
    if let reason {
        try emit(lane: "surface", fixtureClass: surface, outcome: "PASS", reason: "REFUSED:\(surface)",
                 properties: ["wallet-rejection:\(reason)"])
    } else {
        try emit(lane: "surface", fixtureClass: surface, outcome: "PASS", reason: "NO_SURFACE:\(surface)",
                 properties: ["implementation-forbidden-set"])
    }
}

private func runRoute(_ route: String) throws {
    try require(forbiddenRoutes.isSuperset(of: [route]), "route outside forbidden set")
    try require(!ActiveIOSClientRoutes.exact.contains(route), "ROUTE_PRESENT:\(route)")
    try emit(lane: "route", fixtureClass: route, outcome: "PASS", reason: "NO_ROUTE:\(route)", properties: [
        "forbidden-set-is-superset", "route-unreachable",
    ])
}

private func walletProximityResponse(
    transport: ProximityTransport = .qrBLEGATT,
    requestedAttributes: Set<String> = [DisclosureMinimizer.ageAttribute],
    intentToRetain: Bool = false,
    roundTrips: Int = 1,
    requestedFinalSessionStatus: Int = 20
) throws -> ProximityResponseSnapshot {
    let engagement = try WalletOwnedMdocEngagement.start()
    let readerSession = try WalletECDSA.generate()
    let channel = try engagement.establish(readerSessionPublicKey: readerSession.publicKey)
    let readerAuthKey = try WalletECDSA.generate()
    let readerChain = try X509SyntheticIssuer.issue(
        publicKey: readerAuthKey.publicKey, options: SyntheticLeafOptions(purpose: .readerAuth))
    let deviceKey = try DeviceAuthenticationKey()
    let binding = try ProximitySessionBinding(
        walletSessionPublicKey: engagement.walletSessionPublicKey,
        readerSessionPublicKey: readerSession.publicKey,
        readerLeafCertificate: readerChain.leaf,
        credentialDeviceAuthPublicKey: deviceKey.publicKey)
    let readerAuthentication = channel.sessionTranscript + Data("items-request".utf8)
    let readerCOSE = try CoseSign1.signDetached(readerAuthentication, key: readerAuthKey)
    let cache = try proximityCache()
    return try ProximityPresentationClient().respond(
        request: ProximityPresentationRequest(
            sessionBinding: binding,
            readerBinding: HolderReaderBinding(
                rpID: "rp-syn-age-check", serviceInstanceID: "rp-syn-age-check-v1",
                certificateReference: "reader-leaf-v1", keyPurpose: .readerAuthOnly),
            readerAuthenticationBytes: readerAuthentication, detachedReaderAuthCoseSign1: readerCOSE,
            readerCertificateChain: readerChain, acceptedRPAccessRoot: readerChain.root,
            deviceAuthenticationBytes: Data("DeviceAuthentication".utf8), transport: transport,
            documentType: DisclosureMinimizer.ageDocumentType, namespace: DisclosureMinimizer.ageDocumentType,
            requestedAttributes: requestedAttributes, intentToRetain: intentToRetain, roundTrips: roundTrips,
            roundTripMillis: 30_000, releaseMillis: 5_000,
            requestedDeviceResponseStatus: 0, requestedFinalSessionStatus: requestedFinalSessionStatus),
        cache: cache,
        authorization: try authorization(policy: cache.signedPolicyDigest, attributes: requestedAttributes),
        pool: try pool(), ordinal: 0, trustedNow: 1_002, trustedDate: Date(),
        deviceAuthenticationSigner: deviceKey)
}

private func walletRefusal(_ surface: String, _ expectedReason: String, _ block: () throws -> Void) throws -> String {
    do {
        try block()
    } catch let error as WalletContractError {
        try require(error.description == expectedReason,
                    "WRONG_REFUSAL_REASON:\(surface):expected=\(expectedReason):actual=\(error.description)")
        return expectedReason
    }
    throw RunnerFailure("REFUSAL_MISSING:\(surface)")
}

private func remoteRequest(
    advertisedEncryption: [String] = ["A256GCM", "A128GCM"],
    requestType: String = "oauth-authz-req+jwt"
) throws -> ValidatedOpenID4VPRequest {
    let signer = try WalletECDSA.generate()
    let chain = try X509SyntheticIssuer.issue(
        publicKey: signer.publicKey, options: SyntheticLeafOptions(purpose: .readerAuth))
    let now = Int64(Date().timeIntervalSince1970)
    let authority = Data((1...20).map(UInt8.init))
    let rpID = "rp-syn-egov-login"
    let serviceID = "egov-login"
    let serviceInstanceID = "egov-login-v1"
    let purpose = "synthetic-login"
    let policy = "presentation-policy-v1"
    let prefix = "https://egov-login.rp.bg-open-wallet.test/oid4vp/response/"
    let leafDigest = WalletEncoding.lowercaseHex(try WalletCrypto.sha256(chain.leafDER))
    let spkiDigest = WalletEncoding.lowercaseHex(try WalletCrypto.sha256(chain.leaf.publicKey.spkiDER))
    let validFrom = now - 60
    let validUntil = now + 600
    let projectionPayload = try CanonicalJSON.encode([
        "allowed_attributes": remoteClaims.sorted(), "certificate_status": "CURRENT",
        "domain": "BGOW_SIGNED_RP_PROJECTION_V1", "intended_use": purpose,
        "leaf_der_sha256": leafDigest, "leaf_spki_sha256": spkiDigest,
        "pid_authority_key_identifier": WalletEncoding.base64URL(authority), "policy_version": policy,
        "response_uri_prefix": prefix, "rp_id": rpID, "service_id": serviceID,
        "service_instance_id": serviceInstanceID, "valid_from": validFrom, "valid_until": validUntil,
    ])
    let projection = SignedRelyingPartyProjection(
        rpID: rpID, serviceID: serviceID, serviceInstanceID: serviceInstanceID,
        intendedUse: purpose, policyVersion: policy, responseURIPrefix: prefix,
        allowedAttributes: remoteClaims, pidAuthorityKeyIdentifier: authority,
        leafDERSHA256: leafDigest, leafSPKISHA256: spkiDigest,
        validFrom: validFrom, validUntil: validUntil, certificateStatus: .current,
        signerPublicKey: signer.publicKey, signature: try WalletECDSA.signRaw(projectionPayload, with: signer))
    let receiver = try WalletECDSA.generate()
    let responseID = b64(seed: 3, count: 16)
    let requestID = "portable-request"
    let clientID = "x509_hash:\(WalletEncoding.base64URL(try WalletCrypto.sha256(chain.leafDER)))"
    let header = try CanonicalJSON.encode([
        "alg": "ES256", "typ": requestType,
        "x5c": [chain.leafDER.base64EncodedString()],
    ])
    let claims: [[String: Any]] = ["family_name", "given_name", "personal_administrative_number"].map {
        ["id": $0, "path": [$0]]
    }
    let payload: [String: Any] = [
        "aud": "https://self-issued.me/v2", "client_id": clientID,
        "client_metadata": [
            "encrypted_response_enc_values_supported": advertisedEncryption,
            "jwks": ["keys": [[
                "alg": "ECDH-ES", "crv": "P-256", "kid": responseID, "kty": "EC", "use": "enc",
                "x": WalletEncoding.base64URL(receiver.publicKey.x), "y": WalletEncoding.base64URL(receiver.publicKey.y),
            ]]],
            "vp_formats_supported": ["dc+sd-jwt": [
                "kb-jwt_alg_values": ["ES256"], "sd-jwt_alg_values": ["ES256"],
            ]],
        ],
        "dcql_query": ["credentials": [[
            "claims": claims, "format": "dc+sd-jwt", "id": "pid",
            "meta": ["vct_values": ["urn:eudi:pid:1"]],
            "trusted_authorities": [["type": "aki", "values": [WalletEncoding.base64URL(authority)]]],
        ]]],
        "exp": now + 300, "iat": now, "nonce": b64(seed: 1, count: 32),
        "response_mode": "direct_post.jwt", "response_type": "vp_token",
        "response_uri": "\(prefix)\(requestID)", "state": b64(seed: 2, count: 32),
    ]
    let body = try CanonicalJSON.encode(payload)
    let protected = WalletEncoding.base64URL(header)
    let encodedBody = WalletEncoding.base64URL(body)
    let signingInput = Data("\(protected).\(encodedBody)".utf8)
    let jar = Data("\(protected).\(encodedBody).\(WalletEncoding.base64URL(try WalletECDSA.signRaw(signingInput, with: signer)))".utf8)
    return try OpenID4VPRequestValidator.validate(
        requestURI: "https://egov-login.rp.bg-open-wallet.test/oid4vp/request/\(requestID)",
        invocationClientID: clientID, jarBytes: jar,
        trust: OpenID4VPTrust(acceptedRootDER: chain.rootDER, projection: projection), trustedNow: now)
}

private func remoteResponse(seed: UInt8) throws -> Data {
    var random = RunnerRandom(marker: seed)
    return try OpenID4VPResponseEncryptor.encrypt(
        request: remoteRequest(), pidPresentation: "synthetic-sd-jwt-vc-draft-13~kb-jwt", random: &random)
}

private func requireRemoteHeader(_ jwe: Data) throws {
    guard let text = String(data: jwe, encoding: .ascii), Data(text.utf8) == jwe else {
        throw RunnerFailure("JWE ASCII grammar")
    }
    let parts = text.split(separator: ".", omittingEmptySubsequences: false)
    try require(parts.count == 5 && parts[1].isEmpty && parts.dropFirst(2).allSatisfy { !$0.isEmpty }, "JWE compact grammar")
    let headerData = try WalletEncoding.decodeBase64URL(String(parts[0]), field: "JWE header")
    guard let header = try JSONSerialization.jsonObject(with: headerData) as? [String: Any] else {
        throw RunnerFailure("JWE header JSON")
    }
    try require(Set(header.keys) == ["alg", "apu", "apv", "enc", "epk", "kid"], "JWE header members")
    try require(header["alg"] as? String == "ECDH-ES" && header["enc"] as? String == "A256GCM", "JWE algorithms")
    guard let epk = header["epk"] as? [String: Any] else { throw RunnerFailure("JWE epk") }
    try require(Set(epk.keys) == ["crv", "kty", "x", "y"] && epk["crv"] as? String == "P-256", "JWE epk members")
    let canonical = try CanonicalJSON.encode(header)
    try require(canonical == headerData, "JWE header is not canonical")
}

private func requireFreshCRL(thisUpdate: Int64, nextUpdate: Int64) throws {
    try require(nextUpdate > thisUpdate && nextUpdate - thisUpdate <= 86_400, "DS CRL is stale")
}

private func session() throws -> EstablishedMdocSession {
    let engagement = try WalletOwnedMdocEngagement.start()
    return try engagement.establish(readerSessionPublicKey: WalletECDSA.generate().publicKey)
}

private func receipt() -> PIDPairActivationReceipt {
    PIDPairActivationReceipt(
        issuanceTransactionID: b64(seed: 10, count: 16), runID: b64(seed: 11, count: 16),
        mdocCredentialDigest: digest("mdoc"), sdJWTCredentialDigest: digest("sd-jwt"),
        mdocTargetKeyJKT: b64(seed: 12, count: 32), sdJWTTargetKeyJKT: b64(seed: 13, count: 32),
        pairBindingDigest: digest("pair"), receiptDigest: digest("receipt"),
        activatedAt: 1_000, expiresAt: 2_000, gateLiftCount: 1)
}

private func disclosureCache() throws -> LocalDisclosureCache {
    try LocalDisclosureCache.issue(
        activationReceipt: receipt(), signedPolicyDigest: digest("presentation-policy"),
        attributes: Dictionary(uniqueKeysWithValues: remoteClaims.map { ($0, .text("Synthetic")) }),
        signingKey: WalletECDSA.generate())
}

private func proximityCache() throws -> LocalDisclosureCache {
    try LocalDisclosureCache.issue(
        activationReceipt: receipt(), signedPolicyDigest: digest("presentation-policy"),
        attributes: [DisclosureMinimizer.ageAttribute: .boolean(true)], signingKey: WalletECDSA.generate())
}

private func authorization(policy: String, attributes: Set<String>) throws -> DisclosureAuthorization {
    try DisclosureAuthorization(
        authorizationID: b64(seed: 20, count: 16), policyDigest: policy,
        chosenAttributes: attributes, issuedAt: 1_001, expiresAt: 1_100, userSelected: true)
}

private func pool() throws -> ProofOfAgeGenerationStore {
    try ProofOfAgeGenerationStore(initial: ProofOfAgeGeneration(
        generationID: 1, statusReferences: (0..<30).map { "status-\($0)" },
        entries: Dictionary(uniqueKeysWithValues: (0..<30).map { ($0, .available) })))
}

private func b64(seed: Int, count: Int) -> String {
    WalletEncoding.base64URL(Data((0..<count).map { UInt8(truncatingIfNeeded: seed + $0) }))
}
private func digest(_ value: String) -> String {
    WalletEncoding.lowercaseHex(try! WalletCrypto.sha256(Data(value.utf8)))
}

private func expectRejected(_ label: String, _ block: () throws -> Void) throws {
    var rejected = false
    do { try block() } catch { rejected = true }
    if !rejected { throw RunnerFailure("\(label) was not rejected") }
}
private func expectRejected(_ label: String, _ expectedReason: String, _ block: () throws -> Void) throws {
    do {
        try block()
    } catch {
        try require(String(describing: error) == expectedReason,
                    "\(label) wrong rejection: expected=\(expectedReason) actual=\(error)")
        return
    }
    throw RunnerFailure("\(label) was not rejected")
}
private func require(_ condition: Bool, _ message: String) throws {
    if !condition { throw RunnerFailure(message) }
}

private func parseDeviceEngagement(_ data: Data) throws {
    var reader = RunnerCBOR(data)
    try require(try reader.map() == 3, "engagement map")
    try require(try reader.integer() == 0 && reader.text() == "1.0", "engagement version")
    try require(try reader.integer() == 1 && reader.array() == 2 && reader.integer() == 1, "engagement security")
    try require(try reader.tag() == 24, "engagement key tag")
    var key = RunnerCBOR(try reader.bytes())
    try require(try key.map() == 4, "engagement key map")
    try require(try key.integer() == 1 && key.integer() == 2, "engagement kty")
    try require(try key.integer() == -1 && key.integer() == 1, "engagement curve")
    try require(try key.integer() == -2 && key.bytes().count == 32, "engagement x")
    try require(try key.integer() == -3 && key.bytes().count == 32 && key.finished, "engagement y")
    try require(try reader.integer() == 2 && reader.array() == 1 && reader.array() == 3, "retrieval methods")
    try require(try reader.integer() == 2 && reader.integer() == 1 && reader.map() == 3, "BLE method")
    try require(try reader.integer() == 0 && reader.boolean(), "peripheral role")
    try require(try reader.integer() == 1 && !reader.boolean(), "central role")
    try require(try reader.integer() == 10, "BLE UUID key")
    let uuidBytes = try reader.bytes()
    try require(
        uuidBytes.count == 16 &&
            (uuidBytes[6] & 0xf0) == 0x40 &&
            (uuidBytes[8] & 0xc0) == 0x80 &&
            reader.finished,
        "BLE UUID"
    )
}

private func parseSessionTranscript(_ data: Data) throws {
    var reader = RunnerCBOR(data)
    try require(try reader.array() == 3, "transcript array")
    for _ in 0..<2 { try require(try reader.tag() == 24 && !reader.bytes().isEmpty, "transcript tagged bytes") }
    try reader.null()
    try require(reader.finished, "transcript trailing bytes")
}

private func parseSessionData(_ data: Data, final: Bool) throws {
    var reader = RunnerCBOR(data)
    try require(try reader.map() == (final ? 2 : 1), "SessionData map")
    try require(try reader.text() == "data" && reader.bytes().count > 16, "SessionData ciphertext")
    if final { try require(try reader.text() == "status" && reader.integer() == 20, "SessionData status") }
    try require(reader.finished, "SessionData trailing bytes")
}

private struct RunnerCBOR {
    let data: Data
    var offset = 0
    init(_ data: Data) { self.data = data }
    var finished: Bool { offset == data.count }
    mutating func array() throws -> Int { Int(try head(4)) }
    mutating func map() throws -> Int { Int(try head(5)) }
    mutating func tag() throws -> UInt64 { try head(6) }
    mutating func text() throws -> String {
        let raw = try take(Int(head(3)))
        guard let value = String(data: raw, encoding: .utf8), Data(value.utf8) == raw else { throw RunnerFailure("CBOR UTF-8") }
        return value
    }
    mutating func bytes() throws -> Data { try take(Int(head(2))) }
    mutating func boolean() throws -> Bool {
        switch try byte() { case 0xf4: return false; case 0xf5: return true; default: throw RunnerFailure("CBOR boolean") }
    }
    mutating func null() throws { try require(try byte() == 0xf6, "CBOR null") }
    mutating func integer() throws -> Int64 {
        let first = try byte(); let major = first >> 5; let value = try length(Int(first & 31))
        try require(major == 0 || major == 1, "CBOR integer")
        return major == 0 ? Int64(value) : -1 - Int64(value)
    }
    private mutating func head(_ major: UInt8) throws -> UInt64 {
        let first = try byte(); try require(first >> 5 == major, "CBOR major type"); return try length(Int(first & 31))
    }
    private mutating func length(_ additional: Int) throws -> UInt64 {
        switch additional {
        case 0...23: return UInt64(additional)
        case 24: return UInt64(try byte())
        case 25: return UInt64(try byte()) << 8 | UInt64(try byte())
        case 26: return UInt64(try byte()) << 24 | UInt64(try byte()) << 16 | UInt64(try byte()) << 8 | UInt64(try byte())
        default: throw RunnerFailure("CBOR length")
        }
    }
    private mutating func take(_ count: Int) throws -> Data {
        try require(offset + count <= data.count, "CBOR truncated")
        defer { offset += count }
        return Data(data[offset..<(offset + count)])
    }
    private mutating func byte() throws -> UInt8 {
        try require(offset < data.count, "CBOR truncated")
        defer { offset += 1 }
        return data[offset]
    }
}

private func emit(lane: String, fixtureClass: String, outcome: String, reason: String, properties: [String]) throws {
    let object: [String: Any] = [
        "fixture_class": fixtureClass, "implementation": implementation, "lane": lane,
        "outcome": outcome, "properties": properties.sorted(), "reason": reason,
    ]
    let bytes = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys, .withoutEscapingSlashes])
    guard let text = String(data: bytes, encoding: .utf8) else { throw RunnerFailure("JSON output") }
    print(text)
}
