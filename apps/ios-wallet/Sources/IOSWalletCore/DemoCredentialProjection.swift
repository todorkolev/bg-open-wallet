import Foundation

struct DemoCredentialProjection {
    let claims: [String: DisclosureValue]
    let expires: Date
    var holderThumbprint: String? = nil

    static func pid(document: WalletDocument, formats: [String: Data], issuerSPKI: Data?) throws -> Self {
        guard let mdocConfiguration = PIDContract.configurationByFormat[.mdoc],
              let sdJWTConfiguration = PIDContract.configurationByFormat[.sdJWTVC],
              let mdoc = formats[mdocConfiguration], let sdJWT = formats[sdJWTConfiguration],
              let receipt = document.receipt else { throw WalletIssue.invalidSignature }
        let binding = try WalletEncoding.sha256Hex(Data(
            (WalletEncoding.sha256Hex(mdoc) + WalletEncoding.sha256Hex(sdJWT)).utf8
        ))
        guard receipt == (try WalletEncoding.sha256Hex(Data(("pid:" + binding).utf8)))
        else { throw WalletIssue.invalidSignature }
        return try pid(sdJWT, issuerSPKI: issuerSPKI)
    }

    static func pid(_ credential: Data, issuerSPKI: Data?) throws -> Self {
        let parts = String(decoding: credential, as: UTF8.self).split(separator: "~", omittingEmptySubsequences: false)
        guard parts.count == 4, parts.last == "" else { throw WalletIssue.invalidSignature }
        let jwt = Data(parts[0].utf8)
        let payload: [String: Any]
        if let issuerSPKI {
            payload = try WalletFixtureJWS.verify(jwt, type: "dc+sd-jwt", key: WalletECDSA.publicKey(fromSPKI: issuerSPKI))
        } else {
            // Older authenticated vaults stored the issuer token without its verification key.
            let segments = parts[0].split(separator: ".", omittingEmptySubsequences: false)
            guard segments.count == 3 else { throw WalletIssue.invalidSignature }
            let bytes = try WalletEncoding.decodeBase64URL(String(segments[1]), field: "PID payload")
            payload = try CanonicalJSON.parseObject(bytes, field: "PID payload")
        }
        guard payload["iss"] as? String == "https://pid.bg-open-wallet.test",
              payload["vct"] as? String == "urn:eudi:pid:1", payload["_sd_alg"] as? String == "sha-256",
              let digests = payload["_sd"] as? [String], Set(digests).count == 2
        else { throw WalletIssue.invalidSignature }
        var remaining = Set(digests)
        var claims: [String: DisclosureValue] = [:]
        for encoded in parts[1...2] {
            let digest = try WalletEncoding.base64URL(WalletCrypto.sha256(Data(encoded.utf8)))
            guard remaining.remove(digest) != nil else { throw WalletIssue.invalidSignature }
            let bytes = try WalletEncoding.decodeBase64URL(String(encoded), field: "PID disclosure")
            guard let row = try JSONSerialization.jsonObject(with: bytes) as? [String],
                  row.count == 3, !row[0].isEmpty, ["given_name", "family_name"].contains(row[1]), claims[row[1]] == nil
            else { throw WalletIssue.invalidSignature }
            claims[row[1]] = .text(row[2])
        }
        let expiry = try CanonicalJSON.integer(payload, "exp")
        return Self(claims: claims, expires: Date(timeIntervalSince1970: Double(expiry)),
                    holderThumbprint: (payload["cnf"] as? [String: String])?["jkt"])
    }

    static func age(_ attestation: Data, document: WalletDocument, issuer: WalletECPublicKey) throws -> Self {
        let payload = try WalletFixtureJWS.verify(attestation, type: "synthetic-age-pool+jwt", key: issuer)
        guard payload["profile"] as? String == AgePredicateRequest.profile,
              payload["predicate"] as? String == AgePredicateRequest.name,
              payload["credential"] as? String == document.id
        else { throw WalletIssue.invalidSignature }
        let expiry = try CanonicalJSON.integer(payload, "exp")
        return Self(claims: ["age_over_18": .boolean(true)], expires: Date(timeIntervalSince1970: Double(expiry)),
                    holderThumbprint: payload["holder"] as? String)
    }
}

enum DemoPresentation {
    static func encrypt(_ consent: WalletConsent, selected: Set<String>, recipient: WalletECPublicKey,
                        signRaw: ((Data) throws -> Data)? = nil) throws -> Data {
        guard selected == Set(consent.claims.keys) else { throw WalletIssue.outsideRegistration }
        var random = OSRandomOctets()
        let values: [String: Any] = consent.claims.mapValues {
            switch $0 {
            case let .text(value): value
            case let .boolean(value): value
            }
        }
        let claims: [String: Any] = [
            "aud": consent.relyingParty, "jti": consent.id, "claims": values,
        ]
        var response: Data
        if let signRaw {
            response = try WalletFixtureJWS.sign(type: "synthetic-disclosure+jwt", claims: claims, signRaw: signRaw)
        } else {
            let key = try WalletECDSA.generate()
            response = try WalletFixtureJWS.sign(type: "synthetic-disclosure+jwt", claims: claims, key: key)
        }
        defer { response.eraseWalletBytes() }
        let request = try ValidatedOpenID4VPRequest(
            issuedAt: Int64(consent.expires.timeIntervalSince1970) - 120, expiresAt: Int64(consent.expires.timeIntervalSince1970),
            clientID: consent.relyingParty, nonce: demoChallenge(), state: consent.id,
            responseURI: "https://" + consent.relyingParty + "/oid4vp/response/" + consent.id,
            responseKeyID: recipient.rfc7638Thumbprint, responsePublicKey: recipient, requestedClaims: selected
        )
        return try OpenID4VPResponseEncryptor.encrypt(request: request,
            pidPresentation: String(decoding: response, as: UTF8.self), random: &random)
    }

    static func consume(_ consent: WalletConsent, selected: Set<String>) throws {
        let recipient = try WalletECDSA.generate().publicKey
        var wire = try encrypt(consent, selected: selected, recipient: recipient)
        wire.eraseWalletBytes()
    }

    static func consume(_ consent: WalletConsent, selected: Set<String>, holderKeyID: String,
                        holderThumbprint: String?, hardware: any PhysicalSecureEnclaveBridge) throws {
        let handle = try hardware.openKey(id: holderKeyID, purpose: .holder)
        let boundKey = try WalletECDSA.publicKey(fromSPKI: hardware.publicKey(for: handle))
        guard try boundKey.rfc7638Thumbprint == holderThumbprint else { throw WalletIssue.invalidSignature }
        let recipient = try WalletECDSA.generate().publicKey
        var wire = try encrypt(consent, selected: selected, recipient: recipient) {
            try ECDSASignatureCodec.derToRawLowS(hardware.signFresh($0, with: handle))
        }
        wire.eraseWalletBytes()
    }
}
