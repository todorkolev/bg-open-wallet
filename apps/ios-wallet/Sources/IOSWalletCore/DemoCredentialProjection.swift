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

    static func mdl(document: WalletDocument, credential: Data, issuerSPKI: Data) throws -> Self {
        guard let receipt = document.receipt,
              receipt == (try WalletEncoding.sha256Hex(Data(("mdl:" + WalletEncoding.sha256Hex(credential)).utf8)))
        else { throw WalletIssue.invalidSignature }
        let issuerKey = try WalletECDSA.publicKey(fromSPKI: issuerSPKI)
        var outer = CoseReader(credential)
        let count: UInt64
        let payloadBytes: Data
        do {
            count = try outer.readHead(major: 4)
            payloadBytes = try outer.readBytes()
        } catch {
            throw WalletIssue.invalidSignature
        }
        guard count == 2, outer.offset < outer.bytes.count else { throw WalletIssue.invalidSignature }
        let signatureBytes = Data(outer.bytes[outer.offset...])
        guard CoseSign1.verifyDetached(signatureBytes, payload: payloadBytes, publicKey: issuerKey)
        else { throw WalletIssue.invalidSignature }

        var reader = CoseReader(payloadBytes)
        let pairCount: UInt64
        do { pairCount = try reader.readHead(major: 5) }
        catch { throw WalletIssue.invalidSignature }
        var textFields: [String: String] = [:]
        var expiry: Int64?
        for _ in 0..<pairCount {
            let keyData: Data
            do { keyData = try reader.readString(major: 3) }
            catch { throw WalletIssue.invalidSignature }
            guard let key = String(data: keyData, encoding: .utf8), reader.offset < reader.bytes.count
            else { throw WalletIssue.invalidSignature }
            let major = reader.bytes[reader.offset] >> 5
            if major == 3 {
                let valueData: Data
                do { valueData = try reader.readString(major: 3) }
                catch { throw WalletIssue.invalidSignature }
                guard let value = String(data: valueData, encoding: .utf8), textFields[key] == nil
                else { throw WalletIssue.invalidSignature }
                textFields[key] = value
            } else if major == 0, key == "exp", expiry == nil {
                let raw: UInt64
                do { raw = try reader.readHead(major: 0) }
                catch { throw WalletIssue.invalidSignature }
                guard raw <= UInt64(Int64.max) else { throw WalletIssue.invalidSignature }
                expiry = Int64(raw)
            } else {
                throw WalletIssue.invalidSignature
            }
        }
        guard reader.offset == reader.bytes.count,
              textFields["docType"] == DemoMDLIssuer.docType,
              let exp = expiry,
              let holder = textFields["holder"], !holder.isEmpty
        else { throw WalletIssue.invalidSignature }

        let requiredClaims = [
            "family_name", "given_name", "document_number", "driving_privileges",
            "issuing_country", "issue_date", "expiry_date",
        ]
        var claims: [String: DisclosureValue] = [:]
        for name in requiredClaims {
            guard let value = textFields[name], !value.isEmpty else { throw WalletIssue.invalidSignature }
            claims[name] = .text(value)
        }
        return Self(claims: claims, expires: Date(timeIntervalSince1970: Double(exp)), holderThumbprint: holder)
    }

    static func ehic(document: WalletDocument, credential: Data, issuerSPKI: Data) throws -> Self {
        guard let receipt = document.receipt,
              receipt == (try WalletEncoding.sha256Hex(Data(("ehic:" + WalletEncoding.sha256Hex(credential)).utf8)))
        else { throw WalletIssue.invalidSignature }
        let issuerKey = try WalletECDSA.publicKey(fromSPKI: issuerSPKI)
        let parts = String(decoding: credential, as: UTF8.self).split(separator: "~", omittingEmptySubsequences: false)
        let requiredClaims: Set<String> = [
            "family_name", "given_name", "personal_administrative_number",
            "document_number", "authentic_source", "issuing_country", "ending_date",
        ]
        guard parts.count == requiredClaims.count + 2, parts.last == "" else { throw WalletIssue.invalidSignature }
        let payload = try WalletFixtureJWS.verify(Data(parts[0].utf8), type: "dc+sd-jwt", key: issuerKey)
        guard payload["iss"] as? String == DemoEHICIssuer.issuerURI,
              payload["vct"] as? String == DemoEHICIssuer.vct,
              payload["_sd_alg"] as? String == "sha-256",
              let digests = payload["_sd"] as? [String], Set(digests).count == requiredClaims.count,
              let cnf = payload["cnf"] as? [String: Any],
              let jwk = cnf["jwk"] as? [String: String],
              jwk["kty"] == "EC", jwk["crv"] == "P-256",
              let xStr = jwk["x"], let yStr = jwk["y"]
        else { throw WalletIssue.invalidSignature }
        let holderKey: WalletECPublicKey
        do {
            let x = try WalletEncoding.decodeBase64URL(xStr, field: "EHIC cnf.jwk.x")
            let y = try WalletEncoding.decodeBase64URL(yStr, field: "EHIC cnf.jwk.y")
            holderKey = try WalletECDSA.publicKey(x: x, y: y)
        } catch {
            throw WalletIssue.invalidSignature
        }
        var remaining = Set(digests)
        var claims: [String: DisclosureValue] = [:]
        for encoded in parts[1...requiredClaims.count] {
            let digest = try WalletEncoding.base64URL(WalletCrypto.sha256(Data(encoded.utf8)))
            guard remaining.remove(digest) != nil else { throw WalletIssue.invalidSignature }
            let bytes = try WalletEncoding.decodeBase64URL(String(encoded), field: "EHIC disclosure")
            guard let row = try JSONSerialization.jsonObject(with: bytes) as? [String],
                  row.count == 3, !row[0].isEmpty, requiredClaims.contains(row[1]), !row[2].isEmpty, claims[row[1]] == nil
            else { throw WalletIssue.invalidSignature }
            claims[row[1]] = .text(row[2])
        }
        guard remaining.isEmpty, claims.count == requiredClaims.count else { throw WalletIssue.invalidSignature }
        let expiry = try CanonicalJSON.integer(payload, "exp")
        return Self(claims: claims, expires: Date(timeIntervalSince1970: Double(expiry)),
                    holderThumbprint: try holderKey.rfc7638Thumbprint)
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
