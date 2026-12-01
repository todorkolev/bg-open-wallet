import Foundation

struct VerifiedMDLMSO {
    let validFrom: Date
    let validUntil: Date
    let deviceKey: WalletECPublicKey
    let valueDigests: [Int64: Data]
}

struct VerifiedIssuerSignedItem {
    let digestID: Int64
    let identifier: String
    let value: String
    let rawTaggedBytes: Data
}

struct DemoCredentialProjection {
    let claims: [String: DisclosureValue]
    let expires: Date
    var holderThumbprint: String? = nil

    static func pid(document: WalletDocument, formats: [String: Data], issuerSPKI: Data?) throws -> Self {
        guard let issuerSPKI,
              let mdocConfiguration = PIDContract.configurationByFormat[.mdoc],
              let sdJWTConfiguration = PIDContract.configurationByFormat[.sdJWTVC],
              let mdoc = formats[mdocConfiguration], let sdJWT = formats[sdJWTConfiguration],
              let receipt = document.receipt else { throw WalletIssue.invalidSignature }
        let binding = try WalletEncoding.sha256Hex(Data(
            (WalletEncoding.sha256Hex(mdoc) + WalletEncoding.sha256Hex(sdJWT)).utf8
        ))
        guard receipt == (try WalletEncoding.sha256Hex(Data(("pid:" + binding).utf8)))
        else { throw WalletIssue.invalidSignature }

        let issuerKey = try WalletECDSA.publicKey(fromSPKI: issuerSPKI)
        let mdocClaims = try verifyPIDMdoc(mdoc, issuerKey: issuerKey)
        let sdProjection = try pid(sdJWT, issuerSPKI: issuerSPKI)
        guard mdocClaims == sdProjection.claims else { throw WalletIssue.invalidSignature }
        return sdProjection
    }

    private static func verifyPIDMdoc(_ mdoc: Data, issuerKey: WalletECPublicKey) throws -> [String: DisclosureValue] {
        var outer = CoseReader(mdoc)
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
        var fields: [String: String] = [:]
        for _ in 0..<pairCount {
            let key: String
            let value: String
            do {
                key = try reader.readText()
                value = try reader.readText()
            } catch {
                throw WalletIssue.invalidSignature
            }
            guard fields[key] == nil else { throw WalletIssue.invalidSignature }
            fields[key] = value
        }
        let expectedKeys = DemoPIDIssuer.allClaims.union(["docType", "holder"])
        guard reader.offset == reader.bytes.count,
              Set(fields.keys) == expectedKeys,
              fields["docType"] == DemoPIDIssuer.docType,
              let holder = fields["holder"], !holder.isEmpty
        else { throw WalletIssue.invalidSignature }
        var claims: [String: DisclosureValue] = [:]
        for name in DemoPIDIssuer.allClaims {
            guard let value = fields[name],
                  (try? WalletEncoding.requireClaimText(value, bytes: 1...256, field: name)) != nil
            else { throw WalletIssue.invalidSignature }
            claims[name] = .text(value)
        }
        return claims
    }

    static func pid(_ credential: Data, issuerSPKI: Data?) throws -> Self {
        guard let issuerSPKI else { throw WalletIssue.invalidSignature }
        let parts = String(decoding: credential, as: UTF8.self).split(separator: "~", omittingEmptySubsequences: false)
        let requiredClaims = DemoPIDIssuer.allClaims
        guard parts.count == requiredClaims.count + 2, parts.last == "" else { throw WalletIssue.invalidSignature }
        let jwt = Data(parts[0].utf8)
        let payload = try WalletFixtureJWS.verify(jwt, type: "dc+sd-jwt", key: WalletECDSA.publicKey(fromSPKI: issuerSPKI))
        guard payload["iss"] as? String == DemoPIDIssuer.issuerURI,
              payload["vct"] as? String == DemoPIDIssuer.vct, payload["_sd_alg"] as? String == "sha-256",
              let digests = payload["_sd"] as? [String], Set(digests).count == requiredClaims.count
        else { throw WalletIssue.invalidSignature }
        var remaining = Set(digests)
        var claims: [String: DisclosureValue] = [:]
        for encoded in parts[1...requiredClaims.count] {
            let digest = try WalletEncoding.base64URL(WalletCrypto.sha256(Data(encoded.utf8)))
            guard remaining.remove(digest) != nil else { throw WalletIssue.invalidSignature }
            let bytes = try WalletEncoding.decodeBase64URL(String(encoded), field: "PID disclosure")
            guard let row = try JSONSerialization.jsonObject(with: bytes) as? [String],
                  row.count == 3, !row[0].isEmpty, requiredClaims.contains(row[1]), claims[row[1]] == nil,
                  (try? WalletEncoding.requireClaimText(row[2], bytes: 1...256, field: row[1])) != nil
            else { throw WalletIssue.invalidSignature }
            claims[row[1]] = .text(row[2])
        }
        guard remaining.isEmpty, claims.count == requiredClaims.count else { throw WalletIssue.invalidSignature }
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

    static func mdl(document: WalletDocument, credential: Data, issuerSPKI: Data,
                    holderPrivateKey: Data? = nil) throws -> Self {
        guard let receipt = document.receipt,
              receipt == (try WalletEncoding.sha256Hex(Data(("mdl:" + WalletEncoding.sha256Hex(credential)).utf8)))
        else { throw WalletIssue.invalidSignature }
        let issuerKey = try WalletECDSA.publicKey(fromSPKI: issuerSPKI)
        let parsed = try parseMDLIssuerSigned(credential, issuerKey: issuerKey, expectedClaims: DemoMDLIssuer.allClaims)
        if let holderPrivateKey {
            let holder = try WalletECDSA.fixtureKey(from: holderPrivateKey)
            guard holder.publicKey == parsed.mso.deviceKey else { throw WalletIssue.invalidSignature }
        }
        let claims = parsed.items.reduce(into: [String: DisclosureValue]()) { acc, item in
            acc[item.identifier] = .text(item.value)
        }
        return Self(claims: claims, expires: parsed.mso.validUntil,
                    holderThumbprint: try parsed.mso.deviceKey.rfc7638Thumbprint)
    }

    static func parseMDLIssuerSigned(_ credential: Data, issuerKey: WalletECPublicKey,
                                     expectedClaims: Set<String>,
                                     requireCompleteDigests: Bool = true) throws
        -> (mso: VerifiedMDLMSO, items: [VerifiedIssuerSignedItem], issuerAuth: Data) {
        var reader = CoseReader(credential)
        let topCount: UInt64
        do { topCount = try reader.readHead(major: 5) }
        catch { throw WalletIssue.invalidSignature }
        var nameSpacesRaw: Data?
        var issuerAuthRaw: Data?
        for _ in 0..<topCount {
            let key: String
            do { key = try reader.readText() }
            catch { throw WalletIssue.invalidSignature }
            switch key {
            case "nameSpaces":
                guard nameSpacesRaw == nil else { throw WalletIssue.invalidSignature }
                do { nameSpacesRaw = try reader.readRawItem() } catch { throw WalletIssue.invalidSignature }
            case "issuerAuth":
                guard issuerAuthRaw == nil else { throw WalletIssue.invalidSignature }
                do { issuerAuthRaw = try reader.readRawItem() } catch { throw WalletIssue.invalidSignature }
            default:
                throw WalletIssue.invalidSignature
            }
        }
        guard reader.offset == reader.bytes.count,
              let nameSpacesBytes = nameSpacesRaw,
              let issuerAuthBytes = issuerAuthRaw
        else { throw WalletIssue.invalidSignature }

        let mso = try verifyMDLIssuerAuth(issuerAuthBytes, issuerKey: issuerKey)

        var nsReader = CoseReader(nameSpacesBytes)
        let nsCount: UInt64
        do { nsCount = try nsReader.readHead(major: 5) }
        catch { throw WalletIssue.invalidSignature }
        guard nsCount == 1 else { throw WalletIssue.invalidSignature }
        let nsName: String
        let itemCount: UInt64
        do {
            nsName = try nsReader.readText()
            itemCount = try nsReader.readHead(major: 4)
        } catch { throw WalletIssue.invalidSignature }
        guard nsName == DemoMDLIssuer.namespace else { throw WalletIssue.invalidSignature }

        var items: [VerifiedIssuerSignedItem] = []
        var seenIdentifiers: Set<String> = []
        var seenDigestIDs: Set<Int64> = []
        for _ in 0..<itemCount {
            let rawTagged: Data
            do { rawTagged = try nsReader.readRawItem() }
            catch { throw WalletIssue.invalidSignature }
            let item = try parseIssuerSignedItem(rawTagged)
            guard seenIdentifiers.insert(item.identifier).inserted,
                  seenDigestIDs.insert(item.digestID).inserted,
                  let expectedDigest = mso.valueDigests[item.digestID],
                  (try WalletCrypto.sha256(rawTagged)) == expectedDigest
            else { throw WalletIssue.invalidSignature }
            items.append(item)
        }
        guard nsReader.offset == nsReader.bytes.count else { throw WalletIssue.invalidSignature }
        if requireCompleteDigests {
            guard items.count == mso.valueDigests.count else { throw WalletIssue.invalidSignature }
        }
        guard seenIdentifiers == expectedClaims else { throw WalletIssue.invalidSignature }
        return (mso, items, issuerAuthBytes)
    }

    static func verifyMDLIssuerAuth(_ issuerAuth: Data, issuerKey: WalletECPublicKey) throws -> VerifiedMDLMSO {
        guard let taggedMSO = CoseSign1.verifyEmbedded(issuerAuth, publicKey: issuerKey) else {
            throw WalletIssue.invalidSignature
        }
        var tagReader = CoseReader(taggedMSO)
        let tag: UInt64
        let msoBytes: Data
        do {
            tag = try tagReader.readTag()
            msoBytes = try tagReader.readBytes()
        } catch { throw WalletIssue.invalidSignature }
        guard tag == 24, tagReader.offset == tagReader.bytes.count else { throw WalletIssue.invalidSignature }

        var reader = CoseReader(msoBytes)
        let count: UInt64
        do { count = try reader.readHead(major: 5) }
        catch { throw WalletIssue.invalidSignature }
        var version: String?
        var digestAlgorithm: String?
        var docType: String?
        var valueDigests: [Int64: Data]?
        var deviceKey: WalletECPublicKey?
        var validity: (signed: Int64, validFrom: Int64, validUntil: Int64)?

        for _ in 0..<count {
            let key: String
            do { key = try reader.readText() }
            catch { throw WalletIssue.invalidSignature }
            switch key {
            case "version":
                guard version == nil, let v = try? reader.readText() else { throw WalletIssue.invalidSignature }
                version = v
            case "digestAlgorithm":
                guard digestAlgorithm == nil, let v = try? reader.readText() else { throw WalletIssue.invalidSignature }
                digestAlgorithm = v
            case "docType":
                guard docType == nil, let v = try? reader.readText() else { throw WalletIssue.invalidSignature }
                docType = v
            case "valueDigests":
                guard valueDigests == nil else { throw WalletIssue.invalidSignature }
                valueDigests = try parseValueDigests(&reader)
            case "deviceKeyInfo":
                guard deviceKey == nil else { throw WalletIssue.invalidSignature }
                deviceKey = try parseDeviceKeyInfo(&reader)
            case "validityInfo":
                guard validity == nil else { throw WalletIssue.invalidSignature }
                validity = try parseValidityInfo(&reader)
            default:
                throw WalletIssue.invalidSignature
            }
        }
        guard reader.offset == reader.bytes.count,
              version == "1.0",
              digestAlgorithm == "SHA-256",
              docType == DemoMDLIssuer.docType,
              let digests = valueDigests, !digests.isEmpty,
              let key = deviceKey,
              let v = validity,
              v.validFrom < v.validUntil,
              v.signed <= v.validUntil
        else { throw WalletIssue.invalidSignature }
        return VerifiedMDLMSO(
            validFrom: Date(timeIntervalSince1970: Double(v.validFrom)),
            validUntil: Date(timeIntervalSince1970: Double(v.validUntil)),
            deviceKey: key,
            valueDigests: digests
        )
    }

    private static func parseValueDigests(_ reader: inout CoseReader) throws -> [Int64: Data] {
        let nsCount: UInt64
        do { nsCount = try reader.readHead(major: 5) } catch { throw WalletIssue.invalidSignature }
        guard nsCount == 1 else { throw WalletIssue.invalidSignature }
        let ns: String
        let digestCount: UInt64
        do {
            ns = try reader.readText()
            digestCount = try reader.readHead(major: 5)
        } catch { throw WalletIssue.invalidSignature }
        guard ns == DemoMDLIssuer.namespace else { throw WalletIssue.invalidSignature }
        var digests: [Int64: Data] = [:]
        for _ in 0..<digestCount {
            let id: Int64
            let hash: Data
            do {
                id = try reader.readInteger()
                hash = try reader.readBytes()
            } catch { throw WalletIssue.invalidSignature }
            guard id >= 0, hash.count == 32, digests[id] == nil else { throw WalletIssue.invalidSignature }
            digests[id] = hash
        }
        return digests
    }

    private static func parseDeviceKeyInfo(_ reader: inout CoseReader) throws -> WalletECPublicKey {
        let infoCount: UInt64
        do { infoCount = try reader.readHead(major: 5) } catch { throw WalletIssue.invalidSignature }
        guard infoCount == 1 else { throw WalletIssue.invalidSignature }
        let field: String
        let coseKeyCount: UInt64
        do {
            field = try reader.readText()
            coseKeyCount = try reader.readHead(major: 5)
        } catch { throw WalletIssue.invalidSignature }
        guard field == "deviceKey", coseKeyCount == 4 else { throw WalletIssue.invalidSignature }
        var kty: Int64?
        var crv: Int64?
        var x: Data?
        var y: Data?
        for _ in 0..<coseKeyCount {
            let label: Int64
            do { label = try reader.readInteger() } catch { throw WalletIssue.invalidSignature }
            switch label {
            case 1:
                guard kty == nil, let v = try? reader.readInteger() else { throw WalletIssue.invalidSignature }
                kty = v
            case -1:
                guard crv == nil, let v = try? reader.readInteger() else { throw WalletIssue.invalidSignature }
                crv = v
            case -2:
                guard x == nil, let v = try? reader.readBytes() else { throw WalletIssue.invalidSignature }
                x = v
            case -3:
                guard y == nil, let v = try? reader.readBytes() else { throw WalletIssue.invalidSignature }
                y = v
            default:
                throw WalletIssue.invalidSignature
            }
        }
        guard kty == 2, crv == 1, let x, let y else { throw WalletIssue.invalidSignature }
        do { return try WalletECDSA.publicKey(x: x, y: y) }
        catch { throw WalletIssue.invalidSignature }
    }

    private static func parseValidityInfo(_ reader: inout CoseReader) throws -> (signed: Int64, validFrom: Int64, validUntil: Int64) {
        let count: UInt64
        do { count = try reader.readHead(major: 5) } catch { throw WalletIssue.invalidSignature }
        guard count == 3 else { throw WalletIssue.invalidSignature }
        var signed: Int64?
        var validFrom: Int64?
        var validUntil: Int64?
        for _ in 0..<count {
            let key: String
            let value: Int64
            do {
                key = try reader.readText()
                value = try reader.readInteger()
            } catch { throw WalletIssue.invalidSignature }
            switch key {
            case "signed":
                guard signed == nil else { throw WalletIssue.invalidSignature }
                signed = value
            case "validFrom":
                guard validFrom == nil else { throw WalletIssue.invalidSignature }
                validFrom = value
            case "validUntil":
                guard validUntil == nil else { throw WalletIssue.invalidSignature }
                validUntil = value
            default:
                throw WalletIssue.invalidSignature
            }
        }
        guard let signed, let validFrom, let validUntil else { throw WalletIssue.invalidSignature }
        return (signed, validFrom, validUntil)
    }

    private static func parseIssuerSignedItem(_ rawTagged: Data) throws -> VerifiedIssuerSignedItem {
        var tagReader = CoseReader(rawTagged)
        let tag: UInt64
        let itemBytes: Data
        do {
            tag = try tagReader.readTag()
            itemBytes = try tagReader.readBytes()
        } catch { throw WalletIssue.invalidSignature }
        guard tag == 24, tagReader.offset == tagReader.bytes.count else { throw WalletIssue.invalidSignature }

        var reader = CoseReader(itemBytes)
        let pairCount: UInt64
        do { pairCount = try reader.readHead(major: 5) } catch { throw WalletIssue.invalidSignature }
        guard pairCount == 4 else { throw WalletIssue.invalidSignature }
        var digestID: Int64?
        var random: Data?
        var identifier: String?
        var value: String?
        for _ in 0..<pairCount {
            let key: String
            do { key = try reader.readText() } catch { throw WalletIssue.invalidSignature }
            switch key {
            case "digestID":
                guard digestID == nil, let v = try? reader.readInteger(), v >= 0 else { throw WalletIssue.invalidSignature }
                digestID = v
            case "random":
                guard random == nil, let v = try? reader.readBytes() else { throw WalletIssue.invalidSignature }
                random = v
            case "elementIdentifier":
                guard identifier == nil, let v = try? reader.readText(),
                      (try? WalletEncoding.requireVisibleASCII(v, bytes: 1...128, field: "elementIdentifier")) != nil
                else { throw WalletIssue.invalidSignature }
                identifier = v
            case "elementValue":
                guard value == nil, let v = try? reader.readText(),
                      (try? WalletEncoding.requireClaimText(v, bytes: 1...256, field: "elementValue")) != nil
                else { throw WalletIssue.invalidSignature }
                value = v
            default:
                throw WalletIssue.invalidSignature
            }
        }
        guard reader.offset == reader.bytes.count,
              let digestID, let random, random.count == 16, let identifier, let value
        else { throw WalletIssue.invalidSignature }
        return VerifiedIssuerSignedItem(digestID: digestID, identifier: identifier, value: value, rawTaggedBytes: rawTagged)
    }

    static func ehic(document: WalletDocument, credential: Data, issuerSPKI: Data,
                     holderPrivateKey: Data? = nil) throws -> Self {
        guard let receipt = document.receipt,
              receipt == (try WalletEncoding.sha256Hex(Data(("ehic:" + WalletEncoding.sha256Hex(credential)).utf8)))
        else { throw WalletIssue.invalidSignature }
        let issuerKey = try WalletECDSA.publicKey(fromSPKI: issuerSPKI)
        let parts = String(decoding: credential, as: UTF8.self).split(separator: "~", omittingEmptySubsequences: false)
        let requiredClaims = DemoEHICIssuer.allClaims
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
        let issuedAt = try CanonicalJSON.integer(payload, "iat")
        let expiry = try CanonicalJSON.integer(payload, "exp")
        guard issuedAt < expiry else { throw WalletIssue.invalidSignature }
        let holderKey: WalletECPublicKey
        do {
            let x = try WalletEncoding.decodeBase64URL(xStr, field: "EHIC cnf.jwk.x")
            let y = try WalletEncoding.decodeBase64URL(yStr, field: "EHIC cnf.jwk.y")
            holderKey = try WalletECDSA.publicKey(x: x, y: y)
        } catch {
            throw WalletIssue.invalidSignature
        }
        if let holderPrivateKey {
            let holder = try WalletECDSA.fixtureKey(from: holderPrivateKey)
            guard holder.publicKey == holderKey else { throw WalletIssue.invalidSignature }
        }
        var remaining = Set(digests)
        var claims: [String: DisclosureValue] = [:]
        for encoded in parts[1...requiredClaims.count] {
            let digest = try WalletEncoding.base64URL(WalletCrypto.sha256(Data(encoded.utf8)))
            guard remaining.remove(digest) != nil else { throw WalletIssue.invalidSignature }
            let bytes = try WalletEncoding.decodeBase64URL(String(encoded), field: "EHIC disclosure")
            guard let row = try JSONSerialization.jsonObject(with: bytes) as? [String],
                  row.count == 3,
                  (try? WalletEncoding.decodeBase64URL(row[0], field: "EHIC salt").count) == 16,
                  requiredClaims.contains(row[1]),
                  (try? WalletEncoding.requireClaimText(row[2], bytes: 1...256, field: row[1])) != nil,
                  claims[row[1]] == nil
            else { throw WalletIssue.invalidSignature }
            claims[row[1]] = .text(row[2])
        }
        guard remaining.isEmpty, claims.count == requiredClaims.count else { throw WalletIssue.invalidSignature }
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

    // MARK: - JWE Encrypt / Decrypt with apv & kid Binding

    static func encryptSelectiveJWE(vpKey: String, presentationToken: String, state: String,
                                    nonce: String, recipient: WalletECPublicKey, keyID: String) throws -> Data {
        var random = OSRandomOctets()
        let ephemeral = try WalletECDSA.generate()
        let apu = try random.next(count: 16)
        let iv = try random.next(count: 12)
        let apv = Data(nonce.utf8)
        let header = try CanonicalJSON.encode([
            "alg": "ECDH-ES",
            "apu": WalletEncoding.base64URL(apu),
            "apv": WalletEncoding.base64URL(apv),
            "enc": "A256GCM",
            "epk": [
                "crv": "P-256",
                "kty": "EC",
                "x": WalletEncoding.base64URL(ephemeral.publicKey.x),
                "y": WalletEncoding.base64URL(ephemeral.publicKey.y),
            ],
            "kid": keyID,
        ])
        let protected = WalletEncoding.base64URL(header)
        var plaintext = try CanonicalJSON.encode([
            "state": state,
            "vp_token": [vpKey: [presentationToken]],
        ])
        defer { plaintext.eraseWalletBytes() }
        var shared = try WalletECDSA.sharedSecret(privateKey: ephemeral, peerPublicKey: recipient)
        defer { shared.eraseWalletBytes() }
        var cek = try concatKDF(secret: shared, algorithm: "A256GCM", apu: apu, apv: apv, bits: 256)
        defer { cek.eraseWalletBytes() }
        let encrypted = try WalletCrypto.aesGCMEncrypt(key: cek, iv: iv, aad: Data(protected.utf8), plaintext: plaintext)
        return Data(
            "\(protected)..\(WalletEncoding.base64URL(iv)).\(WalletEncoding.base64URL(encrypted.0)).\(WalletEncoding.base64URL(encrypted.1))"
                .utf8
        )
    }

    static func decryptSelectiveJWE(_ compact: Data, recipientKey: WalletECDSAKey,
                                    expectedKeyID: String, expectedNonce: String) throws -> [String: Any] {
        guard let text = String(data: compact, encoding: .ascii) else { throw WalletIssue.invalidSignature }
        let parts = text.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 5, parts[1].isEmpty else { throw WalletIssue.invalidSignature }
        let headerBytes = try WalletEncoding.decodeBase64URL(parts[0], field: "JWE protected header")
        let header = try CanonicalJSON.parseObject(headerBytes, field: "JWE protected header")
        guard header["alg"] as? String == "ECDH-ES",
              header["enc"] as? String == "A256GCM",
              header["kid"] as? String == expectedKeyID,
              let apuStr = header["apu"] as? String,
              let apvStr = header["apv"] as? String,
              let epk = header["epk"] as? [String: String],
              epk["kty"] == "EC", epk["crv"] == "P-256",
              let xStr = epk["x"], let yStr = epk["y"]
        else { throw WalletIssue.invalidSignature }
        let apu = try WalletEncoding.decodeBase64URL(apuStr, field: "JWE apu")
        let apv = try WalletEncoding.decodeBase64URL(apvStr, field: "JWE apv")
        guard apv == Data(expectedNonce.utf8) else { throw WalletIssue.invalidSignature }
        let peer = try WalletECDSA.publicKey(
            x: WalletEncoding.decodeBase64URL(xStr, field: "JWE epk.x"),
            y: WalletEncoding.decodeBase64URL(yStr, field: "JWE epk.y")
        )
        let iv = try WalletEncoding.decodeBase64URL(parts[2], field: "JWE iv")
        let ciphertext = try WalletEncoding.decodeBase64URL(parts[3], field: "JWE ciphertext")
        let tag = try WalletEncoding.decodeBase64URL(parts[4], field: "JWE tag")
        guard iv.count == 12, tag.count == 16 else { throw WalletIssue.invalidSignature }
        var shared = try WalletECDSA.sharedSecret(privateKey: recipientKey, peerPublicKey: peer)
        defer { shared.eraseWalletBytes() }
        var cek = try concatKDF(secret: shared, algorithm: "A256GCM", apu: apu, apv: apv, bits: 256)
        defer { cek.eraseWalletBytes() }
        var plaintext = try WalletCrypto.aesGCMDecrypt(
            key: cek, iv: iv, aad: Data(parts[0].utf8), ciphertext: ciphertext, tag: tag
        )
        defer { plaintext.eraseWalletBytes() }
        return try CanonicalJSON.parseObject(plaintext, field: "JWE plaintext")
    }

    private static func concatKDF(secret: Data, algorithm: String, apu: Data, apv: Data, bits: UInt32) throws -> Data {
        func uint32(_ value: UInt32) -> Data { withUnsafeBytes(of: value.bigEndian) { Data($0) } }
        func lp(_ value: Data) -> Data { uint32(UInt32(value.count)) + value }
        let otherInfo = lp(Data(algorithm.utf8)) + lp(apu) + lp(apv) + uint32(bits)
        return Data(try WalletCrypto.sha256(uint32(1) + secret + otherInfo).prefix(Int(bits / 8)))
    }

    // MARK: - ISO 18013-5 mDL Selective Disclosure

    private static func deviceAuthenticationBytes(clientID: String, nonce: String, docType: String) -> Data {
        let deviceAuth = CborEncoding.array(
            CborEncoding.text("DeviceAuthentication"),
            CborEncoding.array(CborEncoding.text("OpenID4VP"), CborEncoding.text(clientID), CborEncoding.text(nonce)),
            CborEncoding.text(docType),
            CborEncoding.tag(24, CborEncoding.bytes(CborEncoding.map()))
        )
        return CborEncoding.tag(24, CborEncoding.bytes(deviceAuth))
    }

    static func buildMDLSelectivePresentation(issuerSigned: Data, issuerSPKI: Data, selectedClaims: Set<String>,
                                              nonce: String, audience: String,
                                              signDeviceAuth: (Data) throws -> Data) throws -> Data {
        let issuerKey = try WalletECDSA.publicKey(fromSPKI: issuerSPKI)
        let parsed = try DemoCredentialProjection.parseMDLIssuerSigned(
            issuerSigned, issuerKey: issuerKey, expectedClaims: DemoMDLIssuer.allClaims
        )
        let filtered = parsed.items.filter { selectedClaims.contains($0.identifier) }
        guard Set(filtered.map(\.identifier)) == selectedClaims else { throw WalletIssue.outsideRegistration }
        let deviceAuthPayload = deviceAuthenticationBytes(clientID: audience, nonce: nonce, docType: DemoMDLIssuer.docType)
        let deviceSignature = try CoseSign1.signDetached(deviceAuthPayload, signRaw: signDeviceAuth)
        let filteredIssuerSigned = CborEncoding.map([
            (CborEncoding.text("nameSpaces"), CborEncoding.map([
                (CborEncoding.text(DemoMDLIssuer.namespace), CborEncoding.array(filtered.map(\.rawTaggedBytes))),
            ])),
            (CborEncoding.text("issuerAuth"), parsed.issuerAuth),
        ])
        let deviceSigned = CborEncoding.map([
            (CborEncoding.text("nameSpaces"), CborEncoding.tag(24, CborEncoding.bytes(CborEncoding.map()))),
            (CborEncoding.text("deviceAuth"), CborEncoding.map([
                (CborEncoding.text("deviceSignature"), deviceSignature),
            ])),
        ])
        let document = CborEncoding.map([
            (CborEncoding.text("docType"), CborEncoding.text(DemoMDLIssuer.docType)),
            (CborEncoding.text("issuerSigned"), filteredIssuerSigned),
            (CborEncoding.text("deviceSigned"), deviceSigned),
        ])
        return CborEncoding.map([
            (CborEncoding.text("version"), CborEncoding.text("1.0")),
            (CborEncoding.text("documents"), CborEncoding.array(document)),
            (CborEncoding.text("status"), CborEncoding.integer(0)),
        ])
    }

    static func verifyMDLSelectivePresentation(_ deviceResponse: Data, expectedClaims: Set<String>,
                                               nonce: String, audience: String,
                                               issuerSPKI: Data, now: Date) throws -> [String: String] {
        let issuerKey = try WalletECDSA.publicKey(fromSPKI: issuerSPKI)
        var reader = CoseReader(deviceResponse)
        let topCount: UInt64
        do { topCount = try reader.readHead(major: 5) } catch { throw WalletIssue.invalidSignature }
        guard topCount == 3 else { throw WalletIssue.invalidSignature }
        var version: String?
        var status: Int64?
        var documentRaw: Data?
        for _ in 0..<topCount {
            let key: String
            do { key = try reader.readText() } catch { throw WalletIssue.invalidSignature }
            switch key {
            case "version":
                guard version == nil, let v = try? reader.readText() else { throw WalletIssue.invalidSignature }
                version = v
            case "status":
                guard status == nil, let v = try? reader.readInteger() else { throw WalletIssue.invalidSignature }
                status = v
            case "documents":
                guard documentRaw == nil,
                      let docCount = try? reader.readHead(major: 4), docCount == 1,
                      let doc = try? reader.readRawItem()
                else { throw WalletIssue.invalidSignature }
                documentRaw = doc
            default:
                throw WalletIssue.invalidSignature
            }
        }
        guard reader.offset == reader.bytes.count, version == "1.0", status == 0, let docBytes = documentRaw
        else { throw WalletIssue.invalidSignature }

        var docReader = CoseReader(docBytes)
        let docMapCount: UInt64
        do { docMapCount = try docReader.readHead(major: 5) } catch { throw WalletIssue.invalidSignature }
        guard docMapCount == 3 else { throw WalletIssue.invalidSignature }
        var docType: String?
        var issuerSignedRaw: Data?
        var deviceSignedRaw: Data?
        for _ in 0..<docMapCount {
            let key: String
            do { key = try docReader.readText() } catch { throw WalletIssue.invalidSignature }
            switch key {
            case "docType":
                guard docType == nil, let v = try? docReader.readText() else { throw WalletIssue.invalidSignature }
                docType = v
            case "issuerSigned":
                guard issuerSignedRaw == nil, let v = try? docReader.readRawItem() else { throw WalletIssue.invalidSignature }
                issuerSignedRaw = v
            case "deviceSigned":
                guard deviceSignedRaw == nil, let v = try? docReader.readRawItem() else { throw WalletIssue.invalidSignature }
                deviceSignedRaw = v
            default:
                throw WalletIssue.invalidSignature
            }
        }
        guard docReader.offset == docReader.bytes.count,
              docType == DemoMDLIssuer.docType,
              let issuerSignedBytes = issuerSignedRaw,
              let deviceSignedBytes = deviceSignedRaw
        else { throw WalletIssue.invalidSignature }

        let parsed = try DemoCredentialProjection.parseMDLIssuerSigned(
            issuerSignedBytes, issuerKey: issuerKey, expectedClaims: expectedClaims, requireCompleteDigests: false
        )
        guard now >= parsed.mso.validFrom && now < parsed.mso.validUntil else {
            throw WalletIssue.requestExpired
        }

        // Verify deviceSigned -> deviceAuth -> deviceSignature COSE_Sign1 under MSO deviceKey.
        var dsReader = CoseReader(deviceSignedBytes)
        let dsCount: UInt64
        do { dsCount = try dsReader.readHead(major: 5) } catch { throw WalletIssue.invalidSignature }
        guard dsCount == 2 else { throw WalletIssue.invalidSignature }
        var deviceNameSpacesRaw: Data?
        var deviceSignature: Data?
        for _ in 0..<dsCount {
            let key: String
            do { key = try dsReader.readText() } catch { throw WalletIssue.invalidSignature }
            switch key {
            case "nameSpaces":
                guard deviceNameSpacesRaw == nil else { throw WalletIssue.invalidSignature }
                let deviceNS: Data
                do { deviceNS = try dsReader.readRawItem() } catch { throw WalletIssue.invalidSignature }
                deviceNameSpacesRaw = deviceNS
            case "deviceAuth":
                guard deviceSignature == nil else { throw WalletIssue.invalidSignature }
                let authCount: UInt64
                let authKey: String
                do {
                    authCount = try dsReader.readHead(major: 5)
                    authKey = try dsReader.readText()
                } catch { throw WalletIssue.invalidSignature }
                guard authCount == 1, authKey == "deviceSignature" else { throw WalletIssue.invalidSignature }
                do { deviceSignature = try dsReader.readRawItem() } catch { throw WalletIssue.invalidSignature }
            default:
                throw WalletIssue.invalidSignature
            }
        }
        let expectedDeviceNameSpaces = CborEncoding.tag(24, CborEncoding.bytes(CborEncoding.map()))
        guard dsReader.offset == dsReader.bytes.count,
              let deviceNS = deviceNameSpacesRaw,
              deviceNS == expectedDeviceNameSpaces,
              let deviceSigBytes = deviceSignature
        else { throw WalletIssue.invalidSignature }

        let expectedDeviceAuth = deviceAuthenticationBytes(clientID: audience, nonce: nonce, docType: DemoMDLIssuer.docType)
        guard CoseSign1.verifyDetached(deviceSigBytes, payload: expectedDeviceAuth, publicKey: parsed.mso.deviceKey) else {
            throw WalletIssue.invalidSignature
        }
        return Dictionary(uniqueKeysWithValues: parsed.items.map { ($0.identifier, $0.value) })
    }

    static func consumeMDL(_ consent: WalletConsent, selected: Set<String>, credential: Data, issuerSPKI: Data,
                           now: Date, signDeviceAuth: (Data) throws -> Data) throws {
        guard selected == Set(consent.claims.keys) else { throw WalletIssue.outsideRegistration }
        let nonce = try demoChallenge()
        let responseKey = try WalletECDSA.generate()
        let keyID = try responseKey.publicKey.rfc7638Thumbprint
        let deviceResponse = try buildMDLSelectivePresentation(
            issuerSigned: credential, issuerSPKI: issuerSPKI, selectedClaims: selected,
            nonce: nonce, audience: consent.relyingParty, signDeviceAuth: signDeviceAuth
        )
        var wire = try encryptSelectiveJWE(
            vpKey: "mdl", presentationToken: WalletEncoding.base64URL(deviceResponse),
            state: consent.id, nonce: nonce, recipient: responseKey.publicKey, keyID: keyID
        )
        defer { wire.eraseWalletBytes() }
        let decoded = try decryptSelectiveJWE(wire, recipientKey: responseKey, expectedKeyID: keyID, expectedNonce: nonce)
        guard decoded["state"] as? String == consent.id,
              let vpToken = decoded["vp_token"] as? [String: Any],
              let tokens = vpToken["mdl"] as? [String], tokens.count == 1
        else { throw WalletIssue.invalidSignature }
        let rawResponse = try WalletEncoding.decodeBase64URL(tokens[0], field: "mDL device response")
        let disclosed = try verifyMDLSelectivePresentation(
            rawResponse, expectedClaims: selected, nonce: nonce, audience: consent.relyingParty,
            issuerSPKI: issuerSPKI, now: now
        )
        guard Set(disclosed.keys) == selected else { throw WalletIssue.invalidSignature }
    }

    // MARK: - EHIC SD-JWT + kb+jwt Selective Disclosure

    static func buildEHICSelectivePresentation(credential: Data, selectedClaims: Set<String>,
                                               nonce: String, audience: String, now: Date,
                                               signRaw: (Data) throws -> Data) throws -> String {
        let parts = String(decoding: credential, as: UTF8.self).split(separator: "~", omittingEmptySubsequences: false)
        guard parts.count >= 3, parts.last == "" else { throw WalletIssue.invalidSignature }
        let issuerJWT = String(parts[0])
        var chosen: [String] = []
        var foundNames: Set<String> = []
        for encoded in parts[1..<(parts.count - 1)] {
            let bytes = try WalletEncoding.decodeBase64URL(String(encoded), field: "EHIC disclosure")
            guard let row = try JSONSerialization.jsonObject(with: bytes) as? [String], row.count == 3 else {
                throw WalletIssue.invalidSignature
            }
            if selectedClaims.contains(row[1]) {
                guard foundNames.insert(row[1]).inserted else { throw WalletIssue.invalidSignature }
                chosen.append(String(encoded))
            }
        }
        guard foundNames == selectedClaims else { throw WalletIssue.outsideRegistration }
        let prefix = ([issuerJWT] + chosen).joined(separator: "~") + "~"
        let sdHash = try WalletEncoding.base64URL(WalletCrypto.sha256(Data(prefix.utf8)))
        let kbJWT = try WalletFixtureJWS.sign(
            type: "kb+jwt",
            claims: [
                "aud": audience,
                "nonce": nonce,
                "iat": Int(floor(now.timeIntervalSince1970)),
                "sd_hash": sdHash,
            ],
            signRaw: signRaw
        )
        return prefix + String(decoding: kbJWT, as: UTF8.self)
    }

    static func verifyEHICSelectivePresentation(_ presentation: String, expectedClaims: Set<String>,
                                                nonce: String, audience: String,
                                                issuerSPKI: Data, now: Date) throws -> [String: String] {
        let issuerKey = try WalletECDSA.publicKey(fromSPKI: issuerSPKI)
        let segments = presentation.split(separator: "~", omittingEmptySubsequences: false).map(String.init)
        guard segments.count >= 3 else { throw WalletIssue.invalidSignature }
        let issuerJWT = segments[0]
        let kbJWT = segments[segments.count - 1]
        let disclosures = Array(segments[1..<(segments.count - 1)])
        guard !kbJWT.isEmpty, disclosures.count == expectedClaims.count else { throw WalletIssue.invalidSignature }

        let payload = try WalletFixtureJWS.verify(Data(issuerJWT.utf8), type: "dc+sd-jwt", key: issuerKey)
        guard payload["iss"] as? String == DemoEHICIssuer.issuerURI,
              payload["vct"] as? String == DemoEHICIssuer.vct,
              payload["_sd_alg"] as? String == "sha-256",
              let sdDigests = payload["_sd"] as? [String],
              let cnf = payload["cnf"] as? [String: Any],
              let jwk = cnf["jwk"] as? [String: String],
              jwk["kty"] == "EC", jwk["crv"] == "P-256",
              let xStr = jwk["x"], let yStr = jwk["y"]
        else { throw WalletIssue.invalidSignature }

        let nowEpoch = Int(floor(now.timeIntervalSince1970))
        let issuerIat = try CanonicalJSON.integer(payload, "iat")
        let issuerExp = try CanonicalJSON.integer(payload, "exp")
        guard issuerIat <= nowEpoch + 5 else { throw WalletIssue.invalidSignature }
        guard nowEpoch < issuerExp else { throw WalletIssue.requestExpired }

        let holderKey: WalletECPublicKey
        do {
            holderKey = try WalletECDSA.publicKey(
                x: WalletEncoding.decodeBase64URL(xStr, field: "EHIC cnf.jwk.x"),
                y: WalletEncoding.decodeBase64URL(yStr, field: "EHIC cnf.jwk.y")
            )
        } catch { throw WalletIssue.invalidSignature }

        let digestSet = Set(sdDigests)
        var disclosed: [String: String] = [:]
        for encoded in disclosures {
            let digest = try WalletEncoding.base64URL(WalletCrypto.sha256(Data(encoded.utf8)))
            guard digestSet.contains(digest) else { throw WalletIssue.invalidSignature }
            let bytes = try WalletEncoding.decodeBase64URL(encoded, field: "EHIC disclosure")
            guard let row = try JSONSerialization.jsonObject(with: bytes) as? [String],
                  row.count == 3,
                  (try? WalletEncoding.decodeBase64URL(row[0], field: "EHIC salt").count) == 16,
                  (try? WalletEncoding.requireVisibleASCII(row[1], bytes: 1...128, field: "EHIC claim")) != nil,
                  (try? WalletEncoding.requireClaimText(row[2], bytes: 1...256, field: row[1])) != nil,
                  disclosed[row[1]] == nil
            else { throw WalletIssue.invalidSignature }
            disclosed[row[1]] = row[2]
        }
        guard disclosures.count == disclosed.count, Set(disclosed.keys) == expectedClaims else {
            throw WalletIssue.invalidSignature
        }

        let prefix = ([issuerJWT] + disclosures).joined(separator: "~") + "~"
        let expectedSDHash = try WalletEncoding.base64URL(WalletCrypto.sha256(Data(prefix.utf8)))
        let kbPayload = try WalletFixtureJWS.verify(Data(kbJWT.utf8), type: "kb+jwt", key: holderKey)
        let kbIat = try CanonicalJSON.integer(kbPayload, "iat")
        guard kbPayload["aud"] as? String == audience,
              kbPayload["nonce"] as? String == nonce,
              kbPayload["sd_hash"] as? String == expectedSDHash,
              kbIat >= max(issuerIat, nowEpoch - 300),
              kbIat <= nowEpoch + 5
        else { throw WalletIssue.invalidSignature }
        return disclosed
    }

    static func consumeEHIC(_ consent: WalletConsent, selected: Set<String>, credential: Data, issuerSPKI: Data,
                            now: Date, signRaw: (Data) throws -> Data) throws {
        guard selected == Set(consent.claims.keys) else { throw WalletIssue.outsideRegistration }
        let nonce = try demoChallenge()
        let responseKey = try WalletECDSA.generate()
        let keyID = try responseKey.publicKey.rfc7638Thumbprint
        let presentation = try buildEHICSelectivePresentation(
            credential: credential, selectedClaims: selected,
            nonce: nonce, audience: consent.relyingParty, now: now, signRaw: signRaw
        )
        var wire = try encryptSelectiveJWE(
            vpKey: "ehic", presentationToken: presentation,
            state: consent.id, nonce: nonce, recipient: responseKey.publicKey, keyID: keyID
        )
        defer { wire.eraseWalletBytes() }
        let decoded = try decryptSelectiveJWE(wire, recipientKey: responseKey, expectedKeyID: keyID, expectedNonce: nonce)
        guard decoded["state"] as? String == consent.id,
              let vpToken = decoded["vp_token"] as? [String: Any],
              let tokens = vpToken["ehic"] as? [String], tokens.count == 1
        else { throw WalletIssue.invalidSignature }
        let disclosed = try verifyEHICSelectivePresentation(
            tokens[0], expectedClaims: selected, nonce: nonce, audience: consent.relyingParty,
            issuerSPKI: issuerSPKI, now: now
        )
        guard Set(disclosed.keys) == selected else { throw WalletIssue.invalidSignature }
    }
}
