import Foundation

/// Release-provisioned PoA trust. PID roots alone cannot admit proof-of-age mdocs.
public struct LivePoaIssuerTrust: Sendable {
    private let statusSigner: WalletECPublicKey?
    private let signerHistory: PIDSigningHistory?
    private let verifier: @Sendable (Data, WalletECPublicKey, String, Date) throws -> VerifiedIssuerSigned

    init(statusSigner: WalletECPublicKey? = nil, signerHistory: PIDSigningHistory? = nil,
         verifier: @escaping @Sendable (Data, WalletECPublicKey, String, Date) throws -> VerifiedIssuerSigned) {
        self.statusSigner = statusSigner
        self.signerHistory = signerHistory
        self.verifier = verifier
    }

    public init(roots: [Data], history: PIDSigningHistory, crl: Data, trustOrigin: String,
                statusSigner: WalletECPublicKey? = nil, pidRoots: [Data] = []) {
        self.init(statusSigner: statusSigner, signerHistory: history) { encoded, target, run, now in
            let pidSigners = Set(try pidRoots.map { try Certificate($0).spki })
            guard try roots.allSatisfy({ !pidSigners.contains(try Certificate($0).spki) })
            else { throw LiveWalletError.trustRequired }
            let admitted = try MdocIssuerSignedVerifier.verify(encoded, trustedIssuerRoots: roots,
                expectedDeviceKey: target, admittedDocTypes: [MdocIssuerSignedVerifier.ageDocType], now: now)
            try history.requireAuthorized(runID: run, role: .poaMdoc, certificate: admitted.issuerSigningCertificate,
                spki: admitted.issuerSigningKeySPKI, issuedAt: admitted.validFrom)
            try Self.verifyCRL(crl, roots: roots, leaf: admitted.issuerSigningCertificate, now: now, run: run,
                          point: trustOrigin + "/mdoc/" + MdocIssuerSignedVerifier.ageDocType + "/crl/" + run + ".crl")
            return admitted
        }
    }

    func verify(_ encoded: Data, target: WalletECPublicKey, run: String, now: Date) throws -> VerifiedIssuerSigned {
        try verifier(encoded, target, run, now)
    }

    func requireRetirementReceipt(_ receipt: String, run: String, generation: Int64, references: [[String: Any]],
                                  familyKey: WalletECPublicKey, statusOrigin: String, now: Date) throws {
        guard let statusSigner, let signerHistory else { throw LiveWalletError.trustRequired }
        let parts = receipt.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 3 else { throw LiveWalletError.unexpectedResponse }
        let header = try LiveResponseJSON.object(WalletEncoding.decodeBase64URL(parts[0], field: "retirement header"))
        let claims = try LiveResponseJSON.object(WalletEncoding.decodeBase64URL(parts[1], field: "retirement claims"))
        let algorithm = header["alg"] as? String
        let keyID = header["kid"] as? String
        let signerID = "poa-status-signer." + WalletEncoding.base64URL(try WalletCrypto.sha256(statusSigner.spkiDER))
        guard Set(header.keys) == ["alg", "kid", "typ"], algorithm == "ES256", keyID == signerID,
              header["typ"] as? String == "application/vnd.bg-open-wallet.proof-of-age-generation-retirement-authorization+jwt",
              claims["iss"] as? String == statusOrigin, claims["aud"] as? String == "SVC-STATUS",
              claims["profile_id"] as? String == "onboarding-synthetic-v1",
              claims["domain"] as? String == "BGOW_PROOF_OF_AGE_GENERATION_RETIREMENT_AUTHORIZATION_V1",
              claims["run_id"] as? String == run, claims["target_status"] as? String == "INVALID",
              try claims["family_dpop_jkt"] as? String == familyKey.rfc7638Thumbprint,
              try LiveCredentialWire.integer(claims["predecessor_generation_id"]) == generation,
              try LiveCredentialWire.integer(claims["successor_generation_id"]) == generation + 1,
              let receiptRefs = claims["ordered_30_predecessor_status_references"] as? [[String: Any]],
              references.count == 30, try CanonicalJSON.encode(references) == CanonicalJSON.encode(receiptRefs)
        else { throw LiveWalletError.unexpectedResponse }
        let issuedAt = try Date(timeIntervalSince1970: TimeInterval(LiveCredentialWire.integer(claims["iat"])))
        let expires = try Date(timeIntervalSince1970: TimeInterval(LiveCredentialWire.integer(claims["exp"])))
        try signerHistory.requireAuthorized(runID: run, role: .poaStatus, spki: statusSigner.spkiDER, issuedAt: issuedAt)
        let signature = try WalletEncoding.decodeBase64URL(parts[2], field: "retirement signature")
        guard issuedAt <= now, now < expires, WalletECDSA.verifyRaw(signature,
                data: Data(parts.prefix(2).joined(separator: ".").utf8), publicKey: statusSigner)
        else { throw LiveWalletError.unexpectedResponse }
    }

    private struct Certificate {
        let issuer: Data
        let subject: Data
        let serial: Data
        let spki: Data
        let extensions: [Data: Data]

        init(_ encoded: Data) throws {
            var der = DERReader(encoded)
            var outer = DERReader(try der.read(tag: 0x30))
            var tbs = DERReader(try outer.read(tag: 0x30))
            if tbs.nextTag == 0xa0 { _ = try tbs.read(tag: 0xa0) }
            serial = try tbs.read(tag: 0x02)
            _ = try tbs.read(tag: 0x30)
            issuer = try tbs.read(tag: 0x30)
            _ = try tbs.read(tag: 0x30)
            subject = try tbs.read(tag: 0x30)
            spki = DerEncoding.sequence(try tbs.read(tag: 0x30))
            guard tbs.nextTag == 0xa3 else { throw LiveWalletError.trustRequired }
            extensions = try readExtensions(try tbs.read(tag: 0xa3), allowCritical: nil)
            try tbs.requirePoaEnd()
        }
    }

    private static func verifyCRL(_ encoded: Data, roots: [Data], leaf leafDER: Data, now: Date, run: String, point: String) throws {
        let leaf = try Certificate(leafDER)
        let fullName = DerEncoding.value(tag: 0xa0, DerEncoding.value(tag: 0xa0,
            DerEncoding.value(tag: 0x86, Data(point.utf8))))
        guard leaf.extensions[DerEncoding.oid("2.5.29.31")] == DerEncoding.sequence(DerEncoding.sequence(fullName))
        else { throw LiveWalletError.trustRequired }
        var der = DERReader(encoded)
        var outer = DERReader(try der.read(tag: 0x30))
        try der.requirePoaEnd()
        let tbsDER = try outer.read(tag: 0x30)
        let algorithm = DerEncoding.oid("1.2.840.10045.4.3.2")
        guard try outer.read(tag: 0x30) == algorithm else { throw LiveWalletError.trustRequired }
        let bits = try outer.read(tag: 0x03)
        try outer.requirePoaEnd()
        guard bits.first == 0 else { throw LiveWalletError.trustRequired }
        let signature = try ECDSASignatureCodec.derToRawLowS(Data(bits.dropFirst()))
        var tbs = DERReader(tbsDER)
        guard try tbs.read(tag: 0x02) == Data([1]), try tbs.read(tag: 0x30) == algorithm else { throw LiveWalletError.trustRequired }
        let issuer = try tbs.read(tag: 0x30)
        let from = try MdocIssuerSignedVerifier.certificateDate(&tbs)
        let until = try MdocIssuerSignedVerifier.certificateDate(&tbs)
        guard issuer == leaf.issuer, from <= now, now < until, until.timeIntervalSince(from) <= 86_400
        else { throw LiveWalletError.trustRequired }

        if tbs.nextTag == 0x30 {
            var entries = DERReader(try tbs.read(tag: 0x30))
            while !entries.isAtEnd {
                var entry = DERReader(try entries.read(tag: 0x30))
                guard try entry.read(tag: 0x02) != leaf.serial else { throw LiveWalletError.trustRequired }
                _ = try MdocIssuerSignedVerifier.certificateDate(&entry)
                if entry.nextTag == 0x30 { _ = try entry.read(tag: 0x30) }
                try entry.requirePoaEnd()
            }
        }
        let pointOID = DerEncoding.oid("2.5.29.28")
        let namespaceOID = DerEncoding.oid("1.3.6.1.4.1.55555.1.1")
        let extensions = try readExtensions(try tbs.read(tag: 0xa0), allowCritical: [pointOID])
        try tbs.requirePoaEnd()
        let idp = extensions[pointOID]
        let namespace = extensions[namespaceOID]
        guard idp != nil || namespace != nil, idp == nil || idp == DerEncoding.sequence(fullName)
        else { throw LiveWalletError.trustRequired }
        let matched = try roots.filter { rootDER in
            let root = try Certificate(rootDER)
            guard root.subject == issuer, let usage = root.extensions[DerEncoding.oid("2.5.29.15")]
            else { return false }
            var keyUsage = DERReader(usage)
            let flags = try keyUsage.read(tag: 0x03)
            guard flags.count >= 2, flags[1] & 0x02 != 0,
                  (try? MdocIssuerSignedVerifier.documentSignerSPKI([leafDER], roots: [rootDER], now: now)) != nil
            else { return false }
            let version = "poa-mdoc-iaca." + WalletEncoding.base64URL(try WalletCrypto.sha256(root.spki))
            let runBinding = DerEncoding.sequence(["onboarding-synthetic-v1", run, version, point]
                .map { DerEncoding.value(tag: 0x0c, Data($0.utf8)) }.reduce(Data(), +))
            guard namespace == nil || namespace == runBinding else { return false }
            return try WalletECDSA.verifyRaw(signature, data: DerEncoding.sequence(tbsDER),
                                             publicKey: WalletECDSA.publicKey(fromSPKI: root.spki))
        }
        guard matched.count == 1 else { throw LiveWalletError.trustRequired }
    }

    private static func readExtensions(_ encoded: Data, allowCritical: Set<Data>?) throws -> [Data: Data] {
        var der = DERReader(encoded)
        var sequence = DERReader(try der.read(tag: 0x30))
        try der.requirePoaEnd()
        var values: [Data: Data] = [:]
        while !sequence.isAtEnd {
            var item = DERReader(try sequence.read(tag: 0x30))
            let oid = DerEncoding.value(tag: 0x06, try item.read(tag: 0x06))
            if item.nextTag == 0x01 {
                guard try item.read(tag: 0x01) == Data([0xff]), allowCritical?.contains(oid) != false
                else { throw LiveWalletError.trustRequired }
            }
            guard values.updateValue(try item.read(tag: 0x04), forKey: oid) == nil else { throw LiveWalletError.trustRequired }
            try item.requirePoaEnd()
        }
        return values
    }
}

private extension DERReader {
    func requirePoaEnd() throws {
        guard isAtEnd else { throw LiveWalletError.trustRequired }
    }
}
