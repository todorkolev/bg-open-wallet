import Foundation

enum DemoActivation {
    static func commit(attempt: String, issued: Date, key: String, recovery: String, now: Date) throws -> WalletUnitSummary {
        let unit = try walletReference()
        let binding = try WalletEncoding.sha256Hex(Data((attempt + key + recovery).utf8))
        let formatter = ISO8601DateFormatter()
        let fields = [
            "account_handle": try walletReference(), "unit_handle": unit, "activation_request_id": attempt,
            "activation_binding_digest": binding, "activation_attempt": "1",
            "challenge_issued_at": formatter.string(from: issued), "challenge_expires_at": formatter.string(from: issued.addingTimeInterval(120)),
            "webauthn_credential_id": recovery, "webauthn_rp_id": "selfcare.bg-open-wallet.test",
            "webauthn_origin": "https://selfcare.bg-open-wallet.test", "webauthn_user_verification": "VERIFIED",
            "webauthn_confirmation_digest": try WalletEncoding.sha256Hex(Data(recovery.utf8)),
            "independent_recovery_enrollment": "CONFIRMED",
            "recovery_enrollment_receipt_digest": try WalletEncoding.sha256Hex(Data(("recovery:" + recovery).utf8)),
            "keystore_key_digest": key, "selected_keystore_evidence_digest": binding, "selected_keystore_result": "PASS",
            "user_control_challenge": try demoChallenge(), "user_control_proof_digest": binding, "user_control_result": "PASS",
            "future_attestation_capability": "AUTHORIZED", "idempotency_disposition": "FIRST_COMMIT",
            "project_activation_phase": "COMMITTED", "arf_resulting_state": "OPERATIONAL",
            "activation_receipt_digest": try WalletEncoding.sha256Hex(Data((unit + binding).utf8)),
            "credential_flow_wia_count": "0", "credential_flow_ka_count": "0", "cancelled": "false", "abandoned": "false",
        ]
        _ = try WalletUnitActivationClient().activate(ActivationWireRequest(fields: fields),
                                                       trustedNowEpochSecond: Int64(now.timeIntervalSince1970))
        return WalletUnitSummary(id: unit, keyDigest: key)
    }
}

func demoChallenge() throws -> String {
    var random = OSRandomOctets()
    return WalletEncoding.base64URL(try random.next(count: 32))
}

final class DemoPIDTransaction {
    let client: PIDIssuanceClient
    private let transaction: PIDAuthorizationTokenTransaction
    private let targets: [String]
    let holderKeyIDs: [String]
    private var holderHandles: [Int: OpaqueKeyHandle] = [:]
    private let issuer: WalletECDSAKey
    private var formats: [String: Data] = [:]
    private var exchanges: [PIDCredentialExchange] = []
    private var simulateNonce: Bool
    private var sdJWTExpiry: Int64?

    init(now: Date, simulateNonce: Bool, usesHardware: Bool = false) throws {
        let time = Int64(now.timeIntervalSince1970)
        let transaction = try PIDAuthorizationTokenTransaction(
            authorizationRequestID: walletReference(), issuanceTransactionID: walletReference(), runID: walletReference(),
            authorizationBindingDigest: WalletEncoding.sha256Hex(Data(walletReference().utf8)),
            wiaDigest: WalletEncoding.sha256Hex(Data(walletReference().utf8)),
            accessTokenDigest: WalletEncoding.sha256Hex(Data(walletReference().utf8)),
            ordinaryDPoPJKT: demoChallenge(), proofOfAgeFamilyDPoPJKT: demoChallenge(),
            parCount: 1, tokenCount: 1, issuedAt: time, expiresAt: time + 120
        )
        self.transaction = transaction
        holderKeyIDs = usesHardware ? PIDContract.exactFormatOrder.indices.map {
            "\(transaction.issuanceTransactionID).\($0)"
        } : []
        targets = usesHardware ? [] : try [demoChallenge(), demoChallenge()]
        issuer = try WalletECDSA.generate()
        client = try PIDIssuanceClient(transaction: transaction)
        self.simulateNonce = simulateNonce
    }

    func advance(now: Date, hardware: (any PhysicalSecureEnclaveBridge)? = nil, unit: WalletUnitSummary? = nil)
        throws -> (document: WalletDocument, formats: [String: Data], issuerSPKI: Data)? {
        let time = Int64(now.timeIntervalSince1970)
        guard time < transaction.expiresAt else { throw WalletIssue.expiredAttestation }
        if client.state == .pairPending {
            let first = exchanges[0]
            let second = exchanges[1]
            let binding = try WalletEncoding.sha256Hex(Data((first.credentialDigest + second.credentialDigest).utf8))
            guard let expiry = sdJWTExpiry else { throw WalletIssue.invalidTransition }
            let receipt = try client.activate(receipt: .init(issuanceTransactionID: transaction.issuanceTransactionID,
                runID: transaction.runID, mdocCredentialDigest: first.credentialDigest, sdJWTCredentialDigest: second.credentialDigest,
                mdocTargetKeyJKT: first.targetKeyJKT, sdJWTTargetKeyJKT: second.targetKeyJKT,
                pairBindingDigest: binding, receiptDigest: WalletEncoding.sha256Hex(Data(("pid:" + binding).utf8)),
                activatedAt: time, expiresAt: time + 86_400, gateLiftCount: 1), trustedNow: time)
            return (WalletDocument(id: transaction.issuanceTransactionID, kind: .pid, issuer: "pid.bg-open-wallet.test",
                                   issuedAt: now, expires: Date(timeIntervalSince1970: Double(min(receipt.expiresAt, expiry))),
                                   formats: ["mDoc", "SD-JWT VC"], receipt: receipt.receiptDigest, count: 2), formats, issuer.publicKey.spkiDER)
        }
        let ordinal = exchanges.count
        guard ordinal < 2 else { throw WalletIssue.invalidTransition }
        let format = PIDContract.exactFormatOrder[ordinal]
        let nonce = try demoChallenge()
        let target: String
        if let hardware {
            guard let unit else { throw WalletIssue.reauthentication }
            target = try provePossession(ordinal: ordinal, nonce: nonce, issuedAt: time, hardware: hardware, unit: unit)
        } else {
            target = targets[ordinal]
        }
        let offer = try credential(format: format, expiry: time + 86_400, target: target)
        let configuration = PIDContract.configurationByFormat[format] ?? ""
        let exchange = try PIDCredentialExchange(
            format: format, formatOrdinal: ordinal, configurationID: configuration,
            credentialEndpoint: "https://pid.bg-open-wallet.test/openid4vci/\(transaction.runID)/credential",
            targetKeyJKT: target, cNonce: nonce, kaNonce: nonce, kaTargetKeyJKT: target,
            proofNonce: nonce, proofJWKJKT: target, proofCount: 1, wiaDigest: transaction.wiaDigest,
            accessTokenDigest: transaction.accessTokenDigest, credentialDPoPJKT: transaction.ordinaryDPoPJKT,
            credentialDigest: WalletEncoding.sha256Hex(offer), credentialCount: 1, usableBeforePairActivation: false, observedAt: time
        )
        if simulateNonce {
            simulateNonce = false
            try client.submit(exchange, outcome: .authenticatedInvalidNonceNoSideEffects)
            throw WalletIssue.invalidNonce
        }
        try client.submit(exchange, outcome: .success)
        exchanges.append(exchange)
        formats[configuration] = offer
        if format == .sdJWTVC { sdJWTExpiry = time + 86_400 }
        return nil
    }

    private func provePossession(ordinal: Int, nonce: String, issuedAt: Int64, hardware: any PhysicalSecureEnclaveBridge,
                                 unit: WalletUnitSummary) throws -> String {
        guard holderKeyIDs.indices.contains(ordinal), let unitID = unit.keyReference else { throw WalletIssue.reauthentication }
        let unitHandle = try hardware.openUnitKey(id: unitID, expectedDigest: unit.keyDigest)
        let unitKey = try WalletECDSA.publicKey(fromSPKI: hardware.publicKey(for: unitHandle))
        let holderHandle: OpaqueKeyHandle
        if let existing = holderHandles[ordinal] {
            holderHandle = existing
        } else {
            holderHandle = try hardware.createKey(id: holderKeyIDs[ordinal], purpose: .holder)
            holderHandles[ordinal] = holderHandle
        }
        let holderKey = try WalletECDSA.publicKey(fromSPKI: hardware.publicKey(for: holderHandle))
        let thumbprint = try holderKey.rfc7638Thumbprint
        let audience = "https://pid.bg-open-wallet.test"
        let claims = [
            "aud": audience,
            "nonce": nonce,
            "transaction": transaction.issuanceTransactionID,
            "target": thumbprint,
        ]
        let wiaProof = try WIAProofOfPossession.sign(
            clientID: "https://wallet.bg-open-wallet.test/oauth-client/synthetic-v1", audience: audience,
            issuedAt: issuedAt, expectedKey: unitKey, unitKeyID: unitID, hardware: hardware
        )
        _ = try WalletFixtureJWS.verify(wiaProof, type: WIAProofOfPossession.type, key: unitKey)

        let proofType = "bgow-demo-holder-proof+jwt"
        let holderProof = try WalletFixtureJWS.sign(type: proofType, claims: claims, kid: thumbprint) {
            try ECDSASignatureCodec.derToRawLowS(hardware.signFresh($0, with: holderHandle))
        }
        guard try WalletFixtureJWS.verify(holderProof, type: proofType, key: holderKey, kid: thumbprint) as? [String: String] == claims
        else { throw WalletIssue.invalidSignature }
        return thumbprint
    }

    private func credential(format: PIDFormat, expiry: Int64, target: String) throws -> Data {
        if format == .mdoc {
            let claims = CborEncoding.map([
                (CborEncoding.text("docType"), CborEncoding.text("eu.europa.ec.eudi.pid.1")),
                (CborEncoding.text("given_name"), CborEncoding.text("Elena")),
                (CborEncoding.text("family_name"), CborEncoding.text("Ivanova")),
                (CborEncoding.text("holder"), CborEncoding.text(target)),
            ])
            return try CborEncoding.array(CborEncoding.bytes(claims), CoseSign1.signDetached(claims, key: issuer))
        }
        let disclosures = try [("family_name", "Ivanova"), ("given_name", "Elena")].map { name, value in
            WalletEncoding.base64URL(try CanonicalJSON.encode([demoChallenge(), name, value]))
        }
        let digests = try disclosures.map { WalletEncoding.base64URL(try WalletCrypto.sha256(Data($0.utf8))) }
        var credential = try WalletFixtureJWS.sign(type: "dc+sd-jwt", claims: [
            "iss": "https://pid.bg-open-wallet.test", "vct": "urn:eudi:pid:1", "exp": expiry,
            "_sd": digests, "_sd_alg": "sha-256", "cnf": ["jkt": target],
        ], key: issuer)
        credential.append(contentsOf: ("~" + disclosures.joined(separator: "~") + "~").utf8)
        return credential
    }
}

private func isoUTCDate(_ date: Date) -> String {
    let formatter = DateFormatter()
    formatter.locale = Locale(identifier: "en_US_POSIX")
    formatter.timeZone = TimeZone(secondsFromGMT: 0)
    formatter.dateFormat = "yyyy-MM-dd"
    return formatter.string(from: date)
}

enum DemoMDLIssuer {
    static let docType = "org.iso.18013.5.1.mDL"
    static let issuerHost = "mdl.bg-open-wallet.test"
    static let issuerURI = "https://mdl.bg-open-wallet.test"
    static let disclosureClaims: Set<String> = ["driving_privileges", "document_number", "expiry_date"]

    static func issue(id: String, now: Date, hardware: (any PhysicalSecureEnclaveBridge)?, holderKeyID: String?)
        throws -> (document: WalletDocument, credential: Data, issuerSPKI: Data) {
        let issuer = try WalletECDSA.generate()
        let holderKey: WalletECPublicKey
        if let hardware, let holderKeyID {
            let handle = try hardware.createKey(id: holderKeyID, purpose: .holder)
            holderKey = try WalletECDSA.publicKey(fromSPKI: hardware.publicKey(for: handle))
        } else {
            holderKey = try WalletECDSA.generate().publicKey
        }
        let thumbprint = try holderKey.rfc7638Thumbprint
        let issuedSeconds = floor(now.timeIntervalSince1970)
        let expiryEpoch = Int64(issuedSeconds) + 5 * 365 * 86_400
        let expires = Date(timeIntervalSince1970: Double(expiryEpoch))
        let claimsMap = CborEncoding.map([
            (CborEncoding.text("docType"), CborEncoding.text(docType)),
            (CborEncoding.text("family_name"), CborEncoding.text("Testova")),
            (CborEncoding.text("given_name"), CborEncoding.text("Mila")),
            (CborEncoding.text("document_number"), CborEncoding.text("BG284719034")),
            (CborEncoding.text("driving_privileges"), CborEncoding.text("AM, B")),
            (CborEncoding.text("issuing_country"), CborEncoding.text("BG")),
            (CborEncoding.text("issue_date"), CborEncoding.text(isoUTCDate(now))),
            (CborEncoding.text("expiry_date"), CborEncoding.text(isoUTCDate(expires))),
            (CborEncoding.text("exp"), CborEncoding.integer(expiryEpoch)),
            (CborEncoding.text("holder"), CborEncoding.text(thumbprint)),
        ])
        let credential = try CborEncoding.array(CborEncoding.bytes(claimsMap), CoseSign1.signDetached(claimsMap, key: issuer))
        let receipt = try WalletEncoding.sha256Hex(Data(("mdl:" + WalletEncoding.sha256Hex(credential)).utf8))
        let document = WalletDocument(
            id: id, kind: .mdl, issuer: issuerHost, issuedAt: now, expires: expires,
            formats: ["ISO/IEC 18013-5 mDoc"], receipt: receipt, count: 1
        )
        return (document, credential, issuer.publicKey.spkiDER)
    }
}

enum DemoEHICIssuer {
    static let vct = "urn:eudi:ehic:1"
    static let issuerHost = "ehic.bg-open-wallet.test"
    static let issuerURI = "https://ehic.bg-open-wallet.test"
    static let disclosureClaims: Set<String> = [
        "document_number", "authentic_source", "personal_administrative_number", "ending_date",
    ]

    static func issue(id: String, now: Date, hardware: (any PhysicalSecureEnclaveBridge)?, holderKeyID: String?)
        throws -> (document: WalletDocument, credential: Data, issuerSPKI: Data) {
        let issuer = try WalletECDSA.generate()
        let holderKey: WalletECPublicKey
        if let hardware, let holderKeyID {
            let handle = try hardware.createKey(id: holderKeyID, purpose: .holder)
            holderKey = try WalletECDSA.publicKey(fromSPKI: hardware.publicKey(for: handle))
        } else {
            holderKey = try WalletECDSA.generate().publicKey
        }
        let issuedSeconds = floor(now.timeIntervalSince1970)
        let expiryEpoch = Int(issuedSeconds) + 2 * 365 * 86_400
        let expires = Date(timeIntervalSince1970: Double(expiryEpoch))
        let rawClaims: [(String, String)] = [
            ("family_name", "Testova"),
            ("given_name", "Mila"),
            ("personal_administrative_number", "SYN-BG-0001"),
            ("document_number", "80100001234567890123"),
            ("authentic_source", "НЗОК · 1000"),
            ("issuing_country", "BG"),
            ("ending_date", isoUTCDate(expires)),
        ]
        let disclosures = try rawClaims.map { name, value in
            WalletEncoding.base64URL(try CanonicalJSON.encode([demoChallenge(), name, value]))
        }
        let digests = try disclosures.map { WalletEncoding.base64URL(try WalletCrypto.sha256(Data($0.utf8))) }
        let cnfJWK: [String: String] = [
            "kty": "EC",
            "crv": "P-256",
            "x": WalletEncoding.base64URL(holderKey.x),
            "y": WalletEncoding.base64URL(holderKey.y),
        ]
        var credential = try WalletFixtureJWS.sign(type: "dc+sd-jwt", claims: [
            "iss": issuerURI,
            "vct": vct,
            "exp": expiryEpoch,
            "_sd": digests,
            "_sd_alg": "sha-256",
            "cnf": ["jwk": cnfJWK],
        ], key: issuer)
        credential.append(contentsOf: ("~" + disclosures.joined(separator: "~") + "~").utf8)
        let receipt = try WalletEncoding.sha256Hex(Data(("ehic:" + WalletEncoding.sha256Hex(credential)).utf8))
        let document = WalletDocument(
            id: id, kind: .ehic, issuer: issuerHost, issuedAt: now, expires: expires,
            formats: ["SD-JWT VC"], receipt: receipt, count: 1
        )
        return (document, credential, issuer.publicKey.spkiDER)
    }
}

enum DemoSigning {
    static func pdf(locale: WalletLocale = .en) -> Data {
        let text: String
        let fonts: String
        var localizedFontObjects: [String] = []
        switch locale {
        case .en:
            text = "/F1 15 Tf (Sample document for signing) Tj 0 -28 Td (This sample has no legal effect.) Tj"
            fonts = "/F1 4 0 R"
        case .bg:
            let heading = DemoSigningCyrillicFont.hexText("Примерен документ за подписване")
            let notice = DemoSigningCyrillicFont.hexText("Този пример няма правно действие.")
            text = "/F2 15 Tf <\(heading)> Tj 0 -28 Td <\(notice)> Tj"
            fonts = "/F1 4 0 R /F2 6 0 R"
            localizedFontObjects = DemoSigningCyrillicFont.pdfObjects(startingAt: 6)
        }
        let stream = "BT /F1 24 Tf 68 710 Td (BG Open Wallet) Tj 0 -40 Td \(text) ET"
        let objects = [
            "<< /Type /Catalog /Pages 2 0 R >>",
            "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << \(fonts) >> >> /Contents 5 0 R >>",
            "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            "<< /Length \(stream.utf8.count) >>\nstream\n\(stream)\nendstream",
        ] + localizedFontObjects
        var file = "%PDF-1.7\n"
        var offsets: [Int] = []
        for (index, object) in objects.enumerated() {
            offsets.append(file.utf8.count)
            file += "\(index + 1) 0 obj\n\(object)\nendobj\n"
        }
        let xref = file.utf8.count
        file += "xref\n0 \(objects.count + 1)\n0000000000 65535 f \n"
        for offset in offsets { file += String(format: "%010d 00000 n \n", offset) }
        file += "trailer\n<< /Size \(objects.count + 1) /Root 1 0 R >>\nstartxref\n\(xref)\n%%EOF\n"
        return Data(file.utf8)
    }

    static func sign(_ pdf: Data, now: Date, keyID: String? = nil,
                     hardware: (any PhysicalSecureEnclaveBridge)? = nil) throws -> WalletSigningResult {
        let synthetic = hardware == nil ? try SyntheticOpaqueKeyAdapter(profile: .synthetic) : nil
        let lane: KeyLane = hardware == nil ? .syntheticOpaque : .physicalSecureEnclave
        let manifest = KeyLaneManifest(signatureVerified: true, selectedLanes: [lane], profile: .synthetic)
        let adapter = try KeyAdapterSelector.select(manifest: manifest, synthetic: synthetic, physical: hardware)
        let client = try SyntheticDeviceSigningClient(
            manifest: manifest, synthetic: synthetic, physical: hardware, now: { now }
        )
        let epoch = Int64(now.timeIntervalSince1970)
        let id = try keyID ?? walletReference()
        let staged = try client.stage(keyID: id, csrDER: DerEncoding.sequence(DerEncoding.utf8(id)), requestID: id,
                                      runID: walletReference(), challenge: .init(value: demoChallenge(),
                                                                                 issuedAt: epoch, expiresAt: epoch + 300), trustedNow: epoch)
        defer { try? adapter.destroy(staged.handle) }
        let publicKey = try WalletECDSA.publicKey(fromSPKI: client.publicKeySPKI())
        let chain = try X509SyntheticIssuer.issue(publicKey: publicKey, options: .init(purpose: .documentSigning), now: now)
        try client.acceptCertificate(chain)
        let policy = try adapter.freshAuthorization(for: staged.handle, operation: "SIGN", sequence: 2)
        let signed = try client.signPDF(handle: staged.handle, freshAuthorization: policy, pdfBytes: pdf)
        let receipt = try client.finalize()
        return WalletSigningResult(pdf: signed, digest: receipt.signedDocumentDigest, validation: receipt.validation, assurance: .none)
    }
}

struct DemoMembershipIssuer: MigrationTrustView {
    static let origin = "https://membership.issuer.bg-open-wallet.test"
    static let type = "SyntheticMembershipCredential"
    static let credentialType = "urn:bg-open-wallet:synthetic:demo-membership:1"
    let key: WalletECDSAKey
    let keyID: String

    init() throws {
        key = try WalletECDSA.demoMembershipKey()
        keyID = "membership-credential-signer." + WalletEncoding.base64URL(try WalletCrypto.sha256(key.publicKey.spkiDER))
    }

    func info(for issuer: FullIssuer) -> MigrationCredentialInfo {
        MigrationCredentialInfo(credentialIdentifier: Self.type, format: "jwt_vc_json",
                                issuerIdentifier: [.init(type: "synthetic", identifier: issuer.rawValue)],
                                issuerType: "NonQEAAProvider",
                                issuerName: issuer == .membershipA ? "Synthetic BG Membership Issuer A" : "Synthetic BG Membership Issuer B",
                                supplyPointURL: url(for: issuer))
    }

    func issue(issuer: FullIssuer, expires: Date) throws -> Data {
        try WalletFixtureJWS.sign(type: "JWT", claims: [
            "iss": url(for: issuer), "jti": walletReference(), "exp": Int(expires.timeIntervalSince1970),
            "vc": ["type": ["VerifiableCredential", Self.type], "credentialSubject": ["member": true]],
        ], key: key, kid: keyID)
    }

    func projection(_ token: Data, document: WalletDocument) throws -> DemoCredentialProjection {
        let claims = try WalletFixtureJWS.verify(token, type: "JWT", key: key.publicKey, kid: keyID)
        guard let provider = FullIssuer(rawValue: document.issuer), self.url(for: provider) == claims["iss"] as? String
        else { throw WalletIssue.invalidSignature }
        guard let credential = claims["vc"] as? [String: Any],
              let subject = credential["credentialSubject"] as? [String: Any],
              let member = subject["member"] as? Bool else { throw WalletIssue.invalidSignature }
        let expiry = try CanonicalJSON.integer(claims, "exp")
        return DemoCredentialProjection(claims: ["member": .boolean(member)], expires: Date(timeIntervalSince1970: Double(expiry)))
    }

    func issuer(for url: String) -> FullIssuer? {
        FullIssuer.allCases.first { $0.country == "BG" && self.url(for: $0) == url }
    }

    private func url(for issuer: FullIssuer) -> String { "https://" + issuer.authority + "/" + issuer.rawValue }

    func issuer(_ issuer: String, keyID: String) -> MigrationIssuerTrust {
        guard let provider = self.issuer(for: issuer), keyID == self.keyID else { return .unauthorized }
        return .authorized(key.publicKey, info(for: provider))
    }

    func status(issuer: String, credentialID: String, now: Date) -> MigrationCredentialStatus { .valid }
}

enum DemoCatalogue {
    static func input(releaseKey: WalletECDSAKey, membershipKeyID: String, version: Int = 1,
                      previous: String = "NONE_INITIAL", expiresAt: String = "2100-01-01T00:00:00Z",
                      state: String = "APPROVED", runID: String = "ios-wallet-demo",
                      membershipModes: [MembershipMode] = MembershipMode.allCases,
                      membershipAdmitted: Bool = true) throws -> CatalogueSnapshotInput {
        let from = "2020-01-01T00:00:00Z"
        let overlay = ["profile_id": "synthetic-full-v1", "execution_overlay": syntheticFullProfile]
        let membership: [String: Any] = try [
            "issuer": DemoMembershipIssuer.origin, "issuer_key_id": membershipKeyID,
            "profile_id": "synthetic-generic-attestation-v1", "vct": DemoMembershipIssuer.credentialType,
            "rulebook": "synthetic-membership-v1", "schema": DemoMembershipIssuer.credentialType,
            "standard_pin": WalletEncoding.sha256Hex(Data("synthetic-membership-v1".utf8)),
            "disclosure_claims": ["member"], "modes": membershipModes.map(\.rawValue),
        ]
        let definition = try CanonicalJSON.encode([
            "membership": membershipAdmitted ? membership as Any : NSNull(),
            "provider_roles": ["DEMO_MEMBERSHIP"], "source_profiles": ["DEMO_MEMBERSHIP", "MATCHING_SOURCE"],
        ])
        let binding = try WalletEncoding.sha256Hex(definition)
        var documents = try [
            "definition": definition,
            "state": CanonicalJSON.encode(["definition_sha256": binding, "state": state,
                                           "effective_from": from, "effective_until": expiresAt]),
            "deployment": CanonicalJSON.encode(overlay.merging(["definition_sha256": binding]) { base, _ in base }),
        ]
        func proof(_ kind: String, fields: [String: Any]) throws -> Data {
            try CanonicalJSON.encode(fields.merging([
                "kind": kind, "profile_id": AgePredicateRequest.profile, "version": 1,
            ]) { base, _ in base })
        }
        let proofDefinition = try proof("ProfileDefinition", fields: ["cryptography": [
            "circuit_sha256": WalletEncoding.sha256Hex(Data(DemoAgeProof.circuit.utf8)),
            "proof_system_version": DemoAgeProof.proofSystem, "parameter_set": "p256",
        ]])
        let proofBinding = try WalletEncoding.sha256Hex(proofDefinition)
        let proofState = try proof("ProfileState", fields: ["definition_sha256": proofBinding, "lifecycle": "EXPERIMENTAL",
                                                           "effective_from": from, "effective_until": expiresAt])
        let proofDeployment = try proof("ProfileDeploymentPolicy", fields: [
            "definition_sha256": proofBinding, "state_sha256": WalletEncoding.sha256Hex(proofState),
            "mode": "ZKP_REQUIRED", "execution_overlay": syntheticFullProfile, "limits": ["max_proof_bytes": 1_024],
            "allowed_builds": [["platform": "IOS", "build_sha256": WalletEncoding.sha256Hex(Data(DemoAgeProof.build.utf8)),
                                "sdk": 17, "abi": "portable-fixture"]],
        ])
        var fields: [String: Any] = try Dictionary(uniqueKeysWithValues: documents.map {
            ("\($0.key)_sha256", try WalletEncoding.sha256Hex($0.value))
        })
        let proofDocuments = ["definition": proofDefinition, "state": proofState, "deployment": proofDeployment]
        fields["proof_profile"] = try Dictionary(uniqueKeysWithValues: proofDocuments.map {
            ("\($0.key)_sha256", try WalletEncoding.sha256Hex($0.value))
        })
        for (name, data) in proofDocuments { documents["proof_\(name)"] = data }
        fields["namespace"] = "urn:bg-open-wallet:synthetic:catalogue:1"
        fields["snapshot_version"] = version
        fields["previous_snapshot_reference"] = previous
        fields["migration_profile"] = ["profile_id": TS10Migration.profileID, "schema_sha256": try TS10Migration.schemaDigest]
        let index = try CanonicalJSON.encode(fields)
        let release = try overlay.merging(["run_id": runID, "issued_at": from, "expires_at": expiresAt,
                                          "active_local_profile_manifest_digest": WalletEncoding.sha256Hex(index)]) { base, _ in base }
        let kid = "release-manifest-signer." + WalletEncoding.base64URL(try WalletCrypto.sha256(releaseKey.publicKey.spkiDER))
        let signed = try WalletFixtureJWS.sign(type: "application/vnd.bg-open-wallet.release-manifest.v1+jws",
                                              claims: release, key: releaseKey, kid: kid)
        return CatalogueSnapshotInput(releaseManifest: String(decoding: signed, as: UTF8.self),
                                      profileIndex: index, documents: documents)
    }
}

enum DemoAgeProof {
    static let proofSystem = "synthetic-possession-v1"
    static let build = "ios-wallet-demo"
    static let circuit = "local-age-possession-fixture-v1"

    struct Entry: Codable {
        var key: Data
        let attestation: Data
        var hardwareKeyID: String?
    }

    static func issue(for document: WalletDocument, issuer: WalletECDSAKey,
                      hardware: (any PhysicalSecureEnclaveBridge)?, keyIDs: [String]) throws -> [Entry] {
        try (0..<document.count).map { ordinal in
            let publicKey: WalletECPublicKey
            let secret: Data
            let hardwareKeyID: String?
            if let hardware {
                let keyID = keyIDs[ordinal]
                let handle = try hardware.createKey(id: keyID, purpose: .holder)
                publicKey = try WalletECDSA.publicKey(fromSPKI: hardware.publicKey(for: handle))
                secret = Data()
                hardwareKeyID = keyID
            } else {
                let key = try WalletECDSA.generate()
                publicKey = key.publicKey
                secret = try WalletECDSA.fixturePrivateEncoding(key)
                hardwareKeyID = nil
            }
            let attested = try WalletFixtureJWS.sign(type: "synthetic-age-pool+jwt", claims: [
                "profile": AgePredicateRequest.profile, "predicate": AgePredicateRequest.name,
                "credential": document.id, "ordinal": ordinal, "exp": Int(document.expires.timeIntervalSince1970),
                "holder": publicKey.rfc7638Thumbprint,
            ], key: issuer)
            return Entry(key: secret, attestation: attested, hardwareKeyID: hardwareKeyID)
        }
    }

    static func prove(request: AgePredicateRequest, document: WalletDocument, ordinal: Int,
                      entry: Entry, issuer: WalletECPublicKey, hardware: (any PhysicalSecureEnclaveBridge)?) throws {
        let holder: WalletECPublicKey
        let sign: (Data) throws -> Data
        if let hardware {
            guard let keyID = entry.hardwareKeyID else { throw WalletIssue.ageRequired }
            let handle = try hardware.openKey(id: keyID, purpose: .holder)
            holder = try WalletECDSA.publicKey(fromSPKI: hardware.publicKey(for: handle))
            sign = { try ECDSASignatureCodec.derToRawLowS(hardware.signFresh($0, with: handle)) }
        } else {
            guard !entry.key.isEmpty else { throw WalletIssue.predicateReplay }
            let key = try WalletECDSA.fixtureKey(from: entry.key)
            holder = key.publicKey
            sign = { try WalletECDSA.signRaw($0, with: key) }
        }
        try verifyHolder(entry: entry, holder: holder, document: document, ordinal: ordinal, issuer: issuer)
        var payload = try CanonicalJSON.encode([
            syntheticFullProfile, AgePredicateRequest.profile, AgePredicateRequest.name,
            request.id, Int(request.expires.timeIntervalSince1970),
        ])
        defer { payload.eraseWalletBytes() }
        var signature = try sign(payload)
        defer { signature.eraseWalletBytes() }
        guard WalletECDSA.verifyRaw(signature, data: payload, publicKey: holder) else { throw WalletIssue.ageRequired }
    }

    static func verifyHolder(entry: Entry, holder: WalletECPublicKey, document: WalletDocument, ordinal: Int,
                             issuer: WalletECPublicKey) throws {
        let claims = try WalletFixtureJWS.verify(entry.attestation, type: "synthetic-age-pool+jwt", key: issuer)
        guard Set(claims.keys) == ["profile", "predicate", "credential", "ordinal", "exp", "holder"],
              claims["profile"] as? String == AgePredicateRequest.profile,
              claims["predicate"] as? String == AgePredicateRequest.name, claims["credential"] as? String == document.id,
              try CanonicalJSON.integer(claims, "ordinal") == ordinal,
              try CanonicalJSON.integer(claims, "exp") == Int(document.expires.timeIntervalSince1970),
              try claims["holder"] as? String == holder.rfc7638Thumbprint
        else { throw WalletIssue.ageRequired }
    }

    static func requireAdmitted(_ snapshot: AdmittedCatalogueSnapshot, now: Date) throws {
        let definition = try CanonicalJSON.parseObject(snapshot.document("proof_definition"), field: "definition")
        let state = try CanonicalJSON.parseObject(snapshot.document("proof_state"), field: "state")
        let deployment = try CanonicalJSON.parseObject(snapshot.document("proof_deployment"), field: "deployment")
        let formatter = ISO8601DateFormatter()
        guard let from = formatter.date(from: try CanonicalJSON.string(state, "effective_from")),
              let until = formatter.date(from: try CanonicalJSON.string(state, "effective_until")),
              now >= from, now < until, state["lifecycle"] as? String == "EXPERIMENTAL",
              deployment["mode"] as? String == "ZKP_REQUIRED",
              let crypto = definition["cryptography"] as? [String: String],
              try crypto["circuit_sha256"] == WalletEncoding.sha256Hex(Data(circuit.utf8)),
              crypto["proof_system_version"] == proofSystem, crypto["parameter_set"] == "p256",
              let builds = deployment["allowed_builds"] as? [[String: Any]]
        else { throw CatalogueAdmissionError.proofBlocked }
        let buildDigest = try WalletEncoding.sha256Hex(Data(build.utf8))
        guard builds.contains(where: { $0["platform"] as? String == "IOS" &&
            $0["build_sha256"] as? String == buildDigest && $0["abi"] as? String == "portable-fixture" })
        else { throw CatalogueAdmissionError.proofBlocked }
    }
}
