import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
import Testing
@testable import IOSWalletCore

private final class R1Flag: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Bool
    init(_ initial: Bool) { value = initial }
    func get() -> Bool { lock.withLock { value } }
    func set(_ next: Bool) { lock.withLock { value = next } }
}

private let r1BaseDate = Date(timeIntervalSince1970: 1_800_000_000)

private final class R1Clock: @unchecked Sendable {
    private let lock = NSLock()
    private var current: Date
    init(_ start: Date = r1BaseDate) { current = start }
    func read() -> Date { lock.withLock { current } }
    func advance(by seconds: TimeInterval) { lock.withLock { current = current.addingTimeInterval(seconds) } }
}

private func r1Activate(_ gateway: SyntheticDemoGateway) async throws -> (key: WalletECDSAKey, reference: String) {
    let challenge = try await gateway.beginActivation()
    let key = try WalletECDSA.generate()
    let sig = try WalletECDSA.signDER(WalletDeviceEvidence.message(challenge: challenge, keyReference: challenge), with: key)
    try await gateway.submitDeviceEvidence(WalletDeviceEvidence(publicKey: key.publicKey, signature: sig, keyReference: challenge))
    try await gateway.confirmRecovery()
    try await gateway.finishActivation(failBootstrap: false)
    return (key, challenge)
}

private func r1Proof(_ signer: (key: WalletECDSAKey, reference: String), challenge: String) throws -> WalletDeviceEvidence {
    let sig = try WalletECDSA.signDER(WalletDeviceEvidence.message(challenge: challenge, keyReference: signer.reference), with: signer.key)
    return WalletDeviceEvidence(publicKey: signer.key.publicKey, signature: sig, keyReference: signer.reference)
}

// MARK: - HIGH-1 & LOW-2: PIN Lockout Bypass & PBKDF2 600k Iterations

@Test func pinLockoutBlocksConfigureWithoutAndWithStoredHashAndPreservesFailures() async throws {
    let clock = R1Clock()
    let storage = MemoryWalletStorage()
    let gateway = try SyntheticDemoGateway(storage: storage, clock: clock.read)
    let signer = try await r1Activate(gateway)

    // Case 1: Exhaust 5 failures with NO stored PIN hash — configurePaymentPIN must throw .pinLocked.
    let review = try await gateway.beginPayment(type: .payment, scenario: .signed)
    for _ in 0..<5 {
        let ch = try await gateway.authorizationChallenge(for: .payment(review.id))
        await #expect(throws: WalletIssue.missingFactor) {
            try await gateway.authorizePayment(review: review, possession: try r1Proof(signer, challenge: ch),
                                               pin: Data("111111".utf8), unsignedConfirmed: false)
        }
    }
    await #expect(throws: WalletIssue.pinLocked) {
        try await gateway.configurePaymentPIN(currentPIN: nil, newPIN: Data("739204".utf8))
    }
    #expect(!(await gateway.snapshot().hasPaymentPIN))

    // After 10 minutes, setup succeeds with 600,000 iterations.
    clock.advance(by: 601)
    let pinCh = try await gateway.authorizationChallenge(for: .pinConfiguration)
    try await gateway.configurePaymentPIN(currentPIN: nil, newPIN: Data("739204".utf8),
                                          authorization: try r1Proof(signer, challenge: pinCh))
    #expect(await gateway.snapshot().hasPaymentPIN)
    let vault = try JSONDecoder().decode(DemoVault.self, from: #require(try storage.load(.vault)))
    #expect(vault.paymentPINHash?.iterations == 600_000)

    // Case 2: Exhaust 5 failures WITH stored PIN hash — configurePaymentPIN with valid current PIN still throws .pinLocked.
    let review2 = try await gateway.beginPayment(type: .payment, scenario: .signed)
    for _ in 0..<5 {
        let ch = try await gateway.authorizationChallenge(for: .payment(review2.id))
        await #expect(throws: WalletIssue.missingFactor) {
            try await gateway.authorizePayment(review: review2, possession: try r1Proof(signer, challenge: ch),
                                               pin: Data("222222".utf8), unsignedConfirmed: false)
        }
    }
    await #expect(throws: WalletIssue.pinLocked) {
        try await gateway.configurePaymentPIN(currentPIN: Data("739204".utf8), newPIN: Data("918273".utf8))
    }

    // Case 3: < 5 failures before initial setup are NOT wiped by initial configurePaymentPIN.
    let storage2 = MemoryWalletStorage()
    let gateway2 = try SyntheticDemoGateway(storage: storage2, clock: clock.read)
    let signer2 = try await r1Activate(gateway2)
    let review3 = try await gateway2.beginPayment(type: .payment, scenario: .signed)
    for _ in 0..<4 {
        let ch = try await gateway2.authorizationChallenge(for: .payment(review3.id))
        await #expect(throws: WalletIssue.missingFactor) {
            try await gateway2.authorizePayment(review: review3, possession: try r1Proof(signer2, challenge: ch),
                                                pin: Data("000000".utf8), unsignedConfirmed: false)
        }
    }
    try await gateway2.configurePaymentPIN(currentPIN: nil, newPIN: Data("739204".utf8))
    let vault2 = try JSONDecoder().decode(DemoVault.self, from: #require(try storage2.load(.vault)))
    #expect(vault2.paymentPINFailures?.count == 4)
    let ch5 = try await gateway2.authorizationChallenge(for: .payment(review3.id))
    await #expect(throws: WalletIssue.missingFactor) {
        try await gateway2.authorizePayment(review: review3, possession: try r1Proof(signer2, challenge: ch5),
                                            pin: Data("999999".utf8), unsignedConfirmed: false)
    }
    let ch6 = try await gateway2.authorizationChallenge(for: .payment(review3.id))
    await #expect(throws: WalletIssue.pinLocked) {
        try await gateway2.authorizePayment(review: review3, possession: try r1Proof(signer2, challenge: ch6),
                                            pin: Data("739204".utf8), unsignedConfirmed: false)
    }
}

@Test func legacyStoredPINHashWithoutIterationsDecodesAs100000AndVerifies() throws {
    let salt = Data(repeating: 9, count: 16)
    let hash = try WalletCrypto.pbkdf2SHA256(password: Data("517283".utf8), salt: salt, iterations: 100_000, bytes: 32)
    let legacyJSON = try JSONSerialization.data(withJSONObject: [
        "salt": salt.base64EncodedString(),
        "hash": hash.base64EncodedString(),
    ])
    let decoded = try JSONDecoder().decode(StoredPINHash.self, from: legacyJSON)
    #expect(decoded.iterations == 100_000)
    try PaymentFlow.verifyPIN(Data("517283".utf8), storedHash: decoded, now: r1BaseDate, failures: [], commitFailures: { _ in })
}

// MARK: - HIGH-2: Atomic PID + Auto-Derived 18+ PoA Commit

@Test func pidAndAgeCommitAtomicallyAndAgeFailureLeavesNoPartialPID() async throws {
    let storage = MemoryWalletStorage()
    let shouldFailAge = R1Flag(true)
    let gateway = try SyntheticDemoGateway(
        storage: storage,
        clock: { r1BaseDate },
        issueAgePool: { doc, issuer, hardware, keyIDs in
            if shouldFailAge.get() { throw WalletIssue.storage }
            return try DemoAgeProof.issue(for: doc, issuer: issuer, hardware: hardware, keyIDs: keyIDs)
        }
    )
    _ = try await r1Activate(gateway)
    #expect(try await gateway.beginPID(.standard) == .mdocPending)
    #expect(try await gateway.advancePID() == .sdJWTPending)
    #expect(try await gateway.advancePID() == .pairPending)

    await #expect(throws: WalletIssue.storage) { try await gateway.advancePID() }
    let afterFailure = await gateway.snapshot()
    #expect(afterFailure.documents.isEmpty)

    // Once the fault clears, a fresh PID issuance commits both PID and Age together atomically.
    shouldFailAge.set(false)
    #expect(try await gateway.beginPID(.standard) == .mdocPending)
    #expect(try await gateway.advancePID() == .sdJWTPending)
    #expect(try await gateway.advancePID() == .pairPending)
    #expect(try await gateway.advancePID() == .active)
    let afterSuccess = await gateway.snapshot()
    #expect(Set(afterSuccess.documents.map(\.kind)) == [.pid, .age])
}

// MARK: - HIGH-3: mDL ISO 18013-5, EHIC SD-JWT+kb+jwt, JWE apv/kid, PID mDoc & issuerSPKI

@Test func mdlAndEhicSelectiveDisclosureAndPIDProjectionEnforceStrictCryptography() throws {
    // 1. mDL ISO 18013-5 selective presentation: valid passes, expired fails, wrong holder key fails, extra field fails.
    let mdl = try DemoMDLIssuer.issue(id: "mdl-1", now: r1BaseDate, hardware: nil, holderKeyID: nil)
    let mdlHolder = try WalletECDSA.fixtureKey(from: #require(mdl.holderPrivateKey))
    let deviceResp = try DemoPresentation.buildMDLSelectivePresentation(
        issuerSigned: mdl.credential, issuerSPKI: mdl.issuerSPKI,
        selectedClaims: DemoMDLIssuer.disclosureClaims,
        nonce: "nonce-mdl-1", audience: "car-rental.rp.bg-open-wallet.test"
    ) { try WalletECDSA.signRaw($0, with: mdlHolder) }
    let verifiedMDL = try DemoPresentation.verifyMDLSelectivePresentation(
        deviceResp, expectedClaims: DemoMDLIssuer.disclosureClaims,
        nonce: "nonce-mdl-1", audience: "car-rental.rp.bg-open-wallet.test",
        issuerSPKI: mdl.issuerSPKI, now: r1BaseDate.addingTimeInterval(60)
    )
    #expect(Set(verifiedMDL.keys) == DemoMDLIssuer.disclosureClaims)

    // Expired mDL rejected
    #expect(throws: WalletIssue.requestExpired) {
        try DemoPresentation.verifyMDLSelectivePresentation(
            deviceResp, expectedClaims: DemoMDLIssuer.disclosureClaims,
            nonce: "nonce-mdl-1", audience: "car-rental.rp.bg-open-wallet.test",
            issuerSPKI: mdl.issuerSPKI, now: mdl.document.expires.addingTimeInterval(1)
        )
    }
    // Wrong nonce rejected
    #expect(throws: WalletIssue.invalidSignature) {
        try DemoPresentation.verifyMDLSelectivePresentation(
            deviceResp, expectedClaims: DemoMDLIssuer.disclosureClaims,
            nonce: "wrong-nonce", audience: "car-rental.rp.bg-open-wallet.test",
            issuerSPKI: mdl.issuerSPKI, now: r1BaseDate
        )
    }
    // Mismatched holder private key rejected on projection
    let wrongKeyBytes = try WalletECDSA.fixturePrivateEncoding(WalletECDSA.generate())
    #expect(throws: WalletIssue.invalidSignature) {
        try DemoCredentialProjection.mdl(document: mdl.document, credential: mdl.credential,
                                         issuerSPKI: mdl.issuerSPKI, holderPrivateKey: wrongKeyBytes)
    }

    // 2. JWE decryption enforces kid and apv == nonce.
    let rpKey = try WalletECDSA.generate()
    let jwe = try DemoPresentation.encryptSelectiveJWE(
        vpKey: "ehic", presentationToken: "tok", state: "st",
        nonce: "nonce-jwe", recipient: rpKey.publicKey, keyID: "kid-1"
    )
    _ = try DemoPresentation.decryptSelectiveJWE(jwe, recipientKey: rpKey, expectedKeyID: "kid-1", expectedNonce: "nonce-jwe")
    #expect(throws: WalletIssue.invalidSignature) {
        try DemoPresentation.decryptSelectiveJWE(jwe, recipientKey: rpKey, expectedKeyID: "wrong-kid", expectedNonce: "nonce-jwe")
    }
    #expect(throws: WalletIssue.invalidSignature) {
        try DemoPresentation.decryptSelectiveJWE(jwe, recipientKey: rpKey, expectedKeyID: "kid-1", expectedNonce: "wrong-nonce")
    }

    // 3. EHIC SD-JWT + kb+jwt verification rejects wrong iss, expired exp, stale kb iat, bad salt length, duplicate claim, wrong holder key.
    let ehic = try DemoEHICIssuer.issue(id: "ehic-1", now: r1BaseDate, hardware: nil, holderKeyID: nil)
    #expect(throws: WalletIssue.invalidSignature) {
        try DemoCredentialProjection.ehic(document: ehic.document, credential: ehic.credential,
                                          issuerSPKI: ehic.issuerSPKI, holderPrivateKey: wrongKeyBytes)
    }
    let issuerKey = try WalletECDSA.generate()
    let holderKey = try WalletECDSA.generate()
    func makeEHICPresentation(
        iss: String = DemoEHICIssuer.issuerURI,
        iat: Int = Int(r1BaseDate.timeIntervalSince1970) - 60,
        exp: Int = Int(r1BaseDate.timeIntervalSince1970) + 3600,
        kbIat: Int = Int(r1BaseDate.timeIntervalSince1970),
        saltBytes: Data = Data(repeating: 7, count: 16),
        duplicate: Bool = false
    ) throws -> String {
        let d1 = WalletEncoding.base64URL(try CanonicalJSON.encode([WalletEncoding.base64URL(saltBytes), "document_number", "80100100009099990001"]))
        let d2 = WalletEncoding.base64URL(try CanonicalJSON.encode([WalletEncoding.base64URL(Data(repeating: 2, count: 16)), "authentic_source", DemoEHICIssuer.authenticSourceCode]))
        let d3 = WalletEncoding.base64URL(try CanonicalJSON.encode([WalletEncoding.base64URL(Data(repeating: 3, count: 16)), "personal_administrative_number", "9099990001"]))
        let d4 = WalletEncoding.base64URL(try CanonicalJSON.encode([WalletEncoding.base64URL(Data(repeating: 4, count: 16)), "ending_date", "2028-01-01"]))
        let d1Dup = WalletEncoding.base64URL(try CanonicalJSON.encode([WalletEncoding.base64URL(Data(repeating: 5, count: 16)), "document_number", "80100100009099990001"]))
        let disclosures = duplicate ? [d1, d1Dup, d2, d3, d4] : [d1, d2, d3, d4]
        let sd = try disclosures.map { WalletEncoding.base64URL(try WalletCrypto.sha256(Data($0.utf8))) }
        let jwt = try WalletFixtureJWS.sign(type: "dc+sd-jwt", claims: [
            "iss": iss, "vct": DemoEHICIssuer.vct, "iat": iat, "exp": exp,
            "_sd_alg": "sha-256", "_sd": sd,
            "cnf": ["jwk": ["kty": "EC", "crv": "P-256",
                            "x": WalletEncoding.base64URL(holderKey.publicKey.x),
                            "y": WalletEncoding.base64URL(holderKey.publicKey.y)]],
        ], key: issuerKey)
        let prefix = ([String(decoding: jwt, as: UTF8.self)] + disclosures).joined(separator: "~") + "~"
        let kb = try WalletFixtureJWS.sign(type: "kb+jwt", claims: [
            "aud": "eu-healthcare.rp.bg-open-wallet.test",
            "nonce": "nonce-ehic",
            "iat": kbIat,
            "sd_hash": WalletEncoding.base64URL(try WalletCrypto.sha256(Data(prefix.utf8))),
        ], key: holderKey)
        return prefix + String(decoding: kb, as: UTF8.self)
    }

    let validEHIC = try DemoPresentation.verifyEHICSelectivePresentation(
        try makeEHICPresentation(), expectedClaims: DemoEHICIssuer.disclosureClaims,
        nonce: "nonce-ehic", audience: "eu-healthcare.rp.bg-open-wallet.test",
        issuerSPKI: issuerKey.publicKey.spkiDER, now: r1BaseDate
    )
    #expect(validEHIC["authentic_source"] == DemoEHICIssuer.authenticSourceCode)
    #expect(throws: WalletIssue.invalidSignature) {
        try DemoPresentation.verifyEHICSelectivePresentation(
            try makeEHICPresentation(iss: "https://evil.example"), expectedClaims: DemoEHICIssuer.disclosureClaims,
            nonce: "nonce-ehic", audience: "eu-healthcare.rp.bg-open-wallet.test",
            issuerSPKI: issuerKey.publicKey.spkiDER, now: r1BaseDate
        )
    }
    #expect(throws: WalletIssue.requestExpired) {
        try DemoPresentation.verifyEHICSelectivePresentation(
            try makeEHICPresentation(exp: Int(r1BaseDate.timeIntervalSince1970) - 1), expectedClaims: DemoEHICIssuer.disclosureClaims,
            nonce: "nonce-ehic", audience: "eu-healthcare.rp.bg-open-wallet.test",
            issuerSPKI: issuerKey.publicKey.spkiDER, now: r1BaseDate
        )
    }
    #expect(throws: WalletIssue.invalidSignature) {
        try DemoPresentation.verifyEHICSelectivePresentation(
            try makeEHICPresentation(kbIat: Int(r1BaseDate.timeIntervalSince1970) - 600), expectedClaims: DemoEHICIssuer.disclosureClaims,
            nonce: "nonce-ehic", audience: "eu-healthcare.rp.bg-open-wallet.test",
            issuerSPKI: issuerKey.publicKey.spkiDER, now: r1BaseDate
        )
    }
    #expect(throws: WalletIssue.invalidSignature) {
        try DemoPresentation.verifyEHICSelectivePresentation(
            try makeEHICPresentation(saltBytes: Data(repeating: 1, count: 8)), expectedClaims: DemoEHICIssuer.disclosureClaims,
            nonce: "nonce-ehic", audience: "eu-healthcare.rp.bg-open-wallet.test",
            issuerSPKI: issuerKey.publicKey.spkiDER, now: r1BaseDate
        )
    }
    #expect(throws: WalletIssue.invalidSignature) {
        try DemoPresentation.verifyEHICSelectivePresentation(
            try makeEHICPresentation(duplicate: true), expectedClaims: DemoEHICIssuer.disclosureClaims,
            nonce: "nonce-ehic", audience: "eu-healthcare.rp.bg-open-wallet.test",
            issuerSPKI: issuerKey.publicKey.spkiDER, now: r1BaseDate
        )
    }

    // 4. PID projection requires non-nil issuerSPKI and verifies mDoc COSE signature.
    let tx = try DemoPIDTransaction(now: r1BaseDate, simulateNonce: false)
    _ = try tx.advance(now: r1BaseDate)
    _ = try tx.advance(now: r1BaseDate)
    let completed = try #require(try tx.advance(now: r1BaseDate))
    #expect(throws: WalletIssue.invalidSignature) {
        try DemoCredentialProjection.pid(document: completed.document, formats: completed.formats, issuerSPKI: nil)
    }
    var tamperedFormats = completed.formats
    let mdocKey = try #require(PIDContract.configurationByFormat[.mdoc])
    var tamperedMdoc = try #require(tamperedFormats[mdocKey])
    tamperedMdoc[tamperedMdoc.count - 1] ^= 0xff
    tamperedFormats[mdocKey] = tamperedMdoc
    let reBoundReceipt = try WalletEncoding.sha256Hex(Data(("pid:" + WalletEncoding.sha256Hex(Data(
        (WalletEncoding.sha256Hex(tamperedMdoc) + WalletEncoding.sha256Hex(try #require(tamperedFormats[PIDContract.configurationByFormat[.sdJWTVC]!]))).utf8
    ))).utf8))
    let reBoundDoc = WalletDocument(id: completed.document.id, kind: .pid, issuer: completed.document.issuer,
                                    issuedAt: completed.document.issuedAt, expires: completed.document.expires,
                                    formats: completed.document.formats, receipt: reBoundReceipt, count: 2)
    #expect(throws: WalletIssue.invalidSignature) {
        try DemoCredentialProjection.pid(document: reBoundDoc, formats: tamperedFormats, issuerSPKI: completed.issuerSPKI)
    }
}

// MARK: - MEDIUM-1: SecretBuffer Zeroization

@Test func secretBufferZeroizesUnderlyingAllocationOnErase() {
    let buffer = SecretBuffer(utf8: "482619")
    #expect(buffer.count == 6)
    var rawPointer: UnsafeRawPointer?
    buffer.withUnsafeBytes { ptr in
        rawPointer = ptr.baseAddress
        #expect(Array(ptr) == Array("482619".utf8))
    }
    buffer.erase()
    #expect(buffer.isEmpty)
    if let rawPointer {
        let bytes = UnsafeRawBufferPointer(start: rawPointer, count: 6)
        #expect(bytes.allSatisfy { $0 == 0 })
    }
}

// MARK: - MEDIUM-2: LiveSyntheticHTTPGateway Strict Validation

private actor R1LiveTransport: WalletHTTPTransport {
    private var steps: [(status: Int, body: Data)]
    init(_ steps: [(status: Int, body: Data)]) { self.steps = steps }
    func exchange(_ request: URLRequest, limit: Int) throws -> WalletHTTPResponse {
        let step = try #require(steps.first)
        steps.removeFirst()
        return WalletHTTPResponse(status: step.status, contentType: "application/json", body: step.body)
    }
}

private actor R1LiveMembership: LiveMembershipAuthorizer {
    let key: WalletECPublicKey
    let dpop: String
    init(key: WalletECPublicKey, dpop: String) { self.key = key; self.dpop = dpop }
    func authorize(offer: Data, nonce: String, mode: MembershipMode) throws -> LiveMembershipProofs {
        LiveMembershipProofs(accessToken: "tok", dpop: dpop, attestation: "wia",
                             credentialProofs: ["proof"], expiresIn: 120, tokenReceivedAt: r1BaseDate)
    }
    func authorizeDeferred(reference: String, authorizationReference: String) throws -> (accessToken: String, dpop: String) { ("tok", dpop) }
    func credentialSigningKey(issuer: FullIssuer, keyID: String) throws -> WalletECPublicKey { key }
    func hasInstalled(transactionID: String) throws -> Bool { false }
    func install(transactionID: String, credentials: [String], catalogue: AdmittedCatalogueSnapshot) throws {}
}

@Test func liveMembershipGatewayRejectsNonJWTDpopMissingCredentialIssuerAndMissingExp() async throws {
    let releaseKey = try WalletECDSA.generate()
    let issuer = try DemoMembershipIssuer()
    let input = try DemoCatalogue.input(releaseKey: releaseKey, membershipKeyID: issuer.keyID)
    var catFields = input.documents.filter { !$0.key.hasPrefix("proof_") }.mapValues(WalletEncoding.base64URL).mapValues { $0 as Any }
    catFields["proof_profile"] = Dictionary(uniqueKeysWithValues: input.documents.filter { $0.key.hasPrefix("proof_") }
        .map { (String($0.key.dropFirst("proof_".count)), WalletEncoding.base64URL($0.value)) })
    catFields["release_manifest"] = input.releaseManifest
    catFields["profile_index"] = WalletEncoding.base64URL(input.profileIndex)
    let catBody = try CanonicalJSON.encode(catFields)

    // 1. Offer missing credential_issuer is rejected with unexpectedResponse.
    do {
        let transport = R1LiveTransport([
            (200, catBody),
            (200, Data("{\"issuer\":\"wrong-field\"}".utf8)),
        ])
        let cat = CatalogueAdmission(runID: "ios-wallet-demo", releaseKey: releaseKey.publicKey,
                                     checkpoints: LocalCatalogueCheckpoints(), clock: { r1BaseDate })
        let gw = LiveSyntheticHTTPGateway(transport: transport, catalogue: cat,
                                          membership: R1LiveMembership(key: issuer.key.publicKey, dpop: "a.b.c"),
                                          clock: { r1BaseDate })
        await #expect(throws: LiveWalletError.unexpectedResponse) {
            try await gw.startMembership(issuer: .membershipA, mode: .immediate)
        }
    }

    // 2. Non-3-part DPoP token is rejected with authorizationRequired.
    do {
        let transport = R1LiveTransport([
            (200, catBody),
            (200, Data("{\"credential_issuer\":\"\(DemoMembershipIssuer.origin)\"}".utf8)),
            (200, Data("{\"c_nonce\":\"n1\"}".utf8)),
        ])
        let cat = CatalogueAdmission(runID: "ios-wallet-demo", releaseKey: releaseKey.publicKey,
                                     checkpoints: LocalCatalogueCheckpoints(), clock: { r1BaseDate })
        let gw = LiveSyntheticHTTPGateway(transport: transport, catalogue: cat,
                                          membership: R1LiveMembership(key: issuer.key.publicKey, dpop: "not-a-jwt"),
                                          clock: { r1BaseDate })
        await #expect(throws: LiveWalletError.authorizationRequired) {
            try await gw.startMembership(issuer: .membershipA, mode: .immediate)
        }
    }

    // 3. Membership credential missing exp claim is rejected with invalidSignature.
    do {
        let dpopHeader = WalletEncoding.base64URL(try CanonicalJSON.encode(["alg": "ES256", "typ": "dpop+jwt"]))
        let dpopPayload = WalletEncoding.base64URL(try CanonicalJSON.encode([
            "htm": "POST", "htu": "https://\(LiveWalletService.membership.rawValue)/credential",
        ]))
        let salt = WalletEncoding.base64URL(Data(repeating: 1, count: 16))
        let disclosure = try WalletEncoding.base64URL(CanonicalJSON.encode([salt, "member", true] as [Any]))
        let jwtWithoutExp = try WalletFixtureJWS.sign(type: "dc+sd-jwt", claims: [
            "iss": DemoMembershipIssuer.origin, "vct": DemoMembershipIssuer.credentialType,
            "_sd_alg": "sha-256", "_sd": [WalletEncoding.base64URL(WalletCrypto.sha256(Data(disclosure.utf8)))],
        ], key: issuer.key, kid: issuer.keyID)
        let credWithoutExp = String(decoding: jwtWithoutExp, as: UTF8.self) + "~" + disclosure + "~"
        let credBody = try CanonicalJSON.encode(["credentials": [["credential": credWithoutExp]]])
        let transport = R1LiveTransport([
            (200, catBody),
            (200, Data("{\"credential_issuer\":\"\(DemoMembershipIssuer.origin)\"}".utf8)),
            (200, Data("{\"c_nonce\":\"n1\"}".utf8)),
            (200, credBody),
        ])
        let cat = CatalogueAdmission(runID: "ios-wallet-demo", releaseKey: releaseKey.publicKey,
                                     checkpoints: LocalCatalogueCheckpoints(), clock: { r1BaseDate })
        let gw = LiveSyntheticHTTPGateway(transport: transport, catalogue: cat,
                                          membership: R1LiveMembership(key: issuer.key.publicKey, dpop: "\(dpopHeader).\(dpopPayload).sig"),
                                          clock: { r1BaseDate })
        await #expect(throws: WalletIssue.invalidSignature) {
            try await gw.startMembership(issuer: .membershipA, mode: .immediate)
        }
    }
}

// MARK: - MEDIUM-3: PhysicalSecureKeyAdapter Does Not Hold Lock Across Blocking Sign

private final class BlockingSignKeyOperations: SecureEnclaveKeyOperations, @unchecked Sendable {
    private let lock = NSLock()
    private var keys: [String: WalletECDSAKey] = [:]
    let signEntered = DispatchSemaphore(value: 0)
    let allowSignFinish = DispatchSemaphore(value: 0)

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
        let key = try #require(lock.withLock { keys[tag] })
        signEntered.signal()
        allowSignFinish.wait()
        return try WalletECDSA.signDER(payload, with: key)
    }

    func remove(tag: String) throws {
        lock.withLock { keys[tag] = nil }
    }
}

@Test func physicalSecureKeyAdapterReleasesLockDuringSignAndRejectsConcurrentlyRemovedKey() async throws {
    let ops = BlockingSignKeyOperations()
    let adapter = PhysicalSecureKeyAdapter(operations: ops)
    let handle = try adapter.createKey(id: "concurrent-key", purpose: .holder)

    let signTask = Task.detached {
        try adapter.signFresh(Data("payload".utf8), with: handle)
    }
    // Wait until operations.sign is actively blocked (simulating Face ID prompt).
    #expect(ops.signEntered.wait(timeout: .now() + .seconds(5)) == .success)

    // Removing the key while sign is blocked must NOT deadlock.
    try adapter.removeKey(id: "concurrent-key", purpose: .holder)

    // Unblock operations.sign; adapter must reject the signature because the key was removed mid-sign.
    ops.allowSignFinish.signal()
    await #expect(throws: WalletContractError.self) {
        _ = try await signTask.value
    }
}

// MARK: - LOW-1 & LOW-4: EHIC Localization Code & No 1 Hz TimelineView Timers

@Test func ehicInstitutionCodeLocalizedAndPeriodicOneHertzTimersRemoved() throws {
    let root = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        .appendingPathComponent("BGOpenWalletApp")
    let en = try #require(PropertyListSerialization.propertyList(
        from: try Data(contentsOf: root.appendingPathComponent("en.lproj/Localizable.strings")), format: nil
    ) as? [String: String])
    let bg = try #require(PropertyListSerialization.propertyList(
        from: try Data(contentsOf: root.appendingPathComponent("bg.lproj/Localizable.strings")), format: nil
    ) as? [String: String])
    #expect(en["ehic.institution.BG-NHIF-1000"] == "1000 · NHIF")
    #expect(bg["ehic.institution.BG-NHIF-1000"] == "1000 · НЗОК")

    for filename in ["DocumentsView.swift", "DocumentDetailView.swift"] {
        let source = try String(contentsOf: root.appendingPathComponent(filename), encoding: .utf8)
        #expect(!source.contains(".periodic(from: .now, by: 1)"))
    }
}
