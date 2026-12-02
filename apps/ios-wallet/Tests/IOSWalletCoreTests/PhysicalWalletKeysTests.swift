import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
import Testing
@testable import IOSWalletCore

private enum PlatformFailure: Error, Equatable { case create, sign, remove, attest }

private final class EnclaveFixture: SecureEnclaveKeyOperations, @unchecked Sendable {
    private let lock = NSLock()
    private var keys: [String: WalletECDSAKey] = [:]
    private var signingAttempts: [String] = []
    private var failure: PlatformFailure?
    private var failingRemoveTags: Set<String> = []

    var tags: Set<String> { lock.withLock { Set(keys.keys) } }
    var attempts: [String] { lock.withLock { signingAttempts } }
    func fail(_ operation: PlatformFailure?) { lock.withLock { failure = operation } }
    func failRemove(tags: Set<String>) { lock.withLock { failingRemoveTags = tags } }

    func create(tag: String) throws -> Data {
        try lock.withLock {
            guard failure != .create, keys[tag] == nil else { throw PlatformFailure.create }
            let key = try WalletECDSA.generate()
            keys[tag] = key
            return key.publicKey.spkiDER
        }
    }

    func readPublicKey(tag: String) throws -> Data {
        try lock.withLock {
            guard let key = keys[tag] else { throw SecureEnclaveKeyLookupError.notFound }
            return key.publicKey.spkiDER
        }
    }

    func sign(_ payload: Data, tag: String) throws -> Data {
        try lock.withLock {
            signingAttempts.append(tag)
            guard failure != .sign, let key = keys[tag] else { throw PlatformFailure.sign }
            return try WalletECDSA.signDER(payload, with: key)
        }
    }

    func remove(tag: String) throws {
        try lock.withLock {
            if failure == .remove || failingRemoveTags.contains(tag) { throw PlatformFailure.remove }
            keys[tag] = nil
        }
    }
}

private final class AuthorizationClock: @unchecked Sendable {
    private let lock = NSLock()
    private var duration = Duration.zero
    func elapsed() -> Duration { lock.withLock { duration } }
    func advance(_ elapsed: Duration) { lock.withLock { duration += elapsed } }
}

@Test func physicalKeyNamespacesReopenSignAndDestroy() throws {
    let ops = EnclaveFixture()
    let hardware = PhysicalSecureKeyAdapter(operations: ops)
    let unit = try hardware.createKey(id: "binding", purpose: .unit)
    let holder = try hardware.createKey(id: "binding", purpose: .holder)
    let signing = try hardware.createSigningKey(id: "binding")
    #expect(Set([unit, holder, signing]).count == 3)
    #expect(ops.tags == ["bg.openwallet.se.unit.binding", "bg.openwallet.se.holder.binding", "bg.openwallet.se.sign.binding"])
    #expect(throws: WalletContractError.self) { try hardware.createKey(id: "binding", purpose: .unit) }
    let restarted = PhysicalSecureKeyAdapter(operations: ops)
    let reopened = try restarted.openKey(id: "binding", purpose: .holder)
    #expect(reopened != holder)
    #expect(try restarted.publicKey(for: reopened) == hardware.publicKey(for: holder))
    let payload = Data("holder proof".utf8)
    let signature = try restarted.signFresh(payload, with: reopened)
    let key = try WalletECDSA.publicKey(fromSPKI: restarted.publicKey(for: reopened))
    #expect(WalletECDSA.verifyDER(signature, data: payload, publicKey: key))
    try restarted.destroy(reopened)
    #expect(throws: WalletContractError.self) { try restarted.signFresh(payload, with: reopened) }
    #expect(throws: SecureEnclaveKeyLookupError.notFound) { try restarted.openKey(id: "binding", purpose: .holder) }
    try hardware.removeKey(id: "binding", purpose: .unit)
    try hardware.removeKey(id: "binding", purpose: .unit)
    #expect(ops.tags == ["bg.openwallet.se.sign.binding"])
}

@Test func physicalKeyRejectsDuplicateExpiredForeignAndSpentAuthorizations() throws {
    let time = AuthorizationClock()
    let ops = EnclaveFixture()
    let hardware = PhysicalSecureKeyAdapter(operations: ops, elapsed: time.elapsed)
    let first = try hardware.createSigningKey(id: "first")
    let second = try hardware.createSigningKey(id: "second")
    let payload = Data([1, 2, 3])
    let expired = try hardware.freshAuthorization(for: first, operation: "SIGN", sequence: 1)
    #expect(throws: WalletContractError.self) { try hardware.freshAuthorization(for: first, operation: "SIGN", sequence: 1) }
    #expect(throws: WalletContractError.self) { try hardware.sign(payload, with: second, authorization: expired) }
    time.advance(.seconds(30))
    #expect(throws: WalletContractError.self) { try hardware.sign(payload, with: first, authorization: expired) }
    #expect(ops.attempts.isEmpty)
    let replaced = try hardware.freshAuthorization(for: first, operation: "SIGN", sequence: 2)
    let current = try hardware.freshAuthorization(for: first, operation: "SIGN", sequence: 3)
    #expect(throws: WalletContractError.self) { try hardware.sign(payload, with: first, authorization: replaced) }
    #expect(throws: WalletContractError.self) { try hardware.freshAuthorization(for: first, operation: "SIGN", sequence: 2) }
    #expect(throws: WalletContractError.self) { try hardware.freshAuthorization(for: first, operation: "EXPORT", sequence: 4) }
    _ = try hardware.sign(payload, with: first, authorization: current)
    #expect(throws: WalletContractError.self) { try hardware.sign(payload, with: first, authorization: current) }
    #expect(ops.attempts.count == 1)
}

@Test func physicalHardwareFailureNeverSwitchesLanesAndDeletionCanRetry() throws {
    let ops = EnclaveFixture()
    let hardware = PhysicalSecureKeyAdapter(operations: ops)
    let synthetic = try SyntheticOpaqueKeyAdapter(profile: .synthetic)
    let manifest = KeyLaneManifest(signatureVerified: true, selectedLanes: [.physicalSecureEnclave], profile: .synthetic)
    let selected = try KeyAdapterSelector.select(manifest: manifest, synthetic: synthetic, physical: hardware)
    #expect(selected === hardware)
    #expect(selected.assuranceClaim == .none)
    ops.fail(.create)
    #expect(throws: PlatformFailure.create) { try selected.createSigningKey(id: "failed") }
    #expect(ops.tags.isEmpty)
    ops.fail(nil)
    let handle = try selected.createSigningKey(id: "failed")
    let auth = try selected.freshAuthorization(for: handle, operation: "SIGN", sequence: 1)
    ops.fail(.sign)
    #expect(throws: PlatformFailure.sign) { try selected.sign(Data([1]), with: handle, authorization: auth) }
    ops.fail(.remove)
    #expect(throws: WalletContractError.self) { try selected.sign(Data([1]), with: handle, authorization: auth) }
    #expect(throws: PlatformFailure.remove) { try selected.destroy(handle) }
    #expect(throws: WalletContractError.self) { try hardware.openKey(id: "failed", purpose: .signing) }
    ops.fail(nil)
    try hardware.removeKey(id: "failed", purpose: .signing)
    #expect(ops.tags.isEmpty)
    #expect(ops.attempts == ["bg.openwallet.se.sign.failed"])
}

@Test func wiaProofUsesTheAdmittedUnitPublicKeyAndFreshRequestID() throws {
    let ops = EnclaveFixture()
    let hardware = PhysicalSecureKeyAdapter(operations: ops)
    let unit = try hardware.createKey(id: "unit", purpose: .unit)
    let holder = try hardware.createKey(id: "unit", purpose: .holder)
    let key = try WalletECDSA.publicKey(fromSPKI: hardware.publicKey(for: unit))
    let wrong = try WalletECDSA.publicKey(fromSPKI: hardware.publicKey(for: holder))
    let client = "https://wallet.bg-open-wallet.test/oauth-client/synthetic-v1"
    let audience = "https://pid.bg-open-wallet.test"
    func sign(expectedKey: WalletECPublicKey) throws -> Data {
        try WIAProofOfPossession.sign(clientID: client, audience: audience, issuedAt: 1_800_000_000,
                                     expectedKey: expectedKey, unitKeyID: "unit", hardware: hardware)
    }
    #expect(throws: WalletContractError.self) { try sign(expectedKey: wrong) }
    #expect(ops.attempts.isEmpty)
    let first = try WalletFixtureJWS.verify(sign(expectedKey: key), type: WIAProofOfPossession.type, key: key)
    let second = try WalletFixtureJWS.verify(sign(expectedKey: key), type: WIAProofOfPossession.type, key: key)
    #expect(Set(first.keys) == ["aud", "iat", "iss", "jti"])
    #expect(first["iss"] as? String == client)
    #expect(first["aud"] as? String == audience)
    #expect(first["iat"] as? Int == 1_800_000_000)
    let firstID = try #require(first["jti"] as? String)
    try requireID128(firstID, field: "test jti")
    #expect(firstID != second["jti"] as? String)
    #expect(ops.attempts == ["bg.openwallet.se.unit.unit", "bg.openwallet.se.unit.unit"])
}

private final class AppAttestStoreFixture: AppAttestKeyStore, @unchecked Sendable {
    private let lock = NSLock()
    private var keys: [String: String] = [:]
    func keyId(for unitHandle: String) throws -> String? { lock.withLock { keys[unitHandle] } }
    func save(keyId: String, for unitHandle: String) throws {
        try lock.withLock {
            guard keys[unitHandle] == nil else { throw AppAttestError.alreadyEnrolled }
            keys[unitHandle] = keyId
        }
    }
    func removeKeyId(for unitHandle: String) throws { lock.withLock { keys[unitHandle] = nil } }
}

private actor AppAttestFixture: AppAttestProvider {
    var supported = true
    var failAttestation = false
    var generated = 0
    var attested: [(keyId: String, hash: Data)] = []
    var asserted: [(keyId: String, hash: Data)] = []
    let duringAttestation: (@Sendable () throws -> Void)?

    init(duringAttestation: (@Sendable () throws -> Void)? = nil) {
        self.duringAttestation = duringAttestation
    }

    func configure(supported: Bool = true, failAttestation: Bool = false) {
        self.supported = supported
        self.failAttestation = failAttestation
    }

    func isSupported() async -> Bool { supported }
    func generateKey() async throws -> String {
        generated += 1
        return "app-attest-\(generated)"
    }
    func attestKey(_ keyId: String, clientDataHash: Data) async throws -> (object: Data, environment: AppAttestEnvironment) {
        attested.append((keyId, clientDataHash))
        try duringAttestation?()
        if failAttestation { throw PlatformFailure.attest }
        return (Data([1, 2]), .development)
    }
    func generateAssertion(_ keyId: String, clientDataHash: Data) async throws -> Data {
        asserted.append((keyId, clientDataHash))
        return Data([3, 4])
    }
}

@Test func appAttestEnrollmentAndAssertionBindDistinctRequestsAndStayInsideAppIntegrity() async throws {
    let provider = AppAttestFixture()
    let keys = AppAttestStoreFixture()
    let enrollment = AppAttestEnrollment(provider: provider, keys: keys)
    let unit = "unit"
    let challenge = "challenge"
    let signer = try WalletECDSA.generate()
    let spki = signer.publicKey.spkiDER
    let payload = WalletDeviceEvidence.message(challenge: challenge, keyReference: unit)
    let enrollmentData = try AppAttestRequest.enrollmentRequestData(challenge: challenge, unitHandle: unit, unitPublicKeySpkiDer: spki)
    let digest = try WalletEncoding.sha256Hex(spki)
    #expect(enrollmentData == Data("bgow-apple-enrollment-v1\nunit\nchallenge\n\(digest)".utf8))
    let attestationHash = try AppAttestRequest.clientDataHash(
        operation: .enrollment, challenge: challenge, unitHandle: unit, requestData: enrollmentData
    )
    let signal = try await enrollment.enroll(challenge: challenge, unitHandle: unit, unitPublicKeySpkiDer: spki)
    let attestation = try #require(signal.attestation)
    #expect(attestation.keyId == "app-attest-1")
    #expect(attestation.attestationObjectBase64 == "AQI=")
    #expect(attestation.clientDataHashBase64 == attestationHash.base64EncodedString())
    #expect(attestation.environment == "development")
    #expect(attestation.signalRole == "APP_INTEGRITY_RISK_SIGNAL")
    #expect(await provider.attested.first?.hash == attestationHash)
    #expect(try keys.keyId(for: unit) == attestation.keyId)

    let restarted = AppAttestEnrollment(provider: provider, keys: keys)
    let assertion = try await restarted.assertion(challenge: challenge, unitHandle: unit, requestData: payload)
    let assertedHash = try #require(await provider.asserted.first?.hash)
    #expect(assertion.assertion?.assertionObjectBase64 == "AwQ=")
    #expect(assertion.assertion?.keyId == attestation.keyId)
    #expect(assertion.assertion?.clientDataHashBase64 == assertedHash.base64EncodedString())
    #expect(assertedHash != attestationHash)
    #expect(try assertedHash != AppAttestRequest.clientDataHash(operation: .assertion, challenge: "other", unitHandle: unit, requestData: payload))
    #expect(try assertedHash != AppAttestRequest.clientDataHash(operation: .assertion, challenge: challenge, unitHandle: "other", requestData: payload))
    #expect(try assertedHash != AppAttestRequest.clientDataHash(operation: .assertion, challenge: challenge, unitHandle: unit))
    #expect(signal.assuranceClaim == AssuranceClaim.none && assertion.assuranceClaim == AssuranceClaim.none)

    let evidence = try WalletDeviceEvidence(publicKey: signer.publicKey, signature: WalletECDSA.signDER(payload, with: signer),
                                            keyReference: unit, keyLane: .physicalSecureEnclave, appIntegrity: signal)
    try evidence.requireAppIntegrity(challenge: challenge, operation: .enrollment)
    #expect(throws: WalletIssue.reauthentication) { try evidence.requireAppIntegrity(challenge: challenge, operation: .assertion) }
    let wire = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(evidence)) as? [String: Any])
    let integrity = try #require(wire["app_integrity"] as? [String: Any])
    #expect(Set(integrity.keys) == ["attestation", "assuranceClaim"])
    #expect(integrity["assuranceClaim"] as? String == "NONE")
    #expect(wire["assuranceClaim"] as? String == "NONE")
    #expect(wire["keyLane"] as? String == "PHYSICAL_SECURE_ENCLAVE")
}

@Test func appAttestEnrollmentRejectsSubstitutedUnitKeyWithValidProof() async throws {
    let hardware = PhysicalSecureKeyAdapter(operations: EnclaveFixture())
    let enrollment = AppAttestEnrollment(provider: AppAttestFixture(), keys: AppAttestStoreFixture())
    let original = try hardware.createKey(id: "unit", purpose: .unit)
    let swapped = try hardware.createKey(id: "substitute", purpose: .unit)
    let message = WalletDeviceEvidence.message(challenge: "challenge", keyReference: "unit")
    let signal = try await enrollment.enroll(challenge: "challenge", unitHandle: "unit",
                                             unitPublicKeySpkiDer: hardware.publicKey(for: original))
    let spki = try hardware.publicKey(for: swapped)
    let substituted = try WalletDeviceEvidence(publicKey: WalletECDSA.publicKey(fromSPKI: spki),
                                                signature: hardware.signFresh(message, with: swapped),
                                                keyReference: "unit", keyLane: .physicalSecureEnclave, appIntegrity: signal)
    #expect(try substituted.verify(challenge: "challenge") == WalletEncoding.sha256Hex(spki))
    #expect(throws: WalletIssue.reauthentication) {
        try substituted.requireAppIntegrity(challenge: "challenge", operation: .enrollment)
    }
}

@Test func appAttestUnsupportedAndFailedEnrollmentsLeaveNoUsableKey() async throws {
    let provider = AppAttestFixture()
    let keys = AppAttestStoreFixture()
    let enrollment = AppAttestEnrollment(provider: provider, keys: keys)
    let spki = try WalletECDSA.generate().publicKey.spkiDER
    await provider.configure(supported: false)
    await #expect(throws: AppAttestError.unsupported) {
        try await enrollment.enroll(challenge: "first", unitHandle: "unit", unitPublicKeySpkiDer: spki)
    }
    await #expect(throws: AppAttestError.unsupported) { try await enrollment.assertion(challenge: "first", unitHandle: "unit") }
    #expect(await provider.generated == 0)
    await provider.configure(failAttestation: true)
    await #expect(throws: PlatformFailure.attest) {
        try await enrollment.enroll(challenge: "first", unitHandle: "unit", unitPublicKeySpkiDer: spki)
    }
    #expect(try keys.keyId(for: "unit") == nil)
    await #expect(throws: AppAttestError.notEnrolled) { try await enrollment.assertion(challenge: "first", unitHandle: "unit") }
    #expect(await provider.asserted.isEmpty)
    await provider.configure()
    let retry = try await enrollment.enroll(challenge: "retry", unitHandle: "unit", unitPublicKeySpkiDer: spki)
    #expect(retry.attestation?.keyId == "app-attest-2")
    await #expect(throws: AppAttestError.alreadyEnrolled) {
        try await enrollment.enroll(challenge: "duplicate", unitHandle: "unit", unitPublicKeySpkiDer: spki)
    }
    #expect(await provider.generated == 2)
}

@Test func appAttestCannotPersistAnIdentifierAfterEnrollmentRollsBack() async throws {
    let keys = AppAttestStoreFixture()
    let staging = EnrollmentKeyStaging(storage: MemoryWalletStorage(), deleteKey: keys.removeKeyId)
    try staging.stage("unit")
    let provider = AppAttestFixture { try staging.resolve("unit", committed: false) }
    let enrollment = AppAttestEnrollment(provider: provider, keys: keys)
    let spki = try WalletECDSA.generate().publicKey.spkiDER
    await #expect(throws: WalletIssue.requestExpired) {
        try await enrollment.enroll(challenge: "challenge", unitHandle: "unit", unitPublicKeySpkiDer: spki, staging: staging)
    }
    #expect(try keys.keyId(for: "unit") == nil)
}

@Test func appAttestEnvironmentReadsTheAuthenticatorAAGUID() throws {
    func object(aaguid: Data, flags: UInt8) -> Data {
        let authData = Data(repeating: 0, count: 32) + Data([flags, 0, 0, 0, 0]) + aaguid + Data([0, 32])
        return CborEncoding.map([
            (CborEncoding.text("fmt"), CborEncoding.text("apple-appattest")),
            (CborEncoding.text("attStmt"), CborEncoding.map([
                (CborEncoding.text("x5c"), CborEncoding.array(CborEncoding.bytes(Data([1])))),
                (CborEncoding.text("receipt"), CborEncoding.bytes(Data([2]))),
            ])),
            (CborEncoding.text("authData"), CborEncoding.bytes(authData)),
        ])
    }
    let development = Data("appattestdevelop".utf8)
    let production = Data("appattest".utf8) + Data(repeating: 0, count: 7)
    #expect(try AppAttestEnvironment(attestationObject: object(aaguid: development, flags: 0x40)) == .development)
    #expect(try AppAttestEnvironment(attestationObject: object(aaguid: Data("appattestsandbox".utf8), flags: 0x40)) == .development)
    #expect(try AppAttestEnvironment(attestationObject: object(aaguid: production, flags: 0x40)) == .production)
    #expect(throws: AppAttestError.invalidEvidence) {
        try AppAttestEnvironment(attestationObject: object(aaguid: development, flags: 0))
    }
    #expect(throws: AppAttestError.invalidEvidence) {
        try AppAttestEnvironment(attestationObject: object(aaguid: Data(repeating: 0, count: 16), flags: 0x40))
    }
}

@Test func demoPhysicalFlowsUseBoundPIDHolderKeysAndCleanUpAfterFailureOrDeletion() async throws {
    let ops = EnclaveFixture()
    let hardware = PhysicalSecureKeyAdapter(operations: ops)
    let storage = MemoryWalletStorage()
    let appKeys = AppAttestStoreFixture()
    let appAttest = AppAttestEnrollment(provider: AppAttestFixture(), keys: appKeys)
    let staging = EnrollmentKeyStaging(storage: storage) { reference in
        if reference.hasPrefix("holder:") {
            try hardware.removeKey(id: String(reference.dropFirst("holder:".count)), purpose: .holder)
        } else if reference.hasPrefix("sign:") {
            try hardware.removeKey(id: String(reference.dropFirst("sign:".count)), purpose: .signing)
        } else {
            try hardware.removeKey(id: reference, purpose: .unit)
            try appKeys.removeKeyId(for: reference)
        }
    }
    let now = Date(timeIntervalSince1970: 1_800_000_000)
    let gateway = try SyntheticDemoGateway(storage: storage, enrollmentKeys: staging, hardware: hardware, clock: { now })
    let challenge = try await gateway.beginActivation()
    let handle = try staging.withStagedKey(challenge) { try hardware.createKey(id: challenge, purpose: .unit) }
    let publicKey = try WalletECDSA.publicKey(fromSPKI: hardware.publicKey(for: handle))
    let message = WalletDeviceEvidence.message(challenge: challenge, keyReference: challenge)
    let proof = try hardware.signFresh(message, with: handle)
    let syntheticEvidence = WalletDeviceEvidence(publicKey: publicKey, signature: proof, keyReference: challenge)
    await #expect(throws: WalletIssue.reauthentication) { try await gateway.submitDeviceEvidence(syntheticEvidence) }
    let integrity = try await appAttest.enroll(challenge: challenge, unitHandle: challenge,
                                               unitPublicKeySpkiDer: publicKey.spkiDER, staging: staging)
    let device = WalletDeviceEvidence(publicKey: publicKey, signature: proof, keyReference: challenge,
                                      keyLane: .physicalSecureEnclave, appIntegrity: integrity)
    try await gateway.submitDeviceEvidence(device)
    try await gateway.confirmRecovery()
    try await gateway.finishActivation(failBootstrap: false)
    let unitTag = "bg.openwallet.se.unit." + challenge

    _ = try await gateway.beginPID(.standard)
    ops.fail(.sign)
    await #expect(throws: PlatformFailure.sign) { try await gateway.advancePID() }
    #expect(ops.tags == [unitTag])
    #expect(await gateway.snapshot().documents.isEmpty)
    ops.fail(nil)
    try await issuePID(gateway)
    let documents = await gateway.snapshot().documents
    let document = try #require(documents.first(where: { $0.kind == .pid }))
    let autoAge = try #require(documents.first(where: { $0.kind == .age }))
    let holders = Set(ops.tags.filter { $0.hasPrefix("bg.openwallet.se.holder." + document.id + ".") })
    let ageKeys = Set(ops.tags.filter { $0.hasPrefix("bg.openwallet.se.holder." + autoAge.id + ".") })
    #expect(holders.count == 2)
    #expect(ageKeys.count == 30)
    #expect(ops.attempts.filter { $0 == unitTag }.count == 4)
    let consent = try await gateway.requestDisclosure(.browser)
    #expect(try await gateway.decideDisclosure(id: consent.id, selected: Set(consent.claims.keys), allow: true))
    let presentationKey = try #require(ops.attempts.last)
    #expect(holders.contains(presentationKey))

    let review = try await gateway.reviewSigning()
    let signingInput = WalletDeviceEvidence.message(challenge: review.id, keyReference: challenge)
    let assertion = try await appAttest.assertion(challenge: review.id, unitHandle: challenge, requestData: signingInput)
    let authorization = try WalletDeviceEvidence(publicKey: publicKey, signature: hardware.signFresh(signingInput, with: handle),
                                                 keyReference: challenge, keyLane: .physicalSecureEnclave, appIntegrity: assertion)
    let result = try await gateway.sign(reviewID: review.id, authorization: authorization)
    #expect(result.validation == .valid)
    #expect(ops.attempts.filter { $0 == "bg.openwallet.se.sign." + review.id }.count == 2)
    #expect(ops.tags == holders.union(ageKeys).union([unitTag]))

    let age = try await gateway.issueAge()
    #expect(age.id == autoAge.id)
    let vaultBytes = try #require(try storage.load(.vault))
    let issuedVault = try JSONDecoder().decode(DemoVault.self, from: vaultBytes)
    #expect(issuedVault.ageProofs.allSatisfy { $0.key.isEmpty && $0.hardwareKeyID != nil })
    let predicate = try await gateway.beginAgePredicate()
    let predicateProof = try await gateway.finishAgePredicate(id: predicate.id, consent: true)
    #expect(predicateProof?.satisfied == true)
    let consumedAgeKey = try #require(ops.attempts.last)
    #expect(ageKeys.contains(consumedAgeKey))
    #expect(!ops.tags.contains(consumedAgeKey))
    try await gateway.deleteDocument(age.id)
    #expect(ops.tags == holders.union([unitTag]))

    let mdl = try await gateway.issueMDL()
    let ehic = try await gateway.issueEHIC()
    let mdlTag = "bg.openwallet.se.holder.\(mdl.id).mdl"
    let ehicTag = "bg.openwallet.se.holder.\(ehic.id).ehic"
    #expect(ops.tags.contains(mdlTag) && ops.tags.contains(ehicTag))
    let mdlConsent = try await gateway.requestDisclosure(.mdlCarRental)
    #expect(try await gateway.decideDisclosure(id: mdlConsent.id, selected: Set(mdlConsent.claims.keys), allow: true))
    #expect(ops.attempts.last == mdlTag)
    let ehicConsent = try await gateway.requestDisclosure(.ehicHealthcare)
    #expect(try await gateway.decideDisclosure(id: ehicConsent.id, selected: Set(ehicConsent.claims.keys), allow: true))
    #expect(ops.attempts.last == ehicTag)
    try await gateway.deleteDocument(mdl.id)
    try await gateway.deleteDocument(ehic.id)
    #expect(ops.tags == holders.union([unitTag]))

    ops.fail(.remove)
    try await gateway.deleteDocument(document.id)
    #expect(await gateway.snapshot().documents.isEmpty)
    #expect(ops.tags == holders.union([unitTag]))
    ops.fail(nil)
    let reopened = try SyntheticDemoGateway(storage: storage, enrollmentKeys: staging, hardware: hardware, clock: { now })
    #expect(await reopened.snapshot().documents.isEmpty)
    #expect(ops.tags == [unitTag])
}

private func storeUnit(_ unit: WalletUnitSummary, in storage: MemoryWalletStorage) throws {
    var vault = DemoVault()
    vault.units = [unit]
    try storage.save(JSONEncoder().encode(vault), partition: .vault)
}

@Test func restoredLegacyUnitAuthorizesAndCatchesUpAppAttest() async throws {
    let ops = EnclaveFixture()
    let storage = MemoryWalletStorage()
    let legacyTag = "bg.openwallet.unit.legacy"
    let digest = try WalletEncoding.sha256Hex(ops.create(tag: legacyTag))
    let unit = WalletUnitSummary(id: "activated", keyDigest: digest, keyReference: "legacy")
    try storeUnit(unit, in: storage)
    let hardware = PhysicalSecureKeyAdapter(operations: ops)
    let staging = EnrollmentKeyStaging(storage: storage) { _ in }
    let gateway = try SyntheticDemoGateway(storage: storage, enrollmentKeys: staging, hardware: hardware)
    #expect(await gateway.snapshot().activation == .active)

    let provider = AppAttestFixture()
    let keys = AppAttestStoreFixture()
    let enrollment = AppAttestEnrollment(provider: provider, keys: keys)
    let scope = WalletAuthorizationScope.history([])
    let challenge = try await gateway.authorizationChallenge(for: scope)
    let evidence = try await enrollment.authorizeUnit(challenge: challenge, unit: unit, hardware: hardware)
    try await gateway.verifyUserProof(evidence, scope: scope)
    #expect(ops.attempts == [legacyTag])
    #expect(try keys.keyId(for: "legacy") == evidence.appIntegrity?.assertion?.keyId)
    #expect(await provider.attested.count == 1)
    #expect(await provider.asserted.count == 1)

    let next = try await gateway.authorizationChallenge(for: scope)
    let nextEvidence = try await enrollment.authorizeUnit(challenge: next, unit: unit, hardware: hardware)
    try await gateway.verifyUserProof(nextEvidence, scope: scope)
    #expect(await provider.attested.count == 1)
    #expect(await provider.asserted.count == 2)
    #expect(ops.tags == [legacyTag])

    // The current namespace takes priority even if the legacy key still matches.
    _ = try ops.create(tag: "bg.openwallet.se.unit.legacy")
    #expect(throws: WalletContractError.self) { try hardware.openUnitKey(id: "legacy", expectedDigest: digest) }
}

@Test(arguments: [false, true]) func unreadableLegacyUnitAllowsReenrollment(mismatched: Bool) async throws {
    let ops = EnclaveFixture()
    if mismatched { _ = try ops.create(tag: "bg.openwallet.unit.legacy") }
    let storage = MemoryWalletStorage()
    let unit = WalletUnitSummary(id: "activated", keyDigest: String(repeating: "0", count: 64), keyReference: "legacy")
    try storeUnit(unit, in: storage)
    let hardware = PhysicalSecureKeyAdapter(operations: ops)
    let staging = EnrollmentKeyStaging(storage: storage) { _ in }
    let gateway = try SyntheticDemoGateway(storage: storage, enrollmentKeys: staging, hardware: hardware)
    #expect(await gateway.snapshot().activation == .reenrollmentRequired)
    await #expect(throws: WalletIssue.activationRequired) { try await gateway.authorizationChallenge(for: .history([])) }
    let challenge = try await gateway.beginActivation()
    #expect(await gateway.snapshot().activation == .device)
    #expect(challenge != unit.keyReference)
    #expect(ops.attempts.isEmpty)
}

private func physicalAgeFixture() async throws -> (SyntheticDemoGateway, EnclaveFixture, MemoryWalletStorage) {
    let ops = EnclaveFixture()
    let storage = MemoryWalletStorage()
    let hardware = PhysicalSecureKeyAdapter(operations: ops)
    let unit = try hardware.createKey(id: "unit", purpose: .unit)
    let digest = try WalletEncoding.sha256Hex(hardware.publicKey(for: unit))
    try storeUnit(WalletUnitSummary(id: "activated", keyDigest: digest, keyReference: "unit"), in: storage)
    let staging = EnrollmentKeyStaging(storage: storage) { reference in
        try hardware.removeKey(id: String(reference.dropFirst("holder:".count)), purpose: .holder)
    }
    let now = Date(timeIntervalSince1970: 1_800_000_000)
    let gateway = try SyntheticDemoGateway(storage: storage, enrollmentKeys: staging, hardware: hardware, clock: { now })
    try await issuePID(gateway)
    _ = try await gateway.issueAge()
    return (gateway, ops, storage)
}

private func storedVault(_ storage: MemoryWalletStorage) throws -> DemoVault {
    let bytes = try #require(try storage.load(.vault))
    return try JSONDecoder().decode(DemoVault.self, from: bytes)
}

@Test func physicalPeerDisclosureBindsThePoolCredentialToTheQRAndConsumesItsKey() async throws {
    let (gateway, ops, storage) = try await physicalAgeFixture()
    let issued = try storedVault(storage)
    let entry = try #require(issued.ageProofs.first)
    let tag = "bg.openwallet.se.holder." + (try #require(entry.hardwareKeyID))
    let spki = try ops.readPublicKey(tag: tag)
    let engagement = try await gateway.startPeer()
    let response = try await gateway.authorizePeer(qrURI: engagement.qrURI, trust: .current, consent: true)
    let disclosure = try #require(response)
    let proof = try #require(disclosure.holderProof)
    #expect(disclosure.ageOver18)
    #expect(disclosure.encryptedResponse?.isEmpty == false)
    #expect(proof.attestation == entry.attestation)
    #expect(proof.publicKey.spkiDER == spki)
    try proof.verify(qrURI: engagement.qrURI)
    let other = try await gateway.startPeer()
    #expect(throws: WalletIssue.invalidSignature) { try proof.verify(qrURI: other.qrURI) }
    #expect(ops.attempts.last == tag)
    #expect(!ops.tags.contains(tag))
    let after = try storedVault(storage)
    #expect(after.ageUses == 1)
    #expect(after.ageProofs[0].hardwareKeyID == nil)
    #expect(after.ageProofs[1].hardwareKeyID == issued.ageProofs[1].hardwareKeyID)
}

@Test func physicalPeerDenialAndSigningFailureRetainThePoolEntry() async throws {
    let (gateway, ops, storage) = try await physicalAgeFixture()
    let original = try storedVault(storage)
    let key = try #require(original.ageProofs.first?.hardwareKeyID)
    let tag = "bg.openwallet.se.holder." + key
    let attempts = ops.attempts

    let denied = try await gateway.startPeer()
    #expect(try await gateway.authorizePeer(qrURI: denied.qrURI, trust: .current, consent: false) == nil)
    #expect(ops.attempts == attempts)

    ops.fail(.sign)
    let failed = try await gateway.startPeer()
    await #expect(throws: PlatformFailure.sign) {
        try await gateway.authorizePeer(qrURI: failed.qrURI, trust: .current, consent: true)
    }
    #expect(ops.attempts == attempts + [tag])
    #expect(ops.tags.contains(tag))
    let after = try storedVault(storage)
    #expect(after.ageUses == 0)
    #expect(after.ageProofs.first?.hardwareKeyID == key)
}

private struct ProviderRequest: Sendable {
    let url: URL?
    let method: String?
    let type: String?
    let bearer: String?
    let body: Data?
}

private actor ProviderTransportFixture: WalletHTTPTransport {
    private var replies: [WalletHTTPResponse?]
    private(set) var requests: [ProviderRequest] = []

    init(_ replies: [WalletHTTPResponse?]) { self.replies = replies }

    func exchange(_ request: URLRequest, limit: Int) throws -> WalletHTTPResponse {
        requests.append(ProviderRequest(url: request.url, method: request.httpMethod,
                                        type: request.value(forHTTPHeaderField: "Content-Type"),
                                        bearer: request.value(forHTTPHeaderField: "Authorization"), body: request.httpBody))
        guard !replies.isEmpty else { throw LiveWalletError.unexpectedResponse }
        guard let reply = replies.removeFirst() else { throw URLError(.timedOut) }
        return reply
    }
}

private actor RecoveryRegistrarFixture: LiveRecoveryRegistrar {
    enum Call: Equatable {
        case webAuthn(String, String, String)
        case selfCare(String, String, String)
    }

    let registration = LiveWebAuthnRegistration(
        clientDataJSON: Data(#"{"type":"webauthn.create","challenge":"webauthn-challenge","origin":"https://selfcare.bg-open-wallet.test","crossOrigin":false}"#.utf8),
        attestationObject: Data([0xfe])
    )
    private(set) var calls: [Call] = []
    private let selfCareTransport: (any WalletHTTPTransport)?
    private var refuse = false
    private var wrongChallenge = false

    init(selfCareTransport: (any WalletHTTPTransport)? = nil) {
        self.selfCareTransport = selfCareTransport
    }

    func configure(refuse: Bool = false, wrongChallenge: Bool = false) {
        self.refuse = refuse
        self.wrongChallenge = wrongChallenge
    }

    func enroll(attemptID: String, unitHandle: String, webauthnChallenge: String) throws -> LiveWebAuthnRegistration {
        calls.append(.webAuthn(attemptID, unitHandle, webauthnChallenge))
        if refuse { throw WalletIssue.reauthentication }
        if wrongChallenge {
            return LiveWebAuthnRegistration(clientDataJSON: Data(#"{"type":"webauthn.create","challenge":"wrong"}"#.utf8),
                                            attestationObject: registration.attestationObject)
        }
        return registration
    }

    func confirmSelfCareEnrollment(attemptID: String, accountHandle: String, bindingSecret: String) async throws {
        calls.append(.selfCare(attemptID, accountHandle, bindingSecret))
        if refuse { throw WalletIssue.reauthentication }
        guard let selfCareTransport else { return }

        let start = try await selfCare("start", fields: [
            "attemptId": attemptID, "accountReference": accountHandle, "bindingSecret": bindingSecret,
        ], transport: selfCareTransport)
        let response = try JSONDecoder().decode(LiveSelfCareEnrollmentStart.self, from: start.body)
        if case let .challenge(enrollment) = response {
            // Stand in for the platform passkey ceremony before the simulated lost completion reply.
            _ = try await selfCare("complete", fields: [
                "attemptId": attemptID, "accountReference": accountHandle, "challenge": enrollment.challenge,
            ], transport: selfCareTransport)
        }
    }

    private func selfCare(_ action: String, fields: [String: String],
                          transport: any WalletHTTPTransport) async throws -> WalletHTTPResponse {
        let url = try #require(URL(string: "https://selfcare.bg-open-wallet.test/api/selfcare/enrollment/" + action))
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.httpBody = try CanonicalJSON.encode(fields)
        return try await transport.exchange(request, limit: 16_384)
    }
}

private struct LiveHardwareFixture {
    let storage = MemoryWalletStorage()
    let ops = EnclaveFixture()
    let appKeys = AppAttestStoreFixture()
    let provider = AppAttestFixture()
    let hardware: PhysicalSecureKeyAdapter
    let enrollment: AppAttestEnrollment
    let staging: EnrollmentKeyStaging

    init() {
        hardware = PhysicalSecureKeyAdapter(operations: ops)
        enrollment = AppAttestEnrollment(provider: provider, keys: appKeys)
        staging = makeStaging(storage: storage, hardware: hardware, appKeys: appKeys)
    }

    func enrollDevice(using gateway: LiveWalletHTTPGateway) async throws -> WalletDeviceEvidence {
        let challenge = try await gateway.beginActivation()
        let unit = try await gateway.activationKeyReference(challenge: challenge)
        let handle = try staging.withStagedKey(unit) { try hardware.createKey(id: unit, purpose: .unit) }
        let spki = try hardware.publicKey(for: handle)
        let message = WalletDeviceEvidence.message(challenge: challenge, keyReference: unit)
        let signal = try await enrollment.enroll(challenge: challenge, unitHandle: unit, unitPublicKeySpkiDer: spki, staging: staging)
        return try WalletDeviceEvidence(publicKey: WalletECDSA.publicKey(fromSPKI: spki),
                                        signature: hardware.signFresh(message, with: handle),
                                        keyReference: unit, keyLane: .physicalSecureEnclave, appIntegrity: signal)
    }
}

private func makeStaging(storage: MemoryWalletStorage, hardware: PhysicalSecureKeyAdapter,
                         appKeys: AppAttestStoreFixture) -> EnrollmentKeyStaging {
    EnrollmentKeyStaging(storage: storage, partition: .liveEnrollmentKeys) { reference in
        try hardware.removeKey(id: reference, purpose: .unit)
        try appKeys.removeKeyId(for: reference)
    }
}

private let liveNow = Date(timeIntervalSince1970: 1_800_000_000)
private let afterBootstrapExpiry = Date(timeIntervalSince1970: 1_893_456_001)
private let liveUnitTag = "bg.openwallet.se.unit.provider-unit"

private func providerResponse(_ fields: [String: Any], status: Int = 200) throws -> WalletHTTPResponse {
    try WalletHTTPResponse(status: status, contentType: "application/json", body: CanonicalJSON.encode(fields))
}

private func bootstrapReply(attempt: String = "attempt", challenge: String = "device-challenge",
                            unit: String = "provider-unit") throws -> WalletHTTPResponse {
    try providerResponse([
        "attempt_id": attempt, "binding_secret": "secret", "device_challenge": challenge,
        "unit_handle": unit, "account_handle": "account", "webauthn_challenge": "webauthn-challenge",
        "expires_at": "2030-01-01T00:00:00.123456Z",
    ])
}

private func activationReply(replay: Bool = false) throws -> WalletHTTPResponse {
    try providerResponse([
        "state": "OPERATIONAL", "unit_handle": "provider-unit", "account_handle": "account",
        "session_token": replay ? NSNull() : "token" as Any, "session_handle": "session",
        "session_expires_at": "2030-01-01T00:00:00Z", "idempotent_replay": replay,
    ])
}

private func challengeReply(id: String, challenge: String) throws -> WalletHTTPResponse {
    try providerResponse(["challenge_id": id, "challenge": challenge, "expires_at": "2031-01-01T00:00:00Z"])
}

private func sessionReply(token: String) throws -> WalletHTTPResponse {
    try providerResponse(["session_token": token, "session_handle": "new-session", "session_expires_at": "2031-01-01T00:00:00Z"])
}

private func assertionReply(signCount: Int = 1) throws -> WalletHTTPResponse {
    try providerResponse(["assurance_claim": "NONE", "platform_verdict": "UNVERIFIED",
                          "signal_role": "APP_INTEGRITY_RISK_SIGNAL", "sign_count": signCount])
}

@Test(arguments: [false, true])
func livePhysicalActivationAndAssertionSendWalletProviderContracts(fullSelfCareEnabled: Bool) async throws {
    let transport = try ProviderTransportFixture([
        bootstrapReply(), activationReply(),
        challengeReply(id: "id", challenge: "assertion-challenge"), assertionReply(),
        challengeReply(id: "next", challenge: "fresh"), assertionReply(signCount: 0),
    ])
    let fixture = LiveHardwareFixture()
    let recovery = RecoveryRegistrarFixture()
    let gateway = LiveWalletHTTPGateway(transport: transport, domains: .synthetic, enrollmentKeys: fixture.staging,
                                           recoveryRegistrar: recovery, fullSelfCareEnabled: fullSelfCareEnabled, clock: { liveNow })
    await #expect(throws: LiveWalletError.authorizationRequired) {
        try await gateway.submitAppAttestAssertion(using: fixture.enrollment)
    }
    let evidence = try await fixture.enrollDevice(using: gateway)
    #expect(await gateway.snapshot().activation == .device)
    let unit = evidence.keyReference
    #expect(unit == "provider-unit")
    let synthetic = WalletDeviceEvidence(publicKey: evidence.publicKey, signature: evidence.signature, keyReference: unit)
    await #expect(throws: WalletIssue.reauthentication) { try await gateway.submitDeviceEvidence(synthetic) }
    try await gateway.submitDeviceEvidence(evidence)
    #expect(await gateway.snapshot().activation == .recovery)
    await #expect(throws: WalletIssue.invalidTransition) { try await gateway.finishActivation(failBootstrap: false) }
    #expect(await transport.requests.count == 1)
    try await gateway.confirmRecovery()
    #expect(await gateway.snapshot().activation == .ready)
    let expectedCall: RecoveryRegistrarFixture.Call = fullSelfCareEnabled
        ? .selfCare("attempt", "account", "secret")
        : .webAuthn("attempt", "provider-unit", "webauthn-challenge")
    #expect(await recovery.calls == [expectedCall])

    try await gateway.finishActivation(failBootstrap: false)
    #expect(await gateway.snapshot().activation == .active)
    #expect(await gateway.snapshot().units.first?.keyReference == unit)
    await #expect(throws: WalletIssue.requestExpired) { try await gateway.activationKeyReference(challenge: "device-challenge") }
    let payload = Data("provider request".utf8)
    try await gateway.submitAppAttestAssertion(using: fixture.enrollment, requestData: payload)
    let assertionPath = "/v1/device-evidence/apple-assertion"
    let requests = await transport.requests
    try #require(requests.count == 4)
    #expect(requests.map { $0.url?.path } == ["/v1/bootstrap", "/v1/bootstrap/activate", assertionPath + "/challenge", assertionPath])
    #expect(requests.allSatisfy {
        $0.url?.scheme == "https" && $0.url?.host == LiveWalletService.walletProvider.authority(in: .synthetic) &&
        $0.method == "POST" && $0.type == "application/json"
    })
    #expect(requests.map(\.bearer) == [nil, nil, "Bearer token", "Bearer token"])
    #expect(requests[0].body == Data("{}".utf8))
    #expect(requests[2].body == Data("{}".utf8))

    let activation = try CanonicalJSON.parseObject(#require(requests[1].body), field: "activation")
    var fields: Set<String> = ["attempt_id", "binding_secret", "physical_device_evidence"]
    if !fullSelfCareEnabled {
        fields.formUnion(["client_data_json", "attestation_object"])
        let registration = recovery.registration
        #expect(activation["client_data_json"] as? String == WalletEncoding.base64URL(registration.clientDataJSON))
        #expect(activation["attestation_object"] as? String == WalletEncoding.base64URL(registration.attestationObject))
    }
    #expect(Set(activation.keys) == fields)
    #expect(activation["attempt_id"] as? String == "attempt")
    #expect(activation["binding_secret"] as? String == "secret")
    let physical = try #require(activation["physical_device_evidence"] as? [String: Any])
    #expect(Set(physical.keys) == ["platform", "assurance_claim", "unit_handle", "key_id", "public_key_spki_der",
                                   "proof_signature", "user_control", "app_integrity"])
    #expect(physical["platform"] as? String == "IOS_APP_ATTEST")
    #expect(physical["assurance_claim"] as? String == "NONE")
    #expect(physical["unit_handle"] as? String == unit)
    #expect(physical["key_id"] as? String == unit)
    #expect(physical["user_control"] as? Bool == true)
    #expect(physical["public_key_spki_der"] as? String == evidence.publicKey.spkiDER.base64EncodedString())
    #expect(physical["proof_signature"] as? String == evidence.signature.base64EncodedString())
    #expect(physical["app_integrity"] as? [String: String] ==
            ["assurance_claim": "NONE", "key_id": "app-attest-1", "attestation_object": "AQI="])

    let assertion = try CanonicalJSON.parseObject(#require(requests[3].body), field: "assertion")
    #expect(assertion as? [String: String] == [
        "challenge_id": "id", "key_id": "app-attest-1", "assertion_object": "AwQ=",
        "request_sha256": try WalletEncoding.sha256Hex(payload),
    ])
    let hash = try AppAttestRequest.clientDataHash(operation: .assertion, challenge: "assertion-challenge",
                                                  unitHandle: unit, requestData: payload)
    #expect(await fixture.provider.asserted.first?.hash == hash)
    await #expect(throws: LiveWalletError.unexpectedResponse) {
        try await gateway.submitAppAttestAssertion(using: fixture.enrollment, requestData: payload)
    }
    #expect(await fixture.provider.asserted.count == 2)
}

@Test(arguments: [false, true])
func liveRecoveryFailsClosed(fullSelfCareEnabled: Bool) async throws {
    let fixture = LiveHardwareFixture()
    let transport = try ProviderTransportFixture([bootstrapReply(), bootstrapReply()])
    let unavailable = LiveWalletHTTPGateway(transport: transport, domains: .synthetic, enrollmentKeys: fixture.staging,
                                               fullSelfCareEnabled: fullSelfCareEnabled, clock: { liveNow })
    try await unavailable.submitDeviceEvidence(fixture.enrollDevice(using: unavailable))
    await #expect(throws: LiveWalletError.authorizationRequired) { try await unavailable.confirmRecovery() }
    #expect(await unavailable.snapshot().activation == .recovery)
    try await unavailable.cancelActivation()

    let recovery = RecoveryRegistrarFixture()
    await recovery.configure(refuse: fullSelfCareEnabled, wrongChallenge: !fullSelfCareEnabled)
    let gateway = LiveWalletHTTPGateway(transport: transport, domains: .synthetic, enrollmentKeys: fixture.staging,
                                           recoveryRegistrar: recovery, fullSelfCareEnabled: fullSelfCareEnabled, clock: { liveNow })
    try await gateway.submitDeviceEvidence(fixture.enrollDevice(using: gateway))
    await #expect(throws: WalletIssue.reauthentication) { try await gateway.confirmRecovery() }
    await #expect(throws: WalletIssue.invalidTransition) { try await gateway.finishActivation(failBootstrap: false) }
    #expect(await gateway.snapshot().activation == .recovery)
    #expect(await transport.requests.count == 2)
}

@Test func liveActivationClearsCancelledAndRejectedBootstrapAttemptsAndKeys() async throws {
    let transport = try ProviderTransportFixture([bootstrapReply(), bootstrapReply(), bootstrapReply(),
                                                  providerResponse(["error": "WUA_BINDING_FAILED"], status: 409)])
    let fixture = LiveHardwareFixture()
    let store = PartitionedLiveActivationStateStore(storage: fixture.storage)
    let gateway = LiveWalletHTTPGateway(transport: transport, domains: .synthetic, enrollmentKeys: fixture.staging,
                                           activationStore: store, recoveryRegistrar: RecoveryRegistrarFixture(), clock: { liveNow })
    let first = try await gateway.beginActivation()
    await gateway.discardActivation(challenge: "unrelated")
    #expect(try await gateway.activationKeyReference(challenge: first) == "provider-unit")
    await gateway.discardActivation(challenge: first)
    #expect(await gateway.snapshot().activation == .cancelled)
    await #expect(throws: WalletIssue.requestExpired) { try await gateway.activationKeyReference(challenge: first) }

    try await gateway.submitDeviceEvidence(fixture.enrollDevice(using: gateway))
    try await gateway.confirmRecovery()
    await #expect(throws: WalletIssue.bootstrapFailed) { try await gateway.finishActivation(failBootstrap: true) }
    #expect(await gateway.snapshot().activation == .failed)
    #expect(fixture.ops.tags.isEmpty)
    #expect(try fixture.appKeys.keyId(for: "provider-unit") == nil)

    try await gateway.submitDeviceEvidence(fixture.enrollDevice(using: gateway))
    try await gateway.confirmRecovery()
    #expect(fixture.ops.tags == [liveUnitTag])
    await #expect(throws: LiveWalletError.unexpectedResponse) { try await gateway.finishActivation(failBootstrap: false) }
    #expect(await gateway.snapshot().activation == .failed)
    #expect(await gateway.snapshot().units.isEmpty)
    #expect(fixture.ops.tags.isEmpty)
    #expect(try fixture.appKeys.keyId(for: "provider-unit") == nil)
    let state = try JSONDecoder().decode(LiveActivationState.self, from: #require(try store.load()))
    #expect(state.unit == nil && state.pending == nil)
    await #expect(throws: WalletIssue.requestExpired) { try await gateway.activationKeyReference(challenge: "device-challenge") }
}

@Test func liveRevokedActivationReplayRetiresKeysAndAllowsReenrollment() async throws {
    let transport = try ProviderTransportFixture([
        bootstrapReply(), nil,
        providerResponse(["state": "REVOKED", "idempotent_replay": true,
                          "unit_handle": "provider-unit", "account_handle": "other-account"]),
        providerResponse(["state": "REVOKED", "idempotent_replay": true,
                          "unit_handle": "provider-unit", "account_handle": "account"]),
        bootstrapReply(attempt: "fresh-attempt", challenge: "fresh-challenge", unit: "fresh-unit"),
    ])
    let fixture = LiveHardwareFixture()
    let store = PartitionedLiveActivationStateStore(storage: fixture.storage)
    let gateway = LiveWalletHTTPGateway(transport: transport, domains: .synthetic, enrollmentKeys: fixture.staging, activationStore: store,
                                           recoveryRegistrar: RecoveryRegistrarFixture(), clock: { liveNow })
    try await gateway.submitDeviceEvidence(fixture.enrollDevice(using: gateway))
    try await gateway.confirmRecovery()
    await #expect(throws: URLError(.timedOut)) { try await gateway.finishActivation(failBootstrap: false) }
    await #expect(throws: LiveWalletError.unexpectedResponse) { try await gateway.finishActivation(failBootstrap: false) }
    #expect(await gateway.snapshot().activation == .ready)
    #expect(fixture.ops.tags == [liveUnitTag])
    #expect(try fixture.appKeys.keyId(for: "provider-unit") == "app-attest-1")

    try await gateway.finishActivation(failBootstrap: false)
    let snapshot = await gateway.snapshot()
    #expect(snapshot.activation == .reenrollmentRequired)
    #expect(!snapshot.isActive && snapshot.units.isEmpty)
    #expect(fixture.ops.tags.isEmpty)
    #expect(try fixture.appKeys.keyId(for: "provider-unit") == nil)
    let state = try JSONDecoder().decode(LiveActivationState.self, from: #require(try store.load()))
    #expect(state.pending == nil && state.unit == nil)
    #expect(state.revoked == true)

    // MOB-09: Restarting after REVOKED preserves .reenrollmentRequired until explicitly cleared.
    let restartedAfterRevoked = LiveWalletHTTPGateway(
        transport: transport, domains: .synthetic, enrollmentKeys: fixture.staging, activationStore: store,
        recoveryRegistrar: RecoveryRegistrarFixture(), clock: { liveNow }
    )
    #expect(await restartedAfterRevoked.snapshot().activation == .reenrollmentRequired)

    try await gateway.cancelActivation()
    let clearedAfterCancel = try JSONDecoder().decode(LiveActivationState.self, from: #require(try store.load()))
    #expect(clearedAfterCancel.revoked == nil)
    let restartedAfterCancel = LiveWalletHTTPGateway(
        transport: transport, domains: .synthetic, enrollmentKeys: fixture.staging, activationStore: store,
        recoveryRegistrar: RecoveryRegistrarFixture(), clock: { liveNow }
    )
    #expect(await restartedAfterCancel.snapshot().activation == .device)

    let challenge = try await gateway.beginActivation()
    #expect(challenge == "fresh-challenge")
    #expect(try await gateway.activationKeyReference(challenge: challenge) == "fresh-unit")
    let requests = await transport.requests
    try #require(requests.count == 5)
    #expect(requests[1].body != nil && requests[1].body == requests[2].body && requests[1].body == requests[3].body)
    #expect(requests.map { $0.url?.path } == [
        "/v1/bootstrap", "/v1/bootstrap/activate", "/v1/bootstrap/activate", "/v1/bootstrap/activate", "/v1/bootstrap",
    ])
}

@Test func liveSelfCareEnrollmentReceiptRecoversLostCompletionReply() async throws {
    let transport = try ProviderTransportFixture([
        bootstrapReply(),
        providerResponse(["challenge": "registration", "confirmation": "assertion",
                          "csrfToken": "csrf", "expiresAt": 1_900_000_000_000 as Int64]),
        nil,
        providerResponse(["state": "ENROLLED"]),
        activationReply(),
    ])
    let fixture = LiveHardwareFixture()
    let store = PartitionedLiveActivationStateStore(storage: fixture.storage)
    let recovery = RecoveryRegistrarFixture(selfCareTransport: transport)
    let gateway = LiveWalletHTTPGateway(transport: transport, domains: .synthetic, enrollmentKeys: fixture.staging, activationStore: store,
                                           recoveryRegistrar: recovery, fullSelfCareEnabled: true, clock: { liveNow })
    try await gateway.submitDeviceEvidence(fixture.enrollDevice(using: gateway))
    await #expect(throws: URLError(.timedOut)) { try await gateway.confirmRecovery() }
    #expect(await gateway.snapshot().activation == .recovery)
    let incomplete = try JSONDecoder().decode(LiveActivationState.self, from: #require(try store.load()))
    #expect(incomplete.pending?.recovery == nil)
    await #expect(throws: WalletIssue.invalidTransition) { try await gateway.finishActivation(failBootstrap: false) }

    try await gateway.confirmRecovery()
    #expect(await gateway.snapshot().activation == .ready)
    let confirmed = try JSONDecoder().decode(LiveActivationState.self, from: #require(try store.load()))
    guard case .selfCare? = confirmed.pending?.recovery else {
        Issue.record("Expected the confirmed self-care enrollment to be persisted")
        return
    }

    let restored = LiveWalletHTTPGateway(transport: transport, domains: .synthetic, enrollmentKeys: fixture.staging, activationStore: store,
                                            fullSelfCareEnabled: true, clock: { liveNow })
    #expect(await restored.snapshot().activation == .ready)
    try await restored.finishActivation(failBootstrap: false)
    #expect(await restored.snapshot().isActive)
    let requests = await transport.requests
    try #require(requests.count == 5)
    #expect(requests.map { $0.url?.path } == [
        "/v1/bootstrap", "/api/selfcare/enrollment/start", "/api/selfcare/enrollment/complete",
        "/api/selfcare/enrollment/start", "/v1/bootstrap/activate",
    ])
    let binding = try CanonicalJSON.encode(["attemptId": "attempt", "accountReference": "account", "bindingSecret": "secret"])
    #expect(requests[1].body == binding && requests[3].body == binding)
}

enum AmbiguousActivationFailure: CaseIterable, Sendable { case timeout, serverFailure, ambiguousConflict }

@Test(arguments: AmbiguousActivationFailure.allCases)
func liveAmbiguousActivationReplaysAfterRestartThenReauthenticatesAfterBackgrounding(failure: AmbiguousActivationFailure) async throws {
    let ambiguous: WalletHTTPResponse?
    switch failure {
    case .timeout: ambiguous = nil
    case .serverFailure: ambiguous = try providerResponse(["error": "temporary"], status: 503)
    case .ambiguousConflict: ambiguous = try providerResponse(["code": "WUA_AMBIGUOUS_RESULT"], status: 409)
    }
    let transport = try ProviderTransportFixture([
        bootstrapReply(), ambiguous, activationReply(replay: true),
        challengeReply(id: "retry-id", challenge: "retry-challenge"), sessionReply(token: "replay-token"),
        challengeReply(id: "assertion-one", challenge: "first-assertion"), assertionReply(),
        challengeReply(id: "background-id", challenge: "background-challenge"), sessionReply(token: "foreground-token"),
        challengeReply(id: "assertion-two", challenge: "second-assertion"), assertionReply(),
    ])
    let fixture = LiveHardwareFixture()
    let store = PartitionedLiveActivationStateStore(storage: fixture.storage)
    let gateway = LiveWalletHTTPGateway(transport: transport, domains: .synthetic, enrollmentKeys: fixture.staging, activationStore: store,
                                           recoveryRegistrar: RecoveryRegistrarFixture(), clock: { liveNow })
    let evidence = try await fixture.enrollDevice(using: gateway)
    try await gateway.submitDeviceEvidence(evidence)
    try await gateway.confirmRecovery()
    if ambiguous != nil {
        await #expect(throws: LiveWalletError.unexpectedResponse) { try await gateway.finishActivation(failBootstrap: false) }
    } else {
        await #expect(throws: URLError(.timedOut)) { try await gateway.finishActivation(failBootstrap: false) }
    }
    await gateway.clearSession()
    await gateway.discardActivation(challenge: "device-challenge")
    await #expect(throws: WalletIssue.invalidTransition) { try await gateway.cancelActivation() }
    #expect(await gateway.snapshot().activation == .ready)
    #expect(fixture.ops.tags == [liveUnitTag])
    #expect(try fixture.appKeys.keyId(for: "provider-unit") == "app-attest-1")
    let pending = try JSONDecoder().decode(LiveActivationState.self, from: #require(try store.load())).pending
    let originalBody = await transport.requests.last?.body
    #expect(pending?.submittedBody == originalBody)
    #expect(pending?.bootstrap.webauthnChallenge == "webauthn-challenge")

    // Relaunch with fresh gateway and adapter instances after the bootstrap's original expiry.
    let reopenedKeys = PhysicalSecureKeyAdapter(operations: fixture.ops)
    let staged = makeStaging(storage: fixture.storage, hardware: reopenedKeys, appKeys: fixture.appKeys)
    let restored = LiveWalletHTTPGateway(transport: transport, domains: .synthetic, enrollmentKeys: staged, activationStore: store,
                                            sessionKeys: reopenedKeys, clock: { afterBootstrapExpiry })
    #expect(await restored.snapshot().activation == .ready)
    try await restored.finishActivation(failBootstrap: false)
    let unit = try #require(await restored.snapshot().units.first)
    #expect(await restored.snapshot().activation == .active)
    #expect(unit.id == "provider-unit" && unit.keyReference == "provider-unit")
    #expect(fixture.ops.tags == [liveUnitTag])
    #expect(try fixture.appKeys.keyId(for: "provider-unit") == "app-attest-1")

    let persisted = try #require(try store.load())
    let reconciled = try JSONDecoder().decode(LiveActivationState.self, from: persisted)
    #expect(reconciled.pending == nil)
    #expect(reconciled.unit?.accountHandle == "account")
    #expect(!String(decoding: persisted, as: UTF8.self).contains("replay-token"))
    try await restored.submitAppAttestAssertion(using: fixture.enrollment)

    await restored.clearSession()
    #expect(await restored.snapshot().activation == .active)
    #expect(await restored.snapshot().units == [unit])
    #expect(try store.load() == persisted)
    try await restored.submitAppAttestAssertion(using: fixture.enrollment)
    #expect(try store.load() == persisted)

    let requests = await transport.requests
    let activation = "/v1/bootstrap/activate"
    let session = "/v1/unit/session"
    let assertion = "/v1/device-evidence/apple-assertion"
    #expect(requests.map { $0.url?.path } == [
        "/v1/bootstrap", activation, activation, session + "/challenge", session + "/reauthenticate",
        assertion + "/challenge", assertion, session + "/challenge", session + "/reauthenticate",
        assertion + "/challenge", assertion,
    ])
    try #require(requests.count == 11)
    #expect(requests[1].body == requests[2].body)
    #expect(requests.map(\.bearer) == [
        nil, nil, nil, nil, nil, "Bearer replay-token", "Bearer replay-token",
        nil, nil, "Bearer foreground-token", "Bearer foreground-token",
    ])
    let sessionChallenge = try CanonicalJSON.encode(["unit_handle": "provider-unit"])
    for (index, id, challenge) in [(4, "retry-id", "retry-challenge"), (8, "background-id", "background-challenge")] {
        #expect(requests[index - 1].body == sessionChallenge)
        let payload = try CanonicalJSON.parseObject(#require(requests[index].body), field: "session proof")
        #expect(Set(payload.keys) == ["unit_handle", "challenge_id", "key_id", "proof_signature"])
        #expect(payload["unit_handle"] as? String == "provider-unit")
        #expect(payload["challenge_id"] as? String == id)
        #expect(payload["key_id"] as? String == "provider-unit")
        let encoded = try #require(payload["proof_signature"] as? String)
        let signature = try #require(Data(base64Encoded: encoded))
        let transcript = Data("bgow-unit-session-v1\nprovider-unit\n\(id)\n\(challenge)".utf8)
        #expect(WalletECDSA.verifyDER(signature, data: transcript, publicKey: evidence.publicKey))
    }
    #expect(fixture.ops.attempts == Array(repeating: liveUnitTag, count: 3))
    #expect(await fixture.provider.generated == 1)
    #expect(await fixture.provider.asserted.count == 2)
}

@Test func provisionedTrustAnchorReplacesTheDefaultPinAndRejectsMalformedCertificates() throws {
    let key = try WalletECDSA.generate()
    let provisioned = try X509SyntheticIssuer.issue(publicKey: key.publicKey, options: .init(purpose: .readerAuth)).rootDER
    let encoded = provisioned.base64EncodedString(options: .lineLength64Characters)
    let pem = "-----BEGIN CERTIFICATE-----\n" + encoded + "\n-----END CERTIFICATE-----\n"
    let authority = LiveWalletService.walletProvider.authority(in: .synthetic)
    let provisionedStore = try LiveTrustStore(pinnedRootPEM: pem, domains: .synthetic)
    let defaultPlan = try SyntheticTransportTrust.plan(for: authority)
    let plan = try provisionedStore.plan(for: authority)
    #expect(plan.anchorDERs == [provisioned])
    #expect(try LiveTrustStore(pinnedRootDER: provisioned, domains: .synthetic).plan(for: authority).anchorDERs == plan.anchorDERs)
    try provisionedStore.admit(plan, evaluationSucceeded: true)
    #expect(throws: WalletContractError.self) { try provisionedStore.admit(defaultPlan, evaluationSucceeded: true) }
    #expect(throws: WalletContractError.self) { try SyntheticTransportTrust.admit(plan, evaluationSucceeded: true) }
    #expect(throws: WalletContractError.self) { try provisionedStore.admit(plan, evaluationSucceeded: false) }
    #expect(throws: WalletContractError.self) { try provisionedStore.plan(for: "example.com") }
    for malformed in ["", encoded, pem + pem, "-----BEGIN CERTIFICATE-----\nMÄ==\n-----END CERTIFICATE-----",
                      "-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----"] {
        #expect(throws: LiveWalletError.trustRequired) { try LiveTrustStore(pinnedRootPEM: malformed, domains: .synthetic) }
    }
    #expect(throws: LiveWalletError.trustRequired) { try LiveTrustStore(pinnedRootDER: Data(), domains: .synthetic) }
    #expect(throws: LiveWalletError.trustRequired) { try LiveTrustStore(pinnedRootDER: provisioned + Data([0]), domains: .synthetic) }
}

@Test func mob07SignUnitFreshEnforcesRemovalCancellationDigestAndDERVerification() async throws {
    let ops = EnclaveFixture()
    let hardware = PhysicalSecureKeyAdapter(operations: ops)
    let handle = try hardware.createKey(id: "u1", purpose: .unit)
    let spki = try hardware.publicKey(for: handle)
    let digest = try WalletEncoding.sha256Hex(spki)
    let payload = Data("authenticated-payment-challenge".utf8)

    // 1. Succeeds on primary unit key and verifies DER signature.
    let signed = try hardware.signUnitFresh(payload, unitID: "u1", expectedDigest: digest) { data, tag in
        #expect(tag == "bg.openwallet.se.unit.u1")
        return try ops.sign(data, tag: tag)
    }
    #expect(signed.publicKey.spkiDER == spki)
    #expect(WalletECDSA.verifyDER(signed.signature, data: payload, publicKey: signed.publicKey))

    // 2. Rejects mismatched expectedDigest without invoking performSign.
    var called = false
    #expect(throws: WalletContractError.self) {
        _ = try hardware.signUnitFresh(payload, unitID: "u1", expectedDigest: String(repeating: "0", count: 64)) { _, _ in
            called = true
            return Data()
        }
    }
    #expect(!called)

    // 3. Rejects invalid/corrupted DER signature via WalletECDSA.verifyDER.
    #expect(throws: WalletContractError.self) {
        _ = try hardware.signUnitFresh(payload, unitID: "u1", expectedDigest: digest) { data, tag in
            var bad = try ops.sign(data, tag: tag)
            bad[bad.count - 1] ^= 0xff
            return bad
        }
    }

    // 4. Rejects when key is removed concurrently during performSign (inFlightSigns invalidated).
    #expect(throws: WalletContractError.self) {
        _ = try hardware.signUnitFresh(payload, unitID: "u1", expectedDigest: digest) { data, tag in
            let sig = try ops.sign(data, tag: tag)
            try hardware.removeKey(id: "u1", purpose: .unit)
            return sig
        }
    }

    // 5. Rejects when key is already in pendingRemoval.
    let handle2 = try hardware.createKey(id: "u2", purpose: .unit)
    let digest2 = try WalletEncoding.sha256Hex(hardware.publicKey(for: handle2))
    ops.fail(.remove)
    #expect(throws: PlatformFailure.remove) { try hardware.removeKey(id: "u2", purpose: .unit) }
    #expect(throws: WalletContractError.self) {
        _ = try hardware.signUnitFresh(payload, unitID: "u2", expectedDigest: digest2) { data, tag in
            try ops.sign(data, tag: tag)
        }
    }
    ops.fail(nil)
    try hardware.removeKey(id: "u2", purpose: .unit)

    // 6. Checks Task.checkCancellation() before and after signing.
    let handle3 = try hardware.createKey(id: "u3", purpose: .unit)
    let digest3 = try WalletEncoding.sha256Hex(hardware.publicKey(for: handle3))
    let cancelledTask = Task {
        withUnsafeCurrentTask { $0?.cancel() }
        return try hardware.signUnitFresh(payload, unitID: "u3", expectedDigest: digest3) { _, _ in
            Issue.record("performSign should not run after task cancellation")
            return Data()
        }
    }
    await #expect(throws: CancellationError.self) { _ = try await cancelledTask.value }

    let midCancelTask = Task {
        try hardware.signUnitFresh(payload, unitID: "u3", expectedDigest: digest3) { data, tag in
            let sig = try ops.sign(data, tag: tag)
            withUnsafeCurrentTask { $0?.cancel() }
            return sig
        }
    }
    await #expect(throws: CancellationError.self) { _ = try await midCancelTask.value }

    // 7. Supports legacy bg.openwallet.unit.<id> key lookup.
    let legacySPKI = try ops.create(tag: "bg.openwallet.unit.legacy-u")
    let legacyDigest = try WalletEncoding.sha256Hex(legacySPKI)
    let legacySigned = try hardware.signUnitFresh(payload, unitID: "legacy-u", expectedDigest: legacyDigest) { data, tag in
        #expect(tag == "bg.openwallet.unit.legacy-u")
        return try ops.sign(data, tag: tag)
    }
    #expect(WalletECDSA.verifyDER(legacySigned.signature, data: payload, publicKey: legacySigned.publicKey))
}

@Test func mob09BeginActivationDirectlyFromPersistedRevokedClearsRevokedState() async throws {
    let transport = try ProviderTransportFixture([
        bootstrapReply(),
        providerResponse(["state": "REVOKED", "idempotent_replay": true,
                          "unit_handle": "provider-unit", "account_handle": "account"]),
        bootstrapReply(attempt: "reenroll-attempt", challenge: "reenroll-challenge", unit: "reenroll-unit"),
    ])
    let fixture = LiveHardwareFixture()
    let store = PartitionedLiveActivationStateStore(storage: fixture.storage)
    let gateway = LiveWalletHTTPGateway(
        transport: transport, domains: .synthetic, enrollmentKeys: fixture.staging, activationStore: store,
        recoveryRegistrar: RecoveryRegistrarFixture(), clock: { liveNow }
    )
    try await gateway.submitDeviceEvidence(fixture.enrollDevice(using: gateway))
    try await gateway.confirmRecovery()
    try await gateway.finishActivation(failBootstrap: false)
    #expect(await gateway.snapshot().activation == .reenrollmentRequired)

    // Restart: persisted revoked flag still reports .reenrollmentRequired.
    let restarted = LiveWalletHTTPGateway(
        transport: transport, domains: .synthetic, enrollmentKeys: fixture.staging, activationStore: store,
        recoveryRegistrar: RecoveryRegistrarFixture(), clock: { liveNow }
    )
    #expect(await restarted.snapshot().activation == .reenrollmentRequired)

    // Starting activation directly clears revoked and transitions to pending bootstrap.
    let challenge = try await restarted.beginActivation()
    #expect(challenge == "reenroll-challenge")
    #expect(await restarted.snapshot().activation == .device)
    let updated = try JSONDecoder().decode(LiveActivationState.self, from: #require(try store.load()))
    #expect(updated.revoked == nil && updated.pending != nil)
}

@Test func reaudit01RemoveUnitKeyInvalidatesInFlightLegacySignAndEvictsFromMemory() throws {
    let ops = EnclaveFixture()
    let hardware = PhysicalSecureKeyAdapter(operations: ops)
    let legacyTag = "bg.openwallet.unit.legacy-race"
    let spki = try ops.create(tag: legacyTag)
    let digest = try WalletEncoding.sha256Hex(spki)
    let payload = Data("legacy-unit-payment-challenge".utf8)

    // Cache the legacy key handle in adapter memory first.
    let legacyHandle = try hardware.openUnitKey(id: "legacy-race", expectedDigest: digest)
    #expect(try hardware.publicKey(for: legacyHandle) == spki)

    // Removing the unit key while signUnitFresh is in-flight on the legacy tag must invalidate the sign and evict from memory.
    #expect(throws: WalletContractError.self) {
        _ = try hardware.signUnitFresh(payload, unitID: "legacy-race", expectedDigest: digest) { data, tag in
            #expect(tag == legacyTag)
            let signature = try ops.sign(data, tag: tag)
            try hardware.removeKey(id: "legacy-race", purpose: .unit)
            return signature
        }
    }
    #expect(!ops.tags.contains(legacyTag))
    #expect(throws: WalletContractError.self) { _ = try hardware.publicKey(for: legacyHandle) }
    #expect(throws: WalletContractError.self) { _ = try hardware.signFresh(payload, with: legacyHandle) }
    #expect(throws: SecureEnclaveKeyLookupError.notFound) {
        _ = try hardware.openUnitKey(id: "legacy-race", expectedDigest: digest)
    }

    // Partial failure on primary tag still attempts and removes legacy tag, keeping failed tag in pendingRemoval.
    let primaryDual = "bg.openwallet.se.unit.dual"
    let legacyDual = "bg.openwallet.unit.dual"
    _ = try ops.create(tag: primaryDual)
    _ = try ops.create(tag: legacyDual)
    ops.failRemove(tags: [primaryDual])
    #expect(throws: PlatformFailure.remove) { try hardware.removeKey(id: "dual", purpose: .unit) }
    #expect(ops.tags == [primaryDual])
    #expect(throws: WalletContractError.self) { _ = try hardware.openKey(id: "dual", purpose: .unit) }
    ops.failRemove(tags: [])
    try hardware.removeKey(id: "dual", purpose: .unit)
    #expect(ops.tags.isEmpty)

    // Partial failure on legacy tag still attempts and removes primary tag, keeping legacy tag in pendingRemoval.
    _ = try ops.create(tag: primaryDual)
    let legacyDualSPKI = try ops.create(tag: legacyDual)
    let legacyDualDigest = try WalletEncoding.sha256Hex(legacyDualSPKI)
    ops.failRemove(tags: [legacyDual])
    #expect(throws: PlatformFailure.remove) { try hardware.removeKey(id: "dual", purpose: .unit) }
    #expect(ops.tags == [legacyDual])
    #expect(throws: WalletContractError.self) { _ = try hardware.openUnitKey(id: "dual", expectedDigest: legacyDualDigest) }
    ops.failRemove(tags: [])
    try hardware.removeKey(id: "dual", purpose: .unit)
    #expect(ops.tags.isEmpty)
}

@Test func reaudit03FailedBootstrapFromRevokedRetainsReenrollmentRequiredAcrossRestart() async throws {
    let transport = try ProviderTransportFixture([
        bootstrapReply(),
        providerResponse(["state": "REVOKED", "idempotent_replay": true,
                          "unit_handle": "provider-unit", "account_handle": "account"]),
        nil,
        providerResponse(["error": "temporarily_unavailable"], status: 503),
        bootstrapReply(attempt: "reenroll-attempt", challenge: "reenroll-challenge", unit: "reenroll-unit"),
    ])
    let fixture = LiveHardwareFixture()
    let store = PartitionedLiveActivationStateStore(storage: fixture.storage)
    let gateway = LiveWalletHTTPGateway(
        transport: transport, domains: .synthetic, enrollmentKeys: fixture.staging, activationStore: store,
        recoveryRegistrar: RecoveryRegistrarFixture(), clock: { liveNow }
    )
    try await gateway.submitDeviceEvidence(fixture.enrollDevice(using: gateway))
    try await gateway.confirmRecovery()
    try await gateway.finishActivation(failBootstrap: false)
    #expect(await gateway.snapshot().activation == .reenrollmentRequired)

    // First failed /v1/bootstrap (timeout) preserves .reenrollmentRequired in memory and across restart.
    await #expect(throws: URLError(.timedOut)) { _ = try await gateway.beginActivation() }
    #expect(await gateway.snapshot().activation == .reenrollmentRequired)
    let afterTimeout = try JSONDecoder().decode(LiveActivationState.self, from: #require(try store.load()))
    #expect(afterTimeout.revoked == true && afterTimeout.pending == nil)

    let restartedAfterTimeout = LiveWalletHTTPGateway(
        transport: transport, domains: .synthetic, enrollmentKeys: fixture.staging, activationStore: store,
        recoveryRegistrar: RecoveryRegistrarFixture(), clock: { liveNow }
    )
    #expect(await restartedAfterTimeout.snapshot().activation == .reenrollmentRequired)

    // Second failed /v1/bootstrap (503) also preserves .reenrollmentRequired across restart.
    await #expect(throws: LiveWalletError.unexpectedResponse) { _ = try await restartedAfterTimeout.beginActivation() }
    #expect(await restartedAfterTimeout.snapshot().activation == .reenrollmentRequired)
    let restartedAfter503 = LiveWalletHTTPGateway(
        transport: transport, domains: .synthetic, enrollmentKeys: fixture.staging, activationStore: store,
        recoveryRegistrar: RecoveryRegistrarFixture(), clock: { liveNow }
    )
    #expect(await restartedAfter503.snapshot().activation == .reenrollmentRequired)

    // Once /v1/bootstrap succeeds, revoked is atomically replaced and activation transitions to .device.
    let challenge = try await restartedAfter503.beginActivation()
    #expect(challenge == "reenroll-challenge")
    #expect(await restartedAfter503.snapshot().activation == .device)
    let updated = try JSONDecoder().decode(LiveActivationState.self, from: #require(try store.load()))
    #expect(updated.revoked == nil && updated.pending != nil)
}

@Test func reaudit04FinishConsumeMapsPerformSignErrorToCancellationWhenTaskCancelled() async throws {
    let ops = EnclaveFixture()
    let hardware = PhysicalSecureKeyAdapter(operations: ops)
    let handle = try hardware.createKey(id: "u-cancel-err", purpose: .unit)
    let digest = try WalletEncoding.sha256Hex(hardware.publicKey(for: handle))
    let payload = Data("cancel-error-mapping".utf8)

    // When performSign fails after task cancellation (e.g., invalidated LAContext), CancellationError is thrown.
    let cancelledErrorTask = Task {
        try hardware.signUnitFresh(payload, unitID: "u-cancel-err", expectedDigest: digest) { _, _ in
            withUnsafeCurrentTask { $0?.cancel() }
            throw WalletIssue.reauthentication
        }
    }
    await #expect(throws: CancellationError.self) { _ = try await cancelledErrorTask.value }

    // When the task is not cancelled, performSign's original error is preserved.
    let nonCancelledErrorTask = Task {
        try hardware.signUnitFresh(payload, unitID: "u-cancel-err", expectedDigest: digest) { _, _ in
            throw PlatformFailure.sign
        }
    }
    await #expect(throws: PlatformFailure.sign) { _ = try await nonCancelledErrorTask.value }
}
