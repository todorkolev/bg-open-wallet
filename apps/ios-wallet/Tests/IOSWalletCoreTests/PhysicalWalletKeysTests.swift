import Foundation
import Testing
@testable import IOSWalletCore

private enum PlatformFailure: Error, Equatable { case create, sign, remove, attest, missing }

private final class EnclaveFixture: SecureEnclaveKeyOperations, @unchecked Sendable {
    private let lock = NSLock()
    private var keys: [String: WalletECDSAKey] = [:]
    private var signingAttempts: [String] = []
    private var failure: PlatformFailure?

    var tags: Set<String> { lock.withLock { Set(keys.keys) } }
    var attempts: [String] { lock.withLock { signingAttempts } }
    func fail(_ operation: PlatformFailure?) { lock.withLock { failure = operation } }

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
            guard let key = keys[tag] else { throw PlatformFailure.missing }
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
            if failure == .remove { throw PlatformFailure.remove }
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
    #expect(throws: PlatformFailure.missing) { try restarted.openKey(id: "binding", purpose: .holder) }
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
    let payload = WalletDeviceEvidence.message(challenge: challenge, keyReference: unit)
    let attestationHash = try AppAttestRequest.clientDataHash(
        operation: .enrollment, challenge: challenge, unitHandle: unit, requestData: payload
    )
    let signal = try await enrollment.enroll(challenge: challenge, unitHandle: unit, requestData: payload)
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

    let signer = try WalletECDSA.generate()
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

@Test func appAttestUnsupportedAndFailedEnrollmentsLeaveNoUsableKey() async throws {
    let provider = AppAttestFixture()
    let keys = AppAttestStoreFixture()
    let enrollment = AppAttestEnrollment(provider: provider, keys: keys)
    await provider.configure(supported: false)
    await #expect(throws: AppAttestError.unsupported) { try await enrollment.enroll(challenge: "first", unitHandle: "unit") }
    await #expect(throws: AppAttestError.unsupported) { try await enrollment.assertion(challenge: "first", unitHandle: "unit") }
    #expect(await provider.generated == 0)
    await provider.configure(failAttestation: true)
    await #expect(throws: PlatformFailure.attest) { try await enrollment.enroll(challenge: "first", unitHandle: "unit") }
    #expect(try keys.keyId(for: "unit") == nil)
    await #expect(throws: AppAttestError.notEnrolled) { try await enrollment.assertion(challenge: "first", unitHandle: "unit") }
    #expect(await provider.asserted.isEmpty)
    await provider.configure()
    let retry = try await enrollment.enroll(challenge: "retry", unitHandle: "unit")
    #expect(retry.attestation?.keyId == "app-attest-2")
    await #expect(throws: AppAttestError.alreadyEnrolled) { try await enrollment.enroll(challenge: "duplicate", unitHandle: "unit") }
    #expect(await provider.generated == 2)
}

@Test func appAttestCannotPersistAnIdentifierAfterEnrollmentRollsBack() async throws {
    let keys = AppAttestStoreFixture()
    let staging = EnrollmentKeyStaging(storage: MemoryWalletStorage(), deleteKey: keys.removeKeyId)
    try staging.stage("unit")
    let provider = AppAttestFixture { try staging.resolve("unit", committed: false) }
    let enrollment = AppAttestEnrollment(provider: provider, keys: keys)
    await #expect(throws: WalletIssue.requestExpired) {
        try await enrollment.enroll(challenge: "challenge", unitHandle: "unit", staging: staging)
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
    let integrity = try await appAttest.enroll(challenge: challenge, unitHandle: challenge, requestData: message, staging: staging)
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
    let document = try #require(await gateway.snapshot().documents.first)
    let holders = Set(ops.tags.filter { $0.hasPrefix("bg.openwallet.se.holder.") })
    #expect(holders.count == 2)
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
    #expect(ops.tags == holders.union([unitTag]))

    let age = try await gateway.issueAge()
    let ageKeys = ops.tags.subtracting(holders.union([unitTag]))
    #expect(ageKeys.count == 30)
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

    ops.fail(.remove)
    try await gateway.deleteDocument(document.id)
    #expect(await gateway.snapshot().documents.isEmpty)
    #expect(ops.tags == holders.union([unitTag]))
    ops.fail(nil)
    let reopened = try SyntheticDemoGateway(storage: storage, enrollmentKeys: staging, hardware: hardware, clock: { now })
    #expect(await reopened.snapshot().documents.isEmpty)
    #expect(ops.tags == [unitTag])
}
