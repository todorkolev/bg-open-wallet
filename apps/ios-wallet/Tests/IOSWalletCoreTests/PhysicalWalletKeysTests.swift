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

@Test func physicalPeerDenialAndSigningFailurePreserveThePoolEntry() async throws {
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
    private var replies: [WalletHTTPResponse]
    private(set) var requests: [ProviderRequest] = []

    init(_ replies: [WalletHTTPResponse]) { self.replies = replies }

    func exchange(_ request: URLRequest, limit: Int) throws -> WalletHTTPResponse {
        requests.append(ProviderRequest(url: request.url, method: request.httpMethod,
                                        type: request.value(forHTTPHeaderField: "Content-Type"),
                                        bearer: request.value(forHTTPHeaderField: "Authorization"), body: request.httpBody))
        guard !replies.isEmpty else { throw LiveWalletError.unexpectedResponse }
        return replies.removeFirst()
    }
}

private func providerResponse(_ fields: [String: Any]) throws -> WalletHTTPResponse {
    try WalletHTTPResponse(status: 200, contentType: "application/json", body: CanonicalJSON.encode(fields))
}

private func bootstrapReply() throws -> WalletHTTPResponse {
    try providerResponse([
        "attempt_id": "attempt", "binding_secret": "secret", "device_challenge": "device-challenge",
        "unit_handle": "provider-unit", "account_handle": "account", "webauthn_challenge": "webauthn-challenge",
        "expires_at": "2030-01-01T00:00:00.123456Z",
    ])
}

private func liveDeviceEvidence(enrollment: AppAttestEnrollment, challenge: String, unit: String) async throws -> WalletDeviceEvidence {
    let key = try WalletECDSA.generate()
    let message = WalletDeviceEvidence.message(challenge: challenge, keyReference: unit)
    let signal = try await enrollment.enroll(challenge: challenge, unitHandle: unit, requestData: message)
    return try WalletDeviceEvidence(publicKey: key.publicKey, signature: WalletECDSA.signDER(message, with: key),
                                    keyReference: unit, keyLane: .physicalSecureEnclave, appIntegrity: signal)
}

@Test func livePhysicalActivationAndAssertionSendWalletProviderContracts() async throws {
    let transport = try ProviderTransportFixture([
        bootstrapReply(),
        providerResponse(["state": "OPERATIONAL", "unit_handle": "provider-unit", "account_handle": "account",
                          "session_token": "token", "session_handle": "session", "session_expires_at": "2030-01-01T00:00:00Z"]),
        providerResponse(["challenge_id": "id", "challenge": "assertion-challenge", "expires_at": "2030-01-01T00:00:00Z"]),
        providerResponse(["assurance_claim": "NONE", "platform_verdict": "UNVERIFIED",
                          "signal_role": "APP_INTEGRITY_RISK_SIGNAL", "sign_count": 1]),
        providerResponse(["challenge_id": "next", "challenge": "fresh", "expires_at": "2030-01-01T00:00:00Z"]),
        providerResponse(["assurance_claim": "NONE", "platform_verdict": "UNVERIFIED",
                          "signal_role": "APP_INTEGRITY_RISK_SIGNAL", "sign_count": 0]),
    ])
    let provider = AppAttestFixture()
    let enrollment = AppAttestEnrollment(provider: provider, keys: AppAttestStoreFixture())
    let now = Date(timeIntervalSince1970: 1_800_000_000)
    let gateway = LiveSyntheticHTTPGateway(transport: transport, clock: { now })
    await #expect(throws: LiveWalletError.authorizationRequired) {
        try await gateway.submitAppAttestAssertion(using: enrollment)
    }
    let challenge = try await gateway.beginActivation()
    let unit = try await gateway.activationKeyReference(challenge: challenge)
    #expect(challenge == "device-challenge")
    #expect(unit == "provider-unit")
    let evidence = try await liveDeviceEvidence(enrollment: enrollment, challenge: challenge, unit: unit)
    let synthetic = WalletDeviceEvidence(publicKey: evidence.publicKey, signature: evidence.signature, keyReference: unit)
    await #expect(throws: WalletIssue.reauthentication) { try await gateway.submitDeviceEvidence(synthetic) }
    try await gateway.submitDeviceEvidence(evidence)
    try await gateway.finishActivation(failBootstrap: false)
    #expect(await gateway.snapshot().activation == .active)
    #expect(await gateway.snapshot().units.first?.keyReference == unit)
    await #expect(throws: WalletIssue.requestExpired) { try await gateway.activationKeyReference(challenge: challenge) }
    let payload = Data("provider request".utf8)
    try await gateway.submitAppAttestAssertion(using: enrollment, requestData: payload)
    let assertionPath = "/v1/device-evidence/apple-assertion"
    let requests = await transport.requests
    try #require(requests.count == 4)
    #expect(requests.map { $0.url?.path } == ["/v1/bootstrap", "/v1/bootstrap/activate", assertionPath + "/challenge", assertionPath])
    #expect(requests.allSatisfy {
        $0.url?.scheme == "https" && $0.url?.host == LiveWalletService.walletProvider.rawValue &&
        $0.method == "POST" && $0.type == "application/json"
    })
    #expect(requests.map(\.bearer) == [nil, nil, "Bearer token", "Bearer token"])
    #expect(requests[0].body == Data("{}".utf8))
    #expect(requests[2].body == Data("{}".utf8))

    let activation = try CanonicalJSON.parseObject(#require(requests[1].body), field: "activation")
    #expect(Set(activation.keys) == ["attempt_id", "binding_secret", "physical_device_evidence"])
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
    #expect(await provider.asserted.first?.hash == hash)
    await #expect(throws: LiveWalletError.unexpectedResponse) {
        try await gateway.submitAppAttestAssertion(using: enrollment, requestData: payload)
    }
    #expect(await provider.asserted.count == 2)
}

@Test func liveActivationClearsFailedAndCancelledBootstrapAttempts() async throws {
    let transport = try ProviderTransportFixture([
        bootstrapReply(), bootstrapReply(), bootstrapReply(),
        providerResponse(["state": "OPERATIONAL", "unit_handle": "other-unit", "account_handle": "account"]),
    ])
    let now = Date(timeIntervalSince1970: 1_800_000_000)
    let gateway = LiveSyntheticHTTPGateway(transport: transport, clock: { now })
    let first = try await gateway.beginActivation()
    await gateway.discardActivation(challenge: "unrelated")
    #expect(try await gateway.activationKeyReference(challenge: first) == "provider-unit")
    await gateway.discardActivation(challenge: first)
    #expect(await gateway.snapshot().activation == .cancelled)
    await #expect(throws: WalletIssue.requestExpired) { try await gateway.activationKeyReference(challenge: first) }

    _ = try await gateway.beginActivation()
    await #expect(throws: WalletIssue.bootstrapFailed) { try await gateway.finishActivation(failBootstrap: true) }
    #expect(await gateway.snapshot().activation == .failed)

    let challenge = try await gateway.beginActivation()
    let unit = try await gateway.activationKeyReference(challenge: challenge)
    let enrollment = AppAttestEnrollment(provider: AppAttestFixture(), keys: AppAttestStoreFixture())
    try await gateway.submitDeviceEvidence(liveDeviceEvidence(enrollment: enrollment, challenge: challenge, unit: unit))
    let registrationChallenge = try await gateway.activationWebAuthnChallenge(deviceChallenge: challenge)
    #expect(registrationChallenge == "webauthn-challenge")
    try await gateway.submitWebAuthnRegistration(challenge: registrationChallenge, clientDataJSON: Data([0xff]),
                                                 attestationObject: Data([0xfe]))
    await #expect(throws: LiveWalletError.unexpectedResponse) { try await gateway.finishActivation(failBootstrap: false) }
    #expect(await gateway.snapshot().activation == .failed)
    #expect(await gateway.snapshot().units.isEmpty)
    let lastRequest = await transport.requests.last
    let wire = try CanonicalJSON.parseObject(#require(lastRequest?.body), field: "activation")
    #expect(wire["client_data_json"] as? String == "_w")
    #expect(wire["attestation_object"] as? String == "_g")
    await #expect(throws: WalletIssue.requestExpired) { try await gateway.activationKeyReference(challenge: challenge) }
}
