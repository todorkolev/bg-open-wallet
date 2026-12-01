import Foundation

public let syntheticFullProfile = "SYNTHETIC_FULL_V1"

public enum WalletIssue: String, Error, Sendable, CaseIterable {
    case activationRequired = "ACTIVATION_PENDING"
    case invalidTransition = "INVALID_TRANSITION"
    case bootstrapFailed = "BOOTSTRAP_FAILED"
    case recoveryRequired = "RECOVERY_REQUIRED"
    case replay = "REPLAY_REJECTED"
    case invalidNonce = "AUTHENTICATED_INVALID_NONCE"
    case deniedAuthorization = "DENIED_AUTHORIZATION"
    case expiredAttestation = "EXPIRED_WIA_KA"
    case crossBorderBlocked = "CROSS_BORDER_ISSUANCE_BLOCKED"
    case invalidIssuanceMode = "INVALID_ISSUANCE_MODE"
    case requestExpired = "REQUEST_EXPIRED"
    case peerUntrusted = "PEER_UNTRUSTED"
    case peerRevoked = "PEER_REVOKED"
    case invalidEngagement = "INVALID_ENGAGEMENT"
    case quotaExceeded = "PEER_QUOTA_EXCEEDED"
    case ageRequired = "AGE_REQUIRED"
    case predicateReplay = "PREDICATE_REPLAY"
    case invalidSignature = "INVALID_REQUEST_SIGNATURE"
    case alteredPayment = "ALTERED_PAYMENT"
    case duplicateJTI = "DUPLICATE_JTI"
    case missingFactor = "MISSING_FACTOR"
    case pinLocked = "PIN_LOCKED"
    case unsignedConfirmation = "UNSIGNED_CONFIRMATION_REQUIRED"
    case maxUnits = "MAX_UNITS_EXCEEDED"
    case cloningForbidden = "KEY_CLONING_FORBIDDEN"
    case reauthentication = "REAUTH_REQUIRED"
    case pidRequired = "PID_REQUIRED"
    case mdlRequired = "MDL_REQUIRED"
    case ehicRequired = "EHIC_REQUIRED"
    case outsideRegistration = "OUTSIDE_REGISTRATION"
    case retentionMismatch = "RETENTION_MISMATCH"
    case downgrade = "DOWNGRADE_REFUSED"
    case untrusted = "UNTRUSTED_REQUEST"
    case intermediaryUnverified = "INTERMEDIARY_UNVERIFIED"
    case denied = "DENIED"
    case liveUnavailable = "LIVE_OPERATION_UNAVAILABLE"
    case storage = "STORAGE_FAILURE"
}

public enum FullFeature: String, CaseIterable, Sendable {
    case issuers, peer, agePredicate, payment, browser, secondDevice, migration
}

public enum FullIssuer: String, CaseIterable, Codable, Sendable {
    case membershipA = "synthetic-membership-a"
    case membershipB = "synthetic-membership-b"
    case crossBorder = "synthetic-foreign-issuer"

    public var authority: String {
        self == .crossBorder ? "matching.source.bg-open-wallet.test" : "membership.issuer.bg-open-wallet.test"
    }

    public var country: String { self == .crossBorder ? "EU" : "BG" }
    public var localizationKey: String { "issuer." + rawValue }

    public static func admitted(by catalogue: AdmittedCatalogueSnapshot) -> [Self] {
        allCases.filter {
            $0 == .crossBorder ? catalogue.sourceProfiles.contains("MATCHING_SOURCE") :
                catalogue.membershipIssuer == "https://\($0.authority)"
        }
    }
}

public enum MembershipMode: String, CaseIterable, Codable, Sendable {
    case immediate = "IMMEDIATE"
    case deferred = "DEFERRED"
    case batch = "BATCH"
    case reissue = "USER_REISSUANCE"
}

public struct MembershipProgress: Equatable, Sendable {
    public let reference: String
    public let issuer: FullIssuer
    public let pending: Bool
    public let count: Int
    public let nextPollAt: Date?
    public let authorizationExpiresAt: Date?

    init(reference: String, issuer: FullIssuer, pending: Bool, count: Int, nextPollAt: Date? = nil,
         authorizationExpiresAt: Date? = nil) {
        self.reference = reference
        self.issuer = issuer
        self.pending = pending
        self.count = count
        self.nextPollAt = nextPollAt
        self.authorizationExpiresAt = authorizationExpiresAt
    }
}

public struct WalletUnitSummary: Equatable, Codable, Sendable, Identifiable {
    public let id: String
    public let keyDigest: String
    public let keyReference: String?

    init(id: String, keyDigest: String, keyReference: String? = nil) {
        self.id = id
        self.keyDigest = keyDigest
        self.keyReference = keyReference
    }
}

public struct SecondDeviceEnrollment: Equatable, Sendable {
    public let challenge: String
    public let expires: Date
}

struct SecondDeviceFlow {
    private var pending: SecondDeviceEnrollment?
    var pendingChallenge: String? { pending?.challenge }

    mutating func begin(units: [WalletUnitSummary], now: Date) throws -> SecondDeviceEnrollment {
        guard units.count < 2 else { throw WalletIssue.maxUnits }
        let next = SecondDeviceEnrollment(challenge: try walletReference(), expires: now.addingTimeInterval(120))
        pending = next
        return next
    }

    mutating func finish(_ challenge: String, units: [WalletUnitSummary], keyDigest: String,
                         independentRecovery: Bool, now: Date) throws -> WalletUnitSummary {
        guard units.count < 2 else { throw WalletIssue.maxUnits }
        guard !units.contains(where: { $0.keyDigest == keyDigest }) else { throw WalletIssue.cloningForbidden }
        guard independentRecovery, let pending, pending.challenge == challenge, now < pending.expires
        else { throw WalletIssue.recoveryRequired }
        try requireDigest(keyDigest, field: "second unit key")
        self.pending = nil
        return WalletUnitSummary(id: try walletReference(), keyDigest: keyDigest)
    }

    mutating func cancel() { pending = nil }
}

public enum PeerTrust: String, CaseIterable, Sendable { case current, untrusted, revoked }

public struct PeerEngagement: Equatable, Sendable {
    public let qrURI: String
    public let expires: Date
}

public struct PeerDisclosure: Equatable, Sendable {
    public let ageOver18: Bool
    public let encryptedResponse: Data?
    let holderProof: PeerAgeHolderProof?

    init(ageOver18: Bool, encryptedResponse: Data? = nil, holderProof: PeerAgeHolderProof? = nil) {
        self.ageOver18 = ageOver18
        self.encryptedResponse = encryptedResponse
        self.holderProof = holderProof
    }
}

struct PeerAgeHolderProof: Equatable, Sendable {
    let attestation: Data
    let publicKey: WalletECPublicKey
    let signature: Data

    static func message(qrURI: String, attestation: Data) throws -> Data {
        try CanonicalJSON.encode([
            "domain": "BGOW_PEER_AGE_HOLDER_V1",
            "age_over_18": true,
            "engagement_sha256": WalletEncoding.sha256Hex(Data(qrURI.utf8)),
            "credential_sha256": WalletEncoding.sha256Hex(attestation),
        ] as [String: Any])
    }

    func verify(qrURI: String) throws {
        let message = try Self.message(qrURI: qrURI, attestation: attestation)
        guard WalletECDSA.verifyDER(signature, data: message, publicKey: publicKey)
        else { throw WalletIssue.invalidSignature }
    }

    var cbor: Data {
        CborEncoding.map([
            (CborEncoding.text("credential"), CborEncoding.bytes(attestation)),
            (CborEncoding.text("public_key_spki_der"), CborEncoding.bytes(publicKey.spkiDER)),
            (CborEncoding.text("proof_signature"), CborEncoding.bytes(signature)),
        ])
    }
}

struct PeerFlow {
    private var holder: (engagement: WalletOwnedMdocEngagement, expiry: Date)?
    private var reader: (engagement: String, expiry: Int)?
    private let fixtureKey: WalletECDSAKey
    private let statusKey: WalletECDSAKey
    private var verifierUses: [Date] = []

    init() throws {
        fixtureKey = try WalletECDSA.generate()
        statusKey = try WalletECDSA.generate()
    }

    mutating func start(now: Date) throws -> PeerEngagement {
        let engagement = try WalletOwnedMdocEngagement.start()
        let expiry = now.addingTimeInterval(120)
        holder = (engagement, expiry)
        return PeerEngagement(qrURI: engagement.qrURI, expires: expiry)
    }

    mutating func authorize(qrURI: String, trust: PeerTrust, consent: Bool, clock: () -> Date,
                            makeHolderProof: (() throws -> PeerAgeHolderProof)? = nil) throws -> PeerDisclosure? {
        guard let current = holder, current.engagement.qrURI == qrURI else { throw WalletIssue.replay }
        holder = nil
        let now = clock()
        guard now < current.expiry else { throw WalletIssue.requestExpired }
        let digest = try WalletEncoding.sha256Hex(Data(qrURI.utf8))
        var status = try issueStatus(trust, binding: digest, now: now)
        defer { status.eraseWalletBytes() }
        try verifyStatus(status, binding: digest, now: now)
        guard consent else { return nil }
        let peer = try WalletECDSA.generate()
        let session = try current.engagement.establish(readerSessionPublicKey: peer.publicKey)
        let proof = try makeHolderProof?()
        try proof?.verify(qrURI: qrURI)
        try Task.checkCancellation()
        guard clock() < current.expiry else { throw WalletIssue.requestExpired }
        var fields = [(CborEncoding.text("age_over_18"), Data([0xf5]))]
        if let proof { fields.append((CborEncoding.text("holder_proof"), proof.cbor)) }
        var message = CborEncoding.map(fields)
        defer { message.eraseWalletBytes() }
        let response = try session.encryptDeviceResponse(message)
        return PeerDisclosure(ageOver18: true, encryptedResponse: response.encoded, holderProof: proof)
    }

    mutating func fixture(trust: PeerTrust, now: Date) throws -> Data {
        guard verifierUses.allSatisfy({ $0 <= now }) else { throw WalletIssue.quotaExceeded }
        verifierUses.removeAll { $0 <= now.addingTimeInterval(-604_800) }
        guard verifierUses.count < 50,
              verifierUses.filter({ $0 > now.addingTimeInterval(-86_400) }).count < 20,
              verifierUses.filter({ $0 > now.addingTimeInterval(-3_600) }).count < 5
        else { throw WalletIssue.quotaExceeded }
        let engagement = try WalletOwnedMdocEngagement.start().qrURI
        let expiry = Int(now.timeIntervalSince1970) + 60
        let digest = try WalletEncoding.sha256Hex(Data(engagement.utf8))
        var response = try WalletFixtureJWS.sign(type: "synthetic-ts9-peer-response", claims: [
            "engagement": engagement, "claim": "age_over_18", "value": "true", "exp": expiry,
        ], key: fixtureKey)
        defer { response.eraseWalletBytes() }
        var status = try issueStatus(trust, binding: digest, now: now)
        defer { status.eraseWalletBytes() }
        let packet = try CanonicalJSON.encode(["engagement": engagement,
                                               "status": String(decoding: status, as: UTF8.self),
                                               "response": String(decoding: response, as: UTF8.self)])
        reader = (engagement, expiry)
        verifierUses.append(now)
        return packet
    }

    mutating func verify(_ bytes: inout Data, now: Date) throws -> PeerDisclosure {
        defer { bytes.eraseWalletBytes() }
        guard let current = reader else { throw WalletIssue.replay }
        reader = nil
        guard (1...4_096).contains(bytes.count), now.timeIntervalSince1970 < Double(current.expiry)
        else { throw WalletIssue.requestExpired }
        let fields = try CanonicalJSON.parseObject(bytes, field: "peer envelope")
        guard Set(fields.keys) == ["engagement", "status", "response"], fields["engagement"] as? String == current.engagement
        else { throw WalletIssue.invalidEngagement }
        var status = try Data(CanonicalJSON.string(fields, "status").utf8)
        var response = try Data(CanonicalJSON.string(fields, "response").utf8)
        defer { status.eraseWalletBytes(); response.eraseWalletBytes() }
        let digest = try WalletEncoding.sha256Hex(Data(current.engagement.utf8))
        try verifyStatus(status, binding: digest, now: now)
        let body = try WalletFixtureJWS.verify(response, type: "synthetic-ts9-peer-response", key: fixtureKey.publicKey)
        guard Set(body.keys) == ["engagement", "claim", "value", "exp"],
              body["engagement"] as? String == current.engagement,
              body["claim"] as? String == "age_over_18", body["value"] as? String == "true",
              try CanonicalJSON.integer(body, "exp") == current.expiry
        else { throw WalletIssue.invalidEngagement }
        return PeerDisclosure(ageOver18: true)
    }

    mutating func clear() { holder = nil; reader = nil }

    private func issueStatus(_ trust: PeerTrust, binding: String, now: Date) throws -> Data {
        try WalletFixtureJWS.sign(type: "synthetic-ts9-unit-status", claims: [
            "unit": fixtureKey.publicKey.rfc7638Thumbprint, "binding": binding, "status": trust.rawValue.uppercased(),
            "exp": Int(now.timeIntervalSince1970) + 60,
        ], key: trust == .untrusted ? WalletECDSA.generate() : statusKey)
    }

    private func verifyStatus(_ status: Data, binding: String, now: Date) throws {
        guard let claims = try? WalletFixtureJWS.verify(status, type: "synthetic-ts9-unit-status", key: statusKey.publicKey),
              Set(claims.keys) == ["unit", "binding", "status", "exp"],
              try claims["unit"] as? String == fixtureKey.publicKey.rfc7638Thumbprint,
              claims["binding"] as? String == binding, try CanonicalJSON.integer(claims, "exp") > Int(now.timeIntervalSince1970)
        else { throw WalletIssue.peerUntrusted }
        if claims["status"] as? String == "REVOKED" { throw WalletIssue.peerRevoked }
        guard claims["status"] as? String == "CURRENT" else { throw WalletIssue.peerUntrusted }
    }
}

public struct AgePredicateRequest: Equatable, Sendable {
    public static let name = "AgeAtLeast18V1"
    public static let claim = "age_at_least_18_v1"
    public static let profile = "bg.openwallet.zkp.age-over-18.mdoc"

    public let id: String
    public let expires: Date
}

public struct AgePredicateProof: Equatable, Sendable {
    public let predicate: String
    public let satisfied: Bool
    public let demoFixture: Bool
}

struct AgePredicateFlow {
    private var request: AgePredicateRequest?

    mutating func begin(available: Int, now: Date) throws -> AgePredicateRequest {
        guard available > 0 else { throw WalletIssue.predicateReplay }
        let next = AgePredicateRequest(id: try walletReference(), expires: now.addingTimeInterval(120))
        request = next
        return next
    }

    mutating func finish(id: String, consent: Bool, available: Int, now: Date,
                         prove: (AgePredicateRequest) throws -> Void) throws -> AgePredicateProof? {
        guard let request, request.id == id else { throw WalletIssue.predicateReplay }
        self.request = nil
        guard now < request.expires else { throw WalletIssue.requestExpired }
        guard consent else { return nil }
        guard available > 0 else { throw WalletIssue.predicateReplay }
        try prove(request)
        return AgePredicateProof(predicate: AgePredicateRequest.name, satisfied: true, demoFixture: true)
    }

    mutating func clear() { request = nil }
}

public enum PaymentType: String, CaseIterable, Sendable {
    case payment = "urn:eudi:sca:payment:1"
    case loginRisk = "urn:eudi:sca:login_risk_transaction:1"
    case accountAccess = "urn:eudi:sca:account_access:1"
    case eMandate = "urn:eudi:sca:emandate:1"
}

public enum PaymentScenario: String, CaseIterable, Sendable { case signed, unsigned, invalidSignature }
public enum PaymentStatus: String, CaseIterable, Sendable { case current, stale, unknown }
public enum PaymentDeviceAuthKind: String, CaseIterable, Codable, Sendable {
    case biometric
    case deviceCredential

    public var amr: [String] {
        switch self {
        case .biometric: ["pop", "bio"]
        case .deviceCredential: ["pop", "pin"]
        }
    }
}

public enum PaymentAuthEvaluationResult<Context> {
    case succeeded(Context)
    case fallbackToPasscode
    case cancelled
    case failed
}

public enum PaymentDeviceAuthPolicy {
    public static func authenticate<Context>(
        isolation: isolated (any Actor)? = #isolation,
        biometricsReady: Bool,
        deviceCredentialReady: Bool,
        evaluateBiometrics: () async throws -> PaymentAuthEvaluationResult<Context>,
        evaluateDeviceCredential: () async throws -> PaymentAuthEvaluationResult<Context>
    ) async throws -> (authKind: PaymentDeviceAuthKind, context: Context) {
        if biometricsReady {
            switch try await evaluateBiometrics() {
            case let .succeeded(context):
                return (.biometric, context)
            case .fallbackToPasscode:
                guard deviceCredentialReady else { throw WalletIssue.reauthentication }
                switch try await evaluateDeviceCredential() {
                case let .succeeded(fallbackContext):
                    return (.deviceCredential, fallbackContext)
                case .cancelled:
                    throw CancellationError()
                case .fallbackToPasscode, .failed:
                    throw WalletIssue.reauthentication
                }
            case .cancelled:
                throw CancellationError()
            case .failed:
                throw WalletIssue.reauthentication
            }
        }
        guard deviceCredentialReady else { throw WalletIssue.reauthentication }
        switch try await evaluateDeviceCredential() {
        case let .succeeded(context):
            return (.deviceCredential, context)
        case .cancelled:
            throw CancellationError()
        case .fallbackToPasscode, .failed:
            throw WalletIssue.reauthentication
        }
    }
}
public enum PaymentOutcome: Equatable, Sendable {
    case walletAuthenticated, verifierAccepted, verifierRefused(PaymentStatus)
}

public struct PaymentReview: Equatable, Sendable {
    public let id: String
    public let type: PaymentType
    public let fields: [String: String]
    public let unsigned: Bool
    public let expires: Date

    public func localizationKey(forField name: String) -> String? {
        switch (name, fields[name]) {
        case ("action", "new_device_login"): "payment.value.new_device_login"
        case ("recurrence.frequency", "MNTH"): "payment.value.MNTH"
        case ("service", "Synthetic Banking"): "payment.value.banking"
        case ("description", "Read synthetic account balances"): "payment.value.readBalances"
        case ("purpose", "Recurring civic services"): "payment.value.recurringServices"
        case ("payee.name", "Synthetic Civic Services"): "payment.value.civicServices"
        case ("aisp.legal_name", "Synthetic Account Services"): "payment.value.accountServices"
        case ("aisp.brand_name", "Account Demo"): "payment.value.accountDemo"
        default: nil
        }
    }
}

public struct PaymentAuthorization: Equatable, Sendable {
    public let reviewID: String
    public let authKind: PaymentDeviceAuthKind
    let token: Data
    public var outcome: PaymentOutcome { .walletAuthenticated }

    init(reviewID: String, authKind: PaymentDeviceAuthKind = .deviceCredential, token: Data) {
        self.reviewID = reviewID
        self.authKind = authKind
        self.token = token
    }
}

struct PaymentFlow {
    static let fixturePIN = "482619"
    private let issuer: WalletECDSAKey
    private let possession: WalletECDSAKey
    private let encryptionKey: Data
    private var transactionHash: String?
    private var review: PaymentReview?
    private var nonce: String?
    private var response: PaymentAuthorization?

    var possessionPublicKey: WalletECPublicKey { possession.publicKey }
    var pendingTransactionHash: String? { transactionHash }

    init() throws {
        issuer = try WalletECDSA.generate()
        possession = try WalletECDSA.generate()
        var random = OSRandomOctets()
        encryptionKey = try random.next(count: 32)
    }

    mutating func begin(_ type: PaymentType, scenario: PaymentScenario, now: Date) throws -> PaymentReview {
        clear()
        let id = try walletReference()
        let nonce = try walletReference()
        let expires = Date(timeIntervalSince1970: Double(Int(now.timeIntervalSince1970) + 120))
        let (payload, fields) = Self.fixture(type, id: id)
        let claims: [String: Any] = [
            "aud": syntheticFullProfile, "nonce": nonce, "exp": Int(expires.timeIntervalSince1970),
            "enc": "A256GCM", "category": "sca", "response_mode": "direct_post.jwt",
            "locales": ["bg", "en"], "policy": ["sca_authentication"], "type": type.rawValue, "payload": payload,
        ]
        let expected = try CanonicalJSON.encode(claims)
        var packet = try scenario == .unsigned ? expected : WalletFixtureJWS.sign(
            type: "oauth-authz-req+jwt", claims: claims, key: scenario == .signed ? issuer : WalletECDSA.generate()
        )
        defer { packet.eraseWalletBytes() }
        var random = OSRandomOctets()
        let iv = try random.next(count: 12)
        let aad = Data(syntheticFullProfile.utf8)
        let (ciphertext, tag) = try WalletCrypto.aesGCMEncrypt(key: encryptionKey, iv: iv, aad: aad, plaintext: packet)
        var opened = try WalletCrypto.aesGCMDecrypt(key: encryptionKey, iv: iv, aad: aad, ciphertext: ciphertext, tag: tag)
        defer { opened.eraseWalletBytes() }
        let verified = try scenario == .unsigned ? CanonicalJSON.parseObject(opened, field: "unsigned SCA request") :
            WalletFixtureJWS.verify(opened, type: "oauth-authz-req+jwt", key: issuer.publicKey)
        guard try CanonicalJSON.encode(verified) == expected else { throw WalletIssue.alteredPayment }
        transactionHash = try WalletEncoding.base64URL(WalletCrypto.sha256(
            CanonicalJSON.encode(["type": type.rawValue, "payload": payload])
        ))
        let next = PaymentReview(id: id, type: type, fields: fields, unsigned: scenario == .unsigned, expires: expires)
        review = next
        self.nonce = nonce
        return next
    }

    static let pinPBKDF2Iterations = 600_000
    static let legacyPINPBKDF2Iterations = 100_000

    static func isValidPIN(_ pin: Data) -> Bool {
        pin.count == 6 && pin.allSatisfy { $0 >= 0x30 && $0 <= 0x39 }
    }

    static func verifyPIN(_ supplied: Data, storedHash: StoredPINHash?, now: Date, failures: [Date],
                          commitFailures: ([Date]) throws -> Void) throws {
        let recentFailures = failures.filter { $0 > now.addingTimeInterval(-600) }
        guard recentFailures.count < 5 else { throw WalletIssue.pinLocked }
        let matched: Bool
        if let storedHash {
            var derived = try WalletCrypto.pbkdf2SHA256(password: supplied, salt: storedHash.salt,
                                                        iterations: storedHash.iterations, bytes: 32)
            defer { derived.eraseWalletBytes() }
            matched = derived.count == storedHash.hash.count &&
                zip(derived, storedHash.hash).reduce(UInt8(0), { $0 | ($1.0 ^ $1.1) }) == 0
        } else {
            let expected = Data(Self.fixturePIN.utf8)
            matched = supplied.count == expected.count &&
                zip(supplied, expected).reduce(UInt8(0), { $0 | ($1.0 ^ $1.1) }) == 0
        }
        guard matched else {
            try commitFailures(recentFailures + [now])
            throw WalletIssue.missingFactor
        }
        if !recentFailures.isEmpty {
            try commitFailures([])
        }
    }

    static func configurePIN(currentPIN: inout Data?, newPIN: inout Data, storedHash: StoredPINHash?,
                             now: Date, failures: [Date],
                             commitFailures: ([Date]) throws -> Void) throws -> StoredPINHash {
        defer {
            currentPIN?.eraseWalletBytes()
            newPIN.eraseWalletBytes()
        }
        let recentFailures = failures.filter { $0 > now.addingTimeInterval(-600) }
        guard recentFailures.count < 5 else { throw WalletIssue.pinLocked }
        guard isValidPIN(newPIN) else { throw WalletIssue.missingFactor }
        if let storedHash {
            guard let suppliedCurrent = currentPIN else { throw WalletIssue.missingFactor }
            try verifyPIN(suppliedCurrent, storedHash: storedHash, now: now, failures: failures, commitFailures: commitFailures)
        }
        var random = OSRandomOctets()
        let salt = try random.next(count: 16)
        let hash = try WalletCrypto.pbkdf2SHA256(password: newPIN, salt: salt, iterations: pinPBKDF2Iterations, bytes: 32)
        return StoredPINHash(salt: salt, hash: hash, iterations: pinPBKDF2Iterations)
    }

    mutating func authorize(_ supplied: PaymentReview, hasPossession: Bool, pin: inout Data,
                            unsignedConfirmed: Bool, now: Date, failures: [Date],
                            storedPINHash: StoredPINHash? = nil,
                            commitFailures: ([Date]) throws -> Void) throws -> PaymentAuthorization {
        defer { pin.eraseWalletBytes() }
        guard let review, let nonce, let transactionHash, now < review.expires else { clear(); throw WalletIssue.requestExpired }
        guard review == supplied else { clear(); throw WalletIssue.alteredPayment }
        guard !review.unsigned || unsignedConfirmed else { throw WalletIssue.unsignedConfirmation }
        guard hasPossession else { throw WalletIssue.missingFactor }
        do {
            try Self.verifyPIN(pin, storedHash: storedPINHash, now: now, failures: failures, commitFailures: commitFailures)
        } catch WalletIssue.pinLocked {
            clear()
            throw WalletIssue.pinLocked
        }
        let token = try WalletFixtureJWS.sign(type: "kb+jwt", claims: [
            "aud": "https://payment.rp.bg-open-wallet.test", "nonce": nonce, "response_mode": "direct_post.jwt",
            "jti": walletReference(), "amr": PaymentDeviceAuthKind.deviceCredential.amr, "transaction_id": review.id,
            "transaction_data_hashes": [transactionHash], "exp": Int(review.expires.timeIntervalSince1970),
        ], key: possession)
        let authorization = PaymentAuthorization(reviewID: review.id, authKind: .deviceCredential, token: token)
        self.review = nil
        self.nonce = nil
        self.transactionHash = nil
        response = authorization
        return authorization
    }

    mutating func confirmPaymentWithDevice(
        _ supplied: PaymentReview,
        authKind: PaymentDeviceAuthKind,
        hasPossession: Bool,
        unsignedConfirmed: Bool,
        now: Date
    ) throws -> PaymentAuthorization {
        guard let review, let nonce, let transactionHash, now < review.expires else {
            clear()
            throw WalletIssue.requestExpired
        }
        guard review == supplied else {
            clear()
            throw WalletIssue.alteredPayment
        }
        guard !review.unsigned || unsignedConfirmed else { throw WalletIssue.unsignedConfirmation }
        guard hasPossession else { throw WalletIssue.missingFactor }
        let token = try WalletFixtureJWS.sign(type: "kb+jwt", claims: [
            "aud": "https://payment.rp.bg-open-wallet.test",
            "nonce": nonce,
            "response_mode": "direct_post.jwt",
            "jti": walletReference(),
            "amr": authKind.amr,
            "transaction_id": review.id,
            "transaction_data_hashes": [transactionHash],
            "exp": Int(review.expires.timeIntervalSince1970),
        ], key: possession)
        let authorization = PaymentAuthorization(reviewID: review.id, authKind: authKind, token: token)
        self.review = nil
        self.nonce = nil
        self.transactionHash = nil
        response = authorization
        return authorization
    }

    mutating func accept(_ authorization: PaymentAuthorization, status: PaymentStatus, replay: [String: Date],
                         now: Date, commit: ([String: Date]) throws -> Void) throws -> PaymentOutcome {
        let body = try WalletFixtureJWS.verify(authorization.token, type: "kb+jwt", key: possession.publicKey)
        let jti = try CanonicalJSON.string(body, "jti")
        let amr = try CanonicalJSON.strings(body, "amr")
        guard amr == PaymentDeviceAuthKind.biometric.amr || amr == PaymentDeviceAuthKind.deviceCredential.amr,
              amr == authorization.authKind.amr,
              body["transaction_id"] as? String == authorization.reviewID
        else { throw WalletIssue.invalidSignature }
        let marker = try WalletEncoding.sha256Hex(Data(jti.utf8))
        if let used = replay[marker], used > now { throw WalletIssue.duplicateJTI }
        guard response == authorization, try CanonicalJSON.integer(body, "exp") > Int(now.timeIntervalSince1970)
        else { throw WalletIssue.requestExpired }
        var next = replay.filter { $0.value > now }
        next[marker] = now.addingTimeInterval(86_400)
        try commit(next)
        response = nil
        return status == .current ? .verifierAccepted : .verifierRefused(status)
    }

    mutating func cancel(reviewID: String) -> Bool {
        guard review?.id == reviewID else { return false }
        clear()
        return true
    }

    mutating func clear() { review = nil; nonce = nil; transactionHash = nil; response = nil }

    private static func fixture(_ type: PaymentType, id: String) -> ([String: Any], [String: String]) {
        let payee = ["name": "Synthetic Civic Services", "id": "BG00TEST00000000000000"]
        let payment: [String: Any] = ["transaction_id": id, "payee": payee, "amount": 25, "currency": "EUR"]
        let paymentFields = ["payee.name": payee["name"] ?? "", "payee.id": payee["id"] ?? "", "amount": "25", "currency": "EUR"]
        switch type {
        case .payment: return (payment, paymentFields)
        case .loginRisk:
            let fields = ["service": "Synthetic Banking", "action": "new_device_login"]
            return (fields.merging(["transaction_id": id]) { base, _ in base }, fields)
        case .accountAccess:
            let aisp = ["legal_name": "Synthetic Account Services", "brand_name": "Account Demo",
                        "domain_name": "payment.rp.bg-open-wallet.test"]
            let description = "Read synthetic account balances"
            var fields = Dictionary(uniqueKeysWithValues: aisp.map { ("aisp." + $0.key, $0.value) })
            fields["description"] = description
            return (["transaction_id": id, "aisp": aisp, "description": description], fields)
        case .eMandate:
            let reference = "SYN-MANDATE-01"
            let purpose = "Recurring civic services"
            let nested = payment.merging(["recurrence": ["frequency": "MNTH"]]) { base, _ in base }
            let fields = paymentFields.merging(["reference_number": reference, "purpose": purpose, "recurrence.frequency": "MNTH"]) {
                base, _ in base
            }
            return (["transaction_id": id, "reference_number": reference, "purpose": purpose, "payment_payload": nested], fields)
        }
    }
}

public enum DisclosureScenario: String, CaseIterable, Sendable {
    case standard, mdlCarRental, ehicHealthcare, proximity, outsideRegistration, excessiveRetention, downgrade, untrusted, browser, intermediaryMismatch
}

public struct BrowserIntermediary: Equatable, Sendable {
    public let browserOrigin: String
    public let name: String
    public let authority: String
    public let purpose: String
    public let relyingPartyClaims: Set<String>
    public let intermediaryClaims: Set<String>

    public init(browserOrigin: String, name: String, authority: String, purpose: String,
                relyingPartyClaims: Set<String>, intermediaryClaims: Set<String>) {
        self.browserOrigin = browserOrigin
        self.name = name
        self.authority = authority
        self.purpose = purpose
        self.relyingPartyClaims = relyingPartyClaims
        self.intermediaryClaims = intermediaryClaims
    }
}

public struct WalletConsent: Equatable, Sendable {
    public let id: String
    public let relyingParty: String
    public let purpose: String
    public let controller: String
    public let recipients: [String]
    public let retentionSeconds: Int
    public let lawfulBasis: String?
    public let claims: [String: DisclosureValue]
    public let intermediary: BrowserIntermediary?
    public let expires: Date
    public let credentialExpiresAt: Date

    public init(id: String, relyingParty: String, purpose: String, controller: String, recipients: [String],
                retentionSeconds: Int, lawfulBasis: String? = nil, claims: [String: DisclosureValue],
                intermediary: BrowserIntermediary?, expires: Date, credentialExpiresAt: Date) throws {
        guard !id.isEmpty, !relyingParty.isEmpty, !purpose.isEmpty, !controller.isEmpty,
              !recipients.isEmpty, recipients.allSatisfy({ !$0.isEmpty }), retentionSeconds >= 0,
              !claims.isEmpty, claims.keys.allSatisfy({ !$0.isEmpty }),
              expires.timeIntervalSinceReferenceDate.isFinite, credentialExpiresAt.timeIntervalSinceReferenceDate.isFinite
        else { throw WalletIssue.invalidTransition }
        if let intermediary {
            guard intermediary.relyingPartyClaims == Set(claims.keys), intermediary.intermediaryClaims.isEmpty
            else { throw WalletIssue.intermediaryUnverified }
        }
        self.id = id
        self.relyingParty = relyingParty
        self.purpose = purpose
        self.controller = controller
        self.recipients = recipients
        self.retentionSeconds = retentionSeconds
        self.lawfulBasis = lawfulBasis
        self.claims = claims
        self.intermediary = intermediary
        self.expires = expires
        self.credentialExpiresAt = credentialExpiresAt
    }

    func isCurrent(at date: Date) -> Bool { date < expires && date < credentialExpiresAt }
}

public struct DisclosureSelection: Equatable, Sendable {
    public let required: Set<String>
    public private(set) var selected: Set<String> = []

    public init(required: Set<String>) { self.required = required }

    public var allows: Bool { !required.isEmpty && selected == required }

    public mutating func set(_ claim: String, selected enabled: Bool) {
        guard required.contains(claim) else { return }
        if enabled { selected.insert(claim) } else { selected.remove(claim) }
    }
}

func walletReference() throws -> String {
    var random = OSRandomOctets()
    return WalletEncoding.base64URL(try random.next(count: 16))
}

enum WalletFixtureJWS {
    static func sign(type: String, claims: [String: Any], key: WalletECDSAKey, kid: String? = nil) throws -> Data {
        try sign(type: type, claims: claims, kid: kid) { try WalletECDSA.signRaw($0, with: key) }
    }

    static func sign(type: String, claims: [String: Any], kid: String? = nil, signRaw: (Data) throws -> Data) throws -> Data {
        var header = ["alg": "ES256", "typ": type]
        if let kid { header["kid"] = kid }
        let wire = try [CanonicalJSON.encode(header), CanonicalJSON.encode(claims)]
            .map(WalletEncoding.base64URL).joined(separator: ".")
        let signature = try signRaw(Data(wire.utf8))
        return Data((wire + "." + WalletEncoding.base64URL(signature)).utf8)
    }

    static func verify(_ bytes: Data, type: String, key: WalletECPublicKey, kid: String? = nil) throws -> [String: Any] {
        guard (1...65_536).contains(bytes.count), let text = String(data: bytes, encoding: .ascii)
        else { throw WalletIssue.invalidSignature }
        let segments = text.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        guard segments.count == 3,
              let signature = try? WalletEncoding.decodeBase64URL(segments[2], field: "signature"),
              WalletECDSA.verifyRaw(signature, data: Data("\(segments[0]).\(segments[1])".utf8), publicKey: key)
        else { throw WalletIssue.invalidSignature }
        let header = try CanonicalJSON.parseObject(WalletEncoding.decodeBase64URL(segments[0], field: "protected"), field: "protected")
        let fields: Set<String> = kid == nil ? ["alg", "typ"] : ["alg", "typ", "kid"]
        guard Set(header.keys) == fields, header["alg"] as? String == "ES256", header["typ"] as? String == type,
              header["kid"] as? String == kid
        else { throw WalletIssue.invalidSignature }
        return try CanonicalJSON.parseObject(WalletEncoding.decodeBase64URL(segments[1], field: "payload"), field: "payload")
    }
}
