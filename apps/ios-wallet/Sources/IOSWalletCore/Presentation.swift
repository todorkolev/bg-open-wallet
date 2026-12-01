import Foundation

public enum OnlinePresentationState: CaseIterable, Sendable { case requestFetched, authorized, responded, terminated }
public enum PresentationFetchStatus: Int, CaseIterable, Sendable { case ok = 200, gone = 410 }
public enum DisclosureValueKind: CaseIterable, Sendable { case text, boolean }
public enum ProximityTransport: CaseIterable, Sendable { case qrBLEGATT, nfc, wifiAware, bleL2CAP, reverseRetrieval }

public enum DisclosureValue: Equatable, Sendable {
    case text(String)
    case boolean(Bool)

    public var kind: DisclosureValueKind {
        switch self { case .text: .text; case .boolean: .boolean }
    }

    public func displayValue(locale: WalletLocale) -> String {
        switch self {
        case let .text(value): value
        case .boolean(true): locale == .bg ? "Да" : "Yes"
        case .boolean(false): locale == .bg ? "Не" : "No"
        }
    }

    fileprivate func canonicalValue() -> [String: Any] {
        switch self {
        case let .text(value): ["kind": "TEXT", "value": value]
        case let .boolean(value): ["kind": "BOOLEAN", "value": value]
        }
    }
}

/// Formats and transliterates credential claim values for UI display while keeping
/// the underlying credential claims in their canonical source spelling (Bulgarian Cyrillic).
public enum WalletClaimDisplay {
    private static let englishTranslations: [String: String] = [
        "София, България": "Sofia, Bulgaria",
        "гр. София, бул. Витоша 1": "bul. Vitosha 1, Sofia",
        "МВР София": "Ministry of Interior — Sofia",
    ]

    public static func format(name: String, value: DisclosureValue, locale: WalletLocale) -> String {
        switch value {
        case let .boolean(flag):
            return flag ? (locale == .bg ? "Да" : "Yes") : (locale == .bg ? "Не" : "No")
        case let .text(raw):
            if name == "sex" {
                switch raw {
                case "M": return locale == .bg ? "Мъж" : "Male"
                case "F": return locale == .bg ? "Жена" : "Female"
                default: return raw
                }
            }
            if name == "authentic_source", raw == "BG-NHIF-1000" {
                return locale == .bg ? "1000 · НЗОК" : "1000 · NHIF"
            }
            guard locale == .en else { return raw }
            if let translated = englishTranslations[raw] {
                return translated
            }
            if raw.unicodeScalars.contains(where: { (0x0400...0x04FF).contains($0.value) }) {
                return transliterateBulgarian(raw)
            }
            return raw
        }
    }

    /// Official Bulgarian Transliteration Act (Закон за транслитерацията).
    public static func transliterateBulgarian(_ input: String) -> String {
        let chars = Array(input)
        var result = ""
        result.reserveCapacity(chars.count * 2)
        var index = 0
        while index < chars.count {
            let current = chars[index]
            let next: Character? = (index + 1 < chars.count) ? chars[index + 1] : nil
            let afterNext: Character? = (index + 2 < chars.count) ? chars[index + 2] : nil
            let atWordEnd = afterNext == nil || !afterNext!.isLetter
            // Article 5: word-final "ия" -> "ia"
            if atWordEnd, let next {
                if current == "и" && next == "я" {
                    result.append("ia")
                    index += 2
                    continue
                }
                if current == "И" && next == "Я" {
                    result.append("IA")
                    index += 2
                    continue
                }
                if current == "И" && next == "я" {
                    result.append("Ia")
                    index += 2
                    continue
                }
            }
            let uppercaseWord = current.isUppercase && (next?.isUppercase == true)
            switch current {
            case "А": result.append("A")
            case "а": result.append("a")
            case "Б": result.append("B")
            case "б": result.append("b")
            case "В": result.append("V")
            case "в": result.append("v")
            case "Г": result.append("G")
            case "г": result.append("g")
            case "Д": result.append("D")
            case "д": result.append("d")
            case "Е": result.append("E")
            case "е": result.append("e")
            case "Ж": result.append(uppercaseWord ? "ZH" : "Zh")
            case "ж": result.append("zh")
            case "З": result.append("Z")
            case "з": result.append("z")
            case "И": result.append("I")
            case "и": result.append("i")
            case "Й": result.append("Y")
            case "й": result.append("y")
            case "К": result.append("K")
            case "к": result.append("k")
            case "Л": result.append("L")
            case "л": result.append("l")
            case "М": result.append("M")
            case "м": result.append("m")
            case "Н": result.append("N")
            case "н": result.append("n")
            case "О": result.append("O")
            case "о": result.append("o")
            case "П": result.append("P")
            case "п": result.append("p")
            case "Р": result.append("R")
            case "р": result.append("r")
            case "С": result.append("S")
            case "с": result.append("s")
            case "Т": result.append("T")
            case "т": result.append("t")
            case "У": result.append("U")
            case "у": result.append("u")
            case "Ф": result.append("F")
            case "ф": result.append("f")
            case "Х": result.append("H")
            case "х": result.append("h")
            case "Ц": result.append(uppercaseWord ? "TS" : "Ts")
            case "ц": result.append("ts")
            case "Ч": result.append(uppercaseWord ? "CH" : "Ch")
            case "ч": result.append("ch")
            case "Ш": result.append(uppercaseWord ? "SH" : "Sh")
            case "ш": result.append("sh")
            case "Щ": result.append(uppercaseWord ? "SHT" : "Sht")
            case "щ": result.append("sht")
            case "Ъ": result.append("A")
            case "ъ": result.append("a")
            case "Ь": result.append("Y")
            case "ь": result.append("y")
            case "Ю": result.append(uppercaseWord ? "YU" : "Yu")
            case "ю": result.append("yu")
            case "Я": result.append(uppercaseWord ? "YA" : "Ya")
            case "я": result.append("ya")
            default: result.append(current)
            }
            index += 1
        }
        return result
    }
}

public struct LocalDisclosureCache {
    public let activationReceipt: PIDPairActivationReceipt
    public let signedPolicyDigest: String
    public let attributes: [String: DisclosureValue]
    public let signerPublicKey: WalletECPublicKey
    public let detachedSignature: Data

    public static func issue(
        activationReceipt: PIDPairActivationReceipt,
        signedPolicyDigest: String,
        attributes: [String: DisclosureValue],
        signingKey: WalletECDSAKey
    ) throws -> LocalDisclosureCache {
        let payload = try signedPayload(
            activationReceipt: activationReceipt, signedPolicyDigest: signedPolicyDigest, attributes: attributes
        )
        return try LocalDisclosureCache(
            activationReceipt: activationReceipt, signedPolicyDigest: signedPolicyDigest, attributes: attributes,
            signerPublicKey: signingKey.publicKey,
            detachedSignature: CoseSign1.signDetached(payload, key: signingKey)
        )
    }

    public init(
        activationReceipt: PIDPairActivationReceipt,
        signedPolicyDigest: String,
        attributes: [String: DisclosureValue],
        signerPublicKey: WalletECPublicKey,
        detachedSignature: Data
    ) throws {
        try requireDigest(signedPolicyDigest, field: "signed disclosure policy")
        try requireContract(activationReceipt.gateLiftCount == 1, "PID pair cache is not atomically activated")
        try requireContract(!attributes.isEmpty, "signed local disclosure cache is empty")
        for (name, value) in attributes {
            try WalletEncoding.requireVisibleASCII(name, bytes: 1...128, field: "attribute name")
            if case let .text(text) = value {
                try WalletEncoding.requireClaimText(text, bytes: 1...256, field: "disclosure text")
            }
        }
        let payload = try Self.signedPayload(
            activationReceipt: activationReceipt, signedPolicyDigest: signedPolicyDigest, attributes: attributes
        )
        try requireContract(
            CoseSign1.verifyDetached(detachedSignature, payload: payload, publicKey: signerPublicKey),
            "signed local disclosure cache signature is invalid"
        )
        self.activationReceipt = activationReceipt
        self.signedPolicyDigest = signedPolicyDigest
        self.attributes = attributes
        self.signerPublicKey = signerPublicKey
        self.detachedSignature = detachedSignature
    }

    private static func signedPayload(
        activationReceipt: PIDPairActivationReceipt,
        signedPolicyDigest: String,
        attributes: [String: DisclosureValue]
    ) throws -> Data {
        try CanonicalJSON.encode([
            "activation_receipt_digest": activationReceipt.receiptDigest,
            "attributes": attributes.mapValues { $0.canonicalValue() },
            "domain": "BGOW_SIGNED_LOCAL_DISCLOSURE_CACHE_V1",
            "policy_digest": signedPolicyDigest,
        ])
    }
}

public final class DisclosureAuthorization {
    public let authorizationID: String
    public let policyDigest: String
    public let chosenAttributes: Set<String>
    public let issuedAt: Int64
    public let expiresAt: Int64
    public let userSelected: Bool
    private var consumed = false

    public init(
        authorizationID: String, policyDigest: String, chosenAttributes: Set<String>,
        issuedAt: Int64, expiresAt: Int64, userSelected: Bool
    ) throws {
        try requireID128(authorizationID, field: "disclosure authorization")
        try requireDigest(policyDigest, field: "disclosure authorization policy")
        try requireContract(!chosenAttributes.isEmpty, "fresh disclosure choice is empty")
        for attribute in chosenAttributes {
            try WalletEncoding.requireVisibleASCII(attribute, bytes: 1...128, field: "chosen attribute")
        }
        let (lifetime, overflow) = expiresAt.subtractingReportingOverflow(issuedAt)
        try requireContract(!overflow && lifetime >= 1 && lifetime <= 300, "disclosure authorization lifetime is invalid")
        try requireContract(userSelected, "fresh user choice is required")
        self.authorizationID = authorizationID
        self.policyDigest = policyDigest
        self.chosenAttributes = chosenAttributes
        self.issuedAt = issuedAt
        self.expiresAt = expiresAt
        self.userSelected = userSelected
    }

    fileprivate func consume(expectedPolicyDigest: String, requestedAttributes: Set<String>, trustedNow: Int64) throws {
        try requireContract(!consumed, "disclosure authorization was already used")
        try requireContract(policyDigest == expectedPolicyDigest, "disclosure policy changed after authorization")
        try requireContract(chosenAttributes == requestedAttributes, "fresh choice does not match the exact disclosure")
        try requireContract(issuedAt <= trustedNow && trustedNow < expiresAt, "disclosure authorization is stale")
        consumed = true
    }
}

public struct MinimizedDisclosure: Equatable, Sendable {
    public let policyDigest: String
    public let attributes: [String: DisclosureValue]
}

public struct PresentationFetchResult: Equatable, Sendable {
    public let status: PresentationFetchStatus
    public let body: Data

    fileprivate init(status: PresentationFetchStatus, body: Data) {
        precondition((status == .ok) == !body.isEmpty)
        self.status = status
        self.body = body
    }
}

public enum DisclosureMinimizer {
    public static let ageAttribute = "age_over_18"
    public static let ageDocumentType = "eu.europa.ec.av.1"

    public static func authorize(
        cache: LocalDisclosureCache,
        requestedAttributes: Set<String>,
        allowlistedAttributes: Set<String>,
        authorization: DisclosureAuthorization,
        trustedNow: Int64
    ) throws -> MinimizedDisclosure {
        try requireContract(
            cache.activationReceipt.activatedAt <= trustedNow && trustedNow < cache.activationReceipt.expiresAt,
            "signed local PID-pair cache is not active"
        )
        try requireContract(!requestedAttributes.isEmpty, "empty disclosure is prohibited")
        try requireContract(requestedAttributes.isSubset(of: allowlistedAttributes), "request exceeds the attribute allowlist")
        try requireContract(requestedAttributes.isSubset(of: Set(cache.attributes.keys)), "complete signed local cache does not satisfy the request")
        if requestedAttributes.contains(ageAttribute) {
            guard case .boolean = cache.attributes[ageAttribute] else {
                throw WalletContractError.rejected("age_over_18 must be Boolean")
            }
        }
        try authorization.consume(
            expectedPolicyDigest: cache.signedPolicyDigest,
            requestedAttributes: requestedAttributes,
            trustedNow: trustedNow
        )
        return MinimizedDisclosure(
            policyDigest: cache.signedPolicyDigest,
            attributes: Dictionary(uniqueKeysWithValues: requestedAttributes.sorted().map { ($0, cache.attributes[$0]!) })
        )
    }
}

public final class OnlinePresentationClient {
    public static let requestURITTLSeconds: Int64 = 300
    public private(set) var state: OnlinePresentationState?
    private var requestURI: String?
    private var jar: Data?
    private var expiresAt: Int64 = 0
    private var validatedRequest: ValidatedOpenID4VPRequest?
    private var responseCreated = false

    public init() {}

    public func fetch(
        requestURI: String, invocationClientID: String, jarBytes: Data,
        trust: OpenID4VPTrust, trustedNow: Int64
    ) throws -> PresentationFetchResult {
        try WalletEncoding.requireVisibleASCII(requestURI, bytes: 1...512, field: "request_uri")
        if state == .responded || state == .terminated { return gone() }
        if state != nil && trustedNow >= expiresAt { return gone() }
        if state == nil {
            let validated = try OpenID4VPRequestValidator.validate(
                requestURI: requestURI, invocationClientID: invocationClientID,
                jarBytes: jarBytes, trust: trust, trustedNow: trustedNow
            )
            self.requestURI = requestURI
            jar = Data(jarBytes)
            expiresAt = validated.expiresAt
            validatedRequest = validated
            state = .requestFetched
            return PresentationFetchResult(status: .ok, body: Data(jarBytes))
        }
        guard self.requestURI == requestURI, jar == jarBytes else { return gone() }
        return PresentationFetchResult(status: .ok, body: Data(jar!))
    }

    public func authorize(
        cache: LocalDisclosureCache,
        requestedAttributes: Set<String>,
        allowlistedAttributes: Set<String>,
        authorization: DisclosureAuthorization,
        trustedNow: Int64
    ) throws -> MinimizedDisclosure {
        try requireContract(state == .requestFetched && trustedNow < expiresAt, "online presentation request is not authorizable")
        try requireContract(
            requestedAttributes == validatedRequest?.requestedClaims,
            "authorization does not satisfy the signed DCQL query"
        )
        let disclosure = try DisclosureMinimizer.authorize(
            cache: cache, requestedAttributes: requestedAttributes,
            allowlistedAttributes: allowlistedAttributes, authorization: authorization, trustedNow: trustedNow
        )
        state = .authorized
        return disclosure
    }

    private var encryptedResponseDigest: String?

    public func encryptResponse(
        pidPresentation: String,
        random: inout some RandomOctets,
        trustedNow: Int64? = nil
    ) throws -> Data {
        try requireContract(state == .authorized, "online presentation is not authorized")
        if let trustedNow {
            try requireContract(trustedNow < expiresAt, "online presentation request expired")
        }
        try requireContract(!responseCreated, "online response key must be fresh and single use")
        guard let validatedRequest else { throw WalletContractError.rejected("validated request is absent") }
        let response = try OpenID4VPResponseEncryptor.encrypt(
            request: validatedRequest, pidPresentation: pidPresentation, random: &random
        )
        responseCreated = true
        encryptedResponseDigest = try WalletEncoding.sha256Hex(response)
        return response
    }

    public func acceptResponse(presentationDigest: String) throws {
        try requireContract(state == .authorized, "online presentation is not authorized")
        try requireDigest(presentationDigest, field: "presentation response")
        if let expected = encryptedResponseDigest {
            try requireContract(presentationDigest == expected, "presentation response digest mismatch")
        }
        state = .responded
    }

    public func terminate() throws {
        try requireContract(state == .responded, "online response has not been accepted")
        zeroizeJAR()
        state = .terminated
    }

    private func gone() -> PresentationFetchResult {
        zeroizeJAR()
        state = .terminated
        return PresentationFetchResult(status: .gone, body: Data())
    }

    private func zeroizeJAR() {
        if var bytes = jar { bytes.resetBytes(in: bytes.indices); jar = nil }
        validatedRequest = nil
    }
}

public struct ProximitySessionBinding: Sendable {
    public let walletSessionPublicKey: WalletECPublicKey
    public let readerSessionPublicKey: WalletECPublicKey
    public let readerLeafCertificate: SyntheticCertificate
    public let credentialDeviceAuthPublicKey: WalletECPublicKey
    public let walletSessionKeyJKT: String
    public let readerSessionKeyJKT: String
    public let readerAuthKeyJKT: String
    public let readerAuthLeafSPKISHA256: String
    public let credentialDeviceAuthKeyJKT: String

    public init(
        walletSessionPublicKey: WalletECPublicKey,
        readerSessionPublicKey: WalletECPublicKey,
        readerLeafCertificate: SyntheticCertificate,
        credentialDeviceAuthPublicKey: WalletECPublicKey
    ) throws {
        let keys = [
            walletSessionPublicKey, readerSessionPublicKey,
            readerLeafCertificate.publicKey, credentialDeviceAuthPublicKey,
        ]
        let spkiIdentities = try keys.map { WalletEncoding.lowercaseHex(try WalletCrypto.sha256($0.spkiDER)) }
        try requireContract(Set(spkiIdentities).count == 4, "cryptographic key purposes are not pairwise distinct")
        self.walletSessionPublicKey = walletSessionPublicKey
        self.readerSessionPublicKey = readerSessionPublicKey
        self.readerLeafCertificate = readerLeafCertificate
        self.credentialDeviceAuthPublicKey = credentialDeviceAuthPublicKey
        walletSessionKeyJKT = try walletSessionPublicKey.rfc7638Thumbprint
        readerSessionKeyJKT = try readerSessionPublicKey.rfc7638Thumbprint
        readerAuthKeyJKT = try readerLeafCertificate.publicKey.rfc7638Thumbprint
        readerAuthLeafSPKISHA256 = spkiIdentities[2]
        credentialDeviceAuthKeyJKT = try credentialDeviceAuthPublicKey.rfc7638Thumbprint
    }
}

/// Executable bytes for the synthetic ISO 18013-5 transport profile. This models a BLE-GATT
/// exchange and does not operate or claim a platform radio. The constructor exposes only the
/// forward wallet-owned QR/peripheral shape, so NFC, Wi-Fi Aware, L2CAP, reverse and server
/// retrieval cannot be selected.
public final class WalletOwnedMdocEngagement: @unchecked Sendable {
    public static let deviceEngagementVersion = "1.0"
    public static let cipherSuite = 1
    public static let handover = "QR_CBOR_NULL"
    public static let transport = "BLE_GATT"

    private let walletSessionKey: WalletECDSAKey
    private let lock = NSLock()
    private var consumed = false
    public let encodedDeviceEngagement: Data
    public let qrURI: String
    public let bleServiceUUID: String
    public var walletSessionPublicKey: WalletECPublicKey { walletSessionKey.publicKey }

    private init(key: WalletECDSAKey, engagement: Data, uuid: String) {
        walletSessionKey = key
        encodedDeviceEngagement = engagement
        qrURI = "mdoc:\(WalletEncoding.base64URL(engagement))"
        bleServiceUUID = uuid
    }

    public static func start() throws -> WalletOwnedMdocEngagement {
        let key = try WalletECDSA.generate()
        let uuid = UUID()
        let uuidBytes = withUnsafeBytes(of: uuid.uuid) { Data($0) }
        let retrievalOptions = CborEncoding.map([
            (CborEncoding.integer(0), mdocCBORBoolean(true)),
            (CborEncoding.integer(1), mdocCBORBoolean(false)),
            (CborEncoding.integer(10), CborEncoding.bytes(uuidBytes)),
        ])
        let engagement = CborEncoding.map([
            (CborEncoding.integer(0), CborEncoding.text(deviceEngagementVersion)),
            (CborEncoding.integer(1), CborEncoding.array(
                CborEncoding.integer(Int64(cipherSuite)),
                mdocTag24(CborEncoding.bytes(try mdocCoseKey(key.publicKey)))
            )),
            (CborEncoding.integer(2), CborEncoding.array(
                CborEncoding.array(
                    CborEncoding.integer(2), CborEncoding.integer(1), retrievalOptions
                )
            )),
        ])
        return WalletOwnedMdocEngagement(key: key, engagement: engagement, uuid: uuid.uuidString.lowercased())
    }

    public func establish(readerSessionPublicKey: WalletECPublicKey) throws -> EstablishedMdocSession {
        try requireContract(
            readerSessionPublicKey.spkiDER != walletSessionKey.publicKey.spkiDER,
            "reader and wallet session keys are not distinct")
        try lock.withLock {
            try requireContract(!consumed, "device engagement was already consumed")
            consumed = true
        }
        let readerKeyBytes = mdocTag24(CborEncoding.bytes(try mdocCoseKey(readerSessionPublicKey)))
        let transcript = CborEncoding.array(
            mdocTag24(CborEncoding.bytes(encodedDeviceEngagement)), readerKeyBytes, CborEncoding.null)
        var secret = try WalletECDSA.sharedSecret(
            privateKey: walletSessionKey, peerPublicKey: readerSessionPublicKey)
        defer { secret.resetBytes(in: secret.indices) }
        let salt = try WalletCrypto.sha256(mdocTag24(CborEncoding.bytes(transcript)))
        return try EstablishedMdocSession(
            transcript: transcript,
            skDevice: mdocHKDF(inputKey: secret, salt: salt, info: Data("SKDevice".utf8)),
            skReader: mdocHKDF(inputKey: secret, salt: salt, info: Data("SKReader".utf8)))
    }
}

public struct MdocEncryptedSessionData: Sendable {
    public let encoded: Data
    public let ciphertextAndTag: Data
    public let status: Int?
}

public final class EstablishedMdocSession {
    public static let sessionKeyBits = 256
    public static let authenticationTagBits = 128
    public static let countersStartAt = 1
    public static let finalSessionStatus = 20

    public let sessionTranscript: Data
    private var deviceKey: Data
    private var readerKey: Data
    private var readerUsed = false
    private var deviceUsed = false

    fileprivate init(transcript: Data, skDevice: Data, skReader: Data) throws {
        try requireContract(
            skDevice.count == 32 && skReader.count == 32 && skDevice != skReader,
            "session keys are not distinct AES-256 keys")
        sessionTranscript = transcript
        deviceKey = skDevice
        readerKey = skReader
    }

    deinit {
        deviceKey.resetBytes(in: deviceKey.indices)
        readerKey.resetBytes(in: readerKey.indices)
    }

    /// Synthetic reader-to-wallet SessionData for the one permitted request.
    public func encryptReaderRequest(_ deviceRequest: Data) throws -> MdocEncryptedSessionData {
        try requireContract(!readerUsed, "reader SessionData counter was already consumed")
        try requireContract(!deviceRequest.isEmpty, "DeviceRequest is absent")
        readerUsed = true
        return try sessionData(key: readerKey, direction: 0, plaintext: deviceRequest, status: nil)
    }

    /// Wallet-to-reader final SessionData carrying the encrypted DeviceResponse and status 20.
    public func encryptDeviceResponse(_ deviceResponse: Data) throws -> MdocEncryptedSessionData {
        try requireContract(!deviceUsed, "device SessionData counter was already consumed")
        try requireContract(!deviceResponse.isEmpty, "DeviceResponse is absent")
        deviceUsed = true
        return try sessionData(
            key: deviceKey, direction: 1, plaintext: deviceResponse,
            status: Self.finalSessionStatus)
    }

    private func sessionData(key: Data, direction: UInt32, plaintext: Data, status: Int?) throws
        -> MdocEncryptedSessionData
    {
        let nonce = mdocUInt32(0) + mdocUInt32(direction) + mdocUInt32(UInt32(Self.countersStartAt))
        let encrypted = try WalletCrypto.aesGCMEncrypt(
            key: key, iv: nonce, aad: Data(), plaintext: plaintext)
        let sealed = encrypted.0 + encrypted.1
        let encoded: Data
        if let status {
            encoded = CborEncoding.map([
                (CborEncoding.text("data"), CborEncoding.bytes(sealed)),
                (CborEncoding.text("status"), CborEncoding.integer(Int64(status))),
            ])
        } else {
            encoded = CborEncoding.map([(CborEncoding.text("data"), CborEncoding.bytes(sealed))])
        }
        return MdocEncryptedSessionData(encoded: encoded, ciphertextAndTag: sealed, status: status)
    }
}

private func mdocCoseKey(_ key: WalletECPublicKey) throws -> Data {
    try requireContract(key.x.count == 32 && key.y.count == 32, "session key is not P-256")
    return CborEncoding.map([
        (CborEncoding.integer(1), CborEncoding.integer(2)),
        (CborEncoding.integer(-1), CborEncoding.integer(1)),
        (CborEncoding.integer(-2), CborEncoding.bytes(key.x)),
        (CborEncoding.integer(-3), CborEncoding.bytes(key.y)),
    ])
}

private func mdocTag24(_ value: Data) -> Data { Data([0xd8, 0x18]) + value }
private func mdocCBORBoolean(_ value: Bool) -> Data { Data([value ? 0xf5 : 0xf4]) }
private func mdocUInt32(_ value: UInt32) -> Data {
    withUnsafeBytes(of: value.bigEndian) { Data($0) }
}
private func mdocHKDF(inputKey: Data, salt: Data, info: Data) throws -> Data {
    var extract = try WalletCrypto.hmacSHA256(key: salt, data: inputKey)
    defer { extract.resetBytes(in: extract.indices) }
    return try WalletCrypto.hmacSHA256(key: extract, data: info + Data([1]))
}

public protocol DeviceAuthenticationSigning: AnyObject {
    var publicKey: WalletECPublicKey { get }
    func sign(_ deviceAuthenticationBytes: Data) throws -> Data
}

public final class DeviceAuthenticationKey: DeviceAuthenticationSigning {
    private let key: WalletECDSAKey
    public var publicKey: WalletECPublicKey { key.publicKey }

    public init() throws { key = try WalletECDSA.generate() }
    init(key: WalletECDSAKey) { self.key = key }
    public func sign(_ deviceAuthenticationBytes: Data) throws -> Data {
        try CoseSign1.signDetached(deviceAuthenticationBytes, key: key)
    }
}

public struct ProximityPresentationRequest: Sendable {
    public let sessionBinding: ProximitySessionBinding
    public let readerBinding: HolderReaderBinding
    public let readerAuthenticationBytes: Data
    public let detachedReaderAuthCoseSign1: Data
    public let readerCertificateChain: SyntheticCertificateChain?
    public let acceptedRPAccessRoot: SyntheticCertificate
    public let deviceAuthenticationBytes: Data
    public let transport: ProximityTransport
    public let documentType: String
    public let namespace: String
    public let requestedAttributes: Set<String>
    public let intentToRetain: Bool
    public let roundTrips: Int
    public let roundTripMillis: Int64
    public let releaseMillis: Int64
    public let requestedDeviceResponseStatus: Int
    public let requestedFinalSessionStatus: Int

    public init(
        sessionBinding: ProximitySessionBinding, readerBinding: HolderReaderBinding,
        readerAuthenticationBytes: Data, detachedReaderAuthCoseSign1: Data,
        readerCertificateChain: SyntheticCertificateChain?, acceptedRPAccessRoot: SyntheticCertificate,
        deviceAuthenticationBytes: Data,
        transport: ProximityTransport, documentType: String, namespace: String,
        requestedAttributes: Set<String>, intentToRetain: Bool, roundTrips: Int,
        roundTripMillis: Int64, releaseMillis: Int64,
        requestedDeviceResponseStatus: Int, requestedFinalSessionStatus: Int
    ) {
        self.sessionBinding = sessionBinding
        self.readerBinding = readerBinding
        self.readerAuthenticationBytes = readerAuthenticationBytes
        self.detachedReaderAuthCoseSign1 = detachedReaderAuthCoseSign1
        self.readerCertificateChain = readerCertificateChain
        self.acceptedRPAccessRoot = acceptedRPAccessRoot
        self.deviceAuthenticationBytes = deviceAuthenticationBytes
        self.transport = transport
        self.documentType = documentType
        self.namespace = namespace
        self.requestedAttributes = requestedAttributes
        self.intentToRetain = intentToRetain
        self.roundTrips = roundTrips
        self.roundTripMillis = roundTripMillis
        self.releaseMillis = releaseMillis
        self.requestedDeviceResponseStatus = requestedDeviceResponseStatus
        self.requestedFinalSessionStatus = requestedFinalSessionStatus
    }
}

public struct ProximityResponseSnapshot: Sendable {
    public let documentType: String
    public let disclosedAttributes: Set<String>
    public let deviceResponseStatus: Int
    public let finalSessionStatus: Int
    public let readerAuthTranscriptDigest: String
    public let deviceSignatureCoseSign1: Data
}

public final class ProximityPresentationClient {
    public static let deviceResponseStatus = 0
    public static let finalSessionStatus = 20
    public static let minimumReleaseMillis: Int64 = 5_000
    public static let maximumReleaseMillis: Int64 = 5_100
    public static let maximumRoundTripMillis: Int64 = 30_000
    private var terminal = false

    public init() {}

    public func respond(
        request: ProximityPresentationRequest,
        cache: LocalDisclosureCache,
        authorization: DisclosureAuthorization,
        pool: ProofOfAgeGenerationStore,
        ordinal: Int,
        trustedNow: Int64,
        trustedDate: Date = Date(),
        deviceAuthenticationSigner: DeviceAuthenticationSigning
    ) throws -> ProximityResponseSnapshot {
        try requireContract(!terminal, "proximity presentation permits only one round trip")
        try requireContract(request.transport == .qrBLEGATT, "proximity transport downgrade is prohibited")
        try requireContract(
            request.documentType == DisclosureMinimizer.ageDocumentType && request.namespace == DisclosureMinimizer.ageDocumentType,
            "wrong proof-of-age document type or namespace"
        )
        try requireContract(request.requestedAttributes == [DisclosureMinimizer.ageAttribute], "proximity request is not minimal")
        try requireContract(!request.intentToRetain, "proximity retention intent is prohibited")
        try requireContract(request.roundTrips == 1, "proximity presentation permits one request and response")
        try requireContract((0...Self.maximumRoundTripMillis).contains(request.roundTripMillis), "proximity round trip exceeded 30 seconds")
        try requireContract(
            (Self.minimumReleaseMillis...Self.maximumReleaseMillis).contains(request.releaseMillis),
            "proximity release is outside 5000..5100 ms"
        )
        try requireContract(
            request.requestedDeviceResponseStatus == Self.deviceResponseStatus &&
                request.requestedFinalSessionStatus == Self.finalSessionStatus,
            "wrong proximity termination status"
        )
        try requireContract(!request.deviceAuthenticationBytes.isEmpty, "DeviceAuthentication bytes are absent")
        try requireContract(
            deviceAuthenticationSigner.publicKey.spkiDER == request.sessionBinding.credentialDeviceAuthPublicKey.spkiDER,
            "DeviceAuthentication signer is not the credential target key"
        )
        guard let readerChain = request.readerCertificateChain else {
            throw WalletContractError.rejected("ReaderAuth certificate chain is absent")
        }
        try requireContract(
            readerChain.leafDER == request.sessionBinding.readerLeafCertificate.der,
            "ReaderAuth leaf does not match the session binding"
        )
        let readerAuth = try HolderReaderAuthVerifier.verify(
            binding: request.readerBinding,
            readerAuthenticationBytes: request.readerAuthenticationBytes,
            detachedCoseSign1: request.detachedReaderAuthCoseSign1,
            readerChain: readerChain,
            acceptedRPAccessRoot: request.acceptedRPAccessRoot,
            now: trustedDate
        )
        let disclosure = try DisclosureMinimizer.authorize(
            cache: cache, requestedAttributes: request.requestedAttributes,
            allowlistedAttributes: [DisclosureMinimizer.ageAttribute],
            authorization: authorization, trustedNow: trustedNow
        )
        guard case .boolean(true) = disclosure.attributes[DisclosureMinimizer.ageAttribute] else {
            throw WalletContractError.rejected("age_over_18 false cannot be disclosed as success")
        }
        let deviceSignature = try deviceAuthenticationSigner.sign(request.deviceAuthenticationBytes)
        try requireContract(
            CoseSign1.verifyDetached(
                deviceSignature, payload: request.deviceAuthenticationBytes,
                publicKey: request.sessionBinding.credentialDeviceAuthPublicKey
            ),
            "DeviceSignature COSE_Sign1 verification failed"
        )
        try pool.reserve(ordinal: ordinal)
        try pool.beginConsuming(ordinal: ordinal)
        terminal = true
        try pool.crashRecovery(ordinal: ordinal)
        return ProximityResponseSnapshot(
            documentType: request.documentType,
            disclosedAttributes: Set(disclosure.attributes.keys),
            deviceResponseStatus: Self.deviceResponseStatus,
            finalSessionStatus: Self.finalSessionStatus,
            readerAuthTranscriptDigest: readerAuth.transcriptDigest,
            deviceSignatureCoseSign1: deviceSignature
        )
    }
}
