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

    private static let transliterationWordExceptions: [String: String] = [
        "България": "Bulgaria",
        "БЪЛГАРИЯ": "BULGARIA",
        "българия": "bulgaria",
    ]

    private static let transliterationLowercaseMap: [Character: String] = [
        "а": "a", "б": "b", "в": "v", "г": "g", "д": "d",
        "е": "e", "ж": "zh", "з": "z", "и": "i", "й": "y",
        "к": "k", "л": "l", "м": "m", "н": "n", "о": "o",
        "п": "p", "р": "r", "с": "s", "т": "t", "у": "u",
        "ф": "f", "х": "h", "ц": "ts", "ч": "ch", "ш": "sh",
        "щ": "sht", "ъ": "a", "ь": "y", "ю": "yu", "я": "ya",
    ]

    /// Official Bulgarian Transliteration Act (Закон за транслитерацията).
    public static func transliterateBulgarian(_ input: String) -> String {
        guard input.unicodeScalars.contains(where: { (0x0400...0x04FF).contains($0.value) }) else {
            return input
        }
        let chars = Array(input)
        var result = ""
        result.reserveCapacity(chars.count * 2)
        var index = 0
        while index < chars.count {
            if isBulgarianCyrillic(chars[index]) {
                let start = index
                while index < chars.count && isBulgarianCyrillic(chars[index]) {
                    index += 1
                }
                result.append(transliterateBulgarianWord(chars[start..<index]))
            } else {
                result.append(chars[index])
                index += 1
            }
        }
        return result
    }

    private static func isBulgarianCyrillic(_ ch: Character) -> Bool {
        let lower = ch.lowercased()
        guard lower.count == 1, let first = lower.first else { return false }
        return transliterationLowercaseMap[first] != nil
    }

    private static func transliterateBulgarianWord(_ slice: ArraySlice<Character>) -> String {
        let word = String(slice)
        if let exception = transliterationWordExceptions[word] {
            return exception
        }
        let chars = Array(slice)
        let allUpper = chars.count > 1 && chars.allSatisfy(\.isUppercase)
        // Statutory rule (Art. 5): word-final "-ия" transliterates as "-ia".
        let finalIa = word.lowercased().hasSuffix("ия")
        let limit = finalIa ? chars.count - 2 : chars.count
        var out = ""
        out.reserveCapacity(chars.count * 2)
        for index in 0..<limit {
            let ch = chars[index]
            let lower = ch.lowercased().first ?? ch
            let mapped = transliterationLowercaseMap[lower] ?? String(ch)
            if !ch.isUppercase {
                out.append(mapped)
            } else if allUpper {
                out.append(mapped.uppercased())
            } else {
                out.append(mapped.prefix(1).uppercased())
                out.append(contentsOf: mapped.dropFirst())
            }
        }
        if finalIa {
            let iUpper = chars[chars.count - 2].isUppercase
            let aUpper = chars[chars.count - 1].isUppercase
            out.append((allUpper || iUpper) ? "I" : "i")
            out.append((allUpper || aUpper) ? "A" : "a")
        }
        return out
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
    public static let pidDocumentType = "eu.europa.ec.eudi.pid.1"
    /// DocTypes whose own namespace may answer the proximity `age_over_18` profile.
    public static let agePresentableDocumentTypes: Set<String> = [ageDocumentType, pidDocumentType]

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

/// Wallet-owned ISO/IEC 18013-5 device engagement: a fresh ephemeral session key, the QR
/// `mdoc:` DeviceEngagement and the BLE service UUID. This type produces and consumes bytes only;
/// the platform radio is operated by `Iso18013BlePeripheralController` (CoreBluetooth GATT
/// peripheral server mode). The constructor exposes only the forward wallet-owned QR/peripheral
/// shape, so NFC, Wi-Fi Aware, L2CAP, reverse and server retrieval cannot be selected.
public final class WalletOwnedMdocEngagement: @unchecked Sendable {
    public static let deviceEngagementVersion = "1.0"
    public static let cipherSuite = 1
    public static let handover = "QR_CBOR_NULL"
    public static let transport = "BLE_GATT"

    private let walletSessionKey: WalletECDSAKey
    private let lock = NSLock()
    private var consumed = false
    public let encodedDeviceEngagement: Data
    public let eDeviceKeyBytes: Data
    public let qrURI: String
    public let bleServiceUUID: String
    public var walletSessionPublicKey: WalletECPublicKey { walletSessionKey.publicKey }
    public var isConsumed: Bool { lock.withLock { consumed } }

    private init(key: WalletECDSAKey, engagement: Data, eDeviceKeyBytes: Data, uuid: String) {
        walletSessionKey = key
        encodedDeviceEngagement = engagement
        self.eDeviceKeyBytes = eDeviceKeyBytes
        qrURI = "mdoc:\(WalletEncoding.base64URL(engagement))"
        bleServiceUUID = uuid
    }

    /// ISO/IEC 18013-5 §9.1.5.1 NFC static handover CBOR: `[HandoverSelectMessage, null]`.
    public static func nfcStaticHandoverCBOR(handoverSelectMessage: Data) throws -> Data {
        try requireContract(!handoverSelectMessage.isEmpty, "HandoverSelectMessage must not be empty")
        return CborEncoding.array(CborEncoding.bytes(handoverSelectMessage), CborEncoding.null)
    }

    /// Encodes ISO/IEC 18013-5 §9.1.1.4 `SessionEstablishment` CBOR map.
    public static func encodeSessionEstablishment(
        readerSessionPublicKey: WalletECPublicKey,
        encryptedData: Data
    ) throws -> Data {
        try requireContract(!encryptedData.isEmpty, "SessionEstablishment data must not be empty")
        return CborEncoding.map([
            (CborEncoding.text("eReaderKey"), mdocTag24(CborEncoding.bytes(try mdocCoseKey(readerSessionPublicKey)))),
            (CborEncoding.text("data"), CborEncoding.bytes(encryptedData)),
        ])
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
        let eDeviceKey = mdocTag24(CborEncoding.bytes(try mdocCoseKey(key.publicKey)))
        let engagement = CborEncoding.map([
            (CborEncoding.integer(0), CborEncoding.text(deviceEngagementVersion)),
            (CborEncoding.integer(1), CborEncoding.array(
                CborEncoding.integer(Int64(cipherSuite)),
                eDeviceKey
            )),
            (CborEncoding.integer(2), CborEncoding.array(
                CborEncoding.array(
                    CborEncoding.integer(2), CborEncoding.integer(1), retrievalOptions
                )
            )),
        ])
        return WalletOwnedMdocEngagement(
            key: key,
            engagement: engagement,
            eDeviceKeyBytes: eDeviceKey,
            uuid: uuid.uuidString.lowercased()
        )
    }

    public func establish(
        readerSessionPublicKey: WalletECPublicKey,
        handoverCBOR: Data? = nil
    ) throws -> EstablishedMdocSession {
        try establish(
            readerSessionPublicKey: readerSessionPublicKey,
            eReaderKeyBytes: mdocTag24(CborEncoding.bytes(try mdocCoseKey(readerSessionPublicKey))),
            handoverCBOR: handoverCBOR
        )
    }

    /// Establishes the session from the EXACT received Tag 24 `EReaderKeyBytes`; the
    /// SessionTranscript never re-encodes the reader's COSE_Key (extra kid/alg labels survive).
    private func establish(
        readerSessionPublicKey: WalletECPublicKey,
        eReaderKeyBytes readerKeyBytes: Data,
        handoverCBOR: Data?
    ) throws -> EstablishedMdocSession {
        try requireContract(
            readerSessionPublicKey.spkiDER != walletSessionKey.publicKey.spkiDER,
            "reader and wallet session keys are not distinct")
        let handover: Data
        if let handoverCBOR {
            try requireContract(!handoverCBOR.isEmpty, "handover CBOR must not be empty")
            handover = handoverCBOR
        } else {
            handover = CborEncoding.null
        }
        try lock.withLock {
            try requireContract(!consumed, "device engagement was already consumed")
            consumed = true
        }
        let transcript = CborEncoding.array(
            mdocTag24(CborEncoding.bytes(encodedDeviceEngagement)), readerKeyBytes, handover)
        var secret = try WalletECDSA.sharedSecret(
            privateKey: walletSessionKey, peerPublicKey: readerSessionPublicKey)
        defer { secret.resetBytes(in: secret.indices) }
        let salt = try WalletCrypto.sha256(mdocTag24(CborEncoding.bytes(transcript)))
        return try EstablishedMdocSession(
            transcript: transcript,
            skDevice: mdocHKDF(inputKey: secret, salt: salt, info: Data("SKDevice".utf8)),
            skReader: mdocHKDF(inputKey: secret, salt: salt, info: Data("SKReader".utf8)))
    }

    /// Opens an incoming ISO/IEC 18013-5 `SessionEstablishment` CBOR message, decrypts the reader's
    /// `DeviceRequest` with `SKReader`, and returns a pending consent session WITHOUT releasing any
    /// credential or transmitting `SessionData` until the user explicitly taps Allow.
    ///
    /// ReaderAuth is always enforced against `trustedReaderRoots` (DER): an absent, invalid or
    /// untrusted ReaderAuth, more than one `DocRequest`, or `intentToRetain = true` throws
    /// `MdocRequestRefused`, wipes the session keys, and the caller must send
    /// `EstablishedMdocSession.encodeSessionTermination()` (`status = 20`).
    public func openIncomingSessionEstablishment(
        _ sessionEstablishmentCBOR: Data,
        handoverCBOR: Data? = nil,
        trustedReaderRoots: [Data],
        readerAccessPolicy: ProximityReaderAccessPolicy? = nil,
        now: Date = Date()
    ) throws -> IncomingMdocSessionRequest {
        var parsed: ParsedMdocSessionEstablishment
        do {
            parsed = try parseMdocSessionEstablishment(sessionEstablishmentCBOR)
        } catch {
            throw MdocRequestRefused(.malformed, "SessionEstablishment is malformed")
        }
        defer { parsed.encryptedData.resetBytes(in: parsed.encryptedData.indices) }
        let session = try establish(
            readerSessionPublicKey: parsed.readerPublicKey,
            eReaderKeyBytes: parsed.eReaderKeyBytes,
            handoverCBOR: handoverCBOR
        )
        do {
            var plaintextRequest: Data
            do {
                plaintextRequest = try session.decryptReaderCiphertext(parsed.encryptedData)
            } catch {
                throw MdocRequestRefused(.malformed, "DeviceRequest could not be decrypted")
            }
            defer { plaintextRequest.resetBytes(in: plaintextRequest.indices) }
            let parsedRequest = try MdocDeviceRequestVerifier.parse(
                plaintextRequest,
                sessionTranscript: session.sessionTranscript,
                trustedReaderRoots: trustedReaderRoots,
                readerAccessPolicy: readerAccessPolicy,
                now: now
            )
            return IncomingMdocSessionRequest(session: session, parsedRequest: parsedRequest)
        } catch {
            session.close()
            throw error
        }
    }


}

/// Fail-closed refusal reasons for an incoming ISO/IEC 18013-5 proximity request. Every refusal
/// terminates the session with `status = 20`; no consent screen is shown and nothing is released.
public enum MdocRefusalReason: String, CaseIterable, Sendable {
    case malformed = "MALFORMED"
    case multipleDocRequests = "MULTIPLE_DOC_REQUESTS"
    case intentToRetain = "INTENT_TO_RETAIN"
    case readerAuthAbsent = "READER_AUTH_ABSENT"
    case readerAuthInvalid = "READER_AUTH_INVALID"
    case readerTrustUnconfigured = "READER_TRUST_UNCONFIGURED"
    case docTypeMismatch = "DOCTYPE_MISMATCH"
    case elementNotAvailable = "ELEMENT_NOT_AVAILABLE"
    case credentialUnavailable = "CREDENTIAL_UNAVAILABLE"
    case signingFailed = "SIGNING_FAILED"
    case screenLockRequired = "SCREEN_LOCK_REQUIRED"
}

public struct MdocRequestRefused: Error, Equatable, Sendable, CustomStringConvertible {
    public let reason: MdocRefusalReason
    public let detail: String

    public init(_ reason: MdocRefusalReason, _ detail: String) {
        self.reason = reason
        self.detail = detail
    }

    public var description: String { "\(reason.rawValue): \(detail)" }
}

/// Parsed ISO/IEC 18013-5 §8.3.2.1.2.1 `DeviceRequest` with exactly one `DocRequest`.
public struct ParsedMdocDeviceRequest: Equatable, Sendable {
    public let version: String
    public let docType: String
    public let requestedElements: [String: [String]]
    public let readerAuthPresent: Bool
    public let readerAuthVerified: Bool
    public let readerIdentity: String?
    public let intentToRetain: [String: [String: Bool]]
    public let readerAuthFailure: MdocRefusalReason?

    public init(
        version: String, docType: String, requestedElements: [String: [String]],
        readerAuthPresent: Bool, readerAuthVerified: Bool, readerIdentity: String? = nil,
        intentToRetain: [String: [String: Bool]] = [:], readerAuthFailure: MdocRefusalReason? = nil
    ) {
        self.version = version
        self.docType = docType
        self.requestedElements = requestedElements
        self.readerAuthPresent = readerAuthPresent
        self.readerAuthVerified = readerAuthVerified
        self.readerIdentity = readerIdentity
        self.intentToRetain = intentToRetain
        self.readerAuthFailure = readerAuthFailure
    }

    public var anyIntentToRetain: Bool {
        intentToRetain.values.contains { $0.values.contains(true) }
    }

    public var allElementIdentifiers: [String] {
        var seen: Set<String> = []
        var ordered: [String] = []
        for ns in requestedElements.keys.sorted() {
            for elem in requestedElements[ns] ?? [] where seen.insert(elem).inserted {
                ordered.append(elem)
            }
        }
        return ordered
    }
}

public final class IncomingMdocSessionRequest: @unchecked Sendable {
    public let parsedRequest: ParsedMdocDeviceRequest
    private let session: EstablishedMdocSession

    public var sessionTranscript: Data { session.sessionTranscript }

    init(session: EstablishedMdocSession, parsedRequest: ParsedMdocDeviceRequest) {
        self.session = session
        self.parsedRequest = parsedRequest
    }

    public func encryptResponse(_ deviceResponse: Data) throws -> Data {
        try session.encryptDeviceResponse(deviceResponse).encoded
    }

    /// Builds an ISO/IEC 18013-5 §8.3.2.1.2.2 `DeviceResponse` with a real detached ES256
    /// `COSE_Sign1` `deviceSignature` over `DeviceAuthenticationBytes`. The response docType is the
    /// issuer-signed MSO docType (never the reader's echo), and only requested-and-consented
    /// `IssuerSignedItem`s are released. Fails closed if signing throws or returns anything other
    /// than a 64-byte raw P1363 signature (never emits `deviceAuth: {}`).
    public func buildSignedDeviceResponse(
        issuerSigned: Data,
        consentedElements: [String: Set<String>]? = nil,
        signDeviceAuth: (Data) throws -> Data
    ) throws -> Data {
        try MdocDeviceResponseBuilder.build(
            request: parsedRequest,
            issuerSigned: issuerSigned,
            sessionTranscript: sessionTranscript,
            consentedElements: consentedElements,
            signRaw: signDeviceAuth
        )
    }

    public func close() {
        session.close()
    }

    deinit {
        session.close()
    }
}

public struct MdocEncryptedSessionData: Sendable {
    public let encoded: Data
    public let ciphertextAndTag: Data
    public let status: Int?
}

public final class EstablishedMdocSession: @unchecked Sendable {
    public static let sessionKeyBits = 256
    public static let authenticationTagBits = 128
    public static let countersStartAt = 1
    public static let finalSessionStatus = 20

    public static func encodeSessionTermination() -> Data {
        CborEncoding.map([(CborEncoding.text("status"), CborEncoding.integer(Int64(finalSessionStatus)))])
    }

    private let lock = NSLock()
    public private(set) var sessionTranscript: Data
    private var deviceKey: Data
    private var readerKey: Data
    private var readerUsed = false
    private var deviceUsed = false
    private var closed = false

    fileprivate init(transcript: Data, skDevice: Data, skReader: Data) throws {
        try requireContract(
            skDevice.count == 32 && skReader.count == 32 && skDevice != skReader,
            "session keys are not distinct AES-256 keys")
        sessionTranscript = transcript
        deviceKey = skDevice
        readerKey = skReader
    }

    public func close() {
        lock.withLock {
            guard !closed else { return }
            closed = true
            deviceKey.resetBytes(in: deviceKey.indices)
            readerKey.resetBytes(in: readerKey.indices)
            sessionTranscript.resetBytes(in: sessionTranscript.indices)
        }
    }

    deinit {
        close()
    }

    /// Synthetic reader-to-wallet SessionData for the one permitted request.
    public func encryptReaderRequest(_ deviceRequest: Data) throws -> MdocEncryptedSessionData {
        try lock.withLock {
            try requireContract(!closed, "Session is closed")
            try requireContract(!readerUsed, "reader SessionData counter was already consumed")
            try requireContract(!deviceRequest.isEmpty, "DeviceRequest is absent")
            readerUsed = true
            return try sessionData(key: readerKey, direction: 0, plaintext: deviceRequest, status: nil)
        }
    }

    /// Decrypts the reader's AES-256-GCM ciphertext using `SKReader` (direction 0, counter 1).
    public func decryptReaderCiphertext(_ ciphertextAndTag: Data) throws -> Data {
        try lock.withLock {
            try requireContract(!closed, "Session is closed")
            try requireContract(!readerUsed, "reader SessionData counter was already consumed")
            let tagLength = Self.authenticationTagBits / 8
            try requireContract(ciphertextAndTag.count > tagLength, "Reader ciphertext is too short")
            readerUsed = true
            let split = ciphertextAndTag.count - tagLength
            let ciphertext = Data(ciphertextAndTag.prefix(split))
            let tag = Data(ciphertextAndTag.suffix(tagLength))
            let nonce = mdocUInt32(0) + mdocUInt32(0) + mdocUInt32(UInt32(Self.countersStartAt))
            return try WalletCrypto.aesGCMDecrypt(
                key: readerKey, iv: nonce, aad: Data(), ciphertext: ciphertext, tag: tag
            )
        }
    }

    /// Decrypts the holder's AES-256-GCM ciphertext using `SKDevice` (direction 1, counter 1).
    public func decryptDeviceCiphertext(_ ciphertextAndTag: Data) throws -> Data {
        try lock.withLock {
            try requireContract(!closed, "Session is closed")
            try requireContract(!deviceUsed, "device SessionData counter was already consumed")
            let tagLength = Self.authenticationTagBits / 8
            try requireContract(ciphertextAndTag.count > tagLength, "Device ciphertext is too short")
            deviceUsed = true
            let split = ciphertextAndTag.count - tagLength
            let ciphertext = Data(ciphertextAndTag.prefix(split))
            let tag = Data(ciphertextAndTag.suffix(tagLength))
            let nonce = mdocUInt32(0) + mdocUInt32(1) + mdocUInt32(UInt32(Self.countersStartAt))
            return try WalletCrypto.aesGCMDecrypt(
                key: deviceKey, iv: nonce, aad: Data(), ciphertext: ciphertext, tag: tag
            )
        }
    }

    /// Wallet-to-reader final SessionData carrying the encrypted DeviceResponse and status 20.
    public func encryptDeviceResponse(_ deviceResponse: Data) throws -> MdocEncryptedSessionData {
        try lock.withLock {
            try requireContract(!closed, "Session is closed")
            try requireContract(!deviceUsed, "device SessionData counter was already consumed")
            try requireContract(!deviceResponse.isEmpty, "DeviceResponse is absent")
            deviceUsed = true
            return try sessionData(
                key: deviceKey, direction: 1, plaintext: deviceResponse,
                status: Self.finalSessionStatus)
        }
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

private struct ParsedMdocSessionEstablishment {
    let readerPublicKey: WalletECPublicKey
    /// The exact received Tag 24 `EReaderKeyBytes` item (used verbatim in the SessionTranscript).
    let eReaderKeyBytes: Data
    var encryptedData: Data
}

private func parseMdocSessionEstablishment(_ data: Data) throws -> ParsedMdocSessionEstablishment {
    var cursor = MdocCBORCursor(data)
    let count = try cursor.readHead(major: 5)
    try requireContract(count == 2, "SessionEstablishment must be a 2-entry CBOR map")
    var rawReaderKeyItem: Data?
    var encrypted: Data?
    for _ in 0..<count {
        let key = try cursor.readText()
        switch key {
        case "eReaderKey":
            try requireContract(rawReaderKeyItem == nil, "Duplicate eReaderKey")
            rawReaderKeyItem = try cursor.readEncoded()
        case "data":
            try requireContract(encrypted == nil, "Duplicate data")
            encrypted = try cursor.readBytes()
        default:
            throw WalletContractError.rejected("Unexpected SessionEstablishment key")
        }
    }
    try cursor.requireEnd()
    guard let readerKeyItem = rawReaderKeyItem, let cipherBytes = encrypted, !cipherBytes.isEmpty else {
        throw WalletContractError.rejected("SessionEstablishment missing required fields")
    }
    var tagCursor = MdocCBORCursor(readerKeyItem)
    let keyBytes = try tagCursor.readTag24Bytes()
    try tagCursor.requireEnd()
    let publicKey = try decodeMdocCoseP256PublicKey(keyBytes)
    return ParsedMdocSessionEstablishment(
        readerPublicKey: publicKey, eReaderKeyBytes: readerKeyItem, encryptedData: cipherBytes)
}

/// Decodes an EC2 P-256 `COSE_Key`. The optional `kid` (2) and `alg` (3) labels are accepted;
/// every label may appear only once and any other label is refused.
func decodeMdocCoseP256PublicKey(_ data: Data) throws -> WalletECPublicKey {
    var cursor = MdocCBORCursor(data)
    let count = try cursor.readHead(major: 5)
    try requireContract((4...6).contains(count), "COSE_Key must have 4 to 6 entries")
    var seen: Set<Int64> = []
    var kty: Int64?
    var crv: Int64?
    var x: Data?
    var y: Data?
    for _ in 0..<count {
        let key = try cursor.readInt()
        try requireContract(seen.insert(key).inserted, "Duplicate COSE_Key parameter")
        switch key {
        case 1: kty = try cursor.readInt()
        case 2:
            let kid = try cursor.readBytes()
            try requireContract(!kid.isEmpty, "COSE_Key kid must not be empty")
        case 3: _ = try cursor.readInt()
        case -1: crv = try cursor.readInt()
        case -2: x = try cursor.readBytes()
        case -3: y = try cursor.readBytes()
        default: throw WalletContractError.rejected("Unexpected COSE_Key parameter")
        }
    }
    try cursor.requireEnd()
    guard kty == 2, crv == 1, let xBytes = x, let yBytes = y, xBytes.count == 32, yBytes.count == 32 else {
        throw WalletContractError.rejected("COSE_Key must be EC2 P-256")
    }
    return try WalletECDSA.publicKey(x: xBytes, y: yBytes)
}

/// Persisted rollback checkpoint for a proximity reader access-certificate CRL distribution point.
public struct ReaderAccessCRLCheckpoint: Codable, Equatable, Sendable {
    public let distributionPoint: String
    public let crlNumberBytes: Data
    public let derSHA256: String

    public init(distributionPoint: String, crlNumberBytes: Data, derSHA256: String) {
        self.distributionPoint = distributionPoint
        self.crlNumberBytes = crlNumberBytes
        self.derSHA256 = derSHA256
    }
}

/// Durable rollback/fork checkpoint store for reader access-certificate CRLs keyed by distribution point.
public protocol ReaderAccessCRLCheckpointStore: Sendable {
    func load(distributionPoint: String) throws -> ReaderAccessCRLCheckpoint?
    func save(_ checkpoint: ReaderAccessCRLCheckpoint) throws
}

public final class InMemoryReaderAccessCRLCheckpointStore: ReaderAccessCRLCheckpointStore, @unchecked Sendable {
    private let lock = NSLock()
    private var entries: [String: ReaderAccessCRLCheckpoint] = [:]

    public init() {}

    public func load(distributionPoint: String) throws -> ReaderAccessCRLCheckpoint? {
        lock.withLock { entries[distributionPoint] }
    }

    public func save(_ checkpoint: ReaderAccessCRLCheckpoint) throws {
        lock.withLock { entries[checkpoint.distributionPoint] = checkpoint }
    }
}

public final class PartitionedReaderAccessCRLCheckpointStore: ReaderAccessCRLCheckpointStore, @unchecked Sendable {
    private let lock = NSLock()
    private let storage: any DemoWalletStorage

    public init(storage: any DemoWalletStorage) {
        self.storage = storage
    }

    public func load(distributionPoint: String) throws -> ReaderAccessCRLCheckpoint? {
        try lock.withLock {
            try loadAllLocked()[distributionPoint]
        }
    }

    public func save(_ checkpoint: ReaderAccessCRLCheckpoint) throws {
        try lock.withLock {
            var all = try loadAllLocked()
            all[checkpoint.distributionPoint] = checkpoint
            let encoded = try JSONEncoder().encode(all)
            try storage.save(encoded, partition: .readerAccessCRLCheckpoint)
        }
    }

    private func loadAllLocked() throws -> [String: ReaderAccessCRLCheckpoint] {
        guard let data = try storage.load(.readerAccessCRLCheckpoint) else { return [:] }
        do { return try JSONDecoder().decode([String: ReaderAccessCRLCheckpoint].self, from: data) }
        catch { throw DemoWalletStorageError.corruptPartition }
    }
}

/// Persisted rollback checkpoint for canonical RP registry projections keyed by run ID.
public struct RPProjectionCheckpoint: Codable, Equatable, Sendable {
    public let runID: String
    public let sequence: Int64
    public let envelopeSHA256: String

    public init(runID: String, sequence: Int64, envelopeSHA256: String) {
        self.runID = runID
        self.sequence = sequence
        self.envelopeSHA256 = envelopeSHA256
    }
}

/// Durable rollback/fork checkpoint store for canonical RP registry projections.
public protocol RPProjectionCheckpointStore: Sendable {
    func load(runID: String) throws -> RPProjectionCheckpoint?
    func save(_ checkpoint: RPProjectionCheckpoint) throws
}

public final class InMemoryRPProjectionCheckpointStore: RPProjectionCheckpointStore, @unchecked Sendable {
    private let lock = NSLock()
    private var entries: [String: RPProjectionCheckpoint] = [:]

    public init() {}

    public func load(runID: String) throws -> RPProjectionCheckpoint? {
        lock.withLock { entries[runID] }
    }

    public func save(_ checkpoint: RPProjectionCheckpoint) throws {
        lock.withLock { entries[checkpoint.runID] = checkpoint }
    }
}

public final class PartitionedRPProjectionCheckpointStore: RPProjectionCheckpointStore, @unchecked Sendable {
    private let lock = NSLock()
    private let storage: any DemoWalletStorage

    public init(storage: any DemoWalletStorage) {
        self.storage = storage
    }

    public func load(runID: String) throws -> RPProjectionCheckpoint? {
        try lock.withLock {
            try loadAllLocked()[runID]
        }
    }

    public func save(_ checkpoint: RPProjectionCheckpoint) throws {
        try lock.withLock {
            var all = try loadAllLocked()
            all[checkpoint.runID] = checkpoint
            let encoded = try JSONEncoder().encode(all)
            try storage.save(encoded, partition: .rpProjectionCheckpoint)
        }
    }

    private func loadAllLocked() throws -> [String: RPProjectionCheckpoint] {
        guard let data = try storage.load(.rpProjectionCheckpoint) else { return [:] }
        do { return try JSONDecoder().decode([String: RPProjectionCheckpoint].self, from: data) }
        catch { throw DemoWalletStorageError.corruptPartition }
    }
}

/// Durable persisted state for refreshed RP registry projection and access-certificate CRL.
public struct PersistedRPRegistryState: Codable, Equatable, Sendable {
    public let rpRegistryProjectionJWS: String
    public let accessCertificateCRLDER: Data
    public let signersSPKIDER: [Data]

    public init(rpRegistryProjectionJWS: String, accessCertificateCRLDER: Data, signersSPKIDER: [Data]) {
        self.rpRegistryProjectionJWS = rpRegistryProjectionJWS
        self.accessCertificateCRLDER = accessCertificateCRLDER
        self.signersSPKIDER = signersSPKIDER
    }
}

public final class PartitionedRPRegistryStateStore: @unchecked Sendable {
    private let storage: any DemoWalletStorage
    private let lock = NSLock()

    public init(storage: any DemoWalletStorage) {
        self.storage = storage
    }

    public func load() throws -> PersistedRPRegistryState? {
        try lock.withLock {
            guard let data = try storage.load(.rpRegistryState) else { return nil }
            do { return try JSONDecoder().decode(PersistedRPRegistryState.self, from: data) }
            catch { throw DemoWalletStorageError.corruptPartition }
        }
    }

    public func save(_ state: PersistedRPRegistryState) throws {
        try lock.withLock {
            let encoded = try JSONEncoder().encode(state)
            try storage.save(encoded, partition: .rpRegistryState)
        }
    }
}

/// Result of verifying a contiguous canonical `PROJECTION_RP_REGISTRY` chain prior to activation.
public struct VerifiedRPProjectionChainHead: Equatable, Sendable {
    public let runID: String
    public let headJWS: String
    public let checkpoint: RPProjectionCheckpoint
    public let issuedAt: Date
    public let expiresAt: Date
    public let expectedCRLSHA256: String?
    public let crlDistributionPoint: String?
}

/// Pre-disclosure proximity ReaderAuth CRL and canonical RP registry projection policy.
public struct ProximityReaderAccessPolicy: Sendable {
    public static let projectionMediaType = "application/vnd.bg-open-wallet.rp-registry-projection.v1+jws"
    public static let projectionProfileID = "onboarding-synthetic-v1"
    public static let projectionKeyPrefix = "rp-projection-signer."

    public static func expectedCRLDistributionPoint(runID: String) -> String {
        "https://trust.bg-open-wallet.test/rp-access/\(runID)/crl.crl"
    }

    public static func unprovisioned(
        runID: String? = nil,
        crlCheckpointStore: any ReaderAccessCRLCheckpointStore = InMemoryReaderAccessCRLCheckpointStore(),
        projectionCheckpointStore: any RPProjectionCheckpointStore = InMemoryRPProjectionCheckpointStore()
    ) -> ProximityReaderAccessPolicy {
        ProximityReaderAccessPolicy(
            accessCertificateCRLDER: Data(),
            rpRegistryProjectionJWS: "",
            trustedProjectionSigners: [],
            runID: runID,
            expectedGenesisDigest: nil,
            rpRegistryProjectionChain: [],
            crlCheckpointStore: crlCheckpointStore,
            projectionCheckpointStore: projectionCheckpointStore
        )
    }

    public let accessCertificateCRLDER: Data
    public let rpRegistryProjectionJWS: String
    public let trustedProjectionSigners: [WalletECPublicKey]
    public let runID: String?
    public let expectedGenesisDigest: String?
    public let rpRegistryProjectionChain: [String]
    public let expectedRPID: String?
    public let expectedServiceID: String?
    public let expectedServiceInstanceID: String?
    public let expectedIntendedUse: String?
    public let crlCheckpointStore: any ReaderAccessCRLCheckpointStore
    public let projectionCheckpointStore: any RPProjectionCheckpointStore

    public init(
        accessCertificateCRLDER: Data,
        rpRegistryProjectionJWS: String,
        trustedProjectionSigners: [WalletECPublicKey],
        runID: String? = nil,
        expectedGenesisDigest: String? = nil,
        rpRegistryProjectionChain: [String] = [],
        expectedRPID: String? = nil,
        expectedServiceID: String? = nil,
        expectedServiceInstanceID: String? = nil,
        expectedIntendedUse: String? = nil,
        crlCheckpointStore: any ReaderAccessCRLCheckpointStore = InMemoryReaderAccessCRLCheckpointStore(),
        projectionCheckpointStore: any RPProjectionCheckpointStore = InMemoryRPProjectionCheckpointStore()
    ) {
        self.accessCertificateCRLDER = accessCertificateCRLDER
        self.rpRegistryProjectionJWS = rpRegistryProjectionJWS
        self.trustedProjectionSigners = trustedProjectionSigners
        self.runID = runID
        self.expectedGenesisDigest = expectedGenesisDigest
        self.rpRegistryProjectionChain = rpRegistryProjectionChain
        self.expectedRPID = expectedRPID
        self.expectedServiceID = expectedServiceID
        self.expectedServiceInstanceID = expectedServiceInstanceID
        self.expectedIntendedUse = expectedIntendedUse
        self.crlCheckpointStore = crlCheckpointStore
        self.projectionCheckpointStore = projectionCheckpointStore
    }
}

/// Strict holder-side `DeviceRequest` parser and ReaderAuth verifier.
///
/// ReaderAuth is always required: an ES256 `COSE_Sign1` over
/// `ReaderAuthenticationBytes = #6.24(bstr .cbor ["ReaderAuthentication", SessionTranscript, ItemsRequestBytes])`
/// whose `x5chain` validates (EKU `1.0.18013.5.1.6`, validity, digitalSignature, CA path with trust
/// root omitted, access-certificate CRL, and signed RP registration/service/instance/purpose
/// binding) to one of the configured reader roots, and whose leaf names a non-blank relying-party
/// identity.
public enum MdocDeviceRequestVerifier {
    public static let maxRequestBytes = 64 * 1024
    static let coseHeaderAlgorithm: Int64 = 1
    static let coseHeaderX5Chain: Int64 = 33
    static let coseES256: Int64 = -7
    private static let deviceRequestKeys: Set<String> = ["version", "docRequests"]
    private static let docRequestKeys: Set<String> = ["itemsRequest", "readerAuth"]
    private static let itemsRequestKeys: Set<String> = ["docType", "nameSpaces", "requestInfo"]

    /// Structural parse plus ReaderAuth evaluation without enforcement. Structural problems
    /// (malformed CBOR, more than one `DocRequest`) are refused immediately.
    public static func inspect(
        _ deviceRequest: Data,
        sessionTranscript: Data,
        trustedReaderRoots: [Data],
        readerAccessPolicy: ProximityReaderAccessPolicy? = nil,
        now: Date = Date()
    ) throws -> ParsedMdocDeviceRequest {
        let structure: RequestStructure
        do {
            structure = try parseStructure(deviceRequest)
        } catch let refused as MdocRequestRefused {
            throw refused
        } catch {
            throw MdocRequestRefused(.malformed, "DeviceRequest is malformed")
        }
        var identity: String?
        let requestedAttributes = Set(structure.elements.values.flatMap { $0.keys })
        let failure: MdocRefusalReason?
        if let readerAuth = structure.readerAuth {
            if trustedReaderRoots.isEmpty || readerAccessPolicy == nil {
                failure = .readerTrustUnconfigured
            } else if let policy = readerAccessPolicy {
                identity = verifyReaderAuth(
                    readerAuth, sessionTranscript: sessionTranscript,
                    itemsRequestBytes: structure.itemsRequestBytes,
                    trustedReaderRoots: trustedReaderRoots,
                    accessPolicy: policy,
                    requestedAttributes: requestedAttributes,
                    now: now)
                failure = identity == nil ? .readerAuthInvalid : nil
            } else {
                failure = .readerTrustUnconfigured
            }
        } else {
            failure = .readerAuthAbsent
        }
        return ParsedMdocDeviceRequest(
            version: structure.version,
            docType: structure.docType,
            requestedElements: structure.elements.mapValues { $0.keys.sorted() },
            readerAuthPresent: structure.readerAuth != nil,
            readerAuthVerified: failure == nil,
            readerIdentity: identity,
            intentToRetain: structure.elements,
            readerAuthFailure: failure
        )
    }

    /// `inspect` followed by fail-closed enforcement of retention and ReaderAuth policy.
    public static func parse(
        _ deviceRequest: Data,
        sessionTranscript: Data,
        trustedReaderRoots: [Data],
        readerAccessPolicy: ProximityReaderAccessPolicy? = nil,
        now: Date = Date()
    ) throws -> ParsedMdocDeviceRequest {
        let parsed = try inspect(
            deviceRequest, sessionTranscript: sessionTranscript,
            trustedReaderRoots: trustedReaderRoots,
            readerAccessPolicy: readerAccessPolicy,
            now: now)
        try enforce(parsed)
        return parsed
    }

    public static func enforce(_ parsed: ParsedMdocDeviceRequest) throws {
        if parsed.anyIntentToRetain {
            throw MdocRequestRefused(.intentToRetain, "Reader requested intentToRetain=true")
        }
        if let failure = parsed.readerAuthFailure {
            throw MdocRequestRefused(failure, "ReaderAuth refused")
        }
        guard parsed.readerAuthVerified,
              let identity = parsed.readerIdentity,
              !identity.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw MdocRequestRefused(.readerAuthInvalid, "ReaderAuth not verified")
        }
    }

    /// Exact proximity age-check profile: one DocRequest for only `age_over_18`, from either the
    /// age-verification docType (`eu.europa.ec.av.1`) or the PID (`eu.europa.ec.eudi.pid.1`), in
    /// the namespace equal to that docType. Retention is never admitted.
    public static func requireAgeProfile(_ parsed: ParsedMdocDeviceRequest) throws {
        guard DisclosureMinimizer.agePresentableDocumentTypes.contains(parsed.docType) else {
            throw MdocRequestRefused(.docTypeMismatch, "Only the age-verification or PID docType is admitted")
        }
        guard parsed.requestedElements == [parsed.docType: [DisclosureMinimizer.ageAttribute]] else {
            throw MdocRequestRefused(.elementNotAvailable, "Only age_over_18 may be requested")
        }
        guard !parsed.anyIntentToRetain else {
            throw MdocRequestRefused(.intentToRetain, "Reader requested intentToRetain=true")
        }
    }

    private struct RequestStructure {
        let version: String
        let docType: String
        let itemsRequestBytes: Data
        let elements: [String: [String: Bool]]
        let readerAuth: Data?
    }

    private static func parseStructure(_ data: Data) throws -> RequestStructure {
        try requireContract(!data.isEmpty && data.count <= maxRequestBytes, "DeviceRequest size out of bounds")
        var cursor = MdocCBORCursor(data)
        let top = try cursor.readStringMap()
        try requireContract(Set(top.keys).isSubset(of: deviceRequestKeys), "DeviceRequest has unsupported keys")
        let version = try MdocCBORCursor.onlyText(try required(top["version"]))
        try requireContract(version == "1.0", "Unsupported DeviceRequest version")
        var docRequestsCursor = MdocCBORCursor(try required(top["docRequests"]))
        let docRequests = try docRequestsCursor.readEncodedArray()
        try requireContract(!docRequests.isEmpty, "DeviceRequest contains no docRequests")
        guard docRequests.count == 1 else {
            throw MdocRequestRefused(
                .multipleDocRequests, "DeviceRequest must contain exactly one DocRequest (got \(docRequests.count))")
        }
        var docCursor = MdocCBORCursor(docRequests[0])
        let docRequest = try docCursor.readStringMap()
        try requireContract(Set(docRequest.keys).isSubset(of: docRequestKeys), "DocRequest has unsupported keys")
        let itemsRequestBytes = try required(docRequest["itemsRequest"])
        var itemsTagCursor = MdocCBORCursor(itemsRequestBytes)
        let itemsCBOR = try itemsTagCursor.readTag24Bytes()
        try itemsTagCursor.requireEnd()
        var itemsCursor = MdocCBORCursor(itemsCBOR)
        let items = try itemsCursor.readStringMap()
        try requireContract(Set(items.keys).isSubset(of: itemsRequestKeys), "ItemsRequest has unsupported keys")
        let docType = try MdocCBORCursor.onlyText(try required(items["docType"]))
        try requireContract(!docType.trimmingCharacters(in: .whitespaces).isEmpty, "ItemsRequest docType must not be empty")
        var nsCursor = MdocCBORCursor(try required(items["nameSpaces"]))
        let namespaces = try nsCursor.readStringMap()
        try requireContract(!namespaces.isEmpty, "ItemsRequest nameSpaces must not be empty")
        var elements: [String: [String: Bool]] = [:]
        for (namespace, encoded) in namespaces {
            try requireContract(!namespace.isEmpty, "Blank namespace")
            var elementCursor = MdocCBORCursor(encoded)
            let perElement = try elementCursor.readStringMap()
            try requireContract(!perElement.isEmpty, "Namespace without elements")
            var intents: [String: Bool] = [:]
            for (name, intentBytes) in perElement {
                try requireContract(!name.isEmpty, "Blank element identifier")
                var intentCursor = MdocCBORCursor(intentBytes)
                intents[name] = try intentCursor.readBool()
                try intentCursor.requireEnd()
            }
            elements[namespace] = intents
        }
        return RequestStructure(
            version: version, docType: docType, itemsRequestBytes: itemsRequestBytes,
            elements: elements, readerAuth: docRequest["readerAuth"])
    }

    /// Returns the verified reader identity, or `nil` when any ReaderAuth check fails.
    private static func verifyReaderAuth(
        _ coseSign1: Data,
        sessionTranscript: Data,
        itemsRequestBytes: Data,
        trustedReaderRoots: [Data],
        accessPolicy: ProximityReaderAccessPolicy,
        requestedAttributes: Set<String>,
        now: Date
    ) -> String? {
        guard !sessionTranscript.isEmpty else { return nil }
        do {
            var cursor = MdocCBORCursor(coseSign1)
            try cursor.skipOptionalTag(18)
            let elementCount = try cursor.readHead(major: 4)
            try requireContract(elementCount == 4, "ReaderAuth must be a 4-element COSE_Sign1")
            let protectedHeader = try cursor.readBytes()
            let unprotectedHeader = try cursor.readEncoded()
            try cursor.readNull()
            let signature = try cursor.readBytes()
            try cursor.requireEnd()
            var protectedCursor = MdocCBORCursor(protectedHeader)
            let protectedMap = try protectedCursor.readIntMap()
            var unprotectedCursor = MdocCBORCursor(unprotectedHeader)
            let unprotectedMap = try unprotectedCursor.readIntMap()
            try MdocIssuerSignedVerifier.validateCOSEHeaderBuckets(
                protectedMap: protectedMap,
                unprotectedMap: unprotectedMap,
                supportedLabels: [coseHeaderAlgorithm, coseHeaderX5Chain]
            )
            var algCursor = MdocCBORCursor(try required(protectedMap[coseHeaderAlgorithm]))
            let algorithm = try algCursor.readInt()
            try requireContract(algorithm == coseES256, "ReaderAuth must use ES256")
            try algCursor.requireEnd()
            let chain = try parseX5Chain(try required(protectedMap[coseHeaderX5Chain] ?? unprotectedMap[coseHeaderX5Chain]))
            try requireContract(signature.count == 64, "ReaderAuth signature must be 64 bytes")
            let (leafSPKI, leafIssuerDER) = try validateReaderChain(chain, trustedReaderRoots: trustedReaderRoots, now: now)
            let leafKey = try WalletECDSA.publicKey(fromSPKI: leafSPKI)
            let sigStructure = CborEncoding.array(
                CborEncoding.text("Signature1"),
                CborEncoding.bytes(protectedHeader),
                CborEncoding.bytes(Data()),
                CborEncoding.bytes(MdocReaderRequestBuilder.readerAuthenticationBytes(
                    sessionTranscript: sessionTranscript, itemsRequestBytes: itemsRequestBytes))
            )
            guard WalletECDSA.verifyRaw(signature, data: sigStructure, publicKey: leafKey) else { return nil }
            let verifiedProjection = try verifyRPRegistryProjection(
                accessPolicy,
                leafDER: chain[0],
                leafSPKI: leafSPKI,
                requestedAttributes: requestedAttributes,
                now: now
            )
            try verifyAccessCertificateCRL(
                accessPolicy.accessCertificateCRLDER,
                leafDER: chain[0],
                issuerDER: leafIssuerDER,
                expectedDistributionPoint: ProximityReaderAccessPolicy.expectedCRLDistributionPoint(runID: verifiedProjection.runID),
                expectedCRLSHA256: verifiedProjection.expectedCRLSHA256,
                checkpointStore: accessPolicy.crlCheckpointStore,
                now: now
            )
            if let checkpointToSave = verifiedProjection.checkpointToSave {
                try accessPolicy.projectionCheckpointStore.save(checkpointToSave)
            }
            return try MdocCertificateNames.readerIdentity(chain[0])
        } catch {
            return nil
        }
    }

    /// Validates the presented `x5chain` against each configured root and returns `(leafSPKI, leafIssuerDER)`.
    /// The trusted root MUST be omitted from the wire `x5chain`.
    private static func validateReaderChain(_ presented: [Data], trustedReaderRoots: [Data], now: Date) throws -> (Data, Data) {
        let at = Int64(now.timeIntervalSince1970)
        for root in trustedReaderRoots where !root.isEmpty {
            guard !presented.contains(root) else { continue }
            if let spki = try? OpenID4VPX509.validate(
                chainWithoutRoot: presented, acceptedRootDER: root, intervalStart: at, intervalEnd: at) {
                let leafIssuer = presented.count >= 2 ? presented[1] : root
                return (spki, leafIssuer)
            }
        }
        throw MdocRequestRefused(.readerAuthInvalid, "Reader certificate chain is untrusted")
    }

    private struct ParsedReaderCert {
        let issuer: Data
        let subject: Data
        let serial: Data
        let spki: Data
        let extensions: [Data: Data]

        init(_ encoded: Data) throws {
            var der = DERReader(encoded)
            var outer = DERReader(try der.read(tag: 0x30))
            guard der.isAtEnd else { throw MdocRequestRefused(.readerAuthInvalid, "Trailing certificate bytes") }
            var tbs = DERReader(try outer.read(tag: 0x30))
            if tbs.nextTag == 0xa0 { _ = try tbs.read(tag: 0xa0) }
            serial = try tbs.read(tag: 0x02)
            _ = try tbs.read(tag: 0x30)
            issuer = try tbs.read(tag: 0x30)
            _ = try tbs.read(tag: 0x30)
            subject = try tbs.read(tag: 0x30)
            spki = DerEncoding.sequence(try tbs.read(tag: 0x30))
            guard tbs.nextTag == 0xa3 else { throw MdocRequestRefused(.readerAuthInvalid, "Certificate missing extensions") }
            extensions = try readExtensions(try tbs.read(tag: 0xa3), allowCritical: nil)
            guard tbs.isAtEnd else { throw MdocRequestRefused(.readerAuthInvalid, "Trailing certificate TBS bytes") }
        }
    }

    private static func readExtensions(_ encoded: Data, allowCritical: Set<Data>?) throws -> [Data: Data] {
        var der = DERReader(encoded)
        var sequence = DERReader(try der.read(tag: 0x30))
        guard der.isAtEnd else { throw MdocRequestRefused(.readerAuthInvalid, "Trailing extension bytes") }
        var values: [Data: Data] = [:]
        while !sequence.isAtEnd {
            var item = DERReader(try sequence.read(tag: 0x30))
            let oid = DerEncoding.value(tag: 0x06, try item.read(tag: 0x06))
            if item.nextTag == 0x01 {
                guard try item.read(tag: 0x01) == Data([0xff]), allowCritical?.contains(oid) != false else {
                    throw MdocRequestRefused(.readerAuthInvalid, "Unsupported critical extension")
                }
            }
            guard values.updateValue(try item.read(tag: 0x04), forKey: oid) == nil else {
                throw MdocRequestRefused(.readerAuthInvalid, "Duplicate extension OID")
            }
            guard item.isAtEnd else { throw MdocRequestRefused(.readerAuthInvalid, "Trailing extension item bytes") }
        }
        return values
    }

    private static func verifyAccessCertificateCRL(
        _ crlDER: Data,
        leafDER: Data,
        issuerDER: Data,
        expectedDistributionPoint: String,
        expectedCRLSHA256: String,
        checkpointStore: any ReaderAccessCRLCheckpointStore,
        now: Date
    ) throws {
        guard !crlDER.isEmpty else {
            throw MdocRequestRefused(.readerAuthInvalid, "Reader access certificate CRL is absent")
        }
        let derSHA256 = try WalletEncoding.sha256Hex(crlDER)
        guard derSHA256 == expectedCRLSHA256 else {
            throw MdocRequestRefused(.readerAuthInvalid, "Reader access certificate CRL digest does not match RP projection")
        }
        let leaf = try ParsedReaderCert(leafDER)
        let issuerCert = try ParsedReaderCert(issuerDER)
        guard let usage = issuerCert.extensions[DerEncoding.oid("2.5.29.15")] else {
            throw MdocRequestRefused(.readerAuthInvalid, "Reader CRL issuer lacks KeyUsage")
        }
        var keyUsage = DERReader(usage)
        let flags = try keyUsage.read(tag: 0x03)
        guard flags.count >= 2, flags[1] & 0x02 != 0 else {
            throw MdocRequestRefused(.readerAuthInvalid, "Reader CRL issuer lacks cRLSign")
        }
        let fullName = DerEncoding.value(tag: 0xa0, DerEncoding.value(tag: 0xa0,
            DerEncoding.value(tag: 0x86, Data(expectedDistributionPoint.utf8))))
        if let leafCDP = leaf.extensions[DerEncoding.oid("2.5.29.31")] {
            guard leafCDP == DerEncoding.sequence(DerEncoding.sequence(fullName)) else {
                throw MdocRequestRefused(.readerAuthInvalid, "Reader leaf CDP does not match run-bound distribution point")
            }
        }
        var der = DERReader(crlDER)
        var outer = DERReader(try der.read(tag: 0x30))
        guard der.isAtEnd else { throw MdocRequestRefused(.readerAuthInvalid, "Trailing CRL bytes") }
        let tbsDER = try outer.read(tag: 0x30)
        let algorithm = DerEncoding.oid("1.2.840.10045.4.3.2")
        guard try outer.read(tag: 0x30) == algorithm else {
            throw MdocRequestRefused(.readerAuthInvalid, "Reader CRL must use ES256")
        }
        let bits = try outer.read(tag: 0x03)
        guard outer.isAtEnd, bits.first == 0 else {
            throw MdocRequestRefused(.readerAuthInvalid, "Malformed Reader CRL signature")
        }
        let signature = try ECDSASignatureCodec.derToRawLowS(Data(bits.dropFirst()))
        var tbs = DERReader(tbsDER)
        guard try tbs.read(tag: 0x02) == Data([1]), try tbs.read(tag: 0x30) == algorithm else {
            throw MdocRequestRefused(.readerAuthInvalid, "Reader CRL must be v2 ES256")
        }
        let crlIssuer = try tbs.read(tag: 0x30)
        guard crlIssuer == issuerCert.subject, crlIssuer == leaf.issuer else {
            throw MdocRequestRefused(.readerAuthInvalid, "Reader CRL issuer mismatch")
        }
        let from = try MdocIssuerSignedVerifier.certificateDate(&tbs)
        let until = try MdocIssuerSignedVerifier.certificateDate(&tbs)
        guard from < until, until.timeIntervalSince(from) <= 86_400, from <= now, now < until else {
            throw MdocRequestRefused(.readerAuthInvalid, "Reader CRL is stale or exceeds 24 hours")
        }
        if tbs.nextTag == 0x30 {
            var entries = DERReader(try tbs.read(tag: 0x30))
            while !entries.isAtEnd {
                var entry = DERReader(try entries.read(tag: 0x30))
                let revokedSerial = try entry.read(tag: 0x02)
                guard revokedSerial != leaf.serial else {
                    throw MdocRequestRefused(.readerAuthInvalid, "Reader access certificate is revoked")
                }
                _ = try MdocIssuerSignedVerifier.certificateDate(&entry)
                if entry.nextTag == 0x30 { _ = try entry.read(tag: 0x30) }
                guard entry.isAtEnd else { throw MdocRequestRefused(.readerAuthInvalid, "Malformed CRL entry") }
            }
        }
        guard tbs.nextTag == 0xa0 else {
            throw MdocRequestRefused(.readerAuthInvalid, "Reader CRL lacks extensions")
        }
        let idpOID = DerEncoding.oid("2.5.29.28")
        let crlNumberOID = DerEncoding.oid("2.5.29.20")
        let crlExtensions = try readExtensions(try tbs.read(tag: 0xa0), allowCritical: [idpOID])
        guard tbs.isAtEnd else { throw MdocRequestRefused(.readerAuthInvalid, "Trailing CRL TBS bytes") }
        guard let idpRaw = crlExtensions[idpOID], idpRaw == DerEncoding.sequence(fullName) else {
            throw MdocRequestRefused(.readerAuthInvalid, "Reader CRL IDP missing or mismatched")
        }
        guard let crlNumberRaw = crlExtensions[crlNumberOID] else {
            throw MdocRequestRefused(.readerAuthInvalid, "Reader CRL lacks CRLNumber")
        }
        var numberReader = DERReader(crlNumberRaw)
        let numberBytes = try numberReader.read(tag: 0x02)
        guard numberReader.isAtEnd, !numberBytes.isEmpty, numberBytes.count <= 20, (numberBytes[0] & 0x80) == 0,
              !(numberBytes.count > 1 && numberBytes[0] == 0 && (numberBytes[1] & 0x80) == 0) else {
            throw MdocRequestRefused(.readerAuthInvalid, "Invalid CRLNumber extension")
        }
        let issuerKey = try WalletECDSA.publicKey(fromSPKI: issuerCert.spki)
        guard WalletECDSA.verifyRaw(signature, data: DerEncoding.sequence(tbsDER), publicKey: issuerKey) else {
            throw MdocRequestRefused(.readerAuthInvalid, "Reader CRL signature invalid")
        }
        let prior = try checkpointStore.load(distributionPoint: expectedDistributionPoint)
        if let prior {
            let cmp = LivePoaIssuerTrust.compareUnsignedBigInt(numberBytes, prior.crlNumberBytes)
            guard cmp > 0 || (cmp == 0 && derSHA256 == prior.derSHA256) else {
                throw MdocRequestRefused(.readerAuthInvalid, "Reader CRL rollback or fork rejected")
            }
            if cmp > 0 {
                try checkpointStore.save(ReaderAccessCRLCheckpoint(
                    distributionPoint: expectedDistributionPoint,
                    crlNumberBytes: numberBytes,
                    derSHA256: derSHA256
                ))
            }
        } else {
            try checkpointStore.save(ReaderAccessCRLCheckpoint(
                distributionPoint: expectedDistributionPoint,
                crlNumberBytes: numberBytes,
                derSHA256: derSHA256
            ))
        }
    }

    private struct VerifiedProjectionLink {
        let runID: String
        let sequence: Int64
        let previousDigest: String
        let issuedAt: Date
        let expiresAt: Date
        let envelopeSHA256: String
        let payloadObject: [String: Any]
    }

    private struct VerifiedRPProjection {
        let runID: String
        let expectedCRLSHA256: String
        let checkpointToSave: RPProjectionCheckpoint?
    }

    private static let canonicalProjectionPayloadKeys: Set<String> = [
        "registry_profile",
        "registration_certificate",
        "alternative_access_profile",
        "alternative_access_result",
        "records",
    ]

    private static let canonicalAccessRefKeys: Set<String> = [
        "leaf_der_sha256",
        "leaf_spki_sha256",
        "leaf_key_id",
        "issuer_key_id",
        "serial_hex",
        "subject_cn",
        "not_before",
        "not_after",
        "crl_distribution_point",
        "crl_sha256",
        "crl_this_update",
        "crl_next_update",
        "status",
        "binding",
    ]

    private static let canonicalAccessBindingKeys: Set<String> = [
        "rp_id",
        "service_id",
        "service_instance_id",
        "intended_use",
        "policy_version",
        "allowed_attributes_sha256",
    ]

    public static func verifyRPProjectionChain(
        _ chain: [String],
        policy: ProximityReaderAccessPolicy,
        now: Date,
        commitCheckpoint: Bool = true
    ) throws -> VerifiedRPProjectionChainHead {
        guard !policy.trustedProjectionSigners.isEmpty, (1...1_024).contains(chain.count) else {
            throw MdocRequestRefused(.readerAuthInvalid, "RP registry projection chain or trusted signers invalid")
        }
        let links = try chain.map { try verifyProjectionLink($0, policy: policy) }
        guard let first = links.first, let head = links.last else {
            throw MdocRequestRefused(.readerAuthInvalid, "RP registry projection chain empty")
        }
        let runID = first.runID
        for index in 1..<links.count {
            let prev = links[index - 1]
            let curr = links[index]
            guard curr.runID == runID,
                  curr.sequence == prev.sequence + 1,
                  curr.previousDigest == prev.envelopeSHA256,
                  curr.issuedAt >= prev.issuedAt else {
                throw MdocRequestRefused(.readerAuthInvalid, "RP registry projection chain break or non-contiguous sequence")
            }
        }
        let zeroDigest = String(repeating: "0", count: 64)
        let prior = try policy.projectionCheckpointStore.load(runID: runID)
        let checkpoint = RPProjectionCheckpoint(runID: runID, sequence: head.sequence, envelopeSHA256: head.envelopeSHA256)
        let shouldSave: Bool
        if let prior {
            if links.count == 1 && head.envelopeSHA256 == prior.envelopeSHA256 {
                guard head.sequence == prior.sequence else {
                    throw MdocRequestRefused(.readerAuthInvalid, "RP registry projection replay sequence mismatch")
                }
                shouldSave = false
            } else if first.sequence == 0 {
                if let expectedGenesis = policy.expectedGenesisDigest {
                    guard fullyMatches(expectedGenesis, "[0-9a-f]{64}"), first.envelopeSHA256 == expectedGenesis else {
                        throw MdocRequestRefused(.readerAuthInvalid, "RP registry projection genesis digest mismatch")
                    }
                }
                guard let anchor = links.first(where: { $0.sequence == prior.sequence }),
                      anchor.envelopeSHA256 == prior.envelopeSHA256,
                      head.sequence >= prior.sequence else {
                    throw MdocRequestRefused(.readerAuthInvalid, "RP registry projection chain does not pass through checkpoint")
                }
                shouldSave = head.sequence > prior.sequence
            } else {
                guard first.sequence == prior.sequence + 1,
                      first.previousDigest == prior.envelopeSHA256 else {
                    throw MdocRequestRefused(.readerAuthInvalid, "RP registry projection rollback, gap, or fork rejected")
                }
                shouldSave = true
            }
        } else {
            guard first.sequence == 0, first.previousDigest == zeroDigest else {
                throw MdocRequestRefused(.readerAuthInvalid, "First accepted RP registry projection must start at sequence 0 genesis")
            }
            guard let expectedGenesis = policy.expectedGenesisDigest,
                  fullyMatches(expectedGenesis, "[0-9a-f]{64}"),
                  first.envelopeSHA256 == expectedGenesis else {
                throw MdocRequestRefused(.readerAuthInvalid, "RP registry projection sequence-0 genesis digest does not match bootstrap pin")
            }
            shouldSave = true
        }
        guard head.issuedAt <= now.addingTimeInterval(300), now < head.expiresAt else {
            throw MdocRequestRefused(.readerAuthInvalid, "RP registry projection inactive or stale")
        }
        let payloadObject = head.payloadObject
        guard Set(payloadObject.keys) == canonicalProjectionPayloadKeys,
              let registryProfile = payloadObject["registry_profile"] as? String,
              !registryProfile.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              let regCert = payloadObject["registration_certificate"] as? String,
              regCert == "DISABLED",
              let altProfile = payloadObject["alternative_access_profile"] as? String,
              !altProfile.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              let altResult = payloadObject["alternative_access_result"] as? String,
              !altResult.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              let records = payloadObject["records"] as? [[String: Any]],
              !records.isEmpty else {
            throw MdocRequestRefused(.readerAuthInvalid, "RP registry projection payload schema invalid")
        }
        let expectedDP = ProximityReaderAccessPolicy.expectedCRLDistributionPoint(runID: runID)
        var crlSHA256: String?
        var crlDP: String?
        for record in records {
            if let certRef = record["access_certificate_reference"] as? [String: Any],
               let dp = certRef["crl_distribution_point"] as? String, dp == expectedDP,
               let sha = certRef["crl_sha256"] as? String, fullyMatches(sha, "[0-9a-f]{64}") {
                if let existing = crlSHA256, existing != sha {
                    crlSHA256 = nil
                    break
                }
                crlSHA256 = sha
                crlDP = dp
            }
        }
        if commitCheckpoint && shouldSave {
            try policy.projectionCheckpointStore.save(checkpoint)
        }
        return VerifiedRPProjectionChainHead(
            runID: runID,
            headJWS: chain.last!.trimmingCharacters(in: .whitespacesAndNewlines),
            checkpoint: checkpoint,
            issuedAt: head.issuedAt,
            expiresAt: head.expiresAt,
            expectedCRLSHA256: crlSHA256,
            crlDistributionPoint: crlDP
        )
    }

    private static func verifyProjectionLink(
        _ rawCompact: String,
        policy: ProximityReaderAccessPolicy
    ) throws -> VerifiedProjectionLink {
        let compact = rawCompact.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !compact.isEmpty, compact.utf8.count <= 65_536 else {
            throw MdocRequestRefused(.readerAuthInvalid, "RP registry projection JWS out of bounds")
        }
        let parts = compact.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 3, parts.allSatisfy({ !$0.isEmpty && fullyMatches($0, "[A-Za-z0-9_-]+") }) else {
            throw MdocRequestRefused(.readerAuthInvalid, "RP registry projection JWS malformed")
        }
        let headerBytes = try WalletEncoding.decodeBase64URL(parts[0], field: "RP projection header")
        let payloadBytes = try WalletEncoding.decodeBase64URL(parts[1], field: "RP projection payload")
        let signatureBytes = try WalletEncoding.decodeBase64URL(parts[2], field: "RP projection signature")
        guard WalletEncoding.base64URL(headerBytes) == parts[0],
              WalletEncoding.base64URL(payloadBytes) == parts[1],
              WalletEncoding.base64URL(signatureBytes) == parts[2],
              LivePIDPairActivation.isLowSRaw(signatureBytes) else {
            throw MdocRequestRefused(.readerAuthInvalid, "RP registry projection encoding or low-S signature invalid")
        }
        let header = try LiveResponseJSON.object(headerBytes)
        let envelope = try LiveResponseJSON.object(payloadBytes)
        guard Set(header.keys) == ["alg", "kid", "typ"],
              try CanonicalJSON.encode(header) == headerBytes,
              header["alg"] as? String == "ES256",
              header["typ"] as? String == ProximityReaderAccessPolicy.projectionMediaType,
              let kid = header["kid"] as? String,
              kid.hasPrefix(ProximityReaderAccessPolicy.projectionKeyPrefix) else {
            throw MdocRequestRefused(.readerAuthInvalid, "RP registry projection header invalid")
        }
        let signingInput = Data("\(parts[0]).\(parts[1])".utf8)
        let matchedSigner = try policy.trustedProjectionSigners.first { signer in
            let expectedKid = ProximityReaderAccessPolicy.projectionKeyPrefix +
                WalletEncoding.base64URL(try WalletCrypto.sha256(signer.spkiDER))
            return expectedKid == kid
        }
        guard let signer = matchedSigner,
              WalletECDSA.verifyRaw(signatureBytes, data: signingInput, publicKey: signer) else {
            throw MdocRequestRefused(.readerAuthInvalid, "RP registry projection signature invalid")
        }
        let expectedEnvelopeKeys: Set<String> = [
            "profile_id", "run_id", "sequence", "issued_at", "expires_at",
            "previous_digest", "payload_digest", "payload",
        ]
        guard Set(envelope.keys) == expectedEnvelopeKeys,
              try CanonicalJSON.encode(envelope) == payloadBytes,
              envelope["profile_id"] as? String == ProximityReaderAccessPolicy.projectionProfileID,
              let runID = envelope["run_id"] as? String,
              !runID.isEmpty,
              let issuedAtRaw = envelope["issued_at"] as? String,
              let expiresAtRaw = envelope["expires_at"] as? String,
              let issuedAt = LivePIDPairActivation.parseRFC3339(issuedAtRaw),
              let expiresAt = LivePIDPairActivation.parseRFC3339(expiresAtRaw),
              let previousDigest = envelope["previous_digest"] as? String,
              let payloadDigest = envelope["payload_digest"] as? String,
              let payloadObject = envelope["payload"] as? [String: Any] else {
            throw MdocRequestRefused(.readerAuthInvalid, "RP registry projection envelope invalid")
        }
        let sequence = try LiveCredentialWire.integer(envelope["sequence"])
        guard sequence >= 0 else {
            throw MdocRequestRefused(.readerAuthInvalid, "RP registry projection sequence negative")
        }
        if let expectedRunID = policy.runID, expectedRunID != runID {
            throw MdocRequestRefused(.readerAuthInvalid, "RP registry projection run_id mismatch")
        }
        let zeroDigest = String(repeating: "0", count: 64)
        if sequence == 0 {
            guard previousDigest == zeroDigest else {
                throw MdocRequestRefused(.readerAuthInvalid, "RP registry projection genesis previous_digest invalid")
            }
        } else {
            guard fullyMatches(previousDigest, "[0-9a-f]{64}"), previousDigest != zeroDigest else {
                throw MdocRequestRefused(.readerAuthInvalid, "RP registry projection previous_digest invalid")
            }
        }
        guard issuedAt < expiresAt, Int64(expiresAt.timeIntervalSince(issuedAt)) == 86_400 else {
            throw MdocRequestRefused(.readerAuthInvalid, "RP registry projection validity window invalid")
        }
        let computedPayloadDigest = try WalletEncoding.sha256Hex(CanonicalJSON.encode(payloadObject))
        guard payloadDigest == computedPayloadDigest else {
            throw MdocRequestRefused(.readerAuthInvalid, "RP registry projection payload_digest mismatch")
        }
        let envelopeSHA256 = try WalletEncoding.sha256Hex(Data(compact.utf8))
        return VerifiedProjectionLink(
            runID: runID,
            sequence: sequence,
            previousDigest: previousDigest,
            issuedAt: issuedAt,
            expiresAt: expiresAt,
            envelopeSHA256: envelopeSHA256,
            payloadObject: payloadObject
        )
    }

    private static func verifyRPRegistryProjection(
        _ policy: ProximityReaderAccessPolicy,
        leafDER: Data,
        leafSPKI: Data,
        requestedAttributes: Set<String>,
        now: Date
    ) throws -> VerifiedRPProjection {
        guard !policy.trustedProjectionSigners.isEmpty, !policy.rpRegistryProjectionJWS.isEmpty else {
            throw MdocRequestRefused(.readerAuthInvalid, "RP registry projection or trusted signers absent")
        }
        let rawChain: [String]
        if !policy.rpRegistryProjectionChain.isEmpty {
            guard policy.rpRegistryProjectionChain.last?.trimmingCharacters(in: .whitespacesAndNewlines) ==
                    policy.rpRegistryProjectionJWS.trimmingCharacters(in: .whitespacesAndNewlines) else {
                throw MdocRequestRefused(.readerAuthInvalid, "RP registry projection chain head mismatch")
            }
            rawChain = policy.rpRegistryProjectionChain
        } else {
            rawChain = [policy.rpRegistryProjectionJWS]
        }
        guard (1...1_024).contains(rawChain.count) else {
            throw MdocRequestRefused(.readerAuthInvalid, "RP registry projection chain length out of bounds")
        }
        let links = try rawChain.map { try verifyProjectionLink($0, policy: policy) }
        guard let first = links.first, let head = links.last else {
            throw MdocRequestRefused(.readerAuthInvalid, "RP registry projection chain empty")
        }
        let runID = first.runID
        for index in 1..<links.count {
            let prev = links[index - 1]
            let curr = links[index]
            guard curr.runID == runID,
                  curr.sequence == prev.sequence + 1,
                  curr.previousDigest == prev.envelopeSHA256,
                  curr.issuedAt >= prev.issuedAt else {
                throw MdocRequestRefused(.readerAuthInvalid, "RP registry projection chain break or non-contiguous sequence")
            }
        }
        let zeroDigest = String(repeating: "0", count: 64)
        let prior = try policy.projectionCheckpointStore.load(runID: runID)
        let checkpointToSave: RPProjectionCheckpoint?
        if let prior {
            if links.count == 1 && head.envelopeSHA256 == prior.envelopeSHA256 {
                guard head.sequence == prior.sequence else {
                    throw MdocRequestRefused(.readerAuthInvalid, "RP registry projection replay sequence mismatch")
                }
                checkpointToSave = nil
            } else if first.sequence == 0 {
                if let expectedGenesis = policy.expectedGenesisDigest {
                    guard fullyMatches(expectedGenesis, "[0-9a-f]{64}"), first.envelopeSHA256 == expectedGenesis else {
                        throw MdocRequestRefused(.readerAuthInvalid, "RP registry projection genesis digest mismatch")
                    }
                }
                guard let anchor = links.first(where: { $0.sequence == prior.sequence }),
                      anchor.envelopeSHA256 == prior.envelopeSHA256,
                      head.sequence >= prior.sequence else {
                    throw MdocRequestRefused(.readerAuthInvalid, "RP registry projection chain does not pass through checkpoint")
                }
                checkpointToSave = head.sequence > prior.sequence
                    ? RPProjectionCheckpoint(runID: runID, sequence: head.sequence, envelopeSHA256: head.envelopeSHA256)
                    : nil
            } else {
                guard first.sequence == prior.sequence + 1,
                      first.previousDigest == prior.envelopeSHA256 else {
                    throw MdocRequestRefused(.readerAuthInvalid, "RP registry projection rollback, gap, or fork rejected")
                }
                checkpointToSave = RPProjectionCheckpoint(runID: runID, sequence: head.sequence, envelopeSHA256: head.envelopeSHA256)
            }
        } else {
            guard first.sequence == 0, first.previousDigest == zeroDigest else {
                throw MdocRequestRefused(.readerAuthInvalid, "First accepted RP registry projection must start at sequence 0 genesis")
            }
            guard let expectedGenesis = policy.expectedGenesisDigest,
                  fullyMatches(expectedGenesis, "[0-9a-f]{64}"),
                  first.envelopeSHA256 == expectedGenesis else {
                throw MdocRequestRefused(.readerAuthInvalid, "RP registry projection sequence-0 genesis digest does not match bootstrap pin")
            }
            checkpointToSave = RPProjectionCheckpoint(runID: runID, sequence: head.sequence, envelopeSHA256: head.envelopeSHA256)
        }
        guard head.issuedAt <= now.addingTimeInterval(300), now < head.expiresAt else {
            throw MdocRequestRefused(.readerAuthInvalid, "RP registry projection inactive or stale")
        }
        let payloadObject = head.payloadObject
        guard Set(payloadObject.keys) == canonicalProjectionPayloadKeys,
              let registryProfile = payloadObject["registry_profile"] as? String,
              !registryProfile.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              let regCert = payloadObject["registration_certificate"] as? String,
              regCert == "DISABLED",
              let altProfile = payloadObject["alternative_access_profile"] as? String,
              !altProfile.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              let altResult = payloadObject["alternative_access_result"] as? String,
              !altResult.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              let records = payloadObject["records"] as? [[String: Any]],
              !records.isEmpty else {
            throw MdocRequestRefused(.readerAuthInvalid, "RP registry projection payload schema invalid")
        }
        let leafDERHash = try WalletEncoding.sha256Hex(leafDER)
        let leafSPKIHash = try WalletEncoding.sha256Hex(leafSPKI)
        let matchingRecords = records.filter { record in
            guard let certRef = record["access_certificate_reference"] as? [String: Any] else { return false }
            return (certRef["leaf_der_sha256"] as? String) == leafDERHash &&
                (certRef["leaf_spki_sha256"] as? String) == leafSPKIHash
        }
        guard matchingRecords.count == 1, let record = matchingRecords.first else {
            throw MdocRequestRefused(.readerAuthInvalid, "Reader leaf binding not uniquely registered in RP projection")
        }
        guard let rpID = record["rp_id"] as? String, !rpID.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              let serviceID = record["service_id"] as? String, !serviceID.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              let serviceInstanceID = record["service_instance_id"] as? String, !serviceInstanceID.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              let intendedUse = record["intended_use"] as? String, !intendedUse.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              let policyVersion = record["policy_version"] as? String, !policyVersion.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              let allowedList = record["allowed_attributes"] as? [String], !allowedList.isEmpty,
              let status = record["status"] as? String, status == "REGISTERED",
              let certRef = record["access_certificate_reference"] as? [String: Any],
              Set(certRef.keys) == canonicalAccessRefKeys,
              certRef["status"] as? String == "VALID",
              let crlDP = certRef["crl_distribution_point"] as? String,
              crlDP == ProximityReaderAccessPolicy.expectedCRLDistributionPoint(runID: runID),
              let expectedCRLSHA256 = certRef["crl_sha256"] as? String,
              fullyMatches(expectedCRLSHA256, "[0-9a-f]{64}"),
              let notBeforeRaw = certRef["not_before"] as? String,
              let notAfterRaw = certRef["not_after"] as? String,
              let notBefore = LivePIDPairActivation.parseRFC3339(notBeforeRaw),
              let notAfter = LivePIDPairActivation.parseRFC3339(notAfterRaw),
              notBefore < notAfter, notBefore <= now, now < notAfter,
              let crlThisRaw = certRef["crl_this_update"] as? String,
              let crlNextRaw = certRef["crl_next_update"] as? String,
              let crlThis = LivePIDPairActivation.parseRFC3339(crlThisRaw),
              let crlNext = LivePIDPairActivation.parseRFC3339(crlNextRaw),
              crlThis < crlNext, crlThis <= now, now < crlNext,
              let binding = certRef["binding"] as? [String: Any],
              Set(binding.keys) == canonicalAccessBindingKeys,
              binding["rp_id"] as? String == rpID,
              binding["service_id"] as? String == serviceID,
              binding["service_instance_id"] as? String == serviceInstanceID,
              binding["intended_use"] as? String == intendedUse,
              binding["policy_version"] as? String == policyVersion,
              let allowedDigest = binding["allowed_attributes_sha256"] as? String else {
            throw MdocRequestRefused(.readerAuthInvalid, "RP registration record inactive or malformed")
        }
        let uniqueAllowed = Set(allowedList)
        guard uniqueAllowed.count == allowedList.count else {
            throw MdocRequestRefused(.readerAuthInvalid, "RP allowed_attributes contains duplicates")
        }
        let sortedAllowed = uniqueAllowed.sorted()
        let expectedAttrDigest = try WalletEncoding.sha256Hex(CanonicalJSON.encode([
            "allowed_attributes": sortedAllowed,
            "domain": "BGOW_RP_ALLOWED_ATTRIBUTES_V1",
        ] as [String: Any]))
        guard expectedAttrDigest == allowedDigest else {
            throw MdocRequestRefused(.readerAuthInvalid, "RP allowed_attributes_sha256 mismatch")
        }
        if let expected = policy.expectedRPID, rpID != expected {
            throw MdocRequestRefused(.readerAuthInvalid, "RP ID mismatch")
        }
        if let expected = policy.expectedServiceID, serviceID != expected {
            throw MdocRequestRefused(.readerAuthInvalid, "RP service ID mismatch")
        }
        if let expected = policy.expectedServiceInstanceID, serviceInstanceID != expected {
            throw MdocRequestRefused(.readerAuthInvalid, "RP service instance ID mismatch")
        }
        if let expected = policy.expectedIntendedUse, intendedUse != expected {
            throw MdocRequestRefused(.readerAuthInvalid, "RP intended use mismatch")
        }
        guard !requestedAttributes.isEmpty, requestedAttributes.isSubset(of: uniqueAllowed) else {
            throw MdocRequestRefused(.readerAuthInvalid, "Requested attributes exceed RP registration policy")
        }
        return VerifiedRPProjection(
            runID: runID,
            expectedCRLSHA256: expectedCRLSHA256,
            checkpointToSave: checkpointToSave
        )
    }

    static func parseX5Chain(_ encoded: Data) throws -> [Data] {
        var cursor = MdocCBORCursor(encoded)
        switch try cursor.peekMajor() {
        case 2:
            let single = try cursor.readBytes()
            try cursor.requireEnd()
            try requireContract(!single.isEmpty, "x5chain certificate is empty")
            return [single]
        case 4:
            let count = try cursor.readHead(major: 4)
            try requireContract((2...8).contains(count), "x5chain length out of bounds")
            var certificates: [Data] = []
            for _ in 0..<count {
                let der = try cursor.readBytes()
                try requireContract(!der.isEmpty, "x5chain certificate is empty")
                certificates.append(der)
            }
            try cursor.requireEnd()
            return certificates
        default:
            throw WalletContractError.rejected("x5chain must be a bstr or an array of bstr")
        }
    }

    private static func required(_ value: Data?) throws -> Data {
        guard let value else { throw WalletContractError.rejected("Required CBOR field is absent") }
        return value
    }
}

/// Minimal X.509 subject-name reader for the relying-party identity shown on the consent screen.
enum MdocCertificateNames {
    private static let commonName = DerEncoding.oid("2.5.4.3")
    private static let organization = DerEncoding.oid("2.5.4.10")

    static func readerIdentity(_ certificateDER: Data) throws -> String? {
        var envelope = DERReader(certificateDER)
        var certificate = DERReader(try envelope.read(tag: 0x30))
        var body = DERReader(try certificate.read(tag: 0x30))
        if body.nextTag == 0xa0 { _ = try body.read(tag: 0xa0) }
        _ = try body.read(tag: 0x02)
        _ = try body.read(tag: 0x30) // signature algorithm
        _ = try body.read(tag: 0x30) // issuer
        _ = try body.read(tag: 0x30) // validity
        var subject = DERReader(try body.read(tag: 0x30))
        var attributes: [Data: String] = [:]
        while !subject.isAtEnd {
            var set = DERReader(try subject.read(tag: 0x31))
            while !set.isAtEnd {
                var pair = DERReader(try set.read(tag: 0x30))
                let oid = DerEncoding.value(tag: 0x06, try pair.read(tag: 0x06))
                guard let tag = pair.nextTag, [0x0c, 0x13, 0x16].contains(tag) else { continue }
                let value = String(decoding: try pair.read(tag: tag), as: UTF8.self)
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                if attributes[oid] == nil, !value.isEmpty { attributes[oid] = value }
            }
        }
        return attributes[commonName] ?? attributes[organization]
    }
}

/// Reader-side construction of a signed ISO/IEC 18013-5 `DeviceRequest` (tests and interop).
public enum MdocReaderRequestBuilder {
    private static let protectedHeader = CborEncoding.map([(CborEncoding.integer(1), CborEncoding.integer(-7))])

    /// `ItemsRequestBytes = #6.24(bstr .cbor ItemsRequest)`.
    public static func itemsRequestBytes(
        docType: String, elements: [(namespace: String, names: [String])], intentToRetain: Bool = false
    ) -> Data {
        let namespaces = elements.map { entry in
            (CborEncoding.text(entry.namespace), CborEncoding.map(entry.names.map {
                (CborEncoding.text($0), mdocCBORBoolean(intentToRetain))
            }))
        }
        let items = CborEncoding.map([
            (CborEncoding.text("docType"), CborEncoding.text(docType)),
            (CborEncoding.text("nameSpaces"), CborEncoding.map(namespaces)),
        ])
        return mdocTag24(CborEncoding.bytes(items))
    }

    /// `ReaderAuthenticationBytes = #6.24(bstr .cbor ["ReaderAuthentication", SessionTranscript, ItemsRequestBytes])`.
    public static func readerAuthenticationBytes(sessionTranscript: Data, itemsRequestBytes: Data) -> Data {
        mdocTag24(CborEncoding.bytes(CborEncoding.array(
            CborEncoding.text("ReaderAuthentication"), sessionTranscript, itemsRequestBytes)))
    }

    /// COSE `Sig_structure` the reader key signs (ES256, detached payload).
    public static func readerAuthSigStructure(sessionTranscript: Data, itemsRequestBytes: Data) -> Data {
        CborEncoding.array(
            CborEncoding.text("Signature1"), CborEncoding.bytes(protectedHeader), CborEncoding.bytes(Data()),
            CborEncoding.bytes(readerAuthenticationBytes(
                sessionTranscript: sessionTranscript, itemsRequestBytes: itemsRequestBytes)))
    }

    /// Builds `{version: "1.0", docRequests: [{itemsRequest, readerAuth}]}` with a detached ES256
    /// `COSE_Sign1` carrying `x5chain` (label 33) in the unprotected header.
    public static func signedDeviceRequest(
        sessionTranscript: Data, itemsRequestBytes: Data, x5chainDER: [Data],
        signRaw: (Data) throws -> Data
    ) throws -> Data {
        try requireContract(!x5chainDER.isEmpty && x5chainDER.allSatisfy { !$0.isEmpty }, "x5chain is required")
        let signature = try signRaw(readerAuthSigStructure(
            sessionTranscript: sessionTranscript, itemsRequestBytes: itemsRequestBytes))
        try requireContract(signature.count == 64, "ES256 signature must be 64 bytes")
        let chain = x5chainDER.count == 1
            ? CborEncoding.bytes(x5chainDER[0])
            : CborEncoding.array(x5chainDER.map { CborEncoding.bytes($0) })
        let readerAuth = CborEncoding.array(
            CborEncoding.bytes(protectedHeader),
            CborEncoding.map([(CborEncoding.integer(33), chain)]),
            CborEncoding.null,
            CborEncoding.bytes(signature)
        )
        return CborEncoding.map([
            (CborEncoding.text("version"), CborEncoding.text("1.0")),
            (CborEncoding.text("docRequests"), CborEncoding.array(CborEncoding.map([
                (CborEncoding.text("itemsRequest"), itemsRequestBytes),
                (CborEncoding.text("readerAuth"), readerAuth),
            ]))),
        ])
    }
}

/// Holder-side selective-disclosure `DeviceResponse` builder. It never echoes the reader's
/// docType: the response docType is the issuer-signed MSO docType, which must equal the requested
/// docType. Only requested-and-consented `IssuerSignedItem`s (exact Tag 24 bytes) are released.
public enum MdocDeviceResponseBuilder {
    /// Reads the MSO docType from an `IssuerSigned` structure's `issuerAuth` payload.
    public static func issuerSignedDocType(_ issuerSigned: Data) throws -> String {
        do {
            var cursor = MdocCBORCursor(issuerSigned)
            let map = try cursor.readStringMap()
            guard let issuerAuth = map["issuerAuth"] else { throw WalletContractError.rejected("missing issuerAuth") }
            var auth = MdocCBORCursor(issuerAuth)
            try auth.skipOptionalTag(18)
            let elementCount = try auth.readHead(major: 4)
            try requireContract(elementCount == 4, "issuerAuth is not a COSE_Sign1")
            _ = try auth.readBytes()
            _ = try auth.readEncoded()
            let payload = try auth.readBytes()
            _ = try auth.readBytes()
            try auth.requireEnd()
            var outer = MdocCBORCursor(payload)
            let msoBytes: Data
            if outer.isTag24 {
                msoBytes = try outer.readTag24Bytes()
                try outer.requireEnd()
            } else {
                msoBytes = payload
            }
            var msoCursor = MdocCBORCursor(msoBytes)
            let mso = try msoCursor.readStringMap()
            guard let docTypeBytes = mso["docType"] else { throw WalletContractError.rejected("MSO missing docType") }
            let docType = try MdocCBORCursor.onlyText(docTypeBytes)
            try requireContract(!docType.isEmpty, "MSO docType is blank")
            return docType
        } catch {
            throw MdocRequestRefused(.credentialUnavailable, "IssuerSigned is unusable")
        }
    }

    /// Fails closed unless the credential can satisfy every requested element of `request`.
    public static func requireSatisfiable(_ request: ParsedMdocDeviceRequest, issuerSigned: Data) throws {
        guard try issuerSignedDocType(issuerSigned) == request.docType else {
            throw MdocRequestRefused(.docTypeMismatch, "Requested docType does not match the credential")
        }
        let available = try availableElements(issuerSigned)
        for (namespace, names) in request.requestedElements {
            for name in names where available[namespace]?.contains(name) != true {
                throw MdocRequestRefused(.elementNotAvailable, "Requested element is unavailable")
            }
        }
    }

    public static func build(
        request: ParsedMdocDeviceRequest,
        issuerSigned: Data,
        sessionTranscript: Data,
        consentedElements: [String: Set<String>]? = nil,
        signRaw: (Data) throws -> Data
    ) throws -> Data {
        try MdocDeviceRequestVerifier.enforce(request)
        try requireSatisfiable(request, issuerSigned: issuerSigned)
        let docType = try issuerSignedDocType(issuerSigned)
        let consent = consentedElements ?? request.requestedElements.mapValues { Set($0) }
        var released: [(String, Set<String>)] = []
        for namespace in request.requestedElements.keys.sorted() {
            let names = Set((request.requestedElements[namespace] ?? []).filter { consent[namespace]?.contains($0) == true })
            if !names.isEmpty { released.append((namespace, names)) }
        }
        guard !released.isEmpty else {
            throw MdocRequestRefused(.elementNotAvailable, "No consented element to release")
        }
        var issuerCursor = MdocCBORCursor(issuerSigned)
        let issuerMap = try issuerCursor.readStringMap()
        guard let issuerAuth = issuerMap["issuerAuth"], let namespacesBytes = issuerMap["nameSpaces"] else {
            throw MdocRequestRefused(.credentialUnavailable, "IssuerSigned is unusable")
        }
        var namespacesCursor = MdocCBORCursor(namespacesBytes)
        let namespaces = try namespacesCursor.readStringMap()
        var filtered: [(Data, Data)] = []
        for (namespace, names) in released {
            guard let itemsBytes = namespaces[namespace] else {
                throw MdocRequestRefused(.elementNotAvailable, "Requested namespace is unavailable")
            }
            var itemsCursor = MdocCBORCursor(itemsBytes)
            let items = try itemsCursor.readEncodedArray().filter { names.contains((try? elementIdentifier($0)) ?? "") }
            guard Set(try items.map(elementIdentifier)) == names, items.count == names.count else {
                throw MdocRequestRefused(.elementNotAvailable, "Released items do not match consent")
            }
            filtered.append((CborEncoding.text(namespace), CborEncoding.array(items)))
        }
        let deviceNameSpacesBytes = mdocTag24(CborEncoding.bytes(CborEncoding.map([])))
        let deviceAuthBytes = mdocTag24(CborEncoding.bytes(CborEncoding.array(
            CborEncoding.text("DeviceAuthentication"),
            sessionTranscript,
            CborEncoding.text(docType),
            deviceNameSpacesBytes
        )))
        let deviceSignature: Data
        do {
            deviceSignature = try CoseSign1.signDetached(deviceAuthBytes, signRaw: signRaw)
        } catch is WalletContractError {
            throw MdocRequestRefused(.signingFailed, "DeviceAuthentication signature is malformed")
        }
        return CborEncoding.map([
            (CborEncoding.text("version"), CborEncoding.text("1.0")),
            (CborEncoding.text("documents"), CborEncoding.array(
                CborEncoding.map([
                    (CborEncoding.text("docType"), CborEncoding.text(docType)),
                    (CborEncoding.text("issuerSigned"), CborEncoding.map([
                        (CborEncoding.text("nameSpaces"), CborEncoding.map(filtered)),
                        (CborEncoding.text("issuerAuth"), issuerAuth),
                    ])),
                    (CborEncoding.text("deviceSigned"), CborEncoding.map([
                        (CborEncoding.text("nameSpaces"), deviceNameSpacesBytes),
                        (CborEncoding.text("deviceAuth"), CborEncoding.map([
                            (CborEncoding.text("deviceSignature"), deviceSignature),
                        ])),
                    ])),
                ])
            )),
            (CborEncoding.text("status"), CborEncoding.integer(Int64(ProximityPresentationClient.deviceResponseStatus))),
        ])
    }

    private static func availableElements(_ issuerSigned: Data) throws -> [String: Set<String>] {
        do {
            var cursor = MdocCBORCursor(issuerSigned)
            let map = try cursor.readStringMap()
            guard let namespacesBytes = map["nameSpaces"] else { throw WalletContractError.rejected("missing nameSpaces") }
            var namespacesCursor = MdocCBORCursor(namespacesBytes)
            var result: [String: Set<String>] = [:]
            for (namespace, itemsBytes) in try namespacesCursor.readStringMap() {
                var itemsCursor = MdocCBORCursor(itemsBytes)
                result[namespace] = Set(try itemsCursor.readEncodedArray().map(elementIdentifier))
            }
            return result
        } catch {
            throw MdocRequestRefused(.credentialUnavailable, "IssuerSigned nameSpaces are unusable")
        }
    }

    private static func elementIdentifier(_ itemTag24: Data) throws -> String {
        var cursor = MdocCBORCursor(itemTag24)
        let inner = try cursor.readTag24Bytes()
        try cursor.requireEnd()
        var itemCursor = MdocCBORCursor(inner)
        let item = try itemCursor.readStringMap()
        guard let identifier = item["elementIdentifier"] else {
            throw WalletContractError.rejected("IssuerSignedItem missing elementIdentifier")
        }
        return try MdocCBORCursor.onlyText(identifier)
    }
}

struct MdocCBORCursor {
    private let bytes: [UInt8]
    private var offset = 0

    init(_ data: Data) {
        self.bytes = Array(data)
    }

    static func onlyText(_ data: Data) throws -> String {
        var cursor = MdocCBORCursor(data)
        let text = try cursor.readText()
        try cursor.requireEnd()
        return text
    }

    func peekMajor() throws -> UInt8 {
        try peek() >> 5
    }

    var isTag24: Bool {
        offset + 1 < bytes.count && bytes[offset] == 0xd8 && bytes[offset + 1] == 0x18
    }

    mutating func skipOptionalTag(_ tag: Int) throws {
        guard try peekMajor() == 6 else { return }
        let found = try readHead(major: 6)
        try requireContract(found == tag, "Unexpected CBOR tag")
    }

    mutating func readNull() throws {
        let marker = try next()
        try requireContract(marker == 0xf6, "Expected CBOR null")
    }

    mutating func readIntMap() throws -> [Int64: Data] {
        let count = try readHead(major: 5)
        try requireContract(count >= 0 && count <= 16, "CBOR map length out of bounds")
        var map: [Int64: Data] = [:]
        for _ in 0..<count {
            let key = try readInt()
            try requireContract(map[key] == nil, "Duplicate CBOR map key")
            map[key] = try readEncoded()
        }
        try requireEnd()
        return map
    }

    mutating func readTag24Bytes() throws -> Data {
        let tag = try readHead(major: 6)
        try requireContract(tag == 24, "Expected CBOR Tag 24")
        return try readBytes()
    }

    mutating func readHead(major expectedMajor: UInt8) throws -> Int {
        let head = try next()
        try requireContract((head >> 5) == expectedMajor, "Unexpected CBOR major type")
        return try readLength(ai: head & 0x1F)
    }

    mutating func readInt() throws -> Int64 {
        let head = try peek()
        let major = head >> 5
        if major == 0 {
            return Int64(try readHead(major: 0))
        } else if major == 1 {
            return -1 - Int64(try readHead(major: 1))
        }
        throw WalletContractError.rejected("Expected CBOR integer")
    }

    mutating func readBytes() throws -> Data {
        let len = try readHead(major: 2)
        try requireContract(len >= 0 && offset + len <= bytes.count, "Truncated CBOR byte string")
        let slice = Data(bytes[offset..<(offset + len)])
        offset += len
        return slice
    }

    mutating func readText() throws -> String {
        let len = try readHead(major: 3)
        try requireContract(len >= 0 && offset + len <= bytes.count, "Truncated CBOR text string")
        let slice = Data(bytes[offset..<(offset + len)])
        offset += len
        guard let text = String(data: slice, encoding: .utf8) else {
            throw WalletContractError.rejected("Invalid UTF-8 in CBOR text")
        }
        return text
    }

    mutating func readBool() throws -> Bool {
        let b = try next()
        if b == 0xF4 { return false }
        if b == 0xF5 { return true }
        throw WalletContractError.rejected("Expected CBOR boolean")
    }

    mutating func readEncodedArray() throws -> [Data] {
        let count = try readHead(major: 4)
        try requireContract(count >= 0 && count <= 64, "CBOR array length out of bounds")
        var items: [Data] = []
        items.reserveCapacity(count)
        for _ in 0..<count {
            items.append(try readEncoded())
        }
        try requireEnd()
        return items
    }

    mutating func readStringMap() throws -> [String: Data] {
        let count = try readHead(major: 5)
        try requireContract(count >= 0 && count <= 64, "CBOR map length out of bounds")
        var map: [String: Data] = [:]
        for _ in 0..<count {
            let key = try readText()
            try requireContract(map[key] == nil, "Duplicate CBOR map key")
            map[key] = try readEncoded()
        }
        try requireEnd()
        return map
    }

    mutating func readEncoded() throws -> Data {
        let start = offset
        try skipItem(depth: 0)
        return Data(bytes[start..<offset])
    }

    func requireEnd() throws {
        try requireContract(offset == bytes.count, "Trailing CBOR bytes")
    }

    private mutating func skipItem(depth: Int) throws {
        try requireContract(depth <= 12, "CBOR nesting depth exceeded")
        let head = try next()
        let major = head >> 5
        let ai = head & 0x1F
        switch major {
        case 0, 1:
            _ = try readLength(ai: ai)
        case 2, 3:
            let len = try readLength(ai: ai)
            try requireContract(len >= 0 && offset + len <= bytes.count, "Truncated CBOR string")
            offset += len
        case 4:
            let count = try readLength(ai: ai)
            for _ in 0..<count { try skipItem(depth: depth + 1) }
        case 5:
            let count = try readLength(ai: ai)
            for _ in 0..<count {
                try skipItem(depth: depth + 1)
                try skipItem(depth: depth + 1)
            }
        case 6:
            _ = try readLength(ai: ai)
            try skipItem(depth: depth + 1)
        case 7:
            switch ai {
            case 0...23: break
            case 24: _ = try next()
            case 25: for _ in 0..<2 { _ = try next() }
            case 26: for _ in 0..<4 { _ = try next() }
            case 27: for _ in 0..<8 { _ = try next() }
            default: throw WalletContractError.rejected("Unsupported CBOR simple value")
            }
        default:
            throw WalletContractError.rejected("Unsupported CBOR major type")
        }
    }

    private mutating func readLength(ai: UInt8) throws -> Int {
        switch ai {
        case 0...23: return Int(ai)
        case 24: return Int(try next())
        case 25:
            let hi = Int(try next())
            let lo = Int(try next())
            return (hi << 8) | lo
        case 26:
            let b0 = UInt64(try next())
            let b1 = UInt64(try next())
            let b2 = UInt64(try next())
            let b3 = UInt64(try next())
            let value = (b0 << 24) | (b1 << 16) | (b2 << 8) | b3
            try requireContract(value <= UInt64(Iso18013BleConstants.maxMessageBytes), "CBOR length out of bounds")
            return Int(value)
        default:
            throw WalletContractError.rejected("Unsupported CBOR additional info")
        }
    }

    private func peek() throws -> UInt8 {
        try requireContract(offset < bytes.count, "Truncated CBOR")
        return bytes[offset]
    }

    private mutating func next() throws -> UInt8 {
        let value = try peek()
        offset += 1
        return value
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
