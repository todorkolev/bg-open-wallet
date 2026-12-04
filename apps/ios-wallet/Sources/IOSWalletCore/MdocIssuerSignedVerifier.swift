import Foundation

/// Holder-side result of verifying an issued ISO/IEC 18013-5 `IssuerSigned` structure.
public struct VerifiedIssuerSigned: Equatable, Sendable {
    public let docType: String
    public let validFrom: Date
    public let validUntil: Date
    public let elements: [String: Set<String>]
    public let statusIndex: Int64?
    public let statusURI: String?
    public let issuerSigningKeySPKI: Data
    public let issuerSigningCertificate: Data
    public let matchedRootCertificate: Data

    public init(
        docType: String,
        validFrom: Date,
        validUntil: Date,
        elements: [String: Set<String>],
        statusIndex: Int64?,
        statusURI: String?,
        issuerSigningKeySPKI: Data,
        issuerSigningCertificate: Data,
        matchedRootCertificate: Data = Data()
    ) {
        self.docType = docType
        self.validFrom = validFrom
        self.validUntil = validUntil
        self.elements = elements
        self.statusIndex = statusIndex
        self.statusURI = statusURI
        self.issuerSigningKeySPKI = issuerSigningKeySPKI
        self.issuerSigningCertificate = issuerSigningCertificate
        self.matchedRootCertificate = matchedRootCertificate
    }
}

/// Holder-side admission check for issued mdoc credentials. Before a credential is stored the
/// wallet verifies that:
///
/// - `issuerAuth` is an ES256 `COSE_Sign1` whose `x5chain` Document Signer chains to one of the
///   trusted issuer (IACA) roots at `now` and carries exactly the mdoc DS EKU `1.0.18013.5.1.2`,
/// - the MSO (`version 1.0`, `SHA-256`) docType is admitted and `validFrom <= now < validUntil`,
/// - every `IssuerSignedItem` (exact Tag 24 bytes) matches its `valueDigests` entry,
/// - the MSO `deviceKeyInfo.deviceKey` is exactly the hardware key generated for this credential.
public enum MdocIssuerSignedVerifier {
    public static let pidDocType = "eu.europa.ec.eudi.pid.1"
    public static let ageDocType = DisclosureMinimizer.ageDocumentType
    public static let mdlDocType = "org.iso.18013.5.1.mDL"
    private static let pidClaims: Set<String> = ["family_name", "given_name", "birth_date", "place_of_birth",
        "nationality", "issuing_authority", "issuing_country", "personal_administrative_number"]
    private static let maxIssuerSignedBytes = 256 * 1024
    private static let maxDigestsPerNamespace = 256

    public static let maxMsoValiditySeconds: TimeInterval = 30 * 86_400

    public static func verify(
        _ issuerSigned: Data,
        trustedIssuerRoots: [Data],
        expectedDeviceKey: WalletECPublicKey,
        admittedDocTypes: Set<String>,
        now: Date = Date(),
        expectedActivation: Date? = nil,
        plannedTeardown: Date? = nil
    ) throws -> VerifiedIssuerSigned {
        let roots = trustedIssuerRoots.filter { !$0.isEmpty }
        try requireContract(!roots.isEmpty, "No trusted issuer root is configured")
        try requireContract((1...maxIssuerSignedBytes).contains(issuerSigned.count), "IssuerSigned size out of bounds")
        var top = MdocCBORCursor(issuerSigned)
        let fields = try top.readStringMap()
        try requireContract(Set(fields.keys) == ["nameSpaces", "issuerAuth"], "IssuerSigned must contain exactly nameSpaces and issuerAuth")
        let (msoBytes, issuerSigningKeySPKI, issuerSigningCertificate, matchedRootCertificate) = try verifyIssuerAuth(
            try required(fields["issuerAuth"]), roots: roots, now: now
        )

        var msoCursor = MdocCBORCursor(msoBytes)
        let mso = try msoCursor.readStringMap()
        try requireContract(try MdocCBORCursor.onlyText(try required(mso["version"])) == "1.0", "Unsupported MSO version")
        try requireContract(try MdocCBORCursor.onlyText(try required(mso["digestAlgorithm"])) == "SHA-256", "Unsupported MSO digest algorithm")
        let docType = try MdocCBORCursor.onlyText(try required(mso["docType"]))
        try requireContract(admittedDocTypes.contains(docType), "Issued credential has an unexpected docType")
        let (validFrom, validUntil) = try validityWindow(
            mso,
            docType: docType,
            signerCertificate: issuerSigningCertificate,
            rootCertificate: matchedRootCertificate,
            now: now,
            expectedActivation: expectedActivation,
            plannedTeardown: plannedTeardown
        )
        let digests = try valueDigests(mso)
        try requireBoundDeviceKey(mso, expected: expectedDeviceKey)
        let elements = try disclosedElements(try required(fields["nameSpaces"]), digests: digests, docType: docType)
        let status = try statusReference(mso)
        return VerifiedIssuerSigned(
            docType: docType, validFrom: validFrom, validUntil: validUntil, elements: elements,
            statusIndex: status?.index, statusURI: status?.uri, issuerSigningKeySPKI: issuerSigningKeySPKI,
            issuerSigningCertificate: issuerSigningCertificate,
            matchedRootCertificate: matchedRootCertificate
        )
    }

    static func requireDeterministicValidity(
        validFrom: Date,
        validUntil: Date,
        expectedActivation: Date,
        signerCertificate: Data,
        rootCertificate: Data,
        plannedTeardown: Date?
    ) throws {
        try requireContract(validFrom == expectedActivation, "MSO validFrom does not match shared activation timestamp")
        let signerValidity = try certificateValidity(signerCertificate)
        let rootValidity = try certificateValidity(rootCertificate)
        var cap = min(validFrom.addingTimeInterval(maxMsoValiditySeconds), min(signerValidity.upperBound, rootValidity.upperBound))
        if let plannedTeardown {
            cap = min(cap, plannedTeardown)
        }
        try requireContract(validUntil == cap, "MSO validUntil does not match deterministic validity cap")
    }

    /// `validityInfo` without `expectedUpdate`, with `signed == validFrom < validUntil` inside the
    /// Document Signer and IACA root validity, capped at 30 days (and deterministic cap when bound),
    /// and `now` in `[validFrom, validUntil)`.
    private static func validityWindow(
        _ mso: [String: Data],
        docType: String,
        signerCertificate: Data,
        rootCertificate: Data,
        now: Date,
        expectedActivation: Date?,
        plannedTeardown: Date?
    ) throws -> (Date, Date) {
        var validityCursor = MdocCBORCursor(try required(mso["validityInfo"]))
        let validity = try validityCursor.readStringMap()
        try requireContract(validity["expectedUpdate"] == nil, "MSO expectedUpdate is forbidden")
        let signed = try dateTime(try required(validity["signed"]))
        let validFrom = try dateTime(try required(validity["validFrom"]))
        let validUntil = try dateTime(try required(validity["validUntil"]))
        try requireContract(signed == validFrom, "MSO signed must equal validFrom")
        try requireContract(validFrom < validUntil, "MSO validity window is empty")
        if docType == ageDocType || expectedActivation != nil {
            try requireContract(validUntil.timeIntervalSince(validFrom) <= maxMsoValiditySeconds, "MSO validity exceeds 30-day cap")
        }
        let signerValidity = try certificateValidity(signerCertificate)
        try requireContract(signerValidity.contains(validFrom) && signerValidity.contains(validUntil),
                            "MSO exceeds document signer validity")
        let rootValidity = try certificateValidity(rootCertificate)
        try requireContract(rootValidity.contains(validFrom) && rootValidity.contains(validUntil),
                            "MSO exceeds IACA root validity")
        if let expectedActivation {
            try requireDeterministicValidity(
                validFrom: validFrom,
                validUntil: validUntil,
                expectedActivation: expectedActivation,
                signerCertificate: signerCertificate,
                rootCertificate: rootCertificate,
                plannedTeardown: plannedTeardown
            )
        } else if let plannedTeardown {
            try requireContract(validUntil <= plannedTeardown, "MSO validUntil exceeds planned teardown")
        }
        try requireContract(validFrom <= now && now < validUntil, "Issued credential is not valid now")
        return (validFrom, validUntil)
    }

    private static func valueDigests(_ mso: [String: Data]) throws -> [String: [Int64: Data]] {
        var digestsCursor = MdocCBORCursor(try required(mso["valueDigests"]))
        return try digestsCursor.readStringMap().mapValues(digestMap)
    }

    /// `deviceKeyInfo` carries only `deviceKey`, and it is exactly the hardware key generated for this credential.
    private static func requireBoundDeviceKey(_ mso: [String: Data], expected: WalletECPublicKey) throws {
        var deviceKeyInfoCursor = MdocCBORCursor(try required(mso["deviceKeyInfo"]))
        let deviceKeyInfo = try deviceKeyInfoCursor.readStringMap()
        try requireContract(deviceKeyInfo["keyInfo"] == nil && deviceKeyInfo["keyAuthorizations"] == nil,
                            "Forbidden MSO device key fields")
        let deviceKey = try coseP256Key(try required(deviceKeyInfo["deviceKey"]))
        try requireContract(deviceKey.x == expected.x && deviceKey.y == expected.y,
                            "MSO deviceKey is not the wallet key generated for this credential")
    }

    /// Checks every `IssuerSignedItem` against its MSO digest and returns the disclosed element names per
    /// namespace. PID needs its canonical namespace and every mandatory claim; proof of age discloses exactly
    /// `age_over_18 = true` as digest 0.
    private static func disclosedElements(
        _ encodedNamespaces: Data, digests: [String: [Int64: Data]], docType: String
    ) throws -> [String: Set<String>] {
        var namespacesCursor = MdocCBORCursor(encodedNamespaces)
        let namespaces = try namespacesCursor.readStringMap()
        try requireContract(!namespaces.isEmpty, "IssuerSigned has no namespace")
        let isPID = docType == pidDocType
        let isAge = docType == ageDocType
        if isPID {
            try requireContract(Set(namespaces.keys) == [pidDocType] && Set(digests.keys) == [pidDocType],
                                "PID requires its canonical namespace")
        }
        if isAge {
            try requireContract(Set(namespaces.keys) == [ageDocType] && Set(digests.keys) == [ageDocType]
                && Set(try required(digests[ageDocType]).keys) == [0],
                "Proof of age requires exactly one digest in its canonical namespace")
        }
        var elements: [String: Set<String>] = [:]
        for (namespace, encodedItems) in namespaces {
            let expected = try required(digests[namespace])
            var seen: Set<Int64> = []
            var names: Set<String> = []
            var pidDigestNames: [Int64: String] = [:]
            var itemsCursor = MdocCBORCursor(encodedItems)
            for tagged in try itemsCursor.readEncodedArray() {
                var taggedCursor = MdocCBORCursor(tagged)
                let itemBytes = try taggedCursor.readTag24Bytes()
                try taggedCursor.requireEnd()
                var itemCursor = MdocCBORCursor(itemBytes)
                let item = try itemCursor.readStringMap()
                try requireContract(
                    Set(item.keys) == ["digestID", "random", "elementIdentifier", "elementValue"],
                    "IssuerSignedItem has unexpected fields"
                )
                var idCursor = MdocCBORCursor(try required(item["digestID"]))
                let digestID = try idCursor.readInt()
                try idCursor.requireEnd()
                try requireContract(seen.insert(digestID).inserted, "Duplicate digestID")
                var randomCursor = MdocCBORCursor(try required(item["random"]))
                let saltCount = try randomCursor.readBytes().count
                try requireContract((isPID || isAge) ? saltCount == 32 : saltCount >= 16, "IssuerSignedItem random has invalid length")
                try randomCursor.requireEnd()
                let digest = try required(expected[digestID])
                try requireContract(try WalletCrypto.sha256(tagged) == digest, "IssuerSignedItem digest mismatch")
                let name = try MdocCBORCursor.onlyText(try required(item["elementIdentifier"]))
                let value = try required(item["elementValue"])
                if isAge {
                    try requireContract(name == "age_over_18", "Unexpected proof-of-age claim")
                    var valueCursor = MdocCBORCursor(value)
                    try requireContract(try valueCursor.readBool(), "Proof of age requires age_over_18=true")
                    try valueCursor.requireEnd()
                }
                let unique = names.insert(name).inserted
                if isPID {
                    try requireContract(unique && (try validPIDClaim(name, encoded: value)), "Invalid PID element")
                    pidDigestNames[digestID] = name
                }
            }
            if isPID {
                try requireContract(pidClaims.isSubset(of: names) && Set(expected.keys) == seen, "PID lacks a mandatory element")
                let expectedIDs = (0..<Int64(pidDigestNames.count)).map { $0 }
                let orderedNames = try expectedIDs.map { id -> String in
                    guard let elementName = pidDigestNames[id] else {
                        throw WalletContractError.rejected("PID digestIDs must be contiguous and zero-based")
                    }
                    return elementName
                }
                let utf8Sorted = orderedNames.sorted { lhs, rhs in
                    lhs.utf8.lexicographicallyPrecedes(rhs.utf8)
                }
                try requireContract(orderedNames == utf8Sorted, "PID digestIDs must follow UTF-8 elementIdentifier order")
            }
            if isAge { try requireContract(seen == [0], "Proof of age requires one disclosed item") }
            elements[namespace] = names
        }
        return elements
    }

    /// The optional MSO `status.status_list` reference.
    private static func statusReference(_ mso: [String: Data]) throws -> (index: Int64, uri: String)? {
        guard let encodedStatus = mso["status"] else { return nil }
        var statusCursor = MdocCBORCursor(encodedStatus)
        var listCursor = MdocCBORCursor(try required(try statusCursor.readStringMap()["status_list"]))
        let list = try listCursor.readStringMap()
        var indexCursor = MdocCBORCursor(try required(list["idx"]))
        let index = try indexCursor.readInt()
        try indexCursor.requireEnd()
        try requireContract(index >= 0, "MSO status idx is negative")
        return (index, try MdocCBORCursor.onlyText(try required(list["uri"])))
    }

    private static func validPIDClaim(_ name: String, encoded: Data) throws -> Bool {
        var value = MdocCBORCursor(encoded)
        switch name {
        case "birth_date":
            guard try value.readHead(major: 6) == 1004 else { return false }
            let date = try value.readText()
            try value.requireEnd()
            return HolderSdJwtVerifier.validPIDDisclosure("birthdate", date)
        case "place_of_birth":
            let place = try value.readStringMap()
            guard !place.isEmpty, Set(place.keys).isSubset(of: ["country", "region", "locality"]) else { return false }
            return try place.values.allSatisfy { try !MdocCBORCursor.onlyText($0).isEmpty }
        case "nationality":
            let countries = try value.readEncodedArray()
            guard !countries.isEmpty else { return false }
            return try countries.allSatisfy { try PIDClaimValue.isCountryCode(MdocCBORCursor.onlyText($0)) }
        case "issuing_country":
            return try PIDClaimValue.isCountryCode(MdocCBORCursor.onlyText(encoded))
        case "portrait":
            let jpeg = try value.readBytes()
            try value.requireEnd()
            return PIDClaimValue.isJPEG(jpeg)
        default:
            guard pidClaims.contains(name) else { return false }
            return try !MdocCBORCursor.onlyText(encoded).isEmpty
        }
    }

    private static func verifyIssuerAuth(_ issuerAuth: Data, roots: [Data], now: Date) throws -> (Data, Data, Data, Data) {
        var cursor = MdocCBORCursor(issuerAuth)
        try cursor.skipOptionalTag(18)
        try requireContract(try cursor.readHead(major: 4) == 4, "IssuerAuth COSE_Sign1 must be a 4-element array")
        let protectedHeader = try cursor.readBytes()
        let unprotectedHeader = try cursor.readEncoded()
        let payload = try cursor.readBytes()
        let signature = try cursor.readBytes()
        try cursor.requireEnd()
        var protectedCursor = MdocCBORCursor(protectedHeader)
        let protectedMap = try protectedCursor.readIntMap()
        var unprotectedCursor = MdocCBORCursor(unprotectedHeader)
        let unprotectedMap = try unprotectedCursor.readIntMap()
        try Self.validateCOSEHeaderBuckets(protectedMap: protectedMap, unprotectedMap: unprotectedMap, supportedLabels: [1, 33])
        var algorithmCursor = MdocCBORCursor(try required(protectedMap[1]))
        try requireContract(try algorithmCursor.readInt() == -7, "IssuerAuth must be ES256")
        try algorithmCursor.requireEnd()
        let chain = try MdocDeviceRequestVerifier.parseX5Chain(try required(protectedMap[33] ?? unprotectedMap[33]))
        try requireContract(chain.count == 1, "IssuerAuth x5chain must contain one document signer")
        let (signerSPKI, matchedRoot) = try documentSignerSPKIWithRoot(chain, roots: roots, now: now)
        let signer = try WalletECDSA.publicKey(fromSPKI: signerSPKI)
        let sigStructure = CborEncoding.array(
            CborEncoding.text("Signature1"), CborEncoding.bytes(protectedHeader),
            CborEncoding.bytes(Data()), CborEncoding.bytes(payload)
        )
        try requireContract(
            signature.count == 64 && WalletECDSA.verifyRaw(signature, data: sigStructure, publicKey: signer),
            "IssuerAuth signature is invalid"
        )
        var outer = MdocCBORCursor(payload)
        let mso = try outer.readTag24Bytes()
        try outer.requireEnd()
        return (mso, signerSPKI, chain[0], matchedRoot)
    }

    static func validateCOSEHeaderBuckets(
        protectedMap: [Int64: Data],
        unprotectedMap: [Int64: Data],
        supportedLabels: Set<Int64>
    ) throws {
        try requireContract(
            Set(protectedMap.keys).isDisjoint(with: Set(unprotectedMap.keys)),
            "COSE header parameter appears in both protected and unprotected buckets"
        )
        try requireContract(unprotectedMap[2] == nil, "COSE crit header is forbidden in unprotected bucket")
        if let critRaw = protectedMap[2] {
            var critCursor = MdocCBORCursor(critRaw)
            let items = try critCursor.readEncodedArray()
            try requireContract(!items.isEmpty, "COSE crit header must not be empty")
            var seen: Set<Int64> = []
            for item in items {
                var itemCursor = MdocCBORCursor(item)
                let label = try itemCursor.readInt()
                try itemCursor.requireEnd()
                try requireContract(seen.insert(label).inserted, "Duplicate label in COSE crit header")
                try requireContract(
                    supportedLabels.contains(label) && protectedMap[label] != nil,
                    "Unsupported or absent critical COSE header parameter"
                )
            }
        }
    }

    /// Validates an issuer signing chain (trailing root copy tolerated) against each trusted IACA root.
    /// `leafEKU` defaults to the mdoc DS EKU; `nil` (SD-JWT VC issuers) leaves the leaf EKU unconstrained.
    static func documentSignerSPKI(
        _ presented: [Data], roots: [Data], now: Date,
        leafEKU: String? = X509SyntheticIssuer.documentSignerEKUOID
    ) throws -> Data {
        try documentSignerSPKIWithRoot(presented, roots: roots, now: now, leafEKU: leafEKU).spki
    }

    static func documentSignerSPKIWithRoot(
        _ presented: [Data], roots: [Data], now: Date,
        leafEKU: String? = X509SyntheticIssuer.documentSignerEKUOID
    ) throws -> (spki: Data, root: Data) {
        let at = Int64(now.timeIntervalSince1970)
        for root in roots {
            var chain = presented
            if chain.count >= 2, chain.last == root { chain.removeLast() }
            guard !chain.isEmpty, !chain.contains(root) else { continue }
            if let spki = try? OpenID4VPX509.validate(
                chainWithoutRoot: chain, acceptedRootDER: root, intervalStart: at, intervalEnd: at,
                leafEKU: leafEKU
            ) {
                return (spki, root)
            }
        }
        throw WalletContractError.rejected("Document Signer does not chain to a trusted issuer root")
    }

    private static func certificateValidity(_ certificate: Data) throws -> ClosedRange<Date> {
        var der = DERReader(certificate)
        var sequence = DERReader(try der.read(tag: 0x30))
        try requireContract(der.isAtEnd, "Trailing certificate bytes")
        var tbs = DERReader(try sequence.read(tag: 0x30))
        if tbs.nextTag == 0xa0 { _ = try tbs.read(tag: 0xa0) }
        _ = try tbs.read(tag: 0x02)
        _ = try tbs.read(tag: 0x30)
        _ = try tbs.read(tag: 0x30)
        var validity = DERReader(try tbs.read(tag: 0x30))
        let from = try certificateDate(&validity)
        let until = try certificateDate(&validity)
        try requireContract(validity.isAtEnd && from <= until, "Invalid certificate validity")
        return from...until
    }

    static func certificateDate(_ validity: inout DERReader) throws -> Date {
        guard let tag = validity.nextTag, tag == 0x17 || tag == 0x18,
              let value = String(data: try validity.read(tag: tag), encoding: .ascii),
              fullyMatches(value, tag == 0x17 ? "[0-9]{12}Z" : "[0-9]{14}Z")
        else { throw WalletContractError.rejected("Invalid certificate date") }
        let text = tag == 0x17 ? ((Int(value.prefix(2)) ?? 0) >= 50 ? "19" : "20") + value : value
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        formatter.dateFormat = "yyyyMMddHHmmss'Z'"
        guard let date = formatter.date(from: text), formatter.string(from: date) == text
        else { throw WalletContractError.rejected("Invalid certificate date") }
        return date
    }

    private static func digestMap(_ encoded: Data) throws -> [Int64: Data] {
        var cursor = MdocCBORCursor(encoded)
        let count = try cursor.readHead(major: 5)
        try requireContract((1...maxDigestsPerNamespace).contains(count), "MSO digest map length out of bounds")
        var map: [Int64: Data] = [:]
        for _ in 0..<count {
            let id = try cursor.readInt()
            let digest = try cursor.readBytes()
            try requireContract(digest.count == 32, "MSO digest must be 32 bytes")
            try requireContract(map.updateValue(digest, forKey: id) == nil, "Duplicate MSO digestID")
        }
        try cursor.requireEnd()
        return map
    }

    private static func dateTime(_ encoded: Data) throws -> Date {
        var cursor = MdocCBORCursor(encoded)
        try requireContract(try cursor.readHead(major: 6) == 0, "MSO date must be a Tag 0 tdate")
        let text = try cursor.readText()
        try cursor.requireEnd()
        let plain = ISO8601DateFormatter()
        plain.formatOptions = [.withInternetDateTime]
        let fractional = ISO8601DateFormatter()
        fractional.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        guard let date = plain.date(from: text) ?? fractional.date(from: text) else {
            throw WalletContractError.rejected("MSO date is not RFC 3339")
        }
        return date
    }

    private static func coseP256Key(_ encoded: Data) throws -> WalletECPublicKey {
        var cursor = MdocCBORCursor(encoded)
        let map = try cursor.readIntMap()
        func int(_ label: Int64) throws -> Int64 {
            var value = MdocCBORCursor(try required(map[label]))
            let result = try value.readInt()
            try value.requireEnd()
            return result
        }
        func bytes(_ label: Int64) throws -> Data {
            var value = MdocCBORCursor(try required(map[label]))
            let result = try value.readBytes()
            try value.requireEnd()
            return result
        }
        try requireContract(try int(1) == 2, "deviceKey must be an EC2 key")
        try requireContract(try int(-1) == 1, "deviceKey must be P-256")
        return try WalletECDSA.publicKey(x: try bytes(-2), y: try bytes(-3))
    }

    private static func required<T>(_ value: T?) throws -> T {
        guard let value else { throw WalletContractError.rejected("Required CBOR field is absent") }
        return value
    }
}

enum PIDClaimValue {
    private static let assignedCountryCodes = Set("""
        AW AF AO AI AX AL AD AE AR AM AS AQ TF AG AU AT AZ BI BE BJ
        BQ BF BD BG BH BS BA BL BY BZ BM BO BR BB BN BT BV BW CF CA
        CC CH CL CN CI CM CD CG CK CO KM CV CR CU CW CX KY CY CZ DE
        DJ DM DK DO DZ EC EG ER EH ES EE ET FI FJ FK FR FO FM GA GB
        GE GG GH GI GN GP GM GW GQ GR GD GL GT GF GU GY HK HM HN HR
        HT HU ID IM IN IO IE IR IQ IS IL IT JM JE JO JP KZ KE KG KH
        KI KN KR KW LA LB LR LY LC LI LK LS LT LU LV MO MF MA MC MD
        MG MV MX MH MK ML MT MM ME MN MP MZ MR MS MQ MU MW MY YT NA
        NC NE NF NG NI NU NL NO NP NR NZ OM PK PA PN PE PH PW PG PL
        PR KP PT PY PS PF QA RE RO RU RW SA SD SN SG GS SH SJ SB SL
        SV SM SO PM RS SS ST SR SK SI SE SZ SX SC SY TC TD TG TH TJ
        TK TM TL TO TT TN TR TV TW TZ UG UA UM UY US UZ VA VC VE VG
        VI VN VU WF WS YE ZA ZM ZW
        """.split(whereSeparator: \.isWhitespace).map(String.init))

    static func isCountryCode(_ value: String) -> Bool { assignedCountryCodes.contains(value) }

    static func isJPEG(_ value: Data) -> Bool {
        value.count >= 4 && value.starts(with: [0xff, 0xd8, 0xff]) && value.suffix(2) == Data([0xff, 0xd9])
    }
}
