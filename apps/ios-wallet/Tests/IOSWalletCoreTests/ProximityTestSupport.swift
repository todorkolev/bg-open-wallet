import Foundation
@testable import IOSWalletCore

/// Test reader PKI: an ephemeral reader-auth root (keyCertSign + cRLSign), leaf (EKU 1.0.18013.5.1.6),
/// CRL signer, and RP registration projection signer.
struct TestReaderPKI {
    let rootKey: WalletECDSAKey
    let key: WalletECDSAKey
    let projectionSigner: WalletECDSAKey
    let rootDER: Data
    let leafDER: Data
    let leafSerial: Data
    let issuerSubjectDER: Data
    let identity: String

    init(purpose: SyntheticLeafPurpose = .readerAuth, validityDays: Int = 30, now: Date = Date()) throws {
        rootKey = try WalletECDSA.generate()
        key = try WalletECDSA.generate()
        projectionSigner = try WalletECDSA.generate()
        let issuerName = purpose == .documentSigning ? "synthetic-signing-ca-v1" : "rp-access-ca-v1"
        let leafName = "Synthetic Test Signer No Identity"
        identity = leafName
        let notBefore = now.addingTimeInterval(-60)
        let rootSerial = Data([0x01, 0x02, 0x03, 0x04])
        let leafSer = Data([0x0a, 0x0b, 0x0c, 0x0d])
        leafSerial = leafSer
        issuerSubjectDER = Self.nameDER(commonName: issuerName)
        rootDER = try Self.makeCert(
            publicKey: rootKey.publicKey, signingKey: rootKey,
            issuerCN: issuerName, subjectCN: issuerName,
            serial: rootSerial, notBefore: notBefore, notAfter: notBefore.addingTimeInterval(31 * 86_400),
            isCA: true, readerEKU: false, docSignerEKU: false
        )
        leafDER = try Self.makeCert(
            publicKey: key.publicKey, signingKey: rootKey,
            issuerCN: issuerName, subjectCN: leafName,
            serial: leafSer, notBefore: notBefore, notAfter: notBefore.addingTimeInterval(TimeInterval(validityDays * 86_400)),
            isCA: false, readerEKU: purpose == .readerAuth, docSignerEKU: purpose == .documentSigning
        )
    }

    func signRaw(_ data: Data) throws -> Data { try WalletECDSA.signRaw(data, with: key) }

    static let defaultRunID = "AAAAAAAAAAAAAAAAAAAAAA"

    func crlDER(
        now: Date = Date(),
        validFor: TimeInterval = 3600,
        revokedSerials: [Data] = [],
        crlNumber: UInt8 = 1,
        runID: String = TestReaderPKI.defaultRunID,
        distributionPoint: String? = nil,
        signingKey: WalletECDSAKey? = nil
    ) throws -> Data {
        let alg = DerEncoding.sequence(DerEncoding.oid(X509SyntheticIssuer.ecdsaSHA256OID))
        var tbs = Data()
        tbs.append(DerEncoding.value(tag: 0x02, Data([1]))) // v2
        tbs.append(alg)
        tbs.append(issuerSubjectDER)
        tbs.append(Self.utcTime(now.addingTimeInterval(-60)))
        tbs.append(Self.utcTime(now.addingTimeInterval(validFor)))
        if !revokedSerials.isEmpty {
            let entries = revokedSerials.map { serial in
                DerEncoding.sequence(
                    DerEncoding.value(tag: 0x02, serial) + Self.utcTime(now.addingTimeInterval(-30))
                )
            }.reduce(Data(), +)
            tbs.append(DerEncoding.sequence(entries))
        }
        let dp = distributionPoint ?? ProximityReaderAccessPolicy.expectedCRLDistributionPoint(runID: runID)
        let fullName = DerEncoding.value(tag: 0xa0, DerEncoding.value(tag: 0xa0,
            DerEncoding.value(tag: 0x86, Data(dp.utf8))))
        let idpExt = DerEncoding.sequence(
            DerEncoding.oid("2.5.29.28") +
            DerEncoding.value(tag: 0x01, Data([0xff])) +
            DerEncoding.octetString(DerEncoding.sequence(fullName))
        )
        let crlNumExt = DerEncoding.sequence(
            DerEncoding.oid("2.5.29.20") +
            DerEncoding.octetString(DerEncoding.value(tag: 0x02, Data([crlNumber])))
        )
        tbs.append(DerEncoding.value(tag: 0xa0, DerEncoding.sequence(idpExt + crlNumExt)))
        let tbsSeq = DerEncoding.sequence(tbs)
        let sig = try WalletECDSA.signDER(tbsSeq, with: signingKey ?? rootKey)
        return DerEncoding.sequence(tbsSeq + alg + DerEncoding.bitString(sig, unusedBits: 0))
    }

    func rpRegistryProjectionJWS(
        now: Date = Date(),
        runID: String = TestReaderPKI.defaultRunID,
        sequence: Int64 = 0,
        previousDigest: String? = nil,
        registrationStatus: String = "REGISTERED",
        certificateStatus: String = "VALID",
        allowedAttributes: Set<String> = [DisclosureMinimizer.ageAttribute],
        rpID: String = "rp-syn-age-check",
        serviceID: String = "urn:bgow:synthetic:service:age-check",
        serviceInstanceID: String = "rp-syn-age-check-v1",
        intendedUse: String = "SYNTHETIC_AGE_OVER_18_CHECK",
        issuedAtOffset: TimeInterval = -60,
        expiresAtOffset: TimeInterval = 86_340,
        signingKey: WalletECDSAKey? = nil,
        crlDistributionPoint: String? = nil,
        crlSHA256: String? = nil
    ) throws -> String {
        let signer = signingKey ?? projectionSigner
        let kid = ProximityReaderAccessPolicy.projectionKeyPrefix +
            WalletEncoding.base64URL(try WalletCrypto.sha256(signer.publicKey.spkiDER))
        let headerBytes = try CanonicalJSON.encode([
            "alg": "ES256",
            "kid": kid,
            "typ": ProximityReaderAccessPolicy.projectionMediaType,
        ])
        let sortedAllowed = allowedAttributes.sorted()
        let allowedDigest = try WalletEncoding.sha256Hex(CanonicalJSON.encode([
            "allowed_attributes": sortedAllowed,
            "domain": "BGOW_RP_ALLOWED_ATTRIBUTES_V1",
        ] as [String: Any]))
        let dp = crlDistributionPoint ?? ProximityReaderAccessPolicy.expectedCRLDistributionPoint(runID: runID)
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        let issuedAt = now.addingTimeInterval(issuedAtOffset)
        let expiresAt = now.addingTimeInterval(expiresAtOffset)
        let notBefore = now.addingTimeInterval(-3600)
        let notAfter = now.addingTimeInterval(25 * 86_400)
        let leafKeyID = "rp-access-leaf." + WalletEncoding.base64URL(try WalletCrypto.sha256(key.publicKey.spkiDER))
        let issuerKeyID = "rp-access-ca." + WalletEncoding.base64URL(try WalletCrypto.sha256(rootKey.publicKey.spkiDER))
        let serialHex = leafSerial.map { String(format: "%02x", $0) }.joined()
        let resolvedCRLSHA256 = try crlSHA256 ?? WalletEncoding.sha256Hex(crlDER(now: now, runID: runID, distributionPoint: dp))
        let payloadObj: [String: Any] = [
            "alternative_access_profile": "DISABLED",
            "alternative_access_result": "DENY",
            "records": [
                [
                    "access_certificate_reference": [
                        "binding": [
                            "allowed_attributes_sha256": allowedDigest,
                            "intended_use": intendedUse,
                            "policy_version": "rp-syn-age-check-policy-v1",
                            "rp_id": rpID,
                            "service_id": serviceID,
                            "service_instance_id": serviceInstanceID,
                        ],
                        "crl_distribution_point": dp,
                        "crl_next_update": formatter.string(from: now.addingTimeInterval(3600)),
                        "crl_sha256": resolvedCRLSHA256,
                        "crl_this_update": formatter.string(from: now.addingTimeInterval(-60)),
                        "issuer_key_id": issuerKeyID,
                        "leaf_der_sha256": try WalletEncoding.sha256Hex(leafDER),
                        "leaf_key_id": leafKeyID,
                        "leaf_spki_sha256": try WalletEncoding.sha256Hex(key.publicKey.spkiDER),
                        "not_after": formatter.string(from: notAfter),
                        "not_before": formatter.string(from: notBefore),
                        "serial_hex": serialHex,
                        "status": certificateStatus,
                        "subject_cn": identity,
                    ] as [String: Any],
                    "allowed_attributes": sortedAllowed,
                    "channel": "PROXIMITY_ISO_18013_5",
                    "intended_use": intendedUse,
                    "policy_version": "rp-syn-age-check-policy-v1",
                    "rp_id": rpID,
                    "service_id": serviceID,
                    "service_instance_id": serviceInstanceID,
                    "status": registrationStatus,
                    "use_case_id": "UC-AGE-CHECK",
                ] as [String: Any],
            ],
            "registration_certificate": "DISABLED",
            "registry_profile": "synthetic-rp-registry-v1",
        ]
        let payloadDigest = try WalletEncoding.sha256Hex(CanonicalJSON.encode(payloadObj))
        let prev = previousDigest ?? String(repeating: "0", count: 64)
        let envelopeBytes = try CanonicalJSON.encode([
            "expires_at": formatter.string(from: expiresAt),
            "issued_at": formatter.string(from: issuedAt),
            "payload": payloadObj,
            "payload_digest": payloadDigest,
            "previous_digest": prev,
            "profile_id": ProximityReaderAccessPolicy.projectionProfileID,
            "run_id": runID,
            "sequence": sequence,
        ] as [String: Any])
        let input = WalletEncoding.base64URL(headerBytes) + "." + WalletEncoding.base64URL(envelopeBytes)
        let sig = try WalletECDSA.signRaw(Data(input.utf8), with: signer)
        return input + "." + WalletEncoding.base64URL(sig)
    }

    func accessPolicy(
        now: Date = Date(),
        revoked: Bool = false,
        crlValidFor: TimeInterval = 3600,
        crlNumber: UInt8 = 1,
        runID: String = TestReaderPKI.defaultRunID,
        registrationStatus: String = "REGISTERED",
        certificateStatus: AccessCertificateStatus = .current,
        allowedAttributes: Set<String> = [DisclosureMinimizer.ageAttribute],
        rpID: String = "rp-syn-age-check",
        serviceID: String = "urn:bgow:synthetic:service:age-check",
        serviceInstanceID: String = "rp-syn-age-check-v1",
        intendedUse: String = "SYNTHETIC_AGE_OVER_18_CHECK",
        validFromOffset: TimeInterval = -60,
        validUntilOffset: TimeInterval = 86_340,
        expectedRPID: String? = nil,
        expectedServiceID: String? = nil,
        expectedServiceInstanceID: String? = nil,
        expectedIntendedUse: String? = nil,
        signingKey: WalletECDSAKey? = nil,
        expectedGenesisDigest: String? = nil,
        crlCheckpointStore: any ReaderAccessCRLCheckpointStore = InMemoryReaderAccessCRLCheckpointStore(),
        projectionCheckpointStore: any RPProjectionCheckpointStore = InMemoryRPProjectionCheckpointStore()
    ) throws -> ProximityReaderAccessPolicy {
        let crl = try crlDER(now: now, validFor: crlValidFor, revokedSerials: revoked ? [leafSerial] : [], crlNumber: crlNumber, runID: runID)
        let crlDigest = try WalletEncoding.sha256Hex(crl)
        let certStatusString = certificateStatus == .current ? "VALID" : certificateStatus.rawValue
        let projectionJWS = try rpRegistryProjectionJWS(
            now: now,
            runID: runID,
            registrationStatus: registrationStatus,
            certificateStatus: certStatusString,
            allowedAttributes: allowedAttributes,
            rpID: rpID,
            serviceID: serviceID,
            serviceInstanceID: serviceInstanceID,
            intendedUse: intendedUse,
            issuedAtOffset: validFromOffset,
            expiresAtOffset: validUntilOffset,
            signingKey: signingKey,
            crlSHA256: crlDigest
        )
        let genesisDigest = try expectedGenesisDigest ?? WalletEncoding.sha256Hex(Data(projectionJWS.utf8))
        return ProximityReaderAccessPolicy(
            accessCertificateCRLDER: crl,
            rpRegistryProjectionJWS: projectionJWS,
            trustedProjectionSigners: [projectionSigner.publicKey],
            runID: runID,
            expectedGenesisDigest: genesisDigest,
            expectedRPID: expectedRPID,
            expectedServiceID: expectedServiceID,
            expectedServiceInstanceID: expectedServiceInstanceID,
            expectedIntendedUse: expectedIntendedUse,
            crlCheckpointStore: crlCheckpointStore,
            projectionCheckpointStore: projectionCheckpointStore
        )
    }

    private static func nameDER(commonName: String) -> Data {
        DerEncoding.sequence(
            DerEncoding.set(
                DerEncoding.sequence(DerEncoding.oid("2.5.4.3") + DerEncoding.value(tag: 0x0c, Data(commonName.utf8)))
            )
        )
    }

    private static func utcTime(_ date: Date) -> Data {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        formatter.dateFormat = "yyMMddHHmmss'Z'"
        return DerEncoding.value(tag: 0x17, Data(formatter.string(from: date).utf8))
    }

    private static func makeCert(
        publicKey: WalletECPublicKey, signingKey: WalletECDSAKey,
        issuerCN: String, subjectCN: String, serial: Data,
        notBefore: Date, notAfter: Date,
        isCA: Bool, readerEKU: Bool, docSignerEKU: Bool
    ) throws -> Data {
        let alg = DerEncoding.sequence(DerEncoding.oid(X509SyntheticIssuer.ecdsaSHA256OID))
        var exts = Data()
        // BasicConstraints
        exts.append(DerEncoding.sequence(
            DerEncoding.oid("2.5.29.19") + DerEncoding.boolean(true) +
            DerEncoding.octetString(isCA ? DerEncoding.sequence(DerEncoding.boolean(true)) : DerEncoding.sequence())
        ))
        // KeyUsage: CA has keyCertSign (bit 5) | cRLSign (bit 6) = 0x06, unused 1; leaf has digitalSignature = 0x80, unused 7
        let ku = isCA ? DerEncoding.bitString(Data([0x06]), unusedBits: 1) : DerEncoding.bitString(Data([0x80]), unusedBits: 7)
        exts.append(DerEncoding.sequence(
            DerEncoding.oid("2.5.29.15") + DerEncoding.boolean(true) + DerEncoding.octetString(ku)
        ))
        if readerEKU {
            exts.append(DerEncoding.sequence(
                DerEncoding.oid("2.5.29.37") + DerEncoding.octetString(DerEncoding.sequence(DerEncoding.oid(X509SyntheticIssuer.readerAuthEKUOID)))
            ))
        }
        if docSignerEKU {
            exts.append(DerEncoding.sequence(
                DerEncoding.oid("2.5.29.37") + DerEncoding.octetString(DerEncoding.sequence(DerEncoding.oid(X509SyntheticIssuer.documentSignerEKUOID)))
            ))
        }
        var tbs = Data()
        tbs.append(DerEncoding.value(tag: 0xa0, DerEncoding.value(tag: 0x02, Data([2])))) // v3
        tbs.append(DerEncoding.value(tag: 0x02, serial))
        tbs.append(alg)
        tbs.append(nameDER(commonName: issuerCN))
        tbs.append(DerEncoding.sequence(utcTime(notBefore) + utcTime(notAfter)))
        tbs.append(nameDER(commonName: subjectCN))
        tbs.append(publicKey.spkiDER)
        tbs.append(DerEncoding.value(tag: 0xa3, DerEncoding.sequence(exts)))
        let tbsSeq = DerEncoding.sequence(tbs)
        let sig = try WalletECDSA.signDER(tbsSeq, with: signingKey)
        return DerEncoding.sequence(tbsSeq + alg + DerEncoding.bitString(sig, unusedBits: 0))
    }
}

func testTag24(_ value: Data) -> Data { Data([0xD8, 0x18]) + CborEncoding.bytes(value) }

/// Reader side of one wallet-owned engagement: derives the SessionTranscript and session keys and
/// encodes reader-signed `DeviceRequest`s inside a `SessionEstablishment`.
struct TestReaderSession {
    let readerKey: WalletECDSAKey
    let readerKeyBytes: Data
    let transcript: Data
    let skReader: Data
    let skDevice: Data

    init(engagement: WalletOwnedMdocEngagement, handoverCBOR: Data? = nil, coseKeyPairs: ((WalletECPublicKey) -> [(Data, Data)])? = nil) throws {
        readerKey = try WalletECDSA.generate()
        let pairs = coseKeyPairs?(readerKey.publicKey) ?? TestReaderSession.coseKeyPairs(readerKey.publicKey)
        readerKeyBytes = testTag24(CborEncoding.map(pairs))
        transcript = CborEncoding.array(
            testTag24(engagement.encodedDeviceEngagement), readerKeyBytes, handoverCBOR ?? CborEncoding.null)
        let secret = try WalletECDSA.sharedSecret(privateKey: readerKey, peerPublicKey: engagement.walletSessionPublicKey)
        let salt = try WalletCrypto.sha256(testTag24(transcript))
        let prk = try WalletCrypto.hmacSHA256(key: salt, data: secret)
        skReader = try WalletCrypto.hmacSHA256(key: prk, data: Data("SKReader".utf8) + Data([0x01]))
        skDevice = try WalletCrypto.hmacSHA256(key: prk, data: Data("SKDevice".utf8) + Data([0x01]))
    }

    static func coseKeyPairs(_ key: WalletECPublicKey) -> [(Data, Data)] {
        [
            (CborEncoding.integer(1), CborEncoding.integer(2)),
            (CborEncoding.integer(-1), CborEncoding.integer(1)),
            (CborEncoding.integer(-2), CborEncoding.bytes(key.x)),
            (CborEncoding.integer(-3), CborEncoding.bytes(key.y)),
        ]
    }

    static func ageItems(
        docType: String = DisclosureMinimizer.ageDocumentType,
        namespace: String? = nil,
        elements: [String] = [DisclosureMinimizer.ageAttribute],
        intentToRetain: Bool = false
    ) -> Data {
        MdocReaderRequestBuilder.itemsRequestBytes(
            docType: docType, elements: [(namespace: namespace ?? docType, names: elements)], intentToRetain: intentToRetain)
    }

    func signedRequest(_ pki: TestReaderPKI, items: Data = TestReaderSession.ageItems(), transcriptOverride: Data? = nil) throws -> Data {
        try MdocReaderRequestBuilder.signedDeviceRequest(
            sessionTranscript: transcriptOverride ?? transcript, itemsRequestBytes: items,
            x5chainDER: [pki.leafDER], signRaw: pki.signRaw)
    }

    static func unsignedRequest(items: Data = TestReaderSession.ageItems()) -> Data {
        CborEncoding.map([
            (CborEncoding.text("version"), CborEncoding.text("1.0")),
            (CborEncoding.text("docRequests"), CborEncoding.array(
                CborEncoding.map([(CborEncoding.text("itemsRequest"), items)])
            )),
        ])
    }

    /// Two individually signed DocRequests in one DeviceRequest.
    func twoDocRequests(_ pki: TestReaderPKI) throws -> Data {
        let single = try signedRequest(pki)
        var cursor = CoseReader(single)
        _ = try cursor.readHead(major: 5)
        var docRequest = Data()
        for _ in 0..<2 {
            let key = try cursor.readText()
            let value = try cursor.readRawItem()
            if key == "docRequests" {
                var array = CoseReader(value)
                _ = try array.readHead(major: 4)
                docRequest = try array.readRawItem()
            }
        }
        return CborEncoding.map([
            (CborEncoding.text("version"), CborEncoding.text("1.0")),
            (CborEncoding.text("docRequests"), CborEncoding.array(docRequest, docRequest)),
        ])
    }

    func establishment(_ deviceRequest: Data) throws -> Data {
        let nonce = Data([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
        let (cipher, tag) = try WalletCrypto.aesGCMEncrypt(key: skReader, iv: nonce, aad: Data(), plaintext: deviceRequest)
        return CborEncoding.map([
            (CborEncoding.text("eReaderKey"), readerKeyBytes),
            (CborEncoding.text("data"), CborEncoding.bytes(cipher + tag)),
        ])
    }

    /// Decrypts the wallet's terminal `SessionData`, which must be exactly `{data, status: 20}`.
    func decryptDeviceResponse(_ sessionData: Data) throws -> Data {
        var reader = CoseReader(sessionData)
        let count = try reader.readHead(major: 5)
        guard count == 2 else { throw WalletContractError.rejected("SessionData must be {data, status}") }
        var encrypted: Data?
        var status: Int64?
        for _ in 0..<count {
            switch try reader.readText() {
            case "data": encrypted = try reader.readBytes()
            case "status": status = try reader.readInteger()
            default: throw WalletContractError.rejected("unexpected SessionData key")
            }
        }
        guard let encrypted, status == 20 else { throw WalletContractError.rejected("terminal SessionData lacks status 20") }
        return try WalletCrypto.aesGCMDecrypt(
            key: skDevice,
            iv: Data([0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1]),
            aad: Data(),
            ciphertext: Data(encrypted.dropLast(16)),
            tag: Data(encrypted.suffix(16))
        )
    }
}

/// `IssuerSigned` with an MSO carrying `docType` and one Tag 24 `IssuerSignedItem` per element.
/// `marker` is embedded in the issuerAuth signature bytes so tests can track issuer material.
func testIssuerSigned(
    docType: String = DisclosureMinimizer.ageDocumentType,
    elements: [(String, Data)] = [(DisclosureMinimizer.ageAttribute, Data([0xF5]))],
    marker: String = "issuer-auth-marker"
) -> Data {
    let items = elements.enumerated().map { index, element in
        testTag24(CborEncoding.map([
            (CborEncoding.text("digestID"), CborEncoding.integer(Int64(index))),
            (CborEncoding.text("random"), CborEncoding.bytes(Data(repeating: UInt8(index + 1), count: 16))),
            (CborEncoding.text("elementIdentifier"), CborEncoding.text(element.0)),
            (CborEncoding.text("elementValue"), element.1),
        ]))
    }
    let mso = CborEncoding.map([
        (CborEncoding.text("version"), CborEncoding.text("1.0")),
        (CborEncoding.text("digestAlgorithm"), CborEncoding.text("SHA-256")),
        (CborEncoding.text("docType"), CborEncoding.text(docType)),
    ])
    var signature = Data(marker.utf8)
    signature.append(Data(repeating: 0, count: max(0, 64 - signature.count)))
    let issuerAuth = CborEncoding.array(
        CborEncoding.bytes(CborEncoding.map([(CborEncoding.integer(1), CborEncoding.integer(-7))])),
        CborEncoding.map(),
        CborEncoding.bytes(testTag24(mso)),
        CborEncoding.bytes(signature)
    )
    return CborEncoding.map([
        (CborEncoding.text("nameSpaces"), CborEncoding.map([
            (CborEncoding.text(docType), CborEncoding.array(items)),
        ])),
        (CborEncoding.text("issuerAuth"), issuerAuth),
    ])
}

final class SentMessages: @unchecked Sendable {
    private let lock = NSLock()
    private var stored: [Data] = []
    func append(_ message: Data) { lock.withLock { stored.append(message) } }
    var values: [Data] { lock.withLock { stored } }
}

/// Test mdoc issuer: an IACA root plus a Document Signer leaf (mdoc DS EKU by default) whose key
/// signs real ES256 `issuerAuth` COSE_Sign1 structures over an MSO with value digests and deviceKey.
struct TestMdocIssuer {
    let key: WalletECDSAKey
    let chain: SyntheticCertificateChain
    var rootDER: Data { chain.root.der }
    var leafDER: Data { chain.leaf.der }

    init(documentSignerEKU: Bool = true, sanDNSNames: [String] = [], sanURIs: [String] = [], now: Date = Date()) throws {
        key = try WalletECDSA.generate()
        chain = try X509SyntheticIssuer.issue(
            publicKey: key.publicKey,
            options: SyntheticLeafOptions(
                purpose: .documentSigning, validityDays: 30, documentSignerEKU: documentSignerEKU,
                sanDNSNames: sanDNSNames, sanURIs: sanURIs
            ),
            now: now
        )
    }

    static func tdate(_ date: Date) -> Data {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        return CborEncoding.tag(0, CborEncoding.text(formatter.string(from: date)))
    }

    static func coseKey(_ key: WalletECPublicKey) -> Data {
        CborEncoding.map([
            (CborEncoding.integer(1), CborEncoding.integer(2)),
            (CborEncoding.integer(-1), CborEncoding.integer(1)),
            (CborEncoding.integer(-2), CborEncoding.bytes(key.x)),
            (CborEncoding.integer(-3), CborEncoding.bytes(key.y)),
        ])
    }

    static let pidElements: [(String, Data)] = [
        ("birth_date", CborEncoding.tag(1004, CborEncoding.text("2000-01-01"))),
        ("family_name", CborEncoding.text("Petrova")),
        ("given_name", CborEncoding.text("Elena")),
        ("issuing_authority", CborEncoding.text("Synthetic issuer")),
        ("issuing_country", CborEncoding.text("BG")),
        ("nationality", CborEncoding.array(CborEncoding.text("BG"))),
        ("personal_administrative_number", CborEncoding.text("SYN-1234")),
        ("place_of_birth", CborEncoding.map([(CborEncoding.text("country"), CborEncoding.text("BG"))])),
        ("portrait", CborEncoding.bytes(Data([0xff, 0xd8, 0xff, 0xd9]))),
    ]

    /// `tamperElement` re-encodes the first item's value after the digest was computed.
    func issuerSigned(
        docType: String = DisclosureMinimizer.ageDocumentType,
        namespace: String? = nil,
        elements: [(String, Data)] = [(DisclosureMinimizer.ageAttribute, Data([0xF5]))],
        deviceKey: WalletECPublicKey,
        validFrom: Date = Date().addingTimeInterval(-60),
        validUntil: Date = Date().addingTimeInterval(86_400),
        status: (index: Int64, uri: String)? = nil,
        tamperElement: Bool = false,
        saltBytes: Int? = nil,
        firstDigestID: Int = 0,
        omitLastItem: Bool = false,
        appendIACA: Bool = false,
        forbiddenMSOField: String? = nil
    ) throws -> Data {
        let namespace = namespace ?? docType
        let saltBytes = saltBytes ?? ([MdocIssuerSignedVerifier.pidDocType, MdocIssuerSignedVerifier.ageDocType].contains(docType) ? 32 : 16)
        func item(_ index: Int, _ element: (String, Data)) -> Data {
            testTag24(CborEncoding.map([
                (CborEncoding.text("digestID"), CborEncoding.integer(Int64(index + firstDigestID))),
                (CborEncoding.text("random"), CborEncoding.bytes(Data(repeating: UInt8(index + 1), count: saltBytes))),
                (CborEncoding.text("elementIdentifier"), CborEncoding.text(element.0)),
                (CborEncoding.text("elementValue"), element.1),
            ]))
        }
        let items = elements.enumerated().map { item($0.offset, $0.element) }
        let digests = try CborEncoding.map(items.enumerated().map {
            (CborEncoding.integer(Int64($0.offset + firstDigestID)), CborEncoding.bytes(try WalletCrypto.sha256($0.element)))
        })
        var keyInfo = [(CborEncoding.text("deviceKey"), Self.coseKey(deviceKey))]
        if let forbiddenMSOField, ["keyInfo", "keyAuthorizations"].contains(forbiddenMSOField) {
            keyInfo.append((CborEncoding.text(forbiddenMSOField), CborEncoding.map([])))
        }
        var validity = [
            (CborEncoding.text("signed"), Self.tdate(validFrom)),
            (CborEncoding.text("validFrom"), Self.tdate(validFrom)),
            (CborEncoding.text("validUntil"), Self.tdate(validUntil)),
        ]
        if forbiddenMSOField == "expectedUpdate" { validity.append((CborEncoding.text("expectedUpdate"), Self.tdate(validUntil))) }
        var msoFields: [(Data, Data)] = [
            (CborEncoding.text("version"), CborEncoding.text("1.0")),
            (CborEncoding.text("digestAlgorithm"), CborEncoding.text("SHA-256")),
            (CborEncoding.text("docType"), CborEncoding.text(docType)),
            (CborEncoding.text("valueDigests"), CborEncoding.map([(CborEncoding.text(namespace), digests)])),
            (CborEncoding.text("deviceKeyInfo"), CborEncoding.map(keyInfo)),
            (CborEncoding.text("validityInfo"), CborEncoding.map(validity)),
        ]
        if let status {
            msoFields.append((CborEncoding.text("status"), CborEncoding.map([
                (CborEncoding.text("status_list"), CborEncoding.map([
                    (CborEncoding.text("idx"), CborEncoding.integer(status.index)),
                    (CborEncoding.text("uri"), CborEncoding.text(status.uri)),
                ])),
            ])))
        }
        let payload = testTag24(CborEncoding.map(msoFields))
        let protected = CborEncoding.map([(CborEncoding.integer(1), CborEncoding.integer(-7))])
        let sigStructure = CborEncoding.array(
            CborEncoding.text("Signature1"), CborEncoding.bytes(protected), CborEncoding.bytes(Data()), CborEncoding.bytes(payload))
        let signature = try WalletECDSA.signRaw(sigStructure, with: key)
        let issuerAuth = CborEncoding.array(
            CborEncoding.bytes(protected),
            CborEncoding.map([(CborEncoding.integer(33), appendIACA
                ? CborEncoding.array(CborEncoding.bytes(leafDER), CborEncoding.bytes(rootDER))
                : CborEncoding.bytes(leafDER))]),
            CborEncoding.bytes(payload),
            CborEncoding.bytes(signature)
        )
        var presented = omitLastItem ? Array(items.dropLast()) : items
        if tamperElement, let first = elements.first {
            presented[0] = item(0, (first.0, Data([0xF4])))
        }
        return CborEncoding.map([
            (CborEncoding.text("nameSpaces"), CborEncoding.map([(CborEncoding.text(namespace), CborEncoding.array(presented))])),
            (CborEncoding.text("issuerAuth"), issuerAuth),
        ])
    }
}

/// In-memory holder keys keyed by alias; records deletions.
final class MemoryCredentialKeys: LiveCredentialKeys, @unchecked Sendable {
    private let lock = NSLock()
    private var keys: [String: WalletECDSAKey] = [:]
    private var deleted: [String] = []
    private var failDeletion = false

    func generate(alias: String) throws -> WalletECPublicKey {
        let key = try WalletECDSA.generate()
        lock.withLock { keys[alias] = key }
        return key.publicKey
    }

    func publicKey(alias: String) -> WalletECPublicKey? { lock.withLock { keys[alias]?.publicKey } }

    func sign(alias: String, payload: Data) throws -> Data {
        guard let key = lock.withLock({ keys[alias] }) else { throw WalletIssue.reauthentication }
        return try WalletECDSA.signRaw(payload, with: key)
    }

    func failNextDeletion() { lock.withLock { failDeletion = true } }

    func delete(alias: String) throws {
        try lock.withLock {
            if failDeletion {
                failDeletion = false
                throw WalletIssue.storage
            }
            keys.removeValue(forKey: alias)
            deleted.append(alias)
        }
    }

    var liveAliases: Set<String> { lock.withLock { Set(keys.keys) } }
    var deletedAliases: [String] { lock.withLock { deleted } }
}
