import Foundation

public enum TypedValidationResult: CaseIterable, Sendable { case valid, invalid, indeterminate, invalidRevoked }
public enum SyntheticSigningState: CaseIterable, Sendable { case empty, keyStaged, certificateAccepted, signed, finalized, terminated }

public struct SyntheticSigningChallenge: Sendable {
    public let value: String
    public let issuedAt: Int64
    public let expiresAt: Int64

    public init(value: String, issuedAt: Int64, expiresAt: Int64) throws {
        try requireChallenge256(value, field: "synthetic signing certificate challenge")
        try requireContract(expiresAt == issuedAt + 300, "synthetic signing challenge must last exactly 300 seconds")
        self.value = value
        self.issuedAt = issuedAt
        self.expiresAt = expiresAt
    }
}

public struct SigningStageSnapshot: Sendable {
    public let handle: OpaqueKeyHandle
    public let publicKeyDigest: String
    public let csrDigest: String
    public let challengeProofDigest: String
}

public struct SyntheticSigningReceipt: Sendable {
    public let profileID: String
    public let signedDocumentDigest: String
    public let validation: TypedValidationResult
}

public final class SyntheticDeviceSigningClient {
    public static let profileID = "synthetic-device-signing-v1"
    public static let wireDomain = "BGOW_DEVICE_CERTIFICATE_CHALLENGE_V1"
    public static let challengeTTLSeconds: Int64 = 300
    public static let maximumLeafValidityDays = 30
    public static let padesProfile = "PAdES Baseline B-B"
    public static let signatureAlgorithm = "ECDSA P-256/SHA-256"
    private static let proofType = "application/vnd.bg-open-wallet.device-certificate-challenge-proof.v1+jws"
    private static let contentsCapacityBytes = 8_192
    private static let sha256OID = "2.16.840.1.101.3.4.2.1"
    private static let idDataOID = "1.2.840.113549.1.7.1"
    private static let signedDataOID = "1.2.840.113549.1.7.2"
    private static let contentTypeAttributeOID = "1.2.840.113549.1.9.3"
    private static let messageDigestAttributeOID = "1.2.840.113549.1.9.4"
    private static let signingCertificateV2AttributeOID = "1.2.840.113549.1.9.16.2.47"

    private let adapter: SecureKeyAdapter
    private let now: () -> Date
    private var activeHandle: OpaqueKeyHandle?
    private var compactChallengeProof: Data?
    private var certificateChain: SyntheticCertificateChain?
    private var signedDocumentDigest: String?
    public private(set) var state = SyntheticSigningState.empty

    public init(
        manifest: KeyLaneManifest,
        synthetic: SecureKeyAdapter,
        physical: PhysicalSecureEnclaveBridge?,
        now: @escaping () -> Date = Date.init
    ) throws {
        adapter = try KeyAdapterSelector.select(manifest: manifest, synthetic: synthetic, physical: physical)
        self.now = now
    }

    public func stage(
        keyID: String, csrDER: Data, requestID: String, runID: String,
        challenge: SyntheticSigningChallenge, trustedNow: Int64
    ) throws -> SigningStageSnapshot {
        try requireContract(state == .empty, "synthetic signing key was already staged")
        try requireContract(!csrDER.isEmpty, "PKCS#10 CSR is empty")
        try requireID128(requestID, field: "synthetic signing request_id")
        try requireID128(runID, field: "synthetic signing run_id")
        try requireContract(
            challenge.issuedAt <= trustedNow && trustedNow < challenge.expiresAt,
            "synthetic signing challenge is stale"
        )
        let handle = try adapter.createSigningKey(id: keyID)
        do {
            let spki = try adapter.publicKey(for: handle)
            _ = try WalletECDSA.publicKey(fromSPKI: spki)
            let spkiDigest = WalletEncoding.lowercaseHex(try WalletCrypto.sha256(spki))
            let csrDigest = WalletEncoding.lowercaseHex(try WalletCrypto.sha256(csrDER))
            let header = try CanonicalJSON.encode([
                "alg": "ES256",
                "kid": WalletEncoding.base64URL(try WalletCrypto.sha256(spki)),
                "typ": Self.proofType,
            ])
            let payload = try CanonicalJSON.encode([
                "certificate_challenge": challenge.value,
                "csr_sha256": csrDigest,
                "domain": Self.wireDomain,
                "profile_id": Self.profileID,
                "request_id": requestID,
                "run_id": runID,
            ])
            let signingInput = Data((WalletEncoding.base64URL(header) + "." + WalletEncoding.base64URL(payload)).utf8)
            let authorization = try adapter.freshAuthorization(for: handle, operation: "SIGN", sequence: 1)
            let rawSignature = try ECDSASignatureCodec.derToRawLowS(
                adapter.sign(signingInput, with: handle, authorization: authorization)
            )
            let compact = signingInput + Data([0x2e]) + Data(WalletEncoding.base64URL(rawSignature).utf8)
            activeHandle = handle
            compactChallengeProof = compact
            state = .keyStaged
            return SigningStageSnapshot(
                handle: handle,
                publicKeyDigest: spkiDigest,
                csrDigest: csrDigest,
                challengeProofDigest: WalletEncoding.lowercaseHex(try WalletCrypto.sha256(compact))
            )
        } catch {
            try? adapter.destroy(handle)
            state = .terminated
            throw error
        }
    }

    public func challengeProof() throws -> Data {
        try requireContract(state == .keyStaged, "challenge proof is unavailable")
        return Data(compactChallengeProof!)
    }

    public func acceptCertificate(_ chain: SyntheticCertificateChain) throws {
        try requireContract(state == .keyStaged, "no staged key is awaiting a certificate")
        try X509SyntheticIssuer.validateChain(chain, now: now(), purpose: .documentSigning)
        let leaf = chain.leaf
        let activeSPKI = try adapter.publicKey(for: activeHandle!)
        try requireContract(leaf.publicKey.spkiDER == activeSPKI, "synthetic signing leaf SPKI mismatch")
        try requireContract(leaf.subjectCommonName == "Synthetic Test Signer No Identity", "synthetic signing leaf subject contains identity attributes")
        try requireContract(leaf.serial.count == 16, "synthetic signing leaf serial is not 128-bit")
        try requireContract(leaf.digitalSignatureOnly, "synthetic signing leaf KeyUsage is not digitalSignature-only")
        try requireContract(!leaf.readerAuthEKU, "synthetic signing leaf has a ReaderAuth EKU")
        try requireContract(!leaf.containsQCStatements, "synthetic signing leaf contains QCStatements")
        try requireContract(
            leaf.notAfter.timeIntervalSince(leaf.notBefore) <= TimeInterval(Self.maximumLeafValidityDays * 86_400),
            "synthetic signing leaf exceeds 30 days"
        )
        certificateChain = chain
        state = .certificateAccepted
    }

    public func signPDF(
        handle: OpaqueKeyHandle, freshAuthorization: FreshAuthorization, pdfBytes: Data
    ) throws -> Data {
        try requireContract(state == .certificateAccepted, "synthetic signing certificate is not accepted")
        try requireContract(handle == activeHandle, "synthetic signing handle mismatch")
        try requireContract(pdfBytes.count >= 8 && pdfBytes.starts(with: Data("%PDF-".utf8)), "generated document is not a PDF")
        let template = try PDFSignatureTemplate.create(
            original: pdfBytes, capacity: Self.contentsCapacityBytes,
            claimedSigningTime: Self.pdfDate(now())
        )
        let byteRangeContent = template.byteRangeContent()
        let chain = certificateChain!
        let signedAttributes = try Self.signedAttributes(
            documentDigest: WalletCrypto.sha256(byteRangeContent),
            certificateDigest: WalletCrypto.sha256(chain.leafDER)
        )
        let signature = try adapter.sign(signedAttributes, with: handle, authorization: freshAuthorization)
        try requireContract(
            WalletECDSA.verifyDER(signature, data: signedAttributes, publicKey: chain.leaf.publicKey),
            "synthetic PDF signature does not verify under the accepted leaf"
        )
        let cms = Self.cmsSignedData(signedAttributes: signedAttributes, signature: signature, chain: chain)
        try requireContract(cms.count <= Self.contentsCapacityBytes, "CMS SignedData exceeds reserved PDF Contents capacity")
        let signed = try template.embed(cms)
        signedDocumentDigest = WalletEncoding.lowercaseHex(try WalletCrypto.sha256(signed))
        state = .signed
        return signed
    }

    public func finalize(_ validation: TypedValidationResult) throws -> SyntheticSigningReceipt {
        try requireContract(state == .signed, "synthetic signed document is not ready for validation")
        try requireContract(validation == .valid, "synthetic signing success requires VALID")
        state = .finalized
        if var proof = compactChallengeProof { proof.resetBytes(in: proof.indices) }
        compactChallengeProof = nil
        return SyntheticSigningReceipt(
            profileID: Self.profileID,
            signedDocumentDigest: signedDocumentDigest!,
            validation: validation
        )
    }

    public func publicKeySPKI() throws -> Data {
        guard let activeHandle else { throw WalletContractError.rejected("synthetic signing key is absent") }
        return try adapter.publicKey(for: activeHandle)
    }

    private static func signedAttributes(documentDigest: Data, certificateDigest: Data) throws -> Data {
        let contentType = DerEncoding.sequence(
            DerEncoding.oid(contentTypeAttributeOID), DerEncoding.set(DerEncoding.oid(idDataOID))
        )
        let messageDigest = DerEncoding.sequence(
            DerEncoding.oid(messageDigestAttributeOID), DerEncoding.set(DerEncoding.octetString(documentDigest))
        )
        let signingCertificateV2 = DerEncoding.sequence(
            DerEncoding.oid(signingCertificateV2AttributeOID),
            DerEncoding.set(DerEncoding.sequence(DerEncoding.sequence(DerEncoding.octetString(certificateDigest))))
        )
        return DerEncoding.set(contentType, messageDigest, signingCertificateV2)
    }

    private static func cmsSignedData(
        signedAttributes: Data, signature: Data, chain: SyntheticCertificateChain
    ) -> Data {
        let digestAlgorithm = DerEncoding.sequence(DerEncoding.oid(sha256OID))
        let signatureAlgorithm = DerEncoding.sequence(DerEncoding.oid(X509SyntheticIssuer.ecdsaSHA256OID))
        var implicitAttributes = signedAttributes
        implicitAttributes[implicitAttributes.startIndex] = 0xa0
        let signerInfo = DerEncoding.sequence(
            DerEncoding.integer(1),
            DerEncoding.sequence(
                DerEncoding.sequence(DerEncoding.set(DerEncoding.sequence(
                    DerEncoding.oid("2.5.4.3"), DerEncoding.utf8(chain.leaf.issuerCommonName)
                ))),
                DerEncoding.unsignedInteger(chain.leaf.serial)
            ),
            digestAlgorithm, implicitAttributes, signatureAlgorithm, DerEncoding.octetString(signature)
        )
        let certificates = [chain.leafDER, chain.rootDER]
            .sorted { Array($0).lexicographicallyPrecedes(Array($1)) }
            .reduce(into: Data()) { $0.append($1) }
        let signedData = DerEncoding.sequence(
            DerEncoding.integer(1), DerEncoding.set(digestAlgorithm),
            DerEncoding.sequence(DerEncoding.oid(idDataOID)),
            DerEncoding.context(0, certificates), DerEncoding.set(signerInfo)
        )
        return DerEncoding.sequence(DerEncoding.oid(signedDataOID), DerEncoding.context(0, signedData))
    }

    private static func pdfDate(_ date: Date) -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.calendar = Calendar(identifier: .gregorian)
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        formatter.dateFormat = "'D:'yyyyMMddHHmmss'Z'"
        return formatter.string(from: date)
    }
}

private final class PDFSignatureTemplate {
    private var bytes: Data
    private let contentsStart: Int
    private let contentsEnd: Int

    private init(bytes: Data, contentsStart: Int, contentsEnd: Int) {
        self.bytes = bytes
        self.contentsStart = contentsStart
        self.contentsEnd = contentsEnd
    }

    func byteRangeContent() -> Data {
        bytes[..<contentsStart] + bytes[contentsEnd...]
    }

    func embed(_ cms: Data) throws -> Data {
        let hex = Data(WalletEncoding.lowercaseHex(cms).utf8)
        try requireContract(hex.count <= contentsEnd - contentsStart, "CMS hex exceeds PDF Contents")
        var result = bytes
        result.replaceSubrange(contentsStart..<(contentsStart + hex.count), with: hex)
        return result
    }

    static func create(original: Data, capacity: Int, claimedSigningTime: String) throws -> PDFSignatureTemplate {
        let expression = try NSRegularExpression(pattern: #"^D:[0-9]{14}Z$"#)
        try requireContract(
            expression.firstMatch(
                in: claimedSigningTime,
                range: NSRange(claimedSigningTime.startIndex..<claimedSigningTime.endIndex, in: claimedSigningTime)
            ) != nil,
            "PDF claimed signing time is not canonical UTC"
        )
        guard let text = String(data: original, encoding: .isoLatin1) else {
            throw WalletContractError.rejected("generated PDF is not ISO-8859-1")
        }
        let xrefExpression = try NSRegularExpression(pattern: #"startxref\s+([0-9]+)\s+%%EOF"#)
        let fullRange = NSRange(text.startIndex..<text.endIndex, in: text)
        guard let xrefMatch = xrefExpression.matches(in: text, range: fullRange).last,
              let xrefRange = Range(xrefMatch.range(at: 1), in: text),
              let previousXref = Int(text[xrefRange])
        else { throw WalletContractError.rejected("generated PDF has no previous xref") }
        let objectExpression = try NSRegularExpression(pattern: #"(?m)^([0-9]+) 0 obj\s*$"#)
        let nextObject = objectExpression.matches(in: text, range: fullRange).compactMap { match -> Int? in
            guard let range = Range(match.range(at: 1), in: text) else { return nil }
            return Int(text[range])
        }.max().map { $0 + 1 } ?? 1
        var prefix = original
        if prefix.last != 0x0a { prefix.append(0x0a) }
        let beforeContents = Data((
            "\(nextObject) 0 obj\n<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /ETSI.CAdES.detached " +
                "/M (\(claimedSigningTime)) " +
                "/ByteRange [0000000000 0000000000 0000000000 0000000000] /Contents <"
        ).utf8)
        let placeholder = Data(repeating: 0x30, count: capacity * 2)
        let afterContents = Data(">\n>>\nendobj\n".utf8)
        let objectOffset = prefix.count
        let xrefOffset = prefix.count + beforeContents.count + placeholder.count + afterContents.count
        let xref = Data((
            "xref\n\(nextObject) 1\n" + String(objectOffset).leftPadded(to: 10) + " 00000 n \n" +
                "trailer\n<< /Size \(nextObject + 1) /Prev \(previousXref) >>\n" +
                "startxref\n\(xrefOffset)\n%%EOF\n"
        ).utf8)
        var template = prefix + beforeContents + placeholder + afterContents + xref
        let contentsStart = prefix.count + beforeContents.count
        let contentsEnd = contentsStart + placeholder.count
        let rangeValues = [0, contentsStart, contentsEnd, template.count - contentsEnd]
            .map { String($0).leftPadded(to: 10) }.joined(separator: " ")
        let marker = Data("/ByteRange [0000000000 0000000000 0000000000 0000000000]".utf8)
        guard let markerRange = template.range(of: marker) else {
            throw WalletContractError.rejected("PDF ByteRange marker is absent")
        }
        let start = markerRange.lowerBound + Data("/ByteRange [".utf8).count
        template.replaceSubrange(start..<(start + rangeValues.utf8.count), with: Data(rangeValues.utf8))
        return PDFSignatureTemplate(bytes: template, contentsStart: contentsStart, contentsEnd: contentsEnd)
    }
}

private extension String {
    func leftPadded(to count: Int) -> String {
        String(repeating: "0", count: Swift.max(0, count - utf8.count)) + self
    }
}
