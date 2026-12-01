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
        synthetic: SecureKeyAdapter?,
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
        try Self.verify(signed, chain: chain)
        signedDocumentDigest = WalletEncoding.lowercaseHex(try WalletCrypto.sha256(signed))
        state = .signed
        return signed
    }

    public func finalize(_ validation: TypedValidationResult) throws -> SyntheticSigningReceipt {
        try requireContract(validation == .valid, "synthetic signing success requires VALID")
        return try finalize()
    }

    public func finalize() throws -> SyntheticSigningReceipt {
        try requireContract(state == .signed, "synthetic signed document is not ready for validation")
        state = .finalized
        compactChallengeProof?.eraseWalletBytes()
        compactChallengeProof = nil
        return SyntheticSigningReceipt(
            profileID: Self.profileID,
            signedDocumentDigest: signedDocumentDigest!,
            validation: .valid
        )
    }

    public func publicKeySPKI() throws -> Data {
        guard let activeHandle else { throw WalletContractError.rejected("synthetic signing key is absent") }
        return try adapter.publicKey(for: activeHandle)
    }

    static func verify(_ pdf: Data, chain: SyntheticCertificateChain) throws {
        let (content, paddedCMS) = try PDFSignatureTemplate.extract(pdf)
        var envelope = DERReader(paddedCMS)
        var info = try DERReader(envelope.read(tag: 0x30))
        let cms = Data(paddedCMS.prefix(envelope.offset))
        try requireContract(paddedCMS.dropFirst(envelope.offset).allSatisfy { $0 == 0 }, "invalid PDF Contents padding")
        _ = try info.read(tag: 0x06)
        var tagged = try DERReader(info.read(tag: 0xa0))
        var signedData = try DERReader(tagged.read(tag: 0x30))
        _ = try signedData.read(tag: 0x02)
        _ = try signedData.read(tag: 0x31)
        _ = try signedData.read(tag: 0x30)
        _ = try signedData.read(tag: 0xa0)
        var signers = try DERReader(signedData.read(tag: 0x31))
        var signer = try DERReader(signers.read(tag: 0x30))
        _ = try signer.read(tag: 0x02)
        _ = try signer.read(tag: 0x30)
        _ = try signer.read(tag: 0x30)
        _ = try signer.read(tag: 0xa0)
        _ = try signer.read(tag: 0x30)
        let signature = try signer.read(tag: 0x04)

        let attributes = try signedAttributes(documentDigest: WalletCrypto.sha256(content),
                                              certificateDigest: WalletCrypto.sha256(chain.leafDER))
        // This lane emits one canonical CMS shape. Comparing the envelope verifies its
        // algorithms, signer identity, certificates and all attributes over the actual PDF.
        try requireContract(cms == cmsSignedData(signedAttributes: attributes, signature: signature, chain: chain),
                            "PDF CMS differs from the expected detached signature")
        try requireContract(WalletECDSA.verifyDER(signature, data: attributes, publicKey: chain.leaf.publicKey),
                            "PDF CMS signature is invalid")
    }

    private static func signedAttributes(documentDigest: Data, certificateDigest: Data) throws -> Data {
        let contentType = DerEncoding.sequence(
            DerEncoding.oid(contentTypeAttributeOID), DerEncoding.set(DerEncoding.oid(idDataOID))
        )
        let messageDigest = DerEncoding.sequence(
            DerEncoding.oid(messageDigestAttributeOID), DerEncoding.set(DerEncoding.octetString(documentDigest))
        )
        let essCertID = DerEncoding.sequence(DerEncoding.octetString(certificateDigest))
        let signingCertificateV2 = DerEncoding.sequence(
            DerEncoding.oid(signingCertificateV2AttributeOID),
            DerEncoding.set(DerEncoding.sequence(DerEncoding.sequence(essCertID)))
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

private struct PDFSignatureTemplate {
    private let bytes: Data
    private let contents: Range<Int>
    private static let rangeMarker = "/ByteRange [0000000000 0000000000 0000000000 0000000000]"

    func byteRangeContent() -> Data {
        bytes[..<(contents.lowerBound - 1)] + bytes[(contents.upperBound + 1)...]
    }

    func embed(_ cms: Data) throws -> Data {
        let hex = Data(WalletEncoding.lowercaseHex(cms).utf8)
        try requireContract(hex.count <= contents.count, "CMS hex exceeds PDF Contents")
        var result = bytes
        result.replaceSubrange(contents.lowerBound..<(contents.lowerBound + hex.count), with: hex)
        return result
    }

    static func extract(_ pdf: Data) throws -> (content: Data, cms: Data) {
        let bytes = Data(pdf)
        guard let text = String(data: bytes, encoding: .isoLatin1),
              let match = try Self.lastMatch(#"/ByteRange \[([0-9]+) ([0-9]+) ([0-9]+) ([0-9]+)\] /Contents (<[a-fA-F0-9]+>)"#, in: text),
              let gap = Range(match.range(at: 5), in: text) else {
            throw WalletContractError.rejected("PDF signature ByteRange and Contents are absent")
        }
        let range = (1...4).compactMap { index in
            Range(match.range(at: index), in: text).flatMap { Int(text[$0]) }
        }
        let start = match.range(at: 5).location
        let end = NSMaxRange(match.range(at: 5))
        try requireContract(range == [0, start, end, bytes.count - end], "PDF ByteRange does not cover the document")
        let cms = try WalletEncoding.decodeHex(String(text[gap].dropFirst().dropLast()), field: "PDF Contents")
        return (bytes[..<start] + bytes[end...], cms)
    }

    static func create(original: Data, capacity: Int, claimedSigningTime: String) throws -> Self {
        guard fullyMatches(claimedSigningTime, #"D:[0-9]{14}Z"#),
              let text = String(data: original, encoding: .isoLatin1),
              let trailer = try match(#"trailer\s*<<[^>]*?/Root ([1-9][0-9]*) 0 R[^>]*>>\s*startxref\s+([0-9]+)\s+%%EOF\s*\z"#, in: text),
              let root = capture(1, trailer, in: text).flatMap(Int.init),
              let previousXref = capture(2, trailer, in: text).flatMap(Int.init)
        else { throw WalletContractError.rejected("generated PDF has no classic trailer") }

        let objectPattern = try NSRegularExpression(pattern: #"(?ms)^([1-9][0-9]*) 0 obj\r?\n(.*?)\r?\nendobj$"#)
        let matches = objectPattern.matches(in: text, range: NSRange(text.startIndex..<text.endIndex, in: text))
        var objects: [Int: String] = [:]
        for match in matches {
            if let id = capture(1, match, in: text).flatMap(Int.init), let body = capture(2, match, in: text) {
                objects[id] = body
            }
        }
        guard let catalog = objects[root], catalog.hasSuffix(">>"), !catalog.contains("/AcroForm"),
              let highest = objects.keys.max(), highest <= Int.max - 4 else {
            throw WalletContractError.rejected("generated PDF catalog cannot accept a signature field")
        }
        let form = highest + 1
        let widget = form + 1
        let signature = widget + 1
        let page = objects.keys.sorted().first { id in
            let body = objects[id] ?? ""
            return body.contains("/Type /Page ") && body.hasSuffix(">>") && !body.contains("/Annots")
        }

        var bytes = Data(original)
        if bytes.last != 0x0a { bytes.append(0x0a) }
        var offsets: [Int: Int] = [:]
        func appendObject(_ id: Int, _ body: String) throws {
            offsets[id] = bytes.count
            guard let encoded = "\(id) 0 obj\n\(body)\nendobj\n".data(using: .isoLatin1) else {
                throw WalletContractError.rejected("PDF object cannot be encoded")
            }
            bytes.append(encoded)
        }
        try appendObject(root, String(catalog.dropLast(2)) + "/AcroForm \(form) 0 R >>")
        if let page, let body = objects[page] {
            try appendObject(page, String(body.dropLast(2)) + "/Annots [\(widget) 0 R] >>")
        }
        try appendObject(form, "<< /Fields [\(widget) 0 R] /SigFlags 3 >>")
        let pageReference = page.map { " /P \($0) 0 R" } ?? ""
        try appendObject(widget, "<< /Type /Annot /Subtype /Widget /FT /Sig /T (WalletSignature) /F 4 " +
                     "/Rect [0 0 0 0] /V \(signature) 0 R" + pageReference + " >>")
        offsets[signature] = bytes.count
        bytes.append(Data(("\(signature) 0 obj\n<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /ETSI.CAdES.detached " +
                          "/M (\(claimedSigningTime)) " + rangeMarker + " /Contents <").utf8))
        let contents = bytes.count..<(bytes.count + capacity * 2)
        bytes.append(Data(repeating: 0x30, count: contents.count))
        bytes.append(Data(">\n>>\nendobj\n".utf8))
        let xref = bytes.count
        let rows = offsets.sorted { $0.key < $1.key }.map { id, offset in
            "\(id) 1\n" + String(format: "%010ld", offset) + " 00000 n \n"
        }.joined()
        bytes.append(Data(("xref\n" + rows + "trailer\n<< /Size \(signature + 1) /Root \(root) 0 R /Prev \(previousXref) >>\n" +
                          "startxref\n\(xref)\n%%EOF\n").utf8))
        let end = contents.upperBound + 1
        let numbers = [0, contents.lowerBound - 1, end, bytes.count - end]
            .map { String(format: "%010ld", $0) }.joined(separator: " ")
        guard let marker = bytes.range(of: Data(rangeMarker.utf8), options: .backwards) else {
            throw WalletContractError.rejected("PDF ByteRange marker is absent")
        }
        bytes.replaceSubrange(marker, with: Data("/ByteRange [\(numbers)]".utf8))
        return Self(bytes: bytes, contents: contents)
    }

    private static func match(_ pattern: String, in text: String) throws -> NSTextCheckingResult? {
        try NSRegularExpression(pattern: pattern).firstMatch(in: text, range: NSRange(text.startIndex..<text.endIndex, in: text))
    }

    private static func lastMatch(_ pattern: String, in text: String) throws -> NSTextCheckingResult? {
        try NSRegularExpression(pattern: pattern).matches(in: text, range: NSRange(text.startIndex..<text.endIndex, in: text)).last
    }

    private static func capture(_ index: Int, _ match: NSTextCheckingResult, in text: String) -> String? {
        Range(match.range(at: index), in: text).map { String(text[$0]) }
    }
}
