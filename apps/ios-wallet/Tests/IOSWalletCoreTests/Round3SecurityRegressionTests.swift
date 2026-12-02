import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
import Testing
@testable import IOSWalletCore

// MARK: - HIGH-1: AES-GCM IV (96-bit) & Tag (128-bit) Length Enforcement

@Test func aesGCMRejectsNon96BitIVsAndTruncatedTags() throws {
    let key = Data(repeating: 0x42, count: 32)
    let validIV = Data(repeating: 0x11, count: 12)
    let aad = Data("protected-header".utf8)
    let plaintext = Data("{\"claim\":\"sensitive\"}".utf8)

    // Baseline 12-byte IV and 16-byte tag round-trip succeeds.
    let (ciphertext, validTag) = try WalletCrypto.aesGCMEncrypt(key: key, iv: validIV, aad: aad, plaintext: plaintext)
    #expect(validTag.count == 16)
    let decrypted = try WalletCrypto.aesGCMDecrypt(key: key, iv: validIV, aad: aad, ciphertext: ciphertext, tag: validTag)
    #expect(decrypted == plaintext)

    // Encrypt rejects non-12-byte IVs (0, 8, 11, 13, 16 bytes).
    for invalidIVLength in [0, 8, 11, 13, 16] {
        #expect(throws: WalletContractError.self) {
            _ = try WalletCrypto.aesGCMEncrypt(
                key: key,
                iv: Data(repeating: 0x22, count: invalidIVLength),
                aad: aad,
                plaintext: plaintext
            )
        }
    }

    // Decrypt rejects non-12-byte IVs (including 16-byte IV).
    for invalidIVLength in [0, 8, 11, 13, 16] {
        #expect(throws: WalletContractError.self) {
            _ = try WalletCrypto.aesGCMDecrypt(
                key: key,
                iv: Data(repeating: 0x22, count: invalidIVLength),
                aad: aad,
                ciphertext: ciphertext,
                tag: validTag
            )
        }
    }

    // Decrypt rejects truncated GCM tags (0, 1, 4, 12, 15 bytes — prefixes of the valid tag!) and oversized tags (17 bytes).
    for invalidTag in [
        Data(),
        Data(validTag.prefix(1)),
        Data(validTag.prefix(4)),
        Data(validTag.prefix(12)),
        Data(validTag.prefix(15)),
        validTag + Data([0x00]),
    ] {
        #expect(throws: WalletContractError.self) {
            _ = try WalletCrypto.aesGCMDecrypt(
                key: key,
                iv: validIV,
                aad: aad,
                ciphertext: ciphertext,
                tag: invalidTag
            )
        }
    }
}

@Test func decryptSelectiveJWERejectsTruncatedTagsAndNon96BitIVs() throws {
    let recipient = try WalletECDSA.generate()
    let keyID = "rp-key-r3"
    let nonce = "nonce-r3-jwe"
    let compact = try DemoPresentation.encryptSelectiveJWE(
        vpKey: "mdl",
        presentationToken: "token-value",
        state: "state-r3",
        nonce: nonce,
        recipient: recipient.publicKey,
        keyID: keyID
    )

    // Baseline succeeds.
    let decoded = try DemoPresentation.decryptSelectiveJWE(
        compact, recipientKey: recipient, expectedKeyID: keyID, expectedNonce: nonce
    )
    #expect(decoded["state"] as? String == "state-r3")

    let parts = String(decoding: compact, as: UTF8.self).split(separator: ".", omittingEmptySubsequences: false).map(String.init)
    #expect(parts.count == 5)
    let validTag = try WalletEncoding.decodeBase64URL(parts[4], field: "valid tag")
    #expect(validTag.count == 16)

    func replacePart(_ index: Int, with data: Data) -> Data {
        var mutated = parts
        mutated[index] = WalletEncoding.base64URL(data)
        return Data(mutated.joined(separator: ".").utf8)
    }

    // Truncated 1-byte tag (prefix of valid tag) MUST be rejected with invalidSignature.
    #expect(throws: WalletIssue.invalidSignature) {
        _ = try DemoPresentation.decryptSelectiveJWE(
            replacePart(4, with: Data(validTag.prefix(1))),
            recipientKey: recipient, expectedKeyID: keyID, expectedNonce: nonce
        )
    }

    // Truncated 12-byte tag (prefix of valid tag) MUST be rejected with invalidSignature.
    #expect(throws: WalletIssue.invalidSignature) {
        _ = try DemoPresentation.decryptSelectiveJWE(
            replacePart(4, with: Data(validTag.prefix(12))),
            recipientKey: recipient, expectedKeyID: keyID, expectedNonce: nonce
        )
    }

    // Non-12-byte IVs (8-byte and 16-byte) MUST be rejected with invalidSignature.
    for ivLength in [8, 16] {
        #expect(throws: WalletIssue.invalidSignature) {
            _ = try DemoPresentation.decryptSelectiveJWE(
                replacePart(2, with: Data(repeating: 0x33, count: ivLength)),
                recipientKey: recipient, expectedKeyID: keyID, expectedNonce: nonce
            )
        }
    }
}

// MARK: - MEDIUM-3: WalletViewModel.cancelPayment Cleans Up Pending Review

@Test @MainActor func walletViewModelCancelPaymentCancelsPendingReview() async throws {
    let baseDate = Date(timeIntervalSince1970: 1_800_000_000)
    let gateway = try SyntheticDemoGateway(clock: { baseDate })
    let signer = try await activate(gateway)
    let model = WalletViewModel(demo: gateway, live: gateway, locale: .en)
    await model.refresh()

    let review = try #require(await model.perform { try await $0.beginPayment(type: .payment, scenario: .unsigned) })
    await model.cancelPayment(reviewID: review.id)

    // Subsequent confirmation of the cancelled review must fail.
    let proof = try await signer.authorize(.payment(review.id), on: gateway)
    let confirmed = await model.confirmPaymentWithDevice(
        review: review, authKind: .deviceCredential, authorization: proof, unsignedConfirmed: true
    )
    #expect(confirmed == nil)
}

// MARK: - LOW-4: DERReader Rejects Leading-Zero Multi-Byte DER Lengths

@Test func derReaderRejectsLeadingZeroMultiByteLengthsAndAcceptsMinimalLengths() throws {
    // 0x30 0x82 0x00 0x80 <128 bytes>: 128 encoded with 2 length octets instead of 1 (0x81 0x80).
    let padded128 = Data([0x30, 0x82, 0x00, 0x80]) + Data(repeating: 0x00, count: 128)
    #expect(throws: WalletContractError.self) {
        var reader = DERReader(padded128)
        _ = try reader.read(tag: 0x30)
    }

    // 0x04 0x82 0x00 0x01 0x41: length 1 encoded with 2 length octets and leading zero.
    let paddedOne = Data([0x04, 0x82, 0x00, 0x01, 0x41])
    #expect(throws: WalletContractError.self) {
        var reader = DERReader(paddedOne)
        _ = try reader.read(tag: 0x04)
    }

    // 0x30 0x83 0x00 0x01 0x00 <256 bytes>: 256 encoded with 3 length octets instead of 2 (0x82 0x01 0x00).
    let padded256 = Data([0x30, 0x83, 0x00, 0x01, 0x00]) + Data(repeating: 0x00, count: 256)
    #expect(throws: WalletContractError.self) {
        var reader = DERReader(padded256)
        _ = try reader.read(tag: 0x30)
    }

    // 0x04 0x81 0x00: zero length encoded with long form leading zero.
    let paddedZero = Data([0x04, 0x81, 0x00])
    #expect(throws: WalletContractError.self) {
        var reader = DERReader(paddedZero)
        _ = try reader.read(tag: 0x04)
    }

    // Minimal multi-byte encodings (128 and 256 bytes) are still accepted.
    let minimal128Payload = Data(repeating: 0x55, count: 128)
    var r128 = DERReader(Data([0x30, 0x81, 0x80]) + minimal128Payload)
    #expect(try r128.read(tag: 0x30) == minimal128Payload)
    #expect(r128.isAtEnd)

    let minimal256Payload = Data(repeating: 0xaa, count: 256)
    var r256 = DERReader(Data([0x30, 0x82, 0x01, 0x00]) + minimal256Payload)
    #expect(try r256.read(tag: 0x30) == minimal256Payload)
    #expect(r256.isAtEnd)
}

// MARK: - MOB-04: PDFSignatureTemplate handles binary PDFs (>= 0x80) and preserves ISO-8859-1 dictionaries

@Test func mob04PadesSignsAndVerifiesBinaryPDFWithHighByteHeaderAndIsoLatin1Dictionaries() throws {
    let fixedDate = Date(timeIntervalSince1970: 1_903_867_200) // 2030-05-01T12:00:00Z
    let adapter = try SyntheticOpaqueKeyAdapter(profile: .synthetic)
    let client = try SyntheticDeviceSigningClient(
        manifest: KeyLaneManifest(signatureVerified: true, selectedLanes: [.syntheticOpaque], profile: .synthetic),
        synthetic: adapter,
        physical: nil,
        now: { fixedDate }
    )
    let stage = try client.stage(
        keyID: "mob04-pades-key",
        csrDER: Data("synthetic-pkcs10-csr-der".utf8),
        requestID: WalletEncoding.base64URL(Data((1...16).map(UInt8.init))),
        runID: WalletEncoding.base64URL(Data((21...36).map(UInt8.init))),
        challenge: try SyntheticSigningChallenge(
            value: WalletEncoding.base64URL(Data((41...72).map(UInt8.init))),
            issuedAt: 1_000,
            expiresAt: 1_300
        ),
        trustedNow: 1_001
    )
    let publicKey = try WalletECDSA.publicKey(fromSPKI: client.publicKeySPKI())
    let chain = try X509SyntheticIssuer.issue(
        publicKey: publicKey,
        options: SyntheticLeafOptions(purpose: .documentSigning, validityDays: 10),
        now: fixedDate
    )
    try client.acceptCertificate(chain)

    // Standard PDF binary header comment %âãÏÓ (0x25 0xE2 0xE3 0xCF 0xD3) + high-byte ISO-8859-1 catalog/page text.
    let highBytes = Data([0xE2, 0xE3, 0xCF, 0xD3])
    let highNote = try #require(String(data: highBytes, encoding: .isoLatin1))
    var pdf = Data("%PDF-1.7\n%".utf8) + highBytes + Data("\n".utf8)
    let objects = [
        "<< /Type /Catalog /Pages 2 0 R /Note (\(highNote)) >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Label (\(highNote)) >>",
    ]
    var offsets: [Int] = []
    for (idx, body) in objects.enumerated() {
        offsets.append(pdf.count)
        pdf.append(try #require("\(idx + 1) 0 obj\n\(body)\nendobj\n".data(using: .isoLatin1)))
    }
    let xref = pdf.count
    pdf.append(Data("xref\n0 \(objects.count + 1)\n0000000000 65535 f \n".utf8))
    for offset in offsets {
        pdf.append(Data((String(format: "%010ld", offset) + " 00000 n \n").utf8))
    }
    pdf.append(Data("trailer\n<< /Size \(objects.count + 1) /Root 1 0 R >>\nstartxref\n\(xref)\n%%EOF\n".utf8))

    let signed = try client.signPDF(
        handle: stage.handle,
        freshAuthorization: try adapter.freshAuthorization(for: stage.handle, operation: "SIGN", sequence: 2),
        pdfBytes: pdf
    )
    // Verify CMS signature over the binary PDF and check ISO-8859-1 bytes in appended dictionaries were preserved verbatim.
    try SyntheticDeviceSigningClient.verify(signed, chain: chain)
    #expect(signed.prefix(pdf.count) == pdf)
    let incremental = try #require(String(data: signed.dropFirst(pdf.count), encoding: .isoLatin1))
    #expect(incremental.contains("/Note (\(highNote)) /AcroForm 4 0 R >>"))
    #expect(incremental.contains("/Label (\(highNote)) /Annots [5 0 R] >>"))
}

// MARK: - MOB-11: LiveWalletHTTPGateway trims OWS around `;` in Content-Type

private final class ContentTypeTransportFixture: WalletHTTPTransport, @unchecked Sendable {
    private let lock = NSLock()
    private var contentType: String?

    init(_ contentType: String?) { self.contentType = contentType }
    func setContentType(_ value: String?) { lock.withLock { contentType = value } }

    func exchange(_ request: URLRequest, limit: Int) async throws -> WalletHTTPResponse {
        let ct = lock.withLock { contentType }
        return WalletHTTPResponse(status: 200, contentType: ct, body: Data("{\"ok\":true}".utf8))
    }
}

@Test func mob11LiveGatewayTrimsContentTypeWhitespaceAroundSemicolon() async throws {
    let transport = ContentTypeTransportFixture("application/json ; charset=utf-8")
    let gateway = LiveWalletHTTPGateway(transport: transport, domains: .synthetic)
    _ = try await gateway.issuerMetadata(.pid)

    transport.setContentType("  APPLICATION/JSON ;charset=utf-8 ")
    _ = try await gateway.issuerMetadata(.pid)

    transport.setContentType("\tapplication/json\t")
    _ = try await gateway.issuerMetadata(.pid)

    // Leading semicolon with no media type must still be rejected.
    transport.setContentType(";application/json")
    await #expect(throws: LiveWalletError.unexpectedResponse) {
        _ = try await gateway.issuerMetadata(.pid)
    }
}
