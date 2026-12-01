import Foundation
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
