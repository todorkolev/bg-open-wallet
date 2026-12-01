import Foundation
import Testing
@testable import IOSWalletCore

private let r2BaseDate = Date(timeIntervalSince1970: 1_800_000_000)

// MARK: - MEDIUM-1: WalletEncoding.requireClaimText Unicode Category Filtering

@Test func requireClaimTextRejectsBidiFormatPrivateUseUnassignedAndAcceptsCyrillicAndLatin() throws {
    // Valid Bulgarian Cyrillic and Latin strings pass.
    for valid in [
        "Петров",
        "Иван Георгиев",
        "гр. София, бул. Витоша 1",
        "Пловдив, България",
        "Ivan Georgiev Petrov",
        "AM, B1, B",
    ] {
        try WalletEncoding.requireClaimText(valid, bytes: 1...256, field: "claim")
    }

    // Forbidden Unicode characters: RLO, LRI, ZWSP, BOM, Private-Use, Unassigned, Line/Paragraph Sep, blank with newlines.
    let invalidValues = [
        "Иван\u{202E}Петров",   // U+202E RLO (.format)
        "Иван\u{2066}Петров",   // U+2066 LRI (.format)
        "Иван\u{200B}Петров",   // U+200B ZWSP (.format)
        "\u{FEFF}Иван",         // U+FEFF BOM (.format)
        "Иван\u{E000}",         // U+E000 Private Use (.privateUse)
        "Иван\u{0378}",         // U+0378 Unassigned (.unassigned)
        "Иван\u{2028}Петров",   // U+2028 Line Separator (.lineSeparator)
        "Иван\u{2029}Петров",   // U+2029 Paragraph Separator (.paragraphSeparator)
        " \n\t ",               // Blank after trimming whitespacesAndNewlines
    ]
    for invalid in invalidValues {
        #expect(throws: WalletContractError.self) {
            try WalletEncoding.requireClaimText(invalid, bytes: 1...256, field: "claim")
        }
    }
}

// MARK: - MEDIUM-2: ISO 18013-5 mDL deviceSigned.nameSpaces Binding Verification

@Test func mdlSelectivePresentationRejectsNonEmptyDeviceSignedNameSpaces() throws {
    let mdl = try DemoMDLIssuer.issue(id: "mdl-r2", now: r2BaseDate, hardware: nil, holderKeyID: nil)
    let mdlHolder = try WalletECDSA.fixtureKey(from: #require(mdl.holderPrivateKey))
    let issuerKey = try WalletECDSA.publicKey(fromSPKI: mdl.issuerSPKI)
    let parsed = try DemoCredentialProjection.parseMDLIssuerSigned(
        mdl.credential, issuerKey: issuerKey, expectedClaims: DemoMDLIssuer.allClaims
    )
    let nonce = "nonce-mdl-r2"
    let audience = "car-rental.rp.bg-open-wallet.test"

    // Build a valid DeviceResponse first and verify it passes.
    let validResponse = try DemoPresentation.buildMDLSelectivePresentation(
        issuerSigned: mdl.credential, issuerSPKI: mdl.issuerSPKI,
        selectedClaims: DemoMDLIssuer.disclosureClaims,
        nonce: nonce, audience: audience
    ) { try WalletECDSA.signRaw($0, with: mdlHolder) }
    let verified = try DemoPresentation.verifyMDLSelectivePresentation(
        validResponse, expectedClaims: DemoMDLIssuer.disclosureClaims,
        nonce: nonce, audience: audience, issuerSPKI: mdl.issuerSPKI, now: r2BaseDate
    )
    #expect(Set(verified.keys) == DemoMDLIssuer.disclosureClaims)

    // Extract the valid deviceSignature from the baseline response, then inject non-empty deviceSigned.nameSpaces.
    let filtered = parsed.items.filter { DemoMDLIssuer.disclosureClaims.contains($0.identifier) }
    let filteredIssuerSigned = CborEncoding.map([
        (CborEncoding.text("nameSpaces"), CborEncoding.map([
            (CborEncoding.text(DemoMDLIssuer.namespace), CborEncoding.array(filtered.map(\.rawTaggedBytes))),
        ])),
        (CborEncoding.text("issuerAuth"), parsed.issuerAuth),
    ])
    let deviceAuthPayload = CborEncoding.tag(24, CborEncoding.bytes(CborEncoding.array(
        CborEncoding.text("DeviceAuthentication"),
        CborEncoding.array(CborEncoding.text("OpenID4VP"), CborEncoding.text(audience), CborEncoding.text(nonce)),
        CborEncoding.text(DemoMDLIssuer.docType),
        CborEncoding.tag(24, CborEncoding.bytes(CborEncoding.map()))
    )))
    let deviceSignature = try CoseSign1.signDetached(deviceAuthPayload) { try WalletECDSA.signRaw($0, with: mdlHolder) }

    let injectedNameSpaces = CborEncoding.tag(24, CborEncoding.bytes(CborEncoding.map([
        (CborEncoding.text(DemoMDLIssuer.namespace), CborEncoding.map([
            (CborEncoding.text("injected_claim"), CborEncoding.text("forged")),
        ])),
    ])))
    let tamperedDeviceSigned = CborEncoding.map([
        (CborEncoding.text("nameSpaces"), injectedNameSpaces),
        (CborEncoding.text("deviceAuth"), CborEncoding.map([
            (CborEncoding.text("deviceSignature"), deviceSignature),
        ])),
    ])
    let tamperedResponse = CborEncoding.map([
        (CborEncoding.text("version"), CborEncoding.text("1.0")),
        (CborEncoding.text("documents"), CborEncoding.array(CborEncoding.map([
            (CborEncoding.text("docType"), CborEncoding.text(DemoMDLIssuer.docType)),
            (CborEncoding.text("issuerSigned"), filteredIssuerSigned),
            (CborEncoding.text("deviceSigned"), tamperedDeviceSigned),
        ]))),
        (CborEncoding.text("status"), CborEncoding.integer(0)),
    ])

    #expect(throws: WalletIssue.invalidSignature) {
        try DemoPresentation.verifyMDLSelectivePresentation(
            tamperedResponse, expectedClaims: DemoMDLIssuer.disclosureClaims,
            nonce: nonce, audience: audience, issuerSPKI: mdl.issuerSPKI, now: r2BaseDate
        )
    }
}

// MARK: - MEDIUM-3: SecretBuffer Zero-Copy init(utf8:) & Thread-Safety

@Test func secretBufferUtf8ZeroizesAndHandlesConcurrentReadsAndErasesSafely() async {
    let empty = SecretBuffer(utf8: "")
    #expect(empty.isEmpty)
    #expect(!empty.isErased)
    empty.erase()
    #expect(empty.isErased)

    let phrase = "Тайна-парола-482619"
    let expectedBytes = Array(phrase.utf8)
    let buffer = SecretBuffer(utf8: phrase)
    #expect(buffer.count == expectedBytes.count)
    #expect(!buffer.isErased)
    #expect(Array(buffer.unsafeUnownedDataView) == expectedBytes)

    var rawBase: UnsafeRawPointer?
    buffer.withUnsafeBytes { ptr in
        rawBase = ptr.baseAddress
        #expect(Array(ptr) == expectedBytes)
    }

    // Exercise concurrent reads and erases across many tasks.
    let shared = SecretBuffer(utf8: phrase)
    await withTaskGroup(of: Bool.self) { group in
        for idx in 0..<24 {
            group.addTask {
                if idx == 12 || idx == 20 {
                    shared.erase()
                    return true
                }
                let observed = shared.withUnsafeBytes { Array($0) }
                return observed == expectedBytes || observed.isEmpty
            }
        }
        for await valid in group {
            #expect(valid)
        }
    }
    #expect(shared.isErased)
    #expect(shared.isEmpty)
    #expect(shared.unsafeUnownedDataView.isEmpty)

    buffer.erase()
    #expect(buffer.isErased)
    #expect(buffer.isEmpty)
    if let rawBase {
        let wiped = UnsafeRawBufferPointer(start: rawBase, count: expectedBytes.count)
        #expect(wiped.allSatisfy { $0 == 0 })
    }
}

// MARK: - LOW-2: CoseReader Strict RFC 8949 Canonical Minimal Length Encoding

@Test func coseReaderRejectsNonMinimalCborIntegerAndLengthHeaders() throws {
    // Non-minimal headers must be rejected across additional info 24, 25, 26, and 27.
    let nonMinimalCases: [(Data, UInt8)] = [
        (Data([0x18, 0x05]), 0),                                           // uint 5 with 1-byte arg (< 24)
        (Data([0x18, 0x17]), 0),                                           // uint 23 with 1-byte arg (< 24)
        (Data([0x19, 0x00, 0xff]), 0),                                     // uint 255 with 2-byte arg (< 0x100)
        (Data([0x59, 0x00, 0x03, 0xaa, 0xbb, 0xcc]), 2),                   // 3-byte bstr with 2-byte len (< 0x100)
        (Data([0x1a, 0x00, 0x00, 0xff, 0xff]), 0),                         // uint 65535 with 4-byte arg (< 0x1_0000)
        (Data([0x1b, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff]), 0), // uint 2^32-1 with 8-byte arg
    ]
    for (bytes, major) in nonMinimalCases {
        #expect(throws: WalletContractError.self) {
            var reader = CoseReader(bytes)
            _ = try reader.readHead(major: major)
        }
    }

    // Minimal boundary values are accepted.
    var r24 = CoseReader(Data([0x18, 0x18]))
    #expect(try r24.readHead(major: 0) == 24)

    var r25 = CoseReader(Data([0x19, 0x01, 0x00]))
    #expect(try r25.readHead(major: 0) == 0x100)

    var r26 = CoseReader(Data([0x1a, 0x00, 0x01, 0x00, 0x00]))
    #expect(try r26.readHead(major: 0) == 0x1_0000)

    var r27 = CoseReader(Data([0x1b, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]))
    #expect(try r27.readHead(major: 0) == 0x1_0000_0000)
}
