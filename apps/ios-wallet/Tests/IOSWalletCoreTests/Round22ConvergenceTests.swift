import Foundation
import Testing
@testable import IOSWalletCore

/// Round-22 Astra convergence regression suite for iOS wallet core.
/// Covers Findings #1, #7, #8, #14, #15, #16, #17, #18, and #22.
@Suite("Round-22 Astra Convergence Regressions")
struct Round22ConvergenceTests {
    private let runID = "AQEBAQEBAQEBAQEBAQEBAQ"

    @Test("Finding #1 & #8: ReaderAuth requires CRL + signed RP projection and rejects trailing root in x5chain")
    func finding1And8ReaderAuthCrlProjectionAndTrailingRoot() throws {
        let now = Date()
        let pki = try TestReaderPKI(now: now)
        let engagement = try WalletOwnedMdocEngagement.start()
        let reader = try TestReaderSession(engagement: engagement)
        let signed = try reader.signedRequest(pki)
        let validPolicy = try pki.accessPolicy(now: now)

        // Control: valid CRL + valid signed RP projection + leaf-only x5chain succeeds.
        let parsed = try MdocDeviceRequestVerifier.parse(
            signed,
            sessionTranscript: reader.transcript,
            trustedReaderRoots: [pki.rootDER],
            readerAccessPolicy: validPolicy,
            now: now
        )
        #expect(parsed.readerAuthVerified)

        // Finding #1a: missing policy fails closed with readerTrustUnconfigured.
        #expect(throws: MdocRequestRefused.self) {
            _ = try MdocDeviceRequestVerifier.parse(
                signed,
                sessionTranscript: reader.transcript,
                trustedReaderRoots: [pki.rootDER],
                readerAccessPolicy: nil,
                now: now
            )
        }
        let missingInspect = try MdocDeviceRequestVerifier.inspect(
            signed,
            sessionTranscript: reader.transcript,
            trustedReaderRoots: [pki.rootDER],
            readerAccessPolicy: nil,
            now: now
        )
        #expect(missingInspect.readerAuthFailure == MdocRefusalReason.readerTrustUnconfigured)

        // Finding #1b: revoked access certificate in CRL MUST be refused.
        let revokedPolicy = try pki.accessPolicy(now: now, revoked: true)
        let revokedInspect = try MdocDeviceRequestVerifier.inspect(
            signed,
            sessionTranscript: reader.transcript,
            trustedReaderRoots: [pki.rootDER],
            readerAccessPolicy: revokedPolicy,
            now: now
        )
        #expect(!revokedInspect.readerAuthVerified)
        #expect(revokedInspect.readerAuthFailure == MdocRefusalReason.readerAuthInvalid)

        // Finding #1c: expired RP projection, wrong intended use, or narrow allowed attributes MUST be refused.
        let stalePolicy = try pki.accessPolicy(now: now, validFromOffset: -7200, validUntilOffset: -60)
        #expect(try !MdocDeviceRequestVerifier.inspect(
            signed, sessionTranscript: reader.transcript, trustedReaderRoots: [pki.rootDER],
            readerAccessPolicy: stalePolicy, now: now
        ).readerAuthVerified)

        let wrongUsePolicy = try pki.accessPolicy(now: now, expectedIntendedUse: "OTHER_USE")
        #expect(try !MdocDeviceRequestVerifier.inspect(
            signed, sessionTranscript: reader.transcript, trustedReaderRoots: [pki.rootDER],
            readerAccessPolicy: wrongUsePolicy, now: now
        ).readerAuthVerified)

        let narrowPolicy = try pki.accessPolicy(now: now, allowedAttributes: ["family_name"])
        #expect(try !MdocDeviceRequestVerifier.inspect(
            signed, sessionTranscript: reader.transcript, trustedReaderRoots: [pki.rootDER],
            readerAccessPolicy: narrowPolicy, now: now
        ).readerAuthVerified)

        // Finding #8: trailing root CA included in x5chain MUST be refused.
        let items = TestReaderSession.ageItems()
        let sigStruct = MdocReaderRequestBuilder.readerAuthSigStructure(sessionTranscript: reader.transcript, itemsRequestBytes: items)
        let sig = try pki.signRaw(sigStruct)
        let coseWithRoot = CborEncoding.array([
            CborEncoding.bytes(CborEncoding.map([(CborEncoding.integer(1), CborEncoding.integer(-7))])),
            CborEncoding.map([(CborEncoding.integer(33), CborEncoding.array([CborEncoding.bytes(pki.leafDER), CborEncoding.bytes(pki.rootDER)]))]),
            CborEncoding.null,
            CborEncoding.bytes(sig),
        ])
        let reqWithRoot = CborEncoding.map([
            (CborEncoding.text("version"), CborEncoding.text("1.0")),
            (CborEncoding.text("docRequests"), CborEncoding.array([
                CborEncoding.map([
                    (CborEncoding.text("itemsRequest"), items),
                    (CborEncoding.text("readerAuth"), coseWithRoot),
                ]),
            ])),
        ])
        let trailingRootInspect = try MdocDeviceRequestVerifier.inspect(
            reqWithRoot,
            sessionTranscript: reader.transcript,
            trustedReaderRoots: [pki.rootDER],
            readerAccessPolicy: validPolicy,
            now: now
        )
        #expect(!trailingRootInspect.readerAuthVerified)
        #expect(trailingRootInspect.readerAuthFailure == MdocRefusalReason.readerAuthInvalid)
    }

    @Test("Finding #7: MdocIssuerSignedVerifier enforces COSE crit and rejects duplicate x5chain")
    func finding7IssuerSignedCoseCritAndDuplicateX5Chain() throws {
        let now = Date()
        let issuer = try TestReaderPKI(purpose: .documentSigning, now: now)
        let deviceKey = try WalletECDSA.generate()
        let docType = MdocIssuerSignedVerifier.ageDocType

        func tag24(_ inner: Data) -> Data { Data([0xd8, 0x18]) + CborEncoding.bytes(inner) }

        func buildIssuerSigned(
            protectedEntries: [(Data, Data)],
            unprotectedEntries: [(Data, Data)]
        ) throws -> Data {
            let item = tag24(
                CborEncoding.map([
                    (CborEncoding.text("digestID"), CborEncoding.integer(0)),
                    (CborEncoding.text("random"), CborEncoding.bytes(Data(repeating: 7, count: 32))),
                    (CborEncoding.text("elementIdentifier"), CborEncoding.text("age_over_18")),
                    (CborEncoding.text("elementValue"), Data([0xf5])),
                ])
            )
            let digest = try WalletCrypto.sha256(item)
            let iso = ISO8601DateFormatter()
            iso.formatOptions = [.withInternetDateTime]
            func tdate(_ date: Date) -> Data { Data([0xc0]) + CborEncoding.text(iso.string(from: date)) }
            let coseKey = CborEncoding.map([
                (CborEncoding.integer(1), CborEncoding.integer(2)),
                (CborEncoding.integer(-1), CborEncoding.integer(1)),
                (CborEncoding.integer(-2), CborEncoding.bytes(deviceKey.publicKey.x)),
                (CborEncoding.integer(-3), CborEncoding.bytes(deviceKey.publicKey.y)),
            ])
            let mso = CborEncoding.map([
                (CborEncoding.text("version"), CborEncoding.text("1.0")),
                (CborEncoding.text("digestAlgorithm"), CborEncoding.text("SHA-256")),
                (CborEncoding.text("valueDigests"), CborEncoding.map([
                    (CborEncoding.text(docType), CborEncoding.map([(CborEncoding.integer(0), CborEncoding.bytes(digest))])),
                ])),
                (CborEncoding.text("deviceKeyInfo"), CborEncoding.map([(CborEncoding.text("deviceKey"), coseKey)])),
                (CborEncoding.text("docType"), CborEncoding.text(docType)),
                (CborEncoding.text("validityInfo"), CborEncoding.map([
                    (CborEncoding.text("signed"), tdate(now.addingTimeInterval(-60))),
                    (CborEncoding.text("validFrom"), tdate(now.addingTimeInterval(-60))),
                    (CborEncoding.text("validUntil"), tdate(now.addingTimeInterval(3600))),
                ])),
            ])
            let payload = tag24(mso)
            let protectedBytes = CborEncoding.map(protectedEntries)
            let sigStructure = CborEncoding.array([
                CborEncoding.text("Signature1"),
                CborEncoding.bytes(protectedBytes),
                CborEncoding.bytes(Data()),
                CborEncoding.bytes(payload),
            ])
            let sig = try WalletECDSA.signRaw(sigStructure, with: issuer.key)
            let issuerAuth = CborEncoding.array([
                CborEncoding.bytes(protectedBytes),
                CborEncoding.map(unprotectedEntries),
                CborEncoding.bytes(payload),
                CborEncoding.bytes(sig),
            ])
            return CborEncoding.map([
                (CborEncoding.text("nameSpaces"), CborEncoding.map([(CborEncoding.text(docType), CborEncoding.array([item]))])),
                (CborEncoding.text("issuerAuth"), issuerAuth),
            ])
        }

        // Control: x5chain in protected header verifies cleanly.
        let validProtected = try buildIssuerSigned(
            protectedEntries: [
                (CborEncoding.integer(1), CborEncoding.integer(-7)),
                (CborEncoding.integer(33), CborEncoding.bytes(issuer.leafDER)),
            ],
            unprotectedEntries: []
        )
        let verified = try MdocIssuerSignedVerifier.verify(
            validProtected,
            trustedIssuerRoots: [issuer.rootDER],
            expectedDeviceKey: deviceKey.publicKey,
            admittedDocTypes: [docType],
            now: now
        )
        #expect(verified.docType == docType)

        // Unknown crit parameter MUST fail.
        let unknownCrit = try buildIssuerSigned(
            protectedEntries: [
                (CborEncoding.integer(1), CborEncoding.integer(-7)),
                (CborEncoding.integer(2), CborEncoding.array([CborEncoding.integer(99)])),
                (CborEncoding.integer(99), CborEncoding.text("unsupported")),
                (CborEncoding.integer(33), CborEncoding.bytes(issuer.leafDER)),
            ],
            unprotectedEntries: []
        )
        #expect(throws: Error.self) {
            _ = try MdocIssuerSignedVerifier.verify(
                unknownCrit,
                trustedIssuerRoots: [issuer.rootDER],
                expectedDeviceKey: deviceKey.publicKey,
                admittedDocTypes: [docType],
                now: now
            )
        }

        // Duplicate label 33 across protected and unprotected buckets MUST fail per RFC 9052.
        let duplicateX5Chain = try buildIssuerSigned(
            protectedEntries: [
                (CborEncoding.integer(1), CborEncoding.integer(-7)),
                (CborEncoding.integer(33), CborEncoding.bytes(issuer.leafDER)),
            ],
            unprotectedEntries: [
                (CborEncoding.integer(33), CborEncoding.bytes(issuer.leafDER)),
            ]
        )
        #expect(throws: Error.self) {
            _ = try MdocIssuerSignedVerifier.verify(
                duplicateX5Chain,
                trustedIssuerRoots: [issuer.rootDER],
                expectedDeviceKey: deviceKey.publicKey,
                admittedDocTypes: [docType],
                now: now
            )
        }
    }

    @Test("Finding #14 & #16: Live PoA CRL monotonicity refresh and strict retirement receipt validation")
    func finding14And16PoaCrlRefreshAndRetirementReceipt() throws {
        let now = Date(timeIntervalSince1970: 1_780_000_000)
        let teardown = now.addingTimeInterval(7 * 86_400)
        let docPKI = try TestReaderPKI(purpose: .documentSigning, now: now)
        let statusKey = try WalletECDSA.generate()
        let trustOrigin = "https://trust.example.test"
        let statusOrigin = "https://status.example.test"
        let point = "\(trustOrigin)/mdoc/eu.europa.ec.av.1/crl/\(runID).crl"

        func poaCRLDER(from: Date, until: Date, number: UInt8) throws -> Data {
            let alg = DerEncoding.sequence(DerEncoding.oid(X509SyntheticIssuer.ecdsaSHA256OID))
            let idpInner = DerEncoding.sequence(
                DerEncoding.value(tag: 0xa0, DerEncoding.value(tag: 0xa0, DerEncoding.value(tag: 0x86, Data(point.utf8))))
            )
            let idpExt = DerEncoding.sequence(DerEncoding.oid("2.5.29.28") + DerEncoding.boolean(true) + DerEncoding.octetString(idpInner))
            let numExt = DerEncoding.sequence(DerEncoding.oid("2.5.29.20") + DerEncoding.octetString(DerEncoding.value(tag: 0x02, Data([number]))))
            let formatter = DateFormatter()
            formatter.locale = Locale(identifier: "en_US_POSIX")
            formatter.timeZone = TimeZone(secondsFromGMT: 0)
            formatter.dateFormat = "yyMMddHHmmss'Z'"
            let tbs = DerEncoding.sequence(
                DerEncoding.value(tag: 0x02, Data([1])) +
                alg +
                docPKI.issuerSubjectDER +
                DerEncoding.value(tag: 0x17, Data(formatter.string(from: from).utf8)) +
                DerEncoding.value(tag: 0x17, Data(formatter.string(from: until).utf8)) +
                DerEncoding.value(tag: 0xa0, DerEncoding.sequence(idpExt + numExt))
            )
            let sig = try WalletECDSA.signDER(tbs, with: docPKI.rootKey)
            return DerEncoding.sequence(tbs + alg + DerEncoding.bitString(sig, unusedBits: 0))
        }

        let expiredCRL = try poaCRLDER(from: now.addingTimeInterval(-7200), until: now.addingTimeInterval(-60), number: 1)
        let freshCRL = try poaCRLDER(from: now.addingTimeInterval(-60), until: now.addingTimeInterval(3600), number: 2)
        let rollbackCRL = try poaCRLDER(from: now.addingTimeInterval(-60), until: now.addingTimeInterval(3600), number: 1)

        let docKid = "poa-mdoc-document-signer." + WalletEncoding.base64URL(try WalletCrypto.sha256(docPKI.key.publicKey.spkiDER))
        let statusKid = "poa-status-signer." + WalletEncoding.base64URL(try WalletCrypto.sha256(statusKey.publicKey.spkiDER))
        let history = PIDSigningHistory(
            runID: runID,
            rows: [
                PIDSigningHistory.Row(
                    role: .poaMdoc,
                    keyVersionID: docKid,
                    certificateDigest: try WalletEncoding.sha256Hex(docPKI.leafDER),
                    spkiDigest: try WalletEncoding.sha256Hex(docPKI.key.publicKey.spkiDER),
                    state: "CURRENT",
                    signingNotBefore: now.addingTimeInterval(-3600),
                    signingNotAfter: now.addingTimeInterval(30 * 86_400)
                ),
                PIDSigningHistory.Row(
                    role: .poaStatus,
                    keyVersionID: statusKid,
                    certificateDigest: "",
                    spkiDigest: try WalletEncoding.sha256Hex(statusKey.publicKey.spkiDER),
                    state: "CURRENT",
                    signingNotBefore: now.addingTimeInterval(-3600),
                    signingNotAfter: now.addingTimeInterval(30 * 86_400)
                ),
            ]
        )

        final class MemoryCRLStore: LivePoaCRLStore, @unchecked Sendable {
            var stored: Data?
            func load() -> Data? { stored }
            func save(_ der: Data) { stored = der }
        }
        let crlStore = MemoryCRLStore()
        let trust = LivePoaIssuerTrust(
            roots: [docPKI.rootDER],
            history: history,
            crl: expiredCRL,
            trustOrigin: trustOrigin,
            statusSigner: statusKey.publicKey,
            plannedTeardown: teardown,
            crlStore: crlStore
        )

        #expect(trust.isCRLExpired(at: now))
        #expect(trust.crlEndpoint(run: runID)?.absoluteString == "\(trustOrigin)/mdoc/eu.europa.ec.av.1/crl/\(runID).crl")
        try trust.updateDocumentSignerCRL(freshCRL, run: runID, now: now)
        #expect(!trust.isCRLExpired(at: now))
        #expect(crlStore.stored == freshCRL)
        #expect(throws: Error.self) {
            try trust.updateDocumentSignerCRL(rollbackCRL, run: runID, now: now)
        }

        // Finding #16: strict retirement receipt verification (jti, successor_batch_association_id, exp == plannedTeardown).
        let familyKey = try WalletECDSA.generate().publicKey
        let refs: [[String: Any]] = (0..<30).map { ["uri": "\(statusOrigin)/poa/v1/\(runID)/list-1", "idx": $0] }
        let jkt = try familyKey.rfc7638Thumbprint
        let assocID = WalletEncoding.base64URL(Data(repeating: 9, count: 16))
        let jti = WalletEncoding.base64URL(Data(repeating: 7, count: 16))

        func signReceipt(_ claims: [String: Any]) throws -> String {
            let headerData = try JSONSerialization.data(withJSONObject: [
                "alg": "ES256",
                "kid": statusKid,
                "typ": "application/vnd.bg-open-wallet.proof-of-age-generation-retirement-authorization+jwt",
            ])
            let payloadData = try JSONSerialization.data(withJSONObject: claims)
            let input = WalletEncoding.base64URL(headerData) + "." + WalletEncoding.base64URL(payloadData)
            let sig = try WalletECDSA.signRaw(Data(input.utf8), with: statusKey)
            return input + "." + WalletEncoding.base64URL(sig)
        }

        let baseClaims: [String: Any] = [
            "iss": statusOrigin,
            "aud": "SVC-STATUS",
            "iat": Int64(now.timeIntervalSince1970),
            "exp": Int64(teardown.timeIntervalSince1970),
            "jti": jti,
            "domain": "BGOW_PROOF_OF_AGE_GENERATION_RETIREMENT_AUTHORIZATION_V1",
            "profile_id": "onboarding-synthetic-v1",
            "run_id": runID,
            "family_dpop_jkt": jkt,
            "successor_batch_association_id": assocID,
            "predecessor_generation_id": 0,
            "successor_generation_id": 1,
            "ordered_30_predecessor_status_references": refs,
            "target_status": "INVALID",
        ]
        try trust.requireRetirementReceipt(
            try signReceipt(baseClaims),
            run: runID,
            generation: 0,
            references: refs,
            familyKey: familyKey,
            statusOrigin: statusOrigin,
            now: now
        )
        var missingJti = baseClaims
        missingJti.removeValue(forKey: "jti")
        #expect(throws: Error.self) {
            try trust.requireRetirementReceipt(
                try signReceipt(missingJti), run: runID, generation: 0, references: refs,
                familyKey: familyKey, statusOrigin: statusOrigin, now: now
            )
        }
        var wrongExp = baseClaims
        wrongExp["exp"] = Int64(teardown.addingTimeInterval(-60).timeIntervalSince1970)
        #expect(throws: Error.self) {
            try trust.requireRetirementReceipt(
                try signReceipt(wrongExp), run: runID, generation: 0, references: refs,
                familyKey: familyKey, statusOrigin: statusOrigin, now: now
            )
        }
        var missingAssoc = baseClaims
        missingAssoc.removeValue(forKey: "successor_batch_association_id")
        #expect(throws: Error.self) {
            try trust.requireRetirementReceipt(
                try signReceipt(missingAssoc), run: runID, generation: 0, references: refs,
                familyKey: familyKey, statusOrigin: statusOrigin, now: now
            )
        }
    }

    @Test("Finding #17: Cover HTTP/2 response header order requires pragma: no-cache on /token")
    func finding17CoverResponseHeadersAndPragma() throws {
        let validOrder = [":status", "content-type", "content-encoding", "content-length", "cache-control", "pragma"]
        let validMap = [
            ":status": "200",
            "content-type": "application/json",
            "content-encoding": "bgow-pad-v1",
            "content-length": "32768",
            "cache-control": "no-store",
            "pragma": "no-cache",
        ]
        try WalletCoverHTTP2.verifyResponseHeaders(
            requestPath: "/oauth/token",
            status: 200,
            headerOrder: validOrder,
            headers: validMap,
            responseSize: 32_768
        )
        // Missing pragma on /token MUST fail.
        var noPragma = validMap
        noPragma.removeValue(forKey: "pragma")
        #expect(throws: Error.self) {
            try WalletCoverHTTP2.verifyResponseHeaders(
                requestPath: "/oauth/token",
                status: 200,
                headerOrder: Array(validOrder.dropLast()),
                headers: noPragma,
                responseSize: 32_768
            )
        }
        // Reordered headers MUST fail.
        #expect(throws: Error.self) {
            try WalletCoverHTTP2.verifyResponseHeaders(
                requestPath: "/oauth/token",
                status: 200,
                headerOrder: validOrder.reversed(),
                headers: validMap,
                responseSize: 32_768
            )
        }
    }

    @Test("Finding #15: Immediate successor presentation during draining while predecessor keys wait for retirement")
    func finding15ImmediateSuccessorPresentationDuringDraining() throws {
        let now = Date(timeIntervalSince1970: 1_780_000_000)
        final class Counter: @unchecked Sendable {
            var destroyed: [String] = []
        }
        let counter = Counter()
        let pool = PidBatchPool(onDestroyKeyAlias: { counter.destroyed.append($0) })
        let mso = CborEncoding.map([
            (CborEncoding.text("version"), CborEncoding.text("1.0")),
            (CborEncoding.text("docType"), CborEncoding.text(MdocIssuerSignedVerifier.ageDocType)),
        ])
        let issuerSignedSample = CborEncoding.map([
            (CborEncoding.text("nameSpaces"), CborEncoding.map([])),
            (CborEncoding.text("issuerAuth"), CborEncoding.array([
                CborEncoding.bytes(CborEncoding.map([(CborEncoding.integer(1), CborEncoding.integer(-7))])),
                CborEncoding.map([]),
                CborEncoding.bytes(Data([0xd8, 0x18]) + CborEncoding.bytes(mso)),
                CborEncoding.bytes(Data(repeating: 1, count: 64)),
            ])),
        ])
        func makeBatch(_ gen: Int) -> [SingleUsePidInstance] {
            (0..<30).map { i in
                SingleUsePidInstance(
                    instanceID: "g\(gen)-\(i)",
                    keyAlias: "key-g\(gen)-\(i)",
                    statusIndex: i,
                    encodedCredential: issuerSignedSample,
                    validUntil: now.addingTimeInterval(3600)
                )
            }
        }
        _ = try pool.addBatch(makeBatch(1), verifiedPair: nil, agePack: true, epochID: "epoch-1")
        _ = try pool.addBatch(makeBatch(2), verifiedPair: nil, agePack: true, epochID: "epoch-2", retirePoaBatch: true)
        #expect(counter.destroyed.isEmpty)
        #expect(pool.hasAvailable(at: now))
        let consumed = try pool.consumeNextForPresentation(now: now)
        #expect(consumed.instance.instanceID.hasPrefix("g2-"))
        try pool.finishPoaRetirement(epochID: "epoch-2")
        #expect(counter.destroyed.count == 30)
    }

    @Test("Finding #18: Bounded digest-only NON_ENROLLED receipt pruned at expiry")
    func finding18BoundedNonEnrolledReceipt() async throws {
        final class ClockBox: @unchecked Sendable {
            var now: Date
            init(_ now: Date) { self.now = now }
        }
        let clock = ClockBox(Date(timeIntervalSince1970: 1_780_000_000))
        let teardown = clock.now.addingTimeInterval(3600)
        let storage = MemoryDemoStorage()
        let keys = MemoryCredentialKeys()
        let authorizer = LiveWalletCredentialAuthorizer(
            keys: keys,
            runID: runID,
            domains: LiveServiceDomains.synthetic,
            oauthStorage: storage,
            holderHardwareAttester: NullAttester(),
            clock: { clock.now }
        )
        let binding = Data("terminal-binding-ios".utf8)
        let issuanceID = "raw-issuance-id-must-not-leak"
        try await authorizer.retirePoaFamily(
            issuanceID: issuanceID,
            nonEnrolled: true,
            terminalRequestBinding: binding,
            plannedTeardown: teardown
        )
        let receipts = try await authorizer.terminalNonEnrolledReceipts()
        #expect(receipts.count == 1)
        let r = try #require(receipts.first)
        #expect(r.outcome == "NON_ENROLLED")
        #expect(r.bindingSHA256 == (try WalletEncoding.sha256Hex(binding)))
        #expect(r.expiresAt == Int64(teardown.timeIntervalSince1970))
        // Advance clock past teardown -> pruned automatically.
        clock.now = teardown.addingTimeInterval(1)
        let afterExpiry = try await authorizer.terminalNonEnrolledReceipts()
        #expect(afterExpiry.isEmpty)
    }

    @Test("Finding #22: Expired deferred membership access token removed on check and pending holder keys destroyed on delete")
    func finding22DeferredMembershipExpiryCleanupAndPendingKeyDestruction() async throws {
        final class ClockBox: @unchecked Sendable {
            var now: Date
            init(_ now: Date) { self.now = now }
        }
        let clock = ClockBox(Date(timeIntervalSince1970: 1_780_000_000))
        let storage = MemoryDemoStorage()
        let keys = MemoryCredentialKeys()
        let signingKey = try WalletECDSA.generate().publicKey
        let authorizer = LiveFullMembershipAuthorizer(
            keys: keys,
            runID: runID,
            domains: LiveServiceDomains.synthetic,
            storage: storage,
            signingKey: signingKey,
            holderHardwareAttester: NullAttester(),
            openBrowser: { _ in false },
            clock: { clock.now }
        )

        // Seed a pending deferred membership key alias + deferred token in persisted storage.
        let pendingAlias = "credential.membership.pending-r22"
        let pendingPub = try keys.generate(alias: pendingAlias)
        let thumbprint = try pendingPub.rfc7638Thumbprint
        let accessToken = "deferred-token-r22"
        let authRef = WalletEncoding.base64URL(try WalletCrypto.sha256(Data(accessToken.utf8)))
        let txID = "tx-deferred-r22"

        let seedJSON: [String: Any] = [
            "deferredTokens": [
                txID: [
                    "accessToken": accessToken,
                    "keyAlias": LiveWalletCredentialAuthorizer.dpopAlias,
                    "expiresAt": clock.now.addingTimeInterval(60).timeIntervalSinceReferenceDate,
                ],
            ],
            "pendingAliases": [txID: [thumbprint]],
            "aliases": [thumbprint: pendingAlias],
            "installed": [String: [String]](),
        ]
        let encodedSeed = try JSONSerialization.data(withJSONObject: seedJSON)
        try storage.save(encodedSeed, partition: DemoWalletPartition.liveMembershipCredentials)

        // Advance past token expiry -> authorizeDeferred MUST reject AND remove the expired token from storage!
        clock.now = clock.now.addingTimeInterval(120)
        let dest = URL(string: "https://membership.issuer.bg-open-wallet.test/deferred")!
        await #expect(throws: Error.self) {
            _ = try await authorizer.authorizeDeferred(reference: txID, authorizationReference: authRef, destination: dest)
        }
        let loadedBytes = try storage.load(DemoWalletPartition.liveMembershipCredentials)
        let afterExpiredBytes = try #require(loadedBytes)
        let loadedJSON = try JSONSerialization.jsonObject(with: afterExpiredBytes)
        let afterExpiredObj = try #require(loadedJSON as? [String: Any])
        let remainingTokens = (afterExpiredObj["deferredTokens"] as? [String: Any]) ?? [:]
        #expect(remainingTokens.isEmpty)

        // Explicit removal of pending deferred transaction BEFORE installation MUST destroy the pending holder key!
        #expect(keys.publicKey(alias: pendingAlias) != nil)
        try await authorizer.remove(transactionID: txID)
        #expect(keys.publicKey(alias: pendingAlias) == nil)
    }

    private final class MemoryDemoStorage: DemoWalletStorage, @unchecked Sendable {
        private let lock = NSLock()
        private var store: [DemoWalletPartition: Data] = [:]
        func load(_ partition: DemoWalletPartition) throws -> Data? { lock.withLock { store[partition] } }
        func save(_ bytes: Data, partition: DemoWalletPartition) throws { lock.withLock { store[partition] = bytes } }
        func quarantineHistory() throws -> WalletQuarantine? { nil }
    }

    private struct NullAttester: LiveHolderHardwareAttester {
        var isSupported: Bool { false }
        func attest(
            holders: [LiveHolderKey],
            runID: String,
            nonce: String,
            context: LiveHolderAttestationContext
        ) async throws -> [LiveAppleHolderAttestation] {
            throw LiveWalletError.authorizationRequired
        }
    }
}
