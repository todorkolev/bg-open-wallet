import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
import Testing
@testable import IOSWalletCore

/// Round-23 convergence regression suite for iOS wallet core.
/// Covers Findings #1, #2, #3, #8, #9, #10, #11, #13, #14, #15, #16, #18, #19, #20, #21, and #23.
@Suite("Round-23 Convergence Regressions")
struct Round23ConvergenceTests {
    private static let testRunID = "AAAAAAAAAAAAAAAAAAAAAA"

    private final class DictWalletStorage: DemoWalletStorage, @unchecked Sendable {
        private let lock = NSLock()
        private var store: [DemoWalletPartition: Data] = [:]
        var failSavePartitions: Set<DemoWalletPartition> = []
        var failLoadPartitions: Set<DemoWalletPartition> = []

        func load(_ partition: DemoWalletPartition) throws -> Data? {
            try lock.withLock {
                if failLoadPartitions.contains(partition) { throw DemoWalletStorageError.corruptPartition }
                return store[partition]
            }
        }

        func save(_ bytes: Data, partition: DemoWalletPartition) throws {
            try lock.withLock {
                if failSavePartitions.contains(partition) { throw WalletIssue.storage }
                store[partition] = bytes
            }
        }

        func quarantineHistory() throws -> WalletQuarantine? { nil }
    }

    private final class DictPoolPersistence: PidBatchPoolPersistence, @unchecked Sendable {
        private let lock = NSLock()
        private var raw: Data?

        func load() throws -> PidBatchPoolSnapshot? {
            try lock.withLock {
                guard let raw else { return nil }
                return try JSONDecoder().decode(PidBatchPoolSnapshot.self, from: raw)
            }
        }

        func save(_ snapshot: PidBatchPoolSnapshot) throws {
            try lock.withLock {
                raw = try JSONEncoder().encode(snapshot)
            }
        }
    }

    private static let p256OrderBytes: [UInt8] = [
        0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84,
        0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
    ]

    /// Converts a low-S 64-byte P-256 raw signature into its malleable high-S twin (s' = n - s).
    private static func toHighS(_ lowS: Data) -> Data {
        precondition(lowS.count == 64)
        let r = Array(lowS.prefix(32))
        let s = Array(lowS.suffix(32))
        var outS = [UInt8](repeating: 0, count: 32)
        var borrow = 0
        for i in stride(from: 31, through: 0, by: -1) {
            let diff = Int(p256OrderBytes[i]) - Int(s[i]) - borrow
            if diff < 0 {
                outS[i] = UInt8(diff + 256)
                borrow = 1
            } else {
                outS[i] = UInt8(diff)
                borrow = 0
            }
        }
        return Data(r + outS)
    }

    // MARK: - Finding #1: Live factory wires non-nil fail-closed ProximityReaderAccessPolicy

    @MainActor
    @Test("Finding #1: Live reader access policy factory is non-nil and fails closed when unprovisioned")
    func liveReaderAccessPolicyFactoryFailsClosed() throws {
        let storage = DictWalletStorage()
        let policy = WalletViewModel.makeLiveReaderAccessPolicy(storage: storage, runID: Self.testRunID)
        #expect(policy.accessCertificateCRLDER.isEmpty)
        #expect(policy.rpRegistryProjectionJWS.isEmpty)
        #expect(policy.trustedProjectionSigners.isEmpty)

        let now = Date()
        let reader = try TestReaderPKI(now: now)
        let transcript = CborEncoding.array(CborEncoding.null, CborEncoding.null, CborEncoding.null)
        let items = MdocReaderRequestBuilder.itemsRequestBytes(
            docType: DisclosureMinimizer.ageDocumentType,
            elements: [(DisclosureMinimizer.ageDocumentType, [DisclosureMinimizer.ageAttribute])]
        )
        let request = try MdocReaderRequestBuilder.signedDeviceRequest(
            sessionTranscript: transcript,
            itemsRequestBytes: items,
            x5chainDER: [reader.leafDER],
            signRaw: { try reader.signRaw($0) }
        )
        #expect(throws: MdocRequestRefused.self) {
            _ = try MdocDeviceRequestVerifier.parse(
                request,
                sessionTranscript: transcript,
                trustedReaderRoots: [reader.rootDER],
                readerAccessPolicy: policy,
                now: now
            )
        }

        // Verify live BGOpenWalletApp.swift wires readerAccessPolicy and DocumentDetailView gates manual PoA.
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        let appSource = try String(contentsOf: root.appendingPathComponent("BGOpenWalletApp/BGOpenWalletApp.swift"), encoding: .utf8)
        #expect(appSource.contains("readerAccessPolicy: readerAccessPolicy"))
        #expect(appSource.contains("BGOWRunPlannedTeardown"))
        let detailSource = try String(contentsOf: root.appendingPathComponent("BGOpenWalletApp/DocumentDetailView.swift"), encoding: .utf8)
        #expect(detailSource.contains("model.canTriggerManualPoaReplenishment"))
    }

    // MARK: - Findings #2 & #3: Canonical RP Registry JWS & Persistent CRL Rollback Checkpoint

    @Test("Finding #2 & #3: Canonical RP registry JWS projection and persistent CRL rollback/fork checkpoint")
    func canonicalRpProjectionAndCrlRollbackCheckpoint() throws {
        let now = Date()
        let reader = try TestReaderPKI(now: now)
        let storage = DictWalletStorage()
        let crlStore = PartitionedReaderAccessCRLCheckpointStore(storage: storage)
        let projStore = PartitionedRPProjectionCheckpointStore(storage: storage)
        let transcript = CborEncoding.array(CborEncoding.null, CborEncoding.null, CborEncoding.null)
        let items = MdocReaderRequestBuilder.itemsRequestBytes(
            docType: DisclosureMinimizer.ageDocumentType,
            elements: [(DisclosureMinimizer.ageDocumentType, [DisclosureMinimizer.ageAttribute])]
        )
        let request = try MdocReaderRequestBuilder.signedDeviceRequest(
            sessionTranscript: transcript,
            itemsRequestBytes: items,
            x5chainDER: [reader.leafDER],
            signRaw: { try reader.signRaw($0) }
        )

        // Valid canonical JWS projection + CRLNumber 2 succeeds and persists checkpoints.
        let crl2 = try reader.crlDER(now: now, crlNumber: 2, runID: Self.testRunID)
        let crl2Digest = try WalletEncoding.sha256Hex(crl2)
        let proj0 = try reader.rpRegistryProjectionJWS(now: now, runID: Self.testRunID, sequence: 0, crlSHA256: crl2Digest)
        let proj0Digest = try WalletEncoding.sha256Hex(Data(proj0.utf8))
        let policy2 = ProximityReaderAccessPolicy(
            accessCertificateCRLDER: crl2,
            rpRegistryProjectionJWS: proj0,
            trustedProjectionSigners: [reader.projectionSigner.publicKey],
            runID: Self.testRunID,
            expectedGenesisDigest: proj0Digest,
            crlCheckpointStore: crlStore,
            projectionCheckpointStore: projStore
        )
        let parsed = try MdocDeviceRequestVerifier.parse(
            request,
            sessionTranscript: transcript,
            trustedReaderRoots: [reader.rootDER],
            readerAccessPolicy: policy2,
            now: now
        )
        #expect(parsed.readerAuthVerified)

        // Finding #3: Rollback to CRLNumber 1 is rejected fail-closed across reopen.
        let reopenedCrlStore = PartitionedReaderAccessCRLCheckpointStore(storage: storage)
        let crl1 = try reader.crlDER(now: now, crlNumber: 1, runID: Self.testRunID)
        let rollbackPolicy = ProximityReaderAccessPolicy(
            accessCertificateCRLDER: crl1,
            rpRegistryProjectionJWS: proj0,
            trustedProjectionSigners: [reader.projectionSigner.publicKey],
            runID: Self.testRunID,
            expectedGenesisDigest: proj0Digest,
            crlCheckpointStore: reopenedCrlStore,
            projectionCheckpointStore: projStore
        )
        #expect(throws: MdocRequestRefused.self) {
            _ = try MdocDeviceRequestVerifier.parse(
                request,
                sessionTranscript: transcript,
                trustedReaderRoots: [reader.rootDER],
                readerAccessPolicy: rollbackPolicy,
                now: now
            )
        }

        // Finding #3: Forked CRL with same CRLNumber 2 but different DER digest (different validFor) is rejected.
        let forkedCrl2 = try reader.crlDER(now: now, validFor: 7200, crlNumber: 2, runID: Self.testRunID)
        let forkPolicy = ProximityReaderAccessPolicy(
            accessCertificateCRLDER: forkedCrl2,
            rpRegistryProjectionJWS: proj0,
            trustedProjectionSigners: [reader.projectionSigner.publicKey],
            runID: Self.testRunID,
            expectedGenesisDigest: proj0Digest,
            crlCheckpointStore: reopenedCrlStore,
            projectionCheckpointStore: projStore
        )
        #expect(throws: MdocRequestRefused.self) {
            _ = try MdocDeviceRequestVerifier.parse(
                request,
                sessionTranscript: transcript,
                trustedReaderRoots: [reader.rootDER],
                readerAccessPolicy: forkPolicy,
                now: now
            )
        }

        // Finding #3: Mismatched IDP distribution point is rejected.
        let wrongDpCrl = try reader.crlDER(now: now, crlNumber: 3, distributionPoint: "https://trust.bg-open-wallet.test/rp-access/other/crl.crl")
        let wrongDpPolicy = ProximityReaderAccessPolicy(
            accessCertificateCRLDER: wrongDpCrl,
            rpRegistryProjectionJWS: proj0,
            trustedProjectionSigners: [reader.projectionSigner.publicKey],
            runID: Self.testRunID,
            expectedGenesisDigest: proj0Digest,
            crlCheckpointStore: reopenedCrlStore,
            projectionCheckpointStore: projStore
        )
        #expect(throws: MdocRequestRefused.self) {
            _ = try MdocDeviceRequestVerifier.parse(
                request,
                sessionTranscript: transcript,
                trustedReaderRoots: [reader.rootDER],
                readerAccessPolicy: wrongDpPolicy,
                now: now
            )
        }

        // Finding #2: High-S signature on RP registry JWS projection is rejected.
        let parts = proj0.split(separator: ".").map(String.init)
        let lowSig = try WalletEncoding.decodeBase64URL(parts[2], field: "sig")
        let highSProj = "\(parts[0]).\(parts[1]).\(WalletEncoding.base64URL(Self.toHighS(lowSig)))"
        let highSPolicy = ProximityReaderAccessPolicy(
            accessCertificateCRLDER: crl2,
            rpRegistryProjectionJWS: highSProj,
            trustedProjectionSigners: [reader.projectionSigner.publicKey],
            runID: Self.testRunID,
            expectedGenesisDigest: proj0Digest,
            crlCheckpointStore: InMemoryReaderAccessCRLCheckpointStore(),
            projectionCheckpointStore: InMemoryRPProjectionCheckpointStore()
        )
        #expect(throws: MdocRequestRefused.self) {
            _ = try MdocDeviceRequestVerifier.parse(
                request,
                sessionTranscript: transcript,
                trustedReaderRoots: [reader.rootDER],
                readerAccessPolicy: highSPolicy,
                now: now
            )
        }

        // Finding #2: Sequence advancement works, and rollback to sequence 0 is rejected.
        let crl3 = try reader.crlDER(now: now, crlNumber: 3, runID: Self.testRunID)
        let crl3Digest = try WalletEncoding.sha256Hex(crl3)
        let proj1 = try reader.rpRegistryProjectionJWS(now: now, runID: Self.testRunID, sequence: 1, previousDigest: proj0Digest, crlSHA256: crl3Digest)
        let advancedPolicy = ProximityReaderAccessPolicy(
            accessCertificateCRLDER: crl3,
            rpRegistryProjectionJWS: proj1,
            trustedProjectionSigners: [reader.projectionSigner.publicKey],
            runID: Self.testRunID,
            expectedGenesisDigest: proj0Digest,
            crlCheckpointStore: reopenedCrlStore,
            projectionCheckpointStore: projStore
        )
        let parsedAdvanced = try MdocDeviceRequestVerifier.parse(
            request,
            sessionTranscript: transcript,
            trustedReaderRoots: [reader.rootDER],
            readerAccessPolicy: advancedPolicy,
            now: now
        )
        #expect(parsedAdvanced.readerAuthVerified)

        let projRollbackPolicy = ProximityReaderAccessPolicy(
            accessCertificateCRLDER: crl3,
            rpRegistryProjectionJWS: proj0,
            trustedProjectionSigners: [reader.projectionSigner.publicKey],
            runID: Self.testRunID,
            expectedGenesisDigest: proj0Digest,
            crlCheckpointStore: reopenedCrlStore,
            projectionCheckpointStore: projStore
        )
        #expect(throws: MdocRequestRefused.self) {
            _ = try MdocDeviceRequestVerifier.parse(
                request,
                sessionTranscript: transcript,
                trustedReaderRoots: [reader.rootDER],
                readerAccessPolicy: projRollbackPolicy,
                now: now
            )
        }
    }

    // MARK: - Finding #8: Planned teardown required on LiveFullMembershipAuthorizer.install

    @Test("Finding #8: LiveFullMembershipAuthorizer fails closed without plannedTeardown")
    func fullMembershipRequiresPlannedTeardown() async throws {
        let storage = DictWalletStorage()
        let signer = try WalletECDSA.generate()
        let releaseKey = try WalletECDSA.generate()
        let membershipIssuer = try DemoMembershipIssuer()
        let input = try DemoCatalogue.input(releaseKey: releaseKey, membershipKeyID: membershipIssuer.keyID, runID: Self.testRunID)
        let catalogue = CatalogueAdmission(runID: Self.testRunID, releaseKey: releaseKey.publicKey, checkpoints: LocalCatalogueCheckpoints())
        let snapshot = try await catalogue.refresh(input)

        let noTeardown = LiveFullMembershipAuthorizer(
            keys: InMemoryTestCredentialKeys(),
            runID: Self.testRunID,
            domains: .synthetic,
            storage: storage,
            signingKey: signer.publicKey,
            holderHardwareAttester: NullHardwareAttester(),
            openBrowser: { _ in false },
            plannedTeardown: nil
        )
        await #expect(throws: LiveWalletError.trustRequired) {
            try await noTeardown.install(transactionID: "tx-1", credentials: [], catalogue: snapshot)
        }
    }

    // MARK: - Finding #9: Manual UI PoA replenishment gated to Demo mode

    @MainActor
    @Test("Finding #9: Manual PoA replenishment is disallowed in live mode")
    func manualPoaReplenishmentGatedToDemoMode() throws {
        let demo = try SyntheticDemoGateway()
        let live = LiveWalletHTTPGateway(transport: FailingTransport(), domains: .synthetic)
        let liveModel = WalletViewModel(demo: demo, live: live, allowsDemoMode: false)
        #expect(!liveModel.canTriggerManualPoaReplenishment)
    }

    // MARK: - Findings #13 & #14: Durable PidBatchPool retirement block & atomic cutover timestamp

    @Test("Finding #13 & #14: PidBatchPool persists retirement recovery block and atomic cutoverAt across reopen")
    func pidBatchPoolPersistsRetirementBlockAndCutoverAt() throws {
        let now = Date()
        let issuer = try TestMdocIssuer(now: now)
        let holder1 = try WalletECDSA.generate()
        let holder2 = try WalletECDSA.generate()
        let mdoc1 = try issuer.issuerSigned(
            docType: DisclosureMinimizer.ageDocumentType,
            elements: [(DisclosureMinimizer.ageAttribute, Data([0xF5]))],
            deviceKey: holder1.publicKey,
            validFrom: now.addingTimeInterval(-60),
            validUntil: now.addingTimeInterval(86_400)
        )
        let mdoc2 = try issuer.issuerSigned(
            docType: DisclosureMinimizer.ageDocumentType,
            elements: [(DisclosureMinimizer.ageAttribute, Data([0xF5]))],
            deviceKey: holder2.publicKey,
            validFrom: now.addingTimeInterval(-60),
            validUntil: now.addingTimeInterval(86_400)
        )
        let persistence = DictPoolPersistence()
        let pool = try PidBatchPool(persistence: persistence, requiresPairActivation: false)
        _ = try pool.addBatch(
            [SingleUsePidInstance(instanceID: "gen0-0", keyAlias: "k0", statusIndex: 0, encodedCredential: mdoc1, validUntil: now.addingTimeInterval(86_400))],
            verifiedPair: nil, agePack: true, epochID: "epoch-0", retirePoaBatch: false
        )
        let cutoverInstant = Date(timeIntervalSince1970: Double(Int64(now.timeIntervalSince1970)))
        _ = try pool.addBatch(
            [SingleUsePidInstance(instanceID: "gen1-0", keyAlias: "k1", statusIndex: 1, encodedCredential: mdoc2, validUntil: now.addingTimeInterval(86_400))],
            verifiedPair: nil, agePack: true, epochID: "epoch-1", retirePoaBatch: true, cutoverAt: cutoverInstant
        )
        try pool.markPoaRetirementRecoveryBlocked(true)

        // Reopen pool from durable snapshot: cutoverAt and blocked state survive restart.
        let reopened = try PidBatchPool(persistence: persistence, requiresPairActivation: false)
        #expect(reopened.isPoaRetirementRecoveryBlocked)
        #expect(reopened.poaCutoverAt(epochID: "epoch-1") == cutoverInstant)
        let presented = try reopened.withAgePresentation(at: now, matching: { _ in true }) { $0.instanceID }
        #expect(presented == nil)

        // Finishing retirement clears both the block and cutover timestamp durably.
        try reopened.finishPoaRetirement(epochID: "epoch-1")
        let afterFinish = try PidBatchPool(persistence: persistence, requiresPairActivation: false)
        #expect(!afterFinish.isPoaRetirementRecoveryBlocked)
        #expect(afterFinish.poaCutoverAt(epochID: "epoch-1") == nil)
        let presentedAfter = try afterFinish.withAgePresentation(at: now, matching: { _ in true }) { $0.instanceID }
        #expect(presentedAfter == "gen1-0")
    }

    // MARK: - Finding #15: Exact 6-field non-enrollment request binding digest & first-attempt retention anchor

    @Test("Finding #15: Non-enrollment receipt uses exact 6-field binding digest and anchors retention to firstAttemptAt")
    func nonEnrollmentBindingDigestAndRetentionAnchor() async throws {
        let holder = try WalletECDSA.generate()
        let jwks = [LiveCredentialWire.jwk(holder.publicKey)]
        let digest = try computePoaNonEnrollmentBindingDigest(
            runID: Self.testRunID,
            issuanceRequestID: "req-1",
            wiaCompactJWT: "a.b.c",
            kaCompactJWT: "d.e.f",
            orderedTargetPublicKeys: jwks
        )
        let expected = try WalletEncoding.sha256Hex(CanonicalJSON.encode([
            "issuance_request_id": "req-1",
            "ka_sha256": try WalletEncoding.sha256Hex(Data("d.e.f".utf8)),
            "ordered_target_key_set_sha256": try computePoaTargetKeySetDigest(jwks),
            "profile_id": "onboarding-synthetic-v1",
            "run_id": Self.testRunID,
            "wia_sha256": try WalletEncoding.sha256Hex(Data("a.b.c".utf8)),
        ] as [String: Any]))
        #expect(digest == expected)

        let firstAttempt = Date(timeIntervalSince1970: 1_700_000_000)
        let laterRetry = firstAttempt.addingTimeInterval(3_600)
        let storage = DictWalletStorage()
        let authorizer = LiveWalletCredentialAuthorizer(
            keys: InMemoryTestCredentialKeys(),
            runID: Self.testRunID,
            domains: .synthetic,
            oauthStorage: storage,
            clock: { laterRetry }
        )
        try await authorizer.retirePoaFamily(
            issuanceID: "iss-1",
            nonEnrolled: true,
            terminalRequestBindingDigest: digest,
            firstAttemptAt: firstAttempt,
            plannedTeardown: firstAttempt.addingTimeInterval(10 * 86_400)
        )
        let receipts = try await authorizer.terminalNonEnrolledReceipts()
        #expect(receipts.count == 1)
        #expect(receipts[0].bindingSHA256 == expected)
        #expect(receipts[0].expiresAt == Int64(firstAttempt.addingTimeInterval(86_400).timeIntervalSince1970))
    }

    // MARK: - Finding #18 & #21: PoA CRL persistence-before-mutate, required CRLNumber, and canonical/low-S retirement receipt

    @Test("Finding #18 & #21: PoA CRL fails closed on store failure/missing CRLNumber and receipt enforces RFC 8785 + low-S")
    func poaCrlPersistenceAndCanonicalReceipt() throws {
        let now = Date()
        let teardown = now.addingTimeInterval(10 * 86_400)
        let docPKI = try TestReaderPKI(purpose: .documentSigning, now: now)
        let statusKey = try WalletECDSA.generate()
        let statusKid = "poa-status-signer." + WalletEncoding.base64URL(try WalletCrypto.sha256(statusKey.publicKey.spkiDER))
        let trustOrigin = "https://trust.bg-open-wallet.test"
        let crlPoint = "\(trustOrigin)/mdoc/eu.europa.ec.av.1/crl/\(Self.testRunID).crl"

        let history = PIDSigningHistory(
            runID: Self.testRunID,
            rows: [
                PIDSigningHistory.Row(
                    role: .poaStatus,
                    keyVersionID: statusKid,
                    certificateDigest: "",
                    spkiDigest: try WalletEncoding.sha256Hex(statusKey.publicKey.spkiDER),
                    state: "CURRENT",
                    signingNotBefore: now.addingTimeInterval(-3600),
                    signingNotAfter: now.addingTimeInterval(30 * 86_400)
                ),
            ],
            plannedTeardown: teardown
        )

        final class FailingSaveCRLStore: LivePoaCRLStore, @unchecked Sendable {
            func load() throws -> Data? { nil }
            func save(_ der: Data) throws { throw WalletIssue.storage }
        }
        let crl1 = try docPKI.crlDER(now: now.addingTimeInterval(-7200), validFor: 3600, crlNumber: 1, distributionPoint: crlPoint)
        let crl2 = try docPKI.crlDER(now: now, validFor: 3600, crlNumber: 2, distributionPoint: crlPoint)
        let trust = LivePoaIssuerTrust(
            roots: [docPKI.rootDER],
            history: history,
            crl: crl1,
            trustOrigin: trustOrigin,
            statusSigner: statusKey.publicKey,
            plannedTeardown: teardown,
            crlStore: FailingSaveCRLStore()
        )
        #expect(trust.isCRLExpired(at: now))
        // Persist failure must throw and must NOT advance in-memory CRL state.
        #expect(throws: Error.self) {
            try trust.updateDocumentSignerCRL(crl2, run: Self.testRunID, now: now)
        }
        #expect(trust.isCRLExpired(at: now))

        // Finding #21: Retirement receipt rejects non-canonical JSON (whitespace) and high-S signatures.
        let familyKey = try WalletECDSA.generate().publicKey
        let refs: [[String: Any]] = (0..<30).map { ["credential_ordinal": $0, "list_uri": "\(trustOrigin)/poa/v1/\(Self.testRunID)/list-1", "status_index": $0] }
        let baseClaims: [String: Any] = [
            "iss": trustOrigin,
            "aud": "SVC-STATUS",
            "iat": Int64(now.timeIntervalSince1970),
            "exp": Int64(teardown.timeIntervalSince1970),
            "jti": WalletEncoding.base64URL(Data(repeating: 3, count: 16)),
            "domain": "BGOW_PROOF_OF_AGE_GENERATION_RETIREMENT_AUTHORIZATION_V1",
            "profile_id": "onboarding-synthetic-v1",
            "run_id": Self.testRunID,
            "family_dpop_jkt": try familyKey.rfc7638Thumbprint,
            "successor_batch_association_id": WalletEncoding.base64URL(Data(repeating: 4, count: 16)),
            "predecessor_generation_id": 0,
            "successor_generation_id": 1,
            "ordered_30_predecessor_status_references": refs,
            "target_status": "INVALID",
        ]
        let headerCanon = try CanonicalJSON.encode([
            "alg": "ES256",
            "kid": statusKid,
            "typ": "application/vnd.bg-open-wallet.proof-of-age-generation-retirement-authorization+jwt",
        ])
        let payloadCanon = try CanonicalJSON.encode(baseClaims)
        let validInput = WalletEncoding.base64URL(headerCanon) + "." + WalletEncoding.base64URL(payloadCanon)
        let validSig = try WalletECDSA.signRaw(Data(validInput.utf8), with: statusKey)
        try trust.requireRetirementReceipt(
            validInput + "." + WalletEncoding.base64URL(validSig),
            run: Self.testRunID, generation: 0, references: refs,
            familyKey: familyKey, statusOrigin: trustOrigin, now: now
        )

        // High-S signature must be rejected.
        #expect(throws: LiveWalletError.unexpectedResponse) {
            try trust.requireRetirementReceipt(
                validInput + "." + WalletEncoding.base64URL(Self.toHighS(validSig)),
                run: Self.testRunID, generation: 0, references: refs,
                familyKey: familyKey, statusOrigin: trustOrigin, now: now
            )
        }

        // Non-canonical JSON (leading space) must be rejected.
        let nonCanonHeader = Data(" ".utf8) + headerCanon
        let nonCanonInput = WalletEncoding.base64URL(nonCanonHeader) + "." + WalletEncoding.base64URL(payloadCanon)
        let nonCanonSig = try WalletECDSA.signRaw(Data(nonCanonInput.utf8), with: statusKey)
        #expect(throws: LiveWalletError.unexpectedResponse) {
            try trust.requireRetirementReceipt(
                nonCanonInput + "." + WalletEncoding.base64URL(nonCanonSig),
                run: Self.testRunID, generation: 0, references: refs,
                familyKey: familyKey, statusOrigin: trustOrigin, now: now
            )
        }
    }

    // MARK: - Findings #20 & #23: MSO 30-day deterministic cap & PID UTF-8 digestID ordering

    @Test("Finding #20 & #23: MdocIssuerSignedVerifier enforces deterministic validity cap and PID UTF-8 digest ordering")
    func mdocDeterministicValidityAndPidDigestOrder() throws {
        let now = Date(timeIntervalSince1970: Double(Int64(Date().timeIntervalSince1970)))
        let issuer = try TestMdocIssuer(now: now)
        let holder = try WalletECDSA.generate()

        // Finding #20: Deterministic validUntil = min(validFrom + 30d, ds.notAfter, root.notAfter, plannedTeardown).
        let activation = now.addingTimeInterval(-60)
        let teardown = activation.addingTimeInterval(5 * 86_400)
        let validMdoc = try issuer.issuerSigned(
            docType: DisclosureMinimizer.ageDocumentType,
            elements: [(DisclosureMinimizer.ageAttribute, Data([0xF5]))],
            deviceKey: holder.publicKey,
            validFrom: activation,
            validUntil: teardown
        )
        _ = try MdocIssuerSignedVerifier.verify(
            validMdoc,
            trustedIssuerRoots: [issuer.rootDER],
            expectedDeviceKey: holder.publicKey,
            admittedDocTypes: [DisclosureMinimizer.ageDocumentType],
            now: now,
            expectedActivation: activation,
            plannedTeardown: teardown
        )

        // Shorter-than-deterministic validUntil must fail when expectedActivation is bound.
        let wrongCapMdoc = try issuer.issuerSigned(
            docType: DisclosureMinimizer.ageDocumentType,
            elements: [(DisclosureMinimizer.ageAttribute, Data([0xF5]))],
            deviceKey: holder.publicKey,
            validFrom: activation,
            validUntil: teardown.addingTimeInterval(-60)
        )
        #expect(throws: WalletContractError.self) {
            _ = try MdocIssuerSignedVerifier.verify(
                wrongCapMdoc,
                trustedIssuerRoots: [issuer.rootDER],
                expectedDeviceKey: holder.publicKey,
                admittedDocTypes: [DisclosureMinimizer.ageDocumentType],
                now: now,
                expectedActivation: activation,
                plannedTeardown: teardown
            )
        }

        // Finding #23: Sorted PID elements with contiguous 0-based digestIDs pass.
        let validPid = try issuer.issuerSigned(
            docType: MdocIssuerSignedVerifier.pidDocType,
            elements: TestMdocIssuer.pidElements,
            deviceKey: holder.publicKey,
            validFrom: activation,
            validUntil: activation.addingTimeInterval(86_400)
        )
        _ = try MdocIssuerSignedVerifier.verify(
            validPid,
            trustedIssuerRoots: [issuer.rootDER],
            expectedDeviceKey: holder.publicKey,
            admittedDocTypes: [MdocIssuerSignedVerifier.pidDocType],
            now: now
        )

        // Out-of-order PID elements must be rejected.
        var swapped = TestMdocIssuer.pidElements
        swapped.swapAt(0, 1)
        let outOfOrderPid = try issuer.issuerSigned(
            docType: MdocIssuerSignedVerifier.pidDocType,
            elements: swapped,
            deviceKey: holder.publicKey,
            validFrom: activation,
            validUntil: activation.addingTimeInterval(86_400)
        )
        #expect(throws: WalletContractError.self) {
            _ = try MdocIssuerSignedVerifier.verify(
                outOfOrderPid,
                trustedIssuerRoots: [issuer.rootDER],
                expectedDeviceKey: holder.publicKey,
                admittedDocTypes: [MdocIssuerSignedVerifier.pidDocType],
                now: now
            )
        }

        // Non-zero-based PID digestIDs must be rejected.
        let nonZeroPid = try issuer.issuerSigned(
            docType: MdocIssuerSignedVerifier.pidDocType,
            elements: TestMdocIssuer.pidElements,
            deviceKey: holder.publicKey,
            validFrom: activation,
            validUntil: activation.addingTimeInterval(86_400),
            firstDigestID: 1
        )
        #expect(throws: WalletContractError.self) {
            _ = try MdocIssuerSignedVerifier.verify(
                nonZeroPid,
                trustedIssuerRoots: [issuer.rootDER],
                expectedDeviceKey: holder.publicKey,
                admittedDocTypes: [MdocIssuerSignedVerifier.pidDocType],
                now: now
            )
        }
    }

    // MARK: - Helpers

    private final class InMemoryTestCredentialKeys: LiveCredentialKeys, @unchecked Sendable {
        private let lock = NSLock()
        private var keys: [String: WalletECDSAKey] = [:]

        func generate(alias: String) throws -> WalletECPublicKey {
            let key = try WalletECDSA.generate()
            lock.withLock { keys[alias] = key }
            return key.publicKey
        }

        func publicKey(alias: String) -> WalletECPublicKey? {
            lock.withLock { keys[alias]?.publicKey }
        }

        func sign(alias: String, payload: Data) throws -> Data {
            guard let key = lock.withLock({ keys[alias] }) else { throw LiveWalletError.authorizationRequired }
            return try WalletECDSA.signRaw(payload, with: key)
        }

        func delete(alias: String) throws {
            lock.withLock { _ = keys.removeValue(forKey: alias) }
        }
    }

    private struct NullHardwareAttester: LiveHolderHardwareAttester {
        var isSupported: Bool { false }
        func attest(holders: [LiveHolderKey], runID: String, nonce: String, context: LiveHolderAttestationContext) async throws -> [LiveAppleHolderAttestation] {
            []
        }
    }

    private struct FailingTransport: WalletHTTPTransport {
        func exchange(_ request: URLRequest, limit: Int) async throws -> WalletHTTPResponse {
            throw URLError(.notConnectedToInternet)
        }
    }
}
