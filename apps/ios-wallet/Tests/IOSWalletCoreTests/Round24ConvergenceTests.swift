import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
import Testing
@testable import IOSWalletCore

@Suite("Round 24 Convergence Tests")
struct Round24ConvergenceTests {
    private static let testRunID = "AAAAAAAAAAAAAAAAAAAAAA"

    private final class DictWalletStorage: DemoWalletStorage, @unchecked Sendable {
        private let lock = NSLock()
        private var store: [DemoWalletPartition: Data] = [:]
        func load(_ partition: DemoWalletPartition) throws -> Data? { lock.withLock { store[partition] } }
        func save(_ data: Data, partition: DemoWalletPartition) throws { lock.withLock { store[partition] = data } }
        func quarantineHistory() throws -> WalletQuarantine? { nil }
    }

    private final class DictPoolPersistence: PidBatchPoolPersistence, @unchecked Sendable {
        private let lock = NSLock()
        private var current: PidBatchPoolSnapshot?
        func load() throws -> PidBatchPoolSnapshot? { lock.withLock { current } }
        func save(_ snapshot: PidBatchPoolSnapshot) throws { lock.withLock { current = snapshot } }
    }

    private final class MemoryKeys: LiveCredentialKeys, @unchecked Sendable {
        private let lock = NSLock()
        private var keys: [String: WalletECDSAKey] = [:]
        var deletedAliases: [String] = []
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
        func delete(alias: String) throws {
            lock.withLock {
                keys.removeValue(forKey: alias)
                deletedAliases.append(alias)
            }
        }
    }

    private struct StaticTransport: WalletHTTPTransport {
        let handler: @Sendable (URLRequest, Int) async throws -> WalletHTTPResponse
        func exchange(_ request: URLRequest, limit: Int) async throws -> WalletHTTPResponse {
            try await handler(request, limit)
        }
    }

    private static func signTrustedTimeJWS(
        signer: WalletECDSAKey,
        type: String,
        claims: [String: Any]
    ) throws -> String {
        let kid = try WalletTrustedTime.keyVersion(signer.publicKey)
        let headerBytes = try CanonicalJSON.encode([
            "alg": "ES256",
            "kid": kid,
            "typ": "application/vnd.bg-open-wallet.trusted-time-\(type).v1+jws",
        ])
        let payloadBytes = try CanonicalJSON.encode(claims)
        let input = WalletEncoding.base64URL(headerBytes) + "." + WalletEncoding.base64URL(payloadBytes)
        let sig = try WalletECDSA.signRaw(Data(input.utf8), with: signer)
        return input + "." + WalletEncoding.base64URL(sig)
    }

    // MARK: - Finding #1: WalletTrustedTime signed-UTC + monotonic clock & live gateway refresh

    @Test("Finding #1: WalletTrustedTime enforces signed UTC + monotonic clock and refreshes via LiveWalletHTTPGateway")
    func trustedTimeStateMachineAndGatewayRefresh() async throws {
        let signerKey = try WalletECDSA.generate()
        let baseUTC = Date(timeIntervalSince1970: 1_760_000_000)
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]

        let anchor0 = try Self.signTrustedTimeJWS(
            signer: signerKey,
            type: "anchor",
            claims: [
                "expires_at": formatter.string(from: baseUTC.addingTimeInterval(TimeInterval(WalletTrustedTime.ordinaryLifetimeSeconds))),
                "issued_at": formatter.string(from: baseUTC),
                "previous_digest": String(repeating: "0", count: 64),
                "profile_id": WalletTrustedTime.profileID,
                "run_id": Self.testRunID,
                "sequence": 0,
            ]
        )
        let genesisDigest = try WalletEncoding.sha256Hex(Data(anchor0.utf8))
        let signerEntry = try WalletTrustedTimeSigner(
            publicKey: signerKey.publicKey,
            state: WalletTrustedTimeSigner.stateCurrent,
            signingNotBefore: baseUTC.addingTimeInterval(-3600),
            signingNotAfter: baseUTC.addingTimeInterval(30 * 86_400)
        )
        let monotonicBox = MonotonicClockBox(10_000)
        let client = try WalletTrustedTime(
            runID: Self.testRunID,
            signers: [signerEntry],
            genesisDigest: genesisDigest,
            monotonicMillis: { monotonicBox.read() },
            plannedTeardown: baseUTC.addingTimeInterval(10 * 86_400)
        )
        // Before refresh, trusted time is nil (fail-closed).
        #expect(client.now() == nil)

        let serverTimeStr = formatter.string(from: baseUTC)
        let proofExpiresStr = formatter.string(from: baseUTC.addingTimeInterval(60))
        let transport = StaticTransport { request, _ in
            let path = request.url?.path ?? ""
            if path == "/trusted-time/\(Self.testRunID)/current.jws" {
                #expect(request.value(forHTTPHeaderField: "Accept") == WalletTrustedTime.signedChainObjectMediaType)
                return WalletHTTPResponse(
                    status: 200,
                    contentType: WalletTrustedTime.signedChainObjectMediaType,
                    body: Data(anchor0.utf8)
                )
            }
            if path == "/trusted-time/\(Self.testRunID)/chain-page/0/through/0.json" {
                #expect(request.value(forHTTPHeaderField: "Accept") == WalletTrustedTime.signedChainMediaType)
                let pageBody = try CanonicalJSON.encode([
                    "artifact_id": "TRUSTED_TIME_SIGNED_ANCHOR",
                    "first_sequence": 0,
                    "has_more": false,
                    "last_sequence": 0,
                    "objects": [anchor0],
                    "profile_id": WalletTrustedTime.profileID,
                    "run_id": Self.testRunID,
                    "schema_version": 1,
                    "target_head_digest": genesisDigest,
                    "target_head_sequence": 0,
                ] as [String: Any])
                return WalletHTTPResponse(
                    status: 200,
                    contentType: WalletTrustedTime.signedChainMediaType,
                    body: pageBody
                )
            }
            if path == "/trusted-time/\(Self.testRunID)/refresh",
               let body = request.httpBody,
               let obj = try? LiveResponseJSON.object(body),
               let challenge = obj["client_challenge"] as? String {
                #expect(request.value(forHTTPHeaderField: "Content-Type") == WalletTrustedTime.refreshRequestMediaType)
                #expect(request.value(forHTTPHeaderField: "Accept") == WalletTrustedTime.refreshProofMediaType)
                let proof = try Self.signTrustedTimeJWS(
                    signer: signerKey,
                    type: "refresh-proof",
                    claims: [
                        "anchor_digest": genesisDigest,
                        "anchor_sequence": 0,
                        "client_challenge": challenge,
                        "expires_at": proofExpiresStr,
                        "profile_id": WalletTrustedTime.profileID,
                        "run_id": Self.testRunID,
                        "server_time": serverTimeStr,
                    ]
                )
                return WalletHTTPResponse(
                    status: 200,
                    contentType: WalletTrustedTime.refreshProofMediaType,
                    body: Data(proof.utf8)
                )
            }
            return WalletHTTPResponse(status: 404, contentType: "application/json", body: Data("{}".utf8))
        }
        let gateway = LiveWalletHTTPGateway(
            transport: transport,
            domains: .synthetic,
            trustedTimeClient: client
        )
        let refreshed = try await gateway.refreshTrustedTime()
        #expect(refreshed == baseUTC)

        // Advances strictly with monotonic uptime clock.
        monotonicBox.advance(by: 42_000)
        #expect(client.now() == baseUTC.addingTimeInterval(42))

        // Fails closed after anchor expiry (24 hours).
        monotonicBox.advance(by: 86_400_000)
        #expect(client.now() == nil)

        // Fails closed on monotonic reset (clock moved backwards).
        try client.captureChain([anchor0])
        let req2 = try client.begin()
        let req2Obj = try LiveResponseJSON.object(req2)
        let challenge2 = try #require(req2Obj["client_challenge"] as? String)
        let serverTime2 = baseUTC.addingTimeInterval(86_300)
        let proof2 = try Self.signTrustedTimeJWS(
            signer: signerKey,
            type: "refresh-proof",
            claims: [
                "anchor_digest": genesisDigest,
                "anchor_sequence": 0,
                "client_challenge": challenge2,
                "expires_at": formatter.string(from: serverTime2.addingTimeInterval(60)),
                "profile_id": WalletTrustedTime.profileID,
                "run_id": Self.testRunID,
                "server_time": formatter.string(from: serverTime2),
            ]
        )
        // Reset monotonic box backward: observe() clears binding and fails closed.
        monotonicBox.set(1_000)
        #expect(throws: Error.self) {
            try client.accept(proof2)
        }
        #expect(client.now() == nil)
    }

    private final class MonotonicClockBox: @unchecked Sendable {
        private let lock = NSLock()
        private var current: Int64
        init(_ initial: Int64) { self.current = initial }
        func read() -> Int64 { lock.withLock { current } }
        func advance(by delta: Int64) { lock.withLock { current += delta } }
        func set(_ value: Int64) { lock.withLock { current = value } }
    }

    // MARK: - Finding #2 & #3: Exact canonical Registry.kt projection schema & live policy loading

    @MainActor
    @Test("Finding #2 & #3: iOS accepts exact canonical 5-field Registry.kt RP projection and rejects legacy schema")
    func canonicalRegistryKtProjectionCrossCompatibility() throws {
        let now = Date(timeIntervalSince1970: 1_760_000_000)
        let reader = try TestReaderPKI(now: now)
        let crl = try reader.crlDER(now: now, crlNumber: 1, runID: Self.testRunID)
        let crlDigest = try WalletEncoding.sha256Hex(crl)
        let canonicalJWS = try reader.rpRegistryProjectionJWS(now: now, runID: Self.testRunID, sequence: 0, crlSHA256: crlDigest)
        let genesisDigest = try WalletEncoding.sha256Hex(Data(canonicalJWS.utf8))

        // Live policy factory loads all 3 Info.plist inputs + genesis pin cleanly.
        let storage = DictWalletStorage()
        let policy = WalletViewModel.makeLiveReaderAccessPolicy(
            storage: storage,
            runID: Self.testRunID,
            crlBase64: crl.base64EncodedString(),
            rpRegistryProjectionJWS: canonicalJWS,
            projectionSignersSPKIBase64: reader.projectionSigner.publicKey.spkiDER.base64EncodedString(),
            expectedGenesisDigest: genesisDigest
        )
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
        let parsed = try MdocDeviceRequestVerifier.parse(
            request,
            sessionTranscript: transcript,
            trustedReaderRoots: [reader.rootDER],
            readerAccessPolicy: policy,
            now: now
        )
        #expect(parsed.readerAuthVerified)

        // Legacy 1-field {"records": [...]} schema (with binding outside access_certificate_reference) MUST be rejected.
        let kid = ProximityReaderAccessPolicy.projectionKeyPrefix +
            WalletEncoding.base64URL(try WalletCrypto.sha256(reader.projectionSigner.publicKey.spkiDER))
        let headerBytes = try CanonicalJSON.encode([
            "alg": "ES256",
            "kid": kid,
            "typ": ProximityReaderAccessPolicy.projectionMediaType,
        ])
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        let legacyPayload: [String: Any] = [
            "records": [[
                "access_certificate_reference": [
                    "crl_distribution_point": ProximityReaderAccessPolicy.expectedCRLDistributionPoint(runID: Self.testRunID),
                    "crl_next_update": formatter.string(from: now.addingTimeInterval(3600)),
                    "crl_this_update": formatter.string(from: now.addingTimeInterval(-60)),
                    "leaf_der_sha256": try WalletEncoding.sha256Hex(reader.leafDER),
                    "leaf_spki_sha256": try WalletEncoding.sha256Hex(reader.key.publicKey.spkiDER),
                    "not_after": formatter.string(from: now.addingTimeInterval(86_400)),
                    "not_before": formatter.string(from: now.addingTimeInterval(-3600)),
                    "status": "VALID",
                ],
                "binding": [
                    "allowed_attributes": [DisclosureMinimizer.ageAttribute],
                    "allowed_attributes_sha256": try WalletEncoding.sha256Hex(CanonicalJSON.encode([DisclosureMinimizer.ageAttribute])),
                    "intended_use": "SYNTHETIC_AGE_OVER_18_CHECK",
                    "policy_version": "v1",
                ],
                "rp_id": "rp-syn-age-check",
                "service_id": "urn:bgow:synthetic:service:age-check",
                "service_instance_id": "rp-syn-age-check-v1",
                "status": "REGISTERED",
            ] as [String: Any]],
        ]
        let legacyEnvelope = try CanonicalJSON.encode([
            "expires_at": formatter.string(from: now.addingTimeInterval(86_340)),
            "issued_at": formatter.string(from: now.addingTimeInterval(-60)),
            "payload": legacyPayload,
            "payload_digest": try WalletEncoding.sha256Hex(CanonicalJSON.encode(legacyPayload)),
            "previous_digest": String(repeating: "0", count: 64),
            "profile_id": ProximityReaderAccessPolicy.projectionProfileID,
            "run_id": Self.testRunID,
            "sequence": 0,
        ] as [String: Any])
        let legacyInput = WalletEncoding.base64URL(headerBytes) + "." + WalletEncoding.base64URL(legacyEnvelope)
        let legacyJWS = legacyInput + "." + WalletEncoding.base64URL(try WalletECDSA.signRaw(Data(legacyInput.utf8), with: reader.projectionSigner))
        let legacyPolicy = ProximityReaderAccessPolicy(
            accessCertificateCRLDER: crl,
            rpRegistryProjectionJWS: legacyJWS,
            trustedProjectionSigners: [reader.projectionSigner.publicKey],
            runID: Self.testRunID,
            expectedGenesisDigest: try WalletEncoding.sha256Hex(Data(legacyJWS.utf8))
        )
        #expect(throws: MdocRequestRefused.self) {
            _ = try MdocDeviceRequestVerifier.parse(
                request,
                sessionTranscript: transcript,
                trustedReaderRoots: [reader.rootDER],
                readerAccessPolicy: legacyPolicy,
                now: now
            )
        }
    }

    // MARK: - Finding #6: Genesis pin and strict contiguous RP projection chain enforcement

    @Test("Finding #6: First RP projection must match pinned sequence-0 genesis and sequence jumps without chain are rejected")
    func rpProjectionGenesisPinAndContiguityEnforcement() throws {
        let now = Date(timeIntervalSince1970: 1_760_000_000)
        let reader = try TestReaderPKI(now: now)
        let crl = try reader.crlDER(now: now, crlNumber: 1, runID: Self.testRunID)
        let crlDigest = try WalletEncoding.sha256Hex(crl)
        let proj0 = try reader.rpRegistryProjectionJWS(now: now, runID: Self.testRunID, sequence: 0, crlSHA256: crlDigest)
        let proj0Digest = try WalletEncoding.sha256Hex(Data(proj0.utf8))
        let proj1 = try reader.rpRegistryProjectionJWS(now: now, runID: Self.testRunID, sequence: 1, previousDigest: proj0Digest, crlSHA256: crlDigest)
        let proj1Digest = try WalletEncoding.sha256Hex(Data(proj1.utf8))
        let proj2 = try reader.rpRegistryProjectionJWS(now: now, runID: Self.testRunID, sequence: 2, previousDigest: proj1Digest, crlSHA256: crlDigest)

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

        // 1. Wrong genesis pin fails closed.
        let wrongPinPolicy = ProximityReaderAccessPolicy(
            accessCertificateCRLDER: crl,
            rpRegistryProjectionJWS: proj0,
            trustedProjectionSigners: [reader.projectionSigner.publicKey],
            runID: Self.testRunID,
            expectedGenesisDigest: String(repeating: "a", count: 64)
        )
        #expect(throws: MdocRequestRefused.self) {
            _ = try MdocDeviceRequestVerifier.parse(request, sessionTranscript: transcript, trustedReaderRoots: [reader.rootDER], readerAccessPolicy: wrongPinPolicy, now: now)
        }

        // 2. Starting directly at sequence 1 without sequence 0 fails closed.
        let skipGenesisPolicy = ProximityReaderAccessPolicy(
            accessCertificateCRLDER: crl,
            rpRegistryProjectionJWS: proj1,
            trustedProjectionSigners: [reader.projectionSigner.publicKey],
            runID: Self.testRunID,
            expectedGenesisDigest: proj0Digest
        )
        #expect(throws: MdocRequestRefused.self) {
            _ = try MdocDeviceRequestVerifier.parse(request, sessionTranscript: transcript, trustedReaderRoots: [reader.rootDER], readerAccessPolicy: skipGenesisPolicy, now: now)
        }

        // 3. Accept sequence 0, then jumping directly to sequence 2 (without sequence 1) fails closed.
        let projStore = InMemoryRPProjectionCheckpointStore()
        let crlStore = InMemoryReaderAccessCRLCheckpointStore()
        let policy0 = ProximityReaderAccessPolicy(
            accessCertificateCRLDER: crl,
            rpRegistryProjectionJWS: proj0,
            trustedProjectionSigners: [reader.projectionSigner.publicKey],
            runID: Self.testRunID,
            expectedGenesisDigest: proj0Digest,
            crlCheckpointStore: crlStore,
            projectionCheckpointStore: projStore
        )
        _ = try MdocDeviceRequestVerifier.parse(request, sessionTranscript: transcript, trustedReaderRoots: [reader.rootDER], readerAccessPolicy: policy0, now: now)

        let jumpPolicy = ProximityReaderAccessPolicy(
            accessCertificateCRLDER: crl,
            rpRegistryProjectionJWS: proj2,
            trustedProjectionSigners: [reader.projectionSigner.publicKey],
            runID: Self.testRunID,
            expectedGenesisDigest: proj0Digest,
            crlCheckpointStore: crlStore,
            projectionCheckpointStore: projStore
        )
        #expect(throws: MdocRequestRefused.self) {
            _ = try MdocDeviceRequestVerifier.parse(request, sessionTranscript: transcript, trustedReaderRoots: [reader.rootDER], readerAccessPolicy: jumpPolicy, now: now)
        }

        // 4. Providing the verified contiguous chain [proj1, proj2] advances cleanly from checkpoint 0 to 2.
        let contiguousPolicy = ProximityReaderAccessPolicy(
            accessCertificateCRLDER: crl,
            rpRegistryProjectionJWS: proj2,
            trustedProjectionSigners: [reader.projectionSigner.publicKey],
            runID: Self.testRunID,
            expectedGenesisDigest: proj0Digest,
            rpRegistryProjectionChain: [proj1, proj2],
            crlCheckpointStore: crlStore,
            projectionCheckpointStore: projStore
        )
        let verified = try MdocDeviceRequestVerifier.parse(request, sessionTranscript: transcript, trustedReaderRoots: [reader.rootDER], readerAccessPolicy: contiguousPolicy, now: now)
        #expect(verified.readerAuthVerified)
    }

    // MARK: - Finding #10: Proximity ReaderAuth fails closed without accepted trusted time

    @Test("Finding #10: WalletViewModel.openIncomingBlePresentation fails closed without accepted trusted time")
    @MainActor
    func proximityReaderAuthFailsClosedWithoutTrustedTime() throws {
        let now = Date(timeIntervalSince1970: 1_760_000_000)
        let pki = try TestReaderPKI(now: now)
        let gateway = try SyntheticDemoGateway()
        let pool = PidBatchPool(lowWaterMark: 0)
        try pool.addBatch([
            SingleUsePidInstance(
                instanceID: "av-1",
                keyAlias: "alias-av-1",
                statusIndex: 1,
                encodedCredential: testIssuerSigned(),
                validUntil: now.addingTimeInterval(3600)
            ),
        ])
        let policy = try pki.accessPolicy(now: now)
        let noTrustedTimeModel = WalletViewModel(
            demo: gateway,
            live: gateway,
            clock: { now },
            trustedTime: { nil },
            pidBatchPool: pool,
            readerTrustRoots: [pki.rootDER],
            readerAccessPolicy: policy
        )
        let engagement = try WalletOwnedMdocEngagement.start()
        let reader = try TestReaderSession(engagement: engagement)
        let establishment = try reader.establishment(reader.signedRequest(pki))
        let sent = SentMessages()
        do {
            _ = try noTrustedTimeModel.openIncomingBlePresentation(engagement, sessionEstablishment: establishment, sendMessage: sent.append)
            Issue.record("Expected MdocRequestRefused when trusted time is unavailable")
        } catch let refused as MdocRequestRefused {
            #expect(refused.reason == .readerTrustUnconfigured)
            #expect(sent.values.count == 1)
        }
    }

    // MARK: - Finding #14 & #18: Absent teardown fails closed & same-number PoA CRL fork at startup fails closed

    @Test("Finding #14 & #18: LivePoaIssuerTrust fails closed without plannedTeardown and on same-number CRL fork at startup")
    func poaTrustFailsClosedWithoutTeardownAndOnStartupCrlFork() throws {
        let now = Date(timeIntervalSince1970: 1_760_000_000)
        let docPKI = try TestReaderPKI(purpose: .documentSigning, now: now)
        let statusKey = try WalletECDSA.generate()
        let statusKid = "poa-status-signer." + WalletEncoding.base64URL(try WalletCrypto.sha256(statusKey.publicKey.spkiDER))
        let trustOrigin = "https://trust.bg-open-wallet.test"
        let crlPoint = "\(trustOrigin)/mdoc/eu.europa.ec.av.1/crl/\(Self.testRunID).crl"
        let historyNoTeardown = PIDSigningHistory(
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
            plannedTeardown: nil
        )
        let crlA = try docPKI.crlDER(now: now, validFor: 3600, crlNumber: 1, distributionPoint: crlPoint)
        let crlB = try docPKI.crlDER(now: now, validFor: 7200, crlNumber: 1, distributionPoint: crlPoint)
        let trustNoTeardown = LivePoaIssuerTrust(
            roots: [docPKI.rootDER],
            history: historyNoTeardown,
            crl: crlA,
            trustOrigin: trustOrigin,
            statusSigner: statusKey.publicKey,
            plannedTeardown: nil
        )
        // Absent plannedTeardown fails closed in verify and requireRetirementReceipt.
        let holderKey = try WalletECDSA.generate().publicKey
        #expect(throws: LiveWalletError.trustRequired) {
            _ = try trustNoTeardown.verify(Data([0x01]), target: holderKey, run: Self.testRunID, now: now)
        }

        // Finding #18: Stored CRL has same CRLNumber 1 as bundled CRL but different DER bytes (fork).
        final class ForkedStore: LivePoaCRLStore, @unchecked Sendable {
            let stored: Data
            init(_ stored: Data) { self.stored = stored }
            func load() throws -> Data? { stored }
            func save(_ der: Data) throws {}
        }
        let teardown = now.addingTimeInterval(10 * 86_400)
        let forkedTrust = LivePoaIssuerTrust(
            roots: [docPKI.rootDER],
            history: historyNoTeardown,
            crl: crlA,
            trustOrigin: trustOrigin,
            statusSigner: statusKey.publicKey,
            plannedTeardown: teardown,
            crlStore: ForkedStore(crlB)
        )
        #expect(forkedTrust.isCRLExpired(at: now))
        #expect(throws: LiveWalletError.trustRequired) {
            try forkedTrust.updateDocumentSignerCRL(try docPKI.crlDER(now: now, validFor: 3600, crlNumber: 2, distributionPoint: crlPoint), run: Self.testRunID, now: now)
        }
    }

    // MARK: - Finding #17: Post-retirement crash before flow.finish recovers cleanly without reopening 30 keys

    @Test("Finding #17: PidBatchPool tracks poaRetiredEpochID across reopen so post-retirement recovery is idempotent")
    func poaPostRetirementCrashRecoveryIdempotency() throws {
        let now = Date(timeIntervalSince1970: 1_760_000_000)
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
            [SingleUsePidInstance(instanceID: "g0-0", keyAlias: "k0", statusIndex: 0, encodedCredential: mdoc1, validUntil: now.addingTimeInterval(86_400))],
            verifiedPair: nil, agePack: true, epochID: "epoch-0", retirePoaBatch: false
        )
        _ = try pool.addBatch(
            [SingleUsePidInstance(instanceID: "g1-0", keyAlias: "k1", statusIndex: 1, encodedCredential: mdoc2, validUntil: now.addingTimeInterval(86_400))],
            verifiedPair: nil, agePack: true, epochID: "epoch-1", retirePoaBatch: true, cutoverAt: now
        )
        try pool.finishPoaRetirement(epochID: "epoch-1")

        // Simulate crash AFTER finishPoaRetirement committed, BEFORE flow.finish ran.
        let reopened = try PidBatchPool(persistence: persistence, requiresPairActivation: false)
        #expect(reopened.isPoaRetirementFinished(epochID: "epoch-1"))
        #expect(reopened.poaCutoverAt(epochID: "epoch-1") == nil)
        // Repeating finishPoaRetirement on recovery is idempotent and does not fail.
        try reopened.finishPoaRetirement(epochID: "epoch-1")
        #expect(!reopened.isPoaRetirementRecoveryBlocked)
    }

    // MARK: - Finding #19: Exact BGOW_POA_TARGET_KEY_SET_V1 digest matching PidIssuanceService.kt:830

    @Test("Finding #19: computePoaTargetKeySetDigest matches canonical BGOW_POA_TARGET_KEY_SET_V1 JCS schema")
    func poaTargetKeySetDigestCanonicalVector() throws {
        let k0 = try WalletECDSA.generate().publicKey
        let k1 = try WalletECDSA.generate().publicKey
        let jwks = [LiveCredentialWire.jwk(k0), LiveCredentialWire.jwk(k1)]
        let actual = try computePoaTargetKeySetDigest(jwks)
        let expected = try WalletEncoding.sha256Hex(CanonicalJSON.encode([
            "domain": "BGOW_POA_TARGET_KEY_SET_V1",
            "keys": [
                ["credential_ordinal": 0, "rfc7638_jkt": try k0.rfc7638Thumbprint] as [String: Any],
                ["credential_ordinal": 1, "rfc7638_jkt": try k1.rfc7638Thumbprint] as [String: Any],
            ],
        ] as [String: Any]))
        #expect(actual == expected)
    }

    // MARK: - Finding #20: invalid_nonce restart requires exact un-normalized Content-Type == "application/json"

    @Test("Finding #20: invalid_nonce with parameterized Content-Type application/json; charset=utf-8 does not trigger restart")
    func invalidNonceParameterizedContentTypeRefusesRestart() async throws {
        let now = Date(timeIntervalSince1970: 1_760_000_000)
        let teardown = now.addingTimeInterval(10 * 86_400)
        let storage = DictWalletStorage()
        let keys = MemoryKeys()
        let dpopKey = try keys.generate(alias: "poa.dpop")
        let grant = PIDReplenishmentGrant(
            runID: Self.testRunID,
            issuanceTransactionID: "iss-1",
            refreshToken: "refresh-0",
            keyAlias: "poa.dpop",
            ordinaryAlias: nil
        )
        let seededJournal: [String: Any] = [
            "grants": [
                "iss-1": [
                    "issuanceTransactionID": "iss-1",
                    "keyAlias": "poa.dpop",
                    "refreshToken": "refresh-0",
                    "runID": Self.testRunID,
                ],
            ],
            "pending": [:] as [String: Any],
        ]
        try storage.save(try CanonicalJSON.encode(seededJournal), partition: .pidOAuth)
        let authorizer = LiveWalletCredentialAuthorizer(
            keys: keys,
            runID: Self.testRunID,
            domains: .synthetic,
            oauthStorage: storage,
            clock: { now }
        )
        try await authorizer.savePoaFlow(grant, fields: [
            "daily_offset_seconds": "0",
            "epoch": "epoch-f20",
            "nonce": WalletEncoding.base64URL(Data(repeating: 1, count: 32)),
            "nonce_exp": String(now.addingTimeInterval(300).timeIntervalSince1970),
            "aliases": (0..<30).map { "poa.h.\($0)" }.joined(separator: ","),
            "keys_ready": "1",
            "wia": "a.b.c",
            "client": "client-1",
            "wia_exp": String(now.addingTimeInterval(300).timeIntervalSince1970),
            "unit": "unit-1",
            "unit_key": "uk-1",
            "unit_spki": dpopKey.spkiDER.base64EncodedString(),
            "ka": "d.e.f",
            "ka_exp": String(now.addingTimeInterval(300).timeIntervalSince1970),
            "access": "g.h.i",
            "access_exp": String(now.addingTimeInterval(300).timeIntervalSince1970),
            "grant": "j.k.l",
            "grant_exp": String(now.addingTimeInterval(300).timeIntervalSince1970),
        ])
        for index in 0..<30 {
            _ = try keys.generate(alias: "poa.h.\(index)")
        }

        final class CountingPoaTransport: LiveProofOfAgeTransport, @unchecked Sendable {
            private let lock = NSLock()
            var nonceRequests = 0
            var credentialRequests = 0
            func exchange(_ request: URLRequest, limit: Int) async throws -> WalletHTTPResponse {
                if request.url?.path.hasSuffix("/nonce") == true {
                    lock.withLock { nonceRequests += 1 }
                    throw LiveWalletError.unexpectedResponse
                }
                lock.withLock { credentialRequests += 1 }
                let inner = try CanonicalJSON.encode(["error": "invalid_nonce"])
                let padded = try BGOWPadV1.encode(inner: inner, exactSize: 1_048_576, padding: Data(repeating: 0, count: 1_048_576 - 12 - inner.count))
                return WalletHTTPResponse(
                    status: 400,
                    contentType: "application/json; charset=utf-8",
                    body: padded,
                    headers: ["Content-Encoding": "bgow-pad-v1", "Cache-Control": "no-store"]
                )
            }
            func attest(runID: String, nonce: String, holders: [LiveHolderKey]) async throws -> (LiveClientAttestation, String) {
                throw LiveWalletError.unexpectedResponse
            }
        }

        let transport = CountingPoaTransport()
        let pool = PidBatchPool(lowWaterMark: 0)
        let trust = LivePoaIssuerTrust(plannedTeardown: teardown) { _, _, _, _ in
            throw LiveWalletError.trustRequired
        }
        await #expect(throws: LiveWalletError.authorizationRequired) {
            _ = try await issueLiveProofOfAge(
                transport,
                authorization: authorizer,
                keys: keys,
                pool: pool,
                grant: grant,
                pidIssuer: "https://pid.bg-open-wallet.test",
                attestationIssuer: "https://attest.bg-open-wallet.test",
                statusOrigin: "https://status.bg-open-wallet.test",
                trust: trust,
                clock: { now },
                trustedTime: { now },
                plannedTeardown: teardown
            )
        }
        // Must have attempted credential once and NEVER triggered the 5-leg nonce restart!
        #expect(transport.credentialRequests == 1)
        #expect(transport.nonceRequests == 0)
    }

    // MARK: - Finding #12: Live PID mdoc deterministic validity rejection

    @Test("Finding #12: MdocIssuerSignedVerifier rejects PID mdoc whose validUntil exceeds deterministic cap")
    func pidMdocDeterministicValidityRejectedWhenWindowExceedsCap() throws {
        let now = Date(timeIntervalSince1970: 1_760_000_000)
        let issuer = try TestMdocIssuer(now: now)
        let holder = try WalletECDSA.generate()
        let activation = Date(timeIntervalSince1970: floor(issuer.chain.leaf.notBefore.timeIntervalSince1970))
        let teardown = activation.addingTimeInterval(10 * 86_400)
        // Mint PID mdoc with validUntil = activation + 15d (> teardown cap of 10d).
        let overCapMdoc = try issuer.issuerSigned(
            docType: MdocIssuerSignedVerifier.pidDocType,
            elements: TestMdocIssuer.pidElements,
            deviceKey: holder.publicKey,
            validFrom: activation,
            validUntil: activation.addingTimeInterval(15 * 86_400)
        )
        #expect(throws: Error.self) {
            _ = try MdocIssuerSignedVerifier.verify(
                overCapMdoc,
                trustedIssuerRoots: [issuer.rootDER],
                expectedDeviceKey: holder.publicKey,
                admittedDocTypes: [MdocIssuerSignedVerifier.pidDocType],
                now: now,
                expectedActivation: activation,
                plannedTeardown: teardown
            )
        }
        // Mint PID mdoc matching exact deterministic cap (= teardown): succeeds.
        let exactCapMdoc = try issuer.issuerSigned(
            docType: MdocIssuerSignedVerifier.pidDocType,
            elements: TestMdocIssuer.pidElements,
            deviceKey: holder.publicKey,
            validFrom: activation,
            validUntil: teardown
        )
        let verified = try MdocIssuerSignedVerifier.verify(
            exactCapMdoc,
            trustedIssuerRoots: [issuer.rootDER],
            expectedDeviceKey: holder.publicKey,
            admittedDocTypes: [MdocIssuerSignedVerifier.pidDocType],
            now: now,
            expectedActivation: activation,
            plannedTeardown: teardown
        )
        #expect(verified.validFrom == activation)
        #expect(verified.validUntil == teardown)
    }

    // MARK: - Zone 3 Final Blockers (#2, #4, #8, #9, #10)

    @MainActor
    @Test("Zone 3 #4: iOS refreshes RP registry projection across 24h expiry and keeps ReaderAuth alive")
    func rpRegistryProjectionRefreshesAcross24HourExpiry() async throws {
        let now = Date(timeIntervalSince1970: 1_760_000_000)
        let after25h = now.addingTimeInterval(25 * 3600)
        let reader = try TestReaderPKI(now: now)
        let crl0 = try reader.crlDER(now: now, crlNumber: 1, runID: Self.testRunID)
        let crl0Digest = try WalletEncoding.sha256Hex(crl0)
        let proj0 = try reader.rpRegistryProjectionJWS(now: now, runID: Self.testRunID, sequence: 0, crlSHA256: crl0Digest)
        let genesisDigest = try WalletEncoding.sha256Hex(Data(proj0.utf8))

        // Sequence 1 issued 25 hours later with a refreshed CRL.
        let crl1 = try reader.crlDER(now: after25h, crlNumber: 2, runID: Self.testRunID)
        let crl1Digest = try WalletEncoding.sha256Hex(crl1)
        let proj1 = try reader.rpRegistryProjectionJWS(
            now: after25h,
            runID: Self.testRunID,
            sequence: 1,
            previousDigest: genesisDigest,
            crlSHA256: crl1Digest
        )
        let proj1Digest = try WalletEncoding.sha256Hex(Data(proj1.utf8))

        let storage = DictWalletStorage()
        let initialPolicy = WalletViewModel.makeLiveReaderAccessPolicy(
            storage: storage,
            runID: Self.testRunID,
            crlBase64: crl0.base64EncodedString(),
            rpRegistryProjectionJWS: proj0,
            projectionSignersSPKIBase64: reader.projectionSigner.publicKey.spkiDER.base64EncodedString(),
            expectedGenesisDigest: genesisDigest
        )

        let transport = StaticTransport { request, _ in
            let path = request.url?.path ?? ""
            if path == "/rp-registry/\(Self.testRunID)/current.jws" {
                #expect(request.value(forHTTPHeaderField: "Accept") == WalletTrustedTime.signedChainObjectMediaType)
                return WalletHTTPResponse(
                    status: 200,
                    contentType: WalletTrustedTime.signedChainObjectMediaType,
                    body: Data(proj1.utf8)
                )
            }
            if path == "/rp-registry/\(Self.testRunID)/chain-page/0/through/1.json" {
                #expect(request.value(forHTTPHeaderField: "Accept") == WalletTrustedTime.signedChainMediaType)
                let body = try CanonicalJSON.encode([
                    "artifact_id": "PROJECTION_RP_REGISTRY",
                    "first_sequence": 0,
                    "has_more": false,
                    "last_sequence": 1,
                    "objects": [proj0, proj1],
                    "profile_id": WalletTrustedTime.profileID,
                    "run_id": Self.testRunID,
                    "schema_version": 1,
                    "target_head_digest": proj1Digest,
                    "target_head_sequence": 1,
                ] as [String: Any])
                return WalletHTTPResponse(
                    status: 200,
                    contentType: WalletTrustedTime.signedChainMediaType,
                    body: body
                )
            }
            if path == "/rp-access/\(Self.testRunID)/crl.crl" {
                return WalletHTTPResponse(status: 200, contentType: "application/pkix-crl", body: crl1)
            }
            return WalletHTTPResponse(status: 404, contentType: "application/json", body: Data("{}".utf8))
        }
        let live = LiveWalletHTTPGateway(
            transport: transport,
            domains: .synthetic,
            storage: storage,
            trustedTime: { after25h }
        )
        let model = WalletViewModel(
            demo: live,
            live: live,
            trustedTime: { after25h },
            readerTrustRoots: [reader.rootDER],
            readerAccessPolicy: initialPolicy,
            allowsDemoMode: false
        )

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

        // Before refresh at +25h, packaged sequence-0 projection is expired -> ReaderAuth refuses.
        #expect(throws: MdocRequestRefused.self) {
            _ = try MdocDeviceRequestVerifier.parse(
                request,
                sessionTranscript: transcript,
                trustedReaderRoots: [reader.rootDER],
                readerAccessPolicy: model.readerAccessPolicy,
                now: after25h
            )
        }

        // Refresh RP projection via live gateway -> ReaderAuth succeeds at +25h and persists across restart.
        let refreshed = await model.refreshReaderAccessPolicy()
        #expect(refreshed)
        let parsed = try MdocDeviceRequestVerifier.parse(
            request,
            sessionTranscript: transcript,
            trustedReaderRoots: [reader.rootDER],
            readerAccessPolicy: model.readerAccessPolicy,
            now: after25h
        )
        #expect(parsed.readerAuthVerified)

        // Rebuilding live policy from persisted storage after app restart loads refreshed seq-1 state.
        let reloadedPolicy = WalletViewModel.makeLiveReaderAccessPolicy(
            storage: storage,
            runID: Self.testRunID,
            crlBase64: crl0.base64EncodedString(),
            rpRegistryProjectionJWS: proj0,
            projectionSignersSPKIBase64: reader.projectionSigner.publicKey.spkiDER.base64EncodedString(),
            expectedGenesisDigest: genesisDigest
        )
        let parsedAfterRestart = try MdocDeviceRequestVerifier.parse(
            request,
            sessionTranscript: transcript,
            trustedReaderRoots: [reader.rootDER],
            readerAccessPolicy: reloadedPolicy,
            now: after25h
        )
        #expect(parsedAfterRestart.readerAuthVerified)
    }

    @Test("Zone 3 #8: Generation-0 initial PoA issuance schedules UTC-minute retry after ambiguous WIA/KA response")
    func initialPoaSchedulesMinuteBoundaryRetryAfterLostWiaKaResponse() async throws {
        let now = Date(timeIntervalSince1970: 1_760_000_015) // 15s into minute
        let expectedRetrySlot = Int64(1_760_000_040) // next UTC minute boundary (1760000040 % 60 == 0)
        #expect(expectedRetrySlot.isMultiple(of: 60))
        let teardown = now.addingTimeInterval(10 * 86_400)
        let storage = DictWalletStorage()
        let keys = MemoryKeys()
        _ = try keys.generate(alias: "dpop.init.1")
        let grant = PIDReplenishmentGrant(
            runID: Self.testRunID,
            issuanceTransactionID: "BBBBBBBBBBBBBBBBBBBBBB",
            refreshToken: "rt-initial-wia-loss",
            keyAlias: "dpop.init.1",
            ordinaryAlias: nil
        )
        let seededJournal: [String: Any] = [
            "grants": [
                "BBBBBBBBBBBBBBBBBBBBBB": [
                    "issuanceTransactionID": "BBBBBBBBBBBBBBBBBBBBBB",
                    "keyAlias": "dpop.init.1",
                    "refreshToken": "rt-initial-wia-loss",
                    "runID": Self.testRunID,
                ],
            ],
            "pending": [:] as [String: Any],
        ]
        try storage.save(try CanonicalJSON.encode(seededJournal), partition: .pidOAuth)
        let authorizer = LiveWalletCredentialAuthorizer(
            keys: keys,
            runID: Self.testRunID,
            domains: .synthetic,
            oauthStorage: storage,
            requiresHolderHardware: false
        )
        _ = try await armInitialPoaBootstrap(
            authorization: authorizer,
            grant: grant,
            clock: { now },
            armOfflineSlot: true
        )

        final class LostWiaKaTransport: LiveProofOfAgeTransport, @unchecked Sendable {
            private let lock = NSLock()
            var attestAttempts = 0
            func exchange(_ request: URLRequest, limit: Int) async throws -> WalletHTTPResponse {
                let nonce = WalletEncoding.base64URL(Data(repeating: 7, count: 32))
                let inner = try CanonicalJSON.encode(["c_nonce": nonce])
                let padded = try BGOWPadV1.encode(
                    inner: inner,
                    exactSize: 16_384,
                    padding: Data(repeating: 0, count: 16_384 - 12 - inner.count)
                )
                return WalletHTTPResponse(
                    status: 200,
                    contentType: "application/json",
                    body: padded,
                    headers: ["Content-Encoding": "bgow-pad-v1", "Cache-Control": "no-store"]
                )
            }
            func attest(runID: String, nonce: String, holders: [LiveHolderKey]) async throws -> (LiveClientAttestation, String) {
                lock.withLock { attestAttempts += 1 }
                throw LiveWalletError.unexpectedResponse
            }
        }

        // First attempt at an initial 5-minute slot: nonce succeeds (clears initialArmedSlot), WIA/KA loses response.
        let initialSlotTime = Date(timeIntervalSince1970: Double(1_760_000_100)) // 1760000100 % 300 == 0
        #expect(Int64(initialSlotTime.timeIntervalSince1970).isMultiple(of: 300))
        let transport = LostWiaKaTransport()
        let pool = PidBatchPool(lowWaterMark: 0)
        let trust = LivePoaIssuerTrust(plannedTeardown: teardown) { _, _, _, _ in
            throw LiveWalletError.trustRequired
        }
        do {
            _ = try await issueLiveProofOfAge(
                transport,
                authorization: authorizer,
                keys: keys,
                pool: pool,
                grant: grant,
                pidIssuer: "https://pid.bg-open-wallet.test",
                attestationIssuer: "https://attest.bg-open-wallet.test",
                statusOrigin: "https://status.bg-open-wallet.test",
                trust: trust,
                clock: { initialSlotTime },
                trustedTime: { initialSlotTime },
                plannedTeardown: teardown
            )
            Issue.record("Expected WIA/KA failure")
        } catch {
            // Expected lost WIA/KA response.
        }
        #expect(transport.attestAttempts == 1)

        // initialArmedSlot was removed after nonce succeeded, yet nextPoaScheduledEpochSecond MUST return the WIA/KA minute retry!
        let nextSlot = await nextPoaScheduledEpochSecond(
            authorization: authorizer,
            grant: grant,
            trustedNow: initialSlotTime.addingTimeInterval(10),
            plannedTeardown: teardown
        )
        #expect(nextSlot == Int64(initialSlotTime.timeIntervalSince1970) + 60)
    }

    @MainActor
    @Test("Zone 3 #9: approveIncomingBlePresentation fails closed if accepted trusted time expires during consent")
    func consentApprovalFailsClosedWhenTrustedTimeExpires() throws {
        let now = Date(timeIntervalSince1970: 1_760_000_000)
        let reader = try TestReaderPKI(now: now)
        let pool = PidBatchPool(lowWaterMark: 0)
        _ = try pool.addBatch([
            SingleUsePidInstance(
                instanceID: "age-1",
                keyAlias: "k1",
                statusIndex: 1,
                encodedCredential: testIssuerSigned(),
                validUntil: now.addingTimeInterval(3600)
            ),
        ])
        let policy = try reader.accessPolicy(now: now)

        final class ClockGate: @unchecked Sendable {
            private let lock = NSLock()
            var value: Date?
            init(_ value: Date?) { self.value = value }
            func read() -> Date? { lock.withLock { value } }
            func expire() { lock.withLock { value = nil } }
        }
        let clockGate = ClockGate(now)
        let live = LiveWalletHTTPGateway(transport: StaticTransport { _, _ in
            WalletHTTPResponse(status: 404, contentType: "application/json", body: Data("{}".utf8))
        }, domains: .synthetic)
        let model = WalletViewModel(
            demo: live,
            live: live,
            trustedTime: { clockGate.read() },
            pidBatchPool: pool,
            readerTrustRoots: [reader.rootDER],
            readerAccessPolicy: policy,
            allowsDemoMode: false
        )

        let engagement = try WalletOwnedMdocEngagement.start()
        let readerSession = try TestReaderSession(engagement: engagement)
        let establishment = try readerSession.establishment(readerSession.signedRequest(reader))
        let sent = SentMessages()
        let pending = try model.openIncomingBlePresentation(
            engagement,
            sessionEstablishment: establishment,
            sendMessage: sent.append
        )
        #expect(sent.values.isEmpty)

        // Trusted time expires while the user is looking at the consent screen.
        clockGate.expire()
        var signingCalled = false
        do {
            try model.approveIncomingBlePresentation(
                pending,
                deviceSecured: true,
                signDeviceAuth: { _, _ in
                    signingCalled = true
                    return Data(repeating: 0, count: 64)
                },
                sendMessage: sent.append
            )
            Issue.record("Expected approval to fail closed after trusted time expired")
        } catch let refused as MdocRequestRefused {
            #expect(refused.reason == .readerTrustUnconfigured)
        }
        #expect(!signingCalled)
        #expect(sent.values == [EstablishedMdocSession.encodeSessionTermination()])
        #expect(pool.availableCount(at: now) == 1)
    }

    @Test("Zone 3 #10: Daily PoA WIA/KA aborts fail-closed when 30-key generation consumes 31s of 300s nonce")
    func dailyPoaWiaKaAbortsWhenKeyGenerationConsumesBudget() async throws {
        let baseNow = Date(timeIntervalSince1970: 1_760_000_000)
        let teardown = baseNow.addingTimeInterval(10 * 86_400)
        let storage = DictWalletStorage()

        final class AdvancingClock: @unchecked Sendable {
            private let lock = NSLock()
            var current: Date
            init(_ start: Date) { self.current = start }
            func read() -> Date { lock.withLock { current } }
            func advance(seconds: TimeInterval) { lock.withLock { current = current.addingTimeInterval(seconds) } }
        }
        let clockBox = AdvancingClock(baseNow)

        final class SlowGeneratingKeys: LiveCredentialKeys, @unchecked Sendable {
            private let lock = NSLock()
            private var keys: [String: WalletECDSAKey] = [:]
            private var generatedCount = 0
            private let clockBox: AdvancingClock
            var deletedCount = 0
            init(_ clockBox: AdvancingClock) { self.clockBox = clockBox }
            func generate(alias: String) throws -> WalletECPublicKey {
                let key = try WalletECDSA.generate()
                let shouldAdvance = lock.withLock { () -> Bool in
                    keys[alias] = key
                    if alias.hasPrefix("credential.poa.") {
                        generatedCount += 1
                        return generatedCount == 30
                    }
                    return false
                }
                if shouldAdvance {
                    // Simulate 31s spent generating 30 hardware keys -> 269s remaining (< 270s daily WIA/KA budget).
                    clockBox.advance(seconds: 31)
                }
                return key.publicKey
            }
            func publicKey(alias: String) -> WalletECPublicKey? { lock.withLock { keys[alias]?.publicKey } }
            func sign(alias: String, payload: Data) throws -> Data {
                guard let key = lock.withLock({ keys[alias] }) else { throw WalletIssue.reauthentication }
                return try WalletECDSA.signRaw(payload, with: key)
            }
            func delete(alias: String) throws {
                lock.withLock {
                    if keys.removeValue(forKey: alias) != nil { deletedCount += 1 }
                }
            }
        }

        let keys = SlowGeneratingKeys(clockBox)
        _ = try keys.generate(alias: "dpop.daily.slow")
        let grant = PIDReplenishmentGrant(
            runID: Self.testRunID,
            issuanceTransactionID: "CCCCCCCCCCCCCCCCCCCCCC",
            refreshToken: "rt-daily-slow-keys",
            keyAlias: "dpop.daily.slow",
            ordinaryAlias: nil
        )
        let seededJournal: [String: Any] = [
            "grants": [
                "CCCCCCCCCCCCCCCCCCCCCC": [
                    "issuanceTransactionID": "CCCCCCCCCCCCCCCCCCCCCC",
                    "keyAlias": "dpop.daily.slow",
                    "refreshToken": "rt-daily-slow-keys",
                    "runID": Self.testRunID,
                ],
            ],
            "pending": [:] as [String: Any],
        ]
        try storage.save(try CanonicalJSON.encode(seededJournal), partition: .pidOAuth)
        let authorizer = LiveWalletCredentialAuthorizer(
            keys: keys,
            runID: Self.testRunID,
            domains: .synthetic,
            oauthStorage: storage,
            requiresHolderHardware: false
        )
        let todayStart = Int64(floor(baseNow.timeIntervalSince1970 / 86_400.0)) * 86_400
        let offset = Int64(baseNow.timeIntervalSince1970) - todayStart
        try await authorizer.savePoaFlow(grant, fields: [
            "active_generation": "1",
            "active_references": Data("[]".utf8).base64EncodedString(),
            "daily_offset_seconds": String(offset),
            "last_due_epoch_day": String(todayStart - 86_400),
        ])

        final class TrackingPoaTransport: LiveProofOfAgeTransport, @unchecked Sendable {
            private let lock = NSLock()
            var attestCalls = 0
            func exchange(_ request: URLRequest, limit: Int) async throws -> WalletHTTPResponse {
                let nonce = WalletEncoding.base64URL(Data(repeating: 9, count: 32))
                let inner = try CanonicalJSON.encode(["c_nonce": nonce])
                let padded = try BGOWPadV1.encode(
                    inner: inner,
                    exactSize: 16_384,
                    padding: Data(repeating: 0, count: 16_384 - 12 - inner.count)
                )
                return WalletHTTPResponse(
                    status: 200,
                    contentType: "application/json",
                    body: padded,
                    headers: ["Content-Encoding": "bgow-pad-v1", "Cache-Control": "no-store"]
                )
            }
            func attest(runID: String, nonce: String, holders: [LiveHolderKey]) async throws -> (LiveClientAttestation, String) {
                lock.withLock { attestCalls += 1 }
                throw LiveWalletError.unexpectedResponse
            }
        }

        let transport = TrackingPoaTransport()
        let pool = PidBatchPool(lowWaterMark: 0)
        let trust = LivePoaIssuerTrust(plannedTeardown: teardown) { _, _, _, _ in
            throw LiveWalletError.trustRequired
        }
        do {
            _ = try await issueLiveProofOfAge(
                transport,
                authorization: authorizer,
                keys: keys,
                pool: pool,
                grant: grant,
                pidIssuer: "https://pid.bg-open-wallet.test",
                attestationIssuer: "https://attest.bg-open-wallet.test",
                statusOrigin: "https://status.bg-open-wallet.test",
                trust: trust,
                clock: { clockBox.read() },
                trustedTime: { clockBox.read() },
                plannedTeardown: teardown
            )
            Issue.record("Expected daily WIA/KA budget refusal")
        } catch let err as LiveWalletError {
            #expect(err == .authorizationRequired)
        }
        #expect(transport.attestCalls == 0)
        #expect(keys.deletedCount == 30)
    }
}
