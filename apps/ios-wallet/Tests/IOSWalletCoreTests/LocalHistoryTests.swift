import Foundation
import XCTest
@testable import IOSWalletCore

/// BGOW-001.159 regressions for the canonical local-history record contract.
///
/// The Swift half of the same contract the Android core carries, checked the
/// same way. Every record below is written from a producer that actually RAN
/// in this process - the online and proximity presentation clients, the PID
/// issuance client, the proof-of-age epoch client, the synthetic signing
/// client and the purpose-bound hand-off policy - and every non-completion is
/// a state one of those producers really reached, usually by refusing. Four
/// types have no producer anywhere in this core and are written by their
/// explicit caller-composed writers instead; that is stated, not hidden.
///
/// Nothing asserts over source text, and nothing here claims a device, a
/// screen or an Apple-lane qualification.
final class LocalHistoryTests: XCTestCase {
    private let traceTime = "2026-09-21T09:00:00Z"
    /// A TEST-ONLY minimum retention period. Not a profile pin, not a canonical
    /// duration and not an approved active policy: it exists so the boundary
    /// can be exercised in both directions. The core itself states no period at
    /// all, and a store built with `.unknown` requires the warning forever.
    private let testRetentionSeconds: Int64 = 7 * 24 * 3600
    /// A TEST-ONLY authorised capacity policy. No real capacity profile is
    /// pinned anywhere in this repository; this fixture only lets the positive
    /// branch be exercised, and claims no active profile.
    private let testCapacityAuthorization = CapacityDeletionAuthorization.authorized(
        policyLabel: "test-only-capacity-policy"
    )
    /// The one opaque credential type the hidden proof-of-age pool issues.
    private let poolCredentialType = "urn:eudi:age-over-18:1"
    private let registrarURL = "https://rpreg.bg-open-wallet.test/registry"
    private let ageAttribute = DisclosureMinimizer.ageAttribute
    private let ageDocumentType = DisclosureMinimizer.ageDocumentType
    /// The fixed instant the synthetic signing lane already uses.
    private let signingDate = Date(timeIntervalSince1970: 1_777_628_791)
    /// The trusted clock the disclosure cache below is active for.
    private let trustedNow: Int64 = 1_002

    private var traceEpoch: Int64 {
        get throws { try WalletEncoding.utcSecondsToEpoch(traceTime) }
    }

    private func testRetention() throws -> MinimumRetentionPolicy {
        try MinimumRetentionPolicy.pinned(seconds: testRetentionSeconds)
    }

    private func b64(_ seed: Int, _ count: Int) -> String {
        WalletEncoding.base64URL(Data((0..<count).map { UInt8(truncatingIfNeeded: seed + $0) }))
    }

    private func digest(_ value: String) throws -> String {
        WalletEncoding.lowercaseHex(try WalletCrypto.sha256(Data(value.utf8)))
    }

    // MARK: - Parties

    private func relyingParty() -> HistoryParty {
        HistoryParty(
            identifier: "rp-syn-egov-login", partyType: "PUBLIC_SERVICE",
            name: "Synthetic e-government login service - test",
            contact: "support.egov-login.rp.bg-open-wallet.test", country: "BG"
        )
    }

    private func ageVerifier() -> HistoryParty {
        HistoryParty(
            identifier: "rp-syn-age-check", partyType: "PRIVATE_SERVICE",
            name: "Synthetic age-check counter - test",
            contact: "support.age-check.rp.bg-open-wallet.test", country: "BG"
        )
    }

    private func provider() -> HistoryParty {
        HistoryParty(
            identifier: "pid-issuer", partyType: "PID_PROVIDER", name: "BGOW synthetic issuer",
            contact: "pid.bg-open-wallet.test", country: "BG"
        )
    }

    private func authority() -> SupervisingAuthority {
        SupervisingAuthority(
            name: "Synthetic supervisory authority - test", country: "BG",
            contact: "dpa.bg-open-wallet.test"
        )
    }

    // MARK: - Producers

    /// A signed local disclosure cache holding a real value for every claim,
    /// active for `trustedNow`. The text values are what the writers must drop.
    private func disclosureCache(_ claims: some Collection<String>) throws -> LocalDisclosureCache {
        var attributes: [String: DisclosureValue] = [:]
        for name in claims {
            attributes[name] = name == ageAttribute ? .boolean(true) : .text("Synthetic-Value-For-\(name)")
        }
        return try LocalDisclosureCache.issue(
            activationReceipt: PIDPairActivationReceipt(
                issuanceTransactionID: b64(10, 16), runID: b64(11, 16),
                mdocCredentialDigest: try digest("mdoc"), sdJWTCredentialDigest: try digest("sd-jwt"),
                mdocTargetKeyJKT: b64(12, 32), sdJWTTargetKeyJKT: b64(13, 32),
                pairBindingDigest: try digest("pair"), receiptDigest: try digest("receipt"),
                activatedAt: 1_000, expiresAt: 2_000, gateLiftCount: 1
            ),
            signedPolicyDigest: try digest("presentation-policy"), attributes: attributes,
            signingKey: WalletECDSA.generate()
        )
    }

    private func authorizationFor(_ claims: Set<String>, policyDigest: String) throws -> DisclosureAuthorization {
        try DisclosureAuthorization(
            authorizationID: b64(17, 16), policyDigest: policyDigest, chosenAttributes: claims,
            issuedAt: trustedNow - 1, expiresAt: trustedNow + 99, userSelected: true
        )
    }

    /// What an online presentation left behind: its terminal state and output.
    private struct OnlineRun {
        let state: OnlinePresentationState
        let authorization: DisclosureAuthorization
        let minimized: MinimizedDisclosure?
    }

    /// Drives the REAL `OnlinePresentationClient` over a signed OpenID4VP
    /// request. `complete: false` lets the request URI expire instead, which is
    /// how the client itself reaches `.terminated` without a response.
    private func runOnlinePresentation(complete: Bool) throws -> OnlineRun {
        let fixture = try OpenID4VPFixture()
        let jar = try fixture.jar()
        let claims = try fixture.validate(jar).requestedClaims
        let client = OnlinePresentationClient()
        let cache = try disclosureCache(claims)
        let authorization = try authorizationFor(claims, policyDigest: cache.signedPolicyDigest)
        XCTAssertEqual(
            try client.fetch(
                requestURI: fixture.requestURI, invocationClientID: fixture.clientID, jarBytes: jar,
                trust: fixture.trust(), trustedNow: fixture.now
            ).status, .ok
        )
        if !complete {
            // Past the request-URI TTL the client answers gone and terminates.
            // No disclosure was ever authorised, so nothing was presented.
            let late = try client.fetch(
                requestURI: fixture.requestURI, invocationClientID: fixture.clientID, jarBytes: jar,
                trust: fixture.trust(),
                trustedNow: fixture.now + OnlinePresentationClient.requestURITTLSeconds
            )
            XCTAssertEqual(late.status, .gone)
            return OnlineRun(state: try XCTUnwrap(client.state), authorization: authorization, minimized: nil)
        }
        let minimized = try client.authorize(
            cache: cache, requestedAttributes: claims, allowlistedAttributes: claims,
            authorization: authorization, trustedNow: trustedNow
        )
        try client.acceptResponse(presentationDigest: try digest("accepted-online-response"))
        return OnlineRun(state: try XCTUnwrap(client.state), authorization: authorization, minimized: minimized)
    }

    /// What a proximity exchange left behind: its request and device response.
    private struct ProximityRun {
        let request: ProximityPresentationRequest
        let snapshot: ProximityResponseSnapshot?
        let refusal: String?
    }

    /// Drives the REAL `ProximityPresentationClient` over a verified four-key
    /// binding. `complete: false` downgrades the transport, which the client
    /// refuses outright - so there is no response snapshot at all, and the
    /// refusal is the record's causal non-completion reason.
    private func runProximityPresentation(complete: Bool) throws -> ProximityRun {
        let reader = try WalletECDSA.generate()
        let readerChain = try X509SyntheticIssuer.issue(
            publicKey: reader.publicKey, options: SyntheticLeafOptions(purpose: .readerAuth), now: signingDate
        )
        let transcript = Data("ISO_READER_AUTHENTICATION_BYTES_SESSION_TRANSCRIPT_AND_ITEMS_REQUEST".utf8)
        let readerAuthCOSE = try CoseSign1.signDetached(transcript, key: reader)
        let readerBinding = HolderReaderBinding(
            rpID: "rp-syn-age-check", serviceInstanceID: "rp-syn-age-check-v1",
            certificateReference: "reader-leaf-v1", keyPurpose: .readerAuthOnly
        )
        let walletSession = try WalletECDSA.generate()
        let readerSession = try WalletECDSA.generate()
        let device = try WalletECDSA.generate()
        let session = try ProximitySessionBinding(
            walletSessionPublicKey: walletSession.publicKey,
            readerSessionPublicKey: readerSession.publicKey,
            readerLeafCertificate: readerChain.leaf,
            credentialDeviceAuthPublicKey: device.publicKey
        )
        let deviceAuthentication = Data("DeviceAuthentication(SessionTranscript,DocType,DeviceNameSpaces)".utf8)
        let request = ProximityPresentationRequest(
            sessionBinding: session, readerBinding: readerBinding,
            readerAuthenticationBytes: transcript, detachedReaderAuthCoseSign1: readerAuthCOSE,
            readerCertificateChain: readerChain, acceptedRPAccessRoot: readerChain.root,
            deviceAuthenticationBytes: deviceAuthentication,
            transport: complete ? .qrBLEGATT : .nfc,
            documentType: ageDocumentType, namespace: ageDocumentType,
            requestedAttributes: [ageAttribute], intentToRetain: false, roundTrips: 1,
            roundTripMillis: ProximityPresentationClient.maximumRoundTripMillis,
            releaseMillis: ProximityPresentationClient.minimumReleaseMillis,
            requestedDeviceResponseStatus: ProximityPresentationClient.deviceResponseStatus,
            requestedFinalSessionStatus: ProximityPresentationClient.finalSessionStatus
        )
        let pool = try ProofOfAgeGenerationStore(initial: ProofOfAgeGeneration(
            generationID: 1,
            statusReferences: (0..<ProofOfAgeContract.keyCount).map { "status-\($0)" },
            entries: Dictionary(uniqueKeysWithValues: (0..<ProofOfAgeContract.keyCount).map { ($0, .available) })
        ))
        let cache = try disclosureCache([ageAttribute])
        do {
            let snapshot = try ProximityPresentationClient().respond(
                request: request, cache: cache,
                authorization: try authorizationFor([ageAttribute], policyDigest: cache.signedPolicyDigest),
                pool: pool, ordinal: 0, trustedNow: trustedNow, trustedDate: signingDate,
                deviceAuthenticationSigner: DeviceAuthenticationKey(key: device)
            )
            return ProximityRun(request: request, snapshot: snapshot, refusal: nil)
        } catch let error as WalletContractError {
            return ProximityRun(request: request, snapshot: nil, refusal: error.description)
        }
    }

    private func pidTransaction() throws -> PIDAuthorizationTokenTransaction {
        PIDAuthorizationTokenTransaction(
            authorizationRequestID: b64(20, 16), issuanceTransactionID: b64(21, 16), runID: b64(22, 16),
            authorizationBindingDigest: try digest("pid-authorization-binding"),
            wiaDigest: try digest("pid-wia"), accessTokenDigest: try digest("pid-access-token"),
            ordinaryDPoPJKT: b64(30, 32), proofOfAgeFamilyDPoPJKT: b64(60, 32),
            parCount: 1, tokenCount: 1, issuedAt: 1_000, expiresAt: 2_000
        )
    }

    private func pidExchange(
        _ transaction: PIDAuthorizationTokenTransaction, nonceSeed: Int
    ) throws -> PIDCredentialExchange {
        let targetKey = b64(40, 32)
        let nonce = b64(nonceSeed, 32)
        return PIDCredentialExchange(
            format: .mdoc, formatOrdinal: 0, configurationID: "pid_mdoc_v1",
            credentialEndpoint: "https://pid.bg-open-wallet.test/openid4vci/\(transaction.runID)/credential",
            targetKeyJKT: targetKey, cNonce: nonce, kaNonce: nonce, kaTargetKeyJKT: targetKey,
            proofNonce: nonce, proofJWKJKT: targetKey, proofCount: 1,
            wiaDigest: transaction.wiaDigest, accessTokenDigest: transaction.accessTokenDigest,
            credentialDPoPJKT: transaction.ordinaryDPoPJKT, credentialDigest: try digest("pid-credential"),
            credentialCount: 1, usableBeforePairActivation: false, observedAt: 1_100
        )
    }

    /// What one PID submit left behind, as the client's own state reports it.
    private struct PIDRun {
        let before: PIDClientSnapshot
        let after: PIDClientSnapshot
        let exchange: PIDCredentialExchange
    }

    /// Drives the REAL `PIDIssuanceClient`. `complete: false` submits an
    /// authenticated invalid-nonce outcome, which the client records as a
    /// recovery WITHOUT holding a credential - so the delta is zero.
    private func runPIDIssuance(complete: Bool) throws -> PIDRun {
        let transaction = try pidTransaction()
        let client = try PIDIssuanceClient(transaction: transaction)
        let exchange = try pidExchange(transaction, nonceSeed: 50)
        let before = client.snapshot()
        try client.submit(exchange, outcome: complete ? .success : .authenticatedInvalidNonceNoSideEffects)
        return PIDRun(before: before, after: client.snapshot(), exchange: exchange)
    }

    /// The same client after an invalid-nonce recovery: the retry re-issues the
    /// SAME still-unissued credential, so what completes is the original
    /// issuance.
    private func runPIDIssuanceAfterRecovery() throws -> PIDRun {
        let transaction = try pidTransaction()
        let client = try PIDIssuanceClient(transaction: transaction)
        try client.submit(
            try pidExchange(transaction, nonceSeed: 50), outcome: .authenticatedInvalidNonceNoSideEffects
        )
        let recovered = try pidExchange(transaction, nonceSeed: 90)
        let before = client.snapshot()
        try client.submit(recovered, outcome: .success)
        return PIDRun(before: before, after: client.snapshot(), exchange: recovered)
    }

    private func poaTargetKeys() -> [ProofOfAgeTargetKey] {
        (0..<ProofOfAgeContract.keyCount).map { ProofOfAgeTargetKey(ordinal: $0, jkt: b64(70 + $0, 32)) }
    }

    private func poaExchange(
        _ leg: ProofOfAgeLeg, _ keys: [ProofOfAgeTargetKey], remaining: Int64
    ) throws -> ProofOfAgeExchange {
        let batch = leg == .svcAttestCredential
        return ProofOfAgeExchange(
            leg: leg, epochID: b64(23, 16), runID: b64(24, 16), dedicatedFamilyDPoPJKT: b64(61, 32),
            orderedTargetKeys: keys, remainingSeconds: remaining,
            requestBody: batch ? Data((0..<ProofOfAgeContract.batchRequestBytes).map { UInt8($0 % 251) }) : Data(),
            responseBody: batch ? Data((0..<ProofOfAgeContract.batchResponseBytes).map { UInt8($0 % 241) }) : Data(),
            bindingDigest: try digest("poa-\(leg)")
        )
    }

    /// Drives the REAL `ProofOfAgeEpochClient` through the approved hidden
    /// pool's own initial epoch.
    ///
    /// `complete: false` stops BEFORE the credential leg: the epoch is
    /// genuinely uncommitted and still holds the target keys it asked for, so
    /// it is the PRECREDENTIAL non-completion - a request stated but never
    /// sent. It is kept distinct from
    /// `runProofOfAgeEpochRetiredAfterInvalidNonce()`, which does send the real
    /// batch request and then loses its keys.
    private func runProofOfAgeEpoch(complete: Bool) throws -> ProofOfAgeEpochSnapshot {
        let keys = poaTargetKeys()
        let material = EphemeralProtocolSecrets(material: (0..<ProofOfAgeContract.keyCount).map { ordinal in
            Data((0..<32).map { UInt8(truncatingIfNeeded: ordinal + $0 + 1) })
        })
        let client = try ProofOfAgeEpochClient(
            kind: .initial, epochID: b64(23, 16), runID: b64(24, 16),
            ordinaryDPoPJKT: b64(31, 32), dedicatedFamilyDPoPJKT: b64(61, 32),
            initialTargetKeys: keys, initialTargetKeyMaterial: material, startRemainingSeconds: 1_000
        )
        for (index, leg) in ProofOfAgeContract.initialLegs.enumerated() {
            let gate = ProofOfAgeContract.initialRemainingTimeGates[index]
            if !complete, leg == .svcAttestCredential {
                return client.snapshot()
            }
            try client.submit(try poaExchange(leg, keys, remaining: gate), outcome: .success, monotonicNow: 10)
        }
        return client.snapshot()
    }

    /// What an epoch left behind once its keys were cleaned up: its own
    /// snapshot, the credential-batch exchange that really went out beforehand,
    /// and how much key material the epoch still retains afterwards. The last
    /// two exist so the tests can see the REAL request and the REAL destruction
    /// rather than take either on trust.
    private struct ProofOfAgeEpochProbe {
        let snapshot: ProofOfAgeEpochSnapshot
        let submittedRequest: ProofOfAgeExchange
        let retainedMaterialCount: Int
    }

    /// The same epoch stopped at an AUTHENTICATED invalid nonce on the
    /// credential leg. The 30-key batch request really is built, validated
    /// against the epoch's ordered keys and submitted BEFORE the outcome is
    /// known; the failure then retires those keys and destroys their material.
    /// So this epoch did ask for a full batch and receive none of it, and it
    /// holds no keys afterwards - which is exactly the state in which live
    /// inventory and the operation's own request size have to disagree.
    private func runProofOfAgeEpochRetiredAfterInvalidNonce() throws -> ProofOfAgeEpochProbe {
        let keys = poaTargetKeys()
        let material = EphemeralProtocolSecrets(material: (0..<ProofOfAgeContract.keyCount).map { ordinal in
            Data((0..<32).map { UInt8(truncatingIfNeeded: ordinal + $0 + 1) })
        })
        let client = try ProofOfAgeEpochClient(
            kind: .initial, epochID: b64(23, 16), runID: b64(24, 16),
            ordinaryDPoPJKT: b64(31, 32), dedicatedFamilyDPoPJKT: b64(61, 32),
            initialTargetKeys: keys, initialTargetKeyMaterial: material, startRemainingSeconds: 1_000
        )
        for (index, leg) in ProofOfAgeContract.initialLegs.enumerated() {
            let exchange = try poaExchange(leg, keys, remaining: ProofOfAgeContract.initialRemainingTimeGates[index])
            if leg == .svcAttestCredential {
                try client.submit(exchange, outcome: .authenticatedInvalidNonceNoSideEffects, monotonicNow: 10)
                return ProofOfAgeEpochProbe(
                    snapshot: client.snapshot(), submittedRequest: exchange,
                    retainedMaterialCount: material.retainedMaterialCount
                )
            }
            try client.submit(exchange, outcome: .success, monotonicNow: 10)
        }
        throw WalletContractError.rejected("the retired proof-of-age probe never reached the credential leg")
    }

    /// An epoch that COMMITTED its batch and is afterwards cancelled at the
    /// real fail-closed boundary. `FlowSafetyBoundary.execute` calls
    /// `failClosed()` on a cancelled attempt, which tears the epoch down and
    /// empties its live inventory - after the credentials were already issued.
    /// The local operation finished; only its keys are gone.
    private func runProofOfAgeEpochCancelledAfterCommit() throws -> ProofOfAgeEpochProbe {
        let keys = poaTargetKeys()
        let material = EphemeralProtocolSecrets(material: (0..<ProofOfAgeContract.keyCount).map { ordinal in
            Data((0..<32).map { UInt8(truncatingIfNeeded: ordinal + $0 + 1) })
        })
        let client = try ProofOfAgeEpochClient(
            kind: .initial, epochID: b64(23, 16), runID: b64(24, 16),
            ordinaryDPoPJKT: b64(31, 32), dedicatedFamilyDPoPJKT: b64(61, 32),
            initialTargetKeys: keys, initialTargetKeyMaterial: material, startRemainingSeconds: 1_000
        )
        var credentialExchange: ProofOfAgeExchange?
        for (index, leg) in ProofOfAgeContract.initialLegs.enumerated() {
            let exchange = try poaExchange(leg, keys, remaining: ProofOfAgeContract.initialRemainingTimeGates[index])
            if leg == .svcAttestCredential { credentialExchange = exchange }
            try client.submit(exchange, outcome: .success, monotonicNow: 10)
        }
        guard client.snapshot().state == .committed else {
            throw WalletContractError.rejected(
                "the cancellation probe never committed, so it cannot observe a completed operation surviving cleanup"
            )
        }
        let cancelled = FlowSafetyBoundary.execute(
            attempt: FailClosedAttempt(
                route: "SVC_ATTEST_POA_CREDENTIAL", crashFree: true, unexpired: true,
                notCancelled: false, freshRequest: true, bindingMatches: true, stateCoherent: true,
                remainingSeconds: 300, requiredRemainingSeconds: 150
            ),
            epoch: client
        )
        guard !cancelled.accepted, cancelled.reason == "cancellation" else {
            throw WalletContractError.rejected("the fail-closed boundary did not actually cancel the committed epoch")
        }
        guard let credentialExchange else {
            throw WalletContractError.rejected("the cancellation probe never submitted a credential request")
        }
        return ProofOfAgeEpochProbe(
            snapshot: client.snapshot(), submittedRequest: credentialExchange,
            retainedMaterialCount: material.retainedMaterialCount
        )
    }

    /// What a synthetic signing attempt left behind: its state and its receipt.
    private struct SigningRun {
        let state: SyntheticSigningState
        let receipt: SyntheticSigningReceipt?
        let refusal: String?
    }

    /// Drives the REAL `SyntheticDeviceSigningClient` all the way to a signed
    /// PDF. `complete: false` then asks it to finalise a revoked validation,
    /// which the client refuses - leaving a signed document that never became a
    /// receipt.
    private func runSyntheticSigning(complete: Bool) throws -> SigningRun {
        let adapter = try SyntheticOpaqueKeyAdapter(profile: .synthetic)
        let client = try SyntheticDeviceSigningClient(
            manifest: KeyLaneManifest(signatureVerified: true, selectedLanes: [.syntheticOpaque], profile: .synthetic),
            synthetic: adapter, physical: nil, now: { self.signingDate }
        )
        let stage = try client.stage(
            keyID: "document-signing-key", csrDER: Data("synthetic-pkcs10-csr-der".utf8),
            requestID: b64(25, 16), runID: b64(26, 16),
            challenge: try SyntheticSigningChallenge(value: b64(27, 32), issuedAt: 1_000, expiresAt: 1_300),
            trustedNow: 1_001
        )
        try client.acceptCertificate(try X509SyntheticIssuer.issue(
            publicKey: try WalletECDSA.publicKey(fromSPKI: try client.publicKeySPKI()),
            options: SyntheticLeafOptions(purpose: .documentSigning), now: signingDate
        ))
        _ = try client.signPDF(
            handle: stage.handle,
            freshAuthorization: try adapter.freshAuthorization(for: stage.handle, operation: "SIGN", sequence: 2),
            pdfBytes: minimalPDF()
        )
        if !complete {
            do {
                _ = try client.finalize(.invalidRevoked)
                XCTFail("a revoked validation was accepted as a successful signing")
            } catch let error as WalletContractError {
                return SigningRun(state: client.state, receipt: nil, refusal: error.description)
            }
        }
        // The receipt first: the client's state only becomes `.finalized` once
        // `finalize` has actually run.
        let receipt = try client.finalize(.valid)
        return SigningRun(state: client.state, receipt: receipt, refusal: nil)
    }

    private func minimalPDF() -> Data {
        let header = "%PDF-1.7\n%synthetic\n"
        let object1 = "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
        let object2 = "2 0 obj\n<< /Type /Pages /Count 0 /Kids [] >>\nendobj\n"
        let offset1 = header.utf8.count
        let offset2 = (header + object1).utf8.count
        let xrefOffset = (header + object1 + object2).utf8.count
        return Data((
            header + object1 + object2 + "xref\n0 3\n0000000000 65535 f \n" +
                String(format: "%010d", offset1) + " 00000 n \n" +
                String(format: "%010d", offset2) + " 00000 n \n" +
                "trailer\n<< /Size 3 /Root 1 0 R >>\nstartxref\n\(xrefOffset)\n%%EOF\n"
        ).utf8)
    }

    /// Drives the REAL `PurposeBoundHandoffPolicy`: admit, then advance the
    /// transport. `complete: false` advances to a final transport failure.
    private func runRightsHandoff(complete: Bool) throws -> PurposeBoundHandoffReceipt {
        let policy = PurposeBoundHandoffPolicy()
        let admitted = try policy.admit(PurposeBoundHandoffRequest(
            channel: .controllerRights, purpose: .controllerRightsAction,
            authority: "rights.bg-open-wallet.test", oneTimeReference: b64(28, 16),
            selectedScope: ["action", "controller_reference"]
        ))
        XCTAssertEqual(admitted.transportState, .queued)
        return try policy.advanceTransport(admitted, to: complete ? .handedOff : .failedFinal)
    }

    /// The same policy, stopped one step earlier: `admit` and nothing else. The
    /// receipt is genuinely still queued, which is the state the truthfulness
    /// of `completed` turns on.
    private func runQueuedRightsHandoff() throws -> PurposeBoundHandoffReceipt {
        let admitted = try PurposeBoundHandoffPolicy().admit(PurposeBoundHandoffRequest(
            channel: .controllerRights, purpose: .controllerRightsAction,
            authority: "rights.bg-open-wallet.test", oneTimeReference: b64(29, 16),
            selectedScope: ["action", "controller_reference"]
        ))
        XCTAssertEqual(
            admitted.transportState, .queued,
            "the hand-off probe did not actually observe a queued transport"
        )
        return admitted
    }

    // MARK: - Records, each written from one of the runs above

    private func onlinePresentationRecord(_ identifier: String, complete: Bool) throws -> LocalHistoryRecord {
        let run = try runOnlinePresentation(complete: complete)
        return LocalHistoryWriters.onlinePresentation(
            transactionIdentifier: identifier, time: traceTime, state: run.state,
            authorization: run.authorization, minimized: run.minimized,
            relyingParty: relyingParty(), intermediary: nil, registrarURL: registrarURL,
            intendedPurposes: ["SYNTHETIC_EGOV_ACCOUNT_LOGIN"],
            privacyPolicyReferences: ["https://egov-login.rp.bg-open-wallet.test/privacy"],
            supervisingAuthority: authority(), credentialTypes: ["urn:eudi:pid:1"],
            nonCompletionReason: complete ? nil : "REQUEST_URI_EXPIRED_BEFORE_RESPONSE"
        )
    }

    private func proximityPresentationRecord(
        _ identifier: String, complete: Bool, intermediary: HistoryIntermediary? = nil
    ) throws -> LocalHistoryRecord {
        let run = try runProximityPresentation(complete: complete)
        return LocalHistoryWriters.proximityPresentation(
            transactionIdentifier: identifier, time: traceTime, request: run.request,
            snapshot: run.snapshot, relyingParty: ageVerifier(), intermediary: intermediary,
            registrarURL: registrarURL, intendedPurposes: ["SYNTHETIC_AGE_CHECK"],
            privacyPolicyReferences: ["https://age-check.rp.bg-open-wallet.test/privacy"],
            supervisingAuthority: authority(),
            nonCompletionReason: complete ? nil : "PROXIMITY_TRANSPORT_REFUSED"
        )
    }

    private func signingRecord(_ identifier: String, complete: Bool) throws -> LocalHistoryRecord {
        let run = try runSyntheticSigning(complete: complete)
        let unfinalisedDigest = try digest("unfinalised-document")
        return LocalHistoryWriters.signingSealing(
            transactionIdentifier: identifier, time: traceTime, state: run.state, receipt: run.receipt,
            provider: provider(), signingTransactionIdentifier: "signing-transaction-01",
            certificateIdentifier: "synthetic-test-certificate-01",
            dtbsrDigest: run.receipt?.signedDocumentDigest ?? unfinalisedDigest,
            fileIdentifier: "document-01", fileName: "synthetic-document.pdf", fileSizeBytes: 4096,
            testCertificateReference: "synthetic-test-chain-01",
            testCertificateStatus: .accepted,
            nonCompletionReason: complete ? nil : "VALIDATION_NOT_VALID_BEFORE_FINALIZATION"
        )
    }

    private func deletionRequestRecord(
        _ identifier: String, receipt: PurposeBoundHandoffReceipt, reason: String?
    ) -> LocalHistoryRecord {
        LocalHistoryWriters.dataDeletionRequest(
            transactionIdentifier: identifier, time: traceTime, receipt: receipt,
            claimIdentifiers: ["family_name", "given_name"],
            relyingPartyIdentifier: "rp-syn-egov-login",
            relyingPartyName: "Synthetic e-government login service - test",
            destinationChannel: .email,
            destinationContact: "rights@rights.egov-login.rp.bg-open-wallet.test",
            nonCompletionReason: reason
        )
    }

    private func deletionRequestRecord(_ identifier: String, complete: Bool) throws -> LocalHistoryRecord {
        deletionRequestRecord(
            identifier, receipt: try runRightsHandoff(complete: complete),
            reason: complete ? nil : "TRANSPORT_FAILED_FINAL"
        )
    }

    private func pidIssuanceRecord(
        _ identifier: String, complete: Bool, run: PIDRun? = nil
    ) throws -> LocalHistoryRecord {
        let actual: PIDRun
        if let run { actual = run } else { actual = try runPIDIssuance(complete: complete) }
        return try LocalHistoryWriters.credentialIssuance(
            transactionIdentifier: identifier, time: traceTime, before: actual.before, after: actual.after,
            exchange: actual.exchange, provider: provider(), registrarURL: registrarURL,
            userTriggered: true,
            nonCompletionReason: complete ? nil : "AUTHENTICATED_INVALID_NONCE_NO_SIDE_EFFECTS"
        )
    }

    private func proofOfAgeIssuanceRecord(_ identifier: String, complete: Bool) throws -> LocalHistoryRecord {
        try LocalHistoryWriters.proofOfAgeIssuance(
            transactionIdentifier: identifier, time: traceTime,
            epoch: try runProofOfAgeEpoch(complete: complete),
            credentialType: poolCredentialType, provider: provider(), registrarURL: registrarURL,
            nonCompletionReason: complete ? nil : "EPOCH_NOT_YET_COMMITTED"
        )
    }

    /// Caller-composed: no core in this repository initiates a DPA report.
    private func dpaReportRecord(
        _ identifier: String, dispatch: LocalDispatchState = .handedOff, reason: String? = nil
    ) -> LocalHistoryRecord {
        LocalHistoryWriters.dpaReport(
            transactionIdentifier: identifier, time: traceTime,
            authorityName: "Synthetic supervisory authority - test", authorityCountry: "BG",
            channel: .web, initiationTarget: "https://dpa.bg-open-wallet.test/report",
            subjectRelyingPartyIdentifier: "rp-syn-egov-login", subjectIntermediaryIdentifier: nil,
            requestedClaimIdentifiers: ["family_name", "given_name"], dispatch: dispatch,
            recipientAcknowledgementReference: nil, nonCompletionReason: reason
        )
    }

    /// Caller-composed: neither core performs a reissuance.
    private func reissuanceRecord(
        _ identifier: String, completed: Bool, reason: String? = nil
    ) throws -> LocalHistoryRecord {
        try LocalHistoryWriters.credentialReissuance(
            transactionIdentifier: identifier, time: traceTime, completed: completed, provider: provider(),
            requestedCount: 1, issuedCount: completed ? 1 : 0,
            requestedCredentialTypes: ["pid_mdoc_v1"],
            issuedCredentialTypes: completed ? ["pid_mdoc_v1"] : [],
            userTriggered: true, registrarURL: registrarURL, nonCompletionReason: reason
        )
    }

    /// Caller-composed: this core holds no credential store to delete from.
    private func credentialDeletionRecord(
        _ identifier: String, completed: Bool = true, reason: String? = nil
    ) -> LocalHistoryRecord {
        LocalHistoryWriters.credentialDeletion(
            transactionIdentifier: identifier, time: traceTime, completed: completed,
            credentialType: "urn:eudi:pid:1", issuerIdentifier: "pid-issuer",
            issuerName: "BGOW synthetic issuer", nonCompletionReason: reason
        )
    }

    /// Caller-composed: a project event with no pinned type.
    private func otherRecord(
        _ identifier: String,
        description: String = "synthetic project event without a pinned type",
        fields: [String: String] = ["project_event": "core-demonstration"],
        completed: Bool = true, reason: String? = nil
    ) -> LocalHistoryRecord {
        LocalHistoryWriters.otherTransaction(
            transactionIdentifier: identifier, time: traceTime, completed: completed,
            description: description, projectFields: fields, nonCompletionReason: reason
        )
    }

    /// Every supported type, once from a completed operation.
    private func completedRecords() throws -> [LocalHistoryRecord] {
        [
            try onlinePresentationRecord("presentation-online-completed", complete: true),
            try proximityPresentationRecord("presentation-proximity-completed", complete: true),
            try signingRecord("signing-completed", complete: true),
            try deletionRequestRecord("deletion-request-completed", complete: true),
            dpaReportRecord("dpa-report-completed"),
            try pidIssuanceRecord("issuance-pid-completed", complete: true),
            try proofOfAgeIssuanceRecord("issuance-poa-completed", complete: true),
            try reissuanceRecord("reissuance-completed", completed: true),
            credentialDeletionRecord("credential-deletion-completed"),
            otherRecord("other-completed"),
        ]
    }

    /// Every supported type, once from an operation that did not complete.
    private func notCompletedRecords() throws -> [LocalHistoryRecord] {
        [
            try onlinePresentationRecord("presentation-online-not-completed", complete: false),
            try proximityPresentationRecord("presentation-proximity-not-completed", complete: false),
            try signingRecord("signing-not-completed", complete: false),
            try deletionRequestRecord("deletion-request-not-completed", complete: false),
            dpaReportRecord("dpa-report-not-completed", dispatch: .cancelled, reason: "USER_CANCELLED_INITIATION"),
            try pidIssuanceRecord("issuance-pid-not-completed", complete: false),
            try proofOfAgeIssuanceRecord("issuance-poa-not-completed", complete: false),
            try reissuanceRecord("reissuance-not-completed", completed: false, reason: "PROVIDER_REFUSED_REISSUANCE"),
            credentialDeletionRecord("credential-deletion-not-completed", completed: false, reason: "LOCAL_STORE_BUSY"),
            otherRecord("other-not-completed", completed: false, reason: "PROJECT_EVENT_ABORTED"),
        ]
    }

    private func expectRejection(_ fragment: String, _ block: () throws -> Void) {
        do {
            try block()
            XCTFail("expected a refusal containing \(fragment)")
        } catch let error as WalletContractError {
            XCTAssertTrue(
                error.description.contains(fragment),
                "expected \(fragment), got \(error.description)"
            )
        } catch {
            XCTFail("expected a contract refusal, got \(error)")
        }
    }

    private func presentationPayload(_ record: LocalHistoryRecord) throws -> PresentationPayload {
        guard case let .presentation(payload) = record.payload else {
            throw WalletContractError.rejected("not a presentation record")
        }
        return payload
    }

    private func issuancePayload(_ record: LocalHistoryRecord) throws -> CredentialIssuancePayload {
        guard case let .credentialIssuance(payload) = record.payload else {
            throw WalletContractError.rejected("not an issuance record")
        }
        return payload
    }

    private func signingPayload(_ record: LocalHistoryRecord) throws -> SigningSealingPayload {
        guard case let .signingSealing(payload) = record.payload else {
            throw WalletContractError.rejected("not a signing record")
        }
        return payload
    }

    private func withPresentation(
        _ record: LocalHistoryRecord, _ edit: (PresentationPayload) -> PresentationPayload
    ) throws -> LocalHistoryRecord {
        LocalHistoryRecord(envelope: record.envelope, payload: .presentation(edit(try presentationPayload(record))))
    }

    private func replacingPresentation(
        _ payload: PresentationPayload,
        credentialTypes: [String]? = nil, registrarURL: String? = nil,
        requested: [String]? = nil, presented: [String]? = nil,
        intermediaryPresent: Bool? = nil, reason: String?? = nil
    ) -> PresentationPayload {
        PresentationPayload(
            relyingParty: payload.relyingParty,
            intermediaryPresent: intermediaryPresent ?? payload.intermediaryPresent,
            intermediary: payload.intermediary,
            registrarURL: registrarURL ?? payload.registrarURL,
            intendedPurposes: payload.intendedPurposes,
            privacyPolicyReferences: payload.privacyPolicyReferences,
            supervisingAuthority: payload.supervisingAuthority,
            credentialTypes: credentialTypes ?? payload.credentialTypes,
            requestedClaimIdentifiers: requested ?? payload.requestedClaimIdentifiers,
            presentedClaimIdentifiers: presented ?? payload.presentedClaimIdentifiers,
            nonCompletionReason: reason ?? payload.nonCompletionReason
        )
    }

    private func replacingSigning(
        _ payload: SigningSealingPayload,
        marker: String? = nil, reference: String? = nil,
        certificateIdentifier: String? = nil, dropOptionalFileMetadata: Bool = false,
        fileName: String? = nil, fileIdentifier: String? = nil
    ) -> SigningSealingPayload {
        SigningSealingPayload(
            provider: payload.provider,
            signingTransactionIdentifier: payload.signingTransactionIdentifier,
            certificateIdentifier: certificateIdentifier ?? payload.certificateIdentifier,
            dtbsrDigest: payload.dtbsrDigest,
            fileIdentifier: dropOptionalFileMetadata ? nil : (fileIdentifier ?? payload.fileIdentifier),
            fileName: dropOptionalFileMetadata ? nil : (fileName ?? payload.fileName),
            fileSizeBytes: dropOptionalFileMetadata ? nil : payload.fileSizeBytes,
            syntheticMarker: marker ?? payload.syntheticMarker,
            testCertificateReference: reference ?? payload.testCertificateReference,
            testCertificateStatus: payload.testCertificateStatus,
            finalValidationOutcome: payload.finalValidationOutcome,
            nonCompletionReason: payload.nonCompletionReason
        )
    }

    // MARK: - AC1

    func test159AC1EverySupportedTypeRecordsCompletedAndNotCompleted() throws {
        let store = LocalHistoryStore(minimumRetention: try testRetention())
        for record in try completedRecords() { try store.write(record) }
        for record in try notCompletedRecords() { try store.write(record) }
        XCTAssertEqual(store.count(), 20)
        let byType = Dictionary(grouping: store.records(), by: { $0.envelope.transactionType })
        XCTAssertEqual(Set(byType.keys), Set(TransactionType.allCases))
        for (type, records) in byType {
            XCTAssertEqual(
                Set(records.map(\.envelope.transactionResult)), Set(TransactionResult.allCases),
                "\(type.rawValue) is missing a completed or a non-completed record"
            )
        }
        // Both presentation channels really were exercised.
        let proximity = try presentationPayload(try XCTUnwrap(store.record("presentation-proximity-completed")))
        XCTAssertEqual(proximity.credentialTypes, [ageDocumentType])
        XCTAssertEqual(proximity.presentedClaimIdentifiers, [ageAttribute])
        let online = try presentationPayload(try XCTUnwrap(store.record("presentation-online-completed")))
        XCTAssertEqual(online.credentialTypes, ["urn:eudi:pid:1"])
        XCTAssertGreaterThan(online.presentedClaimIdentifiers.count, 1)
        // A refused proximity exchange returned no device response, so the
        // record must say that nothing was presented - the reader's request is
        // what was ASKED for, never a substitute for what left the wallet.
        let refused = try presentationPayload(
            try XCTUnwrap(store.record("presentation-proximity-not-completed"))
        )
        XCTAssertEqual(refused.requestedClaimIdentifiers, [ageAttribute])
        XCTAssertTrue(
            refused.presentedClaimIdentifiers.isEmpty, "a refused proximity exchange recorded a disclosure"
        )
        // Completed is the local operation only: a hand-off that reached the
        // transport still records its dispatch state separately.
        guard case let .dataDeletionRequest(handed) = store.record("deletion-request-completed")?.payload else {
            return XCTFail("the hand-off record is missing")
        }
        XCTAssertEqual(handed.localDispatchState, .handedOff)
        XCTAssertEqual(store.record("deletion-request-completed")?.envelope.transactionResult, .completed)
    }

    func test159AC1SyntheticSigningKeepsClosedTypedAssuranceWithNoProseClaim() throws {
        let record = try signingRecord("signing-typed", complete: true)
        let payload = try signingPayload(record)
        XCTAssertEqual(payload.syntheticMarker, syntheticSigningMarker)
        XCTAssertEqual(payload.finalValidationOutcome, .valid)
        XCTAssertEqual(payload.testCertificateStatus, .accepted)
        // The assurance surface is closed: every representable status names the
        // synthetic test lane, so a legal-effect claim is not a value this
        // record HAS, rather than one that gets filtered out afterwards.
        XCTAssertTrue(SyntheticTestCertificateStatus.allCases.allSatisfy { $0.rawValue.hasPrefix("SYNTHETIC_TEST_") })
        XCTAssertEqual(
            Set(TypedValidationResult.allCases.map(HistoryProjection.validationToken)),
            ["VALID", "INVALID", "INDETERMINATE", "INVALID_REVOKED"]
        )
        expectRejection("SIGNING_MARKER_DRIFT") {
            try LocalHistoryFieldOracle.verify(LocalHistoryRecord(
                envelope: record.envelope,
                payload: .signingSealing(self.replacingSigning(payload, marker: "QUALIFIED"))
            ))
        }
        // The one free field left on the assurance path is pinned to an opaque
        // token shape, so prose cannot be written into it at all.
        expectRejection("NON_OPAQUE_TEST_CERTIFICATE_REFERENCE") {
            try LocalHistoryFieldOracle.verify(LocalHistoryRecord(
                envelope: record.envelope,
                payload: .signingSealing(
                    self.replacingSigning(payload, reference: "AdES equivalent, legal effect")
                )
            ))
        }
        // A token with a trailing newline is not an opaque token; the
        // full-range match is what makes this core agree with Kotlin.
        expectRejection("NON_OPAQUE_TEST_CERTIFICATE_REFERENCE") {
            try LocalHistoryFieldOracle.verify(LocalHistoryRecord(
                envelope: record.envelope,
                payload: .signingSealing(
                    self.replacingSigning(payload, reference: "synthetic-test-chain-01\n")
                )
            ))
        }
        // Ordinary file metadata is NOT an assurance claim and is not refused,
        // even when the document happens to be named after a qualified
        // decision. The old prose scan rejected exactly this.
        XCTAssertNoThrow(try LocalHistoryFieldOracle.verify(LocalHistoryRecord(
            envelope: record.envelope,
            payload: .signingSealing(replacingSigning(
                payload, fileName: "notice-of-qualified-electronic-decision.pdf",
                fileIdentifier: "AdES-archive-reference-2026"
            ))
        )))
    }

    // MARK: - AC2

    func test159AC2PresentationSeparatesRequestedFromPresentedAndStoresNoValue() throws {
        let record = try onlinePresentationRecord("presentation-values", complete: true)
        let payload = try presentationPayload(record)
        let bytes = String(decoding: try HistoryProjection.canonicalBytes(record), as: UTF8.self)
        // The privacy assertion comes first here too, matching the Kotlin
        // core's ordering: the minimised disclosure this record was written
        // from holds a real value for every claim, and none of them may appear
        // in the record.
        XCTAssertFalse(payload.requestedClaimIdentifiers.isEmpty, "the record recorded no requested claim at all")
        for name in payload.requestedClaimIdentifiers {
            XCTAssertFalse(bytes.contains("Synthetic-Value-For-\(name)"), "an attribute value reached the record")
        }
        XCTAssertEqual(
            payload.requestedClaimIdentifiers, payload.requestedClaimIdentifiers.sorted(),
            "requested claim identifiers are not in canonical order"
        )
        XCTAssertEqual(
            payload.presentedClaimIdentifiers, payload.requestedClaimIdentifiers,
            "presented identifiers diverged from the authorised request"
        )
        // The same property on the proximity side, whose snapshot also holds
        // what was disclosed.
        let proximityRecord = try proximityPresentationRecord("presentation-proximity-values", complete: true)
        let proximity = try presentationPayload(proximityRecord)
        let proximityBytes = String(decoding: try HistoryProjection.canonicalBytes(proximityRecord), as: UTF8.self)
        XCTAssertFalse(
            proximityBytes.contains("Synthetic-Value-For-"), "an attribute value reached the proximity record"
        )
        XCTAssertEqual(proximity.requestedClaimIdentifiers, [ageAttribute])
        XCTAssertEqual(proximity.presentedClaimIdentifiers, [ageAttribute])
        expectRejection("FORBIDDEN_ATTRIBUTE_VALUE") {
            try LocalHistoryFieldOracle.verify(LocalHistoryRecord(
                envelope: record.envelope,
                payload: .presentation(self.replacingPresentation(payload, presented: ["Synthetic-Family-Name"]))
            ))
        }
        expectRejection("FORBIDDEN_ATTRIBUTE_VALUE") {
            try LocalHistoryFieldOracle.verify(LocalHistoryRecord(
                envelope: record.envelope,
                payload: .presentation(self.replacingPresentation(payload, requested: ["1990-02-03"]))
            ))
        }
        // An identifier with a trailing newline is not an identifier. Swift's
        // `range(of:options:.regularExpression)` would otherwise admit it,
        // because `$` also matches before one final line terminator; the
        // full-range match is what makes this core agree with Kotlin.
        expectRejection("FORBIDDEN_ATTRIBUTE_VALUE") {
            try LocalHistoryFieldOracle.verify(LocalHistoryRecord(
                envelope: record.envelope,
                payload: .presentation(self.replacingPresentation(payload, presented: ["family_name\n"]))
            ))
        }
    }

    func test159AC2EveryNotCompletedRecordCarriesItsCausalReason() throws {
        for record in try notCompletedRecords() {
            XCTAssertFalse(
                (record.payload.nonCompletionReason ?? "").isEmpty,
                "\(record.envelope.transactionType.rawValue) lost its non-completion cause"
            )
        }
        for record in try completedRecords() {
            XCTAssertNil(
                record.payload.nonCompletionReason,
                "\(record.envelope.transactionType.rawValue) completed with a cause attached"
            )
        }
        // The producers really did refuse: a downgraded proximity transport and
        // a revoked signing validation each returned a refusal of their own.
        XCTAssertTrue(
            try XCTUnwrap(runProximityPresentation(complete: false).refusal).contains("transport downgrade")
        )
        XCTAssertTrue(try XCTUnwrap(runSyntheticSigning(complete: false).refusal).contains("VALID"))
        let online = try runOnlinePresentation(complete: false)
        XCTAssertEqual(online.state, .terminated)
        XCTAssertNil(online.minimized)

        let terminated = LocalHistoryWriters.onlinePresentation(
            transactionIdentifier: "presentation-missing-cause", time: traceTime, state: online.state,
            authorization: online.authorization, minimized: nil, relyingParty: relyingParty(),
            intermediary: nil, registrarURL: registrarURL,
            intendedPurposes: ["SYNTHETIC_EGOV_ACCOUNT_LOGIN"],
            privacyPolicyReferences: ["https://egov-login.rp.bg-open-wallet.test/privacy"],
            supervisingAuthority: authority(), credentialTypes: ["urn:eudi:pid:1"], nonCompletionReason: nil
        )
        expectRejection("MISSING_NON_COMPLETION_REASON") { try LocalHistoryFieldOracle.verify(terminated) }
        let completed = try onlinePresentationRecord("presentation-spurious-cause", complete: true)
        let completedPayload = try presentationPayload(completed)
        expectRejection("COMPLETED_CARRIES_A_CAUSE") {
            try LocalHistoryFieldOracle.verify(LocalHistoryRecord(
                envelope: completed.envelope,
                payload: .presentation(self.replacingPresentation(completedPayload, reason: .some("spurious")))
            ))
        }
    }

    // MARK: - AC3

    func test159AC3OracleRejectsAMissingMandatoryFieldForEverySupportedType() throws {
        let presentation = try onlinePresentationRecord("presentation-missing-field", complete: true)
        let presentationPayloadValue = try presentationPayload(presentation)
        expectRejection("EMPTY_MANDATORY_FIELD") {
            try LocalHistoryFieldOracle.verify(LocalHistoryRecord(
                envelope: presentation.envelope,
                payload: .presentation(self.replacingPresentation(presentationPayloadValue, registrarURL: ""))
            ))
        }
        let signing = try signingRecord("signing-missing-field", complete: true)
        let signingPayloadValue = try signingPayload(signing)
        expectRejection("EMPTY_MANDATORY_FIELD") {
            try LocalHistoryFieldOracle.verify(LocalHistoryRecord(
                envelope: signing.envelope,
                payload: .signingSealing(self.replacingSigning(signingPayloadValue, certificateIdentifier: " "))
            ))
        }
        let request = try deletionRequestRecord("deletion-request-missing-field", complete: true)
        guard case let .dataDeletionRequest(requestPayload) = request.payload else { return XCTFail("wrong payload") }
        expectRejection("EMPTY_MANDATORY_FIELD") {
            try LocalHistoryFieldOracle.verify(LocalHistoryRecord(
                envelope: request.envelope,
                payload: .dataDeletionRequest(DataDeletionRequestPayload(
                    relyingPartyIdentifier: requestPayload.relyingPartyIdentifier,
                    relyingPartyName: requestPayload.relyingPartyName, claimIdentifiers: [],
                    destinationChannel: requestPayload.destinationChannel,
                    destinationContact: requestPayload.destinationContact,
                    localDispatchState: requestPayload.localDispatchState,
                    nonCompletionReason: requestPayload.nonCompletionReason
                ))
            ))
        }
        let report = dpaReportRecord("dpa-report-missing-field")
        guard case let .dpaReport(reportPayload) = report.payload else { return XCTFail("wrong payload") }
        expectRejection("EMPTY_MANDATORY_FIELD") {
            try LocalHistoryFieldOracle.verify(LocalHistoryRecord(
                envelope: report.envelope,
                payload: .dpaReport(DPAReportPayload(
                    authorityName: reportPayload.authorityName, authorityCountry: reportPayload.authorityCountry,
                    channel: reportPayload.channel, initiationTarget: "",
                    subjectRelyingPartyIdentifier: reportPayload.subjectRelyingPartyIdentifier,
                    subjectIntermediaryIdentifier: reportPayload.subjectIntermediaryIdentifier,
                    requestedClaimIdentifiers: reportPayload.requestedClaimIdentifiers,
                    localDispatchState: reportPayload.localDispatchState,
                    recipientAcknowledgementReference: reportPayload.recipientAcknowledgementReference,
                    nonCompletionReason: reportPayload.nonCompletionReason
                ))
            ))
        }
        let issuance = try pidIssuanceRecord("issuance-missing-field", complete: true)
        let issuancePayloadValue = try issuancePayload(issuance)
        expectRejection("EMPTY_MANDATORY_FIELD") {
            try LocalHistoryFieldOracle.verify(LocalHistoryRecord(
                envelope: issuance.envelope,
                payload: .credentialIssuance(try CredentialIssuancePayload(
                    kind: issuancePayloadValue.kind, provider: issuancePayloadValue.provider,
                    requestedCount: issuancePayloadValue.requestedCount,
                    issuedCount: issuancePayloadValue.issuedCount,
                    requestedCredentialTypes: issuancePayloadValue.requestedCredentialTypes,
                    issuedCredentialTypes: issuancePayloadValue.issuedCredentialTypes,
                    userTriggered: issuancePayloadValue.userTriggered, registrarURL: "",
                    nonCompletionReason: issuancePayloadValue.nonCompletionReason
                ))
            ))
        }
        let deletion = credentialDeletionRecord("credential-deletion-missing-field")
        expectRejection("EMPTY_MANDATORY_FIELD") {
            try LocalHistoryFieldOracle.verify(LocalHistoryRecord(
                envelope: deletion.envelope,
                payload: .credentialDeletion(CredentialDeletionPayload(
                    credentialType: "urn:eudi:pid:1", issuerIdentifier: "pid-issuer", issuerName: "",
                    nonCompletionReason: nil
                ))
            ))
        }
        let other = otherRecord("other-missing-field")
        expectRejection("EMPTY_MANDATORY_FIELD") {
            try LocalHistoryFieldOracle.verify(LocalHistoryRecord(
                envelope: other.envelope,
                payload: .otherTransaction(OtherTransactionPayload(
                    description: "", projectFields: ["project_event": "core-demonstration"],
                    nonCompletionReason: nil
                ))
            ))
        }
        // Emptiness is only an outcome for a NON-completed record. A completed
        // presentation that presented nothing, or a completed issuance that
        // issued nothing, is still refused.
        expectRejection("EMPTY_MANDATORY_FIELD") {
            try LocalHistoryFieldOracle.verify(LocalHistoryRecord(
                envelope: presentation.envelope,
                payload: .presentation(self.replacingPresentation(presentationPayloadValue, presented: []))
            ))
        }
        expectRejection("EMPTY_MANDATORY_FIELD") {
            try LocalHistoryFieldOracle.verify(LocalHistoryRecord(
                envelope: issuance.envelope,
                payload: .credentialIssuance(try CredentialIssuancePayload(
                    kind: issuancePayloadValue.kind, provider: issuancePayloadValue.provider,
                    requestedCount: issuancePayloadValue.requestedCount,
                    issuedCount: issuancePayloadValue.issuedCount,
                    requestedCredentialTypes: issuancePayloadValue.requestedCredentialTypes,
                    issuedCredentialTypes: [], userTriggered: issuancePayloadValue.userTriggered,
                    registrarURL: issuancePayloadValue.registrarURL,
                    nonCompletionReason: issuancePayloadValue.nonCompletionReason
                ))
            ))
        }
        let intermediated = try proximityPresentationRecord(
            "presentation-intermediated", complete: true,
            intermediary: HistoryIntermediary(
                identifier: "intermediary-01", name: "Synthetic intermediary - test",
                contact: "intermediary.bg-open-wallet.test"
            )
        )
        XCTAssertNoThrow(try LocalHistoryFieldOracle.verify(intermediated))
        let intermediatedPayload = try presentationPayload(intermediated)
        expectRejection("INTERMEDIARY_FLAG_MISMATCH") {
            try LocalHistoryFieldOracle.verify(LocalHistoryRecord(
                envelope: intermediated.envelope,
                payload: .presentation(self.replacingPresentation(intermediatedPayload, intermediaryPresent: false))
            ))
        }
    }

    func test159AC3OracleRejectsTypeWideningAndOtherTransactionBypass() throws {
        let presentation = try onlinePresentationRecord("presentation-widening", complete: true)
        expectRejection("TYPE_WIDENING") {
            try LocalHistoryFieldOracle.verify(LocalHistoryRecord(
                envelope: HistoryEnvelope(
                    transactionIdentifier: presentation.envelope.transactionIdentifier,
                    time: presentation.envelope.time, transactionType: .otherTransaction,
                    transactionResult: presentation.envelope.transactionResult
                ),
                payload: presentation.payload
            ))
        }
        expectRejection("OTHER_TRANSACTION_BYPASS") {
            try LocalHistoryFieldOracle.verify(
                self.otherRecord("other-bypass", description: "a presentation by another name")
            )
        }
        expectRejection("OTHER_TRANSACTION_BYPASS") {
            try LocalHistoryFieldOracle.verify(
                self.otherRecord("other-field-bypass", fields: ["project_event": "SigningSealing"])
            )
        }
        expectRejection("UNAPPROVED_PROJECT_FIELD") {
            try LocalHistoryFieldOracle.verify(
                self.otherRecord("other-unapproved", fields: ["smuggled_claim": "value"])
            )
        }
        // A retry is not a reissuance. The producer-driven issuance writer has
        // no way to say credentialReissuance, so the recovery submit that
        // finally lands a credential still records the SAME issuance.
        let recovered = try pidIssuanceRecord(
            "issuance-after-recovery", complete: true, run: try runPIDIssuanceAfterRecovery()
        )
        XCTAssertEqual(recovered.envelope.transactionType, .credentialIssuance)
        XCTAssertEqual(recovered.envelope.transactionResult, .completed)
        XCTAssertEqual(try issuancePayload(recovered).kind, .issuance)
        XCTAssertEqual(
            try reissuanceRecord("reissuance-typed", completed: true).envelope.transactionType,
            .credentialReissuance
        )
        // And a record cannot claim more arrived than were asked for.
        let recoveredPayload = try issuancePayload(recovered)
        expectRejection("IMPOSSIBLE_ISSUED_COUNT") {
            _ = try CredentialIssuancePayload(
                kind: recoveredPayload.kind, provider: recoveredPayload.provider,
                requestedCount: recoveredPayload.requestedCount, issuedCount: 99,
                requestedCredentialTypes: recoveredPayload.requestedCredentialTypes,
                issuedCredentialTypes: recoveredPayload.issuedCredentialTypes,
                userTriggered: recoveredPayload.userTriggered, registrarURL: recoveredPayload.registrarURL,
                nonCompletionReason: recoveredPayload.nonCompletionReason
            )
        }
    }

    func test159AC3OracleDoesNotLearnItsTableFromTheProducer() throws {
        // Producer/oracle decoupling, stated as a property rather than a claim.
        var projected: [TransactionType: Set<String>] = [:]
        for record in try completedRecords() {
            projected[record.envelope.transactionType] = Set(HistoryProjection.fields(record).keys)
        }
        var strictlySmaller = 0
        for (type, names) in projected {
            let required = try XCTUnwrap(LocalHistoryFieldOracle.required[type])
            XCTAssertTrue(names.isSuperset(of: required), "\(type.rawValue) cannot satisfy its own required set")
            if required.count < names.count { strictlySmaller += 1 }
        }
        XCTAssertEqual(
            strictlySmaller, projected.count,
            "the oracle table mirrors the producer projection exactly, which is coupling"
        )
        // And optional fields really are optional: dropping one is accepted.
        let signing = try signingRecord("signing-optional", complete: true)
        XCTAssertNoThrow(try LocalHistoryFieldOracle.verify(LocalHistoryRecord(
            envelope: signing.envelope,
            payload: .signingSealing(replacingSigning(try signingPayload(signing), dropOptionalFileMetadata: true))
        )))
    }

    // MARK: - AC4

    func test159AC4EarlyUserDeletionNeedsAConsequenceWarning() throws {
        let store = LocalHistoryStore(minimumRetention: try testRetention())
        for record in try completedRecords() { try store.write(record) }
        let identifier = "presentation-online-completed"
        let early = try traceEpoch + 60

        XCTAssertEqual(
            try store.deleteByUser(identifier, observedAtEpochSeconds: early, warning: nil),
            .refusedMissingConsequenceWarning
        )
        XCTAssertEqual(
            try store.deleteByUser(
                identifier, observedAtEpochSeconds: early,
                warning: ConsequenceWarning(shown: false, text: "not shown")
            ), .refusedMissingConsequenceWarning
        )
        XCTAssertEqual(
            try store.deleteByUser(
                identifier, observedAtEpochSeconds: early, warning: ConsequenceWarning(shown: true, text: "")
            ), .refusedMissingConsequenceWarning
        )
        // Whitespace is not text a user can read, so a whitespace-only warning
        // is not a warning. Both cores answer this identically.
        XCTAssertEqual(
            try store.deleteByUser(
                identifier, observedAtEpochSeconds: early,
                warning: ConsequenceWarning(shown: true, text: "   \t ")
            ), .refusedMissingConsequenceWarning,
            "a whitespace-only warning was accepted as a warning"
        )
        XCTAssertNotNil(store.record(identifier), "a refused deletion removed the record anyway")

        XCTAssertEqual(store.deleteWithoutUser(identifier, actor: .automatic, authorization: testCapacityAuthorization, notice: nil), .refusedNonUserDeletion)
        XCTAssertEqual(
            store.deleteWithoutUser(
                identifier, actor: .user, authorization: testCapacityAuthorization,
                notice: CapacityDeletionNotice(advanceNoticeShown: true, exportGuidanceShown: true)
            ), .refusedNonUserDeletion
        )
        // Being named `.capacityPolicy` is not permission. With no capacity
        // policy configured the deletion is refused before the notice gates are
        // even reached, and no capacity profile is pinned in this repository -
        // the authorised value used here is a test fixture, not an active
        // profile.
        XCTAssertEqual(
            store.deleteWithoutUser(
                identifier, actor: .capacityPolicy, authorization: .unconfigured,
                notice: CapacityDeletionNotice(advanceNoticeShown: true, exportGuidanceShown: true)
            ), .refusedUnconfiguredCapacityPolicy,
            "an unconfigured capacity policy was allowed to delete"
        )
        XCTAssertNotNil(store.record(identifier), "an unauthorised capacity deletion removed the record anyway")
        XCTAssertEqual(
            store.deleteWithoutUser(identifier, actor: .capacityPolicy, authorization: testCapacityAuthorization, notice: nil), .refusedMissingAdvanceNotice
        )
        XCTAssertEqual(
            store.deleteWithoutUser(
                identifier, actor: .capacityPolicy, authorization: testCapacityAuthorization,
                notice: CapacityDeletionNotice(advanceNoticeShown: false, exportGuidanceShown: true)
            ), .refusedMissingAdvanceNotice
        )
        XCTAssertEqual(
            store.deleteWithoutUser(
                identifier, actor: .capacityPolicy, authorization: testCapacityAuthorization,
                notice: CapacityDeletionNotice(advanceNoticeShown: true, exportGuidanceShown: false)
            ), .refusedMissingExportGuidance
        )
        XCTAssertNotNil(store.record(identifier), "a refused capacity deletion removed the record anyway")

        XCTAssertEqual(
            try store.deleteByUser(
                identifier, observedAtEpochSeconds: early,
                warning: ConsequenceWarning(shown: true, text: "This removes the record permanently.")
            ), .deleted
        )
        XCTAssertNil(store.record(identifier))
        XCTAssertEqual(
            try store.deleteByUser(
                identifier, observedAtEpochSeconds: early,
                warning: ConsequenceWarning(shown: true, text: "again")
            ), .refusedUnknownRecord
        )

        // After the minimum retention period a user deletion needs no warning.
        let late = try traceEpoch + testRetentionSeconds + 1
        XCTAssertEqual(
            try store.deleteByUser("signing-completed", observedAtEpochSeconds: late, warning: nil), .deleted
        )
        XCTAssertEqual(
            store.deleteWithoutUser(
                "dpa-report-completed", actor: .capacityPolicy, authorization: testCapacityAuthorization,
                notice: CapacityDeletionNotice(advanceNoticeShown: true, exportGuidanceShown: true)
            ), .deleted
        )
    }

    func test159AC4UnknownRetentionKeepsTheConsequenceWarningMandatory() throws {
        // The core states no retention duration, and a store told nothing about
        // one must not silently behave as though the period had elapsed. Ten
        // years after the record was written the warning is still required.
        let store = LocalHistoryStore(minimumRetention: .unknown)
        for record in try completedRecords() { try store.write(record) }
        let identifier = "presentation-online-completed"
        let muchLater = try traceEpoch + 10 * 365 * 24 * 3600

        XCTAssertEqual(
            try store.deleteByUser(identifier, observedAtEpochSeconds: muchLater, warning: nil),
            .refusedMissingConsequenceWarning,
            "an unknown retention period silently allowed an unwarned deletion"
        )
        XCTAssertEqual(
            try store.deleteByUser(
                identifier, observedAtEpochSeconds: muchLater,
                warning: ConsequenceWarning(shown: true, text: "  ")
            ), .refusedMissingConsequenceWarning,
            "an unknown retention period accepted a blank warning"
        )
        XCTAssertNotNil(store.record(identifier), "a refused deletion removed the record anyway")
        // With the warning actually shown, the same deletion succeeds: the
        // conservative default protects the user, it does not trap the record.
        XCTAssertEqual(
            try store.deleteByUser(
                identifier, observedAtEpochSeconds: muchLater,
                warning: ConsequenceWarning(shown: true, text: "This removes the record permanently.")
            ), .deleted
        )
        XCTAssertNil(store.record(identifier))
        // And a pinned period is only ever established by explicit injection.
        XCTAssertThrowsError(try MinimumRetentionPolicy.pinned(seconds: 0))
        XCTAssertThrowsError(try MinimumRetentionPolicy.pinned(seconds: -1))
    }

    func test159AC1AQueuedHandOffDoesNotClaimLocalCompletion() throws {
        // `completed` on a hand-off means the wallet actually handed control to
        // the pinned channel. A request the policy only ADMITTED is still in
        // the queue: it has not been handed off, so the record must not say the
        // local operation finished. The dispatch state stays recorded beside
        // the result, so the two remain separable.
        let queued = try runQueuedRightsHandoff()
        let record = deletionRequestRecord(
            "deletion-request-queued", receipt: queued, reason: "HAND_OFF_ADMITTED_NOT_YET_DISPATCHED"
        )
        guard case let .dataDeletionRequest(payload) = record.payload else { return XCTFail("wrong payload") }
        XCTAssertEqual(
            payload.localDispatchState, .initiated,
            "an admitted hand-off did not record an initiated dispatch state"
        )
        XCTAssertEqual(
            record.envelope.transactionResult, .notCompleted,
            "a hand-off still queued in the transport claimed local completion"
        )
        XCTAssertEqual(payload.nonCompletionReason, "HAND_OFF_ADMITTED_NOT_YET_DISPATCHED")
        try LocalHistoryStore(minimumRetention: try testRetention()).write(record)

        // The same rule on the caller-composed DPA report.
        let report = dpaReportRecord(
            "dpa-report-queued", dispatch: .initiated, reason: "REPORT_COMPOSED_NOT_YET_DISPATCHED"
        )
        XCTAssertEqual(
            report.envelope.transactionResult, .notCompleted,
            "a DPA report that was never dispatched claimed local completion"
        )
        // And a hand-off that really did reach the transport still completes.
        let handed = try deletionRequestRecord("deletion-request-handed", complete: true)
        XCTAssertEqual(
            handed.envelope.transactionResult, .completed, "a dispatched hand-off stopped completing"
        )
    }

    // MARK: - AC5

    func test159AC5ExportStaysCompatibleAndADeletedRecordLeavesLaterExports() throws {
        let store = LocalHistoryStore(minimumRetention: try testRetention())
        for record in try completedRecords() { try store.write(record) }
        let password = Data("synthetic-history-password".utf8)
        let before = store.exportableIdentifiers()
        XCTAssertEqual(before.count, 10)
        XCTAssertEqual(before, before.sorted())
        XCTAssertEqual(Set(before).count, before.count)

        // The existing four-field positional metadata constructor and the
        // existing export/import entry points are unchanged.
        let metadata = HistoryExportMetadata(
            profileID: SyntheticHistoryExport.activeProfileID,
            schemaVersion: SyntheticHistoryExport.schemaVersion,
            createdAt: traceTime, selectedRecordIDs: before
        )
        var random = OSRandomOctets()
        let exported = try SyntheticHistoryExport.exportBytes(
            metadata: metadata, passwordUTF8: password, random: &random
        )
        let compact = String(decoding: exported, as: UTF8.self)
        XCTAssertEqual(compact.split(separator: ".", omittingEmptySubsequences: false).count, 5)
        let imported = try SyntheticHistoryExport.importBytes(exported) { password }
        XCTAssertEqual(imported, metadata)

        XCTAssertEqual(
            try store.deleteByUser(
                "presentation-online-completed", observedAtEpochSeconds: try traceEpoch + 60,
                warning: ConsequenceWarning(shown: true, text: "warned")
            ), .deleted
        )
        let after = store.exportableIdentifiers()
        XCTAssertFalse(after.contains("presentation-online-completed"))
        XCTAssertEqual(after.count, before.count - 1)
        var secondRandom = OSRandomOctets()
        let second = try SyntheticHistoryExport.exportBytes(
            metadata: HistoryExportMetadata(
                profileID: SyntheticHistoryExport.activeProfileID,
                schemaVersion: SyntheticHistoryExport.schemaVersion,
                createdAt: traceTime, selectedRecordIDs: after
            ),
            passwordUTF8: password, random: &secondRandom
        )
        let reimported = try SyntheticHistoryExport.importBytes(second) { password }
        XCTAssertFalse(reimported.selectedRecordIDs.contains("presentation-online-completed"))
    }

    // MARK: - AC6

    func test159AC6StoreAdmitsNoIncompleteRecordAndKeepsTheOriginalOnADuplicate() throws {
        let store = LocalHistoryStore(minimumRetention: try testRetention())
        let record = try onlinePresentationRecord("presentation-stored", complete: true)
        try store.write(record)
        let broken = try onlinePresentationRecord("presentation-broken", complete: true)
        let brokenPayload = try presentationPayload(broken)
        expectRejection("EMPTY_MANDATORY_FIELD") {
            try store.write(LocalHistoryRecord(
                envelope: broken.envelope,
                payload: .presentation(self.replacingPresentation(brokenPayload, credentialTypes: []))
            ))
        }
        XCTAssertEqual(store.count(), 1, "an incomplete record entered the store")

        // A refused duplicate must leave the ORIGINAL record in place. The
        // colliding record here is deliberately DIFFERENT, so an insert that
        // refuses only after overwriting would be visible.
        let collision = try proximityPresentationRecord("presentation-stored", complete: true)
        XCTAssertNotEqual(
            try HistoryProjection.canonicalBytes(collision), try HistoryProjection.canonicalBytes(record),
            "the duplicate probe is not actually a different record"
        )
        expectRejection("duplicate local-history identifier") { try store.write(collision) }
        XCTAssertEqual(store.count(), 1, "a refused duplicate changed the record count")
        XCTAssertEqual(
            try HistoryProjection.canonicalBytes(try XCTUnwrap(store.record("presentation-stored"))),
            try HistoryProjection.canonicalBytes(record),
            "a refused duplicate replaced the original record it collided with"
        )

        // Two stores share nothing: there is no central index to observe.
        let second = LocalHistoryStore(minimumRetention: try testRetention())
        XCTAssertEqual(second.count(), 0)
        XCTAssertNil(second.record(record.envelope.transactionIdentifier))
    }

    func test159AC1ACompletedIssuanceKeepsItsCountsAfterCleanup() throws {
        // Completion is the LOCAL OPERATION finishing, never the absence of a
        // later erasure. The real fail-closed boundary tears a committed epoch
        // down on a cancelled attempt; that destroys keys, but it does not
        // un-issue credentials and must not turn a completed issuance into a
        // record claiming nothing was ever asked for or issued.
        let committedEpoch = try runProofOfAgeEpoch(complete: true)
        let cancelledProbe = try runProofOfAgeEpochCancelledAfterCommit()
        let cancelledEpoch = cancelledProbe.snapshot
        XCTAssertEqual(
            cancelledEpoch.state, .terminated,
            "the cancelled epoch was not torn down, so this test observes nothing"
        )
        XCTAssertEqual(cancelledEpoch.targetKeyCount, 0, "the cancelled epoch kept target keys after teardown")
        XCTAssertEqual(
            cancelledProbe.retainedMaterialCount, 0,
            "the cancelled epoch kept key material after fail-closed teardown"
        )
        // The producer's own facts first, and as guards, so a record built from
        // erased ones cannot reach the writer and die on the payload's
        // unrelated issued-vs-requested invariant instead of here.
        guard cancelledEpoch.requestedCredentialCount == committedEpoch.requestedCredentialCount else {
            return XCTFail("the cancelled epoch's producer lost the size of the request it made")
        }
        guard cancelledEpoch.issuedCredentialCount == committedEpoch.requestedCredentialCount else {
            return XCTFail("the cancelled epoch's producer lost the credentials it had already issued")
        }
        let record = try LocalHistoryWriters.proofOfAgeIssuance(
            transactionIdentifier: "issuance-poa-cancelled-after-commit", time: traceTime,
            epoch: cancelledEpoch, credentialType: poolCredentialType, provider: provider(),
            registrarURL: registrarURL,
            // A caller cause cannot contradict what the producer actually did.
            nonCompletionReason: "EPOCH_TORN_DOWN_AFTER_COMMIT"
        )
        let payload = try issuancePayload(record)
        XCTAssertEqual(
            record.envelope.transactionResult, .completed,
            "a cleanup after the batch committed erased a completed issuance"
        )
        XCTAssertEqual(
            payload.issuedCount, committedEpoch.requestedCredentialCount,
            "a completed issuance lost the credentials it had already issued"
        )
        XCTAssertEqual(
            payload.requestedCount, committedEpoch.requestedCredentialCount,
            "a completed issuance lost the size of the request it made"
        )
        XCTAssertEqual(
            payload.issuedCredentialTypes, [poolCredentialType],
            "a completed issuance lost the credential type it issued"
        )
        XCTAssertNil(payload.nonCompletionReason, "a completed record carried a non-completion cause")
    }

    func test159AC6HiddenProofOfAgePoolRecordsIssuanceWithoutExposingPoolMechanics() throws {
        // THE EXPECTATION COMES OFF THE PRODUCER, NOT OFF THIS TEST. The epoch
        // is run first and its own snapshot is the only source of the number
        // asserted; nothing this test supplies appears on either side of the
        // comparison, so the assertion can actually observe the binding.
        let observedEpoch = try runProofOfAgeEpoch(complete: true)
        let committed = try LocalHistoryWriters.proofOfAgeIssuance(
            transactionIdentifier: "issuance-poa-observed", time: traceTime, epoch: observedEpoch,
            credentialType: poolCredentialType, provider: provider(), registrarURL: registrarURL,
            nonCompletionReason: nil
        )
        let payload = try issuancePayload(committed)
        XCTAssertEqual(committed.envelope.transactionType, .credentialIssuance)
        XCTAssertEqual(payload.kind, .issuance, "the pool must not fabricate a reissuance")
        XCTAssertGreaterThan(observedEpoch.targetKeyCount, 0, "the epoch probe observed no target keys at all")
        // Before any cleanup the live inventory and the operation's own request
        // size agree. That is what makes the retired epoch below an independent
        // anchor rather than a restatement: there the two MUST disagree.
        XCTAssertEqual(
            observedEpoch.requestedCredentialCount, observedEpoch.targetKeyCount,
            "a committed epoch's request size does not match the keys it still holds"
        )
        XCTAssertEqual(
            payload.requestedCount, observedEpoch.requestedCredentialCount,
            "requested count is not the epoch's own requested credential count"
        )
        XCTAssertEqual(
            payload.issuedCount, observedEpoch.requestedCredentialCount,
            "a committed epoch did not record issuing every credential it requested"
        )
        XCTAssertFalse(payload.userTriggered, "the pool refills itself; no user asked")
        // An uncommitted epoch issued nothing, and says so - again measured
        // against that epoch's own snapshot.
        let waitingEpoch = try runProofOfAgeEpoch(complete: false)
        // The fixture must be NON-DEGENERATE or the counts below prove nothing:
        // an epoch that holds no target keys reports zero for both, and an
        // assertion that the issued count is zero would then hold however the
        // writer computed it.
        XCTAssertGreaterThan(
            waitingEpoch.targetKeyCount, 0,
            "the uncommitted epoch probe holds no target keys, so its counts cannot observe the writer"
        )
        XCTAssertNotEqual(waitingEpoch.state, .committed, "the uncommitted epoch probe actually committed")
        let waiting = try LocalHistoryWriters.proofOfAgeIssuance(
            transactionIdentifier: "issuance-poa-waiting", time: traceTime, epoch: waitingEpoch,
            credentialType: poolCredentialType, provider: provider(), registrarURL: registrarURL,
            nonCompletionReason: "EPOCH_NOT_YET_COMMITTED"
        )
        let waitingPayload = try issuancePayload(waiting)
        XCTAssertEqual(waiting.envelope.transactionResult, .notCompleted)
        XCTAssertEqual(waitingPayload.issuedCount, 0)
        XCTAssertTrue(waitingPayload.issuedCredentialTypes.isEmpty)
        XCTAssertEqual(
            waitingPayload.requestedCount, observedEpoch.requestedCredentialCount,
            "the precredential epoch did not record the same operation request size as the committed one"
        )
        // A retired epoch is its own producer state - and the one that matters
        // most here. It SENT a real full-size batch request and then lost its
        // keys, so its live inventory is zero while its request size is not.
        // Recording the inventory would say it asked for nothing.
        let retiredProbe = try runProofOfAgeEpochRetiredAfterInvalidNonce()
        let retiredEpoch = retiredProbe.snapshot
        XCTAssertEqual(retiredEpoch.targetKeyCount, 0, "the retired epoch still holds target keys")
        XCTAssertEqual(
            retiredProbe.retainedMaterialCount, 0,
            "the retired epoch did not actually destroy its target key material"
        )
        // The request really went out before the failure: full batch size, and
        // as many ordered target keys as the committed epoch asked for.
        XCTAssertEqual(
            retiredProbe.submittedRequest.requestBody.count, ProofOfAgeContract.batchRequestBytes,
            "the retired epoch never sent a real credential batch request"
        )
        XCTAssertEqual(
            retiredProbe.submittedRequest.orderedTargetKeys.count, observedEpoch.requestedCredentialCount,
            "the retired epoch's request did not carry the operation's full key set"
        )
        let retired = try LocalHistoryWriters.proofOfAgeIssuance(
            transactionIdentifier: "issuance-poa-retired", time: traceTime, epoch: retiredEpoch,
            credentialType: poolCredentialType, provider: provider(), registrarURL: registrarURL,
            nonCompletionReason: "EPOCH_RETIRED_AFTER_INVALID_NONCE"
        )
        let retiredPayload = try issuancePayload(retired)
        XCTAssertEqual(retired.envelope.transactionResult, .notCompleted)
        XCTAssertGreaterThan(
            retiredPayload.requestedCount, 0,
            "a retired epoch recorded that it requested nothing"
        )
        XCTAssertEqual(
            retiredPayload.requestedCount, observedEpoch.requestedCredentialCount,
            "the retired epoch's record lost the size of the request it really made"
        )
        XCTAssertNotEqual(
            retiredPayload.requestedCount, retiredEpoch.targetKeyCount,
            "the retired record followed live key inventory instead of the request that was made"
        )
        XCTAssertEqual(retiredPayload.issuedCount, 0, "a retired epoch recorded issued credentials")
        XCTAssertEqual(
            retiredPayload.nonCompletionReason, "EPOCH_RETIRED_AFTER_INVALID_NONCE",
            "the retired epoch's record lost its causal failure reason"
        )
        // Nothing per-credential reaches the record.
        let bytes = String(decoding: try HistoryProjection.canonicalBytes(committed), as: UTF8.self)
        for token in ["status-", "generation", "ordinal", "jkt", "TargetKey"] {
            XCTAssertFalse(bytes.contains(token), "pool mechanics reached the record: \(token)")
        }
        for key in poaTargetKeys() {
            XCTAssertFalse(bytes.contains(key.jkt), "a pool target key reached the record")
        }
    }

    // MARK: - AC7

    func test159AC7CoreTraceAndOwnOutputSmoke() throws {
        let store = LocalHistoryStore(minimumRetention: try testRetention())
        let completed = try completedRecords()
        let notCompleted = try notCompletedRecords()
        for record in completed + notCompleted { try store.write(record) }
        print("LOCAL HISTORY CORE TRACE (ios)")
        print("  canonical contract           : docs/architecture/security-and-privacy.md, Local history и GDPR действия")
        print("  supported types              : \(TransactionType.allCases.map(\.rawValue).joined(separator: ","))")
        print("  records written              : \(store.count()) (\(completed.count) completed, \(notCompleted.count) not completed)")
        print("  producers actually executed  : online presentation, proximity presentation, PID issuance,")
        print("                                 proof-of-age epoch, synthetic signing, purpose-bound hand-off")
        print("  caller-composed (no producer): DPAReport, CredentialReissuance, CredentialDeletion, OtherTransaction")
        for record in store.records() {
            let fields = HistoryProjection.fields(record)
            let required = LocalHistoryFieldOracle.required[record.envelope.transactionType] ?? []
            let type = record.envelope.transactionType.rawValue.padding(toLength: 20, withPad: " ", startingAt: 0)
            let result = record.envelope.transactionResult.rawValue.padding(toLength: 13, withPad: " ", startingAt: 0)
            let identifier = record.envelope.transactionIdentifier.padding(
                toLength: 38, withPad: " ", startingAt: 0
            )
            print(
                "  \(type) \(result) id=\(identifier) fields=\(fields.count) "
                    + "mandatory=\(required.count) cause=\(record.payload.nonCompletionReason ?? "-")"
            )
        }
        let identifiers = store.exportableIdentifiers()
        print("  exportable identifiers       : \(identifiers.count)")
        let password = Data("synthetic-history-password".utf8)
        var random = OSRandomOctets()
        let exported = try SyntheticHistoryExport.exportBytes(
            metadata: HistoryExportMetadata(
                profileID: SyntheticHistoryExport.activeProfileID,
                schemaVersion: SyntheticHistoryExport.schemaVersion,
                createdAt: traceTime, selectedRecordIDs: identifiers
            ),
            passwordUTF8: password, random: &random
        )
        let segments = String(decoding: exported, as: UTF8.self)
            .split(separator: ".", omittingEmptySubsequences: false).count
        print("  export segments              : \(segments)")
        let roundTrip = try SyntheticHistoryExport.importBytes(exported) { password }
        print("  export round-trip            : \(roundTrip.selectedRecordIDs.count) identifiers")
        let first = try XCTUnwrap(identifiers.first)
        let warningRefusal = try store.deleteByUser(
            first, observedAtEpochSeconds: try traceEpoch + 60, warning: nil
        )
        let blankWarningRefusal = try store.deleteByUser(
            first, observedAtEpochSeconds: try traceEpoch + 60,
            warning: ConsequenceWarning(shown: true, text: "   ")
        )
        let nonUserRefusal = store.deleteWithoutUser(first, actor: .automatic, authorization: testCapacityAuthorization, notice: nil)
        let unconfiguredRefusal = store.deleteWithoutUser(
            first, actor: .capacityPolicy, authorization: .unconfigured,
            notice: CapacityDeletionNotice(advanceNoticeShown: true, exportGuidanceShown: true)
        )
        let guidanceRefusal = store.deleteWithoutUser(
            first, actor: .capacityPolicy, authorization: testCapacityAuthorization,
            notice: CapacityDeletionNotice(advanceNoticeShown: true, exportGuidanceShown: false)
        )
        let unknownRetentionStore = LocalHistoryStore(minimumRetention: .unknown)
        try unknownRetentionStore.write(otherRecord("trace-unknown-retention"))
        let unknownRetentionRefusal = try unknownRetentionStore.deleteByUser(
            "trace-unknown-retention", observedAtEpochSeconds: try traceEpoch + 10 * 365 * 24 * 3600,
            warning: nil
        )
        print("  minimum retention policy     : injected; this core pins no duration")
        print("  missing-warning deletion     : \(warningRefusal.rawValue)")
        print("  blank-warning deletion       : \(blankWarningRefusal.rawValue)")
        print("  unknown-retention deletion   : \(unknownRetentionRefusal.rawValue)")
        print("  non-user deletion            : \(nonUserRefusal.rawValue)")
        print("  unconfigured capacity policy : \(unconfiguredRefusal.rawValue)")
        print("  missing-guidance deletion    : \(guidanceRefusal.rawValue)")
        let deleted = try store.deleteByUser(
            first, observedAtEpochSeconds: try traceEpoch + 60,
            warning: ConsequenceWarning(shown: true, text: "This removes the record permanently.")
        )
        print("  warned user deletion         : \(deleted.rawValue)")
        print("  identifiers after deletion   : \(store.exportableIdentifiers().count)")
        print("  claims recorded              : identifiers only, no attribute value is representable")
        print("  signing assurance            : typed surface closed; file/transaction metadata stays free")
        print("  capacity policy              : none pinned in this repository; unconfigured refuses")
        print("  device/screen qualification  : none claimed; this is a core-level trace")
        XCTAssertEqual(warningRefusal, .refusedMissingConsequenceWarning)
        XCTAssertEqual(blankWarningRefusal, .refusedMissingConsequenceWarning)
        XCTAssertEqual(unknownRetentionRefusal, .refusedMissingConsequenceWarning)
        XCTAssertEqual(nonUserRefusal, .refusedNonUserDeletion)
        XCTAssertEqual(unconfiguredRefusal, .refusedUnconfiguredCapacityPolicy)
        XCTAssertEqual(guidanceRefusal, .refusedMissingExportGuidance)
        XCTAssertEqual(deleted, .deleted)
        XCTAssertEqual(store.exportableIdentifiers().count, identifiers.count - 1)
        print("LOCAL HISTORY CORE TRACE OK (ios)")
    }

    func testMOB03MinimumRetentionHandlesInt64MaxWithoutOverflow() throws {
        let written = try traceEpoch
        let maxStore = LocalHistoryStore(minimumRetention: try MinimumRetentionPolicy.pinned(seconds: Int64.max))
        try maxStore.write(otherRecord("mob03-max-retention"))
        XCTAssertEqual(
            try maxStore.deleteByUser("mob03-max-retention", observedAtEpochSeconds: Int64.max, warning: nil),
            .refusedMissingConsequenceWarning
        )
        XCTAssertEqual(
            try maxStore.deleteByUser(
                "mob03-max-retention", observedAtEpochSeconds: Int64.max,
                warning: ConsequenceWarning(shown: true, text: "Permanent deletion warning.")
            ),
            .deleted
        )

        let boundaryStore = LocalHistoryStore(
            minimumRetention: try MinimumRetentionPolicy.pinned(seconds: Int64.max - written)
        )
        try boundaryStore.write(otherRecord("mob03-exact-boundary"))
        XCTAssertEqual(
            try boundaryStore.deleteByUser("mob03-exact-boundary", observedAtEpochSeconds: Int64.max - 1, warning: nil),
            .refusedMissingConsequenceWarning
        )
        XCTAssertEqual(
            try boundaryStore.deleteByUser("mob03-exact-boundary", observedAtEpochSeconds: Int64.max, warning: nil),
            .deleted
        )
    }
}
