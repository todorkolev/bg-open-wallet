import Foundation
import XCTest
@testable import IOSWalletCore

private let expectedActivationFields: Set<String> = [
    "account_handle", "unit_handle", "activation_request_id", "activation_binding_digest",
    "activation_attempt", "challenge_issued_at", "challenge_expires_at", "webauthn_credential_id",
    "webauthn_rp_id", "webauthn_origin", "webauthn_user_verification", "webauthn_confirmation_digest",
    "independent_recovery_enrollment", "recovery_enrollment_receipt_digest", "keystore_key_digest",
    "selected_keystore_evidence_digest", "selected_keystore_result", "user_control_challenge",
    "user_control_proof_digest", "user_control_result", "future_attestation_capability",
    "idempotency_disposition", "project_activation_phase", "arf_resulting_state",
    "activation_receipt_digest", "credential_flow_wia_count", "credential_flow_ka_count",
    "cancelled", "abandoned",
]

private let expectedPIDFormats: [PIDFormat] = [.mdoc, .sdJWTVC]
private let expectedPIDConfigurations: [PIDFormat: String] = [
    .mdoc: "pid_mdoc_v1",
    .sdJWTVC: "pid_sd_jwt_vc_v1",
]
private let expectedPIDInvalidNonceRecoveries = 1

private let expectedProofOfAgeLegs: [ProofOfAgeLeg] = [
    .svcAttestCNonce, .svcWPWIAKA, .svcPIDTokenRefresh,
    .svcPIDDerivationGrant, .svcAttestCredential, .svcStatusRetirement,
]
private let expectedInitialProofOfAgeLegs: [ProofOfAgeLeg] = [
    .svcAttestCNonce, .svcWPWIAKA, .svcPIDTokenRefresh,
    .svcPIDDerivationGrant, .svcAttestCredential,
]
private let expectedDailyProofOfAgeLegs: [ProofOfAgeLeg] = [
    .svcAttestCNonce, .svcWPWIAKA, .svcPIDTokenRefresh,
    .svcPIDDerivationGrant, .svcAttestCredential, .svcStatusRetirement,
]
private let expectedInitialProofOfAgeGates: [Int64] = [150, 120, 90, 60, 30]
private let expectedDailyProofOfAgeGates: [Int64] = [300, 270, 240, 210, 180, 30]
private let expectedProofOfAgeKeyCount = 30
private let expectedProofOfAgeNonceRestarts = 1

private let expectedActiveRoutes: Set<String> = [
    "SVC_WP_ACTIVATION", "SVC_WP_ISSUANCE_ATTESTATIONS", "SVC_PID_AUTHORIZATION",
    "SVC_PID_TOKEN", "SVC_PID_NONCE", "SVC_PID_CREDENTIAL", "SVC_PID_PAIR_ACTIVATION",
    "SVC_PID_POA_GRANT", "SVC_ATTEST_POA_NONCE", "SVC_ATTEST_POA_CREDENTIAL",
    "SVC_STATUS_POA_RETIREMENT",
]

private let expectedContractOperations: [String: Set<String>] = [
    "CTR-001": [
        "INSTALL_WALLET_UNIT", "ACTIVATE_WALLET_UNIT", "RECONCILE_WALLET_UNIT_ACTIVATION",
        "ISSUE_ONE_PROCESS_WIA", "ISSUE_PID_NONCE_BOUND_KA", "ISSUE_POA_30_KEY_NONCE_BOUND_KA",
        "CHANGE_WALLET_UNIT_STATUS",
    ],
    "CTR-002": [
        "VERIFY_ANDROID_CALLBACK_ASSOCIATION", "VERIFY_IOS_CALLBACK_ASSOCIATION", "SUBMIT_PID_PAR",
        "CONSUME_PID_AUTHORIZATION_CALLBACK", "EXCHANGE_PID_AUTHORIZATION_CODE", "OBTAIN_PID_MDOC_C_NONCE",
        "OBTAIN_PID_SD_JWT_VC_C_NONCE", "ISSUE_PID_MDOC_CREDENTIAL", "ISSUE_PID_SD_JWT_VC_CREDENTIAL",
        "COMPLETE_ORDERED_PID_CREDENTIAL_SEQUENCE", "RESTART_ONE_PID_FORMAT_AFTER_INVALID_NONCE",
        "COMPENSATE_PARTIAL_PID_RESULT", "ACTIVATE_PID_PAIR_ATOMICALLY", "ISSUE_WALLET_TO_ATTESTATION_GRANT",
    ],
    "CTR-010": [
        "PUBLISH_SIGNED_STATUS_LIST", "ALLOCATE_STATUS_INDEX_CAS", "PUBLISH_PID_PAIR_STATUS_SNAPSHOT",
        "REGISTER_WIA_KA_TO_30_POA_ASSOCIATION", "CASCADE_STATUS_INVALIDATION",
    ],
    "CTR-025": ["VERIFY_NO_ROUTE"],
    "CTR-026": [
        "REQUEST_30_POA_CREDENTIALS_ON_STANDARD_ENDPOINT", "REGISTER_30_POA_STATUS_ASSOCIATION",
        "RETURN_EXACT_30_POA_CREDENTIALS",
    ],
    "CTR-043": [
        "RETURN_DEVICE_CAPABILITY_EVIDENCE", "EXECUTE_DEVICE_KEY_OPERATION", "AUTHORIZE_DEVICE_OPERATION",
        "EXECUTE_READER_AUTH_OPERATION",
    ],
]

final class ActivationPIDProofOfAgeTests: XCTestCase {
    func testAC1ActivationRequiresIndependentRecoveryAndFreshKeystoreControlWithNoWIAKA() throws {
        XCTAssertEqual(ActivationContract.contractID, "CTR-001")
        XCTAssertEqual(ActivationContract.exactActivationFields, expectedActivationFields)
        let baseline = activationRequest()
        let client = WalletUnitActivationClient()

        for mutation in [
            ["independent_recovery_enrollment": "MISSING"],
            ["selected_keystore_result": "FAIL"],
            ["user_control_result": "FAIL"],
            ["future_attestation_capability": "DENIED"],
            ["credential_flow_wia_count": "1"],
            ["credential_flow_ka_count": "1"],
        ] {
            XCTAssertThrowsError(try client.activate(requestWith(baseline, replacing: mutation), trustedNowEpochSecond: 1_100))
            XCTAssertEqual(client.state, .installed)
        }
        for forbiddenField in ["credential_flow_wia", "credential_flow_ka"] {
            XCTAssertThrowsError(try client.activate(
                requestWith(baseline, adding: [forbiddenField: "otherwise-valid-credential-flow-artifact"]),
                trustedNowEpochSecond: 1_100
            ))
            XCTAssertEqual(client.state, .installed)
        }
        XCTAssertThrowsError(try WalletUnitActivationClient().activate(baseline, trustedNowEpochSecond: 1_300))

        let receipt = try client.activate(baseline, trustedNowEpochSecond: 1_100)
        XCTAssertEqual(receipt.state, .operational)
        XCTAssertEqual(client.state, .operational)
        let replay = requestWith(baseline, replacing: ["idempotency_disposition": "SAME_COMMITTED_RESULT"])
        XCTAssertEqual(try client.activate(replay, trustedNowEpochSecond: 1_100), receipt)
        XCTAssertThrowsError(try client.activate(
            requestWith(replay, replacing: ["activation_binding_digest": digestFixture("conflict")]),
            trustedNowEpochSecond: 1_100
        ))

        let cancelled = WalletUnitActivationClient()
        try cancelled.cancel()
        XCTAssertEqual(cancelled.state, .cancelledNonOperational)
        let crashed = WalletUnitActivationClient()
        XCTAssertEqual(try crashed.recoverAfterCrash(committedReceipt: nil), .failedNonOperational)
    }

    func testAC2OneOrderedPIDTransactionOneNonceRecoveryAndAtomicPairReceipt() throws {
        XCTAssertEqual(PIDFormat.allCases, expectedPIDFormats)
        XCTAssertEqual(PIDContract.exactFormatOrder, expectedPIDFormats)
        XCTAssertEqual(PIDContract.configurationByFormat, expectedPIDConfigurations)
        XCTAssertEqual(PIDContract.maximumInvalidNonceRecoveries, expectedPIDInvalidNonceRecoveries)
        XCTAssertThrowsError(try PIDIssuanceClient(transaction: pidTransaction(parCount: 2)))
        XCTAssertThrowsError(try PIDIssuanceClient(transaction: pidTransaction(tokenCount: 2)))
        XCTAssertThrowsError(try PIDIssuanceClient(transaction: pidTransaction(sharedDPoPKey: true)))

        let outOfOrder = try PIDIssuanceClient(transaction: pidTransaction())
        XCTAssertThrowsError(try outOfOrder.submit(pidExchange(.sdJWTVC), outcome: .success))
        XCTAssertEqual(outOfOrder.snapshot().pendingCredentialCount, 0)

        let client = try PIDIssuanceClient(transaction: pidTransaction())
        let firstAttempt = pidExchange(.mdoc, nonceSeed: 10)
        try client.submit(firstAttempt, outcome: .authenticatedInvalidNonceNoSideEffects)
        XCTAssertEqual(client.snapshot().invalidNonceRecoveryCount, 1)
        XCTAssertThrowsError(try client.submit(firstAttempt, outcome: .success))
        let recovered = pidExchange(.mdoc, nonceSeed: 11)
        try client.submit(recovered, outcome: .success)
        let sdJWT = pidExchange(.sdJWTVC, nonceSeed: 20)
        try client.submit(sdJWT, outcome: .success)
        XCTAssertEqual(
            client.snapshot(),
            PIDClientSnapshot(
                state: .pairPending, parCount: 1, tokenCount: 1,
                invalidNonceRecoveryCount: 1, pendingCredentialCount: 2,
                activeCredentialCount: 0, compensationCount: 0
            )
        )

        XCTAssertThrowsError(try client.activate(
            receipt: pairReceipt(mdoc: recovered, sdJWT: sdJWT, sdJWTDigest: digestFixture("mixed-other-transaction")),
            trustedNow: 1_200
        ))
        XCTAssertThrowsError(try client.activate(
            receipt: pairReceipt(mdoc: recovered, sdJWT: sdJWT, gateLiftCount: 2),
            trustedNow: 1_200
        ))
        XCTAssertEqual(client.snapshot().activeCredentialCount, 0)
        let receipt = pairReceipt(mdoc: recovered, sdJWT: sdJWT)
        XCTAssertEqual(try client.activate(receipt: receipt, trustedNow: 1_200), receipt)
        XCTAssertEqual(client.snapshot().activeCredentialCount, 2)

        let exhausted = try PIDIssuanceClient(transaction: pidTransaction())
        try exhausted.submit(pidExchange(.mdoc, nonceSeed: 30), outcome: .authenticatedInvalidNonceNoSideEffects)
        XCTAssertThrowsError(try exhausted.submit(
            pidExchange(.mdoc, nonceSeed: 31),
            outcome: .authenticatedInvalidNonceNoSideEffects
        ))
        XCTAssertEqual(exhausted.snapshot().state, .terminated)
        XCTAssertEqual(exhausted.snapshot().pendingCredentialCount, 0)
        XCTAssertEqual(exhausted.snapshot().activeCredentialCount, 0)

        let partial = try PIDIssuanceClient(transaction: pidTransaction())
        try partial.submit(pidExchange(.mdoc), outcome: .success)
        partial.cancelOrCrash()
        XCTAssertEqual(partial.snapshot().compensationCount, 1)
        XCTAssertEqual(partial.snapshot().activeCredentialCount, 0)
    }

    func testAC3ExactProofOfAgeEpochsThirtyKeysOneRestartAmbiguityBytesAndAtomicRetirement() throws {
        XCTAssertEqual(ProofOfAgeLeg.allCases, expectedProofOfAgeLegs)
        XCTAssertEqual(ProofOfAgeContract.initialLegs, expectedInitialProofOfAgeLegs)
        XCTAssertEqual(ProofOfAgeContract.dailyLegs, expectedDailyProofOfAgeLegs)
        XCTAssertEqual(ProofOfAgeContract.initialRemainingTimeGates, expectedInitialProofOfAgeGates)
        XCTAssertEqual(ProofOfAgeContract.dailyRemainingTimeGates, expectedDailyProofOfAgeGates)
        XCTAssertEqual(ProofOfAgeContract.keyCount, expectedProofOfAgeKeyCount)
        XCTAssertEqual(ProofOfAgeContract.maximumInvalidNonceRestarts, expectedProofOfAgeNonceRestarts)

        let tooFewMaterial = proofOfAgeSecrets(seed: 0, count: 29)
        XCTAssertThrowsError(try proofOfAgeClient(
            kind: .initial, keys: Array(proofOfAgeKeys().dropLast()), remaining: 301,
            material: tooFewMaterial
        ))
        XCTAssertTrue(tooFewMaterial.destructionWitnessForTest().allSatisfy { $0.bytesForTest().allSatisfy { $0 == 0 } })

        let initial = try proofOfAgeFixture(kind: .initial, keys: proofOfAgeKeys(), remaining: 301)
        for (index, leg) in expectedInitialProofOfAgeLegs.enumerated() {
            try initial.client.submit(
                proofOfAgeExchange(leg: leg, keys: proofOfAgeKeys(), remaining: expectedInitialProofOfAgeGates[index]),
                outcome: .success
            )
        }
        XCTAssertEqual(initial.client.snapshot().state, .committed)
        XCTAssertEqual(initial.client.snapshot().normalConnectionCount, 5)

        let daily = try proofOfAgeFixture(kind: .daily, keys: proofOfAgeKeys(), remaining: 301)
        for (index, leg) in expectedInitialProofOfAgeLegs.enumerated() {
            try daily.client.submit(
                proofOfAgeExchange(leg: leg, keys: proofOfAgeKeys(), remaining: expectedDailyProofOfAgeGates[index]),
                outcome: .success,
                monotonicNow: 100
            )
        }
        XCTAssertEqual(daily.client.snapshot().state, .waitingRetirementBarrier)
        try daily.client.submit(
            proofOfAgeExchange(leg: .svcStatusRetirement, keys: proofOfAgeKeys(), remaining: 30),
            outcome: .success,
            monotonicNow: 220
        )
        XCTAssertEqual(daily.client.snapshot().state, .committed)
        XCTAssertEqual(daily.client.snapshot().normalConnectionCount, 6)

        let restarted = try proofOfAgeFixture(kind: .initial, keys: proofOfAgeKeys(), remaining: 301)
        for (index, leg) in expectedInitialProofOfAgeLegs.dropLast().enumerated() {
            try restarted.client.submit(
                proofOfAgeExchange(leg: leg, keys: proofOfAgeKeys(), remaining: expectedInitialProofOfAgeGates[index]),
                outcome: .success
            )
        }
        try restarted.client.submit(
            proofOfAgeExchange(leg: .svcAttestCredential, keys: proofOfAgeKeys(), remaining: 30),
            outcome: .authenticatedInvalidNonceNoSideEffects
        )
        XCTAssertTrue(restarted.witness.allSatisfy { $0.bytesForTest().allSatisfy { $0 == 0 } })
        let replacementKeys = proofOfAgeKeys(seed: 120)
        let replacementMaterial = proofOfAgeSecrets(seed: 120)
        try restarted.client.restartAfterInvalidNonce(
            newTargetKeys: replacementKeys,
            newTargetKeyMaterial: replacementMaterial,
            remainingSeconds: 150
        )
        for (index, leg) in expectedInitialProofOfAgeLegs.enumerated() {
            try restarted.client.submit(
                proofOfAgeExchange(leg: leg, keys: replacementKeys, remaining: expectedInitialProofOfAgeGates[index]),
                outcome: .success
            )
        }
        XCTAssertEqual(restarted.client.snapshot().invalidNonceRestartCount, 1)
        XCTAssertEqual(restarted.client.snapshot().normalConnectionCount, 5)
        XCTAssertEqual(restarted.client.snapshot().recoveryConnectionCount, 5)

        let exhausted = try proofOfAgeFixture(kind: .initial, keys: proofOfAgeKeys(), remaining: 301)
        for (index, leg) in expectedInitialProofOfAgeLegs.dropLast().enumerated() {
            try exhausted.client.submit(
                proofOfAgeExchange(leg: leg, keys: proofOfAgeKeys(), remaining: expectedInitialProofOfAgeGates[index]),
                outcome: .success
            )
        }
        try exhausted.client.submit(
            proofOfAgeExchange(leg: .svcAttestCredential, keys: proofOfAgeKeys(), remaining: 30),
            outcome: .authenticatedInvalidNonceNoSideEffects
        )
        let secondKeys = proofOfAgeKeys(seed: 120)
        let secondMaterial = proofOfAgeSecrets(seed: 120)
        let secondWitness = secondMaterial.destructionWitnessForTest()
        try exhausted.client.restartAfterInvalidNonce(
            newTargetKeys: secondKeys, newTargetKeyMaterial: secondMaterial, remainingSeconds: 150
        )
        for (index, leg) in expectedInitialProofOfAgeLegs.dropLast().enumerated() {
            try exhausted.client.submit(
                proofOfAgeExchange(leg: leg, keys: secondKeys, remaining: expectedInitialProofOfAgeGates[index]),
                outcome: .success
            )
        }
        XCTAssertThrowsError(try exhausted.client.submit(
            proofOfAgeExchange(leg: .svcAttestCredential, keys: secondKeys, remaining: 30),
            outcome: .authenticatedInvalidNonceNoSideEffects
        ))
        XCTAssertEqual(exhausted.client.snapshot().state, .terminated)
        XCTAssertEqual(exhausted.client.snapshot().targetKeyCount, 0)
        XCTAssertTrue(secondWitness.allSatisfy { $0.bytesForTest().allSatisfy { $0 == 0 } })

        let ambiguous = try proofOfAgeFixture(kind: .initial, keys: proofOfAgeKeys(), remaining: 301)
        for (index, leg) in expectedInitialProofOfAgeLegs.dropLast().enumerated() {
            try ambiguous.client.submit(
                proofOfAgeExchange(leg: leg, keys: proofOfAgeKeys(), remaining: expectedInitialProofOfAgeGates[index]),
                outcome: .success
            )
        }
        let ambiguousExchange = proofOfAgeExchange(leg: .svcAttestCredential, keys: proofOfAgeKeys(), remaining: 30)
        try ambiguous.client.submit(ambiguousExchange, outcome: .ambiguousAfterSend)
        let firstRecovery = try ambiguous.client.recoverAmbiguousBatch(
            originalRequest: ambiguousExchange.requestBody,
            committedResponse: ambiguousExchange.responseBody
        )
        let secondRecovery = try ambiguous.client.recoverAmbiguousBatch(
            originalRequest: ambiguousExchange.requestBody,
            committedResponse: ambiguousExchange.responseBody
        )
        XCTAssertEqual(firstRecovery, secondRecovery)
        XCTAssertEqual(firstRecovery, ambiguousExchange.responseBody)

        let alteredRequestFixture = try proofOfAgeFixture(kind: .initial, keys: proofOfAgeKeys(), remaining: 301)
        for (index, leg) in expectedInitialProofOfAgeLegs.dropLast().enumerated() {
            try alteredRequestFixture.client.submit(
                proofOfAgeExchange(leg: leg, keys: proofOfAgeKeys(), remaining: expectedInitialProofOfAgeGates[index]),
                outcome: .success
            )
        }
        try alteredRequestFixture.client.submit(ambiguousExchange, outcome: .ambiguousAfterSend)
        var alteredRequest = ambiguousExchange.requestBody
        alteredRequest[alteredRequest.count - 1] ^= 1
        XCTAssertThrowsError(try alteredRequestFixture.client.recoverAmbiguousBatch(
            originalRequest: alteredRequest,
            committedResponse: ambiguousExchange.responseBody
        ))
        XCTAssertEqual(alteredRequestFixture.client.snapshot().state, .terminated)

        let alteredResponseFixture = try proofOfAgeFixture(kind: .initial, keys: proofOfAgeKeys(), remaining: 301)
        for (index, leg) in expectedInitialProofOfAgeLegs.dropLast().enumerated() {
            try alteredResponseFixture.client.submit(
                proofOfAgeExchange(leg: leg, keys: proofOfAgeKeys(), remaining: expectedInitialProofOfAgeGates[index]),
                outcome: .success
            )
        }
        try alteredResponseFixture.client.submit(ambiguousExchange, outcome: .ambiguousAfterSend)
        _ = try alteredResponseFixture.client.recoverAmbiguousBatch(
            originalRequest: ambiguousExchange.requestBody,
            committedResponse: ambiguousExchange.responseBody
        )
        var alteredResponse = ambiguousExchange.responseBody
        alteredResponse[alteredResponse.count - 1] ^= 1
        XCTAssertThrowsError(try alteredResponseFixture.client.recoverAmbiguousBatch(
            originalRequest: ambiguousExchange.requestBody,
            committedResponse: alteredResponse
        ))
        XCTAssertEqual(alteredResponseFixture.client.snapshot().state, .terminated)

        let envelope = try BGOWPadV1.encode(
            inner: Data("wire".utf8), exactSize: 64, padding: Data(0..<48)
        )
        XCTAssertEqual(try BGOWPadV1.decode(envelope: envelope, exactSize: 64), Data("wire".utf8))
        let encoded = WalletEncoding.base64URL(envelope)
        XCTAssertEqual(WalletEncoding.base64URL(try WalletEncoding.decodeBase64URL(encoded, field: "PoA padded fixture")), encoded)

        let generations = try ProofOfAgeGenerationStore(initial: proofOfAgeGeneration(1))
        try generations.cutover(successor: proofOfAgeGeneration(2), monotonicNow: 500)
        XCTAssertEqual(generations.snapshot(), ProofOfAgeGenerationSnapshot(
            activeGenerationID: 2, drainingGenerationID: 1,
            selectableGenerationCount: 1, retirementConfirmed: false
        ))
        let binding = retirementBinding()
        XCTAssertThrowsError(try generations.retirePrior(
            binding: retirementBinding(statusReferences: Array(binding.orderedStatusReferences.dropLast())),
            monotonicNow: 620
        ))
        let retirement = try generations.retirePrior(binding: binding, monotonicNow: 620)
        XCTAssertEqual(retirement, binding.responseBytes)
        XCTAssertEqual(try generations.retirePrior(binding: binding, monotonicNow: 620), retirement)
        XCTAssertEqual(generations.snapshot(), ProofOfAgeGenerationSnapshot(
            activeGenerationID: 2, drainingGenerationID: nil,
            selectableGenerationCount: 1, retirementConfirmed: true
        ))

        var leased = proofOfAgeGeneration(1)
        leased.entries[0] = .reserved
        let blocked = try ProofOfAgeGenerationStore(initial: leased)
        try blocked.cutover(successor: proofOfAgeGeneration(2), monotonicNow: 500)
        XCTAssertThrowsError(try blocked.retirePrior(binding: binding, monotonicNow: 620))
        XCTAssertEqual(blocked.snapshot().drainingGenerationID, 1)

        let pool = try ProofOfAgeGenerationStore(initial: proofOfAgeGeneration(1))
        try pool.reserve(ordinal: 0)
        try pool.cancelBeforeConsuming(ordinal: 0)
        try pool.reserve(ordinal: 0)
        try pool.beginConsuming(ordinal: 0)
        try pool.crashRecovery(ordinal: 0)
        XCTAssertThrowsError(try pool.reserve(ordinal: 0))
    }

    func testAC4EveryFailureAndDisabledRouteTerminatesAndZeroizesSameKeyStorage() throws {
        XCTAssertEqual(ActiveIOSClientRoutes.exact, expectedActiveRoutes)
        XCTAssertEqual(GeneratedIOSContractSurface.operations, expectedContractOperations)

        let baseline = failClosedAttempt()
        let acceptedFixture = try proofOfAgeFixture(kind: .initial, keys: proofOfAgeKeys(), remaining: 301)
        let accepted = FlowSafetyBoundary.execute(attempt: baseline, epoch: acceptedFixture.client)
        XCTAssertEqual(accepted, FailClosedResult(
            accepted: true, externalCallCount: 1, durableWriteCount: 1,
            leakedMaterialCount: 0, reason: "accepted"
        ))
        XCTAssertEqual(acceptedFixture.client.snapshot().state, .running)
        XCTAssertEqual(acceptedFixture.client.snapshot().targetKeyCount, expectedProofOfAgeKeyCount)
        XCTAssertTrue(acceptedFixture.witness.contains { $0.bytesForTest().contains { $0 != 0 } })

        let failures: [(String, FailClosedAttempt, String)] = [
            ("crash", failClosedAttempt(crashFree: false), "crash"),
            ("expiry", failClosedAttempt(unexpired: false), "expiry"),
            ("cancellation", failClosedAttempt(notCancelled: false), "cancellation"),
            ("replay", failClosedAttempt(freshRequest: false), "replay"),
            ("wrong-binding", failClosedAttempt(bindingMatches: false), "wrong binding"),
            ("mixed-state", failClosedAttempt(stateCoherent: false), "mixed state"),
            ("insufficient-teardown", failClosedAttempt(remainingSeconds: 29), "insufficient teardown time"),
            ("svc-wus", failClosedAttempt(route: "SVC_WUS_ACTIVATION"), "disabled route"),
            ("generic-attestation", failClosedAttempt(route: "SVC_ATTEST_GENERIC_CREDENTIAL"), "disabled route"),
        ]
        let filter = ProcessInfo.processInfo.environment["BGOW_AC4_PATH_FILTER"] ?? ""
        let selected = failures.filter { filter.isEmpty || $0.0 == filter }
        XCTAssertFalse(selected.isEmpty, "BGOW_AC4_PATH_FILTER selected no failure path")
        for (label, probe, expectedReason) in selected {
            let fixture = try proofOfAgeFixture(kind: .initial, keys: proofOfAgeKeys(), remaining: 301)
            XCTAssertTrue(fixture.witness.contains { $0.bytesForTest().contains { $0 != 0 } })
            let result = FlowSafetyBoundary.execute(attempt: probe, epoch: fixture.client)
            XCTAssertFalse(result.accepted, label)
            XCTAssertEqual(result.reason, expectedReason, label)
            XCTAssertEqual(result.externalCallCount, 0, label)
            XCTAssertEqual(result.durableWriteCount, 0, label)
            assertMaterialDestroyed(label, fixture: fixture, leakedMaterialCount: result.leakedMaterialCount)
        }
    }

    func testAC4PoAGuardsTerminateAndZeroizeSameKeyStorage() throws {
        let filter = ProcessInfo.processInfo.environment["BGOW_AC4_GUARD_FILTER"] ?? ""
        let labels = ["out-of-order", "wrong-binding", "insufficient-teardown", "retirement-timing"]
        XCTAssertTrue(filter.isEmpty || labels.contains(filter), "BGOW_AC4_GUARD_FILTER selected no guard")

        if filter.isEmpty || filter == "out-of-order" {
            let fixture = try proofOfAgeFixture(kind: .initial, keys: proofOfAgeKeys(), remaining: 301)
            assertGuardDestroys("out-of-order", fixture: fixture) {
                try fixture.client.submit(
                    proofOfAgeExchange(leg: .svcWPWIAKA, keys: proofOfAgeKeys(), remaining: 150),
                    outcome: .success
                )
            }
        }
        if filter.isEmpty || filter == "wrong-binding" {
            let fixture = try proofOfAgeFixture(kind: .initial, keys: proofOfAgeKeys(), remaining: 301)
            assertGuardDestroys("wrong-binding", fixture: fixture) {
                try fixture.client.submit(
                    proofOfAgeExchange(
                        leg: .svcAttestCNonce, keys: proofOfAgeKeys(), remaining: 150,
                        runID: base64Fixture(seed: 99, count: 16)
                    ),
                    outcome: .success
                )
            }
        }
        if filter.isEmpty || filter == "insufficient-teardown" {
            let fixture = try proofOfAgeFixture(kind: .initial, keys: proofOfAgeKeys(), remaining: 301)
            assertGuardDestroys("insufficient-teardown", fixture: fixture) {
                try fixture.client.submit(
                    proofOfAgeExchange(leg: .svcAttestCNonce, keys: proofOfAgeKeys(), remaining: 149),
                    outcome: .success
                )
            }
        }
        if filter.isEmpty || filter == "retirement-timing" {
            let fixture = try proofOfAgeFixture(kind: .daily, keys: proofOfAgeKeys(), remaining: 301)
            for (index, leg) in expectedInitialProofOfAgeLegs.enumerated() {
                try fixture.client.submit(
                    proofOfAgeExchange(leg: leg, keys: proofOfAgeKeys(), remaining: expectedDailyProofOfAgeGates[index]),
                    outcome: .success,
                    monotonicNow: 100
                )
            }
            assertGuardDestroys("retirement-timing", fixture: fixture) {
                try fixture.client.submit(
                    proofOfAgeExchange(leg: .svcStatusRetirement, keys: proofOfAgeKeys(), remaining: 30),
                    outcome: .success,
                    monotonicNow: 219
                )
            }
        }
    }

    func testBGOW00132ObligationToRegressionMappingIsExact() throws {
        let mapping: [String: [String]] = [
            "AC1": ["testAC1ActivationRequiresIndependentRecoveryAndFreshKeystoreControlWithNoWIAKA"],
            "AC2": ["testAC2OneOrderedPIDTransactionOneNonceRecoveryAndAtomicPairReceipt"],
            "AC3": ["testAC3ExactProofOfAgeEpochsThirtyKeysOneRestartAmbiguityBytesAndAtomicRetirement"],
            "AC4": [
                "testAC4EveryFailureAndDisabledRouteTerminatesAndZeroizesSameKeyStorage",
                "testAC4PoAGuardsTerminateAndZeroizeSameKeyStorage",
            ],
        ]
        XCTAssertEqual(Set(mapping.keys), ["AC1", "AC2", "AC3", "AC4"])
        let source = try String(contentsOf: URL(fileURLWithPath: #filePath), encoding: .utf8)
        for testName in mapping.values.flatMap({ $0 }) {
            XCTAssertEqual(source.components(separatedBy: "func \(testName)() throws").count - 1, 1)
        }
        XCTAssertTrue(source.contains("XCTAssertThrowsError"), "mapped regressions discarded their rejection oracle")
        XCTAssertTrue(source.contains("bytesForTest().allSatisfy"), "mapped AC4 regressions discarded their zeroization oracle")
    }
}

private struct ProofOfAgeFixture {
    let client: ProofOfAgeEpochClient
    let material: EphemeralProtocolSecrets
    let witness: [EphemeralSecretBuffer]
}

private func activationRequest() -> ActivationWireRequest {
    ActivationWireRequest(fields: [
        "account_handle": base64Fixture(seed: 1, count: 16),
        "unit_handle": base64Fixture(seed: 2, count: 16),
        "activation_request_id": base64Fixture(seed: 3, count: 16),
        "activation_binding_digest": digestFixture("activation-binding"),
        "activation_attempt": "0",
        "challenge_issued_at": "1970-01-01T00:16:40Z",
        "challenge_expires_at": "1970-01-01T00:21:40Z",
        "webauthn_credential_id": base64Fixture(seed: 4, count: 16),
        "webauthn_rp_id": "selfcare.bg-open-wallet.test",
        "webauthn_origin": "https://selfcare.bg-open-wallet.test",
        "webauthn_user_verification": "VERIFIED",
        "webauthn_confirmation_digest": digestFixture("webauthn-confirmation"),
        "independent_recovery_enrollment": "CONFIRMED",
        "recovery_enrollment_receipt_digest": digestFixture("recovery"),
        "keystore_key_digest": digestFixture("keystore-key"),
        "selected_keystore_evidence_digest": digestFixture("keystore-evidence"),
        "selected_keystore_result": "PASS",
        "user_control_challenge": base64Fixture(seed: 5, count: 32),
        "user_control_proof_digest": digestFixture("user-control"),
        "user_control_result": "PASS",
        "future_attestation_capability": "AUTHORIZED",
        "idempotency_disposition": "FIRST_COMMIT",
        "project_activation_phase": "COMMITTED",
        "arf_resulting_state": "OPERATIONAL",
        "activation_receipt_digest": digestFixture("activation-receipt"),
        "credential_flow_wia_count": "0",
        "credential_flow_ka_count": "0",
        "cancelled": "false",
        "abandoned": "false",
    ])
}

private func requestWith(
    _ request: ActivationWireRequest,
    replacing replacements: [String: String] = [:],
    adding additions: [String: String] = [:]
) -> ActivationWireRequest {
    var fields = request.fields
    for (key, value) in replacements { fields[key] = value }
    for (key, value) in additions { fields[key] = value }
    return ActivationWireRequest(fields: fields)
}

private func pidTransaction(
    parCount: Int = 1,
    tokenCount: Int = 1,
    sharedDPoPKey: Bool = false
) -> PIDAuthorizationTokenTransaction {
    let ordinary = base64Fixture(seed: 33, count: 32)
    return PIDAuthorizationTokenTransaction(
        authorizationRequestID: base64Fixture(seed: 30, count: 16),
        issuanceTransactionID: base64Fixture(seed: 31, count: 16),
        runID: base64Fixture(seed: 32, count: 16),
        authorizationBindingDigest: digestFixture("authorization-binding"),
        wiaDigest: digestFixture("wia"),
        accessTokenDigest: digestFixture("access-token"),
        ordinaryDPoPJKT: ordinary,
        proofOfAgeFamilyDPoPJKT: sharedDPoPKey ? ordinary : base64Fixture(seed: 34, count: 32),
        parCount: parCount, tokenCount: tokenCount, issuedAt: 1_000, expiresAt: 1_900
    )
}

private func pidExchange(_ format: PIDFormat, nonceSeed: Int? = nil) -> PIDCredentialExchange {
    let transaction = pidTransaction()
    let seed = nonceSeed ?? (format == .mdoc ? 40 : 50)
    let target = base64Fixture(seed: format == .mdoc ? 41 : 51, count: 32)
    let nonce = base64Fixture(seed: seed, count: 32)
    return PIDCredentialExchange(
        format: format,
        formatOrdinal: expectedPIDFormats.firstIndex(of: format)!,
        configurationID: expectedPIDConfigurations[format]!,
        credentialEndpoint: "https://pid.bg-open-wallet.test/openid4vci/\(transaction.runID)/credential",
        targetKeyJKT: target, cNonce: nonce, kaNonce: nonce, kaTargetKeyJKT: target,
        proofNonce: nonce, proofJWKJKT: target, proofCount: 1,
        wiaDigest: transaction.wiaDigest, accessTokenDigest: transaction.accessTokenDigest,
        credentialDPoPJKT: transaction.ordinaryDPoPJKT,
        credentialDigest: digestFixture("credential-\(format)-\(seed)"),
        credentialCount: 1, usableBeforePairActivation: false, observedAt: 1_100
    )
}

private func pairReceipt(
    mdoc: PIDCredentialExchange,
    sdJWT: PIDCredentialExchange,
    sdJWTDigest: String? = nil,
    gateLiftCount: Int = 1
) -> PIDPairActivationReceipt {
    let transaction = pidTransaction()
    return PIDPairActivationReceipt(
        issuanceTransactionID: transaction.issuanceTransactionID,
        runID: transaction.runID,
        mdocCredentialDigest: mdoc.credentialDigest,
        sdJWTCredentialDigest: sdJWTDigest ?? sdJWT.credentialDigest,
        mdocTargetKeyJKT: mdoc.targetKeyJKT,
        sdJWTTargetKeyJKT: sdJWT.targetKeyJKT,
        pairBindingDigest: digestFixture("pair-binding"),
        receiptDigest: digestFixture("pair-receipt"),
        activatedAt: 1_100, expiresAt: 87_500, gateLiftCount: gateLiftCount
    )
}

private func proofOfAgeKeys(seed: Int = 60) -> [ProofOfAgeTargetKey] {
    (0..<expectedProofOfAgeKeyCount).map {
        ProofOfAgeTargetKey(ordinal: $0, jkt: base64Fixture(seed: seed + $0, count: 32))
    }
}

private func proofOfAgeSecrets(seed: Int, count: Int = expectedProofOfAgeKeyCount) -> EphemeralProtocolSecrets {
    EphemeralProtocolSecrets(material: (0..<count).map { ordinal in
        Data((0..<32).map { UInt8(truncatingIfNeeded: seed + ordinal + $0 + 1) })
    })
}

private func proofOfAgeFixture(
    kind: ProofOfAgeEpochKind,
    keys: [ProofOfAgeTargetKey],
    remaining: Int64
) throws -> ProofOfAgeFixture {
    let material = proofOfAgeSecrets(seed: keys.first?.ordinal ?? 0)
    return try proofOfAgeFixture(kind: kind, keys: keys, remaining: remaining, material: material)
}

private func proofOfAgeFixture(
    kind: ProofOfAgeEpochKind,
    keys: [ProofOfAgeTargetKey],
    remaining: Int64,
    material: EphemeralProtocolSecrets
) throws -> ProofOfAgeFixture {
    let witness = material.destructionWitnessForTest()
    return ProofOfAgeFixture(
        client: try proofOfAgeClient(kind: kind, keys: keys, remaining: remaining, material: material),
        material: material,
        witness: witness
    )
}

private func proofOfAgeClient(
    kind: ProofOfAgeEpochKind,
    keys: [ProofOfAgeTargetKey],
    remaining: Int64,
    material: EphemeralProtocolSecrets
) throws -> ProofOfAgeEpochClient {
    try ProofOfAgeEpochClient(
        kind: kind,
        epochID: base64Fixture(seed: 70, count: 16),
        runID: base64Fixture(seed: 71, count: 16),
        ordinaryDPoPJKT: base64Fixture(seed: 72, count: 32),
        dedicatedFamilyDPoPJKT: base64Fixture(seed: 73, count: 32),
        initialTargetKeys: keys,
        initialTargetKeyMaterial: material,
        startRemainingSeconds: remaining
    )
}

private func proofOfAgeExchange(
    leg: ProofOfAgeLeg,
    keys: [ProofOfAgeTargetKey],
    remaining: Int64,
    runID: String = base64Fixture(seed: 71, count: 16)
) -> ProofOfAgeExchange {
    let batch = leg == .svcAttestCredential
    return ProofOfAgeExchange(
        leg: leg,
        epochID: base64Fixture(seed: 70, count: 16),
        runID: runID,
        dedicatedFamilyDPoPJKT: base64Fixture(seed: 73, count: 32),
        orderedTargetKeys: keys,
        remainingSeconds: remaining,
        requestBody: batch ? Data((0..<65_536).map { UInt8($0 % 251) }) : Data(),
        responseBody: batch ? Data((0..<1_048_576).map { UInt8($0 % 241) }) : Data(),
        bindingDigest: digestFixture("poa-\(leg)-\(keys.first!.jkt)")
    )
}

private func proofOfAgeGeneration(_ id: UInt64) -> ProofOfAgeGeneration {
    ProofOfAgeGeneration(
        generationID: id,
        statusReferences: (0..<expectedProofOfAgeKeyCount).map { "status-\(id)-\($0)" },
        entries: Dictionary(uniqueKeysWithValues: (0..<expectedProofOfAgeKeyCount).map { ($0, .available) })
    )
}

private func retirementBinding(
    statusReferences: [String] = (0..<expectedProofOfAgeKeyCount).map { "status-1-\($0)" }
) -> ProofOfAgeRetirementBinding {
    ProofOfAgeRetirementBinding(
        predecessorGenerationID: 1, successorGenerationID: 2,
        orderedStatusReferences: statusReferences, targetStatus: "INVALID",
        familyDPoPJKT: base64Fixture(seed: 73, count: 32),
        receiptDigest: digestFixture("retirement-receipt"),
        responseBytes: Data((0..<32_768).map { UInt8($0 % 239) })
    )
}

private func failClosedAttempt(
    route: String = "SVC_ATTEST_POA_CREDENTIAL",
    crashFree: Bool = true,
    unexpired: Bool = true,
    notCancelled: Bool = true,
    freshRequest: Bool = true,
    bindingMatches: Bool = true,
    stateCoherent: Bool = true,
    remainingSeconds: Int64 = 30
) -> FailClosedAttempt {
    FailClosedAttempt(
        route: route, crashFree: crashFree, unexpired: unexpired,
        notCancelled: notCancelled, freshRequest: freshRequest,
        bindingMatches: bindingMatches, stateCoherent: stateCoherent,
        remainingSeconds: remainingSeconds, requiredRemainingSeconds: 30
    )
}

private func assertGuardDestroys(
    _ label: String,
    fixture: ProofOfAgeFixture,
    operation: () throws -> Void,
    file: StaticString = #filePath,
    line: UInt = #line
) {
    XCTAssertTrue(fixture.witness.contains { $0.bytesForTest().contains { $0 != 0 } }, label, file: file, line: line)
    XCTAssertThrowsError(try operation(), label, file: file, line: line)
    assertMaterialDestroyed(label, fixture: fixture, leakedMaterialCount: fixture.client.snapshot().targetKeyCount, file: file, line: line)
}

private func assertMaterialDestroyed(
    _ label: String,
    fixture: ProofOfAgeFixture,
    leakedMaterialCount: Int,
    file: StaticString = #filePath,
    line: UInt = #line
) {
    XCTAssertEqual(fixture.client.snapshot().state, .terminated, label, file: file, line: line)
    XCTAssertEqual(fixture.client.snapshot().targetKeyCount, 0, label, file: file, line: line)
    XCTAssertEqual(leakedMaterialCount, 0, label, file: file, line: line)
    XCTAssertEqual(fixture.material.retainedMaterialCount, 0, label, file: file, line: line)
    XCTAssertTrue(
        fixture.witness.allSatisfy { $0.bytesForTest().allSatisfy { $0 == 0 } },
        "\(label) dropped key references without zeroing the same underlying byte storage",
        file: file,
        line: line
    )
}

private func base64Fixture(seed: Int, count: Int) -> String {
    WalletEncoding.base64URL(Data((0..<count).map { UInt8(truncatingIfNeeded: seed + $0) }))
}

private func digestFixture(_ label: String) -> String {
    try! WalletEncoding.sha256Hex(Data(label.utf8))
}
