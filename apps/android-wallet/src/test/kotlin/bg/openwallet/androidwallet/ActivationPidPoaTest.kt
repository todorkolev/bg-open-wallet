package bg.openwallet.androidwallet

import java.io.File

private val expectedActivationFields = setOf(
    "account_handle",
    "unit_handle",
    "activation_request_id",
    "activation_binding_digest",
    "activation_attempt",
    "challenge_issued_at",
    "challenge_expires_at",
    "webauthn_credential_id",
    "webauthn_rp_id",
    "webauthn_origin",
    "webauthn_user_verification",
    "webauthn_confirmation_digest",
    "independent_recovery_enrollment",
    "recovery_enrollment_receipt_digest",
    "keystore_key_digest",
    "selected_keystore_evidence_digest",
    "selected_keystore_result",
    "user_control_challenge",
    "user_control_proof_digest",
    "user_control_result",
    "future_attestation_capability",
    "idempotency_disposition",
    "project_activation_phase",
    "arf_resulting_state",
    "activation_receipt_digest",
    "credential_flow_wia_count",
    "credential_flow_ka_count",
    "cancelled",
    "abandoned",
)

private val expectedPidFormats = listOf(PidFormat.PID_MDOC, PidFormat.PID_SD_JWT_VC)
private val expectedPidConfigurations = mapOf(
    PidFormat.PID_MDOC to "pid_mdoc_v1",
    PidFormat.PID_SD_JWT_VC to "pid_sd_jwt_vc_v1",
)
private const val expectedPidInvalidNonceRecoveryCount = 1

private val expectedPoaLegs = listOf(
    PoaLeg.SVC_ATTEST_C_NONCE,
    PoaLeg.SVC_WP_WIA_KA,
    PoaLeg.SVC_PID_TOKEN_REFRESH,
    PoaLeg.SVC_PID_DERIVATION_GRANT,
    PoaLeg.SVC_ATTEST_CREDENTIAL,
    PoaLeg.SVC_STATUS_RETIREMENT,
)
private val expectedInitialPoaLegs = expectedPoaLegs.take(5)
private val expectedDailyPoaLegs = expectedPoaLegs
private val expectedInitialPoaGates = listOf(150L, 120L, 90L, 60L, 30L)
private val expectedDailyPoaGates = listOf(300L, 270L, 240L, 210L, 180L, 30L)
private const val expectedPoaKeyCount = 30
private const val expectedPoaNonceRestartCount = 1

private val expectedActiveRoutes = setOf(
    "SVC_WP_ACTIVATION",
    "SVC_WP_ISSUANCE_ATTESTATIONS",
    "SVC_PID_AUTHORIZATION",
    "SVC_PID_TOKEN",
    "SVC_PID_NONCE",
    "SVC_PID_CREDENTIAL",
    "SVC_PID_PAIR_ACTIVATION",
    "SVC_PID_POA_GRANT",
    "SVC_ATTEST_POA_NONCE",
    "SVC_ATTEST_POA_CREDENTIAL",
    "SVC_STATUS_POA_RETIREMENT",
    "SVC_VERIFIER_ONLINE_PRESENTATION",
    "APP_VERIFIER_PROXIMITY_PRESENTATION",
    "PKG_TESTKIT_SYNTHETIC_SIGNING_CA",
    "SVC_VAL_SYNTHETIC_SIGNING",
    "APP_SELFCARE_RECOVERY_HANDOFF",
    "ADP_SUPPORT_HANDOFF",
    "CONTROLLER_RIGHTS_HANDOFF",
)

private val expectedContractOperations = mapOf(
    "CTR-001" to setOf(
        "INSTALL_WALLET_UNIT",
        "ACTIVATE_WALLET_UNIT",
        "RECONCILE_WALLET_UNIT_ACTIVATION",
        "ISSUE_ONE_PROCESS_WIA",
        "ISSUE_PID_NONCE_BOUND_KA",
        "ISSUE_POA_30_KEY_NONCE_BOUND_KA",
        "CHANGE_WALLET_UNIT_STATUS",
    ),
    "CTR-002" to setOf(
        "VERIFY_ANDROID_CALLBACK_ASSOCIATION",
        "VERIFY_IOS_CALLBACK_ASSOCIATION",
        "SUBMIT_PID_PAR",
        "CONSUME_PID_AUTHORIZATION_CALLBACK",
        "EXCHANGE_PID_AUTHORIZATION_CODE",
        "OBTAIN_PID_MDOC_C_NONCE",
        "OBTAIN_PID_SD_JWT_VC_C_NONCE",
        "ISSUE_PID_MDOC_CREDENTIAL",
        "ISSUE_PID_SD_JWT_VC_CREDENTIAL",
        "COMPLETE_ORDERED_PID_CREDENTIAL_SEQUENCE",
        "RESTART_ONE_PID_FORMAT_AFTER_INVALID_NONCE",
        "COMPENSATE_PARTIAL_PID_RESULT",
        "ACTIVATE_PID_PAIR_ATOMICALLY",
        "ISSUE_WALLET_TO_ATTESTATION_GRANT",
    ),
    "CTR-010" to setOf(
        "PUBLISH_SIGNED_STATUS_LIST",
        "ALLOCATE_STATUS_INDEX_CAS",
        "PUBLISH_PID_PAIR_STATUS_SNAPSHOT",
        "REGISTER_WIA_KA_TO_30_POA_ASSOCIATION",
        "CASCADE_STATUS_INVALIDATION",
    ),
    "CTR-025" to setOf("VERIFY_NO_ROUTE"),
    "CTR-026" to setOf(
        "REQUEST_30_POA_CREDENTIALS_ON_STANDARD_ENDPOINT",
        "REGISTER_30_POA_STATUS_ASSOCIATION",
        "RETURN_EXACT_30_POA_CREDENTIALS",
    ),
    "CTR-043" to setOf(
        "RETURN_DEVICE_CAPABILITY_EVIDENCE",
        "EXECUTE_DEVICE_KEY_OPERATION",
        "AUTHORIZE_DEVICE_OPERATION",
        "EXECUTE_READER_AUTH_OPERATION",
    ),
)

internal val activationPidPoaRegressions = listOf(
    Regression("BGOW-001.29 AC1 activation requires independent recovery and fresh keystore control with no WIA KA", 8) {
        check(ActivationContract.CONTRACT_ID == "CTR-001")
        check(ActivationContract.exactActivationFields == expectedActivationFields)

        val baseline = activationRequest()
        val client = WalletUnitActivationClient()
        assertFlowFails { client.activate(baseline.copy(fields = baseline.fields + ("independent_recovery_enrollment" to "MISSING")), 1_100) }
        check(client.state == WalletUnitActivationState.INSTALLED)
        assertFlowFails { client.activate(baseline.copy(fields = baseline.fields + ("selected_keystore_result" to "FAIL")), 1_100) }
        check(client.state == WalletUnitActivationState.INSTALLED)
        assertFlowFails { client.activate(baseline.copy(fields = baseline.fields + ("user_control_result" to "FAIL")), 1_100) }
        check(client.state == WalletUnitActivationState.INSTALLED)
        assertFlowFails { client.activate(baseline.copy(fields = baseline.fields + ("credential_flow_wia_count" to "1")), 1_100) }
        assertFlowFails { client.activate(baseline.copy(fields = baseline.fields + ("credential_flow_ka_count" to "1")), 1_100) }
        assertFlowFails { client.activate(baseline.copy(fields = baseline.fields + ("credential_flow_wia" to "valid-credential-flow-wia")), 1_100) }
        check(client.state == WalletUnitActivationState.INSTALLED)
        assertFlowFails { client.activate(baseline.copy(fields = baseline.fields + ("credential_flow_ka" to "valid-credential-flow-ka")), 1_100) }
        check(client.state == WalletUnitActivationState.INSTALLED)
        assertFlowFails { WalletUnitActivationClient().activate(baseline, 1_300) }

        val receipt = client.activate(baseline, 1_100)
        check(receipt.state == WalletUnitActivationState.OPERATIONAL)
        check(client.state == WalletUnitActivationState.OPERATIONAL)
        val replay = baseline.copy(fields = baseline.fields + ("idempotency_disposition" to "SAME_COMMITTED_RESULT"))
        check(client.activate(replay, 1_100) === receipt)
        assertFlowFails {
            client.activate(replay.copy(fields = replay.fields + ("activation_binding_digest" to digestFixture("conflict"))), 1_100)
        }

        val cancelled = WalletUnitActivationClient()
        cancelled.cancel()
        check(cancelled.state == WalletUnitActivationState.CANCELLED_NON_OPERATIONAL)
        val crashed = WalletUnitActivationClient()
        check(crashed.recoverAfterCrash(null) == WalletUnitActivationState.FAILED_NON_OPERATIONAL)
    },
    Regression("BGOW-001.29 AC2 one ordered PID transaction one nonce recovery and atomic pair receipt", 9) {
        check(PidFormat.entries.toList() == expectedPidFormats)
        check(PidContract.exactFormatOrder == expectedPidFormats)
        check(PidContract.configurationByFormat == expectedPidConfigurations)
        check(PidContract.MAX_INVALID_NONCE_RECOVERIES == expectedPidInvalidNonceRecoveryCount)
        assertFlowFails { PidIssuanceClient(pidTransaction().copy(parCount = 2)) }
        assertFlowFails { PidIssuanceClient(pidTransaction().copy(tokenCount = 2)) }
        assertFlowFails {
            PidIssuanceClient(pidTransaction().copy(proofOfAgeFamilyDpopJkt = pidTransaction().ordinaryDpopJkt))
        }

        val outOfOrder = PidIssuanceClient(pidTransaction())
        assertFlowFails { outOfOrder.submit(pidExchange(PidFormat.PID_SD_JWT_VC), PidCredentialOutcome.SUCCESS) }
        check(outOfOrder.snapshot().pendingCredentialCount == 0)

        val client = PidIssuanceClient(pidTransaction())
        val firstAttempt = pidExchange(PidFormat.PID_MDOC, nonceSeed = 10)
        client.submit(firstAttempt, PidCredentialOutcome.AUTHENTICATED_INVALID_NONCE_NO_SIDE_EFFECTS)
        check(client.snapshot().invalidNonceRecoveryCount == 1)
        assertFlowFails { client.submit(firstAttempt, PidCredentialOutcome.SUCCESS) }
        val recovered = firstAttempt.copy(
            cNonce = b64(11, 32),
            kaNonce = b64(11, 32),
            proofNonce = b64(11, 32),
        )
        client.submit(recovered, PidCredentialOutcome.SUCCESS)
        val sdJwt = pidExchange(PidFormat.PID_SD_JWT_VC, nonceSeed = 20)
        client.submit(sdJwt, PidCredentialOutcome.SUCCESS)
        check(client.snapshot() == PidClientSnapshot(PidTransactionState.PAIR_PENDING, 1, 1, 1, 2, 0, 0))

        val wrongReceipt = pairReceipt(recovered, sdJwt).copy(sdJwtCredentialDigest = digestFixture("mixed-other-transaction"))
        assertFlowFails { client.activate(wrongReceipt, 1_200) }
        assertFlowFails { client.activate(pairReceipt(recovered, sdJwt).copy(gateLiftCount = 2), 1_200) }
        check(client.snapshot().activeCredentialCount == 0)
        val receipt = pairReceipt(recovered, sdJwt)
        check(client.activate(receipt, 1_200) == receipt)
        check(client.snapshot().activeCredentialCount == 2)

        val exhausted = PidIssuanceClient(pidTransaction())
        val invalid = pidExchange(PidFormat.PID_MDOC, nonceSeed = 30)
        exhausted.submit(invalid, PidCredentialOutcome.AUTHENTICATED_INVALID_NONCE_NO_SIDE_EFFECTS)
        val second = invalid.copy(cNonce = b64(31, 32), kaNonce = b64(31, 32), proofNonce = b64(31, 32))
        assertFlowFails { exhausted.submit(second, PidCredentialOutcome.AUTHENTICATED_INVALID_NONCE_NO_SIDE_EFFECTS) }
        check(exhausted.snapshot().state == PidTransactionState.TERMINATED)
        check(exhausted.snapshot().pendingCredentialCount == 0 && exhausted.snapshot().activeCredentialCount == 0)

        val partial = PidIssuanceClient(pidTransaction())
        partial.submit(pidExchange(PidFormat.PID_MDOC), PidCredentialOutcome.SUCCESS)
        partial.cancelOrCrash()
        check(partial.snapshot().compensationCount == 1 && partial.snapshot().activeCredentialCount == 0)
    },
    Regression("BGOW-001.29 AC3 exact PoA epochs thirty keys one restart ambiguity bytes and atomic retirement", 10) {
        check(PoaLeg.entries.toList() == expectedPoaLegs)
        check(ProofOfAgeContract.initialLegs == expectedInitialPoaLegs)
        check(ProofOfAgeContract.dailyLegs == expectedDailyPoaLegs)
        check(ProofOfAgeContract.initialRemainingTimeGates == expectedInitialPoaGates)
        check(ProofOfAgeContract.dailyRemainingTimeGates == expectedDailyPoaGates)
        check(ProofOfAgeContract.KEY_COUNT == expectedPoaKeyCount)
        check(ProofOfAgeContract.MAX_INVALID_NONCE_RESTARTS == expectedPoaNonceRestartCount)

        assertFlowFails { poaClient(PoaEpochKind.INITIAL, poaKeys().dropLast(1), 301) }
        val outOfOrderPoa = poaClient(PoaEpochKind.INITIAL, poaKeys(), 301)
        assertFlowFails {
            outOfOrderPoa.submit(
                poaExchange(PoaLeg.SVC_WP_WIA_KA, poaKeys(), 150),
                PoaExchangeOutcome.SUCCESS,
            )
        }
        val initial = poaClient(PoaEpochKind.INITIAL, poaKeys(), 301)
        expectedInitialPoaLegs.forEachIndexed { index, leg ->
            initial.submit(poaExchange(leg, poaKeys(), expectedInitialPoaGates[index]), PoaExchangeOutcome.SUCCESS, 10)
        }
        // Positional equality over the whole snapshot: the committed epoch has
        // its 30 live target keys, asked for 30 credentials and issued them.
        check(initial.snapshot() == PoaEpochSnapshot(PoaEpochState.COMMITTED, null, 5, 0, 0, 30, 30, 30))

        val tooEarlyDaily = poaClient(PoaEpochKind.DAILY, poaKeys(), 301)
        expectedInitialPoaLegs.forEachIndexed { index, leg ->
            tooEarlyDaily.submit(poaExchange(leg, poaKeys(), expectedDailyPoaGates[index]), PoaExchangeOutcome.SUCCESS, 100)
        }
        check(tooEarlyDaily.snapshot().state == PoaEpochState.WAITING_RETIREMENT_BARRIER)
        assertFlowFails {
            tooEarlyDaily.submit(poaExchange(PoaLeg.SVC_STATUS_RETIREMENT, poaKeys(), 30), PoaExchangeOutcome.SUCCESS, 219)
        }
        val daily = poaClient(PoaEpochKind.DAILY, poaKeys(), 301)
        expectedInitialPoaLegs.forEachIndexed { index, leg ->
            daily.submit(poaExchange(leg, poaKeys(), expectedDailyPoaGates[index]), PoaExchangeOutcome.SUCCESS, 100)
        }
        daily.submit(poaExchange(PoaLeg.SVC_STATUS_RETIREMENT, poaKeys(), 30), PoaExchangeOutcome.SUCCESS, 220)
        check(daily.snapshot().normalConnectionCount == 6 && daily.snapshot().state == PoaEpochState.COMMITTED)

        val reusedKeys = poaClient(PoaEpochKind.INITIAL, poaKeys(), 301)
        expectedInitialPoaLegs.dropLast(1).forEachIndexed { index, leg ->
            reusedKeys.submit(poaExchange(leg, poaKeys(), expectedInitialPoaGates[index]), PoaExchangeOutcome.SUCCESS)
        }
        reusedKeys.submit(
            poaExchange(PoaLeg.SVC_ATTEST_CREDENTIAL, poaKeys(), 30),
            PoaExchangeOutcome.AUTHENTICATED_INVALID_NONCE_NO_SIDE_EFFECTS,
        )
        assertFlowFails { reusedKeys.restartAfterInvalidNonce(poaKeys(), poaSecrets(200), 150) }

        val restarted = poaClient(PoaEpochKind.INITIAL, poaKeys(), 301)
        expectedInitialPoaLegs.dropLast(1).forEachIndexed { index, leg ->
            restarted.submit(poaExchange(leg, poaKeys(), expectedInitialPoaGates[index]), PoaExchangeOutcome.SUCCESS)
        }
        restarted.submit(
            poaExchange(PoaLeg.SVC_ATTEST_CREDENTIAL, poaKeys(), 30),
            PoaExchangeOutcome.AUTHENTICATED_INVALID_NONCE_NO_SIDE_EFFECTS,
        )
        val replacementKeys = poaKeys(120)
        restarted.restartAfterInvalidNonce(replacementKeys, poaSecrets(120), 150)
        expectedInitialPoaLegs.forEachIndexed { index, leg ->
            restarted.submit(poaExchange(leg, replacementKeys, expectedInitialPoaGates[index]), PoaExchangeOutcome.SUCCESS)
        }
        check(restarted.snapshot().invalidNonceRestartCount == 1)
        check(restarted.snapshot().normalConnectionCount == 5 && restarted.snapshot().recoveryConnectionCount == 5)

        val exhaustedPoa = poaClient(PoaEpochKind.INITIAL, poaKeys(), 301)
        expectedInitialPoaLegs.dropLast(1).forEachIndexed { index, leg ->
            exhaustedPoa.submit(poaExchange(leg, poaKeys(), expectedInitialPoaGates[index]), PoaExchangeOutcome.SUCCESS)
        }
        exhaustedPoa.submit(
            poaExchange(PoaLeg.SVC_ATTEST_CREDENTIAL, poaKeys(), 30),
            PoaExchangeOutcome.AUTHENTICATED_INVALID_NONCE_NO_SIDE_EFFECTS,
        )
        exhaustedPoa.restartAfterInvalidNonce(replacementKeys, poaSecrets(120), 150)
        expectedInitialPoaLegs.dropLast(1).forEachIndexed { index, leg ->
            exhaustedPoa.submit(poaExchange(leg, replacementKeys, expectedInitialPoaGates[index]), PoaExchangeOutcome.SUCCESS)
        }
        assertFlowFails {
            exhaustedPoa.submit(
                poaExchange(PoaLeg.SVC_ATTEST_CREDENTIAL, replacementKeys, 30),
                PoaExchangeOutcome.AUTHENTICATED_INVALID_NONCE_NO_SIDE_EFFECTS,
            )
        }
        check(exhaustedPoa.snapshot().state == PoaEpochState.TERMINATED && exhaustedPoa.snapshot().targetKeyCount == 0)

        val ambiguous = poaClient(PoaEpochKind.INITIAL, poaKeys(), 301)
        expectedInitialPoaLegs.dropLast(1).forEachIndexed { index, leg ->
            ambiguous.submit(poaExchange(leg, poaKeys(), expectedInitialPoaGates[index]), PoaExchangeOutcome.SUCCESS)
        }
        val ambiguousExchange = poaExchange(PoaLeg.SVC_ATTEST_CREDENTIAL, poaKeys(), 30)
        ambiguous.submit(ambiguousExchange, PoaExchangeOutcome.AMBIGUOUS_AFTER_SEND)
        val firstRecovery = ambiguous.recoverAmbiguousBatch(ambiguousExchange.requestBody.copyOf(), ambiguousExchange.responseBody.copyOf())
        val secondRecovery = ambiguous.recoverAmbiguousBatch(ambiguousExchange.requestBody.copyOf(), ambiguousExchange.responseBody.copyOf())
        check(firstRecovery.contentEquals(secondRecovery) && firstRecovery.contentEquals(ambiguousExchange.responseBody))
        val alteredRequest = ambiguousExchange.requestBody.copyOf().also { it[it.lastIndex] = 1 }
        assertFlowFails { ambiguous.recoverAmbiguousBatch(alteredRequest, ambiguousExchange.responseBody) }
        val altered = ambiguousExchange.responseBody.copyOf().also { it[it.lastIndex] = 1 }
        assertFlowFails { ambiguous.recoverAmbiguousBatch(ambiguousExchange.requestBody, altered) }

        val dailyAmbiguous = poaClient(PoaEpochKind.DAILY, poaKeys(), 301)
        expectedInitialPoaLegs.dropLast(1).forEachIndexed { index, leg ->
            dailyAmbiguous.submit(poaExchange(leg, poaKeys(), expectedDailyPoaGates[index]), PoaExchangeOutcome.SUCCESS)
        }
        dailyAmbiguous.submit(
            poaExchange(PoaLeg.SVC_ATTEST_CREDENTIAL, poaKeys(), 180),
            PoaExchangeOutcome.AMBIGUOUS_AFTER_SEND,
        )
        dailyAmbiguous.recoverAmbiguousBatch(ambiguousExchange.requestBody, ambiguousExchange.responseBody, 100)
        dailyAmbiguous.submit(
            poaExchange(PoaLeg.SVC_STATUS_RETIREMENT, poaKeys(), 30),
            PoaExchangeOutcome.SUCCESS,
            220,
        )
        check(dailyAmbiguous.snapshot().state == PoaEpochState.COMMITTED)

        val envelope = BgowPadV1.encode("wire".toByteArray(), 64, ByteArray(48) { it.toByte() })
        check(BgowPadV1.decode(envelope, 64).contentEquals("wire".toByteArray()))
        val encoded = Encoding.base64Url(envelope)
        check(Encoding.base64Url(Encoding.decodeBase64Url(encoded, "PoA padded fixture")) == encoded)

        val generations = ProofOfAgeGenerationStore(poaGeneration(1))
        generations.cutover(poaGeneration(2), 500)
        check(generations.snapshot() == PoaGenerationSnapshot(2, 1, 1, false))
        val binding = retirementBinding()
        assertFlowFails { generations.retirePrior(binding.copy(orderedStatusReferences = binding.orderedStatusReferences.dropLast(1)), 620) }
        check(generations.snapshot() == PoaGenerationSnapshot(2, 1, 1, false))
        val retirement = generations.retirePrior(binding, 620)
        check(retirement.contentEquals(binding.responseBytes))
        check(generations.retirePrior(binding.copy(responseBytes = binding.responseBytes.copyOf()), 620).contentEquals(retirement))
        assertFlowFails { generations.retirePrior(binding.copy(receiptDigest = digestFixture("other-retirement")), 620) }
        check(generations.snapshot() == PoaGenerationSnapshot(2, null, 1, true))

        val leasedPredecessor = poaGeneration(1).also { it.entries[0] = PoolEntryState.RESERVED }
        val blockedRetirement = ProofOfAgeGenerationStore(leasedPredecessor)
        blockedRetirement.cutover(poaGeneration(2), 500)
        assertFlowFails { blockedRetirement.retirePrior(binding, 620) }
        check(blockedRetirement.snapshot() == PoaGenerationSnapshot(2, 1, 1, false))

        val pool = ProofOfAgeGenerationStore(poaGeneration(1))
        pool.reserve(0)
        pool.cancelBeforeConsuming(0)
        pool.reserve(0)
        pool.beginConsuming(0)
        pool.crashRecovery(0)
        assertFlowFails { pool.reserve(0) }
    },
    Regression("BGOW-001.29 AC4 every failure and disabled route fails closed without leakage", 11) {
        check(ActiveClientRoutes.exact == expectedActiveRoutes)
        check(GeneratedContractSurface.operations == expectedContractOperations)
        verifyGeneratedContractOperations()

        val baseline = failClosedAttempt()
        val acceptedFixture = poaFixture(PoaEpochKind.INITIAL, poaKeys(), 301)
        val accepted = FlowSafetyBoundary.execute(baseline, acceptedFixture.client)
        check(accepted == FailClosedResult(true, 1, 1, 0, "accepted"))
        check(acceptedFixture.client.snapshot().state == PoaEpochState.RUNNING)
        check(acceptedFixture.client.snapshot().targetKeyCount == expectedPoaKeyCount)

        val failures = listOf(
            baseline.copy(crashFree = false) to "crash",
            baseline.copy(unexpired = false) to "expiry",
            baseline.copy(notCancelled = false) to "cancellation",
            baseline.copy(freshRequest = false) to "replay",
            baseline.copy(bindingMatches = false) to "wrong binding",
            baseline.copy(stateCoherent = false) to "mixed state",
            baseline.copy(remainingSeconds = 29) to "insufficient teardown time",
        )
        check(failures.size == 7)
        val pathFilter = System.getenv("BGOW_AC4_PATH_FILTER").orEmpty()
        val selectedFailures = failures.filter { pathFilter.isBlank() || it.second == pathFilter }
        check(selectedFailures.isNotEmpty()) { "BGOW_AC4_PATH_FILTER selected no AC4 failure path" }
        selectedFailures.forEach { (probe, expectedReason) ->
            val fixture = poaFixture(PoaEpochKind.INITIAL, poaKeys(), 301)
            val result = FlowSafetyBoundary.execute(probe, fixture.client)
            check(!result.accepted && result.reason == expectedReason)
            check(result.externalCallCount == 0 && result.durableWriteCount == 0)
            assertPoaMaterialDestroyed(expectedReason, fixture, result.leakedMaterialCount)
        }

        if (pathFilter.isBlank()) {
            listOf("SVC_WUS_ACTIVATION", "SVC_ATTEST_GENERIC_CREDENTIAL").forEach { route ->
                val fixture = poaFixture(PoaEpochKind.INITIAL, poaKeys(), 301)
                val result = FlowSafetyBoundary.execute(baseline.copy(route = route), fixture.client)
                check(!result.accepted && result.reason == "disabled route")
                check(result.externalCallCount == 0 && result.durableWriteCount == 0)
                assertPoaMaterialDestroyed("disabled route $route", fixture, result.leakedMaterialCount)
            }

            val outOfOrder = poaFixture(PoaEpochKind.INITIAL, poaKeys(), 301)
            assertPoaGuardDestroys("out-of-order", outOfOrder) {
                outOfOrder.client.submit(
                    poaExchange(PoaLeg.SVC_WP_WIA_KA, poaKeys(), 150),
                    PoaExchangeOutcome.SUCCESS,
                )
            }

            val wrongBinding = poaFixture(PoaEpochKind.INITIAL, poaKeys(), 301)
            assertPoaGuardDestroys("wrong binding", wrongBinding) {
                wrongBinding.client.submit(
                    poaExchange(PoaLeg.SVC_ATTEST_C_NONCE, poaKeys(), 150).copy(runId = b64(99, 16)),
                    PoaExchangeOutcome.SUCCESS,
                )
            }

            val insufficient = poaFixture(PoaEpochKind.INITIAL, poaKeys(), 301)
            assertPoaGuardDestroys("insufficient teardown time", insufficient) {
                insufficient.client.submit(
                    poaExchange(PoaLeg.SVC_ATTEST_C_NONCE, poaKeys(), 149),
                    PoaExchangeOutcome.SUCCESS,
                )
            }

            val retirement = poaFixture(PoaEpochKind.DAILY, poaKeys(), 301)
            expectedInitialPoaLegs.forEachIndexed { index, leg ->
                retirement.client.submit(
                    poaExchange(leg, poaKeys(), expectedDailyPoaGates[index]),
                    PoaExchangeOutcome.SUCCESS,
                    100,
                )
            }
            assertPoaGuardDestroys("retirement timing", retirement) {
                retirement.client.submit(
                    poaExchange(PoaLeg.SVC_STATUS_RETIREMENT, poaKeys(), 30),
                    PoaExchangeOutcome.SUCCESS,
                    219,
                )
            }
        }

        val publicResultTypes = listOf(
            ActivationReceipt::class.java,
            PidClientSnapshot::class.java,
            PoaEpochSnapshot::class.java,
            PoaGenerationSnapshot::class.java,
            FailClosedResult::class.java,
        )
        publicResultTypes.flatMap { it.declaredFields.toList() }.forEach { field ->
            check(field.type != ByteArray::class.java) { "public result leaks bytes through ${field.name}" }
            check("private" !in field.name.lowercase() && "accessToken" !in field.name && "credentialBytes" !in field.name)
        }
    },
)

private fun activationRequest(): ActivationWireRequest = ActivationWireRequest(linkedMapOf(
    "account_handle" to b64(1, 16),
    "unit_handle" to b64(2, 16),
    "activation_request_id" to b64(3, 16),
    "activation_binding_digest" to digestFixture("activation-binding"),
    "activation_attempt" to "0",
    "challenge_issued_at" to "1970-01-01T00:16:40Z",
    "challenge_expires_at" to "1970-01-01T00:21:40Z",
    "webauthn_credential_id" to b64(4, 16),
    "webauthn_rp_id" to "selfcare.bg-open-wallet.test",
    "webauthn_origin" to "https://selfcare.bg-open-wallet.test",
    "webauthn_user_verification" to "VERIFIED",
    "webauthn_confirmation_digest" to digestFixture("webauthn-confirmation"),
    "independent_recovery_enrollment" to "CONFIRMED",
    "recovery_enrollment_receipt_digest" to digestFixture("recovery"),
    "keystore_key_digest" to digestFixture("keystore-key"),
    "selected_keystore_evidence_digest" to digestFixture("keystore-evidence"),
    "selected_keystore_result" to "PASS",
    "user_control_challenge" to b64(5, 32),
    "user_control_proof_digest" to digestFixture("user-control"),
    "user_control_result" to "PASS",
    "future_attestation_capability" to "AUTHORIZED",
    "idempotency_disposition" to "FIRST_COMMIT",
    "project_activation_phase" to "COMMITTED",
    "arf_resulting_state" to "OPERATIONAL",
    "activation_receipt_digest" to digestFixture("activation-receipt"),
    "credential_flow_wia_count" to "0",
    "credential_flow_ka_count" to "0",
    "cancelled" to "false",
    "abandoned" to "false",
))

private fun pidTransaction() = PidAuthorizationTokenTransaction(
    b64(30, 16),
    b64(31, 16),
    b64(32, 16),
    digestFixture("authorization-binding"),
    digestFixture("wia"),
    digestFixture("access-token"),
    b64(33, 32),
    b64(34, 32),
    parCount = 1,
    tokenCount = 1,
    issuedAt = 1_000,
    expiresAt = 1_900,
)

private fun pidExchange(format: PidFormat, nonceSeed: Int = if (format == PidFormat.PID_MDOC) 40 else 50): PidCredentialExchange {
    val transaction = pidTransaction()
    val target = b64(if (format == PidFormat.PID_MDOC) 41 else 51, 32)
    val nonce = b64(nonceSeed, 32)
    return PidCredentialExchange(
        format,
        expectedPidFormats.indexOf(format),
        expectedPidConfigurations.getValue(format),
        "https://pid.bg-open-wallet.test/openid4vci/${transaction.runId}/credential",
        target,
        nonce,
        nonce,
        target,
        nonce,
        target,
        proofCount = 1,
        transaction.wiaDigest,
        transaction.accessTokenDigest,
        transaction.ordinaryDpopJkt,
        digestFixture("credential-$format-$nonceSeed"),
        credentialCount = 1,
        usableBeforePairActivation = false,
        observedAt = 1_100,
    )
}

private fun pairReceipt(mdoc: PidCredentialExchange, sdJwt: PidCredentialExchange): PidPairActivationReceipt {
    val transaction = pidTransaction()
    return PidPairActivationReceipt(
        transaction.issuanceTransactionId,
        transaction.runId,
        mdoc.credentialDigest,
        sdJwt.credentialDigest,
        mdoc.targetKeyJkt,
        sdJwt.targetKeyJkt,
        digestFixture("pair-binding"),
        digestFixture("pair-receipt"),
        activatedAt = 1_100,
        expiresAt = 87_500,
        gateLiftCount = 1,
    )
}

private fun poaKeys(seed: Int = 60): List<PoaTargetKey> = (0 until expectedPoaKeyCount).map { ordinal ->
    PoaTargetKey(ordinal, b64(seed + ordinal, 32))
}

private data class PoaFixture(
    val client: ProofOfAgeEpochClient,
    val material: EphemeralProtocolSecrets,
    val destructionWitness: List<ByteArray>,
)

private fun poaClient(kind: PoaEpochKind, keys: List<PoaTargetKey>, remaining: Long) =
    poaFixture(kind, keys, remaining).client

private fun poaFixture(kind: PoaEpochKind, keys: List<PoaTargetKey>, remaining: Long): PoaFixture {
    val material = poaSecrets(keys.firstOrNull()?.ordinal ?: 0)
    val witness = material.destructionWitnessForTest()
    return PoaFixture(
        ProofOfAgeEpochClient(
            kind,
            b64(70, 16),
            b64(71, 16),
            b64(72, 32),
            b64(73, 32),
            keys,
            material,
            remaining,
        ),
        material,
        witness,
    )
}

private fun poaSecrets(seed: Int) = EphemeralProtocolSecrets(
    (0 until expectedPoaKeyCount).map { ordinal ->
        ByteArray(32) { index -> (seed + ordinal + index + 1).toByte() }
    },
)

private fun assertPoaGuardDestroys(label: String, fixture: PoaFixture, operation: () -> Unit) {
    assertFlowFails(operation)
    assertPoaMaterialDestroyed(label, fixture, fixture.client.snapshot().targetKeyCount)
}

private fun assertPoaMaterialDestroyed(label: String, fixture: PoaFixture, leakedMaterialCount: Int) {
    val snapshot = fixture.client.snapshot()
    check(
        snapshot.state == PoaEpochState.TERMINATED &&
            snapshot.targetKeyCount == 0 &&
            leakedMaterialCount == 0
    ) {
        "$label terminal snapshot state=${snapshot.state} " +
            "targetKeyCount=${snapshot.targetKeyCount} retainedMaterialCount=$leakedMaterialCount"
    }
    check(fixture.material.retainedMaterialCount() == 0) { "$label retained target-key references" }
    check(fixture.destructionWitness.all { bytes -> bytes.all { it == 0.toByte() } }) {
        "$label dropped target-key references without zeroing their bytes"
    }
}

private fun poaExchange(leg: PoaLeg, keys: List<PoaTargetKey>, remaining: Long): PoaExchange {
    val batch = leg == PoaLeg.SVC_ATTEST_CREDENTIAL
    return PoaExchange(
        leg,
        b64(70, 16),
        b64(71, 16),
        b64(73, 32),
        keys,
        remaining,
        if (batch) ByteArray(65_536) { (it % 251).toByte() } else ByteArray(0),
        if (batch) ByteArray(1_048_576) { (it % 241).toByte() } else ByteArray(0),
        digestFixture("poa-$leg-${keys.first().jkt}"),
    )
}

private fun poaGeneration(id: Long): PoaGeneration = PoaGeneration(
    id,
    (0 until expectedPoaKeyCount).map { "status-$id-$it" },
    (0 until expectedPoaKeyCount).associateWith { PoolEntryState.AVAILABLE }.toMutableMap(),
)

private fun retirementBinding() = PoaRetirementBinding(
    predecessorGenerationId = 1,
    successorGenerationId = 2,
    orderedStatusReferences = (0 until expectedPoaKeyCount).map { "status-1-$it" },
    targetStatus = "INVALID",
    familyDpopJkt = b64(73, 32),
    receiptDigest = digestFixture("retirement-receipt"),
    responseBytes = ByteArray(32_768) { (it % 239).toByte() },
)

private fun failClosedAttempt() = FailClosedAttempt(
    route = "SVC_ATTEST_POA_CREDENTIAL",
    crashFree = true,
    unexpired = true,
    notCancelled = true,
    freshRequest = true,
    bindingMatches = true,
    stateCoherent = true,
    remainingSeconds = 30,
    requiredRemainingSeconds = 30,
)

private fun verifyGeneratedContractOperations() {
    val directories = mapOf(
        "CTR-001" to "wallet-provider",
        "CTR-002" to "pid-issuance",
        "CTR-010" to "status",
        "CTR-025" to "wallet-unit-service",
        "CTR-026" to "attestation-issuance",
        "CTR-043" to "device-evidence",
    )
    check(directories.keys == expectedContractOperations.keys)
    directories.forEach { (contractId, directory) ->
        val relativePath = "packages/contracts/$directory/v1/contract-model.json"
        val modelFile = listOf(
            File("../..", relativePath),
            File(relativePath),
            File("/workspace", relativePath),
        ).singleOrNull(File::isFile) ?: error("generated contract model not found: $relativePath")
        val model = modelFile.readText()
        check("\"contract_id\":\"$contractId\"" in model)
        val generatedOperations = Regex("\"operation\":\"([A-Z0-9_]+)\"")
            .findAll(model)
            .map { it.groupValues[1] }
            .toSet()
        check(generatedOperations == expectedContractOperations.getValue(contractId)) {
            "generated $contractId operation surface drifted"
        }
        if (contractId == "CTR-001") {
            val activationStart = model.indexOf("\"name\":\"activate_unit\"")
            check(activationStart >= 0) { "activate_unit missing from generated CTR-001" }
            val fieldsStart = model.indexOf("\"payload_fields\":[", activationStart)
            val fieldsEnd = model.indexOf(']', fieldsStart)
            check(fieldsStart >= activationStart && fieldsEnd > fieldsStart) { "activate_unit payload fields are malformed" }
            val generatedFields = Regex("\"name\":\"([^\"]+)\"")
                .findAll(model.substring(fieldsStart, fieldsEnd))
                .map { it.groupValues[1] }
                .toSet()
            check(generatedFields == expectedActivationFields) { "Android activation fields drifted from generated CTR-001" }
        }
    }
}

private fun b64(seed: Int, size: Int): String = Encoding.base64Url(ByteArray(size) { index -> (seed + index).toByte() })
private fun digestFixture(label: String): String = Encoding.lowercaseHex(Encoding.sha256(label.toByteArray()))

private fun assertFlowFails(block: () -> Unit) {
    var failed = false
    try {
        block()
    } catch (_: IllegalArgumentException) {
        failed = true
    } catch (_: IllegalStateException) {
        failed = true
    }
    check(failed) { "expected flow rejection" }
}
