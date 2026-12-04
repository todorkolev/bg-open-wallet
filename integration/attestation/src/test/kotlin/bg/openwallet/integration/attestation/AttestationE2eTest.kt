package bg.openwallet.integration.attestation

import bg.openwallet.attestationprovider.AttestationStateStore
import bg.openwallet.attestationprovider.BatchPhase
import bg.openwallet.attestationprovider.B64
import bg.openwallet.attestationprovider.BgowPad
import bg.openwallet.attestationprovider.CredentialRequest
import bg.openwallet.attestationprovider.ExactBytes
import bg.openwallet.attestationprovider.FailureReason as AttestFailureReason
import bg.openwallet.attestationprovider.Jcs
import bg.openwallet.attestationprovider.Jose
import bg.openwallet.attestationprovider.NonceState
import bg.openwallet.attestationprovider.ProtocolFailure as AttestProtocolFailure
import bg.openwallet.attestationprovider.PublicJwk
import bg.openwallet.attestationprovider.ResponseReleaseTiming
import bg.openwallet.attestationprovider.StatusReference
import bg.openwallet.attestationprovider.TlsServerMaterial
import bg.openwallet.attestationprovider.UnavailableEpochTerminalizer
import bg.openwallet.attestationprovider.UnavailableStatusLifecycle
import bg.openwallet.attestationprovider.JSON
import bg.openwallet.integration.onboarding.MutableClock
import bg.openwallet.pidprovider.PoaFamilyState
import bg.openwallet.walletprovider.IssuanceKind
import org.erdtman.jcs.JsonCanonicalizer
import java.net.InetAddress
import java.net.ServerSocket
import java.net.SocketTimeoutException
import java.nio.file.Files
import java.nio.file.Path
import java.security.SecureRandom
import java.time.Duration
import java.time.Instant
import java.util.concurrent.Executors
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

private fun testInitialAndDailyRealChain() {
    checkHandshakeCountsAgainstExchangeDeadline()
    val wire = Canon.profileWire
    checkThat(wire.profileId == Canon.profileId, "independent profile_id literal drifted from canonical profile")
    checkThat(wire.docType == Canon.docType, "independent doc_type literal drifted from canonical profile")
    checkThat(wire.namespace == Canon.namespace, "independent namespace literal drifted from canonical profile")
    checkThat(wire.batchSize == Canon.batchSize, "independent batch_size literal drifted from canonical profile")
    checkThat(wire.element == Canon.element, "independent element literal drifted from canonical profile")
    checkThat(wire.technicalValidityDays == Canon.technicalValidityDays,
        "independent technical validity literal drifted from canonical profile")
    checkThat(wire.releaseMinimumMillis == Canon.releaseMinimumMillis &&
        wire.releaseMaximumMillis == Canon.releaseMaximumMillis, "independent release window drifted")
    checkThat(wire.initialConnectionCount == Canon.initialConnections.size &&
        wire.dailyConnectionCount == Canon.dailyConnections.size, "independent connection counts drifted")
    checkThat(wire.exactBodySizes == Canon.exactBodySizes, "independent exact body-size inventory drifted")

    val releases = LinkedBlockingQueue<ResponseReleaseTiming>()
    fun assertTiming(phase: String, response: H2Result): Long {
        val minimum = Duration.ofMillis(Canon.releaseMinimumMillis).toNanos()
        val maximum = Duration.ofMillis(Canon.releaseMaximumMillis).toNanos()
        fun assertServerRelease(endpoint: String): Long {
            val timing = checkNotNull(releases.poll()) { "$phase $endpoint server timing missing" }
            val elapsed = timing.responseReleaseNanos - timing.requestCompleteNanos
            checkThat(elapsed in minimum..maximum, "$phase $endpoint server release window drifted: ${elapsed / 1_000_000}ms")
            return elapsed
        }
        assertServerRelease("nonce")
        val credentialReleaseNanos = assertServerRelease("credential")
        checkThat(releases.isEmpty(), "$phase recorded unexpected response releases")
        checkThat(response.releaseElapsedMillis in 0..(response.endToEndElapsedNanos / 1_000_000),
            "$phase client release interval fell outside the full exchange: ${response.releaseElapsedMillis}ms")
        checkThat(response.endToEndElapsedNanos <= Duration.ofSeconds(30).toNanos(),
            "$phase credential exchange exceeded 30s from TCP connect through final DATA: ${response.endToEndElapsedNanos / 1_000_000}ms")
        return credentialReleaseNanos / 1_000_000
    }

    RealPoaChain("ac1-real-chain", onAttestationResponseRelease = { releases.add(it) }).use { chain ->
        val initial = chain.runEpoch()
        val initialResponse = checkNotNull(initial.response)
        checkThat(initial.grantResult.granted, "real PID did not grant the admitted-true predicate")
        val initialOutcome = if (initialResponse.status == 200) "success" else httpReason(initialResponse)
        checkThat(initialResponse.status == 200, "real attestation credential endpoint did not issue: $initialOutcome")
        checkThat(initialResponse.body.size == Canon.credentialResponseBytes, "credential response padding drifted")
        checkThat(initialResponse.requestDataFrames == List(4) { 16_384 }, "credential request frame shape drifted")
        checkThat(initialResponse.responseDataFrames == List(64) { 16_384 }, "credential response frame shape drifted")
        val initialServerReleaseMillis = assertTiming("initial", initialResponse)
        val initialDecoded = decodeIssuedBatch(initialResponse.body, initial.targetKeys, chain.mdoc.signer)
        assertDecodedOracle(initialDecoded, chain.mdoc.teardown)
        checkThat(chain.ledger.normalNames() == Canon.initialConnections, "initial epoch was not exact five-leg order")
        checkThat(chain.status.allocations == 1 && chain.status.associationCommits == 1,
            "initial status association was not exactly once")

        val beforePresentation = chain.ledger.normalNames() to
            Triple(chain.status.allocations, chain.status.associationCommits, chain.service.state().size)
        val presentation = chain.client().exchange(
            listOf(":method" to "POST", ":scheme" to "https", ":authority" to "attest.bg-open-wallet.test",
                ":path" to "/presentation"), ByteArray(0),
        )
        checkThat(presentation.status == 404, "presentation route unexpectedly exists")
        checkThat(beforePresentation == chain.ledger.normalNames() to
            Triple(chain.status.allocations, chain.status.associationCommits, chain.service.state().size),
            "presentation triggered a replenishment side effect")

        chain.clock.advance(Duration.ofSeconds(60))
        val daily = chain.runEpoch()
        val dailyResponse = checkNotNull(daily.response)
        checkThat(dailyResponse.status == 200 && daily.grantResult.granted, "daily real chain did not issue")
        val dailyServerReleaseMillis = assertTiming("daily", dailyResponse)
        val dailyDecoded = decodeIssuedBatch(dailyResponse.body, daily.targetKeys, chain.mdoc.signer)
        assertDecodedOracle(dailyDecoded, chain.mdoc.teardown)
        checkThat(chain.service.state().map { it.generationId } == listOf(1L, 2L),
            "daily epoch did not create the next deterministic generation")
        chain.service.confirmCutover(1, chain.clock.instant())
        chain.clock.advance(Duration.ofSeconds(Canon.drainingBarrierSeconds - 1))
        checkThat(chain.service.retireDueGenerations() == 0, "prior generation retired before the 120-second barrier")
        chain.clock.advance(Duration.ofSeconds(1))
        checkThat(chain.retirePriorGeneration() == 1, "prior generation did not retire at the barrier")
        val retired = chain.status.retired.single()
        checkThat(retired.references.map(StatusReference::ordinal) == (0 until Canon.batchSize).toList(),
            "retirement did not carry all 30 ordered ordinals")
        checkThat(chain.ledger.normalNames().take(Canon.initialConnections.size) == Canon.initialConnections,
            "initial epoch connection shape was changed by daily work")
        checkThat(chain.ledger.normalNames().drop(Canon.initialConnections.size) == Canon.dailyConnections,
            "daily epoch was not exact six-leg order")
        checkThat(chain.ledger.recoveryNames().isEmpty(), "normal epoch count included a recovery connection")
        println("PROOF AC1 real_chain=WP->PID->attest issued_mdocs_decoded=60 initial_connections=5 daily_connections=6 " +
            "release_window=5000..5100 initial_server_release_ms=$initialServerReleaseMillis daily_server_release_ms=$dailyServerReleaseMillis " +
            "initial_client_release_ms=${initialResponse.releaseElapsedMillis} daily_client_release_ms=${dailyResponse.releaseElapsedMillis} " +
            "initial_end_to_end_ms=${initialResponse.endToEndElapsedNanos / 1_000_000} " +
            "daily_end_to_end_ms=${dailyResponse.endToEndElapsedNanos / 1_000_000} no_presentation_refill=true all_30_retired=true")
    }
}

private fun checkHandshakeCountsAgainstExchangeDeadline() {
    val budget = Duration.ofMillis(600)
    val root = tlsCerts(Instant.now()).root
    ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { listener ->
        listener.soTimeout = 3_000
        Executors.newVirtualThreadPerTaskExecutor().use { peers ->
            val clientHello = peers.submit<Boolean> {
                listener.accept().use { peer ->
                    peer.soTimeout = 3_000
                    // Read the TLS ClientHello and wait for the client to close while awaiting a reply.
                    peer.getInputStream().readAllBytes().firstOrNull() == 22.toByte()
                }
            }
            val started = System.nanoTime()
            val client = RawH2Client(listener.localPort, root, exchangeTimeout = budget)
            val failure = runCatching { client.exchange(emptyList(), ByteArray(0)) }.exceptionOrNull()
            val elapsed = Duration.ofNanos(System.nanoTime() - started)
            checkThat(clientHello.get(3, TimeUnit.SECONDS), "the TLS handshake reached the peer")
            checkThat(failure is SocketTimeoutException && elapsed >= budget && elapsed < Duration.ofSeconds(2),
                "the exchange deadline closes a stalled TLS handshake: $failure after $elapsed")
        }
    }
}

private fun testFalseUnknownNoGrantCleanup() {
    val requestId = "EREREREREREREREREREREQ"
    val typed = mutableListOf<ByteArray>()
    val transports = linkedMapOf<String, PidGrantTransport>()
    RealPoaChain("ac2-true", observeGrantTransport = true).use { chain ->
        val epoch = chain.runEpoch(issueCredential = false, fixedRequestId = requestId)
        val transport = checkNotNull(epoch.grantTransport)
        checkThat(transport.status == 200 && epoch.grantResult.granted && epoch.grant != null,
            "TRUE did not produce a derivation grant: status=${transport.status} inner=${epoch.grantInner.toString(Charsets.UTF_8)}")
        transports["TRUE"] = transport
    }
    listOf("FALSE" to "2020-01-01", "UNKNOWN" to "2099-01-01").forEach { (expected, birthDate) ->
        RealPoaChain("ac2-${expected.lowercase()}", birthDate, observeGrantTransport = true).use { chain ->
            val epoch = chain.runEpoch(issueCredential = false, fixedRequestId = requestId)
            checkThat(!epoch.grantResult.granted && epoch.grant == null, "$expected produced a derivation grant")
            val transport = checkNotNull(epoch.grantTransport)
            transports[expected] = transport
            val node = JSON.readTree(epoch.grantInner)
            checkThat(node.propertyNames().toSet() == setOf("issuance_request_id", "outcome"),
                "$expected typed response schema drifted")
            checkThat(node["issuance_request_id"].asString() == requestId &&
                node["outcome"].asString() == "PREDICATE_NOT_SATISFIED", "$expected outcome drifted")
            typed += epoch.grantInner
            val state = chain.pid.service.storeView(chain.flow.issuanceId)
            checkThat(state.poaFamilyState == PoaFamilyState.REVOKED, "$expected family was not revoked")
            checkThat(state.poaAccessToken == null && state.poaRotationResponse == null,
                "$expected retained access or rotation token material")
            checkThat(state.poaGrantJti == null && state.poaCleanupReceiptDigest != null,
                "$expected cleanup receipt/grant state drifted")
            val poaIssuances = chain.wallet.repository.persistedIssuances()
                .filter { it.result.ka.targetKeys.size == Canon.batchSize }
            checkThat(poaIssuances.size == 1 && poaIssuances.single().invalidated,
                "$expected did not destroy the real WP WIA/KA pool state")
            checkThat(chain.service.state().isEmpty() && chain.status.allocations == 0 &&
                chain.status.associationCommits == 0 && chain.status.retirementCommits == 0,
                "$expected created a dummy credential/pool/cutover/retirement side effect")
            checkThat(chain.ledger.normalNames() == Canon.initialConnections.take(4),
                "$expected did not stop after grant leg four")
            checkThat(epoch.grantResult.paddedBody.bytes().size == Canon.grantResponseBytes,
                "$expected response leaked predicate by padded size")
            if (expected == "FALSE") {
                val replay = chain.replayGrant(epoch)
                checkThat(replay.body.contentEquals(transport.body),
                    "same-binding FALSE replay was not whole-raw-body byte-identical")
                checkThat(replay.status == transport.status && replay.headers == transport.headers,
                    "same-binding FALSE replay transport shape drifted")
                checkThat(replay.elapsedMillis in Canon.releaseMinimumMillis..Canon.releaseMaximumMillis,
                    "same-binding FALSE replay release window drifted: ${replay.elapsedMillis}ms")
            }
        }
    }
    val trueTransport = transports.getValue("TRUE")
    checkThat(transports.values.all { it.status == 200 }, "grant/no-grant HTTP status shape drifted")
    checkThat(transports.values.all { it.body.size == Canon.grantResponseBytes } &&
        transports.values.map { it.body.size }.distinct() == listOf(trueTransport.body.size),
        "FALSE/UNKNOWN response length differs from the TRUE PoA grant response length")
    checkThat(transports.values.all { it.headers == trueTransport.headers },
        "FALSE/UNKNOWN response transport is not IDENTICAL_TO_THE_TRUE_BRANCH")
    checkThat(transports.values.all { it.elapsedMillis in Canon.releaseMinimumMillis..Canon.releaseMaximumMillis },
        "FALSE/UNKNOWN/TRUE release windows diverged: ${transports.mapValues { it.value.elapsedMillis }}")
    checkThat(typed[0].contentEquals(typed[1]), "FALSE and UNKNOWN typed response inner bytes differ")
    println("PROOF AC2 false_unknown=no-grant typed_inner=byte-identical false_unknown_true_length=16384 response_transport=IDENTICAL_TO_THE_TRUE_BRANCH release_window=5000..5100 same_binding_no_grant_replay=whole-raw-body-byte-identical stop_after_leg=4 family=REVOKED real_wp_cleanup=true credential_batches=0")
}

private fun testDeterministicRecoveryAndRetirement() {
    RealPoaChain("ac3-committed-recovery").use { chain ->
        val epoch = chain.runEpoch()
        val first = checkNotNull(epoch.response)
        chain.restart()
        chain.clock.advance(Duration.ofSeconds(55))
        val replay = chain.replay(epoch)
        checkThat(replay.status == 200 && replay.body.contentEquals(first.body),
            "committed recovery did not replay byte-identical issued bytes")
        checkThat(chain.status.allocations == 1 && chain.status.associationCommits == 1,
            "committed recovery repeated an external status effect")
        checkThat(chain.service.state().single().replayed, "committed recovery was not durably marked")
        checkThat(chain.ledger.recoveryNames() == listOf("SVC_ATTEST_BATCH_CREDENTIAL"),
            "recovery leg was not separately accounted")
    }

    RealPoaChain("ac3-prepared").use { chain ->
        chain.status.refuseAssociationCommit = true
        val epoch = chain.runEpoch()
        checkThat(httpReason(checkNotNull(epoch.response)) == "status_unavailable", "PREPARED cut did not fail closed")
        checkThat(chain.service.state().single().phase == BatchPhase.PREPARED && chain.status.associationCommits == 1,
            "PREPARED cut point was not durable")
        chain.status.refuseAssociationCommit = false
        chain.restart()
        val recovered = chain.replay(epoch)
        checkThat(recovered.status == 200 && chain.service.state().single().phase == BatchPhase.COMMITTED,
            "PREPARED recovery did not commit")
        checkThat(chain.status.allocations == 1 && chain.status.associationCommits == 2,
            "PREPARED recovery repeated allocation or skipped its one pending association commit")
    }

    RealPoaChain("ac3-associated").use { chain ->
        chain.status.refuseAssociationCommit = true
        val epoch = chain.runEpoch()
        checkThat(httpReason(checkNotNull(epoch.response)) == "status_unavailable", "ASSOCIATED setup did not stop PREPARED")
        chain.simulateAssociatedCrashAndRestart()
        chain.status.refuseAssociationCommit = false
        val recovered = chain.replay(epoch)
        checkThat(recovered.status == 200 && chain.service.state().single().phase == BatchPhase.COMMITTED,
            "ASSOCIATED recovery did not finish the local commit")
        checkThat(chain.status.associationCommits == 1, "ASSOCIATED recovery repeated the external commit")
    }

    RealPoaChain("ac3-allocation-intent").use { chain ->
        chain.status.crashAfterAllocation = true
        val epoch = chain.runEpoch()
        checkThat(httpReason(checkNotNull(epoch.response)) == "status_unavailable", "allocation crash did not fail closed")
        checkThat(chain.status.allocationSawDurableIntent && chain.status.allocations == 1,
            "external allocation preceded durable intent")
        chain.restart()
        val recovered = chain.replay(epoch)
        checkThat(recovered.status == 200 && chain.status.allocations == 1,
            "allocation recovery repeated external allocation")
    }

    RealPoaChain("ac3-invalid-nonce").use { chain ->
        val epoch = chain.runEpoch(useUnissuedNonce = true)
        checkThat(httpReason(checkNotNull(epoch.response)) == "invalid_nonce", "first invalid nonce did not terminalize")
        checkThat(chain.terminalizer.pidCommands == 1 && chain.terminalizer.walletCommands == 1,
            "first invalid nonce did not commit both terminalizations")
        val stateBeforeRestart = Files.readAllBytes(chain.statePath)
        val serviceBeforeRestart = chain.service
        val normalLegsBeforeRestart = chain.ledger.normalNames().size
        chain.restart()
        checkThat(chain.service !== serviceBeforeRestart && Files.readAllBytes(chain.statePath).contentEquals(stateBeforeRestart),
            "invalid_nonce restart did not rebuild the service over the same durable store")
        val fresh = chain.runEpoch()
        val freshResponse = checkNotNull(fresh.response)
        checkThat(freshResponse.status == 200 && fresh.grantResult.granted,
            "one permitted invalid_nonce restart did not complete the fresh five-leg flow")
        checkThat(chain.ledger.normalNames().drop(normalLegsBeforeRestart) == Canon.initialConnections,
            "invalid_nonce restart did not execute one fresh five-leg flow")
        checkThat(fresh.nonce != epoch.nonce && fresh.wia != epoch.wia && fresh.ka != epoch.ka &&
            fresh.accessToken != epoch.accessToken && fresh.refreshToken != epoch.refreshToken && fresh.grant != epoch.grant &&
            fresh.targetKeys.zip(epoch.targetKeys).all { (current, prior) ->
                !current.public.encoded.contentEquals(prior.public.encoded)
            }, "invalid_nonce restart reused nonce-bound flow material")
        assertDecodedOracle(decodeIssuedBatch(freshResponse.body, fresh.targetKeys, chain.mdoc.signer), chain.mdoc.teardown)
        checkThat(chain.service.state().single().phase == BatchPhase.COMMITTED &&
            chain.status.allocations == 1 && chain.status.associationCommits == 1,
            "fresh post-restart credential batch was not durably issued exactly once")
        val second = chain.replay(epoch)
        checkThat(httpReason(second) == "second_invalid_nonce", "second invalid nonce was not terminal")
        checkThat(chain.terminalizer.pidCommands == 1 && chain.terminalizer.walletCommands == 1,
            "second invalid nonce repeated terminalization")
    }

    RealPoaChain("ac3-corrupt-evidence").use { chain ->
        chain.status.corruptAssociationEvidence = true
        val epoch = chain.runEpoch()
        checkThat(httpReason(checkNotNull(epoch.response)) == "status_unavailable", "corrupt evidence was accepted")
        checkThat(chain.service.state().single().phase == BatchPhase.PREPARED,
            "corrupt evidence changed committed state")
    }
    println("PROOF AC3 committed_replay=byte-identical utc_minute_slot=true prepared_recovery=true associated_recovery_no_repeat=true allocation_intent_at_most_once=true invalid_nonce_restart=rebuild-same-durable-store+fresh-five-leg+fresh-nonce-bound-material+issued-batch second_invalid_nonce=refused corrupt_evidence=no_state_change")
}

private fun testDisabledBoundariesAndEvidence() {
    val composition = AttestationComposition.load(Canon.composition)
    composition.verifyRepositoryBindings(Canon.root)
    checkThat(composition.componentBindings.map(ComponentBinding::componentId) == Canon.componentIds,
        "component topology drifted")
    checkThat(composition.disabledBoundaries == Canon.disabledBoundaries &&
        composition.admittedFallbacks.isEmpty() && composition.loaHighClaims.isEmpty(),
        "disabled/fallback/LoA boundaries drifted")
    checkThat(composition.networkSockets == 0 && composition.syntheticOutcome == Canon.syntheticOutcome,
        "sealed topology or synthetic outcome drifted")

    RealPoaChain("ac4-absence").use { chain ->
        val epoch = chain.runEpoch()
        checkThat(checkNotNull(epoch.response).status == 200, "absence fixture did not establish a real issued state")
        val before = Triple(chain.service.nonceCount(), chain.service.state().size,
            Triple(chain.status.allocations, chain.status.associationCommits, chain.status.retirementCommits))
        Canon.forbiddenRoutes.forEach { path ->
            val result = chain.client().exchange(listOf(
                ":method" to "POST", ":scheme" to "https", ":authority" to "attest.bg-open-wallet.test", ":path" to path,
            ), ByteArray(0))
            checkThat(result.status == 404, "disabled route $path exists")
        }
        val after = Triple(chain.service.nonceCount(), chain.service.state().size,
            Triple(chain.status.allocations, chain.status.associationCommits, chain.status.retirementCommits))
        checkThat(before == after, "disabled routes changed counters, queues, or state")
        val fields = chain.service.javaClass.declaredFields.map { it.name.lowercase() }
        val forbiddenSeams = listOf("networkclient", "catalog", "matching", "realsource", "qualification", "genericissuer")
        checkThat(fields.none { field -> forbiddenSeams.any(field::contains) }, "generic/catalogue/matching/real seam exists")
        val persisted = Files.readString(chain.statePath)
        checkThat(Canon.forbiddenIdentityFields.none(persisted::contains), "attestation state persisted identity data")
    }

    val unavailableStatus = runCatching {
        UnavailableStatusLifecycle.allocate(Canon.runId, "association", Canon.batchSize, Canon.plannedTeardown)
    }.exceptionOrNull() as? AttestProtocolFailure
    checkThat(unavailableStatus?.reason == AttestFailureReason.STATUS_UNAVAILABLE,
        "UnavailableStatusLifecycle did not fail closed")
    exercisedAttestationReasons += AttestFailureReason.STATUS_UNAVAILABLE
    val unavailableTerminalizer = runCatching {
        UnavailableEpochTerminalizer.terminalizePid(bg.openwallet.attestationprovider.EpochTerminalizationCommand(
            Canon.profileId, Canon.runId, "epoch", "token", "grant", "0".repeat(64), "1".repeat(64),
        ))
    }.exceptionOrNull() as? AttestProtocolFailure
    checkThat(unavailableTerminalizer?.reason == AttestFailureReason.STATUS_UNAVAILABLE,
        "UnavailableEpochTerminalizer did not fail closed")
    val expectedBytes = Files.readAllBytes(Canon.expectedResults)
    checkThat(JsonCanonicalizer(expectedBytes).encodedUTF8.contentEquals(expectedBytes),
        "expected result evidence is not canonical JCS")
    val evidence = JSON.readTree(expectedBytes)
    checkThat(evidence.propertyNames().toSet() ==
        setOf("acceptance_proofs", "normal_epoch_connections", "profile_id", "schema_version"),
        "evidence contains more than digests/typed outcomes and bounded counts")
    checkThat(Canon.forbiddenIdentityFields.none { evidence.toString().contains(it) }, "evidence contains identity fields")
    exerciseCompositionRejections(composition)
    println("PROOF AC4 routes_404=${Canon.forbiddenRoutes.size} calls=0 queues=0 generic_catalogue_matching_real_qualification_seams=absent state_identity_fields=absent evidence=digest+typed-outcome-only composition_reasons=complete")
}

private fun testReasonAndObligationCompleteness() {
    exerciseAttestationReasons()
    checkThat(Canon.attestationReasons == AttestFailureReason.entries.toSet(),
        "independent attestation FailureReason set is incomplete")
    checkThat(exercisedAttestationReasons == AttestFailureReason.entries.toSet(),
        "not every production attestation FailureReason was exercised: missing=${AttestFailureReason.entries.toSet() - exercisedAttestationReasons}")
    checkThat(CompositionRejectionReason.entries.toSet() == setOf(
        CompositionRejectionReason.NOT_CANONICAL, CompositionRejectionReason.WRONG_PROFILE,
        CompositionRejectionReason.COMPONENT_SET_DRIFT, CompositionRejectionReason.COMPONENT_BINDING_INVALID,
        CompositionRejectionReason.DISABLED_BOUNDARY_DRIFT, CompositionRejectionReason.FALLBACK_ADMITTED,
        CompositionRejectionReason.DOCKER_SOCKET_ADMITTED, CompositionRejectionReason.LOA_HIGH_ADMITTED,
        CompositionRejectionReason.SYNTHETIC_OUTCOME_MISSING, CompositionRejectionReason.TRANSPORT_BOUNDARY_DRIFT,
        CompositionRejectionReason.RESULT_BINDING_INVALID, CompositionRejectionReason.SELECTED_PROFILE_UNKNOWN,
        CompositionRejectionReason.EFFECTIVE_REGISTRY_DRIFT, CompositionRejectionReason.MANIFEST_ACTIVATION_DRIFT,
    ), "independent composition rejection set is incomplete")
    val rows = Files.readAllLines(Canon.obligations).drop(1).filter(String::isNotBlank)
    val expectedObligations = setOf(
        "AC1_REAL_WP_PID_ATTEST_CHAIN_AND_30_MDOC_ORACLE",
        "AC1_EXACT_FIVE_SIX_CONNECTIONS_PADDING_TIMING_NO_PRESENTATION_REFILL",
        "AC2_FALSE_UNKNOWN_STOP_FOUR_TYPED_EQUAL_REAL_CLEANUP",
        "AC2_NO_DUMMY_POOL_CUTOVER_OR_RETIREMENT",
        "AC3_COMMITTED_PREPARED_ASSOCIATED_RECOVERY",
        "AC3_ALLOCATION_NONCE_STATUS_CUTOVER_RETIREMENT_AT_MOST_ONCE",
        "AC4_STRUCTURAL_AND_ROUTE_ABSENCE",
        "AC4_DIGEST_BOUND_TOPOLOGY_AND_EVIDENCE_ONLY",
        "AC4_SELECTED_TOPOLOGY_ACTIVATION_CLOSURE",
        "AC4_SCENARIO_SEAM_INDEPENDENT_OF_TOPOLOGY",
    )
    val mapped = rows.map { it.substringAfter('\t') }.toSet()
    checkThat(mapped == TESTS.keys - "reason-and-obligation-completeness",
        "obligation map does not name every executable regression exactly")
    checkThat(rows.map { it.substringBefore('\t') }.size == rows.map { it.substringBefore('\t') }.toSet().size,
        "obligation map contains duplicate obligations")
    checkThat(rows.map { it.substringBefore('\t') }.toSet() == expectedObligations,
        "obligation inventory differs from independent literals")
    println("PROOF completeness attestation_reasons=${exercisedAttestationReasons.sortedBy(Enum<*>::name)} set_equality=exact obligations=${rows.size}")
}

private fun exerciseCompositionRejections(composition: AttestationComposition) {
    val exercised = linkedSetOf<CompositionRejectionReason>()
    fun mutant(reason: CompositionRejectionReason, mutate: (tools.jackson.databind.node.ObjectNode) -> Unit) {
        val root = JSON.readTree(Files.readAllBytes(Canon.composition)) as tools.jackson.databind.node.ObjectNode
        mutate(root)
        val path = Files.createTempFile(Path.of("/work"), "bgow-attest-mutant-", ".jcs.json")
        try {
            Files.write(path, Jcs.encode(root))
            expectComposition(reason) { AttestationComposition.load(path) }
            exercised += reason
        } finally {
            Files.deleteIfExists(path)
        }
    }
    val nonCanonical = Files.createTempFile(Path.of("/work"), "bgow-attest-noncanonical-", ".json")
    try {
        Files.writeString(nonCanonical, " ${Files.readString(Canon.composition)}")
        expectComposition(CompositionRejectionReason.NOT_CANONICAL) { AttestationComposition.load(nonCanonical) }
        exercised += CompositionRejectionReason.NOT_CANONICAL
    } finally {
        Files.deleteIfExists(nonCanonical)
    }
    mutant(CompositionRejectionReason.WRONG_PROFILE) { it.put("profile_id", "wrong") }
    mutant(CompositionRejectionReason.COMPONENT_SET_DRIFT) {
        (it["component_bindings"] as tools.jackson.databind.node.ArrayNode).remove(0)
    }
    mutant(CompositionRejectionReason.DISABLED_BOUNDARY_DRIFT) {
        (it["disabled_boundaries"] as tools.jackson.databind.node.ArrayNode).remove(0)
    }
    mutant(CompositionRejectionReason.FALLBACK_ADMITTED) {
        (it["admitted_fallbacks"] as tools.jackson.databind.node.ArrayNode).add("mock")
    }
    mutant(CompositionRejectionReason.DOCKER_SOCKET_ADMITTED) { it.put("workload_docker_socket", true) }
    mutant(CompositionRejectionReason.LOA_HIGH_ADMITTED) {
        (it["loa_high_claims"] as tools.jackson.databind.node.ArrayNode).add("LoA_HIGH")
    }
    mutant(CompositionRejectionReason.SYNTHETIC_OUTCOME_MISSING) { it.put("synthetic_outcome", "MISSING") }
    mutant(CompositionRejectionReason.TRANSPORT_BOUNDARY_DRIFT) {
        (it["transport_boundary"] as tools.jackson.databind.node.ObjectNode).put("network_sockets", 1)
    }
    mutant(CompositionRejectionReason.RESULT_BINDING_INVALID) {
        (it["integration_results"] as tools.jackson.databind.node.ObjectNode)
            .put("expected_results_sha256", "0".repeat(64))
    }
    val scratch = Files.createTempDirectory(Path.of("/work"), "bgow-attest-binding-")
    try {
        (composition.componentBindings.map(ComponentBinding::composeProfile) +
            composition.manifestBindings.map(ManifestBinding::componentManifest)).forEach { relative ->
            val target = scratch.resolve(relative)
            Files.createDirectories(target.parent)
            Files.copy(Canon.root.resolve(relative), target)
        }
        composition.componentBindings.forEach { binding ->
            val source = Canon.root.resolve(binding.composeProfile).parent.resolve("COMPONENT.yaml")
            val target = scratch.resolve(binding.composeProfile).parent.resolve("COMPONENT.yaml")
            Files.copy(source, target)
        }
        Files.writeString(scratch.resolve(composition.componentBindings.first().composeProfile), "\n",
            java.nio.file.StandardOpenOption.APPEND)
        expectComposition(CompositionRejectionReason.COMPONENT_BINDING_INVALID) {
            composition.verifyRepositoryBindings(scratch)
        }
        exercised += CompositionRejectionReason.COMPONENT_BINDING_INVALID
    } finally {
        Files.walk(scratch).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists) }
    }
    checkThat(exercised + SELECTION_OWNED_REASONS == CompositionRejectionReason.entries.toSet(),
        "not every composition rejection was exercised")
}

private fun exerciseAttestationReasons() {
    RealPoaChain("reason-core").use { chain ->
        val epoch = chain.runEpoch()
        checkThat(checkNotNull(epoch.response).status == 200, "reason fixture did not establish a committed batch")
        val original = checkNotNull(epoch.credentialRequest)
        fun command(
            token: String = epoch.accessToken,
            dpop: String = chain.freshAttestationDpop(epoch, token = token),
            body: ExactBytes = original.paddedBody,
            runId: String = Canon.runId,
        ) = CredentialRequest(runId, chain.service.credentialEndpoint(), token, dpop, body)

        expectAttest(AttestFailureReason.WRONG_RUN) { chain.service.credential(command(runId = "AAAAAAAAAAAAAAAAAAAAAA")) }
        expectAttest(AttestFailureReason.WRONG_ENDPOINT) {
            chain.service.credential(command(dpop = chain.freshAttestationDpop(
                epoch, endpoint = "${chain.service.credentialEndpoint()}?wrong=true",
            )))
        }
        expectAttest(AttestFailureReason.WRONG_KEY) {
            chain.service.credential(command(dpop = chain.freshAttestationDpop(epoch, key = attestEcKey())))
        }
        expectAttest(AttestFailureReason.WRONG_TIME) {
            chain.service.credential(command(dpop = chain.freshAttestationDpop(
                epoch, issuedAt = chain.clock.instant().minusSeconds(61),
            )))
        }
        expectAttest(AttestFailureReason.WRONG_ATH) {
            chain.service.credential(command(dpop = chain.freshAttestationDpop(
                epoch, ath = bg.openwallet.integration.onboarding.sha256B64("wrong-access-token"),
            )))
        }
        val extraHeaderDpop = Jose.sign(
            JSON.createObjectNode().put("alg", "ES256").put("extra", true)
                .set("jwk", PublicJwk.fromKey(chain.flow.poaDpop.public).node()).put("typ", "dpop+jwt"),
            JSON.createObjectNode().put("ath", bg.openwallet.integration.onboarding.sha256B64(epoch.accessToken))
                .put("htm", "POST").put("htu", chain.service.credentialEndpoint())
                .put("iat", chain.clock.instant().epochSecond)
                .put("jti", B64.encodeToString(ByteArray(16).also(SecureRandom()::nextBytes))),
            chain.flow.poaDpop,
        )
        expectAttest(AttestFailureReason.WRONG_HEADER) {
            chain.service.credential(command(dpop = extraHeaderDpop))
        }
        val wrongBodyNode = JSON.readTree(BgowPad.decode(original.paddedBody, Canon.credentialRequestBytes))
            as tools.jackson.databind.node.ObjectNode
        wrongBodyNode.put("credential_configuration_id", "wrong_configuration")
        val wrongBody = BgowPad.encode(Jcs.encode(wrongBodyNode), Canon.credentialRequestBytes, SecureRandom())
        expectAttest(AttestFailureReason.WRONG_BODY) { chain.service.credential(command(body = wrongBody)) }

        val mismatchedProof = Jose.sign(
            JSON.createObjectNode().put("alg", "ES256")
                .set("jwk", PublicJwk.fromKey(epoch.targetKeys.first().public).node())
                .put("key_attestation", epoch.ka).put("typ", bg.openwallet.attestationprovider.CanonicalAttestationProfile.proofType),
            JSON.createObjectNode().put("aud", Canon.issuer).put("iat", chain.clock.instant().epochSecond)
                .put("nonce", B64.encodeToString(ByteArray(32) { 7 })),
            epoch.targetKeys.first(),
        )
        val mismatchedProofBody = BgowPad.encode(
            Jcs.encode(JSON.createObjectNode().put("credential_configuration_id", Canon.configurationId)
                .put("proof_of_age_derivation_grant", checkNotNull(epoch.grant))
                .set("proofs", JSON.createObjectNode().set("jwt", JSON.createArrayNode().add(mismatchedProof)))),
            Canon.credentialRequestBytes, SecureRandom(),
        )
        expectAttest(AttestFailureReason.INVALID_PROOF) { chain.service.credential(command(body = mismatchedProofBody)) }

        val decodedToken = Jose.decode(epoch.accessToken, projectWire = true)
        val replacementPayload = decodedToken.payload.deepCopy()
            .put("jti", B64.encodeToString(ByteArray(16).also(SecureRandom()::nextBytes)))
        val replacementToken = Jose.sign(decodedToken.header.deepCopy(), replacementPayload, chain.accessTokenKey)
        expectAttest(AttestFailureReason.CONFLICT) {
            chain.service.credential(command(token = replacementToken,
                dpop = chain.freshAttestationDpop(epoch, token = replacementToken)))
        }
    }

    RealPoaChain("reason-replay").use { chain ->
        val epoch = chain.runEpoch()
        val original = checkNotNull(epoch.credentialRequest)
        val fixedDpop = chain.freshAttestationDpop(epoch)
        val command = original.copy(dpop = fixedDpop)
        expectAttest(AttestFailureReason.TERMINAL_GONE) { chain.service.credential(command) }
        expectAttest(AttestFailureReason.REPLAY) { chain.service.credential(command) }
    }
    RealPoaChain("reason-expired").use { chain ->
        val epoch = chain.runEpoch()
        chain.clock.advance(Duration.ofSeconds(901))
        val original = checkNotNull(epoch.credentialRequest)
        expectAttest(AttestFailureReason.EXPIRED) {
            chain.service.credential(original.copy(dpop = chain.freshAttestationDpop(epoch)))
        }
    }
    if (AttestFailureReason.INVALID_NONCE !in exercisedAttestationReasons ||
        AttestFailureReason.SECOND_INVALID_NONCE !in exercisedAttestationReasons) {
        RealPoaChain("reason-invalid-nonce").use { chain ->
            val epoch = chain.runEpoch(useUnissuedNonce = true)
            checkThat(httpReason(checkNotNull(epoch.response)) == "invalid_nonce", "reason probe missed invalid_nonce")
            checkThat(httpReason(chain.replay(epoch)) == "second_invalid_nonce", "reason probe missed second_invalid_nonce")
        }
    }
    expectAttest(AttestFailureReason.STATUS_UNAVAILABLE) {
        UnavailableStatusLifecycle.allocate(Canon.runId, "association", Canon.batchSize, Canon.plannedTeardown)
    }
    expectAttest(AttestFailureReason.SIGNER_UNAVAILABLE) {
        TlsServerMaterial(attestEcKey(), emptyList())
    }
    val scratch = Files.createTempDirectory("attestation-reason-capacity-")
    val statePath = scratch.resolve("state.jcs")
    try {
        val store = AttestationStateStore(statePath, MutableClock(Canon.now), maxLiveNonces = 1)
        store.createNonce(NonceState("admitted", Canon.now, Canon.now.plusSeconds(300)))
        val accepted = Files.readAllBytes(statePath)
        expectAttest(AttestFailureReason.NONCE_CAPACITY) {
            store.createNonce(NonceState("excess", Canon.now, Canon.now.plusSeconds(300)))
        }
        checkThat(store.nonce("excess") == null && accepted.contentEquals(Files.readAllBytes(statePath)),
            "nonce capacity refusal mutated the durable store")
    } finally {
        Files.walk(scratch).use { paths -> paths.sorted(java.util.Comparator.reverseOrder()).forEach(Files::deleteIfExists) }
    }
}

private fun httpReason(response: H2Result): String {
    checkThat(response.status in setOf(400, 401), "expected padded HTTP refusal, got ${response.status}")
    val body = JSON.readTree(BgowPad.decode(ExactBytes(response.body), response.body.size))
    checkThat(body.propertyNames().toSet() == setOf("error"), "HTTP refusal schema drifted")
    return body["error"].asString().also { value ->
        AttestFailureReason.entries.firstOrNull { it.name.lowercase() == value }?.let(exercisedAttestationReasons::add)
    }
}

// Exactly the reasons the selection-closure entry point owns and exercises.
private val SELECTION_OWNED_REASONS = setOf(
    CompositionRejectionReason.SELECTED_PROFILE_UNKNOWN,
    CompositionRejectionReason.EFFECTIVE_REGISTRY_DRIFT,
    CompositionRejectionReason.MANIFEST_ACTIVATION_DRIFT,
)

/**
 * Selected-topology closure. Topology admission and scenario-local seam absence
 * are two independent facts: SVC-CATALOG is ACTIVE in the selected FULL registry
 * and is still an absent seam in this scenario.
 */
private fun testCompositionSelectionClosure() {
    val composition = AttestationComposition.load(Canon.composition)
    checkThat(composition.selection == CompositionSelection.SYNTHETIC_FULL_V1, "committed selection is not FULL")
    val binding = composition.manifestBindings.single()
    checkThat(binding.componentId == "SVC-CATALOG" && binding.expectedActivation == "ACTIVE",
        "selected catalogue manifest binding drifted")
    checkThat(binding.manifestSha256 == Canon.fullSelectedCatalogueManifestSha256,
        "selected catalogue manifest digest differs from the independent literal")
    composition.verifyRepositoryBindings(Canon.root)
    checkThat(setOf("SVC-CATALOG", "ADP-MATCH", "WUS", "REAL_AUTHENTIC_SOURCE_PROVIDER", "REAL_IDENTITY_PROOFING_PROVIDER")
        .all { it in composition.disabledBoundaries },
        "topology admission relaxed a scenario-local seam")

    val exercised = linkedSetOf<CompositionRejectionReason>()
    val scratch = Files.createTempDirectory(Path.of("/work"), "bgow-attest-selection-")
    try {
        fun materialize(name: String, manifest: ByteArray): Path {
            val root = scratch.resolve(name)
            (composition.componentBindings.map(ComponentBinding::composeProfile) +
                listOf(composition.resultBinding.expectedResults)).forEach { relative ->
                val target = root.resolve(relative)
                Files.createDirectories(target.parent)
                Files.copy(Canon.root.resolve(relative), target)
            }
            composition.componentBindings.forEach { component ->
                val source = Canon.root.resolve(component.composeProfile).parent.resolve("COMPONENT.yaml")
                Files.copy(source, root.resolve(component.composeProfile).parent.resolve("COMPONENT.yaml"))
            }
            listOf("baseline/test-profiles/onboarding-synthetic-v1.yaml", "baseline/test-profiles/synthetic-full-v1.yaml")
                .forEach { relative ->
                    val target = root.resolve(relative)
                    Files.createDirectories(target.parent)
                    Files.copy(Canon.root.resolve(relative), target)
                }
            val manifestPath = root.resolve(binding.componentManifest)
            Files.createDirectories(manifestPath.parent)
            Files.write(manifestPath, manifest)
            return root
        }

        fun compositionFor(selection: CompositionSelection, digest: String): Path {
            val root = JSON.readTree(Files.readAllBytes(Canon.composition)) as tools.jackson.databind.node.ObjectNode
            root.put("selected_profile_id", selection.profileId)
            val row = (root["manifest_bindings"] as tools.jackson.databind.node.ArrayNode)[0]
                as tools.jackson.databind.node.ObjectNode
            row.put("manifest_sha256", digest)
            row.put("expected_activation", if (selection == CompositionSelection.SYNTHETIC_E2E_V1) "INACTIVE" else "ACTIVE")
            val path = Files.createTempFile(Path.of("/work"), "bgow-attest-selection-", ".jcs.json")
            Files.write(path, Jcs.encode(root))
            return path
        }

        // Positive parent specimen: the E2E-selected manifest bytes still validate.
        val e2eRoot = materialize("e2e", Canon.e2eSelectedCatalogueManifest)
        checkThat(digestOf(Canon.e2eSelectedCatalogueManifest) == Canon.e2eSelectedCatalogueManifestSha256,
            "retained E2E-selected manifest bytes do not match their independent digest")
        val e2eComposition = AttestationComposition.load(
            compositionFor(CompositionSelection.SYNTHETIC_E2E_V1, Canon.e2eSelectedCatalogueManifestSha256),
        )
        checkThat(e2eComposition.selection == CompositionSelection.SYNTHETIC_E2E_V1, "E2E specimen selection drifted")
        e2eComposition.verifyRepositoryBindings(e2eRoot)
        checkThat("SVC-CATALOG" in e2eComposition.disabledBoundaries, "E2E specimen relaxed the catalogue seam")

        // Neither the digest nor the manifest's own execution_overlays is an
        // activation authority.
        val selfDeclared = ("{\"component_id\":\"SVC-CATALOG\",\"execution_overlays\":[\"SYNTHETIC_E2E_V1\"]," +
            "\"implementation_locks\":[{\"lock_kind\":\"NATIVE_LOCK\",\"path\":\"gradle/verification-metadata.xml\"}]," +
            "\"profile_id\":\"onboarding-synthetic-v1\",\"schema_version\":1}").toByteArray()
        val selfDeclaredRoot = materialize("self-declared", selfDeclared)
        val selfDeclaredComposition = AttestationComposition.load(
            compositionFor(CompositionSelection.SYNTHETIC_E2E_V1, digestOf(selfDeclared)),
        )
        exercised += CompositionRejectionReason.MANIFEST_ACTIVATION_DRIFT
        expectComposition(CompositionRejectionReason.MANIFEST_ACTIVATION_DRIFT) {
            selfDeclaredComposition.verifyRepositoryBindings(selfDeclaredRoot)
        }

        val driftRoot = materialize("registry-drift", Canon.e2eSelectedCatalogueManifest)
        val parentProfile = driftRoot.resolve("baseline/test-profiles/onboarding-synthetic-v1.yaml")
        val mutated = Files.readAllLines(parentProfile).toMutableList()
        val catalogueRow = mutated.indexOfFirst { it.trim() == "- component_id: SVC-CATALOG" }
        checkThat(catalogueRow > 0, "canonical parent registry row for SVC-CATALOG is missing")
        mutated[catalogueRow + 2] = mutated[catalogueRow + 2].replace("INACTIVE", "ACTIVE")
        Files.write(parentProfile, mutated)
        exercised += CompositionRejectionReason.EFFECTIVE_REGISTRY_DRIFT
        expectComposition(CompositionRejectionReason.EFFECTIVE_REGISTRY_DRIFT) {
            e2eComposition.verifyRepositoryBindings(driftRoot)
        }

        val unknown = JSON.readTree(Files.readAllBytes(Canon.composition)) as tools.jackson.databind.node.ObjectNode
        unknown.put("selected_profile_id", "synthetic-unknown-v1")
        val unknownPath = Files.createTempFile(Path.of("/work"), "bgow-attest-unknown-", ".jcs.json")
        Files.write(unknownPath, Jcs.encode(unknown))
        exercised += CompositionRejectionReason.SELECTED_PROFILE_UNKNOWN
        expectComposition(CompositionRejectionReason.SELECTED_PROFILE_UNKNOWN) { AttestationComposition.load(unknownPath) }
    } finally {
        Files.walk(scratch).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists) }
    }
    checkThat(exercised == SELECTION_OWNED_REASONS, "selection-owned rejection coverage is incomplete: $exercised")
    println("PROOF selection=FULL catalogue=ACTIVE-in-registry seam=absent-in-scenario e2e-specimen=valid reasons=$exercised")
}

private fun digestOf(bytes: ByteArray): String = java.security.MessageDigest.getInstance("SHA-256").digest(bytes)
    .joinToString("") { "%02x".format(it) }

private val TESTS = linkedMapOf<String, () -> Unit>(
    "initial-and-daily-real-chain" to ::testInitialAndDailyRealChain,
    "false-unknown-no-grant-cleanup" to ::testFalseUnknownNoGrantCleanup,
    "deterministic-recovery-and-retirement" to ::testDeterministicRecoveryAndRetirement,
    "disabled-boundaries-and-evidence" to ::testDisabledBoundariesAndEvidence,
    "composition-selection-closure" to ::testCompositionSelectionClosure,
    "reason-and-obligation-completeness" to ::testReasonAndObligationCompleteness,
)

fun main(args: Array<String>) {
    val selected = args.singleOrNull() ?: System.getenv("BGOW_ATTEST_TEST_FILTER")?.takeIf(String::isNotBlank)
    val selectedTests = if (selected == null) TESTS else linkedMapOf(selected to checkNotNull(TESTS[selected]) { "unknown test: $selected" })
    selectedTests.forEach { (name, test) ->
        currentTest = name
        assertionCounts[name] = 0
        test()
        check(assertionCounts.getValue(name) > 0) { "$name made no assertions" }
        println("PASS $name assertions=${assertionCounts.getValue(name)}")
    }
    if (selected == null) {
        check(assertionCounts.keys == TESTS.keys) { "declared test execution set drifted" }
        println("PROOF suite tests=${TESTS.size} assertions=${assertionCounts.values.sum()} obligations=8")
    }
}
