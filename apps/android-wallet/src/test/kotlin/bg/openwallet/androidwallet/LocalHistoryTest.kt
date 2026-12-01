package bg.openwallet.androidwallet

import java.nio.charset.StandardCharsets
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset

/**
 * BGOW-001.159 regressions for the canonical local-history record contract.
 *
 * Numbered 101..107 for this task's AC1..AC7 so the pre-existing 1..21
 * acceptance coverage check keeps its exact meaning instead of being widened
 * to absorb a second task's criteria.
 *
 * Every record below is written from a producer that actually RAN in this
 * process - the online and proximity presentation clients, the PID issuance
 * client, the proof-of-age epoch client, the synthetic signing client and the
 * purpose-bound hand-off policy - and every non-completion is a state one of
 * those producers really reached, usually by refusing. Four types have no
 * producer anywhere in this core and are written by their explicit
 * caller-composed writers instead; that is stated, not hidden.
 *
 * Every refusal is causal: one named property is broken on a record that was
 * produced this way, and the independent oracle is asked. Nothing asserts over
 * source text.
 */

/**
 * A TEST-ONLY minimum retention period. It is not a profile pin, not a
 * canonical duration and not an approved active policy: it exists so the
 * boundary can be exercised in both directions. The core itself states no
 * period at all, and a store built with `MinimumRetentionPolicy.Unknown`
 * requires the consequence warning forever.
 */
private const val TEST_RETENTION_SECONDS = 7L * 24 * 3600
private val TEST_RETENTION: MinimumRetentionPolicy = MinimumRetentionPolicy.Pinned(TEST_RETENTION_SECONDS)

/**
 * A TEST-ONLY authorised capacity policy. No real capacity profile is pinned
 * anywhere in this repository; this fixture only lets the positive branch be
 * exercised, and claims no active profile.
 */
private val TEST_CAPACITY_AUTHORIZATION: CapacityDeletionAuthorization =
    CapacityDeletionAuthorization.Authorized("test-only-capacity-policy")

private const val TRACE_TIME = "2026-09-21T09:00:00Z"
private val TRACE_EPOCH = Encoding.utcSecondsToEpoch(TRACE_TIME)
private val SIGNING_CLOCK_INSTANT: Instant = Instant.parse("2026-08-27T09:46:31Z")

private fun b64(seed: Int, size: Int): String = Encoding.base64Url(ByteArray(size) { (seed + it).toByte() })

private fun digest(label: String): String = Encoding.lowercaseHex(Encoding.sha256(label.toByteArray()))

private fun p256(): KeyPair = KeyPairGenerator.getInstance("EC").run {
    initialize(ECGenParameterSpec("secp256r1"))
    generateKeyPair()
}

private fun relyingParty() = HistoryParty(
    identifier = "rp-syn-egov-login",
    partyType = "PUBLIC_SERVICE",
    name = "Synthetic e-government login service - test",
    contact = "support.egov-login.rp.bg-open-wallet.test",
    country = "BG",
)

private fun ageVerifier() = HistoryParty(
    identifier = "rp-syn-age-check",
    partyType = "PRIVATE_SERVICE",
    name = "Synthetic age-check counter - test",
    contact = "support.age-check.rp.bg-open-wallet.test",
    country = "BG",
)

private fun provider() = HistoryParty(
    identifier = "pid-issuer",
    partyType = "PID_PROVIDER",
    name = "BGOW synthetic issuer",
    contact = "pid.bg-open-wallet.test",
    country = "BG",
)

private fun authority() = SupervisingAuthority(
    name = "Synthetic supervisory authority - test",
    country = "BG",
    contact = "dpa.bg-open-wallet.test",
)

private const val REGISTRAR_URL = "https://rpreg.bg-open-wallet.test/registry"

/** The one opaque credential type the hidden proof-of-age pool issues. */
private const val POOL_CREDENTIAL_TYPE = "urn:eudi:age-over-18:1"

// ---------------------------------------------------------------------------
// Producers. Each helper RUNS a flow that already exists in this core and
// returns only what that flow itself produced.
// ---------------------------------------------------------------------------

/**
 * A local disclosure cache whose activation window contains the fixture's own
 * trusted clock, holding a real value for every claim the signed request asks
 * for. The text values are what the writers must drop.
 */
private fun disclosureCache(claims: Collection<String>, trustedNow: Long): LocalDisclosureCache =
    LocalDisclosureCache(
        PidPairActivationReceipt(
            b64(10, 16), b64(11, 16), digest("mdoc"), digest("sd-jwt"),
            b64(12, 32), b64(13, 32), digest("pair"), digest("receipt"),
            activatedAt = trustedNow - 100, expiresAt = trustedNow + 3_600, gateLiftCount = 1,
        ),
        digest("presentation-policy"),
        claims.associateWith { name ->
            if (name == DisclosureMinimizer.AGE_ATTRIBUTE) {
                BooleanDisclosureValue(true)
            } else {
                TextDisclosureValue("Synthetic-Value-For-$name")
            }
        },
    )

private fun authorizationFor(claims: Set<String>, policyDigest: String, issuedAt: Long) = DisclosureAuthorization(
    authorizationId = b64(17, 16),
    policyDigest = policyDigest,
    chosenAttributes = claims,
    issuedAt = issuedAt,
    expiresAt = issuedAt + 100,
    userSelected = true,
)

/** What an online presentation left behind: its terminal state and its output. */
private class OnlineRun(
    val state: OnlinePresentationState,
    val authorization: DisclosureAuthorization,
    val minimized: MinimizedDisclosure?,
)

/**
 * Drives the REAL `OnlinePresentationClient` over a signed OpenID4VP request.
 * `complete = false` lets the request URI expire instead, which is how the
 * client itself reaches `TERMINATED` without a response.
 */
private fun runOnlinePresentation(complete: Boolean): OnlineRun {
    val fixture = OpenId4VpFixture()
    val jar = fixture.jar()
    val claims = fixture.validate(jar).requestedClaims
    val client = OnlinePresentationClient()
    val trustedNow = fixture.now + 1
    val cache = disclosureCache(claims, trustedNow)
    val authorization = authorizationFor(claims, cache.signedPolicyDigest, trustedNow - 1)
    check(client.fetch(fixture.requestURI, fixture.clientID, jar, fixture.trust(), fixture.now).status ==
        PresentationFetchStatus.OK)
    if (!complete) {
        // Past the request-URI TTL the client answers GONE and terminates. No
        // disclosure was ever authorised, so nothing was presented.
        val late = client.fetch(
            fixture.requestURI, fixture.clientID, jar, fixture.trust(),
            fixture.now + OnlinePresentationClient.REQUEST_URI_TTL_SECONDS,
        )
        check(late.status == PresentationFetchStatus.GONE)
        return OnlineRun(checkNotNull(client.state), authorization, null)
    }
    val minimized = client.authorize(cache, claims, claims, authorization, trustedNow)
    client.acceptResponse(digest("accepted-online-response"))
    return OnlineRun(checkNotNull(client.state), authorization, minimized)
}

/** What a proximity exchange left behind: its request and its device response. */
private class ProximityRun(
    val request: ProximityPresentationRequest,
    val snapshot: ProximityResponseSnapshot?,
    val refusal: String?,
)

/**
 * Drives the REAL `ProximityPresentationClient` over a verified four-key
 * binding. `complete = false` downgrades the transport, which the client
 * refuses outright - so there is no response snapshot at all, and the refusal
 * is the record's causal non-completion reason.
 */
private fun runProximityPresentation(complete: Boolean): ProximityRun {
    val reader = p256()
    val readerChain = X509Certificates.issue(reader.public, SyntheticLeafOptions(SyntheticLeafPurpose.READER_AUTH))
    val transcript = "ISO_READER_AUTHENTICATION_BYTES_SESSION_TRANSCRIPT_AND_ITEMS_REQUEST".toByteArray()
    val readerAuthCose = CoseSign1.signDetached(reader.private, transcript)
    val binding = HolderReaderBinding(
        "rp-syn-age-check", "rp-syn-age-check-v1", "reader-leaf-v1", HolderReaderKeyPurpose.READER_AUTH_ONLY,
    )
    val walletSession = p256()
    val readerSession = p256()
    val devicePair = p256()
    val session = ProximitySessionBinding(
        walletSession.public, readerSession.public, readerChain.leaf(), devicePair.public,
    )
    val deviceAuthentication = "DeviceAuthentication(SessionTranscript,DocType,DeviceNameSpaces)".toByteArray()
    val request = ProximityPresentationRequest(
        session, binding, transcript, readerAuthCose, readerChain.root(), deviceAuthentication,
        transport = if (complete) ProximityTransport.QR_BLE_GATT else ProximityTransport.NFC,
        documentType = DisclosureMinimizer.AGE_DOCUMENT_TYPE,
        namespace = DisclosureMinimizer.AGE_DOCUMENT_TYPE,
        requestedAttributes = setOf(DisclosureMinimizer.AGE_ATTRIBUTE),
        intentToRetain = false,
        roundTrips = 1,
        roundTripMillis = ProximityPresentationClient.MAXIMUM_ROUND_TRIP_MILLIS,
        releaseMillis = ProximityPresentationClient.MINIMUM_RELEASE_MILLIS,
        requestedDeviceResponseStatus = ProximityPresentationClient.DEVICE_RESPONSE_STATUS,
        requestedFinalSessionStatus = ProximityPresentationClient.FINAL_SESSION_STATUS,
    )
    val pool = ProofOfAgeGenerationStore(
        PoaGeneration(
            generationId = 1,
            statusReferences = (0 until ProofOfAgeContract.KEY_COUNT).map { "status-$it" },
            entries = (0 until ProofOfAgeContract.KEY_COUNT).associateWith { PoolEntryState.AVAILABLE }.toMutableMap(),
        ),
    )
    val trustedNow = 1_002L
    val cache = disclosureCache(setOf(DisclosureMinimizer.AGE_ATTRIBUTE), trustedNow)
    val outcome = runCatching {
        ProximityPresentationClient().respond(
            request,
            cache,
            authorizationFor(setOf(DisclosureMinimizer.AGE_ATTRIBUTE), cache.signedPolicyDigest, trustedNow - 1),
            pool,
            0,
            trustedNow,
            DeviceAuthenticationKey.fromKeyPair(devicePair),
        )
    }
    return ProximityRun(request, outcome.getOrNull(), outcome.exceptionOrNull()?.message)
}

private fun pidTransaction(): PidAuthorizationTokenTransaction = PidAuthorizationTokenTransaction(
    authorizationRequestId = b64(20, 16),
    issuanceTransactionId = b64(21, 16),
    runId = b64(22, 16),
    authorizationBindingDigest = digest("pid-authorization-binding"),
    wiaDigest = digest("pid-wia"),
    accessTokenDigest = digest("pid-access-token"),
    ordinaryDpopJkt = b64(30, 32),
    proofOfAgeFamilyDpopJkt = b64(60, 32),
    parCount = 1,
    tokenCount = 1,
    issuedAt = 1_000,
    expiresAt = 2_000,
)

private fun pidExchange(transaction: PidAuthorizationTokenTransaction, nonceSeed: Int): PidCredentialExchange {
    val targetKey = b64(40, 32)
    val nonce = b64(nonceSeed, 32)
    return PidCredentialExchange(
        format = PidFormat.PID_MDOC,
        formatOrdinal = 0,
        configurationId = "pid_mdoc_v1",
        credentialEndpoint = "https://pid.bg-open-wallet.test/openid4vci/${transaction.runId}/credential",
        targetKeyJkt = targetKey,
        cNonce = nonce,
        kaNonce = nonce,
        kaTargetKeyJkt = targetKey,
        proofNonce = nonce,
        proofJwkJkt = targetKey,
        proofCount = 1,
        wiaDigest = transaction.wiaDigest,
        accessTokenDigest = transaction.accessTokenDigest,
        credentialDpopJkt = transaction.ordinaryDpopJkt,
        credentialDigest = digest("pid-credential"),
        credentialCount = 1,
        usableBeforePairActivation = false,
        observedAt = 1_100,
    )
}

/** What one PID submit left behind, as the client's own state reports it. */
private class PidRun(
    val before: PidClientSnapshot,
    val after: PidClientSnapshot,
    val exchange: PidCredentialExchange,
)

/**
 * Drives the REAL `PidIssuanceClient`. `complete = false` submits an
 * authenticated invalid-nonce outcome, which the client records as a recovery
 * WITHOUT holding a credential - so the delta the writer reads is zero.
 */
private fun runPidIssuance(complete: Boolean): PidRun {
    val transaction = pidTransaction()
    val client = PidIssuanceClient(transaction)
    val exchange = pidExchange(transaction, 50)
    val before = client.snapshot()
    client.submit(
        exchange,
        if (complete) PidCredentialOutcome.SUCCESS else PidCredentialOutcome.AUTHENTICATED_INVALID_NONCE_NO_SIDE_EFFECTS,
    )
    return PidRun(before, client.snapshot(), exchange)
}

/**
 * The same client after an invalid-nonce recovery: the retry re-issues the
 * SAME still-unissued credential, so what completes is the original issuance.
 */
private fun runPidIssuanceAfterRecovery(): PidRun {
    val transaction = pidTransaction()
    val client = PidIssuanceClient(transaction)
    client.submit(pidExchange(transaction, 50), PidCredentialOutcome.AUTHENTICATED_INVALID_NONCE_NO_SIDE_EFFECTS)
    val recovered = pidExchange(transaction, 90)
    val before = client.snapshot()
    client.submit(recovered, PidCredentialOutcome.SUCCESS)
    return PidRun(before, client.snapshot(), recovered)
}

private fun poaTargetKeys(): List<PoaTargetKey> =
    (0 until ProofOfAgeContract.KEY_COUNT).map { PoaTargetKey(it, b64(70 + it, 32)) }

private fun poaExchange(leg: PoaLeg, keys: List<PoaTargetKey>, remaining: Long): PoaExchange {
    val batch = leg == PoaLeg.SVC_ATTEST_CREDENTIAL
    return PoaExchange(
        leg,
        b64(23, 16),
        b64(24, 16),
        b64(61, 32),
        keys,
        remaining,
        if (batch) ByteArray(ProofOfAgeContract.BATCH_REQUEST_BYTES) { (it % 251).toByte() } else ByteArray(0),
        if (batch) ByteArray(ProofOfAgeContract.BATCH_RESPONSE_BYTES) { (it % 241).toByte() } else ByteArray(0),
        digest("poa-$leg"),
    )
}

/**
 * Drives the REAL `ProofOfAgeEpochClient` through the approved hidden pool's
 * own initial epoch.
 *
 * `complete = false` stops BEFORE the credential leg: the epoch is genuinely
 * uncommitted and still holds the target keys it asked for, so it is the
 * PRECREDENTIAL non-completion - a request stated but never sent. It is kept
 * distinct from [runProofOfAgeEpochRetiredAfterInvalidNonce], which does send
 * the real batch request and then loses its keys.
 */
private fun runProofOfAgeEpoch(complete: Boolean): PoaEpochSnapshot {
    val keys = poaTargetKeys()
    val material = EphemeralProtocolSecrets(
        (0 until ProofOfAgeContract.KEY_COUNT).map { ordinal -> ByteArray(32) { (ordinal + it + 1).toByte() } },
    )
    val client = ProofOfAgeEpochClient(
        PoaEpochKind.INITIAL, b64(23, 16), b64(24, 16), b64(31, 32), b64(61, 32), keys, material, 1_000,
    )
    ProofOfAgeContract.initialLegs.forEachIndexed { index, leg ->
        val gate = ProofOfAgeContract.initialRemainingTimeGates[index]
        if (!complete && leg == PoaLeg.SVC_ATTEST_CREDENTIAL) {
            return client.snapshot()
        }
        client.submit(poaExchange(leg, keys, gate), PoaExchangeOutcome.SUCCESS, 10)
    }
    return client.snapshot()
}

/**
 * What an epoch left behind once its keys were cleaned up: its own snapshot,
 * the credential-batch exchange that really went out beforehand, and how much
 * key material the epoch still retains afterwards. The last two exist so the
 * regressions can see the REAL request and the REAL destruction rather than
 * take either on trust.
 */
private class PoaEpochProbe(
    val snapshot: PoaEpochSnapshot,
    val submittedRequest: PoaExchange,
    val retainedMaterialCount: Int,
)

/**
 * The same epoch stopped at an AUTHENTICATED invalid nonce on the credential
 * leg. The 30-key batch request really is built, validated against the epoch's
 * ordered keys and submitted BEFORE the outcome is known; the failure then
 * retires those keys and destroys their material. So this epoch did ask for a
 * full batch and receive none of it, and it holds no keys afterwards - which is
 * exactly the state in which live inventory and the operation's own request
 * size have to disagree.
 */
private fun runProofOfAgeEpochRetiredAfterInvalidNonce(): PoaEpochProbe {
    val keys = poaTargetKeys()
    val material = EphemeralProtocolSecrets(
        (0 until ProofOfAgeContract.KEY_COUNT).map { ordinal -> ByteArray(32) { (ordinal + it + 1).toByte() } },
    )
    val client = ProofOfAgeEpochClient(
        PoaEpochKind.INITIAL, b64(23, 16), b64(24, 16), b64(31, 32), b64(61, 32), keys, material, 1_000,
    )
    ProofOfAgeContract.initialLegs.forEachIndexed { index, leg ->
        val exchange = poaExchange(leg, keys, ProofOfAgeContract.initialRemainingTimeGates[index])
        if (leg == PoaLeg.SVC_ATTEST_CREDENTIAL) {
            client.submit(exchange, PoaExchangeOutcome.AUTHENTICATED_INVALID_NONCE_NO_SIDE_EFFECTS, 10)
            return PoaEpochProbe(client.snapshot(), exchange, material.retainedMaterialCount())
        }
        client.submit(exchange, PoaExchangeOutcome.SUCCESS, 10)
    }
    error("the retired proof-of-age probe never reached the credential leg")
}

/**
 * An epoch that COMMITTED its batch and is afterwards cancelled at the real
 * fail-closed boundary. `FlowSafetyBoundary.execute` calls `failClosed()` on a
 * cancelled attempt, which tears the epoch down and empties its live inventory
 * - after the credentials were already issued. The local operation finished;
 * only its keys are gone.
 */
private fun runProofOfAgeEpochCancelledAfterCommit(): PoaEpochProbe {
    val keys = poaTargetKeys()
    val material = EphemeralProtocolSecrets(
        (0 until ProofOfAgeContract.KEY_COUNT).map { ordinal -> ByteArray(32) { (ordinal + it + 1).toByte() } },
    )
    val client = ProofOfAgeEpochClient(
        PoaEpochKind.INITIAL, b64(23, 16), b64(24, 16), b64(31, 32), b64(61, 32), keys, material, 1_000,
    )
    var credentialExchange: PoaExchange? = null
    ProofOfAgeContract.initialLegs.forEachIndexed { index, leg ->
        val exchange = poaExchange(leg, keys, ProofOfAgeContract.initialRemainingTimeGates[index])
        if (leg == PoaLeg.SVC_ATTEST_CREDENTIAL) credentialExchange = exchange
        client.submit(exchange, PoaExchangeOutcome.SUCCESS, 10)
    }
    check(client.snapshot().state == PoaEpochState.COMMITTED) {
        "the cancellation probe never committed, so it cannot observe a completed operation surviving cleanup"
    }
    val cancelled = FlowSafetyBoundary.execute(
        FailClosedAttempt(
            route = "SVC_ATTEST_POA_CREDENTIAL",
            crashFree = true,
            unexpired = true,
            notCancelled = false,
            freshRequest = true,
            bindingMatches = true,
            stateCoherent = true,
            remainingSeconds = 300,
            requiredRemainingSeconds = 150,
        ),
        client,
    )
    check(!cancelled.accepted && cancelled.reason == "cancellation") {
        "the fail-closed boundary did not actually cancel the committed epoch"
    }
    return PoaEpochProbe(
        client.snapshot(),
        credentialExchange ?: error("the cancellation probe never submitted a credential request"),
        material.retainedMaterialCount(),
    )
}

/** What a synthetic signing attempt left behind: its state and its receipt. */
private class SigningRun(val state: SyntheticSigningState, val receipt: SyntheticSigningReceipt?, val refusal: String?)

/**
 * Drives the REAL `SyntheticDeviceSigningClient` all the way to a signed PDF.
 * `complete = false` then asks it to finalise a revoked validation, which the
 * client refuses - leaving a signed document that never became a receipt.
 */
private fun runSyntheticSigning(complete: Boolean): SigningRun {
    val adapter = SyntheticOpaqueKeyAdapter(AdmissionProfile.SYNTHETIC)
    val client = SyntheticDeviceSigningClient(
        KeyLaneManifest(true, listOf(KeyLane.SYNTHETIC_TEST), AdmissionProfile.SYNTHETIC),
        adapter,
        null,
        Clock.fixed(SIGNING_CLOCK_INSTANT, ZoneOffset.UTC),
    )
    val stage = client.stage(
        "document-signing-key",
        "synthetic-pkcs10-csr-der".toByteArray(),
        b64(25, 16),
        b64(26, 16),
        SyntheticSigningChallenge(b64(27, 32), 1_000, 1_300),
        1_001,
    )
    client.acceptCertificate(
        X509Certificates.issue(
            java.security.KeyFactory.getInstance("EC")
                .generatePublic(java.security.spec.X509EncodedKeySpec(client.publicKeySpki())),
            SyntheticLeafOptions(SyntheticLeafPurpose.DOCUMENT_SIGNING),
            issuedAt = SIGNING_CLOCK_INSTANT,
        ),
    )
    client.signPdf(stage.handle, adapter.freshAuthorization(stage.handle, "SIGN", 2), minimalPdf())
    if (!complete) {
        val refused = runCatching { client.finalize(TypedValidationResult.INVALID_REVOKED) }
        check(refused.isFailure) { "a revoked validation was accepted as a successful signing" }
        return SigningRun(client.state, null, refused.exceptionOrNull()?.message)
    }
    val receipt = client.finalize(TypedValidationResult.VALID)
    return SigningRun(client.state, receipt, null)
}

private fun minimalPdf(): ByteArray {
    val header = "%PDF-1.7\n%synthetic\n"
    val object1 = "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
    val object2 = "2 0 obj\n<< /Type /Pages /Count 0 /Kids [] >>\nendobj\n"
    val offset1 = header.toByteArray(StandardCharsets.US_ASCII).size
    val offset2 = (header + object1).toByteArray(StandardCharsets.US_ASCII).size
    val xrefOffset = (header + object1 + object2).toByteArray(StandardCharsets.US_ASCII).size
    return buildString {
        append(header)
        append(object1)
        append(object2)
        append("xref\n0 3\n0000000000 65535 f \n")
        append(offset1.toString().padStart(10, '0')).append(" 00000 n \n")
        append(offset2.toString().padStart(10, '0')).append(" 00000 n \n")
        append("trailer\n<< /Size 3 /Root 1 0 R >>\nstartxref\n$xrefOffset\n%%EOF\n")
    }.toByteArray(StandardCharsets.US_ASCII)
}

/**
 * Drives the REAL `PurposeBoundHandoffPolicy`: admit, then advance the
 * transport. `complete = false` advances to a final transport failure.
 */
private fun runRightsHandoff(complete: Boolean): PurposeBoundHandoffReceipt {
    val policy = PurposeBoundHandoffPolicy()
    val admitted = policy.admit(
        PurposeBoundHandoffRequest(
            HandoffChannel.CONTROLLER_RIGHTS,
            HandoffPurpose.CONTROLLER_RIGHTS_ACTION,
            "rights.bg-open-wallet.test",
            b64(28, 16),
            setOf("action", "controller_reference"),
        ),
    )
    check(admitted.transportState == HandoffTransportState.QUEUED)
    return policy.advanceTransport(
        admitted,
        if (complete) HandoffTransportState.HANDED_OFF else HandoffTransportState.FAILED_FINAL,
    )
}

/**
 * The same policy, stopped one step earlier: `admit` and nothing else. The
 * receipt is genuinely still QUEUED, which is the state the truthfulness of
 * `Completed` turns on.
 */
private fun runQueuedRightsHandoff(): PurposeBoundHandoffReceipt {
    val admitted = PurposeBoundHandoffPolicy().admit(
        PurposeBoundHandoffRequest(
            HandoffChannel.CONTROLLER_RIGHTS,
            HandoffPurpose.CONTROLLER_RIGHTS_ACTION,
            "rights.bg-open-wallet.test",
            b64(29, 16),
            setOf("action", "controller_reference"),
        ),
    )
    check(admitted.transportState == HandoffTransportState.QUEUED) {
        "the hand-off probe did not actually observe a queued transport"
    }
    return admitted
}

// ---------------------------------------------------------------------------
// Records, each written from one of the runs above.
// ---------------------------------------------------------------------------

private fun onlinePresentationRecord(identifier: String, complete: Boolean): LocalHistoryRecord {
    val run = runOnlinePresentation(complete)
    return LocalHistoryWriters.onlinePresentation(
        transactionIdentifier = identifier,
        time = TRACE_TIME,
        state = run.state,
        authorization = run.authorization,
        minimized = run.minimized,
        relyingParty = relyingParty(),
        intermediary = null,
        registrarUrl = REGISTRAR_URL,
        intendedPurposes = listOf("SYNTHETIC_EGOV_ACCOUNT_LOGIN"),
        privacyPolicyReferences = listOf("https://egov-login.rp.bg-open-wallet.test/privacy"),
        supervisingAuthority = authority(),
        credentialTypes = listOf("urn:eudi:pid:1"),
        nonCompletionReason = if (complete) null else "REQUEST_URI_EXPIRED_BEFORE_RESPONSE",
    )
}

private fun proximityPresentationRecord(identifier: String, complete: Boolean): LocalHistoryRecord {
    val run = runProximityPresentation(complete)
    return LocalHistoryWriters.proximityPresentation(
        transactionIdentifier = identifier,
        time = TRACE_TIME,
        request = run.request,
        snapshot = run.snapshot,
        relyingParty = ageVerifier(),
        intermediary = null,
        registrarUrl = REGISTRAR_URL,
        intendedPurposes = listOf("SYNTHETIC_AGE_CHECK"),
        privacyPolicyReferences = listOf("https://age-check.rp.bg-open-wallet.test/privacy"),
        supervisingAuthority = authority(),
        nonCompletionReason = if (complete) null else "PROXIMITY_TRANSPORT_REFUSED",
    )
}

private fun signingRecord(identifier: String, complete: Boolean): LocalHistoryRecord {
    val run = runSyntheticSigning(complete)
    return LocalHistoryWriters.signingSealing(
        transactionIdentifier = identifier,
        time = TRACE_TIME,
        state = run.state,
        receipt = run.receipt,
        provider = provider(),
        signingTransactionIdentifier = "signing-transaction-01",
        certificateIdentifier = "synthetic-test-certificate-01",
        dtbsrDigest = run.receipt?.signedDocumentDigest ?: digest("unfinalised-document"),
        fileIdentifier = "document-01",
        fileName = "synthetic-document.pdf",
        fileSizeBytes = 4096L,
        testCertificateReference = "synthetic-test-chain-01",
        testCertificateStatus = SyntheticTestCertificateStatus.SYNTHETIC_TEST_ACCEPTED,
        nonCompletionReason = if (complete) null else "VALIDATION_NOT_VALID_BEFORE_FINALIZATION",
    )
}

private fun deletionRequestRecordFrom(
    identifier: String,
    receipt: PurposeBoundHandoffReceipt,
    reason: String?,
): LocalHistoryRecord = LocalHistoryWriters.dataDeletionRequest(
    transactionIdentifier = identifier,
    time = TRACE_TIME,
    receipt = receipt,
    claimIdentifiers = listOf("family_name", "given_name"),
    relyingPartyIdentifier = "rp-syn-egov-login",
    relyingPartyName = "Synthetic e-government login service - test",
    destinationChannel = DpaContactChannel.EMAIL,
    destinationContact = "rights@rights.egov-login.rp.bg-open-wallet.test",
    nonCompletionReason = reason,
)

private fun deletionRequestRecord(identifier: String, complete: Boolean): LocalHistoryRecord =
    deletionRequestRecordFrom(
        identifier,
        runRightsHandoff(complete),
        if (complete) null else "TRANSPORT_FAILED_FINAL",
    )

private fun pidIssuanceRecord(identifier: String, complete: Boolean, run: PidRun = runPidIssuance(complete)) =
    LocalHistoryWriters.credentialIssuance(
        transactionIdentifier = identifier,
        time = TRACE_TIME,
        before = run.before,
        after = run.after,
        exchange = run.exchange,
        provider = provider(),
        registrarUrl = REGISTRAR_URL,
        userTriggered = true,
        nonCompletionReason = if (complete) null else "AUTHENTICATED_INVALID_NONCE_NO_SIDE_EFFECTS",
    )

private fun proofOfAgeIssuanceRecord(identifier: String, complete: Boolean): LocalHistoryRecord =
    LocalHistoryWriters.proofOfAgeIssuance(
        transactionIdentifier = identifier,
        time = TRACE_TIME,
        epoch = runProofOfAgeEpoch(complete),
        credentialType = POOL_CREDENTIAL_TYPE,
        provider = provider(),
        registrarUrl = REGISTRAR_URL,
        nonCompletionReason = if (complete) null else "EPOCH_NOT_YET_COMMITTED",
    )

/** Caller-composed: no core in this repository initiates a DPA report. */
private fun dpaReportRecord(
    identifier: String,
    dispatch: LocalDispatchState = LocalDispatchState.HANDED_OFF,
    reason: String? = null,
): LocalHistoryRecord = LocalHistoryWriters.dpaReport(
    transactionIdentifier = identifier,
    time = TRACE_TIME,
    authorityName = "Synthetic supervisory authority - test",
    authorityCountry = "BG",
    channel = DpaContactChannel.WEB,
    initiationTarget = "https://dpa.bg-open-wallet.test/report",
    subjectRelyingPartyIdentifier = "rp-syn-egov-login",
    subjectIntermediaryIdentifier = null,
    requestedClaimIdentifiers = listOf("family_name", "given_name"),
    dispatch = dispatch,
    recipientAcknowledgementReference = null,
    nonCompletionReason = reason,
)

/** Caller-composed: neither core performs a reissuance. */
private fun reissuanceRecord(identifier: String, completed: Boolean, reason: String? = null): LocalHistoryRecord =
    LocalHistoryWriters.credentialReissuance(
        transactionIdentifier = identifier,
        time = TRACE_TIME,
        completed = completed,
        provider = provider(),
        requestedCount = 1,
        issuedCount = if (completed) 1 else 0,
        requestedCredentialTypes = listOf("pid_mdoc_v1"),
        issuedCredentialTypes = if (completed) listOf("pid_mdoc_v1") else emptyList(),
        userTriggered = true,
        registrarUrl = REGISTRAR_URL,
        nonCompletionReason = reason,
    )

/** Caller-composed: this core holds no credential store to delete from. */
private fun credentialDeletionRecord(
    identifier: String,
    completed: Boolean = true,
    reason: String? = null,
): LocalHistoryRecord = LocalHistoryWriters.credentialDeletion(
    transactionIdentifier = identifier,
    time = TRACE_TIME,
    completed = completed,
    credentialType = "urn:eudi:pid:1",
    issuerIdentifier = "pid-issuer",
    issuerName = "BGOW synthetic issuer",
    nonCompletionReason = reason,
)

/** Caller-composed: a project event with no pinned type. */
private fun otherRecord(
    identifier: String,
    description: String = "synthetic project event without a pinned type",
    fields: Map<String, String> = mapOf("project_event" to "core-demonstration"),
    completed: Boolean = true,
    reason: String? = null,
): LocalHistoryRecord = LocalHistoryWriters.otherTransaction(
    transactionIdentifier = identifier,
    time = TRACE_TIME,
    completed = completed,
    description = description,
    projectFields = fields,
    nonCompletionReason = reason,
)

/** Every supported type, once from a completed operation. */
private fun completedRecords(): List<LocalHistoryRecord> = listOf(
    onlinePresentationRecord("presentation-online-completed", complete = true),
    proximityPresentationRecord("presentation-proximity-completed", complete = true),
    signingRecord("signing-completed", complete = true),
    deletionRequestRecord("deletion-request-completed", complete = true),
    dpaReportRecord("dpa-report-completed"),
    pidIssuanceRecord("issuance-pid-completed", complete = true),
    proofOfAgeIssuanceRecord("issuance-poa-completed", complete = true),
    reissuanceRecord("reissuance-completed", completed = true),
    credentialDeletionRecord("credential-deletion-completed"),
    otherRecord("other-completed"),
)

/** Every supported type, once from an operation that did not complete. */
private fun notCompletedRecords(): List<LocalHistoryRecord> = listOf(
    onlinePresentationRecord("presentation-online-not-completed", complete = false),
    proximityPresentationRecord("presentation-proximity-not-completed", complete = false),
    signingRecord("signing-not-completed", complete = false),
    deletionRequestRecord("deletion-request-not-completed", complete = false),
    dpaReportRecord("dpa-report-not-completed", LocalDispatchState.CANCELLED, "USER_CANCELLED_INITIATION"),
    pidIssuanceRecord("issuance-pid-not-completed", complete = false),
    proofOfAgeIssuanceRecord("issuance-poa-not-completed", complete = false),
    reissuanceRecord("reissuance-not-completed", completed = false, reason = "PROVIDER_REFUSED_REISSUANCE"),
    credentialDeletionRecord("credential-deletion-not-completed", completed = false, reason = "LOCAL_STORE_BUSY"),
    otherRecord("other-not-completed", completed = false, reason = "PROJECT_EVENT_ABORTED"),
)

private fun expectIllegalArgument(block: () -> Unit) {
    val thrown = runCatching(block).exceptionOrNull()
    check(thrown is IllegalArgumentException) { "expected a refusal, got ${thrown ?: "no refusal"}" }
}

private fun expectViolation(code: String, block: () -> Unit) {
    val thrown = runCatching(block).exceptionOrNull()
    check(thrown is HistoryContractViolation && thrown.code == code) {
        "expected $code, got ${thrown?.let { "${it::class.simpleName}: ${it.message}" } ?: "no refusal"}"
    }
}

internal val localHistoryRegressions: List<Regression> = listOf(
    Regression("AC1 a queued hand-off and an undispatched report do not claim local completion", 101) {
        // `Completed` on a hand-off means the wallet actually handed control to
        // the pinned channel. A request the policy only ADMITTED is still in
        // the queue: it has not been handed off, so the record must not say the
        // local operation finished. The dispatch state stays recorded beside
        // the result, so the two remain separable.
        val queued = runQueuedRightsHandoff()
        val record = deletionRequestRecordFrom(
            "deletion-request-queued", queued, "HAND_OFF_ADMITTED_NOT_YET_DISPATCHED",
        )
        val payload = record.payload as DataDeletionRequestPayload
        check(payload.localDispatchState == LocalDispatchState.INITIATED) {
            "an admitted hand-off did not record an initiated dispatch state"
        }
        check(record.envelope.transactionResult == TransactionResult.NotCompleted) {
            "a hand-off still queued in the transport claimed local completion"
        }
        check(payload.nonCompletionReason == "HAND_OFF_ADMITTED_NOT_YET_DISPATCHED")
        LocalHistoryStore(TEST_RETENTION).write(record)

        // The same rule on the caller-composed DPA report.
        val report = dpaReportRecord(
            "dpa-report-queued", LocalDispatchState.INITIATED, "REPORT_COMPOSED_NOT_YET_DISPATCHED",
        )
        check(report.envelope.transactionResult == TransactionResult.NotCompleted) {
            "a DPA report that was never dispatched claimed local completion"
        }
        // And a hand-off that really did reach the transport still completes.
        val handed = deletionRequestRecord("deletion-request-handed", complete = true)
        check(handed.envelope.transactionResult == TransactionResult.Completed) {
            "a dispatched hand-off stopped completing"
        }
    },
    Regression("AC1 every supported type records completed and non-completed from a producer that ran", 101) {
        val store = LocalHistoryStore(TEST_RETENTION)
        completedRecords().forEach { store.write(it) }
        notCompletedRecords().forEach { store.write(it) }
        check(store.count() == 20) { "not every supported flow wrote a record" }
        val byType = store.records().groupBy { it.envelope.transactionType }
        check(byType.keys == TransactionType.entries.toSet()) { "a supported transaction type wrote nothing" }
        byType.forEach { (type, records) ->
            check(records.map { it.envelope.transactionResult }.toSet() == TransactionResult.entries.toSet()) {
                "$type is missing a completed or a non-completed record"
            }
        }
        // Both presentation channels really were exercised: the online record
        // carries the signed request's claims, the proximity record carries the
        // mdoc document type its reader asked for.
        val proximity = store.record("presentation-proximity-completed")!!.payload as PresentationPayload
        check(proximity.credentialTypes == listOf(DisclosureMinimizer.AGE_DOCUMENT_TYPE))
        check(proximity.presentedClaimIdentifiers == listOf(DisclosureMinimizer.AGE_ATTRIBUTE))
        val online = store.record("presentation-online-completed")!!.payload as PresentationPayload
        check(online.credentialTypes == listOf("urn:eudi:pid:1") && online.presentedClaimIdentifiers.size > 1)
        // A refused proximity exchange returned no device response, so the
        // record must say that nothing was presented - the reader's request is
        // what was ASKED for, never a substitute for what left the wallet.
        val refused = store.record("presentation-proximity-not-completed")!!.payload as PresentationPayload
        check(refused.requestedClaimIdentifiers == listOf(DisclosureMinimizer.AGE_ATTRIBUTE))
        check(refused.presentedClaimIdentifiers.isEmpty()) { "a refused proximity exchange recorded a disclosure" }
        // Completed is the local operation only: a hand-off that reached the
        // transport still records its dispatch state separately.
        val handed = store.record("deletion-request-completed")!!.payload as DataDeletionRequestPayload
        check(handed.localDispatchState == LocalDispatchState.HANDED_OFF)
        check(store.record("deletion-request-completed")!!.envelope.transactionResult == TransactionResult.Completed)
    },
    Regression("AC1 synthetic signing stays SYNTHETIC TEST with closed typed assurance and no prose claim", 101) {
        val record = signingRecord("signing-typed", complete = true)
        val payload = record.payload as SigningSealingPayload
        check(payload.syntheticMarker == SYNTHETIC_SIGNING_MARKER)
        check(payload.finalValidationOutcome == TypedValidationResult.VALID)
        check(payload.testCertificateStatus == SyntheticTestCertificateStatus.SYNTHETIC_TEST_ACCEPTED)
        // The assurance surface is closed: every representable status names the
        // synthetic test lane, so a legal-effect claim is not a value this
        // record HAS, rather than one that gets filtered out afterwards.
        check(SyntheticTestCertificateStatus.entries.all { it.name.startsWith("SYNTHETIC_TEST_") })
        check(TypedValidationResult.entries.map(Enum<*>::name).toSet() ==
            setOf("VALID", "INVALID", "INDETERMINATE", "INVALID_REVOKED"))
        expectViolation("SIGNING_MARKER_DRIFT") {
            LocalHistoryFieldOracle.verify(record.copy(payload = payload.copy(syntheticMarker = "QUALIFIED")))
        }
        // The one free field left on the assurance path is pinned to an opaque
        // token shape, so prose cannot be written into it at all.
        expectViolation("NON_OPAQUE_TEST_CERTIFICATE_REFERENCE") {
            LocalHistoryFieldOracle.verify(
                record.copy(payload = payload.copy(testCertificateReference = "AdES equivalent, legal effect")),
            )
        }
        // A token with a trailing newline is not an opaque token. Kotlin's
        // anchored Regex already refuses it; iOS needed a full-range match.
        expectViolation("NON_OPAQUE_TEST_CERTIFICATE_REFERENCE") {
            LocalHistoryFieldOracle.verify(
                record.copy(payload = payload.copy(testCertificateReference = "synthetic-test-chain-01\n")),
            )
        }
        // Ordinary file metadata is NOT an assurance claim and is not refused,
        // even when the document happens to be named after a qualified
        // decision. The old prose scan rejected exactly this.
        LocalHistoryFieldOracle.verify(
            record.copy(
                payload = payload.copy(
                    fileName = "notice-of-qualified-electronic-decision.pdf",
                    fileIdentifier = "AdES-archive-reference-2026",
                ),
            ),
        )
    },
    Regression("AC2 presentation separates requested from presented and stores no attribute value", 102) {
        val record = onlinePresentationRecord("presentation-values", complete = true)
        val payload = record.payload as PresentationPayload
        val bytes = HistoryProjection.canonicalBytes(record).toString(StandardCharsets.UTF_8)
        // THE PRIVACY ASSERTION COMES FIRST, ON PURPOSE. Kotlin's `check`
        // throws, so any assertion placed above this one would abort the
        // regression before this one ran, and a mutation that leaked a value
        // into the record would be "killed" by the wrong rule. The minimised
        // disclosure this record was written from holds a real value for every
        // claim; none of them may appear in the record.
        check(payload.requestedClaimIdentifiers.isNotEmpty()) { "the record recorded no requested claim at all" }
        payload.requestedClaimIdentifiers.forEach { name ->
            check(!bytes.contains("Synthetic-Value-For-$name")) { "an attribute value reached the record: $name" }
        }
        check(payload.requestedClaimIdentifiers == payload.requestedClaimIdentifiers.sorted()) {
            "requested claim identifiers are not in canonical order"
        }
        check(payload.presentedClaimIdentifiers == payload.requestedClaimIdentifiers) {
            "presented identifiers diverged from the authorised request"
        }
        // The same property on the proximity side, whose snapshot also holds
        // what was disclosed.
        val proximity = proximityPresentationRecord("presentation-proximity-values", complete = true)
        val proximityPayload = proximity.payload as PresentationPayload
        val proximityBytes = HistoryProjection.canonicalBytes(proximity).toString(StandardCharsets.UTF_8)
        check(!proximityBytes.contains("Synthetic-Value-For-")) {
            "an attribute value reached the proximity record"
        }
        check(proximityPayload.requestedClaimIdentifiers == listOf(DisclosureMinimizer.AGE_ATTRIBUTE))
        check(proximityPayload.presentedClaimIdentifiers == listOf(DisclosureMinimizer.AGE_ATTRIBUTE))
        expectViolation("FORBIDDEN_ATTRIBUTE_VALUE") {
            LocalHistoryFieldOracle.verify(
                record.copy(payload = payload.copy(presentedClaimIdentifiers = listOf("Synthetic-Family-Name"))),
            )
        }
        expectViolation("FORBIDDEN_ATTRIBUTE_VALUE") {
            LocalHistoryFieldOracle.verify(
                record.copy(payload = payload.copy(requestedClaimIdentifiers = listOf("1990-02-03"))),
            )
        }
        // An identifier with a trailing newline is not an identifier. Kotlin's
        // anchored Regex already refuses it; the iOS core needed a full-range
        // match to agree, and both cores now assert the same thing.
        expectViolation("FORBIDDEN_ATTRIBUTE_VALUE") {
            LocalHistoryFieldOracle.verify(
                record.copy(payload = payload.copy(presentedClaimIdentifiers = listOf("family_name\n"))),
            )
        }
    },
    Regression("AC2 every non-completed record carries its causal reason and a completed one carries none", 102) {
        notCompletedRecords().forEach { record ->
            check(!record.payload.nonCompletionReason.isNullOrBlank()) {
                "${record.envelope.transactionType} lost its non-completion cause"
            }
        }
        completedRecords().forEach { record ->
            check(record.payload.nonCompletionReason == null) {
                "${record.envelope.transactionType} completed with a cause attached"
            }
        }
        // The producers really did refuse: a downgraded proximity transport and
        // a revoked signing validation each returned a refusal of their own.
        check(runProximityPresentation(complete = false).refusal?.contains("transport downgrade") == true)
        check(runSyntheticSigning(complete = false).refusal?.contains("VALID") == true)
        val online = runOnlinePresentation(complete = false)
        check(online.state == OnlinePresentationState.TERMINATED && online.minimized == null)

        val terminated = LocalHistoryWriters.onlinePresentation(
            transactionIdentifier = "presentation-missing-cause",
            time = TRACE_TIME,
            state = online.state,
            authorization = online.authorization,
            minimized = null,
            relyingParty = relyingParty(),
            intermediary = null,
            registrarUrl = REGISTRAR_URL,
            intendedPurposes = listOf("SYNTHETIC_EGOV_ACCOUNT_LOGIN"),
            privacyPolicyReferences = listOf("https://egov-login.rp.bg-open-wallet.test/privacy"),
            supervisingAuthority = authority(),
            credentialTypes = listOf("urn:eudi:pid:1"),
            nonCompletionReason = null,
        )
        expectViolation("MISSING_NON_COMPLETION_REASON") { LocalHistoryFieldOracle.verify(terminated) }
        val completed = onlinePresentationRecord("presentation-spurious-cause", complete = true)
        expectViolation("COMPLETED_CARRIES_A_CAUSE") {
            LocalHistoryFieldOracle.verify(
                completed.copy(payload = (completed.payload as PresentationPayload).copy(nonCompletionReason = "spurious")),
            )
        }
    },
    Regression("AC3 the independent oracle rejects a missing mandatory field for every supported type", 103) {
        // One field per type, removed at the producer. The oracle holds its own
        // table, so it refuses without being told what changed.
        val presentation = onlinePresentationRecord("presentation-missing-field", complete = true)
        expectViolation("EMPTY_MANDATORY_FIELD") {
            LocalHistoryFieldOracle.verify(
                presentation.copy(payload = (presentation.payload as PresentationPayload).copy(registrarUrl = "")),
            )
        }
        val signing = signingRecord("signing-missing-field", complete = true)
        expectViolation("EMPTY_MANDATORY_FIELD") {
            LocalHistoryFieldOracle.verify(
                signing.copy(payload = (signing.payload as SigningSealingPayload).copy(certificateIdentifier = " ")),
            )
        }
        val request = deletionRequestRecord("deletion-request-missing-field", complete = true)
        expectViolation("EMPTY_MANDATORY_FIELD") {
            LocalHistoryFieldOracle.verify(
                request.copy(payload = (request.payload as DataDeletionRequestPayload).copy(claimIdentifiers = emptyList())),
            )
        }
        val report = dpaReportRecord("dpa-report-missing-field")
        expectViolation("EMPTY_MANDATORY_FIELD") {
            LocalHistoryFieldOracle.verify(
                report.copy(payload = (report.payload as DpaReportPayload).copy(initiationTarget = "")),
            )
        }
        val issuance = pidIssuanceRecord("issuance-missing-field", complete = true)
        expectViolation("EMPTY_MANDATORY_FIELD") {
            LocalHistoryFieldOracle.verify(
                issuance.copy(payload = (issuance.payload as CredentialIssuancePayload).copy(registrarUrl = "")),
            )
        }
        val deletion = credentialDeletionRecord("credential-deletion-missing-field")
        expectViolation("EMPTY_MANDATORY_FIELD") {
            LocalHistoryFieldOracle.verify(
                deletion.copy(payload = (deletion.payload as CredentialDeletionPayload).copy(issuerName = "")),
            )
        }
        val other = otherRecord("other-missing-field")
        expectViolation("EMPTY_MANDATORY_FIELD") {
            LocalHistoryFieldOracle.verify(
                other.copy(payload = (other.payload as OtherTransactionPayload).copy(description = "")),
            )
        }
        // Emptiness is only an outcome for a NON-completed record. A completed
        // presentation that presented nothing, or a completed issuance that
        // issued nothing, is still refused.
        expectViolation("EMPTY_MANDATORY_FIELD") {
            LocalHistoryFieldOracle.verify(
                presentation.copy(
                    payload = (presentation.payload as PresentationPayload).copy(presentedClaimIdentifiers = emptyList()),
                ),
            )
        }
        expectViolation("EMPTY_MANDATORY_FIELD") {
            LocalHistoryFieldOracle.verify(
                issuance.copy(
                    payload = (issuance.payload as CredentialIssuancePayload).copy(issuedCredentialTypes = emptyList()),
                ),
            )
        }
        val intermediated = LocalHistoryWriters.proximityPresentation(
            transactionIdentifier = "presentation-intermediated",
            time = TRACE_TIME,
            request = runProximityPresentation(complete = true).request,
            snapshot = runProximityPresentation(complete = true).snapshot,
            relyingParty = ageVerifier(),
            intermediary = HistoryIntermediary(
                "intermediary-01", "Synthetic intermediary - test", "intermediary.bg-open-wallet.test",
            ),
            registrarUrl = REGISTRAR_URL,
            intendedPurposes = listOf("SYNTHETIC_AGE_CHECK"),
            privacyPolicyReferences = listOf("https://age-check.rp.bg-open-wallet.test/privacy"),
            supervisingAuthority = authority(),
            nonCompletionReason = null,
        )
        LocalHistoryFieldOracle.verify(intermediated)
        expectViolation("INTERMEDIARY_FLAG_MISMATCH") {
            LocalHistoryFieldOracle.verify(
                intermediated.copy(
                    payload = (intermediated.payload as PresentationPayload).copy(intermediaryPresent = false),
                ),
            )
        }
    },
    Regression("AC3 the oracle rejects type widening and an OtherTransaction bypass", 103) {
        val presentation = onlinePresentationRecord("presentation-widening", complete = true)
        expectViolation("TYPE_WIDENING") {
            LocalHistoryFieldOracle.verify(
                presentation.copy(
                    envelope = presentation.envelope.copy(transactionType = TransactionType.OtherTransaction),
                ),
            )
        }
        expectViolation("OTHER_TRANSACTION_BYPASS") {
            LocalHistoryFieldOracle.verify(otherRecord("other-bypass", description = "a presentation by another name"))
        }
        expectViolation("OTHER_TRANSACTION_BYPASS") {
            LocalHistoryFieldOracle.verify(
                otherRecord("other-field-bypass", fields = mapOf("project_event" to "SigningSealing")),
            )
        }
        expectViolation("UNAPPROVED_PROJECT_FIELD") {
            LocalHistoryFieldOracle.verify(
                otherRecord("other-unapproved", fields = mapOf("smuggled_claim" to "value")),
            )
        }
        // A retry is not a reissuance. The producer-driven issuance writer has
        // no way to say CredentialReissuance, so the recovery submit that
        // finally lands a credential still records the SAME issuance.
        val recovered = pidIssuanceRecord("issuance-after-recovery", complete = true, run = runPidIssuanceAfterRecovery())
        val recoveredPayload = recovered.payload as CredentialIssuancePayload
        check(recovered.envelope.transactionType == TransactionType.CredentialIssuance)
        check(recovered.envelope.transactionResult == TransactionResult.Completed)
        check(recoveredPayload.kind == CredentialIssuanceKind.ISSUANCE)
        check(reissuanceRecord("reissuance-typed", completed = true).envelope.transactionType ==
            TransactionType.CredentialReissuance)
        // And a record cannot claim more arrived than were asked for.
        expectViolation("IMPOSSIBLE_ISSUED_COUNT") { recoveredPayload.copy(issuedCount = 99) }
    },
    Regression("AC3 the oracle does not learn its table from the producer", 103) {
        // Producer/oracle decoupling, stated as a property rather than a claim:
        // the oracle's required set for a type is not the set of names that
        // type's projection happens to emit. If it were derived, these two
        // would be equal for every type and an added producer field would
        // silently become mandatory.
        val projected = completedRecords().associate { record ->
            record.envelope.transactionType to HistoryProjection.fields(record).keys
        }
        var strictlySmaller = 0
        projected.forEach { (type, names) ->
            val required = LocalHistoryFieldOracle.REQUIRED.getValue(type)
            check(names.containsAll(required)) { "$type cannot satisfy its own required set" }
            if (required.size < names.size) strictlySmaller++
        }
        check(strictlySmaller == projected.size) {
            "the oracle table mirrors the producer projection exactly, which is coupling"
        }
        // And optional fields really are optional: dropping one is accepted.
        val signing = signingRecord("signing-optional", complete = true)
        LocalHistoryFieldOracle.verify(
            signing.copy(
                payload = (signing.payload as SigningSealingPayload).copy(
                    fileIdentifier = null, fileName = null, fileSizeBytes = null,
                ),
            ),
        )
    },
    Regression("AC4 early user deletion needs a consequence warning and non-user deletion stays refused", 104) {
        val store = LocalHistoryStore(TEST_RETENTION)
        completedRecords().forEach { store.write(it) }
        val identifier = "presentation-online-completed"
        val early = TRACE_EPOCH + 60

        check(store.deleteByUser(identifier, early, null) == HistoryDeletionOutcome.REFUSED_MISSING_CONSEQUENCE_WARNING)
        check(store.deleteByUser(identifier, early, ConsequenceWarning(false, "not shown")) ==
            HistoryDeletionOutcome.REFUSED_MISSING_CONSEQUENCE_WARNING)
        check(store.deleteByUser(identifier, early, ConsequenceWarning(true, "")) ==
            HistoryDeletionOutcome.REFUSED_MISSING_CONSEQUENCE_WARNING)
        // Whitespace is not text a user can read, so a whitespace-only warning
        // is not a warning. Both cores answer this identically.
        check(store.deleteByUser(identifier, early, ConsequenceWarning(true, "   \t ")) ==
            HistoryDeletionOutcome.REFUSED_MISSING_CONSEQUENCE_WARNING) {
            "a whitespace-only warning was accepted as a warning"
        }
        check(store.record(identifier) != null) { "a refused deletion removed the record anyway" }

        check(store.deleteWithoutUser(identifier, HistoryDeletionActor.AUTOMATIC, TEST_CAPACITY_AUTHORIZATION, null) ==
            HistoryDeletionOutcome.REFUSED_NON_USER_DELETION)
        check(store.deleteWithoutUser(identifier, HistoryDeletionActor.USER, TEST_CAPACITY_AUTHORIZATION, CapacityDeletionNotice(true, true)) ==
            HistoryDeletionOutcome.REFUSED_NON_USER_DELETION)
        // Being named CAPACITY_POLICY is not permission. With no capacity
        // policy configured the deletion is refused before the notice gates are
        // even reached, and no capacity profile is pinned in this repository -
        // the authorised value below is a test fixture, not an active profile.
        check(store.deleteWithoutUser(
            identifier, HistoryDeletionActor.CAPACITY_POLICY,
            CapacityDeletionAuthorization.Unconfigured, CapacityDeletionNotice(true, true),
        ) == HistoryDeletionOutcome.REFUSED_UNCONFIGURED_CAPACITY_POLICY) {
            "an unconfigured capacity policy was allowed to delete"
        }
        check(store.record(identifier) != null) { "an unauthorised capacity deletion removed the record anyway" }
        check(store.deleteWithoutUser(identifier, HistoryDeletionActor.CAPACITY_POLICY, TEST_CAPACITY_AUTHORIZATION, null) ==
            HistoryDeletionOutcome.REFUSED_MISSING_ADVANCE_NOTICE)
        check(store.deleteWithoutUser(identifier, HistoryDeletionActor.CAPACITY_POLICY, TEST_CAPACITY_AUTHORIZATION, CapacityDeletionNotice(false, true)) ==
            HistoryDeletionOutcome.REFUSED_MISSING_ADVANCE_NOTICE)
        check(store.deleteWithoutUser(identifier, HistoryDeletionActor.CAPACITY_POLICY, TEST_CAPACITY_AUTHORIZATION, CapacityDeletionNotice(true, false)) ==
            HistoryDeletionOutcome.REFUSED_MISSING_EXPORT_GUIDANCE)
        check(store.record(identifier) != null) { "a refused capacity deletion removed the record anyway" }

        check(store.deleteByUser(identifier, early, ConsequenceWarning(true, "This removes the record permanently.")) ==
            HistoryDeletionOutcome.DELETED)
        check(store.record(identifier) == null)
        check(store.deleteByUser(identifier, early, ConsequenceWarning(true, "again")) ==
            HistoryDeletionOutcome.REFUSED_UNKNOWN_RECORD)

        // After the injected minimum retention period a user deletion needs no
        // warning. TEST_RETENTION_SECONDS is a test-only value, not a profile.
        val late = TRACE_EPOCH + TEST_RETENTION_SECONDS + 1
        check(store.deleteByUser("signing-completed", late, null) == HistoryDeletionOutcome.DELETED)
        // The authorised capacity case is the only admitted non-user deletion.
        check(store.deleteWithoutUser("dpa-report-completed", HistoryDeletionActor.CAPACITY_POLICY, TEST_CAPACITY_AUTHORIZATION, CapacityDeletionNotice(true, true)) ==
            HistoryDeletionOutcome.DELETED)
    },
    Regression("AC4 an unknown retention period keeps the consequence warning mandatory forever", 104) {
        // The core states no retention duration, and a store told nothing about
        // one must not silently behave as though the period had elapsed. Ten
        // years after the record was written the warning is still required.
        val store = LocalHistoryStore(MinimumRetentionPolicy.Unknown)
        completedRecords().forEach { store.write(it) }
        val identifier = "presentation-online-completed"
        val muchLater = TRACE_EPOCH + 10L * 365 * 24 * 3600

        check(store.deleteByUser(identifier, muchLater, null) ==
            HistoryDeletionOutcome.REFUSED_MISSING_CONSEQUENCE_WARNING) {
            "an unknown retention period silently allowed an unwarned deletion"
        }
        check(store.deleteByUser(identifier, muchLater, ConsequenceWarning(true, "  ")) ==
            HistoryDeletionOutcome.REFUSED_MISSING_CONSEQUENCE_WARNING) {
            "an unknown retention period accepted a blank warning"
        }
        check(store.record(identifier) != null) { "a refused deletion removed the record anyway" }
        // With the warning actually shown, the same deletion succeeds: the
        // conservative default protects the user, it does not trap the record.
        check(store.deleteByUser(identifier, muchLater, ConsequenceWarning(true, "This removes the record permanently.")) ==
            HistoryDeletionOutcome.DELETED)
        check(store.record(identifier) == null)
        // And a pinned period is only ever established by explicit injection.
        expectIllegalArgument { MinimumRetentionPolicy.Pinned(0) }
        expectIllegalArgument { MinimumRetentionPolicy.Pinned(-1) }
    },
    Regression("AC5 export stays byte-format compatible and a deleted record leaves every later export", 105) {
        val store = LocalHistoryStore(TEST_RETENTION)
        completedRecords().forEach { store.write(it) }
        val password = "synthetic-history-password".toByteArray(StandardCharsets.UTF_8)
        val before = store.exportableIdentifiers()
        check(before.size == 10 && before == before.sorted() && before.toSet().size == before.size)

        // The existing four-field positional metadata constructor and the
        // existing export/import entry points are unchanged.
        val metadata = HistoryExportMetadata(
            SyntheticHistoryExport.ACTIVE_PROFILE_ID, SyntheticHistoryExport.SCHEMA_VERSION, TRACE_TIME, before,
        )
        val exported = SyntheticHistoryExport.exportBytes(metadata, password.copyOf())
        val compact = exported.toString(StandardCharsets.US_ASCII)
        check(compact.split(".").size == 5) { "export is no longer a five-segment compact JWE" }
        val imported = SyntheticHistoryExport.importBytes(exported) { password.copyOf() }
        check(imported == metadata) { "export/import is no longer round-trip compatible" }

        check(store.deleteByUser("presentation-online-completed", TRACE_EPOCH + 60, ConsequenceWarning(true, "warned")) ==
            HistoryDeletionOutcome.DELETED)
        val after = store.exportableIdentifiers()
        check("presentation-online-completed" !in after) { "a deleted record survived into a later export scope" }
        check(after.size == before.size - 1)
        val second = SyntheticHistoryExport.exportBytes(
            HistoryExportMetadata(SyntheticHistoryExport.ACTIVE_PROFILE_ID, SyntheticHistoryExport.SCHEMA_VERSION, TRACE_TIME, after),
            password.copyOf(),
        )
        val reimported = SyntheticHistoryExport.importBytes(second) { password.copyOf() }
        check("presentation-online-completed" !in reimported.selectedRecordIds)
    },
    Regression("AC6 the store admits no incomplete record, keeps the original on a duplicate, and adds no backend", 106) {
        val store = LocalHistoryStore(TEST_RETENTION)
        val record = onlinePresentationRecord("presentation-stored", complete = true)
        store.write(record)
        // Writing validates, so an incomplete record never enters the store.
        val broken = onlinePresentationRecord("presentation-broken", complete = true)
        expectViolation("EMPTY_MANDATORY_FIELD") {
            store.write(broken.copy(payload = (broken.payload as PresentationPayload).copy(credentialTypes = emptyList())))
        }
        check(store.count() == 1) { "an incomplete record entered the store" }

        // A refused duplicate must leave the ORIGINAL record in place. The
        // colliding record here is deliberately DIFFERENT, so an insert that
        // refuses only after overwriting would be visible.
        val collision = proximityPresentationRecord("presentation-stored", complete = true)
        check(collision != record) { "the duplicate probe is not actually a different record" }
        val duplicate = runCatching { store.write(collision) }.exceptionOrNull()
        check(duplicate is IllegalArgumentException) { "a duplicate identifier was admitted" }
        check(store.count() == 1) { "a refused duplicate changed the record count" }
        check(store.record("presentation-stored") == record) {
            "a refused duplicate replaced the original record it collided with"
        }

        // Two stores share nothing: there is no central index to observe.
        val second = LocalHistoryStore(TEST_RETENTION)
        check(second.count() == 0 && second.record(record.envelope.transactionIdentifier) == null)
    },
    Regression("AC6 the hidden proof-of-age pool records its issuance without exposing pool mechanics", 106) {
        // THE EXPECTATION COMES OFF THE PRODUCER, NOT OFF THIS TEST. The epoch
        // is run first and its own snapshot is the only source of the number
        // asserted; nothing this test supplies appears on either side of the
        // comparison, so the assertion can actually observe the binding.
        val observedEpoch = runProofOfAgeEpoch(complete = true)
        val committed = LocalHistoryWriters.proofOfAgeIssuance(
            transactionIdentifier = "issuance-poa-observed",
            time = TRACE_TIME,
            epoch = observedEpoch,
            credentialType = POOL_CREDENTIAL_TYPE,
            provider = provider(),
            registrarUrl = REGISTRAR_URL,
            nonCompletionReason = null,
        )
        val payload = committed.payload as CredentialIssuancePayload
        check(committed.envelope.transactionType == TransactionType.CredentialIssuance)
        check(payload.kind == CredentialIssuanceKind.ISSUANCE) { "the pool must not fabricate a reissuance" }
        check(observedEpoch.targetKeyCount > 0) { "the epoch probe observed no target keys at all" }
        // Before any cleanup the live inventory and the operation's own request
        // size agree. That is what makes the retired epoch below an independent
        // anchor rather than a restatement: there the two MUST disagree.
        check(observedEpoch.requestedCredentialCount == observedEpoch.targetKeyCount) {
            "a committed epoch's request size does not match the keys it still holds"
        }
        check(payload.requestedCount == observedEpoch.requestedCredentialCount) {
            "requested count is not the epoch's own requested credential count"
        }
        check(payload.issuedCount == observedEpoch.requestedCredentialCount) {
            "a committed epoch did not record issuing every credential it requested"
        }
        check(!payload.userTriggered) { "the pool refills itself; no user asked" }
        // An uncommitted epoch issued nothing, and says so - again measured
        // against that epoch's own snapshot.
        val waitingEpoch = runProofOfAgeEpoch(complete = false)
        // The fixture must be NON-DEGENERATE or the counts below prove nothing:
        // an epoch that holds no target keys reports zero for both, and an
        // assertion that the issued count is zero would then hold however the
        // writer computed it.
        check(waitingEpoch.targetKeyCount > 0) {
            "the uncommitted epoch probe holds no target keys, so its counts cannot observe the writer"
        }
        check(waitingEpoch.state != PoaEpochState.COMMITTED) { "the uncommitted epoch probe actually committed" }
        val waiting = LocalHistoryWriters.proofOfAgeIssuance(
            transactionIdentifier = "issuance-poa-waiting",
            time = TRACE_TIME,
            epoch = waitingEpoch,
            credentialType = POOL_CREDENTIAL_TYPE,
            provider = provider(),
            registrarUrl = REGISTRAR_URL,
            nonCompletionReason = "EPOCH_NOT_YET_COMMITTED",
        )
        val waitingPayload = waiting.payload as CredentialIssuancePayload
        check(waiting.envelope.transactionResult == TransactionResult.NotCompleted)
        check(waitingPayload.issuedCount == 0 && waitingPayload.issuedCredentialTypes.isEmpty())
        check(waitingPayload.requestedCount == observedEpoch.requestedCredentialCount) {
            "the precredential epoch did not record the same operation request size as the committed one"
        }
        // A retired epoch is its own producer state - and the one that matters
        // most here. It SENT a real full-size batch request and then lost its
        // keys, so its live inventory is zero while its request size is not.
        // Recording the inventory would say it asked for nothing.
        val retiredProbe = runProofOfAgeEpochRetiredAfterInvalidNonce()
        val retiredEpoch = retiredProbe.snapshot
        check(retiredEpoch.targetKeyCount == 0) { "the retired epoch still holds target keys" }
        check(retiredProbe.retainedMaterialCount == 0) {
            "the retired epoch did not actually destroy its target key material"
        }
        // The request really went out before the failure: full batch size, and
        // as many ordered target keys as the committed epoch asked for.
        check(retiredProbe.submittedRequest.requestBody.size == ProofOfAgeContract.BATCH_REQUEST_BYTES) {
            "the retired epoch never sent a real credential batch request"
        }
        check(retiredProbe.submittedRequest.orderedTargetKeys.size == observedEpoch.requestedCredentialCount) {
            "the retired epoch's request did not carry the operation's full key set"
        }
        val retired = LocalHistoryWriters.proofOfAgeIssuance(
            transactionIdentifier = "issuance-poa-retired",
            time = TRACE_TIME,
            epoch = retiredEpoch,
            credentialType = POOL_CREDENTIAL_TYPE,
            provider = provider(),
            registrarUrl = REGISTRAR_URL,
            nonCompletionReason = "EPOCH_RETIRED_AFTER_INVALID_NONCE",
        )
        val retiredPayload = retired.payload as CredentialIssuancePayload
        check(retired.envelope.transactionResult == TransactionResult.NotCompleted)
        check(retiredPayload.requestedCount > 0) {
            "a retired epoch recorded that it requested nothing"
        }
        check(retiredPayload.requestedCount == observedEpoch.requestedCredentialCount) {
            "the retired epoch's record lost the size of the request it really made"
        }
        check(retiredPayload.requestedCount != retiredEpoch.targetKeyCount) {
            "the retired record followed live key inventory instead of the request that was made"
        }
        check(retiredPayload.issuedCount == 0) { "a retired epoch recorded issued credentials" }
        check(retiredPayload.nonCompletionReason == "EPOCH_RETIRED_AFTER_INVALID_NONCE") {
            "the retired epoch's record lost its causal failure reason"
        }
        // Nothing per-credential reaches the record: no ordinal, no status
        // reference, no generation identifier, no target-key thumbprint.
        val bytes = HistoryProjection.canonicalBytes(committed).toString(StandardCharsets.UTF_8)
        listOf("status-", "generation", "ordinal", "jkt", "PoaTargetKey").forEach { token ->
            check(!bytes.contains(token)) { "pool mechanics reached the record: $token" }
        }
        val keys = poaTargetKeys()
        check(keys.none { bytes.contains(it.jkt) }) { "a pool target key reached the record" }
    },
    Regression("AC1 a completed issuance keeps its counts when the epoch is cleaned up afterwards", 101) {
        // Completion is the LOCAL OPERATION finishing, never the absence of a
        // later erasure. The real fail-closed boundary tears a committed epoch
        // down on a cancelled attempt; that destroys keys, but it does not
        // un-issue credentials and must not turn a completed issuance into a
        // record claiming nothing was ever asked for or issued.
        val committedEpoch = runProofOfAgeEpoch(complete = true)
        val cancelledProbe = runProofOfAgeEpochCancelledAfterCommit()
        val cancelledEpoch = cancelledProbe.snapshot
        check(cancelledEpoch.state == PoaEpochState.TERMINATED) {
            "the cancelled epoch was not torn down, so this regression observes nothing"
        }
        check(cancelledEpoch.targetKeyCount == 0 && cancelledProbe.retainedMaterialCount == 0) {
            "the cancelled epoch kept target keys or key material after fail-closed teardown"
        }
        // The producer's own facts first, so a record built from erased ones
        // cannot reach the writer and die on an unrelated payload invariant.
        check(cancelledEpoch.requestedCredentialCount == committedEpoch.requestedCredentialCount) {
            "the cancelled epoch's producer lost the size of the request it made"
        }
        check(cancelledEpoch.issuedCredentialCount == committedEpoch.requestedCredentialCount) {
            "the cancelled epoch's producer lost the credentials it had already issued"
        }
        val record = LocalHistoryWriters.proofOfAgeIssuance(
            transactionIdentifier = "issuance-poa-cancelled-after-commit",
            time = TRACE_TIME,
            epoch = cancelledEpoch,
            credentialType = POOL_CREDENTIAL_TYPE,
            provider = provider(),
            registrarUrl = REGISTRAR_URL,
            // A caller cause cannot contradict what the producer actually did.
            nonCompletionReason = "EPOCH_TORN_DOWN_AFTER_COMMIT",
        )
        val payload = record.payload as CredentialIssuancePayload
        check(record.envelope.transactionResult == TransactionResult.Completed) {
            "a cleanup after the batch committed erased a completed issuance"
        }
        check(payload.issuedCount == committedEpoch.requestedCredentialCount) {
            "a completed issuance lost the credentials it had already issued"
        }
        check(payload.requestedCount == committedEpoch.requestedCredentialCount) {
            "a completed issuance lost the size of the request it made"
        }
        check(payload.issuedCredentialTypes == listOf(POOL_CREDENTIAL_TYPE)) {
            "a completed issuance lost the credential type it issued"
        }
        check(payload.nonCompletionReason == null) {
            "a completed record carried a non-completion cause"
        }
    },
    Regression("AC7 core trace and own-output smoke over both completed and non-completed records", 107) {
        val store = LocalHistoryStore(TEST_RETENTION)
        val completed = completedRecords()
        val notCompleted = notCompletedRecords()
        (completed + notCompleted).forEach { store.write(it) }
        println("LOCAL HISTORY CORE TRACE (android)")
        println("  canonical contract           : docs/architecture/security-and-privacy.md, Local history и GDPR действия")
        println("  supported types              : ${TransactionType.entries.joinToString(",") { it.name }}")
        println("  records written              : ${store.count()} (${completed.size} completed, ${notCompleted.size} not completed)")
        println("  producers actually executed  : online presentation, proximity presentation, PID issuance,")
        println("                                 proof-of-age epoch, synthetic signing, purpose-bound hand-off")
        println("  caller-composed (no producer): DPAReport, CredentialReissuance, CredentialDeletion, OtherTransaction")
        store.records().forEach { record ->
            val fields = HistoryProjection.fields(record)
            val required = LocalHistoryFieldOracle.REQUIRED.getValue(record.envelope.transactionType)
            println(
                "  ${record.envelope.transactionType.name.padEnd(20)} ${record.envelope.transactionResult.name.padEnd(13)}" +
                    " id=${record.envelope.transactionIdentifier.padEnd(38)} fields=${fields.size}" +
                    " mandatory=${required.size} cause=${record.payload.nonCompletionReason ?: "-"}",
            )
        }
        val identifiers = store.exportableIdentifiers()
        println("  exportable identifiers       : ${identifiers.size}")
        val password = "synthetic-history-password".toByteArray(StandardCharsets.UTF_8)
        val exported = SyntheticHistoryExport.exportBytes(
            HistoryExportMetadata(SyntheticHistoryExport.ACTIVE_PROFILE_ID, SyntheticHistoryExport.SCHEMA_VERSION, TRACE_TIME, identifiers),
            password.copyOf(),
        )
        println("  export segments              : ${exported.toString(StandardCharsets.US_ASCII).split(".").size}")
        println("  export round-trip            : ${SyntheticHistoryExport.importBytes(exported) { password.copyOf() }.selectedRecordIds.size} identifiers")
        val warningRefusal = store.deleteByUser(identifiers.first(), TRACE_EPOCH + 60, null)
        val blankWarningRefusal = store.deleteByUser(identifiers.first(), TRACE_EPOCH + 60, ConsequenceWarning(true, "   "))
        val nonUserRefusal = store.deleteWithoutUser(identifiers.first(), HistoryDeletionActor.AUTOMATIC, TEST_CAPACITY_AUTHORIZATION, null)
        val unconfiguredRefusal = store.deleteWithoutUser(
            identifiers.first(), HistoryDeletionActor.CAPACITY_POLICY,
            CapacityDeletionAuthorization.Unconfigured, CapacityDeletionNotice(true, true),
        )
        val guidanceRefusal = store.deleteWithoutUser(identifiers.first(), HistoryDeletionActor.CAPACITY_POLICY, TEST_CAPACITY_AUTHORIZATION, CapacityDeletionNotice(true, false))
        val unknownRetentionStore = LocalHistoryStore(MinimumRetentionPolicy.Unknown).also { it.write(otherRecord("trace-unknown-retention")) }
        val unknownRetentionRefusal = unknownRetentionStore.deleteByUser(
            "trace-unknown-retention", TRACE_EPOCH + 10L * 365 * 24 * 3600, null,
        )
        println("  minimum retention policy     : injected; this core pins no duration")
        println("  missing-warning deletion     : $warningRefusal")
        println("  blank-warning deletion       : $blankWarningRefusal")
        println("  unknown-retention deletion   : $unknownRetentionRefusal")
        println("  non-user deletion            : $nonUserRefusal")
        println("  unconfigured capacity policy : $unconfiguredRefusal")
        println("  missing-guidance deletion    : $guidanceRefusal")
        val deleted = store.deleteByUser(identifiers.first(), TRACE_EPOCH + 60, ConsequenceWarning(true, "This removes the record permanently."))
        println("  warned user deletion         : $deleted")
        println("  identifiers after deletion   : ${store.exportableIdentifiers().size}")
        println("  claims recorded              : identifiers only, no attribute value is representable")
        println("  signing assurance            : typed surface closed; file/transaction metadata stays free")
        println("  capacity policy              : none pinned in this repository; unconfigured refuses")
        println("  device/screen qualification  : none claimed; this is a core-level trace")
        check(warningRefusal == HistoryDeletionOutcome.REFUSED_MISSING_CONSEQUENCE_WARNING)
        check(blankWarningRefusal == HistoryDeletionOutcome.REFUSED_MISSING_CONSEQUENCE_WARNING)
        check(unknownRetentionRefusal == HistoryDeletionOutcome.REFUSED_MISSING_CONSEQUENCE_WARNING)
        check(nonUserRefusal == HistoryDeletionOutcome.REFUSED_NON_USER_DELETION)
        check(unconfiguredRefusal == HistoryDeletionOutcome.REFUSED_UNCONFIGURED_CAPACITY_POLICY)
        check(guidanceRefusal == HistoryDeletionOutcome.REFUSED_MISSING_EXPORT_GUIDANCE)
        check(deleted == HistoryDeletionOutcome.DELETED)
        check(store.exportableIdentifiers().size == identifiers.size - 1)
        // MOB-03: Signed 64-bit integer overflow in minimum-retention check must not bypass consequence warning.
        val maxRetentionStore = LocalHistoryStore(MinimumRetentionPolicy.Pinned(Long.MAX_VALUE))
        maxRetentionStore.write(otherRecord("mob03-max-retention"))
        check(
            maxRetentionStore.deleteByUser("mob03-max-retention", Long.MAX_VALUE, null) ==
                HistoryDeletionOutcome.REFUSED_MISSING_CONSEQUENCE_WARNING,
        )
        check(
            maxRetentionStore.deleteByUser(
                "mob03-max-retention",
                Long.MAX_VALUE,
                ConsequenceWarning(true, "Permanent deletion warning."),
            ) == HistoryDeletionOutcome.DELETED,
        )
        val exactBoundaryStore = LocalHistoryStore(MinimumRetentionPolicy.Pinned(Long.MAX_VALUE - TRACE_EPOCH))
        exactBoundaryStore.write(otherRecord("mob03-exact-boundary"))
        check(
            exactBoundaryStore.deleteByUser("mob03-exact-boundary", Long.MAX_VALUE - 1, null) ==
                HistoryDeletionOutcome.REFUSED_MISSING_CONSEQUENCE_WARNING,
        )
        check(
            exactBoundaryStore.deleteByUser("mob03-exact-boundary", Long.MAX_VALUE, null) ==
                HistoryDeletionOutcome.DELETED,
        )
        println("LOCAL HISTORY CORE TRACE OK (android)")
    },
)
