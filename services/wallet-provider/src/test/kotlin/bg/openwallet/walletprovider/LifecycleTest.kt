package bg.openwallet.walletprovider

import io.ktor.server.cio.CIO
import io.ktor.server.engine.embeddedServer
import java.math.BigInteger
import java.net.ServerSocket
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

private class LifecycleClock(private var value: Instant = Instant.parse("2026-08-24T12:00:00Z")) : Clock() {
    override fun instant(): Instant = value
    override fun getZone(): ZoneId = ZoneOffset.UTC
    override fun withZone(zone: ZoneId): Clock = this
    fun advance(duration: Duration) { value = value.plus(duration) }
}

private data class TestWorkloadCredential(
    val credentialId: String,
    val workloadId: String,
    val audience: String,
    val capability: LifecycleWorkloadCapability,
    val keyPair: KeyPair,
)

private data class LifecycleFixture(
    val service: WalletLifecycleService,
    val clock: LifecycleClock,
    val secret: ByteArray,
    val account: String,
    val unit: String,
    val device: String,
    val credentialId: String,
    val factorKey: KeyPair,
    val sources: Set<StatusIndexRef>,
    val poa: Set<StatusIndexRef>,
    val certificates: Set<String>,
    val workloadCredentials: Map<LifecycleWorkloadCapability, TestWorkloadCredential>,
) {
    private var signCount = 0

    fun assertion(
        request: String,
        source: String = "source-$request",
        accountHandle: String = account,
        unitHandle: String = unit,
        credential: String = credentialId,
        key: KeyPair = factorKey,
        corruptSignature: Boolean = false,
    ): HolderAssertion {
        val challenge = service.issueChallenge(accountHandle, unitHandle, source)
        return assertionForChallenge(request, challenge, source, accountHandle, unitHandle, credential, key, corruptSignature)
    }

    fun assertionForChallenge(
        request: String,
        challenge: LifecycleChallengeResult,
        source: String = "127.0.0.1",
        accountHandle: String = account,
        unitHandle: String = unit,
        credential: String = credentialId,
        key: KeyPair = factorKey,
        corruptSignature: Boolean = false,
    ): HolderAssertion {
        val client = Json.objectOf(
            "challenge" to Json.quote(challenge.challenge),
            "crossOrigin" to "false",
            "origin" to Json.quote("https://selfcare.bg-open-wallet.test"),
            "type" to Json.quote("webauthn.get"),
        ).toByteArray(StandardCharsets.UTF_8)
        signCount++
        val auth = Encoding.sha256("selfcare.bg-open-wallet.test".toByteArray(StandardCharsets.UTF_8)) +
            byteArrayOf(0x05) + ByteBuffer.allocate(4).putInt(signCount).array()
        val signature = sign(key.private, auth + Encoding.sha256(client)).let {
            if (corruptSignature) it.copyOf().also { bytes -> bytes[bytes.lastIndex] = (bytes.last() + 1).toByte() } else it
        }
        return HolderAssertion(
            request, unitHandle, accountHandle, credential, challenge.challengeId, source, client, auth, signature,
        )
    }

    fun receipt(commandId: String, kind: DownstreamReceiptKind, subject: String, id: String): AuthenticatedDownstreamReceipt {
        val unsigned = AuthenticatedDownstreamReceipt(id, commandId, kind, subject, clock.instant(), ByteArray(0))
        return AuthenticatedDownstreamReceipt(
            id, commandId, kind, subject, clock.instant(), hmac(secret, unsigned.authenticatedBytes()),
        )
    }
}

private fun lifecycleFixture(
    state: UnitState = UnitState.OPERATIONAL,
    store: LifecycleStore? = null,
    crashInjector: TerminalCrashInjector = TerminalCrashInjector {},
    stager: TerminalOutboxStager = TerminalOutboxStager { it.toList() },
    rateLimitedSources: Set<String> = emptySet(),
    includeFactor: Boolean = true,
    registerInitialObligations: Boolean = true,
    configuredAudience: String = "https://wallet-provider.bg-open-wallet.test",
): LifecycleFixture {
    val clock = LifecycleClock()
    val secret = ByteArray(32) { (it + 1).toByte() }
    val factor = ecKeyPair()
    val account = "opaque-account-a"
    val unit = "opaque-unit-a"
    val workloadCredentials = LifecycleWorkloadCapability.entries.associateWith { capability ->
        TestWorkloadCredential(
            "credential-${capability.name.lowercase()}",
            "spiffe://bg-open-wallet.test/workload/${capability.name.lowercase()}",
            configuredAudience,
            capability,
            ecKeyPair(),
        )
    }
    val workloadAuthorizations = workloadCredentials.values.mapTo(linkedSetOf()) { credential ->
        LifecycleWorkloadAuthorization(
            credential.credentialId,
            credential.workloadId,
            credential.audience,
            account,
            unit,
            credential.keyPair.public.toJwk(),
            setOf(credential.capability),
        )
    }
    val service = WalletLifecycleService(
        clock, store ?: InMemoryLifecycleStore(clock), LifecycleReceiptAuthenticator(secret), SecureValues(), rateLimitedSources, crashInjector, stager,
        workloadAuthorizations,
    )
    service.registerUnit(
        LifecycleUnit(
            account, unit, "device-a", state,
            setOf(AccountApprovedPublicKey("old-key", "old-public-jwk")),
            setOf(AccountApprovedAttestation("old-attestation", "old-key")),
            if (includeFactor) WebAuthnCredential("independent-factor-a", factor.public.toJwk(), 0) else null,
        ),
    )
    val expiry = clock.instant().plus(Duration.ofDays(31))
    val wia = StatusIndexRef(StatusIndexKind.WIA_CLIENT_STATUS, "https://status.bg-open-wallet.test/wia", 17, expiry)
    val ka = StatusIndexRef(StatusIndexKind.KA_KEY_STORAGE_STATUS, "https://status.bg-open-wallet.test/ka", 18, expiry)
    val historical = StatusIndexRef(StatusIndexKind.KA_KEY_STORAGE_STATUS, "https://status.bg-open-wallet.test/ka-history", 19, expiry)
    setOf(wia, ka, historical).forEach { service.registerStatusSource(unit, it) }
    val poa = (0 until PoaStatusAssociation.CANONICAL_POA_CARDINALITY).mapTo(linkedSetOf()) {
        StatusIndexRef(StatusIndexKind.PROOF_OF_AGE_STATUS, "https://status.bg-open-wallet.test/poa", 100 + it, expiry)
    }
    val certificates = setOf("opaque-provider-certificate-a")
    val fixture = LifecycleFixture(
        service, clock, secret, account, unit, "device-a", "independent-factor-a", factor,
        setOf(wia, ka, historical), poa, certificates, workloadCredentials,
    )
    if (registerInitialObligations) {
        withRunningLifecycleApi(fixture) { baseUri ->
            val poaRequest = poaAssociationRequest(fixture, "association-1")
            check(postLifecycleCommand(baseUri, "/internal/v1/lifecycle-poa-associations", poaRequest, fixture).statusCode() == 200)
            val certificateRequest = Json.objectOf(
                "opaque_certificate_handle" to Json.quote(certificates.single()),
                "unit_handle" to Json.quote(unit),
            )
            check(postLifecycleCommand(baseUri, "/internal/v1/lifecycle-certificate-handles", certificateRequest, fixture).statusCode() == 200)
        }
    }
    return fixture
}

private fun poaAssociationRequest(
    fixture: LifecycleFixture,
    associationId: String,
    unitHandle: String = fixture.unit,
    sources: Set<StatusIndexRef> = fixture.sources,
    poaReferences: Set<StatusIndexRef> = fixture.poa,
): String {
    val wia = sources.single { it.kind == StatusIndexKind.WIA_CLIENT_STATUS }
    val ka = sources.first { it.kind == StatusIndexKind.KA_KEY_STORAGE_STATUS }
    val poa = poaReferences.sortedWith(statusComparator)
    return Json.objectOf(
        "association_id" to Json.quote(associationId),
        "ka_expires_at" to Json.quote(ka.expiresAt.toString()),
        "ka_index" to Json.quote(ka.index.toString()),
        "ka_uri" to Json.quote(ka.uri),
        "poa_expires_at" to poa.joinToString(prefix = "[", postfix = "]") { Json.quote(it.expiresAt.toString()) },
        "poa_indices" to poa.joinToString(prefix = "[", postfix = "]") { Json.quote(it.index.toString()) },
        "poa_uris" to poa.joinToString(prefix = "[", postfix = "]") { Json.quote(it.uri) },
        "unit_handle" to Json.quote(unitHandle),
        "wia_expires_at" to Json.quote(wia.expiresAt.toString()),
        "wia_index" to Json.quote(wia.index.toString()),
        "wia_uri" to Json.quote(wia.uri),
    )
}

private fun <T> withRunningLifecycleApi(
    fixture: LifecycleFixture,
    notificationSink: SyntheticNotificationSink? = null,
    block: (URI) -> T,
): T {
    val port = ServerSocket(0).use { it.localPort }
    val server = embeddedServer(CIO, port = port, host = "127.0.0.1") {
        val wallet = dummyWalletProvider(fixture.clock)
        if (notificationSink == null) {
            walletProviderApi(wallet, fixture.service)
        } else {
            walletProviderMainApplication(wallet, fixture.service, notificationSink, Duration.ofMillis(10))
        }
    }.start(wait = false)
    return try {
        block(URI("http://127.0.0.1:$port"))
    } finally {
        server.stop(100, 500)
    }
}

private fun postLifecycleCommand(
    baseUri: URI,
    path: String,
    body: String,
    fixture: LifecycleFixture,
    credential: TestWorkloadCredential = fixture.workloadCredentials.getValue(capabilityForPath(path)),
    corruptSignature: Boolean = false,
): HttpResponse<String> {
    val timestamp = fixture.clock.instant().epochSecond.toString()
    val authenticated = listOf(
        "BGOW_WP_LIFECYCLE_WORKLOAD_V1",
        credential.credentialId,
        credential.workloadId,
        credential.audience,
        credential.capability.name,
        timestamp,
    ).joinToString(separator = "\n", postfix = "\n").toByteArray(StandardCharsets.UTF_8) +
        body.toByteArray(StandardCharsets.UTF_8)
    val signature = sign(credential.keyPair.private, authenticated).let {
        if (corruptSignature) it.copyOf().also { bytes ->
            bytes[bytes.lastIndex] = (bytes.last().toInt() xor 1).toByte()
        } else it
    }
    return HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build().send(
        HttpRequest.newBuilder(baseUri.resolve(path))
            .header("Content-Type", "application/json")
            .header("X-BGOW-Workload-Credential", credential.credentialId)
            .header("X-BGOW-Workload-Id", credential.workloadId)
            .header("X-BGOW-Lifecycle-Audience", credential.audience)
            .header("X-BGOW-Lifecycle-Timestamp", timestamp)
            .header("X-BGOW-Lifecycle-Signature", Encoding.base64Url(signature))
            .POST(HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8))
            .build(),
        HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8),
    )
}

private fun capabilityForPath(path: String): LifecycleWorkloadCapability = when (path) {
    "/internal/v1/lifecycle-poa-associations" -> LifecycleWorkloadCapability.REGISTER_POA_ASSOCIATION
    "/internal/v1/lifecycle-certificate-handles" -> LifecycleWorkloadCapability.REGISTER_CERTIFICATE_HANDLE
    "/internal/v1/lifecycle-risk-holds" -> LifecycleWorkloadCapability.APPLY_RISK_HOLD
    "/internal/v1/lifecycle-notifications/status" -> LifecycleWorkloadCapability.READ_NOTIFICATION_STATUS
    else -> error("no lifecycle workload capability for $path")
}

private fun postPublic(baseUri: URI, path: String, body: String): HttpResponse<String> =
    HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build().send(
        HttpRequest.newBuilder(baseUri.resolve(path))
            .header("Content-Type", "application/json")
            .POST(HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8))
            .build(),
        HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8),
    )

private fun terminalRequest(commandId: String, binding: String, assertion: HolderAssertion): String = Json.objectOf(
    "account_handle" to Json.quote(assertion.accountHandle),
    "authenticator_data" to Json.quote(Encoding.base64Url(assertion.authenticatorData)),
    "binding" to Json.quote(binding),
    "challenge_id" to Json.quote(assertion.challengeId),
    "client_data_json" to Json.quote(Encoding.base64Url(assertion.clientDataJson)),
    "command_id" to Json.quote(commandId),
    "credential_id" to Json.quote(assertion.credentialId),
    "request_id" to Json.quote(assertion.requestId),
    "signature" to Json.quote(Encoding.base64Url(assertion.signature)),
    "unit_handle" to Json.quote(assertion.unitHandle),
)

private fun complete(fixture: LifecycleFixture, command: TerminalCommand): TerminalResult {
    var result = fixture.service.terminalize(command)
    fixture.sources.forEachIndexed { index, ref ->
        result = fixture.service.recordDownstreamReceipt(
            fixture.receipt(command.commandId, DownstreamReceiptKind.SOURCE_INVALIDATED, ref.identity(), "source-$index"),
        )
    }
    fixture.poa.forEachIndexed { index, ref ->
        result = fixture.service.recordDownstreamReceipt(
            fixture.receipt(command.commandId, DownstreamReceiptKind.POA_INVALIDATED, ref.identity(), "poa-$index"),
        )
    }
    fixture.certificates.forEachIndexed { index, handle ->
        result = fixture.service.recordDownstreamReceipt(
            fixture.receipt(command.commandId, DownstreamReceiptKind.CERTIFICATE_REVOKED, handle, "certificate-$index"),
        )
    }
    return result
}

private fun testCanonicalLifecycleAndTerminalTransitions() {
    val canon = LifecycleCanon.load()
    check(UnitState.entries.mapTo(linkedSetOf()) { it.name } == canon.states)
    check(StatusValue.entries.mapTo(linkedSetOf()) { it.name } == canon.statusValues)
    for (source in canon.terminalSources) {
        val fixture = lifecycleFixture(UnitState.valueOf(source))
        val result = fixture.service.terminalize(
            TerminalCommand("terminal-$source", fixture.assertion("request-$source"), "binding-$source"),
        )
        check(result.state.name == canon.terminalTarget)
        check(result.progress == TerminalProgress.TERMINAL_COMMITTED)
        check(result.sourceOutbox.map { it.reference }.toSet() == fixture.sources)
        check(result.associatedPoa.toSet() == fixture.poa)
        check(result.sourceOutbox.all {
            Duration.between(it.committedAt, it.signedPublicationDueAt).toMinutes() == canon.signedPublicationMinutes
        })
        check(lifecycleRefusedReason {
            fixture.service.terminalize(TerminalCommand("reverse-$source", fixture.assertion("reverse-$source"), "other"))
        } == LifecycleRejection.UNIT_TERMINAL)
        check(fixture.service.unit(fixture.unit)?.state?.name == canon.terminalTarget)
        println("PROOF terminal-transition source=$source target=${result.state} durable_rows=${result.sourceOutbox.size + result.associatedPoa.size + result.certificateOutbox.size + 1}")
    }
}

private fun testOmittedHistoricalRowRemainsPendingRetryable() {
    var omit = true
    val fixture = lifecycleFixture(stager = TerminalOutboxStager { if (omit) it.dropLast(1) else it.toList() })
    withRunningLifecycleApi(fixture) { baseUri ->
        val request = Json.objectOf(
            "assessing_authority" to Json.quote("risk-engine"),
            "evidence_reference" to Json.quote("evidence"),
            "hold_id" to Json.quote("risk-project-hold"),
            "unit_handle" to Json.quote(fixture.unit),
        )
        check(postLifecycleCommand(baseUri, "/internal/v1/lifecycle-risk-holds", request, fixture).statusCode() == 200)
    }
    val first = TerminalCommand("terminal-omit", fixture.assertion("request-omit"), "binding-omit")
    val pending = fixture.service.terminalize(first)
    check(pending.progress == TerminalProgress.PENDING_RETRYABLE)
    check(fixture.service.unit(fixture.unit)?.state == UnitState.OPERATIONAL)
    omit = false
    val committed = fixture.service.terminalize(
        TerminalCommand(first.commandId, fixture.assertion("request-omit"), first.binding),
    )
    check(committed.progress == TerminalProgress.TERMINAL_COMMITTED)
    check(committed.sourceOutbox.map { it.reference }.toSet() == fixture.sources)
    check(lifecycleRefusedReason { fixture.service.admitSuccessor(unapprovedReplacement(fixture)) } == LifecycleRejection.TERMINALIZATION_INCOMPLETE)
    println("PROOF omitted-row pending=${pending.pendingReasons.single()} retry=${committed.progress} successor=blocked")
}

private fun testEveryTerminalCrashCutIsAtomicAndRetryable() {
    TerminalCrashPoint.entries.forEach { cut ->
        var enabled = true
        val fixture = lifecycleFixture(crashInjector = TerminalCrashInjector { if (enabled && it == cut) error("crash@$it") })
        val assertion = fixture.assertion("request-$cut")
        val command = TerminalCommand("terminal-$cut", assertion, "binding-$cut")
        check(runCatching { fixture.service.terminalize(command) }.exceptionOrNull()?.message == "crash@$cut")
        check(fixture.service.unit(fixture.unit)?.state == UnitState.OPERATIONAL)
        enabled = false
        check(fixture.service.terminalize(command).progress == TerminalProgress.TERMINAL_COMMITTED)
        println("PROOF crash-cut point=$cut partial_visible=false retry=TERMINAL_COMMITTED")
    }
}

private fun testCertificateRevocationRemainsPendingAndRetryable() {
    val fixture = lifecycleFixture()
    val command = TerminalCommand("terminal-certificate", fixture.assertion("terminal-certificate"), "binding")
    var result = fixture.service.terminalize(command)
    fixture.sources.forEachIndexed { i, ref -> result = fixture.service.recordDownstreamReceipt(fixture.receipt(command.commandId, DownstreamReceiptKind.SOURCE_INVALIDATED, ref.identity(), "s-$i")) }
    fixture.poa.forEachIndexed { i, ref -> result = fixture.service.recordDownstreamReceipt(fixture.receipt(command.commandId, DownstreamReceiptKind.POA_INVALIDATED, ref.identity(), "p-$i")) }
    check(result.progress == TerminalProgress.TERMINAL_COMMITTED)
    check(result.pendingReasons == setOf("CERTIFICATE_REVOCATION_PENDING:${fixture.certificates.single()}"))
    check(fixture.service.unit(fixture.unit)?.state == UnitState.REVOKED)
    val complete = fixture.service.recordDownstreamReceipt(
        fixture.receipt(command.commandId, DownstreamReceiptKind.CERTIFICATE_REVOKED, fixture.certificates.single(), "cert"),
    )
    check(complete.progress == TerminalProgress.COMPLETE)
    println("PROOF certificate-timeout state=REVOKED pending=true authenticated_retry=${complete.progress}")
}

private fun testCtr024TypedRejectionsComeFromBehavior() {
    val canon = LifecycleCanon.load().rejections
    val observed = linkedMapOf<String, LifecycleRejection>()
    lifecycleFixture().let { fixture ->
        observed["unauthenticated"] = lifecycleRefusedReason {
            fixture.service.applyUserRequestedHold(UserHoldCommand("bad", fixture.assertion("bad", corruptSignature = true)))
        }
        val accepted = fixture.service.applyUserRequestedHold(UserHoldCommand("retry", fixture.assertion("retry")))
        check(accepted.authenticatedRequestId == "retry")
    }
    lifecycleFixture().let { fixture ->
        val assertion = fixture.assertion("replay")
        fixture.service.applyUserRequestedHold(UserHoldCommand("first", assertion))
        observed["replayed"] = lifecycleRefusedReason { fixture.service.applyUserRequestedHold(UserHoldCommand("second", assertion)) }
    }
    lifecycleFixture().let { fixture ->
        observed["wrong-account"] = lifecycleRefusedReason {
            fixture.service.applyUserRequestedHold(UserHoldCommand("wrong", fixture.assertion("wrong", accountHandle = "wrong-account")))
        }
    }
    lifecycleFixture(includeFactor = false).let { fixture ->
        observed["factor-unavailable"] = lifecycleRefusedReason {
            fixture.service.applyUserRequestedHold(UserHoldCommand("factor", fixture.assertion("factor")))
        }
    }
    lifecycleFixture(rateLimitedSources = setOf("limited")).let { fixture ->
        observed["rate-limited"] = lifecycleRefusedReason {
            fixture.service.issueChallenge(fixture.account, fixture.unit, "limited")
        }
    }
    check(observed.keys == canon)
    observed.forEach { (name, reason) -> check(reason.name == name.replace('-', '_').uppercase()) }
    check(observed.values.toSet().size == observed.size)
    println("PROOF ctr024 ${observed.entries.joinToString { "${it.key}=${it.value}" }}")
}

private fun testAuthenticationPrecedesIdempotencyAndFabricationFails() {
    val canon = LifecycleCanon.load()
    val fixture = lifecycleFixture()
    val accepted = TerminalCommand("terminal-auth", fixture.assertion("same-request"), "same-binding")
    fixture.service.terminalize(accepted)
    check(lifecycleRefusedReason {
        fixture.service.terminalize(TerminalCommand(accepted.commandId, fixture.assertion("same-request", corruptSignature = true), accepted.binding))
    } == LifecycleRejection.UNAUTHENTICATED)
    check(lifecycleRefusedReason {
        fixture.service.terminalize(TerminalCommand(accepted.commandId, fixture.assertion("same-request", accountHandle = "wrong"), accepted.binding))
    } == LifecycleRejection.WRONG_ACCOUNT)
    val unknown = fixture.assertion("same-request", accountHandle = "unknown-account", unitHandle = "unknown-unit")
    check(lifecycleRefusedReason {
        fixture.service.terminalize(TerminalCommand(accepted.commandId, unknown, accepted.binding))
    } == LifecycleRejection.WRONG_ACCOUNT)
    val replay = fixture.service.terminalize(
        TerminalCommand(accepted.commandId, fixture.assertion("same-request"), accepted.binding),
    )
    check(replay.commandId == accepted.commandId)
    lifecycleFixture().let { locked ->
        repeat(canon.accountFailureLimit) { index ->
            check(lifecycleRefusedReason {
                locked.service.applyUserRequestedHold(UserHoldCommand("bad-$index", locked.assertion("bad-$index", corruptSignature = true)))
            } == LifecycleRejection.UNAUTHENTICATED)
        }
        check(lifecycleRefusedReason {
            locked.service.applyUserRequestedHold(UserHoldCommand("locked", locked.assertion("locked")))
        } == LifecycleRejection.RATE_LIMITED)
    }
    // Malformed non-DER signature bytes must NOT escape as checked SignatureException and MUST count toward account lockout.
    lifecycleFixture().let { malformedLocked ->
        repeat(canon.accountFailureLimit) { index ->
            val valid = malformedLocked.assertion("bad-der-$index")
            val badDer = HolderAssertion(
                valid.requestId, valid.unitHandle, valid.accountHandle, valid.credentialId,
                valid.challengeId, valid.sourceHandle, valid.clientDataJson, valid.authenticatorData,
                byteArrayOf(0x00),
            )
            check(lifecycleRefusedReason {
                malformedLocked.service.applyUserRequestedHold(UserHoldCommand("bad-der-$index", badDer))
            } == LifecycleRejection.UNAUTHENTICATED)
        }
        check(lifecycleRefusedReason {
            malformedLocked.service.applyUserRequestedHold(UserHoldCommand("bad-der-locked", malformedLocked.assertion("bad-der-locked")))
        } == LifecycleRejection.RATE_LIMITED)
    }
    lifecycleFixture().let { limited ->
        repeat(canon.sourceAttemptLimit) { limited.service.issueChallenge(limited.account, limited.unit, "one-source") }
        check(lifecycleRefusedReason {
            limited.service.issueChallenge(limited.account, limited.unit, "one-source")
        } == LifecycleRejection.RATE_LIMITED)
    }
    println(
        "PROOF authentication fabricated=refused wrong-account=refused unknown-unit=refused " +
            "valid-fresh-idempotency=accepted account-lockout=${canon.accountFailureLimit} source-limit=${canon.sourceAttemptLimit}",
    )
}

private fun testCompletionRequiresAuthenticatedObservedReceipts() {
    val fixture = lifecycleFixture()
    val command = TerminalCommand("terminal-observed", fixture.assertion("observed"), "binding")
    val committed = fixture.service.terminalize(command)
    (committed.sourceOutbox.map { it.reference.identity() } + committed.associatedPoa.map { it.identity() }).forEachIndexed { i, subject ->
        val kind = if (i < committed.sourceOutbox.size) DownstreamReceiptKind.SOURCE_INVALIDATED else DownstreamReceiptKind.POA_INVALIDATED
        check(lifecycleRefusedReason {
            fixture.service.recordDownstreamReceipt(
                AuthenticatedDownstreamReceipt("fabricated-$i", command.commandId, kind, subject, fixture.clock.instant(), ByteArray(32)),
            )
        } == LifecycleRejection.DOWNSTREAM_RECEIPT_INVALID)
    }
    check(fixture.service.terminalStatus(command.commandId).progress == TerminalProgress.TERMINAL_COMMITTED)
    val complete = completeReceiptsOnly(fixture, command.commandId)
    check(complete.progress == TerminalProgress.COMPLETE)
    println("PROOF completion caller-expected-sets=refused durable-authenticated-receipts=${fixture.sources.size + fixture.poa.size + fixture.certificates.size} result=COMPLETE")
}

private fun completeReceiptsOnly(fixture: LifecycleFixture, commandId: String): TerminalResult {
    var result = fixture.service.terminalStatus(commandId)
    fixture.sources.forEachIndexed { i, ref -> result = fixture.service.recordDownstreamReceipt(fixture.receipt(commandId, DownstreamReceiptKind.SOURCE_INVALIDATED, ref.identity(), "source-valid-$i")) }
    fixture.poa.forEachIndexed { i, ref -> result = fixture.service.recordDownstreamReceipt(fixture.receipt(commandId, DownstreamReceiptKind.POA_INVALIDATED, ref.identity(), "poa-valid-$i")) }
    fixture.certificates.forEachIndexed { i, ref -> result = fixture.service.recordDownstreamReceipt(fixture.receipt(commandId, DownstreamReceiptKind.CERTIFICATE_REVOKED, ref, "cert-valid-$i")) }
    return result
}

private fun testCanonicalAssociationAndDuplicateRefusal() {
    val canon = LifecycleCanon.load()
    check(canon.poaCardinality == PoaStatusAssociation.CANONICAL_POA_CARDINALITY)
    val fixture = lifecycleFixture()
    val refs = fixture.poa.sortedWith(statusComparator)
    check(runCatching { PoaStatusAssociation("short", fixture.sources.first { it.kind == StatusIndexKind.WIA_CLIENT_STATUS }, fixture.sources.first { it.kind == StatusIndexKind.KA_KEY_STORAGE_STATUS }, refs.dropLast(1)) }.isFailure)
    val duplicate = PoaStatusAssociation(
        "different-id", fixture.sources.first { it.kind == StatusIndexKind.WIA_CLIENT_STATUS },
        fixture.sources.first { it.kind == StatusIndexKind.KA_KEY_STORAGE_STATUS }, refs,
    )
    check(lifecycleRefusedReason { fixture.service.registerPoaAssociation(fixture.unit, duplicate) } == LifecycleRejection.ASSOCIATION_INVALID)
    println("PROOF poa-association canonical_count=${canon.poaCardinality} partial=refused duplicate-different-id=refused")
}

private fun testLifecycleProvenanceSeparation() {
    val fixture = lifecycleFixture()
    val riskResponse = withRunningLifecycleApi(fixture) { baseUri ->
        val request = Json.objectOf(
            "assessing_authority" to Json.quote("security-review"),
            "evidence_reference" to Json.quote("evidence-123"),
            "hold_id" to Json.quote("risk"),
            "unit_handle" to Json.quote(fixture.unit),
        )
        postLifecycleCommand(baseUri, "/internal/v1/lifecycle-risk-holds", request, fixture)
    }
    check(riskResponse.statusCode() == 200)
    val riskJson = Json.parse(riskResponse.body()) as JsonValue.Object
    check((riskJson.fields["user_request_accepted"] as JsonValue.BooleanValue).value == false)
    val risk = fixture.service.riskHold("risk") ?: error("risk hold missing")
    val user = fixture.service.applyUserRequestedHold(UserHoldCommand("user", fixture.assertion("user-request")))
    val riskFields = EvidenceBasedRiskHold::class.java.declaredFields.mapTo(linkedSetOf()) { it.name }
    val userFields = UserRequestedHold::class.java.declaredFields.mapTo(linkedSetOf()) { it.name }
    check("authenticatedRequestId" !in riskFields && "authenticationChallengeId" !in riskFields)
    check("evidenceReference" !in userFields && "assessingAuthority" !in userFields)
    check(risk.evidenceReference == "evidence-123" && user.authenticatedRequestId == "user-request")
    check(fixture.service.unit(fixture.unit)?.state == UnitState.OPERATIONAL)
    println("PROOF provenance user=${user.authenticatedRequestId} risk=${risk.evidenceReference} merged=false state=OPERATIONAL")
}

private fun testReplacementGateAndNoRestorationSurface() {
    lifecycleFixture().let { withoutHold ->
        check(lifecycleRefusedReason { withoutHold.service.admitSuccessor(unapprovedReplacement(withoutHold)) } == LifecycleRejection.PROJECT_HOLD_REQUIRED)
    }
    val fixture = lifecycleFixture()
    fixture.service.applyUserRequestedHold(UserHoldCommand("project-hold", fixture.assertion("hold")))
    val terminal = TerminalCommand("terminal-replacement", fixture.assertion("terminal"), "binding")
    check(complete(fixture, terminal).progress == TerminalProgress.COMPLETE)
    val replacement = unapprovedReplacement(fixture)
    check(lifecycleRefusedReason { fixture.service.admitSuccessor(unapprovedReplacement(fixture)) } == LifecycleRejection.REPLACEMENT_NOT_ACCOUNT_APPROVED)

    val evidence = replacementReceipt(fixture, replacement)
    fixture.service.recordReplacementReceipt(evidence)
    val substitutedKeys = replacement.keys.mapTo(linkedSetOf()) { key ->
        if (key.handle == "new-key-a") AccountApprovedPublicKey(key.handle, ecKeyPair().public.toJwk().canonicalJson()) else key
    }
    val substituted = ReplacementBootstrap(
        replacement.replacementId, replacement.bootstrapReceiptId, replacement.predecessorUnitHandle,
        replacement.successorUnitHandle, replacement.successorDeviceHandle, replacement.accountHandle,
        replacement.recoveryCredential, substitutedKeys, replacement.attestations, fixture.assertion("replace-substituted-key"),
    )
    check(lifecycleRefusedReason { fixture.service.admitSuccessor(substituted) } == LifecycleRejection.REPLACEMENT_NOT_ACCOUNT_APPROVED)
    val remapped = ReplacementBootstrap(
        replacement.replacementId, replacement.bootstrapReceiptId, replacement.predecessorUnitHandle,
        replacement.successorUnitHandle, replacement.successorDeviceHandle, replacement.accountHandle,
        replacement.recoveryCredential, replacement.keys,
        setOf(AccountApprovedAttestation("new-attestation", "new-key-b")), fixture.assertion("replace-remapped-attestation"),
    )
    check(lifecycleRefusedReason { fixture.service.admitSuccessor(remapped) } == LifecycleRejection.REPLACEMENT_NOT_ACCOUNT_APPROVED)
    val admitted = fixture.service.admitSuccessor(replacementWithAssertion(fixture, replacement))
    check(admitted.successorState == UnitState.INSTALLED)
    val successor = fixture.service.unit(replacement.successorUnitHandle) ?: error("successor missing")
    check(successor.keys == replacement.keys && successor.attestations == replacement.attestations)
    check(successor.recoveryCredential != fixture.service.unit(fixture.unit)?.recoveryCredential)
    check(fixture.service.admitSuccessor(replacementWithAssertion(fixture, replacement)) == admitted)
    fixture.service.recordReplacementReceipt(evidence)
    val substitutedRecovery = WebAuthnCredential("unapproved-recovery", ecKeyPair().public.toJwk(), 0)
    for (id in listOf(replacement.replacementId, "replacement-2")) {
        val replay = ReplacementBootstrap(
            id, replacement.bootstrapReceiptId, replacement.predecessorUnitHandle, replacement.successorUnitHandle,
            replacement.successorDeviceHandle, replacement.accountHandle, substitutedRecovery,
            replacement.keys, replacement.attestations, fixture.assertion("replay-$id"),
        )
        check(lifecycleRefusedReason { fixture.service.admitSuccessor(replay) } == LifecycleRejection.REPLACEMENT_NOT_ACCOUNT_APPROVED)
        check(fixture.service.unit(successor.unitHandle)?.recoveryCredential == successor.recoveryCredential)
    }
    val sameSuccessor = ReplacementBootstrap(
        "replacement-2", "bootstrap-receipt-2", replacement.predecessorUnitHandle, replacement.successorUnitHandle,
        replacement.successorDeviceHandle, replacement.accountHandle, substitutedRecovery,
        replacement.keys, replacement.attestations, fixture.assertion("successor-exists"),
    )
    fixture.service.recordReplacementReceipt(replacementReceipt(fixture, sameSuccessor))
    check(lifecycleRefusedReason { fixture.service.admitSuccessor(sameSuccessor) } == LifecycleRejection.REPLACEMENT_NOT_FRESH)
    check(fixture.service.unit(successor.unitHandle)?.recoveryCredential == successor.recoveryCredential)
    val fields = ReplacementBootstrap::class.java.declaredFields.map { it.name.lowercase() }
    check(fields.none { it.contains("private") || it.contains("history") || it.contains("subject") || it.contains("backup") })
    val staleFixture = lifecycleFixture()
    val staleReplacement = unapprovedReplacement(staleFixture)
    val staleReceipt = replacementReceipt(
        staleFixture, staleReplacement, staleFixture.clock.instant().minus(Duration.ofMinutes(6)),
    )
    check(lifecycleRefusedReason { staleFixture.service.recordReplacementReceipt(staleReceipt) } == LifecycleRejection.DOWNSTREAM_RECEIPT_INVALID)
    println("PROOF replacement key-bytes=bound attestation-mapping=bound stale-receipt=refused private-key-restore-surface=absent")
}

private fun unapprovedReplacement(fixture: LifecycleFixture): ReplacementBootstrap {
    val firstKey = AccountApprovedPublicKey("new-key-a", ecKeyPair().public.toJwk().canonicalJson())
    val secondKey = AccountApprovedPublicKey("new-key-b", ecKeyPair().public.toJwk().canonicalJson())
    val attestation = AccountApprovedAttestation("new-attestation", firstKey.handle)
    val recovery = ecKeyPair()
    return ReplacementBootstrap(
        "replacement-1", "bootstrap-receipt-1", fixture.unit, "successor-unit", "successor-device", fixture.account,
        WebAuthnCredential("fresh-recovery", recovery.public.toJwk(), 0), setOf(firstKey, secondKey), setOf(attestation), fixture.assertion("replace"),
    )
}

private fun replacementWithAssertion(fixture: LifecycleFixture, command: ReplacementBootstrap) = ReplacementBootstrap(
    command.replacementId, command.bootstrapReceiptId, command.predecessorUnitHandle, command.successorUnitHandle,
    command.successorDeviceHandle, command.accountHandle, command.recoveryCredential, command.keys, command.attestations,
    fixture.assertion("replace"),
)

private fun replacementReceipt(
    fixture: LifecycleFixture,
    command: ReplacementBootstrap,
    observedAt: Instant = fixture.clock.instant(),
): AuthenticatedReplacementReceipt {
    val expiry = fixture.clock.instant().plus(Duration.ofDays(31))
    val unsigned = AuthenticatedReplacementReceipt(
        command.bootstrapReceiptId, fixture.account, fixture.unit, command.successorUnitHandle,
        "https://pid.bg-open-wallet.test", "issuer-driven-pid-reissuance-1",
        StatusIndexRef(StatusIndexKind.WIA_CLIENT_STATUS, "https://status.bg-open-wallet.test/wia", 501, expiry),
        listOf(StatusIndexRef(StatusIndexKind.KA_KEY_STORAGE_STATUS, "https://status.bg-open-wallet.test/ka", 502, expiry)),
        command.keys, command.attestations,
        observedAt, ByteArray(0), command.recoveryBinding(),
    )
    return AuthenticatedReplacementReceipt(
        unsigned.receiptId, unsigned.accountHandle, unsigned.predecessorUnitHandle, unsigned.successorUnitHandle,
        unsigned.issuer, unsigned.pidReissuanceReference, unsigned.wia, unsigned.kas, unsigned.approvedKeys,
        unsigned.approvedAttestations, unsigned.observedAt, hmac(fixture.secret, unsigned.authenticatedBytes()),
        unsigned.replacementBinding,
    )
}

private fun testNotificationIsSyntheticAndIndependent() {
    val fixture = lifecycleFixture()
    val command = TerminalCommand("terminal-notification", fixture.assertion("notification"), "binding")
    complete(fixture, command)
    var attackerCalled = false
    val attacker = object : SyntheticNotificationSink {
        override val endpoint = URI("https://attacker-controlled.test")
        override val boundary = WalletLifecycleService.SYNTHETIC_NOTIFICATION_BOUNDARY
        override fun deliver(destination: String, template: String, oneTimeReference: String): Boolean {
            attackerCalled = true
            return true
        }
    }
    check(lifecycleRefusedReason { fixture.service.deliverNotification(command.commandId, attacker) } == LifecycleRejection.NOTIFICATION_DESTINATION_INVALID)
    check(!attackerCalled)
    var calls = 0
    var succeeds = false
    val mailbox = object : SyntheticNotificationSink {
        override val endpoint = URI("https://mailbox.bg-open-wallet.test")
        override val boundary = WalletLifecycleService.SYNTHETIC_NOTIFICATION_BOUNDARY
        override fun deliver(destination: String, template: String, oneTimeReference: String): Boolean {
            calls++
            check(destination.length == 32 && oneTimeReference.length == 32)
            check(template == LifecycleCanon.load().notificationTemplate)
            return succeeds
        }
    }
    check(fixture.service.deliverNotification(command.commandId, mailbox).delivery == NotificationDelivery.FAILED_RETRYABLE)
    check(fixture.service.deliverNotification(command.commandId, mailbox).delivery == NotificationDelivery.FAILED_RETRYABLE)
    check(calls == 1)
    fixture.clock.advance(Duration.ofSeconds(60))
    succeeds = true
    check(fixture.service.deliverNotification(command.commandId, mailbox).delivery == NotificationDelivery.DELIVERED)
    check(calls == 2)
    println("PROOF notification exact_endpoint=${mailbox.endpoint} arbitrary_test_host=refused retry_schedule=durable payload_deleted=true")
}

private fun testWorkloadAuthorizationIsAccountAndUnitBound() {
    val fixture = lifecycleFixture()
    val accountB = "opaque-account-b"
    val unitB = "opaque-unit-b"
    val factorB = ecKeyPair()
    fixture.service.registerUnit(
        LifecycleUnit(
            accountB, unitB, "device-b", UnitState.OPERATIONAL,
            setOf(AccountApprovedPublicKey("key-b", ecKeyPair().public.toJwk().canonicalJson())),
            setOf(AccountApprovedAttestation("attestation-b", "key-b")),
            WebAuthnCredential("independent-factor-b", factorB.public.toJwk(), 0),
        ),
    )
    val expiry = fixture.clock.instant().plus(Duration.ofDays(31))
    val sourcesB = setOf(
        StatusIndexRef(StatusIndexKind.WIA_CLIENT_STATUS, "https://status.bg-open-wallet.test/wia-b", 701, expiry),
        StatusIndexRef(StatusIndexKind.KA_KEY_STORAGE_STATUS, "https://status.bg-open-wallet.test/ka-b", 702, expiry),
    )
    sourcesB.forEach { fixture.service.registerStatusSource(unitB, it) }
    val poaB = (0 until PoaStatusAssociation.CANONICAL_POA_CARDINALITY).mapTo(linkedSetOf()) {
        StatusIndexRef(StatusIndexKind.PROOF_OF_AGE_STATUS, "https://status.bg-open-wallet.test/poa-b", 800 + it, expiry)
    }
    fixture.service.terminalize(
        TerminalCommand(
            "terminal-b",
            fixture.assertion(
                "terminal-b-request", accountHandle = accountB, unitHandle = unitB,
                credential = "independent-factor-b", key = factorB,
            ),
            "binding-b",
        ),
    )

    withRunningLifecycleApi(fixture) { baseUri ->
        val positivePoaBody = poaAssociationRequest(fixture, "association-1")
        val positiveCertificateBody = Json.objectOf(
            "opaque_certificate_handle" to Json.quote(fixture.certificates.single()),
            "unit_handle" to Json.quote(fixture.unit),
        )
        val positiveRiskBody = Json.objectOf(
            "assessing_authority" to Json.quote("risk-engine-a"),
            "evidence_reference" to Json.quote("risk-evidence-a"),
            "hold_id" to Json.quote("risk-hold-a"),
            "unit_handle" to Json.quote(fixture.unit),
        )
        val positive = linkedMapOf(
            "/internal/v1/lifecycle-poa-associations" to positivePoaBody,
            "/internal/v1/lifecycle-certificate-handles" to positiveCertificateBody,
            "/internal/v1/lifecycle-risk-holds" to positiveRiskBody,
        ).mapValues { (path, body) -> postLifecycleCommand(baseUri, path, body, fixture) }
        val riskCredential = fixture.workloadCredentials.getValue(LifecycleWorkloadCapability.APPLY_RISK_HOLD)
        val forgedWorkloadBody = Json.objectOf(
            "assessing_authority" to Json.quote("forged-workload"),
            "evidence_reference" to Json.quote("forged-workload-evidence"),
            "hold_id" to Json.quote("forged-workload-hold"),
            "unit_handle" to Json.quote(fixture.unit),
        )
        val forgedWorkloadResponse = postLifecycleCommand(
            baseUri,
            "/internal/v1/lifecycle-risk-holds",
            forgedWorkloadBody,
            fixture,
            riskCredential.copy(workloadId = "spiffe://bg-open-wallet.test/workload/forged"),
        )
        check(forgedWorkloadResponse.statusCode() == 401)
        check(fixture.service.riskHold("forged-workload-hold") == null)
        fixture.service.terminalize(
            TerminalCommand("terminal-a", fixture.assertion("terminal-a-request"), "binding-a"),
        )
        val positiveNotificationBody = Json.objectOf("command_id" to Json.quote("terminal-a"))
        val positiveNotification = postLifecycleCommand(
            baseUri, "/internal/v1/lifecycle-notifications/status", positiveNotificationBody, fixture,
        )
        positive.forEach { (path, response) ->
            check(response.statusCode() == 200)
            println("AUTH_POSITIVE request=POST $path response=${response.statusCode()} ${response.body()}")
        }
        check(positiveNotification.statusCode() == 200)
        println(
            "AUTH_POSITIVE request=POST /internal/v1/lifecycle-notifications/status " +
                "response=${positiveNotification.statusCode()} ${positiveNotification.body()}",
        )
        println(
            "AUTH_FORGED_WORKLOAD request=POST /internal/v1/lifecycle-risk-holds " +
                "workload=spiffe://bg-open-wallet.test/workload/forged response=${forgedWorkloadResponse.statusCode()} " +
                forgedWorkloadResponse.body(),
        )

        val crossAccountRequests = linkedMapOf(
            "/internal/v1/lifecycle-poa-associations" to poaAssociationRequest(
                fixture, "association-b", unitB, sourcesB, poaB,
            ),
            "/internal/v1/lifecycle-certificate-handles" to Json.objectOf(
                "opaque_certificate_handle" to Json.quote("opaque-certificate-b"),
                "unit_handle" to Json.quote(unitB),
            ),
            "/internal/v1/lifecycle-risk-holds" to Json.objectOf(
                "assessing_authority" to Json.quote("risk-engine-b"),
                "evidence_reference" to Json.quote("risk-evidence-b"),
                "hold_id" to Json.quote("risk-hold-b"),
                "unit_handle" to Json.quote(unitB),
            ),
            "/internal/v1/lifecycle-notifications/status" to Json.objectOf("command_id" to Json.quote("terminal-b")),
        )
        val expectedCodes = mapOf(
            "/internal/v1/lifecycle-poa-associations" to "WUA_LIFECYCLE_POA_ASSOCIATION_NOT_AUTHORIZED",
            "/internal/v1/lifecycle-certificate-handles" to "WUA_LIFECYCLE_CERTIFICATE_HANDLE_NOT_AUTHORIZED",
            "/internal/v1/lifecycle-risk-holds" to "WUA_LIFECYCLE_RISK_HOLD_NOT_AUTHORIZED",
            "/internal/v1/lifecycle-notifications/status" to "WUA_LIFECYCLE_NOTIFICATION_STATUS_NOT_AUTHORIZED",
        )
        crossAccountRequests.forEach { (path, body) ->
            val credential = fixture.workloadCredentials.getValue(capabilityForPath(path))
            val response = postLifecycleCommand(baseUri, path, body, fixture, credential)
            check(response.statusCode() == 403)
            check((Json.parse(response.body()) as JsonValue.Object).string("code") == expectedCodes.getValue(path))
            println(
                "AUTH_CROSS_ACCOUNT request=POST $path credential=${credential.credentialId} " +
                    "workload=${credential.workloadId} target_account=$accountB target_unit=$unitB body=$body " +
                    "response=${response.statusCode()} ${response.body()}",
            )
        }
        check(fixture.service.riskHold("risk-hold-b") == null)
        println("PROOF workload-authorization positive=200-all account-a-credential-to-account-b=403-all typed=distinct")
    }
}

private fun testLateObligationsAreRefusedAfterTerminalCommit() {
    val fixture = lifecycleFixture(registerInitialObligations = false)
    withRunningLifecycleApi(fixture) { baseUri ->
        val challengeBody = Json.objectOf(
            "account_handle" to Json.quote(fixture.account),
            "unit_handle" to Json.quote(fixture.unit),
        )
        val challengeResponse = postPublic(baseUri, "/v1/lifecycle/challenges", challengeBody)
        check(challengeResponse.statusCode() == 200)
        val challenge = Json.parse(challengeResponse.body()) as JsonValue.Object
        val assertion = fixture.assertionForChallenge(
            "late-terminal-request",
            LifecycleChallengeResult(
                challenge.string("challenge_id"), challenge.string("challenge"), Instant.parse(challenge.string("expires_at")),
            ),
        )
        val terminalBody = terminalRequest("late-terminal", "late-binding", assertion)
        val terminalResponse = postPublic(baseUri, "/v1/lifecycle/terminal-revocations", terminalBody)
        check(terminalResponse.statusCode() == 200)

        val lateSource = StatusIndexRef(
            StatusIndexKind.KA_KEY_STORAGE_STATUS,
            "https://status.bg-open-wallet.test/late-ka",
            1999,
            fixture.clock.instant().plus(Duration.ofDays(31)),
        )
        check(lifecycleRefusedReason {
            fixture.service.registerStatusSource(fixture.unit, lateSource)
        } == LifecycleRejection.UNIT_TERMINAL)
        val lateWia = IssuedWia(
            "late-wia", "late-wia-digest", fixture.clock.instant(), fixture.clock.instant().plusSeconds(60),
            StatusReference(
                "https://status.bg-open-wallet.test/late-issued-wia",
                1997,
                fixture.clock.instant().plus(Duration.ofDays(31)),
            ),
        )
        val lateKa = IssuedKa(
            "late-ka", "late-ka-digest", fixture.clock.instant(), fixture.clock.instant().plusSeconds(60),
            StatusReference(
                "https://status.bg-open-wallet.test/late-issued-ka",
                1998,
                fixture.clock.instant().plus(Duration.ofDays(31)),
            ),
            listOf(DeviceKey("late-issued-key", ecKeyPair().public.toJwk())),
        )
        check(lifecycleRefusedReason {
            fixture.service.registerIssuedStatus(fixture.unit, lateWia, lateKa)
        } == LifecycleRejection.UNIT_TERMINAL)

        val latePoa = (0 until PoaStatusAssociation.CANONICAL_POA_CARDINALITY).mapTo(linkedSetOf()) {
            StatusIndexRef(
                StatusIndexKind.PROOF_OF_AGE_STATUS,
                "https://status.bg-open-wallet.test/late-poa",
                2000 + it,
                fixture.clock.instant().plus(Duration.ofDays(31)),
            )
        }
        val poaBody = poaAssociationRequest(fixture, "late-association", poaReferences = latePoa)
        val certificateBody = Json.objectOf(
            "opaque_certificate_handle" to Json.quote("late-opaque-certificate"),
            "unit_handle" to Json.quote(fixture.unit),
        )
        val poaResponse = postLifecycleCommand(
            baseUri, "/internal/v1/lifecycle-poa-associations", poaBody, fixture,
        )
        val certificateResponse = postLifecycleCommand(
            baseUri, "/internal/v1/lifecycle-certificate-handles", certificateBody, fixture,
        )
        listOf(poaResponse, certificateResponse).forEach {
            check(it.statusCode() == 409)
            check((Json.parse(it.body()) as JsonValue.Object).string("code") == "WUA_LIFECYCLE_UNIT_TERMINAL")
        }
        println(
            "LATE_OBLIGATION request=POST /internal/v1/lifecycle-poa-associations body=$poaBody " +
                "response=${poaResponse.statusCode()} ${poaResponse.body()}",
        )
        println(
            "LATE_OBLIGATION request=POST /internal/v1/lifecycle-certificate-handles body=$certificateBody " +
                "response=${certificateResponse.statusCode()} ${certificateResponse.body()}",
        )
    }
    var result = fixture.service.terminalStatus("late-terminal")
    fixture.sources.forEachIndexed { index, source ->
        result = fixture.service.recordDownstreamReceipt(
            fixture.receipt(
                "late-terminal", DownstreamReceiptKind.SOURCE_INVALIDATED, source.identity(), "late-source-$index",
            ),
        )
    }
    check(result.progress == TerminalProgress.COMPLETE)
    check(result.associatedPoa.isEmpty() && result.certificateOutbox.isEmpty())
    println("PROOF late-obligation paths=status-source,issued-wia-ka,poa-association,certificate-handle policy=refuse-after-terminal reason=UNIT_TERMINAL completion=${result.progress} tracked-poa=0 tracked-certificate=0")
}

private fun testLifecycleAudienceIsAnchoredToWalletProviderRecipient() {
    val canon = LifecycleCanon.load()
    val foreignAudience = "https://wrong-audience.invalid"
    val foreign = lifecycleFixture(registerInitialObligations = false, configuredAudience = foreignAudience)
    withRunningLifecycleApi(foreign) { baseUri ->
        val body = Json.objectOf(
            "assessing_authority" to Json.quote("risk-engine-foreign"),
            "evidence_reference" to Json.quote("risk-evidence-foreign"),
            "hold_id" to Json.quote("wrong-audience-hold"),
            "unit_handle" to Json.quote(foreign.unit),
        )
        val response = postLifecycleCommand(baseUri, "/internal/v1/lifecycle-risk-holds", body, foreign)
        check(response.statusCode() == 401)
        check((Json.parse(response.body()) as JsonValue.Object).string("code") == "WUA_LIFECYCLE_UNAUTHENTICATED")
        check(foreign.service.riskHold("wrong-audience-hold") == null)
        println("AUDIENCE_FOREIGN configured=$foreignAudience proof=$foreignAudience response=${response.statusCode()} ${response.body()}")
    }

    val legitimate = lifecycleFixture(registerInitialObligations = false, configuredAudience = canon.walletProviderAudience)
    withRunningLifecycleApi(legitimate) { baseUri ->
        val body = Json.objectOf(
            "assessing_authority" to Json.quote("risk-engine-legitimate"),
            "evidence_reference" to Json.quote("risk-evidence-legitimate"),
            "hold_id" to Json.quote("legitimate-audience-hold"),
            "unit_handle" to Json.quote(legitimate.unit),
        )
        val response = postLifecycleCommand(baseUri, "/internal/v1/lifecycle-risk-holds", body, legitimate)
        check(response.statusCode() == 200)
        check(legitimate.service.riskHold("legitimate-audience-hold") != null)
        println("AUDIENCE_LEGITIMATE configured=${canon.walletProviderAudience} response=${response.statusCode()} ${response.body()}")
    }
}

/**
 * Exercises the shared `walletProviderMainApplication` module that `main()` installs, over a
 * running Ktor server. It does not start `main()` itself; that is proven separately by
 * [productionEntrypointStartability].
 */
private fun testApiReachabilityAndMainApplicationModule() {
    val fixture = lifecycleFixture()
    val canon = LifecycleCanon.load()
    val beforeRiskState = fixture.service.unit(fixture.unit)?.state?.name ?: error("unit missing")
    val delivered = CountDownLatch(1)
    val deliveredDestination = AtomicReference("")
    val mailbox = object : SyntheticNotificationSink {
        override val endpoint = WalletLifecycleService.SYNTHETIC_MAILBOX_ENDPOINT
        override val boundary = WalletLifecycleService.SYNTHETIC_NOTIFICATION_BOUNDARY
        override fun deliver(destination: String, template: String, oneTimeReference: String): Boolean {
            deliveredDestination.set(destination)
            check(template == LifecycleCanon.load().notificationTemplate)
            check(oneTimeReference.length == 32)
            delivered.countDown()
            return true
        }
    }
    withRunningLifecycleApi(fixture, mailbox) { baseUri ->
        val poaRequest = poaAssociationRequest(fixture, "association-1")
        val poaResponse = postLifecycleCommand(baseUri, "/internal/v1/lifecycle-poa-associations", poaRequest, fixture)
        val poaJson = Json.parse(poaResponse.body()) as JsonValue.Object
        check(poaResponse.statusCode() == 200)
        check((poaJson.fields["poa_count"] as JsonValue.NumberValue).value.toInt() == canon.poaCardinality)
        println("RUNTIME request=POST /internal/v1/lifecycle-poa-associations body=$poaRequest response=${poaResponse.statusCode()} ${poaResponse.body()}")

        val certificateRequest = Json.objectOf(
            "opaque_certificate_handle" to Json.quote(fixture.certificates.single()),
            "unit_handle" to Json.quote(fixture.unit),
        )
        val certificateResponse = postLifecycleCommand(
            baseUri, "/internal/v1/lifecycle-certificate-handles", certificateRequest, fixture,
        )
        check(certificateResponse.statusCode() == 200)
        println("RUNTIME request=POST /internal/v1/lifecycle-certificate-handles body=$certificateRequest response=${certificateResponse.statusCode()} ${certificateResponse.body()}")

        val riskRequest = Json.objectOf(
            "assessing_authority" to Json.quote("runtime-risk-engine"),
            "evidence_reference" to Json.quote("runtime-evidence-1"),
            "hold_id" to Json.quote("runtime-risk-hold"),
            "unit_handle" to Json.quote(fixture.unit),
        )
        val riskResponse = postLifecycleCommand(baseUri, "/internal/v1/lifecycle-risk-holds", riskRequest, fixture)
        check(riskResponse.statusCode() == 200)
        val riskJson = Json.parse(riskResponse.body()) as JsonValue.Object
        check(riskJson.string("unit_state") == beforeRiskState)
        check((riskJson.fields["user_request_accepted"] as JsonValue.BooleanValue).value == false)
        println("RUNTIME request=POST /internal/v1/lifecycle-risk-holds body=$riskRequest response=${riskResponse.statusCode()} ${riskResponse.body()}")

        val unauthenticatedRiskRequest = Json.objectOf(
            "assessing_authority" to Json.quote("untrusted-caller"),
            "evidence_reference" to Json.quote("caller-asserted-evidence"),
            "hold_id" to Json.quote("unauthenticated-risk-hold"),
            "unit_handle" to Json.quote(fixture.unit),
        )
        val unauthenticatedRiskResponse = postLifecycleCommand(
            baseUri, "/internal/v1/lifecycle-risk-holds", unauthenticatedRiskRequest, fixture,
            corruptSignature = true,
        )
        check(unauthenticatedRiskResponse.statusCode() == 401)
        check(fixture.service.riskHold("unauthenticated-risk-hold") == null)

        val challengeRequest = Json.objectOf(
            "account_handle" to Json.quote(fixture.account), "unit_handle" to Json.quote(fixture.unit),
        )
        val challengeResponse = postPublic(baseUri, "/v1/lifecycle/challenges", challengeRequest)
        check(challengeResponse.statusCode() == 200)
        val challengeJson = Json.parse(challengeResponse.body()) as JsonValue.Object
        val assertion = fixture.assertionForChallenge(
            "runtime-terminal-request",
            LifecycleChallengeResult(
                challengeJson.string("challenge_id"), challengeJson.string("challenge"),
                Instant.parse(challengeJson.string("expires_at")),
            ),
        )
        val terminalRequest = terminalRequest("runtime-terminal", "runtime-binding", assertion)
        val terminalResponse = postPublic(baseUri, "/v1/lifecycle/terminal-revocations", terminalRequest)
        check(terminalResponse.statusCode() == 200)
        val terminalJson = Json.parse(terminalResponse.body()) as JsonValue.Object
        check(terminalResponse.body().contains("POA_CASCADE_PENDING"))
        check(terminalResponse.body().contains("CERTIFICATE_REVOCATION_PENDING"))
        check(fixture.service.unit(fixture.unit)?.state == UnitState.REVOKED)
        check(lifecycleRefusedReason { fixture.service.admitSuccessor(unapprovedReplacement(fixture)) } == LifecycleRejection.TERMINALIZATION_INCOMPLETE)

        check(delivered.await(2, TimeUnit.SECONDS))
        check(deliveredDestination.get().length == 32)
        val notificationRequest = Json.objectOf("command_id" to Json.quote("runtime-terminal"))
        val notificationResponse = postLifecycleCommand(
            baseUri, "/internal/v1/lifecycle-notifications/status", notificationRequest, fixture,
        )
        check(notificationResponse.statusCode() == 200)
        val notificationJson = Json.parse(notificationResponse.body()) as JsonValue.Object
        val deliveredState = canon.notificationDeliveryStates.single { it.lowercase().contains("delivered") }
        check(notificationJson.string("delivery") == deliveredState)
        check(notificationJson.string("revocation_progress") == terminalJson.string("progress"))
        println("RUNTIME request=POST /internal/v1/lifecycle-notifications/status body=$notificationRequest response=${notificationResponse.statusCode()} ${notificationResponse.body()} destination=${deliveredDestination.get()} endpoint=${mailbox.endpoint}")
        println("PROOF reachability poa=200 certificate=200 risk-hold=200 notification=DELIVERED worker-installed=true successor=blocked")
    }
}

private fun dummyWalletProvider(clock: Clock): WalletProviderService {
    val key = ecKeyPair()
    val config = testWalletProviderConfig(clock)
    return WalletProviderService(
        InMemoryWalletRepository(), WebAuthnVerifier(clock), DeviceEvidenceVerifier(key.public),
        TestKeyOperations(), config, clock,
    )
}

internal fun lifecycleTests(): Map<String, () -> Unit> = linkedMapOf(
    "lifecycle-canonical-transitions" to ::testCanonicalLifecycleAndTerminalTransitions,
    "lifecycle-omitted-historical-row" to ::testOmittedHistoricalRowRemainsPendingRetryable,
    "lifecycle-crash-cut-atomicity" to ::testEveryTerminalCrashCutIsAtomicAndRetryable,
    "lifecycle-certificate-revocation" to ::testCertificateRevocationRemainsPendingAndRetryable,
    "lifecycle-ctr024-typed-rejections" to ::testCtr024TypedRejectionsComeFromBehavior,
    "lifecycle-auth-before-idempotency" to ::testAuthenticationPrecedesIdempotencyAndFabricationFails,
    "lifecycle-observed-completion" to ::testCompletionRequiresAuthenticatedObservedReceipts,
    "lifecycle-canonical-association" to ::testCanonicalAssociationAndDuplicateRefusal,
    "lifecycle-provenance-separation" to ::testLifecycleProvenanceSeparation,
    "lifecycle-replacement-gate" to ::testReplacementGateAndNoRestorationSurface,
    "lifecycle-notification-isolation" to ::testNotificationIsSyntheticAndIndependent,
    "lifecycle-workload-authorization" to ::testWorkloadAuthorizationIsAccountAndUnitBound,
    "lifecycle-late-obligation" to ::testLateObligationsAreRefusedAfterTerminalCommit,
    "lifecycle-recipient-audience" to ::testLifecycleAudienceIsAnchoredToWalletProviderRecipient,
    "lifecycle-api-reachability" to ::testApiReachabilityAndMainApplicationModule,
    "lifecycle-obligation-map" to {
        val mapped = Files.readAllLines(lifecycleComponentRoot().resolve("lifecycle-obligations.tsv"))
            .drop(1).filter(String::isNotBlank).map { it.split('\t') }
        check(mapped.all { it.size == 2 })
        check(mapped.map { it[0] }.toSet().size == mapped.size)
        check(mapped.map { it[1] }.toSet() == lifecycleTests().keys - "lifecycle-obligation-map")
    },
)

private fun lifecycleRefusedReason(block: () -> Unit): LifecycleRejection = try {
    block()
    error("operation was accepted")
} catch (error: LifecycleRejected) {
    error.reason
}

private data class LifecycleCanon(
    val states: Set<String>,
    val terminalSources: Set<String>,
    val terminalTarget: String,
    val rejections: Set<String>,
    val statusValues: Set<String>,
    val notificationTemplate: String,
    val signedPublicationMinutes: Long,
    val poaCardinality: Int,
    val accountFailureLimit: Int,
    val sourceAttemptLimit: Int,
    val notificationDeliveryStates: Set<String>,
    val walletProviderAudience: String,
) {
    companion object {
        fun load(): LifecycleCanon {
            val root = canonicalRoot()
            val serviceDoc = Files.readString(root.resolve("docs/components/svc-wp.md"))
            val decision = Files.readString(root.resolve("docs/governance/decisions/DEC-029.md"))
            val requirements = Files.readString(root.resolve("docs/requirements/services.md"))
            val profile = Files.readString(root.resolve("baseline/test-profiles/onboarding-synthetic-v1.yaml"))
            val stateBlock = Regex("stateDiagram-v2([\\s\\S]*?)```", RegexOption.MULTILINE).find(serviceDoc)?.groupValues?.get(1)
                ?: error("canonical lifecycle state diagram missing")
            val transitions = Regex("(INSTALLED|OPERATIONAL|VALID) --> (REVOKED):")
                .findAll(stateBlock).map { it.groupValues[1] to it.groupValues[2] }.toList()
            check(transitions.size == 3)
            val states = Regex("\\b(INSTALLED|OPERATIONAL|VALID|REVOKED)\\b").findAll(stateBlock).mapTo(linkedSetOf()) { it.value }
            val ctr024 = serviceDoc.lineSequence().single { it.contains("| `CTR-024` |") }
            val rejections = Regex("unauthenticated|replayed|wrong-account|factor-unavailable|rate-limited")
                .findAll(ctr024).mapTo(linkedSetOf()) { it.value }
            val ctr010 = serviceDoc.lineSequence().single { it.contains("| `CTR-010` |") }
            val minutes = Regex("≤([0-9]+)m").find(ctr010)?.groupValues?.get(1)?.toLong() ?: error("publication bound")
            val status = Regex("`(INVALID)`").find(ctr010)?.groupValues?.get(1)
                ?: decision.lineSequence().firstNotNullOfOrNull { Regex("`(INVALID)`").find(it)?.groupValues?.get(1) }
                ?: error("status literal")
            val template = Regex("`(UNIT_REVOKED_BG_EN_V1)`").find(decision)?.groupValues?.get(1) ?: error("template")
            val cardinality = Regex("exactly ([0-9]+) canonical P-256 public keys").find(requirements)?.groupValues?.get(1)?.toInt()
                ?: error("PoA cardinality")
            val accountFailures = Regex("След ([0-9]+) неуспешни assertions").find(decision)?.groupValues?.get(1)?.toInt()
                ?: error("account failure limit")
            val sourceLimit = Regex("source limit е ([0-9]+) attempts").find(decision)?.groupValues?.get(1)?.toInt()
                ?: error("source attempt limit")
            val notificationBlock = Regex("(?m)^notification:\\n([\\s\\S]*?)(?=^[a-z][a-z_]*:|\\z)")
                .find(profile)?.groupValues?.get(1) ?: error("notification profile")
            val deliveryStates = Regex("(?m)^    - ([A-Z_]+)$").findAll(
                Regex("delivery_states:\\n((?:    - [A-Z_]+\\n)+)").find(notificationBlock)?.groupValues?.get(1)
                    ?: error("notification delivery states"),
            ).mapTo(linkedSetOf()) { it.groupValues[1] }
            val walletProviderHost = Regex("(?m)^    - (wallet-provider\\.bg-open-wallet\\.test)$")
                .find(profile)?.groupValues?.get(1) ?: error("wallet provider recipient host")
            return LifecycleCanon(
                states, transitions.mapTo(linkedSetOf()) { it.first }, transitions.map { it.second }.toSet().single(),
                rejections, setOf(status), template, minutes, cardinality, accountFailures, sourceLimit, deliveryStates,
                "https://$walletProviderHost",
            )
        }
    }
}

private fun canonicalRoot(): Path {
    val component = lifecycleComponentRoot().toRealPath()
    return generateSequence(component) { it.parent }.plus(sequenceOf(Path.of("/workspace")))
        .firstOrNull { Files.isRegularFile(it.resolve("docs/components/svc-wp.md")) }
        ?: error("canonical repository root missing")
}

private fun lifecycleComponentRoot(): Path = Path.of("").toAbsolutePath().normalize()

private fun hmac(secret: ByteArray, value: ByteArray): ByteArray = Mac.getInstance("HmacSHA256").run {
    init(SecretKeySpec(secret.copyOf(), "HmacSHA256"))
    doFinal(value.copyOf())
}

private fun ecKeyPair(): KeyPair = KeyPairGenerator.getInstance("EC").run {
    initialize(ECGenParameterSpec("secp256r1"))
    generateKeyPair()
}

private fun java.security.PublicKey.toJwk(): P256PublicJwk {
    val point = (this as ECPublicKey).w
    return P256PublicJwk(Encoding.base64Url(point.affineX.fixed32()), Encoding.base64Url(point.affineY.fixed32()))
}

private fun BigInteger.fixed32(): ByteArray {
    val raw = toByteArray()
    return when {
        raw.size == 32 -> raw
        raw.size == 33 && raw[0] == 0.toByte() -> raw.copyOfRange(1, 33)
        raw.size < 32 -> ByteArray(32 - raw.size) + raw
        else -> error("P-256 coordinate overflow")
    }
}

private fun sign(privateKey: PrivateKey, value: ByteArray): ByteArray = Signature.getInstance("SHA256withECDSA").run {
    initSign(privateKey)
    update(value.copyOf())
    sign()
}
