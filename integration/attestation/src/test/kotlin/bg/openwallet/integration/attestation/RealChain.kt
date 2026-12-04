package bg.openwallet.integration.attestation

import bg.openwallet.attestationprovider.AttestationApplication
import bg.openwallet.attestationprovider.AttestationConfiguration
import bg.openwallet.attestationprovider.B64
import bg.openwallet.attestationprovider.BgowPad
import bg.openwallet.attestationprovider.CanonicalAttestationProfile
import bg.openwallet.attestationprovider.CredentialRequest
import bg.openwallet.attestationprovider.ExactBytes as AttestBytes
import bg.openwallet.attestationprovider.Jcs
import bg.openwallet.attestationprovider.Jose
import bg.openwallet.attestationprovider.JSON
import bg.openwallet.attestationprovider.PublicJwk as AttestJwk
import bg.openwallet.attestationprovider.ResponseReleaseTiming
import bg.openwallet.attestationprovider.SignedUpstreamStatusResolver
import bg.openwallet.attestationprovider.UpstreamStatusRole
import bg.openwallet.attestationprovider.deriveKeyVersionId
import bg.openwallet.attestationprovider.sha256Hex
import bg.openwallet.integration.onboarding.Canon as OnboardingCanon
import bg.openwallet.integration.onboarding.Flow
import bg.openwallet.integration.onboarding.MutableClock
import bg.openwallet.integration.onboarding.PidFixture
import bg.openwallet.integration.onboarding.WalletFixture
import bg.openwallet.integration.onboarding.sha256
import bg.openwallet.pidprovider.ExactBytes as PidBytes
import bg.openwallet.pidprovider.PidIssuanceService
import bg.openwallet.pidprovider.PidController
import bg.openwallet.pidprovider.PoaGrantCommand
import bg.openwallet.pidprovider.PoaGrantResult
import bg.openwallet.pidprovider.PoaRefreshCommand
import bg.openwallet.pidprovider.PoaTokenResult
import bg.openwallet.pidprovider.VerifiedWalletCleanup
import bg.openwallet.pidprovider.WalletCleanup
import bg.openwallet.pidprovider.WalletCleanupCounterpart
import bg.openwallet.walletprovider.CleanupCommand
import bg.openwallet.walletprovider.IssuanceKind
import bg.openwallet.walletprovider.IssuanceResult
import tools.jackson.databind.node.ObjectNode
import org.springframework.core.io.buffer.DefaultDataBufferFactory
import org.springframework.http.HttpHeaders
import org.springframework.http.HttpMethod
import org.springframework.http.server.reactive.ServerHttpRequest
import org.springframework.web.server.ServerWebExchange
import reactor.core.publisher.Flux
import java.io.ByteArrayOutputStream
import java.lang.reflect.Proxy
import java.net.URI
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPair
import java.security.SecureRandom
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.zip.DeflaterOutputStream

internal data class EpochLeg(val name: String, val recovery: Boolean)

internal class ConnectionLedger {
    private val values = mutableListOf<EpochLeg>()
    fun normal(name: String) { values += EpochLeg(name, false) }
    fun recovery(name: String) { values += EpochLeg(name, true) }
    fun normalNames(): List<String> = values.filterNot(EpochLeg::recovery).map(EpochLeg::name)
    fun recoveryNames(): List<String> = values.filter(EpochLeg::recovery).map(EpochLeg::name)
}

internal data class PidEpoch(
    val nonce: String,
    val accessToken: String,
    val refreshToken: String,
    val wia: String,
    val ka: String,
    val targetKeys: List<KeyPair>,
    val grant: String?,
    val grantResult: PoaGrantResult,
    val grantRequest: PoaGrantCommand,
    val grantTransport: PidGrantTransport?,
    val grantInner: ByteArray,
    val credentialRequest: CredentialRequest?,
    val credentialRequestBody: ByteArray?,
    val response: H2Result?,
)

internal data class PidGrantTransport(
    val status: Int,
    val headers: Map<String, List<String>>,
    val body: ByteArray,
    val elapsedMillis: Long,
)

internal class RealPoaChain(
    private val label: String,
    birthDate: String? = "1990-02-03",
    private val observeGrantTransport: Boolean = false,
    private val onAttestationResponseRelease: ((ResponseReleaseTiming) -> Unit)? = null,
) : AutoCloseable {
    val clock = MutableClock(Canon.now)
    private val rootWallet = WalletFixture(clock)
    val pid = withSourceBirthDate(birthDate) { PidFixture(rootWallet, clock) }.also { fixture ->
        if (observeGrantTransport) setPoaReleaseDelay(fixture.service, Duration.ofMillis(Canon.releaseMinimumMillis))
    }
    val flow: Flow = withSourceBirthDate(birthDate) {
        val issuanceId = B64.encodeToString(sha256("attest-$label".toByteArray()).copyOf(16))
        pid.finishPair(pid.begin(issuanceId)).also { completed ->
            pid.activate(completed, pid.review(completed))
        }
    }
    val wallet: WalletFixture = flow.wallet
    val grantKey: KeyPair = pidPrivate("poaGrantKey")
    val accessTokenKey: KeyPair = pidPrivate("poaTokenKey")
    val statusKey = attestEcKey()
    val pidTerminalKey = attestEcKey()
    val walletTerminalKey = attestEcKey()
    val mdoc = mdocCerts(clock.instant(), Canon.runId)
    val tls = tlsCerts(clock.instant())
    val status = StatusCounterpart(statusKey, clock::instant)
    val terminalizer = TerminalizerCounterpart(pidTerminalKey, walletTerminalKey, clock::instant)
    val ledger = ConnectionLedger()
    private val stateRoot = Path.of("build/test-state/$label")
    val statePath: Path = stateRoot.resolve("state.jcs")
    private val sequence = AtomicInteger()
    private var application: AttestationApplication
    private var currentRefreshToken = flow.refreshToken
    val service get() = application.service

    private val upstreamStatusProjections = mutableMapOf<Pair<UpstreamStatusRole, String>, Pair<Long, String>>()
    private val validUpstreamStatusList = ByteArrayOutputStream().also { buffer ->
        DeflaterOutputStream(buffer).use { it.write(ByteArray(CanonicalAttestationProfile.statusEntriesPerList / 8)) }
    }.toByteArray()
    private val upstreamStatusResolver = SignedUpstreamStatusResolver(
        issuerCertificate = wallet.signingRoot,
        admittedWiaStatusSignerSpkiSha256 = setOf(sha256Hex(wallet.wiaLeaf.publicKey.encoded)),
        admittedKaStatusSignerSpkiSha256 = setOf(sha256Hex(wallet.kaLeaf.publicKey.encoded)),
    ) { role, uri ->
        val now = clock.instant().epochSecond
        val key = role to uri
        val prior = upstreamStatusProjections[key]
        if (prior?.first == now) prior.second else signedUpstreamStatusProjection(role, uri, Instant.ofEpochSecond(now)).also {
            upstreamStatusProjections[key] = now to it
        }
    }

    init {
        deleteTree(stateRoot)
        Files.createDirectories(stateRoot)
        status.allocationIntentProbe = { associationId ->
            if (!Files.exists(statePath)) false else {
                val intents = JSON.readTree(Files.readAllBytes(statePath))["allocation_intents"]
                intents.isArray && intents.size() == 1 &&
                    intents[0].propertyNames().toSet() == setOf("association_id", "grant_jti", "request_digest") &&
                    intents[0]["association_id"].asString() == associationId
            }
        }
        wireRealWalletCleanup()
        application = newApplication()
    }

    private fun signedUpstreamStatusProjection(role: UpstreamStatusRole, uri: String, issuedAt: Instant): String {
        val isWia = role == UpstreamStatusRole.WIA
        val signer = if (isWia) wallet.wiaLeafKey else wallet.kaLeafKey
        val certificate = if (isWia) wallet.wiaLeaf else wallet.kaLeaf
        val signerId = if (isWia) CanonicalAttestationProfile.wiaStatusSigner else CanonicalAttestationProfile.kaStatusSigner
        val header = JSON.createObjectNode().put("alg", "ES256").put("typ", "statuslist+jwt")
            .put("kid", deriveKeyVersionId(signerId, signer.public))
            .set("x5c", JSON.createArrayNode().add(Base64.getEncoder().encodeToString(certificate.encoded)))
        val payload = JSON.createObjectNode().put("iss", CanonicalAttestationProfile.statusIssuer).put("sub", uri)
            .put("iat", issuedAt.epochSecond)
            .put("exp", issuedAt.plusSeconds(CanonicalAttestationProfile.statusTokenExpirySeconds).epochSecond)
            .put("ttl", CanonicalAttestationProfile.statusTtlSeconds)
            .put("run_id", Canon.runId).put("profile_id", CanonicalAttestationProfile.rootProfileId)
            .set("status_list", JSON.createObjectNode().put("bits", 1).put("lst", B64.encodeToString(validUpstreamStatusList)))
        return Jose.sign(header, payload, signer)
    }

    private fun newApplication(): AttestationApplication = AttestationApplication.start(
        AttestationConfiguration(
            Canon.runId, clock, mdoc.teardown, grantKey.public, accessTokenKey.public,
            wallet.signingRoot.publicKey, statusKey.public, pidTerminalKey.public, walletTerminalKey.public,
            mdoc.material, statePath, status, terminalizer,
            admittedKaSignerSpkiSha256 = setOf(sha256Hex(wallet.kaLeaf.publicKey.encoded)),
            upstreamStatusResolver = upstreamStatusResolver,
        ),
        tls.material,
        onResponseRelease = onAttestationResponseRelease,
    )

    fun restart() {
        application.close()
        application = newApplication()
    }

    fun simulateAssociatedCrashAndRestart() {
        application.close()
        val root = JSON.readTree(Files.readAllBytes(statePath)) as ObjectNode
        val row = root["batches"][0] as ObjectNode
        row.put("phase", "ASSOCIATED").put("status_evidence_digest", "verified-before-simulated-crash")
        Files.write(statePath, Jcs.encode(root))
        application = newApplication()
    }

    fun client(): RawH2Client = RawH2Client(application.localPort, tls.root)

    fun runEpoch(
        issueCredential: Boolean = true,
        fixedRequestId: String? = null,
        useUnissuedNonce: Boolean = false,
    ): PidEpoch {
        val nonceResponse = client().exchange(
            nonceHeaders(Canon.runId),
            BgowPad.encode(ByteArray(0), Canon.nonceRequestBytes, SecureRandom()).bytes(),
        )
        checkThat(nonceResponse.status == 200, "real attestation nonce endpoint did not return 200")
        checkThat(nonceResponse.body.size == Canon.nonceResponseBytes, "nonce response was not BGOW padded")
        checkThat(nonceResponse.tlsProtocol == "TLSv1.3" && nonceResponse.alpn == "h2", "nonce did not use TLS 1.3/H2")
        val issuedNonce = JSON.readTree(BgowPad.decode(AttestBytes(nonceResponse.body), Canon.nonceResponseBytes))["c_nonce"].asString()
        val nonce = if (useUnissuedNonce) B64.encodeToString(ByteArray(32).also(SecureRandom()::nextBytes)) else issuedNonce
        ledger.normal("SVC_ATTEST_C_NONCE")

        val keys = List(Canon.batchSize) { attestEcKey() }
        val issuance = issueWalletAttestations(nonce, keys)
        ledger.normal("SVC_WP_WIA_KA")

        val token = refresh(issuance)
        ledger.normal("SVC_PID_TOKEN_REFRESH")

        val (grantRequest, grantExchange) = grant(token, issuance, keys, fixedRequestId)
        val grantResult = grantExchange.first
        val grantTransport = grantExchange.second
        val grantInner = BgowPad.decode(AttestBytes(grantResult.paddedBody.bytes()), Canon.grantResponseBytes)
        val grantNode = JSON.readTree(grantInner)
        val grant = grantNode["derivation_grant"]?.takeIf { it.isString }?.asString()
        ledger.normal("SVC_PID_DERIVATION_GRANT")
        if (!issueCredential || !grantResult.granted) {
            return PidEpoch(nonce, token.accessToken, currentRefreshToken, issuance.wia.compactJwt,
                issuance.ka.compactJwt, keys, grant, grantResult, grantRequest, grantTransport,
                grantInner, null, null, null)
        }

        val proof = Jose.sign(
            JSON.createObjectNode().put("alg", "ES256").set("jwk", AttestJwk.fromKey(keys.first().public).node())
                .put("key_attestation", issuance.ka.compactJwt).put("typ", CanonicalAttestationProfile.proofType),
            JSON.createObjectNode().put("aud", Canon.issuer).put("iat", clock.instant().epochSecond).put("nonce", nonce),
            keys.first(),
        )
        val inner = Jcs.encode(JSON.createObjectNode().put("credential_configuration_id", Canon.configurationId)
            .put("proof_of_age_derivation_grant", grant)
            .set("proofs", JSON.createObjectNode().set("jwt", JSON.createArrayNode().add(proof))))
        val padded = BgowPad.encode(inner, Canon.credentialRequestBytes, SecureRandom())
        val endpoint = service.credentialEndpoint()
        val dpop = pid.dpop(flow.poaDpop, endpoint, token.accessToken, jti = dpopJti())
        val command = CredentialRequest(Canon.runId, endpoint, token.accessToken, dpop, padded)
        val response = client().exchange(credentialHeaders(Canon.runId, token.accessToken, dpop), padded.bytes())
        ledger.normal("SVC_ATTEST_BATCH_CREDENTIAL")
        return PidEpoch(nonce, token.accessToken, currentRefreshToken, issuance.wia.compactJwt,
            issuance.ka.compactJwt, keys, grant, grantResult, grantRequest, grantTransport,
            grantInner, command, padded.bytes(), response)
    }

    fun replayGrant(epoch: PidEpoch): PidGrantTransport {
        val original = epoch.grantRequest
        val replay = original.copy(dpop = pid.dpop(
            flow.poaDpop, original.endpoint, original.accessToken, jti = dpopJti(),
        ))
        ledger.recovery("SVC_PID_DERIVATION_GRANT")
        return checkNotNull(invokeGrant(replay).second) { "grant transport observation is disabled" }
    }

    fun replay(epoch: PidEpoch): H2Result {
        val command = checkNotNull(epoch.credentialRequest)
        val dpop = pid.dpop(flow.poaDpop, service.credentialEndpoint(), epoch.accessToken, jti = dpopJti())
        ledger.recovery("SVC_ATTEST_BATCH_CREDENTIAL")
        return client().exchange(credentialHeaders(Canon.runId, epoch.accessToken, dpop),
            checkNotNull(epoch.credentialRequestBody))
    }

    fun freshAttestationDpop(
        epoch: PidEpoch,
        key: KeyPair = flow.poaDpop,
        endpoint: String = service.credentialEndpoint(),
        token: String = epoch.accessToken,
        issuedAt: Instant = clock.instant(),
        ath: String? = bg.openwallet.integration.onboarding.sha256B64(token),
    ): String = pid.dpop(
        key, endpoint, token, jti = dpopJti(), issuedAt = issuedAt, ath = ath,
    )

    fun retirePriorGeneration(): Int {
        val retired = service.retireDueGenerations()
        ledger.normal("SVC_STATUS_PRIOR_GENERATION_RETIREMENT")
        return retired
    }

    private fun issueWalletAttestations(nonce: String, keys: List<KeyPair>): IssuanceResult {
        val issuerNonce = wallet.registerNonceFromIssuer(
            flow.walletActivation, IssuanceKind.PROOF_OF_AGE, nonce, Canon.issuer,
        )
        val epochOrdinal = sequence.incrementAndGet()
        val processId = if (epochOrdinal == 1) flow.issuanceId else {
            B64.encodeToString(sha256("${flow.issuanceId}-poa-$epochOrdinal".toByteArray()).copyOf(16))
        }
        val command = wallet.issueCommand(
            flow.walletActivation, processId, IssuanceKind.PROOF_OF_AGE, issuerNonce.nonce, keys, Canon.issuer,
        )
        return wallet.currentService.issue(command)
    }

    private fun refresh(issuance: IssuanceResult): PoaTokenResult {
        val endpoint = pid.service.oauthEndpoint(Canon.runId, "token")
        val result = pid.service.refreshPoa(PoaRefreshCommand(
            Canon.runId, endpoint, Canon.clientId, currentRefreshToken, Canon.scope,
            issuance.wia.compactJwt, pid.wiaPop(flow.walletActivation.wiaPopKey, endpoint),
            pid.dpop(flow.poaDpop, endpoint, jti = dpopJti()),
        ))
        currentRefreshToken = result.refreshToken
        checkThat(result.paddedBody.bytes().size == Canon.refreshResponseBytes, "PID refresh response size drifted")
        return result
    }

    private fun grant(
        token: PoaTokenResult,
        issuance: IssuanceResult,
        keys: List<KeyPair>,
        fixedRequestId: String?,
    ): Pair<PoaGrantCommand, Pair<PoaGrantResult, PidGrantTransport?>> {
        val requestId = fixedRequestId ?: B64.encodeToString(ByteArray(16).also(SecureRandom()::nextBytes))
        val request = JSON.createObjectNode().put("issuance_request_id", requestId)
            .put("ka_compact_jwt", issuance.ka.compactJwt)
            .set("ordered_target_public_keys", JSON.createArrayNode().also { rows ->
                keys.forEach { rows.add(AttestJwk.fromKey(it.public).node()) }
            })
            .put("profile_id", Canon.profileId)
            .put("run_id", Canon.runId)
            .put("wia_compact_jwt", issuance.wia.compactJwt)
        val padded = BgowPad.encode(Jcs.encode(request), Canon.grantRequestBytes, SecureRandom())
        val endpoint = pid.service.poaGrantEndpoint(Canon.runId)
        val command = PoaGrantCommand(
            Canon.runId, endpoint, token.accessToken,
            pid.dpop(flow.poaDpop, endpoint, token.accessToken, jti = dpopJti()), PidBytes(padded.bytes()),
        )
        return command to invokeGrant(command)
    }

    private fun invokeGrant(command: PoaGrantCommand): Pair<PoaGrantResult, PidGrantTransport?> {
        if (!observeGrantTransport) return pid.service.grantPoa(command) to null
        val headers = HttpHeaders().apply {
            set(HttpHeaders.HOST, "pid.bg-open-wallet.test")
            set(HttpHeaders.AUTHORIZATION, "DPoP ${command.accessToken}")
            set("DPoP", command.dpop)
            contentType = org.springframework.http.MediaType.parseMediaType(
                "application/vnd.bg-open-wallet.proof-of-age-derivation-grant-request.v1+json",
            )
            set(HttpHeaders.CONTENT_ENCODING, "bgow-pad-v1")
            set(HttpHeaders.ACCEPT_ENCODING, "bgow-pad-v1")
            contentLength = Canon.grantRequestBytes.toLong()
            cacheControl = "no-store"
        }
        val bodySubscribedAt = AtomicLong()
        val exchange = requestExchange(
            URI(command.endpoint), headers, command.exactPaddedRequest.bytes(), bodySubscribedAt,
        )
        val response = checkNotNull(PidController(pid.service, emptyMap()).poaGrant(Canon.runId, exchange)
            .block(Duration.ofSeconds(30))) { "PID grant controller returned no response" }
        val elapsed = (System.nanoTime() - bodySubscribedAt.get()) / 1_000_000
        val body = checkNotNull(response.body).copyOf()
        val responseHeaders = response.headers
        val transport = PidGrantTransport(
            response.statusCode.value(), linkedMapOf(
                "content-type" to responseHeaders.getValuesAsList(HttpHeaders.CONTENT_TYPE),
                "content-encoding" to responseHeaders.getValuesAsList(HttpHeaders.CONTENT_ENCODING),
                "content-length" to responseHeaders.getValuesAsList(HttpHeaders.CONTENT_LENGTH),
                "cache-control" to responseHeaders.getValuesAsList(HttpHeaders.CACHE_CONTROL),
            ), body, elapsed,
        )
        val inner = JSON.readTree(BgowPad.decode(AttestBytes(body), Canon.grantResponseBytes))
        return PoaGrantResult(PidBytes(body), inner["derivation_grant"]?.isString == true, clock.instant().plusSeconds(300)) to transport
    }

    private fun wireRealWalletCleanup() {
        val counterpart = WalletCleanupCounterpart { command ->
            wallet.cleanupFromPid(CleanupCommand(
                command.commandDigest, command.runId, command.issuanceId, command.wiaDigest, command.kaDigest,
            )).compactReceipt
        }
        val cleanup: WalletCleanup = VerifiedWalletCleanup(wallet.wiaLeaf.publicKey, clock::instant, counterpart)
        val field = PidIssuanceService::class.java.declaredFields.single { it.name == "walletCleanup" }
        checkThat(field.trySetAccessible(), "PID cleanup collaborator could not be wired")
        field.set(pid.service, cleanup)
        checkThat(field.get(pid.service) === cleanup, "PID did not retain the real WP cleanup binding")
    }

    private fun pidPrivate(name: String): KeyPair {
        val field = PidFixture::class.java.declaredFields.single { it.name == name }
        checkThat(field.trySetAccessible(), "PID shared key $name was inaccessible")
        return field.get(pid) as KeyPair
    }

    private fun dpopJti(): String = B64.encodeToString(ByteArray(16).also(SecureRandom()::nextBytes))

    override fun close() {
        application.close()
        deleteTree(stateRoot)
    }
}

private fun <T> withSourceBirthDate(birthDate: String?, block: () -> T): T {
    @Suppress("UNCHECKED_CAST")
    val claims = OnboardingCanon.sourceClaims as MutableMap<String, Any>
    val prior = claims["birth_date"]
    if (birthDate == null) claims.remove("birth_date") else claims["birth_date"] = birthDate
    return try { block() } finally {
        if (prior == null) claims.remove("birth_date") else claims["birth_date"] = prior
    }
}

private fun setPoaReleaseDelay(service: PidIssuanceService, delay: Duration) {
    val field = PidIssuanceService::class.java.declaredFields.single { it.name == "poaReleaseDelay" }
    checkThat(field.trySetAccessible(), "PID release-delay configuration was inaccessible")
    field.set(service, delay)
    checkThat(service.poaReleaseDelay() == delay, "PID release-delay configuration did not take effect")
}

private fun requestExchange(
    uri: URI,
    headers: HttpHeaders,
    body: ByteArray,
    bodySubscribedAt: AtomicLong,
): ServerWebExchange {
    val request = Proxy.newProxyInstance(
        ServerHttpRequest::class.java.classLoader,
        arrayOf(ServerHttpRequest::class.java),
    ) { proxy, method, arguments ->
        when (method.name) {
            "getURI" -> uri
            "getMethod" -> HttpMethod.POST
            "getHeaders" -> headers
            "getBody" -> Flux.defer {
                bodySubscribedAt.compareAndSet(0, System.nanoTime())
                Flux.just(DefaultDataBufferFactory.sharedInstance.wrap(body.copyOf()))
            }
            "toString" -> "CanonicalPidGrantRequest($uri)"
            "hashCode" -> System.identityHashCode(proxy)
            "equals" -> proxy === arguments?.singleOrNull()
            else -> throw UnsupportedOperationException("unexpected ServerHttpRequest method: ${method.name}")
        }
    } as ServerHttpRequest
    return Proxy.newProxyInstance(
        ServerWebExchange::class.java.classLoader,
        arrayOf(ServerWebExchange::class.java),
    ) { proxy, method, arguments ->
        when (method.name) {
            "getRequest" -> request
            "toString" -> "CanonicalPidGrantExchange($uri)"
            "hashCode" -> System.identityHashCode(proxy)
            "equals" -> proxy === arguments?.singleOrNull()
            else -> throw UnsupportedOperationException("unexpected ServerWebExchange method: ${method.name}")
        }
    } as ServerWebExchange
}
