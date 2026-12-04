package bg.openwallet.integration.onboarding

import bg.openwallet.pidprovider.ActivationChallenge
import bg.openwallet.pidprovider.ActivationCommand
import bg.openwallet.pidprovider.AttestationProfile
import bg.openwallet.pidprovider.AttestationSignerRole
import bg.openwallet.pidprovider.AttestationSignerTrust
import bg.openwallet.pidprovider.CanonicalPidDecision
import bg.openwallet.pidprovider.CanonicalPidRecord
import bg.openwallet.pidprovider.CanonicalPidSource
import bg.openwallet.pidprovider.CredentialCommand
import bg.openwallet.pidprovider.DocumentSignerMaterial
import bg.openwallet.pidprovider.ExactBytes
import bg.openwallet.pidprovider.IssuedCredential
import bg.openwallet.pidprovider.MdocIssuer
import bg.openwallet.pidprovider.PairStatus
import bg.openwallet.pidprovider.ParCommand
import bg.openwallet.pidprovider.PidConfiguration
import bg.openwallet.pidprovider.PidIssuanceService
import bg.openwallet.pidprovider.PidStateStore
import bg.openwallet.pidprovider.PoaConsentExpectation
import bg.openwallet.pidprovider.PoaRefreshCommand
import bg.openwallet.pidprovider.ProtocolFailure
import bg.openwallet.pidprovider.PublicJwk
import bg.openwallet.pidprovider.ReissuanceKind
import bg.openwallet.pidprovider.SdJwtIssuer
import bg.openwallet.pidprovider.SdJwtSignerMaterial
import bg.openwallet.pidprovider.SignedAttestationStatusResolver
import bg.openwallet.pidprovider.TokenCommand
import bg.openwallet.pidprovider.UnitInvalidationExpectation
import bg.openwallet.pidprovider.UnitInvalidationEvidence
import bg.openwallet.pidprovider.VerifiedPoaConsentAuthority
import bg.openwallet.pidprovider.VerifiedUnitInvalidationAuthority
import bg.openwallet.pidprovider.WalletCleanup
import bg.openwallet.pidprovider.WalletCleanupReceipt
import bg.openwallet.walletprovider.IssuanceKind
import bg.openwallet.walletprovider.IssuanceResult
import COSE.Message
import COSE.Sign1Message
import com.upokecenter.cbor.CBORObject
import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets
import java.security.KeyPair
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.concurrent.atomic.AtomicInteger
import java.util.zip.DeflaterOutputStream

internal data class Flow(
    val issuanceId: String,
    val wallet: WalletFixture,
    val walletActivation: WalletActivation,
    val processId: String,
    val wia: String,
    val ordinaryDpop: KeyPair,
    val poaDpop: KeyPair,
    val accessToken: String,
    val refreshToken: String,
    val mdocKey: KeyPair,
    val sdJwtKey: KeyPair,
    val firstNonce: String,
    val firstWalletIssue: IssuanceResult,
    val requestUri: String,
    val issued: LinkedHashMap<PidConfiguration, IssuedCredential> = linkedMapOf(),
    var activationCommand: ActivationCommand? = null,
)

internal data class PidPhaseFlow(
    val issuanceId: String,
    val wallet: WalletFixture,
    val walletActivation: WalletActivation,
    val processId: String,
    val wia: String,
    val ordinaryDpop: KeyPair,
    val poaDpop: KeyPair,
    val mdocKey: KeyPair,
    val sdJwtKey: KeyPair,
    val firstNonce: String,
    val firstWalletIssue: IssuanceResult,
    val requestUri: String,
    val codeVerifier: String,
    val poaProof: String,
    val redirectUri: String,
)

internal class PidFixture(
    val walletRootFixture: WalletFixture = WalletFixture(),
    val clock: MutableClock = walletRootFixture.clock,
    private val sdJwtRandom: SecureRandom = SecureRandom.getInstance("SHA1PRNG").apply { setSeed(ByteArray(32) { 5 }) },
) {
    private val receiptKey = ecKey()
    private val poaGrantKey = ecKey()
    private val poaTokenKey = ecKey()
    private val consentKey = ecKey()
    private val invalidationKey = ecKey()
    private val document = documentChain(clock.instant())
    private val sdChain = leafChain(clock.instant(), "PID SD-JWT")
    private val mdocMaterial = DocumentSignerMaterial(
        deriveKeyVersionId("pid-mdoc-document-signer", document.keyPair.public),
        document.activation, document.teardown, document.keyPair,
        document.documentSigner.encoded, document.iaca.encoded, document.crl.encoded,
    )
    private val sdMaterial = SdJwtSignerMaterial(
        "pid-sd-jwt-signer",
        deriveKeyVersionId("pid-sd-jwt-signer", sdChain.leafKey.public),
        sdChain.leafKey,
        listOf(sdChain.leaf.encoded),
    )
    private val predecessors = mutableMapOf<String, String?>()
    private val kinds = mutableMapOf<String, ReissuanceKind>()
    private val lostCommits = mutableMapOf<String, String?>()
    private val lostProofs = mutableMapOf<String, String?>()
    private val sequence = AtomicInteger()
    var sourceLookups: Int = 0
        private set
    private val consentAuthority = VerifiedPoaConsentAuthority(consentKey.public, clock::instant)
    private val invalidationAuthority = VerifiedUnitInvalidationAuthority(invalidationKey.public, clock::instant)
    private val source = CanonicalPidSource { issuanceId ->
        sourceLookups += 1
        CanonicalPidDecision(
            canonicalRecord(issuanceId), predecessors[issuanceId], kinds[issuanceId] ?: ReissuanceKind.INITIAL,
            lostCommits[issuanceId], lostProofs[issuanceId],
        )
    }
    private val cleanup = WalletCleanup { command -> WalletCleanupReceipt(command.commandDigest, true) }
    private val statusRandom = SecureRandom.getInstance("SHA1PRNG").apply { setSeed(ByteArray(32) { (it + 91).toByte() }) }
    private val attestationTrust = AttestationSignerTrust(
        walletRootFixture.signingRoot, setOf(walletRootFixture.wiaLeaf.publicKey), setOf(walletRootFixture.kaLeaf.publicKey),
    )
    private val statusProjections = mutableMapOf<AttestationSignerRole, Pair<Long, String>>()
    private val validStatusList = ByteArrayOutputStream().also { buffer ->
        DeflaterOutputStream(buffer).use { it.write(ByteArray(2048)) }
    }.toByteArray()
    private val attestationStatus = SignedAttestationStatusResolver(attestationTrust) { role ->
        val now = clock.instant().epochSecond
        val prior = statusProjections[role]
        if (prior?.first == now) prior.second else
            signedStatusProjection(role, Instant.ofEpochSecond(now)).also { statusProjections[role] = now to it }
    }
    var service: PidIssuanceService = newService()
        private set

    private fun newService(store: PidStateStore? = null): PidIssuanceService = PidIssuanceService(
        Canon.runId, walletRootFixture.signingRoot.publicKey, source,
        MdocIssuer(mdocMaterial, clock, SecureRandom.getInstance("SHA1PRNG").apply { setSeed(ByteArray(32) { 3 }) }),
        SdJwtIssuer(sdMaterial, sdJwtRandom),
        receiptKey, clock,
        store ?: pidStoreByDefault(),
        AttestationProfile(
            Canon.walletVersion, Canon.walletCertificationUri, Canon.keyCertificationUri,
            "https://status.bg-open-wallet.test/wia/v1/${Canon.runId}/list-1",
            "https://status.bg-open-wallet.test/ka/v1/${Canon.runId}/list-1",
            Canon.statusExpiresAt, 7, 11,
        ),
        statusIndexRandom = statusRandom,
        poaGrantKey = poaGrantKey, poaTokenKey = poaTokenKey,
        walletCleanup = cleanup, consentAuthority = consentAuthority, unitInvalidationAuthority = invalidationAuthority,
        poaReleaseDelay = Duration.ZERO,
        attestationSignerTrust = attestationTrust, attestationStatusResolver = attestationStatus,
    )

    private fun signedStatusProjection(role: AttestationSignerRole, issuedAt: Instant): String {
        val isWia = role == AttestationSignerRole.WIA
        val signer = if (isWia) walletRootFixture.wiaLeafKey else walletRootFixture.kaLeafKey
        val certificate = if (isWia) walletRootFixture.wiaLeaf else walletRootFixture.kaLeaf
        val signerId = if (isWia) "wia-status-signer" else "ka-status-signer"
        val uri = if (isWia) walletRootFixture.config.wiaStatusUri else walletRootFixture.config.kaStatusUri
        val header = JSON.createObjectNode().put("alg", "ES256").put("typ", "statuslist+jwt")
            .put("kid", deriveKeyVersionId(signerId, signer.public))
            .set("x5c", JSON.createArrayNode().add(Base64.getEncoder().encodeToString(certificate.encoded)))
        val payload = JSON.createObjectNode().put("iss", "https://status.bg-open-wallet.test").put("sub", uri)
            .put("iat", issuedAt.epochSecond).put("exp", issuedAt.plusSeconds(2_678_400).epochSecond).put("ttl", 900)
            .put("run_id", Canon.runId).put("profile_id", Canon.profileId)
            .set("status_list", JSON.createObjectNode().put("bits", 1).put("lst", B64.encodeToString(validStatusList)))
        return signJcs(header, payload, signer)
    }

    private fun pidStoreByDefault(): PidStateStore {
        val bootstrap = PidIssuanceService(
            Canon.runId, walletRootFixture.signingRoot.publicKey, source,
            MdocIssuer(mdocMaterial, clock), SdJwtIssuer(sdMaterial), receiptKey, clock,
            attestationProfile = AttestationProfile(
                Canon.walletVersion, Canon.walletCertificationUri, Canon.keyCertificationUri,
                "https://status.bg-open-wallet.test/wia/v1/${Canon.runId}/list-1",
                "https://status.bg-open-wallet.test/ka/v1/${Canon.runId}/list-1", Canon.statusExpiresAt, 7, 11,
            ),
            poaGrantKey = poaGrantKey, poaTokenKey = poaTokenKey,
            walletCleanup = cleanup, consentAuthority = consentAuthority, unitInvalidationAuthority = invalidationAuthority,
            poaReleaseDelay = Duration.ZERO,
        )
        return extractStore(bootstrap)
    }

    fun restart(): PidIssuanceService {
        service = newService(store())
        return service
    }

    fun store(): PidStateStore = extractStore(service)

    private fun extractStore(candidate: PidIssuanceService): PidStateStore {
        val field = PidIssuanceService::class.java.declaredFields.single { it.name == "store" }
        field.trySetAccessible()
        return field.get(candidate) as PidStateStore
    }

    fun begin(
        issuanceId: String = "onboarding-${sequence.incrementAndGet()}",
        predecessor: String? = null,
        kind: ReissuanceKind = if (predecessor == null) ReissuanceKind.INITIAL else ReissuanceKind.ORDINARY_REISSUANCE,
        lostStatusCommit: String? = null,
        issueMdoc: Boolean = true,
        redirectUri: String = Canon.profileWire.androidRedirectUri,
    ): Flow {
        val wallet = if (sequence.get() == 1 && walletRootFixture.repository.stateCounts().all { it == 0 }) walletRootFixture
            else WalletFixture(clock, sharedSigners = walletRootFixture.sharedSignerChains())
        val activation = wallet.activate()
        val pending = par(issuanceId, wallet, activation, predecessor, kind, lostStatusCommit, redirectUri)
        val flow = token(pending, authorize(pending))
        if (issueMdoc) issueMdoc(flow)
        return flow
    }

    fun par(
        issuanceId: String,
        wallet: WalletFixture,
        activation: WalletActivation,
        predecessor: String? = null,
        kind: ReissuanceKind = if (predecessor == null) ReissuanceKind.INITIAL else ReissuanceKind.ORDINARY_REISSUANCE,
        lostStatusCommit: String? = null,
        redirectUri: String = Canon.profileWire.androidRedirectUri,
    ): PidPhaseFlow {
        val mdocKey = ecKey()
        val sdKey = ecKey()
        val firstNonce = service.nonce(Canon.runId).nonce
        val wpNonce = wallet.registerNonce(activation, IssuanceKind.PID_MDOC, firstNonce)
        val processId = B64.encodeToString(sha256(issuanceId.toByteArray()).copyOf(16))
        val firstWalletIssue = wallet.currentService.issue(wallet.issueCommand(
            activation, processId, IssuanceKind.PID_MDOC, wpNonce.nonce, listOf(mdocKey),
        ))
        val ordinary = ecKey()
        val poa = ecKey()
        val verifier = B64.encodeToString(sha256("verifier-$issuanceId".toByteArray()))
        val parEndpoint = service.oauthEndpoint(Canon.runId, "par")
        val poaProof = poaDpop(poa, ordinary, parEndpoint)
        val par = service.par(ParCommand(
            Canon.runId, issuanceId, parEndpoint, firstWalletIssue.wia.compactJwt,
            wiaPop(activation.wiaPopKey, parEndpoint), publicJwk(ordinary).thumbprint(), publicJwk(poa).thumbprint(),
            poaProof, listOf(Canon.profileWire.mdocScope, Canon.profileWire.sdJwtScope, Canon.profileWire.proofOfAgeScope),
            codeChallenge = sha256B64(verifier), stateValue = B64.encodeToString(sha256("state-$issuanceId".toByteArray())),
            clientId = Canon.profileWire.clientId, redirectUri = redirectUri,
        ))
        predecessors[issuanceId] = predecessor
        kinds[issuanceId] = kind
        lostCommits[issuanceId] = lostStatusCommit
        if (kind == ReissuanceKind.LOST_UNIT_REPLACEMENT && predecessor != null && lostStatusCommit != null) {
            lostProofs[issuanceId] = invalidationProof(predecessor, lostStatusCommit)
        }
        return PidPhaseFlow(
            issuanceId, wallet, activation, processId, firstWalletIssue.wia.compactJwt, ordinary, poa,
            mdocKey, sdKey, firstNonce, firstWalletIssue, par.requestUri, verifier, poaProof, redirectUri,
        ).also {
            checkThat(firstWalletIssue.ka.targetKeys.single().publicKey == walletJwk(mdocKey),
                "WP KA did not bind the mdoc target key")
        }
    }

    fun authorize(flow: PidPhaseFlow): String {
        val consent = consentDecision(flow.requestUri, flow.ordinaryDpop, flow.poaDpop, flow.poaProof)
        val authorized = service.authorize(Canon.runId, flow.requestUri, Canon.profileWire.clientId, consent)
        return checkNotNull(authorized.authorizationCode)
    }

    fun token(flow: PidPhaseFlow, authorizationCode: String): Flow {
        val tokenEndpoint = service.oauthEndpoint(Canon.runId, "token")
        val token = service.token(TokenCommand(
            Canon.runId, authorizationCode, tokenEndpoint, flow.wia,
            wiaPop(flow.walletActivation.wiaPopKey, tokenEndpoint), dpop(flow.ordinaryDpop, tokenEndpoint), flow.codeVerifier,
            clientId = Canon.profileWire.clientId, redirectUri = flow.redirectUri,
            poaDpopProof = poaDpop(flow.poaDpop, flow.ordinaryDpop, tokenEndpoint),
        ))
        return Flow(
            flow.issuanceId, flow.wallet, flow.walletActivation, flow.processId, flow.wia,
            flow.ordinaryDpop, flow.poaDpop, token.accessToken, token.refreshToken, flow.mdocKey, flow.sdJwtKey,
            flow.firstNonce, flow.firstWalletIssue, flow.requestUri,
        )
    }

    fun issueMdoc(flow: Flow): Flow {
        issueCredential(flow, PidConfiguration.MDOC, flow.firstNonce, flow.firstWalletIssue)
        return flow
    }

    fun finishPair(flow: Flow): Flow {
        val nonce = service.nonce(Canon.runId).nonce
        val wpNonce = flow.wallet.registerNonce(flow.walletActivation, IssuanceKind.PID_SD_JWT_VC, nonce)
        val walletIssue = flow.wallet.currentService.issue(flow.wallet.issueCommand(
            flow.walletActivation, flow.processId, IssuanceKind.PID_SD_JWT_VC, wpNonce.nonce, listOf(flow.sdJwtKey),
        ))
        checkThat(walletIssue.wia.compactJwt == flow.wia, "WP did not retain one-process WIA across PID formats")
        checkThat(walletIssue.ka.targetKeys.single().publicKey == walletJwk(flow.sdJwtKey), "WP KA did not bind the SD-JWT target key")
        issueCredential(flow, PidConfiguration.SD_JWT, nonce, walletIssue)
        return flow
    }

    private fun issueCredential(
        flow: Flow,
        configuration: PidConfiguration,
        nonce: String,
        walletIssue: IssuanceResult,
    ): IssuedCredential {
        val target = if (configuration == PidConfiguration.MDOC) flow.mdocKey else flow.sdJwtKey
        val ka = walletIssue.ka.compactJwt
        val endpoint = service.credentialEndpoint(Canon.runId)
        val command = CredentialCommand(
            Canon.runId, flow.issuanceId, endpoint, flow.accessToken,
            dpop(flow.ordinaryDpop, endpoint, flow.accessToken),
            listOf(if (configuration == PidConfiguration.MDOC) Canon.profileWire.mdocConfiguration else Canon.profileWire.sdJwtConfiguration),
            credentialProof(target, nonce, ka),
        )
        return service.credential(command).also { flow.issued[configuration] = it }
    }

    fun review(flow: Flow): ReviewScreen = ReviewScreen.from(flow)

    fun activate(flow: Flow, review: ReviewScreen, idempotency: String = "activate-${flow.issuanceId}"): bg.openwallet.pidprovider.ActivationResult {
        review.requireConfirmed(flow)
        val challenge = service.activationChallenge(flow.issuanceId)
        val command = activationCommand(flow, challenge, idempotency)
        flow.activationCommand = command
        return service.activate(command)
    }

    fun activationCommand(flow: Flow, challenge: ActivationChallenge, idempotency: String): ActivationCommand {
        val kind = kinds.getValue(flow.issuanceId)
        val payload = JSON.createObjectNode().put("activation_kind", kind.name)
            .put("activation_request_id", challenge.requestId).put("activation_challenge", challenge.challenge)
            .put("domain", Canon.activationDomain).put("issuance_transaction_id", flow.issuanceId)
            .put("ordered_pair_digest", clientPairDigest(flow))
            .put("predecessor_pair_reference", predecessors[flow.issuanceId] ?: Canon.initialStatusReference)
            .put("profile_id", Canon.profileId).put("run_id", Canon.runId)
        fun proof(key: KeyPair) = signJcs(
            JSON.createObjectNode().put("alg", "ES256").put("kid", publicJwk(key).thumbprint()).put("typ", Canon.activationProofType),
            payload, key,
        )
        return ActivationCommand(Canon.runId, flow.issuanceId, service.activationEndpoint(Canon.runId), idempotency,
            listOf(proof(flow.mdocKey), proof(flow.sdJwtKey)))
    }

    fun invalidateForLostUnit(flow: Flow, commit: String) {
        service.decideStatus(flow.issuanceId, PairStatus.INVALID, commit)
    }

    fun clientPairDigest(flow: Flow): String {
        val rows = JSON.createArrayNode()
        listOf(PidConfiguration.MDOC, PidConfiguration.SD_JWT).forEachIndexed { index, configuration ->
            val credential = flow.issued.getValue(configuration)
            rows.add(JSON.createObjectNode().put("credential_configuration", Canon.orderedConfigurations[index])
                .put("credential_digest", sha256Hex(credential.encoded.bytes())).put("wallet_key_thumbprint", credential.targetJkt))
        }
        return sha256Hex(canonicalBytes(JSON.createObjectNode().put("domain", Canon.orderedPairDomain).set("credentials", rows)))
    }

    private fun freshJti(prefix: String): String = B64.encodeToString(sha256(fresh(prefix).toByteArray()).copyOf(16))

    fun dpop(key: KeyPair, endpoint: String, token: String? = null, jti: String = freshJti("dpop"),
             issuedAt: java.time.Instant = clock.instant(), method: String = "POST", ath: String? = token?.let(::sha256B64),
             typ: String = Canon.dpopType): String {
        val header = JSON.createObjectNode().put("alg", "ES256").set("jwk", publicJwk(key).canonicalNode()).put("typ", typ)
        val payload = JSON.createObjectNode().put("htm", method).put("htu", endpoint).put("iat", issuedAt.epochSecond).put("jti", jti)
        ath?.let { payload.put("ath", it) }
        return signJcs(header, payload, key)
    }

    fun wiaPop(key: KeyPair, endpoint: String, issuedAt: java.time.Instant = clock.instant(), jti: String = freshJti("wia")): String = signJcs(
        JSON.createObjectNode().put("alg", "ES256").put("typ", Canon.wiaPopType),
        JSON.createObjectNode().put("aud", Canon.profileWire.issuer).put("iat", issuedAt.epochSecond).put("iss", Canon.profileWire.clientId).put("jti", jti), key,
    )

    fun poaDpop(key: KeyPair, ordinary: KeyPair, endpoint: String, boundRun: String = Canon.runId): String = signJcs(
        JSON.createObjectNode().put("alg", "ES256").set("jwk", publicJwk(key).canonicalNode()).put("typ", Canon.poaDpopProofType),
        JSON.createObjectNode().put("aud", Canon.profileWire.issuer).put("client_id", Canon.profileWire.clientId).put("htm", "POST").put("htu", endpoint)
            .put("iat", clock.instant().epochSecond).put("jti", B64.encodeToString(sha256(fresh("poa").toByteArray()).copyOf(16)))
            .put("ordinary_transaction_dpop_jkt", publicJwk(ordinary).thumbprint()).put("profile_id", Canon.profileId)
            .put("proof_of_age_replenishment_dpop_jkt", publicJwk(key).thumbprint()).put("run_id", boundRun)
            .put("scope", Canon.profileWire.proofOfAgeScope), key,
    )

    fun normalizedKa(target: KeyPair, nonce: String, wallet: WalletFixture): String {
        val status = JSON.createObjectNode().put("exp", Canon.statusExpiresAt.epochSecond).set("status",
            JSON.createObjectNode().set("status_list", JSON.createObjectNode().put("idx", 11)
                .put("uri", "https://status.bg-open-wallet.test/ka/v1/${Canon.runId}/list-1")))
        return signJcs(
            JSON.createObjectNode().put("alg", "ES256").put("typ", Canon.kaType)
                .set("x5c", JSON.createArrayNode().add(java.util.Base64.getEncoder().encodeToString(wallet.kaLeaf.encoded))),
            JSON.createObjectNode().set("attested_keys", JSON.createArrayNode().add(publicJwk(target).canonicalNode()))
                .put("certification", Canon.keyCertificationUri).put("exp", clock.instant().plusSeconds(900).epochSecond)
                .put("iat", clock.instant().epochSecond).set("key_storage", JSON.createArrayNode().add("iso_18045_high"))
                .set("key_storage_status", status).put("nonce", nonce)
                .set("user_authentication", JSON.createArrayNode().add("iso_18045_high")), wallet.kaLeafKey,
        )
    }

    fun credentialProof(target: KeyPair, nonce: String, ka: String, proofKey: KeyPair = target): String = signJcs(
        JSON.createObjectNode().put("alg", "ES256").set("jwk", publicJwk(target).canonicalNode())
            .put("key_attestation", ka).put("typ", Canon.credentialProofType),
        JSON.createObjectNode().put("aud", Canon.profileWire.issuer).put("iat", clock.instant().epochSecond).put("nonce", nonce), proofKey,
    )

    fun malformedCredentialBodyProof(target: KeyPair, nonce: String, ka: String): String = signJcs(
        JSON.createObjectNode().put("alg", "ES256").set("jwk", publicJwk(target).canonicalNode())
            .put("key_attestation", ka).put("typ", Canon.credentialProofType),
        JSON.createObjectNode().put("aud", Canon.profileWire.issuer).put("iat", clock.instant().epochSecond)
            .put("nonce", nonce).put("unexpected", "single-extra-field"), target,
    )

    fun malformedKaHeader(target: KeyPair, nonce: String, wallet: WalletFixture): String {
        val status = JSON.createObjectNode().put("exp", Canon.statusExpiresAt.epochSecond).set("status",
            JSON.createObjectNode().set("status_list", JSON.createObjectNode().put("idx", 11)
                .put("uri", "https://status.bg-open-wallet.test/ka/v1/${Canon.runId}/list-1")))
        return signJcs(
            JSON.createObjectNode().put("alg", "ES256").put("typ", Canon.kaType).put("unexpected", "single-extra-field")
                .set("x5c", JSON.createArrayNode().add(java.util.Base64.getEncoder().encodeToString(wallet.kaLeaf.encoded))),
            JSON.createObjectNode().set("attested_keys", JSON.createArrayNode().add(publicJwk(target).canonicalNode()))
                .put("certification", Canon.keyCertificationUri).put("exp", clock.instant().plusSeconds(900).epochSecond)
                .put("iat", clock.instant().epochSecond).put("key_storage", "iso_18045_high")
                .set("key_storage_status", status).put("nonce", nonce)
                .put("user_authentication", "iso_18045_high"), wallet.kaLeafKey,
        )
    }

    fun credentialCommand(
        flow: Flow,
        configurations: List<String>,
        target: KeyPair,
        nonce: String,
        dpop: String? = null,
        ka: String = normalizedKa(target, nonce, flow.wallet),
        proofKey: KeyPair = target,
    ): CredentialCommand {
        val endpoint = service.credentialEndpoint(Canon.runId)
        return CredentialCommand(Canon.runId, flow.issuanceId, endpoint, flow.accessToken,
            dpop ?: dpop(flow.ordinaryDpop, endpoint, flow.accessToken), configurations,
            credentialProof(target, nonce, ka, proofKey))
    }

    fun poaRefreshCommand(flow: Flow, dpopKey: KeyPair = flow.poaDpop): PoaRefreshCommand {
        val endpoint = service.oauthEndpoint(Canon.runId, "token")
        return PoaRefreshCommand(Canon.runId, endpoint, Canon.profileWire.clientId, flow.refreshToken, Canon.profileWire.proofOfAgeScope,
            flow.wia, wiaPop(flow.walletActivation.wiaPopKey, endpoint), dpop(dpopKey, endpoint))
    }

    fun corruptMdocSignerFingerprint() {
        val issuerField = PidIssuanceService::class.java.declaredFields.single { it.name == "mdocIssuer" }
        issuerField.trySetAccessible()
        val issuer = issuerField.get(service) as MdocIssuer
        val fingerprint = MdocIssuer::class.java.declaredFields.single { it.name == "signerFingerprint" }
        fingerprint.trySetAccessible()
        fingerprint.set(issuer, "0".repeat(64))
    }

    fun documentMaterial(): DocumentSignerMaterial = mdocMaterial

    fun constructUnavailableSigner(): Unit {
        val mismatchedKey = ecKey()
        MdocIssuer(DocumentSignerMaterial(
            deriveKeyVersionId("pid-mdoc-document-signer", mismatchedKey.public), document.activation, document.teardown,
            mismatchedKey, document.documentSigner.encoded, document.iaca.encoded, document.crl.encoded,
        ), clock)
    }

    private fun consentDecision(requestUri: String, ordinary: KeyPair, poa: KeyPair, proof: String): String = signJcs(
        JSON.createObjectNode().put("alg", "ES256").put("typ", Canon.consentType),
        JSON.createObjectNode().put("client_id", Canon.profileWire.clientId).put("decision", "GRANTED")
            .put("exp", clock.instant().plusSeconds(60).epochSecond).put("iat", clock.instant().epochSecond)
            .put("ordinary_dpop_jkt", publicJwk(ordinary).thumbprint()).put("par_proof_sha256", sha256Hex(proof.toByteArray(StandardCharsets.US_ASCII)))
            .put("poa_dpop_jkt", publicJwk(poa).thumbprint()).put("profile_id", Canon.profileId)
            .put("request_uri", requestUri).put("run_id", Canon.runId).put("scope", Canon.profileWire.proofOfAgeScope), consentKey,
    )

    private fun invalidationProof(predecessor: String, commit: String): String {
        val state = service.storeView(predecessor)
        fun digests(values: Set<String>) = JSON.createArrayNode().also { array -> values.sorted().forEach(array::add) }
        return signJcs(
            JSON.createObjectNode().put("alg", "ES256").put("typ", Canon.invalidationType),
            JSON.createObjectNode().put("committed", true).put("exp", clock.instant().plusSeconds(60).epochSecond)
                .put("iat", clock.instant().epochSecond).set("ka_sha256", digests(state.credentialKaDigests + state.poaKaDigests))
                .set("poa_material_sha256", digests(state.poaMaterialDigests)).put("predecessor_pair_reference", predecessor)
                .put("profile_id", Canon.profileId).put("run_id", Canon.runId).put("status_commit_reference", commit)
                .set("wia_sha256", digests(setOf(state.wiaDigest) + state.poaUsedWiaDigests)), invalidationKey,
        )
    }

    private fun canonicalRecord(issuanceId: String): CanonicalPidRecord {
        val claims = Canon.sourceClaims.toMutableMap()
        claims["personal_administrative_number"] = "SYN-${sha256Hex(issuanceId.toByteArray()).take(8)}"
        return CanonicalPidRecord(
            "SYN-${sha256Hex(issuanceId.toByteArray()).take(16)}", clock.instant().minusSeconds(60), document.activation,
            document.activation.plusSeconds(Canon.technicalValidityDays * 24 * 3600), "EXACT_MATCH", claims,
            claims.keys.associateWith { mapOf("source_field" to it, "source_record_version" to "1") },
        )
    }

    private fun fresh(prefix: String) = "$prefix-${sequence.incrementAndGet()}"

    fun foreignResignedWia(validWia: String): String {
        val parts = validWia.split('.')
        check(parts.size == 3)
        val foreign = leafChain(clock.instant(), "foreign-wallet-authority")
        val header = JSON.readTree(B64D.decode(parts[0])) as tools.jackson.databind.node.ObjectNode
        header.set("x5c", JSON.createArrayNode().add(java.util.Base64.getEncoder().encodeToString(foreign.leaf.encoded)))
        return signBytes(canonicalBytes(header), B64D.decode(parts[1]), foreign.leafKey)
    }

    fun parProbe(flow: Flow, issuanceId: String, wia: String): ParCommand {
        val ordinary = ecKey()
        val poa = ecKey()
        val endpoint = service.oauthEndpoint(Canon.runId, "par")
        val verifier = B64.encodeToString(sha256("verifier-$issuanceId".toByteArray()))
        return ParCommand(
            Canon.runId, issuanceId, endpoint, wia, wiaPop(flow.walletActivation.wiaPopKey, endpoint),
            publicJwk(ordinary).thumbprint(), publicJwk(poa).thumbprint(), poaDpop(poa, ordinary, endpoint),
            listOf(Canon.profileWire.mdocScope, Canon.profileWire.sdJwtScope, Canon.profileWire.proofOfAgeScope),
            clientId = Canon.profileWire.clientId, codeChallenge = sha256B64(verifier),
            redirectUri = Canon.profileWire.androidRedirectUri,
            stateValue = B64.encodeToString(sha256("state-$issuanceId".toByteArray())),
        )
    }
}

internal data class ReviewScreen(
    val issuer: String,
    val types: Set<String>,
    val attributes: Map<String, Any>,
    val expiresAt: java.time.Instant,
    val formatExpiries: Map<String, java.time.Instant>,
    val reviewed: Boolean,
    val confirmed: Boolean,
) {
    fun requireConfirmed(flow: Flow) {
        checkThat(reviewed, "PID activation bypassed the review step")
        checkThat(confirmed, "cancelled PID review reached activation")
        val decoded = decodeIssuedReview(flow)
        checkThat(types == decoded.types, "reviewed credential type set drifted from issued bytes")
        checkThat(issuer == decoded.issuer, "reviewed issuer drifted from issued bytes")
        checkThat(expiresAt == decoded.expiresAt, "reviewed expiry drifted from issued bytes")
        checkThat(formatExpiries == decoded.formatExpiries, "reviewed per-format expiries drifted from issued bytes")
        checkThat(equivalentClaims(attributes, decoded.attributes), "reviewed attributes differ from issued credentials")
    }

    companion object {
        fun from(flow: Flow): ReviewScreen {
            val decoded = decodeIssuedReview(flow)
            return ReviewScreen(
                decoded.issuer, decoded.types, decoded.attributes, decoded.expiresAt, decoded.formatExpiries, true, true,
            )
        }
    }
}

internal data class DecodedIssuedReview(
    val issuer: String,
    val types: Set<String>,
    val attributes: Map<String, Any>,
    val expiresAt: java.time.Instant,
    val formatExpiries: Map<String, java.time.Instant>,
)

private data class DecodedMdoc(
    val type: String,
    val attributes: Map<String, Any>,
    val expiresAt: java.time.Instant,
    val signer: X509Certificate,
)

private data class DecodedSdJwt(
    val issuer: String,
    val type: String,
    val attributes: Map<String, Any>,
    val expiresAt: java.time.Instant,
)

internal fun decodeIssuedReview(flow: Flow): DecodedIssuedReview {
    val mdoc = decodeMdoc(flow.issued.getValue(PidConfiguration.MDOC))
    val sd = decodeSdJwt(flow.issued.getValue(PidConfiguration.SD_JWT))
    checkThat(mdoc.attributes.keys == Canon.mdocWireNames.values.toSet(), "mdoc attribute inventory is not exact")
    checkThat(sd.attributes.keys == Canon.sdJwtWireNames.values.toSet(), "SD-JWT attribute inventory is not exact")
    val canonicalMdoc = Canon.mdocWireNames.mapValues { (_, wire) -> mdoc.attributes.getValue(wire) }
    val canonicalSd = Canon.sdJwtWireNames.mapValues { (_, wire) -> sd.attributes.getValue(wire) }
    checkThat(equivalentClaims(canonicalMdoc, canonicalSd), "issued mdoc and SD-JWT values differ")
    checkThat(mdoc.signer.subjectX500Principal != mdoc.signer.issuerX500Principal, "mdoc signer is not issuer-chained")
    val expiries = linkedMapOf(mdoc.type to mdoc.expiresAt, sd.type to sd.expiresAt)
    return DecodedIssuedReview(sd.issuer, setOf(mdoc.type, sd.type), canonicalMdoc, expiries.values.min(), expiries)
}

private fun decodeMdoc(credential: IssuedCredential): DecodedMdoc {
    val issuerSigned = CBORObject.DecodeFromBytes(credential.encoded.bytes())
    val cose = Message.DecodeFromBytes(issuerSigned["issuerAuth"].EncodeToBytes()) as Sign1Message
    val taggedMso = CBORObject.DecodeFromBytes(cose.GetContent())
    checkThat(taggedMso.HasMostOuterTag(24), "mdoc MSO is not tag-24 wrapped")
    val mso = CBORObject.DecodeFromBytes(taggedMso.GetByteString())
    val items = issuerSigned["nameSpaces"][Canon.mdocNamespace]
    val attributes = (0 until items.size()).associate { index ->
        val tagged = items[index]
        val item = CBORObject.DecodeFromBytes(tagged.GetByteString())
        item["elementIdentifier"].AsString() to cborValue(item["elementValue"])
    }
    val unprotected = issuerSigned["issuerAuth"].UntagOne()
    val certificateBytes = unprotected[1][CBORObject.FromObject(33)].GetByteString()
    val certificate = CertificateFactory.getInstance("X.509")
        .generateCertificate(certificateBytes.inputStream()) as X509Certificate
    return DecodedMdoc(
        mso["docType"].AsString(), attributes,
        java.time.Instant.parse(mso["validityInfo"]["validUntil"].AsString()), certificate,
    )
}

private fun cborValue(value: CBORObject): Any = when {
    value.type == com.upokecenter.cbor.CBORType.TextString -> value.AsString()
    value.type == com.upokecenter.cbor.CBORType.ByteString -> value.GetByteString()
    value.type == com.upokecenter.cbor.CBORType.Array -> (0 until value.size()).map { cborValue(value[it]) }
    value.type == com.upokecenter.cbor.CBORType.Map -> value.keys.associate { it.AsString() to cborValue(value[it]) }
    else -> value.ToObject(Any::class.java)
}

private fun decodeSdJwt(credential: IssuedCredential): DecodedSdJwt {
    val encoded = credential.encoded.bytes().toString(StandardCharsets.US_ASCII)
    val payload = decodeJwsPart(encoded.substringBefore('~'), 1)
    val attributes = encoded.split('~').drop(1).filter(String::isNotEmpty).associate { disclosure ->
        val row = JSON.readTree(B64D.decode(disclosure))
        row[1].asString() to jsonValue(row[2])
    }
    return DecodedSdJwt(
        payload["iss"].asString(), payload["vct"].asString(), attributes,
        java.time.Instant.ofEpochSecond(payload["exp"].longValue()),
    )
}

private fun jsonValue(value: tools.jackson.databind.JsonNode): Any = when {
    value.isString -> value.asString()
    value.isArray -> (0 until value.size()).map { index -> jsonValue(value[index]) }
    value.isObject -> value.properties().associate { it.key to jsonValue(it.value) }
    value.isNumber -> value.numberValue()
    value.isBoolean -> value.booleanValue()
    else -> error("unsupported issued JSON value")
}

private fun equivalentClaims(left: Map<String, Any>, right: Map<String, Any>): Boolean = left.keys == right.keys && left.all { (key, value) ->
    val rightValue = right[key]
    when {
        value is ByteArray && rightValue is String -> rightValue == "data:image/jpeg;base64,${java.util.Base64.getEncoder().encodeToString(value)}"
        value is ByteArray && rightValue is ByteArray -> value.contentEquals(rightValue)
        else -> value == rightValue
    }
}
