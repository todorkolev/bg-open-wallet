package bg.openwallet.pidprovider

import tools.jackson.databind.node.ObjectNode
import java.security.KeyPair
import java.security.SecureRandom
import java.time.Clock
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneOffset
import java.time.temporal.ChronoUnit

private const val MAX_STATUS_ALLOCATION_ATTEMPTS = 8
private const val EXTENDED_ACCESS_TOKEN_TTL_SECONDS = 900L
private const val EXTENDED_ACCESS_TOKEN_EPOCH = "1"
internal val EXTENDED_ACCESS_TOKEN_CLAIMS =
    setOf("aud", "cnf", "epoch_id", "exp", "iat", "iss", "jti", "profile_id", "run_id", "scope", "sub", "wia_sha256")
internal const val OAUTH_ARTIFACT_TTL_SECONDS = 300L

data class ParCommand(
    val runId: String,
    val issuanceId: String,
    val endpoint: String,
    val wia: String,
    val wiaPop: String,
    val dpopJkt: String,
    val poaDpopJkt: String,
    val poaDpopProof: String,
    val scopes: List<String>,
    val clientId: String = CanonicalPidProfile.clientId,
    val codeChallenge: String = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    val codeChallengeMethod: String = "S256",
    val redirectUri: String = CanonicalPidProfile.androidRedirectUri,
    val responseType: String = "code",
    val stateValue: String = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    val dpopProof: String? = null,
)
data class TokenCommand(
    val runId: String, val code: String, val endpoint: String, val wia: String, val wiaPop: String, val dpop: String,
    val codeVerifier: String, val clientId: String = CanonicalPidProfile.clientId,
    val redirectUri: String = CanonicalPidProfile.androidRedirectUri, val grantType: String = "authorization_code",
    val poaDpopProof: String = "",
)
data class CredentialCommand(
    val runId: String,
    val issuanceId: String,
    val endpoint: String,
    val accessToken: String,
    val dpop: String,
    val configurations: List<String>,
    val proof: String,
)
data class BatchCredentialCommand(
    val runId: String,
    val endpoint: String,
    val accessToken: String,
    val dpop: String,
    val clientAttestation: String,
    val configuration: PidConfiguration,
    val proofs: List<String>,
)
data class ActivationChallenge(val requestId: String, val challenge: String, val orderedPairDigest: String, val expiresAt: Instant)
data class ActivationCommand(val runId: String, val issuanceId: String, val endpoint: String, val idempotencyKey: String, val proofs: List<String>)
data class FlowMetrics(val par: Int, val token: Int, val nonce: Int, val mdocCredential: Int, val sdJwtCredential: Int)
data class ParResult(val issuanceId: String, val requestUri: String)

data class CanonicalPidDecision(
    val record: CanonicalPidRecord,
    val predecessorPairReference: String?,
    val reissuanceKind: ReissuanceKind = if (predecessorPairReference == null) ReissuanceKind.INITIAL else ReissuanceKind.ORDINARY_REISSUANCE,
    val lostUnitStatusCommitReference: String? = null,
    val lostUnitInvalidationProof: String? = null,
)
fun interface CanonicalPidSource { fun exactDecision(issuanceId: String): CanonicalPidDecision }

internal fun deriveAgeOver18(record: CanonicalPidRecord, issuanceInstant: Instant): PredicateValue {
    val birthDate = (record.claims["birth_date"] as? String)?.let { value ->
        runCatching { LocalDate.parse(value) }.getOrNull()
    } ?: return PredicateValue.UNKNOWN
    val issuanceDate = issuanceInstant.atZone(ZoneOffset.UTC).toLocalDate()
    if (birthDate.isAfter(issuanceDate)) return PredicateValue.UNKNOWN
    return if (!birthDate.plusYears(18).isAfter(issuanceDate)) PredicateValue.TRUE else PredicateValue.FALSE
}

data class AttestationProfile(
    val walletVersion: String,
    val walletCertificationUri: String,
    val keyCertificationUri: String,
    val wiaStatusUri: String,
    val kaStatusUri: String,
    val statusExpiresAt: Instant,
    val wiaStatusIndex: Int = 7,
    val kaStatusIndex: Int = 11,
)

const val ATTESTATION_STATUS_RETENTION_SECONDS = 31 * 24 * 60 * 60L

class PidIssuanceService(
    private val activeRunId: String,
    walletAuthority: java.security.PublicKey,
    private val pidSource: CanonicalPidSource,
    private val mdocIssuer: MdocIssuer,
    sdJwtIssuer: SdJwtIssuer,
    private val receiptKey: KeyPair,
    private val clock: Clock,
    private val store: PidStateStore = PidStateStore(MemoryPidPersistence()),
    private val attestationProfile: AttestationProfile = AttestationProfile(
        "synthetic-v1", CanonicalPidProfile.walletCertificationUri,
        CanonicalPidProfile.keyCertificationUri,
        CanonicalPidProfile.statusUri(CanonicalPidProfile.wiaStatusTemplate, activeRunId, "list-1"),
        CanonicalPidProfile.statusUri(CanonicalPidProfile.kaStatusTemplate, activeRunId, "list-1"), Instant.MAX,
    ),
    private val random: SecureRandom = SecureRandom(),
    private val statusIndexRandom: SecureRandom = random,
    private val poaGrantKey: KeyPair = receiptKey,
    private val poaTokenKey: KeyPair = receiptKey,
    private val walletCleanup: WalletCleanup,
    private val consentAuthority: PoaConsentAuthority,
    private val unitInvalidationAuthority: UnitInvalidationAuthority,
    private val poaReleaseDelay: java.time.Duration = java.time.Duration.ofMillis(CanonicalPidProfile.poaReleaseMinimumMillis),
    attestationSignerTrust: AttestationSignerTrust? = null,
    attestationStatusResolver: AttestationStatusResolver = unavailableAttestationStatus,
    private val plannedTeardown: Instant? = null,
    /** B-C2: extended (mDL/EHIC) scopes this authorization server may grant; empty keeps the CORE profile. */
    extendedScopes: Set<ExtendedCredentialScope> = emptySet(),
    private val redirectUris: Set<String> = pidRedirectUris(null),
    nationalBrowserSource: EAuthRegiXPidSource? = pidSource as? EAuthRegiXPidSource,
    private val epochTerminalizationKey: KeyPair? = null,
    private val issuerNonceTokens: IssuerNonceTokens? = null,
    private val standaloneMinimumKeyAssurance: PidKeyAssurance = PidKeyAssurance.HIGH,
    val publicOrigin: String = CanonicalPidProfile.credentialIssuer,
    private val minimumKeyAssurance: PidKeyAssurance = PidKeyAssurance.HIGH,
    private val standaloneMobileEnabled: Boolean = issuerNonceTokens != null,
    private val pidNonceCallback: IssuerNonceCallback? = null,
    private val requireDpopNonce: Boolean = false,
) {
    private val dpopNonces = LinkedHashMap<String, Instant>()
    internal val eAuthBrowser = nationalBrowserSource?.let { source ->
        source.saml?.let { EAuthBrowserFlow(it, source.idpSsoLocation, clock) }
    }
    private val extendedScopes: Set<ExtendedCredentialScope> = extendedScopes.toSet()
    private val teardownAt = plannedTeardown
        ?: attestationProfile.statusExpiresAt.minusSeconds(ATTESTATION_STATUS_RETENTION_SECONDS)
    private val admissionCutoff = RunAdmissionCutoff(clock, teardownAt)
    private val certificateVerifier = PidCertificateVerifier(
        attestationSignerTrust, attestationStatusResolver, poaTokenKey.public, clock, attestationProfile, store::replaySeen, publicOrigin, minimumKeyAssurance,
    )
    private val sdJwtIssuer = sdJwtIssuer.withPublicOrigin(publicOrigin)
    private val batchEngine: PidBatchIssuanceEngine by lazy {
        PidBatchIssuanceEngine(mdocIssuer, this.sdJwtIssuer, activeRunId, clock)
    }
    private var metrics = FlowMetrics(0, 0, 0, 0, 0)

    init {
        require(!standaloneMobileEnabled || issuerNonceTokens != null) { "Standalone mobile PID requires a nonce signer" }
        epochTerminalizationKey?.let { requireBoundSigningKey(it, it.public, FailureReason.SIGNER_UNAVAILABLE) }
        require(attestationProfile.statusExpiresAt.minusSeconds(ATTESTATION_STATUS_RETENTION_SECONDS) == teardownAt) {
            "BGOW_PID_ATTESTATION_STATUS_EXPIRES_AT must be 31 days after BGOW_PLANNED_TEARDOWN"
        }
        require(attestationSignerTrust == null || attestationSignerTrust.matchesIssuer(walletAuthority)) {
            "Attestation signer CA certificate must match the configured wallet authority key"
        }
        val signingKeys = listOf(receiptKey.public, poaGrantKey.public, poaTokenKey.public).map { it.encoded.copyOf() }
        require(signingKeys.indices.all { left -> (left + 1 until signingKeys.size).all { right ->
            !signingKeys[left].contentEquals(signingKeys[right])
        } }) { "PID activation, PoA grant and PoA access-token signers require distinct key material" }
    }

    @Synchronized fun par(command: ParCommand): ParResult {
        requireRun(command.runId)
        requireAdmissionOpen()
        if (command.endpoint != oauthEndpoint(command.runId, "par")) throw ProtocolFailure(FailureReason.WRONG_ENDPOINT)
        val grant = ScopeGrantPolicy.resolve(command.scopes, extendedScopes, standaloneMobileEnabled) ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        if (command.clientId != CanonicalPidProfile.clientId || command.codeChallengeMethod != "S256" ||
            command.responseType != "code" || command.redirectUri !in redirectUris ||
            !isCanonicalB64Octets(command.codeChallenge, 32) || !isCanonicalB64Octets(command.stateValue, 32)) throw ProtocolFailure(FailureReason.WRONG_BODY)
        val presentedJkt = command.dpopJkt.takeIf(String::isNotEmpty)
        if (presentedJkt != null && !isCanonicalB64Octets(presentedJkt, 32)) throw ProtocolFailure(FailureReason.WRONG_BODY)
        val dpop = command.dpopProof?.let {
            val now = clock.instant()
            Jose.verifyDpop(
                it, "POST", command.endpoint, now, presentedJkt, null, store::replaySeen,
                allowServerNonce = true,
                validateServerNonce = { presented -> validateServerDpopNonce(presented, now, resourceChallenge = false) },
            )
        }
        val dpopJkt = dpop?.keyThumbprint ?: presentedJkt ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        if (grant is ScopeGrant.Standalone) return parStandalone(command, grant.requestedScope, dpopJkt, dpop)
        if (command.poaDpopJkt.isEmpty() || command.poaDpopProof.isEmpty()) throw ProtocolFailure(FailureReason.WRONG_BODY)
        if (dpopJkt == command.poaDpopJkt) throw ProtocolFailure(FailureReason.KEY_REUSE)
        val wia = certificateVerifier.verifyWia(command.wia, command.runId)
        val popReservation = certificateVerifier.verifyWiaPop(command.wiaPop, wia.key, command.runId)
        val poaProof = certificateVerifier.verifyPoaDpop(command.poaDpopProof, command.endpoint, dpopJkt,
            command.poaDpopJkt, command.runId, command.clientId)
        val digest = sha256Hex(command.wia.toByteArray(Charsets.US_ASCII))
        val requestUri = "urn:ietf:params:oauth:request_uri:${randomB64(32)}"
        val transaction = Transaction(command.runId, command.issuanceId, command.wia,
            digest, wia.key.thumbprint(), dpopJkt, command.poaDpopJkt, command.clientId, command.redirectUri, command.stateValue,
            command.codeChallenge, requestUri, null, null, PairState.PROOFING_PENDING,
            poaParProofDigest = poaProof.digest, requestUriExpiresAt = clock.instant().plusSeconds(OAUTH_ARTIFACT_TTL_SECONDS))
        store.createWithWia(transaction, commitPremises(listOfNotNull(popReservation, poaProof.reservation, dpop), listOf(wia.validUntil))
            .copy(admissionCutoff = admissionCutoff))
        metrics = metrics.copy(par = metrics.par + 1)
        return ParResult(command.issuanceId, requestUri)
    }

    /**
     * B-C2: an extended (mDL/EHIC) PAR. It carries no proof-of-age material, but the WIA, its PoP and
     * the single-use WIA admission are enforced exactly as for the PID pair.
     */
    private fun parStandalone(command: ParCommand, scope: String, dpopJkt: String, dpop: ReplayReservation?): ParResult {
        if (command.poaDpopJkt.isNotEmpty() || command.poaDpopProof.isNotEmpty()) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
        val wia = certificateVerifier.verifyWia(command.wia, command.runId)
        val popReservation = certificateVerifier.verifyWiaPop(command.wiaPop, wia.key, command.runId)
        val digest = sha256Hex(command.wia.toByteArray(Charsets.US_ASCII))
        val requestUri = "urn:ietf:params:oauth:request_uri:${randomB64(32)}"
        val transaction = Transaction(command.runId, command.issuanceId, command.wia,
            digest, wia.key.thumbprint(), dpopJkt, "", command.clientId, command.redirectUri, command.stateValue,
            command.codeChallenge, requestUri, null, null, PairState.PROOFING_PENDING,
            requestUriExpiresAt = clock.instant().plusSeconds(OAUTH_ARTIFACT_TTL_SECONDS), grantedScope = scope)
        store.createWithWia(transaction, commitPremises(listOfNotNull(popReservation, dpop), listOf(wia.validUntil))
            .copy(admissionCutoff = admissionCutoff))
        metrics = metrics.copy(par = metrics.par + 1)
        return ParResult(command.issuanceId, requestUri)
    }

    fun authorize(runId: String, requestUri: String, clientId: String, consentDecision: String): Transaction {
        if (eAuthBrowser != null) throw ProtocolFailure(FailureReason.MATCHING_INSUFFICIENT)
        return completeAuthorization(runId, requestUri, clientId, consentDecision)
    }

    internal sealed interface BrowserAuthorization {
        data class Redirect(val transaction: Transaction) : BrowserAuthorization
        data class Consent(val challenge: String, val browserSecret: String, val runId: String) : BrowserAuthorization
    }

    internal fun authorizeCanonicalBrowser(runId: String, requestUri: String, clientId: String): BrowserAuthorization {
        if (eAuthBrowser != null) throw ProtocolFailure(FailureReason.MATCHING_INSUFFICIENT)
        return browserDecision(runId, requestUri, clientId, null)
    }

    internal fun beginEAuth(runId: String, requestUri: String, clientId: String, consentDecision: String?): EAuthBrowserFlow.Start {
        val browser = eAuthBrowser ?: throw ProtocolFailure(FailureReason.MATCHING_SOURCE_UNAVAILABLE)
        val transaction = checkAuthorization(runId, requestUri, clientId, consentDecision)
        return browser.start(transaction, consentDecision)
    }

    internal fun finishEAuth(relayState: String, browserSecret: String, response: String): BrowserAuthorization {
        val browser = eAuthBrowser ?: throw ProtocolFailure(FailureReason.MATCHING_SOURCE_UNAVAILABLE)
        val pending = browser.finish(relayState, browserSecret, response)
        return browserDecision(pending.runId, pending.requestUri, pending.clientId, pending.consent)
    }

    @Synchronized
    private fun browserDecision(runId: String, requestUri: String, clientId: String, consentDecision: String?): BrowserAuthorization {
        val transaction = checkAuthorization(runId, requestUri, clientId, consentDecision)
        if (consentDecision != null || transaction.grantedScope != null) {
            return BrowserAuthorization.Redirect(commitAuthorization(transaction))
        }
        val challenge = randomB64(32)
        val secret = randomB64(32)
        transaction.browserConsentChallengeDigest = sha256Hex(challenge.toByteArray(Charsets.US_ASCII))
        transaction.browserConsentSecretDigest = sha256Hex(secret.toByteArray(Charsets.US_ASCII))
        transaction.browserConsentRevision = transaction.revision + 1
        store.save(transaction, premises = authorizationPremises(transaction))
        return BrowserAuthorization.Consent(challenge, secret, runId)
    }

    @Synchronized
    internal fun finishBrowserConsent(runId: String, challenge: String, browserSecret: String): Transaction {
        requireRun(runId)
        if (!isCanonicalB64Octets(challenge, 32) || !isCanonicalB64Octets(browserSecret, 32)) throw ProtocolFailure(FailureReason.WRONG_BODY)
        requireAdmissionOpen()
        val digest = sha256Hex(challenge.toByteArray(Charsets.US_ASCII))
        val transaction = store.findByConsentChallenge(digest) ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        val secretDigest = sha256Hex(browserSecret.toByteArray(Charsets.US_ASCII))
        if (transaction.runId != runId || transaction.state != PairState.PROOFING_PENDING ||
            transaction.browserConsentRevision != transaction.revision || transaction.browserConsentChallengeDigest != digest ||
            !java.security.MessageDigest.isEqual(secretDigest.toByteArray(Charsets.US_ASCII),
                transaction.browserConsentSecretDigest.orEmpty().toByteArray(Charsets.US_ASCII))
        ) throw ProtocolFailure(FailureReason.WRONG_BODY)
        transaction.poaConsentDecisionDigest = sha256Hex(Jcs.encode(JSON.createObjectNode()
            .put("decision", "GRANTED").put("profile_id", CanonicalPidProfile.profileId)
            .put("scope", CanonicalPidProfile.proofOfAgeScope).put("run_id", runId)
            .put("request_uri", transaction.requestUri).put("client_id", transaction.clientId)
            .put("ordinary_dpop_jkt", transaction.dpopJkt).put("poa_dpop_jkt", transaction.poaDpopJkt)
            .put("par_proof_sha256", transaction.poaParProofDigest).put("challenge", challenge)))
        return commitAuthorization(transaction)
    }

    private fun checkAuthorization(runId: String, requestUri: String, clientId: String, consentDecision: String?): Transaction {
        requireRun(runId)
        requireAdmissionOpen()
        val transaction = store.findByRequestUri(requestUri) ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        if (transaction.state != PairState.PROOFING_PENDING) throw ProtocolFailure(FailureReason.CONFLICT)
        requireArtifactUnexpired(transaction.requestUriExpiresAt)
        if (transaction.requestUri != requestUri || transaction.clientId != clientId) throw ProtocolFailure(FailureReason.WRONG_BODY)
        if (transaction.grantedScope != null) {
            if (!consentDecision.isNullOrEmpty() || !allowsStandaloneScope(transaction.grantedScope)) {
                throw ProtocolFailure(FailureReason.WRONG_BODY)
            }
        } else {
            if (transaction.dpopJkt == transaction.poaDpopJkt || transaction.poaParProofDigest.isEmpty()) {
                throw ProtocolFailure(FailureReason.CONFLICT)
            }
            if (consentDecision != null) {
                transaction.poaConsentDecisionDigest = consentAuthority.verify(consentDecision, PoaConsentExpectation(
                    runId, requestUri, clientId, transaction.dpopJkt, transaction.poaDpopJkt, transaction.poaParProofDigest))
            }
        }
        return transaction
    }

    @Synchronized
    private fun completeAuthorization(runId: String, requestUri: String, clientId: String, consentDecision: String): Transaction =
        commitAuthorization(checkAuthorization(runId, requestUri, clientId, consentDecision))

    private fun authorizationPremises(transaction: Transaction): CommitPremises {
        val requestExpiry = requireArtifactUnexpired(transaction.requestUriExpiresAt)
        return CommitPremises(clock.instant(), minOf(requestExpiry, teardownAt),
            PersistenceOutcome.ARTIFACT_EXPIRED, clock = clock)
    }

    private fun commitAuthorization(transaction: Transaction): Transaction {
        val premises = authorizationPremises(transaction)
        transaction.browserConsentChallengeDigest = null
        transaction.browserConsentSecretDigest = null
        transaction.browserConsentRevision = null
        transaction.authorizationCode = randomB64(32)
        transaction.authorizationCodeExpiresAt = clock.instant().plusSeconds(OAUTH_ARTIFACT_TTL_SECONDS)
        transaction.authorizationCodeCommitment = authorizationCodeCommitment(transaction, transaction.authorizationCode!!)
        transaction.state = PairState.SOURCE_PENDING
        val response = transaction.deepCopy()
        store.save(transaction, premises = premises)
        return response
    }

    fun token(command: TokenCommand): TokenResult {
        val source = pidSource
        if (source !is CrossBorderPidSource) return synchronized(this) {
            val admission = admitToken(command)
            issueToken(admission, source.exactDecision(admission.transaction.issuanceId))
        }

        val admission = synchronized(this) { admitToken(command) }
        val transaction = admission.transaction
        val matched = source.exactDecision(transaction, clock)
        return synchronized(this) {
            val current = store.load(transaction.issuanceId)
            if (current?.revision != transaction.revision || current.state != PairState.SOURCE_PENDING) {
                throw ProtocolFailure(FailureReason.CONFLICT)
            }
            if (!clock.instant().isBefore(matched.validUntil)) throw ProtocolFailure(FailureReason.MATCHING_STALE)
            val wia = certificateVerifier.verifyWia(transaction.wia, transaction.runId)
            issueToken(admission.copy(wiaValidUntil = minOf(admission.wiaValidUntil, wia.validUntil)),
                matched.decision, matched.validUntil)
        }
    }

    private data class TokenAdmission(
        val transaction: Transaction,
        val replayReservations: List<ReplayReservation>,
        val wiaValidUntil: Instant,
        val admittedAt: Instant,
    )

    private fun admitToken(command: TokenCommand): TokenAdmission {
        requireRun(command.runId)
        requireAdmissionOpen()
        if (command.endpoint != oauthEndpoint(command.runId, "token")) throw ProtocolFailure(FailureReason.WRONG_ENDPOINT)
        val transaction = store.findByCode(command.code) ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        if (transaction.state != PairState.SOURCE_PENDING) throw ProtocolFailure(FailureReason.CONFLICT)
        if (transaction.authorizationCode != command.code) throw ProtocolFailure(FailureReason.WRONG_BODY)
        requireArtifactUnexpired(transaction.authorizationCodeExpiresAt)
        val commitment = transaction.authorizationCodeCommitment ?: throw ProtocolFailure(FailureReason.CONFLICT)
        if (commitment != authorizationCodeCommitment(transaction, command.code)) throw ProtocolFailure(FailureReason.CONFLICT)
        if (command.clientId != transaction.clientId || command.redirectUri != transaction.redirectUri || command.grantType != "authorization_code") throw ProtocolFailure(FailureReason.WRONG_BODY)
        if (command.wia != transaction.wia) throw ProtocolFailure(FailureReason.WRONG_KEY)
        if (sha256B64(command.codeVerifier) != transaction.codeChallenge) throw ProtocolFailure(FailureReason.WRONG_BODY)
        val wia = certificateVerifier.verifyWia(command.wia, command.runId)
        val popReservation = certificateVerifier.verifyWiaPop(command.wiaPop, wia.key, command.runId)
        val tokenNow = clock.instant()
        val dpopReservation = Jose.verifyDpop(
            command.dpop, "POST", command.endpoint, tokenNow, transaction.dpopJkt, null, store::replaySeen,
            allowServerNonce = true,
            validateServerNonce = { presented -> validateServerDpopNonce(presented, tokenNow, resourceChallenge = false) },
        )
        if (transaction.grantedScope != null) {
            if (command.poaDpopProof.isNotEmpty() || !allowsStandaloneScope(transaction.grantedScope)) {
                throw ProtocolFailure(FailureReason.WRONG_BODY)
            }
            return TokenAdmission(transaction, listOf(popReservation, dpopReservation), wia.validUntil, clock.instant())
        }
        if (transaction.poaParProofDigest.isEmpty()) throw ProtocolFailure(FailureReason.CONFLICT)
        val poaDpopReservation = certificateVerifier.verifyPoaDpop(command.poaDpopProof, command.endpoint, transaction.dpopJkt,
            transaction.poaDpopJkt, transaction.runId, transaction.clientId).reservation
        return TokenAdmission(transaction, listOf(popReservation, dpopReservation, poaDpopReservation),
            wia.validUntil, clock.instant())
    }

    private fun issueToken(
        admission: TokenAdmission,
        sourceDecision: CanonicalPidDecision,
        matchingValidUntil: Instant? = null,
    ): TokenResult {
        requireAdmissionOpen()
        val transaction = admission.transaction
        val codeExpiry = requireArtifactUnexpired(transaction.authorizationCodeExpiresAt)
        validateRecord(sourceDecision.record)
        if (transaction.grantedScope == PID_MDOC_BATCH_SCOPE) {
            return issueStandalonePidToken(admission, sourceDecision, codeExpiry, matchingValidUntil)
        }
        if (transaction.grantedScope != null) return issueExtendedToken(admission, sourceDecision, codeExpiry, matchingValidUntil)
        val ageOver18 = deriveAgeOver18(sourceDecision.record, admission.admittedAt)
        if ((sourceDecision.predecessorPairReference == null) != (sourceDecision.reissuanceKind == ReissuanceKind.INITIAL)) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
        var lostUnitEvidence: UnitInvalidationEvidence? = null
        val predecessorGuard = sourceDecision.predecessorPairReference?.let { predecessor ->
            val snapshot = store.load(predecessor) ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
            if (snapshot.grantedScope != null) throw ProtocolFailure(FailureReason.WRONG_BODY)
            when (sourceDecision.reissuanceKind) {
                ReissuanceKind.ORDINARY_REISSUANCE -> if (snapshot.state != PairState.ACTIVE || snapshot.pairStatus != PairStatus.VALID) {
                    throw ProtocolFailure(FailureReason.WRONG_BODY)
                }
                ReissuanceKind.LOST_UNIT_REPLACEMENT -> {
                    val statusCommit = sourceDecision.lostUnitStatusCommitReference
                        ?: throw ProtocolFailure(FailureReason.PENDING)
                    if (snapshot.state != PairState.REVOKED || snapshot.pairStatus != PairStatus.INVALID ||
                        snapshot.statusDecisionCommit != statusCommit) throw ProtocolFailure(FailureReason.PENDING)
                    val proof = sourceDecision.lostUnitInvalidationProof ?: throw ProtocolFailure(FailureReason.PENDING)
                    lostUnitEvidence = unitInvalidationAuthority.verify(proof, UnitInvalidationExpectation(
                        transaction.runId, predecessor, statusCommit,
                        setOf(snapshot.wiaDigest) + snapshot.poaUsedWiaDigests,
                        snapshot.credentialKaDigests + snapshot.poaKaDigests,
                        snapshot.poaMaterialDigests))
                }
                ReissuanceKind.INITIAL -> throw ProtocolFailure(FailureReason.WRONG_BODY)
            }
            snapshot
        }
        val token = randomB64(32)
        val refreshToken = randomB64(32)
        val expiry = clock.instant().plusSeconds(900)
        transaction.accessToken = token
        transaction.accessTokenExpiresAt = expiry
        transaction.record = sourceDecision.record
        transaction.poaAgeOver18 = ageOver18
        transaction.poaPredicateValidUntil = minOf(sourceDecision.record.validUntil, teardownAt)
        transaction.predecessor = sourceDecision.predecessorPairReference
        transaction.reissuanceKind = sourceDecision.reissuanceKind
        transaction.unitInvalidationEvidenceDigest = lostUnitEvidence?.artifactDigest
        transaction.poaFamilyState = PoaFamilyState.INACTIVE
        transaction.poaCurrentRefreshTokenSha256 = sha256Hex(refreshToken.toByteArray(Charsets.US_ASCII))
        transaction.poaUsedWiaDigests.add(transaction.wiaDigest)
        transaction.poaRefreshAbsoluteExpiry = teardownAt
        transaction.state = PairState.READY_TO_ISSUE
        transaction.authorizationCode = null
        transaction.authorizationCodeExpiresAt = null
        val premises = commitPremises(admission.replayReservations,
            listOfNotNull(admission.wiaValidUntil, sourceDecision.record.validUntil, lostUnitEvidence?.validUntil, matchingValidUntil, teardownAt))
        val boundedPremises = if (codeExpiry <= checkNotNull(premises.validUntil)) {
            premises.copy(validUntil = codeExpiry, expiryOutcome = PersistenceOutcome.ARTIFACT_EXPIRED)
        } else premises
        store.save(transaction, listOfNotNull(predecessorGuard), boundedPremises)
        metrics = metrics.copy(token = metrics.token + 1)
        return TokenResult(token, expiry, refreshToken, issuanceId = transaction.issuanceId)
    }

    private fun issueStandalonePidToken(
        admission: TokenAdmission, sourceDecision: CanonicalPidDecision, codeExpiry: Instant, matchingValidUntil: Instant?,
    ): TokenResult {
        val transaction = admission.transaction
        val now = clock.instant()
        val expiresAt = minOf(now.plusSeconds(900), teardownAt)
        val token = randomB64(32)
        transaction.accessToken = token
        transaction.accessTokenExpiresAt = expiresAt
        transaction.record = sourceDecision.record
        transaction.state = PairState.READY_TO_ISSUE
        transaction.authorizationCode = null
        transaction.authorizationCodeExpiresAt = null
        transaction.authorizationCodeCommitment = null
        val premises = commitPremises(admission.replayReservations,
            listOfNotNull(admission.wiaValidUntil, sourceDecision.record.validUntil, matchingValidUntil, teardownAt))
        store.save(transaction, premises = if (codeExpiry <= checkNotNull(premises.validUntil)) {
            premises.copy(validUntil = codeExpiry, expiryOutcome = PersistenceOutcome.ARTIFACT_EXPIRED)
        } else premises)
        metrics = metrics.copy(token = metrics.token + 1)
        return TokenResult(token, expiresAt, "", PID_MDOC_BATCH_SCOPE, java.time.Duration.between(now, expiresAt).seconds)
    }

    /**
     * B-C2: mints the DPoP-bound extended access token redeemed at the attestation provider's
     * `/mdl-credential` or `/ehic-credential`. It is a compact JWS under the PoA access-token key with
     * the claim set the attestation provider verifies exactly (`sub` distinguishes it from a PoA token,
     * whose claim set has no subject). The PID saga never stores it as its access token, so every PID
     * credential, batch and activation endpoint refuses it, and no identity record is retained.
     */
    private fun issueExtendedToken(
        admission: TokenAdmission,
        sourceDecision: CanonicalPidDecision,
        codeExpiry: Instant,
        matchingValidUntil: Instant?,
    ): TokenResult {
        val transaction = admission.transaction
        val scope = requireExtendedScope(transaction)
        val now = clock.instant()
        val expiresAt = minOf(now.plusSeconds(EXTENDED_ACCESS_TOKEN_TTL_SECONDS), teardownAt, admission.wiaValidUntil)
            .truncatedTo(ChronoUnit.SECONDS)
        if (!now.isBefore(expiresAt)) throw ProtocolFailure(FailureReason.EXPIRED)
        val subject = sourceDecision.record.sourceId
        if (subject.isBlank()) throw ProtocolFailure(FailureReason.WRONG_BODY)
        val payload = JSON.createObjectNode().set("aud", JSON.createArrayNode().add("SVC-ATTEST").add("SVC-PID"))
            .set("cnf", JSON.createObjectNode().put("jkt", transaction.dpopJkt))
            .put("epoch_id", EXTENDED_ACCESS_TOKEN_EPOCH).put("exp", expiresAt.epochSecond).put("iat", now.epochSecond)
            .put("iss", publicOrigin).put("jti", randomB64(16))
            .put("profile_id", CanonicalPidProfile.poaProfileId).put("run_id", transaction.runId)
            .put("scope", scope.wire).put("sub", subject).put("wia_sha256", transaction.wiaDigest)
        if (payload.propertyNames().toSet() != EXTENDED_ACCESS_TOKEN_CLAIMS) throw ProtocolFailure(FailureReason.WRONG_BODY)
        val header = JSON.createObjectNode().put("alg", "ES256")
            .put("kid", deriveKeyVersionId(CanonicalPidProfile.poaAccessTokenKeyId, poaTokenKey.public))
            .put("typ", CanonicalPidProfile.poaAccessTokenType)
        val token = Jose.sign(header, payload, poaTokenKey, CanonicalPidProfile.poaAccessTokenKeyId)
        // The grant is consumed: the saga becomes terminal with no PID access token, record or PoA family.
        transaction.state = PairState.CANCELLED
        transaction.authorizationCode = null
        transaction.authorizationCodeExpiresAt = null
        transaction.authorizationCodeCommitment = null
        val premises = commitPremises(admission.replayReservations,
            listOfNotNull(admission.wiaValidUntil, sourceDecision.record.validUntil, matchingValidUntil, teardownAt))
        val boundedPremises = if (codeExpiry <= checkNotNull(premises.validUntil)) {
            premises.copy(validUntil = codeExpiry, expiryOutcome = PersistenceOutcome.ARTIFACT_EXPIRED)
        } else premises
        store.save(transaction, premises = boundedPremises)
        metrics = metrics.copy(token = metrics.token + 1)
        return TokenResult(token, expiresAt, "", transaction.grantedScope, java.time.Duration.between(now, expiresAt).seconds)
    }

    /** PID credential endpoints only ever resolve canonical PID-pair sagas; an extended grant is refused. */
    private fun pidAccessTokenSaga(accessToken: String): Transaction? =
        store.findByAccessToken(accessToken)?.takeIf { it.grantedScope == null }

    private fun allowsStandaloneScope(scope: String?): Boolean =
        (scope == PID_MDOC_BATCH_SCOPE && standaloneMobileEnabled) ||
            scope?.let(ExtendedCredentialScope::fromWire) in extendedScopes

    private fun requireExtendedScope(transaction: Transaction): ExtendedCredentialScope =
        transaction.grantedScope?.let(ExtendedCredentialScope::fromWire) ?: throw ProtocolFailure(FailureReason.CONFLICT)

    fun nonce(runId: String, sourceIp: String? = null): NonceResult {
        val result = allocateNonce(runId, sourceIp)
        if (pidNonceCallback != null) {
            try {
                pidNonceCallback.registerPid(runId, result, clock.instant())
            } catch (failure: Exception) {
                val interrupted = Thread.interrupted()
                try {
                    store.releaseUnusedNonce(result.nonce)
                } catch (secondary: Exception) {
                    failure.addSuppressed(secondary)
                } finally {
                    if (interrupted) Thread.currentThread().interrupt()
                }
                throw failure
            }
        }
        return result
    }

    fun signedNonce(runId: String, sourceIp: String? = null): NonceResult {
        val signer = issuerNonceTokens?.takeIf { standaloneMobileEnabled } ?: throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
        val result = allocateNonce(runId, sourceIp, signer)
        try {
            signer.register(result.nonce, clock.instant())
        } catch (failure: Exception) {
            val interrupted = Thread.interrupted()
            try {
                store.releaseUnusedNonce(result.nonce)
            } catch (secondary: Exception) {
                failure.addSuppressed(secondary)
            } finally {
                if (interrupted) Thread.currentThread().interrupt()
            }
            throw failure
        }
        return result
    }

    @Synchronized private fun allocateNonce(runId: String, sourceIp: String?, signer: IssuerNonceTokens? = null): NonceResult {
        requireRun(runId)
        requireAdmissionOpen()
        val now = clock.instant()
        val expiry = now.plusSeconds(300)
        val id = randomB64(if (signer == null) 32 else 16)
        val nonce = signer?.issue(publicOrigin, id, now, expiry) ?: id
        store.createNonce(NonceState(nonce, expiry, sourceIp = normalizedNonceSource(sourceIp)), admissionCutoff)
        metrics = metrics.copy(nonce = metrics.nonce + 1)
        val dpopNonce = if (signer == null) issueServerDpopNonce(now) else null
        return NonceResult(nonce, expiry, dpopNonce = dpopNonce, issuedAt = now)
    }

    private fun issueServerDpopNonce(now: Instant = clock.instant()): String = synchronized(dpopNonces) {
        val iterator = dpopNonces.entries.iterator()
        while (iterator.hasNext()) {
            if (!now.isBefore(iterator.next().value)) iterator.remove()
        }
        while (dpopNonces.size >= 4096) {
            val eldest = dpopNonces.entries.iterator()
            if (eldest.hasNext()) {
                eldest.next()
                eldest.remove()
            }
        }
        val value = randomB64(32)
        dpopNonces[value] = now.plusSeconds(300)
        value
    }

    private fun validateServerDpopNonce(presented: String?, now: Instant, resourceChallenge: Boolean) {
        if (presented == null) {
            if (requireDpopNonce) {
                throw DpopNonceChallengeException(issueServerDpopNonce(now), resourceChallenge)
            }
            return
        }
        if (!isCanonicalB64Octets(presented, 32)) {
            throw DpopNonceChallengeException(issueServerDpopNonce(now), resourceChallenge)
        }
        val valid = synchronized(dpopNonces) {
            val iterator = dpopNonces.entries.iterator()
            while (iterator.hasNext()) {
                if (!now.isBefore(iterator.next().value)) iterator.remove()
            }
            val expiry = dpopNonces.remove(presented)
            expiry != null && now.isBefore(expiry)
        }
        if (!valid) {
            throw DpopNonceChallengeException(issueServerDpopNonce(now), resourceChallenge)
        }
    }

    @Synchronized fun credential(command: CredentialCommand): IssuedCredential {
        requireAdmissionOpen()
        val transaction = pidAccessTokenSaga(command.accessToken) ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        if (transaction.state != PairState.READY_TO_ISSUE) throw ProtocolFailure(FailureReason.PENDING)
        val dpopReservation = authenticateCredentialCaller(transaction, command.endpoint, "POST", command.accessToken, command.dpop)
        val issued = try {
            requireRun(command.runId)
            if (command.endpoint != credentialEndpoint(command.runId)) throw ProtocolFailure(FailureReason.WRONG_ENDPOINT)
            if (transaction.issuanceId != command.issuanceId) throw ProtocolFailure(FailureReason.WRONG_BODY)
            if (!clock.instant().isBefore(transaction.accessTokenExpiresAt)) {
                rejectUnissued(transaction)
                throw ProtocolFailure(FailureReason.WRONG_TIME)
            }
            val wia = certificateVerifier.verifyWia(transaction.wia, transaction.runId)
            issueCredential(command, transaction, dpopReservation, wia)
        } catch (failure: Exception) {
            // The first invalid nonce already committed its restart against this revision.
            if (failure !is ProtocolFailure || failure.reason != FailureReason.INVALID_NONCE) store.rejectPartial(transaction)
            throw failure
        }
        return issued ?: throw ProtocolFailure(FailureReason.PENDING)
    }

    @Synchronized fun refreshPoa(command: PoaRefreshCommand): PoaTokenResult {
        requireRun(command.runId)
        if (!clock.instant().isBefore(teardownAt)) {
            purgeAtTeardown()
            throw ProtocolFailure(FailureReason.EXPIRED)
        }
        if (command.endpoint != oauthEndpoint(command.runId, "token")) throw ProtocolFailure(FailureReason.WRONG_ENDPOINT)
        if (command.clientId != CanonicalPidProfile.clientId || command.scope != CanonicalPidProfile.proofOfAgeScope) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
        val suppliedDigest = sha256Hex(command.refreshToken.toByteArray(Charsets.US_ASCII))
        val transaction = store.findByPoaRefreshTokenDigest(suppliedDigest) ?: throw ProtocolFailure(FailureReason.WRONG_BODY, "invalid_grant")
        val now = clock.instant()
        val teardown = teardownAt
        val absoluteExpiry = transaction.poaRefreshAbsoluteExpiry ?: throw ProtocolFailure(FailureReason.CONFLICT)
        if (!now.isBefore(teardown) || !now.isBefore(absoluteExpiry) || !transaction.hasActivePoaAuthorization()) {
            throw ProtocolFailure(FailureReason.EXPIRED)
        }
        val wia = try {
            certificateVerifier.verifyWia(command.wia, command.runId)
        } catch (failure: ProtocolFailure) {
            if (failure.reason == FailureReason.WRONG_TIME) throw ProtocolFailure(failure.reason, "invalid_client")
            throw failure
        }
        val pop = certificateVerifier.verifyWiaPop(command.wiaPop, wia.key, command.runId)
        val dpop = try {
            Jose.verifyDpop(command.dpop, "POST", command.endpoint, clock.instant(), transaction.poaDpopJkt, null, store::replaySeen)
        } catch (failure: ProtocolFailure) {
            // RFC 9449 §5: invalid DPoP proofs at the token endpoint MUST return 400 invalid_dpop_proof;
            // a valid DPoP proof whose key does not match the bound refresh token returns 400 invalid_grant.
            val errorCode = if (failure.reason == FailureReason.WRONG_JKT) "invalid_grant" else "invalid_dpop_proof"
            throw ProtocolFailure(failure.reason, errorCode)
        }
        val replay = transaction.poaPreviousRefreshTokenSha256 == suppliedDigest
        val epoch = if (replay) transaction.poaEpoch else transaction.poaEpoch + 1
        val epochWiaDigest = sha256Hex(command.wia.toByteArray(Charsets.US_ASCII))
        val bindingNode = JSON.createObjectNode().put("dpop_jkt", transaction.poaDpopJkt)
            .put("prior_refresh_token_sha256", suppliedDigest).put("profile_id", CanonicalPidProfile.poaProfileId)
            .put("run_id", command.runId).put("server_resolved_epoch_id", epoch)
            .put("wia_sha256", epochWiaDigest)
        val binding = sha256Hex(Jcs.encode(bindingNode))
        if (replay) {
            if (transaction.poaRotationBinding != binding) {
                transaction.revokePoaAuthorization()
                store.save(transaction, premises = commitPremises(listOf(pop, dpop), listOf(wia.validUntil)))
                throw ProtocolFailure(FailureReason.CONFLICT)
            }
            val accessExpiry = transaction.poaAccessTokenExpiresAt?.truncatedTo(ChronoUnit.SECONDS)
                ?: throw ProtocolFailure(FailureReason.CONFLICT)
            // The access token's 15-minute lifetime also bounds the 24-hour retry window.
            val retryExpiry = minOf(accessExpiry, absoluteExpiry, teardown, wia.validUntil,
                transaction.poaEpochWiaExpiresAt ?: wia.artifactExpiresAt,
                transaction.poaEpochKaExpiresAt ?: Instant.MAX)
            if (!clock.instant().isBefore(retryExpiry)) throw ProtocolFailure(FailureReason.EXPIRED)
            val body = transaction.poaRotationResponse ?: throw ProtocolFailure(FailureReason.CONFLICT)
            val accessToken = transaction.poaAccessToken ?: throw ProtocolFailure(FailureReason.CONFLICT)
            store.save(transaction, premises = commitPremises(listOf(pop, dpop), listOf(retryExpiry)))
            return PoaTokenResult(accessToken, "", accessExpiry, ExactBytes(body.bytes()), retryExpiry)
        }
        if (transaction.poaCurrentRefreshTokenSha256 != suppliedDigest) throw ProtocolFailure(FailureReason.CONFLICT)
        val exhaustedAt = transaction.poaRestartExhaustedAt
        if (exhaustedAt != null &&
            exhaustedAt.atZone(java.time.ZoneOffset.UTC).toLocalDate() == now.atZone(java.time.ZoneOffset.UTC).toLocalDate()
        ) {
            throw ProtocolFailure(FailureReason.CONFLICT)
        }
        if (epochWiaDigest in transaction.poaUsedWiaDigests) {
            transaction.revokePoaAuthorization()
            store.save(transaction, premises = commitPremises(listOf(pop, dpop), listOf(wia.validUntil)))
            throw ProtocolFailure(FailureReason.WIA_REUSE)
        }
        val successor = randomB64(32)
        val expiresAt = minOf(now.plusSeconds(900), teardown).truncatedTo(ChronoUnit.SECONDS)
        if (!now.isBefore(expiresAt)) throw ProtocolFailure(FailureReason.EXPIRED)
        val accessPayload = JSON.createObjectNode().set("aud", JSON.createArrayNode().add("SVC-ATTEST").add("SVC-PID"))
            .set("cnf", JSON.createObjectNode().put("jkt", transaction.poaDpopJkt))
            .put("epoch_id", epoch.toString()).put("exp", expiresAt.epochSecond).put("iat", now.epochSecond)
            .put("iss", publicOrigin).put("jti", randomB64(16))
            .put("profile_id", CanonicalPidProfile.poaProfileId).put("run_id", command.runId)
            .put("scope", CanonicalPidProfile.proofOfAgeScope)
        if (accessPayload.propertyNames().toSet() != CanonicalPidProfile.poaAccessTokenClaims) throw ProtocolFailure(FailureReason.WRONG_BODY)
        val accessHeader = JSON.createObjectNode().put("alg", "ES256")
            .put("kid", deriveKeyVersionId(CanonicalPidProfile.poaAccessTokenKeyId, poaTokenKey.public))
            .put("typ", CanonicalPidProfile.poaAccessTokenType)
        val accessToken = Jose.sign(accessHeader, accessPayload, poaTokenKey, CanonicalPidProfile.poaAccessTokenKeyId)
        val responseInner = JSON.writeValueAsBytes(linkedMapOf(
            "access_token" to accessToken,
            "token_type" to "DPoP",
            "expires_in" to java.time.Duration.between(now, expiresAt).seconds,
            "refresh_token" to successor,
            "scope" to CanonicalPidProfile.proofOfAgeScope,
        ))
        val padded = BgowPad.encode(responseInner, CanonicalPidProfile.poaRefreshResponseBytes, random)
        transaction.poaPreviousRefreshTokenSha256 = suppliedDigest
        transaction.poaCurrentRefreshTokenSha256 = sha256Hex(successor.toByteArray(Charsets.US_ASCII))
        transaction.poaEpoch = epoch
        if (transaction.poaRestartPending) {
            transaction.poaRestartPending = false
            transaction.poaRestartActive = true
        } else {
            transaction.poaRestartActive = false
            transaction.poaRestartExhaustedAt = null
        }
        transaction.poaRotationBinding = binding
        transaction.poaRotationResponse = ExactBytes(padded.bytes())
        transaction.poaAccessToken = accessToken
        transaction.poaAccessTokenSha256 = sha256Hex(accessToken.toByteArray(Charsets.US_ASCII))
        transaction.poaAccessTokenExpiresAt = expiresAt
        transaction.poaEpochWiaDigest = epochWiaDigest
        transaction.poaEpochWiaExpiresAt = wia.artifactExpiresAt
        transaction.poaUsedWiaDigests.add(epochWiaDigest)
        transaction.poaEpochKaExpiresAt = null
        transaction.poaGrantBinding = null; transaction.poaGrantResponse = null; transaction.poaGrantJti = null
        transaction.poaCleanupCommandDigest = null; transaction.poaCleanupReceiptDigest = null
        store.save(transaction, premises = commitPremises(listOf(pop, dpop), listOf(wia.validUntil, absoluteExpiry, expiresAt)))
        return PoaTokenResult(accessToken, successor, expiresAt, ExactBytes(padded.bytes()), minOf(wia.validUntil, absoluteExpiry, expiresAt))
    }

    @Synchronized fun grantPoa(command: PoaGrantCommand): PoaGrantResult {
        requireRun(command.runId)
        if (!clock.instant().isBefore(teardownAt)) {
            purgeAtTeardown()
            throw ProtocolFailure(FailureReason.EXPIRED)
        }
        if (command.endpoint != poaGrantEndpoint(command.runId)) throw ProtocolFailure(FailureReason.WRONG_ENDPOINT)
        val transaction = store.findByPoaAccessToken(command.accessToken) ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        val accessExpiry = certificateVerifier.verifyPoaAccessToken(command.accessToken, transaction)
        val dpop = Jose.verifyDpop(command.dpop, "POST", command.endpoint, clock.instant(), transaction.poaDpopJkt,
            command.accessToken, store::replaySeen)
        if (!clock.instant().isBefore(teardownAt)) {
            purgeAtTeardown()
            throw ProtocolFailure(FailureReason.EXPIRED)
        }
        if (!clock.instant().isBefore(accessExpiry)) {
            throw ProtocolFailure(FailureReason.EXPIRED)
        }
        val request = BgowPad.decodeJcs(command.exactPaddedRequest, CanonicalPidProfile.poaGrantRequestBytes)
        Jose.exact(request, setOf("issuance_request_id", "ka_compact_jwt", "ordered_target_public_keys", "profile_id", "run_id", "wia_compact_jwt"), FailureReason.WRONG_BODY)
        val requestId = request["issuance_request_id"].requireText(FailureReason.WRONG_BODY)
        val wiaCompact = request["wia_compact_jwt"].requireText(FailureReason.WRONG_BODY)
        val kaCompact = request["ka_compact_jwt"].requireText(FailureReason.WRONG_BODY)
        if (request["profile_id"].requireText(FailureReason.WRONG_BODY) != CanonicalPidProfile.poaProfileId ||
            request["run_id"].requireText(FailureReason.WRONG_BODY) != command.runId ||
            !isCanonicalB64Octets(requestId, 16)) throw ProtocolFailure(FailureReason.WRONG_BODY)
        val wiaDigest = sha256Hex(wiaCompact.toByteArray(Charsets.US_ASCII))
        if (wiaDigest != transaction.poaEpochWiaDigest) throw ProtocolFailure(FailureReason.WRONG_KEY)
        val keyNodes = request["ordered_target_public_keys"]
        if (!keyNodes.isArray || keyNodes.size() != 30) throw ProtocolFailure(FailureReason.WRONG_BODY)
        val keys = (0 until keyNodes.size()).map { index ->
            val key = keyNodes[index] as? ObjectNode ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
            Jose.exact(key, setOf("crv", "kty", "x", "y"), FailureReason.WRONG_BODY)
            if (key.any { !it.isString }) throw ProtocolFailure(FailureReason.WRONG_BODY)
            val parsed = try {
                PublicJwk.from(key)
            } catch (_: IllegalArgumentException) {
                throw ProtocolFailure(FailureReason.WRONG_BODY)
            }
            if (parsed.crv != "P-256") throw ProtocolFailure(FailureReason.WRONG_KEY)
            parsed.publicKey()
            parsed
        }
        val keyThumbprints = keys.map(PublicJwk::thumbprint)
        val kaDigest = sha256Hex(kaCompact.toByteArray(Charsets.US_ASCII))
        val keySetDigest = poaTargetKeySetDigest(keys)
        val bindingNode = JSON.createObjectNode().put("issuance_request_id", requestId)
            .put("ka_sha256", kaDigest).put("ordered_target_key_set_sha256", keySetDigest)
            .put("profile_id", CanonicalPidProfile.poaProfileId).put("run_id", command.runId).put("wia_sha256", wiaDigest)
        val binding = sha256Hex(Jcs.encode(bindingNode))
        if (transaction.poaGrantBinding != null && transaction.poaGrantJti == null) {
            if (transaction.poaGrantBinding != binding) throw ProtocolFailure(FailureReason.CONFLICT)
            if (transaction.poaCleanupCommandDigest == null) throw ProtocolFailure(FailureReason.CONFLICT)
            val pendingCleanup = transaction.poaFamilyState == PoaFamilyState.REVOKED_PENDING_CLEANUP
            val response = transaction.poaGrantResponse
            if (!pendingCleanup && (transaction.poaCleanupReceiptDigest == null || response == null)) {
                throw ProtocolFailure(FailureReason.PENDING)
            }
            val expires = transaction.poaGrantExpiresAt ?: throw ProtocolFailure(FailureReason.CONFLICT)
            val retryExpiry = minOf(accessExpiry, expires, teardownAt,
                transaction.poaEpochWiaExpiresAt ?: throw ProtocolFailure(FailureReason.CONFLICT),
                transaction.poaEpochKaExpiresAt ?: throw ProtocolFailure(FailureReason.CONFLICT))
            if (!clock.instant().isBefore(retryExpiry)) throw ProtocolFailure(FailureReason.EXPIRED)
            // Cleanup itself may have invalidated these attestations before its receipt was delivered.
            store.save(transaction, premises = commitPremises(listOf(dpop), listOf(retryExpiry)))
            if (pendingCleanup) return finishPoaCleanup(transaction, requestId, wiaDigest, kaDigest, retryExpiry)
            return PoaGrantResult(ExactBytes(checkNotNull(response).bytes()), false, retryExpiry)
        }
        val wia = certificateVerifier.verifyWia(wiaCompact, command.runId)
        val reservedRoleKeys = setOf(transaction.poaDpopJkt, transaction.dpopJkt, transaction.wiaJkt, wia.key.thumbprint())
        if (keyThumbprints.distinct().size != 30 || keyThumbprints.any { it in reservedRoleKeys }) {
            throw ProtocolFailure(FailureReason.WRONG_KEY)
        }
        val ka = certificateVerifier.verifyPoaKa(kaCompact, command.runId, keys)
        if (!transaction.hasActivePoaAuthorization() || transaction.poaAccessToken != command.accessToken) {
            throw ProtocolFailure(FailureReason.CONFLICT)
        }
        val predicateValidUntil = transaction.poaPredicateValidUntil ?: throw ProtocolFailure(FailureReason.CONFLICT)
        if (transaction.poaGrantBinding != null) {
            if (transaction.poaGrantBinding != binding) throw ProtocolFailure(FailureReason.CONFLICT)
            val expires = transaction.poaGrantExpiresAt ?: throw ProtocolFailure(FailureReason.CONFLICT)
            val retryExpiry = minOf(accessExpiry, wia.validUntil, ka.validUntil, expires, teardownAt, predicateValidUntil)
            if (!clock.instant().isBefore(retryExpiry)) throw ProtocolFailure(FailureReason.EXPIRED)
            val response = transaction.poaGrantResponse ?: throw ProtocolFailure(FailureReason.PENDING)
            store.save(transaction, premises = commitPremises(listOf(dpop), listOf(retryExpiry)))
            return PoaGrantResult(ExactBytes(response.bytes()), true, retryExpiry)
        }
        if (keyThumbprints.any(transaction.poaUsedTargetKeys::contains)) throw ProtocolFailure(FailureReason.WRONG_KEY)
        transaction.poaEpochKaExpiresAt = ka.artifactExpiresAt
        val predicateValue = transaction.poaAgeOver18 ?: throw ProtocolFailure(FailureReason.CONFLICT)
        if (!clock.instant().isBefore(predicateValidUntil)) throw ProtocolFailure(FailureReason.EXPIRED)
        val predicateEvidenceDigest = localPredicateEvidenceDigest(transaction, predicateValue)
        return run {
            val bindingDeadline = minOf(accessExpiry, wia.validUntil, ka.validUntil, predicateValidUntil, teardownAt)
            val premises = commitPremises(listOf(dpop), listOf(bindingDeadline))
            transaction.poaGrantBinding = binding
            if (predicateValue == PredicateValue.TRUE) {
                val now = clock.instant()
                val reference = randomB64(16)
                val jti = poaGrantTokenBinding(command.accessToken, reference)
                transaction.poaPredicateEvidenceBinding = predicateEvidenceBinding(predicateEvidenceDigest,
                    requestId, reference, jti, "GRANTED")
                val payload = JSON.createObjectNode().put("aud", "SVC-ATTEST").put("derivation_reference", reference)
                    .put("domain", CanonicalPidProfile.poaGrantDomain).put("exp", now.plusSeconds(300).epochSecond)
                    .put("iat", now.epochSecond).put("iss", publicOrigin)
                    .put("issuance_request_id", requestId).put("jti", jti)
                    .put("ka_sha256", kaDigest).put("ordered_target_key_set_sha256", keySetDigest)
                    .put("predicate", "age_over_18").put("profile_id", CanonicalPidProfile.poaProfileId)
                    .put("run_id", command.runId).put("value", true).put("wia_sha256", wiaDigest)
                if (payload.propertyNames().toSet() != CanonicalPidProfile.poaGrantClaims) {
                    throw ProtocolFailure(FailureReason.WRONG_BODY)
                }
                val header = JSON.createObjectNode().put("alg", "ES256")
                    .put("kid", deriveKeyVersionId(CanonicalPidProfile.poaGrantKeyId, poaGrantKey.public))
                    .put("typ", CanonicalPidProfile.poaGrantType)
                val compact = Jose.sign(header, payload, poaGrantKey, CanonicalPidProfile.poaGrantKeyId)
                val response = BgowPad.encode(Jcs.encode(JSON.createObjectNode().put("derivation_grant", compact)),
                    CanonicalPidProfile.poaGrantResponseBytes, random)
                transaction.poaGrantJti = jti; transaction.poaGrantResponse = ExactBytes(response.bytes())
                transaction.poaUsedTargetKeys.addAll(keyThumbprints)
                transaction.poaKaDigests.add(kaDigest)
                transaction.poaMaterialDigests.add(keySetDigest)
                val grantExpiry = Instant.ofEpochSecond(payload["exp"].asLong())
                transaction.poaGrantExpiresAt = grantExpiry
                store.save(transaction, premises = premises)
                PoaGrantResult(ExactBytes(response.bytes()), true, minOf(bindingDeadline, grantExpiry))
            } else {
                transaction.poaPredicateEvidenceBinding = predicateEvidenceBinding(predicateEvidenceDigest,
                    requestId, null, null, "PREDICATE_NOT_SATISFIED")
                val cleanupNode = JSON.createObjectNode().put("issuance_id", transaction.issuanceId).put("ka_sha256", kaDigest)
                    .put("run_id", command.runId).put("wia_sha256", wiaDigest)
                transaction.poaCleanupCommandDigest = sha256Hex(Jcs.encode(cleanupNode))
                transaction.poaFamilyState = PoaFamilyState.REVOKED_PENDING_CLEANUP
                transaction.poaGrantExpiresAt = minOf(clock.instant().plusSeconds(24 * 60 * 60), teardownAt)
                store.save(transaction, premises = premises)
                finishPoaCleanup(store.load(transaction.issuanceId) ?: throw ProtocolFailure(FailureReason.CONFLICT),
                    requestId, wiaDigest, kaDigest, bindingDeadline)
            }
        }
    }

    private fun localPredicateEvidenceDigest(transaction: Transaction, value: PredicateValue): String = sha256Hex(Jcs.encode(
        JSON.createObjectNode().put("issuance_id", transaction.issuanceId).put("predicate", "age_over_18")
            .put("profile_id", CanonicalPidProfile.profileId).put("run_id", transaction.runId).put("value", value.name),
    ))

    private fun finishPoaCleanup(
        transaction: Transaction, requestId: String, wiaDigest: String, kaDigest: String, releaseDeadline: Instant,
    ): PoaGrantResult {
        val commandDigest = transaction.poaCleanupCommandDigest ?: throw ProtocolFailure(FailureReason.CONFLICT)
        val receipt = walletCleanup.commit(WalletCleanupCommand(commandDigest, transaction.runId, transaction.issuanceId, wiaDigest, kaDigest))
        if (!receipt.committed || receipt.commandDigest != commandDigest) throw ProtocolFailure(FailureReason.AMBIGUOUS_FAILURE)
        val response = BgowPad.encode(Jcs.encode(JSON.createObjectNode().put("issuance_request_id", requestId)
            .put("outcome", "PREDICATE_NOT_SATISFIED")), CanonicalPidProfile.poaGrantResponseBytes, random)
        transaction.poaCleanupReceiptDigest = sha256Hex(Jcs.encode(JSON.createObjectNode().put("command_digest", receipt.commandDigest).put("committed", true)))
        transaction.poaFamilyState = PoaFamilyState.REVOKED
        transaction.poaAccessToken = null
        transaction.poaRotationResponse = null
        transaction.poaGrantResponse = ExactBytes(response.bytes())
        store.save(transaction, premises = CommitPremises(clock.instant(), transaction.poaGrantExpiresAt))
        return PoaGrantResult(ExactBytes(response.bytes()), false, releaseDeadline)
    }

    private fun predicateEvidenceBinding(evidenceDigest: String, requestId: String, reference: String?, jti: String?, outcome: String): String {
        val binding = JSON.createObjectNode().put("evidence_sha256", evidenceDigest).put("issuance_request_id", requestId)
            .put("outcome", outcome)
        reference?.let { binding.put("derivation_reference", it) }
        jti?.let { binding.put("jti", it) }
        return sha256Hex(Jcs.encode(binding))
    }

    /**
     * Authenticates a transport-rejected Credential request before applying the same partial-pair
     * compensation as the ordinary service path. An unknown token or invalid DPoP cannot mutate a saga.
     */
    @Synchronized fun rejectCredentialRequest(
        runId: String?,
        endpoint: String,
        method: String,
        accessToken: String,
        dpop: String,
        reason: FailureReason,
    ): Nothing {
        val transaction = pidAccessTokenSaga(accessToken) ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        authenticateCredentialCaller(transaction, endpoint, method, accessToken, dpop)
        store.rejectPartial(transaction)
        runId?.let(::requireRun)
        if (endpoint != credentialEndpoint(transaction.runId)) throw ProtocolFailure(FailureReason.WRONG_ENDPOINT)
        if (!clock.instant().isBefore(transaction.accessTokenExpiresAt)) throw ProtocolFailure(FailureReason.WRONG_TIME)
        throw ProtocolFailure(reason)
    }

    private fun authenticateCredentialCaller(
        transaction: Transaction,
        endpoint: String,
        method: String,
        accessToken: String,
        dpop: String,
    ): ReplayReservation {
        if (accessToken != transaction.accessToken) throw ProtocolFailure(FailureReason.WRONG_ATH)
        val now = clock.instant()
        val canonicalEndpoint = credentialEndpoint(transaction.runId)
        return try {
            Jose.verifyDpop(
                dpop, method, endpoint, now, transaction.dpopJkt, accessToken, store::replaySeen,
                allowServerNonce = true,
                validateServerNonce = { presented -> validateServerDpopNonce(presented, now, resourceChallenge = true) },
            )
        } catch (failure: ProtocolFailure) {
            if (failure.reason != FailureReason.WRONG_ENDPOINT || endpoint == canonicalEndpoint) throw failure
            Jose.verifyDpop(
                dpop, method, canonicalEndpoint, now, transaction.dpopJkt, accessToken, store::replaySeen,
                allowServerNonce = true,
                validateServerNonce = { presented -> validateServerDpopNonce(presented, now, resourceChallenge = true) },
            )
        }
    }

    private fun issueCredential(
        command: CredentialCommand,
        transaction: Transaction,
        dpopReservation: ReplayReservation,
        wia: PidCertificateVerifier.VerifiedWia,
    ): IssuedCredential? {
        if (command.configurations.size != 1) throw ProtocolFailure(FailureReason.MIXED_BATCH)
        val configuration = configuration(command.configurations.single())
        val expected = if (transaction.issued.isEmpty()) PidConfiguration.MDOC else PidConfiguration.SD_JWT
        if (configuration != expected) throw ProtocolFailure(FailureReason.WRONG_ORDER)
        val proof = certificateVerifier.verifyCredentialProof(command.proof, transaction.runId)
        val targetJkt = proof.key.thumbprint()
        if (transaction.restartTargetJkt != null && transaction.restartTargetJkt != targetJkt) throw ProtocolFailure(FailureReason.WRONG_KEY)
        if (targetJkt in transaction.usedTargetKeys ||
            targetJkt == transaction.wiaJkt || targetJkt == transaction.dpopJkt || targetJkt == transaction.poaDpopJkt) {
            rejectUnissued(transaction)
            throw ProtocolFailure(FailureReason.KEY_REUSE)
        }
        val artifactDigests = setOf(proof.kaDigest, proof.proofDigest, "KEY:$targetJkt")
        val nonceState = try {
            store.requireCredentialReady(proof.nonce, artifactDigests)
        } catch (failure: ProtocolFailure) {
            when (failure.reason) {
                FailureReason.INVALID_NONCE -> invalidNonce(transaction.deepCopy(), targetJkt, proof.nonce, artifactDigests, dpopReservation)
                FailureReason.KEY_REUSE -> rejectUnissued(transaction)
                else -> Unit
            }
            throw failure
        }
        if (!clock.instant().isBefore(nonceState.expiresAt)) {
            invalidNonce(transaction.deepCopy(), targetJkt, proof.nonce, artifactDigests, dpopReservation)
        }
        val record = transaction.record ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        repeat(MAX_STATUS_ALLOCATION_ATTEMPTS) {
            val allocation = store.reserveStatus(transaction, configuration, statusIndexRandom)
            val statusRef = StatusReference(allocation.index, allocation.listUri)
            val issuedAt = clock.instant()
            val encoded = when (configuration) {
                PidConfiguration.MDOC -> mdocIssuer.issue(record, proof.key, statusRef, issuedAt)
                PidConfiguration.SD_JWT -> sdJwtIssuer.issue(record, proof.key, statusRef, issuedAt)
            }
            val issued = IssuedCredential(configuration, targetJkt, statusRef, encoded)
            val next = transaction.deepCopy().apply {
                this.issued[configuration] = issued
                targetKeys[configuration] = proof.key
                usedTargetKeys.add(targetJkt)
                credentialKaDigests.add(proof.kaDigest)
                restartTargetJkt = null
                if (this.issued.size == 2) {
                    state = PairState.ISSUED_PENDING_ACTIVATION
                    activation = ActivationChallenge(randomB64(16), randomB64(32), orderedPairDigest(this), clock.instant().plusSeconds(300))
                }
            }
            val committed = try {
                store.commitCredential(next, proof.nonce, artifactDigests,
                    commitPremises(listOf(dpopReservation), listOfNotNull(next.accessTokenExpiresAt, wia.validUntil, proof.validUntil, teardownAt)),
                    allocation)
            } catch (failure: ProtocolFailure) {
                when (failure.reason) {
                    FailureReason.INVALID_NONCE -> invalidNonce(transaction.deepCopy(), targetJkt, proof.nonce, artifactDigests, dpopReservation)
                    FailureReason.KEY_REUSE, FailureReason.WRONG_TIME -> rejectUnissued(transaction)
                    else -> Unit
                }
                throw failure
            }
            if (committed) {
                metrics = when (configuration) {
                    PidConfiguration.MDOC -> metrics.copy(mdocCredential = metrics.mdocCredential + 1)
                    PidConfiguration.SD_JWT -> metrics.copy(sdJwtCredential = metrics.sdJwtCredential + 1)
                }
                return copyCredential(issued)
            }
        }
        return null // The exact reservation could not be committed. The request can be retried.
    }

    @Synchronized fun activationChallenge(issuanceId: String): ActivationChallenge =
        get(issuanceId).activation?.copy() ?: throw ProtocolFailure(FailureReason.PENDING)

    @Synchronized fun activate(command: ActivationCommand): ActivationResult {
        requireRun(command.runId)
        if (command.endpoint != activationEndpoint(command.runId)) throw ProtocolFailure(FailureReason.WRONG_ENDPOINT)
        if (command.proofs.size != 2) throw ProtocolFailure(FailureReason.PARTIAL_ACTIVATION)
        val transaction = get(command.issuanceId)
        val binding = activationRequestDigest(command)
        val prior = store.receipt(command.idempotencyKey)
        if (transaction.state in setOf(PairState.CREATED, PairState.PROOFING_PENDING, PairState.SOURCE_PENDING, PairState.READY_TO_ISSUE)) {
            throw ProtocolFailure(FailureReason.PENDING)
        }
        if (transaction.state !in setOf(PairState.ISSUED_PENDING_ACTIVATION, PairState.ACTIVE)) throw ProtocolFailure(FailureReason.CONFLICT)
        val challenge = transaction.activation ?: throw ProtocolFailure(FailureReason.PENDING)
        val expectedKeys = listOf(transaction.issued.getValue(PidConfiguration.MDOC).targetJkt,
            transaction.issued.getValue(PidConfiguration.SD_JWT).targetJkt)
        var exactPayload: ByteArray? = null
        command.proofs.forEachIndexed { index, compact ->
            val jws = Jose.decodeProjectWire(compact)
            Jose.exact(jws.header, setOf("alg", "kid", "typ"), FailureReason.WRONG_HEADER)
            if (jws.header["alg"].requireText(FailureReason.WRONG_HEADER) != "ES256" ||
                jws.header["typ"].requireText(FailureReason.WRONG_HEADER) != CanonicalPidProfile.activationProofType) {
                throw ProtocolFailure(FailureReason.WRONG_HEADER)
            }
            if (jws.header["kid"].requireText(FailureReason.WRONG_KEY) != expectedKeys[index]) throw ProtocolFailure(FailureReason.WRONG_KEY)
            val proofJwk = transaction.targetKeys.getValue(if (index == 0) PidConfiguration.MDOC else PidConfiguration.SD_JWT)
            Jose.verify(jws, proofJwk.publicKey())
            certificateVerifier.verifyActivationPayload(jws.payload, transaction, challenge)
            val bytes = jws.payloadBytes()
            if (exactPayload?.contentEquals(bytes) == false) throw ProtocolFailure(FailureReason.WRONG_BODY)
            exactPayload = bytes.copyOf()
        }
        if (prior != null) {
            if (prior.issuanceId != transaction.issuanceId || prior.requestDigest != binding) throw ProtocolFailure(FailureReason.CONFLICT)
            if (transaction.activationBinding != binding || transaction.receipt?.receipt != prior.result.receipt) throw ProtocolFailure(FailureReason.CONFLICT)
            if (!clock.instant().isBefore(prior.result.expiresAt)) throw ProtocolFailure(FailureReason.EXPIRED)
            return prior.result.copy(idempotent = true)
        }
        val now = clock.instant()
        if (!now.isBefore(challenge.expiresAt)) throw ProtocolFailure(FailureReason.EXPIRED)
        requireAdmissionOpen()
        if (transaction.state != PairState.ISSUED_PENDING_ACTIVATION) throw ProtocolFailure(FailureReason.CONFLICT)
        val activatedAt = now.truncatedTo(java.time.temporal.ChronoUnit.SECONDS)
        val statusCommit = when (transaction.reissuanceKind) {
            ReissuanceKind.INITIAL -> CanonicalPidProfile.initialStatusOutboxReference
            ReissuanceKind.ORDINARY_REISSUANCE -> randomB64(16)
            ReissuanceKind.LOST_UNIT_REPLACEMENT -> transaction.predecessor?.let(::get)?.statusDecisionCommit
                ?: throw ProtocolFailure(FailureReason.PENDING)
        }
        val predecessorDisposition = if (transaction.predecessor == null) CanonicalPidProfile.initialPredecessorDisposition else "INVALID_BOTH_FORMATS"
        val activationKind = when (transaction.reissuanceKind) {
            ReissuanceKind.INITIAL -> CanonicalPidProfile.initialActivationKind
            ReissuanceKind.ORDINARY_REISSUANCE -> CanonicalPidProfile.ordinaryReissuanceKind
            ReissuanceKind.LOST_UNIT_REPLACEMENT -> CanonicalPidProfile.lostUnitReplacementKind
        }
        val proofDigests = JSON.createArrayNode().add(sha256Hex(command.proofs[0].toByteArray(Charsets.US_ASCII)))
            .add(sha256Hex(command.proofs[1].toByteArray(Charsets.US_ASCII)))
        val receiptPayload = JSON.createObjectNode().put("domain", CanonicalPidProfile.activationReceiptDomain)
            .put("profile_id", CanonicalPidProfile.profileId).put("run_id", command.runId)
            .put("issuance_transaction_id", transaction.issuanceId).put("activation_request_id", challenge.requestId)
            .put("activation_challenge", challenge.challenge).put("activation_kind", activationKind)
            .put("predecessor_pair_reference", transaction.predecessor ?: CanonicalPidProfile.initialStatusOutboxReference)
            .put("ordered_pair_digest", challenge.orderedPairDigest).set("ordered_proof_digests", proofDigests)
            .put("predecessor_disposition", predecessorDisposition)
            .put("predecessor_status_outbox_commit_reference", statusCommit).put("activated_at", activatedAt.toString())
            .put("expires_at", activatedAt.plusSeconds(24 * 60 * 60).toString())
        val receiptHeader = JSON.createObjectNode().put("alg", "ES256")
            .put("kid", deriveKeyVersionId(CanonicalPidProfile.activationReceiptKeyId, receiptKey.public))
            .put("typ", CanonicalPidProfile.activationReceiptType)
        val receipt = Jose.sign(receiptHeader, receiptPayload, receiptKey, CanonicalPidProfile.activationReceiptKeyId)
        val result = ActivationResult(receipt, activatedAt, activatedAt.plusSeconds(24 * 60 * 60), false)
        transaction.receipt = result
        transaction.activationBinding = binding
        transaction.predecessorDisposition = predecessorDisposition
        transaction.statusOutboxCommit = statusCommit
        transaction.state = PairState.ACTIVE
        transaction.pairStatus = PairStatus.VALID
        transaction.poaFamilyState = PoaFamilyState.ACTIVE
        val predecessor = transaction.predecessor?.let { predecessorId ->
            get(predecessorId).also { priorTransaction ->
                when (transaction.reissuanceKind) {
                    ReissuanceKind.ORDINARY_REISSUANCE -> {
                        if (priorTransaction.state != PairState.ACTIVE || priorTransaction.pairStatus != PairStatus.VALID) {
                            throw ProtocolFailure(FailureReason.CONFLICT)
                        }
                        priorTransaction.state = PairState.REVOKED
                        priorTransaction.pairStatus = PairStatus.INVALID
                        priorTransaction.statusDecisionCommit = statusCommit
                        priorTransaction.statusOutboxCommit = statusCommit
                    }
                    ReissuanceKind.LOST_UNIT_REPLACEMENT -> if (priorTransaction.state != PairState.REVOKED ||
                        priorTransaction.pairStatus != PairStatus.INVALID) throw ProtocolFailure(FailureReason.CONFLICT)
                    ReissuanceKind.INITIAL -> throw ProtocolFailure(FailureReason.CONFLICT)
                }
                priorTransaction.revokePoaAuthorization()
            }
        }
        store.activateAtomically(transaction, predecessor, command.idempotencyKey, binding, result,
            CommitPremises(clock.instant(), minOf(challenge.expiresAt, teardownAt), PersistenceOutcome.CHALLENGE_EXPIRED))
        return result
    }

    @Synchronized fun ambiguousFailure(issuanceId: String): Nothing {
        val transaction = get(issuanceId)
        store.rejectPartial(transaction)
        rejectUnissued(transaction)
        throw ProtocolFailure(FailureReason.AMBIGUOUS_FAILURE)
    }

    @Synchronized fun view(issuanceId: String): PairView {
        val transaction = get(issuanceId)
        val formats = if (transaction.grantedScope == PID_MDOC_BATCH_SCOPE) transaction.batchIssuedFormats.toSet()
            else transaction.issued.keys.toSet()
        return PairView(transaction.issuanceId, transaction.state, formats,
            transaction.state == PairState.ACTIVE && transaction.pairStatus == PairStatus.VALID,
            transaction.predecessorDisposition, transaction.statusOutboxCommit, transaction.pairStatus, transaction.reissuanceKind)
    }

    @Synchronized fun decideStatus(issuanceId: String, target: PairStatus, commitReference: String): PairView {
        val transaction = get(issuanceId)
        // Completed standalone batches created before activation was part of the batch commit.
        val legacyStandalone = transaction.state == PairState.READY_TO_ISSUE &&
            transaction.grantedScope == PID_MDOC_BATCH_SCOPE && PidConfiguration.MDOC in transaction.batchIssuedFormats
        if (!legacyStandalone && transaction.state !in setOf(PairState.ACTIVE, PairState.REVOKED)) {
            throw ProtocolFailure(FailureReason.PENDING)
        }
        if (legacyStandalone) transaction.state = PairState.ACTIVE
        if (transaction.pairStatus == PairStatus.INVALID && target != PairStatus.INVALID) throw ProtocolFailure(FailureReason.CONFLICT)
        if (transaction.statusDecisionCommit == commitReference) {
            if (transaction.pairStatus != target) throw ProtocolFailure(FailureReason.CONFLICT)
            return view(issuanceId)
        }
        transaction.pairStatus = target
        transaction.statusDecisionCommit = commitReference
        transaction.statusOutboxCommit = commitReference
        if (target != PairStatus.VALID) {
            transaction.revokePoaAuthorization()
        }
        if (target == PairStatus.INVALID) {
            transaction.state = PairState.REVOKED
        }
        store.commitStatusDecision(transaction, commitReference, target, CommitPremises(clock.instant()))
        return view(issuanceId)
    }

    @Synchronized fun purgeAtTeardown(): Int {
        val confirmedTeardown = plannedTeardown ?: return 0
        if (clock.instant().isBefore(confirmedTeardown)) return 0
        return store.purgeIdentityMaterial()
    }

    @Synchronized fun metrics(): FlowMetrics = metrics.copy()

    fun issueBatchCredential(command: BatchCredentialCommand): PidBatchResponse {
        // H-4: Authenticate runId, endpoint, accessToken, DPoP, clientAttestation, pairStatus,
        // quota, and batch size BEFORE parsing or verifying any proof JWTs or Key Attestations.
        requireAdmissionOpen()
        requireRun(command.runId)
        if (command.endpoint != batchCredentialEndpoint(command.runId)) {
            throw ProtocolFailure(FailureReason.WRONG_ENDPOINT)
        }
        val now = clock.instant()
        val transaction = store.findByAccessToken(command.accessToken)?.takeIf {
            it.grantedScope == null || (it.grantedScope == PID_MDOC_BATCH_SCOPE && standaloneMobileEnabled)
        } ?: throw ProtocolFailure(FailureReason.WRONG_ATH)
        if (!now.isBefore(transaction.accessTokenExpiresAt)) {
            throw ProtocolFailure(FailureReason.WRONG_ATH)
        }
        val dpopReservation = try {
            Jose.verifyDpop(
                command.dpop,
                "POST",
                command.endpoint,
                now,
                transaction.dpopJkt,
                command.accessToken,
                store::replaySeen,
                allowServerNonce = true,
                validateServerNonce = { presented -> validateServerDpopNonce(presented, now, resourceChallenge = true) },
            )
        } catch (failure: ProtocolFailure) {
            throw ProtocolFailure(FailureReason.WRONG_JKT)
        }
        if (command.clientAttestation != transaction.wia) throw ProtocolFailure(FailureReason.WRONG_KEY)
        val wia = certificateVerifier.verifyWia(command.clientAttestation, command.runId)
        // M5: batch instances extend an already activated pair only. READY_TO_ISSUE has not yet passed the
        // atomic pair-activation step (both formats issued and status reserved), so it must not mint batches.
        val standalone = transaction.grantedScope == PID_MDOC_BATCH_SCOPE
        if (standalone && command.configuration != PidConfiguration.MDOC) throw ProtocolFailure(FailureReason.WRONG_BODY)
        val requiredState = if (standalone) PairState.READY_TO_ISSUE else PairState.ACTIVE
        if (transaction.state != requiredState) {
            throw ProtocolFailure(
                if (transaction.state == PairState.REJECTED || transaction.state == PairState.REVOKED) {
                    FailureReason.CONFLICT
                } else {
                    FailureReason.PENDING
                },
            )
        }
        // H-3: Block batch issuance for SUSPENDED or INVALID PID pairs and enforce bounded per-format quota.
        if (!standalone && transaction.pairStatus != PairStatus.VALID) {
            throw ProtocolFailure(FailureReason.CONFLICT)
        }
        if (command.configuration in transaction.batchIssuedFormats) {
            throw ProtocolFailure(FailureReason.CONFLICT)
        }
        if (command.proofs.size !in batchEngine.policy.minBatchSize..batchEngine.policy.maxBatchSize) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }

        // C-2: Stateless verification of all N holder PoP JWTs and fresh Wallet Provider Key Attestation
        // covering all N attested_keys (including live KA status-list validation).
        val verified = certificateVerifier.verifyBatchCredentialProofs(
            command.proofs, command.runId, if (standalone) standaloneMinimumKeyAssurance else minimumKeyAssurance,
        )
        val thumbprints = verified.keys.map { it.thumbprint() }
        val wiaThumbprint = wia.key.thumbprint()
        for (jkt in thumbprints) {
            if (jkt in transaction.usedTargetKeys ||
                jkt == wiaThumbprint ||
                jkt == transaction.wiaJkt ||
                jkt == transaction.dpopJkt ||
                jkt == transaction.poaDpopJkt
            ) {
                throw ProtocolFailure(FailureReason.KEY_REUSE)
            }
        }

        val artifactDigests = buildSet {
            add(verified.kaDigest)
            addAll(verified.proofDigests)
            thumbprints.forEach { add("KEY:$it") }
        }

        synchronized(this) {
            requireAdmissionOpen()
            val freshTx = store.findByAccessToken(command.accessToken)
                ?: throw ProtocolFailure(FailureReason.WRONG_ATH)
            val freshTokenExpiresAt = freshTx.accessTokenExpiresAt
                ?: throw ProtocolFailure(FailureReason.WRONG_ATH)
            if (!clock.instant().isBefore(freshTokenExpiresAt)) {
                throw ProtocolFailure(FailureReason.WRONG_ATH)
            }
            if (freshTx.state != requiredState) {
                throw ProtocolFailure(
                    if (freshTx.state == PairState.REJECTED || freshTx.state == PairState.REVOKED) {
                        FailureReason.CONFLICT
                    } else {
                        FailureReason.PENDING
                    },
                )
            }
            if ((!standalone && freshTx.pairStatus != PairStatus.VALID) || command.configuration in freshTx.batchIssuedFormats) {
                throw ProtocolFailure(FailureReason.CONFLICT)
            }
            if (thumbprints.any { it in freshTx.usedTargetKeys }) {
                throw ProtocolFailure(FailureReason.KEY_REUSE)
            }
            val nonceState = store.requireCredentialReady(verified.nonce, artifactDigests)
            if (!clock.instant().isBefore(nonceState.expiresAt)) {
                throw ProtocolFailure(FailureReason.INVALID_NONCE)
            }
            val record = freshTx.record ?: throw ProtocolFailure(FailureReason.WRONG_BODY)

            repeat(MAX_STATUS_ALLOCATION_ATTEMPTS) {
                val allocations = store.reserveBatchStatuses(
                    freshTx,
                    command.configuration,
                    verified.keys.size,
                    statusIndexRandom,
                )
                val statusRefs = allocations.map { StatusReference(it.index, it.listUri) }
                val issuedAt = clock.instant()
                val instances = batchEngine.buildBatchCredentials(
                    record = record,
                    format = command.configuration,
                    holderJwks = verified.keys,
                    statusRefs = statusRefs,
                    issuedAt = issuedAt,
                )
                val nextTx = freshTx.deepCopy().apply {
                    usedTargetKeys.addAll(thumbprints)
                    credentialKaDigests.add(verified.kaDigest)
                    batchIssuedFormats.add(command.configuration)
                    if (standalone) {
                        state = PairState.ACTIVE
                        pairStatus = PairStatus.VALID
                    }
                }
                val committed = store.commitBatchCredentials(
                    nextTx,
                    verified.nonce,
                    artifactDigests,
                    commitPremises(
                        listOf(dpopReservation),
                        listOfNotNull(nextTx.accessTokenExpiresAt, wia.validUntil, verified.validUntil, teardownAt),
                    ),
                    allocations,
                )
                if (committed) {
                    metrics = when (command.configuration) {
                        PidConfiguration.MDOC -> metrics.copy(mdocCredential = metrics.mdocCredential + instances.size)
                        PidConfiguration.SD_JWT -> metrics.copy(sdJwtCredential = metrics.sdJwtCredential + instances.size)
                    }
                    return batchEngine.recordCommittedBatch(
                        transactionId = freshTx.issuanceId,
                        format = command.configuration,
                        nonce = verified.nonce,
                        issuedInstances = instances,
                    )
                }
            }
            throw ProtocolFailure(FailureReason.CONFLICT)
        }
    }

    @Synchronized
    internal fun terminalizeEpoch(command: tools.jackson.databind.node.ObjectNode): Map<String, Any> {
        val signer = epochTerminalizationKey ?: throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
        val fields = setOf("access_token_jti", "epoch_id", "grant_jti", "ka_sha256", "profile_id", "run_id", "wia_sha256")
        Jose.exact(command, fields, FailureReason.WRONG_BODY)
        val values = fields.associateWith { command[it].requireText(FailureReason.WRONG_BODY) }
        requireRun(values.getValue("run_id"))
        requireAdmissionOpen()
        val epoch = values.getValue("epoch_id")
        val jti = values.getValue("access_token_jti")
        val grantJti = values.getValue("grant_jti")
        val wia = values.getValue("wia_sha256")
        val ka = values.getValue("ka_sha256")
        val hex = Regex("[0-9a-f]{64}")
        if (values.getValue("profile_id") != CanonicalPidProfile.poaProfileId ||
            !epoch.matches(Regex("[1-9][0-9]{0,18}")) || !isCanonicalB64Octets(jti, 16) || !isCanonicalB64Octets(grantJti, 16) ||
            !hex.matches(wia) || !hex.matches(ka)) throw ProtocolFailure(FailureReason.WRONG_BODY)
        val digest = sha256Hex(Jcs.encode(command))
        val transaction = store.allTransactions().singleOrNull {
            it.epochTerminalizationDigest == digest ||
                (it.poaFamilyState == PoaFamilyState.ACTIVE && it.poaEpoch.toString() == epoch &&
                    it.poaEpochWiaDigest == wia && it.poaGrantJti == grantJti && currentGrantKaDigest(it) == ka &&
                    it.poaAccessToken?.let { token ->
                        Jose.decode(token).payload["jti"].requireText(FailureReason.WRONG_BODY) == jti
                    } == true)
        } ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        val priorCommit = transaction.epochTerminalizedAt?.takeIf { transaction.epochTerminalizationDigest == digest }
        val committedAt = priorCommit ?: clock.instant().truncatedTo(ChronoUnit.SECONDS).also { now ->
            transaction.clearPoaEpoch()
            transaction.poaPreviousRefreshTokenSha256 = null
            transaction.poaRotationBinding = null
            transaction.poaAccessTokenExpiresAt = null
            transaction.epochTerminalizationDigest = digest
            transaction.epochTerminalizedAt = now
            if (transaction.poaRestartActive) {
                transaction.poaRestartActive = false
                transaction.poaRestartPending = false
                transaction.poaRestartExhaustedAt = now
            } else {
                transaction.poaRestartPending = true
                transaction.poaRestartExhaustedAt = null
            }
            store.save(transaction)
        }
        return mapOf("command_digest" to digest, "committed_at" to committedAt.epochSecond,
            "signature" to B64.encodeToString(Jose.signEvidence(digest.toByteArray(Charsets.US_ASCII), signer)))
    }

    private fun currentGrantKaDigest(transaction: Transaction): String? = transaction.poaGrantResponse?.let { padded ->
        val response = JSON.readTree(BgowPad.decode(padded, CanonicalPidProfile.poaGrantResponseBytes))
        val grant = response["derivation_grant"].requireText(FailureReason.WRONG_BODY)
        Jose.decodeProjectWire(grant).payload["ka_sha256"].requireText(FailureReason.WRONG_BODY)
    }

    fun activationEndpoint(runId: String): String = "$publicOrigin/openid4vci/$runId/pid-pair-activation"
    fun batchCredentialEndpoint(runId: String): String = "$publicOrigin/openid4vci/$runId/pid-batch-credential"
    internal fun acceptedKeyAssurances(): List<String> = minimumKeyAssurance.acceptedWireValues()
    fun batchMaxSize(): Int = batchEngine.policy.maxBatchSize
    internal fun signedNonceEndpoint(runId: String): String? =
        if (standaloneMobileEnabled) "${nonceEndpoint(runId).substringBeforeLast('/')}/signed-nonce" else null

    private fun publicEndpoint(template: String, runId: String): String =
        publicOrigin + CanonicalPidProfile.endpoint(template, runId).removePrefix(CanonicalPidProfile.credentialIssuer)
    fun credentialEndpoint(runId: String): String = publicEndpoint(CanonicalPidProfile.credentialEndpointTemplate, runId)
    fun nonceEndpoint(runId: String): String = publicEndpoint(CanonicalPidProfile.nonceEndpointTemplate, runId)
    fun oauthEndpoint(runId: String, leaf: String): String = when (leaf) {
        "par" -> publicEndpoint(CanonicalPidProfile.parEndpointTemplate, runId)
        "authorize" -> publicEndpoint(CanonicalPidProfile.authorizationEndpointTemplate, runId)
        "consent" -> publicEndpoint(CanonicalPidProfile.authorizationEndpointTemplate, runId).substringBeforeLast('/') + "/consent"
        "token" -> publicEndpoint(CanonicalPidProfile.tokenEndpointTemplate, runId)
        "jwks.json" -> publicEndpoint(CanonicalPidProfile.parEndpointTemplate, runId).substringBeforeLast('/') + "/jwks.json"
        else -> throw IllegalArgumentException("unsupported canonical OAuth endpoint: $leaf")
    }
    fun poaGrantEndpoint(runId: String): String =
        publicEndpoint(CanonicalPidProfile.poaGrantEndpointTemplate, runId)
    internal fun poaResponseReleaseOpen(): Boolean = !admissionCutoff.isClosed()
    internal fun poaBindingStillValid(deadline: Instant): Boolean = clock.instant() < deadline

    fun poaReleaseDelay(): java.time.Duration = poaReleaseDelay
    fun runId(): String = activeRunId
    fun newTransactionId(): String = randomB64(16)
    fun issuanceIdForToken(accessToken: String): String = store.findByAccessToken(accessToken)?.issuanceId
        ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
    fun issuanceIdForRequestUri(requestUri: String): String = store.findByRequestUri(requestUri)?.issuanceId
        ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
    fun storeView(issuanceId: String): Transaction = get(issuanceId).deepCopy()

    private fun orderedPairDigest(transaction: Transaction): String {
        val entries = JSON.createArrayNode()
        listOf(PidConfiguration.MDOC, PidConfiguration.SD_JWT).forEach { configuration ->
            val issued = transaction.issued.getValue(configuration)
            entries.add(JSON.createObjectNode().put("credential_configuration", CanonicalPidProfile.orderedCredentialNames[configuration.ordinal])
                .put("credential_digest", sha256Hex(issued.encoded.bytes())).put("wallet_key_thumbprint", issued.targetJkt))
        }
        val root = JSON.createObjectNode().put("domain", CanonicalPidProfile.orderedPairDomain).set("credentials", entries)
        return sha256Hex(Jcs.encode(root))
    }

    private fun activationRequestDigest(command: ActivationCommand): String {
        val proofs = JSON.createArrayNode().also { ordered -> command.proofs.forEach { ordered.add(it) } }
        val aggregate = JSON.createObjectNode()
            .put("domain", CanonicalPidProfile.activationDomain)
            .put("issuance_transaction_id", command.issuanceId)
            .set("proofs", proofs)
            .put("run_id", command.runId)
        return sha256Hex(Jcs.encode(aggregate))
    }

    private fun authorizationCodeCommitment(transaction: Transaction, authorizationCode: String): String {
        transaction.grantedScope?.let { scope ->
            return sha256Hex(Jcs.encode(JSON.createObjectNode()
                .put("authorization_code", authorizationCode)
                .put("extended_scope", scope)
                .put("ordinary_transaction_dpop_jkt", transaction.dpopJkt)
                .put("request_uri", transaction.requestUri)))
        }
        val commitment = JSON.createObjectNode()
            .put("authorization_code", authorizationCode)
            .put("ordinary_transaction_dpop_jkt", transaction.dpopJkt)
            .put("proof_of_age_replenishment_dpop_jkt", transaction.poaDpopJkt)
            .put("proof_of_age_replenishment_par_proof_sha256", transaction.poaParProofDigest)
            .put("proof_of_age_replenishment_consent_sha256",
                transaction.poaConsentDecisionDigest ?: throw ProtocolFailure(FailureReason.CONFLICT))
            .put("request_uri", transaction.requestUri)
        return sha256Hex(Jcs.encode(commitment))
    }

    private fun invalidNonce(
        transaction: Transaction,
        targetJkt: String,
        nonce: String,
        artifactDigests: Set<String>,
        replayReservation: ReplayReservation,
    ): Nothing {
        transaction.invalidNonceCount += 1
        if (transaction.invalidNonceCount == 1) {
            transaction.restartTargetJkt = targetJkt
            store.save(transaction, premises = commitPremises(listOf(replayReservation)),
                invalidNoncePremise = InvalidNoncePremise(nonce, artifactDigests))
            throw ProtocolFailure(FailureReason.INVALID_NONCE)
        }
        transaction.rejectIssuance()
        store.save(transaction, premises = commitPremises(listOf(replayReservation)),
            invalidNoncePremise = InvalidNoncePremise(nonce, artifactDigests))
        throw ProtocolFailure(FailureReason.SECOND_INVALID_NONCE)
    }

    private fun rejectUnissued(transaction: Transaction) {
        if (transaction.state == PairState.READY_TO_ISSUE && transaction.issued.isEmpty()) {
            store.save(transaction.deepCopy().apply { rejectIssuance() })
        }
    }

    private fun configuration(value: String): PidConfiguration = PidConfiguration.entries.find { it.wireId == value }
        ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
    private fun validateRecord(record: CanonicalPidRecord) {
        if (record.matchResult != "EXACT_MATCH" || !hasPidClaims(record.claims.keys) || record.provenance.keys != record.claims.keys ||
            record.retrievedAt.isAfter(clock.instant()) || record.validFrom.isAfter(clock.instant()) ||
            !clock.instant().isBefore(record.validUntil)) throw ProtocolFailure(FailureReason.WRONG_BODY)
    }
    private fun requireArtifactUnexpired(deadline: Instant?): Instant =
        deadline?.takeIf { clock.instant().isBefore(it) } ?: throw ProtocolFailure(FailureReason.EXPIRED)

    private fun requireAdmissionOpen() {
        if (admissionCutoff.isClosed()) throw ProtocolFailure(FailureReason.EXPIRED)
    }

    private fun requireRun(runId: String) {
        if (runId != activeRunId) throw ProtocolFailure(FailureReason.WRONG_RUN)
        if (runId.length != 22 || try { B64D.decode(runId).size != 16 } catch (_: IllegalArgumentException) { true }) throw ProtocolFailure(FailureReason.WRONG_RUN)
    }
    private fun get(issuanceId: String): Transaction = store.load(issuanceId) ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
    private fun randomB64(size: Int): String = B64.encodeToString(ByteArray(size).also(random::nextBytes))
    private fun commitPremises(
        replayReservations: List<ReplayReservation> = emptyList(),
        expiries: List<Instant> = emptyList(),
    ): CommitPremises {
        val validUntil = (expiries + replayReservations.map { it.validUntil }).minOrNull()
        return CommitPremises(clock.instant(), validUntil, PersistenceOutcome.PREMISE_EXPIRED, replayReservations, clock = clock)
    }
    private fun copyCredential(value: IssuedCredential): IssuedCredential = value.copy(encoded = CredentialBytes(value.encoded.bytes()))
}
