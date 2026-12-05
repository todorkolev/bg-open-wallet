package bg.openwallet.walletprovider

import java.nio.charset.StandardCharsets
import java.security.PublicKey
import java.security.interfaces.ECPublicKey
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

private const val SYNTHETIC_ONBOARDING_PROFILE_ID = "onboarding-synthetic-v1"
private const val SYNTHETIC_ONBOARDING_CLIENT_ID = "https://wallet.bg-open-wallet.test/oauth-client/synthetic-v1"

interface KeyOperations {
    fun signEs256(logicalKeyId: String, signingInput: ByteArray): ByteArray
    fun ready(): Boolean
}

internal const val MAX_MOBILE_TRUST_LIST_BYTES = 1_000_000
internal const val DEFAULT_PID_ISSUER_SVID = "spiffe://bg-open-wallet.test/pid-provider"
internal const val DEFAULT_POA_ISSUER_SVID = "spiffe://bg-open-wallet.test/attestation-provider"

internal enum class IssuerCallbackRole { PID, POA }

class WalletProviderConfig(
    val profileId: String,
    val clientId: String,
    val runId: String,
    val plannedTeardown: Instant,
    val statusRootNotAfter: Instant,
    val wiaStatusUri: String,
    val kaStatusUri: String,
    val certificationUri: String,
    val walletCertificationUri: String,
    val walletVersion: String,
    val walletLink: String,
    val wiaSigner: SignerBinding,
    val kaSigner: SignerBinding,
    val cleanupSigner: SignerBinding,
    expectedIssuers: Map<IssuanceKind, String>,
    issuerCallbackSecret: ByteArray,
    val executionOverlay: String? = null,
    val verifierWalletProvisioning: VerifierWalletProvisioning? = null,
    val pidCleanupWorkloadKey: PublicKey? = null,
    val syntheticWireHighCompat: Boolean = false,
    val evaluatedAssurance: EvaluatedKeyAssurance? = null,
    val remoteHsmWscdPolicy: RemoteHsmWscdPolicy? = null,
    val minOsPatchLevel: Int = KeyAssuranceEvaluator.DEFAULT_MIN_OS_PATCH_LEVEL,
    val mobileTrustList: String? = null,
    internal val terminalizationBearer: String? = null,
    internal val strictAssuranceRequired: Boolean = (profileId != SYNTHETIC_ONBOARDING_PROFILE_ID),
    issuerNonceVerificationKeys: Map<String, PublicKey> = emptyMap(),
    selfCareHost: String = SELFCARE_RP_ID,
    val pidIssuerPeerIdentity: String = DEFAULT_PID_ISSUER_SVID,
    val poaIssuerPeerIdentity: String = DEFAULT_POA_ISSUER_SVID,
    pidIssuerCallbackSecret: ByteArray? = null,
    poaIssuerCallbackSecret: ByteArray? = null,
) {
    val expectedIssuers: Map<IssuanceKind, String> = expectedIssuers.toMap()
    internal val selfCareHost = requireSelfCareHost(selfCareHost)
    internal val issuerNonceVerificationKeys: Map<String, PublicKey> = buildMap {
        for ((issuer, key) in issuerNonceVerificationKeys) {
            val canonical = try {
                canonicalHttpsOrigin(issuer, allowTrailingSlash = false, label = "Nonce verification issuer")
            } catch (failure: IllegalArgumentException) {
                throw IllegalArgumentException("Nonce verification keys must be pinned to HTTPS issuer origins", failure)
            }
            require(canonical !in this) { "Issuer nonce pins must use distinct origins" }
            put(canonical, key)
        }
    }
    private val issuerCallbackSecretBytes = issuerCallbackSecret.copyOf()
    private val pidIssuerCallbackSecretBytes = pidIssuerCallbackSecret?.copyOf()
    private val poaIssuerCallbackSecretBytes = poaIssuerCallbackSecret?.copyOf()
    val issuerCallbackSecret: ByteArray get() = issuerCallbackSecretBytes.copyOf()

    internal fun hasDistinctIssuerSecrets(): Boolean =
        pidIssuerCallbackSecretBytes != null || poaIssuerCallbackSecretBytes != null

    internal fun callbackSecretFor(role: IssuerCallbackRole?): ByteArray = when (role) {
        IssuerCallbackRole.PID -> pidIssuerCallbackSecretBytes?.copyOf() ?: issuerCallbackSecretBytes.copyOf()
        IssuerCallbackRole.POA -> poaIssuerCallbackSecretBytes?.copyOf() ?: issuerCallbackSecretBytes.copyOf()
        null -> issuerCallbackSecretBytes.copyOf()
    }

    init {
        require(pidIssuerPeerIdentity.isNotBlank() && poaIssuerPeerIdentity.isNotBlank()) {
            "Issuer mTLS peer identities must not be blank"
        }
        require(pidIssuerPeerIdentity != poaIssuerPeerIdentity) {
            "PID and PoA issuer mTLS peer identities must be distinct"
        }
        pidIssuerCallbackSecretBytes?.let {
            require(it.size >= 32) { "PID issuer callback secret must be at least 32 bytes" }
        }
        poaIssuerCallbackSecretBytes?.let {
            require(it.size >= 32) { "PoA issuer callback secret must be at least 32 bytes" }
        }
        if (pidIssuerCallbackSecretBytes != null && poaIssuerCallbackSecretBytes != null) {
            require(!pidIssuerCallbackSecretBytes.contentEquals(poaIssuerCallbackSecretBytes)) {
                "PID and PoA issuer callback secrets must be distinct"
            }
        }
        require(this.issuerNonceVerificationKeys.values.all { (it as? ECPublicKey)?.params?.order == P256_ORDER } &&
            this.issuerNonceVerificationKeys.values.map { Encoding.sha256Hex(it.encoded) }.distinct().size == this.issuerNonceVerificationKeys.size) {
            "Nonce verification requires a distinct P-256 pin per issuer"
        }
        require(mobileTrustList == null || (mobileTrustList.length <= MAX_MOBILE_TRUST_LIST_BYTES &&
            mobileTrustList.matches(Regex("[A-Za-z0-9_-]+[.][A-Za-z0-9_-]+[.][A-Za-z0-9_-]+")))) {
            "Wallet trust list must be a compact signed JWS"
        }
        require(!wiaSigner.leafPublicKey.encoded.contentEquals(kaSigner.leafPublicKey.encoded)) {
            "WIA and KA signers must be distinct"
        }
        require(!syntheticWireHighCompat || profileId == SYNTHETIC_ONBOARDING_PROFILE_ID) {
            "syntheticWireHighCompat is only permitted for $SYNTHETIC_ONBOARDING_PROFILE_ID"
        }
        evaluatedAssurance?.let { assurance ->
            require(
                (assurance.keyStorage != KeyAssuranceLevel.HIGH &&
                    assurance.userAuthentication != KeyAssuranceLevel.HIGH) || assurance.wscdCertified,
            ) { "HIGH key assurance requires certified WSCD evidence" }
        }
        verifierWalletProvisioning?.let { provisioning ->
            require(executionOverlay == FULL_EXECUTION_OVERLAY && provisioning.runId == runId)
            val attestationKeys = listOf(wiaSigner, kaSigner, cleanupSigner).map { Encoding.sha256Hex(it.leafPublicKey.encoded) }
            require((provisioning.readers.values + provisioning.statusSigner).none {
                Encoding.sha256Hex(it.leafPublicKey.encoded) in attestationKeys
            }) { "Verifier reader and status keys must be separate from credential-flow keys" }
        }
    }
}

class WalletProviderService(
    private val repository: WalletRepository,
    private val webAuthnVerifier: WebAuthnVerifier,
    private val deviceEvidenceVerifier: DeviceEvidenceVerifier,
    private val keys: KeyOperations,
    private val config: WalletProviderConfig,
    private val clock: Clock,
    private val secureValues: SecureValues = SecureValues(),
    statusCandidate: (() -> Int)? = null,
    private val lifecycle: WalletLifecycleService? = null,
    private val statusCandidates: WalletStatusCandidates = defaultWalletStatusCandidates(statusCandidate),
    private val hardwareDeviceEvidenceVerifier: HardwareDeviceEvidenceVerifier? = null,
    hsmChallengeReplayStore: EvidenceReplayStore? = null,
    appleAppAttestReplayStore: EvidenceReplayStore? = null,
) {
    internal val selfCareHost get() = config.selfCareHost
    val fullSelfCareEnabled: Boolean get() = config.executionOverlay == FULL_EXECUTION_OVERLAY
    val rightsIntakeQueues = if (fullSelfCareEnabled) repository.rightsIntakeQueues(clock) else null
    internal val selfCare by lazy {
        rightsIntakeQueues?.let {
            FullSelfCare(
                repository, checkNotNull(lifecycle), clock, secureValues, it,
                hardwareDeviceEvidenceVerifier?.androidWebAuthnOrigins.orEmpty(),
                hardwareDeviceEvidenceVerifier?.androidPackageNames.orEmpty(),
                selfCareHost,
            )
        }
    }
    internal val verifierStatusPublisher = config.verifierWalletProvisioning?.let { VerifierStatusPublisher(::signVerifierStatus) }

    private val repositoryReadinessInFlight = AtomicReference<InFlightReadinessProbe?>(null)
    private val keyReadinessInFlight = AtomicReference<InFlightReadinessProbe?>(null)
    private val hsmChallengeReplayGuard: EvidenceReplayStore = hsmChallengeReplayStore ?: HsmChallengeReplayGuard(clock = clock)
    private val appleAppAttestReplayGuard: EvidenceReplayStore = appleAppAttestReplayStore ?: HsmChallengeReplayGuard(clock = clock)

    init {
        require(!fullSelfCareEnabled || lifecycle != null)
        config.wiaSigner.validateAt(clock.instant())
        config.kaSigner.validateAt(clock.instant())
        config.cleanupSigner.validateAt(clock.instant())
        config.verifierWalletProvisioning?.let {
            it.statusSigner.validateAt(clock.instant())
            it.readers.values.forEach { reader -> reader.validateAt(clock.instant()) }
        }
        try {
            (statusCandidates as? WalletStatusLayout)?.ensureGenesisLayouts(config.wiaStatusUri, config.kaStatusUri)
        } catch (_: java.sql.SQLException) {
            // Database may not yet be reachable at process boot; readiness stays false until genesis layouts succeed.
        }
    }

    private fun verifierProvisioning(): VerifierWalletProvisioning {
        requireVerifierProfile()
        return config.verifierWalletProvisioning ?: throw WalletProviderException("W2W_VERIFIER_NOT_CONFIGURED")
    }

    internal fun requireVerifierProfile() {
        if (!fullSelfCareEnabled) throw WalletProviderException("W2W_PROFILE_DISABLED")
    }

    internal fun verifierStatus(): String {
        verifierProvisioning()
        return checkNotNull(verifierStatusPublisher).snapshot(clock.instant())
    }

    internal fun provisionVerifier(authorization: String?): String {
        val provisioning = verifierProvisioning()
        val token = authorization?.takeIf { it.startsWith("Bearer ") }?.substringAfter("Bearer ")
            ?: throw WalletProviderException("W2W_VERIFIER_UNAUTHENTICATED")
        val unit = repository.findUnitBySessionTokenHash(Encoding.sha256Hex(token.toByteArray(StandardCharsets.US_ASCII)))
            ?: throw WalletProviderException("W2W_VERIFIER_UNAUTHENTICATED")
        val now = clock.instant()
        if (!now.isBefore(unit.sessionExpiresAt) || !now.isBefore(config.plannedTeardown)) {
            throw WalletProviderException("W2W_VERIFIER_STATUS_STALE")
        }
        val reader = provisioning.readers[unit.unitHandle] ?: throw WalletProviderException("W2W_VERIFIER_UNIT_UNKNOWN")
        requireActiveVerifier(unit.unitHandle)
        runCatching { reader.validateAt(now) }.getOrElse { throw WalletProviderException("W2W_VERIFIER_STATUS_STALE") }
        try {
            repository.bindVerifierFixture(config.runId, provisioning.fixtureDigest, provisioning.keyDigests)
            repository.reserveVerifierProvisioning(config.runId, unit.unitHandle, now)
        } catch (_: java.sql.SQLException) {
            throw WalletProviderException("W2W_VERIFIER_QUOTA_UNAVAILABLE")
        }
        requireActiveVerifier(unit.unitHandle)
        return Json.objectOf(
            "profile" to Json.quote(FULL_EXECUTION_OVERLAY),
            "reader_auth_x5c" to reader.x5c.joinToString(",", "[", "]", transform = Json::quote),
            "run_id" to Json.quote(config.runId),
            "unit_reference" to Json.quote(unit.unitHandle),
        )
    }

    private fun requireActiveVerifier(reference: String) {
        when (checkNotNull(lifecycle).verifierUnitStates(setOf(reference)).getValue(reference)) {
            "ACTIVE" -> return
            "REVOKED" -> throw WalletProviderException("W2W_VERIFIER_UNIT_REVOKED")
            "SUSPENDED" -> throw WalletProviderException("W2W_VERIFIER_UNIT_SUSPENDED")
            else -> throw WalletProviderException("W2W_VERIFIER_UNIT_UNKNOWN")
        }
    }

    private fun signVerifierStatus(): VerifierStatusSnapshot {
        val provisioning = verifierProvisioning()
        val now = clock.instant()
        val expiry = minOf(now.plus(verifierStatusLifetime), config.plannedTeardown)
        if (!now.isBefore(expiry)) throw WalletProviderException("W2W_VERIFIER_STATUS_STALE")
        val states = checkNotNull(lifecycle).verifierUnitStates(provisioning.readers.keys)
        val units = provisioning.readers.toSortedMap().entries.joinToString(",", "[", "]") { (reference, reader) ->
            val state = states.getValue(reference)
            val certificateValid = runCatching { reader.validateAt(now) }.isSuccess
            Json.objectOf(
                "certificate_sha256" to Json.quote(verifierCertificateDigest(reader)),
                "reader_key_sha256" to Json.quote(Encoding.sha256Hex(reader.leafPublicKey.encoded)),
                "state" to Json.quote(if (state == "ACTIVE" && !certificateValid) "SUSPENDED" else state),
                "unit_reference" to Json.quote(reference),
            )
        }
        provisioning.statusSigner.validateAt(now)
        repository.bindVerifierFixture(config.runId, provisioning.fixtureDigest, provisioning.keyDigests)
        val payload = Json.objectOf(
            "exp" to expiry.epochSecond.toString(),
            "iat" to now.epochSecond.toString(),
            "profile" to Json.quote(FULL_EXECUTION_OVERLAY),
            "run_id" to Json.quote(config.runId),
            "units" to units,
        )
        return VerifierStatusSnapshot(sign(provisioning.statusSigner, VERIFIER_UNIT_STATUS_TYPE, payload), now, expiry)
    }

    @Synchronized
    fun startBootstrap(command: StartBootstrapCommand): StartBootstrapResult {
        if ((command.attemptId == null) != (command.bindingSecret == null)) {
            throw WalletProviderException("WUA_BINDING_INVALID")
        }
        if (command.attemptId != null && command.bindingSecret != null) {
            requireId(command.attemptId, "WUA_ATTEMPT_ID_INVALID")
            val existing = repository.findBootstrap(command.attemptId)
                ?: throw WalletProviderException("WUA_BOOTSTRAP_UNKNOWN")
            if (!Encoding.constantTimeEqual(
                    Encoding.sha256(command.bindingSecret.toByteArray(StandardCharsets.US_ASCII)),
                    hex(existing.bindingDigest),
                )
            ) throw WalletProviderException("WUA_BINDING_FAILED")
            return existing.result(command.bindingSecret)
        }
        val now = clock.instant()
        val attemptId = secureValues.id128()
        val bindingSecret = secureValues.sessionToken()
        val bootstrap = Bootstrap(
            attemptId,
            Encoding.sha256Hex(bindingSecret.toByteArray(StandardCharsets.US_ASCII)),
            secureValues.id128(),
            secureValues.id128(),
            secureValues.challenge256(),
            secureValues.challenge256(),
            now,
            now.plus(Duration.ofMinutes(5)),
        )
        if (!repository.insertBootstrap(bootstrap)) return startBootstrap(StartBootstrapCommand())
        return bootstrap.result(bindingSecret)
    }

    @Synchronized
    fun cancelBootstrap(attemptId: String, abandoned: Boolean) {
        val bootstrap = repository.findBootstrap(attemptId) ?: throw WalletProviderException("WUA_BOOTSTRAP_UNKNOWN")
        if (bootstrap.disposition == BootstrapDisposition.COMMITTED) throw WalletProviderException("WUA_REPLAY")
        repository.updateBootstrapDisposition(
            attemptId,
            if (abandoned) BootstrapDisposition.ABANDONED else BootstrapDisposition.CANCELLED,
        )
    }

    @Synchronized
    fun activate(command: ActivateCommand): ActivationResult {
        val bootstrap = repository.findBootstrap(command.attemptId)
            ?: throw WalletProviderException("WUA_BOOTSTRAP_UNKNOWN")
        if (!Encoding.constantTimeEqual(
                Encoding.sha256(command.bindingSecret.toByteArray(StandardCharsets.US_ASCII)),
                hex(bootstrap.bindingDigest),
            )
        ) throw WalletProviderException("WUA_BINDING_FAILED")
        if (bootstrap.additionalUnit && !fullSelfCareEnabled) throw WalletProviderException("ADDITIONAL_UNIT_PROFILE_DISABLED")
        val requestDigest = command.canonicalRequestDigest()
        if (bootstrap.disposition == BootstrapDisposition.COMMITTED) {
            requireMatchingActivationRequestDigest(bootstrap.activationRequestDigest, requestDigest)
            val unit = repository.findUnit(bootstrap.unitHandle) ?: throw WalletProviderException("WUA_AMBIGUOUS_RESULT")
            return ActivationResult(
                unit.accountHandle, unit.unitHandle, unit.state, unit.sessionHandle, null, unit.sessionExpiresAt, true,
            )
        }
        if (bootstrap.disposition != BootstrapDisposition.OPEN) throw WalletProviderException("WUA_REPLAY")
        val physicalEvidence = command.physicalDeviceEvidence
        val hardwareVerifier = physicalEvidence?.let { requireHardwareDeviceEvidenceVerifier() }
        if (!clock.instant().isBefore(bootstrap.expiresAt)) throw WalletProviderException("WUA_CHALLENGE_EXPIRED")
        val webAuthn = if (fullSelfCareEnabled) {
            val enrolled = (if (bootstrap.additionalUnit) lifecycle?.selfCareRecovery(bootstrap.accountHandle)
            else repository.findRecoveryEnrollment(bootstrap.attemptId))
                ?: throw WalletProviderException("WUA_RECOVERY_ENROLLMENT_REQUIRED")
            if (physicalEvidence == null && enrolled.origin != "https://$selfCareHost") {
                throw WalletProviderException("WUA_WEBAUTHN_BINDING_FAILED")
            }
            enrolled
        } else try {
            if (physicalEvidence == null) {
                webAuthnVerifier.verify(bootstrap, command.clientDataJson, command.attestationObject)
            } else {
                webAuthnVerifier.verifyRegistration(
                    bootstrap.webauthnChallenge, bootstrap.expiresAt, command.clientDataJson, command.attestationObject, 1..1023,
                    extraAndroidOrigins = hardwareVerifier?.androidWebAuthnOrigins.orEmpty(),
                    extraAndroidPackages = hardwareVerifier?.androidPackageNames.orEmpty(),
                )
            }
        } catch (error: WalletProviderException) {
            throw error
        } catch (_: RuntimeException) {
            throw WalletProviderException("WUA_WEBAUTHN_INVALID")
        }
        val physical = physicalEvidence?.let { checkNotNull(hardwareVerifier).verifyActivation(it, bootstrap, clock.instant()) }
        val deviceKeys = if (physical != null) {
            listOf(physical.key)
        } else {
            val evidence = try {
                deviceEvidenceVerifier.verify(command.deviceEvidence, command.deviceEvidenceSignature)
            } catch (error: WalletProviderException) {
                if (fullSelfCareEnabled && error.code == "WUA_DEVICE_KEY_REUSE") {
                    throw WalletProviderException("UNIT_KEY_CLONING_FORBIDDEN")
                }
                throw error
            }
            if (evidence.unitHandle != bootstrap.unitHandle || evidence.challenge != bootstrap.deviceChallenge) {
                throw WalletProviderException("WUA_DEVICE_EVIDENCE_BINDING_FAILED")
            }
            if (evidence.keys.none { it.handle == WIA_POP_HANDLE }) throw WalletProviderException("WUA_WIA_POP_KEY_REQUIRED")
            evidence.keys
        }
        if (deviceKeys.any { it.publicKey == webAuthn.publicKey }) {
            throw WalletProviderException("WUA_INDEPENDENT_RECOVERY_REQUIRED")
        }
        val token = secureValues.sessionToken()
        val activatedAt = clock.instant()
        val unit = UnitRecord(
            bootstrap.accountHandle,
            bootstrap.unitHandle,
            UnitState.OPERATIONAL,
            webAuthn,
            deviceKeys.associateBy { it.handle },
            secureValues.id128(),
            Encoding.sha256Hex(token.toByteArray(StandardCharsets.US_ASCII)),
            activatedAt,
            config.plannedTeardown,
        )
        val maximumActiveUnits = if (fullSelfCareEnabled) FULL_MAX_ACTIVE_UNITS else 1
        val appAttest = physical?.appIntegritySignal
        val commit = if (appAttest != null) {
            val credential = AppleAppAttestCredential(
                unit.unitHandle, appAttest.keyId, appAttest.leafPublicKeySpkiDer, appAttest.signCount, appAttest.environment,
            )
            repository.commitActivation(command.attemptId, requestDigest, unit, maximumActiveUnits, clock::instant, credential)
        } else {
            repository.commitActivation(command.attemptId, requestDigest, unit, maximumActiveUnits, clock::instant)
        }
        val committed = commit.unit
        return ActivationResult(
            committed.accountHandle,
            committed.unitHandle,
            committed.state,
            committed.sessionHandle,
            token.takeIf { commit.newlyCommitted },
            committed.sessionExpiresAt,
            !commit.newlyCommitted,
        )
    }

    private var localSessionChallengeAttempts = LifecycleSnapshot()

    @Synchronized
    private fun chargeSessionChallengeSource(source: String, now: Instant) {
        try {
            if (lifecycle != null) {
                lifecycle.chargeSessionChallengeSource(source, now)
            } else {
                localSessionChallengeAttempts = localSessionChallengeAttempts.pruneTransientState(now)
                    .chargeSource("session-challenge", source, now)
            }
        } catch (_: LifecycleRejected) {
            throw WalletProviderException("WUA_RATE_LIMITED")
        }
    }

    internal fun issueUnitSessionChallenge(unitHandle: String, source: String): UnitSessionChallenge {
        val now = clock.instant()
        chargeSessionChallengeSource(source, now)
        requireUnitForSessionRecovery(unitHandle, now)
        val challenge = UnitSessionChallenge(
            unitHandle, secureValues.id128(), secureValues.challenge256(), now.plus(Duration.ofMinutes(5)),
            Encoding.sha256Hex(normalizedClientPrefix(source).toByteArray(StandardCharsets.UTF_8)),
        )
        if (!repository.saveUnitSessionChallenge(challenge, now)) throw WalletProviderException("WUA_AMBIGUOUS_RESULT")
        return challenge
    }

    internal fun reauthenticateUnitSession(
        unitHandle: String,
        challengeId: String,
        keyId: String,
        proofSignature: String,
    ): UnitSession {
        requireId(challengeId, "WUA_BINDING_FAILED")
        val now = clock.instant()
        val unit = requireUnitForSessionRecovery(unitHandle, now)
        val challenge = repository.consumeUnitSessionChallenge(unitHandle, challengeId, now)
            ?: throw WalletProviderException("WUA_BINDING_FAILED")
        val popKey = unit.enrolledWalletPop()
        if (popKey == null || keyId != popKey.handle) throw WalletProviderException("WUA_BINDING_FAILED")
        val transcript = "bgow-unit-session-v1\n$unitHandle\n$challengeId\n${challenge.value}"
        verifyHardwareEvidence("WUA_BINDING_FAILED") {
            verifyUnitKeyProof(
                popKey.publicKey.toPublicKey(),
                decodeAttestationBase64(proofSignature, maxBytes = 72),
                transcript.toByteArray(StandardCharsets.UTF_8),
            )
        }
        if (!clock.instant().isBefore(config.plannedTeardown)) throw WalletProviderException("WUA_UNIT_UNAVAILABLE")
        val token = secureValues.sessionToken()
        val rotated = repository.rotateUnitSession(
            unitHandle, secureValues.id128(), Encoding.sha256Hex(token.toByteArray(StandardCharsets.US_ASCII)),
            config.plannedTeardown,
        ) ?: throw WalletProviderException("WUA_UNIT_UNAVAILABLE")
        return UnitSession(rotated, token)
    }

    private fun requireUnitForSessionRecovery(unitHandle: String, now: Instant): UnitRecord {
        requireId(unitHandle, "WUA_BINDING_FAILED")
        if (!now.isBefore(config.plannedTeardown)) throw WalletProviderException("WUA_UNIT_UNAVAILABLE")
        val unit = repository.findUnit(unitHandle) ?: throw WalletProviderException("WUA_UNIT_UNAVAILABLE")
        if (!isActiveUnit(unit)) throw WalletProviderException("WUA_UNIT_UNAVAILABLE")
        return unit
    }

    internal fun issueAppleAppAttestChallenge(authorization: String?): AppleAppAttestChallenge {
        val now = clock.instant()
        val unit = requireActiveSession(authorization, now)
        requireHardwareDeviceEvidenceVerifier().requireApple()
        val challenge = AppleAppAttestChallenge(
            unit.unitHandle, secureValues.id128(), secureValues.challenge256(), now.plus(Duration.ofMinutes(5)),
        )
        if (!repository.saveAppleAppAttestChallenge(challenge, now)) throw WalletProviderException("WUA_AMBIGUOUS_RESULT")
        return challenge
    }

    internal fun verifyAppleAppAttestAssertion(
        authorization: String?,
        challengeId: String,
        keyId: String,
        assertionObject: String,
        requestSha256: String?,
    ): String {
        val now = clock.instant()
        val unit = requireActiveSession(authorization, now)
        val verifier = requireHardwareDeviceEvidenceVerifier()
        verifier.requireApple()
        val requestDigest = requestSha256 ?: Encoding.sha256Hex(byteArrayOf())
        val (assertion, canonicalKeyId) = verifyHardwareEvidence("WUA_APP_ATTEST_ASSERTION_INVALID") {
            require(challengeId.length == 22 && requestDigest.matches(Regex("[0-9a-f]{64}")))
            val keyIdBytes = decodeAttestationBase64(keyId, maxBytes = 32)
            require(keyIdBytes.size == 32)
            decodeAttestationBase64(assertionObject, maxBytes = 8192) to Base64.getEncoder().encodeToString(keyIdBytes)
        }
        val challenge = repository.consumeAppleAppAttestChallenge(unit.unitHandle, challengeId, now)
            ?: throw WalletProviderException("WUA_APP_ATTEST_CHALLENGE_INVALID")
        val hash = appIntegrityClientDataHash(challenge.value, "assertion", requestDigest, unit.unitHandle)
        val credential = repository.findAppleAppAttestCredential(unit.unitHandle, canonicalKeyId)
            ?: throw WalletProviderException("WUA_APP_ATTEST_ASSERTION_INVALID")
        val count = verifier.verifyAppleAssertion(
            assertion, hash, credential.publicKeySpkiDer, credential.signCount, credential.environment,
        )
        if (!repository.advanceAppleAppAttestCounter(unit.unitHandle, canonicalKeyId, count, clock.instant())) {
            throw WalletProviderException("WUA_APP_ATTEST_REPLAY")
        }
        return Json.objectOf(
            "assurance_claim" to Json.quote("NONE"),
            "key_id" to Json.quote(credential.keyId),
            "platform_verdict" to Json.quote(HardwarePlatformVerdict.UNVERIFIED.name),
            "signal_role" to Json.quote("APP_INTEGRITY_RISK_SIGNAL"),
            "sign_count" to count.toString(),
            "unit_handle" to Json.quote(unit.unitHandle),
        )
    }

    private fun requireHardwareDeviceEvidenceVerifier(): HardwareDeviceEvidenceVerifier =
        hardwareDeviceEvidenceVerifier ?: throw WalletProviderException("WUA_NON_SYNTHETIC_ADMISSION_REJECTED")

    private val mobileRequestCounters = mutableMapOf<String, Pair<Long, Int>>()

    @Synchronized
    private fun mobileCredentialUnit(authorization: String?, now: Instant): UnitRecord {
        val unit = requireActiveSession(authorization, now)
        val minute = now.epochSecond / 60
        mobileRequestCounters.entries.removeIf { it.value.first != minute }
        val count = mobileRequestCounters[unit.unitHandle]?.second ?: 0
        if (count >= 16 || (count == 0 && mobileRequestCounters.size >= 16_384)) {
            throw WalletProviderException("WUA_RATE_LIMITED")
        }
        mobileRequestCounters[unit.unitHandle] = minute to (count + 1)
        return unit
    }

    internal fun authenticateMobileCredentialAttestation(authorization: String?): UnitRecord =
        mobileCredentialUnit(authorization, clock.instant())

    internal fun mobileWalletInstanceAttestation(
        unit: UnitRecord, requestedKey: P256PublicJwk, proof: String? = null, unitAuthorizationProof: String? = null,
    ): String {
        val now = clock.instant()
        val primary = unit.enrolledWalletPop()
        val enrolled = unit.deviceKeys.values.any { it.handle.startsWith(MOBILE_WIA_PREFIX) && it.publicKey == requestedKey }
        if (proof != null) verifyMobileKeyProof(proof, requestedKey, unit, nonce = null, now)
        val added = if (primary?.publicKey == requestedKey || enrolled) emptyMap() else {
            if (proof == null || unitAuthorizationProof == null || primary == null || requestedKey == unit.webAuthn.publicKey ||
                unit.deviceKeys.values.any { it.publicKey == requestedKey } ||
                unit.deviceKeys.keys.count { it.startsWith(MOBILE_WIA_PREFIX) } >= MAX_MOBILE_INSTANCE_KEYS
            ) throw WalletProviderException("WUA_BINDING_FAILED")
            verifyMobileKeyAuthorization(unitAuthorizationProof, primary.publicKey, requestedKey, unit, now)
            val key = mobileDeviceKey(MOBILE_WIA_PREFIX, requestedKey)
            mapOf(key.handle to key)
        }
        val statusExpiry = mobileStatusExpiry(now)
        return repository.commitMobileAttestation(
            unit, null, now, enrolledKeys = added, currentTime = clock::instant, teardown = config.plannedTeardown,
        ) { reservations ->
            val wia = issueWia(unit, clock.instant(), statusExpiry, reservations, requestedKey) {
                val signingTime = clock.instant()
                if (signingTime >= config.plannedTeardown) throw WalletProviderException("WUA_ATTESTATION_EXPIRED")
                if (signingTime >= unit.sessionExpiresAt) throw WalletProviderException("WUA_BINDING_FAILED")
            }
            MobileAttestation(wia.compactJwt, StatusIndexKind.WIA_CLIENT_STATUS, wia.status)
        }
    }

    internal fun mobileKeyAttestation(
        unit: UnitRecord,
        nonceValue: String,
        requested: List<P256PublicJwk>,
        proofs: List<String>? = null,
        hardwareAttestation: JsonValue.Object? = null,
    ): String {
        val now = clock.instant()
        if (requested.isEmpty() || requested.size > MAX_MOBILE_HOLDER_KEYS_PER_REQUEST || requested.distinct().size != requested.size ||
            unit.webAuthn.publicKey in requested || requested.any(unit::isWalletPopKey)) {
            throw WalletProviderException("WUA_KEY_BINDING_MISMATCH")
        }
        val statusExpiry = mobileStatusExpiry(now)
        val signed = if ('.' in nonceValue) verifySignedIssuerNonce(nonceValue, config.issuerNonceVerificationKeys, now) else null
        val registered = if (signed == null) {
            config.expectedIssuers.values.distinct().mapNotNull { repository.findNonceByValue(it, nonceValue) }
                .singleOrNull()?.takeIf {
                    it.accountHandle == unit.accountHandle && it.unitHandle == unit.unitHandle &&
                        it.sessionHandle == unit.sessionHandle && !it.consumed && now.isBefore(it.expiresAt) &&
                        statusExpiry.isAfter(it.maximumCredentialValidUntil)
                }
        } else null
        val opaquePidNonce = if (signed == null && registered == null && isOpaquePoaNonce(nonceValue)) {
            repository.findPidNonce(pidNonceDigest(config.runId, nonceValue))?.takeIf {
                now.isBefore(it.expiresAt) && statusExpiry.isAfter(config.plannedTeardown)
            }
        } else null
        if (signed == null && registered == null && opaquePidNonce == null) {
            throw WalletProviderException("WUA_NONCE_BINDING_MISMATCH")
        }
        val pidNonce = if (registered != null) {
            registered.issuanceKind != IssuanceKind.PROOF_OF_AGE
        } else if (opaquePidNonce != null) {
            true
        } else {
            config.expectedIssuers.filterKeys { it != IssuanceKind.PROOF_OF_AGE }.values.any { origin ->
                canonicalHttpsOrigin(origin, allowTrailingSlash = false, label = "PID issuer") == signed?.issuer
            }
        }
        val replacement = requested.any(unit::hasMobileTargetKey)
        if (replacement && (proofs == null || requested.size != 1 || !pidNonce)) {
            throw WalletProviderException("WUA_KEY_BINDING_MISMATCH")
        }
        val newKeys = requested.filter { key -> unit.deviceKeys.values.none { it.publicKey == key } }
        val activeTargets = unit.deviceKeys.values.count { key ->
            key.handle.startsWith(MOBILE_TARGET_PREFIX) && (key.expiresAt?.isAfter(now) != false)
        }
        if (activeTargets + newKeys.size > MAX_MOBILE_TARGET_KEYS) {
            throw WalletProviderException("WUA_KEY_BINDING_MISMATCH")
        }
        if (proofs != null) {
            if (proofs.size != requested.size) throw WalletProviderException("WUA_KEY_BINDING_MISMATCH")
            requested.zip(proofs).forEach { (key, proof) -> verifyMobileKeyProof(proof, key, unit, nonceValue, now) }
        }
        val enrolledAssurance = if (replacement) repository.mobileTargetAssurance(unit, requested.single())
            ?: throw WalletProviderException("WUA_KEY_BINDING_MISMATCH") else null
        val assurance = if (hardwareAttestation != null) {
            val evidence = verifyHttpHardwareAttestation(unit, unit.sessionHandle, nonceValue, requested, hardwareAttestation, now)
            resolveKeyAssurance(evaluateBoundEvidence(unit, unit.sessionHandle, nonceValue, requested, evidence, now))
        } else if (enrolledAssurance != null) {
            // A fresh issuer nonce and PoP rebind the same enrolled key; its hardware assurance is immutable.
            enrolledAssurance
        } else if (proofs != null) {
            resolveKeyAssurance(EvaluatedKeyAssurance(KeyAssuranceLevel.BASIC, KeyAssuranceLevel.BASIC, wscdCertified = false))
        } else {
            if (newKeys.isNotEmpty()) throw WalletProviderException("WUA_KEY_BINDING_MISMATCH")
            resolveKeyAssurance(config.evaluatedAssurance)
        }
        if (enrolledAssurance != null && enrolledAssurance != assurance) {
            throw WalletProviderException("WUA_KEY_BINDING_MISMATCH")
        }
        val expiresAt = now.plusSeconds(KEY_ATTESTATION_TTL_SECONDS).truncatedTo(java.time.temporal.ChronoUnit.SECONDS)
        val enrolledKeys = newKeys.map { mobileDeviceKey(MOBILE_TARGET_PREFIX, it).copy(expiresAt = expiresAt) }
            .associateBy(DeviceKey::handle)
        val targetKeys = requested.mapIndexed { index, key -> DeviceKey("target-$index", key) }
        return repository.commitMobileAttestation(
            unit, registered, clock.instant(), signed, enrolledKeys, holderKeys = requested,
            holderAssurance = assurance.takeIf { pidNonce }, replaceHolderKey = replacement,
            currentTime = clock::instant, teardown = config.plannedTeardown,
            pidNonce = opaquePidNonce,
            pidNonceIssuer = config.expectedIssuers[IssuanceKind.PID_MDOC]
                ?: config.expectedIssuers[IssuanceKind.PID_SD_JWT_VC],
        ) { reservations ->
            val status = allocateWalletStatus(WalletStatusKind.KA, config.kaStatusUri, statusExpiry, statusCandidates, reservations)
            val signingTime = clock.instant()
            if (signingTime >= minOf(config.plannedTeardown, unit.sessionExpiresAt,
                    registered?.expiresAt ?: signed?.expiresAt ?: opaquePidNonce?.expiresAt ?: Instant.MAX)) {
                throw WalletProviderException("WUA_ATTESTATION_EXPIRED")
            }
            val ka = issueKa(targetKeys, nonceValue, signingTime, status, assurance)
            MobileAttestation(ka.compactJwt, StatusIndexKind.KA_KEY_STORAGE_STATUS, status)
        }
    }

    private fun mobileDeviceKey(prefix: String, key: P256PublicJwk): DeviceKey =
        DeviceKey(prefix + Encoding.sha256Hex(key.canonicalJson().toByteArray(Charsets.UTF_8)), key)

    internal fun mobileTrustList(authorization: String?): String {
        mobileCredentialUnit(authorization, clock.instant())
        return config.mobileTrustList ?: throw WalletProviderException("WUA_TRUST_LIST_UNAVAILABLE")
    }

    private fun mobileStatusExpiry(now: Instant): Instant {
        val expiry = config.plannedTeardown.plus(Duration.ofDays(31))
        if (expiry.isAfter(config.statusRootNotAfter) || !now.isBefore(config.plannedTeardown)) {
            throw WalletProviderException("WUA_ATTESTATION_EXPIRED")
        }
        return expiry
    }

    private fun requireActiveSession(authorization: String?, now: Instant): UnitRecord {
        val token = authorization?.removePrefix("Bearer ")
        if (token == null || token == authorization || !token.matches(Regex("[A-Za-z0-9_-]{43}"))) {
            throw WalletProviderException("WUA_BINDING_FAILED")
        }
        val unit = repository.findUnitBySessionTokenHash(Encoding.sha256Hex(token.toByteArray(StandardCharsets.US_ASCII)))
            ?: throw WalletProviderException("WUA_BINDING_FAILED")
        if (!now.isBefore(unit.sessionExpiresAt) || !now.isBefore(config.plannedTeardown) || !isActiveUnit(unit)) {
            throw WalletProviderException("WUA_BINDING_FAILED")
        }
        return unit
    }

    private fun isActiveUnit(unit: UnitRecord): Boolean =
        (unit.state == UnitState.OPERATIONAL || unit.state == UnitState.VALID) &&
            (lifecycle == null || lifecycle.verifierUnitStates(setOf(unit.unitHandle))[unit.unitHandle] == "ACTIVE")

    internal fun requirePidIssuerPeer(peerIdentity: String) {
        if (peerIdentity != config.pidIssuerPeerIdentity) {
            throw WalletProviderException("WUA_ISSUER_PEER_FORBIDDEN")
        }
    }

    internal fun requirePoaIssuerPeer(peerIdentity: String) {
        if (peerIdentity != config.poaIssuerPeerIdentity) {
            throw WalletProviderException("WUA_ISSUER_PEER_FORBIDDEN")
        }
    }

    private fun resolvePeerIssuerRole(authenticatedPeerIdentity: String?): IssuerCallbackRole? {
        if (authenticatedPeerIdentity == null) return null
        return when (authenticatedPeerIdentity) {
            config.pidIssuerPeerIdentity -> IssuerCallbackRole.PID
            config.poaIssuerPeerIdentity -> IssuerCallbackRole.POA
            else -> throw WalletProviderException("WUA_ISSUER_PEER_FORBIDDEN")
        }
    }

    private fun verifyHmac(secret: ByteArray, authenticated: ByteArray, signatureBytes: ByteArray): Boolean {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(secret, "HmacSHA256"))
        return Encoding.constantTimeEqual(mac.doFinal(authenticated), signatureBytes)
    }

    private fun authenticateIssuerCallback(
        payload: ByteArray,
        timestamp: String,
        signature: ByteArray,
        authenticatedPeerIdentity: String? = null,
    ): Pair<JsonValue.Object, IssuerCallbackRole?> {
        val peerRole = resolvePeerIssuerRole(authenticatedPeerIdentity)
        val payloadBytes = payload.copyOf()
        val signatureBytes = signature.copyOf()
        val signedAt = runCatching { Instant.ofEpochSecond(timestamp.toLong()) }.getOrNull()
            ?: throw WalletProviderException("WUA_ISSUER_AUTHENTICATION_FAILED")
        if (Duration.between(signedAt, clock.instant()).abs() > Duration.ofMinutes(1)) {
            throw WalletProviderException("WUA_ISSUER_AUTHENTICATION_FAILED")
        }
        val authenticated = timestamp.toByteArray(StandardCharsets.US_ASCII) + byteArrayOf('.'.code.toByte()) + payloadBytes
        val effectiveRole: IssuerCallbackRole? = if (peerRole != null) {
            if (!verifyHmac(config.callbackSecretFor(peerRole), authenticated, signatureBytes)) {
                throw WalletProviderException("WUA_ISSUER_AUTHENTICATION_FAILED")
            }
            peerRole
        } else if (config.hasDistinctIssuerSecrets()) {
            val matchesPid = verifyHmac(config.callbackSecretFor(IssuerCallbackRole.PID), authenticated, signatureBytes)
            val matchesPoa = verifyHmac(config.callbackSecretFor(IssuerCallbackRole.POA), authenticated, signatureBytes)
            when {
                matchesPid && !matchesPoa -> IssuerCallbackRole.PID
                matchesPoa && !matchesPid -> IssuerCallbackRole.POA
                matchesPid && matchesPoa -> null
                else -> throw WalletProviderException("WUA_ISSUER_AUTHENTICATION_FAILED")
            }
        } else {
            if (!verifyHmac(config.callbackSecretFor(null), authenticated, signatureBytes)) {
                throw WalletProviderException("WUA_ISSUER_AUTHENTICATION_FAILED")
            }
            null
        }
        val json = Json.parse(payloadBytes.toString(StandardCharsets.UTF_8)) as? JsonValue.Object
            ?: throw WalletProviderException("WUA_ISSUER_NONCE_INVALID")
        return json to effectiveRole
    }

    private fun requireAuthorizedIssuerRole(actual: IssuerCallbackRole?, required: IssuerCallbackRole) {
        if (actual != null && actual != required) {
            throw WalletProviderException("WUA_ISSUER_PEER_FORBIDDEN")
        }
    }

    private fun configuredPidOrigins(): Set<String> = setOfNotNull(
        config.expectedIssuers[IssuanceKind.PID_MDOC],
        config.expectedIssuers[IssuanceKind.PID_SD_JWT_VC],
    ).mapTo(linkedSetOf()) { canonicalHttpsOrigin(it, allowTrailingSlash = true, label = "PID issuer") }

    internal fun handleIssuerNonceCallback(
        payload: ByteArray,
        timestamp: String,
        signature: ByteArray,
        authenticatedPeerIdentity: String? = null,
    ): Pair<String, Instant> {
        val (json, role) = authenticateIssuerCallback(payload, timestamp, signature, authenticatedPeerIdentity)
        if (json.fields.keys == setOf("signed_nonce")) {
            val now = clock.instant()
            requireIssuanceOpen(null)
            val nonce = verifySignedIssuerNonce(json.string("signed_nonce"), config.issuerNonceVerificationKeys, now)
            if (role != null) {
                val pidOrigins = configuredPidOrigins()
                val isPidIssuer = nonce.issuer in pidOrigins
                if ((role == IssuerCallbackRole.PID && !isPidIssuer) || (role == IssuerCallbackRole.POA && isPidIssuer)) {
                    throw WalletProviderException("WUA_ISSUER_PEER_FORBIDDEN")
                }
            }
            repository.registerSignedNonce(nonce, now, clock::instant, config.plannedTeardown)
            return nonce.replayId to nonce.expiresAt
        }
        if (json.fields.keys == setOf("poa_nonce", "run_id", "issued_at", "expires_at")) {
            requireAuthorizedIssuerRole(role, IssuerCallbackRole.POA)
            val now = clock.instant()
            requireIssuanceOpen(null)
            val value = json.string("poa_nonce")
            val issuedAt = runCatching { Instant.parse(json.string("issued_at")) }.getOrNull()
            val expiresAt = runCatching { Instant.parse(json.string("expires_at")) }.getOrNull()
            if (json.string("run_id") != config.runId || !isOpaquePoaNonce(value) ||
                issuedAt == null || expiresAt == null || issuedAt > now.plusSeconds(5) ||
                expiresAt != issuedAt.plusSeconds(300) || expiresAt <= now
            ) throw WalletProviderException("WUA_ISSUER_NONCE_INVALID")
            val nonce = PoaIssuerNonce(poaNonceDigest(config.runId, value), issuedAt, expiresAt)
            repository.registerPoaNonce(nonce, now, clock::instant, config.plannedTeardown)
            return nonce.digest to nonce.expiresAt
        }
        if (json.fields.keys == setOf("pid_nonce", "run_id", "issued_at", "expires_at")) {
            requireAuthorizedIssuerRole(role, IssuerCallbackRole.PID)
            val now = clock.instant()
            requireIssuanceOpen(null)
            val value = json.string("pid_nonce")
            val issuedAt = runCatching { Instant.parse(json.string("issued_at")) }.getOrNull()
            val expiresAt = runCatching { Instant.parse(json.string("expires_at")) }.getOrNull()
            if (json.string("run_id") != config.runId || !isOpaquePoaNonce(value) ||
                issuedAt == null || expiresAt == null || issuedAt > now.plusSeconds(5) ||
                expiresAt != issuedAt.plusSeconds(300) || expiresAt <= now
            ) throw WalletProviderException("WUA_ISSUER_NONCE_INVALID")
            val nonce = PidIssuerNonce(pidNonceDigest(config.runId, value), issuedAt, expiresAt)
            repository.registerPidNonce(nonce, now, clock::instant, config.plannedTeardown)
            return nonce.digest to nonce.expiresAt
        }
        val nonce = registerIssuerNonce(json, role)
        return nonce.receiptId to nonce.expiresAt
    }

    fun registerIssuerNonce(payload: ByteArray, timestamp: String, signature: ByteArray): IssuerNonce {
        val (json, role) = authenticateIssuerCallback(payload, timestamp, signature)
        return registerIssuerNonce(json, role)
    }

    private fun registerIssuerNonce(json: JsonValue.Object, role: IssuerCallbackRole? = null): IssuerNonce {
        requireIssuanceOpen(null)
        if (json.fields.keys != setOf(
                "account_handle", "issuance_kind", "issuer", "maximum_credential_valid_until", "nonce",
                "session_handle", "unit_handle",
            )
        ) throw WalletProviderException("WUA_ISSUER_NONCE_INVALID")
        val kind = runCatching { IssuanceKind.valueOf(json.string("issuance_kind")) }.getOrNull()
            ?: throw WalletProviderException("WUA_ISSUER_NONCE_INVALID")
        val expectedRole = if (kind == IssuanceKind.PROOF_OF_AGE) IssuerCallbackRole.POA else IssuerCallbackRole.PID
        requireAuthorizedIssuerRole(role, expectedRole)
        val issuer = json.string("issuer")
        val expectedIssuer = config.expectedIssuers[kind]
            ?: throw WalletProviderException("WUA_TARGET_ISSUER_REJECTED")
        if (issuer != expectedIssuer) throw WalletProviderException("WUA_TARGET_ISSUER_REJECTED")
        val unit = repository.findUnit(json.string("unit_handle"))
            ?: throw WalletProviderException("WUA_NONCE_BINDING_FAILED")
        val now = clock.instant()
        if (unit.accountHandle != json.string("account_handle") || unit.sessionHandle != json.string("session_handle") ||
            unit.state !in setOf(UnitState.OPERATIONAL, UnitState.VALID) || !now.isBefore(unit.sessionExpiresAt)
        ) throw WalletProviderException("WUA_NONCE_BINDING_FAILED")
        val nonce = json.string("nonce")
        if (runCatching { Encoding.decodeBase64Url(nonce).size }.getOrNull() != 32) {
            throw WalletProviderException("WUA_ISSUER_NONCE_INVALID")
        }
        val maximumValidUntil = runCatching { Instant.parse(json.string("maximum_credential_valid_until")) }.getOrNull()
            ?: throw WalletProviderException("WUA_ISSUER_NONCE_INVALID")
        if (!maximumValidUntil.isAfter(now)) throw WalletProviderException("WUA_ISSUER_NONCE_INVALID")
        val record = IssuerNonce(
            secureValues.id128(), unit.accountHandle, unit.unitHandle, unit.sessionHandle, kind, issuer, nonce,
            now, now.plus(Duration.ofMinutes(5)), maximumValidUntil,
        )
        if (!repository.saveNonce(record, clock::instant, config.plannedTeardown)) throw WalletProviderException("WUA_ISSUER_NONCE_REPLAY")
        return record
    }

    private data class ReplayReservation(
        val guard: EvidenceReplayStore,
        val keys: List<String>,
        val errorCode: String,
    )

    internal fun walletAttestationReleaseAt(delay: Duration): Instant = clock.instant().plus(delay)

    internal fun issuanceOpen(earliestReleaseAt: Instant? = null): Boolean =
        clock.instant().isBefore(config.plannedTeardown) &&
            (earliestReleaseAt == null || earliestReleaseAt.isBefore(config.plannedTeardown))

    @Volatile private var attestationRecoveryErased = false

    @Synchronized
    internal fun purgeAttestationRecoveryAtTeardown(): Boolean {
        if (clock.instant().isBefore(config.plannedTeardown)) return false
        if (!attestationRecoveryErased) {
            repository.eraseAttestationRecovery()
            attestationRecoveryErased = true
        }
        return true
    }

    internal fun walletAttestationReleaseOpen(result: IssuanceResult): Boolean {
        val now = clock.instant()
        return now.isBefore(config.plannedTeardown) && result.attestationsValidAt(now)
    }

    private fun IssuanceResult.attestationsValidAt(now: Instant): Boolean =
        // The JWT exp claims use whole seconds, including for rows persisted with fractional instants.
        now.epochSecond < minOf(wia.expiresAt.epochSecond, ka.expiresAt.epochSecond)

    private fun requireIssuanceOpen(earliestReleaseAt: Instant?) {
        if (!issuanceOpen(earliestReleaseAt)) throw WalletProviderException("WUA_ATTESTATION_EXPIRED")
    }

    private fun authenticateUnitForIssuance(command: IssueCommand, now: Instant): UnitRecord {
        requireIssuanceOpen(command.earliestResponseReleaseAt)
        requireId(command.processId, "WUA_BINDING_FAILED")
        if (!command.requestDigest.matches(Regex("^[0-9a-f]{64}$"))) throw WalletProviderException("WUA_BINDING_FAILED")
        val proof = command.walletAttestationEndpoint?.let { endpoint ->
            verifyWalletAttestationAuthorization(command.unitAuthorization, endpoint, command.requestDigest, now,
                repository::findUnitBySessionTokenHash)
        }
        val unit = proof?.unit ?: run {
            val presentedHash = Encoding.sha256(command.unitAuthorization.toByteArray(StandardCharsets.US_ASCII))
            val tokenHash = java.util.HexFormat.of().formatHex(presentedHash)
            val found = repository.findUnitBySessionTokenHash(tokenHash)
                ?: throw WalletProviderException("WUA_BINDING_FAILED")
            if (!Encoding.constantTimeEqual(presentedHash, hex(found.sessionTokenHash))) {
                throw WalletProviderException("WUA_BINDING_FAILED")
            }
            found
        }
        requireIssuanceOpen(command.earliestResponseReleaseAt)
        if (!now.isBefore(unit.sessionExpiresAt)) throw WalletProviderException("WUA_BINDING_FAILED")
        if (unit.state != UnitState.OPERATIONAL && unit.state != UnitState.VALID) {
            throw WalletProviderException("WUA_BINDING_FAILED")
        }
        lifecycle?.requireIssuanceAllowed(unit.unitHandle)
        if (proof != null && !repository.reserveWalletAttestationProof(unit.sessionTokenHash, proof.jti, proof.expiresAt, now)) {
            throw WalletProviderException("WUA_REPLAY")
        }
        return unit
    }

    private fun validateRequestedTargetKeys(command: IssueCommand, unit: UnitRecord): List<P256PublicJwk> {
        val count = if (command.kind == IssuanceKind.PROOF_OF_AGE) 30 else 1
        val requestedKeys = command.targetKeys.toList()
        if (requestedKeys.size != count || requestedKeys.distinct().size != count || requestedKeys.any(unit::isWalletPopKey)) {
            throw WalletProviderException("WUA_KEY_BINDING_MISMATCH")
        }
        return requestedKeys.map { it.requireValid() }
    }

    fun issueWithHardwareEvidence(command: IssueCommand, evidence: HardwareKeyEvidence): IssuanceResult {
        val now = clock.instant()
        val unit = authenticateUnitForIssuance(command, now)
        return issueWithAuthenticatedHardwareEvidence(command, evidence, now, unit, validateRequestedTargetKeys(command, unit))
    }

    private fun issueWithAuthenticatedHardwareEvidence(
        command: IssueCommand,
        evidence: HardwareKeyEvidence,
        now: Instant,
        unit: UnitRecord,
        requestedKeys: List<P256PublicJwk>,
    ): IssuanceResult {
        val targetSpkis = requestedKeys.map { it.toPublicKey().encoded }
        when (evidence) {
            is HardwareKeyEvidence.AndroidKeyAttestationEvidence,
            is HardwareKeyEvidence.AppleAppAttestEvidence,
            -> if (config.strictAssuranceRequired) {
                throw WalletProviderException("WUA_UNVERIFIED_HARDWARE_EVIDENCE_REJECTED")
            }
            is HardwareKeyEvidence.VerifiedAndroidKeyEvidence -> {
                if (targetSpkis.size != 1 || !Encoding.constantTimeEqual(evidence.verified.leafPublicKeySpkiDer, targetSpkis[0])) {
                    throw WalletProviderException("WUA_KEY_BINDING_MISMATCH")
                }
            }
            is HardwareKeyEvidence.VerifiedAndroidKeyBatchEvidence -> {
                if (evidence.chains.size != targetSpkis.size) {
                    throw WalletProviderException("WUA_KEY_BINDING_MISMATCH")
                }
                for (i in targetSpkis.indices) {
                    if (!Encoding.constantTimeEqual(evidence.chains[i].leafPublicKeySpkiDer, targetSpkis[i])) {
                        throw WalletProviderException("WUA_KEY_BINDING_MISMATCH")
                    }
                }
            }
            is HardwareKeyEvidence.VerifiedAppleAppAttestEvidence -> {
                if (targetSpkis.size != 1 || !Encoding.constantTimeEqual(evidence.verified.leafPublicKeySpkiDer, targetSpkis[0])) {
                    throw WalletProviderException("WUA_KEY_BINDING_MISMATCH")
                }
            }
            is HardwareKeyEvidence.VerifiedAppleAppAttestBatchEvidence -> {
                if (evidence.attestations.size != targetSpkis.size) {
                    throw WalletProviderException("WUA_KEY_BINDING_MISMATCH")
                }
                if (evidence.attestations.map { it.keyId }.toSet().size != targetSpkis.size) {
                    throw WalletProviderException("WUA_APP_ATTEST_REPLAY")
                }
                for (i in targetSpkis.indices) {
                    if (!Encoding.constantTimeEqual(evidence.attestations[i].leafPublicKeySpkiDer, targetSpkis[i])) {
                        throw WalletProviderException("WUA_KEY_BINDING_MISMATCH")
                    }
                }
            }
            is HardwareKeyEvidence.CertifiedRemoteHsmWscdEvidence -> Unit
            HardwareKeyEvidence.SoftwareKeyEvidence -> Unit
        }
        val evaluated = evaluateBoundEvidence(unit, command.processId, command.nonce, requestedKeys, evidence, now)
        val replayReservation = when (evidence) {
            is HardwareKeyEvidence.CertifiedRemoteHsmWscdEvidence -> ReplayReservation(
                guard = hsmChallengeReplayGuard,
                keys = listOf(Encoding.sha256Hex(evidence.signedChallenge)),
                errorCode = "WUA_WSCD_CHALLENGE_REPLAY",
            )
            is HardwareKeyEvidence.VerifiedAppleAppAttestEvidence -> ReplayReservation(
                guard = appleAppAttestReplayGuard,
                keys = listOf(evidence.verified.keyId),
                errorCode = "WUA_APP_ATTEST_REPLAY",
            )
            is HardwareKeyEvidence.VerifiedAppleAppAttestBatchEvidence -> ReplayReservation(
                guard = appleAppAttestReplayGuard,
                keys = evidence.attestations.map { it.keyId },
                errorCode = "WUA_APP_ATTEST_REPLAY",
            )
            else -> null
        }
        return issueInternal(
            command = command,
            evaluatedAssurance = evaluated,
            now = now,
            authenticatedUnit = unit,
            replayReservation = replayReservation,
        )
    }

    private fun androidAttestationChallenge(nonce: String): ByteArray =
        if ('.' in nonce) Encoding.sha256(nonce.toByteArray(Charsets.US_ASCII))
        else runCatching { Encoding.decodeBase64Url(nonce) }
            .getOrElse { throw WalletProviderException("WUA_ANDROID_KEY_ATTESTATION_INVALID") }

    private fun evaluateBoundEvidence(
        unit: UnitRecord,
        processId: String,
        nonce: String,
        requestedKeys: List<P256PublicJwk>,
        evidence: HardwareKeyEvidence,
        now: Instant,
    ): EvaluatedKeyAssurance {
        val expectedAndroidChallenge = when (evidence) {
            is HardwareKeyEvidence.VerifiedAndroidKeyEvidence,
            is HardwareKeyEvidence.VerifiedAndroidKeyBatchEvidence,
            -> androidAttestationChallenge(nonce)
            else -> null
        }
        val expectedAppleClientDataHash = when (evidence) {
            is HardwareKeyEvidence.VerifiedAppleAppAttestEvidence,
            is HardwareKeyEvidence.VerifiedAppleAppAttestBatchEvidence,
            -> KeyAssuranceEvaluator.canonicalAppleAppAttestClientDataHash(
                runId = config.runId,
                unitHandle = unit.unitHandle,
                processId = processId,
                nonce = nonce,
                targetKeys = requestedKeys,
            )
            else -> null
        }
        val expectedHsmChallenge = if (evidence is HardwareKeyEvidence.CertifiedRemoteHsmWscdEvidence) {
            KeyAssuranceEvaluator.canonicalHsmChallenge(
                runId = config.runId,
                unitHandle = unit.unitHandle,
                processId = processId,
                nonce = nonce,
                targetKeys = requestedKeys,
            )
        } else null
        return KeyAssuranceEvaluator.evaluate(
            evidence = evidence,
            now = now,
            minOsPatchLevel = config.minOsPatchLevel,
            remoteHsmPolicy = if (evidence is HardwareKeyEvidence.CertifiedRemoteHsmWscdEvidence) config.remoteHsmWscdPolicy else null,
            expectedHsmChallenge = expectedHsmChallenge,
            hsmChallengeReplayGuard = null,
            expectedAndroidChallenge = expectedAndroidChallenge,
            expectedAppleClientDataHash = expectedAppleClientDataHash,
        )
    }

    internal fun issueWithHttpHardwareAttestation(
        command: IssueCommand,
        hardwareAttestation: JsonValue.Object,
    ): IssuanceResult {
        val now = clock.instant()
        // Authenticate and authorize the wallet unit BEFORE any hardware attestation crypto/parsing.
        val unit = authenticateUnitForIssuance(command, now)
        val requestedKeys = validateRequestedTargetKeys(command, unit)
        val evidence = verifyHttpHardwareAttestation(unit, command.processId, command.nonce, requestedKeys, hardwareAttestation, now)
        return issueWithAuthenticatedHardwareEvidence(command, evidence, now, unit, requestedKeys)
    }

    private fun verifyHttpHardwareAttestation(
        unit: UnitRecord,
        processId: String,
        nonce: String,
        requestedKeys: List<P256PublicJwk>,
        hardwareAttestation: JsonValue.Object,
        now: Instant,
    ): HardwareKeyEvidence {
        val targetSpkis = requestedKeys.map { it.toPublicKey().encoded }
        val type = hardwareAttestation.string("type")
        return when (type) {
            "android_key_attestation" -> {
                val verifier = requireHardwareDeviceEvidenceVerifier()
                val challengeBytes = androidAttestationChallenge(nonce)
                val chainsField = hardwareAttestation.fields["certificate_chains"]
                if (chainsField != null) {
                    val outerValues = (chainsField as? JsonValue.Array)?.values
                        ?: throw WalletProviderException("WUA_ANDROID_KEY_ATTESTATION_INVALID")
                    if (outerValues.size != targetSpkis.size) {
                        throw WalletProviderException("WUA_KEY_BINDING_MISMATCH")
                    }
                    val verifiedChains = outerValues.mapIndexed { index, chainNode ->
                        val chainValues = (chainNode as? JsonValue.Array)?.values
                            ?: throw WalletProviderException("WUA_ANDROID_KEY_ATTESTATION_INVALID")
                        val chainDer = chainValues.map {
                            val b64 = (it as? JsonValue.StringValue)?.value
                                ?: throw WalletProviderException("WUA_ANDROID_KEY_ATTESTATION_INVALID")
                            decodeAttestationBase64(b64, maxBytes = 16 * 1024)
                        }
                        verifier.verifyAndroid(
                            chain = chainDer,
                            expectedChallenge = challengeBytes,
                            expectedHolderPublicKeySpkiDer = targetSpkis[index],
                            now = now,
                            expectedPurpose = AndroidKeyPurpose.CREDENTIAL_HOLDER,
                        ).platformKeyEvidence ?: throw WalletProviderException("WUA_ANDROID_KEY_ATTESTATION_INVALID")
                    }
                    if (verifiedChains.size == 1) {
                        HardwareKeyEvidence.VerifiedAndroidKeyEvidence(verifiedChains[0])
                    } else {
                        HardwareKeyEvidence.VerifiedAndroidKeyBatchEvidence(verifiedChains)
                    }
                } else {
                    if (targetSpkis.size != 1) {
                        throw WalletProviderException("WUA_KEY_BINDING_MISMATCH")
                    }
                    val chainValues = (hardwareAttestation.fields["certificate_chain"] as? JsonValue.Array)?.values
                        ?: throw WalletProviderException("WUA_ANDROID_KEY_ATTESTATION_INVALID")
                    val chainDer = chainValues.map {
                        val b64 = (it as? JsonValue.StringValue)?.value
                            ?: throw WalletProviderException("WUA_ANDROID_KEY_ATTESTATION_INVALID")
                        decodeAttestationBase64(b64, maxBytes = 16 * 1024)
                    }
                    val verified = verifier.verifyAndroid(
                        chain = chainDer,
                        expectedChallenge = challengeBytes,
                        expectedHolderPublicKeySpkiDer = targetSpkis[0],
                        now = now,
                        expectedPurpose = AndroidKeyPurpose.CREDENTIAL_HOLDER,
                    ).platformKeyEvidence ?: throw WalletProviderException("WUA_ANDROID_KEY_ATTESTATION_INVALID")
                    HardwareKeyEvidence.VerifiedAndroidKeyEvidence(verified)
                }
            }
            "apple_app_attest" -> {
                val verifier = requireHardwareDeviceEvidenceVerifier()
                val clientDataHash = KeyAssuranceEvaluator.canonicalAppleAppAttestClientDataHash(
                    runId = config.runId,
                    unitHandle = unit.unitHandle,
                    processId = processId,
                    nonce = nonce,
                    targetKeys = requestedKeys,
                )
                val batchField = hardwareAttestation.fields["attestations"]
                if (batchField != null) {
                    val items = (batchField as? JsonValue.Array)?.values
                        ?: throw WalletProviderException("WUA_APP_ATTEST_INVALID")
                    if (items.size != targetSpkis.size) {
                        throw WalletProviderException("WUA_KEY_BINDING_MISMATCH")
                    }
                    val verifiedList = items.mapIndexed { index, item ->
                        val obj = item as? JsonValue.Object
                            ?: throw WalletProviderException("WUA_APP_ATTEST_INVALID")
                        val attestationObject = decodeAttestationBase64(
                            obj.string("attestation_object"),
                            maxBytes = 128 * 1024,
                        )
                        val keyId = obj.string("key_id")
                        val verified = verifier.verifyApple(
                            attestationObject = attestationObject,
                            clientDataHash = clientDataHash,
                            keyId = keyId,
                            now = now,
                        ).appIntegritySignal ?: throw WalletProviderException("WUA_APP_ATTEST_INVALID")
                        if (!Encoding.constantTimeEqual(verified.leafPublicKeySpkiDer, targetSpkis[index])) {
                            throw WalletProviderException("WUA_KEY_BINDING_MISMATCH")
                        }
                        verified
                    }
                    if (verifiedList.size == 1) {
                        HardwareKeyEvidence.VerifiedAppleAppAttestEvidence(verifiedList[0])
                    } else {
                        HardwareKeyEvidence.VerifiedAppleAppAttestBatchEvidence(verifiedList)
                    }
                } else {
                    if (targetSpkis.size != 1) {
                        throw WalletProviderException("WUA_KEY_BINDING_MISMATCH")
                    }
                    val attestationObject = decodeAttestationBase64(
                        hardwareAttestation.string("attestation_object"),
                        maxBytes = 128 * 1024,
                    )
                    val keyId = hardwareAttestation.string("key_id")
                    val verified = verifier.verifyApple(
                        attestationObject = attestationObject,
                        clientDataHash = clientDataHash,
                        keyId = keyId,
                        now = now,
                    ).appIntegritySignal ?: throw WalletProviderException("WUA_APP_ATTEST_INVALID")
                    if (!Encoding.constantTimeEqual(verified.leafPublicKeySpkiDer, targetSpkis[0])) {
                        throw WalletProviderException("WUA_KEY_BINDING_MISMATCH")
                    }
                    HardwareKeyEvidence.VerifiedAppleAppAttestEvidence(verified)
                }
            }
            "remote_hsm_wscd" -> {
                val certFactory = java.security.cert.CertificateFactory.getInstance("X.509")
                val leafDer = decodeAttestationBase64(hardwareAttestation.string("wscd_certificate"), maxBytes = 16 * 1024)
                val leafCert = runCatching {
                    certFactory.generateCertificate(leafDer.inputStream()) as java.security.cert.X509Certificate
                }.getOrElse { throw WalletProviderException("WUA_WSCD_CERTIFICATE_INVALID") }
                val intermediateCerts = (hardwareAttestation.fields["intermediate_certificates"] as? JsonValue.Array)
                    ?.values.orEmpty().map {
                        val b64 = (it as? JsonValue.StringValue)?.value
                            ?: throw WalletProviderException("WUA_WSCD_CERTIFICATE_INVALID")
                        val der = decodeAttestationBase64(b64, maxBytes = 16 * 1024)
                        runCatching {
                            certFactory.generateCertificate(der.inputStream()) as java.security.cert.X509Certificate
                        }.getOrElse { throw WalletProviderException("WUA_WSCD_CERTIFICATE_INVALID") }
                    }
                val sigBytes = decodeAttestationBase64(hardwareAttestation.string("hsm_attestation_signature"), maxBytes = 256)
                val challengeBytes = decodeAttestationBase64(hardwareAttestation.string("signed_challenge"), maxBytes = 4096)
                HardwareKeyEvidence.CertifiedRemoteHsmWscdEvidence(
                    wscdCertificate = leafCert,
                    hsmAttestationSignature = sigBytes,
                    signedChallenge = challengeBytes,
                    intermediateCertificates = intermediateCerts,
                )
            }
            else -> throw WalletProviderException("WUA_HARDWARE_EVIDENCE_UNSUPPORTED")
        }
    }

    fun issue(
        command: IssueCommand,
        evaluatedAssurance: EvaluatedKeyAssurance? = config.evaluatedAssurance,
    ): IssuanceResult {
        val now = clock.instant()
        return issueInternal(
            command = command,
            evaluatedAssurance = evaluatedAssurance,
            now = now,
            authenticatedUnit = null,
            replayReservation = null,
        )
    }

    private fun issueInternal(
        command: IssueCommand,
        evaluatedAssurance: EvaluatedKeyAssurance?,
        now: Instant,
        authenticatedUnit: UnitRecord?,
        replayReservation: ReplayReservation?,
    ): IssuanceResult {
        val resolvedAssurance = resolveKeyAssurance(evaluatedAssurance)
        val unit = authenticatedUnit ?: authenticateUnitForIssuance(command, now)
        val requestedKeys = validateRequestedTargetKeys(command, unit)
        if (fullSelfCareEnabled && unit.webAuthn.publicKey in requestedKeys) {
            throw WalletProviderException("WUA_INDEPENDENT_RECOVERY_REQUIRED")
        }
        val targetKeys = requestedKeys.mapIndexed { index, jwk ->
            DeviceKey("target-$index", jwk)
        }
        val evidenceIssuedAt = deviceEvidenceVerifier.verifyTargetKeys(
            command.deviceEvidence, config.runId, unit.unitHandle, command.processId, command.nonce, requestedKeys,
        )
        // A stored request from before adapter verification is ineligible for reconciliation;
        // bind resolved assurance levels into the digest so replays cannot return mismatched KA assurance.
        val requestDigest = Encoding.sha256Hex(
            "device-bound-ka-v2:${resolvedAssurance.first}:${resolvedAssurance.second}:${command.requestDigest}"
                .toByteArray(StandardCharsets.US_ASCII) +
                Encoding.sha256(checkNotNull(command.deviceEvidence).payload),
        )
        repository.findStoredIssuance(command.processId, command.kind)?.let { stored ->
            val process = repository.findProcess(command.processId)
                ?: throw WalletProviderException("WUA_AMBIGUOUS_RESULT")
            if (process.accountHandle != unit.accountHandle || process.unitHandle != unit.unitHandle ||
                process.sessionHandle != unit.sessionHandle || stored.invalidated ||
                !Encoding.constantTimeEqual(
                    stored.requestDigest.toByteArray(StandardCharsets.US_ASCII),
                    requestDigest.toByteArray(StandardCharsets.US_ASCII),
                )
            ) throw WalletProviderException("WUA_ATTESTATION_REPLAY")
            if (!stored.result.attestationsValidAt(now)) {
                throw WalletProviderException("WUA_ATTESTATION_EXPIRED")
            }
            requireIssuanceOpen(command.earliestResponseReleaseAt)
            return requireExactPaddedResponse(command, stored.result)
        }
        val expectedIssuer = config.expectedIssuers[command.kind]
            ?: throw WalletProviderException("WUA_NONCE_BINDING_MISMATCH")
        val registered = repository.findNonceByValue(command.issuer, command.nonce)
        val poaNonce = if (registered == null && command.kind == IssuanceKind.PROOF_OF_AGE &&
            command.issuer == expectedIssuer && isOpaquePoaNonce(command.nonce)) {
            repository.findPoaNonce(poaNonceDigest(config.runId, command.nonce))
        } else null
        val pidNonce = if (registered == null && poaNonce == null &&
            command.kind in setOf(IssuanceKind.PID_MDOC, IssuanceKind.PID_SD_JWT_VC) &&
            command.issuer == expectedIssuer && isOpaquePoaNonce(command.nonce)) {
            repository.findPidNonce(pidNonceDigest(config.runId, command.nonce))
        } else null
        val nonce = registered ?: poaNonce?.let {
            IssuerNonce(it.digest, unit.accountHandle, unit.unitHandle, unit.sessionHandle, command.kind, command.issuer,
                command.nonce, it.issuedAt, it.expiresAt, config.plannedTeardown)
        } ?: pidNonce?.let {
            IssuerNonce(it.digest, unit.accountHandle, unit.unitHandle, unit.sessionHandle, command.kind, command.issuer,
                command.nonce, it.issuedAt, it.expiresAt, config.plannedTeardown)
        } ?: throw WalletProviderException("WUA_NONCE_BINDING_MISMATCH")
        if (!now.isBefore(nonce.expiresAt)) throw WalletProviderException("WUA_ATTESTATION_EXPIRED")
        if (nonce.accountHandle != unit.accountHandle || nonce.unitHandle != unit.unitHandle ||
            nonce.sessionHandle != unit.sessionHandle || nonce.issuanceKind != command.kind ||
            nonce.issuer != expectedIssuer || command.issuer != expectedIssuer
        ) throw WalletProviderException("WUA_NONCE_BINDING_MISMATCH")
        val statusExpiry = config.plannedTeardown.plus(Duration.ofDays(31))
        if (statusExpiry.isAfter(config.statusRootNotAfter) || statusExpiry.isBefore(now.plus(Duration.ofDays(31))) ||
            !statusExpiry.isAfter(nonce.maximumCredentialValidUntil)
        ) throw WalletProviderException("WUA_ATTESTATION_EXPIRED")

        val consumedReplayKeys = mutableListOf<String>()
        if (replayReservation != null) {
            for (key in replayReservation.keys) {
                val admitted = try {
                    replayReservation.guard.consume(key)
                } catch (failure: Throwable) {
                    consumedReplayKeys.forEach(replayReservation.guard::release)
                    throw failure
                }
                if (!admitted) {
                    consumedReplayKeys.forEach(replayReservation.guard::release)
                    throw WalletProviderException(replayReservation.errorCode)
                }
                consumedReplayKeys.add(key)
            }
        }
        val preparation = IssuancePreparation(
            requestDigest, command.processId, command.kind, unit, nonce, targetKeys, fullSelfCareEnabled,
            requireCommitOpen = {
                requireIssuanceOpen(command.earliestResponseReleaseAt)
                if (clock.instant() >= minOf(nonce.expiresAt, unit.sessionExpiresAt)) {
                    throw WalletProviderException("WUA_ATTESTATION_EXPIRED")
                }
            },
            poaNonce = poaNonce,
            pidNonce = pidNonce,
            requireReplayOpen = {
                requireIssuanceOpen(command.earliestResponseReleaseAt)
            },
        )
        return try {
            repository.commitIssuance(preparation) { existing, reservations ->
                validateProcess(existing, command, nonce, now)
                val canonicalTargets = targetKeys.map { it.publicKey.canonicalJson() }
                val alreadyUsed = existing?.usedTargetKeys.orEmpty()
                if (canonicalTargets.any { it in alreadyUsed }) throw WalletProviderException("WUA_KEY_BINDING_MISMATCH")
                requireFreshTargetKeyEvidence(evidenceIssuedAt, nonce)
                val wia = existing?.wia ?: issueWia(unit, now, statusExpiry, reservations)
                val kaStatus = allocateWalletStatus(
                    WalletStatusKind.KA, config.kaStatusUri, statusExpiry, statusCandidates, reservations, wia.status.index,
                )
                requireFreshTargetKeyEvidence(evidenceIssuedAt, nonce)
                val ka = issueKa(targetKeys, nonce.nonce, now, kaStatus, resolvedAssurance)
                if (Thread.currentThread().isInterrupted) throw WalletProviderException("WUA_AMBIGUOUS_RESULT")
                val process = IssuanceProcess(
                    command.processId, unit.accountHandle, unit.unitHandle, unit.sessionHandle, nonce.issuer,
                    existing?.kind ?: command.kind, wia, alreadyUsed + canonicalTargets,
                    existing?.completedKinds.orEmpty() + command.kind,
                )
                val response = command.walletAttestationEndpoint?.let { WalletAttestationResponse(command.processId, wia, ka) }
                IssuanceCommit(process, IssuanceResult(command.processId, wia, ka, response))
            }.let { requireExactPaddedResponse(command, it) }
        } catch (failure: Throwable) {
            if (replayReservation != null) {
                consumedReplayKeys.forEach(replayReservation.guard::release)
            }
            throw failure
        }
    }

    private fun requireExactPaddedResponse(command: IssueCommand, result: IssuanceResult): IssuanceResult {
        // V16 never persisted the wire padding. After an upgrade, unavailable exact bytes fail closed.
        if (command.walletAttestationEndpoint != null && result.paddedResponse == null) {
            throw WalletProviderException("WUA_AMBIGUOUS_RESULT")
        }
        return result
    }

    private fun requireFreshTargetKeyEvidence(issuedAt: Instant, nonce: IssuerNonce) {
        val now = clock.instant()
        if (!now.isBefore(nonce.expiresAt)) throw WalletProviderException("WUA_ATTESTATION_EXPIRED")
        if (issuedAt.isBefore(nonce.issuedAt) || issuedAt.isAfter(now) || !now.isBefore(issuedAt.plusSeconds(60))) {
            throw WalletProviderException("WUA_TARGET_KEY_EVIDENCE_INVALID")
        }
    }

    fun cleanup(
        command: CleanupCommand,
        proof: WalletWorkloadProof? = null,
        signedBody: ByteArray = command.canonicalBody(),
    ): CleanupCommit {
        val body = signedBody.copyOf()
        val workloadKey = config.pidCleanupWorkloadKey
        if (proof == null || workloadKey == null || proof.credentialId != PID_CLEANUP_CREDENTIAL ||
            proof.workloadId != PID_CLEANUP_WORKLOAD || proof.audience != WalletLifecycleService.EXPECTED_RECIPIENT_AUDIENCE ||
            !body.contentEquals(command.canonicalBody()) ||
            !proof.verifies(workloadKey, PID_CLEANUP_CAPABILITY, body, clock.instant())
        ) throw WalletProviderException("WUA_BINDING_FAILED")
        requireId(command.runId, "WUA_BINDING_FAILED")
        if (command.runId != config.runId || !command.commandDigest.matches(Regex("^[0-9a-f]{64}$")) ||
            !command.wiaDigest.matches(Regex("^[0-9a-f]{64}$")) || !command.kaDigest.matches(Regex("^[0-9a-f]{64}$"))
        ) throw WalletProviderException("WUA_BINDING_FAILED")
        if (Encoding.sha256Hex(command.canonicalBody(includeDigest = false)) != command.commandDigest) {
            throw WalletProviderException("WUA_BINDING_FAILED")
        }
        return commitCleanup(command, clock.instant())
    }

    internal fun requireTerminalizationBearer(authorization: String?) {
        val expected = config.terminalizationBearer ?: throw WalletProviderException("WUA_BINDING_FAILED")
        if (authorization == null || !Encoding.constantTimeEqual("Bearer $expected".toByteArray(Charsets.US_ASCII),
                authorization.toByteArray(Charsets.UTF_8))) throw WalletProviderException("WUA_BINDING_FAILED")
    }

    internal fun terminalizeEpoch(command: JsonValue.Object): String {
        val now = clock.instant()
        requireRun(command.string("run_id"))
        if (command.string("profile_id") != "synthetic-proof-of-age-mdoc-v1" || !now.isBefore(config.plannedTeardown) ||
            !command.string("epoch_id").matches(Regex("[1-9][0-9]{0,18}"))) {
            throw WalletProviderException("WUA_BINDING_FAILED")
        }
        requireId(command.string("access_token_jti"), "WUA_BINDING_FAILED")
        requireId(command.string("grant_jti"), "WUA_BINDING_FAILED")
        val wia = command.string("wia_sha256")
        val ka = command.string("ka_sha256")
        val hex = Regex("[0-9a-f]{64}")
        if (!hex.matches(wia) || !hex.matches(ka)) throw WalletProviderException("WUA_BINDING_FAILED")
        val process = repository.findIssuanceIdByDigests(wia, ka) ?: throw WalletProviderException("WUA_BINDING_FAILED")
        val cleanup = CleanupCommand("", config.runId, process, wia, ka)
        val cleanupDigest = Encoding.sha256Hex(cleanup.canonicalBody(includeDigest = false))
        val digest = Encoding.sha256Hex(Json.canonical(command).toByteArray(Charsets.UTF_8))
        val signingInput = digest.toByteArray(Charsets.US_ASCII)
        val signature = keys.signEs256(config.cleanupSigner.logicalKeyId, signingInput.copyOf())
        config.cleanupSigner.verifyLowSEs256(signingInput, signature, "WUA_BINDING_FAILED")
        val committed = commitCleanup(cleanup.copy(commandDigest = cleanupDigest), now)
        val receipt = Json.parse(String(Encoding.decodeBase64Url(committed.compactReceipt.split('.')[1]), Charsets.UTF_8))
            as? JsonValue.Object ?: throw WalletProviderException("WUA_BINDING_FAILED")
        val committedAt = (receipt.fields["iat"] as? JsonValue.NumberValue)?.value
            ?: throw WalletProviderException("WUA_BINDING_FAILED")
        return Json.objectOf("command_digest" to Json.quote(digest), "committed_at" to committedAt,
            "signature" to Json.quote(Encoding.base64Url(signature)))
    }

    private fun commitCleanup(command: CleanupCommand, now: Instant): CleanupCommit {
        val payload = Json.objectOf(
            "command_sha256" to Json.quote(command.commandDigest),
            "committed" to "true",
            "exp" to now.plusSeconds(60).epochSecond.toString(),
            "iat" to now.epochSecond.toString(),
            "issuance_id" to Json.quote(command.issuanceId),
            "ka_sha256" to Json.quote(command.kaDigest),
            "profile_id" to Json.quote(config.profileId),
            "run_id" to Json.quote(command.runId),
            "wia_sha256" to Json.quote(command.wiaDigest),
        )
        val receipt = sign(config.cleanupSigner, "application/vnd.bg-open-wallet.wallet-cleanup-receipt.v1+jwt", payload, false)
        return repository.commitCleanup(command, receipt)
    }

    fun ready(): Boolean {
        val probes = listOf(
            ReadinessProbe(repositoryReadinessInFlight) {
                repository.ping() && runCatching {
                    (statusCandidates as? WalletStatusLayout)?.ensureGenesisLayouts(config.wiaStatusUri, config.kaStatusUri)
                    true
                }.getOrDefault(false)
            },
            ReadinessProbe(keyReadinessInFlight) { keys.ready() },
        )
        if (probes.any { it.inFlight.get()?.timedOut?.get() == true }) return false
        val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(READINESS_TOTAL_TIMEOUT_MILLIS)
        val active = probes.mapIndexed { index, probe ->
            var flight: InFlightReadinessProbe? = null
            var started = false
            while (flight == null) {
                val existing = probe.inFlight.get()
                if (existing != null) {
                    flight = existing
                } else {
                    val created = InFlightReadinessProbe()
                    if (probe.inFlight.compareAndSet(null, created)) {
                        flight = created
                        started = true
                    }
                }
            }
            if (started) {
                val worker = Thread.ofVirtual().name("wallet-provider-readiness-$index").unstarted {
                    var outcome = false
                    try {
                        outcome = runCatching(probe.call).getOrDefault(false)
                    } finally {
                        flight.result.complete(outcome)
                        probe.inFlight.compareAndSet(flight, null)
                    }
                }
                flight.thread = worker
                worker.start()
            }
            flight
        }
        var allReady = true
        for (flight in active) {
            if (flight.timedOut.get()) {
                allReady = false
                continue
            }
            val remaining = (deadline - System.nanoTime()).coerceAtLeast(0)
            val probeReady = try {
                flight.result.get(remaining, TimeUnit.NANOSECONDS)
            } catch (_: TimeoutException) {
                flight.timedOut.set(true)
                flight.thread?.interrupt()
                false
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                false
            } catch (_: Exception) {
                false
            }
            if (!probeReady) allReady = false
        }
        return allReady
    }

    fun rejectWusInvocation(): Nothing = throw WalletProviderException("WUA_WUS_DISABLED")

    internal fun requireRun(runId: String) {
        if (runId != config.runId) throw WalletProviderException("WUA_BINDING_FAILED")
    }

    internal fun requireProfile(profileId: String) {
        if (profileId != config.profileId) throw WalletProviderException("WUA_BINDING_FAILED")
    }

    private fun validateProcess(existing: IssuanceProcess?, command: IssueCommand, nonce: IssuerNonce, now: Instant) {
        if (existing == null) {
            if (command.kind == IssuanceKind.PID_SD_JWT_VC) throw WalletProviderException("WUA_PID_FORMAT_ORDER_INVALID")
            return
        }
        if (existing.accountHandle != nonce.accountHandle || existing.unitHandle != nonce.unitHandle ||
            existing.sessionHandle != nonce.sessionHandle || existing.issuer != nonce.issuer ||
            existing.wia.expiresAt <= now || existing.kind == IssuanceKind.PROOF_OF_AGE ||
            command.kind != IssuanceKind.PID_SD_JWT_VC || IssuanceKind.PID_SD_JWT_VC in existing.completedKinds
        ) throw WalletProviderException("WUA_ATTESTATION_REPLAY")
    }

    private fun issueWia(
        unit: UnitRecord,
        now: Instant,
        statusExpiry: Instant,
        reservations: WalletStatusReservations,
        popKey: P256PublicJwk = unit.enrolledWalletPop()?.publicKey ?: throw WalletProviderException("WUA_BINDING_FAILED"),
        requireSigningOpen: () -> Unit = {},
    ): IssuedWia {
        val status = allocateWalletStatus(WalletStatusKind.WIA, config.wiaStatusUri, statusExpiry, statusCandidates, reservations)
        val payload = Json.objectOf(
            "client_status" to Json.objectOf(
                "exp" to statusExpiry.epochSecond.toString(),
                "status" to Json.objectOf(
                    "status_list" to Json.objectOf(
                        "idx" to status.index.toString(),
                        "uri" to Json.quote(status.uri),
                    ),
                ),
            ),
            "cnf" to Json.objectOf("jwk" to popKey.canonicalJson()),
            "exp" to now.plus(Duration.ofMinutes(15)).epochSecond.toString(),
            "sub" to Json.quote(config.clientId),
            "wallet_link" to Json.quote(config.walletLink),
            "wallet_name" to Json.quote("bg-open-wallet-synthetic"),
            "wallet_solution_certification_information" to Json.quote(config.walletCertificationUri),
            "wallet_version" to Json.quote(config.walletVersion),
        )
        requireSigningOpen()
        val compact = sign(config.wiaSigner, "oauth-client-attestation+jwt", payload)
        return IssuedWia(
            compact, Encoding.sha256Hex(compact.toByteArray(StandardCharsets.US_ASCII)), now,
            now.plus(Duration.ofMinutes(15)), status,
        )
    }

    private fun resolveKeyAssurance(evaluatedAssurance: EvaluatedKeyAssurance?): Pair<String, String> {
        if (evaluatedAssurance != null) {
            if ((evaluatedAssurance.keyStorage == KeyAssuranceLevel.HIGH ||
                    evaluatedAssurance.userAuthentication == KeyAssuranceLevel.HIGH) &&
                !evaluatedAssurance.wscdCertified && !evaluatedAssurance.verifiedStrongBox
            ) {
                throw WalletProviderException("WUA_UNVERIFIED_HIGH_ASSURANCE_REJECTED")
            }
            return evaluatedAssurance.keyStorage.wireValue to evaluatedAssurance.userAuthentication.wireValue
        }
        val legacySyntheticHarnessCompat = !config.strictAssuranceRequired &&
            config.profileId == SYNTHETIC_ONBOARDING_PROFILE_ID &&
            config.clientId == SYNTHETIC_ONBOARDING_CLIENT_ID &&
            hardwareDeviceEvidenceVerifier == null
        if (config.syntheticWireHighCompat || legacySyntheticHarnessCompat) {
            return KA_HIGH_ASSURANCE to KA_HIGH_ASSURANCE
        }
        throw WalletProviderException("WUA_KEY_ASSURANCE_EVIDENCE_REQUIRED")
    }

    private fun issueKa(
        targetKeys: List<DeviceKey>,
        nonceValue: String,
        now: Instant,
        status: StatusReference,
        resolvedAssurance: Pair<String, String>,
    ): IssuedKa {
        val (keyStorageWire, userAuthWire) = resolvedAssurance
        val payload = Json.objectOf(
            "attested_keys" to targetKeys.joinToString(prefix = "[", postfix = "]") { it.publicKey.canonicalJson() },
            "certification" to Json.quote(config.certificationUri),
            "exp" to now.plusSeconds(KEY_ATTESTATION_TTL_SECONDS).epochSecond.toString(),
            "iat" to now.epochSecond.toString(),
            "key_storage" to "[${Json.quote(keyStorageWire)}]",
            "key_storage_status" to Json.objectOf(
                "exp" to status.expiresAt.epochSecond.toString(),
                "status" to Json.objectOf(
                    "status_list" to Json.objectOf(
                        "idx" to status.index.toString(),
                        "uri" to Json.quote(status.uri),
                    ),
                ),
            ),
            "nonce" to Json.quote(nonceValue),
            "user_authentication" to "[${Json.quote(userAuthWire)}]",
        )
        val compact = sign(config.kaSigner, "key-attestation+jwt", payload)
        return IssuedKa(
            compact, Encoding.sha256Hex(compact.toByteArray(StandardCharsets.US_ASCII)), now,
            now.plus(Duration.ofMinutes(15)), status, targetKeys,
        )
    }

    private fun sign(binding: SignerBinding, type: String, payload: String, includeX5c: Boolean = true): String {
        val headerFields = mutableListOf(
            "alg" to Json.quote("ES256"),
            "typ" to Json.quote(type),
        )
        if (includeX5c) headerFields += "x5c" to binding.x5c.joinToString(prefix = "[", postfix = "]") { Json.quote(it) }
        val header = Json.objectOf(*headerFields.toTypedArray())
        val encodedHeader = Encoding.base64Url(header.toByteArray(StandardCharsets.UTF_8))
        val encodedPayload = Encoding.base64Url(payload.toByteArray(StandardCharsets.UTF_8))
        val input = "$encodedHeader.$encodedPayload"
        val signingInput = input.toByteArray(StandardCharsets.US_ASCII)
        val signature = keys.signEs256(binding.logicalKeyId, signingInput.copyOf()).copyOf()
        val invalidSignature = when (type) {
            "key-attestation+jwt" -> "WUA_KA_WIRE_INVALID"
            VERIFIER_UNIT_STATUS_TYPE -> "W2W_VERIFIER_STATUS_INVALID"
            else -> "WUA_WIA_WIRE_INVALID"
        }
        binding.verifyLowSEs256(signingInput, signature, invalidSignature)
        return "$input.${Encoding.base64Url(signature)}"
    }

    private fun requireId(value: String, code: String) {
        if (!value.matches(Regex("^[A-Za-z0-9_-]{22}$")) ||
            runCatching { Encoding.decodeBase64Url(value).size }.getOrNull() != 16
        ) throw WalletProviderException(code)
    }

    private fun Bootstrap.result(bindingSecret: String) = StartBootstrapResult(
        attemptId, bindingSecret, accountHandle, unitHandle, webauthnChallenge, deviceChallenge, expiresAt,
    )

    private fun hex(value: String): ByteArray = ByteArray(value.length / 2) { index ->
        value.substring(index * 2, index * 2 + 2).toInt(16).toByte()
    }

    companion object {
        const val WIA_POP_HANDLE = "wallet-instance-pop"
        private const val KEY_ATTESTATION_TTL_SECONDS = 900L
        private const val MAX_MOBILE_INSTANCE_KEYS = 4
        private const val MAX_MOBILE_TARGET_KEYS = 256
        internal const val READINESS_TOTAL_TIMEOUT_MILLIS = 2_500L

        fun productionConfig(
            profileId: String,
            clientId: String,
            runId: String,
            plannedTeardown: Instant,
            statusRootNotAfter: Instant,
            wiaStatusUri: String,
            kaStatusUri: String,
            certificationUri: String,
            walletCertificationUri: String,
            walletVersion: String,
            walletLink: String,
            wiaSigner: SignerBinding,
            kaSigner: SignerBinding,
            cleanupSigner: SignerBinding,
            expectedIssuers: Map<IssuanceKind, String>,
            issuerCallbackSecret: ByteArray,
            executionOverlay: String? = null,
            verifierWalletProvisioning: VerifierWalletProvisioning? = null,
            pidCleanupWorkloadKey: PublicKey? = null,
            evaluatedAssurance: EvaluatedKeyAssurance? = null,
            remoteHsmWscdPolicy: RemoteHsmWscdPolicy? = null,
            minOsPatchLevel: Int = KeyAssuranceEvaluator.DEFAULT_MIN_OS_PATCH_LEVEL,
        ): WalletProviderConfig = WalletProviderConfig(
            profileId = profileId,
            clientId = clientId,
            runId = runId,
            plannedTeardown = plannedTeardown,
            statusRootNotAfter = statusRootNotAfter,
            wiaStatusUri = wiaStatusUri,
            kaStatusUri = kaStatusUri,
            certificationUri = certificationUri,
            walletCertificationUri = walletCertificationUri,
            walletVersion = walletVersion,
            walletLink = walletLink,
            wiaSigner = wiaSigner,
            kaSigner = kaSigner,
            cleanupSigner = cleanupSigner,
            expectedIssuers = expectedIssuers,
            issuerCallbackSecret = issuerCallbackSecret,
            executionOverlay = executionOverlay,
            verifierWalletProvisioning = verifierWalletProvisioning,
            pidCleanupWorkloadKey = pidCleanupWorkloadKey,
            syntheticWireHighCompat = false,
            evaluatedAssurance = evaluatedAssurance,
            remoteHsmWscdPolicy = remoteHsmWscdPolicy,
            minOsPatchLevel = minOsPatchLevel,
            strictAssuranceRequired = true,
        )
    }

    private class InFlightReadinessProbe(
        val result: CompletableFuture<Boolean> = CompletableFuture(),
        val timedOut: AtomicBoolean = AtomicBoolean(false),
        @Volatile var thread: Thread? = null,
    )

    private data class ReadinessProbe(val inFlight: AtomicReference<InFlightReadinessProbe?>, val call: () -> Boolean)
}

private fun isOpaquePoaNonce(value: String): Boolean =
    value.length == 43 && runCatching {
        val bytes = Encoding.decodeBase64Url(value)
        bytes.size == 32 && Encoding.base64Url(bytes) == value
    }.getOrDefault(false)

internal fun poaNonceDigest(runId: String, value: String): String =
    Encoding.sha256Hex("$runId:$value".toByteArray(Charsets.US_ASCII))

internal fun pidNonceDigest(runId: String, value: String): String =
    Encoding.sha256Hex("pid-nonce:$runId:$value".toByteArray(Charsets.US_ASCII))
