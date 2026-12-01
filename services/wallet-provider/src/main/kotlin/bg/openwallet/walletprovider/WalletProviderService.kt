package bg.openwallet.walletprovider

import java.nio.charset.StandardCharsets
import java.security.PublicKey
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReferenceArray
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

interface KeyOperations {
    fun signEs256(logicalKeyId: String, signingInput: ByteArray): ByteArray
    fun ready(): Boolean
}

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
    val syntheticWireHighCompat: Boolean = true,
    val evaluatedAssurance: EvaluatedKeyAssurance? = null,
) {
    val expectedIssuers: Map<IssuanceKind, String> = expectedIssuers.toMap()
    private val issuerCallbackSecretBytes = issuerCallbackSecret.copyOf()
    val issuerCallbackSecret: ByteArray get() = issuerCallbackSecretBytes.copyOf()

    init {
        require(!wiaSigner.leafPublicKey.encoded.contentEquals(kaSigner.leafPublicKey.encoded)) {
            "WIA and KA signers must be distinct"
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
) {
    val fullSelfCareEnabled: Boolean get() = config.executionOverlay == FULL_EXECUTION_OVERLAY
    val rightsIntakeQueues = if (fullSelfCareEnabled) repository.rightsIntakeQueues(clock) else null
    internal val selfCare by lazy {
        rightsIntakeQueues?.let {
            FullSelfCare(
                repository, checkNotNull(lifecycle), clock, secureValues, it,
                hardwareDeviceEvidenceVerifier?.androidWebAuthnOrigins.orEmpty(),
                hardwareDeviceEvidenceVerifier?.androidPackageNames.orEmpty(),
            )
        }
    }
    internal val verifierStatusPublisher = config.verifierWalletProvisioning?.let { VerifierStatusPublisher(::signVerifierStatus) }

    private val repositoryReadinessInFlight = AtomicBoolean()
    private val keyReadinessInFlight = AtomicBoolean()

    init {
        require(!fullSelfCareEnabled || lifecycle != null)
        config.wiaSigner.validateAt(clock.instant())
        config.kaSigner.validateAt(clock.instant())
        config.cleanupSigner.validateAt(clock.instant())
        config.verifierWalletProvisioning?.let {
            it.statusSigner.validateAt(clock.instant())
            it.readers.values.forEach { reader -> reader.validateAt(clock.instant()) }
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
            if (physicalEvidence == null && enrolled.origin != SELFCARE_ORIGIN) {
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

    internal fun issueUnitSessionChallenge(unitHandle: String): UnitSessionChallenge {
        val now = clock.instant()
        requireUnitForSessionRecovery(unitHandle, now)
        val challenge = UnitSessionChallenge(
            unitHandle, secureValues.id128(), secureValues.challenge256(), now.plus(Duration.ofMinutes(5)),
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
        val popKey = unit.deviceKeys[WIA_POP_HANDLE] ?: unit.deviceKeys.values.singleOrNull()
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

    fun registerIssuerNonce(payload: ByteArray, timestamp: String, signature: ByteArray): IssuerNonce {
        val payloadBytes = payload.copyOf()
        val signatureBytes = signature.copyOf()
        val signedAt = timestamp.toLongOrNull()?.let(Instant::ofEpochSecond)
            ?: throw WalletProviderException("WUA_ISSUER_AUTHENTICATION_FAILED")
        if (Duration.between(signedAt, clock.instant()).abs() > Duration.ofMinutes(1)) {
            throw WalletProviderException("WUA_ISSUER_AUTHENTICATION_FAILED")
        }
        val authenticated = timestamp.toByteArray(StandardCharsets.US_ASCII) + byteArrayOf('.'.code.toByte()) + payloadBytes
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(config.issuerCallbackSecret, "HmacSHA256"))
        if (!Encoding.constantTimeEqual(mac.doFinal(authenticated), signatureBytes)) {
            throw WalletProviderException("WUA_ISSUER_AUTHENTICATION_FAILED")
        }
        val json = Json.parse(payloadBytes.toString(StandardCharsets.UTF_8)) as? JsonValue.Object
            ?: throw WalletProviderException("WUA_ISSUER_NONCE_INVALID")
        if (json.fields.keys != setOf(
                "account_handle", "issuance_kind", "issuer", "maximum_credential_valid_until", "nonce",
                "session_handle", "unit_handle",
            )
        ) throw WalletProviderException("WUA_ISSUER_NONCE_INVALID")
        val kind = runCatching { IssuanceKind.valueOf(json.string("issuance_kind")) }.getOrNull()
            ?: throw WalletProviderException("WUA_ISSUER_NONCE_INVALID")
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
        if (!repository.saveNonce(record)) throw WalletProviderException("WUA_ISSUER_NONCE_REPLAY")
        return record
    }

    fun issueWithHardwareEvidence(command: IssueCommand, evidence: HardwareKeyEvidence): IssuanceResult {
        val evaluated = KeyAssuranceEvaluator.evaluate(evidence, clock.instant())
        return issue(command, evaluatedAssurance = evaluated)
    }

    fun issue(
        command: IssueCommand,
        evaluatedAssurance: EvaluatedKeyAssurance? = config.evaluatedAssurance,
    ): IssuanceResult {
        val resolvedAssurance = resolveKeyAssurance(evaluatedAssurance)
        requireId(command.processId, "WUA_BINDING_FAILED")
        if (!command.requestDigest.matches(Regex("^[0-9a-f]{64}$"))) throw WalletProviderException("WUA_BINDING_FAILED")
        val presentedHash = Encoding.sha256(command.unitAuthorization.toByteArray(StandardCharsets.US_ASCII))
        val tokenHash = presentedHash.joinToString("") { "%02x".format(it) }
        val unit = repository.findUnitBySessionTokenHash(tokenHash)
            ?: throw WalletProviderException("WUA_BINDING_FAILED")
        val now = clock.instant()
        if (!Encoding.constantTimeEqual(presentedHash, hex(unit.sessionTokenHash))) {
            throw WalletProviderException("WUA_BINDING_FAILED")
        }
        if (!now.isBefore(config.plannedTeardown)) throw WalletProviderException("WUA_ATTESTATION_EXPIRED")
        if (!now.isBefore(unit.sessionExpiresAt)) throw WalletProviderException("WUA_BINDING_FAILED")
        if (unit.state != UnitState.OPERATIONAL && unit.state != UnitState.VALID) {
            throw WalletProviderException("WUA_BINDING_FAILED")
        }
        lifecycle?.requireIssuanceAllowed(unit.unitHandle)
        val count = if (command.kind == IssuanceKind.PROOF_OF_AGE) 30 else 1
        val requestedKeys = command.targetKeys.toList()
        if (requestedKeys.size != count || requestedKeys.distinct().size != count) {
            throw WalletProviderException("WUA_KEY_BINDING_MISMATCH")
        }
        if (fullSelfCareEnabled && unit.webAuthn.publicKey in requestedKeys) {
            throw WalletProviderException("WUA_INDEPENDENT_RECOVERY_REQUIRED")
        }
        val targetKeys = requestedKeys.mapIndexed { index, jwk ->
            DeviceKey("target-$index", jwk.requireValid())
        }
        val evidenceIssuedAt = deviceEvidenceVerifier.verifyTargetKeys(
            command.deviceEvidence, config.runId, unit.unitHandle, command.processId, command.nonce, requestedKeys,
        )
        // A stored request from before adapter verification is ineligible for reconciliation.
        val requestDigest = Encoding.sha256Hex(
            "device-bound-ka-v1:${command.requestDigest}".toByteArray(StandardCharsets.US_ASCII) +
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
            if (!now.isBefore(stored.result.wia.expiresAt) || !now.isBefore(stored.result.ka.expiresAt)) {
                throw WalletProviderException("WUA_ATTESTATION_EXPIRED")
            }
            return stored.result
        }
        val nonce = repository.findNonceByValue(command.issuer, command.nonce)
            ?: throw WalletProviderException("WUA_NONCE_BINDING_MISMATCH")
        if (!now.isBefore(nonce.expiresAt)) throw WalletProviderException("WUA_ATTESTATION_EXPIRED")
        val expectedIssuer = config.expectedIssuers[command.kind]
            ?: throw WalletProviderException("WUA_NONCE_BINDING_MISMATCH")
        if (nonce.accountHandle != unit.accountHandle || nonce.unitHandle != unit.unitHandle ||
            nonce.sessionHandle != unit.sessionHandle || nonce.issuanceKind != command.kind ||
            nonce.issuer != expectedIssuer || command.issuer != expectedIssuer
        ) throw WalletProviderException("WUA_NONCE_BINDING_MISMATCH")
        val statusExpiry = config.plannedTeardown.plus(Duration.ofDays(31))
        if (statusExpiry.isAfter(config.statusRootNotAfter) || statusExpiry.isBefore(now.plus(Duration.ofDays(31))) ||
            !statusExpiry.isAfter(nonce.maximumCredentialValidUntil)
        ) throw WalletProviderException("WUA_ATTESTATION_EXPIRED")

        val preparation = IssuancePreparation(
            requestDigest, command.processId, command.kind, unit, nonce, targetKeys, fullSelfCareEnabled,
        )
        return repository.commitIssuance(preparation) { existing, reservations ->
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
            val ka = issueKa(targetKeys, nonce, now, kaStatus, resolvedAssurance)
            val process = IssuanceProcess(
                command.processId, unit.accountHandle, unit.unitHandle, unit.sessionHandle, nonce.issuer,
                existing?.kind ?: command.kind, wia, alreadyUsed + canonicalTargets,
                existing?.completedKinds.orEmpty() + command.kind,
            )
            IssuanceCommit(process, IssuanceResult(command.processId, wia, ka))
        }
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
        val now = clock.instant()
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
            ReadinessProbe(repositoryReadinessInFlight) { repository.ping() },
            ReadinessProbe(keyReadinessInFlight) { keys.ready() },
        )
        val results = AtomicReferenceArray<Boolean>(probes.size)
        val completed = CountDownLatch(probes.size)
        val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(READINESS_TOTAL_TIMEOUT_MILLIS)
        val threads = probes.mapIndexed { index, probe ->
            if (!probe.inFlight.compareAndSet(false, true)) {
                results.set(index, false)
                completed.countDown()
                return@mapIndexed null
            }
            Thread.ofVirtual().name("wallet-provider-readiness-$index").unstarted {
                try {
                    results.set(index, runCatching(probe.call).getOrDefault(false))
                } finally {
                    probe.inFlight.set(false)
                    completed.countDown()
                }
            }
        }
        threads.filterNotNull().forEach(Thread::start)
        val finished = try {
            val remaining = (deadline - System.nanoTime()).coerceAtLeast(0)
            completed.await(remaining, TimeUnit.NANOSECONDS)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            false
        }
        if (!finished) threads.filterNotNull().forEach(Thread::interrupt)
        return finished && probes.indices.all { results.get(it) == true }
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
    ): IssuedWia {
        val status = allocateWalletStatus(WalletStatusKind.WIA, config.wiaStatusUri, statusExpiry, statusCandidates, reservations)
        val popKey = (unit.deviceKeys[WIA_POP_HANDLE] ?: unit.deviceKeys.values.single()).publicKey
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
                !evaluatedAssurance.wscdCertified
            ) {
                throw WalletProviderException("WUA_UNVERIFIED_HIGH_ASSURANCE_REJECTED")
            }
            return evaluatedAssurance.keyStorage.wireValue to evaluatedAssurance.userAuthentication.wireValue
        }
        if (config.syntheticWireHighCompat) {
            return KA_HIGH_ASSURANCE to KA_HIGH_ASSURANCE
        }
        throw WalletProviderException("WUA_KEY_ASSURANCE_EVIDENCE_REQUIRED")
    }

    private fun issueKa(
        targetKeys: List<DeviceKey>,
        nonce: IssuerNonce,
        now: Instant,
        status: StatusReference,
        resolvedAssurance: Pair<String, String>,
    ): IssuedKa {
        val (keyStorageWire, userAuthWire) = resolvedAssurance
        val payload = Json.objectOf(
            "attested_keys" to targetKeys.joinToString(prefix = "[", postfix = "]") { it.publicKey.canonicalJson() },
            "certification" to Json.quote(config.certificationUri),
            "exp" to now.plus(Duration.ofMinutes(15)).epochSecond.toString(),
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
            "nonce" to Json.quote(nonce.nonce),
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
        )
    }

    private data class ReadinessProbe(val inFlight: AtomicBoolean, val call: () -> Boolean)
}
