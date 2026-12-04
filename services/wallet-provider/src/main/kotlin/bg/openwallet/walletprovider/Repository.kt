package bg.openwallet.walletprovider

import java.sql.Connection
import java.sql.DriverManager
import java.sql.ResultSet
import java.sql.Timestamp
import java.time.Clock
import java.time.Instant
import java.time.Duration
import java.util.Properties
import java.util.concurrent.Executor

internal const val MOBILE_TARGET_PREFIX = "mobile-credential-target-"
internal const val MOBILE_WIA_PREFIX = "${WalletProviderService.WIA_POP_HANDLE}-"
internal const val FULL_MAX_ACTIVE_UNITS = 2
internal const val DEFAULT_MAX_ACTIVE_BOOTSTRAPS = 4096
internal const val DEFAULT_MAX_ACTIVE_UNIT_SESSION_CHALLENGES = 4096
internal const val DEFAULT_MAX_ACTIVE_UNIT_SESSION_CHALLENGES_PER_UNIT = 16
internal const val MAX_ACTIVE_UNIT_SESSION_CHALLENGES_ACROSS_PREFIXES = 32
internal const val DEFAULT_MAX_ACTIVE_APP_ATTEST_CHALLENGES = 4096
internal const val DEFAULT_MAX_ACTIVE_APP_ATTEST_CHALLENGES_PER_UNIT = 16

private fun UnitState.occupiesUnitSlot() = this == UnitState.OPERATIONAL || this == UnitState.VALID

private fun requireAvailableSlot(active: Int, maximum: Int) {
    if (active >= maximum) throw WalletProviderException("MAX_ACTIVE_UNITS_EXCEEDED")
}

interface WalletRepository {
    fun ping(): Boolean
    fun rightsIntakeQueues(clock: Clock): RightsIntakeQueues = RightsIntakeQueues(clock)
    fun findBootstrap(attemptId: String): Bootstrap?
    fun insertBootstrap(bootstrap: Bootstrap): Boolean
    fun updateBootstrapDisposition(attemptId: String, disposition: BootstrapDisposition)
    fun findRecoveryEnrollment(attemptId: String): WebAuthnCredential?
    fun saveRecoveryEnrollment(attemptId: String, credential: WebAuthnCredential, now: Instant): Boolean
    fun linkAdditionalBootstrap(attemptId: String, accountHandle: String, now: Instant): Boolean
    fun bindVerifierFixture(runId: String, fixtureDigest: String, keyDigests: Set<String>)
    fun reserveVerifierProvisioning(runId: String, unitHandle: String, now: Instant)
    fun findUnit(unitHandle: String): UnitRecord?
    fun findUnitByCredentialId(credentialId: String): UnitRecord?
    fun findUnitBySessionTokenHash(sessionTokenHash: String): UnitRecord?
    fun reserveWalletAttestationProof(sessionHash: String, jti: String, expiry: Instant, now: Instant): Boolean = false
    fun saveUnitSessionChallenge(challenge: UnitSessionChallenge, now: Instant): Boolean = false
    fun consumeUnitSessionChallenge(unitHandle: String, id: String, now: Instant): UnitSessionChallenge? = null
    fun rotateUnitSession(
        unitHandle: String, newSessionHandle: String, newSessionTokenHash: String, newSessionExpiresAt: Instant,
    ): UnitRecord? = null
    fun commitActivation(
        attemptId: String, requestDigest: String, unit: UnitRecord, maximumActiveUnits: Int = 1,
        now: () -> Instant = { unit.activatedAt },
    ): ActivationCommitResult
    fun commitActivation(
        attemptId: String, requestDigest: String, unit: UnitRecord, maximumActiveUnits: Int,
        now: () -> Instant, appAttest: AppleAppAttestCredential?,
    ): ActivationCommitResult {
        if (appAttest != null) throw WalletProviderException("WUA_APP_ATTEST_UNAVAILABLE")
        return commitActivation(attemptId, requestDigest, unit, maximumActiveUnits, now)
    }
    fun saveAppleAppAttestChallenge(challenge: AppleAppAttestChallenge, now: Instant): Boolean =
        throw WalletProviderException("WUA_APP_ATTEST_UNAVAILABLE")
    fun consumeAppleAppAttestChallenge(unitHandle: String, id: String, now: Instant): AppleAppAttestChallenge? =
        throw WalletProviderException("WUA_APP_ATTEST_UNAVAILABLE")
    fun findAppleAppAttestCredential(unitHandle: String, keyId: String): AppleAppAttestCredential? =
        throw WalletProviderException("WUA_APP_ATTEST_UNAVAILABLE")
    fun advanceAppleAppAttestCounter(unitHandle: String, keyId: String, count: Long, now: Instant): Boolean =
        throw WalletProviderException("WUA_APP_ATTEST_UNAVAILABLE")
    fun saveNonce(nonce: IssuerNonce): Boolean
    fun saveNonce(
        nonce: IssuerNonce,
        currentTime: () -> Instant,
        teardown: Instant,
    ): Boolean = saveNonce(nonce)
    fun registerSignedNonce(
        nonce: VerifiedIssuerNonce,
        now: Instant,
        currentTime: () -> Instant = { now },
        teardown: Instant = Instant.MAX,
    ): Unit =
        throw WalletProviderException("WUA_NONCE_BINDING_MISMATCH")
    fun registerPoaNonce(
        nonce: PoaIssuerNonce,
        now: Instant,
        currentTime: () -> Instant = { now },
        teardown: Instant = Instant.MAX,
    ): Unit =
        throw WalletProviderException("WUA_NONCE_BINDING_MISMATCH")
    fun findPoaNonce(digest: String): PoaIssuerNonce? = null
    fun registerPidNonce(
        nonce: PidIssuerNonce,
        now: Instant,
        currentTime: () -> Instant = { now },
        teardown: Instant = Instant.MAX,
    ): Unit =
        throw WalletProviderException("WUA_NONCE_BINDING_MISMATCH")
    fun findPidNonce(digest: String): PidIssuerNonce? = null
    fun findNonce(receiptId: String): IssuerNonce?
    fun findNonceByValue(issuer: String, nonce: String): IssuerNonce?
    fun consumeNonce(receiptId: String): Boolean
    fun findProcess(processId: String): IssuanceProcess?
    fun findStoredIssuance(processId: String, kind: IssuanceKind): StoredIssuance?
    fun mobileTargetAssurance(unit: UnitRecord, key: P256PublicJwk): Pair<String, String>? = null
    fun eraseAttestationRecovery(): Unit = throw WalletProviderException("WUA_AMBIGUOUS_RESULT")
    fun commitIssuance(
        preparation: IssuancePreparation,
        build: (IssuanceProcess?, WalletStatusReservations) -> IssuanceCommit,
    ): IssuanceResult
    fun commitMobileAttestation(
        unit: UnitRecord, nonce: IssuerNonce?, now: Instant,
        signedNonce: VerifiedIssuerNonce? = null,
        enrolledKeys: Map<String, DeviceKey> = emptyMap(),
        holderKeys: List<P256PublicJwk> = emptyList(),
        holderAssurance: Pair<String, String>? = null,
        replaceHolderKey: Boolean = false,
        currentTime: () -> Instant = { now },
        teardown: Instant = Instant.MAX,
        pidNonce: PidIssuerNonce? = null,
        pidNonceIssuer: String? = null,
        build: (WalletStatusReservations) -> MobileAttestation,
    ): String = throw WalletProviderException("WUA_UNIT_UNAVAILABLE")
    fun findIssuanceIdByDigests(wiaDigest: String, kaDigest: String): String? = null
    fun commitCleanup(command: CleanupCommand, compactReceipt: String): CleanupCommit
}

data class MobileAttestation(val compact: String, val kind: StatusIndexKind, val status: StatusReference)

data class ActivationCommitResult(val unit: UnitRecord, val newlyCommitted: Boolean)

class InMemoryWalletRepository internal constructor(
    private val lifecycleStore: LifecycleStore? = null,
    private val maxActiveBootstraps: Int = DEFAULT_MAX_ACTIVE_BOOTSTRAPS,
    private val maxActiveUnitSessionChallenges: Int = DEFAULT_MAX_ACTIVE_UNIT_SESSION_CHALLENGES,
    private val maxActiveUnitSessionChallengesPerUnit: Int = DEFAULT_MAX_ACTIVE_UNIT_SESSION_CHALLENGES_PER_UNIT,
    private val maxActiveAppAttestChallenges: Int = DEFAULT_MAX_ACTIVE_APP_ATTEST_CHALLENGES,
    private val maxActiveAppAttestChallengesPerUnit: Int = DEFAULT_MAX_ACTIVE_APP_ATTEST_CHALLENGES_PER_UNIT,
) : WalletRepository {
    private val bootstraps = linkedMapOf<String, Bootstrap>()
    private val enrollments = linkedMapOf<String, WebAuthnCredential>()
    private val units = linkedMapOf<String, UnitRecord>()
    private val unitSessionChallenges = mutableMapOf<String, UnitSessionChallenge>()
    private val appAttestCredentials = mutableMapOf<Pair<String, String>, AppleAppAttestCredential>()
    private val appAttestChallenges = mutableMapOf<String, AppleAppAttestChallenge>()
    private val nonces = linkedMapOf<String, IssuerNonce>()
    private val poaNonces = linkedMapOf<String, Pair<PoaIssuerNonce, Boolean>>()
    private val pidNonces = linkedMapOf<String, Pair<PidIssuerNonce, Boolean>>()
    private val statusIndices = mutableMapOf<Pair<WalletStatusKind, String>, MutableSet<Int>>()
    private val processes = linkedMapOf<String, IssuanceProcess>()
    private val issuances = linkedMapOf<Pair<String, IssuanceKind>, StoredIssuance>()
    private val targetKeys = mutableSetOf<String>()
    private val mobileHolderFingerprints = mutableSetOf<String>()
    private val mobileTargetEnrollments = mutableMapOf<String, MobileTargetEnrollment>()
    private val mobileIssuanceEpochs = mutableMapOf<String, Long>()
    private var recoveryErased = false
    private val cleanups = linkedMapOf<String, Pair<CleanupCommand, String>>()
    private val verifierProvisioning = mutableMapOf<Pair<String, String>, List<Instant>>()
    private val verifierFixtures = mutableMapOf<String, String>()
    private val verifierKeys = mutableSetOf<String>()
    @Volatile var available = true
    @Volatile var failAfterActivationUnitWrite = false
    @Volatile var failBeforeIssuanceCommit = false

    override fun ping(): Boolean = available
    override fun findBootstrap(attemptId: String): Bootstrap? = synchronized(this) { bootstraps[attemptId] }
    override fun insertBootstrap(bootstrap: Bootstrap): Boolean = synchronized(this) {
        val expiredAttemptIds = bootstraps.values
            .filter { it.disposition == BootstrapDisposition.OPEN && !bootstrap.issuedAt.isBefore(it.expiresAt) }
            .map(Bootstrap::attemptId)
        expiredAttemptIds.forEach {
            bootstraps.remove(it)
            enrollments.remove(it)
        }
        val activeOpen = bootstraps.values.count { it.disposition == BootstrapDisposition.OPEN }
        if (activeOpen >= maxActiveBootstraps) throw WalletProviderException("WUA_RATE_LIMITED")
        if (bootstraps.containsKey(bootstrap.attemptId) ||
            bootstraps.values.any { it.unitHandle == bootstrap.unitHandle || it.accountHandle == bootstrap.accountHandle }
        ) false else {
            bootstraps[bootstrap.attemptId] = bootstrap
            true
        }
    }
    override fun updateBootstrapDisposition(attemptId: String, disposition: BootstrapDisposition) = synchronized(this) {
        val current = bootstraps[attemptId] ?: throw WalletProviderException("WUA_REPLAY")
        if (current.disposition == BootstrapDisposition.COMMITTED) throw WalletProviderException("WUA_REPLAY")
        bootstraps[attemptId] = current.copy(disposition = disposition)
    }
    override fun findRecoveryEnrollment(attemptId: String): WebAuthnCredential? =
        synchronized(this) { enrollments[attemptId] }

    override fun saveRecoveryEnrollment(attemptId: String, credential: WebAuthnCredential, now: Instant): Boolean =
        synchronized(this) {
            val bootstrap = bootstraps[attemptId] ?: return@synchronized false
            if (bootstrap.additionalUnit || bootstrap.disposition != BootstrapDisposition.OPEN || !now.isBefore(bootstrap.expiresAt) ||
                attemptId in enrollments || enrollments.values.any {
                    it.credentialId == credential.credentialId || it.publicKey == credential.publicKey
                } || units.values.any { unit -> unit.deviceKeys.values.any { it.publicKey == credential.publicKey } } ||
                credential.publicKey.canonicalJson() in targetKeys || holderFingerprint(credential.publicKey) in mobileHolderFingerprints
            ) return@synchronized false
            enrollments[attemptId] = credential
            true
        }

    override fun linkAdditionalBootstrap(attemptId: String, accountHandle: String, now: Instant): Boolean =
        synchronized(this) {
            val bootstrap = bootstraps[attemptId] ?: return@synchronized false
            if (bootstrap.disposition != BootstrapDisposition.OPEN || !now.isBefore(bootstrap.expiresAt) ||
                attemptId in enrollments || (bootstrap.additionalUnit && bootstrap.accountHandle != accountHandle)
            ) return@synchronized false
            bootstraps[attemptId] = bootstrap.copy(accountHandle = accountHandle, additionalUnit = true)
            true
        }

    override fun reserveVerifierProvisioning(runId: String, unitHandle: String, now: Instant) = synchronized(this) {
        val key = runId to unitHandle
        val prior = verifierProvisioning[key].orEmpty()
        checkVerifierProvisioningQuota(prior, now)
        verifierProvisioning.replaceAll { _, attempts -> attempts.filter { it.isAfter(now.minus(Duration.ofDays(7))) } }
        verifierProvisioning.entries.removeIf { it.value.isEmpty() }
        verifierProvisioning[key] = verifierProvisioning[key].orEmpty() + now
    }

    override fun bindVerifierFixture(runId: String, fixtureDigest: String, keyDigests: Set<String>) = synchronized(this) {
        val bound = verifierFixtures[runId]
        if (bound == fixtureDigest) return@synchronized
        if (bound != null || keyDigests.any(verifierKeys::contains)) throw WalletProviderException("W2W_VERIFIER_FIXTURE_CONFLICT")
        verifierFixtures[runId] = fixtureDigest
        verifierKeys += keyDigests
    }

    override fun findUnit(unitHandle: String): UnitRecord? = synchronized(this) { units[unitHandle] }
    override fun findUnitByCredentialId(credentialId: String): UnitRecord? = synchronized(this) {
        units.values.firstOrNull { it.webAuthn.credentialId == credentialId }
    }
    override fun findUnitBySessionTokenHash(sessionTokenHash: String): UnitRecord? = synchronized(this) {
        units.values.firstOrNull { candidate ->
            Encoding.constantTimeEqual(candidate.sessionTokenHash.toByteArray(), sessionTokenHash.toByteArray())
        }
    }
    private val walletAttestationProofs = mutableMapOf<Pair<String, String>, Instant>()

    override fun reserveWalletAttestationProof(sessionHash: String, jti: String, expiry: Instant, now: Instant): Boolean =
        synchronized(this) {
            walletAttestationProofs.values.removeIf { it <= now }
            walletAttestationProofs.putIfAbsent(sessionHash to jti, expiry) == null
        }

    override fun commitActivation(
        attemptId: String,
        requestDigest: String,
        unit: UnitRecord,
        maximumActiveUnits: Int,
        now: () -> Instant,
    ): ActivationCommitResult = commitActivation(attemptId, requestDigest, unit, maximumActiveUnits, now, null)

    override fun commitActivation(
        attemptId: String,
        requestDigest: String,
        unit: UnitRecord,
        maximumActiveUnits: Int,
        now: () -> Instant,
        appAttest: AppleAppAttestCredential?,
    ): ActivationCommitResult = synchronized(this) {
        val current = bootstraps[attemptId] ?: throw WalletProviderException("WUA_REPLAY")
        if (current.disposition == BootstrapDisposition.COMMITTED) {
            requireMatchingActivationRequestDigest(current.activationRequestDigest, requestDigest)
            val committed = units[current.unitHandle] ?: throw WalletProviderException("WUA_AMBIGUOUS_RESULT")
            return@synchronized ActivationCommitResult(committed, false)
        }
        if (current.disposition != BootstrapDisposition.OPEN) throw WalletProviderException("WUA_REPLAY")
        if (current.additionalUnit && maximumActiveUnits == 1) throw WalletProviderException("ADDITIONAL_UNIT_PROFILE_DISABLED")
        if (!now().isBefore(current.expiresAt)) throw WalletProviderException("WUA_CHALLENGE_EXPIRED")
        if (unit.accountHandle != current.accountHandle || unit.unitHandle != current.unitHandle) {
            throw WalletProviderException("WUA_BINDING_FAILED")
        }
        if (units.values.any { it.webAuthn.credentialId == unit.webAuthn.credentialId &&
                (!current.additionalUnit || it.accountHandle != unit.accountHandle) }) {
            throw WalletProviderException("WUA_REPLAY")
        }
        if (unit.deviceKeys.values.any { device -> enrollments.values.any { it.publicKey == device.publicKey } }) {
            throw WalletProviderException("WUA_INDEPENDENT_RECOVERY_REQUIRED")
        }
        val snapshot = lifecycleStore?.load()
        val active = units.values.count {
            it.accountHandle == unit.accountHandle && (snapshot?.units?.get(it.unitHandle)?.state ?: it.state).occupiesUnitSlot()
        }
        if (maximumActiveUnits == FULL_MAX_ACTIVE_UNITS) {
            val proposed = unit.deviceKeys.values.map { it.publicKey.canonicalJson() }
            val previous = units.values.flatMap { it.deviceKeys.values }.map { it.publicKey.canonicalJson() }
            if (proposed.toSet().size != proposed.size || proposed.any { it in previous || it in targetKeys || fingerprint(it) in mobileHolderFingerprints }) {
                throw WalletProviderException("UNIT_KEY_CLONING_FORBIDDEN")
            }
        }
        requireAvailableSlot(active, maximumActiveUnits)
        require(appAttest == null || appAttest.unitHandle == unit.unitHandle && appAttest.signCount == 0L)
        val stagedUnits = LinkedHashMap(units).apply { put(unit.unitHandle, unit) }
        if (failAfterActivationUnitWrite) throw WalletProviderException("WUA_AMBIGUOUS_RESULT")
        val stagedBootstraps = LinkedHashMap(bootstraps).apply {
            put(attemptId, current.copy(activationRequestDigest = requestDigest, disposition = BootstrapDisposition.COMMITTED))
        }
        if (snapshot != null) lifecycleStore.save(snapshot.registerActivated(unit))
        units.clear()
        units.putAll(stagedUnits)
        bootstraps.clear()
        bootstraps.putAll(stagedBootstraps)
        if (appAttest != null) appAttestCredentials[unit.unitHandle to appAttest.keyId] = appAttest
        ActivationCommitResult(unit, true)
    }

    override fun saveUnitSessionChallenge(challenge: UnitSessionChallenge, now: Instant): Boolean = synchronized(this) {
        unitSessionChallenges.values.removeIf { !now.isBefore(it.expiresAt) }
        val unitChallenges = unitSessionChallenges.values.filter { it.unitHandle == challenge.unitHandle }
        if (unitSessionChallenges.size >= maxActiveUnitSessionChallenges ||
            unitChallenges.size >= MAX_ACTIVE_UNIT_SESSION_CHALLENGES_ACROSS_PREFIXES ||
            unitChallenges.count { it.sourcePrefix == challenge.sourcePrefix } >= maxActiveUnitSessionChallengesPerUnit
        ) {
            throw WalletProviderException("WUA_RATE_LIMITED")
        }
        unitSessionChallenges.putIfAbsent(challenge.id, challenge) == null
    }

    override fun consumeUnitSessionChallenge(
        unitHandle: String, id: String, now: Instant,
    ): UnitSessionChallenge? = synchronized(this) {
        val challenge = unitSessionChallenges[id] ?: return@synchronized null
        if (challenge.unitHandle != unitHandle || !now.isBefore(challenge.expiresAt)) return@synchronized null
        unitSessionChallenges.remove(id)
    }

    override fun rotateUnitSession(
        unitHandle: String, newSessionHandle: String, newSessionTokenHash: String, newSessionExpiresAt: Instant,
    ): UnitRecord? = synchronized(this) {
        val current = units[unitHandle] ?: return@synchronized null
        if (!current.state.occupiesUnitSlot()) return@synchronized null
        current.copy(
            sessionHandle = newSessionHandle, sessionTokenHash = newSessionTokenHash, sessionExpiresAt = newSessionExpiresAt,
            deviceKeys = current.deviceKeys.filterKeys { !it.startsWith(MOBILE_TARGET_PREFIX) },
        ).also { units[unitHandle] = it }
    }

    override fun saveAppleAppAttestChallenge(challenge: AppleAppAttestChallenge, now: Instant): Boolean = synchronized(this) {
        appAttestChallenges.values.removeIf { !now.isBefore(it.expiresAt) }
        if (appAttestChallenges.size >= maxActiveAppAttestChallenges ||
            appAttestChallenges.values.count { it.unitHandle == challenge.unitHandle } >= maxActiveAppAttestChallengesPerUnit
        ) {
            throw WalletProviderException("WUA_RATE_LIMITED")
        }
        appAttestChallenges.putIfAbsent(challenge.id, challenge) == null
    }

    override fun consumeAppleAppAttestChallenge(
        unitHandle: String, id: String, now: Instant,
    ): AppleAppAttestChallenge? = synchronized(this) {
        val challenge = appAttestChallenges[id] ?: return@synchronized null
        if (challenge.unitHandle != unitHandle || !now.isBefore(challenge.expiresAt)) return@synchronized null
        appAttestChallenges.remove(id)
    }

    override fun findAppleAppAttestCredential(unitHandle: String, keyId: String): AppleAppAttestCredential? =
        synchronized(this) { appAttestCredentials[unitHandle to keyId] }

    override fun advanceAppleAppAttestCounter(unitHandle: String, keyId: String, count: Long, now: Instant): Boolean =
        synchronized(this) {
            val mapKey = unitHandle to keyId
            val credential = appAttestCredentials[mapKey] ?: return@synchronized false
            if (credential.signCount >= count) return@synchronized false
            appAttestCredentials[mapKey] = credential.withSignCount(count)
            true
        }
    override fun saveNonce(nonce: IssuerNonce): Boolean = saveNonce(nonce, { Instant.MIN }, Instant.MAX)
    override fun saveNonce(
        nonce: IssuerNonce,
        currentTime: () -> Instant,
        teardown: Instant,
    ): Boolean = synchronized(this) {
        requireOpen { requireBeforeTeardown(currentTime(), teardown) }
        if (nonces.containsKey(nonce.receiptId) || nonces.values.any { it.issuer == nonce.issuer && it.nonce == nonce.nonce }) false else {
            nonces[nonce.receiptId] = nonce
            true
        }
    }
    override fun registerPoaNonce(
        nonce: PoaIssuerNonce,
        now: Instant,
        currentTime: () -> Instant,
        teardown: Instant,
    ): Unit = synchronized(this) {
        val lockedNow = currentTime()
        if (!lockedNow.isBefore(nonce.expiresAt)) throw WalletProviderException("WUA_ISSUER_NONCE_INVALID")
        requireOpen { requireBeforeTeardown(lockedNow, teardown) }
        poaNonces.values.removeIf { it.first.expiresAt <= lockedNow }
        poaNonces.putIfAbsent(nonce.digest, nonce to false)
    }

    override fun findPoaNonce(digest: String): PoaIssuerNonce? = synchronized(this) {
        poaNonces[digest]?.takeUnless { it.second }?.first
    }

    override fun registerPidNonce(
        nonce: PidIssuerNonce,
        now: Instant,
        currentTime: () -> Instant,
        teardown: Instant,
    ): Unit = synchronized(this) {
        val lockedNow = currentTime()
        if (!lockedNow.isBefore(nonce.expiresAt)) throw WalletProviderException("WUA_ISSUER_NONCE_INVALID")
        requireOpen { requireBeforeTeardown(lockedNow, teardown) }
        pidNonces.values.removeIf { it.first.expiresAt <= lockedNow }
        pidNonces.putIfAbsent(nonce.digest, nonce to false)
    }

    override fun findPidNonce(digest: String): PidIssuerNonce? = synchronized(this) {
        pidNonces[digest]?.takeUnless { it.second }?.first
    }

    override fun findNonce(receiptId: String): IssuerNonce? = synchronized(this) { nonces[receiptId] }
    override fun findNonceByValue(issuer: String, nonce: String): IssuerNonce? = synchronized(this) {
        nonces.values.singleOrNull { it.issuer == issuer && it.nonce == nonce }
    }
    override fun consumeNonce(receiptId: String): Boolean = synchronized(this) {
        val nonce = nonces[receiptId] ?: return@synchronized false
        if (nonce.consumed) false else {
            nonces[receiptId] = nonce.copy(consumed = true)
            true
        }
    }
    override fun findProcess(processId: String): IssuanceProcess? = synchronized(this) { processes[processId] }
    override fun findStoredIssuance(processId: String, kind: IssuanceKind): StoredIssuance? = synchronized(this) {
        issuances[processId to kind]
    }

    /** [requireWriteOpen] under `synchronized(this)`; [recoveryErased] is this store's teardown-erasure marker. */
    private fun requireOpen(window: () -> Unit) = requireWriteOpen(recoveryErased, window)

    override fun eraseAttestationRecovery() = synchronized(this) {
        recoveryErased = true
        nonces.clear()
        signedNonces.clear()
        poaNonces.clear()
        pidNonces.clear()
        processes.replaceAll { _, process -> process.copy(wia = process.wia.copy(compactJwt = "")) }
        issuances.replaceAll { _, stored ->
            val result = stored.result
            stored.copy(invalidated = true, result = result.copy(
                wia = result.wia.copy(compactJwt = ""), ka = result.ka.copy(compactJwt = ""), paddedResponse = null,
            ))
        }
    }

    override fun commitIssuance(
        preparation: IssuancePreparation,
        build: (IssuanceProcess?, WalletStatusReservations) -> IssuanceCommit,
    ): IssuanceResult = synchronized(this) {
        val key = preparation.processId to preparation.kind
        issuances[key]?.let { existing ->
            if (existing.requestDigest != preparation.requestDigest || existing.invalidated) {
                throw WalletProviderException("WUA_ATTESTATION_REPLAY")
            }
            requireOpen(preparation.requireReplayOpen)
            return@synchronized existing.result
        }
        if (issuances.any { (leg, stored) -> leg.first == preparation.processId && stored.invalidated }) {
            throw WalletProviderException("WUA_ATTESTATION_REPLAY")
        }
        lifecycleStore?.load()?.requireIssuanceEligible(preparation.unit.unitHandle)
        val nonce = preparation.nonce
        val poaNonce = preparation.poaNonce
        val pidNonce = preparation.pidNonce
        if (poaNonce != null) {
            if (poaNonces[poaNonce.digest] != (poaNonce to false)) {
                throw WalletProviderException("WUA_NONCE_BINDING_MISMATCH")
            }
        } else if (pidNonce != null) {
            if (pidNonces[pidNonce.digest] != (pidNonce to false)) {
                throw WalletProviderException("WUA_NONCE_BINDING_MISMATCH")
            }
        } else if (nonces[nonce.receiptId] != nonce || nonce.consumed) {
            throw WalletProviderException("WUA_NONCE_BINDING_MISMATCH")
        }
        if (preparation.targetKeys.any { target -> enrollments.values.any { it.publicKey == target.publicKey } }) {
            throw WalletProviderException("WUA_INDEPENDENT_RECOVERY_REQUIRED")
        }
        val currentUnit = units[preparation.unit.unitHandle] ?: throw WalletProviderException("WUA_BINDING_FAILED")
        if (currentUnit.sessionHandle != preparation.unit.sessionHandle || !currentUnit.state.occupiesUnitSlot()) {
            throw WalletProviderException("WUA_BINDING_FAILED")
        }
        val requestedKeys = preparation.targetKeys.map(DeviceKey::publicKey)
        if (requestedKeys.any(currentUnit::isWalletPopKey)) throw WalletProviderException("WUA_KEY_BINDING_MISMATCH")
        val otherUnitKeys = units.values.filter { it.unitHandle != currentUnit.unitHandle }
            .flatMap { it.deviceKeys.values }.map(DeviceKey::publicKey).toSet()
        if (requestedKeys.any { it in otherUnitKeys }) {
            throw WalletProviderException("UNIT_KEY_CLONING_FORBIDDEN")
        }
        val canonicalKeys = requestedKeys.map(P256PublicJwk::canonicalJson)
        val holderFingerprints = canonicalKeys.map(::fingerprint)
        if (canonicalKeys.any { it in targetKeys } || holderFingerprints.any { it in mobileHolderFingerprints }) {
            throw WalletProviderException("WUA_KEY_BINDING_MISMATCH")
        }
        val stagedStatus = mutableMapOf<Pair<WalletStatusKind, String>, MutableSet<Int>>()
        val commit = build(processes[preparation.processId], object : WalletStatusReservations {
            override fun assignmentCount(kind: WalletStatusKind, listUri: String): Int {
                val list = kind to listUri
                return statusIndices[list].orEmpty().size + stagedStatus[list].orEmpty().size
            }

            override fun reserve(kind: WalletStatusKind, listUri: String, index: Int): Boolean {
                val list = kind to listUri
                return index !in statusIndices[list].orEmpty() && stagedStatus.getOrPut(list, ::mutableSetOf).add(index)
            }
        })
        require(commit.process.processId == preparation.processId && commit.result.processId == preparation.processId)
        if (failBeforeIssuanceCommit) throw WalletProviderException("WUA_AMBIGUOUS_RESULT")
        requireOpen(preparation.requireCommitOpen)
        lifecycleStore?.let { store ->
            store.save(store.load().registerIssued(preparation.unit.unitHandle, commit.result.wia, commit.result.ka))
        }
        when {
            poaNonce != null -> poaNonces[poaNonce.digest] = poaNonce to true
            pidNonce != null -> pidNonces[pidNonce.digest] = pidNonce to true
            else -> nonces[nonce.receiptId] = nonce.copy(consumed = true)
        }
        stagedStatus.forEach { (list, indices) -> statusIndices.getOrPut(list, ::mutableSetOf).addAll(indices) }
        targetKeys += canonicalKeys
        mobileHolderFingerprints += holderFingerprints
        processes[preparation.processId] = commit.process
        issuances[key] = StoredIssuance(preparation.requestDigest, commit.result)
        commit.result
    }

    private val signedNonces = mutableMapOf<String, Pair<Instant, Boolean>>()

    override fun registerSignedNonce(
        nonce: VerifiedIssuerNonce,
        now: Instant,
        currentTime: () -> Instant,
        teardown: Instant,
    ): Unit = synchronized(this) {
        val lockedNow = currentTime()
        requireOpen { requireBeforeTeardown(lockedNow, teardown) }
        if (nonce.expiresAt <= lockedNow) throw WalletProviderException("WUA_NONCE_BINDING_MISMATCH")
        signedNonces.values.removeIf { it.first <= lockedNow }
        val legacyConsumedExpiry = nonce.legacyReplayIds.mapNotNull { id ->
            signedNonces[id]?.takeIf { it.second }?.first
        }.maxOrNull()
        if (legacyConsumedExpiry != null) {
            val effectiveExpiry = listOfNotNull(nonce.expiresAt, legacyConsumedExpiry, signedNonces[nonce.replayId]?.first).max()
            signedNonces[nonce.replayId] = effectiveExpiry to true
            return@synchronized
        }
        if (nonce.equivalentReplayIds.none { it in signedNonces }) {
            signedNonces[nonce.replayId] = nonce.expiresAt to false
        }
    }

    override fun mobileTargetAssurance(unit: UnitRecord, key: P256PublicJwk): Pair<String, String>? = synchronized(this) {
        val currentEpoch = mobileIssuanceEpochs[unit.unitHandle] ?: 1L
        mobileTargetEnrollments[holderFingerprint(key)]?.takeIf {
            it.issuanceEpoch > 0L && it.unit == unit.unitHandle && it.session == unit.sessionHandle &&
                it.issuanceEpoch == currentEpoch && !it.replacementUsed
        }?.assurance
    }

    override fun commitMobileAttestation(
        unit: UnitRecord, nonce: IssuerNonce?, now: Instant,
        signedNonce: VerifiedIssuerNonce?,
        enrolledKeys: Map<String, DeviceKey>,
        holderKeys: List<P256PublicJwk>,
        holderAssurance: Pair<String, String>?,
        replaceHolderKey: Boolean,
        currentTime: () -> Instant,
        teardown: Instant,
        pidNonce: PidIssuerNonce?,
        pidNonceIssuer: String?,
        build: (WalletStatusReservations) -> MobileAttestation,
    ): String = synchronized(this) {
        val lockedAt = currentTime()
        requireOpen { requireMobileAttestationOpen(unit, nonce, signedNonce, pidNonce, lockedAt, teardown) }
        if (units[unit.unitHandle] != unit || !unit.state.occupiesUnitSlot()) {
            throw WalletProviderException("WUA_BINDING_FAILED")
        }
        if (nonce != null && (nonces[nonce.receiptId] != nonce || nonce.consumed || !lockedAt.isBefore(nonce.expiresAt))) {
            throw WalletProviderException("WUA_NONCE_BINDING_MISMATCH")
        }
        if (pidNonce != null && (pidNonces[pidNonce.digest] != (pidNonce to false) || !lockedAt.isBefore(pidNonce.expiresAt))) {
            throw WalletProviderException("WUA_NONCE_BINDING_MISMATCH")
        }
        signedNonces.values.removeIf { it.first <= lockedAt }
        if (signedNonce != null) {
            if (signedNonce.expiresAt <= lockedAt) throw WalletProviderException("WUA_NONCE_BINDING_MISMATCH")
            val legacyConsumedExpiry = signedNonce.legacyReplayIds.mapNotNull { id ->
                signedNonces[id]?.takeIf { it.second }?.first
            }.maxOrNull()
            if (legacyConsumedExpiry != null) {
                val effectiveExpiry = listOfNotNull(signedNonce.expiresAt, legacyConsumedExpiry, signedNonces[signedNonce.replayId]?.first).max()
                signedNonces[signedNonce.replayId] = effectiveExpiry to true
                throw WalletProviderException("WUA_NONCE_BINDING_MISMATCH")
            }
            if (signedNonces[signedNonce.replayId]?.second == true) {
                throw WalletProviderException("WUA_NONCE_BINDING_MISMATCH")
            }
        }
        val (reusedKeys, freshKeys) = holderKeys.partition(unit::hasMobileTargetKey)
        val currentIssuanceEpoch = mobileIssuanceEpochs[unit.unitHandle] ?: 1L
        val enrollment = holderAssurance?.let {
            mobileTargetEnrollment(unit, nonce, signedNonce, pidNonce, pidNonceIssuer, it, currentIssuanceEpoch)
        }
        val replacement = requireReplacement(unit, lockedAt, reusedKeys, holderKeys, replaceHolderKey)
        replacement?.let { key ->
            val original = mobileTargetEnrollments[holderFingerprint(key)]
            if (original == null || enrollment == null || original.replacementUsed || enrollment.issuanceEpoch <= 0L ||
                original.copy(originalNonce = enrollment.originalNonce) != enrollment ||
                original.originalNonce == enrollment.originalNonce ||
                mobileTargetEnrollments.values.any { it.sameIssuance(enrollment) && it.replacementUsed }
            ) throw WalletProviderException("WUA_KEY_BINDING_MISMATCH")
        }
        val canonicalKeys = freshKeys.map(P256PublicJwk::canonicalJson)
        val holderFingerprints = canonicalKeys.map(::fingerprint)
        if (canonicalKeys.toSet().size != canonicalKeys.size || canonicalKeys.any { it in targetKeys } ||
            holderFingerprints.any { it in mobileHolderFingerprints }
        ) {
            throw WalletProviderException("UNIT_KEY_CLONING_FORBIDDEN")
        }
        if (enrolledKeys.values.any { newKey ->
                newKey.publicKey.canonicalJson() in targetKeys ||
                    holderFingerprint(newKey.publicKey) in mobileHolderFingerprints ||
                    enrollments.values.any { it.publicKey == newKey.publicKey } ||
                    units.values.any { other ->
                        other.unitHandle != unit.unitHandle && other.deviceKeys.values.any { it.publicKey == newKey.publicKey }
                    }
            }) throw WalletProviderException("UNIT_KEY_CLONING_FORBIDDEN")
        val staged = mutableMapOf<Pair<WalletStatusKind, String>, MutableSet<Int>>()
        requireOpen { requireMobileAttestationOpen(unit, nonce, signedNonce, pidNonce, currentTime(), teardown) }
        val attestation = build(object : WalletStatusReservations {
            override fun assignmentCount(kind: WalletStatusKind, listUri: String): Int =
                statusIndices[kind to listUri].orEmpty().size + staged[kind to listUri].orEmpty().size

            override fun reserve(kind: WalletStatusKind, listUri: String, index: Int): Boolean =
                index !in statusIndices[kind to listUri].orEmpty() && staged.getOrPut(kind to listUri, ::mutableSetOf).add(index)
        })
        requireOpen { requireMobileAttestationOpen(unit, nonce, signedNonce, pidNonce, currentTime(), teardown) }
        lifecycleStore?.let { store -> store.save(store.load().registerMobileAttestation(unit.unitHandle, attestation)) }
        if (nonce != null) nonces[nonce.receiptId] = nonce.copy(consumed = true)
        if (pidNonce != null) pidNonces[pidNonce.digest] = pidNonce to true
        if (signedNonce != null) {
            signedNonces[signedNonce.replayId] = signedNonce.expiresAt to true
            signedNonce.legacyReplayIds.forEach { legacyId ->
                signedNonces[legacyId]?.let { (expiry, _) ->
                    signedNonces[legacyId] = maxOf(expiry, signedNonce.expiresAt) to true
                }
            }
        }
        val activeKeys = unit.activeDeviceKeys(lockedAt) + enrolledKeys
        if (activeKeys != unit.deviceKeys) units[unit.unitHandle] = unit.copy(deviceKeys = activeKeys)
        if (enrollment != null) {
            for (key in freshKeys.filter { fresh -> enrolledKeys.values.any { it.publicKey == fresh } }) {
                mobileTargetEnrollments[holderFingerprint(key)] = enrollment
            }
        }
        replacement?.let { key ->
            val fingerprint = holderFingerprint(key)
            mobileTargetEnrollments[fingerprint] = mobileTargetEnrollments.getValue(fingerprint).copy(replacementUsed = true)
        }
        targetKeys += canonicalKeys
        mobileHolderFingerprints += holderFingerprints
        staged.forEach { (list, indices) -> statusIndices.getOrPut(list, ::mutableSetOf).addAll(indices) }
        if (attestation.kind == StatusIndexKind.WIA_CLIENT_STATUS) {
            mobileIssuanceEpochs[unit.unitHandle] = currentIssuanceEpoch + 1L
        }
        attestation.compact
    }

    override fun findIssuanceIdByDigests(wiaDigest: String, kaDigest: String): String? = synchronized(this) {
        issuances.values.singleOrNull { it.result.wia.digest == wiaDigest && it.result.ka.digest == kaDigest }
            ?.result?.processId
    }

    override fun commitCleanup(command: CleanupCommand, compactReceipt: String): CleanupCommit = synchronized(this) {
        cleanups[command.commandDigest]?.let { (existing, receipt) ->
            if (existing != command) throw WalletProviderException("WUA_BINDING_FAILED")
            return@synchronized CleanupCommit(receipt, false)
        }
        val matched = issuances.filter { (key, issuance) ->
            key.first == command.issuanceId &&
                issuance.result.wia.digest == command.wiaDigest && issuance.result.ka.digest == command.kaDigest
        }
        if (matched.size != 1) throw WalletProviderException("WUA_BINDING_FAILED")
        issuances.entries.filter { it.key.first == command.issuanceId }
            .forEach { it.setValue(it.value.copy(invalidated = true, result = it.value.result.copy(paddedResponse = null))) }
        cleanups[command.commandDigest] = command to compactReceipt
        CleanupCommit(compactReceipt, true)
    }
}

class JdbcWalletRepository internal constructor(
    private val jdbcUrl: String,
    private val user: String,
    private val password: String,
    private val activationCommitHook: () -> Unit = {},
    private val issuanceCommitHook: () -> Unit = {},
    private val lifecycleStore: JdbcLifecycleStore? = null,
    private val fullSelfCareEnabled: Boolean = false,
    private val maxActiveBootstraps: Int = DEFAULT_MAX_ACTIVE_BOOTSTRAPS,
    private val maxActiveUnitSessionChallenges: Int = DEFAULT_MAX_ACTIVE_UNIT_SESSION_CHALLENGES,
    private val maxActiveUnitSessionChallengesPerUnit: Int = DEFAULT_MAX_ACTIVE_UNIT_SESSION_CHALLENGES_PER_UNIT,
    private val maxActiveAppAttestChallenges: Int = DEFAULT_MAX_ACTIVE_APP_ATTEST_CHALLENGES,
    private val maxActiveAppAttestChallengesPerUnit: Int = DEFAULT_MAX_ACTIVE_APP_ATTEST_CHALLENGES_PER_UNIT,
) : WalletRepository {
    init { Class.forName("org.postgresql.Driver") }

    override fun rightsIntakeQueues(clock: Clock) = RightsIntakeQueues(clock, ::connection)

    internal fun assignedStatusIndices(kind: WalletStatusKind, listUri: String): Set<Int> = connection().use { connection ->
        connection.prepareStatement("SELECT index_value FROM wp_status_index WHERE kind=? AND list_uri=?").use { statement ->
            statement.setString(1, kind.name)
            statement.setString(2, listUri)
            statement.executeQuery().use { rows -> buildSet { while (rows.next()) add(rows.getInt(1)) } }
        }
    }

    override fun ping(): Boolean = try {
        val tables = if (fullSelfCareEnabled) requiredTables + setOf("wp_recovery_enrollment", "wp_rights_intake_inbox")
            else requiredTables
        connection().use { connection ->
            connection.setNetworkTimeout(DIRECT_EXECUTOR, READINESS_TIMEOUT_MILLIS)
            connection.isValid(READINESS_TIMEOUT_SECONDS) && tables.all { table ->
                queryOne(connection, "SELECT to_regclass(current_schema() || ?) IS NOT NULL", ".$table") { it.getBoolean(1) } == true
            }
        }
    } catch (_: Exception) { false }

    override fun findBootstrap(attemptId: String): Bootstrap? = connection().use {
        queryOne(it, "SELECT * FROM wp_bootstrap WHERE attempt_id = ?", attemptId, mapper = ::bootstrap)
    }
    override fun insertBootstrap(bootstrap: Bootstrap): Boolean = connection().use { connection ->
        connection.autoCommit = false
        try {
            connection.prepareStatement("SELECT pg_advisory_xact_lock(164884126, 112)").use { it.execute() }
            val nowText = bootstrap.issuedAt.toString()
            if (fullSelfCareEnabled) {
                connection.prepareStatement(
                    """DELETE FROM wp_recovery_enrollment WHERE attempt_id IN (
                        SELECT attempt_id FROM wp_bootstrap WHERE disposition = 'OPEN' AND expires_at::timestamptz <= ?::timestamptz
                    )""",
                ).use { statement ->
                    statement.setString(1, nowText)
                    statement.executeUpdate()
                }
            }
            connection.prepareStatement(
                "DELETE FROM wp_bootstrap WHERE disposition = 'OPEN' AND expires_at::timestamptz <= ?::timestamptz",
            ).use { statement ->
                statement.setString(1, nowText)
                statement.executeUpdate()
            }
            val activeOpen = checkNotNull(
                queryOne(
                    connection,
                    "SELECT count(*) FROM wp_bootstrap WHERE disposition = 'OPEN' AND expires_at::timestamptz > ?::timestamptz",
                    nowText,
                ) { it.getInt(1) },
            )
            if (activeOpen >= maxActiveBootstraps) throw WalletProviderException("WUA_RATE_LIMITED")
            val inserted = connection.prepareStatement(
                """INSERT INTO wp_bootstrap(attempt_id,binding_digest,account_handle,unit_handle,webauthn_challenge,
                    device_challenge,issued_at,expires_at,activation_request_digest,disposition)
                    VALUES (?,?,?,?,?,?,?,?,?,?) ON CONFLICT DO NOTHING""",
            ).use { statement ->
                listOf(
                    bootstrap.attemptId, bootstrap.bindingDigest, bootstrap.accountHandle, bootstrap.unitHandle,
                    bootstrap.webauthnChallenge, bootstrap.deviceChallenge, bootstrap.issuedAt.toString(),
                    bootstrap.expiresAt.toString(), bootstrap.activationRequestDigest, bootstrap.disposition.name,
                ).forEachIndexed { index, value -> statement.setString(index + 1, value) }
                statement.executeUpdate() == 1
            }
            connection.commit()
            inserted
        } catch (error: Exception) {
            connection.rollback()
            throw error
        }
    }
    override fun updateBootstrapDisposition(attemptId: String, disposition: BootstrapDisposition) {
        connection().use { connection ->
            connection.prepareStatement("UPDATE wp_bootstrap SET disposition=? WHERE attempt_id=? AND disposition<>'COMMITTED'").use { statement ->
                statement.setString(1, disposition.name)
                statement.setString(2, attemptId)
                if (statement.executeUpdate() != 1) throw WalletProviderException("WUA_REPLAY")
            }
        }
    }
    override fun findRecoveryEnrollment(attemptId: String): WebAuthnCredential? = connection().use {
        queryOne(it, "SELECT * FROM wp_recovery_enrollment WHERE attempt_id=?", attemptId) { row ->
            WebAuthnCredential(
                row.getString("credential_id"), P256PublicJwk(row.getString("public_x"), row.getString("public_y")),
                row.getLong("sign_count"), row.getString("origin"),
            )
        }
    }

    override fun saveRecoveryEnrollment(attemptId: String, credential: WebAuthnCredential, now: Instant): Boolean =
        connection().use { connection ->
            connection.autoCommit = false
            lockRecoveryKeys(connection)
            val bootstrap = queryOne(
                connection, "SELECT * FROM wp_bootstrap WHERE attempt_id=? FOR UPDATE", attemptId, mapper = ::bootstrap,
            ) ?: return@use false
            if (bootstrap.additionalUnit || bootstrap.disposition != BootstrapDisposition.OPEN || !now.isBefore(bootstrap.expiresAt)) return@use false
            val key = credential.publicKey
            val isTargetKey = queryOne(
                connection, "SELECT 1 FROM wp_target_key WHERE public_jwk=?", key.canonicalJson(),
            ) { true } == true
            val isDeviceKey = connection.prepareStatement(
                """SELECT 1 FROM wp_unit, LATERAL unnest(string_to_array(device_keys, ';')) AS key
                   WHERE split_part(key, ',', 2)=? AND split_part(key, ',', 3)=? LIMIT 1""",
            ).use { statement ->
                statement.setString(1, key.x)
                statement.setString(2, key.y)
                statement.executeQuery().use { it.next() }
            }
            if (isTargetKey || isDeviceKey || mobileHolderKeyUsed(connection, key)) return@use false
            val inserted = connection.prepareStatement(
                """INSERT INTO wp_recovery_enrollment(attempt_id,credential_id,public_x,public_y,sign_count,origin)
                    VALUES (?,?,?,?,?,?) ON CONFLICT DO NOTHING""",
            ).use { statement ->
                statement.setString(1, attemptId)
                statement.setString(2, credential.credentialId)
                statement.setString(3, credential.publicKey.x)
                statement.setString(4, credential.publicKey.y)
                statement.setLong(5, credential.signCount)
                statement.setString(6, credential.origin)
                statement.executeUpdate() == 1
            }
            connection.commit()
            inserted
        }

    override fun linkAdditionalBootstrap(attemptId: String, accountHandle: String, now: Instant): Boolean =
        connection().use { connection ->
            connection.autoCommit = false
            lockRecoveryKeys(connection)
            val bootstrap = queryOne(
                connection, "SELECT * FROM wp_bootstrap WHERE attempt_id=? FOR UPDATE", attemptId, mapper = ::bootstrap,
            ) ?: return@use false
            if (bootstrap.disposition != BootstrapDisposition.OPEN || !now.isBefore(bootstrap.expiresAt) ||
                (bootstrap.additionalUnit && bootstrap.accountHandle != accountHandle) ||
                queryOne(connection, "SELECT 1 FROM wp_recovery_enrollment WHERE attempt_id=?", attemptId) { true } == true
            ) return@use false
            connection.prepareStatement("UPDATE wp_bootstrap SET account_handle=?, additional_unit=true WHERE attempt_id=?").use {
                it.setString(1, accountHandle)
                it.setString(2, attemptId)
                check(it.executeUpdate() == 1)
            }
            connection.commit()
            true
        }

    override fun reserveVerifierProvisioning(runId: String, unitHandle: String, now: Instant) {
        connection().use { connection ->
            connection.autoCommit = false
            connection.prepareStatement("SELECT pg_advisory_xact_lock(164884126, 110)").use { it.execute() }
            connection.prepareStatement("DELETE FROM wp_w2w_provision_attempt WHERE attempted_at <= ?").use {
                it.setObject(1, now.minus(Duration.ofDays(7)).atOffset(java.time.ZoneOffset.UTC))
                it.executeUpdate()
            }
            val prior = connection.prepareStatement(
                "SELECT attempted_at FROM wp_w2w_provision_attempt WHERE run_id=? AND unit_handle=?",
            ).use {
                it.setString(1, runId)
                it.setString(2, unitHandle)
                it.executeQuery().use { rows -> buildList { while (rows.next()) add(rows.getTimestamp(1).toInstant()) } }
            }
            checkVerifierProvisioningQuota(prior, now)
            connection.prepareStatement("INSERT INTO wp_w2w_provision_attempt(run_id,unit_handle,attempted_at) VALUES (?,?,?)").use {
                it.setString(1, runId)
                it.setString(2, unitHandle)
                it.setObject(3, now.atOffset(java.time.ZoneOffset.UTC))
                check(it.executeUpdate() == 1)
            }
            connection.commit()
        }
    }

    override fun bindVerifierFixture(runId: String, fixtureDigest: String, keyDigests: Set<String>) {
        connection().use { connection ->
            connection.autoCommit = false
            connection.prepareStatement("SELECT pg_advisory_xact_lock(164884126, 111)").use { it.execute() }
            val bound = queryOne(connection, "SELECT fixture_digest FROM wp_w2w_fixture WHERE run_id=?", runId) { it.getString(1) }
            if (bound == fixtureDigest) return
            if (bound != null) throw WalletProviderException("W2W_VERIFIER_FIXTURE_CONFLICT")
            connection.prepareStatement("INSERT INTO wp_w2w_fixture(run_id,fixture_digest) VALUES (?,?)").use {
                it.setString(1, runId)
                it.setString(2, fixtureDigest)
                check(it.executeUpdate() == 1)
            }
            connection.prepareStatement(
                "INSERT INTO wp_w2w_reader_key(public_key_digest,run_id) VALUES (?,?) ON CONFLICT DO NOTHING",
            ).use {
                for (digest in keyDigests) {
                    it.setString(1, digest)
                    it.setString(2, runId)
                    if (it.executeUpdate() != 1) throw WalletProviderException("W2W_VERIFIER_FIXTURE_CONFLICT")
                }
            }
            connection.commit()
        }
    }

    override fun findUnit(unitHandle: String): UnitRecord? = connection().use {
        queryOne(it, "SELECT * FROM wp_unit WHERE unit_handle = ?", unitHandle, mapper = ::unit)
    }
    override fun findUnitByCredentialId(credentialId: String): UnitRecord? = connection().use {
        queryOne(it, "SELECT * FROM wp_unit WHERE credential_id = ?", credentialId, mapper = ::unit)
    }
    override fun findUnitBySessionTokenHash(sessionTokenHash: String): UnitRecord? = connection().use {
        queryOne(it, "SELECT * FROM wp_unit WHERE session_token_hash = ?", sessionTokenHash, mapper = ::unit)
    }

    override fun reserveWalletAttestationProof(sessionHash: String, jti: String, expiry: Instant, now: Instant): Boolean =
        connection().use { connection ->
            connection.prepareStatement("DELETE FROM wp_attestation_request_proof WHERE expires_at <= ?").use {
                it.setTimestamp(1, Timestamp.from(now))
                it.executeUpdate()
            }
            connection.prepareStatement(
                """INSERT INTO wp_attestation_request_proof(session_hash,jti,expires_at) VALUES (?,?,?)
                   ON CONFLICT (session_hash,jti) DO NOTHING""",
            ).use {
                it.setString(1, sessionHash)
                it.setString(2, jti)
                it.setTimestamp(3, Timestamp.from(expiry))
                it.executeUpdate() == 1
            }
        }

    override fun commitActivation(
        attemptId: String, requestDigest: String, unit: UnitRecord, maximumActiveUnits: Int,
        now: () -> Instant,
    ): ActivationCommitResult = commitActivation(attemptId, requestDigest, unit, maximumActiveUnits, now, null)

    override fun commitActivation(
        attemptId: String, requestDigest: String, unit: UnitRecord, maximumActiveUnits: Int,
        now: () -> Instant, appAttest: AppleAppAttestCredential?,
    ): ActivationCommitResult =
        connection().use { connection ->
            connection.autoCommit = false
            try {
                lockRecoveryKeys(connection)
                val current = queryOne(
                    connection, "SELECT * FROM wp_bootstrap WHERE attempt_id=? FOR UPDATE", attemptId, mapper = ::bootstrap,
                ) ?: throw WalletProviderException("WUA_REPLAY")
                if (current.disposition == BootstrapDisposition.COMMITTED) {
                    requireMatchingActivationRequestDigest(current.activationRequestDigest, requestDigest)
                    val committed = queryOne(
                        connection, "SELECT * FROM wp_unit WHERE unit_handle=?", current.unitHandle, mapper = ::unit,
                    ) ?: throw WalletProviderException("WUA_AMBIGUOUS_RESULT")
                    connection.commit()
                    return@use ActivationCommitResult(committed, false)
                }
                if (current.disposition != BootstrapDisposition.OPEN) throw WalletProviderException("WUA_REPLAY")
                if (current.additionalUnit && maximumActiveUnits == 1) throw WalletProviderException("ADDITIONAL_UNIT_PROFILE_DISABLED")
                if (unit.accountHandle != current.accountHandle || unit.unitHandle != current.unitHandle) {
                    throw WalletProviderException("WUA_BINDING_FAILED")
                }
                lifecycleStore?.lock(connection)
                if (!now().isBefore(current.expiresAt)) throw WalletProviderException("WUA_CHALLENGE_EXPIRED")
                val active = checkNotNull(queryOne(
                    connection, "SELECT count(*) FROM wp_unit WHERE account_handle=? AND state IN ('OPERATIONAL','VALID')",
                    unit.accountHandle,
                ) { it.getInt(1) })
                connection.prepareStatement("SELECT 1 FROM wp_unit WHERE credential_id=? AND (NOT ? OR account_handle<>?)").use {
                    it.setString(1, unit.webAuthn.credentialId)
                    it.setBoolean(2, current.additionalUnit)
                    it.setString(3, unit.accountHandle)
                    if (it.executeQuery().use { rows -> rows.next() }) throw WalletProviderException("WUA_REPLAY")
                }
                if (fullSelfCareEnabled || maximumActiveUnits == FULL_MAX_ACTIVE_UNITS) {
                    requireSeparateWalletKeys(connection, unit.deviceKeys.values)
                    requireFreshUnitKeys(connection, unit.deviceKeys.values)
                }
                requireAvailableSlot(active, maximumActiveUnits)
                val encodedKeys = encodeKeys(unit.deviceKeys.values.toList())
                connection.prepareStatement(
                    """INSERT INTO wp_unit(account_handle,unit_handle,state,credential_id,webauthn_x,webauthn_y,sign_count,
                        device_keys,session_handle,session_token_hash,activated_at,session_expires_at)
                        VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                ).use { statement ->
                    statement.setString(1, unit.accountHandle); statement.setString(2, unit.unitHandle)
                    statement.setString(3, unit.state.name); statement.setString(4, unit.webAuthn.credentialId)
                    statement.setString(5, unit.webAuthn.publicKey.x); statement.setString(6, unit.webAuthn.publicKey.y)
                    statement.setLong(7, unit.webAuthn.signCount); statement.setString(8, encodedKeys)
                    statement.setString(9, unit.sessionHandle); statement.setString(10, unit.sessionTokenHash)
                    statement.setString(11, unit.activatedAt.toString()); statement.setString(12, unit.sessionExpiresAt.toString())
                    if (statement.executeUpdate() != 1) throw WalletProviderException("WUA_AMBIGUOUS_RESULT")
                }
                if (appAttest != null) {
                    require(appAttest.unitHandle == unit.unitHandle && appAttest.signCount == 0L)
                    connection.prepareStatement(
                        """INSERT INTO wallet_app_attest_credentials
                           (unit_handle, key_id, public_key_spki_der, sign_count, environment, updated_at)
                           VALUES (?, ?, ?, ?, ?, ?)""",
                    ).use { statement ->
                        statement.setString(1, appAttest.unitHandle)
                        statement.setString(2, appAttest.keyId)
                        statement.setBytes(3, appAttest.publicKeySpkiDer)
                        statement.setLong(4, appAttest.signCount)
                        statement.setString(5, appAttest.environment.name)
                        statement.setTimestamp(6, Timestamp.from(unit.activatedAt))
                        check(statement.executeUpdate() == 1)
                    }
                }
                connection.prepareStatement(
                    "UPDATE wp_bootstrap SET activation_request_digest=?,disposition=? WHERE attempt_id=? AND disposition=?",
                ).use { statement ->
                    statement.setString(1, requestDigest); statement.setString(2, BootstrapDisposition.COMMITTED.name)
                    statement.setString(3, attemptId); statement.setString(4, BootstrapDisposition.OPEN.name)
                    if (statement.executeUpdate() != 1) throw WalletProviderException("WUA_AMBIGUOUS_RESULT")
                }
                lifecycleStore?.registerActivated(connection, unit)
                activationCommitHook()
                connection.commit()
                ActivationCommitResult(unit, true)
            } catch (error: Exception) {
                connection.rollback()
                throw error
            }
        }

    override fun saveUnitSessionChallenge(challenge: UnitSessionChallenge, now: Instant): Boolean = connection().use { connection ->
        connection.autoCommit = false
        try {
            connection.prepareStatement("SELECT pg_advisory_xact_lock(164884126, 113)").use { it.execute() }
            connection.prepareStatement("DELETE FROM wp_unit_session_challenge WHERE expires_at <= ?").use { statement ->
                statement.setTimestamp(1, Timestamp.from(now))
                statement.executeUpdate()
            }
            val globalCount = checkNotNull(
                connection.prepareStatement("SELECT count(*) FROM wp_unit_session_challenge").use { statement ->
                    statement.executeQuery().use { rows -> if (rows.next()) rows.getInt(1) else null }
                },
            )
            val (unitCount, prefixCount) = connection.prepareStatement(
                "SELECT count(*), count(*) FILTER (WHERE source_prefix = ?) FROM wp_unit_session_challenge WHERE unit_handle = ?",
            ).use { statement ->
                statement.setString(1, challenge.sourcePrefix)
                statement.setString(2, challenge.unitHandle)
                statement.executeQuery().use { rows -> check(rows.next()); rows.getInt(1) to rows.getInt(2) }
            }
            if (globalCount >= maxActiveUnitSessionChallenges ||
                unitCount >= MAX_ACTIVE_UNIT_SESSION_CHALLENGES_ACROSS_PREFIXES ||
                prefixCount >= maxActiveUnitSessionChallengesPerUnit
            ) {
                throw WalletProviderException("WUA_RATE_LIMITED")
            }
            val inserted = connection.prepareStatement(
                """INSERT INTO wp_unit_session_challenge (challenge_id, unit_handle, challenge, expires_at, source_prefix)
                   VALUES (?, ?, ?, ?, ?) ON CONFLICT (challenge_id) DO NOTHING""",
            ).use { statement ->
                statement.setString(1, challenge.id)
                statement.setString(2, challenge.unitHandle)
                statement.setString(3, challenge.value)
                statement.setTimestamp(4, Timestamp.from(challenge.expiresAt))
                statement.setString(5, challenge.sourcePrefix)
                statement.executeUpdate() == 1
            }
            connection.commit()
            inserted
        } catch (error: Exception) {
            connection.rollback()
            throw error
        }
    }

    override fun consumeUnitSessionChallenge(
        unitHandle: String, id: String, now: Instant,
    ): UnitSessionChallenge? = connection().use {
        it.prepareStatement(
            """DELETE FROM wp_unit_session_challenge WHERE unit_handle = ? AND challenge_id = ? AND expires_at > ?
               RETURNING challenge, expires_at, source_prefix""",
        ).use { statement ->
            statement.setString(1, unitHandle)
            statement.setString(2, id)
            statement.setTimestamp(3, Timestamp.from(now))
            statement.executeQuery().use { rows ->
                if (rows.next()) UnitSessionChallenge(unitHandle, id, rows.getString(1), rows.getTimestamp(2).toInstant(), rows.getString(3))
                else null
            }
        }
    }

    override fun rotateUnitSession(
        unitHandle: String, newSessionHandle: String, newSessionTokenHash: String, newSessionExpiresAt: Instant,
    ): UnitRecord? = connection().use {
        it.prepareStatement(
            """UPDATE wp_unit SET session_handle = ?, session_token_hash = ?, session_expires_at = ?,
                   device_keys = COALESCE((SELECT string_agg(key, ';' ORDER BY ord)
                       FROM unnest(string_to_array(device_keys, ';')) WITH ORDINALITY AS keys(key, ord)
                       WHERE NOT starts_with(key, ?)), '')
               WHERE unit_handle = ? AND state IN ('OPERATIONAL', 'VALID') RETURNING *""",
        ).use { statement ->
            statement.setString(1, newSessionHandle)
            statement.setString(2, newSessionTokenHash)
            statement.setString(3, newSessionExpiresAt.toString())
            statement.setString(4, MOBILE_TARGET_PREFIX)
            statement.setString(5, unitHandle)
            statement.executeQuery().use { rows -> if (rows.next()) unit(rows) else null }
        }
    }

    override fun saveAppleAppAttestChallenge(challenge: AppleAppAttestChallenge, now: Instant): Boolean = connection().use { connection ->
        connection.autoCommit = false
        try {
            connection.prepareStatement("SELECT pg_advisory_xact_lock(164884126, 114)").use { it.execute() }
            connection.prepareStatement("DELETE FROM wallet_app_attest_challenges WHERE expires_at <= ?").use { statement ->
                statement.setTimestamp(1, Timestamp.from(now))
                statement.executeUpdate()
            }
            val globalCount = checkNotNull(
                connection.prepareStatement("SELECT count(*) FROM wallet_app_attest_challenges").use { statement ->
                    statement.executeQuery().use { rows -> if (rows.next()) rows.getInt(1) else null }
                },
            )
            val unitCount = checkNotNull(
                queryOne(
                    connection,
                    "SELECT count(*) FROM wallet_app_attest_challenges WHERE unit_handle = ?",
                    challenge.unitHandle,
                ) { it.getInt(1) },
            )
            if (globalCount >= maxActiveAppAttestChallenges || unitCount >= maxActiveAppAttestChallengesPerUnit) {
                throw WalletProviderException("WUA_RATE_LIMITED")
            }
            val inserted = connection.prepareStatement(
                """INSERT INTO wallet_app_attest_challenges (challenge_id, unit_handle, challenge, expires_at)
                   VALUES (?, ?, ?, ?) ON CONFLICT (challenge_id) DO NOTHING""",
            ).use { statement ->
                statement.setString(1, challenge.id)
                statement.setString(2, challenge.unitHandle)
                statement.setString(3, challenge.value)
                statement.setTimestamp(4, Timestamp.from(challenge.expiresAt))
                statement.executeUpdate() == 1
            }
            connection.commit()
            inserted
        } catch (error: Exception) {
            connection.rollback()
            throw error
        }
    }

    override fun consumeAppleAppAttestChallenge(
        unitHandle: String, id: String, now: Instant,
    ): AppleAppAttestChallenge? = connection().use {
        it.prepareStatement(
            """DELETE FROM wallet_app_attest_challenges WHERE unit_handle = ? AND challenge_id = ? AND expires_at > ?
               RETURNING challenge, expires_at""",
        ).use { statement ->
            statement.setString(1, unitHandle)
            statement.setString(2, id)
            statement.setTimestamp(3, Timestamp.from(now))
            statement.executeQuery().use { rows ->
                if (rows.next()) AppleAppAttestChallenge(unitHandle, id, rows.getString(1), rows.getTimestamp(2).toInstant())
                else null
            }
        }
    }

    override fun findAppleAppAttestCredential(unitHandle: String, keyId: String): AppleAppAttestCredential? = connection().use {
        it.prepareStatement(
            """SELECT public_key_spki_der, sign_count, environment FROM wallet_app_attest_credentials
               WHERE unit_handle = ? AND key_id = ?""",
        ).use { statement ->
            statement.setString(1, unitHandle)
            statement.setString(2, keyId)
            statement.executeQuery().use { rows ->
                if (rows.next()) AppleAppAttestCredential(
                    unitHandle, keyId, rows.getBytes(1), rows.getLong(2), AppleAppAttestEnvironment.valueOf(rows.getString(3)),
                ) else null
            }
        }
    }

    override fun advanceAppleAppAttestCounter(unitHandle: String, keyId: String, count: Long, now: Instant): Boolean =
        connection().use {
            it.prepareStatement(
                """UPDATE wallet_app_attest_credentials SET sign_count = ?, updated_at = ?
                   WHERE unit_handle = ? AND key_id = ? AND sign_count < ?""",
            ).use { statement ->
                statement.setLong(1, count)
                statement.setTimestamp(2, Timestamp.from(now))
                statement.setString(3, unitHandle)
                statement.setString(4, keyId)
                statement.setLong(5, count)
                statement.executeUpdate() == 1
            }
        }

    override fun saveNonce(nonce: IssuerNonce): Boolean = saveNonce(nonce, { Instant.MIN }, Instant.MAX)
    override fun saveNonce(
        nonce: IssuerNonce,
        currentTime: () -> Instant,
        teardown: Instant,
    ): Boolean = connection().use { connection ->
        connection.autoCommit = false
        try {
            lockRecoveryKeys(connection)
            requireOpen(connection) { requireBeforeTeardown(currentTime(), teardown) }
            val inserted = connection.prepareStatement(
                """INSERT INTO wp_issuer_nonce(receipt_id,account_handle,unit_handle,session_handle,issuance_kind,issuer,
                    nonce_value,issued_at,expires_at,max_credential_valid_until,consumed)
                    SELECT ?,?,?,?,?,?,?,?,?,?,? WHERE NOT EXISTS (SELECT 1 FROM wp_teardown_erasure)
                    ON CONFLICT DO NOTHING""",
            ).use { statement ->
                statement.setString(1, nonce.receiptId); statement.setString(2, nonce.accountHandle)
                statement.setString(3, nonce.unitHandle); statement.setString(4, nonce.sessionHandle)
                statement.setString(5, nonce.issuanceKind.name); statement.setString(6, nonce.issuer)
                statement.setString(7, nonce.nonce); statement.setString(8, nonce.issuedAt.toString())
                statement.setString(9, nonce.expiresAt.toString()); statement.setString(10, nonce.maximumCredentialValidUntil.toString())
                statement.setBoolean(11, nonce.consumed)
                statement.executeUpdate() == 1
            }
            requireOpen(connection) { requireBeforeTeardown(currentTime(), teardown) }
            connection.commit()
            inserted
        } catch (failure: Exception) {
            connection.rollback()
            throw failure
        }
    }
    override fun registerPoaNonce(
        nonce: PoaIssuerNonce,
        now: Instant,
        currentTime: () -> Instant,
        teardown: Instant,
    ) {
        connection().use { connection ->
            connection.autoCommit = false
            try {
                lockRecoveryKeys(connection)
                val lockedNow = currentTime()
                requireOpen(connection) { requireBeforeTeardown(lockedNow, teardown) }
                if (!lockedNow.isBefore(nonce.expiresAt)) throw WalletProviderException("WUA_ISSUER_NONCE_INVALID")
                connection.prepareStatement("DELETE FROM wp_poa_issuer_nonce WHERE expires_at <= ?").use {
                    it.setTimestamp(1, Timestamp.from(lockedNow))
                    it.executeUpdate()
                }
                connection.prepareStatement(
                    """INSERT INTO wp_poa_issuer_nonce(nonce_digest,issued_at,expires_at)
                       SELECT ?,?,? WHERE NOT EXISTS (SELECT 1 FROM wp_teardown_erasure)
                       ON CONFLICT (nonce_digest) DO NOTHING""",
                ).use {
                    it.setString(1, nonce.digest)
                    it.setString(2, nonce.issuedAt.toString())
                    it.setTimestamp(3, Timestamp.from(nonce.expiresAt))
                    it.executeUpdate()
                }
                val commitNow = currentTime()
                requireOpen(connection) { requireBeforeTeardown(commitNow, teardown) }
                if (!commitNow.isBefore(nonce.expiresAt)) throw WalletProviderException("WUA_ISSUER_NONCE_INVALID")
                connection.commit()
            } catch (failure: Exception) {
                connection.rollback()
                throw failure
            }
        }
    }

    override fun findPoaNonce(digest: String): PoaIssuerNonce? = connection().use { connection ->
        queryOne(connection, "SELECT * FROM wp_poa_issuer_nonce WHERE nonce_digest=? AND NOT consumed", digest) { row ->
            val issuedAt = Instant.parse(row.getString("issued_at"))
            PoaIssuerNonce(digest, issuedAt, issuedAt.plusSeconds(300))
        }
    }

    override fun registerPidNonce(
        nonce: PidIssuerNonce,
        now: Instant,
        currentTime: () -> Instant,
        teardown: Instant,
    ) {
        connection().use { connection ->
            connection.autoCommit = false
            try {
                lockRecoveryKeys(connection)
                val lockedNow = currentTime()
                requireOpen(connection) { requireBeforeTeardown(lockedNow, teardown) }
                if (!lockedNow.isBefore(nonce.expiresAt)) throw WalletProviderException("WUA_ISSUER_NONCE_INVALID")
                connection.prepareStatement("DELETE FROM wp_pid_issuer_nonce WHERE expires_at <= ?").use {
                    it.setTimestamp(1, Timestamp.from(lockedNow))
                    it.executeUpdate()
                }
                connection.prepareStatement(
                    """INSERT INTO wp_pid_issuer_nonce(nonce_digest,issued_at,expires_at)
                       SELECT ?,?,? WHERE NOT EXISTS (SELECT 1 FROM wp_teardown_erasure)
                       ON CONFLICT (nonce_digest) DO NOTHING""",
                ).use {
                    it.setString(1, nonce.digest)
                    it.setString(2, nonce.issuedAt.toString())
                    it.setTimestamp(3, Timestamp.from(nonce.expiresAt))
                    it.executeUpdate()
                }
                val commitNow = currentTime()
                requireOpen(connection) { requireBeforeTeardown(commitNow, teardown) }
                if (!commitNow.isBefore(nonce.expiresAt)) throw WalletProviderException("WUA_ISSUER_NONCE_INVALID")
                connection.commit()
            } catch (failure: Exception) {
                connection.rollback()
                throw failure
            }
        }
    }

    override fun findPidNonce(digest: String): PidIssuerNonce? = connection().use { connection ->
        queryOne(connection, "SELECT * FROM wp_pid_issuer_nonce WHERE nonce_digest=? AND NOT consumed", digest) { row ->
            val issuedAt = Instant.parse(row.getString("issued_at"))
            PidIssuerNonce(digest, issuedAt, issuedAt.plusSeconds(300))
        }
    }

    override fun findNonce(receiptId: String): IssuerNonce? = connection().use {
        queryOne(it, "SELECT * FROM wp_issuer_nonce WHERE receipt_id = ?", receiptId, mapper = ::nonce)
    }
    override fun findNonceByValue(issuer: String, nonce: String): IssuerNonce? = connection().use { connection ->
        connection.prepareStatement("SELECT * FROM wp_issuer_nonce WHERE issuer=? AND nonce_value=?").use { statement ->
            statement.setString(1, issuer); statement.setString(2, nonce)
            statement.executeQuery().use { result -> if (result.next()) nonce(result) else null }
        }
    }
    override fun consumeNonce(receiptId: String): Boolean = connection().use { connection ->
        connection.prepareStatement("UPDATE wp_issuer_nonce SET consumed=true WHERE receipt_id=? AND consumed=false").use {
            it.setString(1, receiptId); it.executeUpdate() == 1
        }
    }
    override fun findProcess(processId: String): IssuanceProcess? = connection().use {
        queryOne(it, "SELECT * FROM wp_issuance_process WHERE process_id = ?", processId, mapper = ::process)
    }
    override fun findStoredIssuance(processId: String, kind: IssuanceKind): StoredIssuance? = connection().use {
        storedIssuance(it, processId, kind)
    }

    override fun eraseAttestationRecovery() = connection().use { connection ->
        connection.autoCommit = false
        try {
            lockRecoveryKeys(connection)
            connection.createStatement().use { statement ->
                statement.executeUpdate(
                    """UPDATE wp_issuance_leg SET padded_response=NULL,ka_jwt=NULL,invalidated=true
                       WHERE padded_response IS NOT NULL OR ka_jwt IS NOT NULL""",
                )
                statement.executeUpdate("UPDATE wp_issuance_process SET wia_jwt='' WHERE wia_jwt<>''")
                statement.executeUpdate("DELETE FROM wp_issuer_nonce")
                statement.executeUpdate("DELETE FROM wp_signed_issuer_nonce")
                statement.executeUpdate("DELETE FROM wp_poa_issuer_nonce")
                statement.executeUpdate("DELETE FROM wp_pid_issuer_nonce")
                statement.executeUpdate(
                    "INSERT INTO wp_teardown_erasure(singleton, erased_at) VALUES (true, now()) ON CONFLICT (singleton) DO NOTHING",
                )
            }
            connection.commit()
        } catch (failure: Exception) {
            connection.rollback()
            throw failure
        }
    }

    override fun commitIssuance(
        preparation: IssuancePreparation,
        build: (IssuanceProcess?, WalletStatusReservations) -> IssuanceCommit,
    ): IssuanceResult = connection().use { connection ->
        connection.autoCommit = false
        try {
            lockRecoveryKeys(connection)
            if (fullSelfCareEnabled || preparation.enforceUnitKeyIsolation) {
                requireSeparateWalletKeys(connection, preparation.targetKeys)
            }
            val claimed = connection.prepareStatement(
                """INSERT INTO wp_issuance_leg(process_id,issuance_kind,request_digest,state,invalidated)
                    VALUES (?,?,?,'CLAIMED',false) ON CONFLICT DO NOTHING""",
            ).use { statement ->
                statement.setString(1, preparation.processId); statement.setString(2, preparation.kind.name)
                statement.setString(3, preparation.requestDigest); statement.executeUpdate() == 1
            }
            if (!claimed) {
                val stored = storedIssuance(connection, preparation.processId, preparation.kind)
                    ?: throw WalletProviderException("WUA_AMBIGUOUS_RESULT")
                if (stored.requestDigest != preparation.requestDigest || stored.invalidated) {
                    throw WalletProviderException("WUA_ATTESTATION_REPLAY")
                }
                requireOpen(connection, preparation.requireReplayOpen)
                connection.commit()
                return@use stored.result
            }
            lifecycleStore?.lockAndRequireIssuanceEligible(connection, preparation.unit.unitHandle)
            val currentUnit = queryOne(
                connection, "SELECT * FROM wp_unit WHERE unit_handle=? FOR UPDATE", preparation.unit.unitHandle, mapper = ::unit,
            ) ?: throw WalletProviderException("WUA_BINDING_FAILED")
            if (currentUnit.sessionHandle != preparation.unit.sessionHandle || !currentUnit.state.occupiesUnitSlot()) {
                throw WalletProviderException("WUA_BINDING_FAILED")
            }
            if (preparation.targetKeys.any { currentUnit.isWalletPopKey(it.publicKey) }) {
                throw WalletProviderException("WUA_KEY_BINDING_MISMATCH")
            }
            requireKeysNotUsedByOtherUnits(connection, preparation.targetKeys, currentUnit.unitHandle)
            val poaNonce = preparation.poaNonce
            val pidNonce = preparation.pidNonce
            val nonce = preparation.nonce
            when {
                poaNonce != null -> {
                    connection.prepareStatement("UPDATE wp_poa_issuer_nonce SET consumed=true WHERE nonce_digest=? AND NOT consumed").use {
                        it.setString(1, poaNonce.digest)
                        if (it.executeUpdate() != 1) throw WalletProviderException("WUA_NONCE_BINDING_MISMATCH")
                    }
                }
                pidNonce != null -> {
                    connection.prepareStatement("UPDATE wp_pid_issuer_nonce SET consumed=true WHERE nonce_digest=? AND NOT consumed").use {
                        it.setString(1, pidNonce.digest)
                        if (it.executeUpdate() != 1) throw WalletProviderException("WUA_NONCE_BINDING_MISMATCH")
                    }
                }
                else -> {
                    val currentNonce = queryOne(
                        connection, "SELECT * FROM wp_issuer_nonce WHERE receipt_id=? FOR UPDATE",
                        nonce.receiptId, mapper = ::nonce,
                    )
                    if (currentNonce != nonce || nonce.consumed) {
                        throw WalletProviderException("WUA_NONCE_BINDING_MISMATCH")
                    }
                }
            }
            val existing = queryOne(
                connection, "SELECT * FROM wp_issuance_process WHERE process_id=? FOR UPDATE",
                preparation.processId, mapper = ::process,
            )
            if (existing != null && queryOne(
                    connection, "SELECT 1 FROM wp_issuance_leg WHERE process_id=? AND invalidated LIMIT 1",
                    preparation.processId,
                ) { true } == true
            ) throw WalletProviderException("WUA_ATTESTATION_REPLAY")
            claimHolderKeys(
                connection, preparation.targetKeys.map(DeviceKey::publicKey), preparation.processId,
                preparation.kind.name, "WUA_KEY_BINDING_MISMATCH",
            )
            requireOpen(connection, preparation.requireCommitOpen)
            val commit = build(existing, JdbcWalletStatusReservations(connection))
            require(commit.process.processId == preparation.processId && commit.result.processId == preparation.processId)
            saveProcess(connection, commit.process)
            saveLeg(connection, preparation, commit.result)
            if (poaNonce == null && pidNonce == null) {
                connection.prepareStatement("UPDATE wp_issuer_nonce SET consumed=true WHERE receipt_id=? AND consumed=false").use {
                    it.setString(1, nonce.receiptId)
                    if (it.executeUpdate() != 1) throw WalletProviderException("WUA_NONCE_BINDING_MISMATCH")
                }
            }
            lifecycleStore?.registerIssued(connection, preparation.unit.unitHandle, commit.result.wia, commit.result.ka)
            issuanceCommitHook()
            if (Thread.currentThread().isInterrupted) throw WalletProviderException("WUA_AMBIGUOUS_RESULT")
            requireOpen(connection, preparation.requireCommitOpen)
            connection.commit()
            commit.result
        } catch (error: Exception) {
            connection.rollback()
            throw error
        }
    }

    private class LegacyConsumedNonceException : RuntimeException()

    private fun backfillConsumedCanonicalNonce(connection: Connection, replayId: String, expiresAt: Instant) {
        connection.prepareStatement(
            """INSERT INTO wp_signed_issuer_nonce (replay_id, expires_at, consumed) VALUES (?,?,true)
               ON CONFLICT (replay_id) DO UPDATE SET consumed = true, expires_at = GREATEST(wp_signed_issuer_nonce.expires_at, excluded.expires_at)""",
        ).use { statement ->
            statement.setString(1, replayId)
            statement.setTimestamp(2, Timestamp.from(expiresAt))
            statement.executeUpdate()
        }
    }

    override fun registerSignedNonce(
        nonce: VerifiedIssuerNonce,
        now: Instant,
        currentTime: () -> Instant,
        teardown: Instant,
    ) {
        connection().use { connection ->
            connection.autoCommit = false
            try {
                lockRecoveryKeys(connection)
                val lockedNow = currentTime()
                requireOpen(connection) { requireBeforeTeardown(lockedNow, teardown) }
                writeSignedNonce(connection, nonce, lockedNow, consume = false)
                requireOpen(connection) { requireBeforeTeardown(currentTime(), teardown) }
                connection.commit()
            } catch (failure: Exception) {
                connection.rollback()
                throw failure
            }
        }
    }

    private fun writeSignedNonce(connection: Connection, nonce: VerifiedIssuerNonce, now: Instant, consume: Boolean) {
        if (nonce.expiresAt <= now) throw WalletProviderException("WUA_NONCE_BINDING_MISMATCH")
        connection.prepareStatement("DELETE FROM wp_signed_issuer_nonce WHERE expires_at <= ?").use {
            it.setTimestamp(1, Timestamp.from(now))
            it.executeUpdate()
        }
        val matchedLegacyIds = mutableListOf<String>()
        if (nonce.legacyReplayIds.isNotEmpty()) {
            val selectSql = "SELECT consumed, expires_at FROM wp_signed_issuer_nonce WHERE replay_id = ? FOR UPDATE"
            connection.prepareStatement(selectSql).use { statement ->
                for (legacyId in nonce.legacyReplayIds) {
                    statement.setString(1, legacyId)
                    val legacyRow = statement.executeQuery().use { rows ->
                        if (rows.next()) rows.getBoolean(1) to rows.getTimestamp(2).toInstant() else null
                    }
                    if (legacyRow != null && legacyRow.first) {
                        val effectiveExpiry = maxOf(nonce.expiresAt, legacyRow.second)
                        // Backfill while still holding the FOR UPDATE lock on the legacy row so there is zero
                        // window between lock release and canonical consumed-marker visibility.
                        backfillConsumedCanonicalNonce(connection, nonce.replayId, effectiveExpiry)
                        if (consume) throw LegacyConsumedNonceException()
                        return
                    }
                    if (legacyRow != null) matchedLegacyIds += legacyId
                }
            }
        }
        val onConflict = if (consume) {
            """DO UPDATE SET consumed = true, expires_at = GREATEST(wp_signed_issuer_nonce.expires_at, excluded.expires_at)
               WHERE NOT wp_signed_issuer_nonce.consumed"""
        } else "DO NOTHING"
        connection.prepareStatement(
            """INSERT INTO wp_signed_issuer_nonce (replay_id, expires_at, consumed) VALUES (?,?,?)
               ON CONFLICT (replay_id) $onConflict""",
        ).use {
            it.setString(1, nonce.replayId)
            it.setTimestamp(2, Timestamp.from(nonce.expiresAt))
            it.setBoolean(3, consume)
            if (it.executeUpdate() != 1 && consume) throw WalletProviderException("WUA_NONCE_BINDING_MISMATCH")
        }
        if (consume && matchedLegacyIds.isNotEmpty()) {
            connection.prepareStatement(
                "UPDATE wp_signed_issuer_nonce SET consumed = true, expires_at = GREATEST(expires_at, ?) WHERE replay_id = ?",
            ).use { statement ->
                for (legacyId in matchedLegacyIds) {
                    statement.setTimestamp(1, Timestamp.from(nonce.expiresAt))
                    statement.setString(2, legacyId)
                    statement.executeUpdate()
                }
            }
        }
    }

    override fun mobileTargetAssurance(unit: UnitRecord, key: P256PublicJwk): Pair<String, String>? = connection().use { connection ->
        connection.prepareStatement(
            """SELECT k.mobile_key_storage, k.mobile_user_authentication
               FROM wp_target_key k JOIN wp_unit u ON u.unit_handle = k.mobile_unit
               WHERE k.public_jwk=? AND k.issuance_kind='MOBILE_KA' AND k.mobile_unit=? AND k.mobile_session=?
                 AND k.mobile_issuance_epoch > 0 AND k.mobile_issuance_epoch = u.mobile_issuance_epoch AND NOT k.replacement_used""",
        ).use { statement ->
            statement.setString(1, key.canonicalJson())
            statement.setString(2, unit.unitHandle)
            statement.setString(3, unit.sessionHandle)
            statement.executeQuery().use { rows -> if (rows.next()) rows.getString(1) to rows.getString(2) else null }
        }
    }

    private fun currentMobileIssuanceEpoch(connection: Connection, unitHandle: String): Long =
        connection.prepareStatement("SELECT mobile_issuance_epoch FROM wp_unit WHERE unit_handle=?").use { statement ->
            statement.setString(1, unitHandle)
            statement.executeQuery().use { rows -> if (rows.next()) rows.getLong(1) else 0L }
        }

    private fun consumeMobileReplacement(connection: Connection, key: P256PublicJwk, binding: MobileTargetEnrollment) {
        if (binding.issuanceEpoch <= 0L) throw WalletProviderException("WUA_KEY_BINDING_MISMATCH")
        connection.prepareStatement(
            """UPDATE wp_target_key SET replacement_used=true
               WHERE public_jwk=? AND issuance_kind='MOBILE_KA' AND NOT replacement_used AND process_id<>?
                 AND mobile_unit=? AND mobile_session=? AND mobile_issuance_epoch=? AND mobile_issuer=? AND mobile_nonce_lane=?
                 AND mobile_key_storage=? AND mobile_user_authentication=?
                 AND NOT EXISTS (
                     SELECT 1 FROM wp_target_key used WHERE used.issuance_kind='MOBILE_KA' AND used.replacement_used
                         AND used.mobile_unit=? AND used.mobile_session=? AND used.mobile_issuance_epoch=?
                 )""",
        ).use { statement ->
            statement.setString(1, key.canonicalJson())
            statement.setString(2, binding.originalNonce)
            statement.bindMobileEnrollment(binding, 3)
            statement.setString(10, binding.unit)
            statement.setString(11, binding.session)
            statement.setLong(12, binding.issuanceEpoch)
            if (statement.executeUpdate() != 1) throw WalletProviderException("WUA_KEY_BINDING_MISMATCH")
        }
    }

    private fun storeMobileEnrollment(connection: Connection, key: P256PublicJwk, binding: MobileTargetEnrollment) {
        connection.prepareStatement(
            """UPDATE wp_target_key SET mobile_unit=?,mobile_session=?,mobile_issuance_epoch=?,mobile_issuer=?,mobile_nonce_lane=?,
                 mobile_key_storage=?,mobile_user_authentication=?,replacement_used=false
               WHERE public_jwk=? AND issuance_kind='MOBILE_KA' AND process_id=?""",
        ).use { statement ->
            statement.bindMobileEnrollment(binding, 1)
            statement.setString(8, key.canonicalJson())
            statement.setString(9, binding.originalNonce)
            check(statement.executeUpdate() == 1)
        }
    }

    private fun java.sql.PreparedStatement.bindMobileEnrollment(binding: MobileTargetEnrollment, start: Int) {
        setString(start, binding.unit)
        setString(start + 1, binding.session)
        setLong(start + 2, binding.issuanceEpoch)
        setString(start + 3, binding.issuer)
        setString(start + 4, binding.nonceLane)
        setString(start + 5, binding.assurance.first)
        setString(start + 6, binding.assurance.second)
    }

    override fun commitMobileAttestation(
        unit: UnitRecord, nonce: IssuerNonce?, now: Instant,
        signedNonce: VerifiedIssuerNonce?,
        enrolledKeys: Map<String, DeviceKey>,
        holderKeys: List<P256PublicJwk>,
        holderAssurance: Pair<String, String>?,
        replaceHolderKey: Boolean,
        currentTime: () -> Instant,
        teardown: Instant,
        pidNonce: PidIssuerNonce?,
        pidNonceIssuer: String?,
        build: (WalletStatusReservations) -> MobileAttestation,
    ): String = connection().use { connection ->
        connection.autoCommit = false
        try {
            lockRecoveryKeys(connection)
            lifecycleStore?.lock(connection)
            val current = queryOne(connection, "SELECT * FROM wp_unit WHERE unit_handle=? FOR UPDATE", unit.unitHandle,
                mapper = ::unit)
            if (current != unit || !unit.state.occupiesUnitSlot()) {
                throw WalletProviderException("WUA_BINDING_FAILED")
            }
            if (nonce != null) {
                val live = queryOne(connection, "SELECT * FROM wp_issuer_nonce WHERE receipt_id=? FOR UPDATE", nonce.receiptId,
                    mapper = ::nonce)
                if (live != nonce || nonce.consumed) {
                    throw WalletProviderException("WUA_NONCE_BINDING_MISMATCH")
                }
            }
            val lockedAt = currentTime()
            requireOpen(connection) { requireMobileAttestationOpen(unit, nonce, signedNonce, pidNonce, lockedAt, teardown) }
            // Check and consume/backfill signedNonce BEFORE any issuance writes so a consumed legacy row
            // can commit its canonical backfill atomically while holding FOR UPDATE with zero issuance mutations.
            if (signedNonce != null) writeSignedNonce(connection, signedNonce, lockedAt, consume = true)
            if (nonce != null) {
                connection.prepareStatement("UPDATE wp_issuer_nonce SET consumed=true WHERE receipt_id=?").use {
                    it.setString(1, nonce.receiptId)
                    check(it.executeUpdate() == 1)
                }
            }
            if (pidNonce != null) {
                connection.prepareStatement("UPDATE wp_pid_issuer_nonce SET consumed=true WHERE nonce_digest=? AND NOT consumed").use {
                    it.setString(1, pidNonce.digest)
                    if (it.executeUpdate() != 1) throw WalletProviderException("WUA_NONCE_BINDING_MISMATCH")
                }
            }
            if (enrolledKeys.isNotEmpty()) {
                requireSeparateWalletKeys(connection, enrolledKeys.values)
                requireFreshUnitKeys(connection, enrolledKeys.values)
            }
            val currentIssuanceEpoch = currentMobileIssuanceEpoch(connection, unit.unitHandle)
            if (holderKeys.isNotEmpty()) {
                val requestId = nonce?.receiptId ?: signedNonce?.replayId ?: pidNonce?.digest
                    ?: throw WalletProviderException("WUA_NONCE_BINDING_MISMATCH")
                val (reusedKeys, freshKeys) = holderKeys.partition(unit::hasMobileTargetKey)
                val binding = holderAssurance?.let {
                    mobileTargetEnrollment(unit, nonce, signedNonce, pidNonce, pidNonceIssuer, it, currentIssuanceEpoch)
                }
                requireReplacement(unit, lockedAt, reusedKeys, holderKeys, replaceHolderKey)?.let { key ->
                    val allowed = binding ?: throw WalletProviderException("WUA_KEY_BINDING_MISMATCH")
                    consumeMobileReplacement(connection, key, allowed)
                }
                claimHolderKeys(connection, freshKeys, requestId, "MOBILE_KA", "UNIT_KEY_CLONING_FORBIDDEN")
                if (binding != null) {
                    for (key in freshKeys.filter { fresh -> enrolledKeys.values.any { it.publicKey == fresh } }) {
                        storeMobileEnrollment(connection, key, binding)
                    }
                }
            }
            val activeKeys = unit.activeDeviceKeys(lockedAt) + enrolledKeys
            if (activeKeys != unit.deviceKeys) {
                connection.prepareStatement("UPDATE wp_unit SET device_keys=? WHERE unit_handle=?").use {
                    it.setString(1, encodeKeys(activeKeys.values.toList()))
                    it.setString(2, unit.unitHandle)
                    check(it.executeUpdate() == 1)
                }
            }
            requireOpen(connection) { requireMobileAttestationOpen(unit, nonce, signedNonce, pidNonce, currentTime(), teardown) }
            val attestation = build(JdbcWalletStatusReservations(connection))
            lifecycleStore?.registerMobileAttestation(connection, unit.unitHandle, attestation)
            if (attestation.kind == StatusIndexKind.WIA_CLIENT_STATUS) {
                connection.prepareStatement(
                    "INSERT INTO wp_mobile_wia_status(wia_digest,unit_handle,wia_status_uri,wia_status_index,wia_status_expires_at) VALUES (?,?,?,?,?)",
                ).use {
                    it.setString(1, fingerprint(attestation.compact))
                    it.setString(2, unit.unitHandle)
                    it.setString(3, attestation.status.uri)
                    it.setInt(4, attestation.status.index)
                    it.setString(5, attestation.status.expiresAt.toString())
                    check(it.executeUpdate() == 1)
                }
                connection.prepareStatement(
                    "UPDATE wp_unit SET mobile_issuance_epoch = mobile_issuance_epoch + 1 WHERE unit_handle=?",
                ).use {
                    it.setString(1, unit.unitHandle)
                    check(it.executeUpdate() == 1)
                }
            }
            requireOpen(connection) { requireMobileAttestationOpen(unit, nonce, signedNonce, pidNonce, currentTime(), teardown) }
            connection.commit()
            attestation.compact
        } catch (_: LegacyConsumedNonceException) {
            // Zero issuance writes have been made; commit the canonical consumed backfill atomically
            // while releasing the FOR UPDATE lock on the legacy row.
            connection.commit()
            throw WalletProviderException("WUA_NONCE_BINDING_MISMATCH")
        } catch (failure: Exception) {
            connection.rollback()
            throw failure
        }
    }

    override fun findIssuanceIdByDigests(wiaDigest: String, kaDigest: String): String? = connection().use { connection ->
        connection.prepareStatement(
            """SELECT p.process_id FROM wp_issuance_process p JOIN wp_issuance_leg l ON l.process_id=p.process_id
               WHERE p.wia_digest=? AND l.ka_digest=? AND l.state='COMMITTED' LIMIT 2""",
        ).use { statement ->
            statement.setString(1, wiaDigest)
            statement.setString(2, kaDigest)
            statement.executeQuery().use { rows ->
                if (!rows.next()) null else rows.getString(1).takeUnless { rows.next() }
            }
        }
    }

    override fun commitCleanup(command: CleanupCommand, compactReceipt: String): CleanupCommit = connection().use { connection ->
        connection.autoCommit = false
        try {
            val processId = command.issuanceId
            val wiaDigest = queryOne(
                connection, "SELECT wia_digest FROM wp_issuance_process WHERE process_id=? FOR UPDATE", processId,
            ) { it.getString(1) }
            if (wiaDigest != command.wiaDigest) throw WalletProviderException("WUA_BINDING_FAILED")
            queryOne(
                connection, "SELECT * FROM wp_cleanup WHERE command_digest=? FOR UPDATE", command.commandDigest,
            ) { row ->
                CleanupRow(
                    row.getString("run_id"), row.getString("issuance_id"), row.getString("wia_digest"),
                    row.getString("ka_digest"), row.getString("compact_receipt"),
                )
            }?.let { row ->
                if (row.runId != command.runId || row.issuanceId != command.issuanceId ||
                    row.wiaDigest != command.wiaDigest || row.kaDigest != command.kaDigest
                ) throw WalletProviderException("WUA_BINDING_FAILED")
                connection.commit()
                return@use CleanupCommit(row.compactReceipt, false)
            }
            connection.prepareStatement(
                "SELECT 1 FROM wp_issuance_leg WHERE process_id=? AND ka_digest=? AND state='COMMITTED'",
            ).use { statement ->
                statement.setString(1, processId)
                statement.setString(2, command.kaDigest)
                statement.executeQuery().use { rows ->
                    if (!rows.next() || rows.next()) throw WalletProviderException("WUA_BINDING_FAILED")
                }
            }
            val invalidations = connection.prepareStatement(
                """SELECT p.wia_status_uri,p.wia_status_index,l.ka_status_uri,l.ka_status_index
                    FROM wp_issuance_process p JOIN wp_issuance_leg l ON l.process_id=p.process_id
                    WHERE p.process_id=? AND l.state='COMMITTED'""",
            ).use { statement ->
                statement.setString(1, processId)
                statement.executeQuery().use { rows ->
                    buildList {
                        while (rows.next()) {
                            add("WIA_CLIENT_STATUS:${rows.getString(1)}#${rows.getInt(2)}")
                            add("KA_KEY_STORAGE_STATUS:${rows.getString(3)}#${rows.getInt(4)}")
                        }
                    }.distinct()
                }
            }
            connection.prepareStatement("UPDATE wp_issuance_leg SET invalidated=true,padded_response=NULL WHERE process_id=?").use {
                it.setString(1, processId); check(it.executeUpdate() > 0)
            }
            val now = Instant.now().toString()
            invalidations.forEach { subject ->
                connection.prepareStatement(
                    """INSERT INTO wp_lifecycle_outbox(command_id,row_kind,subject,status,committed_at,next_attempt_at,attempt_count)
                        VALUES (?,'WIA_KA_CLEANUP',?,'PENDING',?,?,0) ON CONFLICT DO NOTHING""",
                ).use { statement ->
                    statement.setString(1, command.commandDigest); statement.setString(2, subject)
                    statement.setString(3, now); statement.setString(4, now); statement.executeUpdate()
                }
            }
            connection.prepareStatement(
                """INSERT INTO wp_cleanup(command_digest,run_id,issuance_id,wia_digest,ka_digest,compact_receipt)
                    VALUES (?,?,?,?,?,?)""",
            ).use { statement ->
                statement.setString(1, command.commandDigest); statement.setString(2, command.runId)
                statement.setString(3, command.issuanceId); statement.setString(4, command.wiaDigest)
                statement.setString(5, command.kaDigest); statement.setString(6, compactReceipt); check(statement.executeUpdate() == 1)
            }
            connection.commit()
            CleanupCommit(compactReceipt, true)
        } catch (error: Exception) {
            connection.rollback()
            throw error
        }
    }

    private fun saveProcess(connection: Connection, process: IssuanceProcess) {
        connection.prepareStatement(
            """INSERT INTO wp_issuance_process(process_id,account_handle,unit_handle,session_handle,issuer,kind,wia_jwt,wia_digest,
                wia_issued_at,wia_expires_at,wia_status_uri,wia_status_index,wia_status_expires_at,used_target_keys,completed_kinds)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(process_id) DO UPDATE SET
                used_target_keys=excluded.used_target_keys,completed_kinds=excluded.completed_kinds""",
        ).use { statement ->
            val wia = process.wia
            statement.setString(1, process.processId); statement.setString(2, process.accountHandle)
            statement.setString(3, process.unitHandle); statement.setString(4, process.sessionHandle)
            statement.setString(5, process.issuer); statement.setString(6, process.kind.name)
            statement.setString(7, wia.compactJwt); statement.setString(8, wia.digest)
            statement.setString(9, wia.issuedAt.toString()); statement.setString(10, wia.expiresAt.toString())
            statement.setString(11, wia.status.uri); statement.setInt(12, wia.status.index)
            statement.setString(13, wia.status.expiresAt.toString())
            statement.setString(14, process.usedTargetKeys.sorted().joinToString(";"))
            statement.setString(15, process.completedKinds.map { it.name }.sorted().joinToString(","))
            check(statement.executeUpdate() == 1)
        }
    }

    private fun saveLeg(connection: Connection, preparation: IssuancePreparation, result: IssuanceResult) {
        val ka = result.ka
        connection.prepareStatement(
            """UPDATE wp_issuance_leg SET state='COMMITTED',ka_jwt=?,ka_digest=?,ka_issued_at=?,ka_expires_at=?,
                ka_status_uri=?,ka_status_index=?,ka_status_expires_at=?,target_keys=?,padded_response=?
                WHERE process_id=? AND issuance_kind=? AND request_digest=? AND state='CLAIMED'""",
        ).use { statement ->
            statement.setString(1, ka.compactJwt); statement.setString(2, ka.digest)
            statement.setString(3, ka.issuedAt.toString()); statement.setString(4, ka.expiresAt.toString())
            statement.setString(5, ka.status.uri); statement.setInt(6, ka.status.index)
            statement.setString(7, ka.status.expiresAt.toString()); statement.setString(8, encodeKeys(ka.targetKeys))
            statement.setBytes(9, result.paddedResponse?.bytes())
            statement.setString(10, preparation.processId); statement.setString(11, preparation.kind.name)
            statement.setString(12, preparation.requestDigest); check(statement.executeUpdate() == 1)
        }
    }

    private fun storedIssuance(connection: Connection, processId: String, kind: IssuanceKind): StoredIssuance? =
        connection.prepareStatement(
            """SELECT l.*,p.* FROM wp_issuance_leg l JOIN wp_issuance_process p ON p.process_id=l.process_id
                WHERE l.process_id=? AND l.issuance_kind=? AND l.state='COMMITTED'""",
        ).use { statement ->
            statement.setString(1, processId); statement.setString(2, kind.name)
            statement.executeQuery().use { row ->
                if (!row.next()) null else {
                    val process = process(row)
                    val kaStatus = StatusReference(
                        row.getString("ka_status_uri"), row.getInt("ka_status_index"), Instant.parse(row.getString("ka_status_expires_at")),
                    )
                    val ka = IssuedKa(
                        row.getString("ka_jwt").orEmpty(), row.getString("ka_digest"), Instant.parse(row.getString("ka_issued_at")),
                        Instant.parse(row.getString("ka_expires_at")), kaStatus, decodeKeys(row.getString("target_keys")),
                    )
                    StoredIssuance(
                        row.getString("request_digest"),
                        IssuanceResult(processId, process.wia, ka, row.getBytes("padded_response")?.let(::WalletAttestationResponse)),
                        row.getBoolean("invalidated"),
                    )
                }
            }
        }

    private fun connection(): Connection = DriverManager.getConnection(jdbcUrl, Properties().apply {
        setProperty("user", user); setProperty("password", password)
        setProperty("connectTimeout", READINESS_TIMEOUT_SECONDS.toString())
        setProperty("socketTimeout", READINESS_TIMEOUT_SECONDS.toString())
    })

    private fun bootstrap(row: ResultSet) = Bootstrap(
        row.getString("attempt_id"), row.getString("binding_digest"), row.getString("account_handle"),
        row.getString("unit_handle"), row.getString("webauthn_challenge"), row.getString("device_challenge"),
        Instant.parse(row.getString("issued_at")), Instant.parse(row.getString("expires_at")),
        row.getString("activation_request_digest"), BootstrapDisposition.valueOf(row.getString("disposition")),
        row.getBoolean("additional_unit"),
    )
    private fun nonce(row: ResultSet) = IssuerNonce(
        row.getString("receipt_id"), row.getString("account_handle"), row.getString("unit_handle"),
        row.getString("session_handle"), IssuanceKind.valueOf(row.getString("issuance_kind")), row.getString("issuer"),
        row.getString("nonce_value"), Instant.parse(row.getString("issued_at")), Instant.parse(row.getString("expires_at")),
        Instant.parse(row.getString("max_credential_valid_until")), row.getBoolean("consumed"),
    )
    private fun unit(row: ResultSet): UnitRecord = UnitRecord(
        row.getString("account_handle"), row.getString("unit_handle"), UnitState.valueOf(row.getString("state")),
        WebAuthnCredential(
            row.getString("credential_id"), P256PublicJwk(row.getString("webauthn_x"), row.getString("webauthn_y")),
            row.getLong("sign_count"),
        ),
        decodeKeys(row.getString("device_keys")).associateBy(DeviceKey::handle), row.getString("session_handle"),
        row.getString("session_token_hash"), Instant.parse(row.getString("activated_at")),
        Instant.parse(row.getString("session_expires_at")),
    )
    private fun process(row: ResultSet): IssuanceProcess {
        val status = StatusReference(
            row.getString("wia_status_uri"), row.getInt("wia_status_index"), Instant.parse(row.getString("wia_status_expires_at")),
        )
        val wia = IssuedWia(
            row.getString("wia_jwt"), row.getString("wia_digest"), Instant.parse(row.getString("wia_issued_at")),
            Instant.parse(row.getString("wia_expires_at")), status,
        )
        return IssuanceProcess(
            row.getString("process_id"), row.getString("account_handle"), row.getString("unit_handle"),
            row.getString("session_handle"), row.getString("issuer"), IssuanceKind.valueOf(row.getString("kind")), wia,
            row.getString("used_target_keys").split(';').filter(String::isNotEmpty).toSet(),
            row.getString("completed_kinds").split(',').filter(String::isNotEmpty).map(IssuanceKind::valueOf).toSet(),
        )
    }
    // One transaction lock serializes enrollment, activation, issuance and teardown erasure across provider instances.
    private fun lockRecoveryKeys(connection: Connection) {
        connection.prepareStatement("SELECT pg_advisory_xact_lock(164884126, 89)").use { it.execute() }
    }

    /** [requireWriteOpen] under [lockRecoveryKeys]; the durable `wp_teardown_erasure` row is the erasure marker. */
    private fun requireOpen(connection: Connection, window: () -> Unit) {
        val erased = connection.createStatement().use { statement ->
            statement.executeQuery("SELECT 1 FROM wp_teardown_erasure").use { it.next() }
        }
        requireWriteOpen(erased, window)
    }

    private fun requireSeparateWalletKeys(connection: Connection, keys: Collection<DeviceKey>) {
        connection.prepareStatement("SELECT 1 FROM wp_recovery_enrollment WHERE public_x=? AND public_y=?").use { query ->
            for (key in keys) {
                query.setString(1, key.publicKey.x)
                query.setString(2, key.publicKey.y)
                if (query.executeQuery().use { it.next() }) {
                    throw WalletProviderException("WUA_INDEPENDENT_RECOVERY_REQUIRED")
                }
            }
        }
    }

    private fun requireFreshUnitKeys(connection: Connection, keys: Collection<DeviceKey>) {
        if (keys.map { it.publicKey }.toSet().size != keys.size) throw WalletProviderException("UNIT_KEY_CLONING_FORBIDDEN")
        requireKeysNotUsedByOtherUnits(connection, keys)
        for ((_, key) in keys) {
            if (queryOne(connection, "SELECT 1 FROM wp_target_key WHERE public_jwk=?", key.canonicalJson()) { true } == true ||
                mobileHolderKeyUsed(connection, key)) {
                throw WalletProviderException("UNIT_KEY_CLONING_FORBIDDEN")
            }
        }
    }

    private fun requireKeysNotUsedByOtherUnits(connection: Connection, keys: Collection<DeviceKey>, unitHandle: String = "") {
        connection.prepareStatement(
            """SELECT 1 FROM wp_unit, LATERAL unnest(string_to_array(device_keys, ';')) AS key
               WHERE split_part(key, ',', 2)=? AND split_part(key, ',', 3)=? AND unit_handle<>? LIMIT 1""",
        ).use { statement ->
            for ((_, key) in keys) {
                statement.setString(1, key.x)
                statement.setString(2, key.y)
                statement.setString(3, unitHandle)
                if (statement.executeQuery().use { it.next() }) throw WalletProviderException("UNIT_KEY_CLONING_FORBIDDEN")
            }
        }
    }

    private fun mobileHolderKeyUsed(connection: Connection, key: P256PublicJwk): Boolean =
        queryOne(connection, "SELECT 1 FROM wp_mobile_holder_key_history WHERE fingerprint=?", holderFingerprint(key)) { true } == true

    // Both uniqueness checks and writes share the issuance transaction and its recovery-key lock.
    private fun claimHolderKeys(
        connection: Connection, keys: List<P256PublicJwk>, requestId: String, issuanceKind: String, errorCode: String,
    ) {
        connection.prepareStatement(
            "INSERT INTO wp_target_key(public_jwk,process_id,issuance_kind) VALUES (?,?,?) ON CONFLICT DO NOTHING",
        ).use { targets ->
            connection.prepareStatement(
                "INSERT INTO wp_mobile_holder_key_history(fingerprint) VALUES (?) ON CONFLICT DO NOTHING",
            ).use { history ->
                for (key in keys) {
                    val canonical = key.canonicalJson()
                    targets.setString(1, canonical)
                    targets.setString(2, requestId)
                    targets.setString(3, issuanceKind)
                    if (targets.executeUpdate() != 1) throw WalletProviderException(errorCode)
                    history.setString(1, fingerprint(canonical))
                    if (history.executeUpdate() != 1) throw WalletProviderException(errorCode)
                }
            }
        }
    }

    private fun encodeKeys(keys: List<DeviceKey>): String = keys.joinToString(";") {
        val coordinates = listOf(it.handle, it.publicKey.x, it.publicKey.y)
        (coordinates + listOfNotNull(it.expiresAt?.epochSecond?.toString())).joinToString(",")
    }

    private fun decodeKeys(encoded: String): List<DeviceKey> = encoded.split(';').filter(String::isNotEmpty).map {
        val fields = it.split(',')
        check(fields.size in 3..4)
        DeviceKey(fields[0], P256PublicJwk(fields[1], fields[2]), fields.getOrNull(3)?.toLong()?.let(Instant::ofEpochSecond))
    }
    private fun <T> queryOne(
        connection: Connection,
        sql: String,
        parameter: String? = null,
        mapper: (ResultSet) -> T,
    ): T? = connection.prepareStatement(sql).use { statement ->
        statement.queryTimeout = READINESS_TIMEOUT_SECONDS
        if (parameter != null) statement.setString(1, parameter)
        statement.executeQuery().use { result -> if (result.next()) mapper(result) else null }
    }

    private companion object {
        const val READINESS_TIMEOUT_SECONDS = 2
        const val READINESS_TIMEOUT_MILLIS = 2_000
        val DIRECT_EXECUTOR = Executor { command -> command.run() }
        val requiredTables = setOf(
            "wp_bootstrap", "wp_unit", "wp_issuer_nonce", "wp_signed_issuer_nonce", "wp_status_index", "wp_issuance_process",
            "wp_issuance_leg", "wp_target_key", "wp_cleanup", "wp_lifecycle_state", "wp_lifecycle_outbox",
            "wp_unit_session_challenge", "wp_mobile_holder_key_history", "wp_mobile_wia_status",
        )
    }

    private data class CleanupRow(
        val runId: String,
        val issuanceId: String,
        val wiaDigest: String,
        val kaDigest: String,
        val compactReceipt: String,
    )
}

internal fun UnitRecord.enrolledWalletPop(): DeviceKey? = deviceKeys[WalletProviderService.WIA_POP_HANDLE]
    ?: deviceKeys.values.singleOrNull { !it.handle.startsWith(MOBILE_WIA_PREFIX) && !it.handle.startsWith(MOBILE_TARGET_PREFIX) }

internal fun UnitRecord.isWalletPopKey(key: P256PublicJwk): Boolean =
    key == enrolledWalletPop()?.publicKey ||
        deviceKeys.values.any { it.handle.startsWith(MOBILE_WIA_PREFIX) && it.publicKey == key }

internal fun UnitRecord.hasMobileTargetKey(key: P256PublicJwk): Boolean =
    deviceKeys[MOBILE_TARGET_PREFIX + holderFingerprint(key)]?.let { it.publicKey == key && it.expiresAt != null } == true

private data class MobileTargetEnrollment(
    val unit: String,
    val session: String,
    val issuanceEpoch: Long,
    val issuer: String,
    val nonceLane: String,
    val originalNonce: String,
    val assurance: Pair<String, String>,
    val replacementUsed: Boolean = false,
) {
    fun sameIssuance(other: MobileTargetEnrollment): Boolean =
        unit == other.unit && session == other.session && issuanceEpoch == other.issuanceEpoch
}

/**
 * The one post-lock admission guard for attestation issuance and registration writes. Each repository calls it while
 * holding the lock that serializes the write with teardown erasure, and again immediately before commit, so neither a
 * lock wait nor a lagging clock admits a write after teardown: an erasure marker is terminal on its own, and [window]
 * then re-reads the clock against teardown and every bound session/nonce expiry.
 */
private inline fun requireWriteOpen(erased: Boolean, window: () -> Unit) {
    if (erased) throw WalletProviderException("WUA_ATTESTATION_EXPIRED")
    window()
}

private fun requireBeforeTeardown(now: Instant, teardown: Instant) {
    if (!now.isBefore(teardown)) throw WalletProviderException("WUA_ATTESTATION_EXPIRED")
}

private fun requireMobileAttestationOpen(
    unit: UnitRecord,
    nonce: IssuerNonce?,
    signedNonce: VerifiedIssuerNonce?,
    pidNonce: PidIssuerNonce?,
    now: Instant,
    teardown: Instant,
) {
    if (now >= teardown) throw WalletProviderException("WUA_ATTESTATION_EXPIRED")
    if (now >= unit.sessionExpiresAt) throw WalletProviderException("WUA_BINDING_FAILED")
    if (now >= (nonce?.expiresAt ?: signedNonce?.expiresAt ?: pidNonce?.expiresAt ?: Instant.MAX)) {
        throw WalletProviderException("WUA_NONCE_BINDING_MISMATCH")
    }
}

private fun mobileTargetEnrollment(
    unit: UnitRecord,
    nonce: IssuerNonce?,
    signedNonce: VerifiedIssuerNonce?,
    pidNonce: PidIssuerNonce?,
    pidNonceIssuer: String?,
    assurance: Pair<String, String>,
    issuanceEpoch: Long = 1L,
): MobileTargetEnrollment? {
    if (nonce != null && nonce.issuanceKind != IssuanceKind.PROOF_OF_AGE) {
        return MobileTargetEnrollment(unit.unitHandle, unit.sessionHandle, issuanceEpoch, nonce.issuer, nonce.issuanceKind.name, nonce.receiptId, assurance)
    }
    if (signedNonce != null) {
        return MobileTargetEnrollment(unit.unitHandle, unit.sessionHandle, issuanceEpoch, signedNonce.issuer, "signed", signedNonce.replayId, assurance)
    }
    if (pidNonce != null && pidNonceIssuer != null) {
        return MobileTargetEnrollment(unit.unitHandle, unit.sessionHandle, issuanceEpoch, pidNonceIssuer, "pid-opaque", pidNonce.digest, assurance)
    }
    return null
}

private fun requireReplacement(
    unit: UnitRecord, now: Instant, reused: List<P256PublicJwk>, requested: List<P256PublicJwk>, replacement: Boolean,
): P256PublicJwk? {
    if (reused.isEmpty() && !replacement) return null
    val key = reused.singleOrNull()
    if (!replacement || requested.size != 1 || key == null ||
        unit.deviceKeys[MOBILE_TARGET_PREFIX + holderFingerprint(key)]?.expiresAt?.isAfter(now) != true
    ) throw WalletProviderException("WUA_KEY_BINDING_MISMATCH")
    return key
}

private fun UnitRecord.activeDeviceKeys(now: Instant): Map<String, DeviceKey> =
    deviceKeys.filterValues { it.expiresAt?.isAfter(now) != false }

private fun fingerprint(value: String): String = Encoding.sha256Hex(value.toByteArray(Charsets.UTF_8))

private fun holderFingerprint(key: P256PublicJwk): String = fingerprint(key.canonicalJson())
