package bg.openwallet.attestationprovider

import tools.jackson.databind.node.ArrayNode
import tools.jackson.databind.node.ObjectNode
import tools.jackson.databind.node.StringNode
import java.net.SocketTimeoutException
import java.nio.charset.StandardCharsets
import java.security.GeneralSecurityException
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Clock
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.Date
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock

enum class AttestationKeyAssurance(val wireValue: String, val rank: Int) {
    BASIC("iso_18045_basic", 1),
    ENHANCED_BASIC("iso_18045_enhanced-basic", 2),
    MODERATE("iso_18045_moderate", 3),
    HIGH("iso_18045_high", 4);

    fun acceptedWireValues(): List<String> = entries.filter { it.rank >= rank }.map { it.wireValue }

    companion object {
        fun parseOrNull(value: String): AttestationKeyAssurance? = entries.firstOrNull { it.wireValue == value }
    }
}

internal fun satisfiesKeyAssurance(
    node: tools.jackson.databind.JsonNode?,
    minimumKeyAssurance: AttestationKeyAssurance,
): Boolean {
    if (node == null || !node.isArray || node.size() != 1 || node[0] !is StringNode) return false
    val parsed = AttestationKeyAssurance.parseOrNull(node[0].asString()) ?: return false
    return parsed.rank >= minimumKeyAssurance.rank
}

internal class AttestationService(
    private val runId: String,
    private val clock: Clock,
    private val teardown: Instant,
    private val grantSigner: PublicKey,
    private val accessTokenSigner: PublicKey,
    private val walletAuthority: PublicKey,
    private val statusEvidenceKey: PublicKey,
    private val pidTerminalizationKey: PublicKey,
    private val walletTerminalizationKey: PublicKey,
    private val mdocIssuer: ProofOfAgeMdocIssuer,
    private val store: AttestationStateStore,
    private val statusLifecycle: StatusLifecycleCounterpart = UnavailableStatusLifecycle,
    private val terminalizer: EpochTerminalizer = UnavailableEpochTerminalizer,
    private val random: SecureRandom = SecureRandom(),
    admittedKaSignerSpkiSha256: Set<String> = emptySet(),
    private val upstreamStatusResolver: UpstreamStatusResolver = UnavailableUpstreamStatusResolver,
    private val minimumKeyAssurance: AttestationKeyAssurance = AttestationKeyAssurance.HIGH,
    private val issuerNonceTokens: IssuerNonceTokens? = null,
    private val extendedMinimumKeyAssurance: AttestationKeyAssurance = minimumKeyAssurance,
    private val pidIssuer: String = CanonicalAttestationProfile.pidIssuer,
    private val poaNonceCallback: IssuerNonceCallback? = null,
    private val requirePoaNonceCallback: Boolean = false,
    private val statusRootNotAfter: Instant = teardown.plusSeconds(31L * 86_400L),
) {
    private val admittedKaSignerSpkis = admittedKaSignerSpkiSha256.toSet()
    private val expectedStatusReferenceExpiry: Instant =
        minOf(teardown.plusSeconds(31L * 86_400L), statusRootNotAfter).truncatedTo(ChronoUnit.SECONDS)
    private val issuanceLock = ReentrantLock()

    fun runId(): String = runId
    fun authorizationServerIssuer(): String = pidIssuer
    fun extendedMinimumKeyAssurance(): AttestationKeyAssurance = extendedMinimumKeyAssurance
    fun nonceEndpoint(): String = CanonicalAttestationProfile.endpoint(CanonicalAttestationProfile.nonceEndpointTemplate, runId)
    fun credentialEndpoint(): String = CanonicalAttestationProfile.endpoint(CanonicalAttestationProfile.credentialEndpointTemplate, runId)

    fun metadata(): ExactBytes {
        val acceptedAssurances = minimumKeyAssurance.acceptedWireValues()
        val proof = linkedMapOf("proof_signing_alg_values_supported" to listOf("ES256"),
            "key_attestations_required" to linkedMapOf("key_storage" to acceptedAssurances,
                "preferred_key_storage_status_period" to CanonicalAttestationProfile.preferredStatusPeriod,
                "user_authentication" to acceptedAssurances))
        val row = linkedMapOf("cryptographic_binding_methods_supported" to listOf("jwk"),
            "credential_signing_alg_values_supported" to listOf(-7), "doctype" to CanonicalAttestationProfile.docType,
            "format" to "mso_mdoc", "proof_types_supported" to linkedMapOf("attestation" to proof, "jwt" to proof),
            "scope" to CanonicalAttestationProfile.scope)
        val body = linkedMapOf("authorization_servers" to listOf(pidIssuer),
            "batch_credential_issuance" to linkedMapOf("batch_size" to CanonicalAttestationProfile.metadataBatchSize),
            "credential_configurations_supported" to linkedMapOf(CanonicalAttestationProfile.configurationId to row),
            "credential_endpoint" to credentialEndpoint(), "credential_issuer" to CanonicalAttestationProfile.issuer,
            "nonce_endpoint" to nonceEndpoint(), "preferred_client_status_period" to CanonicalAttestationProfile.preferredStatusPeriod)
        return ExactBytes(Jcs.encode(JSON.valueToTree(body)))
    }

    fun nonce(padded: ExactBytes, source: String? = null): ExactBytes = nonceResponse(padded, source).body

    internal data class PoaNonceResponse(val body: ExactBytes, val expiresAt: Instant)

    internal fun nonceResponse(padded: ExactBytes, source: String?): PoaNonceResponse {
        requireLive()
        if (BgowPad.decode(padded, CanonicalAttestationProfile.nonceRequestBytes).isNotEmpty()) throw ProtocolFailure(FailureReason.WRONG_BODY)
        val callback = poaNonceCallback
        if (callback == null && requirePoaNonceCallback) {
            throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
        }
        val nonce = createNonce(source)
        if (callback != null) {
            registerNonce(nonce.value) { callback.registerPoa(runId, nonce, clock.instant()) }
        }
        val response = Jcs.encode(JSON.createObjectNode().put("c_nonce", nonce.value))
        return PoaNonceResponse(BgowPad.encode(response, CanonicalAttestationProfile.nonceResponseBytes, random), nonce.expiresAt)
    }

    internal fun extendedNonce(issuer: String, source: String?): String {
        requireLive()
        val signer = issuerNonceTokens ?: throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
        val nonce = createNonce(source, issuer to signer).value
        registerNonce(nonce) { signer.register(nonce, clock.instant()) }
        return nonce
    }

    private fun registerNonce(nonce: String, register: () -> Unit) {
        try {
            register()
            requireLive()
        } catch (failure: Exception) {
            val interrupted = Thread.interrupted()
            try {
                store.releaseUnusedNonce(nonce)
            } catch (secondary: Exception) {
                failure.addSuppressed(secondary)
            } finally {
                if (interrupted) Thread.currentThread().interrupt()
            }
            throw failure
        }
    }

    private fun createNonce(source: String?, signing: Pair<String, IssuerNonceTokens>? = null): NonceState {
        val now = clock.instant()
        val expiry = now.plusSeconds(300)
        val id = randomB64(32, random)
        val nonce = signing?.let { (issuer, signer) -> signer.issue(issuer, id, now, expiry) } ?: id
        val purpose = if (signing == null) NoncePurpose.POA else NoncePurpose.EXTENDED
        return NonceState(nonce, now, expiry, source = source, purpose = purpose).also(store::createNonce)
    }

    fun credential(command: CredentialRequest, deadline: Long? = null): IssuanceResult {
        if (deadline == null) {
            issuanceLock.lockInterruptibly()
        } else if (!issuanceLock.tryLock(requireExchangeTime(deadline), TimeUnit.NANOSECONDS)) {
            throw SocketTimeoutException("HTTP/2 exchange deadline exceeded while waiting for credential issuance")
        }
        try {
            deadline?.let(::requireExchangeTime)
            return issueCredential(command)
        } finally {
            issuanceLock.unlock()
        }
    }

    private fun issueCredential(command: CredentialRequest): IssuanceResult {
        requireLive()
        if (command.runId != runId) throw ProtocolFailure(FailureReason.WRONG_RUN)
        if (command.endpoint != credentialEndpoint()) throw ProtocolFailure(FailureReason.WRONG_ENDPOINT)
        val now = clock.instant()
        val requestBytes = BgowPad.decode(command.paddedBody, CanonicalAttestationProfile.credentialRequestBytes)
        val requestDigest = sha256Hex(command.paddedBody.bytes())
        val request = try { JSON.readTree(requestBytes.copyOf()) as? ObjectNode } catch (_: Exception) { null }
            ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        if (containsProhibitedAssociationMember(request) || request.has("key_attestation")) throw ProtocolFailure(FailureReason.WRONG_BODY)
        val configuration = request["credential_configuration_id"].requireText(FailureReason.WRONG_BODY)
        if (configuration != CanonicalAttestationProfile.configurationId) throw ProtocolFailure(FailureReason.WRONG_BODY)
        val grantCompact = request["proof_of_age_derivation_grant"].requireText(FailureReason.WRONG_BODY)
        val accessToken = verifyAccessToken(command.accessToken, now)
        val dpop = verifyDpop(command.dpop, command.accessToken, command.endpoint, accessToken.dpopJkt, now)
        val grant = verifyGrant(grantCompact, now)
        val priorInvalidEpoch = store.findInvalidNonceEpoch(accessToken.dpopJkt, accessToken.epochId)
        if (priorInvalidEpoch != null && priorInvalidEpoch.complete) {
            throw ProtocolFailure(FailureReason.SECOND_INVALID_NONCE)
        }
        val existing = store.findByGrant(grant.jti)
        if (existing == null && grant.jti != poaGrantTokenBinding(command.accessToken, grant.reference)) {
            throw ProtocolFailure(FailureReason.WRONG_KEY)
        }
        val proofs = request["proofs"] as? ObjectNode ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        if (proofs.propertyNames().toSet() != setOf("jwt")) throw ProtocolFailure(FailureReason.WRONG_BODY)
        val jwt = proofs["jwt"]
        if (!jwt.isArray || jwt.size() != 1 || jwt[0] !is StringNode) throw ProtocolFailure(FailureReason.WRONG_BODY)
        val verified = verifyProof(jwt[0].asString(), now)
        if (verified.kaDigest != grant.kaDigest || targetKeySetDigest(verified.keys) != grant.keySetDigest) throw ProtocolFailure(FailureReason.WRONG_KEY)
        if (priorInvalidEpoch != null) {
            completeInvalidNonceCleanup(priorInvalidEpoch, now)
            val incoming = EpochTerminalizationCommand(
                CanonicalAttestationProfile.profileId, runId, accessToken.epochId,
                accessToken.jti, grant.jti, grant.wiaDigest, verified.kaDigest,
            )
            if (priorInvalidEpoch.matchesCommand(incoming) && !priorInvalidEpoch.isSecond) {
                throw ProtocolFailure(FailureReason.INVALID_NONCE)
            }
            throw ProtocolFailure(FailureReason.SECOND_INVALID_NONCE)
        }
        store.familyRestartState(accessToken.dpopJkt)?.takeIf {
            it.firstOccurredAt.atZone(java.time.ZoneOffset.UTC).toLocalDate() ==
                now.atZone(java.time.ZoneOffset.UTC).toLocalDate()
        }?.let { restartState ->
            store.incompleteInvalidNonceRecords(accessToken.dpopJkt).forEach { pending ->
                completeInvalidNonceCleanup(pending, now)
            }
            if (restartState.exhausted) throw ProtocolFailure(FailureReason.SECOND_INVALID_NONCE)
        }
        store.reserveDpop(dpop.jkt, dpop.jti, dpop.expiresAt, now)
        val dpopJkt = dpop.jkt

        if (existing != null) return recover(existing, requestDigest, dpopJkt, accessToken, now)
        store.expiredAllocationIntents(now, dpopJkt)
            .sortedBy { it.generationId ?: Long.MAX_VALUE }
            .forEach { settleExpiredAllocationIntent(it, now) }
        (store.expiredInFlight(now, dpopJkt) + store.unretiredTerminal(dpopJkt))
            .distinctBy(BatchRecord::generationId)
            .sortedBy(BatchRecord::generationId)
            .forEach { terminalizeUnclaimed(it, rethrowOnFailure = true) }
        val nonceState = store.nonce(verified.nonce)
        if (nonceState == null || nonceState.purpose != NoncePurpose.POA || !now.isBefore(nonceState.expiresAt)) {
            val record = terminalizeInvalidNonce(accessToken, grant, verified.kaDigest, now)
            throw ProtocolFailure(if (record.isSecond) FailureReason.SECOND_INVALID_NONCE else FailureReason.INVALID_NONCE)
        }
        val liveNonce = requireNotNull(nonceState)
        if (!verified.proofExpiresAt.isAfter(now) || !grant.expiresAt.isAfter(now)) throw ProtocolFailure(FailureReason.EXPIRED)
        try {
            store.bindNonce(verified.nonce, requestDigest)
        } catch (failure: ProtocolFailure) {
            if (failure.reason == FailureReason.INVALID_NONCE) {
                val record = terminalizeInvalidNonce(accessToken, grant, verified.kaDigest, now)
                throw ProtocolFailure(if (record.isSecond) FailureReason.SECOND_INVALID_NONCE else FailureReason.INVALID_NONCE)
            }
            throw failure
        }

        val proposedValidUntil = minOf(now.plus(CanonicalAttestationProfile.validityDays, ChronoUnit.DAYS), teardown,
            verified.kaStatus.expiresAt).truncatedTo(ChronoUnit.SECONDS)
        val intent = when (val begun = store.beginAllocation(
            AllocationIntent(grant.jti, requestDigest, randomB64(16, random), proposedValidUntil,
                dpopJkt = dpopJkt, grantExpiresAt = minOf(grant.expiresAt, verified.proofExpiresAt)),
            now, accessToken.epochId,
        )) {
            is BeginAllocationResult.ExistingBatch -> return recover(begun.record, requestDigest, dpopJkt, accessToken, clock.instant())
            is BeginAllocationResult.Proceed -> begun.intent
        }
        val associationId = intent.associationId
        val generationId = checkNotNull(intent.generationId)
        val wiaStatus = statusLifecycle.resolveWiaStatus(runId, grant.wiaDigest)
        validateUpstreamStatus(wiaStatus, "wia", now)
        upstreamStatusResolver.requireValid(UpstreamStatusRole.WIA, wiaStatus, runId, now)
        upstreamStatusResolver.requireValid(UpstreamStatusRole.KA, verified.kaStatus, runId, now)
        val batchValidUntil = intent.batchValidUntil ?: run {
            val recoveredExpiry = statusLifecycle.findAllocationValidity(runId, associationId) ?: proposedValidUntil
            if (recoveredExpiry.nano != 0 || !recoveredExpiry.isAfter(now) ||
                recoveredExpiry > minOf(teardown, verified.kaStatus.expiresAt)) {
                throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
            }
            when (val updated = store.beginAllocation(intent.copy(batchValidUntil = recoveredExpiry), now, accessToken.epochId)) {
                is BeginAllocationResult.ExistingBatch -> return recover(updated.record, requestDigest, dpopJkt, accessToken, clock.instant())
                is BeginAllocationResult.Proceed -> checkNotNull(updated.intent.batchValidUntil)
            }
        }
        val references = try {
            statusLifecycle.allocate(runId, associationId, CanonicalAttestationProfile.batchSize, batchValidUntil)
        } catch (failure: RuntimeException) {
            val currentIntent = runCatching { store.allocationIntent(grant.jti) }.getOrNull()
            if (currentIntent == null || currentIntent.expiredSweeping) {
                reclaimOrphanedAllocation(intent, generationId, batchValidUntil, references = null)
            }
            throw failure
        }
        validateReferences(references, batchValidUntil)
        val (preparedIntent, priorRecord) = try {
            store.beginAssociationPrepare(grant.jti, requestDigest, dpopJkt, now)
        } catch (failure: RuntimeException) {
            val swept = (failure is ProtocolFailure && failure.reason in setOf(FailureReason.CONFLICT, FailureReason.EXPIRED)) ||
                runCatching { store.allocationIntent(grant.jti) }.getOrNull().let { it == null || it.expiredSweeping }
            if (swept) {
                reclaimOrphanedAllocation(intent, generationId, batchValidUntil, references = references)
            }
            throw failure
        }
        val associationCreatedAt = checkNotNull(preparedIntent.createdAt)
        val credentials = verified.keys.mapIndexed { ordinal, key -> mdocIssuer.issue(key, references[ordinal], now) }
        val association = StatusAssociation(CanonicalAttestationProfile.profileId, runId, associationId, wiaStatus,
            verified.kaStatus, references.toList(), associationCreatedAt, references.maxOf(StatusReference::validUntil))
        val prior = priorRecord?.let { RetirementCommand(runId, it.generationId, it.association.references.toList()) }
        val workloadAssociation = if (prior == null) association else
            association.copy(retirementBinding = RetirementAuthorizationBinding(dpopJkt, generationId))
        val preparedReceipt = statusLifecycle.prepareAssociation(workloadAssociation, prior)
        if (prior == null && preparedReceipt != "NONE") throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
        if (prior != null && preparedReceipt == "NONE") throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
        val response = BgowPad.encode(responseBody(credentials, preparedReceipt), CanonicalAttestationProfile.credentialResponseBytes, random)
        val binding = bindingDigest(grant, verified.keys)
        val prepared = BatchRecord(binding, requestDigest, grant.jti, grant.expiresAt, accessToken.jti,
            accessToken.expiresAt, accessToken.epochId,
            grant.wiaDigest, verified.kaDigest,
            verified.nonce, liveNonce.expiresAt, verified.proofExpiresAt, dpopJkt, association, generationId,
            credentials.map { ExactBytes(it.bytes()) }, response, BatchPhase.PREPARED, retirementReceipt = preparedReceipt,
            priorGenerationId = priorRecord?.generationId)
        store.prepare(prepared)

        val evidence = statusLifecycle.commitAssociation(workloadAssociation, prior, preparedReceipt)
        val associationDigest = associationDigest(association)
        if (prior == null && evidence.retirementAuthorizationReceipt != "NONE") throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
        if (prior != null && (evidence.retirementAuthorizationReceipt == "NONE" || evidence.retirementAuthorizationReceipt.isBlank())) {
            throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
        }
        verifyEvidence(evidence.commitDigest, evidence.committedAt, evidence.signature,
            statusCommitDigest(associationDigest, evidence.retirementAuthorizationReceipt), statusEvidenceKey)
        val committedResponse = if (evidence.retirementAuthorizationReceipt == preparedReceipt) response else {
            BgowPad.encode(responseBody(credentials, evidence.retirementAuthorizationReceipt), CanonicalAttestationProfile.credentialResponseBytes, random)
        }
        store.associate(grant.jti, sha256Hex(evidence.signature.bytes()), evidence.retirementAuthorizationReceipt, committedResponse)
        commitBatch(grant.jti)
        return IssuanceResult(ExactBytes(committedResponse.bytes()), false, grant.jti,
            minOf(accessToken.expiresAt, grant.expiresAt, liveNonce.expiresAt, verified.proofExpiresAt))
    }

    internal fun requireResponseReleaseOpen(releaseDeadline: Instant?) {
        val now = clock.instant()
        if (now >= teardown || (releaseDeadline != null && now >= releaseDeadline)) {
            throw ProtocolFailure(FailureReason.TERMINAL_GONE)
        }
    }

    internal fun purgeSuppressedResponse() {
        if (clock.instant() >= teardown) store.purgeAtTeardown()
    }

    internal fun writeBatchResponse(grantJti: String, requireReleaseOpen: () -> Unit, write: () -> Unit) {
        store.beginDelivery(grantJti, requireReleaseOpen)
        write()
        store.confirmDelivery(grantJti)
    }

    private fun commitBatch(grantJti: String) {
        try {
            store.commit(grantJti)
        } catch (failure: ProtocolFailure) {
            if (failure.reason == FailureReason.TERMINAL_GONE) store.findByGrant(grantJti)?.let(::terminalizeUnclaimed)
            throw failure
        }
    }

    fun confirmCutover(generationId: Long, at: Instant = clock.instant()) {
        requireLive()
        if (!at.isBefore(teardown)) throw ProtocolFailure(FailureReason.TERMINAL_GONE)
        store.cutover(generationId, at)
    }

    fun retireDueGenerations(now: Instant = clock.instant()): Int {
        issuanceLock.lockInterruptibly()
        try {
            if (now >= teardown || clock.instant() >= teardown) {
                store.purgeAtTeardown()
                return 0
            }
            var count = 0
            store.incompleteInvalidNonceRecords().forEach { pending ->
                try {
                    completeInvalidNonceCleanup(pending, now)
                } catch (failure: Exception) {
                    if (failure is InterruptedException || Thread.currentThread().isInterrupted) throw failure
                    System.getLogger(AttestationService::class.java.name).log(
                        System.Logger.Level.WARNING,
                        "Scheduled invalid_nonce cleanup failed for epoch ${pending.epochId} (${failure.javaClass.simpleName})",
                    )
                }
            }
            store.expiredAllocationIntents(now).sortedBy { it.generationId ?: Long.MAX_VALUE }.forEach { intent ->
                try {
                    if (settleExpiredAllocationIntent(intent, now)) count++
                } catch (failure: Exception) {
                    if (failure is InterruptedException || Thread.currentThread().isInterrupted) throw failure
                    System.getLogger(AttestationService::class.java.name).log(
                        System.Logger.Level.WARNING,
                        "Scheduled expired allocation-intent settlement failed for association ${intent.associationId} (${failure.javaClass.simpleName})",
                    )
                }
            }
            store.dueRetirements(now).sortedBy { it.batch.generationId }.forEach { (generation, unclaimed) ->
                try {
                    if (unclaimed && !store.terminalIfUnclaimed(generation.generationId, generation.phase)) return@forEach
                    retireGeneration(generation)
                    count++
                } catch (failure: Exception) {
                    if (failure is InterruptedException || Thread.currentThread().isInterrupted) throw failure
                    System.getLogger(AttestationService::class.java.name).log(
                        System.Logger.Level.WARNING,
                        "Scheduled retirement failed for generation ${generation.generationId} (${failure.javaClass.simpleName})",
                    )
                }
            }
            return count
        } finally {
            issuanceLock.unlock()
        }
    }

    private fun retireAllocatedReferences(generationId: Long, references: List<StatusReference>): RetirementEvidence {
        val command = RetirementCommand(runId, generationId, references.toList())
        val evidence = statusLifecycle.retire(command)
        verifyEvidence(evidence.commandDigest, evidence.committedAt, evidence.signature, retirementDigest(command), statusEvidenceKey)
        return evidence
    }

    private fun settleExpiredAllocationIntent(intent: AllocationIntent, now: Instant): Boolean {
        val sweeping = store.markAllocationIntentSweeping(intent.grantJti, now) ?: return false
        val validUntil = statusLifecycle.findAllocationValidity(runId, sweeping.associationId)
        if (validUntil != null) {
            val references = statusLifecycle.findAllocationReferences(runId, sweeping.associationId)
                ?: statusLifecycle.allocate(runId, sweeping.associationId, CanonicalAttestationProfile.batchSize, validUntil)
            retireAllocatedReferences(sweeping.generationId ?: 1L, references)
        }
        store.removeAllocationIntent(sweeping.grantJti)
        return validUntil != null
    }

    private fun reclaimOrphanedAllocation(
        intent: AllocationIntent,
        generationId: Long,
        batchValidUntil: Instant,
        references: List<StatusReference>?,
    ) {
        val retired = runCatching {
            val targetReferences = references ?: run {
                val validUntil = statusLifecycle.findAllocationValidity(runId, intent.associationId) ?: return@runCatching true
                statusLifecycle.findAllocationReferences(runId, intent.associationId)
                    ?: statusLifecycle.allocate(runId, intent.associationId, CanonicalAttestationProfile.batchSize, validUntil)
            }
            retireAllocatedReferences(generationId, targetReferences)
            true
        }.getOrDefault(false)
        if (retired) {
            runCatching { store.removeAllocationIntent(intent.grantJti) }
        } else {
            runCatching {
                store.recordOrphanedAllocationIntent(
                    intent.copy(generationId = generationId, batchValidUntil = batchValidUntil, expiredSweeping = true),
                )
            }
        }
    }

    private fun terminalizeUnclaimed(record: BatchRecord, rethrowOnFailure: Boolean = false) {
        if (record.phase != BatchPhase.TERMINAL && !store.terminalIfUnclaimed(record.generationId, record.phase)) return
        if (record.retiredAt == null) {
            val outcome = runCatching { retireGeneration(record) }
            if (rethrowOnFailure) outcome.getOrThrow()
        }
    }

    private fun retireGeneration(record: BatchRecord) {
        val command = RetirementCommand(runId, record.generationId, record.association.references.toList())
        val evidence = statusLifecycle.retire(command)
        verifyEvidence(evidence.commandDigest, evidence.committedAt, evidence.signature, retirementDigest(command), statusEvidenceKey)
        store.markRetired(record.generationId, evidence.committedAt)
    }

    internal fun state(): List<BatchRecord> = store.snapshot()
    internal fun teardownTombstones(): List<TeardownTombstone> = store.teardownTombstones()
    internal fun nonceCount(): Int = store.nonceCount()
    internal fun nonceState(value: String): NonceState? = store.nonce(value)
    internal fun dpopReserved(jkt: String, jti: String): Boolean = store.dpopReserved(jkt, jti)
    internal fun dpopReplayCount(): Int = store.dpopReplayCount()

    internal data class AuthenticatedExtendedCredential(
        val subject: String,
        val accessTokenJti: String,
        val holderDeviceKey: PublicJwk,
        val kaStatus: UpstreamStatus,
    )

    /**
     * Authenticates an extended (mDL / EHIC) credential request and consumes its single-use material only after every
     * issuance precondition has passed.
     *
     * Order: access token, DPoP signature/binding and a read-only replay check, proof-of-possession + KA and a read-only
     * c_nonce check, live upstream KA/WIA status, then the caller's [precondition] (signer availability, authoritative
     * record availability) and finally [reserve], which durably allocates what the credential needs
     * (its status entry). Only when all of these succeed are the token and DPoP `jti` and the c_nonce consumed. The
     * reservation and the consumption share one critical section with respect to other issuance on this service. A
     * failed precondition or reservation therefore leaves the nonce and DPoP proof unconsumed so the wallet can retry
     * once the dependency is restored, and a reservation whose request does not commit is handed back to [release].
     */
    internal fun <T, R> authenticateExtendedCredentialRequest(
        requestRunId: String,
        endpoint: String,
        expectedScope: String,
        accessTokenCompact: String,
        dpopCompact: String,
        proofCompact: String,
        proofAudience: String = CanonicalAttestationProfile.issuer,
        reserve: (ExtendedIssuanceSubject, T) -> R,
        release: (R) -> Unit,
        precondition: (ExtendedIssuanceSubject) -> T,
    ): Triple<AuthenticatedExtendedCredential, T, R> {
        requireLive()
        if (requestRunId != runId) throw ProtocolFailure(FailureReason.WRONG_RUN)
        val now = clock.instant()
        val token = verifyExtendedAccessToken(accessTokenCompact, expectedScope, now)
        val dpop = try {
            verifyDpop(dpopCompact, accessTokenCompact, endpoint, token.dpopJkt, now)
        } catch (_: ProtocolFailure) {
            throw ProtocolFailure(FailureReason.WRONG_ATH)
        }
        store.requireUnreservedDpop(dpop.jkt, dpop.jti, now)
        val verifiedProof = verifySingleKeyProof(proofCompact, now, proofAudience)
        store.requireConsumableNonce(verifiedProof.nonce, now, NoncePurpose.EXTENDED)
        store.requireUnusedExtendedToken(token.jti, now)
        val wiaStatus = statusLifecycle.resolveWiaStatus(runId, token.wiaDigest)
        validateUpstreamStatus(wiaStatus, "wia", now)
        val liveWiaUntil = upstreamStatusResolver.requireValid(UpstreamStatusRole.WIA, wiaStatus, runId, now)
        val liveKaUntil = upstreamStatusResolver.requireValid(UpstreamStatusRole.KA, verifiedProof.kaStatus, runId, now)
        val proofAndStatusDeadline = minOf(
            verifiedProof.proofExpiresAt, wiaStatus.expiresAt, verifiedProof.kaStatus.expiresAt, liveWiaUntil, liveKaUntil,
        )
        val authenticated = AuthenticatedExtendedCredential(
            subject = token.subject,
            accessTokenJti = token.jti,
            holderDeviceKey = verifiedProof.key,
            kaStatus = verifiedProof.kaStatus,
        )
        val subject = ExtendedIssuanceSubject(token.subject, token.jti, verifiedProof.kaStatus)
        val prepared = precondition(subject)
        val reserved: R
        issuanceLock.lockInterruptibly()
        try {
            requireLive()
            val commitAt = clock.instant()
            // Re-check first so a concurrent replay that raced the read-only checks never allocates anything.
            store.requireUnreservedDpop(dpop.jkt, dpop.jti, commitAt)
            store.requireConsumableNonce(verifiedProof.nonce, commitAt, NoncePurpose.EXTENDED)
            store.requireUnusedExtendedToken(token.jti, commitAt)
            if (!commitAt.isBefore(minOf(token.expiresAt, dpop.expiresAt, proofAndStatusDeadline))) {
                throw ProtocolFailure(FailureReason.WRONG_TIME)
            }
            reserved = reserve(subject, prepared)
            try {
                store.consumeExtendedIssuance(token.jti, token.expiresAt, dpop.jkt, dpop.jti, dpop.expiresAt,
                    verifiedProof.nonce, proofAndStatusDeadline)
            } catch (failure: Exception) {
                // A failed hand-back leaves the undisclosed slot reserved.
                try { release(reserved) } catch (secondary: Exception) { failure.addSuppressed(secondary) }
                throw failure
            }
        } finally {
            issuanceLock.unlock()
        }
        return Triple(authenticated, prepared, reserved)
    }

    internal data class ExtendedIssuanceSubject(val subject: String, val accessTokenJti: String, val kaStatus: UpstreamStatus)

    private data class VerifiedDpop(val jkt: String, val jti: String, val expiresAt: Instant)
    private data class VerifiedGrant(
        val jti: String, val reference: String, val expiresAt: Instant, val wiaDigest: String, val kaDigest: String,
        val keySetDigest: String,
    )
    private data class VerifiedAccessToken(
        val jti: String, val epochId: String, val dpopJkt: String, val expiresAt: Instant,
    )
    private data class VerifiedExtendedAccessToken(
        val jti: String,
        val subject: String,
        val epochId: String,
        val dpopJkt: String,
        val expiresAt: Instant,
        val wiaDigest: String,
    )
    private data class VerifiedSingleKeyProof(
        val key: PublicJwk,
        val nonce: String,
        val kaDigest: String,
        val proofExpiresAt: Instant,
        val kaStatus: UpstreamStatus,
    )

    private fun verifyExtendedAccessToken(
        compact: String,
        expectedScope: String,
        now: Instant,
    ): VerifiedExtendedAccessToken {
        val jws = try {
            Jose.decode(compact, projectWire = true)
        } catch (_: ProtocolFailure) {
            throw ProtocolFailure(FailureReason.WRONG_ATH)
        }
        Jose.exact(jws.header, setOf("alg", "kid", "typ"), FailureReason.WRONG_ATH)
        Jose.exact(jws.payload, setOf("aud", "cnf", "epoch_id", "exp", "iat", "iss", "jti", "profile_id", "run_id",
            "scope", "sub", "wia_sha256"), FailureReason.WRONG_ATH)
        if (jws.header["typ"].requireText(FailureReason.WRONG_ATH) != CanonicalAttestationProfile.accessTokenType ||
            jws.header["kid"].requireText(FailureReason.WRONG_ATH) != deriveKeyVersionId(CanonicalAttestationProfile.accessTokenKeyId, accessTokenSigner)
        ) {
            throw ProtocolFailure(FailureReason.WRONG_ATH)
        }
        Jose.verify(jws, accessTokenSigner, FailureReason.WRONG_ATH)
        val issuedAt = jws.payload["iat"].requireEpochInstant(FailureReason.WRONG_ATH)
        val expiresAt = jws.payload["exp"].requireEpochInstant(FailureReason.WRONG_ATH)
        if (issuedAt.isAfter(now.plusSeconds(5)) || !now.isBefore(expiresAt) ||
            expiresAt.isAfter(minOf(issuedAt.plusSeconds(CanonicalAttestationProfile.accessTokenTtlSeconds), teardown))
        ) {
            throw ProtocolFailure(FailureReason.WRONG_ATH)
        }
        val audience = jws.payload["aud"]
        val audienceAccepted = audience.isArray &&
            (0 until audience.size()).map { audience[it].requireText(FailureReason.WRONG_ATH) } == CanonicalAttestationProfile.accessTokenAudience
        val cnf = jws.payload["cnf"] as? ObjectNode ?: throw ProtocolFailure(FailureReason.WRONG_ATH)
        Jose.exact(cnf, setOf("jkt"), FailureReason.WRONG_ATH)
        val jkt = cnf["jkt"].requireText(FailureReason.WRONG_ATH)
        val subject = jws.payload["sub"].requireText(FailureReason.WRONG_ATH)
        val jti = jws.payload["jti"].requireText(FailureReason.WRONG_ATH)
        val epochId = jws.payload["epoch_id"].requireText(FailureReason.WRONG_ATH)
        if (!audienceAccepted ||
            jws.payload["iss"].requireText(FailureReason.WRONG_ATH) != pidIssuer ||
            jws.payload["scope"].requireText(FailureReason.WRONG_ATH) != expectedScope ||
            jws.payload["profile_id"].requireText(FailureReason.WRONG_ATH) != CanonicalAttestationProfile.profileId ||
            jws.payload["run_id"].requireText(FailureReason.WRONG_ATH) != runId ||
            jkt.isBlank() || subject.isBlank() || !isB64(jti, 16) || epochId.isBlank()
        ) {
            throw ProtocolFailure(FailureReason.WRONG_ATH)
        }
        val wiaDigest = jws.payload["wia_sha256"].requireText(FailureReason.WRONG_ATH).also {
            if (!it.matches(Regex("[0-9a-f]{64}"))) throw ProtocolFailure(FailureReason.WRONG_ATH)
        }
        return VerifiedExtendedAccessToken(jti, subject, epochId, jkt, expiresAt, wiaDigest)
    }

    private fun verifySingleKeyProof(compact: String, now: Instant, audience: String): VerifiedSingleKeyProof {
        val proof = Jose.decode(compact)
        Jose.exact(proof.header, CanonicalAttestationProfile.proofHeaderFields, FailureReason.WRONG_HEADER)
        Jose.exact(proof.payload, CanonicalAttestationProfile.proofPayloadFields, FailureReason.WRONG_BODY)
        if (proof.header["typ"].requireText(FailureReason.WRONG_ENDPOINT) != CanonicalAttestationProfile.proofType ||
            proof.payload["aud"].requireText(FailureReason.WRONG_ENDPOINT) != audience
        ) {
            throw ProtocolFailure(FailureReason.WRONG_ENDPOINT)
        }
        val proofKey = PublicJwk.from(proof.header["jwk"])
        Jose.verify(proof, proofKey.publicKey())
        val kaCompact = proof.header["key_attestation"].requireText(FailureReason.WRONG_HEADER)
        val ka = Jose.decode(kaCompact)
        Jose.exact(ka.header, setOf("alg", "typ", "x5c"), FailureReason.WRONG_HEADER)
        Jose.exact(
            ka.payload,
            setOf("attested_keys", "certification", "exp", "iat", "key_storage", "key_storage_status", "nonce", "user_authentication"),
            FailureReason.WRONG_BODY,
        )
        if (ka.header["typ"].requireText(FailureReason.WRONG_HEADER) != CanonicalAttestationProfile.kaType) {
            throw ProtocolFailure(FailureReason.WRONG_HEADER)
        }
        Jose.verify(ka, verifyWalletCertificate(ka.header["x5c"]), allowedAlgs = KA_SIGNATURE_ALGORITHMS)
        val keysNode = ka.payload["attested_keys"]
        if (!keysNode.isArray || keysNode.size() != 1) throw ProtocolFailure(FailureReason.WRONG_KEY)
        val attestedKey = PublicJwk.from(keysNode[0]).also { it.publicKey() }
        if (attestedKey != proofKey) throw ProtocolFailure(FailureReason.WRONG_KEY)
        val nonce = proof.payload["nonce"].requireText(FailureReason.INVALID_NONCE)
        val binding = ka.payload["nonce"].requireText(FailureReason.INVALID_NONCE)
        if (binding != nonce) {
            throw ProtocolFailure(FailureReason.INVALID_NONCE)
        }
        val kaIssued = ka.payload["iat"].requireEpochInstant(FailureReason.WRONG_TIME)
        val kaExpires = ka.payload["exp"].requireEpochInstant(FailureReason.WRONG_TIME)
        val proofIssued = proof.payload["iat"].requireEpochInstant(FailureReason.WRONG_TIME)
        if (kaIssued.isAfter(now.plusSeconds(5)) || !now.isBefore(kaExpires) || !kaExpires.isAfter(kaIssued) ||
            kaExpires.isAfter(kaIssued.plusSeconds(900)) || proofIssued.isBefore(now.minusSeconds(60)) || proofIssued.isAfter(now.plusSeconds(5))
        ) {
            throw ProtocolFailure(FailureReason.WRONG_TIME)
        }
        val assurances = listOf(ka.payload["key_storage"], ka.payload["user_authentication"])
        if (ka.payload["certification"].requireText(FailureReason.WRONG_BODY) != CanonicalAttestationProfile.kaCertificationUri ||
            assurances.any { !satisfiesKeyAssurance(it, AttestationKeyAssurance.BASIC) }) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
        if (assurances.any { !satisfiesKeyAssurance(it, extendedMinimumKeyAssurance) }) {
            throw InsufficientKeyAssurance()
        }
        val status = parseStatus(ka.payload["key_storage_status"], runId)
        if (status.expiresAt != expectedStatusReferenceExpiry ||
            !status.expiresAt.isAfter(now.plusSeconds(CanonicalAttestationProfile.preferredStatusPeriod)) ||
            !status.expiresAt.isAfter(teardown)) {
            throw ProtocolFailure(FailureReason.WRONG_TIME)
        }
        return VerifiedSingleKeyProof(
            key = proofKey,
            nonce = nonce,
            kaDigest = sha256Hex(kaCompact.toByteArray(StandardCharsets.US_ASCII)),
            proofExpiresAt = minOf(proofIssued.plusSeconds(60), kaExpires),
            kaStatus = status,
        )
    }

    private fun verifyAccessToken(compact: String, now: Instant): VerifiedAccessToken {
        val jws = Jose.decode(compact, projectWire = true)
        Jose.exact(jws.header, setOf("alg", "kid", "typ"), FailureReason.WRONG_HEADER)
        Jose.exact(jws.payload, CanonicalAttestationProfile.accessTokenClaims, FailureReason.WRONG_BODY)
        if (jws.header["typ"].requireText(FailureReason.WRONG_KEY) != CanonicalAttestationProfile.accessTokenType ||
            jws.header["kid"].requireText(FailureReason.WRONG_KEY) != deriveKeyVersionId(CanonicalAttestationProfile.accessTokenKeyId, accessTokenSigner)) {
            throw ProtocolFailure(FailureReason.WRONG_KEY)
        }
        Jose.verify(jws, accessTokenSigner)
        val issuedAt = jws.payload["iat"].requireEpochInstant(FailureReason.EXPIRED)
        val expiresAt = jws.payload["exp"].requireEpochInstant(FailureReason.EXPIRED)
        if (issuedAt.isAfter(now.plusSeconds(5)) || !now.isBefore(expiresAt) ||
            expiresAt != minOf(issuedAt.plusSeconds(CanonicalAttestationProfile.accessTokenTtlSeconds), teardown)) {
            throw ProtocolFailure(FailureReason.EXPIRED)
        }
        val audience = jws.payload["aud"]
        val audienceAccepted = audience.isArray &&
            (0 until audience.size()).map { audience[it].requireText(FailureReason.WRONG_BODY) } == CanonicalAttestationProfile.accessTokenAudience
        val cnf = jws.payload["cnf"] as? ObjectNode ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        Jose.exact(cnf, setOf("jkt"), FailureReason.WRONG_BODY)
        val jkt = cnf["jkt"].requireText(FailureReason.WRONG_BODY)
        if (!audienceAccepted || jws.payload["iss"].requireText(FailureReason.WRONG_BODY) != pidIssuer ||
            jws.payload["scope"].requireText(FailureReason.WRONG_BODY) != CanonicalAttestationProfile.accessTokenScope ||
            jws.payload["profile_id"].requireText(FailureReason.WRONG_BODY) != CanonicalAttestationProfile.profileId ||
            jws.payload["run_id"].requireText(FailureReason.WRONG_BODY) != runId || jkt.isBlank()) throw ProtocolFailure(FailureReason.WRONG_BODY)
        val jti = jws.payload["jti"].requireText(FailureReason.WRONG_BODY)
        val epochId = jws.payload["epoch_id"].requireText(FailureReason.WRONG_BODY)
        if (!isB64(jti, 16) || epochId.isBlank()) throw ProtocolFailure(FailureReason.WRONG_BODY)
        return VerifiedAccessToken(jti, epochId, jkt, expiresAt)
    }

    private fun verifyGrant(compact: String, now: Instant): VerifiedGrant {
        val jws = Jose.decode(compact, projectWire = true)
        Jose.exact(jws.header, setOf("alg", "kid", "typ"), FailureReason.WRONG_HEADER)
        Jose.exact(jws.payload, CanonicalAttestationProfile.grantClaims, FailureReason.WRONG_BODY)
        if (jws.header["typ"].requireText(FailureReason.WRONG_KEY) != CanonicalAttestationProfile.grantType ||
            jws.header["kid"].requireText(FailureReason.WRONG_KEY) != deriveKeyVersionId(CanonicalAttestationProfile.grantKeyId, grantSigner)) throw ProtocolFailure(FailureReason.WRONG_KEY)
        Jose.verify(jws, grantSigner)
        val issuedAt = jws.payload["iat"].requireEpochInstant(FailureReason.EXPIRED)
        val expiresAt = jws.payload["exp"].requireEpochInstant(FailureReason.EXPIRED)
        if (issuedAt.isAfter(now.plusSeconds(5)) || !now.isBefore(expiresAt) ||
            expiresAt != issuedAt.plusSeconds(CanonicalAttestationProfile.grantTtlSeconds)) {
            throw ProtocolFailure(FailureReason.EXPIRED)
        }
        val jti = jws.payload["jti"].requireText(FailureReason.WRONG_BODY)
        val reference = jws.payload["derivation_reference"].requireText(FailureReason.WRONG_BODY)
        if (jws.payload["iss"].requireText(FailureReason.WRONG_BODY) != pidIssuer ||
            jws.payload["aud"].requireText(FailureReason.WRONG_BODY) != "SVC-ATTEST" ||
            jws.payload["domain"].requireText(FailureReason.WRONG_BODY) != CanonicalAttestationProfile.grantDomain ||
            jws.payload["profile_id"].requireText(FailureReason.WRONG_BODY) != CanonicalAttestationProfile.profileId ||
            jws.payload["run_id"].requireText(FailureReason.WRONG_BODY) != runId ||
            jws.payload["predicate"].requireText(FailureReason.WRONG_BODY) != "age_over_18" ||
            !jws.payload["value"].requireBoolean(FailureReason.WRONG_BODY) ||
            !isB64(jws.payload["issuance_request_id"].requireText(FailureReason.WRONG_BODY), 16) ||
            !isB64(reference, 16) ||
            !isB64(jti, 16)) throw ProtocolFailure(FailureReason.WRONG_BODY)
        fun digest(name: String) = jws.payload[name].requireText(FailureReason.WRONG_BODY).also {
            if (!it.matches(Regex("[0-9a-f]{64}"))) throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
        return VerifiedGrant(jti, reference, expiresAt, digest("wia_sha256"), digest("ka_sha256"), digest("ordered_target_key_set_sha256"))
    }

    private fun verifyDpop(compact: String, accessToken: String, endpoint: String, expectedJkt: String, now: Instant): VerifiedDpop {
        val jws = Jose.decode(compact)
        Jose.exact(jws.header, setOf("alg", "jwk", "typ"), FailureReason.WRONG_HEADER)
        Jose.exact(jws.payload, setOf("ath", "htm", "htu", "iat", "jti"), FailureReason.WRONG_BODY)
        if (jws.header["typ"].requireText(FailureReason.WRONG_ENDPOINT) != "dpop+jwt" ||
            jws.payload["htm"].requireText(FailureReason.WRONG_ENDPOINT) != "POST" ||
            jws.payload["htu"].requireText(FailureReason.WRONG_ENDPOINT) != endpoint) throw ProtocolFailure(FailureReason.WRONG_ENDPOINT)
        val key = PublicJwk.from(jws.header["jwk"]); Jose.verify(jws, key.publicKey())
        if (jws.payload["ath"].requireText(FailureReason.WRONG_ATH) != sha256B64(accessToken)) throw ProtocolFailure(FailureReason.WRONG_ATH)
        val iat = jws.payload["iat"].requireEpochInstant(FailureReason.WRONG_TIME)
        if (iat.isBefore(now.minusSeconds(60)) || iat.isAfter(now.plusSeconds(5))) throw ProtocolFailure(FailureReason.WRONG_TIME)
        val jti = jws.payload["jti"].requireText(FailureReason.WRONG_BODY); if (!isB64(jti, 16)) throw ProtocolFailure(FailureReason.WRONG_BODY)
        val actualJkt = key.thumbprint()
        if (actualJkt != expectedJkt) throw ProtocolFailure(FailureReason.WRONG_KEY)
        return VerifiedDpop(actualJkt, jti, iat.plusSeconds(65))
    }

    private data class VerifiedProof(
        val keys: List<PublicJwk>, val nonce: String, val kaDigest: String, val proofExpiresAt: Instant, val kaStatus: UpstreamStatus,
    )
    private fun verifyProof(compact: String, now: Instant): VerifiedProof {
        val proof = Jose.decode(compact)
        Jose.exact(proof.header, CanonicalAttestationProfile.proofHeaderFields, FailureReason.WRONG_HEADER)
        Jose.exact(proof.payload, CanonicalAttestationProfile.proofPayloadFields, FailureReason.WRONG_BODY)
        if (proof.header["typ"].requireText(FailureReason.WRONG_ENDPOINT) != CanonicalAttestationProfile.proofType ||
            proof.payload["aud"].requireText(FailureReason.WRONG_ENDPOINT) != CanonicalAttestationProfile.issuer) {
            throw ProtocolFailure(FailureReason.WRONG_ENDPOINT)
        }
        val proofKey = PublicJwk.from(proof.header["jwk"]); Jose.verify(proof, proofKey.publicKey())
        val kaCompact = proof.header["key_attestation"].requireText(FailureReason.WRONG_HEADER); val ka = Jose.decode(kaCompact)
        Jose.exact(ka.header, setOf("alg", "typ", "x5c"), FailureReason.WRONG_HEADER)
        Jose.exact(ka.payload, setOf("attested_keys", "certification", "exp", "iat", "key_storage", "key_storage_status", "nonce", "user_authentication"), FailureReason.WRONG_BODY)
        if (ka.header["typ"].requireText(FailureReason.WRONG_HEADER) != CanonicalAttestationProfile.kaType) throw ProtocolFailure(FailureReason.WRONG_HEADER)
        Jose.verify(ka, verifyWalletCertificate(ka.header["x5c"]), allowedAlgs = KA_SIGNATURE_ALGORITHMS)
        val keysNode = ka.payload["attested_keys"]
        if (!keysNode.isArray || keysNode.size() != CanonicalAttestationProfile.batchSize) throw ProtocolFailure(FailureReason.WRONG_KEY)
        val keys = (0 until keysNode.size()).map { PublicJwk.from(keysNode[it]).also { key -> key.publicKey() } }
        if (keys.distinct().size != keys.size || keys[0] != proofKey) throw ProtocolFailure(FailureReason.WRONG_KEY)
        val nonce = proof.payload["nonce"].requireText(FailureReason.INVALID_PROOF)
        if (nonce != ka.payload["nonce"].requireText(FailureReason.INVALID_PROOF) || !isB64(nonce, 32)) {
            throw ProtocolFailure(FailureReason.INVALID_PROOF)
        }
        val kaIssued = ka.payload["iat"].requireEpochInstant(FailureReason.WRONG_TIME)
        val kaExpires = ka.payload["exp"].requireEpochInstant(FailureReason.WRONG_TIME)
        val proofIssued = proof.payload["iat"].requireEpochInstant(FailureReason.WRONG_TIME)
        if (kaIssued.isAfter(now.plusSeconds(5)) || !now.isBefore(kaExpires) || !kaExpires.isAfter(kaIssued) ||
            kaExpires.isAfter(kaIssued.plusSeconds(900)) || proofIssued.isBefore(now.minusSeconds(60)) || proofIssued.isAfter(now.plusSeconds(5))) {
            throw ProtocolFailure(FailureReason.WRONG_TIME)
        }
        if (!satisfiesKeyAssurance(ka.payload["key_storage"], minimumKeyAssurance) ||
            !satisfiesKeyAssurance(ka.payload["user_authentication"], minimumKeyAssurance)) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
        if (ka.payload["certification"].requireText(FailureReason.WRONG_BODY) != CanonicalAttestationProfile.kaCertificationUri) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
        val status = parseStatus(ka.payload["key_storage_status"], runId)
        if (status.expiresAt != expectedStatusReferenceExpiry ||
            !status.expiresAt.isAfter(now.plusSeconds(CanonicalAttestationProfile.preferredStatusPeriod)) ||
            !status.expiresAt.isAfter(teardown)) {
            throw ProtocolFailure(FailureReason.WRONG_TIME)
        }
        return VerifiedProof(keys, nonce, sha256Hex(kaCompact.toByteArray(StandardCharsets.US_ASCII)),
            minOf(proofIssued.plusSeconds(60), kaExpires), status)
    }

    private fun parseStatus(node: tools.jackson.databind.JsonNode, run: String): UpstreamStatus {
        val objectNode = node as? ObjectNode ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        Jose.exact(objectNode, setOf("exp", "status"), FailureReason.WRONG_BODY)
        val status = objectNode["status"] as? ObjectNode ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        Jose.exact(status, setOf("status_list"), FailureReason.WRONG_BODY)
        val row = status["status_list"] as? ObjectNode ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        Jose.exact(row, setOf("idx", "uri"), FailureReason.WRONG_BODY)
        val uri = row["uri"].requireText(FailureReason.WRONG_BODY)
        val index = row["idx"].requireInt(FailureReason.WRONG_BODY)
        if (!CanonicalAttestationProfile.statusUriMatches(CanonicalAttestationProfile.kaStatusUriTemplate, run, uri) || index !in 0..16383) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
        return UpstreamStatus(uri, index, objectNode["exp"].requireEpochInstant(FailureReason.WRONG_TIME))
    }

    private fun verifyWalletCertificate(node: tools.jackson.databind.JsonNode): PublicKey {
        if (!node.isArray || node.size() != 1 || !node[0].isString) throw ProtocolFailure(FailureReason.WRONG_HEADER)
        val rawB64 = node[0].asString()
        val certificate = try {
            val encoded = java.util.Base64.getDecoder().decode(rawB64)
            if (java.util.Base64.getEncoder().encodeToString(encoded) != rawB64) throw ProtocolFailure(FailureReason.WRONG_KEY)
            val parsed = CertificateFactory.getInstance("X.509").generateCertificate(encoded.inputStream()) as X509Certificate
            if (!encoded.contentEquals(parsed.encoded)) throw ProtocolFailure(FailureReason.WRONG_KEY)
            parsed
        } catch (_: IllegalArgumentException) { throw ProtocolFailure(FailureReason.WRONG_KEY) }
        catch (_: CertificateException) { throw ProtocolFailure(FailureReason.WRONG_KEY) }
        try { certificate.checkValidity(Date.from(clock.instant())); certificate.verify(walletAuthority) }
        catch (_: Exception) { throw ProtocolFailure(FailureReason.WRONG_KEY) }
        if (certificate.subjectX500Principal == certificate.issuerX500Principal ||
            certificate.basicConstraints != -1 ||
            certificate.keyUsage?.getOrNull(0) != true ||
            certificate.hasUnsupportedCriticalExtension() ||
            sha256Hex(certificate.publicKey.encoded) !in admittedKaSignerSpkis) throw ProtocolFailure(FailureReason.WRONG_KEY)
        return certificate.publicKey
    }

    private fun recover(
        record: BatchRecord,
        requestDigest: String,
        dpopJkt: String,
        accessToken: VerifiedAccessToken,
        now: Instant,
    ): IssuanceResult {
        if (record.bindingDigest.isBlank() || record.requestDigest != requestDigest || record.dpopJkt != dpopJkt ||
            record.accessTokenJti != accessToken.jti || record.epochId != accessToken.epochId ||
            record.accessTokenExpiresAt != accessToken.expiresAt) throw ProtocolFailure(FailureReason.CONFLICT)
        if (record.phase == BatchPhase.TERMINAL || record.replayed) throw ProtocolFailure(FailureReason.TERMINAL_GONE)
        if (!now.isBefore(record.accessTokenExpiresAt) || !now.isBefore(record.grantExpiresAt) ||
            !now.isBefore(record.nonceExpiresAt) || !now.isBefore(record.proofExpiresAt)) {
            terminalizeUnclaimed(record)
            throw ProtocolFailure(FailureReason.TERMINAL_GONE)
        }
        var newlyCommitted = false
        if (record.phase == BatchPhase.PREPARED) {
            val prior = when {
                record.retirementReceipt == "NONE" -> null
                record.priorGenerationId != null -> store.findByGenerationId(record.priorGenerationId)
                    ?.let { RetirementCommand(runId, it.generationId, it.association.references) }
                    ?: throw ProtocolFailure(FailureReason.CONFLICT)
                else -> store.committedGenerations().filter { it.dpopJkt == dpopJkt && it.generationId < record.generationId && it.retiredAt == null }
                    .maxByOrNull(BatchRecord::generationId)?.let { RetirementCommand(runId, it.generationId, it.association.references) }
            }
            val workloadAssociation = if (prior == null) record.association else record.association.copy(
                retirementBinding = RetirementAuthorizationBinding(dpopJkt, record.generationId),
            )
            val evidence = statusLifecycle.commitAssociation(workloadAssociation, prior, record.retirementReceipt)
            val digest = associationDigest(record.association)
            if (prior == null && evidence.retirementAuthorizationReceipt != "NONE") throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
            if (prior != null && (evidence.retirementAuthorizationReceipt == "NONE" || evidence.retirementAuthorizationReceipt.isBlank())) {
                throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
            }
            verifyEvidence(evidence.commitDigest, evidence.committedAt, evidence.signature,
                statusCommitDigest(digest, evidence.retirementAuthorizationReceipt), statusEvidenceKey)
            val committedResponse = if (evidence.retirementAuthorizationReceipt == record.retirementReceipt) null else {
                BgowPad.encode(responseBody(record.credentials, evidence.retirementAuthorizationReceipt), CanonicalAttestationProfile.credentialResponseBytes, random)
            }
            store.associate(record.grantJti, sha256Hex(evidence.signature.bytes()), evidence.retirementAuthorizationReceipt, committedResponse)
        }
        val associated = store.findByGrant(record.grantJti) ?: throw ProtocolFailure(FailureReason.CONFLICT)
        if (associated.phase == BatchPhase.ASSOCIATED) {
            commitBatch(record.grantJti)
            newlyCommitted = true
        }
        val committed = store.findByGrant(record.grantJti) ?: throw ProtocolFailure(FailureReason.CONFLICT)
        if (newlyCommitted) return IssuanceResult(ExactBytes(committed.response.bytes()), false, committed.grantJti,
            minOf(committed.accessTokenExpiresAt, committed.grantExpiresAt, committed.nonceExpiresAt, committed.proofExpiresAt))
        val firstSlot = committed.committedAt!!.truncatedTo(ChronoUnit.MINUTES).plusSeconds(60)
        if (now.isBefore(firstSlot) || !now.isBefore(committed.recoveryDeadline())) {
            terminalizeUnclaimed(committed); throw ProtocolFailure(FailureReason.TERMINAL_GONE)
        }
        val replayResponse = ExactBytes(committed.response.bytes())
        store.markReplayed(record.grantJti)
        return IssuanceResult(replayResponse, true, committed.grantJti, committed.recoveryDeadline())
    }

    private fun terminalizeInvalidNonce(
        accessToken: VerifiedAccessToken,
        grant: VerifiedGrant,
        kaDigest: String,
        now: Instant,
    ): InvalidNonceRecord {
        val command = EpochTerminalizationCommand(CanonicalAttestationProfile.profileId, runId, accessToken.epochId,
            accessToken.jti, grant.jti, grant.wiaDigest, kaDigest)
        // Persist durable pending cleanup state before calling remote services so crashes/failures resume cleanly.
        val record = store.recordInvalidNonceCleanup(accessToken.dpopJkt, command, now)
        return completeInvalidNonceCleanup(record, now)
    }

    /** Runs each still-pending cleanup leg in order, durably recording it before moving to the next. */
    private fun completeInvalidNonceCleanup(record: InvalidNonceRecord, now: Instant): InvalidNonceRecord {
        val command = record.command(runId)
        val digest = terminalizationDigest(command)
        return record.pendingSteps.fold(record) { current, step ->
            val (evidence, key) = when (step) {
                CleanupStep.PID -> terminalizer.terminalizePid(command) to pidTerminalizationKey
                CleanupStep.WALLET -> terminalizer.invalidateWalletAttestations(command) to walletTerminalizationKey
            }
            verifyEvidence(evidence.commandDigest, evidence.committedAt, evidence.signature, digest, key)
            if (evidence.committedAt.isAfter(now.plusSeconds(5))) throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
            store.markInvalidNonceCleanupStep(current.familyJkt, current.epochId, step)
        }
    }

    private fun validateReferences(refs: List<StatusReference>, validUntil: Instant) {
        if (refs.size != CanonicalAttestationProfile.batchSize || refs.map(StatusReference::ordinal) != (0 until CanonicalAttestationProfile.batchSize).toList() ||
            refs.map { it.uri to it.index }.distinct().size != refs.size || refs.any { it.validUntil != validUntil ||
                !CanonicalAttestationProfile.statusUriMatches(CanonicalAttestationProfile.poaStatusUriTemplate, runId, it.uri) ||
                it.index !in 0..16383 }) {
            throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
        }
    }

    private fun responseBody(credentials: List<ExactBytes>, receipt: String): ByteArray {
        val rows = JSON.createArrayNode(); credentials.forEach { rows.add(JSON.createObjectNode().put("credential", B64.encodeToString(it.bytes()))) }
        return Jcs.encode(JSON.createObjectNode().set("credentials", rows).put("retirement_authorization_receipt", receipt))
    }

    private fun targetKeySetDigest(keys: List<PublicJwk>): String {
        val rows = JSON.createArrayNode(); keys.forEachIndexed { ordinal, key -> rows.add(JSON.createObjectNode().put("credential_ordinal", ordinal).put("rfc7638_jkt", key.thumbprint())) }
        return sha256Hex(Jcs.encode(JSON.createObjectNode().put("domain", CanonicalAttestationProfile.targetKeySetDomain).set("keys", rows)))
    }

    private fun bindingDigest(grant: VerifiedGrant, keys: List<PublicJwk>): String {
        val rows = JSON.createArrayNode(); keys.forEach { rows.add(it.node()) }
        return sha256Hex(Jcs.encode(JSON.createObjectNode().put("derivation_grant_jti", grant.jti)
            .put("ordered_target_key_set_sha256", grant.keySetDigest).put("profile_id", CanonicalAttestationProfile.profileId)
            .put("run_id", runId).set("ordered_target_public_keys", rows)))
    }

    private fun associationDigest(value: StatusAssociation): String {
        val refs = JSON.createArrayNode(); value.references.forEach { refs.add(JSON.createObjectNode().put("credential_ordinal", it.ordinal)
            .put("credential_valid_until", it.validUntil.epochSecond).put("list_uri", it.uri).put("status_index", it.index)) }
        val node = JSON.createObjectNode().put("association_id", value.associationId).put("created_at", value.createdAt.epochSecond)
            .put("expires_at", value.expiresAt.epochSecond).put("wia_status_exp", value.wia.expiresAt.epochSecond)
            .put("wia_status_index", value.wia.index).put("wia_status_uri", value.wia.uri)
            .put("ka_status_exp", value.ka.expiresAt.epochSecond)
            .put("ka_status_index", value.ka.index).put("ka_status_uri", value.ka.uri).put("profile_id", value.profileId)
            .put("run_id", value.runId).set("proof_of_age_status_references", refs)
        return sha256Hex(Jcs.encode(node))
    }

    private fun statusCommitDigest(associationDigest: String, retirementReceipt: String): String = sha256Hex(Jcs.encode(
        JSON.createObjectNode().put("association_sha256", associationDigest)
            .put("retirement_authorization_receipt", retirementReceipt)))

    private fun retirementDigest(command: RetirementCommand): String {
        val refs = JSON.createArrayNode(); command.references.forEach { refs.add(JSON.createObjectNode().put("credential_ordinal", it.ordinal)
            .put("list_uri", it.uri).put("status_index", it.index)) }
        return sha256Hex(Jcs.encode(JSON.createObjectNode().put("generation_id", command.generationId)
            .put("profile_id", CanonicalAttestationProfile.profileId).put("run_id", command.runId).set("ordered_30_status_references", refs).put("target_status", "INVALID")))
    }

    private fun terminalizationDigest(command: EpochTerminalizationCommand): String = sha256Hex(Jcs.encode(JSON.createObjectNode()
        .put("access_token_jti", command.accessTokenJti).put("epoch_id", command.epochId)
        .put("grant_jti", command.grantJti).put("ka_sha256", command.kaDigest).put("profile_id", command.profileId)
        .put("run_id", command.runId).put("wia_sha256", command.wiaDigest)))

    private fun validateUpstreamStatus(value: UpstreamStatus, kind: String, now: Instant) {
        val template = if (kind == "wia") CanonicalAttestationProfile.wiaStatusUriTemplate
            else throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
        if (!CanonicalAttestationProfile.statusUriMatches(template, runId, value.uri) ||
            value.index !in 0..16383 ||
            value.expiresAt != expectedStatusReferenceExpiry ||
            !value.expiresAt.isAfter(now.plusSeconds(CanonicalAttestationProfile.preferredStatusPeriod)) ||
            !value.expiresAt.isAfter(teardown)) {
            throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
        }
    }

    private fun containsProhibitedAssociationMember(node: tools.jackson.databind.JsonNode): Boolean {
        val forbidden = setOf("person_identifier", "pid_credential_reference", "derivation_reference")
        if (node.isObject && node.propertyNames().any { it in forbidden }) return true
        return when {
            node.isObject -> node.propertyNames().any { containsProhibitedAssociationMember(node[it]) }
            node.isArray -> (0 until node.size()).any { containsProhibitedAssociationMember(node[it]) }
            else -> false
        }
    }

    internal fun verifyEvidence(presentedDigest: String, committedAt: Instant, signature: ExactBytes, expectedDigest: String, key: PublicKey) {
        if (presentedDigest != expectedDigest || committedAt.isAfter(clock.instant().plusSeconds(5))) {
            throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
        }
        val ecKey = requireP256PublicKey(key, FailureReason.WRONG_KEY)
        val signatureBytes = signature.bytes()
        if (!hasValidP256LowSRange(signatureBytes)) throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
        val verified = try {
            val verifier = Signature.getInstance("SHA256withECDSAinP1363Format")
            verifier.initVerify(ecKey)
            verifier.update(expectedDigest.toByteArray(StandardCharsets.US_ASCII))
            verifier.verify(signatureBytes)
        } catch (_: GeneralSecurityException) {
            throw ProtocolFailure(FailureReason.WRONG_KEY)
        }
        if (!verified) throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
    }

    private fun requireLive() { if (!clock.instant().isBefore(teardown)) throw ProtocolFailure(FailureReason.TERMINAL_GONE) }
    private fun isB64(value: String, bytes: Int): Boolean = try { decodeBase64Url(value).size == bytes } catch (_: ProtocolFailure) { false }

    companion object {
        private val KA_SIGNATURE_ALGORITHMS = setOf("ES256", "ES384", "ES512")
    }
}
