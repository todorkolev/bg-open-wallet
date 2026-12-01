package bg.openwallet.adapters.identityproofing

import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.time.Duration
import java.time.Instant
import java.time.format.DateTimeFormatter
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** Synthetic-only implementation of the CTR-004/CTR-029 logical boundary. */
class SyntheticIdentityProofingAdapter(
    private val clock: () -> Instant,
    private val providerIdentity: ProviderIdentity,
    private val providerVerificationKey: PublicKey,
    private val resultSigningKey: PrivateKey,
    val resultSigningKeyId: String,
    private val remediationAuthenticator: RemediationAuthenticator,
    private val maxEntries: Int = DEFAULT_MAX_ENTRIES,
) {
    private val store = BoundedTransactionStore(clock, maxEntries = maxEntries)

    init {
        require(providerIdentity.providerId == "SYN-PROVIDER-LOCAL")
        require(providerIdentity.providerVersion == "1.0.0")
        require(providerIdentity.sourceReference.matches(SYN_REFERENCE))
        require(providerIdentity.signingKeyId.matches(SYN_REFERENCE))
        require(resultSigningKeyId.matches(SYN_REFERENCE))
    }

    fun normalize(request: ProofingRequest, callback: ProviderCallback): AdapterDecision {
        if (!request.isAdmissible(clock())) return AdapterDecision.refused(Failure.REQUEST_INVALID)
        if (!callback.verify(providerVerificationKey)) return AdapterDecision.refused(Failure.SIGNATURE_INVALID)

        val bindingMatches = callback.routeId == request.routeId &&
            callback.providerId == request.providerId && callback.providerId == providerIdentity.providerId &&
            callback.providerVersion == request.providerVersion &&
            callback.providerVersion == providerIdentity.providerVersion &&
            callback.profileId == request.profileId &&
            callback.purpose == request.purpose &&
            callback.audience == request.audience &&
            callback.oauthState == request.oauthState &&
            callback.nonce == request.nonce &&
            callback.issuerTransactionId == request.issuerTransactionId &&
            callback.proofingTransactionId == request.proofingTransactionId &&
            callback.opaqueSubjectReference == request.opaqueSubjectReference &&
            callback.issuedAt == request.issuedAt &&
            callback.expiresAt == request.expiresAt &&
            callback.sourceReference == providerIdentity.sourceReference &&
            callback.signingKeyId == providerIdentity.signingKeyId
        if (!bindingMatches) return AdapterDecision.refused(Failure.BINDING_MISMATCH)
        return store.recordOutcome(
            callback.proofingTransactionId, callback.digest(), callback.expiresAt,
            remediationRequested = callback.outcome == ProviderOutcome.REMEDIATION_REQUIRED &&
                callback.assuranceClaim == ASSURANCE,
        ) { normalizeBoundCallback(callback) }
    }

    private fun normalizeBoundCallback(callback: ProviderCallback): AdapterDecision {
        if (!callback.hasSyntheticReferences()) return AdapterDecision.refused(Failure.PROVENANCE_INVALID)
        if (callback.assuranceClaim != ASSURANCE) return AdapterDecision.refused(Failure.PROVENANCE_INVALID)
        if (!callback.complete || !callback.livenessPassed || !callback.devicePassed || !callback.evidencePassed) {
            return AdapterDecision.refused(Failure.EVIDENCE_FAILED)
        }
        if (callback.outcome != ProviderOutcome.VERIFIED) {
            return AdapterDecision.refused(Failure.NON_SUCCESS_OUTCOME)
        }

        val bindingDigest = sha256Hex(Jcs.encode(callback.bindingDocument()))
        val evidenceDigest = sha256Hex(
            Jcs.encode(
                linkedMapOf(
                    "evidence_reference" to callback.opaqueEvidenceReference,
                    "signing_key_id" to callback.signingKeyId,
                    "source_reference" to callback.sourceReference,
                ),
            ),
        )
        val unsigned = NormalizedProofingResult(
            routeId = callback.routeId,
            providerId = callback.providerId,
            providerVersion = callback.providerVersion,
            profileId = callback.profileId,
            purpose = callback.purpose,
            audience = callback.audience,
            oauthState = callback.oauthState,
            nonce = callback.nonce,
            issuerTransactionId = callback.issuerTransactionId,
            proofingTransactionId = callback.proofingTransactionId,
            issuedAt = callback.issuedAt,
            expiresAt = callback.expiresAt,
            opaqueSubjectReference = callback.opaqueSubjectReference,
            opaqueEvidenceReference = callback.opaqueEvidenceReference,
            sourceReference = callback.sourceReference,
            providerSigningKeyId = callback.signingKeyId,
            resultSigningKeyId = resultSigningKeyId,
            assuranceClaim = ASSURANCE,
            bindingDigest = bindingDigest,
            evidenceDigest = evidenceDigest,
            signature = ByteArray(0),
        )
        val result = unsigned.copy(signature = sign(resultSigningKey, Jcs.encode(unsigned.signingDocument())))
        return AdapterDecision.accepted(result)
    }

    fun requestRemediation(request: RemediationRequest): RemediationDecision {
        if (!request.actorReference.matches(SYN_REFERENCE) || request.proof.isEmpty()) {
            return RemediationDecision.refused()
        }
        if (!remediationAuthenticator.authenticate(request.actorReference, request.proof)) {
            return RemediationDecision.refused()
        }
        val admittedAudit = store.recordRemediationAttempt(request.proofingTransactionId, request.actorReference) { recordedAt ->
            RemediationAudit(
                eventDigest = sha256Hex(
                    Jcs.encode(
                        linkedMapOf(
                            "actor_reference" to request.actorReference,
                            "proofing_transaction_id" to request.proofingTransactionId,
                            "recorded_at" to iso(recordedAt),
                        ),
                    ),
                ),
                recordedAt = recordedAt,
            )
        } ?: return RemediationDecision.refused()
        return RemediationDecision.pending(admittedAudit.eventDigest)
    }

    /** Promotion-only hazards are absent: these methods have no collaborator to call. */
    fun invokeRealProvider(@Suppress("UNUSED_PARAMETER") request: Any?): AdapterDecision =
        AdapterDecision.refused(Failure.ROUTE_DISABLED)

    fun invokeEAuthentication(@Suppress("UNUSED_PARAMETER") request: Any?): AdapterDecision =
        AdapterDecision.refused(Failure.ROUTE_DISABLED)

    fun invokeLoaHigh(@Suppress("UNUSED_PARAMETER") request: Any?): AdapterDecision =
        AdapterDecision.refused(Failure.ROUTE_DISABLED)

    /** ADP-MATCH is disabled by construction and has no engine, queue, store or remediation dependency. */
    fun invokeMatching(@Suppress("UNUSED_PARAMETER") request: Any?): AdapterDecision =
        AdapterDecision.refused(Failure.ROUTE_DISABLED)

    fun transactionCount(): Int = store.transactionCount()

    fun remediationAudit(proofingTransactionId: String): List<RemediationAudit> =
        store.audit(proofingTransactionId)

    fun purgeExpired(): Int = store.purgeExpired()

    companion object {
        const val PROFILE = "synthetic-proofing-v1"
        const val ASSURANCE = "SYNTHETIC_ONLY"
        const val ROUTE = "SYNTHETIC_LOCAL"
        const val PURPOSE = "PID_ISSUANCE"
        const val AUDIENCE = "SVC-PID"
        const val DEFAULT_MAX_ENTRIES = 4096
        internal val OPAQUE_22 = Regex("^[A-Za-z0-9_-]{22}$")
        internal val OPAQUE_43 = Regex("^[A-Za-z0-9_-]{43}$")
        internal val SYN_REFERENCE = Regex("^SYN-[A-Za-z0-9_-]{18,64}$")
    }
}

enum class ProviderOutcome {
    VERIFIED,
    CANCELLED,
    FAILED,
    AMBIGUOUS,
    DOWNGRADED,
    EXPIRED,
    REMEDIATION_REQUIRED,
}

enum class Failure {
    REQUEST_INVALID,
    SIGNATURE_INVALID,
    REPLAY,
    BINDING_MISMATCH,
    PROVENANCE_INVALID,
    EVIDENCE_FAILED,
    NON_SUCCESS_OUTCOME,
    ROUTE_DISABLED,
}

data class ProviderIdentity(
    val providerId: String,
    val providerVersion: String,
    val sourceReference: String,
    val signingKeyId: String,
)

data class ContractBinding(
    val canonicalContractRowSha256: String = "6835662101c1c4e15bf2390b3861731a348ad764b8f199def525efe92d00588a",
    val canonicalInputSetDigest: String = "eefb8164806a8fe56e4e7718aab84add8bd205ad31bdaf1c99381b2317782262",
    val executionOverlay: String = "SYNTHETIC_E2E_V1",
    val profileId: String = "onboarding-synthetic-v1",
    val profileSha256: String = "544d0e8848e30a2e307f51e970a16cc2a026793394d226d49929e833f3837e01",
    val requestId: String,
    val runId: String,
    val sourceBaseCommit: String = "e448f7a8d6435cc9f47d1c76b99217632a439a9e",
) {
    fun isValid(): Boolean = canonicalContractRowSha256 == "6835662101c1c4e15bf2390b3861731a348ad764b8f199def525efe92d00588a" &&
        canonicalInputSetDigest == "eefb8164806a8fe56e4e7718aab84add8bd205ad31bdaf1c99381b2317782262" &&
        executionOverlay == "SYNTHETIC_E2E_V1" && profileId == "onboarding-synthetic-v1" &&
        profileSha256 == "544d0e8848e30a2e307f51e970a16cc2a026793394d226d49929e833f3837e01" &&
        requestId.matches(SyntheticIdentityProofingAdapter.OPAQUE_22) &&
        runId.matches(SyntheticIdentityProofingAdapter.OPAQUE_22) &&
        sourceBaseCommit == "e448f7a8d6435cc9f47d1c76b99217632a439a9e"
}

data class ProofingRequest(
    val binding: ContractBinding,
    val messageId: String,
    val routeId: String,
    val providerId: String,
    val providerVersion: String,
    val profileId: String,
    val purpose: String,
    val audience: String,
    val oauthState: String,
    val nonce: String,
    val issuerTransactionId: String,
    val proofingTransactionId: String,
    val opaqueSubjectReference: String,
    val issuedAt: Instant,
    val expiresAt: Instant,
) {
    fun isAdmissible(now: Instant): Boolean = binding.isValid() &&
        messageId.matches(SyntheticIdentityProofingAdapter.OPAQUE_22) &&
        routeId == SyntheticIdentityProofingAdapter.ROUTE &&
        providerId == "SYN-PROVIDER-LOCAL" && providerVersion == "1.0.0" &&
        profileId == SyntheticIdentityProofingAdapter.PROFILE &&
        purpose == SyntheticIdentityProofingAdapter.PURPOSE && audience == SyntheticIdentityProofingAdapter.AUDIENCE &&
        oauthState.matches(SyntheticIdentityProofingAdapter.OPAQUE_43) &&
        nonce.matches(SyntheticIdentityProofingAdapter.OPAQUE_43) &&
        issuerTransactionId.matches(SyntheticIdentityProofingAdapter.OPAQUE_22) &&
        proofingTransactionId.matches(SyntheticIdentityProofingAdapter.OPAQUE_22) &&
        opaqueSubjectReference.matches(SyntheticIdentityProofingAdapter.SYN_REFERENCE) &&
        !issuedAt.isAfter(now) && issuedAt.isBefore(expiresAt) && now.isBefore(expiresAt) &&
        Duration.between(issuedAt, expiresAt) <= Duration.ofMinutes(15)

    fun contractDocument(): Map<String, Any> = commonEnvelope(
        binding = binding,
        messageId = messageId,
        messageType = "proofing_request",
        operation = "REQUEST_IDENTITY_PROOFING",
        payload = linkedMapOf(
            "assurance_claim" to SyntheticIdentityProofingAdapter.ASSURANCE,
            "audience" to audience,
            "expires_at" to iso(expiresAt),
            "issuer_transaction_id" to issuerTransactionId,
            "oauth_state" to oauthState,
            "opaque_subject_reference" to opaqueSubjectReference,
            "profile_id" to profileId,
            "proofing_transaction_id" to proofingTransactionId,
            "purpose" to purpose,
        ),
    )
}

data class ProviderCallback(
    val routeId: String,
    val providerId: String,
    val providerVersion: String,
    val profileId: String,
    val purpose: String,
    val audience: String,
    val oauthState: String,
    val nonce: String,
    val issuerTransactionId: String,
    val proofingTransactionId: String,
    val opaqueSubjectReference: String,
    val opaqueEvidenceReference: String,
    val sourceReference: String,
    val signingKeyId: String,
    val issuedAt: Instant,
    val expiresAt: Instant,
    val outcome: ProviderOutcome,
    val assuranceClaim: String,
    val complete: Boolean,
    val livenessPassed: Boolean,
    val devicePassed: Boolean,
    val evidencePassed: Boolean,
    val signature: ByteArray,
) {
    fun verify(key: PublicKey): Boolean = verify(key, Jcs.encode(signingDocument()), signature)

    fun digest(): String = sha256Hex(Jcs.encode(signingDocument()))

    fun hasSyntheticReferences(): Boolean = opaqueSubjectReference.matches(SyntheticIdentityProofingAdapter.SYN_REFERENCE) &&
        opaqueEvidenceReference.matches(SyntheticIdentityProofingAdapter.SYN_REFERENCE) &&
        sourceReference.matches(SyntheticIdentityProofingAdapter.SYN_REFERENCE) &&
        signingKeyId.matches(SyntheticIdentityProofingAdapter.SYN_REFERENCE)

    fun bindingDocument(): Map<String, Any> = linkedMapOf(
        "audience" to audience,
        "expires_at" to iso(expiresAt),
        "issued_at" to iso(issuedAt),
        "issuer_transaction_id" to issuerTransactionId,
        "nonce" to nonce,
        "oauth_state" to oauthState,
        "opaque_subject_reference" to opaqueSubjectReference,
        "profile_id" to profileId,
        "proofing_transaction_id" to proofingTransactionId,
        "provider_id" to providerId,
        "provider_version" to providerVersion,
        "purpose" to purpose,
        "route_id" to routeId,
    )

    fun signingDocument(): Map<String, Any> = linkedMapOf(
        "assurance_claim" to assuranceClaim,
        "binding" to bindingDocument(),
        "complete" to complete,
        "device_passed" to devicePassed,
        "evidence_passed" to evidencePassed,
        "evidence_reference" to opaqueEvidenceReference,
        "liveness_passed" to livenessPassed,
        "outcome" to outcome.name,
        "signing_key_id" to signingKeyId,
        "source_reference" to sourceReference,
    )
}

data class NormalizedProofingResult(
    val routeId: String,
    val providerId: String,
    val providerVersion: String,
    val profileId: String,
    val purpose: String,
    val audience: String,
    val oauthState: String,
    val nonce: String,
    val issuerTransactionId: String,
    val proofingTransactionId: String,
    val issuedAt: Instant,
    val expiresAt: Instant,
    val opaqueSubjectReference: String,
    val opaqueEvidenceReference: String,
    val sourceReference: String,
    val providerSigningKeyId: String,
    val resultSigningKeyId: String,
    val assuranceClaim: String,
    val bindingDigest: String,
    val evidenceDigest: String,
    val signature: ByteArray,
) {
    fun signingDocument(): Map<String, Any> = linkedMapOf(
        "assurance_claim" to assuranceClaim,
        "audience" to audience,
        "binding_digest" to bindingDigest,
        "evidence_digest" to evidenceDigest,
        "evidence_reference" to opaqueEvidenceReference,
        "expires_at" to iso(expiresAt),
        "issued_at" to iso(issuedAt),
        "issuer_transaction_id" to issuerTransactionId,
        "nonce" to nonce,
        "oauth_state" to oauthState,
        "profile_id" to profileId,
        "proofing_transaction_id" to proofingTransactionId,
        "provider_id" to providerId,
        "provider_signing_key_id" to providerSigningKeyId,
        "provider_version" to providerVersion,
        "purpose" to purpose,
        "result_signing_key_id" to resultSigningKeyId,
        "route_id" to routeId,
        "source_reference" to sourceReference,
        "subject_reference" to opaqueSubjectReference,
    )

    fun verify(key: PublicKey): Boolean = verify(key, Jcs.encode(signingDocument()), signature)

    fun contractDocument(request: ProofingRequest): Map<String, Any> = commonEnvelope(
        binding = request.binding,
        messageId = request.messageId,
        messageType = "proofing_outcome",
        operation = "RETURN_IDENTITY_PROOFING_OUTCOME",
        payload = linkedMapOf(
            "assurance_claim" to assuranceClaim,
            "binding_digest" to bindingDigest,
            "evidence_digest" to evidenceDigest,
            "outcome" to "VERIFIED",
            "proofing_transaction_id" to proofingTransactionId,
            "reason_code" to "SYNTHETIC_VERIFIED",
        ),
    )
}

data class AdapterDecision(
    val accepted: Boolean,
    val failure: Failure?,
    val result: NormalizedProofingResult?,
) {
    companion object {
        fun refused(failure: Failure) = AdapterDecision(false, failure, null)
        fun accepted(result: NormalizedProofingResult) = AdapterDecision(true, null, result)
    }
}

data class RemediationRequest(
    val proofingTransactionId: String,
    val actorReference: String,
    val proof: ByteArray,
)

data class RemediationDecision(
    val admitted: Boolean,
    val issuanceSuccess: Boolean,
    val auditDigest: String?,
) {
    companion object {
        fun refused() = RemediationDecision(false, false, null)
        fun pending(auditDigest: String) = RemediationDecision(true, false, auditDigest)
    }
}

data class RemediationAudit(val eventDigest: String, val recordedAt: Instant)

fun interface RemediationAuthenticator {
    fun authenticate(actorReference: String, proof: ByteArray): Boolean
}

internal class BoundedTransactionStore(
    private val clock: () -> Instant,
    /** Internal interleaving seam; the production adapter always uses the no-op default. */
    private val afterRemediationLimitCheck: (Any) -> Unit = {},
    private val maxEntries: Int = SyntheticIdentityProofingAdapter.DEFAULT_MAX_ENTRIES,
) {
    init {
        require(maxEntries > 0) { "maxEntries must be positive" }
    }

    private data class Stored(
        val callbackDigest: String,
        val expiresAt: Instant,
        val outcome: AdapterDecision,
        val remediationEligible: Boolean,
        val attempts: MutableMap<String, MutableList<Instant>> = mutableMapOf(),
        val audit: MutableList<RemediationAudit> = mutableListOf(),
    )

    private val records = ConcurrentHashMap<String, Stored>()
    private val capacityLock = Any()

    fun recordOutcome(
        id: String,
        callbackDigest: String,
        expiresAt: Instant,
        remediationRequested: Boolean,
        resolveOutcome: () -> AdapterDecision,
    ): AdapterDecision {
        synchronized(capacityLock) {
            if (!records.containsKey(id) && records.size >= maxEntries) {
                purgeExpired()
                if (records.size >= maxEntries) {
                    return AdapterDecision.refused(Failure.REQUEST_INVALID)
                }
            }
            var decision = AdapterDecision.refused(Failure.REPLAY)
            records.compute(id) { _, existing ->
                if (existing != null) return@compute existing
                decision = AdapterDecision.refused(Failure.REQUEST_INVALID)
                if (!clock().isBefore(expiresAt)) return@compute null
                val outcome = resolveOutcome()
                if (!clock().isBefore(expiresAt)) return@compute null
                decision = outcome
                Stored(callbackDigest, expiresAt, outcome,
                    remediationRequested && outcome.failure == Failure.NON_SUCCESS_OUTCOME)
            }
            return decision
        }
    }

    fun recordRemediationAttempt(
        id: String,
        actor: String,
        buildAudit: (Instant) -> RemediationAudit,
    ): RemediationAudit? {
        var admittedAudit: RemediationAudit? = null
        records.computeIfPresent(id) { _, value ->
            synchronized(value) {
                val now = clock()
                if (!value.remediationEligible || !now.isBefore(value.expiresAt)) return@computeIfPresent value
                val attempts = value.attempts.getOrPut(actor) { mutableListOf() }
                attempts.removeIf { !now.isBefore(it.plus(Duration.ofMinutes(15))) }
                if (attempts.size >= 3) return@computeIfPresent value
                afterRemediationLimitCheck(value)
                val audit = buildAudit(now)
                attempts += now
                value.audit += audit
                admittedAudit = audit
                value
            }
        }
        return admittedAudit
    }

    fun recordRemediationAttempt(id: String, actor: String, audit: RemediationAudit): Boolean {
        var admitted = false
        records.computeIfPresent(id) { _, value ->
            synchronized(value) {
                val now = clock()
                if (!value.remediationEligible || !now.isBefore(value.expiresAt) || !audit.recordedAt.isBefore(value.expiresAt)) {
                    return@computeIfPresent value
                }
                val attempts = value.attempts.getOrPut(actor) { mutableListOf() }
                attempts.removeIf { !now.isBefore(it.plus(Duration.ofMinutes(15))) }
                if (attempts.size >= 3) return@computeIfPresent value
                afterRemediationLimitCheck(value)
                attempts += now
                value.audit += audit
                admitted = true
                value
            }
        }
        return admitted
    }

    fun audit(id: String): List<RemediationAudit> {
        val stored = records[id] ?: return emptyList()
        return synchronized(stored) { stored.audit.toList() }
    }

    fun transactionCount(): Int = records.size

    fun purgeExpired(): Int {
        val now = clock()
        var removed = 0
        records.entries.removeIf { entry ->
            if (!now.isBefore(entry.value.expiresAt) && records.remove(entry.key, entry.value)) {
                removed += 1
                true
            } else {
                false
            }
        }
        return removed
    }
}

internal data class SyntheticProofingHarness(
    val adapter: SyntheticIdentityProofingAdapter,
    val provider: SyntheticProviderFixture,
    val resultVerificationKey: PublicKey,
    private val remediationSecret: ByteArray,
) {
    fun remediationProof(actorReference: String): ByteArray = remediationMac(remediationSecret, actorReference)

    companion object {
        fun create(
            authenticatorOverride: RemediationAuthenticator? = null,
            maxEntries: Int = SyntheticIdentityProofingAdapter.DEFAULT_MAX_ENTRIES,
            clock: () -> Instant,
        ): SyntheticProofingHarness {
            val providerKeys = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
            val resultKeys = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
            val remediationSecret = randomKeyMaterial()
            val identity = ProviderIdentity(
                providerId = "SYN-PROVIDER-LOCAL",
                providerVersion = "1.0.0",
                sourceReference = "SYN-SOURCE-LOCAL-00001",
                signingKeyId = keyId("SYN-PROVIDER-KEY-", providerKeys),
            )
            val defaultAuthenticator = RemediationAuthenticator { actor, proof ->
                MessageDigest.isEqual(remediationMac(remediationSecret, actor), proof)
            }
            val adapter = SyntheticIdentityProofingAdapter(
                clock = clock,
                providerIdentity = identity,
                providerVerificationKey = providerKeys.public,
                resultSigningKey = resultKeys.private,
                resultSigningKeyId = keyId("SYN-RESULT-KEY-", resultKeys),
                remediationAuthenticator = authenticatorOverride ?: defaultAuthenticator,
                maxEntries = maxEntries,
            )
            return SyntheticProofingHarness(
                adapter = adapter,
                provider = SyntheticProviderFixture(identity, providerKeys.private),
                resultVerificationKey = resultKeys.public,
                remediationSecret = remediationSecret,
            )
        }
    }
}

internal class SyntheticProviderFixture(
    private val identity: ProviderIdentity,
    private val signingKey: PrivateKey,
) {
    fun callback(
        request: ProofingRequest,
        outcome: ProviderOutcome = ProviderOutcome.VERIFIED,
        routeId: String = request.routeId,
        providerId: String = request.providerId,
        providerVersion: String = request.providerVersion,
        profileId: String = request.profileId,
        purpose: String = request.purpose,
        audience: String = request.audience,
        oauthState: String = request.oauthState,
        nonce: String = request.nonce,
        issuerTransactionId: String = request.issuerTransactionId,
        proofingTransactionId: String = request.proofingTransactionId,
        opaqueSubjectReference: String = request.opaqueSubjectReference,
        opaqueEvidenceReference: String = "SYN-EVIDENCE-LOCAL-0001",
        sourceReference: String = identity.sourceReference,
        signingKeyId: String = identity.signingKeyId,
        issuedAt: Instant = request.issuedAt,
        expiresAt: Instant = request.expiresAt,
        assuranceClaim: String = SyntheticIdentityProofingAdapter.ASSURANCE,
        complete: Boolean = true,
        livenessPassed: Boolean = true,
        devicePassed: Boolean = true,
        evidencePassed: Boolean = true,
    ): ProviderCallback {
        val unsigned = ProviderCallback(
            routeId, providerId, providerVersion, profileId, purpose, audience, oauthState, nonce,
            issuerTransactionId, proofingTransactionId, opaqueSubjectReference, opaqueEvidenceReference,
            sourceReference, signingKeyId, issuedAt, expiresAt, outcome, assuranceClaim, complete,
            livenessPassed, devicePassed, evidencePassed, ByteArray(0),
        )
        return unsigned.copy(signature = sign(signingKey, Jcs.encode(unsigned.signingDocument())))
    }
}

private fun commonEnvelope(
    binding: ContractBinding,
    messageId: String,
    messageType: String,
    operation: String,
    payload: Map<String, Any>,
): Map<String, Any> = linkedMapOf(
    "binding" to linkedMapOf(
        "canonical_contract_row_sha256" to binding.canonicalContractRowSha256,
        "canonical_input_set_digest" to binding.canonicalInputSetDigest,
        "execution_overlay" to binding.executionOverlay,
        "profile_id" to binding.profileId,
        "profile_sha256" to binding.profileSha256,
        "request_id" to binding.requestId,
        "run_id" to binding.runId,
        "source_base_commit" to binding.sourceBaseCommit,
    ),
    "contract_id" to "CTR-004",
    "message_id" to messageId,
    "message_type" to messageType,
    "operation" to operation,
    "payload" to payload,
    "privacy_context" to linkedMapOf(
        "classification" to "D3",
        "identifier_scope" to "RUN_LOCAL",
        "telemetry" to "PROHIBITED",
    ),
    "production_claim" to false,
    "protocol_version" to "synthetic-proofing-v1",
    "schema_version" to "1.0.0",
)

/** RFC 8785-compatible serializer for this integer/string/boolean/null domain. */
object Jcs {
    fun encode(value: Any?): ByteArray = render(value).toByteArray(Charsets.UTF_8)

    private fun render(value: Any?): String = when (value) {
        null -> "null"
        is Boolean, is Byte, is Short, is Int, is Long -> value.toString()
        is String -> quote(value)
        is Map<*, *> -> value.entries
            .map { require(it.key is String); it.key as String to it.value }
            .sortedBy { it.first }
            .joinToString(separator = ",", prefix = "{", postfix = "}") { (key, item) ->
                "${quote(key)}:${render(item)}"
            }
        is Iterable<*> -> value.joinToString(separator = ",", prefix = "[", postfix = "]") { render(it) }
        else -> error("unsupported JCS value: ${value::class.qualifiedName}")
    }

    private fun quote(value: String): String = buildString {
        append('"')
        value.forEach { char ->
            when (char) {
                '"' -> append("\\\"")
                '\\' -> append("\\\\")
                '\b' -> append("\\b")
                '\u000C' -> append("\\f")
                '\n' -> append("\\n")
                '\r' -> append("\\r")
                '\t' -> append("\\t")
                else -> if (char.code < 0x20) append("\\u%04x".format(char.code)) else append(char)
            }
        }
        append('"')
    }
}

private fun sign(key: PrivateKey, bytes: ByteArray): ByteArray = Signature.getInstance("Ed25519").run {
    initSign(key)
    update(bytes)
    sign()
}

private fun verify(key: PublicKey, bytes: ByteArray, signature: ByteArray): Boolean = runCatching {
    Signature.getInstance("Ed25519").run {
        initVerify(key)
        update(bytes)
        verify(signature)
    }
}.getOrDefault(false)

private fun keyId(prefix: String, pair: KeyPair): String = prefix + sha256Hex(pair.public.encoded).take(20)

private fun randomKeyMaterial(): ByteArray = ByteArray(32).also(SecureRandom()::nextBytes)

private fun remediationMac(secret: ByteArray, actorReference: String): ByteArray = Mac.getInstance("HmacSHA256").run {
    init(SecretKeySpec(secret, "HmacSHA256"))
    doFinal(actorReference.toByteArray(Charsets.UTF_8))
}

private fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

fun sha256Hex(bytes: ByteArray): String = sha256(bytes).joinToString("") { "%02x".format(it) }

private fun iso(value: Instant): String = DateTimeFormatter.ISO_INSTANT.format(value)
