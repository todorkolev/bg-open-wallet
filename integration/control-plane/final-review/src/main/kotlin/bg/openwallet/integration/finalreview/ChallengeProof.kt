package bg.openwallet.integration.finalreview

import java.time.Duration
import java.time.Instant

/**
 * One verified `final-review-keyholder-challenge-proof-v1`.
 *
 * The private constructor means an instance is itself the evidence: it cannot
 * be built except by [Companion.verify] completing every rule.
 * [KeyholderChallengeVerifier.verify] is a delegating alias for the same
 * factory, not a second way in.
 */
class KeyholderChallengeProof private constructor(
    val scope: ReviewScope,
    val reviewerId: String,
    val keyId: String,
    val trustSetSha256: String,
    val nonceSha256: String,
    val reservedRunStart: Instant,
    val reservedExpiresAt: Instant,
    val issuedAt: Instant,
    val expiresAt: Instant,
    val verifiedAt: Instant,
    val sha256: String,
) {
    companion object {
        /**
         * The only way a proof object comes into existence.
         *
         * There is deliberately no factory that accepts already-computed field
         * values: every entry point starts from the exact stored octets, the
         * committed schema, the caller-pinned trust set and the reserved
         * horizon, so an unvalidated proof has no representation at all.
         */
        fun verify(
            proofBytes: ByteArray,
            schemaBytes: ByteArray,
            trustSet: FinalReviewerTrustSet,
            horizon: ReservedRunHorizon,
        ): KeyholderChallengeProof {
            // The stored octets are snapshotted and digested before any rule
            // reads them, so `sha256` below is provably the digest of the very
            // octets whose signature, horizon and nonce were checked.
            val octets = snapshotOf(proofBytes)
            val proofSha256 = Digests.sha256(octets)
            val schema = JsonSchema.parse(schemaBytes)
            require(
                schema.id == KeyholderChallengeVerifier.SCHEMA_ID,
                FinalReviewRejectionReason.WRONG_SCHEMA_SUPPLIED,
                "expected ${KeyholderChallengeVerifier.SCHEMA_ID}, got ${schema.id}",
            )
            val root = exactJcsObject(octets, schema, "final-review-keyholder-challenge-proof-v1")

            require(
                root.string("domain") == KeyholderChallengeVerifier.DOMAIN,
                FinalReviewRejectionReason.SCHEMA_VIOLATION,
                "domain is ${root.string("domain")}",
            )
            require(
                root.string("profile_id") == FinalReviewerTrustSet.PROFILE_ID,
                FinalReviewRejectionReason.WRONG_PROFILE,
                "profile_id is ${root.string("profile_id")}",
            )
            require(
                root.string("execution_overlay") == FinalReviewerTrustSet.EXECUTION_OVERLAY,
                FinalReviewRejectionReason.WRONG_OVERLAY,
                "execution_overlay is ${root.string("execution_overlay")}",
            )
            require(
                root.string("outcome") == KeyholderChallengeVerifier.OUTCOME,
                FinalReviewRejectionReason.WRONG_OUTCOME,
                "outcome is ${root.string("outcome")}, only ${KeyholderChallengeVerifier.OUTCOME} is a proof",
            )
            // DOD-007's three run-horizon binding members, read through the
            // list that names them rather than by three literals that could
            // drift from it.
            val (runIdField, reservedStartField, reservedEndField) =
                KeyholderChallengeVerifier.RUN_HORIZON_BINDING_FIELDS
            require(
                root.string(runIdField) == horizon.runId,
                FinalReviewRejectionReason.WRONG_RUN,
                "$runIdField ${root.string(runIdField)} is not the reserved ${horizon.runId}",
            )
            require(
                Digests.digestsMatch(root.string("final_reviewer_trust_set_sha256") ?: "", trustSet.sha256),
                FinalReviewRejectionReason.CALLER_PIN_MISMATCH,
                "the proof binds trust set ${root.string("final_reviewer_trust_set_sha256")}, " +
                    "the caller pinned ${trustSet.sha256}",
            )

            // The signed horizon fields are distinct from the proof's own expiry.
            val reservedRunStart = Rfc3339.parse(
                root.string(reservedStartField) ?: "",
                FinalReviewRejectionReason.RESERVED_HORIZON_MISMATCH,
                reservedStartField,
            )
            val reservedExpiresAt = Rfc3339.parse(
                root.string(reservedEndField) ?: "",
                FinalReviewRejectionReason.RESERVED_HORIZON_MISMATCH,
                reservedEndField,
            )
            require(
                reservedRunStart == horizon.runStart && reservedExpiresAt == horizon.expiresAt,
                FinalReviewRejectionReason.RESERVED_HORIZON_MISMATCH,
                "the proof binds [$reservedRunStart, $reservedExpiresAt], " +
                    "the reserved horizon is [${horizon.runStart}, ${horizon.expiresAt}]",
            )

            val scopeName = root.string("review_scope") ?: ""
            val scope = ReviewScope.entries.firstOrNull { it.name == scopeName }
                ?: refuse(FinalReviewRejectionReason.WRONG_SCOPE_SET, "unknown review_scope $scopeName")
            val row = trustSet.row(scope)
            require(
                root.string("reviewer_id") == row.reviewerId,
                FinalReviewRejectionReason.WRONG_SCOPE_ROW,
                "reviewer_id ${root.string("reviewer_id")} is not the $scope row ${row.reviewerId}",
            )
            require(
                Digests.digestsMatch(root.string("key_id") ?: "", row.keyId),
                FinalReviewRejectionReason.WRONG_SCOPE_ROW,
                "key_id ${root.string("key_id")} is not the $scope row key ${row.keyId}",
            )

            val nonce = root.string("nonce") ?: ""
            val nonceOctets = Base64Url.decodeOrNull(nonce)?.takeIf { it.size == KeyholderChallengeVerifier.NONCE_OCTETS }
                ?: refuse(
                    FinalReviewRejectionReason.NONCE_NOT_ONE_USE,
                    "nonce is not ${KeyholderChallengeVerifier.NONCE_OCTETS} unpadded base64url octets",
                )

            val issuedAt = Rfc3339.parse(
                root.string("issued_at") ?: "",
                FinalReviewRejectionReason.PROOF_INTERVAL,
                "issued_at",
            )
            val expiresAt = Rfc3339.parse(
                root.string("expires_at") ?: "",
                FinalReviewRejectionReason.PROOF_INTERVAL,
                "expires_at",
            )
            require(
                Duration.between(issuedAt, expiresAt) == KeyholderChallengeVerifier.PROOF_WINDOW,
                FinalReviewRejectionReason.PROOF_INTERVAL,
                "the proof window is ${Duration.between(issuedAt, expiresAt)}, canon fixes ${KeyholderChallengeVerifier.PROOF_WINDOW}",
            )
            require(
                expiresAt != reservedRunStart && expiresAt != reservedExpiresAt,
                FinalReviewRejectionReason.PROOF_INTERVAL,
                "proof expires_at $expiresAt is not distinct from the signed run horizon",
            )
            require(
                !issuedAt.isBefore(row.validFrom),
                FinalReviewRejectionReason.PROOF_OUTSIDE_ROW_VALIDITY,
                "issued_at $issuedAt is before the $scope row valid_from ${row.validFrom}",
            )
            require(
                !expiresAt.isAfter(row.validUntil),
                FinalReviewRejectionReason.PROOF_OUTSIDE_ROW_VALIDITY,
                "expires_at $expiresAt is after the $scope row exclusive valid_until ${row.validUntil}",
            )

            val verifiedAt = Rfc3339.parse(
                root.string("verified_at") ?: "",
                FinalReviewRejectionReason.VERIFIED_AT_ORDER,
                "verified_at",
            )
            require(
                !verifiedAt.isBefore(issuedAt) && verifiedAt.isBefore(expiresAt),
                FinalReviewRejectionReason.VERIFIED_AT_ORDER,
                "verified_at $verifiedAt is outside [$issuedAt, $expiresAt)",
            )
            require(
                row.covers(verifiedAt),
                FinalReviewRejectionReason.PROOF_OUTSIDE_ROW_VALIDITY,
                "verified_at $verifiedAt is outside the $scope row validity",
            )

            val projection = KeyholderChallengeVerifier.signedProjection(root)
            val signature = Base64Url.decodeOrNull(root.string("signature_b64") ?: "")
                ?.takeIf { it.size == ReviewerPublicKey.SIGNATURE_OCTETS }
                ?: refuse(
                    FinalReviewRejectionReason.SIGNATURE_DOES_NOT_VERIFY,
                    "signature_b64 is not ${ReviewerPublicKey.SIGNATURE_OCTETS} unpadded base64url octets",
                )
            require(
                row.publicKey.verifies(projection, signature),
                FinalReviewRejectionReason.SIGNATURE_DOES_NOT_VERIFY,
                "the $scope row public key does not verify the signed projection",
            )

            return KeyholderChallengeProof(
                scope = scope,
                reviewerId = row.reviewerId,
                keyId = row.keyId,
                trustSetSha256 = trustSet.sha256,
                nonceSha256 = Digests.sha256(nonceOctets),
                reservedRunStart = reservedRunStart,
                reservedExpiresAt = reservedExpiresAt,
                issuedAt = issuedAt,
                expiresAt = expiresAt,
                verifiedAt = verifiedAt,
                sha256 = proofSha256,
            )
        }
    }
}

/**
 * The offline verifier for the exact one-use keyholder challenge proof that
 * `.50` requires before it may bootstrap-sign or activate a run.
 *
 * Nothing here starts a service, resolves a run-scoped identity or calls the
 * typed `OPS-KEYS` broker. Every input is caller-supplied octets and every key
 * is an external out-of-run Ed25519 public key resolved only from the
 * caller-pinned trust set.
 */
object KeyholderChallengeVerifier {
    const val SCHEMA_ID = "urn:bgow:generated:final-review-keyholder-challenge-proof-v1:1"
    const val DOMAIN = "BGOW_FINAL_REVIEW_KEYHOLDER_CHALLENGE_V1"
    const val OUTCOME = "PASS"
    const val NONCE_OCTETS = 32

    /**
     * `baseline/test-profiles/onboarding-synthetic-v1.yaml`, `expires_at_rule`:
     * exactly `issued_at` plus 300 seconds.
     */
    val PROOF_WINDOW: Duration = Duration.ofSeconds(300)

    /**
     * `signed_projection_exact_fields`: the first fourteen members, through the
     * proof's own `expires_at`. `signature_b64`, `verified_at` and `outcome`
     * are deliberately outside the signed projection.
     */
    val SIGNED_PROJECTION_FIELDS: List<String> = frozenList(
        listOf(
            "schema_version", "domain", "profile_id", "execution_overlay", "run_id",
            "reserved_run_start", "reserved_expires_at", "final_reviewer_trust_set_sha256",
            "review_scope", "reviewer_id", "key_id", "nonce", "issued_at", "expires_at",
        ),
    )

    /**
     * `docs/delivery/quality-gates.md`, DOD-007: the three signed-projection
     * members that bind a proof to the reserved run identity and horizon, which
     * the gate states separately from the proof's own `expires_at`.
     *
     * [KeyholderChallengeProof.Companion.verify] reads exactly these three
     * members through this list and compares them with the caller's
     * [ReservedRunHorizon], so the list is the code path rather than a
     * restatement of it, and `CanonOracleTest` binds it to the gate text by
     * equality.
     */
    val RUN_HORIZON_BINDING_FIELDS: List<String> = frozenList(
        listOf("run_id", "reserved_run_start", "reserved_expires_at"),
    )

    /**
     * @param proofBytes the exact stored JCS proof octets
     * @param schemaBytes the committed generated schema for this artefact
     * @param trustSet the already caller-pinned trust set; the proof's own
     *   `final_reviewer_trust_set_sha256` is checked against it and never used
     *   as the anchor itself
     * @param horizon the reserved run identity and horizon
     */
    fun verify(
        proofBytes: ByteArray,
        schemaBytes: ByteArray,
        trustSet: FinalReviewerTrustSet,
        horizon: ReservedRunHorizon,
    ): KeyholderChallengeProof = KeyholderChallengeProof.verify(proofBytes, schemaBytes, trustSet, horizon)

    /**
     * The exact octets a keyholder signs.
     *
     * Building the projection from the proof's own parsed members, and
     * requiring that exactly the fourteen declared members are present, is what
     * makes an under- or over-scoped signature a refusal rather than a
     * different-but-valid signature.
     */
    fun signedProjection(proof: JsonObject): ByteArray {
        val members = LinkedHashMap<String, JsonValue>()
        SIGNED_PROJECTION_FIELDS.forEach { field ->
            members[field] = proof.members[field]
                ?: refuse(
                    FinalReviewRejectionReason.WRONG_SIGNED_PROJECTION,
                    "the proof has no $field to project",
                )
        }
        require(
            members.size == SIGNED_PROJECTION_FIELDS.size,
            FinalReviewRejectionReason.WRONG_SIGNED_PROJECTION,
            "the signed projection is not exactly ${SIGNED_PROJECTION_FIELDS.size} members",
        )
        return Jcs.bytes(JsonObject(members))
    }
}

/** The six ordered pre-activation steps `.50` performs after proof verification. */
enum class ActivationStep {
    EXTERNAL_HANDOFF_READINESS_VERIFIED,
    BOOTSTRAP_SIGNED,
    TEARDOWN_TRIGGER_INSTALLED,
    NONCES_CONSUMED,
    RUN_ACTIVATED,
    CONTEXT_LOCK_WRITTEN,
}

/**
 * When each pre-activation step happened.
 *
 * The three final steps are one atomic transaction in canon, so they may share
 * an instant; the sequence as a whole must be non-decreasing.
 *
 * The caller's map is snapshotted before the `init` block reads it, and the
 * constructor is private. Validating in `init` alone would prove nothing: a
 * caller that passed a `MutableMap` would still hold a live handle to the
 * instants this type checked, and could reorder them afterwards.
 */
class ActivationTimeline private constructor(sourceInstants: Map<ActivationStep, Instant>) {
    private val instants: Map<ActivationStep, Instant> = frozenMap(sourceInstants)

    init {
        require(
            instants.keys == ActivationStep.entries.toSet(),
            FinalReviewRejectionReason.ACTIVATION_ORDER,
            "the timeline declares ${instants.keys.size} of ${ActivationStep.entries.size} steps",
        )
        ActivationStep.entries.zipWithNext { earlier, later ->
            require(
                !at(earlier).isAfter(at(later)),
                FinalReviewRejectionReason.ACTIVATION_ORDER,
                "$earlier at ${at(earlier)} is after $later at ${at(later)}",
            )
        }
    }

    fun at(step: ActivationStep): Instant = instants.getValue(step)

    internal fun steps(): List<Pair<ActivationStep, Instant>> =
        frozenList(ActivationStep.entries.map { it to at(it) })

    companion object {
        /** The only way a timeline comes into existence. */
        fun of(instants: Map<ActivationStep, Instant>): ActivationTimeline = ActivationTimeline(instants)
    }
}

/**
 * The one-use nonce ledger.
 *
 * Consumption is all-or-nothing: the batch is fully validated before any entry
 * is recorded, so a rejected activation leaves no partially consumed state that
 * a retry could trip over.
 */
class NonceLedger {
    // The one place mutation is the point rather than the hazard. Both start
    // empty and are built here, so no caller ever holds the other end of them.
    private val consumedNonces: LinkedHashSet<String> = LinkedHashSet()
    private val consumedSlots: LinkedHashSet<String> = LinkedHashSet()

    val consumedCount: Int
        @Synchronized get() = consumedNonces.size

    @Synchronized
    internal fun consumeAtomically(runId: String, trustSetSha256: String, proofs: List<KeyholderChallengeProof>) {
        // The nonce keys and the slot keys are two traversals, so both derive
        // from one snapshot: a list that answered differently the second time
        // would otherwise have its nonces checked for one batch and its
        // challenge slots consumed for another.
        val presented = frozenList(proofs)
        val nonceKeys = presented.map { "$runId|$trustSetSha256|${it.nonceSha256}" }
        val slotKeys = presented.map { "$runId|$trustSetSha256|${it.scope}" }
        require(
            nonceKeys.toSet().size == nonceKeys.size,
            FinalReviewRejectionReason.NONCE_NOT_ONE_USE,
            "the batch presents the same nonce more than once",
        )
        require(
            slotKeys.toSet().size == slotKeys.size,
            FinalReviewRejectionReason.NONCE_NOT_ONE_USE,
            "the batch presents the same scope more than once",
        )
        nonceKeys.forEach { key ->
            require(
                key !in consumedNonces,
                FinalReviewRejectionReason.NONCE_REPLAYED,
                "a nonce for this run and trust set was already consumed",
            )
        }
        slotKeys.forEach { key ->
            require(
                key !in consumedSlots,
                FinalReviewRejectionReason.CHALLENGE_SLOT_ALREADY_CONSUMED,
                "a challenge slot for this run and trust set was already consumed",
            )
        }
        consumedNonces += nonceKeys
        consumedSlots += slotKeys
    }
}

/**
 * The activated run context.
 *
 * This type is the whole "cannot fabricate success" property of criterion #3.
 * Its constructor is private and [Companion.of] is the only factory; that
 * factory re-derives every ordering bound from the proofs themselves and
 * consumes the nonces before it constructs, so no caller — inside this module
 * or outside it — can produce one without every proof, ordering and nonce rule
 * having held.
 *
 * The bindings it reports are a snapshot of the state that was validated, not a
 * view onto a collection the caller still holds: [PreactivationTransaction] and
 * [ActivationTimeline] each freeze what they were handed, and the scope-to-proof
 * map below is frozen too. A caller that mutates the list or map it passed in
 * therefore changes nothing here, which is what makes the sentence above true
 * rather than merely asserted.
 */
class ActivatedRunContext private constructor(
    val runId: String,
    val trustSetSha256: String,
    val runStart: Instant,
    val expiresAt: Instant,
    sourceProofSha256ByScope: Map<ReviewScope, String>,
    val timeline: ActivationTimeline,
) {
    val proofSha256ByScope: Map<ReviewScope, String> = frozenMap(sourceProofSha256ByScope)

    companion object {
        /**
         * The only way an activated context comes into existence.
         *
         * There is no factory that accepts already-computed field values: this
         * one starts from the transaction, re-checks the bootstrap horizon
         * against the horizon the proofs bind, re-checks the ordering against
         * the proofs' own verification and expiry instants, and consumes the
         * nonces, all before the private constructor runs.
         */
        internal fun of(
            transaction: PreactivationTransaction,
            ledger: NonceLedger,
            timeline: ActivationTimeline,
            bootstrapHorizon: ReservedRunHorizon,
        ): ActivatedRunContext {
            require(
                bootstrapHorizon.runId == transaction.horizon.runId &&
                    bootstrapHorizon.runStart == transaction.horizon.runStart &&
                    bootstrapHorizon.expiresAt == transaction.horizon.expiresAt,
                FinalReviewRejectionReason.RESERVED_HORIZON_MISMATCH,
                "the bootstrap horizon [${bootstrapHorizon.runStart}, ${bootstrapHorizon.expiresAt}] " +
                    "is not the reserved [${transaction.horizon.runStart}, ${transaction.horizon.expiresAt}]",
            )

            val latestVerification = transaction.proofs.maxOf { it.verifiedAt }
            val earliestExpiry = transaction.proofs.minOf { it.expiresAt }
            require(
                timeline.at(ActivationStep.BOOTSTRAP_SIGNED).isAfter(latestVerification),
                FinalReviewRejectionReason.ACTIVATION_ORDER,
                "bootstrap signing at ${timeline.at(ActivationStep.BOOTSTRAP_SIGNED)} is not after " +
                    "the last proof verification at $latestVerification",
            )
            require(
                !timeline.at(ActivationStep.EXTERNAL_HANDOFF_READINESS_VERIFIED).isBefore(latestVerification),
                FinalReviewRejectionReason.ACTIVATION_ORDER,
                "external-handoff readiness precedes the last proof verification",
            )
            timeline.steps().forEach { (step, instant) ->
                require(
                    instant.isBefore(earliestExpiry),
                    FinalReviewRejectionReason.ACTIVATION_AFTER_PROOF_EXPIRY,
                    "$step at $instant is not strictly before the earliest proof expiry $earliestExpiry",
                )
            }

            ledger.consumeAtomically(transaction.horizon.runId, transaction.trustSet.sha256, transaction.proofs)

            return ActivatedRunContext(
                runId = transaction.horizon.runId,
                trustSetSha256 = transaction.trustSet.sha256,
                runStart = transaction.horizon.runStart,
                expiresAt = transaction.horizon.expiresAt,
                sourceProofSha256ByScope = transaction.proofs.associate { it.scope to it.sha256 },
                timeline = timeline,
            )
        }
    }
}

/**
 * Exactly three ordered `PASS` proofs, one per scope, under one caller-pinned
 * trust set and one reserved horizon.
 */
class PreactivationTransaction private constructor(
    val trustSet: FinalReviewerTrustSet,
    val horizon: ReservedRunHorizon,
    sourceProofs: List<KeyholderChallengeProof>,
) {
    /**
     * The proofs, snapshotted on first contact and validated by the `init`
     * block below.
     *
     * The order of those two steps is the whole point. `List` is an interface,
     * so a caller can implement one that yields the honest proofs while the
     * rules are checked and a substitute on any later read. Validating in
     * [Companion.of] and copying here — which is what this type used to do —
     * therefore validated one list and retained another: attempt 3's reviewer
     * obtained an [ActivatedRunContext] whose `PRIVACY` binding was a proof
     * bound to a foreign trust set, after every per-proof check had passed.
     *
     * A Kotlin property initialiser runs before the `init` block that follows
     * it, so declaring this property above the validation makes "the proofs
     * that were checked are the proofs that are kept" true by construction
     * rather than by the discipline of whoever edits the factory next.
     */
    val proofs: List<KeyholderChallengeProof> = frozenList(sourceProofs)

    init {
        require(
            proofs.map { it.scope } == ReviewScope.entries.toList(),
            FinalReviewRejectionReason.WRONG_SCOPE_ORDER,
            "presented scopes are ${proofs.map { it.scope }}, " +
                "canon requires exactly ${ReviewScope.entries.toList()} in that order",
        )
        proofs.forEach { proof ->
            require(
                Digests.digestsMatch(proof.trustSetSha256, trustSet.sha256),
                FinalReviewRejectionReason.CALLER_PIN_MISMATCH,
                "a proof binds a different trust set",
            )
            require(
                proof.reservedRunStart == horizon.runStart && proof.reservedExpiresAt == horizon.expiresAt,
                FinalReviewRejectionReason.RESERVED_HORIZON_MISMATCH,
                "a proof binds a different reserved horizon",
            )
        }
    }

    /**
     * Consumes the three nonces atomically and produces the activated context.
     *
     * @param bootstrapHorizon the horizon actually signed into the bootstrap
     *   and stored in the accepted release run context; canon requires the
     *   reserved horizon the proofs bind to equal it, so a horizon changed
     *   after the challenges is a refusal here rather than a silent activation
     */
    fun activate(
        ledger: NonceLedger,
        timeline: ActivationTimeline,
        bootstrapHorizon: ReservedRunHorizon,
    ): ActivatedRunContext = ActivatedRunContext.of(this, ledger, timeline, bootstrapHorizon)

    companion object {
        /**
         * The only way a transaction comes into existence.
         *
         * It carries no rule of its own: the caller's list reaches the
         * constructor unread, is snapshotted there, and every rule is applied
         * to the snapshot. Canon requires exactly three proofs in `PRIVACY`,
         * `SECURITY`, `TECHNICAL` order, so a missing, extra, duplicate or
         * out-of-order set is refused — but by the `init` block above, which
         * cannot be handed anything other than what is kept.
         *
         * @param proofs the presented proofs
         */
        fun of(
            trustSet: FinalReviewerTrustSet,
            horizon: ReservedRunHorizon,
            proofs: List<KeyholderChallengeProof>,
        ): PreactivationTransaction = PreactivationTransaction(trustSet, horizon, proofs)
    }
}
