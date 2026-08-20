package bg.openwallet.integration.finalreview

import java.time.Duration
import java.time.Instant

/**
 * An accepted `final-review-request.json`.
 *
 * The FINAL candidate commit is deliberately absent from this type because it
 * is absent from the artefact: the schema closes `additionalProperties` over a
 * fixed member list, so a request that carried its own future commit SHA or a
 * verdict field has no representation. That prohibition is removed by
 * construction rather than detected by a member blocklist.
 */
class FinalReviewRequest private constructor(
    val sha256: String,
    val runId: String,
    val sourceCommit: String,
    val requestedAt: Instant,
    sourceScopes: List<ReviewScope>,
    val trustSetSha256: String,
) {
    val scopes: List<ReviewScope> = frozenList(sourceScopes)

    companion object {
        const val SCHEMA_ID = "urn:bgow:generated:final-review-request-v1:1"
        const val DOMAIN = "BGOW_FINAL_REVIEW_REQUEST_V1"

        fun accept(
            requestBytes: ByteArray,
            schemaBytes: ByteArray,
            trustSet: FinalReviewerTrustSet,
            horizon: ReservedRunHorizon,
        ): FinalReviewRequest {
            // Snapshot and digest before any rule reads the octets: every
            // verdict binds this digest, so it has to be the digest of the
            // exact request that was validated.
            val octets = snapshotOf(requestBytes)
            val requestSha256 = Digests.sha256(octets)
            val schema = JsonSchema.parse(schemaBytes)
            require(
                schema.id == SCHEMA_ID,
                FinalReviewRejectionReason.WRONG_SCHEMA_SUPPLIED,
                "expected $SCHEMA_ID, got ${schema.id}",
            )
            val root = exactJcsObject(octets, schema, "final-review-request-v1")
            require(
                root.string("domain") == DOMAIN,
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
                root.string("run_id") == horizon.runId,
                FinalReviewRejectionReason.WRONG_RUN,
                "run_id ${root.string("run_id")} is not the accepted ${horizon.runId}",
            )
            require(
                Digests.digestsMatch(root.string("final_reviewer_trust_set_sha256") ?: "", trustSet.sha256),
                FinalReviewRejectionReason.CALLER_PIN_MISMATCH,
                "the request binds trust set ${root.string("final_reviewer_trust_set_sha256")}, " +
                    "the caller pinned ${trustSet.sha256}",
            )
            val scopes = (root.array("review_scopes")?.values ?: emptyList()).map { value ->
                val name = (value as? JsonString)?.value ?: ""
                ReviewScope.entries.firstOrNull { it.name == name }
                    ?: refuse(FinalReviewRejectionReason.WRONG_SCOPE_SET, "unknown review scope $name")
            }
            require(
                scopes == ReviewScope.entries.toList(),
                FinalReviewRejectionReason.WRONG_SCOPE_ORDER,
                "review_scopes are $scopes, canon requires ${ReviewScope.entries.toList()} in that order",
            )
            val requestedAt = Rfc3339.parse(
                root.string("requested_at") ?: "",
                FinalReviewRejectionReason.STALE_VERDICT,
                "requested_at",
            )
            return FinalReviewRequest(
                sha256 = requestSha256,
                runId = horizon.runId,
                sourceCommit = root.string("source_commit") ?: "",
                requestedAt = requestedAt,
                sourceScopes = scopes,
                trustSetSha256 = trustSet.sha256,
            )
        }
    }
}

/** One `FINAL_REVIEW_VERDICT_DSSE_V1` envelope that verified against its scope row. */
class VerifiedVerdict private constructor(
    val envelopeSha256: String,
    val scope: ReviewScope,
    val reviewerId: String,
    val keyId: String,
    val outcome: String,
    val createdAt: Instant,
    val supersedesDigest: String,
) {
    val supersedesNothing: Boolean get() = supersedesDigest == FinalReviewVerdicts.NO_SUPERSEDED_ENVELOPE

    companion object {
        /**
         * The only way a verified verdict comes into existence.
         *
         * There is no factory that accepts already-computed field values, so a
         * verdict object always means "this exact stored envelope verified".
         */
        internal fun verify(
            envelopeBytes: ByteArray,
            schema: JsonSchema,
            request: FinalReviewRequest,
            trustSet: FinalReviewerTrustSet,
            finalCandidateCommit: String,
        ): VerifiedVerdict {
            // Snapshot and digest first: `envelopeSha256` is the identity every
            // lineage, duplicate and supersession rule below compares, so it
            // must be the digest of the envelope that was actually verified.
            val octets = snapshotOf(envelopeBytes)
            val envelopeSha256 = Digests.sha256(octets)
            val parsed = try {
                StrictJson.parse(octets)
            } catch (failure: IllegalArgumentException) {
                refuse(
                    FinalReviewRejectionReason.NOT_A_CANONICAL_DSSE_ENVELOPE,
                    "the envelope does not parse: ${failure.message}",
                )
            }
            val envelope = parsed.asObject()
                ?: refuse(FinalReviewRejectionReason.NOT_A_CANONICAL_DSSE_ENVELOPE, "the envelope is not an object")
            require(
                envelope.members.keys == FinalReviewVerdicts.ENVELOPE_MEMBERS,
                FinalReviewRejectionReason.NOT_A_CANONICAL_DSSE_ENVELOPE,
                "envelope members are ${envelope.members.keys}, DSSE v1 has ${FinalReviewVerdicts.ENVELOPE_MEMBERS}",
            )
            val payloadType = envelope.string("payloadType") ?: ""
            require(
                payloadType == FinalReviewVerdicts.PAYLOAD_TYPE,
                FinalReviewRejectionReason.WRONG_PAYLOAD_TYPE,
                "payloadType is $payloadType",
            )
            val signatures = envelope.array("signatures")
                ?: refuse(FinalReviewRejectionReason.NOT_A_CANONICAL_DSSE_ENVELOPE, "signatures is not an array")
            require(
                signatures.values.size == 1,
                FinalReviewRejectionReason.WRONG_SIGNATURE_CARDINALITY,
                "the envelope carries ${signatures.values.size} signatures, canon fixes exactly one",
            )
            val signatureValue = signatures.values.singleOrNull()
                ?: refuse(
                    FinalReviewRejectionReason.WRONG_SIGNATURE_CARDINALITY,
                    "the envelope carries ${signatures.values.size} signatures, canon fixes exactly one",
                )
            val signatureRow = signatureValue.asObject()
                ?: refuse(FinalReviewRejectionReason.NOT_A_CANONICAL_DSSE_ENVELOPE, "the signature is not an object")
            require(
                signatureRow.members.keys == FinalReviewVerdicts.SIGNATURE_MEMBERS,
                FinalReviewRejectionReason.NOT_A_CANONICAL_DSSE_ENVELOPE,
                "signature members are ${signatureRow.members.keys}, DSSE v1 has ${FinalReviewVerdicts.SIGNATURE_MEMBERS}",
            )
            val payload = Base64Standard.decodeOrNull(envelope.string("payload") ?: "")
                ?: refuse(FinalReviewRejectionReason.NOT_A_CANONICAL_DSSE_ENVELOPE, "payload is not base64")
            val signature = Base64Standard.decodeOrNull(signatureRow.string("sig") ?: "")
                ?.takeIf { it.size == ReviewerPublicKey.SIGNATURE_OCTETS }
                ?: refuse(
                    FinalReviewRejectionReason.SIGNATURE_DOES_NOT_VERIFY,
                    "sig is not ${ReviewerPublicKey.SIGNATURE_OCTETS} base64 octets",
                )

            val body = exactJcsObject(payload, schema, "final-review-verdict-v1")
            require(
                body.string("domain") == FinalReviewVerdicts.DOMAIN,
                FinalReviewRejectionReason.SCHEMA_VIOLATION,
                "domain is ${body.string("domain")}",
            )
            require(
                body.string("profile_id") == FinalReviewerTrustSet.PROFILE_ID,
                FinalReviewRejectionReason.WRONG_PROFILE,
                "profile_id is ${body.string("profile_id")}",
            )
            require(
                body.string("execution_overlay") == FinalReviewerTrustSet.EXECUTION_OVERLAY,
                FinalReviewRejectionReason.WRONG_OVERLAY,
                "execution_overlay is ${body.string("execution_overlay")}",
            )
            require(
                body.string("run_id") == request.runId,
                FinalReviewRejectionReason.WRONG_RUN,
                "run_id ${body.string("run_id")} is not the request's ${request.runId}",
            )
            require(
                Digests.digestsMatch(body.string("final_review_request_sha256") ?: "", request.sha256),
                FinalReviewRejectionReason.WRONG_REQUEST_BINDING,
                "the verdict binds request ${body.string("final_review_request_sha256")}, " +
                    "the exact request is ${request.sha256}",
            )
            require(
                body.string("final_candidate_commit") == finalCandidateCommit,
                FinalReviewRejectionReason.WRONG_CANDIDATE_COMMIT,
                "the verdict binds candidate ${body.string("final_candidate_commit")}, " +
                    "the FINAL candidate is $finalCandidateCommit",
            )

            val scopeName = body.string("review_scope") ?: ""
            val scope = ReviewScope.entries.firstOrNull { it.name == scopeName }
                ?: refuse(FinalReviewRejectionReason.WRONG_SCOPE_SET, "unknown review_scope $scopeName")
            val row = trustSet.row(scope)
            require(
                body.string("reviewer_id") == row.reviewerId,
                FinalReviewRejectionReason.WRONG_SCOPE_ROW,
                "reviewer_id ${body.string("reviewer_id")} is not the $scope row ${row.reviewerId}",
            )
            val keyId = signatureRow.string("keyid") ?: ""
            require(
                Digests.digestsMatch(keyId, row.keyId),
                FinalReviewRejectionReason.UNRESOLVED_KEY_ID,
                "keyid $keyId is not SHA-256 of the $scope row SubjectPublicKeyInfo ${row.keyId}",
            )
            require(
                row.publicKey.verifies(FinalReviewVerdicts.preAuthenticationEncoding(payloadType, payload), signature),
                FinalReviewRejectionReason.SIGNATURE_DOES_NOT_VERIFY,
                "the $scope row public key does not verify the DSSE pre-authentication encoding",
            )

            val createdAt = Rfc3339.parse(
                body.string("created_at") ?: "",
                FinalReviewRejectionReason.STALE_VERDICT,
                "created_at",
            )
            require(
                !createdAt.isBefore(request.requestedAt),
                FinalReviewRejectionReason.STALE_VERDICT,
                "created_at $createdAt precedes requested_at ${request.requestedAt}",
            )
            require(
                row.covers(createdAt),
                FinalReviewRejectionReason.STALE_VERDICT,
                "created_at $createdAt is outside the $scope row validity",
            )
            val retentionUntil = Rfc3339.parse(
                body.string("retention_until") ?: "",
                FinalReviewRejectionReason.WRONG_RETENTION,
                "retention_until",
            )
            require(
                retentionUntil == createdAt.plus(FinalReviewVerdicts.RETENTION),
                FinalReviewRejectionReason.WRONG_RETENTION,
                "retention_until $retentionUntil is not created_at plus ${FinalReviewVerdicts.RETENTION}",
            )

            val supersedes = body.string("supersedes_digest") ?: ""
            val outcome = body.string("outcome") ?: ""
            require(
                outcome == FinalReviewVerdicts.PASS || outcome == "FAIL",
                FinalReviewRejectionReason.WRONG_OUTCOME,
                "outcome is $outcome",
            )
            return VerifiedVerdict(
                envelopeSha256 = envelopeSha256,
                scope = scope,
                reviewerId = row.reviewerId,
                keyId = row.keyId,
                outcome = outcome,
                createdAt = createdAt,
                supersedesDigest = supersedes,
            )
        }
    }
}

/**
 * The three current verdicts, one per requested scope.
 *
 * `accepted` is not a field a caller can set. [FinalReviewAcceptance] is the
 * only type that means "FINAL may proceed", and its private constructor is
 * reachable only from [FinalReviewAcceptance.Companion.of], which starts from
 * the stored octets and admits nothing until all three current verdicts
 * verified and all three read `PASS`.
 */
class FinalReviewAcceptance private constructor(
    val requestSha256: String,
    val finalCandidateCommit: String,
    sourceVerdictByScope: Map<ReviewScope, VerifiedVerdict>,
) {
    val verdictByScope: Map<ReviewScope, VerifiedVerdict> = frozenMap(sourceVerdictByScope)

    companion object {
        /**
         * The only way an acceptance comes into existence.
         *
         * There is no factory that accepts already-computed field values: this
         * one starts from the stored envelope octets and re-runs schema, DSSE,
         * signature, binding, lineage, cardinality and outcome checks before
         * the private constructor runs. A `FAIL` therefore cannot be laundered
         * into an acceptance from anywhere, inside this module or outside it.
         */
        fun of(
            envelopes: List<ByteArray>,
            schemaBytes: ByteArray,
            request: FinalReviewRequest,
            trustSet: FinalReviewerTrustSet,
            finalCandidateCommit: String,
        ): FinalReviewAcceptance {
            val current = FinalReviewVerdicts.current(envelopes, schemaBytes, request, trustSet, finalCandidateCommit)
            require(
                current.keys == request.scopes.toSet(),
                FinalReviewRejectionReason.MISSING_VERDICT,
                "current verdicts cover ${current.keys}, the request asked for ${request.scopes}",
            )
            current.forEach { (scope, verdict) ->
                require(
                    verdict.outcome == FinalReviewVerdicts.PASS,
                    FinalReviewRejectionReason.WRONG_OUTCOME,
                    "the current $scope verdict is ${verdict.outcome}; only ${FinalReviewVerdicts.PASS} admits FINAL Done",
                )
            }
            val reviewerIds = current.values.map { it.reviewerId }
            val keyIds = current.values.map { it.keyId }
            require(
                reviewerIds.toSet().size == reviewerIds.size && keyIds.toSet().size == keyIds.size,
                FinalReviewRejectionReason.NOT_PAIRWISE_DISTINCT,
                "the three current verdicts do not come from three distinct reviewers and keys",
            )
            return FinalReviewAcceptance(request.sha256, finalCandidateCommit, current)
        }
    }
}

/**
 * Offline verification of the external `FINAL_REVIEW_VERDICT_DSSE_V1`
 * envelopes.
 *
 * No runtime, no run-scoped identity and no `OPS-KEYS` broker is involved: the
 * only keys are the three external Ed25519 public keys of the caller-pinned
 * trust set, and the only inputs are octets the caller already holds.
 */
object FinalReviewVerdicts {
    const val SCHEMA_ID = "urn:bgow:generated:final-review-verdict-v1:1"
    const val DOMAIN = "BGOW_FINAL_REVIEW_VERDICT_V1"
    const val PAYLOAD_TYPE = "application/vnd.bg-open-wallet.final-review-verdict.v1+jcs"
    const val NO_SUPERSEDED_ENVELOPE = "0000000000000000000000000000000000000000000000000000000000000000"
    const val PASS = "PASS"

    /** `retention_until: CREATED_AT_PLUS_180_DAYS_RFC3339_UTC_SECONDS_Z`. */
    val RETENTION: Duration = Duration.ofDays(180)

    private const val DSSE_PREAMBLE = "DSSEv1"
    internal val ENVELOPE_MEMBERS: Set<String> = frozenSet(listOf("payload", "payloadType", "signatures"))
    internal val SIGNATURE_MEMBERS: Set<String> = frozenSet(listOf("keyid", "sig"))
    private val COMMIT_GRAMMAR = Regex("^[0-9a-f]{40}$")

    fun preAuthenticationEncoding(payloadType: String, payload: ByteArray): ByteArray {
        // The payload length goes into the header and the payload itself goes
        // after it, which is two reads, so both read one snapshot: a header
        // that declared one length while a different body followed it would be
        // a pre-authentication encoding of nothing that was ever signed.
        val octets = snapshotOf(payload)
        val typeOctets = payloadType.toByteArray(Charsets.UTF_8)
        val header = "$DSSE_PREAMBLE ${typeOctets.size} $payloadType ${octets.size} "
        return header.toByteArray(Charsets.UTF_8) + octets
    }

    /**
     * The current verdict per requested scope, with its outcome intact.
     *
     * A `FAIL` verdict is returned here rather than hidden: canon sends a
     * `FAIL` back to Rework, which the caller cannot decide if the verifier
     * has already thrown the outcome away.
     */
    fun current(
        envelopes: List<ByteArray>,
        schemaBytes: ByteArray,
        request: FinalReviewRequest,
        trustSet: FinalReviewerTrustSet,
        finalCandidateCommit: String,
    ): Map<ReviewScope, VerifiedVerdict> {
        require(
            COMMIT_GRAMMAR.matches(finalCandidateCommit),
            FinalReviewRejectionReason.WRONG_CANDIDATE_COMMIT,
            "the FINAL candidate commit is not a lowercase-hex Git commit id",
        )
        // The presented envelopes are snapshotted on first contact; each
        // envelope's own octets are snapshotted again inside `verify`. Every
        // cardinality, duplicate and lineage rule below therefore reasons about
        // one fixed set of envelopes rather than about whatever the caller's
        // list answers next.
        val presented = frozenList(envelopes)
        val schema = JsonSchema.parse(schemaBytes)
        require(
            schema.id == SCHEMA_ID,
            FinalReviewRejectionReason.WRONG_SCHEMA_SUPPLIED,
            "expected $SCHEMA_ID, got ${schema.id}",
        )

        val verdicts = presented.map { VerifiedVerdict.verify(it, schema, request, trustSet, finalCandidateCommit) }
        val digests = verdicts.map { it.envelopeSha256 }
        require(
            digests.toSet().size == digests.size,
            FinalReviewRejectionReason.DUPLICATE_VERDICT,
            "the same stored envelope was presented more than once",
        )

        val byScope = verdicts.groupBy { it.scope }
        byScope.keys.forEach { scope ->
            require(
                scope in request.scopes,
                FinalReviewRejectionReason.EXTRA_VERDICT,
                "$scope was not requested",
            )
        }

        val current = LinkedHashMap<ReviewScope, VerifiedVerdict>()
        request.scopes.forEach { scope ->
            val group = byScope[scope]
                ?: refuse(FinalReviewRejectionReason.MISSING_VERDICT, "no current verdict for $scope")
            val present = group.map { it.envelopeSha256 }.toSet()
            group.forEach { verdict ->
                if (!verdict.supersedesNothing) {
                    require(
                        verdict.supersedesDigest != verdict.envelopeSha256,
                        FinalReviewRejectionReason.UNACCEPTED_LINEAGE,
                        "a $scope verdict supersedes itself",
                    )
                    require(
                        verdict.supersedesDigest in present,
                        FinalReviewRejectionReason.UNACCEPTED_LINEAGE,
                        "a $scope verdict supersedes ${verdict.supersedesDigest}, " +
                            "which is not an accepted envelope for this request and scope",
                    )
                }
            }
            val superseded = group.filterNot { it.supersedesNothing }.map { it.supersedesDigest }.toSet()
            require(
                superseded.size == group.count { !it.supersedesNothing },
                FinalReviewRejectionReason.DUPLICATE_VERDICT,
                "two $scope verdicts supersede the same envelope",
            )
            val live = group.filter { it.envelopeSha256 !in superseded }
            require(
                live.isNotEmpty(),
                FinalReviewRejectionReason.SUPERSEDED_VERDICT,
                "every presented $scope verdict is superseded",
            )
            require(
                live.size == 1,
                FinalReviewRejectionReason.EXTRA_VERDICT,
                "$scope has ${live.size} non-superseded verdicts, canon allows exactly one current",
            )
            current[scope] = live.single()
        }
        return frozenMap(current)
    }

    /**
     * The FINAL acceptance.
     *
     * Only three current `PASS` verdicts produce a [FinalReviewAcceptance];
     * anything else throws. This is a delegating alias for
     * [FinalReviewAcceptance.Companion.of], not a second way in.
     */
    fun accept(
        envelopes: List<ByteArray>,
        schemaBytes: ByteArray,
        request: FinalReviewRequest,
        trustSet: FinalReviewerTrustSet,
        finalCandidateCommit: String,
    ): FinalReviewAcceptance =
        FinalReviewAcceptance.of(envelopes, schemaBytes, request, trustSet, finalCandidateCommit)
}
