package bg.openwallet.integration.finalreview

import java.time.Instant

/**
 * The producer half of this tooling.
 *
 * It returns octets and digests. It opens no file, no stream, no socket and no
 * process, so it cannot write `implementation-evidence-index.json`, either
 * detached DSSE, the release manifest, the teardown observation or the request
 * file. Those are controlled derived canonical artefacts owned by the INDEX and
 * FINAL candidates; this module supplies their inputs and nothing else.
 *
 * That is a removed hazard rather than a guarded one: there is no write API to
 * misuse from any entry point of the module.
 */
object FinalReviewInputs {
    /**
     * The exact `final-review-request-v1` octets a FINAL candidate would store.
     *
     * The result is validated by [FinalReviewRequest.accept] before it is
     * returned, so this producer cannot emit octets its own validator would
     * reject.
     */
    fun requestBytes(
        schemaBytes: ByteArray,
        trustSet: FinalReviewerTrustSet,
        horizon: ReservedRunHorizon,
        sourceCommit: String,
        releaseManifestDigest: String,
        evidenceIndexPayloadDigest: String,
        evidenceIndexDsseDigest: String,
        releaseBindingDsseDigest: String,
        realTeardownObservationDigest: String,
        requestedAt: Instant,
    ): ByteArray {
        val members = LinkedHashMap<String, JsonValue>()
        members["schema_version"] = JsonInteger(1)
        members["domain"] = JsonString(FinalReviewRequest.DOMAIN)
        members["profile_id"] = JsonString(FinalReviewerTrustSet.PROFILE_ID)
        members["execution_overlay"] = JsonString(FinalReviewerTrustSet.EXECUTION_OVERLAY)
        members["run_id"] = JsonString(horizon.runId)
        members["source_commit"] = JsonString(sourceCommit)
        members["release_manifest_digest"] = JsonString(releaseManifestDigest)
        members["evidence_index_payload_digest"] = JsonString(evidenceIndexPayloadDigest)
        members["evidence_index_dsse_digest"] = JsonString(evidenceIndexDsseDigest)
        members["release_binding_dsse_digest"] = JsonString(releaseBindingDsseDigest)
        members["real_teardown_observation_digest"] = JsonString(realTeardownObservationDigest)
        members["final_reviewer_trust_set_sha256"] = JsonString(trustSet.sha256)
        members["requested_at"] = JsonString(Rfc3339.format(requestedAt))
        members["review_scopes"] = JsonArray(ReviewScope.entries.map { JsonString(it.name) })
        val bytes = Jcs.bytes(JsonObject(members))
        FinalReviewRequest.accept(bytes, schemaBytes, trustSet, horizon)
        return bytes
    }

    /**
     * The exact octets a keyholder must sign for one challenge.
     *
     * `signature_b64`, `verified_at` and `outcome` are outside the signed
     * projection by construction: this builder has no parameter for them.
     */
    fun challengeProjectionBytes(
        trustSet: FinalReviewerTrustSet,
        horizon: ReservedRunHorizon,
        scope: ReviewScope,
        nonce: String,
        issuedAt: Instant,
    ): ByteArray {
        val row = trustSet.row(scope)
        val members = LinkedHashMap<String, JsonValue>()
        members["schema_version"] = JsonInteger(1)
        members["domain"] = JsonString(KeyholderChallengeVerifier.DOMAIN)
        members["profile_id"] = JsonString(FinalReviewerTrustSet.PROFILE_ID)
        members["execution_overlay"] = JsonString(FinalReviewerTrustSet.EXECUTION_OVERLAY)
        members["run_id"] = JsonString(horizon.runId)
        members["reserved_run_start"] = JsonString(Rfc3339.format(horizon.runStart))
        members["reserved_expires_at"] = JsonString(Rfc3339.format(horizon.expiresAt))
        members["final_reviewer_trust_set_sha256"] = JsonString(trustSet.sha256)
        members["review_scope"] = JsonString(scope.name)
        members["reviewer_id"] = JsonString(row.reviewerId)
        members["key_id"] = JsonString(row.keyId)
        members["nonce"] = JsonString(nonce)
        members["issued_at"] = JsonString(Rfc3339.format(issuedAt))
        members["expires_at"] = JsonString(Rfc3339.format(issuedAt.plus(KeyholderChallengeVerifier.PROOF_WINDOW)))
        require(
            members.keys.toList() == KeyholderChallengeVerifier.SIGNED_PROJECTION_FIELDS,
            FinalReviewRejectionReason.WRONG_SIGNED_PROJECTION,
            "the produced projection is ${members.keys}, canon fixes " +
                "${KeyholderChallengeVerifier.SIGNED_PROJECTION_FIELDS}",
        )
        return Jcs.bytes(JsonObject(members))
    }

    /**
     * The Final Summary binding: the exact stored DSSE envelope digest for each
     * scope. Canon requires the immutable evidence URI alongside it; the URI is
     * the caller's storage fact and is deliberately not invented here.
     */
    fun finalSummaryBindings(acceptance: FinalReviewAcceptance): Map<ReviewScope, String> =
        frozenMap(acceptance.verdictByScope.mapValues { (_, verdict) -> verdict.envelopeSha256 })
}
