package bg.openwallet.integration.finalreview

import java.nio.file.Files
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.HexFormat

/**
 * One external keyholder.
 *
 * The key pair is a real, freshly generated Ed25519 pair and every signature
 * below is a real signature made with its private half outside this module, so
 * a verification that passes here passed against real cryptography.
 */
internal class Keyholder(val scope: ReviewScope, val reviewerId: String) {
    private val pair: KeyPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
    val spki: ByteArray = pair.public.encoded
    val spkiB64: String = Base64.getUrlEncoder().withoutPadding().encodeToString(spki)
    val keyId: String = HexFormat.of().withLowerCase()
        .formatHex(MessageDigest.getInstance("SHA-256").digest(spki))

    /** The PKCS#8 encoding of the private half, used only to prove it is unrepresentable. */
    val pkcs8: ByteArray = pair.private.encoded

    fun sign(message: ByteArray): ByteArray {
        val signer = Signature.getInstance("Ed25519")
        signer.initSign(pair.private)
        signer.update(message)
        return signer.sign()
    }
}

internal fun sha256Hex(bytes: ByteArray): String =
    HexFormat.of().withLowerCase().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes))

internal fun b64u(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

internal fun jsonObject(vararg members: Pair<String, JsonValue>): JsonObject {
    val ordered = LinkedHashMap<String, JsonValue>()
    members.forEach { (name, value) -> ordered[name] = value }
    return JsonObject(ordered)
}

internal fun JsonObject.with(member: String, value: JsonValue): JsonObject {
    val ordered = LinkedHashMap(members)
    ordered[member] = value
    return JsonObject(ordered)
}

internal fun JsonObject.without(member: String): JsonObject {
    val ordered = LinkedHashMap(members)
    ordered.remove(member)
    return JsonObject(ordered)
}

internal fun JsonObject.row(index: Int): JsonObject =
    ((members.getValue("reviewers") as JsonArray).values[index]) as JsonObject

internal fun JsonObject.withRow(index: Int, replacement: JsonObject): JsonObject {
    val rows = (members.getValue("reviewers") as JsonArray).values.toMutableList()
    rows[index] = replacement
    return with("reviewers", JsonArray(rows))
}

/** The fixture run horizon: 48 hours, inside canon's strictly-more-than-24h and at-most-30d bounds. */
internal object Fixture {
    val runId: String = b64u(ByteArray(16) { (it * 7 + 3).toByte() })
    val runStart: Instant = Instant.parse("2026-09-01T00:00:00Z")
    val teardown: Instant = Instant.parse("2026-09-03T00:00:00Z")
    val rowValidFrom: Instant = Instant.parse("2026-08-30T00:00:00Z")
    val rowValidUntil: Instant = Instant.parse("2026-10-01T00:00:00Z")
    val challengeIssuedAt: Instant = Instant.parse("2026-08-31T23:00:00Z")
    val requestedAt: Instant = Instant.parse("2026-09-03T01:00:00Z")
    val verdictCreatedAt: Instant = Instant.parse("2026-09-03T02:00:00Z")
    const val FINAL_CANDIDATE = "0123456789abcdef0123456789abcdef01234567"
    const val SOURCE_COMMIT = "fedcba9876543210fedcba9876543210fedcba98"

    val keyholders: List<Keyholder> = ReviewScope.entries.map { scope ->
        Keyholder(scope, "urn:bgow-final-review:${scope.name.lowercase()}-reviewer-institution")
    }

    fun horizon(): ReservedRunHorizon =
        ReservedRunHorizon.of(runId, Rfc3339.format(runStart), Rfc3339.format(teardown))

    fun trustSetSchema(): ByteArray =
        Files.readAllBytes(Canon.root.resolve("packages/contracts/generated/evidence/final-reviewer-trust-set-v1.schema.json"))

    fun challengeSchema(): ByteArray =
        Files.readAllBytes(
            Canon.root.resolve(
                "packages/contracts/generated/evidence/final-review-keyholder-challenge-proof-v1.schema.json",
            ),
        )

    fun verdictSchema(): ByteArray =
        Files.readAllBytes(Canon.root.resolve("packages/contracts/generated/evidence/final-review-verdict-v1.schema.json"))

    fun requestSchema(): ByteArray =
        Files.readAllBytes(Canon.root.resolve("packages/contracts/generated/evidence/final-review-request-v1.schema.json"))

    fun catalogueBytes(): ByteArray = Files.readAllBytes(Canon.root.resolve("infra/key-management/catalogue.json"))

    /**
     * A register that covers every catalogue key.
     *
     * Every declared digest is a real SHA-256 of a distinct synthetic
     * SubjectPublicKeyInfo, so a collision with a reviewer key can only be
     * arranged deliberately.
     */
    fun runKeyRegister(overrides: Map<String, String> = emptyMap()): RunKeyRegister {
        val catalogue = catalogueBytes()
        return RunKeyRegister.of(catalogue, sha256Hex(catalogue), registerRows(overrides))
    }

    /** The register rows alone, so a test can present them by a route of its own. */
    fun registerRows(overrides: Map<String, String> = emptyMap()): Map<String, String> {
        val catalogue = catalogueBytes()
        val ids = Regex("\"key_id\":\"([^\"]+)\"").findAll(catalogue.toString(Charsets.UTF_8))
            .map { it.groupValues[1] }
            .toList()
        val rows = LinkedHashMap<String, String>()
        ids.forEach { id -> rows[id] = sha256Hex("synthetic-run-key-$id".toByteArray()) }
        rows.putAll(overrides)
        return rows
    }

    fun trustSetObject(
        holders: List<Keyholder> = keyholders,
        validFrom: Instant = rowValidFrom,
        validUntil: Instant = rowValidUntil,
        run: String = runId,
    ): JsonObject = jsonObject(
        "schema_version" to JsonInteger(1),
        "profile_id" to JsonString(Canon.profileId),
        "execution_overlay" to JsonString(Canon.executionOverlay),
        "run_id" to JsonString(run),
        "reviewers" to JsonArray(
            holders.map { holder ->
                jsonObject(
                    "scope" to JsonString(holder.scope.name),
                    "reviewer_id" to JsonString(holder.reviewerId),
                    "key_id" to JsonString(holder.keyId),
                    "algorithm" to JsonString("Ed25519"),
                    "public_key_spki_der_b64" to JsonString(holder.spkiB64),
                    "valid_from" to JsonString(Rfc3339.format(validFrom)),
                    "valid_until" to JsonString(Rfc3339.format(validUntil)),
                )
            },
        ),
    )

    fun trustSet(
        holders: List<Keyholder> = keyholders,
        register: RunKeyRegister = runKeyRegister(),
    ): FinalReviewerTrustSet {
        val bytes = Jcs.bytes(trustSetObject(holders))
        return FinalReviewerTrustSet.accept(bytes, trustSetSchema(), sha256Hex(bytes), horizon(), register)
    }

    /** The fourteen signed members plus the three unsigned ones. */
    fun proofObject(
        holder: Keyholder,
        trustSetSha256: String,
        nonce: ByteArray = ByteArray(32) { (holder.scope.ordinal * 32 + it).toByte() },
        issuedAt: Instant = challengeIssuedAt,
        window: Duration = Duration.ofSeconds(Canon.proofWindowSeconds),
        verifiedOffset: Duration = Duration.ofSeconds(60),
        run: String = runId,
        reservedStart: Instant = runStart,
        reservedEnd: Instant = teardown,
        scopeName: String = holder.scope.name,
        reviewerId: String = holder.reviewerId,
        keyId: String = holder.keyId,
        outcome: String = "PASS",
        signer: Keyholder = holder,
    ): JsonObject {
        val projection = jsonObject(
            "schema_version" to JsonInteger(1),
            "domain" to JsonString(Canon.challengeDomain),
            "profile_id" to JsonString(Canon.profileId),
            "execution_overlay" to JsonString(Canon.executionOverlay),
            "run_id" to JsonString(run),
            "reserved_run_start" to JsonString(Rfc3339.format(reservedStart)),
            "reserved_expires_at" to JsonString(Rfc3339.format(reservedEnd)),
            "final_reviewer_trust_set_sha256" to JsonString(trustSetSha256),
            "review_scope" to JsonString(scopeName),
            "reviewer_id" to JsonString(reviewerId),
            "key_id" to JsonString(keyId),
            "nonce" to JsonString(b64u(nonce)),
            "issued_at" to JsonString(Rfc3339.format(issuedAt)),
            "expires_at" to JsonString(Rfc3339.format(issuedAt.plus(window))),
        )
        val signature = signer.sign(Jcs.bytes(projection))
        return projection
            .with("signature_b64", JsonString(b64u(signature)))
            .with("verified_at", JsonString(Rfc3339.format(issuedAt.plus(verifiedOffset))))
            .with("outcome", JsonString(outcome))
    }

    fun proofBytes(holder: Keyholder, trustSetSha256: String): ByteArray =
        Jcs.bytes(proofObject(holder, trustSetSha256))

    fun verifiedProofs(trustSet: FinalReviewerTrustSet): List<KeyholderChallengeProof> =
        keyholders.map { holder ->
            KeyholderChallengeVerifier.verify(
                proofBytes(holder, trustSet.sha256),
                challengeSchema(),
                trustSet,
                horizon(),
            )
        }

    fun timeline(base: Instant = challengeIssuedAt): ActivationTimeline = ActivationTimeline.of(
        mapOf(
            ActivationStep.EXTERNAL_HANDOFF_READINESS_VERIFIED to base.plusSeconds(70),
            ActivationStep.BOOTSTRAP_SIGNED to base.plusSeconds(100),
            ActivationStep.TEARDOWN_TRIGGER_INSTALLED to base.plusSeconds(130),
            ActivationStep.NONCES_CONSUMED to base.plusSeconds(160),
            ActivationStep.RUN_ACTIVATED to base.plusSeconds(160),
            ActivationStep.CONTEXT_LOCK_WRITTEN to base.plusSeconds(160),
        ),
    )

    fun requestBytes(
        trustSet: FinalReviewerTrustSet,
        sourceCommit: String = SOURCE_COMMIT,
    ): ByteArray = FinalReviewInputs.requestBytes(
        schemaBytes = requestSchema(),
        trustSet = trustSet,
        horizon = horizon(),
        sourceCommit = sourceCommit,
        releaseManifestDigest = sha256Hex("release-manifest".toByteArray()),
        evidenceIndexPayloadDigest = sha256Hex("evidence-index".toByteArray()),
        evidenceIndexDsseDigest = sha256Hex("evidence-index-dsse".toByteArray()),
        releaseBindingDsseDigest = sha256Hex("release-binding-dsse".toByteArray()),
        realTeardownObservationDigest = sha256Hex("teardown-observation".toByteArray()),
        requestedAt = requestedAt,
    )

    fun verdictPayload(
        holder: Keyholder,
        request: FinalReviewRequest,
        outcome: String = "PASS",
        createdAt: Instant = verdictCreatedAt,
        candidate: String = FINAL_CANDIDATE,
        supersedes: String = FinalReviewVerdicts.NO_SUPERSEDED_ENVELOPE,
        scopeName: String = holder.scope.name,
        reviewerId: String = holder.reviewerId,
        run: String = runId,
    ): JsonObject = jsonObject(
        "schema_version" to JsonInteger(1),
        "domain" to JsonString(Canon.verdictDomain),
        "profile_id" to JsonString(Canon.profileId),
        "execution_overlay" to JsonString(Canon.executionOverlay),
        "run_id" to JsonString(run),
        "review_scope" to JsonString(scopeName),
        "reviewer_id" to JsonString(reviewerId),
        "final_review_request_sha256" to JsonString(request.sha256),
        "final_candidate_commit" to JsonString(candidate),
        "created_at" to JsonString(Rfc3339.format(createdAt)),
        "outcome" to JsonString(outcome),
        "supersedes_digest" to JsonString(supersedes),
        "retention_until" to JsonString(Rfc3339.format(createdAt.plus(Duration.ofDays(Canon.retentionDays)))),
        "privacy_classification" to JsonString("D0_NON_IDENTITY_REVIEW_METADATA"),
    )

    fun envelope(payload: JsonObject, signer: Keyholder, keyId: String = signer.keyId): ByteArray {
        val payloadBytes = Jcs.bytes(payload)
        val signature = signer.sign(
            FinalReviewVerdicts.preAuthenticationEncoding(Canon.verdictPayloadType, payloadBytes),
        )
        return Jcs.bytes(
            jsonObject(
                "payload" to JsonString(Base64.getEncoder().encodeToString(payloadBytes)),
                "payloadType" to JsonString(Canon.verdictPayloadType),
                "signatures" to JsonArray(
                    listOf(
                        jsonObject(
                            "keyid" to JsonString(keyId),
                            "sig" to JsonString(Base64.getEncoder().encodeToString(signature)),
                        ),
                    ),
                ),
            ),
        )
    }

    fun passingEnvelopes(request: FinalReviewRequest): List<ByteArray> =
        keyholders.map { holder -> envelope(verdictPayload(holder, request), holder) }
}
