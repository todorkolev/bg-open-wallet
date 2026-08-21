package bg.openwallet.integration.finalreview

import java.time.Duration
import java.time.Instant

/** The three review scopes, in the profile's UTF-8 ascending order. */
enum class ReviewScope { PRIVACY, SECURITY, TECHNICAL }

/**
 * The reserved run identity and horizon that `.50` fixes before it signs
 * anything.
 *
 * This is a value, not a run: nothing here starts, contacts or authenticates a
 * runtime. It exists so the offline verifier can require that a challenge proof
 * binds the exact horizon that is later signed as `run_start`/`expires_at`.
 */
class ReservedRunHorizon private constructor(
    val runId: String,
    val runStart: Instant,
    val expiresAt: Instant,
) {
    companion object {
        /**
         * `baseline/conformance-profile.md`, "Synthetic run horizon": planned
         * teardown is `expires_at`, strictly more than 24 hours and at most
         * 30 days after `run_start`.
         */
        val MINIMUM_RUN_DURATION: Duration = Duration.ofHours(24)
        val MAXIMUM_RUN_DURATION: Duration = Duration.ofDays(30)
        private val RUN_ID_GRAMMAR = Regex("^[A-Za-z0-9_-]{22}$")

        fun of(runId: String, runStart: String, expiresAt: String): ReservedRunHorizon {
            require(
                RUN_ID_GRAMMAR.matches(runId) && Base64Url.decodeOrNull(runId)?.size == 16,
                FinalReviewRejectionReason.WRONG_RUN,
                "run_id is not 16 base64url octets: $runId",
            )
            val start = Rfc3339.parse(runStart, FinalReviewRejectionReason.RESERVED_HORIZON_INVALID, "run_start")
            val end = Rfc3339.parse(expiresAt, FinalReviewRejectionReason.RESERVED_HORIZON_INVALID, "expires_at")
            val duration = Duration.between(start, end)
            require(
                duration > MINIMUM_RUN_DURATION,
                FinalReviewRejectionReason.RESERVED_HORIZON_INVALID,
                "run duration $duration is not strictly greater than $MINIMUM_RUN_DURATION",
            )
            require(
                duration <= MAXIMUM_RUN_DURATION,
                FinalReviewRejectionReason.RESERVED_HORIZON_INVALID,
                "run duration $duration exceeds $MAXIMUM_RUN_DURATION",
            )
            return ReservedRunHorizon(runId, start, end)
        }
    }
}

/**
 * The exhaustive offline enumeration of every logical key the synthetic run and
 * the typed `OPS-KEYS` broker may hold.
 *
 * It is built from the exact canonical `infra/key-management/catalogue.json`
 * octets the caller supplies, under a caller-held digest pin, and it must
 * declare one row for every catalogue key. An incomplete or invented register
 * is [FinalReviewRejectionReason.INCOMPLETE_RUN_KEY_REGISTER] rather than a
 * silent pass, so an empty register cannot buy admission for a run key.
 *
 * This module never reads the catalogue, never calls the broker and never holds
 * a run-scoped identity; the register is a pure comparison table over public
 * SubjectPublicKeyInfo digests.
 */
class RunKeyRegister private constructor(
    val catalogueSha256: String,
    sourceCoveredKeyIds: Set<String>,
    sourceKeyIdBySpkiSha256: Map<String, String>,
) {
    val coveredKeyIds: Set<String> = frozenSet(sourceCoveredKeyIds)
    private val keyIdBySpkiSha256: Map<String, String> = frozenMap(sourceKeyIdBySpkiSha256)

    /** The catalogue key this public key belongs to, or `null` when it is out of run. */
    fun classify(spkiSha256: String): String? = keyIdBySpkiSha256[spkiSha256]

    companion object {
        /**
         * The declared value for a catalogue row that has no asymmetric public
         * key at all — the symmetric and platform-distribution classes.
         */
        const val NO_ASYMMETRIC_PUBLIC_KEY = "NO_ASYMMETRIC_PUBLIC_KEY"
        private val DIGEST_GRAMMAR = Regex("^[0-9a-f]{64}$")

        fun of(
            catalogueBytes: ByteArray,
            callerPinnedCatalogueSha256: String,
            spkiSha256ByKeyId: Map<String, String>,
        ): RunKeyRegister {
            // Both external inputs are snapshotted before either is read. The
            // catalogue octets are digested and parsed, and the register is
            // checked for coverage and then turned into the lookup table, so
            // each would otherwise be read twice: the pin would attest to one
            // catalogue while another was parsed, and the coverage check would
            // pass for one register while the table was built from another.
            val catalogueOctets = snapshotOf(catalogueBytes)
            val register = frozenMap(spkiSha256ByKeyId)
            val actual = Digests.sha256(catalogueOctets)
            require(
                DIGEST_GRAMMAR.matches(callerPinnedCatalogueSha256),
                FinalReviewRejectionReason.CALLER_PIN_MISSING,
                "the catalogue pin is not a lowercase-hex SHA-256",
            )
            require(
                Digests.digestsMatch(actual, callerPinnedCatalogueSha256),
                FinalReviewRejectionReason.CALLER_PIN_MISMATCH,
                "catalogue digest $actual does not equal the caller pin",
            )
            val parsed = try {
                StrictJson.parse(catalogueOctets)
            } catch (failure: IllegalArgumentException) {
                refuse(
                    FinalReviewRejectionReason.INCOMPLETE_RUN_KEY_REGISTER,
                    "the key catalogue does not parse: ${failure.message}",
                )
            }
            val root = parsed.asObject()
                ?: refuse(FinalReviewRejectionReason.INCOMPLETE_RUN_KEY_REGISTER, "catalogue root is not an object")
            val catalogue = root.array("key_catalog")
                ?: refuse(FinalReviewRejectionReason.INCOMPLETE_RUN_KEY_REGISTER, "catalogue has no key_catalog")
            val catalogueKeyIds = catalogue.values.map { row ->
                row.asObject()?.string("key_id")
                    ?: refuse(
                        FinalReviewRejectionReason.INCOMPLETE_RUN_KEY_REGISTER,
                        "a key_catalog row has no key_id",
                    )
            }.toSet()
            require(
                register.keys == catalogueKeyIds,
                FinalReviewRejectionReason.INCOMPLETE_RUN_KEY_REGISTER,
                "register covers ${register.size} of ${catalogueKeyIds.size} catalogue keys; " +
                    "missing=${(catalogueKeyIds - register.keys).sorted()} " +
                    "unknown=${(register.keys - catalogueKeyIds).sorted()}",
            )
            val byDigest = LinkedHashMap<String, String>()
            register.toSortedMap().forEach { (keyId, digest) ->
                if (digest == NO_ASYMMETRIC_PUBLIC_KEY) return@forEach
                require(
                    DIGEST_GRAMMAR.matches(digest),
                    FinalReviewRejectionReason.INCOMPLETE_RUN_KEY_REGISTER,
                    "register row $keyId is neither a lowercase-hex SHA-256 nor $NO_ASYMMETRIC_PUBLIC_KEY",
                )
                val previous = byDigest.put(digest, keyId)
                require(
                    previous == null,
                    FinalReviewRejectionReason.INCOMPLETE_RUN_KEY_REGISTER,
                    "register rows $previous and $keyId declare the same public key",
                )
            }
            return RunKeyRegister(actual, catalogueKeyIds, byDigest)
        }
    }
}

/**
 * One accepted `final-reviewer-trust-set-v1` row.
 *
 * The constructor is private and [Companion.of] is the only factory, so a row
 * exists only where its own scope, key encoding, key-id derivation, key
 * provenance and validity interval all held. There is no second entry point
 * that accepts already-computed field values.
 */
class ReviewerRow private constructor(
    val scope: ReviewScope,
    val reviewerId: String,
    val keyId: String,
    val publicKey: ReviewerPublicKey,
    val validFrom: Instant,
    val validUntil: Instant,
) {
    /** `valid_from` is inclusive and `valid_until` is exclusive. */
    fun covers(instant: Instant): Boolean = !instant.isBefore(validFrom) && instant.isBefore(validUntil)

    companion object {
        internal fun of(
            member: JsonObject,
            index: Int,
            horizon: ReservedRunHorizon,
            runKeys: RunKeyRegister,
        ): ReviewerRow {
            val scopeName = member.string("scope")
                ?: refuse(FinalReviewRejectionReason.SCHEMA_VIOLATION, "reviewers[$index].scope is absent")
            val scope = ReviewScope.entries.firstOrNull { it.name == scopeName }
                ?: refuse(FinalReviewRejectionReason.WRONG_SCOPE_SET, "unknown scope $scopeName")
            val encoded = member.string("public_key_spki_der_b64")
                ?: refuse(FinalReviewRejectionReason.SCHEMA_VIOLATION, "reviewers[$index] has no public key")
            val der = Base64Url.decodeOrNull(encoded)
                ?: refuse(
                    FinalReviewRejectionReason.NOT_AN_RFC8410_ED25519_PUBLIC_KEY,
                    "reviewers[$index].public_key_spki_der_b64 is not unpadded base64url",
                )
            val publicKey = ReviewerPublicKey.of(der)
            val keyId = member.string("key_id")
                ?: refuse(FinalReviewRejectionReason.SCHEMA_VIOLATION, "reviewers[$index] has no key_id")
            require(
                Digests.digestsMatch(keyId, publicKey.spkiSha256),
                FinalReviewRejectionReason.KEY_ID_IS_NOT_THE_SPKI_DIGEST,
                "reviewers[$index].key_id $keyId is not SHA-256 of the decoded SubjectPublicKeyInfo",
            )
            runKeys.classify(publicKey.spkiSha256)?.let { catalogueKeyId ->
                refuse(
                    FinalReviewRejectionReason.FORBIDDEN_KEY_PROVENANCE,
                    "reviewers[$index] presents run/OPS-KEYS logical key $catalogueKeyId",
                )
            }

            val validFrom = Rfc3339.parse(
                member.string("valid_from") ?: "",
                FinalReviewRejectionReason.ROW_VALIDITY_INTERVAL,
                "reviewers[$index].valid_from",
            )
            val validUntil = Rfc3339.parse(
                member.string("valid_until") ?: "",
                FinalReviewRejectionReason.ROW_VALIDITY_INTERVAL,
                "reviewers[$index].valid_until",
            )
            require(
                !validFrom.isAfter(horizon.runStart),
                FinalReviewRejectionReason.ROW_VALIDITY_INTERVAL,
                "reviewers[$index].valid_from $validFrom is after run_start ${horizon.runStart}",
            )
            require(
                validUntil.isAfter(horizon.expiresAt.plus(FinalReviewerTrustSet.VALID_UNTIL_MARGIN)),
                FinalReviewRejectionReason.ROW_VALIDITY_INTERVAL,
                "reviewers[$index].valid_until $validUntil is not strictly after " +
                    "${horizon.expiresAt.plus(FinalReviewerTrustSet.VALID_UNTIL_MARGIN)}",
            )
            require(
                !validUntil.isAfter(horizon.runStart.plus(FinalReviewerTrustSet.MAXIMUM_VALIDITY_FROM_RUN_START)),
                FinalReviewRejectionReason.ROW_VALIDITY_INTERVAL,
                "reviewers[$index].valid_until $validUntil is after run_start plus " +
                    "${FinalReviewerTrustSet.MAXIMUM_VALIDITY_FROM_RUN_START}",
            )

            val reviewerId = member.string("reviewer_id")
                ?: refuse(FinalReviewRejectionReason.SCHEMA_VIOLATION, "reviewers[$index] has no reviewer_id")
            return ReviewerRow(scope, reviewerId, keyId, publicKey, validFrom, validUntil)
        }
    }
}

/**
 * An accepted G1 `final-reviewer-trust-set-v1`.
 *
 * The private constructor is the point: an instance exists only where every
 * schema assertion, every semantic rule and the caller's out-of-band digest pin
 * held. No caller can assemble one from an unverified file.
 */
class FinalReviewerTrustSet private constructor(
    val sha256: String,
    val runId: String,
    sourceRows: List<ReviewerRow>,
) {
    val rows: List<ReviewerRow> = frozenList(sourceRows)

    fun row(scope: ReviewScope): ReviewerRow = rows.single { it.scope == scope }

    companion object {
        const val SCHEMA_ID = "urn:bgow:generated:final-reviewer-trust-set-v1:1"
        const val PROFILE_ID = "onboarding-synthetic-v1"
        const val EXECUTION_OVERLAY = "SYNTHETIC_E2E_V1"

        /**
         * `baseline/test-profiles/onboarding-synthetic-v1.yaml`, `validity_rule`:
         * each exclusive `valid_until` is strictly after `expires_at` plus 24
         * hours and not after `run_start` plus 180 days.
         */
        val VALID_UNTIL_MARGIN: Duration = Duration.ofHours(24)
        val MAXIMUM_VALIDITY_FROM_RUN_START: Duration = Duration.ofDays(180)
        private val DIGEST_GRAMMAR = Regex("^[0-9a-f]{64}$")

        /**
         * @param trustSetBytes the exact stored JCS octets
         * @param schemaBytes the committed generated schema for this artefact
         * @param callerPinnedSha256 the digest the caller retains out of band;
         *   canon is explicit that the file, the context, the request, the
         *   archive and the verdict may none of them self-assert this anchor,
         *   so it is a required parameter with no default
         * @param horizon the reserved run identity and horizon
         * @param runKeys the exhaustive register of run and `OPS-KEYS` keys
         */
        fun accept(
            trustSetBytes: ByteArray,
            schemaBytes: ByteArray,
            callerPinnedSha256: String,
            horizon: ReservedRunHorizon,
            runKeys: RunKeyRegister,
        ): FinalReviewerTrustSet {
            // The stored octets are snapshotted and digested before anything
            // reads them again, so the digest this type carries — the anchor
            // every proof and verdict is pinned against — is provably of the
            // same octets that were canonicalised and schema-checked below.
            val octets = snapshotOf(trustSetBytes)
            val actual = Digests.sha256(octets)
            val schema = JsonSchema.parse(schemaBytes)
            require(
                schema.id == SCHEMA_ID,
                FinalReviewRejectionReason.WRONG_SCHEMA_SUPPLIED,
                "expected $SCHEMA_ID, got ${schema.id}",
            )
            val root = exactJcsObject(octets, schema, "final-reviewer-trust-set-v1")

            require(
                DIGEST_GRAMMAR.matches(callerPinnedSha256),
                FinalReviewRejectionReason.CALLER_PIN_MISSING,
                "the trust-set pin is not a lowercase-hex SHA-256",
            )
            require(
                Digests.digestsMatch(actual, callerPinnedSha256),
                FinalReviewRejectionReason.CALLER_PIN_MISMATCH,
                "trust-set digest $actual does not equal the caller pin",
            )

            require(
                root.string("profile_id") == PROFILE_ID,
                FinalReviewRejectionReason.WRONG_PROFILE,
                "profile_id is ${root.string("profile_id")}",
            )
            require(
                root.string("execution_overlay") == EXECUTION_OVERLAY,
                FinalReviewRejectionReason.WRONG_OVERLAY,
                "execution_overlay is ${root.string("execution_overlay")}",
            )
            require(
                root.string("run_id") == horizon.runId,
                FinalReviewRejectionReason.WRONG_RUN,
                "run_id ${root.string("run_id")} is not the reserved ${horizon.runId}",
            )

            val reviewers = root.array("reviewers")
                ?: refuse(FinalReviewRejectionReason.SCHEMA_VIOLATION, "reviewers is not an array")
            val rows = reviewers.values.mapIndexed { index, value ->
                val member = value.asObject()
                    ?: refuse(FinalReviewRejectionReason.SCHEMA_VIOLATION, "reviewers[$index] is not an object")
                ReviewerRow.of(member, index, horizon, runKeys)
            }

            require(
                rows.map { it.scope } == ReviewScope.entries.toList(),
                FinalReviewRejectionReason.WRONG_SCOPE_ORDER,
                "rows are ${rows.map { it.scope }}, expected ${ReviewScope.entries.toList()}",
            )
            requireDistinct(rows.map { it.reviewerId }, "reviewer_id")
            requireDistinct(rows.map { it.keyId }, "key_id")
            requireDistinct(rows.map { it.publicKey.spkiSha256 }, "decoded SubjectPublicKeyInfo")

            return FinalReviewerTrustSet(actual, horizon.runId, rows)
        }

        /**
         * The only helper here that reads its list twice, and the only one that
         * may: it is private to this companion and every call site above hands
         * it a list derived one line earlier from the accepted rows, so there is
         * no externally supplied collection for a second read to reach.
         */
        private fun requireDistinct(values: List<String>, member: String) {
            require(
                values.toSet().size == values.size,
                FinalReviewRejectionReason.NOT_PAIRWISE_DISTINCT,
                "$member is shared across rows",
            )
        }

    }
}

/**
 * Parses one artefact as exact RFC 8785 JCS and validates it against its
 * committed schema.
 *
 * Re-canonicalising and comparing the octets is what makes a re-serialised,
 * member-reordered, whitespace-padded or otherwise mutated artefact a refusal
 * rather than an accepted equivalent.
 */
internal fun exactJcsObject(bytes: ByteArray, schema: JsonSchema, label: String): JsonObject {
    // The size rule, the parse and the re-canonicalisation comparison are three
    // reads, so they read one snapshot: an artefact whose octets changed between
    // being measured, parsed and compared would otherwise be accepted as the
    // canonical form of content it does not hold.
    val octets = snapshotOf(bytes)
    val maximum = schema.maximumBytes
    if (maximum != null) {
        require(
            octets.size <= maximum,
            FinalReviewRejectionReason.OVERSIZE_ARTEFACT,
            "$label is ${octets.size} octets, the profile maximum is $maximum",
        )
    }
    val parsed = try {
        StrictJson.parse(octets)
    } catch (failure: IllegalArgumentException) {
        refuse(FinalReviewRejectionReason.NOT_EXACT_JCS, "$label does not parse: ${failure.message}")
    }
    val root = parsed.asObject()
        ?: refuse(FinalReviewRejectionReason.NOT_EXACT_JCS, "$label is not a JSON object")
    require(
        Jcs.bytes(root).contentEquals(octets),
        FinalReviewRejectionReason.NOT_EXACT_JCS,
        "$label octets are not the RFC 8785 canonical form of their own content",
    )
    val violations = schema.validate(root)
    val violationSummary = StringBuilder()
    for (violation in violations) {
        if (violationSummary.isNotEmpty()) violationSummary.append(", ")
        violationSummary.append(violation.instancePath).append('@').append(violation.schemaPath)
    }
    require(
        violations.isEmpty(),
        FinalReviewRejectionReason.SCHEMA_VIOLATION,
        "$label violates $violationSummary",
    )
    return root
}
