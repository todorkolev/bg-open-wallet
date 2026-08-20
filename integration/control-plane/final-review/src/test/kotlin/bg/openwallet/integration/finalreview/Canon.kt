package bg.openwallet.integration.finalreview

import java.nio.file.Files
import java.nio.file.Path

/**
 * The canon oracle.
 *
 * Every expected value below is extracted from `baseline/`, `docs/` or the
 * committed generated schema bytes by plain text scanning. Nothing here parses
 * JSON with this module's own reader or reads a constant from the
 * implementation it judges, so a wrong implementation constant cannot make its
 * own expectation agree with it.
 */
internal object Canon {
    val root: Path = Path.of("/workspace")

    fun text(relative: String): String = Files.readString(root.resolve(relative))

    val profile: String by lazy { text("baseline/test-profiles/onboarding-synthetic-v1.yaml") }
    val conformance: String by lazy { text("baseline/conformance-profile.md") }
    val opsEvidence: String by lazy { text("docs/components/ops-evidence.md") }
    val opsPlatform: String by lazy { text("docs/components/ops-platform.md") }
    val evidenceReadme: String by lazy { text("docs/evidence/README.md") }
    val qualityGates: String by lazy { text("docs/delivery/quality-gates.md") }

    fun schema(name: String): String = text("packages/contracts/generated/evidence/$name.schema.json")

    /** The first capture of [expression] in [haystack], or a named oracle failure. */
    fun capture(haystack: String, expression: String, label: String): String =
        Regex(expression).find(haystack)?.groupValues?.get(1)
            ?: throw AssertionError("canon oracle: '$label' is absent; the expression $expression matched nothing")

    fun captureInt(haystack: String, expression: String, label: String): Long =
        capture(haystack, expression, label).toLong()

    /**
     * The `- value` rows of the YAML block introduced by the first occurrence of
     * [key] at or after the line that first contains [anchor].
     */
    fun listAfter(anchor: String, key: String): List<String> {
        val lines = profile.lines()
        val anchorLine = lines.indexOfFirst { it.contains(anchor) }
        if (anchorLine < 0) throw AssertionError("canon oracle: anchor '$anchor' is absent from the profile")
        val keyLine = (anchorLine until lines.size).firstOrNull { lines[it].trimEnd().endsWith("$key:") }
            ?: throw AssertionError("canon oracle: '$key' is absent after '$anchor'")
        val indent = lines[keyLine].length - lines[keyLine].trimStart().length
        val values = mutableListOf<String>()
        var cursor = keyLine + 1
        while (cursor < lines.size) {
            val line = lines[cursor]
            if (line.isBlank()) break
            val lineIndent = line.length - line.trimStart().length
            if (lineIndent <= indent) break
            val trimmed = line.trim()
            if (trimmed.startsWith("- ")) values += trimmed.removePrefix("- ").trim()
            cursor++
        }
        if (values.isEmpty()) throw AssertionError("canon oracle: '$key' after '$anchor' has no rows")
        return values
    }

    /** The scalar of the first `key: value` line at or after [anchor]. */
    fun scalarAfter(anchor: String, key: String): String {
        val lines = profile.lines()
        val anchorLine = lines.indexOfFirst { it.contains(anchor) }
        if (anchorLine < 0) throw AssertionError("canon oracle: anchor '$anchor' is absent from the profile")
        val row = (anchorLine until lines.size).firstOrNull { lines[it].trim().startsWith("$key: ") }
            ?: throw AssertionError("canon oracle: '$key' is absent after '$anchor'")
        return lines[row].trim().removePrefix("$key: ").trim()
    }

    // -- values the implementation must equal ------------------------------

    /** `expires_at_rule: EXACT_ISSUED_AT_PLUS_300_SECONDS_...` */
    val proofWindowSeconds: Long by lazy {
        captureInt(profile, "EXACT_ISSUED_AT_PLUS_(\\d+)_SECONDS", "proof window")
    }

    /** The same number, independently, from the generated schema's semantic rules. */
    val proofWindowSecondsFromSchema: Long by lazy {
        captureInt(
            schema("final-review-keyholder-challenge-proof-v1"),
            "PROOF_EXPIRES_AT_EQUALS_ISSUED_AT_PLUS_(\\d+)_SECONDS",
            "proof window (schema)",
        )
    }

    val nonceOctets: Long by lazy {
        captureInt(profile, "BASE64URL_NO_PADDING_EXACTLY_(\\d+)_OS_CSPRNG_OCTETS_ONE_USE", "nonce octets")
    }

    val signatureOctets: Long by lazy {
        captureInt(
            profile,
            "BASE64URL_NO_PADDING_EXACTLY_(\\d+)_ED25519_SIGNATURE_OCTETS",
            "Ed25519 signature octets",
        )
    }

    val spkiOctets: Long by lazy {
        captureInt(
            schema("final-reviewer-trust-set-v1"),
            "\"x-bgow-decoded-octets\": (\\d+)",
            "SubjectPublicKeyInfo octets",
        )
    }

    val retentionDays: Long by lazy {
        captureInt(profile, "CREATED_AT_PLUS_(\\d+)_DAYS", "verdict retention")
    }

    val validUntilMarginHours: Long by lazy {
        captureInt(profile, "STRICTLY_AFTER_EXPIRES_AT_PLUS_(\\d+)_HOURS", "trust-set validity margin")
    }

    val validUntilMaximumDays: Long by lazy {
        captureInt(profile, "AND_NOT_AFTER_RUN_START_PLUS_(\\d+)_DAYS", "trust-set validity ceiling")
    }

    /** `baseline/conformance-profile.md`, "Synthetic run horizon". */
    val minimumRunHours: Long by lazy {
        captureInt(conformance, "strictly more than (\\d+) hours and at most \\d+ days after", "minimum run")
    }

    val maximumRunDays: Long by lazy {
        captureInt(conformance, "strictly more than \\d+ hours and at most (\\d+) days after", "maximum run")
    }

    val challengeDomain: String by lazy {
        capture(
            schema("final-review-keyholder-challenge-proof-v1"),
            "\"const\": \"(BGOW_FINAL_REVIEW_KEYHOLDER_CHALLENGE_V\\d+)\"",
            "challenge domain",
        )
    }

    val verdictDomain: String by lazy {
        capture(
            schema("final-review-verdict-v1"),
            "\"const\": \"(BGOW_FINAL_REVIEW_VERDICT_V\\d+)\"",
            "verdict domain",
        )
    }

    val requestDomain: String by lazy {
        capture(
            schema("final-review-request-v1"),
            "\"const\": \"(BGOW_FINAL_REVIEW_REQUEST_V\\d+)\"",
            "request domain",
        )
    }

    val verdictPayloadType: String by lazy {
        capture(profile, "payload_type: (application/vnd\\.bg-open-wallet\\.final-review-verdict[^\\s]*)", "payload type")
    }

    val profileId: String by lazy {
        capture(schema("final-reviewer-trust-set-v1"), "\"const\": \"(onboarding-synthetic-v1)\"", "profile id")
    }

    val executionOverlay: String by lazy {
        capture(schema("final-reviewer-trust-set-v1"), "\"const\": \"(SYNTHETIC_E2E_V1)\"", "execution overlay")
    }

    val trustSetMaximumBytes: Long by lazy {
        captureInt(schema("final-reviewer-trust-set-v1"), "\"x-bgow-maximum-bytes\": (\\d+)", "trust-set cap")
    }

    /** The three scopes, from the generated request schema's own enum. */
    val scopeEnum: List<String> by lazy {
        Regex("\"enum\": \\[\\s*([^\\]]*)\\]")
            .find(schema("final-review-request-v1"))
            ?.groupValues?.get(1)
            ?.split(",")
            ?.map { it.trim().trim('"') }
            ?.filter { it.isNotEmpty() }
            ?: throw AssertionError("canon oracle: the request schema declares no scope enum")
    }

    /**
     * `docs/delivery/quality-gates.md`, DOD-007: the members the signed
     * projection must carry, which canon states separately from the proof's own
     * `expires_at`. Extracted from the gate text rather than restated here.
     */
    val challengeHorizonMembers: List<String> by lazy {
        val clause = capture(
            qualityGates,
            "signed projection \u0441\u044a\u0434\u044a\u0440\u0436\u0430 exact ([^.]+?), " +
                "\u043e\u0442\u0434\u0435\u043b\u043d\u043e \u043e\u0442 proof",
            "DOD-007 signed projection members",
        )
        Regex("`([a-z_]+)`").findAll(clause).map { it.groupValues[1] }.toList()
    }

    /**
     * `docs/components/ops-evidence.md`: the scopes of the three trust-set rows,
     * read out of the component document rather than assumed.
     */
    val trustSetScopes: List<String> by lazy {
        val clause = capture(
            opsEvidence,
            "SPKI \u0440\u0435\u0434\u0430 \u0437\u0430 ([^.]+?);",
            "ops-evidence trust-set scopes",
        )
        Regex("`([A-Z]+)`").findAll(clause).map { it.groupValues[1] }.toList()
    }

    val proofExactFields: List<String> by lazy { listAfter("keyholder_challenge_proof:", "exact_fields") }

    val signedProjectionFields: List<String> by lazy {
        listAfter("keyholder_challenge_proof:", "signed_projection_exact_fields")
    }

    val trustSetExactFields: List<String> by lazy { listAfter("final_reviewer_trust_set:", "exact_fields") }

    val reviewerRowExactFields: List<String> by lazy {
        listAfter("final_reviewer_trust_set:", "reviewer_row_exact_fields")
    }

    fun schemaId(name: String): String = capture(schema(name), "\"\\\$id\": \"([^\"]+)\"", "$name \$id")
}
