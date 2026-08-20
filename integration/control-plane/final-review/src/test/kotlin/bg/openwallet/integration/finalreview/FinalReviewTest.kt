package bg.openwallet.integration.finalreview

import java.nio.file.Files

private fun executableSource(path: java.nio.file.Path): String =
    Files.readString(path)
        .replace(Regex("/\\*.*?\\*/", RegexOption.DOT_MATCHES_ALL), " ")
        .lines()
        .joinToString("\n") { it.substringBefore("//") }

/**
 * One acceptance obligation per test.
 *
 * The mapping is machine-checked in both directions below: an obligation that
 * names an absent test fails, and a test that discharges no obligation fails.
 */
private val obligations: Map<String, String> = linkedMapOf(
    "O-AC1-01-three-scope-specific-pairwise-distinct-out-of-run-keys" to "trust-set-contract",
    "O-AC1-02-caller-pin-is-the-only-trust-anchor" to "trust-set-caller-pin",
    "O-AC1-03-one-ed25519-signature-per-envelope-from-the-matching-row" to "verdict-envelope-contract",
    "O-AC1-04-exact-request-candidate-and-scope-binding" to "verdict-binding",
    "O-AC1-05-no-runtime-run-ops-keys-or-evidence-dsse-signer-key" to "no-run-or-ops-keys-key",
    "O-AC2-01-missing-extra-duplicate-stale-superseded-and-lineage-detection" to "verdict-lineage-and-cardinality",
    "O-AC2-02-success-cannot-be-fabricated-and-fail-is-not-laundered" to "no-fabricated-success",
    "O-AC2-03-producer-supplies-inputs-and-writes-no-canonical-artefact" to "producer-supplies-inputs-only",
    "O-AC2-04-no-runtime-no-run-scope-and-no-write-capability" to "structural-isolation",
    "O-AC3-01-exact-jcs-signed-projection-and-direct-ed25519" to "challenge-proof-contract",
    "O-AC3-02-reserved-horizon-is-distinct-from-and-equal-to-the-bootstrap-horizon" to "challenge-horizon-binding",
    "O-AC3-03-thirty-two-octet-one-use-nonce-consumed-atomically" to "challenge-nonce-one-use",
    "O-AC3-04-three-ordered-pass-proofs-and-the-complete-activation-transaction" to "challenge-activation-order",
    "O-AC3-05-shared-cross-scope-wrong-pin-identity-interval-and-outcome-refusals" to "challenge-refusals",
    "O-AC3-06-private-key-import-is-unrepresentable" to "private-key-import-unrepresentable",
    "O-AC3-07-validated-state-survives-post-validation-mutation-and-mid-validation-substitution"
        to "post-validation-mutation",
    "O-ALL-01-implementation-constants-equal-canon" to "canon-oracle",
    "O-ALL-02-exact-rfc8785-jcs-against-externally-authored-octets" to "jcs-conformance",
    "O-ALL-03-validated-state-is-a-snapshot-not-a-caller-held-reference" to "no-retained-mutable-state",
    "O-ALL-04-refusal-harness-requires-the-exact-named-reason" to "refusal-harness-contract",
)

private val tests = linkedMapOf<String, () -> Unit>(
    "canon-oracle" to ::testCanonOracle,
    "jcs-conformance" to ::testJcsAgainstCommittedCanonicalOctets,
    "trust-set-contract" to ::testTrustSetContract,
    "trust-set-caller-pin" to ::testTrustSetCallerPin,
    "no-run-or-ops-keys-key" to ::testNoRunOrOpsKeysKey,
    "private-key-import-unrepresentable" to ::testPrivateKeyImportIsUnrepresentable,
    "challenge-proof-contract" to ::testChallengeProofContract,
    "challenge-horizon-binding" to ::testChallengeHorizonBinding,
    "challenge-nonce-one-use" to ::testChallengeNonceOneUse,
    "challenge-activation-order" to ::testChallengeActivationOrder,
    "challenge-refusals" to ::testChallengeRefusals,
    "post-validation-mutation" to ::testPostValidationMutation,
    "verdict-envelope-contract" to ::testVerdictEnvelopeContract,
    "verdict-binding" to ::testVerdictBinding,
    "verdict-lineage-and-cardinality" to ::testVerdictLineageAndCardinality,
    "no-fabricated-success" to ::testNoFabricatedSuccess,
    "structural-isolation" to ::testStructuralIsolation,
    "no-retained-mutable-state" to ::testNoRetainedMutableState,
    "producer-supplies-inputs-only" to ::testProducerSuppliesInputsOnly,
    "refusal-harness-contract" to ::testRefusalHarnessContract,
)

/**
 * The only exception type any test helper may catch.
 *
 * A test that swallowed the failure it is named for would still be counted as
 * executed, so the test sources themselves are scanned for the one construct
 * that can do it.
 */
private val approvedCatchSites = listOf("Harness.kt:FinalReviewRejection")

/**
 * Reasons the committed schemas already make unreachable.
 *
 * Each is a deliberate second layer behind a `const`, `pattern` or `required`
 * assertion in `packages/contracts/generated/evidence/`, which refuses the same
 * input first. They are kept so that a future schema relaxation degrades to a
 * named refusal instead of silent acceptance, and listed here so that the
 * coverage check above stays honest about which rules the suite can provoke.
 */
private val unreachableByConstruction = setOf(
    // The committed schemas pin `profile_id`, `execution_overlay` and the scope
    // enum with `const`/`enum`, so drift is refused as SCHEMA_VIOLATION before
    // these checks are reached. They are kept so a future schema relaxation
    // degrades to a named refusal instead of silent acceptance.
    FinalReviewRejectionReason.WRONG_PROFILE,
    FinalReviewRejectionReason.WRONG_OVERLAY,
    FinalReviewRejectionReason.WRONG_SCOPE_SET,
    // Supersession is a hash chain whose links live inside the signed payload,
    // so a set in which every presented verdict is superseded would require a
    // SHA-256 cycle. The chain always has a root, or the reference is
    // unaccepted lineage.
    FinalReviewRejectionReason.SUPERSEDED_VERDICT,
)

private class SchemaAssertion(
    val schema: String,
    val assertion: String,
)

private class UnreachableReasonJustification(
    val reason: FinalReviewRejectionReason,
    val branchOccurrences: Map<String, Int>,
    val schemaAssertions: List<SchemaAssertion>,
)

private val fixedProfileSchemas = listOf(
    "final-reviewer-trust-set-v1",
    "final-review-request-v1",
    "final-review-verdict-v1",
    "final-review-keyholder-challenge-proof-v1",
)

private val unreachableReasonJustifications = listOf(
    UnreachableReasonJustification(
        FinalReviewRejectionReason.WRONG_PROFILE,
        mapOf("TrustSet.kt" to 1, "Verdict.kt" to 2, "ChallengeProof.kt" to 1),
        fixedProfileSchemas.map { schema ->
            SchemaAssertion(schema, "\"profile_id\": \\{\\s*\"const\": \"onboarding-synthetic-v1\"")
        },
    ),
    UnreachableReasonJustification(
        FinalReviewRejectionReason.WRONG_OVERLAY,
        mapOf("TrustSet.kt" to 1, "Verdict.kt" to 2, "ChallengeProof.kt" to 1),
        fixedProfileSchemas.map { schema ->
            SchemaAssertion(schema, "\"execution_overlay\": \\{\\s*\"const\": \"SYNTHETIC_E2E_V1\"")
        },
    ),
    UnreachableReasonJustification(
        FinalReviewRejectionReason.WRONG_SCOPE_SET,
        mapOf("TrustSet.kt" to 1, "Verdict.kt" to 2, "ChallengeProof.kt" to 1),
        listOf(
            SchemaAssertion(
                "final-reviewer-trust-set-v1",
                "\"scope\": \\{\\s*\"enum\": \\[\\s*\"PRIVACY\",\\s*\"SECURITY\",\\s*\"TECHNICAL\"\\s*\\]",
            ),
            SchemaAssertion(
                "final-review-request-v1",
                "\"review_scopes\": \\{.*?\"enum\": \\[\\s*\"PRIVACY\",\\s*\"SECURITY\",\\s*\"TECHNICAL\"\\s*\\]",
            ),
            SchemaAssertion(
                "final-review-verdict-v1",
                "\"review_scope\": \\{\\s*\"enum\": \\[\\s*\"PRIVACY\",\\s*\"SECURITY\",\\s*\"TECHNICAL\"\\s*\\]",
            ),
            SchemaAssertion(
                "final-review-keyholder-challenge-proof-v1",
                "\"review_scope\": \\{\\s*\"enum\": \\[\\s*\"PRIVACY\",\\s*\"SECURITY\",\\s*\"TECHNICAL\"\\s*\\]",
            ),
        ),
    ),
    UnreachableReasonJustification(
        FinalReviewRejectionReason.SUPERSEDED_VERDICT,
        mapOf("Verdict.kt" to 1),
        emptyList(),
    ),
)

private fun verifyUnreachableReasonJustifications() {
    checkThat(
        unreachableReasonJustifications.map { it.reason }.toSet() == unreachableByConstruction,
        "unreachable reasons and checked justifications differ: " +
            "${unreachableReasonJustifications.map { it.reason }.toSet()} / $unreachableByConstruction",
    )
    unreachableReasonJustifications.forEach { justification ->
        justification.branchOccurrences.forEach { (file, expected) ->
            val source = executableSource(moduleSourceRoot.resolve(file))
            val token = "FinalReviewRejectionReason.${justification.reason.name}"
            val actual = Regex(Regex.escape(token)).findAll(source).count()
            checkThat(
                actual == expected,
                "${justification.reason} has $actual branches in $file, expected exactly $expected",
            )
        }
        justification.schemaAssertions.forEach { guarded ->
            val schema = Files.readString(
                Canon.root.resolve("packages/contracts/generated/evidence/${guarded.schema}.schema.json"),
            )
            checkThat(
                Regex(guarded.assertion, RegexOption.DOT_MATCHES_ALL).containsMatchIn(schema),
                "${justification.reason} is reachable because ${guarded.schema} no longer asserts " +
                    "/${guarded.assertion}/",
            )
        }
    }

    // The finite supersession graph can have no current vertex only if every
    // digest is the target of another vertex, which is a hash cycle. Bind that
    // argument to the exact production edge predicate: adding any other way to
    // remove a live verdict (the reviewed all-zero-source mutation included)
    // invalidates the justification immediately. VerdictTest also accepts an
    // all-zero source commit as the behavioural control.
    val verdict = executableSource(moduleSourceRoot.resolve("Verdict.kt"))
        .replace(Regex("\\s+"), " ")
    checkThat(
        "val live = group.filter { it.envelopeSha256 !in superseded }" in verdict,
        "SUPERSEDED_VERDICT is no longer guarded solely by the signed digest-edge relation",
    )
    println(
        "PROOF unreachable justifications=${unreachableReasonJustifications.size} " +
            "schema_assertions=${unreachableReasonJustifications.sumOf { it.schemaAssertions.size }} " +
            "branch_sites=${unreachableReasonJustifications.sumOf { it.branchOccurrences.values.sum() }}",
    )
}

/**
 * One enforced branch that a committed schema assertion reaches first.
 *
 * A rejection *reason* can be declared unreachable in [unreachableByConstruction]
 * above, but that is per reason, not per branch: where the same reason is
 * provoked elsewhere, a branch nothing can reach still counts towards the
 * coverage figure and the figure then reads better than the suite is. The three
 * below are the branches in that position. Each is declared together with the
 * schema assertion that refuses the same input first, and both halves are
 * checked: the declaration fails if the branch is deleted, and it fails if the
 * assertion that masks it is relaxed — at which point the branch becomes live
 * and has to be provoked rather than declared.
 *
 * They are kept rather than deleted so that a schema relaxation degrades to a
 * named refusal instead of silent acceptance. That the masking is real is not
 * taken on trust: `testChallengeRefusals` and `testChallengeNonceOneUse` present
 * each of these inputs and pin the reason the schema produces instead.
 */
private class MaskedBranch(
    val source: String,
    val branch: String,
    val schema: String,
    val assertion: String,
    val provokedInstead: FinalReviewRejectionReason,
)

private val schemaMaskedBranches = listOf(
    MaskedBranch(
        source = "ChallengeProof.kt",
        branch = "FinalReviewRejectionReason.WRONG_OUTCOME",
        schema = "final-review-keyholder-challenge-proof-v1",
        assertion = "\"outcome\": \\{\\s*\"const\": \"PASS\"",
        provokedInstead = FinalReviewRejectionReason.SCHEMA_VIOLATION,
    ),
    MaskedBranch(
        source = "ChallengeProof.kt",
        branch = "takeIf { it.size == KeyholderChallengeVerifier.NONCE_OCTETS }",
        schema = "final-review-keyholder-challenge-proof-v1",
        assertion = "\"nonce\": \\{\\s*\"maxLength\": 43,\\s*\"minLength\": 43",
        provokedInstead = FinalReviewRejectionReason.SCHEMA_VIOLATION,
    ),
    MaskedBranch(
        source = "ChallengeProof.kt",
        branch = "takeIf { it.size == ReviewerPublicKey.SIGNATURE_OCTETS }",
        schema = "final-review-keyholder-challenge-proof-v1",
        assertion = "\"signature_b64\": \\{\\s*\"maxLength\": 86,\\s*\"minLength\": 86",
        provokedInstead = FinalReviewRejectionReason.SCHEMA_VIOLATION,
    ),
)

private fun verifyMaskedBranches(complete: Boolean) {
    schemaMaskedBranches.forEach { masked ->
        val source = executableSource(moduleSourceRoot.resolve(masked.source))
        checkThat(
            masked.branch in source,
            "the declared second layer '${masked.branch}' is no longer in ${masked.source}; " +
                "a declaration for a branch that does not exist proves nothing",
        )
        val schema = Files.readString(
            Canon.root.resolve("packages/contracts/generated/evidence/${masked.schema}.schema.json"),
        )
        checkThat(
            Regex(masked.assertion).containsMatchIn(schema),
            "the ${masked.schema} schema no longer asserts /${masked.assertion}/, so " +
                "'${masked.branch}' is reachable and must be provoked rather than declared",
        )
        // Only an unfiltered run has seen every test, so only an unfiltered
        // run can say what the suite did and did not provoke.
        if (complete) {
            checkThat(
                masked.provokedInstead in observedReasons(),
                "no test provoked ${masked.provokedInstead}, so the claim that it masks " +
                    "'${masked.branch}' is untested",
            )
        }
    }
}

private fun verifyObligationCoverage(executed: Set<String>, complete: Boolean) {
    currentTest = "obligation-coverage"
    obligations.forEach { (obligation, test) ->
        checkThat(test in tests.keys, "obligation $obligation names an absent test '$test'")
    }
    tests.keys.forEach { test ->
        checkThat(obligations.values.contains(test), "test '$test' discharges no declared obligation")
    }
    if (complete) {
        tests.keys.forEach { test ->
            checkThat((assertionCounts[test] ?: 0) > 0, "test '$test' executed no assertion")
        }
        checkThat(executed == tests.keys, "the unfiltered run did not execute every test")
    }

    // A rejection reason nobody can provoke is not a rule; it is dead code
    // that reads like one. Every declared reason must either be observed by
    // this suite or be named below with the construction that makes it
    // unreachable. Both directions fail: an unobserved reason that is not
    // declared unreachable fails, and a declared-unreachable reason that the
    // suite does provoke fails too.
    // These justifications depend only on production source and committed
    // schemas, not on which behavioural tests ran. Check them even in a
    // filtered invocation so a reachability mutation fails at its own named
    // control rather than being hidden behind an earlier behavioural oracle.
    verifyUnreachableReasonJustifications()
    if (complete) {
        val unobserved = FinalReviewRejectionReason.entries.toSet() - observedReasons()
        checkThat(
            unobserved == unreachableByConstruction,
            "unobserved rejection reasons are $unobserved, declared unreachable are $unreachableByConstruction",
        )
        checkThat(
            observedReasons().intersect(unreachableByConstruction).isEmpty(),
            "a reason declared unreachable was provoked: " +
                "${observedReasons().intersect(unreachableByConstruction)}",
        )
    }

    val catchSites = Files.list(testSourceRoot).use { paths ->
        paths.filter { it.toString().endsWith(".kt") }.sorted().toList()
    }.flatMap { path ->
        val source = executableSource(path)
        Regex("\\bcatch\\s*\\([^:)]*:\\s*([A-Za-z.]+)\\s*\\)").findAll(source)
            .map { "${path.fileName}:${it.groupValues[1]}" }
            .toList()
    }.sorted()
    checkThat(
        catchSites == approvedCatchSites,
        "the test sources catch at $catchSites, expected exactly $approvedCatchSites",
    )
    val swallowingAlternativePatterns = mapOf(
        "runCatching" to Regex("\\brunCatching\\s*\\{"),
        "exceptionOrNull" to Regex("\\.exceptionOrNull\\s*\\("),
        "getOrNull" to Regex("\\.getOrNull\\s*\\("),
    )
    val swallowingAlternatives = Files.list(testSourceRoot).use { paths ->
        paths.filter { it.toString().endsWith(".kt") }.sorted().toList()
    }.flatMap { path ->
        swallowingAlternativePatterns.filter { (_, pattern) ->
            pattern.containsMatchIn(executableSource(path))
        }.map { (token, _) -> "${path.fileName}:$token" }
    }
    checkThat(
        swallowingAlternatives.isEmpty(),
        "test sources use unreviewed catch alternatives: $swallowingAlternatives",
    )
    verifyMaskedBranches(complete)
    println(
        "PROOF obligation coverage obligations=${obligations.size} tests=${tests.size} " +
            "executed=${executed.size} assertions=${assertionCounts.values.sum()} " +
            "reasons=${observedReasons().size}/${FinalReviewRejectionReason.entries.size} " +
            "unreachable_reasons=${unreachableByConstruction.size} " +
            "schema_masked_branches=${schemaMaskedBranches.size} catches=$catchSites",
    )
}

fun main() {
    val filter = System.getenv("BGOW_FINAL_REVIEW_TEST_FILTER")
    val selected = if (filter.isNullOrBlank()) tests else tests.filterKeys { it == filter }
    currentTest = "selection"
    checkThat(selected.isNotEmpty(), "test filter '$filter' selected no test")
    selected.forEach { (name, test) ->
        currentTest = name
        test()
        println("final-review test passed: $name")
    }
    verifyObligationCoverage(selected.keys, filter.isNullOrBlank())
    println("final-review test passed: obligation-coverage")
}
