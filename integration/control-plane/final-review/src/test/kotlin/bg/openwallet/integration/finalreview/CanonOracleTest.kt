package bg.openwallet.integration.finalreview

import java.nio.file.Files
import java.time.Duration

/**
 * Every constant the implementation fixes must equal the value canon fixes.
 *
 * The expected side is extracted from `baseline/`, `docs/` and the committed
 * generated schema octets by text scanning in [Canon]; the actual side is the
 * implementation constant. Changing an implementation constant without changing
 * canon fails here, and changing canon without changing the implementation
 * fails here too.
 */
internal fun testCanonOracle() {
    checkThat(
        Canon.proofWindowSeconds == Canon.proofWindowSecondsFromSchema,
        "the profile and the generated schema disagree about the proof window: " +
            "${Canon.proofWindowSeconds} versus ${Canon.proofWindowSecondsFromSchema}",
    )
    checkThat(
        KeyholderChallengeVerifier.PROOF_WINDOW == Duration.ofSeconds(Canon.proofWindowSeconds),
        "the proof window is ${KeyholderChallengeVerifier.PROOF_WINDOW}, canon fixes ${Canon.proofWindowSeconds}s",
    )
    checkThat(
        KeyholderChallengeVerifier.NONCE_OCTETS.toLong() == Canon.nonceOctets,
        "the nonce is ${KeyholderChallengeVerifier.NONCE_OCTETS} octets, canon fixes ${Canon.nonceOctets}",
    )
    checkThat(
        ReviewerPublicKey.SIGNATURE_OCTETS.toLong() == Canon.signatureOctets,
        "the signature is ${ReviewerPublicKey.SIGNATURE_OCTETS} octets, canon fixes ${Canon.signatureOctets}",
    )
    checkThat(
        ReviewerPublicKey.SPKI_OCTETS.toLong() == Canon.spkiOctets,
        "the SubjectPublicKeyInfo is ${ReviewerPublicKey.SPKI_OCTETS} octets, canon fixes ${Canon.spkiOctets}",
    )
    checkThat(
        FinalReviewVerdicts.RETENTION == Duration.ofDays(Canon.retentionDays),
        "retention is ${FinalReviewVerdicts.RETENTION}, canon fixes ${Canon.retentionDays} days",
    )
    checkThat(
        FinalReviewerTrustSet.VALID_UNTIL_MARGIN == Duration.ofHours(Canon.validUntilMarginHours),
        "the validity margin is ${FinalReviewerTrustSet.VALID_UNTIL_MARGIN}, " +
            "canon fixes ${Canon.validUntilMarginHours} hours",
    )
    checkThat(
        FinalReviewerTrustSet.MAXIMUM_VALIDITY_FROM_RUN_START == Duration.ofDays(Canon.validUntilMaximumDays),
        "the validity ceiling is ${FinalReviewerTrustSet.MAXIMUM_VALIDITY_FROM_RUN_START}, " +
            "canon fixes ${Canon.validUntilMaximumDays} days",
    )
    checkThat(
        ReservedRunHorizon.MINIMUM_RUN_DURATION == Duration.ofHours(Canon.minimumRunHours),
        "the minimum run duration is ${ReservedRunHorizon.MINIMUM_RUN_DURATION}, " +
            "canon fixes ${Canon.minimumRunHours} hours",
    )
    checkThat(
        ReservedRunHorizon.MAXIMUM_RUN_DURATION == Duration.ofDays(Canon.maximumRunDays),
        "the maximum run duration is ${ReservedRunHorizon.MAXIMUM_RUN_DURATION}, " +
            "canon fixes ${Canon.maximumRunDays} days",
    )
    checkThat(
        KeyholderChallengeVerifier.DOMAIN == Canon.challengeDomain,
        "the challenge domain is ${KeyholderChallengeVerifier.DOMAIN}, canon fixes ${Canon.challengeDomain}",
    )
    checkThat(
        FinalReviewVerdicts.DOMAIN == Canon.verdictDomain,
        "the verdict domain is ${FinalReviewVerdicts.DOMAIN}, canon fixes ${Canon.verdictDomain}",
    )
    checkThat(
        FinalReviewRequest.DOMAIN == Canon.requestDomain,
        "the request domain is ${FinalReviewRequest.DOMAIN}, canon fixes ${Canon.requestDomain}",
    )
    checkThat(
        FinalReviewVerdicts.PAYLOAD_TYPE == Canon.verdictPayloadType,
        "the payload type is ${FinalReviewVerdicts.PAYLOAD_TYPE}, canon fixes ${Canon.verdictPayloadType}",
    )
    checkThat(
        FinalReviewerTrustSet.PROFILE_ID == Canon.profileId &&
            FinalReviewerTrustSet.EXECUTION_OVERLAY == Canon.executionOverlay,
        "the profile/overlay constants are not canon's ${Canon.profileId}/${Canon.executionOverlay}",
    )
    checkThat(
        ReviewScope.entries.map { it.name } == Canon.scopeEnum,
        "the scopes are ${ReviewScope.entries.map { it.name }}, canon fixes ${Canon.scopeEnum}",
    )
    checkThat(
        KeyholderChallengeVerifier.SIGNED_PROJECTION_FIELDS == Canon.signedProjectionFields,
        "the signed projection is ${KeyholderChallengeVerifier.SIGNED_PROJECTION_FIELDS}, " +
            "canon fixes ${Canon.signedProjectionFields}",
    )
    checkThat(
        Canon.proofExactFields.take(Canon.signedProjectionFields.size) == Canon.signedProjectionFields,
        "canon's proof field list does not begin with its own signed projection",
    )

    // Each verifier must have been handed the schema it names.
    checkThat(
        FinalReviewerTrustSet.SCHEMA_ID == Canon.schemaId("final-reviewer-trust-set-v1"),
        "the trust-set schema id is ${FinalReviewerTrustSet.SCHEMA_ID}",
    )
    checkThat(
        KeyholderChallengeVerifier.SCHEMA_ID == Canon.schemaId("final-review-keyholder-challenge-proof-v1"),
        "the challenge schema id is ${KeyholderChallengeVerifier.SCHEMA_ID}",
    )
    checkThat(
        FinalReviewVerdicts.SCHEMA_ID == Canon.schemaId("final-review-verdict-v1"),
        "the verdict schema id is ${FinalReviewVerdicts.SCHEMA_ID}",
    )
    checkThat(
        FinalReviewRequest.SCHEMA_ID == Canon.schemaId("final-review-request-v1"),
        "the request schema id is ${FinalReviewRequest.SCHEMA_ID}",
    )

    // Canon names the prohibited key classes in prose; the register the
    // verifier consults is built from the whole OPS-KEYS catalogue, which is a
    // superset of them.
    checkThat(
        Canon.opsPlatform.contains("Runtime/run/`OPS-KEYS`/"),
        "docs/components/ops-platform.md no longer names the prohibited runtime/run/OPS-KEYS key classes",
    )
    checkThat(
        Canon.evidenceReadme.contains("evidence-dsse-signer"),
        "docs/evidence/README.md no longer names the prohibited evidence-dsse-signer key",
    )

    // DOD-007 is the gate this tooling serves, and the component document is
    // what fixes the trust set's shape. Both are read for values rather than
    // opened and ignored: the projection members and the row scopes below come
    // out of those two files.
    // Equality, not containment. Under `containsAll` the gate could lose a
    // member and this oracle would stay green, because a shorter list is still
    // contained — deleting `reserved_expires_at` from the DOD-007 clause did
    // exactly that. `RUN_HORIZON_BINDING_FIELDS` is the list the verifier reads
    // the three members through, so this binds the gate text and the code path
    // to each other in both directions.
    checkThat(
        Canon.challengeHorizonMembers == KeyholderChallengeVerifier.RUN_HORIZON_BINDING_FIELDS,
        "DOD-007 fixes the run-horizon binding members as ${Canon.challengeHorizonMembers}, " +
            "the verifier reads ${KeyholderChallengeVerifier.RUN_HORIZON_BINDING_FIELDS}",
    )
    checkThat(
        Canon.challengeHorizonMembers.isNotEmpty() &&
            KeyholderChallengeVerifier.SIGNED_PROJECTION_FIELDS.containsAll(Canon.challengeHorizonMembers),
        "the signed projection ${KeyholderChallengeVerifier.SIGNED_PROJECTION_FIELDS} omits a member " +
            "DOD-007 requires it to carry: ${Canon.challengeHorizonMembers}",
    )
    checkThat(
        "expires_at" in KeyholderChallengeVerifier.SIGNED_PROJECTION_FIELDS &&
            "expires_at" !in Canon.challengeHorizonMembers,
        "DOD-007's horizon members ${Canon.challengeHorizonMembers} no longer stand apart from the " +
            "proof's own expires_at, which is the distinction the verifier enforces",
    )
    checkThat(
        Canon.trustSetScopes == ReviewScope.entries.map { it.name },
        "docs/components/ops-evidence.md fixes the trust-set rows as ${Canon.trustSetScopes}, " +
            "the implementation has ${ReviewScope.entries.map { it.name }}",
    )
    println(
        "PROOF canon oracle window=${Canon.proofWindowSeconds}s nonce=${Canon.nonceOctets}o " +
            "signature=${Canon.signatureOctets}o spki=${Canon.spkiOctets}o " +
            "retention=${Canon.retentionDays}d margin=${Canon.validUntilMarginHours}h " +
            "ceiling=${Canon.validUntilMaximumDays}d run=[${Canon.minimumRunHours}h,${Canon.maximumRunDays}d] " +
            "scopes=${Canon.scopeEnum} projection=${Canon.signedProjectionFields.size} " +
            "dod007_horizon_members=${Canon.challengeHorizonMembers} " +
            "ops_evidence_scopes=${Canon.trustSetScopes}",
    )
}

/**
 * RFC 8785 conformance, judged against octets this module did not produce.
 *
 * Canon requires every `COMPONENT.yaml` to be exact RFC 8785 JCS, and
 * `scripts/build/component_registry.py` enforces that independently of this
 * module. Round-tripping all of them through the reader and the canonicaliser
 * is therefore an oracle with an external author.
 */
internal fun testJcsAgainstCommittedCanonicalOctets() {
    val manifests = Files.walk(Canon.root).use { paths ->
        paths.filter { it.fileName?.toString() == "COMPONENT.yaml" }
            .filter { !it.toString().contains("/node_modules/") }
            .sorted()
            .toList()
    }
    checkThat(manifests.size >= 38, "expected the 38 canonical component manifests, found ${manifests.size}")
    manifests.forEach { path ->
        val bytes = Files.readAllBytes(path)
        val parsed = StrictJson.parse(bytes)
        checkThat(
            Jcs.bytes(parsed).contentEquals(bytes),
            "canonicalising ${Canon.root.relativize(path)} did not reproduce its committed octets",
        )
    }

    // RFC 8785 section 3.2.3: member names sort by UTF-16 code unit, so a
    // capital letter precedes a lowercase one and a longer name follows its own
    // prefix. The expected string below is written from the RFC, not from the
    // implementation.
    val ordering = jsonObject(
        "b" to JsonString("2"),
        "A" to JsonString("1"),
        "aa" to JsonString("4"),
        "a" to JsonString("3"),
    )
    checkThat(
        Jcs.bytes(ordering).toString(Charsets.UTF_8) == "{\"A\":\"1\",\"a\":\"3\",\"aa\":\"4\",\"b\":\"2\"}",
        "member ordering is ${Jcs.bytes(ordering).toString(Charsets.UTF_8)}",
    )

    // RFC 8785 section 3.2.2.2 fixes the escape table: the six short forms and
    // `\u00xx` lowercase hex for every other C0 control.
    val escapes = jsonObject(
        "k" to JsonString("\"\\\b\u000C\n\r\t\u0000\u001F\u00e9"),
    )
    val escaped = Jcs.bytes(escapes).toString(Charsets.UTF_8)
    checkThat(
        escaped == "{\"k\":\"\\\"\\\\\\b\\f\\n\\r\\t\\u0000\\u001f\u00e9\"}",
        "RFC 8785 escaping produced $escaped",
    )

    // A re-serialised artefact is refused rather than accepted as equivalent.
    val trustSet = Jcs.bytes(Fixture.trustSetObject())
    val padded = " ".toByteArray() + trustSet
    expectRejection(FinalReviewRejectionReason.NOT_EXACT_JCS, "leading whitespace") {
        FinalReviewerTrustSet.accept(
            padded,
            Fixture.trustSetSchema(),
            sha256Hex(padded),
            Fixture.horizon(),
            Fixture.runKeyRegister(),
        )
    }
    val bom = byteArrayOf(0xef.toByte(), 0xbb.toByte(), 0xbf.toByte()) + trustSet
    expectRejection(FinalReviewRejectionReason.NOT_EXACT_JCS, "UTF-8 BOM") {
        FinalReviewerTrustSet.accept(
            bom,
            Fixture.trustSetSchema(),
            sha256Hex(bom),
            Fixture.horizon(),
            Fixture.runKeyRegister(),
        )
    }
    val trailing = trustSet + "\n".toByteArray()
    expectRejection(FinalReviewRejectionReason.NOT_EXACT_JCS, "trailing octets") {
        FinalReviewerTrustSet.accept(
            trailing,
            Fixture.trustSetSchema(),
            sha256Hex(trailing),
            Fixture.horizon(),
            Fixture.runKeyRegister(),
        )
    }
    println("PROOF jcs manifests=${manifests.size} bytes=${manifests.sumOf { Files.size(it) }}")
}
