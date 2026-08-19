package bg.openwallet.infra.evidence

import bg.openwallet.infra.keys.CanonicalJson
import bg.openwallet.infra.keys.Digests
import bg.openwallet.infra.keys.JsonArray
import bg.openwallet.infra.keys.JsonBoolean
import bg.openwallet.infra.keys.JsonInteger
import bg.openwallet.infra.keys.JsonObject
import bg.openwallet.infra.keys.JsonString
import bg.openwallet.infra.keys.JsonValue
import bg.openwallet.infra.keys.KeyBrokerRefusalException
import bg.openwallet.infra.keys.KeyBrokerRefusalReason
import bg.openwallet.infra.keys.StrictJson
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.time.Duration
import java.time.Instant
import java.util.Base64

private val moduleRoot: Path = Path.of("").toAbsolutePath().normalize()
private val repositoryRoot: Path = Path.of("/workspace")

private var currentTest: String = "<none>"
private val assertionCounts = LinkedHashMap<String, Int>()

private fun checkThat(value: Boolean, label: String) {
    assertionCounts[currentTest] = (assertionCounts[currentTest] ?: 0) + 1
    if (!value) throw AssertionError("[$currentTest] $label")
}

// ---------------------------------------------------------------------------
// Refusal helpers. None of them catches AssertionError, Error or Throwable, so
// a failing assertion inside an expectation always escapes to the harness.
// ---------------------------------------------------------------------------

private fun expectRejection(
    expectedReason: EvidenceRejectionReason,
    expectedMember: String,
    label: String,
    operation: () -> Unit,
) {
    var reason: EvidenceRejectionReason? = null
    var member: String? = null
    try {
        operation()
    } catch (failure: EvidenceRejection) {
        reason = failure.reason
        member = failure.member
    }
    checkThat(
        reason == expectedReason && member == expectedMember,
        "$label: expected $expectedReason at '$expectedMember', got $reason at '$member'",
    )
}

private fun expectAnyRejection(label: String, operation: () -> Unit): EvidenceRejectionReason {
    var reason: EvidenceRejectionReason? = null
    try {
        operation()
    } catch (failure: EvidenceRejection) {
        reason = failure.reason
    }
    checkThat(reason != null, "$label: expected a named public-evidence refusal, got none")
    return reason ?: EvidenceRejectionReason.NOT_CANONICAL_JSON
}

private fun expectStoreRejection(
    expectedReason: EvidenceStoreRejectionReason,
    label: String,
    operation: () -> Unit,
) {
    var reason: EvidenceStoreRejectionReason? = null
    try {
        operation()
    } catch (failure: EvidenceStoreRejection) {
        reason = failure.reason
    }
    checkThat(reason == expectedReason, "$label: expected $expectedReason, got $reason")
}

private fun expectDsseRejection(
    expectedReason: DsseRejectionReason,
    label: String,
    operation: () -> Unit,
) {
    var reason: DsseRejectionReason? = null
    try {
        operation()
    } catch (failure: DsseRejection) {
        reason = failure.reason
    }
    checkThat(reason == expectedReason, "$label: expected $expectedReason, got $reason")
}

private fun expectBrokerRefusal(
    expectedReason: KeyBrokerRefusalReason,
    label: String,
    operation: () -> Unit,
) {
    var reason: KeyBrokerRefusalReason? = null
    try {
        operation()
    } catch (failure: KeyBrokerRefusalException) {
        reason = failure.reason
    }
    checkThat(reason == expectedReason, "$label: expected broker refusal $expectedReason, got $reason")
}

// ---------------------------------------------------------------------------
// Canon oracle. Expected values are read from `baseline/` and the canonical
// documents under `docs/`, never from the implementation constants they check.
// ---------------------------------------------------------------------------

private class CanonProfile(private val lines: List<String>) {
    private fun indentOf(line: String): Int = line.length - line.trimStart().length

    private fun keyLine(path: List<String>): Int {
        var from = 0
        var to = lines.size
        var indent = 0
        var located = -1
        for (key in path) {
            val index = (from until to).firstOrNull { candidate ->
                val line = lines[candidate]
                val trimmed = line.trim()
                line.isNotBlank() && indentOf(line) == indent &&
                    (trimmed == "$key:" || trimmed.startsWith("$key: "))
            } ?: throw AssertionError("canonical path is absent: ${path.joinToString(".")} (at '$key')")
            var end = index + 1
            while (end < to && (lines[end].isBlank() || indentOf(lines[end]) > indent)) end++
            located = index
            from = index + 1
            to = end
            indent += 2
        }
        return located
    }

    fun scalar(vararg path: String): String {
        val index = keyLine(path.toList())
        val trimmed = lines[index].trim()
        return trimmed.substring(path.last().length + 1).trim()
    }

    fun list(vararg path: String): List<String> {
        val index = keyLine(path.toList())
        val indent = indentOf(lines[index])
        val values = mutableListOf<String>()
        var cursor = index + 1
        while (cursor < lines.size && (lines[cursor].isBlank() || indentOf(lines[cursor]) > indent)) {
            val line = lines[cursor]
            if (!line.isBlank() && indentOf(line) == indent + 2 && line.trim().startsWith("- ")) {
                values += line.trim().removePrefix("- ").trim()
            }
            cursor++
        }
        return values
    }

    /** Reads one `- key_id: <id>` row of a canonical key catalogue block. */
    fun catalogueRow(keyId: String): Map<String, String> {
        val index = lines.indexOfFirst { it.trim() == "- key_id: $keyId" }
        if (index < 0) throw AssertionError("canonical catalogue row is absent: $keyId")
        val indent = indentOf(lines[index]) + 2
        val row = LinkedHashMap<String, String>()
        row["key_id"] = keyId
        var cursor = index + 1
        while (cursor < lines.size && indentOf(lines[cursor]) == indent && !lines[cursor].trim().startsWith("- ")) {
            val trimmed = lines[cursor].trim()
            val separator = trimmed.indexOf(": ")
            if (separator < 0) break
            row[trimmed.substring(0, separator)] = trimmed.substring(separator + 2).trim()
            cursor++
        }
        return row
    }
}

private val canon: CanonProfile by lazy {
    CanonProfile(Files.readAllLines(repositoryRoot.resolve("baseline/test-profiles/onboarding-synthetic-v1.yaml")))
}

/** The typed evidence-result vocabulary declared in `docs/evidence/README.md`. */
private fun canonicalOutcomeVocabulary(): List<String> {
    val lines = Files.readAllLines(repositoryRoot.resolve("docs/evidence/README.md"))
    val line = lines.firstOrNull { it.trimStart().startsWith("`PASS`, `FAIL`") }
        ?: throw AssertionError("canonical typed-result vocabulary sentence is absent from docs/evidence/README.md")
    return Regex("`([A-Z][A-Z_]*)`").findAll(line).map { it.groupValues[1] }.toList()
}

/** The data classification classes declared in `docs/architecture/security-and-privacy.md`. */
private fun canonicalClassificationClasses(): List<String> {
    val lines = Files.readAllLines(repositoryRoot.resolve("docs/architecture/security-and-privacy.md"))
    return lines.mapNotNull { line -> Regex("^\\| (D\\d) ").find(line)?.groupValues?.get(1) }
}

/** The distinct owner tasks of the OPS-OBS deferral rows that name the audit artefact. */
private fun canonicalAuditDeferralRows(): List<Pair<String, String>> {
    val lines = Files.readAllLines(repositoryRoot.resolve("infra/observability/deferrals.tsv"))
    return lines.drop(1).mapNotNull { line ->
        val columns = line.split("\t")
        if (columns.size < 3) return@mapNotNull null
        val artefact = columns[2]
        val names = artefact.contains("operational-audit DSSE") ||
            artefact.contains("audit-dsse-signer") ||
            artefact.contains("CTR-038")
        if (names) columns[0] to columns[1] else null
    }
}

// ---------------------------------------------------------------------------
// The real deployed composition.
// ---------------------------------------------------------------------------

private val keyCataloguePath: Path = repositoryRoot.resolve("infra/key-management/catalogue.json")
private val counterpartPath: Path =
    repositoryRoot.resolve("integration/control-plane/observability-evidence/required-counterpart-artefact.json")

private fun provisionComposition(
    counterpartDeclaration: Path = counterpartPath,
): SyntheticEvidenceComposition =
    SyntheticEvidenceComposition.provision(
        runId = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(16) { 7 }),
        keyCataloguePath = keyCataloguePath,
        counterpartDeclarationPath = counterpartDeclaration,
    )

// ---------------------------------------------------------------------------
// Sample values.
// ---------------------------------------------------------------------------

private fun reference(seed: Int): OpaqueReference {
    val octets = MessageDigest.getInstance("SHA-256").digest("bgow-evidence-reference-$seed".toByteArray()).copyOf(16)
    return OpaqueReference.of(Base64.getUrlEncoder().withoutPadding().encodeToString(octets))
}

private fun subjectDigest(seed: Int): Sha256Digest = Sha256Digest.of(Digests.sha256("bgow-subject-$seed".toByteArray()))

private val sampleCommit: GitCommit = GitCommit.of(Digests.sha256("bgow-source-commit".toByteArray()).take(40))
private val sampleCreatedAt: Instant = Instant.parse("2026-08-19T08:00:00Z")

private fun submission(
    seed: Int = 1,
    createdAt: Instant = sampleCreatedAt,
    outcome: EvidenceOutcome = EvidenceOutcome.PASS,
    classification: PrivacyClassification = PrivacyClassification.D0,
    supersedes: Sha256Digest? = null,
): PublicEvidenceSubmission = PublicEvidenceSubmission(
    evidenceId = reference(seed),
    runId = reference(0),
    createdAt = createdAt,
    producer = ComponentId.of("OPS-EVIDENCE"),
    evidenceType = EvidenceTypeToken.of("SYNTHETIC_CONFORMANCE_RESULT"),
    subjectMediaType = SubjectMediaType.of("application/vnd.bg-open-wallet.release-artifact-set.v1+jcs"),
    subjectDigest = subjectDigest(seed),
    outcome = outcome,
    sourceCommit = sampleCommit,
    supersedes = supersedes,
    privacyClassification = classification,
)

private fun payloadObject(target: PublicEvidenceSubmission): JsonObject =
    StrictJson.parse(PublicEvidencePayload.canonicalBytes(target)) as JsonObject

private fun withMember(base: JsonObject, member: String, value: JsonValue): ByteArray {
    val members = LinkedHashMap(base.members)
    members[member] = value
    return CanonicalJson.bytes(JsonObject(members))
}

private fun signatureRowOf(envelope: JsonObject): JsonObject =
    (envelope.members.getValue("signatures") as JsonArray).values.single() as JsonObject

private fun withoutMember(base: JsonObject, member: String): ByteArray {
    val members = LinkedHashMap(base.members)
    members.remove(member)
    return CanonicalJson.bytes(JsonObject(members))
}

/**
 * Specimens of exactly the classes acceptance criterion #1 names. They are
 * synthetic shapes, not real material, but they carry the structural features
 * that make each class what it is: dot-separated base64url segments, PEM
 * armour, CBOR base64, a document magic header and an identity mapping.
 */
private val prohibitedSpecimens: Map<String, String> = linkedMapOf(
    "raw-credential-sd-jwt-vc" to
        "eyJhbGciOiJFUzI1NiIsInR5cCI6InZjK3NkLWp3dCJ9.eyJ2Y3QiOiJodHRwczovL2JnLW9wZW4td2FsbGV0LnRlc3QvcGlkIn0" +
        ".c2lnbmF0dXJlLXBsYWNlaG9sZGVy~WyJzYWx0IiwiZ2l2ZW5fbmFtZSIsIklWQU4iXQ~",
    "raw-presentation-vp-token" to
        "eyJhbGciOiJFUzI1NiJ9.eyJ2cF90b2tlbiI6InByZXNlbnRhdGlvbiIsIm5vbmNlIjoiYWJjIn0.c2ln",
    "raw-document-pdf" to "%PDF-1.7\n%âãÏÓ\n1 0 obj<</Type/Catalog>>endobj",
    "raw-mdoc-cbor-base64" to
        "omdkb2NUeXBlZm9yZy5pc28uMTgwMTMuNS4xLm1ETGxpc3N1ZXJTaWduZWSiam5hbWVTcGFjZXOhcW9yZy5pc28uMTgwMTMuNS4x",
    "bearer-token" to "Bearer eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ3YWxsZXQtdW5pdC0xIn0.c2lnbmF0dXJl",
    "secret-private-key-pem" to
        "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIHNvbWUtc3ludGhldGljLXNlY3JldA==\n-----END EC PRIVATE KEY-----",
    "identity-index-entry" to "{\"subject\":\"ivan.ivanov@example.test\",\"wallet_unit\":\"WU-000001\"}",
    "raw-subject-octets-hex" to Digests.sha256("subject".toByteArray()).repeat(8),
)

// ---------------------------------------------------------------------------
// AC #1 — public evidence admits only schema-allowed digests, typed outcomes
// and non-identity metadata.
// ---------------------------------------------------------------------------

private fun testCanonicalPayloadContract() {
    val canonicalFields = canon.list("project_wire_formats", "dsse_payloads", "evidence_result", "payload_fields")
    checkThat(canonicalFields.size == 15, "canon declares ${canonicalFields.size} payload fields, expected 15")
    checkThat(
        EvidenceProfile.PAYLOAD_FIELDS == canonicalFields,
        "payload field list drift: ${EvidenceProfile.PAYLOAD_FIELDS} vs canon $canonicalFields",
    )

    val canonicalPayloadType = canon.scalar("project_wire_formats", "dsse_payloads", "evidence_result", "payload_type")
    checkThat(
        EvidenceBatchClass.SYNTHETIC_RESULT.payloadType == canonicalPayloadType,
        "payload type drift: ${EvidenceBatchClass.SYNTHETIC_RESULT.payloadType} vs canon $canonicalPayloadType",
    )
    val canonicalArtifactId = canon.scalar("project_wire_formats", "dsse_payloads", "evidence_result", "artifact_id")
    checkThat(
        EvidenceBatchClass.SYNTHETIC_RESULT.artifactId == canonicalArtifactId,
        "artifact id drift: ${EvidenceBatchClass.SYNTHETIC_RESULT.artifactId} vs canon $canonicalArtifactId",
    )
    val canonicalKeyId = canon.scalar("project_wire_formats", "dsse_payloads", "evidence_result", "key_id")
    checkThat(
        EvidenceBatchClass.SYNTHETIC_RESULT.keyId == canonicalKeyId,
        "signer key id drift: ${EvidenceBatchClass.SYNTHETIC_RESULT.keyId} vs canon $canonicalKeyId",
    )
    val canonicalSubjectInput =
        canon.scalar("project_wire_formats", "dsse_payloads", "evidence_result", "subject_digest_input_value")
    checkThat(
        EvidenceProfile.SUBJECT_DIGEST_INPUT == canonicalSubjectInput,
        "subject digest input drift: ${EvidenceProfile.SUBJECT_DIGEST_INPUT} vs canon $canonicalSubjectInput",
    )
    checkThat(
        canon.scalar("project_wire_formats", "dsse_payloads", "evidence_result", "no_superseded_object") ==
            "SIXTY_FOUR_ASCII_ZEROES",
        "canon no-supersession sentinel rule drift",
    )
    checkThat(
        EvidenceProfile.NO_SUPERSEDED_OBJECT.length == 64 && EvidenceProfile.NO_SUPERSEDED_OBJECT.all { it == '0' },
        "the no-supersession sentinel is not sixty-four ASCII zeroes",
    )
    checkThat(
        canon.scalar("project_wire_formats", "dsse_payloads", "evidence_result", "content_address_formula") ==
            "SHA256_CANONICAL_DSSE_PAYLOAD_LOWERCASE_HEX",
        "canon content-address formula drift",
    )
    checkThat(
        canon.scalar("project_wire_formats", "sha256", "value_encoding") == "LOWERCASE_HEX_64_NO_PREFIX",
        "canon SHA-256 value encoding drift",
    )
    checkThat(
        canon.scalar("project_wire_formats", "json_payload", "serialization") == "RFC8785_JCS_UTF8_NO_BOM",
        "canon JSON payload serialization drift",
    )
    checkThat(
        EvidenceProfile.PROFILE_ID == canon.scalar("profile_id"),
        "profile id drift: ${EvidenceProfile.PROFILE_ID} vs canon ${canon.scalar("profile_id")}",
    )
    checkThat(
        canon.scalar("evidence", "content") == "SYNTHETIC_DIGEST_AND_TYPED_OUTCOME_ONLY",
        "canon evidence content rule drift",
    )
    checkThat(
        canon.scalar("evidence", "content_address_algorithm") == EvidenceProfile.CONTENT_ADDRESS_ALGORITHM,
        "content address algorithm drift",
    )
    checkThat(
        canon.scalar("evidence", "object_signature_algorithm") == EvidenceProfile.OBJECT_SIGNATURE_ALGORITHM,
        "object signature algorithm drift",
    )
    checkThat(
        canon.scalar("evidence", "retention_days").toLong() == EvidenceProfile.RETENTION_DAYS,
        "retention days drift",
    )

    // The produced bytes carry exactly those members, and only those.
    val produced = PublicEvidencePayload.canonicalBytes(submission())
    val parsed = StrictJson.parse(produced) as JsonObject
    checkThat(
        parsed.members.keys.toList().sorted() == canonicalFields.sorted(),
        "produced payload member set is not the canonical fifteen",
    )
    checkThat(CanonicalJson.bytes(parsed).contentEquals(produced), "produced payload is not exact JCS octets")
    checkThat(
        (parsed.members["subject_digest_input"] as JsonString).value == canonicalSubjectInput,
        "produced subject_digest_input is not the canonical constant",
    )
    checkThat(
        (parsed.members["supersedes_digest"] as JsonString).value == EvidenceProfile.NO_SUPERSEDED_OBJECT,
        "a root object does not carry the no-supersession sentinel",
    )
    checkThat(
        (parsed.members["schema_version"] as JsonInteger).value == EvidenceProfile.SCHEMA_VERSION,
        "produced schema_version drift",
    )
}

private fun testTypedSurfaceHazardRemoval() {
    val allowed = setOf(
        OpaqueReference::class.java,
        Instant::class.java,
        ComponentId::class.java,
        EvidenceTypeToken::class.java,
        SubjectMediaType::class.java,
        Sha256Digest::class.java,
        EvidenceOutcome::class.java,
        GitCommit::class.java,
        PrivacyClassification::class.java,
    )
    val fields = PublicEvidenceSubmission::class.java.declaredFields.filter { !it.isSynthetic }
    checkThat(fields.size == 11, "the typed submission declares ${fields.size} fields, expected 11")
    fields.forEach { field ->
        checkThat(
            field.type in allowed,
            "typed submission field '${field.name}' has untyped shape ${field.type.name}",
        )
    }
    checkThat(
        fields.none { it.type == ByteArray::class.java || it.type == String::class.java },
        "the typed submission exposes a raw octet or free-text parameter",
    )

    // The only surface that accepts octets at all is the untyped ingress.
    val octetEntryPoints = PublicEvidencePayload::class.java.declaredMethods
        .filter { method -> method.parameterTypes.any { it == ByteArray::class.java } }
        .map { it.name }
        .toSet()
    checkThat(
        octetEntryPoints == setOf("admit"),
        "octet-accepting entry points are $octetEntryPoints, expected exactly {admit}",
    )

    // No specimen of a prohibited class is accepted by any typed constructor.
    prohibitedSpecimens.forEach { (name, specimen) ->
        val accepted = listOf(
            Sha256Digest.ofOrNull(specimen) != null,
            OpaqueReference.ofOrNull(specimen) != null,
            GitCommit.ofOrNull(specimen) != null,
            ComponentId.ofOrNull(specimen) != null,
            EvidenceTypeToken.ofOrNull(specimen) != null,
            SubjectMediaType.ofOrNull(specimen) != null,
            Rfc3339.parseOrNull(specimen) != null,
            EvidenceOutcome.entries.any { it.name == specimen },
            PrivacyClassification.entries.any { it.name == specimen },
        )
        checkThat(accepted.none { it }, "specimen '$name' is representable by a typed evidence value")
    }
    println("PROOF typed-surface fields=${fields.size} octet_entry_points=$octetEntryPoints specimens=${prohibitedSpecimens.size}")
}

private fun testProhibitedClassIngress() {
    val base = payloadObject(submission())
    var refusals = 0
    prohibitedSpecimens.forEach { (name, specimen) ->
        EvidenceProfile.PAYLOAD_FIELDS.forEach { member ->
            val bytes = withMember(base, member, JsonString(specimen))
            expectAnyRejection("$name in '$member'") { PublicEvidencePayload.admit(bytes) }
            refusals++
        }
    }
    checkThat(
        refusals == prohibitedSpecimens.size * EvidenceProfile.PAYLOAD_FIELDS.size,
        "expected ${prohibitedSpecimens.size * EvidenceProfile.PAYLOAD_FIELDS.size} refusals, ran $refusals",
    )
    println("PROOF prohibited-class ingress refusals=$refusals classes=${prohibitedSpecimens.keys}")
}

private fun testIngressShapeRefusals() {
    val target = submission()
    val base = payloadObject(target)
    val canonical = PublicEvidencePayload.canonicalBytes(target)

    checkThat(PublicEvidencePayload.admit(canonical).subjectDigest == target.subjectDigest, "the canonical control payload is admitted")

    expectRejection(EvidenceRejectionReason.MISSING_MEMBER, "outcome", "missing member") {
        PublicEvidencePayload.admit(withoutMember(base, "outcome"))
    }
    expectRejection(EvidenceRejectionReason.UNKNOWN_MEMBER, "subject_bytes", "unknown member") {
        PublicEvidencePayload.admit(withMember(base, "subject_bytes", JsonString("AAAA")))
    }
    expectRejection(EvidenceRejectionReason.NOT_CANONICAL_JSON, "$", "duplicate member") {
        PublicEvidencePayload.admit(
            String(canonical, Charsets.UTF_8)
                .replace("\"outcome\":\"PASS\"", "\"outcome\":\"PASS\",\"outcome\":\"FAIL\"")
                .toByteArray(Charsets.UTF_8),
        )
    }
    expectRejection(EvidenceRejectionReason.NOT_CANONICAL_JSON, "$", "floating point number") {
        PublicEvidencePayload.admit(
            String(canonical, Charsets.UTF_8)
                .replace("\"schema_version\":1", "\"schema_version\":1.0")
                .toByteArray(Charsets.UTF_8),
        )
    }
    expectRejection(EvidenceRejectionReason.NOT_CANONICAL_JSON, "$", "UTF-8 BOM") {
        PublicEvidencePayload.admit(byteArrayOf(0xef.toByte(), 0xbb.toByte(), 0xbf.toByte()) + canonical)
    }
    expectRejection(EvidenceRejectionReason.NOT_CANONICAL_JSON, "$", "trailing octets") {
        PublicEvidencePayload.admit(canonical + " ".toByteArray(Charsets.UTF_8))
    }
    expectRejection(EvidenceRejectionReason.NOT_CANONICAL_JSON, "$", "non-canonical whitespace") {
        PublicEvidencePayload.admit(("{ " + String(canonical, Charsets.UTF_8).removePrefix("{")).toByteArray(Charsets.UTF_8))
    }
    expectRejection(EvidenceRejectionReason.NOT_AN_OBJECT, "$", "array root") {
        PublicEvidencePayload.admit("[1]".toByteArray(Charsets.UTF_8))
    }
    expectRejection(EvidenceRejectionReason.OVERSIZE_PAYLOAD, "$", "oversize body") {
        PublicEvidencePayload.admit(withMember(base, "bulk", JsonString("A".repeat(EvidenceProfile.MAXIMUM_PAYLOAD_BYTES))))
    }
    expectRejection(EvidenceRejectionReason.WRONG_MEMBER_TYPE, "schema_version", "string schema version") {
        PublicEvidencePayload.admit(withMember(base, "schema_version", JsonString("1")))
    }
    expectRejection(EvidenceRejectionReason.WRONG_SCHEMA_VERSION, "schema_version", "wrong schema version") {
        PublicEvidencePayload.admit(withMember(base, "schema_version", JsonInteger(2)))
    }
    expectRejection(EvidenceRejectionReason.WRONG_PROFILE_ID, "profile_id", "foreign profile") {
        PublicEvidencePayload.admit(withMember(base, "profile_id", JsonString("synthetic-evidence-v1")))
    }
    expectRejection(EvidenceRejectionReason.WRONG_SUBJECT_DIGEST_INPUT, "subject_digest_input", "restated digest input") {
        PublicEvidencePayload.admit(withMember(base, "subject_digest_input", JsonString("RAW_SUBJECT_BYTES")))
    }
    expectRejection(EvidenceRejectionReason.MALFORMED_SUBJECT_DIGEST, "subject_digest", "uppercase hex digest") {
        PublicEvidencePayload.admit(withMember(base, "subject_digest", JsonString(subjectDigest(9).value.uppercase())))
    }
    expectRejection(EvidenceRejectionReason.MALFORMED_SUBJECT_DIGEST, "subject_digest", "sentinel as subject digest") {
        PublicEvidencePayload.admit(withMember(base, "subject_digest", JsonString(EvidenceProfile.NO_SUPERSEDED_OBJECT)))
    }
    expectRejection(EvidenceRejectionReason.MALFORMED_SUPERSEDES_DIGEST, "supersedes_digest", "short predecessor") {
        PublicEvidencePayload.admit(withMember(base, "supersedes_digest", JsonString("deadbeef")))
    }
    expectRejection(EvidenceRejectionReason.MALFORMED_TIMESTAMP, "created_at", "sub-second timestamp") {
        PublicEvidencePayload.admit(withMember(base, "created_at", JsonString("2026-08-19T08:00:00.500Z")))
    }
    expectRejection(EvidenceRejectionReason.WRONG_RETENTION_UNTIL, "retention_until", "producer-chosen retention") {
        PublicEvidencePayload.admit(
            withMember(base, "retention_until", JsonString(Rfc3339.format(sampleCreatedAt.plus(Duration.ofDays(3650))))),
        )
    }
    expectRejection(EvidenceRejectionReason.MALFORMED_OPAQUE_REFERENCE, "run_id", "non-opaque run id") {
        PublicEvidencePayload.admit(withMember(base, "run_id", JsonString("run-2026-08-19-ivan")))
    }
    expectRejection(EvidenceRejectionReason.MALFORMED_PRODUCER, "producer", "unstructured producer") {
        PublicEvidencePayload.admit(withMember(base, "producer", JsonString("ops evidence")))
    }
    expectRejection(EvidenceRejectionReason.MALFORMED_SOURCE_COMMIT, "source_commit", "short commit") {
        PublicEvidencePayload.admit(withMember(base, "source_commit", JsonString("abc123")))
    }
}

private fun testNonIdentityMetadataOnly() {
    val canonicalOutcomes = canonicalOutcomeVocabulary()
    checkThat(
        EvidenceOutcome.entries.map { it.name } == canonicalOutcomes,
        "typed outcome vocabulary drift: ${EvidenceOutcome.entries.map { it.name }} vs canon $canonicalOutcomes",
    )
    val canonicalClasses = canonicalClassificationClasses()
    checkThat(
        PrivacyClassification.entries.map { it.name } == canonicalClasses,
        "classification vocabulary drift: ${PrivacyClassification.entries.map { it.name }} vs canon $canonicalClasses",
    )

    val base = payloadObject(submission())
    canonicalOutcomes.forEach { outcome ->
        val admitted = PublicEvidencePayload.admit(withMember(base, "outcome", JsonString(outcome)))
        checkThat(admitted.outcome.name == outcome, "canonical outcome $outcome is not admitted")
    }
    expectRejection(EvidenceRejectionReason.UNKNOWN_OUTCOME, "outcome", "free-text outcome") {
        PublicEvidencePayload.admit(withMember(base, "outcome", JsonString("LOOKS_FINE")))
    }
    expectRejection(EvidenceRejectionReason.UNKNOWN_CLASSIFICATION, "privacy_classification", "unknown class") {
        PublicEvidencePayload.admit(withMember(base, "privacy_classification", JsonString("D9")))
    }
    PrivacyClassification.entries.filter { !it.admittedInPublicEvidence }.forEach { classification ->
        expectRejection(
            EvidenceRejectionReason.IDENTITY_BEARING_OR_SECRET_CLASSIFICATION,
            "privacy_classification",
            "identity-bearing or secret class ${classification.name}",
        ) {
            PublicEvidencePayload.admit(withMember(base, "privacy_classification", JsonString(classification.name)))
        }
        expectRejection(
            EvidenceRejectionReason.IDENTITY_BEARING_OR_SECRET_CLASSIFICATION,
            "privacy_classification",
            "typed surface refuses ${classification.name}",
        ) {
            submission(classification = classification)
        }
    }
    checkThat(
        PrivacyClassification.entries.count { it.admittedInPublicEvidence } == 2,
        "public evidence admits more than the two non-identity classes",
    )
    checkThat(
        canon.scalar("evidence", "raw_credential_presentation_or_document") == "PROHIBITED" &&
            canon.scalar("evidence", "identity_index") == "PROHIBITED",
        "canon no longer prohibits raw credentials/presentations/documents or an identity index",
    )
}

// ---------------------------------------------------------------------------
// AC #2 — generic evidence batches retain exact signature, supersession,
// lineage and retention rules.
// ---------------------------------------------------------------------------

private fun testBatchSignatureRules() {
    val composition = provisionComposition()
    val store = composition.store(EvidenceBatchClass.SYNTHETIC_RESULT)
    val target = submission()
    val stored = store.submit(target)

    // Everything below is recovered from the stored envelope, not from inputs.
    val verification = Dsse.verify(EvidenceBatchClass.SYNTHETIC_RESULT, stored.envelopeBytes, stored.signerSpki)
    val recoveredPayload = verification.payload
    val recoveredAddress = Digests.sha256(recoveredPayload)

    checkThat(
        verification.payloadType == canon.scalar("project_wire_formats", "dsse_payloads", "evidence_result", "payload_type"),
        "recovered payload type is not the canonical evidence payload type",
    )
    checkThat(recoveredAddress == stored.contentAddress, "content address is not SHA-256 of the canonical payload")
    checkThat(Regex("^[0-9a-f]{64}$").matches(stored.contentAddress), "content address is not 64 lowercase hex")

    // The DSSE keyid is the immutable active key version id, per
    // project_wire_formats.compact_jws.kid and key_version_id_formula.
    val versionFormula = canon.scalar("project_wire_formats", "compact_jws", "key_version_id_formula")
    checkThat(
        versionFormula == "ASCII_LOGICAL_KEY_ID_DOT_BASE64URL_NO_PADDING_SHA256_EXACT_SPKI_DER",
        "canonical key version formula drift: $versionFormula",
    )
    val expectedKeyId = EvidenceBatchClass.SYNTHETIC_RESULT.keyId + "." +
        Base64.getUrlEncoder().withoutPadding()
            .encodeToString(MessageDigest.getInstance("SHA-256").digest(stored.signerSpki))
    checkThat(verification.keyId == expectedKeyId, "envelope keyid is not the key version id of the signing SPKI")
    checkThat(verification.keyId == stored.keyVersionId, "stored key version id and envelope keyid diverge")

    // The signed bytes are the PAE of the exact canonical payload.
    val pae = Dsse.preAuthenticationEncoding(verification.payloadType, recoveredPayload)
    val expectedPrefix = "DSSEv1 ${verification.payloadType.toByteArray(Charsets.UTF_8).size} " +
        "${verification.payloadType} ${recoveredPayload.size} "
    checkThat(
        String(pae, Charsets.UTF_8).startsWith(expectedPrefix),
        "pre-authentication encoding does not follow DSSE v1",
    )
    checkThat(
        pae.size == expectedPrefix.toByteArray(Charsets.UTF_8).size + recoveredPayload.size,
        "pre-authentication encoding length is not header plus exact payload",
    )

    // The envelope itself is canonical, with exactly one signature.
    val envelope = StrictJson.parse(stored.envelopeBytes) as JsonObject
    checkThat(
        envelope.members.keys.toList().sorted() == listOf("payload", "payloadType", "signatures"),
        "DSSE envelope member set drift",
    )
    checkThat(
        (envelope.members["signatures"] as JsonArray).values.size == 1,
        "DSSE signature cardinality is not exactly one",
    )
    checkThat(
        CanonicalJson.bytes(envelope).contentEquals(stored.envelopeBytes),
        "stored DSSE envelope is not canonical octets",
    )
    checkThat(
        stored.envelopeDigest == Digests.sha256(stored.envelopeBytes),
        "envelope digest is not SHA-256 of the exact stored envelope octets",
    )
    checkThat(
        stored.contentAddress != stored.envelopeDigest,
        "content address and envelope digest are the same value, so one of the two formulas is wrong",
    )

    val catalogueRow = canon.catalogueRow(EvidenceBatchClass.SYNTHETIC_RESULT.keyId)
    checkThat(
        catalogueRow["purpose"] == EvidenceBatchClass.SYNTHETIC_RESULT.keyPurpose &&
            catalogueRow["domain"] == EvidenceBatchClass.SYNTHETIC_RESULT.keyDomain &&
            catalogueRow["service_owner"] == composition.componentId,
        "canonical key catalogue row for the evidence signer does not match the deployed composition",
    )
    checkThat(
        composition.workloadIdentity == EvidenceProfile.WORKLOAD_TRUST_DOMAIN_PREFIX + composition.componentId.lowercase(),
        "the composition workload identity is not derived from the catalogue service owner",
    )

    println(
        "PROOF composition component=${composition.componentId}" +
            " identity=${composition.workloadIdentity}" +
            " key_catalogue_sha256=${composition.keyCatalogueDigest}" +
            " counterpart_sha256=${composition.counterpartDeclarationDigest}" +
            " key_version_id=${verification.keyId}" +
            " payload_type=${verification.payloadType}" +
            " content_address=$recoveredAddress" +
            " envelope_sha256=${stored.envelopeDigest}",
    )
}

private fun testBatchSignatureRefusals() {
    val composition = provisionComposition()
    val stored = composition.store(EvidenceBatchClass.SYNTHETIC_RESULT).submit(submission(seed = 2))
    val envelope = StrictJson.parse(stored.envelopeBytes) as JsonObject

    checkThat(
        Dsse.verify(EvidenceBatchClass.SYNTHETIC_RESULT, stored.envelopeBytes, stored.signerSpki).keyId == stored.keyVersionId,
        "the unmutated envelope control verifies",
    )

    expectDsseRejection(DsseRejectionReason.WRONG_PAYLOAD_TYPE_FOR_ARTIFACT, "wrong artifact/payload-type pair") {
        Dsse.verify(EvidenceBatchClass.OPERATIONAL_AUDIT, stored.envelopeBytes, stored.signerSpki)
    }

    val signatureRow = signatureRowOf(envelope)
    val signatureOctets = Base64.getDecoder().decode((signatureRow.members.getValue("sig") as JsonString).value)

    val tampered = stored.payloadBytes.clone()
    tampered[tampered.size - 2] = (tampered[tampered.size - 2].toInt() xor 0x01).toByte()
    val tamperedEnvelope = Dsse.envelope(
        EvidenceBatchClass.SYNTHETIC_RESULT.payloadType,
        tampered,
        stored.keyVersionId,
        signatureOctets,
    )
    expectDsseRejection(DsseRejectionReason.SIGNATURE_DOES_NOT_VERIFY, "tampered payload") {
        Dsse.verify(EvidenceBatchClass.SYNTHETIC_RESULT, tamperedEnvelope, stored.signerSpki)
    }

    val foreign = KeyPairGenerator.getInstance("EC").run {
        initialize(java.security.spec.ECGenParameterSpec("secp256r1"))
        generateKeyPair()
    }
    expectDsseRejection(DsseRejectionReason.SIGNATURE_DOES_NOT_VERIFY, "foreign verification key") {
        Dsse.verify(EvidenceBatchClass.SYNTHETIC_RESULT, stored.envelopeBytes, foreign.public.encoded)
    }

    val twoSignatures = LinkedHashMap(envelope.members)
    twoSignatures["signatures"] = JsonArray(mutableListOf(signatureRow, signatureRow))
    expectDsseRejection(DsseRejectionReason.WRONG_SIGNATURE_CARDINALITY, "two signatures") {
        Dsse.verify(
            EvidenceBatchClass.SYNTHETIC_RESULT,
            CanonicalJson.bytes(JsonObject(twoSignatures)),
            stored.signerSpki,
        )
    }

    val extraMember = LinkedHashMap(envelope.members)
    extraMember["keyid"] = JsonString(stored.keyVersionId)
    expectDsseRejection(DsseRejectionReason.UNKNOWN_ENVELOPE_MEMBER, "extra envelope member") {
        Dsse.verify(EvidenceBatchClass.SYNTHETIC_RESULT, CanonicalJson.bytes(JsonObject(extraMember)), stored.signerSpki)
    }

    val foreignKeyId = LinkedHashMap(envelope.members)
    val row = LinkedHashMap(signatureRow.members)
    row["keyid"] = JsonString("audit-dsse-signer.AAAA")
    foreignKeyId["signatures"] = JsonArray(mutableListOf(JsonObject(row)))
    expectDsseRejection(DsseRejectionReason.UNRESOLVED_KEY_ID, "foreign logical key id") {
        Dsse.verify(EvidenceBatchClass.SYNTHETIC_RESULT, CanonicalJson.bytes(JsonObject(foreignKeyId)), stored.signerSpki)
    }
}

private fun testContentAddressAndImmutability() {
    val composition = provisionComposition()
    val store = composition.store(EvidenceBatchClass.SYNTHETIC_RESULT)
    val target = submission(seed = 3)
    val stored = store.submit(target)

    checkThat(
        stored.contentAddress == Digests.sha256(PublicEvidencePayload.canonicalBytes(target)),
        "content address is not the SHA-256 of the canonical payload octets",
    )
    checkThat(stored.lineageId == stored.contentAddress, "a root object is not its own lineage")
    checkThat(store.record(stored.contentAddress) != null, "the stored object is not retrievable by content address")

    expectStoreRejection(EvidenceStoreRejectionReason.DUPLICATE_CONTENT_ADDRESS, "identical resubmission") {
        store.submit(submission(seed = 3))
    }

    // There is no mutation surface at all: the store publishes no update,
    // delete or put-by-key operation, so overwrite is unrepresentable.
    val mutators = EvidenceBatchStore::class.java.declaredMethods
        .map { it.name }
        .filter { name ->
            name.startsWith("update") || name.startsWith("delete") ||
                name.startsWith("put") || name.startsWith("set") || name.startsWith("overwrite")
        }
    checkThat(mutators.isEmpty(), "the store exposes mutation operations: $mutators")

    val bytes = stored.payloadBytes
    bytes[0] = 0
    checkThat(
        !stored.payloadBytes.contentEquals(bytes),
        "stored payload octets are handed out by reference and can be mutated in place",
    )
}

private fun testSupersessionAndLineage() {
    val composition = provisionComposition()
    val store = composition.store(EvidenceBatchClass.SYNTHETIC_RESULT)

    val root = store.submit(submission(seed = 10))
    checkThat(root.supersedesDigest == EvidenceProfile.NO_SUPERSEDED_OBJECT, "the root object names a predecessor")
    checkThat(store.current(root.lineageId)?.contentAddress == root.contentAddress, "the root is not current")

    val second = store.submit(submission(seed = 11, supersedes = Sha256Digest.of(root.contentAddress)))
    checkThat(second.lineageId == root.lineageId, "a successor started a new lineage")
    checkThat(second.supersedesDigest == root.contentAddress, "the successor does not name its exact predecessor")
    checkThat(store.current(root.lineageId)?.contentAddress == second.contentAddress, "current did not advance")
    checkThat(store.lineage(root.lineageId).size == 2, "lineage does not contain both objects")
    checkThat(store.record(root.contentAddress) != null, "supersession deleted the superseded object")

    val third = store.submit(submission(seed = 12, supersedes = Sha256Digest.of(second.contentAddress)))
    checkThat(store.current(root.lineageId)?.contentAddress == third.contentAddress, "current did not advance twice")
    checkThat(store.lineage(root.lineageId).size == 3, "lineage lost an object")

    expectStoreRejection(EvidenceStoreRejectionReason.PREDECESSOR_ALREADY_SUPERSEDED, "fork of a superseded object") {
        store.submit(submission(seed = 13, supersedes = Sha256Digest.of(root.contentAddress)))
    }
    expectStoreRejection(EvidenceStoreRejectionReason.UNKNOWN_PREDECESSOR, "unknown predecessor") {
        store.submit(submission(seed = 14, supersedes = subjectDigest(999)))
    }

    // Self-supersession is not guarded, it is unrepresentable: `supersedes_digest`
    // is a member of the payload the content address is taken over, so an object
    // naming itself would have to be a SHA-256 fixed point.
    checkThat(
        store.lineage(root.lineageId).none { it.supersedesDigest == it.contentAddress },
        "an object names its own content address as its predecessor",
    )
    val wouldBeAddress = Digests.sha256(
        PublicEvidencePayload.canonicalBytes(submission(seed = 16, supersedes = Sha256Digest.of(third.contentAddress))),
    )
    checkThat(
        wouldBeAddress != third.contentAddress,
        "a successor's content address collides with the address it supersedes",
    )

    val secondLineage = store.submit(submission(seed = 20))
    checkThat(secondLineage.lineageId != root.lineageId, "a second root joined an existing lineage")
    checkThat(
        store.current(secondLineage.lineageId)?.contentAddress == secondLineage.contentAddress,
        "the second lineage has the wrong current object",
    )
    checkThat(
        store.current(root.lineageId)?.contentAddress == third.contentAddress,
        "the second lineage changed the first lineage's current object",
    )
}

private fun testRetentionAndRestoreReconciliation() {
    val composition = provisionComposition()
    val store = composition.store(EvidenceBatchClass.SYNTHETIC_RESULT)

    val canonicalRetentionDays = canon.scalar("evidence", "retention_days").toLong()
    val target = submission(seed = 30)
    checkThat(
        target.retentionUntil == target.createdAt.plus(Duration.ofDays(canonicalRetentionDays)),
        "retention_until is not created_at plus the canonical retention window",
    )
    checkThat(
        canon.scalar("evidence", "backup_restore_deletion_reconciliation") == "REQUIRED" &&
            canon.scalar("evidence", "immutable_supersession") == "REQUIRED",
        "canon no longer requires immutable supersession and restore reconciliation",
    )

    val stored = store.submit(target)
    val successor = store.submit(submission(seed = 31, supersedes = Sha256Digest.of(stored.contentAddress)))
    val snapshot = listOf(stored, successor)

    val beforeExpiry = store.reconcileRetention(target.retentionUntil.minus(Duration.ofSeconds(1)))
    checkThat(beforeExpiry.expired.isEmpty(), "objects expired before their retention instant")
    checkThat(beforeExpiry.retained.size == 2, "reconciliation dropped a live object")

    val atExpiry = store.reconcileRetention(target.retentionUntil)
    checkThat(
        atExpiry.expired.sorted() == listOf(stored.contentAddress, successor.contentAddress).sorted(),
        "expiry did not remove exactly the objects whose retention had passed",
    )
    checkThat(store.record(stored.contentAddress) == null, "an expired object is still retrievable")
    checkThat(store.current(stored.lineageId) == null, "an expired lineage still has a current object")
    checkThat(store.isDeleted(stored.contentAddress), "the deletion journal did not record the expired address")

    val restore = store.restore(snapshot)
    checkThat(restore.restored.isEmpty(), "restore resurrected an expired object")
    checkThat(
        restore.refusedAsDeleted.sorted() == snapshot.map { it.contentAddress }.sorted(),
        "restore did not reconcile every restored object against the deletion journal",
    )
    checkThat(store.record(stored.contentAddress) == null, "a refused restore still made the object visible")

    expectStoreRejection(EvidenceStoreRejectionReason.PREDECESSOR_RETENTION_EXPIRED, "supersede an expired object") {
        store.submit(submission(seed = 32, supersedes = Sha256Digest.of(stored.contentAddress)))
    }
    expectStoreRejection(EvidenceStoreRejectionReason.DUPLICATE_CONTENT_ADDRESS, "resubmit an expired object") {
        store.submit(submission(seed = 30))
    }

    // A live object restores normally, so the refusal above is reconciliation
    // and not a store that simply refuses every restore.
    val fresh = provisionComposition().store(EvidenceBatchClass.SYNTHETIC_RESULT)
    val liveRestore = fresh.restore(snapshot)
    checkThat(
        liveRestore.restored.sorted() == snapshot.map { it.contentAddress }.sorted(),
        "a store with an empty deletion journal refused a valid restore",
    )
    checkThat(
        fresh.current(stored.lineageId)?.contentAddress == successor.contentAddress,
        "restore did not rebuild the lineage's current object",
    )
}

private fun testGenericClassCounterpartFailClosed() {
    val composition = provisionComposition()
    val declaration = composition.counterparts.declaration(EvidenceBatchClass.OPERATIONAL_AUDIT)
        ?: throw AssertionError("the operational-audit counterpart declaration is absent")

    checkThat(
        declaration.payloadType ==
            canon.scalar("project_wire_formats", "dsse_payloads", "operational_audit_batch", "payload_type"),
        "declared counterpart payload type does not match canon",
    )
    checkThat(
        declaration.keyId == canon.scalar("project_wire_formats", "dsse_payloads", "operational_audit_batch", "key_id"),
        "declared counterpart key id does not match canon",
    )
    checkThat(
        declaration.artifactId ==
            canon.scalar("project_wire_formats", "dsse_payloads", "operational_audit_batch", "artifact_id"),
        "declared counterpart artifact id does not match canon",
    )
    val auditRow = canon.catalogueRow(declaration.keyId)
    checkThat(
        auditRow["service_owner"] == declaration.producerComponentId && auditRow["domain"] == declaration.keyDomain,
        "declared counterpart producer or domain does not match the canonical key catalogue",
    )
    checkThat(
        EvidenceProfile.PAYLOAD_FIELDS ==
            canon.list("project_wire_formats", "dsse_payloads", "operational_audit_batch", "payload_fields"),
        "the two generic batch classes no longer share one payload contract",
    )

    val ledgerRows = canonicalAuditDeferralRows()
    checkThat(
        declaration.blockingDeferralIds.sorted() == ledgerRows.map { it.first }.sorted(),
        "declared blocking deferrals do not match the OPS-OBS deferral ledger",
    )
    checkThat(
        declaration.owningTasks.sorted() == ledgerRows.map { it.second }.distinct().sorted(),
        "declared owning tasks do not match the OPS-OBS deferral ledger",
    )
    checkThat(!declaration.satisfied, "the counterpart artefact is declared satisfied while OPS-OBS has no runtime")

    val auditStore = composition.store(EvidenceBatchClass.OPERATIONAL_AUDIT)
    expectStoreRejection(EvidenceStoreRejectionReason.COUNTERPART_ARTEFACT_UNAVAILABLE, "unsatisfied counterpart") {
        auditStore.submit(submission(seed = 40))
    }

    // Control: the same store code admits the class whose counterpart exists.
    checkThat(
        composition.store(EvidenceBatchClass.SYNTHETIC_RESULT).submit(submission(seed = 41)).contentAddress.isNotEmpty(),
        "the generic store refuses the class that has a producer, so the refusal above proves nothing",
    )

    val scratch = Files.createTempDirectory(Path.of("/work"), "ops-evidence-counterpart-")
    try {
        // A declaration that claims satisfaction cannot buy admission: the typed
        // OPS-KEYS broker still refuses this component's identity for the
        // OPS-OBS signer. The second control is not authored by this component.
        val original = StrictJson.parse(Files.readAllBytes(counterpartPath)) as JsonObject
        val claimed = LinkedHashMap(original.members)
        claimed["satisfied"] = JsonBoolean(true)
        val claimedPath = scratch.resolve("required-counterpart-artefact.json")
        Files.write(claimedPath, CanonicalJson.bytes(JsonObject(claimed)))
        val claimedComposition = provisionComposition(claimedPath)
        val claimedDeclaration = claimedComposition.counterparts.declaration(EvidenceBatchClass.OPERATIONAL_AUDIT)
        checkThat(claimedDeclaration?.satisfied == true, "the mutated declaration did not claim satisfaction")
        expectBrokerRefusal(KeyBrokerRefusalReason.WRONG_IDENTITY, "audit signer from the evidence identity") {
            claimedComposition.store(EvidenceBatchClass.OPERATIONAL_AUDIT).submit(submission(seed = 42))
        }

        // An absent declaration fails closed rather than open.
        val absent = provisionComposition(scratch.resolve("absent.json"))
        expectStoreRejection(EvidenceStoreRejectionReason.COUNTERPART_DECLARATION_ABSENT, "absent declaration") {
            absent.store(EvidenceBatchClass.OPERATIONAL_AUDIT).submit(submission(seed = 43))
        }
    } finally {
        Files.deleteIfExists(scratch.resolve("required-counterpart-artefact.json"))
        Files.deleteIfExists(scratch)
    }
}

// ---------------------------------------------------------------------------
// Obligation coverage.
// ---------------------------------------------------------------------------

private val obligations: Map<String, String> = linkedMapOf(
    "O-AC1-01-exact-fifteen-member-canonical-payload" to "canonical-payload-contract",
    "O-AC1-02-typed-surface-has-no-raw-octet-parameter" to "typed-surface-hazard-removal",
    "O-AC1-03-prohibited-classes-refused-in-every-member" to "prohibited-class-ingress",
    "O-AC1-04-ingress-refuses-shape-and-encoding-drift" to "ingress-shape-refusals",
    "O-AC1-05-only-non-identity-typed-metadata-admitted" to "non-identity-metadata-only",
    "O-AC2-01-dsse-signature-over-canonical-payload-pae" to "batch-signature-rules",
    "O-AC2-02-signature-and-artifact-binding-refusals" to "batch-signature-refusals",
    "O-AC2-03-content-address-and-append-only-immutability" to "content-address-and-immutability",
    "O-AC2-04-supersession-and-lineage-rules" to "supersession-and-lineage",
    "O-AC2-05-retention-and-restore-reconciliation" to "retention-and-restore-reconciliation",
    "O-AC2-06-generic-class-fails-closed-without-its-counterpart" to "generic-class-counterpart-fail-closed",
)

private val approvedCatchTypes = setOf(
    "EvidenceRejection",
    "EvidenceStoreRejection",
    "DsseRejection",
    "KeyBrokerRefusalException",
)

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

    // A test that swallowed the failure it is named for would still be counted
    // above, so the source is checked for the only construct that can do it.
    val source = Files.readString(
        moduleRoot.resolve("src/test/kotlin/bg/openwallet/infra/evidence/OpsEvidenceTest.kt"),
    )
    val caught = Regex("catch \\((?:_|[A-Za-z]+): ([A-Za-z]+)\\)").findAll(source)
        .map { it.groupValues[1] }
        .toSet()
    checkThat(
        caught == approvedCatchTypes,
        "test source catches $caught, expected exactly $approvedCatchTypes",
    )
    println("PROOF obligation coverage obligations=${obligations.size} tests=${tests.size} caught=$caught")
}

private val tests = linkedMapOf<String, () -> Unit>(
    "canonical-payload-contract" to ::testCanonicalPayloadContract,
    "typed-surface-hazard-removal" to ::testTypedSurfaceHazardRemoval,
    "prohibited-class-ingress" to ::testProhibitedClassIngress,
    "ingress-shape-refusals" to ::testIngressShapeRefusals,
    "non-identity-metadata-only" to ::testNonIdentityMetadataOnly,
    "batch-signature-rules" to ::testBatchSignatureRules,
    "batch-signature-refusals" to ::testBatchSignatureRefusals,
    "content-address-and-immutability" to ::testContentAddressAndImmutability,
    "supersession-and-lineage" to ::testSupersessionAndLineage,
    "retention-and-restore-reconciliation" to ::testRetentionAndRestoreReconciliation,
    "generic-class-counterpart-fail-closed" to ::testGenericClassCounterpartFailClosed,
)

fun main() {
    val filter = System.getenv("BGOW_OPS_EVIDENCE_TEST_FILTER")
    val selected = if (filter.isNullOrBlank()) tests else tests.filterKeys { it == filter }
    currentTest = "selection"
    checkThat(selected.isNotEmpty(), "test filter selected no test")
    selected.forEach { (name, test) ->
        currentTest = name
        test()
        println("OPS-EVIDENCE test passed: $name")
    }
    verifyObligationCoverage(selected.keys, filter.isNullOrBlank())
    println("OPS-EVIDENCE test passed: obligation-coverage")
}
