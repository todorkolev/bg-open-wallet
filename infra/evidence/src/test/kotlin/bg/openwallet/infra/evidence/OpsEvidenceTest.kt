package bg.openwallet.infra.evidence

import bg.openwallet.infra.keys.CanonicalJson
import bg.openwallet.infra.keys.Approval
import bg.openwallet.infra.keys.approvalSigningPayload
import bg.openwallet.infra.keys.Digests
import bg.openwallet.infra.keys.JsonArray
import bg.openwallet.infra.keys.JsonBoolean
import bg.openwallet.infra.keys.JsonInteger
import bg.openwallet.infra.keys.JsonObject
import bg.openwallet.infra.keys.JsonString
import bg.openwallet.infra.keys.JsonValue
import bg.openwallet.infra.keys.KeyBrokerRefusalException
import bg.openwallet.infra.keys.KeyBrokerRefusalReason
import bg.openwallet.infra.keys.KeyCatalogue
import bg.openwallet.infra.keys.KeyStatus
import bg.openwallet.infra.keys.OpaqueWrappedObject
import bg.openwallet.infra.keys.StrictJson
import java.io.ByteArrayInputStream
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PublicKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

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

private fun expectProtectedRejection(
    expectedReason: ProtectedObjectRejectionReason,
    label: String,
    operation: () -> Unit,
) {
    var reason: ProtectedObjectRejectionReason? = null
    try {
        operation()
    } catch (failure: ProtectedObjectRejection) {
        reason = failure.reason
    }
    checkThat(reason == expectedReason, "$label: expected protected refusal $expectedReason, got $reason")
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
    operatorApprovalKeys: Map<String, PublicKey> = emptyMap(),
): SyntheticEvidenceComposition =
    SyntheticEvidenceComposition.provision(
        runId = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(16) { 7 }),
        keyCataloguePath = keyCataloguePath,
        counterpartDeclarationPath = counterpartDeclaration,
        operatorApprovalKeys = operatorApprovalKeys,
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
    expectDsseRejection(DsseRejectionReason.UNRESOLVED_KEY_ID, "foreign verification key cannot match envelope version") {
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

    val wrongVersion = LinkedHashMap(envelope.members)
    val wrongVersionRow = LinkedHashMap(signatureRow.members)
    wrongVersionRow["keyid"] = JsonString("${EvidenceBatchClass.SYNTHETIC_RESULT.keyId}.AAAA")
    wrongVersion["signatures"] = JsonArray(mutableListOf(JsonObject(wrongVersionRow)))
    expectDsseRejection(DsseRejectionReason.UNRESOLVED_KEY_ID, "logical key with wrong SPKI version") {
        Dsse.verify(EvidenceBatchClass.SYNTHETIC_RESULT, CanonicalJson.bytes(JsonObject(wrongVersion)), stored.signerSpki)
    }
}

private fun testTypedTimestampAndMaximumPayload() {
    expectRejection(EvidenceRejectionReason.SUB_SECOND_TIMESTAMP, "created_at", "typed sub-second timestamp") {
        submission(createdAt = sampleCreatedAt.plusNanos(1))
    }

    val maximal = PublicEvidenceSubmission(
        evidenceId = reference(500),
        runId = reference(501),
        createdAt = sampleCreatedAt,
        producer = ComponentId.of("OPS-" + "A".repeat(32)),
        evidenceType = EvidenceTypeToken.of("A".repeat(64)),
        subjectMediaType = SubjectMediaType.of("a".repeat(63) + "/" + "b".repeat(63)),
        subjectDigest = Sha256Digest.of("e".repeat(64)),
        outcome = EvidenceOutcome.DISABLED_GATE_PASS,
        sourceCommit = GitCommit.of("f".repeat(40)),
        supersedes = Sha256Digest.of("d".repeat(64)),
        privacyClassification = PrivacyClassification.D1,
    )
    val bytes = PublicEvidencePayload.canonicalBytes(maximal)
    checkThat(bytes.size == 834, "maximal grammar payload is ${bytes.size} octets, expected independently-derived 834")
    checkThat(bytes.size < EvidenceProfile.MAXIMUM_PAYLOAD_BYTES, "maximal conforming payload reaches the repository ceiling")
    checkThat(
        EvidenceOutcome.entries.maxBy { it.name.length } == EvidenceOutcome.DISABLED_GATE_PASS,
        "DISABLED_GATE_PASS is no longer the longest outcome behind the 834-octet proof",
    )
    checkThat(PublicEvidencePayload.admit(bytes).evidenceType.value.length == 64, "maximal control is not conforming")
}

private fun nonCanonicalAlias(value: String, url: Boolean): String {
    val decoder = if (url) Base64.getUrlDecoder() else Base64.getDecoder()
    val decoded = decoder.decode(value)
    if (value.endsWith("=")) {
        val stripped = value.trimEnd('=')
        if (decoder.decode(stripped).contentEquals(decoded)) return stripped
    }
    val alphabet = if (url) {
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    } else {
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    }
    return alphabet.asSequence()
        .map { replacement -> value.dropLast(1) + replacement }
        .first { candidate -> candidate != value && runCatching { decoder.decode(candidate) }.getOrNull()?.contentEquals(decoded) == true }
}

private fun testCanonicalBase64AtEveryDecodeSite() {
    val reference = reference(600)
    val referenceAlias = nonCanonicalAlias(reference.value, url = true)
    checkThat(OpaqueReference.ofOrNull(reference.value) == reference, "canonical base64url control is refused")
    checkThat(referenceAlias != reference.value, "base64url mutation did not change the encoding")
    checkThat(
        Base64.getUrlDecoder().decode(referenceAlias).contentEquals(Base64.getUrlDecoder().decode(reference.value)),
        "base64url mutation changed the decoded bytes",
    )
    checkThat(OpaqueReference.ofOrNull(referenceAlias) == null, "non-canonical base64url alias was admitted")

    val composition = provisionComposition()
    val candidates = EvidenceOutcome.entries.mapIndexed { index, outcome ->
        composition.store(EvidenceBatchClass.SYNTHETIC_RESULT).submit(submission(seed = 610 + index, outcome = outcome))
    }
    val stored = candidates.first { candidate ->
        val root = StrictJson.parse(candidate.envelopeBytes) as JsonObject
        ((root.members.getValue("payload") as JsonString).value).endsWith("=")
    }
    checkThat(
        Dsse.verify(EvidenceBatchClass.SYNTHETIC_RESULT, stored.envelopeBytes, stored.signerSpki)
            .payload.contentEquals(stored.payloadBytes),
        "canonical DSSE base64 control is refused",
    )
    val envelope = StrictJson.parse(stored.envelopeBytes) as JsonObject
    val payloadEncoding = (envelope.members.getValue("payload") as JsonString).value
    val payloadAlias = nonCanonicalAlias(payloadEncoding, url = false)
    checkThat(
        Base64.getDecoder().decode(payloadAlias).contentEquals(Base64.getDecoder().decode(payloadEncoding)),
        "DSSE base64 mutation changed the decoded payload",
    )
    val altered = LinkedHashMap(envelope.members)
    altered["payload"] = JsonString(payloadAlias)
    expectDsseRejection(DsseRejectionReason.MALFORMED_BASE64, "padding-stripped DSSE payload") {
        Dsse.verify(EvidenceBatchClass.SYNTHETIC_RESULT, CanonicalJson.bytes(JsonObject(altered)), stored.signerSpki)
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

    // There is no overwrite surface: the store publishes no update, delete,
    // put-by-key, setter or overwrite operation.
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
    val fresh = evidenceRestoreStore(composition)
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

private fun copiedStored(
    source: StoredEvidence,
    batchClass: EvidenceBatchClass = source.batchClass,
    contentAddress: String = source.contentAddress,
    lineageId: String = source.lineageId,
    keyVersionId: String = source.keyVersionId,
    createdAt: Instant = source.createdAt,
    retentionUntil: Instant = source.retentionUntil,
    supersedesDigest: String = source.supersedesDigest,
    payloadBytes: ByteArray = source.payloadBytes,
    envelopeBytes: ByteArray = source.envelopeBytes,
    signerSpki: ByteArray = source.signerSpki,
): StoredEvidence = StoredEvidence(
    batchClass,
    contentAddress,
    lineageId,
    keyVersionId,
    createdAt,
    retentionUntil,
    supersedesDigest,
    payloadBytes,
    envelopeBytes,
    signerSpki,
)

private fun evidenceRestoreStore(vararg trusted: SyntheticEvidenceComposition): EvidenceBatchStore {
    val target = provisionComposition()
    val batchClass = EvidenceBatchClass.SYNTHETIC_RESULT
    val history = trusted.flatMap { it.broker.signingPublicKeys(batchClass.keyId).entries }.associate { it.toPair() }
    return EvidenceBatchStore(batchClass, target.broker, target.svid, target.counterparts, history)
}

private fun testRestoreUsesTrustedSigningHistory() {
    val original = provisionComposition()
    val rotated = provisionComposition()
    val outsider = provisionComposition()
    val batchClass = EvidenceBatchClass.SYNTHETIC_RESULT
    val oldBatch = original.store(batchClass).submit(submission(seed = 710))
    val newBatch = rotated.store(batchClass).submit(submission(seed = 711))
    val unregistered = outsider.store(batchClass).submit(submission(seed = 712))
    val history = original.broker.signingPublicKeys(batchClass.keyId)
    val restored = EvidenceBatchStore(batchClass, rotated.broker, rotated.svid, rotated.counterparts, history)
    checkThat(oldBatch.keyVersionId != newBatch.keyVersionId, "rotation fixture must have distinct versions")
    checkThat(restored.restore(listOf(oldBatch, newBatch)).restored == listOf(oldBatch.contentAddress, newBatch.contentAddress),
        "restore failed to admit both historical and current signing keys")
    checkThat(Dsse.verify(batchClass, unregistered.envelopeBytes, unregistered.signerSpki).keyId == unregistered.keyVersionId,
        "unregistered test signer must have a cryptographically valid envelope")
    expectStoreRejection(EvidenceStoreRejectionReason.SIGNATURE_SELF_CHECK_FAILED, "restore unregistered signer") {
        restored.restore(listOf(unregistered))
    }
    expectStoreRejection(EvidenceStoreRejectionReason.RESTORED_METADATA_MISMATCH, "restore different stored SPKI") {
        evidenceRestoreStore(original).restore(listOf(copiedStored(oldBatch, signerSpki = unregistered.signerSpki)))
    }
    checkThat(restored.record(unregistered.contentAddress) == null, "unregistered signer became visible")
}

private fun testConcurrentCorrectionsHaveOneSuccessor() {
    val store = provisionComposition().store(EvidenceBatchClass.SYNTHETIC_RESULT)
    val root = store.submit(submission(seed = 713))
    val ready = CountDownLatch(2)
    val start = CountDownLatch(1)
    Executors.newVirtualThreadPerTaskExecutor().use { executor ->
        try {
            val corrections = (714..715).map { seed ->
                executor.submit<Result<StoredEvidence>> {
                    ready.countDown()
                    check(start.await(5, TimeUnit.SECONDS))
                    runCatching { store.submit(submission(seed = seed, supersedes = Sha256Digest.of(root.contentAddress))) }
                }
            }
            checkThat(ready.await(5, TimeUnit.SECONDS), "corrections did not reach the starting point")
            start.countDown()
            val results = corrections.map { it.get(5, TimeUnit.SECONDS) }
            val winner = results.mapNotNull { it.getOrNull() }.single()
            val refusal = results.mapNotNull { it.exceptionOrNull() }.single() as? EvidenceStoreRejection
            checkThat(refusal?.reason == EvidenceStoreRejectionReason.PREDECESSOR_ALREADY_SUPERSEDED,
                "losing correction was not refused as a fork")
            checkThat(store.current(root.lineageId)?.contentAddress == winner.contentAddress &&
                store.lineage(root.lineageId).size == 2, "lineage contains inconsistent concurrent successors")
        } finally {
            start.countDown()
        }
    }
}

private fun testRetentionCannotResurrectAnInterleavedRestore() {
    val store = provisionComposition().store(EvidenceBatchClass.SYNTHETIC_RESULT)
    val saved = store.submit(submission(seed = 716))
    val restoring = CountDownLatch(1)
    val release = CountDownLatch(1)
    val beforeRetaining = CountDownLatch(1)
    val snapshot = object : AbstractCollection<StoredEvidence>() {
        override val size = 1
        override fun iterator(): Iterator<StoredEvidence> {
            restoring.countDown()
            check(release.await(5, TimeUnit.SECONDS))
            return listOf(saved).iterator()
        }
    }

    Executors.newVirtualThreadPerTaskExecutor().use { executor ->
        try {
            val restore = executor.submit<RestoreOutcome> { store.restore(snapshot) }
            checkThat(restoring.await(5, TimeUnit.SECONDS), "restore did not reach snapshot iteration")
            val retention = executor.submit<RetentionReconciliation> {
                beforeRetaining.countDown()
                store.reconcileRetention(saved.retentionUntil)
            }
            checkThat(beforeRetaining.await(5, TimeUnit.SECONDS), "retention did not reach the store")
            checkThat(runCatching { retention.get(300, TimeUnit.MILLISECONDS) }
                .exceptionOrNull() is java.util.concurrent.TimeoutException, "retention ran inside the restore transaction")
            release.countDown()
            restore.get(5, TimeUnit.SECONDS)
            checkThat(retention.get(5, TimeUnit.SECONDS).expired == listOf(saved.contentAddress), "retention failed to expire the batch")
            checkThat(store.isDeleted(saved.contentAddress) && store.record(saved.contentAddress) == null,
                "restore republished an expired batch")
            checkThat(store.restore(listOf(saved)).refusedAsDeleted == listOf(saved.contentAddress),
                "subsequent restore failed to respect the deletion journal")
        } finally {
            release.countDown()
        }
    }
}

private fun testRestoreRunsTheCompleteAdmissionOracle() {
    val sourceComposition = provisionComposition()
    val sourceStore = sourceComposition.store(EvidenceBatchClass.SYNTHETIC_RESULT)
    val root = sourceStore.submit(submission(seed = 700))
    val successor = sourceStore.submit(submission(seed = 701, supersedes = Sha256Digest.of(root.contentAddress)))

    val validStore = evidenceRestoreStore(sourceComposition)
    val valid = validStore.restore(listOf(root, successor))
    checkThat(valid.restored == listOf(root.contentAddress, successor.contentAddress), "valid ordered restore control failed")
    checkThat(validStore.current(root.lineageId)?.contentAddress == successor.contentAddress, "valid restore lost lineage")

    val wrongClassStore = sourceComposition.store(EvidenceBatchClass.OPERATIONAL_AUDIT)
    expectStoreRejection(EvidenceStoreRejectionReason.WRONG_BATCH_CLASS, "restore mixed batch class") {
        wrongClassStore.restore(listOf(root))
    }

    val forgedAddress = copiedStored(root, contentAddress = "f".repeat(64), lineageId = "f".repeat(64))
    expectStoreRejection(EvidenceStoreRejectionReason.CONTENT_ADDRESS_MISMATCH, "restore forged content address") {
        provisionComposition().store(EvidenceBatchClass.SYNTHETIC_RESULT).restore(listOf(forgedAddress))
    }

    val malformedPayload = root.payloadBytes.clone().also { it[it.lastIndex] = ' '.code.toByte() }
    val forgedPayload = copiedStored(
        root,
        contentAddress = Digests.sha256(malformedPayload),
        lineageId = Digests.sha256(malformedPayload),
        payloadBytes = malformedPayload,
    )
    expectStoreRejection(EvidenceStoreRejectionReason.RESTORED_PAYLOAD_INVALID, "restore malformed payload") {
        provisionComposition().store(EvidenceBatchClass.SYNTHETIC_RESULT).restore(listOf(forgedPayload))
    }

    val forgedMetadata = copiedStored(root, createdAt = root.createdAt.plusSeconds(1))
    expectStoreRejection(EvidenceStoreRejectionReason.RESTORED_METADATA_MISMATCH, "restore forged typed metadata") {
        evidenceRestoreStore(sourceComposition).restore(listOf(forgedMetadata))
    }

    val forgedSignature = copiedStored(root, envelopeBytes = root.envelopeBytes.clone().also { it[it.lastIndex - 2] = 'A'.code.toByte() })
    expectStoreRejection(EvidenceStoreRejectionReason.SIGNATURE_SELF_CHECK_FAILED, "restore forged signature envelope") {
        provisionComposition().store(EvidenceBatchClass.SYNTHETIC_RESULT).restore(listOf(forgedSignature))
    }

    val competingComposition = provisionComposition()
    val competingStore = competingComposition.store(EvidenceBatchClass.SYNTHETIC_RESULT)
    val competingRoot = competingStore.submit(submission(seed = 700))
    checkThat(competingRoot.contentAddress == root.contentAddress, "fork control did not reproduce the predecessor address")
    val competingSuccessor = competingStore.submit(
        submission(seed = 702, supersedes = Sha256Digest.of(competingRoot.contentAddress)),
    )
    val forkStore = evidenceRestoreStore(sourceComposition, competingComposition)
    expectStoreRejection(EvidenceStoreRejectionReason.PREDECESSOR_ALREADY_SUPERSEDED, "restore fork") {
        forkStore.restore(listOf(root, successor, competingSuccessor))
    }
    checkThat(forkStore.record(root.contentAddress) == null, "failed restore published its valid prefix")
}

private fun containsBytes(haystack: ByteArray, needle: ByteArray): Boolean =
    needle.isNotEmpty() && haystack.indices.any { start ->
        start + needle.size <= haystack.size && needle.indices.all { offset -> haystack[start + offset] == needle[offset] }
    }

private fun protectedRequest(
    svid: bg.openwallet.infra.keys.WorkloadSvid,
    runId: String,
    contentAddress: String,
    purpose: String,
    now: Instant,
): ProtectedAccessRequest = ProtectedAccessRequest(svid, runId, contentAddress, purpose, now.plusSeconds(300))

private fun testProtectedObjectClassesAccessAndCustody() {
    val composition = provisionComposition()
    val store = composition.protectedObjects()
    val issuer = composition.broker.provisionStaticCatalogue()
    val reviewer = issuer.issue("spiffe://bg-open-wallet.test/reviewer/mobile-release")
    val runner = issuer.issue("spiffe://bg-open-wallet.test/runner/ios-qualification")
    val unrelated = issuer.issue("spiffe://bg-open-wallet.test/runner/android-qualification")
    val runId = reference(800)
    val createdAt = Instant.parse("2026-08-21T12:00:00Z")
    val now = createdAt.plusSeconds(60)
    val ipaPlaintext = "synthetic-ad-hoc-ipa-with-ProvisionedDevices".toByteArray()
    val mappingPlaintext =
        """{"bundle_sha256":"${"a".repeat(64)}","created_at":"2026-08-21T12:00:00Z","mappings":[{"approval_ref":"AAAAAAAAAAAAAAAAAAAAAA","approved_at":"2026-08-21T11:59:00Z","role":"MOBILE_RELEASE_REVIEWER","workforce_issuer":"https://iam.synthetic.test","workforce_subject":"synthetic-reviewer-1"},{"approval_ref":"BBBBBBBBBBBBBBBBBBBBBA","approved_at":"2026-08-21T12:00:00Z","role":"SECURITY_REVIEWER","workforce_issuer":"https://iam.synthetic.test","workforce_subject":"synthetic-reviewer-2"}],"profile_id":"onboarding-synthetic-v1","schema_version":1}"""
            .toByteArray()
    val ipaDigest = Sha256Digest.of(Digests.sha256(ipaPlaintext))
    val mappingDigest = Sha256Digest.of(Digests.sha256(mappingPlaintext))
    val teardown = Instant.parse("2026-09-01T00:00:00Z")
    val lastManifestExpiry = Instant.parse("2026-10-10T00:00:00Z")

    checkThat(
        ProtectedObjectClass.entries.map { it.wireName } ==
            listOf("PHYSICAL_IOS_IPA", "APPLE_TRUST_REVIEW_WORKFORCE_MAPPING"),
        "protected namespace does not expose exactly the two canonical classes",
    )
    listOf("RAW_CREDENTIAL", "RAW_PRESENTATION", "IDENTITY_INDEX", "MOBILE_DIAGNOSTIC", "PUBLIC_RELEASE_OBJECT").forEach {
        expectProtectedRejection(ProtectedObjectRejectionReason.UNKNOWN_PROTECTED_CLASS, "unknown protected class $it") {
            store.submit(
                it,
                runId,
                ipaDigest,
                createdAt,
                IpaProtectedRetention(teardown, listOf(lastManifestExpiry)),
                ByteArrayInputStream(ipaPlaintext),
            )
        }
    }

    val ipa = store.submit(
        ProtectedObjectClass.PHYSICAL_IOS_IPA.wireName,
        runId,
        ipaDigest,
        createdAt,
        IpaProtectedRetention(teardown, listOf(teardown.plus(Duration.ofDays(5)), lastManifestExpiry)),
        ByteArrayInputStream(ipaPlaintext),
    )
    val mapping = store.submit(
        ProtectedObjectClass.APPLE_TRUST_REVIEW_WORKFORCE_MAPPING.wireName,
        runId,
        mappingDigest,
        createdAt,
        WorkforceMappingProtectedRetention,
        ByteArrayInputStream(mappingPlaintext),
    )
    checkThat(ipa.retentionUntil == lastManifestExpiry, "IPA retention is not the later teardown+31d/manifest expiry")
    checkThat(mapping.retentionUntil == createdAt.plus(Duration.ofDays(180)), "mapping retention is not exactly 180 days")
    checkThat(ipa.wrappedObject.logicalKeyId == "syn-evidence-object-${ipa.contentAddress}", "IPA pattern key resolution drift")
    checkThat(mapping.wrappedObject.logicalKeyId == "syn-evidence-object-${mapping.contentAddress}", "mapping pattern key resolution drift")
    val catalogue = KeyCatalogue.load(keyCataloguePath)
    checkThat(
        catalogue.pattern(ipa.wrappedObject.logicalKeyId)?.let {
            it.keyIdPattern == "syn-evidence-object-{object}" && it.serviceOwner == "OPS-EVIDENCE" &&
                it.domains == setOf("evidence") && it.keyClass.name == "PER_RECORD_AEAD_AES256"
        } == true,
        "deployed catalogue did not resolve protected custody to the canonical pattern",
    )
    checkThat(ipa.wrappedObject.objectNonce.size == 12 && ipa.wrappedObject.wrappingNonce.size == 12, "IPA GCM nonces are not 96 bit")
    checkThat(mapping.wrappedObject.objectNonce.size == 12 && mapping.wrappedObject.wrappingNonce.size == 12, "mapping GCM nonces are not 96 bit")
    checkThat(!ipa.wrappedObject.objectNonce.contentEquals(mapping.wrappedObject.objectNonce), "two objects reused an object nonce")
    checkThat(!containsBytes(ipa.wrappedObject.ciphertext, ipaPlaintext), "IPA plaintext entered ciphertext persistence")
    checkThat(!containsBytes(mapping.wrappedObject.ciphertext, mappingPlaintext), "mapping plaintext entered ciphertext persistence")
    checkThat(
        ipa.wrappedObject.keyVersionId != mapping.wrappedObject.keyVersionId,
        "two protected objects reused one per-object custody version",
    )

    val publicKnown = store.publicObject(ipa.contentAddress)
    val publicUnknown = store.publicObject("f".repeat(64))
    checkThat(publicKnown === publicUnknown, "public known and unknown digest did not return one constant response")
    checkThat(
        publicKnown.status == 404 && publicKnown.contentLength == 0 && publicKnown.cacheControl == "private,no-store",
        "constant public response leaks state through status, body or cacheability",
    )

    fun recovered(request: ProtectedAccessRequest): ByteArray = store.read(request, now).use { response ->
        checkThat(response.cacheControl == "private,no-store", "protected success is cacheable")
        checkThat(response.contentType == "application/octet-stream", "protected response media type drift")
        response.openStream().readBytes()
    }
    checkThat(
        recovered(protectedRequest(runner, runId.value, ipa.contentAddress, ipa.objectClass.purpose, now))
            .contentEquals(ipaPlaintext),
        "exact runner did not recover IPA",
    )
    checkThat(
        recovered(protectedRequest(reviewer, runId.value, ipa.contentAddress, ipa.objectClass.purpose, now))
            .contentEquals(ipaPlaintext),
        "exact reviewer did not recover IPA",
    )
    checkThat(
        recovered(protectedRequest(reviewer, runId.value, mapping.contentAddress, mapping.objectClass.purpose, now))
            .contentEquals(mappingPlaintext),
        "exact mobile reviewer did not recover workforce mapping",
    )
    expectProtectedRejection(ProtectedObjectRejectionReason.UNAUTHORISED_WORKLOAD, "unrelated workload") {
        store.read(protectedRequest(unrelated, runId.value, ipa.contentAddress, ipa.objectClass.purpose, now), now)
    }
    expectProtectedRejection(ProtectedObjectRejectionReason.WRONG_RUN, "cross-run access") {
        store.read(protectedRequest(runner, reference(801).value, ipa.contentAddress, ipa.objectClass.purpose, now), now)
    }
    expectProtectedRejection(ProtectedObjectRejectionReason.WRONG_PURPOSE, "cross-purpose access") {
        store.read(protectedRequest(runner, runId.value, ipa.contentAddress, mapping.objectClass.purpose, now), now)
    }
    expectProtectedRejection(ProtectedObjectRejectionReason.UNAUTHORISED_WORKLOAD, "runner mapping access") {
        store.read(protectedRequest(runner, runId.value, mapping.contentAddress, mapping.objectClass.purpose, now), now)
    }
    expectProtectedRejection(ProtectedObjectRejectionReason.STALE_CAPABILITY, "stale access capability") {
        store.read(
            ProtectedAccessRequest(runner, runId.value, ipa.contentAddress, ipa.objectClass.purpose, now),
            now,
        )
    }
    expectProtectedRejection(ProtectedObjectRejectionReason.NOT_FOUND, "absent protected digest") {
        store.read(protectedRequest(runner, runId.value, "f".repeat(64), ipa.objectClass.purpose, now), now)
    }

    val liveRestart = ProtectedObjectStore(composition.broker, composition.svid)
    val liveRestore = liveRestart.restore(store.snapshot())
    checkThat(liveRestore.restored.toSet() == setOf(ipa.contentAddress, mapping.contentAddress), "live encrypted restore failed")
    checkThat(
        liveRestart.read(protectedRequest(runner, runId.value, ipa.contentAddress, ipa.objectClass.purpose, now), now)
            .use { it.openStream().readBytes() }.contentEquals(ipaPlaintext),
        "restart did not recover the live encrypted IPA",
    )

    val forgedRun = ProtectedObjectRecord(
        ipa.objectClass,
        ipa.contentAddress,
        reference(802).value,
        ipa.createdAt,
        ipa.retentionUntil,
        ipa.plannedTeardown,
        ipa.lastManifestExpiry,
        ipa.wrappedObject,
    )
    expectProtectedRejection(ProtectedObjectRejectionReason.INVALID_RESTORED_OBJECT, "restore changed AAD run") {
        ProtectedObjectStore(composition.broker, composition.svid).restore(ProtectedObjectSnapshot(listOf(forgedRun), emptyList()))
    }

    val forbiddenNames = setOf("archive", "cache", "backup", "export", "hold", "temp")
    val leakedSurfaces = ProtectedObjectStore::class.java.declaredMethods.map { it.name }
        .filter { name -> forbiddenNames.any { name.contains(it, ignoreCase = true) } }
    checkThat(leakedSurfaces.isEmpty(), "protected store exposes prohibited persistence surfaces: $leakedSurfaces")
    checkThat(
        ProtectedObjectRecord::class.java.methods.none { it.returnType == ByteArray::class.java },
        "encrypted persistence exposes a plaintext byte-array property",
    )
    checkThat(
        store.accessHistory().all { audit ->
            !audit.workloadIdentity.contains("synthetic-reviewer") &&
                !audit.purpose.contains(String(ipaPlaintext)) && !audit.purpose.contains(String(mappingPlaintext))
        },
        "access audit retained protected private values",
    )

    checkThat(
        canon.scalar("distribution", "retrieval_contract", "protected_ios_physical_ipa", "cache_control") ==
            "private,no-store",
        "canonical IPA cache rule drift",
    )
    checkThat(
        canon.scalar(
            "key_management",
            "classes",
            "native_ios_distribution",
            "qualification_lock_apple_trust_source_review_dsse",
            "protected_approval_evidence",
            "retention",
        ).contains("180_DAYS"),
        "canonical workforce mapping retention drift",
    )
}

private fun testProtectedDeletionCryptoErasureAndRestore() {
    val composition = provisionComposition()
    val store = composition.protectedObjects()
    val runId = reference(900)
    val createdAt = Instant.parse("2026-08-21T00:00:00Z")
    val teardown = Instant.parse("2026-09-01T00:00:00Z")
    val ipaExpiry = teardown.plus(Duration.ofDays(31))
    val mappingExpiry = createdAt.plus(Duration.ofDays(180))
    val ipaPlaintext = "synthetic-ipa-for-erasure".toByteArray()
    val mappingPlaintext = "synthetic-workforce-mapping-for-erasure".toByteArray()
    val ipa = store.submit(
        ProtectedObjectClass.PHYSICAL_IOS_IPA.wireName,
        runId,
        Sha256Digest.of(Digests.sha256(ipaPlaintext)),
        createdAt,
        IpaProtectedRetention(teardown, listOf(teardown.plus(Duration.ofDays(7)))),
        ByteArrayInputStream(ipaPlaintext),
    )
    val mapping = store.submit(
        ProtectedObjectClass.APPLE_TRUST_REVIEW_WORKFORCE_MAPPING.wireName,
        runId,
        Sha256Digest.of(Digests.sha256(mappingPlaintext)),
        createdAt,
        WorkforceMappingProtectedRetention,
        ByteArrayInputStream(mappingPlaintext),
    )
    val staleSnapshot = store.snapshot()

    val early = store.reconcileRetention(ipaExpiry.minusNanos(1))
    checkThat(early.deleted.isEmpty() && early.retained.size == 2, "protected object deleted before exact boundary")
    val ipaDeletion = store.reconcileRetention(ipaExpiry)
    checkThat(ipaDeletion.deleted.map { it.contentAddress } == listOf(ipa.contentAddress), "IPA not deleted at exact later boundary")
    checkThat(store.record(ipa.contentAddress) == null, "IPA ciphertext/metadata survived deletion")
    checkThat(composition.broker.status(ipa.wrappedObject.logicalKeyId) == KeyStatus.DESTROYED, "IPA custody key survived crypto-erasure")
    val ipaReceipt = requireNotNull(store.receipt(ipa.contentAddress))
    checkThat(
        ipaReceipt.objectDeleted && ipaReceipt.ciphertextDeleted && ipaReceipt.wrappedDekDeleted &&
            ipaReceipt.ciphertextDigest == ipa.ciphertextDigest && ipaReceipt.wrappedDekDigest == ipa.wrappedDekDigest,
        "IPA deletion receipt does not prove all three deletions",
    )

    checkThat(
        composition.broker.destroyForCryptoErasure(
            composition.svid,
            mapping.wrappedObject.logicalKeyId,
            "SYNTHETIC_EVIDENCE_OBJECT_ENCRYPTION_AND_CRYPTO_ERASURE",
            "evidence",
        ),
        "partial-deletion control did not destroy mapping custody first",
    )
    expectProtectedRejection(ProtectedObjectRejectionReason.CUSTODY_UNAVAILABLE, "partial deletion read") {
        val reviewer = composition.broker.provisionStaticCatalogue()
            .issue("spiffe://bg-open-wallet.test/reviewer/mobile-release")
        store.read(
            protectedRequest(reviewer, runId.value, mapping.contentAddress, mapping.objectClass.purpose, createdAt.plusSeconds(1)),
            createdAt.plusSeconds(1),
        )
    }
    val mappingDeletion = store.reconcileRetention(mappingExpiry)
    checkThat(mappingDeletion.deleted.map { it.contentAddress } == listOf(mapping.contentAddress), "partial mapping deletion was not completed")
    checkThat(mappingDeletion.retained.isEmpty(), "late protected object remains after exact boundary")
    checkThat(store.record(mapping.contentAddress) == null, "mapping ciphertext/metadata survived deletion")
    val mappingReceipt = requireNotNull(store.receipt(mapping.contentAddress))
    checkThat(mappingReceipt.wrappedDekDeleted && mappingReceipt.receiptDigest != ipaReceipt.receiptDigest, "mapping receipt missing or reused")
    checkThat(
        ProtectedDeletionReceipt::class.java.methods.none { it.name.startsWith("set") },
        "deletion receipt exposes a mutation surface",
    )
    checkThat(
        listOf(ipaReceipt, mappingReceipt).all { receipt ->
            !receipt.receiptDigest.contains(String(ipaPlaintext)) && !receipt.receiptDigest.contains(String(mappingPlaintext))
        },
        "deletion receipt retained a protected value",
    )

    val sameStoreRestore = store.restore(staleSnapshot)
    checkThat(
        sameStoreRestore.restored.isEmpty() && sameStoreRestore.refusedAsErased.toSet() == setOf(ipa.contentAddress, mapping.contentAddress),
        "stale snapshot resurrected a deleted object in the original store",
    )
    val restarted = ProtectedObjectStore(composition.broker, composition.svid)
    val restartRestore = restarted.restore(staleSnapshot)
    checkThat(
        restartRestore.restored.isEmpty() && restartRestore.refusedAsErased.toSet() == setOf(ipa.contentAddress, mapping.contentAddress),
        "restart restored objects whose custody keys were erased",
    )
    checkThat(restarted.record(ipa.contentAddress) == null && restarted.record(mapping.contentAddress) == null, "refused restart restore published state")
}

private fun testProtectedReceiptRestoreAdmission() {
    val createdAt = Instant.parse("2026-08-21T00:00:00Z")
    val retentionUntil = createdAt.plus(Duration.ofDays(180))
    val runId = reference(950)
    val plaintext = "synthetic-workforce-mapping-receipt-admission".toByteArray()
    val contentAddress = Sha256Digest.of(Digests.sha256(plaintext))

    fun submit(composition: SyntheticEvidenceComposition): Pair<ProtectedObjectStore, ProtectedObjectRecord> {
        val store = composition.protectedObjects()
        val record = store.submit(
            ProtectedObjectClass.APPLE_TRUST_REVIEW_WORKFORCE_MAPPING.wireName,
            runId,
            contentAddress,
            createdAt,
            WorkforceMappingProtectedRetention,
            ByteArrayInputStream(plaintext),
        )
        return store to record
    }

    val deletedComposition = provisionComposition()
    val (deletedStore, deletedRecord) = submit(deletedComposition)
    val beforeDeletion = deletedStore.snapshot()
    val early = deletedStore.reconcileRetention(retentionUntil.minusNanos(1))
    checkThat(
        early.deleted.isEmpty() && deletedStore.receipt(contentAddress.value) == null &&
            deletedComposition.broker.status(deletedRecord.wrappedObject.logicalKeyId) == KeyStatus.CURRENT,
        "receipt was issued before the exact retention boundary",
    )
    val exact = deletedStore.reconcileRetention(retentionUntil)
    val receipt = exact.deleted.single()
    checkThat(
        receipt.contentAddress == deletedRecord.contentAddress &&
            receipt.ciphertextDigest == deletedRecord.ciphertextDigest &&
            receipt.wrappedDekDigest == deletedRecord.wrappedDekDigest &&
            receipt.custodyKeyVersionId == deletedRecord.wrappedObject.keyVersionId &&
            receipt.retentionUntil == retentionUntil && receipt.deletedAt == retentionUntil,
        "conforming deletion did not derive its receipt from the deleted record and exact boundary",
    )
    checkThat(
        ProtectedDeletionReceipt::class.java.isSealed &&
            ProtectedDeletionReceipt::class.java.constructors.isEmpty(),
        "deletion receipts remain publicly constructible",
    )

    // Control for both receipt refusals below: the receipt suppresses only the
    // exact stale record from which it was issued, under the destroyed custody
    // state against which it is restored.
    val conformingRestore = ProtectedObjectStore(deletedComposition.broker, deletedComposition.svid)
    val conformingOutcome = conformingRestore.restore(
        ProtectedObjectSnapshot(beforeDeletion.activeRecords, listOf(receipt)),
    )
    checkThat(
        conformingOutcome.restored.isEmpty() &&
            conformingOutcome.refusedAsErased == listOf(deletedRecord.contentAddress) &&
            conformingRestore.record(deletedRecord.contentAddress) == null &&
            conformingRestore.receipt(deletedRecord.contentAddress)?.receiptDigest == receipt.receiptDigest,
        "state-verifiable receipt did not suppress its exact erased record",
    )
    val receiptOnlyRestore = ProtectedObjectStore(deletedComposition.broker, deletedComposition.svid)
    receiptOnlyRestore.restore(ProtectedObjectSnapshot(emptyList(), listOf(receipt)))
    checkThat(
        receiptOnlyRestore.receipt(receipt.contentAddress)?.receiptDigest == receipt.receiptDigest,
        "valid receipt-only restore was not published",
    )

    val ecGen = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }
    val makerKey = ecGen.generateKeyPair()
    val checkerKey = ecGen.generateKeyPair()
    val revokedComposition = provisionComposition(
        operatorApprovalKeys = mapOf("receipt-maker" to makerKey.public, "receipt-checker" to checkerKey.public),
    )
    val (revokedStore, revokedRecord) = submit(revokedComposition)
    val revokeExp = Instant.now().epochSecond + 600L
    fun signEvidenceApproval(role: String, subject: String, pair: java.security.KeyPair, jti: String): Approval {
        val payload = approvalSigningPayload(
            action = "REVOKE",
            domain = "evidence",
            keyId = revokedRecord.wrappedObject.logicalKeyId,
            role = role,
            subject = subject,
            runId = revokedComposition.runId,
            keyVersionId = revokedRecord.wrappedObject.keyVersionId,
            jti = jti,
            expiresAtEpochSecond = revokeExp,
        )
        val sig = Signature.getInstance("SHA256withECDSA").run {
            initSign(pair.private)
            update(payload)
            sign()
        }
        return Approval(role, subject, Base64.getUrlEncoder().withoutPadding().encodeToString(sig), jti, revokeExp)
    }
    checkThat(
        revokedComposition.broker.revoke(
            revokedComposition.svid,
            revokedRecord.wrappedObject.logicalKeyId,
            "evidence",
            setOf(
                signEvidenceApproval("MAKER", "receipt-maker", makerKey, "evidence-revoke-maker-1"),
                signEvidenceApproval("CHECKER", "receipt-checker", checkerKey, "evidence-revoke-checker-1"),
            ),
        ) && revokedComposition.broker.status(revokedRecord.wrappedObject.logicalKeyId) == KeyStatus.REVOKED,
        "non-destroyed receipt setup did not revoke custody",
    )
    expectProtectedRejection(
        ProtectedObjectRejectionReason.INVALID_RESTORED_OBJECT,
        "receipt issuance requires actual destroyed custody",
    ) {
        revokedStore.reconcileRetention(retentionUntil)
    }
    checkThat(
        revokedStore.record(revokedRecord.contentAddress) != null &&
            revokedStore.receipt(revokedRecord.contentAddress) == null,
        "non-destroyed custody emitted a receipt or removed the object",
    )

    val liveComposition = provisionComposition()
    val (_, liveRecord) = submit(liveComposition)
    val liveControl = ProtectedObjectStore(liveComposition.broker, liveComposition.svid)
    val liveControlOutcome = liveControl.restore(ProtectedObjectSnapshot(listOf(liveRecord), emptyList()))
    checkThat(
        liveControlOutcome.restored == listOf(liveRecord.contentAddress) &&
            liveControl.record(liveRecord.contentAddress) != null,
        "live-record control did not restore without a receipt",
    )

    // The receipt and stale record match byte-for-byte, but belong to another
    // broker instance whose same logical custody key is still CURRENT here.
    val currentCustodyRestore = ProtectedObjectStore(liveComposition.broker, liveComposition.svid)
    expectProtectedRejection(
        ProtectedObjectRejectionReason.INVALID_RESTORED_OBJECT,
        "receipt cannot suppress a current custody key",
    ) {
        currentCustodyRestore.restore(ProtectedObjectSnapshot(listOf(deletedRecord), listOf(receipt)))
    }
    checkThat(
        liveComposition.broker.status(liveRecord.wrappedObject.logicalKeyId) == KeyStatus.CURRENT &&
            currentCustodyRestore.record(contentAddress.value) == null &&
            currentCustodyRestore.receipt(contentAddress.value) == null,
        "declined current-custody receipt changed restore state",
    )

    checkThat(
        liveComposition.broker.destroyForCryptoErasure(
            liveComposition.svid,
            liveRecord.wrappedObject.logicalKeyId,
            "SYNTHETIC_EVIDENCE_OBJECT_ENCRYPTION_AND_CRYPTO_ERASURE",
            "evidence",
        ),
        "digest-mismatch setup did not destroy the comparison custody key",
    )
    checkThat(
        receipt.ciphertextDigest != liveRecord.ciphertextDigest &&
            receipt.wrappedDekDigest != liveRecord.wrappedDekDigest,
        "independent encryption did not produce the required mismatched-digest fixture",
    )
    val versionAlignedWrapped = OpaqueWrappedObject(
        logicalKeyId = liveRecord.wrappedObject.logicalKeyId,
        keyVersionId = receipt.custodyKeyVersionId,
        objectNonce = liveRecord.wrappedObject.objectNonce,
        ciphertext = liveRecord.wrappedObject.ciphertext,
        wrappingNonce = liveRecord.wrappedObject.wrappingNonce,
        wrappedDek = liveRecord.wrappedObject.wrappedDek,
    )
    val mismatchedDigestRecord = ProtectedObjectRecord(
        objectClass = liveRecord.objectClass,
        contentAddress = liveRecord.contentAddress,
        runId = liveRecord.runId,
        createdAt = liveRecord.createdAt,
        retentionUntil = liveRecord.retentionUntil,
        plannedTeardown = liveRecord.plannedTeardown,
        lastManifestExpiry = liveRecord.lastManifestExpiry,
        wrappedObject = versionAlignedWrapped,
    )
    val digestMismatchRestore = ProtectedObjectStore(liveComposition.broker, liveComposition.svid)
    expectProtectedRejection(
        ProtectedObjectRejectionReason.INVALID_RESTORED_OBJECT,
        "receipt ciphertext and wrapped-DEK digests must match the named object",
    ) {
        digestMismatchRestore.restore(ProtectedObjectSnapshot(listOf(mismatchedDigestRecord), listOf(receipt)))
    }
    checkThat(
        digestMismatchRestore.record(contentAddress.value) == null &&
            digestMismatchRestore.receipt(contentAddress.value) == null,
        "declined mismatched-digest receipt changed restore state",
    )

    val shiftedRecord = ProtectedObjectRecord(
        objectClass = deletedRecord.objectClass,
        contentAddress = deletedRecord.contentAddress,
        runId = deletedRecord.runId,
        createdAt = deletedRecord.createdAt.plus(Duration.ofDays(1)),
        retentionUntil = deletedRecord.retentionUntil.plus(Duration.ofDays(1)),
        plannedTeardown = deletedRecord.plannedTeardown,
        lastManifestExpiry = deletedRecord.lastManifestExpiry,
        wrappedObject = deletedRecord.wrappedObject,
    )
    val retentionMismatchRestore = ProtectedObjectStore(deletedComposition.broker, deletedComposition.svid)
    expectProtectedRejection(
        ProtectedObjectRejectionReason.INVALID_RESTORED_OBJECT,
        "receipt retention boundary must match the named object",
    ) {
        retentionMismatchRestore.restore(ProtectedObjectSnapshot(listOf(shiftedRecord), listOf(receipt)))
    }
    checkThat(
        retentionMismatchRestore.record(contentAddress.value) == null &&
            retentionMismatchRestore.receipt(contentAddress.value) == null,
        "declined retention-mismatch receipt changed restore state",
    )

    val identityMismatchWrapped = OpaqueWrappedObject(
        logicalKeyId = deletedRecord.wrappedObject.logicalKeyId,
        keyVersionId = "${deletedRecord.wrappedObject.keyVersionId}-wrong",
        objectNonce = deletedRecord.wrappedObject.objectNonce,
        ciphertext = deletedRecord.wrappedObject.ciphertext,
        wrappingNonce = deletedRecord.wrappedObject.wrappingNonce,
        wrappedDek = deletedRecord.wrappedObject.wrappedDek,
    )
    val identityMismatchRecord = ProtectedObjectRecord(
        objectClass = ProtectedObjectClass.PHYSICAL_IOS_IPA,
        contentAddress = deletedRecord.contentAddress,
        runId = deletedRecord.runId,
        createdAt = deletedRecord.createdAt,
        retentionUntil = deletedRecord.retentionUntil,
        plannedTeardown = deletedRecord.createdAt.plus(Duration.ofDays(149)),
        lastManifestExpiry = deletedRecord.createdAt.plus(Duration.ofDays(1)),
        wrappedObject = identityMismatchWrapped,
    )
    val identityMismatchRestore = ProtectedObjectStore(deletedComposition.broker, deletedComposition.svid)
    expectProtectedRejection(
        ProtectedObjectRejectionReason.INVALID_RESTORED_OBJECT,
        "receipt class and custody version must match the named object",
    ) {
        identityMismatchRestore.restore(ProtectedObjectSnapshot(listOf(identityMismatchRecord), listOf(receipt)))
    }
}

private fun testProtectedReadAuthFirstAndBoundedAudit() {
    val composition = provisionComposition()
    val foreignComposition = provisionComposition()
    val store = ProtectedObjectStore(composition.broker, composition.svid, maxAuditEntries = 4)
    val issuer = composition.broker.provisionStaticCatalogue()
    val foreignIssuer = foreignComposition.broker.provisionStaticCatalogue()
    val foreignSvid = foreignIssuer.issue("spiffe://bg-open-wallet.test/reviewer/mobile-release")
    val unrelatedSvid = issuer.issue("spiffe://bg-open-wallet.test/runner/android-qualification")
    val runId = reference(960)
    val createdAt = Instant.parse("2026-08-21T12:00:00Z")
    val now = createdAt.plusSeconds(60)
    val plaintext = "synthetic-protected-auth-first-probe".toByteArray()
    val record = store.submit(
        ProtectedObjectClass.APPLE_TRUST_REVIEW_WORKFORCE_MAPPING.wireName,
        runId,
        Sha256Digest.of(Digests.sha256(plaintext)),
        createdAt,
        WorkforceMappingProtectedRetention,
        ByteArrayInputStream(plaintext),
    )

    // Unverified SVID must fail with UNAUTHORISED_WORKLOAD regardless of existence, expiry, or stale capability.
    expectProtectedRejection(ProtectedObjectRejectionReason.UNAUTHORISED_WORKLOAD, "unverified SVID on existing object") {
        store.read(protectedRequest(foreignSvid, runId.value, record.contentAddress, record.objectClass.purpose, now), now)
    }
    expectProtectedRejection(ProtectedObjectRejectionReason.UNAUTHORISED_WORKLOAD, "unverified SVID on absent object") {
        store.read(protectedRequest(foreignSvid, runId.value, "f".repeat(64), record.objectClass.purpose, now), now)
    }
    expectProtectedRejection(ProtectedObjectRejectionReason.UNAUTHORISED_WORKLOAD, "unverified SVID on expired object") {
        val afterExpiry = record.retentionUntil.plusSeconds(1)
        store.read(protectedRequest(foreignSvid, runId.value, record.contentAddress, record.objectClass.purpose, afterExpiry), afterExpiry)
    }
    expectProtectedRejection(ProtectedObjectRejectionReason.UNAUTHORISED_WORKLOAD, "unverified SVID with stale capability") {
        store.read(ProtectedAccessRequest(foreignSvid, runId.value, record.contentAddress, record.objectClass.purpose, now), now)
    }
    // Unrelated authenticated workload must also fail with UNAUTHORISED_WORKLOAD before existence/expiry lookup.
    expectProtectedRejection(ProtectedObjectRejectionReason.UNAUTHORISED_WORKLOAD, "unrelated SVID on absent object") {
        store.read(protectedRequest(unrelatedSvid, runId.value, "f".repeat(64), record.objectClass.purpose, now), now)
    }

    // Audit entries are bounded in count and have sanitized, length-capped fields.
    val hugeRunId = "R".repeat(500) + "\r\nINJECTED"
    val hugeAddress = "a".repeat(500) + "\u0000"
    val hugePurpose = "P".repeat(500) + "\t\n"
    repeat(10) { idx ->
        expectProtectedRejection(ProtectedObjectRejectionReason.UNAUTHORISED_WORKLOAD, "flood probe $idx") {
            store.read(
                ProtectedAccessRequest(foreignSvid, "$hugeRunId-$idx", hugeAddress, hugePurpose, now.plusSeconds(60)),
                now,
            )
        }
    }
    val history = store.accessHistory()
    checkThat(history.size == 4, "accessAudit exceeded maxAuditEntries bound: ${history.size}")
    history.forEach { entry ->
        checkThat(entry.runId.length <= 128 && entry.contentAddress.length <= 128 && entry.purpose.length <= 128,
            "accessAudit retained unbounded request field lengths")
        checkThat(
            listOf(entry.workloadIdentity, entry.runId, entry.contentAddress, entry.purpose).all { field ->
                field.all { ch -> ch.code in 0x20..0x7E }
            },
            "accessAudit retained unsanitized control characters",
        )
    }
}

private fun testEvidenceSupersessionMonotonicityAndExpiredPredecessorRestore() {
    val composition = provisionComposition()
    val store = composition.store(EvidenceBatchClass.SYNTHETIC_RESULT)
    val t0 = Instant.parse("2026-08-20T00:00:00Z")
    val t1 = t0.plus(Duration.ofDays(5))
    val tEarlier = t0.minusSeconds(1)

    val root = store.submit(submission(seed = 970, createdAt = t0))
    // 1. Backdated successor is refused in submit().
    expectStoreRejection(
        EvidenceStoreRejectionReason.PREDECESSOR_TIMESTAMP_AFTER_SUCCESSOR,
        "backdated successor in submit",
    ) {
        store.submit(submission(seed = 971, createdAt = tEarlier, supersedes = Sha256Digest.of(root.contentAddress)))
    }

    // Backdated successor is also refused in validateRestored() when restoring a tampered/foreign chain.
    val foreignComp = provisionComposition()
    val foreignStore = foreignComp.store(EvidenceBatchClass.SYNTHETIC_RESULT)
    val foreignRoot = foreignStore.submit(submission(seed = 970, createdAt = t0))
    val backdatedSubmission = submission(seed = 972, createdAt = tEarlier, supersedes = Sha256Digest.of(foreignRoot.contentAddress))
    val backdatedPayload = PublicEvidencePayload.canonicalBytes(backdatedSubmission)
    val backdatedSig = foreignComp.broker.sign(
        foreignComp.svid,
        EvidenceBatchClass.SYNTHETIC_RESULT.keyId,
        EvidenceBatchClass.SYNTHETIC_RESULT.keyPurpose,
        EvidenceBatchClass.SYNTHETIC_RESULT.keyDomain,
        Dsse.preAuthenticationEncoding(EvidenceBatchClass.SYNTHETIC_RESULT.payloadType, backdatedPayload),
    )
    val backdatedEnvelope = Dsse.envelope(
        EvidenceBatchClass.SYNTHETIC_RESULT.payloadType,
        backdatedPayload,
        backdatedSig.keyVersionId,
        backdatedSig.signature,
    )
    val backdatedStored = StoredEvidence(
        batchClass = EvidenceBatchClass.SYNTHETIC_RESULT,
        contentAddress = Digests.sha256(backdatedPayload),
        lineageId = foreignRoot.lineageId,
        keyVersionId = backdatedSig.keyVersionId,
        createdAt = backdatedSubmission.createdAt,
        retentionUntil = backdatedSubmission.retentionUntil,
        supersedesDigest = backdatedSubmission.supersedesDigest,
        payloadBytes = backdatedPayload,
        envelopeBytes = backdatedEnvelope,
        signerSpki = backdatedSig.publicKeySpki,
    )
    expectStoreRejection(
        EvidenceStoreRejectionReason.PREDECESSOR_TIMESTAMP_AFTER_SUCCESSOR,
        "backdated successor in restore",
    ) {
        evidenceRestoreStore(foreignComp).restore(listOf(foreignRoot, backdatedStored))
    }

    // 2. Valid later successor + predecessor expiry + restore with deleted predecessor in deletionJournal.
    val successor = store.submit(submission(seed = 973, createdAt = t1, supersedes = Sha256Digest.of(root.contentAddress)))
    val snapshot = listOf(root, successor)

    // Store B has only `root`, which expires at root.retentionUntil, entering deletionJournal.
    val targetStore = evidenceRestoreStore(composition)
    checkThat(targetStore.restore(listOf(root)).restored == listOf(root.contentAddress), "seed root failed")
    val reconciled = targetStore.reconcileRetention(root.retentionUntil)
    checkThat(reconciled.expired == listOf(root.contentAddress), "root did not expire")
    checkThat(targetStore.isDeleted(root.contentAddress), "root not in deletionJournal")

    // Restoring [root, successor] refuses root as deleted without resurrecting it, and cleanly restores successor!
    val restoreOutcome = targetStore.restore(snapshot, now = root.retentionUntil)
    checkThat(restoreOutcome.refusedAsDeleted == listOf(root.contentAddress), "expired root was not refused as deleted")
    checkThat(restoreOutcome.restored == listOf(successor.contentAddress), "valid live successor did not restore: ${restoreOutcome.restored}")
    checkThat(targetStore.record(root.contentAddress) == null, "expired root was resurrected")
    checkThat(targetStore.record(successor.contentAddress)?.lineageId == root.lineageId, "restored successor lost lineage")
    checkThat(targetStore.current(root.lineageId)?.contentAddress == successor.contentAddress, "restored successor is not current")

    // 3. Reconciling retention when only predecessor expires leaves successor current and cleans successors map.
    val midStore = evidenceRestoreStore(composition)
    checkThat(midStore.restore(snapshot).restored == listOf(root.contentAddress, successor.contentAddress), "midStore seed failed")
    val partialExpiry = midStore.reconcileRetention(root.retentionUntil)
    checkThat(partialExpiry.expired == listOf(root.contentAddress) && partialExpiry.retained == listOf(successor.contentAddress),
        "partial expiry mismatch")
    checkThat(midStore.current(root.lineageId)?.contentAddress == successor.contentAddress,
        "live successor stopped being current after predecessor expired")

    // Also verify restore(snapshot, now) removes expired entries from successors before publishing.
    val nowRestoreStore = evidenceRestoreStore(composition)
    val nowOutcome = nowRestoreStore.restore(snapshot, now = root.retentionUntil)
    checkThat(nowOutcome.refusedAsDeleted == listOf(root.contentAddress) && nowOutcome.restored == listOf(successor.contentAddress),
        "restore(now) did not split expired root and live successor")
    checkThat(nowRestoreStore.current(root.lineageId)?.contentAddress == successor.contentAddress,
        "restore(now) did not keep live successor current")
}

private fun testEvidencePostPurgeBackupRestore() {
    val composition = provisionComposition()
    val sourceStore = composition.store(EvidenceBatchClass.SYNTHETIC_RESULT)
    val tW = Instant.parse("2026-08-20T00:00:00Z")
    val tX = tW.plus(Duration.ofDays(5))
    val tY = tW.plus(Duration.ofDays(10))
    val tZ = tW.plus(Duration.ofDays(12))

    // Create [W -> X] and an unrelated live object Y (plus live successor Z of X for negative check).
    val w = sourceStore.submit(submission(seed = 980, createdAt = tW))
    val x = sourceStore.submit(submission(seed = 981, createdAt = tX, supersedes = Sha256Digest.of(w.contentAddress)))
    val y = sourceStore.submit(submission(seed = 982, createdAt = tY))
    val z = sourceStore.submit(submission(seed = 983, createdAt = tZ, supersedes = Sha256Digest.of(x.contentAddress)))

    // Purge W from source; a backup taken now contains [X, Y] without W.
    val purgeWSource = sourceStore.reconcileRetention(w.retentionUntil)
    checkThat(purgeWSource.expired == listOf(w.contentAddress), "source purge did not expire W")
    val postPurgeSnapshot = listOf(x, y)

    // Target store had [W, X], purged W, then purged X (both now in deletionJournal), and needs to restore [X, Y].
    val targetStore = evidenceRestoreStore(composition)
    checkThat(
        targetStore.restore(listOf(w, x)).restored == listOf(w.contentAddress, x.contentAddress),
        "target seed [W, X] failed",
    )
    checkThat(targetStore.reconcileRetention(w.retentionUntil).expired == listOf(w.contentAddress), "target purge W failed")
    checkThat(targetStore.reconcileRetention(x.retentionUntil).expired == listOf(x.contentAddress), "target purge X failed")
    checkThat(targetStore.isDeleted(w.contentAddress) && targetStore.isDeleted(x.contentAddress), "W and X must be in deletionJournal")

    // Restoring [X, Y] refuses X as deleted without throwing PREDECESSOR_RETENTION_EXPIRED and restores Y cleanly.
    val outcome = targetStore.restore(postPurgeSnapshot)
    checkThat(outcome.restored == listOf(y.contentAddress), "expected restored=[Y], got ${outcome.restored}")
    checkThat(outcome.refusedAsDeleted == listOf(x.contentAddress), "expected refusedAsDeleted=[X], got ${outcome.refusedAsDeleted}")
    checkThat(targetStore.record(w.contentAddress) == null && targetStore.record(x.contentAddress) == null, "purged W/X resurrected")
    checkThat(targetStore.record(y.contentAddress)?.contentAddress == y.contentAddress, "live Y missing after restore")

    // X was NOT added to stagedExpired because W was absent, so a live successor Z cannot chain from X alone.
    val chainCheckStore = evidenceRestoreStore(composition)
    chainCheckStore.restore(listOf(w, x))
    chainCheckStore.reconcileRetention(w.retentionUntil)
    chainCheckStore.reconcileRetention(x.retentionUntil)
    expectStoreRejection(
        EvidenceStoreRejectionReason.PREDECESSOR_RETENTION_EXPIRED,
        "live successor Z must not chain from deleted X whose predecessor W was absent",
    ) {
        chainCheckStore.restore(listOf(x, z))
    }

    // Tampered X in stagedDeleted must still fail cryptographic/metadata verification.
    val tamperedEnvelope = x.envelopeBytes.clone()
    tamperedEnvelope[tamperedEnvelope.size - 2] = (tamperedEnvelope[tamperedEnvelope.size - 2].toInt() xor 0x01).toByte()
    val tamperedX = StoredEvidence(
        batchClass = x.batchClass,
        contentAddress = x.contentAddress,
        lineageId = x.lineageId,
        keyVersionId = x.keyVersionId,
        createdAt = x.createdAt,
        retentionUntil = x.retentionUntil,
        supersedesDigest = x.supersedesDigest,
        payloadBytes = x.payloadBytes,
        envelopeBytes = tamperedEnvelope,
        signerSpki = x.signerSpki,
    )
    expectStoreRejection(
        EvidenceStoreRejectionReason.SIGNATURE_SELF_CHECK_FAILED,
        "tampered deleted X must fail DSSE signature verification",
    ) {
        chainCheckStore.restore(listOf(tamperedX, y))
    }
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
    checkThat(declaration.satisfied, "the counterpart artefact is not satisfied after the OPS-OBS runtime delivery")

    val auditProducer = composition.broker.provisionStaticCatalogue().issue(declaration.producerWorkloadIdentity)
    val auditStore = EvidenceBatchStore(
        EvidenceBatchClass.OPERATIONAL_AUDIT,
        composition.broker,
        auditProducer,
        composition.counterparts,
    )
    val auditSubmission = PublicEvidenceSubmission(
        evidenceId = reference(40),
        runId = reference(0),
        createdAt = sampleCreatedAt,
        producer = ComponentId.of(declaration.producerComponentId),
        evidenceType = EvidenceTypeToken.of("OPERATIONAL_AUDIT_BATCH"),
        subjectMediaType = SubjectMediaType.of("application/vnd.bg-open-wallet.release-artifact-set.v1+jcs"),
        subjectDigest = subjectDigest(40),
        outcome = EvidenceOutcome.PASS,
        sourceCommit = sampleCommit,
        supersedes = null,
        privacyClassification = PrivacyClassification.D0,
    )
    val storedAudit = auditStore.submit(auditSubmission)
    checkThat(
        storedAudit.contentAddress == Digests.sha256(PublicEvidencePayload.canonicalBytes(auditSubmission)),
        "the genuine OPS-OBS submission is not stored at its canonical payload content address",
    )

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
    "O-TRUSTED-HISTORIC-SIGNERS" to "restore-trusted-signing-history",
    "O-CONCURRENT-CORRECTIONS" to "concurrent-corrections",
    "O-INTERLEAVED-RETENTION-RESTORE" to "interleaved-retention-and-restore",
    "O-INHERITED-01-restore-runs-complete-admission-oracle" to "restore-complete-admission",
    "O-INHERITED-02-every-restored-value-runs-creation-equivalent-admission" to "protected-receipt-restore-admission",
    "O-INHERITED-03-typed-sub-second-and-maximum-payload-controls" to "typed-timestamp-and-payload-ceiling",
    "O-INHERITED-04-exact-key-version-to-spki-binding" to "batch-signature-refusals",
    "O-INHERITED-06-canonical-base64-at-every-decode-site" to "canonical-base64-all-sites",
    "O-AC3-01-pattern-custody-wrap-unwrap-and-no-key-export" to "protected-classes-access-custody",
    "O-AC1-01-exact-mtls-run-digest-purpose-and-private-no-store" to "protected-classes-access-custody",
    "O-AC1-02-public-constant-not-found-and-no-leakage-surfaces" to "protected-classes-access-custody",
    "O-AC4-01-exactly-two-protected-classes" to "protected-classes-access-custody",
    "O-AC2-01-exact-retention-atomic-deletion-and-immutable-receipts" to "protected-deletion-erasure-restore",
    "O-AC2-02-partial-erasure-and-stale-restore-fail-closed" to "protected-deletion-erasure-restore",
    "O-F02-protected-read-auth-first-and-bounded-audit" to "protected-read-auth-first-bounded-audit",
    "O-F03-evidence-supersession-monotonicity-and-expired-predecessor-restore" to "evidence-supersession-monotonicity-expired-predecessor-restore",
    "O-RA02-post-purge-backup-restore" to "post-purge-backup-restore",
)

private val approvedCatchTypes = setOf(
    "EvidenceRejection",
    "EvidenceStoreRejection",
    "DsseRejection",
    "KeyBrokerRefusalException",
    "ProtectedObjectRejection",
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
    "typed-timestamp-and-payload-ceiling" to ::testTypedTimestampAndMaximumPayload,
    "canonical-base64-all-sites" to ::testCanonicalBase64AtEveryDecodeSite,
    "content-address-and-immutability" to ::testContentAddressAndImmutability,
    "supersession-and-lineage" to ::testSupersessionAndLineage,
    "retention-and-restore-reconciliation" to ::testRetentionAndRestoreReconciliation,
    "restore-trusted-signing-history" to ::testRestoreUsesTrustedSigningHistory,
    "concurrent-corrections" to ::testConcurrentCorrectionsHaveOneSuccessor,
    "interleaved-retention-and-restore" to ::testRetentionCannotResurrectAnInterleavedRestore,
    "restore-complete-admission" to ::testRestoreRunsTheCompleteAdmissionOracle,
    "protected-classes-access-custody" to ::testProtectedObjectClassesAccessAndCustody,
    "protected-deletion-erasure-restore" to ::testProtectedDeletionCryptoErasureAndRestore,
    "protected-receipt-restore-admission" to ::testProtectedReceiptRestoreAdmission,
    "protected-read-auth-first-bounded-audit" to ::testProtectedReadAuthFirstAndBoundedAudit,
    "evidence-supersession-monotonicity-expired-predecessor-restore" to ::testEvidenceSupersessionMonotonicityAndExpiredPredecessorRestore,
    "post-purge-backup-restore" to ::testEvidencePostPurgeBackupRestore,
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
