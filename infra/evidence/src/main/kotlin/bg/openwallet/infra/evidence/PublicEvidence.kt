package bg.openwallet.infra.evidence

import bg.openwallet.infra.keys.CanonicalJson
import bg.openwallet.infra.keys.JsonInteger
import bg.openwallet.infra.keys.JsonObject
import bg.openwallet.infra.keys.JsonString
import bg.openwallet.infra.keys.JsonValue
import bg.openwallet.infra.keys.StrictJson
import java.time.Instant
import java.time.temporal.ChronoUnit

enum class EvidenceRejectionReason {
    OVERSIZE_PAYLOAD,
    NOT_CANONICAL_JSON,
    NOT_AN_OBJECT,
    MISSING_MEMBER,
    UNKNOWN_MEMBER,
    WRONG_MEMBER_TYPE,
    WRONG_SCHEMA_VERSION,
    WRONG_PROFILE_ID,
    MALFORMED_OPAQUE_REFERENCE,
    MALFORMED_TIMESTAMP,
    MALFORMED_PRODUCER,
    MALFORMED_EVIDENCE_TYPE,
    MALFORMED_SUBJECT_MEDIA_TYPE,
    WRONG_SUBJECT_DIGEST_INPUT,
    MALFORMED_SUBJECT_DIGEST,
    UNKNOWN_OUTCOME,
    MALFORMED_SOURCE_COMMIT,
    MALFORMED_SUPERSEDES_DIGEST,
    WRONG_RETENTION_UNTIL,
    UNKNOWN_CLASSIFICATION,
    IDENTITY_BEARING_OR_SECRET_CLASSIFICATION,
    SUB_SECOND_TIMESTAMP,
}

/** Refusal of a public evidence payload, naming the exact reason and member. */
class EvidenceRejection(
    val reason: EvidenceRejectionReason,
    val member: String,
) : RuntimeException("public evidence rejected: ${reason.name} at '$member'")

private fun reject(reason: EvidenceRejectionReason, member: String): Nothing =
    throw EvidenceRejection(reason, member)

/**
 * A public evidence submission.
 *
 * Every property is a typed, bounded value. There is no `ByteArray`, `String`,
 * `Map` or `List` property anywhere, so raw subject octets, a credential, a
 * presentation, a document, a bearer token, an identity index or a secret have
 * no representable parameter on this surface. `schema_version`, `profile_id`,
 * `subject_digest_input` and `retention_until` are not properties at all: they
 * are profile constants or derived, so a producer cannot influence them.
 */
class PublicEvidenceSubmission(
    val evidenceId: OpaqueReference,
    val runId: OpaqueReference,
    val createdAt: Instant,
    val producer: ComponentId,
    val evidenceType: EvidenceTypeToken,
    val subjectMediaType: SubjectMediaType,
    val subjectDigest: Sha256Digest,
    val outcome: EvidenceOutcome,
    val sourceCommit: GitCommit,
    val supersedes: Sha256Digest?,
    val privacyClassification: PrivacyClassification,
) {
    init {
        if (createdAt != createdAt.truncatedTo(ChronoUnit.SECONDS)) {
            reject(EvidenceRejectionReason.SUB_SECOND_TIMESTAMP, "created_at")
        }
        if (!privacyClassification.admittedInPublicEvidence) {
            reject(EvidenceRejectionReason.IDENTITY_BEARING_OR_SECRET_CLASSIFICATION, "privacy_classification")
        }
    }

    /** Derived, never supplied: a producer cannot choose its own retention. */
    val retentionUntil: Instant get() = PublicEvidencePayload.retentionUntil(createdAt)

    /** The wire form of the supersession member, including the no-predecessor sentinel. */
    val supersedesDigest: String get() = supersedes?.value ?: EvidenceProfile.NO_SUPERSEDED_OBJECT
}

/** Builds and admits the exact fifteen-member RFC 8785 JCS evidence payload. */
object PublicEvidencePayload {
    fun retentionUntil(createdAt: Instant): Instant =
        createdAt.plus(EvidenceProfile.RETENTION_DAYS, ChronoUnit.DAYS)

    fun canonicalBytes(submission: PublicEvidenceSubmission): ByteArray {
        val members = LinkedHashMap<String, JsonValue>()
        members["schema_version"] = JsonInteger(EvidenceProfile.SCHEMA_VERSION)
        members["profile_id"] = JsonString(EvidenceProfile.PROFILE_ID)
        members["evidence_id"] = JsonString(submission.evidenceId.value)
        members["run_id"] = JsonString(submission.runId.value)
        members["created_at"] = JsonString(Rfc3339.format(submission.createdAt))
        members["producer"] = JsonString(submission.producer.value)
        members["evidence_type"] = JsonString(submission.evidenceType.value)
        members["subject_media_type"] = JsonString(submission.subjectMediaType.value)
        members["subject_digest_input"] = JsonString(EvidenceProfile.SUBJECT_DIGEST_INPUT)
        members["subject_digest"] = JsonString(submission.subjectDigest.value)
        members["outcome"] = JsonString(submission.outcome.name)
        members["source_commit"] = JsonString(submission.sourceCommit.value)
        members["supersedes_digest"] = JsonString(submission.supersedesDigest)
        members["retention_until"] = JsonString(Rfc3339.format(submission.retentionUntil))
        members["privacy_classification"] = JsonString(submission.privacyClassification.name)
        return CanonicalJson.bytes(JsonObject(members))
    }

    /**
     * The untyped ingress. Bytes arriving over `CTR-038` cannot be made
     * unrepresentable, so this is the guarded half: it reconstructs the same
     * typed submission the in-process surface takes, or refuses with a named
     * reason. Both halves therefore share one admission oracle.
     */
    fun admit(payloadBytes: ByteArray): PublicEvidenceSubmission {
        if (payloadBytes.size > EvidenceProfile.MAXIMUM_PAYLOAD_BYTES) {
            reject(EvidenceRejectionReason.OVERSIZE_PAYLOAD, "$")
        }
        val parsed = try {
            StrictJson.parse(payloadBytes)
        } catch (_: Exception) {
            reject(EvidenceRejectionReason.NOT_CANONICAL_JSON, "$")
        }
        val root = parsed as? JsonObject ?: reject(EvidenceRejectionReason.NOT_AN_OBJECT, "$")
        if (!CanonicalJson.bytes(root).contentEquals(payloadBytes)) {
            reject(EvidenceRejectionReason.NOT_CANONICAL_JSON, "$")
        }
        EvidenceProfile.PAYLOAD_FIELDS.forEach { field ->
            if (field !in root.members) reject(EvidenceRejectionReason.MISSING_MEMBER, field)
        }
        root.members.keys.forEach { member ->
            if (member !in EvidenceProfile.PAYLOAD_FIELDS) {
                reject(EvidenceRejectionReason.UNKNOWN_MEMBER, member)
            }
        }

        val schemaVersion = (root.members.getValue("schema_version") as? JsonInteger)
            ?: reject(EvidenceRejectionReason.WRONG_MEMBER_TYPE, "schema_version")
        if (schemaVersion.value != EvidenceProfile.SCHEMA_VERSION) {
            reject(EvidenceRejectionReason.WRONG_SCHEMA_VERSION, "schema_version")
        }
        if (text(root, "profile_id") != EvidenceProfile.PROFILE_ID) {
            reject(EvidenceRejectionReason.WRONG_PROFILE_ID, "profile_id")
        }
        if (text(root, "subject_digest_input") != EvidenceProfile.SUBJECT_DIGEST_INPUT) {
            reject(EvidenceRejectionReason.WRONG_SUBJECT_DIGEST_INPUT, "subject_digest_input")
        }

        val evidenceId = OpaqueReference.ofOrNull(text(root, "evidence_id"))
            ?: reject(EvidenceRejectionReason.MALFORMED_OPAQUE_REFERENCE, "evidence_id")
        val runId = OpaqueReference.ofOrNull(text(root, "run_id"))
            ?: reject(EvidenceRejectionReason.MALFORMED_OPAQUE_REFERENCE, "run_id")
        val createdAt = Rfc3339.parseOrNull(text(root, "created_at"))
            ?: reject(EvidenceRejectionReason.MALFORMED_TIMESTAMP, "created_at")
        val producer = ComponentId.ofOrNull(text(root, "producer"))
            ?: reject(EvidenceRejectionReason.MALFORMED_PRODUCER, "producer")
        val evidenceType = EvidenceTypeToken.ofOrNull(text(root, "evidence_type"))
            ?: reject(EvidenceRejectionReason.MALFORMED_EVIDENCE_TYPE, "evidence_type")
        val subjectMediaType = SubjectMediaType.ofOrNull(text(root, "subject_media_type"))
            ?: reject(EvidenceRejectionReason.MALFORMED_SUBJECT_MEDIA_TYPE, "subject_media_type")
        val subjectDigest = Sha256Digest.ofOrNull(text(root, "subject_digest"))
            ?: reject(EvidenceRejectionReason.MALFORMED_SUBJECT_DIGEST, "subject_digest")
        val outcomeText = text(root, "outcome")
        val outcome = EvidenceOutcome.entries.singleOrNull { it.name == outcomeText }
            ?: reject(EvidenceRejectionReason.UNKNOWN_OUTCOME, "outcome")
        val sourceCommit = GitCommit.ofOrNull(text(root, "source_commit"))
            ?: reject(EvidenceRejectionReason.MALFORMED_SOURCE_COMMIT, "source_commit")
        val supersedesText = text(root, "supersedes_digest")
        val supersedes = if (supersedesText == EvidenceProfile.NO_SUPERSEDED_OBJECT) {
            null
        } else {
            Sha256Digest.ofOrNull(supersedesText)
                ?: reject(EvidenceRejectionReason.MALFORMED_SUPERSEDES_DIGEST, "supersedes_digest")
        }
        val classificationText = text(root, "privacy_classification")
        val classification = PrivacyClassification.entries.singleOrNull { it.name == classificationText }
            ?: reject(EvidenceRejectionReason.UNKNOWN_CLASSIFICATION, "privacy_classification")
        if (!classification.admittedInPublicEvidence) {
            reject(EvidenceRejectionReason.IDENTITY_BEARING_OR_SECRET_CLASSIFICATION, "privacy_classification")
        }
        val declaredRetention = Rfc3339.parseOrNull(text(root, "retention_until"))
            ?: reject(EvidenceRejectionReason.MALFORMED_TIMESTAMP, "retention_until")
        if (declaredRetention != retentionUntil(createdAt)) {
            reject(EvidenceRejectionReason.WRONG_RETENTION_UNTIL, "retention_until")
        }

        return PublicEvidenceSubmission(
            evidenceId = evidenceId,
            runId = runId,
            createdAt = createdAt,
            producer = producer,
            evidenceType = evidenceType,
            subjectMediaType = subjectMediaType,
            subjectDigest = subjectDigest,
            outcome = outcome,
            sourceCommit = sourceCommit,
            supersedes = supersedes,
            privacyClassification = classification,
        )
    }

    private fun text(root: JsonObject, member: String): String =
        (root.members.getValue(member) as? JsonString)?.value
            ?: reject(EvidenceRejectionReason.WRONG_MEMBER_TYPE, member)
}
