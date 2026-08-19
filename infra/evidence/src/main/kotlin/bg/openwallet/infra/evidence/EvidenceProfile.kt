package bg.openwallet.infra.evidence

/**
 * The canonical constants of the synthetic evidence profile.
 *
 * They are held here and NOT read from `baseline/` at runtime on purpose: the
 * tests load `baseline/test-profiles/onboarding-synthetic-v1.yaml` and the
 * canonical documents as their oracle and compare canon against these values.
 * If the runtime derived them from the same file the oracle would be the
 * implementation itself and corrupting either side would keep the suite green.
 * With the split, corrupting a constant here fails a named test.
 */
object EvidenceProfile {
    const val PROFILE_ID: String = "onboarding-synthetic-v1"
    const val SCHEMA_VERSION: Long = 1L
    const val SUBJECT_DIGEST_INPUT: String = "EXACT_RAW_SUBJECT_OCTETS"
    const val NO_SUPERSEDED_OBJECT: String =
        "0000000000000000000000000000000000000000000000000000000000000000"
    const val RETENTION_DAYS: Long = 180L
    const val CONTENT_ADDRESS_ALGORITHM: String = "SHA256"
    const val OBJECT_SIGNATURE_ALGORITHM: String = "ES256"
    const val WORKLOAD_TRUST_DOMAIN_PREFIX: String = "spiffe://bg-open-wallet.test/"

    /**
     * The exact fifteen payload members, in the canonical declaration order.
     * The stored bytes are RFC 8785 JCS, which sorts members, so this list is
     * the exact member SET rule: no missing, extra or duplicate member.
     */
    val PAYLOAD_FIELDS: List<String> = listOf(
        "schema_version",
        "profile_id",
        "evidence_id",
        "run_id",
        "created_at",
        "producer",
        "evidence_type",
        "subject_media_type",
        "subject_digest_input",
        "subject_digest",
        "outcome",
        "source_commit",
        "supersedes_digest",
        "retention_until",
        "privacy_classification",
    )

    /**
     * Refuses a payload larger than this before it is parsed. Every admitted
     * member is a bounded restricted-alphabet token, so a conforming payload is
     * a few hundred octets; the bound exists so an unbounded body can never be
     * read, let alone stored.
     */
    const val MAXIMUM_PAYLOAD_BYTES: Int = 4096
}

/**
 * The generic evidence batch classes of this profile. Both carry the identical
 * fifteen-member payload contract and differ only in artifact id, payload type
 * and signing key, which is exactly why the signature, supersession, lineage
 * and retention rules below are generic rather than per-class.
 */
enum class EvidenceBatchClass(
    val artifactId: String,
    val keyId: String,
    val keyPurpose: String,
    val keyDomain: String,
    val payloadType: String,
    val requiresCounterpartArtefact: Boolean,
) {
    SYNTHETIC_RESULT(
        artifactId = "EVIDENCE_SYNTHETIC_RESULT_DSSE",
        keyId = "evidence-dsse-signer",
        keyPurpose = "EVIDENCE_BATCH_DSSE_SIGNING",
        keyDomain = "evidence",
        payloadType = "application/vnd.bg-open-wallet.synthetic-evidence.v1+jcs",
        requiresCounterpartArtefact = false,
    ),

    /**
     * The operational and security audit batch is signed by `audit-dsse-signer`,
     * whose service owner is `OPS-OBS`. `infra/observability/README.md` states
     * that all of its obligations are deferred and that no runtime path produces
     * or accepts audit DSSE or `CTR-038` evidence, so this class has no producer
     * to consume. It is declared here because the batch rules are generic, and
     * it fails closed against the counterpart artefact declared under
     * `integration/control-plane/observability-evidence/` until that producer
     * exists.
     */
    OPERATIONAL_AUDIT(
        artifactId = "EVIDENCE_OPERATIONAL_AUDIT_DSSE",
        keyId = "audit-dsse-signer",
        keyPurpose = "OPERATIONAL_AND_SECURITY_AUDIT_BATCH_SIGNING",
        keyDomain = "operations-audit",
        payloadType = "application/vnd.bg-open-wallet.operational-audit-batch.v1+jcs",
        requiresCounterpartArtefact = true,
    ),
}
