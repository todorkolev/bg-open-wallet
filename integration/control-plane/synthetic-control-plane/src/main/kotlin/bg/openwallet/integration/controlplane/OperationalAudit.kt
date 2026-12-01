package bg.openwallet.integration.controlplane

import bg.openwallet.infra.evidence.ComponentId
import bg.openwallet.infra.evidence.CounterpartRegistry
import bg.openwallet.infra.evidence.Dsse
import bg.openwallet.infra.evidence.EvidenceBatchClass
import bg.openwallet.infra.evidence.EvidenceBatchStore
import bg.openwallet.infra.evidence.EvidenceOutcome
import bg.openwallet.infra.evidence.EvidenceTypeToken
import bg.openwallet.infra.evidence.GitCommit
import bg.openwallet.infra.evidence.OpaqueReference
import bg.openwallet.infra.evidence.PrivacyClassification
import bg.openwallet.infra.evidence.PublicEvidencePayload
import bg.openwallet.infra.evidence.PublicEvidenceSubmission
import bg.openwallet.infra.evidence.Sha256Digest
import bg.openwallet.infra.evidence.StoredEvidence
import bg.openwallet.infra.evidence.SubjectMediaType
import bg.openwallet.infra.keys.Digests
import bg.openwallet.infra.keys.KeyCatalogue
import bg.openwallet.infra.keys.TypedKeyBroker
import bg.openwallet.infra.keys.WorkloadSvid
import bg.openwallet.infra.observability.LedgerFiles
import java.nio.file.Path
import java.security.PublicKey
import java.time.Instant

class OperationalAuditCompositionError(message: String) : RuntimeException(message)

class OperationalAuditPipeline private constructor(
    val broker: TypedKeyBroker,
    val opsObsSvid: WorkloadSvid,
    val opsEvidenceSvid: WorkloadSvid,
    private val store: EvidenceBatchStore,
) {
    fun submit(submission: PublicEvidenceSubmission): StoredEvidence {
        if (submission.producer.value != "OPS-OBS") {
            throw OperationalAuditCompositionError("operational audit producer must be OPS-OBS")
        }
        val stored = store.submit(submission)
        val verified = Dsse.verify(EvidenceBatchClass.OPERATIONAL_AUDIT, stored.envelopeBytes, stored.signerSpki)
        if (!verified.payload.contentEquals(stored.payloadBytes)) {
            throw OperationalAuditCompositionError("OPS-EVIDENCE recovered different operational-audit bytes")
        }
        val admitted = PublicEvidencePayload.admit(verified.payload)
        if (admitted.producer.value != "OPS-OBS") {
            throw OperationalAuditCompositionError("OPS-EVIDENCE admitted a non-OPS-OBS audit batch")
        }
        return stored
    }

    companion object {
        const val ARTIFACT_ID = "EVIDENCE_OPERATIONAL_AUDIT_DSSE"
        const val CONTRACT_ID = "CTR-038"
        const val PAYLOAD_TYPE = "application/vnd.bg-open-wallet.operational-audit-batch.v1+jcs"
        const val WORKLOAD_IDENTITY = "spiffe://bg-open-wallet.test/ops-obs"
        const val KEY_ID = "audit-dsse-signer"
        const val KEY_DOMAIN = "operations-audit"

        fun provision(
            repositoryRoot: Path,
            runId: String,
            operatorApprovalKeys: Map<String, PublicKey> = emptyMap(),
        ): OperationalAuditPipeline {
            val cataloguePath = repositoryRoot.resolve("infra/key-management/catalogue.json")
            val declarationPath = repositoryRoot.resolve(
                "integration/control-plane/observability-evidence/required-counterpart-artefact.json",
            )
            val catalogue = KeyCatalogue.load(cataloguePath)
            val key = catalogue.static(KEY_ID)
                ?: throw OperationalAuditCompositionError("$KEY_ID absent from catalogue")
            if (
                key.serviceOwner != "OPS-OBS" || key.domain != KEY_DOMAIN ||
                key.purpose != "OPERATIONAL_AND_SECURITY_AUDIT_BATCH_SIGNING"
            ) {
                throw OperationalAuditCompositionError("$KEY_ID catalogue binding drift")
            }
            val ledger = LedgerFiles.load(repositoryRoot.resolve("infra/observability"))
            val requiredDeferrals = setOf("R-KEY-001", "R-PRF-001", "R-STK-006")
            val owned = ledger.deferrals.filter { it.ownerTask == "BGOW-001.09" }.map { it.identifier }.toSet()
            if (!owned.containsAll(requiredDeferrals)) {
                throw OperationalAuditCompositionError("OPS-OBS counterpart deferrals drift")
            }
            val counterparts = CounterpartRegistry.load(declarationPath)
            val declaration = counterparts.declaration(EvidenceBatchClass.OPERATIONAL_AUDIT)
                ?: throw OperationalAuditCompositionError("operational-audit counterpart absent")
            if (
                declaration.artifactId != ARTIFACT_ID || declaration.contractId != CONTRACT_ID ||
                declaration.payloadType != PAYLOAD_TYPE || declaration.keyId != KEY_ID ||
                declaration.keyDomain != KEY_DOMAIN || declaration.producerComponentId != "OPS-OBS" ||
                declaration.producerWorkloadIdentity != WORKLOAD_IDENTITY ||
                declaration.requiredByComponentId != "OPS-EVIDENCE" ||
                declaration.owningTasks != listOf("BGOW-001.09") ||
                declaration.blockingDeferralIds.toSet() != requiredDeferrals || !declaration.satisfied
            ) {
                throw OperationalAuditCompositionError("operational-audit counterpart declaration drift")
            }
            val broker = TypedKeyBroker(runId, catalogue, operatorApprovalKeys = operatorApprovalKeys)
            val issuer = broker.provisionStaticCatalogue()
            val opsObsSvid = issuer.issue(WORKLOAD_IDENTITY)
            val opsEvidenceSvid = issuer.issue("spiffe://bg-open-wallet.test/ops-evidence")
            return OperationalAuditPipeline(
                broker,
                opsObsSvid,
                opsEvidenceSvid,
                EvidenceBatchStore(EvidenceBatchClass.OPERATIONAL_AUDIT, broker, opsObsSvid, counterparts),
            )
        }

        fun submission(record: PrivilegedAuditRecord): PublicEvidenceSubmission {
            val seed = Digests.sha256(
                listOf(record.operation, record.scope, record.exactChangeDigest, record.executedAt.toString())
                    .joinToString("\u0000").toByteArray(Charsets.UTF_8),
            )
            val reference = java.util.Base64.getUrlEncoder().withoutPadding()
                .encodeToString(seed.chunked(2).take(16).map { it.toInt(16).toByte() }.toByteArray())
            return PublicEvidenceSubmission(
                evidenceId = OpaqueReference.of(reference),
                runId = OpaqueReference.of("AAAAAAAAAAAAAAAAAAAAAA"),
                createdAt = record.executedAt,
                producer = ComponentId.of("OPS-OBS"),
                evidenceType = EvidenceTypeToken.of("OPERATIONAL_AUDIT_BATCH"),
                subjectMediaType = SubjectMediaType.of("application/json"),
                subjectDigest = Sha256Digest.of(record.exactChangeDigest),
                outcome = EvidenceOutcome.PASS,
                sourceCommit = GitCommit.of("1111111111111111111111111111111111111111"),
                supersedes = null,
                privacyClassification = PrivacyClassification.D1,
            )
        }
    }
}
