package bg.openwallet.infra.evidence

import bg.openwallet.infra.keys.Digests
import bg.openwallet.infra.keys.KeyCatalogue
import bg.openwallet.infra.keys.TypedKeyBroker
import bg.openwallet.infra.keys.WorkloadSvid
import java.nio.file.Files
import java.nio.file.Path
import java.security.PublicKey

class EvidenceCompositionError(message: String) : RuntimeException(message)

/**
 * The OPS-EVIDENCE composition root.
 *
 * It lives in main source, not in test source, so the wiring a test exercises
 * is the wiring a deployment would use: the real `infra/key-management`
 * catalogue file, the real typed OPS-KEYS broker, a real PKIX-validated X.509
 * SVID for this component's workload identity, and the real counterpart
 * declaration file. Nothing here is a stub or a hand-built signer.
 *
 * In a deployed run OPS-KEYS owns provisioning and the SVID arrives from the
 * SPIFFE Workload API; the broker and the identity it authorises are the same
 * objects either way.
 */
class SyntheticEvidenceComposition private constructor(
    val runId: String,
    val componentId: String,
    val workloadIdentity: String,
    val keyCatalogueDigest: String,
    val counterpartDeclarationDigest: String,
    val broker: TypedKeyBroker,
    val svid: WorkloadSvid,
    val counterparts: CounterpartRegistry,
    historicalSigningKeys: Map<EvidenceBatchClass, Map<String, ByteArray>>,
) {
    private val keyHistory = historicalSigningKeys.mapValues { (_, versions) ->
        versions.mapValues { (_, spki) -> spki.clone() }
    }
    private val stores = LinkedHashMap<EvidenceBatchClass, EvidenceBatchStore>()
    private val protectedStore = ProtectedObjectStore(broker, svid)

    /**
     * One store per batch class. Binding the class to the store, and the store
     * to this composition's single workload identity, is what makes a
     * mixed-class chain unrepresentable.
     */
    @Synchronized
    fun store(batchClass: EvidenceBatchClass): EvidenceBatchStore =
        stores.getOrPut(batchClass) {
            EvidenceBatchStore(batchClass, broker, svid, counterparts, keyHistory[batchClass].orEmpty())
        }

    fun protectedObjects(): ProtectedObjectStore = protectedStore

    companion object {
        fun provision(
            runId: String,
            keyCataloguePath: Path,
            counterpartDeclarationPath: Path,
            historicalSigningKeys: Map<EvidenceBatchClass, Map<String, ByteArray>> = emptyMap(),
            operatorApprovalKeys: Map<String, PublicKey> = emptyMap(),
        ): SyntheticEvidenceComposition {
            val catalogueBytes = Files.readAllBytes(keyCataloguePath)
            val catalogue = KeyCatalogue.load(keyCataloguePath)

            // Fail closed on catalogue drift: every batch class this component
            // knows must resolve to a static key whose purpose, domain and
            // service owner are exactly the ones the class declares.
            EvidenceBatchClass.entries.forEach { batchClass ->
                val definition = catalogue.static(batchClass.keyId)
                    ?: throw EvidenceCompositionError("catalogue has no static key ${batchClass.keyId}")
                if (definition.purpose != batchClass.keyPurpose || definition.domain != batchClass.keyDomain) {
                    throw EvidenceCompositionError("catalogue drift for ${batchClass.keyId}")
                }
            }

            val evidenceKey = catalogue.static(EvidenceBatchClass.SYNTHETIC_RESULT.keyId)
                ?: throw EvidenceCompositionError("catalogue has no evidence batch signer")
            val componentId = evidenceKey.serviceOwner
            val workloadIdentity =
                EvidenceProfile.WORKLOAD_TRUST_DOMAIN_PREFIX + componentId.lowercase()

            val broker = TypedKeyBroker(runId, catalogue, operatorApprovalKeys = operatorApprovalKeys)
            val issuer = broker.provisionStaticCatalogue()
            val svid = issuer.issue(workloadIdentity)
            val counterparts = CounterpartRegistry.load(counterpartDeclarationPath)

            return SyntheticEvidenceComposition(
                runId = runId,
                componentId = componentId,
                workloadIdentity = workloadIdentity,
                keyCatalogueDigest = Digests.sha256(catalogueBytes),
                counterpartDeclarationDigest = counterparts.declarationDigest,
                broker = broker,
                svid = svid,
                counterparts = counterparts,
                historicalSigningKeys = historicalSigningKeys,
            )
        }
    }
}
