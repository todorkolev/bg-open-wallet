package bg.openwallet.synthetic.wallet.demo

import bg.openwallet.androidwallet.CoseSign1
import bg.openwallet.androidwallet.DisclosureMinimizer
import bg.openwallet.androidwallet.demo.DemoCbor
import java.security.PrivateKey
import java.security.cert.CertificateFactory
import java.util.concurrent.TimeUnit
import kotlin.time.Instant
import kotlinx.coroutines.runBlocking
import org.multipaz.cbor.Cbor
import org.multipaz.mdoc.response.MdocDocument
import org.multipaz.mdoc.zkp.longfellow.LongfellowZkSystem

internal fun interface AgePredicateProver {
    fun prove(input: AgePredicateInput): VerifiedAgeProof
}

internal data class AgePredicateInput(
    val issuerSigned: ByteArray,
    val issuerSpki: ByteArray,
    val holderKey: PrivateKey,
    val transcript: ByteArray,
    val timestamp: Long,
)

internal data class VerifiedAgeProof(val bytes: ByteArray, val details: PredicateProofDetails)
internal data class PredicateProofDetails(
    val engine: String,
    val circuitSha256: String,
    val proveMillis: Long,
    val verifyMillis: Long,
)

internal class LongfellowAndroidProver(private val abi: String) : AgePredicateProver {
    private val system by lazy { LongfellowZkSystem().apply { addDefaultCircuits() } }
    private val spec by lazy {
        system.systemSpecs.single {
            it.id == "${system.name}_7_1_4151_4096_$CIRCUIT_ID" &&
                it.getParam<Long>("version") == 7L &&
                it.getParam<Long>("num_attributes") == 1L
        }
    }

    override fun prove(input: AgePredicateInput): VerifiedAgeProof {
        requireFull(abi in setOf("x86_64", "arm64-v8a"), FullIssue.PREDICATE_UNAVAILABLE)
        return try {
            validated(FullIssue.PREDICATE_PROOF_FAILED) { generateAndVerify(input) }
        } catch (_: LinkageError) {
            throw FullRefusal(FullIssue.PREDICATE_UNAVAILABLE)
        }
    }

    private fun generateAndVerify(input: AgePredicateInput): VerifiedAgeProof {
        val namespaces = DemoCbor.Tag(24, DemoCbor.encode(emptyMap<String, Any>()))
        val authentication = DemoCbor.Tag(24, DemoCbor.encode(listOf(
            "DeviceAuthentication", DemoCbor.decode(input.transcript), AGE_TYPE, namespaces,
        )))
        val deviceSignature = DemoCbor.decode(CoseSign1.signDetached(input.holderKey, DemoCbor.encode(authentication)))
        val document = DemoCbor.encode(mapOf(
            "docType" to AGE_TYPE,
            "issuerSigned" to DemoCbor.decode(input.issuerSigned),
            "deviceSigned" to mapOf(
                "nameSpaces" to namespaces, "deviceAuth" to mapOf("deviceSignature" to deviceSignature),
            ),
        ))
        // The core proof reservation callback is synchronous and runs on the wallet's IO worker.
        val mdoc = runBlocking { MdocDocument.fromDataItem(Cbor.decode(document)) }
        val cert = CertificateFactory.getInstance("X.509").generateCertificate(
            mdoc.issuerCertChain.certificates.single().encoded.toByteArray().inputStream(),
        )
        require(cert.publicKey.encoded.contentEquals(input.issuerSpki))
        val transcript = Cbor.decode(input.transcript)
        val circuit = spec
        val start = System.nanoTime()
        val proof = system.generateProof(circuit, mdoc, transcript, Instant.fromEpochSeconds(input.timestamp))
        val generated = System.nanoTime()
        val disclosures = proof.documentData.issuerSigned
        require(proof.documentData.docType == AGE_TYPE && proof.documentData.zkSystemSpecId == circuit.id)
        require(disclosures.keys == setOf(AGE_TYPE) && proof.documentData.deviceSigned.isEmpty())
        val claims = disclosures.getValue(AGE_TYPE)
        require(claims.keys == setOf(DisclosureMinimizer.AGE_ATTRIBUTE) &&
            claims.getValue(DisclosureMinimizer.AGE_ATTRIBUTE).asBoolean)
        system.verifyProof(proof, circuit, transcript)
        val done = System.nanoTime()
        return VerifiedAgeProof(proof.proof.toByteArray(), PredicateProofDetails(
            system.name, CIRCUIT_SHA256, TimeUnit.NANOSECONDS.toMillis(generated - start),
            TimeUnit.NANOSECONDS.toMillis(done - generated),
        ))
    }

    companion object {
        // The v7 one-attribute circuit supplied by the pinned Multipaz 0.100.0 AAR.
        private const val CIRCUIT_ID = "8d079211715200ff06c5109639245502bfe94aa869908d31176aae4016182121"
        const val CIRCUIT_SHA256 = "9016d173d8a579a104591b85826798bfbb03eafa7b376ad18c5344eab3a92769"
        const val VERSION = "longfellow-zk-v0.9/circuits-v7"
        const val PARAMETERS = "v7-rate7-cols132"
        const val MAX_PROOF_BYTES = 1_048_576
    }
}
