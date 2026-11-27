package bg.openwallet.validationservice

import java.io.DataInputStream
import java.nio.ByteBuffer
import java.util.Base64
import kotlin.time.Instant
import kotlinx.io.bytestring.ByteString
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Simple
import org.multipaz.cbor.buildCborArray
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.mdoc.zkp.ProofVerificationFailureException
import org.multipaz.mdoc.zkp.ZkDocument
import org.multipaz.mdoc.zkp.ZkDocumentData
import org.multipaz.mdoc.zkp.longfellow.LongfellowZkSystem
import org.multipaz.util.Logger

internal const val AGE_PROOF_WORKER_MAGIC = 0x42474f5741474531L // BGOWAGE1
internal const val LONGFELLOW_AGE_CIRCUIT =
    "7_1_4151_4096_8d079211715200ff06c5109639245502bfe94aa869908d31176aae4016182121"
internal const val AGE_MDOC_TYPE = "eu.europa.ec.av.1"
internal const val AGE_MDOC_CLAIM = "age_over_18"

/** The remote mdoc SessionTranscript carries the exact BGOW public inputs as Handover. */
internal fun longfellowSessionTranscript(publicTranscript: ByteArray): DataItem = buildCborArray {
    add(Simple.NULL)
    add(Simple.NULL)
    add(Bstr(publicTranscript))
}

/** One request per isolated process. Only a completed cryptographic verdict writes to stdout. */
fun main(args: Array<String>) {
    val issuer = X509Cert(ByteString(Base64.getDecoder().decode(args.single())))
    check(issuer.ecPublicKey.curve == EcCurve.P256) { "invalid age mdoc issuer key" }
    Logger.logPrinter = Logger.LogPrinter { _, _, _, _ -> }

    val input = DataInputStream(System.`in`.buffered())
    check(input.readLong() == AGE_PROOF_WORKER_MAGIC)
    val circuit = input.readField(316_385..316_385)
    val transcript = input.readField((Long.SIZE_BYTES + 1)..4096)
    val proof = input.readField(1..AGE_PROOF_BYTES_LIMIT)
    check(input.read() == -1)

    val system = LongfellowZkSystem()
    check(system.addCircuit(LONGFELLOW_AGE_CIRCUIT, ByteString(circuit)))
    val spec = system.systemSpecs.single()
    val document = ZkDocument(
        proof = ByteString(proof),
        documentData = ZkDocumentData(
            zkSystemSpecId = spec.id,
            docType = AGE_MDOC_TYPE,
            timestamp = Instant.fromEpochSeconds(ByteBuffer.wrap(transcript).long),
            issuerSigned = mapOf(AGE_MDOC_TYPE to mapOf(AGE_MDOC_CLAIM to Simple.TRUE)),
            deviceSigned = emptyMap(),
            msoX5chain = X509CertChain(listOf(issuer)),
        ),
    )
    val verified = try {
        system.verifyProof(document, spec, longfellowSessionTranscript(transcript))
        true
    } catch (_: ProofVerificationFailureException) {
        false
    } finally {
        proof.fill(0)
    }
    System.out.write(if (verified) 1 else 0)
    System.out.flush()
}

private fun DataInputStream.readField(lengths: IntRange): ByteArray {
    val length = readInt()
    check(length in lengths)
    return ByteArray(length).also(::readFully)
}
