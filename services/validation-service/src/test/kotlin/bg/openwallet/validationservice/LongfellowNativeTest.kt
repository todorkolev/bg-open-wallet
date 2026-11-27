package bg.openwallet.validationservice

import com.upokecenter.cbor.CBORObject
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPair
import java.security.Signature
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.time.Clock
import java.time.ZoneOffset
import kotlin.time.Instant
import kotlinx.io.bytestring.ByteString
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.buildCborArray
import org.multipaz.cbor.buildCborMap
import org.multipaz.cbor.toDataItem
import org.multipaz.cose.CoseLabel
import org.multipaz.cose.CoseNumberLabel
import org.multipaz.cose.CoseSign1
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPublicKeyDoubleCoordinate
import org.multipaz.mdoc.devicesigned.DeviceAuth
import org.multipaz.mdoc.devicesigned.DeviceNamespaces
import org.multipaz.mdoc.issuersigned.IssuerNamespaces
import org.multipaz.mdoc.issuersigned.IssuerSignedItem
import org.multipaz.mdoc.mso.MobileSecurityObject
import org.multipaz.mdoc.response.MdocDocument
import org.multipaz.mdoc.zkp.longfellow.LongfellowZkSystem

private val nativeFixture by lazy(::LongfellowFixture)

internal val longfellowNativeTests: Map<String, () -> Unit> = linkedMapOf(
    "age-native-valid" to {
        val result = nativeFixture.verify()
        check(result.outcome == ValidationOutcome.INDETERMINATE && result.predicate == true) { result.reason }
        check(result.reason == "AGE_PROOF_NON_PRODUCTION")
        check(result.findings == AgeProofFindings(
            "VALID", "EXPERIMENTAL_NOT_APPROVED", "NOT_EVALUATED_SYNTHETIC_ONLY", "NON_PRODUCTION",
        ))
    },
    "age-native-tampered-proof" to {
        assertInvalidNativeProof(nativeFixture.verify(proof = flipped(nativeFixture.proof)))
    },
    "age-native-transcript-mismatch" to {
        val context = nativeFixture.context
        // The enclosing request matches the new context, so these fail native proof verification.
        for (different in listOf(
            context.copy(nonce = "M".repeat(43)),
            context.copy(requestId = "R".repeat(43)),
            context.copy(createdAt = context.createdAt.minusSeconds(1)),
        )) {
            assertInvalidNativeProof(nativeFixture.verify(context = different))
        }
    },
    "age-native-issuer-mismatch" to {
        val otherIssuer = Oracle.chain().leaf
        assertInvalidNativeProof(nativeFixture.verify(issuer = otherIssuer))
    },
    "age-native-tampered-startup-circuit" to {
        val failure = runCatching { nativeFixture.verifier(circuit = flipped(nativeFixture.circuit)).close() }.exceptionOrNull()
        check(failure is IllegalArgumentException && failure.message == "installed age circuit digest mismatch")
    },
)

private fun assertInvalidNativeProof(result: AgeProofResult) {
    check(result.outcome == ValidationOutcome.INVALID && result.reason == "AGE_PROOF_CRYPTOGRAPHY_INVALID") { result.reason }
    check(result.predicate == null && result.findings == null)
}

private fun flipped(bytes: ByteArray): ByteArray = bytes.copyOf().also {
    val offset = it.size / 2
    it[offset] = (it[offset].toInt() xor 1).toByte()
}

private class LongfellowFixture {
    private val signer = Oracle.chain("synthetic-age-iaca", "synthetic-age-signer")
    private val worker = Path.of(requireNotNull(System.getProperty("bgow.age-proof.worker")))
    private val workerDigest = Digests.sha256Hex(Files.readAllBytes(worker))
    private val java = Path.of(requireNotNull(System.getProperty("bgow.age-proof.worker.java")))
    private val clock = Clock.fixed(NOW, ZoneOffset.UTC)
    private val policy = AgeProofPolicy(
        "9016d173d8a579a104591b85826798bfbb03eafa7b376ad18c5344eab3a92769",
        "b".repeat(64), "c".repeat(64), "d".repeat(64),
        "Longfellow-v0.9-circuit-7", NOW.minusSeconds(2), NOW.plusSeconds(301),
    )
    val context = AgeProofContext(
        "A".repeat(43), "age-verifier", "N".repeat(43), "https://membership.rp.bg-open-wallet.test",
        "e".repeat(64), NOW, NOW.plusSeconds(299),
    )

    // The pinned JVM JAR embeds the raw circuits. The Kotlin API only exposes their specs.
    val circuit = (Class.forName("org.multipaz.mdoc.zkp.longfellow.PayloadsKt").getMethod("getPayloads")
        .invoke(null) as Map<*, *>)[LONGFELLOW_AGE_CIRCUIT] as ByteArray
    val proof: ByteArray by lazy {
        check(Digests.sha256Hex(circuit) == policy.circuitSha256)
        val system = LongfellowZkSystem()
        check(system.addCircuit(LONGFELLOW_AGE_CIRCUIT, ByteString(circuit)))
        val transcript = longfellowSessionTranscript(ageProofTranscript(policy, context))
        system.generateProof(
            system.systemSpecs.single(), ageMdoc(signer, transcript), transcript,
            Instant.fromEpochSeconds(context.createdAt.epochSecond),
        ).proof.toByteArray().also { check(it.size in 1..AGE_PROOF_BYTES_LIMIT) }
    }

    fun verifier(
        circuit: ByteArray = this.circuit,
        issuer: X509Certificate = signer.leaf,
    ): AgeProofVerifier = AgeProofVerifier(
        clock, policy, mapOf(policy.circuitSha256 to circuit),
        IsolatedAgeCircuitEngine(java, worker, workerDigest, issuer), { AgeProofInputState.CURRENT },
    )

    fun verify(
        context: AgeProofContext = this.context,
        proof: ByteArray = this.proof,
        issuer: X509Certificate = signer.leaf,
    ): AgeProofResult = verifier(issuer = issuer).use {
        val wire = CBORObject.NewArray()
        val fields = listOf(
            AGE_PROOF_PROFILE, 1, policy.parameterVersion, policy.circuitSha256, policy.definitionSha256,
            policy.stateSha256, policy.deploymentSha256, context.requestId, context.origin, context.audience,
            context.nonce, context.signedRequestSha256, proof,
        )
        fields.forEach { value -> wire.Add(CBORObject.FromObject(value)) }
        it.verify(context, wire.EncodeToBytes())
    }
}

private fun ageMdoc(issuer: OracleChain, transcript: DataItem): MdocDocument {
    val device = Oracle.p256()
    val deviceKey = device.public as ECPublicKey
    val item = IssuerSignedItem.fromValues(
        0, ByteString(ByteArray(32).also(java.security.SecureRandom()::nextBytes)), AGE_MDOC_CLAIM, Simple.TRUE,
    )
    val itemDigest = Oracle.sha(Cbor.encode(taggedCbor(item.dataItem)))
    val mso = MobileSecurityObject(
        version = "1.0",
        docType = AGE_MDOC_TYPE,
        signedAt = Instant.fromEpochSeconds(NOW.epochSecond - 3_600),
        validFrom = Instant.fromEpochSeconds(NOW.epochSecond - 3_600),
        validUntil = Instant.fromEpochSeconds(NOW.epochSecond + 3_600),
        expectedUpdate = null,
        digestAlgorithm = Algorithm.SHA256,
        valueDigests = mapOf(AGE_MDOC_TYPE to mapOf(0L to ByteString(itemDigest))),
        deviceKey = EcPublicKeyDoubleCoordinate(
            EcCurve.P256, Oracle.fixed32(deviceKey.w.affineX), Oracle.fixed32(deviceKey.w.affineY),
        ),
    )
    val namespaces = DeviceNamespaces(emptyMap())
    val deviceAuthentication = buildCborArray {
        add("DeviceAuthentication")
        add(transcript)
        add(AGE_MDOC_TYPE)
        add(taggedCbor(namespaces.toDataItem()))
    }
    return MdocDocument(
        AGE_MDOC_TYPE,
        sign1(issuer.leafPair, Cbor.encode(taggedCbor(mso.toDataItem())), detached = false,
            headers = mapOf(CoseNumberLabel(33) to Bstr(issuer.leaf.encoded))),
        IssuerNamespaces(mapOf(AGE_MDOC_TYPE to mapOf(AGE_MDOC_CLAIM to item))),
        DeviceAuth.Ecdsa(sign1(device, Cbor.encode(taggedCbor(deviceAuthentication)), detached = true)),
        namespaces,
        emptyMap(),
    )
}

private fun sign1(
    keys: KeyPair,
    payload: ByteArray,
    detached: Boolean,
    headers: Map<CoseLabel, DataItem> = emptyMap(),
): CoseSign1 {
    val protected = mapOf<CoseLabel, DataItem>(CoseNumberLabel(1) to (-7).toDataItem())
    val toSign = Cbor.encode(buildCborArray {
        add("Signature1")
        add(Cbor.encode(buildCborMap { put(1, -7) }))
        add(byteArrayOf())
        add(payload)
    })
    val signature = Signature.getInstance("SHA256withECDSAinP1363Format").run {
        initSign(keys.private)
        update(toSign)
        Oracle.lowS(sign())
    }
    return CoseSign1(protected, headers, signature, if (detached) null else payload)
}

private fun taggedCbor(data: DataItem): Tagged = Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(data)))
