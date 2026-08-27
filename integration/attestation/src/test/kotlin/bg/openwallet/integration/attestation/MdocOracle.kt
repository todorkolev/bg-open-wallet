package bg.openwallet.integration.attestation

import COSE.Message
import COSE.OneKey
import COSE.Sign1Message
import bg.openwallet.attestationprovider.B64
import bg.openwallet.attestationprovider.BgowPad
import bg.openwallet.attestationprovider.ExactBytes
import bg.openwallet.attestationprovider.JSON
import bg.openwallet.attestationprovider.decodeBase64Url
import bg.openwallet.attestationprovider.PublicJwk
import com.upokecenter.cbor.CBORObject
import java.security.KeyPair
import java.security.cert.X509Certificate
import java.time.Instant

internal data class DecodedPoa(
    val docType: String,
    val namespace: String,
    val elementName: String,
    val elementValue: Boolean,
    val random: ByteArray,
    val statusUri: String,
    val statusIndex: Int,
    val deviceX: String,
    val deviceY: String,
    val signed: Instant,
    val validFrom: Instant,
    val validUntil: Instant,
)

internal fun decodeIssuedBatch(
    padded: ByteArray,
    targetKeys: List<KeyPair>,
    signerCertificate: X509Certificate,
): List<DecodedPoa> {
    val body = JSON.readTree(BgowPad.decode(ExactBytes(padded), Canon.credentialResponseBytes))
    checkThat(body.propertyNames().toSet() == setOf("credentials", "retirement_authorization_receipt"),
        "credential response schema drifted")
    checkThat(body["credentials"].size() == Canon.batchSize, "issued batch cardinality was not 30")
    return (0 until body["credentials"].size()).map { ordinal ->
        val row = body["credentials"][ordinal]
        checkThat(row.propertyNames().toSet() == setOf("credential"), "credential row schema drifted")
        val encoded = decodeBase64Url(row["credential"].asString())
        val issuerSigned = CBORObject.DecodeFromBytes(encoded)
        checkThat(issuerSigned.keys.map { it.AsString() }.toSet() == setOf("nameSpaces", "issuerAuth"),
            "issued mdoc top-level schema drifted")
        val namespaceKeys = issuerSigned["nameSpaces"].keys.map { it.AsString() }.toSet()
        checkThat(namespaceKeys == setOf(Canon.namespace), "issued namespace was not the independent Canon namespace")
        val items = issuerSigned["nameSpaces"][Canon.namespace]
        checkThat(items.size() == 1, "issued mdoc did not contain exactly one element")
        val taggedItem = items[0]
        checkThat(taggedItem.HasMostOuterTag(24), "issuer-signed item was not tag-24 wrapped")
        val item = CBORObject.DecodeFromBytes(taggedItem.GetByteString())
        checkThat(item.keys.map { it.AsString() }.toSet() ==
            setOf("digestID", "random", "elementIdentifier", "elementValue"), "issuer-signed item schema drifted")
        val sign1 = Message.DecodeFromBytes(issuerSigned["issuerAuth"].EncodeToBytes()) as Sign1Message
        checkThat(sign1.validate(OneKey(signerCertificate.publicKey, null)), "mdoc issuer signature did not verify")
        val taggedMso = CBORObject.DecodeFromBytes(sign1.GetContent())
        checkThat(taggedMso.HasMostOuterTag(24), "MSO was not tag-24 wrapped")
        val mso = CBORObject.DecodeFromBytes(taggedMso.GetByteString())
        val device = mso["deviceKeyInfo"]["deviceKey"]
        val expected = PublicJwk.fromKey(targetKeys[ordinal].public)
        checkThat(B64.encodeToString(device[-2].GetByteString()) == expected.x &&
            B64.encodeToString(device[-3].GetByteString()) == expected.y,
            "issued mdoc device key did not match ordinal $ordinal target key")
        val status = mso["status"]["status_list"]
        val validity = mso["validityInfo"]
        DecodedPoa(
            mso["docType"].AsString(), namespaceKeys.single(), item["elementIdentifier"].AsString(),
            item["elementValue"].AsBoolean(), item["random"].GetByteString(), status["uri"].AsString(),
            status["idx"].AsInt32(), B64.encodeToString(device[-2].GetByteString()),
            B64.encodeToString(device[-3].GetByteString()), Instant.parse(validity["signed"].AsString()),
            Instant.parse(validity["validFrom"].AsString()), Instant.parse(validity["validUntil"].AsString()),
        )
    }
}

internal fun assertDecodedOracle(batch: List<DecodedPoa>, expectedValidUntil: Instant) {
    checkThat(batch.size == Canon.batchSize, "decoded output did not contain Canon batch size")
    batch.forEach { credential ->
        checkThat(credential.docType == Canon.docType, "decoded output docType drifted")
        checkThat(credential.namespace == Canon.namespace, "decoded output namespace drifted")
        checkThat(credential.elementName == Canon.element, "decoded output element name drifted")
        checkThat(credential.elementValue, "decoded output age_over_18 was not true")
        checkThat(credential.random.size == 32, "decoded output random was not 32 bytes")
        checkThat(credential.signed == credential.validFrom, "decoded MSO signed and validFrom differ")
        checkThat(credential.validUntil == expectedValidUntil, "decoded MSO validUntil drifted")
    }
    checkThat(batch.map { B64.encodeToString(it.random) }.toSet().size == Canon.batchSize,
        "issued mdoc randoms were not all distinct")
    checkThat(batch.map { it.statusUri to it.statusIndex }.toSet().size == Canon.batchSize,
        "issued mdoc status bindings were not all distinct")
}
