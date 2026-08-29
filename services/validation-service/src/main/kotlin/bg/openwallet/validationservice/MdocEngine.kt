package bg.openwallet.validationservice

import COSE.Message
import COSE.OneKey
import COSE.Sign1Message
import com.upokecenter.cbor.CBORObject
import java.time.Duration

internal object MdocEngine {
    fun validate(request: MdocRequest, budget: Budget): List<ValidationFinding> {
        budget.check()
        requireRule(request.context.artefactVersion == "mso_mdoc", FindingDimension.POLICY,
            FindingCode.WRONG_FORMAT, ValidationObservation.POLICY_INVALID, "only mso_mdoc is accepted")
        requireRule(request.issuerSigned.isNotEmpty() && request.issuerSigned.size <= Limits.MDOC,
            FindingDimension.POLICY, FindingCode.INPUT_OVERSIZE, ValidationObservation.POLICY_INVALID,
            "mdoc is empty or oversize")
        val top = decode(request.issuerSigned, "IssuerSigned")
        exactTextKeys(top, setOf("issuerAuth", "nameSpaces"), "IssuerSigned")
        val namespaces = top["nameSpaces"]
        requireRule(namespaces != null && namespaces.size() > 0, FindingDimension.SYNTAX,
            FindingCode.MDOC_PROFILE, ValidationObservation.SYNTAX_INVALID, "mdoc namespaces absent")

        val sign1Node = top["issuerAuth"]
        val sign1 = try { Message.DecodeFromBytes(sign1Node.EncodeToBytes()) as Sign1Message } catch (_: Exception) {
            refuse(FindingDimension.SYNTAX, FindingCode.MDOC_PROFILE, ValidationObservation.SYNTAX_INVALID,
                "issuerAuth is not COSE_Sign1")
        }
        validateCoseHeaders(sign1Node)
        val dsDer = coseX5Chain(sign1Node)
        val ds = parseCertificate(dsDer)
        val iaca = parseCertificate(request.iacaDer)
        validateCertificateTime(ds, request.trustedNow)
        validateCertificateTime(iaca, request.trustedNow)
        requireRule(ds.basicConstraints < 0 && iaca.basicConstraints == 0 &&
            ds.issuerX500Principal == iaca.subjectX500Principal, FindingDimension.CHAIN,
            FindingCode.MDOC_CERTIFICATE, ValidationObservation.CHAIN_INVALID,
            "mdoc requires one DS leaf directly under run/profile IACA")
        requireRule(ds.getExtensionValue("2.5.29.35") != null && ds.getExtensionValue("2.5.29.14") != null,
            FindingDimension.CHAIN, FindingCode.MDOC_CERTIFICATE, ValidationObservation.CHAIN_INVALID,
            "DS AKI/SKI absent")
        try { ds.verify(iaca.publicKey) } catch (_: Exception) { refuse(FindingDimension.CHAIN,
            FindingCode.CHAIN_FAILED, ValidationObservation.CHAIN_INVALID, "DS does not verify under IACA") }
        requireRule((ds.publicKey as? java.security.interfaces.ECPublicKey)?.params?.curve?.field?.fieldSize == 256,
            FindingDimension.SIGNATURE, FindingCode.WRONG_KEY, ValidationObservation.SIGNATURE_INVALID,
            "DS key is not P-256")
        val signatureValid = try { sign1.validate(OneKey(ds.publicKey, null)) } catch (_: Exception) { false }
        requireRule(signatureValid, FindingDimension.SIGNATURE, FindingCode.SIGNATURE_FAILED,
            ValidationObservation.SIGNATURE_INVALID, "COSE_Sign1 signature invalid")

        val crl = parseCrl(request.crlDer)
        requireRule(crl.issuerX500Principal == iaca.subjectX500Principal, FindingDimension.STATUS,
            FindingCode.CRL_FAILED, ValidationObservation.STATUS_INVALID, "mdoc CRL issuer mismatch")
        validateCrl(crl, iaca, ds, request.trustedNow, Duration.ofHours(24))

        val taggedMso = decode(sign1.GetContent(), "tag-24 MSO")
        requireRule(taggedMso.HasMostOuterTag(24), FindingDimension.SYNTAX, FindingCode.MDOC_PROFILE,
            ValidationObservation.SYNTAX_INVALID, "MSO is not tag-24")
        val mso = decode(taggedMso.GetByteString(), "MSO")
        exactTextKeys(mso, setOf("deviceKeyInfo", "digestAlgorithm", "docType", "status", "validityInfo",
            "valueDigests", "version"), "MSO")
        requireRule(mso["version"].AsString() == "1.0" && mso["digestAlgorithm"].AsString() == "SHA-256" &&
            mso["docType"].AsString() == request.expectedDocType, FindingDimension.POLICY,
            FindingCode.MDOC_PROFILE, ValidationObservation.POLICY_INVALID, "MSO version/digest/docType mismatch")

        val deviceKeyInfo = mso["deviceKeyInfo"]
        exactTextKeys(deviceKeyInfo, setOf("deviceKey"), "deviceKeyInfo")
        requireRule(deviceKeyInfo["keyAuthorizations"] == null && deviceKeyInfo["keyInfo"] == null,
            FindingDimension.POLICY, FindingCode.MDOC_PROFILE, ValidationObservation.POLICY_INVALID,
            "keyAuthorizations/keyInfo prohibited")
        val device = deviceKeyInfo["deviceKey"]
        requireRule(device.keys.map { it.AsInt32() }.toSet() == setOf(1, -1, -2, -3) &&
            device[1].AsInt32() == 2 && device[-1].AsInt32() == 1 &&
            device[-2].GetByteString().size == 32 && device[-3].GetByteString().size == 32,
            FindingDimension.BINDING, FindingCode.DEVICE_KEY_BINDING, ValidationObservation.BINDING_INVALID,
            "device key is not exact P-256 COSE_Key")

        validateDigests(namespaces, mso["valueDigests"], budget)
        validateValidity(request, mso, ds, iaca)
        val status = mso["status"]
        exactTextKeys(status, setOf("status_list"), "status")
        exactTextKeys(status["status_list"], setOf("idx", "uri"), "status_list")
        requireRule(status["status_list"]["idx"].AsInt32() in 0 until 16_384 &&
            status["status_list"]["uri"].AsString().isNotEmpty(), FindingDimension.STATUS,
            FindingCode.STATUS_INVALID, ValidationObservation.STATUS_INVALID, "mdoc status reference invalid")
        return successFindings("PID mdoc MSO, deterministic digests, COSE, DS/IACA, CRL, device key and validity")
    }

    private fun validateCoseHeaders(node: CBORObject) {
        val array = if (node.HasMostOuterTag(18)) node.UntagOne() else node
        requireRule(array.size() == 4, FindingDimension.SYNTAX, FindingCode.MDOC_PROFILE,
            ValidationObservation.SYNTAX_INVALID, "COSE_Sign1 array cardinality")
        val protected = decode(array[0].GetByteString(), "COSE protected header")
        requireRule(protected.keys.map { it.AsInt32() }.toSet() == setOf(1) && protected[1].AsInt32() == -7,
            FindingDimension.SIGNATURE, FindingCode.WRONG_ALGORITHM, ValidationObservation.SIGNATURE_INVALID,
            "COSE protected header must contain only alg=ES256")
        val unprotected = array[1]
        requireRule(unprotected.keys.map { it.AsInt32() }.toSet() == setOf(33), FindingDimension.SYNTAX,
            FindingCode.HEADER_NOT_EXACT, ValidationObservation.SYNTAX_INVALID,
            "COSE unprotected header must contain only x5chain")
    }

    private fun coseX5Chain(node: CBORObject): ByteArray {
        val array = if (node.HasMostOuterTag(18)) node.UntagOne() else node
        val value = array[1][33]
        return try { value.GetByteString() } catch (_: Exception) {
            refuse(FindingDimension.CHAIN, FindingCode.ROOT_INCLUDED, ValidationObservation.CHAIN_INVALID,
                "x5chain must be exactly one DS leaf, not an array/root chain")
        }
    }

    private fun validateDigests(namespaces: CBORObject, valueDigests: CBORObject, budget: Budget) {
        val namespaceNames = namespaces.keys.map { it.AsString() }.sorted()
        requireRule(namespaceNames == valueDigests.keys.map { it.AsString() }.sorted(), FindingDimension.BINDING,
            FindingCode.MDOC_DIGEST_ID, ValidationObservation.BINDING_INVALID, "namespace digest set mismatch")
        namespaceNames.forEach { namespace ->
            budget.check()
            val items = namespaces[namespace]
            val decoded = (0 until items.size()).map { index ->
                val tagged = items[index]
                requireRule(tagged.HasMostOuterTag(24), FindingDimension.SYNTAX, FindingCode.MDOC_PROFILE,
                    ValidationObservation.SYNTAX_INVALID, "IssuerSignedItem is not tag-24")
                val itemBytes = tagged.EncodeToBytes()
                val item = decode(tagged.GetByteString(), "IssuerSignedItem")
                exactTextKeys(item, setOf("digestID", "elementIdentifier", "elementValue", "random"), "IssuerSignedItem")
                requireRule(item["random"].GetByteString().size == 32, FindingDimension.POLICY,
                    FindingCode.MDOC_RANDOM, ValidationObservation.POLICY_INVALID,
                    "IssuerSignedItem.random is not 32 octets")
                Triple(item["elementIdentifier"].AsString(), item["digestID"].AsInt32(), Digests.sha256(itemBytes))
            }
            val sorted = decoded.sortedBy { it.first }
            requireRule(sorted.map { it.second } == sorted.indices.toList() && decoded.map { it.second }.distinct().size == decoded.size,
                FindingDimension.BINDING, FindingCode.MDOC_DIGEST_ID, ValidationObservation.BINDING_INVALID,
                "digest IDs are not deterministic by element identifier")
            val digestMap = valueDigests[namespace]
            requireRule(digestMap.keys.map { it.AsInt32() }.toSet() == decoded.map { it.second }.toSet(),
                FindingDimension.BINDING, FindingCode.MDOC_DIGEST_ID, ValidationObservation.BINDING_INVALID,
                "valueDigests IDs mismatch")
            decoded.forEach { (_, id, digest) ->
                requireRule(digestMap[id].GetByteString().contentEquals(digest), FindingDimension.BINDING,
                    FindingCode.MDOC_DIGEST_ID, ValidationObservation.BINDING_INVALID, "IssuerSignedItem digest mismatch")
            }
        }
    }

    private fun validateValidity(
        request: MdocRequest,
        mso: CBORObject,
        ds: java.security.cert.X509Certificate,
        iaca: java.security.cert.X509Certificate,
    ) {
        val validity = mso["validityInfo"]
        exactTextKeys(validity, setOf("signed", "validFrom", "validUntil"), "validityInfo")
        requireRule(validity["expectedUpdate"] == null, FindingDimension.POLICY, FindingCode.MDOC_VALIDITY,
            ValidationObservation.POLICY_INVALID, "expectedUpdate must be absent")
        val signed = instant(validity["signed"].AsString(), "MSO signed")
        val validFrom = instant(validity["validFrom"].AsString(), "MSO validFrom")
        val validUntil = instant(validity["validUntil"].AsString(), "MSO validUntil")
        val expectedUntil = listOf(request.signerActivation.plusSeconds(30L * 86_400), request.teardown,
            ds.notAfter.toInstant(), iaca.notAfter.toInstant()).minOrNull()!!
        requireRule(signed == request.signerActivation && validFrom == signed && validUntil == expectedUntil,
            FindingDimension.TIME, FindingCode.MDOC_VALIDITY, ValidationObservation.TIME_INVALID,
            "MSO signed/validFrom/validUntil mismatch")
        requireRule(!request.trustedNow.isBefore(validFrom) && request.trustedNow.isBefore(validUntil),
            FindingDimension.TIME, FindingCode.EXPIRED, ValidationObservation.TIME_INVALID, "mdoc outside validity")
    }

    private fun exactTextKeys(value: CBORObject, expected: Set<String>, label: String) {
        val keys = try { value.keys.map { it.AsString() }.toSet() } catch (_: Exception) {
            refuse(FindingDimension.SYNTAX, FindingCode.MDOC_PROFILE, ValidationObservation.SYNTAX_INVALID,
                "$label is not a text-key map")
        }
        requireRule(keys == expected, FindingDimension.SYNTAX, FindingCode.HEADER_NOT_EXACT,
            ValidationObservation.SYNTAX_INVALID, "$label members are not exact")
    }

    private fun decode(bytes: ByteArray, label: String): CBORObject = try { CBORObject.DecodeFromBytes(bytes.copyOf()) }
    catch (_: Exception) { refuse(FindingDimension.SYNTAX, FindingCode.MALFORMED_ENCODING,
        ValidationObservation.SYNTAX_INVALID, "$label CBOR invalid") }
}
