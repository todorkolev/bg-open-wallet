package bg.openwallet.validationservice

import COSE.Message
import COSE.OneKey
import COSE.Sign1Message
import com.upokecenter.cbor.CBORObject
import com.upokecenter.cbor.CBORType
import bg.openwallet.infra.keys.JsonObject
import bg.openwallet.infra.keys.JsonString
import bg.openwallet.infra.keys.JsonValue
import org.bouncycastle.asn1.x509.Extension
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.PublicKey
import java.security.Signature
import java.security.cert.CertPathValidator
import java.security.cert.CertificateFactory
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509CRL
import java.security.cert.X509Certificate
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.time.Duration
import java.time.Instant
import java.time.LocalDate
import java.util.Date
import java.util.HexFormat

/** Exact SVC-ATTEST mDL (ISO/IEC 18013-5 mdoc) and EHIC (SD-JWT VC) issuance profile constants. */
object ExtendedCredentialProfile {
    const val MDL_DOC_TYPE = "org.iso.18013.5.1.mDL"
    const val MDL_NAMESPACE = "org.iso.18013.5.1"
    const val MDL_DS_EKU_OID = "1.0.18013.5.1.2"
    const val EHIC_VCT = "eu.europa.ec.eudi.ehic.1"
    const val EHIC_TYP = "dc+sd-jwt"

    /** UTF-16 sorted; the issuer assigns digestID = index in this order. */
    val MDL_ELEMENTS: List<String> = listOf(
        "birth_date", "document_number", "driving_privileges", "expiry_date", "family_name", "given_name",
        "issue_date", "issuing_authority", "issuing_country", "portrait", "un_distinguishing_sign",
    )

    val EHIC_CLAIMS: List<String> = listOf(
        "date_of_expiry", "date_of_issuance", "document_number", "issuing_authority", "issuing_country",
        "personal_administrative_number",
    )

    val VEHICLE_CATEGORIES: Set<String> = setOf(
        "AM", "A1", "A2", "A", "B1", "B", "BE", "C1", "C1E", "C", "CE", "D1", "D1E", "D", "DE", "Tkt", "Ttm",
    )
}

/**
 * Server-pinned Token Status List trust for one extended credential type. The status root is a
 * configured anchor; status-list JWTs carry exactly one direct signer leaf under it. A non-empty
 * `admittedSignerSpkiSha256` admits only the signer leaves whose SubjectPublicKeyInfo it pins.
 */
class ExtendedStatusTrust(
    statusRootDer: ByteArray,
    val expectedIssuer: String? = null,
    val expectedSignerLogicalId: String? = null,
    val statusUriPrefix: String? = null,
    val expectedBits: Int? = null,
    admittedSignerSpkiSha256: Collection<String> = emptyList(),
) {
    internal val statusRootDer = statusRootDer.copyOf()
    internal val signerSpkiSha256 = admittedSignerSpkiSha256.toSet()

    init {
        requireAnchor(this.statusRootDer, "status root")
        require(expectedIssuer == null || expectedIssuer.isNotBlank()) { "status issuer must be non-blank" }
        require(expectedSignerLogicalId == null || LOGICAL_ID.matches(expectedSignerLogicalId)) {
            "status signer logical ID is malformed"
        }
        require(statusUriPrefix == null || (statusUriPrefix.startsWith("https://") && statusUriPrefix.length > 8)) {
            "status URI prefix must be an https:// prefix"
        }
        require(expectedBits == null || expectedBits == 1 || expectedBits == 2) { "status bits must be 1 or 2" }
        requireSpkiPins(signerSpkiSha256, "status signer")
    }

    internal companion object {
        val LOGICAL_ID = Regex("^[A-Za-z0-9_-]{1,128}$")
    }
}

/** Server-pinned IACA anchor and status trust for `org.iso.18013.5.1.mDL`. */
class MdlIssuerTrust(
    iacaDer: ByteArray,
    val status: ExtendedStatusTrust,
    val requireDocumentSignerCrl: Boolean = true,
) {
    internal val iacaDer = iacaDer.copyOf()

    init { requireAnchor(this.iacaDer, "mDL IACA") }
}

/** Server-pinned issuer root, issuer identifier, signer pins and status trust for EHIC. */
class EhicIssuerTrust(
    issuerRootDer: ByteArray,
    val expectedIssuer: String,
    val status: ExtendedStatusTrust,
    admittedSignerSpkis: Collection<ByteArray> = emptyList(),
    admittedSignerSpkiSha256: Collection<String> = emptyList(),
) {
    internal val issuerRootDer = issuerRootDer.copyOf()
    internal val signerSpkiSha256: Set<String> = admittedSignerSpkis.map(::spkiPin).toSet() + admittedSignerSpkiSha256

    init {
        requireAnchor(this.issuerRootDer, "EHIC issuer root")
        require(expectedIssuer.isNotBlank()) { "EHIC issuer must be non-blank" }
        require(admittedSignerSpkis.none { it.isEmpty() }) { "EHIC signer SPKI pins must be non-empty" }
        require(signerSpkiSha256.isNotEmpty()) { "at least one EHIC signer SPKI pin is required" }
        requireSpkiPins(signerSpkiSha256, "EHIC signer")
    }
}

/** Configured, never request-supplied, trust for the extended credential validation policies. */
class ExtendedCredentialTrust(val mdl: MdlIssuerTrust?, val ehic: EhicIssuerTrust?) {
    init { require(mdl != null || ehic != null) { "at least one extended credential trust must be configured" } }
}

private val SPKI_SHA256 = Regex("^[0-9a-f]{64}$")

/** Lowercase hex SHA-256 of a DER SubjectPublicKeyInfo. */
private fun spkiPin(spki: ByteArray): String = HexFormat.of().formatHex(Digests.sha256(spki))

private fun requireSpkiPins(pins: Set<String>, label: String) =
    require(pins.all(SPKI_SHA256::matches)) { "$label SPKI pins must be lowercase hex SHA-256 digests" }

private fun requireAnchor(der: ByteArray, label: String) {
    require(der.isNotEmpty() && der.size <= Limits.CERTIFICATE) { "$label DER size invalid" }
    val certificate = try {
        CertificateFactory.getInstance("X.509").generateCertificate(der.copyOf().inputStream()) as X509Certificate
    } catch (_: Exception) {
        throw IllegalArgumentException("$label is not an X.509 DER certificate")
    }
    require(certificate.encoded.contentEquals(der)) { "$label is not exact DER" }
    require(certificate.basicConstraints >= 0) { "$label is not a CA certificate" }
    require(certificate.subjectX500Principal == certificate.issuerX500Principal &&
        runCatching { certificate.verify(certificate.publicKey) }.isSuccess) { "$label is not self-signed" }
}

/** ISO/IEC 18013-5 SessionTranscript binding used for mdoc DeviceAuthentication. */
sealed interface MdocSessionBinding

/** OpenID4VP 1.0 Annex B.2.6.1: `[null, null, ["OpenID4VPHandover", SHA-256(handoverInfo)]]`. */
class OpenId4VpSessionBinding(
    val clientId: String,
    val nonce: String,
    val responseUri: String,
    jwkThumbprint: ByteArray? = null,
) : MdocSessionBinding {
    internal val jwkThumbprint = jwkThumbprint?.copyOf()

    init {
        require(clientId.isNotEmpty() && nonce.isNotEmpty() && responseUri.isNotEmpty()) {
            "OpenID4VP handover requires client_id, nonce and response_uri"
        }
        require(this.jwkThumbprint == null || this.jwkThumbprint.size == 32) { "JWK thumbprint must be 32 octets" }
    }

    internal fun transcript(): CBORObject {
        val info = CBORObject.NewArray()
            .Add(clientId)
            .Add(nonce)
            .Add(jwkThumbprint?.let { CBORObject.FromObject(it) } ?: CBORObject.Null)
            .Add(responseUri)
        val handover = CBORObject.NewArray()
            .Add("OpenID4VPHandover")
            .Add(CBORObject.FromObject(Digests.sha256(info.EncodeToBytes())))
        return CBORObject.NewArray().Add(CBORObject.Null).Add(CBORObject.Null).Add(handover)
    }
}

/** Exact SessionTranscript bytes established by the verifier's own proximity engagement. */
class ExactSessionTranscript(sessionTranscript: ByteArray) : MdocSessionBinding {
    internal val sessionTranscript = sessionTranscript.copyOf()

    init { require(this.sessionTranscript.isNotEmpty() && this.sessionTranscript.size <= 65_536) }
}

/** Presented mDL DeviceResponse with the caller-collected signed status list; trust stays server-side. */
class MdlValidationRequest(
    override val context: ValidationContext,
    deviceResponse: ByteArray,
    statusListJwt: ByteArray,
    val session: MdocSessionBinding,
    requestedElements: Set<String>,
    val trustedNow: Instant,
    documentSignerCrlDer: ByteArray? = null,
) : ValidationRequest {
    internal val deviceResponse = deviceResponse.copyOf()
    internal val statusListJwt = statusListJwt.copyOf()
    internal val documentSignerCrlDer = documentSignerCrlDer?.copyOf()
    val requestedElements: Set<String> = requestedElements.toSet()
}

/** Presented EHIC SD-JWT VC (issuer JWT, disclosures, KB-JWT) with the caller-collected status list. */
class EhicValidationRequest(
    override val context: ValidationContext,
    presentation: ByteArray,
    statusListJwt: ByteArray,
    val expectedAudience: String,
    val expectedNonce: String,
    requestedClaims: Set<String>,
    val trustedNow: Instant,
) : ValidationRequest {
    internal val presentation = presentation.copyOf()
    internal val statusListJwt = statusListJwt.copyOf()
    val requestedClaims: Set<String> = requestedClaims.toSet()
}

internal object MdlEngine {
    private val understoodCritical = setOf(
        Extension.basicConstraints.id, Extension.keyUsage.id, Extension.authorityKeyIdentifier.id,
        Extension.subjectKeyIdentifier.id, Extension.extendedKeyUsage.id,
    )

    fun validate(request: MdlValidationRequest, budget: Budget, trust: MdlIssuerTrust?): List<ValidationFinding> {
        budget.check()
        requireRule(request.context.artefactVersion == "mso_mdoc", FindingDimension.POLICY,
            FindingCode.WRONG_FORMAT, ValidationObservation.POLICY_INVALID, "only mso_mdoc is accepted for mDL")
        requireRule(request.deviceResponse.isNotEmpty() && request.deviceResponse.size <= Limits.MDOC,
            FindingDimension.POLICY, FindingCode.INPUT_OVERSIZE, ValidationObservation.POLICY_INVALID,
            "mDL DeviceResponse is empty or oversize")
        val admitted = trust ?: refuse(FindingDimension.CHAIN, FindingCode.WRONG_KEY,
            ValidationObservation.TRUST_UNKNOWN, "mDL IACA trust is not configured")
        val requested = request.requestedElements
        requireRule(requested.isNotEmpty() && ExtendedCredentialProfile.MDL_ELEMENTS.containsAll(requested),
            FindingDimension.POLICY, FindingCode.WRONG_PROFILE, ValidationObservation.POLICY_INVALID,
            "requested mDL elements are empty or outside the mDL allowlist")

        val response = decode(request.deviceResponse, "DeviceResponse")
        exactTextKeys(response, setOf("documents", "status", "version"), "DeviceResponse")
        requireRule(text(response["version"]) == "1.0" && int(response["status"]) == 0, FindingDimension.POLICY,
            FindingCode.MDOC_PROFILE, ValidationObservation.POLICY_INVALID, "DeviceResponse version/status mismatch")
        val documents = response["documents"]
        requireRule(documents.type == CBORType.Array && documents.size() == 1, FindingDimension.POLICY,
            FindingCode.MDOC_PROFILE, ValidationObservation.POLICY_INVALID, "exactly one mDL document is required")
        val document = documents[0]
        exactTextKeys(document, setOf("deviceSigned", "docType", "issuerSigned"), "Document")
        val docType = text(document["docType"])
        requireRule(docType == ExtendedCredentialProfile.MDL_DOC_TYPE, FindingDimension.POLICY,
            FindingCode.WRONG_PROFILE, ValidationObservation.POLICY_INVALID, "document type is not mDL")

        val issuerSigned = document["issuerSigned"]
        exactTextKeys(issuerSigned, setOf("issuerAuth", "nameSpaces"), "IssuerSigned")
        val namespaces = issuerSigned["nameSpaces"]
        exactTextKeys(namespaces, setOf(ExtendedCredentialProfile.MDL_NAMESPACE), "IssuerSigned.nameSpaces")
        val issuerAuth = issuerSigned["issuerAuth"]
        val sign1 = try { Message.DecodeFromBytes(issuerAuth.EncodeToBytes()) as Sign1Message } catch (_: Exception) {
            refuse(FindingDimension.SYNTAX, FindingCode.MDOC_PROFILE, ValidationObservation.SYNTAX_INVALID,
                "issuerAuth is not COSE_Sign1")
        }
        MdocEngine.validateCoseHeaders(issuerAuth)
        val ds = parseCertificate(MdocEngine.coseX5Chain(issuerAuth))
        val iaca = parseCertificate(admitted.iacaDer)
        validateCertificatePath(ds, iaca, request.trustedNow)
        requireRule(isExactNistCurve(ds.publicKey, "secp256r1"), FindingDimension.SIGNATURE, FindingCode.WRONG_KEY,
            ValidationObservation.SIGNATURE_INVALID, "mDL DS key is not P-256")
        val signatureValid = try { sign1.validate(OneKey(ds.publicKey, null)) } catch (_: Exception) { false }
        requireRule(signatureValid, FindingDimension.SIGNATURE, FindingCode.SIGNATURE_FAILED,
            ValidationObservation.SIGNATURE_INVALID, "mDL issuerAuth signature invalid")
        val crl = request.documentSignerCrlDer
        if (crl != null) {
            validateCrl(crl, iaca, ds, request.trustedNow)
        } else if (admitted.requireDocumentSignerCrl) {
            refuse(FindingDimension.STATUS, FindingCode.CRL_MISSING, ValidationObservation.STATUS_UNKNOWN,
                "mDL document signer CRL is required by the configured trust")
        }

        val taggedMso = decode(sign1.GetContent(), "tag-24 MSO")
        requireRule(taggedMso.HasMostOuterTag(24) && taggedMso.type == CBORType.ByteString, FindingDimension.SYNTAX,
            FindingCode.MDOC_PROFILE, ValidationObservation.SYNTAX_INVALID, "MSO is not tag-24")
        val mso = decode(taggedMso.GetByteString(), "MSO")
        exactTextKeys(mso, setOf("deviceKeyInfo", "digestAlgorithm", "docType", "status", "validityInfo",
            "valueDigests", "version"), "MSO")
        requireRule(text(mso["version"]) == "1.0" && text(mso["digestAlgorithm"]) == "SHA-256" &&
            text(mso["docType"]) == docType, FindingDimension.POLICY, FindingCode.MDOC_PROFILE,
            ValidationObservation.POLICY_INVALID, "MSO version/digest/docType mismatch")
        val deviceKey = deviceKey(mso["deviceKeyInfo"])
        validateValidity(mso["validityInfo"], ds, request.trustedNow)
        val disclosed = validateItems(namespaces[ExtendedCredentialProfile.MDL_NAMESPACE], mso["valueDigests"], budget)
        requireRule(disclosed == requested, FindingDimension.POLICY, FindingCode.WRONG_PROFILE,
            ValidationObservation.POLICY_INVALID, "disclosed mDL elements differ from the requested set")
        validateDeviceAuth(document["deviceSigned"], docType, deviceKey, request.session)

        val status = mso["status"]
        exactTextKeys(status, setOf("status_list"), "MSO status")
        val reference = status["status_list"]
        exactTextKeys(reference, setOf("idx", "uri"), "MSO status_list")
        val index = reference["idx"].takeIf { it.type == CBORType.Integer && it.CanValueFitInInt32() }?.AsInt32()
        val uri = reference["uri"].takeIf { it.type == CBORType.TextString }?.AsString()
        requireRule(index != null && uri != null, FindingDimension.STATUS, FindingCode.STATUS_INVALID,
            ValidationObservation.STATUS_INVALID, "mDL status reference invalid")
        ExtendedStatusEngine.validate(request.statusListJwt, admitted.status, uri!!, index!!,
            request.context.profileId, request.trustedNow, budget)
        return successFindings(
            "mDL DeviceResponse, MSO digests, issuerAuth DS/IACA/CRL, DeviceAuth session binding, validity and token status",
        )
    }

    private fun validateCertificatePath(ds: X509Certificate, iaca: X509Certificate, now: Instant) {
        fun covers(certificate: X509Certificate) =
            !now.isBefore(certificate.notBefore.toInstant()) && now.isBefore(certificate.notAfter.toInstant())
        requireRule(covers(ds) && covers(iaca), FindingDimension.TIME, FindingCode.MDOC_CERTIFICATE_INTERVAL,
            ValidationObservation.TIME_INVALID, "mDL DS/IACA certificates must cover trustedNow")
        requireRule(ds.basicConstraints < 0, FindingDimension.CHAIN, FindingCode.MDOC_EXACT_PATH,
            ValidationObservation.CHAIN_INVALID, "mDL document signer must be a non-CA leaf")
        val usage = ds.keyUsage
        requireRule(usage != null && usage.getOrNull(0) == true && usage.drop(1).none { it }, FindingDimension.CHAIN,
            FindingCode.MDOC_DS_KEY_USAGE, ValidationObservation.CHAIN_INVALID,
            "mDL document signer KeyUsage must be exactly digitalSignature")
        val eku = try { ds.extendedKeyUsage } catch (_: Exception) { null }
        requireRule(eku != null && ExtendedCredentialProfile.MDL_DS_EKU_OID in eku, FindingDimension.CHAIN,
            FindingCode.MDOC_DS_KEY_USAGE, ValidationObservation.CHAIN_INVALID,
            "mDL document signer lacks ISO/IEC 18013-5 DS EKU 1.0.18013.5.1.2")
        val iacaUsage = iaca.keyUsage
        requireRule(iaca.basicConstraints >= 0 && iacaUsage != null && iacaUsage.getOrNull(5) == true,
            FindingDimension.CHAIN, FindingCode.MDOC_IACA_KEY_USAGE, ValidationObservation.CHAIN_INVALID,
            "IACA must be a CA with keyCertSign")
        requireRule(iaca.subjectX500Principal == iaca.issuerX500Principal &&
            runCatching { iaca.verify(iaca.publicKey) }.isSuccess, FindingDimension.CHAIN,
            FindingCode.MDOC_ANCHOR_IDENTITY, ValidationObservation.CHAIN_INVALID, "IACA must be self-signed")
        val dsAki = MdocEngine.authorityKeyIdentifier(ds)
        val iacaSki = MdocEngine.subjectKeyIdentifier(iaca)
        requireRule(dsAki.isNotEmpty() && dsAki.contentEquals(iacaSki) && MdocEngine.subjectKeyIdentifier(ds).isNotEmpty(),
            FindingDimension.BINDING, FindingCode.MDOC_AKI_SKI, ValidationObservation.BINDING_INVALID,
            "mDL DS authorityKeyIdentifier must equal IACA subjectKeyIdentifier")
        requireRule(listOf(ds, iaca).all { certificate ->
            !certificate.hasUnsupportedCriticalExtension() &&
                certificate.criticalExtensionOIDs.orEmpty().all { it in understoodCritical }
        }, FindingDimension.CHAIN, FindingCode.MDOC_CRITICAL_EXTENSION, ValidationObservation.CHAIN_INVALID,
            "unsupported critical extension in mDL certificate path")
        requireRule(ds.issuerX500Principal == iaca.subjectX500Principal &&
            runCatching { ds.verify(iaca.publicKey) }.isSuccess, FindingDimension.CHAIN, FindingCode.MDOC_EXACT_PATH,
            ValidationObservation.CHAIN_INVALID, "mDL document signer is not issued by the pinned IACA")
        try {
            val parameters = PKIXParameters(setOf(TrustAnchor(iaca, null))).apply {
                isRevocationEnabled = false
                setPolicyQualifiersRejected(true)
                date = Date.from(now)
            }
            CertPathValidator.getInstance("PKIX")
                .validate(CertificateFactory.getInstance("X.509").generateCertPath(listOf(ds)), parameters)
        } catch (_: Exception) {
            refuse(FindingDimension.CHAIN, FindingCode.MDOC_EXACT_PATH, ValidationObservation.CHAIN_INVALID,
                "PKIX rejected the mDL DS-to-IACA path")
        }
    }

    private fun validateCrl(der: ByteArray, iaca: X509Certificate, ds: X509Certificate, now: Instant) {
        requireRule(der.isNotEmpty() && der.size <= Limits.CRL, FindingDimension.STATUS, FindingCode.CRL_MISSING,
            ValidationObservation.STATUS_UNKNOWN, "mDL DS CRL absent or oversize")
        val crl = try {
            (CertificateFactory.getInstance("X.509").generateCRL(der.copyOf().inputStream()) as X509CRL).also {
                require(it.encoded.contentEquals(der) && it.issuerX500Principal == iaca.subjectX500Principal)
                it.verify(iaca.publicKey)
            }
        } catch (_: Exception) {
            refuse(FindingDimension.STATUS, FindingCode.CRL_FAILED, ValidationObservation.STATUS_UNKNOWN,
                "mDL DS CRL signature, issuer or exact DER invalid")
        }
        requireRule(!crl.hasUnsupportedCriticalExtension() && crl.criticalExtensionOIDs.isNullOrEmpty() &&
            crl.getExtensionValue(Extension.issuingDistributionPoint.id) == null &&
            crl.getExtensionValue(Extension.deltaCRLIndicator.id) == null, FindingDimension.STATUS,
            FindingCode.CRL_FAILED, ValidationObservation.STATUS_INVALID, "only direct complete DS CRLs are supported")
        val thisUpdate = crl.thisUpdate.toInstant()
        val nextUpdate = crl.nextUpdate?.toInstant() ?: refuse(FindingDimension.STATUS, FindingCode.CRL_STALE,
            ValidationObservation.STALE, "mDL DS CRL nextUpdate absent")
        requireRule(!now.isBefore(thisUpdate) && now.isBefore(nextUpdate) &&
            !nextUpdate.isAfter(thisUpdate.plus(Duration.ofHours(24))), FindingDimension.STATUS,
            FindingCode.CRL_STALE, ValidationObservation.STALE, "mDL DS CRL is stale or overlong")
        requireRule(!crl.isRevoked(ds), FindingDimension.STATUS, FindingCode.REVOKED, ValidationObservation.REVOKED,
            "mDL document signer revoked")
    }

    private fun deviceKey(info: CBORObject): PublicKey {
        exactTextKeys(info, setOf("deviceKey"), "deviceKeyInfo")
        val key = info["deviceKey"]
        val keys = try { key.keys.map { it.AsInt32() }.toSet() } catch (_: Exception) { emptySet() }
        val x = key[-2]?.takeIf { it.type == CBORType.ByteString }?.GetByteString()
        val y = key[-3]?.takeIf { it.type == CBORType.ByteString }?.GetByteString()
        requireRule(keys == setOf(1, -1, -2, -3) && int(key[1]) == 2 && int(key[-1]) == 1 &&
            x != null && y != null && x.size == 32 && y.size == 32, FindingDimension.BINDING,
            FindingCode.DEVICE_KEY_BINDING, ValidationObservation.BINDING_INVALID,
            "mDL device key is not exact P-256 COSE_Key")
        val point = ECPoint(BigInteger(1, x), BigInteger(1, y))
        val spec = nistParameterSpec("secp256r1")
        requireRule(isValidOnCurvePoint(point, spec), FindingDimension.BINDING, FindingCode.DEVICE_KEY_BINDING,
            ValidationObservation.BINDING_INVALID, "mDL device key is not on P-256")
        return KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(point, spec))
    }

    private fun validateValidity(validity: CBORObject, ds: X509Certificate, now: Instant) {
        exactTextKeys(validity, setOf("signed", "validFrom", "validUntil"), "validityInfo")
        fun tagged(name: String): Instant {
            val node = validity[name]
            requireRule(node.HasMostOuterTag(0) && node.type == CBORType.TextString, FindingDimension.TIME,
                FindingCode.MDOC_VALIDITY, ValidationObservation.TIME_INVALID, "$name is not a tag-0 date-time")
            return instant(node.AsString(), "MSO $name")
        }
        val signed = tagged("signed")
        val validFrom = tagged("validFrom")
        val validUntil = tagged("validUntil")
        requireRule(signed == validFrom && validUntil.isAfter(validFrom) &&
            !validFrom.isBefore(ds.notBefore.toInstant()) && !validUntil.isAfter(ds.notAfter.toInstant()),
            FindingDimension.TIME, FindingCode.MDOC_VALIDITY, ValidationObservation.TIME_INVALID,
            "MSO signed/validFrom/validUntil inconsistent with the document signer")
        requireRule(!now.isBefore(validFrom), FindingDimension.TIME, FindingCode.NOT_YET_VALID,
            ValidationObservation.TIME_INVALID, "mDL not yet valid")
        requireRule(now.isBefore(validUntil), FindingDimension.TIME, FindingCode.EXPIRED,
            ValidationObservation.TIME_INVALID, "mDL expired")
    }

    private fun validateItems(items: CBORObject, valueDigests: CBORObject, budget: Budget): Set<String> {
        val elements = ExtendedCredentialProfile.MDL_ELEMENTS
        exactTextKeys(valueDigests, setOf(ExtendedCredentialProfile.MDL_NAMESPACE), "valueDigests")
        val digests = valueDigests[ExtendedCredentialProfile.MDL_NAMESPACE]
        val digestIds = try { digests.keys.map { it.AsInt32() }.toSet() } catch (_: Exception) { emptySet() }
        requireRule(digests.type == CBORType.Map && digestIds == elements.indices.toSet() &&
            digestIds.all { digests[it].type == CBORType.ByteString && digests[it].GetByteString().size == 32 },
            FindingDimension.BINDING, FindingCode.MDOC_DIGEST_ID, ValidationObservation.BINDING_INVALID,
            "mDL valueDigests do not cover exactly the issued element set")
        requireRule(items.type == CBORType.Array && items.size() in 1..elements.size, FindingDimension.SYNTAX,
            FindingCode.MDOC_PROFILE, ValidationObservation.SYNTAX_INVALID, "mDL IssuerSignedItem array invalid")
        val disclosed = linkedSetOf<String>()
        for (index in 0 until items.size()) {
            budget.check()
            val tagged = items[index]
            requireRule(tagged.HasMostOuterTag(24) && tagged.type == CBORType.ByteString, FindingDimension.SYNTAX,
                FindingCode.MDOC_PROFILE, ValidationObservation.SYNTAX_INVALID, "IssuerSignedItem is not tag-24")
            val item = decode(tagged.GetByteString(), "IssuerSignedItem")
            exactTextKeys(item, setOf("digestID", "elementIdentifier", "elementValue", "random"), "IssuerSignedItem")
            val random = item["random"].takeIf { it.type == CBORType.ByteString }?.GetByteString()
            requireRule(random != null && random.size == 32, FindingDimension.POLICY, FindingCode.MDOC_RANDOM,
                ValidationObservation.POLICY_INVALID, "IssuerSignedItem.random is not 32 octets")
            val identifier = text(item["elementIdentifier"])
            val digestId = int(item["digestID"])
            requireRule(identifier in elements && digestId == elements.indexOf(identifier) && disclosed.add(identifier),
                FindingDimension.BINDING, FindingCode.MDOC_DIGEST_ID, ValidationObservation.BINDING_INVALID,
                "mDL element is unknown, duplicated or has a non-deterministic digest ID")
            requireRule(digests[digestId].GetByteString().contentEquals(Digests.sha256(tagged.EncodeToBytes())),
                FindingDimension.BINDING, FindingCode.MDOC_DIGEST_ID, ValidationObservation.BINDING_INVALID,
                "mDL IssuerSignedItem digest mismatch")
            validateElementValue(identifier, item["elementValue"])
        }
        return disclosed
    }

    private fun validateElementValue(identifier: String, value: CBORObject) {
        val valid = try {
            when (identifier) {
                "birth_date", "issue_date", "expiry_date" -> fullDate(value)
                "issuing_country" -> text(value).matches(Regex("^[A-Z]{2}$"))
                "portrait" -> value.type == CBORType.ByteString && value.GetByteString().size in 1..Limits.MDOC
                "driving_privileges" -> drivingPrivileges(value)
                else -> value.type == CBORType.TextString && value.tagCount == 0 && value.AsString().isNotBlank()
            }
        } catch (_: Refusal) { false } catch (_: Exception) { false }
        requireRule(valid, FindingDimension.POLICY, FindingCode.MDOC_PROFILE, ValidationObservation.POLICY_INVALID,
            "mDL element $identifier has an invalid value")
    }

    private fun drivingPrivileges(value: CBORObject): Boolean {
        if (value.type != CBORType.Array || value.size() == 0) return false
        val categories = mutableSetOf<String>()
        return (0 until value.size()).all { index ->
            val entry = value[index]
            val keys = entry.keys.map { it.AsString() }.toSet()
            val category = entry["vehicle_category_code"]?.takeIf { it.type == CBORType.TextString }?.AsString()
            val codes = entry["codes"]
            entry.type == CBORType.Map &&
                keys.containsAll(setOf("vehicle_category_code", "issue_date", "expiry_date")) &&
                setOf("vehicle_category_code", "issue_date", "expiry_date", "codes").containsAll(keys) &&
                category != null && category in ExtendedCredentialProfile.VEHICLE_CATEGORIES && categories.add(category) &&
                fullDate(entry["issue_date"]) && fullDate(entry["expiry_date"]) &&
                !LocalDate.parse(entry["expiry_date"].AsString()).isBefore(LocalDate.parse(entry["issue_date"].AsString())) &&
                (codes == null || (codes.type == CBORType.Array && codes.size() > 0 && (0 until codes.size()).all { c ->
                    val code = codes[c]
                    code.type == CBORType.Map && code.keys.map { it.AsString() }.toSet() == setOf("code") &&
                        code["code"].type == CBORType.TextString && code["code"].AsString().isNotBlank()
                }))
        }
    }

    private fun fullDate(value: CBORObject?): Boolean {
        if (value == null || !value.HasMostOuterTag(1004) || value.type != CBORType.TextString) return false
        val text = value.AsString()
        return text.matches(Regex("^[0-9]{4}-[0-9]{2}-[0-9]{2}$")) && runCatching { LocalDate.parse(text) }.isSuccess
    }

    private fun validateDeviceAuth(
        deviceSigned: CBORObject,
        docType: String,
        deviceKey: PublicKey,
        session: MdocSessionBinding,
    ) {
        exactTextKeys(deviceSigned, setOf("deviceAuth", "nameSpaces"), "DeviceSigned")
        val deviceNamespaces = deviceSigned["nameSpaces"]
        requireRule(deviceNamespaces.HasMostOuterTag(24) && deviceNamespaces.type == CBORType.ByteString,
            FindingDimension.BINDING, FindingCode.DEVICE_KEY_BINDING, ValidationObservation.BINDING_INVALID,
            "DeviceNameSpacesBytes is not tag-24")
        val decodedNamespaces = decode(deviceNamespaces.GetByteString(), "DeviceNameSpaces")
        requireRule(decodedNamespaces.type == CBORType.Map && decodedNamespaces.size() == 0, FindingDimension.POLICY,
            FindingCode.MDOC_PROFILE, ValidationObservation.POLICY_INVALID, "device-signed mDL elements are prohibited")
        val deviceAuth = deviceSigned["deviceAuth"]
        requireRule(deviceAuth.type == CBORType.Map && deviceAuth.size() == 1 && deviceAuth["deviceSignature"] != null,
            FindingDimension.BINDING, FindingCode.DEVICE_KEY_BINDING, ValidationObservation.BINDING_INVALID,
            "DeviceAuth must contain exactly deviceSignature")
        val signature = deviceAuth["deviceSignature"]
        requireRule(signature.type == CBORType.Array && signature.tagCount == 0 && signature.size() == 4 &&
            signature[0].type == CBORType.ByteString && signature[1].type == CBORType.Map &&
            signature[1].size() == 0 && signature[2].isNull && signature[3].type == CBORType.ByteString &&
            signature[3].GetByteString().size == 64, FindingDimension.BINDING, FindingCode.DEVICE_KEY_BINDING,
            ValidationObservation.BINDING_INVALID, "deviceSignature is not a detached ES256 COSE_Sign1")
        val protectedBytes = signature[0].GetByteString()
        val protectedHeader = decode(protectedBytes, "deviceSignature protected header")
        requireRule(protectedHeader.type == CBORType.Map && protectedHeader.size() == 1 &&
            int(protectedHeader[1]) == -7, FindingDimension.SIGNATURE, FindingCode.WRONG_ALGORITHM,
            ValidationObservation.SIGNATURE_INVALID, "deviceSignature protected header must be exactly alg=ES256")
        val transcript = when (session) {
            is OpenId4VpSessionBinding -> session.transcript()
            is ExactSessionTranscript -> decode(session.sessionTranscript, "SessionTranscript").also {
                requireRule(it.type == CBORType.Array && it.size() == 3, FindingDimension.BINDING,
                    FindingCode.DEVICE_KEY_BINDING, ValidationObservation.BINDING_INVALID,
                    "SessionTranscript must be a three-element array")
            }
        }
        val deviceAuthentication = CBORObject.NewArray()
            .Add("DeviceAuthentication")
            .Add(transcript)
            .Add(docType)
            .Add(deviceNamespaces)
        val deviceAuthenticationBytes = CBORObject.FromObjectAndTag(deviceAuthentication.EncodeToBytes(), 24).EncodeToBytes()
        val structure = CBORObject.NewArray()
            .Add("Signature1")
            .Add(CBORObject.FromObject(protectedBytes))
            .Add(CBORObject.FromObject(ByteArray(0)))
            .Add(CBORObject.FromObject(deviceAuthenticationBytes))
            .EncodeToBytes()
        val verified = try {
            Signature.getInstance("SHA256withECDSAinP1363Format").run {
                initVerify(deviceKey)
                update(structure)
                verify(signature[3].GetByteString())
            }
        } catch (_: GeneralSecurityException) {
            false
        }
        requireRule(verified, FindingDimension.BINDING, FindingCode.DEVICE_KEY_BINDING,
            ValidationObservation.BINDING_INVALID, "DeviceAuth signature does not bind the session transcript")
    }

    private fun text(node: CBORObject?): String = node?.takeIf { it.type == CBORType.TextString && it.tagCount == 0 }
        ?.AsString() ?: refuse(FindingDimension.SYNTAX, FindingCode.MDOC_PROFILE, ValidationObservation.SYNTAX_INVALID,
            "expected CBOR text string")

    private fun int(node: CBORObject?): Int = node?.takeIf { it.type == CBORType.Integer && it.CanValueFitInInt32() }
        ?.AsInt32() ?: refuse(FindingDimension.SYNTAX, FindingCode.MDOC_PROFILE, ValidationObservation.SYNTAX_INVALID,
            "expected CBOR int32")

    private fun exactTextKeys(value: CBORObject?, expected: Set<String>, label: String) =
        MdocEngine.exactTextKeys(value ?: refuse(FindingDimension.SYNTAX, FindingCode.MDOC_PROFILE,
            ValidationObservation.SYNTAX_INVALID, "$label absent"), expected, label)

    private fun decode(bytes: ByteArray, label: String): CBORObject = MdocEngine.decode(bytes, label)
}

internal object EhicEngine {
    private val dateClaims = setOf("date_of_expiry", "date_of_issuance")

    fun validate(request: EhicValidationRequest, budget: Budget, trust: EhicIssuerTrust?): List<ValidationFinding> {
        budget.check()
        requireRule(request.context.artefactVersion == ExtendedCredentialProfile.EHIC_TYP, FindingDimension.POLICY,
            FindingCode.WRONG_FORMAT, ValidationObservation.POLICY_INVALID, "only dc+sd-jwt is accepted for EHIC")
        requireRule(request.presentation.isNotEmpty() && request.presentation.size <= Limits.MDOC,
            FindingDimension.POLICY, FindingCode.INPUT_OVERSIZE, ValidationObservation.POLICY_INVALID,
            "EHIC presentation empty or oversize")
        val admitted = trust ?: refuse(FindingDimension.CHAIN, FindingCode.WRONG_KEY,
            ValidationObservation.TRUST_UNKNOWN, "EHIC issuer trust is not configured")
        val requested = request.requestedClaims
        requireRule(requested.isNotEmpty() && ExtendedCredentialProfile.EHIC_CLAIMS.containsAll(requested),
            FindingDimension.POLICY, FindingCode.WRONG_PROFILE, ValidationObservation.POLICY_INVALID,
            "requested EHIC claims are empty or outside the EHIC allowlist")
        val text = try {
            StandardCharsets.US_ASCII.newDecoder().decode(java.nio.ByteBuffer.wrap(request.presentation)).toString()
        } catch (_: Exception) {
            refuse(FindingDimension.SYNTAX, FindingCode.MALFORMED_ENCODING, ValidationObservation.SYNTAX_INVALID,
                "EHIC SD-JWT is not ASCII")
        }
        val parts = text.split('~')
        requireRule(parts.size >= 3 && parts.first().isNotEmpty(), FindingDimension.SYNTAX,
            FindingCode.MALFORMED_ENCODING, ValidationObservation.SYNTAX_INVALID,
            "EHIC SD-JWT must contain issuer JWT, disclosures and KB-JWT")
        requireRule(parts.last().isNotEmpty(), FindingDimension.BINDING, FindingCode.BINDING_FAILED,
            ValidationObservation.BINDING_INVALID, "EHIC presentation lacks the holder KB-JWT")

        val issuer = decodeJws(parts.first().toByteArray(StandardCharsets.US_ASCII))
        issuer.header.exact("alg", "typ", "x5c")
        requireRule(issuer.header.string("alg") == "ES256", FindingDimension.SIGNATURE, FindingCode.WRONG_ALGORITHM,
            ValidationObservation.SIGNATURE_INVALID, "EHIC issuer requires ES256")
        requireRule(issuer.header.string("typ") == ExtendedCredentialProfile.EHIC_TYP, FindingDimension.POLICY,
            FindingCode.WRONG_TYPE, ValidationObservation.POLICY_INVALID, "EHIC typ mismatch")
        val root = parseCertificate(admitted.issuerRootDer)
        val leaf = x5c(issuer.header, root, request.trustedNow).first()
        requireRule(leaf.keyUsage?.getOrNull(0) == true && !leaf.hasUnsupportedCriticalExtension(),
            FindingDimension.CHAIN, FindingCode.WRONG_CERTIFICATE_PROFILE, ValidationObservation.CHAIN_INVALID,
            "EHIC signer leaf must carry digitalSignature")
        requireRule(spkiPin(leaf.publicKey.encoded) in admitted.signerSpkiSha256,
            FindingDimension.CHAIN, FindingCode.WRONG_KEY, ValidationObservation.CHAIN_INVALID,
            "EHIC signer SPKI is outside the configured pins")
        verifyEs256(issuer, leaf.publicKey)

        val payload = issuer.payload
        payload.exact("_sd", "_sd_alg", "cnf", "exp", "iat", "iss", "nbf", "status", "vct")
        requireRule(payload.string("vct") == ExtendedCredentialProfile.EHIC_VCT && payload.string("_sd_alg") == "sha-256",
            FindingDimension.POLICY, FindingCode.WRONG_PROFILE, ValidationObservation.POLICY_INVALID,
            "EHIC vct or _sd_alg mismatch")
        requireRule(payload.string("iss") == admitted.expectedIssuer, FindingDimension.BINDING,
            FindingCode.BINDING_FAILED, ValidationObservation.BINDING_INVALID, "EHIC issuer identity mismatch")
        val issued = epoch(payload.integer("iat"), "EHIC iat")
        val notBefore = epoch(payload.integer("nbf"), "EHIC nbf")
        val expires = epoch(payload.integer("exp"), "EHIC exp")
        requireRule(issued == notBefore && expires.isAfter(issued), FindingDimension.TIME, FindingCode.TIME_ORDER,
            ValidationObservation.TIME_INVALID, "EHIC iat/nbf/exp inconsistent")
        requireRule(!request.trustedNow.isBefore(notBefore), FindingDimension.TIME, FindingCode.NOT_YET_VALID,
            ValidationObservation.TIME_INVALID, "EHIC not yet valid")
        requireRule(request.trustedNow.isBefore(expires), FindingDimension.TIME, FindingCode.EXPIRED,
            ValidationObservation.TIME_INVALID, "EHIC expired")
        requireRule(payload.array("_sd").values.size == ExtendedCredentialProfile.EHIC_CLAIMS.size,
            FindingDimension.BINDING, FindingCode.DISCLOSURE_DIGEST, ValidationObservation.BINDING_INVALID,
            "EHIC _sd does not commit to exactly the issued claim set")

        val claims = SdJwtEngine.disclosures(payload, parts.subList(1, parts.lastIndex), budget)
        requireRule(claims.keys.all { it in ExtendedCredentialProfile.EHIC_CLAIMS } && claims.keys == requested,
            FindingDimension.POLICY, FindingCode.WRONG_PROFILE, ValidationObservation.POLICY_INVALID,
            "disclosed EHIC claims differ from the requested allowlisted set")
        claims.forEach { (name, value) -> validateClaim(name, value) }
        SdJwtEngine.holderBinding(payload, text, parts.last(), request.expectedAudience, request.expectedNonce,
            request.trustedNow)

        val status = payload.obj("status")
        status.exact("status_list")
        val reference = status.obj("status_list")
        reference.exact("idx", "uri")
        val index = reference.integer("idx")
        requireRule(index in 0 until STATUS_ENTRIES, FindingDimension.STATUS, FindingCode.STATUS_INVALID,
            ValidationObservation.STATUS_INVALID, "EHIC status index outside list")
        ExtendedStatusEngine.validate(request.statusListJwt, admitted.status, reference.string("uri"), index.toInt(),
            request.context.profileId, request.trustedNow, budget)
        return successFindings("EHIC SD-JWT VC issuer x5c/signature, claim allowlist, disclosures, KB-JWT and token status")
    }

    private fun validateClaim(name: String, value: JsonValue) {
        val valid = when {
            name in dateClaims -> (value as? JsonString)?.value?.let { date ->
                date.matches(Regex("^[0-9]{4}-[0-9]{2}-[0-9]{2}$")) && runCatching { LocalDate.parse(date) }.isSuccess
            } == true
            name == "issuing_country" ->
                (value as? JsonString)?.value?.matches(Regex("^[A-Z]{2}$")) == true
            name == "issuing_authority" -> (value as? JsonObject)?.let { authority ->
                authority.members.keys == setOf("id", "name") && authority.members.values.all {
                    (it as? JsonString)?.value?.isNotBlank() == true
                }
            } == true
            else -> (value as? JsonString)?.value?.isNotBlank() == true
        }
        requireRule(valid, FindingDimension.POLICY, FindingCode.WRONG_PROFILE, ValidationObservation.POLICY_INVALID,
            "EHIC claim $name has an invalid value")
    }
}

internal const val STATUS_ENTRIES = 16_384

/** Token Status List JWT verification against a server-pinned status root (draft-ietf-oauth-status-list). */
internal object ExtendedStatusEngine {
    private val required = setOf("exp", "iat", "iss", "status_list", "sub")
    private val optional = setOf("profile_id", "run_id", "ttl")
    private const val HARD_MAX_AGE_SECONDS = 2_678_400L

    fun validate(
        compact: ByteArray,
        trust: ExtendedStatusTrust,
        uri: String,
        index: Int,
        profileId: String,
        now: Instant,
        budget: Budget,
    ) {
        budget.check()
        requireRule(uri.startsWith("https://") && uri.length <= 2_048 &&
            (trust.statusUriPrefix == null || uri.startsWith(trust.statusUriPrefix)), FindingDimension.STATUS,
            FindingCode.STATUS_INVALID, ValidationObservation.STATUS_INVALID,
            "status reference URI is outside the configured status origin")
        requireRule(index in 0 until STATUS_ENTRIES, FindingDimension.STATUS, FindingCode.STATUS_INVALID,
            ValidationObservation.STATUS_INVALID, "status index outside list")
        requireRule(compact.isNotEmpty(), FindingDimension.STATUS, FindingCode.STATUS_UNKNOWN,
            ValidationObservation.STATUS_UNKNOWN, "signed status list evidence is unavailable")
        val jws = decodeJws(compact)
        jws.header.exact("alg", "kid", "typ", "x5c")
        requireRule(jws.header.string("alg") == "ES256", FindingDimension.SIGNATURE, FindingCode.WRONG_ALGORITHM,
            ValidationObservation.SIGNATURE_INVALID, "status list requires ES256")
        requireRule(jws.header.string("typ") == "statuslist+jwt", FindingDimension.POLICY, FindingCode.WRONG_TYPE,
            ValidationObservation.POLICY_INVALID, "status list typ mismatch")
        val root = parseCertificate(trust.statusRootDer)
        val leaf = x5c(jws.header, root, now, exactlyOne = true).single()
        requireRule(leaf.keyUsage?.getOrNull(0) == true, FindingDimension.CHAIN, FindingCode.WRONG_CERTIFICATE_PROFILE,
            ValidationObservation.CHAIN_INVALID, "status signer leaf must carry digitalSignature")
        requireRule(trust.signerSpkiSha256.isEmpty() || spkiPin(leaf.publicKey.encoded) in trust.signerSpkiSha256,
            FindingDimension.CHAIN, FindingCode.WRONG_KEY, ValidationObservation.CHAIN_INVALID,
            "status signer SPKI is outside the configured pins")
        val kid = jws.header.string("kid")
        val logical = kid.substringBeforeLast('.', "")
        requireRule(kid == "$logical.${Encoding.b64Url(Digests.sha256(leaf.publicKey.encoded))}" &&
            ExtendedStatusTrust.LOGICAL_ID.matches(logical) &&
            (trust.expectedSignerLogicalId == null || logical == trust.expectedSignerLogicalId),
            FindingDimension.SIGNATURE, FindingCode.WRONG_KEY_ID, ValidationObservation.SIGNATURE_INVALID,
            "status signer key-version ID does not match the x5c leaf SPKI")
        verifyEs256(jws, leaf.publicKey)

        val payload = jws.payload
        requireRule(payload.members.keys.containsAll(required) && (required + optional).containsAll(payload.members.keys),
            FindingDimension.SYNTAX, FindingCode.HEADER_NOT_EXACT, ValidationObservation.SYNTAX_INVALID,
            "status list claims are not within the exact profile")
        val issuer = payload.string("iss")
        requireRule(issuer.isNotBlank() && (trust.expectedIssuer == null || issuer == trust.expectedIssuer),
            FindingDimension.BINDING, FindingCode.BINDING_FAILED, ValidationObservation.BINDING_INVALID,
            "status list issuer mismatch")
        requireRule(payload.string("sub") == uri, FindingDimension.BINDING, FindingCode.BINDING_FAILED,
            ValidationObservation.BINDING_INVALID, "status list subject does not match the credential reference")
        if ("profile_id" in payload.members) {
            requireRule(payload.string("profile_id") == profileId, FindingDimension.BINDING, FindingCode.BINDING_FAILED,
                ValidationObservation.BINDING_INVALID, "status list profile mismatch")
        }
        if ("run_id" in payload.members) {
            requireRule(payload.string("run_id").isNotBlank(), FindingDimension.BINDING, FindingCode.BINDING_FAILED,
                ValidationObservation.BINDING_INVALID, "status list run ID is blank")
        }
        val issuedAt = epoch(payload.integer("iat"), "status iat")
        val expiresAt = epoch(payload.integer("exp"), "status exp")
        val lifetime = expiresAt.epochSecond - issuedAt.epochSecond
        requireRule(lifetime in 1..HARD_MAX_AGE_SECONDS, FindingDimension.POLICY, FindingCode.STATUS_LIST_PROFILE,
            ValidationObservation.POLICY_INVALID, "status list lifetime exceeds the 31-day hard bound")
        if ("ttl" in payload.members) {
            requireRule(payload.integer("ttl") in 1..lifetime, FindingDimension.POLICY, FindingCode.STATUS_LIST_PROFILE,
                ValidationObservation.POLICY_INVALID, "status list ttl invalid")
        }
        requireRule(!now.isBefore(issuedAt) && now.isBefore(expiresAt), FindingDimension.TIME, FindingCode.EXPIRED,
            ValidationObservation.TIME_INVALID, "status list expired or not yet valid")
        val statusList = payload.obj("status_list")
        val bits = statusList.integer("bits")
        requireRule((bits == 1L || bits == 2L) && (trust.expectedBits == null || bits == trust.expectedBits.toLong()),
            FindingDimension.STATUS, FindingCode.STATUS_LIST_PROFILE, ValidationObservation.STATUS_INVALID,
            "status bit width mismatch")
        val values = inflateStatus(statusList.string("lst"), bits.toInt())
        when (values[index]) {
            0 -> Unit
            1 -> refuse(FindingDimension.STATUS, FindingCode.REVOKED, ValidationObservation.REVOKED,
                "status entry is INVALID")
            2 -> refuse(FindingDimension.STATUS, FindingCode.STATUS_SUSPENDED, ValidationObservation.STATUS_INVALID,
                "status entry is SUSPENDED")
            else -> refuse(FindingDimension.STATUS, FindingCode.STATUS_INVALID, ValidationObservation.STATUS_INVALID,
                "status entry is reserved")
        }
    }
}
