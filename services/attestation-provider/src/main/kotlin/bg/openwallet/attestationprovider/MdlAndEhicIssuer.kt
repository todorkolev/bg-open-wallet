package bg.openwallet.attestationprovider

import COSE.AlgorithmID
import COSE.Attribute
import COSE.CoseException
import COSE.HeaderKeys
import COSE.Message
import COSE.OneKey
import COSE.Sign1Message
import com.upokecenter.cbor.CBOREncodeOptions
import com.upokecenter.cbor.CBORException
import com.upokecenter.cbor.CBORObject
import com.upokecenter.cbor.CBORType
import tools.jackson.databind.JsonNode
import tools.jackson.databind.node.ObjectNode
import tools.jackson.databind.node.StringNode
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.security.GeneralSecurityException
import java.security.KeyPair
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CRLException
import java.security.cert.CertPathValidator
import java.security.cert.CertificateException
import java.security.cert.CertificateExpiredException
import java.security.cert.CertificateFactory
import java.security.cert.CertificateNotYetValidException
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509CRL
import java.security.cert.X509Certificate
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneOffset
import java.time.temporal.ChronoUnit
import java.util.Base64
import java.util.Date

const val MDL_DOC_TYPE = "org.iso.18013.5.1.mDL"
const val MDL_NAMESPACE = "org.iso.18013.5.1"
const val MDL_DS_EKU_OID = "1.0.18013.5.1.2"
const val EHIC_VCT = "eu.europa.ec.eudi.ehic.1"
const val EHIC_SD_JWT_TYP = "dc+sd-jwt"
const val DEFAULT_ATTESTATION_ISSUER_ID = "https://attest.bg-open-wallet.test"
const val DEFAULT_STATUS_BASE_URI = "https://status.bg-open-wallet.test"

val VALID_BG_EU_VEHICLE_CATEGORIES: Set<String> = setOf(
    "AM", "A1", "A2", "A",
    "B1", "B", "BE",
    "C1", "C1E", "C", "CE",
    "D1", "D1E", "D", "DE",
    "Tkt", "Ttm",
)

enum class ExtendedSignerPurpose {
    MDL,
    EHIC,
}

/**
 * Dedicated purpose-scoped document signer material for mDL (ISO 18013-5 DS EKU 1.0.18013.5.1.2)
 * or EHIC issuance. Enforces teardown deadline, IACA chain validation, and live CRL verification
 * before every signing operation.
 */
class ExtendedDocumentSignerMaterial(
    val purpose: ExtendedSignerPurpose,
    val keyPair: KeyPair,
    documentSignerDer: ByteArray,
    iacaDer: ByteArray,
    crlDer: ByteArray,
    val teardown: Instant,
) {
    private val signerBytes = documentSignerDer.copyOf()
    private val iacaBytes = iacaDer.copyOf()
    private val crlBytes = crlDer.copyOf()

    fun signerDer(): ByteArray = signerBytes.copyOf()
    fun signer(): X509Certificate =
        CertificateFactory.getInstance("X.509").generateCertificate(signerBytes.copyOf().inputStream()) as X509Certificate

    fun iaca(): X509Certificate =
        CertificateFactory.getInstance("X.509").generateCertificate(iacaBytes.copyOf().inputStream()) as X509Certificate

    fun crl(): X509CRL =
        CertificateFactory.getInstance("X.509").generateCRL(crlBytes.copyOf().inputStream()) as X509CRL

    fun validateAt(now: Instant): X509Certificate {
        if (!now.isBefore(teardown)) {
            throw ProtocolFailure(FailureReason.EXPIRED)
        }
        try {
            val signer = signer()
            val iaca = iaca()
            val crl = crl()
            val date = Date.from(now)
            iaca.checkValidity(date)
            signer.checkValidity(date)
            if (iaca.basicConstraints < 0 || signer.basicConstraints >= 0 || signer.keyUsage?.getOrNull(0) != true) {
                throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
            }
            if (purpose == ExtendedSignerPurpose.MDL) {
                if (signer.extendedKeyUsage?.contains(MDL_DS_EKU_OID) != true) {
                    throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
                }
            }
            val certPath = CertificateFactory.getInstance("X.509").generateCertPath(listOf(signer))
            val pkixParams = PKIXParameters(setOf(TrustAnchor(iaca, null))).apply {
                isRevocationEnabled = false
                this.date = date
            }
            CertPathValidator.getInstance("PKIX").validate(certPath, pkixParams)

            crl.verify(iaca.publicKey)
            if (crl.issuerX500Principal != iaca.subjectX500Principal ||
                crl.thisUpdate == null || crl.thisUpdate.toInstant().isAfter(now) ||
                crl.nextUpdate == null || !crl.nextUpdate.toInstant().isAfter(now) ||
                crl.isRevoked(signer)
            ) {
                throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
            }

            requireP256PublicKey(keyPair.public, FailureReason.SIGNER_UNAVAILABLE)
            requireP256PublicKey(signer.publicKey, FailureReason.SIGNER_UNAVAILABLE)
            if (!keyPair.public.encoded.contentEquals(signer.publicKey.encoded)) {
                throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
            }
            val probe = "BGOW_EXTENDED_SIGNER_BINDING_V1:${purpose.name}".toByteArray(StandardCharsets.US_ASCII)
            val sig = Signature.getInstance("SHA256withECDSAinP1363Format").run {
                initSign(keyPair.private)
                update(probe)
                sign()
            }
            val ok = Signature.getInstance("SHA256withECDSAinP1363Format").run {
                initVerify(signer.publicKey)
                update(probe)
                verify(sig)
            }
            if (!ok) throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
            return signer
        } catch (failure: ProtocolFailure) {
            throw failure
        } catch (_: CertificateException) {
            throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
        } catch (_: CRLException) {
            throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
        } catch (_: GeneralSecurityException) {
            throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
        }
    }
}

/**
 * Authoritative server-side source for resolving mDL and EHIC records bound to an authenticated
 * OpenID4VCI subject/authorization grant. Caller-supplied claim payloads are never trusted.
 */
interface AuthoritativeExtendedRecordProvider {
    fun resolveMdlRecord(subject: String, accessTokenJti: String, runId: String): MdlSourceRecord?
    fun resolveEhicRecord(subject: String, accessTokenJti: String, runId: String): EhicSourceRecord?
}

internal object UnavailableAuthoritativeExtendedRecordProvider : AuthoritativeExtendedRecordProvider {
    override fun resolveMdlRecord(subject: String, accessTokenJti: String, runId: String): MdlSourceRecord? = null
    override fun resolveEhicRecord(subject: String, accessTokenJti: String, runId: String): EhicSourceRecord? = null
}

data class DrivingPrivilegeRecord(
    val vehicleCategoryCode: String,
    val issueDate: LocalDate,
    val expiryDate: LocalDate,
    val codes: List<String> = emptyList(),
) {
    init {
        require(vehicleCategoryCode in VALID_BG_EU_VEHICLE_CATEGORIES) {
            "unsupported Bulgarian/EU vehicle category code: $vehicleCategoryCode"
        }
        require(!expiryDate.isBefore(issueDate)) {
            "driving privilege expiryDate must not precede issueDate"
        }
        require(codes.all { it.isNotBlank() }) {
            "driving privilege codes must be non-blank"
        }
    }
}

class MdlSourceRecord(
    val familyName: String,
    val givenName: String,
    val birthDate: LocalDate,
    val issueDate: LocalDate,
    val expiryDate: LocalDate,
    val issuingCountry: String = "BG",
    val issuingAuthority: String = "МВР / MVR",
    val documentNumber: String,
    val drivingPrivileges: List<DrivingPrivilegeRecord>,
    val unDistinguishingSign: String = "BG",
    portrait: ByteArray,
) {
    private val portraitBytes = portrait.copyOf()
    val portrait: ByteArray get() = portraitBytes.copyOf()

    init {
        require(familyName.isNotBlank()) { "familyName must not be blank" }
        require(givenName.isNotBlank()) { "givenName must not be blank" }
        require(issuingCountry.matches(Regex("^[A-Z]{2}$"))) { "issuingCountry must be ISO 3166-1 alpha-2" }
        require(issuingAuthority.isNotBlank()) { "issuingAuthority must not be blank" }
        require(documentNumber.isNotBlank()) { "documentNumber must not be blank" }
        require(unDistinguishingSign.isNotBlank()) { "unDistinguishingSign must not be blank" }
        require(birthDate.isBefore(issueDate)) { "birthDate must precede issueDate" }
        require(!expiryDate.isBefore(issueDate)) { "expiryDate must not precede issueDate" }
        require(drivingPrivileges.isNotEmpty()) { "at least one driving privilege is required" }
        require(drivingPrivileges.map { it.vehicleCategoryCode }.distinct().size == drivingPrivileges.size) {
            "duplicate vehicle category codes are not permitted"
        }
        require(portraitBytes.isNotEmpty()) { "ISO 18013-5 mandatory portrait must not be empty" }
    }

    fun copy(
        familyName: String = this.familyName,
        givenName: String = this.givenName,
        birthDate: LocalDate = this.birthDate,
        issueDate: LocalDate = this.issueDate,
        expiryDate: LocalDate = this.expiryDate,
        issuingCountry: String = this.issuingCountry,
        issuingAuthority: String = this.issuingAuthority,
        documentNumber: String = this.documentNumber,
        drivingPrivileges: List<DrivingPrivilegeRecord> = this.drivingPrivileges,
        unDistinguishingSign: String = this.unDistinguishingSign,
        portrait: ByteArray = this.portrait,
    ): MdlSourceRecord = MdlSourceRecord(
        familyName = familyName,
        givenName = givenName,
        birthDate = birthDate,
        issueDate = issueDate,
        expiryDate = expiryDate,
        issuingCountry = issuingCountry,
        issuingAuthority = issuingAuthority,
        documentNumber = documentNumber,
        drivingPrivileges = drivingPrivileges.toList(),
        unDistinguishingSign = unDistinguishingSign,
        portrait = portrait.copyOf(),
    )

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is MdlSourceRecord) return false
        return familyName == other.familyName &&
            givenName == other.givenName &&
            birthDate == other.birthDate &&
            issueDate == other.issueDate &&
            expiryDate == other.expiryDate &&
            issuingCountry == other.issuingCountry &&
            issuingAuthority == other.issuingAuthority &&
            documentNumber == other.documentNumber &&
            drivingPrivileges == other.drivingPrivileges &&
            unDistinguishingSign == other.unDistinguishingSign &&
            portraitBytes.contentEquals(other.portraitBytes)
    }

    override fun hashCode(): Int {
        var result = familyName.hashCode()
        result = 31 * result + givenName.hashCode()
        result = 31 * result + birthDate.hashCode()
        result = 31 * result + issueDate.hashCode()
        result = 31 * result + expiryDate.hashCode()
        result = 31 * result + issuingCountry.hashCode()
        result = 31 * result + issuingAuthority.hashCode()
        result = 31 * result + documentNumber.hashCode()
        result = 31 * result + drivingPrivileges.hashCode()
        result = 31 * result + unDistinguishingSign.hashCode()
        result = 31 * result + portraitBytes.contentHashCode()
        return result
    }
}

data class EhicSourceRecord(
    val personalAdministrativeNumber: String,
    val issuingCountry: String = "BG",
    val issuingAuthorityName: String = "НЗОК / NHIF",
    val issuingAuthorityId: String = "BG-NHIF",
    val documentNumber: String,
    val dateOfIssuance: LocalDate,
    val dateOfExpiry: LocalDate,
) {
    init {
        require(personalAdministrativeNumber.isNotBlank()) { "personalAdministrativeNumber must not be blank" }
        require(issuingCountry.matches(Regex("^[A-Z]{2}$"))) { "issuingCountry must be ISO 3166-1 alpha-2" }
        require(issuingAuthorityName.isNotBlank()) { "issuingAuthorityName must not be blank" }
        require(issuingAuthorityId.isNotBlank()) { "issuingAuthorityId must not be blank" }
        require(documentNumber.isNotBlank()) { "documentNumber must not be blank" }
        require(!dateOfExpiry.isBefore(dateOfIssuance)) { "dateOfExpiry must not precede dateOfIssuance" }
    }
}

data class VerifiedMdlMdoc(
    val docType: String,
    val claims: Map<String, Any>,
    val holderDeviceKey: PublicJwk,
    val statusUri: String,
    val statusIndex: Int,
    val validFrom: Instant,
    val validUntil: Instant,
    val issuerSubject: String,
)

data class VerifiedEhicSdJwt(
    val vct: String,
    val issuer: String,
    val holderDeviceKey: PublicJwk,
    val statusUri: String,
    val statusIndex: Int,
    val issuedAt: Instant,
    val expiresAt: Instant,
    val disclosedClaims: Map<String, Any>,
)

data class KeyAttestationsRequiredMetadata(
    val keyStorage: List<String>,
    val userAuthentication: List<String>,
)

data class ProofTypeMetadata(
    val proofSigningAlgValuesSupported: List<String>,
    val keyAttestationsRequired: KeyAttestationsRequiredMetadata,
)

data class OpenId4VciCredentialConfiguration(
    val configurationId: String,
    val format: String,
    val scope: String,
    val docType: String? = null,
    val vct: String? = null,
    val cryptographicBindingMethodsSupported: List<String>,
    val credentialSigningAlgValuesSupported: List<Any>,
    val proofTypesSupported: Map<String, ProofTypeMetadata>,
) {
    fun toJsonObject(): ObjectNode {
        val node = JSON.createObjectNode()
            .put("format", format)
            .put("scope", scope)
        docType?.let { node.put("doctype", it) }
        vct?.let { node.put("vct", it) }
        node.set("cryptographic_binding_methods_supported", JSON.createArrayNode().also { arr ->
            cryptographicBindingMethodsSupported.forEach(arr::add)
        })
        node.set("credential_signing_alg_values_supported", JSON.createArrayNode().also { arr ->
            credentialSigningAlgValuesSupported.forEach { alg ->
                when (alg) {
                    is Int -> arr.add(alg)
                    is Long -> arr.add(alg)
                    is String -> arr.add(alg)
                    else -> throw IllegalArgumentException("Unsupported signing algorithm value: $alg")
                }
            }
        })
        val proofsNode = JSON.createObjectNode()
        proofTypesSupported.entries.sortedBy { it.key }.forEach { (proofType, meta) ->
            val proofObj = JSON.createObjectNode()
            proofObj.set("proof_signing_alg_values_supported", JSON.createArrayNode().also { arr ->
                meta.proofSigningAlgValuesSupported.forEach(arr::add)
            })
            val kaReq = JSON.createObjectNode()
            kaReq.set("key_storage", JSON.createArrayNode().also { arr ->
                meta.keyAttestationsRequired.keyStorage.forEach(arr::add)
            })
            kaReq.set("user_authentication", JSON.createArrayNode().also { arr ->
                meta.keyAttestationsRequired.userAuthentication.forEach(arr::add)
            })
            proofObj.set("key_attestations_required", kaReq)
            proofsNode.set(proofType, proofObj)
        }
        node.set("proof_types_supported", proofsNode)
        return node
    }
}

/**
 * Backend OpenID4VCI issuer and verifier for Bulgarian mDL (ISO 18013-5 mDoc)
 * and Bulgarian EHIC (SD-JWT VC).
 */
object MdlAndEhicIssuer {
    private const val X5CHAIN_HEADER_LABEL = 33
    private const val MSO_VERSION = "1.0"
    private const val MSO_DIGEST_ALGORITHM = "SHA-256"
    private const val ITEM_RANDOM_BYTES = 32
    private const val SD_JWT_SALT_BYTES = 16

    private val RESERVED_SD_JWT_CLAIMS = setOf(
        "_sd", "_sd_alg", "iss", "iat", "nbf", "exp", "vct", "cnf", "status", "...",
    )

    private val REQUIRED_MDL_ELEMENTS = setOf(
        "family_name",
        "given_name",
        "birth_date",
        "issue_date",
        "expiry_date",
        "issuing_country",
        "issuing_authority",
        "document_number",
        "portrait",
        "driving_privileges",
        "un_distinguishing_sign",
    )

    fun issueMdlMdoc(
        record: MdlSourceRecord,
        holderDeviceKey: PublicJwk,
        statusRef: StatusReference,
        issuedAt: Instant,
        issuerKey: KeyPair,
        issuerCert: X509Certificate,
        random: SecureRandom = SecureRandom(),
    ): ExactBytes {
        if (statusRef.index < 0 || statusRef.uri.isBlank()) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
        validateIssuerSigningMaterial(issuerKey, issuerCert, issuedAt, requiredEkuOid = MDL_DS_EKU_OID)
        holderDeviceKey.publicKey(FailureReason.WRONG_KEY)

        val issuedSec = issuedAt.truncatedTo(ChronoUnit.SECONDS)
        val recordExpiryInstant = record.expiryDate.atTime(23, 59, 59).toInstant(ZoneOffset.UTC)
        val validUntil = listOf(
            recordExpiryInstant,
            issuerCert.notAfter.toInstant(),
            statusRef.validUntil,
        ).minOrNull()?.truncatedTo(ChronoUnit.SECONDS) ?: throw ProtocolFailure(FailureReason.EXPIRED)
        if (!validUntil.isAfter(issuedSec)) {
            throw ProtocolFailure(FailureReason.EXPIRED)
        }

        val elements = linkedMapOf<String, CBORObject>(
            "birth_date" to CBORObject.FromObjectAndTag(record.birthDate.toString(), 1004),
            "document_number" to CBORObject.FromObject(record.documentNumber),
            "driving_privileges" to encodeDrivingPrivileges(record.drivingPrivileges),
            "expiry_date" to CBORObject.FromObjectAndTag(record.expiryDate.toString(), 1004),
            "family_name" to CBORObject.FromObject(record.familyName),
            "given_name" to CBORObject.FromObject(record.givenName),
            "issue_date" to CBORObject.FromObjectAndTag(record.issueDate.toString(), 1004),
            "issuing_authority" to CBORObject.FromObject(record.issuingAuthority),
            "issuing_country" to CBORObject.FromObject(record.issuingCountry),
            "portrait" to CBORObject.FromObject(record.portrait),
            "un_distinguishing_sign" to CBORObject.FromObject(record.unDistinguishingSign),
        )

        val items = CBORObject.NewArray()
        val valueDigests = CBORObject.NewMap()
        elements.entries.forEachIndexed { digestId, (identifier, value) ->
            val randomBytes = ByteArray(ITEM_RANDOM_BYTES).also(random::nextBytes)
            val item = CBORObject.NewMap()
                .Add("digestID", digestId)
                .Add("random", randomBytes)
                .Add("elementIdentifier", identifier)
                .Add("elementValue", value)
            val taggedItemBytes = CBORObject.FromObjectAndTag(item.EncodeToBytes(), 24).EncodeToBytes()
            items.Add(CBORObject.DecodeFromBytes(taggedItemBytes))
            valueDigests.Add(digestId, sha256(taggedItemBytes))
        }

        val deviceKey = CBORObject.NewMap()
            .Add(1, 2) // kty: EC2
            .Add(-1, 1) // crv: P-256
            .Add(-2, decodeBase64Url(holderDeviceKey.x))
            .Add(-3, decodeBase64Url(holderDeviceKey.y))
        val validityInfo = CBORObject.NewMap()
            .Add("signed", CBORObject.FromObjectAndTag(issuedSec.toString(), 0))
            .Add("validFrom", CBORObject.FromObjectAndTag(issuedSec.toString(), 0))
            .Add("validUntil", CBORObject.FromObjectAndTag(validUntil.toString(), 0))
        val statusMap = CBORObject.NewMap().Add(
            "status_list",
            CBORObject.NewMap().Add("idx", statusRef.index).Add("uri", statusRef.uri),
        )
        val mso = CBORObject.NewMap()
            .Add("version", MSO_VERSION)
            .Add("digestAlgorithm", MSO_DIGEST_ALGORITHM)
            .Add("valueDigests", CBORObject.NewMap().Add(MDL_NAMESPACE, valueDigests))
            .Add("deviceKeyInfo", CBORObject.NewMap().Add("deviceKey", deviceKey))
            .Add("docType", MDL_DOC_TYPE)
            .Add("validityInfo", validityInfo)
            .Add("status", statusMap)

        val taggedMsoBytes = CBORObject.FromObjectAndTag(mso.EncodeToBytes(), 24).EncodeToBytes()
        val sign1 = Sign1Message(true, true)
        sign1.addAttribute(HeaderKeys.Algorithm, AlgorithmID.ECDSA_256.AsCBOR(), Attribute.PROTECTED)
        sign1.addAttribute(
            CBORObject.FromObject(X5CHAIN_HEADER_LABEL),
            CBORObject.FromObject(issuerCert.encoded),
            Attribute.UNPROTECTED,
        )
        sign1.SetContent(taggedMsoBytes.copyOf())
        sign1.sign(OneKey(issuerKey.public, issuerKey.private))

        val issuerSigned = CBORObject.NewMap()
            .Add("nameSpaces", CBORObject.NewMap().Add(MDL_NAMESPACE, items))
            .Add("issuerAuth", sign1.EncodeToCBORObject())
        return ExactBytes(issuerSigned.EncodeToBytes(CBOREncodeOptions.Default))
    }

    fun verifyMdlMdoc(
        encoded: ExactBytes,
        issuerRootCert: X509Certificate,
        now: Instant,
    ): VerifiedMdlMdoc {
        val issuerSigned = try {
            CBORObject.DecodeFromBytes(encoded.bytes())
        } catch (_: CBORException) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
        if (issuerSigned.type != CBORType.Map ||
            !issuerSigned.ContainsKey("nameSpaces") ||
            !issuerSigned.ContainsKey("issuerAuth")
        ) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }

        val sign1 = try {
            Message.DecodeFromBytes(issuerSigned["issuerAuth"].EncodeToBytes()) as? Sign1Message
        } catch (_: CoseException) {
            null
        } catch (_: CBORException) {
            null
        } ?: throw ProtocolFailure(FailureReason.WRONG_BODY)

        val algAttr = sign1.findAttribute(HeaderKeys.Algorithm, Attribute.PROTECTED)
        if (algAttr == null || algAttr != AlgorithmID.ECDSA_256.AsCBOR()) {
            throw ProtocolFailure(FailureReason.WRONG_HEADER)
        }

        val x5chainObj = sign1.findAttribute(CBORObject.FromObject(X5CHAIN_HEADER_LABEL))
            ?: throw ProtocolFailure(FailureReason.WRONG_HEADER)
        val certChain = parseX5ChainCbor(x5chainObj)
        val leafCert = verifyCertificateChain(certChain, issuerRootCert, now, expectedEkuOid = MDL_DS_EKU_OID)
        val leafPublicKey = requireP256PublicKey(leafCert.publicKey, FailureReason.WRONG_KEY)

        val validSignature = try {
            sign1.validate(OneKey(leafPublicKey, null))
        } catch (_: CoseException) {
            false
        }
        if (!validSignature) {
            throw ProtocolFailure(FailureReason.WRONG_KEY)
        }

        val msoTag = try {
            CBORObject.DecodeFromBytes(sign1.GetContent())
        } catch (_: CBORException) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
        if (!msoTag.HasMostOuterTag(24) || msoTag.type != CBORType.ByteString) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
        val mso = try {
            CBORObject.DecodeFromBytes(msoTag.GetByteString())
        } catch (_: CBORException) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
        if (mso.type != CBORType.Map) throw ProtocolFailure(FailureReason.WRONG_BODY)

        val version = mso["version"]?.takeIf { it.type == CBORType.TextString }?.AsString()
            ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        val digestAlg = mso["digestAlgorithm"]?.takeIf { it.type == CBORType.TextString }?.AsString()
            ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        val docType = mso["docType"]?.takeIf { it.type == CBORType.TextString }?.AsString()
            ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        if (version != MSO_VERSION || digestAlg != MSO_DIGEST_ALGORITHM || docType != MDL_DOC_TYPE) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }

        val validityInfo = mso["validityInfo"]?.takeIf { it.type == CBORType.Map }
            ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        parseTaggedInstant(validityInfo["signed"])
        val validFrom = parseTaggedInstant(validityInfo["validFrom"])
        val validUntil = parseTaggedInstant(validityInfo["validUntil"])
        if (now.isBefore(validFrom)) throw ProtocolFailure(FailureReason.WRONG_TIME)
        if (!now.isBefore(validUntil)) throw ProtocolFailure(FailureReason.EXPIRED)

        val deviceKey = mso["deviceKeyInfo"]?.get("deviceKey")?.takeIf { it.type == CBORType.Map }
            ?: throw ProtocolFailure(FailureReason.WRONG_KEY)
        val kty = requireCborInt32(deviceKey[1], FailureReason.WRONG_KEY)
        val crv = requireCborInt32(deviceKey[-1], FailureReason.WRONG_KEY)
        if (kty != 2 || crv != 1) {
            throw ProtocolFailure(FailureReason.WRONG_KEY)
        }
        val xBytes = deviceKey[-2]?.takeIf { it.type == CBORType.ByteString }?.GetByteString()
            ?: throw ProtocolFailure(FailureReason.WRONG_KEY)
        val yBytes = deviceKey[-3]?.takeIf { it.type == CBORType.ByteString }?.GetByteString()
            ?: throw ProtocolFailure(FailureReason.WRONG_KEY)
        val holderKey = try {
            PublicJwk("P-256", "EC", B64.encodeToString(xBytes), B64.encodeToString(yBytes)).also {
                it.publicKey(FailureReason.WRONG_KEY)
            }
        } catch (_: IllegalArgumentException) {
            throw ProtocolFailure(FailureReason.WRONG_KEY)
        }

        val statusList = mso["status"]?.get("status_list")?.takeIf { it.type == CBORType.Map }
            ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        val statusUri = statusList["uri"]?.takeIf { it.type == CBORType.TextString }?.AsString()
            ?.takeIf(String::isNotBlank) ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        val statusIdx = requireCborInt32(statusList["idx"], FailureReason.WRONG_BODY)
        if (statusIdx < 0) throw ProtocolFailure(FailureReason.WRONG_BODY)

        val namespaceDigests = mso["valueDigests"]?.get(MDL_NAMESPACE)?.takeIf { it.type == CBORType.Map }
            ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        val namespaceItems = issuerSigned["nameSpaces"]?.get(MDL_NAMESPACE)?.takeIf { it.type == CBORType.Array }
            ?: throw ProtocolFailure(FailureReason.WRONG_BODY)

        val seenDigestIds = mutableSetOf<Int>()
        val claims = linkedMapOf<String, Any>()
        for (i in 0 until namespaceItems.size()) {
            val taggedItem = namespaceItems[i]
            if (!taggedItem.HasMostOuterTag(24) || taggedItem.type != CBORType.ByteString) {
                throw ProtocolFailure(FailureReason.WRONG_BODY)
            }
            val item = try {
                CBORObject.DecodeFromBytes(taggedItem.GetByteString())
            } catch (_: CBORException) {
                throw ProtocolFailure(FailureReason.WRONG_BODY)
            }
            if (item.type != CBORType.Map) throw ProtocolFailure(FailureReason.WRONG_BODY)
            val digestId = requireCborInt32(item["digestID"], FailureReason.WRONG_BODY)
            if (!seenDigestIds.add(digestId)) throw ProtocolFailure(FailureReason.WRONG_BODY)

            val randomBytes = item["random"]?.takeIf { it.type == CBORType.ByteString }?.GetByteString()
                ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
            if (randomBytes.size < 16) throw ProtocolFailure(FailureReason.WRONG_BODY)

            val expectedDigest = namespaceDigests[CBORObject.FromObject(digestId)]
                ?.takeIf { it.type == CBORType.ByteString }?.GetByteString()
                ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
            val computedDigest = sha256(taggedItem.EncodeToBytes())
            if (!MessageDigest.isEqual(expectedDigest, computedDigest)) {
                throw ProtocolFailure(FailureReason.WRONG_BODY)
            }

            val elementId = item["elementIdentifier"]?.takeIf { it.type == CBORType.TextString }?.AsString()
                ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
            if (elementId in claims) throw ProtocolFailure(FailureReason.WRONG_BODY)
            val elementValue = item["elementValue"] ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
            claims[elementId] = decodeCborClaimValue(elementId, elementValue)
        }

        if (!claims.keys.containsAll(REQUIRED_MDL_ELEMENTS)) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
        val portrait = claims["portrait"] as? ByteArray
        if (portrait == null || portrait.isEmpty()) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }

        return VerifiedMdlMdoc(
            docType = docType,
            claims = claims,
            holderDeviceKey = holderKey,
            statusUri = statusUri,
            statusIndex = statusIdx,
            validFrom = validFrom,
            validUntil = validUntil,
            issuerSubject = leafCert.subjectX500Principal.name,
        )
    }

    fun issueEhicSdJwt(
        record: EhicSourceRecord,
        holderDeviceKey: PublicJwk,
        statusRef: StatusReference,
        issuedAt: Instant,
        issuerKey: KeyPair,
        issuerCert: X509Certificate,
        issuerIdentifier: String = DEFAULT_ATTESTATION_ISSUER_ID,
        random: SecureRandom = SecureRandom(),
    ): String {
        if (statusRef.index < 0 || statusRef.uri.isBlank()) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
        validateIssuerSigningMaterial(issuerKey, issuerCert, issuedAt, requiredEkuOid = null)
        holderDeviceKey.publicKey(FailureReason.WRONG_KEY)
        if (issuerIdentifier.isBlank()) throw ProtocolFailure(FailureReason.WRONG_BODY)

        val recordExpiryInstant = record.dateOfExpiry.atTime(23, 59, 59).toInstant(ZoneOffset.UTC)
        val expiresAt = listOf(
            recordExpiryInstant,
            issuerCert.notAfter.toInstant(),
            statusRef.validUntil,
        ).minOrNull() ?: throw ProtocolFailure(FailureReason.EXPIRED)
        val issuedSec = issuedAt.truncatedTo(ChronoUnit.SECONDS)
        val expiresSec = expiresAt.truncatedTo(ChronoUnit.SECONDS)
        if (!expiresSec.isAfter(issuedSec)) {
            throw ProtocolFailure(FailureReason.EXPIRED)
        }

        val authorityObject = JSON.createObjectNode()
            .put("id", record.issuingAuthorityId)
            .put("name", record.issuingAuthorityName)

        val claimEntries = linkedMapOf<String, JsonNode>(
            "date_of_expiry" to JSON.valueToTree(record.dateOfExpiry.toString()),
            "date_of_issuance" to JSON.valueToTree(record.dateOfIssuance.toString()),
            "document_number" to JSON.valueToTree(record.documentNumber),
            "issuing_authority" to authorityObject,
            "issuing_country" to JSON.valueToTree(record.issuingCountry),
            "personal_administrative_number" to JSON.valueToTree(record.personalAdministrativeNumber),
        )

        val encodedDisclosures = mutableListOf<String>()
        val digests = mutableListOf<String>()
        claimEntries.forEach { (claimName, claimValue) ->
            val salt = B64.encodeToString(ByteArray(SD_JWT_SALT_BYTES).also(random::nextBytes))
            val disclosureArray = JSON.createArrayNode()
                .add(salt)
                .add(claimName)
                .add(claimValue)
            val encoded = B64.encodeToString(Jcs.encode(disclosureArray))
            encodedDisclosures.add(encoded)
            digests.add(sha256B64(encoded))
        }

        val sdArray = JSON.createArrayNode().also { arr -> digests.sorted().forEach(arr::add) }
        val payload = JSON.createObjectNode()
            .put("iss", issuerIdentifier)
            .put("vct", EHIC_VCT)
            .put("iat", issuedSec.epochSecond)
            .put("nbf", issuedSec.epochSecond)
            .put("exp", expiresSec.epochSecond)
            .put("_sd_alg", "sha-256")
        payload.set("_sd", sdArray)
        payload.set("cnf", JSON.createObjectNode().set("jwk", holderDeviceKey.node()))
        payload.set(
            "status",
            JSON.createObjectNode().set(
                "status_list",
                JSON.createObjectNode().put("idx", statusRef.index).put("uri", statusRef.uri),
            ),
        )

        val x5cArray = JSON.createArrayNode().add(Base64.getEncoder().encodeToString(issuerCert.encoded))
        val header = JSON.createObjectNode()
            .put("alg", "ES256")
            .put("typ", EHIC_SD_JWT_TYP)
        header.set("x5c", x5cArray)

        val compactJws = Jose.sign(header, payload, issuerKey)
        return "$compactJws~${encodedDisclosures.joinToString("~")}~"
    }

    fun verifyEhicSdJwt(
        sdJwt: String,
        issuerRootCert: X509Certificate,
        now: Instant,
    ): VerifiedEhicSdJwt {
        if (sdJwt.isBlank() || !sdJwt.endsWith("~")) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
        val parts = sdJwt.split('~')
        if (parts.size < 3 || parts.last().isNotEmpty()) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
        val compactJws = parts[0]
        val disclosures = parts.subList(1, parts.size - 1)
        if (disclosures.any { it.isEmpty() }) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }

        val jws = Jose.decode(compactJws)
        if (jws.header["typ"].requireText(FailureReason.WRONG_HEADER) != EHIC_SD_JWT_TYP ||
            jws.header["alg"].requireText(FailureReason.WRONG_HEADER) != "ES256"
        ) {
            throw ProtocolFailure(FailureReason.WRONG_HEADER)
        }

        val x5cNode = jws.header["x5c"]?.takeIf { it.isArray && it.size() >= 1 }
            ?: throw ProtocolFailure(FailureReason.WRONG_HEADER)
        val certFactory = CertificateFactory.getInstance("X.509")
        val certChain = (0 until x5cNode.size()).map { idx ->
            val der = try {
                Base64.getDecoder().decode(x5cNode[idx].requireText(FailureReason.WRONG_HEADER))
            } catch (_: IllegalArgumentException) {
                throw ProtocolFailure(FailureReason.WRONG_HEADER)
            }
            try {
                certFactory.generateCertificate(der.inputStream()) as X509Certificate
            } catch (_: CertificateException) {
                throw ProtocolFailure(FailureReason.WRONG_KEY)
            }
        }

        val leafCert = verifyCertificateChain(certChain, issuerRootCert, now, expectedEkuOid = null)
        Jose.verify(jws, leafCert.publicKey, FailureReason.WRONG_KEY)

        val vct = jws.payload["vct"].requireText(FailureReason.WRONG_BODY)
        if (vct != EHIC_VCT) throw ProtocolFailure(FailureReason.WRONG_BODY)
        val issuer = jws.payload["iss"].requireText(FailureReason.WRONG_BODY)
        if (issuer.isBlank()) throw ProtocolFailure(FailureReason.WRONG_BODY)
        if (jws.payload["_sd_alg"].requireText(FailureReason.WRONG_BODY) != "sha-256") {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }

        val iat = jws.payload["iat"].requireEpochInstant(FailureReason.WRONG_TIME)
        val nbf = jws.payload["nbf"]?.requireEpochInstant(FailureReason.WRONG_TIME) ?: iat
        val exp = jws.payload["exp"].requireEpochInstant(FailureReason.WRONG_TIME)
        if (now.isBefore(nbf)) throw ProtocolFailure(FailureReason.WRONG_TIME)
        if (!now.isBefore(exp)) throw ProtocolFailure(FailureReason.EXPIRED)

        val cnfJwkNode = jws.payload["cnf"]?.get("jwk")
            ?: throw ProtocolFailure(FailureReason.WRONG_KEY)
        val holderKey = PublicJwk.from(cnfJwkNode)

        val statusListNode = jws.payload["status"]?.get("status_list")
            ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        val statusUri = statusListNode["uri"].requireText(FailureReason.WRONG_BODY)
        if (statusUri.isBlank()) throw ProtocolFailure(FailureReason.WRONG_BODY)
        val statusIndex = statusListNode["idx"].requireInt(FailureReason.WRONG_BODY)
        if (statusIndex < 0) throw ProtocolFailure(FailureReason.WRONG_BODY)

        val sdNode = jws.payload["_sd"]?.takeIf { it.isArray && it.size() >= 1 }
            ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        val expectedDigests = (0 until sdNode.size()).map { sdNode[it].requireText(FailureReason.WRONG_BODY) }.toSet()
        val topLevelClaimNames = jws.payload.propertyNames().toSet()

        val seenDigests = mutableSetOf<String>()
        val disclosedClaims = linkedMapOf<String, Any>()
        for (encodedDisclosure in disclosures) {
            val computedDigest = sha256B64(encodedDisclosure)
            if (computedDigest !in expectedDigests || !seenDigests.add(computedDigest)) {
                throw ProtocolFailure(FailureReason.WRONG_BODY)
            }
            val decodedBytes = decodeBase64Url(encodedDisclosure)
            val disclosureNode = try {
                JSON.readTree(decodedBytes)
            } catch (_: Exception) {
                throw ProtocolFailure(FailureReason.WRONG_BODY)
            }
            if (!disclosureNode.isArray || disclosureNode.size() != 3) {
                throw ProtocolFailure(FailureReason.WRONG_BODY)
            }
            val salt = disclosureNode[0].requireText(FailureReason.WRONG_BODY)
            val claimName = disclosureNode[1].requireText(FailureReason.WRONG_BODY)
            if (salt.isBlank() ||
                claimName.isBlank() ||
                claimName in RESERVED_SD_JWT_CLAIMS ||
                claimName in topLevelClaimNames ||
                claimName in disclosedClaims
            ) {
                throw ProtocolFailure(FailureReason.WRONG_BODY)
            }
            disclosedClaims[claimName] = decodeJsonClaimValue(disclosureNode[2])
        }

        return VerifiedEhicSdJwt(
            vct = vct,
            issuer = issuer,
            holderDeviceKey = holderKey,
            statusUri = statusUri,
            statusIndex = statusIndex,
            issuedAt = iat,
            expiresAt = exp,
            disclosedClaims = disclosedClaims,
        )
    }

    fun supportedCredentialConfigurations(
        acceptedAssurances: List<String> = AttestationKeyAssurance.HIGH.acceptedWireValues(),
    ): Map<String, OpenId4VciCredentialConfiguration> {
        require(acceptedAssurances.isNotEmpty()) { "acceptedAssurances must not be empty" }
        val requiredAttestations = KeyAttestationsRequiredMetadata(
            keyStorage = acceptedAssurances.toList(),
            userAuthentication = acceptedAssurances.toList(),
        )
        val proofTypes = linkedMapOf(
            "attestation" to ProofTypeMetadata(
                proofSigningAlgValuesSupported = listOf("ES256"),
                keyAttestationsRequired = requiredAttestations,
            ),
            "jwt" to ProofTypeMetadata(
                proofSigningAlgValuesSupported = listOf("ES256"),
                keyAttestationsRequired = requiredAttestations,
            ),
        )
        return linkedMapOf(
            MDL_DOC_TYPE to OpenId4VciCredentialConfiguration(
                configurationId = MDL_DOC_TYPE,
                format = "mso_mdoc",
                scope = MDL_DOC_TYPE,
                docType = MDL_DOC_TYPE,
                vct = null,
                cryptographicBindingMethodsSupported = listOf("cose_key"),
                credentialSigningAlgValuesSupported = listOf(-7),
                proofTypesSupported = proofTypes,
            ),
            EHIC_VCT to OpenId4VciCredentialConfiguration(
                configurationId = EHIC_VCT,
                format = EHIC_SD_JWT_TYP,
                scope = EHIC_VCT,
                docType = null,
                vct = EHIC_VCT,
                cryptographicBindingMethodsSupported = listOf("jwk"),
                credentialSigningAlgValuesSupported = listOf("ES256"),
                proofTypesSupported = proofTypes,
            ),
        )
    }

    fun supportedCredentialConfigurationsJson(
        acceptedAssurances: List<String> = AttestationKeyAssurance.HIGH.acceptedWireValues(),
    ): ObjectNode {
        val root = JSON.createObjectNode()
        supportedCredentialConfigurations(acceptedAssurances).forEach { (id, config) ->
            root.set(id, config.toJsonObject())
        }
        return root
    }

    fun extendedCredentialConfigurationsMetadata(
        runId: String,
        issuerIdentifier: String = CanonicalAttestationProfile.issuer,
        acceptedAssurances: List<String> = AttestationKeyAssurance.HIGH.acceptedWireValues(),
    ): ObjectNode = JSON.createObjectNode()
        .put("credential_issuer", issuerIdentifier)
        .put("mdl_credential_endpoint", "$issuerIdentifier/openid4vci/$runId/mdl-credential")
        .put("ehic_credential_endpoint", "$issuerIdentifier/openid4vci/$runId/ehic-credential")
        .also { root ->
            root.set("credential_configurations_supported", supportedCredentialConfigurationsJson(acceptedAssurances))
        }

    /**
     * Parses an OpenID4VCI extended credential request body containing ONLY
     * `credential_configuration_id` and `proofs.jwt` (1 compact proof JWT).
     * Any caller-supplied identity record (`mdl_record`, `ehic_record`, `holder_public_key`, etc.)
     * is strictly rejected.
     */
    fun parseExtendedCredentialProofRequest(body: ByteArray, expectedConfigId: String): String {
        val root = parseStrictJsonObject(body)
        if (root.propertyNames().toSet() != setOf("credential_configuration_id", "proofs")) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
        val configId = (root["credential_configuration_id"] as? StringNode)?.asString()
            ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        if (configId != expectedConfigId) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
        val proofs = root["proofs"] as? ObjectNode ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        if (proofs.propertyNames().toSet() != setOf("jwt")) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
        val jwtArray = proofs["jwt"]?.takeIf { it.isArray && it.size() == 1 }
            ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        return (jwtArray[0] as? StringNode)?.asString()?.takeIf(String::isNotBlank)
            ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
    }

    private fun parseStrictJsonObject(body: ByteArray): ObjectNode {
        if (body.isEmpty()) throw ProtocolFailure(FailureReason.WRONG_BODY)
        try {
            StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(body.copyOf()))
        } catch (_: CharacterCodingException) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
        return try {
            JSON.readTree(body.copyOf()) as? ObjectNode
                ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        } catch (_: tools.jackson.core.JacksonException) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
    }

    private fun requireCborInt32(node: CBORObject?, reason: FailureReason): Int {
        if (node == null || node.type != CBORType.Integer || !node.CanValueFitInInt32()) {
            throw ProtocolFailure(reason)
        }
        return node.AsInt32()
    }

    private fun validateIssuerSigningMaterial(
        issuerKey: KeyPair,
        issuerCert: X509Certificate,
        now: Instant,
        requiredEkuOid: String?,
    ) {
        requireP256PublicKey(issuerKey.public, FailureReason.SIGNER_UNAVAILABLE)
        requireP256PublicKey(issuerCert.publicKey, FailureReason.SIGNER_UNAVAILABLE)
        if (!issuerKey.public.encoded.contentEquals(issuerCert.publicKey.encoded)) {
            throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
        }
        try {
            issuerCert.checkValidity(Date.from(now))
            if (issuerCert.basicConstraints >= 0 || issuerCert.keyUsage?.getOrNull(0) != true) {
                throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
            }
            if (requiredEkuOid != null && issuerCert.extendedKeyUsage?.contains(requiredEkuOid) != true) {
                throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
            }
            val probe = "BGOW_MDL_EHIC_SIGNER_BINDING_V1".toByteArray(Charsets.US_ASCII)
            val sig = Signature.getInstance("SHA256withECDSAinP1363Format").run {
                initSign(issuerKey.private)
                update(probe)
                sign()
            }
            val ok = Signature.getInstance("SHA256withECDSAinP1363Format").run {
                initVerify(issuerCert.publicKey)
                update(probe)
                verify(sig)
            }
            if (!ok) throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
        } catch (failure: ProtocolFailure) {
            throw failure
        } catch (_: CertificateException) {
            throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
        } catch (_: GeneralSecurityException) {
            throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
        }
    }

    private fun encodeDrivingPrivileges(privileges: List<DrivingPrivilegeRecord>): CBORObject {
        val array = CBORObject.NewArray()
        for (privilege in privileges) {
            val map = CBORObject.NewMap()
                .Add("vehicle_category_code", privilege.vehicleCategoryCode)
                .Add("issue_date", CBORObject.FromObjectAndTag(privilege.issueDate.toString(), 1004))
                .Add("expiry_date", CBORObject.FromObjectAndTag(privilege.expiryDate.toString(), 1004))
            if (privilege.codes.isNotEmpty()) {
                val codesArr = CBORObject.NewArray()
                privilege.codes.forEach { code ->
                    codesArr.Add(CBORObject.NewMap().Add("code", code))
                }
                map.Add("codes", codesArr)
            }
            array.Add(map)
        }
        return array
    }

    private fun parseX5ChainCbor(x5chain: CBORObject): List<X509Certificate> {
        val factory = CertificateFactory.getInstance("X.509")
        val derList = when (x5chain.type) {
            CBORType.ByteString -> listOf(x5chain.GetByteString())
            CBORType.Array -> (0 until x5chain.size()).map { idx ->
                val elem = x5chain[idx]
                if (elem.type != CBORType.ByteString) throw ProtocolFailure(FailureReason.WRONG_HEADER)
                elem.GetByteString()
            }
            else -> throw ProtocolFailure(FailureReason.WRONG_HEADER)
        }
        if (derList.isEmpty()) throw ProtocolFailure(FailureReason.WRONG_HEADER)
        return derList.map { der ->
            try {
                factory.generateCertificate(der.inputStream()) as X509Certificate
            } catch (_: CertificateException) {
                throw ProtocolFailure(FailureReason.WRONG_KEY)
            }
        }
    }

    private fun verifyCertificateChain(
        chain: List<X509Certificate>,
        issuerRootCert: X509Certificate,
        now: Instant,
        expectedEkuOid: String?,
    ): X509Certificate {
        if (chain.isEmpty()) throw ProtocolFailure(FailureReason.WRONG_KEY)
        val date = Date.from(now)
        try {
            issuerRootCert.checkValidity(date)
            chain.forEach { it.checkValidity(date) }
            val leaf = chain.first()
            if (issuerRootCert.basicConstraints < 0 || leaf.basicConstraints >= 0) {
                throw ProtocolFailure(FailureReason.WRONG_KEY)
            }
            if (leaf.keyUsage?.getOrNull(0) != true) {
                throw ProtocolFailure(FailureReason.WRONG_KEY)
            }
            if (leaf.hasUnsupportedCriticalExtension()) {
                throw ProtocolFailure(FailureReason.WRONG_KEY)
            }
            if (expectedEkuOid != null && leaf.extendedKeyUsage?.contains(expectedEkuOid) != true) {
                throw ProtocolFailure(FailureReason.WRONG_KEY)
            }

            // Strip trailing root if the caller included the exact pinned trust anchor.
            val pathCerts = if (chain.size > 1 && chain.last().encoded.contentEquals(issuerRootCert.encoded)) {
                chain.dropLast(1)
            } else {
                chain
            }
            val certFactory = CertificateFactory.getInstance("X.509")
            val certPath = certFactory.generateCertPath(pathCerts)
            val pkixParams = PKIXParameters(setOf(TrustAnchor(issuerRootCert, null))).apply {
                isRevocationEnabled = false
                this.date = date
            }
            CertPathValidator.getInstance("PKIX").validate(certPath, pkixParams)
            return leaf
        } catch (failure: ProtocolFailure) {
            throw failure
        } catch (_: CertificateExpiredException) {
            throw ProtocolFailure(FailureReason.EXPIRED)
        } catch (_: CertificateNotYetValidException) {
            throw ProtocolFailure(FailureReason.WRONG_TIME)
        } catch (_: CertificateException) {
            throw ProtocolFailure(FailureReason.WRONG_KEY)
        } catch (_: GeneralSecurityException) {
            throw ProtocolFailure(FailureReason.WRONG_KEY)
        }
    }

    private fun parseTaggedInstant(node: CBORObject?): Instant {
        if (node == null || !node.HasMostOuterTag(0) || node.type != CBORType.TextString) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
        return try {
            Instant.parse(node.AsString())
        } catch (_: Exception) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
    }

    private fun decodeCborClaimValue(elementId: String, value: CBORObject): Any {
        if (elementId == "driving_privileges") {
            if (value.type != CBORType.Array || value.size() == 0) {
                throw ProtocolFailure(FailureReason.WRONG_BODY)
            }
            return (0 until value.size()).map { idx ->
                val entry = value[idx]
                if (entry.type != CBORType.Map) throw ProtocolFailure(FailureReason.WRONG_BODY)
                val cat = entry["vehicle_category_code"]?.takeIf { it.type == CBORType.TextString }?.AsString()
                    ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
                if (cat !in VALID_BG_EU_VEHICLE_CATEGORIES) throw ProtocolFailure(FailureReason.WRONG_BODY)
                val issueDate = parseTaggedLocalDate(entry["issue_date"])
                val expiryDate = parseTaggedLocalDate(entry["expiry_date"])
                val codes = entry["codes"]?.let { codesObj ->
                    if (codesObj.type != CBORType.Array) throw ProtocolFailure(FailureReason.WRONG_BODY)
                    (0 until codesObj.size()).map { cIdx ->
                        codesObj[cIdx]["code"]?.takeIf { it.type == CBORType.TextString }?.AsString()
                            ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
                    }
                }.orEmpty()
                DrivingPrivilegeRecord(cat, issueDate, expiryDate, codes)
            }
        }
        return when {
            value.HasMostOuterTag(1004) && value.type == CBORType.TextString -> parseTaggedLocalDate(value)
            value.type == CBORType.TextString -> value.AsString()
            value.type == CBORType.Boolean -> value.AsBoolean()
            value.type == CBORType.Integer -> {
                if (!value.CanValueFitInInt64()) throw ProtocolFailure(FailureReason.WRONG_BODY)
                value.AsInt64Value()
            }
            value.type == CBORType.ByteString -> value.GetByteString()
            else -> throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
    }

    private fun parseTaggedLocalDate(node: CBORObject?): LocalDate {
        if (node == null || !node.HasMostOuterTag(1004) || node.type != CBORType.TextString) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
        return try {
            LocalDate.parse(node.AsString())
        } catch (_: Exception) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
    }

    private fun decodeJsonClaimValue(node: JsonNode): Any = when {
        node.isString -> node.asString()
        node.isBoolean -> node.asBoolean()
        node.isIntegralNumber -> {
            if (!node.canConvertToLong()) throw ProtocolFailure(FailureReason.WRONG_BODY)
            node.asLong()
        }
        node.isObject -> linkedMapOf<String, Any>().also { map ->
            node.properties().forEach { (k, v) -> map[k] = decodeJsonClaimValue(v) }
        }
        node.isArray -> (0 until node.size()).map { decodeJsonClaimValue(node[it]) }
        else -> throw ProtocolFailure(FailureReason.WRONG_BODY)
    }
}

internal class ExtendedCredentialStatusAllocator(
    private val runId: String,
    private val random: SecureRandom = SecureRandom(),
    private val shards: Int = 16,
    private val statusBaseUri: String = DEFAULT_STATUS_BASE_URI,
    private val entriesPerList: Int = CanonicalAttestationProfile.statusEntriesPerList,
) {
    private val allocated = mutableSetOf<Pair<String, Int>>()
    private val maxCapacity: Long = shards.toLong() * entriesPerList.toLong()

    init {
        require(runId.isNotBlank()) { "runId must not be blank" }
        require(shards >= 1) { "shards must be >= 1" }
        require(entriesPerList >= 1) { "entriesPerList must be >= 1" }
        require(statusBaseUri.startsWith("https://") && !statusBaseUri.endsWith("/")) {
            "statusBaseUri must be an https:// origin without trailing slash"
        }
    }

    @Synchronized
    fun allocate(kind: String, validUntil: Instant): StatusReference {
        require(kind.matches(Regex("^[a-z0-9-]+$"))) { "invalid status kind: $kind" }
        if (allocated.size.toLong() >= maxCapacity) {
            throw ProtocolFailure(FailureReason.CONFLICT)
        }
        repeat(256) {
            val shard = 1 + random.nextInt(shards)
            val uri = "$statusBaseUri/$kind/v1/$runId/list-$shard"
            val idx = random.nextInt(entriesPerList)
            if (allocated.add(uri to idx)) {
                return StatusReference(ordinal = 0, uri = uri, index = idx, validUntil = validUntil)
            }
        }
        throw ProtocolFailure(FailureReason.CONFLICT)
    }
}
