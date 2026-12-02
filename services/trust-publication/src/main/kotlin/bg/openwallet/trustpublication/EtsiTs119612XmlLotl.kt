package bg.openwallet.trustpublication

import org.w3c.dom.Document
import org.w3c.dom.Element
import org.w3c.dom.Node
import org.xml.sax.ErrorHandler
import org.xml.sax.SAXException
import org.xml.sax.SAXParseException
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.ByteBuffer
import java.security.AlgorithmParameters
import java.security.PrivateKey
import java.security.PublicKey
import java.security.cert.CertPathBuilder
import java.security.cert.CertStore
import java.security.cert.CertificateFactory
import java.security.cert.CollectionCertStoreParameters
import java.security.cert.PKIXBuilderParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509CertSelector
import java.security.cert.X509Certificate
import java.security.interfaces.ECKey
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.time.Duration
import java.time.Instant
import java.time.OffsetDateTime
import java.time.temporal.ChronoUnit
import java.util.Base64
import java.util.Date
import java.util.Locale
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CompletionStage
import java.util.concurrent.Flow
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import javax.xml.XMLConstants
import javax.xml.crypto.KeySelector
import javax.xml.crypto.NodeSetData
import javax.xml.crypto.dsig.CanonicalizationMethod
import javax.xml.crypto.dsig.DigestMethod
import javax.xml.crypto.dsig.Reference
import javax.xml.crypto.dsig.SignatureMethod
import javax.xml.crypto.dsig.Transform
import javax.xml.crypto.dsig.XMLSignatureFactory
import javax.xml.crypto.dsig.dom.DOMSignContext
import javax.xml.crypto.dsig.dom.DOMValidateContext
import javax.xml.crypto.dsig.spec.C14NMethodParameterSpec
import javax.xml.crypto.dsig.spec.TransformParameterSpec
import javax.xml.parsers.DocumentBuilderFactory
import javax.xml.transform.OutputKeys
import javax.xml.transform.TransformerFactory
import javax.xml.transform.dom.DOMSource
import javax.xml.transform.stream.StreamResult

const val PUBLIC_EU_LOTL_URL: String = "https://ec.europa.eu/tools/lotl/eu-lotl.xml"
const val ETSI_TSL_V2_NS: String = "http://uri.etsi.org/02231/v2#"
const val ETSI_TSL_ADDITIONAL_TYPES_NS: String = "http://uri.etsi.org/02231/v2/additionaltypes#"
const val XMLDSIG_NS: String = "http://www.w3.org/2000/09/xmldsig#"
const val XADES_V132_NS: String = "http://uri.etsi.org/01903/v1.3.2#"
const val XADES_V141_NS: String = "http://uri.etsi.org/01903/v1.4.1#"
const val ETSI_TSL_XML_MIME_TYPE: String = "application/vnd.etsi.tsl+xml"
const val XML_TSL_MAX_RESPONSE_BYTES: Int = 16 * 1024 * 1024

enum class XmlTslRefusalReason {
    MALFORMED_XML,
    XXE_OR_DOCTYPE_REJECTED,
    INVALID_SCHEMA,
    MISSING_SIGNATURE,
    MULTIPLE_SIGNATURES,
    UNSUPPORTED_ALGORITHM,
    UNTRUSTED_SIGNER,
    INVALID_REFERENCE_COVERAGE,
    INVALID_SIGNATURE,
    EXPIRED_NEXT_UPDATE,
    FUTURE_ISSUE_TIME,
    SEQUENCE_NUMBER_ROLLBACK,
    INSECURE_TRANSPORT,
    RESPONSE_TOO_LARGE,
    HTTP_FETCH_FAILED,
}

class XmlTslVerificationException(
    val reason: XmlTslRefusalReason,
    message: String,
    cause: Throwable? = null,
) : RuntimeException(message, cause)

class XmlTslPointer(
    val tslLocation: String,
    val schemeTerritory: String,
    val mimeType: String? = ETSI_TSL_XML_MIME_TYPE,
    val tslType: String? = LoteListTypes.MEMBER_STATE_LOTE,
    val schemeOperatorNames: Map<String, String> = emptyMap(),
    certificatesDer: List<ByteArray>,
) {
    private val storedCertificates: List<ByteArray> = certificatesDer.map(ByteArray::copyOf)

    val certificatesDer: List<ByteArray>
        get() = storedCertificates.map(ByteArray::copyOf)

    init {
        require(tslLocation.isNotBlank()) { "TSLLocation must not be blank" }
        require(schemeTerritory.matches(XML_TERRITORY_PATTERN)) { "invalid SchemeTerritory: $schemeTerritory" }
    }

    fun certificates(): List<X509Certificate> = storedCertificates.map(::parseXmlX509Certificate)

    fun isXmlTsl(): Boolean = mimeType.equals(ETSI_TSL_XML_MIME_TYPE, ignoreCase = true)

    fun isEuLotlPivot(): Boolean =
        schemeTerritory == "EU" && tslType == LoteListTypes.EU_LOTL && isXmlTsl()

    fun primaryOperatorName(): String =
        schemeOperatorNames["en"] ?: schemeOperatorNames.values.firstOrNull().orEmpty()

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is XmlTslPointer) return false
        return tslLocation == other.tslLocation &&
            schemeTerritory == other.schemeTerritory &&
            mimeType == other.mimeType &&
            tslType == other.tslType &&
            schemeOperatorNames == other.schemeOperatorNames &&
            storedCertificates.size == other.storedCertificates.size &&
            storedCertificates.zip(other.storedCertificates).all { (a, b) -> a.contentEquals(b) }
    }

    override fun hashCode(): Int {
        var result = tslLocation.hashCode()
        result = 31 * result + schemeTerritory.hashCode()
        result = 31 * result + (mimeType?.hashCode() ?: 0)
        result = 31 * result + (tslType?.hashCode() ?: 0)
        result = 31 * result + schemeOperatorNames.hashCode()
        storedCertificates.forEach { result = 31 * result + it.contentHashCode() }
        return result
    }
}

class XmlTspService(
    val serviceTypeIdentifier: String,
    val serviceNames: Map<String, String>,
    val serviceStatus: String,
    val statusStartingTime: Instant? = null,
    certificatesDer: List<ByteArray>,
) {
    private val storedCertificates: List<ByteArray> = certificatesDer.map(ByteArray::copyOf)

    val certificatesDer: List<ByteArray>
        get() = storedCertificates.map(ByteArray::copyOf)

    init {
        require(serviceTypeIdentifier.isNotBlank()) { "ServiceTypeIdentifier must not be blank" }
        require(serviceStatus.isNotBlank()) { "ServiceStatus must not be blank" }
    }

    fun certificates(): List<X509Certificate> = storedCertificates.map(::parseXmlX509Certificate)

    fun primaryName(): String = serviceNames["en"] ?: serviceNames.values.firstOrNull().orEmpty()

    fun isGranted(): Boolean = serviceStatus == LoteServiceStatuses.GRANTED

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is XmlTspService) return false
        return serviceTypeIdentifier == other.serviceTypeIdentifier &&
            serviceNames == other.serviceNames &&
            serviceStatus == other.serviceStatus &&
            statusStartingTime == other.statusStartingTime &&
            storedCertificates.size == other.storedCertificates.size &&
            storedCertificates.zip(other.storedCertificates).all { (a, b) -> a.contentEquals(b) }
    }

    override fun hashCode(): Int {
        var result = serviceTypeIdentifier.hashCode()
        result = 31 * result + serviceNames.hashCode()
        result = 31 * result + serviceStatus.hashCode()
        result = 31 * result + (statusStartingTime?.hashCode() ?: 0)
        storedCertificates.forEach { result = 31 * result + it.contentHashCode() }
        return result
    }
}

data class XmlTrustServiceProvider(
    val tspNames: Map<String, String>,
    val tspTradeNames: Map<String, String> = emptyMap(),
    val services: List<XmlTspService> = emptyList(),
) {
    fun primaryName(): String = tspNames["en"] ?: tspNames.values.firstOrNull().orEmpty()
}

data class XmlTslSchemeInformation(
    val tslVersionIdentifier: Int,
    val tslSequenceNumber: Long,
    val tslType: String,
    val schemeOperatorNames: Map<String, String>,
    val schemeTerritory: String,
    val listIssueDateTime: Instant,
    val nextUpdate: Instant,
    val pointersToOtherTsl: List<XmlTslPointer> = emptyList(),
) {
    init {
        require(tslVersionIdentifier >= 1) { "TSLVersionIdentifier must be >= 1" }
        require(tslSequenceNumber >= 1L) { "TSLSequenceNumber must be >= 1" }
        require(tslType.isNotBlank()) { "TSLType must not be blank" }
        require(schemeOperatorNames.isNotEmpty()) { "SchemeOperatorName must not be empty" }
        require(schemeTerritory.matches(XML_TERRITORY_PATTERN)) { "invalid SchemeTerritory: $schemeTerritory" }
        require(nextUpdate.isAfter(listIssueDateTime)) { "NextUpdate must be strictly after ListIssueDateTime" }
    }

    fun primaryOperatorName(): String =
        schemeOperatorNames["en"] ?: schemeOperatorNames.values.firstOrNull().orEmpty()

    fun pointersForTerritory(territory: String): List<XmlTslPointer> =
        pointersToOtherTsl.filter { it.schemeTerritory.equals(territory, ignoreCase = true) }

    fun xmlPointerForTerritory(territory: String): XmlTslPointer? =
        pointersToOtherTsl.firstOrNull {
            it.schemeTerritory.equals(territory, ignoreCase = true) && it.isXmlTsl()
        }

    fun euLotlPivotPointers(): List<XmlTslPointer> =
        pointersToOtherTsl.filter(XmlTslPointer::isEuLotlPivot)
}

data class XmlTslDocument(
    val schemeInformation: XmlTslSchemeInformation,
    val trustServiceProviders: List<XmlTrustServiceProvider> = emptyList(),
)

data class VerifiedXmlTsl(
    val document: XmlTslDocument,
    val signerCertificate: X509Certificate,
    val signerCertificateChain: List<X509Certificate>,
    val signatureAlgorithmUri: String,
    val sha256DigestHex: String,
)

/**
 * ETSI TS 119 612 XML Trusted List & EU List of Trusted Lists (LOTL) parser,
 * XMLDSig cryptographic verifier, signer, and TLS 1.3 fetcher.
 */
object EtsiTs119612XmlLotl {

    /**
     * Parses and cryptographically verifies an ETSI TS 119 612 XML TSL/LOTL document.
     *
     * Security invariants:
     * - XXE / DOCTYPE declarations and external entities are strictly disallowed.
     * - Exactly one enveloped `<ds:Signature>` direct child of `<TrustServiceStatusList>` is required.
     * - Embedded `ds:KeyInfo/ds:X509Certificate` is NEVER blindly trusted: the signer must either
     *   exact-match a certificate in [pinnedSigningCertificates] or validate via PKIX to a pinned CA.
     * - Enveloped signature must cover the root `<TrustServiceStatusList>` document without external references.
     * - `NextUpdate` freshness is enforced at [now] unless [allowExpiredForInspection] is explicitly true.
     */
    fun verifyXmlTsl(
        xmlBytes: ByteArray,
        pinnedSigningCertificates: List<X509Certificate>,
        now: Instant,
        allowExpiredForInspection: Boolean = false,
        maxClockSkew: Duration = Duration.ofMinutes(5),
        previousSequenceNumber: Long? = null,
        previousDigestSha256: String? = null,
    ): VerifiedXmlTsl {
        if (pinnedSigningCertificates.isEmpty()) {
            throw XmlTslVerificationException(
                XmlTslRefusalReason.UNTRUSTED_SIGNER,
                "pinnedSigningCertificates must not be empty",
            )
        }

        val dom = parseSecureDom(xmlBytes)
        val root = requireRootElement(dom)
        val signatureElement = requireSingleRootEnvelopedSignature(root)

        val embeddedCerts = extractKeyInfoCertificates(signatureElement)
        val selectedSigner = authenticateSigner(
            embeddedCerts = embeddedCerts,
            pinnedSigningCertificates = pinnedSigningCertificates,
            now = now,
            allowExpiredForInspection = allowExpiredForInspection,
        )

        val factory = XMLSignatureFactory.getInstance("DOM")
        val validateContext = DOMValidateContext(
            KeySelector.singletonKeySelector(selectedSigner.signerCertificate.publicKey),
            signatureElement,
        ).apply {
            setProperty("org.jcp.xml.dsig.secureValidation", java.lang.Boolean.TRUE)
            setProperty("javax.xml.crypto.dsig.cacheReference", java.lang.Boolean.TRUE)
        }
        registerDomIdAttributes(root, signatureElement, validateContext)

        val xmlSignature = try {
            factory.unmarshalXMLSignature(validateContext)
        } catch (failure: Exception) {
            throw XmlTslVerificationException(
                XmlTslRefusalReason.INVALID_SIGNATURE,
                "failed to unmarshal XMLDSig Signature element",
                failure,
            )
        }

        val c14nAlgUri = xmlSignature.signedInfo.canonicalizationMethod.algorithm
        if (c14nAlgUri !in ALLOWED_XMLDSIG_C14N_ALGORITHMS) {
            throw XmlTslVerificationException(
                XmlTslRefusalReason.UNSUPPORTED_ALGORITHM,
                "unsupported XMLDSig CanonicalizationMethod algorithm: $c14nAlgUri",
            )
        }

        val sigAlgUri = xmlSignature.signedInfo.signatureMethod.algorithm
        if (sigAlgUri !in ALLOWED_XMLDSIG_SIGNATURE_ALGORITHMS) {
            throw XmlTslVerificationException(
                XmlTslRefusalReason.UNSUPPORTED_ALGORITHM,
                "unsupported or weak XMLDSig signature algorithm: $sigAlgUri",
            )
        }

        val wholeTslRef = validateReferenceCoverage(root, xmlSignature.signedInfo.references, validateContext)

        val valid = try {
            xmlSignature.validate(validateContext)
        } catch (failure: Exception) {
            throw XmlTslVerificationException(
                XmlTslRefusalReason.INVALID_SIGNATURE,
                "XMLDSig cryptographic validation failed",
                failure,
            )
        }
        if (!valid) {
            throw XmlTslVerificationException(
                XmlTslRefusalReason.INVALID_SIGNATURE,
                "XMLDSig signature or reference digest verification returned false",
            )
        }

        verifyDereferencedWholeTslTarget(root, wholeTslRef, validateContext)

        val parsed = parseTslDocument(root)
        if (!allowExpiredForInspection) {
            if (!now.isBefore(parsed.schemeInformation.nextUpdate)) {
                throw XmlTslVerificationException(
                    XmlTslRefusalReason.EXPIRED_NEXT_UPDATE,
                    "XML TSL expired: now=$now >= nextUpdate=${parsed.schemeInformation.nextUpdate}",
                )
            }
            if (parsed.schemeInformation.listIssueDateTime.isAfter(now.plus(maxClockSkew))) {
                throw XmlTslVerificationException(
                    XmlTslRefusalReason.FUTURE_ISSUE_TIME,
                    "XML TSL ListIssueDateTime ${parsed.schemeInformation.listIssueDateTime} is in the future at $now",
                )
            }
        }

        val digestHex = sha256Hex(xmlBytes)
        if (previousSequenceNumber != null) {
            val currentSeq = parsed.schemeInformation.tslSequenceNumber
            if (currentSeq < previousSequenceNumber) {
                throw XmlTslVerificationException(
                    XmlTslRefusalReason.SEQUENCE_NUMBER_ROLLBACK,
                    "XML TSL sequence number rollback: current=$currentSeq < previous=$previousSequenceNumber",
                )
            }
            if (currentSeq == previousSequenceNumber &&
                previousDigestSha256 != null &&
                !digestHex.equals(previousDigestSha256, ignoreCase = true)
            ) {
                throw XmlTslVerificationException(
                    XmlTslRefusalReason.SEQUENCE_NUMBER_ROLLBACK,
                    "XML TSL conflicting digest at equal sequence number $currentSeq",
                )
            }
        }

        return VerifiedXmlTsl(
            document = parsed,
            signerCertificate = selectedSigner.signerCertificate,
            signerCertificateChain = selectedSigner.chain,
            signatureAlgorithmUri = sigAlgUri,
            sha256DigestHex = digestHex,
        )
    }

    /**
     * Parses an ETSI TS 119 612 XML TSL/LOTL with XXE protection WITHOUT verifying XMLDSig.
     * Intended strictly for offline inspection or building before signing; callers making trust
     * decisions MUST use [verifyXmlTsl].
     */
    fun parseXmlTslUnverified(xmlBytes: ByteArray): XmlTslDocument {
        val dom = parseSecureDom(xmlBytes)
        return parseTslDocument(requireRootElement(dom))
    }

    /**
     * Extracts untrusted `ds:KeyInfo/ds:X509Certificate` elements from an XML TSL for inspection
     * or diagnostics. Never treated as trusted unless explicitly pinned by the caller.
     */
    fun extractEmbeddedSigningCertificates(xmlBytes: ByteArray): List<X509Certificate> {
        val dom = parseSecureDom(xmlBytes)
        val root = requireRootElement(dom)
        val signatureElement = requireSingleRootEnvelopedSignature(root)
        return extractKeyInfoCertificates(signatureElement)
    }

    /**
     * Serializes an [XmlTslDocument] to canonical ETSI TS 119 612 XML (unsigned).
     */
    fun buildXmlTsl(document: XmlTslDocument, rootId: String = "ID0001"): ByteArray {
        val doc = newSecureDocumentBuilder().newDocument()
        val root = doc.createElementNS(ETSI_TSL_V2_NS, "TrustServiceStatusList")
        root.setAttributeNS(XMLConstants.XMLNS_ATTRIBUTE_NS_URI, "xmlns:tslx", ETSI_TSL_ADDITIONAL_TYPES_NS)
        root.setAttribute("Id", rootId)
        root.setAttribute("TSLTag", "http://uri.etsi.org/19612/TSLTag")
        doc.appendChild(root)

        val scheme = document.schemeInformation
        val schemeEl = doc.createElementNS(ETSI_TSL_V2_NS, "SchemeInformation")
        root.appendChild(schemeEl)

        appendTextElement(doc, schemeEl, ETSI_TSL_V2_NS, "TSLVersionIdentifier", scheme.tslVersionIdentifier.toString())
        appendTextElement(doc, schemeEl, ETSI_TSL_V2_NS, "TSLSequenceNumber", scheme.tslSequenceNumber.toString())
        appendTextElement(doc, schemeEl, ETSI_TSL_V2_NS, "TSLType", scheme.tslType)
        appendMultiLangNames(doc, schemeEl, "SchemeOperatorName", scheme.schemeOperatorNames)
        appendTextElement(doc, schemeEl, ETSI_TSL_V2_NS, "SchemeTerritory", scheme.schemeTerritory)
        appendTextElement(
            doc,
            schemeEl,
            ETSI_TSL_V2_NS,
            "ListIssueDateTime",
            scheme.listIssueDateTime.truncatedTo(ChronoUnit.SECONDS).toString(),
        )
        val nextUpdateEl = doc.createElementNS(ETSI_TSL_V2_NS, "NextUpdate")
        appendTextElement(
            doc,
            nextUpdateEl,
            ETSI_TSL_V2_NS,
            "dateTime",
            scheme.nextUpdate.truncatedTo(ChronoUnit.SECONDS).toString(),
        )
        schemeEl.appendChild(nextUpdateEl)

        if (scheme.pointersToOtherTsl.isNotEmpty()) {
            val pointersEl = doc.createElementNS(ETSI_TSL_V2_NS, "PointersToOtherTSL")
            schemeEl.appendChild(pointersEl)
            for (pointer in scheme.pointersToOtherTsl) {
                val ptrEl = doc.createElementNS(ETSI_TSL_V2_NS, "OtherTSLPointer")
                pointersEl.appendChild(ptrEl)

                val sdisEl = doc.createElementNS(ETSI_TSL_V2_NS, "ServiceDigitalIdentities")
                ptrEl.appendChild(sdisEl)
                for (certDer in pointer.certificatesDer) {
                    val sdiEl = doc.createElementNS(ETSI_TSL_V2_NS, "ServiceDigitalIdentity")
                    val digitalIdEl = doc.createElementNS(ETSI_TSL_V2_NS, "DigitalId")
                    appendTextElement(
                        doc,
                        digitalIdEl,
                        ETSI_TSL_V2_NS,
                        "X509Certificate",
                        Base64.getEncoder().encodeToString(certDer),
                    )
                    sdiEl.appendChild(digitalIdEl)
                    sdisEl.appendChild(sdiEl)
                }

                appendTextElement(doc, ptrEl, ETSI_TSL_V2_NS, "TSLLocation", pointer.tslLocation)

                val addInfoEl = doc.createElementNS(ETSI_TSL_V2_NS, "AdditionalInformation")
                ptrEl.appendChild(addInfoEl)
                if (!pointer.tslType.isNullOrBlank()) {
                    val oi = doc.createElementNS(ETSI_TSL_V2_NS, "OtherInformation")
                    appendTextElement(doc, oi, ETSI_TSL_V2_NS, "TSLType", pointer.tslType)
                    addInfoEl.appendChild(oi)
                }
                run {
                    val oi = doc.createElementNS(ETSI_TSL_V2_NS, "OtherInformation")
                    appendTextElement(doc, oi, ETSI_TSL_V2_NS, "SchemeTerritory", pointer.schemeTerritory)
                    addInfoEl.appendChild(oi)
                }
                if (!pointer.mimeType.isNullOrBlank()) {
                    val oi = doc.createElementNS(ETSI_TSL_V2_NS, "OtherInformation")
                    appendTextElement(doc, oi, ETSI_TSL_ADDITIONAL_TYPES_NS, "tslx:MimeType", pointer.mimeType)
                    addInfoEl.appendChild(oi)
                }
                if (pointer.schemeOperatorNames.isNotEmpty()) {
                    val oi = doc.createElementNS(ETSI_TSL_V2_NS, "OtherInformation")
                    appendMultiLangNames(doc, oi, "SchemeOperatorName", pointer.schemeOperatorNames)
                    addInfoEl.appendChild(oi)
                }
            }
        }

        if (document.trustServiceProviders.isNotEmpty()) {
            val tspListEl = doc.createElementNS(ETSI_TSL_V2_NS, "TrustServiceProviderList")
            root.appendChild(tspListEl)
            for (tsp in document.trustServiceProviders) {
                val tspEl = doc.createElementNS(ETSI_TSL_V2_NS, "TrustServiceProvider")
                tspListEl.appendChild(tspEl)

                val tspInfoEl = doc.createElementNS(ETSI_TSL_V2_NS, "TSPInformation")
                tspEl.appendChild(tspInfoEl)
                appendMultiLangNames(doc, tspInfoEl, "TSPName", tsp.tspNames)
                if (tsp.tspTradeNames.isNotEmpty()) {
                    appendMultiLangNames(doc, tspInfoEl, "TSPTradeName", tsp.tspTradeNames)
                }

                val tspServicesEl = doc.createElementNS(ETSI_TSL_V2_NS, "TSPServices")
                tspEl.appendChild(tspServicesEl)
                for (service in tsp.services) {
                    val svcEl = doc.createElementNS(ETSI_TSL_V2_NS, "TSPService")
                    tspServicesEl.appendChild(svcEl)

                    val svcInfoEl = doc.createElementNS(ETSI_TSL_V2_NS, "ServiceInformation")
                    svcEl.appendChild(svcInfoEl)
                    appendTextElement(doc, svcInfoEl, ETSI_TSL_V2_NS, "ServiceTypeIdentifier", service.serviceTypeIdentifier)
                    appendMultiLangNames(doc, svcInfoEl, "ServiceName", service.serviceNames)

                    val sdiEl = doc.createElementNS(ETSI_TSL_V2_NS, "ServiceDigitalIdentity")
                    svcInfoEl.appendChild(sdiEl)
                    for (certDer in service.certificatesDer) {
                        val digitalIdEl = doc.createElementNS(ETSI_TSL_V2_NS, "DigitalId")
                        appendTextElement(
                            doc,
                            digitalIdEl,
                            ETSI_TSL_V2_NS,
                            "X509Certificate",
                            Base64.getEncoder().encodeToString(certDer),
                        )
                        sdiEl.appendChild(digitalIdEl)
                    }

                    appendTextElement(doc, svcInfoEl, ETSI_TSL_V2_NS, "ServiceStatus", service.serviceStatus)
                    service.statusStartingTime?.let { started ->
                        appendTextElement(
                            doc,
                            svcInfoEl,
                            ETSI_TSL_V2_NS,
                            "StatusStartingTime",
                            started.truncatedTo(ChronoUnit.SECONDS).toString(),
                        )
                    }
                }
            }
        }

        return serializeDom(doc)
    }

    /**
     * Signs an [XmlTslDocument] with an enveloped XMLDSig `<ds:Signature>` using JDK's `XMLSignatureFactory`.
     */
    fun signXmlTsl(
        document: XmlTslDocument,
        signerKey: PrivateKey,
        signerCertChain: List<X509Certificate>,
        signatureMethodUri: String? = null,
        digestMethodUri: String = DigestMethod.SHA256,
        rootId: String = "ID0001",
    ): ByteArray = signXmlTsl(
        unsignedXmlBytes = buildXmlTsl(document, rootId),
        signerKey = signerKey,
        signerCertChain = signerCertChain,
        signatureMethodUri = signatureMethodUri,
        digestMethodUri = digestMethodUri,
    )

    /**
     * Signs an unsigned ETSI TS 119 612 XML document with an enveloped XMLDSig `<ds:Signature>`.
     */
    fun signXmlTsl(
        unsignedXmlBytes: ByteArray,
        signerKey: PrivateKey,
        signerCertChain: List<X509Certificate>,
        signatureMethodUri: String? = null,
        digestMethodUri: String = DigestMethod.SHA256,
    ): ByteArray {
        require(signerCertChain.isNotEmpty()) { "signerCertChain must not be empty" }
        val dom = parseSecureDom(unsignedXmlBytes)
        val root = requireRootElement(dom)

        val resolvedSigAlg = signatureMethodUri ?: inferSignatureMethodUri(signerKey)
        require(resolvedSigAlg in ALLOWED_XMLDSIG_SIGNATURE_ALGORITHMS) {
            "unsupported signatureMethodUri: $resolvedSigAlg"
        }

        val factory = XMLSignatureFactory.getInstance("DOM")
        val transforms = listOf(
            factory.newTransform(Transform.ENVELOPED, null as TransformParameterSpec?),
            factory.newTransform(CanonicalizationMethod.EXCLUSIVE, null as TransformParameterSpec?),
        )
        val reference = factory.newReference(
            "",
            factory.newDigestMethod(digestMethodUri, null),
            transforms,
            null,
            null,
        )
        val signedInfo = factory.newSignedInfo(
            factory.newCanonicalizationMethod(CanonicalizationMethod.EXCLUSIVE, null as C14NMethodParameterSpec?),
            factory.newSignatureMethod(resolvedSigAlg, null),
            listOf(reference),
        )

        val keyInfoFactory = factory.keyInfoFactory
        val x509Data = keyInfoFactory.newX509Data(signerCertChain)
        val keyInfo = keyInfoFactory.newKeyInfo(listOf(x509Data))

        val signContext = DOMSignContext(signerKey, root).apply {
            defaultNamespacePrefix = "ds"
        }
        val signature = factory.newXMLSignature(signedInfo, keyInfo)
        signature.sign(signContext)

        return serializeDom(dom)
    }

    /**
     * Creates a TLS 1.3-only `HttpClient` suitable for [fetchPublicEuLotl].
     */
    fun createTls13HttpClient(
        sslContext: SSLContext = SSLContext.getDefault(),
        connectTimeout: Duration = Duration.ofSeconds(15),
    ): HttpClient = HttpClient.newBuilder()
        .sslContext(sslContext)
        .sslParameters(
            SSLParameters().apply {
                protocols = arrayOf("TLSv1.3")
                endpointIdentificationAlgorithm = "HTTPS"
            },
        )
        .connectTimeout(connectTimeout)
        .followRedirects(HttpClient.Redirect.NEVER)
        .build()

    /**
     * Fetches the public European Commission EU LOTL (or another HTTPS XML TSL) enforcing
     * HTTPS + TLS 1.3 only, SSRF host checks, and a bounded 16 MiB response size cap.
     */
    fun fetchPublicEuLotl(
        client: HttpClient,
        uri: URI = URI.create(PUBLIC_EU_LOTL_URL),
        requestTimeout: Duration = Duration.ofSeconds(30),
        maxResponseBytes: Int = XML_TSL_MAX_RESPONSE_BYTES,
        allowLoopbackForTest: Boolean = false,
    ): ByteArray {
        require(maxResponseBytes in 1..XML_TSL_MAX_RESPONSE_BYTES) {
            "maxResponseBytes must be within 1..$XML_TSL_MAX_RESPONSE_BYTES"
        }
        if (!uri.scheme.equals("https", ignoreCase = true)) {
            throw XmlTslVerificationException(
                XmlTslRefusalReason.INSECURE_TRANSPORT,
                "EU LOTL fetch requires HTTPS; rejected URI: $uri",
            )
        }
        if (uri.userInfo != null || uri.rawQuery != null || uri.rawFragment != null) {
            throw XmlTslVerificationException(
                XmlTslRefusalReason.INSECURE_TRANSPORT,
                "EU LOTL URI must not contain userInfo, query, or fragment: $uri",
            )
        }
        validateXmlFetchHost(uri.host, allowLoopbackForTest)

        val sslParams = client.sslParameters()
        val configuredProtocols = sslParams?.protocols?.toList().orEmpty()
        if (configuredProtocols != listOf("TLSv1.3")) {
            throw XmlTslVerificationException(
                XmlTslRefusalReason.INSECURE_TRANSPORT,
                "HttpClient must enforce TLSv1.3 only; configured protocols=$configuredProtocols",
            )
        }
        if (!sslParams?.endpointIdentificationAlgorithm.equals("HTTPS", ignoreCase = true)) {
            throw XmlTslVerificationException(
                XmlTslRefusalReason.INSECURE_TRANSPORT,
                "HttpClient must enforce HTTPS hostname verification (endpointIdentificationAlgorithm=HTTPS)",
            )
        }
        if (client.followRedirects() != HttpClient.Redirect.NEVER) {
            throw XmlTslVerificationException(
                XmlTslRefusalReason.INSECURE_TRANSPORT,
                "HttpClient must disable automatic redirects (Redirect.NEVER); configured=${client.followRedirects()}",
            )
        }

        val request = HttpRequest.newBuilder(uri)
            .GET()
            .timeout(requestTimeout)
            .header("Accept", "$ETSI_TSL_XML_MIME_TYPE, application/xml;q=0.9, text/xml;q=0.8")
            .build()

        val response = try {
            client.send(request, boundedByteArrayBodyHandler(maxResponseBytes))
        } catch (failure: Exception) {
            val oversized = findCause<XmlResponseTooLargeException>(failure)
            if (oversized != null) {
                throw XmlTslVerificationException(
                    XmlTslRefusalReason.RESPONSE_TOO_LARGE,
                    oversized.message ?: "XML TSL response exceeded $maxResponseBytes bytes",
                    oversized,
                )
            }
            throw XmlTslVerificationException(
                XmlTslRefusalReason.HTTP_FETCH_FAILED,
                "failed to fetch XML TSL from $uri",
                failure,
            )
        }

        val negotiatedProtocol = response.sslSession().orElse(null)?.protocol
        if (negotiatedProtocol != "TLSv1.3") {
            throw XmlTslVerificationException(
                XmlTslRefusalReason.INSECURE_TRANSPORT,
                "XML TSL server negotiated non-TLSv1.3 protocol: $negotiatedProtocol",
            )
        }
        val status = response.statusCode()
        if (status != 200) {
            throw XmlTslVerificationException(
                XmlTslRefusalReason.HTTP_FETCH_FAILED,
                "unexpected HTTP status $status fetching XML TSL from $uri",
            )
        }
        return response.body()
    }

    private data class AuthenticatedSigner(
        val signerCertificate: X509Certificate,
        val chain: List<X509Certificate>,
    )

    private fun authenticateSigner(
        embeddedCerts: List<X509Certificate>,
        pinnedSigningCertificates: List<X509Certificate>,
        now: Instant,
        allowExpiredForInspection: Boolean,
    ): AuthenticatedSigner {
        if (embeddedCerts.isNotEmpty()) {
            // Identify the leaf signing certificate: first non-CA cert if present, otherwise first embedded cert.
            val leaf = embeddedCerts.firstOrNull { it.basicConstraints < 0 } ?: embeddedCerts.first()
            val intermediates = embeddedCerts.filterNot { it === leaf }

            validateXmlSignerKeyAndUsage(leaf)

            // 1. Direct exact pin match on the signing leaf certificate
            //    (standard for EU LOTL self-pointer & MS TSL pointers pinning operator leaf certs)
            val exactPin = pinnedSigningCertificates.firstOrNull { it.encoded.contentEquals(leaf.encoded) }
            if (exactPin != null) {
                if (!allowExpiredForInspection) {
                    checkCertValidity(exactPin, now)
                }
                return AuthenticatedSigner(exactPin, listOf(leaf) + intermediates)
            }

            // 2. PKIX chain validation from embedded leaf (+ intermediates) to pinned CA / root certificates
            validateXmlPkixPath(
                leaf = leaf,
                intermediates = intermediates,
                trustAnchors = pinnedSigningCertificates,
                now = now,
                allowExpiredForInspection = allowExpiredForInspection,
            )
            return AuthenticatedSigner(leaf, listOf(leaf) + intermediates)
        }

        // No KeyInfo X509Certificate embedded: allow direct verification only against a single pinned cert
        if (pinnedSigningCertificates.size == 1) {
            val singlePin = pinnedSigningCertificates.single()
            validateXmlSignerKeyAndUsage(singlePin)
            if (!allowExpiredForInspection) {
                checkCertValidity(singlePin, now)
            }
            return AuthenticatedSigner(singlePin, listOf(singlePin))
        }

        throw XmlTslVerificationException(
            XmlTslRefusalReason.UNTRUSTED_SIGNER,
            "XMLDSig Signature lacks KeyInfo X509Certificate and multiple pinned certificates were provided",
        )
    }

    private fun validateXmlSignerKeyAndUsage(cert: X509Certificate) {
        cert.keyUsage?.let { ku ->
            if (!ku[0] && !ku[1]) {
                throw XmlTslVerificationException(
                    XmlTslRefusalReason.UNTRUSTED_SIGNER,
                    "XML TSL signing certificate lacks digitalSignature/contentCommitment KeyUsage",
                )
            }
        }
        validateXmlPublicKeyStrength(cert.publicKey)
    }

    private fun validateXmlPublicKeyStrength(publicKey: PublicKey) {
        when (publicKey) {
            is RSAPublicKey -> {
                if (publicKey.modulus.bitLength() < 2048) {
                    throw XmlTslVerificationException(
                        XmlTslRefusalReason.UNTRUSTED_SIGNER,
                        "XML TSL RSA signing key must be >= 2048 bits (got ${publicKey.modulus.bitLength()})",
                    )
                }
            }
            is ECPublicKey -> {
                if (!isApprovedNistEcSpec(publicKey.params)) {
                    throw XmlTslVerificationException(
                        XmlTslRefusalReason.UNTRUSTED_SIGNER,
                        "XML TSL EC signing key must use NIST P-256, P-384, or P-521",
                    )
                }
            }
            else -> throw XmlTslVerificationException(
                XmlTslRefusalReason.UNTRUSTED_SIGNER,
                "unsupported XML TSL signing key algorithm: ${publicKey.algorithm}",
            )
        }
    }

    private fun checkCertValidity(cert: X509Certificate, now: Instant) {
        try {
            cert.checkValidity(Date.from(now))
        } catch (failure: Exception) {
            throw XmlTslVerificationException(
                XmlTslRefusalReason.UNTRUSTED_SIGNER,
                "pinned XML TSL signing certificate is not valid at $now: ${cert.subjectX500Principal}",
                failure,
            )
        }
    }

    private fun validateXmlPkixPath(
        leaf: X509Certificate,
        intermediates: List<X509Certificate>,
        trustAnchors: List<X509Certificate>,
        now: Instant,
        allowExpiredForInspection: Boolean,
    ) {
        val anchorHashes = trustAnchors.map { it.encoded.contentHashCode() to it.encoded }
        val isAnchor: (X509Certificate) -> Boolean = { candidate ->
            val h = candidate.encoded.contentHashCode()
            anchorHashes.any { (ah, bytes) -> ah == h && bytes.contentEquals(candidate.encoded) }
        }

        val filteredIntermediates = mutableListOf<X509Certificate>()
        for (intermediate in intermediates) {
            if (isAnchor(intermediate)) continue
            if (intermediate.basicConstraints < 0) {
                throw XmlTslVerificationException(
                    XmlTslRefusalReason.UNTRUSTED_SIGNER,
                    "embedded intermediate certificate is not a CA",
                )
            }
            intermediate.keyUsage?.let { ku ->
                if (!ku[5]) {
                    throw XmlTslVerificationException(
                        XmlTslRefusalReason.UNTRUSTED_SIGNER,
                        "embedded intermediate CA lacks keyCertSign KeyUsage",
                    )
                }
            }
            validateXmlPublicKeyStrength(intermediate.publicKey)
            filteredIntermediates += intermediate
        }

        val effectiveDate = if (allowExpiredForInspection) leaf.notBefore else Date.from(now)
        val validAnchors = trustAnchors.filter { anchor ->
            anchor.basicConstraints >= 0 &&
                (anchor.keyUsage == null || anchor.keyUsage[5]) &&
                runCatching { anchor.checkValidity(effectiveDate) }.isSuccess
        }
        if (validAnchors.isEmpty()) {
            throw XmlTslVerificationException(
                XmlTslRefusalReason.UNTRUSTED_SIGNER,
                "no valid CA signing certificate anchor is available at $effectiveDate",
            )
        }

        val selector = X509CertSelector().apply { certificate = leaf }
        val certStore = CertStore.getInstance(
            "Collection",
            CollectionCertStoreParameters(listOf(leaf) + filteredIntermediates),
        )
        val params = PKIXBuilderParameters(validAnchors.map { TrustAnchor(it, null) }.toSet(), selector).apply {
            isRevocationEnabled = false
            date = effectiveDate
            addCertStore(certStore)
        }
        try {
            CertPathBuilder.getInstance("PKIX").build(params)
        } catch (failure: Exception) {
            throw XmlTslVerificationException(
                XmlTslRefusalReason.UNTRUSTED_SIGNER,
                "embedded XMLDSig signer certificate does not match or chain to pinned signing certificates",
                failure,
            )
        }
    }

    private fun validateReferenceCoverage(
        root: Element,
        references: List<Reference>,
        validateContext: DOMValidateContext,
    ): Reference {
        if (references.isEmpty()) {
            throw XmlTslVerificationException(
                XmlTslRefusalReason.INVALID_REFERENCE_COVERAGE,
                "XMLDSig SignedInfo contains no Reference elements",
            )
        }
        val rootId = extractElementIdValue(root)
        var wholeTslRef: Reference? = null
        for (ref in references) {
            val uri = ref.uri
            if (uri == null || (uri.isNotEmpty() && !uri.startsWith("#"))) {
                throw XmlTslVerificationException(
                    XmlTslRefusalReason.INVALID_REFERENCE_COVERAGE,
                    "disallowed external or null XMLDSig Reference URI: $uri",
                )
            }
            val digestAlg = ref.digestMethod.algorithm
            if (digestAlg !in ALLOWED_XMLDSIG_DIGEST_ALGORITHMS) {
                throw XmlTslVerificationException(
                    XmlTslRefusalReason.UNSUPPORTED_ALGORITHM,
                    "unsupported or weak XMLDSig digest algorithm: $digestAlg",
                )
            }
            val transformAlgs = ref.transforms.map { it.algorithm }
            val isPrimaryWholeTslUri = uri.isEmpty() || (rootId != null && uri == "#$rootId")
            if (isPrimaryWholeTslUri) {
                validatePrimaryEnvelopedTransforms(transformAlgs)
                if (uri.isNotEmpty()) {
                    val targetId = uri.removePrefix("#")
                    if (validateContext.getElementById(targetId) !== root) {
                        throw XmlTslVerificationException(
                            XmlTslRefusalReason.INVALID_REFERENCE_COVERAGE,
                            "XMLDSig Reference URI '$uri' does not resolve strictly to the root TrustServiceStatusList element",
                        )
                    }
                }
                if (wholeTslRef != null) {
                    throw XmlTslVerificationException(
                        XmlTslRefusalReason.INVALID_REFERENCE_COVERAGE,
                        "XMLDSig SignedInfo contains multiple whole-TSL Reference elements",
                    )
                }
                wholeTslRef = ref
            } else {
                // Non-primary references (e.g. XAdES SignedProperties) may only use approved C14N transforms.
                validateAuxiliaryTransforms(transformAlgs)
            }
        }
        return wholeTslRef ?: throw XmlTslVerificationException(
            XmlTslRefusalReason.INVALID_REFERENCE_COVERAGE,
            "XMLDSig SignedInfo does not cover the root TrustServiceStatusList element",
        )
    }

    private fun validatePrimaryEnvelopedTransforms(transformAlgs: List<String>) {
        var envelopedCount = 0
        var c14nCount = 0
        for (alg in transformAlgs) {
            when {
                alg == Transform.ENVELOPED -> envelopedCount++
                alg in ALLOWED_XMLDSIG_C14N_ALGORITHMS -> c14nCount++
                else -> throw XmlTslVerificationException(
                    XmlTslRefusalReason.UNSUPPORTED_ALGORITHM,
                    "disallowed XMLDSig Reference transform: $alg",
                )
            }
        }
        if (envelopedCount != 1) {
            throw XmlTslVerificationException(
                XmlTslRefusalReason.INVALID_REFERENCE_COVERAGE,
                "primary whole-TSL Reference must include exactly 1 enveloped-signature transform (found $envelopedCount)",
            )
        }
        if (c14nCount > 1) {
            throw XmlTslVerificationException(
                XmlTslRefusalReason.UNSUPPORTED_ALGORITHM,
                "primary whole-TSL Reference must include at most 1 C14N transform (found $c14nCount)",
            )
        }
    }

    private fun validateAuxiliaryTransforms(transformAlgs: List<String>) {
        if (transformAlgs.size > 1) {
            throw XmlTslVerificationException(
                XmlTslRefusalReason.UNSUPPORTED_ALGORITHM,
                "auxiliary XMLDSig Reference must include at most 1 C14N transform (found ${transformAlgs.size})",
            )
        }
        for (alg in transformAlgs) {
            if (alg !in ALLOWED_XMLDSIG_C14N_ALGORITHMS) {
                throw XmlTslVerificationException(
                    XmlTslRefusalReason.UNSUPPORTED_ALGORITHM,
                    "disallowed auxiliary XMLDSig Reference transform: $alg",
                )
            }
        }
    }

    private fun verifyDereferencedWholeTslTarget(
        root: Element,
        wholeTslRef: Reference,
        validateContext: DOMValidateContext,
    ) {
        val uri = wholeTslRef.uri.orEmpty()
        if (uri.startsWith("#")) {
            val targetId = uri.removePrefix("#")
            if (validateContext.getElementById(targetId) !== root) {
                throw XmlTslVerificationException(
                    XmlTslRefusalReason.INVALID_REFERENCE_COVERAGE,
                    "post-validation ID lookup for '$uri' does not resolve to root TrustServiceStatusList",
                )
            }
        }
        val deref = wholeTslRef.dereferencedData
            ?: throw XmlTslVerificationException(
                XmlTslRefusalReason.INVALID_REFERENCE_COVERAGE,
                "whole-TSL Reference dereferencedData is unavailable",
            )
        if (deref is NodeSetData<*>) {
            var containsRoot = false
            var nodeCount = 0
            val iter = deref.iterator()
            while (iter.hasNext()) {
                val node = iter.next()
                nodeCount++
                if (node === root) {
                    containsRoot = true
                } else if (node is Element && !isSelfOrDescendantOf(node, root)) {
                    throw XmlTslVerificationException(
                        XmlTslRefusalReason.INVALID_REFERENCE_COVERAGE,
                        "whole-TSL Reference dereferenced an element outside root TrustServiceStatusList",
                    )
                }
            }
            if (nodeCount == 0 || !containsRoot) {
                throw XmlTslVerificationException(
                    XmlTslRefusalReason.INVALID_REFERENCE_COVERAGE,
                    "whole-TSL Reference '$uri' did not dereference to the root TrustServiceStatusList element",
                )
            }
        } else {
            throw XmlTslVerificationException(
                XmlTslRefusalReason.INVALID_REFERENCE_COVERAGE,
                "whole-TSL Reference dereferenced to unexpected data type: ${deref::class.java.name}",
            )
        }
    }

    private fun isSelfOrDescendantOf(node: Node, ancestor: Element): Boolean {
        var current: Node? = node
        while (current != null) {
            if (current === ancestor) return true
            current = current.parentNode
        }
        return false
    }

    private fun parseSecureDom(xmlBytes: ByteArray): Document {
        if (xmlBytes.isEmpty()) {
            throw XmlTslVerificationException(XmlTslRefusalReason.MALFORMED_XML, "XML input is empty")
        }
        if (xmlBytes.size > XML_TSL_MAX_RESPONSE_BYTES) {
            throw XmlTslVerificationException(
                XmlTslRefusalReason.RESPONSE_TOO_LARGE,
                "XML input size ${xmlBytes.size} exceeds $XML_TSL_MAX_RESPONSE_BYTES bytes",
            )
        }
        return try {
            newSecureDocumentBuilder().parse(ByteArrayInputStream(xmlBytes))
        } catch (failure: SAXException) {
            val msg = failure.message.orEmpty()
            val reason = if ("DOCTYPE" in msg.uppercase() || "ENTITY" in msg.uppercase()) {
                XmlTslRefusalReason.XXE_OR_DOCTYPE_REJECTED
            } else {
                XmlTslRefusalReason.MALFORMED_XML
            }
            throw XmlTslVerificationException(reason, "XXE-hardened XML parsing failed: $msg", failure)
        } catch (failure: Exception) {
            throw XmlTslVerificationException(
                XmlTslRefusalReason.MALFORMED_XML,
                "XML parsing failed: ${failure.message}",
                failure,
            )
        }
    }

    private fun newSecureDocumentBuilder() = DocumentBuilderFactory.newInstance().apply {
        isNamespaceAware = true
        isXIncludeAware = false
        isExpandEntityReferences = false
        setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)
        setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
        setFeature("http://xml.org/sax/features/external-general-entities", false)
        setFeature("http://xml.org/sax/features/external-parameter-entities", false)
        setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false)
        setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "")
        setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "")
    }.newDocumentBuilder().apply {
        setErrorHandler(
            object : ErrorHandler {
                override fun warning(exception: SAXParseException) = Unit
                override fun error(exception: SAXParseException) = throw exception
                override fun fatalError(exception: SAXParseException) = throw exception
            },
        )
    }

    private fun requireRootElement(document: Document): Element {
        val root = document.documentElement
            ?: throw XmlTslVerificationException(XmlTslRefusalReason.INVALID_SCHEMA, "missing XML root element")
        if (root.namespaceURI != ETSI_TSL_V2_NS || root.localName != "TrustServiceStatusList") {
            throw XmlTslVerificationException(
                XmlTslRefusalReason.INVALID_SCHEMA,
                "expected {${ETSI_TSL_V2_NS}}TrustServiceStatusList root, got {${root.namespaceURI}}${root.localName}",
            )
        }
        return root
    }

    private fun requireSingleRootEnvelopedSignature(root: Element): Element {
        val signatures = root.ownerDocument.getElementsByTagNameNS(XMLDSIG_NS, "Signature")
        if (signatures.length == 0) {
            throw XmlTslVerificationException(
                XmlTslRefusalReason.MISSING_SIGNATURE,
                "XML TSL does not contain an enveloped ds:Signature element",
            )
        }
        if (signatures.length > 1) {
            throw XmlTslVerificationException(
                XmlTslRefusalReason.MULTIPLE_SIGNATURES,
                "XML TSL contains ${signatures.length} ds:Signature elements; exactly 1 is required",
            )
        }
        val sigEl = signatures.item(0) as Element
        if (sigEl.parentNode !== root) {
            throw XmlTslVerificationException(
                XmlTslRefusalReason.INVALID_REFERENCE_COVERAGE,
                "ds:Signature must be a direct enveloped child of TrustServiceStatusList",
            )
        }
        return sigEl
    }

    private fun extractKeyInfoCertificates(signatureElement: Element): List<X509Certificate> {
        val keyInfoEl = firstDirectChild(signatureElement, XMLDSIG_NS, "KeyInfo") ?: return emptyList()
        val certNodes = keyInfoEl.getElementsByTagNameNS(XMLDSIG_NS, "X509Certificate")
        if (certNodes.length == 0) return emptyList()
        val result = mutableListOf<X509Certificate>()
        for (i in 0 until certNodes.length) {
            val text = certNodes.item(i).textContent?.trim().orEmpty()
            if (text.isNotEmpty()) {
                result += parseXmlX509Certificate(decodeBase64PemBody(text))
            }
        }
        return result
    }

    private fun registerDomIdAttributes(
        root: Element,
        signatureElement: Element,
        validateContext: DOMValidateContext,
    ) {
        // 1. Scan the entire DOM and fail closed on ANY duplicate Id/ID/xml:id attribute value.
        val seenIds = mutableSetOf<String>()
        scanDomForDuplicateIds(root, seenIds)

        // 2. Register ONLY the root element's ID attribute (never arbitrary descendants).
        registerSingleElementId(root, validateContext)

        // 3. Optionally register strictly validated XAdES SignedProperties elements located at
        //    ds:Signature/ds:Object/xades:QualifyingProperties/xades:SignedProperties.
        for (objEl in directChildren(signatureElement, XMLDSIG_NS, "Object")) {
            for (qpEl in directChildElements(objEl)) {
                if (qpEl.localName == "QualifyingProperties" &&
                    (qpEl.namespaceURI == XADES_V132_NS || qpEl.namespaceURI == XADES_V141_NS)
                ) {
                    for (spEl in directChildren(qpEl, qpEl.namespaceURI, "SignedProperties")) {
                        registerSingleElementId(spEl, validateContext)
                    }
                }
            }
        }
    }

    private fun scanDomForDuplicateIds(element: Element, seenIds: MutableSet<String>) {
        val attrs = element.attributes
        for (i in 0 until attrs.length) {
            val attr = attrs.item(i)
            val local = attr.localName ?: attr.nodeName
            val isIdAttr = (attr.namespaceURI == null && (local == "Id" || local == "ID")) ||
                (attr.namespaceURI == XMLConstants.XML_NS_URI && local == "id") ||
                attr.nodeName == "xml:id"
            if (isIdAttr) {
                val value = attr.nodeValue?.trim().orEmpty()
                if (value.isEmpty()) {
                    throw XmlTslVerificationException(
                        XmlTslRefusalReason.INVALID_REFERENCE_COVERAGE,
                        "empty XML ID attribute '${attr.nodeName}' on <${element.localName}>",
                    )
                }
                if (!seenIds.add(value)) {
                    throw XmlTslVerificationException(
                        XmlTslRefusalReason.INVALID_REFERENCE_COVERAGE,
                        "duplicate XML ID attribute value '$value' detected in DOM (XSW rejected)",
                    )
                }
            }
        }
        val children = element.childNodes
        for (i in 0 until children.length) {
            val child = children.item(i)
            if (child is Element) {
                scanDomForDuplicateIds(child, seenIds)
            }
        }
    }

    private fun registerSingleElementId(element: Element, validateContext: DOMValidateContext) {
        if (element.hasAttribute("Id")) {
            validateContext.setIdAttributeNS(element, null, "Id")
        }
        if (element.hasAttribute("ID")) {
            validateContext.setIdAttributeNS(element, null, "ID")
        }
        if (element.hasAttributeNS(XMLConstants.XML_NS_URI, "id")) {
            validateContext.setIdAttributeNS(element, XMLConstants.XML_NS_URI, "id")
        }
    }

    private fun extractElementIdValue(element: Element): String? =
        element.getAttribute("Id").takeIf { it.isNotBlank() }
            ?: element.getAttribute("ID").takeIf { it.isNotBlank() }
            ?: element.getAttributeNS(XMLConstants.XML_NS_URI, "id").takeIf { it.isNotBlank() }

    private fun parseTslDocument(root: Element): XmlTslDocument {
        val schemeEl = firstDirectChild(root, ETSI_TSL_V2_NS, "SchemeInformation")
            ?: throw XmlTslVerificationException(XmlTslRefusalReason.INVALID_SCHEMA, "missing SchemeInformation")

        val versionText = requiredDirectChildText(schemeEl, ETSI_TSL_V2_NS, "TSLVersionIdentifier")
        val version = versionText.toIntOrNull()
            ?: throw XmlTslVerificationException(XmlTslRefusalReason.INVALID_SCHEMA, "invalid TSLVersionIdentifier: $versionText")

        val seqText = requiredDirectChildText(schemeEl, ETSI_TSL_V2_NS, "TSLSequenceNumber")
        val sequenceNumber = seqText.toLongOrNull()
            ?: throw XmlTslVerificationException(XmlTslRefusalReason.INVALID_SCHEMA, "invalid TSLSequenceNumber: $seqText")

        val tslType = requiredDirectChildText(schemeEl, ETSI_TSL_V2_NS, "TSLType")
        val operatorNameEl = firstDirectChild(schemeEl, ETSI_TSL_V2_NS, "SchemeOperatorName")
            ?: throw XmlTslVerificationException(XmlTslRefusalReason.INVALID_SCHEMA, "missing SchemeOperatorName")
        val operatorNames = parseMultiLangNames(operatorNameEl)
        if (operatorNames.isEmpty()) {
            throw XmlTslVerificationException(XmlTslRefusalReason.INVALID_SCHEMA, "SchemeOperatorName has no Name entries")
        }

        val schemeTerritory = requiredDirectChildText(schemeEl, ETSI_TSL_V2_NS, "SchemeTerritory")
        val listIssueDateTime = parseXmlInstant(
            requiredDirectChildText(schemeEl, ETSI_TSL_V2_NS, "ListIssueDateTime"),
            "ListIssueDateTime",
        )

        val nextUpdateEl = firstDirectChild(schemeEl, ETSI_TSL_V2_NS, "NextUpdate")
            ?: throw XmlTslVerificationException(XmlTslRefusalReason.INVALID_SCHEMA, "missing NextUpdate")
        val nextUpdateText = firstDirectChild(nextUpdateEl, ETSI_TSL_V2_NS, "dateTime")?.textContent?.trim()
            ?.takeIf { it.isNotEmpty() }
            ?: nextUpdateEl.textContent?.trim()?.takeIf { it.isNotEmpty() }
            ?: throw XmlTslVerificationException(XmlTslRefusalReason.INVALID_SCHEMA, "missing NextUpdate/dateTime")
        val nextUpdate = parseXmlInstant(nextUpdateText, "NextUpdate")

        val pointers = mutableListOf<XmlTslPointer>()
        val pointersContainer = firstDirectChild(schemeEl, ETSI_TSL_V2_NS, "PointersToOtherTSL")
        if (pointersContainer != null) {
            for (ptrEl in directChildren(pointersContainer, ETSI_TSL_V2_NS, "OtherTSLPointer")) {
                pointers += parseOtherTslPointer(ptrEl)
            }
        }

        val schemeInfo = try {
            XmlTslSchemeInformation(
                tslVersionIdentifier = version,
                tslSequenceNumber = sequenceNumber,
                tslType = tslType,
                schemeOperatorNames = operatorNames,
                schemeTerritory = schemeTerritory,
                listIssueDateTime = listIssueDateTime,
                nextUpdate = nextUpdate,
                pointersToOtherTsl = pointers,
            )
        } catch (failure: IllegalArgumentException) {
            throw XmlTslVerificationException(
                XmlTslRefusalReason.INVALID_SCHEMA,
                "invalid SchemeInformation: ${failure.message}",
                failure,
            )
        }

        val tsps = mutableListOf<XmlTrustServiceProvider>()
        val tspListEl = firstDirectChild(root, ETSI_TSL_V2_NS, "TrustServiceProviderList")
        if (tspListEl != null) {
            for (tspEl in directChildren(tspListEl, ETSI_TSL_V2_NS, "TrustServiceProvider")) {
                tsps += parseTrustServiceProvider(tspEl)
            }
        }

        return XmlTslDocument(
            schemeInformation = schemeInfo,
            trustServiceProviders = tsps,
        )
    }

    private fun parseOtherTslPointer(ptrEl: Element): XmlTslPointer {
        val location = requiredDirectChildText(ptrEl, ETSI_TSL_V2_NS, "TSLLocation")
        val certsDer = mutableListOf<ByteArray>()
        val sdisEl = firstDirectChild(ptrEl, ETSI_TSL_V2_NS, "ServiceDigitalIdentities")
        if (sdisEl != null) {
            for (sdiEl in directChildren(sdisEl, ETSI_TSL_V2_NS, "ServiceDigitalIdentity")) {
                certsDer += extractDigitalIdCerts(sdiEl)
            }
        }

        var territory: String? = null
        var mimeType: String? = null
        var tslType: String? = null
        var operatorNames: Map<String, String> = emptyMap()

        val addInfoEl = firstDirectChild(ptrEl, ETSI_TSL_V2_NS, "AdditionalInformation")
        if (addInfoEl != null) {
            for (otherInfoEl in directChildren(addInfoEl, ETSI_TSL_V2_NS, "OtherInformation")) {
                for (child in directChildElements(otherInfoEl)) {
                    when {
                        child.namespaceURI == ETSI_TSL_V2_NS && child.localName == "SchemeTerritory" ->
                            territory = child.textContent?.trim()?.takeIf { it.isNotEmpty() }
                        child.namespaceURI == ETSI_TSL_V2_NS && child.localName == "TSLType" ->
                            tslType = child.textContent?.trim()?.takeIf { it.isNotEmpty() }
                        (child.namespaceURI == ETSI_TSL_ADDITIONAL_TYPES_NS || child.namespaceURI == ETSI_TSL_V2_NS) &&
                            child.localName == "MimeType" ->
                            mimeType = child.textContent?.trim()?.takeIf { it.isNotEmpty() }
                        child.namespaceURI == ETSI_TSL_V2_NS && child.localName == "SchemeOperatorName" ->
                            operatorNames = parseMultiLangNames(child)
                    }
                }
            }
        }

        val resolvedTerritory = territory
            ?: throw XmlTslVerificationException(
                XmlTslRefusalReason.INVALID_SCHEMA,
                "OtherTSLPointer at $location is missing SchemeTerritory",
            )

        return try {
            XmlTslPointer(
                tslLocation = location,
                schemeTerritory = resolvedTerritory,
                mimeType = mimeType,
                tslType = tslType,
                schemeOperatorNames = operatorNames,
                certificatesDer = certsDer,
            )
        } catch (failure: IllegalArgumentException) {
            throw XmlTslVerificationException(
                XmlTslRefusalReason.INVALID_SCHEMA,
                "invalid OtherTSLPointer at $location: ${failure.message}",
                failure,
            )
        }
    }

    private fun parseTrustServiceProvider(tspEl: Element): XmlTrustServiceProvider {
        val tspInfoEl = firstDirectChild(tspEl, ETSI_TSL_V2_NS, "TSPInformation")
            ?: throw XmlTslVerificationException(XmlTslRefusalReason.INVALID_SCHEMA, "TrustServiceProvider missing TSPInformation")
        val tspNameEl = firstDirectChild(tspInfoEl, ETSI_TSL_V2_NS, "TSPName")
            ?: throw XmlTslVerificationException(XmlTslRefusalReason.INVALID_SCHEMA, "TSPInformation missing TSPName")
        val tspNames = parseMultiLangNames(tspNameEl)
        val tradeNames = firstDirectChild(tspInfoEl, ETSI_TSL_V2_NS, "TSPTradeName")
            ?.let(::parseMultiLangNames)
            ?: emptyMap()

        val services = mutableListOf<XmlTspService>()
        val tspServicesEl = firstDirectChild(tspEl, ETSI_TSL_V2_NS, "TSPServices")
        if (tspServicesEl != null) {
            for (svcEl in directChildren(tspServicesEl, ETSI_TSL_V2_NS, "TSPService")) {
                val svcInfoEl = firstDirectChild(svcEl, ETSI_TSL_V2_NS, "ServiceInformation")
                    ?: throw XmlTslVerificationException(XmlTslRefusalReason.INVALID_SCHEMA, "TSPService missing ServiceInformation")
                val svcType = requiredDirectChildText(svcInfoEl, ETSI_TSL_V2_NS, "ServiceTypeIdentifier")
                val svcNames = firstDirectChild(svcInfoEl, ETSI_TSL_V2_NS, "ServiceName")
                    ?.let(::parseMultiLangNames)
                    ?: emptyMap()
                val svcStatus = requiredDirectChildText(svcInfoEl, ETSI_TSL_V2_NS, "ServiceStatus")
                val startingTime = firstDirectChild(svcInfoEl, ETSI_TSL_V2_NS, "StatusStartingTime")
                    ?.textContent?.trim()?.takeIf { it.isNotEmpty() }
                    ?.let { parseXmlInstant(it, "StatusStartingTime") }
                val certsDer = firstDirectChild(svcInfoEl, ETSI_TSL_V2_NS, "ServiceDigitalIdentity")
                    ?.let(::extractDigitalIdCerts)
                    ?: emptyList()
                services += XmlTspService(
                    serviceTypeIdentifier = svcType,
                    serviceNames = svcNames,
                    serviceStatus = svcStatus,
                    statusStartingTime = startingTime,
                    certificatesDer = certsDer,
                )
            }
        }

        return XmlTrustServiceProvider(
            tspNames = tspNames,
            tspTradeNames = tradeNames,
            services = services,
        )
    }

    private fun extractDigitalIdCerts(sdiEl: Element): List<ByteArray> {
        val result = mutableListOf<ByteArray>()
        for (digitalIdEl in directChildren(sdiEl, ETSI_TSL_V2_NS, "DigitalId")) {
            for (certEl in directChildren(digitalIdEl, ETSI_TSL_V2_NS, "X509Certificate")) {
                val b64 = certEl.textContent?.trim().orEmpty()
                if (b64.isNotEmpty()) {
                    val der = decodeBase64PemBody(b64)
                    // Validate DER parses as a real X.509 certificate
                    parseXmlX509Certificate(der)
                    result += der
                }
            }
        }
        return result
    }

    private fun parseMultiLangNames(container: Element): Map<String, String> {
        val names = linkedMapOf<String, String>()
        for (nameEl in directChildren(container, ETSI_TSL_V2_NS, "Name")) {
            val text = nameEl.textContent?.trim().orEmpty()
            if (text.isEmpty()) continue
            val lang = nameEl.getAttributeNS(XMLConstants.XML_NS_URI, "lang").takeIf { it.isNotBlank() }
                ?: nameEl.getAttribute("xml:lang").takeIf { it.isNotBlank() }
                ?: "und"
            names[lang.lowercase()] = text
        }
        return names
    }

    private fun parseXmlInstant(value: String, fieldName: String): Instant = try {
        OffsetDateTime.parse(value.trim()).toInstant()
    } catch (failure: Exception) {
        throw XmlTslVerificationException(
            XmlTslRefusalReason.INVALID_SCHEMA,
            "invalid ISO-8601 timestamp in $fieldName: $value",
            failure,
        )
    }

    private fun firstDirectChild(parent: Element, ns: String, localName: String): Element? {
        val children = parent.childNodes
        for (i in 0 until children.length) {
            val child = children.item(i)
            if (child.nodeType == Node.ELEMENT_NODE && child is Element &&
                child.namespaceURI == ns && child.localName == localName
            ) {
                return child
            }
        }
        return null
    }

    private fun directChildren(parent: Element, ns: String, localName: String): List<Element> {
        val result = mutableListOf<Element>()
        val children = parent.childNodes
        for (i in 0 until children.length) {
            val child = children.item(i)
            if (child.nodeType == Node.ELEMENT_NODE && child is Element &&
                child.namespaceURI == ns && child.localName == localName
            ) {
                result += child
            }
        }
        return result
    }

    private fun directChildElements(parent: Element): List<Element> {
        val result = mutableListOf<Element>()
        val children = parent.childNodes
        for (i in 0 until children.length) {
            val child = children.item(i)
            if (child.nodeType == Node.ELEMENT_NODE && child is Element) {
                result += child
            }
        }
        return result
    }

    private fun requiredDirectChildText(parent: Element, ns: String, localName: String): String =
        firstDirectChild(parent, ns, localName)?.textContent?.trim()?.takeIf { it.isNotEmpty() }
            ?: throw XmlTslVerificationException(
                XmlTslRefusalReason.INVALID_SCHEMA,
                "missing or empty required element <$localName>",
            )

    private fun appendTextElement(doc: Document, parent: Element, ns: String, qualifiedName: String, text: String) {
        val el = doc.createElementNS(ns, qualifiedName)
        el.textContent = text
        parent.appendChild(el)
    }

    private fun appendMultiLangNames(doc: Document, parent: Element, containerName: String, names: Map<String, String>) {
        val container = doc.createElementNS(ETSI_TSL_V2_NS, containerName)
        for ((lang, value) in names) {
            val nameEl = doc.createElementNS(ETSI_TSL_V2_NS, "Name")
            nameEl.setAttributeNS(XMLConstants.XML_NS_URI, "xml:lang", lang)
            nameEl.textContent = value
            container.appendChild(nameEl)
        }
        parent.appendChild(container)
    }

    private fun serializeDom(doc: Document): ByteArray {
        val tf = TransformerFactory.newInstance().apply {
            setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)
            setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "")
            setAttribute(XMLConstants.ACCESS_EXTERNAL_STYLESHEET, "")
        }
        val transformer = tf.newTransformer().apply {
            setOutputProperty(OutputKeys.ENCODING, "UTF-8")
            setOutputProperty(OutputKeys.OMIT_XML_DECLARATION, "no")
        }
        val out = ByteArrayOutputStream()
        transformer.transform(DOMSource(doc), StreamResult(out))
        return out.toByteArray()
    }

    private fun inferSignatureMethodUri(key: PrivateKey): String = when (key) {
        is RSAKey -> SignatureMethod.RSA_SHA256
        is ECKey -> when (val bits = key.params.order.bitLength()) {
            in 250..260 -> SignatureMethod.ECDSA_SHA256
            in 380..390 -> SignatureMethod.ECDSA_SHA384
            in 515..530 -> SignatureMethod.ECDSA_SHA512
            else -> throw IllegalArgumentException("unsupported EC curve bit length for XMLDSig: $bits")
        }
        else -> throw IllegalArgumentException("unsupported private key type for XMLDSig: ${key.algorithm}")
    }

    private fun validateXmlFetchHost(rawHost: String?, allowLoopbackForTest: Boolean) {
        try {
            validateTrustPublicationHost(rawHost, allowLoopbackForTest)
        } catch (failure: IllegalArgumentException) {
            throw XmlTslVerificationException(
                XmlTslRefusalReason.INSECURE_TRANSPORT,
                failure.message ?: "disallowed XML TSL host: $rawHost",
                failure,
            )
        }
    }
}

private val XML_TERRITORY_PATTERN = Regex("^[A-Z]{2}$")

private val ALLOWED_XMLDSIG_C14N_ALGORITHMS = setOf(
    CanonicalizationMethod.EXCLUSIVE,
    CanonicalizationMethod.EXCLUSIVE_WITH_COMMENTS,
    CanonicalizationMethod.INCLUSIVE,
    CanonicalizationMethod.INCLUSIVE_WITH_COMMENTS,
)

private val ALLOWED_XMLDSIG_SIGNATURE_ALGORITHMS = setOf(
    SignatureMethod.RSA_SHA256,
    SignatureMethod.RSA_SHA384,
    SignatureMethod.RSA_SHA512,
    SignatureMethod.ECDSA_SHA256,
    SignatureMethod.ECDSA_SHA384,
    SignatureMethod.ECDSA_SHA512,
    "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1",
    "http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1",
    "http://www.w3.org/2007/05/xmldsig-more#sha512-rsa-MGF1",
)

private val ALLOWED_XMLDSIG_DIGEST_ALGORITHMS = setOf(
    DigestMethod.SHA256,
    DigestMethod.SHA384,
    DigestMethod.SHA512,
)

internal val TRUST_NIST_P256_SPEC: ECParameterSpec = loadNamedEcSpec("secp256r1")
internal val TRUST_NIST_P384_SPEC: ECParameterSpec = loadNamedEcSpec("secp384r1")
internal val TRUST_NIST_P521_SPEC: ECParameterSpec = loadNamedEcSpec("secp521r1")

private fun loadNamedEcSpec(curveName: String): ECParameterSpec =
    AlgorithmParameters.getInstance("EC").apply {
        init(ECGenParameterSpec(curveName))
    }.getParameterSpec(ECParameterSpec::class.java)

internal fun matchesEcParameterSpec(actual: ECParameterSpec, expected: ECParameterSpec): Boolean =
    actual.curve == expected.curve &&
        actual.generator == expected.generator &&
        actual.order == expected.order &&
        actual.cofactor == expected.cofactor

private fun isApprovedNistEcSpec(spec: ECParameterSpec): Boolean =
    matchesEcParameterSpec(spec, TRUST_NIST_P256_SPEC) ||
        matchesEcParameterSpec(spec, TRUST_NIST_P384_SPEC) ||
        matchesEcParameterSpec(spec, TRUST_NIST_P521_SPEC)

internal class XmlResponseTooLargeException(message: String) : java.io.IOException(message)

internal inline fun <reified T : Throwable> findCause(failure: Throwable): T? {
    var current: Throwable? = failure
    while (current != null) {
        if (current is T) return current
        current = current.cause
    }
    return null
}

internal fun boundedByteArrayBodyHandler(maxBytes: Int): HttpResponse.BodyHandler<ByteArray> =
    HttpResponse.BodyHandler { responseInfo ->
        val declared = responseInfo.headers().firstValueAsLong("content-length")
        val declaredTooLarge = declared.isPresent && declared.asLong > maxBytes.toLong()
        object : HttpResponse.BodySubscriber<ByteArray> {
            private val out = ByteArrayOutputStream()
            private val result = CompletableFuture<ByteArray>()
            private var subscription: Flow.Subscription? = null
            private var total: Long = 0L
            private var failed: Boolean = false

            override fun onSubscribe(sub: Flow.Subscription) {
                subscription = sub
                if (declaredTooLarge) {
                    failed = true
                    sub.cancel()
                    result.completeExceptionally(
                        XmlResponseTooLargeException(
                            "Response Content-Length ${declared.asLong} exceeds $maxBytes bytes",
                        ),
                    )
                    return
                }
                sub.request(Long.MAX_VALUE)
            }

            override fun onNext(items: List<ByteBuffer>) {
                if (failed) return
                for (buf in items) {
                    val rem = buf.remaining()
                    if (total + rem > maxBytes.toLong()) {
                        failed = true
                        subscription?.cancel()
                        result.completeExceptionally(
                            XmlResponseTooLargeException("Response body exceeded $maxBytes bytes"),
                        )
                        return
                    }
                    val chunk = ByteArray(rem)
                    buf.get(chunk)
                    out.write(chunk)
                    total += rem
                }
            }

            override fun onError(throwable: Throwable) {
                if (!failed) {
                    failed = true
                    result.completeExceptionally(throwable)
                }
            }

            override fun onComplete() {
                if (!failed) {
                    result.complete(out.toByteArray())
                }
            }

            override fun getBody(): CompletionStage<ByteArray> = result
        }
    }

internal fun validateTrustPublicationHost(
    rawHost: String?,
    allowLoopbackForTest: Boolean,
) {
    if (rawHost.isNullOrBlank()) {
        throw IllegalArgumentException("URI must include a non-blank host")
    }
    val bareHost = rawHost.trim().removePrefix("[").removeSuffix("]").lowercase(Locale.ROOT)
    if (bareHost.isEmpty()) {
        throw IllegalArgumentException("URI host must not be blank")
    }
    if (!allowLoopbackForTest && (bareHost == "localhost" || bareHost.endsWith(".localhost"))) {
        throw IllegalArgumentException("Loopback host '$bareHost' is refused unless allowLoopbackForTest=true")
    }
    val addresses = try {
        InetAddress.getAllByName(bareHost)
    } catch (failure: Exception) {
        throw IllegalArgumentException("Failed to resolve host '$bareHost': ${failure.message}", failure)
    }
    if (addresses.isEmpty()) {
        throw IllegalArgumentException("Host '$bareHost' resolved to no IP addresses")
    }
    for (addr in addresses) {
        if (isBlockedTrustPublicationAddress(addr, allowLoopbackForTest)) {
            throw IllegalArgumentException(
                "Disallowed SSRF target host '$bareHost' resolved to ${addr.hostAddress}",
            )
        }
    }
}

private fun isBlockedTrustPublicationAddress(addr: InetAddress, allowLoopbackForTest: Boolean): Boolean {
    if (addr.isLoopbackAddress) return !allowLoopbackForTest
    if (addr.isAnyLocalAddress || addr.isLinkLocalAddress || addr.isSiteLocalAddress || addr.isMulticastAddress) {
        return true
    }
    val bytes = addr.address
    return when (addr) {
        is Inet4Address -> isBlockedIpv4Bytes(bytes, 0, allowLoopbackForTest)
        is Inet6Address -> {
            // IPv4-mapped IPv6 ::ffff:a.b.c.d
            val isV4Mapped = (0..9).all { bytes[it] == 0.toByte() } &&
                bytes[10] == 0xFF.toByte() && bytes[11] == 0xFF.toByte()
            if (isV4Mapped) {
                isBlockedIpv4Bytes(bytes, 12, allowLoopbackForTest)
            } else {
                val b0 = bytes[0].toInt() and 0xFF
                val b1 = bytes[1].toInt() and 0xFF
                val b2 = bytes[2].toInt() and 0xFF
                val b3 = bytes[3].toInt() and 0xFF
                // Restrict strictly to IANA Global Unicast 2000::/3 (blocks NAT64, IPv4-compatible, SIIT, ULA, link-local, multicast, etc.)
                if ((b0 and 0xE0) != 0x20) {
                    true
                } else {
                    val isTeredo = b0 == 0x20 && b1 == 0x01 && b2 == 0x00 && b3 == 0x00 // 2001:0000::/32
                    val isDocumentation = b0 == 0x20 && b1 == 0x01 && b2 == 0x0D && b3 == 0xB8 // 2001:0db8::/32
                    val is6to4 = b0 == 0x20 && b1 == 0x02 // 2002::/16
                    isTeredo || isDocumentation || is6to4
                }
            }
        }
        else -> true
    }
}

private fun isBlockedIpv4Bytes(bytes: ByteArray, offset: Int, allowLoopbackForTest: Boolean): Boolean {
    val b0 = bytes[offset].toInt() and 0xFF
    val b1 = bytes[offset + 1].toInt() and 0xFF
    if (b0 == 127) return !allowLoopbackForTest // 127.0.0.0/8 loopback
    if (b0 == 0) return true // 0.0.0.0/8 any-local / this network
    if (b0 == 10) return true // 10.0.0.0/8 RFC 1918
    if (b0 == 100 && (b1 and 0xC0) == 64) return true // 100.64.0.0/10 CGNAT
    if (b0 == 169 && b1 == 254) return true // 169.254.0.0/16 link-local
    if (b0 == 172 && b1 in 16..31) return true // 172.16.0.0/12 RFC 1918
    if (b0 == 192 && b1 == 168) return true // 192.168.0.0/16 RFC 1918
    if (b0 >= 224) return true // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved
    return false
}

private fun decodeBase64PemBody(base64: String): ByteArray = try {
    Base64.getMimeDecoder().decode(base64)
} catch (failure: Exception) {
    throw XmlTslVerificationException(
        XmlTslRefusalReason.INVALID_SCHEMA,
        "invalid Base64 X509Certificate encoding",
        failure,
    )
}

private fun parseXmlX509Certificate(der: ByteArray): X509Certificate = try {
    CertificateFactory.getInstance("X.509")
        .generateCertificate(ByteArrayInputStream(der.copyOf())) as X509Certificate
} catch (failure: Exception) {
    throw XmlTslVerificationException(
        XmlTslRefusalReason.INVALID_SCHEMA,
        "invalid X.509 DER certificate in XML TSL",
        failure,
    )
}
