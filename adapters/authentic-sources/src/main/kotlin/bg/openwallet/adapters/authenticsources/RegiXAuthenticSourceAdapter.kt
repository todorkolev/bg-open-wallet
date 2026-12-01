package bg.openwallet.adapters.authenticsources

import java.io.StringReader
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.time.DateTimeException
import java.time.Duration
import java.time.LocalDate
import java.time.format.DateTimeParseException
import java.util.Locale
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import javax.xml.XMLConstants
import javax.xml.parsers.DocumentBuilderFactory
import org.w3c.dom.Document
import org.w3c.dom.Element
import org.w3c.dom.Node
import org.xml.sax.InputSource

/**
 * Failure thrown by [RegiXAuthenticSourceAdapter] on transport, SOAP Fault,
 * RegiX `<HasError>true</HasError>`, XML security, or input validation refusal.
 */
class RegiXException(
    val code: String,
    message: String,
    cause: Throwable? = null,
) : RuntimeException("$code: $message", cause)

/**
 * Fail-closed configuration for the Bulgarian RegiX SOAP 1.1 + mTLS authentic-source adapter.
 */
data class RegiXConfig(
    val entryPointUrl: String,
    val administrationOid: String,
    val administrationName: String,
    val serviceUri: String,
    val employeeIdentifier: String,
    val mtlsSslContext: SSLContext,
    val timeout: Duration = Duration.ofSeconds(15),
    val allowLoopbackTlsForTest: Boolean = false,
) {
    init {
        val uri = parseAndValidateHttpsUri(entryPointUrl, allowLoopbackTlsForTest)
        require(!uri.host.isNullOrBlank()) { "entryPointUrl must contain a host" }
        require(administrationOid.isNotBlank()) { "administrationOid must not be blank" }
        require(administrationName.isNotBlank()) { "administrationName must not be blank" }
        require(serviceUri.isNotBlank()) { "serviceUri must not be blank" }
        require(employeeIdentifier.isNotBlank()) { "employeeIdentifier must not be blank" }
        require(!timeout.isZero && !timeout.isNegative) { "timeout must be positive" }
    }

    companion object {
        private val LOOPBACK_HOSTS = setOf("localhost", "127.0.0.1", "::1", "[::1]")

        internal fun parseAndValidateHttpsUri(rawUrl: String, allowLoopback: Boolean): URI {
            require(rawUrl.isNotBlank()) { "entryPointUrl must not be blank" }
            val uri = try {
                URI(rawUrl)
            } catch (ex: Exception) {
                throw IllegalArgumentException("entryPointUrl is not a valid URI: $rawUrl", ex)
            }
            require(uri.scheme?.equals("https", ignoreCase = true) == true) {
                "RegiX entryPointUrl must use HTTPS; got '${uri.scheme ?: "none"}'"
            }
            val host = uri.host?.lowercase(Locale.ROOT)
            require(!host.isNullOrBlank()) { "entryPointUrl must specify a host" }
            require(uri.userInfo == null) { "entryPointUrl must not contain userInfo" }
            if (host in LOOPBACK_HOSTS && !allowLoopback) {
                throw IllegalArgumentException(
                    "Loopback host '$host' is refused unless allowLoopbackTlsForTest=true",
                )
            }
            return uri
        }
    }
}

/**
 * Mandatory RegiX audit CallContext required by the Bulgarian Electronic Governance Act (ЗЕУ).
 */
data class RegiXCallContext(
    val serviceUri: String,
    val serviceType: String,
    val employeeIdentifier: String,
    val lawReason: String,
    val administrationOid: String,
    val administrationName: String,
    val remark: String = "",
) {
    init {
        require(serviceUri.isNotBlank()) { "CallContext.serviceUri must not be blank" }
        require(serviceType.isNotBlank()) { "CallContext.serviceType must not be blank" }
        require(employeeIdentifier.isNotBlank()) { "CallContext.employeeIdentifier must not be blank" }
        require(lawReason.isNotBlank()) {
            "CallContext.lawReason is mandatory under the Bulgarian e-Governance Act and must not be blank"
        }
        require(administrationOid.isNotBlank()) { "CallContext.administrationOid must not be blank" }
        require(administrationName.isNotBlank()) { "CallContext.administrationName must not be blank" }
    }
}

/**
 * ГРАО (МРРБ) Civil Registration person record returned via RegiX.
 */
data class GraoPersonRecord(
    val egn: String,
    val firstName: String,
    val middleName: String?,
    val familyName: String,
    val birthDate: LocalDate,
    val nationality: String,
    val permanentAddress: String,
)

/**
 * Driving licence category entitlement issued by МВР-СУМПС.
 */
data class DrivingCategory(
    val code: String,
    val issueDate: LocalDate,
    val expiryDate: LocalDate,
    val restrictions: String? = null,
)

/**
 * МВР-СУМПС Driving Licence record returned via RegiX.
 */
data class MvrDrivingLicenseRecord(
    val egn: String,
    val documentNumber: String,
    val issueDate: LocalDate,
    val expiryDate: LocalDate,
    val issuingAuthority: String,
    val categories: List<DrivingCategory>,
)

/**
 * НЗОК Health Insurance / EHIC record returned via RegiX.
 */
data class NhifHealthRecord(
    val egn: String,
    val isInsured: Boolean,
    val ehicNumber: String?,
    val validUntil: LocalDate?,
    val issuingInstitution: String,
)

/**
 * НАЦИД Higher Education Diploma record returned via RegiX.
 */
data class NacidDiplomaRecord(
    val egn: String,
    val university: String,
    val degree: String,
    val specialty: String,
    val diplomaNumber: String,
    val graduationDate: LocalDate,
)

/**
 * Production-grade Bulgarian RegiX SOAP 1.1 + mTLS authentic-source adapter.
 *
 * Connects over TLS 1.3 mutual-TLS to RegiX EntryPointV2 (`ExecuteSynchronous`),
 * validates Bulgarian EGN before any network I/O, enforces mandatory ЗЕУ `LawReason`,
 * parses responses with an XXE-hardened DOM parser, and fails closed on SOAP faults
 * or RegiX `<HasError>true</HasError>`.
 */
class RegiXAuthenticSourceAdapter(
    private val config: RegiXConfig,
) {
    private val endpointUri: URI = URI(config.entryPointUrl)
    private val httpClient: HttpClient = HttpClient.newBuilder()
        .sslContext(config.mtlsSslContext)
        .sslParameters(
            SSLParameters().apply {
                protocols = arrayOf("TLSv1.3")
                endpointIdentificationAlgorithm = "HTTPS"
            },
        )
        .connectTimeout(config.timeout)
        .followRedirects(HttpClient.Redirect.NEVER)
        .build()

    /**
     * Convenience factory to build a [RegiXCallContext] from [RegiXConfig] defaults and a mandatory [lawReason].
     */
    fun defaultCallContext(
        lawReason: String,
        serviceType: String = "Електронна административна услуга",
        remark: String = "",
    ): RegiXCallContext = RegiXCallContext(
        serviceUri = config.serviceUri,
        serviceType = serviceType,
        employeeIdentifier = config.employeeIdentifier,
        lawReason = lawReason,
        administrationOid = config.administrationOid,
        administrationName = config.administrationName,
        remark = remark,
    )

    /**
     * Queries ГРАО (МРРБ) via RegiX `ValidPersonSearch`.
     */
    fun queryGraoPerson(egn: String, callContext: RegiXCallContext): GraoPersonRecord {
        requireValidEgn(egn)
        val argumentXml = """<ValidPersonRequest xmlns="http://egov.bg/RegiX/GRAO/NBD/ValidPersonRequest"><EGN>${xmlEscape(egn)}</EGN></ValidPersonRequest>"""
        val dataElement = executeSynchronous(OP_GRAO_VALID_PERSON_SEARCH, argumentXml, callContext)
        return GraoPersonRecord(
            egn = requiredText(dataElement, "EGN", egn),
            firstName = requiredText(dataElement, "FirstName"),
            middleName = optionalText(dataElement, "MiddleName"),
            familyName = requiredText(dataElement, "FamilyName"),
            birthDate = parseIsoDate(requiredText(dataElement, "BirthDate"), "BirthDate"),
            nationality = requiredText(dataElement, "Nationality"),
            permanentAddress = requiredText(dataElement, "PermanentAddress"),
        )
    }

    /**
     * Queries МВР-СУМПС Driving Licence data via RegiX `GetPersonalIdentityV3`.
     */
    fun queryMvrDrivingLicense(egn: String, callContext: RegiXCallContext): MvrDrivingLicenseRecord {
        requireValidEgn(egn)
        val argumentXml = """<PersonalIdentityInfoRequest xmlns="http://egov.bg/RegiX/MVR/BDS/PersonalIdentityInfoRequest"><EGN>${xmlEscape(egn)}</EGN></PersonalIdentityInfoRequest>"""
        val dataElement = executeSynchronous(OP_MVR_DRIVING_LICENSE, argumentXml, callContext)
        val categoryElements = findDescendantsByLocalName(dataElement, "DrivingCategory")
        val categories = categoryElements.map { catEl ->
            DrivingCategory(
                code = requiredText(catEl, "Code"),
                issueDate = parseIsoDate(requiredText(catEl, "IssueDate"), "DrivingCategory/IssueDate"),
                expiryDate = parseIsoDate(requiredText(catEl, "ExpiryDate"), "DrivingCategory/ExpiryDate"),
                restrictions = optionalText(catEl, "Restrictions"),
            )
        }
        return MvrDrivingLicenseRecord(
            egn = requiredText(dataElement, "EGN", egn),
            documentNumber = requiredText(dataElement, "DocumentNumber"),
            issueDate = parseIsoDate(requiredText(dataElement, "IssueDate"), "IssueDate"),
            expiryDate = parseIsoDate(requiredText(dataElement, "ExpiryDate"), "ExpiryDate"),
            issuingAuthority = requiredText(dataElement, "IssuingAuthority"),
            categories = categories,
        )
    }

    /**
     * Queries НЗОК Health Insurance / EHIC status via RegiX.
     */
    fun queryNhifHealthInsurance(egn: String, callContext: RegiXCallContext): NhifHealthRecord {
        requireValidEgn(egn)
        val argumentXml = """<HealthInsuranceStatusRequest xmlns="http://egov.bg/RegiX/NHIF/HealthInsuranceStatusRequest"><EGN>${xmlEscape(egn)}</EGN></HealthInsuranceStatusRequest>"""
        val dataElement = executeSynchronous(OP_NHIF_HEALTH_INSURANCE, argumentXml, callContext)
        val isInsuredRaw = requiredText(dataElement, "IsInsured").lowercase(Locale.ROOT)
        val isInsured = when (isInsuredRaw) {
            "true", "1" -> true
            "false", "0" -> false
            else -> throw RegiXException("INVALID_BOOLEAN", "Invalid IsInsured value: '$isInsuredRaw'")
        }
        val validUntil = optionalText(dataElement, "ValidUntil")?.let { parseIsoDate(it, "ValidUntil") }
        return NhifHealthRecord(
            egn = requiredText(dataElement, "EGN", egn),
            isInsured = isInsured,
            ehicNumber = optionalText(dataElement, "EhicNumber"),
            validUntil = validUntil,
            issuingInstitution = requiredText(dataElement, "IssuingInstitution"),
        )
    }

    /**
     * Queries НАЦИД Higher Education Diploma registry via RegiX.
     */
    fun queryNacidDiploma(egn: String, callContext: RegiXCallContext): NacidDiplomaRecord {
        requireValidEgn(egn)
        val argumentXml = """<DiplomaByEgnRequest xmlns="http://egov.bg/RegiX/NACID/DiplomaByEgnRequest"><EGN>${xmlEscape(egn)}</EGN></DiplomaByEgnRequest>"""
        val dataElement = executeSynchronous(OP_NACID_DIPLOMA, argumentXml, callContext)
        return NacidDiplomaRecord(
            egn = requiredText(dataElement, "EGN", egn),
            university = requiredText(dataElement, "University"),
            degree = requiredText(dataElement, "Degree"),
            specialty = requiredText(dataElement, "Specialty"),
            diplomaNumber = requiredText(dataElement, "DiplomaNumber"),
            graduationDate = parseIsoDate(requiredText(dataElement, "GraduationDate"), "GraduationDate"),
        )
    }

    /**
     * Executes a RegiX `ExecuteSynchronous` SOAP 1.1 call over mTLS and returns the validated `<Data>` element.
     */
    internal fun executeSynchronous(
        operation: String,
        argumentXml: String,
        callContext: RegiXCallContext,
    ): Element {
        val soapEnvelope = buildExecuteSynchronousEnvelope(operation, argumentXml, callContext)
        val request = HttpRequest.newBuilder(endpointUri)
            .timeout(config.timeout)
            .header("Content-Type", "text/xml; charset=utf-8")
            .header("SOAPAction", "\"$SOAP_ACTION_EXECUTE_SYNCHRONOUS\"")
            .POST(HttpRequest.BodyPublishers.ofString(soapEnvelope, Charsets.UTF_8))
            .build()

        val response = try {
            httpClient.send(request, HttpResponse.BodyHandlers.ofString(Charsets.UTF_8))
        } catch (ex: Exception) {
            throw RegiXException("TRANSPORT_FAILURE", "RegiX mTLS request failed for $operation: ${ex.message}", ex)
        }

        val body = response.body()
        if (body.isBlank()) {
            throw RegiXException(
                "EMPTY_RESPONSE",
                "RegiX returned empty body with HTTP status ${response.statusCode()}",
            )
        }

        val doc = parseHardenedXml(body)

        // Check for SOAP 1.1 Fault even on HTTP 500
        val faultEl = findFirstByLocalName(doc.documentElement, "Fault")
        if (faultEl != null) {
            val faultCode = optionalText(faultEl, "faultcode") ?: "UNKNOWN"
            val faultString = optionalText(faultEl, "faultstring") ?: "Unspecified SOAP Fault"
            throw RegiXException("SOAP_FAULT", "SOAP Fault [$faultCode]: $faultString")
        }

        if (response.statusCode() != 200) {
            throw RegiXException("HTTP_ERROR", "RegiX returned unexpected HTTP status ${response.statusCode()}")
        }

        val resultEl = findFirstByLocalName(doc.documentElement, "ExecuteSynchronousResult")
            ?: throw RegiXException("MISSING_RESULT", "SOAP response missing ExecuteSynchronousResult")

        val hasError = optionalText(resultEl, "HasError")?.lowercase(Locale.ROOT)
        if (hasError == "true" || hasError == "1") {
            val errMsg = optionalText(resultEl, "Error") ?: "RegiX operation returned HasError=true"
            throw RegiXException("REGIX_OPERATION_ERROR", errMsg)
        }

        val dataEl = findFirstByLocalName(resultEl, "Data")
            ?: throw RegiXException("MISSING_DATA", "RegiX ExecuteSynchronousResult missing Data element")
        val responseContainer = findFirstByLocalName(dataEl, "Response") ?: dataEl
        return responseContainer
    }

    internal fun buildExecuteSynchronousEnvelope(
        operation: String,
        argumentXml: String,
        callContext: RegiXCallContext,
    ): String = buildString {
        append("""<?xml version="1.0" encoding="UTF-8"?>""")
        append("""<soap:Envelope xmlns:soap="$SOAP11_NS" xmlns:reg="$REGIX_ENTRYPOINT_NS">""")
        append("<soap:Body>")
        append("<reg:ExecuteSynchronous>")
        append("<reg:request>")
        append("<reg:Operation>").append(xmlEscape(operation)).append("</reg:Operation>")
        append("<reg:Argument>").append(argumentXml).append("</reg:Argument>")
        append("<reg:CallContext>")
        append("<reg:ServiceURI>").append(xmlEscape(callContext.serviceUri)).append("</reg:ServiceURI>")
        append("<reg:ServiceType>").append(xmlEscape(callContext.serviceType)).append("</reg:ServiceType>")
        append("<reg:EmployeeIdentifier>").append(xmlEscape(callContext.employeeIdentifier)).append("</reg:EmployeeIdentifier>")
        append("<reg:LawReason>").append(xmlEscape(callContext.lawReason)).append("</reg:LawReason>")
        append("<reg:AdministrationOId>").append(xmlEscape(callContext.administrationOid)).append("</reg:AdministrationOId>")
        append("<reg:AdministrationName>").append(xmlEscape(callContext.administrationName)).append("</reg:AdministrationName>")
        if (callContext.remark.isNotEmpty()) {
            append("<reg:Remark>").append(xmlEscape(callContext.remark)).append("</reg:Remark>")
        }
        append("</reg:CallContext>")
        append("</reg:request>")
        append("</reg:ExecuteSynchronous>")
        append("</soap:Body>")
        append("</soap:Envelope>")
    }

    companion object {
        const val SOAP11_NS: String = "http://schemas.xmlsoap.org/soap/envelope/"
        const val REGIX_ENTRYPOINT_NS: String = "http://egov.bg/RegiX/RegiXEntryPointV2"
        const val SOAP_ACTION_EXECUTE_SYNCHRONOUS: String =
            "http://egov.bg/RegiX/RegiXEntryPointV2/IRegiXEntryPointV2/ExecuteSynchronous"

        const val OP_GRAO_VALID_PERSON_SEARCH: String =
            "TechnoLogica.RegiX.GraoNBDAdapter.APIService.INBDAPI.ValidPersonSearch"
        const val OP_MVR_DRIVING_LICENSE: String =
            "TechnoLogica.RegiX.MVRBDSAdapter.APIService.IMVRBDSAPI.GetPersonalIdentityV3"
        const val OP_NHIF_HEALTH_INSURANCE: String =
            "TechnoLogica.RegiX.NHIFAdapter.APIService.INHIFAPI.GetHealthInsuranceStatus"
        const val OP_NACID_DIPLOMA: String =
            "TechnoLogica.RegiX.NACIDAdapter.APIService.INACIDAPI.GetDiplomaByEGN"

        private val EGN_WEIGHTS = intArrayOf(2, 4, 8, 5, 10, 9, 7, 3, 6)

        fun isValidEgn(egn: String): Boolean {
            if (egn.length != 10 || !egn.all { it in '0'..'9' }) return false
            val yy = egn.substring(0, 2).toInt()
            val rawMonth = egn.substring(2, 4).toInt()
            val day = egn.substring(4, 6).toInt()
            val (year, month) = when (rawMonth) {
                in 1..12 -> (1900 + yy) to rawMonth
                in 21..32 -> (1800 + yy) to (rawMonth - 20)
                in 41..52 -> (2000 + yy) to (rawMonth - 40)
                else -> return false
            }
            try {
                LocalDate.of(year, month, day)
            } catch (_: DateTimeException) {
                return false
            }
            var sum = 0
            for (i in 0 until 9) {
                sum += (egn[i] - '0') * EGN_WEIGHTS[i]
            }
            val expected = (sum % 11).let { if (it == 10) 0 else it }
            return expected == (egn[9] - '0')
        }

        private fun requireValidEgn(egn: String) {
            if (!isValidEgn(egn)) {
                throw RegiXException("INVALID_EGN", "Invalid Bulgarian EGN '$egn'; refused before network call")
            }
        }

        internal fun xmlEscape(raw: String): String {
            val sb = StringBuilder(raw.length)
            for (ch in raw) {
                when (ch) {
                    '&' -> sb.append("&amp;")
                    '<' -> sb.append("&lt;")
                    '>' -> sb.append("&gt;")
                    '"' -> sb.append("&quot;")
                    '\'' -> sb.append("&apos;")
                    else -> sb.append(ch)
                }
            }
            return sb.toString()
        }

        internal fun parseHardenedXml(xml: String): Document = try {
            val dbf = DocumentBuilderFactory.newInstance()
            dbf.isNamespaceAware = true
            dbf.isXIncludeAware = false
            dbf.isExpandEntityReferences = false
            dbf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)
            dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
            dbf.setFeature("http://xml.org/sax/features/external-general-entities", false)
            dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false)
            dbf.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false)
            dbf.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "")
            dbf.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "")
            dbf.newDocumentBuilder().parse(InputSource(StringReader(xml)))
        } catch (ex: Exception) {
            throw RegiXException("XML_PARSE_ERROR", "Rejected malformed or unsafe XML response", ex)
        }

        private fun findDescendantsByLocalName(root: Element, localName: String): List<Element> {
            val result = mutableListOf<Element>()
            fun walk(node: Node) {
                val children = node.childNodes
                for (i in 0 until children.length) {
                    val child = children.item(i)
                    if (child is Element) {
                        val name = child.localName ?: child.nodeName.substringAfter(':')
                        if (name == localName) {
                            result.add(child)
                        }
                        walk(child)
                    }
                }
            }
            walk(root)
            return result
        }

        private fun findFirstByLocalName(root: Element, localName: String): Element? {
            val rootName = root.localName ?: root.nodeName.substringAfter(':')
            if (rootName == localName) return root
            return findDescendantsByLocalName(root, localName).firstOrNull()
        }

        private fun optionalText(root: Element, localName: String): String? =
            findFirstByLocalName(root, localName)?.textContent?.trim()?.takeIf { it.isNotEmpty() }

        private fun requiredText(root: Element, localName: String, fallback: String? = null): String =
            optionalText(root, localName)
                ?: fallback
                ?: throw RegiXException("MISSING_FIELD", "RegiX response missing required field '$localName'")

        private fun parseIsoDate(raw: String, fieldName: String): LocalDate = try {
            LocalDate.parse(raw.take(10))
        } catch (ex: DateTimeParseException) {
            throw RegiXException("INVALID_DATE", "Invalid ISO date in $fieldName: '$raw'", ex)
        }
    }
}
