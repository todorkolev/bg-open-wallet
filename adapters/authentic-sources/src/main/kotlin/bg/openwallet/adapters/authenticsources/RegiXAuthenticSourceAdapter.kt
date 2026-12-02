package bg.openwallet.adapters.authenticsources

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.StringReader
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.URI
import java.net.UnknownHostException
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.ByteBuffer
import java.time.DateTimeException
import java.time.Duration
import java.time.LocalDate
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.format.DateTimeParseException
import java.util.Locale
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CompletionStage
import java.util.concurrent.Flow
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
            require(uri.rawQuery == null && uri.rawFragment == null) {
                "entryPointUrl must not contain query or fragment"
            }
            validateRegiXHost(host, allowLoopback, requireDnsResolution = false)
            return uri
        }

        internal fun validateRegiXHost(
            rawHost: String,
            allowLoopback: Boolean,
            requireDnsResolution: Boolean,
        ) {
            val bareHost = rawHost.trim().removePrefix("[").removeSuffix("]").lowercase(Locale.ROOT)
            require(bareHost.isNotEmpty()) { "RegiX host must not be blank" }
            if (!allowLoopback && (bareHost == "localhost" || bareHost.endsWith(".localhost"))) {
                throw IllegalArgumentException(
                    "Loopback host '$bareHost' is refused unless allowLoopbackTlsForTest=true",
                )
            }
            val addresses = try {
                InetAddress.getAllByName(bareHost)
            } catch (ex: UnknownHostException) {
                if (requireDnsResolution) {
                    throw IllegalArgumentException("Failed to resolve RegiX host '$bareHost'", ex)
                }
                return
            }
            require(addresses.isNotEmpty()) { "RegiX host '$bareHost' resolved to no IP addresses" }
            for (addr in addresses) {
                if (isBlockedRegiXAddress(addr, allowLoopback)) {
                    throw IllegalArgumentException(
                        "Disallowed RegiX SSRF target host '$bareHost' (${addr.hostAddress})",
                    )
                }
            }
        }

        private fun isBlockedRegiXAddress(addr: InetAddress, allowLoopback: Boolean): Boolean {
            if (addr.isLoopbackAddress) return !allowLoopback
            if (addr.isAnyLocalAddress || addr.isLinkLocalAddress || addr.isSiteLocalAddress || addr.isMulticastAddress) {
                return true
            }
            val bytes = addr.address
            return when (addr) {
                is Inet4Address -> isBlockedRegiXIpv4(bytes, 0, allowLoopback)
                is Inet6Address -> {
                    val isV4Mapped = (0..9).all { bytes[it] == 0.toByte() } &&
                        bytes[10] == 0xFF.toByte() && bytes[11] == 0xFF.toByte()
                    if (isV4Mapped) {
                        isBlockedRegiXIpv4(bytes, 12, allowLoopback)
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

        private fun isBlockedRegiXIpv4(bytes: ByteArray, offset: Int, allowLoopback: Boolean): Boolean {
            val b0 = bytes[offset].toInt() and 0xFF
            val b1 = bytes[offset + 1].toInt() and 0xFF
            if (b0 == 127) return !allowLoopback
            if (b0 == 0 || b0 == 10 || b0 >= 224) return true
            if (b0 == 100 && (b1 and 0xC0) == 64) return true
            if (b0 == 169 && b1 == 254) return true
            if (b0 == 172 && b1 in 16..31) return true
            if (b0 == 192 && b1 == 168) return true
            return false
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
        RegiXAuthenticSourceAdapter.requireLegalXmlChars(serviceUri, "CallContext.serviceUri")
        RegiXAuthenticSourceAdapter.requireLegalXmlChars(serviceType, "CallContext.serviceType")
        RegiXAuthenticSourceAdapter.requireLegalXmlChars(employeeIdentifier, "CallContext.employeeIdentifier")
        RegiXAuthenticSourceAdapter.requireLegalXmlChars(lawReason, "CallContext.lawReason")
        RegiXAuthenticSourceAdapter.requireLegalXmlChars(administrationOid, "CallContext.administrationOid")
        RegiXAuthenticSourceAdapter.requireLegalXmlChars(administrationName, "CallContext.administrationName")
        RegiXAuthenticSourceAdapter.requireLegalXmlChars(remark, "CallContext.remark")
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
) : AutoCloseable {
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

    override fun close() {
        httpClient.close()
    }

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
        val recordEl = executeSynchronous(OP_GRAO_VALID_PERSON_SEARCH, argumentXml, callContext)
        val returnedEgn = requireMatchingEgn(recordEl, egn)
        return GraoPersonRecord(
            egn = returnedEgn,
            firstName = requiredDirectChildText(recordEl, "FirstName"),
            middleName = optionalDirectChildText(recordEl, "MiddleName"),
            familyName = requiredDirectChildText(recordEl, "FamilyName"),
            birthDate = parseIsoDate(requiredDirectChildText(recordEl, "BirthDate"), "BirthDate"),
            nationality = requiredDirectChildText(recordEl, "Nationality"),
            permanentAddress = requiredDirectChildText(recordEl, "PermanentAddress"),
        )
    }

    /**
     * Queries МВР-СУМПС Driving Licence data via RegiX `GetPersonalIdentityV3`.
     */
    fun queryMvrDrivingLicense(egn: String, callContext: RegiXCallContext): MvrDrivingLicenseRecord {
        requireValidEgn(egn)
        val argumentXml = """<PersonalIdentityInfoRequest xmlns="http://egov.bg/RegiX/MVR/BDS/PersonalIdentityInfoRequest"><EGN>${xmlEscape(egn)}</EGN></PersonalIdentityInfoRequest>"""
        val recordEl = executeSynchronous(OP_MVR_DRIVING_LICENSE, argumentXml, callContext)
        val returnedEgn = requireMatchingEgn(recordEl, egn)
        val categoriesContainer = directChildByLocalName(recordEl, "Categories")
        val categoryElements = if (categoriesContainer != null) {
            directChildrenByLocalName(categoriesContainer, "DrivingCategory")
        } else {
            directChildrenByLocalName(recordEl, "DrivingCategory")
        }
        val categories = categoryElements.map { catEl ->
            DrivingCategory(
                code = requiredDirectChildText(catEl, "Code"),
                issueDate = parseIsoDate(requiredDirectChildText(catEl, "IssueDate"), "DrivingCategory/IssueDate"),
                expiryDate = parseIsoDate(requiredDirectChildText(catEl, "ExpiryDate"), "DrivingCategory/ExpiryDate"),
                restrictions = optionalDirectChildText(catEl, "Restrictions"),
            )
        }
        return MvrDrivingLicenseRecord(
            egn = returnedEgn,
            documentNumber = requiredDirectChildText(recordEl, "DocumentNumber"),
            issueDate = parseIsoDate(requiredDirectChildText(recordEl, "IssueDate"), "IssueDate"),
            expiryDate = parseIsoDate(requiredDirectChildText(recordEl, "ExpiryDate"), "ExpiryDate"),
            issuingAuthority = requiredDirectChildText(recordEl, "IssuingAuthority"),
            categories = categories,
        )
    }

    /**
     * Queries НЗОК Health Insurance / EHIC status via RegiX.
     */
    fun queryNhifHealthInsurance(egn: String, callContext: RegiXCallContext): NhifHealthRecord {
        requireValidEgn(egn)
        val argumentXml = """<HealthInsuranceStatusRequest xmlns="http://egov.bg/RegiX/NHIF/HealthInsuranceStatusRequest"><EGN>${xmlEscape(egn)}</EGN></HealthInsuranceStatusRequest>"""
        val recordEl = executeSynchronous(OP_NHIF_HEALTH_INSURANCE, argumentXml, callContext)
        val returnedEgn = requireMatchingEgn(recordEl, egn)
        val isInsuredRaw = requiredDirectChildText(recordEl, "IsInsured").lowercase(Locale.ROOT)
        val isInsured = when (isInsuredRaw) {
            "true", "1" -> true
            "false", "0" -> false
            else -> throw RegiXException("INVALID_BOOLEAN", "Invalid IsInsured value: '$isInsuredRaw'")
        }
        val validUntil = optionalDirectChildText(recordEl, "ValidUntil")?.let { parseIsoDate(it, "ValidUntil") }
        return NhifHealthRecord(
            egn = returnedEgn,
            isInsured = isInsured,
            ehicNumber = optionalDirectChildText(recordEl, "EhicNumber"),
            validUntil = validUntil,
            issuingInstitution = requiredDirectChildText(recordEl, "IssuingInstitution"),
        )
    }

    /**
     * Queries НАЦИД Higher Education Diploma registry via RegiX.
     */
    fun queryNacidDiploma(egn: String, callContext: RegiXCallContext): NacidDiplomaRecord {
        requireValidEgn(egn)
        val argumentXml = """<DiplomaByEgnRequest xmlns="http://egov.bg/RegiX/NACID/DiplomaByEgnRequest"><EGN>${xmlEscape(egn)}</EGN></DiplomaByEgnRequest>"""
        val recordEl = executeSynchronous(OP_NACID_DIPLOMA, argumentXml, callContext)
        val returnedEgn = requireMatchingEgn(recordEl, egn)
        return NacidDiplomaRecord(
            egn = returnedEgn,
            university = requiredDirectChildText(recordEl, "University"),
            degree = requiredDirectChildText(recordEl, "Degree"),
            specialty = requiredDirectChildText(recordEl, "Specialty"),
            diplomaNumber = requiredDirectChildText(recordEl, "DiplomaNumber"),
            graduationDate = parseIsoDate(requiredDirectChildText(recordEl, "GraduationDate"), "GraduationDate"),
        )
    }

    /**
     * Executes a RegiX `ExecuteSynchronous` SOAP 1.1 call over mTLS and returns the validated inner
     * registry response element inside `<soap:Body>/<reg:ExecuteSynchronousResponse>/<reg:ExecuteSynchronousResult>/<reg:Data>/<reg:Response>`.
     */
    internal fun executeSynchronous(
        operation: String,
        argumentXml: String,
        callContext: RegiXCallContext,
    ): Element {
        try {
            RegiXConfig.validateRegiXHost(
                rawHost = endpointUri.host ?: "",
                allowLoopback = config.allowLoopbackTlsForTest,
                requireDnsResolution = true,
            )
        } catch (ex: Exception) {
            throw RegiXException("TRANSPORT_SECURITY_ERROR", "RegiX target host rejected: ${ex.message}", ex)
        }

        val soapEnvelope = buildExecuteSynchronousEnvelope(operation, argumentXml, callContext)
        val request = HttpRequest.newBuilder(endpointUri)
            .timeout(config.timeout)
            .header("Content-Type", "text/xml; charset=utf-8")
            .header("SOAPAction", "\"$SOAP_ACTION_EXECUTE_SYNCHRONOUS\"")
            .POST(HttpRequest.BodyPublishers.ofString(soapEnvelope, Charsets.UTF_8))
            .build()

        val response = try {
            httpClient.send(request, boundedRegiXBodyHandler(MAX_RESPONSE_BYTES))
        } catch (ex: Exception) {
            val oversized = findRegiXCause<RegiXResponseTooLargeException>(ex)
            if (oversized != null) {
                throw RegiXException(
                    "RESPONSE_TOO_LARGE",
                    oversized.message ?: "RegiX response exceeded $MAX_RESPONSE_BYTES bytes",
                    oversized,
                )
            }
            throw RegiXException("TRANSPORT_FAILURE", "RegiX mTLS request failed for $operation: ${ex.message}", ex)
        }

        val negotiatedProtocol = response.sslSession().orElse(null)?.protocol
        if (negotiatedProtocol != "TLSv1.3") {
            throw RegiXException(
                "INSECURE_TRANSPORT",
                "RegiX server negotiated non-TLSv1.3 protocol: $negotiatedProtocol",
            )
        }

        val body = response.body().decodeToString()
        if (body.isBlank()) {
            throw RegiXException(
                "EMPTY_RESPONSE",
                "RegiX returned empty body with HTTP status ${response.statusCode()}",
            )
        }

        val doc = parseHardenedXml(body)
        val envelopeEl = doc.documentElement
        if (envelopeEl.namespaceURI != SOAP11_NS || envelopeEl.localName != "Envelope") {
            throw RegiXException(
                "INVALID_SOAP_ENVELOPE",
                "Expected {$SOAP11_NS}Envelope root element, got {${envelopeEl.namespaceURI}}${envelopeEl.localName}",
            )
        }
        val bodyEl = requireSingleDirectChildElementNs(
            parent = envelopeEl,
            namespaceUri = SOAP11_NS,
            localName = "Body",
            missingCode = "MISSING_SOAP_BODY",
            missingMessage = "SOAP Envelope missing direct soap:Body element",
        )

        // Check for direct SOAP 1.1 Fault even on HTTP 500
        val faultEl = directChildrenElementNs(bodyEl, SOAP11_NS, "Fault").firstOrNull()
        if (faultEl != null) {
            val faultCode = optionalDirectChildText(faultEl, "faultcode") ?: "UNKNOWN"
            val faultString = optionalDirectChildText(faultEl, "faultstring") ?: "Unspecified SOAP Fault"
            throw RegiXException("SOAP_FAULT", "SOAP Fault [$faultCode]: $faultString")
        }

        if (response.statusCode() != 200) {
            throw RegiXException("HTTP_ERROR", "RegiX returned unexpected HTTP status ${response.statusCode()}")
        }

        val syncRespEl = requireSingleDirectChildElementNs(
            parent = bodyEl,
            namespaceUri = REGIX_ENTRYPOINT_NS,
            localName = "ExecuteSynchronousResponse",
            missingCode = "MISSING_RESULT",
            missingMessage = "SOAP Body missing reg:ExecuteSynchronousResponse",
        )
        val resultEl = requireSingleDirectChildElementNs(
            parent = syncRespEl,
            namespaceUri = REGIX_ENTRYPOINT_NS,
            localName = "ExecuteSynchronousResult",
            missingCode = "MISSING_RESULT",
            missingMessage = "SOAP response missing reg:ExecuteSynchronousResult",
        )

        // Fail closed if HasError is missing, duplicated, or not explicitly false/0
        val hasErrorEl = requireSingleDirectChildElementNs(
            parent = resultEl,
            namespaceUri = REGIX_ENTRYPOINT_NS,
            localName = "HasError",
            missingCode = "MISSING_HAS_ERROR",
            missingMessage = "RegiX ExecuteSynchronousResult missing required HasError element",
        )
        val hasError = hasErrorEl.textContent?.trim()?.lowercase(Locale.ROOT)
        when (hasError) {
            "true", "1" -> {
                val errMsg = directChildrenElementNs(resultEl, REGIX_ENTRYPOINT_NS, "Error").firstOrNull()
                    ?.textContent?.trim()?.takeIf { it.isNotEmpty() }
                    ?: "RegiX operation returned HasError=true"
                throw RegiXException("REGIX_OPERATION_ERROR", errMsg)
            }
            "false", "0" -> Unit
            else -> throw RegiXException(
                "INVALID_HAS_ERROR",
                "RegiX ExecuteSynchronousResult has invalid HasError value: '$hasError'",
            )
        }

        val dataEl = requireSingleDirectChildElementNs(
            parent = resultEl,
            namespaceUri = REGIX_ENTRYPOINT_NS,
            localName = "Data",
            missingCode = "MISSING_DATA",
            missingMessage = "RegiX ExecuteSynchronousResult missing reg:Data element",
        )
        val responseContainer = requireSingleDirectChildElementNs(
            parent = dataEl,
            namespaceUri = REGIX_ENTRYPOINT_NS,
            localName = "Response",
            missingCode = "MISSING_DATA",
            missingMessage = "RegiX Data missing direct reg:Response element",
        )

        val innerChildren = directChildElements(responseContainer)
        if (innerChildren.size != 1) {
            throw RegiXException(
                "INVALID_RESPONSE_DATA",
                "Expected exactly 1 registry response element under reg:Response, found ${innerChildren.size}",
            )
        }
        return innerChildren.single()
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

        private const val MAX_RESPONSE_BYTES: Int = 2 * 1024 * 1024
        private val EGN_WEIGHTS = intArrayOf(2, 4, 8, 5, 10, 9, 7, 3, 6)
        private val EXACT_ISO_DATE_REGEX = Regex("^\\d{4}-\\d{2}-\\d{2}$")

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
                throw RegiXException("INVALID_EGN", "Invalid Bulgarian EGN checksum or calendar date; refused before network call")
            }
        }

        private fun requireMatchingEgn(recordEl: Element, expectedEgn: String): String {
            val egnElements = directChildrenByLocalName(recordEl, "EGN")
            if (egnElements.isEmpty()) {
                throw RegiXException("EGN_MISMATCH", "RegiX registry response missing mandatory EGN element")
            }
            if (egnElements.size > 1) {
                throw RegiXException(
                    "AMBIGUOUS_XML_ELEMENT",
                    "RegiX registry response contains ${egnElements.size} EGN elements; expected exactly 1",
                )
            }
            val returnedEgn = egnElements.single().textContent?.trim()?.takeIf { it.isNotEmpty() }
                ?: throw RegiXException("EGN_MISMATCH", "RegiX registry response missing mandatory EGN element")
            if (returnedEgn != expectedEgn) {
                throw RegiXException("EGN_MISMATCH", "RegiX registry response EGN does not match queried EGN")
            }
            return returnedEgn
        }

        internal fun requireLegalXmlChars(value: String, fieldName: String) {
            for (ch in value) {
                val code = ch.code
                val isIllegalControl = (code in 0x00..0x08) || code == 0x0B || code == 0x0C || (code in 0x0E..0x1F)
                if (isIllegalControl) {
                    throw IllegalArgumentException(
                        "$fieldName contains illegal XML 1.0 control character (0x${code.toString(16)})",
                    )
                }
            }
        }

        internal fun xmlEscape(raw: String): String {
            requireLegalXmlChars(raw, "XML value")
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

        private fun directChildElements(parent: Element): List<Element> {
            val result = mutableListOf<Element>()
            val children = parent.childNodes
            for (i in 0 until children.length) {
                val child = children.item(i)
                if (child.nodeType == Node.ELEMENT_NODE && child is Element) {
                    result.add(child)
                }
            }
            return result
        }

        private fun directChildrenElementNs(
            parent: Element,
            namespaceUri: String,
            localName: String,
        ): List<Element> = directChildElements(parent).filter {
            it.namespaceURI == namespaceUri && it.localName == localName
        }

        private fun requireSingleDirectChildElementNs(
            parent: Element,
            namespaceUri: String,
            localName: String,
            missingCode: String,
            missingMessage: String,
        ): Element {
            val matches = directChildrenElementNs(parent, namespaceUri, localName)
            if (matches.isEmpty()) {
                throw RegiXException(missingCode, missingMessage)
            }
            if (matches.size > 1) {
                throw RegiXException(
                    "AMBIGUOUS_XML_ELEMENT",
                    "Expected exactly 1 <$localName> element, found ${matches.size}",
                )
            }
            return matches.single()
        }

        private fun directChildrenByLocalName(parent: Element, localName: String): List<Element> =
            directChildElements(parent).filter {
                (it.localName ?: it.nodeName.substringAfter(':')) == localName
            }

        private fun directChildByLocalName(parent: Element, localName: String): Element? =
            directChildrenByLocalName(parent, localName).firstOrNull()

        private fun optionalDirectChildText(parent: Element, localName: String): String? =
            directChildByLocalName(parent, localName)?.textContent?.trim()?.takeIf { it.isNotEmpty() }

        private fun requiredDirectChildText(parent: Element, localName: String): String =
            optionalDirectChildText(parent, localName)
                ?: throw RegiXException("MISSING_FIELD", "RegiX response missing required field '$localName'")

        internal fun parseIsoDate(raw: String, fieldName: String): LocalDate {
            val trimmed = raw.trim()
            if (EXACT_ISO_DATE_REGEX.matches(trimmed)) {
                return try {
                    LocalDate.parse(trimmed)
                } catch (ex: DateTimeParseException) {
                    throw RegiXException("INVALID_DATE", "Invalid ISO date in $fieldName: '$trimmed'", ex)
                }
            }
            try {
                return OffsetDateTime.parse(trimmed).toLocalDate()
            } catch (_: DateTimeParseException) {
                // Fall through to LocalDateTime
            }
            try {
                return LocalDateTime.parse(trimmed).toLocalDate()
            } catch (ex: DateTimeParseException) {
                throw RegiXException("INVALID_DATE", "Invalid ISO date in $fieldName: '$trimmed'", ex)
            }
        }

        private class RegiXResponseTooLargeException(message: String) : IOException(message)

        private inline fun <reified T : Throwable> findRegiXCause(failure: Throwable): T? {
            var current: Throwable? = failure
            while (current != null) {
                if (current is T) return current
                current = current.cause
            }
            return null
        }

        private fun boundedRegiXBodyHandler(maxBytes: Int): HttpResponse.BodyHandler<ByteArray> =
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
                                RegiXResponseTooLargeException(
                                    "RegiX Content-Length ${declared.asLong} exceeds $maxBytes bytes",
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
                                    RegiXResponseTooLargeException("RegiX response body exceeded $maxBytes bytes"),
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
    }
}
