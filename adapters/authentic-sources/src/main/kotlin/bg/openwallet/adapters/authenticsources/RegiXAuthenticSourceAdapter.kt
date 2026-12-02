package bg.openwallet.adapters.authenticsources

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.StringReader
import java.math.BigDecimal
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.URI
import java.net.UnknownHostException
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.net.http.HttpTimeoutException
import java.nio.ByteBuffer
import java.security.Key
import java.security.cert.CertPathValidator
import java.security.cert.CertificateFactory
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import java.time.DateTimeException
import java.time.Duration
import java.time.Instant
import java.time.LocalDate
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.format.DateTimeParseException
import java.util.Date
import java.util.Locale
import java.util.UUID
import java.util.concurrent.CancellationException
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CompletionStage
import java.util.concurrent.ExecutionException
import java.util.concurrent.Flow
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import javax.net.ssl.SSLContext
import javax.security.auth.x500.X500Principal
import javax.xml.XMLConstants
import javax.xml.crypto.AlgorithmMethod
import javax.xml.crypto.KeySelector
import javax.xml.crypto.KeySelectorException
import javax.xml.crypto.KeySelectorResult
import javax.xml.crypto.XMLCryptoContext
import javax.xml.crypto.dsig.CanonicalizationMethod
import javax.xml.crypto.dsig.DigestMethod
import javax.xml.crypto.dsig.Reference
import javax.xml.crypto.dsig.SignatureMethod
import javax.xml.crypto.dsig.Transform
import javax.xml.crypto.dsig.XMLSignatureFactory
import javax.xml.crypto.dsig.dom.DOMValidateContext
import javax.xml.crypto.dsig.keyinfo.KeyInfo
import javax.xml.crypto.dsig.keyinfo.X509Data
import javax.xml.parsers.DocumentBuilderFactory
import org.w3c.dom.Document
import org.w3c.dom.Element
import org.w3c.dom.Node
import org.xml.sax.InputSource

/**
 * Failure thrown by [RegiXAuthenticSourceAdapter] on transport, SOAP Fault,
 * RegiX `<HasError>true</HasError>`, XML security, signature, or input validation refusal.
 *
 * A-M5: messages never carry raw server-supplied fault or error text, nor personal data.
 */
class RegiXException(
    val code: String,
    message: String,
    cause: Throwable? = null,
) : RuntimeException("$code: $message", cause)

/**
 * The two endpoints published by the RegiX `RegiXEntryPoint` WSDL (`targetNamespace="http://tempuri.org/"`).
 *
 * - [WS_HTTP]: `WSHttpBinding_IRegiXEntryPoint`, SOAP 1.2 + WS-Addressing 1.0 at `…/RegiXEntryPoint.svc`.
 * - [BASIC_HTTP]: `BasicHttpBinding_IRegiXEntryPoint`, SOAP 1.1 at `…/RegiXEntryPoint.svc/basic`.
 *
 * Both require a TLS client certificate (`sp:HttpsToken RequireClientCertificate="true"`).
 */
enum class RegiXBinding(val soapNamespace: String, val pathSuffix: String) {
    WS_HTTP("http://www.w3.org/2003/05/soap-envelope", "/RegiXEntryPoint.svc"),
    BASIC_HTTP("http://schemas.xmlsoap.org/soap/envelope/", "/RegiXEntryPoint.svc/basic"),
}

/**
 * A RegiX adapter operation: the fully-qualified operation name plus the qualified request and
 * response root elements from its published XSD (info-regix.egov.bg operation catalogue).
 */
data class RegiXOperation(
    val name: String,
    val requestNamespace: String,
    val requestElement: String,
    val responseNamespace: String,
    val responseElement: String,
)

/**
 * Fail-closed configuration for the Bulgarian RegiX `RegiXEntryPoint` + mTLS authentic-source adapter.
 *
 * [signResult] (default `true`) sends `SignResult=true` and requires the `ExecuteSynchronousResult`
 * XMLDSig over the `Data` container to verify under a certificate anchored in
 * [resultSignerTrustAnchors]. When supplied, [expectedResultSignerIdentity] also requires an exact
 * X.500 subject match on the end-entity signer. [allowStatePrivateNetwork] permits RFC 1918 targets (the state
 * administration network) and is off by default.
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
    val binding: RegiXBinding = RegiXBinding.BASIC_HTTP,
    val tlsTransportPolicy: TlsTransportPolicy = TlsTransportPolicy.TLS_1_3_ONLY,
    val allowStatePrivateNetwork: Boolean = false,
    val signResult: Boolean = true,
    val resultSignerTrustAnchors: List<X509Certificate> = emptyList(),
    val returnAccessMatrix: Boolean = false,
    val employeeEgn: String? = null,
    val employeeNames: String? = null,
    val employeeAdditionalIdentifier: String? = null,
    val employeePosition: String? = null,
    val responsiblePersonIdentifier: String? = null,
    val expectedResultSignerIdentity: X500Principal? = null,
) {
    init {
        val uri = parseAndValidateHttpsUri(entryPointUrl, allowLoopbackTlsForTest, allowStatePrivateNetwork)
        require(!uri.host.isNullOrBlank()) { "entryPointUrl must contain a host" }
        require(uri.path.orEmpty().lowercase(Locale.ROOT).endsWith(binding.pathSuffix.lowercase(Locale.ROOT))) {
            "entryPointUrl path must end with '${binding.pathSuffix}' for $binding"
        }
        require(administrationOid.isNotBlank()) { "administrationOid must not be blank" }
        require(administrationName.isNotBlank()) { "administrationName must not be blank" }
        require(serviceUri.isNotBlank()) { "serviceUri must not be blank" }
        require(employeeIdentifier.isNotBlank()) { "employeeIdentifier must not be blank" }
        require(!timeout.isZero && !timeout.isNegative) { "timeout must be positive" }
        require(!signResult || resultSignerTrustAnchors.isNotEmpty()) {
            "signResult=true requires at least one resultSignerTrustAnchors certificate"
        }
        require(employeeEgn == null || RegiXAuthenticSourceAdapter.isValidEgn(employeeEgn)) {
            "employeeEgn must be a valid Bulgarian EGN"
        }
        listOfNotNull(employeeNames, employeeAdditionalIdentifier, employeePosition, responsiblePersonIdentifier)
            .forEach { RegiXAuthenticSourceAdapter.requireLegalXmlChars(it, "RegiXConfig employee field") }
        TlsTransportPolicies.requirePermitted(tlsTransportPolicy, uri.host, allowLoopbackTlsForTest)
    }

    /** A-M5: credentials, employee identity and SSL material are never rendered. */
    override fun toString(): String =
        "RegiXConfig(entryPointUrl=$entryPointUrl, administrationOid=$administrationOid, " +
            "administrationName=$administrationName, serviceUri=[REDACTED], employeeIdentifier=[REDACTED], " +
            "mtlsSslContext=[REDACTED], timeout=$timeout, allowLoopbackTlsForTest=$allowLoopbackTlsForTest, " +
            "binding=$binding, tlsTransportPolicy=$tlsTransportPolicy, allowStatePrivateNetwork=$allowStatePrivateNetwork, " +
            "signResult=$signResult, resultSignerTrustAnchors=${resultSignerTrustAnchors.size}, " +
            "returnAccessMatrix=$returnAccessMatrix, employeeEgn=${redactedOrNull(employeeEgn)}, " +
            "employeeNames=${redactedOrNull(employeeNames)}, " +
            "employeeAdditionalIdentifier=${redactedOrNull(employeeAdditionalIdentifier)}, " +
            "employeePosition=${redactedOrNull(employeePosition)}, " +
            "responsiblePersonIdentifier=${redactedOrNull(responsiblePersonIdentifier)})"

    companion object {
        internal fun parseAndValidateHttpsUri(rawUrl: String, allowLoopback: Boolean, allowStatePrivateNetwork: Boolean = false): URI {
            require(rawUrl.isNotBlank()) { "entryPointUrl must not be blank" }
            val uri = try {
                URI(rawUrl)
            } catch (ex: Exception) {
                throw IllegalArgumentException("entryPointUrl is not a valid URI", ex)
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
            validateRegiXHost(host, allowLoopback, requireDnsResolution = false, allowStatePrivateNetwork = allowStatePrivateNetwork)
            return uri
        }

        internal fun validateRegiXHost(
            rawHost: String,
            allowLoopback: Boolean,
            requireDnsResolution: Boolean,
            allowStatePrivateNetwork: Boolean = false,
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
                if (isBlockedRegiXAddress(addr, allowLoopback, allowStatePrivateNetwork)) {
                    throw IllegalArgumentException(
                        "Disallowed RegiX SSRF target host '$bareHost' (${addr.hostAddress})",
                    )
                }
            }
        }

        private fun isBlockedRegiXAddress(addr: InetAddress, allowLoopback: Boolean, allowPrivate: Boolean): Boolean {
            if (addr.isLoopbackAddress) return !allowLoopback
            if (addr.isAnyLocalAddress || addr.isLinkLocalAddress || addr.isMulticastAddress) return true
            val bytes = addr.address
            return when (addr) {
                is Inet4Address -> isBlockedRegiXIpv4(bytes, 0, allowLoopback, allowPrivate)
                is Inet6Address -> {
                    val isV4Mapped = (0..9).all { bytes[it] == 0.toByte() } &&
                        bytes[10] == 0xFF.toByte() && bytes[11] == 0xFF.toByte()
                    if (isV4Mapped) {
                        isBlockedRegiXIpv4(bytes, 12, allowLoopback, allowPrivate)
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

        private fun isBlockedRegiXIpv4(bytes: ByteArray, offset: Int, allowLoopback: Boolean, allowPrivate: Boolean): Boolean {
            val b0 = bytes[offset].toInt() and 0xFF
            val b1 = bytes[offset + 1].toInt() and 0xFF
            if (b0 == 127) return !allowLoopback
            if (b0 == 0 || b0 >= 224) return true
            if (b0 == 100 && (b1 and 0xC0) == 64) return true
            if (b0 == 169 && b1 == 254) return true
            // RFC 1918: the state administration network, opt-in only.
            if (b0 == 10 || (b0 == 172 && b1 in 16..31) || (b0 == 192 && b1 == 168)) return !allowPrivate
            return false
        }
    }
}

/**
 * Mandatory RegiX audit `CallContext` (Bulgarian Electronic Governance Act, ЗЕУ), serialised in the
 * exact WSDL sequence: ServiceURI, ServiceType, EmployeeIdentifier, EmployeeNames,
 * EmployeeAditionalIdentifier, EmployeePosition, AdministrationOId, AdministrationName,
 * ResponsiblePersonIdentifier, LawReason, Remark.
 */
data class RegiXCallContext(
    val serviceUri: String,
    val serviceType: String,
    val employeeIdentifier: String,
    val lawReason: String,
    val administrationOid: String,
    val administrationName: String,
    val remark: String = "",
    val employeeNames: String? = null,
    val employeeAdditionalIdentifier: String? = null,
    val employeePosition: String? = null,
    val responsiblePersonIdentifier: String? = null,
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
        listOfNotNull(employeeNames, employeeAdditionalIdentifier, employeePosition, responsiblePersonIdentifier)
            .forEach { RegiXAuthenticSourceAdapter.requireLegalXmlChars(it, "CallContext employee field") }
    }

    /** A-M5: case numbers, employee identity and free-text remarks are never rendered. */
    override fun toString(): String =
        "RegiXCallContext(serviceUri=[REDACTED], serviceType=$serviceType, employeeIdentifier=[REDACTED], " +
            "lawReason=$lawReason, administrationOid=$administrationOid, administrationName=$administrationName, " +
            "remark=${if (remark.isEmpty()) "" else "[REDACTED]"}, employeeNames=${redactedOrNull(employeeNames)}, " +
            "employeeAdditionalIdentifier=${redactedOrNull(employeeAdditionalIdentifier)}, " +
            "employeePosition=${redactedOrNull(employeePosition)}, " +
            "responsiblePersonIdentifier=${redactedOrNull(responsiblePersonIdentifier)})"
}

private fun redactedOrNull(value: Any?): String = if (value == null) "null" else "[REDACTED]"

/** ГРАО НБД `ValidPersonSearch` (`ValidPersonResponse`): FirstName, SurName, FamilyName, BirthDate, DeathDate. */
data class GraoValidPersonRecord(
    val firstName: String,
    val surName: String?,
    val familyName: String,
    val birthDate: LocalDate,
    val deathDate: LocalDate? = null,
) {
    override fun toString(): String =
        "GraoValidPersonRecord(firstName=[REDACTED], surName=${redactedOrNull(surName)}, familyName=[REDACTED], " +
            "birthDate=[REDACTED], deathDate=${redactedOrNull(deathDate)})"
}

/** ГРАО НБД `PersonDataSearch` (`PersonDataResponse`). */
data class GraoPersonDataRecord(
    val egn: String,
    val firstName: String,
    val surName: String?,
    val familyName: String,
    val latinFirstName: String?,
    val latinSurName: String?,
    val latinFamilyName: String?,
    val genderCode: String?,
    val genderName: String?,
    val birthDate: LocalDate,
    val placeOfBirth: String?,
    val nationalityCode: String?,
    val nationalityName: String?,
    val deathDate: LocalDate?,
) {
    override fun toString(): String =
        "GraoPersonDataRecord(egn=[REDACTED], names=[REDACTED], latinNames=[REDACTED], gender=[REDACTED], " +
            "birthDate=[REDACTED], placeOfBirth=${redactedOrNull(placeOfBirth)}, nationalityCode=$nationalityCode, " +
            "deathDate=${redactedOrNull(deathDate)})"
}

/** ГРАО ПНА `PermanentAddressSearch` (`PermanentAddressResponse`). */
data class GraoPermanentAddressRecord(
    val districtCode: String?,
    val districtName: String,
    val municipalityCode: String?,
    val municipalityName: String,
    val settlementCode: String?,
    val settlementName: String,
    val cityAreaCode: String?,
    val cityArea: String?,
    val locationCode: String?,
    val locationName: String?,
    val buildingNumber: String?,
    val entrance: String?,
    val floor: String?,
    val apartment: String?,
    val fromDate: LocalDate?,
) {
    override fun toString(): String =
        "GraoPermanentAddressRecord(districtName=$districtName, municipalityName=$municipalityName, " +
            "settlementName=[REDACTED], street=[REDACTED], fromDate=${redactedOrNull(fromDate)})"
}

/**
 * МВР-БДС driving-licence category from `GetPersonalIdentityV3` `DLCategоries/DLCategory`.
 * A-M5: restrictions may encode medical conditions and are never rendered.
 */
data class DrivingCategory(
    val category: String,
    val dateCategory: LocalDate?,
    val endDateCategory: LocalDate?,
    val restrictions: List<String> = emptyList(),
) {
    override fun toString(): String =
        "DrivingCategory(category=$category, dateCategory=[REDACTED], endDateCategory=[REDACTED], " +
            "restrictions=${if (restrictions.isEmpty()) "[]" else "[REDACTED]"})"
}

/** МВР-БДС `GetPersonalIdentityV3` (`PersonalIdentityInfoResponse`). */
data class MvrPersonalIdentityRecord(
    val egn: String,
    val identityDocumentNumber: String,
    val documentType: String?,
    val documentActualStatus: String,
    val actualStatusDate: LocalDate?,
    val issueDate: LocalDate?,
    val validDate: LocalDate?,
    val issuerName: String?,
    val firstName: String,
    val surname: String?,
    val familyName: String,
    val firstNameLatin: String?,
    val surnameLatin: String?,
    val lastNameLatin: String?,
    val birthDate: LocalDate?,
    val drivingCategories: List<DrivingCategory>,
    val commonRestrictions: String?,
) {
    override fun toString(): String =
        "MvrPersonalIdentityRecord(egn=[REDACTED], identityDocumentNumber=[REDACTED], documentType=$documentType, " +
            "documentActualStatus=$documentActualStatus, issueDate=${redactedOrNull(issueDate)}, " +
            "validDate=${redactedOrNull(validDate)}, names=[REDACTED], birthDate=${redactedOrNull(birthDate)}, " +
            "drivingCategories=$drivingCategories, commonRestrictions=${redactedOrNull(commonRestrictions)})"
}

/** НАЦИД ПДВО `GetAcademicRecognition` (`AcademicRecognitionResponse`). */
data class NacidAcademicRecognitionRecord(
    val internalAppNum: String,
    val internalAppDate: LocalDate,
    val recognitionStatus: String,
    val recognitionRefusal: String?,
    val firstName: String,
    val middleName: String?,
    val lastName: String,
    val identificatorType: String?,
    val identificatorTypeName: String?,
    val identificator: String?,
    val recognizedEduLevel: String?,
    val recognizedProfQualName: String?,
    val universityOriginalName: String?,
    val universityNameCyrillic: String?,
    val countryNameCyrillic: String?,
    val certificateNums: List<String>,
    val recognizedSpecialities: List<String>,
) {
    override fun toString(): String =
        "NacidAcademicRecognitionRecord(internalAppNum=[REDACTED], internalAppDate=[REDACTED], " +
            "recognitionStatus=[REDACTED], names=[REDACTED], identificator=${redactedOrNull(identificator)}, " +
            "education=[REDACTED], certificateNums=${certificateNums.size}, recognizedSpecialities=${recognizedSpecialities.size})"
}

/** МОН РДСО `GetDiplomaInfo` (`DiplomaDocumentsResponse/DiplomaDocument`), images excluded. */
data class RdsoDiplomaDocumentRecord(
    val studentId: String,
    val idType: String,
    val firstName: String,
    val middleName: String?,
    val lastName: String,
    val documentTypeName: String?,
    val yearGraduated: Int?,
    val printSeries: String?,
    val printNumber: String?,
    val registrationNumber: String?,
    val registrationDate: LocalDate?,
    val schoolName: String?,
    val vetSpecialityName: String?,
    val vetLevelName: String?,
    val educationFormName: String?,
) {
    override fun toString(): String =
        "RdsoDiplomaDocumentRecord(studentId=[REDACTED], idType=$idType, names=[REDACTED], " +
            "documentTypeName=$documentTypeName, yearGraduated=[REDACTED], printNumber=[REDACTED], " +
            "registrationNumber=[REDACTED], schoolName=[REDACTED], speciality=[REDACTED])"
}

/** Result of an asynchronous `Execute` call: the RegiX `ServiceCallID` to poll with `CheckResult`. */
data class RegiXServiceCall(val serviceCallId: BigDecimal)

/**
 * Production-grade Bulgarian RegiX adapter aligned with the published `RegiXEntryPoint` WSDL/XSD.
 *
 * - `ExecuteSynchronous`, `Execute` and `CheckResult` (`http://tempuri.org/`, SOAPAction
 *   `http://tempuri.org/IRegiXEntryPoint/<Operation>`) over WSHttpBinding (SOAP 1.2 + WS-Addressing)
 *   or BasicHttpBinding (SOAP 1.1), always over mutual TLS.
 * - `ServiceRequestData` in schema order: Operation, Argument, EIDToken?, CallContext, CallbackURL?,
 *   EmployeeEGN?, CitizenEGN?, SignResult, ReturnAccessMatrix.
 * - `ServiceResultData` is parsed strictly (IsReady, Data{Request,Response,Matrix?}, ds:Signature,
 *   HasError, Error); the Data container XMLDSig is verified against pinned anchors, the signed
 *   Request echo must equal the sent Argument, and the Response must be the expected element.
 */
class RegiXAuthenticSourceAdapter(
    private val config: RegiXConfig,
) : AutoCloseable {
    private val endpointUri: URI = URI(config.entryPointUrl)
    private val httpClient: HttpClient = HttpClient.newBuilder()
        .sslContext(config.mtlsSslContext)
        .sslParameters(TlsTransportPolicies.sslParameters(config.tlsTransportPolicy))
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
        employeeNames = config.employeeNames,
        employeeAdditionalIdentifier = config.employeeAdditionalIdentifier,
        employeePosition = config.employeePosition,
        responsiblePersonIdentifier = config.responsiblePersonIdentifier,
    )

    /** ГРАО НБД `ValidPersonSearch`: validity, names and birth/death dates of a person by EGN. */
    fun queryGraoValidPerson(egn: String, callContext: RegiXCallContext, eidToken: String? = null): GraoValidPersonRecord {
        requireValidEgn(egn)
        val record = executeSynchronous(GRAO_VALID_PERSON_SEARCH, argument(GRAO_VALID_PERSON_SEARCH, "EGN" to egn), callContext, egn, eidToken)
        return GraoValidPersonRecord(
            firstName = requiredText(record, "FirstName"),
            surName = optionalText(record, "SurName"),
            familyName = requiredText(record, "FamilyName"),
            birthDate = parseIsoDate(requiredText(record, "BirthDate"), "BirthDate"),
            // L7: DeathDate is parsed strictly (malformed -> INVALID_DATE); absent means no recorded death.
            deathDate = optionalText(record, "DeathDate")?.let { parseIsoDate(it, "DeathDate") },
        )
    }

    /** ГРАО НБД `PersonDataSearch`: civil-registry person data by EGN. */
    fun queryGraoPersonData(egn: String, callContext: RegiXCallContext, eidToken: String? = null): GraoPersonDataRecord {
        requireValidEgn(egn)
        val record = executeSynchronous(GRAO_PERSON_DATA_SEARCH, argument(GRAO_PERSON_DATA_SEARCH, "EGN" to egn), callContext, egn, eidToken)
        val names = requiredChild(record, "PersonNames")
        val latin = singleChild(record, "LatinNames")
        val gender = singleChild(record, "Gender")
        val nationality = singleChild(record, "Nationality")
        return GraoPersonDataRecord(
            egn = requireMatchingIdentifier(record, "EGN", egn),
            firstName = requiredText(names, "FirstName"),
            surName = optionalText(names, "SurName"),
            familyName = requiredText(names, "FamilyName"),
            latinFirstName = latin?.let { optionalText(it, "FirstName") },
            latinSurName = latin?.let { optionalText(it, "SurName") },
            latinFamilyName = latin?.let { optionalText(it, "FamilyName") },
            genderCode = gender?.let { optionalText(it, "GenderCode") },
            genderName = gender?.let { optionalText(it, "GenderName") },
            birthDate = parseIsoDate(requiredText(record, "BirthDate"), "BirthDate"),
            placeOfBirth = optionalText(record, "PlaceBirth"),
            nationalityCode = nationality?.let { optionalText(it, "NationalityCode") },
            nationalityName = nationality?.let { optionalText(it, "NationalityName") },
            deathDate = optionalText(record, "DeathDate")?.let { parseIsoDate(it, "DeathDate") },
        )
    }

    /** ГРАО ПНА `PermanentAddressSearch`: permanent address by EGN valid on [searchDate]. */
    fun queryGraoPermanentAddress(
        egn: String,
        searchDate: LocalDate,
        callContext: RegiXCallContext,
        eidToken: String? = null,
    ): GraoPermanentAddressRecord {
        requireValidEgn(egn)
        val arg = argument(GRAO_PERMANENT_ADDRESS_SEARCH, "EGN" to egn, "SearchDate" to searchDate.toString())
        val record = executeSynchronous(GRAO_PERMANENT_ADDRESS_SEARCH, arg, callContext, egn, eidToken)
        return GraoPermanentAddressRecord(
            districtCode = optionalText(record, "DistrictCode"),
            districtName = requiredText(record, "DistrictName"),
            municipalityCode = optionalText(record, "MunicipalityCode"),
            municipalityName = requiredText(record, "MunicipalityName"),
            settlementCode = optionalText(record, "SettlementCode"),
            settlementName = requiredText(record, "SettlementName"),
            cityAreaCode = optionalText(record, "CityAreaCode"),
            cityArea = optionalText(record, "CityArea"),
            locationCode = optionalText(record, "LocationCode"),
            locationName = optionalText(record, "LocationName"),
            buildingNumber = optionalText(record, "BuildingNumber"),
            entrance = optionalText(record, "Entrance"),
            floor = optionalText(record, "Floor"),
            apartment = optionalText(record, "Apartment"),
            fromDate = optionalText(record, "FromDate")?.let { parseIsoDate(it, "FromDate") },
        )
    }

    /**
     * МВР-БДС `GetPersonalIdentityV3`: identity / driving-licence document by document number + EGN.
     * Only `ReturnInformations/ReturnCode=0000` is accepted.
     */
    fun queryMvrPersonalIdentity(
        egn: String,
        identityDocumentNumber: String,
        callContext: RegiXCallContext,
        eidToken: String? = null,
    ): MvrPersonalIdentityRecord {
        requireValidEgn(egn)
        if (!DOCUMENT_NUMBER_REGEX.matches(identityDocumentNumber)) {
            throw RegiXException("INVALID_DOCUMENT_NUMBER", "IdentityDocumentNumber must be 5-20 alphanumeric characters")
        }
        // Element order per PersonalIdentityInfoRequest XSD: IdentityDocumentNumber, EGN.
        val arg = argument(MVR_PERSONAL_IDENTITY_V3, "IdentityDocumentNumber" to identityDocumentNumber, "EGN" to egn)
        val record = executeSynchronous(MVR_PERSONAL_IDENTITY_V3, arg, callContext, egn, eidToken)
        val returnInfo = requiredChild(record, "ReturnInformations")
        val returnCode = requiredText(returnInfo, "ReturnCode")
        if (returnCode != MVR_RETURN_CODE_SUCCESS) {
            val safeCode = if (Regex("^\\d{1,8}$").matches(returnCode)) returnCode else "UNRECOGNIZED"
            throw RegiXException("REGIX_NO_DATA", "MVR GetPersonalIdentityV3 returned ReturnCode=$safeCode")
        }
        val names = requiredChild(record, "PersonNames")
        val categoriesContainers = DL_CATEGORIES_NAMES.flatMap { directChildrenByLocalName(record, it) }
        if (categoriesContainers.size > 1) {
            throw RegiXException("AMBIGUOUS_XML_ELEMENT", "Expected at most 1 DLCategоries container, found ${categoriesContainers.size}")
        }
        val categories = categoriesContainers.firstOrNull()?.let { container ->
            directChildrenByLocalName(container, "DLCategory").map { cat ->
                DrivingCategory(
                    category = requiredText(cat, "Category"),
                    dateCategory = optionalText(cat, "DateCategory")?.let { parseIsoDate(it, "DLCategory/DateCategory") },
                    endDateCategory = optionalText(cat, "EndDateCategory")?.let { parseIsoDate(it, "DLCategory/EndDateCategory") },
                    restrictions = directChildrenByLocalName(cat, "Restrictions").mapNotNull { it.textContent?.trim()?.takeIf(String::isNotEmpty) },
                )
            }
        }.orEmpty()
        val returnedDocument = requiredText(record, "IdentityDocumentNumber")
        if (!returnedDocument.equals(identityDocumentNumber, ignoreCase = true)) {
            throw RegiXException("DOCUMENT_MISMATCH", "RegiX response IdentityDocumentNumber does not match the queried document")
        }
        return MvrPersonalIdentityRecord(
            egn = requireMatchingIdentifier(record, "EGN", egn),
            identityDocumentNumber = returnedDocument,
            documentType = optionalText(record, "DocumentType"),
            documentActualStatus = requiredText(record, "DocumentActualStatus"),
            actualStatusDate = optionalText(record, "ActualStatusDate")?.let { parseIsoDate(it, "ActualStatusDate") },
            issueDate = optionalText(record, "IssueDate")?.let { parseIsoDate(it, "IssueDate") },
            validDate = optionalText(record, "ValidDate")?.let { parseIsoDate(it, "ValidDate") },
            issuerName = optionalText(record, "IssuerName"),
            firstName = requiredText(names, "FirstName"),
            surname = optionalText(names, "Surname"),
            familyName = requiredText(names, "FamilyName"),
            firstNameLatin = optionalText(names, "FirstNameLatin"),
            surnameLatin = optionalText(names, "SurnameLatin"),
            lastNameLatin = optionalText(names, "LastNameLatin"),
            birthDate = optionalText(record, "BirthDate")?.let { parseIsoDate(it, "BirthDate") },
            drivingCategories = categories,
            commonRestrictions = optionalText(record, "DLCommonRestrictions"),
        )
    }

    /** НАЦИД ПДВО `GetAcademicRecognition`: recognition of a foreign higher-education qualification. */
    fun queryNacidAcademicRecognition(
        internalAppNum: String,
        internalAppDate: LocalDate,
        callContext: RegiXCallContext,
        eidToken: String? = null,
    ): NacidAcademicRecognitionRecord {
        if (!APP_NUMBER_REGEX.matches(internalAppNum)) {
            throw RegiXException("INVALID_ARGUMENT", "InternalAppNum must be 1-32 characters of [A-Za-z0-9/-]")
        }
        val arg = argument(
            NACID_ACADEMIC_RECOGNITION,
            "InternalAppNum" to internalAppNum,
            "InternalAppDate" to "${internalAppDate}T00:00:00",
        )
        val record = executeSynchronous(NACID_ACADEMIC_RECOGNITION, arg, callContext, null, eidToken)
        val returnedNum = requiredText(record, "InternalAppNum")
        if (returnedNum != internalAppNum) {
            throw RegiXException("APPLICATION_MISMATCH", "RegiX response InternalAppNum does not match the query")
        }
        val returnedDate = parseIsoDate(requiredText(record, "InternalAppDate"), "InternalAppDate")
        if (returnedDate != internalAppDate) {
            throw RegiXException("APPLICATION_MISMATCH", "RegiX response InternalAppDate does not match the query")
        }
        return NacidAcademicRecognitionRecord(
            internalAppNum = returnedNum,
            internalAppDate = returnedDate,
            recognitionStatus = requiredText(record, "AcademicRecognitionStatus"),
            recognitionRefusal = optionalText(record, "RecognitionRefusal"),
            firstName = requiredText(record, "FirstName"),
            middleName = optionalText(record, "MiddleName"),
            lastName = requiredText(record, "LastName"),
            identificatorType = optionalText(record, "IdentificatorType"),
            identificatorTypeName = optionalText(record, "IdentificatorTypeName"),
            identificator = optionalText(record, "Identificator"),
            recognizedEduLevel = optionalText(record, "RecognizedEduLevel"),
            recognizedProfQualName = optionalText(record, "RecognizedProfQualName"),
            universityOriginalName = optionalText(record, "UniversityOriginalName"),
            universityNameCyrillic = optionalText(record, "UniversityNameCyrillic"),
            countryNameCyrillic = optionalText(record, "CountryNameCyrillic"),
            certificateNums = singleChild(record, "CertificateNums")?.let { listTexts(it, "CertificateNum") }.orEmpty(),
            recognizedSpecialities = singleChild(record, "RecognizedSpecialities")
                ?.let { listTexts(it, "RecognizedSpecialityName") }.orEmpty(),
        )
    }

    /**
     * МОН РДСО `GetDiplomaInfo`: secondary-education diploma documents by student identifier
     * ([idType] `EGN` or `LNCh`) and optional document number. Document images are not retained.
     */
    fun queryRdsoDiplomaInfo(
        studentId: String,
        idType: String,
        documentNumber: String?,
        callContext: RegiXCallContext,
        eidToken: String? = null,
    ): List<RdsoDiplomaDocumentRecord> {
        when (idType) {
            "EGN" -> requireValidEgn(studentId)
            "LNCh" -> if (!isValidLnch(studentId)) {
                throw RegiXException("INVALID_LNCH", "Invalid Bulgarian LNCh checksum; refused before network call")
            }
            else -> throw RegiXException("INVALID_ARGUMENT", "IDType must be EGN or LNCh")
        }
        if (documentNumber != null && !APP_NUMBER_REGEX.matches(documentNumber)) {
            throw RegiXException("INVALID_ARGUMENT", "DocumentNumber must be 1-32 characters of [A-Za-z0-9/-]")
        }
        val fields = listOfNotNull("StudentID" to studentId, "IDType" to idType, documentNumber?.let { "DocumentNumber" to it })
        val arg = argument(RDSO_DIPLOMA_INFO, *fields.toTypedArray())
        val record = executeSynchronous(RDSO_DIPLOMA_INFO, arg, callContext, studentId.takeIf { idType == "EGN" }, eidToken)
        return directChildrenByLocalName(record, "DiplomaDocument").map { doc ->
            val returnedId = requiredText(doc, "intStudentID")
            if (returnedId != studentId) {
                throw RegiXException("IDENTIFIER_MISMATCH", "RegiX diploma document belongs to a different student identifier")
            }
            RdsoDiplomaDocumentRecord(
                studentId = returnedId,
                idType = requiredText(doc, "IDType"),
                firstName = requiredText(doc, "vcName1"),
                middleName = optionalText(doc, "vcName2"),
                lastName = requiredText(doc, "vcName3"),
                documentTypeName = optionalText(doc, "vcDocumentName"),
                yearGraduated = optionalText(doc, "intYearGraduated")?.let {
                    it.toIntOrNull() ?: throw RegiXException("INVALID_FIELD", "intYearGraduated is not an integer")
                },
                printSeries = optionalText(doc, "vcPrnSer"),
                printNumber = optionalText(doc, "vcPrnNo"),
                registrationNumber = optionalText(doc, "vcRegNo1"),
                registrationDate = optionalText(doc, "dtRegDate")?.let { parseIsoDate(it, "dtRegDate") },
                schoolName = optionalText(doc, "vcSchoolName"),
                vetSpecialityName = optionalText(doc, "vcVETSpecialityName"),
                vetLevelName = optionalText(doc, "vcVETLevelName"),
                educationFormName = optionalText(doc, "vcEdFormName"),
            )
        }
    }

    /**
     * Executes RegiX `ExecuteSynchronous` and returns the validated registry response element (the
     * single child of `ExecuteSynchronousResult/Data/Response`).
     */
    fun executeSynchronous(
        operation: RegiXOperation,
        argumentXml: String,
        callContext: RegiXCallContext,
        citizenEgn: String? = null,
        eidToken: String? = null,
    ): Element {
        val expectedArgument = parseArgument(operation, argumentXml)
        val body = buildServiceRequestBody("ExecuteSynchronous", operation, argumentXml, callContext, citizenEgn, eidToken, null)
        val response = exchange("ExecuteSynchronous", operation.name, body)
        val opResponse = requireSingleChildNs(response.body, TEMPURI_NS, "ExecuteSynchronousResponse", "MISSING_RESULT")
        requireOnlyChildren(opResponse, setOf(TEMPURI_NS to "ExecuteSynchronousResult"))
        val result = requireSingleChildNs(opResponse, TEMPURI_NS, "ExecuteSynchronousResult", "MISSING_RESULT")
        return parseServiceResultData(response.document, result, operation, expectedArgument, requireReady = true)
            ?: throw RegiXException("REGIX_NOT_READY", "RegiX ExecuteSynchronous returned IsReady=false")
    }

    /** Submits an asynchronous RegiX `Execute` request and returns its `ServiceCallID`. */
    fun execute(
        operation: RegiXOperation,
        argumentXml: String,
        callContext: RegiXCallContext,
        citizenEgn: String? = null,
        eidToken: String? = null,
        callbackUrl: String? = null,
    ): RegiXServiceCall {
        parseArgument(operation, argumentXml)
        if (callbackUrl != null) RegiXConfig.parseAndValidateHttpsUri(callbackUrl, allowLoopback = false)
        val body = buildServiceRequestBody("Execute", operation, argumentXml, callContext, citizenEgn, eidToken, callbackUrl)
        val response = exchange("Execute", operation.name, body)
        val opResponse = requireSingleChildNs(response.body, TEMPURI_NS, "ExecuteResponse", "MISSING_RESULT")
        val result = requireSingleChildNs(opResponse, TEMPURI_NS, "ExecuteResult", "MISSING_RESULT")
        requireOnlyChildren(result, setOf(TEMPURI_NS to "ServiceCallID", TEMPURI_NS to "HasError", TEMPURI_NS to "Error"))
        checkHasError(result, operation.name)
        val idText = requiredNsText(result, "ServiceCallID")
        if (!SERVICE_CALL_ID_REGEX.matches(idText)) {
            throw RegiXException("INVALID_SERVICE_CALL_ID", "RegiX ServiceCallID must be a positive decimal integer of at most 28 digits")
        }
        return RegiXServiceCall(BigDecimal(idText))
    }

    /**
     * Polls RegiX `CheckResult` for an asynchronous call. Returns `null` while `IsReady=false`; otherwise
     * the validated registry response element, verified exactly like [executeSynchronous].
     */
    fun checkResult(serviceCall: RegiXServiceCall, operation: RegiXOperation, argumentXml: String): Element? {
        val expectedArgument = parseArgument(operation, argumentXml)
        val id = serviceCall.serviceCallId
        if (id.signum() <= 0 || id.scale() > 0 || id.precision().toLong() - id.scale() > MAX_SERVICE_CALL_ID_DIGITS) {
            throw RegiXException("INVALID_SERVICE_CALL_ID", "RegiX ServiceCallID must be a positive decimal integer of at most 28 digits")
        }
        val body = buildString {
            append("<CheckResult xmlns=\"").append(TEMPURI_NS).append("\"><argument>")
            append("<ServiceCallID>").append(id.toPlainString()).append("</ServiceCallID>")
            append("</argument></CheckResult>")
        }
        val response = exchange("CheckResult", operation.name, body)
        val opResponse = requireSingleChildNs(response.body, TEMPURI_NS, "CheckResultResponse", "MISSING_RESULT")
        val result = requireSingleChildNs(opResponse, TEMPURI_NS, "CheckResultResult", "MISSING_RESULT")
        return parseServiceResultData(response.document, result, operation, expectedArgument, requireReady = false)
    }

    private class SoapResponse(val document: Document, val body: Element)

    private fun exchange(soapOperation: String, operationName: String, bodyContent: String): SoapResponse {
        try {
            RegiXConfig.validateRegiXHost(
                rawHost = endpointUri.host ?: "",
                allowLoopback = config.allowLoopbackTlsForTest,
                requireDnsResolution = true,
                allowStatePrivateNetwork = config.allowStatePrivateNetwork,
            )
        } catch (ex: Exception) {
            throw RegiXException("TRANSPORT_SECURITY_ERROR", "RegiX target host rejected: ${ex.message}", ex)
        }
        val action = "$TEMPURI_NS$SERVICE_CONTRACT/$soapOperation"
        val messageId = "urn:uuid:${UUID.randomUUID()}"
        val envelope = buildEnvelope(action, messageId, bodyContent)
        val builder = HttpRequest.newBuilder(endpointUri)
            .timeout(config.timeout)
            .POST(HttpRequest.BodyPublishers.ofString(envelope, Charsets.UTF_8))
        when (config.binding) {
            RegiXBinding.BASIC_HTTP -> builder
                .header("Content-Type", "text/xml; charset=utf-8")
                .header("SOAPAction", "\"$action\"")
            RegiXBinding.WS_HTTP -> builder
                .header("Content-Type", "application/soap+xml; charset=utf-8; action=\"$action\"")
        }
        val request = builder.build()

        val response = try {
            sendWithTotalDeadline(httpClient, request, config.timeout) { deadline ->
                boundedRegiXBodyHandler(MAX_RESPONSE_BYTES, deadline)
            }
        } catch (ex: Exception) {
            val timedOut = findRegiXCause<HttpTimeoutException>(ex)
            if (timedOut != null) {
                throw RegiXException(
                    "TRANSPORT_TIMEOUT",
                    "RegiX request for $operationName exceeded total deadline ${config.timeout}",
                    timedOut,
                )
            }
            val oversized = findRegiXCause<RegiXResponseTooLargeException>(ex)
            if (oversized != null) {
                throw RegiXException("RESPONSE_TOO_LARGE", "RegiX response exceeded $MAX_RESPONSE_BYTES bytes", oversized)
            }
            throw RegiXException("TRANSPORT_FAILURE", "RegiX mTLS request failed for $operationName", ex)
        }

        val session = response.sslSession().orElse(null)
        if (!TlsTransportPolicies.isNegotiatedAcceptable(config.tlsTransportPolicy, session?.protocol, session?.cipherSuite)) {
            throw RegiXException(
                "INSECURE_TRANSPORT",
                "RegiX server negotiated ${session?.protocol}/${session?.cipherSuite}, not permitted by ${config.tlsTransportPolicy}",
            )
        }

        val text = response.body().decodeToString()
        if (text.isBlank()) {
            throw RegiXException("EMPTY_RESPONSE", "RegiX returned empty body with HTTP status ${response.statusCode()}")
        }
        val doc = parseHardenedXml(text)
        val soapNs = config.binding.soapNamespace
        val envelopeEl = doc.documentElement
        if (envelopeEl.namespaceURI != soapNs || envelopeEl.localName != "Envelope") {
            throw RegiXException(
                "INVALID_SOAP_ENVELOPE",
                "Expected {$soapNs}Envelope root element for ${config.binding}",
            )
        }
        val headers = directChildrenElementNs(envelopeEl, soapNs, "Header")
        if (headers.size > 1) throw RegiXException("AMBIGUOUS_XML_ELEMENT", "Expected at most 1 <Header> element, found ${headers.size}")
        val bodyEl = requireSingleChildNs(envelopeEl, soapNs, "Body", "MISSING_SOAP_BODY")
        if (directChildElements(envelopeEl).size != headers.size + 1) {
            throw RegiXException("INVALID_SOAP_ENVELOPE", "SOAP Envelope contains unexpected elements")
        }

        // SOAP Fault (any HTTP status). A-M5: only a syntactically safe fault code is reported.
        val faults = directChildrenElementNs(bodyEl, soapNs, "Fault")
        if (faults.isNotEmpty()) {
            throw RegiXException("SOAP_FAULT", "RegiX SOAP Fault (code=${safeFaultCode(faults.first())})")
        }
        if (response.statusCode() != 200) {
            throw RegiXException("HTTP_ERROR", "RegiX returned unexpected HTTP status ${response.statusCode()}")
        }
        if (config.binding == RegiXBinding.WS_HTTP) {
            val header = headers.singleOrNull()
                ?: throw RegiXException("WS_ADDRESSING_MISMATCH", "WSHttpBinding response has no SOAP Header")
            val responseAction = requireSingleChildNs(header, WSA_NS, "Action", "WS_ADDRESSING_MISMATCH").textContent.trim()
            val relatesTo = requireSingleChildNs(header, WSA_NS, "RelatesTo", "WS_ADDRESSING_MISMATCH").textContent.trim()
            if (responseAction != "${action}Response" || relatesTo != messageId) {
                throw RegiXException("WS_ADDRESSING_MISMATCH", "WS-Addressing Action/RelatesTo do not match the request")
            }
        }
        return SoapResponse(doc, bodyEl)
    }

    private fun buildEnvelope(action: String, messageId: String, bodyContent: String): String = buildString {
        append("""<?xml version="1.0" encoding="UTF-8"?>""")
        when (config.binding) {
            RegiXBinding.BASIC_HTTP -> {
                append("<s:Envelope xmlns:s=\"").append(RegiXBinding.BASIC_HTTP.soapNamespace).append("\">")
                append("<s:Body>").append(bodyContent).append("</s:Body></s:Envelope>")
            }
            RegiXBinding.WS_HTTP -> {
                append("<s:Envelope xmlns:s=\"").append(RegiXBinding.WS_HTTP.soapNamespace)
                append("\" xmlns:a=\"").append(WSA_NS).append("\">")
                append("<s:Header>")
                append("<a:Action s:mustUnderstand=\"1\">").append(xmlEscape(action)).append("</a:Action>")
                append("<a:MessageID>").append(messageId).append("</a:MessageID>")
                append("<a:ReplyTo><a:Address>").append(WSA_ANONYMOUS).append("</a:Address></a:ReplyTo>")
                append("<a:To s:mustUnderstand=\"1\">").append(xmlEscape(config.entryPointUrl)).append("</a:To>")
                append("</s:Header>")
                append("<s:Body>").append(bodyContent).append("</s:Body></s:Envelope>")
            }
        }
    }

    /** `Execute`/`ExecuteSynchronous` body: `ServiceRequestData` in exact XSD sequence order. */
    internal fun buildServiceRequestBody(
        soapOperation: String,
        operation: RegiXOperation,
        argumentXml: String,
        callContext: RegiXCallContext,
        citizenEgn: String?,
        eidToken: String?,
        callbackUrl: String?,
    ): String = buildString {
        if (citizenEgn != null) requireValidEgn(citizenEgn)
        append('<').append(soapOperation).append(" xmlns=\"").append(TEMPURI_NS).append("\"><request>")
        append("<Operation>").append(xmlEscape(operation.name)).append("</Operation>")
        append("<Argument>").append(argumentXml).append("</Argument>")
        eidToken?.let { append("<EIDToken>").append(xmlEscape(it)).append("</EIDToken>") }
        append("<CallContext>")
        element("ServiceURI", callContext.serviceUri)
        element("ServiceType", callContext.serviceType)
        element("EmployeeIdentifier", callContext.employeeIdentifier)
        callContext.employeeNames?.let { element("EmployeeNames", it) }
        callContext.employeeAdditionalIdentifier?.let { element("EmployeeAditionalIdentifier", it) }
        callContext.employeePosition?.let { element("EmployeePosition", it) }
        element("AdministrationOId", callContext.administrationOid)
        element("AdministrationName", callContext.administrationName)
        callContext.responsiblePersonIdentifier?.let { element("ResponsiblePersonIdentifier", it) }
        element("LawReason", callContext.lawReason)
        if (callContext.remark.isNotEmpty()) element("Remark", callContext.remark)
        append("</CallContext>")
        callbackUrl?.let { element("CallbackURL", it) }
        config.employeeEgn?.let { element("EmployeeEGN", it) }
        citizenEgn?.let { element("CitizenEGN", it) }
        append("<SignResult>").append(config.signResult).append("</SignResult>")
        append("<ReturnAccessMatrix>").append(config.returnAccessMatrix).append("</ReturnAccessMatrix>")
        append("</request></").append(soapOperation).append('>')
    }

    private fun StringBuilder.element(name: String, value: String) {
        append('<').append(name).append('>').append(xmlEscape(value)).append("</").append(name).append('>')
    }

    /**
     * Strict `ServiceResultData` handling: IsReady, Data, ds:Signature, HasError, Error only, each at
     * most once; HasError must be false; Data's XMLDSig is verified when [RegiXConfig.signResult];
     * the signed Request echo must equal the sent Argument; Response holds exactly the expected element.
     */
    private fun parseServiceResultData(
        document: Document,
        result: Element,
        operation: RegiXOperation,
        expectedArgument: Element,
        requireReady: Boolean,
    ): Element? {
        requireOnlyChildren(
            result,
            setOf(
                TEMPURI_NS to "IsReady", TEMPURI_NS to "Data", XMLDSIG_NS to "Signature",
                TEMPURI_NS to "HasError", TEMPURI_NS to "Error",
            ),
        )
        checkHasError(result, operation.name)
        val ready = when (requiredNsText(result, "IsReady").lowercase(Locale.ROOT)) {
            "true", "1" -> true
            "false", "0" -> false
            else -> throw RegiXException("INVALID_IS_READY", "RegiX result has an invalid IsReady value")
        }
        if (!ready) {
            if (requireReady) throw RegiXException("REGIX_NOT_READY", "RegiX returned IsReady=false")
            return null
        }
        val data = requireSingleChildNs(result, TEMPURI_NS, "Data", "MISSING_DATA")
        requireOnlyChildren(data, setOf(TEMPURI_NS to "Request", TEMPURI_NS to "Response", TEMPURI_NS to "Matrix"))
        val requestEcho = requireSingleChildNs(data, TEMPURI_NS, "Request", "MISSING_DATA")
        val responseContainer = requireSingleChildNs(data, TEMPURI_NS, "Response", "MISSING_DATA")
        if (directChildrenElementNs(data, TEMPURI_NS, "Matrix").size > 1) {
            throw RegiXException("AMBIGUOUS_XML_ELEMENT", "Expected at most 1 <Matrix> element")
        }
        if (config.signResult) {
            verifyDataSignature(document, result, data)
        }
        val echoed = directChildElements(requestEcho)
        if (echoed.size != 1 || argumentFingerprint(echoed.single()) != argumentFingerprint(expectedArgument)) {
            throw RegiXException("REQUEST_ECHO_MISMATCH", "RegiX Data/Request does not echo the submitted Argument")
        }
        val innerChildren = directChildElements(responseContainer)
        if (innerChildren.size != 1) {
            throw RegiXException(
                "INVALID_RESPONSE_DATA",
                "Expected exactly 1 registry response element under Response, found ${innerChildren.size}",
            )
        }
        val record = innerChildren.single()
        // L7: the registry payload must be the response element of the requested operation.
        if (record.namespaceURI != operation.responseNamespace || record.localName != operation.responseElement) {
            throw RegiXException(
                "UNEXPECTED_RESPONSE_ELEMENT",
                // L10 / A-M5: the server-supplied element name is never echoed.
                "Expected {${operation.responseNamespace}}${operation.responseElement} for ${operation.name}; " +
                    "the registry response element differs",
            )
        }
        return record
    }

    private fun checkHasError(result: Element, operationName: String) {
        when (requiredNsText(result, "HasError", missingCode = "MISSING_HAS_ERROR").lowercase(Locale.ROOT)) {
            // A-M5: the server-supplied Error text is never propagated.
            "true", "1" -> throw RegiXException("REGIX_OPERATION_ERROR", "RegiX reported HasError=true for $operationName")
            "false", "0" -> Unit
            else -> throw RegiXException("INVALID_HAS_ERROR", "RegiX result has an invalid HasError value")
        }
        if (directChildrenElementNs(result, TEMPURI_NS, "Error").any { !it.textContent.isNullOrBlank() }) {
            throw RegiXException("REGIX_OPERATION_ERROR", "RegiX result carries an Error with HasError=false for $operationName")
        }
    }

    /**
     * Verifies the enveloping `ds:Signature` sibling of `Data`: exactly one Reference to `#<Data/@id>`,
     * canonicalisation-only transforms, SHA-2 digests/signatures, secure validation, and a signer
     * certificate that is pinned or PKIX-chains to [RegiXConfig.resultSignerTrustAnchors].
     */
    private fun verifyDataSignature(document: Document, result: Element, data: Element) {
        val signatureEl = requireSingleChildNs(result, XMLDSIG_NS, "Signature", "MISSING_SIGNATURE")
        val dataId = data.getAttribute("id").takeIf { it.isNotEmpty() }
            ?: throw RegiXException("SIGNATURE_INVALID", "Signed RegiX Data container has no id attribute")
        val idOwners = allElements(document).count { el ->
            ID_ATTRIBUTE_NAMES.any { name -> el.hasAttribute(name) && el.getAttribute(name) == dataId }
        }
        if (idOwners != 1) {
            throw RegiXException("SIGNATURE_INVALID", "RegiX Data id is not unique in the response document")
        }
        data.setIdAttribute("id", true)
        val context = DOMValidateContext(
            AnchoredX509KeySelector(config.resultSignerTrustAnchors, config.expectedResultSignerIdentity),
            signatureEl,
        )
        context.setIdAttributeNS(data, null, "id")
        context.setProperty("org.jcp.xml.dsig.secureValidation", java.lang.Boolean.TRUE)
        val valid = try {
            val signature = XMLSignatureFactory.getInstance("DOM").unmarshalXMLSignature(context)
            val signedInfo = signature.signedInfo
            if (signedInfo.canonicalizationMethod.algorithm !in ALLOWED_C14N) {
                throw RegiXException("SIGNATURE_INVALID", "Unsupported SignedInfo canonicalization")
            }
            if (signedInfo.signatureMethod.algorithm !in ALLOWED_SIGNATURE_METHODS) {
                throw RegiXException("SIGNATURE_INVALID", "Unsupported XMLDSig signature method")
            }
            val references = signedInfo.references.filterIsInstance<Reference>()
            if (references.size != 1 || signedInfo.references.size != 1 || references.single().uri != "#$dataId") {
                throw RegiXException("SIGNATURE_INVALID", "XMLDSig must carry exactly one Reference to the Data container")
            }
            val reference = references.single()
            if (reference.digestMethod.algorithm !in ALLOWED_DIGESTS) {
                throw RegiXException("SIGNATURE_INVALID", "Unsupported XMLDSig digest method")
            }
            if (reference.transforms.filterIsInstance<Transform>().any { it.algorithm !in ALLOWED_TRANSFORMS }) {
                throw RegiXException("SIGNATURE_INVALID", "Unsupported XMLDSig transform")
            }
            signature.validate(context) && context.getElementById(dataId) === data
        } catch (ex: RegiXException) {
            throw ex
        } catch (ex: Exception) {
            throw RegiXException("SIGNATURE_INVALID", "RegiX result XMLDSig could not be verified", ex)
        }
        if (!valid) throw RegiXException("SIGNATURE_INVALID", "RegiX result XMLDSig does not verify")
    }

    private class AnchoredX509KeySelector(
        private val anchors: List<X509Certificate>,
        private val expectedIdentity: X500Principal?,
    ) : KeySelector() {
        override fun select(
            keyInfo: KeyInfo?,
            purpose: KeySelector.Purpose?,
            method: AlgorithmMethod?,
            context: XMLCryptoContext?,
        ): KeySelectorResult {
            val certs = keyInfo?.content.orEmpty()
                .filterIsInstance<X509Data>()
                .flatMap { it.content.orEmpty().filterIsInstance<X509Certificate>() }
            val leaf = certs.firstOrNull() ?: throw KeySelectorException("XMLDSig KeyInfo carries no X509Certificate")
            if (leaf.basicConstraints >= 0) {
                throw KeySelectorException("RegiX result signer must be an end-entity certificate")
            }
            if (expectedIdentity != null && leaf.subjectX500Principal != expectedIdentity) {
                throw KeySelectorException("Unexpected RegiX result signer certificate subject")
            }
            val now = Date.from(Instant.now())
            try {
                leaf.checkValidity(now)
            } catch (ex: Exception) {
                throw KeySelectorException("RegiX result signer certificate is not valid now", ex)
            }
            leaf.keyUsage?.let { ku ->
                if (ku.getOrNull(0) != true && ku.getOrNull(1) != true) {
                    throw KeySelectorException("RegiX signer lacks digitalSignature/nonRepudiation")
                }
            }
            val pinned = anchors.any { it.encoded.contentEquals(leaf.encoded) }
            if (!pinned) {
                try {
                    val path = CertificateFactory.getInstance("X.509").generateCertPath(
                        listOf(leaf) + certs.drop(1).filter { c -> anchors.none { it.encoded.contentEquals(c.encoded) } },
                    )
                    val caAnchors = anchors.filter { it.basicConstraints >= 0 }.map { TrustAnchor(it, null) }.toSet()
                    val params = PKIXParameters(caAnchors).apply {
                        isRevocationEnabled = false
                        date = now
                    }
                    CertPathValidator.getInstance("PKIX").validate(path, params)
                } catch (ex: Exception) {
                    throw KeySelectorException("RegiX result signer certificate is not anchored", ex)
                }
            }
            val key: Key = leaf.publicKey
            return KeySelectorResult { key }
        }
    }

    companion object {
        const val TEMPURI_NS: String = "http://tempuri.org/"
        const val SERVICE_CONTRACT: String = "IRegiXEntryPoint"
        const val SOAP_ACTION_EXECUTE_SYNCHRONOUS: String = "http://tempuri.org/IRegiXEntryPoint/ExecuteSynchronous"
        const val SOAP_ACTION_EXECUTE: String = "http://tempuri.org/IRegiXEntryPoint/Execute"
        const val SOAP_ACTION_CHECK_RESULT: String = "http://tempuri.org/IRegiXEntryPoint/CheckResult"
        const val SOAP11_NS: String = "http://schemas.xmlsoap.org/soap/envelope/"
        const val SOAP12_NS: String = "http://www.w3.org/2003/05/soap-envelope"
        const val WSA_NS: String = "http://www.w3.org/2005/08/addressing"
        const val WSA_ANONYMOUS: String = "http://www.w3.org/2005/08/addressing/anonymous"
        const val XMLDSIG_NS: String = "http://www.w3.org/2000/09/xmldsig#"

        const val OP_GRAO_VALID_PERSON_SEARCH: String = "TechnoLogica.RegiX.GraoNBDAdapter.APIService.INBDAPI.ValidPersonSearch"
        const val OP_GRAO_PERSON_DATA_SEARCH: String = "TechnoLogica.RegiX.GraoNBDAdapter.APIService.INBDAPI.PersonDataSearch"
        const val OP_GRAO_PERMANENT_ADDRESS_SEARCH: String = "TechnoLogica.RegiX.GraoPNAAdapter.APIService.IPNAAPI.PermanentAddressSearch"
        const val OP_MVR_PERSONAL_IDENTITY_V3: String = "TechnoLogica.RegiX.MVRBDSAdapter.APIService.IMVRBDSAPI.GetPersonalIdentityV3"
        const val OP_NACID_ACADEMIC_RECOGNITION: String = "TechnoLogica.RegiX.PDVOAdapter.APIService.IPDVOAPI.GetAcademicRecognition"
        const val OP_RDSO_DIPLOMA_INFO: String = "TechnoLogica.RegiX.RDSOAdapter.APIService.IRDSOAPI.GetDiplomaInfo"

        val GRAO_VALID_PERSON_SEARCH = RegiXOperation(
            OP_GRAO_VALID_PERSON_SEARCH,
            "http://egov.bg/RegiX/GRAO/NBD/ValidPersonRequest", "ValidPersonRequest",
            "http://egov.bg/RegiX/GRAO/NBD/ValidPersonResponse", "ValidPersonResponse",
        )
        val GRAO_PERSON_DATA_SEARCH = RegiXOperation(
            OP_GRAO_PERSON_DATA_SEARCH,
            "http://egov.bg/RegiX/GRAO/NBD/PersonDataRequest", "PersonDataRequest",
            "http://egov.bg/RegiX/GRAO/NBD/PersonDataResponse", "PersonDataResponse",
        )
        val GRAO_PERMANENT_ADDRESS_SEARCH = RegiXOperation(
            OP_GRAO_PERMANENT_ADDRESS_SEARCH,
            "http://egov.bg/RegiX/GRAO/PNA/PermanentAddressRequest", "PermanentAddressRequest",
            "http://egov.bg/RegiX/GRAO/PNA/PermanentAddressResponse", "PermanentAddressResponse",
        )
        val MVR_PERSONAL_IDENTITY_V3 = RegiXOperation(
            OP_MVR_PERSONAL_IDENTITY_V3,
            "http://egov.bg/RegiX/MVR/BDS/PersonalIdentityInfoRequest", "PersonalIdentityInfoRequest",
            "http://egov.bg/RegiX/MVR/BDS/PersonalIdentityInfoResponse", "PersonalIdentityInfoResponse",
        )
        val NACID_ACADEMIC_RECOGNITION = RegiXOperation(
            OP_NACID_ACADEMIC_RECOGNITION,
            "http://egov.bg/RegiX/NACID/PDVO/AcademicRecognitionRequest", "AcademicRecognitionRequest",
            "http://egov.bg/RegiX/NACID/PDVO/AcademicRecognitionResponse", "AcademicRecognitionResponse",
        )
        val RDSO_DIPLOMA_INFO = RegiXOperation(
            OP_RDSO_DIPLOMA_INFO,
            "http://egov.bg/RegiX/MOMN/RDSO/DiplomaDocumentsRequest", "DiplomaDocumentsRequest",
            "http://egov.bg/RegiX/MOMN/RDSO/DiplomaDocumentsResponse", "DiplomaDocumentsResponse",
        )

        /** `GetPersonalIdentityV3` spells the container with a Cyrillic `о` (U+043E); the Latin form is also accepted. */
        internal val DL_CATEGORIES_NAMES: List<String> = listOf("DLCategоries", "DLCategories")
        private const val MVR_RETURN_CODE_SUCCESS = "0000"
        private val DOCUMENT_NUMBER_REGEX = Regex("^[A-Za-z0-9]{5,20}$")
        private const val MAX_SERVICE_CALL_ID_DIGITS = 28
        private val SERVICE_CALL_ID_REGEX = Regex("^[1-9][0-9]{0,${MAX_SERVICE_CALL_ID_DIGITS - 1}}$")
        private val APP_NUMBER_REGEX = Regex("^[A-Za-z0-9/-]{1,32}$")
        private val ID_ATTRIBUTE_NAMES = listOf("id", "Id", "ID")

        private val ALLOWED_C14N = setOf(
            CanonicalizationMethod.EXCLUSIVE,
            CanonicalizationMethod.EXCLUSIVE_WITH_COMMENTS,
            CanonicalizationMethod.INCLUSIVE,
            CanonicalizationMethod.INCLUSIVE_WITH_COMMENTS,
            "http://www.w3.org/2006/12/xml-c14n11",
        )
        private val ALLOWED_TRANSFORMS = ALLOWED_C14N + Transform.ENVELOPED
        private val ALLOWED_DIGESTS = setOf(DigestMethod.SHA256, DigestMethod.SHA384, DigestMethod.SHA512)
        private val ALLOWED_SIGNATURE_METHODS = setOf(
            SignatureMethod.RSA_SHA256, SignatureMethod.RSA_SHA384, SignatureMethod.RSA_SHA512,
            SignatureMethod.ECDSA_SHA256, SignatureMethod.ECDSA_SHA384, SignatureMethod.ECDSA_SHA512,
        )

        private const val MAX_RESPONSE_BYTES: Int = 2 * 1024 * 1024
        private val EGN_WEIGHTS = intArrayOf(2, 4, 8, 5, 10, 9, 7, 3, 6)
        private val LNCH_WEIGHTS = intArrayOf(21, 19, 17, 13, 11, 9, 7, 3, 1)
        private val EXACT_ISO_DATE_REGEX = Regex("^\\d{4}-\\d{2}-\\d{2}$")
        private val SAFE_FAULT_CODE = Regex("^[A-Za-z][A-Za-z0-9_.:-]{0,63}$")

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

        /** Bulgarian LNCh: weights 21,19,17,13,11,9,7,3,1 mod 10; the all-zero value is refused. */
        fun isValidLnch(lnch: String): Boolean {
            if (lnch.length != 10 || !lnch.all { it in '0'..'9' } || lnch == "0000000000") return false
            val sum = LNCH_WEIGHTS.indices.sumOf { LNCH_WEIGHTS[it] * (lnch[it] - '0') }
            return sum % 10 == lnch[9] - '0'
        }

        private fun requireValidEgn(egn: String) {
            if (!isValidEgn(egn)) {
                throw RegiXException("INVALID_EGN", "Invalid Bulgarian EGN checksum or calendar date; refused before network call")
            }
        }

        private fun requireMatchingIdentifier(recordEl: Element, localName: String, expected: String): String {
            val returned = requiredText(recordEl, localName, missingCode = "EGN_MISMATCH")
            if (returned != expected) {
                throw RegiXException("EGN_MISMATCH", "RegiX registry response $localName does not match the queried identifier")
            }
            return returned
        }

        /** Builds a qualified registry Argument element for [operation] with simple leaf [fields]. */
        internal fun argument(operation: RegiXOperation, vararg fields: Pair<String, String>): String = buildString {
            append('<').append(operation.requestElement).append(" xmlns=\"").append(operation.requestNamespace).append("\">")
            for ((name, value) in fields) {
                append('<').append(name).append('>').append(xmlEscape(value)).append("</").append(name).append('>')
            }
            append("</").append(operation.requestElement).append('>')
        }

        private fun parseArgument(operation: RegiXOperation, argumentXml: String): Element {
            val root = try {
                parseHardenedXml(argumentXml).documentElement
            } catch (ex: RegiXException) {
                throw RegiXException("INVALID_ARGUMENT", "RegiX Argument is not well-formed XML", ex)
            }
            if (root.namespaceURI != operation.requestNamespace || root.localName != operation.requestElement) {
                throw RegiXException(
                    "INVALID_ARGUMENT",
                    "RegiX Argument root must be {${operation.requestNamespace}}${operation.requestElement}",
                )
            }
            return root
        }

        /** Root {ns}name plus every leaf element (path, trimmed text) in document order. */
        private fun argumentFingerprint(root: Element): List<String> {
            val out = mutableListOf("{${root.namespaceURI}}${root.localName}")
            fun walk(el: Element, path: String) {
                val kids = directChildElements(el)
                if (kids.isEmpty()) {
                    out += "$path=${el.textContent?.trim().orEmpty()}"
                } else {
                    kids.forEach { walk(it, "$path/{${it.namespaceURI}}${it.localName}") }
                }
            }
            directChildElements(root).forEach { walk(it, "{${it.namespaceURI}}${it.localName}") }
            return out
        }

        private fun safeFaultCode(fault: Element): String {
            val raw = (
                directChildrenByLocalName(fault, "faultcode").firstOrNull()?.textContent
                    ?: directChildrenByLocalName(fault, "Code").firstOrNull()
                        ?.let { directChildrenByLocalName(it, "Value").firstOrNull()?.textContent }
                )?.trim().orEmpty()
            return if (SAFE_FAULT_CODE.matches(raw)) raw else "UNRECOGNIZED"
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

        private fun allElements(document: Document): Sequence<Element> = sequence {
            val stack = ArrayDeque<Element>()
            stack.addLast(document.documentElement)
            while (stack.isNotEmpty()) {
                val el = stack.removeLast()
                yield(el)
                directChildElements(el).forEach { stack.addLast(it) }
            }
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

        private fun directChildrenElementNs(parent: Element, namespaceUri: String, localName: String): List<Element> =
            directChildElements(parent).filter { it.namespaceURI == namespaceUri && it.localName == localName }

        private fun requireSingleChildNs(parent: Element, namespaceUri: String, localName: String, missingCode: String): Element {
            val matches = directChildrenElementNs(parent, namespaceUri, localName)
            if (matches.isEmpty()) {
                throw RegiXException(missingCode, "Missing required <$localName> element")
            }
            if (matches.size > 1) {
                throw RegiXException("AMBIGUOUS_XML_ELEMENT", "Expected exactly 1 <$localName> element, found ${matches.size}")
            }
            return matches.single()
        }

        private fun requiredNsText(parent: Element, localName: String, missingCode: String = "MISSING_FIELD"): String =
            requireSingleChildNs(parent, TEMPURI_NS, localName, missingCode).textContent?.trim().orEmpty()

        /** Rejects any direct child element outside [allowed] ({namespace} to localName). */
        private fun requireOnlyChildren(parent: Element, allowed: Set<Pair<String, String>>) {
            val unexpected = directChildElements(parent).firstOrNull { (it.namespaceURI.orEmpty() to it.localName.orEmpty()) !in allowed }
            if (unexpected != null) {
                throw RegiXException(
                    "UNEXPECTED_XML_ELEMENT",
                    // L10 / A-M5: never echo server-supplied element names.
                    "RegiX response contains an unexpected XML element",
                )
            }
        }

        private fun directChildrenByLocalName(parent: Element, localName: String): List<Element> =
            directChildElements(parent).filter { (it.localName ?: it.nodeName.substringAfter(':')) == localName }

        /** A-M5: every scalar registry field is single-valued; a duplicate is ambiguous and refused. */
        private fun singleChild(parent: Element, localName: String): Element? {
            val matches = directChildrenByLocalName(parent, localName)
            if (matches.size > 1) {
                throw RegiXException("AMBIGUOUS_XML_ELEMENT", "Expected at most 1 <$localName> element, found ${matches.size}")
            }
            return matches.firstOrNull()
        }

        private fun requiredChild(parent: Element, localName: String): Element =
            singleChild(parent, localName) ?: throw RegiXException("MISSING_FIELD", "RegiX response missing required '$localName'")

        private fun optionalText(parent: Element, localName: String): String? =
            singleChild(parent, localName)?.textContent?.trim()?.takeIf { it.isNotEmpty() }

        private fun requiredText(parent: Element, localName: String, missingCode: String = "MISSING_FIELD"): String =
            optionalText(parent, localName)
                ?: throw RegiXException(missingCode, "RegiX response missing required field '$localName'")

        private fun listTexts(parent: Element, localName: String): List<String> =
            directChildrenByLocalName(parent, localName).mapNotNull { it.textContent?.trim()?.takeIf(String::isNotEmpty) }

        internal fun parseIsoDate(raw: String, fieldName: String): LocalDate {
            val trimmed = raw.trim()
            if (EXACT_ISO_DATE_REGEX.matches(trimmed)) {
                return try {
                    LocalDate.parse(trimmed)
                } catch (ex: DateTimeParseException) {
                    throw RegiXException("INVALID_DATE", "Invalid ISO date in $fieldName", ex)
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
                throw RegiXException("INVALID_DATE", "Invalid ISO date in $fieldName", ex)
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

        /**
         * H1: hard total deadline over connect, headers AND the full body; `HttpRequest.timeout`
         * alone stops applying once headers arrive. On expiry the exchange is cancelled.
         */
        private fun <T> sendWithTotalDeadline(
            client: HttpClient,
            request: HttpRequest,
            totalTimeout: Duration,
            handlerFactory: (deadlineNanos: Long) -> HttpResponse.BodyHandler<T>,
        ): HttpResponse<T> {
            val deadlineNanos = System.nanoTime() + totalTimeout.toNanos()
            val future = client.sendAsync(request, handlerFactory(deadlineNanos))
            try {
                return future.get(totalTimeout.toMillis().coerceAtLeast(1L), TimeUnit.MILLISECONDS)
            } catch (_: TimeoutException) {
                future.cancel(true)
                throw HttpTimeoutException("RegiX HTTP exchange exceeded total deadline of $totalTimeout")
            } catch (ex: InterruptedException) {
                future.cancel(true)
                Thread.currentThread().interrupt()
                throw java.io.InterruptedIOException("RegiX HTTP exchange interrupted").apply { initCause(ex) }
            } catch (ex: CancellationException) {
                throw IOException("RegiX HTTP exchange cancelled", ex)
            } catch (ex: ExecutionException) {
                future.cancel(true)
                val cause = ex.cause ?: ex
                if (cause is IOException) throw cause
                throw IOException(cause.message ?: "RegiX HTTP exchange failed", cause)
            }
        }

        private fun boundedRegiXBodyHandler(maxBytes: Int, deadlineNanos: Long): HttpResponse.BodyHandler<ByteArray> =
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
                                RegiXResponseTooLargeException("RegiX Content-Length ${declared.asLong} exceeds $maxBytes bytes"),
                            )
                            return
                        }
                        sub.request(Long.MAX_VALUE)
                    }

                    override fun onNext(items: List<ByteBuffer>) {
                        if (failed) return
                        if (System.nanoTime() - deadlineNanos > 0) {
                            failed = true
                            subscription?.cancel()
                            result.completeExceptionally(HttpTimeoutException("RegiX response body exceeded total deadline"))
                            return
                        }
                        for (buf in items) {
                            val rem = buf.remaining()
                            if (total + rem > maxBytes.toLong()) {
                                failed = true
                                subscription?.cancel()
                                result.completeExceptionally(RegiXResponseTooLargeException("RegiX response body exceeded $maxBytes bytes"))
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
