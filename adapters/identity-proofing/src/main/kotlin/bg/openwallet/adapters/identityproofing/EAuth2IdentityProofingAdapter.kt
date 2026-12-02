package bg.openwallet.adapters.identityproofing

import java.io.StringReader
import java.io.StringWriter
import java.net.URI
import java.security.AlgorithmParameters
import java.security.Key
import java.security.PrivateKey
import java.security.PublicKey
import java.security.cert.X509Certificate
import java.security.interfaces.ECKey
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.time.DateTimeException
import java.time.Duration
import java.time.Instant
import java.time.LocalDate
import java.time.OffsetDateTime
import java.time.format.DateTimeFormatter
import java.time.format.DateTimeParseException
import java.util.Base64
import java.util.Collections
import java.util.Date
import javax.xml.XMLConstants
import javax.xml.crypto.AlgorithmMethod
import javax.xml.crypto.KeySelector
import javax.xml.crypto.KeySelectorException
import javax.xml.crypto.KeySelectorResult
import javax.xml.crypto.NodeSetData
import javax.xml.crypto.XMLCryptoContext
import javax.xml.crypto.dsig.CanonicalizationMethod
import javax.xml.crypto.dsig.DigestMethod
import javax.xml.crypto.dsig.Reference
import javax.xml.crypto.dsig.SignatureMethod
import javax.xml.crypto.dsig.Transform
import javax.xml.crypto.dsig.XMLSignature
import javax.xml.crypto.dsig.XMLSignatureFactory
import javax.xml.crypto.dsig.dom.DOMSignContext
import javax.xml.crypto.dsig.dom.DOMValidateContext
import javax.xml.crypto.dsig.keyinfo.KeyInfo
import javax.xml.crypto.dsig.spec.C14NMethodParameterSpec
import javax.xml.crypto.dsig.spec.TransformParameterSpec
import javax.xml.parsers.DocumentBuilder
import javax.xml.parsers.DocumentBuilderFactory
import javax.xml.transform.OutputKeys
import javax.xml.transform.TransformerFactory
import javax.xml.transform.dom.DOMSource
import javax.xml.transform.stream.StreamResult
import org.w3c.dom.Document
import org.w3c.dom.Element
import org.w3c.dom.Node
import org.xml.sax.InputSource

/**
 * Failure thrown by [EAuth2IdentityProofingAdapter] on any cryptographic,
 * protocol, assurance-level, replay, or Bulgarian identity validation refusal.
 */
class EAuth2Exception(
    val code: String,
    message: String,
    cause: Throwable? = null,
) : RuntimeException("$code: $message", cause)

/**
 * Fail-closed configuration for the Bulgarian eAuth 2.0 (SAML 2.0 / eIDAS LoA High)
 * identity-proofing adapter.
 */
data class EAuth2Config(
    val idpSsoUrl: String,
    val idpEntityId: String,
    val spEntityId: String,
    val assertionConsumerServiceUrl: String,
    val requestedServiceOid: String,
    val requestedProviderOid: String,
    val spSigningKey: PrivateKey,
    val spCertificate: X509Certificate,
    val pinnedIdpCertificates: List<X509Certificate>,
    val clockSkew: Duration = Duration.ofSeconds(60),
    val requireLoaHigh: Boolean = true,
    val maxAuthnAge: Duration = Duration.ofHours(1),
) {
    init {
        requireHttpsEndpoint(idpSsoUrl, "idpSsoUrl")
        requireHttpsEndpoint(assertionConsumerServiceUrl, "assertionConsumerServiceUrl")
        require(idpEntityId.isNotBlank()) { "idpEntityId must not be blank" }
        require(spEntityId.isNotBlank()) { "spEntityId must not be blank" }
        require(requestedServiceOid.isNotBlank()) { "requestedServiceOid must not be blank" }
        require(requestedProviderOid.isNotBlank()) { "requestedProviderOid must not be blank" }
        require(pinnedIdpCertificates.isNotEmpty()) { "pinnedIdpCertificates must not be empty" }
        require(!clockSkew.isNegative && clockSkew <= MAX_CLOCK_SKEW) {
            "clockSkew must be between 0 and $MAX_CLOCK_SKEW"
        }
        require(!maxAuthnAge.isZero && !maxAuthnAge.isNegative) {
            "maxAuthnAge must be positive"
        }
        validateSpSigningKey(spSigningKey)
        pinnedIdpCertificates.forEach(::validateIdpCertKeyAndUsage)
    }

    override fun toString(): String =
        "EAuth2Config(idpSsoUrl='$idpSsoUrl', idpEntityId='$idpEntityId', spEntityId='$spEntityId', " +
            "assertionConsumerServiceUrl='$assertionConsumerServiceUrl', requestedServiceOid='$requestedServiceOid', " +
            "requestedProviderOid='$requestedProviderOid', spSigningKey=[REDACTED], " +
            "spCertificateSubject='${spCertificate.subjectX500Principal}', " +
            "pinnedIdpCertificatesCount=${pinnedIdpCertificates.size}, clockSkew=$clockSkew, " +
            "requireLoaHigh=$requireLoaHigh, maxAuthnAge=$maxAuthnAge)"

    companion object {
        private val MAX_CLOCK_SKEW: Duration = Duration.ofMinutes(5)

        private fun requireHttpsEndpoint(rawUrl: String, fieldName: String) {
            require(rawUrl.isNotBlank()) { "$fieldName must not be blank" }
            val uri = try {
                URI(rawUrl)
            } catch (ex: Exception) {
                throw IllegalArgumentException("$fieldName is not a valid URI: $rawUrl", ex)
            }
            require(uri.scheme?.equals("https", ignoreCase = true) == true) {
                "$fieldName must use HTTPS scheme; got '${uri.scheme ?: "none"}'"
            }
            require(!uri.host.isNullOrBlank()) { "$fieldName must include a non-blank host" }
            require(uri.userInfo == null) { "$fieldName must not contain embedded credentials" }
            require(uri.rawQuery == null && uri.rawFragment == null) {
                "$fieldName must not contain query or fragment"
            }
        }

        private fun validateSpSigningKey(key: PrivateKey) {
            when (key) {
                is RSAKey -> require(key.modulus.bitLength() >= 2048) {
                    "spSigningKey RSA modulus must be >= 2048 bits"
                }
                is ECKey -> require(EAuth2IdentityProofingAdapter.isApprovedNistEcCurve(key.params)) {
                    "spSigningKey EC key must use NIST P-256, P-384, or P-521"
                }
                else -> throw IllegalArgumentException(
                    "Unsupported spSigningKey algorithm '${key.algorithm}'; expected RSA or EC",
                )
            }
        }

        private fun validateIdpCertKeyAndUsage(cert: X509Certificate) {
            cert.keyUsage?.let { ku ->
                require(ku[0] || ku[1]) {
                    "Pinned IdP certificate lacks digitalSignature/contentCommitment KeyUsage"
                }
            }
            EAuth2IdentityProofingAdapter.validatePublicKeyStrength(cert.publicKey)
        }
    }
}

enum class BulgarianPersonIdentifierType {
    EGN,
    LNCH,
    FOREIGN_PNO,
}

/**
 * Verified identity extracted from a cryptographically validated Bulgarian eAuth 2.0
 * SAML 2.0 assertion at eIDAS LoA High.
 */
data class VerifiedEAuthIdentity(
    val responseId: String,
    val assertionId: String,
    val inResponseTo: String,
    val issuer: String,
    val levelOfAssurance: String,
    val personIdentifierRaw: String,
    val identifierType: BulgarianPersonIdentifierType,
    val nationalIdentifier: String,
    val personName: String,
    val latinName: String?,
    val dateOfBirth: LocalDate?,
    val email: String?,
    val authenticatedAt: Instant,
    val validNotBefore: Instant,
    val validNotOnOrAfter: Instant,
)

/**
 * Bulgarian EGN (ЕГН) and LNCh (ЛНЧ) checksum and calendar validators.
 */
object BulgarianIdentityValidator {
    private val EGN_WEIGHTS = intArrayOf(2, 4, 8, 5, 10, 9, 7, 3, 6)
    private val LNCH_WEIGHTS = intArrayOf(21, 19, 17, 13, 11, 9, 7, 3, 1)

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
        val expectedCheckDigit = (sum % 11).let { if (it == 10) 0 else it }
        return expectedCheckDigit == (egn[9] - '0')
    }

    fun isValidLnch(lnch: String): Boolean {
        if (lnch.length != 10 || !lnch.all { it in '0'..'9' }) return false
        var sum = 0
        for (i in 0 until 9) {
            sum += (lnch[i] - '0') * LNCH_WEIGHTS[i]
        }
        val expectedCheckDigit = sum % 10
        return expectedCheckDigit == (lnch[9] - '0')
    }

    /**
     * Parses a Bulgarian eAuth 2.0 / eIDAS personIdentifier (`PNOBG-<EGN|LNCh>` or `PNO<CC>-<id>`).
     */
    fun parsePersonIdentifier(raw: String): Pair<BulgarianPersonIdentifierType, String> {
        val trimmed = raw.trim()
        if (!trimmed.startsWith("PNO") || trimmed.length < 7 || trimmed[5] != '-') {
            throw EAuth2Exception(
                "INVALID_PERSON_IDENTIFIER",
                "Expected PNO<CC>-<identifier> format",
            )
        }
        val country = trimmed.substring(3, 5)
        if (!country.all { it in 'A'..'Z' }) {
            throw EAuth2Exception("INVALID_PERSON_IDENTIFIER", "Invalid country code in personIdentifier")
        }
        val idValue = trimmed.substring(6)
        if (idValue.isBlank()) {
            throw EAuth2Exception("INVALID_PERSON_IDENTIFIER", "Empty national identifier in personIdentifier")
        }
        if (country == "BG") {
            return when {
                isValidEgn(idValue) -> BulgarianPersonIdentifierType.EGN to idValue
                isValidLnch(idValue) -> BulgarianPersonIdentifierType.LNCH to idValue
                else -> throw EAuth2Exception(
                    "INVALID_BG_IDENTIFIER_CHECKSUM",
                    "Bulgarian personIdentifier failed both EGN and LNCh checksum validation",
                )
            }
        }
        return BulgarianPersonIdentifierType.FOREIGN_PNO to idValue
    }
}

/**
 * Production-grade Bulgarian eAuth 2.0 (SAML 2.0 / eIDAS LoA High) identity-proofing adapter.
 *
 * Implements:
 * - XMLDSig-signed SAML 2.0 `AuthnRequest` construction with `<egovbga:RequestedService>` extension
 *   and mandatory `http://eidas.europa.eu/LoA/high` (or substantial when configured) authentication context.
 * - XXE-hardened DOM parsing and XSW-resistant XMLDSig verification strictly against
 *   [EAuth2Config.pinnedIdpCertificates] (never trusting unpinned `<ds:KeyInfo>` certificates).
 * - Strict status, `InResponseTo`, mandatory bearer `SubjectConfirmationData`, bounded atomic replay protection,
 *   `Issuer`, `Conditions` (`NotBefore`/`NotOnOrAfter`), `AudienceRestriction`, LoA enforcement, and Bulgarian
 *   EGN/LNCh checksum validation.
 */
class EAuth2IdentityProofingAdapter(
    private val config: EAuth2Config,
) {
    private val replayLock = Any()
    private val seenRequestIds: LinkedHashMap<String, Instant> = createBoundedReplayMap()
    private val seenResponseIds: LinkedHashMap<String, Instant> = createBoundedReplayMap()
    private val seenAssertionIds: LinkedHashMap<String, Instant> = createBoundedReplayMap()

    private fun createBoundedReplayMap(): LinkedHashMap<String, Instant> =
        object : LinkedHashMap<String, Instant>(256, 0.75f, false) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Instant>?): Boolean =
                size > MAX_REPLAY_ENTRIES
        }

    private fun evictExpiredReplayEntriesLocked(now: Instant) {
        fun purge(map: LinkedHashMap<String, Instant>) {
            val iter = map.entries.iterator()
            while (iter.hasNext()) {
                if (!now.isBefore(iter.next().value)) {
                    iter.remove()
                }
            }
        }
        purge(seenRequestIds)
        purge(seenResponseIds)
        purge(seenAssertionIds)
    }

    /**
     * Builds and signs a SAML 2.0 `AuthnRequest` XML document with Bulgarian eAuth 2.0 extensions.
     */
    fun buildAuthnRequest(
        requestId: String,
        issuedAt: Instant = Instant.now(),
    ): String {
        if (!XML_NCNAME_REGEX.matches(requestId)) {
            throw EAuth2Exception("INVALID_REQUEST_ID", "requestId must be a valid XML NCName: '$requestId'")
        }

        val doc = newHardenedDocumentBuilder().newDocument()

        val root = doc.createElementNS(SAMLP_NS, "samlp:AuthnRequest")
        root.setAttributeNS(XMLNS_NS, "xmlns:samlp", SAMLP_NS)
        root.setAttributeNS(XMLNS_NS, "xmlns:saml", SAML_NS)
        root.setAttributeNS(XMLNS_NS, "xmlns:egovbga", EGOVBGA_EXT_NS)
        root.setAttribute("ID", requestId)
        root.setAttribute("Version", "2.0")
        root.setAttribute("IssueInstant", DateTimeFormatter.ISO_INSTANT.format(issuedAt))
        root.setAttribute("Destination", config.idpSsoUrl)
        root.setAttribute("AssertionConsumerServiceURL", config.assertionConsumerServiceUrl)
        root.setAttribute("ProtocolBinding", HTTP_POST_BINDING)
        root.setAttribute("ForceAuthn", "true")
        root.setIdAttribute("ID", true)
        doc.appendChild(root)

        val issuer = doc.createElementNS(SAML_NS, "saml:Issuer")
        issuer.textContent = config.spEntityId
        root.appendChild(issuer)

        val extensions = doc.createElementNS(SAMLP_NS, "samlp:Extensions")
        val requestedService = doc.createElementNS(EGOVBGA_EXT_NS, "egovbga:RequestedService")

        val serviceEl = doc.createElementNS(EGOVBGA_EXT_NS, "egovbga:Service")
        serviceEl.textContent = config.requestedServiceOid
        requestedService.appendChild(serviceEl)

        val providerEl = doc.createElementNS(EGOVBGA_EXT_NS, "egovbga:Provider")
        providerEl.textContent = config.requestedProviderOid
        requestedService.appendChild(providerEl)

        val loaEl = doc.createElementNS(EGOVBGA_EXT_NS, "egovbga:LevelOfAssurance")
        loaEl.textContent = if (config.requireLoaHigh) "HIGH" else "SUBSTANTIAL"
        requestedService.appendChild(loaEl)

        extensions.appendChild(requestedService)
        root.appendChild(extensions)

        val nameIdPolicy = doc.createElementNS(SAMLP_NS, "samlp:NameIDPolicy")
        nameIdPolicy.setAttribute("Format", "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified")
        nameIdPolicy.setAttribute("AllowCreate", "true")
        root.appendChild(nameIdPolicy)

        val requestedAuthnContext = doc.createElementNS(SAMLP_NS, "samlp:RequestedAuthnContext")
        requestedAuthnContext.setAttribute("Comparison", "minimum")
        val authnContextClassRef = doc.createElementNS(SAML_NS, "saml:AuthnContextClassRef")
        authnContextClassRef.textContent = if (config.requireLoaHigh) EIDAS_LOA_HIGH else EIDAS_LOA_SUBSTANTIAL
        requestedAuthnContext.appendChild(authnContextClassRef)
        root.appendChild(requestedAuthnContext)

        signElementEnveloped(
            targetElement = root,
            targetId = requestId,
            insertBefore = extensions,
            signingKey = config.spSigningKey,
            signingCertificate = config.spCertificate,
        )

        return serializeXml(doc)
    }

    /**
     * Returns Base64-encoded SAMLRequest payload suitable for HTTP-POST binding.
     */
    fun buildAuthnRequestBase64(
        requestId: String,
        issuedAt: Instant = Instant.now(),
    ): String = Base64.getEncoder().encodeToString(
        buildAuthnRequest(requestId, issuedAt).toByteArray(Charsets.UTF_8),
    )

    /**
     * Verifies a Bulgarian eAuth 2.0 SAML 2.0 `Response` XML document and extracts the verified identity.
     */
    fun verifySamlResponse(
        samlResponseXml: String,
        expectedInResponseTo: String,
        now: Instant = Instant.now(),
    ): VerifiedEAuthIdentity {
        if (samlResponseXml.isBlank()) {
            throw EAuth2Exception("EMPTY_RESPONSE", "SAML response XML must not be blank")
        }
        if (samlResponseXml.length > MAX_SAML_XML_CHARS) {
            throw EAuth2Exception(
                "XML_TOO_LARGE",
                "SAML response XML length ${samlResponseXml.length} exceeds limit $MAX_SAML_XML_CHARS",
            )
        }
        if (expectedInResponseTo.isBlank()) {
            throw EAuth2Exception("INVALID_EXPECTED_REQUEST_ID", "expectedInResponseTo must not be blank")
        }
        synchronized(replayLock) {
            evictExpiredReplayEntriesLocked(now)
            if (seenRequestIds.containsKey(expectedInResponseTo)) {
                throw EAuth2Exception(
                    "REPLAY_DETECTED",
                    "SAML InResponseTo '$expectedInResponseTo' has already been consumed",
                )
            }
        }

        val doc = parseHardenedXml(samlResponseXml)
        val responseEl = doc.documentElement
        if (responseEl.namespaceURI != SAMLP_NS || responseEl.localName != "Response") {
            throw EAuth2Exception(
                "INVALID_ROOT_ELEMENT",
                "Expected samlp:Response root element, got {${responseEl.namespaceURI}}${responseEl.localName}",
            )
        }

        // Fail closed on any duplicate XML ID anywhere in the DOM (XSW protection)
        scanSamlDomForDuplicateIds(responseEl, mutableSetOf())

        val responseId = responseEl.getAttribute("ID").takeIf { it.isNotBlank() }
            ?: throw EAuth2Exception("MISSING_RESPONSE_ID", "samlp:Response missing ID attribute")

        val version = responseEl.getAttribute("Version")
        if (version != "2.0") {
            throw EAuth2Exception("UNSUPPORTED_SAML_VERSION", "Expected SAML Version 2.0, got '$version'")
        }

        val inResponseTo = responseEl.getAttribute("InResponseTo")
        if (inResponseTo != expectedInResponseTo) {
            throw EAuth2Exception(
                "IN_RESPONSE_TO_MISMATCH",
                "Expected InResponseTo '$expectedInResponseTo', got '$inResponseTo'",
            )
        }

        // HTTP-POST binding requires mandatory Destination matching our configured ACS URL
        val destination = responseEl.getAttribute("Destination").trim()
        if (destination.isEmpty() || destination != config.assertionConsumerServiceUrl) {
            throw EAuth2Exception(
                "DESTINATION_MISMATCH",
                "Response Destination '$destination' is missing or does not match configured ACS URL",
            )
        }

        // Verify Status == Success
        val statuses = directChildElements(responseEl, SAMLP_NS, "Status")
        if (statuses.size != 1) {
            throw EAuth2Exception("MISSING_STATUS", "samlp:Response must contain exactly 1 samlp:Status")
        }
        val statusEl = statuses.single()
        val statusCodeEl = directChildElement(statusEl, SAMLP_NS, "StatusCode")
            ?: throw EAuth2Exception("MISSING_STATUS_CODE", "samlp:Status missing samlp:StatusCode")
        val statusValue = statusCodeEl.getAttribute("Value")
        if (statusValue != SAML_STATUS_SUCCESS) {
            val statusMessage = directChildElement(statusEl, SAMLP_NS, "StatusMessage")?.textContent?.trim()
            throw EAuth2Exception(
                "SAML_STATUS_NOT_SUCCESS",
                "SAML status was '$statusValue'${statusMessage?.let { " ($it)" } ?: ""}",
            )
        }

        // Enforce exactly one Assertion direct child (XSW protection)
        val assertions = directChildElements(responseEl, SAML_NS, "Assertion")
        if (assertions.size != 1) {
            throw EAuth2Exception(
                "INVALID_ASSERTION_COUNT",
                "Expected exactly 1 direct saml:Assertion child, found ${assertions.size}",
            )
        }
        val assertionEl = assertions.single()
        val assertionId = assertionEl.getAttribute("ID").takeIf { it.isNotBlank() }
            ?: throw EAuth2Exception("MISSING_ASSERTION_ID", "saml:Assertion missing ID attribute")
        if (assertionId == responseId) {
            throw EAuth2Exception("DUPLICATE_XML_ID", "Assertion ID must not equal Response ID")
        }

        synchronized(replayLock) {
            evictExpiredReplayEntriesLocked(now)
            if (seenResponseIds.containsKey(responseId)) {
                throw EAuth2Exception("REPLAY_DETECTED", "SAML Response ID '$responseId' has already been processed")
            }
            if (seenAssertionIds.containsKey(assertionId)) {
                throw EAuth2Exception("REPLAY_DETECTED", "SAML Assertion ID '$assertionId' has already been processed")
            }
        }

        // Register ID attributes ONLY on the validated Response and Assertion elements
        responseEl.setIdAttribute("ID", true)
        assertionEl.setIdAttribute("ID", true)

        // Verify XMLDSig strictly against pinned IdP certificates (XSW-resistant)
        val responseSigned = verifyResponseOrAssertionSignature(responseEl, responseId, assertionEl, assertionId, now)

        // Verify Issuer(s)
        val responseIssuers = directChildElements(responseEl, SAML_NS, "Issuer")
        if (responseIssuers.size > 1) {
            throw EAuth2Exception("AMBIGUOUS_ISSUER", "samlp:Response must not contain multiple saml:Issuer elements")
        }
        val responseIssuer = responseIssuers.singleOrNull()?.textContent?.trim()
        if (responseIssuer != null && responseIssuer != config.idpEntityId) {
            throw EAuth2Exception(
                "ISSUER_MISMATCH",
                "Response Issuer '$responseIssuer' does not match configured idpEntityId '${config.idpEntityId}'",
            )
        }
        val assertionIssuers = directChildElements(assertionEl, SAML_NS, "Issuer")
        if (assertionIssuers.size != 1) {
            throw EAuth2Exception("MISSING_ASSERTION_ISSUER", "saml:Assertion must contain exactly 1 saml:Issuer")
        }
        val assertionIssuer = assertionIssuers.single().textContent.trim()
        if (assertionIssuer != config.idpEntityId) {
            throw EAuth2Exception(
                "ISSUER_MISMATCH",
                "Assertion Issuer '$assertionIssuer' does not match configured idpEntityId '${config.idpEntityId}'",
            )
        }

        // C-2: Mandatory Subject -> single bearer SubjectConfirmation -> single SubjectConfirmationData
        //      binding InResponseTo, Recipient, and NotOnOrAfter inside the signed Assertion!
        val subjects = directChildElements(assertionEl, SAML_NS, "Subject")
        if (subjects.size != 1) {
            throw EAuth2Exception("MISSING_SUBJECT", "saml:Assertion must contain exactly 1 saml:Subject")
        }
        val subjectEl = subjects.single()
        val subjectConfs = directChildElements(subjectEl, SAML_NS, "SubjectConfirmation")
        if (subjectConfs.size != 1) {
            throw EAuth2Exception(
                "INVALID_SUBJECT_CONFIRMATION",
                "saml:Subject must contain exactly 1 bearer saml:SubjectConfirmation, found ${subjectConfs.size}",
            )
        }
        val scEl = subjectConfs.single()
        val scMethod = scEl.getAttribute("Method").trim()
        if (scMethod != SAML_CM_BEARER) {
            throw EAuth2Exception(
                "INVALID_SUBJECT_CONFIRMATION",
                "SubjectConfirmation Method must be '$SAML_CM_BEARER', got '$scMethod'",
            )
        }
        val scdElements = directChildElements(scEl, SAML_NS, "SubjectConfirmationData")
        if (scdElements.size != 1) {
            throw EAuth2Exception(
                "MISSING_SUBJECT_CONFIRMATION_DATA",
                "Bearer SubjectConfirmation must contain exactly 1 SubjectConfirmationData",
            )
        }
        val scdEl = scdElements.single()
        val scdInResponseTo = scdEl.getAttribute("InResponseTo").trim()
        if (scdInResponseTo.isEmpty() || scdInResponseTo != expectedInResponseTo) {
            throw EAuth2Exception(
                "SUBJECT_CONFIRMATION_IN_RESPONSE_TO_MISMATCH",
                "SubjectConfirmationData InResponseTo '$scdInResponseTo' is missing or != '$expectedInResponseTo'",
            )
        }
        val scdRecipient = scdEl.getAttribute("Recipient").trim()
        if (scdRecipient.isEmpty() || scdRecipient != config.assertionConsumerServiceUrl) {
            throw EAuth2Exception(
                "SUBJECT_CONFIRMATION_RECIPIENT_MISMATCH",
                "SubjectConfirmationData Recipient '$scdRecipient' is missing or != ACS URL",
            )
        }
        val scdNotOnOrAfterRaw = scdEl.getAttribute("NotOnOrAfter").takeIf { it.isNotBlank() }
            ?: throw EAuth2Exception(
                "MISSING_SUBJECT_CONFIRMATION_NOT_ON_OR_AFTER",
                "SubjectConfirmationData missing required NotOnOrAfter attribute",
            )
        val scdNotOnOrAfter = parseInstant(scdNotOnOrAfterRaw, "SubjectConfirmationData/@NotOnOrAfter")
        val scdNotBeforeRaw = scdEl.getAttribute("NotBefore").takeIf { it.isNotBlank() }
        if (scdNotBeforeRaw != null) {
            val scdNotBefore = parseInstant(scdNotBeforeRaw, "SubjectConfirmationData/@NotBefore")
            if (!scdNotBefore.isBefore(scdNotOnOrAfter)) {
                throw EAuth2Exception(
                    "INVALID_SUBJECT_CONFIRMATION_WINDOW",
                    "SubjectConfirmationData NotBefore ($scdNotBefore) must precede NotOnOrAfter ($scdNotOnOrAfter)",
                )
            }
            if (now.plus(config.clockSkew).isBefore(scdNotBefore)) {
                throw EAuth2Exception(
                    "SUBJECT_CONFIRMATION_NOT_YET_VALID",
                    "SubjectConfirmationData not valid before $scdNotBefore (now=$now)",
                )
            }
        }
        if (!now.isBefore(scdNotOnOrAfter.plus(config.clockSkew))) {
            throw EAuth2Exception(
                "SUBJECT_CONFIRMATION_EXPIRED",
                "SubjectConfirmationData expired at $scdNotOnOrAfter (now=$now)",
            )
        }

        // Verify Conditions (exactly 1, NotBefore / NotOnOrAfter + AudienceRestriction)
        val conditionsList = directChildElements(assertionEl, SAML_NS, "Conditions")
        if (conditionsList.size != 1) {
            throw EAuth2Exception(
                "MISSING_CONDITIONS",
                "saml:Assertion must contain exactly 1 saml:Conditions, found ${conditionsList.size}",
            )
        }
        val conditionsEl = conditionsList.single()
        val notBeforeRaw = conditionsEl.getAttribute("NotBefore").takeIf { it.isNotBlank() }
            ?: throw EAuth2Exception("MISSING_NOT_BEFORE", "saml:Conditions missing NotBefore")
        val notOnOrAfterRaw = conditionsEl.getAttribute("NotOnOrAfter").takeIf { it.isNotBlank() }
            ?: throw EAuth2Exception("MISSING_NOT_ON_OR_AFTER", "saml:Conditions missing NotOnOrAfter")
        val notBefore = parseInstant(notBeforeRaw, "Conditions/@NotBefore")
        val notOnOrAfter = parseInstant(notOnOrAfterRaw, "Conditions/@NotOnOrAfter")
        if (!notBefore.isBefore(notOnOrAfter)) {
            throw EAuth2Exception("INVALID_CONDITIONS_WINDOW", "NotBefore ($notBefore) must precede NotOnOrAfter ($notOnOrAfter)")
        }
        if (now.plus(config.clockSkew).isBefore(notBefore)) {
            throw EAuth2Exception("ASSERTION_NOT_YET_VALID", "Assertion not valid before $notBefore (now=$now)")
        }
        if (!now.isBefore(notOnOrAfter.plus(config.clockSkew))) {
            throw EAuth2Exception("ASSERTION_EXPIRED", "Assertion expired at $notOnOrAfter (now=$now)")
        }

        val audienceRestrictions = directChildElements(conditionsEl, SAML_NS, "AudienceRestriction")
        if (audienceRestrictions.isEmpty()) {
            throw EAuth2Exception("MISSING_AUDIENCE_RESTRICTION", "saml:Conditions missing saml:AudienceRestriction")
        }
        val allRestrictionsSatisfied = audienceRestrictions.all { ar ->
            directChildElements(ar, SAML_NS, "Audience").any { it.textContent.trim() == config.spEntityId }
        }
        if (!allRestrictionsSatisfied) {
            val foundSets = audienceRestrictions.map { ar ->
                directChildElements(ar, SAML_NS, "Audience").map { it.textContent.trim() }
            }
            throw EAuth2Exception(
                "AUDIENCE_MISMATCH",
                "Expected Audience '${config.spEntityId}' in every saml:AudienceRestriction, found $foundSets",
            )
        }

        // Verify AuthnStatement (exactly 1) & AuthnInstant freshness & LoA
        val authnStatements = directChildElements(assertionEl, SAML_NS, "AuthnStatement")
        if (authnStatements.size != 1) {
            throw EAuth2Exception(
                "MISSING_AUTHN_STATEMENT",
                "saml:Assertion must contain exactly 1 saml:AuthnStatement, found ${authnStatements.size}",
            )
        }
        val authnStatementEl = authnStatements.single()
        val authnInstantRaw = authnStatementEl.getAttribute("AuthnInstant").takeIf { it.isNotBlank() }
            ?: throw EAuth2Exception("MISSING_AUTHN_INSTANT", "saml:AuthnStatement missing AuthnInstant")
        val authnInstant = parseInstant(authnInstantRaw, "AuthnStatement/@AuthnInstant")
        if (authnInstant.isAfter(now.plus(config.clockSkew))) {
            throw EAuth2Exception(
                "FUTURE_AUTHN_INSTANT",
                "AuthnInstant ($authnInstant) is in the future beyond clock skew at $now",
            )
        }
        if (authnInstant.isBefore(now.minus(config.maxAuthnAge).minus(config.clockSkew))) {
            throw EAuth2Exception(
                "STALE_AUTHN_INSTANT",
                "AuthnInstant ($authnInstant) exceeds maximum authentication age ${config.maxAuthnAge}",
            )
        }
        val authnContextEl = directChildElement(authnStatementEl, SAML_NS, "AuthnContext")
            ?: throw EAuth2Exception("MISSING_AUTHN_CONTEXT", "saml:AuthnStatement missing saml:AuthnContext")
        val loa = directChildElement(authnContextEl, SAML_NS, "AuthnContextClassRef")?.textContent?.trim()
            ?: throw EAuth2Exception("MISSING_LOA", "saml:AuthnContext missing saml:AuthnContextClassRef")
        val allowedLoas = if (config.requireLoaHigh) {
            setOf(EIDAS_LOA_HIGH)
        } else {
            setOf(EIDAS_LOA_HIGH, EIDAS_LOA_SUBSTANTIAL)
        }
        if (loa !in allowedLoas) {
            throw EAuth2Exception(
                "INSUFFICIENT_LOA",
                "Required Level of Assurance in $allowedLoas, got '$loa'",
            )
        }

        // Extract Bulgarian eAuth 2.0 attributes (exactly 1 AttributeStatement, no duplicate critical attributes)
        val attributeStatements = directChildElements(assertionEl, SAML_NS, "AttributeStatement")
        if (attributeStatements.size != 1) {
            throw EAuth2Exception(
                "MISSING_ATTRIBUTE_STATEMENT",
                "saml:Assertion must contain exactly 1 saml:AttributeStatement, found ${attributeStatements.size}",
            )
        }
        val attributes = extractAttributes(attributeStatements.single())

        val personIdentifierRaw = attributes[ATTR_PERSON_IDENTIFIER]?.takeIf { it.isNotBlank() }
            ?: throw EAuth2Exception("MISSING_PERSON_IDENTIFIER", "Missing required attribute $ATTR_PERSON_IDENTIFIER")
        val (identifierType, nationalIdentifier) = BulgarianIdentityValidator.parsePersonIdentifier(personIdentifierRaw)

        val personName = attributes[ATTR_PERSON_NAME]?.takeIf { it.isNotBlank() }
            ?: throw EAuth2Exception("MISSING_PERSON_NAME", "Missing required attribute $ATTR_PERSON_NAME")
        val latinName = (attributes[ATTR_LATIN_NAME] ?: attributes[ATTR_PERSON_NAME_LATIN])?.takeIf { it.isNotBlank() }
        val dateOfBirth = attributes[ATTR_DATE_OF_BIRTH]?.takeIf { it.isNotBlank() }?.let { rawDob ->
            try {
                LocalDate.parse(rawDob)
            } catch (ex: DateTimeParseException) {
                throw EAuth2Exception("INVALID_DATE_OF_BIRTH", "Invalid dateOfBirth format", ex)
            }
        }
        val email = attributes[ATTR_EMAIL]?.takeIf { it.isNotBlank() }

        // Atomically check-and-insert all 3 replay-protection tokens under replayLock
        val replayExpiry = maxOf(
            maxOf(notOnOrAfter, scdNotOnOrAfter).plus(config.clockSkew),
            now.plus(Duration.ofHours(1)),
        )
        synchronized(replayLock) {
            evictExpiredReplayEntriesLocked(now)
            if (seenRequestIds.containsKey(expectedInResponseTo)) {
                throw EAuth2Exception(
                    "REPLAY_DETECTED",
                    "SAML InResponseTo '$expectedInResponseTo' has already been consumed",
                )
            }
            if (seenResponseIds.containsKey(responseId)) {
                throw EAuth2Exception("REPLAY_DETECTED", "SAML Response ID '$responseId' has already been processed")
            }
            if (seenAssertionIds.containsKey(assertionId)) {
                throw EAuth2Exception("REPLAY_DETECTED", "SAML Assertion ID '$assertionId' has already been processed")
            }
            seenRequestIds[expectedInResponseTo] = replayExpiry
            seenResponseIds[responseId] = replayExpiry
            seenAssertionIds[assertionId] = replayExpiry
        }

        // Bind inResponseTo from signed SubjectConfirmationData (which equals validated Response/@InResponseTo)
        val verifiedInResponseTo = if (responseSigned) inResponseTo else scdInResponseTo

        return VerifiedEAuthIdentity(
            responseId = responseId,
            assertionId = assertionId,
            inResponseTo = verifiedInResponseTo,
            issuer = assertionIssuer,
            levelOfAssurance = loa,
            personIdentifierRaw = personIdentifierRaw,
            identifierType = identifierType,
            nationalIdentifier = nationalIdentifier,
            personName = personName,
            latinName = latinName,
            dateOfBirth = dateOfBirth,
            email = email,
            authenticatedAt = authnInstant,
            validNotBefore = notBefore,
            validNotOnOrAfter = notOnOrAfter,
        )
    }

    private fun scanSamlDomForDuplicateIds(element: Element, seenIds: MutableSet<String>) {
        val attrs = element.attributes
        for (i in 0 until attrs.length) {
            val attr = attrs.item(i)
            val local = attr.localName ?: attr.nodeName
            val isIdAttr = (attr.namespaceURI == null && (local == "ID" || local == "Id")) ||
                (attr.namespaceURI == XMLConstants.XML_NS_URI && local == "id") ||
                attr.nodeName == "xml:id"
            if (isIdAttr) {
                val value = attr.nodeValue?.trim().orEmpty()
                if (value.isEmpty() || !seenIds.add(value)) {
                    throw EAuth2Exception("DUPLICATE_XML_ID", "Duplicate or empty XML ID attribute '$value' detected")
                }
            }
        }
        val children = element.childNodes
        for (i in 0 until children.length) {
            val child = children.item(i)
            if (child is Element) {
                scanSamlDomForDuplicateIds(child, seenIds)
            }
        }
    }

    private fun verifyResponseOrAssertionSignature(
        responseEl: Element,
        responseId: String,
        assertionEl: Element,
        assertionId: String,
        now: Instant,
    ): Boolean {
        val responseSigs = directChildElements(responseEl, XMLDSIG_NS, "Signature")
        val assertionSigs = directChildElements(assertionEl, XMLDSIG_NS, "Signature")
        if (responseSigs.size > 1 || assertionSigs.size > 1) {
            throw EAuth2Exception("AMBIGUOUS_SIGNATURES", "Multiple ds:Signature elements found on a single node")
        }

        val candidates = buildList {
            responseSigs.singleOrNull()?.let { add(Triple(it, responseEl, "#$responseId")) }
            assertionSigs.singleOrNull()?.let { add(Triple(it, assertionEl, "#$assertionId")) }
        }
        if (candidates.isEmpty()) {
            throw EAuth2Exception("MISSING_SIGNATURE", "Neither samlp:Response nor saml:Assertion is signed")
        }

        // Every signature present on Response or Assertion must be valid against pinned IdP certs
        for ((sigElement, targetElement, expectedRefUri) in candidates) {
            verifySingleXmlSignature(
                signatureElement = sigElement,
                expectedTargetElement = targetElement,
                expectedReferenceUri = expectedRefUri,
                trustedCertificates = config.pinnedIdpCertificates,
                now = now,
            )
        }
        return responseSigs.isNotEmpty()
    }

    private fun verifySingleXmlSignature(
        signatureElement: Element,
        expectedTargetElement: Element,
        expectedReferenceUri: String,
        trustedCertificates: List<X509Certificate>,
        now: Instant,
    ) {
        val factory = XMLSignatureFactory.getInstance("DOM")
        val checkDate = Date.from(now)
        val validPinnedCerts = trustedCertificates.filter { cert ->
            try {
                cert.checkValidity(checkDate)
                cert.keyUsage?.let { ku -> if (!ku[0] && !ku[1]) return@filter false }
                validatePublicKeyStrength(cert.publicKey)
                true
            } catch (_: Exception) {
                false
            }
        }
        if (validPinnedCerts.isEmpty()) {
            throw EAuth2Exception(
                "NO_VALID_PINNED_IDP_CERT",
                "None of the pinned IdP certificates are valid at $now",
            )
        }

        val expectedId = expectedReferenceUri.removePrefix("#")
        var verified = false
        for (cert in validPinnedCerts) {
            val selector = PinnedKeySelector(cert.publicKey)
            val validateContext = DOMValidateContext(selector, signatureElement)
            validateContext.setProperty("org.jcp.xml.dsig.secureValidation", java.lang.Boolean.TRUE)
            validateContext.setProperty("javax.xml.crypto.dsig.cacheReference", java.lang.Boolean.TRUE)
            val signature: XMLSignature = try {
                factory.unmarshalXMLSignature(validateContext)
            } catch (ex: Exception) {
                throw EAuth2Exception("MALFORMED_SIGNATURE", "Failed to unmarshal XMLDSig signature", ex)
            }

            val c14nAlg = signature.signedInfo.canonicalizationMethod.algorithm
            if (c14nAlg !in ALLOWED_SAML_C14N_METHODS) {
                throw EAuth2Exception(
                    "DISALLOWED_C14N_ALGORITHM",
                    "Disallowed XMLDSig CanonicalizationMethod: '$c14nAlg'",
                )
            }

            val sigMethodUri = signature.signedInfo.signatureMethod.algorithm
            if (sigMethodUri !in ALLOWED_SIGNATURE_METHODS) {
                throw EAuth2Exception(
                    "DISALLOWED_SIGNATURE_ALGORITHM",
                    "Disallowed XMLDSig SignatureMethod: '$sigMethodUri'",
                )
            }

            val refs = signature.signedInfo.references
            if (refs.size != 1) {
                throw EAuth2Exception(
                    "INVALID_SIGNATURE_REFERENCES",
                    "Expected exactly 1 XMLDSig Reference, found ${refs.size}",
                )
            }
            val ref = refs[0] as Reference
            if (ref.uri != expectedReferenceUri) {
                throw EAuth2Exception(
                    "SIGNATURE_TARGET_MISMATCH",
                    "Signature Reference URI '${ref.uri}' does not match expected target '$expectedReferenceUri'",
                )
            }
            if (ref.digestMethod.algorithm !in ALLOWED_DIGEST_METHODS) {
                throw EAuth2Exception(
                    "DISALLOWED_DIGEST_ALGORITHM",
                    "Disallowed XMLDSig DigestMethod: '${ref.digestMethod.algorithm}'",
                )
            }

            // H-5: Strict Reference transforms allowlist (1 enveloped + at most 1 Exclusive C14N)
            val transformAlgs = ref.transforms.map { it.algorithm }
            var envelopedCount = 0
            var c14nCount = 0
            for (tAlg in transformAlgs) {
                when {
                    tAlg == Transform.ENVELOPED -> envelopedCount++
                    tAlg in ALLOWED_SAML_C14N_METHODS -> c14nCount++
                    else -> throw EAuth2Exception(
                        "DISALLOWED_TRANSFORM",
                        "Disallowed XMLDSig Reference transform: '$tAlg'",
                    )
                }
            }
            if (envelopedCount != 1 || c14nCount > 1) {
                throw EAuth2Exception(
                    "DISALLOWED_TRANSFORM",
                    "SAML Reference must contain exactly 1 enveloped transform and at most 1 Exclusive C14N transform",
                )
            }

            val resolvedTarget = validateContext.getElementById(expectedId)
                ?: expectedTargetElement.ownerDocument.getElementById(expectedId)
            if (resolvedTarget !== expectedTargetElement) {
                throw EAuth2Exception(
                    "SIGNATURE_TARGET_MISMATCH",
                    "ID '$expectedId' does not resolve to expected signed element",
                )
            }

            val isValid = try {
                signature.validate(validateContext)
            } catch (_: Exception) {
                false
            }
            if (isValid) {
                val deref = ref.dereferencedData
                if (deref !is NodeSetData<*>) {
                    throw EAuth2Exception(
                        "SIGNATURE_TARGET_MISMATCH",
                        "Signature reference did not dereference to a DOM node set",
                    )
                }
                var foundTarget = false
                val iter = deref.iterator()
                while (iter.hasNext()) {
                    val node = iter.next()
                    if (node === expectedTargetElement) {
                        foundTarget = true
                    } else if (node is Element && !isSelfOrDescendantOf(node, expectedTargetElement)) {
                        throw EAuth2Exception(
                            "SIGNATURE_TARGET_MISMATCH",
                            "Signature reference dereferenced an element outside expected signed node",
                        )
                    }
                }
                if (!foundTarget) {
                    throw EAuth2Exception(
                        "SIGNATURE_TARGET_MISMATCH",
                        "Signature reference did not dereference to expected signed DOM node",
                    )
                }
                verified = true
                break
            }
        }

        if (!verified) {
            throw EAuth2Exception(
                "SIGNATURE_VERIFICATION_FAILED",
                "XMLDSig signature failed verification against pinned IdP certificates",
            )
        }
    }

    private fun extractAttributes(attributeStatementEl: Element): Map<String, String> {
        val result = linkedMapOf<String, String>()
        for (attrEl in directChildElements(attributeStatementEl, SAML_NS, "Attribute")) {
            val name = attrEl.getAttribute("Name").trim()
            if (name.isEmpty()) continue
            val valueElements = directChildElements(attrEl, SAML_NS, "AttributeValue")
            if (valueElements.isEmpty()) continue
            if (name in SINGLE_VALUED_CRITICAL_ATTRIBUTES) {
                if (valueElements.size > 1) {
                    throw EAuth2Exception(
                        "DUPLICATE_ATTRIBUTE",
                        "Multiple AttributeValue elements for critical attribute '$name'",
                    )
                }
                if (result.containsKey(name)) {
                    throw EAuth2Exception(
                        "DUPLICATE_ATTRIBUTE",
                        "Duplicate critical SAML attribute '$name'",
                    )
                }
            }
            result[name] = valueElements.first().textContent.trim()
        }
        return result
    }

    private class PinnedKeySelector(private val key: Key) : KeySelector() {
        override fun select(
            keyInfo: KeyInfo?,
            purpose: Purpose,
            method: AlgorithmMethod,
            context: XMLCryptoContext,
        ): KeySelectorResult {
            if (purpose != Purpose.VERIFY) {
                throw KeySelectorException("PinnedKeySelector only supports verification")
            }
            return KeySelectorResult { key }
        }
    }

    companion object {
        const val SAMLP_NS: String = "urn:oasis:names:tc:SAML:2.0:protocol"
        const val SAML_NS: String = "urn:oasis:names:tc:SAML:2.0:assertion"
        const val XMLDSIG_NS: String = "http://www.w3.org/2000/09/xmldsig#"
        const val EGOVBGA_EXT_NS: String = "urn:bg:egov:eauth:2.0:saml:ext"
        const val XMLNS_NS: String = "http://www.w3.org/2000/xmlns/"

        const val HTTP_POST_BINDING: String = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
        const val SAML_STATUS_SUCCESS: String = "urn:oasis:names:tc:SAML:2.0:status:Success"
        const val SAML_CM_BEARER: String = "urn:oasis:names:tc:SAML:2.0:cm:bearer"
        const val EIDAS_LOA_HIGH: String = "http://eidas.europa.eu/LoA/high"
        const val EIDAS_LOA_SUBSTANTIAL: String = "http://eidas.europa.eu/LoA/substantial"
        const val EIDAS_LOA_LOW: String = "http://eidas.europa.eu/LoA/low"

        const val ATTR_PERSON_IDENTIFIER: String = "urn:egov:bg:eauth:2.0:attributes:personIdentifier"
        const val ATTR_PERSON_NAME: String = "urn:egov:bg:eauth:2.0:attributes:personName"
        const val ATTR_LATIN_NAME: String = "urn:egov:bg:eauth:2.0:attributes:latinName"
        const val ATTR_PERSON_NAME_LATIN: String = "urn:egov:bg:eauth:2.0:attributes:personNameLatin"
        const val ATTR_DATE_OF_BIRTH: String = "urn:egov:bg:eauth:2.0:attributes:dateOfBirth"
        const val ATTR_EMAIL: String = "urn:egov:bg:eauth:2.0:attributes:email"

        private const val MAX_SAML_XML_CHARS: Int = 512 * 1024
        private const val MAX_REPLAY_ENTRIES: Int = 10_000
        private val XML_NCNAME_REGEX = Regex("^[A-Za-z_][A-Za-z0-9._-]{0,127}$")

        private val SINGLE_VALUED_CRITICAL_ATTRIBUTES = setOf(
            ATTR_PERSON_IDENTIFIER,
            ATTR_PERSON_NAME,
            ATTR_LATIN_NAME,
            ATTR_PERSON_NAME_LATIN,
            ATTR_DATE_OF_BIRTH,
            ATTR_EMAIL,
        )

        private val ALLOWED_SAML_C14N_METHODS = setOf(
            CanonicalizationMethod.EXCLUSIVE,
            CanonicalizationMethod.EXCLUSIVE_WITH_COMMENTS,
        )

        private val ALLOWED_SIGNATURE_METHODS = setOf(
            SignatureMethod.RSA_SHA256,
            SignatureMethod.RSA_SHA384,
            SignatureMethod.RSA_SHA512,
            SignatureMethod.ECDSA_SHA256,
            SignatureMethod.ECDSA_SHA384,
            SignatureMethod.ECDSA_SHA512,
        )

        private val ALLOWED_DIGEST_METHODS = setOf(
            DigestMethod.SHA256,
            DigestMethod.SHA384,
            DigestMethod.SHA512,
        )

        private val NIST_P256_SPEC: ECParameterSpec = loadNamedEcCurve("secp256r1")
        private val NIST_P384_SPEC: ECParameterSpec = loadNamedEcCurve("secp384r1")
        private val NIST_P521_SPEC: ECParameterSpec = loadNamedEcCurve("secp521r1")

        private fun loadNamedEcCurve(curveName: String): ECParameterSpec =
            AlgorithmParameters.getInstance("EC").apply {
                init(ECGenParameterSpec(curveName))
            }.getParameterSpec(ECParameterSpec::class.java)

        internal fun isApprovedNistEcCurve(spec: ECParameterSpec): Boolean =
            listOf(NIST_P256_SPEC, NIST_P384_SPEC, NIST_P521_SPEC).any { expected ->
                spec.curve == expected.curve &&
                    spec.generator == expected.generator &&
                    spec.order == expected.order &&
                    spec.cofactor == expected.cofactor
            }

        internal fun validatePublicKeyStrength(publicKey: PublicKey) {
            when (publicKey) {
                is RSAPublicKey -> require(publicKey.modulus.bitLength() >= 2048) {
                    "RSA public key must be >= 2048 bits (got ${publicKey.modulus.bitLength()})"
                }
                is ECPublicKey -> require(isApprovedNistEcCurve(publicKey.params)) {
                    "EC public key must use NIST P-256, P-384, or P-521"
                }
                else -> throw IllegalArgumentException("Unsupported public key algorithm: ${publicKey.algorithm}")
            }
        }

        internal fun newHardenedDocumentBuilder(): DocumentBuilder {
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
            return dbf.newDocumentBuilder()
        }

        internal fun parseHardenedXml(xml: String): Document = try {
            newHardenedDocumentBuilder().parse(InputSource(StringReader(xml)))
        } catch (ex: Exception) {
            throw EAuth2Exception("XML_PARSE_ERROR", "Rejected malformed or unsafe XML document", ex)
        }

        internal fun signElementEnveloped(
            targetElement: Element,
            targetId: String,
            insertBefore: Node?,
            signingKey: PrivateKey,
            signingCertificate: X509Certificate,
        ) {
            val factory = XMLSignatureFactory.getInstance("DOM")
            val signatureMethodUri = when (signingKey) {
                is RSAKey -> SignatureMethod.RSA_SHA256
                is ECKey -> when (val bits = signingKey.params.order.bitLength()) {
                    in 250..260 -> SignatureMethod.ECDSA_SHA256
                    in 380..390 -> SignatureMethod.ECDSA_SHA384
                    in 515..530 -> SignatureMethod.ECDSA_SHA512
                    else -> throw EAuth2Exception(
                        "UNSUPPORTED_SIGNING_KEY",
                        "Unsupported EC curve bit length: $bits",
                    )
                }
                else -> throw EAuth2Exception(
                    "UNSUPPORTED_SIGNING_KEY",
                    "Unsupported signing key algorithm: ${signingKey.algorithm}",
                )
            }

            val ref = factory.newReference(
                "#$targetId",
                factory.newDigestMethod(DigestMethod.SHA256, null),
                listOf(
                    factory.newTransform(Transform.ENVELOPED, null as TransformParameterSpec?),
                    factory.newTransform(CanonicalizationMethod.EXCLUSIVE, null as TransformParameterSpec?),
                ),
                null,
                null,
            )

            val signedInfo = factory.newSignedInfo(
                factory.newCanonicalizationMethod(CanonicalizationMethod.EXCLUSIVE, null as C14NMethodParameterSpec?),
                factory.newSignatureMethod(signatureMethodUri, null),
                Collections.singletonList(ref),
            )

            val keyInfoFactory = factory.keyInfoFactory
            val x509Data = keyInfoFactory.newX509Data(Collections.singletonList(signingCertificate))
            val keyInfo = keyInfoFactory.newKeyInfo(Collections.singletonList(x509Data))

            val signContext = if (insertBefore != null) {
                DOMSignContext(signingKey, targetElement, insertBefore)
            } else {
                DOMSignContext(signingKey, targetElement)
            }
            signContext.defaultNamespacePrefix = "ds"

            val signature = factory.newXMLSignature(signedInfo, keyInfo)
            signature.sign(signContext)
        }

        internal fun serializeXml(doc: Document): String {
            val tf = TransformerFactory.newInstance()
            tf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)
            tf.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "")
            tf.setAttribute(XMLConstants.ACCESS_EXTERNAL_STYLESHEET, "")
            val transformer = tf.newTransformer()
            transformer.setOutputProperty(OutputKeys.OMIT_XML_DECLARATION, "no")
            transformer.setOutputProperty(OutputKeys.ENCODING, "UTF-8")
            val writer = StringWriter()
            transformer.transform(DOMSource(doc), StreamResult(writer))
            return writer.toString()
        }

        private fun parseInstant(raw: String, field: String): Instant = try {
            OffsetDateTime.parse(raw.trim()).toInstant()
        } catch (ex: DateTimeParseException) {
            throw EAuth2Exception("INVALID_TIMESTAMP", "Invalid ISO-8601 instant in $field", ex)
        }

        private fun directChildElements(parent: Element, namespaceUri: String, localName: String): List<Element> {
            val children = parent.childNodes
            val matched = mutableListOf<Element>()
            for (i in 0 until children.length) {
                val node = children.item(i)
                if (node is Element && node.namespaceURI == namespaceUri && node.localName == localName) {
                    matched.add(node)
                }
            }
            return matched
        }

        private fun directChildElement(parent: Element, namespaceUri: String, localName: String): Element? =
            directChildElements(parent, namespaceUri, localName).firstOrNull()

        private fun isSelfOrDescendantOf(node: Node, ancestor: Element): Boolean {
            var current: Node? = node
            while (current != null) {
                if (current === ancestor) return true
                current = current.parentNode
            }
            return false
        }
    }
}
