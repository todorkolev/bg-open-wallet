package bg.openwallet.adapters.identityproofing

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.net.http.HttpTimeoutException
import java.nio.ByteBuffer
import java.security.Key
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.cert.CertPathBuilder
import java.security.cert.CertStore
import java.security.cert.CertificateFactory
import java.security.cert.CollectionCertStoreParameters
import java.security.cert.PKIXBuilderParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509CertSelector
import java.security.cert.X509Certificate
import java.time.Duration
import java.time.Instant
import java.time.OffsetDateTime
import java.time.format.DateTimeParseException
import java.util.Base64
import java.util.Date
import java.util.HexFormat
import java.util.Locale
import java.util.UUID
import java.util.concurrent.CancellationException
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CompletionStage
import java.util.concurrent.ExecutionException
import java.util.concurrent.Flow
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import javax.naming.InvalidNameException
import javax.naming.ldap.LdapName
import javax.net.ssl.SSLContext
import javax.xml.crypto.AlgorithmMethod
import javax.xml.crypto.KeySelector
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
import javax.security.auth.x500.X500Principal
import org.w3c.dom.Element

/**
 * B-H1: verified Bulgarian eAuth 2.0 IdP metadata (`md:EntityDescriptor` + `md:IDPSSODescriptor`).
 *
 * Every field is extracted only after the enveloped XMLDSig over the whole `EntityDescriptor`
 * has been verified with a key that chains to a configured trust anchor (e.g. *StampIT Global
 * Qualified CA*) or equals an explicitly pinned metadata signer, and `validUntil` is in the future.
 */
data class EAuth2IdpMetadata(
    val entityId: String,
    val metadataId: String,
    val validUntil: Instant,
    val ssoHttpPostUrl: String,
    /** IdP signing certificates (`KeyDescriptor use="signing"`) that are trusted at load time. */
    val signingCertificates: List<X509Certificate>,
    val nameIdFormats: List<String>,
    /** Values of the `http://eauth.egov.bg/attributes/citizen` entity attribute. */
    val supportedAttributes: List<String>,
    /** Values of `urn:oasis:names:tc:SAML:attribute:assurance-certification` (LOW/SUBSTANTIAL/HIGH). */
    val assuranceLevels: Set<EAuthLevelOfAssurance>,
    /** Value of the `urn:bg:egov:eauth:2.0:saml:ext` entity attribute (e.g. `2.0.0`). */
    val eAuthExtensionVersion: String?,
    /** Certificate whose key verified the metadata signature. */
    val metadataSigner: X509Certificate,
) {
    /**
     * Builds an [EAuth2Config] pinned to the verified IdP signing certificates and SSO endpoint.
     * Requested attributes default to every eAuth citizen attribute this IdP advertises.
     */
    fun toConfig(
        spEntityId: String,
        assertionConsumerServiceUrl: String,
        requestedServiceOid: String,
        requestedProviderOid: String,
        spSigningKey: PrivateKey,
        spCertificate: X509Certificate,
        requireLoaHigh: Boolean = true,
        requestedAttributes: List<String> = EAuth2IdentityProofingAdapter.ALL_EAUTH_ATTRIBUTES.filter {
            supportedAttributes.isEmpty() || it in supportedAttributes
        },
        tlsTransportPolicy: TlsTransportPolicy = TlsTransportPolicy.TLS_1_3_ONLY,
    ): EAuth2Config {
        val requiredLevel = if (requireLoaHigh) EAuthLevelOfAssurance.HIGH else EAuthLevelOfAssurance.SUBSTANTIAL
        if (assuranceLevels.isNotEmpty() && assuranceLevels.none { it >= requiredLevel }) {
            throw EAuth2Exception("METADATA_LOA_UNSUPPORTED", "IdP metadata does not advertise LoA >= $requiredLevel")
        }
        if (supportedAttributes.isNotEmpty()) {
            val unsupported = requestedAttributes.filter { it !in supportedAttributes }
            if (unsupported.isNotEmpty()) {
                throw EAuth2Exception("METADATA_ATTRIBUTE_UNSUPPORTED", "IdP metadata does not advertise $unsupported")
            }
        }
        return EAuth2Config(
            idpSsoUrl = ssoHttpPostUrl,
            idpEntityId = entityId,
            spEntityId = spEntityId,
            assertionConsumerServiceUrl = assertionConsumerServiceUrl,
            requestedServiceOid = requestedServiceOid,
            requestedProviderOid = requestedProviderOid,
            spSigningKey = spSigningKey,
            spCertificate = spCertificate,
            pinnedIdpCertificates = signingCertificates,
            requireLoaHigh = requireLoaHigh,
            requestedAttributes = requestedAttributes,
            tlsTransportPolicy = tlsTransportPolicy,
        )
    }

    override fun toString(): String =
        "EAuth2IdpMetadata(entityId='$entityId', metadataId='$metadataId', validUntil=$validUntil, " +
            "ssoHttpPostUrl='$ssoHttpPostUrl', signingCertificates=${signingCertificates.map { it.subjectX500Principal.name }}, " +
            "nameIdFormats=$nameIdFormats, supportedAttributes=${supportedAttributes.size}, assuranceLevels=$assuranceLevels, " +
            "eAuthExtensionVersion=$eAuthExtensionVersion, metadataSigner='${metadataSigner.subjectX500Principal.name}')"
}

/**
 * M2: expected identity of the eAuth metadata signer when it is trusted via a CA trust anchor.
 *
 * A trust anchor such as *StampIT Global Qualified CA* issues certificates to many subscribers, so chaining to it
 * alone does not identify eAuth. Every configured constraint must hold (logical AND); within a constraint any
 * listed value matches:
 * - [commonNames]: the subject carries exactly one CN, equal (ASCII case-insensitive) to one of these;
 * - [organizationIdentifiers]: the subject carries exactly one organizationIdentifier (OID 2.5.4.97) equal to one
 *   of these (e.g. `NTRBG-831641791`);
 * - [spkiSha256Pins]: lowercase hex SHA-256 of the certificate's DER SubjectPublicKeyInfo.
 */
data class EAuthMetadataSignerIdentity(
    val commonNames: Set<String> = emptySet(),
    val organizationIdentifiers: Set<String> = emptySet(),
    val spkiSha256Pins: Set<String> = emptySet(),
) {
    init {
        require(commonNames.isNotEmpty() || organizationIdentifiers.isNotEmpty() || spkiSha256Pins.isNotEmpty()) {
            "at least one signer identity constraint is required"
        }
        require(commonNames.none { it.isBlank() }) { "commonNames must not be blank" }
        require(organizationIdentifiers.none { it.isBlank() }) { "organizationIdentifiers must not be blank" }
        require(spkiSha256Pins.all { SPKI_PIN_REGEX.matches(it) }) { "spkiSha256Pins must be 64 lowercase hex characters" }
    }

    /** True when [certificate] satisfies every configured constraint. */
    fun matches(certificate: X509Certificate): Boolean {
        if (spkiSha256Pins.isNotEmpty() && spkiSha256(certificate) !in spkiSha256Pins) return false
        if (commonNames.isEmpty() && organizationIdentifiers.isEmpty()) return true
        val attributes = subjectAttributes(certificate.subjectX500Principal) ?: return false
        if (commonNames.isNotEmpty()) {
            val cn = attributes["cn"]?.singleOrNull() ?: return false
            if (commonNames.none { it.equals(cn, ignoreCase = true) }) return false
        }
        if (organizationIdentifiers.isNotEmpty()) {
            val orgId = attributes[ORG_ID_KEYWORD.lowercase(Locale.ROOT)]?.singleOrNull() ?: return false
            if (orgId !in organizationIdentifiers) return false
        }
        return true
    }

    companion object {
        /** Production eAuth metadata signer (`https://eauth.egov.bg`). */
        val EAUTH_PRODUCTION: EAuthMetadataSignerIdentity = EAuthMetadataSignerIdentity(commonNames = setOf("eauth.egov.bg"))

        /** Test eAuth metadata signer (`https://eauth-test.egov.bg`; currently signed by the `eauth.egov.bg` certificate). */
        val EAUTH_TEST: EAuthMetadataSignerIdentity =
            EAuthMetadataSignerIdentity(commonNames = setOf("eauth.egov.bg", "eauth-test.egov.bg"))

        /** Built-in identity for a known eAuth entityID, or `null`. */
        fun defaultFor(entityId: String): EAuthMetadataSignerIdentity? = when (entityId) {
            EAuth2IdpMetadataLoader.EAUTH_PROD_ENTITY_ID -> EAUTH_PRODUCTION
            EAuth2IdpMetadataLoader.EAUTH_TEST_ENTITY_ID -> EAUTH_TEST
            else -> null
        }

        /** Lowercase hex SHA-256 of [certificate]'s DER SubjectPublicKeyInfo. */
        fun spkiSha256(certificate: X509Certificate): String =
            HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(certificate.publicKey.encoded))

        private const val ORG_ID_KEYWORD = "ORGANIZATIONIDENTIFIER"
        private val SPKI_PIN_REGEX = Regex("^[0-9a-f]{64}$")

        /** Subject attribute values keyed by lowercase keyword (`cn`, `organizationidentifier`); null if unparsable. */
        private fun subjectAttributes(principal: X500Principal): Map<String, List<String>>? {
            val rfc2253 = principal.getName(X500Principal.RFC2253, mapOf("2.5.4.97" to ORG_ID_KEYWORD))
            val name = try {
                LdapName(rfc2253)
            } catch (ignored: InvalidNameException) {
                return null
            }
            val result = HashMap<String, MutableList<String>>()
            for (rdn in name.rdns) {
                val all = rdn.toAttributes().all
                while (all.hasMore()) {
                    val attribute = all.next()
                    val values = attribute.all
                    while (values.hasMore()) {
                        val value = values.next() as? String ?: return null
                        result.getOrPut(attribute.id.lowercase(Locale.ROOT)) { mutableListOf() }.add(value)
                    }
                }
            }
            return result
        }
    }
}

/**
 * B-H1: fail-closed loader for eAuth 2.0 IdP metadata and generator for the SP metadata that is
 * registered with eAuth.
 */
object EAuth2IdpMetadataLoader {
    const val MD_NS: String = "urn:oasis:names:tc:SAML:2.0:metadata"
    const val MDATTR_NS: String = "urn:oasis:names:tc:SAML:metadata:attribute"
    const val SAML2_PROTOCOL: String = "urn:oasis:names:tc:SAML:2.0:protocol"
    const val BINDING_HTTP_POST: String = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
    const val ENTITY_ATTR_CITIZEN: String = "http://eauth.egov.bg/attributes/citizen"
    const val ENTITY_ATTR_ASSURANCE: String = "urn:oasis:names:tc:SAML:attribute:assurance-certification"
    const val ENTITY_ATTR_EAUTH_EXT: String = "urn:bg:egov:eauth:2.0:saml:ext"

    /** Production and test eAuth entity identifiers. */
    const val EAUTH_PROD_ENTITY_ID: String = "https://eauth.egov.bg"
    const val EAUTH_TEST_ENTITY_ID: String = "https://eauth-test.egov.bg"

    const val DEFAULT_MAX_METADATA_BYTES: Int = 1 shl 20

    private val ALLOWED_SIGNATURE_METHODS = setOf(
        SignatureMethod.RSA_SHA256,
        SignatureMethod.RSA_SHA384,
        SignatureMethod.RSA_SHA512,
        SignatureMethod.ECDSA_SHA256,
        SignatureMethod.ECDSA_SHA384,
        SignatureMethod.ECDSA_SHA512,
    )
    private val ALLOWED_DIGESTS = setOf(DigestMethod.SHA256, DigestMethod.SHA384, DigestMethod.SHA512)
    private val ID_ATTRIBUTE_NAMES = setOf("ID", "Id", "id")

    /**
     * Parses and verifies eAuth IdP metadata.
     *
     * @param trustAnchors anchors for the metadata signing certificate (`KeyDescriptor use="signing"`),
     *   e.g. StampIT Global Qualified CA. Revocation is not checked here (offline); callers that need
     *   OCSP/CRL status must check [EAuth2IdpMetadata.metadataSigner] separately.
     * @param pinnedMetadataSigners optional explicitly pinned signer certificates (out-of-band); a pin is
     *   only honoured while it is within its validity period (L6).
     * @param expectedSignerIdentity M2: required identity of a signer trusted via [trustAnchors]. Defaults to the
     *   built-in identity for [expectedEntityId] (or the document's entityID) — see
     *   [EAuthMetadataSignerIdentity.defaultFor]. Without pins and without an identity the load fails closed
     *   (`METADATA_SIGNER_IDENTITY_REQUIRED`).
     */
    fun parseAndVerify(
        xml: String,
        trustAnchors: Set<TrustAnchor>,
        now: Instant = Instant.now(),
        expectedEntityId: String? = null,
        pinnedMetadataSigners: List<X509Certificate> = emptyList(),
        intermediates: List<X509Certificate> = emptyList(),
        expectedSignerIdentity: EAuthMetadataSignerIdentity? = null,
    ): EAuth2IdpMetadata {
        if (trustAnchors.isEmpty() && pinnedMetadataSigners.isEmpty()) {
            throw EAuth2Exception("METADATA_NO_TRUST", "At least one trust anchor or pinned metadata signer is required")
        }
        if (xml.length > DEFAULT_MAX_METADATA_BYTES) {
            throw EAuth2Exception("METADATA_TOO_LARGE", "IdP metadata exceeds $DEFAULT_MAX_METADATA_BYTES characters")
        }
        val doc = EAuth2IdentityProofingAdapter.parseHardenedXml(xml)
        val root = doc.documentElement
        if (root.namespaceURI != MD_NS || root.localName != "EntityDescriptor") {
            throw EAuth2Exception("METADATA_INVALID", "Root element must be md:EntityDescriptor")
        }
        val metadataId = root.getAttribute("ID")
        if (metadataId.isBlank()) throw EAuth2Exception("METADATA_UNSIGNED", "md:EntityDescriptor has no ID")
        rejectDuplicateIds(root)

        val entityId = root.getAttribute("entityID").trim()
        if (entityId.isEmpty()) throw EAuth2Exception("METADATA_INVALID", "md:EntityDescriptor has no entityID")
        if (expectedEntityId != null && entityId != expectedEntityId) {
            // L8: the entityID is unsigned at this point; never echo it.
            throw EAuth2Exception("METADATA_ENTITY_MISMATCH", "Unexpected md:EntityDescriptor entityID")
        }
        // M2: anchor-chained signers must also carry the expected eAuth identity.
        val signerIdentity = expectedSignerIdentity ?: EAuthMetadataSignerIdentity.defaultFor(expectedEntityId ?: entityId)
        if (pinnedMetadataSigners.isEmpty() && signerIdentity == null) {
            throw EAuth2Exception(
                "METADATA_SIGNER_IDENTITY_REQUIRED",
                "An expected metadata signer identity (CN / organizationIdentifier / SPKI pin) or a pinned signer is required",
            )
        }

        val idpDescriptors = children(root, MD_NS, "IDPSSODescriptor")
        if (idpDescriptors.size != 1) {
            throw EAuth2Exception("METADATA_INVALID", "Expected exactly 1 md:IDPSSODescriptor, found ${idpDescriptors.size}")
        }
        val idp = idpDescriptors.single()
        if (SAML2_PROTOCOL !in idp.getAttribute("protocolSupportEnumeration").split(' ', '\t', '\n', '\r')) {
            throw EAuth2Exception("METADATA_INVALID", "md:IDPSSODescriptor does not support SAML 2.0")
        }
        val keyDescriptorCerts = children(idp, MD_NS, "KeyDescriptor")
            .filter { it.getAttribute("use").let { use -> use.isEmpty() || use == "signing" } }
            .flatMap { keyDescriptor -> x509CertificatesIn(keyDescriptor) }
        val trustedKeyDescriptorCerts = keyDescriptorCerts.filter { cert ->
            // L6: a pinned certificate is trusted only within its validity period.
            (isValidAt(cert, now) && pinnedMetadataSigners.any { it == cert }) ||
                (signerIdentity != null && signerIdentity.matches(cert) && chainsToAnchor(cert, trustAnchors, intermediates, now))
        }

        // Candidates: pinned signers valid now, then IdP signing certs that chain to an anchor.
        val candidates = (pinnedMetadataSigners.filter { isValidAt(it, now) } + trustedKeyDescriptorCerts).distinct()
        if (candidates.isEmpty()) {
            throw EAuth2Exception("METADATA_SIGNER_UNTRUSTED", "No metadata signing certificate chains to a trust anchor")
        }
        val signer = verifyEnvelopedSignature(root, metadataId, candidates)

        val validUntilRaw = root.getAttribute("validUntil").trim()
        if (validUntilRaw.isEmpty()) throw EAuth2Exception("METADATA_NO_VALID_UNTIL", "md:EntityDescriptor has no validUntil")
        val validUntil = try {
            OffsetDateTime.parse(validUntilRaw).toInstant()
        } catch (ex: DateTimeParseException) {
            throw EAuth2Exception("METADATA_INVALID", "Invalid validUntil", ex)
        }
        if (!now.isBefore(validUntil)) {
            throw EAuth2Exception("METADATA_EXPIRED", "IdP metadata expired at $validUntil (now=$now)")
        }

        val postSso = children(idp, MD_NS, "SingleSignOnService").filter { it.getAttribute("Binding") == BINDING_HTTP_POST }
        if (postSso.size != 1) {
            throw EAuth2Exception("METADATA_INVALID", "Expected exactly 1 HTTP-POST md:SingleSignOnService, found ${postSso.size}")
        }
        val ssoUrl = postSso.single().getAttribute("Location").trim()
        val ssoUri = try {
            URI(ssoUrl)
        } catch (ex: Exception) {
            throw EAuth2Exception("METADATA_INVALID", "Invalid SingleSignOnService Location", ex)
        }
        if (!"https".equals(ssoUri.scheme, ignoreCase = true) || ssoUri.host.isNullOrBlank() ||
            ssoUri.rawUserInfo != null || ssoUri.rawQuery != null || ssoUri.rawFragment != null
        ) {
            throw EAuth2Exception("METADATA_INVALID", "SingleSignOnService Location must be a plain https URL")
        }

        val nameIdFormats = children(idp, MD_NS, "NameIDFormat").map { it.textContent.trim() }
        if (EAuth2IdentityProofingAdapter.NAMEID_FORMAT_PERSISTENT !in nameIdFormats) {
            throw EAuth2Exception("METADATA_NAMEID_UNSUPPORTED", "IdP does not advertise the persistent NameID format")
        }
        val signingCertificates = trustedKeyDescriptorCerts.ifEmpty { keyDescriptorCerts.filter { it == signer } }
        if (signingCertificates.isEmpty()) {
            throw EAuth2Exception("METADATA_SIGNER_UNTRUSTED", "No trusted md:KeyDescriptor signing certificate")
        }

        val entityAttributes = entityAttributes(root)
        val versions = entityAttributes[ENTITY_ATTR_EAUTH_EXT].orEmpty()
        if (versions.size > 1) throw EAuth2Exception("METADATA_INVALID", "Ambiguous $ENTITY_ATTR_EAUTH_EXT")

        return EAuth2IdpMetadata(
            entityId = entityId,
            metadataId = metadataId,
            validUntil = validUntil,
            ssoHttpPostUrl = ssoUrl,
            signingCertificates = signingCertificates,
            nameIdFormats = nameIdFormats,
            supportedAttributes = entityAttributes[ENTITY_ATTR_CITIZEN].orEmpty().distinct(),
            assuranceLevels = entityAttributes[ENTITY_ATTR_ASSURANCE].orEmpty()
                .mapNotNull { EAuthLevelOfAssurance.parse(it) }.toSet(),
            eAuthExtensionVersion = versions.singleOrNull(),
            metadataSigner = signer,
        )
    }

    /**
     * Retrieves metadata over HTTPS honouring [policy] (B-C2), without redirects, with a bounded
     * body. The negotiated protocol/suite is checked after the handshake.
     */
    fun fetch(
        url: String,
        sslContext: SSLContext,
        policy: TlsTransportPolicy = TlsTransportPolicy.TLS_1_3_ONLY,
        timeout: Duration = Duration.ofSeconds(15),
        maxBytes: Int = DEFAULT_MAX_METADATA_BYTES,
        allowLoopbackForTest: Boolean = false,
    ): String {
        val uri = try {
            URI(url)
        } catch (ex: Exception) {
            throw EAuth2Exception("METADATA_FETCH_FAILED", "Invalid metadata URL", ex)
        }
        if (!"https".equals(uri.scheme, ignoreCase = true) || uri.host.isNullOrBlank() || uri.rawUserInfo != null) {
            throw EAuth2Exception("METADATA_FETCH_FAILED", "Metadata URL must be https without credentials")
        }
        require(maxBytes in 1..(16 shl 20)) { "maxBytes out of range" }
        try {
            TlsTransportPolicies.requirePermitted(policy, uri.host, allowLoopbackForTest)
        } catch (ex: IllegalArgumentException) {
            throw EAuth2Exception("TLS_POLICY_NOT_PERMITTED", ex.message ?: "TLS policy not permitted", ex)
        }
        val client = HttpClient.newBuilder()
            .sslContext(sslContext)
            .sslParameters(TlsTransportPolicies.sslParameters(policy))
            .connectTimeout(timeout)
            .followRedirects(HttpClient.Redirect.NEVER)
            .build()
        val request = HttpRequest.newBuilder(uri)
            .timeout(timeout)
            .header("Accept", "application/samlmetadata+xml, application/xml;q=0.9")
            .GET()
            .build()
        // L7: `timeout` is a hard TOTAL deadline over connect, headers and the whole body; `HttpRequest.timeout`
        // alone stops applying once headers arrive, so a slow-drip server could otherwise hold the fetch open.
        val deadlineNanos = System.nanoTime() + timeout.toNanos()
        val future = client.sendAsync(request, boundedBodyHandler(maxBytes, deadlineNanos))
        val response = try {
            future.get(timeout.toMillis().coerceAtLeast(1L), TimeUnit.MILLISECONDS)
        } catch (ex: TimeoutException) {
            future.cancel(true)
            throw EAuth2Exception("METADATA_FETCH_FAILED", "Metadata fetch exceeded the total deadline of $timeout", ex)
        } catch (ex: InterruptedException) {
            future.cancel(true)
            Thread.currentThread().interrupt()
            throw EAuth2Exception("METADATA_FETCH_FAILED", "Interrupted", ex)
        } catch (ex: CancellationException) {
            throw EAuth2Exception("METADATA_FETCH_FAILED", "Metadata request cancelled", ex)
        } catch (ex: ExecutionException) {
            future.cancel(true)
            val cause = ex.cause ?: ex
            val chain = generateSequence(cause) { it.cause }.take(16).toList()
            chain.firstOrNull { it is MetadataTooLargeException }?.let {
                throw EAuth2Exception("METADATA_TOO_LARGE", "IdP metadata exceeds $maxBytes bytes", it)
            }
            if (chain.any { it is HttpTimeoutException }) {
                throw EAuth2Exception("METADATA_FETCH_FAILED", "Metadata fetch exceeded the total deadline of $timeout", cause)
            }
            throw EAuth2Exception("METADATA_FETCH_FAILED", "Metadata request failed: ${cause.javaClass.simpleName}", cause)
        }
        val session = response.sslSession().orElse(null)
        if (session == null || !TlsTransportPolicies.isNegotiatedAcceptable(policy, session.protocol, session.cipherSuite)) {
            throw EAuth2Exception("TLS_POLICY_VIOLATION", "Negotiated TLS parameters violate $policy")
        }
        if (response.statusCode() != 200) {
            throw EAuth2Exception("METADATA_FETCH_FAILED", "Unexpected HTTP status ${response.statusCode()}")
        }
        return String(response.body(), Charsets.UTF_8)
    }

    /** Fetches, then [parseAndVerify]s. */
    fun load(
        url: String,
        sslContext: SSLContext,
        trustAnchors: Set<TrustAnchor>,
        expectedEntityId: String,
        policy: TlsTransportPolicy = TlsTransportPolicy.TLS_1_3_ONLY,
        now: Instant = Instant.now(),
        expectedSignerIdentity: EAuthMetadataSignerIdentity? = null,
    ): EAuth2IdpMetadata =
        parseAndVerify(
            fetch(url, sslContext, policy), trustAnchors, now, expectedEntityId,
            expectedSignerIdentity = expectedSignerIdentity,
        )

    /**
     * Builds (and by default signs) SP metadata for registration with eAuth 2.0: SAML 2.0
     * `SPSSODescriptor` with signed AuthnRequests, signed assertions wanted, the SP signing
     * certificate, the persistent NameID format and an HTTP-POST AssertionConsumerService.
     */
    fun buildSpMetadata(config: EAuth2Config, validUntil: Instant, sign: Boolean = true): String {
        val doc = EAuth2IdentityProofingAdapter.newHardenedDocumentBuilder().newDocument()
        val root = doc.createElementNS(MD_NS, "md:EntityDescriptor")
        // Explicit namespace declarations so the signed (exc-c14n) form equals the serialized form.
        root.setAttributeNS(EAuth2IdentityProofingAdapter.XMLNS_NS, "xmlns:md", MD_NS)
        root.setAttributeNS(EAuth2IdentityProofingAdapter.XMLNS_NS, "xmlns:ds", EAuth2IdentityProofingAdapter.XMLDSIG_NS)
        val id = "_" + UUID.randomUUID().toString().replace("-", "")
        root.setAttribute("ID", id)
        root.setAttribute("entityID", config.spEntityId)
        root.setAttribute("validUntil", validUntil.toString())
        doc.appendChild(root)
        root.setIdAttribute("ID", true)

        val sp = doc.createElementNS(MD_NS, "md:SPSSODescriptor")
        sp.setAttribute("AuthnRequestsSigned", "true")
        sp.setAttribute("WantAssertionsSigned", "true")
        sp.setAttribute("protocolSupportEnumeration", SAML2_PROTOCOL)

        val keyDescriptor = doc.createElementNS(MD_NS, "md:KeyDescriptor")
        keyDescriptor.setAttribute("use", "signing")
        val keyInfo = doc.createElementNS(EAuth2IdentityProofingAdapter.XMLDSIG_NS, "ds:KeyInfo")
        val x509Data = doc.createElementNS(EAuth2IdentityProofingAdapter.XMLDSIG_NS, "ds:X509Data")
        val x509Cert = doc.createElementNS(EAuth2IdentityProofingAdapter.XMLDSIG_NS, "ds:X509Certificate")
        x509Cert.textContent = Base64.getEncoder().encodeToString(config.spCertificate.encoded)
        x509Data.appendChild(x509Cert)
        keyInfo.appendChild(x509Data)
        keyDescriptor.appendChild(keyInfo)
        sp.appendChild(keyDescriptor)

        val nameIdFormat = doc.createElementNS(MD_NS, "md:NameIDFormat")
        nameIdFormat.textContent = EAuth2IdentityProofingAdapter.NAMEID_FORMAT_PERSISTENT
        sp.appendChild(nameIdFormat)

        val acs = doc.createElementNS(MD_NS, "md:AssertionConsumerService")
        acs.setAttribute("Binding", BINDING_HTTP_POST)
        acs.setAttribute("Location", config.assertionConsumerServiceUrl)
        acs.setAttribute("index", "0")
        acs.setAttribute("isDefault", "true")
        sp.appendChild(acs)
        root.appendChild(sp)

        if (sign) {
            EAuth2IdentityProofingAdapter.signElementEnveloped(root, id, root.firstChild, config.spSigningKey, config.spCertificate)
        }
        return EAuth2IdentityProofingAdapter.serializeXml(doc)
    }

    private fun verifyEnvelopedSignature(root: Element, metadataId: String, candidates: List<X509Certificate>): X509Certificate {
        val allSignatures = root.getElementsByTagNameNS(EAuth2IdentityProofingAdapter.XMLDSIG_NS, "Signature")
        val direct = children(root, EAuth2IdentityProofingAdapter.XMLDSIG_NS, "Signature")
        if (allSignatures.length != 1 || direct.size != 1) {
            throw EAuth2Exception("METADATA_UNSIGNED", "IdP metadata must carry exactly one enveloped ds:Signature")
        }
        val signatureEl = direct.single()
        val factory = XMLSignatureFactory.getInstance("DOM")
        for (candidate in candidates) {
            try {
                EAuth2IdentityProofingAdapter.validatePublicKeyStrength(candidate.publicKey)
            } catch (ignored: IllegalArgumentException) {
                continue
            }
            val context = DOMValidateContext(FixedKeySelector(candidate.publicKey), signatureEl)
            context.setIdAttributeNS(root, null, "ID")
            context.setProperty("org.jcp.xml.dsig.secureValidation", true)
            val signature = try {
                factory.unmarshalXMLSignature(context)
            } catch (ex: Exception) {
                throw EAuth2Exception("METADATA_SIGNATURE_INVALID", "Malformed ds:Signature", ex)
            }
            val signedInfo = signature.signedInfo
            if (signedInfo.canonicalizationMethod.algorithm != CanonicalizationMethod.EXCLUSIVE) {
                throw EAuth2Exception("METADATA_SIGNATURE_INVALID", "Unsupported canonicalization")
            }
            if (signedInfo.signatureMethod.algorithm !in ALLOWED_SIGNATURE_METHODS) {
                throw EAuth2Exception("METADATA_SIGNATURE_INVALID", "Unsupported signature method")
            }
            val references = signedInfo.references.filterIsInstance<Reference>()
            if (references.size != 1 || signedInfo.references.size != 1 || references.single().uri != "#$metadataId") {
                throw EAuth2Exception("METADATA_SIGNATURE_INVALID", "Signature must reference exactly the EntityDescriptor")
            }
            val reference = references.single()
            if (reference.digestMethod.algorithm !in ALLOWED_DIGESTS) {
                throw EAuth2Exception("METADATA_SIGNATURE_INVALID", "Unsupported digest method")
            }
            val transforms = reference.transforms.filterIsInstance<Transform>().map { it.algorithm }
            if (reference.transforms.size != 2 || transforms != listOf(Transform.ENVELOPED, CanonicalizationMethod.EXCLUSIVE)) {
                throw EAuth2Exception("METADATA_SIGNATURE_INVALID", "Signature transforms must be enveloped + exc-c14n")
            }
            val valid = try {
                signature.validate(context)
            } catch (ex: Exception) {
                throw EAuth2Exception("METADATA_SIGNATURE_INVALID", "Signature validation failed", ex)
            }
            if (valid) return candidate
        }
        throw EAuth2Exception("METADATA_SIGNATURE_INVALID", "IdP metadata signature did not verify with any trusted key")
    }

    private class FixedKeySelector(private val key: Key) : KeySelector() {
        override fun select(
            keyInfo: KeyInfo?,
            purpose: KeySelector.Purpose?,
            method: AlgorithmMethod?,
            context: XMLCryptoContext?,
        ): KeySelectorResult = KeySelectorResult { key }
    }

    private fun rejectDuplicateIds(root: Element) {
        val seen = HashSet<String>()
        val all = root.getElementsByTagName("*")
        val elements = listOf(root) + (0 until all.length).map { all.item(it) as Element }
        for (element in elements) {
            val attributes = element.attributes
            for (i in 0 until attributes.length) {
                val attribute = attributes.item(i)
                val name = attribute.localName ?: attribute.nodeName
                if (name in ID_ATTRIBUTE_NAMES && !seen.add(attribute.nodeValue)) {
                    throw EAuth2Exception("METADATA_DUPLICATE_ID", "Duplicate ID attribute value in metadata")
                }
            }
        }
    }

    private fun chainsToAnchor(
        cert: X509Certificate,
        anchors: Set<TrustAnchor>,
        intermediates: List<X509Certificate>,
        now: Instant,
    ): Boolean {
        if (anchors.isEmpty()) return false
        val keyUsage = cert.keyUsage
        if (keyUsage != null && !keyUsage[0]) return false
        return try {
            val selector = X509CertSelector().apply { certificate = cert }
            val params = PKIXBuilderParameters(anchors, selector).apply {
                isRevocationEnabled = false
                date = Date.from(now)
                addCertStore(CertStore.getInstance("Collection", CollectionCertStoreParameters(intermediates + cert)))
            }
            CertPathBuilder.getInstance("PKIX").build(params)
            true
        } catch (ignored: Exception) {
            false
        }
    }

    private fun isValidAt(cert: X509Certificate, now: Instant): Boolean = try {
        cert.checkValidity(Date.from(now))
        true
    } catch (ignored: Exception) {
        false
    }

    private fun x509CertificatesIn(keyDescriptor: Element): List<X509Certificate> {
        val nodes = keyDescriptor.getElementsByTagNameNS(EAuth2IdentityProofingAdapter.XMLDSIG_NS, "X509Certificate")
        val factory = CertificateFactory.getInstance("X.509")
        return (0 until nodes.length).map { index ->
            val text = nodes.item(index).textContent.filterNot { it.isWhitespace() }
            try {
                factory.generateCertificate(ByteArrayInputStream(Base64.getDecoder().decode(text))) as X509Certificate
            } catch (ex: Exception) {
                throw EAuth2Exception("METADATA_INVALID", "Malformed md:KeyDescriptor certificate", ex)
            }
        }
    }

    private fun entityAttributes(root: Element): Map<String, List<String>> {
        val result = LinkedHashMap<String, MutableList<String>>()
        for (extensions in children(root, MD_NS, "Extensions")) {
            for (entityAttributes in children(extensions, MDATTR_NS, "EntityAttributes")) {
                for (attribute in children(entityAttributes, EAuth2IdentityProofingAdapter.SAML_NS, "Attribute")) {
                    val values = children(attribute, EAuth2IdentityProofingAdapter.SAML_NS, "AttributeValue")
                        .map { it.textContent.trim() }
                        .filter { it.isNotEmpty() }
                    result.getOrPut(attribute.getAttribute("Name")) { mutableListOf() }.addAll(values)
                }
            }
        }
        return result
    }

    private fun children(parent: Element, namespaceUri: String, localName: String): List<Element> {
        val nodes = parent.childNodes
        return (0 until nodes.length).mapNotNull { nodes.item(it) as? Element }
            .filter { it.namespaceURI == namespaceUri && it.localName == localName }
    }

    private class MetadataTooLargeException : IOException("IdP metadata body too large")

    /** Collects at most [maxBytes] and fails once the total deadline has passed (checked per received chunk). */
    private fun boundedBodyHandler(maxBytes: Int, deadlineNanos: Long): HttpResponse.BodyHandler<ByteArray> =
        HttpResponse.BodyHandler { responseInfo ->
            val declared = responseInfo.headers().firstValueAsLong("content-length")
            val declaredTooLarge = declared.isPresent && declared.asLong > maxBytes.toLong()
            object : HttpResponse.BodySubscriber<ByteArray> {
                private val out = ByteArrayOutputStream()
                private val result = CompletableFuture<ByteArray>()
                private var subscription: Flow.Subscription? = null
                private var failed = false

                override fun getBody(): CompletionStage<ByteArray> = result

                override fun onSubscribe(sub: Flow.Subscription) {
                    subscription = sub
                    if (declaredTooLarge) {
                        fail(MetadataTooLargeException())
                        return
                    }
                    sub.request(Long.MAX_VALUE)
                }

                override fun onNext(items: List<ByteBuffer>) {
                    if (failed) return
                    if (System.nanoTime() - deadlineNanos > 0) {
                        fail(HttpTimeoutException("metadata body exceeded the total deadline"))
                        return
                    }
                    for (buffer in items) {
                        val remaining = buffer.remaining()
                        if (out.size().toLong() + remaining > maxBytes.toLong()) {
                            fail(MetadataTooLargeException())
                            return
                        }
                        val chunk = ByteArray(remaining)
                        buffer.get(chunk)
                        out.write(chunk)
                    }
                }

                override fun onError(throwable: Throwable) {
                    if (!failed) {
                        failed = true
                        result.completeExceptionally(throwable)
                    }
                }

                override fun onComplete() {
                    if (!failed) result.complete(out.toByteArray())
                }

                private fun fail(failure: Throwable) {
                    failed = true
                    subscription?.cancel()
                    result.completeExceptionally(failure)
                }
            }
        }
}
