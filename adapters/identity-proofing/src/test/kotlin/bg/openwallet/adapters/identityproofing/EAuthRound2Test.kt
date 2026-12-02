package bg.openwallet.adapters.identityproofing

import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsParameters
import com.sun.net.httpserver.HttpsServer
import java.math.BigInteger
import java.net.InetSocketAddress
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.Date
import java.util.HexFormat
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import javax.xml.crypto.AlgorithmMethod
import javax.xml.crypto.KeySelector
import javax.xml.crypto.KeySelectorResult
import javax.xml.crypto.XMLCryptoContext
import javax.xml.crypto.dsig.XMLSignatureFactory
import javax.xml.crypto.dsig.dom.DOMValidateContext
import javax.xml.crypto.dsig.keyinfo.KeyInfo
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.w3c.dom.Document
import org.w3c.dom.Element

/**
 * Round-2 regressions: A-L (status echo, unknown Conditions, replay cap, LNCh), B-C2 (TLS policy),
 * B-H1 (IdP metadata loader with the real eauth-test fixture, persistent NameID, 11 attributes,
 * LoA tokens, SP metadata).
 */
internal fun eAuthRound2Tests(): List<Pair<String, () -> Unit>> = listOf(
    "r2-al-status-message-never-echoed" to ::r2StatusMessageNotEchoed,
    "r2-al-unknown-conditions-rejected" to ::r2UnknownConditionsRejected,
    "r2-al-replay-retention-capped-24h" to ::r2ReplayRetentionCapped,
    "r2-al-lnch-all-zero-rejected" to ::r2LnchAllZeroRejected,
    "r2-bh1-loa-uris-and-tokens" to ::r2LoaUrisAndTokens,
    "r2-bh1-eleven-attributes" to ::r2ElevenAttributes,
    "r2-bh1-authn-request-persistent-requested-attributes" to ::r2AuthnRequestPersistentAndRequestedAttributes,
    "r2-bc2-tls-transport-policy" to ::r2TlsTransportPolicy,
    "r2-bc2-metadata-fetch-honours-tls-policy" to ::r2MetadataFetchHonoursTlsPolicy,
    "r2-bh1-real-eauth-test-metadata-offline" to ::r2RealEAuthTestMetadataOffline,
    "r2-bh1-real-metadata-negatives" to ::r2RealMetadataNegatives,
    "r2-bh1-synthetic-metadata-policy" to ::r2SyntheticMetadataPolicy,
    "r2-bh1-build-sp-metadata" to ::r2BuildSpMetadata,
)

private var r2LastCode: String? = null

private fun r2Check(condition: Boolean, message: () -> String) {
    if (!condition) throw AssertionError("${message()} (last error code: $r2LastCode)")
}

private fun r2Error(block: () -> Unit): EAuth2Exception {
    try {
        block()
    } catch (ex: EAuth2Exception) {
        return ex
    }
    throw AssertionError("expected EAuth2Exception")
}

private fun r2Code(block: () -> Unit): String = r2Error(block).code.also { r2LastCode = it }

private fun r2Iae(block: () -> Unit) {
    try {
        block()
    } catch (ex: IllegalArgumentException) {
        return
    }
    throw AssertionError("expected IllegalArgumentException")
}

internal class CapturingReplayStore : EAuthReplayStore {
    private val delegate = InMemoryEAuthReplayStore()
    var lastExpiry: Instant? = null

    override fun isSeen(kind: EAuthReplayTokenKind, id: String, now: Instant): Boolean = delegate.isSeen(kind, id, now)

    override fun checkAndRecord(
        tokens: Map<EAuthReplayTokenKind, String>,
        expiresAt: Instant,
        now: Instant,
    ): EAuthReplayDecision {
        lastExpiry = expiresAt
        return delegate.checkAndRecord(tokens, expiresAt, now)
    }
}

internal class R2Env(
    val sp: Pair<KeyPair, X509Certificate>,
    val idp: Pair<KeyPair, X509Certificate>,
    val config: EAuth2Config,
    val adapter: EAuth2IdentityProofingAdapter,
)

internal fun r2Env(
    requireLoaHigh: Boolean = true,
    store: EAuthReplayStore = InMemoryEAuthReplayStore(),
    requestedAttributes: List<String> = EAuth2IdentityProofingAdapter.ALL_EAUTH_ATTRIBUTES,
): R2Env {
    val sp = generateSelfSignedKeyAndCert("RSA", "CN=BG Open Wallet SP, C=BG")
    val idp = generateSelfSignedKeyAndCert("RSA", "CN=eAuth 2.0 BG IdP, C=BG")
    val config = EAuth2Config(
        idpSsoUrl = IDP_SSO_URL,
        idpEntityId = IDP_ENTITY_ID,
        spEntityId = SP_ENTITY_ID,
        assertionConsumerServiceUrl = ACS_URL,
        requestedServiceOid = SERVICE_OID,
        requestedProviderOid = PROVIDER_OID,
        spSigningKey = sp.first.private,
        spCertificate = sp.second,
        pinnedIdpCertificates = listOf(idp.second),
        requireLoaHigh = requireLoaHigh,
        requestedAttributes = requestedAttributes,
    )
    return R2Env(sp, idp, config, EAuth2IdentityProofingAdapter(config, store))
}

private fun samlChild(parent: Element, ns: String, local: String): Element {
    val nodes = parent.childNodes
    return (0 until nodes.length).mapNotNull { nodes.item(it) as? Element }
        .first { it.namespaceURI == ns && it.localName == local }
}

/** Re-signs a response produced by [buildSignedSamlResponse] after [mutate] edits its DOM. */
private fun resign(xml: String, idp: Pair<KeyPair, X509Certificate>, mutate: (Document, Element) -> Unit): String {
    val doc = EAuth2IdentityProofingAdapter.parseHardenedXml(xml)
    val response = doc.documentElement
    val signature = samlChild(response, EAuth2IdentityProofingAdapter.XMLDSIG_NS, "Signature")
    response.removeChild(signature)
    val assertion = samlChild(response, EAuth2IdentityProofingAdapter.SAML_NS, "Assertion")
    mutate(doc, assertion)
    response.setIdAttribute("ID", true)
    assertion.setIdAttribute("ID", true)
    EAuth2IdentityProofingAdapter.signElementEnveloped(
        targetElement = response,
        targetId = response.getAttribute("ID"),
        insertBefore = samlChild(response, EAuth2IdentityProofingAdapter.SAMLP_NS, "Status"),
        signingKey = idp.first.private,
        signingCertificate = idp.second,
    )
    return EAuth2IdentityProofingAdapter.serializeXml(doc)
}

internal fun r2Response(env: R2Env, tag: String, loa: String = EAuth2IdentityProofingAdapter.EIDAS_LOA_HIGH, notOnOrAfter: Instant = BASE_NOW.plusSeconds(300)) =
    buildSignedSamlResponse(
        idpKeyPair = env.idp.first,
        idpCert = env.idp.second,
        responseId = "_resp_$tag",
        assertionId = "_assert_$tag",
        inResponseTo = "_req_$tag",
        loa = loa,
        notOnOrAfter = notOnOrAfter,
    )

private fun r2StatusMessageNotEchoed() {
    val env = r2Env()
    val secret = "INTERNAL-TRACE-0xDEADBEEF <script>alert(1)</script>"
    fun withStatus(statusValue: String, tag: String): String {
        val doc = EAuth2IdentityProofingAdapter.parseHardenedXml(
            buildSignedSamlResponse(
                env.idp.first, env.idp.second,
                responseId = "_resp_$tag", assertionId = "_assert_$tag", inResponseTo = "_req_$tag",
                statusCode = statusValue,
            ),
        )
        val status = samlChild(doc.documentElement, EAuth2IdentityProofingAdapter.SAMLP_NS, "Status")
        val message = doc.createElementNS(EAuth2IdentityProofingAdapter.SAMLP_NS, "samlp:StatusMessage")
        message.textContent = secret
        status.appendChild(message)
        return EAuth2IdentityProofingAdapter.serializeXml(doc)
    }
    val responder = r2Error { env.adapter.verifySamlResponse(withStatus("urn:oasis:names:tc:SAML:2.0:status:Responder", "st1"), "_req_st1", BASE_NOW) }
    r2Check(responder.code == "SAML_STATUS_NOT_SUCCESS") { "got ${responder.code}" }
    r2Check(responder.message!!.contains("urn:oasis:names:tc:SAML:2.0:status:Responder")) { "status code should be reported" }
    r2Check(!responder.message!!.contains("DEADBEEF") && !responder.message!!.contains("<script>")) { "StatusMessage echoed" }
    val hostile = r2Error { env.adapter.verifySamlResponse(withStatus("urn:evil:<b>pwn</b>", "st2"), "_req_st2", BASE_NOW) }
    r2Check(hostile.code == "SAML_STATUS_NOT_SUCCESS") { "got ${hostile.code}" }
    r2Check(hostile.message!!.contains("UNRECOGNIZED") && !hostile.message!!.contains("pwn")) { "hostile status value echoed" }
}

private fun r2UnknownConditionsRejected() {
    val env = r2Env()
    val samlNs = EAuth2IdentityProofingAdapter.SAML_NS
    fun withConditions(tag: String, add: (Document, Element) -> Unit): String = resign(r2Response(env, tag), env.idp) { doc, assertion ->
        add(doc, samlChild(assertion, samlNs, "Conditions"))
    }
    val unknownSaml = withConditions("c1") { doc, conditions ->
        conditions.appendChild(doc.createElementNS(samlNs, "saml:Condition"))
    }
    r2Check(r2Code { env.adapter.verifySamlResponse(unknownSaml, "_req_c1", BASE_NOW) } == "UNSUPPORTED_CONDITION") { "saml:Condition accepted" }
    val foreign = withConditions("c2") { doc, conditions ->
        val custom = doc.createElementNS("urn:example:custom", "x:DelegationRestriction")
        custom.setAttributeNS(EAuth2IdentityProofingAdapter.XMLNS_NS, "xmlns:x", "urn:example:custom")
        conditions.appendChild(custom)
    }
    val foreignCode = r2Code { env.adapter.verifySamlResponse(foreign, "_req_c2", BASE_NOW) }
    r2Check(foreignCode == "UNSUPPORTED_CONDITION") { "foreign condition: $foreignCode" }
    val twoOneTimeUse = withConditions("c3") { doc, conditions ->
        conditions.appendChild(doc.createElementNS(samlNs, "saml:OneTimeUse"))
        conditions.appendChild(doc.createElementNS(samlNs, "saml:OneTimeUse"))
    }
    r2Check(r2Code { env.adapter.verifySamlResponse(twoOneTimeUse, "_req_c3", BASE_NOW) } == "UNSUPPORTED_CONDITION") { "duplicate OneTimeUse accepted" }
    val oneTimeUse = withConditions("c4") { doc, conditions ->
        conditions.appendChild(doc.createElementNS(samlNs, "saml:OneTimeUse"))
    }
    env.adapter.verifySamlResponse(oneTimeUse, "_req_c4", BASE_NOW)
}

private fun r2ReplayRetentionCapped() {
    val store = CapturingReplayStore()
    val env = r2Env(store = store)
    val tooLong = r2Response(env, "rt1", notOnOrAfter = BASE_NOW.plus(Duration.ofHours(25)))
    r2Check(r2Code { env.adapter.verifySamlResponse(tooLong, "_req_rt1", BASE_NOW) } == "VALIDITY_WINDOW_TOO_LONG") { "25h window accepted" }
    r2Check(store.lastExpiry == null) { "rejected assertion was recorded" }

    // L9: NotOnOrAfter + clockSkew (60s) must fit inside the 24h cap; exactly at the cap is accepted.
    val nearCapNotOnOrAfter = BASE_NOW.plus(Duration.ofHours(23)).plusSeconds(59 * 60)
    val nearCap = r2Response(env, "rt2", notOnOrAfter = nearCapNotOnOrAfter)
    env.adapter.verifySamlResponse(nearCap, "_req_rt2", BASE_NOW)
    val capped = store.lastExpiry!!
    r2Check(!capped.isAfter(BASE_NOW.plus(EAuth2IdentityProofingAdapter.MAX_REPLAY_RETENTION))) { "replay retention $capped exceeds 24h" }
    r2Check(!capped.isBefore(nearCapNotOnOrAfter.plusSeconds(60))) { "replay entry $capped pruned before the assertion stops being acceptable" }

    val normal = r2Response(env, "rt3")
    env.adapter.verifySamlResponse(normal, "_req_rt3", BASE_NOW)
    r2Check(!store.lastExpiry!!.isBefore(BASE_NOW.plusSeconds(300 + 60))) { "replay entry must outlive the assertion window" }
}

private fun r2LnchAllZeroRejected() {
    r2Check(!BulgarianIdentityValidator.isValidLnch("0000000000")) { "all-zero LNCh accepted" }
    r2Check(BulgarianIdentityValidator.isValidLnch(VALID_LNCH)) { "valid LNCh rejected" }
    val env = r2Env()
    val xml = buildSignedSamlResponse(
        env.idp.first, env.idp.second,
        responseId = "_resp_z", assertionId = "_assert_z", inResponseTo = "_req_z",
        personIdentifier = "PNOBG-0000000000",
    )
    r2Check(runCatching { env.adapter.verifySamlResponse(xml, "_req_z", BASE_NOW) }.isFailure) { "all-zero LNCh identity accepted" }
}

private fun r2LoaUrisAndTokens() {
    val high = r2Env()
    val viaToken = high.adapter.verifySamlResponse(r2Response(high, "l1", loa = "HIGH"), "_req_l1", BASE_NOW)
    r2Check(viaToken.assuranceLevel == EAuthLevelOfAssurance.HIGH) { "HIGH token not mapped" }
    val viaUri = high.adapter.verifySamlResponse(r2Response(high, "l2"), "_req_l2", BASE_NOW)
    r2Check(viaUri.assuranceLevel == EAuthLevelOfAssurance.HIGH) { "eIDAS high URI not mapped" }
    for ((i, loa) in listOf("SUBSTANTIAL", "LOW", "high", "http://eidas.europa.eu/LoA/High", "urn:other").withIndex()) {
        r2Check(r2Code { high.adapter.verifySamlResponse(r2Response(high, "l3$i", loa = loa), "_req_l3$i", BASE_NOW) } == "INSUFFICIENT_LOA") {
            "'$loa' accepted at LoA High"
        }
    }
    val substantial = r2Env(requireLoaHigh = false)
    for ((i, loa) in listOf("SUBSTANTIAL", EAuth2IdentityProofingAdapter.EIDAS_LOA_SUBSTANTIAL, "HIGH").withIndex()) {
        substantial.adapter.verifySamlResponse(r2Response(substantial, "l4$i", loa = loa), "_req_l4$i", BASE_NOW)
    }
    r2Check(r2Code { substantial.adapter.verifySamlResponse(r2Response(substantial, "l5", loa = "LOW"), "_req_l5", BASE_NOW) } == "INSUFFICIENT_LOA") {
        "LOW accepted at LoA Substantial"
    }
    r2Check(EAuthLevelOfAssurance.entries.map { it.token } == listOf("LOW", "SUBSTANTIAL", "HIGH")) { "LoA order" }
}

private fun r2ElevenAttributes() {
    val expected = setOf(
        "urn:egov:bg:eauth:2.0:attributes:personIdentifier",
        "urn:egov:bg:eauth:2.0:attributes:personName",
        "urn:egov:bg:eauth:2.0:attributes:latinName",
        "urn:egov:bg:eauth:2.0:attributes:birthName",
        "urn:egov:bg:eauth:2.0:attributes:dateOfBirth",
        "urn:egov:bg:eauth:2.0:attributes:gender",
        "urn:egov:bg:eauth:2.0:attributes:placeOfBirth",
        "urn:egov:bg:eauth:2.0:attributes:email",
        "urn:egov:bg:eauth:2.0:attributes:phone",
        "urn:egov:bg:eauth:2.0:attributes:X509",
        "urn:egov:bg:eauth:1.0:attributes:canonicalResidenceAddress",
    )
    val all = EAuth2IdentityProofingAdapter.ALL_EAUTH_ATTRIBUTES
    r2Check(all.size == 11 && all.toSet() == expected) { "attribute catalogue mismatch: $all" }

    val env = r2Env()
    val samlNs = EAuth2IdentityProofingAdapter.SAML_NS
    val extra = linkedMapOf(
        EAuth2IdentityProofingAdapter.ATTR_BIRTH_NAME to "ИВАНОВА",
        EAuth2IdentityProofingAdapter.ATTR_GENDER to "Мъж",
        EAuth2IdentityProofingAdapter.ATTR_PLACE_OF_BIRTH to "СОФИЯ",
        EAuth2IdentityProofingAdapter.ATTR_PHONE to "+359888123456",
        EAuth2IdentityProofingAdapter.ATTR_X509 to "MIIBfakeCertificateBase64",
        EAuth2IdentityProofingAdapter.ATTR_CANONICAL_RESIDENCE_ADDRESS to "гр. София, ул. Шипка 1",
    )
    fun withAttributes(tag: String, values: List<Pair<String, String>>): String = resign(r2Response(env, tag), env.idp) { doc, assertion ->
        val statement = samlChild(assertion, samlNs, "AttributeStatement")
        for ((name, value) in values) {
            val attribute = doc.createElementNS(samlNs, "saml:Attribute")
            attribute.setAttribute("Name", name)
            val attributeValue = doc.createElementNS(samlNs, "saml:AttributeValue")
            attributeValue.textContent = value
            attribute.appendChild(attributeValue)
            statement.appendChild(attribute)
        }
    }
    val identity = env.adapter.verifySamlResponse(withAttributes("at1", extra.toList()), "_req_at1", BASE_NOW)
    r2Check(identity.birthName == "ИВАНОВА" && identity.gender == "Мъж" && identity.placeOfBirth == "СОФИЯ") { "birth/gender/place" }
    r2Check(identity.phone == "+359888123456" && identity.x509Certificate == "MIIBfakeCertificateBase64") { "phone/X509" }
    r2Check(identity.canonicalResidenceAddress == "гр. София, ул. Шипка 1") { "canonical residence address" }
    val rendered = identity.toString()
    for (value in extra.values) r2Check(!rendered.contains(value)) { "toString leaks '$value'" }

    val duplicated = withAttributes("at2", listOf(EAuth2IdentityProofingAdapter.ATTR_GENDER to "1", EAuth2IdentityProofingAdapter.ATTR_GENDER to "2"))
    r2Check(r2Code { env.adapter.verifySamlResponse(duplicated, "_req_at2", BASE_NOW) } == "DUPLICATE_ATTRIBUTE") { "duplicate gender accepted" }
}

private fun r2AuthnRequestPersistentAndRequestedAttributes() {
    val env = r2Env()
    val doc = EAuth2IdentityProofingAdapter.parseHardenedXml(env.adapter.buildAuthnRequest("_req_ar1", BASE_NOW))
    val policy = doc.getElementsByTagNameNS(EAuth2IdentityProofingAdapter.SAMLP_NS, "NameIDPolicy").item(0) as Element
    r2Check(policy.getAttribute("Format") == EAuth2IdentityProofingAdapter.NAMEID_FORMAT_PERSISTENT) { "NameIDPolicy not persistent" }
    r2Check(policy.getAttribute("AllowCreate") == "true") { "AllowCreate" }
    val ext = EAuth2IdentityProofingAdapter.EGOVBGA_EXT_NS
    r2Check(doc.getElementsByTagNameNS(ext, "RequestedAttributes").length == 1) { "RequestedAttributes missing" }
    val requested = doc.getElementsByTagNameNS(ext, "RequestedAttribute")
    r2Check(requested.length == 11) { "expected 11 RequestedAttribute, got ${requested.length}" }
    val byName = (0 until requested.length).map { requested.item(it) as Element }.associateBy { it.getAttribute("Name") }
    r2Check(byName.keys == EAuth2IdentityProofingAdapter.ALL_EAUTH_ATTRIBUTES.toSet()) { "requested names" }
    r2Check(byName.getValue(EAuth2IdentityProofingAdapter.ATTR_PERSON_IDENTIFIER).getAttribute("isRequired") == "true") { "personIdentifier required" }
    r2Check(byName.getValue(EAuth2IdentityProofingAdapter.ATTR_PERSON_NAME).getAttribute("isRequired") == "true") { "personName required" }
    r2Check(byName.getValue(EAuth2IdentityProofingAdapter.ATTR_EMAIL).getAttribute("isRequired") == "false") { "email optional" }
    r2Check(byName.values.all { it.getAttribute("NameFormat") == EAuth2IdentityProofingAdapter.ATTRNAME_FORMAT_URI }) { "NameFormat" }

    val narrow = r2Env(requestedAttributes = listOf(EAuth2IdentityProofingAdapter.ATTR_PERSON_IDENTIFIER, EAuth2IdentityProofingAdapter.ATTR_PERSON_NAME))
    val narrowDoc = EAuth2IdentityProofingAdapter.parseHardenedXml(narrow.adapter.buildAuthnRequest("_req_ar2", BASE_NOW))
    r2Check(narrowDoc.getElementsByTagNameNS(ext, "RequestedAttribute").length == 2) { "narrow request" }

    r2Iae { r2Env(requestedAttributes = listOf(EAuth2IdentityProofingAdapter.ATTR_PERSON_NAME)) }
    r2Iae { r2Env(requestedAttributes = listOf(EAuth2IdentityProofingAdapter.ATTR_PERSON_IDENTIFIER, "urn:egov:bg:eauth:2.0:attributes:shoeSize")) }
    r2Iae { r2Env(requestedAttributes = emptyList()) }
    r2Iae { env.config.copy(maxAuthnAge = Duration.ofHours(25)) }
}

private fun r2TlsTransportPolicy() {
    val env = r2Env()
    r2Check(env.config.tlsTransportPolicy == TlsTransportPolicy.TLS_1_3_ONLY) { "default must be TLS 1.3 only" }
    // eauth.egov.bg is allowlisted for TLS 1.2 AEAD.
    env.config.copy(tlsTransportPolicy = TlsTransportPolicy.TLS_1_2_AEAD_OR_1_3)
    env.config.copy(idpSsoUrl = "https://eauth-test.egov.bg/SingleSignOnService", tlsTransportPolicy = TlsTransportPolicy.TLS_1_2_AEAD_OR_1_3)
    r2Iae { env.config.copy(idpSsoUrl = "https://idp.example.bg/sso", tlsTransportPolicy = TlsTransportPolicy.TLS_1_2_AEAD_OR_1_3) }
    r2Iae { env.config.copy(idpSsoUrl = "https://eauth.egov.bg.evil.example/sso", tlsTransportPolicy = TlsTransportPolicy.TLS_1_2_AEAD_OR_1_3) }
    r2Check(TlsTransportPolicies.TLS12_AEAD_ALLOWED_HOSTS == setOf("crc.bg", "eauth.egov.bg", "eauth-test.egov.bg", "regix-service.egov.bg", "regix-service-test.egov.bg")) {
        "allowlist drift"
    }
    val strict = TlsTransportPolicy.TLS_1_3_ONLY
    val relaxed = TlsTransportPolicy.TLS_1_2_AEAD_OR_1_3
    r2Check(TlsTransportPolicies.sslParameters(strict).protocols.toList() == listOf("TLSv1.3")) { "strict protocols" }
    r2Check(TlsTransportPolicies.sslParameters(relaxed).cipherSuites.none { it.contains("CBC") || it.startsWith("TLS_RSA_") }) { "relaxed suites" }
    r2Check(TlsTransportPolicies.isNegotiatedAcceptable(strict, "TLSv1.3", "TLS_AES_128_GCM_SHA256")) { "1.3 strict" }
    r2Check(!TlsTransportPolicies.isNegotiatedAcceptable(strict, "TLSv1.2", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")) { "1.2 strict" }
    r2Check(TlsTransportPolicies.isNegotiatedAcceptable(relaxed, "TLSv1.2", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384")) { "1.2 GCM relaxed" }
    r2Check(!TlsTransportPolicies.isNegotiatedAcceptable(relaxed, "TLSv1.2", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256")) { "1.2 CBC relaxed" }
    r2Check(!TlsTransportPolicies.isNegotiatedAcceptable(relaxed, "TLSv1.2", "TLS_RSA_WITH_AES_128_GCM_SHA256")) { "static RSA relaxed" }
    val ctx = SSLContext.getDefault()
    r2Check(r2Code { EAuth2IdpMetadataLoader.fetch("https://idp.example.bg/md", ctx, relaxed) } == "TLS_POLICY_NOT_PERMITTED") { "relaxed fetch to non-allowlisted host" }
    r2Check(r2Code { EAuth2IdpMetadataLoader.fetch("http://eauth.egov.bg/md", ctx) } == "METADATA_FETCH_FAILED") { "plain http fetch" }
}

internal class LoopbackTls(serverProtocols: Array<String>) : AutoCloseable {
    val clientContext: SSLContext
    private val server: HttpsServer
    @Volatile var body: ByteArray = ByteArray(0)
    @Volatile var status: Int = 200

    /** L7: when > 0 the body is sent chunked, one byte per [dripDelayMillis] (slow-drip server). */
    @Volatile var dripDelayMillis: Long = 0
    @Volatile private var stopped: Boolean = false
    private val executor = java.util.concurrent.Executors.newCachedThreadPool { r -> Thread(r, "loopback-tls").apply { isDaemon = true } }

    init {
        val ecGen = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }
        val caKp = ecGen.generateKeyPair()
        val caName = X500Name("CN=eAuth Metadata Test CA, C=BG")
        fun issue(subject: X500Name, kp: KeyPair, ca: Boolean, serial: Long): X509Certificate {
            val builder = JcaX509v3CertificateBuilder(
                caName, BigInteger.valueOf(serial), Date.from(Instant.now().minusSeconds(3600)),
                Date.from(Instant.now().plus(Duration.ofDays(2))), subject, kp.public,
            )
            builder.addExtension(Extension.basicConstraints, true, BasicConstraints(ca))
            builder.addExtension(Extension.keyUsage, true, KeyUsage(if (ca) KeyUsage.keyCertSign else KeyUsage.digitalSignature))
            if (!ca) {
                builder.addExtension(Extension.subjectAlternativeName, false, GeneralNames(GeneralName(GeneralName.iPAddress, "127.0.0.1")))
            }
            return JcaX509CertificateConverter().getCertificate(builder.build(JcaContentSignerBuilder("SHA256withECDSA").build(caKp.private)))
        }
        val caCert = issue(caName, caKp, true, 1)
        val serverKp = ecGen.generateKeyPair()
        val serverCert = issue(X500Name("CN=127.0.0.1, C=BG"), serverKp, false, 2)
        val password = "changeit".toCharArray()
        val keyStore = KeyStore.getInstance("PKCS12").apply {
            load(null, null)
            setKeyEntry("server", serverKp.private, password, arrayOf(serverCert, caCert))
        }
        val serverContext = SSLContext.getInstance("TLS").apply {
            init(KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(keyStore, password) }.keyManagers, null, null)
        }
        val trustStore = KeyStore.getInstance("PKCS12").apply {
            load(null, null)
            setCertificateEntry("ca", caCert)
        }
        clientContext = SSLContext.getInstance("TLS").apply {
            init(null, TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(trustStore) }.trustManagers, null)
        }
        server = HttpsServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
            httpsConfigurator = object : HttpsConfigurator(serverContext) {
                override fun configure(params: HttpsParameters) {
                    val sslParams = sslContext.defaultSSLParameters
                    sslParams.protocols = serverProtocols
                    params.setSSLParameters(sslParams)
                }
            }
            createContext("/md") { exchange ->
                val payload = body
                val drip = dripDelayMillis
                exchange.responseHeaders.add("Content-Type", "application/samlmetadata+xml")
                if (drip > 0 && payload.isNotEmpty()) {
                    exchange.sendResponseHeaders(status, 0)
                    try {
                        exchange.responseBody.use { out ->
                            for (b in payload) {
                                if (stopped) break
                                out.write(b.toInt())
                                out.flush()
                                Thread.sleep(drip)
                            }
                        }
                    } catch (_: Exception) {
                        // client gave up (expected for the slow-drip test)
                    }
                } else {
                    exchange.sendResponseHeaders(status, if (payload.isEmpty()) -1 else payload.size.toLong())
                    if (payload.isNotEmpty()) exchange.responseBody.use { it.write(payload) }
                }
                exchange.close()
            }
            executor = this@LoopbackTls.executor
            start()
        }
    }

    val url: String get() = "https://127.0.0.1:${server.address.port}/md"

    override fun close() {
        stopped = true
        server.stop(0)
        executor.shutdownNow()
    }
}

private fun r2MetadataFetchHonoursTlsPolicy() {
    val fixture = eAuthTestMetadataFixtureBytes()
    LoopbackTls(arrayOf("TLSv1.3")).use { tls ->
        tls.body = fixture
        val fetched = EAuth2IdpMetadataLoader.fetch(tls.url, tls.clientContext, TlsTransportPolicy.TLS_1_3_ONLY)
        r2Check(fetched.toByteArray(Charsets.UTF_8).contentEquals(fixture)) { "fetched bytes differ" }
        val metadata = EAuth2IdpMetadataLoader.parseAndVerify(fetched, setOf(TrustAnchor(stampItGlobalQualifiedCa(), null)), EAUTH_TEST_FIXTURE_NOW)
        r2Check(metadata.entityId == EAuth2IdpMetadataLoader.EAUTH_TEST_ENTITY_ID) { "entityID after fetch" }
        r2Check(r2Code { EAuth2IdpMetadataLoader.fetch(tls.url, tls.clientContext, maxBytes = 1024) } == "METADATA_TOO_LARGE") { "body bound" }
        tls.status = 302
        tls.body = ByteArray(0)
        r2Check(r2Code { EAuth2IdpMetadataLoader.fetch(tls.url, tls.clientContext) } == "METADATA_FETCH_FAILED") { "redirect followed" }
    }
    LoopbackTls(arrayOf("TLSv1.2")).use { tls ->
        tls.body = fixture
        r2Check(r2Code { EAuth2IdpMetadataLoader.fetch(tls.url, tls.clientContext, TlsTransportPolicy.TLS_1_3_ONLY) } == "METADATA_FETCH_FAILED") {
            "TLS 1.2-only server accepted under TLS_1_3_ONLY"
        }
        r2Check(
            r2Code { EAuth2IdpMetadataLoader.fetch(tls.url, tls.clientContext, TlsTransportPolicy.TLS_1_2_AEAD_OR_1_3) } == "TLS_POLICY_NOT_PERMITTED",
        ) { "loopback must not be implicitly allowlisted" }
        val relaxed = EAuth2IdpMetadataLoader.fetch(tls.url, tls.clientContext, TlsTransportPolicy.TLS_1_2_AEAD_OR_1_3, allowLoopbackForTest = true)
        r2Check(relaxed.length == fixture.size) { "TLS 1.2 ECDHE-GCM fetch under relaxed policy" }
    }
}

internal fun stampItAnchors(): Set<TrustAnchor> = setOf(TrustAnchor(stampItGlobalQualifiedCa(), null))

private fun r2RealEAuthTestMetadataOffline() {
    val sha256 = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(eAuthTestMetadataFixtureBytes()))
    r2Check(sha256 == EAUTH_TEST_FIXTURE_SHA256) { "fixture bytes changed" }
    val ca = stampItGlobalQualifiedCa()
    r2Check(ca.subjectX500Principal.name.contains("CN=StampIT Global Qualified CA")) { "anchor subject ${ca.subjectX500Principal}" }

    val metadata = EAuth2IdpMetadataLoader.parseAndVerify(
        eAuthTestMetadataFixture(),
        stampItAnchors(),
        EAUTH_TEST_FIXTURE_NOW,
        expectedEntityId = EAuth2IdpMetadataLoader.EAUTH_TEST_ENTITY_ID,
    )
    r2Check(metadata.entityId == "https://eauth-test.egov.bg" && metadata.metadataId == "eauth-test.egov.bg") { "entity" }
    r2Check(metadata.validUntil == Instant.parse("2026-12-02T10:10:10.296Z")) { "validUntil" }
    r2Check(metadata.ssoHttpPostUrl == "https://eauth-test.egov.bg/SingleSignOnService") { "SSO ${metadata.ssoHttpPostUrl}" }
    r2Check(metadata.signingCertificates.size == 1) { "signing certs" }
    val signing = metadata.signingCertificates.single()
    r2Check(signing.subjectX500Principal.name == "CN=eauth.egov.bg") { "signing subject ${signing.subjectX500Principal}" }
    r2Check(signing.issuerX500Principal == ca.subjectX500Principal) { "issuer" }
    r2Check(metadata.metadataSigner == signing) { "signer" }
    r2Check(metadata.nameIdFormats == listOf(EAuth2IdentityProofingAdapter.NAMEID_FORMAT_PERSISTENT)) { "NameIDFormat" }
    r2Check(metadata.supportedAttributes.toSet() == EAuth2IdentityProofingAdapter.ALL_EAUTH_ATTRIBUTES.toSet()) { "attributes ${metadata.supportedAttributes}" }
    r2Check(metadata.assuranceLevels == EAuthLevelOfAssurance.entries.toSet()) { "LoA ${metadata.assuranceLevels}" }
    r2Check(metadata.eAuthExtensionVersion == "2.0.0") { "ext version" }

    val sp = generateSelfSignedKeyAndCert("RSA", "CN=BG Open Wallet SP, C=BG")
    val config = metadata.toConfig(
        spEntityId = SP_ENTITY_ID,
        assertionConsumerServiceUrl = ACS_URL,
        requestedServiceOid = SERVICE_OID,
        requestedProviderOid = PROVIDER_OID,
        spSigningKey = sp.first.private,
        spCertificate = sp.second,
        tlsTransportPolicy = TlsTransportPolicy.TLS_1_2_AEAD_OR_1_3,
    )
    r2Check(config.idpEntityId == "https://eauth-test.egov.bg" && config.idpSsoUrl == metadata.ssoHttpPostUrl) { "config endpoints" }
    r2Check(config.pinnedIdpCertificates == listOf(signing)) { "config pins" }
    r2Check(config.requestedAttributes.size == 11) { "config attributes" }
}

private fun r2RealMetadataNegatives() {
    val xml = eAuthTestMetadataFixture()
    val anchors = stampItAnchors()
    val now = EAUTH_TEST_FIXTURE_NOW
    r2Check(r2Code { EAuth2IdpMetadataLoader.parseAndVerify(xml, anchors, Instant.parse("2026-12-02T10:10:10.296Z")) } == "METADATA_EXPIRED") { "expired" }
    r2Check(r2Code { EAuth2IdpMetadataLoader.parseAndVerify(xml, anchors, now, EAuth2IdpMetadataLoader.EAUTH_PROD_ENTITY_ID) } == "METADATA_ENTITY_MISMATCH") { "entity" }
    // Before the signing certificate's notBefore it cannot chain.
    r2Check(r2Code { EAuth2IdpMetadataLoader.parseAndVerify(xml, anchors, Instant.parse("2026-10-30T00:00:00Z")) } == "METADATA_SIGNER_UNTRUSTED") { "not yet valid signer" }
    val rogueCa = generateSelfSignedKeyAndCert("RSA", "CN=StampIT Global Qualified CA, O=Information Services JSC, C=BG").second
    r2Check(r2Code { EAuth2IdpMetadataLoader.parseAndVerify(xml, setOf(TrustAnchor(rogueCa, null)), now) } == "METADATA_SIGNER_UNTRUSTED") { "rogue anchor" }
    r2Check(r2Code { EAuth2IdpMetadataLoader.parseAndVerify(xml, emptySet(), now) } == "METADATA_NO_TRUST") { "no trust" }

    val tamperedSso = xml.replace("https://eauth-test.egov.bg/SingleSignOnService", "https://eauth-test.egov.bg.evil.example/SingleSignOnService")
    r2Check(tamperedSso != xml) { "tamper target missing" }
    r2Check(r2Code { EAuth2IdpMetadataLoader.parseAndVerify(tamperedSso, anchors, now) } == "METADATA_SIGNATURE_INVALID") { "tampered SSO" }
    val tamperedLoa = xml.replace(">LOW<", ">NONE<")
    r2Check(r2Code { EAuth2IdpMetadataLoader.parseAndVerify(tamperedLoa, anchors, now) } == "METADATA_SIGNATURE_INVALID") { "tampered LoA" }
    val tamperedValidUntil = xml.replace("validUntil=\"2026-12-02T10:10:10.296Z\"", "validUntil=\"2036-12-02T10:10:10.296Z\"")
    r2Check(r2Code { EAuth2IdpMetadataLoader.parseAndVerify(tamperedValidUntil, anchors, now) } == "METADATA_SIGNATURE_INVALID") { "extended validUntil" }

    val signatureStart = xml.indexOf("<ds:Signature")
    val signatureEnd = xml.indexOf("</ds:Signature>") + "</ds:Signature>".length
    val unsigned = xml.removeRange(signatureStart, signatureEnd)
    r2Check(r2Code { EAuth2IdpMetadataLoader.parseAndVerify(unsigned, anchors, now) } == "METADATA_UNSIGNED") { "unsigned" }
    val duplicateId = xml.replace("<md:Organization>", "<md:Organization ID=\"eauth-test.egov.bg\">")
    r2Check(r2Code { EAuth2IdpMetadataLoader.parseAndVerify(duplicateId, anchors, now) } == "METADATA_DUPLICATE_ID") { "duplicate ID" }
    val doctype = xml.replaceFirst("<md:EntityDescriptor", "<!DOCTYPE x [<!ENTITY e SYSTEM \"file:///etc/passwd\">]><md:EntityDescriptor")
    r2Check(r2Code { EAuth2IdpMetadataLoader.parseAndVerify(doctype, anchors, now) } == "XML_PARSE_ERROR") { "doctype" }
}

private class SyntheticIdp {
    val signer: Pair<KeyPair, X509Certificate> = generateSelfSignedKeyAndCert(
        "RSA", "CN=eauth.egov.bg, C=BG",
        notBefore = EAUTH_TEST_FIXTURE_NOW.minus(Duration.ofDays(1)),
        notAfter = EAUTH_TEST_FIXTURE_NOW.plus(Duration.ofDays(30)),
    )

    fun metadata(
        nameIdFormat: String = EAuth2IdentityProofingAdapter.NAMEID_FORMAT_PERSISTENT,
        ssoLocations: List<String> = listOf("https://eauth.egov.bg/SingleSignOnService"),
        assurance: List<String> = listOf("LOW", "SUBSTANTIAL", "HIGH"),
        signWith: Pair<KeyPair, X509Certificate> = signer,
    ): String {
        val md = EAuth2IdpMetadataLoader.MD_NS
        val saml = EAuth2IdentityProofingAdapter.SAML_NS
        val certB64 = Base64.getEncoder().encodeToString(signer.second.encoded)
        val sso = ssoLocations.joinToString("") {
            "<md:SingleSignOnService Binding=\"${EAuth2IdpMetadataLoader.BINDING_HTTP_POST}\" Location=\"$it\"/>"
        }
        val loa = assurance.joinToString("") { "<saml2:AttributeValue>$it</saml2:AttributeValue>" }
        val citizen = EAuth2IdentityProofingAdapter.ALL_EAUTH_ATTRIBUTES.joinToString("") { "<saml2:AttributeValue>$it</saml2:AttributeValue>" }
        val xml = "<md:EntityDescriptor xmlns:md=\"$md\" ID=\"synthetic-idp\" entityID=\"https://eauth.egov.bg\" " +
            "validUntil=\"2026-12-03T00:00:00Z\"><md:Extensions><mdattr:EntityAttributes xmlns:mdattr=\"${EAuth2IdpMetadataLoader.MDATTR_NS}\" " +
            "xmlns:saml2=\"$saml\"><saml2:Attribute Name=\"${EAuth2IdpMetadataLoader.ENTITY_ATTR_CITIZEN}\">$citizen</saml2:Attribute>" +
            "<saml2:Attribute Name=\"${EAuth2IdpMetadataLoader.ENTITY_ATTR_ASSURANCE}\">$loa</saml2:Attribute></mdattr:EntityAttributes>" +
            "</md:Extensions><md:IDPSSODescriptor protocolSupportEnumeration=\"${EAuth2IdpMetadataLoader.SAML2_PROTOCOL}\">" +
            "<md:KeyDescriptor use=\"signing\"><ds:KeyInfo xmlns:ds=\"${EAuth2IdentityProofingAdapter.XMLDSIG_NS}\"><ds:X509Data>" +
            "<ds:X509Certificate>$certB64</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>" +
            "<md:NameIDFormat>$nameIdFormat</md:NameIDFormat>$sso</md:IDPSSODescriptor></md:EntityDescriptor>"
        val doc = EAuth2IdentityProofingAdapter.parseHardenedXml(xml)
        val root = doc.documentElement
        root.setIdAttribute("ID", true)
        EAuth2IdentityProofingAdapter.signElementEnveloped(root, "synthetic-idp", root.firstChild, signWith.first.private, signWith.second)
        return EAuth2IdentityProofingAdapter.serializeXml(doc)
    }
}

private fun r2SyntheticMetadataPolicy() {
    val idp = SyntheticIdp()
    val pins = listOf(idp.signer.second)
    val now = EAUTH_TEST_FIXTURE_NOW
    fun load(xml: String, pinned: List<X509Certificate> = pins) =
        EAuth2IdpMetadataLoader.parseAndVerify(xml, emptySet(), now, EAuth2IdpMetadataLoader.EAUTH_PROD_ENTITY_ID, pinnedMetadataSigners = pinned)
    val ok = load(idp.metadata())
    r2Check(ok.signingCertificates == pins && ok.ssoHttpPostUrl == "https://eauth.egov.bg/SingleSignOnService") { "pinned synthetic load" }
    r2Check(r2Code { load(idp.metadata(nameIdFormat = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified")) } == "METADATA_NAMEID_UNSUPPORTED") { "no persistent" }
    r2Check(
        r2Code { load(idp.metadata(ssoLocations = listOf("https://eauth.egov.bg/a", "https://eauth.egov.bg/b"))) } == "METADATA_INVALID",
    ) { "two POST SSO" }
    r2Check(r2Code { load(idp.metadata(ssoLocations = listOf("http://eauth.egov.bg/sso"))) } == "METADATA_INVALID") { "http SSO" }
    r2Check(r2Code { load(idp.metadata(ssoLocations = emptyList())) } == "METADATA_INVALID") { "no SSO" }
    val other = generateSelfSignedKeyAndCert("RSA", "CN=other, C=BG", notBefore = now.minusSeconds(60), notAfter = now.plusSeconds(3600))
    r2Check(r2Code { load(idp.metadata(signWith = other)) } == "METADATA_SIGNATURE_INVALID") { "foreign signer" }
    r2Check(r2Code { load(idp.metadata(), pinned = listOf(other.second)) } == "METADATA_SIGNATURE_INVALID") { "wrong pin" }

    val lowOnly = load(idp.metadata(assurance = listOf("LOW")))
    val sp = generateSelfSignedKeyAndCert("RSA", "CN=BG Open Wallet SP, C=BG")
    r2Check(
        r2Code {
            lowOnly.toConfig(SP_ENTITY_ID, ACS_URL, SERVICE_OID, PROVIDER_OID, sp.first.private, sp.second)
        } == "METADATA_LOA_UNSUPPORTED",
    ) { "LoA High config from LOW-only metadata" }
}

private fun r2BuildSpMetadata() {
    val env = r2Env()
    val validUntil = BASE_NOW.plus(Duration.ofDays(30))
    val xml = EAuth2IdpMetadataLoader.buildSpMetadata(env.config, validUntil)
    val doc = EAuth2IdentityProofingAdapter.parseHardenedXml(xml)
    val root = doc.documentElement
    r2Check(root.localName == "EntityDescriptor" && root.namespaceURI == EAuth2IdpMetadataLoader.MD_NS) { "root" }
    r2Check(root.getAttribute("entityID") == SP_ENTITY_ID && root.getAttribute("validUntil") == validUntil.toString()) { "entity attrs" }
    val firstChild = (0 until root.childNodes.length).mapNotNull { root.childNodes.item(it) as? Element }.first()
    r2Check(firstChild.localName == "Signature") { "signature must be the first child" }
    root.setIdAttribute("ID", true)
    val selector = object : KeySelector() {
        override fun select(keyInfo: KeyInfo?, purpose: Purpose?, method: AlgorithmMethod?, context: XMLCryptoContext?): KeySelectorResult =
            KeySelectorResult { env.sp.second.publicKey }
    }
    val context = DOMValidateContext(selector, firstChild)
    context.setProperty("org.jcp.xml.dsig.secureValidation", true)
    r2Check(XMLSignatureFactory.getInstance("DOM").unmarshalXMLSignature(context).validate(context)) { "SP metadata signature" }

    val md = EAuth2IdpMetadataLoader.MD_NS
    val sp = doc.getElementsByTagNameNS(md, "SPSSODescriptor").item(0) as Element
    r2Check(sp.getAttribute("AuthnRequestsSigned") == "true" && sp.getAttribute("WantAssertionsSigned") == "true") { "signing flags" }
    val acs = doc.getElementsByTagNameNS(md, "AssertionConsumerService").item(0) as Element
    r2Check(acs.getAttribute("Location") == ACS_URL && acs.getAttribute("Binding") == EAuth2IdpMetadataLoader.BINDING_HTTP_POST) { "ACS" }
    r2Check(doc.getElementsByTagNameNS(md, "NameIDFormat").item(0).textContent == EAuth2IdentityProofingAdapter.NAMEID_FORMAT_PERSISTENT) { "NameIDFormat" }
    val kdCert = (doc.getElementsByTagNameNS(md, "KeyDescriptor").item(0) as Element)
        .getElementsByTagNameNS(EAuth2IdentityProofingAdapter.XMLDSIG_NS, "X509Certificate").item(0).textContent
    r2Check(Base64.getDecoder().decode(kdCert).contentEquals(env.sp.second.encoded)) { "KeyDescriptor certificate" }

    val unsigned = EAuth2IdentityProofingAdapter.parseHardenedXml(EAuth2IdpMetadataLoader.buildSpMetadata(env.config, validUntil, sign = false))
    r2Check(unsigned.getElementsByTagNameNS(EAuth2IdentityProofingAdapter.XMLDSIG_NS, "Signature").length == 0) { "unsigned SP metadata" }
}
