package bg.openwallet.adapters.identityproofing

import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.time.Duration
import java.time.Instant
import java.time.LocalDate
import java.time.format.DateTimeFormatter
import java.util.Date
import javax.xml.crypto.AlgorithmMethod
import javax.xml.crypto.KeySelector
import javax.xml.crypto.KeySelectorResult
import javax.xml.crypto.XMLCryptoContext
import javax.xml.crypto.dsig.XMLSignatureFactory
import javax.xml.crypto.dsig.dom.DOMValidateContext
import javax.xml.crypto.dsig.keyinfo.KeyInfo
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.w3c.dom.Element

private val BASE_NOW: Instant = Instant.parse("2026-08-15T10:00:00Z")
private const val VALID_EGN = "8506151239"
private const val VALID_LNCH = "1099000012"
private const val INVALID_BG_ID = "8506151238"

private const val IDP_SSO_URL = "https://eauth.egov.bg/eauth/saml2/sso"
private const val IDP_ENTITY_ID = "https://eauth.egov.bg/idp"
private const val SP_ENTITY_ID = "https://wallet.bg-open-wallet.egov.bg/sp"
private const val ACS_URL = "https://wallet.bg-open-wallet.egov.bg/eauth/acs"
private const val SERVICE_OID = "2.16.100.1.1.1.1.13.1.1.2"
private const val PROVIDER_OID = "2.16.100.1.1.1.1.13"

private fun assertTrue(condition: Boolean, message: () -> String = { "assertion failed" }) {
    if (!condition) throw AssertionError(message())
}

private fun assertEquals(expected: Any?, actual: Any?) {
    assertTrue(expected == actual) { "expected <$expected>, got <$actual>" }
}

private inline fun <reified T : Throwable> assertThrows(
    crossinline block: () -> Unit,
): T {
    try {
        block()
    } catch (ex: Throwable) {
        if (ex is T) return ex
        throw AssertionError("Expected ${T::class.java.simpleName}, got ${ex::class.java.simpleName}: ${ex.message}", ex)
    }
    throw AssertionError("Expected ${T::class.java.simpleName} to be thrown, but nothing was thrown")
}

private fun generateSelfSignedKeyAndCert(
    algorithm: String,
    subjectDn: String,
    notBefore: Instant = BASE_NOW.minus(Duration.ofDays(1)),
    notAfter: Instant = BASE_NOW.plus(Duration.ofDays(365)),
): Pair<KeyPair, X509Certificate> {
    val keyPair = when (algorithm) {
        "RSA" -> KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        "EC" -> KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        else -> error("Unsupported test key algorithm: $algorithm")
    }
    val sigAlg = if (algorithm == "RSA") "SHA256withRSA" else "SHA256withECDSA"
    val dn = X500Name(subjectDn)
    val builder = JcaX509v3CertificateBuilder(
        dn,
        BigInteger.valueOf(System.nanoTime()),
        Date.from(notBefore),
        Date.from(notAfter),
        dn,
        keyPair.public,
    )
    val signer = JcaContentSignerBuilder(sigAlg).build(keyPair.private)
    val cert = JcaX509CertificateConverter().getCertificate(builder.build(signer))
    return keyPair to cert
}

private fun buildSignedSamlResponse(
    idpKeyPair: KeyPair,
    idpCert: X509Certificate,
    responseId: String = "_resp_001",
    assertionId: String = "_assert_001",
    inResponseTo: String = "_req_001",
    issuer: String = IDP_ENTITY_ID,
    destination: String = ACS_URL,
    audience: String = SP_ENTITY_ID,
    statusCode: String = EAuth2IdentityProofingAdapter.SAML_STATUS_SUCCESS,
    loa: String = EAuth2IdentityProofingAdapter.EIDAS_LOA_HIGH,
    notBefore: Instant = BASE_NOW.minusSeconds(30),
    notOnOrAfter: Instant = BASE_NOW.plusSeconds(300),
    authnInstant: Instant = BASE_NOW.minusSeconds(5),
    personIdentifier: String = "PNOBG-$VALID_EGN",
    personName: String = "ИВАН ГЕОРГИЕВ ПЕТРОВ",
    latinName: String = "IVAN GEORGIEV PETROV",
    dateOfBirth: String = "1985-06-15",
    email: String = "ivan.petrov@example.bg",
    signAssertionInsteadOfResponse: Boolean = false,
): String {
    val doc = EAuth2IdentityProofingAdapter.newHardenedDocumentBuilder().newDocument()
    val samlpNs = EAuth2IdentityProofingAdapter.SAMLP_NS
    val samlNs = EAuth2IdentityProofingAdapter.SAML_NS
    val xmlnsNs = EAuth2IdentityProofingAdapter.XMLNS_NS

    val response = doc.createElementNS(samlpNs, "samlp:Response")
    response.setAttributeNS(xmlnsNs, "xmlns:samlp", samlpNs)
    response.setAttributeNS(xmlnsNs, "xmlns:saml", samlNs)
    response.setAttribute("ID", responseId)
    response.setAttribute("Version", "2.0")
    response.setAttribute("IssueInstant", DateTimeFormatter.ISO_INSTANT.format(BASE_NOW))
    response.setAttribute("Destination", destination)
    response.setAttribute("InResponseTo", inResponseTo)
    response.setIdAttribute("ID", true)
    doc.appendChild(response)

    val respIssuer = doc.createElementNS(samlNs, "saml:Issuer")
    respIssuer.textContent = issuer
    response.appendChild(respIssuer)

    val status = doc.createElementNS(samlpNs, "samlp:Status")
    val sc = doc.createElementNS(samlpNs, "samlp:StatusCode")
    sc.setAttribute("Value", statusCode)
    status.appendChild(sc)
    response.appendChild(status)

    val assertion = doc.createElementNS(samlNs, "saml:Assertion")
    assertion.setAttribute("ID", assertionId)
    assertion.setAttribute("Version", "2.0")
    assertion.setAttribute("IssueInstant", DateTimeFormatter.ISO_INSTANT.format(BASE_NOW))
    assertion.setIdAttribute("ID", true)
    response.appendChild(assertion)

    val assertIssuer = doc.createElementNS(samlNs, "saml:Issuer")
    assertIssuer.textContent = issuer
    assertion.appendChild(assertIssuer)

    val subject = doc.createElementNS(samlNs, "saml:Subject")
    val nameId = doc.createElementNS(samlNs, "saml:NameID")
    nameId.textContent = personIdentifier
    subject.appendChild(nameId)
    val subjectConf = doc.createElementNS(samlNs, "saml:SubjectConfirmation")
    subjectConf.setAttribute("Method", "urn:oasis:names:tc:SAML:2.0:cm:bearer")
    val subjectConfData = doc.createElementNS(samlNs, "saml:SubjectConfirmationData")
    subjectConfData.setAttribute("InResponseTo", inResponseTo)
    subjectConfData.setAttribute("Recipient", destination)
    subjectConfData.setAttribute("NotOnOrAfter", DateTimeFormatter.ISO_INSTANT.format(notOnOrAfter))
    subjectConf.appendChild(subjectConfData)
    subject.appendChild(subjectConf)
    assertion.appendChild(subject)

    val conditions = doc.createElementNS(samlNs, "saml:Conditions")
    conditions.setAttribute("NotBefore", DateTimeFormatter.ISO_INSTANT.format(notBefore))
    conditions.setAttribute("NotOnOrAfter", DateTimeFormatter.ISO_INSTANT.format(notOnOrAfter))
    val audRestriction = doc.createElementNS(samlNs, "saml:AudienceRestriction")
    val audEl = doc.createElementNS(samlNs, "saml:Audience")
    audEl.textContent = audience
    audRestriction.appendChild(audEl)
    conditions.appendChild(audRestriction)
    assertion.appendChild(conditions)

    val authnStatement = doc.createElementNS(samlNs, "saml:AuthnStatement")
    authnStatement.setAttribute("AuthnInstant", DateTimeFormatter.ISO_INSTANT.format(authnInstant))
    val authnContext = doc.createElementNS(samlNs, "saml:AuthnContext")
    val classRef = doc.createElementNS(samlNs, "saml:AuthnContextClassRef")
    classRef.textContent = loa
    authnContext.appendChild(classRef)
    authnStatement.appendChild(authnContext)
    assertion.appendChild(authnStatement)

    val attrStatement = doc.createElementNS(samlNs, "saml:AttributeStatement")
    fun addAttr(name: String, value: String) {
        val attr = doc.createElementNS(samlNs, "saml:Attribute")
        attr.setAttribute("Name", name)
        val attrVal = doc.createElementNS(samlNs, "saml:AttributeValue")
        attrVal.textContent = value
        attr.appendChild(attrVal)
        attrStatement.appendChild(attr)
    }
    addAttr(EAuth2IdentityProofingAdapter.ATTR_PERSON_IDENTIFIER, personIdentifier)
    addAttr(EAuth2IdentityProofingAdapter.ATTR_PERSON_NAME, personName)
    addAttr(EAuth2IdentityProofingAdapter.ATTR_LATIN_NAME, latinName)
    addAttr(EAuth2IdentityProofingAdapter.ATTR_DATE_OF_BIRTH, dateOfBirth)
    addAttr(EAuth2IdentityProofingAdapter.ATTR_EMAIL, email)
    assertion.appendChild(attrStatement)

    if (signAssertionInsteadOfResponse) {
        EAuth2IdentityProofingAdapter.signElementEnveloped(
            targetElement = assertion,
            targetId = assertionId,
            insertBefore = subject,
            signingKey = idpKeyPair.private,
            signingCertificate = idpCert,
        )
    } else {
        EAuth2IdentityProofingAdapter.signElementEnveloped(
            targetElement = response,
            targetId = responseId,
            insertBefore = status,
            signingKey = idpKeyPair.private,
            signingCertificate = idpCert,
        )
    }

    return EAuth2IdentityProofingAdapter.serializeXml(doc)
}

private fun verifyAuthnRequestSpSignature(authnRequestXml: String, expectedSpCert: X509Certificate): Element {
    val doc = EAuth2IdentityProofingAdapter.parseHardenedXml(authnRequestXml)
    val root = doc.documentElement
    assertEquals(EAuth2IdentityProofingAdapter.SAMLP_NS, root.namespaceURI)
    assertEquals("AuthnRequest", root.localName)
    root.setIdAttribute("ID", true)
    val sigNodes = root.getElementsByTagNameNS(EAuth2IdentityProofingAdapter.XMLDSIG_NS, "Signature")
    assertEquals(1, sigNodes.length)
    val selector = object : KeySelector() {
        override fun select(
            keyInfo: KeyInfo?,
            purpose: Purpose,
            method: AlgorithmMethod,
            context: XMLCryptoContext,
        ): KeySelectorResult = KeySelectorResult { expectedSpCert.publicKey }
    }
    val validateContext = DOMValidateContext(selector, sigNodes.item(0))
    val factory = XMLSignatureFactory.getInstance("DOM")
    val signature = factory.unmarshalXMLSignature(validateContext)
    assertTrue(signature.validate(validateContext)) { "SP AuthnRequest XMLDSig signature must validate" }
    return root
}

private fun newAdapter(
    spAlgorithm: String = "RSA",
    idpAlgorithm: String = "RSA",
): Triple<EAuth2IdentityProofingAdapter, Pair<KeyPair, X509Certificate>, Pair<KeyPair, X509Certificate>> {
    val sp = generateSelfSignedKeyAndCert(spAlgorithm, "CN=BG Open Wallet SP, C=BG")
    val idp = generateSelfSignedKeyAndCert(idpAlgorithm, "CN=eAuth 2.0 BG IdP, C=BG")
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
        clockSkew = Duration.ofSeconds(60),
        requireLoaHigh = true,
    )
    return Triple(EAuth2IdentityProofingAdapter(config), sp, idp)
}

private fun testFullRoundTripRsaAndEcdsa() {
    for (alg in listOf("RSA", "EC")) {
        val (adapter, sp, idp) = newAdapter(spAlgorithm = alg, idpAlgorithm = alg)
        val reqId = "_bgow_req_${alg.lowercase()}_01"
        val authnRequestXml = adapter.buildAuthnRequest(reqId, BASE_NOW)
        val root = verifyAuthnRequestSpSignature(authnRequestXml, sp.second)
        assertEquals(reqId, root.getAttribute("ID"))
        assertEquals(IDP_SSO_URL, root.getAttribute("Destination"))
        assertTrue(authnRequestXml.contains(SERVICE_OID))
        assertTrue(authnRequestXml.contains(PROVIDER_OID))
        assertTrue(authnRequestXml.contains(EAuth2IdentityProofingAdapter.EIDAS_LOA_HIGH))

        val responseXml = buildSignedSamlResponse(
            idpKeyPair = idp.first,
            idpCert = idp.second,
            responseId = "_resp_${alg.lowercase()}_01",
            assertionId = "_assert_${alg.lowercase()}_01",
            inResponseTo = reqId,
            signAssertionInsteadOfResponse = (alg == "EC"),
        )
        val verified = adapter.verifySamlResponse(responseXml, reqId, BASE_NOW)
        assertEquals(reqId, verified.inResponseTo)
        assertEquals(IDP_ENTITY_ID, verified.issuer)
        assertEquals(EAuth2IdentityProofingAdapter.EIDAS_LOA_HIGH, verified.levelOfAssurance)
        assertEquals(BulgarianPersonIdentifierType.EGN, verified.identifierType)
        assertEquals(VALID_EGN, verified.nationalIdentifier)
        assertEquals("ИВАН ГЕОРГИЕВ ПЕТРОВ", verified.personName)
        assertEquals("IVAN GEORGIEV PETROV", verified.latinName)
        assertEquals(LocalDate.of(1985, 6, 15), verified.dateOfBirth)
        assertEquals("ivan.petrov@example.bg", verified.email)
    }
}

private fun testValidLnchAcceptedAndInvalidBgChecksumRejected() {
    val (adapter, _, idp) = newAdapter()
    val lnchResponse = buildSignedSamlResponse(
        idpKeyPair = idp.first,
        idpCert = idp.second,
        responseId = "_resp_lnch",
        assertionId = "_assert_lnch",
        inResponseTo = "_req_lnch",
        personIdentifier = "PNOBG-$VALID_LNCH",
    )
    val verified = adapter.verifySamlResponse(lnchResponse, "_req_lnch", BASE_NOW)
    assertEquals(BulgarianPersonIdentifierType.LNCH, verified.identifierType)
    assertEquals(VALID_LNCH, verified.nationalIdentifier)

    val badIdResponse = buildSignedSamlResponse(
        idpKeyPair = idp.first,
        idpCert = idp.second,
        responseId = "_resp_bad_egn",
        assertionId = "_assert_bad_egn",
        inResponseTo = "_req_bad_egn",
        personIdentifier = "PNOBG-$INVALID_BG_ID",
    )
    val err = assertThrows<EAuth2Exception> {
        adapter.verifySamlResponse(badIdResponse, "_req_bad_egn", BASE_NOW)
    }
    assertEquals("INVALID_BG_IDENTIFIER_CHECKSUM", err.code)
}

private fun testTamperedXmlAttributeRejected() {
    val (adapter, _, idp) = newAdapter()
    val validXml = buildSignedSamlResponse(
        idpKeyPair = idp.first,
        idpCert = idp.second,
        inResponseTo = "_req_tamper",
    )
    val tamperedXml = validXml.replace("ИВАН ГЕОРГИЕВ ПЕТРОВ", "ПЕТЪР ИВАНОВ ГЕОРГИЕВ")
    assertTrue(tamperedXml != validXml)
    val err = assertThrows<EAuth2Exception> {
        adapter.verifySamlResponse(tamperedXml, "_req_tamper", BASE_NOW)
    }
    assertEquals("SIGNATURE_VERIFICATION_FAILED", err.code)
}

private fun testUntrustedIdpKeyRejectedDespiteEmbeddedKeyInfo() {
    val (adapter, _, _) = newAdapter()
    val rogueIdp = generateSelfSignedKeyAndCert("RSA", "CN=Rogue IdP, C=BG")
    val rogueXml = buildSignedSamlResponse(
        idpKeyPair = rogueIdp.first,
        idpCert = rogueIdp.second,
        inResponseTo = "_req_rogue",
    )
    val err = assertThrows<EAuth2Exception> {
        adapter.verifySamlResponse(rogueXml, "_req_rogue", BASE_NOW)
    }
    assertEquals("SIGNATURE_VERIFICATION_FAILED", err.code)
}

private fun testLoaDowngradeRejected() {
    val (adapter, _, idp) = newAdapter()
    for (downgradedLoa in listOf(
        EAuth2IdentityProofingAdapter.EIDAS_LOA_SUBSTANTIAL,
        EAuth2IdentityProofingAdapter.EIDAS_LOA_LOW,
    )) {
        val xml = buildSignedSamlResponse(
            idpKeyPair = idp.first,
            idpCert = idp.second,
            responseId = "_resp_${downgradedLoa.substringAfterLast('/')}",
            assertionId = "_assert_${downgradedLoa.substringAfterLast('/')}",
            inResponseTo = "_req_${downgradedLoa.substringAfterLast('/')}",
            loa = downgradedLoa,
        )
        val err = assertThrows<EAuth2Exception> {
            adapter.verifySamlResponse(xml, "_req_${downgradedLoa.substringAfterLast('/')}", BASE_NOW)
        }
        assertEquals("INSUFFICIENT_LOA", err.code)
    }
}

private fun testExpiredAndFutureConditionsRejected() {
    val (adapter, _, idp) = newAdapter()
    val expiredXml = buildSignedSamlResponse(
        idpKeyPair = idp.first,
        idpCert = idp.second,
        responseId = "_resp_exp",
        assertionId = "_assert_exp",
        inResponseTo = "_req_exp",
        notBefore = BASE_NOW.minusSeconds(600),
        notOnOrAfter = BASE_NOW.minusSeconds(120),
    )
    val expErr = assertThrows<EAuth2Exception> {
        adapter.verifySamlResponse(expiredXml, "_req_exp", BASE_NOW)
    }
    assertTrue(expErr.code == "SUBJECT_CONFIRMATION_EXPIRED" || expErr.code == "ASSERTION_EXPIRED")

    val futureXml = buildSignedSamlResponse(
        idpKeyPair = idp.first,
        idpCert = idp.second,
        responseId = "_resp_fut",
        assertionId = "_assert_fut",
        inResponseTo = "_req_fut",
        notBefore = BASE_NOW.plusSeconds(300),
        notOnOrAfter = BASE_NOW.plusSeconds(600),
    )
    val futErr = assertThrows<EAuth2Exception> {
        adapter.verifySamlResponse(futureXml, "_req_fut", BASE_NOW)
    }
    assertEquals("ASSERTION_NOT_YET_VALID", futErr.code)
}

private fun testWrongAudienceRejected() {
    val (adapter, _, idp) = newAdapter()
    val wrongAudXml = buildSignedSamlResponse(
        idpKeyPair = idp.first,
        idpCert = idp.second,
        inResponseTo = "_req_aud",
        audience = "https://other-sp.example.bg/sp",
    )
    val err = assertThrows<EAuth2Exception> {
        adapter.verifySamlResponse(wrongAudXml, "_req_aud", BASE_NOW)
    }
    assertEquals("AUDIENCE_MISMATCH", err.code)
}

private fun testInResponseToReplayAndMismatchRejected() {
    val (adapter, _, idp) = newAdapter()
    val xml = buildSignedSamlResponse(
        idpKeyPair = idp.first,
        idpCert = idp.second,
        responseId = "_resp_replay",
        assertionId = "_assert_replay",
        inResponseTo = "_req_replay",
    )
    val mismatchErr = assertThrows<EAuth2Exception> {
        adapter.verifySamlResponse(xml, "_req_other", BASE_NOW)
    }
    assertEquals("IN_RESPONSE_TO_MISMATCH", mismatchErr.code)

    // First verification succeeds
    adapter.verifySamlResponse(xml, "_req_replay", BASE_NOW)

    // Exact replay is rejected
    val replayErr = assertThrows<EAuth2Exception> {
        adapter.verifySamlResponse(xml, "_req_replay", BASE_NOW)
    }
    assertEquals("REPLAY_DETECTED", replayErr.code)
}

private fun testXxeDoctypePayloadRejected() {
    val (adapter, _, _) = newAdapter()
    val xxePayload = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
        <samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_xxe" Version="2.0" InResponseTo="_req_xxe">
            <saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">&xxe;</saml:Issuer>
        </samlp:Response>
    """.trimIndent()
    val err = assertThrows<EAuth2Exception> {
        adapter.verifySamlResponse(xxePayload, "_req_xxe", BASE_NOW)
    }
    assertEquals("XML_PARSE_ERROR", err.code)
}

private fun testNonSuccessStatusRejected() {
    val (adapter, _, idp) = newAdapter()
    val failedStatusXml = buildSignedSamlResponse(
        idpKeyPair = idp.first,
        idpCert = idp.second,
        inResponseTo = "_req_fail_status",
        statusCode = "urn:oasis:names:tc:SAML:2.0:status:AuthnFailed",
    )
    val err = assertThrows<EAuth2Exception> {
        adapter.verifySamlResponse(failedStatusXml, "_req_fail_status", BASE_NOW)
    }
    assertEquals("SAML_STATUS_NOT_SUCCESS", err.code)
}

private fun testNonHttpsAndEmptyPinnedCertsConfigRejected() {
    val sp = generateSelfSignedKeyAndCert("RSA", "CN=SP, C=BG")
    val idp = generateSelfSignedKeyAndCert("RSA", "CN=IdP, C=BG")

    assertThrows<IllegalArgumentException> {
        EAuth2Config(
            idpSsoUrl = "http://eauth.egov.bg/sso",
            idpEntityId = IDP_ENTITY_ID,
            spEntityId = SP_ENTITY_ID,
            assertionConsumerServiceUrl = ACS_URL,
            requestedServiceOid = SERVICE_OID,
            requestedProviderOid = PROVIDER_OID,
            spSigningKey = sp.first.private,
            spCertificate = sp.second,
            pinnedIdpCertificates = listOf(idp.second),
        )
    }

    assertThrows<IllegalArgumentException> {
        EAuth2Config(
            idpSsoUrl = IDP_SSO_URL,
            idpEntityId = IDP_ENTITY_ID,
            spEntityId = SP_ENTITY_ID,
            assertionConsumerServiceUrl = "http://wallet.bg-open-wallet.egov.bg/acs",
            requestedServiceOid = SERVICE_OID,
            requestedProviderOid = PROVIDER_OID,
            spSigningKey = sp.first.private,
            spCertificate = sp.second,
            pinnedIdpCertificates = listOf(idp.second),
        )
    }

    assertThrows<IllegalArgumentException> {
        EAuth2Config(
            idpSsoUrl = IDP_SSO_URL,
            idpEntityId = IDP_ENTITY_ID,
            spEntityId = SP_ENTITY_ID,
            assertionConsumerServiceUrl = ACS_URL,
            requestedServiceOid = SERVICE_OID,
            requestedProviderOid = PROVIDER_OID,
            spSigningKey = sp.first.private,
            spCertificate = sp.second,
            pinnedIdpCertificates = emptyList(),
        )
    }
}

fun main() {
    val tests: List<Pair<String, () -> Unit>> = listOf(
        "fullRoundTripRsaAndEcdsa" to ::testFullRoundTripRsaAndEcdsa,
        "validLnchAcceptedAndInvalidBgChecksumRejected" to ::testValidLnchAcceptedAndInvalidBgChecksumRejected,
        "tamperedXmlAttributeRejected" to ::testTamperedXmlAttributeRejected,
        "untrustedIdpKeyRejectedDespiteEmbeddedKeyInfo" to ::testUntrustedIdpKeyRejectedDespiteEmbeddedKeyInfo,
        "loaDowngradeRejected" to ::testLoaDowngradeRejected,
        "expiredAndFutureConditionsRejected" to ::testExpiredAndFutureConditionsRejected,
        "wrongAudienceRejected" to ::testWrongAudienceRejected,
        "inResponseToReplayAndMismatchRejected" to ::testInResponseToReplayAndMismatchRejected,
        "xxeDoctypePayloadRejected" to ::testXxeDoctypePayloadRejected,
        "nonSuccessStatusRejected" to ::testNonSuccessStatusRejected,
        "nonHttpsAndEmptyPinnedCertsConfigRejected" to ::testNonHttpsAndEmptyPinnedCertsConfigRejected,
    )
    for ((name, fn) in tests) {
        fn()
        println("PASS eAuth2::$name")
    }
    println("All ${tests.size} EAuth2IdentityProofingAdapter tests passed.")
}
