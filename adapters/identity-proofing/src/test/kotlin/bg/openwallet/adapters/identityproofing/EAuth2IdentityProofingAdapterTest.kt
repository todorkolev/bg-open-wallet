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

internal val BASE_NOW: Instant = Instant.parse("2026-08-15T10:00:00Z")
internal const val VALID_EGN = "8506151239"
internal const val VALID_LNCH = "1099000012"
internal const val INVALID_BG_ID = "8506151238"

internal const val IDP_SSO_URL = "https://eauth.egov.bg/eauth/saml2/sso"
internal const val IDP_ENTITY_ID = "https://eauth.egov.bg/idp"
internal const val SP_ENTITY_ID = "https://wallet.bg-open-wallet.egov.bg/sp"
internal const val ACS_URL = "https://wallet.bg-open-wallet.egov.bg/eauth/acs"
internal const val SERVICE_OID = "2.16.100.1.1.1.1.13.1.1.2"
internal const val PROVIDER_OID = "2.16.100.1.1.1.1.13"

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

internal fun generateSelfSignedKeyAndCert(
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

internal fun buildSignedSamlResponse(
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
    responseIssuer: String = issuer,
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
    respIssuer.textContent = responseIssuer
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

    // Round-2 MEDIUM-3: SAML 2.0 Core §2.5.1.4 AND semantics across multiple <AudienceRestriction> elements
    fun buildWithAudienceRestrictions(
        responseId: String,
        assertionId: String,
        inResponseTo: String,
        restrictionSets: List<List<String>>,
    ): String {
        val doc = EAuth2IdentityProofingAdapter.parseHardenedXml(
            buildSignedSamlResponse(
                idpKeyPair = idp.first,
                idpCert = idp.second,
                responseId = responseId,
                assertionId = assertionId,
                inResponseTo = inResponseTo,
            ),
        )
        val respEl = doc.documentElement
        val existingSig = respEl.getElementsByTagNameNS(EAuth2IdentityProofingAdapter.XMLDSIG_NS, "Signature").item(0)
        respEl.removeChild(existingSig)
        val conditionsEl = respEl.getElementsByTagNameNS(EAuth2IdentityProofingAdapter.SAML_NS, "Conditions").item(0) as Element
        while (conditionsEl.firstChild != null) {
            conditionsEl.removeChild(conditionsEl.firstChild)
        }
        for (audList in restrictionSets) {
            val arEl = doc.createElementNS(EAuth2IdentityProofingAdapter.SAML_NS, "saml:AudienceRestriction")
            for (aud in audList) {
                val audEl = doc.createElementNS(EAuth2IdentityProofingAdapter.SAML_NS, "saml:Audience")
                audEl.textContent = aud
                arEl.appendChild(audEl)
            }
            conditionsEl.appendChild(arEl)
        }
        respEl.setIdAttribute("ID", true)
        EAuth2IdentityProofingAdapter.signElementEnveloped(
            targetElement = respEl,
            targetId = responseId,
            insertBefore = respEl.getElementsByTagNameNS(EAuth2IdentityProofingAdapter.SAMLP_NS, "Status").item(0),
            signingKey = idp.first.private,
            signingCertificate = idp.second,
        )
        return EAuth2IdentityProofingAdapter.serializeXml(doc)
    }

    // Two <AudienceRestriction> elements where only the first contains SP_ENTITY_ID -> MUST be rejected!
    val partialAndXml = buildWithAudienceRestrictions(
        responseId = "_resp_aud_and_fail",
        assertionId = "_assert_aud_and_fail",
        inResponseTo = "_req_aud_and_fail",
        restrictionSets = listOf(
            listOf(SP_ENTITY_ID),
            listOf("https://other-sp.example.bg/sp"),
        ),
    )
    val partialAndErr = assertThrows<EAuth2Exception> {
        adapter.verifySamlResponse(partialAndXml, "_req_aud_and_fail", BASE_NOW)
    }
    assertEquals("AUDIENCE_MISMATCH", partialAndErr.code)

    // Two <AudienceRestriction> elements where EVERY restriction includes SP_ENTITY_ID -> accepted!
    val fullAndXml = buildWithAudienceRestrictions(
        responseId = "_resp_aud_and_ok",
        assertionId = "_assert_aud_and_ok",
        inResponseTo = "_req_aud_and_ok",
        restrictionSets = listOf(
            listOf(SP_ENTITY_ID),
            listOf("https://other-sp.example.bg/sp", SP_ENTITY_ID),
        ),
    )
    val verified = adapter.verifySamlResponse(fullAndXml, "_req_aud_and_ok", BASE_NOW)
    assertEquals("_req_aud_and_ok", verified.inResponseTo)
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

    // M-1: toString() must redact spSigningKey
    val validCfg = EAuth2Config(
        idpSsoUrl = IDP_SSO_URL,
        idpEntityId = IDP_ENTITY_ID,
        spEntityId = SP_ENTITY_ID,
        assertionConsumerServiceUrl = ACS_URL,
        requestedServiceOid = SERVICE_OID,
        requestedProviderOid = PROVIDER_OID,
        spSigningKey = sp.first.private,
        spCertificate = sp.second,
        pinnedIdpCertificates = listOf(idp.second),
    )
    assertTrue(validCfg.toString().contains("spSigningKey=[REDACTED]"))
}

private fun testC2AssertionInjectionAndMandatorySubjectConfirmation() {
    val (adapter, _, idp) = newAdapter(spAlgorithm = "EC", idpAlgorithm = "EC")

    // 1. Forged unsigned outer Response wrapping a genuinely signed Assertion whose SubjectConfirmationData
    //    was omitted or bound to a different InResponseTo -> MUST BE REJECTED!
    val validAssertionSigned = buildSignedSamlResponse(
        idpKeyPair = idp.first,
        idpCert = idp.second,
        responseId = "_resp_legit",
        assertionId = "_assert_legit",
        inResponseTo = "_req_victim_1",
        signAssertionInsteadOfResponse = true,
    )
    // Attacker replaces outer unsigned Response/@InResponseTo to match _req_attacker_2 while signed Assertion still has _req_victim_1
    val forgedOuterResponse = validAssertionSigned.replace(
        "InResponseTo=\"_req_victim_1\" Version",
        "InResponseTo=\"_req_attacker_2\" Version",
    ).let { xml ->
        // Modify only the first occurrence (on samlp:Response), leaving SubjectConfirmationData untouched
        val idx = xml.indexOf("InResponseTo=\"_req_victim_1\"")
        assertTrue(idx > 0)
        xml.substring(0, idx) + "InResponseTo=\"_req_attacker_2\"" + xml.substring(idx + "InResponseTo=\"_req_victim_1\"".length)
    }
    val errInject = assertThrows<EAuth2Exception> {
        adapter.verifySamlResponse(forgedOuterResponse, "_req_attacker_2", BASE_NOW)
    }
    assertEquals("SUBJECT_CONFIRMATION_IN_RESPONSE_TO_MISMATCH", errInject.code)

    // 2. Signed Assertion with NO SubjectConfirmationData at all -> REJECTED!
    val docNoScd = EAuth2IdentityProofingAdapter.parseHardenedXml(
        buildSignedSamlResponse(
            idpKeyPair = idp.first,
            idpCert = idp.second,
            responseId = "_resp_noscd",
            assertionId = "_assert_noscd",
            inResponseTo = "_req_noscd",
            signAssertionInsteadOfResponse = false,
        ),
    )
    val respEl = docNoScd.documentElement
    val existingSig = respEl.getElementsByTagNameNS(EAuth2IdentityProofingAdapter.XMLDSIG_NS, "Signature").item(0)
    respEl.removeChild(existingSig)
    val scdNode = respEl.getElementsByTagNameNS(EAuth2IdentityProofingAdapter.SAML_NS, "SubjectConfirmationData").item(0)
    scdNode.parentNode.removeChild(scdNode)
    respEl.setIdAttribute("ID", true)
    EAuth2IdentityProofingAdapter.signElementEnveloped(
        targetElement = respEl,
        targetId = "_resp_noscd",
        insertBefore = respEl.getElementsByTagNameNS(EAuth2IdentityProofingAdapter.SAMLP_NS, "Status").item(0),
        signingKey = idp.first.private,
        signingCertificate = idp.second,
    )
    val errNoScd = assertThrows<EAuth2Exception> {
        adapter.verifySamlResponse(EAuth2IdentityProofingAdapter.serializeXml(docNoScd), "_req_noscd", BASE_NOW)
    }
    assertEquals("MISSING_SUBJECT_CONFIRMATION_DATA", errNoScd.code)

    // 3. Blank Response/@Destination rejected for HTTP-POST binding
    val blankDestXml = buildSignedSamlResponse(
        idpKeyPair = idp.first,
        idpCert = idp.second,
        responseId = "_resp_nodest",
        assertionId = "_assert_nodest",
        inResponseTo = "_req_nodest",
        destination = "",
    )
    val errNoDest = assertThrows<EAuth2Exception> {
        adapter.verifySamlResponse(blankDestXml, "_req_nodest", BASE_NOW)
    }
    assertEquals("DESTINATION_MISMATCH", errNoDest.code)
}

private fun testHardeningRegressionsSizeLoaAuthnInstantAndPiiRedaction() {
    val (adapter, _, idp) = newAdapter()

    // H-10: Oversized XML (> 512 KiB) rejected before parsing
    val oversized = "<samlp:Response>" + "A".repeat(513 * 1024) + "</samlp:Response>"
    val sizeErr = assertThrows<EAuth2Exception> {
        adapter.verifySamlResponse(oversized, "_req_big", BASE_NOW)
    }
    assertEquals("XML_TOO_LARGE", sizeErr.code)

    // M-1: Invalid Bulgarian EGN error message must NOT echo raw EGN
    val badEgnErr = assertThrows<EAuth2Exception> {
        BulgarianIdentityValidator.parsePersonIdentifier("PNOBG-$INVALID_BG_ID")
    }
    assertEquals("INVALID_BG_IDENTIFIER_CHECKSUM", badEgnErr.code)
    assertTrue(!badEgnErr.message.orEmpty().contains(INVALID_BG_ID)) {
        "Exception message must not leak raw EGN: ${badEgnErr.message}"
    }

    // M-4: Future and stale AuthnInstant rejected
    val futureAuthn = buildSignedSamlResponse(
        idpKeyPair = idp.first,
        idpCert = idp.second,
        responseId = "_resp_fut_authn",
        assertionId = "_assert_fut_authn",
        inResponseTo = "_req_fut_authn",
        authnInstant = BASE_NOW.plusSeconds(120),
    )
    assertEquals(
        "FUTURE_AUTHN_INSTANT",
        assertThrows<EAuth2Exception> { adapter.verifySamlResponse(futureAuthn, "_req_fut_authn", BASE_NOW) }.code,
    )

    val staleAuthn = buildSignedSamlResponse(
        idpKeyPair = idp.first,
        idpCert = idp.second,
        responseId = "_resp_stale_authn",
        assertionId = "_assert_stale_authn",
        inResponseTo = "_req_stale_authn",
        authnInstant = BASE_NOW.minus(Duration.ofHours(2)),
    )
    assertEquals(
        "STALE_AUTHN_INSTANT",
        assertThrows<EAuth2Exception> { adapter.verifySamlResponse(staleAuthn, "_req_stale_authn", BASE_NOW) }.code,
    )

    // M-4: requireLoaHigh=false still rejects LoA Low, accepts Substantial, and aligns AuthnRequest
    val sp = generateSelfSignedKeyAndCert("RSA", "CN=SP Sub, C=BG")
    val subAdapter = EAuth2IdentityProofingAdapter(
        EAuth2Config(
            idpSsoUrl = IDP_SSO_URL,
            idpEntityId = IDP_ENTITY_ID,
            spEntityId = SP_ENTITY_ID,
            assertionConsumerServiceUrl = ACS_URL,
            requestedServiceOid = SERVICE_OID,
            requestedProviderOid = PROVIDER_OID,
            spSigningKey = sp.first.private,
            spCertificate = sp.second,
            pinnedIdpCertificates = listOf(idp.second),
            requireLoaHigh = false,
        ),
    )
    val subReq = subAdapter.buildAuthnRequest("_req_sub_1", BASE_NOW)
    assertTrue(subReq.contains(EAuth2IdentityProofingAdapter.EIDAS_LOA_SUBSTANTIAL))
    val subResp = buildSignedSamlResponse(
        idpKeyPair = idp.first,
        idpCert = idp.second,
        responseId = "_resp_sub_1",
        assertionId = "_assert_sub_1",
        inResponseTo = "_req_sub_1",
        loa = EAuth2IdentityProofingAdapter.EIDAS_LOA_SUBSTANTIAL,
    )
    assertEquals(
        EAuth2IdentityProofingAdapter.EIDAS_LOA_SUBSTANTIAL,
        subAdapter.verifySamlResponse(subResp, "_req_sub_1", BASE_NOW).levelOfAssurance,
    )
    val lowResp = buildSignedSamlResponse(
        idpKeyPair = idp.first,
        idpCert = idp.second,
        responseId = "_resp_low_1",
        assertionId = "_assert_low_1",
        inResponseTo = "_req_low_1",
        loa = EAuth2IdentityProofingAdapter.EIDAS_LOA_LOW,
    )
    assertEquals(
        "INSUFFICIENT_LOA",
        assertThrows<EAuth2Exception> { subAdapter.verifySamlResponse(lowResp, "_req_low_1", BASE_NOW) }.code,
    )
}

private fun testUnsignedResponseIssuerIsNotEchoed() {
    val (adapter, _, idp) = newAdapter(idpAlgorithm = "EC")
    val xml = buildSignedSamlResponse(
        idp.first,
        idp.second,
        signAssertionInsteadOfResponse = true,
        responseIssuer = "untrusted issuer\nsecond line",
    )
    val refusal = assertThrows<EAuth2Exception> { adapter.verifySamlResponse(xml, "_req_001", BASE_NOW) }
    assertEquals("ISSUER_MISMATCH", refusal.code)
    assertEquals("ISSUER_MISMATCH: Unexpected samlp:Response Issuer", refusal.message)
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
        "c2AssertionInjectionAndMandatorySubjectConfirmation" to ::testC2AssertionInjectionAndMandatorySubjectConfirmation,
        "hardeningRegressionsSizeLoaAuthnInstantAndPiiRedaction" to ::testHardeningRegressionsSizeLoaAuthnInstantAndPiiRedaction,
        "unsignedResponseIssuerIsNotEchoed" to ::testUnsignedResponseIssuerIsNotEchoed,
    ) + eAuthRound1Tests() + eAuthRound2Tests() + eAuthRound3Tests()
    for ((name, fn) in tests) {
        fn()
        println("PASS eAuth2::$name")
    }
    println("All ${tests.size} EAuth2IdentityProofingAdapter tests passed.")
}
