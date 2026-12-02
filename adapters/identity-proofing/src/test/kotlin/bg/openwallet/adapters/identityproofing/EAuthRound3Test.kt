package bg.openwallet.adapters.identityproofing

import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.Date
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.X500NameBuilder
import org.bouncycastle.asn1.x500.style.BCStyle
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder

/**
 * Round-3 regressions: M2 (metadata signer identity binding), L6 (expired pins), L7 (total metadata fetch
 * deadline), L8 (no unsigned values in exception messages), L9 (replay retention covers the skew window).
 */
internal fun eAuthRound3Tests(): List<Pair<String, () -> Unit>> = listOf(
    "r3-m2-anchor-chained-signer-identity-bound" to ::r3SignerIdentityBound,
    "r3-m2-identity-required-fail-closed" to ::r3SignerIdentityRequired,
    "r3-m2-real-fixture-identity" to ::r3RealFixtureIdentity,
    "r3-l6-expired-pin-rejected" to ::r3ExpiredPinRejected,
    "r3-l7-metadata-fetch-total-deadline" to ::r3MetadataFetchTotalDeadline,
    "r3-l8-no-unsigned-values-in-messages" to ::r3NoUnsignedValuesInMessages,
    "r3-l9-replay-retention-covers-skew" to ::r3ReplayRetentionCoversSkew,
)

private const val ORG_ID_OID = "2.5.4.97"
private const val EAUTH_ORG_ID = "NTRBG-831641791"

private fun r3Check(condition: Boolean, message: () -> String) {
    if (!condition) throw AssertionError(message())
}

private fun r3Error(block: () -> Unit): EAuth2Exception {
    try {
        block()
    } catch (ex: EAuth2Exception) {
        return ex
    }
    throw AssertionError("expected EAuth2Exception")
}

private fun r3Code(block: () -> Unit): String = r3Error(block).code

private fun r3Iae(block: () -> Unit) {
    try {
        block()
    } catch (ex: IllegalArgumentException) {
        return
    }
    throw AssertionError("expected IllegalArgumentException")
}

private fun rsaKeyPair(): KeyPair = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()

/** Synthetic qualified CA that issues several subscriber certificates (the M2 threat: same anchor, other subject). */
private class R3Ca(now: Instant) {
    val keyPair: KeyPair = rsaKeyPair()
    val name: X500Name = X500Name("CN=R3 Synthetic Qualified CA, O=Test Trust Services, C=BG")
    val certificate: X509Certificate
    private var serial = 1L

    init {
        val builder = JcaX509v3CertificateBuilder(
            name, BigInteger.valueOf(serial++), Date.from(now.minus(Duration.ofDays(10))), Date.from(now.plus(Duration.ofDays(365))),
            name, keyPair.public,
        )
        builder.addExtension(Extension.basicConstraints, true, BasicConstraints(true))
        builder.addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign))
        certificate = JcaX509CertificateConverter().getCertificate(builder.build(JcaContentSignerBuilder("SHA256withRSA").build(keyPair.private)))
    }

    val anchors: Set<TrustAnchor> get() = setOf(TrustAnchor(certificate, null))

    fun issue(subject: X500Name, now: Instant): Pair<KeyPair, X509Certificate> {
        val leafKeys = rsaKeyPair()
        val builder = JcaX509v3CertificateBuilder(
            name, BigInteger.valueOf(serial++), Date.from(now.minus(Duration.ofDays(1))), Date.from(now.plus(Duration.ofDays(30))),
            subject, leafKeys.public,
        )
        builder.addExtension(Extension.basicConstraints, true, BasicConstraints(false))
        builder.addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
        val cert = JcaX509CertificateConverter().getCertificate(builder.build(JcaContentSignerBuilder("SHA256withRSA").build(keyPair.private)))
        return leafKeys to cert
    }
}

private fun subject(vararg cns: String, orgId: String? = null): X500Name {
    val builder = X500NameBuilder(BCStyle.INSTANCE).addRDN(BCStyle.C, "BG")
    if (orgId != null) builder.addRDN(ASN1ObjectIdentifier(ORG_ID_OID), orgId)
    for (cn in cns) builder.addRDN(BCStyle.CN, cn)
    return builder.build()
}

/** Signed eAuth-shaped IdP metadata whose KeyDescriptor carries (and is signed by) [signer]. */
private fun r3Metadata(signer: Pair<KeyPair, X509Certificate>, entityId: String = EAuth2IdpMetadataLoader.EAUTH_PROD_ENTITY_ID): String {
    val md = EAuth2IdpMetadataLoader.MD_NS
    val saml = EAuth2IdentityProofingAdapter.SAML_NS
    val certB64 = Base64.getEncoder().encodeToString(signer.second.encoded)
    val citizen = EAuth2IdentityProofingAdapter.ALL_EAUTH_ATTRIBUTES.joinToString("") { "<saml2:AttributeValue>$it</saml2:AttributeValue>" }
    val xml = "<md:EntityDescriptor xmlns:md=\"$md\" ID=\"r3-idp\" entityID=\"$entityId\" " +
        "validUntil=\"2026-12-03T00:00:00Z\"><md:Extensions><mdattr:EntityAttributes xmlns:mdattr=\"${EAuth2IdpMetadataLoader.MDATTR_NS}\" " +
        "xmlns:saml2=\"$saml\"><saml2:Attribute Name=\"${EAuth2IdpMetadataLoader.ENTITY_ATTR_CITIZEN}\">$citizen</saml2:Attribute>" +
        "<saml2:Attribute Name=\"${EAuth2IdpMetadataLoader.ENTITY_ATTR_ASSURANCE}\"><saml2:AttributeValue>HIGH</saml2:AttributeValue>" +
        "</saml2:Attribute></mdattr:EntityAttributes></md:Extensions>" +
        "<md:IDPSSODescriptor protocolSupportEnumeration=\"${EAuth2IdpMetadataLoader.SAML2_PROTOCOL}\">" +
        "<md:KeyDescriptor use=\"signing\"><ds:KeyInfo xmlns:ds=\"${EAuth2IdentityProofingAdapter.XMLDSIG_NS}\"><ds:X509Data>" +
        "<ds:X509Certificate>$certB64</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>" +
        "<md:NameIDFormat>${EAuth2IdentityProofingAdapter.NAMEID_FORMAT_PERSISTENT}</md:NameIDFormat>" +
        "<md:SingleSignOnService Binding=\"${EAuth2IdpMetadataLoader.BINDING_HTTP_POST}\" Location=\"https://eauth.egov.bg/SingleSignOnService\"/>" +
        "</md:IDPSSODescriptor></md:EntityDescriptor>"
    val doc = EAuth2IdentityProofingAdapter.parseHardenedXml(xml)
    val root = doc.documentElement
    root.setIdAttribute("ID", true)
    EAuth2IdentityProofingAdapter.signElementEnveloped(root, "r3-idp", root.firstChild, signer.first.private, signer.second)
    return EAuth2IdentityProofingAdapter.serializeXml(doc)
}

private fun r3SignerIdentityBound() {
    val now = EAUTH_TEST_FIXTURE_NOW
    val ca = R3Ca(now)
    val eauth = ca.issue(subject("eauth.egov.bg", orgId = EAUTH_ORG_ID), now)
    val attacker = ca.issue(subject("attacker.example.bg", orgId = "NTRBG-000000000"), now)
    val sameCnOtherOrg = ca.issue(subject("eauth.egov.bg", orgId = "NTRBG-000000000"), now)
    val twoCns = ca.issue(subject("eauth.egov.bg", "attacker.example.bg"), now)
    val prod = EAuth2IdpMetadataLoader.EAUTH_PROD_ENTITY_ID
    fun load(xml: String, expected: String? = prod, identity: EAuthMetadataSignerIdentity? = null) =
        EAuth2IdpMetadataLoader.parseAndVerify(xml, ca.anchors, now, expected, expectedSignerIdentity = identity)

    // Positive: the eAuth subscriber certificate (default identity for https://eauth.egov.bg).
    val ok = load(r3Metadata(eauth))
    r3Check(ok.metadataSigner == eauth.second && ok.signingCertificates == listOf(eauth.second)) { "eauth.egov.bg signer rejected" }
    r3Check(load(r3Metadata(eauth), expected = null).entityId == prod) { "default identity chosen from the entityID" }

    // Negative (the M2 finding): a different subscriber of the SAME anchor claims entityID https://eauth.egov.bg.
    val forged = r3Metadata(attacker)
    r3Check(r3Code { load(forged) } == "METADATA_SIGNER_UNTRUSTED") { "other-CN subscriber of the same CA accepted" }
    r3Check(r3Code { load(forged, expected = null) } == "METADATA_SIGNER_UNTRUSTED") { "other-CN subscriber accepted without expectedEntityId" }
    r3Check(r3Code { load(r3Metadata(twoCns)) } == "METADATA_SIGNER_UNTRUSTED") { "ambiguous multi-CN subject accepted" }

    // orgId constraint is ANDed with CN.
    val strict = EAuthMetadataSignerIdentity(commonNames = setOf("eauth.egov.bg"), organizationIdentifiers = setOf(EAUTH_ORG_ID))
    r3Check(load(r3Metadata(eauth), identity = strict).metadataSigner == eauth.second) { "CN + orgId identity rejected the eAuth signer" }
    r3Check(r3Code { load(r3Metadata(sameCnOtherOrg), identity = strict) } == "METADATA_SIGNER_UNTRUSTED") { "same CN, other orgId accepted" }

    // SPKI pin identity.
    val spki = EAuthMetadataSignerIdentity(spkiSha256Pins = setOf(EAuthMetadataSignerIdentity.spkiSha256(eauth.second)))
    r3Check(load(r3Metadata(eauth), identity = spki).metadataSigner == eauth.second) { "SPKI-pinned signer rejected" }
    r3Check(r3Code { load(r3Metadata(sameCnOtherOrg), identity = spki) } == "METADATA_SIGNER_UNTRUSTED") { "SPKI pin mismatch accepted" }

    // Identity configuration is validated.
    r3Iae { EAuthMetadataSignerIdentity() }
    r3Iae { EAuthMetadataSignerIdentity(spkiSha256Pins = setOf("ABCDEF")) }
    r3Iae { EAuthMetadataSignerIdentity(commonNames = setOf(" ")) }
}

private fun r3SignerIdentityRequired() {
    val now = EAUTH_TEST_FIXTURE_NOW
    val ca = R3Ca(now)
    val signer = ca.issue(subject("idp.example.bg"), now)
    val xml = r3Metadata(signer, entityId = "https://idp.example.bg")
    // Unknown entityID, anchor trust only, no identity and no pin: fail closed.
    r3Check(r3Code { EAuth2IdpMetadataLoader.parseAndVerify(xml, ca.anchors, now) } == "METADATA_SIGNER_IDENTITY_REQUIRED") {
        "anchor-only trust without an identity accepted"
    }
    r3Check(
        r3Code { EAuth2IdpMetadataLoader.parseAndVerify(xml, ca.anchors, now, "https://idp.example.bg") } == "METADATA_SIGNER_IDENTITY_REQUIRED",
    ) { "anchor-only trust for an unknown expected entity accepted" }
    val identity = EAuthMetadataSignerIdentity(commonNames = setOf("idp.example.bg"))
    val loaded = EAuth2IdpMetadataLoader.parseAndVerify(xml, ca.anchors, now, "https://idp.example.bg", expectedSignerIdentity = identity)
    r3Check(loaded.metadataSigner == signer.second) { "explicit identity rejected" }
    // Pins alone remain sufficient (out-of-band trust), even without an identity.
    val pinned = EAuth2IdpMetadataLoader.parseAndVerify(xml, emptySet(), now, pinnedMetadataSigners = listOf(signer.second))
    r3Check(pinned.metadataSigner == signer.second) { "pinned-only load rejected" }
}

private fun r3RealFixtureIdentity() {
    val xml = eAuthTestMetadataFixture()
    val now = EAUTH_TEST_FIXTURE_NOW
    val cnOnly = EAuthMetadataSignerIdentity(commonNames = setOf("eauth.egov.bg"))
    r3Check(EAuth2IdpMetadataLoader.parseAndVerify(xml, stampItAnchors(), now, expectedSignerIdentity = cnOnly).entityId == EAuth2IdpMetadataLoader.EAUTH_TEST_ENTITY_ID) {
        "real eauth-test metadata rejected with CN identity"
    }
    // The real signer subject carries no organizationIdentifier, so an orgId-bound identity must reject it.
    val orgOnly = EAuthMetadataSignerIdentity(organizationIdentifiers = setOf(EAUTH_ORG_ID))
    r3Check(r3Code { EAuth2IdpMetadataLoader.parseAndVerify(xml, stampItAnchors(), now, expectedSignerIdentity = orgOnly) } == "METADATA_SIGNER_UNTRUSTED") {
        "orgId identity matched a subject without organizationIdentifier"
    }
    val otherCn = EAuthMetadataSignerIdentity(commonNames = setOf("other.egov.bg"))
    r3Check(r3Code { EAuth2IdpMetadataLoader.parseAndVerify(xml, stampItAnchors(), now, expectedSignerIdentity = otherCn) } == "METADATA_SIGNER_UNTRUSTED") {
        "wrong CN identity accepted"
    }
}

private fun r3ExpiredPinRejected() {
    val now = EAUTH_TEST_FIXTURE_NOW
    fun selfSigned(notBefore: Instant, notAfter: Instant) =
        generateSelfSignedKeyAndCert("RSA", "CN=eauth.egov.bg, C=BG", notBefore = notBefore, notAfter = notAfter)
    fun load(signer: Pair<KeyPair, X509Certificate>) = EAuth2IdpMetadataLoader.parseAndVerify(
        r3Metadata(signer), emptySet(), now, EAuth2IdpMetadataLoader.EAUTH_PROD_ENTITY_ID, pinnedMetadataSigners = listOf(signer.second),
    )
    val valid = selfSigned(now.minus(Duration.ofDays(1)), now.plus(Duration.ofDays(1)))
    r3Check(load(valid).signingCertificates == listOf(valid.second)) { "valid pin rejected" }
    val expired = selfSigned(now.minus(Duration.ofDays(30)), now.minusSeconds(1))
    r3Check(r3Code { load(expired) } == "METADATA_SIGNER_UNTRUSTED") { "expired pinned metadata signer accepted" }
    val notYetValid = selfSigned(now.plus(Duration.ofHours(1)), now.plus(Duration.ofDays(30)))
    r3Check(r3Code { load(notYetValid) } == "METADATA_SIGNER_UNTRUSTED") { "not-yet-valid pinned metadata signer accepted" }
}

private fun r3MetadataFetchTotalDeadline() {
    LoopbackTls(arrayOf("TLSv1.3")).use { tls ->
        tls.body = ByteArray(400) { 'x'.code.toByte() }
        tls.dripDelayMillis = 50 // headers immediately, then 1 byte / 50 ms (~20 s total)
        val started = System.nanoTime()
        val code = r3Code {
            EAuth2IdpMetadataLoader.fetch(tls.url, tls.clientContext, TlsTransportPolicy.TLS_1_3_ONLY, timeout = Duration.ofSeconds(1))
        }
        val elapsed = Duration.ofNanos(System.nanoTime() - started)
        r3Check(code == "METADATA_FETCH_FAILED") { "slow-drip fetch returned $code" }
        r3Check(elapsed < Duration.ofSeconds(6)) { "slow-drip fetch was not bounded by the total deadline ($elapsed)" }
    }
    LoopbackTls(arrayOf("TLSv1.3")).use { tls ->
        tls.body = eAuthTestMetadataFixtureBytes()
        val fetched = EAuth2IdpMetadataLoader.fetch(tls.url, tls.clientContext, TlsTransportPolicy.TLS_1_3_ONLY, timeout = Duration.ofSeconds(10))
        r3Check(fetched.toByteArray(Charsets.UTF_8).contentEquals(tls.body)) { "prompt fetch under the deadline failed" }
    }
}

private fun r3NoUnsignedValuesInMessages() {
    // Metadata entityID (loader L8).
    val mismatch = r3Error {
        EAuth2IdpMetadataLoader.parseAndVerify(eAuthTestMetadataFixture(), stampItAnchors(), EAUTH_TEST_FIXTURE_NOW, EAuth2IdpMetadataLoader.EAUTH_PROD_ENTITY_ID)
    }
    r3Check(mismatch.code == "METADATA_ENTITY_MISMATCH" && !mismatch.message.orEmpty().contains("eauth-test")) {
        "unsigned metadata entityID echoed: ${mismatch.message}"
    }

    val env = r2Env()
    var counter = 0
    fun expectNoEcho(expectedCodes: Set<String>, forbidden: String, xml: String, expectedRequest: String) {
        val error = r3Error { env.adapter.verifySamlResponse(xml, expectedRequest, BASE_NOW) }
        r3Check(error.code in expectedCodes) { "expected $expectedCodes, got ${error.code} (${error.message})" }
        r3Check(!error.message.orEmpty().contains(forbidden)) { "${error.code} echoed unsigned value '$forbidden': ${error.message}" }
    }
    fun response(
        responseId: String = "_resp_l8_${++counter}",
        assertionId: String = "_assert_l8_$counter",
        inResponseTo: String = "_req_l8_$counter",
        destination: String = ACS_URL,
    ) = buildSignedSamlResponse(env.idp.first, env.idp.second, responseId, assertionId, inResponseTo, destination = destination)

    // Root element, Version, InResponseTo, Destination.
    expectNoEcho(setOf("INVALID_ROOT_ELEMENT"), "PWNED", "<x:PWNED xmlns:x=\"urn:PWNED\"/>", "_req_root")
    expectNoEcho(setOf("UNSUPPORTED_SAML_VERSION"), "PWNED", response().replaceFirst("Version=\"2.0\"", "Version=\"PWNED\""), "_req_l8_$counter")
    expectNoEcho(setOf("IN_RESPONSE_TO_MISMATCH"), "PWNED", response(inResponseTo = "_req_PWNED"), "_req_expected_ir")
    expectNoEcho(setOf("DESTINATION_MISMATCH"), "PWNED", response(destination = "https://evil.example/PWNED"), "_req_l8_$counter")
    // Duplicate XML ID.
    expectNoEcho(setOf("DUPLICATE_XML_ID"), "PWNED", response(responseId = "_dup_PWNED", assertionId = "_dup_PWNED"), "_req_l8_$counter")

    // Replayed Response / Assertion IDs.
    env.adapter.verifySamlResponse(response(responseId = "_resp_PWNED_r", assertionId = "_assert_PWNED_a"), "_req_l8_$counter", BASE_NOW)
    expectNoEcho(setOf("REPLAY_DETECTED"), "PWNED", response(responseId = "_resp_PWNED_r"), "_req_l8_$counter")
    expectNoEcho(setOf("REPLAY_DETECTED"), "PWNED", response(assertionId = "_assert_PWNED_a"), "_req_l8_$counter")

    // XMLDSig parameters (unsigned until the signature verifies). Known-but-disallowed algorithms reach the
    // allowlist branches; unmarshal-time refusals (MALFORMED_SIGNATURE) are equally non-echoing.
    fun tamper(pattern: String, replacement: String): String {
        val xml = response()
        val tampered = Regex(pattern).replaceFirst(xml, replacement)
        r3Check(tampered != xml) { "tamper target '$pattern' missing" }
        return tampered
    }
    expectNoEcho(
        setOf("DISALLOWED_C14N_ALGORITHM", "MALFORMED_SIGNATURE"), "REC-xml-c14n",
        tamper("(CanonicalizationMethod Algorithm=\")[^\"]*", "$1http://www.w3.org/TR/2001/REC-xml-c14n-20010315"), "_req_l8_$counter",
    )
    expectNoEcho(
        setOf("DISALLOWED_SIGNATURE_ALGORITHM", "MALFORMED_SIGNATURE"), "sha224",
        tamper("(SignatureMethod Algorithm=\")[^\"]*", "$1http://www.w3.org/2001/04/xmldsig-more#rsa-sha224"), "_req_l8_$counter",
    )
    expectNoEcho(
        setOf("SIGNATURE_TARGET_MISMATCH"), "PWNED",
        tamper("(Reference URI=\")[^\"]*", "$1#_PWNED_target"), "_req_l8_$counter",
    )
    expectNoEcho(
        setOf("DISALLOWED_DIGEST_ALGORITHM", "MALFORMED_SIGNATURE"), "sha224",
        tamper("(DigestMethod Algorithm=\")[^\"]*", "$1http://www.w3.org/2001/04/xmldsig-more#sha224"), "_req_l8_$counter",
    )
    expectNoEcho(
        setOf("DISALLOWED_TRANSFORM", "MALFORMED_SIGNATURE"), "base64",
        tamper("(Transform Algorithm=\")http://www.w3.org/2000/09/xmldsig#enveloped-signature", "$1http://www.w3.org/2000/09/xmldsig#base64"),
        "_req_l8_$counter",
    )
}

private fun r3ReplayRetentionCoversSkew() {
    val store = CapturingReplayStore()
    val env = r2Env(store = store)
    val skew = env.config.clockSkew
    val cap = BASE_NOW.plus(EAuth2IdentityProofingAdapter.MAX_REPLAY_RETENTION)
    // NotOnOrAfter inside the cap but NotOnOrAfter + clockSkew beyond it: previously accepted with the replay entry
    // pruned at the cap while the assertion stayed acceptable for up to clockSkew longer.
    val straddling = r2Response(env, "r3l9a", notOnOrAfter = cap.minus(skew).plusSeconds(30))
    r3Check(r3Code { env.adapter.verifySamlResponse(straddling, "_req_r3l9a", BASE_NOW) } == "VALIDITY_WINDOW_TOO_LONG") {
        "assertion acceptable beyond the replay retention cap accepted"
    }
    r3Check(store.lastExpiry == null) { "rejected assertion was recorded" }

    val boundary = cap.minus(skew)
    env.adapter.verifySamlResponse(r2Response(env, "r3l9b", notOnOrAfter = boundary), "_req_r3l9b", BASE_NOW)
    val expiry = store.lastExpiry!!
    r3Check(!expiry.isAfter(cap)) { "replay retention $expiry exceeds the cap" }
    r3Check(!expiry.isBefore(boundary.plus(skew))) { "replay entry $expiry expires while the assertion is still acceptable" }
}
