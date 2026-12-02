package bg.openwallet.adapters.qtsp

import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.cert.X509CRL
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.time.Duration
import java.time.Instant
import java.util.Date
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.DERUTF8String
import org.bouncycastle.asn1.x500.X500NameBuilder
import org.bouncycastle.asn1.x500.style.BCStyle
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.CRLReason
import org.bouncycastle.asn1.x509.DistributionPointName
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.IssuingDistributionPoint
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.X509v2CRLBuilder
import org.bouncycastle.cert.jcajce.JcaX509CRLConverter
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder

/** Round-2 audit regressions: B-H3 (CSC v2.0 authData/hashAlgorithmOID, QC leaf, TSL anchors) and A-M4 (critical IDP). */
internal fun qtspRound2Tests(sharedPki: QtspTestPki): List<Pair<String, () -> Unit>> = listOf(
    "r2-bh3-qualified-qes-leaf-required" to { r2QualifiedLeaf() },
    "r2-bh3-sad-bound-to-hash-algorithm" to { r2SadHashAlgorithmBinding(sharedPki) },
    "r2-bh3-bg-tsl-qes-anchor-derivation" to { r2TslAnchors(sharedPki) },
    "r2-am4-critical-idp-crl-scope" to { r2CriticalIdp(sharedPki) },
)

private fun r2Code(block: () -> Unit): String {
    try {
        block()
    } catch (ex: CscV2Exception) {
        return ex.code
    }
    return "NO_EXCEPTION"
}

private fun r2Check(condition: Boolean, message: () -> String) {
    if (!condition) throw AssertionError(message())
}

private fun r2Config(
    pki: QtspTestPki,
    baseUrl: String,
    crls: List<X509CRL> = emptyList(),
    requireEvidence: Boolean = false,
    requireQualified: Boolean = true,
) = QtspClientConfig(
    provider = BgQtspProvider.EVROTRUST,
    baseUrl = baseUrl,
    oauthBearerToken = VALID_TOKEN,
    tlsTrustedRootCerts = listOf(pki.tlsCaCert),
    signingCaTrustedRootCerts = listOf(pki.caCert),
    tsaTrustedRootCerts = listOf(pki.tsaCaCert),
    timeout = Duration.ofSeconds(15),
    allowLoopbackTlsForTest = true,
    revocationCrls = crls,
    requireRevocationEvidence = requireEvidence,
    requireQualifiedQesLeaf = requireQualified,
)

private val R2_HASH: ByteArray = MessageDigest.getInstance("SHA-256").digest("round2".toByteArray())

private fun r2QualifiedLeaf() {
    val unqualified = buildQtspTestPki(qualifiedSigner = false)
    MockCscV2Server(unqualified).use { server ->
        CscV2QtspClient(r2Config(unqualified, server.baseUrl)).use { client ->
            r2Check(r2Code { client.credentialInfo(CREDENTIAL_ID) } == "NOT_QUALIFIED_CERTIFICATE") {
                "QES leaf without QcCompliance/QcSSCD accepted"
            }
        }
        // Explicit opt-out (e.g. advanced-signature profile) accepts the same chain.
        CscV2QtspClient(r2Config(unqualified, server.baseUrl, requireQualified = false)).use { client ->
            client.credentialInfo(CREDENTIAL_ID)
        }
    }
}

private fun r2SadHashAlgorithmBinding(pki: QtspTestPki) {
    MockCscV2Server(pki).use { server ->
        CscV2QtspClient(r2Config(pki, server.baseUrl)).use { client ->
            client.credentialInfo(CREDENTIAL_ID)
            val sad = client.authorize(CREDENTIAL_ID, listOf(R2_HASH), pinOrNull = "1234")
            val body = server.lastAuthorizeRequest ?: throw AssertionError("authorize not recorded")
            r2Check(body["authData"] == listOf(mapOf("id" to "PIN", "value" to "1234"))) { "PIN not carried in authData: $body" }
            r2Check(body["hashAlgorithmOID"] == CscV2QtspClient.OID_SHA256) { "hashAlgorithmOID missing" }
            r2Check(sad.boundHashAlgorithmOid == CscV2QtspClient.OID_SHA256) { "hash OID not bound to SAD" }
            r2Check(
                r2Code {
                    client.signHash(CREDENTIAL_ID, sad, listOf(R2_HASH), CscV2QtspClient.OID_SHA512, CscV2QtspClient.OID_ECDSA_SHA512)
                } == "SAD_BINDING_MISMATCH",
            ) { "SAD issued for SHA-256 used with SHA-512" }
            // An explicit OID that disagrees with the digest length is refused before any network call.
            r2Check(
                r2Code { client.authorize(CREDENTIAL_ID, listOf(R2_HASH), hashAlgorithmOid = CscV2QtspClient.OID_SHA384) } ==
                    "INVALID_HASH_LENGTH",
            ) { "SHA-384 OID accepted for a 32-byte digest" }
            r2Check(r2Code { client.authorize(CREDENTIAL_ID, listOf(ByteArray(20) { 1 })) } == "INVALID_HASH_LENGTH") {
                "un-inferable digest length accepted"
            }
        }
    }
}

private fun r2TslAnchors(pki: QtspTestPki) {
    val granted = BgTslQesAnchors.STATUS_GRANTED
    val caQc = BgTslQesAnchors.SERVICE_TYPE_CA_QC
    val other = pki.tsaCaCert
    val services = listOf(
        VerifiedTslServiceSnapshot("Evrotrust Technologies AD", listOf("VATBG-203397356", "Evrotrust"), caQc, granted, listOf(pki.caCert), listOf(BgTslQesAnchors.ASI_FOR_ESIGNATURES)),
        VerifiedTslServiceSnapshot(
            "Evrotrust Technologies AD", listOf("VATBG-203397356"), caQc,
            "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/withdrawn", listOf(other), listOf(BgTslQesAnchors.ASI_FOR_ESIGNATURES),
        ),
        VerifiedTslServiceSnapshot(
            "Evrotrust Technologies AD", listOf("VATBG-203397356"), "http://uri.etsi.org/TrstSvc/Svctype/TSA/QTST", granted, listOf(other), listOf(BgTslQesAnchors.ASI_FOR_ESIGNATURES),
        ),
        // Non-CA certificate in a CA/QC service is never an anchor.
        VerifiedTslServiceSnapshot("Evrotrust Technologies AD", listOf("VATBG-203397356"), caQc, granted, listOf(pki.signerCert), listOf(BgTslQesAnchors.ASI_FOR_ESIGNATURES)),
    )
    val anchors = BgTslQesAnchors.signingCaTrustedRootCerts(services, BgQtspProvider.EVROTRUST)
    r2Check(anchors == listOf(pki.caCert)) { "unexpected anchors: ${anchors.map { it.subjectX500Principal }}" }
    r2Check(BgTslQesAnchors.signingCaTrustedRootCerts(services + services) == listOf(pki.caCert)) { "anchors not de-duplicated" }
    val refused = runCatching { BgTslQesAnchors.signingCaTrustedRootCerts(services, BgQtspProvider.STAMPIT) }
    r2Check(refused.exceptionOrNull() is IllegalArgumentException) { "StampIT anchors derived from Evrotrust services" }

    // Matching by subject organizationIdentifier (2.5.4.97) when the TSP names differ.
    val kp = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    val subject = X500NameBuilder(BCStyle.INSTANCE)
        .addRDN(BCStyle.CN, "StampIT Global Qualified CA")
        .addRDN(BCStyle.ORGANIZATION_IDENTIFIER, BgQtspProvider.STAMPIT.organizationIdentifier)
        .addRDN(BCStyle.C, "BG")
        .build()
    val builder = JcaX509v3CertificateBuilder(
        subject, BigInteger.TEN, Date.from(Instant.now().minusSeconds(60)), Date.from(Instant.now().plus(Duration.ofDays(1))), subject, kp.public,
    )
    builder.addExtension(Extension.basicConstraints, true, BasicConstraints(true))
    builder.addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign))
    val stampIt = JcaX509CertificateConverter().getCertificate(builder.build(JcaContentSignerBuilder("SHA256withECDSA").build(kp.private)))
    val stampItAnchors = BgTslQesAnchors.signingCaTrustedRootCerts(
        listOf(VerifiedTslServiceSnapshot("Unrelated Name", emptyList(), caQc, granted, listOf(stampIt), listOf(BgTslQesAnchors.ASI_FOR_ESIGNATURES))),
        BgQtspProvider.STAMPIT,
    )
    r2Check(stampItAnchors == listOf(stampIt)) { "organizationIdentifier match failed" }
    r2Check(DERUTF8String(BgQtspProvider.STAMPIT.organizationIdentifier).string == "NTRBG-831641791") { "StampIT org id" }
    r2Check(ASN1ObjectIdentifier(BgQtspProvider.STAMPIT.providerOid).id == "1.3.6.1.4.1.11290") { "StampIT PEN" }
}

private fun r2Crl(
    issuer: X509Certificate,
    issuerKey: KeyPair,
    revoked: List<X509Certificate>,
    idp: IssuingDistributionPoint?,
    extraCritical: Boolean = false,
): X509CRL {
    val now = Instant.now()
    val builder = X509v2CRLBuilder(X500Name.getInstance(issuer.subjectX500Principal.encoded), Date.from(now.minusSeconds(60)))
    builder.setNextUpdate(Date.from(now.plus(Duration.ofHours(1))))
    revoked.forEach { builder.addCRLEntry(it.serialNumber, Date.from(now.minusSeconds(60)), CRLReason.keyCompromise) }
    if (idp != null) builder.addExtension(Extension.issuingDistributionPoint, true, idp)
    if (extraCritical) builder.addExtension(ASN1ObjectIdentifier("1.3.6.1.4.1.99999.1"), true, DERUTF8String("x"))
    return JcaX509CRLConverter().getCRL(builder.build(JcaContentSignerBuilder("SHA256withECDSA").build(issuerKey.private)))
}

private fun r2CriticalIdp(pki: QtspTestPki) {
    val userOnly = IssuingDistributionPoint(null, true, false, null, false, false)
    val caOnly = IssuingDistributionPoint(null, false, true, null, false, false)
    val foreignDp = IssuingDistributionPoint(
        DistributionPointName(GeneralNames(GeneralName(GeneralName.uniformResourceIdentifier, "http://crl.example.invalid/other.crl"))),
        false, false, null, false, false,
    )
    MockCscV2Server(pki).use { server ->
        // A critical IDP restricted to end-entity certificates covers the QES leaf: a revocation is honoured...
        CscV2QtspClient(r2Config(pki, server.baseUrl, crls = listOf(r2Crl(pki.caCert, pki.caKeyPair, listOf(pki.signerCert), userOnly)))).use {
            r2Check(r2Code { it.credentialInfo(CREDENTIAL_ID) } == "CERTIFICATE_REVOKED") { "in-scope critical IDP CRL ignored" }
        }
        // ...and a clean one counts as evidence.
        CscV2QtspClient(
            r2Config(pki, server.baseUrl, crls = listOf(r2Crl(pki.caCert, pki.caKeyPair, emptyList(), userOnly)), requireEvidence = true),
        ).use { it.credentialInfo(CREDENTIAL_ID) }
        // Out-of-scope IDPs (CA-only, or a distribution point the leaf does not name) and unknown critical
        // extensions never provide evidence.
        for ((label, crl) in listOf(
            "ca-only" to r2Crl(pki.caCert, pki.caKeyPair, emptyList(), caOnly),
            "foreign-dp" to r2Crl(pki.caCert, pki.caKeyPair, emptyList(), foreignDp),
            "unknown-critical" to r2Crl(pki.caCert, pki.caKeyPair, emptyList(), userOnly, extraCritical = true),
        )) {
            CscV2QtspClient(r2Config(pki, server.baseUrl, crls = listOf(crl), requireEvidence = true)).use {
                r2Check(r2Code { it.credentialInfo(CREDENTIAL_ID) } == "REVOCATION_STATUS_UNAVAILABLE") { "$label CRL used as evidence" }
            }
        }
    }
}
