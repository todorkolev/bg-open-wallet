package bg.openwallet.adapters.qtsp

import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsParameters
import com.sun.net.httpserver.HttpsServer
import java.net.InetSocketAddress
import java.security.KeyPair
import java.security.KeyStore
import java.security.MessageDigest
import java.security.cert.X509CRL
import java.security.cert.X509Certificate
import java.time.Duration
import java.time.Instant
import java.util.Date
import java.util.concurrent.Executors
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import org.bouncycastle.asn1.x509.CRLReason
import org.bouncycastle.cert.X509v2CRLBuilder
import org.bouncycastle.cert.jcajce.JcaX509CRLConverter
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder

/** Round-1 audit regressions: H1, M1, M4, L6. */
internal fun qtspRound1Tests(sharedPki: QtspTestPki): List<Pair<String, () -> Unit>> {
    val split = buildQtspTestPki(separateDomains = true)
    return listOf(
        "r1-m4-isolated-trust-domains" to { r1IsolatedTrustDomains(split) },
        "r1-m4-mtls-trust-alignment" to { r1MtlsTrustAlignment(split) },
        "r1-m1-qes-and-tsa-revocation" to { r1Revocation(split) },
        "r1-l6-signhash-local-verification-and-scal2" to { r1SignHashHardening(sharedPki) },
        "r1-h1-total-response-deadline" to { r1DripDeadline(sharedPki) },
    )
}

private inline fun r1Code(block: () -> Unit): String {
    try {
        block()
    } catch (ex: CscV2Exception) {
        return ex.code
    }
    throw AssertionError("expected CscV2Exception")
}

private fun r1Check(condition: Boolean, message: () -> String) {
    if (!condition) throw AssertionError(message())
}

private fun r1Config(
    pki: QtspTestPki,
    baseUrl: String,
    tls: X509Certificate = pki.tlsCaCert,
    signing: X509Certificate = pki.caCert,
    tsa: X509Certificate = pki.tsaCaCert,
    crls: List<X509CRL> = emptyList(),
    requireEvidence: Boolean = false,
    online: Boolean = false,
    mtlsContext: SSLContext? = null,
    keyManagers: List<javax.net.ssl.KeyManager>? = null,
    timeout: Duration = Duration.ofSeconds(15),
) = QtspClientConfig(
    provider = BgQtspProvider.EVROTRUST,
    baseUrl = baseUrl,
    oauthBearerToken = VALID_TOKEN,
    mtlsSslContextOrNull = mtlsContext,
    tlsTrustedRootCerts = listOf(tls),
    signingCaTrustedRootCerts = listOf(signing),
    tsaTrustedRootCerts = listOf(tsa),
    timeout = timeout,
    allowLoopbackTlsForTest = true,
    mtlsKeyManagersOrNull = keyManagers,
    revocationCrls = crls,
    requireRevocationEvidence = requireEvidence,
    onlineRevocationChecking = online,
)

private val SAMPLE_HASH: ByteArray = MessageDigest.getInstance("SHA-256").digest("round1".toByteArray())

private fun r1IsolatedTrustDomains(pki: QtspTestPki) {
    r1Check(pki.tlsCaCert != pki.caCert && pki.tsaCaCert != pki.caCert && pki.tlsCaCert != pki.tsaCaCert) {
        "split PKI must have three distinct roots"
    }
    MockCscV2Server(pki).use { server ->
        // Correctly aligned domains: full QES + TSA flow works.
        CscV2QtspClient(r1Config(pki, server.baseUrl)).use { client ->
            client.info()
            client.credentialInfo(CREDENTIAL_ID)
            val auth = client.authorize(CREDENTIAL_ID, listOf(SAMPLE_HASH))
            client.signHash(CREDENTIAL_ID, auth, listOf(SAMPLE_HASH), CscV2QtspClient.OID_SHA256, CscV2QtspClient.OID_ECDSA_SHA256)
            client.timestamp(SAMPLE_HASH, CscV2QtspClient.OID_SHA256)
        }
        // TSA or TLS root in the signing domain does not anchor the QES chain.
        for (wrongSigning in listOf(pki.tsaCaCert, pki.tlsCaCert)) {
            CscV2QtspClient(r1Config(pki, server.baseUrl, signing = wrongSigning)).use { client ->
                r1Check(r1Code { client.credentialInfo(CREDENTIAL_ID) } == "UNTRUSTED_CERTIFICATE_CHAIN") {
                    "cross-domain root anchored QES chain"
                }
                client.info() // TLS still fine
            }
        }
        // Signing or TLS root in the TSA domain does not anchor the TSA chain.
        for (wrongTsa in listOf(pki.caCert, pki.tlsCaCert)) {
            CscV2QtspClient(r1Config(pki, server.baseUrl, tsa = wrongTsa)).use { client ->
                r1Check(r1Code { client.timestamp(SAMPLE_HASH, CscV2QtspClient.OID_SHA256) } == "INVALID_TIMESTAMP_SIGNER") {
                    "cross-domain root anchored TSA chain"
                }
            }
        }
        // Signing or TSA root in the TLS domain does not authenticate the server.
        for (wrongTls in listOf(pki.caCert, pki.tsaCaCert)) {
            CscV2QtspClient(r1Config(pki, server.baseUrl, tls = wrongTls)).use { client ->
                r1Check(r1Code { client.info() } == "TRANSPORT_FAILURE") { "cross-domain root authenticated TLS" }
            }
        }
    }
}

private fun r1MtlsTrustAlignment(pki: QtspTestPki) {
    MockCscV2Server(pki).use { server ->
        // A caller-supplied SSLContext trusting the TLS root, but tlsTrustedRootCerts names another domain:
        // the response is refused as misaligned.
        val trustTls = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
            init(KeyStore.getInstance(KeyStore.getDefaultType()).apply { load(null, null); setCertificateEntry("t", pki.tlsCaCert) })
        }
        val suppliedContext = SSLContext.getInstance("TLSv1.3").apply { init(null, trustTls.trustManagers, null) }
        CscV2QtspClient(r1Config(pki, server.baseUrl, tls = pki.caCert, mtlsContext = suppliedContext)).use { client ->
            r1Check(r1Code { client.info() } == "TRANSPORT_TRUST_MISALIGNED") { "misaligned mTLS context accepted" }
        }
        CscV2QtspClient(r1Config(pki, server.baseUrl, mtlsContext = suppliedContext)).use { it.info() }

        // Preferred: client key managers, trust derived only from tlsTrustedRootCerts.
        val clientKs = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            setKeyEntry("client", pki.signerKeyPair.private, "pw".toCharArray(), arrayOf(pki.signerCert))
        }
        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(clientKs, "pw".toCharArray()) }
        CscV2QtspClient(r1Config(pki, server.baseUrl, keyManagers = kmf.keyManagers.toList())).use { it.info() }
        CscV2QtspClient(r1Config(pki, server.baseUrl, tls = pki.caCert, keyManagers = kmf.keyManagers.toList())).use { client ->
            r1Check(r1Code { client.info() } == "TRANSPORT_FAILURE") { "key-manager context trusted a non-TLS root" }
        }
        var bothRejected = false
        try {
            r1Config(pki, server.baseUrl, mtlsContext = suppliedContext, keyManagers = kmf.keyManagers.toList())
        } catch (_: IllegalArgumentException) {
            bothRejected = true
        }
        r1Check(bothRejected) { "both mTLS configurations must be mutually exclusive" }
    }
}

private fun r1Crl(
    issuer: X509Certificate,
    issuerKey: KeyPair,
    revoked: List<X509Certificate>,
    thisUpdate: Instant = Instant.now().minusSeconds(60),
    nextUpdate: Instant = Instant.now().plus(Duration.ofHours(1)),
): X509CRL {
    val builder = X509v2CRLBuilder(X500Name.getInstance(issuer.subjectX500Principal.encoded), Date.from(thisUpdate))
    builder.setNextUpdate(Date.from(nextUpdate))
    revoked.forEach { builder.addCRLEntry(it.serialNumber, Date.from(thisUpdate), CRLReason.keyCompromise) }
    return JcaX509CRLConverter().getCRL(builder.build(JcaContentSignerBuilder("SHA256withECDSA").build(issuerKey.private)))
}

private fun r1Revocation(pki: QtspTestPki) {
    val forgerKey = java.security.KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair()
    MockCscV2Server(pki).use { server ->
        val qesRevoked = r1Crl(pki.caCert, pki.caKeyPair, listOf(pki.signerCert))
        val tsaRevoked = r1Crl(pki.tsaCaCert, pki.tsaCaKeyPair, listOf(pki.tsaCert))
        val qesClean = r1Crl(pki.caCert, pki.caKeyPair, emptyList())
        val tsaClean = r1Crl(pki.tsaCaCert, pki.tsaCaKeyPair, emptyList())

        // Revoked QES signing certificate.
        CscV2QtspClient(r1Config(pki, server.baseUrl, crls = listOf(qesRevoked))).use { client ->
            r1Check(r1Code { client.credentialInfo(CREDENTIAL_ID) } == "CERTIFICATE_REVOKED") { "revoked QES cert accepted" }
            client.timestamp(SAMPLE_HASH, CscV2QtspClient.OID_SHA256) // TSA unaffected
        }
        // Revoked TSA certificate.
        CscV2QtspClient(r1Config(pki, server.baseUrl, crls = listOf(tsaRevoked))).use { client ->
            r1Check(r1Code { client.timestamp(SAMPLE_HASH, CscV2QtspClient.OID_SHA256) } == "CERTIFICATE_REVOKED") {
                "revoked TSA cert accepted"
            }
            client.credentialInfo(CREDENTIAL_ID)
        }
        // A forged CRL (wrong key) cannot revoke, and provides no evidence.
        val forged = r1Crl(pki.caCert, forgerKey, listOf(pki.signerCert))
        CscV2QtspClient(r1Config(pki, server.baseUrl, crls = listOf(forged))).use { it.credentialInfo(CREDENTIAL_ID) }
        CscV2QtspClient(r1Config(pki, server.baseUrl, crls = listOf(forged, tsaClean), requireEvidence = true)).use { client ->
            r1Check(r1Code { client.credentialInfo(CREDENTIAL_ID) } == "REVOCATION_STATUS_UNAVAILABLE") { "forged CRL as evidence" }
        }
        // requireRevocationEvidence: missing / stale CRLs fail closed, fresh clean CRLs pass.
        CscV2QtspClient(r1Config(pki, server.baseUrl, requireEvidence = true)).use { client ->
            r1Check(r1Code { client.credentialInfo(CREDENTIAL_ID) } == "REVOCATION_STATUS_UNAVAILABLE") { "no evidence accepted" }
            r1Check(r1Code { client.timestamp(SAMPLE_HASH, CscV2QtspClient.OID_SHA256) } == "REVOCATION_STATUS_UNAVAILABLE") {
                "TSA without evidence accepted"
            }
        }
        val stale = r1Crl(
            pki.caCert, pki.caKeyPair, emptyList(),
            thisUpdate = Instant.now().minus(Duration.ofDays(2)), nextUpdate = Instant.now().minus(Duration.ofDays(1)),
        )
        CscV2QtspClient(r1Config(pki, server.baseUrl, crls = listOf(stale), requireEvidence = true)).use { client ->
            r1Check(r1Code { client.credentialInfo(CREDENTIAL_ID) } == "REVOCATION_STATUS_UNAVAILABLE") { "stale CRL accepted" }
        }
        CscV2QtspClient(r1Config(pki, server.baseUrl, crls = listOf(qesClean, tsaClean), requireEvidence = true)).use { client ->
            client.credentialInfo(CREDENTIAL_ID)
            client.timestamp(SAMPLE_HASH, CscV2QtspClient.OID_SHA256)
        }
        // Online hard-fail checking: no reachable OCSP/CRL distribution point -> fail closed.
        CscV2QtspClient(r1Config(pki, server.baseUrl, online = true)).use { client ->
            r1Check(r1Code { client.credentialInfo(CREDENTIAL_ID) } == "UNTRUSTED_CERTIFICATE_CHAIN") {
                "online revocation checking soft-failed"
            }
        }
    }
}

private fun r1SignHashHardening(pki: QtspTestPki) {
    // CscSadAuthorization is a plain class: no copy()/componentN() to reset the consumed flag.
    val sadMethods = CscSadAuthorization::class.java.methods.map { it.name }
    r1Check("copy" !in sadMethods && sadMethods.none { it.startsWith("component") }) { "CscSadAuthorization must not be a data class" }
    // The raw-SAD signHash overload is not public API.
    r1Check(
        CscV2QtspClient::class.java.methods.filter { it.name == "signHash" }
            .none { it.parameterTypes.size > 1 && it.parameterTypes[1] == String::class.java },
    ) { "raw-SAD signHash must be internal" }

    MockCscV2Server(pki).use { server ->
        CscV2QtspClient(r1Config(pki, server.baseUrl)).use { client ->
            val auth = client.authorize(CREDENTIAL_ID, listOf(SAMPLE_HASH))
            // signHash before the credential chain is verified: refused without consuming the SAD.
            r1Check(
                r1Code {
                    client.signHash(CREDENTIAL_ID, auth, listOf(SAMPLE_HASH), CscV2QtspClient.OID_SHA256, CscV2QtspClient.OID_ECDSA_SHA256)
                } == "CREDENTIAL_NOT_VERIFIED",
            ) { "unverified credential signHash accepted" }

            // SCAL1 credential is refused for QES.
            server.scalOverride = "1"
            r1Check(r1Code { client.credentialInfo(CREDENTIAL_ID) } == "SCAL2_REQUIRED") { "SCAL1 accepted" }
            server.scalOverride = "2"
            client.credentialInfo(CREDENTIAL_ID)

            // Unbound SAD rejected for SCAL2.
            val unbound = CscSadAuthorization(sad = ISSUED_SAD, expiresIn = 300)
            r1Check(
                r1Code {
                    client.signHash(CREDENTIAL_ID, unbound, listOf(SAMPLE_HASH), CscV2QtspClient.OID_SHA256, CscV2QtspClient.OID_ECDSA_SHA256)
                } == "SCAL2_BINDING_REQUIRED",
            ) { "unbound SAD accepted" }

            // QTSP returns a well-formed signature by the wrong key: refused locally.
            server.signWithWrongKey = true
            r1Check(
                r1Code {
                    client.signHash(CREDENTIAL_ID, auth, listOf(SAMPLE_HASH), CscV2QtspClient.OID_SHA256, CscV2QtspClient.OID_ECDSA_SHA256)
                } == "SIGNATURE_VERIFICATION_FAILED",
            ) { "wrong-key signature returned to caller" }
            server.signWithWrongKey = false

            // Hash algorithm inconsistent with signAlgo refused.
            val sha384 = MessageDigest.getInstance("SHA-384").digest("round1".toByteArray())
            val auth384 = client.authorize(CREDENTIAL_ID, listOf(sha384))
            r1Check(
                r1Code {
                    client.signHash(CREDENTIAL_ID, auth384, listOf(sha384), CscV2QtspClient.OID_SHA384, CscV2QtspClient.OID_ECDSA_SHA256)
                } == "SIGN_ALGORITHM_HASH_MISMATCH",
            ) { "hash/signAlgo mismatch accepted" }

            // Valid flow still passes and signatures verify.
            val good = client.authorize(CREDENTIAL_ID, listOf(SAMPLE_HASH))
            val sigs = client.signHash(CREDENTIAL_ID, good, listOf(SAMPLE_HASH), CscV2QtspClient.OID_SHA256, CscV2QtspClient.OID_ECDSA_SHA256)
            r1Check(sigs.size == 1) { "expected one signature" }
        }
    }
}

private fun r1DripDeadline(pki: QtspTestPki) {
    val executor = Executors.newCachedThreadPool()
    val server = HttpsServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
        httpsConfigurator = object : HttpsConfigurator(pki.serverSslContext) {
            override fun configure(params: HttpsParameters) {
                params.setSSLParameters(sslContext.defaultSSLParameters.apply { protocols = arrayOf("TLSv1.3") })
            }
        }
        createContext("/csc/v2/") { exchange ->
            exchange.requestBody.readAllBytes()
            exchange.responseHeaders.add("Content-Type", "application/json")
            exchange.sendResponseHeaders(200, 0)
            try {
                exchange.responseBody.use { out ->
                    out.write("{".toByteArray())
                    out.flush()
                    repeat(100) {
                        Thread.sleep(200)
                        out.write(" ".toByteArray())
                        out.flush()
                    }
                }
            } catch (_: Exception) {
                // client aborted
            }
        }
        this.executor = executor
        start()
    }
    try {
        val baseUrl = "https://127.0.0.1:${server.address.port}"
        CscV2QtspClient(r1Config(pki, baseUrl, timeout = Duration.ofMillis(800))).use { client ->
            val started = System.nanoTime()
            val code = r1Code { client.info() }
            val elapsedMs = (System.nanoTime() - started) / 1_000_000
            r1Check(code == "TRANSPORT_TIMEOUT") { "expected TRANSPORT_TIMEOUT, got $code" }
            r1Check(elapsedMs < 5_000) { "slow-drip body not bounded by total deadline: ${elapsedMs}ms" }
        }
    } finally {
        server.stop(0)
        executor.shutdownNow()
    }
}
