package bg.openwallet.adapters.qtsp

import java.security.MessageDigest
import java.time.Duration
import java.time.Instant
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * Round-3 regressions: L11 (QcType id-etsi-qct-esign on the QES leaf; ForeSignatures-only TSL anchors) and
 * L12 (verified-credential cache TTL, size bound and leaf validity re-check before signHash).
 */
internal fun qtspRound3Tests(sharedPki: QtspTestPki): List<Pair<String, () -> Unit>> = listOf(
    "r3-l11-qctype-esign-required" to { r3QcTypeEsignRequired(sharedPki) },
    "r3-l11-tsl-anchors-for-esignatures-only" to { r3TslAnchorsForESignaturesOnly(sharedPki) },
    "r3-l12-verified-credential-ttl" to { r3VerifiedCredentialTtl(sharedPki) },
    "r3-l12-verified-credential-leaf-expiry" to { r3VerifiedCredentialLeafExpiry(sharedPki) },
    "r3-l12-verified-credential-size-bound" to { r3VerifiedCredentialSizeBound(sharedPki) },
    "r4-failed-credential-refresh-evicts-verification" to { failedCredentialRefreshEvictsVerification(sharedPki) },
    "r4-superseded-refresh-cannot-restore-verification" to { supersededRefreshCannotRestoreVerification(sharedPki) },
)

private val R3_HASH: ByteArray = MessageDigest.getInstance("SHA-256").digest("round3".toByteArray())

private fun r3Code(block: () -> Unit): String {
    try {
        block()
    } catch (ex: CscV2Exception) {
        return ex.code
    }
    return "NO_EXCEPTION"
}

private fun r3Check(condition: Boolean, message: () -> String) {
    if (!condition) throw AssertionError(message())
}

private fun r3Config(
    pki: QtspTestPki,
    baseUrl: String,
    ttl: Duration = Duration.ofMinutes(15),
    maxVerified: Int = 256,
) = QtspClientConfig(
    provider = BgQtspProvider.EVROTRUST,
    baseUrl = baseUrl,
    oauthBearerToken = VALID_TOKEN,
    tlsTrustedRootCerts = listOf(pki.tlsCaCert),
    signingCaTrustedRootCerts = listOf(pki.caCert),
    tsaTrustedRootCerts = listOf(pki.tsaCaCert),
    timeout = Duration.ofSeconds(15),
    allowLoopbackTlsForTest = true,
    verifiedCredentialTtl = ttl,
    maxVerifiedCredentials = maxVerified,
)

private fun r3QcTypeEsignRequired(sharedPki: QtspTestPki) {
    // Positive: the shared fixture carries QcType esign.
    MockCscV2Server(sharedPki).use { server ->
        CscV2QtspClient(r3Config(sharedPki, server.baseUrl)).use { client -> client.credentialInfo(CREDENTIAL_ID) }
    }
    val negatives = mapOf(
        "e-seal QcType" to qesQcStatements(listOf(CscV2QtspClient.OID_QCT_ESEAL)),
        "web QcType" to qesQcStatements(listOf(CscV2QtspClient.OID_QCT_WEB)),
        "esign + e-seal QcType" to qesQcStatements(listOf(CscV2QtspClient.OID_QCT_ESIGN, CscV2QtspClient.OID_QCT_ESEAL)),
        "esign + unknown QcType" to qesQcStatements(listOf(CscV2QtspClient.OID_QCT_ESIGN, "0.4.0.1862.1.6.99")),
        "missing QcType" to qesQcStatements(qcTypes = null),
        "empty QcType" to qesQcStatements(qcTypes = emptyList()),
    )
    for ((label, statements) in negatives) {
        val pki = buildQtspTestPki(signerQcStatements = statements)
        MockCscV2Server(pki).use { server ->
            CscV2QtspClient(r3Config(pki, server.baseUrl)).use { client ->
                r3Check(r3Code { client.credentialInfo(CREDENTIAL_ID) } == "NOT_QUALIFIED_CERTIFICATE") { "QES leaf with $label accepted" }
            }
        }
    }
}

private fun r3TslAnchorsForESignaturesOnly(pki: QtspTestPki) {
    val granted = BgTslQesAnchors.STATUS_GRANTED
    val caQc = BgTslQesAnchors.SERVICE_TYPE_CA_QC
    val names = listOf("VATBG-203397356")
    val eSignatures = VerifiedTslServiceSnapshot(
        "Evrotrust Technologies AD", names, caQc, granted, listOf(pki.caCert), listOf(BgTslQesAnchors.ASI_FOR_ESIGNATURES),
    )
    val eSealsOnly = VerifiedTslServiceSnapshot(
        "Evrotrust Technologies AD", names, caQc, granted, listOf(pki.tsaCaCert), listOf(BgTslQesAnchors.ASI_FOR_ESEALS),
    )
    val noAsi = VerifiedTslServiceSnapshot("Evrotrust Technologies AD", names, caQc, granted, listOf(pki.tlsCaCert))
    val webOnly = VerifiedTslServiceSnapshot(
        "Evrotrust Technologies AD", names, caQc, granted, listOf(pki.tsaCaCert),
        listOf("http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/ForWebSiteAuthentication"),
    )
    val anchors = BgTslQesAnchors.signingCaTrustedRootCerts(listOf(eSealsOnly, noAsi, webOnly, eSignatures), BgQtspProvider.EVROTRUST)
    r3Check(anchors == listOf(pki.caCert)) { "non-ForeSignatures services contributed anchors: ${anchors.map { it.subjectX500Principal }}" }
    for ((label, service) in listOf("ForeSeals-only" to eSealsOnly, "no ASI" to noAsi, "ForWebSiteAuthentication-only" to webOnly)) {
        val refused = runCatching { BgTslQesAnchors.signingCaTrustedRootCerts(listOf(service)) }
        r3Check(refused.exceptionOrNull() is IllegalArgumentException) { "$label CA/QC service accepted as a QES anchor" }
    }
    // A service declaring both ForeSignatures and ForeSeals remains a valid e-signature anchor.
    val both = eSignatures.copy(additionalServiceInformationUris = listOf(BgTslQesAnchors.ASI_FOR_ESEALS, " ${BgTslQesAnchors.ASI_FOR_ESIGNATURES} "))
    r3Check(BgTslQesAnchors.signingCaTrustedRootCerts(listOf(both)) == listOf(pki.caCert)) { "ForeSignatures + ForeSeals service refused" }
}

private fun r3VerifiedCredentialTtl(pki: QtspTestPki) {
    var now = Instant.now()
    MockCscV2Server(pki).use { server ->
        CscV2QtspClient(r3Config(pki, server.baseUrl, ttl = Duration.ofMinutes(1)), clock = { now }).use { client ->
            client.credentialInfo(CREDENTIAL_ID)
            val auth = client.authorize(CREDENTIAL_ID, listOf(R3_HASH))
            now = now.plusSeconds(61)
            r3Check(
                r3Code { client.signHash(CREDENTIAL_ID, auth, listOf(R3_HASH), CscV2QtspClient.OID_SHA256, CscV2QtspClient.OID_ECDSA_SHA256) } ==
                    "CREDENTIAL_NOT_VERIFIED",
            ) { "stale credential verification used for signHash" }
            r3Check(client.verifiedCredentialCount() == 0) { "stale verification not evicted" }
            // Re-verification restores signing; the SAD was not consumed by the refused attempt.
            client.credentialInfo(CREDENTIAL_ID)
            val signatures = client.signHash(CREDENTIAL_ID, auth, listOf(R3_HASH), CscV2QtspClient.OID_SHA256, CscV2QtspClient.OID_ECDSA_SHA256)
            r3Check(signatures.size == 1) { "signHash after re-verification failed" }
        }
    }
    r3Check(runCatching { r3Config(pki, "https://127.0.0.1:1", ttl = Duration.ZERO) }.exceptionOrNull() is IllegalArgumentException) { "zero TTL accepted" }
    r3Check(runCatching { r3Config(pki, "https://127.0.0.1:1", ttl = Duration.ofHours(25)) }.exceptionOrNull() is IllegalArgumentException) { ">24h TTL accepted" }
    r3Check(runCatching { r3Config(pki, "https://127.0.0.1:1", maxVerified = 0) }.exceptionOrNull() is IllegalArgumentException) { "zero cache bound accepted" }
}

private fun r3VerifiedCredentialLeafExpiry(pki: QtspTestPki) {
    // Verify 30 s before the leaf (and CA) expire, then sign after the leaf expired but within the TTL.
    var now = pki.signerCert.notAfter.toInstant().minusSeconds(30)
    MockCscV2Server(pki).use { server ->
        CscV2QtspClient(r3Config(pki, server.baseUrl, ttl = Duration.ofMinutes(15)), clock = { now }).use { client ->
            client.credentialInfo(CREDENTIAL_ID)
            val auth = client.authorize(CREDENTIAL_ID, listOf(R3_HASH))
            now = now.plusSeconds(60)
            r3Check(
                r3Code { client.signHash(CREDENTIAL_ID, auth, listOf(R3_HASH), CscV2QtspClient.OID_SHA256, CscV2QtspClient.OID_ECDSA_SHA256) } ==
                    "CERTIFICATE_NOT_VALID",
            ) { "signHash accepted with an expired cached leaf" }
            r3Check(client.verifiedCredentialCount() == 0) { "expired leaf not evicted" }
        }
    }
}

private fun failedCredentialRefreshEvictsVerification(pki: QtspTestPki) {
    MockCscV2Server(pki).use { server ->
        CscV2QtspClient(r3Config(pki, server.baseUrl)).use { client ->
            client.credentialInfo(CREDENTIAL_ID)
            val auth = client.authorize(CREDENTIAL_ID, listOf(R3_HASH))
            fun sign() =
                client.signHash(CREDENTIAL_ID, auth, listOf(R3_HASH), CscV2QtspClient.OID_SHA256, CscV2QtspClient.OID_ECDSA_SHA256)

            server.keyStatusOverride = "disabled"
            check(r3Code { client.credentialInfo(CREDENTIAL_ID) } == "KEY_NOT_ENABLED")
            check(r3Code { sign() } == "CREDENTIAL_NOT_VERIFIED")

            server.keyStatusOverride = "enabled"
            client.credentialInfo(CREDENTIAL_ID)
            server.certStatusOverride = "revoked"
            check(r3Code { client.credentialInfo(CREDENTIAL_ID) } == "CERTIFICATE_NOT_VALID")
            check(r3Code { sign() } == "CREDENTIAL_NOT_VERIFIED")

            server.certStatusOverride = "valid"
            client.credentialInfo(CREDENTIAL_ID)
            server.certChainOverride = listOf(pki.expiredSignerCert, pki.caCert)
            check(r3Code { client.credentialInfo(CREDENTIAL_ID) } == "UNTRUSTED_CERTIFICATE_CHAIN")
            check(r3Code { sign() } == "CREDENTIAL_NOT_VERIFIED")

            server.certChainOverride = null
            client.credentialInfo(CREDENTIAL_ID)
            check(sign().size == 1)
        }
    }
}

private fun supersededRefreshCannotRestoreVerification(pki: QtspTestPki) {
    val olderRefreshStartedValidation = CountDownLatch(1)
    val resumeOlderRefresh = CountDownLatch(1)
    val olderRefreshThread = "older-credential-refresh"
    val clock = {
        if (Thread.currentThread().name == olderRefreshThread) {
            olderRefreshStartedValidation.countDown()
            check(resumeOlderRefresh.await(15, TimeUnit.SECONDS))
        }
        Instant.now()
    }
    MockCscV2Server(pki).use { server ->
        CscV2QtspClient(r3Config(pki, server.baseUrl), clock = clock).use { client ->
            client.credentialInfo(CREDENTIAL_ID)
            Executors.newSingleThreadExecutor { Thread(it, olderRefreshThread) }.use { worker ->
                val older = worker.submit<CscCredentialInfo> { client.credentialInfo(CREDENTIAL_ID) }
                try {
                    check(olderRefreshStartedValidation.await(15, TimeUnit.SECONDS))
                    check(client.verifiedCredentialCount() == 0)
                    server.keyStatusOverride = "disabled"
                    check(r3Code { client.credentialInfo(CREDENTIAL_ID) } == "KEY_NOT_ENABLED")
                } finally {
                    resumeOlderRefresh.countDown()
                }
                check(older.get(15, TimeUnit.SECONDS).keyStatus == "enabled")
                check(client.verifiedCredentialCount() == 0)
            }
        }
    }
}

private fun r3VerifiedCredentialSizeBound(pki: QtspTestPki) {
    var now = Instant.now()
    MockCscV2Server(pki).use { server ->
        CscV2QtspClient(r3Config(pki, server.baseUrl, maxVerified = 2), clock = { now }).use { client ->
            val ids = listOf("bg-qes-cred-r3-a", "bg-qes-cred-r3-b", "bg-qes-cred-r3-c")
            val auths = ids.associateWith { client.authorize(it, listOf(R3_HASH)) }
            for (id in ids) {
                client.credentialInfo(id)
                r3Check(client.verifiedCredentialCount() <= 2) { "verified credential cache exceeded its bound" }
                now = now.plusSeconds(1)
            }
            r3Check(client.verifiedCredentialCount() == 2) { "cache should hold exactly the 2 newest verifications" }
            r3Check(
                r3Code {
                    client.signHash(ids[0], auths.getValue(ids[0]), listOf(R3_HASH), CscV2QtspClient.OID_SHA256, CscV2QtspClient.OID_ECDSA_SHA256)
                } == "CREDENTIAL_NOT_VERIFIED",
            ) { "evicted (oldest) verification still usable" }
            val signatures = client.signHash(
                ids[2], auths.getValue(ids[2]), listOf(R3_HASH), CscV2QtspClient.OID_SHA256, CscV2QtspClient.OID_ECDSA_SHA256,
            )
            r3Check(signatures.size == 1) { "newest verification unusable" }
        }
    }
}
