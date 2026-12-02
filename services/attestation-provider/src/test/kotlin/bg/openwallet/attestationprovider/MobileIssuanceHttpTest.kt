package bg.openwallet.attestationprovider

import bg.openwallet.pidprovider.ATTESTATION_STATUS_RETENTION_SECONDS
import bg.openwallet.pidprovider.AttestationProfile
import bg.openwallet.pidprovider.AttestationSignerTrust
import bg.openwallet.pidprovider.AttestationStatusResolver
import bg.openwallet.pidprovider.CanonicalPidDecision
import bg.openwallet.pidprovider.CanonicalPidProfile
import bg.openwallet.pidprovider.CanonicalPidSource
import bg.openwallet.pidprovider.DocumentSignerMaterial as PidDocumentSignerMaterial
import bg.openwallet.pidprovider.ExtendedCredentialScope
import bg.openwallet.pidprovider.HttpContractHarness
import bg.openwallet.pidprovider.IssuerNonceTokens as PidNonceTokens
import bg.openwallet.pidprovider.Jose as PidJose
import bg.openwallet.pidprovider.MdocIssuer
import bg.openwallet.pidprovider.PID_MDOC_BATCH_SCOPE
import bg.openwallet.pidprovider.PairState
import bg.openwallet.pidprovider.ParCommand
import bg.openwallet.pidprovider.PidIssuanceService
import bg.openwallet.pidprovider.PidKeyAssurance
import bg.openwallet.pidprovider.SdJwtIssuer
import bg.openwallet.pidprovider.SdJwtSignerMaterial
import bg.openwallet.pidprovider.TokenCommand
import bg.openwallet.pidprovider.UnavailableWalletCleanupCounterpart
import bg.openwallet.pidprovider.VerifiedPoaConsentAuthority
import bg.openwallet.pidprovider.VerifiedUnitInvalidationAuthority
import bg.openwallet.pidprovider.VerifiedWalletCleanup
import bg.openwallet.pidprovider.syntheticCanonicalRecord
import bg.openwallet.walletprovider.Bootstrap
import bg.openwallet.walletprovider.DeviceEvidenceVerifier
import bg.openwallet.walletprovider.DeviceKey
import bg.openwallet.walletprovider.Encoding
import bg.openwallet.walletprovider.InMemoryWalletRepository
import bg.openwallet.walletprovider.IssuanceKind
import bg.openwallet.walletprovider.KeyOperations
import bg.openwallet.walletprovider.P256PublicJwk
import bg.openwallet.walletprovider.PhysicalActivationFixture
import bg.openwallet.walletprovider.SignerBinding
import bg.openwallet.walletprovider.UnitRecord
import bg.openwallet.walletprovider.UnitState
import bg.openwallet.walletprovider.WalletProviderConfig
import bg.openwallet.walletprovider.WalletProviderService
import bg.openwallet.walletprovider.WebAuthnCredential
import bg.openwallet.walletprovider.WebAuthnVerifier
import bg.openwallet.walletprovider.walletProviderApi
import io.ktor.server.cio.CIO
import io.ktor.server.engine.embeddedServer
import kotlinx.coroutines.runBlocking
import tools.jackson.databind.JsonNode
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.file.Files
import java.security.KeyPair
import java.security.SecureRandom
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import java.time.temporal.ChronoUnit
import java.util.Base64

internal fun testMobileIssuanceHttp() {
    val directory = Files.createTempDirectory("bgow-mobile-issuance")
    val now = Instant.now().truncatedTo(ChronoUnit.SECONDS)
    val clock = Clock.fixed(now, ZoneOffset.UTC)
    val random = SecureRandom()
    fun id() = randomB64(16, random)
    val runId = id()
    val poa = buildAppDocumentSignerMaterial(now, runId).first
    val statusExpiry = poa.teardown.plusSeconds(ATTESTATION_STATUS_RETENTION_SECONDS)
    val wallet = walletCerts(now)
    val wiaUri = CanonicalPidProfile.statusUri(CanonicalPidProfile.wiaStatusTemplate, runId, "list-1")
    val kaUri = CanonicalPidProfile.statusUri(CanonicalPidProfile.kaStatusTemplate, runId, "list-1")
    val wiaSigner = "mobile-wia"
    val kaSigner = "mobile-ka"
    val base64 = Base64.getEncoder()
    val walletRoot = base64.encodeToString(wallet.rootCert.encoded)
    val wiaBinding = SignerBinding(wiaSigner, listOf(base64.encodeToString(wallet.wiaCertificate.encoded)), walletRoot)
    val kaBinding = SignerBinding(kaSigner, listOf(base64.encodeToString(wallet.certificate.encoded)), walletRoot)
    val pidNonceKey = generateEcP256()
    val attestNonceKey = generateEcP256()
    val accessTokenKey = generateEcP256()
    val callbackSecret = ByteArray(32).also(random::nextBytes)
    val clientId = CanonicalPidProfile.clientId
    val pidIssuer = CanonicalPidProfile.credentialIssuer
    val extendedIssuer = CanonicalAttestationProfile.issuer
    val repository = InMemoryWalletRepository()
    val adapterKey = generateEcP256()
    val pop = generateEcP256()
    val recovery = generateEcP256()
    val session = randomB64(32, random)
    val unit = UnitRecord(id(), id(), UnitState.OPERATIONAL, WebAuthnCredential(id(), wpJwk(recovery), 0),
        mapOf(WalletProviderService.WIA_POP_HANDLE to DeviceKey(WalletProviderService.WIA_POP_HANDLE, wpJwk(pop))),
        id(), sha256Hex(session.toByteArray(Charsets.US_ASCII)), now, poa.teardown)
    val bootstrap = Bootstrap(id(), "test-enrollment", unit.accountHandle, unit.unitHandle, id(), id(), now, now.plusSeconds(300))
    check(repository.insertBootstrap(bootstrap))
    check(repository.commitActivation(bootstrap.attemptId, "test-activation", unit).newlyCommitted)
    val hardware = PhysicalActivationFixture(now)
    val signingKeys = mapOf(wiaSigner to wallet.wiaLeaf, kaSigner to wallet.leaf)
    val walletService = WalletProviderService(repository, WebAuthnVerifier(clock), DeviceEvidenceVerifier(adapterKey.public),
        object : KeyOperations {
            override fun ready() = true
            override fun signEs256(logicalKeyId: String, signingInput: ByteArray): ByteArray =
                PidJose.signEvidence(signingInput, signingKeys.getValue(logicalKeyId))
        },
        WalletProviderConfig(
            "onboarding-synthetic-v1", clientId, runId, poa.teardown, statusExpiry.plusSeconds(3600),
            wiaUri, kaUri, CanonicalAttestationProfile.kaCertificationUri, CanonicalPidProfile.walletCertificationUri,
            "mobile-contract-test", CanonicalPidProfile.walletLink, wiaBinding, kaBinding, wiaBinding,
            mapOf(IssuanceKind.PID_MDOC to pidIssuer, IssuanceKind.PROOF_OF_AGE to extendedIssuer),
            callbackSecret, strictAssuranceRequired = true,
            issuerNonceVerificationKeys = mapOf(pidIssuer to pidNonceKey.public, extendedIssuer to attestNonceKey.public),
        ), clock, hardwareDeviceEvidenceVerifier = hardware.verifier)
    val walletHttp = embeddedServer(CIO, host = "127.0.0.1", port = 0) { walletProviderApi(walletService) }
    try {
        walletHttp.start(wait = false)
        val walletOrigin = "http://127.0.0.1:${runBlocking { walletHttp.engine.resolvedConnectors().single().port }}"
        HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build().use { client ->
            val mdl = buildIssuerCertPair("mobile-mDL", now, ekuOid = MDL_DS_EKU_OID)
            val ehic = buildIssuerCertPair("mobile-EHIC", now)
            val tls = buildAppTlsMaterial(now)
            val statusResolver = UpstreamStatusResolver { _, _, _, _ -> statusExpiry }
            val configuration = AttestationConfiguration(
                runId, clock, poa.teardown, generateEcP256().public, accessTokenKey.public, wallet.root.public,
                generateEcP256().public, generateEcP256().public, generateEcP256().public, poa, directory.resolve("state.jcs"),
                admittedKaSignerSpkiSha256 = setOf(sha256Hex(wallet.leaf.public.encoded)),
                upstreamStatusResolver = statusResolver,
                mdlSigner = ExtendedDocumentSignerMaterial(ExtendedSignerPurpose.MDL, mdl.leafKey, mdl.leafCert.encoded,
                    mdl.rootCert.encoded, mdl.crl.encoded, poa.teardown),
                ehicSigner = ExtendedDocumentSignerMaterial(ExtendedSignerPurpose.EHIC, ehic.leafKey, ehic.leafCert.encoded,
                    ehic.rootCert.encoded, ehic.crl.encoded, poa.teardown),
                extendedRecordProvider = FixtureAuthoritativeExtendedRecordProvider(clock),
                issuerNonceTokens = IssuerNonceTokens(attestNonceKey, walletOrigin, callbackSecret, client),
                extendedMinimumKeyAssurance = AttestationKeyAssurance.BASIC,
            )
            AttestationApplication.start(configuration, tls.first).use { attestation ->
                val pidDs = buildIssuerCertPair("mobile-PID-DS", now)
                val sd = buildIssuerCertPair("mobile-PID-SD", now)
                val pid = PidIssuanceService(
                    runId, wallet.root.public,
                    CanonicalPidSource { id ->
                        CanonicalPidDecision(syntheticCanonicalRecord(id, now.minusSeconds(30), now.minusSeconds(30), poa.teardown), null)
                    },
                    MdocIssuer(PidDocumentSignerMaterial(
                        deriveKeyVersionId(CanonicalPidProfile.mdocSignerLogicalKeyId, pidDs.leafKey.public),
                        now.minusSeconds(30), poa.teardown, pidDs.leafKey, pidDs.leafCert.encoded, pidDs.rootCert.encoded, pidDs.crl.encoded,
                    ), clock),
                    SdJwtIssuer(SdJwtSignerMaterial(CanonicalPidProfile.sdJwtSignerLogicalKeyId,
                        deriveKeyVersionId(CanonicalPidProfile.sdJwtSignerLogicalKeyId, sd.leafKey.public),
                        sd.leafKey, listOf(sd.leafCert.encoded))),
                    generateEcP256(), clock,
                    attestationProfile = AttestationProfile("mobile-contract-test", CanonicalPidProfile.walletCertificationUri,
                        CanonicalAttestationProfile.kaCertificationUri, wiaUri, kaUri, statusExpiry),
                    poaGrantKey = generateEcP256(),
                    poaTokenKey = accessTokenKey,
                    walletCleanup = VerifiedWalletCleanup(adapterKey.public, clock::instant, UnavailableWalletCleanupCounterpart),
                    consentAuthority = VerifiedPoaConsentAuthority(adapterKey.public, clock::instant),
                    unitInvalidationAuthority = VerifiedUnitInvalidationAuthority(adapterKey.public, clock::instant),
                    attestationSignerTrust = AttestationSignerTrust(wallet.rootCert, setOf(wallet.wiaLeaf.public), setOf(wallet.leaf.public)),
                    attestationStatusResolver = AttestationStatusResolver { _, _, _, _ -> statusExpiry },
                    plannedTeardown = poa.teardown,
                    extendedScopes = ExtendedCredentialScope.entries.toSet(),
                    issuerNonceTokens = PidNonceTokens(pidNonceKey, walletOrigin, callbackSecret, client),
                    standaloneMinimumKeyAssurance = PidKeyAssurance.ENHANCED_BASIC,
                )
                HttpContractHarness(pid).use { pidHttp ->
                    val mobile = MobileHttpWallet(client, walletOrigin, session, clock)
                    val attestationHttp = SimpleH2Client(attestation.localPort, tls.second)
                    val metadata = attestationHttp.exchange("GET", "/openid4vci/$runId/extended-credential-configurations")
                    check(metadata.status == 200)
                    val endpoint = URI(JSON.readTree(metadata.body)["nonce_endpoint"].asString())
                    check(endpoint.toString() == "$extendedIssuer/openid4vci/$runId/extended/nonce")
                    val plainHeaders = listOf("cache-control" to "no-store", "accept-encoding" to "gzip", "content-length" to "0")
                    val allNonces = mutableSetOf<String>()

                    val dpop = generateEcP256()
                    fun authorize(scope: String, instance: KeyPair, proveInstance: Boolean): Triple<String, String, String> {
                        val wia = mobile.wia(instance, proveInstance)
                        fun popProof() = Jose.sign(
                            JSON.createObjectNode().put("alg", "ES256").put("typ", CanonicalPidProfile.wiaPopType),
                            JSON.createObjectNode().put("iat", now.epochSecond).put("jti", id())
                                .put("iss", clientId).put("aud", CanonicalPidProfile.authorizationServerIssuer), instance,
                        )
                        val verifier = randomB64(32, random)
                        val par = pidHttp.parExtended(ParCommand(
                            runId, id(), pid.oauthEndpoint(runId, "par"), wia, popProof(), PublicJwk.fromKey(dpop.public).thumbprint(),
                            "", "", listOf(scope), codeChallenge = sha256B64(verifier), stateValue = randomB64(32, random),
                        ))
                        val authorized = pidHttp.authorizeExtended(runId, par.requestUri, clientId)
                        val tokenEndpoint = pid.oauthEndpoint(runId, "token")
                        val response = pidHttp.tokenExtended(TokenCommand(runId, checkNotNull(authorized.authorizationCode),
                            tokenEndpoint, wia, popProof(), mobile.dpop(dpop, tokenEndpoint), verifier),
                            mapOf("Cache-Control" to "no-store", "Accept-Encoding" to "gzip"))
                        check(response["scope"].asString() == scope)
                        return Triple(par.issuanceId, wia, response["access_token"].asString())
                    }

                    val (issuanceId, wia, token) = authorize(PID_MDOC_BATCH_SCOPE, pop, proveInstance = false)
                    val pidNonce = pidHttp.nonce(runId, mapOf("Cache-Control" to "no-store", "Accept-Encoding" to "gzip")).nonce
                    check(allNonces.add(pidNonce))
                    val holders = List(10) { generateEcP256() }
                    val signed = Jose.decode(pidNonce)
                    check(signed.payload["iss"].asString() == pidIssuer)
                    val forged = Jose.sign(signed.header, signed.payload, generateEcP256())
                    check(mobile.keyReply(holders, forged).statusCode() == 400)
                    val androidEvidence = JSON.readTree(
                        hardware.androidHolderAttestation(holders, sha256(pidNonce.toByteArray(Charsets.US_ASCII))),
                    )
                    val ka = mobile.ka(holders, pidNonce, androidEvidence)
                    val resigned = Jose.sign(signed.header, signed.payload, pidNonceKey)
                    check(resigned != pidNonce && mobile.keyReply(holders, resigned).statusCode() != 200)
                    val batchEndpoint = pid.batchCredentialEndpoint(runId)
                    val batch = pidHttp.exchange("POST", URI(batchEndpoint).rawPath,
                        mobile.credentialBody(PID_MDOC_BATCH_SCOPE, holders, ka, pidNonce, pidIssuer),
                        mapOf("Content-Type" to "application/json", "Authorization" to "DPoP $token",
                            "DPoP" to mobile.dpop(dpop, batchEndpoint, token), "OAuth-Client-Attestation" to wia),
                        batchEndpoint)
                    check(batch.statusCode() == 200 && JSON.readTree(batch.body())["issued_count"].asInt() == 10)
                    check(pid.view(issuanceId).state == PairState.ACTIVE)

                    val freshInstance = generateEcP256()
                    for (kind in ExtendedCredentialKind.entries) {
                        val (_, _, extendedToken) = authorize(kind.configurationId, freshInstance, proveInstance = true)
                        val nonceResponse = attestationHttp.exchange("POST", endpoint.rawPath, ByteArray(0), plainHeaders)
                        check(nonceResponse.status == 200 && nonceResponse.headers["cache-control"] == "no-store" &&
                            nonceResponse.headers["content-encoding"] == null)
                        val nonce = JSON.readTree(nonceResponse.body)["c_nonce"].asString()
                        check(allNonces.add(nonce) && Jose.decode(nonce).payload["iss"].asString() == extendedIssuer)
                        val holder = listOf(generateEcP256())
                        val extendedKa = mobile.ka(holder, nonce)
                        val url = "$extendedIssuer/openid4vci/$runId/${kind.pathSegment}"
                        val body = mobile.credentialBody(kind.configurationId, holder, extendedKa, nonce, extendedIssuer)
                        val credential = attestationHttp.exchange("POST", URI(url).rawPath, body,
                            listOf("content-type" to "application/json", "content-length" to body.size.toString(),
                                "authorization" to "DPoP $extendedToken", "dpop" to mobile.dpop(dpop, url, extendedToken)))
                        check(credential.status == 200 && JSON.readTree(credential.body)["credential"].asString().isNotBlank())
                    }
                    val stored = checkNotNull(repository.findUnit(unit.unitHandle))
                    check(stored.deviceKeys.size == 14 && stored.deviceKeys[WalletProviderService.WIA_POP_HANDLE]?.publicKey == wpJwk(pop))
                    check(stored.deviceKeys.values.any { it.publicKey == wpJwk(freshInstance) })
                }
            }
        }
    } finally {
        walletHttp.stop(50, 500)
        Files.walk(directory).use { it.sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists) }
    }
}

private fun wpJwk(key: KeyPair): P256PublicJwk = PublicJwk.fromKey(key.public).let { P256PublicJwk(it.x, it.y) }

private class MobileHttpWallet(
    private val http: HttpClient,
    private val origin: String,
    private val session: String,
    private val clock: Clock,
) {
    private val random = SecureRandom()
    private fun post(path: String, body: JsonNode): HttpResponse<ByteArray> = http.send(
        HttpRequest.newBuilder(URI("$origin/v1/unit/credential-attestations/$path"))
            .header("Content-Type", "application/json").header("Authorization", "Bearer $session")
            .header("Cache-Control", "no-store").header("Accept-Encoding", "gzip")
            .POST(HttpRequest.BodyPublishers.ofByteArray(Jcs.encode(body))).build(),
        HttpResponse.BodyHandlers.ofByteArray(),
    )

    private fun possession(key: KeyPair, nonce: String?): String {
        val now = clock.instant()
        return Jose.sign(
            JSON.createObjectNode().put("alg", "ES256").put("typ", "bgow-wallet-key-proof+jwt"),
            JSON.createObjectNode().put("ath", Encoding.base64Url(Encoding.sha256(session.toByteArray(Charsets.US_ASCII))))
                .put("iat", now.epochSecond).put("exp", now.plusSeconds(60).epochSecond)
                .also { claims -> nonce?.let { claims.put("nonce", it) } }, key,
        )
    }

    fun wia(key: KeyPair, prove: Boolean): String = post("wallet-instance",
        JSON.createObjectNode().set("jwk", PublicJwk.fromKey(key.public).node()).also {
            if (prove) it.put("proof_jwt", possession(key, null))
        }).compact("wallet_instance_attestation")

    fun keyReply(keys: List<KeyPair>, nonce: String, hardwareEvidence: JsonNode? = null): HttpResponse<ByteArray> = post("key",
        JSON.createObjectNode().put("nonce", nonce)
            .set("keys", JSON.createArrayNode().also { a -> keys.forEach { a.add(PublicJwk.fromKey(it.public).node()) } })
            .set("key_proofs", JSON.createArrayNode().also { a -> keys.forEach { a.add(possession(it, nonce)) } })
            .also { request -> hardwareEvidence?.let { request.set("hardware_attestation", it) } })

    fun ka(keys: List<KeyPair>, nonce: String, hardwareEvidence: JsonNode? = null): String =
        keyReply(keys, nonce, hardwareEvidence).compact("key_attestation").also {
            val claims = Jose.decode(it).payload
            val assurance = if (hardwareEvidence == null) "iso_18045_basic" else "iso_18045_enhanced-basic"
            check(claims["nonce"].asString() == nonce && claims["key_storage"][0].asString() == assurance)
        }

    fun dpop(key: KeyPair, endpoint: String, token: String? = null): String = Jose.sign(
        JSON.createObjectNode().put("alg", "ES256").put("typ", "dpop+jwt").set("jwk", PublicJwk.fromKey(key.public).node()),
        JSON.createObjectNode().put("htm", "POST").put("htu", endpoint).put("iat", clock.instant().epochSecond)
            .put("jti", randomB64(16, random)).also { claims -> token?.let { claims.put("ath", sha256B64(it)) } }, key,
    )

    fun credentialBody(scope: String, keys: List<KeyPair>, ka: String, nonce: String, issuer: String): ByteArray =
        Jcs.encode(JSON.createObjectNode().put("credential_configuration_id", scope).set("proofs",
            JSON.createObjectNode().set("jwt", JSON.createArrayNode().also { a ->
                keys.forEach { key -> a.add(Jose.sign(
                    JSON.createObjectNode().put("alg", "ES256").put("typ", CanonicalAttestationProfile.proofType)
                        .put("key_attestation", ka).set("jwk", PublicJwk.fromKey(key.public).node()),
                    JSON.createObjectNode().put("aud", issuer).put("iat", clock.instant().epochSecond).put("nonce", nonce), key,
                )) }
            }),
        ))

    private fun HttpResponse<ByteArray>.compact(field: String): String {
        check(statusCode() == 200) { "$field returned ${statusCode()} ${String(body())}" }
        return JSON.readTree(body())[field].asString()
    }
}
