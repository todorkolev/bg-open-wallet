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
import bg.openwallet.pidprovider.MemoryPidPersistence
import bg.openwallet.pidprovider.PidStateStore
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
import bg.openwallet.walletprovider.EmbeddedPostgres
import bg.openwallet.walletprovider.JdbcLifecycleStore
import bg.openwallet.walletprovider.JdbcWalletRepository
import bg.openwallet.walletprovider.HolderAssertion
import bg.openwallet.walletprovider.IssuanceKind
import bg.openwallet.walletprovider.KeyOperations
import bg.openwallet.walletprovider.LifecycleReceiptAuthenticator
import bg.openwallet.walletprovider.P256PublicJwk
import bg.openwallet.walletprovider.PhysicalActivationFixture
import bg.openwallet.walletprovider.SELFCARE_ORIGIN
import bg.openwallet.walletprovider.SELFCARE_RP_ID
import bg.openwallet.walletprovider.SignerBinding
import bg.openwallet.walletprovider.TerminalCommand
import bg.openwallet.walletprovider.UnitRecord
import bg.openwallet.walletprovider.UnitState
import bg.openwallet.walletprovider.WalletLifecycleService
import bg.openwallet.walletprovider.WalletProviderConfig
import bg.openwallet.walletprovider.WalletProviderService
import bg.openwallet.walletprovider.WebAuthnCredential
import bg.openwallet.walletprovider.WebAuthnVerifier
import bg.openwallet.walletprovider.walletProviderApi
import bg.openwallet.statusservice.InMemoryPublishedObjectStore
import bg.openwallet.statusservice.InMemorySnapshotPersistence
import bg.openwallet.statusservice.PairSnapshotHeartbeatPublisher
import bg.openwallet.statusservice.PoaInternalLifecycle
import bg.openwallet.statusservice.PoaLifecycleHttp
import bg.openwallet.statusservice.PrivateOperationSeal
import bg.openwallet.statusservice.ProjectionSigner
import bg.openwallet.statusservice.R2dbcStatusRepository
import bg.openwallet.statusservice.StatusRuntimeInputs
import bg.openwallet.statusservice.StatusStateStore
import bg.openwallet.statusservice.TrustProjectionAuthority
import bg.openwallet.statusservice.UpstreamState
import bg.openwallet.statusservice.UpstreamStatusReader
import bg.openwallet.statusservice.poaLifecycleRouter
import com.sun.net.httpserver.HttpServer
import io.r2dbc.spi.ConnectionFactories
import io.ktor.server.cio.CIO
import io.ktor.server.engine.embeddedServer
import kotlinx.coroutines.runBlocking
import org.flywaydb.core.Flyway
import org.springframework.http.server.reactive.ReactorHttpHandlerAdapter
import org.springframework.r2dbc.connection.R2dbcTransactionManager
import org.springframework.r2dbc.core.DatabaseClient
import org.springframework.transaction.reactive.TransactionalOperator
import org.springframework.web.reactive.function.server.RouterFunctions
import tools.jackson.databind.JsonNode
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.ByteBuffer
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyStore
import java.security.cert.X509Certificate
import java.security.KeyPair
import java.security.SecureRandom
import java.security.Signature
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset
import java.time.temporal.ChronoUnit
import java.util.Base64
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory

internal fun testMobileIssuanceHttp() {
    val directory = Files.createTempDirectory("bgow-mobile-issuance")
    val postgresScratch = System.getProperty("bgow.attestation-provider.postgres-scratch")?.let(Path::of)
        ?: directory.resolve("postgres")
    try {
        EmbeddedPostgres.withStarted(postgresScratch) { database ->
            Flyway.configure().dataSource(database.jdbcUrl, database.user, database.password)
                .locations("filesystem:services/wallet-provider/src/main/resources/db/migration").load().migrate()
            testMobileIssuanceHttp(directory, database)
        }
    } finally {
        Files.walk(directory).use { it.sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists) }
    }
}

private fun testMobileIssuanceHttp(directory: Path, database: EmbeddedPostgres) {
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
    val longPidHost = listOf("p".repeat(63), "i".repeat(63), "d".repeat(63), "egov", "bg").joinToString(".")
    val pidIssuer = configuredPidPublicOrigin(mapOf(
        "BGOW_PID_PUBLIC_ORIGIN" to "https://$longPidHost:443",
        "BGOW_ENVIRONMENT" to "prod",
    ))
    check(pidIssuer == "https://$longPidHost")
    val port = ServerSocket(0).use { it.localPort }
    val extendedIssuer = "https://localhost:$port"
    val lifecycle = JdbcLifecycleStore(database.jdbcUrl, database.user, database.password, clock)
    val repository = JdbcWalletRepository(database.jdbcUrl, database.user, database.password, lifecycleStore = lifecycle)
    val adapterKey = generateEcP256()
    val pop = generateEcP256()
    val recovery = generateEcP256()
    val secondaryHolder = generateEcP256()
    val session = randomB64(32, random)
    val unit = UnitRecord(id(), id(), UnitState.OPERATIONAL, WebAuthnCredential(id(), wpJwk(recovery), 0),
        mapOf(
            WalletProviderService.WIA_POP_HANDLE to DeviceKey(WalletProviderService.WIA_POP_HANDLE, wpJwk(pop)),
            "secondary-holder" to DeviceKey("secondary-holder", wpJwk(secondaryHolder)),
        ),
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
            MobileNonceCallbackProxy(walletOrigin, client).use { callback ->
                MobileWiaStatusServer(database, runId, poa.teardown, clock).use { status ->
                    val mdl = buildIssuerCertPair("mobile-mDL", now, ekuOid = MDL_DS_EKU_OID)
                    val ehic = buildIssuerCertPair("mobile-EHIC", now, sanDnsNames = listOf(URI(extendedIssuer).host))
                    val tls = buildAppTlsMaterial(now, "localhost")
                    val statusResolver = UpstreamStatusResolver { _, _, _, _ -> statusExpiry }
                    val configuration = AttestationConfiguration(
                        runId, clock, poa.teardown, generateEcP256().public, accessTokenKey.public, wallet.root.public,
                        generateEcP256().public, generateEcP256().public, generateEcP256().public, poa, directory.resolve("state.jcs"),
                        admittedKaSignerSpkiSha256 = setOf(sha256Hex(wallet.leaf.public.encoded)),
                        statusLifecycle = HttpStatusLifecycleCounterpart(status.endpoint, status.bearer, client),
                        upstreamStatusResolver = statusResolver,
                        extendedAuthority = URI(extendedIssuer).authority,
                        nonceSources = NonceSourcePolicy.DIRECT,
                        maxNoncesPerSource = 4,
                        pidIssuer = pidIssuer,
                        mdlSigner = ExtendedDocumentSignerMaterial(ExtendedSignerPurpose.MDL, mdl.leafKey, mdl.leafCert.encoded,
                            mdl.rootCert.encoded, mdl.crl.encoded, poa.teardown),
                        ehicSigner = ExtendedDocumentSignerMaterial(ExtendedSignerPurpose.EHIC, ehic.leafKey, ehic.leafCert.encoded,
                            ehic.rootCert.encoded, ehic.crl.encoded, poa.teardown),
                        extendedRecordProvider = FixtureAuthoritativeExtendedRecordProvider(clock),
                        issuerNonceTokens = IssuerNonceTokens(
                            attestNonceKey, callback.origin, callbackSecret, client, allowLoopbackHttpForTest = true,
                        ),
                    )
                    AttestationApplication.start(configuration, tls.first, extendedPort = port).use { attestation ->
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
                            generateEcP256(), clock, store = PidStateStore(MemoryPidPersistence(nonceCapacity = 4)),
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
                            issuerNonceTokens = PidNonceTokens(
                                pidNonceKey, callback.origin, callbackSecret, client, allowLoopbackHttpForTest = true,
                            ),
                            publicOrigin = pidIssuer,
                        )
                        HttpContractHarness(pid, advertiseBatchMetadata = "true").use { pidHttp ->
                            val mobile = MobileHttpWallet(client, walletOrigin, session, clock)
                            check(attestation.extendedLocalPort == port)
                            standardMobileHttp(tls.second).use { attestationHttp ->
                                val metadata = attestationHttp.exchange("GET", "$extendedIssuer/.well-known/openid-credential-issuer")
                                check(metadata.statusCode() == 200 && metadata.version() == HttpClient.Version.HTTP_2)
                                val metadataBody = JSON.readTree(metadata.body())
                                check(metadataBody["credential_issuer"].asString() == extendedIssuer)
                                check(metadataBody["authorization_servers"][0].asString() == pidIssuer)
                                check(metadataBody["credential_configurations_supported"].has(MDL_DOC_TYPE))
                                check(metadataBody["credential_configurations_supported"].has(EHIC_VCT))
                                val endpoint = metadataBody["nonce_endpoint"].asString()
                                check(endpoint == "$extendedIssuer/openid4vci/$runId/extended/nonce")
                                standardMobileHttp(tls.second, HttpClient.Version.HTTP_1_1).use { http1 ->
                                    val response = http1.exchange("GET", "$extendedIssuer/.well-known/openid-credential-issuer")
                                    check(response.statusCode() == 200 && response.version() == HttpClient.Version.HTTP_1_1)
                                }
                                val oauth = pidHttp.exchange("GET", "/.well-known/oauth-authorization-server", ByteArray(0), emptyMap(), pidIssuer)
                                val oauthMetadata = JSON.readTree(oauth.body())
                                check(oauth.statusCode() == 200 && oauthMetadata["issuer"].asString() == pidIssuer)
                                val oauthEndpoints = mapOf("pushed_authorization_request_endpoint" to "par", "authorization_endpoint" to "authorize",
                                    "token_endpoint" to "token", "jwks_uri" to "jwks.json")
                                oauthEndpoints.forEach { (field, leaf) -> check(oauthMetadata[field].asString() == "$pidIssuer/oauth/$runId/$leaf") }
                                val oid4vci = pidHttp.exchange("GET", "/.well-known/openid-credential-issuer", ByteArray(0), emptyMap(), pidIssuer)
                                val pidMetadata = JSON.readTree(oid4vci.body())
                                check(oid4vci.statusCode() == 200 && pidMetadata["credential_issuer"].asString() == pidIssuer)
                                check(pidMetadata["authorization_servers"][0].asString() == pidIssuer)
                                val pidEndpoints = mapOf("nonce_endpoint" to "nonce", "mobile_nonce_endpoint" to "signed-nonce",
                                    "signed_nonce_endpoint" to "signed-nonce", "credential_endpoint" to "credential",
                                    "batch_credential_endpoint" to "pid-batch-credential")
                                pidEndpoints.forEach { (field, leaf) ->
                                    check(pidMetadata[field].asString() == "$pidIssuer/openid4vci/$runId/$leaf")
                                }
                                check(pidMetadata["batch_credential_issuance"]["batch_size"].asInt() == 12)
                                val pidSignedEndpoint = pidMetadata["mobile_nonce_endpoint"].asString()
                                fun signedPidNonce() = pidHttp.exchange("POST", URI(pidSignedEndpoint).rawPath, ByteArray(0),
                                    mapOf("Cache-Control" to "no-store", "Accept-Encoding" to "gzip"), pidSignedEndpoint, returnErrors = true)
                                val allNonces = mutableSetOf<String>()
                                val plainHeaders = mapOf("Cache-Control" to "no-store", "Accept-Encoding" to "gzip")
                                repeat(5) {
                                    check(signedPidNonce().statusCode() == 503)
                                    check(attestationHttp.exchange("POST", endpoint, headers = plainHeaders).statusCode() == 503)
                                }
                                callback.reject.set(false)
                                val canonicalNonce = pidHttp.nonce(runId).nonce
                                check(decodeBase64Url(canonicalNonce).size == 32)
                                check(allNonces.add(canonicalNonce))

                                val dpop = generateEcP256()
                                fun authorize(scope: String, instance: KeyPair, authorizer: KeyPair? = null): Triple<String, String, String> {
                                    val wia = mobile.wia(instance, authorizer)
                                    fun popProof() = Jose.sign(
                                        JSON.createObjectNode().put("alg", "ES256").put("typ", CanonicalPidProfile.wiaPopType),
                                        JSON.createObjectNode().put("iat", now.epochSecond).put("jti", id())
                                            .put("iss", clientId).put("aud", pidIssuer), instance,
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

                                val (issuanceId, wia, token) = authorize(PID_MDOC_BATCH_SCOPE, pop)
                                val pidNonceReply = signedPidNonce()
                                check(pidNonceReply.statusCode() == 200)
                                val pidNonce = JSON.readTree(pidNonceReply.body())["c_nonce"].asString()
                                check(allNonces.add(pidNonce))
                                val holders = listOf(secondaryHolder) + List(11) { generateEcP256() }
                                val signed = Jose.decode(pidNonce)
                                check(signed.payload["iss"].asString() == pidIssuer)
                                val forged = Jose.sign(signed.header, signed.payload, generateEcP256())
                                check(mobile.keyReply(holders, forged).statusCode() == 400)
                                val androidEvidence = JSON.readTree(
                                    hardware.androidHolderAttestation(holders, sha256(pidNonce.toByteArray(Charsets.US_ASCII)), strongBox = true),
                                )
                                val ka = mobile.ka(holders, pidNonce, androidEvidence)
                                val resigned = Jose.sign(signed.header, signed.payload, pidNonceKey)
                                check(resigned != pidNonce && mobile.keyReply(holders, resigned).statusCode() != 200)
                                val batchEndpoint = pid.batchCredentialEndpoint(runId)
                                fun submitBatch(body: ByteArray) = pidHttp.exchange("POST", URI(batchEndpoint).rawPath, body,
                                    mapOf("Content-Type" to "application/json", "Authorization" to "DPoP $token",
                                        "DPoP" to mobile.dpop(dpop, batchEndpoint, token), "OAuth-Client-Attestation" to wia),
                                    batchEndpoint, returnErrors = true)
                                val wrongAudience = mobile.credentialBody(PID_MDOC_BATCH_SCOPE, holders, ka, pidNonce, CanonicalPidProfile.credentialIssuer)
                                check(submitBatch(wrongAudience).statusCode() == 400)
                                val otherNonceReply = signedPidNonce()
                                check(otherNonceReply.statusCode() == 200)
                                val otherNonce = JSON.readTree(otherNonceReply.body())["c_nonce"].asString()
                                val wrongNonce = submitBatch(mobile.credentialBody(PID_MDOC_BATCH_SCOPE, holders, ka, otherNonce, pidIssuer))
                                check(wrongNonce.statusCode() == 400 && JSON.readTree(wrongNonce.body())["error"].asString() == "invalid_proof")
                                check(submitBatch(ByteArray(131_073) { ' '.code.toByte() }).statusCode() == 400)
                                val maxBatch = mobile.credentialBody(PID_MDOC_BATCH_SCOPE, holders, ka, pidNonce, pidIssuer)
                                check(maxBatch.size in 65_537..131_072) { "unexpected 12-key request size: ${maxBatch.size}" }
                                val batch = submitBatch(maxBatch)
                                check(batch.statusCode() == 200 && JSON.readTree(batch.body())["issued_count"].asInt() == 12) {
                                    "12-key batch (${maxBatch.size} bytes) returned ${batch.statusCode()} ${String(batch.body())}"
                                }
                                check(pid.view(issuanceId).state == PairState.ACTIVE)
                                val reuse = mobile.keyReply(listOf(secondaryHolder), otherNonce)
                                check(reuse.statusCode() == 409 &&
                                    JSON.readTree(reuse.body())["code"].asString() == "UNIT_KEY_CLONING_FORBIDDEN")
                                println("PROOF signed-mobile-pid-batch holder_keys=12 full_key_attestation_per_proof=true body_bytes=${maxBatch.size} limit=131072")
                                check(decodeBase64Url(pidHttp.nonce(runId).nonce).size == 32)

                                val freshInstance = generateEcP256()
                                check(mobile.wiaReply(freshInstance, prove = true).statusCode() == 401)
                                check(mobile.wiaReply(freshInstance, prove = true, authorizer = freshInstance).statusCode() == 400)

                                fun nonce(): String {
                                    val reply = attestationHttp.exchange("POST", endpoint, headers = plainHeaders)
                                    check(reply.statusCode() == 200 && reply.version() == HttpClient.Version.HTTP_2 &&
                                        reply.headers().firstValue("cache-control").orElse(null) == "no-store" &&
                                        reply.headers().firstValue("content-encoding").isEmpty)
                                    val nonce = JSON.readTree(reply.body())["c_nonce"].asString()
                                    check(allNonces.add(nonce) && Jose.decode(nonce).payload["iss"].asString() == extendedIssuer)
                                    return nonce
                                }
                                fun redeem(kind: ExtendedCredentialKind, extendedToken: String, strongBox: Boolean): HttpResponse<ByteArray> {
                                    val nonce = nonce()
                                    val holder = listOf(generateEcP256())
                                    val evidence = if (strongBox) JSON.readTree(hardware.androidHolderAttestation(holder,
                                        sha256(nonce.toByteArray(Charsets.US_ASCII)), strongBox = true)) else null
                                    val extendedKa = mobile.ka(holder, nonce, evidence)
                                    val url = metadataBody["credential_endpoint"].asString()
                                    check(url == "$extendedIssuer/openid4vci/$runId/extended/credential")
                                    val body = mobile.credentialBody(kind.configurationId, holder, extendedKa, nonce, extendedIssuer)
                                    return attestationHttp.exchange("POST", url, body,
                                        mapOf("content-type" to "application/json", "authorization" to "DPoP $extendedToken",
                                            "dpop" to mobile.dpop(dpop, url, extendedToken)))
                                }
                                for (kind in ExtendedCredentialKind.entries) {
                                    val (_, issuedWia, extendedToken) = authorize(kind.configurationId, freshInstance, pop)
                                    val claims = Jose.decode(extendedToken).payload
                                    check(claims["wia_sha256"].asString() == sha256Hex(issuedWia.toByteArray(Charsets.US_ASCII)))
                                    if (kind == ExtendedCredentialKind.MDL) {
                                        val basic = redeem(kind, extendedToken, strongBox = false)
                                        check(basic.statusCode() == 400 &&
                                            JSON.readTree(basic.body())["error"].asString() == "INSUFFICIENT_KEY_ASSURANCE")
                                        val unbound = Jose.decode(extendedToken).let { tokenJws ->
                                            tokenJws.payload.remove("wia_sha256")
                                            Jose.sign(tokenJws.header, tokenJws.payload, accessTokenKey)
                                        }
                                        val missingDigest = redeem(kind, unbound, strongBox = true)
                                        check(missingDigest.statusCode() == 401 && JSON.readTree(missingDigest.body())["error"].asString() == "wrong_ath")
                                    }
                                    val credential = redeem(kind, extendedToken, strongBox = true)
                                    check(credential.statusCode() == 200 && JSON.readTree(credential.body())["credential"].asString().isNotBlank()) {
                                        "${kind.name} returned ${credential.statusCode()} ${String(credential.body())}"
                                    }
                                    val list = JSON.readTree(credential.body())["status"]["uri"].asString()
                                    check(attestationHttp.exchange("GET", list).statusCode() == 200)
                                }
                                val stored = checkNotNull(repository.findUnit(unit.unitHandle))
                                check(stored.deviceKeys[WalletProviderService.WIA_POP_HANDLE]?.publicKey == wpJwk(pop))
                                check(stored.deviceKeys.values.any { it.publicKey == wpJwk(freshInstance) })
                                val (_, wiaToRevoke, tokenToRevoke) = authorize(EHIC_VCT, pop)
                                val wiaDigest = sha256Hex(wiaToRevoke.toByteArray(Charsets.US_ASCII))
                                val wiaStatusCounterpart = HttpStatusLifecycleCounterpart(status.endpoint, status.bearer, client)
                                check(wiaStatusCounterpart.resolveWiaStatus(runId, wiaDigest).uri == wiaUri)
                                val revocationNonce = nonce()
                                val revokedHolder = listOf(generateEcP256())
                                val evidence = JSON.readTree(hardware.androidHolderAttestation(revokedHolder,
                                    sha256(revocationNonce.toByteArray(Charsets.US_ASCII)), strongBox = true))
                                val revokedKa = mobile.ka(revokedHolder, revocationNonce, evidence)
                                revokeMobileUnit(WalletLifecycleService(clock, lifecycle, LifecycleReceiptAuthenticator(callbackSecret)),
                                    unit, recovery)
                                val url = metadataBody["ehic_credential_endpoint"].asString()
                                val rejected = attestationHttp.exchange("POST", url,
                                    mobile.credentialBody(EHIC_VCT, revokedHolder, revokedKa, revocationNonce, extendedIssuer),
                                    mapOf("content-type" to "application/json", "authorization" to "DPoP $tokenToRevoke",
                                        "dpop" to mobile.dpop(dpop, url, tokenToRevoke)))
                                check(rejected.statusCode() == 403 && JSON.readTree(rejected.body())["error"].asString() == "wia_revoked")
                                check(attestation.service.nonceState(revocationNonce)?.requestDigest == null)
                            }
                        }
                    }
                }
            }
        }
    } finally {
        walletHttp.stop(50, 500)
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

    fun wia(key: KeyPair, authorizer: KeyPair?): String =
        wiaReply(key, authorizer != null, authorizer).compact("wallet_instance_attestation")

    fun wiaReply(key: KeyPair, prove: Boolean, authorizer: KeyPair? = null): HttpResponse<ByteArray> = post("wallet-instance",
        JSON.createObjectNode().set("jwk", PublicJwk.fromKey(key.public).node()).also { request ->
            if (prove) request.put("proof_jwt", possession(key, null))
            if (authorizer != null) {
                val now = clock.instant()
                request.put("unit_authorization_proof", Jose.sign(
                    JSON.createObjectNode().put("alg", "ES256").put("typ", "bgow-wallet-key-authorization+jwt"),
                    JSON.createObjectNode().put("ath", Encoding.base64Url(Encoding.sha256(session.toByteArray(Charsets.US_ASCII))))
                        .put("iat", now.epochSecond).put("exp", now.plusSeconds(60).epochSecond)
                        .put("jkt", PublicJwk.fromKey(key.public).thumbprint()), authorizer,
                ))
            }
        })

    fun keyReply(keys: List<KeyPair>, nonce: String, hardwareEvidence: JsonNode? = null): HttpResponse<ByteArray> = post("key",
        JSON.createObjectNode().put("nonce", nonce)
            .set("keys", JSON.createArrayNode().also { a -> keys.forEach { a.add(PublicJwk.fromKey(it.public).node()) } })
            .set("key_proofs", JSON.createArrayNode().also { a -> keys.forEach { a.add(possession(it, nonce)) } })
            .also { request -> hardwareEvidence?.let { request.set("hardware_attestation", it) } })

    fun ka(keys: List<KeyPair>, nonce: String, hardwareEvidence: JsonNode? = null): String =
        keyReply(keys, nonce, hardwareEvidence).compact("key_attestation").also {
            val claims = Jose.decode(it).payload
            val assurance = if (hardwareEvidence == null) "iso_18045_basic" else "iso_18045_high"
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

private fun revokeMobileUnit(lifecycle: WalletLifecycleService, unit: UnitRecord, recovery: KeyPair) {
    val source = "127.0.0.1"
    val challenge = lifecycle.issueChallenge(unit.accountHandle, unit.unitHandle, source)
    val clientData = Jcs.encode(JSON.createObjectNode().put("type", "webauthn.get").put("challenge", challenge.challenge)
        .put("origin", SELFCARE_ORIGIN).put("crossOrigin", false))
    val authData = sha256(SELFCARE_RP_ID.toByteArray(Charsets.UTF_8)) +
        byteArrayOf(0x05) + ByteBuffer.allocate(4).putInt(1).array()
    val signature = Signature.getInstance("SHA256withECDSA").run {
        initSign(recovery.private)
        update(authData + sha256(clientData))
        sign()
    }
    val assertion = HolderAssertion("mobile-revoke", unit.unitHandle, unit.accountHandle, unit.webAuthn.credentialId,
        challenge.challengeId, source, clientData, authData, signature)
    check(lifecycle.terminalize(TerminalCommand("mobile-revoke", assertion, "binding")).state == UnitState.REVOKED)
}

private fun standardMobileHttp(root: X509Certificate, version: HttpClient.Version = HttpClient.Version.HTTP_2): HttpClient {
    val store = KeyStore.getInstance("PKCS12").apply { load(null, null); setCertificateEntry("attestation-root", root) }
    val trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(store) }
    val tls = SSLContext.getInstance("TLSv1.3").apply { init(null, trust.trustManagers, null) }
    return HttpClient.newBuilder().version(version).sslContext(tls).connectTimeout(Duration.ofSeconds(5)).build()
}

private fun HttpClient.exchange(
    method: String, uri: String, body: ByteArray = ByteArray(0), headers: Map<String, String> = emptyMap(),
): HttpResponse<ByteArray> {
    val request = HttpRequest.newBuilder(URI(uri)).timeout(Duration.ofSeconds(15))
    headers.forEach { (name, value) -> request.header(name, value) }
    request.method(method, if (body.isEmpty()) HttpRequest.BodyPublishers.noBody() else HttpRequest.BodyPublishers.ofByteArray(body))
    return send(request.build(), HttpResponse.BodyHandlers.ofByteArray())
}

private class MobileNonceCallbackProxy(walletOrigin: String, client: HttpClient) : AutoCloseable {
    private val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
    val reject = AtomicBoolean(true)
    val origin = "http://127.0.0.1:${server.address.port}"

    init {
        val path = "/internal/v1/issuer-nonces"
        server.createContext(path) { request ->
            request.use {
                val bytes = request.requestBody.readAllBytes()
                val status = if (reject.get()) 503 else client.exchange("POST", "$walletOrigin$path", bytes,
                    listOf("Content-Type", "X-BGOW-Issuer-Timestamp", "X-BGOW-Issuer-Signature")
                        .associateWith { request.requestHeaders.getFirst(it) }).statusCode()
                request.sendResponseHeaders(status, -1)
            }
        }
        server.start()
    }

    override fun close() = server.stop(0)
}

private class MobileWiaStatusServer(database: EmbeddedPostgres, runId: String, teardown: Instant, clock: Clock) : AutoCloseable {
    val bearer = "mobile-issuance-status-test"

    private val server = run {
        val connections = ConnectionFactories.get("r2dbc:postgresql://${database.user}@127.0.0.1:${database.port}/${database.database}")
        val databaseClient = DatabaseClient.create(connections)
        val transactions = TransactionalOperator.create(R2dbcTransactionManager(connections))
        val repository = R2dbcStatusRepository(databaseClient, transactions)
        val seal = PrivateOperationSeal.inMemoryForTest()
        val inputs = StatusRuntimeInputs(CanonicalAttestationProfile.profileId, runId, clock.instant().minusSeconds(1),
            teardown, emptyList(), object : TrustProjectionAuthority {
                override fun requireCurrent(logicalKeyId: String, keyVersionId: String) = error("No publication in WIA lookup")
            }, InMemorySnapshotPersistence(), InMemoryPublishedObjectStore(), PairSnapshotHeartbeatPublisher {},
            UpstreamStatusReader { UpstreamState.VALID }, clock)
        val unusedSigner = object : ProjectionSigner {
            override val logicalKeyId: String get() = error("No signing in WIA lookup")
            override val keyVersionId: String get() = error("No signing in WIA lookup")
            override fun publicKeySpki(): ByteArray = error("No signing in WIA lookup")
            override fun leafCertificateDer(): ByteArray = error("No signing in WIA lookup")
            override fun signP1363(signingInput: ByteArray): ByteArray = error("No signing in WIA lookup")
        }
        val lifecycle = PoaInternalLifecycle(inputs, StatusStateStore(repository, seal), repository, databaseClient, transactions,
            databaseClient, unusedSigner, seal)
        val routes = poaLifecycleRouter(PoaLifecycleHttp(bearer, lifecycle))
        reactor.netty.http.server.HttpServer.create().host("127.0.0.1").port(0)
            .handle(ReactorHttpHandlerAdapter(RouterFunctions.toHttpHandler(routes))).bindNow()
    }

    val endpoint = URI("http://127.0.0.1:${server.port()}/internal/v1/poa/lifecycle")
    override fun close() = server.disposeNow()
}
