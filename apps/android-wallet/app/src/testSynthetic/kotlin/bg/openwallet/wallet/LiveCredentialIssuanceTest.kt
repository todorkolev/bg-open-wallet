package bg.openwallet.wallet

import bg.openwallet.androidwallet.CborEncoding
import bg.openwallet.androidwallet.MdocIssuerSignedVerifier
import bg.openwallet.androidwallet.testing.MdocTestIssuer
import bg.openwallet.androidwallet.testing.MdocTestPki
import bg.openwallet.androidwallet.testing.TestLote
import bg.openwallet.androidwallet.testing.TestX509
import bg.openwallet.wallet.demo.MemoryCatalogueCheckpoint
import bg.openwallet.wallet.gateway.CredentialKind
import bg.openwallet.wallet.gateway.PidScenario
import bg.openwallet.wallet.net.PidSigningHistory
import bg.openwallet.wallet.net.PidActivationLineage
import bg.openwallet.wallet.net.PidOAuthJournal
import bg.openwallet.wallet.net.AndroidKeystoreCredentialKeys
import bg.openwallet.wallet.net.EncryptedLiveCredentialVault
import bg.openwallet.wallet.net.HolderSdJwtVerifier
import bg.openwallet.wallet.net.InMemoryLiveActivationStateStore
import bg.openwallet.wallet.net.InMemoryLiveCredentialTokenStore
import bg.openwallet.wallet.net.LiveActivationState
import bg.openwallet.wallet.net.LiveCredentialWiring
import bg.openwallet.wallet.net.LiveWalletCredentialAuthorization
import bg.openwallet.wallet.net.OperationalLiveUnit
import bg.openwallet.wallet.net.LiveCredentialAuthorization
import bg.openwallet.wallet.net.LiveCredentialKeys
import bg.openwallet.wallet.net.LiveCredentialProofs
import bg.openwallet.wallet.net.LiveCredentialWire
import bg.openwallet.wallet.net.LiveHolderKey
import bg.openwallet.wallet.net.LiveIssue
import bg.openwallet.wallet.net.LiveMembershipHeaders
import bg.openwallet.wallet.net.LivePidPairActivation
import bg.openwallet.wallet.net.LiveRefusal
import bg.openwallet.wallet.net.LiveService
import bg.openwallet.wallet.net.LiveSettings
import bg.openwallet.wallet.net.LiveTransportPolicy
import bg.openwallet.wallet.net.WalletProviderTransport
import bg.openwallet.wallet.net.LiveWalletHttpGateway
import bg.openwallet.wallet.net.SyntheticTransport
import bg.openwallet.wallet.net.dpopHtu
import bg.openwallet.wallet.net.hasSameIssuer
import bg.openwallet.wallet.net.hasSameOrigin
import bg.openwallet.wallet.net.pinnedSocketFactory
import bg.openwallet.wallet.net.wellKnownDiscoveryUri
import bg.openwallet.wallet.net.withoutDefaultHttpsPort
import bg.openwallet.wallet.storage.AesGcmWalletCipher
import bg.openwallet.wallet.storage.EncryptedWalletStorage
import bg.openwallet.wallet.trust.TrustListVault
import bg.openwallet.wallet.trust.WalletTrustStore
import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsServer
import java.math.BigInteger
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.URLDecoder
import java.net.URI
import java.net.URL
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PublicKey
import java.security.Signature
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.time.Clock
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset
import java.util.Base64
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** Loopback OpenID4VCI tests for live batch-PID, mDL and EHIC issuance with genuinely signed credentials. */
class LiveCredentialIssuanceTest {
    private class FixedClock(var current: Instant) : Clock() {
        override fun getZone() = ZoneOffset.UTC
        override fun withZone(zone: ZoneId) = fixed(current, zone)
        override fun instant() = current
    }

    private class MemoryKeys(private val pki: MdocTestPki, private val now: Instant = NOW) : LiveCredentialKeys {
        val keys = LinkedHashMap<String, KeyPair>()
        val destroyed = mutableListOf<String>()
        val holderNonces = mutableListOf<String>()
        override fun generate(alias: String): PublicKey {
            check(alias !in keys) { "alias reused" }
            return TestX509.p256().also { keys[alias] = it }.public
        }
        override fun generateHolder(alias: String, nonce: String): LiveHolderKey {
            holderNonces += nonce
            val publicKey = generate(alias)
            val leaf = TestX509.issue(
                TestX509.name("Holder"), pki.iaca.subjectX500Principal.encoded, publicKey, pki.iacaKey.private,
                keys.size.toLong() + 10, now.minusSeconds(60), now.plusSeconds(600), ca = false,
                extraExtensions = listOf(TestX509.ext(TEST_HOLDER_CHALLENGE_OID, false,
                    TestX509.octet(LiveWalletCredentialAuthorization.sha256(nonce.toByteArray(Charsets.US_ASCII))))),
            )
            return LiveHolderKey(alias, publicKey, listOf(leaf.encoded, pki.iaca.encoded))
        }
        override fun publicKey(alias: String): PublicKey? = keys[alias]?.public
        override fun signDer(alias: String, payload: ByteArray): ByteArray = Signature.getInstance("SHA256withECDSA").run {
            initSign(requireNotNull(keys[alias]).private)
            update(payload)
            sign()
        }
        override fun destroy(alias: String) {
            keys.remove(alias)
            destroyed += alias
        }
    }

    private class EnrolledUnitKey(private val key: KeyPair) : HardwareKeyBackend {
        override val hasStrongBox = false
        override fun aliases() = emptyList<String>()
        override fun contains(alias: String) = alias.startsWith(WalletKeyPurpose.UNIT_POP.aliasPrefix)
        override fun generate(alias: String, biometric: Boolean, strongBox: Boolean, challenge: ByteArray?) =
            error("The active unit key was already enrolled")
        override fun isHardware(alias: String, biometric: Boolean, expected: HardwareSecurityLevel?) =
            !biometric && contains(alias)
        override fun certificateChain(alias: String) = emptyList<ByteArray>()
        override fun publicKey(alias: String) = key.public.encoded
        override fun signer(alias: String) = Signature.getInstance("SHA256withECDSA").apply { initSign(key.private) }
        override fun destroy(alias: String) = error("The active unit key must survive credential issuance")
    }

    private class Authorization(private val extended: URI, private val issuanceId: () -> String?) : LiveCredentialAuthorization {
        val attestedKeyCounts = mutableListOf<Int>()
        var keyAttestationPadding = ""
        override fun pidIssuanceTransactionId() = issuanceId()
        override suspend fun extendedIssuer() = extended
        override suspend fun headers(scope: String, destination: URI): LiveMembershipHeaders {
            val claims = json(mapOf("htm" to "POST", "htu" to destination.dpopHtu(), "jti" to scope))
            return LiveMembershipHeaders("token-$scope", "e30." + url(claims) + ".c2ln")
        }
        override suspend fun clientAttestation(scope: String) = "wia.header.signature"
        override suspend fun clientAttestationPop(scope: String, audience: String) = "pop.$audience.signature"
        override suspend fun keyAttestation(holders: List<LiveHolderKey>, nonce: String): String {
            attestedKeyCounts += holders.size
            return fixtureKa(nonce, holders.size, keyAttestationPadding)
        }
    }

    private enum class Tamper {
        NONE, FOREIGN_ISSUER, SHORT_BATCH, WRONG_DEVICE_KEY, EDITED_DISCLOSURE, ISSUER_MISMATCH,
        AGE_ONLY_PID, EXTRA_PID, PID_STATUS_MISSING, WRONG_PID_SIGNER, MISSING_PID_CLAIM, CLEAR_PID_CLAIM,
    }

    private class Services(
        private val explicitPidPort: Boolean = false,
        private val explicitExtendedPort: Boolean = false,
        private val extendedHost: String = "attest.bg-open-wallet.test",
        private val customPidPrefix: String? = null,
        private val endpointQuery: String = "",
        val now: Instant = NOW,
    ) : AutoCloseable {
        private val server = HttpsServer.create(InetSocketAddress("localhost", 0), 0)
        val port: Int get() = server.address.port
        val pki = MdocTestPki.create(
            now,
            sanDnsNames = listOf("localhost", PID_HOST, extendedHost).distinct(),
        )
        val sdJwtPki = MdocTestPki.create(now, dsEku = false, name = "PID SD-JWT CA", sanDnsNames = listOf("localhost", PID_HOST))
        val receiptKey = TestX509.p256()
        var loseActivationResponse = false
        var documentSignerReceipt = false
        var activationLineage = PidActivationLineage.initial
        var parUriOverride: String? = null
        val activationRequests = mutableListOf<ByteArray>()
        private val activationReceipts = mutableMapOf<String, Pair<ByteArray, Map<String, Any>>>()
        private val foreign = MdocTestPki.create(now, name = "Foreign IACA")
        var tamper = Tamper.NONE
        val proofNonces = mutableListOf<String>()
        val proofAudiences = mutableListOf<String>()
        val requests = mutableListOf<Map<String, String?>>()
        val receivedQueries = mutableMapOf<String, MutableList<String?>>()
        private val origin get() = "https://localhost:$port"
        private val pidPrefix = customPidPrefix ?: if (explicitPidPort) "" else "/pid"
        private val pidRoutePrefix = pidPrefix.trimEnd('/')
        val pidIssuer get() = if (explicitPidPort) "$PID_ORIGIN:443" else "$origin$pidPrefix"
        private val pidBase get() = if (explicitPidPort) "$PID_ORIGIN:443" else "$origin$pidRoutePrefix"
        val extendedIssuer get() = if (explicitExtendedPort) "https://$extendedHost" else "$origin/attest"
        val advertisedExtendedIssuer get() = if (explicitExtendedPort) "$extendedIssuer:443" else extendedIssuer
        val outgoingExtendedUrls = mutableListOf<String>()
        val outgoingPidUrls = mutableListOf<String>()
        val transport = object : LiveTransportPolicy by SyntheticTransport(true) {
            override fun admits(uri: URI, host: String) = uri.scheme == "https" &&
                ((host == "localhost" && uri.port == port) ||
                    (explicitPidPort && host == PID_HOST && uri.port in listOf(-1, 443)) ||
                    (explicitExtendedPort && host == extendedHost && uri.port in listOf(-1, 443)))

            override fun openConnection(url: URL): HttpURLConnection {
                if (url.host == PID_HOST) outgoingPidUrls += url.toExternalForm()
                if (url.host == extendedHost) outgoingExtendedUrls += url.toExternalForm()
                return super<LiveTransportPolicy>.openConnection(loopbackUrl(url))
            }
        }
        val pidNonceRequests = mutableListOf<String>()
        var advertiseMobileNonce = true
        var advertiseSignedNonce = false
        var invalidCompanionNonce = false
        var activationExpired = false
        var activationRevoked = false
        var refreshTokenFixture = url(ByteArray(32))
        var invalidChallenge: String? = null
        var credentialTransactionHeader = true
        var tokenTransactionHeader = true
        var mdocStatusOverride: String? = null
        var sdJwtStatusOverride: String? = null
        val companionKeys = mutableListOf<ECPublicKey>()
        val parOrdinaryKeys = mutableSetOf<String>()
        val poaProofIds = mutableSetOf<String>()
        var pidNonceEndpoint: String? = null
        var advertiseBatchEndpoint = true
        var pidBatchEndpoint: String? = null
        var pidNonce: String? = null
        private var offeredPidNonce: String? = null
        var advertisedPidBatchSize: Int? = PID_BATCH
        var pidDiscoveryOverride: String? = null
        var rejectKeyAssurance = false
        var failCompanionSdJwt = false
        var failPairActivationChallenge = false
        var tamperActivationChallengeDigest = false
        var tamperActivationReceiptSignature = false
        var tamperActivationReceiptHighS = false
        var tamperActivationReceiptProofDigests = false
        var omitActivationReceipt = false
        private val pendingMdocPrimary = LinkedHashMap<String, Pair<ByteArray, ECPublicKey>>()
        private val pendingSdJwtPrimary = LinkedHashMap<String, Pair<ByteArray, ECPublicKey>>()
        private val pendingActivationChallenges = LinkedHashMap<String, Triple<String, String, String>>()
        private var lastPidBatchId: String? = null
        private val tlsRoot: X509Certificate

        /** Real OAuth state: PAR requests, issued codes and DPoP key bindings of access tokens. */
        private class Par(val form: Map<String, String>, val issuer: String, val wia: String)
        private val usedWias = mutableSetOf<String>()
        val tokenWias = LinkedHashMap<String, String>()
        private val pars = LinkedHashMap<String, Par>()
        private val codes = LinkedHashMap<String, Par>()
        val tokenBindings = LinkedHashMap<String, String>()
        val enrolledUnitKey = TestX509.p256()
        var instanceJwk: Map<*, *>? = null
        var extendedNonceInProfile = false
        val extendedNonceRequests = mutableListOf<String>()
        val attestedHolders = mutableListOf<List<ECPublicKey>>()
        var providerBearer = "provider-session-token"
        val providerCalls = mutableListOf<String>()
        val popAudiences = mutableListOf<String>()
        var callbackIssuerOverride: String? = null
        var trustList: Any = ""
        var chunkedTrustList = false
        var tokenScopeJson: ((String) -> String)? = null
        var tokenOverride: String? = null
        var parLifetimeJson: String? = "300"
        var tokenLifetimeJson = "600"
        var extendedValidFrom: Instant = now.minusSeconds(60)
        var extendedValidUntil: Instant = now.plusSeconds(30L * 86_400)
        var pidValidFrom: Instant = pki.ds.notBefore.toInstant()
        var pidValidUntil: Instant = minOf(
            pidValidFrom.plusSeconds(30L * 86_400),
            pki.ds.notAfter.toInstant(),
            pki.iaca.notAfter.toInstant(),
        )
        var wiaClaimsTransform: (ByteArray) -> ByteArray = { it }
        var ehicHeaderTransform: (ByteArray) -> ByteArray = { it }
        var ehicPayloadTransform: (ByteArray) -> ByteArray = { it }
        var ehicDisclosureTransform: (ByteArray) -> ByteArray = { it }
        var ehicCustomSdJwt: ((ECPublicKey) -> String)? = null
        var keyAttestationPadding = ""
        val credentialRequestSizes = mutableListOf<Int>()
        val discoveryPaths = mutableListOf<String>()
        private var pidBatchCounter = 0
        fun nextIssuanceId(): String = url(java.nio.ByteBuffer.allocate(16).putInt(pidBatchCounter + 1).array())

        init {
            val rootKey = TestX509.p256()
            val serverKey = TestX509.p256()
            val rootName = TestX509.name("Issuance test TLS root")
            val validFrom = Instant.parse("2020-01-01T00:00:00Z")
            val validUntil = Instant.parse("2049-01-01T00:00:00Z")
            tlsRoot = TestX509.issue(rootName, rootName, rootKey.public, rootKey.private, 1, validFrom, validUntil, ca = true)
            val certificate = TestX509.issue(
                TestX509.name("localhost"), rootName, serverKey.public, rootKey.private, 2, validFrom, validUntil, ca = false,
            )
            val password = "test".toCharArray()
            val store = KeyStore.getInstance("PKCS12").apply {
                load(null, null)
                setKeyEntry("issuer", serverKey.private, password, arrayOf(certificate, tlsRoot))
            }
            val manager = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(store, password) }
            server.httpsConfigurator = HttpsConfigurator(SSLContext.getInstance("TLS").apply { init(manager.keyManagers, null, null) })
            // Mirrors services/pid-provider: one authorization server (the PID host) for every scope.
            for ((prefix, issuer) in listOf(pidRoutePrefix to { pidIssuer })) {
                route("/.well-known/oauth-authorization-server$prefix") {
                    discoveryPaths += it.requestURI.rawPath
                    respond(it, mapOf(
                        "issuer" to issuer(),
                        "pushed_authorization_request_endpoint" to "$pidBase/par$endpointQuery",
                        "authorization_endpoint" to "$pidBase/authorize$endpointQuery",
                        "token_endpoint" to "$pidBase/token$endpointQuery",
                        "code_challenge_methods_supported" to listOf("S256"),
                        "token_endpoint_auth_methods_supported" to listOf("attest_jwt_client_auth"),
                        "dpop_signing_alg_values_supported" to listOf("ES256"),
                    ))
                }
                route("$prefix/par") { exchange ->
                    receivedQueries.getOrPut("par") { mutableListOf() } += exchange.requestURI.rawQuery
                    assertEquals("POST", exchange.requestMethod)
                    val form = formOf(exchange.requestBody.readBytes())
                    val isPid = form["scope"] == LiveWalletCredentialAuthorization.PID_SCOPE
                    val baseFields = setOf("response_type", "client_id", "redirect_uri", "scope", "state", "code_challenge", "code_challenge_method", "dpop_jkt")
                    assertEquals(if (isPid) baseFields + setOf(POA_JKT, POA_PROOF) else baseFields, form.keys)
                    assertTrue(isPid || form["scope"] in setOf(MdocIssuerSignedVerifier.MDL_DOC_TYPE, EHIC))
                    assertNull(exchange.requestHeaders.getFirst("DPoP"))
                    if (isPid) {
                        verifyReplenishment(form, form, "$pidBase/par$endpointQuery")
                        assertTrue(parOrdinaryKeys.add(requireNotNull(form["dpop_jkt"])))
                    }
                    assertEquals("code", form["response_type"])
                    assertEquals("S256", form["code_challenge_method"])
                    assertEquals(LiveCredentialWiring.REDIRECT_URI.toString(), form["redirect_uri"])
                    assertEquals(WALLET_CLIENT_ID, form["client_id"])
                    assertEquals("state is 32 octets", 32, Base64.getUrlDecoder().decode(form["state"]).size)
                    val wia = verifyClientAttestation(exchange, issuer())
                    assertTrue("a WIA is admitted for one PAR only", usedWias.add(wia))
                    val requestUri = parUriOverride ?: "urn:ietf:params:oauth:request_uri:${pars.size + 1}"
                    pars[requestUri] = Par(form, issuer(), wia)
                    // pid-provider writes request_uri before expires_in.
                    val expiresField = parLifetimeJson?.let { ",\"expires_in\":$it" }.orEmpty()
                    respondRaw(exchange, """{"request_uri":"$requestUri"$expiresField}""", status = 201)
                }
                route("$prefix/authorize") { exchange ->
                    receivedQueries.getOrPut("authorize") { mutableListOf() } += exchange.requestURI.rawQuery
                    val query = formOf(exchange.requestURI.rawQuery.toByteArray())
                    val par = requireNotNull(pars.remove(query["request_uri"])) { "unknown request_uri" }
                    assertEquals(par.form["client_id"], query["client_id"])
                    val code = url(ByteArray(32) { (codes.size + it).toByte() })
                    codes[code] = par
                    val location = "${par.form["redirect_uri"]}?code=$code&state=${par.form["state"]}&iss=" +
                        java.net.URLEncoder.encode(callbackIssuerOverride ?: par.issuer, "UTF-8")
                    exchange.responseHeaders.set("Location", location)
                    exchange.sendResponseHeaders(302, -1)
                }
                route("$prefix/token") { exchange ->
                    receivedQueries.getOrPut("token") { mutableListOf() } += exchange.requestURI.rawQuery
                    val form = formOf(exchange.requestBody.readBytes())
                    val par = requireNotNull(codes.remove(form["code"])) { "unknown or replayed code" }
                    val isPid = par.form["scope"] == LiveWalletCredentialAuthorization.PID_SCOPE
                    val ordered = listOf("client_id", "code", "code_verifier", "grant_type", "redirect_uri")
                    assertEquals(if (isPid) (ordered + POA_PROOF).sorted() else ordered, form.keys.toList())
                    if (isPid) verifyReplenishment(form, par.form, "$pidBase/token$endpointQuery")
                    assertEquals("authorization_code", form["grant_type"])
                    assertEquals(par.form["redirect_uri"], form["redirect_uri"])
                    assertEquals(
                        "PKCE S256 verifier must match the pushed challenge",
                        par.form["code_challenge"], url(MessageDigest.getInstance("SHA-256").digest(requireNotNull(form["code_verifier"]).toByteArray())),
                    )
                    assertEquals("the token request repeats the PAR's WIA", par.wia, verifyClientAttestation(exchange, par.issuer))
                    val tokenOrigin = URI(par.issuer).withoutDefaultHttpsPort().toASCIIString().trimEnd('/')
                    val jkt = verifyDpop(exchange, "$tokenOrigin/token", accessToken = null)
                    assertEquals("DPoP key must be the one bound by dpop_jkt at PAR", par.form["dpop_jkt"], jkt)
                    val scope = if (isPid) LiveCredentialWire.PID_MDOC_CONFIGURATION else requireNotNull(par.form["scope"])
                    val token = tokenOverride ?: "token-$scope"
                    tokenBindings[token] = jkt
                    tokenWias[token] = par.wia
                    if (isPid) {
                        if (tokenTransactionHeader) exchange.responseHeaders.set("BgOw-IsSuAnCe-TrAnSaCtIoN-Id", nextIssuanceId())
                        respond(exchange, mapOf("access_token" to token, "expires_in" to 900,
                            "refresh_token" to refreshTokenFixture, "token_type" to "DPoP"))
                        return@route
                    }
                    val scopeField = tokenScopeJson?.invoke(scope) ?: ",\"scope\":\"$scope\""
                    respondRaw(exchange, """{"access_token":"$token","expires_in":$tokenLifetimeJson,"token_type":"DPoP"$scopeField}""")
                }
            }
            route("/v1/unit/credential-attestations/wallet-instance") { exchange ->
                requireProviderSession(exchange, "wallet-instance")
                val body = objectOf(exchange.requestBody.readBytes())
                val expected = LiveCredentialProofs.jwk(enrolledUnitKey.public as ECPublicKey)
                assertEquals(mapOf("jwk" to expected), body)
                instanceJwk = expected
                val jwk = expected
                val claims = wiaClaimsTransform(json(mapOf(
                    "iss" to "https://wallet-provider.example", "sub" to WALLET_CLIENT_ID,
                    "iat" to NOW.epochSecond, "exp" to NOW.epochSecond + 900, "jti" to "wia-${providerCalls.size}", "cnf" to mapOf("jwk" to jwk),
                )))
                respond(exchange, mapOf("wallet_instance_attestation" to "eyJhbGciOiJFUzI1NiJ9.${url(claims)}.c2lnbmF0dXJl"))
            }
            route("/v1/unit/trust-list") { exchange ->
                requireProviderSession(exchange, "trust-list")
                val bytes = json(mapOf("trust_list" to trustList))
                if (chunkedTrustList) {
                    exchange.responseHeaders.set("Content-Type", "application/json")
                    exchange.sendResponseHeaders(200, 0)
                    exchange.responseBody.write(bytes)
                } else respondBytes(exchange, bytes, 200)
            }
            route("/v1/unit/credential-attestations/key") { exchange ->
                requireProviderSession(exchange, "key")
                val body = objectOf(exchange.requestBody.readBytes())
                val jwks = body["keys"] as List<*>
                val proofs = body["key_proofs"] as List<*>
                val hardware = body["hardware_attestation"] as? Map<*, *>
                assertEquals(setOf("nonce", "keys", "key_proofs") + listOfNotNull("hardware_attestation".takeIf { hardware != null }), body.keys)
                val chains = hardware?.let {
                    assertEquals("android_key_attestation", it["type"])
                    (it["certificate_chains"] as List<*>).also { entries -> assertEquals(jwks.size, entries.size) }
                }
                assertEquals(jwks.size, proofs.size)
                val ath = url(MessageDigest.getInstance("SHA-256").digest(providerBearer.toByteArray(Charsets.US_ASCII)))
                val holderKeys = jwks.mapIndexed { index, jwk ->
                    val holder = ecKey(jwk as Map<*, *>)
                    val proof = proofs[index] as String
                    val claims = objectOf(Base64.getUrlDecoder().decode(proof.split('.')[1]))
                    val header = objectOf(Base64.getUrlDecoder().decode(proof.substringBefore('.')))
                    assertEquals(mapOf("alg" to "ES256", "typ" to "bgow-wallet-key-proof+jwt"), header)
                    assertEquals(setOf("ath", "iat", "exp", "nonce"), claims.keys)
                    assertEquals(body["nonce"], claims["nonce"])
                    assertEquals(ath, claims["ath"])
                    assertEquals(NOW.epochSecond, (claims["iat"] as Number).toLong())
                    assertEquals(NOW.epochSecond + 60, (claims["exp"] as Number).toLong())
                    assertTrue(es256(holder, proof.split('.')))
                    if (chains == null) {
                        assertTrue(attestedHolders.any { holder in it })
                        return@mapIndexed holder
                    }
                    val chain = (chains[index] as List<*>).map { TestX509.parse(Base64.getDecoder().decode(it as String)) }
                    assertEquals(2, chain.size)
                    assertArrayEquals(holder.encoded, chain.first().publicKey.encoded)
                    assertEquals(pki.iaca, chain.last())
                    val challenge = LiveWalletCredentialAuthorization.sha256((body["nonce"] as String).toByteArray(Charsets.US_ASCII))
                    assertArrayEquals(TestX509.octet(TestX509.octet(challenge)),
                        chain.first().getExtensionValue(TEST_HOLDER_CHALLENGE_OID))
                    chain.first().verify(chain.last().publicKey)
                    holder
                }
                assertEquals(holderKeys.size, holderKeys.toSet().size)
                assertFalse(holderKeys.contains(enrolledUnitKey.public))
                attestedHolders += holderKeys
                respond(exchange, mapOf("key_attestation" to fixtureKa(body.getValue("nonce") as String, holderKeys.size)))
            }
            route("/.well-known/openid-credential-issuer$pidPrefix") {
                discoveryPaths += it.requestURI.rawPath
                pidDiscoveryOverride?.let { body ->
                    respondRaw(it, body)
                    return@route
                }
                val metadata = mutableMapOf<String, Any>(
                    "credential_issuer" to pidIssuer,
                    "batch_credential_endpoint" to "$pidBase/openid4vci/$RUN/pid-batch-credential",
                )
                if (advertiseMobileNonce) {
                    metadata["nonce_endpoint"] = pidNonceEndpoint ?: "$pidBase/openid4vci/$RUN/nonce"
                }
                if (advertiseSignedNonce) {
                    metadata["signed_nonce_endpoint"] = "$pidBase/openid4vci/$RUN/signed-nonce"
                    metadata["mobile_nonce_endpoint"] = "$pidBase/openid4vci/$RUN/signed-nonce"
                }
                if (advertiseBatchEndpoint) {
                    metadata["credential_endpoint"] = pidBatchEndpoint ?: "$pidBase/openid4vci/$RUN/credential"
                }
                advertisedPidBatchSize?.let { size -> metadata["batch_credential_issuance"] = mapOf("batch_size" to size) }
                respond(it, metadata)
            }
            for (path in listOf("$pidRoutePrefix/openid4vci/$RUN/nonce", "$pidRoutePrefix/openid4vci/$RUN/signed-nonce")) {
                route(path) {
                    receivedQueries.getOrPut("pid-nonce") { mutableListOf() } += it.requestURI.rawQuery
                    assertEquals("POST", it.requestMethod)
                    assertTrue(it.requestBody.readBytes().isEmpty())
                    pidNonceRequests += it.requestURI.path
                    val plain = url(java.nio.ByteBuffer.allocate(32).putInt(pidNonceRequests.size).array())
                    val nonce = pidNonce ?: if (path.endsWith("/signed-nonce")) {
                        val input = url(json(mapOf("alg" to "ES256"))) + "." + url(json(mapOf("jti" to plain)))
                        val signature = Signature.getInstance("SHA256withECDSA").run {
                            initSign(pki.dsKey.private)
                            update(input.toByteArray(Charsets.US_ASCII))
                            TestX509.derToP1363(sign())
                        }
                        "$input.${url(signature)}"
                    } else plain
                    offeredPidNonce = nonce
                    respond(it, mapOf("c_nonce" to nonce))
                }
            }
            fun handlePidCredential(exchange: HttpExchange) {
                receivedQueries.getOrPut("pid-single") { mutableListOf() } += exchange.requestURI.rawQuery
                val rawBody = exchange.requestBody.readBytes()
                val parsed = objectOf(rawBody)
                val configuration = parsed["credential_configuration_id"] as String
                val nonce = requireNotNull(offeredPidNonce)
                offeredPidNonce = null
                val key = admitRequestBody(exchange, rawBody, configuration, pidIssuer, nonce,
                    tokenConfiguration = LiveCredentialWire.PID_MDOC_CONFIGURATION).single()
                if (rejectKeyAssurance) {
                    respond(exchange, mapOf("error" to "INSUFFICIENT_KEY_ASSURANCE"), status = 400)
                    return
                }
                check(configuration in setOf(LiveCredentialWire.PID_MDOC_CONFIGURATION, LiveCredentialWire.PID_SD_JWT_CONFIGURATION))
                if (configuration == LiveCredentialWire.PID_SD_JWT_CONFIGURATION) {
                    companionKeys += key
                    if (invalidCompanionNonce) {
                        invalidCompanionNonce = false
                        respond(exchange, mapOf("error" to "invalid_nonce"), status = 400)
                        return
                    }
                    if (failCompanionSdJwt) {
                        respond(exchange, mapOf("error" to "WRONG_BODY"), status = 400)
                        return
                    }
                    val id = requireNotNull(lastPidBatchId)
                    check(id !in pendingSdJwtPrimary && pendingMdocPrimary.getValue(id).second != key)
                    val sdJwt = pidSdJwt(key)
                    pendingSdJwtPrimary[id] = sdJwt.toByteArray(Charsets.US_ASCII) to key
                    if (credentialTransactionHeader) exchange.responseHeaders.set("bgow-issuance-transaction-id", id)
                    respond(exchange, mapOf("credentials" to listOf(mapOf("credential" to sdJwt))))
                    return
                }
                val id = nextIssuanceId()
                pidBatchCounter++
                lastPidBatchId = id
                val signer = if (tamper == Tamper.FOREIGN_ISSUER) foreign else pki
                val bound = if (tamper == Tamper.WRONG_DEVICE_KEY) TestX509.p256().public as ECPublicKey else key
                val rawMdoc = pidMdoc(signer, bound, 0)
                pendingMdocPrimary[id] = rawMdoc to key
                val row = mapOf("credential" to url(rawMdoc))
                val credentials = when (tamper) {
                    Tamper.SHORT_BATCH -> emptyList()
                    Tamper.EXTRA_PID -> listOf(row, row)
                    else -> listOf(row)
                }
                if (credentialTransactionHeader) exchange.responseHeaders.set("bgow-issuance-transaction-id", id)
                respond(exchange, mapOf("credentials" to credentials))
            }
            route("$pidRoutePrefix/openid4vci/$RUN/credential", ::handlePidCredential)
            route("$pidRoutePrefix/custom/pid-credential", ::handlePidCredential)
            route("$pidRoutePrefix/openid4vci/$RUN/pid-pair-activation") { exchange ->
                val rawPath = exchange.requestURI.rawPath
                val activationBase = "$pidRoutePrefix/openid4vci/$RUN/pid-pair-activation"
                val activationNow = maxOf(now, pidValidFrom.plusSeconds(60))
                if (exchange.requestMethod == "GET") {
                    if (failPairActivationChallenge) {
                        respond(exchange, mapOf("error" to "unavailable"), status = 503)
                        return@route
                    }
                    val issuanceId = rawPath.removePrefix("$activationBase/")
                    val (mdocBytes, mdocKey) = requireNotNull(pendingMdocPrimary[issuanceId]) { "missing mdoc for $issuanceId" }
                    val (sdBytes, sdKey) = requireNotNull(pendingSdJwtPrimary[issuanceId]) { "missing sd-jwt for $issuanceId" }
                    val digest = LivePidPairActivation.orderedPairDigest(mdocBytes, mdocKey, sdBytes, sdKey)
                    val reportedDigest = if (tamperActivationChallengeDigest) "0".repeat(64) else digest
                    val requestId = "act-req-$issuanceId"
                    val challenge = invalidChallenge ?: url(ByteArray(32) { (it + 1).toByte() })
                    pendingActivationChallenges[issuanceId] = Triple(requestId, challenge, digest)
                    respond(
                        exchange,
                        linkedMapOf(
                            "activation_request_id" to requestId,
                            "activation_challenge" to challenge,
                            "ordered_pair_digest" to reportedDigest,
                            "expires_at" to activationNow.plusSeconds(300).toString(),
                        ),
                    )
                } else {
                    assertEquals("POST", exchange.requestMethod)
                    val requestBytes = exchange.requestBody.readBytes()
                    activationRequests += requestBytes
                    if (activationExpired) {
                        respond(exchange, mapOf("error" to "EXPIRED"), status = 400)
                        return@route
                    }
                    val body = objectOf(requestBytes)
                    val issuanceId = body["issuance_transaction_id"] as String
                    activationReceipts[issuanceId]?.let { (prior, receipt) ->
                        assertArrayEquals(prior, requestBytes)
                        if (activationRevoked) {
                            respond(exchange, mapOf("error" to "CONFLICT"), status = 409)
                            return@route
                        }
                        respond(exchange, receipt + ("idempotent" to true))
                        return@route
                    }
                    val proofs = (body["proofs"] as List<*>).map { it as String }
                    assertEquals(2, proofs.size)
                    val (mdocBytes, mdocKey) = requireNotNull(pendingMdocPrimary[issuanceId])
                    val (sdBytes, sdKey) = requireNotNull(pendingSdJwtPrimary[issuanceId])
                    val (requestId, challenge, expectedDigest) = requireNotNull(pendingActivationChallenges[issuanceId])
                    val expectedPayload = LivePidPairActivation.activationPayloadBytes(
                        RUN, issuanceId, requestId, challenge, expectedDigest, activationLineage,
                    )
                    listOf(mdocKey, sdKey).forEachIndexed { idx, key ->
                        val parts = proofs[idx].split('.')
                        assertEquals(3, parts.size)
                        val hdr = objectOf(Base64.getUrlDecoder().decode(parts[0]))
                        assertEquals("ES256", hdr["alg"])
                        assertEquals(LivePidPairActivation.ACTIVATION_PROOF_TYP, hdr["typ"])
                        assertEquals(LivePidPairActivation.jwkThumbprint(key), hdr["kid"])
                        assertArrayEquals(expectedPayload, Base64.getUrlDecoder().decode(parts[1]))
                        assertTrue(es256(key, parts))
                    }
                    if (omitActivationReceipt) {
                        respond(exchange, mapOf("status" to "pending"), status = 200)
                        return@route
                    }
                    val proofDigests = proofs.map {
                        LivePidPairActivation.sha256Hex(it.toByteArray(Charsets.US_ASCII))
                    }.let { if (tamperActivationReceiptProofDigests) it.reversed() else it }
                    val activatedAt = activationNow.truncatedTo(java.time.temporal.ChronoUnit.SECONDS)
                    val expiresAt = activatedAt.plusSeconds(86_400)
                    val signer = if (documentSignerReceipt) pki.dsKey else receiptKey
                    val receiptHeader = json(buildMap {
                        put("alg", "ES256")
                        put("kid", LivePidPairActivation.keyVersionId(signer.public))
                        put("typ", LivePidPairActivation.ACTIVATION_RECEIPT_TYP)
                        if (documentSignerReceipt) put("x5c", listOf(Base64.getEncoder().encodeToString(pki.ds.encoded)))
                    })
                    val receiptPayload = json(
                        linkedMapOf(
                            "activated_at" to activatedAt.toString(),
                            "activation_challenge" to challenge,
                            "activation_kind" to activationLineage.kind.name,
                            "activation_request_id" to requestId,
                            "domain" to LivePidPairActivation.ACTIVATION_RECEIPT_DOMAIN,
                            "expires_at" to expiresAt.toString(),
                            "issuance_transaction_id" to issuanceId,
                            "ordered_pair_digest" to expectedDigest,
                            "ordered_proof_digests" to proofDigests,
                            "predecessor_disposition" to activationLineage.disposition,
                            "predecessor_pair_reference" to activationLineage.predecessor,
                            "predecessor_status_outbox_commit_reference" to when (activationLineage.kind) {
                                PidActivationLineage.Kind.INITIAL -> "NONE_INITIAL"
                                PidActivationLineage.Kind.ORDINARY_REISSUANCE -> url(ByteArray(16) { 31 })
                                PidActivationLineage.Kind.LOST_UNIT_REPLACEMENT -> requireNotNull(activationLineage.lostUnitStatusCommit)
                            },
                            "profile_id" to LivePidPairActivation.PROFILE_ID,
                            "run_id" to RUN,
                        ),
                    )
                    val input = "${url(receiptHeader)}.${url(receiptPayload)}"
                    val rawSig = Signature.getInstance("SHA256withECDSA").run {
                        initSign(signer.private)
                        update(input.toByteArray(Charsets.US_ASCII))
                        LiveCredentialProofs.derToP1363(sign())
                    }
                    val finalSig = when {
                        tamperActivationReceiptSignature -> rawSig.copyOf().also { it[0] = (it[0].toInt() xor 0xFF).toByte() }
                        tamperActivationReceiptHighS -> {
                            val order = BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)
                            val s = BigInteger(1, rawSig.copyOfRange(32, 64))
                            val highS = order.subtract(s)
                            rawSig.copyOfRange(0, 32) + LiveCredentialProofs.fixed32(highS)
                        }
                        else -> rawSig
                    }
                    val receiptJws = "$input.${url(finalSig)}"
                    val receipt = linkedMapOf(
                        "receipt" to receiptJws, "activatedAt" to activatedAt.toString(),
                        "expiresAt" to expiresAt.toString(), "idempotent" to false,
                    )
                    if (loseActivationResponse) {
                        activationReceipts[issuanceId] = requestBytes to receipt
                        respond(exchange, mapOf("error" to "response_lost"), status = 503)
                    } else {
                        respond(exchange, receipt)
                    }
                }
            }
            route("/attest/openid4vci/$RUN/extended-credential-configurations") {
                respond(it, mapOf(
                    "credential_issuer" to if (tamper == Tamper.ISSUER_MISMATCH) "$origin/other" else advertisedExtendedIssuer,
                    "mdl_credential_endpoint" to "$advertisedExtendedIssuer/openid4vci/$RUN/mdl-credential$endpointQuery",
                    "ehic_credential_endpoint" to "$advertisedExtendedIssuer/openid4vci/$RUN/ehic-credential$endpointQuery",
                    "credential_configurations_supported" to mapOf(
                        MdocIssuerSignedVerifier.MDL_DOC_TYPE to mapOf("format" to "mso_mdoc"),
                        EHIC to mapOf("format" to "dc+sd-jwt"),
                    ),
                ) + if (extendedNonceInProfile) {
                    mapOf("nonce_endpoint" to "$advertisedExtendedIssuer/openid4vci/$RUN/extended/nonce$endpointQuery")
                } else {
                    emptyMap()
                })
            }
            val extendedDiscoveryPath = if (explicitExtendedPort) {
                "/attest/.well-known/openid-credential-issuer"
            } else {
                "/.well-known/openid-credential-issuer/attest"
            }
            route(extendedDiscoveryPath) {
                discoveryPaths += it.requestURI.rawPath
                respond(it, mapOf("credential_issuer" to advertisedExtendedIssuer, "nonce_endpoint" to "$advertisedExtendedIssuer/advertised/extended/nonce$endpointQuery"))
            }
            for (path in listOf("/attest/advertised/extended/nonce", "/attest/openid4vci/$RUN/extended/nonce")) {
                route(path) {
                    receivedQueries.getOrPut("extended-nonce") { mutableListOf() } += it.requestURI.rawQuery
                    assertEquals("POST", it.requestMethod)
                    assertTrue(it.requestBody.readBytes().isEmpty())
                    assertNull(it.requestHeaders.getFirst("Content-Type"))
                    extendedNonceRequests += it.requestURI.path
                    respond(it, mapOf("c_nonce" to "attest-nonce"))
                }
            }
            route("/attest/openid4vci/$RUN/mdl-credential") { exchange ->
                receivedQueries.getOrPut("mdl-credential") { mutableListOf() } += exchange.requestURI.rawQuery
                val key = admitRequest(exchange, MdocIssuerSignedVerifier.MDL_DOC_TYPE, advertisedExtendedIssuer, "attest-nonce").single()
                val bound = if (tamper == Tamper.WRONG_DEVICE_KEY) TestX509.p256().public as ECPublicKey else key
                val mdoc = MdocTestIssuer.issuerSigned(
                    pki, MdocIssuerSignedVerifier.MDL_DOC_TYPE, "org.iso.18013.5.1",
                    listOf("family_name" to CborEncoding.text("Petrova"), "driving_privileges" to CborEncoding.array()),
                    bound, extendedValidFrom, extendedValidUntil, status = 5L to MDL_STATUS,
                )
                val credential = Base64.getEncoder().encodeToString(mdoc)
                respondRaw(exchange,
                    """{"format":"mso_mdoc","doctype":"${MdocIssuerSignedVerifier.MDL_DOC_TYPE}","credential":"$credential","status":{"idx":5,"uri":"$MDL_STATUS"}}""",
                )
            }
            route("/attest/openid4vci/$RUN/ehic-credential") { exchange ->
                receivedQueries.getOrPut("ehic-credential") { mutableListOf() } += exchange.requestURI.rawQuery
                val key = admitRequest(exchange, EHIC, advertisedExtendedIssuer, "attest-nonce").single()
                val sdJwt = ehicCustomSdJwt?.invoke(key) ?: ehic(key)
                respondRaw(exchange,
                    """{"format":"dc+sd-jwt","vct":"$EHIC","credential":"$sdJwt","status":{"idx":7,"uri":"$EHIC_STATUS"}}""",
                )
            }
            server.start()
        }

        /** Checks DPoP/attestation headers and key proofs exactly as the issuer would; returns the proven keys. */
        private fun admitRequest(exchange: HttpExchange, configuration: String, audience: String, nonce: String): List<ECPublicKey> =
            admitRequestBody(exchange, exchange.requestBody.readBytes(), configuration, audience, nonce, configuration)

        private fun admitRequestBody(
            exchange: HttpExchange,
            requestBody: ByteArray,
            configuration: String,
            audience: String,
            nonce: String,
            tokenConfiguration: String,
        ): List<ECPublicKey> {
            assertEquals("POST", exchange.requestMethod)
            requests += mapOf(
                "authorization" to exchange.requestHeaders.getFirst("Authorization"),
                "dpop" to exchange.requestHeaders.getFirst("DPoP"),
                "client_attestation" to exchange.requestHeaders.getFirst("OAuth-Client-Attestation"),
            )
            assertEquals("DPoP token-$tokenConfiguration", exchange.requestHeaders.getFirst("Authorization"))
            tokenBindings["token-$tokenConfiguration"]?.let { bound ->
                val requestPath = exchange.requestURI.rawPath
                val requestUrl = when {
                    explicitPidPort && audience == pidIssuer -> "$PID_ORIGIN$requestPath"
                    explicitExtendedPort && audience == advertisedExtendedIssuer -> extendedIssuer + requestPath.removePrefix("/attest")
                    else -> "$origin$requestPath"
                }
                assertEquals("credential DPoP proof must use the token-bound key", bound, verifyDpop(exchange, requestUrl, "token-$tokenConfiguration"))
                if (tokenConfiguration != LiveCredentialWire.PID_MDOC_CONFIGURATION) {
                    assertEquals("the credential request repeats the grant's WIA", tokenWias["token-$tokenConfiguration"], verifyClientAttestation(exchange, audience))
                }
            }
            credentialRequestSizes += requestBody.size
            val body = objectOf(requestBody)
            assertEquals(setOf("credential_configuration_id", "proofs"), body.keys)
            assertEquals(configuration, body["credential_configuration_id"])
            val proofs = ((body["proofs"] as Map<*, *>)["jwt"] as List<*>).map { it as String }
            return proofs.map { proof ->
                val parts = proof.split('.')
                val header = objectOf(Base64.getUrlDecoder().decode(parts[0]))
                val claims = objectOf(Base64.getUrlDecoder().decode(parts[1]))
                assertEquals("openid4vci-proof+jwt", header["typ"])
                assertEquals(fixtureKa(nonce, proofs.size, keyAttestationPadding), header["key_attestation"])
                assertEquals(audience, claims["aud"])
                assertEquals(nonce, claims["nonce"])
                proofAudiences += claims["aud"] as String
                proofNonces += claims["nonce"] as String
                val key = ecKey(header["jwk"] as Map<*, *>)
                val verified = Signature.getInstance("SHA256withECDSA").run {
                    initVerify(key)
                    update("${parts[0]}.${parts[1]}".toByteArray(Charsets.US_ASCII))
                    verify(LiveCredentialProofs.p1363ToDer(Base64.getUrlDecoder().decode(parts[2])))
                }
                assertTrue("proof must be signed by the presented key", verified)
                key
            }
        }

        private fun pidSdJwt(key: ECPublicKey): String {
            val attributes = mutableMapOf<String, Any>(
                "family_name" to "Petrova", "given_name" to "Elena", "birthdate" to "2000-01-01",
                "place_of_birth" to mapOf("country" to "BG"), "nationalities" to listOf("BG"),
                "issuing_authority" to "Synthetic issuer", "issuing_country" to "BG",
                "personal_administrative_number" to "SYN-1234",
            )
            if (tamper == Tamper.MISSING_PID_CLAIM) attributes.remove("birthdate")
            val disclosures = attributes.toSortedMap().entries.mapIndexed { i, (name, value) ->
                url(json(listOf(url(ByteArray(16) { (i + 1).toByte() }), name, value)))
            }
            val digests = disclosures.map { url(MessageDigest.getInstance("SHA-256").digest(it.toByteArray(Charsets.US_ASCII))) }.sorted()
            val signer = if (tamper == Tamper.WRONG_PID_SIGNER) pki else sdJwtPki
            val header = json(mapOf(
                "alg" to "ES256", "typ" to "dc+sd-jwt",
                "kid" to ("pid-sd-jwt-signer." + url(MessageDigest.getInstance("SHA-256").digest(signer.ds.publicKey.encoded))),
                "x5c" to listOf(Base64.getEncoder().encodeToString(signer.ds.encoded)),
            ))
            val payload = json(buildMap {
                put("iss", pidIssuer)
                put("vct", LiveCredentialWire.PID_SD_JWT_VCT)
                put("iat", pidValidFrom.epochSecond)
                put("nbf", pidValidFrom.epochSecond)
                put("exp", pidValidUntil.epochSecond)
                put("_sd_alg", "sha-256")
                put("_sd", digests)
                put("cnf", mapOf("jwk" to LiveCredentialProofs.jwk(key)))
                put("status", mapOf("status_list" to mapOf("idx" to 200, "uri" to (sdJwtStatusOverride ?: "https://status.bg-open-wallet.test/pid-sd-jwt/v1/$RUN/list-1"))))
                if (tamper == Tamper.CLEAR_PID_CLAIM) put("given_name", "Elena")
            })
            val input = "${url(header)}.${url(payload)}"
            val sig = Signature.getInstance("SHA256withECDSA").run {
                initSign(signer.dsKey.private)
                update(input.toByteArray(Charsets.US_ASCII))
                TestX509.derToP1363(sign())
            }
            return "$input.${url(sig)}~${disclosures.joinToString("~")}~"
        }

        private fun pidMdoc(issuer: MdocTestPki, key: ECPublicKey, index: Int): ByteArray {
            val docType = if (tamper == Tamper.AGE_ONLY_PID) MdocIssuerSignedVerifier.AGE_DOC_TYPE else MdocIssuerSignedVerifier.PID_DOC_TYPE
            return MdocTestIssuer.issuerSigned(
                issuer, docType, docType,
                if (docType == MdocIssuerSignedVerifier.PID_DOC_TYPE) MdocTestIssuer.pidElements()
                    else listOf("age_over_18" to MdocTestIssuer.TRUE),
                key, pidValidFrom, pidValidUntil,
                status = if (tamper == Tamper.PID_STATUS_MISSING) null else (100L + index) to (mdocStatusOverride ?: "https://status.bg-open-wallet.test/pid-mdoc/v1/$RUN/list-1"),
            )
        }

        private fun ehic(key: ECPublicKey): String {
            val disclosures = listOf(
                listOf("c2FsdC0xLWZvci1laGlj", "personal_administrative_number", "BG-1234567890"),
                listOf("c2FsdC0yLWZvci1laGlj", "issuing_country", "BG"),
            ).map { url(ehicDisclosureTransform(json(it))) }
            val digests = disclosures.map { url(MessageDigest.getInstance("SHA-256").digest(it.toByteArray(Charsets.US_ASCII))) }
            val header = ehicHeaderTransform(json(mapOf(
                "alg" to "ES256", "typ" to "dc+sd-jwt", "x5c" to listOf(Base64.getEncoder().encodeToString(pki.ds.encoded)),
            )))
            val payload = ehicPayloadTransform(json(mapOf(
                "iss" to advertisedExtendedIssuer, "vct" to EHIC, "iat" to extendedValidFrom.epochSecond, "nbf" to extendedValidFrom.epochSecond,
                "exp" to extendedValidUntil.epochSecond, "_sd_alg" to "sha-256", "_sd" to digests,
                "cnf" to mapOf("jwk" to LiveCredentialProofs.jwk(key)),
                "status" to mapOf("status_list" to mapOf("idx" to 7, "uri" to EHIC_STATUS)),
            )))
            val input = url(header) + "." + url(payload)
            val signature = Signature.getInstance("SHA256withECDSA").run {
                initSign(pki.dsKey.private)
                update(input.toByteArray(Charsets.US_ASCII))
                TestX509.derToP1363(sign())
            }
            val shown = if (tamper == Tamper.EDITED_DISCLOSURE) {
                listOf(url(json(listOf("c2FsdC0xLWZvci1laGlj", "personal_administrative_number", "BG-0000000000")))) + disclosures.drop(1)
            } else {
                disclosures
            }
            return input + "." + url(signature) + "~" + shown.joinToString("~") + "~"
        }

        private fun requireProviderSession(exchange: HttpExchange, call: String) {
            assertEquals("POST", exchange.requestMethod)
            assertEquals("Bearer $providerBearer", exchange.requestHeaders.getFirst("Authorization"))
            providerCalls += call
        }

        /** OAuth-Client-Attestation (WIA) + PoP signed by the attested instance key for [audience]. */
        private fun verifyClientAttestation(exchange: HttpExchange, audience: String): String {
            val wia = requireNotNull(exchange.requestHeaders.getFirst("OAuth-Client-Attestation"))
            assertEquals(WALLET_CLIENT_ID, bg.openwallet.androidwallet.WalletWireJson.decodeResponseObject(Base64.getUrlDecoder().decode(wia.split('.')[1]))["sub"])
            val pop = requireNotNull(exchange.requestHeaders.getFirst("OAuth-Client-Attestation-PoP")).split('.')
            val header = objectOf(Base64.getUrlDecoder().decode(pop[0]))
            val claims = objectOf(Base64.getUrlDecoder().decode(pop[1]))
            assertEquals("oauth-client-attestation-pop+jwt", header["typ"])
            assertEquals("exact PoP claim set", setOf("aud", "iat", "iss", "jti"), claims.keys)
            assertEquals(WALLET_CLIENT_ID, claims["iss"])
            assertEquals(audience, claims["aud"])
            assertTrue("PoP must be signed by the attested instance key", es256(ecKey(requireNotNull(instanceJwk)), pop))
            popAudiences += audience
            return wia
        }

        /** Verifies an RFC 9449 DPoP proof and returns its key's RFC 7638 thumbprint. */
        private fun verifyDpop(exchange: HttpExchange, htu: String, accessToken: String?): String {
            val proof = requireNotNull(exchange.requestHeaders.getFirst("DPoP")).split('.')
            val header = objectOf(Base64.getUrlDecoder().decode(proof[0]))
            val claims = objectOf(Base64.getUrlDecoder().decode(proof[1]))
            assertEquals("dpop+jwt", header["typ"])
            assertEquals("ES256", header["alg"])
            assertEquals("POST", claims["htm"])
            assertEquals(htu, claims["htu"])
            assertNotNull(claims["jti"])
            if (accessToken == null) {
                assertTrue("token request proof carries no ath", "ath" !in claims)
            } else {
                assertEquals(url(MessageDigest.getInstance("SHA-256").digest(accessToken.toByteArray())), claims["ath"])
            }
            val jwk = header["jwk"] as Map<*, *>
            assertTrue("DPoP proof must verify under its jwk", es256(ecKey(jwk), proof))
            val canonical = "{\"crv\":\"${jwk["crv"]}\",\"kty\":\"${jwk["kty"]}\",\"x\":\"${jwk["x"]}\",\"y\":\"${jwk["y"]}\"}"
            return url(MessageDigest.getInstance("SHA-256").digest(canonical.toByteArray()))
        }

        private fun es256(key: PublicKey, parts: List<String>) = Signature.getInstance("SHA256withECDSA").run {
            initVerify(key)
            update("${parts[0]}.${parts[1]}".toByteArray(Charsets.US_ASCII))
            verify(LiveCredentialProofs.p1363ToDer(Base64.getUrlDecoder().decode(parts[2])))
        }

        private fun verifyReplenishment(fields: Map<String, String>, binding: Map<String, String>, endpoint: String) {
            val proof = requireNotNull(fields[POA_PROOF]).split('.')
            val header = objectOf(Base64.getUrlDecoder().decode(proof[0]))
            val claims = objectOf(Base64.getUrlDecoder().decode(proof[1]))
            val key = ecKey(header["jwk"] as Map<*, *>)
            val dedicated = LiveWalletCredentialAuthorization.thumbprint(key)
            assertEquals(setOf("alg", "jwk", "typ"), header.keys)
            assertEquals("ES256", header["alg"])
            assertEquals("application/vnd.bg-open-wallet.proof-of-age-replenishment-dpop-proof+jwt", header["typ"])
            assertEquals(binding[POA_JKT], dedicated)
            assertTrue(dedicated != binding["dpop_jkt"])
            assertTrue(es256(key, proof))
            assertEquals(setOf("aud", "client_id", "htm", "htu", "iat", "jti", "ordinary_transaction_dpop_jkt",
                "profile_id", POA_JKT, "run_id", "scope"), claims.keys)
            assertEquals(pidIssuer, claims["aud"])
            assertEquals(WALLET_CLIENT_ID, claims["client_id"])
            assertEquals("POST", claims["htm"])
            assertEquals(endpoint, claims["htu"])
            assertEquals(binding["dpop_jkt"], claims["ordinary_transaction_dpop_jkt"])
            assertEquals(dedicated, claims[POA_JKT])
            assertEquals(RUN, claims["run_id"])
            assertEquals("onboarding-synthetic-v1", claims["profile_id"])
            assertEquals("proof_of_age_replenishment", claims["scope"])
            val jti = claims["jti"] as String
            assertEquals(16, Base64.getUrlDecoder().decode(jti).size)
            assertTrue(poaProofIds.add(jti))
        }

        private fun formOf(bytes: ByteArray): Map<String, String> = String(bytes, Charsets.US_ASCII).split('&')
            .filter(String::isNotEmpty)
            .associate { URLDecoder.decode(it.substringBefore('='), "UTF-8") to URLDecoder.decode(it.substringAfter('='), "UTF-8") }

        private fun route(path: String, handler: (HttpExchange) -> Unit) {
            server.createContext(path) { exchange -> exchange.use { handler(it) } }
        }

        private fun respond(exchange: HttpExchange, body: Any, status: Int = 200) =
            respondBytes(exchange, json(body), status)

        private fun respondRaw(exchange: HttpExchange, body: String, status: Int = 200) =
            respondBytes(exchange, body.toByteArray(Charsets.UTF_8), status)

        private fun respondBytes(exchange: HttpExchange, bytes: ByteArray, status: Int) {
            exchange.responseHeaders.set("Content-Type", "application/json")
            exchange.sendResponseHeaders(status, bytes.size.toLong())
            exchange.responseBody.write(bytes)
        }

        fun settings() = LiveSettings(
            bases = LiveService.entries.associateWith { if (it == LiveService.PID) pidIssuer else origin },
            runId = RUN, releaseSpki = b64(TestX509.p256().public.encoded),
            tlsRoot = b64(tlsRoot.encoded),
        )

        /** Simulates the browser leg and returns the redirect without following it. */
        fun browse(authorize: URI): URI {
            val connection = loopbackUrl(authorize.toURL()).openConnection() as HttpsURLConnection
            connection.sslSocketFactory = requireNotNull(settings().pinnedSocketFactory())
            connection.instanceFollowRedirects = false
            try {
                assertEquals(302, connection.responseCode)
                return URI(connection.getHeaderField("Location"))
            } finally {
                connection.disconnect()
            }
        }

        fun poaLane(expectedKey: ECPublicKey, exchangeSizes: MutableList<Pair<Int, Int>>, negative: Boolean = false): bg.openwallet.wallet.net.LiveProofOfAgeTransport {
            val nonce = url(ByteArray(32) { 1 })
            val rotated = url(ByteArray(32) { 4 })
            val ka = fixtureKa(nonce, 30)
            val access = "e30.e30.c2ln"
            val grant = "e30.e30.Z3JhbnQ"
            val issuer = URI(extendedIssuer)
            val wia = "e30.e30.d2lh"
            var targets = emptyList<ECPublicKey>()
            fun cover(exchange: HttpExchange, request: Int, response: Int, media: String = "application/json",
                      handler: (ByteArray) -> Map<String, Any>) {
                assertEquals("POST", exchange.requestMethod)
                assertEquals("bgow-pad-v1", exchange.requestHeaders.getFirst("Content-Encoding"))
                assertEquals("bgow-pad-v1", exchange.requestHeaders.getFirst("Accept-Encoding"))
                val inner = bg.openwallet.androidwallet.BgowPadV1.decode(exchange.requestBody.readBytes(), request)
                val bytes = json(handler(inner))
                val padded = bg.openwallet.androidwallet.BgowPadV1.encode(bytes, response, ByteArray(response - bytes.size - 12))
                exchange.responseHeaders.set("Content-Encoding", "bgow-pad-v1")
                exchange.responseHeaders.set("Content-Type", media)
                exchange.sendResponseHeaders(200, padded.size.toLong())
                exchangeSizes += request to response
                exchange.responseBody.write(padded)
            }
            fun verifyProof(exchange: HttpExchange, accessToken: String?) {
                val proof = exchange.requestHeaders.getFirst("DPoP")
                val parts = proof.split('.')
                val header = objectOf(Base64.getUrlDecoder().decode(parts[0]))
                val claims = objectOf(Base64.getUrlDecoder().decode(parts[1]))
                assertEquals(expectedKey, ecKey(header.getValue("jwk") as Map<*, *>))
                assertTrue(es256(expectedKey, parts))
                assertEquals(accessToken?.let { url(MessageDigest.getInstance("SHA-256").digest(it.toByteArray())) }, claims["ath"])
            }
            route("/attest/openid4vci/$RUN/nonce") { exchange ->
                cover(exchange, 16_384, 16_384) { body ->
                    assertTrue(body.isEmpty())
                    mapOf("c_nonce" to nonce)
                }
            }
            route("$pidRoutePrefix/oauth/$RUN/token") { exchange ->
                cover(exchange, 65_536, 32_768) { body ->
                    assertEquals(wia, exchange.requestHeaders.getFirst("OAuth-Client-Attestation"))
                    verifyProof(exchange, null)
                    assertEquals(mapOf("client_id" to "fixture-wallet", "grant_type" to "refresh_token",
                        "refresh_token" to url(ByteArray(32)), "scope" to "proof_of_age_replenishment"), formOf(body))
                    mapOf("access_token" to access, "refresh_token" to rotated, "token_type" to "DPoP",
                        "scope" to "proof_of_age_replenishment", "expires_in" to 900)
                }
            }
            route("$pidRoutePrefix/proof-of-age/v1/$RUN/derivation-grants") { exchange ->
                cover(exchange, 16_384, 16_384, "application/vnd.bg-open-wallet.proof-of-age-derivation-grant.v1+json") { body ->
                    verifyProof(exchange, access)
                    val request = objectOf(body)
                    assertEquals(ka, request["ka_compact_jwt"])
                    assertEquals(wia, request["wia_compact_jwt"])
                    assertEquals(targets, (request["ordered_target_public_keys"] as List<*>).map { ecKey(it as Map<*, *>) })
                    if (negative) mapOf("outcome" to "PREDICATE_NOT_SATISFIED", "issuance_request_id" to request.getValue("issuance_request_id"))
                    else mapOf("derivation_grant" to grant)
                }
            }
            route("/attest/openid4vci/$RUN/credential") { exchange ->
                cover(exchange, 65_536, 1_048_576) { body ->
                    verifyProof(exchange, access)
                    val request = objectOf(body)
                    assertEquals("synthetic_proof_of_age_mdoc_v1", request["credential_configuration_id"])
                    assertEquals(grant, request["proof_of_age_derivation_grant"])
                    val proof = ((request["proofs"] as Map<*, *>)["jwt"] as List<*>).single() as String
                    assertTrue(es256(targets.first(), proof.split('.')))
                    val docType = MdocIssuerSignedVerifier.AGE_DOC_TYPE
                    val rows = targets.mapIndexed { index, key ->
                        val credential = MdocTestIssuer.issuerSigned(pki, docType, docType, listOf("age_over_18" to MdocTestIssuer.TRUE),
                            key, now.minusSeconds(60), now.plusSeconds(600), status = index.toLong() to "https://status.bg-open-wallet.test/poa/v1/$RUN/list-1")
                        mapOf("credential" to url(credential))
                    }
                    mapOf("credentials" to rows, "retirement_authorization_receipt" to "NONE")
                }
            }
            return object : bg.openwallet.wallet.net.LiveProofOfAgeTransport {
                override val issuer = issuer
                override suspend fun attest(runId: String, nonce: String, holders: List<bg.openwallet.wallet.net.LiveHolderKey>):
                    Pair<bg.openwallet.wallet.net.LiveClientAttestation, String> {
                    assertEquals(RUN, runId)
                    assertEquals(30, holders.size)
                    targets = holders.map { it.publicKey as ECPublicKey }
                    return bg.openwallet.wallet.net.LiveClientAttestation(wia, "fixture-wallet", now.plusSeconds(900),
                        bg.openwallet.wallet.net.LiveUnitPopKey("unit-1", "unit-pop-1", enrolledUnitKey.public as ECPublicKey)) to ka
                }

                override suspend fun exchange(destination: URI, headers: Map<String, String>, paddedBody: ByteArray, responseSize: Int):
                    bg.openwallet.wallet.net.PoaCoverResponse {
                    val connection = loopbackUrl(destination.toURL()).openConnection() as HttpsURLConnection
                    connection.sslSocketFactory = requireNotNull(settings().pinnedSocketFactory())
                    try {
                        connection.requestMethod = "POST"
                        connection.doOutput = true
                        connection.setFixedLengthStreamingMode(paddedBody.size)
                        headers.filterKeys { it != "Content-Length" }.forEach(connection::setRequestProperty)
                        connection.outputStream.use { it.write(paddedBody) }
                        assertEquals(responseSize.toLong(), connection.contentLengthLong)
                        return bg.openwallet.wallet.net.PoaCoverResponse(connection.responseCode, connection.contentType,
                            connection.contentEncoding, connection.inputStream.use { it.readBytes() })
                    } finally {
                        connection.disconnect()
                    }
                }
            }
        }

        private fun loopbackUrl(url: URL): URL = when (url.host) {
            PID_HOST -> URI("$origin${url.file}").toURL()
            extendedHost -> URI("$origin/attest${url.file}").toURL()
            else -> url
        }

        override fun close() = server.stop(0)
    }

    private class Wallet(
        val services: Services,
        roots: List<X509Certificate> = listOf(services.pki.iaca),
        pidRoots: List<X509Certificate> = roots,
        eaaRoots: List<X509Certificate> = roots,
        private val authorized: Boolean = true,
        productionAuthorizer: Boolean = false,
        var failingSummaryStorage: Boolean = false,
        explicitExtendedIssuer: URI? = null,
        val now: Instant = services.now,
        oauthStorageOverride: EncryptedWalletStorage? = null,
        keysOverride: MemoryKeys? = null,
        private val replacement: PidActivationLineage? = null,
        destroyRetiredKeys: Boolean = false,
    ) {
        val clock = FixedClock(now)
        val keys = keysOverride ?: MemoryKeys(services.pki, now)
        private var oauthSealed: ByteArray? = null
        val oauthStorage = oauthStorageOverride ?: EncryptedWalletStorage({ oauthSealed?.copyOf() }, { oauthSealed = it.copyOf() },
            AesGcmWalletCipher(SecretKeySpec(ByteArray(32) { 17 }, "AES")))
        val authorization = Authorization(URI(services.extendedIssuer)) { null }
        val settings = services.settings()

        /** The production authorizer exactly as both WalletGatewayFactory flavours build it. */
        val liveAuthorization: LiveWalletCredentialAuthorization? = if (productionAuthorizer) {
            if (explicitExtendedIssuer != null) {
                LiveWalletCredentialAuthorization(keys, explicitExtendedIssuer, LiveCredentialWiring.REDIRECT_URI, clock = clock)
            } else {
                LiveCredentialWiring.authorization(keys, settings, services.transport, clock, PidOAuthJournal(oauthStorage))
            }
        } else {
            null
        }
        val activation = InMemoryLiveActivationStateStore().apply {
            save(LiveActivationState(unit = OperationalLiveUnit("unit-1", "account-1", "unit-pop-1", SESSION_HANDLE, now.plusSeconds(3_600))))
        }
        val admitted = mutableListOf<SingleUsePidInstance>()
        var poolSealed: ByteArray? = null
        val cipher = AesGcmWalletCipher(SecretKeySpec(ByteArray(32) { (it * 7).toByte() }, "AES"))
        val poolStore = EncryptedPidBatchPoolStore(
            EncryptedWalletStorage(
                { poolSealed?.copyOf() },
                { poolSealed = it.copyOf() },
                cipher,
            ),
        )
        val pool = PidBatchPool(lowWaterMark = 0, store = poolStore,
            onDestroyKeyAlias = (keys::destroy).takeIf { destroyRetiredKeys })
        var sealed: ByteArray? = null
        val vault = EncryptedLiveCredentialVault(
            EncryptedWalletStorage(
                { sealed?.copyOf() },
                { if (failingSummaryStorage) throw java.io.IOException("storage full") else sealed = it.copyOf() },
                cipher,
            ),
            admitPid = { instances ->
                PidBatchIssuance.admitIssuedBatch(pool, instances, pidRoots, keys::publicKey, now = clock.instant()).also {
                    admitted += instances
                }
            },
            pidRemaining = { at -> pool.availableCountAt(at, MdocIssuerSignedVerifier.PID_DOC_TYPE) },
            pidRoots = { pidRoots },
            eaaRoots = { eaaRoots },
            pidValidUntil = { pool.latestValidUntil },
            pidIssuerFallback = { services.pidIssuer },
            clock = clock,
            pidLastMetadata = { pool.lastAdmittedMetadata },
            admitPidWithIssuer = { instances, issuer ->
                PidBatchIssuance.admitIssuedBatch(pool, instances, pidRoots, keys::publicKey, now = clock.instant(), issuer = issuer).also {
                    admitted += instances
                }
            },
            hasActivatedPair = pool::hasActivatedPair,
            admitPoa = { instances, epoch, retire, cutoverAt ->
                pool.addBatch(instances, agePack = true, epochId = epoch, retirePoaBatch = retire, cutoverAt = cutoverAt)
            },
            poaCutoverAtLookup = pool::poaCutoverAt,
            markPoaBlocked = pool::markPoaRetirementRecoveryBlocked,
            finishPoa = pool::finishPoaRetirement,
            removeFromPool = pool::removeCredentials,
            retryPoolKeyDeletions = pool::retryPendingKeyDeletions,
            admitVerifiedPair = { pair, mdoc, issuer, at, supersedePid ->
                pool.addBatch(listOf(mdoc), issuer = issuer, issuedAt = at, verifiedPair = pair, supersedePid = supersedePid).also { admitted += mdoc }
            },
            admitPidWithMetadata = { instances, issuer, batchId, receiptDigest ->
                PidBatchIssuance.admitIssuedBatch(
                    pool, instances, pidRoots, keys::publicKey, now = clock.instant(),
                    issuer = issuer, batchId = batchId, receiptDigest = receiptDigest,
                ).also {
                    admitted += instances
                }
            },
        )
        var receiptSigner = services.receiptKey.public as ECPublicKey
        var signingHistory = PidSigningHistory(RUN, listOf(
            historyRow(PidSigningHistory.MDOC, services.pki.ds),
            historyRow(PidSigningHistory.SD_JWT, services.sdJwtPki.ds),
            PidSigningHistory.Row(PidSigningHistory.RECEIPT, LivePidPairActivation.keyVersionId(receiptSigner),
                "", LivePidPairActivation.sha256Hex(receiptSigner.encoded), "CURRENT", NOW.minusSeconds(999), NOW.plusSeconds(86_400)),
        ))
        fun reopenGateway(poa: bg.openwallet.wallet.net.LiveProofOfAgeTransport? = null,
                          restoredAuthorization: LiveWalletCredentialAuthorization? = liveAuthorization) = LiveWalletHttpGateway(
            settings, services.transport, MemoryCatalogueCheckpoint(), clock = clock,
            credentialAuthorization = restoredAuthorization ?: authorization.takeIf { authorized }, credentialKeys = keys, credentialVault = vault,
            activationStore = activation, lostUnitReplacement = replacement, proofOfAge = poa,
            poaIssuerTrust = object : bg.openwallet.wallet.net.PoaIssuerTrust {
                override val plannedTeardown: Instant = NOW.plusSeconds(30L * 86_400)
                override fun verify(encoded: ByteArray, target: java.security.PublicKey, run: String, at: Instant) =
                    MdocIssuerSignedVerifier.verify(encoded, listOf(services.pki.iaca), target, setOf(MdocIssuerSignedVerifier.AGE_DOC_TYPE), at)
            },
            pidActivationReceiptKey = receiptSigner, pidSdJwtRoots = listOf(services.sdJwtPki.iaca), pidSigningHistory = signingHistory,
            physicalWalletKeys = AndroidHardwareKeyStore(EnrolledUnitKey(services.enrolledUnitKey), { true }, {}),
        )
        val gateway = reopenGateway()
    }

    @Test
    fun hardwareChallengeMatchesProviderForRawAndSignedIssuerNonces() {
        val raw = ByteArray(32) { it.toByte() }
        val compact = "eyJhbGciOiJFUzI1NiJ9.eyJqdGkiOiJub25jZSJ9.c2ln"
        assertArrayEquals(raw, AndroidKeystoreCredentialKeys.attestationChallenge(url(raw)))
        assertArrayEquals(
            MessageDigest.getInstance("SHA-256").digest(compact.toByteArray(Charsets.US_ASCII)),
            AndroidKeystoreCredentialKeys.attestationChallenge(compact),
        )
    }

    @Test
    fun es256ConvertsKnownHighSToVerifiableLowSAndRejectsOutOfRangeScalars() {
        val order = BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)
        val params = AlgorithmParameters.getInstance("EC").apply { init(ECGenParameterSpec("secp256r1")) }
            .getParameterSpec(ECParameterSpec::class.java)
        // Fixed test vector with private scalar and signing nonce both equal to one.
        val key = KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(params.generator, params))
        val payload = "low-S verification 0".toByteArray(Charsets.US_ASCII)
        val r = params.generator.affineX
        val highS = BigInteger("ADA07FE4245DA83E7AD0388DC16DA1D54557405761D2C16D780DA7084C28E721", 16)
        val der = TestX509.seq(TestX509.int(r), TestX509.int(highS))
        fun verifies(signature: ByteArray) = Signature.getInstance("SHA256withECDSA").run {
            initVerify(key)
            update(payload)
            verify(signature)
        }
        assertTrue(highS > order.shiftRight(1))
        assertTrue(verifies(der))
        val raw = LiveCredentialProofs.derToP1363(der)
        assertEquals(64, raw.size)
        assertEquals(r, BigInteger(1, raw.copyOfRange(0, 32)))
        val lowS = BigInteger(1, raw.copyOfRange(32, 64))
        assertEquals(order - highS, lowS)
        assertTrue(lowS <= order.shiftRight(1))
        assertTrue(verifies(LiveCredentialProofs.p1363ToDer(raw)))
        for (invalid in listOf(BigInteger.ZERO, BigInteger.ONE.negate(), order, order + BigInteger.ONE)) {
            for ((first, second) in listOf(invalid to r, r to invalid)) {
                assertThrows(IllegalArgumentException::class.java) {
                    LiveCredentialProofs.derToP1363(TestX509.seq(TestX509.int(first), TestX509.int(second)))
                }
            }
        }
    }

    @Test
    fun pidOAuthBindsFreshTransactionKeysAndUsesSignedNonceWithWalletProvider() = runBlocking {
        Services().use { services ->
            services.advertiseSignedNonce = true
            services.credentialTransactionHeader = false
            val wallet = Wallet(services, productionAuthorizer = true)
            wallet.gateway.acceptProviderSessionHandoff(SESSION_HANDLE, services.providerBearer)
            repeat(2) {
                val browser = wallet.gateway.beginCredentialAuthorization(CredentialKind.PID)
                assertEquals(setOf(LiveCredentialWire.PID_MDOC_CONFIGURATION),
                    wallet.gateway.completeCredentialAuthorization(services.browse(browser)))
            }
            assertEquals(2, services.parOrdinaryKeys.size)
            assertEquals(4, services.poaProofIds.size)
            assertEquals(1, wallet.gateway.issuePidBatch())
            assertEquals(List(2) { "/pid/openid4vci/$RUN/signed-nonce" }, services.pidNonceRequests)
            assertEquals(listOf("wallet-instance", "wallet-instance", "key", "key"), services.providerCalls)
        }
    }

    @Test
    fun pidRequiresTheTransactionHeaderFromAtLeastOneResponse() = runBlocking {
        Services().use { services ->
            services.credentialTransactionHeader = false
            val wallet = Wallet(services)
            val refusal = runCatching { wallet.gateway.issuePidBatch() }.exceptionOrNull() as LiveRefusal
            assertEquals(LiveIssue.MALFORMED_RESPONSE, refusal.issue)
            assertTrue(wallet.keys.keys.isEmpty())
            assertNull(wallet.vault.pendingPidPair())
        }
    }

    @Test
    fun pidCompanionRetriesWithFreshNonceBoundHolderAttestation() = runBlocking {
        Services().use { services ->
            services.invalidCompanionNonce = true
            val wallet = Wallet(services, productionAuthorizer = true)
            wallet.gateway.acceptProviderSessionHandoff(SESSION_HANDLE, services.providerBearer)
            wallet.gateway.completeCredentialAuthorization(services.browse(wallet.gateway.beginCredentialAuthorization(CredentialKind.PID)))
            assertEquals(1, wallet.gateway.issuePidBatch())
            assertEquals(3, services.pidNonceRequests.size)
            assertEquals(3, services.proofNonces.distinct().size)
            assertEquals(2, services.companionKeys.size)
            val thumbprints = services.companionKeys.map { LiveWalletCredentialAuthorization.thumbprint(it) }
            assertEquals(thumbprints.first(), thumbprints.last())
            assertTrue(wallet.keys.destroyed.isEmpty())
            assertEquals(services.proofNonces.take(2), wallet.keys.holderNonces)
            assertEquals(3, services.attestedHolders.size)
            assertEquals(2, wallet.keys.keys.keys.count { it.contains(".pid.attested.") })
        }
    }

    @Test
    fun revokedActivationReplayClearsPendingKeys() = runBlocking {
        Services().use { services ->
            val wallet = Wallet(services)
            services.loseActivationResponse = true
            assertThrows(LiveRefusal::class.java) { runBlocking { wallet.gateway.issuePidBatch() } }
            val pending = requireNotNull(wallet.vault.pendingPidPair())
            assertFalse(wallet.keys.destroyed.contains(pending.mdoc.keyAlias))
            services.activationRevoked = true
            assertThrows(LiveRefusal::class.java) { runBlocking { wallet.reopenGateway().issuePidBatch() } }
            assertNull(wallet.vault.pendingPidPair())
            assertTrue(wallet.keys.destroyed.containsAll(listOf(pending.mdoc.keyAlias, pending.sdJwtAlias)))
            assertEquals(0, wallet.pool.availableCountAt(NOW))
        }
    }

    @Test
    fun standaloneAgeRejectsExtraDigestsClaimsAndEmbeddedIaca() {
        val pki = MdocTestPki.create(NOW)
        val holder = TestX509.p256().public as ECPublicKey
        val doc = MdocIssuerSignedVerifier.AGE_DOC_TYPE
        val age = listOf("age_over_18" to MdocTestIssuer.TRUE)
        val extra = age + ("family_name" to CborEncoding.text("Ivanova"))
        fun issued(fields: List<Pair<String, ByteArray>>, omit: Boolean = false, root: Boolean = false) =
            MdocTestIssuer.issuerSigned(pki, doc, doc, fields, holder, NOW.minusSeconds(60), NOW.plusSeconds(600),
                omitLastItem = omit, appendIaca = root)
        assertEquals(doc, MdocIssuerSignedVerifier.verify(issued(age), listOf(pki.iaca), holder, setOf(doc), NOW).docType)
        for (invalid in listOf(issued(extra), issued(extra, omit = true), issued(age, root = true))) {
            assertThrows(IllegalArgumentException::class.java) {
                MdocIssuerSignedVerifier.verify(invalid, listOf(pki.iaca), holder, setOf(doc), NOW)
            }
        }
    }

    @Test
    fun unavailablePidChallengeRecoversFromDurablePairWithoutReissuance() = runBlocking {
        Services().use { services ->
            services.failPairActivationChallenge = true
            val wallet = Wallet(services)
            assertEquals(LiveIssue.SERVICE_UNAVAILABLE, (runCatching { wallet.gateway.issuePidBatch() }.exceptionOrNull() as LiveRefusal).issue)
            val pending = requireNotNull(wallet.vault.pendingPidPair())
            assertNull(pending.submission)
            assertEquals(0, wallet.pool.availableCountAt(NOW))
            assertEquals(2, wallet.keys.keys.size)
            services.failPairActivationChallenge = false
            assertEquals(1, wallet.reopenGateway().issuePidBatch())
            assertEquals(2, services.requests.size)
            assertTrue(wallet.keys.destroyed.isEmpty())
            assertNull(wallet.vault.pendingPidPair())
        }
    }

    @Test
    fun expiredPidActivationEvictsPendingPairAndAllowsAnotherIssuance() = runBlocking {
        Services().use { services ->
            services.activationExpired = true
            val wallet = Wallet(services)
            assertTrue(runCatching { wallet.gateway.issuePidBatch() }.exceptionOrNull() is LiveRefusal)
            assertNull(wallet.vault.pendingPidPair())
            assertEquals(2, wallet.keys.destroyed.size)
            assertTrue(wallet.keys.keys.isEmpty())
            services.activationExpired = false
            assertEquals(1, wallet.reopenGateway().issuePidBatch())
        }
    }

    @Test
    fun malformedPidChallengeNeverProducesASubmission() = runBlocking {
        for (challenge in listOf("short", "A".repeat(43) + "=", "A".repeat(42) + "B")) {
            Services().use { services ->
                services.invalidChallenge = challenge
                val wallet = Wallet(services)
                assertTrue(runCatching { wallet.gateway.issuePidBatch() }.exceptionOrNull() is LiveRefusal)
                assertTrue(services.activationRequests.isEmpty())
                assertNull(requireNotNull(wallet.vault.pendingPidPair()).submission)
            }
        }
    }

    @Test
    fun pidMdocRequiresTypedClaimsAndThirtyTwoByteSalts() {
        val pki = MdocTestPki.create(NOW)
        val holder = TestX509.p256().public as ECPublicKey
        val docType = MdocIssuerSignedVerifier.PID_DOC_TYPE
        val claims = MdocTestIssuer.pidElements()
        fun verify(elements: List<Pair<String, ByteArray>>, salt: Int, namespace: String = docType) =
            MdocIssuerSignedVerifier.verify(
                MdocTestIssuer.issuerSigned(pki, docType, namespace, elements, holder, NOW.minusSeconds(60), NOW.plusSeconds(60), saltBytes = salt),
                listOf(pki.iaca), holder, setOf(docType), NOW,
            )
        assertEquals(claims.map { it.first }.toSet(), verify(claims, 32).elements[docType])
        assertThrows(IllegalArgumentException::class.java) { verify(claims.drop(1), 32) }
        assertThrows(IllegalArgumentException::class.java) { verify(claims, 16) }
        assertThrows(IllegalArgumentException::class.java) { verify(claims, 32, "other") }
        val invalidDate = claims.map { if (it.first == "birth_date") it.first to CborEncoding.text("2000-01-01") else it }
        assertThrows(IllegalArgumentException::class.java) { verify(invalidDate, 32) }
    }

    @Test
    fun membershipAdmissionRequiresTrueStatusNamespaceAndCataloguePolicy() {
        val issuer = "https://membership.issuer.bg-open-wallet.test"
        val pki = MdocTestPki.create(NOW, dsEku = false, sanUris = listOf(issuer))
        val key = TestX509.p256().public as ECPublicKey
        val vct = "urn:bg-open-wallet:synthetic:demo-membership:1"
        val catalogueRef = "a".repeat(64)
        val policy = mapOf("rulebook" to "rulebook", "standard_pin" to "standard", "disclosure_claims" to listOf("member"))
        fun verify(value: Any, reference: String = catalogueRef, uri: String = "https://status.bg-open-wallet.test/membership/$RUN/list-1", idx: Long = 3) {
            val disclosure = url(json(listOf(url(ByteArray(16)), "member", value)))
            val header = url(json(mapOf("alg" to "ES256", "typ" to "dc+sd-jwt",
                "x5c" to listOf(Base64.getEncoder().encodeToString(pki.ds.encoded)))))
            val payload = url(json(mapOf(
                "iss" to issuer, "vct" to vct, "iat" to NOW.epochSecond, "nbf" to NOW.epochSecond, "exp" to NOW.plusSeconds(60).epochSecond,
                "_sd_alg" to "sha-256", "_sd" to listOf(url(LiveWalletCredentialAuthorization.sha256(disclosure.toByteArray()))),
                "cnf" to mapOf("jwk" to LiveCredentialProofs.jwk(key)), "status" to mapOf("status_list" to mapOf("idx" to idx, "uri" to uri)),
                "disclosure_policy" to mapOf("rulebook" to "rulebook", "standard_pin" to "standard", "claims" to listOf("member"),
                    "catalogue_reference" to reference),
            )))
            val input = "$header.$payload"
            val signature = Signature.getInstance("SHA256withECDSA").run {
                initSign(pki.dsKey.private)
                update(input.toByteArray(Charsets.US_ASCII))
                TestX509.derToP1363(sign())
            }
            HolderSdJwtVerifier.verify("$input.${url(signature)}~$disclosure~", vct, issuer, key, listOf(pki.iaca), NOW,
                membershipPolicy = policy, catalogueReference = catalogueRef, membershipRunId = RUN)
        }
        verify(true)
        assertThrows(LiveRefusal::class.java) { verify(false) }
        assertThrows(LiveRefusal::class.java) { verify("true") }
        assertThrows(LiveRefusal::class.java) { verify(true, reference = "b".repeat(64)) }
        assertThrows(LiveRefusal::class.java) { verify(true, idx = 16_384) }
        assertThrows(LiveRefusal::class.java) { verify(true, uri = "https://other.bg-open-wallet.test/membership/$RUN/list-1") }
    }

    @Test
    fun deferredMembershipReopensWithTheExactTransactionTokenAndDpopKey() = runBlocking {
        Services().use { services ->
            val wallet = Wallet(services)
            val alias = LiveWalletCredentialAuthorization.DPOP_ALIAS
            val key = wallet.keys.generate(alias) as ECPublicKey
            val destination = URI("https://membership.issuer.bg-open-wallet.test/deferred")
            val journal = bg.openwallet.wallet.net.LiveDeferredMembership(wallet.oauthStorage)
            for ((id, token) in listOf("first" to "token-first", "second" to "token-second")) {
                journal.put(bg.openwallet.wallet.net.DeferredMembership(id, "issuer", "account", 5, NOW.toEpochMilli(),
                    holderKey = "holder-$id", accessToken = token, dpopAlias = alias))
            }
            val reopened = bg.openwallet.wallet.net.LiveDeferredMembership(wallet.oauthStorage)
            val authorizer = LiveWalletCredentialAuthorization(wallet.keys, null, LiveCredentialWiring.REDIRECT_URI, clock = wallet.clock)
            val membership = bg.openwallet.wallet.net.LiveFullMembershipAuthorization(
                authorizer, wallet.keys, destination, wallet.oauthStorage, { emptyList() }, {},
            )
            for (record in reopened.entries()) {
                val headers = membership.deferred(record, destination)
                assertEquals(record.accessToken, headers.accessToken)
                val parts = headers.dpop.split('.')
                val claims = objectOf(Base64.getUrlDecoder().decode(parts[1]))
                assertEquals(url(LiveWalletCredentialAuthorization.sha256(headers.accessToken.toByteArray())), claims["ath"])
                assertTrue(Signature.getInstance("SHA256withECDSA").run {
                    initVerify(key)
                    update("${parts[0]}.${parts[1]}".toByteArray(Charsets.US_ASCII))
                    verify(LiveCredentialProofs.p1363ToDer(Base64.getUrlDecoder().decode(parts[2])))
                })
            }
        }
    }

    @Test
    fun predecessorGrantIsRevokedAfterSuccessorCutoverWithoutDeletingSuccessorFamily() = runBlocking {
        Services().use { services ->
            val wallet = Wallet(services, productionAuthorizer = true)
            val oauth = PidOAuthJournal(wallet.oauthStorage)
            val predecessor = url(ByteArray(16) { 77 })
            val oldOrdinary = "predecessor-dpop"
            val oldFamily = "predecessor-family-dpop"
            wallet.keys.generate(oldOrdinary)
            wallet.keys.generate(oldFamily)
            val oldKeys = bg.openwallet.wallet.net.PidOAuthKeys(oldOrdinary, oldFamily, RUN)
            oauth.stage(oldKeys)
            oauth.promote(oldKeys, bg.openwallet.wallet.net.PidReplenishmentGrant(RUN, predecessor, url(ByteArray(32) { 7 }), oldFamily),
                wallet.keys::destroy)
            val prior = SingleUsePidInstance(predecessor, "prior-key", 3, byteArrayOf(1), NOW.plusSeconds(600))
            val pair = bg.openwallet.wallet.PidPairBinding(predecessor, "a".repeat(64), "b".repeat(64), prior.instanceId, prior.keyAlias,
                LivePidPairActivation.sha256Hex(prior.encodedCredential), "prior-sd-jwt", "prior-sd-key")
            wallet.pool.addBatch(listOf(prior), issuer = services.pidIssuer, issuedAt = NOW, verifiedPair = pair)
            services.activationLineage = PidActivationLineage(PidActivationLineage.Kind.ORDINARY_REISSUANCE, predecessor)
            wallet.gateway.acceptProviderSessionHandoff(SESSION_HANDLE, services.providerBearer)
            wallet.gateway.completeCredentialAuthorization(services.browse(wallet.gateway.beginCredentialAuthorization(CredentialKind.PID)))
            val authorization = requireNotNull(wallet.liveAuthorization)
            val successor = requireNotNull(authorization.pidIssuanceTransactionId())
            assertNotNull(authorization.replenishmentGrant(RUN, predecessor))
            assertEquals(1, wallet.gateway.issuePidBatch())
            assertNull(authorization.replenishmentGrant(RUN, predecessor))
            assertNull(wallet.keys.publicKey(oldFamily))
            assertNotNull(authorization.replenishmentGrant(RUN, successor))
        }
    }

    @Test
    fun localPidDeletionErasesStoredPairAndBothKeys() = runBlocking {
        Services().use { services ->
            val wallet = Wallet(services, destroyRetiredKeys = true)
            wallet.gateway.issuePidBatch()
            val pair = wallet.pool.snapshot().activatedPairs.single()
            wallet.gateway.removeCredential(CredentialKind.PID)
            assertNull(wallet.vault.pendingPidPair())
            assertFalse(wallet.gateway.snapshot().credentials.any { it.kind == CredentialKind.PID })
            assertNull(wallet.keys.publicKey(pair.mdocAlias))
            assertNull(wallet.keys.publicKey(pair.sdJwtAlias))
        }
    }

    @Test
    fun proofOfAgeTrustRequiresDedicatedRootHistoryAndFreshUnrevokedCrl() {
        val domain = "https://trust.bg-open-wallet.test"
        val doc = MdocIssuerSignedVerifier.AGE_DOC_TYPE
        val point = "$domain/mdoc/$doc/crl/$RUN.crl"
        val name = TestX509.tlv(0xa0, TestX509.tlv(0xa0, TestX509.tlv(0x86, point.toByteArray(Charsets.US_ASCII))))
        val pki = MdocTestPki.create(NOW, dsExtensions = listOf(TestX509.ext("2.5.29.31", false, TestX509.seq(TestX509.seq(name)))))
        val pid = MdocTestPki.create(NOW, name = "Unrelated PID IACA")
        val key = TestX509.p256().public as ECPublicKey
        val encoded = MdocTestIssuer.issuerSigned(pki, doc, doc, listOf("age_over_18" to MdocTestIssuer.TRUE),
            key, NOW.minusSeconds(60), NOW.plusSeconds(600))
        val signer = "poa-mdoc-document-signer"
        fun trust(root: X509Certificate = pki.iaca, role: String = signer, revoked: Boolean = false, stale: Boolean = false):
            bg.openwallet.wallet.net.PoaIssuerTrust {
            val algorithm = TestX509.seq(TestX509.oid("1.2.840.10045.4.3.2"))
            val revokedEntries = if (revoked) arrayOf(TestX509.seq(TestX509.seq(
                TestX509.int(pki.ds.serialNumber), TestX509.utc(NOW.minusSeconds(90)),
            ))) else emptyArray()
            val tbs = TestX509.seq(TestX509.int(BigInteger.ONE), algorithm, pki.iaca.subjectX500Principal.encoded,
                TestX509.utc(NOW.minusSeconds(120)), TestX509.utc(if (stale) NOW.minusSeconds(1) else NOW.plusSeconds(600)),
                *revokedEntries, TestX509.tlv(0xa0, TestX509.seq(
                    TestX509.ext("2.5.29.28", true, TestX509.seq(name)),
                    TestX509.ext("2.5.29.20", false, TestX509.int(BigInteger.ONE)),
                )))
            val signature = Signature.getInstance("SHA256withECDSA").run {
                initSign(pki.iacaKey.private)
                update(tbs)
                sign()
            }
            val der = TestX509.seq(tbs, algorithm, TestX509.bits(signature))
            val spki = pki.ds.publicKey.encoded
            val history = json(mapOf("run_id" to RUN, "planned_teardown" to NOW.plusSeconds(600).toString(), "key_history" to listOf(mapOf(
                "logical_key_id" to role, "key_version_id" to "$role.${url(LiveWalletCredentialAuthorization.sha256(spki))}",
                "certificate_der_sha256" to LivePidPairActivation.sha256Hex(pki.ds.encoded),
                "spki_sha256" to LivePidPairActivation.sha256Hex(spki), "state" to "CURRENT",
                "signing_not_before" to NOW.minusSeconds(60).toString(), "signing_not_after" to NOW.plusSeconds(60).toString(),
            ))))
            val b64 = Base64.getEncoder()
            return requireNotNull(bg.openwallet.wallet.net.PoaIssuerTrust.fromRelease(
                b64.encodeToString(root.encoded), b64.encodeToString(history), b64.encodeToString(der), URI(domain), "",
                plannedTeardown = NOW.plusSeconds(600),
            ))
        }
        assertEquals(doc, trust().verify(encoded, key, RUN, NOW).docType)
        for (invalid in listOf(trust(root = pid.iaca), trust(role = "pid-mdoc-document-signer"), trust(revoked = true), trust(stale = true))) {
            assertTrue(runCatching { invalid.verify(encoded, key, RUN, NOW) }.isFailure)
        }
    }

    @Test
    fun proofOfAgeMsoRejectsFalsePredicatesForbiddenFieldsAndOutOfCertificateDates() {
        val pki = MdocTestPki.create(NOW)
        val holder = TestX509.p256().public as ECPublicKey
        val doc = MdocIssuerSignedVerifier.AGE_DOC_TYPE
        fun verify(value: ByteArray, field: String? = null, until: Instant = NOW.plusSeconds(60)) =
            MdocIssuerSignedVerifier.verify(MdocTestIssuer.issuerSigned(pki, doc, doc,
                listOf("age_over_18" to value), holder, NOW.minusSeconds(30), until, forbiddenMsoField = field),
                listOf(pki.iaca), holder, setOf(doc), NOW)
        for (field in listOf("keyInfo", "keyAuthorizations", "expectedUpdate")) {
            assertThrows(IllegalArgumentException::class.java) { verify(MdocTestIssuer.TRUE, field) }
        }
        assertThrows(IllegalArgumentException::class.java) { verify(MdocTestIssuer.FALSE) }
        assertThrows(IllegalArgumentException::class.java) {
            verify(MdocTestIssuer.TRUE, until = pki.ds.notAfter.toInstant().plusSeconds(1))
        }
        assertEquals(doc, verify(MdocTestIssuer.TRUE).docType)
    }

    @Test
    fun standaloneAgeIsAdmittedAndConsumableWithPidPairGateEnabled() {
        Services().use { services ->
            val wallet = Wallet(services)
            val key = TestX509.p256().public as ECPublicKey
            val status = 1L to "https://status.example/list-1"
            fun instance(docType: String, elements: List<Pair<String, ByteArray>>) = SingleUsePidInstance(
                docType, docType, 1, MdocTestIssuer.issuerSigned(
                    services.pki, docType, docType, elements, key, NOW.minusSeconds(60), NOW.plusSeconds(60), status,
                ), NOW.plusSeconds(60), status.second,
            )
            val pid = instance(MdocIssuerSignedVerifier.PID_DOC_TYPE, MdocTestIssuer.pidElements())
            val age = instance(MdocIssuerSignedVerifier.AGE_DOC_TYPE, listOf("age_over_18" to MdocTestIssuer.TRUE))
            assertThrows(IllegalArgumentException::class.java) {
                PidBatchIssuance.admitIssuedBatch(wallet.pool, listOf(pid), listOf(services.pki.iaca), { key }, now = NOW)
            }
            assertEquals(1, PidBatchIssuance.admitIssuedBatch(wallet.pool, listOf(age), listOf(services.pki.iaca), { key }, now = NOW))
            PidBatchPool(store = wallet.poolStore).consumeNextForPresentation(NOW, MdocIssuerSignedVerifier.AGE_DOC_TYPE).use {
                assertEquals(age.instanceId, it.instance.instanceId)
            }
        }
    }

    @Test
    fun pidStatusRejectsWrongRunAndFormatForBothCredentials() = runBlocking {
        for (wrongFormat in listOf(false, true)) for (mdoc in listOf(false, true)) Services().use { services ->
            val format = when {
                wrongFormat && mdoc || !wrongFormat && !mdoc -> "pid-sd-jwt"
                else -> "pid-mdoc"
            }
            val run = if (wrongFormat) RUN else "other-run"
            val uri = "https://status.bg-open-wallet.test/$format/v1/$run/list-1"
            if (mdoc) services.mdocStatusOverride = uri else services.sdJwtStatusOverride = uri
            val wallet = Wallet(services)
            assertTrue(runCatching { wallet.gateway.issuePidBatch() }.exceptionOrNull() is LiveRefusal)
            assertTrue(services.activationRequests.isEmpty())
        }
    }

    @Test
    fun pidStatusRejectsAValidPathOnAnUnrelatedOrigin() = runBlocking {
        for (mdoc in listOf(false, true)) Services().use { services ->
            val format = if (mdoc) "pid-mdoc" else "pid-sd-jwt"
            val uri = "https://foreign.example/$format/v1/$RUN/list-1"
            if (mdoc) services.mdocStatusOverride = uri else services.sdJwtStatusOverride = uri
            val wallet = Wallet(services)
            assertTrue(runCatching { wallet.gateway.issuePidBatch() }.exceptionOrNull() is LiveRefusal)
            assertTrue(services.activationRequests.isEmpty())
        }
    }

    @Test
    fun pidReceiptRejectsRevokedAndOutOfIntervalSigners() = runBlocking {
        for (revoked in listOf(false, true)) Services().use { services ->
            val wallet = Wallet(services)
            wallet.signingHistory = wallet.signingHistory.copy(rows = wallet.signingHistory.rows.map {
                if (it.logicalKeyId != PidSigningHistory.RECEIPT) it
                else if (revoked) it.copy(state = "REVOKED")
                else it.copy(signingNotAfter = NOW.minusSeconds(1))
            })
            val error = runCatching { wallet.reopenGateway().issuePidBatch() }.exceptionOrNull() as LiveRefusal
            assertEquals(LiveIssue.TRUST_REQUIRED, error.issue)
            assertEquals(1, services.activationRequests.size)
            assertTrue(wallet.pool.snapshot().activatedPairs.isEmpty())
        }
    }

    @Test
    fun reissuanceAndLostUnitReplacementBindVerifiedPredecessorLineage() = runBlocking {
        for (lostUnit in listOf(false, true)) Services().use { services ->
            val predecessor = url(ByteArray(16) { 77 })
            val lineage = if (lostUnit) {
                PidActivationLineage(PidActivationLineage.Kind.LOST_UNIT_REPLACEMENT, predecessor, url(ByteArray(16) { 31 }))
            } else {
                PidActivationLineage(PidActivationLineage.Kind.ORDINARY_REISSUANCE, predecessor)
            }
            services.activationLineage = lineage
            val wallet = Wallet(services, replacement = lineage.takeIf { lostUnit }, destroyRetiredKeys = true)
            if (!lostUnit) {
                val mdoc = SingleUsePidInstance(predecessor, "prior-key", 3, byteArrayOf(1), NOW.plusSeconds(600))
                val pair = bg.openwallet.wallet.PidPairBinding(predecessor, "a".repeat(64), "b".repeat(64),
                    mdoc.instanceId, mdoc.keyAlias, LivePidPairActivation.sha256Hex(mdoc.encodedCredential), "prior-sd-jwt", "prior-sd-key")
                wallet.pool.addBatch(listOf(mdoc), issuer = services.pidIssuer, issuedAt = NOW, verifiedPair = pair)
            }
            wallet.gateway.beginPid(bg.openwallet.wallet.gateway.PidScenario.STANDARD)
            assertEquals(1, services.activationRequests.size)
            assertFalse(wallet.pool.hasActivatedPair(predecessor))
            assertEquals(1, wallet.pool.availableCountAt(NOW))
            assertFalse(wallet.pool.snapshot().available.any { it.instanceId == predecessor })
            if (!lostUnit) assertTrue(wallet.keys.destroyed.containsAll(listOf("prior-key", "prior-sd-key")))
        }
    }

    @Test
    fun pidPairRejectsReceiptSignerReuseAndOutOfIntervalSigningTimes() = runBlocking {
        Services().use { services ->
            val wallet = Wallet(services)
            wallet.receiptSigner = services.sdJwtPki.ds.publicKey as ECPublicKey
            assertTrue(runCatching { wallet.reopenGateway().issuePidBatch() }.exceptionOrNull() is LiveRefusal)
            assertTrue(services.activationRequests.isEmpty())
        }
        for (role in listOf(PidSigningHistory.MDOC, PidSigningHistory.SD_JWT)) Services().use { services ->
            val wallet = Wallet(services)
            wallet.signingHistory = wallet.signingHistory.copy(rows = wallet.signingHistory.rows.map {
                if (it.logicalKeyId == role) it.copy(signingNotBefore = NOW) else it
            })
            assertEquals(LiveIssue.TRUST_REQUIRED, (runCatching { wallet.reopenGateway().issuePidBatch() }.exceptionOrNull() as LiveRefusal).issue)
            assertTrue(services.activationRequests.isEmpty())
        }
    }

    @Test
    fun initialPidIgnoresBatchSizeAndUsesTwoOrderedSingleRequests() = runBlocking {
        Services().use { services ->
            services.advertisedPidBatchSize = 2
            val issuanceId = services.nextIssuanceId()
            assertEquals(1, Wallet(services).gateway.issuePidBatch(12))
            assertEquals(List(2) { "/pid/openid4vci/$RUN/nonce" }, services.pidNonceRequests)
            assertEquals(2, services.receivedQueries["pid-single"]?.size)
            assertEquals(issuanceId, objectOf(services.activationRequests.single())["issuance_transaction_id"])
        }
    }

    @Test
    fun initialPidUsesImplicitHttpsPortForSingleCredentialAndDpop() = runBlocking {
        Services(explicitPidPort = true).use { services ->
            val wallet = Wallet(services)
            val issuanceId = services.nextIssuanceId()
            assertEquals("$PID_ORIGIN:443", wallet.settings.bases[LiveService.PID])
            assertEquals(1, wallet.gateway.issuePidBatch(1))
            val nonce = "$PID_ORIGIN/openid4vci/$RUN/nonce"
            val credential = "$PID_ORIGIN/openid4vci/$RUN/credential"
            val activation = "$PID_ORIGIN/openid4vci/$RUN/pid-pair-activation"
            assertEquals(listOf("$PID_ORIGIN/.well-known/openid-credential-issuer", nonce, credential, nonce, credential,
                "$activation/$issuanceId", activation), services.outgoingPidUrls)
            for (request in services.requests) {
                val claims = objectOf(Base64.getUrlDecoder().decode(requireNotNull(request["dpop"]).split('.')[1]))
                assertEquals(credential, claims["htu"])
            }
        }
    }

    @Test
    fun initialPidDoesNotRequireBatchMetadata() = runBlocking {
        Services().use { services ->
            val wallet = Wallet(services)
            services.advertisedPidBatchSize = null
            assertEquals(1, wallet.gateway.issuePidBatch(1))
            assertEquals(2, services.requests.size)
        }
    }

    @Test
    fun pidDiscoveryRejectsNonAsciiHexDigitsInJsonUnicodeEscapes() = runBlocking {
        Services().use { services ->
            val wallet = Wallet(services)
            val metadata = """{"credential_issuer":"${services.pidIssuer}","nonce_endpoint":"${services.pidIssuer}/openid4vci/$RUN/nonce","credential_endpoint":"${services.pidIssuer}/openid4vci/$RUN/credential","description":"ESCAPE"}"""
            for (invalidDigit in listOf('٤', 'Ｆ')) {
                services.pidDiscoveryOverride = metadata.replace("ESCAPE", "\\u00${invalidDigit}1")
                val refusal = runCatching { wallet.gateway.issuePidBatch(1) }.exceptionOrNull() as LiveRefusal
                assertEquals(LiveIssue.MALFORMED_RESPONSE, refusal.issue)
            }
            assertTrue(services.pidNonceRequests.isEmpty())
            assertTrue(wallet.keys.keys.isEmpty())
            assertTrue(wallet.keys.destroyed.isEmpty())

            services.pidDiscoveryOverride = metadata.replace("ESCAPE", "\\u0041\\u00aF")
            assertEquals(1, wallet.gateway.issuePidBatch(1))
        }
    }

    @Test
    fun pidBatchRequiresMobileNonceBeforeRequestingANonceOrGeneratingKeys() = runBlocking {
        Services().use { services ->
            services.advertiseMobileNonce = false
            val wallet = Wallet(services)
            val refusal = runCatching { wallet.gateway.issuePidBatch(1) }.exceptionOrNull() as LiveRefusal
            assertEquals(LiveIssue.MALFORMED_RESPONSE, refusal.issue)
            assertTrue(services.pidNonceRequests.isEmpty())
            assertTrue(wallet.keys.keys.isEmpty())
            assertTrue(wallet.keys.destroyed.isEmpty())
        }
    }

    @Test
    fun pidBatchRejectsCrossOriginOrInsecureNonceBeforeGeneratingKeys() = runBlocking {
        Services().use { services ->
            val wallet = Wallet(services)
            for (endpoint in listOf(
                "https://foreign.example/nonce",
                "https://localhost:1/nonce",
                services.pidIssuer.replace("https:", "http:") + "/advertised/mobile-nonce",
            )) {
                services.pidNonceEndpoint = endpoint
                val issue = runCatching { wallet.gateway.issuePidBatch(1) }.exceptionOrNull() as LiveRefusal
                assertEquals(LiveIssue.REQUEST_REFUSED, issue.issue)
            }
            assertTrue(services.pidNonceRequests.isEmpty())
            assertTrue(wallet.keys.keys.isEmpty())
            assertTrue(wallet.keys.destroyed.isEmpty())
        }
    }

    @Test
    fun issuerAndEndpointOriginComparisonSeparatesExactIssuerFromSameOrigin() {
        val issuer = URI("https://pid.bg-open-wallet.test/pid")
        val explicit = URI("https://pid.bg-open-wallet.test:443/pid")
        assertFalse(explicit.hasSameIssuer(issuer))
        assertFalse(issuer.hasSameIssuer(explicit))
        assertTrue(explicit.hasSameIssuer(URI("https://pid.bg-open-wallet.test:443/pid")))
        assertTrue(URI("$explicit/nonce").hasSameOrigin(issuer))
        assertFalse(URI("https://pid.bg-open-wallet.test:444/pid").hasSameOrigin(issuer))
        assertFalse(URI("https://pid.bg-open-wallet.test:443/other").hasSameIssuer(issuer))
    }

    @Test
    fun pidBatchRejectsInvalidCountsBeforeAnyNonceRequestOrKeyGeneration() = runBlocking {
        Services().use { services ->
            val wallet = Wallet(services)
            for (count in listOf(-1, 0, 13, Int.MAX_VALUE)) {
                assertTrue(runCatching { wallet.gateway.issuePidBatch(count) }.exceptionOrNull() is IllegalArgumentException)
            }
            assertTrue(services.pidNonceRequests.isEmpty())
            assertTrue(wallet.keys.keys.isEmpty())
            assertTrue(wallet.keys.destroyed.isEmpty())
        }
    }

    @Test
    fun initialPidRefusesOversizeNonceBeforeGeneratingKeys() = runBlocking {
        Services().use { services ->
            fun nonce(padding: Int): String {
                val input = url(json(mapOf("alg" to "ES256"))) + "." + url(json(mapOf("jti" to "a".repeat(padding))))
                val der = Signature.getInstance("SHA256withECDSA").run {
                    initSign(services.pki.iacaKey.private)
                    update(input.toByteArray(Charsets.US_ASCII))
                    sign()
                }
                return input + "." + url(LiveCredentialProofs.derToP1363(der))
            }
            val oversized = nonce(690)
            services.pidNonce = oversized
            assertTrue(oversized.length > 1_024)
            val wallet = Wallet(services)
            val issue = runCatching { wallet.gateway.issuePidBatch(1) }.exceptionOrNull() as LiveRefusal
            assertEquals(LiveIssue.MALFORMED_RESPONSE, issue.issue)
            assertTrue(wallet.keys.keys.isEmpty())
            assertTrue(wallet.keys.destroyed.isEmpty())
        }
    }

    @Test
    fun issuerKeyAssuranceRefusalIsShownAndDestroysOnlyFreshKeysWithoutRetry() = runBlocking {
        Services().use { services ->
            val wallet = Wallet(services)
            wallet.keys.generate("existing")
            services.rejectKeyAssurance = true
            val issue = runCatching { wallet.gateway.issuePidBatch(2) }.exceptionOrNull() as LiveRefusal
            assertEquals(LiveIssue.INSUFFICIENT_KEY_ASSURANCE, issue.issue)
            assertEquals(R.string.connection_insufficient_key_assurance, issue.issue.label())
            assertEquals(setOf("existing"), wallet.keys.keys.keys)
            assertEquals(1, wallet.keys.destroyed.size)
            assertEquals(1, services.requests.size)
            assertTrue(wallet.admitted.isEmpty())
        }
    }

    @Test
    fun pidBatchIssuesVerifiedSingleUseInstancesBoundToFreshHardwareKeys() = runBlocking {
        Services().use { services ->
            val wallet = Wallet(services)
            assertTrue(wallet.gateway.snapshot().credentials.isEmpty())

            wallet.gateway.beginPid(PidScenario.STANDARD)

            assertEquals(1, wallet.admitted.size)
            assertEquals(listOf(1, 1), wallet.authorization.attestedKeyCounts)
            assertEquals(wallet.admitted.size, wallet.admitted.map { it.keyAlias }.toSet().size)
            assertTrue(wallet.keys.keys.keys.containsAll(wallet.admitted.map { it.keyAlias }))
            assertEquals(2, wallet.keys.keys.size)
            assertEquals(listOf(100), wallet.admitted.map { it.statusIndex })
            assertTrue(wallet.keys.destroyed.isEmpty())
            assertEquals(2, services.proofNonces.distinct().size)
            assertEquals(2, services.requests.size)
            assertTrue(services.requests.all { it["client_attestation"] == null })
            val pid = wallet.gateway.snapshot().credentials.single()
            assertEquals(CredentialKind.PID, pid.kind)
            assertEquals(services.pidIssuer, pid.issuer)
            assertEquals(1, pid.batchCount)
            assertEquals(1, pid.remainingCount)
            assertNotNull("verified pair-activation receipt digest must be persisted", pid.receiptDigest)
        }
    }

    @Test
    fun pidBatchRefusesForgedOrIncompleteBatchesAndDestroysEveryFreshKey() = runBlocking {
        Services().use { services ->
            for ((tamper, issue) in listOf(
                Tamper.FOREIGN_ISSUER to LiveIssue.REQUEST_REFUSED,
                Tamper.SHORT_BATCH to LiveIssue.MALFORMED_RESPONSE,
                Tamper.AGE_ONLY_PID to LiveIssue.REQUEST_REFUSED,
                Tamper.EXTRA_PID to LiveIssue.MALFORMED_RESPONSE,
                Tamper.WRONG_PID_SIGNER to LiveIssue.REQUEST_REFUSED,
                Tamper.MISSING_PID_CLAIM to LiveIssue.REQUEST_REFUSED,
                Tamper.CLEAR_PID_CLAIM to LiveIssue.REQUEST_REFUSED,
                Tamper.PID_STATUS_MISSING to LiveIssue.REQUEST_REFUSED,
            )) {
                services.tamper = tamper
                val wallet = Wallet(services)
                val refusal = runCatching { wallet.gateway.beginPid(PidScenario.STANDARD) }.exceptionOrNull()
                assertEquals(tamper.name, issue, (refusal as LiveRefusal).issue)
                assertTrue(tamper.name, wallet.admitted.isEmpty())
                assertTrue(tamper.name, wallet.keys.keys.isEmpty())
                assertTrue(tamper.name, wallet.keys.destroyed.size in 1..2)
                assertTrue(tamper.name, wallet.gateway.snapshot().credentials.isEmpty())
            }
        }
    }

    @Test
    fun mdlAndEhicAreVerifiedStoredEncryptedAndReportedBySnapshot() = runBlocking {
        Services().use { services ->
            val wallet = Wallet(services)
            val mdl = wallet.gateway.issueDrivingLicence()
            val ehic = wallet.gateway.issueHealthCard()
            assertEquals(CredentialKind.MDL, mdl.kind)
            assertEquals(CredentialKind.EHIC, ehic.kind)
            assertEquals(services.extendedIssuer, mdl.issuer)
            assertEquals(NOW.plusSeconds(30L * 86_400).epochSecond, mdl.validUntil)
            assertEquals(2, wallet.keys.keys.size)
            assertEquals(listOf(1, 1), wallet.authorization.attestedKeyCounts)
            assertEquals(setOf(CredentialKind.MDL, CredentialKind.EHIC), wallet.gateway.snapshot().credentials.map { it.kind }.toSet())

            val sealed = String(requireNotNull(wallet.sealed), Charsets.ISO_8859_1)
            assertFalse("credentials must be sealed at rest", "dc+sd-jwt" in sealed || "Petrova" in sealed || EHIC in sealed)
            // Re-issuing replaces, never duplicates, the stored credential of that kind and destroys the old key.
            wallet.gateway.issueDrivingLicence()
            assertEquals(2, wallet.gateway.snapshot().credentials.size)
            assertEquals(2, wallet.keys.keys.size)
            assertEquals(1, wallet.keys.destroyed.size)
        }
    }

    @Test
    fun extendedIssuanceRefusesUnboundForgedOrMisattributedCredentials() = runBlocking {
        Services().use { services ->
            val cases = listOf(
                Triple(Tamper.WRONG_DEVICE_KEY, CredentialKind.MDL, LiveIssue.REQUEST_REFUSED),
                Triple(Tamper.EDITED_DISCLOSURE, CredentialKind.EHIC, LiveIssue.REQUEST_REFUSED),
                Triple(Tamper.ISSUER_MISMATCH, CredentialKind.MDL, LiveIssue.REQUEST_REFUSED),
            )
            for ((tamper, kind, issue) in cases) {
                services.tamper = tamper
                val wallet = Wallet(services)
                val refusal = runCatching {
                    if (kind == CredentialKind.MDL) wallet.gateway.issueDrivingLicence() else wallet.gateway.issueHealthCard()
                }.exceptionOrNull() as? LiveRefusal
                assertTrue("$tamper must be refused, got $refusal", refusal != null)
                if (tamper != Tamper.ISSUER_MISMATCH) assertEquals(tamper.name, issue, refusal!!.issue)
                assertTrue(tamper.name, wallet.keys.keys.isEmpty())
                assertTrue(tamper.name, wallet.gateway.snapshot().credentials.isEmpty())
            }
            services.tamper = Tamper.NONE
            val untrusted = Wallet(services, roots = emptyList())
            val requestsBefore = services.requests.size
            assertEquals(LiveIssue.TRUST_REQUIRED, (runCatching { untrusted.gateway.issueHealthCard() }.exceptionOrNull() as LiveRefusal).issue)
            assertEquals(LiveIssue.TRUST_REQUIRED, (runCatching { untrusted.gateway.beginPid(PidScenario.STANDARD) }.exceptionOrNull() as LiveRefusal).issue)
            assertEquals(requestsBefore, services.requests.size)
            assertTrue(untrusted.keys.keys.isEmpty())
            val foreignRoot = Wallet(services, roots = listOf(MdocTestPki.create(NOW, name = "Other IACA").iaca))
            assertEquals(LiveIssue.REQUEST_REFUSED, (runCatching { foreignRoot.gateway.issueDrivingLicence() }.exceptionOrNull() as LiveRefusal).issue)
            assertTrue(foreignRoot.keys.keys.isEmpty())
        }
    }

    @Test
    fun withoutGrantedAuthorizationNothingIsIssued() = runBlocking {
        Services().use { services ->
            val wallet = Wallet(services, authorized = false)
            assertEquals(LiveIssue.AUTHORIZATION_REQUIRED, (runCatching { wallet.gateway.beginPid(PidScenario.STANDARD) }.exceptionOrNull() as LiveRefusal).issue)
            assertEquals(LiveIssue.AUTHORIZATION_REQUIRED, (runCatching { wallet.gateway.issueDrivingLicence() }.exceptionOrNull() as LiveRefusal).issue)
            assertTrue(wallet.keys.keys.isEmpty() && services.requests.isEmpty())
        }
    }

    @Test
    fun pidKeysAreRetiredIfPendingStateCannotBeSavedBeforeActivation() = runBlocking {
        Services().use { services ->
            val wallet = Wallet(services, failingSummaryStorage = true)
            assertTrue(runCatching { wallet.gateway.beginPid(PidScenario.STANDARD) }.exceptionOrNull() is java.io.IOException)
            assertTrue(services.activationRequests.isEmpty())
            assertTrue(wallet.keys.keys.isEmpty())
            assertTrue(wallet.admitted.isEmpty())
        }
    }

    @Test
    fun trustListRefreshUsesTheAuthenticatedProviderSessionAndImportsOnlyVerifiedLists() = runBlocking {
        Services().use { services ->
            val operator = TestLote.Operator(NOW)
            fun list(sequence: Long, root: X509Certificate) =
                operator.sign(listOf(TestLote.Entity("iaca", TestLote.PID, listOf(root))), NOW.minusSeconds(60), NOW.plusSeconds(86_400), sequence)
            var persisted: String? = null
            val store = WalletTrustStore(
                object : TrustListVault {
                    override fun read() = persisted
                    override fun write(value: String) {
                        persisted = value
                    }
                },
                listOf(operator.anchor),
                clock = { NOW },
            )
            val wallet = Wallet(services, productionAuthorizer = true)
            services.trustList = list(2, services.pki.iaca)
            assertNull("startup refresh never prompts without a current session", wallet.gateway.refreshTrustList(silent = true) { store.import(it) })
            assertTrue(services.providerCalls.isEmpty())

            wallet.gateway.acceptProviderSessionHandoff(SESSION_HANDLE, services.providerBearer)
            assertEquals(2L, wallet.gateway.refreshTrustList(silent = true) { store.import(it) }?.sequenceNumber)
            assertEquals(listOf(services.pki.iaca), store.issuerRoots())

            val rotated = MdocTestPki.create(NOW, name = "Rotated IACA").iaca
            services.trustList = list(1, rotated)
            assertTrue("rollback is refused", runCatching { wallet.gateway.refreshTrustList { store.import(it) } }.isFailure)
            services.trustList = TestLote.Operator(NOW).sign(listOf(TestLote.Entity("iaca", TestLote.PID, listOf(rotated))), NOW.minusSeconds(60), NOW.plusSeconds(86_400), 9)
            assertTrue("foreign operator is refused", runCatching { wallet.gateway.refreshTrustList { store.import(it) } }.isFailure)
            services.trustList = "not a jws"
            assertEquals(LiveIssue.REQUEST_REFUSED, (runCatching { wallet.gateway.refreshTrustList { store.import(it) } }.exceptionOrNull() as LiveRefusal).issue)
            services.trustList = 42
            assertEquals(LiveIssue.MALFORMED_RESPONSE, (runCatching { wallet.gateway.refreshTrustList { store.import(it) } }.exceptionOrNull() as LiveRefusal).issue)
            assertEquals("the current verified list stays in force", listOf(services.pki.iaca), store.issuerRoots())

            services.trustList = list(3, rotated)
            assertEquals(3L, wallet.gateway.refreshTrustList { store.import(it) }?.sequenceNumber)
            assertEquals(listOf(rotated), store.issuerRoots())
            assertEquals(List(6) { "trust-list" }, services.providerCalls)
        }
    }

    @Test
    fun extendedIssuanceUsesCanonicalUrlsAndSignedDpopWithExplicitDefaultPort() = runBlocking {
        Services(explicitPidPort = true, explicitExtendedPort = true).use { services ->
            val wallet = Wallet(services, productionAuthorizer = true)
            wallet.gateway.acceptProviderSessionHandoff(SESSION_HANDLE, services.providerBearer)
            for (kind in listOf(CredentialKind.MDL, CredentialKind.EHIC)) {
                val callback = services.browse(wallet.gateway.beginCredentialAuthorization(kind))
                wallet.gateway.completeCredentialAuthorization(callback)
            }
            assertEquals(services.advertisedExtendedIssuer, wallet.gateway.issueDrivingLicence().issuer)
            services.extendedNonceInProfile = true
            assertEquals(services.advertisedExtendedIssuer, wallet.gateway.issueHealthCard().issuer)
            assertEquals(listOf(services.advertisedExtendedIssuer, services.advertisedExtendedIssuer), services.proofAudiences)
            assertEquals(2, services.requests.size)
            assertTrue(services.outgoingExtendedUrls.all { it.startsWith(services.extendedIssuer + "/") })
            assertEquals(7, services.outgoingExtendedUrls.size)
        }
    }

    @Test
    fun extendedIssuanceKeepsExactAdvertisedCredentialIssuerInProofAud() = runBlocking {
        Services(explicitPidPort = true, explicitExtendedPort = true, extendedHost = "issuer.bg-open-wallet.bg").use { services ->
            // Discovering without :443 must reject metadata advertising :443 (OpenID4VCI §12.2.4 exact match).
            val mismatchedWallet = Wallet(services, productionAuthorizer = true, explicitExtendedIssuer = URI(services.extendedIssuer))
            mismatchedWallet.gateway.acceptProviderSessionHandoff(SESSION_HANDLE, services.providerBearer)
            val mismatchCallback = services.browse(mismatchedWallet.gateway.beginCredentialAuthorization(CredentialKind.MDL))
            mismatchedWallet.gateway.completeCredentialAuthorization(mismatchCallback)
            val refusal = runCatching { mismatchedWallet.gateway.issueDrivingLicence() }.exceptionOrNull() as? LiveRefusal
            assertEquals(LiveIssue.REQUEST_REFUSED, refusal?.issue)

            // Discovering exact "https://issuer.bg-open-wallet.bg:443" succeeds and retains exact aud while stripping :443 on wire.
            services.outgoingExtendedUrls.clear()
            val wallet = Wallet(services, productionAuthorizer = true, explicitExtendedIssuer = URI(services.advertisedExtendedIssuer))
            wallet.gateway.acceptProviderSessionHandoff(SESSION_HANDLE, services.providerBearer)
            for (kind in listOf(CredentialKind.MDL, CredentialKind.EHIC)) {
                val callback = services.browse(wallet.gateway.beginCredentialAuthorization(kind))
                wallet.gateway.completeCredentialAuthorization(callback)
            }
            assertEquals("https://issuer.bg-open-wallet.bg:443", wallet.gateway.issueDrivingLicence().issuer)
            assertEquals("https://issuer.bg-open-wallet.bg:443", wallet.gateway.issueHealthCard().issuer)
            assertEquals(
                listOf("https://issuer.bg-open-wallet.bg:443", "https://issuer.bg-open-wallet.bg:443"),
                services.proofAudiences,
            )
            assertTrue(services.outgoingExtendedUrls.all { it.startsWith("https://issuer.bg-open-wallet.bg/") })
        }
    }

    @Test
    fun nonCanonicalJsonWhitespaceInWalletAttestationAndEhicSucceeds() = runBlocking {
        Services().use { services ->
            services.wiaClaimsTransform = { bytes -> (String(bytes, Charsets.UTF_8) + " ").toByteArray(Charsets.UTF_8) }
            services.ehicHeaderTransform = { bytes -> (" " + String(bytes, Charsets.UTF_8) + "\n").toByteArray(Charsets.UTF_8) }
            services.ehicPayloadTransform = { bytes ->
                (String(bytes, Charsets.UTF_8).replace("\":", "\" : ") + " ").toByteArray(Charsets.UTF_8)
            }
            services.ehicDisclosureTransform = { bytes ->
                (String(bytes, Charsets.UTF_8).replace(",", ", ") + " ").toByteArray(Charsets.UTF_8)
            }
            val wallet = Wallet(services, productionAuthorizer = true)
            wallet.gateway.acceptProviderSessionHandoff(SESSION_HANDLE, services.providerBearer)
            val callback = services.browse(wallet.gateway.beginCredentialAuthorization(CredentialKind.EHIC))
            wallet.gateway.completeCredentialAuthorization(callback)
            val ehic = wallet.gateway.issueHealthCard()
            assertEquals(CredentialKind.EHIC, ehic.kind)
        }
    }

    @Test
    fun parExpiresInRequiresExactly300() = runBlocking {
        Services().use { services ->
            val wallet = Wallet(services, productionAuthorizer = true)
            wallet.gateway.acceptProviderSessionHandoff(SESSION_HANDLE, services.providerBearer)
            for (valid in listOf("300")) {
                services.parLifetimeJson = valid
                val authUri = wallet.gateway.beginCredentialAuthorization(CredentialKind.PID)
                assertEquals(setOf(LiveCredentialWire.PID_MDOC_CONFIGURATION), wallet.gateway.completeCredentialAuthorization(services.browse(authUri)))
            }
            for (invalid in listOf("0", "-1", "299", "301", "86401", "1.5", "\"abc\"", "true", "null", null)) {
                services.parLifetimeJson = invalid
                val error = runCatching { wallet.gateway.beginCredentialAuthorization(CredentialKind.PID) }.exceptionOrNull()
                assertEquals("PAR expires_in=$invalid must fail", LiveIssue.MALFORMED_RESPONSE, (error as LiveRefusal).issue)
            }
        }
    }

    @Test
    fun parAndAuthorizationCodeRejectMalformedWireValues() = runBlocking {
        Services().use { services ->
            val wallet = Wallet(services, productionAuthorizer = true)
            wallet.gateway.acceptProviderSessionHandoff(SESSION_HANDLE, services.providerBearer)
            for (bad in listOf("urn:ietf:params:oauth:request_uri:", "urn:other:request:1",
                "urn:ietf:params:oauth:request_uri:a%G0", "urn:ietf:params:oauth:request_uri:a#x",
                "urn:ietf:params:oauth:request_uri:a?+x", "urn:ietf:params:oauth:request_uri:a b")) {
                services.parUriOverride = bad
                assertTrue(runCatching { wallet.gateway.beginCredentialAuthorization(CredentialKind.PID) }.exceptionOrNull() is LiveRefusal)
            }
            services.parUriOverride = null
            for (bad in listOf("A".repeat(42), "A".repeat(42) + "B", "A".repeat(43) + "=")) {
                services.refreshTokenFixture = bad
                val callback = services.browse(wallet.gateway.beginCredentialAuthorization(CredentialKind.PID))
                assertTrue(runCatching { wallet.gateway.completeCredentialAuthorization(callback) }.exceptionOrNull() is LiveRefusal)
            }
            services.refreshTokenFixture = url(ByteArray(32))
            for (bad in listOf("code-1", "A".repeat(42) + "B", "A".repeat(43) + "%3D")) {
                val callback = services.browse(wallet.gateway.beginCredentialAuthorization(CredentialKind.PID))
                val tampered = URI(callback.toString().replace(Regex("code=[^&]+"), "code=$bad"))
                assertTrue(runCatching { wallet.gateway.completeCredentialAuthorization(tampered) }.exceptionOrNull() is LiveRefusal)
            }
        }
    }

    @Test
    fun pidOAuthJournalRetainsTheDedicatedRefreshKeyAndSweepsAbandonedParKeys() = runBlocking {
        Services().use { services ->
            val wallet = Wallet(services, productionAuthorizer = true)
            val live = requireNotNull(wallet.liveAuthorization)
            wallet.gateway.acceptProviderSessionHandoff(SESSION_HANDLE, services.providerBearer)
            val callback = services.browse(wallet.gateway.beginCredentialAuthorization(CredentialKind.PID))
            wallet.gateway.completeCredentialAuthorization(callback)
            val issuanceId = requireNotNull(live.pidIssuanceTransactionId())
            assertEquals(1, wallet.gateway.issuePidBatch())
            val before = requireNotNull(live.replenishmentGrant(RUN, issuanceId))
            assertEquals(url(ByteArray(32)), before.refreshToken)
            assertTrue(before.keyAlias.contains(".poa."))
            wallet.gateway.beginCredentialAuthorization(CredentialKind.PID)
            val staged = wallet.keys.keys.keys.filter { it.contains(".dpop.") && it != before.keyAlias }.toSet()
            assertEquals(3, staged.size)
            val restarted = Wallet(services, productionAuthorizer = true, oauthStorageOverride = wallet.oauthStorage, keysOverride = wallet.keys)
            assertEquals(before, requireNotNull(restarted.liveAuthorization).replenishmentGrant(RUN, issuanceId))
            restarted.gateway.acceptProviderSessionHandoff(SESSION_HANDLE, services.providerBearer)
            restarted.gateway.beginCredentialAuthorization(CredentialKind.PID)
            assertTrue(staged.none(wallet.keys.keys::containsKey))
            assertNotNull(wallet.keys.publicKey(before.keyAlias))
        }
    }

    @Test
    fun initialAgePackUsesDedicatedDpopAndPersistsRotatedRefreshToken() = runBlocking {
        Services().use { services ->
            val wallet = Wallet(services, productionAuthorizer = true)
            val auth = requireNotNull(wallet.liveAuthorization)
            wallet.gateway.acceptProviderSessionHandoff(SESSION_HANDLE, services.providerBearer)
            wallet.gateway.completeCredentialAuthorization(services.browse(wallet.gateway.beginCredentialAuthorization(CredentialKind.PID)))
            val issuanceId = requireNotNull(auth.pidIssuanceTransactionId())
            assertEquals(1, wallet.gateway.issuePidBatch())
            val before = requireNotNull(auth.replenishmentGrant(RUN, issuanceId))
            val dpop = wallet.keys.publicKey(before.keyAlias) as ECPublicKey
            val sizes = java.util.concurrent.CopyOnWriteArrayList<Pair<Int, Int>>()
            val gateway = wallet.reopenGateway(services.poaLane(dpop, sizes))
            assertEquals(30, gateway.issueProofOfAge().epoch.issuedCredentialCount)
            val restarted = Wallet(services, productionAuthorizer = true, oauthStorageOverride = wallet.oauthStorage, keysOverride = wallet.keys)
            assertEquals(url(ByteArray(32) { 4 }), requireNotNull(restarted.liveAuthorization).replenishmentGrant(RUN, issuanceId)?.refreshToken)
            assertEquals(30, wallet.pool.availableCountAt(NOW, MdocIssuerSignedVerifier.AGE_DOC_TYPE))
            assertEquals(1, wallet.pool.availableCountAt(NOW, MdocIssuerSignedVerifier.PID_DOC_TYPE))
            assertEquals(1, gateway.snapshot().credentials.single { it.kind == CredentialKind.PID }.remainingCount)
            assertEquals(listOf(16_384 to 16_384, 65_536 to 32_768, 16_384 to 16_384, 65_536 to 1_048_576), sizes.toList())
        }
    }

    @Test
    fun lostRefreshResponseRetainsExactPaddedBodyAndKeysForRestartRecovery() = runBlocking {
        Services().use { services ->
            val wallet = Wallet(services, productionAuthorizer = true)
            val auth = requireNotNull(wallet.liveAuthorization)
            wallet.gateway.acceptProviderSessionHandoff(SESSION_HANDLE, services.providerBearer)
            wallet.gateway.completeCredentialAuthorization(services.browse(wallet.gateway.beginCredentialAuthorization(CredentialKind.PID)))
            val issuance = requireNotNull(auth.pidIssuanceTransactionId())
            wallet.gateway.issuePidBatch()
            val family = requireNotNull(auth.replenishmentGrant(RUN, issuance))
            val dpop = wallet.keys.publicKey(family.keyAlias) as ECPublicKey
            val delegate = services.poaLane(dpop, mutableListOf())
            val bodies = mutableListOf<ByteArray>()
            val proofs = mutableListOf<String>()
            val lane = object : bg.openwallet.wallet.net.LiveProofOfAgeTransport by delegate {
                override suspend fun exchange(destination: URI, headers: Map<String, String>, paddedBody: ByteArray, responseSize: Int):
                    bg.openwallet.wallet.net.PoaCoverResponse {
                    val response = delegate.exchange(destination, headers, paddedBody, responseSize)
                    if (destination.path.endsWith("/token")) {
                        bodies += paddedBody.copyOf()
                        proofs += headers.getValue("DPoP")
                        if (bodies.size == 1) throw java.io.IOException("Committed response was lost")
                    }
                    return response
                }
            }
            assertTrue(runCatching { wallet.reopenGateway(lane).issueProofOfAge() }.exceptionOrNull() is java.io.IOException)
            val staged = auth.poaFlow(family)
            val aliases = staged.getValue("aliases").split(',')
            assertEquals(30, aliases.size)
            assertTrue(aliases.all { wallet.keys.publicKey(it) != null })
            val reopened = LiveCredentialWiring.authorization(wallet.keys, services.settings(), services.transport,
                wallet.clock, PidOAuthJournal(wallet.oauthStorage))
            wallet.clock.current = Instant.ofEpochSecond((wallet.clock.instant().epochSecond / 60 + 1) * 60)
            assertEquals(30, wallet.reopenGateway(lane, reopened).issueProofOfAge().epoch.issuedCredentialCount)
            assertArrayEquals(bodies[0], bodies[1])
            assertTrue(proofs[0] != proofs[1])
            assertEquals(url(ByteArray(32) { 4 }), reopened.replenishmentGrant(RUN, issuance)?.refreshToken)
        }
    }

    @Test
    fun terminalAgeDecisionClearsTheRefreshFamilyAndNeverRequestsCredentials() = runBlocking {
        Services().use { services ->
            val wallet = Wallet(services, productionAuthorizer = true)
            val auth = requireNotNull(wallet.liveAuthorization)
            wallet.gateway.acceptProviderSessionHandoff(SESSION_HANDLE, services.providerBearer)
            wallet.gateway.completeCredentialAuthorization(services.browse(wallet.gateway.beginCredentialAuthorization(CredentialKind.PID)))
            val issuance = requireNotNull(auth.pidIssuanceTransactionId())
            wallet.gateway.issuePidBatch()
            val family = requireNotNull(auth.replenishmentGrant(RUN, issuance))
            val sizes = java.util.concurrent.CopyOnWriteArrayList<Pair<Int, Int>>()
            val lane = services.poaLane(wallet.keys.publicKey(family.keyAlias) as ECPublicKey, sizes, negative = true)
            val refusal = runCatching { wallet.reopenGateway(lane).issueProofOfAge() }.exceptionOrNull() as LiveRefusal
            assertEquals(LiveIssue.PREDICATE_NOT_SATISFIED, refusal.issue)
            assertNull(auth.replenishmentGrant(RUN, issuance))
            assertNull(wallet.keys.publicKey(family.keyAlias))
            assertFalse(wallet.keys.keys.keys.any { it.contains("poa.attested") })
            assertEquals(3, sizes.size)
        }
    }

    @Test
    fun durablePoolHoldsDrainingKeysUntilRetirementAndRecoversPredecessorDeletion() = runBlocking {
        Services().use { services ->
            val wallet = Wallet(services)
            val key = TestX509.p256().public as ECPublicKey
            val doc = MdocIssuerSignedVerifier.AGE_DOC_TYPE
            fun batch(generation: Int) = List(30) { ordinal ->
                SingleUsePidInstance("$generation-$ordinal", "key-$generation-$ordinal", ordinal,
                    MdocTestIssuer.issuerSigned(services.pki, doc, doc, listOf("age_over_18" to MdocTestIssuer.TRUE),
                        key, NOW.minusSeconds(30), NOW.plusSeconds(600)), NOW.plusSeconds(600))
            }
            val removed = mutableListOf<String>()
            val first = PidBatchPool(store = wallet.poolStore, onDestroyKeyAlias = { removed += it })
            first.addBatch(batch(1), agePack = true, epochId = "epoch-one")
            first.addBatch(batch(2), agePack = true, epochId = "epoch-two", retirePoaBatch = true)
            assertTrue(removed.isEmpty())
            assertTrue("Successor generation must be immediately presentable while predecessor drains", first.hasAvailableAt(NOW, doc))
            val consumedDuringDrain = first.consumeNextForPresentation(NOW, doc)
            assertTrue(consumedDuringDrain.instance.instanceId.startsWith("2-"))
            val retry = PidBatchPool(store = wallet.poolStore, onDestroyKeyAlias = { error("Key service unavailable") })
            assertThrows(IllegalStateException::class.java) { retry.finishPoaRetirement("epoch-two") }
            assertEquals(30, retry.snapshot().pendingKeyDeletions.size)
            val reopened = PidBatchPool(store = wallet.poolStore, onDestroyKeyAlias = { removed += it })
            reopened.retryPendingKeyDeletions()
            assertEquals(batch(1).map(SingleUsePidInstance::keyAlias).toSet(), removed.toSet())
            assertTrue(reopened.hasAvailableAt(NOW, doc))
        }
    }

    @Test
    fun largerPidBatchRequestSucceedsAndOversizedBatchNeverPosts() = runBlocking {
        Services().use { services ->
            services.keyAttestationPadding = "x".repeat(48_000)
            val wallet = Wallet(services)
            wallet.authorization.keyAttestationPadding = services.keyAttestationPadding
            assertEquals(1, wallet.gateway.issuePidBatch(10))
            assertTrue(services.credentialRequestSizes.first() in 64_000..65_536)
            val postedCountAfterFirstBatch = services.credentialRequestSizes.size

            val oversized = Wallet(services)
            oversized.authorization.keyAttestationPadding = "x".repeat(50_000)
            // The single proof exceeds the canonical endpoint limit after Base64URL encoding.
            assertTrue(runCatching { oversized.gateway.issuePidBatch(10) }.exceptionOrNull() is IllegalArgumentException)
            assertEquals(postedCountAfterFirstBatch, services.credentialRequestSizes.size)
            assertEquals(1, oversized.keys.destroyed.size)
            assertTrue(oversized.admitted.isEmpty())
        }
    }

    @Test
    fun oauthScopeMustBeOmittedOrMatchTheScopeTokenGrammar() = runBlocking {
        Services().use { services ->
            val scopes = listOf(null, "123", "\"\"", "\"   \"", """"bgow_pid_mdoc \t"""",
                """" bgow_pid_mdoc"""", """"bgow_pid_mdoc  other"""", """"bgow_pid_mdoc\tother"""",
                """"bgow_pid_mdoc\nother"""", """"bgow_pid_mdoc\"other"""", """"bgow_pid_mdoc\\other"""")
            for (scope in listOf("") + scopes.map { ",\"scope\":${it ?: "null"}" }) {
                services.tokenScopeJson = { scope }
                val wallet = Wallet(services, productionAuthorizer = true)
                wallet.gateway.acceptProviderSessionHandoff(SESSION_HANDLE, services.providerBearer)
                val callback = services.browse(wallet.gateway.beginCredentialAuthorization(CredentialKind.MDL))
                val grant = runCatching { wallet.gateway.completeCredentialAuthorization(callback) }
                if (scope.isEmpty()) {
                    assertEquals(setOf(LiveCredentialWire.MDL_CONFIGURATION), grant.getOrThrow())
                } else {
                    assertEquals(LiveIssue.MALFORMED_RESPONSE, (grant.exceptionOrNull() as LiveRefusal).issue)
                    assertFalse(requireNotNull(wallet.liveAuthorization).isAuthorized(LiveCredentialWire.MDL_CONFIGURATION))
                }
            }
        }
    }

    @Test
    fun wireNumbersAllowIgnoredExtensionsButRequireIntegerTokenLifetimes() = runBlocking {
        val wire = bg.openwallet.androidwallet.WalletWireJson
        val nonce = """{"c_nonce":"n","extension":{"ratio":0.5,"sci":1e2,"neg":-3.14,"tiny":1E-3}}"""
        assertEquals("n", wire.decodeResponseObject(nonce.encodeToByteArray())["c_nonce"])
        assertThrows(IllegalArgumentException::class.java) {
            wire.decode("""{"ratio":0.5}""".encodeToByteArray())
        }
        for (invalid in listOf("1.", "1e", "1E-", "01", ".5", "1e+")) {
            assertThrows(IllegalArgumentException::class.java) {
                wire.decodeResponseObject("""{"extension":$invalid}""".encodeToByteArray())
            }
        }

        Services().use { services ->
            services.tokenLifetimeJson = "1.5"
            val wallet = Wallet(services, productionAuthorizer = true)
            wallet.gateway.acceptProviderSessionHandoff(SESSION_HANDLE, services.providerBearer)
            val callback = services.browse(wallet.gateway.beginCredentialAuthorization(CredentialKind.MDL))
            val error = runCatching { wallet.gateway.completeCredentialAuthorization(callback) }.exceptionOrNull()
            assertEquals(LiveIssue.MALFORMED_RESPONSE, (error as LiveRefusal).issue)
            assertFalse(requireNotNull(wallet.liveAuthorization).isAuthorized(LiveCredentialWire.MDL_CONFIGURATION))
        }
    }

    @Test
    fun trustListSupportsLargerFixedAndChunkedResponsesWithinTheConfiguredLimit() = runBlocking {
        Services().use { services ->
            val wallet = Wallet(services)
            wallet.gateway.acceptProviderSessionHandoff(SESSION_HANDLE, services.providerBearer)
            val operator = TestLote.Operator(NOW)
            val root = services.pki.iaca
            val entities = List(128) { TestLote.Entity("pid-$it", TestLote.PID, listOf(root)) }
            val compact = operator.sign(entities, NOW.minusSeconds(60), NOW.plusSeconds(86_400), 1)
            assertTrue(compact.length > 70_000)
            val verifier = bg.openwallet.androidwallet.LoteTrustListVerifier(listOf(operator.anchor), clock = { NOW })
            for (chunked in listOf(false, true)) {
                services.chunkedTrustList = chunked
                services.trustList = compact
                assertEquals(listOf(root), wallet.gateway.refreshTrustList { verifier.load(it) }?.roots)
                assertEquals(LiveIssue.MALFORMED_RESPONSE, (runCatching {
                    wallet.gateway.authenticatedWalletProviderRequest("/v1/unit/trust-list", emptyMap())
                }.exceptionOrNull() as LiveRefusal).issue)

                services.trustList = "e30." + "a".repeat(1_048_576) + ".c2ln"
                assertEquals(LiveIssue.MALFORMED_RESPONSE, (runCatching {
                    wallet.gateway.fetchSignedTrustList()
                }.exceptionOrNull() as LiveRefusal).issue)
            }
        }
    }

    @Test
    fun providerHostHeaderOmitsOnlyTheDefaultHttpsPort() {
        for ((port, authority) in listOf(443 to "wp.example", 8443 to "wp.example:8443")) {
            val transport = WalletProviderTransport(URI("https://wp.example:$port"), "Test wallet") { null }
            assertEquals("Host: $authority", transport.requestHeaders("/v1/unit/trust-list", 2).split("\r\n")[1])
        }
    }

    @Test
    fun productionAuthorizerRunsPkceParDpopAndAttestationThenIssuesMdlAndEhic() = runBlocking {
        Services().use { services ->
            val wallet = Wallet(services, productionAuthorizer = true)
            val authorizer = requireNotNull(wallet.liveAuthorization)
            // Not authorized yet: the only state in which issuance reports AUTHORIZATION_REQUIRED.
            assertEquals(LiveIssue.AUTHORIZATION_REQUIRED, (runCatching { wallet.gateway.beginPid(PidScenario.STANDARD) }.exceptionOrNull() as LiveRefusal).issue)
            assertTrue(services.requests.isEmpty())

            // Session handoff from the authenticated Wallet Provider flow.
            assertEquals(LiveIssue.REQUEST_REFUSED, (runCatching { wallet.gateway.acceptProviderSessionHandoff("other-session", "x") }.exceptionOrNull() as LiveRefusal).issue)
            wallet.gateway.acceptProviderSessionHandoff(SESSION_HANDLE, services.providerBearer)

            for (kind in listOf(CredentialKind.MDL, CredentialKind.EHIC)) {
                val callback = services.browse(wallet.gateway.beginCredentialAuthorization(kind))
                assertEquals("wallet.bg-open-wallet.test", callback.host)
                assertTrue(bg.openwallet.wallet.net.isAuthorizationCallback(callback))
                val granted = wallet.gateway.completeCredentialAuthorization(callback)
                assertEquals(1, granted.size)
                assertTrue(authorizer.isAuthorized(granted.single()))
            }
            assertEquals(2, services.tokenBindings.size)
            assertEquals("one DPoP key is bound to every token", 1, services.tokenBindings.values.toSet().size)

            val mdl = wallet.gateway.issueDrivingLicence()
            services.extendedNonceInProfile = true
            val ehic = wallet.gateway.issueHealthCard()

            assertEquals(listOf("/attest/advertised/extended/nonce", "/attest/openid4vci/$RUN/extended/nonce"), services.extendedNonceRequests)
            assertEquals(0, wallet.admitted.size)
            assertEquals(CredentialKind.MDL, mdl.kind)
            assertEquals(CredentialKind.EHIC, ehic.kind)
            assertEquals(setOf(CredentialKind.MDL, CredentialKind.EHIC), wallet.gateway.snapshot().credentials.map { it.kind }.toSet())
            assertEquals(2, services.requests.size)
            assertTrue(services.requests.all { it["client_attestation"]?.startsWith("eyJhbGciOiJFUzI1NiJ9.") == true })
            assertTrue(services.popAudiences.containsAll(listOf(services.pidIssuer, services.extendedIssuer)))
            assertEquals(listOf("wallet-instance", "wallet-instance", "key", "key"), services.providerCalls)
            // The credential store only creates one transport key in addition to the fresh holders.
            assertTrue(LiveWalletCredentialAuthorization.DPOP_ALIAS in wallet.keys.keys)
            assertEquals(3, wallet.keys.keys.size)
            assertEquals(listOf(1, 1), services.attestedHolders.map { it.size })
            val allHolders = services.attestedHolders.flatten()
            assertEquals(2, allHolders.toSet().size)
            assertEquals(wallet.keys.keys.filterKeys { it != LiveWalletCredentialAuthorization.DPOP_ALIAS }.values.map { it.public }.toSet(),
                allHolders.toSet())
        }
    }

    @Test
    fun productionAuthorizerRefusesForgedRedirectsAndExpiredTokens() = runBlocking {
        Services().use { services ->
            val wallet = Wallet(services, productionAuthorizer = true)
            wallet.gateway.acceptProviderSessionHandoff(SESSION_HANDLE, services.providerBearer)
            val authorizer = requireNotNull(wallet.liveAuthorization)

            val callback = services.browse(wallet.gateway.beginCredentialAuthorization(CredentialKind.PID))
            for (candidate in listOf(
                callback.toString().replace("/callback", "/%63allback"),
                callback.toString().replace("https://", "https://user@"),
                callback.toString() + "#fragment",
            )) {
                val wrong = runCatching { wallet.gateway.completeCredentialAuthorization(URI(candidate)) }.exceptionOrNull()
                assertEquals(LiveIssue.REQUEST_REFUSED, (wrong as LiveRefusal).issue)
            }
            val forgedState = URI(callback.toString().replace(Regex("state=[^&]+"), "state=forged"))
            assertEquals(LiveIssue.REQUEST_REFUSED, (runCatching { wallet.gateway.completeCredentialAuthorization(forgedState) }.exceptionOrNull() as LiveRefusal).issue)

            services.callbackIssuerOverride = "${services.pidIssuer}/evil"
            val mixUp = services.browse(wallet.gateway.beginCredentialAuthorization(CredentialKind.PID))
            assertEquals(LiveIssue.REQUEST_REFUSED, (runCatching { wallet.gateway.completeCredentialAuthorization(mixUp) }.exceptionOrNull() as LiveRefusal).issue)
            services.callbackIssuerOverride = null

            val foreignRedirect = URI(services.browse(wallet.gateway.beginCredentialAuthorization(CredentialKind.PID)).toString().replace(LiveCredentialWiring.REDIRECT_URI.host, "attacker.example"))
            assertEquals(LiveIssue.REQUEST_REFUSED, (runCatching { wallet.gateway.completeCredentialAuthorization(foreignRedirect) }.exceptionOrNull() as LiveRefusal).issue)
            assertTrue(services.tokenBindings.isEmpty())

            // A handed-off token is honoured until it expires, then authorization is required again.
            val tokens = InMemoryLiveCredentialTokenStore()
            val now = LiveWalletCredentialAuthorization(wallet.keys, null, LiveCredentialWiring.REDIRECT_URI, tokens, FixedClock(NOW))
            now.accept(setOf("bgow_pid_mdoc"), "token-bgow_pid_mdoc", 1, services.pidIssuer)
            assertTrue(now.isAuthorized("bgow_pid_mdoc"))
            assertEquals("token-bgow_pid_mdoc", now.headers("bgow_pid_mdoc", URI(services.pidIssuer)).accessToken)
            val later = LiveWalletCredentialAuthorization(wallet.keys, null, LiveCredentialWiring.REDIRECT_URI, tokens, FixedClock(NOW.plusSeconds(5)))
            assertFalse(later.isAuthorized("bgow_pid_mdoc"))
            assertEquals(LiveIssue.AUTHORIZATION_REQUIRED, (runCatching { later.headers("bgow_pid_mdoc", URI(services.pidIssuer)) }.exceptionOrNull() as LiveRefusal).issue)
            assertEquals(LiveIssue.FLOW_UNAVAILABLE, (runCatching { later.extendedIssuer() }.exceptionOrNull() as LiveRefusal).issue)
            assertEquals(LiveIssue.REQUEST_REFUSED, (runCatching { authorizer.accept(emptySet(), "t", 60, services.pidIssuer) }.exceptionOrNull() as LiveRefusal).issue)
        }
    }

    @Test
    fun livePidSummaryUsesMsoExpiryInEpochSecondsAndDateFormattingNeverThrows() = runBlocking {
        Services().use { services ->
            val wallet = Wallet(services)
            wallet.gateway.beginPid(PidScenario.STANDARD)

            val pid = wallet.gateway.snapshot().credentials.single()
            assertEquals(CredentialKind.PID, pid.kind)
            assertEquals(NOW.epochSecond, pid.validFrom)
            assertEquals(services.pidValidUntil.epochSecond, pid.validUntil)
            assertFalse(isCredentialExpired(pid.validUntil, NOW.epochSecond))
            assertTrue(isCredentialExpired(pid.validUntil, services.pidValidUntil.epochSecond))

            val dateLabel = formatEpochSeconds(pid.validUntil, dateOnly = true, locale = java.util.Locale.US, zoneId = ZoneOffset.UTC)
            val dateTimeLabel = formatEpochSeconds(pid.validFrom, dateOnly = false, locale = java.util.Locale.US, zoneId = ZoneOffset.UTC)
            assertTrue("expected 2026 expiry label, got $dateLabel", "2026" in dateLabel)
            assertTrue("expected 2026 issue label, got $dateTimeLabel", "2026" in dateTimeLabel)

            // Defensive UI date formatting never throws DateTimeException on extreme or legacy millis timestamps.
            for (extreme in listOf(Long.MAX_VALUE, Long.MIN_VALUE, Instant.MAX.epochSecond, Instant.MIN.epochSecond, NOW.toEpochMilli())) {
                assertEquals("—", formatEpochSeconds(extreme, dateOnly = true, locale = java.util.Locale.US, zoneId = ZoneOffset.UTC))
                assertEquals("—", formatEpochSeconds(extreme, dateOnly = false, locale = java.util.Locale.US, zoneId = ZoneOffset.UTC))
            }

            // Reloading a legacy vault that persisted PID issued_at in millis and omitted valid_until stays safe.
            val legacyStorage = EncryptedWalletStorage(
                { wallet.sealed?.copyOf() },
                { wallet.sealed = it.copyOf() },
                wallet.cipher,
            )
            val legacyJson = json(
                mapOf(
                    "v" to 1L,
                    "pid" to mapOf("issuer" to services.pidIssuer, "batch_count" to 10L, "issued_at" to NOW.toEpochMilli()),
                    "extended" to emptyList<Any>(),
                ),
            )
            legacyStorage.write(legacyStorage.seal(legacyJson, "bg.openwallet.wallet.live.credentials.v1".toByteArray(Charsets.US_ASCII)))
            val reloaded = EncryptedLiveCredentialVault(
                legacyStorage,
                admitPid = { 0 },
                pidRemaining = { _ -> 0 },
                pidRoots = { listOf(services.pki.iaca) },
                eaaRoots = { listOf(services.pki.iaca) },
                pidValidUntil = { null },
                clock = FixedClock(NOW),
            )
            val legacyPid = reloaded.credentials().single()
            assertEquals(NOW.epochSecond, legacyPid.validFrom)
            assertEquals(NOW.epochSecond, legacyPid.validUntil)
            assertTrue("2026" in formatEpochSeconds(legacyPid.validUntil, dateOnly = true, locale = java.util.Locale.US, zoneId = ZoneOffset.UTC))
        }
    }

    @Test
    fun expiredMdlAndEhicShowAsExpiredImmediatelyAndAfterVaultReload() = runBlocking {
        val issuedAt = Instant.parse("2025-12-31T00:00:00Z")
        val expiresAt = Instant.parse("2026-01-01T00:00:00Z")
        val afterExpiry = Instant.parse("2026-01-02T00:00:00Z")
        Services(now = issuedAt).use { services ->
            services.extendedValidFrom = issuedAt.minusSeconds(60)
            services.extendedValidUntil = expiresAt
            val wallet = Wallet(services, now = issuedAt)

            val immediateMdl = wallet.gateway.issueDrivingLicence()
            val immediateEhic = wallet.gateway.issueHealthCard()

            for (credential in listOf(immediateMdl, immediateEhic)) {
                assertEquals(issuedAt.minusSeconds(60).epochSecond, credential.validFrom)
                assertEquals(expiresAt.epochSecond, credential.validUntil)
                assertFalse("valid before expiry", isCredentialExpired(credential.validUntil, issuedAt.epochSecond))
                assertTrue("expired on 2026-01-02", isCredentialExpired(credential.validUntil, afterExpiry.epochSecond))
                val formatted = formatEpochSeconds(credential.validUntil, dateOnly = true, locale = java.util.Locale.US, zoneId = ZoneOffset.UTC)
                assertTrue("expected 2026 formatted expiry, got $formatted", "2026" in formatted)
                assertFalse("must not format millis as year +57971", "57971" in formatted)
            }

            // Reload from sealed vault storage and verify both mDL and EHIC still use epoch seconds.
            val reloadedVault = EncryptedLiveCredentialVault(
                EncryptedWalletStorage({ wallet.sealed?.copyOf() }, { wallet.sealed = it.copyOf() }, wallet.cipher),
                admitPid = { 0 },
                pidRemaining = { _ -> 0 },
                pidRoots = { listOf(services.pki.iaca) },
                eaaRoots = { listOf(services.pki.iaca) },
                pidValidUntil = { null },
                clock = FixedClock(afterExpiry),
            )
            val reloaded = reloadedVault.credentials().associateBy { it.kind }
            assertEquals(setOf(CredentialKind.MDL, CredentialKind.EHIC), reloaded.keys)
            for (kind in listOf(CredentialKind.MDL, CredentialKind.EHIC)) {
                val credential = requireNotNull(reloaded[kind])
                assertEquals(issuedAt.minusSeconds(60).epochSecond, credential.validFrom)
                assertEquals(expiresAt.epochSecond, credential.validUntil)
                assertTrue("$kind must show expired on 2026-01-02", isCredentialExpired(credential.validUntil, afterExpiry.epochSecond))
                val formatted = formatEpochSeconds(credential.validUntil, dateOnly = true, locale = java.util.Locale.US, zoneId = ZoneOffset.UTC)
                assertTrue("expected 2026 formatted expiry for $kind, got $formatted", "2026" in formatted)
            }

            // Backwards compatibility: legacy vault entries stored in epoch milliseconds reload as epoch seconds.
            val aad = "bg.openwallet.wallet.live.credentials.v1".toByteArray(Charsets.US_ASCII)
            val legacyStorage = EncryptedWalletStorage({ wallet.sealed?.copyOf() }, { wallet.sealed = it.copyOf() }, wallet.cipher)
            val legacyDoc = json(
                mapOf(
                    "v" to 1L,
                    "extended" to listOf(
                        mapOf(
                            "kind" to "MDL", "issuer" to services.extendedIssuer,
                            "valid_from" to issuedAt.minusSeconds(60).toEpochMilli(),
                            "valid_until" to expiresAt.toEpochMilli(),
                            "key_alias" to "legacy-mdl", "format" to "mso_mdoc", "credential" to "YQ==",
                        ),
                    ),
                ),
            )
            legacyStorage.write(legacyStorage.seal(legacyDoc, aad))
            val migrated = reloadedVault.credentials().single()
            assertEquals(issuedAt.minusSeconds(60).epochSecond, migrated.validFrom)
            assertEquals(expiresAt.epochSecond, migrated.validUntil)
            assertTrue(isCredentialExpired(migrated.validUntil, afterExpiry.epochSecond))
        }
    }

    @Test
    fun oauthCompletionAcceptsAccessTokensUpToStoreLimitAndRejectsOversized() = runBlocking {
        Services().use { services ->
            val wallet = Wallet(services, productionAuthorizer = true)
            wallet.gateway.acceptProviderSessionHandoff(SESSION_HANDLE, services.providerBearer)
            val authorizer = requireNotNull(wallet.liveAuthorization)

            for (length in listOf(2_049, 16_384)) {
                val expectedToken = "t".repeat(length)
                services.tokenOverride = expectedToken
                val callback = services.browse(wallet.gateway.beginCredentialAuthorization(CredentialKind.PID))
                val granted = wallet.gateway.completeCredentialAuthorization(callback)
                assertEquals(setOf(LiveCredentialWire.PID_MDOC_CONFIGURATION), granted)
                assertEquals(expectedToken, authorizer.headers(LiveCredentialWire.PID_MDOC_CONFIGURATION, URI(services.pidIssuer)).accessToken)
            }

            services.tokenOverride = "t".repeat(16_385)
            val callback = services.browse(wallet.gateway.beginCredentialAuthorization(CredentialKind.MDL))
            val error = runCatching { wallet.gateway.completeCredentialAuthorization(callback) }.exceptionOrNull()
            assertEquals(LiveIssue.MALFORMED_RESPONSE, (error as LiveRefusal).issue)
            assertFalse(authorizer.isAuthorized(LiveCredentialWire.MDL_CONFIGURATION))
        }
    }

    @Test
    fun reissuingMdlAndEhicDestroysReplacedHardwareKeyOnlyAfterPersistence() = runBlocking {
        Services().use { services ->
            val wallet = Wallet(services)

            // mDL issued twice: only the second hardware key remains; the first is destroyed.
            val mdl1 = wallet.gateway.issueDrivingLicence()
            val mdlAlias1 = mdl1.id.removePrefix("MDL-")
            assertEquals(setOf(mdlAlias1), wallet.keys.keys.keys)
            assertTrue(wallet.keys.destroyed.isEmpty())

            val mdl2 = wallet.gateway.issueDrivingLicence()
            val mdlAlias2 = mdl2.id.removePrefix("MDL-")
            assertTrue(mdlAlias1 != mdlAlias2)
            assertEquals(setOf(mdlAlias2), wallet.keys.keys.keys)
            assertEquals(listOf(mdlAlias1), wallet.keys.destroyed)

            // EHIC issued twice: only the latest mDL + latest EHIC keys remain; the first EHIC key is destroyed.
            val ehic1 = wallet.gateway.issueHealthCard()
            val ehicAlias1 = ehic1.id.removePrefix("EHIC-")
            assertEquals(setOf(mdlAlias2, ehicAlias1), wallet.keys.keys.keys)

            val ehic2 = wallet.gateway.issueHealthCard()
            val ehicAlias2 = ehic2.id.removePrefix("EHIC-")
            assertTrue(ehicAlias1 != ehicAlias2)
            assertEquals(setOf(mdlAlias2, ehicAlias2), wallet.keys.keys.keys)
            assertEquals(listOf(mdlAlias1, ehicAlias1), wallet.keys.destroyed)

            // If vault persistence fails during reissuance, the new key is destroyed and the existing key survives.
            wallet.failingSummaryStorage = true
            assertTrue(runCatching { wallet.gateway.issueDrivingLicence() }.isFailure)
            assertEquals(setOf(mdlAlias2, ehicAlias2), wallet.keys.keys.keys)
            assertEquals(3, wallet.keys.destroyed.size)
            assertFalse(mdlAlias2 in wallet.keys.destroyed)
            wallet.failingSummaryStorage = false
            assertEquals(setOf(mdl2.id, ehic2.id), wallet.gateway.snapshot().credentials.map { it.id }.toSet())
        }
    }

    @Test
    fun ehicVerifierRejectsReservedAndConflictingDisclosureNamesAndMalformedDigestsOrSalts() = runBlocking {
        Services().use { services ->
            val holderKey = TestX509.p256().public as ECPublicKey
            fun signSdJwt(
                disclosures: List<String>,
                digestsOverride: List<String>? = null,
                extraPayload: Map<String, Any> = emptyMap(),
            ): String {
                val digests = digestsOverride ?: disclosures.map {
                    url(MessageDigest.getInstance("SHA-256").digest(it.toByteArray(Charsets.US_ASCII)))
                }
                val header = json(mapOf(
                    "alg" to "ES256", "typ" to "dc+sd-jwt",
                    "x5c" to listOf(Base64.getEncoder().encodeToString(services.pki.ds.encoded)),
                ))
                val payload = json(
                    mapOf(
                        "iss" to services.advertisedExtendedIssuer,
                        "vct" to EHIC,
                        "iat" to NOW.epochSecond - 60,
                        "nbf" to NOW.epochSecond - 60,
                        "exp" to NOW.epochSecond + 86_400,
                        "_sd_alg" to "sha-256",
                        "_sd" to digests,
                        "cnf" to mapOf("jwk" to LiveCredentialProofs.jwk(holderKey)),
                        "status" to mapOf("status_list" to mapOf("idx" to 7, "uri" to EHIC_STATUS)),
                    ) + extraPayload,
                )
                val input = url(header) + "." + url(payload)
                val sig = Signature.getInstance("SHA256withECDSA").run {
                    initSign(services.pki.dsKey.private)
                    update(input.toByteArray(Charsets.US_ASCII))
                    TestX509.derToP1363(sign())
                }
                return input + "." + url(sig) + "~" + disclosures.joinToString("~") + "~"
            }

            fun verify(sdJwt: String) = HolderSdJwtVerifier.verify(
                sdJwt = sdJwt,
                expectedVct = EHIC,
                expectedIssuer = services.advertisedExtendedIssuer,
                deviceKey = holderKey,
                roots = listOf(services.pki.iaca),
                now = NOW,
            )

            // Baseline valid EHIC succeeds.
            val validDisclosure = url(json(listOf("c2FsdC0xLWZvci1laGlj", "issuing_country", "BG")))
            assertEquals(setOf("issuing_country"), verify(signSdJwt(listOf(validDisclosure))).claims)

            // Finding 5: disclosure duplicating a plaintext claim (both existing standard claim and explicit plaintext claim).
            val collidesWithIss = url(json(listOf("c2FsdC0xLWZvci1laGlj", "iss", "https://attacker.example")))
            assertEquals(LiveIssue.REQUEST_REFUSED, (runCatching { verify(signSdJwt(listOf(collidesWithIss))) }.exceptionOrNull() as LiveRefusal).issue)
            assertEquals(
                LiveIssue.REQUEST_REFUSED,
                (runCatching { verify(signSdJwt(listOf(validDisclosure), extraPayload = mapOf("issuing_country" to "DE"))) }.exceptionOrNull() as LiveRefusal).issue,
            )

            // Finding 5: reserved disclosure claim names "_sd" and "...".
            for (reserved in listOf("_sd", "...")) {
                val disclosure = url(json(listOf("c2FsdC0xLWZvci1laGlj", reserved, "bad")))
                assertEquals(
                    "reserved claim $reserved must be rejected",
                    LiveIssue.REQUEST_REFUSED,
                    (runCatching { verify(signSdJwt(listOf(disclosure))) }.exceptionOrNull() as LiveRefusal).issue,
                )
            }

            // Finding 6: duplicate _sd digest in payload.
            val validDigest = url(MessageDigest.getInstance("SHA-256").digest(validDisclosure.toByteArray(Charsets.US_ASCII)))
            assertEquals(
                LiveIssue.REQUEST_REFUSED,
                (runCatching { verify(signSdJwt(listOf(validDisclosure), digestsOverride = listOf(validDigest, validDigest))) }.exceptionOrNull() as LiveRefusal).issue,
            )

            // Finding 6: non-string or empty disclosure salt.
            for (rawSalt in listOf("123", "true", "null", "[]", "{}", "\"\"")) {
                val badDisclosure = url("""[$rawSalt,"issuing_country","BG"]""".toByteArray(Charsets.UTF_8))
                assertEquals(
                    "salt $rawSalt must be rejected",
                    LiveIssue.REQUEST_REFUSED,
                    (runCatching { verify(signSdJwt(listOf(badDisclosure))) }.exceptionOrNull() as LiveRefusal).issue,
                )
            }
        }
    }

    @Test
    fun expiredUnusedPidYieldsZeroAvailableCountAndEnablesRenewalForPidMdlAndEhic() = runBlocking {
        val issuedAt = NOW
        val shortExpiry = issuedAt.plusSeconds(3_600)
        val afterExpiry = shortExpiry.plusSeconds(60)
        Services(now = issuedAt).use { services ->
            services.pidValidFrom = issuedAt.minusSeconds(60)
            services.pidValidUntil = shortExpiry
            services.extendedValidFrom = issuedAt.minusSeconds(60)
            services.extendedValidUntil = shortExpiry
            val wallet = Wallet(services, now = issuedAt)
            wallet.signingHistory = wallet.signingHistory.copy(
                rows = wallet.signingHistory.rows.map { row ->
                    if (row.logicalKeyId == PidSigningHistory.MDOC) row.copy(signingNotBefore = services.pidValidFrom) else row
                },
                plannedTeardown = shortExpiry,
            )
            var activeGateway = wallet.reopenGateway()

            activeGateway.issuePidBatch(2)
            activeGateway.issueDrivingLicence()
            activeGateway.issueHealthCard()

            // Before expiry: all 3 credentials are valid and renewal buttons are disabled.
            val activeCredentials = activeGateway.snapshot().credentials
            assertEquals(1, wallet.pool.availableCountAt(issuedAt))
            assertTrue(wallet.pool.hasAvailableAt(issuedAt))
            assertFalse(canIssueCredential(activeCredentials, CredentialKind.PID, live = true, pidAvailableCount = wallet.pool.availableCountAt(issuedAt), nowEpochSeconds = issuedAt.epochSecond))
            assertFalse(canIssueCredential(activeCredentials, CredentialKind.MDL, live = true, nowEpochSeconds = issuedAt.epochSecond))
            assertFalse(canIssueCredential(activeCredentials, CredentialKind.EHIC, live = true, nowEpochSeconds = issuedAt.epochSecond))

            // Advance past expiry without consuming any PID instances.
            wallet.clock.current = afterExpiry
            assertEquals(1, wallet.pool.remainingCount)
            assertEquals(0, wallet.pool.availableCountAt(afterExpiry))
            assertFalse(wallet.pool.hasAvailableAt(afterExpiry))
            assertTrue(wallet.pool.needsReplenishmentAt(afterExpiry))

            val expiredCredentials = activeGateway.snapshot().credentials
            val expiredPid = expiredCredentials.single { it.kind == CredentialKind.PID }
            val expiredMdl = expiredCredentials.single { it.kind == CredentialKind.MDL }
            val expiredEhic = expiredCredentials.single { it.kind == CredentialKind.EHIC }
            assertEquals(0, expiredPid.remainingCount)
            assertEquals(CredentialCardStatus.EXPIRED, credentialCardStatus(expiredPid, afterExpiry.epochSecond))
            assertEquals(CredentialCardStatus.EXPIRED, credentialCardStatus(expiredMdl, afterExpiry.epochSecond))
            assertEquals(CredentialCardStatus.EXPIRED, credentialCardStatus(expiredEhic, afterExpiry.epochSecond))
            assertFalse(isCredentialValidForDisplay(expiredPid, afterExpiry.epochSecond))
            assertFalse(isCredentialValidForDisplay(expiredMdl, afterExpiry.epochSecond))
            assertFalse(isCredentialValidForDisplay(expiredEhic, afterExpiry.epochSecond))

            // Renewal buttons MUST be enabled for expired PID, mDL, and EHIC.
            assertTrue(canIssueCredential(expiredCredentials, CredentialKind.PID, live = true, pidAvailableCount = wallet.pool.availableCountAt(afterExpiry), nowEpochSeconds = afterExpiry.epochSecond))
            assertTrue(canIssueCredential(expiredCredentials, CredentialKind.MDL, live = true, nowEpochSeconds = afterExpiry.epochSecond))
            assertTrue(canIssueCredential(expiredCredentials, CredentialKind.EHIC, live = true, nowEpochSeconds = afterExpiry.epochSecond))

            services.activationLineage = PidActivationLineage(PidActivationLineage.Kind.ORDINARY_REISSUANCE,
                wallet.pool.snapshot().activatedPairs.single().issuanceId)
            // Renew all three live credentials cleanly at afterExpiry.
            val renewedExpiry = afterExpiry.plusSeconds(30L * 86_400)
            services.pidValidFrom = afterExpiry.minusSeconds(60)
            services.pidValidUntil = minOf(
                services.pidValidFrom.plusSeconds(30L * 86_400),
                services.pki.ds.notAfter.toInstant(),
                services.pki.iaca.notAfter.toInstant(),
            )
            services.extendedValidFrom = afterExpiry.minusSeconds(60)
            services.extendedValidUntil = renewedExpiry
            wallet.signingHistory = wallet.signingHistory.copy(
                rows = wallet.signingHistory.rows.map { row ->
                    if (row.logicalKeyId == PidSigningHistory.MDOC) row.copy(signingNotBefore = services.pidValidFrom) else row
                },
                plannedTeardown = services.pidValidUntil,
            )
            activeGateway = wallet.reopenGateway()
            activeGateway.issuePidBatch(2)
            activeGateway.issueDrivingLicence()
            activeGateway.issueHealthCard()

            val renewedCredentials = activeGateway.snapshot().credentials
            val renewedPid = renewedCredentials.single { it.kind == CredentialKind.PID }
            val renewedMdl = renewedCredentials.single { it.kind == CredentialKind.MDL }
            val renewedEhic = renewedCredentials.single { it.kind == CredentialKind.EHIC }
            assertEquals(1, wallet.pool.availableCountAt(afterExpiry))
            assertEquals(1, renewedPid.remainingCount)
            assertEquals(CredentialCardStatus.VALID, credentialCardStatus(renewedPid, afterExpiry.epochSecond))
            assertEquals(CredentialCardStatus.VALID, credentialCardStatus(renewedMdl, afterExpiry.epochSecond))
            assertEquals(CredentialCardStatus.VALID, credentialCardStatus(renewedEhic, afterExpiry.epochSecond))
            assertFalse(canIssueCredential(renewedCredentials, CredentialKind.PID, live = true, pidAvailableCount = wallet.pool.availableCountAt(afterExpiry), nowEpochSeconds = afterExpiry.epochSecond))
            assertFalse(canIssueCredential(renewedCredentials, CredentialKind.MDL, live = true, nowEpochSeconds = afterExpiry.epochSecond))
            assertFalse(canIssueCredential(renewedCredentials, CredentialKind.EHIC, live = true, nowEpochSeconds = afterExpiry.epochSecond))
        }
    }

    @Test
    fun ehicVerifierSupportsDefaultSdAlgAndRecursiveNestedDisclosures() = runBlocking {
        Services().use { services ->
            val holderKey = TestX509.p256().public as ECPublicKey
            fun digestOf(disclosure: String) =
                url(MessageDigest.getInstance("SHA-256").digest(disclosure.toByteArray(Charsets.US_ASCII)))

            fun signCustomPayload(payloadJson: String, disclosures: List<String>): String {
                val header = json(mapOf(
                    "alg" to "ES256", "typ" to "dc+sd-jwt",
                    "x5c" to listOf(Base64.getEncoder().encodeToString(services.pki.ds.encoded)),
                ))
                val input = url(header) + "." + url(payloadJson.toByteArray(Charsets.UTF_8))
                val sig = Signature.getInstance("SHA256withECDSA").run {
                    initSign(services.pki.dsKey.private)
                    update(input.toByteArray(Charsets.US_ASCII))
                    TestX509.derToP1363(sign())
                }
                return if (disclosures.isEmpty()) {
                    input + "." + url(sig) + "~"
                } else {
                    input + "." + url(sig) + "~" + disclosures.joinToString("~") + "~"
                }
            }

            fun signPayloadMap(payload: Map<String, Any>, disclosures: List<String>) =
                signCustomPayload(String(json(payload), Charsets.UTF_8), disclosures)

            fun basePayload(includeSdAlg: Boolean = true): MutableMap<String, Any> = linkedMapOf<String, Any>(
                "iss" to services.advertisedExtendedIssuer,
                "vct" to EHIC,
                "iat" to (NOW.epochSecond - 60),
                "nbf" to (NOW.epochSecond - 60),
                "exp" to (NOW.epochSecond + 86_400),
                "cnf" to mapOf("jwk" to LiveCredentialProofs.jwk(holderKey)),
                "status" to mapOf("status_list" to mapOf("idx" to 7, "uri" to EHIC_STATUS)),
            ).apply {
                if (includeSdAlg) put("_sd_alg", "sha-256")
            }

            fun verify(sdJwt: String) = HolderSdJwtVerifier.verify(
                sdJwt = sdJwt,
                expectedVct = EHIC,
                expectedIssuer = services.advertisedExtendedIssuer,
                deviceKey = holderKey,
                roots = listOf(services.pki.iaca),
                now = NOW,
            )

            // Finding 2: Omitted _sd_alg defaults to sha-256 (RFC 9901 §4.1.1).
            val countryDisclosure = url(json(listOf("c2FsdC0x", "issuing_country", "BG")))
            val omittedAlgPayload = basePayload(includeSdAlg = false).apply {
                put("_sd", listOf(digestOf(countryDisclosure)))
            }
            val omittedVerified = verify(signPayloadMap(omittedAlgPayload, listOf(countryDisclosure)))
            assertEquals(setOf("issuing_country"), omittedVerified.claims)

            // Finding 2: Explicit null, non-string, or unsupported _sd_alg MUST be rejected.
            for (badAlgJson in listOf("null", "\"sha-512\"", "\"md5\"", "256", "true")) {
                val rawPayload = String(json(omittedAlgPayload), Charsets.UTF_8)
                    .dropLast(1) + ""","_sd_alg":$badAlgJson}"""
                val error = runCatching { verify(signCustomPayload(rawPayload, listOf(countryDisclosure))) }.exceptionOrNull()
                assertEquals("_sd_alg=$badAlgJson must be rejected", LiveIssue.REQUEST_REFUSED, (error as LiveRefusal).issue)
            }

            // Finding 3: Valid nested disclosures inside insurance._sd, nested disclosure inside a disclosed object,
            // and array element {"...": "<digest>"} disclosure (with omitted root _sd too!).
            val nestedInstId = url(json(listOf("c2FsdC0y", "institution_id", "BG-NHIF-1000")))
            val nestedInner = url(json(listOf("c2FsdC0z", "code", "EU-EHIC")))
            val nestedHolderObj = url(json(listOf("c2FsdC00", "details", mapOf("_sd" to listOf(digestOf(nestedInner))))))
            val arrayElem = url(json(listOf("c2FsdC01", "emergency_care")))
            val nestedPayload = basePayload(includeSdAlg = false).apply {
                put("insurance", mapOf("_sd" to listOf(digestOf(nestedInstId), digestOf(nestedHolderObj))))
                put("benefits", listOf(mapOf("..." to digestOf(arrayElem))))
            }
            val nestedVerified = verify(signPayloadMap(nestedPayload, listOf(nestedInstId, nestedHolderObj, nestedInner, arrayElem)))
            assertEquals(
                setOf("insurance.institution_id", "insurance.details", "insurance.details.code", "benefits[0]"),
                nestedVerified.claims,
            )

            // Finding 3 negative: Duplicate digest across root _sd and nested insurance._sd MUST be rejected.
            val dupAcrossLevels = basePayload().apply {
                put("_sd", listOf(digestOf(nestedInstId)))
                put("insurance", mapOf("_sd" to listOf(digestOf(nestedInstId))))
            }
            assertEquals(
                LiveIssue.REQUEST_REFUSED,
                (runCatching { verify(signPayloadMap(dupAcrossLevels, listOf(nestedInstId))) }.exceptionOrNull() as LiveRefusal).issue,
            )

            // Finding 3 negative: Plaintext collision inside nested object MUST be rejected.
            val nestedCollision = basePayload().apply {
                put("insurance", mapOf("institution_id" to "BG-PLAIN", "_sd" to listOf(digestOf(nestedInstId))))
            }
            assertEquals(
                LiveIssue.REQUEST_REFUSED,
                (runCatching { verify(signPayloadMap(nestedCollision, listOf(nestedInstId))) }.exceptionOrNull() as LiveRefusal).issue,
            )

            // Finding 3 negative: Reserved claim names _sd and ... inside nested object MUST be rejected.
            for (reserved in listOf("_sd", "...")) {
                val badNested = url(json(listOf("c2FsdC05", reserved, "evil")))
                val payload = basePayload().apply {
                    put("insurance", mapOf("_sd" to listOf(digestOf(badNested))))
                }
                assertEquals(
                    "nested reserved $reserved must be rejected",
                    LiveIssue.REQUEST_REFUSED,
                    (runCatching { verify(signPayloadMap(payload, listOf(badNested))) }.exceptionOrNull() as LiveRefusal).issue,
                )
            }

            // Finding 3 negative: Unreferenced disclosure MUST be rejected.
            val extraUnused = url(json(listOf("c2FsdC02", "unused", "x")))
            assertEquals(
                LiveIssue.REQUEST_REFUSED,
                (runCatching { verify(signPayloadMap(nestedPayload, listOf(nestedInstId, nestedHolderObj, nestedInner, arrayElem, extraUnused))) }.exceptionOrNull() as LiveRefusal).issue,
            )
        }
    }

    @Test
    fun wellKnownDiscoveryUriInsertsWellKnownBeforeIssuerPath() = runBlocking {
        // Direct RFC 8414 §3.1 and OpenID4VCI §12.2.2 URL construction checks.
        // RFC 8414 §3.1: OAuth AS discovery strips trailing slashes on both root and non-root paths.
        assertEquals(
            URI("https://wallet.example/.well-known/oauth-authorization-server"),
            URI("https://wallet.example").wellKnownDiscoveryUri("oauth-authorization-server"),
        )
        assertEquals(
            URI("https://wallet.example/.well-known/oauth-authorization-server"),
            URI("https://wallet.example/").wellKnownDiscoveryUri("oauth-authorization-server"),
        )
        assertEquals(
            URI("https://wallet.example/.well-known/oauth-authorization-server/issuer1"),
            URI("https://wallet.example/issuer1").wellKnownDiscoveryUri("oauth-authorization-server"),
        )
        assertEquals(
            URI("https://wallet.example/.well-known/oauth-authorization-server/issuer1"),
            URI("https://wallet.example/issuer1/").wellKnownDiscoveryUri("oauth-authorization-server"),
        )
        // OpenID4VCI §12.2.2: Credential Issuer discovery inserts /.well-known/openid-credential-issuer before raw path verbatim.
        assertEquals(
            URI("https://wallet.example/.well-known/openid-credential-issuer"),
            URI("https://wallet.example").wellKnownDiscoveryUri("openid-credential-issuer"),
        )
        assertEquals(
            URI("https://wallet.example/.well-known/openid-credential-issuer/"),
            URI("https://wallet.example/").wellKnownDiscoveryUri("openid-credential-issuer"),
        )
        assertEquals(
            URI("https://wallet.example/.well-known/openid-credential-issuer/issuer1"),
            URI("https://wallet.example/issuer1").wellKnownDiscoveryUri("openid-credential-issuer"),
        )
        assertEquals(
            URI("https://wallet.example/.well-known/openid-credential-issuer/issuer1/"),
            URI("https://wallet.example/issuer1/").wellKnownDiscoveryUri("openid-credential-issuer"),
        )
        assertEquals(
            URI("https://wallet.example/.well-known/openid-credential-issuer/tenant/issuer1"),
            URI("https://wallet.example:443/tenant/issuer1").wellKnownDiscoveryUri("openid-credential-issuer"),
        )
        assertEquals(
            URI("https://wallet.example/.well-known/openid-credential-issuer/tenant/issuer1/"),
            URI("https://wallet.example:443/tenant/issuer1/").wellKnownDiscoveryUri("openid-credential-issuer"),
        )

        // End-to-end check against path-prefixed PID (/pid) and extended (/attest) issuers.
        Services(explicitPidPort = false, explicitExtendedPort = false).use { services ->
            val wallet = Wallet(services, productionAuthorizer = true)
            wallet.gateway.acceptProviderSessionHandoff(SESSION_HANDLE, services.providerBearer)
            val pidCallback = services.browse(wallet.gateway.beginCredentialAuthorization(CredentialKind.PID))
            wallet.gateway.completeCredentialAuthorization(pidCallback)
            assertEquals(1, wallet.gateway.issuePidBatch())
            assertEquals(2, services.pidNonceRequests.size)
            assertEquals(services.pidIssuer, wallet.gateway.pidMetadata()["credential_issuer"])
            val mdlCallback = services.browse(wallet.gateway.beginCredentialAuthorization(CredentialKind.MDL))
            wallet.gateway.completeCredentialAuthorization(mdlCallback)
            wallet.gateway.issueDrivingLicence()

            assertTrue(
                "expected RFC 8414 path-inserted AS discovery, got ${services.discoveryPaths}",
                "/.well-known/oauth-authorization-server/pid" in services.discoveryPaths,
            )
            assertTrue(
                "expected OpenID4VCI path-inserted PID metadata discovery, got ${services.discoveryPaths}",
                "/.well-known/openid-credential-issuer/pid" in services.discoveryPaths,
            )
            assertTrue(
                "expected OpenID4VCI path-inserted extended metadata discovery, got ${services.discoveryPaths}",
                "/.well-known/openid-credential-issuer/attest" in services.discoveryPaths,
            )
        }
    }

    @Test
    fun receiptlessPidFromOlderWalletIsExcludedAfterReopen() {
        var encrypted: ByteArray? = null
        val cipher = AesGcmWalletCipher(SecretKeySpec(ByteArray(32) { it.toByte() }, "AES"))
        val store = EncryptedPidBatchPoolStore(EncryptedWalletStorage({ encrypted }, { encrypted = it.copyOf() }, cipher))
        val legacy = SingleUsePidInstance("legacy", "legacy-key", 1, byteArrayOf(1))
        store.save(bg.openwallet.wallet.PidBatchPoolSnapshot(listOf(legacy), emptySet(), emptySet()))
        val reopened = PidBatchPool(store = store)
        assertEquals(0, reopened.availableCountAt(NOW))
        assertNull(reopened.peekNextAvailable(NOW) { it.instanceId })
        assertThrows(bg.openwallet.wallet.PidBatchExhaustedException::class.java) { reopened.consumeNextForPresentation(NOW) }
    }

    @Test
    fun lostPidActivationResponseReplaysExactBodyAndRestoresCompanion() = runBlocking<Unit> {
        Services().use { services ->
            services.loseActivationResponse = true
            val wallet = Wallet(services)
            val error = runCatching { wallet.gateway.issuePidBatch() }.exceptionOrNull() as LiveRefusal
            assertEquals(LiveIssue.SERVICE_UNAVAILABLE, error.issue)
            assertTrue(wallet.keys.destroyed.isEmpty())
            assertEquals(2, wallet.keys.keys.size)
            assertNull(wallet.pool.peekNextAvailable(NOW) { it.instanceId })
            val pending = requireNotNull(wallet.vault.pendingPidPair())
            wallet.clock.current = requireNotNull(pending.submission?.expiresAt).plusSeconds(1)
            assertEquals(1, wallet.reopenGateway().issuePidBatch())
            assertNull(wallet.vault.pendingPidPair())
            assertArrayEquals(requireNotNull(pending.submission).requestBody, services.activationRequests.first())
            assertArrayEquals(services.activationRequests.first(), services.activationRequests.last())
            val restored = PidBatchPool(store = wallet.poolStore)
            val pair = restored.snapshot().activatedPairs.single()
            assertEquals(pending.sdJwt, pair.sdJwt)
            assertEquals(pending.sdJwtAlias, pair.sdJwtAlias)
            assertEquals(pending.orderedPairDigest, pair.orderedPairDigest)
            assertEquals(pending.issuanceId, pair.issuanceId)
            assertNotNull(wallet.keys.publicKey(pair.sdJwtAlias))
            assertEquals(1, restored.availableCountAt(NOW))
            val extra = SingleUsePidInstance("extra", "extra-key", 1, byteArrayOf(2))
            assertThrows(IllegalArgumentException::class.java) { restored.addBatch(listOf(extra), verifiedPair = pair) }
        }
    }

    @Test
    fun exhaustedPidWithFutureExpiryIsNotReportedAsValidAndEnablesRenewal() = runBlocking {
        Services().use { services ->
            val wallet = Wallet(services)
            wallet.gateway.issuePidBatch(1)
            val beforeConsume = wallet.gateway.snapshot().credentials.single()
            assertEquals(1, beforeConsume.remainingCount)
            assertEquals(CredentialCardStatus.VALID, credentialCardStatus(beforeConsume, NOW.epochSecond))
            assertTrue(isCredentialValidForDisplay(beforeConsume, NOW.epochSecond))

            // Consume the final PID instance before its expiry date.
            wallet.pool.consumeNextForPresentation(NOW).close()
            assertEquals(0, wallet.pool.availableCountAt(NOW))

            val exhausted = wallet.gateway.snapshot().credentials.single()
            assertEquals(0, exhausted.remainingCount)
            assertFalse("expiry is still in the future", isCredentialExpired(exhausted.validUntil, NOW.epochSecond))
            assertEquals(CredentialCardStatus.EXHAUSTED, credentialCardStatus(exhausted, NOW.epochSecond))
            assertFalse("exhausted PID must NOT be reported as Valid", isCredentialValidForDisplay(exhausted, NOW.epochSecond))
            assertTrue(
                "exhausted PID must enable renewal",
                canIssueCredential(listOf(exhausted), CredentialKind.PID, live = true, pidAvailableCount = 0, nowEpochSeconds = NOW.epochSecond),
            )
        }
    }

    @Test
    fun farFutureExpiry2300RoundTripsWithoutConvertingTo1970WhileLegacy2026MillisMigrate() = runBlocking {
        val year2300 = Instant.parse("2300-01-01T00:00:00Z")
        assertEquals(10_413_792_000L, year2300.epochSecond)
        Services().use { services ->
            services.extendedValidFrom = NOW.minusSeconds(60)
            services.extendedValidUntil = year2300
            val wallet = Wallet(services)
            wallet.gateway.issueHealthCard()
            // Also persist a PID summary with a far-future 2300 expiry directly through the vault.
            val pidStorage = EncryptedWalletStorage({ wallet.sealed?.copyOf() }, { wallet.sealed = it.copyOf() }, wallet.cipher)
            val directVault = EncryptedLiveCredentialVault(
                pidStorage,
                admitPid = { it.size },
                pidRemaining = { _ -> 1 },
                pidRoots = { listOf(services.pki.iaca) },
                eaaRoots = { listOf(services.pki.iaca) },
                pidValidUntil = { year2300 },
                clock = FixedClock(NOW),
            )
            directVault.storeExtended(bg.openwallet.wallet.net.StoredLiveCredential(
                CredentialKind.MDL, services.extendedIssuer, NOW.minusSeconds(60), year2300, "mdl-2300",
                "mso_mdoc", "opaque-mdoc-record", null, null,
            ))
            directVault.admitPidBatch(
                listOf(SingleUsePidInstance("pid-2300", "alias-2300", 1, byteArrayOf(1), validUntil = year2300)),
                services.pidIssuer,
            )

            // Reload from sealed vault storage and confirm 2300-01-01T00:00:00Z stays 2300 (never 1970!).
            val reloadedVault = EncryptedLiveCredentialVault(
                pidStorage,
                admitPid = { 0 },
                pidRemaining = { _ -> 1 },
                pidRoots = { listOf(services.pki.iaca) },
                eaaRoots = { listOf(services.pki.iaca) },
                pidValidUntil = { null },
                clock = FixedClock(NOW),
            )
            val reloaded = reloadedVault.credentials().associateBy { it.kind }
            assertEquals(setOf(CredentialKind.PID, CredentialKind.MDL, CredentialKind.EHIC), reloaded.keys)
            for (kind in listOf(CredentialKind.PID, CredentialKind.MDL, CredentialKind.EHIC)) {
                val credential = requireNotNull(reloaded[kind])
                assertEquals("$kind must round-trip 2300-01-01T00:00:00Z", year2300.epochSecond, credential.validUntil)
                assertFalse("$kind must not appear expired", isCredentialExpired(credential.validUntil, NOW.epochSecond))
                val formatted = formatEpochSeconds(credential.validUntil, dateOnly = true, locale = java.util.Locale.US, zoneId = ZoneOffset.UTC)
                assertTrue("expected year 2300 for $kind, got $formatted", "2300" in formatted)
            }

            // Legacy unversioned v1 vault entry with 2026 epoch-milliseconds still migrates cleanly to epoch seconds.
            val legacyExpiresAt = Instant.parse("2026-12-31T00:00:00Z")
            val aad = "bg.openwallet.wallet.live.credentials.v1".toByteArray(Charsets.US_ASCII)
            val legacyDoc = json(
                mapOf(
                    "v" to 1L,
                    "pid" to mapOf(
                        "issuer" to services.pidIssuer,
                        "batch_count" to 1L,
                        "issued_at" to NOW.toEpochMilli(),
                        "valid_until" to legacyExpiresAt.toEpochMilli(),
                    ),
                    "extended" to listOf(
                        mapOf(
                            "kind" to "EHIC", "issuer" to services.extendedIssuer,
                            "valid_from" to NOW.minusSeconds(60).toEpochMilli(),
                            "valid_until" to legacyExpiresAt.toEpochMilli(),
                            "key_alias" to "legacy-ehic", "format" to "dc+sd-jwt", "credential" to "e30.e30.c2ln~",
                        ),
                    ),
                ),
            )
            pidStorage.write(pidStorage.seal(legacyDoc, aad))
            val migrated = reloadedVault.credentials().associateBy { it.kind }
            assertEquals(legacyExpiresAt.epochSecond, migrated.getValue(CredentialKind.PID).validUntil)
            assertEquals(legacyExpiresAt.epochSecond, migrated.getValue(CredentialKind.EHIC).validUntil)
        }
    }

    @Test
    fun ehicVerifierRequiresLeafSanBindingToIssuerAndSeparatesPidFromEaaTrustRoots() = runBlocking {
        val holderKey = TestX509.p256().public as ECPublicKey
        val issuer = "https://attest.bg-open-wallet.test"
        val issuerWithPort = "https://attest.bg-open-wallet.test:443"

        fun signEhic(pki: MdocTestPki, iss: String): String {
            val disclosure = url(json(listOf("c2FsdC0x", "issuing_country", "BG")))
            val digest = url(MessageDigest.getInstance("SHA-256").digest(disclosure.toByteArray(Charsets.US_ASCII)))
            val header = json(mapOf(
                "alg" to "ES256", "typ" to "dc+sd-jwt",
                "x5c" to listOf(Base64.getEncoder().encodeToString(pki.ds.encoded)),
            ))
            val payload = json(mapOf(
                "iss" to iss, "vct" to EHIC, "iat" to (NOW.epochSecond - 60), "nbf" to (NOW.epochSecond - 60),
                "exp" to (NOW.epochSecond + 86_400), "_sd_alg" to "sha-256", "_sd" to listOf(digest),
                "cnf" to mapOf("jwk" to LiveCredentialProofs.jwk(holderKey)),
                "status" to mapOf("status_list" to mapOf("idx" to 7, "uri" to EHIC_STATUS)),
            ))
            val input = url(header) + "." + url(payload)
            val sig = Signature.getInstance("SHA256withECDSA").run {
                initSign(pki.dsKey.private)
                update(input.toByteArray(Charsets.US_ASCII))
                TestX509.derToP1363(sign())
            }
            return "$input.${url(sig)}~$disclosure~"
        }

        // Valid dNSName SAN (case-insensitive) and URI SAN (canonicalized HTTPS :443) succeed.
        val dnsPki = MdocTestPki.create(NOW, dsEku = false, name = "EAA DNS", sanDnsNames = listOf("ATTEST.bg-open-wallet.test"))
        assertEquals(
            setOf("issuing_country"),
            HolderSdJwtVerifier.verify(signEhic(dnsPki, issuer), EHIC, issuer, holderKey, listOf(dnsPki.iaca), NOW).claims,
        )
        val uriPki = MdocTestPki.create(NOW, dsEku = false, name = "EAA URI", sanUris = listOf("https://attest.bg-open-wallet.test"))
        assertEquals(
            setOf("issuing_country"),
            HolderSdJwtVerifier.verify(signEhic(uriPki, issuerWithPort), EHIC, issuerWithPort, holderKey, listOf(uriPki.iaca), NOW).claims,
        )

        // (a) Trusted leaf with NO SAN must be rejected.
        val noSanPki = MdocTestPki.create(NOW, dsEku = false, name = "EAA No SAN")
        assertEquals(
            LiveIssue.REQUEST_REFUSED,
            (runCatching {
                HolderSdJwtVerifier.verify(signEhic(noSanPki, issuer), EHIC, issuer, holderKey, listOf(noSanPki.iaca), NOW)
            }.exceptionOrNull() as LiveRefusal).issue,
        )

        // (b) Trusted leaf with wrong host, wrong URI path, or wildcard dNSName must be rejected.
        for (badPki in listOf(
            MdocTestPki.create(NOW, dsEku = false, name = "Wrong DNS", sanDnsNames = listOf("other.bg-open-wallet.test")),
            MdocTestPki.create(NOW, dsEku = false, name = "Wildcard DNS", sanDnsNames = listOf("*.bg-open-wallet.test")),
            MdocTestPki.create(NOW, dsEku = false, name = "Wrong URI Path", sanUris = listOf("https://attest.bg-open-wallet.test/other")),
            MdocTestPki.create(NOW, dsEku = false, name = "Wrong URI Host", sanUris = listOf("https://evil.bg-open-wallet.test")),
        )) {
            assertEquals(
                LiveIssue.REQUEST_REFUSED,
                (runCatching {
                    HolderSdJwtVerifier.verify(signEhic(badPki, issuer), EHIC, issuer, holderKey, listOf(badPki.iaca), NOW)
                }.exceptionOrNull() as LiveRefusal).issue,
            )
        }

        // (c) WalletTrustStore separates PID roots from EAA roots: a PID-only root cannot sign EHIC/mDL
        // and an EAA-only root cannot sign PID.
        Services().use { services ->
            val pidOnlyPki = MdocTestPki.create(NOW, name = "PID Only IACA")
            val eaaOnlyPki = MdocTestPki.create(NOW, name = "EAA Only IACA", sanDnsNames = listOf("localhost"))
            val operator = TestLote.Operator(NOW)
            val listJws = operator.sign(
                listOf(
                    TestLote.Entity("pid-only", TestLote.PID, listOf(pidOnlyPki.iaca)),
                    TestLote.Entity("eaa-only", TestLote.EAA_PUB, listOf(eaaOnlyPki.iaca)),
                ),
                NOW.minusSeconds(60),
                NOW.plusSeconds(86_400),
                1,
            )
            var persisted: String? = null
            val store = WalletTrustStore(
                object : TrustListVault {
                    override fun read() = persisted
                    override fun write(value: String) { persisted = value }
                },
                listOf(operator.anchor),
                clock = { NOW },
            )
            store.import(listJws)
            assertEquals(listOf(pidOnlyPki.iaca), store.pidIssuerRoots())
            assertEquals(listOf(eaaOnlyPki.iaca), store.eaaIssuerRoots())

            // PID-only trust list refuses EHIC (TRUST_REQUIRED when no EAA roots; REQUEST_REFUSED when only another EAA root).
            val pidOnlyWallet = Wallet(services, pidRoots = listOf(services.pki.iaca), eaaRoots = emptyList())
            assertEquals(
                LiveIssue.TRUST_REQUIRED,
                (runCatching { pidOnlyWallet.gateway.issueHealthCard() }.exceptionOrNull() as LiveRefusal).issue,
            )
            assertEquals(1, pidOnlyWallet.gateway.issuePidBatch(1))

            val mismatchedEaaWallet = Wallet(services, pidRoots = listOf(services.pki.iaca), eaaRoots = listOf(eaaOnlyPki.iaca))
            assertEquals(
                LiveIssue.REQUEST_REFUSED,
                (runCatching { mismatchedEaaWallet.gateway.issueHealthCard() }.exceptionOrNull() as LiveRefusal).issue,
            )
            assertEquals(
                LiveIssue.REQUEST_REFUSED,
                (runCatching { mismatchedEaaWallet.gateway.issueDrivingLicence() }.exceptionOrNull() as LiveRefusal).issue,
            )

            // EAA-only trust list refuses PID.
            val eaaOnlyWallet = Wallet(services, pidRoots = emptyList(), eaaRoots = listOf(services.pki.iaca))
            assertEquals(
                LiveIssue.TRUST_REQUIRED,
                (runCatching { eaaOnlyWallet.gateway.issuePidBatch(1) }.exceptionOrNull() as LiveRefusal).issue,
            )
            assertEquals(CredentialKind.EHIC, eaaOnlyWallet.gateway.issueHealthCard().kind)
        }
    }

    @Test
    fun pidDiscoveryRejectsDifferentIssuerPathOrSpelling() = runBlocking {
        // Direct OpenID4VCI §12.2.4 exact string equality checks (no host-case folding or :443 stripping).
        assertTrue(URI("https://issuer.bg-open-wallet.bg:443").hasSameIssuer(URI("https://issuer.bg-open-wallet.bg:443")))
        assertFalse(URI("https://PID.EXAMPLE:443/tenant-a").hasSameIssuer(URI("https://pid.example/tenant-a")))
        assertFalse(URI("https://pid.example:443/tenant-a").hasSameIssuer(URI("https://pid.example/tenant-a")))
        assertFalse(URI("https://PID.EXAMPLE/tenant-a").hasSameIssuer(URI("https://pid.example/tenant-a")))
        assertFalse(URI("https://pid.example/tenant-b").hasSameIssuer(URI("https://pid.example/tenant-a")))
        assertFalse(URI("https://pid.example/tenant-a/").hasSameIssuer(URI("https://pid.example/tenant-a")))
        assertFalse(URI("https://pid.example/").hasSameIssuer(URI("https://pid.example")))

        Services(customPidPrefix = "/tenant-a").use { services ->
            for (wrongIssuer in listOf(
                services.pidIssuer.replace("/tenant-a", "/tenant-b"),
                services.pidIssuer.replace("localhost", "LOCALHOST"),
                services.pidIssuer + "/",
            )) {
                services.pidDiscoveryOverride =
                    """{"credential_issuer":"$wrongIssuer","mobile_nonce_endpoint":"${services.pidIssuer}/advertised/mobile-nonce"}"""
                val wallet = Wallet(services)
                val refusal = runCatching { wallet.gateway.issuePidBatch(1) }.exceptionOrNull() as? LiveRefusal
                assertEquals(LiveIssue.REQUEST_REFUSED, refusal?.issue)
                assertTrue(services.pidNonceRequests.isEmpty())
                assertTrue(wallet.keys.keys.isEmpty())
            }
        }
    }

    @Test
    fun pidDiscoveryRetainsTrailingSlashOnTenantAndRootIssuers() = runBlocking {
        for (prefix in listOf("/tenant/", "/")) {
            Services(customPidPrefix = prefix).use { services ->
                val settings = services.settings()
                val configuredPid = settings.endpoints(services.transport).getValue(LiveService.PID)
                assertEquals(services.pidIssuer, configuredPid.toASCIIString())
                assertTrue(configuredPid.rawPath.endsWith("/"))

                val wallet = Wallet(services)
                assertEquals(1, wallet.gateway.issuePidBatch(2))
                assertTrue(
                    "expected /.well-known/openid-credential-issuer$prefix in ${services.discoveryPaths}",
                    "/.well-known/openid-credential-issuer$prefix" in services.discoveryPaths,
                )
                assertEquals(listOf(services.pidIssuer, services.pidIssuer), services.proofAudiences)
            }
        }
    }

    @Test
    fun malformedBatchAdvertisingDoesNotAffectInitialPidPair() = runBlocking {
        Services().use { services ->
            services.pidDiscoveryOverride = """{"credential_issuer":"${services.pidIssuer}","nonce_endpoint":"${services.pidIssuer}/openid4vci/$RUN/nonce","credential_endpoint":"${services.pidIssuer}/openid4vci/$RUN/credential","batch_credential_issuance":{"batch_size":1}}"""
            assertEquals(1, Wallet(services).gateway.issuePidBatch(10))
            assertEquals(2, services.requests.size)
        }
    }

    @Test
    fun ehicAndMdocRejectUnsupportedCriticalExtensionOnIntermediateCa() {
        val deviceKey = TestX509.p256().public as ECPublicKey
        val unsupportedCriticalExt = TestX509.ext("1.2.3.4.5.6", true, TestX509.octet(byteArrayOf(0x01, 0x02)))
        val issuer = "https://attest.bg-open-wallet.test"

        // The intermediate is supported in EHIC x5c; mdoc IssuerAuth requires a directly issued leaf.
        val cleanMdocPki = MdocTestPki.create(NOW, dsEku = true, name = "Clean Mdoc IACA")
        val cleanPid = MdocTestIssuer.issuerSigned(
            cleanMdocPki, MdocIssuerSignedVerifier.PID_DOC_TYPE, MdocIssuerSignedVerifier.PID_DOC_TYPE,
            MdocTestIssuer.pidElements(), deviceKey, NOW.minusSeconds(60), NOW.plusSeconds(3_600),
        )
        assertEquals(
            MdocIssuerSignedVerifier.PID_DOC_TYPE,
            MdocIssuerSignedVerifier.verify(cleanPid, listOf(cleanMdocPki.iaca), deviceKey, setOf(MdocIssuerSignedVerifier.PID_DOC_TYPE), NOW).docType,
        )
        val cleanEhicPki = MdocTestPki.createWithIntermediate(
            NOW, dsEku = false, name = "Clean EHIC IACA", sanDnsNames = listOf("attest.bg-open-wallet.test"),
        )
        fun signEhic(pki: MdocTestPki): String {
            val disclosure = url(json(listOf("salt-1", "issuing_country", "BG")))
            val digest = url(MessageDigest.getInstance("SHA-256").digest(disclosure.toByteArray(Charsets.US_ASCII)))
            val chainB64 = (listOf(pki.ds) + pki.intermediates).map { Base64.getEncoder().encodeToString(it.encoded) }
            val header = json(mapOf("alg" to "ES256", "typ" to "dc+sd-jwt", "x5c" to chainB64))
            val payload = json(mapOf(
                "iss" to issuer, "vct" to EHIC, "_sd_alg" to "sha-256", "_sd" to listOf(digest),
                "iat" to NOW.minusSeconds(60).epochSecond, "exp" to NOW.plusSeconds(86_400).epochSecond,
                "cnf" to mapOf("jwk" to LiveCredentialProofs.jwk(deviceKey)),
                "status" to mapOf("status_list" to mapOf("idx" to 1, "uri" to EHIC_STATUS)),
            ))
            val input = "${url(header)}.${url(payload)}"
            val sig = TestX509.derToP1363(Signature.getInstance("SHA256withECDSA").run {
                initSign(pki.dsKey.private)
                update(input.toByteArray(Charsets.US_ASCII))
                sign()
            })
            return "$input.${url(sig)}~$disclosure~"
        }
        assertEquals(
            setOf("issuing_country"),
            HolderSdJwtVerifier.verify(signEhic(cleanEhicPki), EHIC, issuer, deviceKey, listOf(cleanEhicPki.iaca), NOW).claims,
        )

        // (b) Intermediate CA with unsupported critical extension 1.2.3.4.5.6 MUST be rejected for PID, mDL, and EHIC.
        val badMdocPki = MdocTestPki.createWithIntermediate(
            NOW, dsEku = true, name = "Bad Mdoc IACA",
            intermediateExtraExtensions = listOf(unsupportedCriticalExt),
        )
        for ((docType, ns) in listOf(
            MdocIssuerSignedVerifier.PID_DOC_TYPE to MdocIssuerSignedVerifier.PID_DOC_TYPE,
            MdocIssuerSignedVerifier.MDL_DOC_TYPE to "org.iso.18013.5.1",
        )) {
            val badMdoc = MdocTestIssuer.issuerSigned(
                badMdocPki, docType, ns,
                listOf("age_over_18" to MdocTestIssuer.TRUE), deviceKey, NOW.minusSeconds(60), NOW.plusSeconds(3_600),
            )
            val err = runCatching {
                MdocIssuerSignedVerifier.verify(badMdoc, listOf(badMdocPki.iaca), deviceKey, setOf(docType), NOW)
            }.exceptionOrNull()
            assertTrue("expected mdoc rejection for $docType with critical intermediate ext, got $err", err is IllegalArgumentException)
        }

        val badEhicPki = MdocTestPki.createWithIntermediate(
            NOW, dsEku = false, name = "Bad EHIC IACA",
            sanDnsNames = listOf("attest.bg-open-wallet.test"),
            intermediateExtraExtensions = listOf(unsupportedCriticalExt),
        )
        val ehicRefusal = runCatching {
            HolderSdJwtVerifier.verify(signEhic(badEhicPki), EHIC, issuer, deviceKey, listOf(badEhicPki.iaca), NOW)
        }.exceptionOrNull() as? LiveRefusal
        assertEquals(LiveIssue.REQUEST_REFUSED, ehicRefusal?.issue)
    }

    @Test
    fun advertisedEndpointsPermitQueryParametersWhileDpopHtuOmitsQuery() = runBlocking {
        assertEquals(
            "https://issuer.example/credential",
            URI("https://ISSUER.EXAMPLE:443/credential?tenant=bg").dpopHtu(),
        )
        assertEquals(
            "https://issuer.example/nonce",
            URI("https://issuer.example/nonce?tenant=bg#ignored").dpopHtu(),
        )

        Services(explicitPidPort = true, explicitExtendedPort = true, endpointQuery = "?tenant=bg").use { services ->
            services.extendedNonceInProfile = true
            val wallet = Wallet(services, productionAuthorizer = true)
            wallet.gateway.acceptProviderSessionHandoff(SESSION_HANDLE, services.providerBearer)
            for (kind in listOf(CredentialKind.MDL, CredentialKind.EHIC)) {
                val authorizeUri = wallet.gateway.beginCredentialAuthorization(kind)
                assertTrue(
                    "expected authorization_endpoint to retain ?tenant=bg before &client_id, got $authorizeUri",
                    authorizeUri.toASCIIString().startsWith("$PID_ORIGIN/authorize?tenant=bg&client_id="),
                )
                val callback = services.browse(authorizeUri)
                wallet.gateway.completeCredentialAuthorization(callback)
            }
            assertEquals(CredentialKind.MDL, wallet.gateway.issueDrivingLicence().kind)
            assertEquals(CredentialKind.EHIC, wallet.gateway.issueHealthCard().kind)

            // Every outgoing HTTP request retained ?tenant=bg, while verifyDpop verified htu omitted ?tenant=bg!
            assertEquals(listOf("tenant=bg", "tenant=bg"), services.receivedQueries["par"])
            assertEquals(2, services.receivedQueries["authorize"]?.count { it?.startsWith("tenant=bg&client_id=") == true })
            assertEquals(listOf("tenant=bg", "tenant=bg"), services.receivedQueries["token"])
            assertEquals(listOf("tenant=bg", "tenant=bg"), services.receivedQueries["extended-nonce"])
            assertEquals(listOf("tenant=bg"), services.receivedQueries["mdl-credential"])
            assertEquals(listOf("tenant=bg"), services.receivedQueries["ehic-credential"])
            assertTrue(services.outgoingExtendedUrls.any { it.endsWith("/mdl-credential?tenant=bg") })
            assertTrue(services.outgoingExtendedUrls.any { it.endsWith("/ehic-credential?tenant=bg") })
            assertTrue(services.outgoingExtendedUrls.any { it.endsWith("/extended/nonce?tenant=bg") })
        }

        // Fragments and userinfo must still be rejected on advertised endpoints.
        Services(explicitPidPort = true).use { services ->
            for (badEndpoint in listOf(
                "${services.pidIssuer}/advertised/mobile-nonce?tenant=bg#frag",
                "https://user@${PID_HOST}/advertised/mobile-nonce?tenant=bg",
            )) {
                services.pidNonceEndpoint = badEndpoint
                val wallet = Wallet(services)
                val refusal = runCatching { wallet.gateway.issuePidBatch(1) }.exceptionOrNull() as? LiveRefusal
                assertEquals(LiveIssue.REQUEST_REFUSED, refusal?.issue)
            }
        }
    }

    @Test
    fun exhaustedPidCardSurvivesConsumingFinalInstanceAndRestartAfterFailedSummaryWrite() = runBlocking {
        Services().use { services ->
            val wallet = Wallet(services)
            assertEquals(1, wallet.gateway.issuePidBatch(1))
            assertNull(wallet.vault.pendingPidPair())
            assertNotNull("PID pool blob was persisted", wallet.poolSealed)
            assertEquals(1, wallet.pool.availableCountAt(NOW))

            // Consume the sole pooled PID instance while summary storage stays absent.
            wallet.pool.consumeNextForPresentation(NOW).close()
            assertEquals(0, wallet.pool.availableCountAt(NOW))

            // Simulate full process restart: reopen BOTH the PID pool and the credential vault from encrypted storage.
            val reopenedPool = PidBatchPool(
                lowWaterMark = 0,
                store = EncryptedPidBatchPoolStore(
                    EncryptedWalletStorage({ wallet.poolSealed?.copyOf() }, { wallet.poolSealed = it.copyOf() }, wallet.cipher),
                ),
            )
            assertEquals(0, reopenedPool.availableCountAt(NOW))
            val reopenedVault = EncryptedLiveCredentialVault(
                EncryptedWalletStorage({ wallet.sealed?.copyOf() }, { wallet.sealed = it.copyOf() }, wallet.cipher),
                admitPid = { 0 },
                pidRemaining = { at -> reopenedPool.availableCountAt(at) },
                pidRoots = { listOf(services.pki.iaca) },
                eaaRoots = { listOf(services.pki.iaca) },
                pidValidUntil = { reopenedPool.latestValidUntil },
                pidIssuerFallback = { "" },
                clock = wallet.clock,
                pidLastMetadata = { reopenedPool.lastAdmittedMetadata },
            )

            for (exhausted in listOf(
                wallet.gateway.snapshot().credentials.single(),
                reopenedVault.credentials().single(),
            )) {
                assertEquals(CredentialKind.PID, exhausted.kind)
                assertEquals(services.pidIssuer, exhausted.issuer)
                assertEquals(0, exhausted.remainingCount)
                assertEquals(1, exhausted.batchCount)
                assertEquals(CredentialCardStatus.EXHAUSTED, credentialCardStatus(exhausted, NOW.epochSecond))
                assertFalse("exhausted PID must not be reported as valid", isCredentialValidForDisplay(exhausted, NOW.epochSecond))
                assertTrue(
                    "exhausted PID must enable renewal",
                    canIssueCredential(listOf(exhausted), CredentialKind.PID, live = true, pidAvailableCount = 0, nowEpochSeconds = NOW.epochSecond),
                )
            }
        }
    }

    @Test
    fun pidIssuanceRefusesMdocOnlyAndInvalidPairActivationReceiptsWithoutAdmittingToPool() = runBlocking {
        // Finding 1: mdoc-only (companion SD-JWT rejected), missing activation challenge, wrong
        // ordered_pair_digest, omitted receipt, tampered receipt signature, high-S receipt signature,
        // and wrong ordered_proof_digests must all fail closed and leave pool empty with all keys destroyed.
        val failureModes: List<Pair<String, (Services) -> Unit>> = listOf(
            "companion_sd_jwt_failed" to { it.failCompanionSdJwt = true },
            "activation_challenge_failed" to { it.failPairActivationChallenge = true },
            "wrong_ordered_pair_digest" to { it.tamperActivationChallengeDigest = true },
            "document_signer_receipt" to { it.documentSignerReceipt = true },
            "missing_activation_receipt" to { it.omitActivationReceipt = true },
            "forged_receipt_signature" to { it.tamperActivationReceiptSignature = true },
            "high_s_receipt_signature" to { it.tamperActivationReceiptHighS = true },
            "wrong_ordered_proof_digests" to { it.tamperActivationReceiptProofDigests = true },
        )
        for ((label, configure) in failureModes) {
            Services().use { services ->
                configure(services)
                val wallet = Wallet(services)
                val refusal = runCatching { wallet.gateway.beginPid(PidScenario.STANDARD) }.exceptionOrNull()
                assertTrue("$label must throw LiveRefusal, got $refusal", refusal is LiveRefusal)
                assertEquals("$label must not admit any PID instances", 0, wallet.pool.availableCountAt(NOW))
                assertTrue("$label must leave snapshot empty", wallet.gateway.snapshot().credentials.isEmpty())
                val beforePost = label == "companion_sd_jwt_failed"
                assertEquals(label, if (beforePost) 0 else 2, wallet.keys.keys.size)
                assertEquals(label, beforePost, wallet.vault.pendingPidPair() == null)
            }
        }
    }

    @Test
    fun initialPidRefusesMissingForeignOrInsecureCredentialEndpoint() = runBlocking {
        for (endpoint in listOf(null, "https://foreign.example/credential", "http://localhost/credential")) {
            Services().use { services ->
                services.advertiseBatchEndpoint = endpoint != null
                services.pidBatchEndpoint = endpoint
                val wallet = Wallet(services)
                assertTrue(runCatching { wallet.gateway.issuePidBatch() }.exceptionOrNull() is LiveRefusal)
                assertTrue(services.requests.isEmpty() && wallet.keys.keys.isEmpty())
            }
        }
    }

    @Test
    fun ehicRejectsNoncriticalTlsServerAuthEkuAndRootPathLenZeroViolation() {
        val deviceKey = TestX509.p256().public as ECPublicKey
        val issuer = "https://attest.bg-open-wallet.test"
        val validFrom = NOW.minusSeconds(60)
        val validUntil = NOW.plusSeconds(86_400)

        fun signEhic(leaf: X509Certificate, leafKey: java.security.PrivateKey, intermediates: List<X509Certificate> = emptyList()): String {
            val disclosure = url(json(listOf("salt-1", "issuing_country", "BG")))
            val digest = url(MessageDigest.getInstance("SHA-256").digest(disclosure.toByteArray(Charsets.US_ASCII)))
            val chainB64 = (listOf(leaf) + intermediates).map { Base64.getEncoder().encodeToString(it.encoded) }
            val header = json(mapOf("alg" to "ES256", "typ" to "dc+sd-jwt", "x5c" to chainB64))
            val payload = json(mapOf(
                "iss" to issuer, "vct" to EHIC, "_sd_alg" to "sha-256", "_sd" to listOf(digest),
                "iat" to validFrom.epochSecond, "exp" to validUntil.epochSecond,
                "cnf" to mapOf("jwk" to LiveCredentialProofs.jwk(deviceKey)),
                "status" to mapOf("status_list" to mapOf("idx" to 1, "uri" to EHIC_STATUS)),
            ))
            val input = "${url(header)}.${url(payload)}"
            val sig = TestX509.derToP1363(Signature.getInstance("SHA256withECDSA").run {
                initSign(leafKey)
                update(input.toByteArray(Charsets.US_ASCII))
                sign()
            })
            return "$input.${url(sig)}~$disclosure~"
        }

        // Finding 3: Leaf with noncritical id-kp-serverAuth (1.3.6.1.5.5.7.3.1) EKU MUST be rejected.
        val rootKey = TestX509.p256()
        val rootName = TestX509.name("EHIC EKU Test Root")
        val root = TestX509.issue(rootName, rootName, rootKey.public, rootKey.private, 1, validFrom, validUntil, ca = true)
        val leafKey = TestX509.p256()
        val tlsServerAuthLeaf = TestX509.issue(
            TestX509.name("TLS Server Leaf"), rootName, leafKey.public, rootKey.private, 2, validFrom, validUntil,
            ca = false, ekus = listOf("1.3.6.1.5.5.7.3.1"), sanDnsNames = listOf("attest.bg-open-wallet.test"),
        )
        val tlsRefusal = runCatching {
            HolderSdJwtVerifier.verify(signEhic(tlsServerAuthLeaf, leafKey.private), EHIC, issuer, deviceKey, listOf(root), NOW)
        }.exceptionOrNull() as? LiveRefusal
        assertEquals(LiveIssue.REQUEST_REFUSED, tlsRefusal?.issue)

        // Control: Leaf with document-signer EKU (1.0.18013.5.1.2) or absent EKU succeeds.
        for (ekus in listOf(null, listOf(MdocIssuerSignedVerifier.DS_EKU_OID), listOf("2.5.29.37.0"))) {
            val goodLeaf = TestX509.issue(
                TestX509.name("Good EHIC Leaf"), rootName, leafKey.public, rootKey.private, 3, validFrom, validUntil,
                ca = false, ekus = ekus, sanDnsNames = listOf("attest.bg-open-wallet.test"),
            )
            assertEquals(
                setOf("issuing_country"),
                HolderSdJwtVerifier.verify(signEhic(goodLeaf, leafKey.private), EHIC, issuer, deviceKey, listOf(root), NOW).claims,
            )
        }

        // Finding 4: Configured root with pathLenConstraint=0 MUST reject a chain containing 1 intermediate CA.
        val rootPathLen0 = TestX509.issue(
            rootName, rootName, rootKey.public, rootKey.private, 10, validFrom, validUntil, ca = true, pathLen = 0,
        )
        val rootPathLen1 = TestX509.issue(
            rootName, rootName, rootKey.public, rootKey.private, 11, validFrom, validUntil, ca = true, pathLen = 1,
        )
        val intKey = TestX509.p256()
        val intName = TestX509.name("EHIC Intermediate CA")
        val intermediate = TestX509.issue(
            intName, rootName, intKey.public, rootKey.private, 12, validFrom, validUntil, ca = true, pathLen = 0,
        )
        val chainedLeaf = TestX509.issue(
            TestX509.name("Chained EHIC Leaf"), intName, leafKey.public, intKey.private, 13, validFrom, validUntil,
            ca = false, ekus = null, sanDnsNames = listOf("attest.bg-open-wallet.test"),
        )
        val chainedSdJwt = signEhic(chainedLeaf, leafKey.private, listOf(intermediate))
        val pathLenRefusal = runCatching {
            HolderSdJwtVerifier.verify(chainedSdJwt, EHIC, issuer, deviceKey, listOf(rootPathLen0), NOW)
        }.exceptionOrNull() as? LiveRefusal
        assertEquals(LiveIssue.REQUEST_REFUSED, pathLenRefusal?.issue)
        assertEquals(
            setOf("issuing_country"),
            HolderSdJwtVerifier.verify(chainedSdJwt, EHIC, issuer, deviceKey, listOf(rootPathLen1), NOW).claims,
        )
    }

    @Test
    fun renewedPidPrefersNewerDurablePoolMetadataOverStaleSummaryAfterRestart() = runBlocking {
        // Finding 10: Batch 1 summary persisted (expires T+3600), Batch 2 admitted (expires T+86400)
        // while summary write fails, all instances consumed, clock advances past Batch 1 expiry (T+7200),
        // process restarts -> UI reports EXHAUSTED (not EXPIRED).
        Services().use { services ->
            services.pidValidFrom = NOW.minusSeconds(60)
            services.pidValidUntil = NOW.plusSeconds(3_600)
            val wallet = Wallet(services)
            wallet.signingHistory = wallet.signingHistory.copy(
                rows = wallet.signingHistory.rows.map { row ->
                    if (row.logicalKeyId == PidSigningHistory.MDOC) row.copy(signingNotBefore = services.pidValidFrom) else row
                },
                plannedTeardown = services.pidValidUntil,
            )
            assertEquals(1, wallet.reopenGateway().issuePidBatch(1))
            assertNotNull("batch 1 summary must be persisted", wallet.sealed)
            wallet.pool.consumeNextForPresentation(NOW).close()

            services.activationLineage = PidActivationLineage(PidActivationLineage.Kind.ORDINARY_REISSUANCE,
                wallet.pool.snapshot().activatedPairs.single().issuanceId)
            // Renew with Batch 2 (longer expiry), but summary write fails while pool persists durably.
            wallet.clock.current = NOW.plusSeconds(1_800)
            services.pidValidFrom = NOW.plusSeconds(1_740)
            services.pidValidUntil = NOW.plusSeconds(86_400)
            wallet.signingHistory = wallet.signingHistory.copy(
                rows = wallet.signingHistory.rows.map { row ->
                    if (row.logicalKeyId == PidSigningHistory.MDOC) row.copy(signingNotBefore = services.pidValidFrom) else row
                },
                plannedTeardown = services.pidValidUntil,
            )
            assertEquals(1, wallet.reopenGateway().issuePidBatch(1))
            wallet.pool.consumeNextForPresentation(wallet.clock.instant()).close()
            assertEquals(0, wallet.pool.availableCountAt(wallet.clock.instant()))

            // Advance past Batch 1's expiry (T+3600) while still before Batch 2's expiry (T+86400).
            val afterBatch1Expiry = NOW.plusSeconds(7_200)
            wallet.clock.current = afterBatch1Expiry

            // Simulate full process restart: reopen pool and vault from encrypted storage.
            val reopenedPool = PidBatchPool(
                lowWaterMark = 0,
                store = EncryptedPidBatchPoolStore(
                    EncryptedWalletStorage({ wallet.poolSealed?.copyOf() }, { wallet.poolSealed = it.copyOf() }, wallet.cipher),
                ),
            )
            val reopenedVault = EncryptedLiveCredentialVault(
                EncryptedWalletStorage({ wallet.sealed?.copyOf() }, { wallet.sealed = it.copyOf() }, wallet.cipher),
                admitPid = { 0 },
                pidRemaining = { at -> reopenedPool.availableCountAt(at) },
                pidRoots = { listOf(services.pki.iaca) },
                eaaRoots = { listOf(services.pki.iaca) },
                pidValidUntil = { reopenedPool.latestValidUntil },
                pidIssuerFallback = { "" },
                clock = FixedClock(afterBatch1Expiry),
                pidLastMetadata = { reopenedPool.lastAdmittedMetadata },
            )
            val restartedPid = reopenedVault.credentials().single()
            assertEquals(CredentialKind.PID, restartedPid.kind)
            assertEquals(0, restartedPid.remainingCount)
            assertEquals(1, restartedPid.batchCount)
            assertEquals(NOW.plusSeconds(86_400).epochSecond, restartedPid.validUntil)
            assertEquals(
                "must report EXHAUSTED from newer durable pool metadata, not EXPIRED from stale summary",
                CredentialCardStatus.EXHAUSTED,
                credentialCardStatus(restartedPid, afterBatch1Expiry.epochSecond),
            )
        }
    }

    @Test
    fun ageMdocRequiresThirtyTwoByteSaltAndDigestZero() {
        val pki = MdocTestPki.create(NOW)
        val holder = TestX509.p256().public as ECPublicKey
        val doc = MdocIssuerSignedVerifier.AGE_DOC_TYPE
        for ((salt, digestId) in listOf(16 to 0, 32 to 1)) {
            val encoded = MdocTestIssuer.issuerSigned(pki, doc, doc, listOf("age_over_18" to MdocTestIssuer.TRUE),
                holder, NOW.minusSeconds(5), NOW.plusSeconds(60), saltBytes = salt, firstDigestId = digestId)
            assertThrows(IllegalArgumentException::class.java) {
                MdocIssuerSignedVerifier.verify(encoded, listOf(pki.iaca), holder, setOf(doc), NOW)
            }
        }
    }

    @Test
    fun pidMdocRejectsUnassignedCountryCodesAndInvalidJpegBytes() {
        val pki = MdocTestPki.create(NOW)
        val holder = TestX509.p256().public as ECPublicKey
        val doc = MdocIssuerSignedVerifier.PID_DOC_TYPE
        for ((field, invalid) in listOf(
            "issuing_country" to CborEncoding.text("ZZ"),
            "nationality" to CborEncoding.array(CborEncoding.text("QQ")),
            "portrait" to CborEncoding.bytes(byteArrayOf(1)),
            "portrait" to CborEncoding.bytes(byteArrayOf(-1, -40, 0, -1, -39)),
        )) {
            val fields = MdocTestIssuer.pidElements().filterNot { it.first == field } + (field to invalid)
            val encoded = MdocTestIssuer.issuerSigned(pki, doc, doc, fields, holder, NOW.minusSeconds(5), NOW.plusSeconds(60))
            assertThrows(IllegalArgumentException::class.java) {
                MdocIssuerSignedVerifier.verify(encoded, listOf(pki.iaca), holder, setOf(doc), NOW)
            }
        }
    }

    @Test
    fun mdocVerifierRejectsBareMsoMapMissingSignedAndMismatchedSigned() {
        // Finding 11: enforce Tag-24 wrapped MSO and validityInfo.signed == validFrom.
        val pki = MdocTestPki.create(NOW, dsEku = true, name = "MSO Strict IACA")
        val deviceKey = TestX509.p256().public as ECPublicKey
        val itemInner = CborEncoding.map(
            CborEncoding.text("digestID") to CborEncoding.integer(0L),
            CborEncoding.text("random") to CborEncoding.bytes(ByteArray(32) { (it + 1).toByte() }),
            CborEncoding.text("elementIdentifier") to CborEncoding.text("age_over_18"),
            CborEncoding.text("elementValue") to MdocTestIssuer.TRUE,
        )
        val itemTag24 = byteArrayOf(0xD8.toByte(), 0x18) + CborEncoding.bytes(itemInner)
        val itemDigest = MessageDigest.getInstance("SHA-256").digest(itemTag24)
        val deviceCoseKey = CborEncoding.map(
            CborEncoding.integer(1L) to CborEncoding.integer(2L),
            CborEncoding.integer(-1L) to CborEncoding.integer(1L),
            CborEncoding.integer(-2L) to CborEncoding.bytes(LiveCredentialProofs.fixed32(deviceKey.w.affineX)),
            CborEncoding.integer(-3L) to CborEncoding.bytes(LiveCredentialProofs.fixed32(deviceKey.w.affineY)),
        )
        fun tdate(instant: Instant) = byteArrayOf(0xC0.toByte()) + CborEncoding.text(instant.toString())
        fun buildIssuerSigned(msoBytes: ByteArray, wrapTag24: Boolean): ByteArray {
            val payload = if (wrapTag24) byteArrayOf(0xD8.toByte(), 0x18) + CborEncoding.bytes(msoBytes) else msoBytes
            val protectedHeader = CborEncoding.map(CborEncoding.integer(1L) to CborEncoding.integer(-7L))
            val sigStruct = CborEncoding.array(
                CborEncoding.text("Signature1"),
                CborEncoding.bytes(protectedHeader),
                CborEncoding.bytes(ByteArray(0)),
                CborEncoding.bytes(payload),
            )
            val sig = TestX509.derToP1363(Signature.getInstance("SHA256withECDSA").run {
                initSign(pki.dsKey.private)
                update(sigStruct)
                sign()
            })
            val issuerAuth = CborEncoding.array(
                CborEncoding.bytes(protectedHeader),
                CborEncoding.map(CborEncoding.integer(33L) to CborEncoding.bytes(pki.ds.encoded)),
                CborEncoding.bytes(payload),
                CborEncoding.bytes(sig),
            )
            return CborEncoding.map(
                CborEncoding.text("nameSpaces") to CborEncoding.map(
                    CborEncoding.text(MdocIssuerSignedVerifier.AGE_DOC_TYPE) to CborEncoding.array(itemTag24),
                ),
                CborEncoding.text("issuerAuth") to issuerAuth,
            )
        }
        fun msoWithValidity(validityMap: ByteArray) = CborEncoding.map(
            CborEncoding.text("version") to CborEncoding.text("1.0"),
            CborEncoding.text("digestAlgorithm") to CborEncoding.text("SHA-256"),
            CborEncoding.text("docType") to CborEncoding.text(MdocIssuerSignedVerifier.AGE_DOC_TYPE),
            CborEncoding.text("valueDigests") to CborEncoding.map(
                CborEncoding.text(MdocIssuerSignedVerifier.AGE_DOC_TYPE) to CborEncoding.map(
                    CborEncoding.integer(0L) to CborEncoding.bytes(itemDigest),
                ),
            ),
            CborEncoding.text("deviceKeyInfo") to CborEncoding.map(CborEncoding.text("deviceKey") to deviceCoseKey),
            CborEncoding.text("validityInfo") to validityMap,
        )

        val validFrom = NOW.minusSeconds(60)
        val validUntil = NOW.plusSeconds(3_600)
        val validMso = msoWithValidity(
            CborEncoding.map(
                CborEncoding.text("signed") to tdate(validFrom),
                CborEncoding.text("validFrom") to tdate(validFrom),
                CborEncoding.text("validUntil") to tdate(validUntil),
            ),
        )
        // Control: Tag-24 wrapped MSO with signed == validFrom succeeds.
        assertEquals(
            MdocIssuerSignedVerifier.AGE_DOC_TYPE,
            MdocIssuerSignedVerifier.verify(
                buildIssuerSigned(validMso, wrapTag24 = true), listOf(pki.iaca), deviceKey,
                setOf(MdocIssuerSignedVerifier.AGE_DOC_TYPE), NOW,
            ).docType,
        )
        // Bare MSO map (no Tag 24) MUST be rejected.
        assertThrows(IllegalArgumentException::class.java) {
            MdocIssuerSignedVerifier.verify(
                buildIssuerSigned(validMso, wrapTag24 = false), listOf(pki.iaca), deviceKey,
                setOf(MdocIssuerSignedVerifier.AGE_DOC_TYPE), NOW,
            )
        }
        // Missing validityInfo.signed MUST be rejected.
        val missingSignedMso = msoWithValidity(
            CborEncoding.map(
                CborEncoding.text("validFrom") to tdate(validFrom),
                CborEncoding.text("validUntil") to tdate(validUntil),
            ),
        )
        assertThrows(IllegalArgumentException::class.java) {
            MdocIssuerSignedVerifier.verify(
                buildIssuerSigned(missingSignedMso, wrapTag24 = true), listOf(pki.iaca), deviceKey,
                setOf(MdocIssuerSignedVerifier.AGE_DOC_TYPE), NOW,
            )
        }
        // validityInfo.signed != validFrom MUST be rejected.
        val mismatchedSignedMso = msoWithValidity(
            CborEncoding.map(
                CborEncoding.text("signed") to tdate(validFrom.plusSeconds(10)),
                CborEncoding.text("validFrom") to tdate(validFrom),
                CborEncoding.text("validUntil") to tdate(validUntil),
            ),
        )
        assertThrows(IllegalArgumentException::class.java) {
            MdocIssuerSignedVerifier.verify(
                buildIssuerSigned(mismatchedSignedMso, wrapTag24 = true), listOf(pki.iaca), deviceKey,
                setOf(MdocIssuerSignedVerifier.AGE_DOC_TYPE), NOW,
            )
        }
    }

    @Test
    fun ehicRejectsNestedSdAlgDirectlyAndInsideDisclosures() {
        // Finding 16 (RFC 9901 §4.1.1): _sd_alg is prohibited inside any nested object.
        val pki = MdocTestPki.create(NOW, dsEku = false, sanDnsNames = listOf("attest.bg-open-wallet.test"))
        val deviceKey = TestX509.p256().public as ECPublicKey
        val issuer = "https://attest.bg-open-wallet.test"
        fun signCustom(payload: Map<String, Any>, disclosures: List<String>): String {
            val header = json(mapOf("alg" to "ES256", "typ" to "dc+sd-jwt", "x5c" to listOf(Base64.getEncoder().encodeToString(pki.ds.encoded))))
            val input = "${url(header)}.${url(json(payload))}"
            val sig = TestX509.derToP1363(Signature.getInstance("SHA256withECDSA").run {
                initSign(pki.dsKey.private)
                update(input.toByteArray(Charsets.US_ASCII))
                sign()
            })
            return if (disclosures.isEmpty()) "$input.${url(sig)}~" else "$input.${url(sig)}~${disclosures.joinToString("~")}~"
        }

        // Case A: Direct nested object containing _sd_alg.
        val directNested = signCustom(
            mapOf(
                "iss" to issuer, "vct" to EHIC, "_sd_alg" to "sha-256",
                "iat" to NOW.minusSeconds(60).epochSecond, "exp" to NOW.plusSeconds(3_600).epochSecond,
                "cnf" to mapOf("jwk" to LiveCredentialProofs.jwk(deviceKey)),
                "status" to mapOf("status_list" to mapOf("idx" to 1, "uri" to EHIC_STATUS)),
                "institution" to mapOf("_sd_alg" to "sha-256", "name" to "NHIF"),
            ),
            emptyList(),
        )
        assertEquals(
            LiveIssue.REQUEST_REFUSED,
            (runCatching { HolderSdJwtVerifier.verify(directNested, EHIC, issuer, deviceKey, listOf(pki.iaca), NOW) }.exceptionOrNull() as? LiveRefusal)?.issue,
        )

        // Case B: Nested object introduced via a disclosure containing _sd_alg.
        val nestedDisclosure = url(json(listOf("salt-nested-1", "institution", mapOf("_sd_alg" to "sha-256", "name" to "NHIF"))))
        val nestedDigest = url(MessageDigest.getInstance("SHA-256").digest(nestedDisclosure.toByteArray(Charsets.US_ASCII)))
        val disclosedNested = signCustom(
            mapOf(
                "iss" to issuer, "vct" to EHIC, "_sd_alg" to "sha-256", "_sd" to listOf(nestedDigest),
                "iat" to NOW.minusSeconds(60).epochSecond, "exp" to NOW.plusSeconds(3_600).epochSecond,
                "cnf" to mapOf("jwk" to LiveCredentialProofs.jwk(deviceKey)),
                "status" to mapOf("status_list" to mapOf("idx" to 1, "uri" to EHIC_STATUS)),
            ),
            listOf(nestedDisclosure),
        )
        assertEquals(
            LiveIssue.REQUEST_REFUSED,
            (runCatching { HolderSdJwtVerifier.verify(disclosedNested, EHIC, issuer, deviceKey, listOf(pki.iaca), NOW) }.exceptionOrNull() as? LiveRefusal)?.issue,
        )
    }

    @Test
    fun round22Finding9And12_poaOffsetDueEpochGuardAndTeardownThreshold() = runBlocking {
        Services().use { services ->
            val wallet = Wallet(services, productionAuthorizer = true)
            val auth = requireNotNull(wallet.liveAuthorization)
            wallet.gateway.acceptProviderSessionHandoff(SESSION_HANDLE, services.providerBearer)
            wallet.gateway.completeCredentialAuthorization(services.browse(wallet.gateway.beginCredentialAuthorization(CredentialKind.PID)))
            val issuance = requireNotNull(auth.pidIssuanceTransactionId())
            wallet.gateway.issuePidBatch()
            val family = requireNotNull(auth.replenishmentGrant(RUN, issuance))
            val dpop = wallet.keys.publicKey(family.keyAlias) as ECPublicKey
            val sizes = java.util.concurrent.CopyOnWriteArrayList<Pair<Int, Int>>()
            val lane = services.poaLane(dpop, sizes)

            // Finding #12: remaining time before planned teardown < 150s fails closed before any leg executes.
            val tightTrust = object : bg.openwallet.wallet.net.PoaIssuerTrust {
                override val plannedTeardown: Instant = NOW.plusSeconds(140)
                override fun verify(issuerSigned: ByteArray, target: PublicKey, run: String, now: Instant) =
                    MdocIssuerSignedVerifier.verify(issuerSigned, listOf(services.pki.iaca), target, setOf(MdocIssuerSignedVerifier.AGE_DOC_TYPE), now)
            }
            val refusal = runCatching {
                bg.openwallet.wallet.net.issueLiveProofOfAge(
                    lane = lane, authorization = auth, keys = wallet.keys, vault = wallet.vault, persisted = family,
                    pidIssuer = URI(services.pidIssuer), statusOrigin = URI("https://status.example"),
                    clock = wallet.clock, trust = tightTrust,
                )
            }.exceptionOrNull() as? LiveRefusal
            assertEquals(LiveIssue.REQUEST_REFUSED, refusal?.issue)
            assertTrue("No network leg may run when remaining time < 150s", sizes.isEmpty())

            // Finding #9: initial PoA persists daily UTC offset in 0..86399, and an immediate repeat before due daily offset is refused.
            val gw = wallet.reopenGateway(lane)
            assertEquals(30, gw.issueProofOfAge().epoch.issuedCredentialCount)
            val offset = auth.poaFlow(family)["daily_offset_seconds"]?.toLongOrNull()
            assertTrue("Daily UTC offset must be persisted in 0..86399", offset != null && offset in 0L..86_399L)
            val repeat = runCatching { gw.issueProofOfAge() }.exceptionOrNull() as? LiveRefusal
            assertEquals(LiveIssue.REQUEST_REFUSED, repeat?.issue)
        }
    }

    @Test
    fun round22Finding10_ambiguousWiaKaRetryKeepsKeysProcessIdAndExact64KiBBody() = runBlocking {
        Services().use { services ->
            val wallet = Wallet(services, productionAuthorizer = true)
            val auth = requireNotNull(wallet.liveAuthorization)
            wallet.gateway.acceptProviderSessionHandoff(SESSION_HANDLE, services.providerBearer)
            wallet.gateway.completeCredentialAuthorization(services.browse(wallet.gateway.beginCredentialAuthorization(CredentialKind.PID)))
            val issuance = requireNotNull(auth.pidIssuanceTransactionId())
            wallet.gateway.issuePidBatch()
            val family = requireNotNull(auth.replenishmentGrant(RUN, issuance))
            val dpop = wallet.keys.publicKey(family.keyAlias) as ECPublicKey
            val delegate = services.poaLane(dpop, mutableListOf())
            val seenProcessIds = mutableListOf<String>()
            val seenBodies = mutableListOf<ByteArray>()
            var preparedHolders: List<LiveHolderKey> = emptyList()
            val lane = object : bg.openwallet.wallet.net.LiveProofOfAgeTransport by delegate {
                override suspend fun prepareAttestBody(runId: String, nonce: String, processId: String, holders: List<LiveHolderKey>): ByteArray {
                    preparedHolders = holders
                    return json(mapOf("process_id" to processId, "nonce" to nonce, "count" to holders.size))
                }

                override suspend fun sendAttest(runId: String, processId: String, paddedBody: ByteArray): Pair<bg.openwallet.wallet.net.LiveClientAttestation, String> {
                    seenProcessIds += processId
                    seenBodies += paddedBody.copyOf()
                    if (seenBodies.size == 1) throw java.io.IOException("Ambiguous WIA/KA timeout")
                    val nonce = auth.poaFlow(family).getValue("nonce")
                    return delegate.attest(runId, nonce, preparedHolders)
                }
            }
            assertTrue(runCatching { wallet.reopenGateway(lane).issueProofOfAge() }.exceptionOrNull() is java.io.IOException)
            val flowAfterFailure = auth.poaFlow(family)
            val persistedAliases = flowAfterFailure.getValue("aliases").split(',')
            assertEquals(30, persistedAliases.size)
            assertEquals(seenProcessIds.single(), flowAfterFailure["wia_process_id"])
            assertEquals(65_536, seenBodies.single().size)

            // Advance 1 minute slot and retry: exact same 30 keys, processId, and 65,536-byte padded body MUST be replayed.
            wallet.clock.current = Instant.ofEpochSecond((wallet.clock.instant().epochSecond / 60 + 1) * 60)
            assertEquals(30, wallet.reopenGateway(lane).issueProofOfAge().epoch.issuedCredentialCount)
            assertEquals(2, seenProcessIds.size)
            assertEquals(seenProcessIds[0], seenProcessIds[1])
            assertArrayEquals(seenBodies[0], seenBodies[1])
        }
    }

    @Test
    fun round22Finding11_paddedInvalidNonceTriggersSingleBoundedRestartAndExpiredAttemptPurgesKeys() = runBlocking {
        Services().use { services ->
            val wallet = Wallet(services, productionAuthorizer = true)
            val auth = requireNotNull(wallet.liveAuthorization)
            wallet.gateway.acceptProviderSessionHandoff(SESSION_HANDLE, services.providerBearer)
            wallet.gateway.completeCredentialAuthorization(services.browse(wallet.gateway.beginCredentialAuthorization(CredentialKind.PID)))
            val issuance = requireNotNull(auth.pidIssuanceTransactionId())
            wallet.gateway.issuePidBatch()
            val family = requireNotNull(auth.replenishmentGrant(RUN, issuance))
            val dpop = wallet.keys.publicKey(family.keyAlias) as ECPublicKey
            val delegate = services.poaLane(dpop, mutableListOf())
            var credentialCalls = 0
            var tokenCalls = 0
            val paddedInvalidNonce = bg.openwallet.wallet.net.padded(
                json(mapOf("error" to "invalid_nonce")),
                1_048_576,
            )
            val restartOnceLane = object : bg.openwallet.wallet.net.LiveProofOfAgeTransport by delegate {
                override suspend fun exchange(destination: URI, headers: Map<String, String>, paddedBody: ByteArray, responseSize: Int): bg.openwallet.wallet.net.PoaCoverResponse {
                    if (destination.path.endsWith("/token")) {
                        tokenCalls += 1
                        if (tokenCalls == 2) {
                            val rotatedSecond = bg.openwallet.wallet.net.padded(
                                json(
                                    mapOf(
                                        "access_token" to "e30.e30.c2ln",
                                        "refresh_token" to url(ByteArray(32) { 5 }),
                                        "token_type" to "DPoP",
                                        "scope" to "proof_of_age_replenishment",
                                        "expires_in" to 900,
                                    ),
                                ),
                                32_768,
                            )
                            return bg.openwallet.wallet.net.PoaCoverResponse(200, "application/json", "bgow-pad-v1", rotatedSecond)
                        }
                    }
                    if (destination.path.endsWith("/credential")) {
                        credentialCalls += 1
                        if (credentialCalls == 1) {
                            return bg.openwallet.wallet.net.PoaCoverResponse(400, "application/json", "bgow-pad-v1", paddedInvalidNonce)
                        }
                    }
                    return delegate.exchange(destination, headers, paddedBody, responseSize)
                }
            }
            assertEquals(30, wallet.reopenGateway(restartOnceLane).issueProofOfAge().epoch.issuedCredentialCount)
            assertEquals("Single bounded 5-leg restart must succeed on second /credential attempt", 2, credentialCalls)
            assertEquals("Single bounded 5-leg restart must re-run /token with rotated refresh token", 2, tokenCalls)

            // Expired batch attempt cleanup: stage a stale batch attempt with expired proof_exp and verify it purges keys instead of wedging.
            val staleAliases = List(30) { i -> "bgow.poa.attested.stale$i".also { wallet.keys.generate(it) } }
            val currentFamily = requireNotNull(auth.replenishmentGrant(RUN, issuance))
            auth.savePoaFlow(
                currentFamily,
                mapOf(
                    "epoch" to "stale-epoch",
                    "nonce" to url(ByteArray(32) { 9 }),
                    "aliases" to staleAliases.joinToString(","),
                    "wia" to "e30.e30.d2lh",
                    "ka" to "ka.stale.30",
                    "access" to "e30.e30.c2ln",
                    "access_exp" to NOW.plusSeconds(900).toString(),
                    "grant" to "e30.e30.Z3JhbnQ",
                    "proof_exp" to NOW.minusSeconds(60).toString(),
                    "batch_request" to Base64.getEncoder().encodeToString(ByteArray(65_536)),
                ),
            )
            // After purge, the stale keys are destroyed and request refuses cleanly rather than wedging permanently.
            val expiredRefusal = runCatching { wallet.reopenGateway(delegate).issueProofOfAge() }.exceptionOrNull() as? LiveRefusal
            assertEquals(LiveIssue.REQUEST_REFUSED, expiredRefusal?.issue)
            assertTrue("Expired batch target keys must be destroyed", staleAliases.all { wallet.keys.publicKey(it) == null })
            assertNull("Expired in-flight epoch must be cleared", auth.poaFlow(currentFamily)["epoch"])
        }
    }

    @Test
    fun round22Finding13_ordinaryPidReissuanceSupersedesPredecessorPoaAndAllowsFreshBootstrap() = runBlocking {
        Services().use { services ->
            val wallet = Wallet(services, productionAuthorizer = true)
            val oauth = PidOAuthJournal(wallet.oauthStorage)
            val predecessor = url(ByteArray(16) { 88 })
            val oldOrdinary = "predecessor-ord-r22"
            val oldFamily = "predecessor-fam-r22"
            wallet.keys.generate(oldOrdinary)
            wallet.keys.generate(oldFamily)
            val oldKeys = bg.openwallet.wallet.net.PidOAuthKeys(oldOrdinary, oldFamily, RUN)
            oauth.stage(oldKeys)
            oauth.promote(oldKeys, bg.openwallet.wallet.net.PidReplenishmentGrant(RUN, predecessor, url(ByteArray(32) { 7 }), oldFamily), wallet.keys::destroy)
            val priorPid = SingleUsePidInstance(predecessor, "prior-pid-key-r22", 3, byteArrayOf(1), NOW.plusSeconds(600))
            val priorPair = bg.openwallet.wallet.PidPairBinding(
                predecessor, "a".repeat(64), "b".repeat(64), priorPid.instanceId, priorPid.keyAlias,
                LivePidPairActivation.sha256Hex(priorPid.encodedCredential), "prior-sd-jwt-r22", "prior-sd-key-r22",
            )
            wallet.pool.addBatch(listOf(priorPid), issuer = services.pidIssuer, issuedAt = NOW, verifiedPair = priorPair)
            val docKey = TestX509.p256().public as ECPublicKey
            val docType = MdocIssuerSignedVerifier.AGE_DOC_TYPE
            val predecessorPoa = List(30) { idx ->
                val alias = "pred-poa-key-$idx".also { wallet.keys.generate(it) }
                SingleUsePidInstance(
                    "pred-poa-$idx", alias, idx,
                    MdocTestIssuer.issuerSigned(services.pki, docType, docType, listOf("age_over_18" to MdocTestIssuer.TRUE),
                        docKey, NOW.minusSeconds(30), NOW.plusSeconds(600)),
                    NOW.plusSeconds(600),
                )
            }
            wallet.pool.addBatch(predecessorPoa, agePack = true, epochId = "pred-epoch-0")
            assertEquals(30, wallet.pool.availableCountAt(NOW, docType))

            // Ordinary PID reissuance activates a successor lineage and cleans up predecessor PoA family.
            services.activationLineage = PidActivationLineage(PidActivationLineage.Kind.ORDINARY_REISSUANCE, predecessor)
            wallet.gateway.acceptProviderSessionHandoff(SESSION_HANDLE, services.providerBearer)
            wallet.gateway.completeCredentialAuthorization(services.browse(wallet.gateway.beginCredentialAuthorization(CredentialKind.PID)))
            val auth = requireNotNull(wallet.liveAuthorization)
            val successor = requireNotNull(auth.pidIssuanceTransactionId())
            wallet.gateway.issuePidBatch()
            assertNull(auth.replenishmentGrant(RUN, predecessor))
            val succFamily = requireNotNull(auth.replenishmentGrant(RUN, successor))
            val succLane = services.poaLane(wallet.keys.publicKey(succFamily.keyAlias) as ECPublicKey, mutableListOf())
            assertEquals(30, wallet.reopenGateway(succLane).issueProofOfAge().epoch.issuedCredentialCount)
            assertEquals(30, wallet.pool.availableCountAt(NOW, docType))
        }
    }

    @Test
    fun round22Finding14And16_livePoaCrlRefreshMonotonicityAndStrictRetirementReceipt() {
        val docPki = MdocTestPki.create(NOW, name = "PoA Doc IACA")
        val statusKey = TestX509.p256()
        val trustOrigin = URI("https://trust.example.test")
        val statusOrigin = URI("https://status.example.test")
        val teardown = NOW.plusSeconds(86_400 * 7L)
        val point = "https://trust.example.test/mdoc/eu.europa.ec.av.1/crl/$RUN.crl"
        fun poaCrl(from: Instant, until: Instant, number: Long): ByteArray {
            val alg = TestX509.seq(TestX509.oid("1.2.840.10045.4.3.2"))
            val idpExt = TestX509.ext(
                "2.5.29.28",
                true,
                TestX509.seq(TestX509.tlv(0xA0, TestX509.tlv(0xA0, TestX509.tlv(0x86, point.toByteArray(Charsets.US_ASCII))))),
            )
            val numExt = TestX509.ext("2.5.29.20", false, TestX509.int(BigInteger.valueOf(number)))
            val tbs = TestX509.seq(
                TestX509.int(BigInteger.ONE),
                alg,
                docPki.iaca.subjectX500Principal.encoded,
                TestX509.utc(from),
                TestX509.utc(until),
                TestX509.tlv(0xA0, TestX509.seq(idpExt, numExt)),
            )
            val sig = Signature.getInstance("SHA256withECDSA").run {
                initSign(docPki.iacaKey.private)
                update(tbs)
                sign()
            }
            return TestX509.seq(tbs, alg, TestX509.bits(sig))
        }
        val expiredCrl = poaCrl(NOW.minusSeconds(7_200), NOW.minusSeconds(60), 1L)
        val freshCrl = poaCrl(NOW.minusSeconds(60), NOW.plusSeconds(3_600), 2L)
        val forkedCrl = poaCrl(NOW.minusSeconds(30), NOW.plusSeconds(3_600), 2L)
        val rollbackCrl = poaCrl(NOW.minusSeconds(60), NOW.plusSeconds(3_600), 1L)

        val rootB64 = Base64.getEncoder().encodeToString(docPki.iaca.encoded)
        val statusKid = PidSigningHistory.POA_STATUS + "." + url(MessageDigest.getInstance("SHA-256").digest(statusKey.public.encoded))
        val historyB64 = Base64.getEncoder().encodeToString(
            json(
                mapOf(
                    "run_id" to RUN,
                    "key_history" to listOf(
                        mapOf(
                            "logical_key_id" to PidSigningHistory.POA_MDOC,
                            "key_version_id" to PidSigningHistory.POA_MDOC + "." + url(MessageDigest.getInstance("SHA-256").digest(docPki.ds.publicKey.encoded)),
                            "certificate_der_sha256" to LivePidPairActivation.sha256Hex(docPki.ds.encoded),
                            "spki_sha256" to LivePidPairActivation.sha256Hex(docPki.ds.publicKey.encoded),
                            "state" to "CURRENT",
                            "signing_not_before" to NOW.minusSeconds(3_600).toString(),
                            "signing_not_after" to NOW.plusSeconds(86_400 * 30L).toString(),
                        ),
                        mapOf(
                            "logical_key_id" to PidSigningHistory.POA_STATUS,
                            "key_version_id" to statusKid,
                            "certificate_der_sha256" to "",
                            "spki_sha256" to LivePidPairActivation.sha256Hex(statusKey.public.encoded),
                            "state" to "CURRENT",
                            "signing_not_before" to NOW.minusSeconds(3_600).toString(),
                            "signing_not_after" to NOW.plusSeconds(86_400 * 30L).toString(),
                        ),
                    ),
                ),
            ),
        )
        var savedCrl: ByteArray? = null
        val store = object : bg.openwallet.wallet.net.PoaCrlStore {
            override fun load(): ByteArray? = savedCrl
            override fun save(crlDer: ByteArray) { savedCrl = crlDer.copyOf() }
        }
        val trust = requireNotNull(
            bg.openwallet.wallet.net.PoaIssuerTrust.fromRelease(
                roots = rootB64,
                history = historyB64,
                crl = Base64.getEncoder().encodeToString(expiredCrl),
                trustOrigin = trustOrigin,
                statusSpki = Base64.getEncoder().encodeToString(statusKey.public.encoded),
                plannedTeardown = teardown,
                crlStore = store,
            ),
        )
        // Finding #14: expired release CRL detected -> live refresh with higher CRLNumber recovers & persists; rollback/fork rejected!
        assertTrue(trust.isCrlExpired(NOW))
        assertEquals(URI(point), trust.crlEndpoint(RUN))
        trust.updateDocumentSignerCrl(freshCrl, RUN, NOW)
        assertFalse(trust.isCrlExpired(NOW))
        assertArrayEquals(freshCrl, savedCrl)
        assertTrue(runCatching { trust.updateDocumentSignerCrl(rollbackCrl, RUN, NOW) }.isFailure)
        assertTrue(runCatching { trust.updateDocumentSignerCrl(forkedCrl, RUN, NOW) }.isFailure)

        // Finding #16: strict retirement receipt verification (jti, successor_batch_association_id, exp == plannedTeardown).
        val familyKey = TestX509.p256().public as ECPublicKey
        val refs = List(30) { idx -> mapOf("uri" to "https://status.example.test/poa/v1/$RUN/list-1", "idx" to idx.toLong()) }
        val jkt = LiveWalletCredentialAuthorization.thumbprint(familyKey)
        fun signReceipt(claims: Map<String, Any>): String {
            val h = url(json(mapOf("alg" to "ES256", "kid" to statusKid, "typ" to "application/vnd.bg-open-wallet.proof-of-age-generation-retirement-authorization+jwt")))
            val p = url(json(claims))
            val sig = LiveCredentialProofs.derToP1363(
                Signature.getInstance("SHA256withECDSA").run {
                    initSign(statusKey.private)
                    update("$h.$p".toByteArray(Charsets.US_ASCII))
                    sign()
                },
            )
            return "$h.$p.${url(sig)}"
        }
        val baseClaims = linkedMapOf<String, Any>(
            "iss" to statusOrigin.toASCIIString(),
            "aud" to "SVC-STATUS",
            "iat" to NOW.epochSecond,
            "exp" to teardown.epochSecond,
            "jti" to url(ByteArray(16) { 5 }),
            "domain" to "BGOW_PROOF_OF_AGE_GENERATION_RETIREMENT_AUTHORIZATION_V1",
            "profile_id" to "onboarding-synthetic-v1",
            "run_id" to RUN,
            "family_dpop_jkt" to jkt,
            "successor_batch_association_id" to url(ByteArray(16) { 6 }),
            "predecessor_generation_id" to 0L,
            "successor_generation_id" to 1L,
            "ordered_30_predecessor_status_references" to refs,
            "target_status" to "INVALID",
        )
        trust.requireRetirementReceipt(signReceipt(baseClaims), RUN, 0L, refs, familyKey, statusOrigin, NOW)
        // Missing jti -> refused
        assertTrue(runCatching { trust.requireRetirementReceipt(signReceipt(baseClaims - "jti"), RUN, 0L, refs, familyKey, statusOrigin, NOW) }.isFailure)
        // Wrong exp != plannedTeardown -> refused
        assertTrue(runCatching { trust.requireRetirementReceipt(signReceipt(baseClaims + ("exp" to teardown.minusSeconds(60).epochSecond)), RUN, 0L, refs, familyKey, statusOrigin, NOW) }.isFailure)
        // Missing successor_batch_association_id -> refused
        assertTrue(runCatching { trust.requireRetirementReceipt(signReceipt(baseClaims - "successor_batch_association_id"), RUN, 0L, refs, familyKey, statusOrigin, NOW) }.isFailure)
    }

    @Test
    fun round22Finding17And18_coverHeadersOrderPragmaAndBoundedNonEnrolledReceipt() = runBlocking {
        Services().use { services ->
            val wallet = Wallet(services, productionAuthorizer = true)
            val auth = requireNotNull(wallet.liveAuthorization)
            wallet.gateway.acceptProviderSessionHandoff(SESSION_HANDLE, services.providerBearer)
            wallet.gateway.completeCredentialAuthorization(services.browse(wallet.gateway.beginCredentialAuthorization(CredentialKind.PID)))
            val issuance = requireNotNull(auth.pidIssuanceTransactionId())
            wallet.gateway.issuePidBatch()
            val family = requireNotNull(auth.replenishmentGrant(RUN, issuance))

            // Finding #17a: poaRefreshHeaders MUST emit DPoP BEFORE OAuth-Client-Attestation & OAuth-Client-Attestation-PoP.
            val dpop = wallet.keys.publicKey(family.keyAlias) as ECPublicKey
            val delegate = services.poaLane(dpop, mutableListOf())
            var observedTokenHeaderOrder: List<String>? = null
            val spyLane = object : bg.openwallet.wallet.net.LiveProofOfAgeTransport by delegate {
                override suspend fun exchange(destination: URI, headers: Map<String, String>, paddedBody: ByteArray, responseSize: Int): bg.openwallet.wallet.net.PoaCoverResponse {
                    if (destination.path.endsWith("/token")) {
                        observedTokenHeaderOrder = headers.keys.toList()
                    }
                    return delegate.exchange(destination, headers, paddedBody, responseSize)
                }
            }
            assertEquals(30, wallet.reopenGateway(spyLane).issueProofOfAge().epoch.issuedCredentialCount)
            val order = requireNotNull(observedTokenHeaderOrder)
            val dpopIdx = order.indexOf("DPoP")
            val attIdx = order.indexOf("OAuth-Client-Attestation")
            val popIdx = order.indexOf("OAuth-Client-Attestation-PoP")
            assertTrue("DPoP must precede OAuth-Client-Attestation and OAuth-Client-Attestation-PoP: $order", dpopIdx in 0 until attIdx && attIdx < popIdx)

            // Finding #17b: verifyCoverResponseHeaders requires pragma: no-cache on /token and exact order.
            val tokenOrder = listOf(":status", "content-type", "content-encoding", "content-length", "cache-control", "pragma")
            val tokenMap = mapOf(
                ":status" to "200",
                "content-type" to "application/json",
                "content-encoding" to "bgow-pad-v1",
                "content-length" to "32768",
                "cache-control" to "no-store",
                "pragma" to "no-cache",
            )
            bg.openwallet.wallet.net.PoaCoverProfile.verifyResponseHeaders("/oauth/token", 200, tokenOrder, tokenMap, 32_768)
            assertTrue(
                runCatching {
                    bg.openwallet.wallet.net.PoaCoverProfile.verifyResponseHeaders("/oauth/token", 200, tokenOrder.dropLast(1), tokenMap - "pragma", 32_768)
                }.isFailure,
            )
            assertTrue(
                runCatching {
                    bg.openwallet.wallet.net.PoaCoverProfile.verifyResponseHeaders("/oauth/token", 200, tokenOrder.reversed(), tokenMap, 32_768)
                }.isFailure,
            )

            // Finding #18: NON_ENROLLED receipt stores only SHA-256 binding digest, outcome, and bounded expiry <= min(now+24h, teardown), then prunes!
            val teardown = NOW.plusSeconds(3_600)
            val binding = "terminal-binding-bytes".toByteArray(Charsets.UTF_8)
            auth.retirePoaFamily(RUN, issuance, outcome = "NON_ENROLLED", terminalRequestBinding = binding, plannedTeardown = teardown)
            val receipts = auth.terminalNonEnrolledReceipts()
            assertEquals(1, receipts.size)
            val receipt = receipts.single()
            val row = receipt.toRow()
            assertEquals(setOf("binding_sha256", "outcome", "expires_at"), row.keys)
            assertEquals("NON_ENROLLED", receipt.outcome)
            assertEquals(LivePidPairActivation.sha256Hex(binding), receipt.bindingSha256)
            assertEquals(teardown.epochSecond.toString(), row["expires_at"])
            assertFalse("Raw PID issuance ID must not be stored in NON_ENROLLED receipt", row.values.any { it.contains(issuance) })
            // A pending receipt is a reserved row: recovering pending PID keys must not treat it as a key alias.
            val destroyed = mutableListOf<String>()
            PidOAuthJournal(wallet.oauthStorage).sweep { destroyed += it }
            assertTrue("Receipt rows must not be swept as key aliases: $destroyed", destroyed.none { it.startsWith("receipt:") })
            assertEquals(1, auth.terminalNonEnrolledReceipts().size)
            // Once clock passes expires_at, receipt is pruned.
            wallet.clock.current = teardown.plusSeconds(1)
            assertTrue(auth.terminalNonEnrolledReceipts().isEmpty())
        }
    }

    @Test
    fun round22Finding19To21_membershipLiveSnapshotRefDeletionAndAdmissionGuards() = runBlocking {
        Services().use { services ->
            val wallet = Wallet(services)
            val pki = MdocTestPki.create(NOW, name = "Membership IACA", sanDnsNames = listOf("membership.example.test"))
            val holderAlias = "bgow.membership.r22"
            val holderKey = wallet.keys.generate(holderAlias) as ECPublicKey
            val statusOrigin = URI("https://status.example.test")
            val membershipPolicy = mapOf(
                "rulebook" to "bgow-membership-v1",
                "standard_pin" to "sha256:pin",
                "disclosure_claims" to listOf("member"),
            )
            fun makeMembershipSdJwt(statusUri: String, idx: Long, exp: Instant = NOW.plusSeconds(3_600)): String {
                val disc = url(json(listOf("salt-mem", "member", true)))
                val digest = url(MessageDigest.getInstance("SHA-256").digest(disc.toByteArray(Charsets.US_ASCII)))
                val header = url(json(mapOf("alg" to "ES256", "typ" to "dc+sd-jwt", "x5c" to listOf(Base64.getEncoder().encodeToString(pki.ds.encoded)))))
                val payload = url(
                    json(
                        mapOf(
                            "iss" to "https://membership.example.test",
                            "vct" to "urn:bg-open-wallet:membership:v1",
                            "iat" to NOW.minusSeconds(60).epochSecond,
                            "nbf" to NOW.minusSeconds(60).epochSecond,
                            "exp" to exp.epochSecond,
                            "_sd_alg" to "sha-256",
                            "_sd" to listOf(digest),
                            "cnf" to mapOf("jwk" to LiveCredentialProofs.jwk(holderKey)),
                            "status" to mapOf("status_list" to mapOf("idx" to idx, "uri" to statusUri)),
                            "disclosure_policy" to mapOf(
                                "rulebook" to "bgow-membership-v1",
                                "standard_pin" to "sha256:pin",
                                "catalogue_reference" to "cat-1",
                                "claims" to listOf("member"),
                            ),
                        ),
                    ),
                )
                val sig = LiveCredentialProofs.derToP1363(
                    Signature.getInstance("SHA256withECDSA").run {
                        initSign(pki.dsKey.private)
                        update("$header.$payload".toByteArray(Charsets.US_ASCII))
                        sign()
                    },
                )
                return "$header.$payload.${url(sig)}~$disc~"
            }
            val validUri = "https://status.example.test/membership/$RUN/list-1"
            val validSdJwt = makeMembershipSdJwt(validUri, 16_383L)

            // Finding #19 & #20: installed membership appears in live LiveWalletHttpGateway.snapshot()
            // and removeCredential(MEMBERSHIP, publicRef) deletes it and destroys its hardware key!
            var memBytes: ByteArray? = null
            val memStorage = EncryptedWalletStorage({ memBytes?.copyOf() }, { memBytes = it.copyOf() }, wallet.cipher)
            val memAuth = bg.openwallet.wallet.net.LiveFullMembershipAuthorization(
                authorization = LiveWalletCredentialAuthorization(wallet.keys, null, LiveCredentialWiring.REDIRECT_URI, clock = wallet.clock),
                keys = wallet.keys,
                authorizationServer = URI("https://membership.example.test"),
                storage = memStorage,
                roots = { listOf(pki.iaca) },
                openBrowser = {},
                clock = wallet.clock,
                runId = RUN,
                statusOrigin = statusOrigin,
                plannedTeardown = NOW.plusSeconds(7_200),
            )
            val publicRef = "MEMBERSHIP-ref-r22"
            val binding = url(MessageDigest.getInstance("SHA-256").digest(json(LiveCredentialProofs.jwk(holderKey))))
            memStorage.write(
                memStorage.seal(
                    json(
                        mapOf(
                            binding to mapOf(
                                "alias" to holderAlias,
                                "credential" to validSdJwt,
                                "transaction" to publicRef,
                                "issuer" to "https://membership.example.test",
                                "valid_from" to NOW.minusSeconds(60).epochSecond.toString(),
                                "valid_until" to NOW.plusSeconds(3_600).epochSecond.toString(),
                            ),
                        ),
                    ),
                    "bg.openwallet.live-membership-credentials.v1".toByteArray(Charsets.US_ASCII),
                ),
            )
            val gatewayWithMembership = LiveWalletHttpGateway(
                services.settings(),
                services.transport,
                MemoryCatalogueCheckpoint(),
                clock = wallet.clock,
                credentialAuthorization = wallet.authorization,
                credentialKeys = wallet.keys,
                credentialVault = wallet.vault,
                activationStore = wallet.activation,
                membershipAuthorization = memAuth,
            )
            val liveCreds = gatewayWithMembership.snapshot().credentials.filter { it.kind == CredentialKind.MEMBERSHIP }
            assertEquals(1, liveCreds.size)
            assertEquals(publicRef, liveCreds.single().id)
            gatewayWithMembership.removeCredential(CredentialKind.MEMBERSHIP, publicRef)
            assertTrue(gatewayWithMembership.snapshot().credentials.none { it.kind == CredentialKind.MEMBERSHIP })
            assertNull("Holder key must be destroyed on membership removal", wallet.keys.publicKey(holderAlias))

            // Finding #21: valid membership verifies; wrong status origin, query, fragment, path, or idx >= 16_384 MUST fail!
            HolderSdJwtVerifier.verify(
                validSdJwt,
                "urn:bg-open-wallet:membership:v1",
                "https://membership.example.test",
                holderKey,
                listOf(pki.iaca),
                NOW,
                membershipPolicy = membershipPolicy,
                catalogueReference = "cat-1",
                membershipRunId = RUN,
                membershipStatusOrigin = statusOrigin,
            )

            // Finding #21: membership status URI namespace, no query/fragment, and index in 0..<16_384.
            for ((uri, idx) in listOf(
                "https://evil.example.test/membership/$RUN/list-1" to 0L,
                "https://status.example.test/membership/$RUN/list-1?a=1" to 0L,
                "https://status.example.test/membership/$RUN/list-1#frag" to 0L,
                "https://status.example.test/other/$RUN/list-1" to 0L,
                validUri to 16_384L,
            )) {
                assertTrue(
                    "Membership admission must reject ($uri, $idx)",
                    runCatching {
                        HolderSdJwtVerifier.verify(
                            makeMembershipSdJwt(uri, idx),
                            "urn:bg-open-wallet:membership:v1",
                            "https://membership.example.test",
                            holderKey,
                            listOf(pki.iaca),
                            NOW,
                            membershipPolicy = membershipPolicy,
                            catalogueReference = "cat-1",
                            membershipRunId = RUN,
                            membershipStatusOrigin = statusOrigin,
                        )
                    }.isFailure,
                )
            }
        }
    }

    private companion object {
        const val TEST_HOLDER_CHALLENGE_OID = "2.25.123456789"
        const val PID_HOST = "pid.bg-open-wallet.test"
        const val PID_ORIGIN = "https://$PID_HOST"
        const val SESSION_HANDLE = "session-1"
        const val WALLET_CLIENT_ID = "wallet-instance-client-1"
        val NOW: Instant = Instant.parse("2026-11-27T00:00:00Z")
        const val POA_JKT = "proof_of_age_replenishment_dpop_jkt"
        const val POA_PROOF = "proof_of_age_replenishment_dpop_proof"

        fun fixtureKa(nonce: String, keyCount: Int, padding: String = ""): String {
            val binding = if ('.' in nonce) url(nonce.toByteArray(Charsets.US_ASCII)) else nonce
            return "ka.$binding.$keyCount$padding"
        }

        fun historyRow(role: String, cert: X509Certificate) = PidSigningHistory.Row(
            role, role + "." + url(MessageDigest.getInstance("SHA-256").digest(cert.publicKey.encoded)),
            LivePidPairActivation.sha256Hex(cert.encoded), LivePidPairActivation.sha256Hex(cert.publicKey.encoded),
            "CURRENT", cert.notBefore.toInstant(), cert.notAfter.toInstant(),
        )

        const val RUN = "AQEBAQEBAQEBAQEBAQEBAQ"
        const val PID_BATCH = 10
        const val EHIC = "eu.europa.ec.eudi.ehic.1"
        const val MDL_STATUS = "https://status.example/mdl"
        const val EHIC_STATUS = "https://status.example/ehic"

        fun url(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

        fun ecKey(jwk: Map<*, *>): ECPublicKey {
            val params = AlgorithmParameters.getInstance("EC").run {
                init(ECGenParameterSpec("secp256r1"))
                getParameterSpec(ECParameterSpec::class.java)
            }
            val x = BigInteger(1, Base64.getUrlDecoder().decode(jwk["x"] as String))
            val y = BigInteger(1, Base64.getUrlDecoder().decode(jwk["y"] as String))
            return KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(ECPoint(x, y), params)) as ECPublicKey
        }
    }
}
