package bg.openwallet.wallet

import bg.openwallet.androidwallet.AdmittedCatalogueSnapshot
import bg.openwallet.androidwallet.CatalogueAdmissionFailure
import bg.openwallet.androidwallet.CatalogueAdmissionReason
import bg.openwallet.androidwallet.RemoteAgeProofBuild
import bg.openwallet.androidwallet.WalletWireJson
import bg.openwallet.wallet.demo.*
import bg.openwallet.wallet.gateway.*
import bg.openwallet.wallet.net.*
import bg.openwallet.wallet.storage.AesGcmWalletCipher
import bg.openwallet.wallet.storage.EncryptedWalletStorage
import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.URI
import java.net.URL
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import java.time.ZoneId
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.spec.SecretKeySpec
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test

class LiveWalletHttpGatewayTest {
    private class TestClock : Clock() {
        var now: Instant = Instant.parse("2026-11-27T00:00:00Z")
        override fun getZone() = ZoneOffset.UTC
        override fun withZone(zone: ZoneId) = fixed(now, zone)
        override fun instant() = now
    }

    private class Services : AutoCloseable {
        val key = p256()
        val clock = TestClock()
        val build = RemoteAgeProofBuild("a".repeat(64), 37, "x86_64", "b".repeat(64), "local", "fixture")
        private val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        val port: Int get() = server.address.port
        val requestId = "a".repeat(43)
        var catalogue = demoCatalogueEnvelope(key, RUN, build)
        var catalogueStatus = 200
        val checkpoints = MemoryCatalogueCheckpoint()
        val issuer = FullIssuer("membership", URI(MEMBERSHIP_ORIGIN).host, "BG", URI(MEMBERSHIP_ORIGIN).host,
            uiId = "membership_live")
        private val vaultKey = SecretKeySpec(ByteArray(32) { it.toByte() }, "AES")
        var journalBytes: ByteArray? = null
        var rejectJournalWrite = false

        fun journal() = LiveDeferredMembership(EncryptedWalletStorage(
            { journalBytes?.copyOf() }, {
                check(!rejectJournalWrite) { "Cannot commit journal" }
                journalBytes = it.copyOf()
            }, AesGcmWalletCipher(vaultKey),
        ))

        fun withoutDeferredMode(): ByteArray {
            val previous = digest(unb64(objectOf(catalogue)["profile_index"] as String))
            val envelope = objectOf(demoCatalogueEnvelope(key, RUN, build, 2, previous))
            fun fields(name: String) = objectOf(unb64(envelope.getValue(name) as String))
            val original = fields("definition")
            val membership = original.getValue("membership") as Map<*, *>
            val modes = (membership["modes"] as List<*>).filterNot { it == "DEFERRED" }
            val definition = json(original + ("membership" to membership + ("modes" to modes)))
            val binding = "definition_sha256" to digest(definition)
            val state = json(fields("state") + binding)
            val deployment = json(fields("deployment") + binding)
            val index = json(fields("profile_index") + mapOf(
                binding, "state_sha256" to digest(state), "deployment_sha256" to digest(deployment),
            ))
            val release = (envelope.getValue("release_manifest") as String).split('.')
            val payload = objectOf(unb64(release[1])) + ("active_local_profile_manifest_digest" to digest(index))
            val header = objectOf(unb64(release[0]))
            return json(envelope + mapOf(
                "definition" to b64(definition), "state" to b64(state), "deployment" to b64(deployment),
                "profile_index" to b64(index), "release_manifest" to jws(header, payload, key.private),
            ))
        }

        fun issuerMetadata(issuer: String = MEMBERSHIP_ORIGIN, credentialEndpoint: String = "$issuer/issue") =
            json(mapOf(
                "credential_issuer" to issuer,
                "nonce_endpoint" to "$issuer/fresh-proof",
                "credential_endpoint" to credentialEndpoint,
                "deferred_credential_endpoint" to "$issuer/collect",
                "credential_configurations_supported" to mapOf(
                    CATALOGUE_MEMBERSHIP_PROFILE to mapOf("vct" to CATALOGUE_MEMBERSHIP_TYPE),
                ),
            ))

        var onMetadataFetch: (() -> Unit)? = null

        fun deferredIssuance(offer: ByteArray = json(mapOf("credential_issuer" to MEMBERSHIP_ORIGIN))) {
            var requests = 0
            route("/.well-known/openid-credential-issuer/membership") {
                onMetadataFetch?.invoke()
                respond(it, 200, issuerMetadata())
            }
            route("/membership/credential-offer") {
                respond(it, 200, offer)
            }
            route("/membership/fresh-proof") { respond(it, 200, json(mapOf("c_nonce" to "fresh-nonce"))) }
            route("/membership/issue") {
                val id = if (++requests == 1) "deferred-transaction" else "fresh-transaction"
                respond(it, 202, json(mapOf("transaction_id" to id, "interval" to 5)))
            }
        }

        fun route(path: String, handler: (HttpExchange) -> Unit) {
            server.createContext(path) { exchange -> exchange.use { handler(it) } }
        }

        init {
            route("/catalogue/snapshots/current") {
                assertEquals("GET", it.requestMethod)
                assertNull(it.requestHeaders.getFirst("Authorization"))
                assertEquals("BG-Open-Wallet-Synthetic", it.requestHeaders.getFirst("User-Agent"))
                respond(it, catalogueStatus, catalogue)
            }
            server.start()
        }

        fun settings() = LiveSettings(
            bases = LiveService.entries.associateWith { service ->
                val prefix = when (service) {
                    LiveService.CATALOGUE -> "/catalogue"
                    LiveService.MEMBERSHIP -> "/membership"
                    else -> ""
                }
                "http://127.0.0.1:$port$prefix"
            },
            runId = RUN, releaseSpki = b64(key.public.encoded),
        )

        fun gateway(auth: LiveMembershipAuthorization? = null, settings: LiveSettings = settings()) =
            LiveWalletHttpGateway(settings, SyntheticTransport(true), checkpoints, membershipAuthorization = auth,
                clock = clock, deferredMembership = journal())

        override fun close() = server.stop(0)

        companion object {
            const val RUN = "android-live-test"

            fun respond(exchange: HttpExchange, status: Int, bytes: ByteArray, type: String = "application/json") {
                exchange.responseHeaders.set("Content-Type", type)
                exchange.sendResponseHeaders(status, bytes.size.toLong())
                exchange.responseBody.write(bytes)
            }
        }
    }

    @Test
    fun fullMembershipFactoryListsTheConfiguredIssuerAndLeavesParentUnconfigured() = runBlocking {
        Services().use { runtime ->
            val application = android.app.Application()
            val keys = bg.openwallet.wallet.net.AndroidKeystoreCredentialKeys(application, PlatformSigningPrompt(application))
            val transport = SyntheticTransport(true)
            val settings = runtime.settings().copy(membershipAuthorizationServer = "https://auth.membership.bg-open-wallet.test")
            val authorization = bg.openwallet.wallet.net.LiveCredentialWiring.authorization(keys, settings, transport)
            val storage = EncryptedWalletStorage({ null }, {}, AesGcmWalletCipher(SecretKeySpec(ByteArray(32), "AES")))
            val configured = bg.openwallet.wallet.net.LiveCredentialWiring.fullMembership(application, keys, settings, transport,
                authorization, { emptyList() }, storageFor = { storage })
            assertNotNull(configured)
            assertEquals(listOf(runtime.issuer), runtime.gateway(configured, settings).issuerCatalogue())
            val disabled = bg.openwallet.wallet.net.LiveCredentialWiring.fullMembership(application, keys,
                settings.copy(membershipAuthorizationServer = ""), transport, authorization, { emptyList() }, storageFor = { storage })
            assertNull(disabled)
        }
    }

    @Test
    fun pickerAdmitsBeforeReadingAndRejectsTamperingExpiryAndRollback() = runBlocking {
        Services().use { runtime ->
            val gateway = runtime.gateway()
            val original = runtime.catalogue
            val reply = objectOf(original)
            assertEquals(listOf(runtime.issuer), gateway.full.issuerCatalogue())
            val previous = digest(unb64(reply["profile_index"] as String))
            runtime.catalogue = demoCatalogueEnvelope(runtime.key, Services.RUN, runtime.build, 2, previous)
            assertEquals(listOf(runtime.issuer), gateway.full.issuerCatalogue())
            runtime.catalogue = original
            assertEquals(CatalogueAdmissionReason.ROLLBACK, catalogueFailure { runtime.gateway().issuerCatalogue() })
            runtime.catalogue = demoCatalogueEnvelope(runtime.key, Services.RUN, runtime.build, expiresAt = "2026-10-01T00:00:00Z")
            assertEquals(CatalogueAdmissionReason.EXPIRED, catalogueFailure { gateway.issuerCatalogue() })
            runtime.catalogue = demoCatalogueEnvelope(runtime.key, Services.RUN, runtime.build, alterDocument = true)
            assertEquals(CatalogueAdmissionReason.DIGEST_MISMATCH, catalogueFailure { gateway.issuerCatalogue() })
            runtime.catalogue = json(reply + ("release_manifest" to (reply["release_manifest"] as String)
                .substringBeforeLast('.') + "." + b64(ByteArray(64))))
            assertEquals(CatalogueAdmissionReason.INVALID_SIGNATURE, catalogueFailure { gateway.issuerCatalogue() })
        }
    }

    private open class MembershipAuthorization(
        private val clock: Clock,
        private val tokenExpiresInSeconds: Long? = null,
    ) : LiveMembershipAuthorization {
        var account = "wallet-account"
        var authorizations = 0
        var wrongProofTarget = false

        override suspend fun accountBinding() = account

        override suspend fun authorize(offer: ByteArray, nonce: String, mode: MembershipMode, destination: URI): LiveMembershipProofs {
            authorizations++
            assertEquals(MEMBERSHIP_ORIGIN, WalletWireJson.decodeResponseObject(offer)["credential_issuer"])
            assertEquals("fresh-nonce", nonce)
            val proofTarget = if (wrongProofTarget) URI("https://other.example.org/issue") else destination
            return LiveMembershipProofs(headers(proofTarget), "wallet-attestation", listOf(MembershipAuthorization.proof(0)),
                clock.instant(), tokenExpiresInSeconds)
        }

        override suspend fun deferred(transactionId: String, destination: URI): LiveMembershipHeaders {
            assertEquals("deferred-transaction", transactionId)
            return headers(destination)
        }

        override suspend fun install(credentials: List<String>, catalogue: AdmittedCatalogueSnapshot) {
            error("Expected deferred installation")
        }

        override suspend fun installDeferred(pending: DeferredMembership, catalogue: AdmittedCatalogueSnapshot) {
            error("Unexpected installation")
        }

        companion object {
            private val holders = List(3) { p256() }
            private val issuerKey = p256()
            private val proofs = holders.map { key ->
                jws(
                    mapOf("alg" to "ES256", "typ" to LiveCredentialProofs.PROOF_TYP,
                        "jwk" to LiveCredentialProofs.jwk(key.public as java.security.interfaces.ECPublicKey), "key_attestation" to "test.ka.jwt"),
                    mapOf("aud" to MEMBERSHIP_ORIGIN, "iat" to 1_800_000_000, "nonce" to "fresh-nonce"), key.private,
                )
            }
            private val credentials = holders.map { key ->
                jws(
                    mapOf("alg" to "ES256", "typ" to "dc+sd-jwt"),
                    mapOf("cnf" to mapOf("jwk" to LiveCredentialProofs.jwk(key.public as java.security.interfaces.ECPublicKey))),
                    issuerKey.private,
                ) + "~"
            }
            fun proof(index: Int) = proofs[index]
            fun credential(index: Int) = credentials[index]

            fun headers(destination: URI) = LiveMembershipHeaders("test-token",
                "e30.${b64(json(mapOf("htu" to destination.toASCIIString(), "htm" to "POST")))}.signature")
        }
    }

    @Test
    fun membershipOfferAllowsWireFormattingAndIgnoredNullExtensions() = runBlocking {
        Services().use { runtime ->
            runtime.deferredIssuance(
                ("""{"extension":[null], "credential_issuer":"$MEMBERSHIP_ORIGIN"}""" + "\n").encodeToByteArray(),
            )
            val authorizer = MembershipAuthorization(runtime.clock)
            val gateway = runtime.gateway(authorizer)
            val pending = gateway.startMembership(gateway.issuerCatalogue().single(), MembershipMode.DEFERRED)
            assertEquals("deferred-transaction", pending.reference)
            assertEquals(1, authorizer.authorizations)
        }
    }

    @Test
    fun membershipNormalizesDefaultPortAcrossCatalogueRequestsAndDpopAndRetainsPendingPoll() = runBlocking {
        Services().use { runtime ->
            val issuer = URI(MEMBERSHIP_ORIGIN)
            val destinations = mutableListOf<String>()
            val transport = object : LiveTransportPolicy {
                override val userAgent = SyntheticTransport(true).userAgent
                override fun admits(uri: URI, host: String) = host == issuer.host || host == "127.0.0.1"
                override fun socketFactory(settings: LiveSettings): javax.net.ssl.SSLSocketFactory? = null
                override fun openConnection(url: URL): HttpURLConnection {
                    if (url.host != issuer.host) return super.openConnection(url)
                    destinations += url.toExternalForm()
                    return super.openConnection(URI("http://127.0.0.1:${runtime.port}/membership${url.file}").toURL())
                }
            }
            val settings = runtime.settings().let {
                it.copy(bases = it.bases + (LiveService.MEMBERSHIP to "HTTPS://${issuer.host.uppercase()}:443"))
            }
            runtime.route("/membership/.well-known/openid-credential-issuer") {
                val metadata = objectOf(runtime.issuerMetadata()) +
                    mapOf("nonce_endpoint" to "$MEMBERSHIP_ORIGIN:443/fresh-proof",
                        "credential_endpoint" to "$MEMBERSHIP_ORIGIN:443/issue")
                Services.respond(it, 200, json(metadata))
            }
            runtime.route("/membership/credential-offer") {
                Services.respond(it, 200, json(mapOf("credential_issuer" to MEMBERSHIP_ORIGIN)))
            }
            runtime.route("/membership/fresh-proof") { Services.respond(it, 200, json(mapOf("c_nonce" to "fresh-nonce"))) }
            runtime.route("/membership/issue") {
                assertEquals(MembershipAuthorization.headers(URI("$MEMBERSHIP_ORIGIN/issue")).dpop, it.requestHeaders.getFirst("DPoP"))
                Services.respond(it, 202, json(mapOf("transaction_id" to "deferred-transaction", "interval" to 5)))
            }
            var polls = 0
            runtime.route("/membership/collect") {
                assertEquals(MembershipAuthorization.headers(URI("$MEMBERSHIP_ORIGIN/collect")).dpop, it.requestHeaders.getFirst("DPoP"))
                val reply = if (++polls == 1) mapOf("error" to "issuance_pending")
                    else mapOf("error" to "issuance_pending", "interval" to 7)
                Services.respond(it, 400, json(reply))
            }
            val gateway = LiveWalletHttpGateway(settings, transport, runtime.checkpoints,
                membershipAuthorization = MembershipAuthorization(runtime.clock), clock = runtime.clock,
                deferredMembership = runtime.journal())
            val selected = gateway.issuerCatalogue().single()
            val pending = gateway.startMembership(selected, MembershipMode.DEFERRED)
            runtime.clock.now = runtime.clock.now.plusSeconds(5)
            assertEquals(pending, gateway.finishMembership(pending.reference))
            assertEquals(listOf(pending), gateway.pendingMembership(selected))
            assertEquals(runtime.clock.millis() + 5_000, runtime.journal().entries().single().nextPollAt)
            runtime.clock.now = runtime.clock.now.plusSeconds(5)
            assertEquals(pending, gateway.finishMembership(pending.reference))
            val rescheduled = runtime.journal().entries().single()
            assertEquals(7L, rescheduled.intervalSeconds)
            assertEquals(runtime.clock.millis() + 7_000, rescheduled.nextPollAt)
            assertEquals(3, destinations.count { it.endsWith("/.well-known/openid-credential-issuer") })
            assertTrue(destinations.all { it.startsWith("$MEMBERSHIP_ORIGIN/") })
        }
    }

    @Test
    fun ignoredResponseExtensionsMayContainNestedNull() {
        val response = """{"c_nonce":"n","extension":{"optional":null,"items":[null,"ok"]}}""".toByteArray()
        val decoded = WalletWireJson.decodeResponseObject(response)
        assertEquals("n", decoded["c_nonce"])
        assertEquals(mapOf("optional" to null, "items" to listOf(null, "ok")), decoded["extension"])
        assertThrows(IllegalArgumentException::class.java) {
            WalletWireJson.json(mapOf("optional" to null))
        }
    }

    @Test
    fun membershipRejectsOversizedNonceBeforeAuthorization() = runBlocking {
        Services().use { runtime ->
            val authorization = MembershipAuthorization(runtime.clock)
            runtime.route("/.well-known/openid-credential-issuer/membership") {
                Services.respond(it, 200, runtime.issuerMetadata())
            }
            runtime.route("/membership/credential-offer") {
                Services.respond(it, 200, json(mapOf("credential_issuer" to MEMBERSHIP_ORIGIN)))
            }
            runtime.route("/membership/fresh-proof") {
                Services.respond(it, 200, json(mapOf("c_nonce" to "a".repeat(1_025))))
            }
            assertEquals(LiveIssue.MALFORMED_RESPONSE, liveFailure {
                runtime.gateway(authorization).startMembership(runtime.issuer, MembershipMode.IMMEDIATE)
            })
            assertEquals(0, authorization.authorizations)
        }
    }

    @Test
    fun issuerEndpointAndOfferMismatchesAreRejectedBeforeAuthorization() = runBlocking {
        Services().use { runtime ->
            val authorization = MembershipAuthorization(runtime.clock)
            var metadata = runtime.issuerMetadata(issuer = "https://unexpected.example.org")
            var offerIssuer = "https://unexpected.example.org"
            var credentialRequests = 0
            runtime.route("/.well-known/openid-credential-issuer/membership") { Services.respond(it, 200, metadata) }
            runtime.route("/membership/credential-offer") {
                Services.respond(it, 200, json(mapOf("credential_issuer" to offerIssuer)))
            }
            runtime.route("/membership/fresh-proof") {
                Services.respond(it, 200, json(mapOf("c_nonce" to "fresh-nonce")))
            }
            runtime.route("/membership/issue") {
                credentialRequests++
                Services.respond(it, 200, "{}".toByteArray())
            }
            val gateway = runtime.gateway(authorization)
            val mismatch = runtime.settings().copy(bases = runtime.settings().bases +
                (LiveService.MEMBERSHIP to "https://other.bg-open-wallet.test"))
            assertEquals(LiveIssue.REQUEST_REFUSED, liveFailure {
                runtime.gateway(authorization, mismatch).startMembership(runtime.issuer, MembershipMode.IMMEDIATE)
            })
            assertEquals(LiveIssue.REQUEST_REFUSED, liveFailure {
                gateway.startMembership(runtime.issuer, MembershipMode.IMMEDIATE)
            })
            metadata = runtime.issuerMetadata(credentialEndpoint = "https://other.example.org/issue")
            assertEquals(LiveIssue.REQUEST_REFUSED, liveFailure {
                gateway.startMembership(runtime.issuer, MembershipMode.IMMEDIATE)
            })
            metadata = runtime.issuerMetadata()
            assertEquals(LiveIssue.REQUEST_REFUSED, liveFailure {
                gateway.startMembership(runtime.issuer, MembershipMode.IMMEDIATE)
            })
            assertEquals(0, authorization.authorizations)
            offerIssuer = MEMBERSHIP_ORIGIN
            authorization.wrongProofTarget = true
            assertEquals(LiveIssue.REQUEST_REFUSED, liveFailure {
                gateway.startMembership(runtime.issuer, MembershipMode.IMMEDIATE)
            })
            assertEquals(1, authorization.authorizations)
            assertEquals(0, credentialRequests)
        }
    }

    @Test
    fun deferredMembershipResumesLocallyAfterInstallFailureAndClearsOnlyAfterCommit() = runBlocking {
        Services().use { runtime ->
            val installed = mutableMapOf<String, List<String>>()
            var calls = 0
            var polls = 0
            val authorization = object : MembershipAuthorization(runtime.clock, tokenExpiresInSeconds = 10) {
                override suspend fun installDeferred(pending: DeferredMembership, catalogue: AdmittedCatalogueSnapshot) {
                    assertEquals(1L, catalogue.version)
                    assertEquals(account, pending.account)
                    assertEquals(MEMBERSHIP_ORIGIN, pending.issuer)
                    calls++
                    if (calls == 1) throw IllegalStateException("Local commit failed")
                    installed.putIfAbsent(pending.reference, pending.credentials)
                    if (calls == 2) throw IllegalStateException("Interrupted after local commit")
                }
            }
            runtime.route("/.well-known/openid-credential-issuer/membership") {
                Services.respond(it, 200, runtime.issuerMetadata())
            }
            runtime.route("/membership/credential-offer") {
                assertEquals("POST", it.requestMethod)
                assertEquals("DEFERRED", objectOf(it.requestBody.readBytes())["mode"])
                Services.respond(it, 200, json(mapOf("credential_issuer" to MEMBERSHIP_ORIGIN)))
            }
            runtime.route("/membership/fresh-proof") {
                assertEquals("POST", it.requestMethod)
                assertEquals(-1, it.requestBody.read())
                Services.respond(it, 200, json(mapOf("c_nonce" to "fresh-nonce")))
            }
            runtime.route("/membership/issue") {
                val destination = URI("http://127.0.0.1:${runtime.port}/membership/issue")
                assertEquals("DPoP test-token", it.requestHeaders.getFirst("Authorization"))
                assertEquals(MembershipAuthorization.headers(destination).dpop, it.requestHeaders.getFirst("DPoP"))
                assertEquals("wallet-attestation", it.requestHeaders.getFirst("OAuth-Client-Attestation"))
                assertEquals(mapOf("credential_configuration_id" to CATALOGUE_MEMBERSHIP_PROFILE,
                    "proofs" to mapOf("jwt" to listOf(MembershipAuthorization.proof(0)))), objectOf(it.requestBody.readBytes()))
                Services.respond(it, 202, json(mapOf("transaction_id" to "deferred-transaction", "interval" to 5)))
            }
            runtime.route("/membership/collect") {
                polls++
                val destination = URI("http://127.0.0.1:${runtime.port}/membership/collect")
                assertEquals(MembershipAuthorization.headers(destination).dpop, it.requestHeaders.getFirst("DPoP"))
                assertEquals("deferred-transaction", objectOf(it.requestBody.readBytes())["transaction_id"])
                Services.respond(it, 200, json(mapOf("credentials" to listOf(mapOf("credential" to MembershipAuthorization.credential(0))))))
            }
            assertEquals(LiveIssue.AUTHORIZATION_REQUIRED, liveFailure {
                runtime.gateway().startMembership(runtime.issuer, MembershipMode.DEFERRED)
            })
            val pending = runtime.gateway(authorization).startMembership(runtime.issuer, MembershipMode.DEFERRED)
            assertTrue(pending.pending)
            assertEquals(5L, runtime.journal().entries().single().intervalSeconds)
            assertEquals(listOf(pending), runtime.gateway(authorization).pendingMembership(runtime.issuer))
            assertTrue(runtime.gateway(authorization).finishMembership(pending.reference).pending)
            assertEquals(0, polls)
            runtime.clock.now = runtime.clock.now.plusSeconds(5)
            authorization.account = "another-account"
            assertTrue(runtime.gateway(authorization).pendingMembership(runtime.issuer).isEmpty())
            assertEquals(FullIssue.REQUEST_EXPIRED, (runCatching {
                runtime.gateway(authorization).finishMembership(pending.reference)
            }.exceptionOrNull() as FullRefusal).issue)
            assertEquals(0, polls)
            authorization.account = "wallet-account"
            assertEquals("Local commit failed", runCatching {
                runtime.gateway(authorization).finishMembership(pending.reference)
            }.exceptionOrNull()?.message)
            assertEquals(1, polls)
            assertEquals(listOf(MembershipAuthorization.credential(0)), runtime.journal().entries().single().credentials)
            assertFalse(String(requireNotNull(runtime.journalBytes)).contains(MembershipAuthorization.credential(0)))
            runtime.clock.now = runtime.clock.now.plusSeconds(5)
            assertEquals("Interrupted after local commit", runCatching {
                runtime.gateway(authorization).finishMembership(pending.reference)
            }.exceptionOrNull()?.message)
            assertEquals(1, runtime.journal().entries().size)
            assertEquals(1, installed.size)
            val result = runtime.gateway(authorization).finishMembership(pending.reference)
            assertFalse(result.pending)
            assertEquals(1, result.count)
            assertEquals(listOf(MembershipAuthorization.credential(0)), installed.getValue(pending.reference))
            assertEquals(1, polls)
            assertEquals(3, calls)
            assertTrue(runtime.journal().entries().isEmpty())
        }
    }

    @Test
    fun deferredModeRemovalBeforePollingRetiresOnlyAfterACommittedWrite() = runBlocking {
        Services().use { runtime ->
            runtime.deferredIssuance()
            val authorization = MembershipAuthorization(runtime.clock)
            val pending = runtime.gateway(authorization).startMembership(runtime.issuer, MembershipMode.DEFERRED)
            val row = runtime.journal().entries().single()
            runtime.clock.now = runtime.clock.now.plusSeconds(5)
            var polls = 0
            runtime.route("/membership/collect") {
                polls++
                Services.respond(it, 500, byteArrayOf())
            }

            runtime.catalogue = runtime.withoutDeferredMode()
            runtime.catalogueStatus = 503
            assertEquals(LiveIssue.SERVICE_UNAVAILABLE, liveFailure {
                runtime.gateway(authorization).finishMembership(pending.reference)
            })
            assertEquals(row, runtime.journal().entries().single())

            runtime.catalogueStatus = 200
            runtime.rejectJournalWrite = true
            assertEquals("Cannot commit journal", runCatching {
                runtime.gateway(authorization).finishMembership(pending.reference)
            }.exceptionOrNull()?.message)
            assertEquals(row, runtime.journal().entries().single())
            runtime.rejectJournalWrite = false

            val refusal = runCatching { runtime.gateway(authorization).finishMembership(pending.reference) }.exceptionOrNull()
            assertEquals(FullIssue.INVALID_ISSUANCE_MODE, (refusal as FullRefusal).issue)
            assertTrue(runtime.journal().entries().isEmpty())
            assertEquals(0, polls)
        }
    }

    @Test
    fun round24Finding21_deferredMembershipReChecks900SecondDeadlineAfterMetadataFetchBeforeSendingPost() = runBlocking {
        Services().use { runtime ->
            runtime.deferredIssuance()
            val authorization = MembershipAuthorization(runtime.clock)
            val pending = runtime.gateway(authorization).startMembership(runtime.issuer, MembershipMode.DEFERRED)
            // Advance close to the 900s deadline so the initial check passes, then cross the deadline during metadata fetch!
            runtime.clock.now = runtime.clock.now.plusSeconds(895)
            var collectPosts = 0
            runtime.onMetadataFetch = {
                runtime.clock.now = runtime.clock.now.plusSeconds(10)
            }
            runtime.route("/membership/collect") {
                collectPosts++
                Services.respond(it, 200, json(mapOf("credentials" to listOf(mapOf("credential" to MembershipAuthorization.credential(0))))))
            }
            val refusal = runCatching { runtime.gateway(authorization).finishMembership(pending.reference) }.exceptionOrNull()
            assertEquals(FullIssue.REQUEST_EXPIRED, (refusal as FullRefusal).issue)
            assertEquals("Must never transmit deferred POST after 900s deadline crossed during metadata fetch", 0, collectPosts)
            assertTrue("Expired pending deferred transaction must be terminalized", runtime.journal().entries().isEmpty())
        }
    }

    @Test
    fun deferredModeRemovalDuringPollRetiresTheStagedResponseBeforeInstall() = runBlocking {
        for (refreshFails in listOf(false, true)) Services().use { runtime ->
            runtime.deferredIssuance()
            val authorization = MembershipAuthorization(runtime.clock)
            val pending = runtime.gateway(authorization).startMembership(runtime.issuer, MembershipMode.DEFERRED)
            val successor = runtime.withoutDeferredMode()
            runtime.clock.now = runtime.clock.now.plusSeconds(5)
            var polls = 0
            runtime.route("/membership/collect") {
                polls++
                runtime.catalogue = successor
                // Preserve the newly staged response when the post-poll refresh fails.
                if (refreshFails) runtime.catalogueStatus = 503
                Services.respond(it, 200, json(mapOf("credentials" to listOf(mapOf("credential" to MembershipAuthorization.credential(0))))))
            }
            if (refreshFails) {
                assertEquals(LiveIssue.SERVICE_UNAVAILABLE, liveFailure {
                    runtime.gateway(authorization).finishMembership(pending.reference)
                })
                assertEquals(listOf(MembershipAuthorization.credential(0)), runtime.journal().entries().single().credentials)
                runtime.catalogueStatus = 200
            }
            val refusal = runCatching { runtime.gateway(authorization).finishMembership(pending.reference) }.exceptionOrNull()
            assertEquals(FullIssue.INVALID_ISSUANCE_MODE, (refusal as FullRefusal).issue)
            assertTrue(runtime.journal().entries().isEmpty())
            assertEquals(1, polls)
        }
    }

    @Test
    fun deferredMembershipEvictsLegacyRowsWithoutHolderBinding() = runBlocking {
        for (missing in listOf(null, "")) Services().use { runtime ->
            runtime.deferredIssuance()
            val auth = MembershipAuthorization(runtime.clock)
            val gateway = runtime.gateway(auth)
            val row = gateway.startMembership(runtime.issuer, MembershipMode.DEFERRED)
            val journal = runtime.journal()
            journal.put(journal.entries().single().copy(holderKey = missing))
            val refusal = runCatching { runtime.gateway(auth).finishMembership(row.reference) }.exceptionOrNull()
            assertEquals(FullIssue.REQUEST_EXPIRED, (refusal as FullRefusal).issue)
            assertTrue(journal.entries().isEmpty())
            assertEquals("fresh-transaction", runtime.gateway(auth).startMembership(runtime.issuer, MembershipMode.DEFERRED).reference)
        }
    }

    @Test
    fun deferredMembershipDiscardsOnlyTheExpiredTransactionAndCanStartAgain() = runBlocking {
        Services().use { runtime ->
            val authorization = MembershipAuthorization(runtime.clock, tokenExpiresInSeconds = 60)
            var status: Int? = 503
            var errorBody = json(mapOf("error" to "invalid_transaction_id"))
            runtime.deferredIssuance()
            runtime.route("/membership/collect") { exchange ->
                status?.let { Services.respond(exchange, it, errorBody) }
            }

            val pending = runtime.gateway(authorization).startMembership(runtime.issuer, MembershipMode.DEFERRED)
            val journal = runtime.journal()
            val entry = journal.entries().single()
            val otherAccount = entry.copy(account = "another-account")
            val otherIssuer = entry.copy(issuer = "https://another-issuer.example")
            journal.put(otherAccount)
            journal.put(otherIssuer)

            runtime.clock.now = runtime.clock.now.plusSeconds(5)
            assertEquals(LiveIssue.SERVICE_UNAVAILABLE, liveFailure {
                runtime.gateway(authorization).finishMembership(pending.reference)
            })
            assertEquals(pending, runtime.gateway(authorization).startMembership(runtime.issuer, MembershipMode.DEFERRED))
            assertEquals(1, authorization.authorizations)

            status = null
            runtime.clock.now = runtime.clock.now.plusSeconds(5)
            assertEquals(LiveIssue.UNREACHABLE, liveFailure {
                runtime.gateway(authorization).finishMembership(pending.reference)
            })
            assertEquals(listOf(pending), runtime.gateway(authorization).pendingMembership(runtime.issuer))

            status = 400
            val expiredBody = errorBody
            errorBody = json(mapOf("error" to "invalid_transaction_id", "padding" to "x".repeat(4_096)))
            runtime.clock.now = runtime.clock.now.plusSeconds(5)
            assertEquals(LiveIssue.MALFORMED_RESPONSE, liveFailure {
                runtime.gateway(authorization).finishMembership(pending.reference)
            })
            assertEquals(listOf(pending), runtime.gateway(authorization).pendingMembership(runtime.issuer))

            errorBody = expiredBody
            runtime.clock.now = runtime.clock.now.plusSeconds(5)
            val failure = runCatching { runtime.gateway(authorization).finishMembership(pending.reference) }.exceptionOrNull()
            assertEquals(FullIssue.REQUEST_EXPIRED, (failure as FullRefusal).issue)
            assertEquals(setOf(otherAccount, otherIssuer), journal.entries().toSet())
            assertTrue(runtime.gateway(authorization).pendingMembership(runtime.issuer).isEmpty())
            assertEquals("fresh-transaction",
                runtime.gateway(authorization).startMembership(runtime.issuer, MembershipMode.DEFERRED).reference)
            assertEquals(2, authorization.authorizations)
        }
    }

    @Test
    fun invalidTokenRetiresOnlyTheMatchingMembershipAtTheOriginalDeadline() = runBlocking {
        Services().use { runtime ->
            val authorization = object : MembershipAuthorization(runtime.clock, tokenExpiresInSeconds = 15) {
                override suspend fun authorize(
                    offer: ByteArray, nonce: String, mode: MembershipMode, destination: URI,
                ): LiveMembershipProofs {
                    val proofs = super.authorize(offer, nonce, mode, destination)
                    runtime.clock.now = runtime.clock.now.plusSeconds(2)
                    return proofs
                }
            }
            runtime.deferredIssuance()
            var status = 401
            runtime.route("/membership/collect") {
                if (status == 401) it.responseHeaders.set("WWW-Authenticate", "DPoP")
                val error = if (status == 401) "invalid_token" else "temporarily_unavailable"
                Services.respond(it, status, json(mapOf("error" to error)))
            }

            val deadline = runtime.clock.now.plusSeconds(15)
            val pending = runtime.gateway(authorization).startMembership(runtime.issuer, MembershipMode.DEFERRED)
            val journal = runtime.journal()
            val entry = journal.entries().single()
            assertEquals(deadline.toEpochMilli(), entry.authorizationExpiresAt)
            val otherAccount = entry.copy(account = "another-account")
            val otherIssuer = entry.copy(issuer = "https://another-issuer.example")
            journal.put(otherAccount)
            journal.put(otherIssuer)

            runtime.clock.now = deadline.minusSeconds(6)
            assertEquals(LiveIssue.REQUEST_REFUSED, liveFailure {
                runtime.gateway(authorization).finishMembership(pending.reference)
            })
            assertEquals(pending, runtime.gateway(authorization).startMembership(runtime.issuer, MembershipMode.DEFERRED))
            assertEquals(1, authorization.authorizations)
            val refreshedEntry = journal.entries().single { it.account == entry.account && it.issuer == entry.issuer }
            assertEquals(deadline.toEpochMilli(), refreshedEntry.authorizationExpiresAt)

            runtime.clock.now = deadline.minusSeconds(1)
            status = 503
            assertEquals(LiveIssue.SERVICE_UNAVAILABLE, liveFailure {
                runtime.gateway(authorization).finishMembership(pending.reference)
            })
            assertEquals(listOf(pending), runtime.gateway(authorization).pendingMembership(runtime.issuer))

            status = 401
            runtime.clock.now = deadline
            val failure = runCatching { runtime.gateway(authorization).finishMembership(pending.reference) }.exceptionOrNull()
            assertEquals(FullIssue.REQUEST_EXPIRED, (failure as FullRefusal).issue)
            assertEquals(setOf(otherAccount, otherIssuer), journal.entries().toSet())
            assertTrue(runtime.gateway(authorization).pendingMembership(runtime.issuer).isEmpty())
            assertEquals("fresh-transaction",
                runtime.gateway(authorization).startMembership(runtime.issuer, MembershipMode.DEFERRED).reference)
            assertEquals(2, authorization.authorizations)
        }
    }

    @Test
    fun missingTokenLifetimeAndLegacyRowsUseABoundedDeadlineAcrossRetries() = runBlocking {
        Services().use { runtime ->
            val authorization = MembershipAuthorization(runtime.clock)
            runtime.deferredIssuance()
            runtime.route("/membership/collect") { Services.respond(it, 401, json(mapOf("error" to "invalid_token"))) }

            val deadline = runtime.clock.now.plusSeconds(900)
            val pending = runtime.gateway(authorization).startMembership(runtime.issuer, MembershipMode.DEFERRED)
            val entry = runtime.journal().entries().single()
            assertEquals(deadline.toEpochMilli(), entry.authorizationExpiresAt)
            runtime.journal().put(entry.copy(authorizationExpiresAt = null))
            assertNull(runtime.journal().entries().single().authorizationExpiresAt)

            runtime.clock.now = deadline.minusSeconds(5)
            assertEquals(LiveIssue.REQUEST_REFUSED, liveFailure {
                runtime.gateway(authorization).finishMembership(pending.reference)
            })
            assertEquals(deadline.toEpochMilli(), runtime.journal().entries().single().authorizationExpiresAt)
            runtime.clock.now = deadline
            val failure = runCatching { runtime.gateway(authorization).finishMembership(pending.reference) }.exceptionOrNull()
            assertEquals(FullIssue.REQUEST_EXPIRED, (failure as FullRefusal).issue)
            assertTrue(runtime.journal().entries().isEmpty())
        }
    }

    @Test
    fun verifierUsesWalletPathsAndPidAndWalletProviderProbeUseTheirLiveOrigins() = runBlocking {
        Services().use { runtime ->
            runtime.route("/oid4vp/request/${runtime.requestId}") {
                assertEquals("GET", it.requestMethod)
                Services.respond(it, 200, "signed.request.object".toByteArray(), "application/oauth-authz-req+jwt")
            }
            runtime.route("/oid4vp/response/${runtime.requestId}") {
                assertEquals("POST", it.requestMethod)
                assertEquals("application/x-www-form-urlencoded", it.requestHeaders.getFirst("Content-Type"))
                assertEquals("response=a.b.c.d.e", it.requestBody.readBytes().toString(Charsets.US_ASCII))
                Services.respond(it, 200, "{}".toByteArray())
            }
            runtime.route("/.well-known/openid-credential-issuer") {
                Services.respond(it, 200, json(mapOf("credential_issuer" to "https://pid.bg-open-wallet.test")))
            }
            runtime.route("/readyz") { Services.respond(it, 200, byteArrayOf(1), "application/octet-stream") }
            val gateway = runtime.gateway()
            assertEquals("signed.request.object", gateway.fetchPresentation(runtime.requestId).decodeToString())
            gateway.submitPresentation(runtime.requestId, "a.b.c.d.e".toByteArray())
            assertEquals("https://pid.bg-open-wallet.test", gateway.pidMetadata()["credential_issuer"])
            gateway.walletProviderReady()
        }
    }

    @Test
    fun connectionRefusesOfflineRedirectAndInvalidEndpointsWithoutDemoFallback() = runBlocking {
        val gateway = Services().use { runtime ->
            runtime.catalogue = "{}".toByteArray()
            runtime.route("/oid4vp/request/${runtime.requestId}") {
                it.responseHeaders.set("Location", "http://untrusted.invalid")
                Services.respond(it, 302, byteArrayOf(1))
            }
            assertEquals(LiveIssue.REQUEST_REFUSED, liveFailure { runtime.gateway().fetchPresentation(runtime.requestId) })
            val settings = runtime.settings()
            for (host in listOf("localhost", "127.0.0.2", "192.168.0.1", "127.0.0.1@example.org")) {
                assertEquals(LiveIssue.INVALID_CONFIGURATION, liveFailure {
                    LiveWalletHttpGateway(settings.copy(bases = settings.bases +
                        (LiveService.CATALOGUE to "http://$host:8899")), SyntheticTransport(true), runtime.checkpoints)
                })
            }
            assertEquals(LiveIssue.INVALID_CONFIGURATION, liveFailure {
                LiveWalletHttpGateway(settings, SyntheticTransport(false), runtime.checkpoints)
            })
            runtime.gateway()
        }
        assertEquals(LiveIssue.UNREACHABLE, liveFailure { gateway.full.issuerCatalogue() })
        assertEquals(LiveIssue.FLOW_UNAVAILABLE, liveFailure { gateway.beginActivation() })
        assertTrue(gateway.snapshot().credentials.isEmpty())
        assertTrue(gateway.snapshot().history.isEmpty())
    }

    @Test
    fun concurrentAllowDisclosureAllowsOnlyOnceAndEncryptFailureDeniesPresentation() = runBlocking {
        Services().use { runtime ->
            runtime.route("/oid4vp/request/${runtime.requestId}") {
                Services.respond(it, 200, "signed.request.object".toByteArray(), "application/oauth-authz-req+jwt")
            }
            runtime.route("/oid4vp/response/${runtime.requestId}") {
                Services.respond(it, 200, "{}".toByteArray())
            }

            // Case 1: Concurrent allowDisclosure calls — only one may proceed; the second gets AUTHORIZATION_REQUIRED.
            val encryptEntered = CompletableDeferred<Unit>()
            val releaseEncrypt = CompletableDeferred<Unit>()
            val encryptCalls = AtomicInteger(0)
            val deniedIds = mutableListOf<String>()
            val consent = DisclosureRequest.Consent(
                id = "req-1",
                relyingParty = "rp.example.org",
                purpose = "Purpose",
                controller = "Controller",
                recipients = listOf("rp.example.org"),
                retentionSeconds = 0,
                lawfulBasis = "consent",
                claims = mapOf("family_name" to bg.openwallet.androidwallet.TextDisclosureValue("Ivanova")),
            )
            val concurrentAuth = object : LivePresentationAuthorization {
                override suspend fun requestReference() = runtime.requestId
                override suspend fun admit(reference: String, requestObject: ByteArray) = consent
                override suspend fun encrypt(requestId: String, claims: Set<String>): DisclosureResult {
                    encryptCalls.incrementAndGet()
                    encryptEntered.complete(Unit)
                    releaseEncrypt.await()
                    return DisclosureResult(claims, "a.b.c.d.e".toByteArray())
                }
                override suspend fun deny(requestId: String) { deniedIds += requestId }
            }
            val gateway = LiveWalletHttpGateway(
                runtime.settings(), SyntheticTransport(true), runtime.checkpoints, presentationAuthorization = concurrentAuth,
            )
            assertEquals(consent, gateway.requestDisclosure(RequestScenario.STANDARD))
            val first = async { gateway.allowDisclosure("req-1", setOf("family_name")) }
            encryptEntered.await()
            val secondFailure = liveFailure { gateway.allowDisclosure("req-1", setOf("family_name")) }
            assertEquals(LiveIssue.AUTHORIZATION_REQUIRED, secondFailure)
            releaseEncrypt.complete(Unit)
            assertEquals(setOf("family_name"), first.await().fields)
            assertEquals(1, encryptCalls.get())

            // Case 2: If encrypt() throws, deny(requestId) is invoked and activePresentation is cleared.
            val failingAuth = object : LivePresentationAuthorization {
                override suspend fun requestReference() = runtime.requestId
                override suspend fun admit(reference: String, requestObject: ByteArray) = consent
                override suspend fun encrypt(requestId: String, claims: Set<String>): DisclosureResult =
                    throw IllegalStateException("encrypt boom")
                override suspend fun deny(requestId: String) { deniedIds += requestId }
            }
            val failingGateway = LiveWalletHttpGateway(
                runtime.settings(), SyntheticTransport(true), runtime.checkpoints, presentationAuthorization = failingAuth,
            )
            assertEquals(consent, failingGateway.requestDisclosure(RequestScenario.STANDARD))
            assertTrue(runCatching { failingGateway.allowDisclosure("req-1", setOf("family_name")) }.exceptionOrNull() is IllegalStateException)
            assertEquals(listOf("req-1"), deniedIds)
            assertEquals(LiveIssue.AUTHORIZATION_REQUIRED, liveFailure {
                failingGateway.allowDisclosure("req-1", setOf("family_name"))
            })
        }
    }

    @Test
    fun mob02DisclosureBindsRequestIdRejectsSupersededEncryptAndDeniesPriorState() = runBlocking {
        Services().use { runtime ->
            val submissions = AtomicInteger(0)
            runtime.route("/oid4vp/request/${runtime.requestId}") {
                Services.respond(it, 200, "signed.request.object".toByteArray(), "application/oauth-authz-req+jwt")
            }
            runtime.route("/oid4vp/response/${runtime.requestId}") {
                submissions.incrementAndGet()
                Services.respond(it, 200, "{}".toByteArray())
            }

            fun makeConsent(id: String) = DisclosureRequest.Consent(
                id = id,
                relyingParty = "rp.example.org",
                purpose = "Purpose",
                controller = "Controller",
                recipients = listOf("rp.example.org"),
                retentionSeconds = 0,
                lawfulBasis = "consent",
                claims = mapOf("family_name" to bg.openwallet.androidwallet.TextDisclosureValue("Ivanova")),
            )

            // 1. Mismatched requestId is rejected without consuming activePresentation; superseded requestDisclosure denies previous.
            val denied = mutableListOf<String>()
            val nextConsentId = AtomicInteger(0)
            var encryptEntered = CompletableDeferred<Unit>()
            var releaseEncrypt = CompletableDeferred<Unit>()
            var returnedJwe: ByteArray? = null
            val auth = object : LivePresentationAuthorization {
                override suspend fun requestReference() = runtime.requestId
                override suspend fun admit(reference: String, requestObject: ByteArray) =
                    makeConsent("req-${nextConsentId.incrementAndGet()}")
                override suspend fun encrypt(requestId: String, claims: Set<String>): DisclosureResult {
                    encryptEntered.complete(Unit)
                    releaseEncrypt.await()
                    return DisclosureResult(claims, "a.b.c.d.e".toByteArray().also { returnedJwe = it })
                }
                override suspend fun deny(requestId: String) { denied += requestId }
            }
            val gateway = LiveWalletHttpGateway(
                runtime.settings(), SyntheticTransport(true), runtime.checkpoints, presentationAuthorization = auth,
            )

            val first = gateway.requestDisclosure(RequestScenario.STANDARD) as DisclosureRequest.Consent
            assertEquals("req-1", first.id)
            assertEquals(LiveIssue.AUTHORIZATION_REQUIRED, liveFailure {
                gateway.allowDisclosure("wrong-request-id", setOf("family_name"))
            })

            // Superseded requestDisclosure must deny req-1.
            val second = gateway.requestDisclosure(RequestScenario.STANDARD) as DisclosureRequest.Consent
            assertEquals("req-2", second.id)
            assertEquals(listOf("req-1"), denied)

            // clearFullSession while idle with pending consent denies req-2.
            gateway.clearFullSession()
            assertEquals(listOf("req-1", "req-2"), denied)
            assertEquals(LiveIssue.AUTHORIZATION_REQUIRED, liveFailure {
                gateway.allowDisclosure("req-2", setOf("family_name"))
            })

            // clearFullSession arriving while allowDisclosure is inside encrypt() zeroes JWE and aborts submitPresentation.
            val third = gateway.requestDisclosure(RequestScenario.STANDARD) as DisclosureRequest.Consent
            assertEquals("req-3", third.id)
            val inFlight = async { runCatching { gateway.allowDisclosure("req-3", setOf("family_name")) } }
            encryptEntered.await()
            gateway.clearFullSession()
            releaseEncrypt.complete(Unit)
            assertEquals(LiveIssue.AUTHORIZATION_REQUIRED, (inFlight.await().exceptionOrNull() as LiveRefusal).issue)
            assertEquals(0, submissions.get())
            assertTrue(requireNotNull(returnedJwe).all { it == 0.toByte() })

            // denyDisclosure with a different id also denies the active presentation id.
            val fourth = gateway.requestDisclosure(RequestScenario.STANDARD) as DisclosureRequest.Consent
            assertEquals("req-4", fourth.id)
            gateway.denyDisclosure("other-id")
            assertEquals(listOf("req-1", "req-2", "req-4", "other-id"), denied)
        }
    }

    @Test
    fun mob08DemoCborRoundTrips64BitIntegersAndRejectsNonMinimalOrOutOfRange() {
        val values = listOf(
            0L, 23L, 24L, 255L, 256L, 65_535L, 65_536L, 0xffff_ffffL,
            0x1_0000_0000L, Long.MAX_VALUE,
            -1L, -24L, -25L, -256L, -65_536L, -0x1_0000_0000L, -0x1_0000_0001L,
            Long.MIN_VALUE,
        )
        for (value in values) {
            val encoded = bg.openwallet.androidwallet.demo.DemoCbor.encode(value)
            val decoded = bg.openwallet.androidwallet.demo.DemoCbor.decode(encoded)
            assertEquals("round-trip failed for $value", value, decoded)
        }
        // Non-minimal AI 27 encoding of 0xffff_ffffL must be rejected.
        val nonMinimal64 = byteArrayOf(0x1b, 0x00, 0x00, 0x00, 0x00, 0xff.toByte(), 0xff.toByte(), 0xff.toByte(), 0xff.toByte())
        assertThrows(IllegalArgumentException::class.java) {
            bg.openwallet.androidwallet.demo.DemoCbor.decode(nonMinimal64)
        }
        // Unsigned 64-bit value >= 2^63 (high bit set) must be rejected for both major 0 and major 1.
        val overflowPos = byteArrayOf(0x1b, 0x80.toByte(), 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
        val overflowNeg = byteArrayOf(0x3b, 0x80.toByte(), 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
        assertThrows(IllegalArgumentException::class.java) {
            bg.openwallet.androidwallet.demo.DemoCbor.decode(overflowPos)
        }
        assertThrows(IllegalArgumentException::class.java) {
            bg.openwallet.androidwallet.demo.DemoCbor.decode(overflowNeg)
        }
    }

    @Test
    fun reaudit02DisclosureCancellationDeniesConsentAndZeroesJweBuffer() = runBlocking {
        Services().use { runtime ->
            val submissions = AtomicInteger(0)
            runtime.route("/oid4vp/request/${runtime.requestId}") {
                Services.respond(it, 200, "signed.request.object".toByteArray(), "application/oauth-authz-req+jwt")
            }
            runtime.route("/oid4vp/response/${runtime.requestId}") {
                submissions.incrementAndGet()
                Services.respond(it, 200, "{}".toByteArray())
            }

            fun makeConsent(id: String) = DisclosureRequest.Consent(
                id = id,
                relyingParty = "rp.example.org",
                purpose = "Purpose",
                controller = "Controller",
                recipients = listOf("rp.example.org"),
                retentionSeconds = 0,
                lawfulBasis = "consent",
                claims = mapOf("family_name" to bg.openwallet.androidwallet.TextDisclosureValue("Ivanova")),
            )

            // 1. Cancellation arriving just before admit() returns must deny consent, never install activePresentation, and throw CancellationException.
            val denied = mutableListOf<String>()
            val admitCancelAuth = object : LivePresentationAuthorization {
                override suspend fun requestReference() = runtime.requestId
                override suspend fun admit(reference: String, requestObject: ByteArray): DisclosureRequest {
                    currentCoroutineContext()[Job]!!.cancel()
                    return makeConsent("req-cancel-admit")
                }
                override suspend fun encrypt(requestId: String, claims: Set<String>) = error("unused")
                override suspend fun deny(requestId: String) { denied += requestId }
            }
            val admitGateway = LiveWalletHttpGateway(
                runtime.settings(), SyntheticTransport(true), runtime.checkpoints, presentationAuthorization = admitCancelAuth,
            )
            val requestJob = async { admitGateway.requestDisclosure(RequestScenario.STANDARD) }
            assertTrue(runCatching { requestJob.await() }.exceptionOrNull() is CancellationException)
            assertEquals(listOf("req-cancel-admit"), denied)
            assertEquals(LiveIssue.AUTHORIZATION_REQUIRED, liveFailure {
                admitGateway.allowDisclosure("req-cancel-admit", setOf("family_name"))
            })

            // 2. Cancellation arriving just before encrypt() returns must zeroize compactJwe, abort submitPresentation, and throw CancellationException.
            var returnedJwe: ByteArray? = null
            val encryptCancelAuth = object : LivePresentationAuthorization {
                override suspend fun requestReference() = runtime.requestId
                override suspend fun admit(reference: String, requestObject: ByteArray) = makeConsent("req-cancel-encrypt")
                override suspend fun encrypt(requestId: String, claims: Set<String>): DisclosureResult {
                    currentCoroutineContext()[Job]!!.cancel()
                    return DisclosureResult(claims, "a.b.c.d.e".toByteArray().also { returnedJwe = it })
                }
                override suspend fun deny(requestId: String) { denied += requestId }
            }
            val encryptGateway = LiveWalletHttpGateway(
                runtime.settings(), SyntheticTransport(true), runtime.checkpoints, presentationAuthorization = encryptCancelAuth,
            )
            assertEquals("req-cancel-encrypt", (encryptGateway.requestDisclosure(RequestScenario.STANDARD) as DisclosureRequest.Consent).id)
            val allowJob = async { encryptGateway.allowDisclosure("req-cancel-encrypt", setOf("family_name")) }
            assertTrue(runCatching { allowJob.await() }.exceptionOrNull() is CancellationException)
            assertEquals(0, submissions.get())
            assertTrue(requireNotNull(returnedJwe).all { it == 0.toByte() })
        }
    }

    @Test
    fun membershipRejectsIncorrectModeCardinalityAndDuplicateHolderKeys() = runBlocking {
        val first = MembershipAuthorization.proof(0)
        val second = MembershipAuthorization.proof(1)
        for ((proofs, returned) in listOf(
            listOf(first) to emptyList(),
            listOf(first, first) to emptyList(),
            listOf(first, second) to listOf(0),
            listOf(first, second) to listOf(0, 0),
        )) Services().use { runtime ->
            val batch = objectOf(runtime.issuerMetadata()) + ("batch_credential_issuance" to mapOf("batch_size" to 2))
            runtime.route("/.well-known/openid-credential-issuer/membership") { Services.respond(it, 200, json(batch)) }
            runtime.route("/membership/credential-offer") { Services.respond(it, 200, json(mapOf("credential_issuer" to MEMBERSHIP_ORIGIN))) }
            runtime.route("/membership/fresh-proof") { Services.respond(it, 200, json(mapOf("c_nonce" to "fresh-nonce"))) }
            runtime.route("/membership/issue") { exchange ->
                assertTrue(returned.isNotEmpty())
                Services.respond(exchange, 200, json(mapOf("credentials" to returned.map {
                    mapOf("credential" to MembershipAuthorization.credential(it))
                })))
            }
            val auth = object : MembershipAuthorization(runtime.clock) {
                override suspend fun authorize(offer: ByteArray, nonce: String, mode: MembershipMode, destination: URI) =
                    LiveMembershipProofs(headers(destination), "wallet-attestation", proofs, runtime.clock.instant())
            }
            val gateway = runtime.gateway(auth)
            assertEquals(LiveIssue.REQUEST_REFUSED, liveFailure { gateway.startMembership(runtime.issuer, MembershipMode.BATCH) })
        }
        Services().use { runtime ->
            runtime.deferredIssuance()
            runtime.route("/membership/collect") { exchange ->
                Services.respond(exchange, 200, json(mapOf("credentials" to (0..1).map {
                    mapOf("credential" to MembershipAuthorization.credential(it))
                })))
            }
            val wallet = runtime.gateway(MembershipAuthorization(runtime.clock))
            val pending = wallet.startMembership(runtime.issuer, MembershipMode.DEFERRED)
            runtime.clock.now = runtime.clock.now.plusSeconds(5)
            assertEquals(LiveIssue.REQUEST_REFUSED, liveFailure { wallet.finishMembership(pending.reference) })
            assertTrue(runtime.journal().entries().single().credentials.isEmpty())
        }
    }

    @Test
    fun membershipEnforcesBatchCredentialIssuanceMetadata() = runBlocking {
        // Finding 7 (OpenID4VCI §12.2.4): reject batch_size < 2 / malformed, cap omitted to 1, accept <= batch_size.
        for (badBatch in listOf(
            """{"batch_size":1}""",
            """{"batch_size":0}""",
            """{"batch_size":-2}""",
            """{"batch_size":1.5}""",
            """{"batch_size":"2"}""",
            "null",
        )) {
            Services().use { runtime ->
                val rawMetadata = """{"credential_issuer":"$MEMBERSHIP_ORIGIN","nonce_endpoint":"$MEMBERSHIP_ORIGIN/fresh-proof","credential_endpoint":"$MEMBERSHIP_ORIGIN/issue","deferred_credential_endpoint":"$MEMBERSHIP_ORIGIN/collect","credential_configurations_supported":{"$CATALOGUE_MEMBERSHIP_PROFILE":{"vct":"$CATALOGUE_MEMBERSHIP_TYPE"}},"batch_credential_issuance":$badBatch}"""
                runtime.route("/.well-known/openid-credential-issuer/membership") {
                    Services.respond(it, 200, rawMetadata.encodeToByteArray())
                }
                val authorizer = MembershipAuthorization(runtime.clock)
                val gateway = runtime.gateway(authorizer)
                val issuer = gateway.issuerCatalogue().single()
                assertEquals(
                    "batch_credential_issuance=$badBatch must fail closed",
                    LiveIssue.MALFORMED_RESPONSE,
                    liveFailure { gateway.startMembership(issuer, MembershipMode.IMMEDIATE) },
                )
                assertEquals(0, authorizer.authorizations)
            }
        }

        // Omitted batch_credential_issuance caps proof count to 1: 2 proofs MUST be rejected.
        Services().use { runtime ->
            runtime.route("/.well-known/openid-credential-issuer/membership") { Services.respond(it, 200, runtime.issuerMetadata()) }
            runtime.route("/membership/credential-offer") { Services.respond(it, 200, json(mapOf("credential_issuer" to MEMBERSHIP_ORIGIN))) }
            runtime.route("/membership/fresh-proof") { Services.respond(it, 200, json(mapOf("c_nonce" to "fresh-nonce"))) }
            val twoProofAuth = object : MembershipAuthorization(runtime.clock) {
                override suspend fun authorize(offer: ByteArray, nonce: String, mode: MembershipMode, destination: URI): LiveMembershipProofs =
                    LiveMembershipProofs(headers(destination), "wallet-attestation", listOf(MembershipAuthorization.proof(0), MembershipAuthorization.proof(1)), runtime.clock.instant())
            }
            val gateway = runtime.gateway(twoProofAuth)
            val issuer = gateway.issuerCatalogue().single()
            assertEquals(
                LiveIssue.REQUEST_REFUSED,
                liveFailure { gateway.startMembership(issuer, MembershipMode.BATCH) },
            )
        }

        // Advertised batch_credential_issuance with batch_size=2 permits 2 proofs.
        Services().use { runtime ->
            val installed = mutableListOf<List<String>>()
            val metadataWithBatch = json(
                objectOf(runtime.issuerMetadata()) + ("batch_credential_issuance" to mapOf("batch_size" to 2)),
            )
            runtime.route("/.well-known/openid-credential-issuer/membership") { Services.respond(it, 200, metadataWithBatch) }
            runtime.route("/membership/credential-offer") { Services.respond(it, 200, json(mapOf("credential_issuer" to MEMBERSHIP_ORIGIN))) }
            runtime.route("/membership/fresh-proof") { Services.respond(it, 200, json(mapOf("c_nonce" to "fresh-nonce"))) }
            runtime.route("/membership/issue") {
                Services.respond(
                    it, 200,
                    json(mapOf("credentials" to listOf(mapOf("credential" to MembershipAuthorization.credential(0)), mapOf("credential" to MembershipAuthorization.credential(1))))),
                )
            }
            val twoProofAuth = object : MembershipAuthorization(runtime.clock) {
                override suspend fun authorize(offer: ByteArray, nonce: String, mode: MembershipMode, destination: URI): LiveMembershipProofs =
                    LiveMembershipProofs(headers(destination), "wallet-attestation", listOf(MembershipAuthorization.proof(0), MembershipAuthorization.proof(1)), runtime.clock.instant())

                override suspend fun install(credentials: List<String>, catalogue: AdmittedCatalogueSnapshot) {
                    installed += credentials
                }
            }
            val gateway = runtime.gateway(twoProofAuth)
            val issuer = gateway.issuerCatalogue().single()
            val progress = gateway.startMembership(issuer, MembershipMode.BATCH)
            assertFalse(progress.pending)
            assertEquals(2, progress.count)
            assertEquals(listOf(listOf(MembershipAuthorization.credential(0), MembershipAuthorization.credential(1))), installed)
        }
    }

    private suspend fun liveFailure(action: suspend () -> Unit): LiveIssue =
        (runCatching { action() }.exceptionOrNull() as LiveRefusal).issue

    private suspend fun catalogueFailure(action: suspend () -> Unit): CatalogueAdmissionReason =
        (runCatching { action() }.exceptionOrNull() as CatalogueAdmissionFailure).reason
}
