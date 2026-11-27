package bg.openwallet.synthetic.wallet

import bg.openwallet.androidwallet.CatalogueAdmissionFailure
import bg.openwallet.androidwallet.CatalogueAdmissionReason
import bg.openwallet.androidwallet.RemoteAgeProofBuild
import bg.openwallet.synthetic.wallet.demo.*
import bg.openwallet.synthetic.wallet.gateway.*
import bg.openwallet.synthetic.wallet.net.*
import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import java.net.InetSocketAddress
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test

class LiveSyntheticHttpGatewayTest {
    private class Services : AutoCloseable {
        val key = p256()
        val clock = Clock.fixed(Instant.parse("2026-11-27T00:00:00Z"), ZoneOffset.UTC)
        val build = RemoteAgeProofBuild("a".repeat(64), 37, "x86_64", "b".repeat(64), "local", "fixture")
        private val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        val port: Int get() = server.address.port
        val requestId = "a".repeat(43)
        var catalogue = demoCatalogueEnvelope(key, RUN, build)
        val checkpoints = MemoryCatalogueCheckpoint()

        fun route(path: String, handler: (HttpExchange) -> Unit) {
            server.createContext(path) { exchange -> exchange.use { handler(it) } }
        }

        init {
            route("/catalogue/snapshots/current") {
                assertEquals("GET", it.requestMethod)
                assertNull(it.requestHeaders.getFirst("Authorization"))
                assertEquals("BG-Open-Wallet-Synthetic", it.requestHeaders.getFirst("User-Agent"))
                respond(it, 200, catalogue)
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

        fun gateway(auth: LiveMembershipAuthorization? = null) =
            LiveSyntheticHttpGateway(settings(), SyntheticTransport(true), checkpoints, membershipAuthorization = auth, clock = clock)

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
    fun pickerAdmitsBeforeReadingAndRejectsTamperingExpiryAndRollback() = runBlocking {
        Services().use { runtime ->
            val gateway = runtime.gateway()
            val original = runtime.catalogue
            val reply = objectOf(original)
            assertEquals(listOf(LIVE_MEMBERSHIP_ISSUER), gateway.full.issuerCatalogue())
            val previous = digest(unb64(reply["profile_index"] as String))
            runtime.catalogue = demoCatalogueEnvelope(runtime.key, Services.RUN, runtime.build, 2, previous)
            assertEquals(listOf(LIVE_MEMBERSHIP_ISSUER), gateway.full.issuerCatalogue())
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

    @Test
    fun membershipUsesExactOfferProofAndDeferredEndpoints() = runBlocking {
        Services().use { runtime ->
            val installed = mutableListOf<String>()
            val authorization = object : LiveMembershipAuthorization {
                override suspend fun authorize(offer: ByteArray, nonce: String, mode: MembershipMode): LiveMembershipProofs {
                    assertEquals(MEMBERSHIP_ORIGIN, objectOf(offer)["credential_issuer"])
                    assertEquals("fresh-nonce", nonce)
                    return LiveMembershipProofs(LiveMembershipHeaders("synthetic-token", "dpop-proof"), "wallet-attestation", listOf("holder-jwt"))
                }

                override suspend fun deferred(transactionId: String): LiveMembershipHeaders {
                    assertEquals("deferred-transaction", transactionId)
                    return LiveMembershipHeaders("synthetic-token", "new-dpop-proof")
                }

                override suspend fun install(credentials: List<String>, catalogue: bg.openwallet.androidwallet.AdmittedCatalogueSnapshot) {
                    assertEquals(1L, catalogue.version)
                    installed.addAll(credentials)
                }
            }
            runtime.route("/membership/credential-offer") {
                assertEquals("POST", it.requestMethod)
                val fields = objectOf(it.requestBody.readAllBytes())
                assertTrue(fields["mode"] in listOf("DEFERRED", "USER_REISSUANCE"))
                Services.respond(it, 200, json(mapOf("credential_issuer" to MEMBERSHIP_ORIGIN)))
            }
            runtime.route("/membership/nonce") {
                assertEquals("POST", it.requestMethod)
                assertEquals(-1, it.requestBody.read())
                Services.respond(it, 200, json(mapOf("c_nonce" to "fresh-nonce")))
            }
            runtime.route("/membership/credential") {
                assertEquals("DPoP synthetic-token", it.requestHeaders.getFirst("Authorization"))
                assertEquals("dpop-proof", it.requestHeaders.getFirst("DPoP"))
                assertEquals("wallet-attestation", it.requestHeaders.getFirst("OAuth-Client-Attestation"))
                assertEquals(mapOf("credential_configuration_id" to CATALOGUE_MEMBERSHIP_PROFILE,
                    "proofs" to mapOf("jwt" to listOf("holder-jwt"))), objectOf(it.requestBody.readAllBytes()))
                Services.respond(it, 202, json(mapOf("transaction_id" to "deferred-transaction", "interval" to 5)))
            }
            runtime.route("/membership/deferred_credential") {
                assertEquals("new-dpop-proof", it.requestHeaders.getFirst("DPoP"))
                assertEquals("deferred-transaction", objectOf(it.requestBody.readAllBytes())["transaction_id"])
                Services.respond(it, 200, json(mapOf("credentials" to listOf(mapOf("credential" to "verified-by-live-session")))))
            }
            assertEquals(LiveIssue.AUTHORIZATION_REQUIRED, liveFailure {
                runtime.gateway().startMembership(LIVE_MEMBERSHIP_ISSUER, MembershipMode.REISSUE)
            })
            val gateway = runtime.gateway(authorization)
            val pending = gateway.full.startMembership(LIVE_MEMBERSHIP_ISSUER, MembershipMode.DEFERRED)
            assertTrue(pending.pending)
            val result = gateway.full.finishMembership(pending.reference)
            assertEquals(1, result.count)
            assertEquals(listOf("verified-by-live-session"), installed)
            assertEquals(FullIssue.REQUEST_EXPIRED, (runCatching {
                gateway.full.finishMembership(pending.reference)
            }.exceptionOrNull() as FullRefusal).issue)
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
                assertEquals("response=a.b.c.d.e", it.requestBody.readAllBytes().toString(Charsets.US_ASCII))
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
                    LiveSyntheticHttpGateway(settings.copy(bases = settings.bases +
                        (LiveService.CATALOGUE to "http://$host:8899")), SyntheticTransport(true), runtime.checkpoints)
                })
            }
            assertEquals(LiveIssue.INVALID_CONFIGURATION, liveFailure {
                LiveSyntheticHttpGateway(settings, SyntheticTransport(false), runtime.checkpoints)
            })
            runtime.gateway()
        }
        assertEquals(LiveIssue.UNREACHABLE, liveFailure { gateway.full.issuerCatalogue() })
        assertEquals(LiveIssue.FLOW_UNAVAILABLE, liveFailure { gateway.beginActivation() })
        assertTrue(gateway.snapshot().credentials.isEmpty())
        assertTrue(gateway.snapshot().history.isEmpty())
    }

    private suspend fun liveFailure(action: suspend () -> Unit): LiveIssue =
        (runCatching { action() }.exceptionOrNull() as LiveRefusal).issue

    private suspend fun catalogueFailure(action: suspend () -> Unit): CatalogueAdmissionReason =
        (runCatching { action() }.exceptionOrNull() as CatalogueAdmissionFailure).reason
}
