package bg.openwallet.verifier

import bg.openwallet.adapters.paymentsca.PAYMENT_ORIGIN
import bg.openwallet.adapters.paymentsca.PAYMENT_RP_ID
import bg.openwallet.adapters.paymentsca.PaymentDecision
import bg.openwallet.adapters.paymentsca.PaymentStateStore
import bg.openwallet.adapters.paymentsca.PspAcknowledgement
import bg.openwallet.adapters.paymentsca.ScaAuthentication
import bg.openwallet.adapters.paymentsca.ScaConnector
import bg.openwallet.adapters.paymentsca.ScaRefusal
import bg.openwallet.adapters.paymentsca.ScaRefusalCode
import bg.openwallet.adapters.paymentsca.Ts12Catalogue
import bg.openwallet.adapters.paymentsca.Ts12TransactionType
import bg.openwallet.validationservice.AGE_PROOF_PROFILE
import bg.openwallet.validationservice.AgeCircuitEngine
import bg.openwallet.validationservice.AgeProofInputState
import bg.openwallet.validationservice.AgeProofPolicy
import bg.openwallet.validationservice.AgeProofVerifier
import bg.openwallet.validationservice.FullCredentialTrust
import bg.openwallet.validationservice.FullCredentialType
import bg.openwallet.validationservice.FullIssuerBinding
import bg.openwallet.validationservice.FullSdJwtVerifier
import bg.openwallet.validationservice.LoadedAgeCircuit
import bg.openwallet.validationservice.LocalStatus
import bg.openwallet.validationservice.PidSdJwtIssuerTrust
import bg.openwallet.validationservice.ValidationService
import com.upokecenter.cbor.CBORObject
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.charset.StandardCharsets.US_ASCII
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPair
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

private const val FULL_RUN = "AAAAAAAAAAAAAAAAAAAAAA"
private const val INTERMEDIARY = "rp-syn-browser-intermediary"
private const val FINAL_RP = "rp-syn-demo-membership-a"
private const val AGE_RP = "rp-syn-demo-membership-b"
private const val MDL_RP = "rp-syn-car-rental-mdl"
private const val EHIC_RP = "rp-syn-eu-health-ehic"
private const val INTERMEDIARY_ORIGIN = "https://egov-login.rp.bg-open-wallet.test"
private const val MEMBERSHIP_ORIGIN = "https://membership.rp.bg-open-wallet.test"
private const val MDL_ORIGIN = "https://car-rental.rp.bg-open-wallet.test"
private const val EHIC_ORIGIN = "https://eu-health.rp.bg-open-wallet.test"
private const val MEMBERSHIP_AUDIENCE = "origin:$MEMBERSHIP_ORIGIN"
private val MDL_CLAIMS = mapOf(
    "driving_privileges" to "B",
    "document_number" to "BG-MDL-0001",
    "expiry_date" to "2032-08-22",
)
private val EHIC_CLAIMS = mapOf(
    "personal_administrative_number" to "SYN-0001",
    "document_number" to "BG-EHIC-0001",
    "authentic_source" to "NHIF-BG-SYNTHETIC",
    "ending_date" to "2028-08-22",
)
private val TEST_TIME = Instant.parse("2026-08-22T22:40:00Z")
private val PAYMENT_PAYLOAD = """{"transaction_id":"t1","payee":{"id":"example","name":"Demo payee"},"currency":"EUR","amount":5.23}"""

internal val fullPresentationTests = linkedMapOf<String, () -> Unit>(
    "full-slow-age-validation-isolated-from-other-sessions" to ::slowAgeValidationDoesNotBlockOrOverwrite,
    "full-mdl-handover-context-and-expiry-race" to ::mdlHandoverContextAndExpiryRace,
    "full-replay-store-capacity-bound" to ::replayStoreCapacityBound,
    "full-browser-encrypted-combined-result" to { FullFixture().use {
        val session = it.browser()
        val jar = it.backend.fetch(session.requestId).body
        val payload = it.request(jar)
        val credentials = (payload["dcql_query"] as Map<*, *>)["credentials"] as List<*>
        check(credentials.map { (it as Map<*, *>)["id"] } == listOf("pid", "membership"))
        check(payload["intermediary"] == mapOf("id" to INTERMEDIARY, "role" to "INTERMEDIARY", "audience" to INTERMEDIARY_ORIGIN))
        check(payload["downstream_rp"] == mapOf("id" to FINAL_RP, "audience" to MEMBERSHIP_AUDIENCE,
            "purpose" to "SYNTHETIC_DEMO_MEMBERSHIP"))
        check(payload["response_uri"] == "$INTERMEDIARY_ORIGIN/oid4vp/browser-response/${session.requestId}")
        val response = it.browserResponse(jar)
        it.backend.submit(session.requestId, response, MEMBERSHIP_ORIGIN)
        it.refuses(RefusalCode.RESPONSE_REPLAY) { it.backend.submit(session.requestId, response, MEMBERSHIP_ORIGIN) }
        val result = checkNotNull(it.backend.takeResult(session.requestId))
        check(result.outcome == ValidationOutcome.VALID && result.claims == mapOf("given_name" to "Demo", "member" to "true"))
        check(it.store.diagnostics().let { d -> d.sessions == 0 && d.rawResponses == 0 && d.results == 0 && d.evidenceRecords.isEmpty() })
        it.clock.advance(300)
        it.backend.purgeExpired()
        check(it.store.diagnostics().replayDigests == 0)
    } },
    "full-browser-partial-failure" to { FullFixture().use {
        val session = it.browser()
        val jar = it.backend.fetch(session.requestId).body
        it.membershipStatus = LocalStatus.INVALID
        it.backend.submit(session.requestId, it.browserResponse(jar), MEMBERSHIP_ORIGIN)
        val result = checkNotNull(it.backend.takeResult(session.requestId))
        check(result.outcome == ValidationOutcome.INVALID && result.claims.isEmpty())
    } },
    "full-browser-origin-and-audience-mixup" to { FullFixture().use {
        val invalidOrigin = it.browser()
        val jar = it.backend.fetch(invalidOrigin.requestId).body
        it.refuses(RefusalCode.BROWSER_ORIGIN_MISMATCH) {
            it.backend.submit(invalidOrigin.requestId, it.browserResponse(jar), INTERMEDIARY_ORIGIN)
        }
        check(it.backend.fetch(invalidOrigin.requestId).status == 410)
        val mixed = it.browser()
        val mixedJar = it.backend.fetch(mixed.requestId).body
        it.backend.submit(mixed.requestId, it.browserResponse(mixedJar, "origin:$PAYMENT_ORIGIN"), MEMBERSHIP_ORIGIN)
        val result = checkNotNull(it.backend.takeResult(mixed.requestId))
        check(result.outcome == ValidationOutcome.INVALID && result.claims.isEmpty())
    } },
    "full-browser-unregistered-or-cross-record-intermediary" to { FullFixture().use {
        it.refuses(RefusalCode.INTERMEDIARY_MISMATCH) { it.newBackend(intermediary = it.ageBuilder).start(it.browserIntent) }
        val active = it.browser()
        it.setStatus(INTERMEDIARY, "SUSPENDED")
        it.refuses(RefusalCode.RP_REVOKED) { it.browser() }
        check(it.backend.fetch(active.requestId).status == 410)
        it.setStatus(INTERMEDIARY, "REGISTERED")
        check(it.browser().requestId != active.requestId)
        it.setStatus(FINAL_RP, "CANCELLED")
        it.refuses(RefusalCode.RP_REVOKED) { it.browser() }
    } },
    "full-browser-crash-destructive-retry" to { FullFixture().use {
        val first = it.browser()
        val jar = it.backend.fetch(first.requestId).body
        val response = it.browserResponse(jar)
        val restarted = it.newBackend()
        it.refuses(RefusalCode.REQUEST_NOT_FOUND) { restarted.submit(first.requestId, response, MEMBERSHIP_ORIGIN) }
        val fresh = restarted.start(it.browserIntent)
        check(first.requestId != fresh.requestId)
        it.refuses(RefusalCode.RESPONSE_ENCRYPTION_INVALID) { restarted.submit(fresh.requestId, response, MEMBERSHIP_ORIGIN) }
        check(restarted.fetch(fresh.requestId).status == 410)
    } },
    "full-payment-signed-jar-four-schemas" to { FullFixture().use {
        val variants = mapOf(
            Ts12TransactionType.PAYMENT to PAYMENT_PAYLOAD,
            Ts12TransactionType.LOGIN_RISK to """{"transaction_id":"t2","action":"Log in"}""",
            Ts12TransactionType.ACCOUNT_ACCESS to """{"transaction_id":"t3"}""",
            Ts12TransactionType.E_MANDATE to """{"transaction_id":"t4","payment_payload":$PAYMENT_PAYLOAD}""",
        )
        variants.forEach { (type, payload) ->
            val data = it.transaction(type, payload)
            val session = it.payment(data)
            val original = it.backend.fetch(session.requestId).body
            val request = it.request(original)
            check(request["transaction_data"] == listOf(data) && request["sca_attestation_policy"] == b64Url(it.paymentPolicy))
            check(it.connector.forward(PAYMENT_RP_ID, session.requestId, original).walletRequest().contentEquals(original))
            val corrupted = original.copyOf().also { copy -> copy[copy.lastIndex - 1] =
                (if (copy[copy.lastIndex - 1] == 'A'.code.toByte()) 'B' else 'A').code.toByte() }
            check((runCatching { it.connector.forward(PAYMENT_RP_ID, session.requestId, corrupted) }
                .exceptionOrNull() as? ScaRefusal)?.code == ScaRefusalCode.INVALID_REQUEST_JAR)
        }
    } },
    "full-payment-jar-policy-and-encryption-required" to { FullFixture().use {
        val session = it.payment()
        val jar = it.backend.fetch(session.requestId).body
        val body = it.request(jar)
        val metadata = checkNotNull(body["client_metadata"] as? Map<*, *>)
        val mutations = listOf(
            body - "sca_attestation_policy",
            body + ("sca_attestation_policy" to b64Url("altered".toByteArray(US_ASCII))),
            body + ("client_metadata" to (metadata - "jwks")),
            body + ("client_metadata" to (metadata + ("encrypted_response_enc_values_supported" to listOf("A128GCM")))),
            body + ("response_mode" to "direct_post"),
        )
        mutations.forEach { changed ->
            val signed = it.resignPayment(jar, changed)
            val refused = runCatching { it.connector.forward(PAYMENT_RP_ID, session.requestId, signed) }.exceptionOrNull()
            check(refused is ScaRefusal && refused.code == ScaRefusalCode.WRONG_POLICY)
        }
    } },
    "full-payment-authentication-is-separate" to { FullFixture().use {
        val session = it.payment()
        val jar = it.backend.fetch(session.requestId).body
        it.backend.submit(session.requestId, it.paymentResponse(jar))
        val result = checkNotNull(it.backend.takeResult(session.requestId))
        check(result.outcome == ValidationOutcome.VALID && result.findingCodes == setOf("SCA_AUTHENTICATED"))
        val state = it.states.authenticate(session.requestId, ScaAuthentication.AUTHENTICATED)
        check(state.decision == PaymentDecision.PENDING && state.acknowledgement == PspAcknowledgement.PENDING)
    } },
    "full-payment-unregistered-or-cross-record-rp" to { FullFixture().use {
        val active = it.payment()
        val jar = it.backend.fetch(active.requestId).body
        check((runCatching { it.connector.forward(FINAL_RP, active.requestId, jar) }.exceptionOrNull() as? ScaRefusal)
            ?.code == ScaRefusalCode.RP_REVOKED)
        it.refuses(RefusalCode.RP_REVOKED) { it.newBackend(payment = it.ageBuilder).start(it.paymentIntent()) }
        it.setStatus(PAYMENT_RP_ID, "SUSPENDED")
        it.refuses(RefusalCode.RP_REVOKED) { it.payment() }
        it.refuses(RefusalCode.RP_REVOKED) { it.backend.submit(active.requestId, it.paymentResponse(jar)) }
    } },
    "full-payment-cancellation" to { FullFixture().use {
        val active = it.payment()
        val jar = it.backend.fetch(active.requestId).body
        it.backend.cancel(active.requestId)
        it.refuses(RefusalCode.REQUEST_TERMINAL) { it.backend.submit(active.requestId, it.paymentResponse(jar)) }
        val state = it.states.authenticate(active.requestId, ScaAuthentication.REFUSED)
        check(state.decision == PaymentDecision.PENDING && state.acknowledgement == PspAcknowledgement.PENDING)
    } },
    "full-payment-expired-consent" to { FullFixture().use {
        val active = it.payment()
        val jar = it.backend.fetch(active.requestId).body
        val response = it.paymentResponse(jar)
        it.clock.advance(300)
        it.refuses(RefusalCode.EXPIRED_CONSENT) { it.backend.submit(active.requestId, response) }
        check(it.backend.fetch(active.requestId).status == 410)
    } },
    "full-payment-psp-outage" to { FullFixture().use {
        val active = it.payment()
        val jar = it.backend.fetch(active.requestId).body
        it.pspAvailable = false
        it.refuses(RefusalCode.PSP_OUTAGE) { it.payment() }
        it.backend.submit(active.requestId, it.paymentResponse(jar))
        val result = checkNotNull(it.backend.takeResult(active.requestId))
        check(result.outcome != ValidationOutcome.VALID && result.findingCodes == setOf("PSP_OUTAGE"))
    } },
    "portal-kotlin-bff-rejects-unconfigured-use-cases" to { FullFixture().use { fixture ->
        withVerifierBff(fixture.backend) { client ->
            val portal = client.session()
            val capabilities = client.request("/api/portal/capabilities", "GET")
            check(capabilities.json()["useCases"] == listOf("RP-SYN-EGOV-LOGIN"))
            for (path in listOf(PORTAL_REQUESTS, "/api/portal/assisted/start")) {
                for (useCase in listOf(AGE_USE_CASE, MDL_USE_CASE, EHIC_USE_CASE)) {
                    val response = client.request(path, "POST", useCase, portal)
                    check(response.statusCode() == 422 && response.json() == mapOf("state" to "UNSUPPORTED"))
                }
            }
        }
    } },
    "full-mdl-and-ehic-request-minimization-and-refusals" to {
        FullFixture().use { withoutOptional ->
            withVerifierBff(
                withoutOptional.backend,
                useCases = setOf("RP-SYN-EGOV-LOGIN", "RP-SYN-CAR-RENTAL-MDL", "RP-SYN-EU-HEALTH-EHIC"),
            ) { client ->
                val portal = client.session()
                for (useCase in listOf(MDL_USE_CASE, EHIC_USE_CASE)) {
                    val response = client.request(PORTAL_REQUESTS, "POST", useCase, portal)
                    check(response.statusCode() == 422 && response.json() == mapOf("state" to "UNSUPPORTED"))
                }
            }
        }
        FullFixture(includeOptionalDocumentActors = true).use { fixture ->
            fixture.refuses(RefusalCode.CLAIM_NOT_ALLOWED) {
                fixture.backend.start(PresentationIntent(MDL_CAR_RENTAL_ROUTE, setOf("driving_privileges", "birth_date")))
            }
            fixture.refuses(RefusalCode.CLAIM_NOT_ALLOWED) {
                fixture.backend.start(PresentationIntent(EHIC_HEALTH_ROUTE, setOf("document_number")))
            }
            withVerifierBff(
                fixture.backend,
                useCases = setOf("RP-SYN-EGOV-LOGIN", "RP-SYN-CAR-RENTAL-MDL", "RP-SYN-EU-HEALTH-EHIC"),
            ) { client ->
                val portal = client.session()
                val capabilities = client.request("/api/portal/capabilities", "GET")
                check(capabilities.json()["useCases"] == listOf(
                    "RP-SYN-CAR-RENTAL-MDL",
                    "RP-SYN-EGOV-LOGIN",
                    "RP-SYN-EU-HEALTH-EHIC",
                ))

                val mdlCreated = client.request(PORTAL_REQUESTS, "POST", MDL_USE_CASE, portal)
                check(mdlCreated.statusCode() == 201 && mdlCreated.json()["channel"] == MDL_CAR_RENTAL_ROUTE)
                check((mdlCreated.json()["engagement"] as String).startsWith("openid4vp://?"))
                val mdlId = mdlCreated.json().getValue("requestId") as String
                val mdlJar = client.request("/oid4vp/request/$mdlId", "GET").body()
                val mdlPayload = fixture.request(mdlJar)
                val mdlCredential = ((mdlPayload["dcql_query"] as Map<*, *>)["credentials"] as List<*>).single() as Map<*, *>
                check(mdlCredential["id"] == "mdl" && mdlCredential["format"] == "mso_mdoc")
                check(mdlCredential["meta"] == mapOf("doctype_value" to "org.iso.18013.5.1.mDL"))
                check(mdlCredential["claims"] == listOf(
                    mapOf("id" to "driving_privileges", "path" to listOf("org.iso.18013.5.1", "driving_privileges"), "intent_to_retain" to false),
                    mapOf("id" to "document_number", "path" to listOf("org.iso.18013.5.1", "document_number"), "intent_to_retain" to false),
                    mapOf("id" to "expiry_date", "path" to listOf("org.iso.18013.5.1", "expiry_date"), "intent_to_retain" to false),
                ))
                val mdlMetadata = mdlPayload["client_metadata"] as Map<*, *>
                check((mdlMetadata["vp_formats_supported"] as Map<*, *>).keys == setOf("mso_mdoc"))
                val mdlResponse = encryptResponse(
                    mdlJar,
                    CanonicalJson.bytes(mapOf("state" to mdlPayload["state"], "vp_token" to mapOf("mdl" to listOf("valid-mdl")))),
                ).toString(US_ASCII)
                check(client.request("/oid4vp/response/$mdlId", "POST", "response=$mdlResponse",
                    contentType = "application/x-www-form-urlencoded").statusCode() == 200)
                val mdlResult = client.request("$PORTAL_REQUESTS/$mdlId", "GET", session = portal).json()
                check(mdlResult["state"] == "VALID" && mdlResult["claims"] == MDL_CLAIMS)
                check(client.request("$PORTAL_REQUESTS/$mdlId", "GET", session = portal).statusCode() == 409)

                val mdlOver = client.request(PORTAL_REQUESTS, "POST", MDL_USE_CASE, portal).json().getValue("requestId") as String
                val mdlOverJar = client.request("/oid4vp/request/$mdlOver", "GET").body()
                val mdlOverPayload = fixture.request(mdlOverJar)
                val mdlOverResp = encryptResponse(
                    mdlOverJar,
                    CanonicalJson.bytes(mapOf("state" to mdlOverPayload["state"], "vp_token" to mapOf("mdl" to listOf("overdisclosed")))),
                ).toString(US_ASCII)
                check(client.request("/oid4vp/response/$mdlOver", "POST", "response=$mdlOverResp",
                    contentType = "application/x-www-form-urlencoded").statusCode() == 200)
                val mdlOverResult = client.request("$PORTAL_REQUESTS/$mdlOver", "GET", session = portal).json()
                check(mdlOverResult["state"] == "INVALID" && mdlOverResult["claims"] == emptyMap<String, String>())

                val ehicCreated = client.request(PORTAL_REQUESTS, "POST", EHIC_USE_CASE, portal)
                check(ehicCreated.statusCode() == 201 && ehicCreated.json()["channel"] == EHIC_HEALTH_ROUTE)
                check((ehicCreated.json()["engagement"] as String).startsWith("openid4vp://?"))
                val ehicId = ehicCreated.json().getValue("requestId") as String
                val ehicJar = client.request("/oid4vp/request/$ehicId", "GET").body()
                val ehicPayload = fixture.request(ehicJar)
                val ehicCredential = ((ehicPayload["dcql_query"] as Map<*, *>)["credentials"] as List<*>).single() as Map<*, *>
                check(ehicCredential["id"] == "ehic" && ehicCredential["format"] == "dc+sd-jwt")
                check(ehicCredential["meta"] == mapOf("vct_values" to listOf("urn:eudi:ehic:1")))
                check(ehicCredential["claims"] == listOf(
                    mapOf("path" to listOf("personal_administrative_number")),
                    mapOf("path" to listOf("document_number")),
                    mapOf("path" to listOf("authentic_source")),
                    mapOf("path" to listOf("ending_date")),
                ))
                val ehicResponse = encryptResponse(
                    ehicJar,
                    CanonicalJson.bytes(mapOf("state" to ehicPayload["state"], "vp_token" to mapOf("ehic" to listOf("valid-ehic")))),
                ).toString(US_ASCII)
                check(client.request("/oid4vp/response/$ehicId", "POST", "response=$ehicResponse",
                    contentType = "application/x-www-form-urlencoded").statusCode() == 200)
                val ehicResult = client.request("$PORTAL_REQUESTS/$ehicId", "GET", session = portal).json()
                check(ehicResult["state"] == "VALID" && ehicResult["claims"] == EHIC_CLAIMS)
                check(client.request("$PORTAL_REQUESTS/$ehicId", "GET", session = portal).statusCode() == 409)

                val ehicOver = client.request(PORTAL_REQUESTS, "POST", EHIC_USE_CASE, portal).json().getValue("requestId") as String
                val ehicOverJar = client.request("/oid4vp/request/$ehicOver", "GET").body()
                val ehicOverPayload = fixture.request(ehicOverJar)
                val ehicOverResp = encryptResponse(
                    ehicOverJar,
                    CanonicalJson.bytes(mapOf("state" to ehicOverPayload["state"], "vp_token" to mapOf("ehic" to listOf("overdisclosed")))),
                ).toString(US_ASCII)
                check(client.request("/oid4vp/response/$ehicOver", "POST", "response=$ehicOverResp",
                    contentType = "application/x-www-form-urlencoded").statusCode() == 200)
                val ehicOverResult = client.request("$PORTAL_REQUESTS/$ehicOver", "GET", session = portal).json()
                check(ehicOverResult["state"] == "INVALID" && ehicOverResult["claims"] == emptyMap<String, String>())

                fixture.setStatus(MDL_RP, "SUSPENDED")
                val mdlRevoked = client.request(PORTAL_REQUESTS, "POST", MDL_USE_CASE, portal)
                check(mdlRevoked.statusCode() == 403 && mdlRevoked.json() == mapOf("state" to "RP_REVOKED"))
                fixture.setStatus(EHIC_RP, "SUSPENDED")
                val ehicRevoked = client.request(PORTAL_REQUESTS, "POST", EHIC_USE_CASE, portal)
                check(ehicRevoked.statusCode() == 403 && ehicRevoked.json() == mapOf("state" to "RP_REVOKED"))
            }
        }
    },
    "portal-kotlin-bff-full-membership-and-four-age-findings" to { FullFixture().use { fixture ->
        withVerifierBff(fixture.backend, useCases = setOf("RP-SYN-DEMO-MEMBERSHIP-A", "RP-SYN-DEMO-MEMBERSHIP-B")) { client ->
            val portal = client.session()
            check(client.request(PORTAL_REQUESTS, "POST", MEMBERSHIP_USE_CASE, portal).statusCode() == 403)
            val membership = client.session(MEMBERSHIP_ORIGIN)
            val created = client.request(PORTAL_REQUESTS, "POST", MEMBERSHIP_USE_CASE, membership)
            check(created.statusCode() == 201)
            val id = created.json().getValue("requestId") as String
            check(created.json()["channel"] == BROWSER_INTERMEDIARY_ROUTE)
            val jar = client.request("/oid4vp/request/$id", "GET", origin = MEMBERSHIP_ORIGIN)
            check(jar.headers().firstValue("Access-Control-Allow-Origin").orElseThrow() == MEMBERSHIP_ORIGIN)
            val response = fixture.browserResponse(jar.body()).toString(US_ASCII)
            check(client.request("/oid4vp/browser-response/$id", "POST", "response=$response", origin = MEMBERSHIP_ORIGIN,
                contentType = "application/x-www-form-urlencoded").statusCode() == 200)
            val result = client.request("$PORTAL_REQUESTS/$id", "GET", session = membership).json()
            check(result["state"] == "VALID" && result["claims"] == mapOf("given_name" to "Demo", "member" to true))

            val age = client.request(PORTAL_REQUESTS, "POST", AGE_USE_CASE, portal)
            check(age.statusCode() == 201 && age.json()["channel"] == AGE_PROOF_ROUTE)
            val ageId = age.json().getValue("requestId") as String
            val proofJar = client.request("/oid4vp/request/$ageId", "GET").body()
            val proof = fixture.ageResponse(fixture.backend.session(ageId), proofJar).toString(US_ASCII)
            check(client.request("/oid4vp/response/$ageId", "POST", "response=$proof",
                contentType = "application/x-www-form-urlencoded").statusCode() == 200)
            val checked = client.request("$PORTAL_REQUESTS/$ageId", "GET", session = portal)
            check(checked.statusCode() == 200 && checked.json() == mapOf(
                "requestId" to ageId, "state" to "INDETERMINATE", "age_at_least_18" to true,
                "profile_id" to AGE_PROOF_PROFILE, "profile_version" to 1L, "findings" to mapOf(
                    "proof_cryptography" to "VALID", "holder_binding" to "EXPERIMENTAL_NOT_APPROVED",
                    "status" to "NOT_EVALUATED_SYNTHETIC_ONLY", "overall" to "NON_PRODUCTION",
                ),
            ))
        }
    } },
    "full-age-proof-http-output-allowlist" to { FullFixture().use { fixture ->
        val session = fixture.backend.start(PresentationIntent(AGE_PROOF_ROUTE, setOf("age_at_least_18")))
        val jar = fixture.backend.fetch(session.requestId).body
        fixture.backend.submit(session.requestId, fixture.ageResponse(session, jar))
        val token = "A".repeat(32)
        VerifierHttpServer(InetSocketAddress(InetAddress.getLoopbackAddress(), 0), fixture.backend, token).use { server ->
            server.start()
            HttpClient.newHttpClient().use { client ->
                val http = HttpRequest.newBuilder(URI("http://localhost:${server.port}/v1/presentations/${session.requestId}/result"))
                    .header("Authorization", "Bearer $token").header("X-BGOW-Run", FULL_RUN)
                    .POST(HttpRequest.BodyPublishers.noBody()).build()
                val response = client.send(http, HttpResponse.BodyHandlers.ofByteArray())
                check(response.statusCode() == 200)
                val wire = StrictJson.objectValue(response.body())
                check(wire == mapOf(
                    "requestId" to session.requestId, "state" to "INDETERMINATE", "age_at_least_18" to true,
                    "profile_id" to AGE_PROOF_PROFILE, "profile_version" to 1L, "findings" to mapOf(
                        "proof_cryptography" to "VALID", "holder_binding" to "EXPERIMENTAL_NOT_APPROVED",
                        "status" to "NOT_EVALUATED_SYNTHETIC_ONLY", "overall" to "NON_PRODUCTION",
                    ),
                ))
                check(client.send(http, HttpResponse.BodyHandlers.discarding()).statusCode() == 409)
            }
        }
    } },
    "security-kot02-verifier-cors-expose-and-concurrency-bounds" to { FullFixture().use { fixture ->
        val token = "B".repeat(32)
        val browser = fixture.browser()
        VerifierHttpServer(
            InetSocketAddress(InetAddress.getLoopbackAddress(), 0),
            fixture.backend,
            token,
            maxConcurrentRequests = 2,
            requestTimeout = java.time.Duration.ofMillis(400),
        ).use { server ->
            check((System.getProperty("sun.net.httpserver.maxReqTime")?.toIntOrNull() ?: 0) > 0)
            check((System.getProperty("sun.net.httpserver.maxRspTime")?.toIntOrNull() ?: 0) > 0)
            server.start()
            HttpClient.newHttpClient().use { client ->
                val fetch = HttpRequest.newBuilder(URI("http://127.0.0.1:${server.port}/oid4vp/request/${browser.requestId}"))
                    .header("Origin", MEMBERSHIP_ORIGIN)
                    .GET().build()
                val fetched = client.send(fetch, HttpResponse.BodyHandlers.ofByteArray())
                check(fetched.statusCode() == 200)
                check(fetched.headers().firstValue("Access-Control-Allow-Origin").orElse(null) == MEMBERSHIP_ORIGIN)
                check(fetched.headers().firstValue("Access-Control-Expose-Headers").orElse(null) == "Content-Length") {
                    "missing Access-Control-Expose-Headers: ${fetched.headers().map()}"
                }

                // Hold both permits with stalled POST bodies and verify 3rd concurrent request gets 503
                val stalled = List(2) {
                    java.net.Socket("127.0.0.1", server.port).apply {
                        soTimeout = 2_000
                        getOutputStream().write(
                            ("POST /v1/presentations HTTP/1.1\r\n" +
                                "Host: 127.0.0.1:${server.port}\r\n" +
                                "Authorization: Bearer $token\r\n" +
                                "X-BGOW-Run: $FULL_RUN\r\n" +
                                "Content-Type: application/json\r\n" +
                                "Content-Length: 100\r\n\r\n{\"").toByteArray(Charsets.US_ASCII),
                        )
                        getOutputStream().flush()
                    }
                }
                try {
                    val waitDeadline = System.nanoTime() + java.time.Duration.ofSeconds(3).toNanos()
                    while (server.availablePermits() > 0 && System.nanoTime() < waitDeadline) Thread.sleep(10)
                    check(server.availablePermits() == 0) { "expected stalled requests to occupy permits" }

                    val overflow = HttpRequest.newBuilder(URI("http://127.0.0.1:${server.port}/v1/presentations/ready"))
                        .header("Authorization", "Bearer $token").header("X-BGOW-Run", FULL_RUN)
                        .GET().build()
                    val overflowResp = client.send(overflow, HttpResponse.BodyHandlers.ofString())
                    check(overflowResp.statusCode() == 503) { "expected 503 when saturated, got ${overflowResp.statusCode()}" }

                    // Wait for 400ms request deadline to abort stalled handlers and release permits
                    val releaseDeadline = System.nanoTime() + java.time.Duration.ofSeconds(3).toNanos()
                    while (server.availablePermits() < 2 && System.nanoTime() < releaseDeadline) Thread.sleep(20)
                    check(server.availablePermits() == 2) { "stalled requests did not release permits: ${server.availablePermits()}" }
                } finally {
                    stalled.forEach { runCatching { it.close() } }
                }
            }
        }
    } },
)

private fun slowAgeValidationDoesNotBlockOrOverwrite() {
    val validating = CountDownLatch(1)
    val release = CountDownLatch(1)
    FullFixture(beforeAgeValidation = {
        validating.countDown()
        check(release.await(20, TimeUnit.SECONDS))
    }).use { fixture ->
        val backend = fixture.backend
        val a = backend.start(PresentationIntent(AGE_PROOF_ROUTE, setOf("age_at_least_18")))
        val aResponse = fixture.ageResponse(a, backend.fetch(a.requestId).body)
        val b = fixture.browser()
        Executors.newVirtualThreadPerTaskExecutor().use { executor ->
            val validatingA = executor.submit { backend.submit(a.requestId, aResponse) }
            try {
                check(validating.await(5, TimeUnit.SECONDS)) { "age proof validation did not start" }
                val unrelated = executor.submit {
                    val bRequest = backend.fetch(b.requestId)
                    check(bRequest.status == 200)
                    backend.submit(b.requestId, fixture.browserResponse(bRequest.body), MEMBERSHIP_ORIGIN)
                    check(fixture.store.hasResult(b.requestId))
                    backend.cancel(b.requestId)
                    check(backend.fetch(b.requestId).status == 410)
                    fixture.refuses(RefusalCode.RESPONSE_REPLAY) { backend.submit(a.requestId, aResponse) }
                    backend.cancel(a.requestId)
                }
                unrelated.get(5, TimeUnit.SECONDS)
                check(!validatingA.isDone)
            } finally {
                release.countDown()
            }
            val submitFailure = runCatching { validatingA.get(5, TimeUnit.SECONDS) }.exceptionOrNull()
            val refusal = (submitFailure as? java.util.concurrent.ExecutionException)?.cause as? VerifierRefusal
            check(refusal?.code == RefusalCode.REQUEST_TERMINAL) {
                "expected REQUEST_TERMINAL when cancelled during validateRaw, got $submitFailure"
            }
        }
        check(backend.fetch(a.requestId).status == 410)
        fixture.refuses(RefusalCode.REQUEST_TERMINAL) { backend.takeResult(a.requestId) }
        check(fixture.store.diagnostics().let { it.rawResponses == 0 && it.results == 0 })
    }
}

private fun mdlHandoverContextAndExpiryRace() {
    var observedContext: OnlineResponseContext? = null
    FullFixture(includeOptionalDocumentActors = true, onMdlContext = { observedContext = it }).use { fixture ->
        val session = fixture.backend.start(PresentationIntent(MDL_CAR_RENTAL_ROUTE, MDL_CLAIMS.keys))
        val jar = fixture.backend.fetch(session.requestId).body
        val payload = fixture.request(jar)
        val clientMetadata = payload["client_metadata"] as Map<*, *>
        val jwk = ((clientMetadata["jwks"] as Map<*, *>)["keys"] as List<*>).single() as Map<*, *>
        val expectedThumbprint = sha256(
            CanonicalJson.bytes(
                linkedMapOf(
                    "crv" to jwk["crv"],
                    "kty" to jwk["kty"],
                    "x" to jwk["x"],
                    "y" to jwk["y"],
                ),
            ),
        )
        val expectedResponseUri = payload["response_uri"] as String
        val encrypted = encryptResponse(
            jar,
            CanonicalJson.bytes(mapOf("state" to payload["state"], "vp_token" to mapOf("mdl" to listOf("valid-mdl")))),
        )
        fixture.backend.submit(session.requestId, encrypted)
        val context = checkNotNull(observedContext) { "mdlValidator did not receive OnlineResponseContext" }
        check(context.audience == payload["client_id"])
        check(context.nonce == payload["nonce"])
        check(context.responseUri == expectedResponseUri)
        check(context.responseEncryptionJwkThumbprint.size == 32)
        check(context.responseEncryptionJwkThumbprint.contentEquals(expectedThumbprint))
        val handover = CBORObject.DecodeFromBytes(context.openId4VpHandover())
        check(handover.size() == 2 && handover[0].AsString() == "OpenID4VPHandover" && handover[1].GetByteString().size == 32)
        val expectedHandoverInfoHash = sha256(
            CBORObject.NewArray().apply {
                Add(context.audience)
                Add(context.nonce)
                Add(CBORObject.FromObject(expectedThumbprint))
                Add(expectedResponseUri)
            }.EncodeToBytes(),
        )
        check(handover[1].GetByteString().contentEquals(expectedHandoverInfoHash))
    }

    val validating = CountDownLatch(1)
    val release = CountDownLatch(1)
    FullFixture(beforeAgeValidation = {
        validating.countDown()
        check(release.await(20, TimeUnit.SECONDS))
    }).use { fixture ->
        val session = fixture.backend.start(PresentationIntent(AGE_PROOF_ROUTE, setOf("age_at_least_18")))
        val response = fixture.ageResponse(session, fixture.backend.fetch(session.requestId).body)
        Executors.newVirtualThreadPerTaskExecutor().use { executor ->
            val future = executor.submit { fixture.backend.submit(session.requestId, response) }
            try {
                check(validating.await(5, TimeUnit.SECONDS))
                fixture.clock.advance(REQUEST_TTL_SECONDS)
                fixture.backend.purgeExpired()
            } finally {
                release.countDown()
            }
            val failure = runCatching { future.get(5, TimeUnit.SECONDS) }.exceptionOrNull()
            val refusal = (failure as? java.util.concurrent.ExecutionException)?.cause as? VerifierRefusal
            check(refusal?.code == RefusalCode.REQUEST_EXPIRED) {
                "expected REQUEST_EXPIRED when expired during validateRaw, got $failure"
            }
        }
    }
}

private fun replayStoreCapacityBound() {
    FullFixture().use { fixture ->
        val boundedStore = EphemeralVerifierStore(fixture.clock, maxReplayDigests = 2)
        val backend = fixture.newBackend(store = boundedStore)
        fun runBrowser() {
            val session = backend.start(fixture.browserIntent)
            val jar = backend.fetch(session.requestId).body
            backend.submit(session.requestId, fixture.browserResponse(jar), MEMBERSHIP_ORIGIN)
            check(backend.takeResult(session.requestId)?.outcome == ValidationOutcome.VALID)
        }
        runBrowser()
        runBrowser()
        check(boundedStore.diagnostics().replayDigests == 2)
        val third = backend.start(fixture.browserIntent)
        val thirdJar = backend.fetch(third.requestId).body
        fixture.refuses(RefusalCode.REQUEST_TERMINAL) {
            backend.submit(third.requestId, fixture.browserResponse(thirdJar), MEMBERSHIP_ORIGIN)
        }
        fixture.clock.advance(REQUEST_TTL_SECONDS)
        runBrowser()
        check(boundedStore.diagnostics().replayDigests == 1)
    }
}

private class FullFixture(
    beforeAgeValidation: () -> Unit = {},
    private val includeOptionalDocumentActors: Boolean = false,
    private val onMdlContext: ((OnlineResponseContext) -> Unit)? = null,
) : AutoCloseable {
    private val entropy = SystemEntropy()
    val clock = MutableClock(TEST_TIME)
    private val registryKey = entropy.p256KeyPair()
    private val rootKey = entropy.p256KeyPair()
    private val root = certificate("root", "root", rootKey, rootKey, true, 400)
    private val pid = issuer("pid", 401)
    private val membership = issuer("membership", 402)
    private val aspsp = issuer("aspsp", 403)
    val states = PaymentStateStore(clock)
    val store = EphemeralVerifierStore(clock)
    var membershipStatus = LocalStatus.VALID
    var pspAvailable = true
    private val proofBytes = byteArrayOf(4, 2)
    private val proofPolicy = AgeProofPolicy(sha256Hex(proofBytes), "a".repeat(64), "b".repeat(64), "c".repeat(64),
        "Longfellow-v0.9-circuit-7", TEST_TIME.minusSeconds(1), TEST_TIME.plusSeconds(3600))
    private val proofVerifier = AgeProofVerifier(clock, proofPolicy, mapOf(proofPolicy.circuitSha256 to proofBytes), object : AgeCircuitEngine {
        override fun loadVerifiedCircuit(bytes: ByteArray) = LoadedAgeCircuit { proof, _ ->
            beforeAgeValidation()
            bytes.contentEquals(proofBytes) && proof.contentEquals(proofBytes)
        }
    }) { AgeProofInputState.CURRENT }

    private val registry = SignedRpRegistryProjection(FULL_RUN, clock, registryKey.public, "synthetic-full-v1")
    private val intermediary = access(INTERMEDIARY, "RP-SYN-BROWSER-INTERMEDIARY", "browser-intermediary-request",
        "SYNTHETIC_BROWSER_INTERMEDIARY", INTERMEDIARY_ORIGIN, 411, downstream = FINAL_RP)
    private val final = access(FINAL_RP, "RP-SYN-DEMO-MEMBERSHIP-A", "membership-rp-a-request",
        "SYNTHETIC_DEMO_MEMBERSHIP", MEMBERSHIP_ORIGIN, 412, claims = setOf("given_name", "member"))
    private val age = access(AGE_RP, "RP-SYN-DEMO-MEMBERSHIP-B", "membership-rp-b-request",
        "SYNTHETIC_DEMO_MEMBERSHIP", MEMBERSHIP_ORIGIN, 413, claims = setOf("member"), predicates = setOf("age_at_least_18"))
    private val payment = access(PAYMENT_RP_ID, "RP-SYN-TS12-PAYMENT", "payment-rp-request",
        "SYNTHETIC_TS12_SCA", PAYMENT_ORIGIN, 414, types = Ts12TransactionType.entries.map { it.id }.toSet())
    private val mdl = if (includeOptionalDocumentActors) {
        access(MDL_RP, "RP-SYN-CAR-RENTAL-MDL", "car-rental-mdl-request",
            "SYNTHETIC_MDL_CAR_RENTAL", MDL_ORIGIN, 415, claims = MDL_CLAIMS.keys)
    } else null
    private val ehic = if (includeOptionalDocumentActors) {
        access(EHIC_RP, "RP-SYN-EU-HEALTH-EHIC", "eu-health-ehic-request",
            "SYNTHETIC_EHIC_HEALTH", EHIC_ORIGIN, 416, claims = EHIC_CLAIMS.keys)
    } else null
    private val access = listOfNotNull(intermediary, final, age, payment, mdl, ehic)
    private val statuses = access.associate { it.credentials.projection.rpId to "REGISTERED" }.toMutableMap()
    private var sequence = 0L
    private var previousDigest = "0".repeat(64)

    init { publish() }

    private val directory = Path.of("upstream/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications/docs/technical-specifications/api")
    val paymentPolicy = CanonicalJson.bytes(mapOf(
        "vct" to FullCredentialType.PSP_SCA.vct, "category" to "urn:eu:europa:ec:eudi:sua:sca",
        "transaction_data_types" to Ts12TransactionType.entries.associate { it.id to mapOf(
            "schema_sha256" to it.schemaSha256, "ui_labels" to mapOf("bg" to mapOf("title" to "Потвърди"), "en" to mapOf("title" to "Confirm")),
        ) }, "disclosure_policy" to mapOf("purpose" to "sca_authentication", "retain" to false),
    ))
    val connector = ScaConnector(clock, paymentRpProjection(registry, FULL_RUN),
        Ts12Catalogue(Ts12TransactionType.entries.associateWith { Files.readAllBytes(directory.resolve(it.fileName)) }),
        sha256Hex(paymentPolicy), { pspAvailable })
    private val credentialVerifier = FullSdJwtVerifier(clock, object : FullCredentialTrust {
        override fun issuer(type: FullCredentialType, now: Instant): FullIssuerBinding {
            val issuer = if (type == FullCredentialType.MEMBERSHIP) membership else aspsp
            return FullIssuerBinding(issuer.name, sha256Hex(issuer.key.public.encoded), TEST_TIME.plusSeconds(4_000), root.encoded)
        }
        override fun status(type: FullCredentialType, referenceUri: String, index: Int, now: Instant): LocalStatus {
            if (index != 7 || referenceUri != statusUri(type.issuerOrigin)) return LocalStatus.UNKNOWN
            return if (type == FullCredentialType.MEMBERSHIP) membershipStatus else LocalStatus.VALID
        }
    })
    private val pidValidation = ValidatedPidPresentation(
        clock,
        root.encoded,
        PidStatusProjection { uri, index, _ ->
            if (uri == statusUri("https://pid.bg-open-wallet.test") && index == 7) LocalStatus.VALID else LocalStatus.UNKNOWN
        },
        ValidationService(PidSdJwtIssuerTrust("https://pid.bg-open-wallet.test", listOf(pid.key.public.encoded))),
    )
    val ageBuilder = builder(age)
    private val intermediaryBuilder = builder(intermediary)
    private val paymentBuilder = builder(payment)
    private val mdlBuilder = mdl?.let(::builder)
    private val ehicBuilder = ehic?.let(::builder)
    private val mdlValidation = mdl?.let {
        OnlinePresentationValidation { presentation, context ->
            onMdlContext?.invoke(context)
            when (presentation) {
                "valid-mdl" -> VerifiedPresentation(ValidationObservation.SUCCESS, setOf("VALIDATED"), MDL_CLAIMS)
                "overdisclosed" -> VerifiedPresentation(
                    ValidationObservation.SUCCESS,
                    setOf("VALIDATED"),
                    MDL_CLAIMS + ("birth_date" to "1990-01-01"),
                )
                else -> VerifiedPresentation(ValidationObservation.POLICY_INVALID, setOf("POLICY_INVALID"))
            }
        }
    }
    private val ehicValidation = ehic?.let {
        OnlinePresentationValidation { presentation, _ ->
            when (presentation) {
                "valid-ehic" -> VerifiedPresentation(ValidationObservation.SUCCESS, setOf("VALIDATED"), EHIC_CLAIMS)
                "overdisclosed" -> VerifiedPresentation(
                    ValidationObservation.SUCCESS,
                    setOf("VALIDATED"),
                    EHIC_CLAIMS + ("family_name" to "Demo"),
                )
                else -> VerifiedPresentation(ValidationObservation.POLICY_INVALID, setOf("POLICY_INVALID"))
            }
        }
    }
    val backend = newBackend(store = store)
    val browserIntent = PresentationIntent(BROWSER_INTERMEDIARY_ROUTE, setOf("given_name", "member"))

    fun newBackend(
        intermediary: OnlineRequestBuilder = intermediaryBuilder,
        payment: OnlineRequestBuilder = paymentBuilder,
        store: EphemeralVerifierStore = EphemeralVerifierStore(clock),
    ) = PresentationBackend(FULL_RUN, clock, OnlineRequestBuilder(clock, entropy, verifierCredentials(), byteArrayOf(9)),
        registry, pidValidation, store, entropy, FullPresentationLanes(registry, credentialVerifier, intermediary,
            payment, connector, states, ageBuilder, proofVerifier, paymentPolicy,
            mdlBuilder, mdlValidation, ehicBuilder, ehicValidation))

    fun browser() = backend.start(browserIntent)
    fun paymentIntent(data: String = transaction(Ts12TransactionType.PAYMENT, PAYMENT_PAYLOAD)) =
        PresentationIntent(PAYMENT_SCA_ROUTE, emptySet(), data)
    fun payment(data: String = transaction(Ts12TransactionType.PAYMENT, PAYMENT_PAYLOAD)) = backend.start(paymentIntent(data))

    fun transaction(type: Ts12TransactionType, payload: String): String = b64Url(
        """{"type":"${type.id}","credential_ids":["sca"],"transaction_data_hashes_alg":["sha-256"],"payload":$payload}""".toByteArray(US_ASCII),
    )

    fun request(jar: ByteArray): Map<String, Any?> =
        StrictJson.objectValue(Base64.getUrlDecoder().decode(jar.toString(US_ASCII).split('.')[1]))

    fun resignPayment(jar: ByteArray, body: Map<String, Any?>): ByteArray {
        val header = jar.toString(US_ASCII).substringBefore('.')
        val input = "$header.${b64Url(CanonicalJson.bytes(body))}"
        val signature = payment.credentials.signer.sign(input.toByteArray(US_ASCII))
        return "$input.${b64Url(signature)}".toByteArray(US_ASCII)
    }

    fun browserResponse(jar: ByteArray, audience: String = MEMBERSHIP_AUDIENCE): ByteArray {
        val body = request(jar)
        val nonce = body["nonce"] as String
        val pidVp = presentation(pid, "https://pid.bg-open-wallet.test", "urn:eudi:pid:1", audience, nonce, "given_name" to "Demo")
        val memberVp = presentation(membership, FullCredentialType.MEMBERSHIP.issuerOrigin, FullCredentialType.MEMBERSHIP.vct,
            audience, nonce, "member" to true)
        return encryptResponse(jar, CanonicalJson.bytes(mapOf("state" to body["state"], "origin" to MEMBERSHIP_ORIGIN,
            "aud" to audience, "vp_token" to mapOf("pid" to listOf(pidVp), "membership" to listOf(memberVp)))))
    }

    fun paymentResponse(jar: ByteArray): ByteArray {
        val body = request(jar)
        val data = (body["transaction_data"] as List<*>).single() as String
        val pspVp = presentation(aspsp, FullCredentialType.PSP_SCA.issuerOrigin, FullCredentialType.PSP_SCA.vct,
            body["client_id"] as String, body["nonce"] as String, null, mapOf(
                "jti" to b64Url(entropy.bytes(24)), "response_mode" to "direct_post.jwt",
                "amr" to listOf(mapOf("knowledge" to "pin_6_or_more_digits"), mapOf("possession" to "other")),
                "transaction_data_hashes" to listOf(b64Url(sha256(data.toByteArray(US_ASCII)))),
                "transaction_data_hashes_alg" to "sha-256",
            ))
        return encryptResponse(jar, CanonicalJson.bytes(mapOf("state" to body["state"], "vp_token" to mapOf("sca" to listOf(pspVp)))))
    }

    fun ageResponse(session: PortalPresentation, jar: ByteArray): ByteArray {
        val body = request(jar)
        val wire = CBORObject.NewArray()
        listOf(AGE_PROOF_PROFILE, 1, proofPolicy.parameterVersion, proofPolicy.circuitSha256, proofPolicy.definitionSha256,
            proofPolicy.stateSha256, proofPolicy.deploymentSha256, session.requestId, MEMBERSHIP_ORIGIN,
            body["client_id"], body["nonce"], sha256Hex(jar), proofBytes).forEach { wire.Add(CBORObject.FromObject(it)) }
        return encryptResponse(jar, CanonicalJson.bytes(mapOf("state" to body["state"],
            "vp_token" to mapOf("age_proof" to listOf(b64Url(wire.EncodeToBytes()))))))
    }

    fun setStatus(rpId: String, status: String) { statuses[rpId] = status; publish() }

    fun refuses(expected: RefusalCode, action: () -> Any?) {
        val failure = runCatching(action).exceptionOrNull()
        check(failure is VerifierRefusal && failure.code == expected) { "expected $expected but got $failure" }
    }

    private fun publish() {
        val now = clock.instant()
        val records = access.map { registrar ->
            val rp = registrar.credentials.projection
            val scope = checkNotNull(rp.full)
            val fields = mapOf(
                "rp_id" to rp.rpId, "service_id" to rp.serviceId, "service_instance_id" to rp.serviceInstanceId,
                "intended_use" to rp.intendedUse, "policy_version" to rp.policyVersion,
            )
            fields + mapOf(
                "status" to statuses.getValue(rp.rpId), "use_case_id" to registrar.useCase, "channel" to "ONLINE_OPENID4VP",
                "allowed_attributes" to rp.allowedClaims.sorted(), "allowed_downstream_rp" to scope.allowedDownstreamRp,
                "allowed_transaction_types" to scope.transactionTypes.sorted(), "allowed_predicates" to scope.predicates.sorted(),
                "origin" to scope.origin, "audience" to scope.audience, "access_certificate_reference" to mapOf(
                    "issuer_key_id" to "rp-access-ca", "leaf_key_id" to scope.leafKeyId, "status" to "VALID",
                    "leaf_der_sha256" to rp.leafDerSha256, "leaf_spki_sha256" to rp.leafSpkiSha256,
                    "crl_distribution_point" to "https://trust.bg-open-wallet.test/rp-access/$FULL_RUN/crl.crl",
                    "crl_sha256" to "a".repeat(64), "not_before" to TEST_TIME.minusSeconds(60).toString(),
                    "not_after" to TEST_TIME.plusSeconds(3600).toString(),
                    "crl_this_update" to TEST_TIME.toString(), "crl_next_update" to TEST_TIME.plusSeconds(3_600).toString(),
                    "binding" to fields + ("allowed_attributes_sha256" to sha256Hex(CanonicalJson.bytes(mapOf(
                        "domain" to "BGOW_RP_ALLOWED_ATTRIBUTES_V1", "allowed_attributes" to rp.allowedClaims.sorted(),
                    )))),
                ),
            )
        }
        val decision = mapOf("registry_profile" to "synthetic-rp-registry-v1", "registration_certificate" to "DISABLED",
            "records" to records)
        val compact = signed(mapOf("alg" to "ES256", "kid" to "rp-projection-signer.${b64Url(sha256(registryKey.public.encoded))}",
            "typ" to "application/vnd.bg-open-wallet.rp-registry-projection.v1+jws"), mapOf(
            "profile_id" to "synthetic-full-v1", "run_id" to FULL_RUN, "sequence" to sequence,
            "previous_digest" to previousDigest, "issued_at" to now.toString(), "expires_at" to now.plusSeconds(86_400).toString(),
            "payload_digest" to sha256Hex(CanonicalJson.bytes(decision)), "payload" to decision,
        ), registryKey).toByteArray(US_ASCII)
        registry.accept(listOf(compact))
        sequence++
        previousDigest = sha256Hex(compact)
    }

    private fun presentation(
        issuer: Issuer, origin: String, vct: String, audience: String, nonce: String, claim: Pair<String, Any>?,
        extra: Map<String, Any?> = emptyMap(),
    ): String {
        val holder = entropy.p256KeyPair()
        val public = requireP256(holder.public)
        val jwk = mapOf("kty" to "EC", "crv" to "P-256", "x" to b64Url(fixedUnsigned(public.w.affineX)),
            "y" to b64Url(fixedUnsigned(public.w.affineY)))
        val disclosure = claim?.let { b64Url(CanonicalJson.bytes(listOf(b64Url(entropy.bytes(16)), it.first, it.second))) }
        val digests = listOf(b64Url(sha256((disclosure ?: "undisclosed").toByteArray(US_ASCII))))
        val kid = if (issuer == pid) "pid-sd-jwt-signer.${b64Url(sha256(issuer.key.public.encoded))}" else issuer.name
        val payload = buildMap<String, Any?> {
            put("_sd", digests)
            put("_sd_alg", "sha-256")
            put("cnf", mapOf("jwk" to jwk))
            if (vct == FullCredentialType.MEMBERSHIP.vct) {
                put("disclosure_policy", mapOf(
                    "catalogue_reference" to "cat-full-test-1",
                    "claims" to listOf("member"),
                    "rulebook" to "synthetic-membership-v1",
                    "standard_pin" to "a".repeat(64),
                ))
            }
            put("iss", origin)
            put("vct", vct)
            put("iat", TEST_TIME.epochSecond)
            put("nbf", TEST_TIME.epochSecond)
            put("exp", TEST_TIME.epochSecond + 3_600)
            put("status", mapOf("status_list" to mapOf("uri" to statusUri(origin), "idx" to 7)))
        }
        val token = signed(mapOf("alg" to "ES256", "typ" to "dc+sd-jwt", "kid" to kid,
            "x5c" to listOf(B64_STANDARD.encodeToString(issuer.cert.encoded))), payload, issuer.key)
        val sd = if (disclosure == null) "$token~" else "$token~$disclosure~"
        return sd + signed(mapOf("alg" to "ES256", "typ" to "kb+jwt"), mapOf(
            "aud" to audience, "nonce" to nonce, "iat" to TEST_TIME.epochSecond,
            "sd_hash" to b64Url(sha256(sd.toByteArray(US_ASCII))),
        ) + extra, holder)
    }

    private fun statusUri(origin: String) = "$origin/status/test"
    private data class Issuer(val name: String, val key: KeyPair, val cert: X509Certificate)
    private fun issuer(name: String, serial: Long): Issuer {
        val key = entropy.p256KeyPair()
        return Issuer(name, key, certificate("root", name, key, rootKey, false, serial))
    }

    private data class Registration(val useCase: String, val credentials: OnlineRequestCredentials)
    private fun access(rpId: String, useCase: String, namespace: String, purpose: String, origin: String, serial: Long,
        claims: Set<String> = emptySet(), downstream: String? = null, types: Set<String> = emptySet(),
        predicates: Set<String> = emptySet(),
    ): Registration {
        val key = entropy.p256KeyPair()
        val leaf = certificate("root", rpId, key, rootKey, false, serial).encoded
        val keyId = "$namespace-signer.${b64Url(sha256(key.public.encoded))}"
        val binding = ProjectionBinding(rpId, "urn:bgow:synthetic:service:$namespace", "$rpId-v1", purpose,
            "$rpId-policy-v1", claims, sha256Hex(leaf), sha256Hex(key.public.encoded),
            FullRpScope(origin, origin, keyId, downstream, types, predicates))
        return Registration(useCase, OnlineRequestCredentials(leaf, listOf(leaf), root.encoded,
            LocalEs256Signer.fromPkcs8(key.private.encoded, key.public), binding))
    }

    private fun builder(registration: Registration) = OnlineRequestBuilder(clock, entropy, registration.credentials, byteArrayOf(9),
        OnlineResponseAgreements { id, nonce ->
            val pair = entropy.p256KeyPair()
            val public = requireP256(pair.public)
            object : OnlineResponseAgreement {
                override val keyId = id
                override val x = b64Url(fixedUnsigned(public.w.affineX))
                override val y = b64Url(fixedUnsigned(public.w.affineY))
                override fun decrypt(compact: ByteArray) = ResponseEncryption.decrypt(compact, keyId, nonce, pair.private.encoded)
                override fun discard() { runCatching { pair.private.destroy() } }
            }
        })
    override fun close() = proofVerifier.close()
}
