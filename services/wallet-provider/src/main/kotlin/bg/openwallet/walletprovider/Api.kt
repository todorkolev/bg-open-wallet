package bg.openwallet.walletprovider

import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.Application
import io.ktor.server.application.call
import io.ktor.server.request.receiveChannel
import io.ktor.server.response.respondBytes
import io.ktor.server.response.header
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.route
import io.ktor.server.routing.routing
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.core.readBytes
import io.ktor.utils.io.readRemaining
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.cancel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlin.coroutines.resumeWithException
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.withTimeout
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.time.Duration
import java.time.Instant

internal const val WALLET_ATTESTATION_RELEASE_WINDOW_MS = 5_000L
internal const val WALLET_ATTESTATION_RELEASE_WINDOW_MAX_MS = 5_100L

fun Application.walletProviderApi(
    service: WalletProviderService,
    lifecycle: WalletLifecycleService? = null,
    notificationWorker: LifecycleNotificationWorker? = null,
    trustedProxyCidrs: List<String> = emptyList(),
    selfCareMailboxUrl: String = System.getenv("BGOW_SELFCARE_MAILBOX_URL") ?: "https://mailbox.bg-open-wallet.test/",
    coverReleaseDelay: Duration = Duration.ofMillis(WALLET_ATTESTATION_RELEASE_WINDOW_MS),
    coverReleaseWindowMax: Duration = if (coverReleaseDelay > Duration.ZERO) {
        coverReleaseDelay.plusMillis(WALLET_ATTESTATION_RELEASE_WINDOW_MAX_MS - WALLET_ATTESTATION_RELEASE_WINDOW_MS)
    } else Duration.ZERO,
    coverNanoTime: () -> Long = System::nanoTime,
    coverDelay: suspend (Duration) -> Unit = { delay((it.toNanos() + 999_999) / 1_000_000) },
    coverProcessingTimeout: Duration = when {
        coverReleaseDelay >= Duration.ofMillis(100) -> coverReleaseDelay.minusMillis(50)
        coverReleaseDelay > Duration.ZERO -> coverReleaseDelay
        else -> Duration.ofSeconds(30)
    },
    internalMtlsEnabled: Boolean = false,
    publicAttestationH2Enabled: Boolean = false,
) {
    val clientResolver = LifecycleClientResolver(trustedProxyCidrs)
    attributes.put(TRUSTED_INGRESS_ATTRIBUTE, trustedProxyCidrs.isNotEmpty())
    notificationWorker?.install(this)
    service.rightsIntakeQueues?.install(this)
    service.verifierStatusPublisher?.install(this)
    routing {
        SelfCareBffServer(service.selfCare, trustedProxyCidrs, selfCareMailboxUrl, service.selfCareHost).mount(this)
        get("/livez") {
            healthResponse {
                call.rejectUnexpectedHealthRequest()
                call.respondText("{\"status\":\"live\"}", ContentType.Application.Json)
            }
        }
        get("/readyz") {
            healthResponse {
                call.rejectUnexpectedHealthRequest()
                if (service.ready()) {
                    call.respondText("{\"status\":\"ready\"}", ContentType.Application.Json)
                } else {
                    call.respondText(
                        "{\"status\":\"not-ready\"}", ContentType.Application.Json, HttpStatusCode.ServiceUnavailable,
                    )
                }
            }
        }
        service.selfCare?.let { selfCare ->
            SELFCARE_REQUEST_FIELDS.forEach { (operation, fields) ->
                post("/v1/selfcare/$operation") {
                    call.response.header(HttpHeaders.CacheControl, "no-store")
                    call.response.header("Referrer-Policy", "no-referrer")
                    call.response.header("X-Content-Type-Options", "nosniff")
                    val (payload, status) = try {
                        if (call.request.headers.getAll(HttpHeaders.Origin) != listOf("https://${service.selfCareHost}")) {
                            throw SelfCareRejected("ORIGIN_REJECTED")
                        }
                        call.requireJsonContentType()
                        val request = call.receiveSelfCareObject(fields, if (operation == "lifecycle/start") setOf("action") else fields)
                        selfCare.handle(
                            operation, request, call.request.local.remoteHost,
                            call.request.headers.getAll(HttpHeaders.Authorization)?.singleOrNull(),
                            call.request.headers.getAll("X-CSRF-Token")?.singleOrNull(),
                        ) to HttpStatusCode.OK
                    } catch (error: SelfCareRejected) {
                        Json.objectOf("error" to Json.quote(error.code)) to HttpStatusCode.BadRequest
                    } catch (e: CancellationException) {
                        throw e
                    } catch (_: RuntimeException) {
                        "{\"error\":\"REQUEST_REJECTED\"}" to HttpStatusCode.BadRequest
                    }
                    call.respondText(payload, ContentType.Application.Json, status)
                }
            }
        }
        get("/internal/v1/w2w/verifier-unit-status") {
            publicResponse {
                service.requireVerifierProfile()
                if (call.request.queryParameters.names().isNotEmpty()) throw WalletProviderException("W2W_REQUEST_INVALID")
                Json.objectOf("signed_status" to Json.quote(service.verifierStatus()))
            }
        }
        post("/v1/w2w/verifier-provisioning") {
            publicResponse {
                service.requireVerifierProfile()
                call.requireJsonContentType()
                call.rejectUnexpectedRequest(setOf(
                    "host", "user-agent", "accept", "accept-encoding", "content-type", "content-length", "authorization",
                ))
                call.receiveObject(emptySet())
                service.provisionVerifier(call.request.headers.getAll(HttpHeaders.Authorization)?.singleOrNull())
            }
        }
        post("/v1/bootstrap") {
            publicResponse {
                call.requireJsonContentType()
                call.rejectUnexpectedRequest(BOOTSTRAP_AND_SESSION_HEADERS)
                val request = call.receiveObject(setOf("attempt_id", "binding_secret"), setOf())
                val result = service.startBootstrap(
                    StartBootstrapCommand(request.optionalString("attempt_id"), request.optionalString("binding_secret")),
                )
                Json.objectOf(
                    "account_handle" to Json.quote(result.accountHandle),
                    "attempt_id" to Json.quote(result.attemptId),
                    "binding_secret" to Json.quote(result.bindingSecret),
                    "device_challenge" to Json.quote(result.deviceChallenge),
                    "expires_at" to Json.quote(result.expiresAt.toString()),
                    "unit_handle" to Json.quote(result.unitHandle),
                    "webauthn_challenge" to Json.quote(result.webauthnChallenge),
                )
            }
        }
        post("/v1/bootstrap/activate") {
            publicResponse {
                call.requireJsonContentType()
                call.rejectUnexpectedRequest(BOOTSTRAP_AND_SESSION_HEADERS)
                val registrationFields = setOf("attestation_object", "client_data_json")
                val commonFields = setOf("attempt_id", "binding_secret") +
                    if (service.fullSelfCareEnabled) emptySet() else registrationFields
                val syntheticFields = setOf("device_evidence", "device_evidence_signature")
                val request = call.receiveObject(
                    commonFields + syntheticFields + "physical_device_evidence", commonFields,
                )
                val physical = "physical_device_evidence" in request.fields
                val evidenceFields = if (physical) setOf("physical_device_evidence") else syntheticFields
                if (request.fields.keys != commonFields + evidenceFields) throw WalletProviderException("WUA_REQUEST_INVALID")
                val physicalEvidence = if (physical) {
                    request.fields["physical_device_evidence"] as? JsonValue.Object
                        ?: throw WalletProviderException("WUA_REQUEST_INVALID")
                } else null
                val command = ActivateCommand(
                    request.string("attempt_id"),
                    request.string("binding_secret"),
                    if (service.fullSelfCareEnabled) byteArrayOf() else Encoding.decodeBase64Url(request.string("client_data_json")),
                    if (service.fullSelfCareEnabled) byteArrayOf() else Encoding.decodeBase64Url(request.string("attestation_object")),
                    if (physical) byteArrayOf() else Encoding.decodeBase64Url(request.string("device_evidence")),
                    if (physical) byteArrayOf() else Encoding.decodeBase64Url(request.string("device_evidence_signature")),
                    physicalEvidence,
                )
                val result = try {
                    service.activate(command)
                } catch (error: WalletProviderException) {
                    if (!physical && error.code == "WUA_NON_SYNTHETIC_ADMISSION_REJECTED") {
                        throw WalletProviderException("WUA_BINDING_FAILED")
                    }
                    throw error
                }
                Json.objectOf(
                    "account_handle" to Json.quote(result.accountHandle),
                    "credential_flow_ka_count" to result.credentialFlowKaCount.toString(),
                    "credential_flow_wia_count" to result.credentialFlowWiaCount.toString(),
                    "idempotent_replay" to result.idempotentReplay.toString(),
                    "session_expires_at" to (result.sessionExpiresAt?.let { Json.quote(it.toString()) } ?: "null"),
                    "session_handle" to (result.sessionHandle?.let(Json::quote) ?: "null"),
                    "session_token" to (result.sessionToken?.let(Json::quote) ?: "null"),
                    "state" to Json.quote(result.state.name),
                    "unit_handle" to Json.quote(result.unitHandle),
                )
            }
        }
        post("/v1/unit/credential-attestations/wallet-instance") {
            publicResponse(explicitInvalidRequest = true) {
                call.requireJsonContentType()
                call.rejectUnexpectedRequest(MOBILE_CREDENTIAL_HEADERS)
                val unit = service.authenticateMobileCredentialAttestation(call.mobileAuthorization())
                val request = parseRequestObject(strictUtf8(call.receiveBoundedBody(limit = 8192)),
                    setOf("jwk", "proof_jwt", "key_proof", "unit_authorization_proof"), setOf("jwk"))
                val proofJwt = request.optionalString("proof_jwt")
                val keyProof = request.optionalString("key_proof")
                if (proofJwt != null && keyProof != null) throw WalletProviderException("WUA_REQUEST_INVALID")
                val compact = service.mobileWalletInstanceAttestation(
                    unit, mobilePublicKey(request.fields["jwk"]), proofJwt ?: keyProof, request.optionalString("unit_authorization_proof"),
                )
                Json.objectOf("wallet_instance_attestation" to Json.quote(compact))
            }
        }
        post("/v1/unit/credential-attestations/key") {
            publicResponse(explicitInvalidRequest = true) {
                call.requireJsonContentType()
                call.rejectUnexpectedRequest(MOBILE_CREDENTIAL_HEADERS)
                val unit = service.authenticateMobileCredentialAttestation(call.mobileAuthorization())
                val fields = setOf("nonce", "keys")
                val request = parseRequestObject(strictUtf8(call.receiveBoundedBody(limit = 6 * 1024 * 1024)),
                    fields + setOf("key_proofs", "hardware_attestation"), fields)
                val keys = (request.fields["keys"] as? JsonValue.Array)?.values
                    ?.takeIf { it.size in 1..MAX_MOBILE_HOLDER_KEYS_PER_REQUEST } ?: throw WalletProviderException("WUA_REQUEST_INVALID")
                val nonce = request.string("nonce").takeIf {
                    it.length in 1..MAX_MOBILE_NONCE_BYTES && it.matches(Regex("[A-Za-z0-9_.-]+"))
                } ?: throw WalletProviderException("WUA_REQUEST_INVALID")
                val proofs = request.fields["key_proofs"]?.let { field ->
                    val values = (field as? JsonValue.Array)?.values?.takeIf { it.size == keys.size }
                        ?: throw WalletProviderException("WUA_REQUEST_INVALID")
                    values.map { (it as? JsonValue.StringValue)?.value ?: throw WalletProviderException("WUA_REQUEST_INVALID") }
                }
                val hardware = request.fields["hardware_attestation"]?.let {
                    it as? JsonValue.Object ?: throw WalletProviderException("WUA_REQUEST_INVALID")
                }
                val compact = service.mobileKeyAttestation(unit, nonce, keys.map(::mobilePublicKey), proofs, hardware)
                Json.objectOf("key_attestation" to Json.quote(compact))
            }
        }
        get("/v1/unit/trust-list") {
            publicResponse(explicitInvalidRequest = true) {
                call.rejectUnexpectedRequest(MOBILE_CREDENTIAL_HEADERS)
                if (call.receiveBoundedBody(limit = 1).isNotEmpty()) throw WalletProviderException("WUA_REQUEST_INVALID")
                Json.objectOf("trust_list" to Json.quote(service.mobileTrustList(call.mobileAuthorization())))
            }
        }
        // Android's trust-list request uses an authenticated POST with an empty JSON object.
        post("/v1/unit/trust-list") {
            publicResponse(explicitInvalidRequest = true) {
                call.requireJsonContentType()
                call.rejectUnexpectedRequest(MOBILE_CREDENTIAL_HEADERS)
                parseRequestObject(strictUtf8(call.receiveBoundedBody(limit = 16)), emptySet())
                Json.objectOf("trust_list" to Json.quote(service.mobileTrustList(call.mobileAuthorization())))
            }
        }
        post("/v1/unit/session/challenge") {
            publicResponse {
                call.requireJsonContentType()
                call.rejectUnexpectedRequest(BOOTSTRAP_AND_SESSION_HEADERS)
                val request = parseRequestObject(strictUtf8(call.receiveBoundedBody(limit = 1024)), setOf("unit_handle"))
                val challenge = service.issueUnitSessionChallenge(request.string("unit_handle"), clientResolver.lifecycleSource(call))
                Json.objectOf(
                    "challenge" to Json.quote(challenge.value),
                    "challenge_id" to Json.quote(challenge.id),
                    "expires_at" to Json.quote(challenge.expiresAt.toString()),
                )
            }
        }
        post("/v1/unit/session/reauthenticate") {
            publicResponse {
                call.requireJsonContentType()
                call.rejectUnexpectedRequest(BOOTSTRAP_AND_SESSION_HEADERS)
                val request = parseRequestObject(
                    strictUtf8(call.receiveBoundedBody(limit = 1024)),
                    setOf("challenge_id", "key_id", "proof_signature", "unit_handle"),
                )
                val session = service.reauthenticateUnitSession(
                    request.string("unit_handle"), request.string("challenge_id"), request.string("key_id"),
                    request.string("proof_signature"),
                )
                val unit = session.unit
                Json.objectOf(
                    "account_handle" to Json.quote(unit.accountHandle),
                    "session_expires_at" to Json.quote(unit.sessionExpiresAt.toString()),
                    "session_handle" to Json.quote(unit.sessionHandle),
                    "session_token" to Json.quote(session.token),
                    "state" to Json.quote(unit.state.name),
                    "unit_handle" to Json.quote(unit.unitHandle),
                )
            }
        }
        post("/v1/device-evidence/apple-assertion/challenge") {
            publicResponse {
                call.rejectUnexpectedRequest(APPLE_ASSERTION_HEADERS)
                val body = call.receiveBoundedBody(limit = 1024)
                if (body.isNotEmpty()) {
                    call.requireJsonContentType()
                    parseRequestObject(strictUtf8(body), emptySet())
                }
                val challenge = service.issueAppleAppAttestChallenge(
                    call.request.headers.getAll(HttpHeaders.Authorization)?.singleOrNull(),
                )
                Json.objectOf(
                    "challenge_id" to Json.quote(challenge.id),
                    "challenge" to Json.quote(challenge.value),
                    "expires_at" to Json.quote(challenge.expiresAt.toString()),
                )
            }
        }
        post("/v1/device-evidence/apple-assertion") {
            publicResponse {
                call.requireJsonContentType()
                call.rejectUnexpectedRequest(APPLE_ASSERTION_HEADERS)
                val fields = setOf("challenge_id", "key_id", "assertion_object")
                val request = parseRequestObject(
                    strictUtf8(call.receiveBoundedBody(limit = 16_384)), fields + "request_sha256", fields,
                )
                service.verifyAppleAppAttestAssertion(
                    call.request.headers.getAll(HttpHeaders.Authorization)?.singleOrNull(),
                    request.string("challenge_id"),
                    request.string("key_id"),
                    request.string("assertion_object"),
                    request.optionalString("request_sha256"),
                )
            }
        }
        if (!internalMtlsEnabled) {
            post("/internal/v1/issuer-nonces") {
                internalResponse {
                    call.requireJsonContentType()
                    call.rejectUnexpectedRequest(
                        setOf(
                            "host", "user-agent", "accept", "accept-encoding", "content-type", "content-length",
                            "x-bgow-issuer-timestamp", "x-bgow-issuer-signature",
                        ),
                    )
                    val timestamp = call.request.headers["X-BGOW-Issuer-Timestamp"]
                        ?: throw WalletProviderException("WUA_ISSUER_AUTHENTICATION_FAILED")
                    val signature = call.request.headers["X-BGOW-Issuer-Signature"]?.let(Encoding::decodeBase64Url)
                        ?: throw WalletProviderException("WUA_ISSUER_AUTHENTICATION_FAILED")
                    val body = call.receiveBoundedBody(error = "WUA_ISSUER_NONCE_INVALID")
                    val (receiptId, expiresAt) = service.handleIssuerNonceCallback(body, timestamp, signature)
                    Json.objectOf(
                        "expires_at" to Json.quote(expiresAt.toString()),
                        "receipt_id" to Json.quote(receiptId),
                    )
                }
            }
        }
        if (!publicAttestationH2Enabled) {
            route("/proof-of-age/v1/{run_id}/wallet-attestations") {
                handle {
                    canonicalAttestationResponse(
                        service = service,
                        coverReleaseDelay = coverReleaseDelay,
                        coverReleaseWindowMax = coverReleaseWindowMax,
                        coverNanoTime = coverNanoTime,
                        coverDelay = coverDelay,
                        coverProcessingTimeout = coverProcessingTimeout,
                    ) { encoded, earliestReleaseAt ->
                        if (call.request.local.method != io.ktor.http.HttpMethod.Post) {
                            throw WalletProviderException("WUA_WIA_WIRE_INVALID")
                        }
                        service.requireRun(call.parameters["run_id"] ?: throw WalletProviderException("WUA_BINDING_FAILED"))
                        call.requireExactContentType(WALLET_ATTESTATION_REQUEST_MEDIA_TYPE)
                        val presentedHeaders = orderedHeaderNames(call.request.headers)
                        if (call.request.queryParameters.names().isNotEmpty() ||
                            presentedHeaders != WALLET_ATTESTATION_HEADERS
                        ) throw WalletProviderException("WUA_WIA_WIRE_INVALID")
                        if (call.request.headers.getAll(HttpHeaders.ContentEncoding)?.singleOrNull() != BGOW_PAD_CONTENT_ENCODING ||
                            call.request.headers.getAll(HttpHeaders.AcceptEncoding)?.singleOrNull() != BGOW_PAD_CONTENT_ENCODING ||
                            call.request.headers.getAll(HttpHeaders.CacheControl)?.singleOrNull() != "no-store" ||
                            call.request.headers.getAll(HttpHeaders.ContentLength)?.singleOrNull() != WALLET_ATTESTATION_BODY_BYTES.toString() ||
                            encoded.size != WALLET_ATTESTATION_BODY_BYTES
                        ) throw WalletProviderException("WUA_WIA_WIRE_INVALID")
                        val authorization = call.request.headers.getAll(WALLET_UNIT_AUTHORIZATION)?.singleOrNull()
                            ?: throw WalletProviderException("WUA_BINDING_FAILED")
                        val inner = BgowPad.decode(encoded, WALLET_ATTESTATION_BODY_BYTES)
                        val text = strictUtf8(inner)
                        val baseFields = setOf(
                            "c_nonce", "credential_format", "issuance_process_id", "ordered_target_public_keys",
                            "profile_id", "target_issuer", "device_evidence", "device_evidence_signature",
                        )
                        val request = try {
                            parseRequestObject(text, baseFields + "hardware_attestation", baseFields)
                        } catch (_: WalletProviderException) {
                            throw WalletProviderException("WUA_WIA_WIRE_INVALID")
                        }
                        if (Json.canonical(request) != text) throw WalletProviderException("WUA_WIA_WIRE_INVALID")
                        service.requireProfile(request.string("profile_id"))
                        val targetKeys = (request.fields["ordered_target_public_keys"] as? JsonValue.Array)?.values?.map { value ->
                            val jwk = value as? JsonValue.Object ?: throw WalletProviderException("WUA_KEY_BINDING_MISMATCH")
                            if (jwk.fields.keys != setOf("crv", "kty", "x", "y") || jwk.string("crv") != "P-256" ||
                                jwk.string("kty") != "EC"
                            ) throw WalletProviderException("WUA_KEY_BINDING_MISMATCH")
                            P256PublicJwk(jwk.string("x"), jwk.string("y")).requireValid()
                        } ?: throw WalletProviderException("WUA_KEY_BINDING_MISMATCH")
                        val kind = runCatching { IssuanceKind.valueOf(request.string("credential_format")) }.getOrNull()
                            ?: throw WalletProviderException("WUA_WIA_WIRE_INVALID")
                        val command = IssueCommand(
                            authorization, request.string("issuance_process_id"), kind, request.string("target_issuer"),
                            request.string("c_nonce"), targetKeys, Encoding.sha256Hex(inner),
                            TargetKeyDeviceEvidence(
                                Encoding.decodeBase64Url(request.string("device_evidence")),
                                Encoding.decodeBase64Url(request.string("device_evidence_signature")),
                            ),
                            walletAttestationEndpoint = "$WALLET_ATTESTATION_AUTHORITY/proof-of-age/v1/${call.parameters["run_id"]}/wallet-attestations",
                            earliestResponseReleaseAt = earliestReleaseAt,
                        )
                        val hardwareAttestation = request.fields["hardware_attestation"]?.let { value ->
                            value as? JsonValue.Object ?: throw WalletProviderException("WUA_WIA_WIRE_INVALID")
                        }
                        val result = if (hardwareAttestation != null) {
                            service.issueWithHttpHardwareAttestation(command, hardwareAttestation)
                        } else {
                            service.issue(command)
                        }
                        result
                    }
                }
            }
        }
        post("/v1/lifecycle/challenges") {
            publicResponse {
                call.requireJsonContentType()
                call.rejectUnexpectedRequest(LIFECYCLE_HEADERS)
                val processor = lifecycle ?: throw WalletProviderException("WUA_LIFECYCLE_UNAVAILABLE")
                val request = call.receiveObject(setOf("account_handle", "unit_handle"))
                val result = processor.issueChallenge(
                    request.string("account_handle"), request.string("unit_handle"), clientResolver.lifecycleSource(call),
                )
                Json.objectOf(
                    "challenge" to Json.quote(result.challenge),
                    "challenge_id" to Json.quote(result.challengeId),
                    "expires_at" to Json.quote(result.expiresAt.toString()),
                )
            }
        }
        post("/v1/lifecycle/holds") {
            publicResponse {
                call.requireJsonContentType()
                call.rejectUnexpectedRequest(LIFECYCLE_HEADERS)
                val processor = lifecycle ?: throw WalletProviderException("WUA_LIFECYCLE_UNAVAILABLE")
                val request = call.receiveObject(LIFECYCLE_ASSERTION_FIELDS + "hold_id")
                val hold = processor.applyUserRequestedHold(
                    UserHoldCommand(request.string("hold_id"), request.holderAssertion(clientResolver.lifecycleSource(call))),
                )
                Json.objectOf(
                    "hold_id" to Json.quote(hold.holdId),
                    "state" to Json.quote("PROJECT_LOCAL_HOLD"),
                    "unit_handle" to Json.quote(hold.unitHandle),
                )
            }
        }
        post("/v1/lifecycle/terminal-revocations") {
            publicResponse {
                call.requireJsonContentType()
                call.rejectUnexpectedRequest(LIFECYCLE_HEADERS)
                val processor = lifecycle ?: throw WalletProviderException("WUA_LIFECYCLE_UNAVAILABLE")
                val request = call.receiveObject(LIFECYCLE_ASSERTION_FIELDS + setOf("binding", "command_id"))
                val result = processor.terminalize(
                    TerminalCommand(
                        request.string("command_id"), request.holderAssertion(clientResolver.lifecycleSource(call)), request.string("binding"),
                    ),
                )
                result.toJson()
            }
        }
        post("/v1/lifecycle/status") {
            publicResponse {
                call.requireJsonContentType()
                call.rejectUnexpectedRequest(LIFECYCLE_HEADERS)
                val processor = lifecycle ?: throw WalletProviderException("WUA_LIFECYCLE_UNAVAILABLE")
                val request = call.receiveObject(setOf("command_id"))
                processor.terminalStatus(request.string("command_id")).toJson()
            }
        }
        post("/v1/lifecycle/replacements") {
            publicResponse {
                call.requireJsonContentType()
                call.rejectUnexpectedRequest(LIFECYCLE_HEADERS)
                val processor = lifecycle ?: throw WalletProviderException("WUA_LIFECYCLE_UNAVAILABLE")
                val request = call.receiveObject(
                    LIFECYCLE_ASSERTION_FIELDS + setOf(
                        "attestation_key_handles", "attestation_references", "bootstrap_receipt_id", "key_handles",
                        "key_public_jwks", "predecessor_unit_handle", "recovery_credential_id", "recovery_x", "recovery_y",
                        "replacement_id", "successor_device_handle", "successor_unit_handle",
                    ),
                )
                val keyHandles = request.stringList("key_handles")
                val keyJwks = request.stringList("key_public_jwks")
                val attestationReferences = request.stringList("attestation_references")
                val attestationKeyHandles = request.stringList("attestation_key_handles")
                if (keyHandles.size != keyJwks.size || attestationReferences.size != attestationKeyHandles.size) {
                    throw WalletProviderException("WUA_REQUEST_INVALID")
                }
                val result = processor.admitSuccessor(
                    ReplacementBootstrap(
                        request.string("replacement_id"), request.string("bootstrap_receipt_id"),
                        request.string("predecessor_unit_handle"), request.string("successor_unit_handle"),
                        request.string("successor_device_handle"), request.string("account_handle"),
                        WebAuthnCredential(
                            request.string("recovery_credential_id"),
                            P256PublicJwk(request.string("recovery_x"), request.string("recovery_y"))
                                .requireValid("WUA_RECOVERY_ENROLLMENT_REQUIRED"),
                            0,
                        ),
                        keyHandles.indices.mapTo(linkedSetOf()) {
                            val parsed = Json.parse(keyJwks[it]) as? JsonValue.Object
                                ?: throw WalletProviderException("WUA_KEY_BINDING_MISMATCH")
                            if (parsed.fields.keys != setOf("crv", "kty", "x", "y") ||
                                parsed.string("crv") != "P-256" || parsed.string("kty") != "EC" ||
                                Json.canonical(parsed) != keyJwks[it]
                            ) throw WalletProviderException("WUA_KEY_BINDING_MISMATCH")
                            P256PublicJwk(parsed.string("x"), parsed.string("y")).requireValid()
                            AccountApprovedPublicKey(keyHandles[it], keyJwks[it])
                        },
                        attestationReferences.indices.mapTo(linkedSetOf()) {
                            AccountApprovedAttestation(attestationReferences[it], attestationKeyHandles[it])
                        },
                        request.holderAssertion(clientResolver.lifecycleSource(call)),
                    ),
                )
                Json.objectOf(
                    "predecessor_unit_handle" to Json.quote(result.predecessorUnitHandle),
                    "replacement_id" to Json.quote(result.replacementId),
                    "successor_state" to Json.quote(result.successorState.name),
                    "successor_unit_handle" to Json.quote(result.successorUnitHandle),
                )
            }
        }
        post("/internal/v1/lifecycle-poa-associations") {
            internalResponse {
                call.requireJsonContentType()
                val processor = lifecycle ?: throw WalletProviderException("WUA_LIFECYCLE_UNAVAILABLE")
                val request = call.receiveAuthorizedLifecycleObject(
                    processor,
                    setOf(
                        "association_id", "ka_expires_at", "ka_index", "ka_uri", "poa_expires_at",
                        "poa_indices", "poa_uris", "unit_handle", "wia_expires_at", "wia_index", "wia_uri",
                    ),
                    LifecycleWorkloadCapability.REGISTER_POA_ASSOCIATION,
                ) { LifecycleAuthorizationResource.Unit(it.string("unit_handle")) }
                val poaUris = request.stringList("poa_uris")
                val poaIndices = request.stringList("poa_indices")
                val poaExpires = request.stringList("poa_expires_at")
                if (poaUris.size != poaIndices.size || poaUris.size != poaExpires.size) {
                    throw WalletProviderException("WUA_REQUEST_INVALID")
                }
                val association = PoaStatusAssociation(
                    request.string("association_id"),
                    request.statusIndexRef("wia", StatusIndexKind.WIA_CLIENT_STATUS),
                    request.statusIndexRef("ka", StatusIndexKind.KA_KEY_STORAGE_STATUS),
                    poaUris.indices.map {
                        StatusIndexRef(
                            StatusIndexKind.PROOF_OF_AGE_STATUS, poaUris[it], poaIndices[it].toInt(),
                            Instant.parse(poaExpires[it]),
                        )
                    },
                )
                processor.registerPoaAssociation(request.string("unit_handle"), association)
                Json.objectOf(
                    "association_id" to Json.quote(association.associationId),
                    "poa_count" to association.poa.size.toString(),
                    "stored" to "true",
                )
            }
        }
        post("/internal/v1/lifecycle-certificate-handles") {
            internalResponse {
                call.requireJsonContentType()
                val processor = lifecycle ?: throw WalletProviderException("WUA_LIFECYCLE_UNAVAILABLE")
                val request = call.receiveAuthorizedLifecycleObject(
                    processor,
                    setOf("opaque_certificate_handle", "unit_handle"),
                    LifecycleWorkloadCapability.REGISTER_CERTIFICATE_HANDLE,
                ) { LifecycleAuthorizationResource.Unit(it.string("unit_handle")) }
                processor.registerOpaqueCertificateHandle(
                    request.string("unit_handle"), request.string("opaque_certificate_handle"),
                )
                Json.objectOf(
                    "opaque_certificate_handle" to Json.quote(request.string("opaque_certificate_handle")),
                    "stored" to "true",
                )
            }
        }
        post("/internal/v1/lifecycle-risk-holds") {
            internalResponse {
                call.requireJsonContentType()
                val processor = lifecycle ?: throw WalletProviderException("WUA_LIFECYCLE_UNAVAILABLE")
                val request = call.receiveAuthorizedLifecycleObject(
                    processor,
                    setOf("assessing_authority", "evidence_reference", "hold_id", "unit_handle"),
                    LifecycleWorkloadCapability.APPLY_RISK_HOLD,
                ) { LifecycleAuthorizationResource.Unit(it.string("unit_handle")) }
                val hold = processor.applyEvidenceBasedRiskHold(
                    RiskHoldCommand(
                        request.string("hold_id"), request.string("unit_handle"), request.string("evidence_reference"),
                        request.string("assessing_authority"),
                    ),
                )
                Json.objectOf(
                    "hold_id" to Json.quote(hold.holdId),
                    "unit_state" to Json.quote(processor.unit(hold.unitHandle)?.state?.name ?: "UNKNOWN"),
                    "user_request_accepted" to "false",
                )
            }
        }
        post("/internal/v1/lifecycle-notifications/status") {
            internalResponse {
                call.requireJsonContentType()
                val processor = lifecycle ?: throw WalletProviderException("WUA_LIFECYCLE_UNAVAILABLE")
                val request = call.receiveAuthorizedLifecycleObject(
                    processor,
                    setOf("command_id"),
                    LifecycleWorkloadCapability.READ_NOTIFICATION_STATUS,
                ) { LifecycleAuthorizationResource.TerminalCommand(it.string("command_id")) }
                val result = processor.notificationStatus(request.string("command_id"))
                Json.objectOf(
                    "delivery" to Json.quote(result.delivery.name),
                    "revocation_command_id" to Json.quote(result.revocationCommandId),
                    "revocation_progress" to Json.quote(result.revocationProgress.name),
                )
            }
        }
        post("/internal/v1/lifecycle-receipts") {
            internalResponse {
                call.requireJsonContentType()
                call.rejectUnexpectedRequest(LIFECYCLE_HEADERS)
                val processor = lifecycle ?: throw WalletProviderException("WUA_LIFECYCLE_UNAVAILABLE")
                val request = call.receiveObject(
                    setOf("command_id", "kind", "mac", "observed_at", "receipt_id", "subject"),
                )
                val receiptId = request.string("receipt_id")
                val commandId = request.string("command_id")
                val subject = request.string("subject")
                requireNoReceiptControlChars(receiptId, "receipt_id")
                requireNoReceiptControlChars(commandId, "command_id")
                requireNoReceiptControlChars(subject, "subject")
                processor.recordDownstreamReceipt(
                    AuthenticatedDownstreamReceipt(
                        receiptId, commandId,
                        DownstreamReceiptKind.valueOf(request.string("kind")), subject,
                        Instant.parse(request.string("observed_at")), Encoding.decodeBase64Url(request.string("mac")),
                    ),
                ).toJson()
            }
        }
        post("/internal/v1/replacement-receipts") {
            internalResponse {
                call.requireJsonContentType()
                call.rejectUnexpectedRequest(LIFECYCLE_HEADERS)
                val processor = lifecycle ?: throw WalletProviderException("WUA_LIFECYCLE_UNAVAILABLE")
                val request = call.receiveObject(
                    setOf(
                        "account_handle", "approved_attestation_key_handles", "approved_attestation_references",
                        "approved_key_handles", "approved_key_public_jwks", "issuer", "ka_expires_at", "ka_indices",
                        "ka_uris", "mac", "observed_at", "pid_reissuance_reference", "predecessor_unit_handle", "receipt_id",
                        "replacement_binding_sha256", "successor_unit_handle", "wia_expires_at", "wia_index", "wia_uri",
                    ),
                )
                val kaUris = request.stringList("ka_uris")
                val kaIndices = request.stringList("ka_indices")
                val kaExpires = request.stringList("ka_expires_at")
                if (kaUris.size != kaIndices.size || kaUris.size != kaExpires.size) {
                    throw WalletProviderException("WUA_REQUEST_INVALID")
                }
                val approvedKeyHandles = request.stringList("approved_key_handles")
                val approvedKeyJwks = request.stringList("approved_key_public_jwks")
                val approvedAttestationReferences = request.stringList("approved_attestation_references")
                val approvedAttestationHandles = request.stringList("approved_attestation_key_handles")
                if (approvedKeyHandles.size != approvedKeyJwks.size ||
                    approvedAttestationReferences.size != approvedAttestationHandles.size
                ) throw WalletProviderException("WUA_REQUEST_INVALID")
                val receiptId = request.string("receipt_id")
                val accountHandle = request.string("account_handle")
                val predecessorUnitHandle = request.string("predecessor_unit_handle")
                val successorUnitHandle = request.string("successor_unit_handle")
                val issuer = request.string("issuer")
                val pidReissuanceReference = request.string("pid_reissuance_reference")
                val wiaUri = request.string("wia_uri")
                val replacementBinding = request.string("replacement_binding_sha256")
                listOf(
                    "receipt_id" to receiptId,
                    "account_handle" to accountHandle,
                    "predecessor_unit_handle" to predecessorUnitHandle,
                    "successor_unit_handle" to successorUnitHandle,
                    "issuer" to issuer,
                    "pid_reissuance_reference" to pidReissuanceReference,
                    "wia_uri" to wiaUri,
                    "replacement_binding_sha256" to replacementBinding,
                ).forEach { (field, value) -> requireNoReceiptControlChars(value, field) }
                kaUris.forEach { requireNoReceiptControlChars(it, "ka_uris") }
                approvedKeyHandles.forEach { requireNoReceiptControlChars(it, "approved_key_handles") }
                approvedKeyJwks.forEach { requireNoReceiptControlChars(it, "approved_key_public_jwks") }
                approvedAttestationReferences.forEach { requireNoReceiptControlChars(it, "approved_attestation_references") }
                approvedAttestationHandles.forEach { requireNoReceiptControlChars(it, "approved_attestation_key_handles") }
                processor.recordReplacementReceipt(
                    AuthenticatedReplacementReceipt(
                        receiptId, accountHandle,
                        predecessorUnitHandle, successorUnitHandle,
                        issuer, pidReissuanceReference,
                        StatusIndexRef(
                            StatusIndexKind.WIA_CLIENT_STATUS, wiaUri,
                            request.string("wia_index").toInt(), Instant.parse(request.string("wia_expires_at")),
                        ),
                        kaUris.indices.map {
                            StatusIndexRef(
                                StatusIndexKind.KA_KEY_STORAGE_STATUS, kaUris[it], kaIndices[it].toInt(), Instant.parse(kaExpires[it]),
                            )
                        },
                        approvedKeyHandles.indices.mapTo(linkedSetOf()) {
                            AccountApprovedPublicKey(approvedKeyHandles[it], approvedKeyJwks[it])
                        },
                        approvedAttestationReferences.indices.mapTo(linkedSetOf()) {
                            AccountApprovedAttestation(approvedAttestationReferences[it], approvedAttestationHandles[it])
                        },
                        Instant.parse(request.string("observed_at")), Encoding.decodeBase64Url(request.string("mac")),
                        replacementBinding,
                    ),
                )
                Json.objectOf("receipt_id" to Json.quote(request.string("receipt_id")), "stored" to "true")
            }
        }
        if (!internalMtlsEnabled) {
            post("/internal/v1/poa/epoch-terminalization") {
                publicResponse(explicitInvalidRequest = true) {
                    call.requireJsonContentType()
                    call.rejectUnexpectedRequest(MOBILE_CREDENTIAL_HEADERS)
                    service.requireTerminalizationBearer(call.mobileAuthorization())
                    val raw = strictUtf8(call.receiveBoundedBody(limit = 2048))
                    val request = parseRequestObject(raw, setOf("access_token_jti", "epoch_id", "grant_jti",
                        "ka_sha256", "profile_id", "run_id", "wia_sha256"))
                    if (Json.canonical(request) != raw) throw WalletProviderException("WUA_REQUEST_INVALID")
                    service.terminalizeEpoch(request)
                }
            }
            post("/internal/v1/wia-ka-cleanups") {
                internalCleanupResponse {
                    call.requireJsonContentType()
                    val proof = call.requireWorkloadProof("WUA_BINDING_FAILED")
                    val body = call.receiveBoundedBody()
                    val request = parseRequestObject(
                        strictUtf8(body),
                        setOf("command_sha256", "issuance_id", "ka_sha256", "run_id", "wia_sha256"),
                    )
                    service.cleanup(
                        CleanupCommand(
                            request.string("command_sha256"), request.string("run_id"), request.string("issuance_id"),
                            request.string("wia_sha256"), request.string("ka_sha256"),
                        ),
                        proof, body,
                    ).compactReceipt
                }
            }
        }
        route("/v1/wus") {
            post {
                publicResponse {
                    call.requireJsonContentType()
                    service.rejectWusInvocation()
                }
            }
        }
    }
}

private val SELFCARE_ENROLLMENT_BINDING = setOf("accountReference", "attemptId")
private val SELFCARE_ASSERTION_FIELDS = setOf("challenge", "credentialId", "clientDataJSON", "authenticatorData", "signature")
internal val SELFCARE_REQUEST_FIELDS = mapOf(
    "enrollment/start" to SELFCARE_ENROLLMENT_BINDING + "bindingSecret",
    "enrollment/complete" to SELFCARE_ENROLLMENT_BINDING + setOf(
        "challenge", "credentialId", "clientDataJSON", "attestationObject", "confirmationCredentialId",
        "confirmationClientDataJSON", "confirmationAuthenticatorData", "confirmationSignature",
    ),
    "enrollment/cancel" to SELFCARE_ENROLLMENT_BINDING + "challenge",
    "auth/start" to setOf("accountReference"),
    "auth/complete" to SELFCARE_ASSERTION_FIELDS,
    "units" to emptySet(),
    "activation/start" to setOf("attemptId", "bindingSecret"),
    "activation/complete" to SELFCARE_ASSERTION_FIELDS,
    "lifecycle/start" to setOf("action", "unitReference"),
    "lifecycle/complete" to SELFCARE_ASSERTION_FIELDS,
)

private val LIFECYCLE_ASSERTION_FIELDS = setOf(
    "account_handle", "authenticator_data", "challenge_id", "client_data_json", "credential_id",
    "request_id", "signature", "unit_handle",
)

private fun JsonValue.Object.holderAssertion(observedSourceHandle: String) = HolderAssertion(
    string("request_id"), string("unit_handle"), string("account_handle"), string("credential_id"),
    string("challenge_id"), observedSourceHandle, Encoding.decodeBase64Url(string("client_data_json")),
    Encoding.decodeBase64Url(string("authenticator_data")), Encoding.decodeBase64Url(string("signature")),
)

private fun TerminalResult.toJson() = Json.objectOf(
    "command_id" to Json.quote(commandId),
    "pending_reasons" to pendingReasons.sorted().joinToString(prefix = "[", postfix = "]") { Json.quote(it) },
    "progress" to Json.quote(progress.name),
    "state" to Json.quote(state.name),
)

private suspend fun io.ktor.server.application.ApplicationCall.receiveObject(
    allowedFields: Set<String>,
    requiredFields: Set<String> = allowedFields,
): JsonValue.Object {
    return parseRequestObject(strictUtf8(receiveBoundedBody()), allowedFields, requiredFields)
}

internal suspend fun io.ktor.server.application.ApplicationCall.receiveSelfCareObject(
    fields: Set<String>, requiredFields: Set<String>,
): JsonValue.Object {
    val bytes = receiveChannel().readBoundedBytes(65_536) ?: throw SelfCareRejected("REQUEST_REJECTED")
    return parseRequestObject(strictUtf8(bytes), fields, requiredFields)
}

@Suppress("DEPRECATION")
internal suspend fun ByteReadChannel.readBoundedBytes(limit: Int): ByteArray? =
    readRemaining(limit.toLong() + 1).readBytes().takeIf { it.size <= limit }

private suspend fun io.ktor.server.application.ApplicationCall.receiveBoundedBody(
    limit: Int = 1_048_576,
    error: String = "WUA_REQUEST_INVALID",
): ByteArray = receiveChannel().readBoundedBytes(limit) ?: throw WalletProviderException(error)

private suspend fun io.ktor.server.application.ApplicationCall.receiveAuthorizedLifecycleObject(
    processor: WalletLifecycleService,
    allowedFields: Set<String>,
    capability: LifecycleWorkloadCapability,
    resource: (JsonValue.Object) -> LifecycleAuthorizationResource,
): JsonValue.Object {
    val proof = requireWorkloadProof("WUA_LIFECYCLE_AUTHENTICATION_FAILED")
    val body = receiveBoundedBody()
    val parsed = parseRequestObject(strictUtf8(body), allowedFields)
    processor.authorizeInternalCommand(proof, capability, resource(parsed), body)
    return parsed
}

private fun io.ktor.server.application.ApplicationCall.requireWorkloadProof(error: String): WalletWorkloadProof {
    rejectUnexpectedRequest(
        setOf(
            "host", "user-agent", "accept", "accept-encoding", "content-type", "content-length",
            "x-bgow-lifecycle-audience", "x-bgow-lifecycle-signature", "x-bgow-lifecycle-timestamp",
            "x-bgow-workload-credential", "x-bgow-workload-id",
        ),
    )
    fun header(name: String) = request.headers.getAll(name)?.singleOrNull() ?: throw WalletProviderException(error)
    return WalletWorkloadProof(
        header("X-BGOW-Workload-Credential"),
        header("X-BGOW-Workload-Id"),
        header("X-BGOW-Lifecycle-Audience"),
        header("X-BGOW-Lifecycle-Timestamp"),
        Encoding.decodeBase64Url(header("X-BGOW-Lifecycle-Signature")),
    )
}

private fun JsonValue.Object.statusIndexRef(prefix: String, kind: StatusIndexKind) = StatusIndexRef(
    kind, string("${prefix}_uri"), string("${prefix}_index").toInt(), Instant.parse(string("${prefix}_expires_at")),
)

internal fun parseRequestObject(
    text: String,
    allowedFields: Set<String>,
    requiredFields: Set<String> = allowedFields,
): JsonValue.Object {
    val result = Json.parse(text) as? JsonValue.Object ?: throw WalletProviderException("WUA_REQUEST_INVALID")
    if (!allowedFields.containsAll(result.fields.keys) || !result.fields.keys.containsAll(requiredFields)) {
        throw WalletProviderException("WUA_REQUEST_INVALID")
    }
    return result
}

private fun JsonValue.Object.optionalString(name: String): String? = when (val value = fields[name]) {
    null -> null
    is JsonValue.StringValue -> value.value
    else -> throw WalletProviderException("WUA_REQUEST_INVALID")
}

private fun io.ktor.server.application.ApplicationCall.rejectUnexpectedRequest(allowedHeaders: Set<String>) {
    if (request.queryParameters.names().isNotEmpty()) throw WalletProviderException("WUA_REQUEST_INVALID")
    val allowed = if (application.attributes.getOrNull(TRUSTED_INGRESS_ATTRIBUTE) == true) {
        allowedHeaders + INGRESS_HEADERS
    } else allowedHeaders
    if (request.headers.names().map(String::lowercase).any { it !in allowed }) {
        throw WalletProviderException("WUA_REQUEST_INVALID")
    }
}

private suspend fun io.ktor.server.application.ApplicationCall.rejectUnexpectedHealthRequest() {
    rejectUnexpectedRequest(HEALTH_HEADERS)
    receiveBoundedBody(limit = 0)
}

internal fun io.ktor.server.application.ApplicationCall.requireJsonContentType() {
    val declarations = request.headers.getAll(HttpHeaders.ContentType)
    if (declarations == null || declarations.size != 1) throw UnsupportedJsonContentTypeException()
    if (!MediaTypeParser(declarations.single()).isApplicationJson()) throw UnsupportedJsonContentTypeException()
}

private fun io.ktor.server.application.ApplicationCall.requireExactContentType(expected: String) {
    val declarations = request.headers.getAll(HttpHeaders.ContentType)
    if (declarations == null || declarations.size != 1 || declarations.single() != expected) {
        throw WalletProviderException("WUA_WIA_WIRE_INVALID")
    }
}

private fun strictUtf8(bytes: ByteArray): String = try {
    StandardCharsets.UTF_8.newDecoder()
        .onMalformedInput(CodingErrorAction.REPORT)
        .onUnmappableCharacter(CodingErrorAction.REPORT)
        .decode(ByteBuffer.wrap(bytes))
        .toString()
} catch (_: CharacterCodingException) {
    throw WalletProviderException("WUA_WIA_WIRE_INVALID")
}

/** RFC 9110 media-type, token, parameter, quoted-string and quoted-pair grammar. */
private class MediaTypeParser(private val value: String) {
    private var offset = 0

    fun isApplicationJson(): Boolean {
        skipOws()
        val type = token() ?: return false
        if (!take('/')) return false
        val subtype = token() ?: return false
        while (true) {
            skipOws()
            if (offset == value.length) {
                return type.equals("application", ignoreCase = true) && subtype.equals("json", ignoreCase = true)
            }
            if (!take(';')) return false
            skipOws()
            if (token() == null || !take('=')) return false
            if (!parameterValue()) return false
        }
    }

    private fun parameterValue(): Boolean = when (value.getOrNull(offset)) {
        '"' -> quotedString()
        else -> token() != null
    }

    private fun quotedString(): Boolean {
        if (!take('"')) return false
        while (offset < value.length) {
            val character = value[offset++]
            when {
                character == '"' -> return true
                character == '\\' -> {
                    val escaped = value.getOrNull(offset++) ?: return false
                    if (!escaped.isQuotedPairCharacter()) return false
                }
                !character.isQuotedTextCharacter() -> return false
            }
        }
        return false
    }

    private fun token(): String? {
        val start = offset
        while (value.getOrNull(offset)?.isTokenCharacter() == true) offset++
        return value.substring(start, offset).takeIf(String::isNotEmpty)
    }

    private fun skipOws() {
        while (value.getOrNull(offset) == ' ' || value.getOrNull(offset) == '\t') offset++
    }

    private fun take(character: Char): Boolean {
        if (value.getOrNull(offset) != character) return false
        offset++
        return true
    }
}

private fun Char.isTokenCharacter(): Boolean =
    isLetterOrDigit() && code < 128 || this in "!#$%&'*+-.^_`|~"

private fun Char.isQuotedTextCharacter(): Boolean =
    this == '\t' || this == ' ' || this == '!' || code in 0x23..0x5b || code in 0x5d..0x7e || code in 0x80..0xff

private fun Char.isQuotedPairCharacter(): Boolean =
    this == '\t' || this == ' ' || code in 0x21..0x7e || code in 0x80..0xff

private val HEALTH_HEADERS = setOf(
    "accept", "accept-encoding", "connection", "content-length", "content-type", "host", "http2-settings",
    "transfer-encoding", "upgrade", "user-agent",
)

private class UnsupportedJsonContentTypeException : RuntimeException()

private suspend fun io.ktor.server.routing.RoutingContext.healthResponse(block: suspend () -> Unit) {
    call.response.header(HttpHeaders.CacheControl, "no-store")
    call.response.header("X-Content-Type-Options", "nosniff")
    try {
        block()
    } catch (e: CancellationException) {
        throw e
    } catch (_: RuntimeException) {
        call.respondText(
            "{\"code\":\"WUA_WIA_WIRE_INVALID\"}", ContentType.Application.Json, HttpStatusCode.BadRequest,
        )
    }
}

private suspend fun io.ktor.server.routing.RoutingContext.publicResponse(
    explicitInvalidRequest: Boolean = false,
    block: suspend () -> String,
) {
    call.response.header(HttpHeaders.CacheControl, "no-store")
    call.response.header("X-Content-Type-Options", "nosniff")
    try {
        call.respondText(block(), ContentType.Application.Json)
    } catch (_: UnsupportedJsonContentTypeException) {
        call.respondText(
            "{\"code\":\"WUA_WIA_WIRE_INVALID\"}",
            ContentType.Application.Json,
            HttpStatusCode.UnsupportedMediaType,
        )
    } catch (error: WalletProviderException) {
        val invalidRequest = explicitInvalidRequest && error.code == "WUA_REQUEST_INVALID"
        val code = if (invalidRequest) error.code else error.stableCode()
        val status = if (invalidRequest) HttpStatusCode.BadRequest else error.httpStatus()
        call.respondText(Json.objectOf("code" to Json.quote(code)), ContentType.Application.Json, status)
    } catch (error: LifecycleRejected) {
        val status = if (error.reason == LifecycleRejection.UNIT_TERMINAL) {
            HttpStatusCode.Conflict
        } else {
            HttpStatusCode.BadRequest
        }
        call.respondText(
            Json.objectOf("code" to Json.quote(error.stableCode())),
            ContentType.Application.Json,
            status,
        )
    } catch (_: IllegalArgumentException) {
        call.respondText(
            "{\"code\":\"WUA_WIA_WIRE_INVALID\"}", ContentType.Application.Json, HttpStatusCode.BadRequest,
        )
    } catch (e: CancellationException) {
        throw e
    } catch (_: RuntimeException) {
        call.respondText(
            "{\"code\":\"WUA_WIA_WIRE_INVALID\"}", ContentType.Application.Json, HttpStatusCode.BadRequest,
        )
    }
}

private suspend fun io.ktor.server.routing.RoutingContext.canonicalAttestationResponse(
    service: WalletProviderService,
    coverReleaseDelay: Duration,
    coverReleaseWindowMax: Duration,
    coverNanoTime: () -> Long,
    coverDelay: suspend (Duration) -> Unit,
    coverProcessingTimeout: Duration,
    block: (ByteArray, Instant) -> IssuanceResult,
) {
    val bodyRead = runCatching { call.receiveBoundedBody(WALLET_ATTESTATION_BODY_BYTES, "WUA_WIA_WIRE_INVALID") }
    val releaseAnchor = coverNanoTime()
    var issued: IssuanceResult? = null
    fun paddedError(body: String): ByteArray = BgowPad.encode(body.toByteArray(StandardCharsets.UTF_8), WALLET_ATTESTATION_BODY_BYTES)
    val (encoded, status) = try {
        val rawBody = bodyRead.getOrThrow()
        val earliestReleaseAt = service.walletAttestationReleaseAt(coverReleaseDelay)
        val result = withTimeout(coverProcessingTimeout.toMillis().coerceAtLeast(1)) {
            suspendCancellableCoroutine { continuation ->
                val work = walletAttestationWorkers.submit {
                    try {
                        continuation.resumeWith(Result.success(block(rawBody, earliestReleaseAt)))
                    } catch (failure: Exception) {
                        continuation.resumeWithException(failure)
                    }
                }
                continuation.invokeOnCancellation { work.cancel(true) }
            }
        }
        val bytes = result.paddedResponse?.bytes() ?: throw WalletProviderException("WUA_AMBIGUOUS_RESULT")
        issued = result
        bytes to HttpStatusCode.OK
    } catch (_: TimeoutCancellationException) {
        paddedError("{\"code\":\"WUA_AMBIGUOUS_RESULT\"}") to HttpStatusCode.Conflict
    } catch (_: java.util.concurrent.RejectedExecutionException) {
        paddedError("{\"code\":\"WUA_AMBIGUOUS_RESULT\"}") to HttpStatusCode.Conflict
    } catch (_: UnsupportedJsonContentTypeException) {
        paddedError("{\"code\":\"WUA_WIA_WIRE_INVALID\"}") to HttpStatusCode.BadRequest
    } catch (error: WalletProviderException) {
        val protocolStatus = error.httpStatus()
        paddedError(Json.objectOf("code" to Json.quote(error.stableCode()))) to
            protocolStatus.takeIf { it in setOf(HttpStatusCode.BadRequest, HttpStatusCode.Unauthorized, HttpStatusCode.Conflict) }
                .let { it ?: HttpStatusCode.Conflict }
    } catch (error: LifecycleRejected) {
        paddedError(Json.objectOf("code" to Json.quote(error.stableCode()))) to HttpStatusCode.Conflict
    } catch (e: CancellationException) {
        throw e
    } catch (_: RuntimeException) {
        paddedError("{\"code\":\"WUA_WIA_WIRE_INVALID\"}") to HttpStatusCode.BadRequest
    }
    val remaining = coverReleaseDelay.minusNanos((coverNanoTime() - releaseAnchor).coerceAtLeast(0L))
    if (remaining > Duration.ZERO) coverDelay(remaining)
    val releaseOpen = issued?.let(service::walletAttestationReleaseOpen)
        ?: service.issuanceOpen()
    if (coverReleaseWindowMax > Duration.ZERO &&
        (coverNanoTime() - releaseAnchor).coerceAtLeast(0L) > coverReleaseWindowMax.toNanos()
    ) {
        val expired = CancellationException("Wallet attestation release deadline exceeded")
        currentCoroutineContext().cancel(expired)
        throw expired
    }
    call.response.header(HttpHeaders.ContentEncoding, BGOW_PAD_CONTENT_ENCODING)
    call.response.header(HttpHeaders.CacheControl, "no-store")
    val mediaType = ContentType.parse(WALLET_ATTESTATION_RESPONSE_MEDIA_TYPE)
    if (!releaseOpen) {
        call.respondBytes(paddedError("{\"code\":\"WUA_ATTESTATION_EXPIRED\"}"), mediaType, HttpStatusCode.BadRequest)
    } else call.respondBytes(encoded, mediaType, status)
}

private suspend fun io.ktor.server.routing.RoutingContext.internalCleanupResponse(block: suspend () -> String) {
    call.response.header(HttpHeaders.CacheControl, "no-store")
    call.response.header("X-Content-Type-Options", "nosniff")
    try {
        call.respondText(block(), ContentType.parse(WALLET_CLEANUP_RECEIPT_MEDIA_TYPE))
    } catch (error: WalletProviderException) {
        call.respondText(
            Json.objectOf("code" to Json.quote(error.stableCode())), ContentType.Application.Json, error.httpStatus(),
        )
    } catch (e: CancellationException) {
        throw e
    } catch (_: RuntimeException) {
        call.respondText("{\"code\":\"WUA_BINDING_FAILED\"}", ContentType.Application.Json, HttpStatusCode.BadRequest)
    }
}

private suspend fun io.ktor.server.routing.RoutingContext.internalResponse(block: suspend () -> String) {
    call.response.header(HttpHeaders.CacheControl, "no-store")
    call.response.header("X-Content-Type-Options", "nosniff")
    try {
        call.respondText(block(), ContentType.Application.Json)
    } catch (_: UnsupportedJsonContentTypeException) {
        call.respondText(
            "{\"code\":\"WUA_INTERNAL_UNSUPPORTED_MEDIA_TYPE\"}",
            ContentType.Application.Json,
            HttpStatusCode.UnsupportedMediaType,
        )
    } catch (error: WalletProviderException) {
        call.respondText(
            Json.objectOf("code" to Json.quote(error.stableCode())),
            ContentType.Application.Json,
            error.httpStatus(),
        )
    } catch (error: LifecycleRejected) {
        val authorizationReasons = setOf(
            LifecycleRejection.POA_ASSOCIATION_NOT_AUTHORIZED,
            LifecycleRejection.CERTIFICATE_HANDLE_NOT_AUTHORIZED,
            LifecycleRejection.RISK_HOLD_NOT_AUTHORIZED,
            LifecycleRejection.NOTIFICATION_STATUS_NOT_AUTHORIZED,
        )
        val status = when (error.reason) {
            LifecycleRejection.UNAUTHENTICATED -> HttpStatusCode.Unauthorized
            in authorizationReasons -> HttpStatusCode.Forbidden
            LifecycleRejection.UNIT_TERMINAL -> HttpStatusCode.Conflict
            else -> HttpStatusCode.BadRequest
        }
        call.respondText(
            Json.objectOf("code" to Json.quote("WUA_LIFECYCLE_${error.reason.name}")),
            ContentType.Application.Json,
            status,
        )
    } catch (e: CancellationException) {
        throw e
    } catch (_: RuntimeException) {
        call.respondText(
            "{\"code\":\"WUA_BINDING_FAILED\"}",
            ContentType.Application.Json,
            HttpStatusCode.Unauthorized,
        )
    }
}

/**
 * Lifecycle routes accept the sanitized forwarding headers an ingress adds; they are honoured only when the
 * direct peer is a configured trusted proxy and are otherwise ignored.
 */
private val LIFECYCLE_HEADERS = setOf(
    "host", "user-agent", "accept", "accept-encoding", "content-type", "content-length",
    "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto",
)

/**
 * The complete header set ingress-nginx adds to every proxied request. Admitted on every strict route
 * only when a trusted proxy CIDR list is configured, so the ingress never trips `WUA_REQUEST_INVALID`;
 * the client address itself is still derived solely through [LifecycleClientResolver] from a trusted peer.
 */
internal val INGRESS_HEADERS = setOf(
    "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-forwarded-port", "x-forwarded-scheme",
    "x-original-forwarded-for", "x-real-ip", "x-request-id", "x-scheme",
)

private val TRUSTED_INGRESS_ATTRIBUTE = io.ktor.util.AttributeKey<Boolean>("bgow.wallet-provider.trusted-ingress")

/** Resolves the lifecycle client address behind ingress, failing closed to the direct peer address. */
internal class LifecycleClientResolver(trustedProxyCidrs: List<String>) {
    private val proxy = bg.openwallet.portal.PortalProxy(trustedProxyCidrs)

    fun lifecycleSource(call: io.ktor.server.application.ApplicationCall): String = try {
        proxy.client(java.net.InetAddress.ofLiteral(call.request.local.remoteAddress), call.request.headers::getAll).address
    } catch (_: IllegalArgumentException) {
        throw WalletProviderException("WUA_REQUEST_INVALID")
    }
}

private fun io.ktor.server.application.ApplicationCall.mobileAuthorization(): String =
    request.headers.getAll(HttpHeaders.Authorization)?.singleOrNull()
        ?: throw WalletProviderException("WUA_BINDING_FAILED")

private fun mobilePublicKey(value: JsonValue?): P256PublicJwk {
    val jwk = value as? JsonValue.Object ?: throw WalletProviderException("WUA_REQUEST_INVALID")
    if (jwk.fields.keys != setOf("kty", "crv", "x", "y") || jwk.string("kty") != "EC" || jwk.string("crv") != "P-256") {
        throw WalletProviderException("WUA_REQUEST_INVALID")
    }
    return P256PublicJwk(jwk.string("x"), jwk.string("y")).requireValid()
}

private val BOOTSTRAP_AND_SESSION_HEADERS =
    setOf("host", "user-agent", "accept", "accept-encoding", "accept-language", "content-type", "content-length", "cache-control")
private val MOBILE_CREDENTIAL_HEADERS = BOOTSTRAP_AND_SESSION_HEADERS + setOf("authorization", "connection")

private val APPLE_ASSERTION_HEADERS = BOOTSTRAP_AND_SESSION_HEADERS + "authorization"

private fun WalletProviderException.stableCode(): String = when (code) {
    "WUA_REPLAY", "WUA_BINDING_FAILED", "WUA_RECOVERY_ENROLLMENT_REQUIRED", "WUA_USER_CONTROL_FAILED",
    "WUA_AMBIGUOUS_RESULT", "WUA_ACTIVATION_ATTESTATION_PROHIBITED", "WUA_WIA_WIRE_INVALID",
    "WUA_KA_WIRE_INVALID", "WUA_NONCE_BINDING_MISMATCH", "WUA_KEY_BINDING_MISMATCH",
    "WUA_TARGET_KEY_EVIDENCE_INVALID", "WUA_UNIT_UNAVAILABLE",
    "WUA_ATTESTATION_EXPIRED", "WUA_ATTESTATION_REPLAY", "WUA_RATE_LIMITED", "WUA_TRUST_LIST_UNAVAILABLE" -> code
    "WUA_NON_SYNTHETIC_ADMISSION_REJECTED", "WUA_ISSUER_PEER_FORBIDDEN", "WUA_PHYSICAL_DEVICE_EVIDENCE_INVALID",
    "WUA_ANDROID_KEY_ATTESTATION_INVALID", "WUA_ANDROID_KEY_ATTESTATION_UNAVAILABLE", "WUA_APP_ATTEST_UNAVAILABLE",
    "WUA_APP_ATTEST_INVALID", "WUA_APP_ATTEST_ASSERTION_INVALID", "WUA_APP_ATTEST_CHALLENGE_INVALID",
    "WUA_APP_ATTEST_REPLAY" -> code
    "MAX_ACTIVE_UNITS_EXCEEDED", "UNIT_KEY_CLONING_FORBIDDEN", "ADDITIONAL_UNIT_PROFILE_DISABLED" -> code
    "W2W_PROFILE_DISABLED", "W2W_VERIFIER_NOT_CONFIGURED", "W2W_VERIFIER_UNAUTHENTICATED", "W2W_REQUEST_INVALID",
    "W2W_VERIFIER_UNIT_UNKNOWN", "W2W_VERIFIER_UNIT_REVOKED", "W2W_VERIFIER_UNIT_SUSPENDED",
    "W2W_VERIFIER_STATUS_STALE", "W2W_VERIFIER_STATUS_INVALID",
    "W2W_VERIFIER_RATE_LIMIT_EXCEEDED", "W2W_VERIFIER_QUOTA_UNAVAILABLE", "W2W_VERIFIER_FIXTURE_CONFLICT" -> code
    "WUA_CHALLENGE_EXPIRED", "WUA_NONCE_EXPIRED", "WUA_STATUS_HORIZON_INVALID" -> "WUA_ATTESTATION_EXPIRED"
    "WUA_NONCE_REPLAY", "WUA_ISSUER_NONCE_REPLAY", "WUA_PROCESS_REPLAY_OR_BINDING_FAILED",
    "WUA_PID_FORMAT_ORDER_INVALID" -> "WUA_ATTESTATION_REPLAY"
    "WUA_INDEPENDENT_RECOVERY_REQUIRED", "WUA_WIA_POP_KEY_REQUIRED" -> "WUA_RECOVERY_ENROLLMENT_REQUIRED"
    "WUA_WEBAUTHN_ATTESTATION_PROHIBITED" -> "WUA_ACTIVATION_ATTESTATION_PROHIBITED"
    else -> "WUA_BINDING_FAILED"
}

private fun WalletProviderException.httpStatus(): HttpStatusCode = when (stableCode()) {
    "WUA_BINDING_FAILED", "WUA_RECOVERY_ENROLLMENT_REQUIRED", "WUA_USER_CONTROL_FAILED", "WUA_UNIT_UNAVAILABLE" ->
        HttpStatusCode.Unauthorized
    "WUA_REPLAY", "WUA_AMBIGUOUS_RESULT", "WUA_ATTESTATION_REPLAY", "WUA_APP_ATTEST_REPLAY",
    "MAX_ACTIVE_UNITS_EXCEEDED", "UNIT_KEY_CLONING_FORBIDDEN" -> HttpStatusCode.Conflict
    "WUA_NON_SYNTHETIC_ADMISSION_REJECTED", "WUA_ISSUER_PEER_FORBIDDEN", "ADDITIONAL_UNIT_PROFILE_DISABLED", "W2W_PROFILE_DISABLED", "W2W_VERIFIER_UNIT_REVOKED",
    "W2W_VERIFIER_UNIT_SUSPENDED" -> HttpStatusCode.Forbidden
    "W2W_VERIFIER_UNAUTHENTICATED" -> HttpStatusCode.Unauthorized
    "W2W_VERIFIER_UNIT_UNKNOWN", "W2W_VERIFIER_NOT_CONFIGURED" -> HttpStatusCode.NotFound
    "WUA_TRUST_LIST_UNAVAILABLE" -> HttpStatusCode.ServiceUnavailable
    "W2W_VERIFIER_RATE_LIMIT_EXCEEDED", "WUA_RATE_LIMITED" -> HttpStatusCode.TooManyRequests
    "W2W_VERIFIER_STATUS_STALE", "W2W_VERIFIER_STATUS_INVALID", "W2W_VERIFIER_QUOTA_UNAVAILABLE",
    "W2W_VERIFIER_FIXTURE_CONFLICT" ->
        HttpStatusCode.ServiceUnavailable
    else -> HttpStatusCode.BadRequest
}

private fun LifecycleRejected.stableCode(): String = when (reason) {
    LifecycleRejection.UNIT_TERMINAL -> "WUA_ATTESTATION_REPLAY"
    LifecycleRejection.UNAUTHENTICATED, LifecycleRejection.WRONG_ACCOUNT -> "WUA_BINDING_FAILED"
    else -> "WUA_BINDING_FAILED"
}

private const val WALLET_ATTESTATION_AUTHORITY = "https://wallet-provider.bg-open-wallet.test"
internal val WALLET_ATTESTATION_H2_HEADERS = listOf(
    ":method", ":scheme", ":authority", ":path",
    "wallet-unit-authorization", "content-type", "content-encoding", "accept-encoding", "content-length", "cache-control",
)
private val WALLET_ATTESTATION_HEADERS = listOf(
    "host", "wallet-unit-authorization", "content-type", "content-encoding", "accept-encoding", "content-length", "cache-control",
)

private fun orderedHeaderNames(headers: io.ktor.http.Headers): List<String> {
    val unwrapped: io.ktor.http.Headers = if (headers.javaClass.name == "io.ktor.server.engine.DelegateHeaders") {
        headers.javaClass.getDeclaredField("original").apply { isAccessible = true }.get(headers) as io.ktor.http.Headers
    } else headers
    if (unwrapped is io.ktor.http.cio.CIOHeaders) {
        val mapField = io.ktor.http.cio.CIOHeaders::class.java.getDeclaredField("headers").apply { isAccessible = true }
        val map = mapField.get(unwrapped) as io.ktor.http.cio.HttpHeadersMap
        val dataField = io.ktor.http.cio.HttpHeadersMap::class.java.getDeclaredField("headersData").apply { isAccessible = true }
        val data = dataField.get(map)
        val atMethod = data.javaClass.getDeclaredMethod("at", Int::class.javaPrimitiveType).apply { isAccessible = true }
        return map.offsets()
            .map { offset -> (atMethod.invoke(data, offset + 1) as Int) to map.nameAtOffset(offset).toString().lowercase() }
            .sortedBy { it.first }
            .map { it.second }
            .toList()
    }
    return buildList {
        unwrapped.forEach { name, values ->
            repeat(values.size) { add(name.lowercase()) }
        }
    }
}
private val walletAttestationWorkers = ThreadPoolExecutor(
    16, 16, 60, TimeUnit.SECONDS, ArrayBlockingQueue(16),
    Thread.ofPlatform().daemon().name("wallet-attestation-", 0).factory(),
).apply { allowCoreThreadTimeOut(true) }

private const val WALLET_ATTESTATION_REQUEST_MEDIA_TYPE =
    "application/vnd.bg-open-wallet.wallet-attestation-request.v1+json"
private const val WALLET_ATTESTATION_RESPONSE_MEDIA_TYPE =
    "application/vnd.bg-open-wallet.wallet-attestation-response.v1+json"
private const val WALLET_CLEANUP_RECEIPT_MEDIA_TYPE =
    "application/vnd.bg-open-wallet.wallet-cleanup-receipt.v1+jwt"
private const val BGOW_PAD_CONTENT_ENCODING = "bgow-pad-v1"
private const val WALLET_UNIT_AUTHORIZATION = "Wallet-Unit-Authorization"
internal const val WALLET_ATTESTATION_BODY_BYTES = 65_536
