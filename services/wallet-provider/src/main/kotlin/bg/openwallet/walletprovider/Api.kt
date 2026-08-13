package bg.openwallet.walletprovider

import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.Application
import io.ktor.server.application.call
import io.ktor.server.request.receiveText
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.route
import io.ktor.server.routing.routing
import java.time.Instant

fun Application.walletProviderApi(
    service: WalletProviderService,
    lifecycle: WalletLifecycleService? = null,
    notificationWorker: LifecycleNotificationWorker? = null,
) {
    notificationWorker?.install(this)
    routing {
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
        post("/v1/bootstrap") {
            publicResponse {
                call.requireJsonContentType()
                call.rejectUnexpectedRequest(setOf("host", "user-agent", "accept", "accept-encoding", "content-type", "content-length"))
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
                call.rejectUnexpectedRequest(setOf("host", "user-agent", "accept", "accept-encoding", "content-type", "content-length"))
                val request = call.receiveObject(
                    setOf("attempt_id", "attestation_object", "binding_secret", "client_data_json", "device_evidence", "device_evidence_signature"),
                )
                val result = service.activate(
                    ActivateCommand(
                        request.string("attempt_id"),
                        request.string("binding_secret"),
                        Encoding.decodeBase64Url(request.string("client_data_json")),
                        Encoding.decodeBase64Url(request.string("attestation_object")),
                        Encoding.decodeBase64Url(request.string("device_evidence")),
                        Encoding.decodeBase64Url(request.string("device_evidence_signature")),
                    ),
                )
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
                val body = call.receiveText().toByteArray(Charsets.UTF_8)
                if (body.size > 1_048_576) throw WalletProviderException("WUA_ISSUER_NONCE_INVALID")
                val nonce = service.registerIssuerNonce(body, timestamp, signature)
                Json.objectOf(
                    "expires_at" to Json.quote(nonce.expiresAt.toString()),
                    "receipt_id" to Json.quote(nonce.receiptId),
                )
            }
        }
        post("/v1/issuance") {
            publicResponse {
                call.requireJsonContentType()
                call.rejectUnexpectedRequest(
                    setOf("host", "user-agent", "accept", "accept-encoding", "content-type", "content-length", "authorization"),
                )
                val token = call.request.headers[HttpHeaders.Authorization]
                    ?.takeIf { it.startsWith("Bearer ") }
                    ?.removePrefix("Bearer ")
                    ?: throw WalletProviderException("WUA_AUTHENTICATION_FAILED")
                val request = call.receiveObject(
                    setOf("kind", "nonce_receipt_id", "process_id", "target_key_handles"),
                    setOf("kind", "nonce_receipt_id", "target_key_handles"),
                )
                val result = service.issue(
                    IssueCommand(
                        token,
                        request.optionalString("process_id"),
                        IssuanceKind.valueOf(request.string("kind")),
                        request.string("nonce_receipt_id"),
                        request.stringList("target_key_handles"),
                    ),
                )
                Json.objectOf(
                    "ka" to Json.quote(result.ka.compactJwt),
                    "ka_status_index" to result.ka.status.index.toString(),
                    "process_id" to Json.quote(result.processId),
                    "wia" to Json.quote(result.wia.compactJwt),
                    "wia_status_index" to result.wia.status.index.toString(),
                )
            }
        }
        post("/v1/lifecycle/challenges") {
            publicResponse {
                call.requireJsonContentType()
                call.rejectUnexpectedRequest(setOf("host", "user-agent", "accept", "accept-encoding", "content-type", "content-length"))
                val processor = lifecycle ?: throw WalletProviderException("WUA_LIFECYCLE_UNAVAILABLE")
                val request = call.receiveObject(setOf("account_handle", "unit_handle"))
                val result = processor.issueChallenge(
                    request.string("account_handle"), request.string("unit_handle"), call.request.local.remoteHost,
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
                call.rejectUnexpectedRequest(setOf("host", "user-agent", "accept", "accept-encoding", "content-type", "content-length"))
                val processor = lifecycle ?: throw WalletProviderException("WUA_LIFECYCLE_UNAVAILABLE")
                val request = call.receiveObject(LIFECYCLE_ASSERTION_FIELDS + "hold_id")
                val hold = processor.applyUserRequestedHold(
                    UserHoldCommand(request.string("hold_id"), request.holderAssertion(call.request.local.remoteHost)),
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
                call.rejectUnexpectedRequest(setOf("host", "user-agent", "accept", "accept-encoding", "content-type", "content-length"))
                val processor = lifecycle ?: throw WalletProviderException("WUA_LIFECYCLE_UNAVAILABLE")
                val request = call.receiveObject(LIFECYCLE_ASSERTION_FIELDS + setOf("binding", "command_id"))
                val result = processor.terminalize(
                    TerminalCommand(
                        request.string("command_id"), request.holderAssertion(call.request.local.remoteHost), request.string("binding"),
                    ),
                )
                result.toJson()
            }
        }
        post("/v1/lifecycle/status") {
            publicResponse {
                call.requireJsonContentType()
                call.rejectUnexpectedRequest(setOf("host", "user-agent", "accept", "accept-encoding", "content-type", "content-length"))
                val processor = lifecycle ?: throw WalletProviderException("WUA_LIFECYCLE_UNAVAILABLE")
                val request = call.receiveObject(setOf("command_id"))
                processor.terminalStatus(request.string("command_id")).toJson()
            }
        }
        post("/v1/lifecycle/replacements") {
            publicResponse {
                call.requireJsonContentType()
                call.rejectUnexpectedRequest(setOf("host", "user-agent", "accept", "accept-encoding", "content-type", "content-length"))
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
                            P256PublicJwk(request.string("recovery_x"), request.string("recovery_y")), 0,
                        ),
                        keyHandles.indices.mapTo(linkedSetOf()) { AccountApprovedPublicKey(keyHandles[it], keyJwks[it]) },
                        attestationReferences.indices.mapTo(linkedSetOf()) {
                            AccountApprovedAttestation(attestationReferences[it], attestationKeyHandles[it])
                        },
                        request.holderAssertion(call.request.local.remoteHost),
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
                call.rejectUnexpectedRequest(setOf("host", "user-agent", "accept", "accept-encoding", "content-type", "content-length"))
                val processor = lifecycle ?: throw WalletProviderException("WUA_LIFECYCLE_UNAVAILABLE")
                val request = call.receiveObject(
                    setOf("command_id", "kind", "mac", "observed_at", "receipt_id", "subject"),
                )
                processor.recordDownstreamReceipt(
                    AuthenticatedDownstreamReceipt(
                        request.string("receipt_id"), request.string("command_id"),
                        DownstreamReceiptKind.valueOf(request.string("kind")), request.string("subject"),
                        Instant.parse(request.string("observed_at")), Encoding.decodeBase64Url(request.string("mac")),
                    ),
                ).toJson()
            }
        }
        post("/internal/v1/replacement-receipts") {
            internalResponse {
                call.requireJsonContentType()
                call.rejectUnexpectedRequest(setOf("host", "user-agent", "accept", "accept-encoding", "content-type", "content-length"))
                val processor = lifecycle ?: throw WalletProviderException("WUA_LIFECYCLE_UNAVAILABLE")
                val request = call.receiveObject(
                    setOf(
                        "account_handle", "approved_attestation_references", "approved_key_handles", "issuer", "ka_expires_at",
                        "ka_indices", "ka_uris", "mac", "observed_at", "pid_reissuance_reference", "predecessor_unit_handle",
                        "receipt_id", "successor_unit_handle", "wia_expires_at", "wia_index", "wia_uri",
                    ),
                )
                val kaUris = request.stringList("ka_uris")
                val kaIndices = request.stringList("ka_indices")
                val kaExpires = request.stringList("ka_expires_at")
                if (kaUris.size != kaIndices.size || kaUris.size != kaExpires.size) {
                    throw WalletProviderException("WUA_REQUEST_INVALID")
                }
                processor.recordReplacementReceipt(
                    AuthenticatedReplacementReceipt(
                        request.string("receipt_id"), request.string("account_handle"),
                        request.string("predecessor_unit_handle"), request.string("successor_unit_handle"),
                        request.string("issuer"), request.string("pid_reissuance_reference"),
                        StatusIndexRef(
                            StatusIndexKind.WIA_CLIENT_STATUS, request.string("wia_uri"),
                            request.string("wia_index").toInt(), Instant.parse(request.string("wia_expires_at")),
                        ),
                        kaUris.indices.map {
                            StatusIndexRef(
                                StatusIndexKind.KA_KEY_STORAGE_STATUS, kaUris[it], kaIndices[it].toInt(), Instant.parse(kaExpires[it]),
                            )
                        },
                        request.stringList("approved_key_handles").toSet(),
                        request.stringList("approved_attestation_references").toSet(),
                        Instant.parse(request.string("observed_at")), Encoding.decodeBase64Url(request.string("mac")),
                    ),
                )
                Json.objectOf("receipt_id" to Json.quote(request.string("receipt_id")), "stored" to "true")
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
    val text = receiveText()
    if (text.toByteArray(Charsets.UTF_8).size > 1_048_576) throw WalletProviderException("WUA_REQUEST_INVALID")
    return parseRequestObject(text, allowedFields, requiredFields)
}

private suspend fun io.ktor.server.application.ApplicationCall.receiveAuthorizedLifecycleObject(
    processor: WalletLifecycleService,
    allowedFields: Set<String>,
    capability: LifecycleWorkloadCapability,
    resource: (JsonValue.Object) -> LifecycleAuthorizationResource,
): JsonValue.Object {
    rejectUnexpectedRequest(
        setOf(
            "host", "user-agent", "accept", "accept-encoding", "content-type", "content-length",
            "x-bgow-lifecycle-audience", "x-bgow-lifecycle-signature", "x-bgow-lifecycle-timestamp",
            "x-bgow-workload-credential", "x-bgow-workload-id",
        ),
    )
    val credentialId = request.headers["X-BGOW-Workload-Credential"]
        ?: throw WalletProviderException("WUA_LIFECYCLE_AUTHENTICATION_FAILED")
    val workloadId = request.headers["X-BGOW-Workload-Id"]
        ?: throw WalletProviderException("WUA_LIFECYCLE_AUTHENTICATION_FAILED")
    val audience = request.headers["X-BGOW-Lifecycle-Audience"]
        ?: throw WalletProviderException("WUA_LIFECYCLE_AUTHENTICATION_FAILED")
    val timestamp = request.headers["X-BGOW-Lifecycle-Timestamp"]
        ?: throw WalletProviderException("WUA_LIFECYCLE_AUTHENTICATION_FAILED")
    val signature = request.headers["X-BGOW-Lifecycle-Signature"]?.let(Encoding::decodeBase64Url)
        ?: throw WalletProviderException("WUA_LIFECYCLE_AUTHENTICATION_FAILED")
    val text = receiveText()
    val body = text.toByteArray(Charsets.UTF_8)
    if (body.size > 1_048_576) throw WalletProviderException("WUA_REQUEST_INVALID")
    val parsed = parseRequestObject(text, allowedFields)
    processor.authorizeInternalCommand(
        credentialId,
        workloadId,
        audience,
        capability,
        resource(parsed),
        timestamp,
        body.copyOf(),
        signature.copyOf(),
    )
    return parsed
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
    if (request.headers.names().map(String::lowercase).any { it !in allowedHeaders }) {
        throw WalletProviderException("WUA_REQUEST_INVALID")
    }
}

private suspend fun io.ktor.server.application.ApplicationCall.rejectUnexpectedHealthRequest() {
    rejectUnexpectedRequest(HEALTH_HEADERS)
    if (receiveText().isNotEmpty()) throw WalletProviderException("WUA_REQUEST_INVALID")
}

private fun io.ktor.server.application.ApplicationCall.requireJsonContentType() {
    val declarations = request.headers.getAll(HttpHeaders.ContentType)
    if (declarations == null || declarations.size != 1) throw UnsupportedJsonContentTypeException()
    if (!MediaTypeParser(declarations.single()).isApplicationJson()) throw UnsupportedJsonContentTypeException()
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
    try {
        block()
    } catch (_: RuntimeException) {
        call.respondText(
            "{\"code\":\"WUA_HEALTH_REQUEST_REJECTED\"}", ContentType.Application.Json, HttpStatusCode.BadRequest,
        )
    }
}

private suspend fun io.ktor.server.routing.RoutingContext.publicResponse(block: suspend () -> String) {
    try {
        call.respondText(block(), ContentType.Application.Json)
    } catch (_: UnsupportedJsonContentTypeException) {
        call.respondText(
            "{\"code\":\"WUA_UNSUPPORTED_MEDIA_TYPE\"}",
            ContentType.Application.Json,
            HttpStatusCode.UnsupportedMediaType,
        )
    } catch (_: WalletProviderException) {
        call.respondText(
            "{\"code\":\"WUA_REQUEST_REJECTED\"}", ContentType.Application.Json, HttpStatusCode.BadRequest,
        )
    } catch (error: LifecycleRejected) {
        val status = if (error.reason == LifecycleRejection.UNIT_TERMINAL) {
            HttpStatusCode.Conflict
        } else {
            HttpStatusCode.BadRequest
        }
        call.respondText(
            Json.objectOf("code" to Json.quote("WUA_LIFECYCLE_${error.reason.name}")),
            ContentType.Application.Json,
            status,
        )
    } catch (_: IllegalArgumentException) {
        call.respondText(
            "{\"code\":\"WUA_REQUEST_REJECTED\"}", ContentType.Application.Json, HttpStatusCode.BadRequest,
        )
    } catch (_: RuntimeException) {
        call.respondText(
            "{\"code\":\"WUA_REQUEST_REJECTED\"}", ContentType.Application.Json, HttpStatusCode.BadRequest,
        )
    }
}

private suspend fun io.ktor.server.routing.RoutingContext.internalResponse(block: suspend () -> String) {
    try {
        call.respondText(block(), ContentType.Application.Json)
    } catch (_: UnsupportedJsonContentTypeException) {
        call.respondText(
            "{\"code\":\"WUA_INTERNAL_UNSUPPORTED_MEDIA_TYPE\"}",
            ContentType.Application.Json,
            HttpStatusCode.UnsupportedMediaType,
        )
    } catch (_: WalletProviderException) {
        call.respondText(
            "{\"code\":\"WUA_INTERNAL_REQUEST_REJECTED\"}",
            ContentType.Application.Json,
            HttpStatusCode.Unauthorized,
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
    } catch (_: RuntimeException) {
        call.respondText(
            "{\"code\":\"WUA_INTERNAL_REQUEST_REJECTED\"}",
            ContentType.Application.Json,
            HttpStatusCode.Unauthorized,
        )
    }
}
