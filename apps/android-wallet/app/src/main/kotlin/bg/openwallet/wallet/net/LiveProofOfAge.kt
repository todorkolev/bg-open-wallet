package bg.openwallet.wallet.net

import bg.openwallet.androidwallet.BgowPadV1
import bg.openwallet.androidwallet.OsCsprng
import bg.openwallet.androidwallet.PoaEpochSnapshot
import bg.openwallet.androidwallet.PoaEpochState
import bg.openwallet.androidwallet.ProofOfAgeContract
import bg.openwallet.androidwallet.WalletWireJson
import bg.openwallet.wallet.SingleUsePidInstance
import bg.openwallet.wallet.gateway.CredentialKind
import bg.openwallet.wallet.gateway.ProofOfAgeResult
import bg.openwallet.wallet.gateway.WalletCredential
import bg.openwallet.wallet.json
import bg.openwallet.wallet.reference
import java.net.URI
import java.nio.ByteBuffer
import java.security.interfaces.ECPublicKey
import java.time.Clock
import java.time.Instant
import java.util.Base64
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.runInterruptible
import kotlinx.coroutines.withContext

/** The release-bound cover transport and trusted target-key evidence adapter. */
internal interface LiveProofOfAgeTransport {
    val issuer: URI
    suspend fun exchange(destination: URI, headers: Map<String, String>, paddedBody: ByteArray, responseSize: Int): PoaCoverResponse
    suspend fun attest(runId: String, nonce: String, holders: List<LiveHolderKey>): Pair<LiveClientAttestation, String>
    suspend fun prepareAttestBody(runId: String, nonce: String, processId: String, holders: List<LiveHolderKey>): ByteArray? = null
    suspend fun sendAttest(runId: String, processId: String, paddedBody: ByteArray): Pair<LiveClientAttestation, String> =
        throw UnsupportedOperationException("sendAttest requires prepareAttestBody")
}

internal data class PoaCoverResponse(
    val status: Int,
    val mediaType: String,
    val contentEncoding: String,
    val body: ByteArray,
    val headers: Map<String, String> = emptyMap(),
)

private class PoaProtocolError(
    val status: Int,
    val errorCode: String,
    val fields: Map<String, Any?>,
) : RuntimeException("PoA protocol error $status: $errorCode")

internal suspend fun issueLiveProofOfAge(
    lane: LiveProofOfAgeTransport,
    authorization: LiveWalletCredentialAuthorization,
    keys: LiveCredentialKeys,
    vault: LiveIssuedCredentialVault,
    persisted: PidReplenishmentGrant,
    pidIssuer: URI,
    statusOrigin: URI,
    clock: Clock,
    trust: PoaIssuerTrust,
    plannedTeardown: Instant? = trust.plannedTeardown,
    refreshCrl: (suspend (String) -> Unit)? = null,
): ProofOfAgeResult {
    val run = persisted.runId
    LiveCredentialWire.canonicalBase64url(run, 16)
    val attestationIssuer = lane.issuer
    requirePoa(
        attestationIssuer.scheme == "https" && attestationIssuer.host != null && attestationIssuer.rawUserInfo == null &&
            attestationIssuer.rawQuery == null && attestationIssuer.rawFragment == null,
    )
    var currentGrant = persisted
    var flow = DurablePoaFlow(authorization, currentGrant, clock)
    val dailyOffset = flow.ensureDailyOffset()
    val effectiveTeardown = plannedTeardown ?: trust.plannedTeardown

    fun remainingBeforeTeardown(): Long? = effectiveTeardown?.let { it.epochSecond - clock.instant().epochSecond }

    fun cleanupInFlightEpoch(keepRestartFlag: Boolean = false) {
        val oldAliases = flow.fields["aliases"]?.split(',')?.filter(String::isNotEmpty).orEmpty()
        oldAliases.forEach { alias -> runCatching { keys.destroy(alias) } }
        flow.clearInFlight(keepRestartFlag)
    }

    fun requireRemainingTime(minSeconds: Long, strictlyGreater: Boolean = false, cleanupOnFailure: Boolean = true) {
        val rem = remainingBeforeTeardown() ?: return
        val ok = if (strictlyGreater) rem > minSeconds else rem >= minSeconds
        if (!ok || rem <= 0L) {
            if (cleanupOnFailure && flow.fields["batch_attempts"] == null) cleanupInFlightEpoch()
            throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
        }
    }

    val activeGeneration = flow.fields["active_generation"]?.toLong() ?: 0L
    val isDaily = activeGeneration > 0L

    // Enforce due-epoch scheduling guard when starting a new epoch (at most one admission per due daily UTC offset).
    if (flow.fields["epoch"] == null) {
        val nowSec = clock.instant().epochSecond
        if (isDaily) {
            val todayStart = Math.floorDiv(nowSec, 86_400L) * 86_400L
            val todayDue = todayStart + dailyOffset
            val lastDueDay = flow.fields["last_due_epoch_day"]?.toLongOrNull()
            if (nowSec < todayDue || (lastDueDay != null && todayStart <= lastDueDay)) {
                throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
            }
            requireRemainingTime(300L, strictlyGreater = true, cleanupOnFailure = false)
            flow.put("admitted_due_day" to todayStart.toString())
        } else {
            val armedSlot = flow.fields["initial_armed_slot"]?.toLongOrNull()
            if (armedSlot != null && (nowSec < armedSlot || nowSec % 300L != 0L)) {
                throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
            }
            requireRemainingTime(150L, strictlyGreater = true, cleanupOnFailure = false)
        }
    }

    // 5-leg acquisition loop (supports at most one bounded full 5-leg restart on authenticated 400 invalid_nonce).
    while (flow.fields["batch_response"] == null) {
        if (flow.fields["epoch"] == null) {
            requireRemainingTime(if (isDaily) 300L else 150L, cleanupOnFailure = false)
            val nonceEndpoint = attestationIssuer.poaEndpoint("/openid4vci/$run/nonce")
            val nonceFields = try {
                lane.post(nonceEndpoint, ByteArray(0), 16_384, 16_384, null)
            } catch (error: PoaProtocolError) {
                throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
            }
            requirePoa(nonceFields.keys == setOf("c_nonce"))
            val nonce = nonceFields["c_nonce"] as? String ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
            LiveCredentialWire.canonicalBase64url(nonce, 32)
            val aliases = List(ProofOfAgeContract.KEY_COUNT) { AndroidKeystoreCredentialKeys.ALIAS_PREFIX + "poa.attested." + reference() }
            flow.put(
                "epoch" to reference(),
                "nonce" to nonce,
                "aliases" to aliases.joinToString(","),
                "wia_process_id" to reference(),
            )
            flow.removeKeys("initial_armed_slot")
        }
        val epoch = flow.fields.getValue("epoch")
        val nonce = flow.fields.getValue("nonce")
        val aliases = flow.fields.getValue("aliases").split(',')
        requirePoa(aliases.size == ProofOfAgeContract.KEY_COUNT && aliases.distinct().size == aliases.size)

        if (flow.fields["wia"] == null) {
            requireRemainingTime(if (isDaily) 270L else 120L)
            val processId = flow.fields["wia_process_id"] ?: reference().also { flow.put("wia_process_id" to it) }
            val holders = runInterruptible(Dispatchers.IO) {
                if (flow.fields["keys_ready"] == "1") {
                    aliases.map { alias ->
                        val existing = keys.publicKey(alias) ?: throw LiveRefusal(LiveIssue.INSUFFICIENT_KEY_ASSURANCE)
                        LiveHolderKey(alias, existing, emptyList())
                    }
                } else {
                    aliases.map { alias ->
                        val existing = keys.publicKey(alias)
                        if (existing != null) LiveHolderKey(alias, existing, emptyList())
                        else keys.generateHolder(alias, nonce)
                    }
                }
            }
            requirePoa(holders.map { it.publicKey }.distinct().size == aliases.size)
            if (flow.fields["keys_ready"] != "1") {
                flow.put("keys_ready" to "1")
            }
            val preparedBody = if (flow.fields["wia_ka_request"] != null) {
                Base64.getDecoder().decode(flow.fields.getValue("wia_ka_request"))
            } else {
                lane.prepareAttestBody(run, nonce, processId, holders)?.let { raw ->
                    val paddedBytes = padded(raw, 65_536)
                    flow.put("wia_ka_request" to Base64.getEncoder().encodeToString(paddedBytes))
                    paddedBytes
                }
            }
            flow.attempt("wia_ka", slot = 60L)
            val (wia, ka) = try {
                if (preparedBody != null) {
                    lane.sendAttest(run, processId, preparedBody.copyOf())
                } else {
                    lane.attest(run, nonce, holders)
                }
            } catch (error: PoaProtocolError) {
                cleanupInFlightEpoch()
                throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
            }
            requirePoa(LiveWalletCredentialAuthorization.isCompactJws(ka) && clock.instant().isBefore(wia.expiresAt))
            flow.put(
                "wia" to wia.jwt,
                "client" to wia.clientId,
                "wia_exp" to wia.expiresAt.toString(),
                "unit" to wia.key.unitHandle,
                "unit_key" to wia.key.keyId,
                "unit_spki" to Base64.getEncoder().encodeToString(wia.key.publicKey.encoded),
                "ka" to ka,
            )
            flow.removeKeys("wia_ka_request")
        }

        val publicKeys = aliases.map { keys.publicKey(it) as? ECPublicKey ?: throw LiveRefusal(LiveIssue.INSUFFICIENT_KEY_ASSURANCE) }
        val ka = flow.fields.getValue("ka")

        if (flow.fields["access"] == null) {
            val wiaExpiry = Instant.parse(flow.fields.getValue("wia_exp"))
            if (!clock.instant().isBefore(wiaExpiry)) {
                cleanupInFlightEpoch()
                throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
            }
            requireRemainingTime(if (isDaily) 240L else 90L)
            val unitKey = java.security.KeyFactory.getInstance("EC").generatePublic(
                java.security.spec.X509EncodedKeySpec(Base64.getDecoder().decode(flow.fields.getValue("unit_spki"))),
            ) as ECPublicKey
            val wia = LiveClientAttestation(
                flow.fields.getValue("wia"),
                flow.fields.getValue("client"),
                wiaExpiry,
                LiveUnitPopKey(flow.fields.getValue("unit"), flow.fields.getValue("unit_key"), unitKey),
            )
            val endpoint = pidIssuer.poaEndpoint("/oauth/$run/token")
            val paddedBody = flow.request("refresh", 65_536) {
                LiveWalletCredentialAuthorization.form(
                    mapOf(
                        "client_id" to wia.clientId,
                        "grant_type" to "refresh_token",
                        "refresh_token" to currentGrant.refreshToken,
                        "scope" to POA_SCOPE,
                    ),
                ).toByteArray(Charsets.US_ASCII)
            }
            val headers = authorization.poaRefreshHeaders(currentGrant, wia, pidIssuer, endpoint)
            flow.attempt("refresh")
            val token = try {
                lane.send(
                    endpoint, paddedBody.copyOf(), 32_768,
                    "application/x-www-form-urlencoded", "application/json", headers,
                    requirePragmaNoCache = true,
                )
            } catch (error: PoaProtocolError) {
                cleanupInFlightEpoch()
                throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
            }
            requirePoa(
                token.keys == setOf("access_token", "refresh_token", "token_type", "expires_in", "scope") &&
                    token["token_type"] == "DPoP" && token["scope"] == POA_SCOPE,
            )
            val lifetime = (token["expires_in"] as? Long)?.takeIf { it in 1..900 } ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
            val rotated = token["refresh_token"] as? String ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
            flow.acceptRefresh(token.compact("access_token"), clock.instant().plusSeconds(lifetime), rotated)
            currentGrant = authorization.replenishmentGrant(run, currentGrant.issuanceTransactionId) ?: currentGrant
            flow.updateGrant(currentGrant)
        }

        val access = flow.fields.getValue("access")
        if (flow.fields["grant"] == null) {
            if (!clock.instant().isBefore(Instant.parse(flow.fields.getValue("access_exp")))) {
                cleanupInFlightEpoch()
                throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
            }
            requireRemainingTime(if (isDaily) 210L else 60L)
            val endpoint = pidIssuer.poaEndpoint("/proof-of-age/v1/$run/derivation-grants")
            val grantBindingInner = json(
                mapOf(
                    "issuance_request_id" to epoch,
                    "ka_compact_jwt" to ka,
                    "ordered_target_public_keys" to publicKeys.map(LiveCredentialProofs::jwk),
                    "profile_id" to LivePidPairActivation.PROFILE_ID,
                    "run_id" to run,
                    "wia_compact_jwt" to flow.fields.getValue("wia"),
                ),
            )
            val paddedBody = flow.request("grant", 16_384) { grantBindingInner }
            flow.attempt("grant")
            val grant = try {
                lane.send(
                    endpoint, paddedBody.copyOf(), 16_384,
                    "application/vnd.bg-open-wallet.proof-of-age-derivation-grant-request.v1+json",
                    "application/vnd.bg-open-wallet.proof-of-age-derivation-grant.v1+json",
                    authorization.poaHeaders(currentGrant, access, endpoint),
                )
            } catch (error: PoaProtocolError) {
                cleanupInFlightEpoch()
                throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
            }
            if (grant == mapOf("outcome" to "PREDICATE_NOT_SATISFIED", "issuance_request_id" to epoch)) {
                withContext(NonCancellable) {
                    authorization.retirePoaFamily(
                        runId = run,
                        issuanceId = currentGrant.issuanceTransactionId,
                        outcome = "NON_ENROLLED",
                        terminalRequestBinding = grantBindingInner,
                        plannedTeardown = effectiveTeardown,
                    )
                }
                throw LiveRefusal(LiveIssue.PREDICATE_NOT_SATISFIED)
            }
            requirePoa(grant.keys == setOf("derivation_grant"))
            flow.put("grant" to grant.compact("derivation_grant"))
            flow.removeKeys("grant_request")
        }

        // Batch credential leg
        val now = clock.instant()
        val accessExp = Instant.parse(flow.fields.getValue("access_exp"))
        val batchAttempts = flow.fields["batch_attempts"]?.toIntOrNull() ?: 0
        val batchNext = flow.fields["batch_next"]?.toLongOrNull()
        val proofExp = flow.fields["proof_exp"]?.let(Instant::parse)
        val batchExpired = !now.isBefore(accessExp) ||
            (proofExp != null && !now.isBefore(proofExp)) ||
            batchAttempts >= 2 ||
            (batchNext != null && now.epochSecond > batchNext)
        if (batchExpired) {
            cleanupInFlightEpoch()
            throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
        }
        requireRemainingTime(if (isDaily) 180L else 30L)
        val endpoint = attestationIssuer.poaEndpoint("/openid4vci/$run/credential")
        val paddedBody = flow.request("batch", ProofOfAgeContract.BATCH_REQUEST_BYTES) {
            val issuedAt = clock.instant()
            flow.put("proof_exp" to issuedAt.plusSeconds(60).toString())
            val proof = runInterruptible(Dispatchers.IO) {
                LiveCredentialProofs.proof(keys, aliases.first(), ka, attestationIssuer.toASCIIString(), nonce, issuedAt)
            }
            json(
                mapOf(
                    "credential_configuration_id" to "synthetic_proof_of_age_mdoc_v1",
                    "proof_of_age_derivation_grant" to flow.fields.getValue("grant"),
                    "proofs" to mapOf("jwt" to listOf(proof)),
                ),
            )
        }
        val activeProofExp = Instant.parse(flow.fields.getValue("proof_exp"))
        if (!clock.instant().isBefore(activeProofExp)) {
            cleanupInFlightEpoch()
            throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
        }
        flow.attempt("batch", maxAttempts = 2)
        val result = try {
            lane.send(
                endpoint, paddedBody.copyOf(), ProofOfAgeContract.BATCH_RESPONSE_BYTES,
                "application/json", "application/json",
                authorization.poaHeaders(currentGrant, access, endpoint),
            )
        } catch (error: PoaProtocolError) {
            if (error.status == 400 && error.errorCode.equals("invalid_nonce", ignoreCase = true) &&
                flow.fields["nonce_restarted"] != "1"
            ) {
                val restartMin = if (isDaily) 300L else 150L
                val rem = remainingBeforeTeardown()
                if (rem != null && rem < restartMin) {
                    cleanupInFlightEpoch()
                    throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
                }
                cleanupInFlightEpoch(keepRestartFlag = true)
                flow.put("nonce_restarted" to "1")
                currentGrant = authorization.replenishmentGrant(run, currentGrant.issuanceTransactionId)
                    ?: throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
                flow.updateGrant(currentGrant)
                continue
            }
            cleanupInFlightEpoch()
            throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
        }
        requirePoa(result.keys == setOf("retirement_authorization_receipt", "credentials"))
        flow.put("batch_response" to Base64.getEncoder().encodeToString(json(result.mapValues { requireNotNull(it.value) })))
        flow.removeKeys("batch_request")
    }

    val epoch = flow.fields.getValue("epoch")
    val aliases = flow.fields.getValue("aliases").split(',')
    val publicKeys = aliases.map { keys.publicKey(it) as? ECPublicKey ?: throw LiveRefusal(LiveIssue.INSUFFICIENT_KEY_ASSURANCE) }
    val result = WalletWireJson.decodeResponseObject(Base64.getDecoder().decode(flow.fields.getValue("batch_response")))
    val receipt = result["retirement_authorization_receipt"] as? String ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
    requirePoa(if (activeGeneration == 0L) receipt == "NONE" else receipt != "NONE")
    val rows = result["credentials"] as? List<*> ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
    requirePoa(rows.size == aliases.size)
    val now = clock.instant()
    if (trust.isCrlExpired(now) && refreshCrl != null) {
        refreshCrl(run)
    }
    val statusPrefix = statusOrigin.toASCIIString().trimEnd('/') + "/poa/v1/$run/list-"
    val instances = rows.mapIndexed { index, row ->
        val encoded = (row as? Map<*, *>)?.takeIf { it.keys == setOf("credential") }?.get("credential") as? String
            ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
        val bytes = Base64.getUrlDecoder().decode(encoded)
        requirePoa(LiveWalletCredentialAuthorization.b64url(bytes) == encoded)
        val verified = trust.verify(bytes, publicKeys[index], run, now)
        val uri = verified.statusUri ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
        val statusIndex = verified.statusIndex?.takeIf { it in 0 until 16_384 } ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
        requirePoa(uri.matches(Regex(Regex.escape(statusPrefix) + "[1-9][0-9]*")))
        SingleUsePidInstance("$epoch-$index", aliases[index], statusIndex.toInt(), bytes, verified.validUntil, uri)
    }
    requirePoa(instances.map { it.statusUri to it.statusIndex }.distinct().size == instances.size)
    val references = instances.mapIndexed { ordinal, item ->
        mapOf("credential_ordinal" to ordinal.toLong(), "list_uri" to requireNotNull(item.statusUri), "status_index" to item.statusIndex.toLong())
    }
    val retiring = activeGeneration > 0
    val previous = flow.fields["active_references"]?.let { WalletWireJson.decodeResponseArray(Base64.getDecoder().decode(it)) }
    if (retiring) {
        val familyKey = keys.publicKey(currentGrant.keyAlias) as? ECPublicKey ?: throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
        trust.requireRetirementReceipt(receipt, run, activeGeneration, requireNotNull(previous), familyKey, statusOrigin, now)
        // Before committing daily cutover, require full 120s draining barrier + 30s retirement window before teardown.
        if (flow.fields["cutover_at"] == null) {
            requireRemainingTime(ProofOfAgeContract.DAILY_DRAINING_BARRIER_SECONDS + 30L, cleanupOnFailure = false)
        }
    }
    val admitted = withContext(NonCancellable) { vault.admitPoaBatch(instances, epoch, retiring) }
    if (retiring) {
        if (flow.fields["cutover_at"] == null) {
            flow.put("cutover_at" to clock.instant().toEpochMilli().toString())
        }
        val cutoverMs = flow.fields.getValue("cutover_at").toLong()
        val retirementDeadlineMs = cutoverMs + ProofOfAgeContract.DAILY_DRAINING_BARRIER_SECONDS * 1_000L
        val endpoint = statusOrigin.poaEndpoint("/proof-of-age/v1/$run/prior-generation-retirements")
        val paddedBody = flow.request("retirement", 32_768) {
            json(
                mapOf(
                    "profile_id" to LivePidPairActivation.PROFILE_ID,
                    "run_id" to run,
                    "generation_id" to activeGeneration,
                    "ordered_30_status_references" to requireNotNull(previous),
                    "target_status" to "INVALID",
                ),
            )
        }
        val remainingBarrierMs = retirementDeadlineMs - clock.instant().toEpochMilli()
        if (remainingBarrierMs > 0L && flow.fields["retirement_attempts"] == null) {
            kotlinx.coroutines.delay(remainingBarrierMs)
        }
        if (clock.instant().toEpochMilli() < retirementDeadlineMs) {
            throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
        }
        requireRemainingTime(30L, cleanupOnFailure = false)
        flow.attempt("retirement", slot = 300)
        val reply = try {
            lane.send(
                endpoint, paddedBody.copyOf(), 32_768,
                "application/vnd.bg-open-wallet.proof-of-age-generation-retirement-request.v1+json",
                "application/vnd.bg-open-wallet.proof-of-age-generation-retirement-response.v1+json",
                authorization.poaHeaders(currentGrant, receipt, endpoint),
            )
        } catch (error: PoaProtocolError) {
            throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
        }
        val expected = requireNotNull(previous).map { (it as Map<*, *>) + ("status" to "INVALID") }
        requirePoa(reply == mapOf("results" to expected))
        withContext(NonCancellable) { vault.finishPoaRetirement(epoch) }
    }
    val completedDueDay = flow.fields["admitted_due_day"]?.toLongOrNull() ?: run {
        val nowSec = clock.instant().epochSecond
        val todayStart = Math.floorDiv(nowSec, 86_400L) * 86_400L
        if (nowSec >= todayStart + dailyOffset) todayStart else todayStart - 86_400L
    }
    flow.finish(activeGeneration + 1, Base64.getEncoder().encodeToString(json(references)), dailyOffset, completedDueDay)
    return ProofOfAgeResult(
        PoaEpochSnapshot(
            PoaEpochState.COMMITTED, null, if (retiring) 6 else 5, flow.recoveries, 0,
            admitted, aliases.size, admitted,
        ),
        WalletCredential(
            CredentialKind.AGE, attestationIssuer.toASCIIString(), now.epochSecond,
            instances.minOf { it.validUntil }.epochSecond, emptyMap(), batchCount = admitted, remainingCount = admitted,
        ),
    )
}

internal fun armInitialPoaBootstrap(
    authorization: LiveWalletCredentialAuthorization,
    grant: PidReplenishmentGrant,
    clock: Clock,
    armOfflineSlot: Boolean = false,
): Long {
    val flow = DurablePoaFlow(authorization, grant, clock)
    val offset = flow.ensureDailyOffset()
    if (armOfflineSlot && flow.fields["active_generation"] == null && flow.fields["epoch"] == null) {
        val nowSec = clock.instant().epochSecond
        val nextFiveMin = (Math.floorDiv(nowSec, 300L) + 1L) * 300L
        flow.put("initial_armed_slot" to nextFiveMin.toString())
    }
    return offset
}

/** The encrypted OAuth journal commits token rotation and the pending epoch together. */
private class DurablePoaFlow(
    private val authorization: LiveWalletCredentialAuthorization,
    private var grant: PidReplenishmentGrant,
    private val clock: Clock,
) {
    var fields = authorization.poaFlow(grant)
        private set
    var recoveries = 0
        private set

    fun updateGrant(updated: PidReplenishmentGrant) {
        grant = updated
    }

    fun ensureDailyOffset(): Long {
        fields["daily_offset_seconds"]?.toLongOrNull()?.takeIf { it in 0L..86_399L }?.let { return it }
        val offset = randomDailyOffsetSeconds()
        put("daily_offset_seconds" to offset.toString())
        return offset
    }

    fun put(vararg entries: Pair<String, String>) = save(fields + entries)

    fun removeKeys(vararg keys: String) = save(fields - keys.toSet())

    fun acceptRefresh(access: String, expires: Instant, rotated: String) =
        save(fields + mapOf("access" to access, "access_exp" to expires.toString()) - "refresh_request", rotated)

    fun clearInFlight(keepRestartFlag: Boolean) {
        val retained = buildMap {
            fields["active_generation"]?.let { put("active_generation", it) }
            fields["active_references"]?.let { put("active_references", it) }
            fields["daily_offset_seconds"]?.let { put("daily_offset_seconds", it) }
            fields["last_due_epoch_day"]?.let { put("last_due_epoch_day", it) }
            if (keepRestartFlag) {
                fields["admitted_due_day"]?.let { put("admitted_due_day", it) }
                fields["nonce_restarted"]?.let { put("nonce_restarted", it) }
            }
        }
        save(retained)
    }

    fun finish(generation: Long, references: String, dailyOffset: Long, lastDueEpochDay: Long) = save(
        mapOf(
            "active_generation" to generation.toString(),
            "active_references" to references,
            "daily_offset_seconds" to dailyOffset.toString(),
            "last_due_epoch_day" to lastDueEpochDay.toString(),
        ),
    )

    suspend fun request(leg: String, size: Int, make: suspend () -> ByteArray): ByteArray {
        val key = "${leg}_request"
        fields[key]?.let { return Base64.getDecoder().decode(it) }
        val padded = padded(make(), size)
        put(key to Base64.getEncoder().encodeToString(padded))
        return padded
    }

    fun attempt(leg: String, slot: Long = 60, maxAttempts: Int = Int.MAX_VALUE) {
        val now = clock.instant().epochSecond
        val attempts = fields["${leg}_attempts"]?.toInt() ?: 0
        val next = fields["${leg}_next"]?.toLong()
        if (attempts >= maxAttempts || next != null && (now < next || now % slot != 0L || leg == "batch" && now != next)) {
            throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
        }
        if (attempts != 0) recoveries++
        put("${leg}_attempts" to (attempts + 1).toString(), "${leg}_next" to ((now / slot + 1) * slot).toString())
    }

    private fun save(next: Map<String, String>, rotated: String? = null) {
        authorization.savePoaFlow(grant, next, rotated)
        fields = next
    }

    private fun randomDailyOffsetSeconds(): Long {
        val limit = 86_400L
        val maxUnbiased = (0x1_0000_0000L / limit) * limit
        while (true) {
            val sample = ByteBuffer.wrap(OsCsprng.next(4)).int.toLong() and 0xffff_ffffL
            if (sample < maxUnbiased) return sample % limit
        }
    }
}

private const val POA_SCOPE = "proof_of_age_replenishment"
private const val COVER_ENCODING = "bgow-pad-v1"

internal suspend fun LiveProofOfAgeTransport.post(
    destination: URI, inner: ByteArray, requestSize: Int, responseSize: Int, requestType: String?,
    responseType: String = "application/json", headers: Map<String, String> = emptyMap(),
): Map<String, Any?> {
    return send(destination, padded(inner, requestSize), responseSize, requestType, responseType, headers)
}

internal fun padded(inner: ByteArray, requestSize: Int): ByteArray = try {
    requirePoa(inner.size <= requestSize - 12)
    BgowPadV1.encode(inner, requestSize, OsCsprng.next(requestSize - 12 - inner.size))
} finally {
    inner.fill(0)
}

internal suspend fun LiveProofOfAgeTransport.send(
    destination: URI,
    padded: ByteArray,
    responseSize: Int,
    requestType: String?,
    responseType: String,
    headers: Map<String, String>,
    requirePragmaNoCache: Boolean = false,
): Map<String, Any?> {
    val requestSize = padded.size
    val requestHeaders = LinkedHashMap<String, String>().apply {
        putAll(headers)
        requestType?.let { put("Content-Type", it) }
        put("Content-Encoding", COVER_ENCODING)
        put("Accept-Encoding", COVER_ENCODING)
        put("Content-Length", requestSize.toString())
        put("Cache-Control", "no-store")
    }
    val response = try { exchange(destination, requestHeaders, padded, responseSize) } finally { padded.fill(0) }
    if (response.status in setOf(400, 401, 409, 410) &&
        response.contentEncoding == COVER_ENCODING &&
        response.body.size == responseSize
    ) {
        val decoded = try { BgowPadV1.decode(response.body, responseSize) } finally { response.body.fill(0) }
        val fields = try { WalletWireJson.decodeResponseObject(decoded) } finally { decoded.fill(0) }
        val errorCode = (fields["error"] as? String).orEmpty()
        throw PoaProtocolError(response.status, errorCode, fields)
    }
    if (requirePragmaNoCache && response.headers.isNotEmpty()) {
        val pragma = response.headers.entries.firstOrNull { it.key.equals("pragma", ignoreCase = true) }?.value
        requirePoa(pragma == "no-cache")
    }
    requirePoa(response.status == 200 && response.mediaType == responseType && response.contentEncoding == COVER_ENCODING)
    val decoded = try { BgowPadV1.decode(response.body, responseSize) } finally { response.body.fill(0) }
    return try { WalletWireJson.decodeResponseObject(decoded) } finally { decoded.fill(0) }
}

private fun URI.poaEndpoint(path: String): URI =
    URI(scheme, null, host, port, rawPath.orEmpty().trimEnd('/') + path, null, null).withoutDefaultHttpsPort()

private fun Map<String, Any?>.compact(name: String): String =
    (get(name) as? String)?.takeIf(LiveWalletCredentialAuthorization::isCompactJws)
        ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)

private fun requirePoa(valid: Boolean) {
    if (!valid) throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
}
