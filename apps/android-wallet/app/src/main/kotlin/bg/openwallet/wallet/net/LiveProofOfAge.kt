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
import java.security.KeyFactory
import java.security.interfaces.ECPublicKey
import java.security.spec.X509EncodedKeySpec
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

/**
 * The resumable PoA legs. Each leg owns its journal name (for the `<leg>_request` replay body and
 * `<leg>_attempts`/`<leg>_next` retry slots), its retry cadence, and the minimum time that must
 * remain before the planned teardown for the leg to start: daily replenishment (generation > 0)
 * reserves room for the draining barrier and retirement window, the initial bootstrap does not.
 */
private enum class PoaLeg(
    val journalName: String,
    private val dailyBudgetSeconds: Long,
    private val initialBudgetSeconds: Long,
    val slotSeconds: Long = 60L,
    val maxAttempts: Int = Int.MAX_VALUE,
    /** A retry must land exactly on the journaled next slot, not merely after it. */
    val exactRetrySlot: Boolean = false,
) {
    NONCE("nonce", 300L, 150L),
    ATTESTATION("wia_ka", 270L, 120L),
    REFRESH("refresh", 240L, 90L),
    DERIVATION_GRANT("grant", 210L, 60L),
    BATCH("batch", 180L, 30L, maxAttempts = 2, exactRetrySlot = true),
    RETIREMENT("retirement", RETIREMENT_WINDOW_SECONDS, RETIREMENT_WINDOW_SECONDS, slotSeconds = 300L),
    ;

    val requestKey get() = "${journalName}_request"
    val attemptsKey get() = "${journalName}_attempts"
    val nextKey get() = "${journalName}_next"

    fun teardownBudget(daily: Boolean): Long = if (daily) dailyBudgetSeconds else initialBudgetSeconds
}

private const val RETIREMENT_WINDOW_SECONDS = 30L

/** A daily cutover commits only when the full draining barrier and the retirement window still fit. */
private const val CUTOVER_BUDGET_SECONDS = ProofOfAgeContract.DAILY_DRAINING_BARRIER_SECONDS + RETIREMENT_WINDOW_SECONDS

/** Remaining time before the planned teardown; with no planned teardown every budget fits. */
private class PoaTeardownClock(private val teardown: Instant?, private val clock: Clock) {
    fun fits(budgetSeconds: Long, strictlyGreater: Boolean = false): Boolean {
        val remaining = teardown?.let { it.epochSecond - clock.instant().epochSecond } ?: return true
        return remaining > 0L && if (strictlyGreater) remaining > budgetSeconds else remaining >= budgetSeconds
    }
}

/** Daily replenishment is admitted at most once per UTC day, at the family's random UTC offset. */
private class PoaDailySchedule(val offsetSeconds: Long) {
    init {
        require(offsetSeconds in 0L until DAY_SECONDS)
    }

    /** The UTC day to admit now, or `null` before today's offset or once today was already admitted. */
    fun admissibleDay(nowSeconds: Long, lastDueDay: Long?): Long? {
        val today = utcDayStart(nowSeconds)
        return today.takeIf { nowSeconds >= today + offsetSeconds && (lastDueDay == null || today > lastDueDay) }
    }

    /** The most recent UTC day whose offset has already passed at [nowSeconds]. */
    fun latestDueDay(nowSeconds: Long): Long {
        val today = utcDayStart(nowSeconds)
        return if (nowSeconds >= today + offsetSeconds) today else today - DAY_SECONDS
    }

    companion object {
        const val DAY_SECONDS = 86_400L
        const val INITIAL_SLOT_SECONDS = 300L

        fun utcDayStart(epochSecond: Long) = Math.floorDiv(epochSecond, DAY_SECONDS) * DAY_SECONDS

        fun nextInitialSlot(epochSecond: Long) = (Math.floorDiv(epochSecond, INITIAL_SLOT_SECONDS) + 1L) * INITIAL_SLOT_SECONDS
    }
}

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
    val flow = DurablePoaFlow(authorization, currentGrant, clock)
    val schedule = flow.ensureDailySchedule()
    val effectiveTeardown = plannedTeardown ?: trust.plannedTeardown
    val teardown = PoaTeardownClock(effectiveTeardown, clock)
    val activeGeneration = flow.activeGeneration
    val isDaily = activeGeneration > 0L

    fun cleanupInFlightEpoch(keepRestartFlag: Boolean = false) {
        flow.aliases.forEach { alias -> runCatching { keys.destroy(alias) } }
        flow.clearInFlight(keepRestartFlag)
    }

    fun refuse(cleanup: Boolean = true): Nothing {
        if (cleanup) cleanupInFlightEpoch()
        throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
    }

    /** Refuses a leg that no longer fits before teardown; a sent batch keeps its epoch for replay. */
    fun requireBudget(budgetSeconds: Long, strictlyGreater: Boolean = false, cleanupOnFailure: Boolean = true) {
        if (!teardown.fits(budgetSeconds, strictlyGreater)) refuse(cleanupOnFailure && flow[PoaLeg.BATCH.attemptsKey] == null)
    }

    fun requireLegBudget(leg: PoaLeg, cleanupOnFailure: Boolean = true) =
        requireBudget(leg.teardownBudget(isDaily), cleanupOnFailure = cleanupOnFailure)

    fun requireNotExpired(expiry: Instant?) {
        if (expiry != null && !clock.instant().isBefore(expiry)) refuse()
    }

    // Admission: at most one epoch per due daily UTC offset, or per armed initial five-minute slot.
    if (flow.epoch == null) {
        val nowSec = clock.instant().epochSecond
        if (isDaily) {
            val dueDay = schedule.admissibleDay(nowSec, flow.lastDueEpochDay) ?: refuse(cleanup = false)
            requireBudget(PoaLeg.NONCE.teardownBudget(daily = true), strictlyGreater = true, cleanupOnFailure = false)
            flow.put(PoaField.ADMITTED_DUE_DAY to dueDay.toString())
        } else {
            val armedSlot = flow.initialArmedSlot
            if (armedSlot != null && (nowSec < armedSlot || nowSec % PoaDailySchedule.INITIAL_SLOT_SECONDS != 0L)) {
                refuse(cleanup = false)
            }
            requireBudget(PoaLeg.NONCE.teardownBudget(daily = false), strictlyGreater = true, cleanupOnFailure = false)
        }
    }

    // 5-leg acquisition loop (supports at most one bounded full 5-leg restart on authenticated 400 invalid_nonce).
    while (flow[PoaField.BATCH_RESPONSE] == null) {
        if (flow.epoch == null) {
            requireLegBudget(PoaLeg.NONCE, cleanupOnFailure = false)
            val nonceEndpoint = attestationIssuer.poaEndpoint("/openid4vci/$run/nonce")
            val nonceFields = try {
                lane.post(nonceEndpoint, ByteArray(0), 16_384, 16_384, null)
            } catch (error: PoaProtocolError) {
                refuse(cleanup = false)
            }
            requirePoa(nonceFields.keys == setOf("c_nonce"))
            val nonce = nonceFields["c_nonce"] as? String ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
            LiveCredentialWire.canonicalBase64url(nonce, 32)
            val aliases = List(ProofOfAgeContract.KEY_COUNT) { AndroidKeystoreCredentialKeys.ALIAS_PREFIX + "poa.attested." + reference() }
            flow.put(
                PoaField.EPOCH to reference(),
                PoaField.NONCE to nonce,
                PoaField.ALIASES to aliases.joinToString(","),
                PoaField.WIA_PROCESS_ID to reference(),
            )
            flow.remove(PoaField.INITIAL_ARMED_SLOT)
        }
        val epoch = flow.requireField(PoaField.EPOCH)
        val nonce = flow.requireField(PoaField.NONCE)
        val aliases = flow.aliases
        requirePoa(aliases.size == ProofOfAgeContract.KEY_COUNT && aliases.distinct().size == aliases.size)

        if (flow[PoaField.WIA] == null) {
            requireLegBudget(PoaLeg.ATTESTATION)
            val processId = flow[PoaField.WIA_PROCESS_ID] ?: reference().also { flow.put(PoaField.WIA_PROCESS_ID to it) }
            val keysReady = flow.keysReady
            val holders = runInterruptible(Dispatchers.IO) {
                aliases.map { alias ->
                    val existing = keys.publicKey(alias)
                    when {
                        existing != null -> LiveHolderKey(alias, existing, emptyList())
                        keysReady -> throw LiveRefusal(LiveIssue.INSUFFICIENT_KEY_ASSURANCE)
                        else -> keys.generateHolder(alias, nonce)
                    }
                }
            }
            requirePoa(holders.map { it.publicKey }.distinct().size == aliases.size)
            if (!keysReady) flow.put(PoaField.KEYS_READY to "1")
            val preparedBody = flow.payload(PoaLeg.ATTESTATION.requestKey)
                ?: lane.prepareAttestBody(run, nonce, processId, holders)?.let { raw ->
                    padded(raw, 65_536).also { flow.putPayload(PoaLeg.ATTESTATION.requestKey, it) }
                }
            flow.attempt(PoaLeg.ATTESTATION)
            val (wia, ka) = try {
                if (preparedBody != null) {
                    lane.sendAttest(run, processId, preparedBody.copyOf())
                } else {
                    lane.attest(run, nonce, holders)
                }
            } catch (error: PoaProtocolError) {
                refuse()
            }
            requirePoa(LiveWalletCredentialAuthorization.isCompactJws(ka) && clock.instant().isBefore(wia.expiresAt))
            flow.put(
                PoaField.WIA to wia.jwt,
                PoaField.CLIENT to wia.clientId,
                PoaField.WIA_EXP to wia.expiresAt.toString(),
                PoaField.UNIT to wia.key.unitHandle,
                PoaField.UNIT_KEY to wia.key.keyId,
                PoaField.UNIT_SPKI to Base64.getEncoder().encodeToString(wia.key.publicKey.encoded),
                PoaField.KA to ka,
            )
            flow.remove(PoaLeg.ATTESTATION.requestKey)
        }

        val publicKeys = aliases.map { keys.publicKey(it) as? ECPublicKey ?: throw LiveRefusal(LiveIssue.INSUFFICIENT_KEY_ASSURANCE) }
        val ka = flow.requireField(PoaField.KA)

        if (flow[PoaField.ACCESS] == null) {
            val wiaExpiry = flow.requireInstant(PoaField.WIA_EXP)
            requireNotExpired(wiaExpiry)
            requireLegBudget(PoaLeg.REFRESH)
            val wia = flow.attestation(wiaExpiry)
            val endpoint = pidIssuer.poaEndpoint("/oauth/$run/token")
            val paddedBody = flow.request(PoaLeg.REFRESH, 65_536) {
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
            flow.attempt(PoaLeg.REFRESH)
            val token = try {
                lane.send(
                    endpoint, paddedBody.copyOf(), 32_768,
                    "application/x-www-form-urlencoded", "application/json", headers,
                    requirePragmaNoCache = true,
                )
            } catch (error: PoaProtocolError) {
                refuse()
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

        val access = flow.requireField(PoaField.ACCESS)
        val accessExpiry = flow.requireInstant(PoaField.ACCESS_EXP)
        if (flow[PoaField.GRANT] == null) {
            requireNotExpired(accessExpiry)
            requireLegBudget(PoaLeg.DERIVATION_GRANT)
            val endpoint = pidIssuer.poaEndpoint("/proof-of-age/v1/$run/derivation-grants")
            val grantBindingInner = json(
                mapOf(
                    "issuance_request_id" to epoch,
                    "ka_compact_jwt" to ka,
                    "ordered_target_public_keys" to publicKeys.map(LiveCredentialProofs::jwk),
                    "profile_id" to LivePidPairActivation.PROFILE_ID,
                    "run_id" to run,
                    "wia_compact_jwt" to flow.requireField(PoaField.WIA),
                ),
            )
            val paddedBody = flow.request(PoaLeg.DERIVATION_GRANT, 16_384) { grantBindingInner }
            flow.attempt(PoaLeg.DERIVATION_GRANT)
            val grant = try {
                lane.send(
                    endpoint, paddedBody.copyOf(), 16_384,
                    "application/vnd.bg-open-wallet.proof-of-age-derivation-grant-request.v1+json",
                    "application/vnd.bg-open-wallet.proof-of-age-derivation-grant.v1+json",
                    authorization.poaHeaders(currentGrant, access, endpoint),
                )
            } catch (error: PoaProtocolError) {
                refuse()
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
            flow.put(PoaField.GRANT to grant.compact("derivation_grant"))
            flow.remove(PoaLeg.DERIVATION_GRANT.requestKey)
        }

        // Batch credential leg: at most two attempts, each inside the access-token and proof lifetimes.
        val batchAttempts = flow.batchAttempts ?: 0
        val batchNext = flow.long(PoaLeg.BATCH.nextKey)
        requireNotExpired(accessExpiry)
        requireNotExpired(flow.instant(PoaField.PROOF_EXP))
        if (batchAttempts >= PoaLeg.BATCH.maxAttempts || (batchNext != null && clock.instant().epochSecond > batchNext)) refuse()
        requireLegBudget(PoaLeg.BATCH)
        val endpoint = attestationIssuer.poaEndpoint("/openid4vci/$run/credential")
        val paddedBody = flow.request(PoaLeg.BATCH, ProofOfAgeContract.BATCH_REQUEST_BYTES) {
            val issuedAt = clock.instant()
            flow.put(PoaField.PROOF_EXP to issuedAt.plusSeconds(60).toString())
            val proof = runInterruptible(Dispatchers.IO) {
                LiveCredentialProofs.proof(keys, aliases.first(), ka, attestationIssuer.toASCIIString(), nonce, issuedAt)
            }
            json(
                mapOf(
                    "credential_configuration_id" to "synthetic_proof_of_age_mdoc_v1",
                    "proof_of_age_derivation_grant" to flow.requireField(PoaField.GRANT),
                    "proofs" to mapOf("jwt" to listOf(proof)),
                ),
            )
        }
        requireNotExpired(flow.requireInstant(PoaField.PROOF_EXP))
        flow.attempt(PoaLeg.BATCH)
        val result = try {
            lane.send(
                endpoint, paddedBody.copyOf(), ProofOfAgeContract.BATCH_RESPONSE_BYTES,
                "application/json", "application/json",
                authorization.poaHeaders(currentGrant, access, endpoint),
            )
        } catch (error: PoaProtocolError) {
            val restartable = error.status == 400 && error.errorCode.equals("invalid_nonce", ignoreCase = true) && !flow.nonceRestarted
            if (!restartable || !teardown.fits(PoaLeg.NONCE.teardownBudget(isDaily))) refuse()
            cleanupInFlightEpoch(keepRestartFlag = true)
            flow.put(PoaField.NONCE_RESTARTED to "1")
            currentGrant = authorization.replenishmentGrant(run, currentGrant.issuanceTransactionId)
                ?: throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
            flow.updateGrant(currentGrant)
            continue
        }
        requirePoa(result.keys == setOf("retirement_authorization_receipt", "credentials"))
        flow.putPayload(PoaField.BATCH_RESPONSE, json(result.mapValues { requireNotNull(it.value) }))
        flow.remove(PoaLeg.BATCH.requestKey)
    }

    val epoch = flow.requireField(PoaField.EPOCH)
    val aliases = flow.aliases
    val publicKeys = aliases.map { keys.publicKey(it) as? ECPublicKey ?: throw LiveRefusal(LiveIssue.INSUFFICIENT_KEY_ASSURANCE) }
    val result = WalletWireJson.decodeResponseObject(requireNotNull(flow.payload(PoaField.BATCH_RESPONSE)))
    val receipt = result["retirement_authorization_receipt"] as? String ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
    requirePoa(if (activeGeneration == 0L) receipt == "NONE" else receipt != "NONE")
    val rows = result["credentials"] as? List<*> ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
    requirePoa(rows.size == aliases.size)
    val now = clock.instant()
    if (trust.isCrlExpired(now) && refreshCrl != null) {
        refreshCrl(run)
    }
    val statusUriPattern = Regex(Regex.escape(statusOrigin.toASCIIString().trimEnd('/') + "/poa/v1/$run/list-") + "[1-9][0-9]*")
    val instances = rows.mapIndexed { index, row ->
        val encoded = (row as? Map<*, *>)?.takeIf { it.keys == setOf("credential") }?.get("credential") as? String
            ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
        val bytes = Base64.getUrlDecoder().decode(encoded)
        requirePoa(LiveWalletCredentialAuthorization.b64url(bytes) == encoded)
        val verified = trust.verify(bytes, publicKeys[index], run, now)
        val uri = verified.statusUri ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
        val statusIndex = verified.statusIndex?.takeIf { it in 0 until 16_384 } ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
        requirePoa(uri.matches(statusUriPattern))
        SingleUsePidInstance("$epoch-$index", aliases[index], statusIndex.toInt(), bytes, verified.validUntil, uri)
    }
    requirePoa(instances.map { it.statusUri to it.statusIndex }.distinct().size == instances.size)
    val references = instances.mapIndexed { ordinal, item ->
        mapOf("credential_ordinal" to ordinal.toLong(), "list_uri" to requireNotNull(item.statusUri), "status_index" to item.statusIndex.toLong())
    }
    val retiring = activeGeneration > 0L
    val previous = flow.payload(PoaField.ACTIVE_REFERENCES)?.let(WalletWireJson::decodeResponseArray)
    if (retiring) {
        val familyKey = keys.publicKey(currentGrant.keyAlias) as? ECPublicKey ?: throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
        trust.requireRetirementReceipt(receipt, run, activeGeneration, requireNotNull(previous), familyKey, statusOrigin, now)
        if (flow.cutoverAt == null) requireBudget(CUTOVER_BUDGET_SECONDS, cleanupOnFailure = false)
    }
    val admitted = withContext(NonCancellable) { vault.admitPoaBatch(instances, epoch, retiring) }
    if (retiring) {
        val cutoverAt = flow.cutoverAt ?: Instant.ofEpochMilli(clock.instant().toEpochMilli()).also { flow.put(PoaField.CUTOVER_AT to it.toEpochMilli().toString()) }
        val retirementDeadline = cutoverAt.plusSeconds(ProofOfAgeContract.DAILY_DRAINING_BARRIER_SECONDS)
        val endpoint = statusOrigin.poaEndpoint("/proof-of-age/v1/$run/prior-generation-retirements")
        val paddedBody = flow.request(PoaLeg.RETIREMENT, 32_768) {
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
        val remainingBarrierMs = retirementDeadline.toEpochMilli() - clock.instant().toEpochMilli()
        if (remainingBarrierMs > 0L && flow[PoaLeg.RETIREMENT.attemptsKey] == null) {
            kotlinx.coroutines.delay(remainingBarrierMs)
        }
        if (clock.instant().isBefore(retirementDeadline)) refuse(cleanup = false)
        requireLegBudget(PoaLeg.RETIREMENT, cleanupOnFailure = false)
        flow.attempt(PoaLeg.RETIREMENT)
        val reply = try {
            lane.send(
                endpoint, paddedBody.copyOf(), 32_768,
                "application/vnd.bg-open-wallet.proof-of-age-generation-retirement-request.v1+json",
                "application/vnd.bg-open-wallet.proof-of-age-generation-retirement-response.v1+json",
                authorization.poaHeaders(currentGrant, receipt, endpoint),
            )
        } catch (error: PoaProtocolError) {
            refuse(cleanup = false)
        }
        val expected = requireNotNull(previous).map { (it as Map<*, *>) + ("status" to "INVALID") }
        requirePoa(reply == mapOf("results" to expected))
        withContext(NonCancellable) { vault.finishPoaRetirement(epoch) }
    }
    val completedDueDay = flow.long(PoaField.ADMITTED_DUE_DAY) ?: schedule.latestDueDay(clock.instant().epochSecond)
    flow.finish(activeGeneration + 1, json(references), schedule, completedDueDay)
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
    val schedule = flow.ensureDailySchedule()
    if (armOfflineSlot && flow[PoaField.ACTIVE_GENERATION] == null && flow.epoch == null) {
        flow.put(PoaField.INITIAL_ARMED_SLOT to PoaDailySchedule.nextInitialSlot(clock.instant().epochSecond).toString())
    }
    return schedule.offsetSeconds
}

/**
 * Field names of the encrypted per-family PoA journal. The on-disk row stays a flat string map so
 * existing journals remain readable; [DurablePoaFlow] gives the fields their types.
 */
internal object PoaField {
    // Committed generation and schedule: survive every in-flight cleanup.
    const val ACTIVE_GENERATION = "active_generation"
    const val ACTIVE_REFERENCES = "active_references"
    const val DAILY_OFFSET_SECONDS = "daily_offset_seconds"
    const val LAST_DUE_EPOCH_DAY = "last_due_epoch_day"

    // Admission of the in-flight epoch.
    const val ADMITTED_DUE_DAY = "admitted_due_day"
    const val INITIAL_ARMED_SLOT = "initial_armed_slot"
    const val NONCE_RESTARTED = "nonce_restarted"

    // In-flight epoch: nonce, journaled target keys and the leg results.
    const val EPOCH = "epoch"
    const val NONCE = "nonce"
    const val ALIASES = "aliases"
    const val KEYS_READY = "keys_ready"
    const val WIA_PROCESS_ID = "wia_process_id"
    const val WIA = "wia"
    const val CLIENT = "client"
    const val WIA_EXP = "wia_exp"
    const val UNIT = "unit"
    const val UNIT_KEY = "unit_key"
    const val UNIT_SPKI = "unit_spki"
    const val KA = "ka"
    const val ACCESS = "access"
    const val ACCESS_EXP = "access_exp"
    const val GRANT = "grant"
    const val PROOF_EXP = "proof_exp"
    const val BATCH_RESPONSE = "batch_response"
    const val CUTOVER_AT = "cutover_at"

    val COMMITTED = setOf(ACTIVE_GENERATION, ACTIVE_REFERENCES, DAILY_OFFSET_SECONDS, LAST_DUE_EPOCH_DAY)

    /** Kept across the single bounded invalid_nonce restart so it is neither re-admitted nor repeated. */
    val RESTART = setOf(ADMITTED_DUE_DAY, NONCE_RESTARTED)

    fun aliases(row: Map<String, String>): List<String> = row[ALIASES]?.split(',')?.filter(String::isNotEmpty).orEmpty()
}

/** The encrypted OAuth journal commits token rotation and the pending epoch together. */
private class DurablePoaFlow(
    private val authorization: LiveWalletCredentialAuthorization,
    private var grant: PidReplenishmentGrant,
    private val clock: Clock,
) {
    private var fields = authorization.poaFlow(grant)
    var recoveries = 0
        private set

    operator fun get(key: String): String? = fields[key]

    fun requireField(key: String): String = fields[key] ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)

    fun long(key: String): Long? = fields[key]?.toLongOrNull()

    fun instant(key: String): Instant? = fields[key]?.let(Instant::parse)

    fun requireInstant(key: String): Instant = Instant.parse(requireField(key))

    fun payload(key: String): ByteArray? = fields[key]?.let(Base64.getDecoder()::decode)

    val epoch get() = fields[PoaField.EPOCH]
    val aliases get() = PoaField.aliases(fields)
    val activeGeneration get() = fields[PoaField.ACTIVE_GENERATION]?.toLong() ?: 0L
    val lastDueEpochDay get() = long(PoaField.LAST_DUE_EPOCH_DAY)
    val initialArmedSlot get() = long(PoaField.INITIAL_ARMED_SLOT)
    val keysReady get() = fields[PoaField.KEYS_READY] == "1"
    val nonceRestarted get() = fields[PoaField.NONCE_RESTARTED] == "1"
    val batchAttempts get() = fields[PoaLeg.BATCH.attemptsKey]?.toIntOrNull()
    val cutoverAt get() = long(PoaField.CUTOVER_AT)?.let(Instant::ofEpochMilli)

    fun attestation(expiresAt: Instant): LiveClientAttestation {
        val unitKey = KeyFactory.getInstance("EC").generatePublic(
            X509EncodedKeySpec(Base64.getDecoder().decode(requireField(PoaField.UNIT_SPKI))),
        ) as ECPublicKey
        return LiveClientAttestation(
            requireField(PoaField.WIA),
            requireField(PoaField.CLIENT),
            expiresAt,
            LiveUnitPopKey(requireField(PoaField.UNIT), requireField(PoaField.UNIT_KEY), unitKey),
        )
    }

    fun updateGrant(updated: PidReplenishmentGrant) {
        grant = updated
    }

    fun ensureDailySchedule(): PoaDailySchedule {
        long(PoaField.DAILY_OFFSET_SECONDS)?.takeIf { it in 0L until PoaDailySchedule.DAY_SECONDS }?.let { return PoaDailySchedule(it) }
        val offset = randomDailyOffsetSeconds()
        put(PoaField.DAILY_OFFSET_SECONDS to offset.toString())
        return PoaDailySchedule(offset)
    }

    fun put(vararg entries: Pair<String, String>) = save(fields + entries)

    fun putPayload(key: String, bytes: ByteArray) = put(key to Base64.getEncoder().encodeToString(bytes))

    fun remove(key: String) = save(fields - key)

    fun acceptRefresh(access: String, expires: Instant, rotated: String) = save(
        fields + mapOf(PoaField.ACCESS to access, PoaField.ACCESS_EXP to expires.toString()) - PoaLeg.REFRESH.requestKey,
        rotated,
    )

    fun clearInFlight(keepRestartFlag: Boolean) {
        val retained = if (keepRestartFlag) PoaField.COMMITTED + PoaField.RESTART else PoaField.COMMITTED
        save(fields.filterKeys(retained::contains))
    }

    fun finish(generation: Long, references: ByteArray, schedule: PoaDailySchedule, lastDueEpochDay: Long) = save(
        mapOf(
            PoaField.ACTIVE_GENERATION to generation.toString(),
            PoaField.ACTIVE_REFERENCES to Base64.getEncoder().encodeToString(references),
            PoaField.DAILY_OFFSET_SECONDS to schedule.offsetSeconds.toString(),
            PoaField.LAST_DUE_EPOCH_DAY to lastDueEpochDay.toString(),
        ),
    )

    /** Returns the leg's journaled padded body, creating and journaling it on first use. */
    suspend fun request(leg: PoaLeg, size: Int, make: suspend () -> ByteArray): ByteArray {
        payload(leg.requestKey)?.let { return it }
        return padded(make(), size).also { putPayload(leg.requestKey, it) }
    }

    /** Journals one more attempt of [leg], refusing a retry outside the leg's next slot or attempt cap. */
    fun attempt(leg: PoaLeg) {
        val now = clock.instant().epochSecond
        val attempts = fields[leg.attemptsKey]?.toInt() ?: 0
        val next = fields[leg.nextKey]?.toLong()
        val outsideSlot = next != null && (now < next || now % leg.slotSeconds != 0L || leg.exactRetrySlot && now != next)
        if (attempts >= leg.maxAttempts || outsideSlot) throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
        if (attempts != 0) recoveries++
        put(leg.attemptsKey to (attempts + 1).toString(), leg.nextKey to ((now / leg.slotSeconds + 1) * leg.slotSeconds).toString())
    }

    private fun save(next: Map<String, String>, rotated: String? = null) {
        authorization.savePoaFlow(grant, next, rotated)
        fields = next
    }

    private fun randomDailyOffsetSeconds(): Long {
        val limit = PoaDailySchedule.DAY_SECONDS
        val maxUnbiased = (0x1_0000_0000L / limit) * limit
        while (true) {
            val sample = ByteBuffer.wrap(OsCsprng.next(4)).int.toLong() and 0xffff_ffffL
            if (sample < maxUnbiased) return sample % limit
        }
    }
}

private const val POA_SCOPE = "proof_of_age_replenishment"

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
    val requestHeaders = PoaCoverProfile.requestHeaders(headers, requestType, padded.size)
    val response = try { exchange(destination, requestHeaders, padded, responseSize) } finally { padded.fill(0) }
    if (response.status in setOf(400, 401, 409, 410) &&
        response.contentEncoding == PoaCoverProfile.ENCODING &&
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
    requirePoa(response.status == 200 && response.mediaType == responseType && response.contentEncoding == PoaCoverProfile.ENCODING)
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
