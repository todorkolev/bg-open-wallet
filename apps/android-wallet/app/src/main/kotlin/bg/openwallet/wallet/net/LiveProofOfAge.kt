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
}

internal data class PoaCoverResponse(val status: Int, val mediaType: String, val contentEncoding: String, val body: ByteArray)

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
): ProofOfAgeResult {
    val run = persisted.runId
    LiveCredentialWire.canonicalBase64url(run, 16)
    val attestationIssuer = lane.issuer
    requirePoa(attestationIssuer.scheme == "https" && attestationIssuer.host != null && attestationIssuer.rawUserInfo == null &&
        attestationIssuer.rawQuery == null && attestationIssuer.rawFragment == null)
    val flow = DurablePoaFlow(authorization, persisted, clock)
    if (flow.fields["epoch"] == null) {
        val nonceEndpoint = attestationIssuer.poaEndpoint("/openid4vci/$run/nonce")
        val nonceFields = lane.post(nonceEndpoint, ByteArray(0), 16_384, 16_384, null)
        requirePoa(nonceFields.keys == setOf("c_nonce"))
        val nonce = nonceFields["c_nonce"] as? String ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
        LiveCredentialWire.canonicalBase64url(nonce, 32)
        val aliases = List(ProofOfAgeContract.KEY_COUNT) { AndroidKeystoreCredentialKeys.ALIAS_PREFIX + "poa.attested." + reference() }
        flow.put("epoch" to reference(), "nonce" to nonce, "aliases" to aliases.joinToString(","))
    }
    val epoch = flow.fields.getValue("epoch")
    val nonce = flow.fields.getValue("nonce")
    val aliases = flow.fields.getValue("aliases").split(',')
    val activeGeneration = flow.fields["active_generation"]?.toLong() ?: 0L
    requirePoa(aliases.size == ProofOfAgeContract.KEY_COUNT && aliases.distinct().size == aliases.size)
    if (flow.fields["wia"] == null) {
        val holders = runInterruptible(Dispatchers.IO) {
            aliases.map { alias ->
                if (keys.publicKey(alias) != null) keys.destroy(alias)
                keys.generateHolder(alias, nonce)
            }
        }
        requirePoa(holders.map { it.publicKey }.distinct().size == aliases.size)
        val (wia, ka) = lane.attest(run, nonce, holders)
        requirePoa(LiveWalletCredentialAuthorization.isCompactJws(ka) && clock.instant().isBefore(wia.expiresAt))
        flow.put("wia" to wia.jwt, "client" to wia.clientId, "wia_exp" to wia.expiresAt.toString(),
            "unit" to wia.key.unitHandle, "unit_key" to wia.key.keyId,
            "unit_spki" to Base64.getEncoder().encodeToString(wia.key.publicKey.encoded), "ka" to ka)
    }
    val publicKeys = aliases.map { keys.publicKey(it) as? ECPublicKey ?: throw LiveRefusal(LiveIssue.INSUFFICIENT_KEY_ASSURANCE) }
    val ka = flow.fields.getValue("ka")
    if (flow.fields["access"] == null) {
        val wiaExpiry = Instant.parse(flow.fields.getValue("wia_exp"))
        requirePoa(clock.instant() < wiaExpiry)
        val unitKey = java.security.KeyFactory.getInstance("EC").generatePublic(java.security.spec.X509EncodedKeySpec(
            Base64.getDecoder().decode(flow.fields.getValue("unit_spki")),
        )) as ECPublicKey
        val wia = LiveClientAttestation(flow.fields.getValue("wia"), flow.fields.getValue("client"), wiaExpiry,
            LiveUnitPopKey(flow.fields.getValue("unit"), flow.fields.getValue("unit_key"), unitKey))
        val endpoint = pidIssuer.poaEndpoint("/oauth/$run/token")
        val padded = flow.request("refresh", 65_536) {
            LiveWalletCredentialAuthorization.form(mapOf(
                "client_id" to wia.clientId, "grant_type" to "refresh_token",
                "refresh_token" to persisted.refreshToken, "scope" to POA_SCOPE,
            )).toByteArray(Charsets.US_ASCII)
        }
        val headers = authorization.poaRefreshHeaders(persisted, wia, pidIssuer, endpoint)
        flow.attempt("refresh")
        val token = lane.send(endpoint, padded, 32_768, "application/x-www-form-urlencoded", "application/json", headers)
        requirePoa(token.keys == setOf("access_token", "refresh_token", "token_type", "expires_in", "scope") &&
            token["token_type"] == "DPoP" && token["scope"] == POA_SCOPE)
        val lifetime = (token["expires_in"] as? Long)?.takeIf { it in 1..900 } ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
        val rotated = token["refresh_token"] as? String ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
        flow.acceptRefresh(token.compact("access_token"), clock.instant().plusSeconds(lifetime), rotated)
    }
    val access = flow.fields.getValue("access")
    if (flow.fields["grant"] == null) {
        requirePoa(clock.instant() < Instant.parse(flow.fields.getValue("access_exp")))
        val endpoint = pidIssuer.poaEndpoint("/proof-of-age/v1/$run/derivation-grants")
        val padded = flow.request("grant", 16_384) {
            json(mapOf("issuance_request_id" to epoch, "ka_compact_jwt" to ka,
                "ordered_target_public_keys" to publicKeys.map(LiveCredentialProofs::jwk),
                "profile_id" to LivePidPairActivation.PROFILE_ID, "run_id" to run, "wia_compact_jwt" to flow.fields.getValue("wia")))
        }
        flow.attempt("grant")
        val grant = lane.send(endpoint, padded, 16_384, "application/vnd.bg-open-wallet.proof-of-age-derivation-grant-request.v1+json",
            "application/vnd.bg-open-wallet.proof-of-age-derivation-grant.v1+json", authorization.poaHeaders(persisted, access, endpoint))
        if (grant == mapOf("outcome" to "PREDICATE_NOT_SATISFIED", "issuance_request_id" to epoch)) {
            withContext(NonCancellable) {
                authorization.retirePoaFamily(run, persisted.issuanceTransactionId, "NON_ENROLLED")
            }
            throw LiveRefusal(LiveIssue.PREDICATE_NOT_SATISFIED)
        }
        requirePoa(grant.keys == setOf("derivation_grant"))
        flow.put("grant" to grant.compact("derivation_grant"))
    }
    if (flow.fields["batch_response"] == null) {
        requirePoa(clock.instant() < Instant.parse(flow.fields.getValue("access_exp")))
        val endpoint = attestationIssuer.poaEndpoint("/openid4vci/$run/credential")
        val padded = flow.request("batch", ProofOfAgeContract.BATCH_REQUEST_BYTES) {
            val issuedAt = clock.instant()
            flow.put("proof_exp" to issuedAt.plusSeconds(60).toString())
            val proof = runInterruptible(Dispatchers.IO) {
                LiveCredentialProofs.proof(keys, aliases.first(), ka, attestationIssuer.toASCIIString(), nonce, issuedAt)
            }
            json(mapOf("credential_configuration_id" to "synthetic_proof_of_age_mdoc_v1",
                "proof_of_age_derivation_grant" to flow.fields.getValue("grant"), "proofs" to mapOf("jwt" to listOf(proof))))
        }
        requirePoa(clock.instant() < Instant.parse(flow.fields.getValue("proof_exp")))
        flow.attempt("batch", maxAttempts = 2)
        val result = lane.send(endpoint, padded, ProofOfAgeContract.BATCH_RESPONSE_BYTES, "application/json",
            "application/json", authorization.poaHeaders(persisted, access, endpoint))
        requirePoa(result.keys == setOf("retirement_authorization_receipt", "credentials"))
        flow.put("batch_response" to Base64.getEncoder().encodeToString(json(result.mapValues { requireNotNull(it.value) })))
    }
    val result = WalletWireJson.decodeResponseObject(Base64.getDecoder().decode(flow.fields.getValue("batch_response")))
    val receipt = result["retirement_authorization_receipt"] as? String ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
    requirePoa(if (activeGeneration == 0L) receipt == "NONE" else receipt != "NONE")
    val rows = result["credentials"] as? List<*> ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
    requirePoa(rows.size == aliases.size)
    val now = clock.instant()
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
        val familyKey = keys.publicKey(persisted.keyAlias) as? ECPublicKey ?: throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
        trust.requireRetirementReceipt(receipt, run, activeGeneration, requireNotNull(previous), familyKey, statusOrigin, now)
    }
    val admitted = withContext(NonCancellable) { vault.admitPoaBatch(instances, epoch, retiring) }
    if (retiring) {
        val endpoint = statusOrigin.poaEndpoint("/proof-of-age/v1/$run/prior-generation-retirements")
        val padded = flow.request("retirement", 32_768) {
            json(mapOf("profile_id" to LivePidPairActivation.PROFILE_ID, "run_id" to run, "generation_id" to activeGeneration,
                "ordered_30_status_references" to requireNotNull(previous), "target_status" to "INVALID"))
        }
        if (flow.fields["retirement_attempts"] == null) {
            kotlinx.coroutines.delay(ProofOfAgeContract.DAILY_DRAINING_BARRIER_SECONDS * 1_000)
        }
        flow.attempt("retirement", slot = 300)
        val reply = lane.send(endpoint, padded, 32_768, "application/vnd.bg-open-wallet.proof-of-age-generation-retirement-request.v1+json",
            "application/vnd.bg-open-wallet.proof-of-age-generation-retirement-response.v1+json",
            authorization.poaHeaders(persisted, receipt, endpoint))
        val expected = requireNotNull(previous).map { (it as Map<*, *>) + ("status" to "INVALID") }
        requirePoa(reply == mapOf("results" to expected))
        withContext(NonCancellable) { vault.finishPoaRetirement(epoch) }
    }
    flow.finish(activeGeneration + 1, Base64.getEncoder().encodeToString(json(references)))
    return ProofOfAgeResult(PoaEpochSnapshot(PoaEpochState.COMMITTED, null, if (retiring) 6 else 5, flow.recoveries, 0,
        admitted, aliases.size, admitted), WalletCredential(CredentialKind.AGE, attestationIssuer.toASCIIString(), now.epochSecond,
        instances.minOf { it.validUntil }.epochSecond, emptyMap(), batchCount = admitted, remainingCount = admitted))
}

/** The encrypted OAuth journal commits token rotation and the pending epoch together. */
private class DurablePoaFlow(
    private val authorization: LiveWalletCredentialAuthorization, private val grant: PidReplenishmentGrant, private val clock: Clock,
) {
    var fields = authorization.poaFlow(grant)
        private set
    var recoveries = 0
        private set

    fun put(vararg entries: Pair<String, String>) = save(fields + entries)
    fun acceptRefresh(access: String, expires: Instant, rotated: String) =
        save(fields + mapOf("access" to access, "access_exp" to expires.toString()) - "refresh_request", rotated)
    fun finish(generation: Long, references: String) = save(mapOf(
        "active_generation" to generation.toString(), "active_references" to references,
    ))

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
}

private const val POA_SCOPE = "proof_of_age_replenishment"
private const val COVER_ENCODING = "bgow-pad-v1"

internal suspend fun LiveProofOfAgeTransport.post(
    destination: URI, inner: ByteArray, requestSize: Int, responseSize: Int, requestType: String?,
    responseType: String = "application/json", headers: Map<String, String> = emptyMap(),
): Map<String, Any?> {
    return send(destination, padded(inner, requestSize), responseSize, requestType, responseType, headers)
}

private fun padded(inner: ByteArray, requestSize: Int): ByteArray = try {
    requirePoa(inner.size <= requestSize - 12)
    BgowPadV1.encode(inner, requestSize, OsCsprng.next(requestSize - 12 - inner.size))
} finally {
    inner.fill(0)
}

private suspend fun LiveProofOfAgeTransport.send(
    destination: URI, padded: ByteArray, responseSize: Int, requestType: String?, responseType: String, headers: Map<String, String>,
): Map<String, Any?> {
    val requestSize = padded.size
    val requestHeaders = headers + buildMap {
        requestType?.let { put("Content-Type", it) }
        put("Content-Encoding", COVER_ENCODING)
        put("Accept-Encoding", COVER_ENCODING)
        put("Content-Length", requestSize.toString())
        put("Cache-Control", "no-store")
    }
    val response = try { exchange(destination, requestHeaders, padded, responseSize) } finally { padded.fill(0) }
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
