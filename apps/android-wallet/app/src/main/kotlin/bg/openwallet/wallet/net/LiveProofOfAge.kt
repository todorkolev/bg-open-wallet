package bg.openwallet.wallet.net

import bg.openwallet.androidwallet.BgowPadV1
import bg.openwallet.androidwallet.MdocIssuerSignedVerifier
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
): ProofOfAgeResult {
    val run = persisted.runId
    val attestationIssuer = lane.issuer
    requirePoa(attestationIssuer.scheme == "https" && attestationIssuer.host != null && attestationIssuer.rawUserInfo == null &&
        attestationIssuer.rawQuery == null && attestationIssuer.rawFragment == null)
    val roots = vault.pidIssuerRoots()
    if (roots.isEmpty()) throw LiveRefusal(LiveIssue.TRUST_REQUIRED)
    val nonceEndpoint = attestationIssuer.poaEndpoint("/openid4vci/$run/nonce")
    val nonceFields = lane.post(nonceEndpoint, ByteArray(0), 16_384, 16_384, null)
    requirePoa(nonceFields.keys == setOf("c_nonce"))
    val nonce = nonceFields["c_nonce"] as? String ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
    LiveCredentialWire.canonicalBase64url(nonce, 32)
    val aliases = List(ProofOfAgeContract.KEY_COUNT) { AndroidKeystoreCredentialKeys.ALIAS_PREFIX + "poa.attested." + reference() }
    var committed = false
    try {
        val holders = runInterruptible(Dispatchers.IO) { aliases.map { keys.generateHolder(it, nonce) } }
        val publicKeys = holders.map { it.publicKey as? ECPublicKey ?: throw LiveRefusal(LiveIssue.INSUFFICIENT_KEY_ASSURANCE) }
        requirePoa(publicKeys.distinct().size == aliases.size)
        val (wia, ka) = lane.attest(run, nonce, holders)
        requirePoa(LiveWalletCredentialAuthorization.isCompactJws(ka) && clock.instant().isBefore(wia.expiresAt))

        val tokenEndpoint = pidIssuer.poaEndpoint("/oauth/$run/token")
        val refreshBody = LiveWalletCredentialAuthorization.form(mapOf(
            "client_id" to wia.clientId, "grant_type" to "refresh_token",
            "refresh_token" to persisted.refreshToken, "scope" to POA_SCOPE,
        )).toByteArray(Charsets.US_ASCII)
        val tokenFields = lane.post(tokenEndpoint, refreshBody, 65_536, 32_768, "application/x-www-form-urlencoded",
            headers = authorization.poaRefreshHeaders(persisted, wia, pidIssuer, tokenEndpoint))
        requirePoa(tokenFields.keys == setOf("access_token", "refresh_token", "token_type", "expires_in", "scope") &&
            tokenFields["token_type"] == "DPoP" && tokenFields["scope"] == POA_SCOPE &&
            (tokenFields["expires_in"] as? Long)?.let { it in 1L..900L } == true)
        val access = tokenFields.compact("access_token")
        val refresh = tokenFields["refresh_token"] as? String ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
        withContext(NonCancellable) { authorization.rotatePoaRefreshToken(persisted, refresh) }

        val grantEndpoint = pidIssuer.poaEndpoint("/proof-of-age/v1/$run/derivation-grants")
        val requestId = reference()
        val grantFields = lane.post(grantEndpoint, json(sortedMapOf(
            "issuance_request_id" to requestId, "ka_compact_jwt" to ka,
            "ordered_target_public_keys" to publicKeys.map { LiveCredentialProofs.jwk(it).toSortedMap() },
            "profile_id" to LivePidPairActivation.PROFILE_ID, "run_id" to run, "wia_compact_jwt" to wia.jwt,
        )), 16_384, 16_384, "application/vnd.bg-open-wallet.proof-of-age-derivation-grant-request.v1+json",
            responseType = "application/vnd.bg-open-wallet.proof-of-age-derivation-grant.v1+json",
            headers = authorization.poaHeaders(persisted, access, grantEndpoint))
        requirePoa(grantFields.keys == setOf("derivation_grant"))
        val grant = grantFields.compact("derivation_grant")
        val credentialEndpoint = attestationIssuer.poaEndpoint("/openid4vci/$run/credential")
        val proof = runInterruptible(Dispatchers.IO) {
            LiveCredentialProofs.proof(keys, aliases.first(), ka, attestationIssuer.toASCIIString(), nonce, clock.instant())
        }
        val result = lane.post(credentialEndpoint, json(mapOf(
            "credential_configuration_id" to "synthetic_proof_of_age_mdoc_v1",
            "proof_of_age_derivation_grant" to grant, "proofs" to mapOf("jwt" to listOf(proof)),
        )), ProofOfAgeContract.BATCH_REQUEST_BYTES, ProofOfAgeContract.BATCH_RESPONSE_BYTES, "application/json",
            headers = authorization.poaHeaders(persisted, access, credentialEndpoint))
        requirePoa(result["retirement_authorization_receipt"] == "NONE")
        val rows = result["credentials"] as? List<*> ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
        requirePoa(rows.size == holders.size)
        val now = clock.instant()
        val statusPrefix = statusOrigin.toASCIIString().trimEnd('/') + "/poa/v1/$run/list-"
        val instances = rows.mapIndexed { index, row ->
            val encoded = (row as? Map<*, *>)?.get("credential") as? String ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
            val bytes = Base64.getUrlDecoder().decode(encoded)
            requirePoa(LiveWalletCredentialAuthorization.b64url(bytes) == encoded)
            val verified = MdocIssuerSignedVerifier.verify(bytes, roots, publicKeys[index], setOf(MdocIssuerSignedVerifier.AGE_DOC_TYPE), now)
            val uri = verified.statusUri ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
            val statusIndex = verified.statusIndex?.takeIf { it in 0 until 16_384 } ?: throw LiveRefusal(LiveIssue.MALFORMED_RESPONSE)
            requirePoa(uri.matches(Regex(Regex.escape(statusPrefix) + "[1-9][0-9]*")))
            SingleUsePidInstance(reference(), aliases[index], statusIndex.toInt(), bytes, verified.validUntil, uri)
        }
        requirePoa(instances.map { it.statusUri to it.statusIndex }.distinct().size == instances.size)
        return withContext(NonCancellable) {
            val admitted = vault.admitPoaBatch(instances)
            committed = true
            ProofOfAgeResult(PoaEpochSnapshot(PoaEpochState.COMMITTED, null, 5, 0, 0, admitted, holders.size, admitted),
                WalletCredential(CredentialKind.AGE, attestationIssuer.toASCIIString(), now.epochSecond,
                    instances.minOf { it.validUntil }.epochSecond, emptyMap(),
                    batchCount = admitted, remainingCount = admitted))
        }
    } finally {
        if (!committed) withContext(NonCancellable) {
            aliases.forEach { alias -> runCatching { keys.destroy(alias) } }
        }
    }
}

private const val POA_SCOPE = "proof_of_age_replenishment"
private const val COVER_ENCODING = "bgow-pad-v1"

private suspend fun LiveProofOfAgeTransport.post(
    destination: URI, inner: ByteArray, requestSize: Int, responseSize: Int, requestType: String?,
    responseType: String = "application/json", headers: Map<String, String> = emptyMap(),
): Map<String, Any?> {
    val padded = try {
        requirePoa(inner.size <= requestSize - 12)
        BgowPadV1.encode(inner, requestSize, OsCsprng.next(requestSize - 12 - inner.size))
    } finally {
        inner.fill(0)
    }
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
