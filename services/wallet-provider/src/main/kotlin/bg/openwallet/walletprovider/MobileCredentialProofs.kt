package bg.openwallet.walletprovider

import java.security.PublicKey
import java.security.Signature
import java.time.Instant

private const val MOBILE_AUTHORIZATION_TYPE = "bgow-wallet-key-authorization+jwt"
private const val MOBILE_PROOF_TYPE = "bgow-wallet-key-proof+jwt"
private const val ISSUER_NONCE_TYPE = "bgow-issuer-nonce+jwt"
private const val MAX_NONCE_LIFETIME_SECONDS = 300L
internal const val MAX_MOBILE_NONCE_BYTES = 1024
internal const val MAX_MOBILE_HOLDER_KEYS_PER_REQUEST = 12
private const val MAX_KEY_PROOF_BYTES = 3072

private class Es256Jws(compact: String, type: String, maxBytes: Int) {
    private val parts = compact.also { require(it.length <= maxBytes) }.split('.', limit = 4).also {
        require(it.size == 3)
    }

    init {
        val header = decodeObject(parts[0])
        require(header.fields.keys == setOf("alg", "typ"))
        require(header.string("alg") == "ES256" && header.string("typ") == type)
    }

    val claims = decodeObject(parts[1])

    fun verify(key: PublicKey) {
        val signature = Encoding.decodeBase64Url(parts[2])
        require(signature.size == 64)
        require(Signature.getInstance("SHA256withECDSAinP1363Format").run {
            initVerify(key)
            update("${parts[0]}.${parts[1]}".toByteArray(Charsets.US_ASCII))
            verify(signature)
        })
    }

    private fun decodeObject(value: String): JsonValue.Object =
        Json.parse(Encoding.decodeBase64Url(value).toString(Charsets.UTF_8)) as? JsonValue.Object
            ?: error("Expected a JWS object")
}

private fun JsonValue.Object.epoch(name: String): Instant =
    Instant.ofEpochSecond((fields[name] as JsonValue.NumberValue).value.toLong())

internal fun verifyMobileKeyProof(
    compact: String, key: P256PublicJwk, unit: UnitRecord, nonce: String?, now: Instant,
) = verifyMobileBindingProof(compact, MOBILE_PROOF_TYPE, key, unit, now, nonce?.let { mapOf("nonce" to it) }.orEmpty())

internal fun verifyMobileKeyAuthorization(
    compact: String, enrolledKey: P256PublicJwk, newKey: P256PublicJwk, unit: UnitRecord, now: Instant,
) = verifyMobileBindingProof(compact, MOBILE_AUTHORIZATION_TYPE, enrolledKey, unit, now,
    mapOf("jkt" to Encoding.base64Url(java.security.MessageDigest.getInstance("SHA-256")
        .digest(newKey.canonicalJson().toByteArray(Charsets.UTF_8)))))

private fun verifyMobileBindingProof(
    compact: String, type: String, key: P256PublicJwk, unit: UnitRecord, now: Instant, bindings: Map<String, String>,
) {
    try {
        val jws = Es256Jws(compact, type, MAX_KEY_PROOF_BYTES)
        val claims = jws.claims
        require(claims.fields.keys == setOf("ath", "iat", "exp") + bindings.keys)
        val tokenHash = java.util.HexFormat.of().parseHex(unit.sessionTokenHash)
        require(claims.string("ath") == Encoding.base64Url(tokenHash))
        bindings.forEach { (name, value) -> require(claims.string(name) == value) }
        val issued = claims.epoch("iat")
        val expires = claims.epoch("exp")
        require(issued >= now.minusSeconds(60) && issued <= now.plusSeconds(5) &&
            expires > now && expires > issued && expires <= issued.plusSeconds(60))
        jws.verify(key.toPublicKey())
    } catch (_: Exception) {
        throw WalletProviderException("WUA_KEY_BINDING_MISMATCH")
    }
}

internal const val WALLET_ATTESTATION_PROOF_TYPE = "bgow-wallet-unit-authorization+jwt"

internal data class WalletAttestationAuthorization(val unit: UnitRecord, val jti: String, val expiresAt: Instant)

internal fun verifyWalletAttestationAuthorization(
    compact: String, endpoint: String, requestDigest: String, now: Instant, findUnit: (String) -> UnitRecord?,
): WalletAttestationAuthorization {
    try {
        val jws = Es256Jws(compact, WALLET_ATTESTATION_PROOF_TYPE, MAX_KEY_PROOF_BYTES)
        val claims = jws.claims
        require(claims.fields.keys == setOf("ath", "body_sha256", "htm", "htu", "iat", "exp", "jti"))
        require(claims.string("htm") == "POST" && claims.string("htu") == endpoint &&
            claims.string("body_sha256") == requestDigest)
        val tokenHash = Encoding.decodeBase64Url(claims.string("ath"))
        val replayId = claims.string("jti")
        require(tokenHash.size == 32 && Encoding.decodeBase64Url(replayId).size == 16)
        val issued = claims.epoch("iat")
        val expires = claims.epoch("exp")
        require(issued >= now.minusSeconds(60) && issued <= now.plusSeconds(5) &&
            expires > now && expires <= issued.plusSeconds(60))
        val unit = requireNotNull(findUnit(java.util.HexFormat.of().formatHex(tokenHash)))
        val key = requireNotNull(unit.deviceKeys[WalletProviderService.WIA_POP_HANDLE])
        require(key.expiresAt?.let(now::isBefore) != false)
        jws.verify(key.publicKey.toPublicKey())
        return WalletAttestationAuthorization(unit, replayId, expires)
    } catch (failure: Exception) {
        if (failure is InterruptedException || Thread.currentThread().isInterrupted) throw failure
        throw WalletProviderException("WUA_BINDING_FAILED")
    }
}

class VerifiedIssuerNonce internal constructor(val issuer: String, val id: String, val issuedAt: Instant, val expiresAt: Instant) {
    val replayId: String = replayIdFor(issuer, id)

    /** Legacy pre-normalization replay IDs (explicit `:443` for portless HTTPS origins). */
    internal val legacyReplayIds: List<String> = buildList {
        val uri = runCatching { java.net.URI(issuer) }.getOrNull()
        if (uri != null && uri.scheme == "https" && uri.port == -1) {
            add(replayIdFor("$issuer:443", id))
        }
    }

    internal val equivalentReplayIds: List<String> = listOf(replayId) + legacyReplayIds

    internal companion object {
        internal fun replayIdFor(issuer: String, id: String): String =
            Encoding.sha256Hex("$issuer\n$id".toByteArray(Charsets.UTF_8))
    }
}

internal fun verifySignedIssuerNonce(
    compact: String,
    pinnedKeys: Map<String, PublicKey>,
    now: Instant,
): VerifiedIssuerNonce {
    try {
        val jws = Es256Jws(compact, ISSUER_NONCE_TYPE, MAX_MOBILE_NONCE_BYTES)
        val claims = jws.claims
        require(claims.fields.keys == setOf("iss", "jti", "iat", "exp"))
        val issuer = canonicalHttpsOrigin(claims.string("iss"), allowTrailingSlash = false, label = "Nonce issuer")
        val id = claims.string("jti")
        require(id.matches(Regex("[A-Za-z0-9_-]{22,64}")))
        val issued = claims.epoch("iat")
        val expires = claims.epoch("exp")
        require(issued <= now.plusSeconds(5) && expires > now && expires > issued &&
            expires <= issued.plusSeconds(MAX_NONCE_LIFETIME_SECONDS))
        val key = pinnedKeys[issuer] ?: pinnedKeys.entries.singleOrNull { (pinnedIssuer, _) ->
            runCatching {
                canonicalHttpsOrigin(pinnedIssuer, allowTrailingSlash = false, label = "Pinned issuer")
            }.getOrNull() == issuer
        }?.value ?: error("Unknown nonce issuer")
        jws.verify(key)
        return VerifiedIssuerNonce(issuer, id, issued, expires)
    } catch (_: Exception) {
        throw WalletProviderException("WUA_NONCE_BINDING_MISMATCH")
    }
}
