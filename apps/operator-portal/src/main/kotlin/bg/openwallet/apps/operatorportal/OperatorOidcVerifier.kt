package bg.openwallet.apps.operatorportal

import java.math.BigInteger
import java.net.URI
import java.nio.charset.StandardCharsets.US_ASCII
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PublicKey
import java.security.Signature
import java.security.spec.ECFieldFp
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.security.spec.RSAPublicKeySpec
import java.time.Clock

internal data class OperatorLogin(val state: String, val nonce: String, val verifier: String, val locale: String)

internal data class OperatorIdentity(
    val module: OperatorModule,
    val roles: Set<OperatorRole>,
    val expiresAt: Long,
    val expiryReason: String,
    val token: String,
)

internal data class OperatorActor(val subject: String, val identity: OperatorIdentity)

internal data class VerifiedOperatorLogin(val identity: OperatorIdentity, val replayId: String)

internal class OperatorOidcVerifier(
    issuer: String,
    private val config: OperatorConfig,
    private val clock: Clock,
    private val peer: OperatorPeer = OperatorPeer(),
) {
    private val issuer = httpsEndpoint(issuer).toString().removeSuffix("/")
    private val base = "${this.issuer}/protocol/openid-connect"
    private val callback = "${config.origin}${config.auth}/callback"

    fun authorization(login: OperatorLogin): String {
        val challenge = MessageDigest.getInstance("SHA-256").digest(login.verifier.toByteArray(US_ASCII))
        val claims = mapOf("id_token" to mapOf("acr" to mapOf("essential" to true, "values" to listOf(MFA_ACR))))
        val query = formEncoding(mapOf(
            "client_id" to config.audience, "redirect_uri" to callback, "response_type" to "code",
            "scope" to "openid ${config.scope}", "state" to login.state, "nonce" to login.nonce,
            "code_challenge_method" to "S256", "code_challenge" to encodeBase64Url(challenge),
            "prompt" to "login", "max_age" to "0", "acr_values" to MFA_ACR, "kc_locale" to login.locale,
            "claims" to encodeJson(claims),
        ))
        return "$base/auth?$query"
    }

    fun exchange(code: String, login: OperatorLogin): VerifiedOperatorLogin {
        val tokens = request("token", formEncoding(mapOf(
            "grant_type" to "authorization_code", "code" to code, "client_id" to config.audience,
            "code_verifier" to login.verifier, "redirect_uri" to callback,
        )))
        val keys = verificationKeys()
        val now = clock.instant().epochSecond
        val id = verify(tokens["id_token"], keys, "ID", now)
        val access = verify(tokens["access_token"], keys, "Bearer", now)
        requireAudience(id)

        val replayId = access["jti"] as? String
        if (id["nonce"] != login.nonce || id["sub"] != access["sub"] || replayId == null ||
            !Regex("[A-Za-z0-9_-]{16,128}").matches(replayId)
        ) throw OperatorRefusal("TOKEN_REFUSED", 401)

        return VerifiedOperatorLogin(accessIdentity(access, tokens["access_token"] as String, now), replayId)
    }

    fun bearer(authorization: String?): OperatorActor {
        val token = authorization?.removePrefix("Bearer ")?.takeIf {
            authorization.startsWith("Bearer ") && it.length <= 24_000 && it.count { char -> char == '.' } == 2
        } ?: throw OperatorRefusal("TOKEN_REFUSED", 401)
        val now = clock.instant().epochSecond
        val claims = verify(token, verificationKeys(), "Bearer", now, es256Only = true)
        return OperatorActor(claims["sub"] as String, accessIdentity(claims, token, now))
    }

    private fun verificationKeys(): List<*> =
        request("certs")["keys"] as? List<*> ?: throw OperatorRefusal("IAM_UNAVAILABLE", 503)

    private fun accessIdentity(access: JsonObject, token: String, now: Long): OperatorIdentity {
        requireAudience(access)
        val scopes = (access["scope"] as? String).orEmpty().split(' ')
        if (config.scope !in scopes || scopes.any { it.startsWith("operator:") && it != config.scope } ||
            access["operator_permission"] != config.module.permission
        ) throw OperatorRefusal("MODULE_BINDING_REJECTED")

        val rawRoles = access["operator_roles"] as? List<*> ?: throw OperatorRefusal("ROLE_REFUSED")
        val roles = rawRoles.mapTo(linkedSetOf()) { role ->
            OperatorRole.entries.find { it.name == role } ?: throw OperatorRefusal("ROLE_REFUSED")
        }
        if (roles.size != rawRoles.size || !config.module.allows(roles)) throw OperatorRefusal("ROLE_REFUSED")

        val authTime = jsonInteger(access["auth_time"])?.takeIf { it in 1..now }
            ?: throw OperatorRefusal(if ("operator_mfa" in access) "MFA_FAILED" else "MFA_MISSING")
        val mfaExpiry = verifyMfa(access, authTime, now)
        val tokenExpiry = jsonInteger(access["exp"])!!
        val expiresAt = minOf(tokenExpiry, mfaExpiry, authTime + MFA_MAX_AGE)
        val reason = when (expiresAt) {
            tokenExpiry -> "SESSION_EXPIRED"
            mfaExpiry -> "MFA_EXPIRED"
            else -> "MFA_STALE"
        }
        return OperatorIdentity(config.module, roles, expiresAt, reason, token)
    }

    private fun request(path: String, body: String? = null): JsonObject {
        val response = try {
            peer.request(URI("$base/$path"), body = body, media = "application/x-www-form-urlencoded")
        } catch (_: Exception) {
            throw OperatorRefusal("IAM_UNAVAILABLE", 503)
        }
        if (path == "token" && response.status in setOf(400, 401)) throw OperatorRefusal("LOGIN_REFUSED", 401)
        if (response.status != 200) throw OperatorRefusal("IAM_UNAVAILABLE", 503)
        return response.json
    }

    private fun requireAudience(claims: JsonObject) {
        if (claims["aud"] != config.audience && claims["aud"] != listOf(config.audience) || claims["azp"] != config.audience) {
            throw OperatorRefusal("MODULE_BINDING_REJECTED")
        }
    }

    private fun verifyMfa(claims: JsonObject, authTime: Long, now: Long): Long {
        if ("operator_mfa" !in claims) throw OperatorRefusal("MFA_MISSING")
        val mfa = try { jsonObject(claims["operator_mfa"]) } catch (_: IllegalArgumentException) {
            throw OperatorRefusal("MFA_FAILED")
        }
        if (mfa["audience"] != config.audience || mfa["scope"] != config.scope) throw OperatorRefusal("MFA_BINDING_REJECTED")

        // The realm contract asserts its phishing-resistant method in acr. When
        // amr is supplied, require it to corroborate the signed authentication event.
        if ("amr" in claims) {
            val amr = claims["amr"] as? List<*> ?: throw OperatorRefusal("MFA_FAILED")
            if (amr.any { it !is String || it.isBlank() } || amr.none { it in phishingResistantMethods }) {
                throw OperatorRefusal("MFA_FAILED")
            }
        }
        val expiry = jsonInteger(mfa["expires_at"])
        if (mfa["result"] != "VERIFIED" || claims["acr"] != MFA_ACR ||
            jsonInteger(mfa["verified_at"]) != authTime || expiry == null || expiry <= authTime
        ) throw OperatorRefusal("MFA_FAILED")
        if (expiry <= now) throw OperatorRefusal("MFA_EXPIRED")
        if (authTime + MFA_MAX_AGE <= now) throw OperatorRefusal("MFA_STALE")
        return expiry
    }

    private fun verify(
        token: Any?, keys: List<*>, kind: String, now: Long, es256Only: Boolean = false,
    ): JsonObject = try {
        require(token is String && token.length <= 24_000)
        val parts = token.split('.')
        require(parts.size == 3)
        val header = parseJson(decodeBase64Url(parts[0]))
        val algorithm = header["alg"]
        val kid = header["kid"]
        require(algorithm == "ES256" || !es256Only && algorithm == "RS256")
        require(kid is String && kid.isNotBlank() && "crit" !in header && "b64" !in header)
        val ec = algorithm == "ES256"
        val jwk = keys.map(::jsonObject).single { key ->
            key["kid"] == kid && if (ec) key["kty"] == "EC" && key["crv"] == "P-256" else key["kty"] == "RSA"
        }
        require(("use" !in jwk || jwk["use"] == "sig") && ("alg" !in jwk || jwk["alg"] == algorithm) &&
            ("key_ops" !in jwk || jwk["key_ops"] == listOf("verify")))
        val key = if (ec) ecKey(jwk) else rsaKey(jwk)
        val raw = decodeBase64Url(parts[2])
        val signature = if (ec) P256Signature.toDer(raw) else raw
        val verifier = Signature.getInstance(if (ec) "SHA256withECDSA" else "SHA256withRSA")
        verifier.initVerify(key)
        verifier.update("${parts[0]}.${parts[1]}".toByteArray(US_ASCII))
        require(verifier.verify(signature))

        parseJson(decodeBase64Url(parts[1])).also { claims ->
            require(claims["iss"] == issuer && claims["typ"] == kind && (claims["sub"] as? String)?.isNotBlank() == true)
            require(jsonInteger(claims["exp"])?.let { it > now } == true)
            require(jsonInteger(claims["iat"])?.let { it in 1..now } == true)
            require("nbf" !in claims || jsonInteger(claims["nbf"])?.let { it in 1..now } == true)
        }
    } catch (_: Exception) {
        throw OperatorRefusal("TOKEN_REFUSED", 401)
    }

    private fun ecKey(jwk: JsonObject): PublicKey {
        val x = BigInteger(1, decodeBase64Url(jwk["x"] as String).also { require(it.size == 32) })
        val y = BigInteger(1, decodeBase64Url(jwk["y"] as String).also { require(it.size == 32) })
        val curve = p256.curve
        val prime = (curve.field as ECFieldFp).p
        require(x < prime && y < prime && y.pow(2).mod(prime) == (x.pow(3) + curve.a * x + curve.b).mod(prime))
        return KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(ECPoint(x, y), p256))
    }

    private fun rsaKey(jwk: JsonObject): PublicKey {
        fun uint(name: String): BigInteger {
            val bytes = decodeBase64Url(jwk[name] as String)
            require(bytes[0].toInt() != 0)
            return BigInteger(1, bytes)
        }
        val n = uint("n")
        val e = uint("e")
        require(n.bitLength() in 2048..8192 && n.testBit(0) && e > BigInteger.ONE && e < n && e.testBit(0))
        return KeyFactory.getInstance("RSA").generatePublic(RSAPublicKeySpec(n, e))
    }

    companion object {
        private val phishingResistantMethods = setOf("hwk", "fido", "fido2", "webauthn", "sc")
    }
}

private val p256: ECParameterSpec = AlgorithmParameters.getInstance("EC").run {
    init(ECGenParameterSpec("secp256r1"))
    getParameterSpec(ECParameterSpec::class.java)
}

internal object P256Signature {
    fun toDer(p1363: ByteArray): ByteArray {
        require(p1363.size == 64)
        val components = listOf(p1363.copyOfRange(0, 32), p1363.copyOfRange(32, 64)).map {
            val integer = BigInteger(1, it)
            require(integer.signum() > 0 && integer < p256.order)
            val bytes = integer.toByteArray()
            byteArrayOf(0x02, bytes.size.toByte()) + bytes
        }
        val body = components[0] + components[1]
        return byteArrayOf(0x30, body.size.toByte()) + body
    }

    fun toP1363(der: ByteArray): ByteArray {
        require(der.size in 8..72 && der[0] == 0x30.toByte() && der[1].toInt() == der.size - 2)
        var index = 2
        val result = ByteArray(64)
        for (component in 0..1) {
            require(index + 2 <= der.size && der[index++] == 0x02.toByte())
            val size = der[index++].toInt()
            require(size in 1..33 && index + size <= der.size)
            val integer = BigInteger(der.copyOfRange(index, index + size))
            require(integer.signum() > 0 && integer < p256.order && integer.toByteArray().size == size)
            val start = if (der[index] == 0.toByte()) index + 1 else index
            der.copyInto(result, (component + 1) * 32 - (index + size - start), start, index + size)
            index += size
        }
        require(index == der.size)
        return result
    }
}
