package bg.openwallet.services.pidprovider.abca

import com.fasterxml.jackson.core.JsonParser
import com.fasterxml.jackson.databind.DeserializationFeature
import com.fasterxml.jackson.databind.JsonNode
import com.fasterxml.jackson.databind.ObjectMapper
import java.math.BigInteger
import java.net.URI
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PublicKey
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.time.Instant
import java.util.Base64
import java.util.Date

private val JSON = ObjectMapper().enable(JsonParser.Feature.STRICT_DUPLICATE_DETECTION)
    .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
private val P256 = AlgorithmParameters.getInstance("EC").run {
    init(ECGenParameterSpec("secp256r1"))
    getParameterSpec(ECParameterSpec::class.java)
}

internal data class VerifiedAbcaProof(val status: AbcaStatus, val challenge: String?, val holderSpkiSha256: String)

internal fun verifyAbcaProof(
    attestation: String,
    proof: String,
    binding: AbcaBinding,
    audience: String,
    now: Instant,
    admitsIssuer: (List<X509Certificate>, Instant) -> Boolean,
    admitsStatus: (AbcaStatus, Instant) -> Boolean,
): VerifiedAbcaProof {
    val wia = CompactEs256.read(attestation, "oauth-client-attestation+jwt", setOf("alg", "typ", "x5c"))
    val chainValue = wia.header["x5c"]
    require(chainValue.isArray && chainValue.size() in 1..3)
    val factory = CertificateFactory.getInstance("X.509")
    val chain = chainValue.map { entry ->
        require(entry.isTextual)
        val encoded = Base64.getDecoder().decode(entry.textValue())
        require(Base64.getEncoder().encodeToString(encoded) == entry.textValue())
        (factory.generateCertificate(encoded.inputStream()) as X509Certificate).also {
            require(it.encoded.contentEquals(encoded))
            it.checkValidity(Date.from(now))
        }
    }
    require(
        chain.first().basicConstraints == -1 &&
            chain.first().keyUsage?.get(0) == true &&
            chain.all { !it.hasUnsupportedCriticalExtension() },
    )
    require(admitsIssuer(chain, now))
    wia.verify(chain.first().publicKey)
    require(wia.claims.text("sub") == binding.clientId)
    require(wia.claims.instant("exp") > now)
    wia.claims.get("nbf")?.let { require(wia.claims.instant("nbf") <= now) }
    wia.claims.get("iat")?.let { require(wia.claims.instant("iat") <= now) }

    val cnf = wia.claims["cnf"]
    cnf.exact("jwk")
    val jwk = cnf["jwk"]
    jwk.exact("kty", "crv", "x", "y")
    require(jwk.text("kty") == "EC" && jwk.text("crv") == "P-256")
    fun coordinate(name: String) = BigInteger(1, decode(jwk.text(name)).also { require(it.size == 32) })
    val key = KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(ECPoint(coordinate("x"), coordinate("y")), P256))
    val pop = CompactEs256.read(proof, "oauth-client-attestation-pop+jwt", setOf("alg", "typ"))
    require(pop.claims.isObject && pop.claims.fieldNames().asSequence().all {
        it in setOf("iss", "aud", "iat", "jti", "challenge", "nbf", "exp")
    })
    require(pop.claims.text("iss") == binding.clientId && pop.claims.text("aud") == audience)
    require(pop.claims.instant("iat") in now.minusSeconds(60)..now.plusSeconds(5))
    require(pop.claims.text("jti").matches(Regex("[A-Za-z0-9_-]{16,128}")))
    pop.claims.get("nbf")?.let { require(pop.claims.instant("nbf") <= now) }
    pop.claims.get("exp")?.let { require(pop.claims.instant("exp") > now) }
    pop.verify(key)

    val statusClaim = wia.claims["client_status"]
    statusClaim.exact("exp", "status")
    val statusList = statusClaim["status"].apply { exact("status_list") }["status_list"]
    statusList.exact("idx", "uri")
    val uri = URI(statusList.text("uri"))
    val index = statusList["idx"]
    require(uri.scheme == "https" && uri.host == "status.bg-open-wallet.test" && uri.port == -1 &&
        uri.rawUserInfo == null && uri.rawQuery == null && uri.rawFragment == null &&
        index.isIntegralNumber && index.canConvertToLong() && index.longValue() >= 0)
    val status = AbcaStatus(uri.toASCIIString(), index.longValue(), statusClaim.instant("exp"))
    require(status.expiresAt > now.plusSeconds(2_678_400) && admitsStatus(status, now))
    val spkiDigest = java.util.HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(key.encoded))
    return VerifiedAbcaProof(status, pop.claims.get("challenge")?.let { pop.claims.text("challenge") }, spkiDigest)
}

private class CompactEs256(val header: JsonNode, val claims: JsonNode, private val input: String, private val signature: ByteArray) {
    fun verify(key: PublicKey) {
        require(key is ECPublicKey && key.params.order == P256.order && key.params.curve == P256.curve)
        require(Signature.getInstance("SHA256withECDSAinP1363Format").run {
            initVerify(key)
            update(input.toByteArray(Charsets.US_ASCII))
            verify(signature)
        })
    }

    companion object {
        fun read(compact: String, type: String, fields: Set<String>): CompactEs256 {
            require(compact.length in 1..24_000)
            val parts = compact.split('.')
            require(parts.size == 3)
            val header = JSON.readTree(decode(parts[0]))
            val claims = JSON.readTree(decode(parts[1]))
            require(header.isObject && header.fieldNames().asSequence().toSet() == fields &&
                header.text("alg") == "ES256" && header.text("typ") == type && claims.isObject)
            val signature = decode(parts[2])
            require(signature.size == 64)
            return CompactEs256(header, claims, "${parts[0]}.${parts[1]}", signature)
        }
    }
}

private fun JsonNode?.exact(vararg names: String) =
    require(this != null && isObject && fieldNames().asSequence().toSet() == names.toSet())

private fun JsonNode.text(name: String): String =
    requireNotNull(get(name)?.takeIf { it.isTextual }?.textValue()).also { require(it.isNotEmpty()) }

private fun JsonNode.instant(name: String): Instant {
    val node = requireNotNull(get(name))
    require(node.isIntegralNumber && node.canConvertToLong())
    return Instant.ofEpochSecond(node.longValue())
}
