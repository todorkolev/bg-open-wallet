package bg.openwallet.infra.keys

import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.security.spec.X509EncodedKeySpec
import java.time.Instant
import java.util.Base64
import java.util.HexFormat

internal data class VerifiedReference(
    val logicalKeyId: String,
    val keyVersionId: String,
    val artefactId: String,
    val artefactDigest: String,
    val expiry: Instant?,
    val releaseHistory: Boolean,
)

/** Internal signed producer assertion. An unsigned claimed expiry cannot reduce the retention horizon. */
internal object ReferenceProof {
    private const val TYP = "application/vnd.bg-open-wallet.ops-keys-reference.v1+jws"
    private val url = Base64.getUrlDecoder()
    private val encoder = Base64.getUrlEncoder().withoutPadding()
    private val digest = Regex("[0-9a-f]{64}")
    private val second = Regex("\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}Z")
    private val p256Order = BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)
    private val payloadFields = setOf("schema_version", "profile_id", "run_id", "artefact_id",
        "artefact_digest_sha256", "key_version_id", "expires_at", "release_history")

    fun isReferenceInput(input: ByteArray): Boolean {
        val end = input.indexOf('.'.code.toByte())
        if (end !in 1..512) return false
        return try {
            val header = StrictJson.parse(decode(String(input, 0, end, Charsets.US_ASCII))).objectValue()
            header.text("typ") == TYP
        } catch (_: Exception) { false }
    }

    fun requireSigningInput(input: ByteArray, keyVersionId: String, horizon: RunHorizon, expectedArtefactId: String) {
        require(input.size in 1..(262_144 - 87) && input.all { it.toInt() in 33..126 })
        val parts = String(input, Charsets.US_ASCII).split('.')
        require(parts.size == 2 && parts.all(String::isNotEmpty))
        val headerBytes = decode(parts[0])
        val payloadBytes = decode(parts[1])
        val header = StrictJson.parse(headerBytes).objectValue()
        val payload = StrictJson.parse(payloadBytes).objectValue()
        require(CanonicalJson.bytes(header).contentEquals(headerBytes) &&
            CanonicalJson.bytes(payload).contentEquals(payloadBytes))
        require(header.members.keys == setOf("alg", "kid", "typ") &&
            header.text("alg") == "ES256" && header.text("kid") == keyVersionId && header.text("typ") == TYP)
        require(payload.members.keys == payloadFields && payload.members.getValue("schema_version").integerValue() == 1L)
        require(payload.text("profile_id") == horizon.profileId &&
            payload.text("run_id") == horizon.runId &&
            payload.text("artefact_id") == expectedArtefactId &&
            payload.text("key_version_id") == keyVersionId &&
            payload.text("artefact_digest_sha256").matches(digest))
        val release = (payload.members.getValue("release_history") as JsonBoolean).value
        val expires = payload.members.getValue("expires_at").let {
            if (it == JsonNull) null else it.stringValue().also { value -> require(value.matches(second)) }.let(Instant::parse)
        }
        require((release && expires == null) || (!release && expires != null))
    }

    fun verify(compact: String, bootstrap: String, binding: BootstrapBinding,
        nextVersion: String?, nextSpki: ByteArray?): VerifiedReference {
        require(compact.length in 1..262_144 && compact.all { it.code in 33..126 })
        val parts = compact.split('.')
        require(parts.size == 3 && parts.all(String::isNotEmpty))
        val headerBytes = decode(parts[0])
        val payloadBytes = decode(parts[1])
        val signature = decode(parts[2])
        val header = StrictJson.parse(headerBytes).objectValue()
        val payload = StrictJson.parse(payloadBytes).objectValue()
        require(CanonicalJson.bytes(header).contentEquals(headerBytes) &&
            CanonicalJson.bytes(payload).contentEquals(payloadBytes))
        require(header.members.keys == setOf("alg", "kid", "typ") && header.text("typ") == TYP)
        require(payload.members.keys == payloadFields && payload.members.getValue("schema_version").integerValue() == 1L)
        require(payload.text("profile_id") == binding.horizon.profileId &&
            payload.text("run_id") == binding.horizon.runId)
        val version = payload.text("key_version_id")
        require(header.text("kid") == version)
        val id = version.substringBeforeLast('.', "")
        require(id.isNotEmpty())
        val artefact = payload.text("artefact_id")
        val artifactDigest = payload.text("artefact_digest_sha256")
        require(artifactDigest.matches(digest))
        val release = (payload.members.getValue("release_history") as JsonBoolean).value
        val expires = payload.members.getValue("expires_at").let {
            if (it == JsonNull) null else it.stringValue().also { value -> require(value.matches(second)) }.let(Instant::parse)
        }
        require((release && expires == null) || (!release && expires != null))

        val signedBootstrap = StrictJson.parse(RunBootstrapJws.verify(bootstrap, binding)).objectValue()
        val history = signedBootstrap.members.getValue("key_history").arrayValue().values
            .map(JsonValue::objectValue).singleOrNull { it.text("key_version_id") == version }
        val public = if (history != null) {
            require(history.text("logical_key_id") == id &&
                history.members.getValue("artifact_ids").arrayValue().values.any { it.stringValue() == artefact })
            fromJwk(history.members.getValue("public_jwk").objectValue(), header.text("alg"))
                .also { require(sha(it.encoded) == history.text("spki_sha256")) }
        } else {
            require(id == "trust-projection-signer" && version == nextVersion &&
                artefact == "PROJECTION_TRUST" && nextSpki != null)
            KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(nextSpki))
        }
        val algorithm = when (header.text("alg")) {
            "ES256" -> {
                require(signature.size == 64)
                val s = BigInteger(1, signature.copyOfRange(32, 64))
                require(s.signum() > 0 && s <= p256Order.shiftRight(1))
                "SHA256withECDSAinP1363Format"
            }
            "EdDSA" -> { require(signature.size == 64); "Ed25519" }
            else -> error("unsupported reference proof algorithm")
        }
        val verifier = Signature.getInstance(algorithm)
        verifier.initVerify(public)
        verifier.update("${parts[0]}.${parts[1]}".toByteArray(Charsets.US_ASCII))
        require(verifier.verify(signature))
        return VerifiedReference(id, version, artefact, artifactDigest, expires, release)
    }

    internal fun fromJwk(jwk: JsonObject, algorithm: String): java.security.PublicKey = when (algorithm) {
        "ES256" -> {
            require(jwk.members.keys == setOf("kty", "crv", "x", "y") &&
                jwk.text("kty") == "EC" && jwk.text("crv") == "P-256")
            val x = decode(jwk.text("x")); val y = decode(jwk.text("y"))
            require(x.size == 32 && y.size == 32)
            val parameters = AlgorithmParameters.getInstance("EC").apply {
                init(ECGenParameterSpec("secp256r1"))
            }.getParameterSpec(ECParameterSpec::class.java)
            KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(
                ECPoint(BigInteger(1, x), BigInteger(1, y)), parameters))
        }
        "EdDSA" -> {
            require(jwk.members.keys == setOf("kty", "crv", "x") &&
                jwk.text("kty") == "OKP" && jwk.text("crv") == "Ed25519")
            val key = decode(jwk.text("x")); require(key.size == 32)
            KeyFactory.getInstance("Ed25519").generatePublic(X509EncodedKeySpec(
                HexFormat.of().parseHex("302a300506032b6570032100") + key))
        }
        else -> error("unsupported reference JWK")
    }
    private fun decode(value: String): ByteArray {
        require(value.matches(Regex("[A-Za-z0-9_-]+")))
        val bytes = url.decode(value)
        require(encoder.encodeToString(bytes) == value)
        return bytes
    }
    private fun sha(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes)
        .joinToString("") { "%02x".format(it.toInt() and 0xff) }
    private fun JsonObject.text(name: String) = members.getValue(name).stringValue()
}
