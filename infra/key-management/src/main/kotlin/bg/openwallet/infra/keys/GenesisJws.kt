package bg.openwallet.infra.keys

import java.security.MessageDigest
import java.time.Instant
import java.util.Base64

/**
 * The three immutable sequence-zero objects the manager must hold before the one-use bootstrap can
 * bind their digests. Each is signed once, before the horizon is verified, by its own run key: the
 * broker builds the header, validates the exact envelope (validity exactly `issued_at + 24 h`, see
 * [ChainWindow]) and never signs anything else on this route.
 */
internal object GenesisJws {
    internal enum class Artefact(val keyId: String, val typ: String, val fields: Set<String>) {
        TRUSTED_TIME_SIGNED_ANCHOR("trusted-time-signer",
            "application/vnd.bg-open-wallet.trusted-time-anchor.v1+jws",
            setOf("profile_id", "run_id", "sequence", "issued_at", "expires_at", "previous_digest")),
        PROJECTION_RP_REGISTRY("rp-projection-signer",
            "application/vnd.bg-open-wallet.rp-registry-projection.v1+jws",
            setOf("profile_id", "run_id", "sequence", "issued_at", "expires_at", "previous_digest",
                "payload_digest", "payload")),
        STATUS_PID_PAIR_SNAPSHOT("pid-status-signer",
            "application/vnd.bg-open-wallet.pid-status-snapshot.v1+jws",
            setOf("profile_id", "run_id", "sequence", "issued_at", "expires_at", "previous_digest",
                "pid_mdoc_lists", "pid_sd_jwt_vc_lists")),
    }

    private val encoder = Base64.getUrlEncoder().withoutPadding()
    private val zeros = "0".repeat(64)
    private val digest = Regex("[0-9a-f]{64}")

    fun artefact(name: String): Artefact = Artefact.entries.singleOrNull { it.name == name }
        ?: throw KeyBrokerRefusalException(KeyBrokerRefusalReason.INVALID_GENESIS_OBJECT)

    /** Returns the compact JWS; [signer] receives the exact ASCII signing input and returns DER ECDSA. */
    fun sign(artefact: Artefact, kid: String, payload: ByteArray, horizon: RunHorizon,
             signer: (ByteArray) -> ByteArray): String {
        val input = signingInput(artefact, kid, payload, horizon)
        val raw = RunBootstrapJws.derToJose(signer(input))
        return "${input.toString(Charsets.US_ASCII)}.${encoder.encodeToString(raw)}"
    }

    private fun signingInput(artefact: Artefact, kid: String, payload: ByteArray, horizon: RunHorizon): ByteArray {
        if (payload.size !in 1..MAX_COMPACT_CHAIN_BYTES) {
            throw KeyBrokerRefusalException(KeyBrokerRefusalReason.INVALID_GENESIS_OBJECT)
        }
        val bytes = payload.copyOf()
        validate(artefact, bytes, horizon)
        val header = CanonicalJson.bytes(JsonObject(linkedMapOf(
            "alg" to JsonString("ES256"), "kid" to JsonString(kid), "typ" to JsonString(artefact.typ))))
        val input = "${encoder.encodeToString(header)}.${encoder.encodeToString(bytes)}"
        if (input.length > MAX_COMPACT_CHAIN_BYTES - 87) {
            throw KeyBrokerRefusalException(KeyBrokerRefusalReason.INVALID_GENESIS_OBJECT)
        }
        return input.toByteArray(Charsets.US_ASCII)
    }

    fun validate(artefact: Artefact, payload: ByteArray, horizon: RunHorizon) {
        try {
            require(payload.size in 1..262_144)
            val body = StrictJson.parse(payload).objectValue()
            require(CanonicalJson.bytes(body).contentEquals(payload))
            require(body.members.keys == artefact.fields)
            require(body.text("profile_id") == horizon.profileId && body.text("run_id") == horizon.runId)
            require(body.members.getValue("sequence").integerValue() == 0L)
            require(timestamp(body.text("issued_at")) == horizon.runStart)
            ChainWindow.requireExact(horizon.runStart, timestamp(body.text("expires_at")), horizon)
            require(body.text("previous_digest") == zeros)
            when (artefact) {
                Artefact.PROJECTION_RP_REGISTRY -> {
                    val inner = body.members.getValue("payload").objectValue()
                    require(body.text("payload_digest") == sha256(CanonicalJson.bytes(inner)))
                }
                Artefact.STATUS_PID_PAIR_SNAPSHOT -> listOf("pid_mdoc_lists", "pid_sd_jwt_vc_lists").forEach {
                    // list_row_order: URI_UTF8_LEXICOGRAPHIC_ASCENDING_UNIQUE
                    var previous: ByteArray? = null
                    body.members.getValue(it).arrayValue().values.forEach { row ->
                        val fields = row.objectValue()
                        require(fields.members.keys == setOf("uri", "compact_jws_sha256"))
                        val uri = fields.text("uri").toByteArray(Charsets.UTF_8)
                        require(uri.isNotEmpty() && fields.text("compact_jws_sha256").matches(digest))
                        val before = previous
                        require(before == null || java.util.Arrays.compareUnsigned(before, uri) < 0)
                        previous = uri
                    }
                }
                Artefact.TRUSTED_TIME_SIGNED_ANCHOR -> Unit
            }
        } catch (failure: KeyBrokerRefusalException) { throw failure
        } catch (failure: Exception) {
            throw KeyBrokerRefusalException(KeyBrokerRefusalReason.INVALID_GENESIS_OBJECT, failure)
        }
    }

    private fun timestamp(text: String): Instant = ChainWindow.timestamp(text)
    private fun sha256(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes)
        .joinToString("") { "%02x".format(it.toInt() and 0xff) }
    private fun JsonObject.text(name: String) = members.getValue(name).stringValue()
}
