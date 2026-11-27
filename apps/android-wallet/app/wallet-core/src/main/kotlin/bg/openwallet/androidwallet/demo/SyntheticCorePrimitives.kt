package bg.openwallet.androidwallet.demo

import bg.openwallet.androidwallet.CanonicalJson
import bg.openwallet.androidwallet.DerEncoding
import bg.openwallet.androidwallet.EcdsaP1363
import bg.openwallet.androidwallet.HistoryProjection
import bg.openwallet.androidwallet.JsonBoolean
import bg.openwallet.androidwallet.JsonArray
import bg.openwallet.androidwallet.JsonNull
import bg.openwallet.androidwallet.JsonNumber
import bg.openwallet.androidwallet.JsonObject
import bg.openwallet.androidwallet.JsonString
import bg.openwallet.androidwallet.JsonValue
import bg.openwallet.androidwallet.LocalHistoryRecord
import bg.openwallet.androidwallet.SyntheticLeafOptions
import bg.openwallet.androidwallet.SyntheticLeafPurpose
import bg.openwallet.androidwallet.X509Certificates
import java.math.BigInteger
import java.security.PrivateKey
import java.security.PublicKey

/** Android demo-only access to the shared core's wire encodings and synthetic CA. */
object SyntheticCorePrimitives {
    fun sign(key: PrivateKey, bytes: ByteArray): ByteArray = EcdsaP1363.sign(key, bytes)

    fun verify(key: PublicKey, bytes: ByteArray, signature: ByteArray): Boolean =
        EcdsaP1363.verify(key, bytes, signature)

    fun certificate(key: PublicKey, reader: Boolean) = X509Certificates.issue(
        key,
        SyntheticLeafOptions(if (reader) SyntheticLeafPurpose.READER_AUTH else SyntheticLeafPurpose.DOCUMENT_SIGNING),
    )

    fun json(value: Any): ByteArray = CanonicalJson.encode(encode(value))
    fun decode(bytes: ByteArray): Any = decode(CanonicalJson.parseCanonical(bytes, "synthetic wire object"))
    fun admittedMembership(definition: ByteArray): Map<String, Any>? {
        val root = CanonicalJson.parseCanonical(definition, "admitted catalogue definition") as JsonObject
        return when (val membership = root.values.getValue("membership")) {
            JsonNull -> null
            is JsonObject -> membership.values.mapValues { decode(it.value) }
            else -> error("Expected admitted membership policy")
        }
    }

    fun history(record: LocalHistoryRecord): ByteArray = HistoryProjection.canonicalBytes(record)

    fun csrInfo(spki: ByteArray): ByteArray = DerEncoding.sequence(
        DerEncoding.integer(BigInteger.ZERO), DerEncoding.sequence(), spki, DerEncoding.context(0, byteArrayOf()),
    )

    fun csr(info: ByteArray, signature: ByteArray): ByteArray = DerEncoding.sequence(
        info, DerEncoding.sequence(DerEncoding.oid(X509Certificates.ECDSA_SHA256_OID)),
        DerEncoding.bitString(signature),
    )

    private fun encode(value: Any): JsonValue = when (value) {
        is String -> JsonString(value)
        is Boolean -> JsonBoolean(value)
        is Number -> JsonNumber(value.toLong())
        is List<*> -> JsonArray(value.map { encode(requireNotNull(it)) })
        is Map<*, *> -> JsonObject(LinkedHashMap(value.entries.associate { (key, entry) ->
            (key as String) to encode(requireNotNull(entry))
        }))
        else -> error("Unsupported synthetic JSON value")
    }

    private fun decode(value: JsonValue): Any = when (value) {
        is JsonString -> value.value
        is JsonBoolean -> value.value
        is JsonNumber -> value.value
        is JsonArray -> value.values.map(::decode)
        is JsonObject -> value.values.mapValues { decode(it.value) }
        else -> error("Unsupported synthetic JSON value")
    }
}
