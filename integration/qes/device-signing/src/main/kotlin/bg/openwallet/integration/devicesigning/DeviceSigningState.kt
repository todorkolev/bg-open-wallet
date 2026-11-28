package bg.openwallet.integration.devicesigning

import tools.jackson.core.StreamReadFeature
import tools.jackson.core.json.JsonFactory
import tools.jackson.databind.DeserializationFeature
import tools.jackson.databind.JsonNode
import tools.jackson.databind.json.JsonMapper
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption.ATOMIC_MOVE
import java.nio.file.StandardCopyOption.REPLACE_EXISTING
import java.nio.file.StandardOpenOption.READ
import java.nio.file.StandardOpenOption.WRITE

internal class DeviceSigningCapacityExceeded : RuntimeException("SIGNING_CA_CAPACITY_EXCEEDED")

/** The run volume atomically stores CA identity, enrolments, issuance replays and the latest signed CRL. */
internal object DeviceSigningState {
    internal const val maxSize = 16 * 1024 * 1024
    internal const val maxIssuanceSize = 14 * 1024 * 1024
    internal const val digestSize = 32
    private val json = JsonMapper.builder(JsonFactory.builder()
        .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION).build())
        .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS).build()

    fun read(path: Path): JsonNode? {
        if (Files.notExists(path)) return null
        val bytes = Files.newInputStream(path).use { it.readNBytes(maxSize + 1) }
        require(bytes.size in (digestSize + 1)..maxSize) { "SIGNING_CA_STATE_INVALID" }
        val payload = bytes.copyOfRange(digestSize, bytes.size)
        require(sha256(payload).contentEquals(bytes.copyOf(digestSize))) { "SIGNING_CA_STATE_INVALID" }
        return json.readTree(payload).also {
            val fields = setOf("version", "run", "root", "enrolments", "renewalIssued", "crl")
            require(it.isObject && it["version"]?.isIntegralNumber == true &&
                when (it["version"].asInt()) {
                    1 -> it.propertyNames().toSet() == fields
                    2 -> it.propertyNames().toSet() == fields + "replays"
                    else -> false
                }) { "SIGNING_CA_STATE_INVALID" }
        }
    }

    fun replace(path: Path, snapshot: Map<String, Any?>, maxPayloadBytes: Int = maxSize - digestSize) {
        val payload = json.writeValueAsBytes(snapshot)
        if (payload.size > maxPayloadBytes) throw DeviceSigningCapacityExceeded()
        val temporary = Files.createTempFile(path.parent, ".ca-", ".tmp")
        try {
            Files.newOutputStream(temporary).use { stream ->
                stream.write(sha256(payload))
                stream.write(payload)
            }
            FileChannel.open(temporary, WRITE).use { it.force(true) }
            Files.move(temporary, path, ATOMIC_MOVE, REPLACE_EXISTING)
            FileChannel.open(path.parent, READ).use { it.force(true) }
        } finally {
            Files.deleteIfExists(temporary)
        }
    }

    fun text(node: JsonNode): String {
        require(node.isString) { "SIGNING_CA_STATE_INVALID" }
        return node.asString()
    }
}
