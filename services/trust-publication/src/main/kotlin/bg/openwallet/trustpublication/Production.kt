package bg.openwallet.trustpublication

import tools.jackson.databind.node.ArrayNode
import tools.jackson.databind.node.ObjectNode
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.util.Base64

/**
 * Production composition deliberately has no source-fetch, catalogue or provider-registry client.
 * The sealed deployment must supply one [TrustRuntimeInputs] bean whose signers are
 * [OpsKeysProjectionSigner] instances bound to typed CTR-036 broker operations. This
 * removes external ingestion, egress credentials and the bootstrap private signer
 * from the service's representable runtime rather than detecting their later use.
 */
object ProductionTrustRuntime {
    fun load(environment: Map<String, String>): TrustRuntimeInputs {
        require(environment.keys.none { key -> key.contains("EU_TRUST", true) || key.contains("CATALOG", true) ||
            key.contains("PROVIDER_REGISTRY", true) || key.contains("EGRESS_CREDENTIAL", true) }) {
            "external trust/catalogue/provider inputs are prohibited in the active profile"
        }
        error("production composition must inject typed OPS-KEYS TrustRuntimeInputs")
    }
}

class FileChainPersistence(path: Path) : ChainPersistence {
    private val file = LockedChainFile(path)

    override fun load(namespace: ProjectionNamespace): PersistedChain? = file.read()?.let { decode(it, namespace) }

    override fun compareAndSwap(namespace: ProjectionNamespace, expectedPriorDigest: String?, expected: PersistedChain?,
        next: PersistedChain): Boolean = file.update { raw ->
        val current = raw?.let { decode(it, namespace) }
        val digest = current?.objects?.lastOrNull()?.bytes()?.let(::sha256Hex)
        if (current != expected || digest != expectedPriorDigest) null else encode(namespace, next)
    }

    private fun encode(namespace: ProjectionNamespace, state: PersistedChain): ByteArray = Jcs.encode(JSON.createObjectNode()
        .set("namespace", JSON.createObjectNode().put("artifact_id", namespace.artifactId)
            .put("profile_id", namespace.profileId).put("run_id", namespace.runId))
        .put("finalized", state.finalized)
        .set("objects", JSON.createArrayNode().also { array ->
            state.objects.forEach { array.add(Base64.getEncoder().encodeToString(it.bytes())) }
        }))

    private fun decode(raw: ByteArray, expected: ProjectionNamespace): PersistedChain {
        if (!raw.contentEquals(Jcs.encodeRaw(raw))) throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        val root = parseExactObject(raw, setOf("namespace", "finalized", "objects"))
        val namespace = root["namespace"] as? ObjectNode ?: throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        if (namespace.propertyNames().toSet() != setOf("artifact_id", "profile_id", "run_id") ||
            namespace.text("artifact_id") != expected.artifactId || namespace.text("profile_id") != expected.profileId ||
            namespace.text("run_id") != expected.runId) throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        val objects = root["objects"] as? ArrayNode ?: throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        return PersistedChain((0 until objects.size()).map { index ->
            val node = objects[index]
            val encoded = node.takeIf { it.isString }?.asString() ?: throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
            val decoded = try { Base64.getDecoder().decode(encoded) } catch (failure: Exception) {
                throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID, failure)
            }
            if (Base64.getEncoder().encodeToString(decoded) != encoded) throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
            ExactBytes(decoded)
        }, root["finalized"]?.asBoolean() ?: throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID))
    }
}

private class LockedChainFile(private val path: Path) {
    private val lockPath = path.resolveSibling("${path.fileName}.lock")
    init {
        require(path.isAbsolute && path != lockPath)
        Files.createDirectories(requireNotNull(path.parent))
        require(!Files.isSymbolicLink(path) && !Files.isSymbolicLink(lockPath))
    }
    fun read(): ByteArray? = locked {
        if (!Files.exists(path)) null else {
            require(Files.isRegularFile(path) && !Files.isSymbolicLink(path) && Files.size(path) <= 67_108_864L)
            Files.readAllBytes(path)
        }
    }
    fun update(replacement: (ByteArray?) -> ByteArray?): Boolean = locked {
        val current = if (Files.exists(path)) Files.readAllBytes(path) else null
        val next = replacement(current) ?: return@locked false
        require(next.size <= 67_108_864 && next.contentEquals(Jcs.encodeRaw(next)))
        val staging = path.resolveSibling(".${path.fileName}.staging")
        require(!Files.isSymbolicLink(staging))
        Files.write(staging, next, StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING, StandardOpenOption.WRITE)
        FileChannel.open(staging, StandardOpenOption.WRITE).use { it.force(true) }
        Files.move(staging, path, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        FileChannel.open(requireNotNull(path.parent), StandardOpenOption.READ).use { it.force(true) }
        true
    }
    private fun <T> locked(action: () -> T): T = FileChannel.open(lockPath, StandardOpenOption.CREATE,
        StandardOpenOption.READ, StandardOpenOption.WRITE).use { channel -> channel.lock().use { action() } }
}
