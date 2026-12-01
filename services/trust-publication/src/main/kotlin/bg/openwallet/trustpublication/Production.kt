package bg.openwallet.trustpublication

import tools.jackson.databind.node.ArrayNode
import tools.jackson.databind.node.ObjectNode
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.locks.ReentrantLock
import java.time.Clock
import kotlin.concurrent.withLock

/**
 * Production composition deliberately has no source-fetch, catalogue or provider-registry client.
 * The sealed deployment must supply one [TrustRuntimeInputs] bean whose signers are
 * [OpsKeysProjectionSigner] instances bound to typed CTR-036 broker operations. This
 * removes external ingestion, egress credentials and the bootstrap private signer
 * from the service's representable runtime rather than detecting their later use.
 */
object ProductionTrustRuntime {
    fun load(
        profile: CanonicalTrustProfile,
        environment: Map<String, String>,
        readOnly: Boolean,
        clock: Clock = Clock.systemUTC(),
    ): TrustRuntimeInputs {
        require(environment.keys.none { key -> key.contains("EU_TRUST", true) || key.contains("CATALOG", true) ||
            key.contains("PROVIDER_REGISTRY", true) || key.contains("EGRESS_CREDENTIAL", true) }) {
            "external trust/catalogue/provider inputs are prohibited in the active profile"
        }
        check(readOnly) { "active composition must inject typed OPS-KEYS TrustRuntimeInputs" }
        fun configured(key: String): String = requireNotNull(environment["BGOW_TRUST_$key"]) { "missing BGOW_TRUST_$key" }
        val verifier = BootstrapVerifier(profile)
        val bootstrapSpki = readExact(Path.of(configured("BOOTSTRAP_SIGNER_SPKI_PATH")), 1_024)
        val bootstrap = verifier.verify(readExact(Path.of(configured("BOOTSTRAP_PATH")), 262_144),
            configured("BOOTSTRAP_SIGNER_SPKI_SHA256"), publicKey(bootstrapSpki))
        val context = bootstrap.context
        require(configured("RUN_ID") == context.runId && clock.instant() >= context.teardown)
        val (projectionStore, projection) = archive(configured("PROJECTION_CHAIN_PATH"), profile.projection, context)
        val (timeStore, time) = archive(configured("TIME_CHAIN_PATH"), profile.trustedTime, context)
        val history = JSON.readTree(bootstrap.keyHistory.bytes()) as ArrayNode
        val initialSigner = signer(profile.projection.logicalKeyId, bootstrap.initialProjectionSignerKeyVersionId, history, verifier)
        val timeRow = history.filterIsInstance<ObjectNode>().single {
            it.text("logical_key_id") == profile.trustedTime.logicalKeyId && it.text("state") == "CURRENT"
        }
        val timeSigner = signer(profile.trustedTime.logicalKeyId, timeRow.text("key_version_id"), history, verifier)
        if (sha256Hex(time.objects.first().bytes()) != bootstrap.genesisDigests[profile.trustedTime.artifactId]) {
            throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        }
        val (initial, _) = ProjectionCodec(profile, profile.projection, listOf(initialSigner)).verify(projection.objects.first().bytes())
        val decision = initial["payload"] as? ObjectNode ?: throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        val projectionHistory = decision["key_history"] as? ArrayNode ?: throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        val next = projectionHistory.filterIsInstance<ObjectNode>().single {
            it.text("logical_key_id") == profile.projection.logicalKeyId && it.text("state") == "NEXT"
        }
        val successor = signer(profile.projection.logicalKeyId, next.text("key_version_id"), projectionHistory, verifier)
        val lastTime = time.objects.last()
        val timePayload = ProjectionCodec(profile, profile.trustedTime, listOf(timeSigner)).verify(lastTime.bytes()).first
        val finalPayload = ProjectionCodec(profile, profile.projection, listOf(successor))
            .verify(projection.objects.last().bytes()).first
        val finalDecision = finalPayload["payload"]?.get("final_teardown_publication") as? ObjectNode
            ?: throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        val expectedTime = finalDecision["final_trusted_time_anchor_digest"] ?: finalDecision["trusted_time_anchor_digest"]
        if (timePayload.instant("issued_at") != context.teardown || finalDecision.instant("teardown_at") != context.teardown ||
            expectedTime?.asString() != sha256Hex(lastTime.bytes())) throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        return TrustRuntimeInputs(bootstrap, initialSigner, successor, timeSigner, decision, projectionStore, timeStore, clock)
    }

    private fun signer(logicalKeyId: String, versionId: String, history: ArrayNode, verifier: BootstrapVerifier): ProjectionSigner {
        val row = history.filterIsInstance<ObjectNode>().single {
            it.text("logical_key_id") == logicalKeyId && it.text("key_version_id") == versionId
        }
        val spki = verifier.verifyJwk(row["public_jwk"] as ObjectNode)
        require(sha256Hex(spki) == row.text("spki_sha256"))
        return object : ProjectionSigner {
            override val logicalKeyId = logicalKeyId
            override val keyVersionId = versionId
            override fun publicKeySpki() = spki.copyOf()
            override fun signP1363(signingInput: ByteArray): ByteArray = throw TrustRefusal(RefusalCode.FINALIZED)
        }
    }

    private fun archive(path: String, contract: ArtifactContract, context: RunContext): Pair<ChainPersistence, PersistedChain> {
        val expected = ProjectionNamespace(contract.artifactId, context.profileId, context.runId)
        val state = decodeChain(readExact(Path.of(path), MAX_ARCHIVE_BYTES), expected)
        if (!state.finalized || state.objects.isEmpty()) throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
        val snapshot = object : ChainPersistence {
            override fun load(namespace: ProjectionNamespace): PersistedChain {
                require(namespace == expected)
                return state
            }
            override fun compareAndSwap(namespace: ProjectionNamespace, expectedPriorDigest: String?,
                expected: PersistedChain?, next: PersistedChain): Boolean = throw TrustRefusal(RefusalCode.FINALIZED)
        }
        return snapshot to state
    }

    private fun readExact(path: Path, limit: Int): ByteArray {
        require(path.isAbsolute && Files.isRegularFile(path) && !Files.isSymbolicLink(path))
        return Files.newInputStream(path, StandardOpenOption.READ).use { stream ->
            stream.readNBytes(limit + 1).also { require(it.size in 1..limit) }
        }
    }
}

class FileChainPersistence(path: Path) : ChainPersistence {
    private val file = LockedChainFile(path)

    override fun load(namespace: ProjectionNamespace): PersistedChain? = file.read()?.let { decodeChain(it, namespace) }

    override fun compareAndSwap(namespace: ProjectionNamespace, expectedPriorDigest: String?, expected: PersistedChain?,
        next: PersistedChain): Boolean = file.update { raw ->
        val current = raw?.let { decodeChain(it, namespace) }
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
}

private const val MAX_ARCHIVE_BYTES = 67_108_864

private fun decodeChain(raw: ByteArray, expected: ProjectionNamespace): PersistedChain {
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
    }, root["finalized"]?.takeIf { it.isBoolean }?.asBoolean() ?: throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID))
}

private class LockedChainFile(private val path: Path) {
    private val lockPath = path.resolveSibling("${path.fileName}.lock")
    init {
        require(path.isAbsolute && path != lockPath)
        Files.createDirectories(requireNotNull(path.parent))
        require(!Files.isSymbolicLink(path) && !Files.isSymbolicLink(lockPath))
    }
    fun read(): ByteArray? = locked { readUnlocked() }
    fun update(replacement: (ByteArray?) -> ByteArray?): Boolean = locked {
        val current = readUnlocked()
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
    private fun readUnlocked(): ByteArray? {
        if (!Files.exists(path, LinkOption.NOFOLLOW_LINKS)) return null
        require(Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS) && Files.size(path) <= 67_108_864L)
        return Files.readAllBytes(path)
    }
    private fun <T> locked(action: () -> T): T {
        val guard = locks.computeIfAbsent(lockPath.toAbsolutePath().normalize()) { ReentrantLock() }
        return guard.withLock {
            require(!Files.isSymbolicLink(lockPath)) { "lock path cannot be a symbolic link" }
            FileChannel.open(
                lockPath, StandardOpenOption.CREATE, StandardOpenOption.READ, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS,
            ).use { channel -> channel.lock().use { action() } }
        }
    }

    private companion object {
        private val locks = ConcurrentHashMap<Path, ReentrantLock>()
    }
}
