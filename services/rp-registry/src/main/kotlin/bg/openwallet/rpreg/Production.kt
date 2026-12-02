package bg.openwallet.rpreg

import bg.openwallet.adapters.rpaccessca.AccessCertificateReference
import bg.openwallet.adapters.rpaccessca.AccessPurpose
import bg.openwallet.adapters.rpaccessca.RpBinding
import tools.jackson.databind.node.ArrayNode
import tools.jackson.databind.node.ObjectNode
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.net.http.HttpTimeoutException
import java.nio.channels.FileChannel
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.security.KeyFactory
import java.security.PublicKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.X509EncodedKeySpec
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import kotlin.concurrent.withLock

private const val MAX_COUNTERPART_RESPONSE_BYTES = 1_048_576
private val COUNTERPART_TIMEOUT = Duration.ofSeconds(10)
private val counterpartReadTimeouts = ScheduledThreadPoolExecutor(1) { task ->
    Thread.ofPlatform().daemon().name("rp-registry-counterpart-timeout").unstarted(task)
}.apply { removeOnCancelPolicy = true }
private const val MAX_STATE_BYTES = 67_108_864L
private val P256_CURVE_ORDER = java.math.BigInteger(
    "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16,
)

object ProductionRegistryRuntime {
    fun load(profile: CanonicalRpProfile, environment: Map<String, String>): RegistryRuntimeInputs {
        fun required(name: String): String = environment[name]?.takeIf(String::isNotBlank)
            ?: error("required environment variable is missing: $name")
        fun publicKey(name: String): PublicKey = KeyFactory.getInstance("EC").generatePublic(
            X509EncodedKeySpec(decodeBase64(required(name))),
        ).also(::requireP256)
        val clock = Clock.systemUTC()
        val context = RunContext(
            profile.profileId,
            required("BGOW_RUN_ID"),
            Instant.parse(required("BGOW_RUN_START")),
            Instant.parse(required("BGOW_PLANNED_TEARDOWN")),
        )
        val client = productionCounterpartHttpClient()
        val projectionPublicKey = publicKey("BGOW_RPREG_PROJECTION_PUBLIC_KEY_X509")
        val projectionKeyVersion = required("BGOW_RPREG_PROJECTION_KEY_VERSION")
        val signer = Ctr036ProjectionSigner(
            httpsUri(required("BGOW_RPREG_PROJECTION_SIGN_URI")), projectionKeyVersion, projectionPublicKey, client,
        )
        fun registrar(role: String): AuthorityKey {
            val prefix = "BGOW_RPREG_$role"
            val principal = if (profile.profileId == FULL_PROFILE_ID) RegistrarPrincipal(
                required("BGOW_RPREG_KEYCLOAK_ISSUER"), required("${prefix}_SUBJECT"),
            ) else null
            return AuthorityKey(required("${prefix}_KEY_ID"), publicKey("${prefix}_PUBLIC_KEY_X509"), principal)
        }
        val authorities = RegistryAuthorities(
            registrar("MAKER"),
            registrar("CHECKER"),
            AuthorityKey(required("BGOW_RPREG_LOOKUP_KEY_ID"), publicKey("BGOW_RPREG_LOOKUP_PUBLIC_KEY_X509")),
        )
        val namespace = ProjectionNamespace(profile.projectionArtifactId, profile.profileId, context.runId)
        val auditPublicKey = publicKey("BGOW_RPREG_AUDIT_DSSE_PUBLIC_KEY_X509")
        val auditCounterpart = HttpCanonicalAuditCounterpart(
            httpsUri(required("BGOW_RPREG_AUDIT_CLOSURE_URI")), client,
        )
        val accessPath = absolutePath(required("BGOW_RPREG_ACCESS_ARTIFACTS_PATH"))
        val registryStatePath = absolutePath(required("BGOW_RPREG_REGISTRY_STATE_PATH"))
        val auditStatePath = absolutePath(required("BGOW_RPREG_AUDIT_STATE_PATH"))
        require(setOf(accessPath, registryStatePath, auditStatePath).size == 3) {
            "access, registry and protected-audit paths must be distinct"
        }
        return RegistryRuntimeInputs(
            context = context,
            signer = signer,
            authorities = authorities,
            accessArtifacts = loadAccessArtifacts(accessPath),
            registryPersistence = FileRegistryPersistence(registryStatePath),
            auditStore = FileProtectedSecurityAuditStore(auditStatePath),
            commitJournal = FileRegistryCommitJournal(
                registryStatePath.resolveSibling("${registryStatePath.fileName}.commit-intent"),
            ),
            auditRoute = CanonicalAuditRoute(
                namespace, auditCounterpart, required("BGOW_RPREG_AUDIT_DSSE_KEY_VERSION"), auditPublicKey,
            ),
            clock = clock,
        )
    }
}

internal fun productionCounterpartHttpClient(sslContext: SSLContext? = null): HttpClient = HttpClient.newBuilder()
    .connectTimeout(Duration.ofSeconds(5))
    .apply { if (sslContext != null) sslContext(sslContext) }
    .sslParameters(SSLParameters().apply { protocols = arrayOf("TLSv1.3") })
    .followRedirects(HttpClient.Redirect.NEVER)
    .build()

private fun requireP256(publicKey: PublicKey) {
    val ec = publicKey as? ECPublicKey ?: error("configured signing key must be EC")
    require(ec.params.curve.field.fieldSize == 256 && ec.params.order == P256_CURVE_ORDER && ec.params.cofactor == 1) {
        "configured signing key must use P-256"
    }
}

private fun absolutePath(value: String): Path = Path.of(value).normalize().also { path ->
    require(path.isAbsolute) { "configured file path must be absolute" }
}

class Ctr036ProjectionSigner(
    private val endpoint: URI,
    override val keyVersionId: String,
    private val publicKey: PublicKey,
    private val client: HttpClient,
) : ProjectionSigner {
    init {
        val expected = "rp-projection-signer.${B64.encodeToString(sha256(publicKey.encoded))}"
        require(keyVersionId == expected) { "projection key version is not bound to its SPKI" }
    }

    override fun publicKeySpki(): ByteArray = publicKey.encoded.copyOf()

    override fun signP1363(signingInput: ByteArray): ByteArray {
        try {
            return signVerified(signingInput)
        } catch (failure: RegistryRefusal) {
            if (failure.code == RefusalCode.SIGNER_UNAVAILABLE) throw failure
            throw RegistryRefusal(RefusalCode.SIGNER_UNAVAILABLE, failure)
        } catch (failure: Exception) {
            throw RegistryRefusal(RefusalCode.SIGNER_UNAVAILABLE, failure)
        }
    }

    private fun signVerified(signingInput: ByteArray): ByteArray {
        val request = JSON.createObjectNode()
            .put("contract_id", "CTR-036")
            .put("operation", "SIGN_WITH_BOUND_KEY_VERSION")
            .put("key_version_id", keyVersionId)
            .put("purpose", "RP_REGISTRY_PROJECTION_SIGNING")
            .put("domain", "rp-registry")
            .put("payload", standardBase64(signingInput))
        val response = postJcs(endpoint, Jcs.encode(request), client, RefusalCode.SIGNER_UNAVAILABLE)
        val body = parseExactObject(response, setOf("key_version_id", "public_key_spki", "signature"))
        if (body["key_version_id"].asString() != keyVersionId ||
            !decodeResponseBase64(body["public_key_spki"].asString()).contentEquals(publicKey.encoded)
        ) throw RegistryRefusal(RefusalCode.SIGNER_UNAVAILABLE)
        val signature = decodeResponseBase64(body["signature"].asString())
        if (signature.size != 64 || highS(signature)) throw RegistryRefusal(RefusalCode.SIGNER_UNAVAILABLE)
        val verifier = Signature.getInstance("SHA256withECDSAinP1363Format")
        verifier.initVerify(publicKey)
        verifier.update(signingInput.copyOf())
        if (!verifier.verify(signature)) throw RegistryRefusal(RefusalCode.SIGNER_UNAVAILABLE)
        return signature.copyOf()
    }
}

class HttpCanonicalAuditCounterpart(
    private val endpoint: URI,
    private val client: HttpClient,
) : CanonicalAuditCounterpart {
    override fun requireAvailable() {
        val request = HttpRequest.newBuilder(endpoint).timeout(Duration.ofSeconds(5))
            .method("HEAD", HttpRequest.BodyPublishers.noBody()).build()
        val response = try { client.send(request, HttpResponse.BodyHandlers.discarding()) } catch (failure: Exception) {
            throw IllegalStateException("canonical audit counterpart is unavailable", failure)
        }
        require(response.statusCode() == 204) { "canonical audit counterpart refused admission" }
    }

    override fun close(event: ByteArray, previousEventDigest: String): ExactBytes {
        val eventNode = parseExactObject(event, setOf(
            "domain", "profile_id", "run_id", "source_component", "request_id_digest", "idempotency_key_digest",
            "request_body_digest", "use_case_id", "prior_status", "target_status", "effective_at", "maker_key_id",
            "maker_approval_digest", "checker_key_id", "checker_approval_digest", "projection_sequence", "compact_jws_sha256",
        ))
        val request = JSON.createObjectNode()
            .put("contract_id", "CTR-037")
            .put("message_type", "security_audit_event")
            .put("operation", "APPEND_SECURITY_AUDIT_WORM_EVENT")
            .put("previous_event_digest", previousEventDigest)
            .set("event", eventNode)
        return ExactBytes(postJcs(endpoint, Jcs.encode(request), client, RefusalCode.RECOVERY_CHAIN_INVALID))
    }
}

private fun httpsUri(value: String): URI = URI(value).also { uri ->
    require(uri.scheme == "https" && uri.host != null && uri.userInfo == null && uri.fragment == null) {
        "counterpart URI must be an absolute HTTPS URI"
    }
}

internal fun postJcs(endpoint: URI, body: ByteArray, client: HttpClient, refusal: RefusalCode): ByteArray {
    val request = HttpRequest.newBuilder(endpoint).timeout(COUNTERPART_TIMEOUT)
        .header("Content-Type", "application/jcs+json")
        .header("Accept", "application/jcs+json")
        .POST(HttpRequest.BodyPublishers.ofByteArray(body.copyOf())).build()
    val deadline = System.nanoTime() + COUNTERPART_TIMEOUT.toNanos()
    try {
        val response = client.send(request, HttpResponse.BodyHandlers.ofInputStream())
        return response.body().use { stream ->
            val declaredLength = response.headers().firstValueAsLong("Content-Length").orElse(-1)
            if (response.statusCode() != 200 || declaredLength > MAX_COUNTERPART_RESPONSE_BYTES) {
                throw RegistryRefusal(refusal)
            }
            // The JDK 25 request timer ends at the headers for an InputStream response.
            val timeout = counterpartReadTimeouts.schedule({ stream.close() },
                deadline - System.nanoTime(), TimeUnit.NANOSECONDS)
            try {
                val bytes = stream.readNBytes(MAX_COUNTERPART_RESPONSE_BYTES + 1)
                if (System.nanoTime() - deadline >= 0) throw HttpTimeoutException("counterpart response timed out")
                if (bytes.size > MAX_COUNTERPART_RESPONSE_BYTES) throw RegistryRefusal(refusal)
                bytes
            } finally {
                timeout.cancel(false)
            }
        }
    } catch (failure: RegistryRefusal) {
        throw failure
    } catch (failure: InterruptedException) {
        Thread.currentThread().interrupt()
        throw RegistryRefusal(refusal, failure)
    } catch (failure: Exception) {
        throw RegistryRefusal(refusal, failure)
    }
}

private fun decodeBase64(value: String): ByteArray = try {
    Base64.getDecoder().decode(value).also { require(Base64.getEncoder().encodeToString(it) == value) }
} catch (failure: Exception) {
    throw IllegalArgumentException("invalid canonical base64 configuration", failure)
}

private fun decodeResponseBase64(value: String): ByteArray = try {
    decodeBase64(value)
} catch (failure: Exception) {
    throw RegistryRefusal(RefusalCode.RECOVERY_CHAIN_INVALID, failure)
}

private fun loadAccessArtifacts(path: Path): List<AccessArtifact> {
    require(path.isAbsolute && Files.isRegularFile(path) && !Files.isSymbolicLink(path)) {
        "access-artifact input must be an absolute regular file"
    }
    val raw = Files.readAllBytes(path)
    require(raw.size <= MAX_COUNTERPART_RESPONSE_BYTES && raw.contentEquals(Jcs.encodeRaw(raw))) {
        "access-artifact input must be bounded canonical JCS"
    }
    val root = JSON.readTree(raw) as? ArrayNode ?: error("access-artifact input must be an array")
    require(root.size() > 0) { "at least one access artifact is required" }
    return (0 until root.size()).map { index ->
        val node = root[index]
        val item = node as? ObjectNode ?: error("access artifact must be an object")
        require(item.propertyNames().toSet() == setOf(
            "use_case_id", "leaf_der", "root_der", "crl_der", "reference", "crl_sha256", "crl_this_update",
            "crl_next_update", "status",
        ))
        val reference = item["reference"] as? ObjectNode ?: error("access reference must be an object")
        require(reference.propertyNames().toSet() == setOf(
            "profile_id", "run_id", "leaf_der_sha256", "leaf_spki_sha256", "leaf_key_id", "issuer_key_id", "serial_hex",
            "subject_cn", "not_before", "not_after", "crl_distribution_point", "purpose", "binding",
        ))
        val binding = reference["binding"] as? ObjectNode ?: error("access binding must be an object")
        require(binding.propertyNames().toSet() == setOf(
            "rp_id", "service_id", "service_instance_id", "intended_use", "policy_version", "allowed_attributes_sha256",
        ))
        val parsedBinding = RpBinding(
            binding.text("rp_id"), binding.text("service_id"), binding.text("service_instance_id"),
            binding.text("intended_use"), binding.text("policy_version"), binding.text("allowed_attributes_sha256"),
        )
        val parsedReference = AccessCertificateReference(
            reference.text("profile_id"), reference.text("run_id"), reference.text("leaf_der_sha256"),
            reference.text("leaf_spki_sha256"), reference.text("leaf_key_id"), reference.text("issuer_key_id"),
            reference.text("serial_hex"), reference.text("subject_cn"), Instant.parse(reference.text("not_before")),
            Instant.parse(reference.text("not_after")), reference.text("crl_distribution_point"),
            AccessPurpose.valueOf(reference.text("purpose")), parsedBinding,
        )
        AccessArtifact(
            item.text("use_case_id"), decodeBase64(item.text("leaf_der")), decodeBase64(item.text("root_der")),
            decodeBase64(item.text("crl_der")), parsedReference, item.text("crl_sha256"),
            Instant.parse(item.text("crl_this_update")), Instant.parse(item.text("crl_next_update")), item.text("status"),
        )
    }
}

class FileRegistryPersistence(private val path: Path) : RegistryPersistence {
    private val file = LockedStateFile(path)

    override fun loadRegistry(namespace: ProjectionNamespace): PersistedRegistry? = file.read()?.let { decodeRegistry(it, namespace) }

    override fun compareAndSwapRegistry(
        namespace: ProjectionNamespace,
        expectedPriorDigest: String?,
        expectedRegistry: PersistedRegistry?,
        nextRegistry: PersistedRegistry,
    ): Boolean = file.update { currentBytes ->
        val current = currentBytes?.let { decodeRegistry(it, namespace) }
        val currentDigest = current?.projections?.lastOrNull()?.bytes()?.let(::sha256Hex)
        if (current != expectedRegistry || currentDigest != expectedPriorDigest) null else encodeRegistry(namespace, nextRegistry)
    }
}

class FileProtectedSecurityAuditStore(private val path: Path) : ProtectedSecurityAuditStore {
    private val file = LockedStateFile(path)

    override fun loadAudit(namespace: ProjectionNamespace): PersistedSecurityAudit? = file.read()?.let { decodeAudit(it, namespace) }

    override fun compareAndSwapAudit(
        namespace: ProjectionNamespace,
        expectedAudit: PersistedSecurityAudit?,
        nextAudit: PersistedSecurityAudit,
    ): Boolean = file.update { currentBytes ->
        val current = currentBytes?.let { decodeAudit(it, namespace) }
        if (current != expectedAudit || nextAudit.lifecycleChanges.size < current?.lifecycleChanges.orEmpty().size ||
            nextAudit.lifecycleChanges.take(current?.lifecycleChanges.orEmpty().size) != current?.lifecycleChanges.orEmpty()
        ) null else encodeAudit(namespace, nextAudit)
    }
}

/**
 * Durable single-slot write-ahead journal beside the registry state. The intent
 * is fsynced before either store changes and removed only after both hold it.
 */
class FileRegistryCommitJournal(private val path: Path) : RegistryCommitJournal {
    private val file = LockedStateFile(path)

    override fun loadIntent(namespace: ProjectionNamespace): PendingRegistryCommit? = file.read()?.let { decodeIntent(it, namespace) }

    override fun beginIntent(namespace: ProjectionNamespace, intent: PendingRegistryCommit): Boolean = file.update { current ->
        if (current != null) null else encodeIntent(namespace, intent)
    }

    override fun clearIntent(namespace: ProjectionNamespace, intent: PendingRegistryCommit): Boolean = file.delete { current ->
        current != null && decodeIntent(current, namespace) == intent
    }
}

private class LockedStateFile(private val path: Path) {
    private val lockPath = path.resolveSibling("${path.fileName}.lock")

    init {
        require(path.isAbsolute && path != lockPath) { "state path must be absolute" }
        Files.createDirectories(requireNotNull(path.parent))
        require(!Files.isSymbolicLink(path) && !Files.isSymbolicLink(lockPath)) { "state paths cannot be symbolic links" }
    }

    fun read(): ByteArray? = locked { readUnlocked() }

    fun update(replacement: (ByteArray?) -> ByteArray?): Boolean = locked {
        val next = replacement(readUnlocked()) ?: return@locked false
        require(next.size <= MAX_STATE_BYTES && next.contentEquals(Jcs.encodeRaw(next))) { "state must be bounded canonical JCS" }
        val staging = path.resolveSibling(".${path.fileName}.staging")
        require(!Files.isSymbolicLink(staging)) { "state staging path cannot be a symbolic link" }
        Files.write(staging, next, StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING, StandardOpenOption.WRITE)
        FileChannel.open(staging, StandardOpenOption.WRITE).use { it.force(true) }
        Files.move(staging, path, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        FileChannel.open(requireNotNull(path.parent), StandardOpenOption.READ).use { it.force(true) }
        true
    }

    fun delete(predicate: (ByteArray?) -> Boolean): Boolean = locked {
        if (!predicate(readUnlocked())) return@locked false
        Files.delete(path)
        FileChannel.open(requireNotNull(path.parent), StandardOpenOption.READ).use { it.force(true) }
        true
    }

    private fun readUnlocked(): ByteArray? {
        if (!Files.exists(path)) return null
        require(Files.isRegularFile(path) && !Files.isSymbolicLink(path) && Files.size(path) <= MAX_STATE_BYTES) {
            "state is not a bounded regular file"
        }
        return Files.readAllBytes(path).also { require(it.contentEquals(Jcs.encodeRaw(it))) { "state is not canonical JCS" } }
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

private fun encodeRegistry(namespace: ProjectionNamespace, state: PersistedRegistry): ByteArray {
    val root = stateRoot(namespace)
    root.set("statuses", JSON.createObjectNode().also { statuses ->
        state.statuses.toSortedMap().forEach { (key, value) -> statuses.put(key, value.name) }
    })
    root.set("projections", JSON.createArrayNode().also { array ->
        state.projections.forEach { array.add(standardBase64(it.bytes())) }
    })
    return Jcs.encode(root)
}

private fun decodeRegistry(raw: ByteArray, namespace: ProjectionNamespace): PersistedRegistry {
    val root = parseStateRoot(raw, namespace, setOf("namespace", "statuses", "projections"))
    val statuses = root["statuses"] as? ObjectNode ?: error("registry statuses must be an object")
    val projections = root["projections"] as? ArrayNode ?: error("registry projections must be an array")
    return PersistedRegistry(
        statuses.properties().associate { (key, value) -> key to PublicLifecycle.valueOf(value.asString()) },
        (0 until projections.size()).map { ExactBytes(decodeBase64(projections[it].asString())) },
    )
}

private fun encodeAudit(namespace: ProjectionNamespace, state: PersistedSecurityAudit): ByteArray {
    val root = stateRoot(namespace)
    root.set("lifecycle_changes", JSON.createArrayNode().also { rows ->
        state.lifecycleChanges.forEach { record -> rows.add(encodeLifecycle(record)) }
    })
    return Jcs.encode(root)
}

private fun decodeAudit(raw: ByteArray, namespace: ProjectionNamespace): PersistedSecurityAudit {
    val root = parseStateRoot(raw, namespace, setOf("namespace", "lifecycle_changes"))
    val rows = root["lifecycle_changes"] as? ArrayNode ?: error("audit rows must be an array")
    return PersistedSecurityAudit((0 until rows.size()).map { decodeLifecycle(rows[it] as ObjectNode) })
}

private val INTENT_FIELDS = setOf(
    "namespace", "prior_projection_count", "prior_projection_digest", "statuses", "appended_projection",
    "prior_audit_counts", "appended_changes",
)

private fun encodeIntent(namespace: ProjectionNamespace, intent: PendingRegistryCommit): ByteArray {
    val root = stateRoot(namespace)
    root.put("prior_projection_count", intent.priorProjectionCount)
    root.put("prior_projection_digest", intent.priorProjectionDigest ?: "")
    root.set("statuses", JSON.createObjectNode().also { statuses ->
        intent.nextStatuses.toSortedMap().forEach { (key, value) -> statuses.put(key, value.name) }
    })
    root.put("appended_projection", standardBase64(intent.appendedProjection.bytes()))
    root.set("prior_audit_counts", JSON.createArrayNode().also { array -> intent.priorAuditCount?.let { array.add(it) } })
    root.set("appended_changes", JSON.createArrayNode().also { array -> intent.appendedChange?.let { array.add(encodeLifecycle(it)) } })
    return Jcs.encode(root)
}

private fun decodeIntent(raw: ByteArray, namespace: ProjectionNamespace): PendingRegistryCommit {
    val root = parseStateRoot(raw, namespace, INTENT_FIELDS)
    val statuses = root["statuses"] as? ObjectNode ?: error("intent statuses must be an object")
    val auditCounts = root["prior_audit_counts"] as? ArrayNode ?: error("intent audit count must be an array")
    val changes = root["appended_changes"] as? ArrayNode ?: error("intent changes must be an array")
    require(auditCounts.size() <= 1 && changes.size() <= 1) { "intent carries at most one audit delta" }
    val count = root["prior_projection_count"]?.takeIf { it.isIntegralNumber && it.canConvertToInt() }?.asInt()
        ?: error("intent projection count must be an integer")
    return PendingRegistryCommit(
        count,
        root.text("prior_projection_digest").takeIf(String::isNotEmpty),
        statuses.properties().associate { (key, value) -> key to PublicLifecycle.valueOf(value.asString()) },
        ExactBytes(decodeBase64(root.text("appended_projection"))),
        if (auditCounts.isEmpty) null else auditCounts[0].takeIf { it.isIntegralNumber && it.canConvertToInt() }?.asInt()
            ?: error("intent audit count must be an integer"),
        if (changes.isEmpty) null else decodeLifecycle(changes[0] as? ObjectNode ?: error("intent change must be an object")),
    )
}

private fun stateRoot(namespace: ProjectionNamespace): ObjectNode = JSON.createObjectNode().set(
    "namespace", JSON.createObjectNode().put("artifact_id", namespace.artifactId)
        .put("profile_id", namespace.profileId).put("run_id", namespace.runId),
)

private fun parseStateRoot(raw: ByteArray, expected: ProjectionNamespace, fields: Set<String>): ObjectNode {
    val root = parseExactObject(raw, fields)
    val namespace = root["namespace"] as? ObjectNode ?: error("state namespace must be an object")
    require(namespace.propertyNames().toSet() == setOf("artifact_id", "profile_id", "run_id"))
    require(namespace.text("artifact_id") == expected.artifactId && namespace.text("profile_id") == expected.profileId &&
        namespace.text("run_id") == expected.runId) { "state namespace mismatch" }
    return root
}

private fun encodeLifecycle(record: LifecycleChangeRecord): ObjectNode = JSON.createObjectNode()
    .put("request_id_digest", record.requestIdDigest).put("idempotency_key_digest", record.idempotencyKeyDigest)
    .put("request_body_digest", record.requestBodyDigest).put("use_case_id", record.useCaseId)
    .put("prior_status", record.priorStatus.name).put("target_status", record.targetStatus.name)
    .put("effective_at", record.effectiveAt.toString()).put("maker_key_id", record.makerKeyId)
    .put("maker_approval_digest", record.makerApprovalDigest).put("checker_key_id", record.checkerKeyId)
    .put("checker_approval_digest", record.checkerApprovalDigest).put("projection_sequence", record.projectionSequence)
    .put("compact_jws_sha256", record.compactJwsSha256).put("record_authentication_digest", record.recordAuthenticationDigest)
    .put("audit_evidence_digest", record.auditEvidenceDigest)
    .put("audit_closure_envelope", standardBase64(record.auditClosureEnvelope.bytes()))

private fun decodeLifecycle(node: ObjectNode): LifecycleChangeRecord {
    val fields = setOf(
        "request_id_digest", "idempotency_key_digest", "request_body_digest", "use_case_id", "prior_status", "target_status",
        "effective_at", "maker_key_id", "maker_approval_digest", "checker_key_id", "checker_approval_digest",
        "projection_sequence", "compact_jws_sha256", "record_authentication_digest", "audit_evidence_digest",
        "audit_closure_envelope",
    )
    require(node.propertyNames().toSet() == fields)
    return LifecycleChangeRecord(
        node.text("request_id_digest"), node.text("idempotency_key_digest"), node.text("request_body_digest"),
        node.text("use_case_id"), PublicLifecycle.valueOf(node.text("prior_status")), PublicLifecycle.valueOf(node.text("target_status")),
        Instant.parse(node.text("effective_at")), node.text("maker_key_id"), node.text("maker_approval_digest"),
        node.text("checker_key_id"), node.text("checker_approval_digest"), node["projection_sequence"].asLong(),
        node.text("compact_jws_sha256"), node.text("record_authentication_digest"), node.text("audit_evidence_digest"),
        ExactBytes(decodeBase64(node.text("audit_closure_envelope"))),
    )
}

private fun ObjectNode.text(name: String): String = this[name]?.takeIf { it.isString }?.asString()
    ?: error("$name must be a string")
