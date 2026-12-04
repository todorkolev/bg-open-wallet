package bg.openwallet.infra.keys

import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFilePermission
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.X509EncodedKeySpec
import java.time.Instant
import java.time.Duration
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicReference

private data class TokenKey(
    val definition: StaticKeyDefinition,
    val versionId: String,
    val publicSpki: ByteArray,
    val status: AtomicReference<KeyStatus> = AtomicReference(KeyStatus.CURRENT),
    val createdAt: Instant? = null,
    val tokenObjectId: String = definition.keyId,
)

private data class EnvelopeVersion(
    val key: TokenKey,
    val tokenObjectId: String,
    val createdAt: Instant,
    val usedNonces: MutableSet<String> = HashSet(),
)

private class EnvelopeRing(
    val definition: StaticKeyDefinition,
    val overlap: Duration,
    var current: EnvelopeVersion,
) {
    var retired: EnvelopeVersion? = null
    var retiredUntil: Instant? = null
}

private enum class KeyLifeEnd { DESTROYED, EXPIRED }

/**
 * The durable single-instantiation record of one RECORD-AEAD or EPHEMERAL-P256 key: `created_at`, the
 * `expires_at` assigned once at instantiation (never reset or extended by a restart) and how the key ended. It is
 * written before the token object exists and is never erased, so a logical id is instantiated at most once.
 */
private class KeyLife(
    val keyId: String,
    val keyClass: KeyClass,
    val createdAt: Instant,
    val expiresAt: Instant,
) {
    @Volatile var end: KeyLifeEnd? = null
}

/** The restricted bootstrap endpoint creates the CA history before normal-mode admission. */
internal fun recordBootstrapCaHistory(publicSpki: ByteArray) {
    val directory = Path.of("/var/lib/softhsm/tokens/.bgow-static")
    require(!Files.exists(directory)) { "bootstrap CA history already exists or is incomplete" }
    Files.createDirectory(directory)
    Files.setPosixFilePermissions(directory, setOf(
        PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE, PosixFilePermission.OWNER_EXECUTE))
    val digest = MessageDigest.getInstance("SHA-256").digest(CA_KEY.toByteArray(Charsets.UTF_8))
        .joinToString("") { "%02x".format(it.toInt() and 0xff) }
    val version = CA_KEY + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(
        MessageDigest.getInstance("SHA-256").digest(publicSpki))
    val target = directory.resolve("$digest.state")
    val lines = listOf("BGOW-STATIC-1", CA_KEY, "WORKLOAD_X509_SVID_ISSUANCE", "workload-identity",
        KeyClass.SYNTHETIC_CA_P256.name, version, Base64.getEncoder().encodeToString(publicSpki),
        Instant.now().toString(), KeyStatus.CURRENT.name)
    FileChannel.open(target, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE).use { channel ->
        Files.setPosixFilePermissions(target, setOf(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE))
        val data = ByteBuffer.wrap((lines.joinToString("\n") + "\n").toByteArray(Charsets.UTF_8))
        while (data.hasRemaining()) channel.write(data)
        channel.force(true)
    }
    FileChannel.open(directory, StandardOpenOption.READ).use { it.force(true) }
}

/** An interrupted pre-SVID bootstrap may reattach, never mint or revive, the exact recorded CA. */
internal fun bootstrapCaPublicSpki(token: SoftHsmToken): ByteArray {
    val directory = Path.of("/var/lib/softhsm/tokens/.bgow-static")
    if (!Files.exists(directory)) {
        token.requireAbsent(CA_KEY)
        return token.provisionP256(CA_KEY).also(::recordBootstrapCaHistory)
    }
    require(!Files.isSymbolicLink(directory)) { "bootstrap CA history directory is a link" }
    val digest = MessageDigest.getInstance("SHA-256").digest(CA_KEY.toByteArray(Charsets.UTF_8))
        .joinToString("") { "%02x".format(it.toInt() and 0xff) }
    val target = directory.resolve("$digest.state")
    require(Files.isRegularFile(target) && !Files.isSymbolicLink(target) && Files.size(target) <= 8192 &&
        Files.getPosixFilePermissions(target) == setOf(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE)) {
        "bootstrap CA history is absent or unsafe"
    }
    val fields = Files.readAllLines(target, Charsets.UTF_8)
    val spki = token.loadExistingP256(CA_KEY)
    val version = CA_KEY + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(
        MessageDigest.getInstance("SHA-256").digest(spki))
    require(fields.size == 9 && fields.take(6) == listOf("BGOW-STATIC-1", CA_KEY,
        "WORKLOAD_X509_SVID_ISSUANCE", "workload-identity", KeyClass.SYNTHETIC_CA_P256.name, version) &&
        fields[6] == Base64.getEncoder().encodeToString(spki) && fields[8] == KeyStatus.CURRENT.name) {
        "bootstrap CA history does not match the live token"
    }
    Instant.parse(fields[7])
    return spki
}

/** Exactly one domain token per broker process; the OCI mount admits no other token directory. */
class Pkcs11KeyBroker(
    private val catalogue: KeyCatalogue,
    private val domain: String,
    private val token: SoftHsmToken,
    trustRoot: X509Certificate,
    private val random: SecureRandom = SecureRandom(),
    private val clock: () -> Instant = Instant::now,
    private val lifecycleClock: () -> Instant = clock,
    runId: String? = null,
    monotonicNanos: () -> Long = System::nanoTime,
    private val operatorApprovalKeys: Map<String, PublicKey> = emptyMap(),
    tokenStateRoot: Path = Path.of("/var/lib/softhsm/tokens"),
    /**
     * Roles each pinned subject may assert. Never null: every subject of [operatorApprovalKeys]
     * must pin a non-empty subset of [PERMITTED_OPERATOR_APPROVAL_ROLES], and an approval whose
     * subject has no pin for the asserted role is refused (fail closed).
     */
    private val operatorApprovalRoles: Map<String, Set<String>> = emptyMap(),
    retentionClock: () -> Pair<String, Long>? = ::readRetentionClock,
) : OpaqueKeyOperations, TemporalRunOperations, PreReadOperationAuthorizer, TemporalPreReadAuthorizer, FinalSetRpcBackend, AutoCloseable {
    init {
        require(operatorApprovalRoles.keys == operatorApprovalKeys.keys) {
            "every pinned operator approval key must pin its roles, and only pinned subjects may carry roles"
        }
        require(operatorApprovalRoles.values.all { it.isNotEmpty() && PERMITTED_OPERATOR_APPROVAL_ROLES.containsAll(it) }) {
            "operator approval roles must be non-empty and permitted"
        }
    }
    private val approvalRunId: String = runId.orEmpty()
    private val approvalReplayTracker = ApprovalReplayTracker()
    private val verifier = WorkloadIdentityVerifier(trustRoot, clock)
    private val temporal: TemporalRunState?
    private val nextTrustObjectId = "trust-projection-signer#next"
    private val keys = ConcurrentHashMap<String, TokenKey>()
    private val agreements = ConcurrentHashMap<String, AgreementLease>()
    private val envelopes = ConcurrentHashMap<String, EnvelopeRing>()
    private val envelopeVersionIds = ConcurrentHashMap.newKeySet<String>()
    private val envelopeStateDir = tokenStateRoot.resolve(".bgow-envelope")
    private val staticStateDir = tokenStateRoot.resolve(".bgow-static")
    private val lifecycleStateDir = tokenStateRoot.resolve(".bgow-lifecycle")
    private val lives = ConcurrentHashMap<String, KeyLife>()
    private val lifeLock = Any()
    /** Ids of the records that have not ended: the only ones the expiry tick has to look at. */
    private val pending = ConcurrentHashMap.newKeySet<String>()
    @Volatile private var closed = false
    private val historyFence = Any()
    private fun requireOpenBroker() {
        if (closed) refused(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS)
    }

    private val stopReaper = java.util.concurrent.CountDownLatch(1)
    private val reaper = Thread(Runnable {
        // close() ends the wait between ticks, never a tick in flight (an interrupt could break a state write).
        while (!stopReaper.await(REAP_INTERVAL_MILLIS, java.util.concurrent.TimeUnit.MILLISECONDS)) {
            // A failed destruction is retried on the next tick; every operation refuses an expired key regardless.
            try { reapDue() } catch (_: Exception) { }
        }
    }, "bgow-key-lifecycle").apply { isDaemon = true }
    private val volumeLockPath = run {
        Files.createDirectories(envelopeStateDir)
        check(!Files.isSymbolicLink(envelopeStateDir)) { "envelope state directory is a link" }
        Files.setPosixFilePermissions(envelopeStateDir, setOf(
            PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE, PosixFilePermission.OWNER_EXECUTE))
        envelopeStateDir.toRealPath().resolve("owner.lock")
    }
    private val volumeChannel = run {
        // Opening and closing a second descriptor in this process can drop the process's OS lock.
        check(ownedVolumes.add(volumeLockPath)) { "one token volume is already owned by another broker" }
        try {
            FileChannel.open(volumeLockPath, StandardOpenOption.CREATE, StandardOpenOption.WRITE,
                java.nio.file.LinkOption.NOFOLLOW_LINKS)
        } catch (failure: Throwable) {
            ownedVolumes.remove(volumeLockPath)
            throw failure
        }
    }
    private val volumeLock = try {
        volumeChannel.tryLock() ?: error("one token volume is already owned by another broker")
    } catch (failure: Throwable) {
        try { volumeChannel.close() } finally { ownedVolumes.remove(volumeLockPath) }
        throw failure
    }

    init {
        // A restart re-arms the durable schedule before the broker serves anything: an expired record or
        // superseded key is destroyed now, an unexpired one at its original expiry. Unreadable state refuses.
        try {
            temporal = runId?.let {
                TemporalRunState(tokenStateRoot.resolve(".bgow-temporal"), it, domain, lifecycleClock, monotonicNanos, retentionClock)
            }
            loadLives()
            loadRings()
            reapDue()
        } catch (failure: Throwable) {
            releaseVolume()
            throw failure
        }
        reaper.start()
    }

    private fun keyDigestHex(keyId: String): String = MessageDigest.getInstance("SHA-256")
        .digest(keyId.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it.toInt() and 0xff) }

    /** Every lifetime, overlap and expiry decision reads this one platform clock seam; a clock that cannot answer refuses. */
    private fun lifecycleNow(): Instant = try { lifecycleClock() }
    catch (refusal: KeyBrokerRefusalException) { throw refusal }
    catch (failure: Exception) { refused(KeyBrokerRefusalReason.MISSED_EXACT_TIME, failure) }

    private fun persistLife(life: KeyLife): Unit = synchronized(historyFence) {
        requireOpenBroker()
        try {
            Files.createDirectories(lifecycleStateDir)
            if (Files.isSymbolicLink(lifecycleStateDir)) error("lifecycle state directory is a link")
            Files.setPosixFilePermissions(lifecycleStateDir, setOf(
                PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE, PosixFilePermission.OWNER_EXECUTE))
            val target = lifecycleStateDir.resolve(keyDigestHex(life.keyId) + ".state")
            if (Files.isSymbolicLink(target)) error("lifecycle state file is a link")
            val bytes = (listOf("BGOW-LIFECYCLE-1", life.keyId, life.keyClass.name, life.createdAt.toString(),
                life.expiresAt.toString(), life.end?.name ?: "CURRENT").joinToString("\n") + "\n")
                .toByteArray(Charsets.UTF_8)
            val temporary = Files.createTempFile(lifecycleStateDir, "life-", ".tmp")
            try {
                Files.setPosixFilePermissions(temporary, setOf(
                    PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE))
                FileChannel.open(temporary, StandardOpenOption.WRITE).use { channel ->
                    val buffer = ByteBuffer.wrap(bytes)
                    while (buffer.hasRemaining()) channel.write(buffer)
                    channel.force(true)
                }
                Files.move(temporary, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
                FileChannel.open(lifecycleStateDir, StandardOpenOption.READ).use { it.force(true) }
            } finally { Files.deleteIfExists(temporary) }
        } catch (failure: Exception) { refused(KeyBrokerRefusalReason.AUTHENTICATION_FAILED, failure) }
    }

    private fun loadLives() {
        try {
            Files.createDirectories(lifecycleStateDir)
            if (Files.isSymbolicLink(lifecycleStateDir)) error("lifecycle state directory is a link")
            Files.setPosixFilePermissions(lifecycleStateDir, setOf(
                PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE, PosixFilePermission.OWNER_EXECUTE))
            Files.newDirectoryStream(lifecycleStateDir, "*.state").use { entries ->
                for (target in entries) {
                    if (!Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS) || Files.size(target) > 4096 ||
                        Files.getPosixFilePermissions(target) != setOf(
                            PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE)) {
                        error("invalid lifecycle state file")
                    }
                    val lines = Files.readAllLines(target, Charsets.UTF_8)
                    if (lines.size != 6 || lines[0] != "BGOW-LIFECYCLE-1") error("unknown lifecycle record version")
                    val keyId = lines[1]
                    val pattern = catalogue.pattern(keyId)
                    if (pattern == null || pattern.domains != setOf(domain) || pattern.keyClass.name != lines[2] ||
                        pattern.keyClass !in setOf(KeyClass.PER_RECORD_AEAD_AES256, KeyClass.EPHEMERAL_P256) ||
                        target.fileName.toString() != keyDigestHex(keyId) + ".state") {
                        error("lifecycle record binding mismatch")
                    }
                    val created = Instant.parse(lines[3])
                    val expires = Instant.parse(lines[4])
                    if (expires != created.plus(pattern.lifetime())) error("lifecycle record expiry is not the catalogue lifetime")
                    val life = KeyLife(keyId, pattern.keyClass, created, expires)
                    life.end = when (lines[5]) {
                        "CURRENT" -> null
                        KeyLifeEnd.DESTROYED.name -> KeyLifeEnd.DESTROYED
                        KeyLifeEnd.EXPIRED.name -> KeyLifeEnd.EXPIRED
                        else -> error("invalid lifecycle status")
                    }
                    if (lives.putIfAbsent(keyId, life) != null) error("duplicate lifecycle record")
                    if (life.end == null) pending += keyId
                }
            }
        } catch (failure: Exception) { refused(KeyBrokerRefusalReason.AUTHENTICATION_FAILED, failure) }
    }

    private fun requireSafeStateFile(target: Path, maxBytes: Long) {
        if (!Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS) ||
            Files.isSymbolicLink(target) ||
            Files.size(target) > maxBytes ||
            Files.getPosixFilePermissions(target, LinkOption.NOFOLLOW_LINKS) != setOf(
                PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE,
            )
        ) {
            error("invalid state file")
        }
    }

    /** The state files name every ring; loading them lets a restart destroy a superseded key whose overlap ended. */
    private fun loadRings() {
        val keyIds = try {
            if (Files.isSymbolicLink(envelopeStateDir)) error("envelope state directory is a link")
            Files.newDirectoryStream(envelopeStateDir, "*.state").use { entries ->
                entries.mapNotNull { entry ->
                    requireSafeStateFile(entry, MAX_ENVELOPE_STATE_BYTES)
                    Files.newBufferedReader(entry, Charsets.UTF_8).use { reader -> reader.readLine(); reader.readLine() }
                }
            }
        } catch (failure: Exception) { refused(KeyBrokerRefusalReason.AUTHENTICATION_FAILED, failure) }
        // An unreadable ring stays unloaded and refuses every use: existingEnvelope reloads it and fails closed.
        keyIds.forEach { keyId -> try { existingEnvelope(keyId) } catch (_: KeyBrokerRefusalException) { } }
    }

    /**
     * The one destruction path of a record or ephemeral key: explicit destroy, committed consume, final
     * compare-and-swap, failure cleanup and expiry all end here. The token object goes first, then the durable
     * record, so a crash between them leaves only a recorded key without an object (refused, never reused).
     */
    private fun endLife(life: KeyLife, how: KeyLifeEnd): Boolean {
        synchronized(lifeLock) {
            if (life.end != null) return false
            try { token.destroyIfPresent(life.keyId) }
            catch (failure: Exception) { refused(KeyBrokerRefusalReason.AUTHENTICATION_FAILED, failure) }
            keys.remove(life.keyId)?.status?.set(KeyStatus.DESTROYED)
            agreements.remove(life.keyId)
            life.end = how
            pending -= life.keyId
            persistLife(life)
            return true
        }
    }

    /** The life of a key whose `expires_at` has been reached (the instant itself is expired) is ended now. */
    private fun endedIfDue(keyId: String): KeyLife? {
        val life = lives[keyId] ?: return null
        if (life.end == null && !lifecycleNow().isBefore(life.expiresAt)) endLife(life, KeyLifeEnd.EXPIRED)
        return life.takeIf { it.end != null }
    }

    /** The expiry trigger: ends every key whose expiry was reached and every superseded ring key whose overlap ended. */
    private fun reapDue() {
        finalSignerForDomain(domain)?.let { id ->
            keys[id]?.takeIf(::hasFinalRetention)?.let { key ->
                synchronized(key) { destroyExpiredFinalSigner(key) }
            }
        }
        val now = lifecycleNow()
        var failure: Exception? = null
        for (life in pending.mapNotNull { lives[it] }.filter { it.end == null && !now.isBefore(it.expiresAt) }) {
            try { endLife(life, KeyLifeEnd.EXPIRED) } catch (e: Exception) { failure = failure ?: e }
        }
        for (ring in envelopes.values) {
            try {
                synchronized(ring) {
                    if (ring.retired != null && !now.isBefore(ring.retiredUntil ?: now)) expireRetired(ring)
                }
            } catch (e: Exception) { failure = failure ?: e }
        }
        failure?.let { throw it }
    }

    /** An ECDH key that expired keeps the lease's AGREEMENT_EXPIRED; every other ended key is non-current. */
    private fun endedRefusal(life: KeyLife?): KeyBrokerRefusalReason {
        if (life == null) return KeyBrokerRefusalReason.UNKNOWN_KEY
        val end = life.end ?: return KeyBrokerRefusalReason.UNKNOWN_KEY
        return if (end == KeyLifeEnd.EXPIRED && life.keyClass == KeyClass.EPHEMERAL_P256) {
            KeyBrokerRefusalReason.AGREEMENT_EXPIRED
        } else KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS
    }

    /**
     * Single instantiation (ops-keys.md "no rotation or reuse"): the durable record, bound to the catalogue
     * lifetime, exists before the token object, and no record or token object may already exist for the id.
     */
    private fun instantiate(definition: StaticKeyDefinition, bind: (Instant) -> Unit = {}): TokenKey {
        val pattern = catalogue.pattern(definition.keyId) ?: refused(KeyBrokerRefusalReason.UNKNOWN_KEY)
        synchronized(lifeLock) {
            if (lives.containsKey(definition.keyId) || keys.containsKey(definition.keyId)) {
                refused(KeyBrokerRefusalReason.KEY_REUSE)
            }
            try { token.requireAbsent(definition.keyId) }
            catch (failure: SecurityException) { refused(KeyBrokerRefusalReason.KEY_REUSE, failure) }
            catch (failure: Exception) { refused(KeyBrokerRefusalReason.AUTHENTICATION_FAILED, failure) }
            val created = lifecycleNow()
            val life = KeyLife(definition.keyId, definition.keyClass, created, created.plus(pattern.lifetime()))
            persistLife(life)
            lives[definition.keyId] = life
            pending += definition.keyId
            val key = try { materialise(definition) } catch (failure: Exception) {
                endLife(life, KeyLifeEnd.DESTROYED)
                refused(KeyBrokerRefusalReason.AUTHENTICATION_FAILED, failure)
            }
            bind(created)
            keys[definition.keyId] = key
            return key
        }
    }

    private fun staticStatePath(keyId: String): Path {
        val digest = MessageDigest.getInstance("SHA-256").digest(keyId.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it.toInt() and 0xff) }
        return staticStateDir.resolve("$digest.state")
    }

    private fun persistStatic(key: TokenKey, state: KeyStatus): Unit = synchronized(historyFence) {
        requireOpenBroker()
        try {
            Files.createDirectories(staticStateDir)
            if (Files.isSymbolicLink(staticStateDir)) error("static history directory is a link")
            Files.setPosixFilePermissions(staticStateDir, setOf(
                PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE, PosixFilePermission.OWNER_EXECUTE))
            val target = staticStatePath(key.definition.keyId)
            if (Files.isSymbolicLink(target)) error("static history file is a link")
            val created = key.createdAt ?: error("static signer lacks creation time")
            val lines = listOf("BGOW-STATIC-1", key.definition.keyId, key.definition.purpose,
                key.definition.domain, key.definition.keyClass.name, key.versionId,
                Base64.getEncoder().encodeToString(key.publicSpki), created.toString(), state.name)
            val temporary = Files.createTempFile(staticStateDir, "history-", ".tmp")
            try {
                Files.setPosixFilePermissions(temporary, setOf(
                    PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE))
                FileChannel.open(temporary, StandardOpenOption.WRITE).use { channel ->
                    val data = ByteBuffer.wrap((lines.joinToString("\n") + "\n").toByteArray(Charsets.UTF_8))
                    while (data.hasRemaining()) channel.write(data)
                    channel.force(true)
                }
                Files.move(temporary, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
                FileChannel.open(staticStateDir, StandardOpenOption.READ).use { it.force(true) }
            } finally { Files.deleteIfExists(temporary) }
        } catch (failure: Exception) { refused(KeyBrokerRefusalReason.AUTHENTICATION_FAILED, failure) }
    }

    private fun loadStatic(definition: StaticKeyDefinition): TokenKey {
        val target = staticStatePath(definition.keyId)
        if (!Files.exists(target)) {
            token.requireAbsent(definition.keyId)
            val fresh = materialise(definition).copy(createdAt = lifecycleNow())
            persistStatic(fresh, KeyStatus.CURRENT)
            return fresh
        }
        try {
            if (Files.isSymbolicLink(staticStateDir) || Files.isSymbolicLink(target) ||
                Files.size(target) > 8192 || Files.getPosixFilePermissions(target) != setOf(
                    PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE)) error("invalid static history file")
            val lines = Files.readAllLines(target, Charsets.UTF_8)
            if (lines.size != 9 || lines[0] != "BGOW-STATIC-1" ||
                lines[1] != definition.keyId || lines[2] != definition.purpose ||
                lines[3] != definition.domain || lines[4] != definition.keyClass.name) {
                error("static history binding mismatch")
            }
            val spki = Base64.getDecoder().decode(lines[6])
            val version = definition.keyId + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(
                MessageDigest.getInstance("SHA-256").digest(spki))
            if (lines[5] != version) error("static history version mismatch")
            val created = Instant.parse(lines[7])
            val status = KeyStatus.valueOf(lines[8])
            if (status !in setOf(KeyStatus.CURRENT, KeyStatus.REVOKED, KeyStatus.DESTROYED,
                    KeyStatus.RETIRED_VALIDATION_ONLY)) error("invalid static history status")
            if (status == KeyStatus.RETIRED_VALIDATION_ONLY || status == KeyStatus.DESTROYED) {
                if (status == KeyStatus.DESTROYED && finalSignerForDomain(domain) == definition.keyId &&
                    temporal?.trustDestructionAuthorized() == true) {
                    token.destroyPrivateRetainingPublic(definition.keyId)
                }
                token.requirePublicRetainedWithoutPrivate(definition.keyId)
            } else {
                if (finalSignerForDomain(domain) == definition.keyId && temporal?.trustDestructionAuthorized() == true) {
                    val expired = TokenKey(definition, version, spki, AtomicReference(status), created)
                    destroyExpiredFinalSigner(expired)
                    return expired
                }
                val actual = when (definition.keyClass) {
                    KeyClass.ONLINE_SIGNER_P256, KeyClass.SYNTHETIC_CA_P256 -> token.loadExistingP256(definition.keyId)
                    KeyClass.ONLINE_C2SP_COSIGNER_ED25519 -> token.loadExistingEd25519(definition.keyId)
                    else -> error("invalid static history class")
                }
                if (!MessageDigest.isEqual(actual, spki)) error("static history public key mismatch")
            }
            return TokenKey(definition, version, spki, AtomicReference(status), created)
        } catch (failure: Exception) { refused(KeyBrokerRefusalReason.AUTHENTICATION_FAILED, failure) }
    }

    private fun envelopeStatePath(keyId: String): Path {
        val digest = MessageDigest.getInstance("SHA-256").digest(keyId.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it.toInt() and 0xff) }
        return envelopeStateDir.resolve("$digest.state")
    }

    private fun persistEnvelope(keyId: String, ring: EnvelopeRing): Unit = synchronized(historyFence) {
        requireOpenBroker()
        try {
            Files.createDirectories(envelopeStateDir)
            if (Files.isSymbolicLink(envelopeStateDir)) error("envelope state directory is a link")
            Files.setPosixFilePermissions(envelopeStateDir, setOf(
                PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE,
                PosixFilePermission.OWNER_EXECUTE))
            val target = envelopeStatePath(keyId)
            if (Files.isSymbolicLink(target)) error("envelope state file is a link")
            fun fields(version: EnvelopeVersion?): List<String> = if (version == null) List(5) { "-" } else listOf(
                version.key.versionId, version.tokenObjectId, version.createdAt.toString(),
                version.key.status.get().name, version.usedNonces.sorted().joinToString(","))
            val lines = listOf("BGOW-ENVELOPE-1", keyId, ring.overlap.toMillis().toString()) +
                fields(ring.current) + fields(ring.retired) + listOf(ring.retiredUntil?.toString() ?: "-")
            val bytes = (lines.joinToString("\n") + "\n").toByteArray(Charsets.UTF_8)
            if (bytes.size > 67_108_864) error("envelope nonce state is full")
            val temporary = Files.createTempFile(envelopeStateDir, "state-", ".tmp")
            try {
                Files.setPosixFilePermissions(temporary, setOf(
                    PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE))
                FileChannel.open(temporary, StandardOpenOption.WRITE).use { channel ->
                    val buffer = ByteBuffer.wrap(bytes)
                    while (buffer.hasRemaining()) channel.write(buffer)
                    channel.force(true)
                }
                Files.move(temporary, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
                FileChannel.open(envelopeStateDir, StandardOpenOption.READ).use { it.force(true) }
            } finally { Files.deleteIfExists(temporary) }
        } catch (failure: Exception) { refused(KeyBrokerRefusalReason.AUTHENTICATION_FAILED, failure) }
    }

    private fun loadEnvelope(definition: StaticKeyDefinition, overlap: Duration): EnvelopeRing {
        if (Files.isSymbolicLink(envelopeStateDir)) refused(KeyBrokerRefusalReason.AUTHENTICATION_FAILED)
        val target = envelopeStatePath(definition.keyId)
        if (!Files.exists(target, LinkOption.NOFOLLOW_LINKS)) {
            val ring = EnvelopeRing(definition, overlap, newEnvelopeVersion(definition))
            persistEnvelope(definition.keyId, ring)
            return ring
        }
        try {
            requireSafeStateFile(target, MAX_ENVELOPE_STATE_BYTES)
            val lines = Files.readAllLines(target, Charsets.UTF_8)
            if (lines.size != 14 || lines[0] != "BGOW-ENVELOPE-1" || lines[1] != definition.keyId ||
                lines[2] != overlap.toMillis().toString()) error("envelope state policy mismatch")
            val until = lines[13].takeIf { it != "-" }?.let(Instant::parse)
            // A crash between destroying the superseded object and persisting the ring leaves RETIRED_VALIDATION_ONLY
            // with no object once its overlap is over: that is the destroyed state, not corruption of the current key.
            val overlapOver = until != null && !lifecycleNow().isBefore(until)
            fun objectAbsent(objectId: String): Boolean =
                try { token.requireAbsent(objectId); true } catch (_: SecurityException) { false }
            fun version(offset: Int, allowed: Set<KeyStatus>, absentOk: Boolean = false): EnvelopeVersion? {
                if (lines[offset] == "-") {
                    if ((offset..offset + 4).any { lines[it] != "-" }) error("partial retired envelope state")
                    return null
                }
                val versionId = lines[offset]
                val objectId = lines[offset + 1]
                val suffix = versionId.removePrefix(definition.keyId + ".")
                if (suffix == versionId || !suffix.matches(Regex("[A-Za-z0-9_-]{22}")) ||
                    objectId != "${definition.keyId}#$suffix") error("envelope token version mismatch")
                val createdAt = Instant.parse(lines[offset + 2])
                val status = KeyStatus.valueOf(lines[offset + 3])
                if (status !in allowed) error("envelope key status mismatch")
                val nonces = if (lines[offset + 4].isEmpty()) emptyList() else lines[offset + 4].split(",")
                if (nonces.size != nonces.toSet().size || nonces.any {
                    runCatching { Base64.getDecoder().decode(it).size != 12 }.getOrDefault(true)
                }) error("invalid consumed nonce history")
                if (status == KeyStatus.DESTROYED) {
                    token.destroyIfPresent(objectId)
                } else if (!(absentOk && objectAbsent(objectId))) {
                    token.loadExistingSecret(objectId, definition.keyClass == KeyClass.HMAC_SHA256)
                }
                envelopeVersionIds += versionId
                return EnvelopeVersion(TokenKey(definition, versionId, byteArrayOf(), AtomicReference(status)),
                    objectId, createdAt, nonces.toMutableSet())
            }
            val current = version(3, setOf(KeyStatus.CURRENT, KeyStatus.REVOKED, KeyStatus.DESTROYED))
                ?: error("missing current envelope version")
            val retired = version(8, setOf(KeyStatus.RETIRED_VALIDATION_ONLY, KeyStatus.DESTROYED), overlapOver)
            if ((retired == null) != (until == null)) error("retired decrypt interval mismatch")
            return EnvelopeRing(definition, overlap, current).also {
                it.retired = retired
                it.retiredUntil = until
            }
        } catch (failure: Exception) { refused(KeyBrokerRefusalReason.AUTHENTICATION_FAILED, failure) }
    }

    /** A replacement ring is an AEAD-30 pattern row, or the static MAC-30 row (HMAC-SHA-256, 24 h verify-only overlap). */
    private fun ringSpec(keyId: String): Pair<StaticKeyDefinition, Duration>? {
        catalogue.pattern(keyId)?.takeIf { it.keyClass == KeyClass.ENVELOPE_AEAD_AES256 && it.domains == setOf(domain) }
            ?.let { return StaticKeyDefinition(keyId, it.purpose, it.keyClass, it.serviceOwner, domain) to
                Duration.ofMinutes(it.decryptOverlapMinutes()) }
        return macRow(keyId)?.let { it to Duration.ofHours(MAC30_VERIFY_ONLY_OVERLAP_HOURS) }
    }

    private fun macRow(keyId: String): StaticKeyDefinition? =
        catalogue.static(keyId)?.takeIf { it.keyClass == KeyClass.HMAC_SHA256 && it.domain == domain }

    private fun existingEnvelope(keyId: String): EnvelopeRing? {
        envelopes[keyId]?.let { return it }
        val (definition, overlap) = ringSpec(keyId) ?: return null
        if (!Files.exists(envelopeStatePath(keyId))) return null
        return envelopes.computeIfAbsent(keyId) { loadEnvelope(definition, overlap) }
    }

    /** After a restart mid-run the manager cannot prepare again; the run's keys are loaded from the token. */
    fun resumeRun() {
        if (temporal?.phase().let { it != null && it != TemporalPhase.EMPTY }) provisionStaticCatalogue()
    }

    fun provisionStaticCatalogue() {
        requireOpenBroker()
        require(catalogue.declaresDomain(domain)) { "undeclared token domain" }
        catalogue.staticKeys.filter { it.domain == domain }.forEach { definition ->
            require(definition.keyClass != KeyClass.NATIVE_IOS_DISTRIBUTION)
            require(definition.keyId !in setOf("transport-tls-root-ca", "transport-tls-edge-signer", "syn-openbao-seal"))
            if (definition.keyClass == KeyClass.HMAC_SHA256) {
                // MAC-30: a durable ring (created_at, replacement, 24 h verify-only predecessor), not a bare token label.
                envelopes.computeIfAbsent(definition.keyId) {
                    loadEnvelope(definition, Duration.ofHours(MAC30_VERIFY_ONLY_OVERLAP_HOURS))
                }
                return@forEach
            }
            keys.computeIfAbsent(definition.keyId) {
                when (definition.keyClass) {
                    KeyClass.ONLINE_SIGNER_P256, KeyClass.SYNTHETIC_CA_P256,
                    KeyClass.ONLINE_C2SP_COSIGNER_ED25519 -> loadStatic(definition)
                    else -> materialise(definition)
                }
            }
        }
        if (domain == "trust") {
            val state = temporal
            if (state != null && state.phase() in setOf(TemporalPhase.NEXT, TemporalPhase.CUTOVER,
                    TemporalPhase.FINAL_PENDING, TemporalPhase.SEALED)) {
                var status = KeyStatus.CURRENT
                val nextSpki = try { token.loadExistingP256(nextTrustObjectId) }
                catch (failure: Exception) {
                    if (!state.trustDestructionAuthorized()) refused(KeyBrokerRefusalReason.AUTHENTICATION_FAILED, failure)
                    try { token.requirePublicRetainedWithoutPrivate(nextTrustObjectId) }
                    catch (invalid: Exception) { refused(KeyBrokerRefusalReason.AUTHENTICATION_FAILED, invalid) }
                    status = KeyStatus.DESTROYED
                    state.nextPublicSpki()
                }
                if (!MessageDigest.isEqual(nextSpki, state.nextPublicSpki())) {
                    refused(KeyBrokerRefusalReason.AUTHENTICATION_FAILED)
                }
                if (state.phase() in setOf(TemporalPhase.CUTOVER, TemporalPhase.FINAL_PENDING,
                        TemporalPhase.SEALED)) {
                    val definition = catalogue.static("trust-projection-signer")
                        ?: refused(KeyBrokerRefusalReason.UNKNOWN_KEY)
                    val nextKey = TokenKey(definition,
                        state.nextVersionId() ?: refused(KeyBrokerRefusalReason.AUTHENTICATION_FAILED),
                        nextSpki, tokenObjectId = nextTrustObjectId).also { it.status.set(status) }
                    if (status == KeyStatus.CURRENT &&
                        state.phase() in setOf(TemporalPhase.FINAL_PENDING, TemporalPhase.SEALED) &&
                        state.trustDestructionAuthorized()) {
                        synchronized(nextKey) { destroyExpiredFinalSigner(nextKey) }
                    }
                    keys[definition.keyId] = nextKey
                }
            }
        }
    }

    private fun manager(svid: WorkloadSvid): TemporalRunState {
        requireTemporalIdentity(svid, TemporalCaller.MANAGER)
        return temporal ?: refused(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON)
    }

    override fun prepareProspective(svid: WorkloadSvid, horizon: RunHorizon, lockSha256: String): Boolean {
        val state = manager(svid)
        // The run's profile triple must be the broker's own build/deployment selection; a run of the
        // other profile never opens on this broker (DEC-030: no implicit profile switching).
        if (horizon.profileId != catalogue.selection.profileId ||
            horizon.executionOverlay != catalogue.selection.executionOverlay) {
            refused(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON)
        }
        state.prepareProspective(horizon, lockSha256)
        provisionStaticCatalogue()
        return true
    }

    override fun preparedPublic(svid: WorkloadSvid, keyId: String): PreparedSignerPublic {
        val state = manager(svid)
        if (state.phase() !in setOf(TemporalPhase.PREPARED, TemporalPhase.BOUND) ||
            catalogue.staticKeys.none { it.domain == domain && it.keyId == keyId }) {
            refused(KeyBrokerRefusalReason.WRONG_OPERATION)
        }
        val key = keys[keyId] ?: refused(KeyBrokerRefusalReason.UNKNOWN_KEY)
        if (key.status.get() != KeyStatus.CURRENT || key.publicSpki.isEmpty()) {
            refused(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS)
        }
        return PreparedSignerPublic(key.versionId, key.publicSpki)
    }

    override fun bindBootstrapInputs(svid: WorkloadSvid, inputs: BootstrapInputs): Boolean {
        val state = manager(svid)
        val horizon = state.prospective()
        val binding = BootstrapBinding(horizon, inputs.signerVersionId, inputs.signerSpki,
            inputs.trustRootRowsSha256, inputs.lockSha256, inputs.sequenceZeroDigests)
        if (domain == "trust-bootstrap") {
            val signer = keys["synthetic-run-bootstrap-signer"]
                ?: refused(KeyBrokerRefusalReason.UNKNOWN_KEY)
            if (signer.versionId != binding.signerVersionId ||
                !MessageDigest.isEqual(signer.publicSpki, binding.signerSpki)) {
                refused(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON)
            }
        }
        state.bindBootstrapInputs(binding)
        return true
    }

    override fun signBootstrap(svid: WorkloadSvid, payload: ByteArray): String {
        val state = manager(svid)
        if (domain != "trust-bootstrap" || payload.size > 1_000_000) {
            refused(KeyBrokerRefusalReason.WRONG_OPERATION)
        }
        val signer = keys["synthetic-run-bootstrap-signer"]
            ?: refused(KeyBrokerRefusalReason.UNKNOWN_KEY)
        synchronized(signer) {
            if (keys["synthetic-run-bootstrap-signer"] !== signer || signer.status.get() != KeyStatus.CURRENT) {
                refused(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS)
            }
            state.beginBootstrapSigning()
            val compact = try {
                RunBootstrapJws.sign(payload, state.binding()) { message ->
                    token.signP256("synthetic-run-bootstrap-signer", message)
                }
            } catch (failure: Exception) { refused(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON, failure) }
            state.commitBootstrapJws(compact)
            return compact
        }
    }

    override fun retireBootstrap(svid: WorkloadSvid, compactJws: String): Boolean {
        val state = manager(svid)
        if (domain != "trust-bootstrap") refused(KeyBrokerRefusalReason.WRONG_DOMAIN)
        val signer = keys["synthetic-run-bootstrap-signer"]
            ?: refused(KeyBrokerRefusalReason.UNKNOWN_KEY)
        synchronized(signer) {
            state.beginBootstrapRetirement(compactJws)
            try { token.destroyPrivateRetainingPublic("synthetic-run-bootstrap-signer") }
            catch (failure: Exception) { refused(KeyBrokerRefusalReason.AUTHENTICATION_FAILED, failure) }
            persistStatic(signer, KeyStatus.RETIRED_VALIDATION_ONLY)
            signer.status.set(KeyStatus.RETIRED_VALIDATION_ONLY)
            state.finishBootstrapRetirement()
        }
        return true
    }

    override fun acceptBootstrap(svid: WorkloadSvid, compactJws: String): Boolean {
        val state = manager(svid)
        if (domain == "trusted-time") {
            // Every anchor is signed by this domain's own key, so the bootstrap may list no other key for it.
            val own = keys["trusted-time-signer"] ?: refused(KeyBrokerRefusalReason.UNKNOWN_KEY)
            val listed = try {
                StrictJson.parse(RunBootstrapJws.verify(compactJws, state.binding())).objectValue()
                    .members.getValue("key_history").arrayValue().values.map(JsonValue::objectValue)
                    .single { it.members.getValue("logical_key_id").stringValue() == "trusted-time-signer" }
                    .members.getValue("key_version_id").stringValue()
            } catch (failure: Exception) { refused(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON, failure) }
            if (listed != own.versionId) refused(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON)
        }
        state.acceptSignedBootstrap(compactJws)
        return true
    }

    override fun stageTrustNext(svid: WorkloadSvid): PreparedSignerPublic {
        val state = manager(svid)
        if (domain != "trust") refused(KeyBrokerRefusalReason.WRONG_DOMAIN)
        state.beginNextStaging()
        val spki = try {
            token.requireAbsent(nextTrustObjectId)
            token.provisionP256(nextTrustObjectId)
        } catch (failure: Exception) { refused(KeyBrokerRefusalReason.AUTHENTICATION_FAILED, failure) }
        val version = "trust-projection-signer." + Base64.getUrlEncoder().withoutPadding().encodeToString(
            MessageDigest.getInstance("SHA-256").digest(spki))
        try {
            state.finishNextStaging(version, spki)
        } catch (failure: Throwable) {
            runCatching { token.destroyIfPresent(nextTrustObjectId) }
                .onFailure { runCatching { token.destroyPrivateRetainingPublic(nextTrustObjectId) } }
            throw failure
        }
        return PreparedSignerPublic(version, spki)
    }

    override fun recordInitialProjection(svid: WorkloadSvid, compactJws: String): Boolean {
        val state = manager(svid)
        if (domain != "trust") refused(KeyBrokerRefusalReason.WRONG_DOMAIN)
        val current = keys["trust-projection-signer"] ?: refused(KeyBrokerRefusalReason.UNKNOWN_KEY)
        val next = state.nextVersionId() ?: refused(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON)
        val digest = try {
            TrustProjectionJws.verifyInitial(compactJws, state.binding(), state.acceptedBootstrapJws(),
                current.versionId, current.publicSpki, next, state.nextPublicSpki())
        } catch (failure: Exception) { refused(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON, failure) }
        state.recordInitialProjection(digest, TrustProjectionJws.nextFingerprint(compactJws, next))
        return true
    }

    override fun cutoverTrust(svid: WorkloadSvid, expectedVersionId: String): Boolean {
        val state = manager(svid)
        if (domain != "trust") refused(KeyBrokerRefusalReason.WRONG_DOMAIN)
        val old = keys["trust-projection-signer"] ?: refused(KeyBrokerRefusalReason.UNKNOWN_KEY)
        synchronized(old) {
            state.beginCutover(expectedVersionId)
            val nextSpki = try { token.loadExistingP256(nextTrustObjectId) }
            catch (failure: Exception) { refused(KeyBrokerRefusalReason.AUTHENTICATION_FAILED, failure) }
            if (!MessageDigest.isEqual(nextSpki, state.nextPublicSpki()) ||
                old.status.get() != KeyStatus.CURRENT) refused(KeyBrokerRefusalReason.AUTHENTICATION_FAILED)
            try { token.destroyPrivateRetainingPublic(old.tokenObjectId) }
            catch (failure: Exception) { refused(KeyBrokerRefusalReason.AUTHENTICATION_FAILED, failure) }
            persistStatic(old, KeyStatus.RETIRED_VALIDATION_ONLY)
            old.status.set(KeyStatus.RETIRED_VALIDATION_ONLY)
            val successor = TokenKey(old.definition, expectedVersionId, nextSpki,
                tokenObjectId = nextTrustObjectId)
            state.finishCutover()
            keys[old.definition.keyId] = successor
        }
        return true
    }

    override fun finalSign(svid: WorkloadSvid, keyId: String, keyVersionId: String,
        purpose: String, domain: String, payload: ByteArray): OpaqueSignature =
        signFinalBatch(svid, keyId, keyVersionId, purpose, domain, listOf(payload), null).single()

    override fun finalSignSet(svid: WorkloadSvid, keyId: String, keyVersionId: String,
        purpose: String, domain: String, payloads: List<ByteArray>): List<OpaqueSignature> =
        signFinalBatch(svid, keyId, keyVersionId, purpose, domain, payloads, null)

    override fun finalSignPidSet(svid: WorkloadSvid, keyId: String, keyVersionId: String,
        purpose: String, domain: String, payloads: List<ByteArray>, snapshot: FinalJwsDigestTemplate): List<OpaqueSignature> =
        signFinalBatch(svid, keyId, keyVersionId, purpose, domain, payloads, snapshot)

    override fun requireFinalSignAuthorised(svid: WorkloadSvid, keyId: String, keyVersionId: String,
        purpose: String, domain: String, pidSnapshot: Boolean) {
        finalSigningKey(svid, keyId, keyVersionId, purpose, domain, pidSnapshot)
    }

    private fun finalSigningKey(svid: WorkloadSvid, keyId: String, version: String,
        purpose: String, requestedDomain: String, pidSnapshot: Boolean): TokenKey {
        val key = keys[keyId] ?: refused(KeyBrokerRefusalReason.UNKNOWN_KEY)
        if (domain != requestedDomain || key.definition.domain != domain || keyId != finalSignerForDomain(domain) ||
            key.definition.purpose != purpose || key.versionId != version ||
            (domain == "pid-status") != pidSnapshot || key.status.get() != KeyStatus.CURRENT) {
            refused(KeyBrokerRefusalReason.WRONG_OPERATION)
        }
        if (verifier.verifiedSpiffeId(svid) != authorisedSpiffeId(key.definition)) {
            refused(KeyBrokerRefusalReason.WRONG_IDENTITY)
        }
        val state = temporal ?: refused(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON)
        if (!state.hasSealedTrustReplay()) state.requireFinalOperationAvailable(keyId)
        state.requireFinalSecond()
        return key
    }

    // Only the RPC decoder may transfer its privately owned frame buffers.
    override fun signDecodedFinalSet(svid: WorkloadSvid, keyId: String, version: String, purpose: String,
        domain: String, frames: DecodedFinalSet): List<OpaqueSignature> =
        signFinalBatch(svid, keyId, version, purpose, domain, frames.payloads, frames.snapshot, copyPayloads = false)

    private fun signFinalBatch(
        svid: WorkloadSvid, keyId: String, keyVersionId: String, purpose: String, domain: String,
        payloads: List<ByteArray>, snapshot: FinalJwsDigestTemplate?, copyPayloads: Boolean = true,
    ): List<OpaqueSignature> {
        val key = finalSigningKey(svid, keyId, keyVersionId, purpose, domain, snapshot != null)
        val state = requireNotNull(temporal)
        return synchronized(key) {
            val statusDomain = domain.endsWith("-status")
            val inputs = try {
                boundedFinalPayloads(payloads, domain, copy = copyPayloads)
            } catch (failure: IllegalArgumentException) { refused(KeyBrokerRefusalReason.WRONG_OPERATION, failure) }
            if (!statusDomain && inputs.size != 1 || snapshot != null && !snapshot.validFor(inputs.size)) {
                refused(KeyBrokerRefusalReason.WRONG_OPERATION)
            }
            if (domain == "trust") state.replayFinalTrustProjection(inputs.single())?.let {
                return@synchronized listOf(OpaqueSignature(key.versionId, it, key.publicSpki))
            }
            val snapshotFrames = snapshot?.frames.orEmpty()
            val horizon = state.binding().horizon
            val lists: List<FinalStatusList>
            val predecessor: PidSnapshotLink?
            try {
                lists = if (statusDomain) requireFinalStatusLists(inputs, domain, key.versionId, key.publicSpki,
                    horizon, state.statusCertificateDigest(keyId)) else emptyList()
                predecessor = snapshot?.let {
                    validateFinalPidTemplate(it, lists, key.versionId, horizon).also(state::requireFinalPidSuccessor)
                }
            } catch (failure: Exception) { refused(KeyBrokerRefusalReason.WRONG_OPERATION, failure) }
            // Recheck the key and phase after the batch is buffered and validated.
            if (keys[keyId] !== key || key.status.get() != KeyStatus.CURRENT) {
                refused(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS)
            }
            state.validateAndReserveFinalOperation(keyId, key.versionId, finalBatchDigest(inputs, snapshotFrames),
                if (statusDomain) null else inputs.single())
            fun sign(input: ByteArray): OpaqueSignature {
                state.requireFinalSecond()
                val signature = try { token.signP256(key.tokenObjectId, input) }
                catch (failure: Exception) { refused(KeyBrokerRefusalReason.AUTHENTICATION_FAILED, failure) }
                return OpaqueSignature(key.versionId, signature, key.publicSpki)
            }
            val signed = inputs.map(::sign).toMutableList()
            val signingInputs = inputs.toMutableList()
            if (snapshot != null) {
                val compactDigests = inputs.zip(signed).map { (input, sig) ->
                    compactJwsDigest(input, sig.signature)
                }
                val input = snapshot.signingInput(compactDigests)
                try {
                    require(requireFinalPidSnapshot(input, lists, compactDigests, key.versionId, horizon) == predecessor)
                } catch (failure: Exception) { refused(KeyBrokerRefusalReason.WRONG_OPERATION, failure) }
                signingInputs += input
                signed += sign(input)
            }
            val trustResult = if (domain == "trust") inputs.single() to signed.single().signature else null
            state.sealFinalSet(finalBatchDigest(signingInputs, signed.map(OpaqueSignature::signature)), trustResult)
            signed
        }
    }

    private fun finalBatchDigest(payloads: List<ByteArray>, relatedFrames: List<ByteArray>): String {
        val digest = MessageDigest.getInstance("SHA-256")
        fun updateFrames(frames: List<ByteArray>) {
            digest.update(java.nio.ByteBuffer.allocate(Int.SIZE_BYTES).putInt(frames.size).array())
            frames.forEach {
                digest.update(java.nio.ByteBuffer.allocate(Int.SIZE_BYTES).putInt(it.size).array())
                digest.update(it)
            }
        }
        updateFrames(payloads)
        updateFrames(relatedFrames)
        return java.util.HexFormat.of().formatHex(digest.digest())
    }

    override fun requireTemporalIdentity(svid: WorkloadSvid, caller: TemporalCaller) {
        requireOpenBroker()
        val actual = verifier.verifiedSpiffeId(svid)
        val platform = SpiffeTrustDomain.id("ops-platform")
        val allowed = when (caller) {
            TemporalCaller.MANAGER -> actual == platform
            TemporalCaller.TIME_PRODUCER -> actual == platform || actual == SpiffeTrustDomain.id("svc-trust")
            TemporalCaller.PID_STATUS_PRODUCER -> domain == "pid-status" && actual == SpiffeTrustDomain.id("svc-status")
            TemporalCaller.REFERENCE_PRODUCER -> actual == platform ||
                catalogue.staticKeys.any { it.domain == domain && actual == authorisedSpiffeId(it) }
        }
        if (!allowed) refused(KeyBrokerRefusalReason.WRONG_IDENTITY)
    }

    override fun recordPublishedPidSnapshot(svid: WorkloadSvid, compactJws: String): Boolean {
        requireTemporalIdentity(svid, TemporalCaller.PID_STATUS_PRODUCER)
        val state = temporal ?: refused(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON)
        val key = keys["pid-status-signer"] ?: refused(KeyBrokerRefusalReason.UNKNOWN_KEY)
        return synchronized(key) {
            state.recordPublishedPidSnapshot(compactJws)
            true
        }
    }

    override fun retainSignedReference(svid: WorkloadSvid, compactProof: String): Boolean {
        requireTemporalIdentity(svid, TemporalCaller.REFERENCE_PRODUCER)
        val state = temporal ?: refused(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON)
        state.requireVerifiedRun()
        val reference = try {
            ReferenceProof.verify(compactProof, state.acceptedBootstrapJws(), state.binding(),
                state.nextVersionId(), state.nextVersionId()?.let { state.nextPublicSpki() })
        } catch (failure: Exception) { refused(KeyBrokerRefusalReason.INVALID_REFERENCE, failure) }
        val definition = catalogue.static(reference.logicalKeyId)
            ?: refused(KeyBrokerRefusalReason.UNKNOWN_KEY)
        if (definition.domain != domain) refused(KeyBrokerRefusalReason.WRONG_DOMAIN)
        val caller = verifier.verifiedSpiffeId(svid)
        if (caller != authorisedSpiffeId(definition) && caller != SpiffeTrustDomain.id("ops-platform")) {
            refused(KeyBrokerRefusalReason.WRONG_IDENTITY)
        }
        state.retainReference(reference.keyVersionId, reference.artefactDigest,
            reference.expiry, reference.releaseHistory)
        return true
    }

    /** The signature, not the caller, authenticates time; only the two producers may deliver it. */
    override fun acceptTimeAnchor(svid: WorkloadSvid, compactAnchor: String): Boolean =
        acceptTimeChain(svid, listOf(compactAnchor))

    override fun acceptTimeChain(svid: WorkloadSvid, compactAnchors: List<String>): Boolean {
        val state = temporal ?: refused(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON)
        requireTemporalIdentity(svid, TemporalCaller.TIME_PRODUCER)
        state.acceptTimeChain(compactAnchors)
        return true
    }

    /**
     * The manager's pre-verification route to a sequence-zero object: the run key of this domain signs
     * exactly one validated envelope, before the bootstrap can bind its digest. Hazard removed by
     * construction: the anchor chain, RP registry and PID snapshot no longer wait for a private use that
     * only a verified horizon could authorise.
     */
    override fun signGenesis(svid: WorkloadSvid, artefactId: String, payload: ByteArray): String {
        val state = manager(svid)
        val artefact = GenesisJws.artefact(artefactId)
        val key = keys[artefact.keyId] ?: refused(KeyBrokerRefusalReason.UNKNOWN_KEY)
        if (key.definition.domain != domain) refused(KeyBrokerRefusalReason.WRONG_DOMAIN)
        val horizon = state.prospective()
        synchronized(key) {
            if (keys[artefact.keyId] !== key || key.status.get() != KeyStatus.CURRENT) {
                refused(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS)
            }
            val compact = try {
                GenesisJws.sign(artefact, key.versionId, payload, horizon) { input ->
                    state.beginGenesis(artefact.name)
                    token.signP256(key.tokenObjectId, input)
                }
            } catch (failure: KeyBrokerRefusalException) { throw failure
            } catch (failure: Exception) { refused(KeyBrokerRefusalReason.AUTHENTICATION_FAILED, failure) }
            state.commitGenesis(artefact.name, compact)
            return compact
        }
    }

    /**
     * Op 29, the only pre-run CA door: once per plan subject and only in PREPARED before generated_at, a token-held CA
     * key of this domain signs the one TBSCertificate [RunCertificatePlan] derives from the prospective horizon, its own
     * key state and the subject SPKI; the serial and the RP registry strings are the only free values, so the broker is
     * no signature oracle. The subject key is this token's own object for a root or same-domain leaf, or, for a
     * cross-domain leaf, an on-curve P-256 key no object of this token holds. Ordinary signing (op 1) stays closed.
     */
    override fun signRunCertificate(svid: WorkloadSvid, subjectKeyId: String, subjectSpki: ByteArray,
        tbsCertificate: ByteArray): ByteArray {
        val state = manager(svid)
        val horizon = state.prospective()
        val row = RunCertificatePlan.row(subjectKeyId) ?: refused(KeyBrokerRefusalReason.WRONG_OPERATION)
        if (catalogue.static(row.issuer)?.domain != domain) refused(KeyBrokerRefusalReason.WRONG_DOMAIN)
        val issuer = keys[row.issuer] ?: refused(KeyBrokerRefusalReason.UNKNOWN_KEY)
        if (issuer.definition.keyClass != KeyClass.SYNTHETIC_CA_P256) refused(KeyBrokerRefusalReason.WRONG_OPERATION)
        val spki = subjectSpki.clone()
        val tbs = tbsCertificate.clone()
        val wrongSubjectKey = if (catalogue.static(subjectKeyId)?.domain == domain) {
            keys[subjectKeyId]?.publicSpki?.let { MessageDigest.isEqual(it, spki) } != true
        } else !isUncompressedP256Spki(spki) || keys.values.any { MessageDigest.isEqual(it.publicSpki, spki) }
        if (wrongSubjectKey) refused(KeyBrokerRefusalReason.WRONG_OPERATION)
        val serial = try { RunCertificatePlan.requireIntent(row, horizon, issuer.publicSpki, spki, tbs) }
        catch (failure: Exception) { refused(KeyBrokerRefusalReason.WRONG_OPERATION, failure) }
        synchronized(issuer) {
            if (keys[row.issuer] !== issuer || issuer.status.get() != KeyStatus.CURRENT) {
                refused(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS)
            }
            state.beginCertificate(subjectKeyId, RunCertificatePlan.sha256(spki), serial.toString(16))
            val der = try {
                RunCertificatePlan.certificate(tbs, token.signP256(issuer.tokenObjectId, tbs)).also {
                    (CertificateFactory.getInstance("X.509").generateCertificate(it.inputStream()) as X509Certificate)
                        .verify(KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(issuer.publicSpki)))
                }
            } catch (failure: Exception) { refused(KeyBrokerRefusalReason.AUTHENTICATION_FAILED, failure) }
            state.commitCertificate(subjectKeyId, RunCertificatePlan.sha256(der))
            return der
        }
    }

    override fun canRemoveVerification(svid: WorkloadSvid, keyVersionId: String): Boolean {
        val state = manager(svid)
        val current = keys.values.any { it.versionId == keyVersionId && it.status.get() == KeyStatus.CURRENT }
        if (current && state.phase() != TemporalPhase.SEALED) {
            refused(KeyBrokerRefusalReason.REFERENCE_HORIZON_ACTIVE)
        }
        state.requireReferenceExpired(keyVersionId)
        return true
    }

    override fun sign(svid: WorkloadSvid, keyId: String, purpose: String, domain: String, payload: ByteArray): OpaqueSignature {
        if (keyId == CA_KEY) refused(KeyBrokerRefusalReason.WRONG_OPERATION)
        val key = keys[keyId] ?: refused(KeyBrokerRefusalReason.UNKNOWN_KEY)
        return synchronized(key) {
            val projection = domain == "trust" && keyId == "trust-projection-signer" && temporal != null
            checkKeyAccess(svid, key, purpose, domain)
            if (keys[keyId] !== key) refused(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS)
            val input = payload.copyOf()
            val signature = try {
                when (key.definition.keyClass) {
                    KeyClass.ONLINE_SIGNER_P256, KeyClass.SYNTHETIC_CA_P256 -> {
                        if (projection) {
                            val state = requireNotNull(temporal)
                            if (TrustProjectionJws.isProjectionInput(input)) {
                                state.replayTrustProjection(input)?.let {
                                    return@synchronized OpaqueSignature(it.keyVersionId, it.signature, it.spki)
                                }
                                state.signTrustProjection(input, key.versionId, key.publicSpki) {
                                    token.signP256(key.tokenObjectId, input)
                                }
                            } else if (ReferenceProof.isReferenceInput(input)) {
                                requireOrdinaryKeyUse(key)
                                try {
                                    ReferenceProof.requireSigningInput(
                                        input, key.versionId, state.binding().horizon, "PROJECTION_TRUST",
                                    )
                                } catch (failure: Exception) {
                                    refused(KeyBrokerRefusalReason.WRONG_OPERATION, failure)
                                }
                                token.signP256(key.tokenObjectId, input)
                            } else if (input.contentEquals("BGOW_TRUST_PUBLICATION_KEY_V1".toByteArray(Charsets.US_ASCII))) {
                                requireOrdinaryKeyUse(key)
                                token.signP256(key.tokenObjectId, input)
                            } else {
                                requireOrdinaryKeyUse(key)
                                refused(KeyBrokerRefusalReason.WRONG_OPERATION)
                            }
                        } else {
                            requireOrdinaryKeyUse(key)
                            if (temporal != null && domain == "trusted-time") {
                                try { temporal.validateOrdinaryTimeInput(input, key.versionId) }
                                catch (failure: KeyBrokerRefusalException) { throw failure }
                                catch (failure: Exception) { refused(KeyBrokerRefusalReason.WRONG_OPERATION, failure) }
                            }
                            if (temporal != null && domain.endsWith("-status") && keyId == finalSignerForDomain(domain)) {
                                try {
                                    temporal.signOrdinaryStatus(input, key.versionId) { token.signP256(key.tokenObjectId, input) }
                                } catch (failure: IllegalArgumentException) { refused(KeyBrokerRefusalReason.WRONG_OPERATION, failure) }
                            } else token.signP256(key.tokenObjectId, input)
                        }
                    }
                    KeyClass.ONLINE_C2SP_COSIGNER_ED25519 -> {
                        requireOrdinaryKeyUse(key)
                        token.sign(key.tokenObjectId, input)
                    }
                    else -> refused(KeyBrokerRefusalReason.WRONG_OPERATION)
                }
            } catch (failure: KeyBrokerRefusalException) {
                throw failure
            } catch (failure: Exception) {
                refused(KeyBrokerRefusalReason.AUTHENTICATION_FAILED, failure)
            }
            OpaqueSignature(key.versionId, signature, key.publicSpki)
        }
    }

    /** The normal SPIRE endpoint authenticates its exact workload before this status-gated CA call. */
    internal fun signCaDigestForVerifiedSpire(digest: ByteArray): ByteArray {
        if (domain != "workload-identity" || digest.size != 32) refused(KeyBrokerRefusalReason.WRONG_OPERATION)
        val key = keys[CA_KEY] ?: refused(KeyBrokerRefusalReason.UNKNOWN_KEY)
        return synchronized(key) {
            if (key.definition.purpose != "WORKLOAD_X509_SVID_ISSUANCE" ||
                key.definition.keyClass != KeyClass.SYNTHETIC_CA_P256 ||
                key.status.get() != KeyStatus.CURRENT) refused(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS)
            try { token.signP256Digest(CA_KEY, digest.clone()) }
            catch (failure: Exception) { refused(KeyBrokerRefusalReason.AUTHENTICATION_FAILED, failure) }
        }
    }

    /** The MAC-30 mint: computes with the current key only, from creation to day 23 (then it needs the approved rotation). */
    override fun mac(svid: WorkloadSvid, keyId: String, purpose: String, domain: String, payload: ByteArray): ByteArray {
        val ring = macRing(svid, keyId, purpose, domain)
        synchronized(ring) {
            val now = lifecycleNow()
            val current = ring.current
            if (current.key.status.get() != KeyStatus.CURRENT || now >= current.createdAt.plus(MAX_LIFE)) {
                refused(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS)
            }
            if (now >= current.createdAt.plus(ROTATION_DUE_AFTER)) refused(KeyBrokerRefusalReason.ROTATION_REQUIRED)
            return try { token.hmac(current.tokenObjectId, payload.clone()) }
            catch (failure: Exception) { refused(KeyBrokerRefusalReason.AUTHENTICATION_FAILED, failure) }
        }
    }

    /**
     * The lookup form of [mac]: the current key's tag, then at most one verify-only predecessor's, until the
     * earlier of rotation + 24 h and the predecessor's own 30 days. Everything is refused from the current
     * key's day 30 (a revoked or destroyed current key refuses the predecessor too).
     */
    override fun macLookup(svid: WorkloadSvid, keyId: String, purpose: String, domain: String, payload: ByteArray): List<ByteArray> {
        val ring = macRing(svid, keyId, purpose, domain)
        synchronized(ring) {
            val now = lifecycleNow()
            val current = ring.current
            if (current.key.status.get() != KeyStatus.CURRENT || now >= current.createdAt.plus(MAX_LIFE)) {
                refused(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS)
            }
            var predecessor = ring.retired
            if (predecessor != null && now >= (ring.retiredUntil ?: now)) {
                expireRetired(ring)
                predecessor = null
            }
            return try {
                listOfNotNull(token.hmac(current.tokenObjectId, payload.clone()),
                    predecessor?.let { token.hmac(it.tokenObjectId, payload.clone()) })
            } catch (failure: Exception) { refused(KeyBrokerRefusalReason.AUTHENTICATION_FAILED, failure) }
        }
    }

    /** The authorisation order of [authorised], for the MAC-30 ring; any other key is refused as it always was. */
    private fun macRing(svid: WorkloadSvid, keyId: String, purpose: String, requestedDomain: String): EnvelopeRing {
        if (macRow(keyId) == null) {
            authorised(svid, keyId, purpose, requestedDomain)
            refused(KeyBrokerRefusalReason.WRONG_OPERATION)  // only the MAC-30 row has a MAC key
        }
        val ring = existingEnvelope(keyId) ?: refused(KeyBrokerRefusalReason.UNKNOWN_KEY)
        if (verifier.verifiedSpiffeId(svid) != authorisedSpiffeId(ring.definition)) refused(KeyBrokerRefusalReason.WRONG_IDENTITY)
        if (requestedDomain != domain) refused(KeyBrokerRefusalReason.WRONG_DOMAIN)
        if (purpose != ring.definition.purpose) refused(KeyBrokerRefusalReason.WRONG_PURPOSE)
        if (ring.current.key.status.get() != KeyStatus.CURRENT) refused(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS)
        temporal?.requireOrdinaryPrivateUse(keyId)
        return ring
    }

    override fun requireSignAuthorised(svid: WorkloadSvid, keyId: String, purpose: String, domain: String) {
        val key = if (domain == "trust" && keyId == "trust-projection-signer" && temporal != null) {
            (keys[keyId] ?: refused(KeyBrokerRefusalReason.UNKNOWN_KEY)).also { checkKeyAccess(svid, it, purpose, domain) }
        } else authorised(svid, keyId, purpose, domain)
        if (key.definition.keyClass !in setOf(
                KeyClass.ONLINE_SIGNER_P256,
                KeyClass.SYNTHETIC_CA_P256,
                KeyClass.ONLINE_C2SP_COSIGNER_ED25519,
            )
        ) {
            refused(KeyBrokerRefusalReason.WRONG_OPERATION)
        }
    }

    override fun requireMacAuthorised(svid: WorkloadSvid, keyId: String, purpose: String, domain: String) {
        macRing(svid, keyId, purpose, domain)
    }

    override fun requireMacLookupAuthorised(svid: WorkloadSvid, keyId: String, purpose: String, domain: String) {
        macRing(svid, keyId, purpose, domain)
    }

    override fun requireWrapAuthorised(svid: WorkloadSvid, keyId: String, purpose: String, domain: String) {
        val definition = if (catalogue.pattern(keyId)?.keyClass == KeyClass.ENVELOPE_AEAD_AES256) {
            resolveEnvelope(keyId, purpose, domain)
        } else {
            resolveRecord(keyId, purpose, domain)
        }
        if (verifier.verifiedSpiffeId(svid) != authorisedSpiffeId(definition)) {
            refused(KeyBrokerRefusalReason.WRONG_IDENTITY)
        }
    }

    override fun requireUnwrapAuthorised(svid: WorkloadSvid, keyId: String) {
        val identity = verifier.verifiedSpiffeId(svid)
        val pattern = catalogue.pattern(keyId)
        val existing = keys[keyId]
        val expectedOwner = when {
            pattern != null && (pattern.keyClass == KeyClass.ENVELOPE_AEAD_AES256 ||
                pattern.keyClass == KeyClass.PER_RECORD_AEAD_AES256) -> {
                if (pattern.domains != setOf(domain)) refused(KeyBrokerRefusalReason.WRONG_DOMAIN)
                authorisedSpiffeId(StaticKeyDefinition(keyId, pattern.purpose, pattern.keyClass, pattern.serviceOwner, domain))
            }
            existing != null -> {
                if (existing.definition.keyClass != KeyClass.PER_RECORD_AEAD_AES256 &&
                    existing.definition.keyClass != KeyClass.ENVELOPE_AEAD_AES256) {
                    refused(KeyBrokerRefusalReason.WRONG_OPERATION)
                }
                if (existing.definition.domain != domain) refused(KeyBrokerRefusalReason.WRONG_DOMAIN)
                authorisedSpiffeId(existing.definition)
            }
            lives[keyId] != null -> refused(endedRefusal(lives[keyId]))
            else -> refused(KeyBrokerRefusalReason.UNKNOWN_KEY)
        }
        if (identity != expectedOwner) {
            refused(KeyBrokerRefusalReason.WRONG_IDENTITY)
        }
    }

    override fun requireAgreementPublicAuthorised(svid: WorkloadSvid, keyId: String, purpose: String, domain: String) {
        val definition = resolveAgreement(keyId, purpose, domain)
        if (verifier.verifiedSpiffeId(svid) != authorisedSpiffeId(definition)) {
            refused(KeyBrokerRefusalReason.WRONG_IDENTITY)
        }
    }

    override fun requireDecryptAgreementAuthorised(svid: WorkloadSvid, keyId: String, purpose: String, domain: String) {
        val key = authorised(svid, keyId, purpose, domain)
        if (key.definition.keyClass != KeyClass.EPHEMERAL_P256) {
            refused(KeyBrokerRefusalReason.WRONG_OPERATION)
        }
    }

    override fun requireStatusAuthorised(svid: WorkloadSvid, keyId: String) {
        val identity = verifier.verifiedSpiffeId(svid)
        if (identity == OPS_PLATFORM_MANAGER_SPIFFE_ID) return
        val definition = existingEnvelope(keyId)?.definition
            ?: keys[keyId]?.definition
            ?: catalogue.static(keyId)?.takeIf { it.domain == domain }
            ?: catalogue.pattern(keyId)?.takeIf { domain in it.domains }?.let {
                StaticKeyDefinition(keyId, it.purpose, it.keyClass, it.serviceOwner, domain)
            }
            ?: refused(KeyBrokerRefusalReason.UNKNOWN_KEY)
        if (identity != authorisedSpiffeId(definition)) refused(KeyBrokerRefusalReason.WRONG_IDENTITY)
    }

    override fun wrap(
        svid: WorkloadSvid,
        keyId: String,
        purpose: String,
        domain: String,
        authenticatedData: ByteArray,
        plaintext: InputStream,
        expectedPlaintextSha256: String,
        maximumPlaintextBytes: Long,
    ): OpaqueWrappedObject {
        if (maximumPlaintextBytes !in 1..MAX_OBJECT_BYTES) refused(KeyBrokerRefusalReason.INVALID_PLAINTEXT_SIZE)
        if (catalogue.pattern(keyId)?.keyClass == KeyClass.ENVELOPE_AEAD_AES256) {
            return wrapEnvelope(svid, keyId, purpose, domain, authenticatedData,
                plaintext, expectedPlaintextSha256, maximumPlaintextBytes)
        }
        val definition = resolveRecord(keyId, purpose, domain)
        if (verifier.verifiedSpiffeId(svid) != authorisedSpiffeId(definition)) refused(KeyBrokerRefusalReason.WRONG_IDENTITY)
        temporal?.requireOrdinaryPrivateUse(keyId)
        if (lives.containsKey(keyId) || keys.containsKey(keyId)) refused(KeyBrokerRefusalReason.KEY_REUSE)
        val bytes = ByteArrayOutputStream()
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(8192)
        while (true) {
            val count = plaintext.read(buffer)
            if (count < 0) break
            if (count == 0) continue
            if (bytes.size().toLong() + count > maximumPlaintextBytes) refused(KeyBrokerRefusalReason.INVALID_PLAINTEXT_SIZE)
            digest.update(buffer, 0, count)
            bytes.write(buffer, 0, count)
        }
        val actual = digest.digest().joinToString("") { "%02x".format(it.toInt() and 0xff) }
        if (actual != expectedPlaintextSha256) refused(KeyBrokerRefusalReason.PLAINTEXT_DIGEST_MISMATCH)
        val key = instantiate(definition)
        val nonce = ByteArray(12).also(random::nextBytes)
        return try {
            val ciphertext = token.encrypt(keyId, nonce, recordAad(authenticatedData, keyId, key.versionId), bytes.toByteArray())
            // The object key itself is non-extractable. No DEK is exported or wrapped.
            OpaqueWrappedObject(keyId, key.versionId, nonce, ciphertext, byteArrayOf(), byteArrayOf())
        } catch (failure: Exception) {
            endLife(lives.getValue(keyId), KeyLifeEnd.DESTROYED)
            refused(KeyBrokerRefusalReason.AUTHENTICATION_FAILED, failure)
        }
    }

    override fun unwrap(
        svid: WorkloadSvid,
        wrapped: OpaqueWrappedObject,
        purpose: String,
        domain: String,
        authenticatedData: ByteArray,
        maximumPlaintextBytes: Long,
    ): ByteArray {
        if (maximumPlaintextBytes !in 1..MAX_OBJECT_BYTES) refused(KeyBrokerRefusalReason.INVALID_PLAINTEXT_SIZE)
        if (catalogue.pattern(wrapped.logicalKeyId)?.keyClass == KeyClass.ENVELOPE_AEAD_AES256) {
            return unwrapEnvelope(svid, wrapped, purpose, domain, authenticatedData, maximumPlaintextBytes)
        }
        val key = authorised(svid, wrapped.logicalKeyId, purpose, domain)
        if (key.definition.keyClass != KeyClass.PER_RECORD_AEAD_AES256) refused(KeyBrokerRefusalReason.WRONG_OPERATION)
        if (key.versionId != wrapped.keyVersionId || wrapped.objectNonce.size != 12 ||
            wrapped.ciphertext.size < 16 || wrapped.ciphertext.size.toLong() > maximumPlaintextBytes + 16 ||
            wrapped.wrappingNonce.isNotEmpty() || wrapped.wrappedDek.isNotEmpty()
        ) refused(KeyBrokerRefusalReason.MALFORMED_WRAPPED_KEY)
        return try {
            token.decrypt(
                wrapped.logicalKeyId, wrapped.objectNonce,
                recordAad(authenticatedData, wrapped.logicalKeyId, key.versionId), wrapped.ciphertext,
            ).also { if (it.size.toLong() > maximumPlaintextBytes) refused(KeyBrokerRefusalReason.INVALID_PLAINTEXT_SIZE) }
        } catch (failure: KeyBrokerRefusalException) {
            throw failure
        } catch (failure: Exception) {
            refused(KeyBrokerRefusalReason.AUTHENTICATION_FAILED, failure)
        }
    }

    private fun wrapEnvelope(
        svid: WorkloadSvid, keyId: String, purpose: String, requestedDomain: String,
        authenticatedData: ByteArray, plaintext: InputStream, expectedPlaintextSha256: String,
        maximumPlaintextBytes: Long,
    ): OpaqueWrappedObject {
        val definition = resolveEnvelope(keyId, purpose, requestedDomain)
        if (verifier.verifiedSpiffeId(svid) != authorisedSpiffeId(definition)) refused(KeyBrokerRefusalReason.WRONG_IDENTITY)
        temporal?.requireOrdinaryPrivateUse(keyId)
        val bytes = ByteArrayOutputStream()
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(8192)
        while (true) {
            val count = plaintext.read(buffer)
            if (count < 0) break
            if (count == 0) continue
            if (bytes.size().toLong() + count > maximumPlaintextBytes) refused(KeyBrokerRefusalReason.INVALID_PLAINTEXT_SIZE)
            digest.update(buffer, 0, count)
            bytes.write(buffer, 0, count)
        }
        val actual = digest.digest().joinToString("") { "%02x".format(it.toInt() and 0xff) }
        if (actual != expectedPlaintextSha256) refused(KeyBrokerRefusalReason.PLAINTEXT_DIGEST_MISMATCH)
        val ring = envelopes.computeIfAbsent(keyId) {
            val pattern = catalogue.pattern(keyId) ?: refused(KeyBrokerRefusalReason.UNKNOWN_KEY)
            loadEnvelope(definition, Duration.ofMinutes(pattern.decryptOverlapMinutes()))
        }
        synchronized(ring) {
            val version = ring.current
            val now = lifecycleNow()
            if (version.key.status.get() != KeyStatus.CURRENT || now >= version.createdAt.plus(MAX_LIFE)) {
                refused(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS)
            }
            if (now >= version.createdAt.plus(ROTATION_DUE_AFTER)) refused(KeyBrokerRefusalReason.ROTATION_REQUIRED)
            val nonce = ByteArray(12).also(random::nextBytes)
            val marker = Base64.getEncoder().encodeToString(nonce)
            if (!version.usedNonces.add(marker)) refused(KeyBrokerRefusalReason.NONCE_REUSE)
            persistEnvelope(keyId, ring)  // Burn the nonce before any token encryption can occur.
            return try {
                val ciphertext = token.encrypt(version.tokenObjectId, nonce,
                    recordAad(authenticatedData, keyId, version.key.versionId), bytes.toByteArray())
                OpaqueWrappedObject(keyId, version.key.versionId, nonce, ciphertext, byteArrayOf(), byteArrayOf())
            } catch (failure: Exception) {
                refused(KeyBrokerRefusalReason.AUTHENTICATION_FAILED, failure)
            }
        }
    }

    private fun unwrapEnvelope(
        svid: WorkloadSvid, wrapped: OpaqueWrappedObject, purpose: String, requestedDomain: String,
        authenticatedData: ByteArray, maximumPlaintextBytes: Long,
    ): ByteArray {
        val keyId = wrapped.logicalKeyId
        val definition = resolveEnvelope(keyId, purpose, requestedDomain)
        if (verifier.verifiedSpiffeId(svid) != authorisedSpiffeId(definition)) refused(KeyBrokerRefusalReason.WRONG_IDENTITY)
        temporal?.requireOrdinaryPrivateUse(keyId)
        val ring = existingEnvelope(keyId) ?: refused(KeyBrokerRefusalReason.UNKNOWN_KEY)
        synchronized(ring) {
            if (ring.current.key.status.get() != KeyStatus.CURRENT) {
                refused(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS)
            }
            val now = lifecycleNow()
            val current = ring.current
            val version = when (wrapped.keyVersionId) {
                current.key.versionId -> {
                    if (current.key.status.get() != KeyStatus.CURRENT || now >= current.createdAt.plus(MAX_LIFE)) {
                        refused(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS)
                    }
                    current
                }
                ring.retired?.key?.versionId -> {
                    val old = ring.retired ?: refused(KeyBrokerRefusalReason.DECRYPT_OVERLAP_EXPIRED)
                    if (now >= (ring.retiredUntil ?: now)) {
                        expireRetired(ring)
                        refused(KeyBrokerRefusalReason.DECRYPT_OVERLAP_EXPIRED)
                    }
                    old
                }
                // A superseded version this process knew keeps DECRYPT_OVERLAP_EXPIRED once its key is destroyed.
                else -> refused(if (wrapped.keyVersionId in envelopeVersionIds) KeyBrokerRefusalReason.DECRYPT_OVERLAP_EXPIRED
                    else KeyBrokerRefusalReason.UNKNOWN_KEY)
            }
            if (wrapped.objectNonce.size != 12 || wrapped.ciphertext.size < 16 ||
                wrapped.ciphertext.size.toLong() > maximumPlaintextBytes + 16 ||
                wrapped.wrappingNonce.isNotEmpty() || wrapped.wrappedDek.isNotEmpty()) {
                refused(KeyBrokerRefusalReason.MALFORMED_WRAPPED_KEY)
            }
            return try {
                token.decrypt(version.tokenObjectId, wrapped.objectNonce,
                    recordAad(authenticatedData, keyId, version.key.versionId), wrapped.ciphertext)
                    .also { if (it.size.toLong() > maximumPlaintextBytes) refused(KeyBrokerRefusalReason.INVALID_PLAINTEXT_SIZE) }
            } catch (failure: KeyBrokerRefusalException) {
                throw failure
            } catch (failure: Exception) {
                refused(KeyBrokerRefusalReason.AUTHENTICATION_FAILED, failure)
            }
        }
    }

    private fun resolveEnvelope(keyId: String, purpose: String, requestedDomain: String): StaticKeyDefinition {
        val pattern = catalogue.pattern(keyId) ?: refused(KeyBrokerRefusalReason.UNKNOWN_KEY)
        if (pattern.keyClass != KeyClass.ENVELOPE_AEAD_AES256) refused(KeyBrokerRefusalReason.WRONG_OPERATION)
        if (pattern.domains != setOf(domain) || requestedDomain != domain) refused(KeyBrokerRefusalReason.WRONG_DOMAIN)
        if (purpose != pattern.purpose) refused(KeyBrokerRefusalReason.WRONG_PURPOSE)
        return StaticKeyDefinition(keyId, purpose, pattern.keyClass, pattern.serviceOwner, domain)
    }

    private fun resolveMac(row: StaticKeyDefinition, purpose: String, requestedDomain: String): StaticKeyDefinition {
        if (requestedDomain != domain) refused(KeyBrokerRefusalReason.WRONG_DOMAIN)
        if (purpose != row.purpose) refused(KeyBrokerRefusalReason.WRONG_PURPOSE)
        return row
    }

    private fun newEnvelopeVersion(definition: StaticKeyDefinition): EnvelopeVersion {
        val suffix = ByteArray(16).also(random::nextBytes).let {
            Base64.getUrlEncoder().withoutPadding().encodeToString(it)
        }
        val versionId = "${definition.keyId}.$suffix"
        if (!envelopeVersionIds.add(versionId)) refused(KeyBrokerRefusalReason.KEY_REUSE)
        val tokenObjectId = "${definition.keyId}#${suffix}"
        try { token.provisionSecret(tokenObjectId, definition.keyClass == KeyClass.HMAC_SHA256) }
        catch (failure: Exception) { refused(KeyBrokerRefusalReason.AUTHENTICATION_FAILED, failure) }
        return EnvelopeVersion(TokenKey(definition, versionId, byteArrayOf()), tokenObjectId, lifecycleNow())
    }

    private fun expireRetired(ring: EnvelopeRing) {
        val retired = ring.retired ?: return
        try { token.destroyIfPresent(retired.tokenObjectId) }
        catch (failure: Exception) { refused(KeyBrokerRefusalReason.AUTHENTICATION_FAILED, failure) }
        retired.key.status.set(KeyStatus.DESTROYED)
        ring.retired = null
        ring.retiredUntil = null
        persistEnvelope(ring.definition.keyId, ring)
    }

    override fun agreementPublic(
        svid: WorkloadSvid, keyId: String, purpose: String, domain: String,
        expectedPartyV: ByteArray, advertisedEnc: Set<String>,
    ): OpaqueAgreementPublic {
        if (expectedPartyV.size !in 1..1024 || advertisedEnc.isEmpty() ||
            !advertisedEnc.all { it in setOf("A128GCM", "A256GCM") }) {
            refused(KeyBrokerRefusalReason.INVALID_AGREEMENT)
        }
        val definition = resolveAgreement(keyId, purpose, domain)
        if (verifier.verifiedSpiffeId(svid) != authorisedSpiffeId(definition)) refused(KeyBrokerRefusalReason.WRONG_IDENTITY)
        temporal?.requireOrdinaryPrivateUse(keyId)
        val key = instantiate(definition) { created ->
            agreements[keyId] = AgreementLease(expectedPartyV, advertisedEnc.toSet(), created)
        }
        val (x, y) = JoseAgreementEnvelope.publicCoordinates(key.publicSpki)
        return OpaqueAgreementPublic(key.versionId, x, y)
    }

    override fun decryptAgreement(
        svid: WorkloadSvid, keyId: String, purpose: String, domain: String, compactJwe: ByteArray,
    ): ByteArray {
        val key = authorised(svid, keyId, purpose, domain)
        if (key.definition.keyClass != KeyClass.EPHEMERAL_P256) refused(KeyBrokerRefusalReason.WRONG_OPERATION)
        val lease = agreements[keyId] ?: refused(KeyBrokerRefusalReason.INVALID_AGREEMENT)
        synchronized(lease) {
            val envelope = try {
                JoseAgreementEnvelope.parse(compactJwe, keyId, lease.partyV, lease.advertisedEnc)
            } catch (failure: Exception) { refused(KeyBrokerRefusalReason.INVALID_AGREEMENT, failure) }
            lease.bind(envelope.ciphertextDigestHex)
            return try {
                token.decryptEcdhEs(keyId, envelope.peerSpki, envelope.enc, envelope.apu,
                    envelope.apv, envelope.iv, envelope.aad, envelope.ciphertextAndTag)
            } catch (failure: Exception) { refused(KeyBrokerRefusalReason.AUTHENTICATION_FAILED, failure) }
        }
    }

    override fun finishAgreement(
        svid: WorkloadSvid, keyId: String, purpose: String, domain: String, ciphertextDigestHex: String,
    ): Boolean {
        val key = authorised(svid, keyId, purpose, domain)
        if (key.definition.keyClass != KeyClass.EPHEMERAL_P256) refused(KeyBrokerRefusalReason.WRONG_OPERATION)
        val lease = agreements[keyId] ?: refused(KeyBrokerRefusalReason.INVALID_AGREEMENT)
        synchronized(lease) {
            if (lease.digest.get() != ciphertextDigestHex || !ciphertextDigestHex.matches(Regex("[0-9a-f]{64}"))) {
                refused(KeyBrokerRefusalReason.CIPHERTEXT_ALREADY_BOUND)
            }
            synchronized(key) {
                if (key.status.get() != KeyStatus.CURRENT) return false
                return endLife(lives.getValue(keyId), KeyLifeEnd.DESTROYED)
            }
        }
    }

    override fun destroyForCryptoErasure(svid: WorkloadSvid, keyId: String, purpose: String, domain: String): Boolean {
        val existing = keys[keyId]
        if (existing != null) {
            val key = authorised(svid, keyId, purpose, domain)
            if (key.definition.keyClass != KeyClass.PER_RECORD_AEAD_AES256) refused(KeyBrokerRefusalReason.WRONG_OPERATION)
            synchronized(key) {
                if (key.status.get() != KeyStatus.CURRENT) refused(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS)
                if (!endLife(lives.getValue(keyId), KeyLifeEnd.DESTROYED)) refused(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS)
                return true
            }
        }
        val pendingLife = lives[keyId]?.takeIf { it.end == null && it.keyClass == KeyClass.PER_RECORD_AEAD_AES256 }
        if (pendingLife != null) {
            val definition = resolveRecord(keyId, purpose, domain)
            if (verifier.verifiedSpiffeId(svid) != authorisedSpiffeId(definition)) {
                refused(KeyBrokerRefusalReason.WRONG_IDENTITY)
            }
            temporal?.requireOrdinaryPrivateUse(keyId)
            val liveKey = synchronized(lifeLock) {
                if (endedIfDue(keyId) != null) refused(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS)
                val live = keys[keyId]
                if (live == null) {
                    if (!endLife(pendingLife, KeyLifeEnd.DESTROYED)) refused(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS)
                    return true
                }
                live
            }
            synchronized(liveKey) {
                if (endedIfDue(keyId) != null || liveKey.status.get() != KeyStatus.CURRENT) {
                    refused(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS)
                }
                if (!endLife(pendingLife, KeyLifeEnd.DESTROYED)) refused(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS)
                return true
            }
        }
        authorised(svid, keyId, purpose, domain)
        refused(KeyBrokerRefusalReason.UNKNOWN_KEY)
    }

    override fun rotateEnvelope(
        svid: WorkloadSvid, keyId: String, purpose: String, domain: String,
        approvals: Set<Approval>,
    ): String {
        val definition = macRow(keyId)?.let { resolveMac(it, purpose, domain) } ?: resolveEnvelope(keyId, purpose, domain)
        if (verifier.verifiedSpiffeId(svid) != authorisedSpiffeId(definition)) refused(KeyBrokerRefusalReason.WRONG_IDENTITY)
        temporal?.requireOrdinaryPrivateUse(keyId)
        val ring = existingEnvelope(keyId) ?: refused(KeyBrokerRefusalReason.UNKNOWN_KEY)
        synchronized(ring) {
            val current = ring.current
            if (!distinctApprovals(approvals, "MAKER", "CHECKER", "ROTATE_ENVELOPE", domain, keyId, current.key.versionId, consume = false)) {
                refused(KeyBrokerRefusalReason.MISSING_DISTINCT_APPROVAL)
            }
            val now = lifecycleNow()
            if (current.key.status.get() != KeyStatus.CURRENT || now >= current.createdAt.plus(MAX_LIFE)) {
                refused(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS)
            }
            if (now < current.createdAt.plus(ROTATION_DUE_AFTER)) refused(KeyBrokerRefusalReason.ROTATION_NOT_DUE)
            if (ring.retired != null && now < (ring.retiredUntil ?: now)) {
                // A second version may not become decryptable while the last one still is.
                refused(KeyBrokerRefusalReason.ROTATION_NOT_DUE)
            }
            if (!distinctApprovals(approvals, "MAKER", "CHECKER", "ROTATE_ENVELOPE", domain, keyId, current.key.versionId, consume = true)) {
                refused(KeyBrokerRefusalReason.MISSING_DISTINCT_APPROVAL)
            }
            if (ring.retired != null) {
                expireRetired(ring)
            }
            val next = newEnvelopeVersion(definition)
            current.key.status.set(KeyStatus.RETIRED_VALIDATION_ONLY)
            ring.retired = current
            ring.retiredUntil = minOf(now.plus(ring.overlap), current.createdAt.plus(MAX_LIFE))
            ring.current = next
            persistEnvelope(keyId, ring)
            return next.key.versionId
        }
    }

    @Synchronized override fun revoke(svid: WorkloadSvid, keyId: String, domain: String, approvals: Set<Approval>): Boolean {
        requireOpenBroker()
        existingEnvelope(keyId)?.let { ring ->
            synchronized(ring) {
                if (ring.current.key.status.get() != KeyStatus.CURRENT) return false
                if (!identityMatches(svid, domain, ring.definition) ||
                    !distinctApprovals(approvals, "MAKER", "CHECKER", "REVOKE", domain, keyId, ring.current.key.versionId)) return false
                val changed = ring.current.key.status.compareAndSet(KeyStatus.CURRENT, KeyStatus.REVOKED)
                if (changed) persistEnvelope(keyId, ring)
                return changed
            }
        }
        val key = keys[keyId] ?: return false
        synchronized(key) {
            if (key.createdAt == null) endedIfDue(keyId)
            if (key.status.get() != KeyStatus.CURRENT) return false
            if (!identityMatches(svid, domain, key.definition) ||
                !distinctApprovals(approvals, "MAKER", "CHECKER", "REVOKE", domain, keyId, key.versionId)) return false
            if (key.tokenObjectId == nextTrustObjectId) {
                temporal?.abort()
                key.status.set(KeyStatus.REVOKED)
                return true
            }
            if (key.createdAt != null) {
                persistStatic(key, KeyStatus.REVOKED)
                key.status.set(KeyStatus.REVOKED)
                return true
            }
            return synchronized(lifeLock) {
                if (lives[keyId]?.end != null) return@synchronized false
                key.status.compareAndSet(KeyStatus.CURRENT, KeyStatus.REVOKED)
            }
        }
    }

    override fun destroy(svid: WorkloadSvid, keyId: String, domain: String, approvals: Set<Approval>): Boolean {
        requireOpenBroker()
        existingEnvelope(keyId)?.let { ring ->
            synchronized(ring) {
                if (ring.current.key.status.get() == KeyStatus.DESTROYED) return false
                if (!identityMatches(svid, domain, ring.definition) ||
                    !distinctApprovals(approvals, "KEY_CUSTODIAN", "CHECKER", "DESTROY", domain, keyId, ring.current.key.versionId)) return false
                val retiredObjectId = ring.retired?.tokenObjectId
                try {
                    token.destroyIfPresent(ring.current.tokenObjectId)
                    retiredObjectId?.let { token.destroyIfPresent(it) }
                } catch (failure: Exception) { refused(KeyBrokerRefusalReason.AUTHENTICATION_FAILED, failure) }
                ring.current.key.status.set(KeyStatus.DESTROYED)
                ring.retired?.key?.status?.set(KeyStatus.DESTROYED)
                ring.retired = null
                ring.retiredUntil = null
                persistEnvelope(keyId, ring)
                return true
            }
        }
        val key = keys[keyId] ?: return false
        synchronized(key) {
            if (key.createdAt == null) endedIfDue(keyId)
            if (key.status.get() == KeyStatus.DESTROYED) return false
            if (!identityMatches(svid, domain, key.definition) ||
                !distinctApprovals(approvals, "KEY_CUSTODIAN", "CHECKER", "DESTROY", domain, keyId, key.versionId)) return false
            if (hasFinalRetention(key)) {
                if (!destroyExpiredFinalSigner(key)) refused(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS)
                return true
            }
            if (key.tokenObjectId == nextTrustObjectId) {
                try { token.destroyPrivateRetainingPublic(nextTrustObjectId) }
                catch (failure: Exception) { refused(KeyBrokerRefusalReason.AUTHENTICATION_FAILED, failure) }
                if (temporal != null && temporal.phase() != TemporalPhase.ABORTED) {
                    temporal.abort()
                }
                key.status.set(KeyStatus.DESTROYED)
                return true
            }
            if (key.createdAt != null) {
                // The CA endpoint receives only a digest, not a certificate or
                // its verified notAfter. Role approvals cannot prove that the
                // last issued certificate has expired. Retain this private CA
                // object until an authenticated reference horizon is supplied.
                if (key.definition.keyClass == KeyClass.SYNTHETIC_CA_P256) {
                    refused(KeyBrokerRefusalReason.UNPROVEN_VERIFICATION_HORIZON)
                }
                // Retain the public verification object and its history. A missing
                // record can never mint a replacement for this logical key.
                try { token.destroyPrivateRetainingPublic(keyId) }
                catch (failure: Exception) { refused(KeyBrokerRefusalReason.AUTHENTICATION_FAILED, failure) }
                persistStatic(key, KeyStatus.DESTROYED)
                key.status.set(KeyStatus.DESTROYED)
            } else {
                return endLife(lives[keyId] ?: refused(KeyBrokerRefusalReason.UNKNOWN_KEY), KeyLifeEnd.DESTROYED)
            }
            return true
        }
    }

    private fun hasFinalRetention(key: TokenKey): Boolean =
        temporal != null && key.definition.keyId == finalSignerForDomain(domain) &&
            (domain != "trust" || key.tokenObjectId == nextTrustObjectId &&
                temporal.phase() in setOf(TemporalPhase.SEALED, TemporalPhase.FINAL_PENDING))

    /** Caller holds the key monitor. The durable decision authorizes interrupted erasure recovery. */
    private fun destroyExpiredFinalSigner(key: TokenKey): Boolean {
        if (key.status.get() == KeyStatus.DESTROYED || temporal?.authorizeExpiredFinalSignerDestruction() != true) return false
        try { token.destroyPrivateRetainingPublic(key.tokenObjectId) }
        catch (failure: Exception) { refused(KeyBrokerRefusalReason.AUTHENTICATION_FAILED, failure) }
        if (key.createdAt != null) persistStatic(key, KeyStatus.DESTROYED)
        key.status.set(KeyStatus.DESTROYED)
        return true
    }

    override fun status(keyId: String): KeyStatus? {
        endedIfDue(keyId)
        return existingEnvelope(keyId)?.current?.key?.status?.get()
            ?: keys[keyId]?.status?.get()
            ?: KeyStatus.DESTROYED.takeIf { lives[keyId]?.end != null }
    }

    private fun authorised(svid: WorkloadSvid, keyId: String, purpose: String, requestedDomain: String): TokenKey {
        val key = keys[keyId] ?: refused(endedRefusal(lives[keyId]))
        checkKeyAccess(svid, key, purpose, requestedDomain)
        requireOrdinaryKeyUse(key)
        return key
    }

    private fun checkKeyAccess(svid: WorkloadSvid, key: TokenKey, purpose: String, requestedDomain: String) {
        if (verifier.verifiedSpiffeId(svid) != authorisedSpiffeId(key.definition)) refused(KeyBrokerRefusalReason.WRONG_IDENTITY)
        if (requestedDomain != domain || key.definition.domain != domain) refused(KeyBrokerRefusalReason.WRONG_DOMAIN)
        if (purpose != key.definition.purpose) refused(KeyBrokerRefusalReason.WRONG_PURPOSE)
        if (key.status.get() != KeyStatus.CURRENT) refused(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS)
    }

    private fun requireOrdinaryKeyUse(key: TokenKey) {
        val keyId = key.definition.keyId
        temporal?.requireOrdinaryPrivateUse(keyId)
        endedIfDue(keyId)?.let { refused(endedRefusal(it)) }
    }

    private fun identityMatches(svid: WorkloadSvid, requestedDomain: String, definition: StaticKeyDefinition): Boolean =
        requestedDomain == domain && definition.domain == domain &&
            runCatching { verifier.verifiedSpiffeId(svid) }.getOrNull() == authorisedSpiffeId(definition)

    private fun resolveRecord(keyId: String, purpose: String, requestedDomain: String): StaticKeyDefinition {
        val pattern = catalogue.pattern(keyId) ?: refused(KeyBrokerRefusalReason.UNKNOWN_KEY)
        if (pattern.keyClass != KeyClass.PER_RECORD_AEAD_AES256) refused(KeyBrokerRefusalReason.WRONG_OPERATION)
        if (pattern.domains != setOf(domain) || requestedDomain != domain) refused(KeyBrokerRefusalReason.WRONG_DOMAIN)
        if (purpose != pattern.purpose) refused(KeyBrokerRefusalReason.WRONG_PURPOSE)
        return StaticKeyDefinition(keyId, purpose, pattern.keyClass, pattern.serviceOwner, domain)
    }

    private fun resolveAgreement(keyId: String, purpose: String, requestedDomain: String): StaticKeyDefinition {
        val pattern = catalogue.pattern(keyId) ?: refused(KeyBrokerRefusalReason.UNKNOWN_KEY)
        if (pattern.keyClass != KeyClass.EPHEMERAL_P256) refused(KeyBrokerRefusalReason.WRONG_OPERATION)
        if (pattern.domains != setOf(domain) || requestedDomain != this.domain) refused(KeyBrokerRefusalReason.WRONG_DOMAIN)
        if (purpose != pattern.purpose) refused(KeyBrokerRefusalReason.WRONG_PURPOSE)
        return StaticKeyDefinition(keyId, purpose, pattern.keyClass, pattern.serviceOwner, domain)
    }

    private fun materialise(definition: StaticKeyDefinition): TokenKey {
        val spki = when (definition.keyClass) {
            KeyClass.SYNTHETIC_CA_P256, KeyClass.ONLINE_SIGNER_P256, KeyClass.EPHEMERAL_P256 -> token.provisionP256(definition.keyId)
            KeyClass.ONLINE_C2SP_COSIGNER_ED25519 -> token.provision(definition.keyId)
            KeyClass.HMAC_SHA256 -> { token.provisionSecret(definition.keyId, true); byteArrayOf() }
            KeyClass.ENVELOPE_AEAD_AES256, KeyClass.PER_RECORD_AEAD_AES256 -> {
                token.provisionSecret(definition.keyId, false); byteArrayOf()
            }
            KeyClass.NATIVE_IOS_DISTRIBUTION -> error("native iOS key cannot enter SoftHSM")
        }
        val discriminator = if (spki.isNotEmpty()) MessageDigest.getInstance("SHA-256").digest(spki)
        else ByteArray(16).also(random::nextBytes)
        return TokenKey(definition, "${definition.keyId}.${Base64.getUrlEncoder().withoutPadding().encodeToString(discriminator)}", spki)
    }

    private fun recordAad(aad: ByteArray, keyId: String, versionId: String): ByteArray =
        aad.clone() + 0.toByte() + keyId.toByteArray(Charsets.UTF_8) + 0.toByte() + versionId.toByteArray(Charsets.UTF_8)

    private fun distinctApprovals(
        approvals: Set<Approval>,
        first: String,
        second: String,
        action: String,
        domain: String,
        keyId: String,
        keyVersionId: String,
        consume: Boolean = true,
    ): Boolean = hasDistinctFourEyesApprovals(
        approvals = approvals,
        first = first,
        second = second,
        action = action,
        domain = domain,
        keyId = keyId,
        runId = approvalRunId,
        keyVersionId = keyVersionId,
        operatorApprovalKeys = operatorApprovalKeys,
        now = clock(),
        replayTracker = approvalReplayTracker,
        consume = consume,
        operatorApprovalRoles = operatorApprovalRoles,
    )

    @Synchronized override fun close() {
        if (closed) return
        stopReaper.countDown()
        temporal?.close()
        reaper.join()
        synchronized(historyFence) { closed = true }
        try { token.close() } finally { releaseVolume() }
    }

    @Synchronized private fun releaseVolume() {
        if (!volumeChannel.isOpen) return
        try {
            volumeLock.release()
        } finally {
            try { volumeChannel.close() } finally { ownedVolumes.remove(volumeLockPath) }
        }
    }

    private companion object {
        val ownedVolumes: MutableSet<Path> = ConcurrentHashMap.newKeySet()
        const val MAX_OBJECT_BYTES = 16L * 1024 * 1024
        const val MAX_ENVELOPE_STATE_BYTES = 67_108_864L
        const val REAP_INTERVAL_MILLIS = 250L
        /** AEAD-30 and MAC-30 (ops-keys.md): maximum life 30 days, successor at seven days remaining. */
        val MAX_LIFE: Duration = Duration.ofDays(30)
        val ROTATION_DUE_AFTER: Duration = Duration.ofDays(23)
    }
}

internal const val MAX_APPROVAL_TTL_SECONDS = 3600L
private const val MAX_CONSUMED_APPROVAL_JTIS = 16_384

internal class ApprovalReplayTracker(
    private val maxEntries: Int = MAX_CONSUMED_APPROVAL_JTIS,
) {
    private val consumed = HashMap<String, Long>()

    @Synchronized
    fun canConsumePair(
        firstKey: String,
        secondKey: String,
        nowEpochSecond: Long,
    ): Boolean {
        evictExpired(nowEpochSecond)
        if (firstKey == secondKey) return false
        if (consumed.containsKey(firstKey) || consumed.containsKey(secondKey)) return false
        if (consumed.size + 2 > maxEntries) return false
        return true
    }

    @Synchronized
    fun tryConsumePair(
        firstKey: String,
        firstExp: Long,
        secondKey: String,
        secondExp: Long,
        nowEpochSecond: Long,
    ): Boolean {
        evictExpired(nowEpochSecond)
        if (firstKey == secondKey) return false
        if (consumed.containsKey(firstKey) || consumed.containsKey(secondKey)) return false
        if (consumed.size + 2 > maxEntries) return false
        consumed[firstKey] = firstExp
        consumed[secondKey] = secondExp
        return true
    }

    private fun evictExpired(nowEpochSecond: Long) {
        val iterator = consumed.entries.iterator()
        while (iterator.hasNext()) {
            if (iterator.next().value <= nowEpochSecond) iterator.remove()
        }
    }
}

internal fun hasDistinctFourEyesApprovals(
    approvals: Set<Approval>,
    first: String,
    second: String,
    action: String,
    domain: String,
    keyId: String,
    runId: String,
    keyVersionId: String,
    operatorApprovalKeys: Map<String, PublicKey>,
    now: Instant = Instant.now(),
    replayTracker: ApprovalReplayTracker? = null,
    consume: Boolean = true,
    operatorApprovalRoles: Map<String, Set<String>>? = null,
): Boolean {
    // Fail CLOSED: never bypass cryptographic verification when no operator keys are pinned.
    if (operatorApprovalKeys.isEmpty()) return false
    // Fail CLOSED: one key pinned to two subjects lets a single holder satisfy both halves.
    if (operatorApprovalKeys.values.map { Base64.getEncoder().encodeToString(it.encoded) }.toSet().size !=
        operatorApprovalKeys.size
    ) return false
    val nowEpoch = now.epochSecond
    fun validApprovals(role: String): List<Approval> = approvals
        .asSequence()
        .filter { it.role == role && it.subject.isNotBlank() && it.subject.none(Char::isISOControl) }
        .filter { approval ->
            approval.jti.isNotBlank() &&
                approval.jti.length <= 128 &&
                approval.jti.none(Char::isISOControl) &&
                approval.expiresAtEpochSecond > nowEpoch &&
                approval.expiresAtEpochSecond - nowEpoch <= MAX_APPROVAL_TTL_SECONDS &&
                verifyOperatorApprovalProof(
                    approval, action, domain, keyId, runId, keyVersionId, operatorApprovalKeys, operatorApprovalRoles,
                )
        }
        .toList()
    val left = validApprovals(first)
    val right = validApprovals(second)
    for (l in left) {
        for (r in right) {
            if (l.subject == r.subject) continue
            if (l.jti == r.jti) continue
            if (replayTracker != null) {
                val leftKey = "$action\u0000$domain\u0000$keyId\u0000${l.jti}"
                val rightKey = "$action\u0000$domain\u0000$keyId\u0000${r.jti}"
                val allowed = if (consume) {
                    replayTracker.tryConsumePair(leftKey, l.expiresAtEpochSecond, rightKey, r.expiresAtEpochSecond, nowEpoch)
                } else {
                    replayTracker.canConsumePair(leftKey, rightKey, nowEpoch)
                }
                if (!allowed) continue
            }
            return true
        }
    }
    return false
}

private fun verifyOperatorApprovalProof(
    approval: Approval,
    action: String,
    domain: String,
    keyId: String,
    runId: String,
    keyVersionId: String,
    operatorApprovalKeys: Map<String, PublicKey>,
    operatorApprovalRoles: Map<String, Set<String>>?,
): Boolean {
    // A role-pinned subject may assert only its pinned roles; a missing pin refuses the proof.
    if (operatorApprovalRoles != null && approval.role !in operatorApprovalRoles[approval.subject].orEmpty()) return false
    val publicKey = operatorApprovalKeys[approval.subject] ?: return false
    if (approval.proof.isBlank()) return false
    val signatureBytes = runCatching { Base64.getUrlDecoder().decode(approval.proof) }.getOrNull() ?: return false
    val algorithm = when (publicKey.algorithm) {
        "EC" -> "SHA256withECDSA"
        "Ed25519", "EdDSA" -> "Ed25519"
        else -> return false
    }
    return runCatching {
        val verifier = Signature.getInstance(algorithm)
        verifier.initVerify(publicKey)
        verifier.update(
            approvalSigningPayload(
                action = action,
                domain = domain,
                keyId = keyId,
                role = approval.role,
                subject = approval.subject,
                runId = runId,
                keyVersionId = keyVersionId,
                jti = approval.jti,
                expiresAtEpochSecond = approval.expiresAtEpochSecond,
            )
        )
        verifier.verify(signatureBytes)
    }.getOrDefault(false)
}

private fun refused(reason: KeyBrokerRefusalReason, cause: Throwable? = null): Nothing =
    throw KeyBrokerRefusalException(reason, cause)
