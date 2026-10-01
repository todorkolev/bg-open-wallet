package bg.openwallet.infra.keys

import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFilePermission
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.X509Certificate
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
) : OpaqueKeyOperations, TemporalRunOperations, AutoCloseable {
    private val verifier = WorkloadIdentityVerifier(trustRoot, clock)
    private val temporal = runId?.let {
        TemporalRunState(Path.of("/var/lib/softhsm/tokens/.bgow-temporal"), it, domain, lifecycleClock, monotonicNanos)
    }
    private val nextTrustObjectId = "trust-projection-signer#next"
    private val keys = ConcurrentHashMap<String, TokenKey>()
    private val destroyed = ConcurrentHashMap.newKeySet<String>()
    private val agreements = ConcurrentHashMap<String, AgreementLease>()
    private val envelopes = ConcurrentHashMap<String, EnvelopeRing>()
    private val envelopeVersionIds = ConcurrentHashMap.newKeySet<String>()
    private val envelopeStateDir = Path.of("/var/lib/softhsm/tokens/.bgow-envelope")
    private val staticStateDir = Path.of("/var/lib/softhsm/tokens/.bgow-static")
    private val volumeOwner = run {
        Files.createDirectories(envelopeStateDir)
        check(!Files.isSymbolicLink(envelopeStateDir)) { "envelope state directory is a link" }
        Files.setPosixFilePermissions(envelopeStateDir, setOf(
            PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE, PosixFilePermission.OWNER_EXECUTE))
        FileChannel.open(envelopeStateDir.resolve("owner.lock"),
            StandardOpenOption.CREATE, StandardOpenOption.WRITE)
    }
    private val volumeLock = volumeOwner.tryLock()
        ?: error("one token volume is already owned by another broker")

    private fun staticStatePath(keyId: String): Path {
        val digest = MessageDigest.getInstance("SHA-256").digest(keyId.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it.toInt() and 0xff) }
        return staticStateDir.resolve("$digest.state")
    }

    private fun persistStatic(key: TokenKey, state: KeyStatus) {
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
            val fresh = materialise(definition).copy(createdAt = lifecycleClock())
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
                token.requirePublicRetainedWithoutPrivate(definition.keyId)
            } else {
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

    private fun persistEnvelope(keyId: String, ring: EnvelopeRing) {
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
        val target = envelopeStatePath(definition.keyId)
        if (!Files.exists(target)) {
            val ring = EnvelopeRing(definition, overlap, newEnvelopeVersion(definition))
            persistEnvelope(definition.keyId, ring)
            return ring
        }
        try {
            if (Files.isSymbolicLink(target) || Files.size(target) > 67_108_864) error("invalid envelope state file")
            val lines = Files.readAllLines(target, Charsets.UTF_8)
            if (lines.size != 14 || lines[0] != "BGOW-ENVELOPE-1" || lines[1] != definition.keyId ||
                lines[2] != overlap.toMillis().toString()) error("envelope state policy mismatch")
            fun version(offset: Int, allowed: Set<KeyStatus>): EnvelopeVersion? {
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
                if (status != KeyStatus.DESTROYED) token.loadExistingSecret(objectId)
                envelopeVersionIds += versionId
                return EnvelopeVersion(TokenKey(definition, versionId, byteArrayOf(), AtomicReference(status)),
                    objectId, createdAt, nonces.toMutableSet())
            }
            val current = version(3, setOf(KeyStatus.CURRENT, KeyStatus.REVOKED, KeyStatus.DESTROYED))
                ?: error("missing current envelope version")
            val retired = version(8, setOf(KeyStatus.RETIRED_VALIDATION_ONLY, KeyStatus.DESTROYED))
            val until = lines[13].takeIf { it != "-" }?.let(Instant::parse)
            if ((retired == null) != (until == null)) error("retired decrypt interval mismatch")
            return EnvelopeRing(definition, overlap, current).also {
                it.retired = retired
                it.retiredUntil = until
            }
        } catch (failure: Exception) { refused(KeyBrokerRefusalReason.AUTHENTICATION_FAILED, failure) }
    }

    private fun existingEnvelope(keyId: String): EnvelopeRing? {
        envelopes[keyId]?.let { return it }
        val pattern = catalogue.pattern(keyId) ?: return null
        if (pattern.keyClass != KeyClass.ENVELOPE_AEAD_AES256 || pattern.domains != setOf(domain) ||
            !Files.exists(envelopeStatePath(keyId))) return null
        val definition = StaticKeyDefinition(keyId, pattern.purpose, pattern.keyClass, pattern.serviceOwner, domain)
        return envelopes.computeIfAbsent(keyId) {
            loadEnvelope(definition, Duration.ofMinutes(pattern.decryptOverlapMinutes()))
        }
    }

    /** After a restart mid-run the manager cannot prepare again; the run's keys are loaded from the token. */
    fun resumeRun() {
        if (temporal?.phase().let { it != null && it != TemporalPhase.EMPTY }) provisionStaticCatalogue()
    }

    fun provisionStaticCatalogue() {
        require(catalogue.declaresDomain(domain)) { "undeclared token domain" }
        catalogue.staticKeys.filter { it.domain == domain }.forEach { definition ->
            require(definition.keyClass != KeyClass.NATIVE_IOS_DISTRIBUTION)
            require(definition.keyId !in setOf("transport-tls-root-ca", "transport-tls-edge-signer", "syn-openbao-seal"))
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
                val nextSpki = try { token.loadExistingP256(nextTrustObjectId) }
                catch (failure: Exception) { refused(KeyBrokerRefusalReason.AUTHENTICATION_FAILED, failure) }
                if (!MessageDigest.isEqual(nextSpki, state.nextPublicSpki())) {
                    refused(KeyBrokerRefusalReason.AUTHENTICATION_FAILED)
                }
                if (state.phase() in setOf(TemporalPhase.CUTOVER, TemporalPhase.FINAL_PENDING,
                        TemporalPhase.SEALED)) {
                    val definition = catalogue.static("trust-projection-signer")
                        ?: refused(KeyBrokerRefusalReason.UNKNOWN_KEY)
                    keys[definition.keyId] = TokenKey(definition,
                        state.nextVersionId() ?: refused(KeyBrokerRefusalReason.AUTHENTICATION_FAILED),
                        nextSpki, tokenObjectId = nextTrustObjectId)
                }
            }
        }
    }

    private fun manager(svid: WorkloadSvid): TemporalRunState {
        if (verifier.verifiedSpiffeId(svid) != "spiffe://bg-open-wallet.test/ops-platform") {
            refused(KeyBrokerRefusalReason.WRONG_IDENTITY)
        }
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
        if (signer.status.get() != KeyStatus.CURRENT) refused(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS)
        state.beginBootstrapSigning()
        val compact = try {
            RunBootstrapJws.sign(payload, state.binding()) { message ->
                token.signP256("synthetic-run-bootstrap-signer", message)
            }
        } catch (failure: Exception) { refused(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON, failure) }
        state.commitBootstrapJws(compact)
        return compact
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
        state.finishNextStaging(version, spki)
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
        state.recordInitialProjection(digest)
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
        purpose: String, domain: String, payload: ByteArray): OpaqueSignature {
        val state = temporal ?: refused(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON)
        val key = keys[keyId] ?: refused(KeyBrokerRefusalReason.UNKNOWN_KEY)
        synchronized(key) {
            if (payload.isEmpty() || payload.size > 1_000_000 || domain != this.domain ||
                key.definition.domain != domain || purpose != key.definition.purpose ||
                key.versionId != keyVersionId || key.status.get() != KeyStatus.CURRENT) {
                refused(KeyBrokerRefusalReason.WRONG_OPERATION)
            }
            if (verifier.verifiedSpiffeId(svid) != authorisedSpiffeId(key.definition)) {
                refused(KeyBrokerRefusalReason.WRONG_IDENTITY)
            }
            // The trusted-time key signs only the final anchor (docs/components/ops-keys.md); the one-shot
            // operation is spent only on exactly that object. Other domains' final payloads are producer-owned.
            if (this.domain == "trusted-time") state.requireFinalAnchorInput(payload, key.versionId)
            val payloadDigest = MessageDigest.getInstance("SHA-256").digest(payload)
                .joinToString("") { "%02x".format(it.toInt() and 0xff) }
            state.reserveFinalOperation(keyId, payloadDigest)
            val signature = try { token.signP256(key.tokenObjectId, payload.clone()) }
            catch (failure: Exception) { refused(KeyBrokerRefusalReason.AUTHENTICATION_FAILED, failure) }
            val signedDigest = MessageDigest.getInstance("SHA-256").digest(payload + signature)
                .joinToString("") { "%02x".format(it.toInt() and 0xff) }
            state.sealFinalSet(signedDigest)
            return OpaqueSignature(key.versionId, signature, key.publicSpki)
        }
    }

    override fun retainSignedReference(svid: WorkloadSvid, compactProof: String): Boolean {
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
        if (caller != authorisedSpiffeId(definition) && caller != "spiffe://bg-open-wallet.test/ops-platform") {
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
        if (verifier.verifiedSpiffeId(svid) !in setOf("spiffe://bg-open-wallet.test/ops-platform",
                "spiffe://bg-open-wallet.test/svc-trust")) refused(KeyBrokerRefusalReason.WRONG_IDENTITY)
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
        if (key.status.get() != KeyStatus.CURRENT) refused(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS)
        val horizon = state.prospective()
        GenesisJws.validate(artefact, payload, horizon)
        synchronized(key) {
            state.beginGenesis(artefact.name)
            val compact = try {
                GenesisJws.sign(artefact, key.versionId, payload, horizon) { input ->
                    token.signP256(key.tokenObjectId, input)
                }
            } catch (failure: KeyBrokerRefusalException) { throw failure
            } catch (failure: Exception) { refused(KeyBrokerRefusalReason.AUTHENTICATION_FAILED, failure) }
            state.commitGenesis(artefact.name, compact)
            return compact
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
        val key = keys[keyId] ?: refused(KeyBrokerRefusalReason.UNKNOWN_KEY)
        return synchronized(key) {
        authorised(svid, keyId, purpose, domain)
        val signature = try {
            when (key.definition.keyClass) {
                KeyClass.ONLINE_SIGNER_P256, KeyClass.SYNTHETIC_CA_P256 -> token.signP256(key.tokenObjectId, payload.clone())
                KeyClass.ONLINE_C2SP_COSIGNER_ED25519 -> token.sign(key.tokenObjectId, payload.clone())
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

    override fun mac(svid: WorkloadSvid, keyId: String, purpose: String, domain: String, payload: ByteArray): ByteArray {
        val key = authorised(svid, keyId, purpose, domain)
        if (key.definition.keyClass != KeyClass.HMAC_SHA256) refused(KeyBrokerRefusalReason.WRONG_OPERATION)
        return try { token.hmac(keyId, payload.clone()) }
        catch (failure: Exception) { refused(KeyBrokerRefusalReason.AUTHENTICATION_FAILED, failure) }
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
        if (keyId in destroyed || keys.containsKey(keyId)) refused(KeyBrokerRefusalReason.KEY_REUSE)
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
        val key = synchronized(keys) {
            if (keyId in destroyed || keys.containsKey(keyId)) refused(KeyBrokerRefusalReason.KEY_REUSE)
            materialise(definition).also { keys[keyId] = it }
        }
        val nonce = ByteArray(12).also(random::nextBytes)
        return try {
            val ciphertext = token.encrypt(keyId, nonce, recordAad(authenticatedData, keyId, key.versionId), bytes.toByteArray())
            // The object key itself is non-extractable. No DEK is exported or wrapped.
            OpaqueWrappedObject(keyId, key.versionId, nonce, ciphertext, byteArrayOf(), byteArrayOf())
        } catch (failure: Exception) {
            keys.remove(keyId, key)
            token.destroy(keyId)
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
            val now = lifecycleClock()
            if (version.key.status.get() != KeyStatus.CURRENT || now >= version.createdAt.plus(Duration.ofDays(30))) {
                refused(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS)
            }
            if (now >= version.createdAt.plus(Duration.ofDays(23))) refused(KeyBrokerRefusalReason.ROTATION_REQUIRED)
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
            val now = lifecycleClock()
            val current = ring.current
            val version = when (wrapped.keyVersionId) {
                current.key.versionId -> {
                    if (current.key.status.get() != KeyStatus.CURRENT || now >= current.createdAt.plus(Duration.ofDays(30))) {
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
                else -> refused(KeyBrokerRefusalReason.UNKNOWN_KEY)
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

    private fun newEnvelopeVersion(definition: StaticKeyDefinition): EnvelopeVersion {
        val suffix = ByteArray(16).also(random::nextBytes).let {
            Base64.getUrlEncoder().withoutPadding().encodeToString(it)
        }
        val versionId = "${definition.keyId}.$suffix"
        if (!envelopeVersionIds.add(versionId)) refused(KeyBrokerRefusalReason.KEY_REUSE)
        val tokenObjectId = "${definition.keyId}#${suffix}"
        try { token.provisionSecret(tokenObjectId, false) }
        catch (failure: Exception) { refused(KeyBrokerRefusalReason.AUTHENTICATION_FAILED, failure) }
        return EnvelopeVersion(TokenKey(definition, versionId, byteArrayOf()), tokenObjectId, lifecycleClock())
    }

    private fun expireRetired(ring: EnvelopeRing) {
        val retired = ring.retired ?: return
        try { token.destroy(retired.tokenObjectId) }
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
        val key = synchronized(keys) {
            if (keyId in destroyed || keys.containsKey(keyId)) refused(KeyBrokerRefusalReason.KEY_REUSE)
            materialise(definition).also {
                keys[keyId] = it
                agreements[keyId] = AgreementLease(expectedPartyV, advertisedEnc.toSet(), clock())
            }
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
            if (lease.expired(clock())) {
                expireAgreement(keyId, key)
                refused(KeyBrokerRefusalReason.AGREEMENT_EXPIRED)
            }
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
            if (lease.expired(clock())) {
                expireAgreement(keyId, key)
                refused(KeyBrokerRefusalReason.AGREEMENT_EXPIRED)
            }
            if (lease.digest.get() != ciphertextDigestHex || !ciphertextDigestHex.matches(Regex("[0-9a-f]{64}"))) {
                refused(KeyBrokerRefusalReason.CIPHERTEXT_ALREADY_BOUND)
            }
            if (!key.status.compareAndSet(KeyStatus.CURRENT, KeyStatus.DESTROYED)) return false
            token.destroy(keyId)
            keys.remove(keyId, key)
            agreements.remove(keyId, lease)
            destroyed += keyId
            return true
        }
    }

    private fun expireAgreement(keyId: String, key: TokenKey) {
        if (key.status.getAndSet(KeyStatus.DESTROYED) != KeyStatus.DESTROYED) token.destroy(keyId)
        keys.remove(keyId, key)
        agreements.remove(keyId)
        destroyed += keyId
    }

    override fun destroyForCryptoErasure(svid: WorkloadSvid, keyId: String, purpose: String, domain: String): Boolean {
        val key = authorised(svid, keyId, purpose, domain)
        if (key.definition.keyClass != KeyClass.PER_RECORD_AEAD_AES256) refused(KeyBrokerRefusalReason.WRONG_OPERATION)
        if (!key.status.compareAndSet(KeyStatus.CURRENT, KeyStatus.DESTROYED)) refused(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS)
        token.destroy(keyId)
        keys.remove(keyId, key)
        destroyed += keyId
        return true
    }

    override fun rotateEnvelope(
        svid: WorkloadSvid, keyId: String, purpose: String, domain: String,
        approvals: Set<Approval>,
    ): String {
        val definition = resolveEnvelope(keyId, purpose, domain)
        if (verifier.verifiedSpiffeId(svid) != authorisedSpiffeId(definition)) refused(KeyBrokerRefusalReason.WRONG_IDENTITY)
        temporal?.requireOrdinaryPrivateUse(keyId)
        if (!distinctApprovals(approvals, "MAKER", "CHECKER")) refused(KeyBrokerRefusalReason.MISSING_DISTINCT_APPROVAL)
        val ring = existingEnvelope(keyId) ?: refused(KeyBrokerRefusalReason.UNKNOWN_KEY)
        synchronized(ring) {
            val now = lifecycleClock()
            val current = ring.current
            if (current.key.status.get() != KeyStatus.CURRENT || now >= current.createdAt.plus(Duration.ofDays(30))) {
                refused(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS)
            }
            if (now < current.createdAt.plus(Duration.ofDays(23))) refused(KeyBrokerRefusalReason.ROTATION_NOT_DUE)
            if (ring.retired != null) {
                // A second version may not become decryptable while the last one still is.
                if (now < (ring.retiredUntil ?: now)) refused(KeyBrokerRefusalReason.ROTATION_NOT_DUE)
                expireRetired(ring)
            }
            val next = newEnvelopeVersion(definition)
            current.key.status.set(KeyStatus.RETIRED_VALIDATION_ONLY)
            ring.retired = current
            ring.retiredUntil = minOf(now.plus(ring.overlap), current.createdAt.plus(Duration.ofDays(30)))
            ring.current = next
            persistEnvelope(keyId, ring)
            return next.key.versionId
        }
    }

    override fun revoke(svid: WorkloadSvid, keyId: String, domain: String, approvals: Set<Approval>): Boolean {
        existingEnvelope(keyId)?.let { ring ->
            synchronized(ring) {
                if (!identityMatches(svid, domain, ring.definition) ||
                    !distinctApprovals(approvals, "MAKER", "CHECKER")) return false
                val changed = ring.current.key.status.compareAndSet(KeyStatus.CURRENT, KeyStatus.REVOKED)
                if (changed) persistEnvelope(keyId, ring)
                return changed
            }
        }
        val key = keys[keyId] ?: return false
        synchronized(key) {
            if (!identityMatches(svid, domain, key.definition) ||
                !distinctApprovals(approvals, "MAKER", "CHECKER") || key.status.get() != KeyStatus.CURRENT) return false
            if (key.tokenObjectId == nextTrustObjectId) {
                temporal?.abort()
                key.status.set(KeyStatus.REVOKED)
                return true
            }
            if (key.createdAt != null) persistStatic(key, KeyStatus.REVOKED)
            key.status.set(KeyStatus.REVOKED)
            return true
        }
    }

    override fun destroy(svid: WorkloadSvid, keyId: String, domain: String, approvals: Set<Approval>): Boolean {
        existingEnvelope(keyId)?.let { ring ->
            synchronized(ring) {
                if (!identityMatches(svid, domain, ring.definition) ||
                    !distinctApprovals(approvals, "KEY_CUSTODIAN", "CHECKER")) return false
                if (ring.current.key.status.get() == KeyStatus.DESTROYED) return false
                try {
                    token.destroy(ring.current.tokenObjectId)
                    ring.retired?.let { token.destroy(it.tokenObjectId) }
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
            if (!identityMatches(svid, domain, key.definition) ||
                !distinctApprovals(approvals, "KEY_CUSTODIAN", "CHECKER") ||
                key.status.get() == KeyStatus.DESTROYED) return false
            if (key.tokenObjectId == nextTrustObjectId) {
                temporal?.abort()
                try { token.destroyPrivateRetainingPublic(nextTrustObjectId) }
                catch (failure: Exception) { refused(KeyBrokerRefusalReason.AUTHENTICATION_FAILED, failure) }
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
                persistStatic(key, KeyStatus.DESTROYED)
                key.status.set(KeyStatus.DESTROYED)
                token.destroyPrivateRetainingPublic(keyId)
            } else {
                key.status.set(KeyStatus.DESTROYED)
                token.destroy(keyId)
                keys.remove(keyId, key)
                destroyed += keyId
            }
            return true
        }
    }

    override fun status(keyId: String): KeyStatus? = existingEnvelope(keyId)?.current?.key?.status?.get()
        ?: keys[keyId]?.status?.get()
        ?: KeyStatus.DESTROYED.takeIf { keyId in destroyed }

    private fun authorised(svid: WorkloadSvid, keyId: String, purpose: String, requestedDomain: String): TokenKey {
        val key = keys[keyId] ?: refused(if (keyId in destroyed) KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS else KeyBrokerRefusalReason.UNKNOWN_KEY)
        if (verifier.verifiedSpiffeId(svid) != authorisedSpiffeId(key.definition)) refused(KeyBrokerRefusalReason.WRONG_IDENTITY)
        if (requestedDomain != domain || key.definition.domain != domain) refused(KeyBrokerRefusalReason.WRONG_DOMAIN)
        if (purpose != key.definition.purpose) refused(KeyBrokerRefusalReason.WRONG_PURPOSE)
        if (key.status.get() != KeyStatus.CURRENT) refused(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS)
        temporal?.requireOrdinaryPrivateUse(keyId)
        return key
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

    private fun distinctApprovals(approvals: Set<Approval>, first: String, second: String): Boolean {
        val left = approvals.filter { it.role == first }.map { it.subject }.toSet()
        val right = approvals.filter { it.role == second }.map { it.subject }.toSet()
        return left.isNotEmpty() && right.isNotEmpty() && left.any { it !in right }
    }

    override fun close() {
        try { token.close() } finally {
            volumeLock.release()
            volumeOwner.close()
        }
    }

    private companion object { const val MAX_OBJECT_BYTES = 16L * 1024 * 1024 }
}

private fun refused(reason: KeyBrokerRefusalReason, cause: Throwable? = null): Nothing =
    throw KeyBrokerRefusalException(reason, cause)
