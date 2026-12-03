package bg.openwallet.services.catalogue

import org.erdtman.jcs.JsonCanonicalizer
import tools.jackson.databind.node.ObjectNode
import java.net.URI
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardCopyOption.ATOMIC_MOVE
import java.nio.file.StandardOpenOption.READ
import java.nio.file.StandardOpenOption.WRITE
import java.nio.file.StandardOpenOption.CREATE
import java.time.Clock
import java.time.Instant
import kotlin.io.path.name

internal const val MAX_STORED_BYTES = 2_500_000L

/** Writer and reader share a metadata-only, append-only volume. */
class CataloguePublication(
    directory: Path,
    private val verifier: CatalogueVerifier,
    private val overlayApprovals: FourEyes,
    private val clock: Clock,
    private val minimumVersion: Long,
) {
    private val directory = (if (Files.isDirectory(directory)) directory else Files.createDirectories(directory)).toRealPath()

    init { require(minimumVersion > 0) }

    fun publishOverlay(
        envelope: CatalogueEnvelope, maker: DetachedApproval, checker: DetachedApproval,
    ): VerifiedCatalogue {
        val now = clock.instant()
        val next = verifier.verify(envelope, now)
        overlayApprovals.verify(overlayCommand(next.reference), maker, checker, now)
        return append(envelope, next, now)
    }

    internal fun publishFixture(envelope: CatalogueEnvelope): VerifiedCatalogue {
        val now = clock.instant()
        return append(envelope, verifier.verify(envelope, now), now)
    }

    private fun append(envelope: CatalogueEnvelope, next: VerifiedCatalogue, now: Instant): VerifiedCatalogue = writeLocked {
        if (now < next.effectiveFrom) refuse(CatalogueReason.NOT_YET_EFFECTIVE)
        if (now >= next.effectiveUntil) refuse(CatalogueReason.EXPIRED)
        val prior = head()
        val identical = checkCatalogueSuccessor(
            prior?.second, prior?.first?.releaseManifest, next, envelope.releaseManifest, minimumVersion,
        )
        if (identical) return@writeLocked next

        if (next.releaseIssuedAt.epochSecond < 0) refuse(CatalogueReason.INVALID_DOCUMENT)
        val target = directory.resolve(snapshotFilename(next.version, next.releaseIssuedAt))
        if (Files.exists(target, NOFOLLOW_LINKS)) refuse(CatalogueReason.CONFLICT)
        val scratch = Files.createTempFile(directory, ".catalogue-", ".pending")
        try {
            FileChannel.open(scratch, WRITE).use { channel ->
                val bytes = ByteBuffer.wrap(encode(envelope))
                while (bytes.hasRemaining()) channel.write(bytes)
                channel.force(true)
            }
            Files.move(scratch, target, ATOMIC_MOVE)
            FileChannel.open(directory, READ).use { it.force(true) }
        } finally {
            Files.deleteIfExists(scratch)
        }
        cacheReference(target, next.reference, manifestDigest(envelope))
        next
    }

    private data class CachedReference(val mtimeNanos: Long, val size: Long, val reference: String, val manifestDigest: String)

    private fun manifestDigest(envelope: CatalogueEnvelope): String =
        catalogueSha256(envelope.releaseManifest.toByteArray(Charsets.US_ASCII))
    private val verifiedHistoryReferences = LinkedHashMap<Path, CachedReference>()

    private fun cacheReference(path: Path, reference: String, manifestDigest: String) {
        val attrs = Files.readAttributes(path, java.nio.file.attribute.BasicFileAttributes::class.java, NOFOLLOW_LINKS)
        verifiedHistoryReferences[path] = CachedReference(attrs.lastModifiedTime().toInstant().nano + attrs.lastModifiedTime().toInstant().epochSecond * 1_000_000_000L, attrs.size(), reference, manifestDigest)
    }

    private fun cachedReferenceFor(path: Path): CachedReference {
        val attrs = Files.readAttributes(path, java.nio.file.attribute.BasicFileAttributes::class.java, NOFOLLOW_LINKS)
        if (!attrs.isRegularFile) refuse(CatalogueReason.INVALID_DOCUMENT)
        val stamp = attrs.lastModifiedTime().toInstant().nano + attrs.lastModifiedTime().toInstant().epochSecond * 1_000_000_000L
        val cached = verifiedHistoryReferences[path]
        if (cached != null && cached.mtimeNanos == stamp && cached.size == attrs.size()) {
            return cached
        }
        val (envelope, record) = readRecord(path)
        return CachedReference(stamp, attrs.size(), record.reference, manifestDigest(envelope))
            .also { verifiedHistoryReferences[path] = it }
    }

    fun read(snapshotReference: String? = null): CatalogueEnvelope = readLocked {
        val allFiles = files()
        val headPath = allFiles.lastOrNull() ?: refuse(CatalogueReason.MISSING)
        val (envelope, record) = readRecord(headPath)
        val now = clock.instant()
        if (record.version < minimumVersion) refuse(CatalogueReason.ROLLBACK)
        if (now < record.releaseIssuedAt) refuse(CatalogueReason.NOT_YET_EFFECTIVE)
        record.requireCurrent(now)
        if (snapshotReference == null || snapshotReference == record.reference) return@readLocked envelope
        val historical = allFiles.dropLast(1)
        verifiedHistoryReferences.keys.retainAll(allFiles.toSet())
        if (historical.any { cachedReferenceFor(it).reference == snapshotReference }) {
            refuse(CatalogueReason.SUPERSEDED)
        }
        refuse(CatalogueReason.UNKNOWN)
    }

    fun readHistorical(release: String): CatalogueEnvelope = readLocked {
        val version = release.toLongOrNull()?.takeIf { it > 0 && it.toString() == release }
        if (version == null && !hexDigest.matches(release)) refuse(CatalogueReason.UNKNOWN)
        val allFiles = files()
        verifiedHistoryReferences.keys.retainAll(allFiles.toSet())
        val path = allFiles.asReversed().firstOrNull {
            if (version != null) parseSnapshotKey(it)?.first == version else cachedReferenceFor(it).reference == release
        } ?: refuse(CatalogueReason.UNKNOWN)
        val (envelope, record) = readRecord(path)
        if (version != null && record.version != version || version == null && record.reference != release) {
            refuse(CatalogueReason.INVALID_DOCUMENT)
        }
        envelope
    }

    fun readHistoricalByManifestDigest(digest: String): CatalogueEnvelope = readLocked {
        if (!hexDigest.matches(digest)) refuse(CatalogueReason.UNKNOWN)
        val allFiles = files()
        verifiedHistoryReferences.keys.retainAll(allFiles.toSet())
        val path = allFiles.asReversed().firstOrNull { cachedReferenceFor(it).manifestDigest == digest }
            ?: refuse(CatalogueReason.UNKNOWN)
        val (envelope, _) = readRecord(path)
        if (manifestDigest(envelope) != digest) refuse(CatalogueReason.INVALID_DOCUMENT)
        envelope
    }

    private fun snapshotFilename(version: Long, issuedAt: Instant): String =
        if (issuedAt.nano == 0) {
            "%016d-%019d.snapshot".format(java.util.Locale.ROOT, version, issuedAt.epochSecond)
        } else {
            "%016d-%019d-%09d.snapshot".format(java.util.Locale.ROOT, version, issuedAt.epochSecond, issuedAt.nano)
        }

    private fun parseSnapshotKey(path: Path): Triple<Long, Long, Int>? {
        val match = SNAPSHOT_FILENAME.matchEntire(path.name) ?: return null
        val version = match.groupValues[1].toLongOrNull() ?: return null
        val epochSecond = match.groupValues[2].toLongOrNull() ?: return null
        val nano = match.groupValues[3].takeIf(String::isNotEmpty)?.toIntOrNull() ?: 0
        if (nano !in 0..999_999_999) return null
        return Triple(version, epochSecond, nano)
    }

    private fun files(): List<Path> = Files.list(directory).use { stream ->
        stream.toList().mapNotNull { file -> parseSnapshotKey(file)?.let { key -> key to file } }
            .sortedWith(compareBy<Pair<Triple<Long, Long, Int>, Path>>({ it.first.first }, { it.first.second }, { it.first.third }))
            .map { it.second }
    }

    private fun head(): Pair<CatalogueEnvelope, VerifiedCatalogue>? = files().lastOrNull()?.let(::readRecord)

    private fun readRecord(path: Path): Pair<CatalogueEnvelope, VerifiedCatalogue> {
        if (!Files.isRegularFile(path, NOFOLLOW_LINKS) || Files.size(path) !in 1..MAX_STORED_BYTES) {
            refuse(CatalogueReason.INVALID_DOCUMENT)
        }
        val envelope = decode(Files.readAllBytes(path))
        return envelope to verifier.verifyStored(envelope)
    }

    private fun <T> writeLocked(action: () -> T): T = synchronized(processLock) {
        FileChannel.open(directory.resolve(".lock"), CREATE, WRITE, NOFOLLOW_LINKS).use { channel ->
            channel.lock().use { action() }
        }
    }

    /**
     * Supports read-only publication mounts without creating or writing `.lock`.
     * Acquires a shared lock when `.lock` already exists and is readable; otherwise reads
     * directly over the append-only, atomically-renamed immutable `.snapshot` files.
     */
    private fun <T> readLocked(action: () -> T): T = synchronized(processLock) {
        val lockPath = directory.resolve(".lock")
        val sharedChannel = if (Files.isRegularFile(lockPath, NOFOLLOW_LINKS)) {
            runCatching { FileChannel.open(lockPath, READ, NOFOLLOW_LINKS) }.getOrNull()
        } else null
        if (sharedChannel != null) {
            sharedChannel.use { channel ->
                val lock = runCatching { channel.lock(0L, Long.MAX_VALUE, true) }.getOrNull()
                if (lock != null) {
                    lock.use { action() }
                } else {
                    readWithAtomicRetry(action)
                }
            }
        } else {
            readWithAtomicRetry(action)
        }
    }

    private fun <T> readWithAtomicRetry(action: () -> T): T = try {
        action()
    } catch (_: java.nio.file.NoSuchFileException) {
        action()
    }

    companion object {
        private val SNAPSHOT_FILENAME = Regex("^([0-9]{16})-([0-9]{19})(?:-([0-9]{9}))?\\.snapshot$")
        private val processLock = Any()
        fun overlayCommand(reference: String) = catalogueSha256("BGOW_CATALOGUE_OVERLAY_V1\n$reference".toByteArray())

        fun encode(envelope: CatalogueEnvelope): ByteArray {
            val row = catalogueJson.createObjectNode().put("release_manifest", envelope.releaseManifest)
                .put("profile_index", urlEncoder.encodeToString(envelope.profileIndex()))
                .put("definition", urlEncoder.encodeToString(envelope.definition()))
                .put("state", urlEncoder.encodeToString(envelope.state()))
                .put("deployment", urlEncoder.encodeToString(envelope.deployment()))
            envelope.proofProfile?.let { proof ->
                row.putObject("proof_profile").put("definition", urlEncoder.encodeToString(proof.definition()))
                    .put("state", urlEncoder.encodeToString(proof.state()))
                    .put("deployment", urlEncoder.encodeToString(proof.deployment()))
            }
            return JsonCanonicalizer(catalogueJson.writeValueAsBytes(row)).encodedUTF8
        }

        fun decode(bytes: ByteArray): CatalogueEnvelope {
            if (bytes.size.toLong() !in 1..MAX_STORED_BYTES) refuse(CatalogueReason.INVALID_DOCUMENT)
            val row = try {
                check(JsonCanonicalizer(bytes).encodedUTF8.contentEquals(bytes))
                (catalogueJson.readTree(bytes) as ObjectNode).also {
                    val fields = arrayOf("release_manifest", "profile_index", "definition", "state", "deployment")
                    it.fields(*(if (it.has("proof_profile")) fields + "proof_profile" else fields))
                }
            } catch (_: Exception) {
                refuse(CatalogueReason.INVALID_DOCUMENT)
            }
            val proof = row["proof_profile"]?.let {
                val fields = (it as? ObjectNode ?: refuse(CatalogueReason.INVALID_DOCUMENT))
                    .fields("definition", "state", "deployment")
                ProofProfileDocuments(decodeCatalogue(fields.string("definition")), decodeCatalogue(fields.string("state")),
                    decodeCatalogue(fields.string("deployment")))
            }
            return CatalogueEnvelope(row.string("release_manifest"), decodeCatalogue(row.string("profile_index")),
                decodeCatalogue(row.string("definition")), decodeCatalogue(row.string("state")),
                decodeCatalogue(row.string("deployment")), proof)
        }
    }
}

private const val SOURCE_HOST = "catalogue.fixture.bg-open-wallet.test"

fun interface CatalogueFixtureSource {
    fun read(uri: URI): ByteArray
}

/** The only catalogue component that receives a source transport. */
class CatalogueIngestionWorker(
    private val publication: CataloguePublication,
    private val source: CatalogueFixtureSource,
    allowlist: Map<URI, String>,
) {
    private val pins = java.util.Map.copyOf(allowlist)

    init {
        require(pins.all { (uri, pin) -> uri.host == SOURCE_HOST && syntheticHttpsEndpoint(uri.toString()) &&
            uri.rawPath.startsWith("/") && hexDigest.matches(pin) })
    }

    fun ingest(uri: URI): VerifiedCatalogue {
        val digest = pins[uri] ?: refuse(CatalogueReason.SOURCE_NOT_ALLOWED)
        val bytes = source.read(uri)
        if (bytes.size.toLong() !in 1..MAX_STORED_BYTES || catalogueSha256(bytes) != digest) {
            refuse(CatalogueReason.DIGEST_MISMATCH)
        }
        return publication.publishFixture(CataloguePublication.decode(bytes))
    }
}

enum class ProviderState { APPLIED, REGISTERED, SUSPENDED, WITHDRAWN }

data class ProviderProjection(
    val providerId: String,
    val role: ProviderRole,
    val endpoint: String,
    val version: Long,
    val state: ProviderState,
    val expiresAt: Instant,
) {
    init { require(opaqueId.matches(providerId) && syntheticHttpsEndpoint(endpoint) && version > 0) }
}

/** Read view over a CTR-040 workload-authenticated input supplied by the service composition. */
class CatalogueProviderView(
    private val expectedRegistryIdentity: String,
    private val clock: Clock,
    private val catalogue: CatalogueCache,
    private val teardown: Instant,
) {
    private val entries = mutableMapOf<String, ProviderProjection>()
    private val failures = mutableMapOf<String, CatalogueReason>()

    @Synchronized
    fun accept(authenticatedPeer: String, projection: ProviderProjection) {
        if (authenticatedPeer != expectedRegistryIdentity) refuse(CatalogueReason.PROJECTION_UNAUTHORISED)
        val now = clock.instant()
        val prior = entries[projection.providerId]
        val failure = when {
            prior != null && projection.version < prior.version -> CatalogueReason.ROLLBACK
            prior != null && (projection.role != prior.role || projection.endpoint != prior.endpoint ||
                projection.version == prior.version && projection != prior ||
                prior.state == ProviderState.WITHDRAWN && projection.state != prior.state) -> CatalogueReason.CONFLICT
            projection.expiresAt > minOf(teardown, now.plusSeconds(2_592_000)) -> CatalogueReason.INVALID_DOCUMENT
            now >= projection.expiresAt -> CatalogueReason.EXPIRED
            else -> null
        }
        if (failure != null) {
            failures[projection.providerId] = failure
            refuse(failure)
        }
        entries[projection.providerId] = projection
        failures.remove(projection.providerId)
    }

    @Synchronized
    fun read(providerId: String): ProviderProjection {
        failures[providerId]?.let(::refuse)
        val row = entries[providerId] ?: refuse(CatalogueReason.MISSING)
        if (clock.instant() >= row.expiresAt) refuse(CatalogueReason.EXPIRED)
        if (row.state != ProviderState.REGISTERED) refuse(CatalogueReason.WITHDRAWN)
        if (row.role !in catalogue.current().providerRoles) refuse(CatalogueReason.UNKNOWN)
        return row
    }

    @Synchronized
    fun teardown() {
        check(clock.instant() >= teardown)
        entries.clear()
        failures.clear()
    }
}
