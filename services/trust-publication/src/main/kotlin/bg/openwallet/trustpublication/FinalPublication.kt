package bg.openwallet.trustpublication

import bg.openwallet.infra.keys.FinalStatusListDigest
import bg.openwallet.infra.keys.FrozenFinalListLayout
import bg.openwallet.infra.keys.requireFinalStatusPacking
import tools.jackson.databind.JsonNode
import tools.jackson.databind.node.ArrayNode
import tools.jackson.databind.node.ObjectNode
import java.io.InputStream
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.attribute.FileTime
import java.time.Duration
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters

/** Discovered prepared final status publication ready for atomic trust CAS commit. */
data class PreparedFinalStatusPublication(
    val statusDigests: List<FinalStatusListDigest>,
    val pidSnapshotDigest: String,
)

/** Published predecessor PID snapshot head that the final PID snapshot must extend without gap or fork. */
data class PriorPidSnapshotHead(
    val sequence: Long,
    val digest: String,
) {
    init {
        require(sequence in 0..9_007_199_254_740_990L)
        require(digest.matches(Regex("[0-9a-f]{64}")))
    }
}

/** Reads the frozen allocation inventory and exact immutable objects from the status publication store. */
interface FinalStatusPublicationSource {
    fun expectedLists(): Map<String, String>
    fun fetchList(uri: String, digest: String): ByteArray?
    fun fetchPidSnapshot(digest: String): ByteArray?
    /** Discovers the complete prepared final status set when the status publisher has staged it. */
    fun discoverPreparedFinal(): PreparedFinalStatusPublication? = null
    /** Supplies the frozen per-index assigned/decoy layout of [uri] for strict teardown bitmap verification. */
    fun expectedListLayout(uri: String): FrozenFinalListLayout? = null
    /** Supplies the last published pre-teardown PID snapshot head `(sequence, digest)`. */
    fun priorPidSnapshotHead(): PriorPidSnapshotHead? = null
    /** When true, missing per-index layouts fail closed rather than falling back to aggregate counts. */
    val requirePerIndexLayout: Boolean get() = false
    /** When true, a missing prior PID snapshot head fails closed. */
    val requirePriorPidSnapshot: Boolean get() = false
}

/** Factory for configuring the runtime teardown status source from deployment environment variables. */
object RuntimeFinalStatusPublicationSource {
    fun fromEnvironmentOrNull(
        profile: CanonicalTrustProfile,
        context: RunContext,
        environment: Map<String, String>,
        httpClient: HttpClient? = null,
    ): FinalStatusPublicationSource? {
        val dir = environment["BGOW_TRUST_FINAL_STATUS_DIR"]?.takeIf(String::isNotBlank)
        if (dir != null) {
            return FileFinalStatusPublicationSource(Path.of(dir), context.runId, profile)
        }
        val url = environment["BGOW_TRUST_FINAL_STATUS_URL"]?.takeIf(String::isNotBlank)
        if (url != null) {
            val client = httpClient ?: environment["BGOW_TRUST_FINAL_STATUS_CA_CERT_PATH"]
                ?.takeIf(String::isNotBlank)
                ?.let { caPath -> finalStatusHttpClientWithCa(Path.of(caPath)) }
                ?: defaultFinalStatusHttpClient()
            return HttpFinalStatusPublicationSource(
                baseUri = URI(url),
                runId = context.runId,
                profile = profile,
                httpClient = client,
            )
        }
        return null
    }
}

private data class ParsedManifestEntry(
    val digestRow: FinalStatusListDigest,
    val location: String?,
    val layout: FrozenFinalListLayout,
)

private data class ParsedFinalManifest(
    val entriesByUri: Map<String, ParsedManifestEntry>,
    val orderedRows: List<FinalStatusListDigest>,
    val pidSnapshotDigest: String,
    val pidSnapshotLocation: String?,
    val priorPidHead: PriorPidSnapshotHead?,
)

private data class CachedFileManifest(
    val resolvedPath: Path,
    val canonicalDirectory: Path,
    val fileKey: Any?,
    val lastModifiedTime: FileTime,
    val size: Long,
    val sha256: String,
    val parsed: ParsedFinalManifest,
)

/**
 * File-backed runtime [FinalStatusPublicationSource] reading a manifest and immutable prepared
 * status/snapshot artifacts from a mounted directory (supporting contained Kubernetes Secret symlinks).
 * Caches the parsed immutable manifest by resolved file identity and content digest so 250-list
 * teardown discovery and verification complete well within the single teardown second.
 */
class FileFinalStatusPublicationSource(
    private val directory: Path,
    private val runId: String,
    private val profile: CanonicalTrustProfile = CanonicalTrustProfile.load(),
    private val manifestFileName: String = "final-publication.json",
) : FinalStatusPublicationSource {
    init {
        require(directory.isAbsolute)
        require(manifestFileName.isNotBlank() && '/' !in manifestFileName && '\\' !in manifestFileName && manifestFileName != "." && manifestFileName != "..")
    }

    override val requirePerIndexLayout: Boolean = true
    override val requirePriorPidSnapshot: Boolean = true
    @Volatile private var cachedManifest: CachedFileManifest? = null

    override fun discoverPreparedFinal(): PreparedFinalStatusPublication? {
        val loaded = loadManifest() ?: return null
        val manifest = loaded.parsed
        if (manifest.priorPidHead == null) return null
        if (readPidSnapshot(loaded, manifest.pidSnapshotDigest) == null) return null
        if (manifest.orderedRows.any { readList(loaded, it.listUri, it.compactJwtSha256) == null }) return null
        return PreparedFinalStatusPublication(manifest.orderedRows, manifest.pidSnapshotDigest)
    }

    override fun expectedLists(): Map<String, String> =
        loadManifest()?.parsed?.entriesByUri?.mapValues { it.value.digestRow.statusType } ?: emptyMap()

    override fun fetchList(uri: String, digest: String): ByteArray? {
        val loaded = loadManifest() ?: return null
        return readList(loaded, uri, digest)
    }

    override fun fetchPidSnapshot(digest: String): ByteArray? {
        val loaded = loadManifest() ?: return null
        return readPidSnapshot(loaded, digest)
    }

    override fun expectedListLayout(uri: String): FrozenFinalListLayout? =
        loadManifest()?.parsed?.entriesByUri?.get(uri)?.layout

    override fun priorPidSnapshotHead(): PriorPidSnapshotHead? =
        loadManifest()?.parsed?.priorPidHead

    private fun readList(loaded: CachedFileManifest, uri: String, digest: String): ByteArray? {
        val entry = loaded.parsed.entriesByUri[uri] ?: return null
        if (entry.digestRow.compactJwtSha256 != digest) return null
        val path = entry.location ?: return null
        return readBoundedDigestFile(loaded.canonicalDirectory, path, digest)
    }

    private fun readPidSnapshot(loaded: CachedFileManifest, digest: String): ByteArray? {
        val manifest = loaded.parsed
        if (manifest.pidSnapshotDigest != digest) return null
        val path = manifest.pidSnapshotLocation ?: return null
        return readBoundedDigestFile(loaded.canonicalDirectory, path, digest)
    }

    @Synchronized
    private fun loadManifest(): CachedFileManifest? {
        val manifestPath = directory.resolve(manifestFileName)
        val resolved = runCatching { resolveContainedRegularFile(manifestPath, allowContainedSymlink = true) }.getOrNull()
        if (resolved == null) {
            cachedManifest = null
            return null
        }
        val attrs = runCatching {
            Files.readAttributes(resolved, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
        }.getOrNull()
        if (attrs == null || !attrs.isRegularFile) {
            cachedManifest = null
            return null
        }
        val existing = cachedManifest
        if (existing != null &&
            existing.resolvedPath == resolved &&
            existing.fileKey == attrs.fileKey() &&
            existing.size == attrs.size() &&
            existing.lastModifiedTime == attrs.lastModifiedTime()
        ) {
            return existing
        }
        val canonicalDir = runCatching { directory.toRealPath() }.getOrNull() ?: return null
        val bytes = readBoundedNoFollow(resolved, MAX_MANIFEST_BYTES)
        if (bytes == null) {
            cachedManifest = null
            return null
        }
        val digest = sha256Hex(bytes)
        val parsed = if (existing != null && existing.sha256 == digest) {
            existing.parsed
        } else {
            runCatching { parseFinalManifest(bytes, profile, runId, requireFileLocations = true) }.getOrNull()
        }
        if (parsed == null) {
            cachedManifest = null
            return null
        }
        return CachedFileManifest(
            resolvedPath = resolved,
            canonicalDirectory = canonicalDir,
            fileKey = attrs.fileKey(),
            lastModifiedTime = attrs.lastModifiedTime(),
            size = attrs.size(),
            sha256 = digest,
            parsed = parsed,
        ).also { cachedManifest = it }
    }

    private fun readBoundedDigestFile(canonicalDir: Path, relativePath: String, expectedDigest: String): ByteArray? {
        val target = resolveRelativeUnderDirectory(directory, relativePath) ?: return null
        val resolved = runCatching { resolveContainedRegularFile(target, allowContainedSymlink = true) }.getOrNull()
            ?: return null
        if (!resolved.startsWith(canonicalDir) || resolved == canonicalDir) return null
        val bytes = readBoundedNoFollow(resolved, profile.chainObjectMaximumBytes) ?: return null
        return bytes.takeIf { sha256Hex(it) == expectedDigest }
    }
}

/**
 * HTTP/TLS-backed runtime [FinalStatusPublicationSource] fetching the prepared teardown manifest,
 * status lists, prepared PID snapshot and prior PID snapshot head from the configured status origin.
 */
class HttpFinalStatusPublicationSource(
    private val baseUri: URI,
    private val runId: String,
    private val profile: CanonicalTrustProfile = CanonicalTrustProfile.load(),
    private val httpClient: HttpClient = defaultFinalStatusHttpClient(),
    private val manifestPath: String = "/final-publication/v1/$runId/manifest.json",
    private val requestTimeout: Duration = Duration.ofSeconds(2),
) : FinalStatusPublicationSource {
    init {
        require(baseUri.scheme.equals("https", ignoreCase = true) && !baseUri.host.isNullOrBlank()) {
            "status publication endpoint must use https"
        }
        require(baseUri.rawQuery == null && baseUri.rawFragment == null)
        require(manifestPath.startsWith("/") && '?' !in manifestPath && '#' !in manifestPath)
    }

    override val requirePerIndexLayout: Boolean = true
    override val requirePriorPidSnapshot: Boolean = true
    @Volatile private var cachedManifest: ParsedFinalManifest? = null

    override fun discoverPreparedFinal(): PreparedFinalStatusPublication? {
        val manifest = fetchManifest() ?: return null
        if (manifest.priorPidHead == null && fetchLivePriorPidHead() == null) return null
        if (fetchPidSnapshot(manifest.pidSnapshotDigest) == null) return null
        if (manifest.orderedRows.any { fetchList(it.listUri, it.compactJwtSha256) == null }) return null
        return PreparedFinalStatusPublication(manifest.orderedRows, manifest.pidSnapshotDigest)
    }

    override fun expectedLists(): Map<String, String> =
        fetchManifest()?.entriesByUri?.mapValues { it.value.digestRow.statusType } ?: emptyMap()

    override fun fetchList(uri: String, digest: String): ByteArray? {
        if (!digest.matches(Regex("[0-9a-f]{64}"))) return null
        val entry = fetchManifest()?.entriesByUri?.get(uri) ?: return null
        if (entry.digestRow.compactJwtSha256 != digest) return null
        val candidatePaths = if (entry.location != null) {
            listOf(entry.location)
        } else {
            val uriPath = runCatching { URI(uri).rawPath }.getOrNull()?.takeIf { it.startsWith("/") }
            listOfNotNull("/final-publication/v1/$runId/objects/$digest.jwt", uriPath).distinct()
        }
        for (path in candidatePaths) {
            if (!path.startsWith("/") || '?' in path || '#' in path) continue
            val bytes = getBytes(path, profile.chainObjectMaximumBytes)
                ?.takeIf { sha256Hex(it) == digest }
            if (bytes != null) return bytes
        }
        return null
    }

    override fun fetchPidSnapshot(digest: String): ByteArray? {
        if (!digest.matches(Regex("[0-9a-f]{64}"))) return null
        val manifest = fetchManifest() ?: return null
        if (manifest.pidSnapshotDigest != digest) return null
        val path = manifest.pidSnapshotLocation ?: "/pid-pair-snapshot/v1/$runId/objects/$digest.jws"
        if (!path.startsWith("/") || '?' in path || '#' in path) return null
        return getBytes(path, profile.chainObjectMaximumBytes)?.takeIf { sha256Hex(it) == digest }
    }

    override fun expectedListLayout(uri: String): FrozenFinalListLayout? =
        fetchManifest()?.entriesByUri?.get(uri)?.layout

    override fun priorPidSnapshotHead(): PriorPidSnapshotHead? =
        fetchManifest()?.priorPidHead ?: fetchLivePriorPidHead()

    private fun fetchManifest(): ParsedFinalManifest? {
        cachedManifest?.let { return it }
        val bytes = getBytes(manifestPath, MAX_MANIFEST_BYTES) ?: return null
        val parsed = runCatching { parseFinalManifest(bytes, profile, runId, requireFileLocations = false) }.getOrNull()
            ?: return null
        cachedManifest = parsed
        return parsed
    }

    private fun fetchLivePriorPidHead(): PriorPidSnapshotHead? {
        val bytes = getBytes(
            "/pid-pair-snapshot/v1/$runId/current.jws",
            profile.chainObjectMaximumBytes,
            accept = profile.currentResponseMediaType,
        ) ?: return null
        return runCatching {
            val parts = bytes.toString(Charsets.US_ASCII).split('.')
            require(parts.size == 3)
            val payload = JSON.readTree(decodeB64(parts[1])) as? ObjectNode ?: error("invalid snapshot payload")
            require(payload.text("profile_id") == profile.profileId && payload.text("run_id") == runId)
            val sequence = payload.integer("sequence") ?: error("missing sequence")
            PriorPidSnapshotHead(sequence, sha256Hex(bytes))
        }.getOrNull()
    }

    private fun getBytes(path: String, maxBytes: Int, accept: String? = null): ByteArray? {
        val target = resolveSameOrigin(baseUri, path) ?: return null
        val builder = HttpRequest.newBuilder(target).GET().timeout(requestTimeout)
        if (accept != null) builder.header("Accept", accept)
        val request = builder.build()
        val response = runCatching { httpClient.send(request, HttpResponse.BodyHandlers.ofInputStream()) }.getOrNull()
            ?: return null
        if (response.statusCode() != 200) {
            runCatching { response.body().close() }
            return null
        }
        return response.body().readBounded(maxBytes)
    }
}

private const val PACKED_LAYOUT_ENCODING = "packed-2bit-v1"
private const val PACKED_LAYOUT_BYTES = 4_096

private const val MAX_MANIFEST_BYTES = 16 * 1024 * 1024

/** Reads a non-empty body of at most [maxBytes] and closes the stream; anything larger, empty or failing is null. */
private fun InputStream.readBounded(maxBytes: Int): ByteArray? = runCatching {
    use { stream -> stream.readNBytes(maxBytes + 1).also { require(it.size in 1..maxBytes) } }
}.getOrNull()

private fun readBoundedNoFollow(file: Path, maxBytes: Int): ByteArray? = runCatching {
    Files.newInputStream(file, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)
}.getOrNull()?.readBounded(maxBytes)

private fun defaultFinalStatusHttpClient(): HttpClient = HttpClient.newBuilder()
    .followRedirects(HttpClient.Redirect.NEVER)
    .connectTimeout(Duration.ofSeconds(2))
    .sslContext(SSLContext.getDefault())
    .sslParameters(SSLParameters().apply {
        protocols = arrayOf("TLSv1.3")
        endpointIdentificationAlgorithm = "HTTPS"
    })
    .build()

private fun finalStatusHttpClientWithCa(caPath: Path): HttpClient {
    val resolved = resolveContainedRegularFile(caPath, allowContainedSymlink = true)
        ?: throw IllegalArgumentException("status CA certificate absent: $caPath")
    val bytes = readBoundedNoFollow(resolved, 65_536)
        ?: throw IllegalArgumentException("status CA certificate unreadable: $caPath")
    val factory = java.security.cert.CertificateFactory.getInstance("X.509")
    val certs = bytes.inputStream().use { factory.generateCertificates(it) }
    require(certs.isNotEmpty()) { "status CA certificate bundle is empty: $caPath" }
    val trustStore = java.security.KeyStore.getInstance(java.security.KeyStore.getDefaultType()).apply {
        load(null, null)
        certs.forEachIndexed { index, cert -> setCertificateEntry("status-ca-$index", cert) }
    }
    val tmf = javax.net.ssl.TrustManagerFactory.getInstance(javax.net.ssl.TrustManagerFactory.getDefaultAlgorithm()).apply {
        init(trustStore)
    }
    val ssl = SSLContext.getInstance("TLSv1.3").apply { init(null, tmf.trustManagers, null) }
    return HttpClient.newBuilder()
        .followRedirects(HttpClient.Redirect.NEVER)
        .connectTimeout(Duration.ofSeconds(2))
        .sslContext(ssl)
        .sslParameters(SSLParameters().apply {
            protocols = arrayOf("TLSv1.3")
            endpointIdentificationAlgorithm = "HTTPS"
        })
        .build()
}

private fun resolveSameOrigin(baseUri: URI, path: String): URI? {
    if (!path.startsWith("/") || path.startsWith("//") || '?' in path || '#' in path || ".." in path) return null
    val resolved = runCatching { baseUri.resolve(path) }.getOrNull() ?: return null
    if (!resolved.scheme.equals(baseUri.scheme, ignoreCase = true) ||
        !resolved.host.equals(baseUri.host, ignoreCase = true) ||
        resolved.port != baseUri.port ||
        resolved.rawQuery != null || resolved.rawFragment != null) {
        return null
    }
    return resolved
}

private fun resolveRelativeUnderDirectory(directory: Path, relativePath: String): Path? {
    if (relativePath.isBlank() || relativePath.startsWith("/") || '\\' in relativePath) return null
    val parsed = runCatching { Path.of(relativePath) }.getOrNull() ?: return null
    if (parsed.isAbsolute || (0 until parsed.nameCount).any { parsed.getName(it).toString().let { name -> name == "." || name == ".." } }) {
        return null
    }
    val normalizedRoot = directory.toAbsolutePath().normalize()
    val candidate = normalizedRoot.resolve(parsed).normalize()
    if (!candidate.startsWith(normalizedRoot) || candidate == normalizedRoot) return null
    return candidate
}

private fun parseFinalManifest(
    bytes: ByteArray,
    profile: CanonicalTrustProfile,
    runId: String,
    requireFileLocations: Boolean,
): ParsedFinalManifest {
    val root = JSON.readTree(bytes) as? ObjectNode ?: error("manifest must be object")
    val allowedFields = setOf("schema_version", "profile_id", "run_id", "final_pid_snapshot", "status_lists", "prior_pid_snapshot")
    require(root.propertyNames().toSet().all { it in allowedFields })
    require(root.integer("schema_version") == 1L &&
        root.text("profile_id") == profile.profileId &&
        root.text("run_id") == runId)
    val snapshotNode = root["final_pid_snapshot"] as? ObjectNode ?: error("missing final_pid_snapshot")
    val snapshotDigest = snapshotNode.text("compact_jws_sha256")
    require(snapshotDigest.matches(Regex("[0-9a-f]{64}")))
    val snapshotLocation = snapshotNode["path"]?.takeIf(JsonNode::isString)?.asString()
    if (requireFileLocations) require(!snapshotLocation.isNullOrBlank())
    val priorHead = (root["prior_pid_snapshot"] as? ObjectNode)?.let { prior ->
        require(prior.propertyNames().toSet() == setOf("sequence", "digest"))
        PriorPidSnapshotHead(prior.integer("sequence") ?: error("missing prior sequence"), prior.text("digest"))
    }
    val listsNode = root["status_lists"] as? ArrayNode ?: error("missing status_lists")
    val entries = linkedMapOf<String, ParsedManifestEntry>()
    val digestRows = mutableListOf<FinalStatusListDigest>()
    for (item in listsNode) {
        val row = item as? ObjectNode ?: error("invalid status list entry")
        val statusType = row.text("status_type")
        val listUri = row.text("list_uri")
        val digest = row.text("compact_jwt_sha256")
        val digestRow = FinalStatusListDigest(statusType, listUri, digest)
        val location = row["path"]?.takeIf(JsonNode::isString)?.asString()
            ?: if (requireFileLocations) error("missing list file path")
            else null
        if (location != null && !requireFileLocations) {
            require(location.startsWith("/") && '?' !in location && '#' !in location)
        }
        val layoutNode = row["layout"] as? ObjectNode ?: error("missing per-index layout")
        val layout = parseLayout(layoutNode)
        require(entries.put(listUri, ParsedManifestEntry(digestRow, location, layout)) == null)
        digestRows += digestRow
    }
    val ordered = digestRows.sortedWith(compareBy(FinalStatusListDigest::statusType, FinalStatusListDigest::listUri))
    FinalStatusListDigest.requireComplete(ordered, runId)
    return ParsedFinalManifest(entries, ordered, snapshotDigest, snapshotLocation, priorHead)
}

internal fun parseLayout(node: ObjectNode): FrozenFinalListLayout {
    if (node.has("encoding") || node.has("bitmap")) {
        require(node.propertyNames().toSet() == setOf("encoding", "bitmap"))
        require(node.text("encoding") == PACKED_LAYOUT_ENCODING)
        val bitmapText = node.text("bitmap")
        val packed = try {
            decodeB64(bitmapText)
        } catch (failure: TrustRefusal) {
            throw IllegalArgumentException("invalid packed layout bitmap", failure)
        }
        require(packed.size == PACKED_LAYOUT_BYTES)
        val assigned = HashSet<Int>()
        val decoyInvalid = HashSet<Int>()
        val decoySuspended = HashSet<Int>()
        for (i in 0 until 16_384) {
            when ((packed[i / 4].toInt() ushr ((i % 4) * 2)) and 3) {
                0 -> Unit
                1 -> assigned.add(i)
                2 -> decoyInvalid.add(i)
                3 -> decoySuspended.add(i)
            }
        }
        return FrozenFinalListLayout(
            assignedIndices = assigned,
            decoyValidIndices = emptySet(),
            decoyInvalidIndices = decoyInvalid,
            decoySuspendedIndices = decoySuspended,
        )
    }
    val allowed = setOf("assigned_indices", "decoy_valid_indices", "decoy_invalid_indices", "decoy_suspended_indices")
    require(node.propertyNames().toSet().all { it in allowed })
    fun indexSet(name: String, required: Boolean = true): Set<Int> {
        val raw = node[name]
        if (raw == null) {
            if (required) error("missing $name") else return emptySet()
        }
        val array = raw as? ArrayNode ?: error("invalid $name")
        val result = HashSet<Int>(array.size())
        for (entry in array) {
            require(entry.isIntegralNumber && entry.canConvertToInt())
            val index = entry.asInt()
            require(index in 0 until 16_384 && result.add(index))
        }
        return result
    }
    val decoyValid = indexSet("decoy_valid_indices", required = false)
    require(decoyValid.isEmpty())
    return FrozenFinalListLayout(
        assignedIndices = indexSet("assigned_indices"),
        decoyValidIndices = decoyValid,
        decoyInvalidIndices = indexSet("decoy_invalid_indices"),
        decoySuspendedIndices = indexSet("decoy_suspended_indices", required = false),
    )
}

internal fun requireFinalTeardownBinding(binding: ObjectNode, context: RunContext): List<FinalStatusListDigest> {
    val digestPattern = Regex("^[0-9a-f]{64}$")
    if (binding.propertyNames().toSet() != setOf("teardown_at", "final_pid_status_snapshot_digest",
            "final_status_list_digests", "final_trusted_time_anchor_digest") ||
        binding.instant("teardown_at") != context.teardown ||
        !binding.text("final_pid_status_snapshot_digest").matches(digestPattern) ||
        !binding.text("final_trusted_time_anchor_digest").matches(digestPattern)) {
        throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
    }
    val rows = binding["final_status_list_digests"] as? ArrayNode
        ?: throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
    try {
        return rows.toList().map { value ->
            val row = value as? ObjectNode ?: throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
            if (row.propertyNames().toSet() != setOf("status_type", "list_uri", "compact_jwt_sha256")) {
                throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID)
            }
            FinalStatusListDigest(row.text("status_type"), row.text("list_uri"), row.text("compact_jwt_sha256"))
        }.also { FinalStatusListDigest.requireComplete(it, context.runId) }
    } catch (failure: IllegalArgumentException) {
        throw TrustRefusal(RefusalCode.RECOVERY_CHAIN_INVALID, failure)
    }
}

private fun ObjectNode.integer(name: String): Long? =
    get(name)?.takeIf { it.isIntegralNumber && it.canConvertToLong() }?.asLong()

internal fun verifyFinalStatusPublication(
    source: FinalStatusPublicationSource,
    profile: CanonicalTrustProfile,
    context: RunContext,
    decision: ObjectNode,
    rows: List<FinalStatusListDigest>,
    snapshotDigest: String,
    bootstrapKeyHistory: ExactBytes? = null,
    expectedPidGenesisDigest: String? = null,
) {
    val refusal = RefusalCode.RECOVERY_CHAIN_INVALID
    fun invalid(): Nothing = throw TrustRefusal(refusal)
    try {
        val signerByType = mapOf(
            "KA_KEY_STORAGE_STATUS" to "ka-status-signer",
            "PID_MDOC" to "pid-status-signer",
            "PID_SD_JWT_VC" to "pid-status-signer",
            "PROOF_OF_AGE_MDOC" to "poa-status-signer",
            "WIA_CLIENT_STATUS" to "wia-status-signer",
        )
        val byUri = rows.associate { it.listUri to it.statusType }
        if (byUri.size != rows.size || byUri.values.toSet() != signerByType.keys || source.expectedLists() != byUri) invalid()
        val history = (decision["key_history"] as? ArrayNode)?.filterIsInstance<ObjectNode>() ?: invalid()
        val keys = signerByType.values.toSet().associateWith { logical ->
            history.single { it.text("logical_key_id") == logical && it.text("state") == "CURRENT" }
        }
        if (bootstrapKeyHistory != null) {
            val pinnedRows = (JSON.readTree(bootstrapKeyHistory.bytes()) as? ArrayNode)?.filterIsInstance<ObjectNode>()
                ?: invalid()
            keys.forEach { (logical, row) ->
                val bootstrapRow = pinnedRows.singleOrNull {
                    it.text("logical_key_id") == logical && it.text("state") == "CURRENT"
                } ?: invalid()
                if (!Jcs.encode(row).contentEquals(Jcs.encode(bootstrapRow))) invalid()
            }
        }
        val bootstrapVerifier = BootstrapVerifier(profile)
        val publicKeys = keys.mapValues { (_, row) ->
            val spki = bootstrapVerifier.verifyJwk(row["public_jwk"] as? ObjectNode ?: invalid())
            if (sha256Hex(spki) != row.text("spki_sha256")) invalid()
            mapOf(row.text("key_version_id") to publicKey(spki))
        }
        fun exact(bytes: ByteArray?, digest: String): ByteArray {
            if (bytes == null || bytes.size !in 1..profile.chainObjectMaximumBytes || sha256Hex(bytes) != digest) invalid()
            return bytes
        }
        val (snapshot, _) = verifyCompact(exact(source.fetchPidSnapshot(snapshotDigest), snapshotDigest),
            setOf("alg", "kid", "typ"), setOf("profile_id", "run_id", "sequence", "issued_at", "expires_at",
                "previous_digest", "pid_mdoc_lists", "pid_sd_jwt_vc_lists"),
            "ES256", "application/vnd.bg-open-wallet.pid-status-snapshot.v1+jws", publicKeys.getValue("pid-status-signer"), refusal)
        val expiry = context.teardown.plus(Duration.ofHours(profile.finalTeardownValidityHours))
        val epoch = snapshot.integer("sequence") ?: invalid()
        if (snapshot.text("profile_id") != context.profileId || snapshot.text("run_id") != context.runId ||
            snapshot.instant("issued_at") != context.teardown || snapshot.instant("expires_at") != expiry ||
            epoch !in 1..9_007_199_254_740_991L || !snapshot.text("previous_digest").matches(Regex("[0-9a-f]{64}")) ||
            snapshot.text("previous_digest") == profile.emptyChainValue) invalid()
        val priorPidHead = source.priorPidSnapshotHead()
        if (priorPidHead == null) {
            if (source.requirePriorPidSnapshot) invalid()
        } else {
            if (epoch != priorPidHead.sequence + 1L || snapshot.text("previous_digest") != priorPidHead.digest) invalid()
            if (priorPidHead.sequence == 0L && expectedPidGenesisDigest != null &&
                priorPidHead.digest != expectedPidGenesisDigest) invalid()
        }
        for ((field, type) in mapOf("pid_mdoc_lists" to "PID_MDOC", "pid_sd_jwt_vc_lists" to "PID_SD_JWT_VC")) {
            val membership = snapshot[field] as? ArrayNode ?: invalid()
            val expected = rows.filter { it.statusType == type }
            if (membership.size() != expected.size) invalid()
            membership.zip(expected).forEach { (node, row) ->
                val member = node as? ObjectNode ?: invalid()
                if (member.propertyNames().toSet() != setOf("uri", "compact_jws_sha256") ||
                    member.text("uri") != row.listUri || member.text("compact_jws_sha256") != row.compactJwtSha256) invalid()
            }
        }
        val layouts = rows.associate { it.listUri to source.expectedListLayout(it.listUri) }
        val nonNullLayouts = layouts.values.count { it != null }
        if (source.requirePerIndexLayout && nonNullLayouts != rows.size) invalid()
        if (nonNullLayouts != 0 && nonNullLayouts != rows.size) invalid()
        for (row in rows) {
            val logical = signerByType.getValue(row.statusType)
            val pid = logical == "pid-status-signer"
            val compact = exact(source.fetchList(row.listUri, row.compactJwtSha256), row.compactJwtSha256)
            val (payload, _) = verifyCompact(compact, setOf("alg", "kid", "typ", "x5c"),
                setOf("iss", "sub", "iat", "exp", "ttl", "status_list", "profile_id", "run_id") +
                    if (pid) setOf("pid_status_epoch") else emptySet(),
                "ES256", "statuslist+jwt", publicKeys.getValue(logical), refusal)
            val header = JSON.readTree(decodeB64(compact.toString(Charsets.US_ASCII).substringBefore('.')))
            val der = java.util.Base64.getDecoder().decode((header["x5c"] as? ArrayNode)?.single()?.asString() ?: invalid())
            if (sha256Hex(der) != keys.getValue(logical).text("certificate_der_sha256") ||
                payload.text("iss") != "https://status.bg-open-wallet.test" || payload.text("sub") != row.listUri ||
                payload.text("profile_id") != context.profileId || payload.text("run_id") != context.runId ||
                payload.integer("iat") != context.teardown.epochSecond ||
                payload.integer("exp") != expiry.epochSecond ||
                payload.integer("ttl") != 900L ||
                pid && payload.integer("pid_status_epoch") != epoch) invalid()
            val bits = if (pid) 2 else 1
            val statusList = payload["status_list"] as? ObjectNode ?: invalid()
            if (statusList.propertyNames().toSet() != setOf("bits", "lst") ||
                statusList.integer("bits") != bits.toLong()) invalid()
            requireFinalStatusPacking(statusList.text("lst"), bits, layouts[row.listUri])
        }
    } catch (failure: TrustRefusal) {
        throw failure
    } catch (failure: Exception) {
        throw TrustRefusal(refusal, failure)
    }
}
