package bg.openwallet.statusservice

import bg.openwallet.infra.keys.FinalStatusListDigest
import org.springframework.http.CacheControl
import org.springframework.http.MediaType
import org.springframework.web.reactive.function.server.ServerRequest
import org.springframework.web.reactive.function.server.ServerResponse
import reactor.core.publisher.Mono
import reactor.core.scheduler.Schedulers
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.util.concurrent.TimeUnit

class StatusHttpHandler(
    private val chain: PairSnapshotChain,
    private val runId: String,
    private val objectStore: PublishedObjectStore? = null,
    private val issuer: String = "https://status.bg-open-wallet.test",
    private val clock: Clock = Clock.systemUTC(),
    private val plannedTeardown: Instant? = null,
    private val finalReader: R2dbcFinalPublicationReader? = null,
    private val walletStatusLists: WalletStatusListService? = null,
    private val seal: PrivateOperationSeal? = null,
    private val finalTrustCommitted: (String?, List<FinalStatusListDigest>) -> Boolean = { _, _ -> false },
) {
    @Volatile private var verifiedFinalDigest: String? = null
    @Volatile private var verifiedFinalStatusDigests: List<FinalStatusListDigest>? = null

    private fun hasQuery(request: ServerRequest): Boolean =
        runCatching { request.uri().rawQuery != null }.getOrDefault(false)

    private fun hasAmbientCredential(request: ServerRequest): Boolean {
        val headers = request.headers().asHttpHeaders()
        return headers.containsHeader("Authorization") || headers.containsHeader("Cookie") || headers.containsHeader("DPoP")
    }

    @Synchronized
    private fun isFinalTrustCommitted(now: Instant): Boolean {
        val teardown = plannedTeardown ?: return false
        if (now < teardown) return false
        val final = preparedFinalHead(now)
        val digest = final?.let { sha256Hex(it.compact.bytes()) }
        val currentStatusDigests = if (final == null) emptyList() else finalReader?.statusDigests().orEmpty()
        val warmHit = digest != null && verifiedFinalDigest == digest
        val trusted = runCatching {
            if (warmHit) {
                if (finalReader != null) {
                    val expectedDigests = verifiedFinalStatusDigests
                        ?: throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
                    if (currentStatusDigests != expectedDigests) {
                        throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
                    }
                    FinalStatusListDigest.requireComplete(currentStatusDigests, runId)
                }
                true
            } else {
                finalTrustCommitted(digest, currentStatusDigests)
            }
        }.getOrElse { throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE, it) }
        if (trusted || verifiedFinalDigest != null) {
            if (!trusted || final == null) {
                throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
            }
            if (!warmHit && finalReader != null) {
                runCatching { FinalStatusListDigest.requireComplete(currentStatusDigests, runId) }
                    .getOrElse { throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE, it) }
            }
            requireFinalPidObjects(final)
            verifiedFinalDigest = digest
            if (finalReader != null) verifiedFinalStatusDigests = currentStatusDigests
            return true
        }
        return false
    }

    @Synchronized
    private fun pidHead(target: Long? = null): PairSnapshotHead {
        val now = clock.instant()
        val teardown = plannedTeardown
        if (teardown != null && now >= teardown) {
            if (isFinalTrustCommitted(now)) {
                val final = preparedFinalHead(now) ?: throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
                if (target != null && target != final.sequence) {
                    throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
                }
                return final
            }
            return chain.ordinaryHeadOrNull()?.takeIf {
                now < it.expiresAt && (target == null || target <= it.sequence) && it.compact.bytes().size <= 262_144
            } ?: throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
        }
        if (target == null || target >= chain.size()) runCatching { chain.resync() }
        val head = if (target == null) chain.currentOrdinary()
        else chain.ordinaryHeadOrNull() ?: throw StatusRefusal(RefusalCode.CHAIN_INVALID)
        if (target != null && target > head.sequence || head.issuedAt > now) throw StatusRefusal(RefusalCode.CHAIN_INVALID)
        if (teardown != null && clock.instant() >= teardown) return pidHead(target)
        return head
    }

    private fun preparedFinalHead(now: Instant): PairSnapshotHead? {
        val teardown = plannedTeardown ?: return null
        if (now < teardown) return null
        val expiry = teardown.plus(Duration.ofDays(31))
        if (now >= expiry) throw StatusRefusal(RefusalCode.TEARDOWN_SEALED)
        val final = chain.finalHeadOrNull() ?: run {
            runCatching { chain.resync() }.getOrElse { throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE, it) }
            chain.finalHeadOrNull()
        }
        if (final != null && (final.issuedAt != teardown || final.expiresAt != expiry)) {
            throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
        }
        return final
    }

    private fun requireFinalPidObjects(head: PairSnapshotHead) {
        val payload = compactPayload(head.compact.bytes()) ?: throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
        val seen = mutableSetOf<String>()
        for (lane in PidStatusLane.entries) {
            val rows = payload[lane.snapshotField]
            if (rows == null || !rows.isArray || rows.isEmpty) throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
            for (row in rows) {
                val uri = row["uri"]?.asString()?.takeIf { lane.isCanonicalUri(runId, it, issuer) && seen.add(it) }
                    ?: throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
                val digest = row["compact_jws_sha256"]?.asString()
                    ?: throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
                val list = objectStore?.get(digest) ?: finalReader?.statusObject(uri)
                    ?: throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
                if (sha256Hex(list.bytes()) != digest) throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
            }
        }
    }

    private fun compactPayload(bytes: ByteArray): tools.jackson.databind.JsonNode? {
        val segments = bytes.toString(Charsets.US_ASCII).split('.')
        if (segments.size != 3) return null
        return runCatching { JSON.readTree(decodeB64(segments[1])) }.getOrNull()
    }

    private fun pidReadError(failure: StatusRefusal, defaultStatus: Int): Mono<ServerResponse> {
        val status = when (failure.code) {
            RefusalCode.TEARDOWN_SEALED -> 410
            RefusalCode.SNAPSHOT_INCOMPLETE -> 503
            else -> defaultStatus
        }
        return ServerResponse.status(status).cacheControl(CacheControl.noStore()).build()
    }

    private fun requireStillServeable(head: PairSnapshotHead) {
        val now = clock.instant()
        if (plannedTeardown != null && !now.isBefore(plannedTeardown)) {
            if (!now.isBefore(head.expiresAt)) {
                val error = if (head.issuedAt == plannedTeardown) RefusalCode.TEARDOWN_SEALED else RefusalCode.SNAPSHOT_INCOMPLETE
                throw StatusRefusal(error)
            }
        }
    }

    fun current(request: ServerRequest): Mono<ServerResponse> {
        if (request.pathVariable("run_id") != runId) return ServerResponse.notFound().build()
        if (hasQuery(request)) return ServerResponse.badRequest().build()
        return Mono.fromCallable {
            pidHead()
        }.subscribeOn(Schedulers.boundedElastic())
            .flatMap { head ->
                requireStillServeable(head)
                if (verifiedFinalDigest != null && head.issuedAt != plannedTeardown) {
                    throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
                }
                ServerResponse.ok()
                    .contentType(MediaType.parseMediaType("application/vnd.bg-open-wallet.signed-chain-object.v1+jws"))
                    .cacheControl(CacheControl.noCache().mustRevalidate())
                    .bodyValue(head.compact.bytes())
            }
            .onErrorResume(StatusRefusal::class.java) { pidReadError(it, 503) }
    }

    fun preparedPidSnapshot(request: ServerRequest): Mono<ServerResponse> {
        val digest = request.pathVariable("digest")
        if (hasAmbientCredential(request)) {
            return ServerResponse.badRequest().cacheControl(CacheControl.noStore()).build()
        }
        if (request.pathVariable("run_id") != runId || hasQuery(request) || !DIGEST_PATTERN.matches(digest)) {
            return ServerResponse.notFound().cacheControl(CacheControl.noStore()).build()
        }
        return Mono.fromCallable {
            preparedFinalHead(clock.instant())?.takeIf { sha256Hex(it.compact.bytes()) == digest }
        }.subscribeOn(Schedulers.boundedElastic()).flatMap { head ->
            requireStillServeable(head)
            val bytes = head.compact.bytes()
            if (bytes.size > MAX_COMPACT_OBJECT_BYTES) {
                throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
            }
            ServerResponse.ok()
                .contentType(MediaType.parseMediaType("application/vnd.bg-open-wallet.signed-chain-object.v1+jws"))
                .cacheControl(CacheControl.noCache().mustRevalidate())
                .bodyValue(bytes)
        }.switchIfEmpty(ServerResponse.notFound().cacheControl(CacheControl.noStore()).build())
            .onErrorResume(StatusRefusal::class.java) { pidReadError(it, 503) }
    }

    fun finalPublicationManifest(request: ServerRequest): Mono<ServerResponse> {
        if (hasQuery(request) || hasAmbientCredential(request)) {
            return ServerResponse.badRequest().cacheControl(CacheControl.noStore()).build()
        }
        if (request.pathVariable("run_id") != runId) {
            return ServerResponse.notFound().cacheControl(CacheControl.noStore()).build()
        }
        val reader = finalReader ?: return ServerResponse.notFound().cacheControl(CacheControl.noStore()).build()
        return Mono.fromCallable {
            val now = clock.instant()
            val teardown = plannedTeardown
            if (teardown != null) {
                if (now.isBefore(teardown)) return@fromCallable null
                if (!now.isBefore(teardown.plus(Duration.ofDays(31)))) {
                    throw StatusRefusal(RefusalCode.TEARDOWN_SEALED)
                }
            }
            val manifest = reader.loadPreparedManifestData() ?: return@fromCallable null
            if (teardown != null && (manifest.issuedAt != teardown || manifest.expiresAt != teardown.plus(Duration.ofDays(31)))) {
                throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
            }
            if (!now.isBefore(manifest.expiresAt)) {
                throw StatusRefusal(RefusalCode.TEARDOWN_SEALED)
            }
            val root = JSON.createObjectNode()
                .put("schema_version", 1)
                .put("profile_id", manifest.profileId)
                .put("run_id", manifest.runId)
                .set(
                    "final_pid_snapshot",
                    JSON.createObjectNode()
                        .put("compact_jws_sha256", manifest.pidSnapshotDigest)
                        .put("path", "/pid-pair-snapshot/v1/$runId/objects/${manifest.pidSnapshotDigest}.jws"),
                )
            manifest.priorPidSnapshot?.let { (sequence, priorDigest) ->
                root.set(
                    "prior_pid_snapshot",
                    JSON.createObjectNode()
                        .put("sequence", sequence)
                        .put("digest", priorDigest),
                )
            }
            val statusLists = JSON.createArrayNode()
            manifest.statusLists.forEach { row ->
                val layoutNode = normalizeFinalLayoutNode(row.layoutJson)
                statusLists.add(
                    JSON.createObjectNode()
                        .put("status_type", row.statusType)
                        .put("list_uri", row.listUri)
                        .put("compact_jwt_sha256", row.compactJwtSha256)
                        .put("path", "/final-publication/v1/$runId/objects/${row.compactJwtSha256}.jwt")
                        .set("layout", layoutNode),
                )
            }
            root.set("status_lists", statusLists)
            val encoded = Jcs.encode(root)
            if (encoded.size > MAX_FINAL_MANIFEST_BYTES) {
                throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
            }
            encoded
        }.subscribeOn(Schedulers.boundedElastic()).flatMap { bytes ->
            ServerResponse.ok()
                .contentType(MediaType.APPLICATION_JSON)
                .cacheControl(CacheControl.noCache().mustRevalidate())
                .bodyValue(bytes)
        }.switchIfEmpty(ServerResponse.notFound().cacheControl(CacheControl.noStore()).build())
            .onErrorResume(StatusRefusal::class.java) { pidReadError(it, 503) }
    }

    fun finalPublicationObject(request: ServerRequest): Mono<ServerResponse> {
        if (hasQuery(request) || hasAmbientCredential(request)) {
            return ServerResponse.badRequest().cacheControl(CacheControl.noStore()).build()
        }
        val digest = request.pathVariable("digest")
        if (request.pathVariable("run_id") != runId || !DIGEST_PATTERN.matches(digest)) {
            return ServerResponse.notFound().cacheControl(CacheControl.noStore()).build()
        }
        val reader = finalReader ?: return ServerResponse.notFound().cacheControl(CacheControl.noStore()).build()
        return Mono.fromCallable {
            val now = clock.instant()
            val teardown = plannedTeardown
            if (teardown != null) {
                if (now.isBefore(teardown)) return@fromCallable null
                if (!now.isBefore(teardown.plus(Duration.ofDays(31)))) {
                    throw StatusRefusal(RefusalCode.TEARDOWN_SEALED)
                }
            }
            val stored = reader.statusObjectByDigest(digest) ?: return@fromCallable null
            val bytes = stored.bytes()
            if (bytes.size > MAX_COMPACT_OBJECT_BYTES || sha256Hex(bytes) != digest) {
                throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
            }
            val maxAge = remainingCacheSeconds(bytes, clock.instant(), isFinal = true)
            bytes to maxAge
        }.subscribeOn(Schedulers.boundedElastic()).flatMap { (bytes, maxAge) ->
            val cache = if (maxAge >= 1L) CacheControl.maxAge(maxAge, TimeUnit.SECONDS).cachePublic().mustRevalidate()
            else CacheControl.noStore()
            ServerResponse.ok()
                .contentType(MediaType.parseMediaType("application/statuslist+jwt"))
                .cacheControl(cache)
                .bodyValue(bytes)
        }.switchIfEmpty(ServerResponse.notFound().cacheControl(CacheControl.noStore()).build())
            .onErrorResume(StatusRefusal::class.java) { pidReadError(it, 503) }
    }

    fun chainPage(request: ServerRequest): Mono<ServerResponse> {
        if (request.pathVariable("run_id") != runId) return ServerResponse.notFound().build()
        if (hasQuery(request)) return ServerResponse.badRequest().build()
        val first = try {
            request.pathVariable("first_sequence").toLong()
        } catch (_: IllegalArgumentException) {
            return ServerResponse.badRequest().build()
        }
        val target = try {
            request.pathVariable("target_head_sequence").toLong()
        } catch (_: IllegalArgumentException) {
            return ServerResponse.badRequest().build()
        }
        return Mono.fromCallable {
            val head = pidHead(target)
            head to Jcs.encode(chain.chainPage(first, target))
        }
            .subscribeOn(Schedulers.boundedElastic())
            .flatMap { (head, encoded) ->
                requireStillServeable(head)
                ServerResponse.ok()
                    .contentType(MediaType.parseMediaType("application/vnd.bg-open-wallet.signed-chain.v1+jcs"))
                    .cacheControl(CacheControl.noCache().mustRevalidate())
                    .bodyValue(encoded)
            }
            .onErrorResume(StatusRefusal::class.java) { pidReadError(it, 400) }
            .onErrorResume(IllegalArgumentException::class.java) { ServerResponse.badRequest().build() }
    }

    fun successorsPage(request: ServerRequest): Mono<ServerResponse> {
        if (request.pathVariable("run_id") != runId) return ServerResponse.notFound().build()
        if (hasQuery(request)) return ServerResponse.badRequest().build()
        val after = try {
            request.pathVariable("after_sequence").toLong()
        } catch (_: IllegalArgumentException) {
            return ServerResponse.badRequest().build()
        }
        val target = try {
            request.pathVariable("target_head_sequence").toLong()
        } catch (_: IllegalArgumentException) {
            return ServerResponse.badRequest().build()
        }
        return Mono.fromCallable {
            val head = pidHead(target)
            head to Jcs.encode(chain.successorsPage(after, target))
        }
            .subscribeOn(Schedulers.boundedElastic())
            .flatMap { (head, encoded) ->
                requireStillServeable(head)
                ServerResponse.ok()
                    .contentType(MediaType.parseMediaType("application/vnd.bg-open-wallet.signed-chain.v1+jcs"))
                    .cacheControl(CacheControl.noCache().mustRevalidate())
                    .bodyValue(encoded)
            }
            .onErrorResume(StatusRefusal::class.java) { pidReadError(it, 400) }
            .onErrorResume(IllegalArgumentException::class.java) { ServerResponse.badRequest().build() }
    }

    fun pidStatusList(request: ServerRequest, lane: PidStatusLane): Mono<ServerResponse> {
        if (request.uri().rawQuery != null) return ServerResponse.notFound().build()
        val pathRunId = request.pathVariable("run_id")
        val listId = request.pathVariable("list_id")
        if (pathRunId != runId || !PidStatusLane.isCanonicalListId(listId)) {
            return ServerResponse.notFound().build()
        }
        val store = objectStore
        if (store == null && finalReader == null) return ServerResponse.notFound().build()
        val uri = lane.runPrefix(runId, issuer) + listId
        return Mono.fromCallable {
            // Always route through pidHead() so ordinary public PID list URLs stay on pre-teardown bytes
            // until finalTrustCommitted flips true, then switch atomically to final tombstones.
            val head = pidHead()
            val isFinal = plannedTeardown == head.issuedAt || chain.finalHeadOrNull()?.sequence == head.sequence
            val digest = digestInHead(head, lane.snapshotField, uri) ?: return@fromCallable null
            val stored = store?.get(digest)
                ?: (if (isFinal) finalReader?.statusObject(uri) else null)
                ?: throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
            val bytes = stored.bytes()
            if (sha256Hex(bytes) != digest) throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
            val responseNow = clock.instant()
            val maxAge = remainingCacheSeconds(bytes, responseNow, isFinal)
            Triple(head, bytes, maxAge)
        }.subscribeOn(Schedulers.boundedElastic()).flatMap { (head, bytes, maxAge) ->
            requireStillServeable(head)
            val cache = if (maxAge >= 1L) CacheControl.maxAge(maxAge, TimeUnit.SECONDS).cachePublic().mustRevalidate()
            else CacheControl.noStore()
            ServerResponse.ok()
                .contentType(MediaType.parseMediaType("application/statuslist+jwt"))
                .cacheControl(cache)
                .bodyValue(bytes)
        }.switchIfEmpty(ServerResponse.notFound().build())
            .onErrorResume(StatusRefusal::class.java) { failure ->
                val status = if (failure.code == RefusalCode.TEARDOWN_SEALED) 410 else 503
                ServerResponse.status(status).cacheControl(CacheControl.noStore()).build()
            }
    }

    fun walletStatusList(request: ServerRequest, type: StatusListType): Mono<ServerResponse> {
        if (request.uri().rawQuery != null) return ServerResponse.notFound().build()
        val pathRunId = request.pathVariable("run_id")
        val listId = request.pathVariable("list_id")
        if (pathRunId != runId || !PidStatusLane.isCanonicalListId(listId)) {
            return ServerResponse.notFound().build()
        }
        val lane = when (type) {
            StatusListType.WIA_CLIENT_STATUS -> "wia"
            StatusListType.KA_KEY_STORAGE_STATUS -> "ka"
            else -> return ServerResponse.notFound().build()
        }
        val uri = "${issuer.trimEnd('/')}/$lane/v1/$runId/$listId"
        return Mono.fromCallable {
            val now = clock.instant()
            if (isFinalTrustCommitted(now)) {
                val expectedDigest = verifiedFinalStatusDigests?.singleOrNull { it.listUri == uri }?.compactJwtSha256
                val tombstone = runCatching {
                    if (walletStatusLists != null) walletStatusLists.loadFinalTombstone(type, uri)
                    else finalReader?.statusObject(uri)
                }.getOrElse { throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE, it) }
                    ?: throw StatusRefusal(if (expectedDigest != null) RefusalCode.SNAPSHOT_INCOMPLETE else RefusalCode.TEARDOWN_SEALED)
                val bytes = tombstone.bytes()
                if (expectedDigest != null && sha256Hex(bytes) != expectedDigest) {
                    throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
                }
                val maxAge = remainingCacheSeconds(bytes, clock.instant(), isFinal = true)
                return@fromCallable bytes to maxAge
            }
            val sealedNow = seal?.isOpen() == false || (plannedTeardown != null && !now.isBefore(plannedTeardown))
            if (sealedNow) {
                // Before trust commit, ordinary public WIA/KA URLs MUST NOT expose prepared final tombstones;
                // continue serving still-unexpired pre-teardown ordinary bytes until finalTrustCommitted flips.
                val ordinary = walletStatusLists?.loadLastPublishedOrdinary(type, uri)
                    ?: throw StatusRefusal(RefusalCode.TEARDOWN_SEALED)
                val bytes = ordinary.compact.bytes()
                val maxAge = remainingCacheSeconds(bytes, clock.instant(), isFinal = false)
                return@fromCallable bytes to maxAge
            }
            val service = walletStatusLists ?: throw StatusRefusal(RefusalCode.SIGNER_UNAVAILABLE)
            val published = service.publish(type, uri, listId, now) ?: return@fromCallable null
            val bytes = published.compact.bytes()
            val responseNow = clock.instant()
            if (plannedTeardown != null && !responseNow.isBefore(plannedTeardown)) {
                throw StatusRefusal(RefusalCode.TEARDOWN_SEALED)
            }
            val maxAge = remainingCacheSeconds(bytes, responseNow, isFinal = false)
            bytes to maxAge
        }.subscribeOn(Schedulers.boundedElastic()).flatMap { (bytes, maxAge) ->
            val cache = if (maxAge >= 1L) CacheControl.maxAge(maxAge, TimeUnit.SECONDS).cachePublic().mustRevalidate()
            else CacheControl.noStore()
            ServerResponse.ok()
                .contentType(MediaType.parseMediaType("application/statuslist+jwt"))
                .cacheControl(cache)
                .bodyValue(bytes)
        }.switchIfEmpty(ServerResponse.notFound().build())
            .onErrorResume(StatusRefusal::class.java) { failure ->
                val status = if (failure.code == RefusalCode.TEARDOWN_SEALED) 410 else 503
                ServerResponse.status(status).cacheControl(CacheControl.noStore()).build()
            }
    }

    private fun digestInHead(head: PairSnapshotHead, field: String, uri: String): String? {
        val payload = compactPayload(head.compact.bytes()) ?: return null
        val rows = payload[field] ?: return null
        if (!rows.isArray) return null
        for (row in rows) {
            if (row["uri"]?.asString() == uri) return row["compact_jws_sha256"]?.asString()
        }
        return null
    }

    private fun remainingCacheSeconds(compactBytes: ByteArray, now: Instant, isFinal: Boolean): Long {
        val segments = compactBytes.toString(Charsets.US_ASCII).split('.')
        if (segments.size != 3) return 0L
        val payload = runCatching { JSON.readTree(decodeB64(segments[1])) }.getOrNull() ?: return 0L
        val iat = payload["iat"]?.takeIf { it.isIntegralNumber }?.asLong() ?: return 0L
        val exp = payload["exp"]?.takeIf { it.isIntegralNumber }?.asLong() ?: return 0L
        val ttl = payload["ttl"]?.takeIf { it.isIntegralNumber }?.asLong() ?: STATUS_TTL_SECONDS
        val expDeadline = Instant.ofEpochSecond(exp)
        if (!now.isBefore(expDeadline)) {
            if (isFinal) throw StatusRefusal(RefusalCode.TEARDOWN_SEALED)
            throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
        }
        if (isFinal) {
            return minOf(ttl, Duration.between(now, expDeadline).seconds).coerceAtLeast(0L)
        }
        val ttlDeadline = Instant.ofEpochSecond(iat).plusSeconds(ttl)
        var effectiveDeadline = minOf(ttlDeadline, expDeadline)
        plannedTeardown?.let { effectiveDeadline = minOf(effectiveDeadline, it) }
        return Duration.between(now, effectiveDeadline).seconds.coerceAtLeast(0L)
    }

    private companion object {
        val DIGEST_PATTERN = Regex("[0-9a-f]{64}")
        const val MAX_COMPACT_OBJECT_BYTES = 262_144
        const val MAX_FINAL_MANIFEST_BYTES = 16 * 1024 * 1024
    }
}
