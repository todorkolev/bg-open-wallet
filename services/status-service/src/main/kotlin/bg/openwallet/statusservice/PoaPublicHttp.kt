package bg.openwallet.statusservice

import org.springframework.core.io.buffer.DataBufferUtils
import org.springframework.http.CacheControl
import org.springframework.http.HttpHeaders
import org.springframework.http.HttpMethod
import org.springframework.http.MediaType
import org.springframework.r2dbc.connection.R2dbcTransactionManager
import org.springframework.r2dbc.core.DatabaseClient
import org.springframework.transaction.reactive.TransactionalOperator
import org.springframework.web.reactive.function.server.RequestPredicates.GET
import org.springframework.web.reactive.function.server.RequestPredicates.path
import org.springframework.web.reactive.function.server.RouterFunction
import org.springframework.web.reactive.function.server.RouterFunctions
import org.springframework.web.reactive.function.server.ServerRequest
import org.springframework.web.reactive.function.server.ServerResponse
import reactor.core.publisher.Mono
import reactor.core.scheduler.Schedulers
import tools.jackson.databind.JsonNode
import tools.jackson.databind.node.ObjectNode
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECFieldFp
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.time.Duration
import java.time.Instant
import java.util.concurrent.TimeUnit

internal const val POA_RETIREMENT_REQUEST_CONTENT_TYPE =
    "application/vnd.bg-open-wallet.proof-of-age-generation-retirement-request.v1+json"
internal const val POA_RETIREMENT_RESPONSE_CONTENT_TYPE =
    "application/vnd.bg-open-wallet.proof-of-age-generation-retirement-response.v1+json"
internal const val POA_RETIREMENT_RECEIPT_TYP =
    "application/vnd.bg-open-wallet.proof-of-age-generation-retirement-authorization+jwt"
internal const val POA_RETIREMENT_DOMAIN = "BGOW_PROOF_OF_AGE_GENERATION_RETIREMENT_AUTHORIZATION_V1"
internal const val POA_RETIREMENT_PADDED_BYTES = 32_768
internal const val POA_RETIREMENT_RELEASE_WINDOW_MS = 5_000L
internal const val POA_RETIREMENT_RELEASE_WINDOW_MAX_MS = 5_100L
private const val POA_RETIREMENT_DRAIN_BARRIER_SECONDS = 120L
private const val POA_RETIREMENT_BODY_READ_TIMEOUT_SECONDS = 30L
private const val POA_PUBLIC_PROFILE = "synthetic-proof-of-age-mdoc-v1"
private const val POA_PUBLIC_BATCH_SIZE = 30
private val POA_RETIREMENT_HEADERS = listOf(
    "host", "authorization", "dpop", "content-type", "content-encoding", "accept-encoding", "content-length", "cache-control",
)
internal val POA_RETIREMENT_H2_HEADERS = listOf(
    ":method", ":scheme", ":authority", ":path",
    "authorization", "dpop", "content-type", "content-encoding", "accept-encoding", "content-length", "cache-control",
)
internal val STATUS_H2_WIRE_HEADER_ORDER_ATTR: io.netty.util.AttributeKey<List<String>> =
    io.netty.util.AttributeKey.valueOf("bgow.status.h2.wireHeaderOrder")
private val STATUS_H2_STREAM_HEADER_ORDER_ATTR: io.netty.util.AttributeKey<java.util.concurrent.ConcurrentHashMap<Int, List<String>>> =
    io.netty.util.AttributeKey.valueOf("bgow.status.h2.streamHeaderOrders")

private val STATUS_H2_CONNECTION_PREFACE: ByteArray = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".toByteArray(Charsets.US_ASCII)
private const val MAX_STATUS_H2_SPY_BUFFER_BYTES = 262_144

private class StatusH2WireHeaderOrderSpy : io.netty.channel.ChannelInboundHandlerAdapter() {
    private var prefaceMatched = 0
    private var failed = false
    private var frameReader: io.netty.handler.codec.http2.DefaultHttp2FrameReader? = null
    private var spyBuffer: io.netty.buffer.ByteBuf? = null

    private fun releaseResources() {
        spyBuffer?.let { if (it.refCnt() > 0) it.release() }
        spyBuffer = null
        frameReader?.close()
        frameReader = null
    }

    override fun channelRead(ctx: io.netty.channel.ChannelHandlerContext, msg: Any) {
        if (!failed && msg is io.netty.buffer.ByteBuf && msg.isReadable) {
            val dup = msg.duplicate()
            if (prefaceMatched < STATUS_H2_CONNECTION_PREFACE.size) {
                while (prefaceMatched < STATUS_H2_CONNECTION_PREFACE.size && dup.isReadable) {
                    if (dup.readByte() != STATUS_H2_CONNECTION_PREFACE[prefaceMatched]) {
                        releaseResources()
                        if (ctx.pipeline().context(this) != null) ctx.pipeline().remove(this)
                        ctx.fireChannelRead(msg)
                        return
                    }
                    prefaceMatched++
                }
            }
            if (prefaceMatched == STATUS_H2_CONNECTION_PREFACE.size && dup.isReadable) {
                try {
                    val orders = ctx.channel().attr(STATUS_H2_STREAM_HEADER_ORDER_ATTR).get()
                        ?: java.util.concurrent.ConcurrentHashMap<Int, List<String>>().also {
                            ctx.channel().attr(STATUS_H2_STREAM_HEADER_ORDER_ATTR).set(it)
                        }
                    val reader = frameReader ?: io.netty.handler.codec.http2.DefaultHttp2FrameReader(false).also { frameReader = it }
                    val buf = spyBuffer ?: ctx.alloc().buffer(minOf(dup.readableBytes(), 4096)).also { spyBuffer = it }
                    if (buf.readableBytes() + dup.readableBytes() > MAX_STATUS_H2_SPY_BUFFER_BYTES) {
                        failed = true
                        releaseResources()
                    } else {
                        buf.writeBytes(dup)
                        val listener = object : io.netty.handler.codec.http2.Http2FrameAdapter() {
                            override fun onHeadersRead(
                                lCtx: io.netty.channel.ChannelHandlerContext,
                                streamId: Int,
                                headers: io.netty.handler.codec.http2.Http2Headers,
                                padding: Int,
                                endStream: Boolean,
                            ) {
                                orders.putIfAbsent(streamId, headers.map { it.key.toString().lowercase() })
                            }

                            override fun onHeadersRead(
                                lCtx: io.netty.channel.ChannelHandlerContext,
                                streamId: Int,
                                headers: io.netty.handler.codec.http2.Http2Headers,
                                streamDependency: Int,
                                weight: Short,
                                exclusive: Boolean,
                                padding: Int,
                                endStream: Boolean,
                            ) {
                                orders.putIfAbsent(streamId, headers.map { it.key.toString().lowercase() })
                            }
                        }
                        reader.readFrame(ctx, buf, listener)
                        buf.discardSomeReadBytes()
                    }
                } catch (_: Throwable) {
                    failed = true
                    releaseResources()
                }
            }
        }
        ctx.fireChannelRead(msg)
    }

    override fun channelInactive(ctx: io.netty.channel.ChannelHandlerContext) {
        ctx.channel().attr(STATUS_H2_STREAM_HEADER_ORDER_ATTR).get()?.clear()
        releaseResources()
        ctx.fireChannelInactive()
    }

    override fun handlerRemoved(ctx: io.netty.channel.ChannelHandlerContext) {
        releaseResources()
    }
}

internal fun installStatusH2HeaderOrderRecorder(
    httpServer: reactor.netty.http.server.HttpServer,
): reactor.netty.http.server.HttpServer {
    val protocols = if (httpServer.configuration().isSecure) {
        arrayOf(reactor.netty.http.HttpProtocol.HTTP11, reactor.netty.http.HttpProtocol.H2)
    } else {
        arrayOf(reactor.netty.http.HttpProtocol.HTTP11, reactor.netty.http.HttpProtocol.H2C)
    }
    return httpServer.protocol(*protocols).doOnChannelInit { _, channel, _ ->
        val pipeline = channel.pipeline()
        if (pipeline.get("bgowStatusH2WireHeaderOrderSpy") != null) return@doOnChannelInit
        val sslCtx = pipeline.context(io.netty.handler.ssl.SslHandler::class.java)
        if (sslCtx != null) {
            pipeline.addAfter(sslCtx.name(), "bgowStatusH2WireHeaderOrderSpy", StatusH2WireHeaderOrderSpy())
        } else {
            pipeline.addFirst("bgowStatusH2WireHeaderOrderSpy", StatusH2WireHeaderOrderSpy())
        }
    }
}
private val poaRetirementWorkers = Schedulers.newBoundedElastic(16, 16, "poa-retirement")
private val POA_LIST_NUMBER_PATTERN = Regex("^[1-9][0-9]{0,9}$")

internal object PoaBgowPad {
    private val magic = "BGOWPAD1".toByteArray(StandardCharsets.US_ASCII)
    private const val PREFIX = 12

    fun encode(inner: ByteArray, size: Int, random: SecureRandom): ByteArray {
        require(inner.size <= size - PREFIX) { "inner payload exceeds padded envelope" }
        val result = ByteArray(size)
        magic.copyInto(result)
        ByteBuffer.wrap(result, 8, 4).putInt(inner.size)
        inner.copyInto(result, PREFIX)
        if (PREFIX + inner.size < size) {
            ByteArray(size - PREFIX - inner.size).also(random::nextBytes).copyInto(result, PREFIX + inner.size)
        }
        return result
    }

    fun decode(bytes: ByteArray, size: Int): ByteArray {
        if (bytes.size != size || !bytes.copyOfRange(0, 8).contentEquals(magic)) {
            throw StatusRefusal(RefusalCode.INVALID_WIRE)
        }
        val length = ByteBuffer.wrap(bytes, 8, 4).int
        if (length < 0 || length > size - PREFIX) {
            throw StatusRefusal(RefusalCode.INVALID_WIRE)
        }
        return bytes.copyOfRange(PREFIX, PREFIX + length)
    }
}

/** Publishes and caches signed IETF Token Status Lists for allocated PoA lists backed by PostgreSQL. */
internal class PoaStatusListService(
    private val profileId: String,
    private val runId: String,
    private val issuer: String,
    private val plannedTeardown: Instant?,
    private val poaSigner: ProjectionSigner,
    private val authority: TrustProjectionAuthority,
    private val database: DatabaseClient,
    private val seal: PrivateOperationSeal,
    private val transactions: TransactionalOperator? = null,
) {
    private val publisher = StatusListPublisher(profileId, runId, issuer, listOf(poaSigner), authority, seal)
    private val coordinator = RunPublicationHead(profileId, runId, database)
    private val random = SecureRandom()

    fun publish(uri: String, at: Instant): PublishedStatusList? = publisher.withOpenPublication {
        coordinator.withLock { loadList(uri)?.let { signAndStore(it, uri, at) } }
    }

    fun publishAll(at: Instant): List<PublishedStatusList> = publisher.withOpenPublication {
        coordinator.withLock { sources().map { signAndStore(it.list, it.uri, at) } }
    }

    internal fun ensureGenesisList(at: Instant) {
        seal.requireOpen()
        if (plannedTeardown != null && !at.isBefore(plannedTeardown)) {
            throw StatusRefusal(RefusalCode.TEARDOWN_SEALED)
        }
        val tx = transactions ?: TransactionalOperator.create(R2dbcTransactionManager(database.connectionFactory))
        tx.execute {
            database.sql("SELECT pg_advisory_xact_lock(164884126, 201)").map { _, _ -> true }.one().then(
                database.sql(
                    "SELECT count(*) AS number FROM status_list WHERE run_id=:run AND list_type='PROOF_OF_AGE_MDOC'",
                ).bind("run", runId).map { row, _ -> row.get("number", Long::class.javaObjectType)!! }.one(),
            ).flatMap { count ->
                if (count > 0L) {
                    Mono.just(true)
                } else {
                    seal.requireOpen()
                    val id = "$runId:poa:1"
                    val uri = "${issuer.trimEnd('/')}/poa/v1/$runId/list-1"
                    val decoys = StatusList.create(id, StatusListType.PROOF_OF_AGE_MDOC, random).decoySnapshot().keys.toList()
                    database.sql(
                        """INSERT INTO status_list(list_id,profile_id,run_id,list_type,list_uri,bits,created_at)
                           VALUES(:id,:profile,:run,'PROOF_OF_AGE_MDOC',:uri,1,:now)""",
                    ).bind("id", id).bind("profile", profileId).bind("run", runId)
                        .bind("uri", uri).bind("now", at).fetch().rowsUpdated().then(
                            database.sql(
                                """INSERT INTO status_index_allocation(list_id,status_index,index_state,status_value)
                                   SELECT :id,index,
                                     CASE WHEN index IN (:decoys) THEN 'RESERVED_DECOY' ELSE 'UNUSED_ALLOCATABLE' END,
                                     CASE WHEN index IN (:decoys) THEN 1 ELSE 0 END
                                   FROM generate_series(0,:last) AS slots(index)""",
                            ).bind("id", id).bind("decoys", decoys).bind("last", STATUS_ENTRY_COUNT - 1).fetch().rowsUpdated(),
                        ).thenReturn(true)
                }
            }
        }.single().block()
    }

    /** Strictly read-only collection of existing PoA status lists (never mutates DB after teardown freeze). */
    internal fun sources(): List<StatusListSource> {
        val uris = queryPoaUris()
        return uris.map { uri -> StatusListSource(loadList(uri) ?: throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE), uri) }
    }

    /** Loads the last committed pre-teardown ordinary PoA status list without signing or mutating state. */
    fun loadLastPublishedOrdinary(uri: String): PublishedStatusList? {
        val objects = R2dbcPublishedObjectStore(database)
        return StatusListPublicationHeads(profileId, runId, database, objects)
            .load(StatusListType.PROOF_OF_AGE_MDOC, uri)?.published
    }

    private fun queryPoaUris(): List<String> = database.sql(
        """SELECT list_uri FROM status_list
           WHERE run_id=:run AND list_type='PROOF_OF_AGE_MDOC'
           ORDER BY created_at, list_id""",
    ).bind("run", runId).map { row, _ -> row.get("list_uri", String::class.java)!! }
        .all().collectList().block().orEmpty()

    fun loadFinalTombstone(uri: String): ExactBytes? = database.sql(
        """SELECT exact_compact_jws FROM final_status_publication
           WHERE profile_id=:profile AND run_id=:run AND list_uri=:uri AND list_type='PROOF_OF_AGE_MDOC'""",
    ).bind("profile", profileId).bind("run", runId).bind("uri", uri)
        .map { row, _ -> ExactBytes(row.get("exact_compact_jws", ByteArray::class.java)!!) }
        .one().block()

    private fun loadList(uri: String): StatusList? {
        val meta = database.sql(
            """SELECT list_id, assigned_count, allocation_frozen FROM status_list
               WHERE run_id=:run AND list_type='PROOF_OF_AGE_MDOC' AND list_uri=:uri""",
        ).bind("run", runId).bind("uri", uri).map { row, _ ->
            Triple(
                row.get("list_id", String::class.java)!!,
                row.get("assigned_count", Int::class.javaObjectType)!!,
                row.get("allocation_frozen", Boolean::class.javaObjectType)!!,
            )
        }.one().block() ?: return null
        val (listId, assignedCount, allocationFrozen) = meta
        val states = Array(STATUS_ENTRY_COUNT) { IndexState.UNUSED_ALLOCATABLE }
        val values = IntArray(STATUS_ENTRY_COUNT)
        val rows = database.sql(
            """SELECT status_index, index_state, status_value FROM status_index_allocation
               WHERE list_id=:id ORDER BY status_index""",
        ).bind("id", listId).map { row, _ ->
            Triple(
                row.get("status_index", Int::class.javaObjectType)!!,
                IndexState.valueOf(row.get("index_state", String::class.java)!!),
                row.get("status_value", Int::class.javaObjectType)!!,
            )
        }.all().collectList().block().orEmpty()
        if (rows.size != STATUS_ENTRY_COUNT) throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
        for ((index, state, value) in rows) {
            states[index] = state
            values[index] = value
        }
        return StatusList.restorePoa(listId, states, values, assignedCount, allocationFrozen)
    }

    private fun signAndStore(list: StatusList, uri: String, at: Instant): PublishedStatusList {
        val transaction = coordinator.databaseClient
        val objects = R2dbcPublishedObjectStore(transaction)
        val heads = StatusListPublicationHeads(profileId, runId, transaction, objects)
        val head = heads.load(list.type, uri)
        val packedDigest = sha256Hex(list.packed())
        if (head != null) {
            val issuedAt = head.published.issuedAt
            if (at.isBefore(issuedAt)) throw StatusRefusal(RefusalCode.SNAPSHOT_CAS_CONFLICT)
            if (at.isBefore(head.published.expiresAt) &&
                (at.epochSecond == issuedAt.epochSecond ||
                    (head.packedSha256 == packedDigest && at.isBefore(issuedAt.plusSeconds(STATUS_TTL_SECONDS))))
            ) return head.published
        }
        if (plannedTeardown != null && !at.isBefore(plannedTeardown)) {
            throw StatusRefusal(RefusalCode.TEARDOWN_SEALED)
        }
        val expiry = at.plusSeconds(STATUS_EXPIRY_SECONDS)
        val published = publisher.publish(list, uri, at, epoch = null, expiry = expiry)
        val digest = sha256Hex(published.compact.bytes())
        if (!objects.putIfAbsent(digest, published.compact)) throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
        heads.advance(published, packedDigest, digest)
        return published
    }
}

internal fun poaPublicRouter(handler: PoaPublicHttp): RouterFunction<ServerResponse> = RouterFunctions.route()
    .route(path("/proof-of-age/v1/{run_id}/prior-generation-retirements"), handler::retirePriorGeneration)
    .route(GET("/poa/v1/{run_id}/list-{number}"), handler::getPoaStatusList)
    .build()

/**
 * Public wallet-facing PoA routes:
 * - `POST /proof-of-age/v1/{run_id}/prior-generation-retirements` authenticated strictly via signed retirement receipt + DPoP proof
 * - `GET /poa/v1/{run_id}/list-{number}` serving signed IETF Token Status Lists reflecting current PoA status bits
 */
internal class PoaPublicHttp(
    private val inputs: StatusRuntimeInputs,
    private val repository: R2dbcStatusRepository,
    private val database: DatabaseClient,
    private val transactions: TransactionalOperator,
    private val seal: PrivateOperationSeal,
    private val releaseDelay: Duration = Duration.ofMillis(POA_RETIREMENT_RELEASE_WINDOW_MS),
    private val nanoTime: () -> Long = System::nanoTime,
    private val delayScheduler: (Duration) -> Mono<Long> = { Mono.delay(it) },
    private val releaseWindowMax: Duration = if (releaseDelay > Duration.ZERO) {
        releaseDelay.plusMillis(POA_RETIREMENT_RELEASE_WINDOW_MAX_MS - POA_RETIREMENT_RELEASE_WINDOW_MS)
    } else Duration.ZERO,
    private val processingTimeout: Duration = when {
        releaseDelay >= Duration.ofMillis(100) -> releaseDelay.minusMillis(50)
        releaseDelay > Duration.ZERO -> releaseDelay
        else -> Duration.ofSeconds(POA_RETIREMENT_BODY_READ_TIMEOUT_SECONDS)
    },
) {
    private val random = SecureRandom()
    private val finalReader = R2dbcFinalPublicationReader(inputs.profileId, inputs.runId, database)
    @Volatile private var verifiedFinalSnapshotDigest: String? = null
    @Volatile private var verifiedFinalStatusDigests: List<bg.openwallet.infra.keys.FinalStatusListDigest>? = null
    private val listService: PoaStatusListService? = inputs.poaLifecycleSigner?.let { signer ->
        PoaStatusListService(
            inputs.profileId, inputs.runId, inputs.issuer, inputs.plannedTeardown,
            signer, inputs.authority, database, seal, transactions,
        )
    }

    @Synchronized
    private fun isFinalTrustCommitted(now: Instant): Boolean {
        if (now.isBefore(inputs.plannedTeardown)) return false
        val expiry = inputs.plannedTeardown.plus(Duration.ofDays(31))
        if (!now.isBefore(expiry)) throw StatusRefusal(RefusalCode.TEARDOWN_SEALED)
        val snapshotBytes = runCatching { finalReader.pidSnapshotOrNull()?.bytes() }
            .getOrElse { throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE, it) }
        val digest = snapshotBytes?.let(::sha256Hex)
        val statusDigests = if (digest == null) {
            emptyList()
        } else {
            runCatching { finalReader.statusDigests() }
                .getOrElse { throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE, it) }
        }
        val warmHit = digest != null && verifiedFinalSnapshotDigest == digest
        val committed = runCatching {
            if (warmHit) {
                val expectedDigests = verifiedFinalStatusDigests
                    ?: throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
                if (statusDigests != expectedDigests) {
                    throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
                }
                bg.openwallet.infra.keys.FinalStatusListDigest.requireComplete(statusDigests, inputs.runId)
                true
            } else {
                inputs.finalTrustCommitted(digest, statusDigests)
            }
        }.getOrElse { throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE, it) }
        if (committed || verifiedFinalSnapshotDigest != null) {
            if (!committed || digest == null) {
                throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
            }
            if (!warmHit) {
                runCatching { bg.openwallet.infra.keys.FinalStatusListDigest.requireComplete(statusDigests, inputs.runId) }
                    .getOrElse { throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE, it) }
            }
            verifiedFinalSnapshotDigest = digest
            verifiedFinalStatusDigests = statusDigests
            return true
        }
        return false
    }

    private class CoverTransportFailure : RuntimeException()

    private class WalletRetirementFailure(val status: Int, val code: String) : RuntimeException(code)

    fun getPoaStatusList(request: ServerRequest): Mono<ServerResponse> {
        if (request.uri().rawQuery != null) return ServerResponse.notFound().build()
        val pathRunId = request.pathVariable("run_id")
        val number = request.pathVariable("number")
        if (pathRunId != inputs.runId || !POA_LIST_NUMBER_PATTERN.matches(number)) {
            return ServerResponse.notFound().build()
        }
        val service = listService ?: return ServerResponse.status(503).build()
        val uri = "${inputs.issuer.trimEnd('/')}/poa/v1/${inputs.runId}/list-$number"
        return Mono.fromCallable {
            val loadNow = inputs.clock.instant()
            if (isFinalTrustCommitted(loadNow)) {
                val expectedDigest = verifiedFinalStatusDigests?.singleOrNull { it.listUri == uri }?.compactJwtSha256
                val tombstone = runCatching { service.loadFinalTombstone(uri) }
                    .getOrElse { throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE, it) }
                    ?: throw StatusRefusal(if (expectedDigest != null) RefusalCode.SNAPSHOT_INCOMPLETE else RefusalCode.TEARDOWN_SEALED)
                val responseNow = inputs.clock.instant()
                val bytes = tombstone.bytes()
                if (expectedDigest != null && sha256Hex(bytes) != expectedDigest) {
                    throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
                }
                val exp = extractCompactExp(bytes) ?: throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
                if (!responseNow.isBefore(exp)) throw StatusRefusal(RefusalCode.TEARDOWN_SEALED)
                val maxAge = minOf(STATUS_TTL_SECONDS, Duration.between(responseNow, exp).seconds).coerceAtLeast(0L)
                return@fromCallable bytes to maxAge
            }
            if (!seal.isOpen() || !loadNow.isBefore(inputs.plannedTeardown)) {
                // Before trust commit, ordinary public PoA URLs MUST NOT expose prepared final tombstones;
                // continue serving still-unexpired pre-teardown ordinary bytes until finalTrustCommitted flips.
                val ordinary = service.loadLastPublishedOrdinary(uri)
                    ?: throw StatusRefusal(RefusalCode.TEARDOWN_SEALED)
                val responseNow = inputs.clock.instant()
                if (!responseNow.isBefore(ordinary.expiresAt)) throw StatusRefusal(RefusalCode.TEARDOWN_SEALED)
                return@fromCallable ordinary.compact.bytes() to 0L
            }
            val published = service.publish(uri, loadNow) ?: return@fromCallable null
            // Resample the clock AFTER the DB load/publish completes so max-age never advertises
            // stale freshness when the database query or signing took wall time.
            val responseNow = inputs.clock.instant()
            if (!responseNow.isBefore(inputs.plannedTeardown)) throw StatusRefusal(RefusalCode.TEARDOWN_SEALED)
            val expDeadline = Instant.ofEpochSecond(published.expiresAt.epochSecond)
            if (!responseNow.isBefore(expDeadline)) throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
            val ttlDeadline = Instant.ofEpochSecond(published.issuedAt.epochSecond).plusSeconds(STATUS_TTL_SECONDS)
            val effectiveDeadline = minOf(ttlDeadline, expDeadline, inputs.plannedTeardown)
            val maxAge = Duration.between(responseNow, effectiveDeadline).seconds.coerceAtLeast(0L)
            published.compact.bytes() to maxAge
        }.subscribeOn(Schedulers.boundedElastic()).flatMap { (bytes, maxAge) ->
            val cache = if (maxAge >= 1L) CacheControl.maxAge(maxAge, TimeUnit.SECONDS).cachePublic().mustRevalidate()
            else CacheControl.noStore()
            ServerResponse.ok()
                .contentType(MediaType.parseMediaType("application/statuslist+jwt"))
                .cacheControl(cache)
                .bodyValue(bytes)
        }.switchIfEmpty(ServerResponse.notFound().build())
            .onErrorResume(StatusRefusal::class.java) { failure ->
            val status = when (failure.code) {
                RefusalCode.TEARDOWN_SEALED -> 410
                else -> 503
            }
            ServerResponse.status(status).cacheControl(CacheControl.noStore()).build()
        }
    }

    private fun extractCompactExp(compactBytes: ByteArray): Instant? {
        val segments = compactBytes.toString(Charsets.US_ASCII).split('.')
        if (segments.size != 3) return null
        val payload = runCatching { JSON.readTree(decodeB64(segments[1])) }.getOrNull() ?: return null
        val exp = payload["exp"]?.takeIf { it.isIntegralNumber }?.asLong() ?: return null
        return Instant.ofEpochSecond(exp)
    }

    fun retirePriorGeneration(request: ServerRequest): Mono<ServerResponse> {
        return DataBufferUtils.join(request.exchange().request.body, POA_RETIREMENT_PADDED_BYTES)
            .timeout(Duration.ofSeconds(POA_RETIREMENT_BODY_READ_TIMEOUT_SECONDS))
            .map { buffer ->
                try {
                    ByteArray(buffer.readableByteCount()).also(buffer::read)
                } finally {
                    DataBufferUtils.release(buffer)
                }
            }
            .defaultIfEmpty(ByteArray(0))
            .flatMap { rawBody ->
                val bodyCompleted = nanoTime()
                val requestReceivedAt = inputs.clock.instant()
                val outcome = Mono.fromCallable {
                    if (request.method() != HttpMethod.POST) throw WalletRetirementFailure(400, "INVALID_WIRE")
                    val pathRunId = request.pathVariable("run_id")
                    if (pathRunId != inputs.runId) throw WalletRetirementFailure(400, "WRONG_RUN")
                    requireRetirementOpen(requestReceivedAt)
                    val signer = inputs.poaLifecycleSigner ?: throw CoverTransportFailure()
                    val h2WireHeaders = h2WireHeaderNames(request)
                    val headersValid = if (h2WireHeaders != null) {
                        val visible = request.headers().asHttpHeaders().headerNames().mapTo(HashSet()) { it.lowercase() }
                        h2WireHeaders.filter { it.startsWith(':') || it in visible } == POA_RETIREMENT_H2_HEADERS
                    } else {
                        orderedHeaderNames(request) == POA_RETIREMENT_HEADERS
                    }
                    if (request.uri().rawQuery != null || !headersValid) {
                        throw WalletRetirementFailure(400, "INVALID_WIRE")
                    }
                    val contentType = request.headers().header(HttpHeaders.CONTENT_TYPE).singleOrNull()
                    val contentEncoding = request.headers().header(HttpHeaders.CONTENT_ENCODING).singleOrNull()
                    val acceptEncoding = request.headers().header(HttpHeaders.ACCEPT_ENCODING).singleOrNull()
                    val cacheControl = request.headers().header(HttpHeaders.CACHE_CONTROL).singleOrNull()
                    val contentLength = request.headers().header(HttpHeaders.CONTENT_LENGTH).singleOrNull()
                    if (contentType != POA_RETIREMENT_REQUEST_CONTENT_TYPE ||
                        contentEncoding != "bgow-pad-v1" || acceptEncoding != "bgow-pad-v1" ||
                        cacheControl != "no-store" || contentLength != POA_RETIREMENT_PADDED_BYTES.toString() ||
                        rawBody.size != POA_RETIREMENT_PADDED_BYTES
                    ) throw WalletRetirementFailure(400, "INVALID_WIRE")
                    val authorization = request.headers().header(HttpHeaders.AUTHORIZATION).singleOrNull()
                    val dpopHeader = request.headers().header("DPoP").singleOrNull()
                    if (authorization == null || !authorization.startsWith("DPoP ") || authorization.length <= 5 ||
                        dpopHeader.isNullOrBlank()
                    ) throw WalletRetirementFailure(401, "RETIREMENT_AUTH_REQUIRED")
                    processWalletRetirement(signer, authorization.substring(5), dpopHeader, rawBody, requestReceivedAt)
                }.subscribeOn(poaRetirementWorkers).timeout(processingTimeout).flatMap { paddedResponse ->
                    ServerResponse.ok()
                        .cacheControl(CacheControl.noStore())
                        .contentType(MediaType.parseMediaType(POA_RETIREMENT_RESPONSE_CONTENT_TYPE))
                        .header(HttpHeaders.CONTENT_ENCODING, "bgow-pad-v1")
                        .contentLength(paddedResponse.size.toLong())
                        .bodyValue(paddedResponse)
                }.onErrorResume(::mapRetirementError)
                outcome.flatMap { response -> releasePadded(request, Mono.just(response), bodyCompleted) }
                    .onErrorResume(CoverTransportFailure::class.java) {
                        releasePadded(request, Mono.defer { abortCoverExchange(request) }, bodyCompleted)
                    }
            }
            .onErrorResume { failure ->
                val bodyRejectedAt = nanoTime()
                releasePadded(request, mapRetirementError(failure).onErrorResume(CoverTransportFailure::class.java) {
                    abortCoverExchange(request)
                }, bodyRejectedAt)
            }
    }

    private fun mapRetirementError(failure: Throwable): Mono<ServerResponse> = when (failure) {
        is WalletRetirementFailure -> paddedError(failure.status, failure.code)
        is org.springframework.core.io.buffer.DataBufferLimitException,
        is IllegalArgumentException, is tools.jackson.core.JacksonException -> paddedError(400, "INVALID_WIRE")
        is StatusRefusal -> when (failure.code) {
            RefusalCode.TEARDOWN_SEALED -> paddedError(410, "TERMINAL_GONE")
            RefusalCode.INVALID_WIRE, RefusalCode.ASSOCIATION_PARTIAL -> paddedError(400, failure.code.name)
            RefusalCode.ASSOCIATION_CONFLICT, RefusalCode.RETIREMENT_INVALID -> paddedError(409, failure.code.name)
            else -> Mono.error(CoverTransportFailure())
        }
        else -> Mono.error(CoverTransportFailure())
    }

    private fun abortCoverExchange(request: ServerRequest): Mono<ServerResponse> {
        val native = org.springframework.http.server.reactive.ServerHttpRequestDecorator
            .getNativeRequest<reactor.netty.http.server.HttpServerRequest>(request.exchange().request)
        native.withConnection { it.dispose() }
        return Mono.empty()
    }

    private fun h2WireHeaderNames(request: ServerRequest): List<String>? {
        val native = runCatching {
            org.springframework.http.server.reactive.ServerHttpRequestDecorator
                .getNativeRequest<Any>(request.exchange().request)
        }.getOrNull() as? reactor.netty.http.server.HttpServerRequest ?: return null
        var recorded: List<String>? = null
        native.withConnection { connection ->
            val ch = connection.channel()
            recorded = ch.attr(STATUS_H2_WIRE_HEADER_ORDER_ATTR).get()
            if (recorded == null && ch is io.netty.handler.codec.http2.Http2StreamChannel) {
                recorded = ch.parent()?.attr(STATUS_H2_STREAM_HEADER_ORDER_ATTR)?.get()?.remove(ch.stream().id())
                    ?.also { ch.attr(STATUS_H2_WIRE_HEADER_ORDER_ATTR).set(it) }
            }
        }
        return recorded
    }

    private fun orderedHeaderNames(request: ServerRequest): List<String> {
        val native = runCatching {
            org.springframework.http.server.reactive.ServerHttpRequestDecorator
                .getNativeRequest<Any>(request.exchange().request)
        }.getOrNull() as? reactor.netty.http.server.HttpServerRequest
        if (native != null) {
            val visible = request.headers().asHttpHeaders().headerNames().mapTo(HashSet()) { it.lowercase() }
            return native.requestHeaders().mapNotNull { entry ->
                val name = entry.key.lowercase()
                name.takeIf { it in visible }
            }
        }
        return buildList {
            request.headers().asHttpHeaders().forEach { name, values ->
                repeat(values.size) { add(name.lowercase()) }
            }
        }
    }

    private fun releasePadded(request: ServerRequest, response: Mono<ServerResponse>, startedNanos: Long): Mono<ServerResponse> {
        val remaining = releaseDelay.minusNanos((nanoTime() - startedNanos).coerceAtLeast(0L))
        val release = Mono.defer {
            val elapsed = (nanoTime() - startedNanos).coerceAtLeast(0L)
            if (releaseWindowMax > Duration.ZERO && elapsed > releaseWindowMax.toNanos()) {
                abortCoverExchange(request)
            } else if (!inputs.clock.instant().isBefore(inputs.plannedTeardown)) {
                paddedError(410, "TERMINAL_GONE")
            } else response
        }
        return if (remaining <= Duration.ZERO) release else delayScheduler(remaining).then(release)
    }

    private fun requireRetirementOpen(requestReceivedAt: Instant) {
        if (Thread.currentThread().isInterrupted) throw CoverTransportFailure()
        if (!inputs.clock.instant().isBefore(inputs.plannedTeardown) ||
            !requestReceivedAt.plus(releaseDelay).isBefore(inputs.plannedTeardown)
        ) throw WalletRetirementFailure(410, "TERMINAL_GONE")
    }

    private fun processWalletRetirement(
        signer: ProjectionSigner,
        receiptCompact: String,
        dpopCompact: String,
        rawBody: ByteArray,
        requestReceivedAt: Instant,
    ): ByteArray = seal.withOpenPublication {
        requireRetirementOpen(requestReceivedAt)
        val now = inputs.clock.instant()
        if (now.isBefore(inputs.runStart)) throw WalletRetirementFailure(400, "WRONG_TIME")
        if (!now.isBefore(inputs.plannedTeardown)) throw WalletRetirementFailure(410, "TERMINAL_GONE")

        val innerBytes = try {
            PoaBgowPad.decode(rawBody, POA_RETIREMENT_PADDED_BYTES)
        } catch (_: StatusRefusal) {
            throw WalletRetirementFailure(400, "INVALID_WIRE")
        }
        val body = try {
            val node = JSON.readTree(innerBytes) as? ObjectNode ?: throw IllegalArgumentException()
            require(Jcs.encode(node).contentEquals(innerBytes))
            node
        } catch (_: Exception) {
            throw WalletRetirementFailure(400, "INVALID_WIRE")
        }
        if (body.propertyNames().toSet() != REQUEST_BODY_FIELDS) {
            throw WalletRetirementFailure(400, "INVALID_WIRE")
        }
        val profileId = body["profile_id"]?.takeIf { it.isString }?.asString()
        val bodyRunId = body["run_id"]?.takeIf { it.isString }?.asString()
        val generationId = body["generation_id"]?.takeIf { it.isIntegralNumber && it.canConvertToLong() }?.asLong()
        val targetStatus = body["target_status"]?.takeIf { it.isString }?.asString()
        if (profileId != POA_PUBLIC_PROFILE || bodyRunId != inputs.runId ||
            generationId == null || generationId <= 0 || targetStatus != "INVALID"
        ) {
            throw WalletRetirementFailure(400, "INVALID_WIRE")
        }
        val orderedRefs = parseOrderedReferences(body["ordered_30_status_references"])

        // Verify signed retirement authorization receipt under poa-status-signer.
        val receiptPayload = try {
            CompactJwsCodec(signer).verify(
                ascii(receiptCompact), POA_RETIREMENT_RECEIPT_TYP, RECEIPT_CLAIMS, statusHeader = false,
            )
        } catch (_: Exception) {
            throw WalletRetirementFailure(401, "INVALID_RETIREMENT_RECEIPT")
        }
        val receiptIss = receiptPayload["iss"]?.takeIf { it.isString }?.asString()
        val receiptAud = receiptPayload["aud"]?.takeIf { it.isString }?.asString()
        val receiptDomain = receiptPayload["domain"]?.takeIf { it.isString }?.asString()
        val receiptProfile = receiptPayload["profile_id"]?.takeIf { it.isString }?.asString()
        val receiptRun = receiptPayload["run_id"]?.takeIf { it.isString }?.asString()
        val receiptTarget = receiptPayload["target_status"]?.takeIf { it.isString }?.asString()
        val receiptIat = receiptPayload["iat"]?.takeIf { it.isIntegralNumber && it.canConvertToLong() }?.asLong()
        val receiptExp = receiptPayload["exp"]?.takeIf { it.isIntegralNumber && it.canConvertToLong() }?.asLong()
        val receiptJti = receiptPayload["jti"]?.takeIf { it.isString }?.asString()
        val familyDpopJkt = receiptPayload["family_dpop_jkt"]?.takeIf { it.isString }?.asString()
        val successorGeneration = receiptPayload["successor_generation_id"]?.takeIf { it.isIntegralNumber && it.canConvertToLong() }?.asLong()
        val predecessorGeneration = receiptPayload["predecessor_generation_id"]?.takeIf { it.isIntegralNumber && it.canConvertToLong() }?.asLong()
        val successorAssocId = receiptPayload["successor_batch_association_id"]?.takeIf { it.isString }?.asString()
        if (receiptIss != inputs.issuer.trimEnd('/') || receiptAud != "SVC-STATUS" ||
            receiptDomain != POA_RETIREMENT_DOMAIN || receiptProfile != POA_PUBLIC_PROFILE ||
            receiptRun != inputs.runId || receiptTarget != "INVALID" ||
            receiptIat == null || receiptExp == null || receiptIat > now.epochSecond + 5 ||
            now.epochSecond >= receiptExp || receiptExp != inputs.plannedTeardown.epochSecond ||
            receiptJti == null || !isCanonicalB64Octets(receiptJti, 16) ||
            familyDpopJkt == null || !isCanonicalB64Octets(familyDpopJkt, 32) ||
            successorAssocId == null || !isCanonicalB64Octets(successorAssocId, 16) ||
            predecessorGeneration == null || successorGeneration == null ||
            predecessorGeneration <= 0 || successorGeneration <= predecessorGeneration
        ) {
            throw WalletRetirementFailure(401, "INVALID_RETIREMENT_RECEIPT")
        }
        val receiptRefs = try {
            parseOrderedReferences(receiptPayload["ordered_30_predecessor_status_references"])
        } catch (_: WalletRetirementFailure) {
            throw WalletRetirementFailure(401, "INVALID_RETIREMENT_RECEIPT")
        }
        if (predecessorGeneration != generationId || receiptRefs != orderedRefs) {
            throw WalletRetirementFailure(409, "RETIREMENT_BINDING_MISMATCH")
        }

        // Verify DPoP proof bound to family_dpop_jkt, exact endpoint URL, and ath over the receipt.
        val endpoint = "${inputs.issuer.trimEnd('/')}/proof-of-age/v1/${inputs.runId}/prior-generation-retirements"
        val (dpopJtiDigest, dpopExpiresAt) = verifyDpopProof(dpopCompact, receiptCompact, familyDpopJkt, endpoint, now)
        val bindingDigest = sha256Hex(innerBytes)

        // Require that the named successor association has actually committed in poa_association AND
        // that the presented receipt matches its persisted non-null committed_receipt byte-for-byte.
        val successorCommittedAt = verifySuccessorCommittedReceipt(successorAssocId, receiptCompact)

        // Enforce the fixed 120-second draining barrier after successor cutover/commit before
        // accepting prior-generation retirement.
        val drainBarrier = maxOf(successorCommittedAt, Instant.ofEpochSecond(receiptIat))
            .plusSeconds(POA_RETIREMENT_DRAIN_BARRIER_SECONDS)
        if (now.isBefore(drainBarrier)) {
            throw WalletRetirementFailure(409, "RETIREMENT_INVALID")
        }

        // Look up the predecessor association matching all 30 ordered status coordinates.
        val association = findAssociationByCoordinates(orderedRefs)
            ?: throw WalletRetirementFailure(409, "RETIREMENT_INVALID")
        if (association.associationId == successorAssocId) {
            throw WalletRetirementFailure(409, "RETIREMENT_BINDING_MISMATCH")
        }

        // Transaction 1: Durably persist the PENDING request binding BEFORE running the status
        // cascade transaction so a precommit failure leaves the exact binding pending and enforced
        // on recovery/conflict without partial status-bit transitions.
        requireRetirementOpen(requestReceivedAt)
        persistPendingRetirementBinding(association.associationId, generationId, bindingDigest, familyDpopJkt, now, requestReceivedAt)

        // Pre-build the padded response bytes outside the transaction; commit DPoP replay reservation,
        // predecessor status-bit retirement, status outbox insert, binding finalization, and durable
        // replay response in ONE single PostgreSQL transaction so all writes commit or roll back atomically.
        val rows = JSON.createArrayNode()
        association.poa.forEach { ref ->
            rows.add(
                JSON.createObjectNode()
                    .put("credential_ordinal", ref.credentialOrdinal)
                    .put("list_uri", ref.listUri)
                    .put("status_index", ref.statusIndex)
                    .put("status", "INVALID"),
            )
        }
        val candidateResponse = PoaBgowPad.encode(
            Jcs.encode(JSON.createObjectNode().set("results", rows)),
            POA_RETIREMENT_PADDED_BYTES,
            random,
        )

        transactions.execute {
            database.sql("DELETE FROM dpop_replay WHERE expires_at <= :now").bind("now", now).fetch().rowsUpdated()
                .then(
                    database.sql(
                        """INSERT INTO dpop_replay(jti_digest, binding_digest, expires_at)
                           VALUES(:jti, :binding, :exp) ON CONFLICT (jti_digest) DO NOTHING""",
                    ).bind("jti", dpopJtiDigest).bind("binding", bindingDigest).bind("exp", dpopExpiresAt)
                        .fetch().rowsUpdated(),
                )
                .flatMap { dpopInserted ->
                    if (dpopInserted != 1L) Mono.error(WalletRetirementFailure(401, "DPOP_REPLAY"))
                    else database.sql(
                        "SELECT association_id FROM poa_association WHERE association_id=:id AND run_id=:run FOR UPDATE",
                    ).bind("id", association.associationId).bind("run", inputs.runId)
                        .map { row, _ -> row.get("association_id", String::class.java)!! }.one()
                        .switchIfEmpty(Mono.error(WalletRetirementFailure(409, "RETIREMENT_INVALID")))
                }
                .flatMap {
                    database.sql(
                        "SELECT binding_digest, padded_response FROM poa_wallet_retirement WHERE association_id=:id AND run_id=:run",
                    ).bind("id", association.associationId).bind("run", inputs.runId).map { row, _ ->
                        row.get("binding_digest", String::class.java)!! to row.get("padded_response", ByteArray::class.java)!!
                    }.one().flatMap { (savedBinding, savedResponse) ->
                        if (savedBinding != bindingDigest) {
                            Mono.error(WalletRetirementFailure(409, "ASSOCIATION_CONFLICT"))
                        } else if (!inputs.clock.instant().isBefore(inputs.plannedTeardown)) {
                            Mono.error(WalletRetirementFailure(410, "TERMINAL_GONE"))
                        } else {
                            database.sql(
                                """UPDATE poa_wallet_retirement_binding
                                   SET state='COMMITTED', committed_at=COALESCE(committed_at, :at)
                                   WHERE association_id=:id AND run_id=:run AND binding_digest=:binding""",
                            ).bind("at", now).bind("id", association.associationId)
                                .bind("run", inputs.runId).bind("binding", bindingDigest)
                                .fetch().rowsUpdated()
                                .thenReturn(savedResponse.copyOf())
                        }
                    }.switchIfEmpty(Mono.defer {
                        repository.retirePredecessorInTransaction(association.associationId, now).then(
                            database.sql(
                                """INSERT INTO poa_wallet_retirement(association_id, run_id, binding_digest, padded_response, committed_at)
                                   VALUES(:id, :run, :binding, :response, :at)""",
                            ).bind("id", association.associationId).bind("run", inputs.runId)
                                .bind("binding", bindingDigest).bind("response", candidateResponse)
                                .bind("at", now).fetch().rowsUpdated(),
                        ).then(
                            database.sql(
                                """UPDATE poa_wallet_retirement_binding
                                   SET state='COMMITTED', committed_at=:at
                                   WHERE association_id=:id AND run_id=:run AND binding_digest=:binding""",
                            ).bind("at", now).bind("id", association.associationId)
                                .bind("run", inputs.runId).bind("binding", bindingDigest)
                                .fetch().rowsUpdated(),
                        ).thenReturn(candidateResponse.copyOf())
                    })
                }.doOnNext { requireRetirementOpen(requestReceivedAt) }
        }.single().block()!!
    }

    private data class PendingBindingRow(
        val associationId: String,
        val generationId: Long,
        val bindingDigest: String,
        val familyDpopJkt: String,
    )

    private fun persistPendingRetirementBinding(
        associationId: String,
        generationId: Long,
        bindingDigest: String,
        familyDpopJkt: String,
        now: Instant,
        requestReceivedAt: Instant,
    ) {
        transactions.execute {
            database.sql(
                """SELECT association_id, generation_id, binding_digest, family_dpop_jkt
                   FROM poa_wallet_retirement_binding
                   WHERE association_id = :id
                      OR (run_id = :run AND family_dpop_jkt = :jkt AND generation_id = :gen)
                   FOR UPDATE""",
            ).bind("id", associationId).bind("run", inputs.runId)
                .bind("jkt", familyDpopJkt).bind("gen", generationId)
                .map { row, _ ->
                    PendingBindingRow(
                        row.get("association_id", String::class.java)!!,
                        row.get("generation_id", Long::class.javaObjectType)!!,
                        row.get("binding_digest", String::class.java)!!,
                        row.get("family_dpop_jkt", String::class.java)!!,
                    )
                }.all().collectList().flatMap { existing ->
                    if (existing.isNotEmpty()) {
                        val exact = existing.singleOrNull()
                        if (exact == null || exact.associationId != associationId || exact.generationId != generationId ||
                            exact.bindingDigest != bindingDigest || exact.familyDpopJkt != familyDpopJkt
                        ) {
                            Mono.error(WalletRetirementFailure(409, "ASSOCIATION_CONFLICT"))
                        } else {
                            Mono.just(true)
                        }
                    } else {
                        database.sql(
                            """INSERT INTO poa_wallet_retirement_binding(
                                   association_id, run_id, generation_id, binding_digest, family_dpop_jkt, state, created_at
                               ) VALUES (:id, :run, :gen, :binding, :jkt, 'PENDING', :at)
                               ON CONFLICT DO NOTHING""",
                        ).bind("id", associationId).bind("run", inputs.runId).bind("gen", generationId)
                            .bind("binding", bindingDigest).bind("jkt", familyDpopJkt).bind("at", now)
                            .fetch().rowsUpdated().flatMap { inserted ->
                                if (inserted == 1L) {
                                    Mono.just(true)
                                } else {
                                    database.sql(
                                        """SELECT association_id, generation_id, binding_digest, family_dpop_jkt
                                           FROM poa_wallet_retirement_binding
                                           WHERE association_id = :id
                                              OR (run_id = :run AND family_dpop_jkt = :jkt AND generation_id = :gen)""",
                                    ).bind("id", associationId).bind("run", inputs.runId)
                                        .bind("jkt", familyDpopJkt).bind("gen", generationId)
                                        .map { row, _ ->
                                            PendingBindingRow(
                                                row.get("association_id", String::class.java)!!,
                                                row.get("generation_id", Long::class.javaObjectType)!!,
                                                row.get("binding_digest", String::class.java)!!,
                                                row.get("family_dpop_jkt", String::class.java)!!,
                                            )
                                        }.all().collectList().flatMap { raced ->
                                            val exact = raced.singleOrNull()
                                            if (exact == null || exact.associationId != associationId || exact.generationId != generationId ||
                                                exact.bindingDigest != bindingDigest || exact.familyDpopJkt != familyDpopJkt
                                            ) {
                                                Mono.error(WalletRetirementFailure(409, "ASSOCIATION_CONFLICT"))
                                            } else {
                                                Mono.just(true)
                                            }
                                        }
                                }
                            }
                    }
                }
                .doOnNext { requireRetirementOpen(requestReceivedAt) }
        }.single().block()!!
    }

    private fun verifySuccessorCommittedReceipt(successorAssocId: String, presentedReceipt: String): Instant {
        val committed = database.sql(
            """SELECT r.committed_receipt, r.post_commit_observed_at
               FROM poa_association a
               INNER JOIN poa_lifecycle_reservation r
                 ON r.association_id = a.association_id AND r.run_id = a.run_id
               WHERE a.association_id = :id AND a.run_id = :run""",
        ).bind("id", successorAssocId).bind("run", inputs.runId).map { row, _ ->
            row.get("committed_receipt", String::class.java) to row.get("post_commit_observed_at", Instant::class.java)
        }.one().block() ?: throw WalletRetirementFailure(401, "INVALID_RETIREMENT_RECEIPT")
        val (committedReceipt, committedAt) = committed
        if (committedReceipt.isNullOrBlank() || committedReceipt == "NONE" ||
            !MessageDigest.isEqual(ascii(presentedReceipt), ascii(committedReceipt))
        ) {
            throw WalletRetirementFailure(401, "INVALID_RETIREMENT_RECEIPT")
        }
        return committedAt ?: observePoaAssociationCommit(database, successorAssocId, inputs.runId, inputs.clock.instant())
    }

    private fun verifyDpopProof(
        compact: String,
        receipt: String,
        expectedJkt: String,
        expectedHtu: String,
        now: Instant,
    ): Pair<String, Instant> {
        val segments = compact.split('.')
        if (segments.size != 3) throw WalletRetirementFailure(401, "INVALID_DPOP")
        val header = try {
            exactObject(decodeB64(segments[0]), setOf("alg", "jwk", "typ"))
        } catch (_: Exception) {
            throw WalletRetirementFailure(401, "INVALID_DPOP")
        }
        val payload = try {
            exactObject(decodeB64(segments[1]), setOf("ath", "htm", "htu", "iat", "jti"))
        } catch (_: Exception) {
            throw WalletRetirementFailure(401, "INVALID_DPOP")
        }
        val signature = try {
            decodeB64(segments[2])
        } catch (_: Exception) {
            throw WalletRetirementFailure(401, "INVALID_DPOP")
        }
        if (header["alg"]?.takeIf { it.isString }?.asString() != "ES256" ||
            header["typ"]?.takeIf { it.isString }?.asString() != "dpop+jwt" ||
            signature.size != 64
        ) {
            throw WalletRetirementFailure(401, "INVALID_DPOP")
        }
        val jwk = header["jwk"] as? ObjectNode ?: throw WalletRetirementFailure(401, "INVALID_DPOP")
        val (publicKey, thumbprint) = parseP256Jwk(jwk)
        if (thumbprint != expectedJkt) throw WalletRetirementFailure(401, "INVALID_DPOP")
        val verified = try {
            Signature.getInstance("SHA256withECDSAinP1363Format").run {
                initVerify(publicKey)
                update(ascii("${segments[0]}.${segments[1]}"))
                verify(signature)
            }
        } catch (_: Exception) {
            false
        }
        if (!verified) throw WalletRetirementFailure(401, "INVALID_DPOP")
        val htm = payload["htm"]?.takeIf { it.isString }?.asString()
        val htu = payload["htu"]?.takeIf { it.isString }?.asString()
        val ath = payload["ath"]?.takeIf { it.isString }?.asString()
        val iat = payload["iat"]?.takeIf { it.isIntegralNumber && it.canConvertToLong() }?.asLong()
        val jti = payload["jti"]?.takeIf { it.isString }?.asString()
        val expectedAth = B64.encodeToString(sha256(ascii(receipt)))
        if (htm != "POST" || htu != expectedHtu || ath != expectedAth ||
            iat == null || iat < now.epochSecond - 60 || iat > now.epochSecond + 5 ||
            jti == null || !isCanonicalB64Octets(jti, 16)
        ) {
            throw WalletRetirementFailure(401, "INVALID_DPOP")
        }
        return sha256Hex(ascii("$thumbprint:$jti")) to Instant.ofEpochSecond(iat + 65)
    }

    private fun parseP256Jwk(jwk: ObjectNode): Pair<ECPublicKey, String> {
        if (jwk.propertyNames().toSet() != setOf("crv", "kty", "x", "y")) {
            throw WalletRetirementFailure(401, "INVALID_DPOP")
        }
        val kty = jwk["kty"]?.takeIf { it.isString }?.asString()
        val crv = jwk["crv"]?.takeIf { it.isString }?.asString()
        val xStr = jwk["x"]?.takeIf { it.isString }?.asString()
        val yStr = jwk["y"]?.takeIf { it.isString }?.asString()
        if (kty != "EC" || crv != "P-256" || xStr == null || yStr == null) {
            throw WalletRetirementFailure(401, "INVALID_DPOP")
        }
        val xBytes = try { decodeB64(xStr) } catch (_: Exception) { throw WalletRetirementFailure(401, "INVALID_DPOP") }
        val yBytes = try { decodeB64(yStr) } catch (_: Exception) { throw WalletRetirementFailure(401, "INVALID_DPOP") }
        if (xBytes.size != 32 || yBytes.size != 32) throw WalletRetirementFailure(401, "INVALID_DPOP")
        val x = BigInteger(1, xBytes)
        val y = BigInteger(1, yBytes)
        val field = P256_SPEC.curve.field as ECFieldFp
        val p = field.p
        if (x >= p || y >= p) throw WalletRetirementFailure(401, "INVALID_DPOP")
        val lhs = y.multiply(y).mod(p)
        val rhs = x.pow(3).add(P256_SPEC.curve.a.multiply(x)).add(P256_SPEC.curve.b).mod(p)
        if (lhs != rhs) throw WalletRetirementFailure(401, "INVALID_DPOP")
        val key = try {
            KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(ECPoint(x, y), P256_SPEC)) as ECPublicKey
        } catch (_: Exception) {
            throw WalletRetirementFailure(401, "INVALID_DPOP")
        }
        val thumbprint = B64.encodeToString(
            sha256(Jcs.encode(JSON.createObjectNode().put("crv", "P-256").put("kty", "EC").put("x", xStr).put("y", yStr))),
        )
        return key to thumbprint
    }

    private fun parseOrderedReferences(node: JsonNode?): List<Triple<Int, String, Int>> {
        if (node == null || !node.isArray || node.size() != POA_PUBLIC_BATCH_SIZE) {
            throw WalletRetirementFailure(400, "INVALID_WIRE")
        }
        val rows = (0 until POA_PUBLIC_BATCH_SIZE).map { expectedOrdinal ->
            val row = node[expectedOrdinal] as? ObjectNode ?: throw WalletRetirementFailure(400, "INVALID_WIRE")
            if (row.propertyNames().toSet() != ORDERED_REF_FIELDS) throw WalletRetirementFailure(400, "INVALID_WIRE")
            val ordinal = row["credential_ordinal"]?.takeIf { it.isIntegralNumber && it.canConvertToInt() }?.asInt()
            val listUri = row["list_uri"]?.takeIf { it.isString }?.asString()
            val statusIndex = row["status_index"]?.takeIf { it.isIntegralNumber && it.canConvertToInt() }?.asInt()
            if (ordinal != expectedOrdinal || listUri.isNullOrEmpty() || statusIndex == null || statusIndex !in 0 until STATUS_ENTRY_COUNT) {
                throw WalletRetirementFailure(400, "INVALID_WIRE")
            }
            Triple(ordinal, listUri, statusIndex)
        }
        if (rows.map { it.second to it.third }.distinct().size != POA_PUBLIC_BATCH_SIZE) {
            throw WalletRetirementFailure(400, "INVALID_WIRE")
        }
        return rows
    }

    private fun findAssociationByCoordinates(ordered: List<Triple<Int, String, Int>>): LifecycleAssociation? {
        val first = ordered.first()
        val id = database.sql(
            """SELECT r.association_id FROM poa_status_reference r JOIN poa_association a ON a.association_id=r.association_id
               WHERE a.run_id=:run AND r.list_uri=:uri AND r.status_index=:index""",
        ).bind("run", inputs.runId).bind("uri", first.second).bind("index", first.third)
            .map { row, _ -> row.get("association_id", String::class.java)!! }.one().block() ?: return null
        val loaded = repository.loadAssociation(id) ?: return null
        val loadedCoords = loaded.poa.map { Triple(it.credentialOrdinal, it.listUri, it.statusIndex) }
        return loaded.takeIf { loadedCoords == ordered }
    }

    private fun paddedError(status: Int, code: String): Mono<ServerResponse> {
        val padded = PoaBgowPad.encode(
            Jcs.encode(JSON.createObjectNode().put("error", code)),
            POA_RETIREMENT_PADDED_BYTES,
            random,
        )
        return ServerResponse.status(status)
            .cacheControl(CacheControl.noStore())
            .contentType(MediaType.parseMediaType(POA_RETIREMENT_RESPONSE_CONTENT_TYPE))
            .header(HttpHeaders.CONTENT_ENCODING, "bgow-pad-v1")
            .contentLength(padded.size.toLong())
            .bodyValue(padded)
    }

    private companion object {
        val REQUEST_BODY_FIELDS = setOf("profile_id", "run_id", "generation_id", "ordered_30_status_references", "target_status")
        val ORDERED_REF_FIELDS = setOf("credential_ordinal", "list_uri", "status_index")
        val RECEIPT_CLAIMS = setOf(
            "iss", "aud", "iat", "exp", "jti", "domain", "profile_id", "run_id", "family_dpop_jkt",
            "successor_batch_association_id", "successor_generation_id", "predecessor_generation_id",
            "ordered_30_predecessor_status_references", "target_status",
        )
        val P256_SPEC: ECParameterSpec = AlgorithmParameters.getInstance("EC").apply {
            init(ECGenParameterSpec("secp256r1"))
        }.getParameterSpec(ECParameterSpec::class.java)
    }
}
