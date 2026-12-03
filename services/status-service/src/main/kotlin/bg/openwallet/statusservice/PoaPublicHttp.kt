package bg.openwallet.statusservice

import org.springframework.core.io.buffer.DataBufferUtils
import org.springframework.http.CacheControl
import org.springframework.http.HttpHeaders
import org.springframework.http.MediaType
import org.springframework.r2dbc.core.DatabaseClient
import org.springframework.transaction.reactive.TransactionalOperator
import org.springframework.web.reactive.function.server.RequestPredicates.GET
import org.springframework.web.reactive.function.server.RequestPredicates.POST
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
private const val POA_PUBLIC_PROFILE = "synthetic-proof-of-age-mdoc-v1"
private const val POA_PUBLIC_BATCH_SIZE = 30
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
    private val objectStore: PublishedObjectStore,
    private val database: DatabaseClient,
    private val seal: PrivateOperationSeal,
) {
    private val publisher = StatusListPublisher(profileId, runId, issuer, listOf(poaSigner), authority, seal)
    private data class CachedList(val packedSha256: String, val published: PublishedStatusList)
    private val cache = HashMap<String, CachedList>()

    fun publish(uri: String, at: Instant): PublishedStatusList? {
        val list = loadList(uri) ?: return null
        return signAndStore(list, uri, at)
    }

    fun publishAll(at: Instant): List<PublishedStatusList> {
        val uris = database.sql(
            """SELECT list_uri FROM status_list
               WHERE run_id=:run AND list_type='PROOF_OF_AGE_MDOC'
               ORDER BY created_at, list_id""",
        ).bind("run", runId).map { row, _ -> row.get("list_uri", String::class.java)!! }
            .all().collectList().block().orEmpty()
        return uris.mapNotNull { uri -> loadList(uri)?.let { signAndStore(it, uri, at) } }
    }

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

    @Synchronized
    private fun signAndStore(list: StatusList, uri: String, at: Instant): PublishedStatusList {
        val packedDigest = sha256Hex(list.packed())
        val cached = cache[uri]
        if (cached != null && cached.packedSha256 == packedDigest &&
            !at.isBefore(cached.published.issuedAt) &&
            at.isBefore(cached.published.expiresAt) &&
            at.isBefore(cached.published.issuedAt.plusSeconds(STATUS_TTL_SECONDS))
        ) {
            return cached.published
        }
        val baseExpiry = at.plusSeconds(STATUS_EXPIRY_SECONDS)
        val expiry = plannedTeardown?.let { minOf(baseExpiry, it) } ?: baseExpiry
        if (!expiry.isAfter(at)) throw StatusRefusal(RefusalCode.TEARDOWN_SEALED)
        val published = publisher.publish(list, uri, at, epoch = null, expiry = expiry)
        val digest = sha256Hex(published.compact.bytes())
        objectStore.putIfAbsent(digest, published.compact)
        cache[uri] = CachedList(packedDigest, published)
        return published
    }
}

internal fun poaPublicRouter(handler: PoaPublicHttp): RouterFunction<ServerResponse> = RouterFunctions.route()
    .route(POST("/proof-of-age/v1/{run_id}/prior-generation-retirements"), handler::retirePriorGeneration)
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
) {
    private val random = SecureRandom()
    private val listService: PoaStatusListService? = inputs.poaLifecycleSigner?.let { signer ->
        PoaStatusListService(
            inputs.profileId, inputs.runId, inputs.issuer, inputs.plannedTeardown,
            signer, inputs.authority, inputs.objectStore, database, seal,
        )
    }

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
            val now = inputs.clock.instant()
            if (!seal.isOpen()) {
                val tombstone = service.loadFinalTombstone(uri)
                    ?: throw StatusRefusal(RefusalCode.TEARDOWN_SEALED)
                return@fromCallable tombstone.bytes() to 0L
            }
            if (!now.isBefore(inputs.plannedTeardown)) throw StatusRefusal(RefusalCode.TEARDOWN_SEALED)
            val published = service.publish(uri, now) ?: return@fromCallable null
            val remaining = Duration.between(now, published.expiresAt).seconds.coerceAtLeast(0L)
            val maxAge = minOf(STATUS_TTL_SECONDS, remaining)
            published.compact.bytes() to maxAge
        }.subscribeOn(Schedulers.boundedElastic()).flatMap { (bytes, maxAge) ->
            val cache = if (maxAge >= 1L) CacheControl.maxAge(maxAge, TimeUnit.SECONDS).cachePublic()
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

    fun retirePriorGeneration(request: ServerRequest): Mono<ServerResponse> {
        val pathRunId = request.pathVariable("run_id")
        if (pathRunId != inputs.runId) {
            return paddedError(400, "WRONG_RUN")
        }
        val signer = inputs.poaLifecycleSigner ?: return paddedError(503, "SIGNER_UNAVAILABLE")
        if (request.uri().rawQuery != null) return paddedError(400, "INVALID_WIRE")
        val contentType = request.headers().header(HttpHeaders.CONTENT_TYPE).singleOrNull()
        val contentEncoding = request.headers().header(HttpHeaders.CONTENT_ENCODING).singleOrNull()
        val acceptEncoding = request.headers().header(HttpHeaders.ACCEPT_ENCODING)
        if (contentType != POA_RETIREMENT_REQUEST_CONTENT_TYPE ||
            contentEncoding != "bgow-pad-v1" ||
            (acceptEncoding.isNotEmpty() && acceptEncoding != listOf("bgow-pad-v1"))
        ) {
            return paddedError(400, "INVALID_WIRE")
        }
        val authorization = request.headers().header(HttpHeaders.AUTHORIZATION).singleOrNull()
        val dpopHeader = request.headers().header("DPoP").singleOrNull()
        if (authorization == null || !authorization.startsWith("DPoP ") || authorization.length <= 5 ||
            dpopHeader.isNullOrBlank()
        ) {
            return paddedError(401, "RETIREMENT_AUTH_REQUIRED")
        }
        val receiptCompact = authorization.substring(5)
        return DataBufferUtils.join(request.exchange().request.body, POA_RETIREMENT_PADDED_BYTES).map { buffer ->
            try {
                ByteArray(buffer.readableByteCount()).also(buffer::read)
            } finally {
                DataBufferUtils.release(buffer)
            }
        }.switchIfEmpty(Mono.error(WalletRetirementFailure(400, "INVALID_WIRE")))
            .flatMap { rawBody ->
                Mono.fromCallable {
                    processWalletRetirement(signer, receiptCompact, dpopHeader, rawBody)
                }.subscribeOn(Schedulers.boundedElastic())
            }
            .flatMap { paddedResponse ->
                ServerResponse.ok()
                    .cacheControl(CacheControl.noStore())
                    .contentType(MediaType.parseMediaType(POA_RETIREMENT_RESPONSE_CONTENT_TYPE))
                    .header(HttpHeaders.CONTENT_ENCODING, "bgow-pad-v1")
                    .contentLength(paddedResponse.size.toLong())
                    .bodyValue(paddedResponse)
            }
            .onErrorResume { failure ->
                when (failure) {
                    is WalletRetirementFailure -> paddedError(failure.status, failure.code)
                    is org.springframework.core.io.buffer.DataBufferLimitException,
                    is IllegalArgumentException, is tools.jackson.core.JacksonException -> paddedError(400, "INVALID_WIRE")
                    is StatusRefusal -> when (failure.code) {
                        RefusalCode.TEARDOWN_SEALED -> paddedError(410, "TERMINAL_GONE")
                        RefusalCode.INVALID_WIRE, RefusalCode.ASSOCIATION_PARTIAL -> paddedError(400, failure.code.name)
                        RefusalCode.ASSOCIATION_CONFLICT, RefusalCode.RETIREMENT_INVALID -> paddedError(409, failure.code.name)
                        else -> paddedError(503, failure.code.name)
                    }
                    else -> paddedError(503, "STATUS_UNAVAILABLE")
                }
            }
    }

    private fun processWalletRetirement(
        signer: ProjectionSigner,
        receiptCompact: String,
        dpopCompact: String,
        rawBody: ByteArray,
    ): ByteArray = seal.withOpenPublication {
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
            receiptJti == null || runCatching { decodeB64(receiptJti).size == 16 }.getOrDefault(false).not() ||
            familyDpopJkt == null || runCatching { decodeB64(familyDpopJkt).size == 32 }.getOrDefault(false).not() ||
            successorAssocId == null || runCatching { decodeB64(successorAssocId).size == 16 }.getOrDefault(false).not() ||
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
        reserveDpopReplay(dpopJtiDigest, bindingDigest, dpopExpiresAt, now)

        // Look up the predecessor association matching all 30 ordered status coordinates.
        val association = findAssociationByCoordinates(orderedRefs)
            ?: throw WalletRetirementFailure(409, "RETIREMENT_INVALID")

        // Check durable idempotency table before mutating, and commit atomically on first retirement.
        val existing = database.sql(
            "SELECT binding_digest, padded_response, committed_at FROM poa_wallet_retirement WHERE association_id=:id AND run_id=:run",
        ).bind("id", association.associationId).bind("run", inputs.runId).map { row, _ ->
            Triple(
                row.get("binding_digest", String::class.java)!!,
                row.get("padded_response", ByteArray::class.java)!!,
                row.get("committed_at", Instant::class.java)!!,
            )
        }.one().block()
        if (existing != null) {
            val (savedBinding, savedResponse, savedCommittedAt) = existing
            if (savedBinding != bindingDigest) throw WalletRetirementFailure(409, "ASSOCIATION_CONFLICT")
            val replayHorizon = minOf(savedCommittedAt.plus(Duration.ofHours(24)), inputs.plannedTeardown)
            if (!now.isBefore(replayHorizon)) throw WalletRetirementFailure(410, "TERMINAL_GONE")
            return@withOpenPublication savedResponse.copyOf()
        }

        repository.retire(association.associationId, association.poa, now)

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
        val responseBytes = PoaBgowPad.encode(
            Jcs.encode(JSON.createObjectNode().set("results", rows)),
            POA_RETIREMENT_PADDED_BYTES,
            random,
        )
        val persisted = transactions.execute {
            database.sql(
                """INSERT INTO poa_wallet_retirement(association_id, run_id, binding_digest, padded_response, committed_at)
                   VALUES(:id, :run, :binding, :response, :at)
                   ON CONFLICT (association_id) DO NOTHING""",
            ).bind("id", association.associationId).bind("run", inputs.runId).bind("binding", bindingDigest)
                .bind("response", responseBytes).bind("at", now).fetch().rowsUpdated().then(
                    database.sql(
                        "SELECT binding_digest, padded_response FROM poa_wallet_retirement WHERE association_id=:id",
                    ).bind("id", association.associationId).map { row, _ ->
                        row.get("binding_digest", String::class.java)!! to row.get("padded_response", ByteArray::class.java)!!
                    }.one(),
                )
        }.single().block()!!
        if (persisted.first != bindingDigest) throw WalletRetirementFailure(409, "ASSOCIATION_CONFLICT")
        persisted.second.copyOf()
    }

    private fun reserveDpopReplay(jtiDigest: String, bindingDigest: String, expiresAt: Instant, now: Instant) {
        val inserted = transactions.execute {
            database.sql("DELETE FROM dpop_replay WHERE expires_at <= :now").bind("now", now).fetch().rowsUpdated()
                .then(
                    database.sql(
                        """INSERT INTO dpop_replay(jti_digest, binding_digest, expires_at)
                           VALUES(:jti, :binding, :exp) ON CONFLICT (jti_digest) DO NOTHING""",
                    ).bind("jti", jtiDigest).bind("binding", bindingDigest).bind("exp", expiresAt).fetch().rowsUpdated(),
                )
        }.single().block() ?: 0L
        if (inserted != 1L) throw WalletRetirementFailure(401, "DPOP_REPLAY")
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
            jti.isNullOrBlank() || jti.length > 256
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
