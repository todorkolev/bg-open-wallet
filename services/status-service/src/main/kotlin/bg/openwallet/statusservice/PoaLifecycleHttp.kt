package bg.openwallet.statusservice

import org.springframework.core.io.buffer.DataBufferUtils
import org.springframework.http.CacheControl
import org.springframework.http.HttpHeaders
import org.springframework.http.MediaType
import org.springframework.r2dbc.core.DatabaseClient
import org.springframework.transaction.reactive.TransactionalOperator
import org.springframework.web.reactive.function.server.RequestPredicates.POST
import org.springframework.web.reactive.function.server.RouterFunction
import org.springframework.web.reactive.function.server.RouterFunctions
import org.springframework.web.reactive.function.server.ServerRequest
import org.springframework.web.reactive.function.server.ServerResponse
import reactor.core.publisher.Mono
import reactor.core.scheduler.Schedulers
import tools.jackson.databind.JsonNode
import tools.jackson.databind.node.ObjectNode
import java.security.MessageDigest
import java.security.SecureRandom
import java.time.Instant

internal const val POA_LIFECYCLE_PATH = "/internal/v1/poa/lifecycle"
private const val POA_PROFILE = "synthetic-proof-of-age-mdoc-v1"
private const val POA_BATCH_SIZE = 30
private const val MAX_BODY_BYTES = 65_536

internal fun poaLifecycleRouter(handler: PoaLifecycleHttp): RouterFunction<ServerResponse> {
    val router = RouterFunctions.route()
    listOf("wia-status", "allocate", "allocations/lookup", "associations/prepare", "associations/commit", "retire").forEach { action ->
        router.route(POST("$POA_LIFECYCLE_PATH/$action")) { handler.handle(action, it) }
    }
    return router.build()
}

internal class PoaLifecycleHttp(
    private val bearer: String?,
    private val lifecycle: PoaInternalLifecycle?,
) {
    fun handle(action: String, request: ServerRequest): Mono<ServerResponse> {
        val token = request.headers().header(HttpHeaders.AUTHORIZATION).singleOrNull()
        if (bearer == null || token == null || !MessageDigest.isEqual(ascii("Bearer $bearer"), ascii(token))) {
            return error(401, "WORKLOAD_AUTH_REQUIRED")
        }
        val service = lifecycle ?: return error(503, "STATUS_UNAVAILABLE")
        if (request.uri().rawQuery != null || request.headers().header(HttpHeaders.CONTENT_ENCODING).isNotEmpty() ||
            request.headers().header(HttpHeaders.CONTENT_TYPE) != listOf(MediaType.APPLICATION_JSON_VALUE)) {
            return error(400, "INVALID_WIRE")
        }
        return DataBufferUtils.join(request.exchange().request.body, MAX_BODY_BYTES).map { buffer ->
            try {
                ByteArray(buffer.readableByteCount()).also(buffer::read)
            } finally {
                DataBufferUtils.release(buffer)
            }
        }.switchIfEmpty(Mono.error(StatusRefusal(RefusalCode.INVALID_WIRE)))
            .flatMap { bytes -> Mono.fromCallable {
                val node = JSON.readTree(bytes) as? ObjectNode ?: throw IllegalArgumentException()
                require(Jcs.encode(node).contentEquals(bytes))
                service.handle(action, node)
            }.subscribeOn(Schedulers.boundedElastic()) }
            .flatMap { result -> ServerResponse.ok().cacheControl(CacheControl.noStore()).contentType(MediaType.APPLICATION_JSON)
                .bodyValue(Jcs.encode(result)) }
            .onErrorResume { failure ->
                when (failure) {
                    is IllegalArgumentException, is tools.jackson.core.JacksonException,
                    is org.springframework.core.io.buffer.DataBufferLimitException -> error(400, "INVALID_WIRE")
                    is StatusRefusal -> when (failure.code) {
                        RefusalCode.INVALID_WIRE, RefusalCode.ASSOCIATION_PARTIAL -> error(400, failure.code.name)
                        RefusalCode.ASSOCIATION_CONFLICT, RefusalCode.RETIREMENT_INVALID -> error(409, failure.code.name)
                        else -> error(503, failure.code.name)
                    }
                    else -> error(503, "STATUS_UNAVAILABLE")
                }
            }
    }

    private fun error(status: Int, code: String): Mono<ServerResponse> =
        ServerResponse.status(status).cacheControl(CacheControl.noStore()).contentType(MediaType.APPLICATION_JSON)
            .bodyValue(Jcs.encode(JSON.createObjectNode().put("error", code)))
}

/** Durable reservation and signed workload receipts for SVC-ATTEST's private PoA status boundary. */
internal class PoaInternalLifecycle(
    private val inputs: StatusRuntimeInputs,
    private val state: StatusStateStore,
    private val repository: R2dbcStatusRepository,
    private val database: DatabaseClient,
    private val transactions: TransactionalOperator,
    private val walletDatabase: DatabaseClient,
    private val signer: ProjectionSigner,
    private val operationSeal: PrivateOperationSeal,
) {
    private val random = SecureRandom()

    fun handle(action: String, request: ObjectNode): ObjectNode = operationSeal.withOpenPublication {
        val now = inputs.clock.instant()
        require(!now.isBefore(inputs.runStart) && now.isBefore(inputs.plannedTeardown))
        when (action) {
            "wia-status" -> resolveWia(request, now)
            "allocate" -> allocate(request, now)
            "allocations/lookup" -> findAllocationValidity(request)
            "associations/prepare", "associations/commit" -> association(request, action.endsWith("commit"), now)
            "retire" -> retire(request)
            else -> throw IllegalArgumentException()
        }
    }

    private fun resolveWia(request: ObjectNode, now: Instant): ObjectNode {
        request.exact("run_id", "wia_sha256")
        requireRun(request)
        val digest = request.text("wia_sha256")
        require(digest.matches(Regex("[a-f0-9]{64}")))
        val row = walletDatabase.sql(
            """SELECT wia_status_uri,wia_status_index,wia_status_expires_at,false AS revoked
               FROM wp_issuance_process WHERE wia_digest=:digest
               UNION ALL
               SELECT m.wia_status_uri,m.wia_status_index,m.wia_status_expires_at,u.state='REVOKED' AS revoked
               FROM wp_mobile_wia_status m JOIN wp_unit u ON u.unit_handle=m.unit_handle
               WHERE m.wia_digest=:digest LIMIT 2""",
        ).bind("digest", digest).map { row, _ ->
            val uri = row.get("wia_status_uri", String::class.java)!!
            val idx = row.get("wia_status_index", Int::class.javaObjectType)!!
            val expiry = Instant.parse(row.get("wia_status_expires_at", String::class.java)!!)
            val expectedStatusExp = inputs.statusReferenceExpiry
            require(validUri(uri, "wia") && idx in 0 until STATUS_ENTRY_COUNT &&
                expiry == expectedStatusExp && now.isBefore(expiry))
            if (row.get("revoked", Boolean::class.javaObjectType) == true) {
                JSON.createObjectNode().put("status", "REVOKED")
            } else {
                JSON.createObjectNode().put("uri", uri).put("index", idx).put("expires_at", expiry.epochSecond)
            }
        }.all().collectList().block().orEmpty().singleOrNull() ?: throw StatusRefusal(RefusalCode.AUTHORITY_UNAVAILABLE)
        return row
    }

    private fun findAllocationValidity(request: ObjectNode): ObjectNode {
        request.exact("association_id", "run_id")
        requireRun(request)
        val id = request.text("association_id")
        require(decodeB64(id).size == 16)
        val reservation = transactions.execute {
            database.sql("SELECT pg_advisory_xact_lock(164884126, 201)").map { _, _ -> true }.one().then(Mono.defer {
                database.sql("SELECT valid_until, reference_json FROM poa_lifecycle_reservation WHERE association_id=:id AND run_id=:run")
                    .bind("id", id).bind("run", inputs.runId)
                    .map { row, _ ->
                        row.get("valid_until", Instant::class.java)!! to row.get("reference_json", ByteArray::class.java)!!
                    }.one()
            })
        }.singleOrEmpty().block()
        return JSON.createObjectNode().apply {
            if (reservation == null) {
                putNull("valid_until")
            } else {
                put("valid_until", reservation.first.epochSecond)
                val refs = (JSON.readTree(reservation.second) as? ObjectNode)?.get("references")
                if (refs != null) set("references", refs)
            }
        }
    }

    private fun allocate(request: ObjectNode, now: Instant): ObjectNode {
        request.exact("association_id", "count", "run_id", "valid_until")
        requireRun(request)
        val id = request.text("association_id")
        require(decodeB64(id).size == 16 && request.number("count") == POA_BATCH_SIZE.toLong())
        val validUntil = request.instant("valid_until")
        require(now.isBefore(validUntil) && validUntil <= inputs.plannedTeardown)
        return transactions.execute {
            database.sql("SELECT pg_advisory_xact_lock(164884126, 201)").map { _, _ -> true }.one().then(Mono.defer {
                val allocatedAt = requireMutationOpen()
                if (!allocatedAt.isBefore(validUntil)) throw StatusRefusal(RefusalCode.TEARDOWN_SEALED)
                database.sql("SELECT reference_json,valid_until FROM poa_lifecycle_reservation WHERE association_id=:id AND run_id=:run")
                    .bind("id", id).bind("run", inputs.runId).map { row, _ ->
                        if (row.get("valid_until", Instant::class.java) != validUntil) throw StatusRefusal(RefusalCode.ASSOCIATION_CONFLICT)
                        JSON.readTree(row.get("reference_json", ByteArray::class.java)!!) as ObjectNode
                    }.one().switchIfEmpty(Mono.defer { newReservation(id, validUntil, allocatedAt) })
            })
        }.single().block()!!
    }

    private fun newReservation(id: String, validUntil: Instant, now: Instant): Mono<ObjectNode> =
        allocateCoordinates(POA_BATCH_SIZE, now).flatMap { coordinates ->
            if (!requireMutationOpen().isBefore(validUntil)) throw StatusRefusal(RefusalCode.TEARDOWN_SEALED)
            val refs = JSON.createArrayNode()
            coordinates.forEachIndexed { index, (uri, statusIndex) ->
                refs.add(referenceJson(PoaStatusReference(index, uri, statusIndex, validUntil)))
            }
            val result = JSON.createObjectNode().set("references", refs)
            database.sql(
                """INSERT INTO poa_lifecycle_reservation(association_id,run_id,valid_until,reference_json)
                   VALUES(:id,:run,:until,:json)""",
            ).bind("id", id).bind("run", inputs.runId).bind("until", validUntil)
                .bind("json", Jcs.encode(result)).fetch().rowsUpdated().then(Mono.fromCallable {
                    if (!requireMutationOpen().isBefore(validUntil)) throw StatusRefusal(RefusalCode.TEARDOWN_SEALED)
                    result
                })
        }

    private data class OpenList(val id: String, val uri: String, val assigned: Int)

    /** Runs with the allocation transaction and the PoA allocation lock already held. */
    private fun allocateCoordinates(count: Int, now: Instant): Mono<List<Pair<String, Int>>> =
        database.sql(
            """SELECT list_id,list_uri,assigned_count FROM status_list WHERE run_id=:run AND list_type='PROOF_OF_AGE_MDOC'
               AND allocation_frozen=false AND assigned_count<:capacity ORDER BY created_at,list_id LIMIT 1 FOR UPDATE""",
        ).bind("run", inputs.runId).bind("capacity", STATUS_ROLLOVER_ASSIGNMENTS)
            .map { row, _ -> OpenList(row.get("list_id", String::class.java)!!, row.get("list_uri", String::class.java)!!,
                row.get("assigned_count", Int::class.javaObjectType)!!) }
            .one().switchIfEmpty(Mono.defer { openPoaList(now) }).flatMap { list ->
                requireMutationOpen()
                require(validUri(list.uri, "poa"))
                val fromList = minOf(count, STATUS_ROLLOVER_ASSIGNMENTS - list.assigned)
                allocateFromList(list.id, fromList, now).flatMap { indices ->
                    val allocated = indices.map { list.uri to it }
                    val reachedCapacity = list.assigned + fromList == STATUS_ROLLOVER_ASSIGNMENTS
                    if (fromList == count) {
                        if (reachedCapacity) openPoaList(now).thenReturn(allocated)
                        else Mono.just(allocated)
                    } else {
                        allocateCoordinates(count - fromList, now).map { allocated + it }
                    }
                }
            }

    private fun allocateFromList(list: String, count: Int, now: Instant): Mono<List<Int>> =
        database.sql(
            "SELECT status_index FROM status_index_allocation WHERE list_id=:list AND index_state='UNUSED_ALLOCATABLE'",
        ).bind("list", list).map { row, _ -> row.get("status_index", Int::class.javaObjectType)!! }
            .all().collectList().flatMap { available ->
                if (available.size < count) throw StatusRefusal(RefusalCode.ALLOCATION_EXHAUSTED)
                val indices = available.toMutableList().also { java.util.Collections.shuffle(it, random) }.take(count)
                database.sql(
                    """UPDATE status_index_allocation SET index_state='ASSIGNED',status_value=0,assigned_at=:now
                       WHERE list_id=:list AND index_state='UNUSED_ALLOCATABLE' AND status_index IN (:indices)""",
                ).bind("list", list).bind("now", now).bind("indices", indices).fetch().rowsUpdated().flatMap { changed ->
                    if (changed != count.toLong()) throw StatusRefusal(RefusalCode.ALLOCATION_EXHAUSTED)
                    database.sql(
                        """UPDATE status_list SET assigned_count=assigned_count+:count,
                           allocation_frozen=(assigned_count+:count=:capacity) WHERE list_id=:list""",
                    ).bind("count", count).bind("capacity", STATUS_ROLLOVER_ASSIGNMENTS).bind("list", list)
                        .fetch().rowsUpdated().thenReturn(indices)
                }
            }

    private fun openPoaList(now: Instant): Mono<OpenList> {
        requireMutationOpen()
        return database.sql(
            """SELECT count(*) AS number FROM status_list WHERE run_id=:run AND list_type='PROOF_OF_AGE_MDOC'""",
        ).bind("run", inputs.runId).map { row, _ -> row.get("number", Long::class.javaObjectType)!! + 1 }.one().flatMap { number ->
            val id = "${inputs.runId}:poa:$number"
            val uri = "${inputs.issuer.trimEnd('/')}/poa/v1/${inputs.runId}/list-$number"
            val decoys = StatusList.create(id, StatusListType.PROOF_OF_AGE_MDOC, random).decoySnapshot().keys.toList()
            database.sql(
                """INSERT INTO status_list(list_id,profile_id,run_id,list_type,list_uri,bits,created_at)
                   VALUES(:id,:profile,:run,'PROOF_OF_AGE_MDOC',:uri,1,:now)""",
            ).bind("id", id).bind("profile", inputs.profileId).bind("run", inputs.runId)
                .bind("uri", uri).bind("now", now).fetch().rowsUpdated().then(database.sql(
                    """UPDATE status_list SET successor_list_id=:id WHERE list_id = (
                       SELECT list_id FROM status_list WHERE run_id=:run AND list_type='PROOF_OF_AGE_MDOC'
                       AND successor_list_id IS NULL AND allocation_frozen=true ORDER BY created_at DESC,list_id DESC LIMIT 1
                    )""",
                ).bind("id", id).bind("run", inputs.runId).fetch().rowsUpdated()).then(database.sql(
                    """INSERT INTO status_index_allocation(list_id,status_index,index_state,status_value)
                       SELECT :id,index,
                         CASE WHEN index IN (:decoys) THEN 'RESERVED_DECOY' ELSE 'UNUSED_ALLOCATABLE' END,
                         CASE WHEN index IN (:decoys) THEN 1 ELSE 0 END
                       FROM generate_series(0,:last) AS slots(index)""",
                ).bind("id", id).bind("decoys", decoys).bind("last", STATUS_ENTRY_COUNT - 1).fetch().rowsUpdated())
                .thenReturn(OpenList(id, uri, 0))
        }
    }

    private fun association(request: ObjectNode, commit: Boolean, now: Instant): ObjectNode {
        val required = setOf("association") + if (commit) setOf("retirement_authorization_receipt") else emptySet()
        require(request.propertyNames().toSet() in setOf(required, required + setOf("prior", "retirement_binding")))
        val node = request["association"] as? ObjectNode ?: throw IllegalArgumentException()
        node.exact("association_id", "created_at", "expires_at", "ka_status_exp", "ka_status_index", "ka_status_uri",
            "profile_id", "run_id", "wia_status_exp", "wia_status_index", "wia_status_uri", "proof_of_age_status_references")
        requireRun(node)
        require(node.text("profile_id") == POA_PROFILE)
        val refs = references(node["proof_of_age_status_references"])
        val association = LifecycleAssociation(POA_PROFILE, inputs.runId, node.text("association_id"),
            upstream(node, "wia"), node.instant("wia_status_exp"), upstream(node, "ka"), node.instant("ka_status_exp"),
            refs, node.instant("created_at"), node.instant("expires_at"))
        validateAssociation(association)
        val expectedStatusExp = inputs.statusReferenceExpiry
        require(association.createdAt <= now.plusSeconds(5) && now.isBefore(association.expiresAt) &&
            association.expiresAt <= inputs.plannedTeardown &&
            association.wiaStatusExp == expectedStatusExp && association.kaStatusExp == expectedStatusExp &&
            !expectedStatusExp.isBefore(now.plus(java.time.Duration.ofDays(31))) &&
            expectedStatusExp.isAfter(association.expiresAt))
        val prior = request["prior"]?.let { retirementCommand(it) }
        prior?.let { require(findPrior(it.second) != association.associationId) }
        val prepared = request.deepCopy()
        prepared.remove("retirement_authorization_receipt")
        val preparedDigest = sha256Hex(Jcs.encode(prepared))
        val retirement = prior?.let { (generation, refs) ->
            val binding = request["retirement_binding"]
            binding.exact("family_dpop_jkt", "successor_generation_id")
            val jkt = binding.text("family_dpop_jkt")
            val successor = binding.number("successor_generation_id")
            require(decodeB64(jkt).size == 32 && successor > generation)
            val ordered = orderedReferences(refs)
            JSON.createObjectNode().put("iss", inputs.issuer.trimEnd('/')).put("aud", "SVC-STATUS")
                .put("iat", now.epochSecond).put("exp", inputs.plannedTeardown.epochSecond)
                .put("jti", newAssociationId(random)).put("domain", POA_RETIREMENT_DOMAIN)
                .put("profile_id", POA_PROFILE).put("run_id", inputs.runId).put("family_dpop_jkt", jkt)
                .put("successor_batch_association_id", association.associationId)
                .put("successor_generation_id", successor).put("predecessor_generation_id", generation)
                .put("target_status", "INVALID").set("ordered_30_predecessor_status_references", ordered)
        }
        if (!commit) {
            val receipt = prepareReceipt(association, preparedDigest, retirement)
            return JSON.createObjectNode().put("retirement_authorization_receipt", receipt)
        }
        val (committedReceipt, committedAt) = commitAssociation(
            association, preparedDigest, request.text("retirement_authorization_receipt"), retirement,
        )
        val digest = sha256Hex(Jcs.encode(JSON.createObjectNode().put("association_sha256", sha256Hex(Jcs.encode(node)))
            .put("retirement_authorization_receipt", committedReceipt)))
        return evidence("commit_digest", digest, committedAt).put("retirement_authorization_receipt", committedReceipt)
    }

    private data class ReservationRow(
        val preparationSha256: String?,
        val preparedReceipt: String?,
        val committedReceipt: String?,
        val committedAt: Instant?,
        val referenceJson: ByteArray,
    )

    private fun prepareReceipt(
        association: LifecycleAssociation, digest: String, retirement: ObjectNode?,
    ): String = transactions.execute {
        database.sql(
            """SELECT preparation_sha256,retirement_receipt,committed_receipt,committed_at,reference_json
               FROM poa_lifecycle_reservation
               WHERE association_id=:id AND run_id=:run FOR UPDATE""",
        ).bind("id", association.associationId).bind("run", inputs.runId).map { row, _ ->
            ReservationRow(
                row.get("preparation_sha256", String::class.java),
                row.get("retirement_receipt", String::class.java),
                row.get("committed_receipt", String::class.java),
                row.get("committed_at", Instant::class.java),
                row.get("reference_json", ByteArray::class.java)!!,
            )
        }.one().switchIfEmpty(Mono.error(StatusRefusal(RefusalCode.ASSOCIATION_CONFLICT))).flatMap { row ->
            requireMutationOpen()
            if (references(JSON.readTree(row.referenceJson)["references"]) != association.poa ||
                (row.preparationSha256 != null && row.preparationSha256 != digest)
            ) {
                throw StatusRefusal(RefusalCode.ASSOCIATION_CONFLICT)
            }
            if (row.preparedReceipt != null) return@flatMap Mono.just(row.preparedReceipt)
            Mono.fromCallable {
                requireMutationOpen()
                if (retirement == null) "NONE" else CompactJwsCodec(signer).sign(
                    retirement, POA_RETIREMENT_RECEIPT_TYP, statusHeader = false,
                ).bytes().toString(Charsets.US_ASCII)
            }.subscribeOn(Schedulers.boundedElastic()).flatMap { issued ->
                requireMutationOpen()
                database.sql(
                    """UPDATE poa_lifecycle_reservation SET preparation_sha256=:digest,retirement_receipt=:receipt
                       WHERE association_id=:id""",
                ).bind("digest", digest).bind("receipt", issued).bind("id", association.associationId).fetch().rowsUpdated().map { updated ->
                    check(updated == 1L)
                    requireMutationOpen()
                    issued
                }
            }
        }
    }.single().block()!!

    private fun commitAssociation(
        association: LifecycleAssociation,
        digest: String,
        presentedReceipt: String,
        retirement: ObjectNode?,
    ): Pair<String, Instant> {
        val committed = transactions.execute {
            database.sql(
                """SELECT preparation_sha256,retirement_receipt,committed_receipt,committed_at,reference_json
                   FROM poa_lifecycle_reservation
                   WHERE association_id=:id AND run_id=:run FOR UPDATE""",
            ).bind("id", association.associationId).bind("run", inputs.runId).map { row, _ ->
                ReservationRow(
                    row.get("preparation_sha256", String::class.java),
                    row.get("retirement_receipt", String::class.java),
                    row.get("committed_receipt", String::class.java),
                    row.get("committed_at", Instant::class.java),
                    row.get("reference_json", ByteArray::class.java)!!,
                )
            }.one().switchIfEmpty(Mono.error(StatusRefusal(RefusalCode.ASSOCIATION_CONFLICT))).flatMap { row ->
                val commitTime = requireMutationOpen()
                if (references(JSON.readTree(row.referenceJson)["references"]) != association.poa ||
                    (row.preparationSha256 != null && row.preparationSha256 != digest)
                ) {
                    throw StatusRefusal(RefusalCode.ASSOCIATION_CONFLICT)
                }
                if (row.committedReceipt != null && row.committedAt != null) {
                    if (presentedReceipt != row.preparedReceipt && presentedReceipt != row.committedReceipt) {
                        throw StatusRefusal(RefusalCode.ASSOCIATION_CONFLICT)
                    }
                    return@flatMap Mono.just(row.committedReceipt to row.committedAt)
                }
                val expectedPrepared = row.preparedReceipt ?: if (retirement == null) "NONE" else null
                if (expectedPrepared == null || presentedReceipt != expectedPrepared) {
                    throw StatusRefusal(RefusalCode.ASSOCIATION_CONFLICT)
                }
                database.sql("SELECT created_at FROM poa_association WHERE association_id=:id")
                    .bind("id", association.associationId)
                    .map { existingRow, _ -> existingRow.get("created_at", Instant::class.java)!! }.one()
                    .flatMap { existingCreatedAt ->
                        requireMutationOpen()
                        // Pre-V6 committed association whose committed_receipt/committed_at were null:
                        // backfill deterministically from the historical prepared receipt & created_at without re-signing with now.
                        val historicalCommittedAt = Instant.ofEpochSecond(existingCreatedAt.epochSecond)
                        database.sql(
                            """UPDATE poa_lifecycle_reservation
                               SET preparation_sha256=:digest,
                                   retirement_receipt=COALESCE(retirement_receipt,:prepared),
                                   committed_receipt=:committed,
                                   committed_at=:at
                               WHERE association_id=:id""",
                        ).bind("digest", digest).bind("prepared", expectedPrepared)
                            .bind("committed", expectedPrepared).bind("at", historicalCommittedAt)
                            .bind("id", association.associationId).fetch().rowsUpdated()
                            .then(Mono.fromCallable {
                                requireMutationOpen()
                                expectedPrepared to historicalCommittedAt
                            })
                    }
                    .switchIfEmpty(Mono.defer {
                        Mono.fromCallable {
                            if (retirement == null) {
                                "NONE"
                            } else {
                                val preparedClaims = CompactJwsCodec(signer).verify(
                                    ascii(expectedPrepared), POA_RETIREMENT_RECEIPT_TYP, RECEIPT_CLAIMS_SET, statusHeader = false,
                                )
                                val preparedIat = preparedClaims["iat"].asLong()
                                if (preparedIat == commitTime.epochSecond) {
                                    expectedPrepared
                                } else {
                                    val commitClaims = retirement.deepCopy()
                                    commitClaims.put("jti", preparedClaims["jti"].asString())
                                    commitClaims.put("iat", commitTime.epochSecond)
                                    CompactJwsCodec(signer).sign(commitClaims, POA_RETIREMENT_RECEIPT_TYP, statusHeader = false)
                                        .bytes().toString(Charsets.US_ASCII)
                                }
                            }
                        }.subscribeOn(Schedulers.boundedElastic()).flatMap { committedReceipt ->
                            requireMutationOpen()
                            database.sql(
                                """INSERT INTO poa_association(profile_id,run_id,association_id,wia_status_uri,wia_status_index,wia_status_exp,
                                   ka_status_uri,ka_status_index,ka_status_exp,created_at,expires_at,last_upstream_check_at)
                                   VALUES(:profile,:run,:id,:wu,:wi,:we,:ku,:ki,:ke,:created,:expires,:created)""",
                            ).bind("profile", association.profileId).bind("run", association.runId).bind("id", association.associationId)
                                .bind("wu", association.wia.listUri).bind("wi", association.wia.statusIndex).bind("we", association.wiaStatusExp)
                                .bind("ku", association.ka.listUri).bind("ki", association.ka.statusIndex).bind("ke", association.kaStatusExp)
                                .bind("created", association.createdAt).bind("expires", association.expiresAt).fetch().rowsUpdated()
                                .thenMany(reactor.core.publisher.Flux.fromIterable(association.poa).concatMap { ref ->
                                    database.sql(
                                        """INSERT INTO poa_status_reference(association_id,credential_ordinal,list_uri,status_index,credential_valid_until,status_value)
                                           VALUES(:id,:ordinal,:uri,:idx,:until,0)""",
                                    ).bind("id", association.associationId).bind("ordinal", ref.credentialOrdinal).bind("uri", ref.listUri)
                                        .bind("idx", ref.statusIndex).bind("until", ref.credentialValidUntil).fetch().rowsUpdated()
                                }).then(
                                    database.sql(
                                        "INSERT INTO status_outbox(event_type,aggregate_id,payload,created_at) VALUES('ASSOCIATION_REGISTERED',:id,:payload,:at)",
                                    ).bind("id", association.associationId).bind("payload", "30").bind("at", association.createdAt).fetch().rowsUpdated(),
                                ).then(
                                    database.sql(
                                        """UPDATE poa_lifecycle_reservation
                                           SET preparation_sha256=:digest,
                                               retirement_receipt=COALESCE(retirement_receipt,:prepared),
                                               committed_receipt=:committed,
                                               committed_at=:at
                                           WHERE association_id=:id""",
                                    ).bind("digest", digest).bind("prepared", expectedPrepared)
                                        .bind("committed", committedReceipt).bind("at", commitTime)
                                        .bind("id", association.associationId).fetch().rowsUpdated(),
                                ).then(Mono.fromCallable {
                                    requireMutationOpen()
                                    committedReceipt to commitTime
                                })
                        }
                    })
            }
        }.single().block()!!
        observePoaAssociationCommit(database, association.associationId, inputs.runId, inputs.clock.instant())
        return committed
    }

    private fun requireMutationOpen(): Instant = inputs.clock.instant().also {
        if (!it.isBefore(inputs.plannedTeardown)) throw StatusRefusal(RefusalCode.TEARDOWN_SEALED)
    }

    private companion object {
        val RECEIPT_CLAIMS_SET = setOf(
            "iss", "aud", "iat", "exp", "jti", "domain", "profile_id", "run_id", "family_dpop_jkt",
            "successor_batch_association_id", "successor_generation_id", "predecessor_generation_id",
            "ordered_30_predecessor_status_references", "target_status",
        )
    }

    private fun retire(request: ObjectNode): ObjectNode {
        val (generation, refs) = retirementCommand(request)
        val committedId = findPriorOrNull(refs)
        val committedAt = if (committedId != null) {
            repository.retire(committedId, refs, ::requireMutationOpen).second
        } else {
            // Reconcile an allocated-but-uncommitted PREPARED batch whose association commit never landed:
            // verify the exact 30 coordinates match a durable reservation for this run and invalidate all 30 slots.
            val reserved = retireReservedUncommitted(refs)
            if (!reserved) throw StatusRefusal(RefusalCode.RETIREMENT_INVALID)
            requireMutationOpen()
        }
        val ordered = orderedReferences(refs)
        val digest = sha256Hex(Jcs.encode(JSON.createObjectNode().put("generation_id", generation).put("profile_id", POA_PROFILE)
            .put("run_id", inputs.runId).put("target_status", "INVALID").set("ordered_30_status_references", ordered)))
        requireMutationOpen()
        return evidence("command_digest", digest, committedAt)
    }

    private fun orderedReferences(refs: List<PoaStatusReference>) = JSON.createArrayNode().also { rows ->
        refs.forEach { ref ->
            rows.add(JSON.createObjectNode().put("credential_ordinal", ref.credentialOrdinal)
                .put("list_uri", ref.listUri).put("status_index", ref.statusIndex))
        }
    }

    private fun findPrior(refs: List<PoaStatusReference>): String =
        findPriorOrNull(refs) ?: throw StatusRefusal(RefusalCode.RETIREMENT_INVALID)

    private fun findPriorOrNull(refs: List<PoaStatusReference>): String? {
        val first = refs.first()
        val id = database.sql(
            """SELECT r.association_id FROM poa_status_reference r JOIN poa_association a ON a.association_id=r.association_id
               WHERE a.run_id=:run AND r.list_uri=:uri AND r.status_index=:index""",
        ).bind("run", inputs.runId).bind("uri", first.listUri).bind("index", first.statusIndex)
            .map { row, _ -> row.get("association_id", String::class.java)!! }.one().block()
        return id?.takeIf { repository.loadAssociation(it)?.poa == refs }
    }

    private fun retireReservedUncommitted(refs: List<PoaStatusReference>): Boolean {
        val expectedNode = JSON.createObjectNode().set("references", JSON.createArrayNode().also { arr ->
            refs.forEach { arr.add(referenceJson(it)) }
        })
        val expectedBytes = Jcs.encode(expectedNode)
        return transactions.execute {
            database.sql(
                """SELECT association_id FROM poa_lifecycle_reservation
                   WHERE run_id=:run AND reference_json=:json FOR UPDATE""",
            ).bind("run", inputs.runId).bind("json", expectedBytes)
                .map { row, _ -> row.get("association_id", String::class.java)!! }
                .one().flatMap { _ ->
                    requireMutationOpen()
                    reactor.core.publisher.Flux.fromIterable(refs).concatMap { ref ->
                        database.sql(
                            """UPDATE status_index_allocation allocation SET status_value=1
                               FROM status_list list
                               WHERE list.run_id=:run AND list.list_uri=:uri AND list.list_type='PROOF_OF_AGE_MDOC'
                                 AND allocation.list_id=list.list_id AND allocation.status_index=:idx
                                 AND allocation.index_state='ASSIGNED'""",
                        ).bind("run", inputs.runId).bind("uri", ref.listUri).bind("idx", ref.statusIndex)
                            .fetch().rowsUpdated()
                    }.then(Mono.fromCallable { requireMutationOpen(); true })
                }.defaultIfEmpty(false)
        }.single().block() == true
    }

    private fun retirementCommand(node: JsonNode): Pair<Long, List<PoaStatusReference>> {
        node.exact("generation_id", "run_id", "references")
        requireRun(node)
        val generation = node.number("generation_id")
        require(generation > 0)
        return generation to references(node["references"])
    }

    private fun evidence(name: String, digest: String, committedAt: Instant): ObjectNode {
        val signature = signer.signP1363(ascii(digest))
        if (highS(signature)) throw StatusRefusal(RefusalCode.SIGNER_UNAVAILABLE)
        return JSON.createObjectNode().put(name, digest).put("committed_at", committedAt.epochSecond)
            .put("signature", B64.encodeToString(signature))
    }

    private fun references(node: JsonNode): List<PoaStatusReference> {
        require(node.isArray && node.size() == POA_BATCH_SIZE)
        return node.mapIndexed { index, row ->
            row.exact("credential_ordinal", "credential_valid_until", "list_uri", "status_index")
            require(row.number("credential_ordinal") == index.toLong())
            val uri = row.text("list_uri")
            require(validUri(uri, "poa"))
            PoaStatusReference(index, uri, row.index("status_index"), row.instant("credential_valid_until"))
        }.also { require(it.map { ref -> ref.listUri to ref.statusIndex }.distinct().size == POA_BATCH_SIZE) }
    }

    private fun upstream(node: JsonNode, lane: String): StatusReference {
        val uri = node.text("${lane}_status_uri")
        require(validUri(uri, lane))
        return StatusReference(uri, node.index("${lane}_status_index"))
    }

    private fun validUri(uri: String, lane: String): Boolean =
        Regex("https://status[.]bg-open-wallet[.]test/$lane/v1/${Regex.escape(inputs.runId)}/[a-zA-Z0-9_-]{1,128}").matches(uri)

    private fun requireRun(node: JsonNode) = require(node.text("run_id") == inputs.runId)

    private fun referenceJson(ref: PoaStatusReference): ObjectNode = JSON.createObjectNode()
        .put("credential_ordinal", ref.credentialOrdinal).put("list_uri", ref.listUri).put("status_index", ref.statusIndex)
        .put("credential_valid_until", ref.credentialValidUntil.epochSecond)

    private fun JsonNode.exact(vararg fields: String) = require(isObject && propertyNames().toSet() == fields.toSet())
    private fun JsonNode.text(name: String): String = get(name)?.takeIf { it.isString }?.asString()?.takeIf(String::isNotEmpty)
        ?: throw IllegalArgumentException()
    private fun JsonNode.number(name: String): Long = get(name)?.takeIf { it.isIntegralNumber && it.canConvertToLong() }?.asLong()
        ?: throw IllegalArgumentException()
    private fun JsonNode.instant(name: String): Instant = Instant.ofEpochSecond(number(name).also { require(it in 1..253_402_300_799L) })
    private fun JsonNode.index(name: String): Int = number(name).also { require(it in 0 until STATUS_ENTRY_COUNT.toLong()) }.toInt()
}
