package bg.openwallet.attestationprovider

import tools.jackson.databind.node.ArrayNode
import tools.jackson.databind.node.ObjectNode
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.time.Clock
import java.time.Instant

internal enum class BatchPhase { PREPARED, ASSOCIATED, COMMITTED, TERMINAL }

internal data class NonceState(
    val value: String, val issuedAt: Instant, val expiresAt: Instant, var requestDigest: String? = null,
)

internal data class AllocationIntent(val grantJti: String, val requestDigest: String, val associationId: String)

internal data class BatchRecord(
    val bindingDigest: String,
    val requestDigest: String,
    val grantJti: String,
    val grantExpiresAt: Instant,
    val accessTokenJti: String,
    val accessTokenExpiresAt: Instant,
    val epochId: String,
    val wiaDigest: String,
    val kaDigest: String,
    val nonce: String,
    val nonceExpiresAt: Instant,
    val proofExpiresAt: Instant,
    val dpopJkt: String,
    val association: StatusAssociation,
    val generationId: Long,
    val credentials: List<ExactBytes>,
    var response: ExactBytes,
    var phase: BatchPhase,
    var statusEvidenceDigest: String? = null,
    var retirementReceipt: String = "NONE",
    var committedAt: Instant? = null,
    var replayed: Boolean = false,
    var cutoverAt: Instant? = null,
    var retiredAt: Instant? = null,
) {
    fun copySafe(): BatchRecord = copy(credentials = credentials.map { ExactBytes(it.bytes()) }, response = ExactBytes(response.bytes()),
        association = association.copy(references = association.references.toList()))
}

private const val MAX_LIVE_NONCES = 4096
private const val MAX_DPOP_REPLAY = 4096

internal class AttestationStateStore(
    private val path: Path,
    private val clock: Clock = Clock.systemUTC(),
    private val maxLiveNonces: Int = MAX_LIVE_NONCES,
    private val maxDpopReplay: Int = MAX_DPOP_REPLAY,
) {
    private val nonces = linkedMapOf<String, NonceState>()
    private val batches = linkedMapOf<String, BatchRecord>()
    private val allocationIntents = linkedMapOf<String, AllocationIntent>()
    private val dpopReplay = linkedMapOf<String, Instant>()
    private val invalidNonceEpochs = linkedMapOf<String, Int>()
    init {
        require(maxLiveNonces in 1..MAX_LIVE_NONCES)
        require(maxDpopReplay in 1..MAX_DPOP_REPLAY)
        load()
    }

    @Synchronized fun createNonce(nonce: NonceState) {
        val now = clock.instant()
        val live = nonces.filterTo(linkedMapOf()) { now.isBefore(it.value.expiresAt) }
        if (!now.isBefore(nonce.expiresAt) || nonce.value in live) throw ProtocolFailure(FailureReason.INVALID_NONCE)
        if (live.size >= maxLiveNonces) throw ProtocolFailure(FailureReason.NONCE_CAPACITY)

        live[nonce.value] = nonce.copy()
        persist(nonceRows = live.values)
        nonces.clear()
        nonces.putAll(live)
    }

    @Synchronized fun nonce(value: String): NonceState? = nonces[value]?.copy()

    @Synchronized fun bindNonce(value: String, requestDigest: String) {
        val state = nonces[value] ?: throw ProtocolFailure(FailureReason.INVALID_NONCE)
        if (state.requestDigest != null && state.requestDigest != requestDigest) throw ProtocolFailure(FailureReason.INVALID_NONCE)
        val updated = state.copy(requestDigest = requestDigest)
        val staged = LinkedHashMap(nonces).apply { put(value, updated) }
        persist(nonceRows = staged.values)
        nonces[value] = updated
    }

    @Synchronized fun consumeSingleUseNonce(value: String, now: Instant) {
        val state = nonces[value] ?: throw ProtocolFailure(FailureReason.INVALID_NONCE)
        if (state.requestDigest != null || !now.isBefore(state.expiresAt)) {
            throw ProtocolFailure(FailureReason.INVALID_NONCE)
        }
        val consumed = state.copy(requestDigest = "CONSUMED")
        val staged = LinkedHashMap(nonces).apply { put(value, consumed) }
        persist(nonceRows = staged.values)
        nonces[value] = consumed
    }

    @Synchronized fun reserveDpop(jkt: String, jti: String, expiresAt: Instant, now: Instant) {
        val live = dpopReplay.filterTo(linkedMapOf()) { now.isBefore(it.value) }
        val key = "$jkt:$jti"
        if (live.containsKey(key)) throw ProtocolFailure(FailureReason.REPLAY)
        if (live.size >= maxDpopReplay) throw ProtocolFailure(FailureReason.NONCE_CAPACITY)
        live[key] = expiresAt
        persist(dpopReplayRows = live)
        dpopReplay.clear()
        dpopReplay.putAll(live)
    }

    @Synchronized fun findByGrant(jti: String): BatchRecord? = batches[jti]?.copySafe()

    @Synchronized fun beginAllocation(intent: AllocationIntent): AllocationIntent {
        val existing = allocationIntents[intent.grantJti]
        if (existing != null && existing != intent) throw ProtocolFailure(FailureReason.CONFLICT)
        if (existing == null) {
            val copied = intent.copy()
            val staged = LinkedHashMap(allocationIntents).apply { put(copied.grantJti, copied) }
            persist(allocationIntentRows = staged.values)
            allocationIntents[copied.grantJti] = copied
        }
        return allocationIntents.getValue(intent.grantJti).copy()
    }

    @Synchronized fun allocationIntent(jti: String): AllocationIntent? = allocationIntents[jti]?.copy()

    @Synchronized fun prepare(record: BatchRecord) {
        if (batches.containsKey(record.grantJti)) throw ProtocolFailure(FailureReason.CONFLICT)
        val copied = record.copySafe()
        val stagedBatches = LinkedHashMap(batches).apply { put(copied.grantJti, copied) }
        val stagedIntents = LinkedHashMap(allocationIntents).apply { remove(copied.grantJti) }
        persist(allocationIntentRows = stagedIntents.values, batchRowsMap = stagedBatches)
        batches[copied.grantJti] = copied
        allocationIntents.remove(copied.grantJti)
    }

    @Synchronized fun associate(jti: String, evidenceDigest: String, retirementReceipt: String) {
        val record = batches[jti] ?: throw ProtocolFailure(FailureReason.CONFLICT)
        if (record.phase != BatchPhase.PREPARED && record.phase != BatchPhase.ASSOCIATED) throw ProtocolFailure(FailureReason.CONFLICT)
        if (record.statusEvidenceDigest != null && record.statusEvidenceDigest != evidenceDigest) throw ProtocolFailure(FailureReason.CONFLICT)
        val updated = record.copy(
            statusEvidenceDigest = evidenceDigest,
            retirementReceipt = retirementReceipt,
            phase = BatchPhase.ASSOCIATED,
        )
        val stagedBatches = LinkedHashMap(batches).apply { put(jti, updated) }
        persist(batchRowsMap = stagedBatches)
        batches[jti] = updated
    }

    @Synchronized fun commit(jti: String, now: Instant) {
        val record = batches[jti] ?: throw ProtocolFailure(FailureReason.CONFLICT)
        if (record.phase != BatchPhase.ASSOCIATED || record.statusEvidenceDigest == null) throw ProtocolFailure(FailureReason.STATUS_UNAVAILABLE)
        val committed = record.copy(phase = BatchPhase.COMMITTED, committedAt = now)
        val stagedBatches = LinkedHashMap(batches).apply { put(jti, committed) }
        persist(batchRowsMap = stagedBatches)
        batches[jti] = committed
    }

    @Synchronized fun terminal(jti: String) {
        val record = batches[jti] ?: return
        val purged = record.copy(
            phase = BatchPhase.TERMINAL,
            replayed = true,
            response = ExactBytes(ByteArray(0)),
            credentials = emptyList(),
        )
        val stagedBatches = LinkedHashMap(batches).apply { put(jti, purged) }
        persist(batchRowsMap = stagedBatches)
        batches[jti] = purged
    }

    @Synchronized fun markReplayed(jti: String) {
        val record = batches[jti] ?: throw ProtocolFailure(FailureReason.CONFLICT)
        if (record.replayed) throw ProtocolFailure(FailureReason.TERMINAL_GONE)
        val replayed = record.copy(
            replayed = true,
            response = ExactBytes(ByteArray(0)),
            credentials = emptyList(),
        )
        val stagedBatches = LinkedHashMap(batches).apply { put(jti, replayed) }
        persist(batchRowsMap = stagedBatches)
        batches[jti] = replayed
    }

    @Synchronized fun cutover(generationId: Long, now: Instant) {
        val record = batches.values.singleOrNull { it.generationId == generationId && it.phase == BatchPhase.COMMITTED }
            ?: throw ProtocolFailure(FailureReason.CONFLICT)
        if (record.cutoverAt != null && record.cutoverAt != now) throw ProtocolFailure(FailureReason.CONFLICT)
        val updated = record.copy(cutoverAt = now)
        val stagedBatches = LinkedHashMap(batches).apply { put(record.grantJti, updated) }
        persist(batchRowsMap = stagedBatches)
        batches[record.grantJti] = updated
    }

    @Synchronized fun markRetired(generationId: Long, at: Instant) {
        val record = batches.values.singleOrNull { it.generationId == generationId } ?: throw ProtocolFailure(FailureReason.CONFLICT)
        val updated = record.copy(retiredAt = at)
        val stagedBatches = LinkedHashMap(batches).apply { put(record.grantJti, updated) }
        persist(batchRowsMap = stagedBatches)
        batches[record.grantJti] = updated
    }

    @Synchronized fun committedGenerations(): List<BatchRecord> = batches.values.filter { it.phase == BatchPhase.COMMITTED }.map(BatchRecord::copySafe)
    @Synchronized fun snapshot(): List<BatchRecord> = batches.values.map(BatchRecord::copySafe)
    @Synchronized fun nonceCount(): Int = nonces.size
    @Synchronized fun dpopReplayCount(): Int = dpopReplay.size

    @Synchronized fun requireFirstInvalidNonce(epochId: String) {
        if (invalidNonceEpochs.getOrDefault(epochId, 0) >= 1) throw ProtocolFailure(FailureReason.SECOND_INVALID_NONCE)
    }

    @Synchronized fun terminalizeInvalidNonce(epochId: String) {
        val count = invalidNonceEpochs.getOrDefault(epochId, 0)
        if (count >= 1) throw ProtocolFailure(FailureReason.SECOND_INVALID_NONCE)
        val staged = LinkedHashMap(invalidNonceEpochs).apply { put(epochId, 1) }
        persist(invalidNonceEpochRows = staged)
        invalidNonceEpochs[epochId] = 1
    }

    private fun persist(
        nonceRows: Collection<NonceState> = nonces.values,
        dpopReplayRows: Map<String, Instant> = dpopReplay,
        allocationIntentRows: Collection<AllocationIntent> = allocationIntents.values,
        invalidNonceEpochRows: Map<String, Int> = invalidNonceEpochs,
        batchRowsMap: Map<String, BatchRecord> = batches,
    ) {
        val parent = Files.createDirectories(path.toAbsolutePath().parent)
        val bytes = Jcs.encode(toNode(nonceRows, dpopReplayRows, allocationIntentRows, invalidNonceEpochRows, batchRowsMap))
        val temporary = Files.createTempFile(parent, ".attestation-", ".new")
        try {
            FileChannel.open(temporary, StandardOpenOption.WRITE).use { file ->
                val buffer = java.nio.ByteBuffer.wrap(bytes)
                while (buffer.hasRemaining()) file.write(buffer)
                file.force(true)
            }
            FileChannel.open(parent, StandardOpenOption.READ).use { directory ->
                Files.move(temporary, path, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
                directory.force(true)
            }
        } finally {
            Files.deleteIfExists(temporary)
        }
    }

    private fun load() {
        if (!Files.exists(path)) return
        val bytes = Files.readAllBytes(path)
        val root = JSON.readTree(bytes.copyOf()) as? ObjectNode ?: error("invalid attestation state")
        Jcs.requireExact(bytes, root)
        root["nonces"].forEach { row ->
            val nonce = NonceState(row["value"].asString(), instant(row["issued_at"]), instant(row["expires_at"]),
                row["request_digest"]?.takeUnless(JsonNodeNull::isNull)?.asString())
            nonces[nonce.value] = nonce
        }
        root["dpop_replay"].forEach { row -> dpopReplay[row["key"].asString()] = instant(row["expires_at"]) }
        root["allocation_intents"].forEach { row ->
            val value = AllocationIntent(row["grant_jti"].asString(), row["request_digest"].asString(), row["association_id"].asString())
            allocationIntents[value.grantJti] = value
        }
        root["invalid_nonce_epochs"].forEach { row -> invalidNonceEpochs[row["epoch_id"].asString()] = row["count"].asInt() }
        root["batches"].forEach { rawRow ->
            val row = rawRow as ObjectNode
            val associationNode = row["association"]
            fun upstream(prefix: String) = UpstreamStatus(associationNode["${prefix}_status_uri"].asString(),
                associationNode["${prefix}_status_index"].asInt(), instant(associationNode["${prefix}_status_exp"]))
            val referenceNodes = associationNode["proof_of_age_status_references"]
            val refs = (0 until referenceNodes.size()).map { index -> referenceNodes[index].let {
                StatusReference(it["credential_ordinal"].asInt(), it["list_uri"].asString(), it["status_index"].asInt(), instant(it["credential_valid_until"]))
            } }
            val association = StatusAssociation(associationNode["profile_id"].asString(), associationNode["run_id"].asString(),
                associationNode["association_id"].asString(), upstream("wia"), upstream("ka"), refs,
                instant(associationNode["created_at"]), instant(associationNode["expires_at"]))
            val phase = BatchPhase.valueOf(row["phase"].asString())
            val replayed = row["replayed"].asBoolean()
            val rawResponse = row["response"].asString()
            val response = when {
                rawResponse.isEmpty() && (phase == BatchPhase.TERMINAL || replayed) -> ExactBytes(ByteArray(0))
                else -> ExactBytes(decodeBase64Url(rawResponse))
            }
            val record = BatchRecord(row["binding_digest"].asString(), row["request_digest"].asString(), row["grant_jti"].asString(),
                instant(row["grant_expires_at"]), row["access_token_jti"].asString(),
                instant(row["access_token_expires_at"]), row["epoch_id"].asString(),
                row["wia_digest"].asString(), row["ka_digest"].asString(), row["nonce"].asString(),
                instant(row["nonce_expires_at"]), instant(row["proof_expires_at"]), row["dpop_jkt"].asString(), association,
                row["generation_id"].asLong(), (0 until row["credentials"].size()).map { ExactBytes(decodeBase64Url(row["credentials"][it].asString())) },
                response, phase,
                text(row, "status_evidence_digest"), row["retirement_receipt"].asString(), time(row, "committed_at"),
                replayed, time(row, "cutover_at"), time(row, "retired_at"))
            batches[record.grantJti] = record
        }
        val now = clock.instant()
        if (nonces.values.removeIf { !now.isBefore(it.expiresAt) }) persist()
    }

    private fun toNode(
        storedNonces: Collection<NonceState>,
        storedDpopReplay: Map<String, Instant>,
        storedAllocationIntents: Collection<AllocationIntent>,
        storedInvalidNonceEpochs: Map<String, Int>,
        storedBatches: Map<String, BatchRecord>,
    ): ObjectNode {
        val root = JSON.createObjectNode(); val nonceRows = JSON.createArrayNode()
        storedNonces.forEach { nonceRows.add(JSON.createObjectNode().put("expires_at", it.expiresAt.epochSecond).put("issued_at", it.issuedAt.epochSecond)
            .put("request_digest", it.requestDigest).put("value", it.value)) }
        root.set("nonces", nonceRows)
        val replayRows = JSON.createArrayNode(); storedDpopReplay.forEach { (key, expiry) -> replayRows.add(JSON.createObjectNode().put("expires_at", expiry.epochSecond).put("key", key)) }
        root.set("dpop_replay", replayRows)
        root.set("allocation_intents", JSON.createArrayNode().also { rows -> storedAllocationIntents.forEach { value ->
            rows.add(JSON.createObjectNode().put("association_id", value.associationId).put("grant_jti", value.grantJti)
                .put("request_digest", value.requestDigest))
        } })
        root.set("invalid_nonce_epochs", JSON.createArrayNode().also { rows -> storedInvalidNonceEpochs.forEach { (epochId, count) ->
            rows.add(JSON.createObjectNode().put("count", count).put("epoch_id", epochId))
        } })
        val batchRows = JSON.createArrayNode()
        storedBatches.values.forEach { record ->
            val association = JSON.createObjectNode().put("association_id", record.association.associationId)
                .put("created_at", record.association.createdAt.epochSecond).put("expires_at", record.association.expiresAt.epochSecond)
                .put("profile_id", record.association.profileId).put("run_id", record.association.runId)
                .put("wia_status_uri", record.association.wia.uri).put("wia_status_index", record.association.wia.index)
                .put("wia_status_exp", record.association.wia.expiresAt.epochSecond)
                .put("ka_status_uri", record.association.ka.uri).put("ka_status_index", record.association.ka.index)
                .put("ka_status_exp", record.association.ka.expiresAt.epochSecond)
                .set("proof_of_age_status_references", JSON.createArrayNode().also { rows -> record.association.references.forEach { ref ->
                    rows.add(JSON.createObjectNode().put("credential_ordinal", ref.ordinal).put("credential_valid_until", ref.validUntil.epochSecond)
                        .put("list_uri", ref.uri).put("status_index", ref.index))
                } })
            batchRows.add(JSON.createObjectNode().put("binding_digest", record.bindingDigest).put("committed_at", record.committedAt?.epochSecond)
                .put("cutover_at", record.cutoverAt?.epochSecond).put("dpop_jkt", record.dpopJkt).put("generation_id", record.generationId)
                .put("access_token_expires_at", record.accessTokenExpiresAt.epochSecond).put("access_token_jti", record.accessTokenJti)
                .put("epoch_id", record.epochId)
                .put("grant_expires_at", record.grantExpiresAt.epochSecond).put("grant_jti", record.grantJti).put("ka_digest", record.kaDigest)
                .put("nonce", record.nonce).put("nonce_expires_at", record.nonceExpiresAt.epochSecond).put("phase", record.phase.name)
                .put("proof_expires_at", record.proofExpiresAt.epochSecond).put("replayed", record.replayed).put("request_digest", record.requestDigest)
                .put("response", B64.encodeToString(record.response.bytes())).put("retired_at", record.retiredAt?.epochSecond)
                .put("retirement_receipt", record.retirementReceipt).put("status_evidence_digest", record.statusEvidenceDigest)
                .put("wia_digest", record.wiaDigest).set("association", association)
                .set("credentials", JSON.createArrayNode().also { a -> record.credentials.forEach { a.add(B64.encodeToString(it.bytes())) } }))
        }
        root.set("batches", batchRows)
        return root
    }

    private fun instant(node: tools.jackson.databind.JsonNode): Instant = Instant.ofEpochSecond(node.longValue())
    private fun text(node: ObjectNode, name: String): String? = node[name]?.takeUnless { it.isNull }?.asString()
    private fun time(node: ObjectNode, name: String): Instant? = node[name]?.takeUnless { it.isNull }?.let(::instant)
    private object JsonNodeNull { fun isNull(node: tools.jackson.databind.JsonNode): Boolean = node.isNull }
}
