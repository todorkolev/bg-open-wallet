package bg.openwallet.statusservice

import java.io.ByteArrayOutputStream
import java.security.SecureRandom
import java.time.Instant
import java.util.zip.Deflater
import java.util.zip.Inflater

fun interface RandomIndexSource { fun nextIndex(bound: Int): Int }

class StatusList private constructor(
    val id: String,
    val type: StatusListType,
    private val states: Array<IndexState>,
    private val values: IntArray,
    internal val authoritativePidLayout: Boolean = false,
) {
    private var assignments = 0
    private var allocationFrozen = false
    private var successorOpened = false

    val assignedCount: Int get() = synchronized(this) { assignments }
    val sealed: Boolean get() = synchronized(this) { allocationFrozen }

    @Synchronized
    fun allocate(random: RandomIndexSource): Int {
        if (allocationFrozen) throw StatusRefusal(RefusalCode.ALLOCATION_SEALED)
        repeat(STATUS_ENTRY_COUNT * 4) {
            val index = random.nextIndex(STATUS_ENTRY_COUNT)
            require(index in 0 until STATUS_ENTRY_COUNT)
            if (states[index] == IndexState.UNUSED_ALLOCATABLE) return assign(index)
        }
        throw StatusRefusal(RefusalCode.ALLOCATION_EXHAUSTED)
    }

    @Synchronized
    internal fun allocateByRank(random: RandomIndexSource): Int {
        if (allocationFrozen) throw StatusRefusal(RefusalCode.ALLOCATION_SEALED)
        var rank = random.nextIndex(STATUS_ALLOCATABLE_COUNT - assignments)
        require(rank in 0 until STATUS_ALLOCATABLE_COUNT - assignments)
        for (index in states.indices) {
            if (states[index] != IndexState.UNUSED_ALLOCATABLE) continue
            if (rank-- != 0) continue
            return assign(index)
        }
        throw StatusRefusal(RefusalCode.ALLOCATION_EXHAUSTED)
    }

    private fun assign(index: Int): Int {
        states[index] = IndexState.ASSIGNED
        values[index] = StatusCode.VALID.code
        assignments += 1
        if (assignments == STATUS_ROLLOVER_ASSIGNMENTS) allocationFrozen = true
        return index
    }

    @Synchronized
    fun openSuccessor(factory: () -> StatusList): StatusList {
        if (!allocationFrozen || assignments != STATUS_ROLLOVER_ASSIGNMENTS || successorOpened) {
            throw StatusRefusal(RefusalCode.ALLOCATION_SEALED)
        }
        successorOpened = true
        return factory()
    }

    @Synchronized
    fun set(reference: Int, code: StatusCode) {
        require(reference in 0 until STATUS_ENTRY_COUNT)
        if (states[reference] == IndexState.RESERVED_DECOY) throw StatusRefusal(RefusalCode.DECOY_REFERENCE)
        if (states[reference] != IndexState.ASSIGNED) throw StatusRefusal(RefusalCode.INVALID_WIRE)
        if (code.code !in 0 until (1 shl type.bits)) throw StatusRefusal(RefusalCode.INVALID_WIRE)
        values[reference] = code.code
    }

    @Synchronized
    fun validateCredentialReference(index: Int) {
        if (index !in 0 until STATUS_ENTRY_COUNT || states[index] != IndexState.ASSIGNED || values[index] != StatusCode.VALID.code) {
            throw StatusRefusal(if (index in states.indices && states[index] == IndexState.RESERVED_DECOY) RefusalCode.DECOY_REFERENCE else RefusalCode.INVALID_WIRE)
        }
    }

    @Synchronized
    fun freezeAndInvalidateAssigned() {
        allocationFrozen = true
        states.indices.filter { states[it] == IndexState.ASSIGNED }.forEach { values[it] = StatusCode.INVALID.code }
    }

    @Synchronized
    internal fun stagedCopy(): StatusList = StatusList(id, type, states.copyOf(), values.copyOf(), authoritativePidLayout).also { staged ->
        staged.assignments = assignments
        staged.allocationFrozen = allocationFrozen
        staged.successorOpened = successorOpened
    }

    @Synchronized
    internal fun stagedFinalization(): StatusList = stagedCopy().also(StatusList::freezeAndInvalidateAssigned)

    @Synchronized fun packed(): ByteArray = pack(type.bits, values)
    @Synchronized fun stateAt(index: Int): IndexState = states[index]
    @Synchronized fun valueAt(index: Int): Int = values[index]
    @Synchronized fun decoySnapshot(): Map<Int, Int> = states.indices.filter { states[it] == IndexState.RESERVED_DECOY }
        .associateWith { values[it] }

    @Synchronized fun finalLayout(): FinalListLayout {
        val assigned = LinkedHashSet<Int>()
        val decoyInvalid = LinkedHashSet<Int>()
        val decoySuspended = LinkedHashSet<Int>()
        for (index in states.indices) {
            when (states[index]) {
                IndexState.ASSIGNED -> assigned += index
                IndexState.RESERVED_DECOY -> when (values[index]) {
                    StatusCode.INVALID.code -> decoyInvalid += index
                    StatusCode.SUSPENDED.code -> decoySuspended += index
                }
                IndexState.UNUSED_ALLOCATABLE -> Unit
            }
        }
        return FinalListLayout(assigned, decoyInvalid, decoySuspended)
    }

    companion object {
        fun create(id: String, type: StatusListType, random: SecureRandom): StatusList =
            createWithDecoys(id, type, random, emptySet())

        internal fun createWithDecoys(id: String, type: StatusListType, random: SecureRandom, excluded: Set<Int>): StatusList {
            require(excluded.size <= STATUS_ROLLOVER_ASSIGNMENTS && excluded.all { it in 0 until STATUS_ENTRY_COUNT })
            val states = Array(STATUS_ENTRY_COUNT) { IndexState.UNUSED_ALLOCATABLE }
            val values = IntArray(STATUS_ENTRY_COUNT)
            val decoys = linkedSetOf<Int>()
            while (decoys.size < STATUS_DECOY_COUNT) {
                val index = random.nextInt(STATUS_ENTRY_COUNT)
                if (index !in excluded) decoys += index
            }
            val shuffled = decoys.toMutableList().also { java.util.Collections.shuffle(it, random) }
            shuffled.forEachIndexed { offset, index ->
                states[index] = IndexState.RESERVED_DECOY
                values[index] = if (type.bits == 1 || offset < STATUS_DECOY_COUNT / 2) {
                    StatusCode.INVALID.code
                } else {
                    StatusCode.SUSPENDED.code
                }
            }
            return StatusList(id, type, states, values)
        }

        internal fun restorePoa(
            id: String,
            states: Array<IndexState>,
            values: IntArray,
            assignedCount: Int,
            allocationFrozen: Boolean,
        ): StatusList = restoreOneBit(id, StatusListType.PROOF_OF_AGE_MDOC, states, values, assignedCount, allocationFrozen)

        internal fun restoreOneBit(
            id: String,
            type: StatusListType,
            states: Array<IndexState>,
            values: IntArray,
            assignedCount: Int,
            allocationFrozen: Boolean,
        ): StatusList {
            require(type.bits == 1)
            require(states.size == STATUS_ENTRY_COUNT && values.size == STATUS_ENTRY_COUNT)
            require(assignedCount in 0..STATUS_ROLLOVER_ASSIGNMENTS)
            require(states.count { it == IndexState.ASSIGNED } == assignedCount)
            require(states.count { it == IndexState.RESERVED_DECOY } == STATUS_DECOY_COUNT)
            require(states.indices.all { index ->
                when (states[index]) {
                    IndexState.RESERVED_DECOY -> values[index] == StatusCode.INVALID.code
                    IndexState.UNUSED_ALLOCATABLE -> values[index] == StatusCode.VALID.code
                    IndexState.ASSIGNED -> values[index] in StatusCode.VALID.code..StatusCode.INVALID.code
                }
            })
            return StatusList(id, type, states.copyOf(), values.copyOf()).also {
                it.assignments = assignedCount
                it.allocationFrozen = allocationFrozen
            }
        }

        internal fun restorePid(id: String, type: StatusListType, decoys: ByteArray, assigned: Map<Int, StatusCode>): StatusList {
            require(type.isPid && decoys.size == STATUS_ENTRY_COUNT && assigned.size <= STATUS_ROLLOVER_ASSIGNMENTS)
            require(decoys.all { it in 0..2 } && (1..2).all { code -> decoys.count { it.toInt() == code } == STATUS_DECOY_COUNT / 2 })
            require(assigned.keys.all { it in decoys.indices && decoys[it].toInt() == 0 })
            val states = Array(STATUS_ENTRY_COUNT) { index ->
                when {
                    decoys[index].toInt() != 0 -> IndexState.RESERVED_DECOY
                    index in assigned -> IndexState.ASSIGNED
                    else -> IndexState.UNUSED_ALLOCATABLE
                }
            }
            val values = IntArray(STATUS_ENTRY_COUNT) { assigned[it]?.code ?: decoys[it].toInt() }
            return StatusList(id, type, states, values, authoritativePidLayout = true).also {
                it.assignments = assigned.size
                it.allocationFrozen = assigned.size == STATUS_ROLLOVER_ASSIGNMENTS
            }
        }
    }
}

internal fun pack(bits: Int, values: IntArray): ByteArray {
    require(bits == 1 || bits == 2)
    val result = ByteArray(STATUS_ENTRY_COUNT * bits / 8)
    values.forEachIndexed { index, value ->
        require(value in 0 until (1 shl bits))
        val bit = index * bits
        result[bit / 8] = (result[bit / 8].toInt() or (value shl (bit % 8))).toByte()
    }
    return result
}

internal fun zlibBase64Url(uncompressed: ByteArray): String {
    val deflater = Deflater(Deflater.DEFAULT_COMPRESSION, false)
    deflater.setInput(uncompressed.copyOf())
    deflater.finish()
    val output = ByteArrayOutputStream()
    val buffer = ByteArray(4096)
    while (!deflater.finished()) output.write(buffer, 0, deflater.deflate(buffer))
    deflater.end()
    return B64.encodeToString(output.toByteArray())
}

internal fun decodeStatusList(bits: Int, encoded: String): IntArray {
    if (bits != 1 && bits != 2) throw StatusRefusal(RefusalCode.INVALID_WIRE)
    val compressed = decodeB64(encoded)
    val expected = STATUS_ENTRY_COUNT * bits / 8
    val inflater = Inflater(false)
    return try {
        inflater.setInput(compressed)
        val packed = ByteArray(expected)
        var offset = 0
        while (!inflater.finished() && offset < packed.size) {
            val read = inflater.inflate(packed, offset, packed.size - offset)
            if (read == 0 && (inflater.needsDictionary() || inflater.needsInput())) break
            offset += read
        }
        if (!inflater.finished() || inflater.needsDictionary() || inflater.remaining != 0 || offset != expected) {
            throw StatusRefusal(RefusalCode.INVALID_WIRE)
        }
        IntArray(STATUS_ENTRY_COUNT) { index ->
            val bit = index * bits
            (packed[bit / 8].toInt().ushr(bit % 8)) and ((1 shl bits) - 1)
        }.also { values ->
            if (bits == 2 && values.any { it == 3 }) throw StatusRefusal(RefusalCode.INVALID_WIRE)
        }
    } catch (failure: StatusRefusal) {
        throw failure
    } catch (failure: Exception) {
        throw StatusRefusal(RefusalCode.INVALID_WIRE, failure)
    } finally { inflater.end() }
}

class StatusListPublisher(
    private val profileId: String,
    private val runId: String,
    private val issuer: String,
    signers: Collection<ProjectionSigner>,
    private val authority: TrustProjectionAuthority,
    private val operationSeal: PrivateOperationSeal,
) {
    private val signerByLogical = signers.associateBy(ProjectionSigner::logicalKeyId)
    private val run = PublicationRun(profileId, runId)
    init { operationSeal.requireRun(run) }

    fun publish(list: StatusList, uri: String, at: Instant, epoch: Long? = null, expiry: Instant = at.plusSeconds(STATUS_EXPIRY_SECONDS)): PublishedStatusList =
        withOpenPublication {
            val prepared = prepare(list, uri, at, epoch, expiry)
            prepared.complete(prepared.signer.signP1363(prepared.signingInput.copyOf()))
        }

    fun publishFinalSet(
        sources: List<StatusListSource>,
        snapshotBuilder: FinalPidSnapshotBuilder,
        epoch: FinalEpoch,
        at: Instant,
        expiry: Instant,
    ): Pair<List<PublishedStatusList>, PairSnapshotHead> = withRunLock {
        requireFinalCapacity(sources.map(StatusListSource::list))
        val prepared = sources.map { (list, uri) ->
            val staged = list.stagedFinalization()
            prepare(staged, uri, at, epoch.sequence.takeIf { list.type.isPid }, expiry, layout = staged.finalLayout())
        }
        if (prepared.map { it.uri }.distinct().size != prepared.size) throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
        val bySigner = prepared.groupBy { it.signer.logicalKeyId }.toSortedMap()
            .mapValues { (_, rows) -> rows.sortedWith(compareBy({ it.type.name }, { it.uri })) }
        val pidLists = bySigner["pid-status-signer"] ?: throw StatusRefusal(RefusalCode.SNAPSHOT_INCOMPLETE)
        val snapshotTemplate = snapshotBuilder.prepare(at, expiry, epoch, pidLists)
        val published = mutableListOf<PublishedStatusList>()
        var snapshot: PairSnapshotHead? = null
        operationSeal.seal()
        bySigner.forEach { (logical, rows) ->
            val template = snapshotTemplate.takeIf { logical == "pid-status-signer" }
            val signatures = rows.first().signer.signFinalSetP1363(rows.map { it.signingInput }, template)
            if (signatures.size != rows.size + if (template == null) 0 else 1) {
                throw StatusRefusal(RefusalCode.SIGNER_UNAVAILABLE)
            }
            val signed = rows.mapIndexed { index, row -> row.complete(signatures[index]) }
            published += signed
            if (template != null) snapshot = snapshotBuilder.complete(at, expiry, epoch, template, signed, signatures.last())
        }
        published.toList() to checkNotNull(snapshot)
    }

    internal fun prepare(
        list: StatusList,
        uri: String,
        at: Instant,
        epoch: Long?,
        expiry: Instant,
        layout: FinalListLayout? = null,
    ): PreparedList {
        if (PidStatusLists.isPidListUri(uri) && (!list.authoritativePidLayout || list.id != uri)) {
            throw StatusRefusal(RefusalCode.INVALID_WIRE)
        }
        val signer = signerByLogical[list.type.logicalSigner] ?: throw StatusRefusal(RefusalCode.SIGNER_UNAVAILABLE)
        authority.requireCurrent(signer.logicalKeyId, signer.keyVersionId)
        if (list.type.isPid != (epoch != null)) throw StatusRefusal(RefusalCode.SNAPSHOT_EPOCH_MISMATCH)
        val status = JSON.createObjectNode().put("bits", list.type.bits).put("lst", zlibBase64Url(list.packed()))
        val payload = JSON.createObjectNode().put("iss", issuer).put("sub", uri).put("iat", at.epochSecond)
            .put("exp", expiry.epochSecond).put("ttl", STATUS_TTL_SECONDS).set("status_list", status)
            .put("profile_id", profileId).put("run_id", runId)
        epoch?.let { payload.put("pid_status_epoch", it) }
        val input = CompactJwsCodec(signer).signingInput(payload, "statuslist+jwt", statusHeader = true)
        return PreparedList(list.type, uri, epoch, at, expiry, signer, input, layout)
    }

    internal data class PreparedList(
        val type: StatusListType,
        val uri: String,
        val epoch: Long?,
        val at: Instant,
        val expiry: Instant,
        val signer: ProjectionSigner,
        val signingInput: ByteArray,
        val layout: FinalListLayout? = null,
    ) {
        fun complete(signature: ByteArray): PublishedStatusList =
            PublishedStatusList(type, uri, epoch, at, expiry, assembleCompactJws(signingInput, signature), layout)
    }

    internal fun requireFinalCapacity(lists: Collection<StatusList>) {
        val signatures = lists.groupingBy { it.type.logicalSigner }.eachCount().toMutableMap()
        signatures.merge("pid-status-signer", 1, Int::plus)
        if (signatures.any { (id, count) -> count > (signerByLogical[id]?.maximumFinalSignatures ?: 0) }) {
            throw StatusRefusal(RefusalCode.SIGNER_UNAVAILABLE, IllegalStateException("Status signers cannot sign the complete final set"))
        }
    }

    internal fun sealPrivateOperations() = operationSeal.seal()
    internal fun privateOperationSeal(): PrivateOperationSeal = operationSeal
    internal fun <T> withRunLock(action: () -> T): T = run.locked(action)
    internal fun <T> withOpenPublication(action: () -> T): T = withRunLock { operationSeal.withOpenPublication(action) }
}

class PrivateOperationSeal private constructor(private val publication: R2dbcFinalPublicationPersistence?) {
    companion object {
        fun durable(publication: R2dbcFinalPublicationPersistence): PrivateOperationSeal = PrivateOperationSeal(publication)
        fun inMemoryForTest(): PrivateOperationSeal = PrivateOperationSeal(null)
    }

    internal fun requireRun(run: PublicationRun) {
        require(publication == null || publication.run == run) { "publication seal belongs to another run" }
    }
    @Volatile private var sealed = false
    fun isOpen(): Boolean = !sealed
    fun requireOpen() { if (sealed) throw StatusRefusal(RefusalCode.TEARDOWN_SEALED) }
    @Synchronized fun seal() { sealed = true }

    internal fun <T> withOpenPublication(action: () -> T): T {
        requireOpen()
        return if (publication == null) action() else publication.withOpenPublication {
            requireOpen()
            action()
        }
    }
}
