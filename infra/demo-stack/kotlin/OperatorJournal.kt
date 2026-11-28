package bg.openwallet.demostack

import bg.openwallet.apps.operatorportal.JsonObject
import bg.openwallet.apps.operatorportal.OperatorRefusal
import bg.openwallet.apps.operatorportal.jsonInteger
import bg.openwallet.apps.operatorportal.jsonObject
import bg.openwallet.apps.operatorportal.parseJson
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption.APPEND
import java.nio.file.StandardOpenOption.CREATE
import java.nio.file.StandardOpenOption.READ
import java.nio.file.StandardOpenOption.WRITE
import java.time.Instant

internal const val maxPendingChanges = 512
private const val maxCompletedChanges = 200
private const val maxLiveProofs = 8_192
private const val maxIndexBytes = 16 * 1024 * 1024
private const val maxRecordBytes = 16_384

/** The index checkpoints an audit offset. A crash between append and replacement
 * is recovered by reading only the unindexed suffix under the same write lock. */
internal class OperatorJournal(directory: Path, module: String, private val runId: String) {
    private val index = directory.resolve("$module-index.json")
    private val audit = directory.resolve("$module-audit.ndjson")
    private val legacy = directory.resolve("$module.json")

    internal class State(
        var offset: Long = 0,
        val active: MutableMap<String, JsonObject> = linkedMapOf(),
        val completed: MutableMap<String, JsonObject> = linkedMapOf(),
        val proofs: MutableMap<String, Instant> = linkedMapOf(),
    ) {
        fun changes() = active.values + completed.values

        fun prune(now: Instant): Boolean {
            val expired = active.values.removeIf { !it.isPending(now) }
            val removedProofs = proofs.values.removeIf { it <= now }
            return expired || removedProofs
        }

        fun apply(change: JsonObject, now: Instant) {
            val reference = change.getValue("reference") as String
            if (change.isPending(now)) active[reference] = change else active.remove(reference)
            if (change["committed"] != null || change["refused"] != null) {
                completed[reference] = change
                while (completed.size > maxCompletedChanges) completed.remove(completed.keys.first())
            }
            proofs.putAll(change.liveProofs(now))
            require(active.size <= maxPendingChanges && proofs.size <= maxLiveProofs)
        }
    }

    fun load(now: Instant): State {
        if (Files.notExists(audit) && Files.exists(legacy)) {
            val records = legacyChanges().joinToString("") { change ->
                encodeRecord(change, listOfNotNull(change["requested"], change["committed"]).map(::jsonObject)) + "\n"
            }
            replaceProjection(audit, records, durable = true)
        }
        val exists = Files.exists(index)
        val state = if (exists) readIndex() else State()
        val pruned = state.prune(now)
        val offset = state.offset
        if (Files.exists(audit)) {
            RandomAccessFile(audit.toFile(), "rw").use { file ->
                readRecords(file, offset) { next, record ->
                    state.apply(jsonObject(record["change"]), now)
                    state.offset = next
                }
                if (file.length() != state.offset) {
                    // Only an incomplete, uncommitted last line can be removed.
                    file.setLength(state.offset)
                    file.channel.force(true)
                }
            }
        } else check(offset == 0L)
        if (!exists || pruned || offset != state.offset) checkpoint(state)
        return state
    }

    fun record(state: State, change: JsonObject, now: Instant, event: JsonObject? = null) {
        if (state.proofs.size + change.liveProofs(now).keys.count { it !in state.proofs } > maxLiveProofs) {
            throw OperatorRefusal("BACKEND_UNAVAILABLE", 503)
        }
        val line = (encodeRecord(change, listOfNotNull(event)) + "\n").toByteArray(Charsets.UTF_8)
        state.apply(change, now)
        val created = Files.notExists(audit)
        FileChannel.open(audit, CREATE, WRITE, APPEND).use { channel ->
            check(channel.size() == state.offset)
            val bytes = ByteBuffer.wrap(line)
            while (bytes.hasRemaining()) channel.write(bytes)
            channel.force(true)
        }
        if (created) FileChannel.open(audit.parent, READ).use { it.force(true) }
        state.offset += line.size
        checkpoint(state)
    }

    fun events(consume: (JsonObject) -> Unit) {
        if (Files.notExists(audit)) {
            legacyChanges().forEach { change -> listOfNotNull(change["requested"], change["committed"]).map(::jsonObject).forEach(consume) }
            return
        }
        RandomAccessFile(audit.toFile(), "r").use { file ->
            readRecords(file, 0) { _, record -> (record["events"] as List<*>).map(::jsonObject).forEach(consume) }
        }
    }

    private fun readRecords(file: RandomAccessFile, offset: Long, consume: (Long, JsonObject) -> Unit) {
        val end = file.length()
        require(offset in 0..end)
        file.seek(offset)
        while (file.filePointer < end) {
            val line = checkNotNull(file.readLine())
            val next = file.filePointer
            if (next > end) break
            file.seek(next - 1)
            if (file.read() != '\n'.code) break
            require(line.length <= maxRecordBytes)
            consume(next, decodeRecord(line.toByteArray(Charsets.ISO_8859_1)))
        }
    }

    private fun encodeRecord(change: JsonObject, events: List<JsonObject>): String {
        val record = mapOf("run" to runId, "change" to change, "events" to events)
        val bytes = canonical(record)
        require(bytes.size <= maxRecordBytes && canonical(decodeRecord(bytes)).contentEquals(bytes))
        return bytes.toString(Charsets.UTF_8)
    }

    private fun decodeRecord(bytes: ByteArray) = parseJson(bytes).also { record ->
        require(record.keys == setOf("run", "change", "events") && record["run"] == runId)
        require(jsonObject(record["change"])["reference"] is String)
        require((record["events"] as List<*>).size <= 2)
    }

    private fun readIndex(): State {
        val bytes = Files.newInputStream(index).use { it.readNBytes(maxIndexBytes + 1) }
        require(bytes.size <= maxIndexBytes)
        val document = parseJson(bytes)
        require(document.keys == setOf("run", "offset", "active", "completed", "proofs") && document["run"] == runId)
        fun changes(field: String, limit: Int) = jsonObject(document[field]).mapValues { (reference, value) ->
            jsonObject(value).also { require(it["reference"] == reference) }
        }.toMutableMap().also { require(it.size <= limit) }
        val proofs = jsonObject(document["proofs"]).mapValues { (_, value) -> Instant.parse(value as String) }.toMutableMap()
        require(proofs.size <= maxLiveProofs)
        return State(checkNotNull(jsonInteger(document["offset"])), changes("active", maxPendingChanges),
            changes("completed", maxCompletedChanges), proofs)
    }

    private fun checkpoint(state: State) {
        val snapshot = mapOf("run" to runId, "offset" to state.offset, "active" to state.active,
            "completed" to state.completed, "proofs" to state.proofs.mapValues { it.value.toString() })
        val text = json.writeValueAsString(snapshot)
        val bytes = text.toByteArray(Charsets.UTF_8)
        require(bytes.size <= maxIndexBytes && canonical(parseJson(bytes)).contentEquals(canonical(snapshot)))
        replaceProjection(index, text, durable = true)
    }

    private fun legacyChanges(): List<JsonObject> {
        if (Files.notExists(legacy)) return emptyList()
        val document = parseJson(Files.readAllBytes(legacy))
        require(document["run"] == runId)
        return (document["changes"] as List<*>).map(::jsonObject)
    }
}

internal fun JsonObject.isPending(time: Instant): Boolean =
    this["committed"] == null && this["refused"] == null &&
        (this["dispatchAuthorizedAt"] != null || time < Instant.parse(this["expires"] as String))

private fun JsonObject.liveProofs(now: Instant) = buildMap {
    for ((proofField, expiryField) in listOf("makerProof" to "makerExpires", "checkerProof" to "checkerExpires")) {
        val proof = this@liveProofs[proofField] as? String ?: continue
        val expiry = Instant.parse((this@liveProofs[expiryField] ?: this@liveProofs.getValue("expires")) as String)
        if (expiry > now) put(proof, expiry)
    }
}
