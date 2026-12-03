package bg.openwallet.statusservice

import org.springframework.r2dbc.core.DatabaseClient
import java.security.SecureRandom

internal val StatusListType.isPid: Boolean
    get() = this == StatusListType.PID_MDOC || this == StatusListType.PID_SD_JWT_VC

/**
 * PID reserves against this status-owned layout before signing. The private backing store
 * persists one immutable layout per exact URI and serializes assignments for each format.
 */
object PidStatusLists {
    private val uriPattern = Regex("https://status\\.bg-open-wallet\\.test/(pid-mdoc|pid-sd-jwt)/v1/[^/]+/list-[1-9][0-9]*")
    internal fun isPidListUri(uri: String): Boolean = uriPattern.matches(uri)

    fun newLayout(uri: String, type: StatusListType, assigned: Set<Int>, random: SecureRandom): ByteArray {
        requirePidUri(uri, type)
        val decoys = ByteArray(STATUS_ENTRY_COUNT)
        StatusList.createWithDecoys(uri, type, random, assigned).decoySnapshot().forEach { (index, code) ->
            decoys[index] = code.toByte()
        }
        return decoys
    }

    fun reserve(uri: String, type: StatusListType, decoys: ByteArray, assigned: Set<Int>, random: RandomIndexSource): Int =
        restore(uri, type, decoys, assigned.associateWith { StatusCode.VALID }).allocateByRank(random)

    fun restore(uri: String, type: StatusListType, decoys: ByteArray, assigned: Map<Int, StatusCode>): StatusList {
        requirePidUri(uri, type)
        return StatusList.restorePid(uri, type, decoys, assigned)
    }

    private fun requirePidUri(uri: String, type: StatusListType) {
        val format = uriPattern.matchEntire(uri)?.groupValues?.get(1)
        require(when (type) {
            StatusListType.PID_MDOC -> format == "pid-mdoc"
            StatusListType.PID_SD_JWT_VC -> format == "pid-sd-jwt"
            else -> false
        }) { "status URI does not match the PID credential format" }
    }
}

/** The read-only publication view exposes assigned statuses and decoys without issuance identifiers. */
class PidStatusListReader(private val database: DatabaseClient) {
    fun load(uri: String): StatusList? = database.sql(
        "SELECT configuration, decoys, assigned, assigned_status FROM pid_status_publication_input WHERE list_id=:uri",
    ).bind("uri", uri).map { row, _ ->
        val type = when (row.get("configuration", String::class.java)) {
            "MDOC" -> StatusListType.PID_MDOC
            "SD_JWT" -> StatusListType.PID_SD_JWT_VC
            else -> throw StatusRefusal(RefusalCode.INVALID_WIRE)
        }
        val decoys = checkNotNull(row.get("decoys", ByteArray::class.java))
        val indices = checkNotNull(row.get("assigned", Array<Int>::class.java))
        val statuses = checkNotNull(row.get("assigned_status", Array<Int>::class.java))
        if (indices.size != statuses.size || indices.toSet().size != indices.size) throw StatusRefusal(RefusalCode.INVALID_WIRE)
        val assigned = indices.indices.associate { offset ->
            val code = StatusCode.entries.getOrNull(statuses[offset]) ?: throw StatusRefusal(RefusalCode.INVALID_WIRE)
            indices[offset] to code
        }
        PidStatusLists.restore(uri, type, decoys, assigned)
    }.one().block()

    /** Lists all PID status-list URIs (including rolled-over list-2, list-3, ...) present for [runId] and [type]. */
    fun listUris(runId: String, type: StatusListType): List<String> {
        val (configuration, format) = when (type) {
            StatusListType.PID_MDOC -> "MDOC" to "pid-mdoc"
            StatusListType.PID_SD_JWT_VC -> "SD_JWT" to "pid-sd-jwt"
            else -> throw StatusRefusal(RefusalCode.INVALID_WIRE)
        }
        val prefix = "https://status.bg-open-wallet.test/$format/v1/$runId/list-"
        return database.sql(
            "SELECT list_id FROM pid_status_publication_input WHERE configuration=:configuration ORDER BY list_id",
        ).bind("configuration", configuration)
            .map { row, _ -> checkNotNull(row.get("list_id", String::class.java)) }
            .all().collectList().block().orEmpty()
            .filter { it.startsWith(prefix) && PidStatusLists.isPidListUri(it) }
    }
}
