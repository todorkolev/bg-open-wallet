package bg.openwallet.statusservice

import org.springframework.r2dbc.connection.SingleConnectionFactory
import org.springframework.r2dbc.core.DatabaseClient
import reactor.core.publisher.Mono
import java.security.SecureRandom
import java.time.Instant

internal val StatusListType.isPid: Boolean
    get() = this == StatusListType.PID_MDOC || this == StatusListType.PID_SD_JWT_VC

/**
 * The two PID status lanes and their single canonical URI namespace,
 * `<issuer>/<lane>/v1/<run_id>/<list_id>`. Publication routes, snapshot consumers and the trust/status cache all use
 * [isCanonicalUri], so a snapshot can only reference lists the public routes are able to serve.
 */
enum class PidStatusLane(val path: String, val type: StatusListType, val snapshotField: String) {
    MDOC("pid-mdoc", StatusListType.PID_MDOC, "pid_mdoc_lists"),
    SD_JWT("pid-sd-jwt", StatusListType.PID_SD_JWT_VC, "pid_sd_jwt_vc_lists"),
    ;

    fun runPrefix(runId: String, issuer: String = STATUS_ISSUER): String = "${issuer.trimEnd('/')}/$path/v1/$runId/"

    fun isCanonicalUri(runId: String, uri: String, issuer: String = STATUS_ISSUER): Boolean {
        val prefix = runPrefix(runId, issuer)
        return uri.startsWith(prefix) && isCanonicalListId(uri.substring(prefix.length))
    }

    companion object {
        const val STATUS_ISSUER = "https://status.bg-open-wallet.test"
        private val LIST_ID = Regex("[A-Za-z0-9_-]{1,128}")

        /** One path segment of unreserved characters; `.`/`..` and any traversal or escape are impossible. */
        fun isCanonicalListId(listId: String): Boolean = LIST_ID.matches(listId)

        fun of(type: StatusListType): PidStatusLane? = entries.firstOrNull { it.type == type }
    }
}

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

/** Outbox watermark observed inside the same consistent PID snapshot transaction. */
data class PidOutboxWatermark(val count: Long, val latestCommittedAt: Instant?)

/** Consistent atomic snapshot of all PID mdoc and SD-JWT status lists for one run. */
data class PidPairPublicationSnapshot(
    val mdoc: Map<String, StatusList>,
    val sdJwt: Map<String, StatusList>,
    val outboxWatermark: PidOutboxWatermark?,
)

/** The read-only publication view exposes assigned statuses and decoys without issuance identifiers. */
class PidStatusListReader(private val database: DatabaseClient) {
    private data class PublicationRow(
        val uri: String,
        val type: StatusListType,
        val list: StatusList,
    )

    fun load(uri: String): StatusList? = database.sql(
        "SELECT list_id, configuration, decoys, assigned, assigned_status FROM pid_status_publication_input WHERE list_id=:uri",
    ).bind("uri", uri).map { row, _ -> mapRow(row).list }.one().block()

    /** Lists all PID status-list URIs (including rolled-over list-2, list-3, ...) present for [runId] and [type]. */
    fun listUris(runId: String, type: StatusListType): List<String> {
        val (configuration, lane) = when (type) {
            StatusListType.PID_MDOC -> "MDOC" to PidStatusLane.MDOC
            StatusListType.PID_SD_JWT_VC -> "SD_JWT" to PidStatusLane.SD_JWT
            else -> throw StatusRefusal(RefusalCode.INVALID_WIRE)
        }
        val prefix = lane.runPrefix(runId) + "list-"
        return database.sql(
            "SELECT list_id FROM pid_status_publication_input WHERE configuration=:configuration ORDER BY list_id",
        ).bind("configuration", configuration)
            .map { row, _ -> checkNotNull(row.get("list_id", String::class.java)) }
            .all().collectList().block().orEmpty()
            .filter { it.startsWith(prefix) && PidStatusLists.isPidListUri(it) }
    }

    /**
     * Reads all PID mdoc and SD-JWT status layouts plus the PID decision outbox watermark inside a
     * SINGLE `REPEATABLE READ` read-only PostgreSQL transaction so a concurrent revocation committed
     * by SVC-PID can never produce a split mdoc/SD-JWT epoch.
     */
    fun loadPairSnapshot(
        runId: String,
        requiredMdocUris: Collection<String> = emptyList(),
        requiredSdJwtUris: Collection<String> = emptyList(),
        beforeSdJwtRead: (() -> Unit)? = null,
    ): PidPairPublicationSnapshot {
        val mdocPrefix = PidStatusLane.MDOC.runPrefix(runId) + "list-"
        val sdJwtPrefix = PidStatusLane.SD_JWT.runPrefix(runId) + "list-"
        val requiredMdoc = requiredMdocUris.toSet()
        val requiredSdJwt = requiredSdJwtUris.toSet()
        return inRepeatableReadOnlyTransaction { client ->
            val mdocRows = client.sql(
                """SELECT list_id, configuration, decoys, assigned, assigned_status
                   FROM pid_status_publication_input
                   WHERE configuration='MDOC'
                   ORDER BY list_id""",
            ).map { row, _ -> mapRow(row) }.all().collectList().block().orEmpty()
                .filter { (it.uri.startsWith(mdocPrefix) && PidStatusLists.isPidListUri(it.uri)) || it.uri in requiredMdoc }
            beforeSdJwtRead?.invoke()
            val sdJwtRows = client.sql(
                """SELECT list_id, configuration, decoys, assigned, assigned_status
                   FROM pid_status_publication_input
                   WHERE configuration='SD_JWT'
                   ORDER BY list_id""",
            ).map { row, _ -> mapRow(row) }.all().collectList().block().orEmpty()
                .filter { (it.uri.startsWith(sdJwtPrefix) && PidStatusLists.isPidListUri(it.uri)) || it.uri in requiredSdJwt }
            val watermark = queryOutboxWatermark(client)
            PidPairPublicationSnapshot(
                mdoc = mdocRows.associateTo(linkedMapOf()) { it.uri to it.list },
                sdJwt = sdJwtRows.associateTo(linkedMapOf()) { it.uri to it.list },
                outboxWatermark = watermark,
            )
        }
    }

    private fun queryOutboxWatermark(client: DatabaseClient): PidOutboxWatermark? {
        val hasTable = runCatching {
            client.sql("SELECT to_regclass('pid_pair_status_outbox') IS NOT NULL AS present")
                .map { row, _ -> row.get("present", Boolean::class.javaObjectType) == true }
                .one().block() == true
        }.getOrDefault(false)
        if (!hasTable) return null
        return runCatching {
            client.sql("SELECT count(*) AS cnt, max(committed_at) AS latest FROM pid_pair_status_outbox")
                .map { row, _ ->
                    PidOutboxWatermark(
                        row.get("cnt", Long::class.javaObjectType) ?: 0L,
                        row.get("latest", Instant::class.java),
                    )
                }.one().block()
        }.getOrNull()
    }

    private fun <T> inRepeatableReadOnlyTransaction(action: (DatabaseClient) -> T): T {
        val factory = database.connectionFactory
        val connection = Mono.from(factory.create()).block()!!
        val client = DatabaseClient.create(SingleConnectionFactory(connection, factory.metadata, true))
        try {
            client.sql("BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                .fetch().rowsUpdated().block()
            return try {
                action(client).also {
                    client.sql("COMMIT").fetch().rowsUpdated().block()
                }
            } catch (failure: Throwable) {
                try {
                    client.sql("ROLLBACK").fetch().rowsUpdated().block()
                } catch (rollback: Throwable) {
                    failure.addSuppressed(rollback)
                }
                throw failure
            }
        } finally {
            Mono.from(connection.close()).block()
        }
    }

    private fun mapRow(row: io.r2dbc.spi.Readable): PublicationRow {
        val uri = checkNotNull(row.get("list_id", String::class.java))
        val type = when (row.get("configuration", String::class.java)) {
            "MDOC" -> StatusListType.PID_MDOC
            "SD_JWT" -> StatusListType.PID_SD_JWT_VC
            else -> throw StatusRefusal(RefusalCode.INVALID_WIRE)
        }
        val decoys = checkNotNull(row.get("decoys", ByteArray::class.java))
        val indices = row.get("assigned", Array<Int>::class.java) ?: emptyArray()
        val statuses = row.get("assigned_status", Array<Int>::class.java) ?: emptyArray()
        if (indices.size != statuses.size || indices.toSet().size != indices.size) throw StatusRefusal(RefusalCode.INVALID_WIRE)
        val assigned = indices.indices.associate { offset ->
            val code = StatusCode.entries.getOrNull(statuses[offset]) ?: throw StatusRefusal(RefusalCode.INVALID_WIRE)
            indices[offset] to code
        }
        return PublicationRow(uri, type, PidStatusLists.restore(uri, type, decoys, assigned))
    }
}
