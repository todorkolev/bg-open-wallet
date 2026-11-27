package bg.openwallet.pidprovider

import org.springframework.r2dbc.core.DatabaseClient
import java.time.Instant

internal data class AttestationStatusList(val runId: String, val role: AttestationSignerRole, val uri: String)

internal data class AttestationStatusHead(val issuedAt: Instant, val digest: String, val validUntil: Instant) {
    fun sameProjection(other: AttestationStatusHead): Boolean = issuedAt == other.issuedAt && digest == other.digest
}

internal interface AttestationStatusHeadStore {
    fun load(list: AttestationStatusList): AttestationStatusHead?

    /** Accept a newer projection or the exact previously accepted projection. */
    fun accept(list: AttestationStatusList, head: AttestationStatusHead): Boolean
}

internal class MemoryAttestationStatusHeadStore : AttestationStatusHeadStore {
    private val heads = mutableMapOf<AttestationStatusList, AttestationStatusHead>()

    @Synchronized override fun load(list: AttestationStatusList): AttestationStatusHead? = heads[list]

    @Synchronized override fun accept(list: AttestationStatusList, head: AttestationStatusHead): Boolean {
        val prior = heads[list]
        if (prior != null && head.issuedAt <= prior.issuedAt) return head.sameProjection(prior)
        heads[list] = head
        return true
    }
}

internal class R2dbcAttestationStatusHeadStore(private val database: DatabaseClient) : AttestationStatusHeadStore {
    override fun load(list: AttestationStatusList): AttestationStatusHead? = database.sql("""
        SELECT issued_at,digest,valid_until FROM pid_attestation_status_head
        WHERE run_id=:run AND role=:role AND list_uri=:uri
    """.trimIndent()).bindList(list).map { row, _ ->
        AttestationStatusHead(row.get("issued_at", Instant::class.java)!!,
            row.get("digest", String::class.java)!!, row.get("valid_until", Instant::class.java)!!)
    }.one().block()

    override fun accept(list: AttestationStatusList, head: AttestationStatusHead): Boolean {
        val prior = load(list)
        if (prior != null && head.issuedAt <= prior.issuedAt) return head.sameProjection(prior)
        val changed = database.sql("""
            INSERT INTO pid_attestation_status_head(run_id,role,list_uri,issued_at,digest,valid_until)
            VALUES(:run,:role,:uri,:issued,:digest,:validUntil)
            ON CONFLICT (run_id,role,list_uri) DO UPDATE
                SET issued_at=EXCLUDED.issued_at,digest=EXCLUDED.digest,valid_until=EXCLUDED.valid_until
                WHERE pid_attestation_status_head.issued_at < EXCLUDED.issued_at
        """.trimIndent()).bindList(list).bind("issued", head.issuedAt).bind("digest", head.digest)
            .bind("validUntil", head.validUntil).fetch().rowsUpdated().block()
        return changed == 1L || load(list)?.sameProjection(head) == true
    }

    private fun DatabaseClient.GenericExecuteSpec.bindList(list: AttestationStatusList): DatabaseClient.GenericExecuteSpec =
        bind("run", list.runId).bind("role", list.role.name).bind("uri", list.uri)
}
