package bg.openwallet.pidprovider

import org.flywaydb.core.api.migration.BaseJavaMigration
import org.flywaydb.core.api.migration.Context
import org.flywaydb.core.api.migration.JavaMigration
import java.sql.Connection

fun pidSagaEncryptionMigration(keyBytes: ByteArray): JavaMigration = V6__Encrypt_pid_sagas(PidSagaCipher(keyBytes))

/** Only the versioned startup migration accepts plaintext from the old schema. */
internal class V6__Encrypt_pid_sagas(private val cipher: PidSagaCipher) : BaseJavaMigration() {
    override fun migrate(context: Context) {
        val connection = context.connection
        connection.createStatement().use { statement ->
            statement.execute("LOCK TABLE pid_issuance_saga, pid_dpop_replay IN ACCESS EXCLUSIVE MODE")
        }
        encryptLegacySagas(connection)
        consolidateWiaReplays(connection)
        connection.createStatement().use { statement ->
            statement.execute("""
                ALTER TABLE pid_issuance_saga ADD CONSTRAINT pid_saga_envelope
                CHECK (octet_length(encrypted_saga) >= 32 AND substring(encrypted_saga FROM 1 FOR 4) = decode('42475301', 'hex'))
            """.trimIndent())
        }
    }

    private fun encryptLegacySagas(connection: Connection) {
        connection.prepareStatement("""
            SELECT issuance_id,run_id,revision,encrypted_saga FROM pid_issuance_saga
        """.trimIndent()).use { read ->
            read.fetchSize = 100
            connection.prepareStatement("""
                UPDATE pid_issuance_saga
                SET encrypted_saga=?,request_uri_digest=?,authorization_code_digest=?,poa_access_token_digest=?
                WHERE issuance_id=?
            """.trimIndent()).use { write ->
                read.executeQuery().use { rows ->
                    while (rows.next()) {
                        val id = rows.getString("issuance_id")
                        val saga = Transaction.fromNode(JSON.readTree(rows.getBytes("encrypted_saga")))
                        check(saga.issuanceId == id && saga.runId == rows.getString("run_id")) { "Legacy PID saga identity mismatch" }
                        saga.revision = rows.getLong("revision")
                        if (saga.poaFamilyState == PoaFamilyState.REVOKED || saga.state == PairState.REVOKED ||
                            saga.pairStatus != PairStatus.VALID) saga.revokePoaAuthorization()
                        write.setBytes(1, cipher.encrypt(saga))
                        write.setString(2, saga.requestUriDigest())
                        write.setString(3, saga.authorizationCodeDigest())
                        write.setString(4, saga.poaAccessTokenSha256)
                        write.setString(5, id)
                        check(write.executeUpdate() == 1) { "Legacy PID saga changed during encryption" }
                    }
                }
            }
        }
    }

    private fun consolidateWiaReplays(connection: Connection) {
        connection.prepareStatement("""
            WITH legacy AS (
                DELETE FROM pid_dpop_replay WHERE jti ~ ?
                RETURNING key_thumbprint, regexp_match(jti, ?) AS identity, retain_until
            )
            INSERT INTO pid_dpop_replay(key_thumbprint,jti,retain_until)
            SELECT key_thumbprint, ? || identity[1] || ':' || identity[2], max(retain_until)
            FROM legacy GROUP BY key_thumbprint, identity
            ON CONFLICT (key_thumbprint,jti) DO UPDATE
            SET retain_until=greatest(pid_dpop_replay.retain_until,excluded.retain_until)
        """.trimIndent()).use { statement ->
            statement.setString(1, LEGACY_WIA_POP_REPLAY_PATTERN)
            statement.setString(2, LEGACY_WIA_POP_REPLAY_PATTERN)
            statement.setString(3, wiaPopReplayNamespace())
            statement.executeUpdate()
        }
    }
}
