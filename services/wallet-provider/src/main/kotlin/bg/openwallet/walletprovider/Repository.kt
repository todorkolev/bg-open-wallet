package bg.openwallet.walletprovider

import java.sql.Connection
import java.sql.DriverManager
import java.sql.ResultSet
import java.time.Instant
import java.util.Properties
import java.util.concurrent.Executor

interface WalletRepository {
    fun ping(): Boolean
    fun findBootstrap(attemptId: String): Bootstrap?
    fun insertBootstrap(bootstrap: Bootstrap): Boolean
    fun updateBootstrapDisposition(attemptId: String, disposition: BootstrapDisposition)
    fun findUnit(unitHandle: String): UnitRecord?
    fun findUnitByCredentialId(credentialId: String): UnitRecord?
    fun findUnitBySessionTokenHash(sessionTokenHash: String): UnitRecord?
    fun commitActivation(attemptId: String, requestDigest: String, unit: UnitRecord): ActivationCommitResult
    fun saveNonce(nonce: IssuerNonce): Boolean
    fun findNonce(receiptId: String): IssuerNonce?
    fun consumeNonce(receiptId: String): Boolean
    fun reserveStatusIndex(kind: String, index: Int): Boolean
    fun findProcess(processId: String): IssuanceProcess?
    fun saveProcess(process: IssuanceProcess)
}

data class ActivationCommitResult(val unit: UnitRecord, val newlyCommitted: Boolean)

class InMemoryWalletRepository : WalletRepository {
    private val bootstraps = linkedMapOf<String, Bootstrap>()
    private val units = linkedMapOf<String, UnitRecord>()
    private val nonces = linkedMapOf<String, IssuerNonce>()
    private val statusIndices = mutableSetOf<Pair<String, Int>>()
    private val processes = linkedMapOf<String, IssuanceProcess>()
    @Volatile var available = true
    @Volatile var failAfterActivationUnitWrite = false

    override fun ping(): Boolean = available
    override fun findBootstrap(attemptId: String): Bootstrap? = synchronized(this) { bootstraps[attemptId] }
    override fun insertBootstrap(bootstrap: Bootstrap): Boolean = synchronized(this) {
        if (bootstraps.containsKey(bootstrap.attemptId)) false else {
            bootstraps[bootstrap.attemptId] = bootstrap
            true
        }
    }
    override fun updateBootstrapDisposition(attemptId: String, disposition: BootstrapDisposition) = synchronized(this) {
        val current = bootstraps[attemptId] ?: throw WalletProviderException("WUA_BOOTSTRAP_UNKNOWN")
        bootstraps[attemptId] = current.copy(disposition = disposition)
    }
    override fun findUnit(unitHandle: String): UnitRecord? = synchronized(this) { units[unitHandle] }
    override fun findUnitByCredentialId(credentialId: String): UnitRecord? = synchronized(this) {
        units.values.firstOrNull { it.webAuthn.credentialId == credentialId }
    }
    override fun findUnitBySessionTokenHash(sessionTokenHash: String): UnitRecord? = synchronized(this) {
        units.values.firstOrNull { candidate ->
            Encoding.constantTimeEqual(candidate.sessionTokenHash.toByteArray(), sessionTokenHash.toByteArray())
        }
    }
    override fun commitActivation(
        attemptId: String,
        requestDigest: String,
        unit: UnitRecord,
    ): ActivationCommitResult = synchronized(this) {
        val current = bootstraps[attemptId] ?: throw WalletProviderException("WUA_BOOTSTRAP_UNKNOWN")
        if (current.disposition == BootstrapDisposition.COMMITTED) {
            requireMatchingActivationRequestDigest(current.activationRequestDigest, requestDigest)
            val committed = units[current.unitHandle] ?: throw WalletProviderException("WUA_AMBIGUOUS_RESULT")
            return@synchronized ActivationCommitResult(committed, false)
        }
        if (current.disposition != BootstrapDisposition.OPEN) throw WalletProviderException("WUA_REPLAY")
        if (unit.accountHandle != current.accountHandle || unit.unitHandle != current.unitHandle) {
            throw WalletProviderException("WUA_ACTIVATION_COMMIT_FAILED")
        }
        if (units.values.any { it.webAuthn.credentialId == unit.webAuthn.credentialId }) {
            throw WalletProviderException("WUA_WEBAUTHN_CREDENTIAL_REUSED")
        }
        val stagedUnits = LinkedHashMap(units).apply { put(unit.unitHandle, unit) }
        if (failAfterActivationUnitWrite) throw WalletProviderException("WUA_ACTIVATION_COMMIT_FAILED")
        val stagedBootstraps = LinkedHashMap(bootstraps).apply {
            put(
                attemptId,
                current.copy(
                    activationRequestDigest = requestDigest,
                    disposition = BootstrapDisposition.COMMITTED,
                ),
            )
        }
        units.clear()
        units.putAll(stagedUnits)
        bootstraps.clear()
        bootstraps.putAll(stagedBootstraps)
        ActivationCommitResult(unit, true)
    }
    override fun saveNonce(nonce: IssuerNonce): Boolean = synchronized(this) {
        if (nonces.containsKey(nonce.receiptId) || nonces.values.any { it.issuer == nonce.issuer && it.nonce == nonce.nonce }) false else {
            nonces[nonce.receiptId] = nonce
            true
        }
    }
    override fun findNonce(receiptId: String): IssuerNonce? = synchronized(this) { nonces[receiptId] }
    override fun consumeNonce(receiptId: String): Boolean = synchronized(this) {
        val nonce = nonces[receiptId] ?: return@synchronized false
        if (nonce.consumed) false else {
            nonces[receiptId] = nonce.copy(consumed = true)
            true
        }
    }
    override fun reserveStatusIndex(kind: String, index: Int): Boolean = synchronized(this) {
        statusIndices.add(kind to index)
    }
    override fun findProcess(processId: String): IssuanceProcess? = synchronized(this) { processes[processId] }
    override fun saveProcess(process: IssuanceProcess) = synchronized(this) { processes[process.processId] = process }
}

class JdbcWalletRepository(
    private val jdbcUrl: String,
    private val user: String,
    private val password: String,
    private val activationCommitHook: () -> Unit = {},
) : WalletRepository {
    init {
        Class.forName("org.postgresql.Driver")
    }

    override fun ping(): Boolean = try {
        connection().use { connection ->
            connection.setNetworkTimeout(DIRECT_EXECUTOR, READINESS_TIMEOUT_MILLIS)
            connection.isValid(READINESS_TIMEOUT_SECONDS) && requiredTables.all { table ->
                queryOne(
                    connection,
                    "SELECT to_regclass(current_schema() || ?) IS NOT NULL",
                    ".$table",
                ) { row -> row.getBoolean(1) } == true
            }
        }
    } catch (_: Exception) {
        false
    }

    override fun findBootstrap(attemptId: String): Bootstrap? = connection().use { connection ->
        queryOne(connection, "SELECT * FROM wp_bootstrap WHERE attempt_id = ?", attemptId, mapper = ::bootstrap)
    }

    override fun insertBootstrap(bootstrap: Bootstrap): Boolean = connection().use { connection ->
        connection.prepareStatement(
            """INSERT INTO wp_bootstrap(attempt_id,binding_digest,account_handle,unit_handle,webauthn_challenge,
                device_challenge,issued_at,expires_at,activation_request_digest,disposition)
                VALUES (?,?,?,?,?,?,?,?,?,?) ON CONFLICT DO NOTHING""",
        ).use { statement ->
            listOf(
                bootstrap.attemptId, bootstrap.bindingDigest, bootstrap.accountHandle, bootstrap.unitHandle,
                bootstrap.webauthnChallenge, bootstrap.deviceChallenge, bootstrap.issuedAt.toString(),
                bootstrap.expiresAt.toString(), bootstrap.activationRequestDigest, bootstrap.disposition.name,
            ).forEachIndexed { index, value -> statement.setString(index + 1, value) }
            statement.executeUpdate() == 1
        }
    }

    override fun updateBootstrapDisposition(attemptId: String, disposition: BootstrapDisposition) {
        connection().use { connection ->
            connection.prepareStatement("UPDATE wp_bootstrap SET disposition=? WHERE attempt_id=?").use { statement ->
                statement.setString(1, disposition.name)
                statement.setString(2, attemptId)
                if (statement.executeUpdate() != 1) throw WalletProviderException("WUA_BOOTSTRAP_UNKNOWN")
            }
        }
    }

    override fun findUnit(unitHandle: String): UnitRecord? = connection().use { connection ->
        queryOne(connection, "SELECT * FROM wp_unit WHERE unit_handle = ?", unitHandle, mapper = ::unit)
    }

    override fun findUnitByCredentialId(credentialId: String): UnitRecord? = connection().use { connection ->
        queryOne(connection, "SELECT * FROM wp_unit WHERE credential_id = ?", credentialId, mapper = ::unit)
    }

    override fun findUnitBySessionTokenHash(sessionTokenHash: String): UnitRecord? = connection().use { connection ->
        queryOne(connection, "SELECT * FROM wp_unit WHERE session_token_hash = ?", sessionTokenHash, mapper = ::unit)
    }

    override fun commitActivation(
        attemptId: String,
        requestDigest: String,
        unit: UnitRecord,
    ): ActivationCommitResult {
        val encodedKeys = unit.deviceKeys.values.sortedBy { it.handle }.joinToString(";") {
            listOf(it.handle, it.publicKey.x, it.publicKey.y).joinToString(",")
        }
        return connection().use { connection ->
            connection.autoCommit = false
            try {
                val current = queryOne(
                    connection,
                    "SELECT * FROM wp_bootstrap WHERE attempt_id=? FOR UPDATE",
                    attemptId,
                    mapper = ::bootstrap,
                ) ?: throw WalletProviderException("WUA_BOOTSTRAP_UNKNOWN")
                if (current.disposition == BootstrapDisposition.COMMITTED) {
                    requireMatchingActivationRequestDigest(current.activationRequestDigest, requestDigest)
                    val committed = queryOne(
                        connection,
                        "SELECT * FROM wp_unit WHERE unit_handle=?",
                        current.unitHandle,
                        mapper = ::unit,
                    ) ?: throw WalletProviderException("WUA_AMBIGUOUS_RESULT")
                    connection.commit()
                    return@use ActivationCommitResult(committed, false)
                }
                if (current.disposition != BootstrapDisposition.OPEN) throw WalletProviderException("WUA_REPLAY")
                if (unit.accountHandle != current.accountHandle || unit.unitHandle != current.unitHandle) {
                    throw WalletProviderException("WUA_ACTIVATION_COMMIT_FAILED")
                }
                if (queryOne(
                        connection,
                        "SELECT 1 FROM wp_unit WHERE credential_id=?",
                        unit.webAuthn.credentialId,
                    ) { true } == true
                ) throw WalletProviderException("WUA_WEBAUTHN_CREDENTIAL_REUSED")
                connection.prepareStatement(
                    """INSERT INTO wp_unit(account_handle,unit_handle,state,credential_id,webauthn_x,webauthn_y,sign_count,
                        device_keys,session_handle,session_token_hash,activated_at,session_expires_at)
                        VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                ).use { statement ->
                    statement.setString(1, unit.accountHandle)
                    statement.setString(2, unit.unitHandle)
                    statement.setString(3, unit.state.name)
                    statement.setString(4, unit.webAuthn.credentialId)
                    statement.setString(5, unit.webAuthn.publicKey.x)
                    statement.setString(6, unit.webAuthn.publicKey.y)
                    statement.setLong(7, unit.webAuthn.signCount)
                    statement.setString(8, encodedKeys)
                    statement.setString(9, unit.sessionHandle)
                    statement.setString(10, unit.sessionTokenHash)
                    statement.setString(11, unit.activatedAt.toString())
                    statement.setString(12, unit.sessionExpiresAt.toString())
                    if (statement.executeUpdate() != 1) throw WalletProviderException("WUA_ACTIVATION_COMMIT_FAILED")
                }
                activationCommitHook()
                connection.prepareStatement(
                    """UPDATE wp_bootstrap SET activation_request_digest=?,disposition=?
                        WHERE attempt_id=? AND disposition=?""",
                ).use { statement ->
                    statement.setString(1, requestDigest)
                    statement.setString(2, BootstrapDisposition.COMMITTED.name)
                    statement.setString(3, attemptId)
                    statement.setString(4, BootstrapDisposition.OPEN.name)
                    if (statement.executeUpdate() != 1) throw WalletProviderException("WUA_ACTIVATION_COMMIT_FAILED")
                }
                connection.commit()
                ActivationCommitResult(unit, true)
            } catch (error: Exception) {
                connection.rollback()
                throw error
            }
        }
    }

    override fun saveNonce(nonce: IssuerNonce): Boolean = connection().use { connection ->
        connection.prepareStatement(
            """INSERT INTO wp_issuer_nonce(receipt_id,account_handle,unit_handle,session_handle,issuance_kind,issuer,
                nonce_value,issued_at,expires_at,max_credential_valid_until,consumed)
                VALUES (?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT DO NOTHING""",
        ).use { statement ->
            statement.setString(1, nonce.receiptId)
            statement.setString(2, nonce.accountHandle)
            statement.setString(3, nonce.unitHandle)
            statement.setString(4, nonce.sessionHandle)
            statement.setString(5, nonce.issuanceKind.name)
            statement.setString(6, nonce.issuer)
            statement.setString(7, nonce.nonce)
            statement.setString(8, nonce.issuedAt.toString())
            statement.setString(9, nonce.expiresAt.toString())
            statement.setString(10, nonce.maximumCredentialValidUntil.toString())
            statement.setBoolean(11, nonce.consumed)
            statement.executeUpdate() == 1
        }
    }

    override fun findNonce(receiptId: String): IssuerNonce? = connection().use { connection ->
        queryOne(connection, "SELECT * FROM wp_issuer_nonce WHERE receipt_id = ?", receiptId) { row ->
            IssuerNonce(
                row.getString("receipt_id"), row.getString("account_handle"), row.getString("unit_handle"),
                row.getString("session_handle"), IssuanceKind.valueOf(row.getString("issuance_kind")),
                row.getString("issuer"), row.getString("nonce_value"),
                Instant.parse(row.getString("issued_at")), Instant.parse(row.getString("expires_at")),
                Instant.parse(row.getString("max_credential_valid_until")), row.getBoolean("consumed"),
            )
        }
    }

    override fun consumeNonce(receiptId: String): Boolean = connection().use { connection ->
        connection.prepareStatement("UPDATE wp_issuer_nonce SET consumed=true WHERE receipt_id=? AND consumed=false").use {
            it.setString(1, receiptId)
            it.executeUpdate() == 1
        }
    }

    override fun reserveStatusIndex(kind: String, index: Int): Boolean = connection().use { connection ->
        connection.prepareStatement("INSERT INTO wp_status_index(kind,index_value) VALUES (?,?) ON CONFLICT DO NOTHING").use {
            it.setString(1, kind)
            it.setInt(2, index)
            it.executeUpdate() == 1
        }
    }

    override fun findProcess(processId: String): IssuanceProcess? = connection().use { connection ->
        queryOne(connection, "SELECT * FROM wp_issuance_process WHERE process_id = ?", processId) { row -> process(row) }
    }

    override fun saveProcess(process: IssuanceProcess) {
        connection().use { connection ->
            connection.prepareStatement(
                """INSERT INTO wp_issuance_process(process_id,account_handle,unit_handle,session_handle,issuer,kind,wia_jwt,wia_digest,wia_issued_at,
                    wia_expires_at,wia_status_uri,wia_status_index,wia_status_expires_at,used_key_handles,completed_kinds)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(process_id) DO UPDATE SET
                    used_key_handles=excluded.used_key_handles,completed_kinds=excluded.completed_kinds""",
            ).use { statement ->
                val wia = process.wia
                statement.setString(1, process.processId)
                statement.setString(2, process.accountHandle)
                statement.setString(3, process.unitHandle)
                statement.setString(4, process.sessionHandle)
                statement.setString(5, process.issuer)
                statement.setString(6, process.kind.name)
                statement.setString(7, wia.compactJwt)
                statement.setString(8, wia.digest)
                statement.setString(9, wia.issuedAt.toString())
                statement.setString(10, wia.expiresAt.toString())
                statement.setString(11, wia.status.uri)
                statement.setInt(12, wia.status.index)
                statement.setString(13, wia.status.expiresAt.toString())
                statement.setString(14, process.usedKeyHandles.sorted().joinToString(","))
                statement.setString(15, process.completedKinds.map { it.name }.sorted().joinToString(","))
                statement.executeUpdate()
            }
        }
    }

    private fun connection(): Connection = DriverManager.getConnection(
        jdbcUrl,
        Properties().apply {
            setProperty("user", user)
            setProperty("password", password)
            setProperty("connectTimeout", READINESS_TIMEOUT_SECONDS.toString())
            setProperty("socketTimeout", READINESS_TIMEOUT_SECONDS.toString())
        },
    )

    private fun bootstrap(row: ResultSet) = Bootstrap(
        row.getString("attempt_id"), row.getString("binding_digest"), row.getString("account_handle"),
        row.getString("unit_handle"), row.getString("webauthn_challenge"), row.getString("device_challenge"),
        Instant.parse(row.getString("issued_at")), Instant.parse(row.getString("expires_at")),
        row.getString("activation_request_digest"),
        BootstrapDisposition.valueOf(row.getString("disposition")),
    )

    private fun unit(row: ResultSet): UnitRecord {
        val keys = row.getString("device_keys").split(';').filter(String::isNotEmpty).associate { encoded ->
            val fields = encoded.split(',')
            fields[0] to DeviceKey(fields[0], P256PublicJwk(fields[1], fields[2]))
        }
        return UnitRecord(
            row.getString("account_handle"), row.getString("unit_handle"), UnitState.valueOf(row.getString("state")),
            WebAuthnCredential(
                row.getString("credential_id"), P256PublicJwk(row.getString("webauthn_x"), row.getString("webauthn_y")),
                row.getLong("sign_count"),
            ),
            keys, row.getString("session_handle"), row.getString("session_token_hash"),
            Instant.parse(row.getString("activated_at")), Instant.parse(row.getString("session_expires_at")),
        )
    }

    private fun process(row: ResultSet): IssuanceProcess {
        val status = StatusReference(
            row.getString("wia_status_uri"), row.getInt("wia_status_index"),
            Instant.parse(row.getString("wia_status_expires_at")),
        )
        val wia = IssuedWia(
            row.getString("wia_jwt"), row.getString("wia_digest"), Instant.parse(row.getString("wia_issued_at")),
            Instant.parse(row.getString("wia_expires_at")), status,
        )
        return IssuanceProcess(
            row.getString("process_id"), row.getString("account_handle"), row.getString("unit_handle"),
            row.getString("session_handle"), row.getString("issuer"),
            IssuanceKind.valueOf(row.getString("kind")), wia,
            row.getString("used_key_handles").split(',').filter(String::isNotEmpty).toSet(),
            row.getString("completed_kinds").split(',').filter(String::isNotEmpty).map(IssuanceKind::valueOf).toSet(),
        )
    }

    private fun <T> queryOne(
        connection: Connection,
        sql: String,
        parameter: String? = null,
        mapper: (ResultSet) -> T,
    ): T? = connection.prepareStatement(sql).use { statement ->
        statement.queryTimeout = READINESS_TIMEOUT_SECONDS
        if (parameter != null) statement.setString(1, parameter)
        statement.executeQuery().use { result -> if (result.next()) mapper(result) else null }
    }

    private companion object {
        const val READINESS_TIMEOUT_SECONDS = 2
        const val READINESS_TIMEOUT_MILLIS = 2_000
        val DIRECT_EXECUTOR = Executor { command -> command.run() }
        val requiredTables = setOf(
            "wp_bootstrap", "wp_unit", "wp_issuer_nonce", "wp_status_index", "wp_issuance_process",
            "wp_lifecycle_state", "wp_lifecycle_outbox",
        )
    }
}
