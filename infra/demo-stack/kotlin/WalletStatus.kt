package bg.openwallet.demostack

import bg.openwallet.pidprovider.CanonicalPidProfile
import bg.openwallet.walletprovider.WALLET_STATUS_ROLLOVER_ASSIGNMENTS
import bg.openwallet.walletprovider.WalletProviderConfig
import bg.openwallet.walletprovider.WalletStatusCandidates
import bg.openwallet.walletprovider.WalletStatusKind
import bg.openwallet.walletprovider.shuffledWalletStatusIndices
import bg.openwallet.walletprovider.walletStatusListUri
import bg.openwallet.statusservice.StatusList
import bg.openwallet.statusservice.StatusListType
import bg.openwallet.statusservice.STATUS_ENTRY_COUNT
import bg.openwallet.statusservice.STATUS_DECOY_COUNT
import bg.openwallet.statusservice.decodeStatusList
import bg.openwallet.statusservice.pack
import bg.openwallet.statusservice.zlibBase64Url
import java.security.SecureRandom
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption.ATOMIC_MOVE
import java.nio.file.StandardCopyOption.REPLACE_EXISTING
import java.nio.file.StandardOpenOption.READ
import java.nio.file.StandardOpenOption.WRITE
import java.sql.DriverManager
import java.time.temporal.ChronoUnit
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

internal fun replaceProjection(path: Path, value: String, durable: Boolean = false) {
    replaceProjectionBytes(path, value.toByteArray(Charsets.UTF_8), durable)
}

internal fun replaceProjectionBytes(path: Path, value: ByteArray, durable: Boolean = false) {
    Files.createDirectories(path.parent)
    val pending = Files.createTempFile(path.parent, ".projection-", ".tmp")
    try {
        Files.write(pending, value)
        if (durable) FileChannel.open(pending, WRITE).use { it.force(true) }
        Files.move(pending, path, ATOMIC_MOVE, REPLACE_EXISTING)
        if (durable) FileChannel.open(path.parent, READ).use { it.force(true) }
    } finally {
        Files.deleteIfExists(pending)
    }
}

private val walletStatusDirectory = Path.of("/run/wallet-status")

internal class WalletStatusLayouts(
    config: WalletProviderConfig,
    private val directory: Path = walletStatusDirectory,
) : WalletStatusCandidates {
    private class Layout(val values: IntArray) {
        val allocatable = values.indices.filter { values[it] == 0 }.toIntArray()
    }

    private val initialUris = mapOf(WalletStatusKind.WIA to config.wiaStatusUri, WalletStatusKind.KA to config.kaStatusUri)
    private val random = SecureRandom()
    private val layouts = ConcurrentHashMap<Pair<WalletStatusKind, String>, Layout>()

    init {
        initialUris.forEach { (kind, uri) -> layout(kind, uri) }
    }

    override fun candidates(kind: WalletStatusKind, listUri: String): Sequence<Int> =
        shuffledWalletStatusIndices(layout(kind, listUri).allocatable, random)

    fun values(kind: WalletStatusKind, listUri: String): IntArray = layout(kind, listUri).values.copyOf()

    fun projectionPath(kind: WalletStatusKind, uri: String): Path = directory.resolve("${fileStem(kind, uri)}.jwt")

    fun listUris(kind: WalletStatusKind, assignments: Map<String, Int>): Sequence<String> = sequence {
        val initialUri = initialUris.getValue(kind)
        var generation = 1
        var uri = initialUri
        while (true) {
            yield(uri)
            if (assignments.getOrDefault(uri, 0) < WALLET_STATUS_ROLLOVER_ASSIGNMENTS) break
            uri = walletStatusListUri(initialUri, ++generation)
        }
    }

    private fun fileStem(kind: WalletStatusKind, uri: String): String {
        val name = kind.name.lowercase()
        return if (uri == initialUris.getValue(kind)) name else "$name-${digest(uri.toByteArray(Charsets.UTF_8))}"
    }

    private fun layout(kind: WalletStatusKind, uri: String): Layout = layouts.computeIfAbsent(kind to uri) {
        val path = directory.resolve(".${fileStem(kind, uri)}-layout")
        if (!Files.exists(path)) {
            val type = when (kind) {
                WalletStatusKind.WIA -> StatusListType.WIA_CLIENT_STATUS
                WalletStatusKind.KA -> StatusListType.KA_KEY_STORAGE_STATUS
            }
            replaceProjection(path, zlibBase64Url(StatusList.create(uri, type, random).packed()), durable = true)
        }
        val values = decodeStatusList(1, Files.readString(path))
        require(values.size == STATUS_ENTRY_COUNT && values.count { it == 1 } == STATUS_DECOY_COUNT)
        Layout(values)
    }
}

internal fun startWalletStatus(url: String, password: String, config: WalletProviderConfig, layouts: WalletStatusLayouts) {
    val profile = CanonicalPidProfile
    val signers = walletStatusSigners.map(::keyPair)
    val headers = walletStatusSigners.zip(signers).map { (label, key) ->
        mapOf("alg" to "ES256", "kid" to kid(label, key.public), "typ" to "statuslist+jwt",
            "x5c" to listOf(b64Std(Files.readAllBytes(material.resolve("$label.der")))))
    }
    val sources = listOf(
        WalletStatusKind.WIA to """
            SELECT p.wia_status_index AS status_index
            FROM wp_issuance_process p JOIN wp_unit u USING (unit_handle)
            WHERE p.wia_status_uri=? AND (u.state NOT IN ('OPERATIONAL','VALID')
              OR EXISTS (SELECT FROM wp_issuance_leg l WHERE l.process_id=p.process_id AND l.invalidated))
        """.trimIndent(),
        WalletStatusKind.KA to """
            SELECT l.ka_status_index AS status_index
            FROM wp_issuance_leg l JOIN wp_issuance_process p USING (process_id) JOIN wp_unit u USING (unit_handle)
            WHERE l.ka_status_uri=? AND (u.state NOT IN ('OPERATIONAL','VALID') OR l.invalidated)
        """.trimIndent(),
    )
    val executor = Executors.newSingleThreadScheduledExecutor()
    executor.scheduleWithFixedDelay({
        try {
            val issuedAt = clock.instant().truncatedTo(ChronoUnit.SECONDS)
            if (issuedAt.isBefore(config.plannedTeardown)) {
                DriverManager.getConnection(url, "wallet_runtime", password).use { connection ->
                    sources.forEachIndexed { slot, (kind, query) ->
                        val assignments = connection.prepareStatement(
                            "SELECT list_uri, count(*) FROM wp_status_index WHERE kind=? GROUP BY list_uri",
                        ).use { statement ->
                            statement.setString(1, kind.name)
                            statement.executeQuery().use { rows ->
                                buildMap { while (rows.next()) put(rows.getString(1), rows.getInt(2)) }
                            }
                        }
                        connection.prepareStatement(query).use { statement ->
                            for (uri in layouts.listUris(kind, assignments)) {
                                val path = layouts.projectionPath(kind, uri)
                                // PID rejects different signed bytes at the same iat, including after restart.
                                if (Files.exists(path) && Files.getLastModifiedTime(path).toInstant().epochSecond >= issuedAt.epochSecond) {
                                    continue
                                }
                                val values = layouts.values(kind, uri)
                                statement.setString(1, uri)
                                statement.executeQuery().use { rows ->
                                    while (rows.next()) {
                                        val index = rows.getInt("status_index")
                                        require(index in values.indices)
                                        values[index] = 1
                                    }
                                }
                                val payload = mapOf(
                                    "iss" to profile.statusIssuer, "sub" to uri, "profile_id" to config.profileId, "run_id" to config.runId,
                                    "iat" to issuedAt.epochSecond, "exp" to minOf(issuedAt.plusSeconds(30), config.plannedTeardown).epochSecond,
                                    "ttl" to profile.statusTtlSeconds, "status_list" to mapOf("bits" to 1, "lst" to zlibBase64Url(pack(1, values))),
                                )
                                replaceProjection(path, jws(headers[slot], payload, signers[slot]))
                            }
                        }
                    }
                }
            }
        } catch (_: Exception) {
            // Retain the previous signed bytes only through their signed expiry.
            System.err.println("Wallet attestation status refresh failed")
        }
    }, 0, 1, TimeUnit.SECONDS)
    Runtime.getRuntime().addShutdownHook(Thread { executor.shutdownNow() })
}
