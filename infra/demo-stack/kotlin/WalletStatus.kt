package bg.openwallet.demostack

import bg.openwallet.pidprovider.CanonicalPidProfile
import bg.openwallet.walletprovider.WalletProviderConfig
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
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

internal fun replaceProjection(path: Path, value: String, durable: Boolean = false) {
    val pending = Files.createTempFile(path.parent, ".projection-", ".tmp")
    try {
        Files.writeString(pending, value)
        if (durable) FileChannel.open(pending, WRITE).use { it.force(true) }
        Files.move(pending, path, ATOMIC_MOVE, REPLACE_EXISTING)
        if (durable) FileChannel.open(path.parent, READ).use { it.force(true) }
    } finally {
        Files.deleteIfExists(pending)
    }
}

private val walletStatusDirectory = Path.of("/run/wallet-status")

internal class WalletStatusLayouts(private val directory: Path = walletStatusDirectory) {
    private val random = SecureRandom()
    private val decoys = listOf("wia" to StatusListType.WIA_CLIENT_STATUS, "ka" to StatusListType.KA_KEY_STORAGE_STATUS).associate { (name, type) ->
        val path = directory.resolve(".$name-layout")
        if (!Files.exists(path)) {
            val layout = StatusList.create(name, type, random)
            replaceProjection(path, zlibBase64Url(layout.packed()), durable = true)
        }
        val values = decodeStatusList(1, Files.readString(path))
        require(values.count { it == 1 } == STATUS_DECOY_COUNT)
        name to values
    }

    // WalletProviderService currently bounds candidates to the first 12,288 slots.
    private val allocatable = (0 until STATUS_ENTRY_COUNT - STATUS_DECOY_COUNT)
        .filter { index -> decoys.values.all { it[index] == 0 } }
    fun candidate(): Int = allocatable[random.nextInt(allocatable.size)]
    fun values(name: String): IntArray = decoys.getValue(name).copyOf()
}

internal fun startWalletStatus(url: String, password: String, config: WalletProviderConfig, layouts: WalletStatusLayouts) {
    val profile = CanonicalPidProfile
    val signers = walletStatusSigners.map(::keyPair)
    val headers = walletStatusSigners.zip(signers).map { (label, key) ->
        mapOf("alg" to "ES256", "kid" to kid(label, key.public), "typ" to "statuslist+jwt",
            "x5c" to listOf(b64Std(Files.readAllBytes(material.resolve("$label.der")))))
    }
    val sources = listOf(
        Triple("wia", config.wiaStatusUri, """
            SELECT p.wia_status_index AS status_index
            FROM wp_issuance_process p JOIN wp_unit u USING (unit_handle)
            WHERE p.wia_status_uri=? AND (u.state NOT IN ('OPERATIONAL','VALID')
              OR EXISTS (SELECT FROM wp_issuance_leg l WHERE l.process_id=p.process_id AND l.invalidated))
        """.trimIndent()),
        Triple("ka", config.kaStatusUri, """
            SELECT l.ka_status_index AS status_index
            FROM wp_issuance_leg l JOIN wp_issuance_process p USING (process_id) JOIN wp_unit u USING (unit_handle)
            WHERE l.ka_status_uri=? AND (u.state NOT IN ('OPERATIONAL','VALID') OR l.invalidated)
        """.trimIndent()),
    )
    val executor = Executors.newSingleThreadScheduledExecutor()
    executor.scheduleWithFixedDelay({
        try {
            val issuedAt = clock.instant().truncatedTo(ChronoUnit.SECONDS)
            if (issuedAt.isBefore(config.plannedTeardown)) {
                DriverManager.getConnection(url, "wallet_runtime", password).use { connection ->
                    sources.forEachIndexed { slot, (name, uri, query) ->
                        val path = walletStatusDirectory.resolve("$name.jwt")
                        // PID rejects different signed bytes at the same iat, including after restart.
                        if (Files.exists(path) && Files.getLastModifiedTime(path).toInstant().epochSecond >= issuedAt.epochSecond) {
                            return@forEachIndexed
                        }
                        val values = layouts.values(name)
                        connection.prepareStatement(query).use { statement ->
                            statement.setString(1, uri)
                            statement.executeQuery().use { rows ->
                                while (rows.next()) {
                                    val index = rows.getInt("status_index")
                                    require(index in values.indices)
                                    values[index] = 1
                                }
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
        } catch (_: Exception) {
            // Retain the previous signed bytes only through their signed expiry.
            System.err.println("Wallet attestation status refresh failed")
        }
    }, 0, 1, TimeUnit.SECONDS)
    Runtime.getRuntime().addShutdownHook(Thread { executor.shutdownNow() })
}
