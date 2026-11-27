package bg.openwallet.demostack

import bg.openwallet.pidprovider.CanonicalPidProfile
import bg.openwallet.walletprovider.WalletProviderConfig
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption.ATOMIC_MOVE
import java.nio.file.StandardCopyOption.REPLACE_EXISTING
import java.sql.DriverManager
import java.time.temporal.ChronoUnit
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.zip.DeflaterOutputStream

internal fun replaceProjection(path: Path, value: String) {
    val pending = Files.createTempFile(path.parent, ".projection-", ".tmp")
    try {
        Files.writeString(pending, value)
        Files.move(pending, path, ATOMIC_MOVE, REPLACE_EXISTING)
    } finally {
        Files.deleteIfExists(pending)
    }
}

internal fun startWalletStatus(url: String, password: String, config: WalletProviderConfig) {
    val profile = CanonicalPidProfile
    val signers = walletStatusSigners.map(::keyPair)
    val headers = walletStatusSigners.zip(signers).map { (label, key) ->
        mapOf("alg" to "ES256", "kid" to kid(label, key.public), "typ" to "statuslist+jwt",
            "x5c" to listOf(b64Std(Files.readAllBytes(material.resolve("$label.der")))))
    }
    val sources = listOf(
        Triple("wia", config.wiaStatusUri, """
            SELECT DISTINCT p.wia_status_index AS status_index
            FROM wp_issuance_process p JOIN wp_unit u USING (unit_handle)
            WHERE p.wia_status_uri=? AND u.state IN ('OPERATIONAL','VALID')
              AND NOT EXISTS (SELECT FROM wp_issuance_leg l WHERE l.process_id=p.process_id AND l.invalidated)
        """.trimIndent()),
        Triple("ka", config.kaStatusUri, """
            SELECT l.ka_status_index AS status_index
            FROM wp_issuance_leg l JOIN wp_issuance_process p USING (process_id) JOIN wp_unit u USING (unit_handle)
            WHERE l.ka_status_uri=? AND u.state IN ('OPERATIONAL','VALID') AND NOT l.invalidated
        """.trimIndent()),
    )
    val directory = Path.of("/run/wallet-status")
    val executor = Executors.newSingleThreadScheduledExecutor()
    executor.scheduleWithFixedDelay({
        try {
            val issuedAt = clock.instant().truncatedTo(ChronoUnit.SECONDS)
            if (issuedAt.isBefore(config.plannedTeardown)) {
                DriverManager.getConnection(url, "wallet_runtime", password).use { connection ->
                    sources.forEachIndexed { slot, (name, uri, query) ->
                        val path = directory.resolve("$name.jwt")
                        // PID rejects different signed bytes at the same iat, including after restart.
                        if (Files.exists(path) && Files.getLastModifiedTime(path).toInstant().epochSecond >= issuedAt.epochSecond) {
                            return@forEachIndexed
                        }
                        val packed = ByteArray(profile.statusEntriesPerList / 8) { 0xff.toByte() }
                        connection.prepareStatement(query).use { statement ->
                            statement.setString(1, uri)
                            statement.executeQuery().use { rows ->
                                while (rows.next()) {
                                    val index = rows.getInt("status_index")
                                    packed[index / 8] = (packed[index / 8].toInt() and (1 shl (index % 8)).inv()).toByte()
                                }
                            }
                        }
                        val compressed = java.io.ByteArrayOutputStream()
                        DeflaterOutputStream(compressed).use { it.write(packed) }
                        val payload = mapOf(
                            "iss" to profile.statusIssuer, "sub" to uri, "profile_id" to config.profileId, "run_id" to config.runId,
                            "iat" to issuedAt.epochSecond, "exp" to minOf(issuedAt.plusSeconds(30), config.plannedTeardown).epochSecond,
                            "ttl" to profile.statusTtlSeconds, "status_list" to mapOf("bits" to 1, "lst" to b64(compressed.toByteArray())),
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
