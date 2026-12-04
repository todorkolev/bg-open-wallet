package bg.openwallet.demostack

import bg.openwallet.apps.operatorportal.decodeBase64Url
import bg.openwallet.apps.operatorportal.jsonInteger
import bg.openwallet.apps.operatorportal.jsonObject
import bg.openwallet.apps.operatorportal.parseJson
import bg.openwallet.pidprovider.PairStatus
import bg.openwallet.pidprovider.PidProviderApplication
import bg.openwallet.statusservice.StatusCode
import bg.openwallet.statusservice.PidStatusLists
import bg.openwallet.statusservice.StatusListType
import bg.openwallet.statusservice.STATUS_ENTRY_COUNT
import bg.openwallet.statusservice.decodeStatusList
import bg.openwallet.statusservice.zlibBase64Url
import bg.openwallet.validationservice.LocalStatus
import bg.openwallet.verifier.PidStatusProjection
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPair
import java.security.PublicKey
import java.security.Signature
import java.sql.DriverManager
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.UUID

private const val statusType = "application/vnd.bg-open-wallet.demo-pid-status.v3+jws"
private const val canonicalPidSnapshotType = "application/vnd.bg-open-wallet.pid-status-snapshot.v1+jws"
private const val signedChainObjectMediaType = "application/vnd.bg-open-wallet.signed-chain-object.v1+jws"
private const val statusSigner = "demo-pid-status"
private const val maxProjectionBytes = 524_288
private const val projectionLifetime = 10L
private val projectionPath = Path.of("/run/pid-status/current.jws")
internal val pidSnapshotGenesisPath = Path.of("/run/pid-status/snapshot-genesis.jws")
private val pidList = Regex("https://status\\.bg-open-wallet\\.test/(pid-sd-jwt|pid-mdoc)/v1/([A-Za-z0-9_-]{22})/list-[1-9][0-9]*")

internal fun ensurePidSnapshotGenesis(
    key: KeyPair,
    runId: String,
    runStart: Instant,
    profileId: String = "onboarding-synthetic-v1",
    genesisPath: Path = pidSnapshotGenesisPath,
): String {
    if (Files.isRegularFile(genesisPath)) {
        val existing = Files.readString(genesisPath)
        verifyPidSnapshotGenesis(existing, key.public, runId, profileId)
        return existing
    }
    val startSecond = runStart.truncatedTo(ChronoUnit.SECONDS)
    val envelope = json.createObjectNode()
        .put("profile_id", profileId)
        .put("run_id", runId)
        .put("sequence", 0)
        .put("issued_at", startSecond.toString())
        .put("expires_at", startSecond.plusSeconds(86_400).toString())
        .put("previous_digest", "0".repeat(64))
        .set("pid_mdoc_lists", json.createArrayNode())
        .set("pid_sd_jwt_vc_lists", json.createArrayNode())
    val compact = jws(
        mapOf("alg" to "ES256", "kid" to kid("pid-status-signer", key.public), "typ" to canonicalPidSnapshotType),
        envelope,
        key,
    )
    replaceProjection(genesisPath, compact, durable = true)
    return compact
}

internal fun verifyPidSnapshotGenesis(compact: String, key: PublicKey, runId: String, profileId: String) {
    val parts = compact.split('.')
    require(parts.size == 3) { "invalid PID snapshot genesis compact JWS" }
    val header = parseJson(decodeBase64Url(parts[0]))
    require(header["alg"] == "ES256" && header["typ"] == canonicalPidSnapshotType &&
        header["kid"] == kid("pid-status-signer", key)) { "invalid PID snapshot genesis header" }
    val signature = decodeBase64Url(parts[2])
    require(signature.size == 64 && Signature.getInstance("SHA256withECDSAinP1363Format").run {
        initVerify(key)
        update("${parts[0]}.${parts[1]}".toByteArray(Charsets.US_ASCII))
        verify(signature)
    }) { "invalid PID snapshot genesis signature" }
    val claims = parseJson(decodeBase64Url(parts[1]))
    require(claims["profile_id"] == profileId && claims["run_id"] == runId &&
        jsonInteger(claims["sequence"]) == 0L && claims["previous_digest"] == "0".repeat(64)) {
        "invalid PID snapshot genesis payload"
    }
}

internal fun pidStatus() {
    val key = keyPair(statusSigner)
    val header = statusHeader(key.public)
    val password = env("BGOW_PID_STATUS_DATABASE_PASSWORD")
    val runId = run
    val plannedTeardown = Instant.parse(env("BGOW_PLANNED_TEARDOWN"))
    val runStart = System.getenv("BGOW_RUN_START")?.takeIf(String::isNotBlank)?.let(Instant::parse)
        ?: now
    val snapshotGenesis = ensurePidSnapshotGenesis(key, runId, runStart)
    val httpServer = server()
    httpServer.health()
    httpServer.createContext("/pid-pair-snapshot/v1/$runId/") { exchange ->
        val reqPath = exchange.requestURI.rawPath
        if ((exchange.requestMethod != "GET" && exchange.requestMethod != "HEAD") ||
            exchange.requestURI.rawQuery != null
        ) {
            exchange.send("""{"reason":"METHOD_NOT_ALLOWED"}""", 405)
            return@createContext
        }
        if (reqPath == "/pid-pair-snapshot/v1/$runId/current.jws" || reqPath == "/pid-pair-snapshot/v1/$runId/genesis.jws") {
            exchange.send(snapshotGenesis, 200, signedChainObjectMediaType)
        } else {
            exchange.send("""{"reason":"NOT_FOUND"}""", 404)
        }
    }
    httpServer.start()
    Runtime.getRuntime().addShutdownHook(Thread { httpServer.stop(0) })
    while (clock.instant().isBefore(plannedTeardown)) {
        try {
            // One database snapshot of anonymous publication slots, with no access to issuance data.
            val issuedAt = clock.instant()
            if (Files.exists(projectionPath) &&
                Files.getLastModifiedTime(projectionPath).toInstant().epochSecond >= issuedAt.epochSecond) {
                Thread.sleep(1_000)
                continue
            }
            val projection = DriverManager.getConnection("jdbc:postgresql://postgres:5432/pid", "pid_status_reader", password)
                .use { connection ->
                    connection.prepareStatement("""
                        SELECT list_id, decoys, assigned, assigned_status
                        FROM demo_pid_status_projection
                        WHERE starts_with(list_id, ?) OR starts_with(list_id, ?) ORDER BY list_id
                    """.trimIndent()).use { statement ->
                        statement.setString(1, "https://status.bg-open-wallet.test/pid-sd-jwt/v1/$runId/")
                        statement.setString(2, "https://status.bg-open-wallet.test/pid-mdoc/v1/$runId/")
                        statement.executeQuery().use { rows ->
                            buildMap {
                                while (rows.next()) {
                                    val uri = rows.getString("list_id")
                                    val match = checkNotNull(pidList.matchEntire(uri))
                                    require(match.groupValues[2] == runId)
                                    val type = if (match.groupValues[1] == "pid-mdoc") StatusListType.PID_MDOC
                                        else StatusListType.PID_SD_JWT_VC
                                    val indices = rows.getArray("assigned").array as Array<*>
                                    val values = rows.getArray("assigned_status").array as Array<*>
                                    require(indices.size == values.size)
                                    val assigned = indices.indices.associate { offset ->
                                        indices[offset] as Int to StatusCode.entries.single { it.code == values[offset] }
                                    }
                                    require(assigned.size == indices.size)
                                    val list = PidStatusLists.restore(uri, type, rows.getBytes("decoys"), assigned)
                                    put(uri, mapOf("bits" to list.type.bits, "lst" to zlibBase64Url(list.packed())))
                                }
                            }
                        }
                    }
                }
            val compact = jws(header, mapOf(
                "run_id" to runId, "iat" to issuedAt.epochSecond,
                "exp" to minOf(issuedAt.plusSeconds(projectionLifetime), plannedTeardown).epochSecond,
                "lists" to projection,
            ), key)
            require(compact.length <= maxProjectionBytes)
            replaceProjection(projectionPath, compact)
        } catch (_: Exception) {
            System.err.println("PID status refresh failed")
        }
        Thread.sleep(1_000)
    }
}

private fun statusHeader(key: PublicKey) = mapOf("alg" to "ES256", "kid" to kid(statusSigner, key), "typ" to statusType)

internal class LocalPidStatusProjection(
    private val runId: String,
    private val key: PublicKey,
    private val path: Path = projectionPath,
) : PidStatusProjection {
    private val header = statusHeader(key)
    private var lastIssuedAt = Long.MIN_VALUE
    private var lastDigest: String? = null

    @Synchronized
    override fun resolve(listUri: String, index: Int, now: Instant): LocalStatus {
        val match = pidList.matchEntire(listUri) ?: return LocalStatus.UNKNOWN
        if (index !in 0 until STATUS_ENTRY_COUNT || match.groupValues[2] != runId) return LocalStatus.UNKNOWN
        return runCatching {
            val bytes = Files.newInputStream(path).use { it.readNBytes(maxProjectionBytes + 1) }
            require(bytes.size <= maxProjectionBytes)
            val parts = bytes.toString(Charsets.US_ASCII).split('.')
            require(parts.size == 3 && parseJson(decodeBase64Url(parts[0])) == header)
            val signature = decodeBase64Url(parts[2])
            require(signature.size == 64 && Signature.getInstance("SHA256withECDSAinP1363Format").run {
                initVerify(key)
                update("${parts[0]}.${parts[1]}".toByteArray(Charsets.US_ASCII))
                verify(signature)
            })
            val claims = parseJson(decodeBase64Url(parts[1]))
            require(claims.keys == setOf("run_id", "iat", "exp", "lists") && claims["run_id"] == runId)
            val iat = checkNotNull(jsonInteger(claims["iat"]))
            val exp = checkNotNull(jsonInteger(claims["exp"]))
            require(iat in lastIssuedAt..now.epochSecond && exp > now.epochSecond && exp - iat in 1..projectionLifetime)
            val wireDigest = digest(bytes)
            require(iat != lastIssuedAt || wireDigest == lastDigest)
            lastIssuedAt = iat
            lastDigest = wireDigest
            val lists = jsonObject(claims["lists"])
            val list = lists[listUri] ?: return LocalStatus.UNKNOWN
            val packed = jsonObject(list)
            require(packed.keys == setOf("bits", "lst") && jsonInteger(packed["bits"]) == 2L)
            when (decodeStatusList(2, packed.getValue("lst") as String)[index]) {
                0 -> LocalStatus.VALID
                1 -> LocalStatus.INVALID
                2 -> LocalStatus.SUSPENDED
                else -> LocalStatus.UNKNOWN
            }
        }.getOrDefault(LocalStatus.UNKNOWN)
    }
}

/** The local run operator can exercise the normal authoritative PID status decision in live smoke. */
internal fun revokePid(issuanceId: String) {
    val application = PidProviderApplication()
    val database = application.connectionFactory()
    val store = application.pidStateStore(database, clock)
    val service = application.pidIssuanceService(database, store, clock)
    check(service.decideStatus(issuanceId, PairStatus.INVALID, UUID.randomUUID().toString()).status == PairStatus.INVALID)
}
