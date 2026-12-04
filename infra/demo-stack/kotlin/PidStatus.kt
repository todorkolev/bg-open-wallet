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
private const val canonicalStatusListType = "statuslist+jwt"
private const val statusSigner = "demo-pid-status"
private const val maxProjectionBytes = 524_288
private const val projectionLifetime = 10L
private const val snapshotHeartbeatSeconds = 900L
private val projectionPath = Path.of("/run/pid-status/current.jws")
internal val pidSnapshotGenesisPath = Path.of("/run/pid-status/snapshot-genesis.jws")
internal val pidSnapshotChainPath = Path.of("/run/pid-status/snapshot-chain.json")
private val pidList = Regex("https://status\\.bg-open-wallet\\.test/(pid-sd-jwt|pid-mdoc)/v1/([A-Za-z0-9_-]{22})/list-[1-9][0-9]*")

internal fun ensurePidSnapshotGenesis(
    key: KeyPair,
    runId: String,
    runStart: Instant,
    profileId: String = "onboarding-synthetic-v1",
    genesisPath: Path = pidSnapshotGenesisPath,
): String {
    if (Files.isRegularFile(genesisPath)) {
        val existing = Files.readString(genesisPath).trim()
        verifyPidSnapshotGenesis(existing, key.public, runId, profileId, expectedRunStart = runStart)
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

internal fun verifyPidSnapshotGenesis(
    compact: String,
    key: PublicKey,
    runId: String,
    profileId: String,
    expectedRunStart: Instant? = null,
) {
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
    if (expectedRunStart != null) {
        val issuedAt = Instant.parse(claims["issued_at"] as String)
        require(issuedAt == expectedRunStart.truncatedTo(ChronoUnit.SECONDS)) {
            "PID snapshot genesis issued_at=$issuedAt does not match run_start=${expectedRunStart.truncatedTo(ChronoUnit.SECONDS)}"
        }
    }
}

/**
 * Durable, monotonic signed `STATUS_PID_PAIR_SNAPSHOT` chain advancing `current.jws` whenever PID
 * status lists change (or when the 15-minute heartbeat interval elapses), while retaining every
 * signed sequence from genesis for canonical chain-page and successor recovery.
 */
internal class DemoPidSnapshotChain(
    private val key: KeyPair,
    private val runId: String,
    private val runStart: Instant,
    private val plannedTeardown: Instant,
    private val profileId: String = "onboarding-synthetic-v1",
    private val genesisPath: Path = pidSnapshotGenesisPath,
    private val chainPath: Path = pidSnapshotChainPath,
) {
    private val lock = Any()
    private val chain: MutableList<String> = mutableListOf()
    private var lastIssuedAt: Instant = runStart.truncatedTo(ChronoUnit.SECONDS)
    private var lastContentFingerprint: String? = null

    init {
        val genesis = ensurePidSnapshotGenesis(key, runId, runStart, profileId, genesisPath)
        if (Files.isRegularFile(chainPath)) {
            val loaded = json.readTree(Files.readAllBytes(chainPath))
            require(loaded.isArray && loaded.size() > 0 && loaded[0].asString().trim() == genesis) {
                "persisted PID snapshot chain does not start with staged genesis"
            }
            var expectedPrevious = "0".repeat(64)
            loaded.toList().forEachIndexed { index, node ->
                val compact = node.asString().trim()
                val claims = verifySnapshotLink(compact, index.toLong(), expectedPrevious)
                expectedPrevious = digest(compact.toByteArray(Charsets.US_ASCII))
                lastIssuedAt = Instant.parse(claims["issued_at"] as String)
                chain += compact
            }
        } else {
            chain += genesis
            persistChain()
        }
    }

    fun snapshotChain(): List<String> = synchronized(lock) { chain.toList() }

    fun current(): String = synchronized(lock) { chain.last() }

    /**
     * Advances the signed PID snapshot chain when the status list state has changed (or a heartbeat
     * is due) while within `[runStart, plannedTeardown)`.
     */
    fun publishIfChanged(
        packedLists: Map<String, Pair<StatusListType, String>>,
        nowInstant: Instant,
    ): Boolean = synchronized(lock) {
        val second = nowInstant.truncatedTo(ChronoUnit.SECONDS)
        if (second < runStart.truncatedTo(ChronoUnit.SECONDS) || !second.isBefore(plannedTeardown.truncatedTo(ChronoUnit.SECONDS))) {
            return false
        }
        val ordered = packedLists.entries.sortedBy { it.key }
        val fingerprint = digest(canonical(ordered.map { (uri, pair) ->
            mapOf("uri" to uri, "type" to pair.first.name, "lst" to pair.second)
        }))
        val dueHeartbeat = second.epochSecond - lastIssuedAt.epochSecond >= snapshotHeartbeatSeconds
        val stateChanged = ordered.isNotEmpty() && fingerprint != lastContentFingerprint
        if (!stateChanged && !dueHeartbeat) return false

        val issued = maxOf(second, lastIssuedAt)
        val nextSequence = chain.size.toLong()
        val mdocRows = json.createArrayNode()
        val sdJwtRows = json.createArrayNode()
        val statusHeader = mapOf(
            "alg" to "ES256",
            "kid" to kid("pid-status-signer", key.public),
            "typ" to canonicalStatusListType,
        )
        for ((uri, pair) in ordered) {
            val (type, lst) = pair
            val listJwt = jws(
                statusHeader,
                mapOf(
                    "iss" to "https://status.bg-open-wallet.test",
                    "sub" to uri,
                    "iat" to issued.epochSecond,
                    "exp" to issued.plusSeconds(86_400).epochSecond,
                    "ttl" to 900,
                    "profile_id" to profileId,
                    "run_id" to runId,
                    "pid_status_epoch" to nextSequence,
                    "status_list" to mapOf("bits" to type.bits, "lst" to lst),
                ),
                key,
            )
            val row = json.createObjectNode()
                .put("uri", uri)
                .put("compact_jws_sha256", digest(listJwt.toByteArray(Charsets.US_ASCII)))
            when (type) {
                StatusListType.PID_MDOC -> mdocRows.add(row)
                StatusListType.PID_SD_JWT_VC -> sdJwtRows.add(row)
                else -> Unit
            }
        }
        val previousDigest = digest(chain.last().toByteArray(Charsets.US_ASCII))
        val envelope = json.createObjectNode()
            .put("profile_id", profileId)
            .put("run_id", runId)
            .put("sequence", nextSequence)
            .put("issued_at", issued.toString())
            .put("expires_at", issued.plusSeconds(86_400).toString())
            .put("previous_digest", previousDigest)
            .set("pid_mdoc_lists", mdocRows)
            .set("pid_sd_jwt_vc_lists", sdJwtRows)
        val compact = jws(
            mapOf("alg" to "ES256", "kid" to kid("pid-status-signer", key.public), "typ" to canonicalPidSnapshotType),
            envelope,
            key,
        )
        chain += compact
        lastIssuedAt = issued
        lastContentFingerprint = fingerprint
        persistChain()
        true
    }

    private fun verifySnapshotLink(compact: String, expectedSeq: Long, expectedPrevious: String): Map<String, Any?> {
        val parts = compact.split('.')
        require(parts.size == 3) { "invalid PID snapshot compact JWS" }
        val header = parseJson(decodeBase64Url(parts[0]))
        require(header["alg"] == "ES256" && header["typ"] == canonicalPidSnapshotType &&
            header["kid"] == kid("pid-status-signer", key.public)) { "invalid PID snapshot header" }
        val signature = decodeBase64Url(parts[2])
        require(signature.size == 64 && Signature.getInstance("SHA256withECDSAinP1363Format").run {
            initVerify(key.public)
            update("${parts[0]}.${parts[1]}".toByteArray(Charsets.US_ASCII))
            verify(signature)
        }) { "invalid PID snapshot signature" }
        val claims = parseJson(decodeBase64Url(parts[1]))
        require(claims["profile_id"] == profileId && claims["run_id"] == runId &&
            jsonInteger(claims["sequence"]) == expectedSeq && claims["previous_digest"] == expectedPrevious) {
            "invalid PID snapshot sequence or previous_digest"
        }
        return claims
    }

    private fun persistChain() {
        replaceProjection(chainPath, json.writeValueAsString(chain), durable = true)
    }
}

internal fun pidStatus() {
    val key = keyPair(statusSigner)
    val header = statusHeader(key.public)
    val password = env("BGOW_PID_STATUS_DATABASE_PASSWORD")
    val runId = run
    val horizon = loadDemoRunHorizon(material, runId)
    val plannedTeardown = horizon?.plannedTeardown ?: Instant.parse(env("BGOW_PLANNED_TEARDOWN"))
    val runStart = horizon?.runStart
        ?: System.getenv("BGOW_RUN_START")?.takeIf(String::isNotBlank)?.let(Instant::parse)
        ?: now
    val profileId = System.getenv("BGOW_TRUST_PROFILE_ID")?.takeIf(String::isNotBlank) ?: "onboarding-synthetic-v1"
    val snapshotChain = DemoPidSnapshotChain(key, runId, runStart, plannedTeardown, profileId)
    val snapshotPrefix = "/pid-pair-snapshot/v1/$runId"
    val httpServer = server()
    httpServer.health()
    httpServer.createContext("$snapshotPrefix/") { exchange ->
        exchange.serveSignedChain("STATUS_PID_PAIR_SNAPSHOT", profileId, runId, snapshotPrefix, snapshotChain.snapshotChain())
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
            val packedByUri = LinkedHashMap<String, Pair<StatusListType, String>>()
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
                                    val lst = zlibBase64Url(list.packed())
                                    packedByUri[uri] = type to lst
                                    put(uri, mapOf("bits" to list.type.bits, "lst" to lst))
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
            snapshotChain.publishIfChanged(packedByUri, issuedAt)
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
