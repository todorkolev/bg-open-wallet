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
import java.security.PublicKey
import java.security.Signature
import java.sql.DriverManager
import java.time.Instant
import java.util.UUID

private const val statusType = "application/vnd.bg-open-wallet.demo-pid-status.v2+jws"
private const val statusSigner = "demo-pid-status"
private const val maxProjectionBytes = 524_288
private const val projectionLifetime = 10L
private val projectionPath = Path.of("/run/pid-status/current.jws")
private val pidList = Regex("https://status\\.bg-open-wallet\\.test/(pid-sd-jwt|pid-mdoc)/v1/([A-Za-z0-9_-]{22})/list-[1-9][0-9]*")

internal fun pidStatus() {
    val key = keyPair(statusSigner)
    val header = statusHeader(key.public)
    val password = env("BGOW_PID_STATUS_DATABASE_PASSWORD")
    val runId = run
    val plannedTeardown = Instant.parse(env("BGOW_PLANNED_TEARDOWN"))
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
                        SELECT list_id, decoys, assigned, assigned_status, activated
                        FROM demo_pid_status_projection
                        WHERE starts_with(list_id, ?) OR starts_with(list_id, ?) ORDER BY list_id
                    """.trimIndent()).use { statement ->
                        statement.setString(1, "https://status.bg-open-wallet.test/pid-sd-jwt/v1/$runId/")
                        statement.setString(2, "https://status.bg-open-wallet.test/pid-mdoc/v1/$runId/")
                        statement.executeQuery().use { rows ->
                            val lists = mutableMapOf<String, Map<String, Any>>()
                            val activations = mutableMapOf<String, String>()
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
                                    lists[uri] = mapOf("bits" to list.type.bits, "lst" to zlibBase64Url(list.packed()))
                                    val activation = ByteArray(STATUS_ENTRY_COUNT / 8)
                                    for (slot in rows.getArray("activated").array as Array<*>) {
                                        val index = slot as Int
                                        require(index in assigned)
                                        val byte = index / 8
                                        activation[byte] = (activation[byte].toInt() or (1 shl (index % 8))).toByte()
                                    }
                                    activations[uri] = zlibBase64Url(activation)
                                }
                            mapOf("lists" to lists, "activations" to activations)
                        }
                    }
                }
            val compact = jws(header, mapOf(
                "run_id" to runId, "iat" to issuedAt.epochSecond,
                "exp" to minOf(issuedAt.plusSeconds(projectionLifetime), plannedTeardown).epochSecond,
            ) + projection, key)
            require(compact.length <= maxProjectionBytes)
            replaceProjection(projectionPath, compact)
        } catch (_: Exception) {
            System.err.println("PID status refresh failed")
        }
        Thread.sleep(1_000)
    }
}

private fun statusHeader(key: PublicKey) = mapOf("alg" to "ES256", "kid" to kid(statusSigner, key), "typ" to statusType)

internal class LocalActivatedPidStatusProjection(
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
            require(claims.keys == setOf("run_id", "iat", "exp", "lists", "activations") && claims["run_id"] == runId)
            val iat = checkNotNull(jsonInteger(claims["iat"]))
            val exp = checkNotNull(jsonInteger(claims["exp"]))
            require(iat in lastIssuedAt..now.epochSecond && exp > now.epochSecond && exp - iat in 1..projectionLifetime)
            val wireDigest = digest(bytes)
            require(iat != lastIssuedAt || wireDigest == lastDigest)
            lastIssuedAt = iat
            lastDigest = wireDigest
            val lists = jsonObject(claims["lists"])
            val activations = jsonObject(claims["activations"])
            require(lists.keys == activations.keys)
            val list = lists[listUri] ?: return LocalStatus.UNKNOWN
            val activation = decodeStatusList(1, activations.getValue(listUri) as String)
            if (activation[index] != 1) return LocalStatus.INVALID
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
