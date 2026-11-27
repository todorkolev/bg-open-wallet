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
import bg.openwallet.verifier.VerifiedPresentation
import bg.openwallet.verifier.ValidationObservation
import bg.openwallet.verifier.OnlinePresentationValidation
import java.nio.file.Files
import java.nio.file.Path
import java.security.PublicKey
import java.security.Signature
import java.sql.DriverManager
import java.time.Instant
import java.util.UUID

private const val statusType = "application/vnd.bg-open-wallet.demo-pid-status.v1+jws"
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
            val lists = DriverManager.getConnection("jdbc:postgresql://postgres:5432/pid", "pid_status_reader", password)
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
                "lists" to lists,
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
            val list = jsonObject(claims["lists"])[listUri] ?: return LocalStatus.UNKNOWN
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

/** Admission asks for one authenticated PID reference. It never reads the issuance or allocation tables. */
internal fun requireActivePidPair(
    validation: OnlinePresentationValidation,
): OnlinePresentationValidation {
    val password = env("BGOW_PID_ACTIVATION_DATABASE_PASSWORD")
    return OnlinePresentationValidation { presentation, context ->
        val result = validation.verify(presentation, context)
        if (result.observation != ValidationObservation.SUCCESS) return@OnlinePresentationValidation result
        val payload = parseJson(decodeBase64Url(presentation.substringBefore('~').split('.')[1]))
        val status = jsonObject(jsonObject(payload["status"])["status_list"])
        val uri = status.getValue("uri") as String
        val index = checkNotNull(jsonInteger(status["idx"])).toInt()
        val active = try {
            DriverManager.getConnection(
                "jdbc:postgresql://postgres:5432/pid?connectTimeout=2&socketTimeout=2", "pid_activation_reader", password,
            ).use { connection ->
                connection.prepareStatement("SELECT public.demo_pid_pair_active(?, ?)").use { statement ->
                    statement.setString(1, uri)
                    statement.setInt(2, index)
                    statement.executeQuery().use { row -> row.next() && row.getBoolean(1) }
                }
            }
        } catch (_: java.sql.SQLException) {
            false
        }
        if (active) result else VerifiedPresentation(
            ValidationObservation.STATUS_INVALID, setOf("STATUS_INVALID"),
        )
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
