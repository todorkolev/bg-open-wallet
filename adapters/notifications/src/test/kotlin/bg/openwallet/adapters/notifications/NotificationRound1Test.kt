package bg.openwallet.adapters.notifications

import com.sun.net.httpserver.HttpExchange
import java.io.IOException
import java.net.URI
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.RSAPrivateKey
import java.security.spec.ECGenParameterSpec
import java.time.Duration
import java.util.Random
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean

private const val R1_EVENT_TS = 1763203200L
private val R1_DRIP_TIMEOUT: Duration = Duration.ofMillis(800)
private const val R1_DRIP_MAX_ELAPSED_MS = 5_000L

private fun r1Payload(correlationId: String = "corr_round1_0001"): PrivacySafePayload =
    PrivacySafePayload("evt_round1_0001", NotificationEventType.CREDENTIAL_ISSUANCE_READY, correlationId, R1_EVENT_TS)

private fun r1Flagged(value: String): Boolean =
    try {
        PrivacyGuard.assertNoPiiPatterns("probe", value)
        false
    } catch (_: PrivacyPolicyViolationException) {
        true
    }

/** Independent EGN check-digit computation used to construct test vectors. */
private fun r1EgnCheckDigit(firstNine: String): Int {
    val weights = intArrayOf(2, 4, 8, 5, 10, 9, 7, 3, 6)
    val sum = weights.indices.sumOf { weights[it] * (firstNine[it] - '0') }
    return (sum % 11).let { if (it == 10) 0 else it }
}

/** Independent oracle: real calendar date per EGN century encoding plus mod-11 check digit. */
private fun r1IndependentlyValidEgn(run: String): Boolean {
    val mm = run.substring(2, 4).toInt()
    val (century, month) = when {
        mm in 1..12 -> 1900 to mm
        mm in 21..32 -> 1800 to mm - 20
        mm in 41..52 -> 2000 to mm - 40
        else -> return false
    }
    val dateOk = runCatching {
        java.time.LocalDate.of(century + run.substring(0, 2).toInt(), month, run.substring(4, 6).toInt())
    }.isSuccess
    return dateOk && r1EgnCheckDigit(run.substring(0, 9)) == run[9] - '0'
}

/** Independent LNCh oracle (weights 21,19,17,13,11,9,7,3,1 mod 10; all-zero excluded). */
private fun r1IndependentlyValidLnch(run: String): Boolean {
    val weights = intArrayOf(21, 19, 17, 13, 11, 9, 7, 3, 1)
    return run != "0000000000" && weights.indices.sumOf { weights[it] * (run[it] - '0') } % 10 == run[9] - '0'
}

/** True when some 10-digit window of some digit run is independently an EGN or LNCh. */
private fun r1HasPersonalIdWindow(value: String): Boolean {
    fun hasWindow(digits: String) = digits.windowed(10).any { r1IndependentlyValidEgn(it) || r1IndependentlyValidLnch(it) }
    if (Regex("\\d{10,}").findAll(value).any { run -> hasWindow(run.value) }) return true
    // L13: two or more consecutive whole numeric tokens separated by '-', '_' or '.' are collapsed.
    val tokens = value.split('-', '_', '.')
    var index = 0
    while (index < tokens.size) {
        var end = index
        while (end < tokens.size && tokens[end].isNotEmpty() && tokens[end].all(Char::isDigit)) end++
        if (end - index >= 2 && hasWindow(tokens.subList(index, end).joinToString(""))) return true
        index = maxOf(end, index + 1)
    }
    return false
}

/** L5: only structurally valid EGNs (real birth date + mod-11 check digit) trip the guard. */
private fun testR1L5EgnValidatedPrivacyGuard() {
    val realFormatEgns = listOf(
        "8506151239", // 1985-06-15, published-format example
        "9001011238", // 1990-01-01
    ) + listOf(
        "752310456", // 1875-03-10 (month +20)
        "045029412", // 2004-10-29 (month +40)
        "004229444", // 2000-02-29 (leap year)
        "004101555", // 2000-01-01
    ).map { it + r1EgnCheckDigit(it) }
    for (egn in realFormatEgns) {
        check(PrivacyGuard.isValidBulgarianEgn(egn)) { "real-format EGN must validate: $egn" }
        check(r1Flagged(egn)) { "bare valid EGN must be flagged" }
        check(r1Flagged("corr_${egn}_x")) { "embedded valid EGN must be flagged" }
        val segmented = "${egn.substring(0, 2)}-${egn.substring(2, 4)}-${egn.substring(4, 6)}-${egn.substring(6)}"
        check(r1Flagged(segmented)) { "segmented valid EGN must be flagged" }
        val wrongCheck = egn.substring(0, 9) + ((egn[9] - '0' + 1) % 10)
        check(!PrivacyGuard.isValidBulgarianEgn(wrongCheck)) { "wrong check digit must not validate" }
        check(r1Flagged("corr_$wrongCheck") == r1IndependentlyValidLnch(wrongCheck)) {
            "checksum-invalid EGN run must be flagged only when it is a valid LNCh"
        }
    }
    // Invalid calendar dates / month codes with an otherwise matching check digit are not EGNs.
    for (prefix in listOf("851332123", "850230123", "050229123", "851500123", "856015123", "851200123")) {
        val candidate = prefix + r1EgnCheckDigit(prefix)
        check(!PrivacyGuard.isValidBulgarianEgn(candidate)) { "invalid date must not validate: $candidate" }
        check(r1Flagged("tok_$candidate") == r1IndependentlyValidLnch(candidate)) { "invalid-date run flag mismatch: $candidate" }
    }
    check(!r1Flagged("corr_1234567890")) { "1234567890 (month 34) must not be flagged" }

    // 1,000 random UUIDs and 1,000 random 32-char hex strings (fixed seed => deterministic).
    val rnd = Random(0x5EED_0B60L)
    var flaggedUuids = 0
    var flaggedHex = 0
    var hexWithTenDigitRun = 0
    val tenDigitRun = Regex("\\d{10,}")
    repeat(1_000) {
        val uuid = UUID(rnd.nextLong(), rnd.nextLong()).toString()
        if (r1Flagged(uuid)) {
            flaggedUuids++
            check(r1HasPersonalIdWindow(uuid)) { "UUID flagged without a genuine EGN/LNCh window: $uuid" }
        }
        val bytes = ByteArray(16).also(rnd::nextBytes)
        val hex = bytes.joinToString("") { "%02x".format(it.toInt() and 0xff) }
        if (tenDigitRun.containsMatchIn(hex)) hexWithTenDigitRun++
        if (r1Flagged(hex)) {
            flaggedHex++
            // A flag on random hex is acceptable only if the run independently verifies as an EGN.
            check(r1HasPersonalIdWindow(hex)) {
                "hex identifier flagged without a genuine EGN/LNCh window: $hex"
            }
        } else {
            PrivacySafePayload("evt_${uuid.take(8)}", NotificationEventType.BATCH_REPLENISHMENT_DUE, "c_$hex", R1_EVENT_TS)
        }
    }
    // Every flag is independently justified above; LNCh's mod-10 check digit means ~10% of random
    // 10-digit windows qualify, so a small share of random identifiers is (fail-closed) refused.
    check(flaggedUuids <= 15) { "random UUIDs flagged too often: $flaggedUuids" }
    check(hexWithTenDigitRun > flaggedHex) { "expected digit runs that are not personal identifiers in the sample" }
    check(flaggedHex <= 60) { "random hex identifiers flagged too often: $flaggedHex" }
    // Plus 1,000 random 10-digit runs forced to a wrong check digit: none may be flagged.
    var forcedInvalidFlagged = 0
    repeat(1_000) {
        val nine = (1..9).joinToString("") { (rnd.nextInt(10)).toString() }
        val wrong = (0..9).filter { d -> d != r1EgnCheckDigit(nine) && !r1IndependentlyValidLnch("$nine$d") }
            .let { it[rnd.nextInt(it.size)] }
        if (r1Flagged("tok_$nine$wrong")) forcedInvalidFlagged++
    }
    check(forcedInvalidFlagged == 0) { "EGN- and LNCh-invalid 10-digit runs flagged: $forcedInvalidFlagged" }
    println("PASS notifications::r1-l5-egn-validated-guard (hex-with-10-digit-run=$hexWithTenDigitRun)")
}

/** L2: device targets never render push tokens. */
private fun testR1L2TargetToStringRedacted() {
    val fcmToken = "fcm-SECRET-registration-token-abc123"
    val apnsToken = "deadbeef".repeat(8)
    val renderings = listOf(
        NotificationTarget.FcmDevice(fcmToken).toString(),
        NotificationTarget.ApnsDevice(apnsToken).toString(),
        listOf(NotificationTarget.FcmDevice(fcmToken), NotificationTarget.ApnsDevice(apnsToken)).toString(),
        NotificationTarget.SignedWebhook.toString(),
    )
    for (r in renderings) {
        check(!r.contains(fcmToken) && !r.contains("SECRET")) { "FCM token leaked: $r" }
        check(!r.contains(apnsToken) && !r.contains("deadbeef")) { "APNs token leaked: $r" }
    }
    check(renderings[0].contains("[REDACTED]") && renderings[1].contains("[REDACTED]"))
    // Equality semantics (data class) are preserved.
    check(NotificationTarget.FcmDevice(fcmToken) == NotificationTarget.FcmDevice(fcmToken))
    println("PASS notifications::r1-l2-target-tostring-redacted")
}

/** Drips one byte every 200 ms for ~20 s after sending headers, unless stopped. */
private fun r1Drip(exchange: HttpExchange, stopped: AtomicBoolean) {
    exchange.requestBody.readAllBytes()
    exchange.responseHeaders.add("Content-Type", "application/json")
    try {
        exchange.sendResponseHeaders(200, 0)
        exchange.responseBody.use { out ->
            repeat(100) {
                if (stopped.get()) return
                out.write('{'.code)
                out.flush()
                Thread.sleep(200)
            }
        }
    } catch (_: IOException) {
        // client cancelled - expected
    } catch (_: InterruptedException) {
        Thread.currentThread().interrupt()
    }
}

private fun r1ExpectDeadline(label: String, expectedMessage: String, block: () -> Unit) {
    val started = System.nanoTime()
    val thrown = try {
        block()
        null
    } catch (failure: NotificationDeliveryException) {
        failure
    }
    val elapsedMs = (System.nanoTime() - started) / 1_000_000
    check(thrown != null) { "$label: drip server must not yield a successful delivery" }
    check(thrown.message == expectedMessage) { "$label: unexpected failure '${thrown.message}'" }
    check(elapsedMs < R1_DRIP_MAX_ELAPSED_MS) { "$label: total deadline not enforced (${elapsedMs}ms)" }
    println("PASS notifications::r1-h1-drip-deadline-$label (${elapsedMs}ms)")
}

/** H1: every outbound send site enforces a total response-body deadline. */
private fun testR1H1DripDeadlines(tls: LoopbackTlsContext) {
    val stopped = AtomicBoolean(false)
    val dripTokenEndpoint = AtomicBoolean(true)
    val executor = java.util.concurrent.Executors.newCachedThreadPool()
    val server = startTls13LoopbackServer(tls.serverSslContext, executor) { exchange ->
        if (exchange.requestURI.path == "/token" && !dripTokenEndpoint.get()) {
            exchange.requestBody.readAllBytes()
            respond(exchange, 200, "{\"access_token\":\"ya29.round1\",\"expires_in\":3600}")
        } else {
            r1Drip(exchange, stopped)
        }
    }
    try {
        val port = server.address.port
        val rsaKey = KeyPairGenerator.getInstance("RSA").apply { initialize(2048, SecureRandom()) }
            .generateKeyPair().private as RSAPrivateKey
        val fcmConfig = FcmV1Config(
            projectId = "bgow-wallet-prod",
            serviceAccountEmail = "bgow-push@bgow-prod.iam.gserviceaccount.com",
            serviceAccountPrivateKey = rsaKey,
            privateKeyId = "sa-key-01",
            tokenEndpoint = URI.create("https://127.0.0.1:$port/token"),
            fcmEndpointBase = URI.create("https://127.0.0.1:$port"),
            sslContext = tls.clientSslContext,
            requestTimeout = R1_DRIP_TIMEOUT,
            allowLoopbackForTest = true,
        )
        r1ExpectDeadline("fcm-oauth-token", "FCM OAuth2 token exchange exceeded total response deadline") {
            FcmV1Sender(fcmConfig).use { it.send("fcm-opaque-device-token-r1", r1Payload()) }
        }
        dripTokenEndpoint.set(false)
        r1ExpectDeadline("fcm-send", "FCM v1 delivery exceeded total response deadline") {
            FcmV1Sender(fcmConfig).use { it.send("fcm-opaque-device-token-r1", r1Payload()) }
        }
        val ecKey = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"), SecureRandom())
        }.generateKeyPair().private as ECPrivateKey
        val apnsConfig = ApnsConfig(
            teamId = "TEAM987654",
            keyId = "KEY1234567",
            bundleTopic = "bg.egov.openwallet",
            signingKey = ecKey,
            apnsEndpointBase = URI.create("https://127.0.0.1:$port"),
            sslContext = tls.clientSslContext,
            requestTimeout = R1_DRIP_TIMEOUT,
            allowLoopbackForTest = true,
        )
        r1ExpectDeadline("apns", "APNs HTTP/2 delivery exceeded total response deadline") {
            ApnsHttp2Sender(apnsConfig).use { it.send("ab".repeat(32), r1Payload()) }
        }
        val webhookConfig = SignedWebhookConfig(
            endpoint = URI.create("https://127.0.0.1:$port/hooks/bgow"),
            hmacSecret = ByteArray(32).also { SecureRandom().nextBytes(it) },
            sslContext = tls.clientSslContext,
            requestTimeout = R1_DRIP_TIMEOUT,
            allowLoopbackForTest = true,
        )
        r1ExpectDeadline("webhook", "Signed webhook delivery exceeded total response deadline") {
            NotificationAdapter(webhookSender = SignedWebhookSender(webhookConfig)).use {
                it.dispatch(NotificationTarget.SignedWebhook, r1Payload())
            }
        }
    } finally {
        stopped.set(true)
        server.stop(0)
        executor.shutdownNow()
    }
}

internal fun notificationRound1Tests(tls: LoopbackTlsContext) {
    testR1L5EgnValidatedPrivacyGuard()
    testR1L2TargetToStringRedacted()
    testR1H1DripDeadlines(tls)
}
