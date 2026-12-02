package bg.openwallet.verifier

import java.nio.file.Files
import java.nio.file.Path
import java.time.Instant
import java.util.concurrent.Callable
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit

private val AT = Instant.parse("2026-08-22T22:40:00Z")
private const val CLIENT_SOURCE = "192.0.2.45"

internal fun portalJvmRestart() = withRunDirectory { directory ->
    lateinit var session: VerifierBffClient.Session
    lateinit var requestId: String
    lateinit var jar: ByteArray
    val firstPid = withFixtureJvm(directory) { client, _, _ ->
        session = client.session()
        requestId = startRequest(client, session)
        jar = fetchJar(client, requestId)
        repeat(15) {
            check(client.request(PORTAL_SESSION, "POST", forwardedAddress = CLIENT_SOURCE).statusCode() == 200)
        }
        checkSessionLimit(client)
        // A request mutation checkpoints the accumulated browser sessions.
        startRequest(client, session)

        val saved = Files.readString(snapshotPath(directory))
        check(CLIENT_SOURCE !in saved)
        val sessions = StrictJson.objectValue(saved.toByteArray()).obj("sessions")
        val digests = sessions.keys.map { sessions.obj(it).text("sourceDigest") }.toSet()
        check(sessions.size == 16 && digests.single().matches(Regex("[A-Za-z0-9_-]{43}")))
    }
    val secondPid = withFixtureJvm(directory) { client, result, _ ->
        checkSessionLimit(client)
        val otherSource = client.request(PORTAL_SESSION, "POST", forwardedAddress = "192.0.2.46")
        check(otherSource.statusCode() == 200)
        check(client.request("$PORTAL_REQUESTS/$requestId", "GET", session = session).json()["state"] == "PENDING")
        check(fetchJar(client, requestId).contentEquals(jar))
        val freshJar = fetchJar(client, startRequest(client, session))
        // The signed JAR header carries the same RP certificate on the fresh request.
        check(freshJar.toString(Charsets.US_ASCII).substringBefore('.') == jar.toString(Charsets.US_ASCII).substringBefore('.'))

        result(requestId)
        val path = "$PORTAL_REQUESTS/$requestId"
        val delivered = client.request(path, "GET", session = session)
        check(delivered.statusCode() == 200 && delivered.json()["state"] == "VALID")
        check(delivered.json().obj("claims")["personal_administrative_number"] == "SYN-0001")
        val replay = client.request(path, "GET", session = session)
        check(replay.statusCode() == 409 && replay.json()["error"] == "RESULT_ALREADY_DELIVERED")
    }
    check(firstPid != secondPid)
}

internal fun portalOfflineExpiry() = withRunDirectory { directory ->
    lateinit var expiredKeyId: String
    lateinit var expiredResultId: String
    lateinit var liveId: String
    lateinit var expiredSession: VerifierBffClient.Session
    lateinit var liveSession: VerifierBffClient.Session
    val snapshot = snapshotPath(directory)
    withFixtureJvm(directory) { client, result, process ->
        expiredSession = client.session()
        expiredKeyId = startRequest(client, expiredSession)
        expiredResultId = startRequest(client, expiredSession)
        result(expiredResultId)
        val saved = StrictJson.objectValue(Files.readAllBytes(snapshot)).obj("requests")
        check(saved.obj(expiredKeyId).obj("artifact").text("key").isNotEmpty())
        check(saved.obj(expiredResultId).obj("result").obj("claims")["personal_administrative_number"] == "SYN-0001")
        // The sweeper cannot take ownership while the verifier is writing.
        sweep(directory, AT.plusSeconds(REQUEST_TTL_SECONDS))
        check(Files.readString(snapshot).contains("SYN-0001"))
        process.destroyForcibly()
        check(process.waitFor(10, TimeUnit.SECONDS))
    }
    withFixtureJvm(directory, AT.plusSeconds(60)) { client, _, process ->
        liveSession = client.session()
        liveId = startRequest(client, liveSession)
        process.destroyForcibly()
        check(process.waitFor(10, TimeUnit.SECONDS))
    }
    val leftover = Files.createTempFile(directory, "portal-$LOOPBACK_RUN-", ".tmp")
    sweep(directory, AT.plusSeconds(REQUEST_TTL_SECONDS))
    val surviving = StrictJson.objectValue(Files.readAllBytes(snapshot)).obj("requests")
    // Pending key expires at REQUEST_TTL_SECONDS (300s), while committed result survives until RESULT_TTL_SECONDS (900s)
    check(surviving.keys == setOf(liveId, expiredResultId) && expiredKeyId !in surviving)
    check(surviving.obj(liveId).obj("artifact").text("key").isNotEmpty())
    check(Files.readString(snapshot).contains("SYN-0001") && Files.notExists(leftover))

    withFixtureJvm(directory, AT.plusSeconds(REQUEST_TTL_SECONDS)) { client, _, _ ->
        val expiredKey = client.request("$PORTAL_REQUESTS/$expiredKeyId", "GET", session = expiredSession)
        check(expiredKey.statusCode() == 410 && expiredKey.json()["state"] == "EXPIRED")
        val pending = client.request("$PORTAL_REQUESTS/$liveId", "GET", session = liveSession)
        check(pending.statusCode() == 200 && pending.json()["state"] == "PENDING")
        // Result committed at AT is still pollable at AT+300s (within its 900s RESULT_TTL_SECONDS)
    }
    // At RESULT_TTL_SECONDS (900s), committed result and its claims are purged
    sweep(directory, AT.plusSeconds(RESULT_TTL_SECONDS))
    check(!Files.readString(snapshot).contains("SYN-0001"))
    sweep(directory, AT.plusSeconds(960))
    check(Files.notExists(snapshot))
}

private fun startRequest(client: VerifierBffClient, session: VerifierBffClient.Session): String {
    val reply = client.request(PORTAL_REQUESTS, "POST", PID_USE_CASE, session)
    check(reply.statusCode() == 201)
    return reply.json().text("requestId")
}

private fun fetchJar(client: VerifierBffClient, requestId: String): ByteArray {
    val reply = client.request("/oid4vp/request/$requestId", "GET")
    check(reply.statusCode() == 200)
    return reply.body()
}

private fun checkSessionLimit(client: VerifierBffClient) {
    val refused = client.request(PORTAL_SESSION, "POST", forwardedAddress = CLIENT_SOURCE)
    check(refused.statusCode() == 429 && refused.json()["error"] == "SESSION_LIMIT_REACHED")
}

private fun snapshotPath(directory: Path) = directory.resolve("portal-$LOOPBACK_RUN.json")

private fun withRunDirectory(test: (Path) -> Unit) {
    val directory = Files.createTempDirectory("bgow-verifier-jvm-")
    try {
        test(directory)
    } finally {
        Files.list(directory).use { entries -> entries.forEach { Files.delete(it) } }
        Files.delete(directory)
    }
}

private fun fixtureProcess(mode: String, directory: Path, now: Instant) = ProcessBuilder(
    Path.of(System.getProperty("java.home"), "bin", "java").toString(), "-XX:ActiveProcessorCount=2",
    "-cp", System.getProperty("java.class.path"), "bg.openwallet.verifier.PortalLoopbackTestKt",
    mode, directory.toString(), now.toString(),
).redirectError(ProcessBuilder.Redirect.INHERIT).start()

private fun sweep(directory: Path, now: Instant) {
    val process = fixtureProcess("--sweep-once", directory, now)
    try {
        check(process.waitFor(10, TimeUnit.SECONDS) && process.exitValue() == 0) { "Verifier state sweep failed" }
    } finally {
        if (process.isAlive) process.destroyForcibly()
    }
}

private fun withFixtureJvm(
    directory: Path,
    now: Instant = AT,
    test: (VerifierBffClient, (String) -> Unit, Process) -> Unit,
): Long {
    val process = fixtureProcess("--restart-fixture", directory, now)
    val reader = process.inputReader()
    val writer = process.outputWriter()
    fun line(prefix: String): String {
        val reply = FutureTask(Callable { reader.readLine() })
        Thread.startVirtualThread(reply)
        val text = checkNotNull(reply.get(15, TimeUnit.SECONDS)) { "Verifier fixture closed its output" }
        check(text.startsWith(prefix)) { "Unexpected verifier fixture reply" }
        return text.removePrefix(prefix)
    }
    try {
        VerifierBffClient(line("PORTAL_FIXTURE ").toInt()).use { client ->
            test(client, { id ->
                val command = "result $id valid"
                writer.write("$command\n")
                writer.flush()
                check(line("PORTAL_FIXTURE_OK ") == command)
            }, process)
        }
        if (process.isAlive) {
            writer.close()
            check(process.waitFor(10, TimeUnit.SECONDS) && process.exitValue() == 0) { "Verifier fixture failed to stop" }
        }
        return process.pid()
    } finally {
        if (process.isAlive) {
            process.destroyForcibly()
            check(process.waitFor(10, TimeUnit.SECONDS)) { "Verifier fixture process survived cleanup" }
        }
        reader.close()
    }
}
