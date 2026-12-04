package bg.openwallet.demostack

import bg.openwallet.pidprovider.PidConfiguration
import bg.openwallet.pidprovider.pidSagaEncryptionMigration
import bg.openwallet.pidprovider.pidStatusUri
import bg.openwallet.pidprovider.statusListType
import bg.openwallet.statusservice.PidStatusLists
import bg.openwallet.verifier.watchPortalStateExpiry
import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.erdtman.jcs.JsonCanonicalizer
import org.flywaydb.core.Flyway
import tools.jackson.databind.ObjectMapper
import java.math.BigInteger
import java.net.InetSocketAddress
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.sql.DriverManager
import java.time.Clock
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.Base64
import java.util.Date
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext

internal val clock: Clock = Clock.systemUTC()
internal val now: Instant = clock.instant().truncatedTo(ChronoUnit.SECONDS)
internal val teardown: Instant = now.plusSeconds(2 * 86_400L)
internal val run: String get() = env("BGOW_RUN_ID")
internal val json = ObjectMapper()
internal val material: Path = Path.of("/run/material")

internal const val DEMO_RUN_HORIZON_FILE = "run-horizon.json"
private const val DEFAULT_DEMO_RUN_DURATION_SECONDS = 2 * 86_400L
private const val DEFAULT_DEMO_RUN_START_LEAD_SECONDS = 60L

internal data class DemoRunHorizon(
    val runId: String,
    val runStart: Instant,
    val plannedTeardown: Instant,
)

internal fun ensureDemoRunHorizon(
    materialDir: Path,
    runId: String,
    runtimeClock: Clock = clock,
    leadSeconds: Long = System.getenv("BGOW_DEMO_RUN_START_LEAD_SECONDS")
        ?.trim()?.toLongOrNull() ?: DEFAULT_DEMO_RUN_START_LEAD_SECONDS,
): DemoRunHorizon {
    val path = materialDir.resolve(DEMO_RUN_HORIZON_FILE)
    if (Files.isRegularFile(path)) {
        return readDemoRunHorizon(path, runId)
    }
    require(leadSeconds >= 0L) { "BGOW_DEMO_RUN_START_LEAD_SECONDS must be non-negative" }
    val start = runtimeClock.instant().truncatedTo(ChronoUnit.SECONDS).plusSeconds(leadSeconds)
    val end = start.plusSeconds(DEFAULT_DEMO_RUN_DURATION_SECONDS)
    replaceProjection(
        path,
        json.writeValueAsString(mapOf(
            "run_id" to runId,
            "run_start" to start.toString(),
            "planned_teardown" to end.toString(),
        )),
        durable = true,
    )
    return DemoRunHorizon(runId, start, end)
}

internal fun loadDemoRunHorizon(
    materialDir: Path = material,
    runId: String = run,
    environment: Map<String, String> = System.getenv(),
): DemoRunHorizon? {
    val path = materialDir.resolve(DEMO_RUN_HORIZON_FILE)
    if (Files.isRegularFile(path)) {
        return readDemoRunHorizon(path, runId)
    }
    val startRaw = environment["BGOW_RUN_START"]?.takeIf(String::isNotBlank)
    val teardownRaw = environment["BGOW_PLANNED_TEARDOWN"]?.takeIf(String::isNotBlank)
    if (startRaw != null && teardownRaw != null) {
        val start = Instant.parse(startRaw).truncatedTo(ChronoUnit.SECONDS)
        val end = Instant.parse(teardownRaw).truncatedTo(ChronoUnit.SECONDS)
        require(start.isBefore(end)) { "BGOW_RUN_START must precede BGOW_PLANNED_TEARDOWN" }
        return DemoRunHorizon(runId, start, end)
    }
    return null
}

private fun readDemoRunHorizon(path: Path, expectedRunId: String): DemoRunHorizon {
    val doc = json.readTree(Files.readAllBytes(path))
    require(doc.field("run_id") == expectedRunId) { "run-horizon.json belongs to a different run" }
    val start = doc.instant("run_start").truncatedTo(ChronoUnit.SECONDS)
    val end = doc.instant("planned_teardown").truncatedTo(ChronoUnit.SECONDS)
    require(start.isBefore(end)) { "run-horizon.json run_start must precede planned_teardown" }
    return DemoRunHorizon(expectedRunId, start, end)
}

internal const val SIGNED_CHAIN_OBJECT_MEDIA_TYPE = "application/vnd.bg-open-wallet.signed-chain-object.v1+jws"
internal const val SIGNED_CHAIN_PAGE_MEDIA_TYPE = "application/vnd.bg-open-wallet.signed-chain.v1+jcs"
private const val CHAIN_PAGE_MAX_OBJECTS = 120
private const val CHAIN_PAGE_MAX_BYTES = 33_554_432
private val chainPageRegex = Regex("^/chain-page/([0-9]+)/through/([0-9]+)\\.json$")
private val successorsPageRegex = Regex("^/successors-after/([0-9]+)/through/([0-9]+)\\.json$")

internal data class SignedChainHttpResponse(
    val status: Int,
    val contentType: String,
    val cacheControl: String,
    val body: ByteArray,
)

internal fun resolveSignedChainRequest(
    artifactId: String,
    profileId: String,
    runId: String,
    prefix: String,
    reqPath: String,
    chain: List<String>,
): SignedChainHttpResponse {
    if (chain.isEmpty() || !reqPath.startsWith(prefix)) {
        return SignedChainHttpResponse(404, "application/json", "no-store", """{"reason":"NOT_FOUND"}""".toByteArray(Charsets.UTF_8))
    }
    val suffix = reqPath.removePrefix(prefix)
    return when {
        suffix == "/current.jws" -> SignedChainHttpResponse(
            200, SIGNED_CHAIN_OBJECT_MEDIA_TYPE, "no-cache,must-revalidate",
            chain.last().toByteArray(Charsets.US_ASCII),
        )
        suffix == "/genesis.jws" -> SignedChainHttpResponse(
            200, SIGNED_CHAIN_OBJECT_MEDIA_TYPE, "no-cache,must-revalidate",
            chain.first().toByteArray(Charsets.US_ASCII),
        )
        else -> {
            val (firstSeq, targetSeq) = parseChainRange(suffix)
                ?: return SignedChainHttpResponse(404, "application/json", "no-store", """{"reason":"NOT_FOUND"}""".toByteArray(Charsets.UTF_8))
            if (firstSeq < 0L || targetSeq < firstSeq || targetSeq >= chain.size.toLong()) {
                return SignedChainHttpResponse(404, "application/json", "no-store", """{"reason":"NOT_FOUND"}""".toByteArray(Charsets.UTF_8))
            }
            val pageBytes = encodeSignedChainPage(artifactId, profileId, runId, chain, firstSeq, targetSeq)
                ?: return SignedChainHttpResponse(500, "application/json", "no-store", """{"reason":"PAGE_LIMIT_EXCEEDED"}""".toByteArray(Charsets.UTF_8))
            SignedChainHttpResponse(200, SIGNED_CHAIN_PAGE_MEDIA_TYPE, "no-store", pageBytes)
        }
    }
}

private fun parseCanonicalNonNegativeLong(raw: String): Long? =
    raw.toLongOrNull()?.takeIf { it >= 0L && it.toString() == raw }

private fun parseChainRange(suffix: String): Pair<Long, Long>? {
    chainPageRegex.matchEntire(suffix)?.let { match ->
        val first = parseCanonicalNonNegativeLong(match.groupValues[1]) ?: return null
        val target = parseCanonicalNonNegativeLong(match.groupValues[2]) ?: return null
        return first to target
    }
    successorsPageRegex.matchEntire(suffix)?.let { match ->
        val after = parseCanonicalNonNegativeLong(match.groupValues[1]) ?: return null
        if (after == Long.MAX_VALUE) return null
        val target = parseCanonicalNonNegativeLong(match.groupValues[2]) ?: return null
        return (after + 1L) to target
    }
    return null
}

internal fun encodeSignedChainPage(
    artifactId: String,
    profileId: String,
    runId: String,
    chain: List<String>,
    firstSequence: Long,
    targetSequence: Long,
): ByteArray? {
    val targetCompact = chain[targetSequence.toInt()]
    val targetDigest = digest(targetCompact.toByteArray(Charsets.US_ASCII))
    val maxLast = minOf(targetSequence, firstSequence + CHAIN_PAGE_MAX_OBJECTS - 1L)
    val objects = mutableListOf<String>()
    var lastSeq = firstSequence
    var encoded: ByteArray? = null
    for (seq in firstSequence..maxLast) {
        objects += chain[seq.toInt()]
        val candidate = canonical(mapOf(
            "schema_version" to 1,
            "artifact_id" to artifactId,
            "profile_id" to profileId,
            "run_id" to runId,
            "first_sequence" to firstSequence,
            "last_sequence" to seq,
            "target_head_sequence" to targetSequence,
            "target_head_digest" to targetDigest,
            "has_more" to (seq < targetSequence),
            "objects" to objects,
        ))
        if (candidate.size > CHAIN_PAGE_MAX_BYTES) {
            if (objects.size == 1) return null
            objects.removeAt(objects.lastIndex)
            return canonical(mapOf(
                "schema_version" to 1,
                "artifact_id" to artifactId,
                "profile_id" to profileId,
                "run_id" to runId,
                "first_sequence" to firstSequence,
                "last_sequence" to lastSeq,
                "target_head_sequence" to targetSequence,
                "target_head_digest" to targetDigest,
                "has_more" to true,
                "objects" to objects,
            ))
        }
        lastSeq = seq
        encoded = candidate
    }
    return encoded
}

internal fun HttpExchange.serveSignedChain(
    artifactId: String,
    profileId: String,
    runId: String,
    prefix: String,
    chain: List<String>,
) = use {
    if ((requestMethod != "GET" && requestMethod != "HEAD") || requestURI.rawQuery != null) {
        val bytes = """{"reason":"METHOD_NOT_ALLOWED"}""".toByteArray(Charsets.UTF_8)
        responseHeaders.set("Content-Type", "application/json")
        responseHeaders.set("Cache-Control", "no-store")
        sendResponseHeaders(405, if (requestMethod == "HEAD") -1 else bytes.size.toLong())
        if (requestMethod != "HEAD") responseBody.write(bytes)
        return@use
    }
    val resolved = resolveSignedChainRequest(artifactId, profileId, runId, prefix, requestURI.rawPath, chain)
    responseHeaders.set("Content-Type", resolved.contentType)
    responseHeaders.set("Cache-Control", resolved.cacheControl)
    if (resolved.status == 200) {
        responseHeaders.set("ETag", "\"${digest(resolved.body)}\"")
    }
    if (requestMethod == "HEAD") {
        responseHeaders.set("Content-Length", resolved.body.size.toString())
        sendResponseHeaders(resolved.status, -1)
    } else {
        sendResponseHeaders(resolved.status, resolved.body.size.toLong())
        responseBody.write(resolved.body)
    }
}

internal fun env(key: String): String = checkNotNull(System.getenv(key)?.takeIf(String::isNotBlank)) { "Missing $key" }
internal fun b64(bytes: ByteArray) = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
internal fun b64Std(bytes: ByteArray) = Base64.getEncoder().encodeToString(bytes)
internal fun hash(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes)
internal fun hex(bytes: ByteArray) = java.util.HexFormat.of().formatHex(bytes)
internal fun digest(bytes: ByteArray) = hex(hash(bytes))
internal fun canonical(value: Any) = JsonCanonicalizer(json.writeValueAsBytes(value)).encodedUTF8
internal fun kid(label: String, key: PublicKey) = "$label.${b64(hash(key.encoded))}"
internal fun p256(): KeyPair = KeyPairGenerator.getInstance("EC").run {
    initialize(ECGenParameterSpec("secp256r1"))
    generateKeyPair()
}
internal fun publicKey(label: String): ECPublicKey = KeyFactory.getInstance("EC").generatePublic(
    X509EncodedKeySpec(Files.readAllBytes(material.resolve("$label.pub"))),
) as ECPublicKey
internal fun keyPair(label: String) = KeyPair(publicKey(label), KeyFactory.getInstance("EC").generatePrivate(
    PKCS8EncodedKeySpec(Files.readAllBytes(material.resolve("$label.key"))),
))
internal fun sign(pair: KeyPair, bytes: ByteArray, der: Boolean = false): ByteArray {
    val signature = Signature.getInstance(if (der) "SHA256withECDSA" else "SHA256withECDSAinP1363Format").run {
        initSign(pair.private)
        update(bytes)
        sign()
    }
    if (!der) {
        val s = BigInteger(1, signature.copyOfRange(32, 64))
        val order = (pair.public as ECPublicKey).params.order
        if (s > order.shiftRight(1)) coordinate(order - s).copyInto(signature, 32)
    }
    return signature
}
internal fun coordinate(value: BigInteger): ByteArray {
    val bytes = value.toByteArray()
    val unsigned = if (bytes.size == 33) bytes.copyOfRange(1, 33) else bytes
    return ByteArray(32 - unsigned.size) + unsigned
}
internal fun jws(header: Map<String, Any>, payload: Any, key: KeyPair): String {
    val input = "${b64(canonical(header))}.${b64(canonical(payload))}"
    return "$input.${b64(sign(key, input.toByteArray(Charsets.US_ASCII)))}"
}
internal fun certificate(
    subject: String, issuer: String, key: KeyPair, signer: KeyPair, serial: Long, ca: Boolean,
    validFrom: Instant = now.minusSeconds(3600), validUntil: Instant = teardown.plusSeconds(33 * 86_400L),
): X509Certificate {
    val builder = JcaX509v3CertificateBuilder(
        X500Name("CN=$issuer"), BigInteger.valueOf(serial), Date.from(validFrom),
        Date.from(validUntil), X500Name("CN=$subject"), key.public,
    ).addExtension(Extension.basicConstraints, true, if (ca) BasicConstraints(0) else BasicConstraints(false))
        .addExtension(Extension.keyUsage, true, KeyUsage(
            if (ca) KeyUsage.keyCertSign or KeyUsage.cRLSign else KeyUsage.digitalSignature,
        ))
    return JcaX509CertificateConverter().getCertificate(
        builder.build(JcaContentSignerBuilder("SHA256withECDSA").build(signer.private)),
    )
}

internal fun tls(): SSLContext {
    val store = KeyStore.getInstance("PKCS12")
    val password = charArrayOf()
    Files.newInputStream(Path.of("/run/tls/workload.p12")).use { store.load(it, password) }
    val keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
    keys.init(store, password)
    return SSLContext.getInstance("TLSv1.3").apply { init(keys.keyManagers, null, null) }
}

internal fun server(port: Int = 8080): HttpServer = HttpServer.create(InetSocketAddress(port), 32).apply {
    executor = Executors.newVirtualThreadPerTaskExecutor()
}
internal fun HttpExchange.send(body: String, status: Int = 200, type: String = "application/json") = use {
    val bytes = body.toByteArray(Charsets.UTF_8)
    responseHeaders.set("Content-Type", type)
    responseHeaders.set("Cache-Control", "no-store")
    sendResponseHeaders(status, bytes.size.toLong())
    responseBody.write(bytes)
}
internal fun HttpServer.health() = createContext("/health") { it.send("""{"status":"UP"}""") }
internal fun awaitShutdown(close: () -> Unit) {
    Runtime.getRuntime().addShutdownHook(Thread(close))
    CountDownLatch(1).await()
}

fun main(args: Array<String>) {
    when (args.first()) {
        "migrate" -> migrate()
        "verifier" -> verifier()
        "verifier-state-expiry" -> watchPortalStateExpiry(Path.of(env("BGOW_VERIFIER_PORTAL_STATE_DIR")), run)
        "catalogue" -> catalogue()
        "attest" -> attest()
        "trust" -> trust()
        "device-signing" -> deviceSigning()
        "wallet-material" -> walletMaterial(Path.of(args[1]))
        "rp-material" -> rpMaterial(Path.of(args[1]))
        "pid-material" -> pidMaterial(Path.of(args[1]), args.getOrNull(2)?.let(Path::of))
        "pid-provider" -> pidProvider()
        "pid-status" -> pidStatus()
        "pid-revoke" -> revokePid(args[1])
        "wallet" -> wallet()
        "operator-reads" -> operatorReads()
        else -> error("Unknown demo workload")
    }
}

private fun migrate() {
    val password = env("BGOW_DEMO_MIGRATION_PASSWORD")
    for (database in listOf("wallet", "abca", "pid")) {
        val jdbcUrl = "jdbc:postgresql://postgres:5432/$database"
        val location = if (database == "pid") "classpath:db/migration" else "filesystem:/migrations/$database"
        val config = Flyway.configure().dataSource(jdbcUrl, "demo_migration", password).locations(location)
        if (database == "pid") {
            config.javaMigrations(pidSagaEncryptionMigration(java.util.Base64.getDecoder().decode(env("BGOW_PID_SAGA_ENCRYPTION_KEY_BASE64"))))
        }
        config.load().migrate()
        val runtimeRole = when (database) {
            "wallet" -> "wallet_runtime"
            "pid" -> "pid_runtime"
            else -> continue
        }
        DriverManager.getConnection(jdbcUrl, "demo_migration", password).use { connection ->
            connection.autoCommit = false
            connection.createStatement().use { statement ->
                statement.executeUpdate("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO $runtimeRole")
                statement.executeUpdate("GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO $runtimeRole")
                statement.executeUpdate("REVOKE ALL ON TABLE public.flyway_schema_history FROM $runtimeRole")
                // The PID application validates the migration history at startup.
                if (database == "pid") {
                    statement.executeUpdate("GRANT SELECT ON TABLE public.flyway_schema_history TO $runtimeRole")
                    // Publication contains only the authoritative status codes.
                    // The verifier checks activation separately using the holder's receipt.
                    statement.executeUpdate("DROP VIEW IF EXISTS public.demo_pid_status_projection")
                    statement.executeUpdate("""
                        CREATE VIEW public.demo_pid_status_projection AS
                        SELECT layout.list_id, layout.decoys,
                               coalesce(slots.assigned, ARRAY[]::integer[]) AS assigned,
                               coalesce(slots.assigned_status, ARRAY[]::integer[]) AS assigned_status
                        FROM public.pid_status_list_layout layout
                        LEFT JOIN LATERAL (
                            SELECT array_agg(slot.status_index ORDER BY slot.status_index) AS assigned,
                                   array_agg(slot.status_value ORDER BY slot.status_index) AS assigned_status
                            FROM public.pid_status_publication_slot slot
                            WHERE slot.list_id = layout.list_id AND slot.status_value <> 0
                        ) slots ON true
                    """.trimIndent())
                    statement.executeUpdate("GRANT SELECT ON public.demo_pid_status_projection TO pid_status_reader")
                    statement.executeUpdate("DROP FUNCTION IF EXISTS public.demo_pid_pair_active(text, integer)")
                }
            }
            if (database == "pid") {
                val random = SecureRandom()
                connection.prepareStatement("""
                    INSERT INTO public.pid_status_list_layout(list_id, run_id, configuration, decoys)
                    VALUES (?, ?, ?, ?) ON CONFLICT (list_id) DO NOTHING
                """.trimIndent()).use { statement ->
                    // Publish the initial lists before issuance so issuing the
                    // first credential does not change the shape of the wire.
                    for (configuration in PidConfiguration.entries) {
                        val uri = pidStatusUri(run, configuration, 1)
                        statement.setString(1, uri)
                        statement.setString(2, run)
                        statement.setString(3, configuration.name)
                        statement.setBytes(4, PidStatusLists.newLayout(uri, configuration.statusListType, emptySet(), random))
                        statement.executeUpdate()
                    }
                }
            }
            connection.commit()
        }
    }
}
