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
internal val teardown: Instant = now.plusSeconds(86_400)
internal val run: String get() = env("BGOW_RUN_ID")
internal val json = ObjectMapper()
internal val material: Path = Path.of("/run/material")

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
    validFrom: Instant = now.minusSeconds(3600), validUntil: Instant = teardown.plusSeconds(32 * 86_400L),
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
        "pid-material" -> pidMaterial(Path.of(args[1]))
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
                    // Export one anonymous bulk snapshot. A reserved credential is
                    // invalid until both the credential and its activation are committed.
                    statement.executeUpdate("""
                        CREATE OR REPLACE VIEW public.demo_pid_status_projection AS
                        SELECT layout.list_id, layout.decoys,
                               coalesce(slots.assigned, ARRAY[]::integer[]) AS assigned,
                               coalesce(slots.assigned_status, ARRAY[]::integer[]) AS assigned_status,
                               coalesce(slots.activated, ARRAY[]::integer[]) AS activated
                        FROM public.pid_status_list_layout layout
                        LEFT JOIN LATERAL (
                            SELECT array_agg(slot.status_index ORDER BY slot.status_index) AS assigned,
                                   array_agg(CASE WHEN slot.status_value <> 0 THEN slot.status_value
                                                  WHEN receipt.activated THEN 0 ELSE 1 END
                                             ORDER BY slot.status_index) AS assigned_status,
                                   array_agg(slot.status_index ORDER BY slot.status_index)
                                       FILTER (WHERE receipt.activated) AS activated
                            FROM public.pid_status_publication_slot slot
                            LEFT JOIN public.pid_status_index_allocation allocation
                                ON allocation.list_id = slot.list_id AND allocation.status_index = slot.status_index
                                AND allocation.credential_committed
                            CROSS JOIN LATERAL (
                                SELECT EXISTS (
                                    SELECT 1 FROM public.pid_activation_receipt receipt
                                    WHERE receipt.issuance_id = allocation.issuance_id
                                ) AS activated
                            ) receipt
                            WHERE slot.list_id = layout.list_id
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
