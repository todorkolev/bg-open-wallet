package bg.openwallet.pidprovider

import java.io.File
import java.net.ConnectException
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPair
import java.time.Duration
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.Base64
import java.util.concurrent.TimeUnit

private const val ENTRYPOINT_CLASS = "bg.openwallet.pidprovider.MainKt"

/** The `@Bean` producers `PidProviderApplication` declares, plus the classes its scan contributes. */
private val PRODUCTION_BEANS = listOf(
    "clock", "connectionFactory", "pidStateStore", "pidIssuanceService", "teardownWorker", "jwks",
    "pidController", "pidFailureAdvice",
)

/** The one production producer that contacts the database; declared last in `PidProviderApplication`. */
private const val DATABASE_BEAN = "migrations"

/**
 * Runs the deployed PID provider entrypoint the way `:svc-pid:bootRun` runs it — a separate JVM on
 * main classes and main resources only, every input taken from the process environment — and
 * records exactly how far the production composition gets.
 *
 * The hazard this removes rather than guards is that `PidProviderApplication` could not be parsed
 * at all: Kotlin classes and `@Bean` methods are final, no `allopen`/`kotlin-spring` plugin is
 * applied, and the `@Configuration` default `proxyBeanMethods = true` requires a CGLIB subclass, so
 * every start aborted in `ConfigurationClassPostProcessor` with "may not be final" before a single
 * bean existed. `Main.kt` now declares lite mode, so there is no subclass to create. This probe
 * fails if that regresses.
 *
 * What this deliberately does **not** prove is an HTTP start. The deployed composition migrates its
 * schema against PostgreSQL while the context refreshes, and the sealed verification workload runs
 * with `--network none` and has no database engine, so the run always stops at the configured JDBC
 * URL and the HTTP port is never bound. Because `migrations` is the last producer declared,
 * reaching that point means every other production bean was already built, and a removed production
 * producer is absent from the container's own creation record and fails this test.
 */
internal fun testProductionCompositionStartup() {
    val mainClasspath = requireNotNull(System.getProperty("bgow.pid-provider.main-classpath")) {
        "bgow.pid-provider.main-classpath is required"
    }
    check(mainClasspath.split(File.pathSeparator).none { it.endsWith("/classes/test") }) {
        "production composition probe accidentally included test classes"
    }
    val scratch = Path.of(requireNotNull(System.getProperty("bgow.pid-provider.test-scratch")) {
        "bgow.pid-provider.test-scratch is required"
    })
    deleteTree(scratch)
    Files.createDirectories(scratch)
    val servicePort = ephemeralPort()
    val databasePort = ephemeralPort()
    val databaseUrl = "jdbc:postgresql://127.0.0.1:$databasePort/pid_provider"
    val childLog = scratch.resolve("main.log")
    val command = mutableListOf(
        Path.of(System.getProperty("java.home"), "bin", "java").toString(),
    )
    System.getProperty("io.netty.native.workdir")?.let { command += "-Dio.netty.native.workdir=$it" }
    command += listOf(
        "-cp", mainClasspath, ENTRYPOINT_CLASS,
        "--server.port=$servicePort",
        "--spring.main.banner-mode=off",
        // Spring's own record of which singletons the container built, in creation order.
        "--logging.level.org.springframework.beans.factory.support.DefaultListableBeanFactory=DEBUG",
    )
    val child = ProcessBuilder(command).redirectErrorStream(true).redirectOutput(childLog.toFile())
        .also { builder -> builder.environment().apply { clear(); putAll(productionEnvironment(databasePort, databaseUrl)) } }
        .start()
    val log = try {
        check(child.waitFor(180, TimeUnit.SECONDS)) { "production $ENTRYPOINT_CLASS did not terminate" }
        Files.readString(childLog)
    } finally {
        if (child.isAlive) {
            child.destroy()
            if (!child.waitFor(5, TimeUnit.SECONDS)) child.destroyForcibly().also { it.waitFor(5, TimeUnit.SECONDS) }
        }
    }
    try {
        check("Starting $ENTRYPOINT_CLASS" in log || "Starting MainKt" in log) { "the production entrypoint never ran: $log" }

        // 1. The removed hazard: bean-definition parsing must complete.
        check("may not be final" !in log && "BeanDefinitionParsingException" !in log) {
            "PidProviderApplication is no longer parseable as a configuration class: $log"
        }

        // 2. Every production producer ran. Spring logs a bean as it starts creating it and the
        //    refresh aborts on the first failure, so together with check 3 — the run stopped at the
        //    database producer, which `Main.kt` declares last — a name present here is a producer
        //    that completed, and a name absent here is a producer that never ran at all.
        val created = createdSingletons(log)
        val missing = PRODUCTION_BEANS.filterNot(created::contains)
        check(missing.isEmpty()) { "the production composition never built $missing; built=$created log=$log" }
        check(DATABASE_BEAN in created) { "the production composition never reached $DATABASE_BEAN; built=$created" }

        // 3. The run stops at the configured database, and only there.
        check(databaseUrl in log) { "the failure is not attributable to the configured database: $log" }
        check("'$DATABASE_BEAN'" in failureSection(log)) { "the failing bean is not $DATABASE_BEAN: $log" }

        // 4. Fail closed: no HTTP surface was ever served and the process exited non-zero.
        check("Started $ENTRYPOINT_CLASS" !in log && "Started MainKt" !in log) { "the context claimed a successful start: $log" }
        check(child.exitValue() != 0) { "the production entrypoint exited 0 without a database" }
        check(!portAccepts(servicePort)) { "the production HTTP port stayed bound after the failed start" }

        println(
            "PROOF production-composition-startup entrypoint=$ENTRYPOINT_CLASS process=separate-jvm " +
                "classpath=main-only-no-test-classes inputs=environment-only " +
                "bean_definition_parsing=passed production_beans_built=${PRODUCTION_BEANS.sorted()} " +
                "first_database_contact=$DATABASE_BEAN database=unreachable-127.0.0.1:$databasePort " +
                "http_server_started=false exit=${child.exitValue()} " +
                "not_proven=http-service-requires-postgresql-absent-from-the-sealed-workload",
        )
    } finally {
        deleteTree(scratch)
    }
}

/** Singleton bean names in the order the container created them, read from Spring's own log. */
private fun createdSingletons(log: String): List<String> {
    val marker = "Creating shared instance of singleton bean '"
    return log.lineSequence().filter { marker in it }
        .map { it.substringAfter(marker).substringBefore('\'') }.toList()
}

/** The part of the log from the first Spring failure report onwards. */
private fun failureSection(log: String): String {
    val index = log.indexOf("Application run failed")
    return if (index >= 0) log.substring(index) else log
}

/**
 * A complete deployed configuration for the PID provider. Every value is produced here and passed
 * only through the child process environment, so the composition parses its own inputs exactly as
 * it does in production; nothing is injected into the child.
 */
private fun productionEnvironment(databasePort: Int, databaseUrl: String): Map<String, String> {
    val now = Instant.now().truncatedTo(ChronoUnit.SECONDS)
    val signer = certificates(now)
    val walletRoot = attestationCertificates(now)
    val sdIssuer = attestationCertificates(now)
    val receipt = ecKey()
    val poaGrant = ecKey()
    val poaAccessToken = ecKey()
    val cleanupAuthority = ecKey()
    val consentAuthority = ecKey()
    val unitInvalidationAuthority = ecKey()
    return buildMap {
        put("BGOW_RUN_ID", Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(16) { (it + 3).toByte() }))
        put("BGOW_WALLET_VERSION", "1.0.0-production-composition")
        put("BGOW_PLANNED_TEARDOWN", signer.teardown.toString())
        put("BGOW_PID_R2DBC_URL", "r2dbc:postgresql://pid_provider:production-composition@127.0.0.1:$databasePort/pid_provider")
        put("BGOW_PID_JDBC_URL", databaseUrl)
        put("BGOW_PID_DATABASE_USER", "pid_provider")
        put("BGOW_PID_DATABASE_PASSWORD", "production-composition")
        put("BGOW_PID_WALLET_ROOT_PUBLIC_KEY_X509", spki(walletRoot.rootKey))
        putAll(keyMaterial("BGOW_PID_RECEIPT", receipt))
        putAll(keyMaterial("BGOW_PID_POA_GRANT", poaGrant))
        putAll(keyMaterial("BGOW_PID_POA_ACCESS_TOKEN", poaAccessToken))
        putAll(keyMaterial("BGOW_PID_SD_JWT", sdIssuer.leafKey))
        put("BGOW_PID_SD_JWT_SIGNER_KEY_VERSION", deriveKeyVersionId(CanonicalPidProfile.sdJwtSignerLogicalKeyId, sdIssuer.leafKey.public))
        put("BGOW_PID_SD_JWT_CERTIFICATE_CHAIN_DER", der(sdIssuer.leaf.encoded))
        putAll(keyMaterial("BGOW_PID_DOCUMENT_SIGNER", signer.material.keyPair))
        put("BGOW_PID_DOCUMENT_SIGNER_KEY_VERSION", signer.material.keyVersionId)
        put("BGOW_PID_DOCUMENT_SIGNER_ACTIVATED_AT", signer.activation.toString())
        put("BGOW_PID_DOCUMENT_SIGNER_CERTIFICATE_DER", der(signer.ds.encoded))
        put("BGOW_PID_IACA_CERTIFICATE_DER", der(signer.iaca.encoded))
        put("BGOW_PID_DOCUMENT_SIGNER_CRL_DER", der(signer.crl.encoded))
        put("BGOW_PID_ATTESTATION_STATUS_EXPIRES_AT", now.plusSeconds(41 * 24 * 3600L).toString())
        put("BGOW_PID_WIA_STATUS_INDEX", "7")
        put("BGOW_PID_KA_STATUS_INDEX", "11")
        put("BGOW_PID_WALLET_CLEANUP_AUTHORITY_PUBLIC_KEY_X509", spki(cleanupAuthority))
        put("BGOW_PID_POA_CONSENT_AUTHORITY_PUBLIC_KEY_X509", spki(consentAuthority))
        put("BGOW_PID_UNIT_INVALIDATION_AUTHORITY_PUBLIC_KEY_X509", spki(unitInvalidationAuthority))
    }
}

private fun keyMaterial(prefix: String, key: KeyPair): Map<String, String> = mapOf(
    "${prefix}_PUBLIC_KEY_X509" to spki(key),
    "${prefix}_PRIVATE_KEY_PKCS8" to der(key.private.encoded),
)

private fun spki(key: KeyPair): String = der(key.public.encoded)

private fun der(value: ByteArray): String = Base64.getEncoder().encodeToString(value)

private fun ephemeralPort(): Int = ServerSocket(0).use { it.localPort }

private fun portAccepts(port: Int): Boolean = try {
    Socket().use {
        it.connect(InetSocketAddress("127.0.0.1", port), Duration.ofSeconds(2).toMillis().toInt())
        true
    }
} catch (_: ConnectException) {
    false
}

private fun deleteTree(path: Path) {
    if (!Files.exists(path)) return
    Files.walk(path).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach(Files::delete) }
}
