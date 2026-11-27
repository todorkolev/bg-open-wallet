package bg.openwallet.walletprovider

import java.io.File
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPairGenerator
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.sql.DriverManager
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset
import java.util.concurrent.TimeUnit
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors

private class PostgresClock(private var value: Instant = Instant.parse("2026-08-24T12:00:00Z")) : Clock() {
    override fun instant(): Instant = value
    override fun getZone(): ZoneId = ZoneOffset.UTC
    override fun withZone(zone: ZoneId): Clock = this
    fun advance(duration: Duration) { value = value.plus(duration) }
}

private data class PostgresFixture(
    val database: EmbeddedPostgres,
    val clock: PostgresClock,
    val lifecycleStore: JdbcLifecycleStore,
    val repository: JdbcWalletRepository,
    val unit: UnitRecord,
    val token: String,
)

private data class ChildOutcome(val exit: Int, val output: String)

fun walletProviderPostgresTest(args: Array<String>) {
    if (args.firstOrNull() == "issue") {
        issuanceProcessProbe(args.drop(1))
        return
    }
    check(args.isEmpty()) { "unexpected PostgreSQL test arguments" }
    val scratch = Path.of(requireNotNull(System.getProperty("bgow.wallet-provider.postgres-scratch")))
    EmbeddedPostgres.withStarted(scratch) { database ->
        migrate(database)
        testFullRecoveryEnrollmentPersistsAndSeparatesKeys(database)
        reset(database)
        testFullUnitQuotaTransactions(database)
        reset(database)
        testActivationAndIssuanceAtomicity(database)
        reset(database)
        testCrossProcessFormatClaim(database, scratch.resolve("children"))
    }
}

private fun testFullUnitQuotaTransactions(database: EmbeddedPostgres) {
    val clock = PostgresClock()
    val lifecycle = JdbcLifecycleStore(database.jdbcUrl, database.user, database.password)
    fun repository(hook: () -> Unit = {}) = JdbcWalletRepository(
        database.jdbcUrl, database.user, database.password, activationCommitHook = hook, lifecycleStore = lifecycle,
        fullSelfCareEnabled = true,
    )
    val writer = repository()
    val verifier = repository()
    val entropy = SecureValues()
    val now = clock.instant()
    val credential = WebAuthnCredential(entropy.id128(), p256Jwk(), 1)
    fun start(): Bootstrap = Bootstrap(
        entropy.id128(), "binding", entropy.id128(), entropy.id128(),
        entropy.challenge256(), entropy.challenge256(), now, now.plusSeconds(300),
    ).also { check(writer.insertBootstrap(it)) }
    fun unit(bootstrap: Bootstrap, account: String = bootstrap.accountHandle): UnitRecord {
        val key = DeviceKey("device-key", p256Jwk())
        return UnitRecord(
            account, bootstrap.unitHandle, UnitState.OPERATIONAL, credential, mapOf(key.handle to key),
            entropy.id128(), entropy.sessionToken(), now, now.plusSeconds(900),
        )
    }
    val initial = start()
    val first = unit(initial)
    check(writer.commitActivation(initial.attemptId, "first", first, FULL_MAX_ACTIVE_UNITS).newlyCommitted)
    val candidates = List(2) {
        val bootstrap = start()
        check(writer.linkAdditionalBootstrap(bootstrap.attemptId, first.accountHandle, now))
        check(!writer.linkAdditionalBootstrap(bootstrap.attemptId, entropy.id128(), now))
        bootstrap to unit(bootstrap, first.accountHandle)
    }
    val (attempt, additional) = candidates.first()
    val failure = runCatching {
        repository { error("before commit") }.commitActivation(attempt.attemptId, "activation", additional, FULL_MAX_ACTIVE_UNITS)
    }
    check(failure.exceptionOrNull()?.message == "before commit")
    check(verifier.findUnit(additional.unitHandle) == null && lifecycle.load().units[additional.unitHandle] == null)
    check(verifier.findBootstrap(attempt.attemptId)?.disposition == BootstrapDisposition.OPEN)
    val cancelled = start()
    check(writer.linkAdditionalBootstrap(cancelled.attemptId, first.accountHandle, now))
    writer.updateBootstrapDisposition(cancelled.attemptId, BootstrapDisposition.CANCELLED)
    check(runCatching {
        writer.commitActivation(cancelled.attemptId, "cancelled", unit(cancelled, first.accountHandle), FULL_MAX_ACTIVE_UNITS)
    }.exceptionOrNull().let { it is WalletProviderException && it.code == "WUA_REPLAY" })
    check(verifier.findUnit(cancelled.unitHandle) == null)

    val gate = CountDownLatch(1)
    val outcomes = Executors.newFixedThreadPool(2).use { executor ->
        val futures = candidates.zip(listOf(writer, verifier)).map { (candidate, repository) ->
            executor.submit<Result<ActivationCommitResult>> {
                check(gate.await(5, TimeUnit.SECONDS))
                val (bootstrap, unit) = candidate
                runCatching { repository.commitActivation(bootstrap.attemptId, "activation", unit, FULL_MAX_ACTIVE_UNITS) }
            }
        }
        gate.countDown()
        futures.map { it.get(10, TimeUnit.SECONDS) }
    }
    val winner = outcomes.single { it.isSuccess }.getOrThrow().unit
    check(outcomes.single { it.isFailure }.exceptionOrNull().let {
        it is WalletProviderException && it.code == "MAX_ACTIVE_UNITS_EXCEEDED"
    })
    val winnerBootstrap = candidates.single { it.second == winner }.first
    check(!verifier.commitActivation(winnerBootstrap.attemptId, "activation", winner, FULL_MAX_ACTIVE_UNITS).newlyCommitted)
    check(lifecycle.load().units.keys == setOf(first.unitHandle, winner.unitHandle))

    val denied = candidates.single { it.second != winner }
    check(runCatching { verifier.commitActivation(denied.first.attemptId, "activation", denied.second) }.exceptionOrNull().let {
        it is WalletProviderException && it.code == "ADDITIONAL_UNIT_PROFILE_DISABLED"
    })
    println("PASS postgres-multi-unit-concurrent-quota-rollback-cancellation-idempotency")

    repeat(5) { writer.reserveVerifierProvisioning("run", first.unitHandle, now) }
    check(runCatching { verifier.reserveVerifierProvisioning("run", first.unitHandle, now) }.exceptionOrNull().let {
        it is WalletProviderException && it.code == "W2W_VERIFIER_RATE_LIMIT_EXCEEDED"
    })
    verifier.reserveVerifierProvisioning("run", winner.unitHandle, now)
    verifier.reserveVerifierProvisioning("run", first.unitHandle, now.plus(Duration.ofHours(1)))
    writer.bindVerifierFixture("run", "fixture", setOf("reader-key"))
    verifier.bindVerifierFixture("run", "fixture", setOf("reader-key"))
    for ((run, fixture) in listOf("run" to "changed-fixture", "new-run" to "new-fixture")) {
        check(runCatching { verifier.bindVerifierFixture(run, fixture, setOf("reader-key")) }.exceptionOrNull().let {
            it is WalletProviderException && it.code == "W2W_VERIFIER_FIXTURE_CONFLICT"
        })
    }
    verifier.bindVerifierFixture("new-run", "new-fixture", setOf("fresh-key"))
    println("PASS postgres-verifier-provisioning-quota-persists-across-repositories")
}

private fun testFullRecoveryEnrollmentPersistsAndSeparatesKeys(database: EmbeddedPostgres) {
    fun repository() = JdbcWalletRepository(
        database.jdbcUrl, database.user, database.password, fullSelfCareEnabled = true,
    )
    val first = repository()
    val second = repository()
    check(first.ping())
    val clock = PostgresClock()
    fun bootstrap(): Bootstrap = Bootstrap(
        SecureValues().id128(), "binding", SecureValues().id128(), SecureValues().id128(),
        SecureValues().challenge256(), SecureValues().challenge256(), clock.instant(), clock.instant().plusSeconds(300),
    ).also { check(first.insertBootstrap(it)) }
    val enrollment = bootstrap()
    val credential = WebAuthnCredential(SecureValues().id128(), p256Jwk(), 1)
    check(first.saveRecoveryEnrollment(enrollment.attemptId, credential, clock.instant()))
    check(second.findRecoveryEnrollment(enrollment.attemptId) == credential)
    check(!second.saveRecoveryEnrollment(enrollment.attemptId, credential, clock.instant()))
    check(!second.saveRecoveryEnrollment(bootstrap().attemptId, credential.copy(credentialId = SecureValues().id128()), clock.instant()))
    check(first.findUnit(enrollment.unitHandle) == null)

    val activation = bootstrap()
    val device = UnitRecord(
        activation.accountHandle, activation.unitHandle, UnitState.OPERATIONAL,
        WebAuthnCredential(SecureValues().id128(), p256Jwk(), 0),
        mapOf("device-key" to DeviceKey("device-key", credential.publicKey)),
        SecureValues().id128(), SecureValues().sessionToken(), clock.instant(), clock.instant().plusSeconds(900),
    )
    val conflict = runCatching { second.commitActivation(activation.attemptId, "digest", device) }.exceptionOrNull()
    check(conflict is WalletProviderException && conflict.code == "WUA_INDEPENDENT_RECOVERY_REQUIRED")
    check(first.findUnit(activation.unitHandle) == null)
    val deviceKey = p256Jwk()
    val independent = device.copy(deviceKeys = mapOf("device-key" to DeviceKey("device-key", deviceKey)))
    check(first.commitActivation(activation.attemptId, "digest", independent).newlyCommitted)
    val reused = WebAuthnCredential(SecureValues().id128(), deviceKey, 0)
    check(!second.saveRecoveryEnrollment(bootstrap().attemptId, reused, clock.instant()))
    val cancelled = bootstrap()
    first.updateBootstrapDisposition(cancelled.attemptId, BootstrapDisposition.CANCELLED)
    check(!second.saveRecoveryEnrollment(cancelled.attemptId, WebAuthnCredential(SecureValues().id128(), p256Jwk(), 0), clock.instant()))
    println("PASS postgres-full-recovery-enrollment-persistence-and-key-separation")
}

private fun testActivationAndIssuanceAtomicity(database: EmbeddedPostgres) {
    val clock = PostgresClock()
    val lifecycleStore = JdbcLifecycleStore(database.jdbcUrl, database.user, database.password)
    val failedRepository = JdbcWalletRepository(
        database.jdbcUrl,
        database.user,
        database.password,
        activationCommitHook = { error("activation failure injection") },
        lifecycleStore = lifecycleStore,
    )
    val bootstrap = bootstrap(clock)
    check(failedRepository.insertBootstrap(bootstrap))
    val token = SecureValues().sessionToken()
    val unit = unit(bootstrap, token, clock)
    check(runCatching { failedRepository.commitActivation(bootstrap.attemptId, "a".repeat(64), unit) }.isFailure)
    check(count(database, "wp_unit") == 0L)
    check(failedRepository.findBootstrap(bootstrap.attemptId)?.disposition == BootstrapDisposition.OPEN)
    check(lifecycleStore.load().units.isEmpty())

    val repository = JdbcWalletRepository(
        database.jdbcUrl, database.user, database.password, lifecycleStore = lifecycleStore,
    )
    check(repository.commitActivation(bootstrap.attemptId, "a".repeat(64), unit).newlyCommitted)
    check(lifecycleStore.load().units.keys == setOf(unit.unitHandle))
    println("PROOF postgres-activation transaction=rollback-all retry=committed lifecycle=same-commit")

    val nonce = nonce(unit, clock, "atomic-nonce")
    check(repository.saveNonce(nonce))
    val target = p256Jwk()
    val command = issueCommand(token, SecureValues().id128(), nonce, target)
    val failedIssuanceRepository = JdbcWalletRepository(
        database.jdbcUrl,
        database.user,
        database.password,
        issuanceCommitHook = { error("issuance failure injection") },
        lifecycleStore = lifecycleStore,
    )
    val failedKeys = TestKeyOperations()
    val failedService = service(failedIssuanceRepository, lifecycleStore, failedKeys, clock)
    check(runCatching { failedService.issue(command) }.isFailure)
    check(failedKeys.signingInputs.count { it.first == TestSigningMaterial.kaSigner.logicalKeyId } == 1)
    check(count(database, "wp_issuance_process") == 0L)
    check(count(database, "wp_issuance_leg") == 0L)
    check(count(database, "wp_target_key") == 0L)
    check(count(database, "wp_status_index") == 0L)
    check(repository.findNonce(nonce.receiptId)?.consumed == false)
    check(lifecycleStore.load().statusSources[unit.unitHandle].isNullOrEmpty())

    val keys = TestKeyOperations()
    val issuingService = service(repository, lifecycleStore, keys, clock)
    val committed = issuingService.issue(command)
    check(count(database, "wp_issuance_leg", "state='COMMITTED' AND ka_jwt IS NOT NULL AND ka_digest IS NOT NULL") == 1L)
    check(lifecycleStore.load().statusSources.getValue(unit.unitHandle).size == 2)
    val signingCalls = keys.signingInputs.size
    clock.advance(Duration.ofMinutes(5))
    val recovered = issuingService.issue(command)
    check(recovered == committed && keys.signingInputs.size == signingCalls)
    println("PROOF postgres-issuance transaction=rollback-all ka=persisted lifecycle=same-commit exact-retry=byte-identical")

    val otherNonce = nonce(unit, clock, "other-cleanup-issuance")
    check(repository.saveNonce(otherNonce))
    val otherCommand = issueCommand(token, SecureValues().id128(), otherNonce, p256Jwk())
    val otherCommitted = issuingService.issue(otherCommand)
    fun cleanupCommand(
        issuanceId: String = committed.processId,
        wiaDigest: String = committed.wia.digest,
        kaDigest: String = committed.ka.digest,
        runId: String = "AAAAAAAAAAAAAAAAAAAAAA",
        commandDigest: String? = null,
    ): CleanupCommand {
        val binding = Json.objectOf(
            "issuance_id" to Json.quote(issuanceId),
            "ka_sha256" to Json.quote(kaDigest),
            "run_id" to Json.quote(runId),
            "wia_sha256" to Json.quote(wiaDigest),
        )
        return CleanupCommand(
            commandDigest ?: Encoding.sha256Hex(binding.toByteArray(StandardCharsets.UTF_8)),
            runId,
            issuanceId,
            wiaDigest,
            kaDigest,
        )
    }
    fun cleanupRefused(candidate: CleanupCommand) {
        val failure = runCatching { issuingService.cleanup(candidate) }.exceptionOrNull()
        check(failure is WalletProviderException && failure.code == "WUA_BINDING_FAILED") {
            "cleanup was not refused with WUA_BINDING_FAILED: $failure"
        }
    }
    cleanupRefused(cleanupCommand(commandDigest = "0".repeat(64)))
    cleanupRefused(cleanupCommand(runId = "AQEBAQEBAQEBAQEBAQEBAQ"))
    cleanupRefused(cleanupCommand(issuanceId = otherCommitted.processId))
    cleanupRefused(cleanupCommand(wiaDigest = otherCommitted.wia.digest))
    cleanupRefused(cleanupCommand(kaDigest = otherCommitted.ka.digest))
    check(count(database, "wp_cleanup") == 0L)
    check(count(database, "wp_issuance_leg", "invalidated") == 0L)
    check(count(database, "wp_lifecycle_outbox", "row_kind='WIA_KA_CLEANUP'") == 0L)

    val cleanup = cleanupCommand()
    val firstCleanup = issuingService.cleanup(cleanup)
    val replayCleanup = issuingService.cleanup(cleanup)
    check(firstCleanup.newlyCommitted && !replayCleanup.newlyCommitted)
    check(firstCleanup.compactReceipt == replayCleanup.compactReceipt)
    val header = jwtPartForPostgres(firstCleanup.compactReceipt, 0)
    val payload = jwtPartForPostgres(firstCleanup.compactReceipt, 1)
    check(header.fields.keys == setOf("alg", "typ"))
    check(header.string("typ") == "application/vnd.bg-open-wallet.wallet-cleanup-receipt.v1+jwt")
    check(payload.fields.keys == setOf(
        "command_sha256", "committed", "exp", "iat", "issuance_id", "ka_sha256", "profile_id", "run_id", "wia_sha256",
    ))
    check(payload.string("command_sha256") == cleanup.commandDigest)
    check(payload.string("issuance_id") == cleanup.issuanceId)
    check(payload.string("ka_sha256") == cleanup.kaDigest)
    check(payload.string("run_id") == cleanup.runId)
    check(payload.string("wia_sha256") == cleanup.wiaDigest)
    check(count(database, "wp_issuance_leg", "invalidated") == 1L)
    check(count(database, "wp_lifecycle_outbox", "row_kind='WIA_KA_CLEANUP'") == 2L)
    check(issuingService.issue(otherCommand) == otherCommitted)
    println("PROOF cleanup-protocol receipt=compact-low-s-es256 invalidations=wia-and-every-ka replay=byte-identical issuance-bound=true every-command-field=negative-probed")
}

private fun testCrossProcessFormatClaim(database: EmbeddedPostgres, scratch: Path) {
    Files.createDirectories(scratch)
    val fixture = seedFixture(database)
    val processId = SecureValues().id128()
    val targetA = p256Jwk()
    val targetB = p256Jwk()
    val nonceA = nonce(fixture.unit, fixture.clock, "concurrent-a")
    val nonceB = nonce(fixture.unit, fixture.clock, "concurrent-b")
    check(fixture.repository.saveNonce(nonceA) && fixture.repository.saveNonce(nonceB))
    val children = listOf(nonceA to targetA, nonceB to targetB).mapIndexed { index, (nonce, target) ->
        val log = scratch.resolve("issuer-$index.log")
        val process = ProcessBuilder(
            Path.of(System.getProperty("java.home"), "bin", "java").toString(),
            "-cp", System.getProperty("java.class.path"),
            "bg.openwallet.walletprovider.WalletProviderPostgresTestKt",
            "issue", database.jdbcUrl, database.user, database.password, fixture.token, processId,
            nonce.nonce, target.x, target.y, index.toString(),
        ).redirectErrorStream(true).redirectOutput(log.toFile()).start()
        process to log
    }
    val outcomes = children.map { (process, log) ->
        check(process.waitFor(60, TimeUnit.SECONDS)) { "cross-process issuer did not terminate" }
        ChildOutcome(process.exitValue(), Files.readString(log))
    }
    outcomes.forEach { print(it.output) }
    check(outcomes.all { it.exit == 0 })
    check(outcomes.count { "ISSUE_SUCCESS" in it.output } == 1)
    check(outcomes.count { "ISSUE_REFUSED code=WUA_ATTESTATION_REPLAY" in it.output } == 1)
    check(outcomes.sumOf { output -> Regex("ka_calls=(\\d+)").find(output.output)!!.groupValues[1].toInt() } == 1)
    check(count(database, "wp_issuance_leg", "issuance_kind='PID_MDOC' AND state='COMMITTED'") == 1L)
    check(count(database, "wp_target_key") == 1L)
    println("PROOF cross-process-format-claim replicas=2 valid-nonces=2 committed-ka=1 database-unique-before-sign=true")
}

private fun issuanceProcessProbe(args: List<String>) {
    check(args.size == 9)
    val jdbc = args[0]
    val user = args[1]
    val password = args[2]
    val token = args[3]
    val processId = args[4]
    val nonceValue = args[5]
    val x = args[6]
    val y = args[7]
    val role = args[8]
    val clock = PostgresClock()
    val lifecycleStore = JdbcLifecycleStore(jdbc, user, password)
    val repository = JdbcWalletRepository(jdbc, user, password, lifecycleStore = lifecycleStore)
    val keys = TestKeyOperations()
    val service = service(repository, lifecycleStore, keys, clock, role.toInt() * 10)
    val nonce = repository.findNonceByValue("https://pid.bg-open-wallet.test", nonceValue)
        ?: error("seeded nonce missing")
    val command = issueCommand(token, processId, nonce, P256PublicJwk(x, y))
    try {
        service.issue(command)
        println("ISSUE_SUCCESS role=$role calls=${keys.signingInputs.size} ka_calls=${keys.signingInputs.count { it.first == TestSigningMaterial.kaSigner.logicalKeyId }}")
    } catch (error: WalletProviderException) {
        println("ISSUE_REFUSED code=${error.code} role=$role calls=${keys.signingInputs.size} ka_calls=${keys.signingInputs.count { it.first == TestSigningMaterial.kaSigner.logicalKeyId }}")
    }
}

private fun seedFixture(database: EmbeddedPostgres): PostgresFixture {
    val clock = PostgresClock()
    val lifecycleStore = JdbcLifecycleStore(database.jdbcUrl, database.user, database.password)
    val repository = JdbcWalletRepository(database.jdbcUrl, database.user, database.password, lifecycleStore = lifecycleStore)
    val bootstrap = bootstrap(clock)
    check(repository.insertBootstrap(bootstrap))
    val token = SecureValues().sessionToken()
    val unit = unit(bootstrap, token, clock)
    check(repository.commitActivation(bootstrap.attemptId, "b".repeat(64), unit).newlyCommitted)
    return PostgresFixture(database, clock, lifecycleStore, repository, unit, token)
}

private fun service(
    repository: WalletRepository,
    lifecycleStore: LifecycleStore,
    keys: KeyOperations,
    clock: Clock,
    statusOffset: Int = 0,
): WalletProviderService {
    val adapter = KeyPairGenerator.getInstance("EC").run {
        initialize(ECGenParameterSpec("secp256r1")); generateKeyPair()
    }
    var status = 100 + statusOffset
    return WalletProviderService(
        repository,
        WebAuthnVerifier(clock),
        DeviceEvidenceVerifier(adapter.public),
        keys,
        testWalletProviderConfig(clock),
        clock,
        statusCandidate = { status++ },
        lifecycle = WalletLifecycleService(clock, lifecycleStore, LifecycleReceiptAuthenticator(ByteArray(32) { 7 })),
    )
}

private fun bootstrap(clock: Clock) = Bootstrap(
    SecureValues().id128(), "binding-digest", SecureValues().id128(), SecureValues().id128(),
    SecureValues().challenge256(), SecureValues().challenge256(), clock.instant(), clock.instant().plusSeconds(300),
)

private fun unit(bootstrap: Bootstrap, token: String, clock: Clock): UnitRecord {
    val recovery = p256Jwk()
    val pop = p256Jwk()
    return UnitRecord(
        bootstrap.accountHandle,
        bootstrap.unitHandle,
        UnitState.OPERATIONAL,
        WebAuthnCredential(SecureValues().id128(), recovery, 0),
        mapOf(WalletProviderService.WIA_POP_HANDLE to DeviceKey(WalletProviderService.WIA_POP_HANDLE, pop)),
        SecureValues().id128(),
        Encoding.sha256Hex(token.toByteArray(StandardCharsets.US_ASCII)),
        clock.instant(),
        clock.instant().plus(Duration.ofDays(1)),
    )
}

private fun nonce(unit: UnitRecord, clock: Clock, label: String) = IssuerNonce(
    SecureValues().id128(), unit.accountHandle, unit.unitHandle, unit.sessionHandle, IssuanceKind.PID_MDOC,
    "https://pid.bg-open-wallet.test", Encoding.base64Url(Encoding.sha256(label.toByteArray(StandardCharsets.UTF_8))),
    clock.instant(), clock.instant().plus(Duration.ofMinutes(5)), clock.instant().plus(Duration.ofHours(1)),
)

private fun issueCommand(token: String, processId: String, nonce: IssuerNonce, target: P256PublicJwk): IssueCommand {
    val inner = Json.objectOf(
        "c_nonce" to Json.quote(nonce.nonce),
        "credential_format" to Json.quote(nonce.issuanceKind.name),
        "issuance_process_id" to Json.quote(processId),
        "ordered_target_public_keys" to "[${target.canonicalJson()}]",
        "profile_id" to Json.quote("onboarding-synthetic-v1"),
        "target_issuer" to Json.quote(nonce.issuer),
    )
    return IssueCommand(token, processId, nonce.issuanceKind, nonce.issuer, nonce.nonce, listOf(target), Encoding.sha256Hex(inner.toByteArray()))
}

private fun p256Jwk(): P256PublicJwk = KeyPairGenerator.getInstance("EC").run {
    initialize(ECGenParameterSpec("secp256r1")); generateKeyPair().public.toPostgresJwk()
}

private fun java.security.PublicKey.toPostgresJwk(): P256PublicJwk {
    val key = this as ECPublicKey
    return P256PublicJwk(
        Encoding.base64Url(postgresCoordinate(key.w.affineX.toByteArray())),
        Encoding.base64Url(postgresCoordinate(key.w.affineY.toByteArray())),
    )
}

private fun postgresCoordinate(value: ByteArray): ByteArray {
    val trimmed = value.dropWhile { it == 0.toByte() }.toByteArray()
    check(trimmed.size <= 32)
    return ByteArray(32).also { trimmed.copyInto(it, 32 - trimmed.size) }
}

private fun migrate(database: EmbeddedPostgres) {
    DriverManager.getConnection(database.jdbcUrl, database.user, database.password).use { connection ->
        Files.list(Path.of("src/main/resources/db/migration")).use { paths ->
            paths.sorted().forEach { path ->
                connection.createStatement().use { it.execute(Files.readString(path)) }
            }
        }
    }
}

private fun reset(database: EmbeddedPostgres) {
    DriverManager.getConnection(database.jdbcUrl, database.user, database.password).use { connection ->
        connection.createStatement().use {
            it.execute("TRUNCATE wp_w2w_provision_attempt,wp_w2w_reader_key,wp_w2w_fixture,wp_recovery_enrollment,wp_cleanup,wp_target_key,wp_issuance_leg,wp_issuance_process,wp_status_index,wp_issuer_nonce,wp_lifecycle_outbox,wp_unit,wp_bootstrap")
            it.execute("UPDATE wp_lifecycle_state SET payload=NULL WHERE singleton_id=1")
        }
    }
}

private fun count(database: EmbeddedPostgres, table: String, where: String? = null): Long =
    DriverManager.getConnection(database.jdbcUrl, database.user, database.password).use { connection ->
        val sql = "SELECT count(*) FROM $table" + (where?.let { " WHERE $it" } ?: "")
        connection.createStatement().use { statement -> statement.executeQuery(sql).use { it.next(); it.getLong(1) } }
    }

private fun jwtPartForPostgres(compact: String, index: Int): JsonValue.Object =
    Json.parse(Encoding.decodeBase64Url(compact.split('.')[index]).toString(StandardCharsets.UTF_8)) as JsonValue.Object

fun main(args: Array<String>) = walletProviderPostgresTest(args)
