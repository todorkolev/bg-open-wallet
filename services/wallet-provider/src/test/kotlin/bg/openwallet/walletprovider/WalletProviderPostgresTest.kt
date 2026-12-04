package bg.openwallet.walletprovider

import org.flywaydb.core.Flyway
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.ObjectOutputStream
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.sql.DriverManager
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset
import java.util.Base64
import java.util.concurrent.TimeUnit
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors

private class PostgresClock(@Volatile private var value: Instant = Instant.parse("2026-08-24T12:00:00Z")) : Clock() {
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

private val postgresDeviceAdapter = postgresKeyPair()
private val postgresPidWorkload = postgresKeyPair()

fun walletProviderPostgresTest(args: Array<String>) {
    if (args.firstOrNull() == "issue") {
        issuanceProcessProbe(args.drop(1))
        return
    }
    check(args.isEmpty()) { "unexpected PostgreSQL test arguments" }
    val scratch = Path.of(requireNotNull(System.getProperty("bgow.wallet-provider.postgres-scratch")))
    EmbeddedPostgres.withStarted(scratch) { database ->
        testFlywayUpgradeFromV7(database)
        testFlywayUpgradeRetiresLegacySecondaryKeys(database)
        testFlywayUpgradeFromUnreleasedV14ViaRepairAndMigrate(database, scratch)
        migrate(database)
        testRightsIntakeSurvivesServiceRestart(database)
        testIdleRightsIntakeSweep(database)
        testFullRecoveryEnrollmentPersistsAndSeparatesKeys(database)
        reset(database)
        testFullUnitQuotaTransactions(database)
        reset(database)
        testAppleAppAttestPersistence(database)
        reset(database)
        testUnitSessionRecovery(database)
        reset(database)
        testActivationAndIssuanceAtomicity(database)
        reset(database)
        testIndependentStatusRollover(database)
        reset(database)
        testCrossProcessFormatClaim(database, scratch.resolve("children"))
        reset(database)
        testLifecycleSnapshotBudgetAndLegacyRecovery(database)
        reset(database)
        testJdbcCommitIssuanceRejectsHeldUnitBeforeBuild(database)
        reset(database)
        testCrossPathHolderKeyReuse(database)
        reset(database)
        testSecondaryPopCannotBeAttestedAsHolder(database)
        reset(database)
        testMobileHolderQuotaRetainsReuseHistory(database)
        reset(database)
        testSignedNonceReplayPreservedAcrossDefaultPortUpgrade(database)
        reset(database)
        testOpaquePoaNonceAndMobileLockDeadlines(database)
        reset(database)
        testR23PidNonceFreshnessTeardownAndV21LineageUpgrade(database)
        reset(database)
        testR24IssuerNonceExpiryUnderDbLock(database)
    }
}

private fun testFlywayUpgradeRetiresLegacySecondaryKeys(database: EmbeddedPostgres) {
    val migrations = Path.of("src/main/resources/db/migration").toAbsolutePath()
    val schema = "wallet_holder_key_upgrade"
    fun flyway(target: String) = Flyway.configure()
        .dataSource(database.jdbcUrl, database.user, database.password)
        .locations("filesystem:$migrations")
        .defaultSchema(schema)
        .target(target)
        .load()

    check(flyway("13").migrate().targetSchemaVersion == "13")
    val jdbcUrl = "${database.jdbcUrl}?currentSchema=$schema"
    val secondary = DeviceKey("legacy-secondary", p256Jwk())
    val fixture = seedFixture(database, listOf(secondary), jdbcUrl)
    val fallbackKeyPair = postgresKeyPair()
    val fallbackPop = DeviceKey("legacy-single-pop", fallbackKeyPair.public.toPostgresJwk())
    val fallback = seedFixture(database, jdbcUrl = jdbcUrl, popKey = fallbackPop)
    fun fingerprint(key: DeviceKey): String =
        Encoding.sha256Hex(key.publicKey.canonicalJson().toByteArray(Charsets.UTF_8))

    fun history(): Set<String> = DriverManager.getConnection(jdbcUrl, database.user, database.password).use { connection ->
        connection.createStatement().use { statement ->
            statement.executeQuery("SELECT fingerprint FROM wp_mobile_holder_key_history").use { rows ->
                buildSet { while (rows.next()) add(rows.getString(1)) }
            }
        }
    }

    check(history().isEmpty())
    val v14 = flyway("14")
    val v14Result = v14.migrate()
    check(v14Result.targetSchemaVersion == "14" && v14Result.migrationsExecuted == 1)
    v14.validate()
    check(history() == setOf(fingerprint(secondary)))
    check(fallback.repository.findUnit(fallback.unit.unitHandle)?.deviceKeys == mapOf(fallbackPop.handle to fallbackPop))
    DriverManager.getConnection(jdbcUrl, database.user, database.password).use { connection ->
        connection.createStatement().use { statement ->
            statement.executeQuery("""SELECT checksum FROM "flyway_schema_history" WHERE version = '14' AND success""").use { rows ->
                check(rows.next() && rows.getInt("checksum") == 554711943 && !rows.next())
            }
        }
    }

    val v15 = flyway("15")
    val v15Result = v15.migrate()
    check(v15Result.targetSchemaVersion == "15" && v15Result.migrationsExecuted == 1)
    v15.validate()
    check(history() == setOf(fingerprint(secondary), fingerprint(fallbackPop)))

    val current = flyway("22").migrate()
    check(current.targetSchemaVersion == "22" && current.migrationsExecuted == 7)

    val wallet = service(fixture.repository, fixture.lifecycleStore, TestKeyOperations(), fixture.clock)
    val unit = wallet.authenticateMobileCredentialAttestation("Bearer ${fixture.token}")
    check(unit.deviceKeys[secondary.handle] == secondary)
    val nonce = nonce(unit, fixture.clock, "legacy-secondary-reuse")
    check(fixture.repository.saveNonce(nonce))
    val mobileFailure = runCatching { wallet.mobileKeyAttestation(unit, nonce.nonce, listOf(secondary.publicKey)) }.exceptionOrNull()
    check(mobileFailure is WalletProviderException && mobileFailure.code == "UNIT_KEY_CLONING_FORBIDDEN")
    val canonicalFailure = runCatching {
        wallet.issue(issueCommand(fixture.token, SecureValues().id128(), nonce, secondary.publicKey))
    }.exceptionOrNull()
    check(canonicalFailure is WalletProviderException && canonicalFailure.code == "WUA_KEY_BINDING_MISMATCH")
    check(fixture.repository.findNonce(nonce.receiptId)?.consumed == false)
    check(wallet.issue(issueCommand(fixture.token, SecureValues().id128(), nonce, p256Jwk())).ka.compactJwt.isNotBlank())

    val fallbackHandle = fallback.unit.unitHandle
    val challenge = wallet.issueUnitSessionChallenge(fallbackHandle, "127.0.0.1")
    val transcript = "bgow-unit-session-v1\n$fallbackHandle\n${challenge.id}\n${challenge.value}"
    val proof = Signature.getInstance("SHA256withECDSA").run {
        initSign(fallbackKeyPair.private)
        update(transcript.toByteArray(Charsets.UTF_8))
        Base64.getEncoder().encodeToString(sign())
    }
    val session = wallet.reauthenticateUnitSession(fallbackHandle, challenge.id, fallbackPop.handle, proof)
    check(session.unit.sessionHandle != fallback.unit.sessionHandle)
    check(session.unit.deviceKeys == mapOf(fallbackPop.handle to fallbackPop))
    val fallbackUnit = wallet.authenticateMobileCredentialAttestation("Bearer ${session.token}")
    val fallbackNonce = nonce(fallbackUnit, fallback.clock, "legacy-fallback-reuse")
    check(fallback.repository.saveNonce(fallbackNonce))
    val fallbackMobileFailure = runCatching {
        wallet.mobileKeyAttestation(fallbackUnit, fallbackNonce.nonce, listOf(fallbackPop.publicKey))
    }.exceptionOrNull()
    check(fallbackMobileFailure is WalletProviderException && fallbackMobileFailure.code == "WUA_KEY_BINDING_MISMATCH")
    val fallbackCanonicalFailure = runCatching {
        wallet.issue(issueCommand(session.token, SecureValues().id128(), fallbackNonce, fallbackPop.publicKey))
    }.exceptionOrNull()
    check(fallbackCanonicalFailure is WalletProviderException && fallbackCanonicalFailure.code == "WUA_KEY_BINDING_MISMATCH")
    check(fallback.repository.findNonce(fallbackNonce.receiptId)?.consumed == false)

    val freshKey = p256Jwk()
    val issued = wallet.issue(issueCommand(session.token, SecureValues().id128(), fallbackNonce, freshKey))
    val confirmation = jwtPartForPostgres(issued.wia.compactJwt, 1).fields.getValue("cnf") as JsonValue.Object
    check(Json.canonical(confirmation.fields.getValue("jwk")) == fallbackPop.publicKey.canonicalJson())
    check(issued.ka.targetKeys.single().publicKey == freshKey)
    println("PROOF flyway-v13-v14-v15 checksum-v14=554711943 fallback-pop=authenticated holder-reuse=refused fresh-key=accepted")
}

private fun testFlywayUpgradeFromUnreleasedV14ViaRepairAndMigrate(database: EmbeddedPostgres, scratch: Path) {
    val migrations = Path.of("src/main/resources/db/migration").toAbsolutePath()
    val stagedMigrations = Files.createTempDirectory(scratch, "flyway-da871748-v14-")
    val schema = "wallet_holder_key_upgrade_da871748"
    val unreleasedV14Sql = """
        -- Legacy activation keys under any handle other than wallet-instance-pop could receive a mobile KA without a reuse record.
        -- Reserve those fingerprints for holder-key reuse checks, including keys still enrolled for fallback PoP.
        INSERT INTO wp_mobile_holder_key_history (fingerprint)
        SELECT encode(sha256(convert_to(format('{"crv":"P-256","kty":"EC","x":%s,"y":%s}',
            to_json(parts[2]), to_json(parts[3])), 'UTF8')), 'hex')
        FROM wp_unit
        CROSS JOIN LATERAL unnest(string_to_array(device_keys, ';')) AS key
        CROSS JOIN LATERAL string_to_array(key, ',') AS parts
        WHERE parts[1] <> 'wallet-instance-pop'
            AND parts[1] !~ '^(wallet-instance-pop|mobile-credential-target)-[0-9a-f]{64}${'$'}'
        ON CONFLICT DO NOTHING;
    """.trimIndent() + "\n"
    try {
        Files.list(migrations).use { entries ->
            entries.filter {
                val name = it.fileName.toString()
                name.endsWith(".sql") && !name.startsWith("V14__") && !name.startsWith("V15__")
            }.forEach { Files.copy(it, stagedMigrations.resolve(it.fileName)) }
        }
        Files.writeString(stagedMigrations.resolve("V14__retire_legacy_secondary_keys.sql"), unreleasedV14Sql, StandardCharsets.UTF_8)

        fun flywayAt(location: Path, target: String? = null) = Flyway.configure()
            .dataSource(database.jdbcUrl, database.user, database.password)
            .locations("filesystem:$location")
            .defaultSchema(schema)
            .also { builder -> target?.let(builder::target) }
            .load()

        check(flywayAt(stagedMigrations, "13").migrate().targetSchemaVersion == "13")
        val jdbcUrl = "${database.jdbcUrl}?currentSchema=$schema"
        val secondary = DeviceKey("legacy-secondary", p256Jwk())
        val fixture = seedFixture(database, listOf(secondary), jdbcUrl)
        val fallbackKeyPair = postgresKeyPair()
        val fallbackPop = DeviceKey("legacy-single-pop", fallbackKeyPair.public.toPostgresJwk())
        val fallback = seedFixture(database, jdbcUrl = jdbcUrl, popKey = fallbackPop)
        fun fingerprint(key: DeviceKey): String =
            Encoding.sha256Hex(key.publicKey.canonicalJson().toByteArray(Charsets.UTF_8))

        fun history(): Set<String> = DriverManager.getConnection(jdbcUrl, database.user, database.password).use { connection ->
            connection.createStatement().use { statement ->
                statement.executeQuery("SELECT fingerprint FROM wp_mobile_holder_key_history").use { rows ->
                    buildSet { while (rows.next()) add(rows.getString(1)) }
                }
            }
        }

        fun recordedV14Checksum(): Int = DriverManager.getConnection(jdbcUrl, database.user, database.password).use { connection ->
            connection.createStatement().use { statement ->
                statement.executeQuery("""SELECT checksum FROM "flyway_schema_history" WHERE version = '14' AND success""").use { rows ->
                    check(rows.next())
                    val checksum = rows.getInt("checksum")
                    check(!rows.next())
                    checksum
                }
            }
        }

        check(history().isEmpty())
        val unreleasedV14 = flywayAt(stagedMigrations, "14")
        val unreleasedResult = unreleasedV14.migrate()
        check(unreleasedResult.targetSchemaVersion == "14" && unreleasedResult.migrationsExecuted == 1)
        check(recordedV14Checksum() == -982351836) { "expected da871748 V14 checksum -982351836, got ${recordedV14Checksum()}" }
        check(history() == setOf(fingerprint(secondary), fingerprint(fallbackPop)))

        // Pointing at the canonical repository migrations fails validation until `flyway repair` realigns V14.
        val repositoryFlyway = flywayAt(migrations, "15")
        val mismatch = runCatching { repositoryFlyway.migrate() }.exceptionOrNull()
        check(mismatch is org.flywaydb.core.api.FlywayException) { "expected Flyway checksum mismatch, got $mismatch" }
        check("-982351836" in mismatch.message.orEmpty() && "554711943" in mismatch.message.orEmpty()) {
            "unexpected Flyway mismatch message: ${mismatch.message}"
        }

        repositoryFlyway.repair()
        check(recordedV14Checksum() == 554711943) { "expected repaired V14 checksum 554711943, got ${recordedV14Checksum()}" }
        val repairedMigrate = repositoryFlyway.migrate()
        check(repairedMigrate.targetSchemaVersion == "15" && repairedMigrate.migrationsExecuted == 1)
        repositoryFlyway.validate()
        check(history() == setOf(fingerprint(secondary), fingerprint(fallbackPop)))

        val current = flywayAt(migrations, "22").migrate()
        check(current.targetSchemaVersion == "22" && current.migrationsExecuted == 7)

        val wallet = service(fixture.repository, fixture.lifecycleStore, TestKeyOperations(), fixture.clock)
        val unit = wallet.authenticateMobileCredentialAttestation("Bearer ${fixture.token}")
        val nonce = nonce(unit, fixture.clock, "da871748-secondary-reuse")
        check(fixture.repository.saveNonce(nonce))
        val mobileFailure = runCatching { wallet.mobileKeyAttestation(unit, nonce.nonce, listOf(secondary.publicKey)) }.exceptionOrNull()
        check(mobileFailure is WalletProviderException && mobileFailure.code == "UNIT_KEY_CLONING_FORBIDDEN")

        val fallbackHandle = fallback.unit.unitHandle
        val challenge = wallet.issueUnitSessionChallenge(fallbackHandle, "127.0.0.1")
        val transcript = "bgow-unit-session-v1\n$fallbackHandle\n${challenge.id}\n${challenge.value}"
        val proof = Signature.getInstance("SHA256withECDSA").run {
            initSign(fallbackKeyPair.private)
            update(transcript.toByteArray(Charsets.UTF_8))
            Base64.getEncoder().encodeToString(sign())
        }
        val session = wallet.reauthenticateUnitSession(fallbackHandle, challenge.id, fallbackPop.handle, proof)
        check(session.unit.sessionHandle != fallback.unit.sessionHandle)
        check(session.unit.deviceKeys == mapOf(fallbackPop.handle to fallbackPop))
        val fallbackUnit = wallet.authenticateMobileCredentialAttestation("Bearer ${session.token}")
        val fallbackNonce = nonce(fallbackUnit, fallback.clock, "da871748-fallback-reuse")
        check(fallback.repository.saveNonce(fallbackNonce))
        val fallbackMobileFailure = runCatching {
            wallet.mobileKeyAttestation(fallbackUnit, fallbackNonce.nonce, listOf(fallbackPop.publicKey))
        }.exceptionOrNull()
        check(fallbackMobileFailure is WalletProviderException && fallbackMobileFailure.code == "WUA_KEY_BINDING_MISMATCH")
        val freshKey = p256Jwk()
        val issued = wallet.issue(issueCommand(session.token, SecureValues().id128(), fallbackNonce, freshKey))
        val confirmation = jwtPartForPostgres(issued.wia.compactJwt, 1).fields.getValue("cnf") as JsonValue.Object
        check(Json.canonical(confirmation.fields.getValue("jwk")) == fallbackPop.publicKey.canonicalJson())
        check(issued.ka.targetKeys.single().publicKey == freshKey)
        println("PROOF flyway-da871748-v14-repair-migrate checksum-before=-982351836 checksum-after=554711943 v15=idempotent pop=preserved")
    } finally {
        Files.walk(stagedMigrations).use { entries ->
            entries.sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists)
        }
    }
}

private fun testFlywayUpgradeFromV7(database: EmbeddedPostgres) {
    val migrations = Path.of("src/main/resources/db/migration")
    val v7 = migrations.resolve("V7__hardware_attestation_state.sql")
    // Pin the original bytes from e0201b94 before recording its Flyway checksum.
    check(Encoding.sha256Hex(Files.readAllBytes(v7)) == "722520ae74f626df1c13fac47c7c5622ece239d7ecafb33c2790ca75ca80bcd8")

    val schema = "wallet_provider_upgrade"
    fun flyway(target: String) = Flyway.configure()
        .dataSource(database.jdbcUrl, database.user, database.password)
        .locations("filesystem:${migrations.toAbsolutePath()}")
        .defaultSchema(schema)
        .target(target)
        .load()

    val original = flyway("7").migrate()
    check(original.targetSchemaVersion == "7" && original.migrationsExecuted == 7)
    DriverManager.getConnection(database.jdbcUrl, database.user, database.password).use { connection ->
        connection.createStatement().use { statement ->
            fun hasSessionTable(): Boolean = statement.executeQuery(
                "SELECT to_regclass('$schema.wp_unit_session_challenge') IS NOT NULL",
            ).use { rows -> check(rows.next()); rows.getBoolean(1) }

            check(!hasSessionTable())
            val upgraded = flyway("8")
            val result = upgraded.migrate()
            check(result.targetSchemaVersion == "8" && result.migrationsExecuted == 1)
            upgraded.validate()
            check(hasSessionTable())
            statement.executeUpdate(
                """INSERT INTO $schema.wp_bootstrap(attempt_id,binding_digest,account_handle,unit_handle,webauthn_challenge,device_challenge,issued_at,expires_at,disposition)
                   VALUES ('legacy-v8-attempt','d1','acc-v8','unit-v8','wc','dc','2026-08-24T12:00:00Z','2026-08-24T12:05:00Z','OPEN')""",
            )
            statement.executeUpdate(
                """INSERT INTO $schema.wp_recovery_enrollment(attempt_id,credential_id,public_x,public_y,sign_count)
                   VALUES ('legacy-v8-attempt','cred-v8','x-v8','y-v8',1)""",
            )
            val v9 = flyway("9")
            val v9Result = v9.migrate()
            check(v9Result.targetSchemaVersion == "9" && v9Result.migrationsExecuted == 1)
            v9.validate()
            statement.executeUpdate(
                """INSERT INTO $schema.wp_bootstrap(attempt_id,binding_digest,account_handle,unit_handle,webauthn_challenge,device_challenge,issued_at,expires_at,disposition)
                   VALUES ('v9-android-attempt','d2','acc-v9','unit-v9','wc2','dc2','2026-08-24T12:00:00Z','2026-08-24T12:05:00Z','OPEN')""",
            )
            statement.executeUpdate(
                """INSERT INTO $schema.wp_recovery_enrollment(attempt_id,credential_id,public_x,public_y,sign_count,origin)
                   VALUES ('v9-android-attempt','cred-v9-and','x-v9','y-v9',1,'android:apk-key-hash:TEST')""",
            )
            val v10 = flyway("10")
            val v10Result = v10.migrate()
            check(v10Result.targetSchemaVersion == "10" && v10Result.migrationsExecuted == 1)
            v10.validate()
            statement.executeQuery(
                "SELECT origin FROM $schema.wp_recovery_enrollment WHERE attempt_id='legacy-v8-attempt'",
            ).use { rows ->
                check(rows.next())
                check(rows.getString(1) == null) { "legacy V8 row must keep unknown NULL origin after V10" }
            }
            statement.executeQuery(
                "SELECT origin FROM $schema.wp_recovery_enrollment WHERE attempt_id='v9-android-attempt'",
            ).use { rows ->
                check(rows.next())
                check(rows.getString(1) == "android:apk-key-hash:TEST") { "V9 android origin must be preserved after V10" }
            }
            statement.executeUpdate(
                """INSERT INTO $schema.wp_bootstrap(attempt_id,binding_digest,account_handle,unit_handle,webauthn_challenge,device_challenge,issued_at,expires_at,disposition)
                   VALUES ('v10-browser-attempt','d3','acc-v10','unit-v10','wc3','dc3','2026-08-24T12:00:00Z','2026-08-24T12:05:00Z','OPEN')""",
            )
            statement.executeUpdate(
                """INSERT INTO $schema.wp_recovery_enrollment(attempt_id,credential_id,public_x,public_y,sign_count,origin)
                   VALUES ('v10-browser-attempt','cred-v10-web','x-v10','y-v10',1,'https://selfcare.bg-open-wallet.test')""",
            )
            statement.executeQuery(
                "SELECT origin FROM $schema.wp_recovery_enrollment WHERE attempt_id='v10-browser-attempt'",
            ).use { rows ->
                check(rows.next())
                check(rows.getString(1) == "https://selfcare.bg-open-wallet.test")
            }
        }
    }
    println("PASS postgres-flyway-original-v7-upgrades-to-v8")
}

private fun testIndependentStatusRollover(database: EmbeddedPostgres) {
    val fixture = seedFixture(database)
    val config = testWalletProviderConfig(fixture.clock, postgresPidWorkload.public)
    val layouts = TestWalletStatusLayouts()
    val wia = WalletStatusKind.WIA
    val ka = WalletStatusKind.KA
    val initialWia = config.wiaStatusUri
    val initialKa = config.kaStatusUri
    val nextWia = "$initialWia-2"
    val nextKa = "$initialKa-2"
    val wiaIndices = layouts.allocatable(wia, initialWia)
    val kaIndices = layouts.allocatable(ka, initialKa)
    check(wiaIndices.size == 12_288 && kaIndices.size == 12_288 && !wiaIndices.contentEquals(kaIndices))

    DriverManager.getConnection(database.jdbcUrl, database.user, database.password).use { connection ->
        connection.prepareStatement("INSERT INTO wp_status_index (kind, list_uri, index_value) VALUES (?,?,?)").use { insert ->
            for ((kind, uri, indices) in listOf(
                Triple(wia, initialWia, wiaIndices.take(9_215)),
                Triple(ka, initialKa, kaIndices.take(9_214)),
            )) {
                insert.setString(1, kind.name)
                insert.setString(2, uri)
                for (index in indices) {
                    insert.setInt(3, index)
                    insert.addBatch()
                }
                insert.executeBatch()
            }
            insert.setInt(3, 16_384)
            val failure = runCatching { insert.executeUpdate() }.exceptionOrNull()
            check(failure is java.sql.SQLException && failure.sqlState == "23514")
        }
    }

    val candidates = WalletStatusCandidates { kind, uri ->
        sequence {
            yieldAll(layouts.allocatable(kind, uri).takeLast(2).asReversed())
            yieldAll(layouts.candidates(kind, uri))
        }
    }
    val firstService = service(fixture.repository, fixture.lifecycleStore, TestKeyOperations(), fixture.clock, statusCandidates = candidates)
    fun prepare(label: String, processId: String = SecureValues().id128(), kind: IssuanceKind = IssuanceKind.PID_MDOC): IssueCommand {
        val nonce = nonce(fixture.unit, fixture.clock, label).copy(issuanceKind = kind)
        check(fixture.repository.saveNonce(nonce))
        return issueCommand(fixture.token, processId, nonce, p256Jwk())
    }

    val first = firstService.issue(prepare("wia-at-threshold"))
    check(first.wia.status.uri == initialWia && first.wia.status.index == 16_383)
    check(first.ka.status.uri == initialKa && first.ka.status.index in 12_288..16_383)

    val restartedRepository = JdbcWalletRepository(database.jdbcUrl, database.user, database.password, lifecycleStore = fixture.lifecycleStore)
    val restartedService = service(restartedRepository, fixture.lifecycleStore, TestKeyOperations(), fixture.clock, statusCandidates = candidates)
    val second = restartedService.issue(prepare("wia-successor-and-ka-at-threshold"))
    check(second.wia.status.uri == nextWia && second.wia.status.index == 16_383)
    check(second.ka.status.uri == initialKa && second.ka.status.index != first.ka.status.index)

    val third = restartedService.issue(prepare("ka-successor", first.processId, IssuanceKind.PID_SD_JWT_VC))
    check(third.wia == first.wia && third.ka.status.uri == nextKa)
    check(third.ka.status.index in layouts.allocatable(ka, nextKa))
    check(restartedRepository.findStoredIssuance(first.processId, IssuanceKind.PID_MDOC)?.result == first)
    check(count(database, "wp_status_index", "kind='WIA' AND index_value=16383") == 2L)
    for ((kind, uri) in listOf(wia to initialWia, ka to initialKa)) {
        check(count(database, "wp_status_index", "kind='${kind.name}' AND list_uri='$uri'") == 9_216L)
    }
    check(count(database, "wp_status_index", "list_uri IN ('$nextWia', '$nextKa')") == 2L)
    println("PROOF postgres-wallet-status independent-rollover=9216 max-index=16383 historical-references=preserved")
}

private fun testIdleRightsIntakeSweep(database: EmbeddedPostgres) {
    fun connection() = DriverManager.getConnection(database.jdbcUrl, database.user, database.password)
    val clock = PostgresClock()
    val inbox = RightsIntakeQueues(clock, ::connection, Duration.ofMillis(50))
    val controllers = listOf("wallet-provider", "pid-issuer", "egov-service")
    val entropy = SecureValues()
    fun populate(at: Instant) = controllers.forEach { inbox.enqueue(it, entropy.sessionToken(), at) }
    fun expiredCount(): Int = connection().use { connection ->
        connection.prepareStatement("SELECT count(*) FROM wp_rights_intake_inbox WHERE expires_at <= ?").use {
            it.setObject(1, clock.instant().atOffset(java.time.ZoneOffset.UTC))
            it.executeQuery().use { rows -> check(rows.next()); rows.getInt(1) }
        }
    }
    fun awaitSweep() {
        val deadline = System.nanoTime() + Duration.ofSeconds(5).toNanos()
        while (expiredCount() != 0 && System.nanoTime() < deadline) Thread.sleep(20)
        check(expiredCount() == 0)
    }

    populate(clock.instant().minus(Duration.ofHours(25)))
    check(expiredCount() == 3)
    val engine = io.ktor.server.engine.embeddedServer(io.ktor.server.cio.CIO, port = 0, host = "127.0.0.1") {
        inbox.install(this)
    }.start()
    try {
        awaitSweep()
        populate(clock.instant())
        clock.advance(Duration.ofHours(24))
        awaitSweep()
        println("PASS postgres-rights-intake-startup-and-periodic-sweep-all-controllers")
    } finally {
        engine.stop(0, 500)
    }
}

private fun testFullUnitQuotaTransactions(database: EmbeddedPostgres) {
    val clock = PostgresClock()
    val lifecycle = JdbcLifecycleStore(database.jdbcUrl, database.user, database.password, clock)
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

private fun testJdbcCommitIssuanceRejectsHeldUnitBeforeBuild(database: EmbeddedPostgres) {
    val clock = PostgresClock()
    val lifecycle = JdbcLifecycleStore(database.jdbcUrl, database.user, database.password, clock)
    val repo = JdbcWalletRepository(database.jdbcUrl, database.user, database.password, lifecycleStore = lifecycle)
    val entropy = SecureValues()
    val now = clock.instant()
    val credential = WebAuthnCredential(entropy.id128(), p256Jwk(), 1)
    val bootstrap = Bootstrap(
        entropy.id128(), "binding", entropy.id128(), entropy.id128(),
        entropy.challenge256(), entropy.challenge256(), now, now.plusSeconds(300),
    )
    check(repo.insertBootstrap(bootstrap))
    val deviceKey = DeviceKey("device-key", p256Jwk())
    val unit = UnitRecord(
        bootstrap.accountHandle, bootstrap.unitHandle, UnitState.OPERATIONAL, credential,
        mapOf(deviceKey.handle to deviceKey), entropy.id128(), entropy.sessionToken(), now, now.plusSeconds(900),
    )
    check(repo.commitActivation(bootstrap.attemptId, "act-hold-test", unit).newlyCommitted)
    val held = lifecycle.load().let { snap ->
        snap.copy(userHolds = snap.userHolds + ("hold-pg-1" to UserRequestedHold("hold-pg-1", unit.unitHandle, "req-pg-1", "ch-pg-1", now)))
    }
    lifecycle.save(held)
    val nonce = IssuerNonce(
        entropy.id128(), unit.accountHandle, unit.unitHandle, unit.sessionHandle,
        IssuanceKind.PID_MDOC, "https://pid.bg-open-wallet.test", entropy.challenge256(),
        now, now.plusSeconds(300), now.plusSeconds(600),
    )
    check(repo.saveNonce(nonce))
    val prep = IssuancePreparation(
        "0".repeat(64), entropy.id128(), IssuanceKind.PID_MDOC, unit, nonce, listOf(DeviceKey("target-0", p256Jwk())),
    )
    var buildCalled = false
    val err = runCatching {
        repo.commitIssuance(prep) { _, _ ->
            buildCalled = true
            error("build must not execute when unit has active hold")
        }
    }.exceptionOrNull()
    check(err is LifecycleRejected && err.reason == LifecycleRejection.CONFLICTING_ACTION) { "expected CONFLICTING_ACTION, got $err" }
    check(!buildCalled) { "JdbcWalletRepository.commitIssuance invoked build() on a held unit" }
    println("PASS postgres-kot01-commit-issuance-rejects-held-unit-before-build")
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

private fun testAppleAppAttestPersistence(database: EmbeddedPostgres) {
    val clock = PostgresClock()
    val store = JdbcLifecycleStore(database.jdbcUrl, database.user, database.password, clock)
    val failing = JdbcWalletRepository(
        database.jdbcUrl, database.user, database.password, lifecycleStore = store,
        activationCommitHook = { error("App Attest activation rollback") },
    )
    val repository = JdbcWalletRepository(database.jdbcUrl, database.user, database.password, lifecycleStore = store)
    val recreated = JdbcWalletRepository(database.jdbcUrl, database.user, database.password, lifecycleStore = store)
    val bootstrap = bootstrap(clock)
    check(repository.insertBootstrap(bootstrap))
    val unit = unit(bootstrap, SecureValues().sessionToken(), clock)
    val credential = AppleAppAttestCredential(
        unit.unitHandle, "apple-key", postgresKeyPair().public.encoded, 0, AppleAppAttestEnvironment.PRODUCTION,
    )
    val digest = "c".repeat(64)
    val error = runCatching { failing.commitActivation(bootstrap.attemptId, digest, unit, 1, clock::instant, credential) }
        .exceptionOrNull()
    check(error?.message == "App Attest activation rollback")
    check(repository.findUnit(unit.unitHandle) == null)
    check(repository.findAppleAppAttestCredential(unit.unitHandle, credential.keyId) == null)
    check(repository.findBootstrap(bootstrap.attemptId)?.disposition == BootstrapDisposition.OPEN)
    check(repository.commitActivation(bootstrap.attemptId, digest, unit, 1, clock::instant, credential).newlyCommitted)
    val stored = checkNotNull(recreated.findAppleAppAttestCredential(unit.unitHandle, credential.keyId))
    check(stored.publicKeySpkiDer.contentEquals(credential.publicKeySpkiDer))
    check(stored.environment == credential.environment && stored.signCount == 0L)

    val values = SecureValues()
    fun newChallenge() = AppleAppAttestChallenge(
        unit.unitHandle, values.id128(), values.challenge256(), clock.instant().plusSeconds(300),
    )
    val challenge = newChallenge()
    check(repository.saveAppleAppAttestChallenge(challenge, clock.instant()))
    check(recreated.consumeAppleAppAttestChallenge("wrong-unit", challenge.id, clock.instant()) == null)
    fun race(action: (JdbcWalletRepository) -> Boolean) {
        Executors.newFixedThreadPool(2).use { executor ->
            val start = CountDownLatch(1)
            val attempts = listOf(repository, recreated).map { participant ->
                executor.submit<Boolean> {
                    check(start.await(5, TimeUnit.SECONDS))
                    action(participant)
                }
            }
            start.countDown()
            check(attempts.count { it.get(10, TimeUnit.SECONDS) } == 1)
        }
    }
    race { it.consumeAppleAppAttestChallenge(unit.unitHandle, challenge.id, clock.instant()) == challenge }
    race { it.advanceAppleAppAttestCounter(unit.unitHandle, credential.keyId, 1, clock.instant()) }
    check(!recreated.commitActivation(bootstrap.attemptId, digest, unit, 1, clock::instant, credential).newlyCommitted)
    check(recreated.findAppleAppAttestCredential(unit.unitHandle, credential.keyId)?.signCount == 1L)
    val expired = newChallenge()
    check(repository.saveAppleAppAttestChallenge(expired, clock.instant()))
    clock.advance(Duration.ofMinutes(5))
    check(recreated.consumeAppleAppAttestChallenge(unit.unitHandle, expired.id, clock.instant()) == null)
    println("PASS postgres-app-attest-activation-rollback-challenge-consumption-counter-race")
}

private fun testUnitSessionRecovery(database: EmbeddedPostgres) {
    val clock = PostgresClock()
    val fixture = PhysicalActivationFixture()
    val config = testWalletProviderConfig(clock)
    fun newService(): WalletProviderService {
        val store = JdbcLifecycleStore(database.jdbcUrl, database.user, database.password, clock)
        return WalletProviderService(
            JdbcWalletRepository(database.jdbcUrl, database.user, database.password, lifecycleStore = store),
            WebAuthnVerifier(clock), DeviceEvidenceVerifier(postgresDeviceAdapter.public), TestKeyOperations(), config, clock,
            lifecycle = WalletLifecycleService(clock, store, LifecycleReceiptAuthenticator(ByteArray(32))),
            hardwareDeviceEvidenceVerifier = fixture.verifier,
        )
    }
    verifyUnitSessionRecovery(fixture, newService(), clock, config.plannedTeardown, clock::advance, ::newService)
    println("PASS postgres-unit-session-recovery-http-after-restart")
}

private fun testActivationAndIssuanceAtomicity(database: EmbeddedPostgres) {
    val clock = PostgresClock()
    val lifecycleStore = JdbcLifecycleStore(database.jdbcUrl, database.user, database.password, clock)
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
    val pop = postgresKeyPair()
    val unit = unit(bootstrap, token, clock, DeviceKey(WalletProviderService.WIA_POP_HANDLE, pop.public.toPostgresJwk()))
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

    val nearTeardown = testWalletProviderConfig(clock, postgresPidWorkload.public, plannedTeardown = clock.instant().plusSeconds(6))
    val crossingRepository = JdbcWalletRepository(
        database.jdbcUrl, database.user, database.password,
        issuanceCommitHook = { clock.advance(Duration.ofSeconds(6)) }, lifecycleStore = lifecycleStore,
    )
    val crossing = service(crossingRepository, lifecycleStore, TestKeyOperations(), clock, config = nearTeardown)
    val acrossBoundary = runCatching { crossing.issue(command.copy(earliestResponseReleaseAt = clock.instant().plusSeconds(5))) }
    check((acrossBoundary.exceptionOrNull() as? WalletProviderException)?.code == "WUA_ATTESTATION_EXPIRED")
    check(count(database, "wp_issuance_leg") == 0L && count(database, "wp_status_index") == 0L)
    check(repository.findNonce(nonce.receiptId)?.consumed == false)
    clock.advance(Duration.ofSeconds(-6))

    val keys = TestKeyOperations()
    val issuingService = service(repository, lifecycleStore, keys, clock)
    val endpoint = "https://wallet-provider.bg-open-wallet.test/proof-of-age/v1/${nearTeardown.runId}/wallet-attestations"
    fun canonicalCommand() = command.copy(
        walletAttestationEndpoint = endpoint,
        unitAuthorization = walletAttestationAuthorization(token, endpoint, command.requestDigest, pop.private, clock.instant()),
    )
    val committed = issuingService.issue(canonicalCommand())
    val exactResponse = checkNotNull(committed.paddedResponse).bytes()
    check(exactResponse.size == 65_536 && count(database, "wp_issuance_leg", "octet_length(padded_response)=65536") == 1L)
    check(count(database, "wp_issuance_leg", "state='COMMITTED' AND ka_jwt IS NOT NULL AND ka_digest IS NOT NULL") == 1L)
    check(lifecycleStore.load().statusSources.getValue(unit.unitHandle).size == 2)
    val signingCalls = keys.signingInputs.size
    clock.advance(Duration.ofMinutes(5))
    val reopened = JdbcWalletRepository(database.jdbcUrl, database.user, database.password, lifecycleStore = lifecycleStore)
    val recovered = service(reopened, lifecycleStore, keys, clock).issue(canonicalCommand())
    check(checkNotNull(recovered.paddedResponse).bytes().contentEquals(exactResponse))
    check(recovered == committed && keys.signingInputs.size == signingCalls)
    DriverManager.getConnection(database.jdbcUrl, database.user, database.password).use { connection ->
        connection.prepareStatement("UPDATE wp_issuance_leg SET padded_response=NULL WHERE process_id=?").use {
            it.setString(1, committed.processId)
            check(it.executeUpdate() == 1)
        }
    }
    val upgraded = service(reopened, lifecycleStore, keys, clock)
    repeat(2) {
        val refusal = runCatching { upgraded.issue(canonicalCommand()) }.exceptionOrNull() as? WalletProviderException
        check(refusal?.code == "WUA_AMBIGUOUS_RESULT")
    }
    check(count(database, "wp_issuance_leg", "padded_response IS NULL") == 1L)
    check(keys.signingInputs.size == signingCalls)
    println("PROOF postgres-issuance transaction=rollback-all ka=persisted lifecycle=same-commit exact-retry=byte-identical legacy-null=refused")

    val secondLegNonce = nonce(unit, clock, "second-cleanup-leg").copy(issuanceKind = IssuanceKind.PID_SD_JWT_VC)
    check(repository.saveNonce(secondLegNonce))
    issuingService.issue(issueCommand(token, committed.processId, secondLegNonce, p256Jwk()))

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
    fun cleanupProof(candidate: CleanupCommand, capability: String = PID_CLEANUP_CAPABILITY): WalletWorkloadProof {
        val time = clock.instant().epochSecond.toString()
        val audience = WalletLifecycleService.EXPECTED_RECIPIENT_AUDIENCE
        val sig = Signature.getInstance("SHA256withECDSA").run {
            initSign(postgresPidWorkload.private)
            update(workloadSigningBytes(PID_CLEANUP_CREDENTIAL, PID_CLEANUP_WORKLOAD, audience, capability, time,
                candidate.canonicalBody()))
            sign()
        }
        return WalletWorkloadProof(PID_CLEANUP_CREDENTIAL, PID_CLEANUP_WORKLOAD, audience, time, sig)
    }
    fun cleanupRefused(candidate: CleanupCommand, proof: WalletWorkloadProof? = cleanupProof(candidate)) {
        val failure = runCatching { issuingService.cleanup(candidate, proof) }.exceptionOrNull()
        check(failure is WalletProviderException && failure.code == "WUA_BINDING_FAILED") {
            "cleanup was not refused with WUA_BINDING_FAILED: $failure"
        }
    }
    cleanupRefused(cleanupCommand(commandDigest = "0".repeat(64)))
    cleanupRefused(cleanupCommand(runId = "AQEBAQEBAQEBAQEBAQEBAQ"))
    cleanupRefused(cleanupCommand(issuanceId = otherCommitted.processId))
    cleanupRefused(cleanupCommand(wiaDigest = otherCommitted.wia.digest))
    cleanupRefused(cleanupCommand(kaDigest = otherCommitted.ka.digest))
    cleanupRefused(cleanupCommand(), null)
    cleanupRefused(cleanupCommand(), cleanupProof(cleanupCommand(), "REGISTER_POA_ASSOCIATION"))
    check(count(database, "wp_cleanup") == 0L)
    check(count(database, "wp_issuance_leg", "invalidated") == 0L)
    check(count(database, "wp_lifecycle_outbox", "row_kind='WIA_KA_CLEANUP'") == 0L)

    val cleanup = cleanupCommand()
    val firstCleanup = issuingService.cleanup(cleanup, cleanupProof(cleanup))
    val replayCleanup = issuingService.cleanup(cleanup, cleanupProof(cleanup))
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
    check(count(database, "wp_issuance_leg", "invalidated") == 2L)
    check(count(database, "wp_lifecycle_outbox", "row_kind='WIA_KA_CLEANUP'") == 3L)
    check(issuingService.issue(otherCommand) == otherCommitted)
    println("PROOF cleanup-protocol receipt=compact-low-s-es256 invalidations=wia-and-every-ka replay=byte-identical issuance-bound=true every-command-field=negative-probed")
}

private fun testLifecycleSnapshotBudgetAndLegacyRecovery(database: EmbeddedPostgres) {
    val fixture = seedFixture(database)
    val store = fixture.lifecycleStore
    val clock = fixture.clock
    val unit = fixture.unit
    val service = WalletLifecycleService(clock, store, LifecycleReceiptAuthenticator(ByteArray(32)))
    val initial = store.load()
    val now = clock.instant()
    val stale = now.minusSeconds(3600)
    val expired = LifecycleChallenge("expired", "expired-challenge", unit.accountHandle, unit.unitHandle, "source", stale)
    val legacy = initial.copy(
        challenges = mapOf(expired.challengeId to expired),
        accountFailures = (0 until 40_000).associate { "legacy-unknown-$it" to listOf(now) } +
            (unit.accountHandle to listOf(stale)),
        accountLockedUntil = mapOf(unit.accountHandle to stale, "legacy-unknown-0" to now.plusSeconds(30)),
        sourceAttempts = mapOf("stale-source" to listOf(stale)),
    )
    val legacyBytes = ByteArrayOutputStream().use { bytes ->
        ObjectOutputStream(bytes).use { it.writeObject(legacy) }
        bytes.toByteArray()
    }
    DriverManager.getConnection(database.jdbcUrl, database.user, database.password).use { connection ->
        connection.prepareStatement("UPDATE wp_lifecycle_state SET payload=? WHERE singleton_id=1").use {
            it.setBytes(1, legacyBytes)
            check(it.executeUpdate() == 1)
        }
    }
    val recovered = store.load()
    check(recovered.units == initial.units && recovered.revision == initial.revision)
    check(recovered.accountFailures.isEmpty() && recovered.accountLockedUntil.isEmpty() &&
        recovered.sourceAttempts.isEmpty() && recovered.challenges.isEmpty())
    service.issueChallenge(unit.accountHandle, unit.unitHandle, "known-source")

    repeat(2_100) { attempt ->
        val failure = runCatching {
            service.confirmSelfCareAssertion(HolderAssertion(
                "request", "unknown-unit", "unknown-account-$attempt", "credential", "challenge", "same-source",
                byteArrayOf(), byteArrayOf(), byteArrayOf(),
            ))
        }.exceptionOrNull() as? LifecycleRejected ?: error("unknown identity was accepted")
        val expected = if (attempt < WalletLifecycleService.SOURCE_ATTEMPT_LIMIT) LifecycleRejection.WRONG_ACCOUNT
            else LifecycleRejection.RATE_LIMITED
        check(failure.reason == expected)
    }
    val reopened = JdbcLifecycleStore(database.jdbcUrl, database.user, database.password, clock)
    val bounded = reopened.load()
    check(bounded.revision == initial.revision + 1 + WalletLifecycleService.SOURCE_ATTEMPT_LIMIT)
    check(bounded.sourceAttempts.size == 2 && bounded.accountFailures.isEmpty() && bounded.accountLockedUntil.isEmpty())
    check(bounded.units == initial.units && bounded.challenges.size == 1)

    val oversized = bounded.copy(downstreamReceipts = (0 until 60_000).associate { "receipt-$it" to "binding-$it" })
    check((runCatching { reopened.save(oversized) }.exceptionOrNull() as? LifecycleRejected)?.reason == LifecycleRejection.RATE_LIMITED)
    check(reopened.load() == bounded)
    clock.advance(Duration.ofMinutes(31))
    check(reopened.load().let { it.sourceAttempts.isEmpty() && it.challenges.isEmpty() && it.units == initial.units })
    val restarted = WalletLifecycleService(clock, reopened, LifecycleReceiptAuthenticator(ByteArray(32)))
    restarted.issueChallenge(unit.accountHandle, unit.unitHandle, "known-source")
    println("PROOF lifecycle storage unknown-attempts=2100 source-buckets=bounded legacy-snapshot=recovered over-budget-write=refused")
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
    val lifecycleStore = JdbcLifecycleStore(jdbc, user, password, clock)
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

private fun testCrossPathHolderKeyReuse(database: EmbeddedPostgres) {
    val canonicalKey = DeviceKey("secondary-canonical-key", p256Jwk())
    val mobileKey = DeviceKey("secondary-mobile-key", p256Jwk())
    val fixture = seedFixture(database, listOf(canonicalKey, mobileKey))
    val wallet = service(fixture.repository, fixture.lifecycleStore, TestKeyOperations(), fixture.clock)
    val unit = wallet.authenticateMobileCredentialAttestation("Bearer ${fixture.token}")
    val canonicalNonce = nonce(unit, fixture.clock, "canonical-first")
    val mobileNonce = nonce(unit, fixture.clock, "mobile-first")
    check(fixture.repository.saveNonce(canonicalNonce) && fixture.repository.saveNonce(mobileNonce))

    val canonicalCommand = issueCommand(fixture.token, SecureValues().id128(), canonicalNonce, canonicalKey.publicKey)
    val canonical = wallet.issue(canonicalCommand)
    check(canonical.ka.targetKeys.single().publicKey == canonicalKey.publicKey)
    val mobileFailure = runCatching {
        wallet.mobileKeyAttestation(unit, mobileNonce.nonce, listOf(canonicalKey.publicKey))
    }.exceptionOrNull()
    check(mobileFailure is WalletProviderException && mobileFailure.code == "UNIT_KEY_CLONING_FORBIDDEN")
    check(fixture.repository.findNonce(mobileNonce.receiptId)?.consumed == false)

    val mobile = wallet.mobileKeyAttestation(unit, mobileNonce.nonce, listOf(mobileKey.publicKey))
    val attestedKeys = jwtPartForPostgres(mobile, 1).fields["attested_keys"] as JsonValue.Array
    check(Json.canonical(attestedKeys.values.single()) == mobileKey.publicKey.canonicalJson())
    val reuseNonce = nonce(unit, fixture.clock, "canonical-reuse")
    check(fixture.repository.saveNonce(reuseNonce))
    val canonicalFailure = runCatching {
        wallet.issue(issueCommand(fixture.token, SecureValues().id128(), reuseNonce, mobileKey.publicKey))
    }.exceptionOrNull()
    check(canonicalFailure is WalletProviderException && canonicalFailure.code == "WUA_KEY_BINDING_MISMATCH")
    check(fixture.repository.findNonce(reuseNonce.receiptId)?.consumed == false)
    check(wallet.issue(canonicalCommand) == canonical)
    check(count(database, "wp_target_key") == 2L)
    check(count(database, "wp_mobile_holder_key_history") == 2L)
    println("PROOF postgres-holder-key-reuse canonical-to-mobile=refused mobile-to-canonical=refused")
}

private fun testSecondaryPopCannotBeAttestedAsHolder(database: EmbeddedPostgres) {
    val primary = postgresKeyPair()
    val secondary = postgresKeyPair()
    val target = secondary.public.toPostgresJwk()
    val fixture = seedFixture(database, popKey = DeviceKey(WalletProviderService.WIA_POP_HANDLE, primary.public.toPostgresJwk()))
    val other = seedFixture(database)
    val wallet = service(fixture.repository, fixture.lifecycleStore, TestKeyOperations(), fixture.clock)
    enrollSecondaryWalletPop(wallet, fixture.unit, fixture.clock.instant(), primary, secondary, target)
    val enrolled = checkNotNull(fixture.repository.findUnit(fixture.unit.unitHandle))
    check(enrolled.deviceKeys.getValue(MOBILE_WIA_PREFIX + Encoding.sha256Hex(target.canonicalJson().toByteArray())).publicKey == target)

    for ((owner, code) in listOf(fixture to "WUA_KEY_BINDING_MISMATCH", other to "UNIT_KEY_CLONING_FORBIDDEN")) {
        val nonce = nonce(owner.unit, owner.clock, "secondary-pop-${owner.unit.unitHandle}")
        check(owner.repository.saveNonce(nonce))
        val command = issueCommand(owner.token, SecureValues().id128(), nonce, target)
        assertSecondaryWalletPopRefused(owner.repository, wallet, owner.unit, nonce, command, code)
    }
    println("PROOF postgres-secondary-wallet-pop same-unit=refused other-unit=refused stale-commit=refused")
}

private fun testMobileHolderQuotaRetainsReuseHistory(database: EmbeddedPostgres) {
    val fixture = seedFixture(database)
    val hardware = PhysicalActivationFixture(fixture.clock.instant())
    val wallet = service(fixture.repository, fixture.lifecycleStore, TestKeyOperations(), fixture.clock,
        hardwareVerifier = hardware.verifier)
    val authorization = "Bearer ${fixture.token}"
    val header = Encoding.base64Url("""{"alg":"ES256","typ":"bgow-wallet-key-proof+jwt"}""".toByteArray())
    val retiredKey = postgresKeyPair()
    val otherFormatKey = postgresKeyPair()

    fun attest(
        label: String, keys: List<java.security.KeyPair>, verifyHardware: Boolean = false,
        provider: WalletProviderService = wallet,
        kind: IssuanceKind = IssuanceKind.PID_MDOC,
    ): String {
        val unit = provider.authenticateMobileCredentialAttestation(authorization)
        val nonce = nonce(unit, fixture.clock, label).copy(issuanceKind = kind)
        check(fixture.repository.saveNonce(nonce))
        val now = fixture.clock.instant().epochSecond
        val claims = Json.objectOf(
            "ath" to Json.quote(Encoding.base64Url(Encoding.sha256(fixture.token.toByteArray(Charsets.US_ASCII)))),
            "iat" to now.toString(), "exp" to (now + 60).toString(), "nonce" to Json.quote(nonce.nonce),
        )
        val input = "$header.${Encoding.base64Url(claims.toByteArray())}"
        val proofs = keys.map { key ->
            val signature = Signature.getInstance("SHA256withECDSAinP1363Format").run {
                initSign(key.private)
                update(input.toByteArray(Charsets.US_ASCII))
                sign()
            }
            "$input.${Encoding.base64Url(signature)}"
        }
        val evidence = if (verifyHardware) Json.parse(
            hardware.androidHolderAttestation(keys, Encoding.decodeBase64Url(nonce.nonce), strongBox = true),
        ) as JsonValue.Object else null
        return provider.mobileKeyAttestation(unit, nonce.nonce, keys.map { it.public.toPostgresJwk() }, proofs, evidence)
    }

    repeat(25) { batch ->
        val keys = List(if (batch == 1) 9 else 10) { index -> if (batch == 0 && index == 0) retiredKey else postgresKeyPair() }
        val first = attest("mobile-holder-$batch", keys, verifyHardware = batch == 0)
        check(first.isNotBlank())
        if (batch == 0) {
            val retried = attest("mobile-holder-fresh-nonce-retry", listOf(retiredKey))
            check(retried != first && count(database, "wp_mobile_holder_key_history") == 10L)
            val claims = Json.parse(String(Encoding.decodeBase64Url(retried.split('.')[1]))) as JsonValue.Object
            val attested = claims.fields.getValue("attested_keys") as JsonValue.Array
            check(Json.canonical(attested.values.single()) == retiredKey.public.toPostgresJwk().canonicalJson())
            val original = Json.parse(String(Encoding.decodeBase64Url(first.split('.')[1]))) as JsonValue.Object
            for (field in listOf("key_storage", "user_authentication")) {
                check(Json.canonical(claims.fields.getValue(field)) == Json.canonical(original.fields.getValue(field)))
            }
            check(Json.canonical(claims.fields.getValue("key_storage")) == """["iso_18045_high"]""")
            val reopened = JdbcWalletRepository(database.jdbcUrl, database.user, database.password, lifecycleStore = fixture.lifecycleStore)
            val replica = service(reopened, fixture.lifecycleStore, TestKeyOperations(), fixture.clock)
            val duplicate = runCatching {
                attest("mobile-holder-second-replacement", listOf(retiredKey), provider = replica)
            }.exceptionOrNull() as? WalletProviderException
            check(duplicate?.code == "WUA_KEY_BINDING_MISMATCH")
            attest("mobile-holder-second-format", listOf(otherFormatKey), kind = IssuanceKind.PID_SD_JWT_VC)
            val anotherFormat = runCatching {
                attest("mobile-holder-second-format-replacement", listOf(otherFormatKey), provider = replica,
                    kind = IssuanceKind.PID_SD_JWT_VC)
            }.exceptionOrNull() as? WalletProviderException
            check(anotherFormat?.code == "WUA_KEY_BINDING_MISMATCH")
            check(count(database, "wp_target_key", "mobile_unit IS NOT NULL AND replacement_used") == 1L)

            // Finding 8: A new PID issuance (new WIA via mobileWalletInstanceAttestation) opens a fresh per-issuance
            // replacement-KA allowance without allowing replacement of keys from the prior issuance!
            val currentUnit = replica.authenticateMobileCredentialAttestation(authorization)
            val reissuanceWia = replica.mobileWalletInstanceAttestation(currentUnit, currentUnit.enrolledWalletPop()!!.publicKey)
            check(reissuanceWia.isNotBlank())
            // Old key from prior issuance cannot be replaced in the new issuance epoch!
            val crossIssuanceOldKey = runCatching {
                attest("mobile-holder-cross-issuance-old", listOf(otherFormatKey), provider = replica, kind = IssuanceKind.PID_SD_JWT_VC)
            }.exceptionOrNull() as? WalletProviderException
            check(crossIssuanceOldKey?.code == "WUA_KEY_BINDING_MISMATCH")
            // Fresh key enrolled in the new reissuance gets its own permitted first replacement KA!
            val reissuanceKey = postgresKeyPair()
            val reissuanceFirst = attest("mobile-holder-reissuance-1", listOf(reissuanceKey), provider = replica)
            val reissuanceReplaced = attest("mobile-holder-reissuance-1-replace", listOf(reissuanceKey), provider = replica)
            check(reissuanceFirst.isNotBlank() && reissuanceReplaced.isNotBlank() && reissuanceReplaced != reissuanceFirst)
            // A second replacement in the new reissuance is still rejected!
            val reissuanceSecondReplace = runCatching {
                attest("mobile-holder-reissuance-1-replace-2", listOf(reissuanceKey), provider = replica)
            }.exceptionOrNull() as? WalletProviderException
            check(reissuanceSecondReplace?.code == "WUA_KEY_BINDING_MISMATCH")
            check(count(database, "wp_target_key", "mobile_unit IS NOT NULL AND replacement_used") == 2L)
        }
        if (batch % 10 == 9) fixture.clock.advance(Duration.ofMinutes(16))
    }
    check(attest("mobile-holder-25", List(10) { postgresKeyPair() }).isNotBlank())
    check(count(database, "wp_mobile_holder_key_history") == 261L)
    val current = checkNotNull(fixture.repository.findUnit(fixture.unit.unitHandle))
    check(current.deviceKeys.keys.count { it.startsWith(MOBILE_TARGET_PREFIX) } == 60)
    val duplicate = runCatching { attest("retired-holder-reuse", listOf(retiredKey)) }.exceptionOrNull()
    check(duplicate is WalletProviderException && duplicate.code == "UNIT_KEY_CLONING_FORBIDDEN")
    check(count(database, "wp_mobile_holder_key_history") == 261L)
}

private fun testSignedNonceReplayPreservedAcrossDefaultPortUpgrade(database: EmbeddedPostgres) {
    val fixture = seedFixture(database)
    val now = fixture.clock.instant()
    val attestKey = postgresKeyPair()
    fun signIssuerNonce(issuer: String, jti: String): String {
        val header = Encoding.base64Url(Json.objectOf("alg" to Json.quote("ES256"), "typ" to Json.quote("bgow-issuer-nonce+jwt")).toByteArray(StandardCharsets.UTF_8))
        val payload = Encoding.base64Url(Json.objectOf(
            "iss" to Json.quote(issuer),
            "jti" to Json.quote(jti),
            "iat" to now.epochSecond.toString(),
            "exp" to now.plusSeconds(120).epochSecond.toString(),
        ).toByteArray(StandardCharsets.UTF_8))
        val signature = Signature.getInstance("SHA256withECDSAinP1363Format").run {
            initSign(attestKey.private)
            update("$header.$payload".toByteArray(Charsets.US_ASCII))
            Encoding.base64Url(sign())
        }
        return "$header.$payload.$signature"
    }

    val consumedJti = "jti_pg_legacy_consumed_443_001"
    val consumedDirectJti = "jti_pg_legacy_consumed_443_direct_003"
    val openJti = "jti_pg_legacy_open_443_002"
    val legacyConsumedReplayId = VerifiedIssuerNonce.replayIdFor("https://attest.example.bg:443", consumedJti)
    val legacyConsumedDirectReplayId = VerifiedIssuerNonce.replayIdFor("https://attest.example.bg:443", consumedDirectJti)
    val legacyOpenReplayId = VerifiedIssuerNonce.replayIdFor("https://attest.example.bg:443", openJti)
    val expiresAt = now.plusSeconds(120)
    DriverManager.getConnection(database.jdbcUrl, database.user, database.password).use { connection ->
        connection.prepareStatement(
            "INSERT INTO wp_signed_issuer_nonce (replay_id, expires_at, consumed) VALUES (?,?,?)",
        ).use { insert ->
            insert.setString(1, legacyConsumedReplayId)
            insert.setTimestamp(2, java.sql.Timestamp.from(expiresAt))
            insert.setBoolean(3, true)
            check(insert.executeUpdate() == 1)
            insert.setString(1, legacyConsumedDirectReplayId)
            insert.setTimestamp(2, java.sql.Timestamp.from(expiresAt))
            insert.setBoolean(3, true)
            check(insert.executeUpdate() == 1)
            insert.setString(1, legacyOpenReplayId)
            insert.setTimestamp(2, java.sql.Timestamp.from(expiresAt))
            insert.setBoolean(3, false)
            check(insert.executeUpdate() == 1)
        }
    }

    val pinned = mapOf("https://attest.example.bg" to attestKey.public)
    val replayedNonce = verifySignedIssuerNonce(signIssuerNonce("https://attest.example.bg:443", consumedJti), pinned, now)
    check(replayedNonce.issuer == "https://attest.example.bg" && replayedNonce.replayId != legacyConsumedReplayId)
    val config = testWalletProviderConfig(fixture.clock, postgresPidWorkload.public)

    // Registering a callback for an already-consumed legacy `:443` nonce must backfill the canonical consumed row
    // so mixed-version 850e04ae replicas checking only canonical replay_id also reject replay.
    fixture.repository.registerSignedNonce(replayedNonce, now)
    check(count(database, "wp_signed_issuer_nonce", "replay_id='${replayedNonce.replayId}' AND consumed=true") == 1L) {
        "registerSignedNonce must backfill canonical consumed row for already-consumed legacy :443 nonce"
    }
    val replayFailure = runCatching {
        fixture.repository.commitMobileAttestation(
            unit = fixture.unit,
            nonce = null,
            now = now,
            signedNonce = replayedNonce,
            holderKeys = listOf(p256Jwk()),
        ) {
            MobileAttestation("replayed-pg-ka", StatusIndexKind.KA_KEY_STORAGE_STATUS, StatusReference(config.kaStatusUri, 901, now.plusSeconds(3600)))
        }
    }.exceptionOrNull()
    check(replayFailure is WalletProviderException && replayFailure.code == "WUA_NONCE_BINDING_MISMATCH") {
        "expected WUA_NONCE_BINDING_MISMATCH for Postgres legacy :443 replay, got $replayFailure"
    }

    // Even without a prior registerSignedNonce callback, a direct consume attempt against a legacy `:443` consumed
    // nonce must reject AND atomically backfill the canonical consumed row WHILE holding the FOR UPDATE lock on the
    // legacy row (zero window between lock release and canonical marker visibility) with zero issuance side effects.
    val directReplayedNonce = verifySignedIssuerNonce(signIssuerNonce("https://attest.example.bg:443", consumedDirectJti), pinned, now)
    check(count(database, "wp_signed_issuer_nonce", "replay_id='${directReplayedNonce.replayId}'") == 0L)
    val initialStatusCount = count(database, "wp_status_index")
    val initialWiaCount = count(database, "wp_mobile_wia_status")
    val initialHolderHistory = count(database, "wp_mobile_holder_key_history")
    val legacyLockAcquired = CountDownLatch(1)
    val releaseLegacyLock = CountDownLatch(1)
    val pool = Executors.newSingleThreadExecutor()
    try {
        val holderFuture = pool.submit {
            DriverManager.getConnection(database.jdbcUrl, database.user, database.password).use { conn ->
                conn.autoCommit = false
                conn.prepareStatement(
                    "SELECT consumed FROM wp_signed_issuer_nonce WHERE replay_id = ? FOR UPDATE",
                ).use { stmt ->
                    stmt.setString(1, legacyConsumedDirectReplayId)
                    stmt.executeQuery().use { rows -> check(rows.next() && rows.getBoolean(1)) }
                }
                legacyLockAcquired.countDown()
                check(releaseLegacyLock.await(10, TimeUnit.SECONDS))
                conn.commit()
            }
        }
        check(legacyLockAcquired.await(5, TimeUnit.SECONDS))
        val commitWorker = Executors.newSingleThreadExecutor()
        try {
            val attemptFuture = commitWorker.submit<Throwable?> {
                runCatching {
                    fixture.repository.commitMobileAttestation(
                        unit = fixture.unit,
                        nonce = null,
                        now = now,
                        signedNonce = directReplayedNonce,
                        holderKeys = listOf(p256Jwk()),
                    ) {
                        MobileAttestation("replayed-pg-direct-ka", StatusIndexKind.KA_KEY_STORAGE_STATUS, StatusReference(config.kaStatusUri, 904, now.plusSeconds(3600)))
                    }
                }.exceptionOrNull()
            }
            // Wait briefly so commitMobileAttestation blocks on the legacy row FOR UPDATE lock; canonical row must not exist yet.
            Thread.sleep(150)
            check(!attemptFuture.isDone) { "commitMobileAttestation did not wait on legacy row FOR UPDATE lock" }
            check(count(database, "wp_signed_issuer_nonce", "replay_id='${directReplayedNonce.replayId}'") == 0L)
            releaseLegacyLock.countDown()
            holderFuture.get(10, TimeUnit.SECONDS)
            // Immediately after commitMobileAttestation completes, canonical row MUST already be durably visible
            // (committed before releasing its FOR UPDATE lock) and ZERO issuance rows committed.
            val directReplayFailure = attemptFuture.get(10, TimeUnit.SECONDS)
            check(directReplayFailure is WalletProviderException && directReplayFailure.code == "WUA_NONCE_BINDING_MISMATCH") {
                "expected WUA_NONCE_BINDING_MISMATCH, got $directReplayFailure"
            }
            check(count(database, "wp_signed_issuer_nonce", "replay_id='${directReplayedNonce.replayId}' AND consumed=true") == 1L) {
                "commitMobileAttestation must atomically backfill canonical consumed row while holding FOR UPDATE lock"
            }
            check(count(database, "wp_status_index") == initialStatusCount &&
                count(database, "wp_mobile_wia_status") == initialWiaCount &&
                count(database, "wp_mobile_holder_key_history") == initialHolderHistory) {
                "replay rejection must commit zero issuance side effects"
            }
        } finally {
            commitWorker.shutdownNow()
        }
    } finally {
        pool.shutdownNow()
    }

    // An unconsumed legacy `:443` nonce can be consumed once, marking both canonical and legacy rows consumed.
    val openNonce = verifySignedIssuerNonce(signIssuerNonce("https://attest.example.bg:443", openJti), pinned, now)
    val committed = fixture.repository.commitMobileAttestation(
        unit = fixture.unit,
        nonce = null,
        now = now,
        signedNonce = openNonce,
        holderKeys = listOf(p256Jwk()),
    ) {
        MobileAttestation("valid-pg-ka", StatusIndexKind.KA_KEY_STORAGE_STATUS, StatusReference(config.kaStatusUri, 902, now.plusSeconds(3600)))
    }
    check(committed == "valid-pg-ka")
    check(count(database, "wp_signed_issuer_nonce", "replay_id='$legacyOpenReplayId' AND consumed=true") == 1L)
    check(count(database, "wp_signed_issuer_nonce", "replay_id='${openNonce.replayId}' AND consumed=true") == 1L)
    val secondFailure = runCatching {
        fixture.repository.commitMobileAttestation(
            unit = fixture.unit,
            nonce = null,
            now = now,
            signedNonce = openNonce,
            holderKeys = listOf(p256Jwk()),
        ) {
            MobileAttestation("second-pg-ka", StatusIndexKind.KA_KEY_STORAGE_STATUS, StatusReference(config.kaStatusUri, 903, now.plusSeconds(3600)))
        }
    }.exceptionOrNull()
    check(secondFailure is WalletProviderException && secondFailure.code == "WUA_NONCE_BINDING_MISMATCH")
    println("PROOF postgres-signed-nonce-default-port-upgrade legacy-consumed=rejected legacy-open=consumed-once-and-sealed")
}

private fun testOpaquePoaNonceAndMobileLockDeadlines(database: EmbeddedPostgres) {
    val fixture = seedFixture(database)
    val wallet = service(fixture.repository, fixture.lifecycleStore, TestKeyOperations(), fixture.clock)
    val config = testWalletProviderConfig(fixture.clock, postgresPidWorkload.public)
    val now = fixture.clock.instant()
    val opaque = SecureValues().challenge256()
    val expiresAt = now.plusSeconds(300)
    val callback = Json.objectOf(
        "poa_nonce" to Json.quote(opaque), "run_id" to Json.quote(config.runId),
        "issued_at" to Json.quote(now.toString()), "expires_at" to Json.quote(expiresAt.toString()),
    ).toByteArray(Charsets.UTF_8)
    val timestamp = now.epochSecond.toString()
    val signature = javax.crypto.Mac.getInstance("HmacSHA256").run {
        init(javax.crypto.spec.SecretKeySpec(config.issuerCallbackSecret, "HmacSHA256"))
        doFinal("$timestamp.".toByteArray(Charsets.US_ASCII) + callback)
    }
    val keys = List(30) { p256Jwk() }
    fun issuePoa(): IssuanceResult {
        val process = SecureValues().id128()
        val evidence = targetKeyEvidence(postgresDeviceAdapter, config.runId, fixture.unit.unitHandle,
            process, opaque, keys, now)
        return wallet.issue(IssueCommand(fixture.token, process, IssuanceKind.PROOF_OF_AGE,
            config.expectedIssuers.getValue(IssuanceKind.PROOF_OF_AGE), opaque, keys, "a".repeat(64), evidence))
    }
    check((runCatching { issuePoa() }.exceptionOrNull() as? WalletProviderException)?.code == "WUA_NONCE_BINDING_MISMATCH")
    val (digest, registeredExpiry) = wallet.handleIssuerNonceCallback(callback, timestamp, signature)
    check(registeredExpiry == expiresAt && fixture.repository.findPoaNonce(digest) != null)
    val issued = issuePoa()
    val ka = Json.parse(String(Encoding.decodeBase64Url(issued.ka.compactJwt.split('.')[1]))) as JsonValue.Object
    val wia = Json.parse(String(Encoding.decodeBase64Url(issued.wia.compactJwt.split('.')[1]))) as JsonValue.Object
    check(ka.string("nonce") == opaque && (ka.fields.getValue("attested_keys") as JsonValue.Array).values.size == 30)
    check("nonce" !in wia.fields)
    wallet.handleIssuerNonceCallback(callback, timestamp, signature)
    check(fixture.repository.findPoaNonce(digest) == null)
    check((runCatching { issuePoa() }.exceptionOrNull() as? WalletProviderException)?.code == "WUA_NONCE_BINDING_MISMATCH")

    for (boundary in listOf("nonce", "session", "teardown")) {
        val mobile = seedFixture(database)
        val started = mobile.clock.instant()
        val liveNonce = if (boundary == "nonce") nonce(mobile.unit, mobile.clock, "locked-nonce").copy(expiresAt = started.plusSeconds(1))
            .also { check(mobile.repository.saveNonce(it)) } else null
        val teardown = if (boundary == "teardown") started.plusSeconds(1) else Instant.MAX
        val deadline = liveNonce?.expiresAt ?: if (boundary == "session") mobile.unit.sessionExpiresAt else teardown
        DriverManager.getConnection(database.jdbcUrl, database.user, database.password).use { lock ->
            lock.autoCommit = false
            lock.prepareStatement("SELECT 1 FROM wp_unit WHERE unit_handle=? FOR UPDATE").use {
                it.setString(1, mobile.unit.unitHandle)
                it.executeQuery().use { rows -> check(rows.next()) }
            }
            val signed = java.util.concurrent.atomic.AtomicBoolean(false)
            Executors.newVirtualThreadPerTaskExecutor().use { workers ->
                val attempt = workers.submit<Throwable?> {
                    runCatching {
                        mobile.repository.commitMobileAttestation(mobile.unit, liveNonce, started,
                            currentTime = mobile.clock::instant, teardown = teardown) {
                            signed.set(true)
                            error("signing must not run after crossing $boundary")
                        }
                    }.exceptionOrNull()
                }
                try {
                    val waitBy = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
                    DriverManager.getConnection(database.jdbcUrl, database.user, database.password).use { observer ->
                        observer.createStatement().use { statement ->
                            while (true) {
                                val waiting = statement.executeQuery(
                                    "SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND query LIKE 'SELECT * FROM wp_unit WHERE unit_handle=%'",
                                ).use { it.next() }
                                if (waiting) break
                                check(System.nanoTime() < waitBy && !attempt.isDone)
                                Thread.sleep(10)
                            }
                        }
                    }
                    mobile.clock.advance(Duration.between(started, deadline))
                } finally {
                    lock.rollback()
                }
                check(attempt.get(5, TimeUnit.SECONDS) is WalletProviderException)
                check(!signed.get())
                if (liveNonce != null) check(mobile.repository.findNonce(liveNonce.receiptId)?.consumed == false)
            }
        }
    }

    // Finding 7: Post-lock teardown check AND teardown-erasure guard on registerPoaNonce!
    run {
        val raced = seedFixture(database)
        val start = raced.clock.instant()
        val teardownAt = start.plusSeconds(2)
        val delayedNonce = PoaIssuerNonce(poaNonceDigest(config.runId, SecureValues().challenge256()), start, start.plusSeconds(300))
        // 1. Post-lock clock crossing teardown rejects without inserting row!
        var ticks = 0
        val crossingFailure = runCatching {
            raced.repository.registerPoaNonce(
                delayedNonce, start,
                currentTime = { if (ticks++ == 0) teardownAt else teardownAt },
                teardown = teardownAt,
            )
        }.exceptionOrNull() as? WalletProviderException
        check(crossingFailure?.code == "WUA_ATTESTATION_EXPIRED")
        check(raced.repository.findPoaNonce(delayedNonce.digest) == null)
        // 2. After eraseAttestationRecovery(), a delayed nonce insert (even with clock < teardown) rejects!
        raced.repository.eraseAttestationRecovery()
        val postEraseNonce = PoaIssuerNonce(poaNonceDigest(config.runId, SecureValues().challenge256()), start, start.plusSeconds(300))
        val postEraseFailure = runCatching {
            raced.repository.registerPoaNonce(postEraseNonce, start, currentTime = { start }, teardown = teardownAt)
        }.exceptionOrNull() as? WalletProviderException
        check(postEraseFailure?.code == "WUA_ATTESTATION_EXPIRED")
        check(raced.repository.findPoaNonce(postEraseNonce.digest) == null)
        check(count(database, "wp_poa_issuer_nonce") == 0L)
    }
}

/** R23 #2, #9, #10, #11: Ordinary PID nonce handoff, final registered-nonce freshness, post-erasure nonce callback blocking, and V21 pre-upgrade mobile lineage isolation. */
private fun testR23PidNonceFreshnessTeardownAndV21LineageUpgrade(database: EmbeddedPostgres) {
    // 1. Finding #2: Ordinary PID opaque nonce callback -> issue (PID_MDOC & PID_SD_JWT_VC) + mobileKeyAttestation, single-use & domain-isolated.
    run {
        val fixture = seedFixture(database)
        val config = testWalletProviderConfig(fixture.clock, postgresPidWorkload.public)
        val wallet = service(fixture.repository, fixture.lifecycleStore, TestKeyOperations(), fixture.clock, config = config)
        val now = fixture.clock.instant()
        fun registerPidOpaque(value: String): Pair<String, Instant> {
            val expiresAt = now.plusSeconds(300)
            val body = Json.objectOf(
                "pid_nonce" to Json.quote(value), "run_id" to Json.quote(config.runId),
                "issued_at" to Json.quote(now.toString()), "expires_at" to Json.quote(expiresAt.toString()),
            ).toByteArray(Charsets.UTF_8)
            val ts = now.epochSecond.toString()
            val sig = javax.crypto.Mac.getInstance("HmacSHA256").run {
                init(javax.crypto.spec.SecretKeySpec(config.issuerCallbackSecret, "HmacSHA256"))
                doFinal("$ts.".toByteArray(Charsets.US_ASCII) + body)
            }
            return wallet.handleIssuerNonceCallback(body, ts, sig)
        }
        val mdocNonce = SecureValues().challenge256()
        val (digest1, exp1) = registerPidOpaque(mdocNonce)
        check(exp1 == now.plusSeconds(300) && fixture.repository.findPidNonce(digest1) != null)
        val processId = SecureValues().id128()
        val mdocKey = p256Jwk()
        val mdocEvidence = targetKeyEvidence(postgresDeviceAdapter, config.runId, fixture.unit.unitHandle, processId, mdocNonce, listOf(mdocKey), now)
        // Cross-domain: PID opaque nonce MUST NOT be accepted for PROOF_OF_AGE!
        val poaProcessId = SecureValues().id128()
        val poaKeys = List(30) { p256Jwk() }
        val poaCross = runCatching {
            wallet.issue(IssueCommand(fixture.token, poaProcessId, IssuanceKind.PROOF_OF_AGE,
                config.expectedIssuers.getValue(IssuanceKind.PROOF_OF_AGE), mdocNonce, poaKeys, "a".repeat(64),
                targetKeyEvidence(postgresDeviceAdapter, config.runId, fixture.unit.unitHandle, poaProcessId, mdocNonce, poaKeys, now)))
        }.exceptionOrNull() as? WalletProviderException
        check(poaCross?.code == "WUA_NONCE_BINDING_MISMATCH") {
            "PID opaque nonce must be rejected for PROOF_OF_AGE with WUA_NONCE_BINDING_MISMATCH, got $poaCross"
        }
        // PID_MDOC succeeds without any external driver callback!
        val issuedMdoc = wallet.issue(IssueCommand(fixture.token, processId, IssuanceKind.PID_MDOC,
            config.expectedIssuers.getValue(IssuanceKind.PID_MDOC), mdocNonce, listOf(mdocKey), "b".repeat(64), mdocEvidence))
        check(issuedMdoc.ka.compactJwt.isNotBlank() && fixture.repository.findPidNonce(digest1) == null)
        // Replay rejected!
        val replayProcessId = SecureValues().id128()
        val replayKey = p256Jwk()
        val replayEvidence = targetKeyEvidence(postgresDeviceAdapter, config.runId, fixture.unit.unitHandle, replayProcessId, mdocNonce, listOf(replayKey), now)
        val replay = runCatching {
            wallet.issue(IssueCommand(fixture.token, replayProcessId, IssuanceKind.PID_MDOC,
                config.expectedIssuers.getValue(IssuanceKind.PID_MDOC), mdocNonce, listOf(replayKey), "c".repeat(64), replayEvidence))
        }.exceptionOrNull() as? WalletProviderException
        check(replay?.code == "WUA_NONCE_BINDING_MISMATCH") {
            "replayed PID opaque nonce must fail with WUA_NONCE_BINDING_MISMATCH, got $replay"
        }
        // PID_SD_JWT_VC leg with second PID opaque nonce reuses same one-process WIA!
        val sdNonce = SecureValues().challenge256()
        registerPidOpaque(sdNonce)
        val sdKey = p256Jwk()
        val sdEvidence = targetKeyEvidence(postgresDeviceAdapter, config.runId, fixture.unit.unitHandle, processId, sdNonce, listOf(sdKey), now)
        val issuedSd = wallet.issue(IssueCommand(fixture.token, processId, IssuanceKind.PID_SD_JWT_VC,
            config.expectedIssuers.getValue(IssuanceKind.PID_SD_JWT_VC), sdNonce, listOf(sdKey), "d".repeat(64), sdEvidence))
        check(issuedSd.wia.compactJwt == issuedMdoc.wia.compactJwt)
        // Mobile KA path also accepts PID opaque nonce!
        val mobileNonce = SecureValues().challenge256()
        registerPidOpaque(mobileNonce)
        val unit = wallet.authenticateMobileCredentialAttestation("Bearer ${fixture.token}")
        val mobileKey = postgresKeyPair()
        val mobileProof = mobileKeyProofForPostgres(mobileKey, fixture.token, mobileNonce, now)
        val mobileKa = wallet.mobileKeyAttestation(unit, mobileNonce, listOf(mobileKey.public.toPostgresJwk()), listOf(mobileProof))
        check(mobileKa.isNotBlank())
    }

    // 2. Finding #9: Registered issuer nonce that expires inside commitIssuance before commit MUST be rejected!
    reset(database)
    run {
        val fixture = seedFixture(database)
        val config = testWalletProviderConfig(fixture.clock, postgresPidWorkload.public)
        val regNonce = nonce(fixture.unit, fixture.clock, "r23-freshness-check").copy(expiresAt = fixture.clock.instant().plusSeconds(10))
        check(fixture.repository.saveNonce(regNonce))
        val hookedRepo = JdbcWalletRepository(
            database.jdbcUrl, database.user, database.password,
            lifecycleStore = fixture.lifecycleStore,
            issuanceCommitHook = { fixture.clock.advance(Duration.ofSeconds(15)) },
        )
        val wallet = service(hookedRepo, fixture.lifecycleStore, TestKeyOperations(), fixture.clock, config = config)
        val processId = SecureValues().id128()
        val targetKey = p256Jwk()
        val cmd = issueCommand(fixture.token, processId, regNonce, targetKey)
        val failure = runCatching { wallet.issue(cmd) }.exceptionOrNull() as? WalletProviderException
        check(failure?.code == "WUA_ATTESTATION_EXPIRED") {
            "registered nonce expiring before commit must fail closed with WUA_ATTESTATION_EXPIRED, got $failure"
        }
        check(fixture.repository.findProcess(processId) == null && fixture.repository.findNonce(regNonce.receiptId)?.consumed == false)
    }

    // 3. Finding #10: Ordinary, signed, and PID opaque issuer nonce callbacks MUST all be blocked after teardown erasure!
    reset(database)
    run {
        val fixture = seedFixture(database)
        val nonceSigner = postgresKeyPair()
        val config = testWalletProviderConfig(
            fixture.clock, postgresPidWorkload.public,
            issuerNonceVerificationKeys = mapOf("https://pid.bg-open-wallet.test" to nonceSigner.public),
        )
        val wallet = service(fixture.repository, fixture.lifecycleStore, TestKeyOperations(), fixture.clock, config = config)
        val now = fixture.clock.instant()
        fixture.repository.eraseAttestationRecovery()

        fun signCallback(body: ByteArray): Pair<String, ByteArray> {
            val ts = now.epochSecond.toString()
            val sig = javax.crypto.Mac.getInstance("HmacSHA256").run {
                init(javax.crypto.spec.SecretKeySpec(config.issuerCallbackSecret, "HmacSHA256"))
                doFinal("$ts.".toByteArray(Charsets.US_ASCII) + body)
            }
            return ts to sig
        }
        // Ordinary issuer nonce callback -> blocked!
        val ordinaryBody = Json.objectOf(
            "account_handle" to Json.quote(fixture.unit.accountHandle),
            "issuance_kind" to Json.quote(IssuanceKind.PID_MDOC.name),
            "issuer" to Json.quote(config.expectedIssuers.getValue(IssuanceKind.PID_MDOC)),
            "maximum_credential_valid_until" to Json.quote(now.plusSeconds(3600).toString()),
            "nonce" to Json.quote(SecureValues().challenge256()),
            "session_handle" to Json.quote(fixture.unit.sessionHandle),
            "unit_handle" to Json.quote(fixture.unit.unitHandle),
        ).toByteArray(Charsets.UTF_8)
        val (ts1, sig1) = signCallback(ordinaryBody)
        check((runCatching { wallet.handleIssuerNonceCallback(ordinaryBody, ts1, sig1) }.exceptionOrNull() as? WalletProviderException)?.code == "WUA_ATTESTATION_EXPIRED")

        // Signed issuer nonce callback -> blocked!
        val signedToken = signJwsForPostgres(
            nonceSigner,
            Json.objectOf("alg" to Json.quote("ES256"), "typ" to Json.quote("bgow-issuer-nonce+jwt")),
            Json.objectOf(
                "iss" to Json.quote("https://pid.bg-open-wallet.test"),
                "jti" to Json.quote(SecureValues().id128()),
                "iat" to now.epochSecond.toString(),
                "exp" to now.plusSeconds(300).epochSecond.toString(),
            ),
        )
        val signedBody = Json.objectOf("signed_nonce" to Json.quote(signedToken)).toByteArray(Charsets.UTF_8)
        val (ts2, sig2) = signCallback(signedBody)
        check((runCatching { wallet.handleIssuerNonceCallback(signedBody, ts2, sig2) }.exceptionOrNull() as? WalletProviderException)?.code == "WUA_ATTESTATION_EXPIRED")

        // PID opaque nonce callback -> blocked!
        val pidBody = Json.objectOf(
            "pid_nonce" to Json.quote(SecureValues().challenge256()), "run_id" to Json.quote(config.runId),
            "issued_at" to Json.quote(now.toString()), "expires_at" to Json.quote(now.plusSeconds(300).toString()),
        ).toByteArray(Charsets.UTF_8)
        val (ts3, sig3) = signCallback(pidBody)
        check((runCatching { wallet.handleIssuerNonceCallback(pidBody, ts3, sig3) }.exceptionOrNull() as? WalletProviderException)?.code == "WUA_ATTESTATION_EXPIRED")

        check(count(database, "wp_issuer_nonce") == 0L && count(database, "wp_signed_issuer_nonce") == 0L && count(database, "wp_pid_issuer_nonce") == 0L)
    }

    // 4. Finding #11: Flyway V19 -> V20 -> V21 upgrade isolates pre-upgrade mobile issuance rows cleanly.
    run {
        val migrations = Path.of("src/main/resources/db/migration").toAbsolutePath()
        val schema = "wallet_v21_lineage_upgrade"
        fun flyway(target: String) = Flyway.configure()
            .dataSource(database.jdbcUrl, database.user, database.password)
            .locations("filesystem:$migrations")
            .schemas(schema).defaultSchema(schema).createSchemas(true).target(target).load()
        DriverManager.getConnection(database.jdbcUrl, database.user, database.password).use { conn ->
            conn.createStatement().use { it.execute("DROP SCHEMA IF EXISTS $schema CASCADE") }
        }
        flyway("19").migrate()
        val schemaJdbc = "${database.jdbcUrl}?currentSchema=$schema"
        val clock = PostgresClock()
        val now = clock.instant()
        val oldReplacedKey = postgresKeyPair()
        val oldUnusedKey = postgresKeyPair()
        val legacyUnitHandle = SecureValues().id128()
        val legacySessionHandle = SecureValues().id128()
        val legacyToken = SecureValues().sessionToken()
        val legacyPopKey = postgresKeyPair()
        val legacyWiaKey = DeviceKey(WalletProviderService.WIA_POP_HANDLE, legacyPopKey.public.toPostgresJwk())
        val legacyTarget1 = DeviceKey(MOBILE_TARGET_PREFIX + Encoding.sha256Hex(oldReplacedKey.public.toPostgresJwk().canonicalJson().toByteArray()), oldReplacedKey.public.toPostgresJwk(), now.plusSeconds(900))
        val legacyTarget2 = DeviceKey(MOBILE_TARGET_PREFIX + Encoding.sha256Hex(oldUnusedKey.public.toPostgresJwk().canonicalJson().toByteArray()), oldUnusedKey.public.toPostgresJwk(), now.plusSeconds(900))
        val encodedLegacyKeys = listOf(legacyWiaKey, legacyTarget1, legacyTarget2).joinToString(";") { k ->
            (listOf(k.handle, k.publicKey.x, k.publicKey.y) + listOfNotNull(k.expiresAt?.epochSecond?.toString())).joinToString(",")
        }
        DriverManager.getConnection(schemaJdbc, database.user, database.password).use { conn ->
            conn.prepareStatement(
                """INSERT INTO wp_unit(unit_handle,account_handle,state,credential_id,webauthn_x,webauthn_y,
                   sign_count,device_keys,session_handle,session_token_hash,activated_at,session_expires_at)
                   VALUES (?,?,'OPERATIONAL',?,?,?,1,?,?,?,?,?)""",
            ).use { st ->
                val web = p256Jwk()
                st.setString(1, legacyUnitHandle); st.setString(2, SecureValues().id128())
                st.setString(3, SecureValues().id128()); st.setString(4, web.x); st.setString(5, web.y)
                st.setString(6, encodedLegacyKeys); st.setString(7, legacySessionHandle)
                st.setString(8, Encoding.sha256Hex(legacyToken.toByteArray(Charsets.US_ASCII)))
                st.setString(9, now.toString()); st.setString(10, now.plusSeconds(3600).toString())
                st.executeUpdate()
            }
            for ((idx, pair) in listOf(oldReplacedKey to true, oldUnusedKey to false).withIndex()) {
                val (kp, used) = pair
                val canonical = kp.public.toPostgresJwk().canonicalJson()
                conn.prepareStatement(
                    """INSERT INTO wp_target_key(public_jwk,process_id,issuance_kind,mobile_unit,mobile_session,
                       mobile_issuer,mobile_nonce_lane,mobile_key_storage,mobile_user_authentication,replacement_used)
                       VALUES (?,?,'MOBILE_KA',?,?,'https://pid.bg-open-wallet.test','PID_MDOC','iso_18045_high','iso_18045_high',?)""",
                ).use { st ->
                    st.setString(1, canonical); st.setString(2, "legacy-proc-$idx")
                    st.setString(3, legacyUnitHandle); st.setString(4, legacySessionHandle); st.setBoolean(5, used)
                    st.executeUpdate()
                }
                conn.prepareStatement("INSERT INTO wp_mobile_holder_key_history(fingerprint) VALUES (?)").use { st ->
                    st.setString(1, Encoding.sha256Hex(canonical.toByteArray(Charsets.UTF_8))); st.executeUpdate()
                }
            }
        }
        // Apply V20 + V21 + V22!
        flyway("latest").migrate()
        DriverManager.getConnection(schemaJdbc, database.user, database.password).use { conn ->
            val epochs = mutableListOf<Long>()
            conn.createStatement().use { st ->
                st.executeQuery("SELECT mobile_issuance_epoch FROM wp_target_key WHERE issuance_kind='MOBILE_KA' ORDER BY mobile_issuance_epoch").use { rs ->
                    while (rs.next()) epochs += rs.getLong(1)
                }
            }
            check(epochs.size == 2 && epochs.all { it < 0L } && epochs.distinct().size == 2) {
                "V21 must assign distinct negative epochs to pre-upgrade MOBILE_KA rows, got $epochs"
            }
        }
        val lifecycleStore = JdbcLifecycleStore(schemaJdbc, database.user, database.password, clock)
        val repo = JdbcWalletRepository(schemaJdbc, database.user, database.password, lifecycleStore = lifecycleStore)
        val migratedUnit = checkNotNull(
            repo.findUnitBySessionTokenHash(Encoding.sha256Hex(legacyToken.toByteArray(Charsets.US_ASCII))),
        )
        WalletLifecycleService(clock, lifecycleStore, LifecycleReceiptAuthenticator(ByteArray(32) { 7 }))
            .registerActivatedUnit(migratedUnit)
        val wallet = service(repo, lifecycleStore, TestKeyOperations(), clock)
        val unit = wallet.authenticateMobileCredentialAttestation("Bearer $legacyToken")
        // Pre-upgrade unused key cannot be replaced across the V21 upgrade boundary!
        val legacyReplaceNonce = nonce(unit, clock, "legacy-replace-blocked").also { check(repo.saveNonce(it)) }
        val legacyBlocked = runCatching {
            wallet.mobileKeyAttestation(unit, legacyReplaceNonce.nonce, listOf(oldUnusedKey.public.toPostgresJwk()),
                listOf(mobileKeyProofForPostgres(oldUnusedKey, legacyToken, legacyReplaceNonce.nonce, now)))
        }.exceptionOrNull() as? WalletProviderException
        check(legacyBlocked?.code == "WUA_KEY_BINDING_MISMATCH")
        // Post-upgrade fresh key CAN be enrolled and replaced once despite the pre-upgrade replacement_used=true row!
        val freshKey = postgresKeyPair()
        val n1 = nonce(unit, clock, "post-v21-first").also { check(repo.saveNonce(it)) }
        val ka1 = wallet.mobileKeyAttestation(unit, n1.nonce, listOf(freshKey.public.toPostgresJwk()),
            listOf(mobileKeyProofForPostgres(freshKey, legacyToken, n1.nonce, now)))
        val refreshedUnit = wallet.authenticateMobileCredentialAttestation("Bearer $legacyToken")
        val n2 = nonce(refreshedUnit, clock, "post-v21-replace").also { check(repo.saveNonce(it)) }
        val ka2 = wallet.mobileKeyAttestation(refreshedUnit, n2.nonce, listOf(freshKey.public.toPostgresJwk()),
            listOf(mobileKeyProofForPostgres(freshKey, legacyToken, n2.nonce, now)))
        check(ka1.isNotBlank() && ka2.isNotBlank() && ka1 != ka2)
    }
    println("PROOF R23-#2/#9/#10/#11 pid_nonce=verified registered_freshness=enforced post_erasure_callbacks=blocked v21_lineage=isolated")
}

private fun seedFixture(
    database: EmbeddedPostgres,
    secondaryKeys: List<DeviceKey> = emptyList(),
    jdbcUrl: String = database.jdbcUrl,
    popKey: DeviceKey = DeviceKey(WalletProviderService.WIA_POP_HANDLE, p256Jwk()),
): PostgresFixture {
    val clock = PostgresClock()
    val lifecycleStore = JdbcLifecycleStore(jdbcUrl, database.user, database.password, clock)
    val repository = JdbcWalletRepository(jdbcUrl, database.user, database.password, lifecycleStore = lifecycleStore)
    val bootstrap = bootstrap(clock)
    check(repository.insertBootstrap(bootstrap))
    val token = SecureValues().sessionToken()
    val unit = unit(bootstrap, token, clock, popKey).let {
        it.copy(deviceKeys = it.deviceKeys + secondaryKeys.associateBy(DeviceKey::handle))
    }
    check(repository.commitActivation(bootstrap.attemptId, "b".repeat(64), unit).newlyCommitted)
    return PostgresFixture(database, clock, lifecycleStore, repository, unit, token)
}

private fun service(
    repository: WalletRepository,
    lifecycleStore: LifecycleStore,
    keys: KeyOperations,
    clock: Clock,
    statusOffset: Int = 0,
    statusCandidates: WalletStatusCandidates? = null,
    config: WalletProviderConfig = testWalletProviderConfig(clock, postgresPidWorkload.public),
    hardwareVerifier: HardwareDeviceEvidenceVerifier? = null,
): WalletProviderService {
    var status = 100 + statusOffset
    return WalletProviderService(
        repository,
        WebAuthnVerifier(clock),
        DeviceEvidenceVerifier(postgresDeviceAdapter.public),
        keys,
        config,
        clock,
        lifecycle = WalletLifecycleService(clock, lifecycleStore, LifecycleReceiptAuthenticator(ByteArray(32) { 7 })),
        statusCandidates = statusCandidates ?: defaultWalletStatusCandidates { status++ },
        hardwareDeviceEvidenceVerifier = hardwareVerifier,
    )
}

private fun bootstrap(clock: Clock) = Bootstrap(
    SecureValues().id128(), "binding-digest", SecureValues().id128(), SecureValues().id128(),
    SecureValues().challenge256(), SecureValues().challenge256(), clock.instant(), clock.instant().plusSeconds(300),
)

private fun unit(
    bootstrap: Bootstrap,
    token: String,
    clock: Clock,
    popKey: DeviceKey = DeviceKey(WalletProviderService.WIA_POP_HANDLE, p256Jwk()),
): UnitRecord {
    val recovery = p256Jwk()
    return UnitRecord(
        bootstrap.accountHandle,
        bootstrap.unitHandle,
        UnitState.OPERATIONAL,
        WebAuthnCredential(SecureValues().id128(), recovery, 0),
        mapOf(popKey.handle to popKey),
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
    val evidence = targetKeyEvidence(postgresDeviceAdapter, "AAAAAAAAAAAAAAAAAAAAAA", nonce.unitHandle, processId, nonce.nonce,
        listOf(target), nonce.issuedAt)
    return IssueCommand(
        token, processId, nonce.issuanceKind, nonce.issuer, nonce.nonce, listOf(target), Encoding.sha256Hex(inner.toByteArray()), evidence,
    )
}

private fun postgresKeyPair() = KeyPairGenerator.getInstance("EC").run {
    initialize(ECGenParameterSpec("secp256r1"))
    generateKeyPair()
}

private fun p256Jwk(): P256PublicJwk = postgresKeyPair().public.toPostgresJwk()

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
            paths.sorted(Comparator.comparingInt { it.fileName.toString().substringAfter('V').substringBefore("__").toInt() }).forEach { path ->
                val migration = Files.readString(path)
                if (path.fileName.toString() == "V6__wallet_status_rollover.sql") {
                    testStatusMigrationBackfillsIssuedReferences(database, migration)
                    reset(database, includeHardwareTables = false)
                } else {
                    connection.createStatement().use { it.execute(migration) }
                }
            }
        }
    }
}

private fun testStatusMigrationBackfillsIssuedReferences(database: EmbeddedPostgres, migration: String) {
    val fixture = seedFixture(database)
    val config = testWalletProviderConfig(fixture.clock, postgresPidWorkload.public)
    DriverManager.getConnection(database.jdbcUrl, database.user, database.password).use { connection ->
        connection.prepareStatement(
            """INSERT INTO wp_issuance_process
                SELECT 'legacy-process', account_handle, unit_handle, session_handle, 'issuer', 'PID_MDOC',
                    'wia-jwt', 'wia-digest', activated_at, session_expires_at, ?, 41, session_expires_at, '[]', '[]'
                FROM wp_unit WHERE unit_handle=?""",
        ).use { insert ->
            insert.setString(1, config.wiaStatusUri)
            insert.setString(2, fixture.unit.unitHandle)
            check(insert.executeUpdate() == 1)
        }
        connection.prepareStatement(
            """INSERT INTO wp_issuance_leg (process_id, issuance_kind, request_digest, state, ka_status_uri, ka_status_index, invalidated)
                VALUES ('legacy-process', 'PID_MDOC', 'legacy-request', 'COMMITTED', ?, 73, true)""",
        ).use { insert ->
            insert.setString(1, config.kaStatusUri)
            check(insert.executeUpdate() == 1)
        }
        connection.createStatement().use { statement ->
            statement.executeUpdate("INSERT INTO wp_status_index VALUES ('WIA', 41), ('KA', 73)")
            statement.execute(migration)
            statement.executeQuery("SELECT kind, list_uri, index_value FROM wp_status_index ORDER BY kind").use { rows ->
                check(rows.next() && rows.getString(1) == "KA" && rows.getString(2) == config.kaStatusUri && rows.getInt(3) == 73)
                check(rows.next() && rows.getString(1) == "WIA" && rows.getString(2) == config.wiaStatusUri && rows.getInt(3) == 41)
                check(!rows.next())
            }
        }
    }
    println("PROOF postgres-wallet-status-migration legacy-wia=preserved invalidated-legacy-ka=preserved")
}

/** R24 #12: Issuer nonce expiring while the DB transaction waits under lock MUST reject before commit for BOTH PID and PoA. */
private fun testR24IssuerNonceExpiryUnderDbLock(database: EmbeddedPostgres) {
    val fixture = seedFixture(database)
    val start = fixture.clock.instant()
    val teardownAt = start.plusSeconds(86_400)
    val expiresAt = start.plusSeconds(300)

    // 1. PoA nonce expires after lock acquisition (before commit) -> rejected and NOT stored.
    val poaNonce = PoaIssuerNonce(poaNonceDigest("AAAAAAAAAAAAAAAAAAAAAA", SecureValues().challenge256()), start, expiresAt)
    var poaTicks = 0
    val poaErr = runCatching {
        fixture.repository.registerPoaNonce(
            poaNonce, start,
            currentTime = { if (poaTicks++ == 0) start.plusSeconds(299) else expiresAt },
            teardown = teardownAt,
        )
    }.exceptionOrNull() as? WalletProviderException
    check(poaErr?.code == "WUA_ISSUER_NONCE_INVALID") { "PoA nonce expired before commit must fail, got $poaErr" }
    check(fixture.repository.findPoaNonce(poaNonce.digest) == null)
    check(count(database, "wp_poa_issuer_nonce") == 0L)

    // 2. PoA nonce already expired when lock is acquired -> rejected and NOT stored.
    val poaNonce2 = PoaIssuerNonce(poaNonceDigest("AAAAAAAAAAAAAAAAAAAAAA", SecureValues().challenge256()), start, expiresAt)
    val poaErr2 = runCatching {
        fixture.repository.registerPoaNonce(poaNonce2, start, currentTime = { expiresAt }, teardown = teardownAt)
    }.exceptionOrNull() as? WalletProviderException
    check(poaErr2?.code == "WUA_ISSUER_NONCE_INVALID")
    check(fixture.repository.findPoaNonce(poaNonce2.digest) == null)

    // 3. PID nonce expires after lock acquisition (before commit) -> rejected and NOT stored.
    val pidNonce = PidIssuerNonce(pidNonceDigest("AAAAAAAAAAAAAAAAAAAAAA", SecureValues().challenge256()), start, expiresAt)
    var pidTicks = 0
    val pidErr = runCatching {
        fixture.repository.registerPidNonce(
            pidNonce, start,
            currentTime = { if (pidTicks++ == 0) start.plusSeconds(299) else expiresAt },
            teardown = teardownAt,
        )
    }.exceptionOrNull() as? WalletProviderException
    check(pidErr?.code == "WUA_ISSUER_NONCE_INVALID") { "PID nonce expired before commit must fail, got $pidErr" }
    check(fixture.repository.findPidNonce(pidNonce.digest) == null)
    check(count(database, "wp_pid_issuer_nonce") == 0L)

    // 4. PID nonce already expired when lock is acquired -> rejected and NOT stored.
    val pidNonce2 = PidIssuerNonce(pidNonceDigest("AAAAAAAAAAAAAAAAAAAAAA", SecureValues().challenge256()), start, expiresAt)
    val pidErr2 = runCatching {
        fixture.repository.registerPidNonce(pidNonce2, start, currentTime = { expiresAt }, teardown = teardownAt)
    }.exceptionOrNull() as? WalletProviderException
    check(pidErr2?.code == "WUA_ISSUER_NONCE_INVALID")
    check(fixture.repository.findPidNonce(pidNonce2.digest) == null)

    // 5. Non-expired PID and PoA nonces still commit cleanly.
    fixture.repository.registerPoaNonce(poaNonce, start, currentTime = { start.plusSeconds(10) }, teardown = teardownAt)
    fixture.repository.registerPidNonce(pidNonce, start, currentTime = { start.plusSeconds(10) }, teardown = teardownAt)
    check(fixture.repository.findPoaNonce(poaNonce.digest) != null)
    check(fixture.repository.findPidNonce(pidNonce.digest) != null)
    println("PROOF R24-#12 poa_and_pid_nonce_expiry_rechecked_under_lock_before_commit=true")
}

private fun reset(database: EmbeddedPostgres, includeHardwareTables: Boolean = true) {
    DriverManager.getConnection(database.jdbcUrl, database.user, database.password).use { connection ->
        connection.createStatement().use {
            val hardwareTables = if (includeHardwareTables) {
                ",wallet_app_attest_challenges,wallet_app_attest_credentials,wp_unit_session_challenge"
            } else ""
            val mobileTables = if (includeHardwareTables) ",wp_mobile_holder_key_history,wp_mobile_wia_status,wp_signed_issuer_nonce,wp_poa_issuer_nonce,wp_pid_issuer_nonce,wp_teardown_erasure" else ""
            it.execute("TRUNCATE wp_rights_intake_inbox,wp_w2w_provision_attempt,wp_w2w_reader_key,wp_w2w_fixture,wp_recovery_enrollment,wp_cleanup,wp_target_key,wp_issuance_leg,wp_issuance_process,wp_status_index,wp_issuer_nonce,wp_lifecycle_outbox,wp_unit,wp_bootstrap$hardwareTables$mobileTables")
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

private fun signJwsForPostgres(key: java.security.KeyPair, headerJson: String, payloadJson: String): String {
    val header = Encoding.base64Url(headerJson.toByteArray(StandardCharsets.UTF_8))
    val payload = Encoding.base64Url(payloadJson.toByteArray(StandardCharsets.UTF_8))
    val input = "$header.$payload"
    val signature = Signature.getInstance("SHA256withECDSAinP1363Format").run {
        initSign(key.private)
        update(input.toByteArray(Charsets.US_ASCII))
        Encoding.base64Url(sign())
    }
    return "$input.$signature"
}

private fun mobileKeyProofForPostgres(key: java.security.KeyPair, token: String, nonce: String, now: Instant): String =
    signJwsForPostgres(
        key,
        """{"alg":"ES256","typ":"bgow-wallet-key-proof+jwt"}""",
        Json.objectOf(
            "ath" to Json.quote(Encoding.base64Url(Encoding.sha256(token.toByteArray(Charsets.US_ASCII)))),
            "iat" to now.epochSecond.toString(),
            "exp" to (now.epochSecond + 60).toString(),
            "nonce" to Json.quote(nonce),
        ),
    )

fun main(args: Array<String>) = walletProviderPostgresTest(args)
