package bg.openwallet.walletprovider

import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.sql.DriverManager
import java.time.Clock
import java.time.Duration
import java.time.Instant

fun lifecycleProcessProbe(args: Array<String>) {
    require(args.size == 4) { "expected phase|jdbc-url|user|password" }
    val (phase, jdbcUrl, user, password) = args
    val clock = Clock.fixed(Instant.parse("2026-07-22T12:00:00Z"), java.time.ZoneOffset.UTC)
    val secret = ByteArray(32) { (it + 11).toByte() }
    val service = jdbcLifecycleService(jdbcUrl, user, password, clock, secret)
    when (phase) {
        "seed" -> seedProcess(service, clock, jdbcUrl, user, password)
        "verify" -> verifyProcess(service, jdbcUrl, user, password)
        else -> error("unknown phase")
    }
}

private fun seedProcess(
    service: WalletLifecycleService,
    clock: Clock,
    jdbcUrl: String,
    user: String,
    password: String,
) {
    val key = KeyPairGenerator.getInstance("EC").run {
        initialize(ECGenParameterSpec("secp256r1"))
        generateKeyPair()
    }
    val point = (key.public as ECPublicKey).w
    val credential = WebAuthnCredential(
        "process-factor", P256PublicJwk(
            Encoding.base64Url(point.affineX.processFixed32()), Encoding.base64Url(point.affineY.processFixed32()),
        ), 0,
    )
    DriverManager.getConnection(jdbcUrl, user, password).use { connection ->
        connection.prepareStatement(
            """INSERT INTO wp_unit(account_handle,unit_handle,state,credential_id,webauthn_x,webauthn_y,sign_count,
                device_keys,session_handle,session_token_hash,activated_at,session_expires_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
        ).use { statement ->
            statement.setString(1, "process-account")
            statement.setString(2, "process-unit")
            statement.setString(3, UnitState.OPERATIONAL.name)
            statement.setString(4, credential.credentialId)
            statement.setString(5, credential.publicKey.x)
            statement.setString(6, credential.publicKey.y)
            statement.setLong(7, credential.signCount)
            statement.setString(8, "process-key")
            statement.setString(9, "process-session")
            statement.setString(10, "process-session-hash")
            statement.setString(11, clock.instant().toString())
            statement.setString(12, clock.instant().plus(Duration.ofMinutes(15)).toString())
            check(statement.executeUpdate() == 1)
        }
    }
    service.registerUnit(
        LifecycleUnit(
            "process-account", "process-unit", "process-device", UnitState.OPERATIONAL,
            setOf(AccountApprovedPublicKey("process-key", "process-public")),
            setOf(AccountApprovedAttestation("process-attestation", "process-key")), credential,
        ),
    )
    val expires = clock.instant().plus(Duration.ofDays(31))
    service.registerStatusSource(
        "process-unit", StatusIndexRef(StatusIndexKind.WIA_CLIENT_STATUS, "https://status.bg-open-wallet.test/wia/process", 701, expires),
    )
    service.registerStatusSource(
        "process-unit", StatusIndexRef(StatusIndexKind.KA_KEY_STORAGE_STATUS, "https://status.bg-open-wallet.test/ka/process", 702, expires),
    )
    service.registerOpaqueCertificateHandle("process-unit", "process-certificate")
    val challenge = service.issueChallenge("process-account", "process-unit", "process-source")
    val client = Json.objectOf(
        "challenge" to Json.quote(challenge.challenge), "crossOrigin" to "false",
        "origin" to Json.quote("https://selfcare.bg-open-wallet.test"), "type" to Json.quote("webauthn.get"),
    ).toByteArray(StandardCharsets.UTF_8)
    val auth = Encoding.sha256("selfcare.bg-open-wallet.test".toByteArray(StandardCharsets.UTF_8)) +
        byteArrayOf(0x05) + ByteBuffer.allocate(4).putInt(1).array()
    val signature = Signature.getInstance("SHA256withECDSA").run {
        initSign(key.private)
        update(auth + Encoding.sha256(client))
        sign()
    }
    val result = service.terminalize(
        TerminalCommand(
            "process-terminal", HolderAssertion(
                "process-request", "process-unit", "process-account", "process-factor", challenge.challengeId,
                "process-source", client, auth, signature,
            ), "process-binding",
        ),
    )
    check(result.state == UnitState.REVOKED && result.progress == TerminalProgress.TERMINAL_COMMITTED)
    println("PROCESS_1 terminal_state=${result.state} progress=${result.progress} source_rows=${result.sourceOutbox.size} certificate_rows=${result.certificateOutbox.size}")
}

private fun verifyProcess(service: WalletLifecycleService, jdbcUrl: String, user: String, password: String) {
    val result = service.terminalStatus("process-terminal")
    check(service.unit("process-unit")?.state == UnitState.REVOKED)
    check(result.progress == TerminalProgress.TERMINAL_COMMITTED)
    check(result.pendingReasons.size == 3)
    val (walletState, rows) = DriverManager.getConnection(jdbcUrl, user, password).use { connection ->
        val walletState = connection.prepareStatement("SELECT state FROM wp_unit WHERE unit_handle=?").use {
            it.setString(1, "process-unit")
            it.executeQuery().use { resultSet ->
                check(resultSet.next())
                resultSet.getString(1)
            }
        }
        val rows = connection.prepareStatement("SELECT row_kind,status FROM wp_lifecycle_outbox WHERE command_id=? ORDER BY row_kind,subject").use {
            it.setString(1, "process-terminal")
            it.executeQuery().use { resultSet ->
                buildList {
                    while (resultSet.next()) add(resultSet.getString(1) to resultSet.getString(2))
                }
            }
        }
        walletState to rows
    }
    check(walletState == UnitState.REVOKED.name)
    check(rows.size == 4 && rows.count { it.second == "PENDING" || it.second == "QUEUED" } == 4)
    println("PROCESS_2 restart_terminal_state=${result.state} wallet_repository_state=$walletState progress=${result.progress} outbox_rows=${rows.size} pending_rows=${result.pendingReasons.size} completion_blocked=true stores_agree=true")
}

private fun BigInteger.processFixed32(): ByteArray {
    val raw = toByteArray()
    return when {
        raw.size == 32 -> raw
        raw.size == 33 && raw[0] == 0.toByte() -> raw.copyOfRange(1, 33)
        raw.size < 32 -> ByteArray(32 - raw.size) + raw
        else -> error("P-256 coordinate overflow")
    }
}

fun main(args: Array<String>) = lifecycleProcessProbe(args)
