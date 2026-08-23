package bg.openwallet.walletprovider

import io.ktor.server.cio.CIO
import io.ktor.server.engine.embeddedServer
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import java.time.Clock
import java.time.Instant

/** Manual host-orchestrated proof: start PostgreSQL, observe ready, stop it, then signal this process. */
fun databaseStopReadinessProbe(args: Array<String>) {
    require(args.size == 5) { "jdbc-url user password port stop-signal are required" }
    val repository = JdbcWalletRepository(args[0], args[1], args[2])
    val keyPair = KeyPairGenerator.getInstance("EC").run {
        initialize(ECGenParameterSpec("secp256r1"))
        generateKeyPair()
    }
    val clock = Clock.systemUTC()
    val service = WalletProviderService(
        repository,
        WebAuthnVerifier(clock),
        DeviceEvidenceVerifier(keyPair.public),
        TestKeyOperations(),
        testWalletProviderConfig(clock),
        clock,
    )
    check(service.ready())
    val server = embeddedServer(CIO, port = args[3].toInt(), host = "0.0.0.0") { walletProviderApi(service) }
    server.start(wait = false)
    println("READY_BEFORE_DATABASE_STOP")
    val signal = Path.of(args[4])
    repeat(600) {
        if (Files.exists(signal)) {
            check(!service.ready())
            println("NOT_READY_AFTER_DATABASE_STOP")
            server.stop(100, 1_000)
            return
        }
        Thread.sleep(100)
    }
    error("database-stop signal timed out")
}

fun main(args: Array<String>) = databaseStopReadinessProbe(args)
