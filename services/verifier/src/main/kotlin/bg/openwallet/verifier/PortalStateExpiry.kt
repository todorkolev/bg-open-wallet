package bg.openwallet.verifier

import java.nio.file.Path
import java.time.Clock

/** Run independently of the verifier when its state survives a JVM exit. */
fun main(args: Array<String>) {
    require(args.size == 2) { "usage: PortalStateExpiryKt STATE_DIRECTORY RUN_ID" }
    watchPortalStateExpiry(Path.of(args[0]), args[1])
}

internal fun watchPortalStateExpiry(directory: Path, runId: String) {
    val clock = Clock.systemUTC()
    while (true) {
        PortalStateFile.sweepExpired(directory, runId, clock.instant())
        Thread.sleep(1000)
    }
}
