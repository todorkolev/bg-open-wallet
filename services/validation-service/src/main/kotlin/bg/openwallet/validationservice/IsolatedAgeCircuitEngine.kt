package bg.openwallet.validationservice

import java.io.DataOutputStream
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.HexFormat
import java.util.concurrent.TimeUnit

/**
 * Launches an admitted JVM proof worker in the validation execution unit. The
 * deployment supplies its read-only worker JAR, including the native verifier.
 * The worker receives the verified circuit, transcript and proof on stdin and
 * emits exactly one byte (1 valid, 0 invalid) before successful exit.
 */
class IsolatedAgeCircuitEngine(
    private val javaExecutable: Path,
    private val workerJar: Path,
    private val workerSha256: String,
) : AgeCircuitEngine {
    init {
        require(javaExecutable.isAbsolute && Files.isExecutable(javaExecutable))
        require(workerJar.isAbsolute && workerSha256.matches(Regex("[a-f0-9]{64}")))
        admitWorker()
    }

    override fun loadVerifiedCircuit(bytes: ByteArray): LoadedAgeCircuit {
        val installedCircuit = bytes.copyOf()
        return LoadedAgeCircuit { proof, transcript -> runWorker(installedCircuit, proof, transcript) }
    }

    private fun runWorker(circuit: ByteArray, proof: ByteArray, transcript: ByteArray): Boolean {
        admitWorker()
        val process = ProcessBuilder(
            "/usr/bin/prlimit", "--as=536870912", "--cpu=5", "--",
            javaExecutable.toString(), "-Xms12m", "-Xmx96m", "-Xss256k", "-Xint", "-Xshare:off", "-XX:+UseSerialGC",
            "-XX:ActiveProcessorCount=1", "-XX:MaxMetaspaceSize=48m", "-XX:CompressedClassSpaceSize=16m",
            "-XX:ReservedCodeCacheSize=8m", "-XX:-UsePerfData", "-XX:+DisableAttachMechanism",
            "-XX:ErrorFile=/dev/null", "-XX:-CreateCoredumpOnCrash", "-XX:-DumpReplayDataOnError",
            "--enable-native-access=ALL-UNNAMED", "-jar", workerJar.toString(),
        ).redirectError(ProcessBuilder.Redirect.DISCARD).apply {
            environment().clear()
            environment()["LANG"] = "C.UTF-8"
            environment()["MALLOC_ARENA_MAX"] = "1"
        }.start()
        try {
            // Drain cancellation through the coordinator even if the worker stops reading its input.
            val writer = java.util.concurrent.FutureTask {
                DataOutputStream(process.outputStream.buffered()).use { output ->
                    output.writeLong(0x42474f5741474531L) // BGOWAGE1
                    for (bytes in listOf(circuit, transcript, proof)) {
                        output.writeInt(bytes.size)
                        output.write(bytes)
                    }
                }
            }
            Thread.ofVirtual().start(writer)
            check(process.waitFor(5, TimeUnit.SECONDS) && process.exitValue() == 0)
            writer.get(50, TimeUnit.MILLISECONDS)
            return process.inputStream.use { output ->
                val finding = output.read()
                check(finding in 0..1 && output.read() == -1)
                finding == 1
            }
        } finally {
            if (process.isAlive) process.destroyForcibly()
        }
    }

    private fun admitWorker() {
        require(Files.isRegularFile(workerJar) && Files.size(workerJar) in 1..67_108_864)
        val digest = MessageDigest.getInstance("SHA-256")
        Files.newInputStream(workerJar).use { input ->
            val buffer = ByteArray(8192)
            while (true) {
                check(!Thread.currentThread().isInterrupted)
                val count = input.read(buffer)
                if (count == -1) break
                digest.update(buffer, 0, count)
            }
        }
        require(HexFormat.of().formatHex(digest.digest()) == workerSha256) { "age verifier worker digest mismatch" }
    }
}
