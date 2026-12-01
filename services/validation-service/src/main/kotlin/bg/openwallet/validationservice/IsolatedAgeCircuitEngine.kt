package bg.openwallet.validationservice

import java.io.DataOutputStream
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.util.Base64
import java.util.HexFormat
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit

/**
 * Launches an admitted JVM proof worker in the validation execution unit. The
 * deployment supplies its read-only worker JAR, including the native verifier.
 * The Longfellow worker uses the java.base runtime built alongside that JAR.
 * The worker receives the verified circuit, transcript and proof on stdin and
 * emits exactly one byte (1 valid, 0 invalid) before successful exit.
 */
class IsolatedAgeCircuitEngine @JvmOverloads constructor(
    private val javaExecutable: Path,
    private val workerJar: Path,
    private val workerSha256: String,
    /** Document signer from the independently admitted age mdoc issuer configuration. */
    issuerCertificate: X509Certificate? = null,
) : AgeCircuitEngine {
    private val workerArguments = issuerCertificate?.encoded?.let {
        require(it.size in 1..8192)
        listOf(Base64.getEncoder().encodeToString(it))
    }.orEmpty()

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
        val scratch = Files.createTempDirectory("bgow-age-worker-")
        val process = try {
            startWorker(scratch)
        } catch (e: Exception) {
            Files.deleteIfExists(scratch)
            throw e
        }
        val exited = process.onExit()
        // Multipaz extracts its JNI library here. Reap it even when the JVM is killed.
        exited.thenRun {
            runCatching { scratch.toFile().deleteRecursively() }
        }
        return executeWorkerProcess(process, circuit, proof, transcript)
    }

    internal fun executeWorkerProcess(
        process: Process,
        circuit: ByteArray,
        proof: ByteArray,
        transcript: ByteArray,
        timeoutMillis: Long = 5_000,
    ): Boolean {
        val exited = process.onExit()
        var writer: FutureTask<Unit>? = null
        try {
            // Drain cancellation through the coordinator even if the worker stops reading its input.
            writer = FutureTask {
                DataOutputStream(process.outputStream.buffered()).use { output ->
                    output.writeLong(AGE_PROOF_WORKER_MAGIC)
                    for (bytes in listOf(circuit, transcript, proof)) {
                        output.writeInt(bytes.size)
                        output.write(bytes)
                    }
                }
            }
            Thread.ofVirtual().start(writer)
            check(process.waitFor(timeoutMillis, TimeUnit.MILLISECONDS) && process.exitValue() == 0)
            writer.get(50, TimeUnit.MILLISECONDS)
            return process.inputStream.use { output ->
                val finding = output.read()
                check(finding in 0..1 && output.read() == -1)
                finding == 1
            }
        } finally {
            writer?.cancel(true)
            if (process.isAlive) {
                runCatching { process.destroyForcibly() }
                runCatching { exited.join() }
            }
            runCatching { process.outputStream.close() }
            runCatching { process.inputStream.close() }
            runCatching { process.errorStream.close() }
        }
    }

    private fun startWorker(scratch: Path): Process =
        ProcessBuilder(
            "/usr/bin/prlimit", "--as=536870912", "--cpu=5", "--",
            javaExecutable.toString(), "-Xms8m", "-Xmx36m", "-Xss256k", "-Xint", "-Xshare:off", "-XX:+UseSerialGC",
            "-XX:ActiveProcessorCount=1", "-XX:MaxMetaspaceSize=20m", "-XX:CompressedClassSpaceSize=16m",
            "-XX:ReservedCodeCacheSize=4m", "-XX:-UsePerfData", "-XX:+DisableAttachMechanism", "-Xlog:all=warning:stderr",
            "-XX:ErrorFile=/dev/null", "-XX:-CreateCoredumpOnCrash", "-XX:-DumpReplayDataOnError",
            "-Djava.io.tmpdir=$scratch",
            "--enable-native-access=ALL-UNNAMED", "-jar", workerJar.toString(), *workerArguments.toTypedArray(),
        ).redirectError(ProcessBuilder.Redirect.DISCARD).apply {
            environment().clear()
            // glibc can otherwise map the entire host locale archive into the worker.
            environment()["LANG"] = "C"
            environment()["MALLOC_ARENA_MAX"] = "1"
        }.start()

    private fun admitWorker() {
        check(Files.isRegularFile(workerJar) && Files.size(workerJar) in 1..67_108_864)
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
        check(HexFormat.of().formatHex(digest.digest()) == workerSha256) { "age verifier worker digest mismatch" }
    }
}
