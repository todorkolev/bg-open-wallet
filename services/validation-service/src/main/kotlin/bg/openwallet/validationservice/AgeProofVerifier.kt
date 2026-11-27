package bg.openwallet.validationservice

import java.io.ByteArrayInputStream
import java.io.InputStream
import java.net.URI
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets.UTF_8
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.util.concurrent.Callable
import java.util.concurrent.FutureTask
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.CancellationException
import java.util.concurrent.ExecutionException
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.Semaphore
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

const val AGE_PROOF_PROFILE = "bg.openwallet.zkp.age-over-18.mdoc"
const val AGE_PROOF_REQUEST_LIMIT = 1_048_576
const val AGE_PROOF_BYTES_LIMIT = 524_288
private const val UNSUPPORTED_CONTEXT = "UNSUPPORTED_IN_CURRENT_CONTEXT"

data class AgeProofPolicy(
    val circuitSha256: String,
    val definitionSha256: String,
    val stateSha256: String,
    val deploymentSha256: String,
    val parameterVersion: String,
    val effectiveAt: Instant,
    val expiresAt: Instant,
    val timeout: Duration = Duration.ofSeconds(5),
    val concurrency: Int = 1,
) {
    init {
        require(listOf(circuitSha256, definitionSha256, stateSha256, deploymentSha256).all {
            it.matches(Regex("[a-f0-9]{64}"))
        })
        require(parameterVersion.length in 1..128 && effectiveAt < expiresAt)
        require(timeout > Duration.ZERO && timeout <= Duration.ofSeconds(5) && concurrency in 1..4)
    }
}

data class AgeProofContext(
    val requestId: String,
    val audience: String,
    val nonce: String,
    val origin: String,
    val signedRequestSha256: String,
    val createdAt: Instant,
    val expiresAt: Instant,
) {
    init {
        val uri = URI(origin)
        require(uri.scheme == "https" && uri.host != null && origin == "https://${uri.host}")
        require(listOf(requestId, nonce).all { it.matches(Regex("[A-Za-z0-9_-]{43}")) })
        require(signedRequestSha256.matches(Regex("[a-f0-9]{64}")) && audience.length in 1..256)
        require(expiresAt > createdAt && expiresAt <= createdAt.plusSeconds(300))
    }
}

data class AgeProofFindings(
    val proofCryptography: String = "VALID",
    val holderBinding: String = "EXPERIMENTAL_NOT_APPROVED",
    val status: String = "NOT_EVALUATED_SYNTHETIC_ONLY",
    val overall: String = "NON_PRODUCTION",
) {
    init {
        require(proofCryptography == "VALID" && holderBinding == "EXPERIMENTAL_NOT_APPROVED" &&
            status == "NOT_EVALUATED_SYNTHETIC_ONLY" && overall == "NON_PRODUCTION")
    }
}

class AgeProofResult internal constructor(
    val outcome: ValidationOutcome,
    val reason: String,
    val predicate: Boolean? = null,
    val findings: AgeProofFindings? = null,
)

/** Exact preverified type-separated issuer inputs resolved without a lookup by holder or proof. */
enum class AgeProofInputState { CURRENT, STALE, UNKNOWN, REVOKED }

/** The release-selected engine loads each verified circuit once and verifies the exact public transcript.
 * The isolated engine runtime owns the native memory ceiling and must stop on interruption.
 */
interface AgeCircuitEngine {
    fun loadVerifiedCircuit(bytes: ByteArray): LoadedAgeCircuit
}

fun interface LoadedAgeCircuit {
    fun verify(proof: ByteArray, publicTranscript: ByteArray): Boolean
}

/** Exposes only the fixed experimental age predicate. There is no backend witness or prover. */
class AgeProofVerifier(
    private val clock: Clock,
    val policy: AgeProofPolicy,
    installedCircuits: Map<String, ByteArray>,
    engine: AgeCircuitEngine,
    private val inputState: () -> AgeProofInputState,
) : AutoCloseable {
    private val circuit: LoadedAgeCircuit
    private val workers: ThreadPoolExecutor
    private val permits = Semaphore(policy.concurrency)
    private val consumed = mutableMapOf<String, Instant>()

    init {
        require(installedCircuits.keys == setOf(policy.circuitSha256)) { "age circuit inventory differs from deployment policy" }
        val source = installedCircuits.getValue(policy.circuitSha256)
        require(source.size in 1..64 * 1024 * 1024) { "invalid installed circuit size" }
        val snapshot = source.copyOf()
        require(Digests.sha256Hex(snapshot) == policy.circuitSha256) { "installed age circuit digest mismatch" }
        circuit = engine.loadVerifiedCircuit(snapshot)
        workers = ThreadPoolExecutor(policy.concurrency, policy.concurrency, 0, TimeUnit.SECONDS,
            ArrayBlockingQueue(policy.concurrency), { task -> Thread(task, "age-proof-verifier").apply { isDaemon = true } })
    }

    fun ready(): Boolean = !workers.isShutdown && clock.instant() in policy.effectiveAt..<policy.expiresAt

    fun verify(context: AgeProofContext, bytes: ByteArray): AgeProofResult =
        verify(context, bytes.size, ByteArrayInputStream(bytes))

    /** Does not read an oversized body or enqueue work when all slots are busy. */
    fun verify(context: AgeProofContext, requestBytes: Int, input: InputStream): AgeProofResult {
        val start = System.nanoTime()
        if (requestBytes !in 1..AGE_PROOF_REQUEST_LIMIT || Thread.currentThread().isInterrupted ||
            workers.isShutdown || !permits.tryAcquire()
        ) return unsupported()
        val started = java.util.concurrent.atomic.AtomicBoolean()
        val callable = Callable {
            started.set(true)
            try {
                verifyBounded(context, requestBytes, input)
            } finally {
                permits.release()
            }
        }
        val future = object : FutureTask<AgeProofResult>(callable) {
            override fun run() {
                try {
                    super.run()
                } finally {
                    if (!started.get()) permits.release()
                }
            }
        }
        try {
            workers.execute(future)
        } catch (_: RejectedExecutionException) {
            permits.release()
            return unsupported()
        }
        return try {
            val result = future.get((policy.timeout.toNanos() - (System.nanoTime() - start)).coerceAtLeast(0), TimeUnit.NANOSECONDS)
            if (System.nanoTime() - start >= policy.timeout.toNanos()) unsupported() else result
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            unsupported()
        } catch (_: TimeoutException) {
            unsupported()
        } catch (_: CancellationException) {
            unsupported()
        } catch (_: ExecutionException) {
            unsupported()
        } finally {
            // Interrupt running work. A timed-out engine still occupies its slot until it exits.
            if (!future.isDone) future.cancel(true)
        }
    }

    private fun verifyBounded(context: AgeProofContext, requestBytes: Int, input: InputStream): AgeProofResult {
        val now = clock.instant()
        if (now !in policy.effectiveAt..<policy.expiresAt || now !in context.createdAt..<context.expiresAt)
            return invalid("AGE_PROOF_STALE")
        val replay = claimOnce(context, now)
        if (replay != null) return replay
        when (inputState()) {
            AgeProofInputState.CURRENT -> Unit
            AgeProofInputState.REVOKED -> return invalid("AGE_PROOF_INPUT_REVOKED")
            AgeProofInputState.STALE, AgeProofInputState.UNKNOWN -> return invalid("AGE_PROOF_INPUT_STALE")
        }

        val wire = AgeProofWire(input, requestBytes)
        return try {
            wire.array(13)
            if (wire.text() != AGE_PROOF_PROFILE) return AgeProofResult(ValidationOutcome.UNSUPPORTED, "UNSUPPORTED_PROFILE")
            if (wire.number() != 1 || wire.text() != policy.parameterVersion) return invalid("AGE_PROOF_PARAMETER_MISMATCH")
            if (wire.text() != policy.circuitSha256) return invalid("AGE_PROOF_CIRCUIT_MISMATCH")
            if (wire.text() != policy.definitionSha256 || wire.text() != policy.stateSha256 ||
                wire.text() != policy.deploymentSha256
            ) return invalid("AGE_PROOF_POLICY_MISMATCH")
            if (wire.text() != context.requestId || wire.text() != context.origin || wire.text() != context.audience ||
                wire.text() != context.nonce || wire.text() != context.signedRequestSha256
            ) return invalid("AGE_PROOF_BINDING_MISMATCH")
            val proof = wire.proof()
            try {
                wire.finish()
                val verified = circuit.verify(proof, ageProofTranscript(policy, context))
                if (Thread.currentThread().isInterrupted) unsupported()
                else if (!verified) invalid("AGE_PROOF_CRYPTOGRAPHY_INVALID")
                else AgeProofResult(ValidationOutcome.INDETERMINATE, "AGE_PROOF_NON_PRODUCTION", true, AgeProofFindings())
            } finally { proof.fill(0) }
        } catch (_: AgeProofLimit) {
            unsupported()
        } catch (_: IllegalArgumentException) {
            invalid("AGE_PROOF_MALFORMED_CBOR")
        }
    }

    @Synchronized
    private fun claimOnce(context: AgeProofContext, now: Instant): AgeProofResult? {
        consumed.entries.removeIf { !now.isBefore(it.value) }
        val key = Digests.sha256Hex(context.requestId.toByteArray(UTF_8))
        if (key in consumed) return invalid("AGE_PROOF_REPLAY")
        if (consumed.size >= 4096) return unsupported()
        consumed[key] = context.expiresAt
        return null
    }

    override fun close() {
        workers.shutdownNow()
        synchronized(this) { consumed.clear() }
    }

    private fun invalid(reason: String) = AgeProofResult(ValidationOutcome.INVALID, reason)
    private fun unsupported() = AgeProofResult(ValidationOutcome.UNSUPPORTED, UNSUPPORTED_CONTEXT)
}

/** BGOWAGE1 transcript: authenticated request epoch second followed by the length-prefixed public fields. */
internal fun ageProofTranscript(policy: AgeProofPolicy, context: AgeProofContext): ByteArray {
    val fields = listOf(
        "BGOW_AGE_AT_LEAST_18_V1", AGE_PROOF_PROFILE, "1", AGE_MDOC_TYPE, "ISSUER_DERIVED_age_over_18_EQUALS_true",
        policy.parameterVersion, policy.circuitSha256, policy.definitionSha256, policy.stateSha256, policy.deploymentSha256,
        context.requestId, context.origin, context.audience, context.nonce, context.signedRequestSha256,
    ).joinToString(separator = "") { "${it.toByteArray(UTF_8).size}:$it" }.toByteArray(UTF_8)

    return ByteBuffer.allocate(Long.SIZE_BYTES + fields.size).putLong(context.createdAt.epochSecond).put(fields).array()
}

private class AgeProofLimit : IllegalArgumentException()

/** Bounded definite-length CBOR reader for the fixed ordered proof envelope. */
private class AgeProofWire(private val input: InputStream, private var remaining: Int) {
    fun array(count: Int) { require(length(4) == count) }
    fun number(): Int = length(0)
    fun text(): String {
        val size = length(3)
        require(size in 1..512)
        val bytes = read(size)
        return bytes.toString(UTF_8).also { require(it.toByteArray(UTF_8).contentEquals(bytes)) }
    }

    fun proof(): ByteArray {
        val size = length(2)
        if (size > AGE_PROOF_BYTES_LIMIT) throw AgeProofLimit()
        require(size > 0)
        return read(size)
    }

    fun finish() { require(remaining == 0 && input.read() == -1) }

    private fun length(major: Int): Int {
        val header = octet()
        require(header ushr 5 == major)
        return when (val extra = header and 31) {
            in 0..23 -> extra
            24 -> octet().also { require(it >= 24) }
            25 -> ((octet() shl 8) or octet()).also { require(it >= 256) }
            26 -> {
                val high = octet()
                if (high > 0) throw AgeProofLimit()
                ((octet() shl 16) or (octet() shl 8) or octet()).also { require(it >= 65_536) }
            }
            else -> throw IllegalArgumentException("invalid CBOR length")
        }
    }

    private fun octet(): Int {
        require(remaining > 0)
        remaining--
        return input.read().also { require(it >= 0) }
    }

    private fun read(size: Int): ByteArray {
        require(size <= remaining)
        remaining -= size
        return input.readNBytes(size).also { require(it.size == size) }
    }
}
