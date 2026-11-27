package bg.openwallet.walletprovider

import io.ktor.server.application.Application
import io.ktor.server.application.ApplicationStopping
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

internal const val VERIFIER_UNIT_STATUS_TYPE = "application/vnd.bg-open-wallet.verifier-unit-status.v1+jwt"
internal val verifierStatusLifetime: Duration = Duration.ofMinutes(15)
private val refreshInterval = Duration.ofMinutes(5)

/** Public certificates provisioned for this isolated run. Reader private keys stay with the verifier devices. */
class VerifierWalletProvisioning(
    val runId: String,
    val statusSigner: SignerBinding,
    readers: Map<String, SignerBinding>,
) {
    internal val readers = readers.toMap()
    internal val keyDigests = (this.readers.values + statusSigner).mapTo(linkedSetOf()) {
        Encoding.sha256Hex(it.leafPublicKey.encoded)
    }
    internal val fixtureDigest = Encoding.sha256Hex(buildString {
        appendLine(runId)
        appendLine(statusSigner.x5c.joinToString(","))
        for ((reference, reader) in this@VerifierWalletProvisioning.readers.toSortedMap()) {
            append(reference).append(':').appendLine(reader.x5c.joinToString(","))
        }
    }.toByteArray())

    init {
        require(this.readers.isNotEmpty())
        for ((reference, reader) in this.readers) {
            require(reference.length == 22 && Encoding.decodeBase64Url(reference).size == 16)
            reader.requireReaderAuthLeaf()
        }
        require(keyDigests.size == this.readers.size + 1) { "Verifier reader and status keys must be distinct" }
    }
}

internal data class VerifierStatusSnapshot(val compact: String, val issuedAt: Instant, val expiresAt: Instant)

internal class VerifierStatusPublisher(private val refresh: () -> VerifierStatusSnapshot) {
    @Volatile private var current: VerifierStatusSnapshot? = null
    private var lastIssuedAt: Instant? = null

    fun install(application: Application) {
        val executor = Executors.newSingleThreadScheduledExecutor { operation ->
            Thread(operation, "wallet-provider-verifier-status").apply { isDaemon = true }
        }
        executor.scheduleWithFixedDelay(
            { runCatching { refreshNow() } }, if (current == null) 0 else refreshInterval.toSeconds(),
            refreshInterval.toSeconds(), TimeUnit.SECONDS,
        )
        application.monitor.subscribe(ApplicationStopping) { executor.shutdownNow() }
    }

    @Synchronized
    fun refreshNow() {
        val updated = refresh()
        if (lastIssuedAt?.isAfter(updated.issuedAt) == true) {
            current = null
            throw WalletProviderException("W2W_VERIFIER_STATUS_STALE")
        }
        lastIssuedAt = updated.issuedAt
        current = updated
    }

    fun snapshot(now: Instant): String =
        current?.takeIf { !now.isBefore(it.issuedAt) && now.isBefore(it.expiresAt) }?.compact
            ?: throw WalletProviderException("W2W_VERIFIER_STATUS_STALE")
}

internal fun verifierCertificateDigest(reader: SignerBinding): String =
    Encoding.sha256Hex(Base64.getDecoder().decode(reader.x5c.first()))

// The verifier's provisioning endpoint and device-local TS9 request quotas have separate ledgers.
internal fun checkVerifierProvisioningQuota(attempts: List<Instant>, now: Instant) {
    if (attempts.any { it.isAfter(now) }) throw WalletProviderException("W2W_VERIFIER_QUOTA_UNAVAILABLE")
    for ((window, limit) in listOf(Duration.ofHours(1) to 5, Duration.ofDays(1) to 20, Duration.ofDays(7) to 50)) {
        if (attempts.count { it.isAfter(now.minus(window)) } >= limit) {
            throw WalletProviderException("W2W_VERIFIER_RATE_LIMIT_EXCEEDED")
        }
    }
}
