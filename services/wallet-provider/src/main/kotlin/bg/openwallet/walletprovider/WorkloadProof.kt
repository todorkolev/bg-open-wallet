package bg.openwallet.walletprovider

import java.security.PublicKey
import java.security.Signature
import java.time.Duration
import java.time.Instant

internal const val PID_CLEANUP_CAPABILITY = "COMMIT_WIA_KA_CLEANUP"
internal const val PID_CLEANUP_CREDENTIAL = "pid-cleanup-v1"
internal const val PID_CLEANUP_WORKLOAD = "svc-pid"

class WalletWorkloadProof(
    val credentialId: String,
    val workloadId: String,
    val audience: String,
    val timestamp: String,
    signature: ByteArray,
) {
    private val signatureBytes = signature.copyOf()

    internal fun verifies(key: PublicKey, capability: String, body: ByteArray, now: Instant): Boolean = runCatching {
        val observedAt = Instant.ofEpochSecond(timestamp.toLong())
        if (Duration.between(observedAt, now).abs() > Duration.ofSeconds(30)) return false
        val verifier = Signature.getInstance("SHA256withECDSA")
        verifier.initVerify(key)
        verifier.update(workloadSigningBytes(credentialId, workloadId, audience, capability, timestamp, body))
        verifier.verify(signatureBytes)
    }.getOrDefault(false)
}

internal fun workloadSigningBytes(
    credentialId: String,
    workloadId: String,
    audience: String,
    capability: String,
    timestamp: String,
    body: ByteArray,
): ByteArray = listOf(
    WalletLifecycleService.WORKLOAD_PROOF_DOMAIN, credentialId, workloadId, audience, capability, timestamp,
).joinToString(separator = "\n", postfix = "\n").toByteArray(Charsets.UTF_8) + body
