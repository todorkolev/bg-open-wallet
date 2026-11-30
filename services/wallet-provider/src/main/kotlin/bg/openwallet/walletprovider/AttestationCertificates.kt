package bg.openwallet.walletprovider

import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.GeneralSecurityException
import java.security.PublicKey
import java.security.cert.CertPathValidator
import java.security.cert.CertificateFactory
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.time.Instant
import java.util.Date

private const val MAX_CHAIN_BYTES = 64 * 1024

internal class AttestationCertificates(
    trustedRoots: List<X509Certificate>,
    revokedSerials: Set<BigInteger> = emptySet(),
    private val revokedSerialsProvider: () -> Set<BigInteger> = { revokedSerials.toSet() },
) {
    private val roots = trustedRoots.toList()

    init {
        require(roots.isNotEmpty() && roots.all { it.basicConstraints >= 0 && it.permitsKeyUsage(5) }) {
            "attestation requires pinned CA roots"
        }
    }

    fun verify(chain: List<ByteArray>, now: Instant, evidenceOid: String): X509Certificate {
        val revoked = revokedSerialsProvider()
        require(chain.size in 2..8 && chain.sumOf { it.size.toLong() } <= MAX_CHAIN_BYTES) {
            "attestation chain exceeds size limits"
        }
        val factory = CertificateFactory.getInstance("X.509")
        val certificates = chain.map { bytes ->
            AttestationDer(bytes).single().sequence()
            val input = ByteArrayInputStream(bytes)
            val certificate = factory.generateCertificate(input) as X509Certificate
            require(input.available() == 0 && certificate.encoded.contentEquals(bytes)) {
                "expected one DER certificate"
            }
            certificate
        }
        require(certificates.toSet().size == certificates.size) { "duplicate attestation certificate" }

        val date = Date.from(now)
        certificates.forEach {
            it.checkValidity(date)
            require(it.serialNumber !in revoked) { "revoked attestation certificate" }
        }
        val leaf = certificates.first()
        require(leaf.basicConstraints < 0 && leaf.permitsKeyUsage(0) && leaf.keyUsage?.getOrNull(5) != true) {
            "invalid attestation leaf constraints"
        }
        require(certificates.drop(1).all {
            it.basicConstraints >= 0 && it.permitsKeyUsage(5) && it.getExtensionValue(evidenceOid) == null
        }) { "invalid attestation issuer constraints" }

        // Some devices include the root. Only an exact configured certificate may be stripped.
        val includedRoot = roots.firstOrNull { it == certificates.last() }
        val path = if (includedRoot == null) certificates else certificates.dropLast(1)
        val anchors = includedRoot?.let(::listOf) ?: roots
        val issuerCount = path.drop(1).count { it.subjectX500Principal != it.issuerX500Principal }
        val eligible = anchors.filter {
            it.subjectX500Principal == path.last().issuerX500Principal &&
                it.basicConstraints >= issuerCount && it.serialNumber !in revoked &&
                it.getExtensionValue(evidenceOid) == null &&
                !date.before(it.notBefore) && !date.after(it.notAfter)
        }
        require(eligible.isNotEmpty()) { "no valid pinned attestation root" }
        val parameters = PKIXParameters(eligible.map { TrustAnchor(it, null) }.toSet()).apply {
            this.date = date
            // Android revocations are provided by configuration; verification performs no network lookup.
            isRevocationEnabled = false
        }
        CertPathValidator.getInstance("PKIX").validate(factory.generateCertPath(path), parameters)
        return leaf
    }
}

private fun X509Certificate.permitsKeyUsage(bit: Int): Boolean =
    keyUsage?.let { it.getOrNull(bit) == true } ?: true

internal fun X509Certificate.attestationExtension(oid: String): ByteArray =
    AttestationDer(requireNotNull(getExtensionValue(oid)) { "missing attestation extension" }).single().octets()

private val p256Parameters: ECParameterSpec = AlgorithmParameters.getInstance("EC").run {
    init(ECGenParameterSpec("secp256r1"))
    getParameterSpec(ECParameterSpec::class.java)
}

internal fun PublicKey.requireAttestationP256(): ECPublicKey {
    val ec = requireNotNull(this as? ECPublicKey) { "attestation key is not EC" }
    val parameters = ec.params
    require(parameters.curve == p256Parameters.curve && parameters.generator == p256Parameters.generator &&
        parameters.order == p256Parameters.order && parameters.cofactor == p256Parameters.cofactor
    ) { "attestation key is not P-256" }
    requireP256Point(ec.w.affineX, ec.w.affineY)
    return ec
}

internal inline fun <T> verifyHardwareEvidence(errorCode: String, verify: () -> T): T = try {
    verify()
} catch (error: GeneralSecurityException) {
    throw WalletProviderException(errorCode).also { it.initCause(error) }
} catch (error: IllegalArgumentException) {
    throw WalletProviderException(errorCode).also { it.initCause(error) }
}
