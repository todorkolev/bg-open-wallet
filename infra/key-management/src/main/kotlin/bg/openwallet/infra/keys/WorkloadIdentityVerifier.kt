package bg.openwallet.infra.keys

import java.net.URI
import java.security.cert.CertPathValidator
import java.security.cert.CertificateFactory
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import java.time.Duration
import java.time.Instant
import java.util.Date

/** Run-root PKIX and exact SPIFFE identity policy shared by software and token brokers. */
internal class WorkloadIdentityVerifier(
    private val trustRoot: X509Certificate,
    private val clock: () -> Instant,
) {
    fun verifiedSpiffeId(svid: WorkloadSvid): String {
        val root = trustRoot
        val encodedChain = svid.certificateChainDer()
        if (encodedChain.isEmpty()) refused(KeyBrokerRefusalReason.EMPTY_CERTIFICATE_CHAIN)
        val certificates = try {
            encodedChain.map(::parseCertificate)
        } catch (failure: Exception) {
            refused(KeyBrokerRefusalReason.MALFORMED_CERTIFICATE, failure)
        }
        val leaf = certificates.first()
        if (certificates.size > 1 && leaf.basicConstraints >= 0) {
            refused(KeyBrokerRefusalReason.REVERSED_CERTIFICATE_CHAIN)
        }
        if (leaf.subjectX500Principal == leaf.issuerX500Principal && runCatching { leaf.verify(leaf.publicKey) }.isSuccess) {
            refused(KeyBrokerRefusalReason.SELF_SIGNED_CERTIFICATE)
        }
        val now = clock()
        if (now.isAfter(leaf.notAfter.toInstant())) refused(KeyBrokerRefusalReason.EXPIRED_CREDENTIAL)
        if (now.isBefore(leaf.notBefore.toInstant())) refused(KeyBrokerRefusalReason.NOT_YET_VALID_CREDENTIAL)
        if (leaf.basicConstraints != -1) refused(KeyBrokerRefusalReason.CA_LEAF_CREDENTIAL)
        if (Duration.between(leaf.notBefore.toInstant(), leaf.notAfter.toInstant()) > Duration.ofHours(24)) {
            refused(KeyBrokerRefusalReason.EXCESSIVE_CREDENTIAL_LIFETIME)
        }
        if (leaf.keyUsage?.getOrNull(0) != true) refused(KeyBrokerRefusalReason.MISSING_DIGITAL_SIGNATURE_USAGE)
        val uriSans = try {
            leaf.subjectAlternativeNames.orEmpty()
                .filter { it.size >= 2 && it[0] == 6 }
                .map { it[1] as? String ?: refused(KeyBrokerRefusalReason.INVALID_SPIFFE_ID) }
        } catch (failure: KeyBrokerRefusalException) {
            throw failure
        } catch (failure: Exception) {
            refused(KeyBrokerRefusalReason.INVALID_SPIFFE_ID, failure)
        }
        if (uriSans.isEmpty()) refused(KeyBrokerRefusalReason.MISSING_URI_SAN)
        if (uriSans.size > 1) refused(KeyBrokerRefusalReason.MULTIPLE_URI_SANS)
        val identity = try {
            URI(uriSans.single())
        } catch (failure: Exception) {
            refused(KeyBrokerRefusalReason.INVALID_SPIFFE_ID, failure)
        }
        if (
            identity.scheme != "spiffe" || identity.host == null || identity.userInfo != null ||
            identity.port != -1 || identity.query != null || identity.fragment != null
        ) {
            refused(KeyBrokerRefusalReason.INVALID_SPIFFE_ID)
        }
        val parameters = PKIXParameters(setOf(TrustAnchor(root, null))).apply {
            isRevocationEnabled = false
            date = Date.from(now)
        }
        try {
            val path = CertificateFactory.getInstance("X.509").generateCertPath(certificates)
            CertPathValidator.getInstance("PKIX").validate(path, parameters)
        } catch (failure: Exception) {
            refused(KeyBrokerRefusalReason.UNVERIFIABLE_CREDENTIAL, failure)
        }
        return identity.toASCIIString()
    }

}

internal fun authorisedSpiffeId(definition: StaticKeyDefinition): String = when (definition.keyId) {
        "transparency-log-signer", "transparency-log-c2sp-note-signer" ->
            "spiffe://bg-open-wallet.test/transparency/log"
        "witness-release-operator", "witness-release-operator-c2sp" ->
            "spiffe://bg-open-wallet.test/witness/release-operator"
        "witness-independent-review", "witness-independent-review-c2sp" ->
            "spiffe://bg-open-wallet.test/witness/independent-review"
        "witness-audit", "witness-audit-c2sp" ->
            "spiffe://bg-open-wallet.test/witness/audit"
        else -> "spiffe://bg-open-wallet.test/${definition.serviceOwner.lowercase()}"
    }


private fun refused(reason: KeyBrokerRefusalReason, cause: Throwable? = null): Nothing =
    throw KeyBrokerRefusalException(reason, cause)

private fun parseCertificate(der: ByteArray): X509Certificate = CertificateFactory.getInstance("X.509")
    .generateCertificate(der.clone().inputStream()) as X509Certificate
