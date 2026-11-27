package bg.openwallet.pidprovider

import java.security.GeneralSecurityException
import java.security.PublicKey
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.Base64
import java.util.Date
import tools.jackson.databind.node.ObjectNode

enum class AttestationSignerRole { WIA, KA }

/** The configured CA and admitted leaf SPKIs for each attestation role. */
class AttestationSignerTrust(
    private val issuer: X509Certificate,
    wiaKeys: Set<PublicKey>,
    kaKeys: Set<PublicKey>,
) {
    private val wiaSpkis = wiaKeys.mapTo(mutableSetOf(), ::spki)
    private val kaSpkis = kaKeys.mapTo(mutableSetOf(), ::spki)

    init {
        require(issuer.basicConstraints >= 0 && issuer.keyUsage?.getOrNull(5) != false) {
            "Attestation signer issuer must be a CA allowed to sign certificates"
        }
        require(wiaSpkis.isNotEmpty() && kaSpkis.isNotEmpty() && wiaSpkis.intersect(kaSpkis).isEmpty()) {
            "WIA and KA require distinct admitted signing keys"
        }
        require(spki(issuer.publicKey) !in wiaSpkis && spki(issuer.publicKey) !in kaSpkis) {
            "Attestation signer CA key cannot be admitted as a leaf"
        }
    }

    internal fun matchesIssuer(key: PublicKey): Boolean = spki(key) == spki(issuer.publicKey)

    internal fun verifyLeaf(header: ObjectNode, role: AttestationSignerRole, now: Instant): X509Certificate {
        val chain = header["x5c"]
        if (!chain.isArray || chain.size() != 1 || !chain[0].isString) throw ProtocolFailure(FailureReason.WRONG_HEADER)
        val leaf = try {
            val encoded = Base64.getDecoder().decode(chain[0].asString())
            val certificate = CertificateFactory.getInstance("X.509")
                .generateCertificate(encoded.inputStream()) as X509Certificate
            if (!encoded.contentEquals(certificate.encoded)) throw ProtocolFailure(FailureReason.WRONG_KEY)
            certificate.checkValidity(Date.from(now))
            issuer.checkValidity(Date.from(now))
            certificate.verify(issuer.publicKey)
            certificate
        } catch (_: IllegalArgumentException) {
            throw ProtocolFailure(FailureReason.WRONG_KEY)
        } catch (_: GeneralSecurityException) {
            throw ProtocolFailure(FailureReason.WRONG_KEY)
        }
        val admittedSpkis = when (role) {
            AttestationSignerRole.WIA -> wiaSpkis
            AttestationSignerRole.KA -> kaSpkis
        }
        if (leaf.basicConstraints != -1 || leaf.keyUsage?.getOrNull(0) == false || leaf.hasUnsupportedCriticalExtension() ||
            leaf.issuerX500Principal != issuer.subjectX500Principal || leaf.subjectX500Principal == leaf.issuerX500Principal ||
            spki(leaf.publicKey) !in admittedSpkis) throw ProtocolFailure(FailureReason.WRONG_KEY)
        return leaf
    }

    internal fun validUntil(leaf: X509Certificate): Instant = minOf(issuer.notAfter.toInstant(), leaf.notAfter.toInstant())

    private fun spki(key: PublicKey): String = B64.encodeToString(key.encoded)
}
