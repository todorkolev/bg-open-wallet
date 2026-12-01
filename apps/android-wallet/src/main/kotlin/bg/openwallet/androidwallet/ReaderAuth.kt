package bg.openwallet.androidwallet

import java.security.cert.X509Certificate
import java.time.Duration

enum class HolderReaderAlgorithm { ES256 }
enum class HolderReaderKeyPurpose { READER_AUTH_ONLY }

data class HolderReaderBinding(
    val rpId: String,
    val serviceInstanceId: String,
    val certificateReference: String,
    val keyPurpose: HolderReaderKeyPurpose,
)

data class ValidatedHolderReaderAuth(
    val algorithm: HolderReaderAlgorithm,
    val certificateReference: String,
    val transcriptDigest: String,
)

/** Holder-side consumer of the verifier's detached ISO ReaderAuthentication COSE_Sign1. */
object HolderReaderAuthVerifier {
    fun verify(
        binding: HolderReaderBinding,
        readerAuthenticationBytes: ByteArray,
        detachedCoseSign1: ByteArray,
        readerLeaf: X509Certificate,
        acceptedRpAccessRoot: X509Certificate,
    ): ValidatedHolderReaderAuth {
        Encoding.requireVisibleAscii(binding.rpId, 1, 128, "ReaderAuth RP ID")
        Encoding.requireVisibleAscii(binding.serviceInstanceId, 1, 128, "ReaderAuth service instance")
        Encoding.requireVisibleAscii(binding.certificateReference, 1, 128, "ReaderAuth certificate reference")
        require(binding.keyPurpose == HolderReaderKeyPurpose.READER_AUTH_ONLY) { "ReaderAuth key purpose is not isolated" }
        require(readerAuthenticationBytes.isNotEmpty()) { "ReaderAuthentication bytes are absent" }
        require(detachedCoseSign1.isNotEmpty()) { "ReaderAuth COSE_Sign1 is absent" }
        validateReaderLeaf(readerLeaf, acceptedRpAccessRoot)
        require(CoseSign1.verifyDetached(readerLeaf.publicKey, readerAuthenticationBytes, detachedCoseSign1)) {
            "ReaderAuth COSE_Sign1 detached signature is invalid"
        }
        return ValidatedHolderReaderAuth(
            HolderReaderAlgorithm.ES256,
            binding.certificateReference,
            Encoding.lowercaseHex(Encoding.sha256(readerAuthenticationBytes)),
        )
    }

    private fun validateReaderLeaf(readerLeaf: X509Certificate, acceptedRoot: X509Certificate) {
        readerLeaf.requireCurrentlyValid()
        acceptedRoot.requireCurrentlyValid()
        X509Certificates.requireP256(readerLeaf.publicKey)
        X509Certificates.requireP256(acceptedRoot.publicKey)
        require(readerLeaf.sigAlgOID == X509Certificates.ECDSA_SHA256_OID) { "ReaderAuth leaf signature algorithm is not ES256" }
        val validity = Duration.between(readerLeaf.notBefore.toInstant(), readerLeaf.notAfter.toInstant())
        require(!validity.isNegative && validity <= Duration.ofDays(30)) { "ReaderAuth access leaf validity exceeds 30 days" }
        require(readerLeaf.basicConstraints < 0) { "ReaderAuth leaf must be an end-entity certificate" }
        require(!readerLeaf.hasUnsupportedCriticalExtension()) { "ReaderAuth leaf has an unsupported critical extension" }
        require(!acceptedRoot.hasUnsupportedCriticalExtension()) { "accepted RP-access root has an unsupported critical extension" }
        require(readerLeaf.getExtensionValue(X509Certificates.QC_STATEMENTS_OID) == null) {
            "ReaderAuth leaf must not contain QCStatements"
        }
        val usage = readerLeaf.keyUsage ?: throw IllegalArgumentException("ReaderAuth leaf KeyUsage is absent")
        require(usage.isNotEmpty() && usage[0] && usage.drop(1).none { it }) {
            "ReaderAuth leaf KeyUsage is not digitalSignature-only"
        }
        require(readerLeaf.extendedKeyUsage?.toSet() == setOf(X509Certificates.READER_AUTH_EKU_OID)) {
            "ReaderAuth leaf EKU is not the ISO reader-auth purpose"
        }
        require(acceptedRoot.basicConstraints >= 0) { "accepted RP-access root is not a CA" }
        require(acceptedRoot.keyUsage?.getOrNull(5) == true) { "accepted RP-access root lacks keyCertSign" }
        require(acceptedRoot.subjectX500Principal == acceptedRoot.issuerX500Principal) {
            "accepted RP-access root is not self-issued"
        }
        require(acceptedRoot.subjectX500Principal.name == "CN=rp-access-ca-v1") { "accepted root is outside the RP-access domain" }
        require(readerLeaf.issuerX500Principal == acceptedRoot.subjectX500Principal) { "ReaderAuth leaf issuer is not accepted" }
        runCatching { acceptedRoot.verify(acceptedRoot.publicKey) }
            .getOrElse { throw IllegalArgumentException("accepted RP-access root is not self-signed", it) }
        runCatching { readerLeaf.verify(acceptedRoot.publicKey) }
            .getOrElse { throw IllegalArgumentException("ReaderAuth leaf does not chain to accepted RP-access root", it) }
    }
}
