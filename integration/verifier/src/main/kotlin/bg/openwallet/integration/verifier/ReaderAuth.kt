package bg.openwallet.integration.verifier

import java.math.BigInteger
import java.security.PublicKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECFieldFp

enum class ReaderPlatform {
    ANDROID_KEYSTORE,
    IOS_VALIDATED_RESULT,
}

enum class ReaderAlgorithm {
    ES256,
}

enum class ReaderKeyPurpose {
    READER_AUTH_ONLY,
}

data class ReaderInstanceBinding(
    val rpId: String,
    val serviceInstanceId: String,
    val certificateReference: String,
)

data class ReaderSignerDescriptor(
    val platform: ReaderPlatform,
    val algorithm: ReaderAlgorithm,
    val keyPurpose: ReaderKeyPurpose,
    val nonExportable: Boolean,
    val hardwareBound: Boolean,
    val binding: ReaderInstanceBinding,
)

/** Bounded signing capability: deliberately no private-key or export method. */
interface NonExportableReaderAuthSigner {
    val descriptor: ReaderSignerDescriptor
    val publicKey: PublicKey
    fun signDetached(readerAuthenticationBytes: ByteArray): ByteArray
}

private val P256_FIELD = BigInteger("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF", 16)
private val P256_A = BigInteger("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC", 16)
private val P256_B = BigInteger("5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B", 16)
private val P256_GENERATOR_X = BigInteger("6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296", 16)
private val P256_GENERATOR_Y = BigInteger("4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5", 16)
private val P256_ORDER = BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)

private fun isP256(publicKey: PublicKey): Boolean {
    if (publicKey.algorithm != "EC" || publicKey !is ECPublicKey) return false
    val parameters = publicKey.params
    val field = parameters.curve.field
    return field is ECFieldFp &&
        field.p == P256_FIELD &&
        parameters.curve.a == P256_A &&
        parameters.curve.b == P256_B &&
        parameters.generator.affineX == P256_GENERATOR_X &&
        parameters.generator.affineY == P256_GENERATOR_Y &&
        parameters.order == P256_ORDER &&
        parameters.cofactor == 1
}

fun interface AndroidReaderAuthSignerProvider {
    fun signerFor(binding: ReaderInstanceBinding): NonExportableReaderAuthSigner
}

data class ReaderAuthentication(
    val algorithm: ReaderAlgorithm,
    val certificateReference: String,
    val detachedSignature: ByteArray,
) {
    init {
        require(detachedSignature.isNotEmpty()) { "READER_AUTH_SIGNATURE_MISSING" }
    }

    override fun equals(other: Any?): Boolean = other is ReaderAuthentication &&
        algorithm == other.algorithm &&
        certificateReference == other.certificateReference &&
        detachedSignature.contentEquals(other.detachedSignature)

    override fun hashCode(): Int = 31 * (31 * algorithm.hashCode() + certificateReference.hashCode()) + detachedSignature.contentHashCode()
}

class AndroidVerifierFork(private val signerProvider: AndroidReaderAuthSignerProvider) {
    fun createReaderAuthentication(
        binding: ReaderInstanceBinding,
        readerAuthenticationBytes: ByteArray,
    ): ReaderAuthentication {
        require(readerAuthenticationBytes.isNotEmpty()) { "READER_AUTH_INPUT_MISSING" }
        val signer = signerProvider.signerFor(binding)
        val descriptor = signer.descriptor
        require(descriptor == ReaderSignerDescriptor(
            platform = ReaderPlatform.ANDROID_KEYSTORE,
            algorithm = ReaderAlgorithm.ES256,
            keyPurpose = ReaderKeyPurpose.READER_AUTH_ONLY,
            nonExportable = true,
            hardwareBound = true,
            binding = binding,
        )) { "ANDROID_READER_AUTH_CAPABILITY_REJECTED" }
        require(isP256(signer.publicKey)) { "ANDROID_READER_AUTH_PUBLIC_KEY_REJECTED" }
        val signature = signer.signDetached(readerAuthenticationBytes.copyOf())
        require(signature.isNotEmpty()) { "ANDROID_READER_AUTH_SIGNATURE_MISSING" }
        val verified = Signature.getInstance("SHA256withECDSA").run {
            initVerify(signer.publicKey)
            update(readerAuthenticationBytes)
            verify(signature)
        }
        require(verified) { "ANDROID_READER_AUTH_SIGNATURE_REJECTED" }
        return ReaderAuthentication(ReaderAlgorithm.ES256, binding.certificateReference, signature.copyOf())
    }
}

data class IosReaderAuthResult(
    val isValidated: Boolean,
    val signatureValidated: Boolean,
    val certificateChainValidated: Boolean,
    val transcriptBound: Boolean,
    val rpBound: Boolean,
    val certificateReference: String,
)

data class ValidatedReaderAuth(val certificateReference: String)

object IosReaderAuthAdapter {
    fun accept(result: IosReaderAuthResult): ValidatedReaderAuth {
        require(result.isValidated) { "IOS_READER_AUTH_NOT_VALIDATED" }
        require(result.signatureValidated) { "IOS_READER_AUTH_SIGNATURE_REJECTED" }
        require(result.certificateChainValidated) { "IOS_READER_AUTH_CHAIN_REJECTED" }
        require(result.transcriptBound) { "IOS_READER_AUTH_TRANSCRIPT_REJECTED" }
        require(result.rpBound) { "IOS_READER_AUTH_RP_BINDING_REJECTED" }
        require(result.certificateReference.isNotBlank()) { "IOS_READER_AUTH_CERTIFICATE_REJECTED" }
        return ValidatedReaderAuth(result.certificateReference)
    }
}
