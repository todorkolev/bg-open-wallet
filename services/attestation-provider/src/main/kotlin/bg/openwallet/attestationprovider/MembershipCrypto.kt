package bg.openwallet.attestationprovider

import bg.openwallet.infra.keys.OpaqueWrappedObject
import bg.openwallet.infra.keys.RemoteKeyBrokerClient
import bg.openwallet.infra.keys.WorkloadSvid
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1Sequence
import java.math.BigInteger
import java.security.PublicKey
import java.time.Instant

interface MembershipSigning {
    val publicKey: PublicKey
    val expiresAt: Instant
    val certificateChainDer: List<ByteArray>
    fun sign(input: ByteArray): ByteArray
}

interface MembershipSealedState

interface MembershipDeferredCryptography {
    fun seal(binding: ByteArray, plaintext: ByteArray): MembershipSealedState
    fun open(binding: ByteArray, sealed: MembershipSealedState): ByteArray
}

/** Production adapter for the existing FULL signer and attestation data-envelope key. */
class OpsKeysMembershipCryptography(
    private val broker: RemoteKeyBrokerClient,
    private val svid: WorkloadSvid,
    override val publicKey: PublicKey,
    override val expiresAt: Instant,
    certificateChainDer: List<ByteArray>,
) : MembershipSigning, MembershipDeferredCryptography {
    private val chain = certificateChainDer.map(ByteArray::copyOf)
    override val certificateChainDer: List<ByteArray> get() = chain.map(ByteArray::copyOf)

    init {
        require(chain.isNotEmpty() && chain.all(ByteArray::isNotEmpty)) {
            "membership signer requires a non-empty DER certificate chain"
        }
    }
    private class Sealed(val envelope: OpaqueWrappedObject) : MembershipSealedState

    override fun sign(input: ByteArray): ByteArray {
        val result = broker.sign(svid, "membership-credential-signer", "DEMO_MEMBERSHIP_SD_JWT_VC_SIGNING",
            "membership-issuer", input)
        check(result.keyVersionId == deriveKeyVersionId("membership-credential-signer", publicKey) &&
            result.publicKeySpki.contentEquals(publicKey.encoded))
        val sequence = ASN1Sequence.getInstance(result.signature)
        check(sequence.size() == 2)
        val r = ASN1Integer.getInstance(sequence.getObjectAt(0)).value
        val s = ASN1Integer.getInstance(sequence.getObjectAt(1)).value
        check(r.signum() > 0 && r < order && s.signum() > 0 && s < order)
        return fixed(r) + fixed(minOf(s, order.subtract(s)))
    }

    override fun seal(binding: ByteArray, plaintext: ByteArray): MembershipSealedState = Sealed(
        broker.wrap(svid, "syn-data-attestation-issuer", purpose, domain, binding, plaintext.inputStream(),
            sha256Hex(plaintext), MAX_STATE_BYTES),
    )

    override fun open(binding: ByteArray, sealed: MembershipSealedState): ByteArray =
        broker.unwrap(svid, (sealed as Sealed).envelope, purpose, domain, binding, MAX_STATE_BYTES)

    private fun fixed(value: BigInteger): ByteArray {
        val raw = value.toByteArray()
        val significant = raw.takeLast(32).toByteArray()
        return ByteArray(32 - significant.size) + significant
    }

    private companion object {
        val order = BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)
        const val purpose = "ATTESTATION_ISSUER_DATA_ENVELOPE_ENCRYPTION"
        const val domain = "attestation-issuer-data"
        const val MAX_STATE_BYTES = 16_384L
    }
}
