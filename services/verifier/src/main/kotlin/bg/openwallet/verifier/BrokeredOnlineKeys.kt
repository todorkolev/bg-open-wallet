package bg.openwallet.verifier

import bg.openwallet.infra.keys.OpaqueKeyOperations
import bg.openwallet.infra.keys.WorkloadSvid
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1Sequence
import java.nio.charset.StandardCharsets.US_ASCII
import java.security.PublicKey
import java.util.concurrent.atomic.AtomicBoolean

/** Run-local agreement. Only the public coordinates and opaque reference live in the verifier. */
interface OnlineResponseAgreement {
    val keyId: String
    val x: String
    val y: String

    fun decrypt(compact: ByteArray): ByteArray
    fun discard()
}

fun interface OnlineResponseAgreements {
    fun open(requestId: String, nonce: String): OnlineResponseAgreement
}

class BrokeredResponseAgreements(
    private val operations: OpaqueKeyOperations,
    private val identity: () -> WorkloadSvid,
) : OnlineResponseAgreements {
    override fun open(requestId: String, nonce: String): OnlineResponseAgreement {
        require(requestId.matches(Regex("[A-Za-z0-9_-]{43}")) && nonce.matches(Regex("[A-Za-z0-9_-]{43}")))
        val key = "syn-verifier-response-ecdh-$requestId"
        val public = operations.agreementPublic(identity(), key, PURPOSE, DOMAIN, nonce.toByteArray(US_ASCII),
            setOf("A256GCM", "A128GCM"))
        require(public.keyVersionId.startsWith("$key.") && public.x.size == 32 && public.y.size == 32)
        return object : OnlineResponseAgreement {
            override val keyId = key
            override val x = b64Url(public.x)
            override val y = b64Url(public.y)
            private val open = AtomicBoolean(true)

            override fun decrypt(compact: ByteArray): ByteArray {
                check(open.compareAndSet(true, false))
                val digest = sha256Hex(compact)
                var plaintext: ByteArray? = null
                try {
                    plaintext = operations.decryptAgreement(identity(), key, PURPOSE, DOMAIN, compact)
                    check(operations.finishAgreement(identity(), key, PURPOSE, DOMAIN, digest))
                    return plaintext
                } catch (failure: Exception) {
                    plaintext?.fill(0)
                    runCatching { operations.finishAgreement(identity(), key, PURPOSE, DOMAIN, digest) }
                    throw failure
                }
            }

            override fun discard() {
                // An unbound agreement has no finish receipt. It expires under the broker's 15-minute lease.
                open.set(false)
            }
        }
    }

    companion object {
        private const val PURPOSE = "OPENID4VP_RESPONSE_DECRYPTION"
        private const val DOMAIN = "verifier-response"
    }
}

class BrokeredJarSigner(
    private val operations: OpaqueKeyOperations,
    private val identity: () -> WorkloadSvid,
    private val logicalKeyId: String,
    private val versionId: String,
    private val purpose: String,
    private val domain: String,
    override val publicKey: PublicKey,
) : Es256Signer {
    init { require(versionId.startsWith("$logicalKeyId.")); requireP256(publicKey) }

    override fun sign(signingInput: ByteArray): ByteArray {
        val signed = operations.sign(identity(), logicalKeyId, purpose, domain, signingInput)
        require(signed.keyVersionId == versionId && signed.publicKeySpki.contentEquals(publicKey.encoded))
        val der = ASN1Sequence.getInstance(signed.signature)
        require(der.size() == 2)
        val order = requireP256(publicKey).params.order
        val (r, s) = (0..1).map { ASN1Integer.getInstance(der.getObjectAt(it)).value }
        require(r.signum() == 1 && r < order && s.signum() == 1 && s < order)
        return fixedUnsigned(r) + fixedUnsigned(minOf(s, order - s))
    }
}
