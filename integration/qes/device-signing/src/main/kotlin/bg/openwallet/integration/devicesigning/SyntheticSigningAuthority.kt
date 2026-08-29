package bg.openwallet.integration.devicesigning

import bg.openwallet.androidwallet.AssuranceClaim
import bg.openwallet.androidwallet.KeyAuthorization
import bg.openwallet.androidwallet.KeyLane
import bg.openwallet.androidwallet.OpaqueKeyHandle
import bg.openwallet.androidwallet.SecureKeyAdapter
import bg.openwallet.androidwallet.SyntheticCertificateChain
import bg.openwallet.androidwallet.SyntheticSigningChallenge
import bg.openwallet.statusservice.CrlKind
import bg.openwallet.statusservice.CrlPublisher
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.pkcs.PKCS10CertificationRequest
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PublicKey
import java.security.Signature
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.security.interfaces.ECPublicKey
import java.time.Duration
import java.time.Instant
import java.util.Date
import java.security.spec.X509EncodedKeySpec

internal data class IssuedSyntheticLeaf(
    val chain: SyntheticCertificateChain,
    val serial: BigInteger,
    val bindingDigest: String,
)

internal class SyntheticSigningAuthority(
    private val runId: String,
    createdAt: Instant,
    private val rootKeyPair: KeyPair = p256KeyPair(),
) {
    private data class ReplayEntry(val binding: String, val issued: IssuedSyntheticLeaf, val expiresAt: Instant)
    private val rootName = X500Name("CN=synthetic-signing-ca-v1")
    val rootCertificate: X509Certificate = rootCertificate(createdAt)
    private val byChallenge = linkedMapOf<String, ReplayEntry>()
    private val byRequest = linkedMapOf<String, ReplayEntry>()
    private val random = SecureRandom()
    private val crlPublisher = CrlPublisher(
        DeviceSigningCanon.PROFILE_ID,
        runId,
        "synthetic-signing-ca-v1.stable",
        rootCertificate,
        rootKeyPair.private,
    )

    @Synchronized fun issue(
        csrDer: ByteArray,
        compactProof: ByteArray,
        challenge: SyntheticSigningChallenge,
        requestId: String,
        trustedNow: Instant,
    ): IssuedSyntheticLeaf {
        purge(trustedNow)
        val csr = try { PKCS10CertificationRequest(csrDer.copyOf()) } catch (failure: Exception) {
            throw IllegalArgumentException("CSR_DER_REJECTED", failure)
        }
        val publicKey = publicKey(csr.subjectPublicKeyInfo.encoded)
        require(csr.isSignatureValid(JcaContentVerifierProviderBuilder().build(publicKey))) { "CSR_POP_REJECTED" }
        require(csr.subject.toString().isEmpty()) { "CSR_IDENTITY_REJECTED" }
        val parts = compactProof.toString(StandardCharsets.US_ASCII).split('.')
        require(parts.size == 3) { "CHALLENGE_PROOF_COMPACT_REJECTED" }
        val header = decodeB64Url(parts[0], "challenge header").toString(StandardCharsets.UTF_8)
        val payload = decodeB64Url(parts[1], "challenge payload").toString(StandardCharsets.UTF_8)
        requireExactFields(header, mapOf(
            "alg" to "ES256",
            "kid" to b64Url(sha256(publicKey.encoded)),
            "typ" to "application/vnd.bg-open-wallet.device-certificate-challenge-proof.v1+jws",
        ), "CHALLENGE_HEADER_REJECTED")
        requireExactFields(payload, mapOf(
            "certificate_challenge" to challenge.value,
            "csr_sha256" to sha256Hex(csrDer),
            "domain" to "BGOW_DEVICE_CERTIFICATE_CHALLENGE_V1",
            "profile_id" to DeviceSigningCanon.SIGNING_PROFILE_ID,
            "request_id" to requestId,
            "run_id" to runId,
        ), "CHALLENGE_BINDING_REJECTED")
        val signature = decodeB64Url(parts[2], "challenge signature")
        require(signature.size == 64 && isLowS(signature)) { "CHALLENGE_SIGNATURE_NOT_LOW_S" }
        val signingInput = "${parts[0]}.${parts[1]}".toByteArray(StandardCharsets.US_ASCII)
        require(Signature.getInstance("SHA256withECDSAinP1363Format").run {
            initVerify(publicKey); update(signingInput); verify(signature)
        }) { "CHALLENGE_SIGNATURE_REJECTED" }

        val binding = sha256Hex(csrDer + byteArrayOf(0) + compactProof + byteArrayOf(0) + challenge.value.toByteArray())
        val existing = byChallenge[challenge.value] ?: byRequest[requestId]
        if (existing != null) {
            require(existing.binding == binding) { "CHALLENGE_REPLAY_CONFLICT_REJECTED" }
            return existing.issued
        }
        require(trustedNow.epochSecond in challenge.issuedAt until challenge.expiresAt) { "CHALLENGE_STALE_REJECTED" }
        val serialBytes = ByteArray(16).also(random::nextBytes).also { it[0] = (it[0].toInt() or 0x80).toByte() }
        val serial = BigInteger(1, serialBytes)
        val leaf = leafCertificate(publicKey, serial, trustedNow)
        val issued = IssuedSyntheticLeaf(
            SyntheticCertificateChain(leaf.encoded, rootCertificate.encoded),
            serial,
            binding,
        )
        val entry = ReplayEntry(binding, issued, trustedNow.plus(Duration.ofHours(24)))
        byChallenge[challenge.value] = entry
        byRequest[requestId] = entry
        return issued
    }

    fun publishCrl(at: Instant, revokedSerials: Collection<BigInteger>): ByteArray {
        crlPublisher.noteRevocationChange(at)
        return crlPublisher.publish(
            DeviceSigningCanon.SIGNING_PROFILE_ID,
            CrlKind.DEVICE_SIGNING,
            at,
            revokedSerials,
        ).der.bytes()
    }

    private fun purge(now: Instant) {
        byChallenge.entries.removeIf { !now.isBefore(it.value.expiresAt) }
        byRequest.entries.removeIf { !now.isBefore(it.value.expiresAt) }
    }

    private fun rootCertificate(now: Instant): X509Certificate {
        val notBefore = now.minus(Duration.ofMinutes(1))
        val notAfter = now.plus(Duration.ofDays(365))
        val serial = BigInteger(1, sha256(rootKeyPair.public.encoded).copyOfRange(0, 16))
        val extensions = JcaX509ExtensionUtils()
        val builder = JcaX509v3CertificateBuilder(
            rootName, serial, Date.from(notBefore), Date.from(notAfter), rootName, rootKeyPair.public,
        )
            .addExtension(Extension.basicConstraints, true, BasicConstraints(true))
            .addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign))
            .addExtension(Extension.subjectKeyIdentifier, false, extensions.createSubjectKeyIdentifier(rootKeyPair.public))
            .addExtension(Extension.authorityKeyIdentifier, false, extensions.createAuthorityKeyIdentifier(rootKeyPair.public))
        return JcaX509CertificateConverter().getCertificate(
            builder.build(JcaContentSignerBuilder("SHA256withECDSA").build(rootKeyPair.private)),
        )
    }

    private fun leafCertificate(publicKey: PublicKey, serial: BigInteger, now: Instant): X509Certificate {
        val notBefore = now.minus(Duration.ofMinutes(1))
        val notAfter = notBefore.plus(Duration.ofDays(30))
        val subject = X500Name("CN=Synthetic Test Signer No Identity")
        val extensions = JcaX509ExtensionUtils()
        val builder = JcaX509v3CertificateBuilder(
            rootName, serial, Date.from(notBefore), Date.from(notAfter), subject, publicKey,
        )
            .addExtension(Extension.basicConstraints, true, BasicConstraints(false))
            .addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
            .addExtension(Extension.subjectKeyIdentifier, false, extensions.createSubjectKeyIdentifier(publicKey))
            .addExtension(Extension.authorityKeyIdentifier, false, extensions.createAuthorityKeyIdentifier(rootKeyPair.public))
        return JcaX509CertificateConverter().getCertificate(
            builder.build(JcaContentSignerBuilder("SHA256withECDSA").build(rootKeyPair.private)),
        )
    }

    private fun publicKey(spki: ByteArray): PublicKey {
        val key = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spki))
        require(key is ECPublicKey && key.params.curve.field.fieldSize == 256) { "CSR_KEY_NOT_P256" }
        return key
    }

    private fun isLowS(signature: ByteArray): Boolean {
        val order = BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)
        val r = BigInteger(1, signature.copyOfRange(0, 32))
        val s = BigInteger(1, signature.copyOfRange(32, 64))
        return r.signum() > 0 && r < order && s.signum() > 0 && s <= order.shiftRight(1)
    }
}

internal class PrecreatedSyntheticAdapter(
    private val delegate: SecureKeyAdapter,
    private val expectedKeyId: String,
    private val precreated: OpaqueKeyHandle,
) : SecureKeyAdapter {
    private var supplied = false
    override val lane: KeyLane get() = delegate.lane
    override val assuranceClaim: AssuranceClaim get() = delegate.assuranceClaim

    override fun createSigningKey(keyId: String): OpaqueKeyHandle {
        require(!supplied && keyId == expectedKeyId) { "PRECREATED_KEY_BINDING_REJECTED" }
        supplied = true
        return precreated
    }

    override fun publicKey(handle: OpaqueKeyHandle): ByteArray = delegate.publicKey(handle)
    override fun freshAuthorization(handle: OpaqueKeyHandle, operation: String, sequence: Long): KeyAuthorization =
        delegate.freshAuthorization(handle, operation, sequence)
    override fun sign(handle: OpaqueKeyHandle, authorization: KeyAuthorization, payload: ByteArray): ByteArray =
        delegate.sign(handle, authorization, payload)
    override fun destroy(handle: OpaqueKeyHandle) = delegate.destroy(handle)
}

private fun p256KeyPair(): KeyPair = KeyPairGenerator.getInstance("EC").run {
    initialize(ECGenParameterSpec("secp256r1"))
    generateKeyPair()
}
