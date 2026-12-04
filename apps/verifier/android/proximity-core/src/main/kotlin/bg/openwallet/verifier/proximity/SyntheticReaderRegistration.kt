package bg.openwallet.verifier.proximity

import bg.openwallet.androidwallet.DerEncoding
import bg.openwallet.androidwallet.ProximityReaderAccessPolicy
import bg.openwallet.androidwallet.X509Certificates
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.time.Instant

internal fun p256KeyPair(): KeyPair = KeyPairGenerator.getInstance("EC").run {
    initialize(ECGenParameterSpec("secp256r1"))
    generateKeyPair()
}

internal data class SyntheticReaderRegistration(
    val current: ReaderAuthRegistration,
    val foreignLeaf: X509Certificate,
    val expiredLeaf: X509Certificate,
    val crlDer: ByteArray,
) {
    companion object {
        fun issue(alias: String, publicKey: PublicKey): SyntheticReaderRegistration {
            val now = Instant.now()
            val accepted = FixtureCa()
            val root = accepted.root(now)
            val leaf = accepted.leaf(publicKey, now.minusSeconds(60), now.plusSeconds(86_400))
            return SyntheticReaderRegistration(
                current = ReaderAuthRegistration(alias, "rp-syn-age-check", "rp-syn-age-check-v1", "demo-reader-v1", leaf, root),
                foreignLeaf = FixtureCa().leaf(publicKey, now.minusSeconds(60), now.plusSeconds(86_400)),
                expiredLeaf = accepted.leaf(publicKey, now.minusSeconds(3_600), now.minusSeconds(60)),
                crlDer = accepted.crl(now.minusSeconds(60), now.plusSeconds(3_600)),
            )
        }
    }
}

/** Ephemeral synthetic issuer for the demo registration and its two genuine X.509 counterexamples. */
private class FixtureCa {
    private val key = p256KeyPair()
    private val issuer = name("rp-access-ca-v1")
    private val algorithm = DerEncoding.sequence(DerEncoding.oid(X509Certificates.ECDSA_SHA256_OID))

    fun root(now: Instant): X509Certificate = issue(
        key.public, issuer, now.minusSeconds(86_400), now.plusSeconds(2 * 86_400),
        extension("2.5.29.19", true, DerEncoding.sequence(DerEncoding.boolean(true))),
        extension("2.5.29.15", true, DerEncoding.bitString(byteArrayOf(0x06), 1)),
    )

    fun crl(thisUpdate: Instant, nextUpdate: Instant, number: Long = 1L): ByteArray {
        val dp = ProximityReaderAccessPolicy.expectedCrlDistributionPoint("AAAAAAAAAAAAAAAAAAAAAA")
        val idpBody = DerEncoding.sequence(
            DerEncoding.context(0, DerEncoding.context(0, DerEncoding.value(0x86, dp.toByteArray(Charsets.US_ASCII)))),
        )
        val tbs = DerEncoding.sequence(
            DerEncoding.integer(BigInteger.ONE),
            algorithm,
            issuer,
            DerEncoding.utcTime(thisUpdate),
            DerEncoding.utcTime(nextUpdate),
            DerEncoding.context(
                0,
                DerEncoding.sequence(
                    extension("2.5.29.20", false, DerEncoding.integer(BigInteger.valueOf(number))),
                    extension("2.5.29.28", true, idpBody),
                ),
            ),
        )
        val signature = Signature.getInstance("SHA256withECDSA").run {
            initSign(key.private)
            update(tbs)
            sign()
        }
        return DerEncoding.sequence(tbs, algorithm, DerEncoding.bitString(signature))
    }

    fun leaf(publicKey: PublicKey, from: Instant, until: Instant): X509Certificate = issue(
        publicKey, name("Synthetic Age Check Reader"), from, until,
        extension("2.5.29.19", true, DerEncoding.sequence()),
        extension("2.5.29.15", true, DerEncoding.bitString(byteArrayOf(0x80.toByte()), 7)),
        extension("2.5.29.37", false, DerEncoding.sequence(DerEncoding.oid(X509Certificates.READER_AUTH_EKU_OID))),
    )

    private fun issue(
        publicKey: PublicKey,
        subject: ByteArray,
        from: Instant,
        until: Instant,
        vararg extensions: ByteArray,
    ): X509Certificate {
        val serial = BigInteger(159, SecureRandom()).setBit(158)
        val body = DerEncoding.sequence(
            DerEncoding.context(0, DerEncoding.integer(BigInteger.valueOf(2))),
            DerEncoding.integer(serial),
            algorithm,
            issuer,
            DerEncoding.sequence(DerEncoding.utcTime(from), DerEncoding.utcTime(until)),
            subject,
            publicKey.encoded,
            DerEncoding.context(3, DerEncoding.sequence(*extensions)),
        )
        val signature = Signature.getInstance("SHA256withECDSA").run {
            initSign(key.private)
            update(body)
            sign()
        }
        return X509Certificates.parse(DerEncoding.sequence(body, algorithm, DerEncoding.bitString(signature)))
    }

    private fun name(cn: String) = DerEncoding.sequence(
        DerEncoding.set(DerEncoding.sequence(DerEncoding.oid("2.5.4.3"), DerEncoding.utf8(cn))),
    )

    private fun extension(oid: String, critical: Boolean, value: ByteArray): ByteArray =
        if (critical) DerEncoding.sequence(DerEncoding.oid(oid), DerEncoding.boolean(true), DerEncoding.octetString(value))
        else DerEncoding.sequence(DerEncoding.oid(oid), DerEncoding.octetString(value))
}
