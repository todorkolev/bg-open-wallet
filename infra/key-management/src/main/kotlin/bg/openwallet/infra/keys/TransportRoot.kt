package bg.openwallet.infra.keys

import java.io.ByteArrayOutputStream
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.concurrent.atomic.AtomicReference

class TransportRootProjection internal constructor(
    certificateDer: ByteArray,
    val derSha256: String,
    val spkiSha256: String,
) {
    private val storedDer = certificateDer.clone()
    fun certificateDer(): ByteArray = storedDer.clone()
}

class Tls13CertificateVerifySignature internal constructor(
    val scheme: String,
    private val storedSignature: ByteArray,
) {
    fun signature(): ByteArray = storedSignature.clone()
}

/** Opaque custody for the exact private key certified by [certificateDer]. */
class EdgeCertificateCustody internal constructor(
    certificateDer: ByteArray,
    publicKeySpki: ByteArray,
    private val pair: KeyPair,
    private val random: SecureRandom,
) {
    private val storedDer = certificateDer.clone()
    private val storedSpki = publicKeySpki.clone()
    fun certificateDer(): ByteArray = storedDer.clone()
    fun publicKeySpki(): ByteArray = storedSpki.clone()

    fun signTls13CertificateVerify(transcriptSha256: ByteArray): Tls13CertificateVerifySignature {
        require(transcriptSha256.size == 32) { "TLS 1.3 CertificateVerify requires a SHA-256 transcript hash" }
        val input = ByteArray(64) { 0x20 } +
            "TLS 1.3, server CertificateVerify".toByteArray(Charsets.US_ASCII) +
            byteArrayOf(0) + transcriptSha256
        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(pair.private, random)
        signer.update(input)
        return Tls13CertificateVerifySignature("ecdsa_secp256r1_sha256", signer.sign())
    }
}

internal fun interface RootIssuanceRendezvous { fun afterStateRead() }
internal fun interface RootSignatureObserver { fun beforeSignature() }

private sealed interface RootState {
    data class IssuanceOpen(val pair: KeyPair, val root: X509Certificate) : RootState
    data object Sealed : RootState
}

/** P-256 root custody with exactly one edge issuance followed by policy seal. */
class TransportRootCustody private constructor(
    runStart: Instant,
    plannedTeardown: Instant,
    private val random: SecureRandom = SecureRandom(),
    private val issuanceRendezvous: RootIssuanceRendezvous = RootIssuanceRendezvous {},
    private val rootSignatureObserver: RootSignatureObserver = RootSignatureObserver {},
) {
    constructor(
        runStart: Instant,
        plannedTeardown: Instant,
        random: SecureRandom = SecureRandom(),
    ) : this(runStart, plannedTeardown, random, RootIssuanceRendezvous {}, RootSignatureObserver {})

    internal constructor(
        runStart: Instant,
        plannedTeardown: Instant,
        issuanceRendezvous: RootIssuanceRendezvous,
        rootSignatureObserver: RootSignatureObserver,
        random: SecureRandom = SecureRandom(),
    ) : this(runStart, plannedTeardown, random, issuanceRendezvous, rootSignatureObserver)

    private val notBefore = runStart
    private val notAfter = plannedTeardown.plus(Duration.ofDays(31))
    private val state: AtomicReference<RootState>
    val root: TransportRootProjection

    init {
        require(plannedTeardown.isAfter(runStart.plus(Duration.ofHours(24)))) { "run duration must exceed 24 hours" }
        require(!plannedTeardown.isAfter(runStart.plus(Duration.ofDays(30)))) { "run duration must not exceed 30 days" }
        require(Duration.between(notBefore, notAfter) <= Duration.ofDays(61)) { "transport root exceeds 61 days" }
        val pair = p256()
        val rootDer = X509Builder.root(pair, notBefore, notAfter, serial(), "BGOW Synthetic Transport Root")
        val certificate = CertificateFactory.getInstance("X.509")
            .generateCertificate(rootDer.inputStream()) as X509Certificate
        certificate.verify(pair.public)
        root = TransportRootProjection(rootDer, Digests.sha256(rootDer), Digests.sha256(pair.public.encoded))
        state = AtomicReference(RootState.IssuanceOpen(pair, certificate))
    }

    fun issueExactEdge(authority: String = "wallet.bg-open-wallet.test"): EdgeCertificateCustody {
        require(authority == "wallet.bg-open-wallet.test") { "undeclared edge authority" }
        val open = state.get() as? RootState.IssuanceOpen ?: throw IllegalStateException("transport root is sealed")
        issuanceRendezvous.afterStateRead()
        if (!state.compareAndSet(open, RootState.Sealed)) throw IllegalStateException("concurrent edge issuance refused")
        val edge = p256()
        val edgeDer = X509Builder.edge(
            issuer = open.pair,
            subjectPublic = edge.public.encoded,
            notBefore = notBefore,
            notAfter = notAfter,
            serial = serial(),
            authority = authority,
            rootSignatureObserver = rootSignatureObserver,
        )
        val certificate = CertificateFactory.getInstance("X.509")
            .generateCertificate(edgeDer.inputStream()) as X509Certificate
        certificate.verify(open.pair.public)
        return EdgeCertificateCustody(edgeDer, edge.public.encoded, edge, random)
    }

    fun sealed(): Boolean = state.get() === RootState.Sealed

    private fun p256(): KeyPair {
        val generator = KeyPairGenerator.getInstance("EC")
        generator.initialize(java.security.spec.ECGenParameterSpec("secp256r1"), random)
        return generator.generateKeyPair()
    }

    private fun serial(): ByteArray {
        val value = ByteArray(16)
        random.nextBytes(value)
        value[0] = (value[0].toInt() and 0x7f).toByte()
        if (value.all { it == 0.toByte() }) value[value.lastIndex] = 1
        return value
    }
}

private object X509Builder {
    private val signatureAlgorithm = Der.sequence(Der.oid("1.2.840.10045.4.3.2"))
    private val utc = DateTimeFormatter.ofPattern("yyyyMMddHHmmss'Z'").withZone(ZoneOffset.UTC)

    fun root(pair: KeyPair, notBefore: Instant, notAfter: Instant, serial: ByteArray, commonName: String): ByteArray {
        val name = name(commonName)
        val extensions = Der.sequence(
            extension("2.5.29.19", true, Der.sequence(Der.bool(true), Der.integer(byteArrayOf(0)))),
            extension("2.5.29.15", true, Der.bitString(byteArrayOf(0x06), 1)),
        )
        val tbs = tbs(serial, name, name, notBefore, notAfter, pair.public.encoded, extensions)
        return certificate(tbs, pair)
    }

    fun edge(
        issuer: KeyPair,
        subjectPublic: ByteArray,
        notBefore: Instant,
        notAfter: Instant,
        serial: ByteArray,
        authority: String,
        rootSignatureObserver: RootSignatureObserver,
    ): ByteArray {
        val extensions = Der.sequence(
            extension("2.5.29.19", true, Der.sequence()),
            extension("2.5.29.15", true, Der.bitString(byteArrayOf(0x80.toByte()), 7)),
            extension("2.5.29.37", false, Der.sequence(Der.oid("1.3.6.1.5.5.7.3.1"))),
            extension("2.5.29.17", false, Der.sequence(Der.tag(0x82, authority.toByteArray(Charsets.US_ASCII)))),
        )
        val tbs = tbs(
            serial,
            name("BGOW Synthetic Transport Root"),
            name(authority),
            notBefore,
            notAfter,
            subjectPublic,
            extensions,
        )
        rootSignatureObserver.beforeSignature()
        return certificate(tbs, issuer)
    }

    private fun tbs(
        serial: ByteArray,
        issuer: ByteArray,
        subject: ByteArray,
        notBefore: Instant,
        notAfter: Instant,
        spki: ByteArray,
        extensions: ByteArray,
    ): ByteArray = Der.sequence(
        Der.tag(0xa0, Der.integer(byteArrayOf(2))),
        Der.integer(serial),
        signatureAlgorithm,
        issuer,
        Der.sequence(Der.generalizedTime(utc.format(notBefore)), Der.generalizedTime(utc.format(notAfter))),
        subject,
        spki,
        Der.tag(0xa3, extensions),
    )

    private fun certificate(tbs: ByteArray, signer: KeyPair): ByteArray {
        val signature = Signature.getInstance("SHA256withECDSA")
        signature.initSign(signer.private)
        signature.update(tbs)
        return Der.sequence(tbs, signatureAlgorithm, Der.bitString(signature.sign(), 0))
    }

    private fun name(commonName: String): ByteArray = Der.sequence(
        Der.set(Der.sequence(Der.oid("2.5.4.3"), Der.utf8(commonName))),
    )

    private fun extension(oid: String, critical: Boolean, value: ByteArray): ByteArray =
        if (critical) Der.sequence(Der.oid(oid), Der.bool(true), Der.octet(value))
        else Der.sequence(Der.oid(oid), Der.octet(value))
}

internal object Der {
    fun sequence(vararg values: ByteArray): ByteArray = tag(0x30, join(values))
    fun set(vararg values: ByteArray): ByteArray = tag(0x31, join(values))
    fun integer(unsigned: ByteArray): ByteArray {
        var start = 0
        while (start < unsigned.lastIndex && unsigned[start] == 0.toByte()) start++
        val body = unsigned.copyOfRange(start, unsigned.size)
        return tag(0x02, if (body[0].toInt() and 0x80 != 0) byteArrayOf(0) + body else body)
    }
    fun bool(value: Boolean): ByteArray = tag(0x01, byteArrayOf(if (value) 0xff.toByte() else 0))
    fun octet(value: ByteArray): ByteArray = tag(0x04, value)
    fun bitString(value: ByteArray, unusedBits: Int): ByteArray = tag(0x03, byteArrayOf(unusedBits.toByte()) + value)
    fun utf8(value: String): ByteArray = tag(0x0c, value.toByteArray(Charsets.UTF_8))
    fun generalizedTime(value: String): ByteArray = tag(0x18, value.toByteArray(Charsets.US_ASCII))

    fun oid(value: String): ByteArray {
        val parts = value.split('.').map { it.toLong() }
        require(parts.size >= 2 && parts[0] in 0..2 && parts[1] >= 0)
        val output = ByteArrayOutputStream()
        base128(output, parts[0] * 40 + parts[1])
        parts.drop(2).forEach { base128(output, it) }
        return tag(0x06, output.toByteArray())
    }

    fun tag(tag: Int, value: ByteArray): ByteArray = byteArrayOf(tag.toByte()) + length(value.size) + value

    private fun base128(output: ByteArrayOutputStream, value: Long) {
        require(value >= 0)
        val bytes = mutableListOf((value and 0x7f).toInt())
        var remaining = value ushr 7
        while (remaining != 0L) {
            bytes += ((remaining and 0x7f).toInt() or 0x80)
            remaining = remaining ushr 7
        }
        bytes.asReversed().forEach(output::write)
    }

    private fun length(value: Int): ByteArray {
        if (value < 128) return byteArrayOf(value.toByte())
        val raw = byteArrayOf(
            (value ushr 24).toByte(), (value ushr 16).toByte(), (value ushr 8).toByte(), value.toByte(),
        ).dropWhile { it == 0.toByte() }.toByteArray()
        return byteArrayOf((0x80 or raw.size).toByte()) + raw
    }

    private fun join(values: Array<out ByteArray>): ByteArray {
        val output = ByteArrayOutputStream()
        values.forEach(output::write)
        return output.toByteArray()
    }
}
