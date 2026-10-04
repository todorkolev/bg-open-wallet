package bg.openwallet.infra.keys

import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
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

private val AUTHORITY = Regex("^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\\.)+bg-open-wallet\\.test$")
private const val EDGE_SUBJECT_CN = "BGOW_SYNTHETIC_RUN_EDGE_NON_AUTHORITATIVE_NAME_ONLY"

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
        val edge = p256()
        val edgeDer = issueOnce(edge.public.encoded, listOf(authority), authority)
        return EdgeCertificateCustody(edgeDer, edge.public.encoded, edge, random)
    }

    /**
     * Certifies the one edge key generated non-extractable in the isolated `transport-tls-edge` PKCS#11 token,
     * given only its exact P-256 SPKI, for the selected profile's exact ascending unique authority list, and then
     * seals root issuance. Returns only the public leaf DER; the root private key never leaves this object.
     */
    fun certifyExactEdge(edgeSpki: ByteArray, authorities: List<String>): ByteArray {
        require(isUncompressedP256Spki(edgeSpki)) {
            "edge key is not an uncompressed P-256 SPKI"
        }
        require(authorities.isNotEmpty() && authorities == authorities.distinct().sorted() &&
            "wallet.bg-open-wallet.test" in authorities && authorities.all(AUTHORITY::matches)) { "undeclared edge SAN inventory" }
        return issueOnce(edgeSpki.clone(), authorities, EDGE_SUBJECT_CN)
    }

    private fun issueOnce(subjectPublic: ByteArray, authorities: List<String>, commonName: String): ByteArray {
        val open = state.get() as? RootState.IssuanceOpen ?: throw IllegalStateException("transport root is sealed")
        issuanceRendezvous.afterStateRead()
        if (!state.compareAndSet(open, RootState.Sealed)) throw IllegalStateException("concurrent edge issuance refused")
        val edgeDer = X509Builder.edge(
            issuer = open.pair,
            subjectPublic = subjectPublic,
            notBefore = notBefore,
            notAfter = notAfter,
            serial = serial(),
            authorities = authorities,
            commonName = commonName,
            rootSignatureObserver = rootSignatureObserver,
        )
        val certificate = CertificateFactory.getInstance("X.509")
            .generateCertificate(edgeDer.inputStream()) as X509Certificate
        certificate.verify(open.pair.public)
        return edgeDer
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
            extension("2.5.29.14", false, Der.octet(keyIdentifier(pair.public.encoded))),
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
        authorities: List<String>,
        commonName: String,
        rootSignatureObserver: RootSignatureObserver,
    ): ByteArray {
        val extensions = Der.sequence(
            extension("2.5.29.19", true, Der.sequence()),
            extension("2.5.29.15", true, Der.bitString(byteArrayOf(0x80.toByte()), 7)),
            extension("2.5.29.37", false, Der.sequence(Der.oid("1.3.6.1.5.5.7.3.1"))),
            extension("2.5.29.17", false, Der.sequence(*authorities.map { Der.tag(0x82, it.toByteArray(Charsets.US_ASCII)) }.toTypedArray())),
            extension("2.5.29.14", false, Der.octet(keyIdentifier(subjectPublic))),
            extension("2.5.29.35", false, Der.sequence(Der.tag(0x80, keyIdentifier(issuer.public.encoded)))),
        )
        val tbs = tbs(
            serial,
            name("BGOW Synthetic Transport Root"),
            name(commonName),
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

    /** RFC 7093 method 1: the leftmost 160 bits of SHA-256 over the subjectPublicKey bits (the 65-byte P-256 point). */
    private fun keyIdentifier(spki: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(spki.copyOfRange(spki.size - 65, spki.size)).copyOf(20)

    private fun name(commonName: String): ByteArray = Der.sequence(
        Der.set(Der.sequence(Der.oid("2.5.4.3"), Der.utf8(commonName))),
    )

    private fun extension(oid: String, critical: Boolean, value: ByteArray): ByteArray =
        if (critical) Der.sequence(Der.oid(oid), Der.bool(true), Der.octet(value))
        else Der.sequence(Der.oid(oid), Der.octet(value))
}
