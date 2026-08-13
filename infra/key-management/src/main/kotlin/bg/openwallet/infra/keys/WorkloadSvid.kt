package bg.openwallet.infra.keys

import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Signature
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter

/** Parsed by the broker as an X.509 chain; no asserted owner or run crosses the request boundary. */
class WorkloadSvid(certificateChainDer: List<ByteArray>) {
    private val storedCertificateChainDer = certificateChainDer.map(ByteArray::clone)

    internal fun certificateChainDer(): List<ByteArray> = storedCertificateChainDer.map(ByteArray::clone)
}

internal data class WorkloadSvidLeafProfile(
    val uriSans: List<String>? = null,
    val notBefore: Instant,
    val notAfter: Instant,
    val ca: Boolean = false,
    val digitalSignature: Boolean = true,
)

/**
 * Capability handed to the run's SPIRE KeyManager during provisioning. Application callers receive
 * only [WorkloadSvid] values from the Workload API and cannot mint caller identities through the broker route.
 */
class WorkloadSvidIssuer private constructor(
    private val ca: KeyPair,
    private val issuerCommonName: String,
    trustRootDer: ByteArray,
    private val random: SecureRandom,
    private val clock: () -> Instant,
) {
    private val storedTrustRootDer = trustRootDer.clone()

    fun trustRootDer(): ByteArray = storedTrustRootDer.clone()

    fun issue(spiffeId: String): WorkloadSvid {
        val now = clock()
        return issue(listOf(spiffeId), now.minus(Duration.ofMinutes(1)), now.plus(Duration.ofHours(23)).plus(Duration.ofMinutes(59)))
    }

    internal fun issue(uriSans: List<String>, notBefore: Instant, notAfter: Instant): WorkloadSvid {
        require(uriSans.isNotEmpty()) { "an X.509 SVID needs a URI SAN" }
        require(notAfter.isAfter(notBefore)) { "X.509 SVID validity is empty" }
        require(Duration.between(notBefore, notAfter) <= Duration.ofHours(24)) {
            "X.509 SVID exceeds 24 hours"
        }
        return issueUnchecked(WorkloadSvidLeafProfile(uriSans, notBefore, notAfter))
    }

    internal fun issueUnchecked(profile: WorkloadSvidLeafProfile): WorkloadSvid {
        val subject = KeyPairGenerator.getInstance("EC").run {
            initialize(java.security.spec.ECGenParameterSpec("secp256r1"), random)
            generateKeyPair()
        }
        val der = WorkloadX509.svid(
            ca,
            issuerCommonName,
            subject.public.encoded.clone(),
            profile.uriSans?.toList(),
            profile.notBefore,
            profile.notAfter,
            serial(),
            profile.ca,
            profile.digitalSignature,
        )
        return WorkloadSvid(listOf(der))
    }

    private fun serial(): ByteArray = ByteArray(16).also { value ->
        random.nextBytes(value)
        value[0] = (value[0].toInt() and 0x7f).toByte()
        if (value.all { it == 0.toByte() }) value[value.lastIndex] = 1
    }

    companion object {
        internal fun create(runId: String, ca: KeyPair, random: SecureRandom, clock: () -> Instant): WorkloadSvidIssuer {
            val now = clock()
            val issuerCommonName = "BGOW Synthetic SPIFFE Workload Root $runId"
            val rootDer = WorkloadX509.root(
                ca,
                issuerCommonName,
                now.minus(Duration.ofMinutes(5)),
                now.plus(Duration.ofDays(61)).minus(Duration.ofMinutes(5)),
                ByteArray(16).also { value ->
                    random.nextBytes(value)
                    value[0] = (value[0].toInt() and 0x7f).toByte()
                    if (value.all { it == 0.toByte() }) value[value.lastIndex] = 1
                },
            )
            return WorkloadSvidIssuer(ca, issuerCommonName, rootDer, random, clock)
        }
    }
}

private object WorkloadX509 {
    private val signatureAlgorithm = Der.sequence(Der.oid("1.2.840.10045.4.3.2"))
    private val utc = DateTimeFormatter.ofPattern("yyyyMMddHHmmss'Z'").withZone(ZoneOffset.UTC)

    fun root(pair: KeyPair, issuerCommonName: String, notBefore: Instant, notAfter: Instant, serial: ByteArray): ByteArray {
        val issuerName = name(issuerCommonName)
        val extensions = Der.sequence(
            extension("2.5.29.19", true, Der.sequence(Der.bool(true), Der.integer(byteArrayOf(0)))),
            extension("2.5.29.15", true, Der.bitString(byteArrayOf(0x06), 1)),
        )
        val tbs = tbs(serial, issuerName, issuerName, notBefore, notAfter, pair.public.encoded.clone(), extensions)
        return certificate(tbs, pair)
    }

    fun svid(
        issuer: KeyPair,
        issuerCommonName: String,
        subjectPublicSpki: ByteArray,
        uriSans: List<String>?,
        notBefore: Instant,
        notAfter: Instant,
        serial: ByteArray,
        ca: Boolean,
        digitalSignature: Boolean,
    ): ByteArray {
        val extensions = buildList {
            add(extension("2.5.29.19", true, if (ca) Der.sequence(Der.bool(true)) else Der.sequence()))
            add(
                extension(
                    "2.5.29.15",
                    true,
                    if (digitalSignature) Der.bitString(byteArrayOf(0x80.toByte()), 7)
                    else Der.bitString(byteArrayOf(0x04), 1),
                ),
            )
            add(
                extension(
                    "2.5.29.37",
                    true,
                    Der.sequence(Der.oid("1.3.6.1.5.5.7.3.1"), Der.oid("1.3.6.1.5.5.7.3.2")),
                ),
            )
            uriSans?.let { values ->
                val san = Der.sequence(*values.map { Der.tag(0x86, it.toByteArray(Charsets.US_ASCII)) }.toTypedArray())
                add(extension("2.5.29.17", true, san))
            }
        }
        val tbs = tbs(
            serial,
            name(issuerCommonName),
            if (uriSans == null) name("BGOW malformed SVID without URI SAN") else Der.sequence(),
            notBefore,
            notAfter,
            subjectPublicSpki.clone(),
            Der.sequence(*extensions.toTypedArray()),
        )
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
        Der.integer(serial.clone()),
        signatureAlgorithm,
        issuer,
        Der.sequence(Der.generalizedTime(utc.format(notBefore)), Der.generalizedTime(utc.format(notAfter))),
        subject,
        spki.clone(),
        Der.tag(0xa3, extensions),
    )

    private fun certificate(tbs: ByteArray, signer: KeyPair): ByteArray {
        val input = tbs.clone()
        val signature = Signature.getInstance("SHA256withECDSA")
        signature.initSign(signer.private)
        signature.update(input)
        return Der.sequence(input, signatureAlgorithm, Der.bitString(signature.sign(), 0))
    }

    private fun name(commonName: String): ByteArray = Der.sequence(
        Der.set(Der.sequence(Der.oid("2.5.4.3"), Der.utf8(commonName))),
    )

    private fun extension(oid: String, critical: Boolean, value: ByteArray): ByteArray =
        if (critical) Der.sequence(Der.oid(oid), Der.bool(true), Der.octet(value.clone()))
        else Der.sequence(Der.oid(oid), Der.octet(value.clone()))
}
