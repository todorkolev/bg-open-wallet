package bg.openwallet.infra.keys

import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.interfaces.ECPublicKey
import java.security.spec.ECFieldFp
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Base64
import java.util.HexFormat

internal enum class RunCertificateValidity { TEARDOWN, TEARDOWN_PLUS_31_DAYS, RUN_START_PLUS_31_DAYS }

/** One certificate of the pre-run plan: a token-held CA root (issuer == subject) or a static leaf directly under one. */
internal data class RunCertificateRow(val subject: String, val issuer: String, val validity: RunCertificateValidity) {
    val root: Boolean get() = subject == issuer
    fun notAfter(horizon: RunHorizon): Instant = when (validity) {
        RunCertificateValidity.TEARDOWN -> horizon.expiresAt
        RunCertificateValidity.TEARDOWN_PLUS_31_DAYS -> horizon.expiresAt.plus(Duration.ofDays(31))
        RunCertificateValidity.RUN_START_PLUS_31_DAYS -> horizon.runStart.plus(Duration.ofDays(31))
    }
}

/**
 * The seventeen run certificates op 29 may issue (BGOW-001.169 AC 2; canonical versus chosen values in the README) and
 * the one TBSCertificate encoder that both the manager builder and the broker validator use. Every TBS byte follows
 * from a row, the prospective horizon and the two SPKIs except the serial and, for verifier-request-signer, the six RP
 * registry-fixture strings; the broker re-encodes a submitted TBS from those free values and signs it only if the bytes
 * are identical, so no submitted name, date, key, extension or encoding variant can reach the token.
 */
internal object RunCertificatePlan {
    const val RP_LEAF = "verifier-request-signer"
    private const val ACCESS_PROFILE = "SYNTHETIC_WRP_ACCESS_P256"
    private val utcTime = DateTimeFormatter.ofPattern("yyMMddHHmmss'Z'").withZone(ZoneOffset.UTC)
    private val generalizedTime = DateTimeFormatter.ofPattern("yyyyMMddHHmmss'Z'").withZone(ZoneOffset.UTC)
    private val ecdsaWithSha256 = Der.sequence(Der.oid("1.2.840.10045.4.3.2"))

    val rows: List<RunCertificateRow> = listOf(
        RunCertificateRow("wp-wua-root-ca", "wp-wua-root-ca", RunCertificateValidity.TEARDOWN_PLUS_31_DAYS),
        RunCertificateRow("pid-mdoc-iaca", "pid-mdoc-iaca", RunCertificateValidity.RUN_START_PLUS_31_DAYS),
        RunCertificateRow("pid-jwt-root-ca", "pid-jwt-root-ca", RunCertificateValidity.TEARDOWN_PLUS_31_DAYS),
        RunCertificateRow("poa-mdoc-iaca", "poa-mdoc-iaca", RunCertificateValidity.RUN_START_PLUS_31_DAYS),
        RunCertificateRow("status-root-ca", "status-root-ca", RunCertificateValidity.TEARDOWN_PLUS_31_DAYS),
        RunCertificateRow("rp-access-ca", "rp-access-ca", RunCertificateValidity.TEARDOWN_PLUS_31_DAYS),
        RunCertificateRow("device-signing-ca", "device-signing-ca", RunCertificateValidity.TEARDOWN_PLUS_31_DAYS),
        RunCertificateRow("wp-ka-signer", "wp-wua-root-ca", RunCertificateValidity.TEARDOWN),
        RunCertificateRow("wp-wia-signer", "wp-wua-root-ca", RunCertificateValidity.TEARDOWN),
        RunCertificateRow("pid-mdoc-document-signer", "pid-mdoc-iaca", RunCertificateValidity.TEARDOWN),
        RunCertificateRow("pid-sd-jwt-signer", "pid-jwt-root-ca", RunCertificateValidity.TEARDOWN),
        RunCertificateRow("poa-mdoc-document-signer", "poa-mdoc-iaca", RunCertificateValidity.TEARDOWN),
        RunCertificateRow("ka-status-signer", "status-root-ca", RunCertificateValidity.TEARDOWN_PLUS_31_DAYS),
        RunCertificateRow("pid-status-signer", "status-root-ca", RunCertificateValidity.TEARDOWN_PLUS_31_DAYS),
        RunCertificateRow("poa-status-signer", "status-root-ca", RunCertificateValidity.TEARDOWN_PLUS_31_DAYS),
        RunCertificateRow("wia-status-signer", "status-root-ca", RunCertificateValidity.TEARDOWN_PLUS_31_DAYS),
        RunCertificateRow(RP_LEAF, "rp-access-ca", RunCertificateValidity.TEARDOWN),
    )

    fun row(subject: String): RunCertificateRow? = rows.singleOrNull { it.subject == subject }

    fun commonName(subject: String, runId: String, rpId: String? = null): String = when (subject) {
        "rp-access-ca" -> "BGOW Synthetic RP Access CA $runId"
        "device-signing-ca" -> "synthetic-signing-ca-v1"
        RP_LEAF -> "$runId:${requireNotNull(rpId)}"
        else -> "BGOW Synthetic $subject"
    }

    fun tbs(
        row: RunCertificateRow,
        horizon: RunHorizon,
        issuerSpki: ByteArray,
        subjectSpki: ByteArray,
        serial: BigInteger,
        rpBinding: List<String> = emptyList(),
    ): ByteArray {
        horizon.validate()
        require(isUncompressedP256Spki(issuerSpki) && isUncompressedP256Spki(subjectSpki))
        require(!row.root || issuerSpki.contentEquals(subjectSpki))
        require(serial.signum() > 0 && serial.bitLength() in 120..128)
        val leafOfRp = row.subject == RP_LEAF
        require(if (leafOfRp) rpBinding.size == 6 && rpBinding.all { it.length in 1..256 && it.all { c -> c in ' '..'~' } } &&
            rpBinding[5].matches(Regex("[0-9a-f]{64}")) else rpBinding.isEmpty())
        val extensions = mutableListOf(
            extension("2.5.29.19", true, if (row.root) Der.sequence(Der.bool(true), Der.integer(byteArrayOf(0))) else Der.sequence()),
            extension("2.5.29.15", true, if (row.root) Der.bitString(byteArrayOf(0x06), 1) else Der.bitString(byteArrayOf(0x80.toByte()), 7)),
        )
        if (leafOfRp) extensions += extension("2.5.29.37", false, Der.sequence(Der.oid("1.0.18013.5.1.6")))
        extensions += extension("2.5.29.14", false, Der.octet(keyIdentifier(subjectSpki)))
        extensions += extension("2.5.29.35", false, Der.sequence(Der.tag(0x80, keyIdentifier(issuerSpki))))
        crlDistributionPoint(row.subject, horizon.runId)?.let { uri ->
            extensions += extension("2.5.29.31", false,
                Der.sequence(Der.sequence(Der.tag(0xa0, Der.tag(0xa0, Der.tag(0x86, uri.toByteArray(Charsets.US_ASCII)))))))
        }
        if (row.subject == "rp-access-ca") extensions += extension("1.3.6.1.4.1.55555.24.1", true, utf8Sequence(
            ACCESS_PROFILE, horizon.profileId, horizon.runId, horizon.runStart.toString(), horizon.expiresAt.toString()))
        if (leafOfRp) extensions += extension("1.3.6.1.4.1.55555.24.2", true, utf8Sequence(
            ACCESS_PROFILE, horizon.profileId, horizon.runId, "ONLINE_OPENID4VP", keyVersionId(RP_LEAF, subjectSpki),
            *rpBinding.toTypedArray()))
        return Der.sequence(
            Der.tag(0xa0, Der.integer(byteArrayOf(2))),
            Der.integer(serial.toByteArray()),
            ecdsaWithSha256,
            name(commonName(row.issuer, horizon.runId)),
            Der.sequence(time(horizon.runStart), time(row.notAfter(horizon))),
            name(commonName(row.subject, horizon.runId, rpBinding.firstOrNull())),
            subjectSpki,
            Der.tag(0xa3, Der.sequence(*extensions.toTypedArray())),
        )
    }

    /**
     * The serial (and the RP registry strings of verifier-request-signer) of a submitted TBS, if its re-encoding from
     * them is byte-identical; any other difference, encoding variant or trailing byte throws.
     */
    fun requireIntent(row: RunCertificateRow, horizon: RunHorizon, issuerSpki: ByteArray, subjectSpki: ByteArray,
                      submitted: ByteArray): BigInteger {
        val fields = children(submitted, 0x30)
        val serial = BigInteger(value(fields[1], 0x02))
        val strings = if (row.subject != RP_LEAF) emptyList() else children(value(fields[7], 0xa3), 0x30)
            .single { children(it, 0x30)[0].contentEquals(Der.oid("1.3.6.1.4.1.55555.24.2")) }
            .let { children(value(children(it, 0x30).last(), 0x04), 0x30) }
            .drop(5).map { value(it, 0x0c).toString(Charsets.UTF_8) }
        require(submitted.contentEquals(tbs(row, horizon, issuerSpki, subjectSpki, serial, strings)))
        return serial
    }

    fun certificate(tbs: ByteArray, signatureDer: ByteArray): ByteArray =
        Der.sequence(tbs, ecdsaWithSha256, Der.bitString(signatureDer, 0))

    fun keyVersionId(keyId: String, spki: ByteArray): String =
        keyId + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256").digest(spki))

    fun sha256(bytes: ByteArray): String = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes))

    private fun crlDistributionPoint(subject: String, runId: String): String? = when (subject) {
        "pid-mdoc-document-signer" -> "https://trust.bg-open-wallet.test/mdoc/eu.europa.ec.eudi.pid.1/crl/$runId.crl"
        "poa-mdoc-document-signer" -> "https://trust.bg-open-wallet.test/mdoc/eu.europa.ec.av.1/crl/$runId.crl"
        RP_LEAF -> "https://trust.bg-open-wallet.test/rp-access/$runId/crl.crl"
        else -> null
    }

    /** RFC 5280 key identifier method 1: SHA-1 of the subjectPublicKey bits (the 65-byte uncompressed point). */
    private fun keyIdentifier(spki: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-1").digest(spki.copyOfRange(spki.size - 65, spki.size))

    private fun time(at: Instant): ByteArray = if (at < Instant.parse("2050-01-01T00:00:00Z"))
        Der.tag(0x17, utcTime.format(at).toByteArray(Charsets.US_ASCII))
    else Der.generalizedTime(generalizedTime.format(at))

    private fun name(commonName: String): ByteArray =
        Der.sequence(Der.set(Der.sequence(Der.oid("2.5.4.3"), Der.utf8(commonName))))

    private fun utf8Sequence(vararg values: String): ByteArray = Der.sequence(*values.map(Der::utf8).toTypedArray())

    private fun extension(oid: String, critical: Boolean, value: ByteArray): ByteArray =
        if (critical) Der.sequence(Der.oid(oid), Der.bool(true), Der.octet(value))
        else Der.sequence(Der.oid(oid), Der.octet(value))

    /** The complete TLVs inside the one [tag] element that spans [element] exactly (definite short or long lengths). */
    private fun children(element: ByteArray, tag: Int): List<ByteArray> {
        val body = value(element, tag)
        val out = mutableListOf<ByteArray>()
        var offset = 0
        while (offset < body.size) {
            val end = offset + header(body, offset).let { (size, length) -> size + length }
            require(end <= body.size)
            out += body.copyOfRange(offset, end)
            offset = end
        }
        return out
    }

    private fun value(element: ByteArray, tag: Int): ByteArray {
        require(element.isNotEmpty() && element[0].toInt() and 0xff == tag)
        val (size, length) = header(element, 0)
        require(size + length == element.size)
        return element.copyOfRange(size, element.size)
    }

    /** Header size and content length of the TLV at [offset]; byte equality with the re-encoding enforces minimal form. */
    private fun header(bytes: ByteArray, offset: Int): Pair<Int, Int> {
        require(offset + 2 <= bytes.size)
        val first = bytes[offset + 1].toInt() and 0xff
        if (first < 0x80) return 2 to first
        val octets = first and 0x7f
        require(octets in 1..3 && offset + 2 + octets <= bytes.size)
        var length = 0
        repeat(octets) { length = (length shl 8) or (bytes[offset + 2 + it].toInt() and 0xff) }
        return 2 + octets to length
    }
}

/** DER prefix of an uncompressed P-256 SubjectPublicKeyInfo; the 65-byte point follows. */
private val P256_SPKI_PREFIX = HexFormat.of().parseHex("3059301306072a8648ce3d020106082a8648ce3d030107034200")

/** An exact uncompressed P-256 SPKI whose point is on the curve. */
internal fun isUncompressedP256Spki(spki: ByteArray): Boolean =
    spki.size == P256_SPKI_PREFIX.size + 65 && spki.copyOfRange(0, P256_SPKI_PREFIX.size).contentEquals(P256_SPKI_PREFIX) &&
        runCatching {
            val point = (KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spki)) as ECPublicKey).w
            val curve = AlgorithmParameters.getInstance("EC").apply { init(ECGenParameterSpec("secp256r1")) }
                .getParameterSpec(ECParameterSpec::class.java).curve
            val p = (curve.field as ECFieldFp).p
            val (x, y) = point.affineX to point.affineY
            x.signum() >= 0 && x < p && y.signum() >= 0 && y < p &&
                y.modPow(BigInteger.TWO, p) == x.pow(3).add(curve.a.multiply(x)).add(curve.b).mod(p)
        }.getOrDefault(false)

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
