package bg.openwallet.androidwallet

import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECFieldFp
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Date

internal object DerEncoding {
    fun value(tag: Int, content: ByteArray): ByteArray = byteArrayOf(tag.toByte()) + length(content.size) + content

    fun sequence(vararg values: ByteArray): ByteArray = value(0x30, join(*values))

    fun set(vararg values: ByteArray): ByteArray {
        val sorted = values.sortedWith { left, right -> compareUnsigned(left, right) }
        return value(0x31, sorted.fold(ByteArray(0), ByteArray::plus))
    }

    fun integer(value: BigInteger): ByteArray = value(0x02, value.toByteArray())

    fun oid(value: String): ByteArray {
        val arcs = value.split('.').map(String::toLong)
        require(arcs.size >= 2 && arcs[0] in 0..2 && arcs[1] >= 0) { "invalid object identifier" }
        val encoded = ArrayList<Byte>()
        appendBase128(encoded, arcs[0] * 40 + arcs[1])
        arcs.drop(2).forEach { appendBase128(encoded, it) }
        return value(0x06, encoded.toByteArray())
    }

    fun octetString(bytes: ByteArray): ByteArray = value(0x04, bytes)

    fun bitString(bytes: ByteArray, unusedBits: Int = 0): ByteArray {
        require(unusedBits in 0..7)
        return value(0x03, byteArrayOf(unusedBits.toByte()) + bytes)
    }

    fun boolean(value: Boolean): ByteArray = value(0x01, byteArrayOf(if (value) 0xff.toByte() else 0))

    fun utf8(value: String): ByteArray = value(0x0c, value.toByteArray(StandardCharsets.UTF_8))

    fun utcTime(instant: Instant): ByteArray = value(
        0x17,
        DateTimeFormatter.ofPattern("yyMMddHHmmss'Z'").withZone(ZoneOffset.UTC)
            .format(instant).toByteArray(StandardCharsets.US_ASCII),
    )

    fun context(tag: Int, content: ByteArray): ByteArray = value(0xa0 + tag, content)

    fun join(vararg values: ByteArray): ByteArray = values.fold(ByteArray(0), ByteArray::plus)

    private fun length(size: Int): ByteArray {
        require(size >= 0)
        if (size < 128) return byteArrayOf(size.toByte())
        val raw = BigInteger.valueOf(size.toLong()).toByteArray().dropWhile { it == 0.toByte() }.toByteArray()
        return byteArrayOf((0x80 or raw.size).toByte()) + raw
    }

    private fun appendBase128(output: MutableList<Byte>, value: Long) {
        require(value >= 0)
        var current = value
        val parts = ArrayList<Byte>()
        do {
            parts += (current and 0x7f).toByte()
            current = current ushr 7
        } while (current != 0L)
        parts.indices.reversed().forEach { index ->
            output += ((parts[index].toInt() and 0x7f) or if (index != 0) 0x80 else 0).toByte()
        }
    }

    private fun compareUnsigned(left: ByteArray, right: ByteArray): Int {
        for (index in 0 until minOf(left.size, right.size)) {
            val result = (left[index].toInt() and 0xff).compareTo(right[index].toInt() and 0xff)
            if (result != 0) return result
        }
        return left.size.compareTo(right.size)
    }
}

internal enum class SyntheticLeafPurpose { DOCUMENT_SIGNING, READER_AUTH }

internal data class SyntheticLeafOptions(
    val purpose: SyntheticLeafPurpose,
    val validityDays: Int = 30,
    val emptySubject: Boolean = true,
    val digitalSignatureOnly: Boolean = true,
    val includeQcStatements: Boolean = false,
    val serialOctets: Int = 16,
)

data class SyntheticCertificateChain(
    val leafDer: ByteArray,
    val rootDer: ByteArray,
) {
    fun leaf(): X509Certificate = X509Certificates.parse(leafDer)
    fun root(): X509Certificate = X509Certificates.parse(rootDer)
}

internal object X509Certificates {
    const val ECDSA_SHA256_OID = "1.2.840.10045.4.3.2"
    const val READER_AUTH_EKU_OID = "1.0.18013.5.1.6"
    const val QC_STATEMENTS_OID = "1.3.6.1.5.5.7.1.3"
    private const val BASIC_CONSTRAINTS_OID = "2.5.29.19"
    private const val KEY_USAGE_OID = "2.5.29.15"
    private const val EXTENDED_KEY_USAGE_OID = "2.5.29.37"
    private const val COMMON_NAME_OID = "2.5.4.3"
    private val random = SecureRandom()
    private val p256Field = BigInteger("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF", 16)
    private val p256A = BigInteger("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC", 16)
    private val p256B = BigInteger("5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B", 16)
    private val p256GeneratorX = BigInteger("6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296", 16)
    private val p256GeneratorY = BigInteger("4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5", 16)
    private val p256Order = BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)

    fun parse(der: ByteArray): X509Certificate = CertificateFactory.getInstance("X.509")
        .generateCertificate(ByteArrayInputStream(der)) as X509Certificate

    fun issue(publicKey: PublicKey, options: SyntheticLeafOptions): SyntheticCertificateChain {
        requireP256(publicKey)
        require(options.validityDays > 0)
        require(options.serialOctets > 0)
        val caPair = KeyPairGenerator.getInstance("EC").run {
            initialize(ECGenParameterSpec("secp256r1"))
            generateKeyPair()
        }
        val now = Instant.now().minusSeconds(60)
        val rootName = name(
            if (options.purpose == SyntheticLeafPurpose.DOCUMENT_SIGNING) "synthetic-signing-ca-v1"
            else "rp-access-ca-v1",
        )
        val rootTbs = certificateBody(
            caPair.public,
            rootName,
            rootName,
            positiveSerial(16),
            now,
            now.plusSeconds(31L * 24 * 60 * 60),
            listOf(
                extension(BASIC_CONSTRAINTS_OID, true, DerEncoding.sequence(DerEncoding.boolean(true))),
                extension(KEY_USAGE_OID, true, DerEncoding.bitString(byteArrayOf(0x04), 2)),
            ),
        )
        val root = certificate(rootTbs, caPair.private)
        val leafSubject = if (options.emptySubject) name("Synthetic Test Signer No Identity") else name("Person Identity")
        val leafExtensions = mutableListOf(
            extension(BASIC_CONSTRAINTS_OID, true, DerEncoding.sequence()),
            extension(
                KEY_USAGE_OID,
                true,
                if (options.digitalSignatureOnly) DerEncoding.bitString(byteArrayOf(0x80.toByte()), 7)
                else DerEncoding.bitString(byteArrayOf(0x88.toByte()), 3),
            ),
        )
        if (options.purpose == SyntheticLeafPurpose.READER_AUTH) {
            leafExtensions += extension(
                EXTENDED_KEY_USAGE_OID,
                false,
                DerEncoding.sequence(DerEncoding.oid(READER_AUTH_EKU_OID)),
            )
        }
        if (options.includeQcStatements) {
            leafExtensions += extension(QC_STATEMENTS_OID, false, DerEncoding.sequence())
        }
        val leafTbs = certificateBody(
            publicKey,
            rootName,
            leafSubject,
            positiveSerial(options.serialOctets),
            now,
            now.plusSeconds(options.validityDays.toLong() * 24 * 60 * 60),
            leafExtensions,
        )
        return SyntheticCertificateChain(certificate(leafTbs, caPair.private), root)
    }

    fun requireP256(publicKey: PublicKey) {
        require(publicKey is ECPublicKey && publicKey.algorithm == "EC") { "public key is not EC" }
        val parameters = publicKey.params
        val field = parameters.curve.field
        require(
            field is ECFieldFp &&
                field.p == p256Field &&
                parameters.curve.a == p256A &&
                parameters.curve.b == p256B &&
                parameters.generator.affineX == p256GeneratorX &&
                parameters.generator.affineY == p256GeneratorY &&
                parameters.order == p256Order &&
                parameters.cofactor == 1,
        ) {
            "public key is not P-256"
        }
    }

    private fun certificateBody(
        publicKey: PublicKey,
        issuer: ByteArray,
        subject: ByteArray,
        serial: BigInteger,
        notBefore: Instant,
        notAfter: Instant,
        extensions: List<ByteArray>,
    ): ByteArray = DerEncoding.sequence(
        DerEncoding.context(0, DerEncoding.integer(BigInteger.TWO)),
        DerEncoding.integer(serial),
        algorithmIdentifier(),
        issuer,
        DerEncoding.sequence(DerEncoding.utcTime(notBefore), DerEncoding.utcTime(notAfter)),
        subject,
        publicKey.encoded,
        DerEncoding.context(3, DerEncoding.sequence(*extensions.toTypedArray())),
    )

    private fun certificate(tbs: ByteArray, issuerPrivateKey: PrivateKey): ByteArray {
        val signature = Signature.getInstance("SHA256withECDSA").run {
            initSign(issuerPrivateKey)
            update(tbs)
            sign()
        }
        return DerEncoding.sequence(tbs, algorithmIdentifier(), DerEncoding.bitString(signature))
    }

    private fun algorithmIdentifier(): ByteArray = DerEncoding.sequence(DerEncoding.oid(ECDSA_SHA256_OID))

    private fun extension(oid: String, critical: Boolean, inner: ByteArray): ByteArray = DerEncoding.sequence(
        DerEncoding.oid(oid),
        *if (critical) arrayOf(DerEncoding.boolean(true), DerEncoding.octetString(inner))
        else arrayOf(DerEncoding.octetString(inner)),
    )

    private fun name(commonName: String): ByteArray = DerEncoding.sequence(
        DerEncoding.set(DerEncoding.sequence(DerEncoding.oid(COMMON_NAME_OID), DerEncoding.utf8(commonName))),
    )

    private fun positiveSerial(octets: Int): BigInteger {
        val bytes = ByteArray(octets).also(random::nextBytes)
        if (bytes.all { it == 0.toByte() }) bytes[bytes.lastIndex] = 1
        return BigInteger(1, bytes)
    }
}

internal object CborEncoding {
    fun array(vararg values: ByteArray): ByteArray = major(4, values.size.toLong()) + DerEncoding.join(*values)
    fun map(vararg pairs: Pair<ByteArray, ByteArray>): ByteArray =
        major(5, pairs.size.toLong()) + pairs.fold(ByteArray(0)) { bytes, pair -> bytes + pair.first + pair.second }
    fun bytes(value: ByteArray): ByteArray = major(2, value.size.toLong()) + value
    fun text(value: String): ByteArray {
        val bytes = value.toByteArray(StandardCharsets.UTF_8)
        return major(3, bytes.size.toLong()) + bytes
    }
    fun integer(value: Long): ByteArray = if (value >= 0) major(0, value) else major(1, -1 - value)
    fun nullValue(): ByteArray = byteArrayOf(0xf6.toByte())

    private fun major(type: Int, value: Long): ByteArray {
        require(type in 0..7 && value >= 0)
        return when {
            value < 24 -> byteArrayOf(((type shl 5) or value.toInt()).toByte())
            value <= 0xff -> byteArrayOf(((type shl 5) or 24).toByte(), value.toByte())
            value <= 0xffff -> byteArrayOf(
                ((type shl 5) or 25).toByte(),
                (value ushr 8).toByte(),
                value.toByte(),
            )
            else -> byteArrayOf(
                ((type shl 5) or 26).toByte(),
                (value ushr 24).toByte(),
                (value ushr 16).toByte(),
                (value ushr 8).toByte(),
                value.toByte(),
            )
        }
    }
}

object CoseSign1 {
    private val protectedHeader = CborEncoding.map(CborEncoding.integer(1) to CborEncoding.integer(-7))

    fun signDetached(privateKey: PrivateKey, detachedPayload: ByteArray): ByteArray {
        require(detachedPayload.isNotEmpty()) { "COSE detached payload is absent" }
        val signature = Signature.getInstance("SHA256withECDSAinP1363Format").run {
            initSign(privateKey)
            update(signatureStructure(detachedPayload))
            sign()
        }
        require(signature.size == 64) { "ES256 signature is not P-1363 encoded" }
        return CborEncoding.array(
            CborEncoding.bytes(protectedHeader),
            CborEncoding.map(),
            CborEncoding.nullValue(),
            CborEncoding.bytes(signature),
        )
    }

    fun verifyDetached(publicKey: PublicKey, detachedPayload: ByteArray, coseSign1: ByteArray): Boolean {
        X509Certificates.requireP256(publicKey)
        if (detachedPayload.isEmpty()) return false
        val parsed = runCatching { CoseSign1Reader(coseSign1).read() }.getOrNull() ?: return false
        if (!parsed.protectedHeader.contentEquals(protectedHeader) || parsed.signature.size != 64) return false
        return Signature.getInstance("SHA256withECDSAinP1363Format").run {
            initVerify(publicKey)
            update(signatureStructure(detachedPayload))
            verify(parsed.signature)
        }
    }

    private fun signatureStructure(payload: ByteArray): ByteArray = CborEncoding.array(
        CborEncoding.text("Signature1"),
        CborEncoding.bytes(protectedHeader),
        CborEncoding.bytes(ByteArray(0)),
        CborEncoding.bytes(payload),
    )
}

private data class ParsedCoseSign1(val protectedHeader: ByteArray, val signature: ByteArray)

private class CoseSign1Reader(private val bytes: ByteArray) {
    private var offset = 0

    fun read(): ParsedCoseSign1 {
        require(readHead(4) == 4L) { "COSE_Sign1 is not a four-item array" }
        val protected = readBytes()
        require(readHead(5) == 0L) { "COSE_Sign1 unprotected header is not empty" }
        require(readByte() == 0xf6) { "COSE_Sign1 payload is not detached" }
        val signature = readBytes()
        require(offset == bytes.size) { "COSE_Sign1 has trailing data" }
        return ParsedCoseSign1(protected, signature)
    }

    private fun readBytes(): ByteArray {
        val size = readHead(2).toInt()
        require(size >= 0 && offset + size <= bytes.size) { "truncated COSE byte string" }
        return bytes.copyOfRange(offset, offset + size).also { offset += size }
    }

    private fun readHead(expectedMajor: Int): Long {
        val head = readByte()
        require(head ushr 5 == expectedMajor) { "unexpected CBOR major type" }
        return when (val additional = head and 0x1f) {
            in 0..23 -> additional.toLong()
            24 -> readByte().toLong()
            25 -> (readByte().toLong() shl 8) or readByte().toLong()
            26 -> (readByte().toLong() shl 24) or (readByte().toLong() shl 16) or
                (readByte().toLong() shl 8) or readByte().toLong()
            else -> error("unsupported CBOR length")
        }
    }

    private fun readByte(): Int {
        require(offset < bytes.size) { "truncated COSE_Sign1" }
        return bytes[offset++].toInt() and 0xff
    }
}

internal fun X509Certificate.requireCurrentlyValid() = checkValidity(Date.from(Instant.now()))
