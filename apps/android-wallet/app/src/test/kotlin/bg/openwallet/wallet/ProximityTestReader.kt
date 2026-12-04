package bg.openwallet.wallet

import bg.openwallet.androidwallet.CborEncoding
import bg.openwallet.androidwallet.MdocReaderRequestBuilder
import bg.openwallet.androidwallet.ProximityReaderAccessPolicy
import bg.openwallet.androidwallet.WalletOwnedMdocEngagement
import bg.openwallet.androidwallet.testing.TestX509
import java.math.BigInteger
import java.nio.ByteBuffer
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** Minimal DER writer for test-only X.509 certificates (no external dependencies). */
internal object TestDer {
    private fun len(n: Int): ByteArray = when {
        n < 0x80 -> byteArrayOf(n.toByte())
        n <= 0xFF -> byteArrayOf(0x81.toByte(), n.toByte())
        else -> byteArrayOf(0x82.toByte(), (n shr 8).toByte(), n.toByte())
    }

    fun tlv(tag: Int, body: ByteArray): ByteArray = byteArrayOf(tag.toByte()) + len(body.size) + body
    fun seq(vararg items: ByteArray): ByteArray = tlv(0x30, items.fold(ByteArray(0), ByteArray::plus))
    fun set(vararg items: ByteArray): ByteArray = tlv(0x31, items.fold(ByteArray(0), ByteArray::plus))
    fun int(v: Long): ByteArray = tlv(0x02, BigInteger.valueOf(v).toByteArray())
    fun bool(v: Boolean): ByteArray = tlv(0x01, byteArrayOf(if (v) 0xFF.toByte() else 0))
    fun octet(v: ByteArray): ByteArray = tlv(0x04, v)
    fun bits(v: ByteArray, unused: Int = 0): ByteArray = tlv(0x03, byteArrayOf(unused.toByte()) + v)
    fun utf8(s: String): ByteArray = tlv(0x0C, s.toByteArray(Charsets.UTF_8))
    fun utc(i: Instant): ByteArray =
        tlv(0x17, DateTimeFormatter.ofPattern("yyMMddHHmmss'Z'").withZone(ZoneOffset.UTC).format(i).toByteArray())

    fun oid(dotted: String): ByteArray {
        val parts = dotted.split('.').map(String::toLong)
        val out = mutableListOf<Byte>()
        out += (parts[0] * 40 + parts[1]).toByte()
        for (part in parts.drop(2)) {
            var v = part
            val chunk = mutableListOf((v and 0x7F).toByte())
            v = v shr 7
            while (v > 0) {
                chunk.add(0, ((v and 0x7F) or 0x80).toByte())
                v = v shr 7
            }
            out += chunk
        }
        return tlv(0x06, out.toByteArray())
    }

    fun name(cn: String): ByteArray = seq(set(seq(oid("2.5.4.3"), utf8(cn))))
    fun ext(oid: String, critical: Boolean, inner: ByteArray): ByteArray =
        if (critical) seq(oid(oid), bool(true), octet(inner)) else seq(oid(oid), octet(inner))
}

internal fun testP256(): KeyPair = KeyPairGenerator.getInstance("EC").run {
    initialize(ECGenParameterSpec("secp256r1"))
    generateKeyPair()
}

/** Test reader PKI: a self-signed P-256 root CA and a reader leaf carrying the mdoc ReaderAuth EKU. */
internal class TestReaderPki(
    val readerName: String = "Verified Test Reader",
    leafEkus: List<String>? = listOf(READER_EKU),
    notBefore: Instant = Instant.now().minusSeconds(3_600),
    notAfter: Instant = Instant.now().plusSeconds(86_400),
) {
    private val rootKey = testP256()
    private val leafKey = testP256()
    val root: X509Certificate = issue(
        "Test Reader Root", "Test Reader Root", rootKey.public, rootKey.private, 1, notBefore, notAfter,
        TestDer.ext("2.5.29.19", true, TestDer.seq(TestDer.bool(true))),
        TestDer.ext("2.5.29.15", true, TestDer.bits(byteArrayOf(0x06), 1)),
    )
    val leaf: X509Certificate = issue(
        readerName, "Test Reader Root", leafKey.public, rootKey.private, 2, notBefore, notAfter,
        *listOfNotNull(
            TestDer.ext("2.5.29.19", true, TestDer.seq()),
            TestDer.ext("2.5.29.15", true, TestDer.bits(byteArrayOf(0x80.toByte()), 7)),
            leafEkus?.let { TestDer.ext("2.5.29.37", false, TestDer.seq(*it.map(TestDer::oid).toTypedArray())) },
        ).toTypedArray(),
    )

    val crlDer: ByteArray = TestX509.crl(root, rootKey.private, Instant.now().minusSeconds(60), Instant.now().plusSeconds(3_600))

    fun accessPolicy(
        now: Instant = Instant.now(),
        allowedAttributes: Set<String> = setOf("age_over_18"),
        crl: ByteArray = crlDer,
    ): ProximityReaderAccessPolicy = TestX509.readerAccessPolicy(
        leaf = leaf,
        crlDer = crl,
        now = now,
        allowedAttributes = allowedAttributes,
    )

    fun revokedCrl(now: Instant = Instant.now()): ByteArray = TestX509.crl(
        root,
        rootKey.private,
        now.minusSeconds(60),
        now.plusSeconds(3_600),
        crlNumber = 2L,
        revokedSerials = listOf(leaf.serialNumber),
    )

    fun signDer(message: ByteArray): ByteArray = Signature.getInstance("SHA256withECDSA").run {
        initSign(leafKey.private)
        update(message)
        sign()
    }

    companion object {
        const val READER_EKU = "1.0.18013.5.1.6"

        fun issue(
            subject: String,
            issuer: String,
            subjectKey: PublicKey,
            issuerKey: PrivateKey,
            serial: Long,
            notBefore: Instant,
            notAfter: Instant,
            vararg extensions: ByteArray,
        ): X509Certificate {
            val alg = TestDer.seq(TestDer.oid("1.2.840.10045.4.3.2"))
            val tbs = TestDer.seq(
                TestDer.tlv(0xA0, TestDer.int(2)),
                TestDer.int(serial),
                alg,
                TestDer.name(issuer),
                TestDer.seq(TestDer.utc(notBefore), TestDer.utc(notAfter)),
                TestDer.name(subject),
                subjectKey.encoded,
                TestDer.tlv(0xA3, TestDer.seq(*extensions)),
            )
            val sig = Signature.getInstance("SHA256withECDSA").run {
                initSign(issuerKey)
                update(tbs)
                sign()
            }
            return CertificateFactory.getInstance("X.509")
                .generateCertificate(TestDer.seq(tbs, alg, TestDer.bits(sig)).inputStream()) as X509Certificate
        }
    }
}

/** A reader-side ISO/IEC 18013-5 session for one wallet engagement, as a real verifier would build it. */
internal class TestReaderSession(
    engagement: WalletOwnedMdocEngagement,
    handoverCbor: ByteArray? = null,
    /** Encodes the reader COSE_Key; lets interop tests add extra labels (kid, alg) the wallet must keep verbatim. */
    encodeReaderKey: (ECPublicKey) -> ByteArray = ::coseKey,
) {
    private val readerKey = testP256()
    val readerKeyBytes: ByteArray = tag24(CborEncoding.bytes(encodeReaderKey(readerKey.public as ECPublicKey)))
    val transcript: ByteArray = CborEncoding.array(
        tag24(CborEncoding.bytes(engagement.encodedDeviceEngagement)),
        readerKeyBytes,
        handoverCbor ?: CborEncoding.nullValue(),
    )
    private val skReader: ByteArray
    val skDevice: ByteArray

    init {
        val secret = KeyAgreement.getInstance("ECDH").run {
            init(readerKey.private)
            doPhase(engagement.walletSessionPublicKey, true)
            generateSecret()
        }
        val salt = java.security.MessageDigest.getInstance("SHA-256").digest(tag24(CborEncoding.bytes(transcript)))
        val prk = hmac(salt, secret)
        skReader = hmac(prk, "SKReader\u0001".toByteArray(Charsets.US_ASCII))
        skDevice = hmac(prk, "SKDevice\u0001".toByteArray(Charsets.US_ASCII))
    }

    fun ageItems(
        intentToRetain: Boolean = false,
        docType: String = AGE_DOC,
        elements: List<String> = listOf("age_over_18"),
        namespace: String = AGE_DOC,
    ) = MdocReaderRequestBuilder.itemsRequestBytes(docType, mapOf(namespace to elements), intentToRetain)

    fun signedRequest(pki: TestReaderPki, items: ByteArray = ageItems()): ByteArray =
        MdocReaderRequestBuilder.signedDeviceRequest(transcript, items, listOf(pki.leaf.encoded), pki::signDer)

    fun unsignedRequest(items: ByteArray = ageItems()): ByteArray = CborEncoding.map(
        CborEncoding.text("version") to CborEncoding.text("1.0"),
        CborEncoding.text("docRequests") to CborEncoding.array(
            CborEncoding.map(CborEncoding.text("itemsRequest") to items),
        ),
    )

    /** Two signed DocRequests in one DeviceRequest (must be refused by the wallet). */
    fun twoDocRequests(pki: TestReaderPki): ByteArray {
        val items = ageItems()
        val readerAuth = MdocReaderRequestBuilder.readerAuthCoseSign1(
            bg.openwallet.wallet.proximity.MdocDeviceRequestParser.derToP1363(
                pki.signDer(MdocReaderRequestBuilder.readerAuthSigStructure(transcript, items)),
            ),
            listOf(pki.leaf.encoded),
        )
        val docRequest = CborEncoding.map(
            CborEncoding.text("itemsRequest") to items,
            CborEncoding.text("readerAuth") to readerAuth,
        )
        return CborEncoding.map(
            CborEncoding.text("version") to CborEncoding.text("1.0"),
            CborEncoding.text("docRequests") to CborEncoding.array(docRequest, docRequest),
        )
    }

    fun establishment(deviceRequest: ByteArray): ByteArray {
        val nonce = ByteBuffer.allocate(12).putInt(0).putInt(0).putInt(1).array()
        val encrypted = Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.ENCRYPT_MODE, SecretKeySpec(skReader, "AES"), GCMParameterSpec(128, nonce))
            doFinal(deviceRequest)
        }
        // Exactly the bytes the reader put into its SessionTranscript are transmitted as eReaderKey.
        return CborEncoding.map(
            CborEncoding.text("eReaderKey") to readerKeyBytes,
            CborEncoding.text("data") to CborEncoding.bytes(encrypted),
        )
    }

    /** Decrypts the wallet's first terminal SessionData `data` field (device→reader counter 1). */
    fun decryptDeviceData(ciphertext: ByteArray): ByteArray {
        val nonce = ByteBuffer.allocate(12).putInt(0).putInt(1).putInt(1).array()
        return Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.DECRYPT_MODE, SecretKeySpec(skDevice, "AES"), GCMParameterSpec(128, nonce))
            doFinal(ciphertext)
        }
    }

    companion object {
        const val AGE_DOC = "eu.europa.ec.av.1"

        fun tag24(bstr: ByteArray): ByteArray = byteArrayOf(0xD8.toByte(), 0x18) + bstr

        fun hmac(key: ByteArray, data: ByteArray): ByteArray = Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(key, "HmacSHA256"))
            doFinal(data)
        }

        fun coseKey(pub: ECPublicKey): ByteArray = CborEncoding.map(
            CborEncoding.integer(1L) to CborEncoding.integer(2L),
            CborEncoding.integer(-1L) to CborEncoding.integer(1L),
            CborEncoding.integer(-2L) to CborEncoding.bytes(fixed32(pub.w.affineX)),
            CborEncoding.integer(-3L) to CborEncoding.bytes(fixed32(pub.w.affineY)),
        )

        fun fixed32(v: BigInteger): ByteArray {
            val raw = v.toByteArray()
            val unsigned = if (raw.size == 33 && raw[0] == 0.toByte()) raw.copyOfRange(1, 33) else raw
            return ByteArray(32 - unsigned.size) + unsigned
        }

        /**
         * Structurally valid `IssuerSigned` for [docType] (MSO in a Tag-24 payload) carrying one
         * issuer item per element; [marker] is embedded in an unrequested item to detect leaks.
         */
        fun issuerSigned(
            docType: String = AGE_DOC,
            elements: List<String> = listOf("age_over_18"),
            marker: String = "unrequested-issuer-item-marker",
            namespace: String = AGE_DOC,
        ): ByteArray {
            val items = (elements + "resident_marker").mapIndexed { index, name ->
                tag24(
                    CborEncoding.bytes(
                        CborEncoding.map(
                            CborEncoding.text("digestID") to CborEncoding.integer(index.toLong()),
                            CborEncoding.text("random") to CborEncoding.bytes(ByteArray(16) { (index + it).toByte() }),
                            CborEncoding.text("elementIdentifier") to CborEncoding.text(name),
                            CborEncoding.text("elementValue") to
                                if (name == "resident_marker") CborEncoding.text(marker) else byteArrayOf(0xF5.toByte()),
                        ),
                    ),
                )
            }
            val mso = CborEncoding.map(
                CborEncoding.text("version") to CborEncoding.text("1.0"),
                CborEncoding.text("digestAlgorithm") to CborEncoding.text("SHA-256"),
                CborEncoding.text("docType") to CborEncoding.text(docType),
            )
            val issuerAuth = CborEncoding.array(
                CborEncoding.bytes(CborEncoding.map(CborEncoding.integer(1L) to CborEncoding.integer(-7L))),
                CborEncoding.map(),
                CborEncoding.bytes(tag24(CborEncoding.bytes(mso))),
                CborEncoding.bytes(ByteArray(64) { 3 }),
            )
            return CborEncoding.map(
                CborEncoding.text("nameSpaces") to CborEncoding.map(
                    CborEncoding.text(namespace) to CborEncoding.array(*items.toTypedArray()),
                ),
                CborEncoding.text("issuerAuth") to issuerAuth,
            )
        }
    }
}
