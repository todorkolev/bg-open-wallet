package bg.openwallet.androidwallet

import java.nio.ByteBuffer
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

private fun mraP256(): KeyPair = KeyPairGenerator.getInstance("EC").run {
    initialize(ECGenParameterSpec("secp256r1"))
    generateKeyPair()
}

private fun mraTag24(bstr: ByteArray): ByteArray = byteArrayOf(0xd8.toByte(), 0x18) + bstr

private fun mraHmac(key: ByteArray, data: ByteArray): ByteArray = Mac.getInstance("HmacSHA256").run {
    init(SecretKeySpec(key, "HmacSHA256"))
    doFinal(data)
}

private fun mraFixed32(value: java.math.BigInteger): ByteArray {
    val raw = value.toByteArray()
    val unsigned = if (raw.size == 33 && raw[0] == 0.toByte()) raw.copyOfRange(1, 33) else raw
    return ByteArray(32 - unsigned.size) + unsigned
}

private fun mraRefusal(expected: MdocRefusalReason, block: () -> Unit) {
    val reason = try {
        block()
        null
    } catch (refused: MdocRequestRefused) {
        refused.reason
    }
    check(reason == expected) { "expected $expected but was $reason" }
}

/** Reader-side fixture: ephemeral session key, the exact transcript and a ReaderAuth key + chain. */
private class MraReader(engagement: WalletOwnedMdocEngagement, extraKeyLabels: Boolean = false) {
    val sessionKey = mraP256()
    val readerKeyBytes: ByteArray
    val transcript: ByteArray
    val authKey = mraP256()
    val chain = X509Certificates.issue(
        authKey.public,
        SyntheticLeafOptions(SyntheticLeafPurpose.READER_AUTH, emptySubject = false),
    )
    private val skReader: ByteArray

    init {
        val pub = sessionKey.public as ECPublicKey
        val entries = mutableListOf(CborEncoding.integer(1L) to CborEncoding.integer(2L))
        if (extraKeyLabels) {
            entries += CborEncoding.integer(2L) to CborEncoding.bytes("reader-kid".toByteArray())
            entries += CborEncoding.integer(3L) to CborEncoding.integer(-25L)
        }
        entries += CborEncoding.integer(-1L) to CborEncoding.integer(1L)
        entries += CborEncoding.integer(-2L) to CborEncoding.bytes(mraFixed32(pub.w.affineX))
        entries += CborEncoding.integer(-3L) to CborEncoding.bytes(mraFixed32(pub.w.affineY))
        readerKeyBytes = mraTag24(CborEncoding.bytes(CborEncoding.map(*entries.toTypedArray())))
        transcript = CborEncoding.array(
            mraTag24(CborEncoding.bytes(engagement.encodedDeviceEngagement)),
            readerKeyBytes,
            CborEncoding.nullValue(),
        )
        val shared = KeyAgreement.getInstance("ECDH").run {
            init(sessionKey.private)
            doPhase(engagement.walletSessionPublicKey, true)
            generateSecret()
        }
        val salt = MessageDigest.getInstance("SHA-256").digest(mraTag24(CborEncoding.bytes(transcript)))
        skReader = mraHmac(mraHmac(salt, shared), "SKReader\u0001".toByteArray(Charsets.US_ASCII))
    }

    fun signDer(message: ByteArray): ByteArray = Signature.getInstance("SHA256withECDSA").run {
        initSign(authKey.private)
        update(message)
        sign()
    }

    fun items(intentToRetain: Boolean = false): ByteArray = MdocReaderRequestBuilder.itemsRequestBytes(
        DisclosureMinimizer.AGE_DOCUMENT_TYPE,
        mapOf(DisclosureMinimizer.AGE_DOCUMENT_TYPE to listOf(DisclosureMinimizer.AGE_ATTRIBUTE)),
        intentToRetain,
    )

    fun signed(items: ByteArray = items()): ByteArray =
        MdocReaderRequestBuilder.signedDeviceRequest(transcript, items, listOf(chain.leafDer), ::signDer)

    fun establishment(deviceRequest: ByteArray): ByteArray {
        val nonce = ByteBuffer.allocate(12).putInt(0).putInt(0).putInt(1).array()
        val encrypted = Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.ENCRYPT_MODE, SecretKeySpec(skReader, "AES"), GCMParameterSpec(128, nonce))
            doFinal(deviceRequest)
        }
        return CborEncoding.map(
            CborEncoding.text("eReaderKey") to readerKeyBytes,
            CborEncoding.text("data") to CborEncoding.bytes(encrypted),
        )
    }
}

private fun mraIssuerSigned(docType: String, marker: String): ByteArray {
    val items = listOf(DisclosureMinimizer.AGE_ATTRIBUTE to byteArrayOf(0xf5.toByte()), "resident_marker" to CborEncoding.text(marker))
        .mapIndexed { index, (name, value) ->
            mraTag24(
                CborEncoding.bytes(
                    CborEncoding.map(
                        CborEncoding.text("digestID") to CborEncoding.integer(index.toLong()),
                        CborEncoding.text("random") to CborEncoding.bytes(ByteArray(16) { index.toByte() }),
                        CborEncoding.text("elementIdentifier") to CborEncoding.text(name),
                        CborEncoding.text("elementValue") to value,
                    ),
                ),
            )
        }
    val mso = CborEncoding.map(
        CborEncoding.text("version") to CborEncoding.text("1.0"),
        CborEncoding.text("docType") to CborEncoding.text(docType),
    )
    return CborEncoding.map(
        CborEncoding.text("nameSpaces") to CborEncoding.map(
            CborEncoding.text(DisclosureMinimizer.AGE_DOCUMENT_TYPE) to CborEncoding.array(*items.toTypedArray()),
        ),
        CborEncoding.text("issuerAuth") to CborEncoding.array(
            CborEncoding.bytes(CborEncoding.map(CborEncoding.integer(1L) to CborEncoding.integer(-7L))),
            CborEncoding.map(),
            CborEncoding.bytes(mraTag24(CborEncoding.bytes(mso))),
            CborEncoding.bytes(ByteArray(64) { 9 }),
        ),
    )
}

internal val mdocReaderAuthenticationRegressions = listOf(
    Regression("reader x5chain rejects a singleton array and surplus certificate bytes", 13) {
        val key = mraP256()
        val chain = X509Certificates.issue(key.public, SyntheticLeafOptions(SyntheticLeafPurpose.READER_AUTH))
        val der = chain.leafDer
        check(MdocDeviceRequestVerifier.parseX5Chain(CborEncoding.bytes(der)).single().encoded.contentEquals(der))
        check(runCatching {
            MdocDeviceRequestVerifier.parseX5Chain(CborEncoding.array(CborEncoding.bytes(der)))
        }.isFailure)
        check(runCatching { MdocDeviceRequestVerifier.parseX5Chain(CborEncoding.bytes(der + byteArrayOf(0))) }.isFailure)
    },
    Regression("Round-2 A-L1 reader identity comes from DER RDNs, not the RFC 2253 string", 13) {
        fun tlv(tag: Int, body: ByteArray) = byteArrayOf(tag.toByte(), body.size.toByte()) + body
        fun atv(oid: ByteArray, tag: Int, value: ByteArray) = tlv(0x31, tlv(0x30, tlv(0x06, oid) + tlv(tag, value)))
        val cn = byteArrayOf(0x55, 0x04, 0x03)
        val o = byteArrayOf(0x55, 0x04, 0x0a)
        // A CN containing ",O=" must stay one value; UTF-8, PrintableString and BMPString decode.
        val name = tlv(
            0x30,
            atv(o, 0x13, "Org".toByteArray()) +
                atv(cn, 0x0c, "Reader, O=Spoof".toByteArray(Charsets.UTF_8)) +
                atv(cn, 0x1e, "Кафе".toByteArray(Charsets.UTF_16BE)),
        )
        val parsed = X500NameAttributes.parse(name)
        check(parsed == listOf("2.5.4.10" to "Org", "2.5.4.3" to "Reader, O=Spoof", "2.5.4.3" to "Кафе")) { parsed.toString() }
        for (bad in listOf(
            name + byteArrayOf(0),
            tlv(0x30, atv(cn, 0x0c, "a\u0000b".toByteArray())),
            tlv(0x30, atv(byteArrayOf(0x55, 0x84.toByte()), 0x0c, "x".toByteArray())),
            byteArrayOf(0x30, 0x05, 0x31),
        )) {
            check(runCatching { X500NameAttributes.parse(bad) }.isFailure) { "malformed Name must be refused" }
        }
    },
    Regression("Round-1 L1 SessionTranscript keeps the exact received EReaderKeyBytes with extra kid/alg labels", 13) {
        val engagement = WalletOwnedMdocEngagement.start()
        val reader = MraReader(engagement, extraKeyLabels = true)
        engagement.openIncomingSessionEstablishment(reader.establishment(reader.signed())).use { opened ->
            check(opened.session.sessionTranscript.contentEquals(reader.transcript)) { "transcript must embed raw EReaderKeyBytes" }
            val request = MdocDeviceRequestVerifier.parse(
                opened.deviceRequest,
                opened.session.sessionTranscript,
                listOf(reader.chain.root()),
            )
            check(request.readerAuthVerified && !request.readerIdentity.isNullOrBlank())
        }
        // Duplicate COSE_Key labels are refused.
        val duplicate = WalletOwnedMdocEngagement.start()
        val dupKey = mraTag24(
            CborEncoding.bytes(
                CborEncoding.map(
                    CborEncoding.integer(1L) to CborEncoding.integer(2L),
                    CborEncoding.integer(1L) to CborEncoding.integer(2L),
                    CborEncoding.integer(-1L) to CborEncoding.integer(1L),
                    CborEncoding.integer(-2L) to CborEncoding.bytes(ByteArray(32) { 1 }),
                    CborEncoding.integer(-3L) to CborEncoding.bytes(ByteArray(32) { 2 }),
                ),
            ),
        )
        val rejected = runCatching {
            duplicate.openIncomingSessionEstablishment(
                CborEncoding.map(
                    CborEncoding.text("eReaderKey") to dupKey,
                    CborEncoding.text("data") to CborEncoding.bytes(ByteArray(32) { 3 }),
                ),
            ).close()
        }.isFailure
        check(rejected) { "duplicate COSE_Key labels must be rejected" }
    },
    Regression("Round-1 H1/H2 strict DeviceRequest parser enforces ReaderAuth, one DocRequest and no retention", 13) {
        val engagement = WalletOwnedMdocEngagement.start()
        val reader = MraReader(engagement)
        val roots = listOf(reader.chain.root())
        val parsed = MdocDeviceRequestVerifier.parse(reader.signed(), reader.transcript, roots)
        MdocDeviceRequestVerifier.requireAgeProfile(parsed)
        check(parsed.readerAuthVerified && parsed.docType == DisclosureMinimizer.AGE_DOCUMENT_TYPE)

        val unsigned = CborEncoding.map(
            CborEncoding.text("version") to CborEncoding.text("1.0"),
            CborEncoding.text("docRequests") to CborEncoding.array(
                CborEncoding.map(CborEncoding.text("itemsRequest") to reader.items()),
            ),
        )
        mraRefusal(MdocRefusalReason.READER_AUTH_ABSENT) { MdocDeviceRequestVerifier.parse(unsigned, reader.transcript, roots) }
        mraRefusal(MdocRefusalReason.READER_TRUST_UNCONFIGURED) {
            MdocDeviceRequestVerifier.parse(reader.signed(), reader.transcript, emptyList())
        }
        val foreign = MraReader(engagement)
        mraRefusal(MdocRefusalReason.READER_AUTH_INVALID) {
            MdocDeviceRequestVerifier.parse(reader.signed(), reader.transcript, listOf(foreign.chain.root()))
        }
        mraRefusal(MdocRefusalReason.READER_AUTH_INVALID) {
            MdocDeviceRequestVerifier.parse(reader.signed(), foreign.transcript, roots)
        }
        mraRefusal(MdocRefusalReason.INTENT_TO_RETAIN) {
            MdocDeviceRequestVerifier.parse(reader.signed(reader.items(intentToRetain = true)), reader.transcript, roots)
        }
        val oneDocRequest = MdocStrictCbor(reader.signed()).readStringMap()["docRequests"]!!
        val docRequestBytes = MdocStrictCbor(oneDocRequest).readEncodedArray().single()
        val twoDocRequests = CborEncoding.map(
            CborEncoding.text("version") to CborEncoding.text("1.0"),
            CborEncoding.text("docRequests") to CborEncoding.array(docRequestBytes, docRequestBytes),
        )
        mraRefusal(MdocRefusalReason.MULTIPLE_DOC_REQUESTS) {
            MdocDeviceRequestVerifier.inspect(twoDocRequests, reader.transcript, roots)
        }
        val unknownKey = CborEncoding.map(
            CborEncoding.text("version") to CborEncoding.text("1.0"),
            CborEncoding.text("docRequests") to CborEncoding.array(docRequestBytes),
            CborEncoding.text("extra") to CborEncoding.integer(1L),
        )
        mraRefusal(MdocRefusalReason.MALFORMED) { MdocDeviceRequestVerifier.inspect(unknownKey, reader.transcript, roots) }
        val indefinite = byteArrayOf(0xbf.toByte(), 0xff.toByte())
        mraRefusal(MdocRefusalReason.MALFORMED) { MdocDeviceRequestVerifier.inspect(indefinite, reader.transcript, roots) }
    },
    Regression("Round-1 H2 DeviceResponse uses the MSO docType and releases only requested consented items", 13) {
        val engagement = WalletOwnedMdocEngagement.start()
        val reader = MraReader(engagement)
        val request = MdocDeviceRequestVerifier.parse(reader.signed(), reader.transcript, listOf(reader.chain.root()))
        val device = mraP256()
        val sign: (ByteArray) -> ByteArray? = { message ->
            Signature.getInstance("SHA256withECDSA").run {
                initSign(device.private)
                update(message)
                sign()
            }
        }
        val response = MdocDeviceResponseBuilder.build(
            request,
            mraIssuerSigned(DisclosureMinimizer.AGE_DOCUMENT_TYPE, "never-released-marker"),
            reader.transcript,
            signDer = sign,
        )
        val text = String(response, Charsets.ISO_8859_1)
        check(text.contains(DisclosureMinimizer.AGE_ATTRIBUTE) && !text.contains("never-released-marker"))
        mraRefusal(MdocRefusalReason.DOCTYPE_MISMATCH) {
            MdocDeviceResponseBuilder.build(request, mraIssuerSigned("org.iso.18013.5.1.mDL", "m"), reader.transcript, signDer = sign)
        }
        mraRefusal(MdocRefusalReason.SIGNING_FAILED) {
            MdocDeviceResponseBuilder.build(request, mraIssuerSigned(DisclosureMinimizer.AGE_DOCUMENT_TYPE, "m"), reader.transcript) { null }
        }
        mraRefusal(MdocRefusalReason.CREDENTIAL_UNAVAILABLE) {
            MdocDeviceResponseBuilder.requireSatisfiable(request, byteArrayOf(0xa0.toByte()))
        }
    },
)
