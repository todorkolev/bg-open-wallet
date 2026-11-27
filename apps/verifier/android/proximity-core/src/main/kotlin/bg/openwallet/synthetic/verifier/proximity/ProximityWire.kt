package bg.openwallet.synthetic.verifier.proximity

import bg.openwallet.androidwallet.CborEncoding
import bg.openwallet.androidwallet.CoseSign1
import bg.openwallet.androidwallet.DisclosureMinimizer
import bg.openwallet.androidwallet.EstablishedMdocSession
import bg.openwallet.androidwallet.ProximityPresentationClient
import bg.openwallet.androidwallet.WalletOwnedMdocEngagement
import java.math.BigInteger
import java.nio.ByteBuffer
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPair
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.time.Instant
import java.util.Base64
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

internal const val AGE_DOCUMENT = DisclosureMinimizer.AGE_DOCUMENT_TYPE
internal const val AGE_ATTRIBUTE = DisclosureMinimizer.AGE_ATTRIBUTE

internal class ProximityWire(private val eraser: ProximitySessionEraser) {
    fun parseQr(uri: String): ParsedEngagement {
        require(uri.startsWith("mdoc:") && uri.length <= 1024)
        val encoded = eraser.own(Base64.getUrlDecoder().decode(uri.substring(5)), BufferKind.ENGAGEMENT)
        val reader = Cursor(encoded)
        reader.expect(0xa3, 0x00)
        reader.expectText(WalletOwnedMdocEngagement.DEVICE_ENGAGEMENT_VERSION)
        reader.expect(0x01, 0x82, WalletOwnedMdocEngagement.CIPHER_SUITE, 0xd8, 0x18)
        val key = Cursor(reader.readBytes())
        val publicKey = decodeDeviceKey(key)
        key.requireEnd()
        reader.expect(0x02, 0x81, 0x83, 0x02, 0x01, 0xa3, 0x00, 0xf5, 0x01, 0xf4, 0x0a)
        val uuidBytes = reader.readBytes()
        require(uuidBytes.size == 16)
        val uuid = ByteBuffer.wrap(uuidBytes).let { UUID(it.long, it.long) }
        reader.requireEnd()
        return ParsedEngagement(encoded, publicKey, uuid)
    }

    private fun decodeDeviceKey(reader: Cursor): PublicKey {
        reader.expect(0xa4, 0x01, 0x02, 0x20, 0x01, 0x21)
        val x = reader.readBytes()
        reader.expect(0x22)
        val y = reader.readBytes()
        require(x.size == 32 && y.size == 32)
        val parameters = AlgorithmParameters.getInstance("EC").run {
            init(ECGenParameterSpec("secp256r1"))
            getParameterSpec(ECParameterSpec::class.java)
        }
        return KeyFactory.getInstance("EC").generatePublic(
            ECPublicKeySpec(ECPoint(BigInteger(1, x), BigInteger(1, y)), parameters),
        )
    }

    fun transcript(engagement: ByteArray, readerKey: ECPublicKey): ByteArray {
        val coseKey = encodeDeviceKey(readerKey)
        return eraser.own(CborEncoding.array(tagged(engagement), tagged(coseKey), CborEncoding.nullValue()), BufferKind.TRANSCRIPT)
    }

    private fun encodeDeviceKey(key: ECPublicKey) = eraser.own(CborEncoding.map(
        CborEncoding.integer(1) to CborEncoding.integer(2),
        CborEncoding.integer(-1) to CborEncoding.integer(1),
        CborEncoding.integer(-2) to CborEncoding.bytes(coordinate(key.w.affineX)),
        CborEncoding.integer(-3) to CborEncoding.bytes(coordinate(key.w.affineY)),
    ))

    fun itemsRequest(): ByteArray = eraser.own(CborEncoding.map(
        CborEncoding.text("docType") to CborEncoding.text(AGE_DOCUMENT),
        CborEncoding.text("nameSpaces") to CborEncoding.map(
            CborEncoding.text(AGE_DOCUMENT) to CborEncoding.map(
                CborEncoding.text(AGE_ATTRIBUTE) to byteArrayOf(0xf4.toByte()),
            ),
        ),
    ))

    fun readerAuthentication(transcript: ByteArray, items: ByteArray): ByteArray =
        tagged(array(CborEncoding.text("ReaderAuthentication"), transcript, tagged(items)))

    fun deviceAuthentication(transcript: ByteArray): ByteArray {
        val namespaces = CborEncoding.map(
            CborEncoding.text(AGE_DOCUMENT) to CborEncoding.map(
                CborEncoding.text(AGE_ATTRIBUTE) to byteArrayOf(0xf5.toByte()),
            ),
        )
        return tagged(array(
            CborEncoding.text("DeviceAuthentication"), transcript, CborEncoding.text(AGE_DOCUMENT), tagged(namespaces),
        ))
    }

    fun deviceRequest(items: ByteArray, readerAuth: ByteArray): ByteArray {
        val docRequest = eraser.own(CborEncoding.map(
            CborEncoding.text("itemsRequest") to tagged(items),
            CborEncoding.text("readerAuth") to readerAuth,
        ))
        return eraser.own(CborEncoding.map(
            CborEncoding.text("version") to CborEncoding.text("1.0"),
            CborEncoding.text("docRequests") to array(docRequest),
        ))
    }

    // The loopback carries the signed MSO and tagged issuer item with the minimized device proof.
    fun issueFixtureCredential(deviceKey: ECPublicKey, issuer: PrivateKey, now: Instant): FixtureAgeCredential {
        val random = eraser.own(ByteArray(16).also(java.security.SecureRandom()::nextBytes))
        val item = encodeAgeItem(random)
        val validity = CborEncoding.map(
            CborEncoding.text("signed") to dateTime(now),
            CborEncoding.text("validFrom") to dateTime(now),
            CborEncoding.text("validUntil") to dateTime(now.plusSeconds(60)),
        )
        val mso = tagged(eraser.own(CborEncoding.map(
            CborEncoding.text("version") to CborEncoding.text("1.0"),
            CborEncoding.text("digestAlgorithm") to CborEncoding.text("SHA-256"),
            CborEncoding.text("valueDigests") to CborEncoding.map(
                CborEncoding.text(AGE_DOCUMENT) to CborEncoding.map(
                    CborEncoding.integer(0) to CborEncoding.bytes(sha256(item)),
                ),
            ),
            CborEncoding.text("deviceKeyInfo") to CborEncoding.map(CborEncoding.text("deviceKey") to encodeDeviceKey(deviceKey)),
            CborEncoding.text("docType") to CborEncoding.text(AGE_DOCUMENT),
            CborEncoding.text("validityInfo") to validity,
        )))
        return FixtureAgeCredential(item, mso, eraser.own(CoseSign1.signDetached(issuer, mso)))
    }

    fun fixtureResponse(proof: FixtureAgeProof?): ByteArray {
        val status = CborEncoding.text("status") to
            CborEncoding.integer(ProximityPresentationClient.DEVICE_RESPONSE_STATUS.toLong())
        return eraser.own(if (proof == null) {
            CborEncoding.map(status)
        } else {
            CborEncoding.map(
                status,
                CborEncoding.text("docType") to CborEncoding.text(AGE_DOCUMENT),
                CborEncoding.text("issuerSignedItem") to eraser.own(CborEncoding.bytes(proof.credential.item)),
                CborEncoding.text("mobileSecurityObject") to eraser.own(CborEncoding.bytes(proof.credential.mso)),
                CborEncoding.text("issuerAuth") to eraser.own(CborEncoding.bytes(proof.credential.issuerAuth)),
                CborEncoding.text("deviceSignature") to eraser.own(CborEncoding.bytes(proof.deviceSignature)),
            )
        })
    }

    fun readFixtureResponse(bytes: ByteArray): FixtureAgeProof? {
        val reader = Cursor(bytes)
        val fields = reader.readHead(5)
        reader.expectText("status")
        reader.expect(ProximityPresentationClient.DEVICE_RESPONSE_STATUS)
        val proof = when (fields) {
            1 -> null
            6 -> {
                reader.expectText("docType")
                reader.expectText(AGE_DOCUMENT)
                reader.expectText("issuerSignedItem")
                val item = reader.readBytes()
                reader.expectText("mobileSecurityObject")
                val mso = reader.readBytes()
                reader.expectText("issuerAuth")
                val issuerAuth = reader.readBytes()
                reader.expectText("deviceSignature")
                FixtureAgeProof(FixtureAgeCredential(item, mso, issuerAuth), reader.readBytes())
            }
            else -> error("Unexpected DeviceResponse shape")
        }
        reader.requireEnd()
        return proof
    }

    fun verifyAgeProof(proof: FixtureAgeProof, trustedIssuer: PublicKey, deviceAuthentication: ByteArray, now: Instant) {
        val credential = proof.credential
        require(CoseSign1.verifyDetached(trustedIssuer, credential.mso, credential.issuerAuth))

        val mso = taggedCursor(credential.mso)
        mso.expect(0xa6)
        mso.expectText("version")
        mso.expectText("1.0")
        mso.expectText("digestAlgorithm")
        mso.expectText("SHA-256")
        mso.expectText("valueDigests")
        mso.expect(0xa1)
        mso.expectText(AGE_DOCUMENT)
        mso.expect(0xa1, 0x00)
        require(MessageDigest.isEqual(mso.readBytes(), sha256(credential.item)))

        val item = taggedCursor(credential.item)
        item.expect(0xa4)
        item.expectText("digestID")
        item.expect(0x00)
        item.expectText("random")
        require(item.readBytes().size == 16)
        item.expectText("elementIdentifier")
        item.expectText(AGE_ATTRIBUTE)
        item.expectText("elementValue")
        item.expect(0xf5)
        item.requireEnd()

        mso.expectText("deviceKeyInfo")
        mso.expect(0xa1)
        mso.expectText("deviceKey")
        val certifiedDeviceKey = decodeDeviceKey(mso)
        mso.expectText("docType")
        mso.expectText(AGE_DOCUMENT)
        mso.expectText("validityInfo")
        mso.expect(0xa3)
        mso.expectText("signed")
        val signed = mso.readDateTime()
        mso.expectText("validFrom")
        val from = mso.readDateTime()
        mso.expectText("validUntil")
        val until = mso.readDateTime()
        mso.requireEnd()
        require(signed <= from && from <= now && now < until)
        require(CoseSign1.verifyDetached(certifiedDeviceKey, deviceAuthentication, proof.deviceSignature))
    }

    private fun encodeAgeItem(random: ByteArray) = tagged(eraser.own(CborEncoding.map(
        CborEncoding.text("digestID") to CborEncoding.integer(0),
        CborEncoding.text("random") to eraser.own(CborEncoding.bytes(random)),
        CborEncoding.text("elementIdentifier") to CborEncoding.text(AGE_ATTRIBUTE),
        CborEncoding.text("elementValue") to byteArrayOf(0xf5.toByte()),
    )))

    private fun dateTime(value: Instant): ByteArray = byteArrayOf(0xc0.toByte()) + CborEncoding.text(value.toString())

    private fun taggedCursor(bytes: ByteArray): Cursor = Cursor(bytes).run {
        expect(0xd8, 0x18)
        val contents = readBytes()
        requireEnd()
        Cursor(contents)
    }

    private fun sha256(bytes: ByteArray) = eraser.own(MessageDigest.getInstance("SHA-256").digest(bytes))

    fun terminalCiphertext(packet: ByteArray): ByteArray {
        val reader = Cursor(packet)
        reader.expect(0xa2)
        reader.expectText("data")
        val ciphertext = reader.readBytes()
        reader.expectText("status")
        reader.expect(EstablishedMdocSession.FINAL_SESSION_STATUS)
        reader.requireEnd()
        return ciphertext
    }

    fun deriveKeys(readerKey: KeyPair, walletKey: PublicKey, transcript: ByteArray): SessionKeys {
        val secret = eraser.own(KeyAgreement.getInstance("ECDH").run {
            init(readerKey.private)
            doPhase(walletKey, true)
            generateSecret()
        })
        val salt = eraser.own(MessageDigest.getInstance("SHA-256").digest(tagged(transcript)))
        val extract = eraser.own(hmac(salt, secret))
        return SessionKeys(
            eraser.own(hmac(extract, "SKReader\u0001".toByteArray(Charsets.US_ASCII))),
            eraser.own(hmac(extract, "SKDevice\u0001".toByteArray(Charsets.US_ASCII))),
        )
    }

    fun crypt(mode: Int, key: ByteArray, direction: Int, bytes: ByteArray, kind: BufferKind = BufferKind.TEMPORARY): ByteArray {
        val nonce = ByteBuffer.allocate(12).putInt(0).putInt(direction)
            .putInt(EstablishedMdocSession.COUNTERS_START_AT).array()
        return eraser.own(Cipher.getInstance("AES/GCM/NoPadding").run {
            init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(EstablishedMdocSession.AUTHENTICATION_TAG_BITS, nonce))
            doFinal(bytes)
        }, kind)
    }

    private fun hmac(key: ByteArray, bytes: ByteArray): ByteArray = Mac.getInstance("HmacSHA256").run {
        init(SecretKeySpec(key, "HmacSHA256"))
        doFinal(bytes)
    }

    private fun coordinate(value: BigInteger): ByteArray {
        val raw = eraser.own(value.toByteArray())
        require(raw.size <= 33)
        return eraser.own(ByteArray(32).apply {
            val length = minOf(raw.size, size)
            raw.copyInto(this, size - length, raw.size - length)
        })
    }

    private fun tagged(value: ByteArray): ByteArray {
        val encoded = eraser.own(CborEncoding.bytes(value))
        return eraser.own(byteArrayOf(0xd8.toByte(), 0x18) + encoded)
    }

    private fun array(vararg values: ByteArray) = eraser.own(CborEncoding.array(*values))

    private inner class Cursor(private val source: ByteArray) {
        private var offset = 0

        fun expect(vararg bytes: Int) {
            bytes.forEach { require(next() == it) }
        }

        fun expectText(text: String) {
            CborEncoding.text(text).forEach { require(next() == (it.toInt() and 0xff)) }
        }

        fun readBytes() = read(readHead(2))

        fun readDateTime(): Instant {
            expect(0xc0)
            val text = read(readHead(3)).toString(Charsets.US_ASCII)
            return try {
                Instant.parse(text)
            } catch (invalid: java.time.format.DateTimeParseException) {
                throw IllegalArgumentException("Invalid MSO timestamp", invalid)
            }
        }

        fun read(length: Int): ByteArray {
            require(length <= source.size - offset)
            return eraser.own(source.copyOfRange(offset, offset + length)).also { offset += length }
        }

        fun readHead(major: Int): Int {
            val head = next()
            require(head ushr 5 == major)
            return when (val size = head and 0x1f) {
                in 0..23 -> size
                24 -> next().also { require(it >= 24) }
                25 -> (next() * 256 + next()).also { require(it >= 256) }
                else -> error("Unsupported CBOR length")
            }
        }

        fun requireEnd() = require(offset == source.size)

        private fun next(): Int {
            require(offset < source.size)
            return source[offset++].toInt() and 0xff
        }
    }
}

internal data class ParsedEngagement(val encoded: ByteArray, val publicKey: PublicKey, val bleServiceUuid: UUID)
internal data class FixtureAgeCredential(val item: ByteArray, val mso: ByteArray, val issuerAuth: ByteArray)
internal data class FixtureAgeProof(val credential: FixtureAgeCredential, val deviceSignature: ByteArray)
internal data class SessionKeys(val reader: ByteArray, val device: ByteArray)
