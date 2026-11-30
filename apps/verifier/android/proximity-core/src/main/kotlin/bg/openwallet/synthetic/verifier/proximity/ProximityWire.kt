package bg.openwallet.synthetic.verifier.proximity

import bg.openwallet.androidwallet.CborEncoding
import bg.openwallet.androidwallet.CoseSign1
import bg.openwallet.androidwallet.DisclosureMinimizer
import bg.openwallet.androidwallet.EcdsaP1363
import bg.openwallet.androidwallet.EstablishedMdocSession
import bg.openwallet.androidwallet.ProximityPresentationClient
import bg.openwallet.androidwallet.WalletOwnedMdocEngagement
import bg.openwallet.androidwallet.X509Certificates
import java.math.BigInteger
import java.net.URI
import java.nio.ByteBuffer
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPair
import java.security.MessageDigest
import java.security.PublicKey
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.time.Instant
import java.util.Base64
import java.util.Date
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

internal const val AGE_DOCUMENT = DisclosureMinimizer.AGE_DOCUMENT_TYPE
internal const val AGE_ATTRIBUTE = DisclosureMinimizer.AGE_ATTRIBUTE
private val STATUS_PATH = Regex("/poa/v1/[A-Za-z0-9_-]{22}/[^/]+")

internal class ProximityWire(private val eraser: ProximitySessionEraser) {
    fun parseQr(uri: String): ParsedEngagement {
        require(uri.startsWith("mdoc:") && uri.length <= 1024)
        val payload = uri.substring(5)
        require(payload.isNotEmpty() && payload.length % 4 != 1 && payload.all {
            it in 'A'..'Z' || it in 'a'..'z' || it in '0'..'9' || it == '-' || it == '_'
        })
        val decoded = Base64.getUrlDecoder().decode(payload)
        require(Base64.getUrlEncoder().withoutPadding().encodeToString(decoded) == payload)
        val encoded = eraser.own(decoded, BufferKind.ENGAGEMENT)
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
        return p256PublicKey(x, y)
    }

    private fun p256PublicKey(x: ByteArray, y: ByteArray): PublicKey {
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

    fun fixtureResponse(proof: FixtureAgeProof?): ByteArray {
        val status = CborEncoding.text("status") to
            CborEncoding.integer(ProximityPresentationClient.DEVICE_RESPONSE_STATUS.toLong())
        return eraser.own(if (proof == null) {
            CborEncoding.map(status)
        } else {
            CborEncoding.map(
                status,
                CborEncoding.text("docType") to CborEncoding.text(AGE_DOCUMENT),
                CborEncoding.text("issuerSigned") to proof.issuerSigned,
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
            4 -> {
                reader.expectText("docType")
                reader.expectText(AGE_DOCUMENT)
                reader.expectText("issuerSigned")
                val issuerSigned = reader.readEncoded()
                reader.expectText("deviceSignature")
                FixtureAgeProof(issuerSigned, reader.readBytes())
            }
            else -> error("Unexpected DeviceResponse shape")
        }
        reader.requireEnd()
        return proof
    }

    fun verifyAgeProof(proof: FixtureAgeProof, admittedIaca: X509Certificate, deviceAuthentication: ByteArray, now: Instant) {
        require(proof.issuerSigned.size <= 8_192)
        val issuerSigned = Cursor(proof.issuerSigned).fields("nameSpaces", "issuerAuth")
        val namespace = issuerSigned.getValue("nameSpaces").fields(AGE_DOCUMENT).getValue(AGE_DOCUMENT)
        namespace.expect(0x81)
        val itemBytes = namespace.readEncoded()
        namespace.requireEnd()

        val issuerAuth = issuerSigned.getValue("issuerAuth")
        issuerAuth.expect(0xd2, 0x84) // Tagged COSE_Sign1 with attached payload.
        val protectedHeader = issuerAuth.readBytes()
        Cursor(protectedHeader).only { expect(0xa1, 0x01, 0x26) } // {1: -7}, ES256
        issuerAuth.expect(0xa1, 0x18, 33) // x5chain carries the direct document signer certificate.
        val signerDer = issuerAuth.readBytes()
        val signer = X509Certificates.parse(signerDer)
        require(signer.encoded.contentEquals(signerDer))
        val at = Date.from(now)
        admittedIaca.checkValidity(at)
        signer.checkValidity(at)
        require(admittedIaca.basicConstraints == 0 && admittedIaca.keyUsage?.getOrNull(5) == true)
        require(admittedIaca.subjectX500Principal == admittedIaca.issuerX500Principal &&
            admittedIaca.sigAlgOID == "1.2.840.10045.4.3.2")
        admittedIaca.verify(admittedIaca.publicKey)
        require(signer.basicConstraints < 0 && signer.keyUsage?.getOrNull(0) == true &&
            signer.sigAlgOID == "1.2.840.10045.4.3.2")
        require(signer.issuerX500Principal == admittedIaca.subjectX500Principal && !signer.hasUnsupportedCriticalExtension())
        signer.verify(admittedIaca.publicKey)

        val taggedMso = issuerAuth.readBytes()
        val signature = issuerAuth.readBytes()
        issuerAuth.requireEnd()
        val sigStructure = array(
            CborEncoding.text("Signature1"), eraser.own(CborEncoding.bytes(protectedHeader)),
            CborEncoding.bytes(ByteArray(0)), eraser.own(CborEncoding.bytes(taggedMso)),
        )
        require(EcdsaP1363.verify(signer.publicKey, sigStructure, signature))

        val mso = taggedCursor(taggedMso).fields(
            "version", "digestAlgorithm", "valueDigests", "deviceKeyInfo", "docType", "validityInfo", "status",
        )
        mso.getValue("version").only { expectText("1.0") }
        mso.getValue("digestAlgorithm").only { expectText("SHA-256") }
        mso.getValue("docType").only { expectText(AGE_DOCUMENT) }
        mso.getValue("valueDigests").fields(AGE_DOCUMENT).getValue(AGE_DOCUMENT).only {
            expect(0xa1, 0x00)
            require(MessageDigest.isEqual(readBytes(), sha256(itemBytes)))
        }

        val item = taggedCursor(itemBytes).fields("digestID", "random", "elementIdentifier", "elementValue")
        item.getValue("digestID").only { expect(0x00) }
        item.getValue("random").only { require(readBytes().size == 32) }
        item.getValue("elementIdentifier").only { expectText(AGE_ATTRIBUTE) }
        item.getValue("elementValue").only { expect(0xf5) }

        val status = mso.getValue("status").fields("status_list").getValue("status_list").fields("idx", "uri")
        require(status.getValue("idx").only { readHead(0) } in 0..16_383)
        val uri = URI.create(status.getValue("uri").only { readText() })
        require(uri.scheme == "https" && uri.rawAuthority == "status.bg-open-wallet.test" &&
            uri.rawQuery == null && uri.rawFragment == null && STATUS_PATH.matches(uri.rawPath))

        val validity = mso.getValue("validityInfo").fields("signed", "validFrom", "validUntil")
        val signed = validity.getValue("signed").only { readDateTime() }
        val from = validity.getValue("validFrom").only { readDateTime() }
        val until = validity.getValue("validUntil").only { readDateTime() }
        require(signed == from && from <= now && now < until)
        require(signed >= maxOf(signer.notBefore, admittedIaca.notBefore).toInstant() &&
            until <= minOf(signer.notAfter, admittedIaca.notAfter).toInstant())

        val key = mso.getValue("deviceKeyInfo").fields("deviceKey").getValue("deviceKey")
            .fields(listOf(1, -1, -2, -3)) { readInteger() }
        key.getValue(1).only { expect(0x02) }
        key.getValue(-1).only { expect(0x01) }
        val certifiedDeviceKey = p256PublicKey(key.getValue(-2).only { readBytes() }, key.getValue(-3).only { readBytes() })
        require(CoseSign1.verifyDetached(certifiedDeviceKey, deviceAuthentication, proof.deviceSignature))
    }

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

        fun readText(): String = read(readHead(3)).toString(Charsets.UTF_8)

        fun readInteger(): Int = if (peek() ushr 5 == 0) readHead(0) else -1 - readHead(1)

        fun fields(vararg keys: String): Map<String, Cursor> = fields(keys.toList()) { readText() }

        fun <K> fields(keys: List<K>, readKey: Cursor.() -> K): Map<K, Cursor> {
            require(readHead(5) == keys.size)
            return buildMap {
                repeat(keys.size) {
                    val key = readKey()
                    require(key in keys && key !in this)
                    put(key, Cursor(readEncoded()))
                }
                requireEnd()
            }
        }

        fun <T> only(readValue: Cursor.() -> T): T = readValue().also { requireEnd() }

        fun readEncoded(): ByteArray {
            val start = offset
            skipItem(0)
            return eraser.own(source.copyOfRange(start, offset))
        }

        private fun skipItem(depth: Int) {
            require(depth <= 12)
            val major = peek() ushr 5
            val count = readHead(major)
            when (major) {
                0, 1 -> Unit
                2, 3 -> {
                    require(count <= source.size - offset)
                    offset += count
                }
                4, 5 -> {
                    require(count <= source.size - offset)
                    repeat(count) {
                        skipItem(depth + 1)
                        if (major == 5) skipItem(depth + 1)
                    }
                }
                6 -> skipItem(depth + 1)
                7 -> require(count in 20..22)
            }
        }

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

        private fun peek(): Int {
            require(offset < source.size)
            return source[offset].toInt() and 0xff
        }

        private fun next(): Int = peek().also { offset++ }
    }
}

internal data class ParsedEngagement(val encoded: ByteArray, val publicKey: PublicKey, val bleServiceUuid: UUID)
internal data class FixtureAgeProof(val issuerSigned: ByteArray, val deviceSignature: ByteArray)
internal data class SessionKeys(val reader: ByteArray, val device: ByteArray)
