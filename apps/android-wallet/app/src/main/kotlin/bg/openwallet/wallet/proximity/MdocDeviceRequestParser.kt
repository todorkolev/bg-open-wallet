package bg.openwallet.wallet.proximity

import bg.openwallet.androidwallet.CborEncoding
import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECFieldFp
import java.security.spec.ECParameterSpec
import java.time.Instant
import java.util.Date

/**
 * Parsed ISO/IEC 18013-5 §8.3.2.1.2.1 `DeviceRequest` ready for explicit holder consent review.
 */
data class ParsedMdocDeviceRequest(
    val version: String,
    val docType: String,
    val requestedElements: Map<String, List<String>>,
    val readerAuthPresent: Boolean,
    val readerIdentity: String?,
    val readerAuthVerified: Boolean,
) {
    val allElementIdentifiers: List<String>
        get() = requestedElements.values.flatten().distinct()
}

/**
 * Pure-Kotlin parser and ReaderAuth verifier for incoming ISO/IEC 18013-5 `DeviceRequest` CBOR.
 */
object MdocDeviceRequestParser {
    private const val MAX_REQUEST_BYTES = 64 * 1024
    private const val MAX_DEPTH = 12
    private const val COSE_ALG_ES256 = -7
    private const val COSE_HEADER_ALG = 1
    private const val COSE_HEADER_X5CHAIN = 33

    private val p256FieldPrime = BigInteger("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF", 16)
    private val p256CurveA = BigInteger("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC", 16)
    private val p256CurveB = BigInteger("5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B", 16)
    private val p256GeneratorX = BigInteger("6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296", 16)
    private val p256GeneratorY = BigInteger("4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5", 16)
    private val p256Order = BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)

    fun parse(
        deviceRequestCbor: ByteArray,
        sessionTranscript: ByteArray,
        trustedReaderRoots: List<X509Certificate> = emptyList(),
        now: Instant = Instant.now(),
    ): ParsedMdocDeviceRequest {
        require(deviceRequestCbor.isNotEmpty() && deviceRequestCbor.size <= MAX_REQUEST_BYTES) {
            "DeviceRequest size out of bounds"
        }
        val top = CborCursor(deviceRequestCbor).readStringMap()
        val version = CborCursor(requireNotNull(top["version"]) { "DeviceRequest missing version" }).onlyText()
        require(version == "1.0") { "Unsupported DeviceRequest version: $version" }

        val docRequestsBytes = requireNotNull(top["docRequests"]) { "DeviceRequest missing docRequests" }
        val docRequests = CborCursor(docRequestsBytes).readEncodedArray()
        require(docRequests.isNotEmpty()) { "DeviceRequest contains no docRequests" }

        val firstDocRequest = CborCursor(docRequests.first()).readStringMap()
        val itemsRequestTag24 = requireNotNull(firstDocRequest["itemsRequest"]) {
            "DocRequest missing itemsRequest"
        }
        val itemsReader = CborCursor(itemsRequestTag24)
        val itemsRequestCbor = itemsReader.expectTag24Bytes()
        itemsReader.requireEnd()

        val itemsMap = CborCursor(itemsRequestCbor).readStringMap()
        val docType = CborCursor(requireNotNull(itemsMap["docType"]) { "ItemsRequest missing docType" }).onlyText()
        require(docType.isNotBlank()) { "ItemsRequest docType must not be blank" }

        val nsMapBytes = requireNotNull(itemsMap["nameSpaces"]) { "ItemsRequest missing nameSpaces" }
        val nsEntries = CborCursor(nsMapBytes).readStringMap()
        val requestedElements = buildMap<String, List<String>> {
            for ((ns, elementsBytes) in nsEntries) {
                val elemMap = CborCursor(elementsBytes).readStringMap()
                val names = elemMap.entries.map { (elemName, intentBytes) ->
                    CborCursor(intentBytes).onlyBoolean()
                    elemName
                }
                put(ns, names)
            }
        }

        val readerAuthBytes = firstDocRequest["readerAuth"]
        if (readerAuthBytes == null) {
            return ParsedMdocDeviceRequest(
                version = version,
                docType = docType,
                requestedElements = requestedElements,
                readerAuthPresent = false,
                readerIdentity = null,
                readerAuthVerified = false,
            )
        }

        val authResult = verifyReaderAuth(
            readerAuthCoseSign1 = readerAuthBytes,
            sessionTranscript = sessionTranscript,
            itemsRequestTag24 = itemsRequestTag24,
            trustedReaderRoots = trustedReaderRoots,
            now = now,
        )
        return ParsedMdocDeviceRequest(
            version = version,
            docType = docType,
            requestedElements = requestedElements,
            readerAuthPresent = true,
            readerIdentity = authResult.identity,
            readerAuthVerified = authResult.verified,
        )
    }

    private data class ReaderAuthOutcome(
        val verified: Boolean,
        val identity: String?,
    )

    private fun verifyReaderAuth(
        readerAuthCoseSign1: ByteArray,
        sessionTranscript: ByteArray,
        itemsRequestTag24: ByteArray,
        trustedReaderRoots: List<X509Certificate>,
        now: Instant,
    ): ReaderAuthOutcome {
        if (sessionTranscript.isEmpty()) return ReaderAuthOutcome(verified = false, identity = null)
        return runCatching {
            val reader = CborCursor(readerAuthCoseSign1)
            reader.skipOptionalTag(18)
            require(reader.readHead(4) == 4) { "ReaderAuth COSE_Sign1 must be a 4-element array" }
            val protectedHeader = reader.readBytes()
            val unprotectedHeader = reader.readEncoded()
            reader.expectNull()
            val signature = reader.readBytes()
            reader.requireEnd()

            val protectedMap = CborCursor(protectedHeader).readIntMap()
            val alg = CborCursor(requireNotNull(protectedMap[COSE_HEADER_ALG])).onlyInt()
            require(alg == COSE_ALG_ES256) { "Unsupported ReaderAuth algorithm" }

            val unprotectedMap = CborCursor(unprotectedHeader).readIntMap()
            val x5chainRaw = unprotectedMap[COSE_HEADER_X5CHAIN]
                ?: return ReaderAuthOutcome(verified = false, identity = null)
            val chain = parseX5Chain(x5chainRaw)
            if (chain.isEmpty()) return ReaderAuthOutcome(verified = false, identity = null)

            val leaf = chain.first()
            val readerAuthStructure = byteArrayOf(0xD8.toByte(), 0x18) + CborEncoding.bytes(
                CborEncoding.array(
                    CborEncoding.text("ReaderAuthentication"),
                    sessionTranscript,
                    itemsRequestTag24,
                ),
            )
            val sigStructure = CborEncoding.array(
                CborEncoding.text("Signature1"),
                CborEncoding.bytes(protectedHeader),
                CborEncoding.bytes(ByteArray(0)),
                CborEncoding.bytes(readerAuthStructure),
            )
            if (!verifyEs256P1363(leaf.publicKey, sigStructure, signature)) {
                return ReaderAuthOutcome(verified = false, identity = null)
            }

            val at = Date.from(now)
            val chainTrusted = trustedReaderRoots.isNotEmpty() && runCatching {
                leaf.checkValidity(at)
                require(!leaf.hasUnsupportedCriticalExtension())
                require(leaf.basicConstraints < 0)
                require(leaf.keyUsage?.getOrNull(0) == true)
                require(isP256PublicKey(leaf.publicKey))
                for (i in 0 until chain.lastIndex) {
                    val subject = chain[i]
                    val issuer = chain[i + 1]
                    issuer.checkValidity(at)
                    require(!issuer.hasUnsupportedCriticalExtension())
                    require(issuer.basicConstraints >= i && issuer.keyUsage?.getOrNull(5) == true)
                    require(subject.issuerX500Principal == issuer.subjectX500Principal)
                    subject.verify(issuer.publicKey)
                }
                val top = chain.last()
                trustedReaderRoots.any { root ->
                    runCatching {
                        root.checkValidity(at)
                        require(root.basicConstraints >= 0 && root.keyUsage?.getOrNull(5) == true)
                        require(root.subjectX500Principal == root.issuerX500Principal)
                        root.verify(root.publicKey)
                        if (top.encoded.contentEquals(root.encoded)) {
                            chain.size >= 2
                        } else {
                            require(root.basicConstraints >= chain.size - 1)
                            require(top.issuerX500Principal == root.subjectX500Principal)
                            top.verify(root.publicKey)
                            true
                        }
                    }.getOrDefault(false)
                }
            }.getOrDefault(false)

            val identity = if (chainTrusted) extractDisplayIdentity(leaf) else null
            ReaderAuthOutcome(verified = chainTrusted, identity = identity)
        }.getOrDefault(ReaderAuthOutcome(verified = false, identity = null))
    }

    private fun extractDisplayIdentity(cert: X509Certificate): String? {
        val dn = cert.subjectX500Principal.name
        val cnMatch = Regex("""(?:^|,)\s*CN=([^,]+)""").find(dn)?.groupValues?.getOrNull(1)?.trim()
        if (!cnMatch.isNullOrBlank()) return cnMatch
        val oMatch = Regex("""(?:^|,)\s*O=([^,]+)""").find(dn)?.groupValues?.getOrNull(1)?.trim()
        return oMatch?.takeIf(String::isNotBlank)
    }

    private fun parseX5Chain(encoded: ByteArray): List<X509Certificate> {
        val factory = CertificateFactory.getInstance("X.509")
        val reader = CborCursor(encoded)
        return when (reader.peekMajor()) {
            2 -> {
                val der = reader.readBytes()
                reader.requireEnd()
                listOf(factory.generateCertificate(ByteArrayInputStream(der)) as X509Certificate)
            }
            4 -> {
                val count = reader.readHead(4)
                require(count in 1..8)
                buildList {
                    repeat(count) {
                        val der = reader.readBytes()
                        add(factory.generateCertificate(ByteArrayInputStream(der)) as X509Certificate)
                    }
                }.also { reader.requireEnd() }
            }
            else -> emptyList()
        }
    }

    private fun isP256PublicKey(publicKey: java.security.PublicKey): Boolean {
        if (publicKey !is ECPublicKey || publicKey.algorithm != "EC") return false
        val parameters: ECParameterSpec = publicKey.params ?: return false
        val field = parameters.curve.field as? ECFieldFp ?: return false
        return field.p == p256FieldPrime &&
            parameters.curve.a == p256CurveA &&
            parameters.curve.b == p256CurveB &&
            parameters.generator.affineX == p256GeneratorX &&
            parameters.generator.affineY == p256GeneratorY &&
            parameters.order == p256Order &&
            parameters.cofactor == 1
    }

    private fun verifyEs256P1363(publicKey: java.security.PublicKey, message: ByteArray, signature: ByteArray): Boolean {
        if (!isP256PublicKey(publicKey) || signature.size != 64) return false
        val der = p1363ToDer(signature) ?: return false
        return runCatching {
            Signature.getInstance("SHA256withECDSA").run {
                initVerify(publicKey)
                update(message)
                verify(der)
            }
        }.getOrDefault(false)
    }

    private fun p1363ToDer(raw: ByteArray): ByteArray? {
        if (raw.size != 64) return null
        val r = BigInteger(1, raw.copyOfRange(0, 32))
        val s = BigInteger(1, raw.copyOfRange(32, 64))
        if (r <= BigInteger.ZERO || s <= BigInteger.ZERO) return null
        val rBytes = r.toByteArray()
        val sBytes = s.toByteArray()
        val seqLen = 2 + rBytes.size + 2 + sBytes.size
        val out = ByteArray(2 + seqLen)
        var offset = 0
        out[offset++] = 0x30
        out[offset++] = seqLen.toByte()
        out[offset++] = 0x02
        out[offset++] = rBytes.size.toByte()
        System.arraycopy(rBytes, 0, out, offset, rBytes.size)
        offset += rBytes.size
        out[offset++] = 0x02
        out[offset++] = sBytes.size.toByte()
        System.arraycopy(sBytes, 0, out, offset, sBytes.size)
        return out
    }

    /** Converts an ECDSA DER signature (from AndroidKeyStore) into 64-byte IEEE P1363 (r || s) for COSE_Sign1. */
    internal fun derToP1363(der: ByteArray): ByteArray {
        require(der.size >= 8 && der[0] == 0x30.toByte()) { "Invalid DER ECDSA signature" }
        var pos = 1
        val seqLen = der[pos++].toInt() and 0xFF
        require(seqLen == der.size - pos) { "Malformed DER sequence length" }
        fun readInt(): ByteArray {
            require(der[pos++] == 0x02.toByte()) { "Expected DER integer" }
            val len = der[pos++].toInt() and 0xFF
            val raw = der.copyOfRange(pos, pos + len)
            pos += len
            val unsigned = BigInteger(1, raw).toByteArray().let {
                if (it.size == 33 && it[0] == 0.toByte()) it.copyOfRange(1, 33) else it
            }
            require(unsigned.size <= 32) { "ECDSA coordinate exceeds 32 bytes" }
            return ByteArray(32 - unsigned.size) + unsigned
        }
        val r = readInt()
        val s = readInt()
        require(pos == der.size) { "Trailing DER bytes" }
        return r + s
    }

    /** Encodes a detached ES256 COSE_Sign1 array using a 64-byte IEEE P1363 signature. */
    internal fun encodeDetachedEs256CoseSign1(p1363Signature: ByteArray): ByteArray {
        require(p1363Signature.size == 64) { "ES256 P1363 signature must be 64 bytes" }
        val protectedHeader = CborEncoding.map(CborEncoding.integer(1L) to CborEncoding.integer(-7L))
        return CborEncoding.array(
            CborEncoding.bytes(protectedHeader),
            CborEncoding.map(),
            CborEncoding.nullValue(),
            CborEncoding.bytes(p1363Signature),
        )
    }

    /** Builds the COSE `Sig_structure` input bytes to sign for detached ES256 `COSE_Sign1`. */
    internal fun es256DetachedSigStructure(detachedPayload: ByteArray): ByteArray {
        val protectedHeader = CborEncoding.map(CborEncoding.integer(1L) to CborEncoding.integer(-7L))
        return CborEncoding.array(
            CborEncoding.text("Signature1"),
            CborEncoding.bytes(protectedHeader),
            CborEncoding.bytes(ByteArray(0)),
            CborEncoding.bytes(detachedPayload),
        )
    }

    private class CborCursor(private val src: ByteArray) {
        private var pos = 0

        fun peekMajor(): Int = peek() ushr 5

        fun skipOptionalTag(expectedTag: Int) {
            if (pos < src.size && (src[pos].toInt() and 0xE0) == 0xC0) {
                require(readHead(6) == expectedTag) { "Unexpected CBOR tag" }
            }
        }

        fun expectTag24Bytes(): ByteArray {
            require(readHead(6) == 24) { "Expected CBOR Tag 24" }
            return readBytes()
        }

        fun expectNull() {
            require(next() == 0xF6) { "Expected CBOR null" }
        }

        fun readHead(expectedMajor: Int): Int {
            val h = next()
            require(h ushr 5 == expectedMajor) { "Unexpected CBOR major type" }
            return readLen(h and 0x1F)
        }

        private fun readLen(ai: Int): Int = when (ai) {
            in 0..23 -> ai
            24 -> next()
            25 -> (next() shl 8) or next()
            26 -> {
                val v = ((next().toLong() and 0xFFL) shl 24) or
                    ((next().toLong() and 0xFFL) shl 16) or
                    ((next().toLong() and 0xFFL) shl 8) or
                    (next().toLong() and 0xFFL)
                require(v in 0L..MAX_REQUEST_BYTES.toLong())
                v.toInt()
            }
            else -> throw IllegalArgumentException("Unsupported CBOR additional info: $ai")
        }

        fun readInt(): Int = when (peekMajor()) {
            0 -> readHead(0)
            1 -> -1 - readHead(1)
            else -> throw IllegalArgumentException("Expected CBOR integer")
        }

        fun readBytes(): ByteArray {
            val len = readHead(2)
            require(len in 0..(src.size - pos)) { "Truncated CBOR bstr" }
            return src.copyOfRange(pos, pos + len).also { pos += len }
        }

        fun readText(): String {
            val len = readHead(3)
            require(len in 0..(src.size - pos)) { "Truncated CBOR tstr" }
            return src.copyOfRange(pos, pos + len).toString(Charsets.UTF_8).also { pos += len }
        }

        fun readBoolean(): Boolean = when (next()) {
            0xF4 -> false
            0xF5 -> true
            else -> throw IllegalArgumentException("Expected CBOR boolean")
        }

        fun readEncoded(): ByteArray {
            val start = pos
            skipItem(0)
            return src.copyOfRange(start, pos)
        }

        fun readEncodedArray(): List<ByteArray> {
            val count = readHead(4)
            require(count in 0..64)
            return List(count) { readEncoded() }.also { requireEnd() }
        }

        fun readStringMap(): Map<String, ByteArray> {
            val count = readHead(5)
            require(count in 0..64)
            val map = LinkedHashMap<String, ByteArray>(count)
            repeat(count) {
                val key = readText()
                require(key !in map) { "Duplicate CBOR map key: $key" }
                map[key] = readEncoded()
            }
            requireEnd()
            return map
        }

        fun readIntMap(): Map<Int, ByteArray> {
            val count = readHead(5)
            require(count in 0..64)
            val map = LinkedHashMap<Int, ByteArray>(count)
            repeat(count) {
                val key = readInt()
                require(key !in map) { "Duplicate CBOR int key: $key" }
                map[key] = readEncoded()
            }
            requireEnd()
            return map
        }

        fun onlyText(): String = readText().also { requireEnd() }
        fun onlyInt(): Int = readInt().also { requireEnd() }
        fun onlyBoolean(): Boolean = readBoolean().also { requireEnd() }
        fun requireEnd() = require(pos == src.size) { "Trailing CBOR bytes" }

        private fun skipItem(depth: Int) {
            require(depth <= MAX_DEPTH)
            val h = next()
            val major = h ushr 5
            val ai = h and 0x1F
            when (major) {
                0, 1 -> readLen(ai)
                2, 3 -> {
                    val len = readLen(ai)
                    require(len in 0..(src.size - pos))
                    pos += len
                }
                4 -> repeat(readLen(ai)) { skipItem(depth + 1) }
                5 -> repeat(readLen(ai)) { skipItem(depth + 1); skipItem(depth + 1) }
                6 -> { readLen(ai); skipItem(depth + 1) }
                7 -> when (ai) {
                    in 0..23 -> Unit
                    24 -> next()
                    25 -> repeat(2) { next() }
                    26 -> repeat(4) { next() }
                    27 -> repeat(8) { next() }
                    else -> throw IllegalArgumentException("Unsupported CBOR simple value")
                }
            }
        }

        private fun peek(): Int {
            require(pos < src.size) { "Truncated CBOR" }
            return src[pos].toInt() and 0xFF
        }

        private fun next(): Int = peek().also { pos++ }
    }
}
