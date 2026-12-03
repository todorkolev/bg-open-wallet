package bg.openwallet.wallet.proximity

import android.annotation.SuppressLint
import android.content.Context
import android.graphics.ImageFormat
import android.hardware.camera2.CameraCaptureSession
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraDevice
import android.hardware.camera2.CameraManager
import android.hardware.camera2.CaptureRequest
import android.hardware.camera2.params.OutputConfiguration
import android.hardware.camera2.params.SessionConfiguration
import android.media.ImageReader
import android.os.Handler
import android.os.HandlerThread
import android.os.Looper
import android.view.Surface
import java.net.URI
import java.net.URLDecoder
import java.nio.ByteBuffer
import java.util.Base64
import java.util.concurrent.Executor
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.math.abs
import kotlin.math.hypot
import kotlin.math.roundToInt

/** Parsed QR engagement payload for ISO/IEC 18013-5 (`mdoc:`) or OpenID4VP (`openid4vp://`). */
sealed interface ParsedEngagementUri {
    val rawUri: String

    data class MdocDeviceEngagement(
        override val rawUri: String,
        val encodedCbor: String,
        val cborBytes: ByteArray,
    ) : ParsedEngagementUri {
        override fun equals(other: Any?): Boolean =
            other is MdocDeviceEngagement &&
                rawUri == other.rawUri &&
                encodedCbor == other.encodedCbor &&
                cborBytes.contentEquals(other.cborBytes)

        override fun hashCode(): Int {
            var result = rawUri.hashCode()
            result = 31 * result + encodedCbor.hashCode()
            result = 31 * result + cborBytes.contentHashCode()
            return result
        }
    }

    data class OpenId4VpRequest(
        override val rawUri: String,
        val clientId: String,
        val requestUri: String?,
        val requestJwt: String?,
        val parameters: Map<String, String>,
    ) : ParsedEngagementUri
}

/** Pure-Kotlin validator/parser for QR engagement URIs (`mdoc:` and `openid4vp://`). */
object EngagementUriParser {
    private const val MAX_URI_LENGTH = 8192
    private const val MAX_MDOC_CBOR_BYTES = 4096
    private val BASE64URL_NO_PAD = Regex("^[A-Za-z0-9_-]+$")
    private val COMPACT_JWS = Regex("^[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+$")

    fun parse(raw: String): ParsedEngagementUri {
        val trimmed = raw.trim()
        require(trimmed.isNotEmpty() && trimmed.length <= MAX_URI_LENGTH) {
            "Engagement URI must be between 1 and $MAX_URI_LENGTH characters"
        }
        require(trimmed.none { it.code < 0x20 || it.code == 0x7F }) {
            "Engagement URI must not contain control characters"
        }
        return when {
            trimmed.startsWith("mdoc:") -> parseMdoc(trimmed)
            trimmed.startsWith("openid4vp://") || trimmed.startsWith("mdoc-openid4vp://") -> parseOpenId4Vp(trimmed)
            else -> throw IllegalArgumentException("Unsupported engagement URI scheme")
        }
    }

    private fun parseMdoc(raw: String): ParsedEngagementUri.MdocDeviceEngagement {
        val encoded = raw.removePrefix("mdoc:")
        require(encoded.isNotEmpty() && BASE64URL_NO_PAD.matches(encoded)) {
            "Invalid ISO/IEC 18013-5 mdoc Base64URL payload"
        }
        val decoded = try {
            Base64.getUrlDecoder().decode(encoded)
        } catch (error: IllegalArgumentException) {
            throw IllegalArgumentException("Malformed Base64URL in mdoc URI", error)
        }
        require(decoded.isNotEmpty() && decoded.size <= MAX_MDOC_CBOR_BYTES) {
            "Decoded mdoc DeviceEngagement CBOR must be 1..$MAX_MDOC_CBOR_BYTES bytes"
        }
        return ParsedEngagementUri.MdocDeviceEngagement(raw, encoded, decoded)
    }

    private fun parseOpenId4Vp(raw: String): ParsedEngagementUri.OpenId4VpRequest {
        val uri = try {
            URI(raw)
        } catch (error: Exception) {
            throw IllegalArgumentException("Malformed OpenID4VP URI", error)
        }
        val query = uri.rawQuery?.takeIf(String::isNotBlank)
            ?: throw IllegalArgumentException("OpenID4VP URI must include query parameters")
        val parameters = linkedMapOf<String, String>()
        for (pair in query.split('&')) {
            if (pair.isBlank()) continue
            val separator = pair.indexOf('=')
            require(separator > 0) { "Malformed OpenID4VP query parameter" }
            val key = URLDecoder.decode(pair.substring(0, separator), Charsets.UTF_8.name())
            val value = URLDecoder.decode(pair.substring(separator + 1), Charsets.UTF_8.name())
            require(key !in parameters) { "Duplicate OpenID4VP query parameter: $key" }
            parameters[key] = value
        }
        val clientId = parameters["client_id"]?.takeIf(String::isNotBlank)
            ?: throw IllegalArgumentException("OpenID4VP URI is missing client_id")
        val requestUri = parameters["request_uri"]?.takeIf(String::isNotBlank)
        val requestJwt = parameters["request"]?.takeIf(String::isNotBlank)
        require(requestUri != null || requestJwt != null) {
            "OpenID4VP URI must include request_uri or request"
        }
        if (requestUri != null) {
            val parsedRequestUri = try {
                URI(requestUri)
            } catch (error: Exception) {
                throw IllegalArgumentException("Malformed OpenID4VP request_uri", error)
            }
            require(parsedRequestUri.scheme.equals("https", ignoreCase = true) && !parsedRequestUri.host.isNullOrBlank()) {
                "OpenID4VP request_uri must use HTTPS with a host"
            }
        }
        if (requestJwt != null) {
            require(COMPACT_JWS.matches(requestJwt)) {
                "OpenID4VP request parameter must be a compact JWS"
            }
        }
        return ParsedEngagementUri.OpenId4VpRequest(
            rawUri = raw,
            clientId = clientId,
            requestUri = requestUri,
            requestJwt = requestJwt,
            parameters = parameters.toMap(),
        )
    }
}

/**
 * Zero-dependency pure-Kotlin QR code decoder for byte-mode QR codes (ISO/IEC 18004 versions 1..12).
 * Handles tightly packed 8-bit luma frames extracted from Camera2 YUV_420_888 planes.
 */
object PureKotlinQrDecoder {
    private data class FinderCenter(val x: Double, val y: Double, val moduleSize: Double, val count: Int = 1)

    // ISO/IEC 18004 data codeword counts per block for versions 1..12, indexed by [ecBits][version - 1]
    // where ecBits follows QR format indicator: 0=M, 1=L, 2=H, 3=Q.
    // Each entry is IntArray of data codewords per block.
    internal val BLOCK_DATA_COUNTS: Array<Array<IntArray>> = arrayOf(
        // 0 = M
        arrayOf(
            intArrayOf(16),
            intArrayOf(28),
            intArrayOf(44),
            intArrayOf(32, 32),
            intArrayOf(43, 43),
            intArrayOf(27, 27, 27, 27),
            intArrayOf(31, 31, 31, 31),
            intArrayOf(38, 38, 39, 39),
            intArrayOf(36, 36, 36, 37, 37),
            intArrayOf(43, 43, 43, 43, 44),
            intArrayOf(50, 51, 51, 51, 51),
            intArrayOf(36, 36, 36, 36, 36, 36, 37, 37),
        ),
        // 1 = L
        arrayOf(
            intArrayOf(19),
            intArrayOf(34),
            intArrayOf(55),
            intArrayOf(80),
            intArrayOf(108),
            intArrayOf(68, 68),
            intArrayOf(78, 78),
            intArrayOf(97, 97),
            intArrayOf(116, 116),
            intArrayOf(68, 68, 69, 69),
            intArrayOf(81, 81, 81, 81),
            intArrayOf(92, 92, 93, 93),
        ),
        // 2 = H
        arrayOf(
            intArrayOf(9),
            intArrayOf(16),
            intArrayOf(13, 13),
            intArrayOf(9, 9, 9, 9),
            intArrayOf(11, 11, 12, 12),
            intArrayOf(15, 15, 15, 15),
            intArrayOf(13, 13, 13, 13, 14),
            intArrayOf(14, 14, 14, 14, 15, 15),
            intArrayOf(12, 12, 12, 12, 13, 13, 13, 13),
            intArrayOf(15, 15, 15, 15, 15, 15, 16, 16),
            intArrayOf(12, 12, 12, 13, 13, 13, 13, 13, 13, 13, 13),
            intArrayOf(14, 14, 14, 14, 14, 14, 14, 15, 15, 15, 15),
        ),
        // 3 = Q
        arrayOf(
            intArrayOf(13),
            intArrayOf(22),
            intArrayOf(17, 17),
            intArrayOf(24, 24),
            intArrayOf(15, 15, 16, 16),
            intArrayOf(19, 19, 19, 19),
            intArrayOf(14, 14, 15, 15, 15, 15),
            intArrayOf(18, 18, 18, 18, 19, 19),
            intArrayOf(16, 16, 16, 16, 17, 17, 17, 17),
            intArrayOf(19, 19, 19, 19, 19, 19, 20, 20),
            intArrayOf(22, 22, 22, 22, 23, 23, 23, 23),
            intArrayOf(20, 20, 20, 20, 21, 21, 21, 21, 21, 21),
        ),
    )

    private val ALIGNMENT_CENTERS: Array<IntArray> = arrayOf(
        intArrayOf(),
        intArrayOf(6, 18),
        intArrayOf(6, 22),
        intArrayOf(6, 26),
        intArrayOf(6, 30),
        intArrayOf(6, 34),
        intArrayOf(6, 22, 38),
        intArrayOf(6, 24, 42),
        intArrayOf(6, 26, 46),
        intArrayOf(6, 28, 50),
        intArrayOf(6, 30, 54),
        intArrayOf(6, 32, 58),
    )

    private val FORMAT_INFO_DECODE_TABLE: IntArray = IntArray(32) { data ->
        var rem = data shl 10
        for (bit in 14 downTo 10) {
            if (((rem ushr bit) and 1) != 0) {
                rem = rem xor (0x537 shl (bit - 10))
            }
        }
        ((data shl 10) or rem) xor 0x5412
    }

    fun decode(luma: ByteArray, width: Int, height: Int): String? {
        if (width < 21 || height < 21 || luma.size < width * height) return null
        var minVal = 255
        var maxVal = 0
        for (i in 0 until width * height) {
            val v = luma[i].toInt() and 0xFF
            if (v < minVal) minVal = v
            if (v > maxVal) maxVal = v
        }
        if (maxVal - minVal < 24) return null
        val threshold = (minVal + maxVal) / 2
        val dark = BooleanArray(width * height) { (luma[it].toInt() and 0xFF) < threshold }

        val centers = locateFinderPatterns(dark, width, height)
        if (centers.size < 3) return null
        val topCenters = centers.sortedByDescending { it.count }.take(8)
        for (i in 0 until topCenters.size - 2) {
            for (j in i + 1 until topCenters.size - 1) {
                for (k in j + 1 until topCenters.size) {
                    val decoded = tryDecodeTriple(dark, width, height, listOf(topCenters[i], topCenters[j], topCenters[k]))
                    if (decoded != null) return decoded
                }
            }
        }
        return null
    }

    private fun tryDecodeTriple(dark: BooleanArray, width: Int, height: Int, triple: List<FinderCenter>): String? {
        val ordered = orderFinderPatterns(triple) ?: return null
        val (tl, tr, bl) = ordered
        val avgModule = (tl.moduleSize + tr.moduleSize + bl.moduleSize) / 3.0
        if (avgModule <= 0.5) return null
        if (abs(tl.moduleSize - avgModule) > avgModule * 0.5 ||
            abs(tr.moduleSize - avgModule) > avgModule * 0.5 ||
            abs(bl.moduleSize - avgModule) > avgModule * 0.5
        ) return null

        val topDist = hypot(tr.x - tl.x, tr.y - tl.y)
        val leftDist = hypot(bl.x - tl.x, bl.y - tl.y)
        if (topDist <= 0.0 || leftDist <= 0.0) return null
        val approxDim = (((topDist + leftDist) / (2.0 * avgModule)) + 7.0).roundToInt()
        val version = ((approxDim - 17 + 2) / 4).coerceIn(1, 12)
        val dim = 4 * version + 17

        val modules = Array(dim) { BooleanArray(dim) }
        val span = (dim - 7).toDouble()
        for (y in 0 until dim) {
            val v = (y - 3.0) / span
            for (x in 0 until dim) {
                val u = (x - 3.0) / span
                val px = (tl.x + u * (tr.x - tl.x) + v * (bl.x - tl.x)).roundToInt()
                val py = (tl.y + u * (tr.y - tl.y) + v * (bl.y - tl.y)).roundToInt()
                if (px !in 0 until width || py !in 0 until height) return null
                modules[y][x] = dark[py * width + px]
            }
        }
        return decodeModules(modules)
    }

    internal fun decodeModules(modules: Array<BooleanArray>): String? {
        val dim = modules.size
        if (dim < 21 || (dim - 17) % 4 != 0) return null
        val version = (dim - 17) / 4
        if (version !in 1..12) return null

        var formatBits = 0
        for (i in 0..5) formatBits = formatBits or ((if (modules[i][8]) 1 else 0) shl i)
        formatBits = formatBits or ((if (modules[7][8]) 1 else 0) shl 6)
        formatBits = formatBits or ((if (modules[8][8]) 1 else 0) shl 7)
        formatBits = formatBits or ((if (modules[8][7]) 1 else 0) shl 8)
        for (i in 9..14) formatBits = formatBits or ((if (modules[8][14 - i]) 1 else 0) shl i)

        // The second copy spans the top-right row and bottom-left column.
        var secondFormatBits = 0
        for (i in 0..7) if (modules[8][dim - 1 - i]) secondFormatBits = secondFormatBits or (1 shl i)
        for (i in 8..14) if (modules[dim - 15 + i][8]) secondFormatBits = secondFormatBits or (1 shl i)

        val candidates = (0 until 32)
            .mapNotNull { candidate ->
                val code = FORMAT_INFO_DECODE_TABLE[candidate]
                val dist = minOf(
                    Integer.bitCount(formatBits xor code),
                    Integer.bitCount(secondFormatBits xor code),
                )
                if (dist <= 3) candidate to dist else null
            }
            .sortedWith(compareBy<Pair<Int, Int>>({ it.second }, { it.first }))
        if (candidates.isEmpty()) return null

        val reserved = buildReservedMask(dim, version)
        for ((format, _) in candidates) {
            val ecBits = (format ushr 3) and 0x03
            val mask = format and 0x07
            val rawCodewords = readCodewords(modules, reserved, mask)
            val blockSizes = BLOCK_DATA_COUNTS[ecBits][version - 1]
            if (rawCodewords.size < blockSizes.sum()) continue

            // Every block is Reed-Solomon corrected (or refused) before the payload is parsed.
            val dataBytes = bg.openwallet.androidwallet.QrReedSolomon.correctedData(
                rawCodewords, version, blockSizes,
                bg.openwallet.androidwallet.QrReedSolomon.misdecodeProtection(version, ecBits),
            ) ?: continue
            val decoded = parseSegments(dataBytes, version)
            if (decoded != null) return decoded
        }
        return null
    }

    private fun buildReservedMask(dim: Int, version: Int): Array<BooleanArray> {
        val reserved = Array(dim) { BooleanArray(dim) }
        for (i in 0 until dim) {
            reserved[6][i] = true
            reserved[i][6] = true
        }
        val corners = listOf(3 to 3, dim - 4 to 3, 3 to dim - 4)
        for ((cx, cy) in corners) {
            for (dy in -4..4) for (dx in -4..4) {
                val x = cx + dx
                val y = cy + dy
                if (x in 0 until dim && y in 0 until dim) reserved[y][x] = true
            }
        }
        val align = ALIGNMENT_CENTERS[version - 1]
        for (cy in align) for (cx in align) {
            if ((cx == 6 && cy == 6) || (cx == 6 && cy == dim - 7) || (cx == dim - 7 && cy == 6)) continue
            for (dy in -2..2) for (dx in -2..2) reserved[cy + dy][cx + dx] = true
        }
        for (i in 0..8) {
            reserved[8][i] = true
            reserved[i][8] = true
        }
        for (i in 0..7) reserved[8][dim - 1 - i] = true
        for (i in 0..7) reserved[dim - 1 - i][8] = true
        if (version >= 7) {
            for (i in 0 until 6) {
                for (j in 0 until 3) {
                    reserved[i][dim - 11 + j] = true
                    reserved[dim - 11 + j][i] = true
                }
            }
        }
        return reserved
    }

    private fun readCodewords(
        modules: Array<BooleanArray>,
        reserved: Array<BooleanArray>,
        mask: Int,
    ): ByteArray {
        val dim = modules.size
        val out = ArrayList<Byte>()
        var currentByte = 0
        var bitCount = 0
        var right = dim - 1
        var upwards = true
        while (right > 0) {
            if (right == 6) right--
            for (index in 0 until dim) {
                val y = if (upwards) dim - 1 - index else index
                for (x in right downTo right - 1) {
                    if (reserved[y][x]) continue
                    val invert = when (mask) {
                        0 -> (x + y) % 2 == 0
                        1 -> y % 2 == 0
                        2 -> x % 3 == 0
                        3 -> (x + y) % 3 == 0
                        4 -> ((y / 2) + (x / 3)) % 2 == 0
                        5 -> ((x * y) % 2) + ((x * y) % 3) == 0
                        6 -> (((x * y) % 2) + ((x * y) % 3)) % 2 == 0
                        7 -> (((x + y) % 2) + ((x * y) % 3)) % 2 == 0
                        else -> false
                    }
                    val bit = if (modules[y][x] xor invert) 1 else 0
                    currentByte = (currentByte shl 1) or bit
                    bitCount++
                    if (bitCount == 8) {
                        out.add(currentByte.toByte())
                        currentByte = 0
                        bitCount = 0
                    }
                }
            }
            upwards = !upwards
            right -= 2
        }
        return out.toByteArray()
    }

    private const val ALPHANUMERIC_TABLE = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ \$%*+-./:"

    private fun parseSegments(data: ByteArray, version: Int): String? {
        val totalBits = data.size * 8
        var bitOffset = 0
        fun readBits(n: Int): Int? {
            if (n < 0 || bitOffset + n > totalBits) return null
            var value = 0
            repeat(n) {
                val byteVal = data[bitOffset / 8].toInt() and 0xFF
                val bit = (byteVal ushr (7 - (bitOffset % 8))) and 1
                value = (value shl 1) or bit
                bitOffset++
            }
            return value
        }

        val out = StringBuilder()
        var charset = Charsets.UTF_8
        val pendingBytes = java.io.ByteArrayOutputStream()
        var sawData = false
        fun flushPendingBytes(): Boolean {
            if (pendingBytes.size() == 0) return true
            val decoded = decodeSegmentBytes(pendingBytes.toByteArray(), charset) ?: return false
            out.append(decoded)
            pendingBytes.reset()
            return true
        }

        while (totalBits - bitOffset >= 4) {
            val mode = readBits(4) ?: return null
            when (mode) {
                0 -> break
                1 -> {
                    if (!flushPendingBytes()) return null
                    val count = readBits(if (version <= 9) 10 else 12) ?: return null
                    var remaining = count
                    while (remaining >= 3) {
                        val triple = readBits(10) ?: return null
                        if (triple >= 1000) return null
                        out.append(('0'.code + (triple / 100)).toChar())
                        out.append(('0'.code + ((triple / 10) % 10)).toChar())
                        out.append(('0'.code + (triple % 10)).toChar())
                        remaining -= 3
                    }
                    if (remaining == 2) {
                        val pair = readBits(7) ?: return null
                        if (pair >= 100) return null
                        out.append(('0'.code + (pair / 10)).toChar())
                        out.append(('0'.code + (pair % 10)).toChar())
                    } else if (remaining == 1) {
                        val single = readBits(4) ?: return null
                        if (single >= 10) return null
                        out.append(('0'.code + single).toChar())
                    }
                    if (count > 0) sawData = true
                }
                2 -> {
                    if (!flushPendingBytes()) return null
                    val count = readBits(if (version <= 9) 9 else 11) ?: return null
                    var remaining = count
                    while (remaining >= 2) {
                        val pair = readBits(11) ?: return null
                        if (pair >= 45 * 45) return null
                        out.append(ALPHANUMERIC_TABLE[pair / 45])
                        out.append(ALPHANUMERIC_TABLE[pair % 45])
                        remaining -= 2
                    }
                    if (remaining == 1) {
                        val single = readBits(6) ?: return null
                        if (single >= 45) return null
                        out.append(ALPHANUMERIC_TABLE[single])
                    }
                    if (count > 0) sawData = true
                }
                4 -> {
                    val count = readBits(if (version <= 9) 8 else 16) ?: return null
                    if (bitOffset + count * 8 > totalBits) return null
                    repeat(count) {
                        pendingBytes.write(readBits(8) ?: return null)
                    }
                    if (count > 0) sawData = true
                }
                7 -> {
                    if (!flushPendingBytes()) return null
                    val first = readBits(8) ?: return null
                    val assignment = when {
                        (first and 0x80) == 0 -> first and 0x7F
                        (first and 0xC0) == 0x80 -> {
                            val second = readBits(8) ?: return null
                            ((first and 0x3F) shl 8) or second
                        }
                        (first and 0xE0) == 0xC0 -> {
                            val second = readBits(8) ?: return null
                            val third = readBits(8) ?: return null
                            (((first and 0x1F) shl 16) or (second shl 8) or third).takeIf { it <= 999_999 }
                                ?: return null
                        }
                        else -> return null
                    }
                    charset = when (assignment) {
                        1, 3 -> Charsets.ISO_8859_1
                        26 -> Charsets.UTF_8
                        27, 170 -> Charsets.US_ASCII
                        else -> return null
                    }
                }
                else -> return null
            }
        }
        if (!flushPendingBytes() || !sawData || out.isEmpty()) return null
        return out.toString()
    }

    private fun decodeSegmentBytes(bytes: ByteArray, charset: java.nio.charset.Charset): String? = try {
        charset.newDecoder()
            .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
            .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
            .decode(ByteBuffer.wrap(bytes))
            .toString()
    } catch (_: java.nio.charset.CharacterCodingException) {
        null
    }

    private fun locateFinderPatterns(dark: BooleanArray, width: Int, height: Int): List<FinderCenter> {
        val clusters = mutableListOf<FinderCenter>()
        val step = maxOf(1, height / 240)
        val counts = IntArray(5)
        var y = 0
        while (y < height) {
            counts.fill(0)
            var state = 0
            val rowOffset = y * width
            for (x in 0 until width) {
                if (dark[rowOffset + x]) {
                    if ((state and 1) == 1) state++
                    counts[state]++
                } else {
                    if ((state and 1) == 0) {
                        if (state == 4) {
                            if (matchesFinderRatio(counts)) {
                                val cx = (x - counts[4] - counts[3]) - counts[2] / 2.0
                                val modSize = counts.sum() / 7.0
                                crossCheckVertical(dark, width, height, cx.roundToInt(), y, counts[2], counts.sum())?.let { cy ->
                                    mergeCenter(clusters, cx, cy, modSize)
                                }
                            }
                            counts[0] = counts[2]
                            counts[1] = counts[3]
                            counts[2] = counts[4]
                            counts[3] = 1
                            counts[4] = 0
                            state = 3
                        } else {
                            state++
                            counts[state]++
                        }
                    } else {
                        counts[state]++
                    }
                }
            }
            if (state == 4 && matchesFinderRatio(counts)) {
                val cx = (width - counts[4] - counts[3]) - counts[2] / 2.0
                val modSize = counts.sum() / 7.0
                crossCheckVertical(dark, width, height, cx.roundToInt(), y, counts[2], counts.sum())?.let { cy ->
                    mergeCenter(clusters, cx, cy, modSize)
                }
            }
            y += step
        }
        return clusters
    }

    private fun matchesFinderRatio(c: IntArray): Boolean {
        val total = c[0] + c[1] + c[2] + c[3] + c[4]
        if (total < 7) return false
        val unit = total / 7.0
        val tol = unit * 0.6
        return abs(unit - c[0]) < tol &&
            abs(unit - c[1]) < tol &&
            abs(3.0 * unit - c[2]) < 3.0 * tol &&
            abs(unit - c[3]) < tol &&
            abs(unit - c[4]) < tol
    }

    private fun crossCheckVertical(
        dark: BooleanArray,
        width: Int,
        height: Int,
        cx: Int,
        startY: Int,
        maxCenterCount: Int,
        originalTotal: Int,
    ): Double? {
        if (cx !in 0 until width) return null
        val c = IntArray(5)
        var y = startY
        while (y >= 0 && dark[y * width + cx]) { c[2]++; y-- }
        if (y < 0) return null
        while (y >= 0 && !dark[y * width + cx] && c[1] <= maxCenterCount) { c[1]++; y-- }
        if (y < 0 || c[1] > maxCenterCount) return null
        while (y >= 0 && dark[y * width + cx] && c[0] <= maxCenterCount) { c[0]++; y-- }
        if (c[0] > maxCenterCount) return null

        y = startY + 1
        while (y < height && dark[y * width + cx]) { c[2]++; y++ }
        if (y == height) return null
        while (y < height && !dark[y * width + cx] && c[3] < maxCenterCount) { c[3]++; y++ }
        if (y == height || c[3] >= maxCenterCount) return null
        while (y < height && dark[y * width + cx] && c[4] < maxCenterCount) { c[4]++; y++ }
        if (c[4] >= maxCenterCount) return null

        val total = c.sum()
        if (5 * abs(total - originalTotal) >= 2 * originalTotal) return null
        if (!matchesFinderRatio(c)) return null
        return (y - c[4] - c[3]) - c[2] / 2.0
    }

    private fun mergeCenter(clusters: MutableList<FinderCenter>, x: Double, y: Double, moduleSize: Double) {
        for (i in clusters.indices) {
            val existing = clusters[i]
            val threshold = maxOf(existing.moduleSize, moduleSize) * 3.0
            if (abs(existing.x - x) <= threshold && abs(existing.y - y) <= threshold) {
                val n = existing.count + 1
                clusters[i] = FinderCenter(
                    x = (existing.x * existing.count + x) / n,
                    y = (existing.y * existing.count + y) / n,
                    moduleSize = (existing.moduleSize * existing.count + moduleSize) / n,
                    count = n,
                )
                return
            }
        }
        clusters.add(FinderCenter(x, y, moduleSize))
    }

    private fun orderFinderPatterns(three: List<FinderCenter>): Triple<FinderCenter, FinderCenter, FinderCenter>? {
        if (three.size != 3) return null
        val a = three[0]
        val b = three[1]
        val c = three[2]
        val dAB = hypot(a.x - b.x, a.y - b.y)
        val dBC = hypot(b.x - c.x, b.y - c.y)
        val dAC = hypot(a.x - c.x, a.y - c.y)
        val (tl, p1, p2) = when {
            dBC >= dAB && dBC >= dAC -> Triple(a, b, c)
            dAC >= dAB && dAC >= dBC -> Triple(b, a, c)
            else -> Triple(c, a, b)
        }
        // In screen coordinates (y downward), (TR - TL) x (BL - TL) > 0.
        val cross = (p1.x - tl.x) * (p2.y - tl.y) - (p1.y - tl.y) * (p2.x - tl.x)
        return if (cross >= 0.0) Triple(tl, p1, p2) else Triple(tl, p2, p1)
    }
}

/**
 * Android Camera2 live frame capture controller for scanning QR engagement payloads.
 */
class CameraQrEngagementScanner(
    private val context: Context,
    private val frameDecoder: (lumaPlane: ByteArray, width: Int, height: Int) -> String? = PureKotlinQrDecoder::decode,
    private val onEngagement: (ParsedEngagementUri) -> Unit,
    private val onError: (Throwable) -> Unit,
    private val captureWidth: Int = 1280,
    private val captureHeight: Int = 720,
    private val callbackDispatcher: (Runnable) -> Unit = defaultMainDispatcher,
) {
    companion object {
        private val defaultMainDispatcher: (Runnable) -> Unit = { action ->
            val looper = runCatching { Looper.getMainLooper() }.getOrNull()
            if (looper != null) {
                Handler(looper).post(action)
            } else {
                action.run()
            }
        }

        /**
         * Extracts tightly packed `width * height` luma bytes from a YUV_420_888 Y plane,
         * honoring [rowStride] and [pixelStride] so padded camera buffers never corrupt decoding.
         */
        fun extractPackedLuma(
            buffer: ByteBuffer,
            width: Int,
            height: Int,
            rowStride: Int,
            pixelStride: Int,
        ): ByteArray {
            require(width > 0 && height > 0) { "Invalid luma dimensions: ${width}x$height" }
            require(rowStride >= width) { "rowStride ($rowStride) must be >= width ($width)" }
            require(pixelStride >= 1) { "pixelStride ($pixelStride) must be >= 1" }

            val duplicate = buffer.duplicate()
            val basePosition = duplicate.position()
            val limit = duplicate.limit()
            val output = ByteArray(width * height)

            if (pixelStride == 1 && rowStride == width) {
                require(limit - basePosition >= output.size) { "Truncated luma buffer" }
                duplicate.get(output)
                return output
            }

            for (row in 0 until height) {
                val rowStart = basePosition + row * rowStride
                if (pixelStride == 1) {
                    require(rowStart + width <= limit) { "Truncated padded luma row $row" }
                    duplicate.position(rowStart)
                    duplicate.get(output, row * width, width)
                } else {
                    val lastIndex = rowStart + (width - 1) * pixelStride
                    require(lastIndex < limit) { "Truncated strided luma row $row" }
                    var dst = row * width
                    var src = rowStart
                    for (col in 0 until width) {
                        output[dst++] = duplicate.get(src)
                        src += pixelStride
                    }
                }
            }
            return output
        }
    }

    private val stateLock = Any()
    private val active = AtomicBoolean(false)
    private val delivered = AtomicBoolean(false)

    private var backgroundThread: HandlerThread? = null
    private var backgroundHandler: Handler? = null
    private var imageReader: ImageReader? = null
    private var cameraDevice: CameraDevice? = null
    private var captureSession: CameraCaptureSession? = null

    @SuppressLint("MissingPermission")
    fun start(previewSurface: Surface? = null) {
        if (!active.compareAndSet(false, true)) return
        delivered.set(false)

        val manager = context.getSystemService(Context.CAMERA_SERVICE) as? CameraManager
            ?: run {
                active.set(false)
                dispatchError(IllegalStateException("CameraManager unavailable"))
                return
            }
        val cameraId = try {
            selectBackCameraId(manager)
        } catch (error: Throwable) {
            active.set(false)
            dispatchError(error)
            return
        } ?: run {
            active.set(false)
            dispatchError(IllegalStateException("No camera available for QR engagement scanning"))
            return
        }

        val thread = HandlerThread("bgow-camera-qr").apply { start() }
        val handler = Handler(thread.looper)
        val reader = ImageReader.newInstance(captureWidth, captureHeight, ImageFormat.YUV_420_888, 2).apply {
            setOnImageAvailableListener({ availableReader ->
                val image = availableReader.acquireLatestImage() ?: return@setOnImageAvailableListener
                try {
                    if (!active.get() || delivered.get()) return@setOnImageAvailableListener
                    val yPlane = image.planes[0]
                    val luma = extractPackedLuma(
                        buffer = yPlane.buffer,
                        width = image.width,
                        height = image.height,
                        rowStride = yPlane.rowStride,
                        pixelStride = yPlane.pixelStride,
                    )
                    processLumaFrame(luma, image.width, image.height)
                } catch (_: IllegalArgumentException) {
                    // Ignore noisy or non-engagement QR frames and keep scanning.
                } catch (error: Throwable) {
                    stop()
                    dispatchError(error)
                } finally {
                    image.close()
                }
            }, handler)
        }

        synchronized(stateLock) {
            if (!active.get()) {
                runCatching { reader.close() }
                thread.quitSafely()
                return
            }
            backgroundThread = thread
            backgroundHandler = handler
            imageReader = reader
        }

        try {
            manager.openCamera(
                cameraId,
                object : CameraDevice.StateCallback() {
                    override fun onOpened(camera: CameraDevice) {
                        val shouldStart = synchronized(stateLock) {
                            if (!active.get()) {
                                false
                            } else {
                                cameraDevice = camera
                                true
                            }
                        }
                        if (!shouldStart) {
                            runCatching { camera.close() }
                            return
                        }
                        startCaptureSession(camera, reader.surface, previewSurface, handler)
                    }

                    override fun onDisconnected(camera: CameraDevice) {
                        runCatching { camera.close() }
                        stop()
                    }

                    override fun onError(camera: CameraDevice, error: Int) {
                        runCatching { camera.close() }
                        stop()
                        dispatchError(IllegalStateException("Camera2 device error $error"))
                    }
                },
                handler,
            )
        } catch (error: Throwable) {
            stop()
            dispatchError(error)
        }
    }

    internal fun processLumaFrame(luma: ByteArray, width: Int, height: Int): Boolean {
        val decodedText = frameDecoder(luma, width, height) ?: return false
        val parsed = try {
            EngagementUriParser.parse(decodedText)
        } catch (_: IllegalArgumentException) {
            return false
        }
        if (delivered.compareAndSet(false, true)) {
            stop()
            dispatchEngagement(parsed)
            return true
        }
        return false
    }

    fun stop() {
        val currentSession: CameraCaptureSession?
        val currentCamera: CameraDevice?
        val currentReader: ImageReader?
        val currentThread: HandlerThread?
        synchronized(stateLock) {
            if (!active.compareAndSet(true, false) &&
                captureSession == null && cameraDevice == null && imageReader == null && backgroundThread == null
            ) {
                return
            }
            active.set(false)
            currentSession = captureSession
            currentCamera = cameraDevice
            currentReader = imageReader
            currentThread = backgroundThread
            captureSession = null
            cameraDevice = null
            imageReader = null
            backgroundThread = null
            backgroundHandler = null
        }
        runCatching { currentSession?.close() }
        runCatching { currentCamera?.close() }
        runCatching { currentReader?.close() }
        runCatching { currentThread?.quitSafely() }
    }

    private fun startCaptureSession(
        camera: CameraDevice,
        analysisSurface: Surface,
        previewSurface: Surface?,
        handler: Handler,
    ) {
        val targets = buildList {
            add(analysisSurface)
            if (previewSurface != null) add(previewSurface)
        }
        val outputs = targets.map(::OutputConfiguration)
        val executor = Executor { command -> handler.post(command) }
        val configuration = SessionConfiguration(
            SessionConfiguration.SESSION_REGULAR,
            outputs,
            executor,
            object : CameraCaptureSession.StateCallback() {
                override fun onConfigured(session: CameraCaptureSession) {
                    val shouldRun = synchronized(stateLock) {
                        if (!active.get()) {
                            false
                        } else {
                            captureSession = session
                            true
                        }
                    }
                    if (!shouldRun) {
                        runCatching { session.close() }
                        return
                    }
                    try {
                        val request = camera.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW).apply {
                            targets.forEach(::addTarget)
                            set(CaptureRequest.CONTROL_AF_MODE, CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE)
                        }.build()
                        session.setRepeatingRequest(request, null, handler)
                    } catch (error: Throwable) {
                        stop()
                        dispatchError(error)
                    }
                }

                override fun onConfigureFailed(session: CameraCaptureSession) {
                    runCatching { session.close() }
                    stop()
                    dispatchError(IllegalStateException("Camera2 capture session configuration failed"))
                }
            },
        )
        try {
            camera.createCaptureSession(configuration)
        } catch (error: Throwable) {
            stop()
            dispatchError(error)
        }
    }

    private fun dispatchEngagement(parsed: ParsedEngagementUri) {
        callbackDispatcher(Runnable { onEngagement(parsed) })
    }

    private fun dispatchError(error: Throwable) {
        callbackDispatcher(Runnable { onError(error) })
    }

    private fun selectBackCameraId(manager: CameraManager): String? {
        val ids = manager.cameraIdList
        return ids.firstOrNull { id ->
            manager.getCameraCharacteristics(id)
                .get(CameraCharacteristics.LENS_FACING) == CameraCharacteristics.LENS_FACING_BACK
        } ?: ids.firstOrNull()
    }
}
