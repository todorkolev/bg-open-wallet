package bg.openwallet.verifier.proximity

import bg.openwallet.androidwallet.QrReedSolomon
import bg.openwallet.androidwallet.WalletOwnedMdocEngagement
import bg.openwallet.androidwallet.testing.TestQrEncoder
import java.util.Random
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Round-2 B-M2: the verifier's QR decoder Reed-Solomon-corrects every block before parsing. */
class QrErrorCorrectionTest {
    @Test
    fun verifierUsesIntactSecondFormatCopy() {
        val uri = WalletOwnedMdocEngagement.start().qrUri
        val modules = TestQrEncoder.encode(uri, 10, 0, VerifierQrDecoder.BLOCK_DATA_COUNTS[0][9])
        for (row in 0..3) modules[row][8] = !modules[row][8]
        assertEquals(uri, VerifierQrDecoder.decodeModules(modules))
    }

    @Test
    fun cameraDecodesVersionTenWithALargerSpuriousFinder() {
        val uri = WalletOwnedMdocEngagement.start().qrUri
        val modules = TestQrEncoder.encode(uri, 10, 0, VerifierQrDecoder.BLOCK_DATA_COUNTS[0][9])
        val decoy = Array(7) { y ->
            BooleanArray(7) { x ->
                val distance = maxOf(kotlin.math.abs(x - 3), kotlin.math.abs(y - 3))
                distance != 2
            }
        }
        val width = 400
        val height = 330
        val frame = ByteArray(width * height) { 0xFF.toByte() }
        fun paint(symbol: Array<BooleanArray>, left: Int, top: Int, scale: Int) {
            for (y in symbol.indices) for (x in symbol[y].indices) {
                if (!symbol[y][x]) continue
                for (dy in 0 until scale) {
                    val start = (top + y * scale + dy) * width + left + x * scale
                    frame.fill(0, start, start + scale)
                }
            }
        }
        paint(modules, left = 20, top = 60, scale = 4)
        paint(decoy, left = 290, top = 20, scale = 9)
        assertEquals(uri, VerifierQrDecoder.decode(frame, width, height))
    }

    @Test
    fun version8And9EngagementQrSurvivesMaximumCorrectableCodewordErrors() {
        val uri = WalletOwnedMdocEngagement.start().qrUri
        var tested = 0
        for (version in 8..9) for (ecBits in 0..3) {
            val counts = VerifierQrDecoder.BLOCK_DATA_COUNTS[ecBits][version - 1]
            if (counts.sum() < uri.length + 3) continue
            val ec = TestQrEncoder.ecPerBlock(version, counts)
            val map = TestQrEncoder.streamIndices(counts, ec)
            val random = Random(31L * version + ecBits)
            assertEquals(uri, VerifierQrDecoder.decodeModules(TestQrEncoder.encode(uri, version, ecBits, counts)))

            val corrected = TestQrEncoder.encode(uri, version, ecBits, counts) { stream ->
                for (block in counts.indices) TestQrEncoder.corruptBlock(stream, map, block, ec / 2, random)
            }
            val decoded = VerifierQrDecoder.decodeModules(corrected)
            assertEquals("v$version ec=$ecBits", uri, decoded)
            assertEquals(VerifierMdocQrParser.parse(uri), VerifierMdocQrParser.parse(requireNotNull(decoded)))

            val beyond = TestQrEncoder.encode(uri, version, ecBits, counts) { stream ->
                TestQrEncoder.corruptBlock(stream, map, counts.lastIndex, ec / 2 + 1, random)
            }
            assertNull("v$version ec=$ecBits beyond capacity", VerifierQrDecoder.decodeModules(beyond))
            tested++
        }
        assertTrue("at least two version 8/9 levels fit the engagement URI", tested >= 2)
    }

    @Test
    fun reedSolomonBlockCorrectionIsBoundedAndVerified() {
        val counts = intArrayOf(19)
        val ec = TestQrEncoder.ecPerBlock(1, counts) // version 1-L: 7 EC codewords
        val map = TestQrEncoder.streamIndices(counts, ec)
        val clean = IntArray(counts[0] + ec)
        TestQrEncoder.encode("mdoc:ABC", 1, 1, counts) { it.copyInto(clean) }
        val damaged = clean.copyOf().also { TestQrEncoder.corruptBlock(it, map, 0, 2, Random(5)) }
        // Version 1-L reserves p = 3 codewords for misdecode protection: at most 2 corrections.
        assertEquals(2, QrReedSolomon.correct(damaged, ec, maxErrors = (ec - QrReedSolomon.misdecodeProtection(1, 1)) / 2))
        assertTrue(damaged.contentEquals(clean))
        val worse = clean.copyOf().also { TestQrEncoder.corruptBlock(it, map, 0, 3, Random(6)) }
        assertEquals(-1, QrReedSolomon.correct(worse, ec, maxErrors = 2))
        assertEquals(0, QrReedSolomon.correct(clean.copyOf(), ec))
    }

    @Test
    fun verifierDecodesMultiSegmentQrSymbolsAndRejectsUnsupportedModes() {
        val uri = WalletOwnedMdocEngagement.start().qrUri
        val counts = VerifierQrDecoder.BLOCK_DATA_COUNTS[1][8] // version 9-L
        val payload = uri.removePrefix("mdoc:")
        val multiByte = TestQrEncoder.encodeSegments(
            listOf(
                TestQrEncoder.Segment.ByteSegment("mdoc:".toByteArray(Charsets.UTF_8)),
                TestQrEncoder.Segment.ByteSegment(payload.toByteArray(Charsets.UTF_8)),
            ),
            version = 9, ecBits = 1, blockDataCounts = counts,
        )
        assertEquals(uri, VerifierQrDecoder.decodeModules(multiByte))

        val mixed = TestQrEncoder.encodeSegments(
            listOf(
                TestQrEncoder.Segment.EciSegment(26),
                TestQrEncoder.Segment.ByteSegment("mdoc:".toByteArray(Charsets.UTF_8)),
                TestQrEncoder.Segment.AlphanumericSegment("AB12"),
                TestQrEncoder.Segment.NumericSegment("34567"),
                TestQrEncoder.Segment.ByteSegment("end".toByteArray(Charsets.UTF_8)),
            ),
            version = 4, ecBits = 1, blockDataCounts = VerifierQrDecoder.BLOCK_DATA_COUNTS[1][3],
        )
        assertEquals("mdoc:AB1234567end", VerifierQrDecoder.decodeModules(mixed))

        val unsupportedMode = TestQrEncoder.encodeSegments(
            listOf(TestQrEncoder.Segment.RawBits(listOf(1, 0, 0, 0, 0, 0, 0, 1))), // Kanji mode 0b1000
            version = 2, ecBits = 1, blockDataCounts = VerifierQrDecoder.BLOCK_DATA_COUNTS[1][1],
        )
        assertNull(VerifierQrDecoder.decodeModules(unsupportedMode))
    }

    @Test
    fun verifierRecoversFormatInformationTie() {
        val uri = WalletOwnedMdocEngagement.start().qrUri
        val counts = VerifierQrDecoder.BLOCK_DATA_COUNTS[1][8] // version 9-L
        val modules = TestQrEncoder.encode(uri, version = 9, ecBits = 1, blockDataCounts = counts, mask = 2)
        for (bit in listOf(3, 4, 5, 7)) TestQrEncoder.flipFormatBit(modules, copy = 1, bit = bit)
        for (bit in listOf(0, 1, 2)) TestQrEncoder.flipFormatBit(modules, copy = 2, bit = bit)
        assertEquals(uri, VerifierQrDecoder.decodeModules(modules))
    }

    @Test
    fun verifierDecodesAlternateEciAssignmentsAndRejectsUnsupported() {
        val counts = VerifierQrDecoder.BLOCK_DATA_COUNTS[1][3] // version 4-L
        val latin1 = TestQrEncoder.encodeSegments(
            listOf(
                TestQrEncoder.Segment.EciSegment(1),
                TestQrEncoder.Segment.ByteSegment("mdoc:caf\u00e9".toByteArray(Charsets.ISO_8859_1)),
            ),
            version = 4, ecBits = 1, blockDataCounts = counts,
        )
        assertEquals("mdoc:caf\u00e9", VerifierQrDecoder.decodeModules(latin1))

        val ascii = TestQrEncoder.encodeSegments(
            listOf(
                TestQrEncoder.Segment.EciSegment(170),
                TestQrEncoder.Segment.ByteSegment("mdoc:ASCII170".toByteArray(Charsets.US_ASCII)),
            ),
            version = 4, ecBits = 1, blockDataCounts = counts,
        )
        assertEquals("mdoc:ASCII170", VerifierQrDecoder.decodeModules(ascii))

        val nonAsciiUnder170 = TestQrEncoder.encodeSegments(
            listOf(
                TestQrEncoder.Segment.EciSegment(170),
                TestQrEncoder.Segment.ByteSegment(byteArrayOf('m'.code.toByte(), 0xE9.toByte())),
            ),
            version = 4, ecBits = 1, blockDataCounts = counts,
        )
        assertNull(VerifierQrDecoder.decodeModules(nonAsciiUnder170))

        val unsupportedEci = TestQrEncoder.encodeSegments(
            listOf(
                TestQrEncoder.Segment.EciSegment(20),
                TestQrEncoder.Segment.ByteSegment("mdoc:test".toByteArray(Charsets.US_ASCII)),
            ),
            version = 4, ecBits = 1, blockDataCounts = counts,
        )
        assertNull(VerifierQrDecoder.decodeModules(unsupportedEci))
    }
}
