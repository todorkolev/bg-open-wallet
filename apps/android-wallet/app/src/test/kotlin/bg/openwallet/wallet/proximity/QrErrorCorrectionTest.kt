package bg.openwallet.wallet.proximity

import bg.openwallet.androidwallet.WalletOwnedMdocEngagement
import bg.openwallet.androidwallet.testing.TestQrEncoder
import bg.openwallet.wallet.EngagementQr
import java.util.Random
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Round-2 B-M2: the wallet's pure-Kotlin QR decoder Reed-Solomon-corrects every block. */
class QrErrorCorrectionTest {
    private val uri = WalletOwnedMdocEngagement.start().qrUri

    @Test
    fun walletEngagementSymbolDecodesWithDamagedModules() {
        val modules = EngagementQr.encode(uri)
        assertEquals(uri, PureKotlinQrDecoder.decodeModules(modules))
        // Flip modules in the data region (clear of finder, timing and alignment patterns).
        for (i in 0 until 9) modules[32 + i][32 + (i * 3) % 9] = !modules[32 + i][32 + (i * 3) % 9]
        assertEquals(uri, PureKotlinQrDecoder.decodeModules(modules))
    }

    @Test
    fun walletUsesIntactSecondFormatCopy() {
        val modules = EngagementQr.encode(uri)
        for (row in 0..3) modules[row][8] = !modules[row][8]
        assertEquals(uri, PureKotlinQrDecoder.decodeModules(modules))
    }

    @Test
    fun version8And9CorrectUpToCapacityAndRefuseBeyond() {
        var tested = 0
        for (version in 8..9) for (ecBits in 0..3) {
            val counts = PureKotlinQrDecoder.BLOCK_DATA_COUNTS[ecBits][version - 1]
            if (counts.sum() < uri.length + 3) continue
            val ec = TestQrEncoder.ecPerBlock(version, counts)
            val map = TestQrEncoder.streamIndices(counts, ec)
            val random = Random(17L * version + ecBits)
            val corrected = TestQrEncoder.encode(uri, version, ecBits, counts) { stream ->
                for (block in counts.indices) TestQrEncoder.corruptBlock(stream, map, block, ec / 2, random)
            }
            assertEquals("v$version ec=$ecBits", uri, PureKotlinQrDecoder.decodeModules(corrected))
            val beyond = TestQrEncoder.encode(uri, version, ecBits, counts) { stream ->
                TestQrEncoder.corruptBlock(stream, map, 0, ec / 2 + 1, random)
            }
            assertNull("v$version ec=$ecBits beyond capacity", PureKotlinQrDecoder.decodeModules(beyond))
            tested++
        }
        assertTrue(tested >= 2)
    }

    @Test
    fun walletDecodesMultiSegmentQrSymbolsAndRejectsUnsupportedModes() {
        val counts = PureKotlinQrDecoder.BLOCK_DATA_COUNTS[1][8] // version 9-L
        val payload = uri.removePrefix("mdoc:")
        val multiByte = TestQrEncoder.encodeSegments(
            listOf(
                TestQrEncoder.Segment.ByteSegment("mdoc:".toByteArray(Charsets.UTF_8)),
                TestQrEncoder.Segment.ByteSegment(payload.toByteArray(Charsets.UTF_8)),
            ),
            version = 9, ecBits = 1, blockDataCounts = counts,
        )
        assertEquals(uri, PureKotlinQrDecoder.decodeModules(multiByte))

        val mixed = TestQrEncoder.encodeSegments(
            listOf(
                TestQrEncoder.Segment.EciSegment(26),
                TestQrEncoder.Segment.ByteSegment("mdoc:".toByteArray(Charsets.UTF_8)),
                TestQrEncoder.Segment.AlphanumericSegment("AB12"),
                TestQrEncoder.Segment.NumericSegment("34567"),
                TestQrEncoder.Segment.ByteSegment("end".toByteArray(Charsets.UTF_8)),
            ),
            version = 4, ecBits = 1, blockDataCounts = PureKotlinQrDecoder.BLOCK_DATA_COUNTS[1][3],
        )
        assertEquals("mdoc:AB1234567end", PureKotlinQrDecoder.decodeModules(mixed))

        val unsupportedMode = TestQrEncoder.encodeSegments(
            listOf(TestQrEncoder.Segment.RawBits(listOf(1, 0, 0, 0, 0, 0, 0, 1))), // Kanji mode 0b1000
            version = 2, ecBits = 1, blockDataCounts = PureKotlinQrDecoder.BLOCK_DATA_COUNTS[1][1],
        )
        assertNull(PureKotlinQrDecoder.decodeModules(unsupportedMode))
    }

    @Test
    fun walletRecoversFormatInformationTie() {
        val counts = PureKotlinQrDecoder.BLOCK_DATA_COUNTS[1][8] // version 9-L
        val modules = TestQrEncoder.encode(uri, version = 9, ecBits = 1, blockDataCounts = counts, mask = 2)
        for (bit in listOf(3, 4, 5, 7)) TestQrEncoder.flipFormatBit(modules, copy = 1, bit = bit)
        for (bit in listOf(0, 1, 2)) TestQrEncoder.flipFormatBit(modules, copy = 2, bit = bit)
        assertEquals(uri, PureKotlinQrDecoder.decodeModules(modules))
    }

    @Test
    fun walletDecodesAlternateEciAssignmentsAndRejectsUnsupported() {
        val counts = PureKotlinQrDecoder.BLOCK_DATA_COUNTS[1][3] // version 4-L
        val latin1 = TestQrEncoder.encodeSegments(
            listOf(
                TestQrEncoder.Segment.EciSegment(1),
                TestQrEncoder.Segment.ByteSegment("mdoc:caf\u00e9".toByteArray(Charsets.ISO_8859_1)),
            ),
            version = 4, ecBits = 1, blockDataCounts = counts,
        )
        assertEquals("mdoc:caf\u00e9", PureKotlinQrDecoder.decodeModules(latin1))

        val ascii = TestQrEncoder.encodeSegments(
            listOf(
                TestQrEncoder.Segment.EciSegment(170),
                TestQrEncoder.Segment.ByteSegment("mdoc:ASCII170".toByteArray(Charsets.US_ASCII)),
            ),
            version = 4, ecBits = 1, blockDataCounts = counts,
        )
        assertEquals("mdoc:ASCII170", PureKotlinQrDecoder.decodeModules(ascii))

        val nonAsciiUnder170 = TestQrEncoder.encodeSegments(
            listOf(
                TestQrEncoder.Segment.EciSegment(170),
                TestQrEncoder.Segment.ByteSegment(byteArrayOf('m'.code.toByte(), 0xE9.toByte())),
            ),
            version = 4, ecBits = 1, blockDataCounts = counts,
        )
        assertNull(PureKotlinQrDecoder.decodeModules(nonAsciiUnder170))

        val unsupportedEci = TestQrEncoder.encodeSegments(
            listOf(
                TestQrEncoder.Segment.EciSegment(20),
                TestQrEncoder.Segment.ByteSegment("mdoc:test".toByteArray(Charsets.US_ASCII)),
            ),
            version = 4, ecBits = 1, blockDataCounts = counts,
        )
        assertNull(PureKotlinQrDecoder.decodeModules(unsupportedEci))
    }
}
