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
}
