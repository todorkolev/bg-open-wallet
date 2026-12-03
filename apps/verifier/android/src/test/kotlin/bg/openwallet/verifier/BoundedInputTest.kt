package bg.openwallet.verifier

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class BoundedInputTest {
    @Test
    fun acceptsExactLimitAcrossMultipleChunks() {
        val content = ByteArray(20_001) { it.toByte() }
        assertArrayEquals(content, content.inputStream().readBoundedBytes(content.size) { "overflow" })
        assertArrayEquals(content, content.inputStream().readBoundedBytes(content.size + 1) { "overflow" })
    }

    @Test
    fun rejectsOneExtraByteAndStopsAtOverflow() {
        val stream = ByteArray(9_000).inputStream()
        val failure = assertThrows(IllegalArgumentException::class.java) {
            stream.readBoundedBytes(8_998) { "overflow" }
        }
        assertEquals("overflow", failure.message)
        assertEquals(1, stream.available())
    }
}
