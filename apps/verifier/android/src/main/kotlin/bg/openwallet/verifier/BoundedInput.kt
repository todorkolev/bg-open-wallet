package bg.openwallet.verifier

import java.io.ByteArrayOutputStream
import java.io.InputStream

/** Reads at most one byte past the limit to distinguish an exact fit from overflow. */
internal fun InputStream.readBoundedBytes(limit: Int, overflowMessage: () -> String): ByteArray {
    require(limit >= 0)
    val chunk = ByteArray(8192)
    val output = ByteArrayOutputStream()
    while (output.size() < limit) {
        val count = read(chunk, 0, minOf(chunk.size, limit - output.size()))
        if (count < 0) return output.toByteArray()
        output.write(chunk, 0, count)
    }
    require(read() == -1, overflowMessage)
    return output.toByteArray()
}
