package bg.openwallet.synthetic.verifier.proximity

import java.util.Arrays

internal enum class BufferKind { TEMPORARY, ENGAGEMENT, TRANSCRIPT, RESPONSE }

internal class ErasableByteBuffer(val bytes: ByteArray, val kind: BufferKind) {
    fun erase() = Arrays.fill(bytes, 0.toByte())
    fun isErased() = bytes.all { it == 0.toByte() }
}

/** Owns the reader's byte arrays for one exchange, including on refusal and exceptions. */
internal class ProximitySessionEraser(
    private val erase: (ErasableByteBuffer) -> Unit = ErasableByteBuffer::erase,
) : AutoCloseable {
    private val channels = mutableListOf<AutoCloseable>()
    private val buffers = mutableListOf<ErasableByteBuffer>()

    fun own(bytes: ByteArray, kind: BufferKind = BufferKind.TEMPORARY): ByteArray {
        buffers += ErasableByteBuffer(bytes, kind)
        return bytes
    }

    fun <T : AutoCloseable> own(channel: T): T {
        channels += channel
        return channel
    }

    override fun close() {
        try {
            channels.asReversed().forEach(AutoCloseable::close)
        } finally {
            channels.clear()
            try {
                buffers.asReversed().forEach(erase)
                check(buffers.all(ErasableByteBuffer::isErased)) { "Proximity erasure failed" }
            } finally {
                // Complete the wipe even if an erasure hook throws or reports a failure.
                buffers.forEach(ErasableByteBuffer::erase)
                buffers.clear()
            }
        }
    }
}
