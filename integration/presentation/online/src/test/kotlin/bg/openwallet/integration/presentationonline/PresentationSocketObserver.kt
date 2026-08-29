package bg.openwallet.integration.presentationonline

import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path

internal object RealSocketInodes {
    private val socketTarget = Regex("""socket:\[(\d+)]""")
    private val fileDescriptors = Path.of("/proc/self/fd")

    fun snapshot(): Set<Long> {
        check(Files.isDirectory(fileDescriptors)) { "PROC_SELF_FD_UNAVAILABLE" }
        val inodes = linkedSetOf<Long>()
        Files.list(fileDescriptors).use { descriptors ->
            descriptors.forEach { descriptor ->
                val target = try {
                    Files.readSymbolicLink(descriptor).toString()
                } catch (_: IOException) {
                    // File descriptors may close between directory enumeration and readlink.
                    return@forEach
                }
                socketTarget.matchEntire(target)?.groupValues?.get(1)?.toLong()?.let(inodes::add)
            }
        }
        return inodes
    }
}

internal data class ObservedPresentation<T>(
    val value: T,
    val beforeSocketInodes: Set<Long>,
    val afterSocketInodes: Set<Long>,
) {
    val newSocketInodes: Set<Long> = afterSocketInodes - beforeSocketInodes
}

internal class PresentationSocketDetected(
    val newSocketInodes: Set<Long>,
    val beforeSocketCount: Int,
    val afterSocketCount: Int,
) : IllegalStateException(
    "PRESENTATION_SOCKET_DETECTED new_socket_inodes=${newSocketInodes.sorted().joinToString(",")}",
)

internal object PresentationSocketObserver {
    fun <T> observe(presentation: () -> T): ObservedPresentation<T> {
        val before = RealSocketInodes.snapshot()
        val value = presentation()
        val after = RealSocketInodes.snapshot()
        val observed = ObservedPresentation(value, before, after)
        if (observed.newSocketInodes.isNotEmpty()) {
            throw PresentationSocketDetected(observed.newSocketInodes, before.size, after.size)
        }
        return observed
    }
}
