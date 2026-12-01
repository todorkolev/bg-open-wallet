package bg.openwallet.androidwallet.demo

import bg.openwallet.androidwallet.CborEncoding
import java.io.ByteArrayInputStream

/** The bounded CBOR subset used by the local synthetic mdoc issuer. */
object DemoCbor {
    data class Tag(val number: Int, val value: Any)

    fun encode(value: Any?): ByteArray = when (value) {
        null -> CborEncoding.nullValue()
        is Boolean -> byteArrayOf(if (value) 0xf5.toByte() else 0xf4.toByte())
        is Byte, is Short, is Int, is Long -> CborEncoding.integer(value.toLong())
        is String -> CborEncoding.text(value)
        is ByteArray -> CborEncoding.bytes(value)
        is List<*> -> CborEncoding.array(*value.map(::encode).toTypedArray())
        is Map<*, *> -> CborEncoding.map(*value.map { (key, entry) -> encode(key) to encode(entry) }.toTypedArray())
        is Tag -> {
            require(value.number in 0..255)
            val tag = if (value.number < 24) byteArrayOf((0xc0 + value.number).toByte())
                else byteArrayOf(0xd8.toByte(), value.number.toByte())
            tag + encode(value.value)
        }
        else -> throw IllegalArgumentException("Value is outside the synthetic CBOR profile")
    }

    fun decode(bytes: ByteArray): Any? {
        require(bytes.size <= 16_384)
        val reader = ByteArrayInputStream(bytes)
        fun octet() = reader.read().also { require(it >= 0) }
        fun item(depth: Int): Any? {
            require(depth <= 12)
            val initial = octet()
            if (initial == 0xf4 || initial == 0xf5) return initial == 0xf5
            if (initial == 0xf6) return null
            val short = initial and 31
            val count = when {
                short < 24 -> short.toLong()
                short in 24..27 -> {
                    var number = 0L
                    repeat(1 shl (short - 24)) { number = (number shl 8) or octet().toLong() }
                    val min = when (short) {
                        24 -> 24L
                        25 -> 256L
                        26 -> 65_536L
                        else -> 0x1_0000_0000L
                    }
                    require(number >= min)
                    number
                }
                else -> throw IllegalArgumentException("Unexpected synthetic CBOR length")
            }
            return when (initial ushr 5) {
                0 -> count
                1 -> -1L - count
                2, 3 -> {
                    require(count <= reader.available())
                    val value = ByteArray(count.toInt())
                    require(value.isEmpty() || reader.read(value) == value.size)
                    if (initial ushr 5 == 2) value else value.toString(Charsets.UTF_8)
                }
                4 -> {
                    require(count <= 64)
                    List(count.toInt()) { item(depth + 1) }
                }
                5 -> {
                    require(count <= 64)
                    val fields = linkedMapOf<Any, Any?>()
                    repeat(count.toInt()) {
                        val key = requireNotNull(item(depth + 1))
                        require(key is Number || key is String)
                        require(key !in fields)
                        fields[key] = item(depth + 1)
                    }
                    fields
                }
                6 -> {
                    require(count in 0..255)
                    Tag(count.toInt(), requireNotNull(item(depth + 1)))
                }
                else -> throw IllegalArgumentException("Unsupported synthetic CBOR value")
            }
        }
        val value = item(0)
        require(reader.available() == 0)
        return value
    }
}
