package bg.openwallet.walletprovider

import java.math.BigInteger

/** Bounded DER cursor for the attestation extension schemas. */
internal class AttestationDer(private val bytes: ByteArray) {
    private var offset = 0
    val exhausted: Boolean get() = offset == bytes.size

    fun finish() {
        require(exhausted) { "trailing DER data" }
    }

    fun read(): Element {
        val identifier = octet()
        var tag = identifier and 0x1f
        if (tag == 0x1f) {
            tag = 0
            var part = octet()
            require((part and 0x7f) != 0) { "non-minimal DER tag" }
            while (true) {
                require(tag <= Int.MAX_VALUE ushr 7) { "oversized DER tag" }
                tag = (tag shl 7) or (part and 0x7f)
                if (part < 128) break
                part = octet()
            }
            require(tag >= 31) { "non-minimal DER tag" }
        }

        var length = octet()
        if (length >= 128) {
            val width = length and 0x7f
            require(width in 1..3) { "indefinite or oversized DER length" }
            length = octet()
            require(length != 0) { "non-minimal DER length" }
            repeat(width - 1) { length = (length shl 8) or octet() }
            require(length >= 128) { "non-minimal DER length" }
        }
        require(length <= bytes.size - offset) { "truncated DER value" }
        val end = offset + length
        return Element(identifier ushr 5, tag, bytes.copyOfRange(offset, end)).also { offset = end }
    }

    fun single(): Element = read().also { finish() }

    private fun octet(): Int {
        require(!exhausted) { "truncated DER" }
        return bytes[offset++].toInt() and 0xff
    }

    internal class Element(private val form: Int, val tag: Int, private val bytes: ByteArray) {
        fun explicit(): AttestationDer {
            require(form == 5) { "expected constructed context-specific DER tag" }
            return AttestationDer(bytes)
        }

        fun sequence(): AttestationDer = AttestationDer(value(16, constructed = true))

        fun octets(): ByteArray = value(4)

        fun nullValue() {
            require(value(5).isEmpty()) { "invalid DER NULL" }
        }

        fun boolean(): Boolean {
            val value = value(1)
            require(value.size == 1 && (value[0] == 0.toByte() || value[0] == (-1).toByte())) {
                "invalid DER BOOLEAN"
            }
            return value[0] != 0.toByte()
        }

        fun int(): Int = nonNegativeInt(2)

        fun enumerated(): Int = nonNegativeInt(10)

        fun unsignedInteger(): BigInteger = unsigned(2)

        fun integers(): Set<BigInteger> {
            val set = AttestationDer(value(17, constructed = true))
            val integers = linkedSetOf<BigInteger>()
            var previous: ByteArray? = null
            while (!set.exhausted) {
                val element = set.read()
                val integer = element.unsignedInteger()
                // All elements have the same identifier and minimal, monotonic length encodings.
                val encoding = element.bytes
                previous?.let {
                    require(it.size < encoding.size ||
                        (it.size == encoding.size && java.util.Arrays.compareUnsigned(it, encoding) < 0)
                    ) { "non-canonical DER SET OF INTEGER" }
                }
                integers.add(integer)
                previous = encoding
            }
            return integers
        }

        private fun nonNegativeInt(tag: Int): Int {
            val integer = unsigned(tag)
            require(integer.bitLength() <= 31) { "oversized DER integer" }
            return integer.toInt()
        }

        private fun unsigned(tag: Int): BigInteger {
            val value = value(tag)
            require(value.isNotEmpty() && value[0] >= 0 &&
                (value.size == 1 || value[0] != 0.toByte() || value[1] < 0)
            ) { "negative or non-minimal DER integer" }
            return BigInteger(value)
        }

        private fun value(tag: Int, constructed: Boolean = false): ByteArray {
            require(this.tag == tag && form == if (constructed) 1 else 0) { "unexpected DER tag" }
            return bytes
        }
    }
}
