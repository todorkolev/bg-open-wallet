/*
 * QR placement and Reed–Solomon routines adapted from the QR Code generator library
 *
 * Copyright (c) Project Nayuki. (MIT License)
 * https://www.nayuki.io/page/qr-code-generator-library
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy of
 * this software and associated documentation files (the "Software"), to deal in
 * the Software without restriction, including without limitation the rights to
 * use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of
 * the Software, and to permit persons to whom the Software is furnished to do so,
 * subject to the following conditions:
 * - The above copyright notice and this permission notice shall be included in
 *   all copies or substantial portions of the Software.
 * - The Software is provided "as is", without warranty of any kind, express or
 *   implied, including but not limited to the warranties of merchantability,
 *   fitness for a particular purpose and noninfringement. In no event shall the
 *   authors or copyright holders be liable for any claim, damages or other
 *   liability, whether in an action of contract, tort or otherwise, arising from,
 *   out of or in connection with the Software or the use or other dealings in the
 *   Software.
 */

package bg.openwallet.synthetic.wallet

/** Fixed byte-mode QR (version 9-L, mask 0) for this wallet's ASCII mdoc engagement profile. */
internal object EngagementQr {
    private const val SIZE = 53
    private const val DATA_BYTES = 232
    private const val ECC_BYTES = 30

    fun encode(uri: String): Array<BooleanArray> {
        require(uri.startsWith("mdoc:") && uri.all { it.code in 33..126 } && uri.length <= DATA_BYTES - 2)
        val data = IntArray(DATA_BYTES)
        var offset = 0
        fun append(value: Int, width: Int) {
            for (bit in width - 1 downTo 0) {
                data[offset / 8] = data[offset / 8] or ((value shr bit and 1) shl (7 - offset % 8))
                offset++
            }
        }
        append(4, 4)
        append(uri.length, 8)
        uri.forEach { append(it.code, 8) }
        append(0, 4)
        var pad = 0xec
        while (offset < DATA_BYTES * 8) {
            append(pad, 8)
            pad = pad xor 0xfd
        }
        val blocks = data.asList().chunked(DATA_BYTES / 2)
        val correction = blocks.map(::errorCorrection)
        val symbols = blocks[0].indices.flatMap { listOf(blocks[0][it], blocks[1][it]) } +
            correction[0].indices.flatMap { listOf(correction[0][it], correction[1][it]) }

        val modules = Array(SIZE) { BooleanArray(SIZE) }
        val reserved = Array(SIZE) { BooleanArray(SIZE) }
        fun mark(x: Int, y: Int, dark: Boolean) {
            modules[y][x] = dark
            reserved[y][x] = true
        }
        for (i in 0 until SIZE) {
            mark(6, i, i % 2 == 0)
            mark(i, 6, i % 2 == 0)
        }
        val corners = setOf(3 to 3, SIZE - 4 to 3, 3 to SIZE - 4)
        for ((x, y) in corners) {
            for (dy in -4..4) for (dx in -4..4) {
                if (x + dx in 0 until SIZE && y + dy in 0 until SIZE) {
                    val ring = maxOf(kotlin.math.abs(dx), kotlin.math.abs(dy))
                    mark(x + dx, y + dy, ring != 2 && ring != 4)
                }
            }
        }
        val alignment = listOf(6, 26, 46)
        for (y in alignment) for (x in alignment) {
            if (x == 6 && y in listOf(6, 46) || x == 46 && y == 6) continue
            for (dy in -2..2) for (dx in -2..2) {
                mark(x + dx, y + dy, maxOf(kotlin.math.abs(dx), kotlin.math.abs(dy)) != 1)
            }
        }
        // The format word encodes error correction level L and mask 0, including its BCH check.
        fun format(bit: Int) = (0x77c4 shr bit and 1) != 0
        for (i in 0..5) mark(8, i, format(i))
        mark(8, 7, format(6))
        mark(8, 8, format(7))
        mark(7, 8, format(8))
        for (i in 9..14) mark(14 - i, 8, format(i))
        for (i in 0..7) mark(SIZE - 1 - i, 8, format(i))
        for (i in 8..14) mark(8, SIZE - 15 + i, format(i))
        mark(8, SIZE - 8, true)
        val version = 0x09a99
        for (i in 0..17) {
            val a = SIZE - 11 + i % 3
            val b = i / 3
            mark(a, b, version shr i and 1 != 0)
            mark(b, a, version shr i and 1 != 0)
        }

        var right = SIZE - 1
        var upwards = true
        var bit = 0
        while (right > 0) {
            if (right == 6) right--
            for (index in 0 until SIZE) {
                val y = if (upwards) SIZE - 1 - index else index
                for (x in right downTo right - 1) {
                    if (reserved[y][x]) continue
                    val dark = bit < symbols.size * 8 && (symbols[bit / 8] shr (7 - bit % 8) and 1) != 0
                    modules[y][x] = dark xor ((x + y) % 2 == 0)
                    bit++
                }
            }
            upwards = !upwards
            right -= 2
        }
        check(bit == symbols.size * 8)
        return modules
    }

    private fun errorCorrection(data: List<Int>): IntArray {
        val generator = IntArray(ECC_BYTES).apply { this[lastIndex] = 1 }
        var root = 1
        repeat(ECC_BYTES) {
            for (i in generator.indices) {
                generator[i] = multiply(generator[i], root) xor generator.getOrElse(i + 1) { 0 }
            }
            root = multiply(root, 2)
        }
        val remainder = IntArray(ECC_BYTES)
        for (symbol in data) {
            val factor = symbol xor remainder[0]
            for (i in remainder.indices) {
                remainder[i] = remainder.getOrElse(i + 1) { 0 } xor multiply(generator[i], factor)
            }
        }
        return remainder
    }

    private fun multiply(left: Int, right: Int): Int {
        var result = 0
        for (bit in 7 downTo 0) {
            result = (result shl 1) xor ((result shr 7) * 0x11d)
            if (right shr bit and 1 != 0) result = result xor left
        }
        return result
    }
}
