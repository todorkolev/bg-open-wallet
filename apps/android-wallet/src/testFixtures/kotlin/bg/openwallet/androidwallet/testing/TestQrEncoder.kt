package bg.openwallet.androidwallet.testing

/**
 * Test-only byte-mode QR encoder (versions 1..12, mask 0) that lets a test corrupt the final
 * interleaved codeword stream before module placement.
 */
object TestQrEncoder {
    private val TOTAL_CODEWORDS = intArrayOf(26, 44, 70, 100, 134, 172, 196, 242, 292, 346, 404, 466)
    private val ALIGNMENT = arrayOf(
        intArrayOf(), intArrayOf(6, 18), intArrayOf(6, 22), intArrayOf(6, 26), intArrayOf(6, 30), intArrayOf(6, 34),
        intArrayOf(6, 22, 38), intArrayOf(6, 24, 42), intArrayOf(6, 26, 46), intArrayOf(6, 28, 50),
        intArrayOf(6, 30, 54), intArrayOf(6, 32, 58),
    )
    private val EXP = IntArray(512)
    private val LOG = IntArray(256)

    init {
        var x = 1
        for (i in 0 until 255) {
            EXP[i] = x
            LOG[x] = i
            x = x shl 1
            if (x and 0x100 != 0) x = x xor 0x11D
        }
        for (i in 255 until 512) EXP[i] = EXP[i - 255]
    }

    private fun mul(a: Int, b: Int) = if (a == 0 || b == 0) 0 else EXP[LOG[a] + LOG[b]]

    /** EC codewords per block for [version] given its data codewords per block. */
    fun ecPerBlock(version: Int, blockDataCounts: IntArray): Int =
        (TOTAL_CODEWORDS[version - 1] - blockDataCounts.sum()) / blockDataCounts.size

    /** `map[block][j]` = index in the interleaved stream of codeword j (data then EC) of `block`. */
    fun streamIndices(blockDataCounts: IntArray, ec: Int): Array<IntArray> {
        val map = Array(blockDataCounts.size) { IntArray(blockDataCounts[it] + ec) }
        var cursor = 0
        for (i in 0 until blockDataCounts.max()) for (b in blockDataCounts.indices) if (i < blockDataCounts[b]) map[b][i] = cursor++
        for (i in 0 until ec) for (b in blockDataCounts.indices) map[b][blockDataCounts[b] + i] = cursor++
        return map
    }

    /** Overwrites [errors] distinct codewords of [block] with different values. */
    fun corruptBlock(stream: IntArray, map: Array<IntArray>, block: Int, errors: Int, random: java.util.Random) {
        val positions = map[block].toMutableList().also { java.util.Collections.shuffle(it, random) }.take(errors)
        for (index in positions) stream[index] = stream[index] xor (1 + random.nextInt(255))
    }

    private fun ecc(data: IntArray, ec: Int): IntArray {
        val gen = IntArray(ec).also { it[ec - 1] = 1 }
        var root = 1
        repeat(ec) {
            for (j in 0 until ec) {
                gen[j] = mul(gen[j], root)
                if (j + 1 < ec) gen[j] = gen[j] xor gen[j + 1]
            }
            root = mul(root, 2)
        }
        val result = IntArray(ec)
        for (b in data) {
            val factor = b xor result[0]
            System.arraycopy(result, 1, result, 0, ec - 1)
            result[ec - 1] = 0
            for (i in 0 until ec) result[i] = result[i] xor mul(gen[i], factor)
        }
        return result
    }

    /**
     * Encodes [text] (byte mode) as QR [version] with error-correction indicator [ecBits]
     * (0=M, 1=L, 2=H, 3=Q) and the given per-block data codeword counts. [corrupt] may modify the
     * interleaved codeword stream (data blocks then EC blocks) before placement.
     */
    fun encode(
        text: String,
        version: Int,
        ecBits: Int,
        blockDataCounts: IntArray,
        corrupt: (IntArray) -> Unit = {},
    ): Array<BooleanArray> {
        val payload = text.toByteArray(Charsets.UTF_8)
        val dataCapacity = blockDataCounts.sum()
        val bits = ArrayList<Int>()
        fun append(value: Int, width: Int) {
            for (i in width - 1 downTo 0) bits += (value ushr i) and 1
        }
        append(4, 4)
        append(payload.size, if (version <= 9) 8 else 16)
        payload.forEach { append(it.toInt() and 0xff, 8) }
        require(bits.size <= dataCapacity * 8) { "payload does not fit" }
        repeat(minOf(4, dataCapacity * 8 - bits.size)) { bits += 0 }
        while (bits.size % 8 != 0) bits += 0
        var pad = 0xEC
        while (bits.size < dataCapacity * 8) {
            append(pad, 8)
            pad = pad xor 0xFD
        }
        val data = IntArray(dataCapacity) { i -> (0 until 8).fold(0) { acc, b -> (acc shl 1) or bits[i * 8 + b] } }
        val ec = ecPerBlock(version, blockDataCounts)
        val blocks = ArrayList<IntArray>()
        var offset = 0
        for (count in blockDataCounts) {
            blocks += data.copyOfRange(offset, offset + count)
            offset += count
        }
        val eccBlocks = blocks.map { ecc(it, ec) }
        val stream = ArrayList<Int>()
        for (i in 0 until blockDataCounts.max()) for (b in blocks.indices) if (i < blocks[b].size) stream += blocks[b][i]
        for (i in 0 until ec) for (b in blocks.indices) stream += eccBlocks[b][i]
        val codewords = stream.toIntArray().also(corrupt)

        val size = 17 + 4 * version
        val modules = Array(size) { BooleanArray(size) }
        val function = Array(size) { BooleanArray(size) }
        fun set(x: Int, y: Int, dark: Boolean) {
            modules[y][x] = dark
            function[y][x] = true
        }
        for (i in 0 until size) {
            set(6, i, i % 2 == 0)
            set(i, 6, i % 2 == 0)
        }
        for ((cx, cy) in listOf(3 to 3, size - 4 to 3, 3 to size - 4)) {
            for (dy in -4..4) for (dx in -4..4) {
                val x = cx + dx
                val y = cy + dy
                if (x in 0 until size && y in 0 until size) {
                    val ring = maxOf(kotlin.math.abs(dx), kotlin.math.abs(dy))
                    set(x, y, ring != 2 && ring != 4)
                }
            }
        }
        val align = ALIGNMENT[version - 1]
        for (cy in align) for (cx in align) {
            if ((cx == 6 && cy == 6) || (cx == 6 && cy == size - 7) || (cx == size - 7 && cy == 6)) continue
            for (dy in -2..2) for (dx in -2..2) set(cx + dx, cy + dy, maxOf(kotlin.math.abs(dx), kotlin.math.abs(dy)) != 1)
        }
        // Format information (mask 0), both copies, plus the dark module.
        val formatData = (ecBits shl 3) or 0
        var rem = formatData
        repeat(10) { rem = (rem shl 1) xor ((rem ushr 9) * 0x537) }
        val format = ((formatData shl 10) or rem) xor 0x5412
        fun fbit(i: Int) = (format ushr i) and 1 != 0
        for (i in 0..5) set(8, i, fbit(i))
        set(8, 7, fbit(6))
        set(8, 8, fbit(7))
        set(7, 8, fbit(8))
        for (i in 9..14) set(14 - i, 8, fbit(i))
        for (i in 0..7) set(size - 1 - i, 8, fbit(i))
        for (i in 8..14) set(8, size - 15 + i, fbit(i))
        set(8, size - 8, true)
        if (version >= 7) {
            var vrem = version
            repeat(12) { vrem = (vrem shl 1) xor ((vrem ushr 11) * 0x1F25) }
            val versionBits = (version shl 12) or vrem
            for (i in 0 until 18) {
                val dark = (versionBits ushr i) and 1 != 0
                val a = size - 11 + i % 3
                val b = i / 3
                set(a, b, dark)
                set(b, a, dark)
            }
        }
        var bitIndex = 0
        var right = size - 1
        while (right >= 1) {
            if (right == 6) right = 5
            for (vert in 0 until size) {
                for (j in 0..1) {
                    val x = right - j
                    val upward = ((right + 1) and 2) == 0
                    val y = if (upward) size - 1 - vert else vert
                    if (!function[y][x] && bitIndex < codewords.size * 8) {
                        val bit = (codewords[bitIndex ushr 3] ushr (7 - (bitIndex and 7))) and 1 != 0
                        modules[y][x] = bit xor ((x + y) % 2 == 0)
                        bitIndex++
                    } else if (!function[y][x]) {
                        modules[y][x] = (x + y) % 2 == 0
                    }
                }
            }
            right -= 2
        }
        return modules
    }
}
