package bg.openwallet.androidwallet

/**
 * ISO/IEC 18004 QR code error correction: GF(256) with primitive polynomial `0x11D` and generator
 * roots `α^0 .. α^(ec-1)`. Each block is corrected with syndromes, Berlekamp–Massey (error locator),
 * a Chien search and Forney's algorithm, and is accepted only when the corrected block has all-zero
 * syndromes. Uncorrectable blocks are refused instead of being parsed as raw data.
 */
object QrReedSolomon {
    /** Total codewords (data + error correction) for QR versions 1..12. */
    private val TOTAL_CODEWORDS = intArrayOf(26, 44, 70, 100, 134, 172, 196, 242, 292, 346, 404, 466)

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

    private fun mul(a: Int, b: Int): Int = if (a == 0 || b == 0) 0 else EXP[LOG[a] + LOG[b]]

    private fun div(a: Int, b: Int): Int {
        require(b != 0) { "GF(256) division by zero" }
        return if (a == 0) 0 else EXP[LOG[a] + 255 - LOG[b]]
    }

    /** Evaluates a low-to-high coefficient polynomial at [x]. */
    private fun eval(poly: IntArray, x: Int): Int {
        var result = 0
        for (i in poly.indices.reversed()) result = mul(result, x) xor poly[i]
        return result
    }

    private fun syndromes(block: IntArray, ecCount: Int): IntArray = IntArray(ecCount) { j ->
        var s = 0
        for (c in block) s = mul(s, EXP[j]) xor c
        s
    }

    /**
     * Corrects [block] (data codewords followed by [ecCount] EC codewords) in place. At most
     * [maxErrors] codewords are corrected (defaults to `ecCount / 2`). Returns the number of
     * corrected codewords, or `-1` when the block is uncorrectable.
     */
    fun correct(block: IntArray, ecCount: Int, maxErrors: Int = ecCount / 2): Int {
        val n = block.size
        require(n <= 255 && ecCount in 1 until n && maxErrors in 0..ecCount / 2) { "invalid Reed-Solomon block geometry" }
        require(block.all { it in 0..255 }) { "codewords must be bytes" }
        val s = syndromes(block, ecCount)
        if (s.all { it == 0 }) return 0

        // Berlekamp–Massey; polynomials are stored low-to-high.
        var lambda = intArrayOf(1)
        var previous = intArrayOf(1)
        var length = 0
        var shift = 1
        var lastDiscrepancy = 1
        for (k in 0 until ecCount) {
            var delta = s[k]
            for (i in 1..length) delta = delta xor mul(lambda.getOrElse(i) { 0 }, s[k - i])
            if (delta == 0) {
                shift++
                continue
            }
            val scale = div(delta, lastDiscrepancy)
            val updated = IntArray(maxOf(lambda.size, previous.size + shift))
            for (i in lambda.indices) updated[i] = lambda[i]
            for (i in previous.indices) updated[i + shift] = updated[i + shift] xor mul(scale, previous[i])
            if (2 * length <= k) {
                previous = lambda
                length = k + 1 - length
                lastDiscrepancy = delta
                shift = 1
            } else {
                shift++
            }
            lambda = updated
        }
        if (length == 0 || length > maxErrors) return -1

        // Chien search over the n codeword positions (index i has degree n - 1 - i).
        val positions = ArrayList<Int>(length)
        for (i in 0 until n) {
            val power = n - 1 - i
            if (eval(lambda, EXP[(255 - power) % 255]) == 0) positions += i
        }
        if (positions.size != length) return -1

        // Forney (first consecutive root α^0): e = X * Ω(X⁻¹) / Λ'(X⁻¹).
        val omega = IntArray(ecCount)
        for (i in s.indices) for (j in lambda.indices) {
            if (i + j < ecCount) omega[i + j] = omega[i + j] xor mul(s[i], lambda[j])
        }
        val derivative = IntArray(maxOf(1, lambda.size - 1)) { i -> if ((i + 1) % 2 == 1) lambda.getOrElse(i + 1) { 0 } else 0 }
        val corrected = block.copyOf()
        for (i in positions) {
            val power = n - 1 - i
            val x = EXP[power]
            val xInverse = EXP[(255 - power) % 255]
            val denominator = eval(derivative, xInverse)
            if (denominator == 0) return -1
            val magnitude = mul(x, div(eval(omega, xInverse), denominator))
            if (magnitude == 0) return -1
            corrected[i] = corrected[i] xor magnitude
        }
        if (syndromes(corrected, ecCount).any { it != 0 }) return -1
        corrected.copyInto(block)
        return positions.size
    }

    /**
     * De-interleaves the raw codeword stream of a QR symbol ([version] 1..12, data codewords per
     * block [blockDataCounts]), corrects every block and returns the concatenated data codewords, or
     * `null` when any block is uncorrectable. [misdecodeProtection] is the number of EC codewords
     * reserved for detection (ISO/IEC 18004 Table 9 `p`).
     */
    fun correctedData(raw: ByteArray, version: Int, blockDataCounts: IntArray, misdecodeProtection: Int = 0): ByteArray? {
        if (version !in 1..TOTAL_CODEWORDS.size || blockDataCounts.isEmpty()) return null
        val total = TOTAL_CODEWORDS[version - 1]
        val dataTotal = blockDataCounts.sum()
        val blocks = blockDataCounts.size
        if ((total - dataTotal) % blocks != 0 || raw.size < total) return null
        val ecCount = (total - dataTotal) / blocks
        val maxErrors = (ecCount - misdecodeProtection).coerceAtLeast(0) / 2
        val maxData = blockDataCounts.max()
        val assembled = Array(blocks) { IntArray(blockDataCounts[it] + ecCount) }
        var cursor = 0
        for (i in 0 until maxData) for (b in 0 until blocks) {
            if (i < blockDataCounts[b]) assembled[b][i] = raw[cursor++].toInt() and 0xff
        }
        for (i in 0 until ecCount) for (b in 0 until blocks) {
            assembled[b][blockDataCounts[b] + i] = raw[cursor++].toInt() and 0xff
        }
        val out = ByteArray(dataTotal)
        var offset = 0
        for (b in 0 until blocks) {
            if (correct(assembled[b], ecCount, maxErrors) < 0) return null
            for (i in 0 until blockDataCounts[b]) out[offset++] = assembled[b][i].toByte()
        }
        return out
    }

    /** ISO/IEC 18004 misdecode-protection codewords `p` for the small versions; zero otherwise. */
    fun misdecodeProtection(version: Int, ecBits: Int): Int = when (version) {
        1 -> when (ecBits) { 1 -> 3; 0 -> 2; else -> 1 }
        2 -> if (ecBits == 1) 2 else 0
        3 -> if (ecBits == 1) 1 else 0
        else -> 0
    }
}
