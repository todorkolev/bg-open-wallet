package bg.openwallet.infra.iam

import java.math.BigInteger
import java.security.KeyPair
import java.security.PublicKey
import java.security.Signature
import java.security.interfaces.ECPrivateKey
import java.util.Base64

internal object Rfc6962Log {
    fun leafHash(record: ByteArray): ByteArray = Canon.sha256(byteArrayOf(0) + record)
    fun nodeHash(left: ByteArray, right: ByteArray): ByteArray = Canon.sha256(byteArrayOf(1) + left + right)

    fun root(records: List<ByteArray>): ByteArray {
        require(records.isNotEmpty()) { "RFC6962_EMPTY_TREE" }
        return rootHashes(records.map(::leafHash))
    }

    fun inclusionProof(records: List<ByteArray>, leafIndex: Int): List<ByteArray> {
        require(leafIndex in records.indices) { "RFC6962_LEAF_INDEX" }
        fun prove(hashes: List<ByteArray>, index: Int): List<ByteArray> {
            if (hashes.size == 1) return emptyList()
            val split = largestPowerOfTwoLessThan(hashes.size)
            return if (index < split) {
                prove(hashes.subList(0, split), index) + rootHashes(hashes.subList(split, hashes.size))
            } else {
                prove(hashes.subList(split, hashes.size), index - split) + rootHashes(hashes.subList(0, split))
            }
        }
        return prove(records.map(::leafHash), leafIndex)
    }

    fun verifyInclusion(record: ByteArray, leafIndex: Int, treeSize: Int, proof: List<ByteArray>, expectedRoot: ByteArray): Boolean {
        if (treeSize <= 0 || leafIndex !in 0 until treeSize || expectedRoot.size != 32) return false
        if (proof.any { it.size != 32 }) return false
        var hash = leafHash(record)
        var fn = leafIndex
        var sn = treeSize - 1
        for (sibling in proof) {
            if (sn == 0) return false
            if ((fn and 1) == 1 || fn == sn) {
                hash = nodeHash(sibling, hash)
                while ((fn and 1) == 0 && fn != 0) {
                    fn = fn ushr 1
                    sn = sn ushr 1
                }
            } else {
                hash = nodeHash(hash, sibling)
            }
            fn = fn ushr 1
            sn = sn ushr 1
        }
        return sn == 0 && hash.contentEquals(expectedRoot)
    }

    private fun rootHashes(hashes: List<ByteArray>): ByteArray {
        if (hashes.size == 1) return hashes.single()
        val split = largestPowerOfTwoLessThan(hashes.size)
        return nodeHash(rootHashes(hashes.subList(0, split)), rootHashes(hashes.subList(split, hashes.size)))
    }

    private fun largestPowerOfTwoLessThan(value: Int): Int = Integer.highestOneBit(value - 1)
}

internal data class C2spCheckpoint(
    val origin: String,
    val treeSize: Int,
    val rootHash: ByteArray,
    val noteText: ByteArray,
    val signedNote: ByteArray,
)

internal object C2spCheckpointBuilder {
    private val p256Order = BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)

    fun sign(origin: String, records: List<ByteArray>, keyName: String, keyPair: KeyPair): C2spCheckpoint {
        require(origin.isNotBlank() && '\n' !in origin) { "C2SP_ORIGIN" }
        val root = Rfc6962Log.root(records)
        val note = "$origin\n${records.size}\n${Base64.getEncoder().encodeToString(root)}\n".toByteArray()
        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(keyPair.private)
        signer.update(note)
        val signature = lowS(signer.sign(), keyPair.private as ECPrivateKey)
        val keyId = Canon.sha256(keyPair.public.encoded).copyOfRange(0, 4)
        val envelope = byteArrayOf(0x02) + keyId + signature
        val line = "— $keyName ${Base64.getEncoder().encodeToString(envelope)}\n".toByteArray(Charsets.UTF_8)
        return C2spCheckpoint(origin, records.size, root, note, note + line)
    }

    fun verify(checkpoint: C2spCheckpoint, keyName: String, publicKey: PublicKey): Boolean {
        val expectedNote = (
            "${checkpoint.origin}\n${checkpoint.treeSize}\n" +
                "${Base64.getEncoder().encodeToString(checkpoint.rootHash)}\n"
            ).toByteArray()
        if (!checkpoint.noteText.contentEquals(expectedNote) || checkpoint.signedNote.size < expectedNote.size) return false
        if (!checkpoint.signedNote.copyOfRange(0, expectedNote.size).contentEquals(expectedNote)) return false
        val lines = checkpoint.signedNote.toString(Charsets.UTF_8).lines()
        if (lines.size != 5 || lines[4].isNotEmpty() || lines[0] != checkpoint.origin || lines[1] != checkpoint.treeSize.toString()) return false
        if (lines[2] != Base64.getEncoder().encodeToString(checkpoint.rootHash)) return false
        val prefix = "— $keyName "
        if (!lines[3].startsWith(prefix)) return false
        val envelope = runCatching { Base64.getDecoder().decode(lines[3].removePrefix(prefix)) }.getOrNull() ?: return false
        if (envelope.size < 6 || envelope[0] != 0x02.toByte()) return false
        val keyId = Canon.sha256(publicKey.encoded).copyOfRange(0, 4)
        if (!envelope.copyOfRange(1, 5).contentEquals(keyId)) return false
        return runCatching {
            val verifier = Signature.getInstance("SHA256withECDSA")
            verifier.initVerify(publicKey)
            verifier.update(checkpoint.noteText)
            verifier.verify(envelope.copyOfRange(5, envelope.size))
        }.getOrDefault(false)
    }

    private fun lowS(der: ByteArray, privateKey: ECPrivateKey): ByteArray {
        val (r, s) = decodeDer(der)
        val order = privateKey.params.order ?: p256Order
        val normalized = if (s > order.shiftRight(1)) order - s else s
        return encodeDer(r, normalized)
    }

    private fun decodeDer(value: ByteArray): Pair<BigInteger, BigInteger> {
        require(value.size >= 8 && value[0] == 0x30.toByte()) { "C2SP_ECDSA_DER" }
        var cursor = 2
        require(value[cursor++] == 0x02.toByte()) { "C2SP_ECDSA_R" }
        val rLength = value[cursor++].toInt() and 0xff
        val r = BigInteger(1, value.copyOfRange(cursor, cursor + rLength))
        cursor += rLength
        require(value[cursor++] == 0x02.toByte()) { "C2SP_ECDSA_S" }
        val sLength = value[cursor++].toInt() and 0xff
        return r to BigInteger(1, value.copyOfRange(cursor, cursor + sLength))
    }

    private fun encodeDer(r: BigInteger, s: BigInteger): ByteArray {
        val rb = r.toByteArray()
        val sb = s.toByteArray()
        return byteArrayOf(0x30, (4 + rb.size + sb.size).toByte(), 0x02, rb.size.toByte()) + rb +
            byteArrayOf(0x02, sb.size.toByte()) + sb
    }
}
