package bg.openwallet.androidwallet

import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec

private val one = ByteArray(32).also { it[31] = 1 }
private val order = signatureBytes("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551")
private val maxScalar = order.copyOf().also { it[31] = 0x50 }

internal val ecdsaP1363Regressions = listOf(
    Regression("ES256 P1363 signs and verifies with the standard JCA provider", 13) {
        val key = KeyPairGenerator.getInstance("EC").run {
            initialize(ECGenParameterSpec("secp256r1"))
            generateKeyPair()
        }
        val message = "wallet ES256 round trip".toByteArray()
        val signature = EcdsaP1363.sign(key.private, message)
        check(signature.size == 64)
        check(EcdsaP1363.verify(key.public, message, signature))
        check(!EcdsaP1363.verify(key.public, message + 1.toByte(), signature))
        check(!EcdsaP1363.verify(key.public, message, ByteArray(64)))

        val jca = Signature.getInstance("SHA256withECDSA")
        jca.initVerify(key.public)
        jca.update(message)
        check(jca.verify(EcdsaP1363.p1363ToDer(signature)))
        jca.initSign(key.private)
        jca.update(message)
        val der = jca.sign()
        val p1363 = EcdsaP1363.derToP1363(der)
        check(EcdsaP1363.p1363ToDer(p1363).contentEquals(der))
        check(EcdsaP1363.verify(key.public, message, p1363))

        val wrongCurve = KeyPairGenerator.getInstance("EC").run {
            initialize(ECGenParameterSpec("secp384r1"))
            generateKeyPair()
        }
        rejectSignature("sign with P-384") { EcdsaP1363.sign(wrongCurve.private, message) }
        rejectSignature("verify with P-384") { EcdsaP1363.verify(wrongCurve.public, message, signature) }
    },
    Regression("ES256 canonical encodings cover sign padding and preserve the challenge proof low-S rule", 14) {
        val smallest = signatureBytes("3006020101020101")
        check(EcdsaP1363.derToP1363(smallest).contentEquals(one + one))
        check(EcdsaP1363.p1363ToDer(one + one).contentEquals(smallest))

        val largest = signatureBytes("3046022100") + maxScalar + signatureBytes("022100") + maxScalar
        check(EcdsaP1363.derToP1363(largest).contentEquals(maxScalar + maxScalar))
        check(EcdsaP1363.p1363ToDer(maxScalar + maxScalar).contentEquals(largest))
        check(EcdsaP1363.derToP1363(largest, normalizeLowS = true).contentEquals(maxScalar + one))
        check(EcdsaP1363.derToP1363(smallest, normalizeLowS = true).contentEquals(one + one))
    },
    Regression("ES256 rejects malformed, truncated and noncanonical DER signatures", 13) {
        val valid = signatureBytes("300702020080020101")
        check(EcdsaP1363.derToP1363(valid).contentEquals(ByteArray(31) + 0x80.toByte() + one))
        valid.indices.forEach { size ->
            rejectSignature("truncated DER to $size bytes") { EcdsaP1363.derToP1363(valid.copyOf(size)) }
        }
        val invalid = mapOf(
            "wrong sequence tag" to "310702020080020101",
            "wrong sequence length" to "300802020080020101",
            "long-form sequence length" to "30810702020080020101",
            "indefinite sequence length" to "3080020200800201010000",
            "wrong integer tag" to "300704020080020101",
            "zero-length integer" to "3006020002020080",
            "long-form integer length" to "30080281020080020101",
            "overrun in second integer" to "300702020080020201",
            "unnecessary r padding" to "300702020001020101",
            "unnecessary s padding" to "300702010102020001",
            "multiple sign padding bytes" to "30080203000080020101",
            "missing r sign padding" to "3006020180020101",
            "missing s sign padding" to "3006020101020180",
            "zero r" to "3006020100020101",
            "zero s" to "3006020101020100",
            "bytes outside the sequence" to "30070202008002010100",
            "trailing bytes inside the sequence" to "30080202008002010100",
            "third integer" to "300a02020080020101020101",
        )
        invalid.forEach { (label, hex) ->
            rejectSignature(label) { EcdsaP1363.derToP1363(signatureBytes(hex)) }
        }
    },
    Regression("ES256 rejects P1363 width errors and out-of-range scalars in both encodings", 13) {
        val aboveOrder = order.copyOf().also { it[31] = 0x52 }
        val zero = ByteArray(32)
        listOf(ByteArray(0), (one + one).copyOf(63), byteArrayOf(0) + one + one, one + byteArrayOf(0) + one)
            .forEach { signature ->
                rejectSignature("P1363 width ${signature.size}") { EcdsaP1363.p1363ToDer(signature) }
            }
        listOf(zero, order, aboveOrder, ByteArray(32) { 0xff.toByte() }).forEach { scalar ->
            rejectSignature("P1363 r out of range") { EcdsaP1363.p1363ToDer(scalar + one) }
            rejectSignature("P1363 s out of range") { EcdsaP1363.p1363ToDer(one + scalar) }
        }
        val derOne = signatureBytes("020101")
        listOf(order, aboveOrder, ByteArray(32) { 0xff.toByte() }).forEach { scalar ->
            val derScalar = signatureBytes("022100") + scalar
            val sequenceHeader = signatureBytes("3026")
            rejectSignature("DER r out of range") { EcdsaP1363.derToP1363(sequenceHeader + derScalar + derOne) }
            rejectSignature("DER s out of range") { EcdsaP1363.derToP1363(sequenceHeader + derOne + derScalar) }
        }
    },
)

private fun rejectSignature(label: String, block: () -> Unit) {
    check(runCatching(block).exceptionOrNull() is IllegalArgumentException) { "accepted $label" }
}

private fun signatureBytes(hex: String): ByteArray =
    hex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
