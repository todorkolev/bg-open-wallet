package bg.openwallet.androidwallet

import java.math.BigInteger
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.interfaces.ECKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECFieldFp
import java.security.spec.ECParameterSpec

/**
 * Bridges the DER signatures returned by JCA's SHA256withECDSA and the fixed-width
 * IEEE P1363 encoding used by JOSE and COSE. Each unsigned P-256 scalar occupies
 * exactly 32 bytes. Both encodings require 1 <= r, s < the P-256 group order.
 */
internal object EcdsaP1363 {
    private const val SCALAR_BYTES = 32
    const val SIGNATURE_BYTES = 2 * SCALAR_BYTES
    private const val DER_ALGORITHM = "SHA256withECDSA"

    private val fieldPrime = BigInteger("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF", 16)
    private val curveA = BigInteger("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC", 16)
    private val curveB = BigInteger("5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B", 16)
    private val generatorX = BigInteger("6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296", 16)
    private val generatorY = BigInteger("4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5", 16)
    private val order = BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)
    private val halfOrder = order.shiftRight(1)

    fun sign(privateKey: PrivateKey, message: ByteArray): ByteArray {
        require(privateKey is ECKey && privateKey.algorithm == "EC") { "private key is not EC" }
        requireP256Parameters(privateKey.params)
        val der = Signature.getInstance(DER_ALGORITHM).run {
            initSign(privateKey)
            update(message)
            sign()
        }
        return derToP1363(der)
    }

    fun verify(
        publicKey: PublicKey,
        message: ByteArray,
        signature: ByteArray,
        requireLowS: Boolean = false,
    ): Boolean {
        requireP256PublicKey(publicKey)
        val der = try {
            p1363ToDer(signature, requireLowS = requireLowS)
        } catch (_: IllegalArgumentException) {
            return false
        }
        return Signature.getInstance(DER_ALGORITHM).run {
            initVerify(publicKey)
            update(message)
            verify(der)
        }
    }

    /** Parse exactly SEQUENCE { INTEGER r, INTEGER s } in canonical DER. */
    fun derToP1363(der: ByteArray, normalizeLowS: Boolean = false): ByteArray {
        // Even two 33-byte, sign-padded integers fit in a short-form SEQUENCE.
        require(der.size in 8..72 && der[0] == 0x30.toByte()) { "ES256 signature is not a DER sequence" }
        require(der[1].toInt() == der.size - 2) { "ES256 DER sequence length is invalid" }
        var offset = 2
        fun readScalar(): BigInteger {
            require(offset + 2 <= der.size && der[offset++] == 0x02.toByte()) { "ES256 DER integer is absent" }
            val length = der[offset++].toInt()
            require(length in 1..SCALAR_BYTES + 1 && offset + length <= der.size) {
                "ES256 DER integer length is invalid"
            }
            val encoded = der.copyOfRange(offset, offset + length)
            offset += length
            val value = requireScalar(BigInteger(encoded))
            require(value.toByteArray().contentEquals(encoded)) { "ES256 DER integer is not canonical" }
            return value
        }
        val r = readScalar()
        val s = readScalar()
        require(offset == der.size) { "ES256 DER signature has trailing bytes" }
        val outputS = if (normalizeLowS && s > halfOrder) order.subtract(s) else s
        return fixedWidth(r) + fixedWidth(outputS)
    }

    fun p1363ToDer(signature: ByteArray, requireLowS: Boolean = false): ByteArray {
        require(signature.size == SIGNATURE_BYTES) { "ES256 P1363 signature must be 64 bytes" }
        val r = requireScalar(BigInteger(1, signature.copyOfRange(0, SCALAR_BYTES)))
        val s = requireScalar(BigInteger(1, signature.copyOfRange(SCALAR_BYTES, SIGNATURE_BYTES)))
        if (requireLowS) {
            require(s <= halfOrder) { "ES256 signature must be low-S" }
        }
        return DerEncoding.sequence(DerEncoding.integer(r), DerEncoding.integer(s))
    }

    fun requireP256PublicKey(publicKey: PublicKey) {
        require(publicKey is ECPublicKey && publicKey.algorithm == "EC") { "public key is not EC" }
        requireP256Parameters(publicKey.params)
    }

    private fun requireP256Parameters(parameters: ECParameterSpec?) {
        val field = parameters?.curve?.field
        require(
            parameters != null && field is ECFieldFp &&
                field.p == fieldPrime &&
                parameters.curve.a == curveA &&
                parameters.curve.b == curveB &&
                parameters.generator.affineX == generatorX &&
                parameters.generator.affineY == generatorY &&
                parameters.order == order &&
                parameters.cofactor == 1,
        ) { "EC key is not P-256" }
    }

    private fun requireScalar(value: BigInteger): BigInteger {
        require(value.signum() > 0 && value < order) { "ES256 signature scalar is out of range" }
        return value
    }

    private fun fixedWidth(value: BigInteger): ByteArray {
        val encoded = value.toByteArray()
        val start = maxOf(0, encoded.size - SCALAR_BYTES) // Skip DER's sign padding when present.
        val length = encoded.size - start
        return ByteArray(SCALAR_BYTES).also {
            encoded.copyInto(it, SCALAR_BYTES - length, start)
        }
    }
}
