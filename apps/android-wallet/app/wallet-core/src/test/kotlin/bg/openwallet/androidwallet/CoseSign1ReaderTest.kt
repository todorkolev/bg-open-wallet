package bg.openwallet.androidwallet

import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class CoseSign1ReaderTest {
    private fun generateP256() = KeyPairGenerator.getInstance("EC").run {
        initialize(ECGenParameterSpec("secp256r1"))
        generateKeyPair()
    }

    @Test
    fun rejectsNonMinimalCborLengthsAndSignedIntOverflowInCoseSign1() {
        val pair = generateP256()
        val payload = "round3-cose-payload".toByteArray()
        val valid = CoseSign1.signDetached(pair.private, payload)
        assertTrue(CoseSign1.verifyDetached(pair.public, payload, valid))

        val parsed = CoseSign1Reader(valid).read()
        val protectedHeader = parsed.protectedHeader
        val signature = parsed.signature
        assertEquals(64, signature.size)

        // 1. Non-minimal COSE_Sign1 array head: 0x98 0x04 (instead of 0x84).
        val nonMinimalArrayHead = byteArrayOf(0x98.toByte(), 0x04) + valid.copyOfRange(1, valid.size)
        assertFalse(CoseSign1.verifyDetached(pair.public, payload, nonMinimalArrayHead))
        val arrayErr = assertThrows(IllegalArgumentException::class.java) {
            CoseSign1Reader(nonMinimalArrayHead).read()
        }
        assertEquals("non-minimal CBOR length", arrayErr.message)

        // 2. Non-minimal signature byte string length: 0x59 0x00 0x40 (instead of 0x58 0x40).
        val nonMinimalSig2Byte = byteArrayOf(0x84.toByte()) +
            CborEncoding.bytes(protectedHeader) +
            CborEncoding.map() +
            CborEncoding.nullValue() +
            byteArrayOf(0x59, 0x00, 0x40) + signature
        assertFalse(CoseSign1.verifyDetached(pair.public, payload, nonMinimalSig2Byte))
        val sig2Err = assertThrows(IllegalArgumentException::class.java) {
            CoseSign1Reader(nonMinimalSig2Byte).read()
        }
        assertEquals("non-minimal CBOR length", sig2Err.message)

        // 3. Non-minimal protected header byte string length: 0x58 0x03 (instead of 0x43).
        val nonMinimalProtected = byteArrayOf(0x84.toByte(), 0x58, protectedHeader.size.toByte()) +
            protectedHeader +
            CborEncoding.map() +
            CborEncoding.nullValue() +
            CborEncoding.bytes(signature)
        assertFalse(CoseSign1.verifyDetached(pair.public, payload, nonMinimalProtected))
        assertEquals(
            "non-minimal CBOR length",
            assertThrows(IllegalArgumentException::class.java) { CoseSign1Reader(nonMinimalProtected).read() }.message,
        )

        // 4. Non-minimal 4-byte length for 64-byte signature: 0x5a 0x00 0x00 0x00 0x40.
        val nonMinimalSig4Byte = byteArrayOf(0x84.toByte()) +
            CborEncoding.bytes(protectedHeader) +
            CborEncoding.map() +
            CborEncoding.nullValue() +
            byteArrayOf(0x5a, 0x00, 0x00, 0x00, 0x40) + signature
        assertFalse(CoseSign1.verifyDetached(pair.public, payload, nonMinimalSig4Byte))
        assertEquals(
            "non-minimal CBOR length",
            assertThrows(IllegalArgumentException::class.java) { CoseSign1Reader(nonMinimalSig4Byte).read() }.message,
        )

        // 5. Non-minimal unprotected map head: 0xb8 0x00 (instead of 0xa0).
        val nonMinimalMap = byteArrayOf(0x84.toByte()) +
            CborEncoding.bytes(protectedHeader) +
            byteArrayOf(0xb8.toByte(), 0x00) +
            CborEncoding.nullValue() +
            CborEncoding.bytes(signature)
        assertFalse(CoseSign1.verifyDetached(pair.public, payload, nonMinimalMap))
        assertEquals(
            "non-minimal CBOR length",
            assertThrows(IllegalArgumentException::class.java) { CoseSign1Reader(nonMinimalMap).read() }.message,
        )

        // 6. Signed 32-bit Int overflow length (0x7fffffff) and unsigned 32-bit max (0xffffffff).
        val overflow7fffffff = byteArrayOf(0x84.toByte(), 0x5a, 0x7f, 0xff.toByte(), 0xff.toByte(), 0xff.toByte(), 0x00)
        assertFalse(CoseSign1.verifyDetached(pair.public, payload, overflow7fffffff))
        assertEquals(
            "truncated COSE byte string",
            assertThrows(IllegalArgumentException::class.java) { CoseSign1Reader(overflow7fffffff).read() }.message,
        )

        val overflowFfffffff = byteArrayOf(0x84.toByte(), 0x5a, 0xff.toByte(), 0xff.toByte(), 0xff.toByte(), 0xff.toByte(), 0x00)
        assertFalse(CoseSign1.verifyDetached(pair.public, payload, overflowFfffffff))
        assertEquals(
            "truncated COSE byte string",
            assertThrows(IllegalArgumentException::class.java) { CoseSign1Reader(overflowFfffffff).read() }.message,
        )
    }

    @Test
    fun cborEncodingHandles64BitIntegersAndLongMinValueWithoutTruncation() {
        // Boundary: 0xffff_ffffL uses AI 26 (5 bytes).
        assertEquals("1affffffff", Encoding.lowercaseHex(CborEncoding.integer(0xffff_ffffL)))
        // 0x1_0000_0000L uses AI 27 (9 bytes).
        assertEquals("1b0000000100000000", Encoding.lowercaseHex(CborEncoding.integer(0x1_0000_0000L)))
        // Long.MAX_VALUE uses AI 27 (9 bytes).
        assertEquals("1b7fffffffffffffff", Encoding.lowercaseHex(CborEncoding.integer(Long.MAX_VALUE)))
        // Negative boundary: -0x1_0000_0000L -> -1 - (-0x1_0000_0000L) = 0xffff_ffffL -> AI 26.
        assertEquals("3affffffff", Encoding.lowercaseHex(CborEncoding.integer(-0x1_0000_0000L)))
        // -0x1_0000_0001L -> -1 - (-0x1_0000_0001L) = 0x1_0000_0000L -> AI 27.
        assertEquals("3b0000000100000000", Encoding.lowercaseHex(CborEncoding.integer(-0x1_0000_0001L)))
        // Long.MIN_VALUE -> -1L - Long.MIN_VALUE == Long.MAX_VALUE -> AI 27 (9 bytes).
        assertEquals("3b7fffffffffffffff", Encoding.lowercaseHex(CborEncoding.integer(Long.MIN_VALUE)))
    }
}
