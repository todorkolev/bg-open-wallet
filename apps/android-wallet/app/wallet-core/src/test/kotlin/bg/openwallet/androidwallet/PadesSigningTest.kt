package bg.openwallet.androidwallet

import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.spec.X509EncodedKeySpec
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class PadesSigningTest {
    @Test
    fun padesIncrementalTrailerIncludesRootAcroFormWidgetAndEnforcesInjectedClock() {
        val fixedTime = Instant.parse("2030-05-01T12:00:00Z")
        val adapter = SyntheticOpaqueKeyAdapter(AdmissionProfile.SYNTHETIC)
        val client = SyntheticDeviceSigningClient(
            KeyLaneManifest(true, listOf(KeyLane.SYNTHETIC_TEST), AdmissionProfile.SYNTHETIC),
            adapter,
            null,
            Clock.fixed(fixedTime, ZoneOffset.UTC),
        )
        val stage = client.stage(
            "pades-f02-key",
            "synthetic-pkcs10-csr-der".toByteArray(),
            Encoding.base64Url(ByteArray(16) { (it + 1).toByte() }),
            Encoding.base64Url(ByteArray(16) { (it + 21).toByte() }),
            SyntheticSigningChallenge(Encoding.base64Url(ByteArray(32) { (it + 41).toByte() }), 1_000, 1_300),
            1_001,
        )
        val publicKey = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(client.publicKeySpki()))

        // Certificate expired at injected clock is rejected even if system clock differs.
        val expiredChain = X509Certificates.issue(
            publicKey,
            SyntheticLeafOptions(SyntheticLeafPurpose.DOCUMENT_SIGNING, validityDays = 10),
            issuedAt = fixedTime.minusSeconds(15L * 86_400),
        )
        assertThrows(IllegalArgumentException::class.java) {
            client.acceptCertificate(expiredChain)
        }

        // Certificate not yet valid at injected clock is rejected.
        val futureChain = X509Certificates.issue(
            publicKey,
            SyntheticLeafOptions(SyntheticLeafPurpose.DOCUMENT_SIGNING, validityDays = 10),
            issuedAt = fixedTime.plusSeconds(3_600),
        )
        assertThrows(IllegalArgumentException::class.java) {
            client.acceptCertificate(futureChain)
        }

        // Certificate valid at injected clock is accepted.
        val validChain = X509Certificates.issue(
            publicKey,
            SyntheticLeafOptions(SyntheticLeafPurpose.DOCUMENT_SIGNING, validityDays = 10),
            issuedAt = fixedTime,
        )
        client.acceptCertificate(validChain)

        val pagedPdf = run {
            val header = "%PDF-1.7\n"
            val objects = listOf(
                "<< /Type /Catalog /Pages 2 0 R >>",
                "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] >>",
            )
            buildString {
                append(header)
                val offsets = objects.mapIndexed { idx, body ->
                    length.also { append("${idx + 1} 0 obj\n$body\nendobj\n") }
                }
                val xref = length
                append("xref\n0 ${objects.size + 1}\n0000000000 65535 f \n")
                offsets.forEach { append(it.toString().padStart(10, '0')).append(" 00000 n \n") }
                append("trailer\n<< /Size ${objects.size + 1} /Root 1 0 R >>\nstartxref\n$xref\n%%EOF\n")
            }.toByteArray(StandardCharsets.US_ASCII)
        }

        val signed = client.signPdf(stage.handle, adapter.freshAuthorization(stage.handle, "SIGN", 2), pagedPdf)
        val text = signed.toString(StandardCharsets.ISO_8859_1)
        assertTrue(text.contains("/AcroForm 4 0 R >>"))
        assertTrue(text.contains("/Annots [5 0 R] >>"))
        assertTrue(text.contains("/Fields [5 0 R] /SigFlags 3 >>"))
        assertTrue(text.contains("/Subtype /Widget /FT /Sig /T (WalletSignature) /F 4 /Rect [0 0 0 0] /V 6 0 R /P 3 0 R >>"))
        assertTrue(text.contains("/Size 7 /Root 1 0 R /Prev "))
        assertTrue(text.contains("/M (D:20300501120000Z)"))
    }
}
