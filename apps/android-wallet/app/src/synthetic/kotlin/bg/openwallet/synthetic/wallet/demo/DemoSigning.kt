package bg.openwallet.synthetic.wallet.demo

import bg.openwallet.androidwallet.*
import bg.openwallet.androidwallet.demo.SyntheticCorePrimitives
import bg.openwallet.synthetic.wallet.digest
import bg.openwallet.synthetic.wallet.gateway.*
import bg.openwallet.synthetic.wallet.publicKey
import bg.openwallet.synthetic.wallet.reference
import bg.openwallet.synthetic.wallet.sha
import java.security.Signature
import java.time.Clock
import java.util.Locale

internal const val DEMO_PDF_FILENAME = "Sample document for signing.pdf"

private val sampleDocumentText = BilingualText(
    "Този документ служи за пробно подписване.\nТой не създава задължения.",
    "This document is for a signing test.\nIt creates no obligations.",
)

internal class DemoSigning(
    private val clock: Clock,
    private val manifest: KeyLaneManifest,
    private val physical: PhysicalAndroidKeyBridge?,
) {
    private val source = generatePdf()
    val review = SigningReview(reference(), digest(source), source.size, SyntheticDeviceSigningClient.PROFILE_ID,
        DEMO_PDF_FILENAME, SyntheticDeviceSigningClient.PADES_PROFILE, sampleDocumentText)

    fun sign(reviewId: String): Pair<SyntheticSigningReceipt, LocalHistoryRecord> {
        require(review.id == reviewId)
        val synthetic = SyntheticOpaqueKeyAdapter(AdmissionProfile.SYNTHETIC)
        val adapter = KeyAdapterSelector.select(manifest, synthetic, physical)
        val stagedKeyId = reference()
        val handle = adapter.createSigningKey(stagedKeyId)
        try {
            val spki = adapter.publicKey(handle)
            val info = SyntheticCorePrimitives.csrInfo(spki)
            val csrSignature = adapter.sign(handle, adapter.freshAuthorization(handle, "SIGN", 3), info)
            check(verify(spki, info, csrSignature))
            val csr = SyntheticCorePrimitives.csr(info, csrSignature)
            // stage() needs the CSR up front. Reuse the key that signed it.
            var observedSignature: Pair<ByteArray, ByteArray>? = null
            val prestaged = object : SecureKeyAdapter by adapter {
                override fun createSigningKey(keyId: String): OpaqueKeyHandle {
                    require(keyId == stagedKeyId)
                    return handle
                }

                override fun sign(handle: OpaqueKeyHandle, authorization: KeyAuthorization, payload: ByteArray): ByteArray =
                    adapter.sign(handle, authorization, payload).also { signature ->
                        if (authorization.sequence == 2L) observedSignature = payload.copyOf() to signature.copyOf()
                    }

                // The owning scope releases the key even when stage() fails.
                override fun destroy(handle: OpaqueKeyHandle) = Unit
            }
            val client = when (adapter.lane) {
                KeyLane.SYNTHETIC_TEST -> SyntheticDeviceSigningClient(manifest, prestaged, null, clock)
                KeyLane.PHYSICAL_ANDROID -> {
                    val bridge = object : PhysicalAndroidKeyBridge, SecureKeyAdapter by prestaged {
                        override val lane = KeyLane.PHYSICAL_ANDROID
                        override val assuranceClaim = AssuranceClaim.NONE
                    }
                    SyntheticDeviceSigningClient(manifest, synthetic, bridge, clock)
                }
            }
            val now = clock.instant().epochSecond
            val challenge = SyntheticSigningChallenge(reference(32), now, now + 300)
            val stage = client.stage(stagedKeyId, csr, reviewId, reference(), challenge, now)
            check(stage.handle == handle && stage.csrDigest == digest(csr) && stage.publicKeyDigest == digest(spki))
            val proof = verifyJws(
                client.challengeProof().toString(Charsets.US_ASCII),
                publicKey(client.publicKeySpki()),
                "application/vnd.bg-open-wallet.device-certificate-challenge-proof.v1+jws",
            )
            check(proof["csr_sha256"] == digest(csr) && proof["certificate_challenge"] == challenge.value)
            val chain = SyntheticCorePrimitives.certificate(publicKey(spki), reader = false)
            client.acceptCertificate(chain)
            val signed = client.signPdf(handle, adapter.freshAuthorization(handle, "SIGN", 2), source)
            val (attributes, signature) = requireNotNull(observedSignature)
            val validation = validatePdf(signed, spki, chain, attributes, signature)
            val receipt = if (validation == TypedValidationResult.VALID) client.finalize(validation)
                else throw SigningRejected(validation)
            val cert = digest(chain.leafDer)
            val entry = LocalHistoryWriters.signingSealing(
                reference(), utc(now), client.state, receipt,
                HistoryParty("synthetic-signing", "provider", "Synthetic Device Signing", "https://support.bg-open-wallet.test", "BG"),
                reviewId, cert, review.digest, null, DEMO_PDF_FILENAME, source.size.toLong(),
                "test-${cert.take(32)}", SyntheticTestCertificateStatus.SYNTHETIC_TEST_ACCEPTED, null,
            )
            return receipt to entry
        } finally {
            adapter.destroy(handle)
        }
    }

    private fun validatePdf(
        pdf: ByteArray,
        spki: ByteArray,
        chain: SyntheticCertificateChain,
        attributes: ByteArray,
        signature: ByteArray,
    ): TypedValidationResult = try {
        val text = pdf.toString(Charsets.ISO_8859_1)
        val match = requireNotNull(Regex("/ByteRange \\[0+ (\\d+) (\\d+) (\\d+)\\] /Contents <").find(text))
        val (start, end, tail) = match.groupValues.drop(1).map(String::toInt)
        require(start == match.range.last && end in (start + 3)..pdf.size &&
            tail == pdf.size - end && text[end - 1] == '>')
        require(text.startsWith(source.toString(Charsets.ISO_8859_1)))
        val cmsHex = text.substring(start + 1, end - 1)
        val documentDigest = sha(pdf.copyOfRange(0, start) + pdf.copyOfRange(end, pdf.size))
        val certificateDigest = sha(chain.leafDer)
        require(attributes.hasBytes(documentDigest) && attributes.hasBytes(certificateDigest))
        require(verify(spki, attributes, signature))
        val cmsAttributes = attributes.copyOf().also { it[0] = 0xa0.toByte() }
        require(cmsHex.contains(hex(cmsAttributes)) && cmsHex.contains(hex(signature)) &&
            cmsHex.contains(hex(chain.leafDer)) && cmsHex.contains(hex(chain.rootDer)))
        TypedValidationResult.VALID
    } catch (_: IllegalArgumentException) {
        TypedValidationResult.INVALID
    }

    private fun ByteArray.hasBytes(needle: ByteArray): Boolean =
        (0..size - needle.size).any { offset -> needle.indices.all { this[offset + it] == needle[it] } }

    private fun verify(spki: ByteArray, bytes: ByteArray, signature: ByteArray) =
        Signature.getInstance("SHA256withECDSA").run {
            initVerify(publicKey(spki))
            update(bytes)
            verify(signature)
        }

    private fun hex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it) }

    private fun generatePdf(): ByteArray {
        val stream = sampleDocumentText.en.lineSequence().joinToString(
            separator = " 0 -28 Td ", prefix = "BT /F1 20 Tf 48 700 Td ", postfix = " ET",
        ) { line -> "($line) Tj" }
        val objects = listOf(
            "<< /Type /Catalog /Pages 2 0 R /AcroForm 6 0 R >>",
            "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R /Annots [7 0 R] >>",
            "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            "<< /Length ${stream.length} >>\nstream\n$stream\nendstream",
            "<< /Fields [7 0 R] /SigFlags 3 >>",
            "<< /Type /Annot /Subtype /Widget /FT /Sig /T (Synthetic signature) /Rect [0 0 0 0] /F 132 /P 3 0 R /V 8 0 R >>",
        )
        return buildString {
            appendLine("%PDF-1.7")
            val offsets = objects.mapIndexed { index, value ->
                length.also { append("${index + 1} 0 obj\n$value\nendobj\n") }
            }
            val xref = length
            append("xref\n0 ${objects.size + 1}\n0000000000 65535 f \n")
            offsets.forEach { append(String.format(Locale.ROOT, "%010d 00000 n \n", it)) }
            append("trailer\n<< /Size ${objects.size + 1} /Root 1 0 R >>\nstartxref\n$xref\n%%EOF\n")
        }.toByteArray(Charsets.US_ASCII)
    }
}
