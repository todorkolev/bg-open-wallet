package bg.openwallet.integration.devicesigning

import java.nio.charset.StandardCharsets
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter

internal data class SigningIntent(
    val documentId: String,
    val documentType: String,
    val source: String,
    val summary: String,
)

internal data class WysiwysPermit(
    val canonicalRender: String,
    val renderedDigest: String,
    val unsignedPdfDigest: String,
    val signedContentDigest: String,
)

internal data class PreparedDocument(
    val intent: SigningIntent,
    val pdf: ByteArray,
    val permit: WysiwysPermit,
)

internal object CanonicalWysiwys {
    private val pdfDate = DateTimeFormatter.ofPattern("'D:'yyyyMMddHHmmss'Z'").withZone(ZoneOffset.UTC)

    fun prepare(intent: SigningIntent, signingTime: Instant): PreparedDocument {
        listOf(intent.documentId, intent.documentType, intent.source, intent.summary).forEach {
            require(it.isNotBlank()) { "WYSIWYS_FIELD_REJECTED" }
        }
        val content = jcsObject(
            "document_id" to jcsString(intent.documentId),
            "document_type" to jcsString(intent.documentType),
            "profile_id" to jcsString(DeviceSigningCanon.SIGNING_PROFILE_ID),
            "source" to jcsString(intent.source),
            "summary" to jcsString(intent.summary),
            "synthetic_label" to jcsString(DeviceSigningCanon.SYNTHETIC_LABEL),
        )
        val pdf = generatedPdf(content)
        val signedContentDigest = sha256Hex(predictedByteRangeContent(pdf, pdfDate.format(signingTime)))
        val render = jcsObject(
            "document_id" to jcsString(intent.documentId),
            "document_sha256" to jcsString(sha256Hex(pdf)),
            "document_type" to jcsString(intent.documentType),
            "legal_warning" to jcsString(DeviceSigningCanon.NO_LEGAL_EFFECT),
            "signature_format" to jcsString("PAdES Baseline B-B; ECDSA P-256/SHA-256"),
            "signed_content_sha256" to jcsString(signedContentDigest),
            "source" to jcsString(intent.source),
            "summary" to jcsString(intent.summary),
            "synthetic_label" to jcsString(DeviceSigningCanon.SYNTHETIC_LABEL),
        ).toString(StandardCharsets.UTF_8)
        return PreparedDocument(intent, pdf, WysiwysPermit(render, sha256Hex(render.toByteArray()), sha256Hex(pdf), signedContentDigest))
    }

    fun authorize(
        prepared: PreparedDocument,
        displayedCanonicalRender: String,
        suppliedPermit: WysiwysPermit,
        signingTime: Instant,
    ) {
        require(!displayedCanonicalRender.contains("overlay", ignoreCase = true)) { "DISPLAY_OVERLAY_REJECTED" }
        require(displayedCanonicalRender.toByteArray().size >= prepared.permit.canonicalRender.toByteArray().size) {
            "DISPLAY_TRUNCATION_REJECTED"
        }
        require(displayedCanonicalRender == prepared.permit.canonicalRender) { "COMPROMISED_DISPLAY_REJECTED" }
        require(suppliedPermit.unsignedPdfDigest == sha256Hex(prepared.pdf)) { "DOCUMENT_SUBSTITUTION_REJECTED" }
        require(suppliedPermit.renderedDigest == sha256Hex(displayedCanonicalRender.toByteArray())) {
            "RENDERED_DIGEST_REJECTED"
        }
        val toBeSigned = sha256Hex(predictedByteRangeContent(prepared.pdf, pdfDate.format(signingTime)))
        require(suppliedPermit.signedContentDigest == toBeSigned) { "RENDERED_VS_SIGNED_DIGEST_MISMATCH" }
    }

    fun verifySignedBinding(signedPdf: ByteArray, permit: WysiwysPermit) {
        require(sha256Hex(extractByteRangeContent(signedPdf)) == permit.signedContentDigest) {
            "SIGNATURE_OVER_UNRENDERED_DATA_REJECTED"
        }
    }

    private fun generatedPdf(content: ByteArray): ByteArray {
        val header = "%PDF-1.7\n%SYNTHETIC TEST\n"
        val object1 = "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
        val object2 = "2 0 obj\n<< /Type /Pages /Count 0 /Kids [] >>\nendobj\n"
        val stream = content.toString(StandardCharsets.UTF_8)
        val object3 = "3 0 obj\n<< /Length ${content.size} >>\nstream\n$stream\nendstream\nendobj\n"
        val offset1 = header.toByteArray(StandardCharsets.US_ASCII).size
        val offset2 = (header + object1).toByteArray(StandardCharsets.US_ASCII).size
        val offset3 = (header + object1 + object2).toByteArray(StandardCharsets.UTF_8).size
        val xrefOffset = (header + object1 + object2 + object3).toByteArray(StandardCharsets.UTF_8).size
        return buildString {
            append(header).append(object1).append(object2).append(object3)
            append("xref\n0 4\n0000000000 65535 f \n")
            append(offset1.toString().padStart(10, '0')).append(" 00000 n \n")
            append(offset2.toString().padStart(10, '0')).append(" 00000 n \n")
            append(offset3.toString().padStart(10, '0')).append(" 00000 n \n")
            append("trailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n$xrefOffset\n%%EOF\n")
        }.toByteArray(StandardCharsets.UTF_8)
    }

    private fun predictedByteRangeContent(original: ByteArray, claimedSigningTime: String): ByteArray {
        val text = original.toString(StandardCharsets.ISO_8859_1)
        val trailerMatch = Regex(
            "trailer\\s*<<[^>]*?/Root\\s+([1-9][0-9]*)\\s+0\\s+R[^>]*>>\\s*startxref\\s+(\\d+)\\s+%%EOF\\s*\\z",
            setOf(RegexOption.DOT_MATCHES_ALL),
        ).find(text) ?: throw IllegalArgumentException("SIGNATURE_BYTE_RANGE_REJECTED")
        val root = trailerMatch.groupValues[1].toInt()
        val previousXref = trailerMatch.groupValues[2].toInt()
        val objects = linkedMapOf<Int, String>()
        Regex("^([1-9][0-9]*)\\s+0\\s+obj\\r?\\n(.*?)\\r?\\nendobj$", setOf(RegexOption.MULTILINE, RegexOption.DOT_MATCHES_ALL))
            .findAll(text)
            .forEach { objects[it.groupValues[1].toInt()] = it.groupValues[2] }
        val catalog = objects.getValue(root)
        val highest = objects.keys.max()
        val form = highest + 1
        val widget = form + 1
        val signatureId = widget + 1
        val page = objects.keys.sorted().firstOrNull { id ->
            val body = objects[id].orEmpty()
            body.contains("/Type /Page ") && body.endsWith(">>") && !body.contains("/Annots")
        }
        val output = java.io.ByteArrayOutputStream(original.size + 16_384 + 1024)
        output.write(original)
        if (original.last() != '\n'.code.toByte()) output.write('\n'.code)
        val prefixSize = output.size()
        val offsets = linkedMapOf<Int, Int>()
        fun appendObject(id: Int, body: String) {
            offsets[id] = output.size()
            output.write("$id 0 obj\n$body\nendobj\n".toByteArray(StandardCharsets.ISO_8859_1))
        }
        appendObject(root, catalog.dropLast(2) + "/AcroForm $form 0 R >>")
        if (page != null) {
            appendObject(page, objects.getValue(page).dropLast(2) + "/Annots [$widget 0 R] >>")
        }
        appendObject(form, "<< /Fields [$widget 0 R] /SigFlags 3 >>")
        val pageReference = page?.let { " /P $it 0 R" }.orEmpty()
        appendObject(
            widget,
            "<< /Type /Annot /Subtype /Widget /FT /Sig /T (WalletSignature) /F 4 /Rect [0 0 0 0] /V $signatureId 0 R$pageReference >>",
        )
        offsets[signatureId] = output.size()
        val before = ("$signatureId 0 obj\n<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /ETSI.CAdES.detached " +
            "/M ($claimedSigningTime) /ByteRange [0000000000 0000000000 0000000000 0000000000] /Contents <")
            .toByteArray(StandardCharsets.US_ASCII)
        output.write(before)
        val hexStart = output.size()
        output.write(ByteArray(16_384) { '0'.code.toByte() })
        val hexEnd = output.size()
        output.write(">\n>>\nendobj\n".toByteArray(StandardCharsets.US_ASCII))
        val xrefOffset = output.size()
        val xref = buildString {
            append("xref\n")
            offsets.entries.sortedBy { it.key }.forEach { (id, offset) ->
                append("$id 1\n")
                append(offset.toString().padStart(10, '0')).append(" 00000 n \n")
            }
            append("trailer\n<< /Size ${signatureId + 1} /Root $root 0 R /Prev $previousXref >>\nstartxref\n$xrefOffset\n%%EOF\n")
        }.toByteArray(StandardCharsets.US_ASCII)
        output.write(xref)
        val template = output.toByteArray()
        val tokenStart = hexStart - 1
        val tokenEnd = hexEnd + 1
        val range = listOf(0, tokenStart, tokenEnd, template.size - tokenEnd)
            .joinToString(" ") { it.toString().padStart(10, '0') }
        val marker = "/ByteRange [0000000000 0000000000 0000000000 0000000000]".toByteArray(StandardCharsets.US_ASCII)
        val markerOffset = template.indexOf(marker, prefixSize)
        range.toByteArray(StandardCharsets.US_ASCII).copyInto(template, markerOffset + "/ByteRange [".length)
        return template.copyOfRange(0, tokenStart) + template.copyOfRange(tokenEnd, template.size)
    }

    private fun extractByteRangeContent(pdf: ByteArray): ByteArray {
        val text = pdf.toString(StandardCharsets.ISO_8859_1)
        val values = Regex("/ByteRange \\[(\\d+) (\\d+) (\\d+) (\\d+)]").find(text)
            ?.groupValues?.drop(1)?.map(String::toInt)
            ?: throw IllegalArgumentException("SIGNATURE_BYTE_RANGE_REJECTED")
        require(values[0] == 0 && values[2] + values[3] == pdf.size) { "SIGNATURE_BYTE_RANGE_REJECTED" }
        return pdf.copyOfRange(0, values[1]) + pdf.copyOfRange(values[2], pdf.size)
    }

    private fun ByteArray.indexOf(needle: ByteArray, startIndex: Int = 0): Int {
        for (offset in startIndex..size - needle.size) if (needle.indices.all { this[offset + it] == needle[it] }) return offset
        return -1
    }
}
