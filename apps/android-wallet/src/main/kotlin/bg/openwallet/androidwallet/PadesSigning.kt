package bg.openwallet.androidwallet

import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.cert.X509Certificate
import java.time.Clock
import java.time.Duration
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter

enum class TypedValidationResult { VALID, INVALID, INDETERMINATE, INVALID_REVOKED }
enum class SyntheticSigningState { EMPTY, KEY_STAGED, CERTIFICATE_ACCEPTED, SIGNED, FINALIZED, TERMINATED }

data class SyntheticSigningChallenge(
    val value: String,
    val issuedAt: Long,
    val expiresAt: Long,
) {
    init {
        requireChallenge256(value, "synthetic signing certificate challenge")
        require(expiresAt == issuedAt + 300) { "synthetic signing challenge must last exactly 300 seconds" }
    }
}

data class SigningStageSnapshot(
    val handle: OpaqueKeyHandle,
    val publicKeyDigest: String,
    val csrDigest: String,
    val challengeProofDigest: String,
)

data class SyntheticSigningReceipt(
    val profileId: String,
    val signedDocumentDigest: String,
    val validation: TypedValidationResult,
)

class SyntheticDeviceSigningClient(
    manifest: KeyLaneManifest,
    synthetic: SecureKeyAdapter,
    physical: PhysicalAndroidKeyBridge?,
    private val clock: Clock,
) {
    companion object {
        const val PROFILE_ID = "synthetic-device-signing-v1"
        const val WIRE_DOMAIN = "BGOW_DEVICE_CERTIFICATE_CHALLENGE_V1"
        const val CHALLENGE_TTL_SECONDS = 300L
        const val MAXIMUM_LEAF_VALIDITY_DAYS = 30
        const val PADES_PROFILE = "PAdES Baseline B-B"
        const val SIGNATURE_ALGORITHM = "ECDSA P-256/SHA-256"
        private const val PROOF_TYPE = "application/vnd.bg-open-wallet.device-certificate-challenge-proof.v1+jws"
        private const val CONTENTS_CAPACITY_BYTES = 8_192
        private const val SHA256_OID = "2.16.840.1.101.3.4.2.1"
        private const val ID_DATA_OID = "1.2.840.113549.1.7.1"
        private const val SIGNED_DATA_OID = "1.2.840.113549.1.7.2"
        private const val CONTENT_TYPE_ATTRIBUTE_OID = "1.2.840.113549.1.9.3"
        private const val MESSAGE_DIGEST_ATTRIBUTE_OID = "1.2.840.113549.1.9.4"
        private const val SIGNING_CERTIFICATE_V2_ATTRIBUTE_OID = "1.2.840.113549.1.9.16.2.47"
        private val PDF_DATE_FORMAT = DateTimeFormatter.ofPattern("'D:'yyyyMMddHHmmss'Z'").withZone(ZoneOffset.UTC)
    }

    private val adapter = KeyAdapterSelector.select(manifest, synthetic, physical)
    private var activeHandle: OpaqueKeyHandle? = null
    private var compactChallengeProof: ByteArray? = null
    private var certificateChain: SyntheticCertificateChain? = null
    private var signedDocumentDigest: String? = null
    var state = SyntheticSigningState.EMPTY
        private set

    fun stage(
        keyId: String,
        csrDer: ByteArray,
        requestId: String,
        runId: String,
        challenge: SyntheticSigningChallenge,
        trustedNow: Long,
    ): SigningStageSnapshot {
        require(state == SyntheticSigningState.EMPTY) { "synthetic signing key was already staged" }
        require(csrDer.isNotEmpty()) { "PKCS#10 CSR is empty" }
        requireId128(requestId, "synthetic signing request_id")
        requireId128(runId, "synthetic signing run_id")
        require(trustedNow in challenge.issuedAt until challenge.expiresAt) { "synthetic signing challenge is stale" }
        val handle = adapter.createSigningKey(keyId)
        try {
            val spkiDigest = Encoding.lowercaseHex(Encoding.sha256(adapter.publicKey(handle)))
            val csrDigest = Encoding.lowercaseHex(Encoding.sha256(csrDer))
            val header = CanonicalJson.encode(
                CanonicalJson.obj(
                    "alg" to JsonString("ES256"),
                    "kid" to JsonString(Encoding.base64Url(Encoding.sha256(adapter.publicKey(handle)))),
                    "typ" to JsonString(PROOF_TYPE),
                ),
            )
            val payload = CanonicalJson.encode(
                CanonicalJson.obj(
                    "certificate_challenge" to JsonString(challenge.value),
                    "csr_sha256" to JsonString(csrDigest),
                    "domain" to JsonString(WIRE_DOMAIN),
                    "profile_id" to JsonString(PROFILE_ID),
                    "request_id" to JsonString(requestId),
                    "run_id" to JsonString(runId),
                ),
            )
            val signingInput = (Encoding.base64Url(header) + "." + Encoding.base64Url(payload))
                .toByteArray(StandardCharsets.US_ASCII)
            val authorization = adapter.freshAuthorization(handle, "SIGN", 1)
            val signature = ecdsaDerToLowSP1363(adapter.sign(handle, authorization, signingInput))
            val compact = signingInput + byteArrayOf('.'.code.toByte()) +
                Encoding.base64Url(signature).toByteArray(StandardCharsets.US_ASCII)
            activeHandle = handle
            compactChallengeProof = compact
            state = SyntheticSigningState.KEY_STAGED
            return SigningStageSnapshot(
                handle,
                spkiDigest,
                csrDigest,
                Encoding.lowercaseHex(Encoding.sha256(compact)),
            )
        } catch (error: RuntimeException) {
            adapter.destroy(handle)
            state = SyntheticSigningState.TERMINATED
            throw error
        }
    }

    fun challengeProof(): ByteArray {
        require(state == SyntheticSigningState.KEY_STAGED) { "challenge proof is unavailable" }
        return requireNotNull(compactChallengeProof).copyOf()
    }

    fun acceptCertificate(chain: SyntheticCertificateChain) {
        require(state == SyntheticSigningState.KEY_STAGED) { "no staged key is awaiting a certificate" }
        val leaf = chain.leaf()
        val root = chain.root()
        validateSigningCertificate(leaf, root)
        require(leaf.publicKey.encoded.contentEquals(adapter.publicKey(requireNotNull(activeHandle)))) {
            "synthetic signing leaf SPKI mismatch"
        }
        certificateChain = SyntheticCertificateChain(chain.leafDer.copyOf(), chain.rootDer.copyOf())
        state = SyntheticSigningState.CERTIFICATE_ACCEPTED
    }

    fun signPdf(handle: OpaqueKeyHandle, freshAuthorization: KeyAuthorization, pdfBytes: ByteArray): ByteArray {
        require(state == SyntheticSigningState.CERTIFICATE_ACCEPTED) { "synthetic signing certificate is not accepted" }
        require(handle == activeHandle) { "synthetic signing handle mismatch" }
        require(pdfBytes.size >= 8 && pdfBytes.copyOfRange(0, 5).contentEquals("%PDF-".toByteArray(StandardCharsets.US_ASCII))) {
            "generated document is not a PDF"
        }
        val template = PdfSignatureTemplate.create(
            pdfBytes,
            CONTENTS_CAPACITY_BYTES,
            PDF_DATE_FORMAT.format(clock.instant()),
        )
        val byteRangeContent = template.byteRangeContent()
        val chain = requireNotNull(certificateChain)
        val leaf = chain.leaf()
        val signedAttributes = signedAttributes(Encoding.sha256(byteRangeContent), Encoding.sha256(chain.leafDer))
        val signature = adapter.sign(handle, freshAuthorization, signedAttributes)
        val cms = cmsSignedData(signedAttributes, signature, leaf, chain)
        require(cms.size <= CONTENTS_CAPACITY_BYTES) { "CMS SignedData exceeds reserved PDF Contents capacity" }
        return template.embed(cms).also {
            signedDocumentDigest = Encoding.lowercaseHex(Encoding.sha256(it))
            state = SyntheticSigningState.SIGNED
        }
    }

    fun finalize(validation: TypedValidationResult): SyntheticSigningReceipt {
        require(state == SyntheticSigningState.SIGNED) { "synthetic signed document is not ready for validation" }
        require(validation == TypedValidationResult.VALID) { "synthetic signing success requires VALID" }
        state = SyntheticSigningState.FINALIZED
        compactChallengeProof?.fill(0)
        compactChallengeProof = null
        return SyntheticSigningReceipt(PROFILE_ID, requireNotNull(signedDocumentDigest), validation)
    }

    fun publicKeySpki(): ByteArray = adapter.publicKey(requireNotNull(activeHandle)).copyOf()

    private fun validateSigningCertificate(leaf: X509Certificate, root: X509Certificate) {
        leaf.requireCurrentlyValid()
        root.requireCurrentlyValid()
        X509Certificates.requireP256(leaf.publicKey)
        X509Certificates.requireP256(root.publicKey)
        require(leaf.sigAlgOID == X509Certificates.ECDSA_SHA256_OID) { "synthetic signing leaf is not ECDSA/SHA-256" }
        require(leaf.subjectX500Principal.name == "CN=Synthetic Test Signer No Identity") {
            "synthetic signing leaf subject contains identity attributes"
        }
        val serial = leaf.serialNumber.toByteArray().let {
            if (it.size > 1 && it[0] == 0.toByte()) it.copyOfRange(1, it.size) else it
        }
        require(serial.size == 16) { "synthetic signing leaf serial is not 128-bit" }
        val usage = leaf.keyUsage ?: throw IllegalArgumentException("synthetic signing leaf KeyUsage is absent")
        require(usage.isNotEmpty() && usage[0] && usage.drop(1).none { it }) {
            "synthetic signing leaf KeyUsage is not digitalSignature-only"
        }
        require(leaf.getExtensionValue(X509Certificates.QC_STATEMENTS_OID) == null) {
            "synthetic signing leaf contains QCStatements"
        }
        val validity = Duration.between(leaf.notBefore.toInstant(), leaf.notAfter.toInstant())
        require(!validity.isNegative && validity <= Duration.ofDays(MAXIMUM_LEAF_VALIDITY_DAYS.toLong())) {
            "synthetic signing leaf exceeds 30 days"
        }
        require(root.basicConstraints >= 0 && root.subjectX500Principal.name == "CN=synthetic-signing-ca-v1") {
            "synthetic signing issuer is not synthetic-signing-ca-v1"
        }
        require(leaf.issuerX500Principal == root.subjectX500Principal) { "synthetic signing issuer mismatch" }
        runCatching { root.verify(root.publicKey) }
            .getOrElse { throw IllegalArgumentException("synthetic signing root is invalid", it) }
        runCatching { leaf.verify(root.publicKey) }
            .getOrElse { throw IllegalArgumentException("synthetic signing leaf does not chain to its issuer", it) }
    }

    private fun signedAttributes(documentDigest: ByteArray, certificateDigest: ByteArray): ByteArray {
        val contentType = DerEncoding.sequence(
            DerEncoding.oid(CONTENT_TYPE_ATTRIBUTE_OID),
            DerEncoding.set(DerEncoding.oid(ID_DATA_OID)),
        )
        val messageDigest = DerEncoding.sequence(
            DerEncoding.oid(MESSAGE_DIGEST_ATTRIBUTE_OID),
            DerEncoding.set(DerEncoding.octetString(documentDigest)),
        )
        val signingCertificateV2 = DerEncoding.sequence(
            DerEncoding.oid(SIGNING_CERTIFICATE_V2_ATTRIBUTE_OID),
            DerEncoding.set(DerEncoding.sequence(DerEncoding.sequence(DerEncoding.sequence(
                DerEncoding.octetString(certificateDigest),
            )))),
        )
        return DerEncoding.set(contentType, messageDigest, signingCertificateV2)
    }

    private fun cmsSignedData(
        signedAttributes: ByteArray,
        signature: ByteArray,
        leaf: X509Certificate,
        chain: SyntheticCertificateChain,
    ): ByteArray {
        val digestAlgorithm = DerEncoding.sequence(DerEncoding.oid(SHA256_OID))
        val signatureAlgorithm = DerEncoding.sequence(DerEncoding.oid(X509Certificates.ECDSA_SHA256_OID))
        val signedAttributesImplicit = signedAttributes.copyOf().also { it[0] = 0xa0.toByte() }
        val signerInfo = DerEncoding.sequence(
            DerEncoding.integer(BigInteger.ONE),
            DerEncoding.sequence(leaf.issuerX500Principal.encoded, DerEncoding.integer(leaf.serialNumber)),
            digestAlgorithm,
            signedAttributesImplicit,
            signatureAlgorithm,
            DerEncoding.octetString(signature),
        )
        val certificates = listOf(chain.leafDer, chain.rootDer).sortedWith { left, right ->
            compareUnsigned(left, right)
        }.fold(ByteArray(0), ByteArray::plus)
        val signedData = DerEncoding.sequence(
            DerEncoding.integer(BigInteger.ONE),
            DerEncoding.set(digestAlgorithm),
            DerEncoding.sequence(DerEncoding.oid(ID_DATA_OID)),
            DerEncoding.context(0, certificates),
            DerEncoding.set(signerInfo),
        )
        return DerEncoding.sequence(DerEncoding.oid(SIGNED_DATA_OID), DerEncoding.context(0, signedData))
    }

    private fun compareUnsigned(left: ByteArray, right: ByteArray): Int {
        for (index in 0 until minOf(left.size, right.size)) {
            val result = (left[index].toInt() and 0xff).compareTo(right[index].toInt() and 0xff)
            if (result != 0) return result
        }
        return left.size.compareTo(right.size)
    }

    private fun ecdsaDerToLowSP1363(der: ByteArray): ByteArray {
        require(der.size in 8..72 && der[0] == 0x30.toByte()) { "ES256 signature is not a DER sequence" }
        var offset = 1
        require((der[offset++].toInt() and 0xff) == der.size - 2) { "ES256 DER sequence length is invalid" }
        fun integer(): BigInteger {
            require(offset + 2 <= der.size && der[offset++] == 0x02.toByte()) { "ES256 DER integer is absent" }
            val length = der[offset++].toInt() and 0xff
            require(length in 1..33 && offset + length <= der.size) { "ES256 DER integer length is invalid" }
            return BigInteger(1, der.copyOfRange(offset, offset + length)).also { offset += length }
        }
        val r = integer()
        var s = integer()
        require(offset == der.size) { "ES256 DER signature has trailing bytes" }
        val order = BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)
        require(r.signum() > 0 && r < order && s.signum() > 0 && s < order) { "ES256 signature scalar is out of range" }
        if (s > order.shiftRight(1)) s = order.subtract(s)
        fun fixed(value: BigInteger): ByteArray {
            val encoded = value.toByteArray()
            val unsigned = if (encoded.size == 33 && encoded[0] == 0.toByte()) encoded.copyOfRange(1, encoded.size) else encoded
            require(unsigned.size <= 32) { "ES256 signature scalar exceeds P-256" }
            return ByteArray(32 - unsigned.size) + unsigned
        }
        return fixed(r) + fixed(s)
    }
}

private class PdfSignatureTemplate private constructor(
    private val bytes: ByteArray,
    private val contentsStart: Int,
    private val contentsEnd: Int,
) {
    fun byteRangeContent(): ByteArray = bytes.copyOfRange(0, contentsStart) + bytes.copyOfRange(contentsEnd, bytes.size)

    fun embed(cms: ByteArray): ByteArray {
        val hex = Encoding.lowercaseHex(cms).toByteArray(StandardCharsets.US_ASCII)
        require(hex.size <= contentsEnd - contentsStart)
        return bytes.copyOf().also { result -> hex.copyInto(result, contentsStart) }
    }

    companion object {
        fun create(original: ByteArray, capacity: Int, claimedSigningTime: String): PdfSignatureTemplate {
            require(Regex("D:\\d{14}Z").matches(claimedSigningTime)) { "PDF claimed signing time is not canonical UTC" }
            val text = original.toString(StandardCharsets.ISO_8859_1)
            val previousXref = Regex("startxref\\s+(\\d+)\\s+%%EOF").findAll(text).lastOrNull()
                ?.groupValues?.get(1)?.toIntOrNull()
                ?: throw IllegalArgumentException("generated PDF has no previous xref")
            val nextObject = (Regex("(?m)^(\\d+)\\s+0\\s+obj\\s*$").findAll(text)
                .map { it.groupValues[1].toInt() }.maxOrNull() ?: 0) + 1
            val prefix = original + if (original.lastOrNull() == '\n'.code.toByte()) ByteArray(0) else byteArrayOf('\n'.code.toByte())
            val beforeContents = (
                "$nextObject 0 obj\n<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /ETSI.CAdES.detached " +
                    "/M ($claimedSigningTime) " +
                    "/ByteRange [0000000000 0000000000 0000000000 0000000000] /Contents <"
                ).toByteArray(StandardCharsets.US_ASCII)
            val placeholder = ByteArray(capacity * 2) { '0'.code.toByte() }
            val afterContents = ">\n>>\nendobj\n".toByteArray(StandardCharsets.US_ASCII)
            val objectOffset = prefix.size
            val xrefOffset = prefix.size + beforeContents.size + placeholder.size + afterContents.size
            val xref = buildString {
                append("xref\n$nextObject 1\n")
                append(objectOffset.toString().padStart(10, '0'))
                append(" 00000 n \ntrailer\n<< /Size ${nextObject + 1} /Prev $previousXref >>\n")
                append("startxref\n$xrefOffset\n%%EOF\n")
            }.toByteArray(StandardCharsets.US_ASCII)
            val template = prefix + beforeContents + placeholder + afterContents + xref
            val contentsStart = prefix.size + beforeContents.size
            val contentsEnd = contentsStart + placeholder.size
            val range = listOf(0, contentsStart, contentsEnd, template.size - contentsEnd)
                .joinToString(" ") { it.toString().padStart(10, '0') }
            require(range.length == "0000000000 0000000000 0000000000 0000000000".length) {
                "PDF ByteRange exceeds fixed-width representation"
            }
            val marker = "/ByteRange [0000000000 0000000000 0000000000 0000000000]"
                .toByteArray(StandardCharsets.US_ASCII)
            val markerOffset = indexOf(template, marker)
            require(markerOffset >= 0)
            range.toByteArray(StandardCharsets.US_ASCII).copyInto(template, markerOffset + "/ByteRange [".length)
            return PdfSignatureTemplate(template, contentsStart, contentsEnd)
        }

        private fun indexOf(haystack: ByteArray, needle: ByteArray): Int {
            for (offset in 0..haystack.size - needle.size) {
                if (needle.indices.all { haystack[offset + it] == needle[it] }) return offset
            }
            return -1
        }
    }
}
