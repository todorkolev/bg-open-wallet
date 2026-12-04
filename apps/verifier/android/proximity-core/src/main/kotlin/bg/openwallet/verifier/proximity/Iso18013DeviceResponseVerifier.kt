package bg.openwallet.verifier.proximity

import bg.openwallet.androidwallet.CborEncoding
import bg.openwallet.androidwallet.DisclosureMinimizer
import bg.openwallet.androidwallet.EcdsaP1363
import bg.openwallet.androidwallet.X509Certificates
import java.math.BigInteger
import java.net.URI
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.time.Instant
import java.time.format.DateTimeParseException
import java.util.Date
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Result of a full cryptographic ISO/IEC 18013-5 `DeviceResponse` verification.
 */
data class VerifiedAgeDeviceResponse(
    val docType: String,
    val ageOver18: Boolean,
)

/**
 * The proximity age-check profiles a reader may request. Both disclose only `age_over_18` from the
 * namespace equal to the docType.
 */
enum class AgeCheckProfile(val docType: String) {
    AGE_VERIFICATION(DisclosureMinimizer.AGE_DOCUMENT_TYPE),
    PID(DisclosureMinimizer.PID_DOCUMENT_TYPE),
}

/** No IACA trust anchors are configured; the verifier refuses rather than trusting synthetic roots. */
class IacaTrustUnconfigured : IllegalStateException("No IACA trust list is configured")

/**
 * Cryptographic ISO/IEC 18013-5 §8.3.2.1.2.2 `DeviceResponse` verifier.
 *
 * Enforces:
 * - `version == "1.0"`, `status == 0`, non-empty `documents`
 * - `IssuerAuth` `COSE_Sign1` (ES256) signature and Document Signer (`x5chain`) certificate chain
 *   validation against trusted IACA roots at [verificationTime]
 * - MSO `version == "1.0"`, `digestAlgorithm == "SHA-256"`, `docType` match, and
 *   `validityInfo` (`validFrom <= verificationTime < validUntil`)
 * - Every presented `IssuerSignedItem` Tag 24 CBOR SHA-256 digest matches `MSO.valueDigests`
 * - `DeviceAuth` (`deviceSignature` COSE_Sign1 or `deviceMac` COSE_Mac0) cryptographically bound
 *   to the active session's [sessionTranscript] and the MSO-certified `deviceKey`
 * - Strict extraction of the verified boolean `age_over_18` claim from a digest-verified
 *   `IssuerSignedItem`
 */
object Iso18013DeviceResponseVerifier {
    private val SUPPORTED_CA_CRITICAL_EXTENSIONS = setOf(
        "2.5.29.19", // BasicConstraints
        "2.5.29.15", // KeyUsage
        "2.5.29.14", // SubjectKeyIdentifier
        "2.5.29.35", // AuthorityKeyIdentifier
    )
    private val SUPPORTED_LEAF_CRITICAL_EXTENSIONS = setOf(
        "2.5.29.19", // BasicConstraints
        "2.5.29.15", // KeyUsage
        "2.5.29.37", // ExtendedKeyUsage
        "2.5.29.14", // SubjectKeyIdentifier
        "2.5.29.35", // AuthorityKeyIdentifier
        "2.5.29.17", // SubjectAlternativeName
    )
    private const val MAX_DEVICE_RESPONSE_BYTES = 256 * 1024
    private const val MAX_CBOR_DEPTH = 16
    private const val MAX_MSO_VALIDITY_SECONDS = 30L * 86_400L
    private const val COSE_ALG_ES256 = -7
    private const val COSE_ALG_HMAC_256_256 = 5
    private const val COSE_HEADER_ALG = 1
    private const val COSE_HEADER_X5CHAIN = 33
    private val EMAC_KEY_INFO = "EMacKey\u0001".toByteArray(Charsets.US_ASCII)

    private const val DS_EKU_OID = "1.0.18013.5.1.2"
    private const val IACA_TRUST_LIST_RESOURCE = "iaca-trust-list.base64"

    /**
     * IACA roots from the configured trust list resource (`iaca-trust-list.base64`, one Base64 DER
     * certificate per line). Debug builds additionally admit the synthetic fixture IACA, whose
     * resource exists only in the debug source set and is never packaged into release builds.
     * An empty result means "unconfigured" and every response is refused.
     */
    fun configuredIacaRoots(): List<X509Certificate> {
        val configured = Iso18013DeviceResponseVerifier::class.java.getResourceAsStream(IACA_TRUST_LIST_RESOURCE)
            ?.use { it.readBytes().toString(Charsets.US_ASCII) }
            .orEmpty()
            .lineSequence()
            .map { line -> line.filterNot(Char::isWhitespace) }
            .filter { it.isNotEmpty() && !it.startsWith("#") }
            .map { X509Certificates.parse(java.util.Base64.getDecoder().decode(it)) }
            .toList()
        return configured
    }

    /**
     * Verifies the exact proximity age-check profile: one document of the requested docType
     * ([expectedDocType]: `eu.europa.ec.av.1` or `eu.europa.ec.eudi.pid.1`) whose issuer-signed
     * namespace equal to that docType contains only `age_over_18`. DeviceMAC is refused unless
     * [allowDeviceMac] is explicitly `true`. The Document Signer EKU `1.0.18013.5.1.2` is enforced
     * whenever the certificate carries an EKU, and is mandatory when [requireDsEku] is `true`.
     *
     * Credential status is mandatory ([requireStatusCheck] defaults to `true`): without a
     * [statusChecker], or when the MSO carries no `status` reference, the response is refused with
     * [CredentialStatusUnknown]. The only opt-outs are `requireStatusCheck = false` for synthetic
     * unit fixtures, and [statusExemptIacaRoots] for credentials whose Document Signer chains to the
     * debug-only synthetic fixture IACA. A supplied checker is always consulted.
     */
    fun verifyAgeResponse(
        deviceResponseCbor: ByteArray,
        sessionTranscript: ByteArray,
        trustedIacaRoots: List<X509Certificate>,
        verificationTime: Instant = Instant.now(),
        eReaderPrivateKey: PrivateKey? = null,
        allowDeviceMac: Boolean = false,
        requireDsEku: Boolean = true,
        statusChecker: CredentialStatusChecker? = null,
        requireStatusCheck: Boolean = true,
        statusExemptIacaRoots: List<X509Certificate> = emptyList(),
        expectedDocType: String = DisclosureMinimizer.AGE_DOCUMENT_TYPE,
        ekuExemptIacaRoots: List<X509Certificate> = emptyList(),
        documentTrust: PoaVerifierTrust? = null,
        requireDocumentTrust: Boolean = false,
    ): VerifiedAgeDeviceResponse {
        require(expectedDocType == DisclosureMinimizer.AGE_DOCUMENT_TYPE) { "Unsupported age-check docType" }
        if (trustedIacaRoots.isEmpty()) throw IacaTrustUnconfigured()
        require(deviceResponseCbor.isNotEmpty() && deviceResponseCbor.size <= MAX_DEVICE_RESPONSE_BYTES) {
            "DeviceResponse size out of bounds"
        }
        require(sessionTranscript.isNotEmpty()) { "SessionTranscript is required for DeviceAuth verification" }

        val top = StrictCborReader(deviceResponseCbor).readStringMap()
        val version = StrictCborReader(requireNotNull(top["version"]) { "DeviceResponse missing version" }).onlyText()
        require(version == "1.0") { "Unsupported DeviceResponse version: $version" }

        val status = StrictCborReader(requireNotNull(top["status"]) { "DeviceResponse missing status" }).onlyInt()
        require(status == 0) { "DeviceResponse status is non-zero: $status" }

        val documentsBytes = requireNotNull(top["documents"]) { "DeviceResponse missing documents" }
        val documents = StrictCborReader(documentsBytes).readEncodedArray()
        require(documents.size == 1) { "DeviceResponse must contain exactly one document" }
        return verifyDocument(
            docBytes = documents.single(),
            sessionTranscript = sessionTranscript,
            trustedIacaRoots = trustedIacaRoots,
            now = verificationTime,
            eReaderPrivateKey = eReaderPrivateKey,
            allowDeviceMac = allowDeviceMac,
            requireDsEku = requireDsEku,
            ekuExemptIacaRoots = ekuExemptIacaRoots,
            documentTrust = documentTrust,
            requireDocumentTrust = requireDocumentTrust,
            statusChecker = statusChecker,
            requireStatusCheck = requireStatusCheck,
            statusExemptIacaRoots = statusExemptIacaRoots,
            expectedDocType = expectedDocType,
        ) ?: throw IllegalArgumentException("The document did not contain a boolean age_over_18 claim")
    }

    private fun verifyDocument(
        docBytes: ByteArray,
        sessionTranscript: ByteArray,
        trustedIacaRoots: List<X509Certificate>,
        now: Instant,
        eReaderPrivateKey: PrivateKey?,
        allowDeviceMac: Boolean,
        requireDsEku: Boolean,
        ekuExemptIacaRoots: List<X509Certificate>,
        documentTrust: PoaVerifierTrust?,
        requireDocumentTrust: Boolean,
        statusChecker: CredentialStatusChecker?,
        requireStatusCheck: Boolean,
        statusExemptIacaRoots: List<X509Certificate>,
        expectedDocType: String,
    ): VerifiedAgeDeviceResponse? {
        val doc = StrictCborReader(docBytes).readStringMap()
        val docType = StrictCborReader(requireNotNull(doc["docType"]) { "Document missing docType" }).onlyText()
        require(docType == expectedDocType) { "Unexpected document type" }

        val issuerSignedBytes = requireNotNull(doc["issuerSigned"]) { "Document missing issuerSigned" }
        val deviceSignedBytes = requireNotNull(doc["deviceSigned"]) { "Document missing deviceSigned" }

        val issuerSigned = StrictCborReader(issuerSignedBytes).readStringMap()
        val issuerAuthBytes = requireNotNull(issuerSigned["issuerAuth"]) { "IssuerSigned missing issuerAuth" }
        val (msoBytes, matchedRoot, signer) = verifyIssuerAuthAndExtractMso(issuerAuthBytes, trustedIacaRoots, now, requireDsEku, ekuExemptIacaRoots)
        val parsedMso = parseAndValidateMso(
            taggedOrRawMso = msoBytes,
            expectedDocType = docType,
            now = now,
            signer = signer,
            matchedRoot = matchedRoot,
        )
        val fixtureRoot = statusExemptIacaRoots.any { it.encoded.contentEquals(matchedRoot.encoded) }
        if (!fixtureRoot && (requireDocumentTrust || documentTrust != null)) {
            val trust = documentTrust ?: throw CredentialStatusUnknown("Document signer trust is unavailable")
            val status = parsedMso.status ?: throw CredentialStatusUnknown("MSO carries no status reference")
            val uri = URI.create(status.uri)
            require(uri.scheme == "https" && uri.path.matches(Regex("/poa/v1/${trust.runId}/list-[1-9][0-9]*")))
            val matchedSigner = trust.requireDocumentSignerRecord(signer, matchedRoot, parsedMso.signedAt, now)
            require(parsedMso.validFrom == matchedSigner.signingNotBefore) {
                "MSO validFrom does not match authenticated document signer activation timestamp"
            }
            val expectedValidUntil = listOfNotNull(
                parsedMso.validFrom.plusSeconds(MAX_MSO_VALIDITY_SECONDS),
                signer.notAfter.toInstant(),
                matchedRoot.notAfter.toInstant(),
                trust.plannedTeardown,
            ).min()
            require(parsedMso.validUntil == expectedValidUntil) {
                "MSO validUntil does not match deterministic validity cap"
            }
        }
        val statusExempt = !requireStatusCheck || fixtureRoot
        if (!statusExempt || (statusChecker != null && parsedMso.status != null)) {
            val checker = statusChecker ?: throw CredentialStatusUnknown("No credential status checker is configured")
            val reference = parsedMso.status ?: throw CredentialStatusUnknown("MSO carries no status reference")
            when (checker.status(reference, now, matchedRoot)) {
                CredentialStatus.VALID -> Unit
                CredentialStatus.REVOKED, CredentialStatus.SUSPENDED -> throw CredentialRevoked()
                CredentialStatus.UNKNOWN -> throw CredentialStatusUnknown("credential status could not be established")
            }
        }

        val nameSpacesBytes = requireNotNull(issuerSigned["nameSpaces"]) { "IssuerSigned missing nameSpaces" }
        val verifiedAgeOver18 = verifyIssuerSignedItemsAndExtractAge(nameSpacesBytes, parsedMso.valueDigests, docType)

        verifyDeviceSigned(
            deviceSignedBytes = deviceSignedBytes,
            sessionTranscript = sessionTranscript,
            docType = docType,
            certifiedDeviceKey = parsedMso.devicePublicKey,
            eReaderPrivateKey = eReaderPrivateKey,
            allowDeviceMac = allowDeviceMac,
        )

        return verifiedAgeOver18?.let { VerifiedAgeDeviceResponse(docType = docType, ageOver18 = it) }
    }

    private fun verifyIssuerAuthAndExtractMso(
        issuerAuthBytes: ByteArray,
        trustedIacaRoots: List<X509Certificate>,
        now: Instant,
        requireDsEku: Boolean,
        ekuExemptIacaRoots: List<X509Certificate>,
    ): Triple<ByteArray, X509Certificate, X509Certificate> {
        val reader = StrictCborReader(issuerAuthBytes)
        reader.skipOptionalTag(18)
        require(reader.readHead(4) == 4) { "IssuerAuth COSE_Sign1 must be a 4-element array" }
        val protectedHeader = reader.readBytes()
        val unprotectedHeader = reader.readEncoded()
        val payload = reader.readBytes()
        val signature = reader.readBytes()
        reader.requireEnd()

        val protectedMap = StrictCborReader(protectedHeader).readIntMap()
        val unprotectedMap = StrictCborReader(unprotectedHeader).readIntMap()
        validateCoseHeaderBuckets(protectedMap, unprotectedMap, setOf(COSE_HEADER_ALG, COSE_HEADER_X5CHAIN))
        val alg = StrictCborReader(requireNotNull(protectedMap[COSE_HEADER_ALG]) { "IssuerAuth missing alg" }).onlyInt()
        require(alg == COSE_ALG_ES256) { "Unsupported IssuerAuth algorithm: $alg" }

        val x5chainRaw = requireNotNull(protectedMap[COSE_HEADER_X5CHAIN] ?: unprotectedMap[COSE_HEADER_X5CHAIN]) { "IssuerAuth missing x5chain" }
        val certChain = parseX5Chain(x5chainRaw)
        require(certChain.size == 1) { "IssuerAuth x5chain must contain one document signer" }

        val (signerCert, matchedRoot) = validateSignerChain(certChain, trustedIacaRoots, now)
        val dsEku = signerCert.extendedKeyUsage
        val ekuExempt = ekuExemptIacaRoots.any { it.encoded.contentEquals(matchedRoot.encoded) }
        if (dsEku != null || (requireDsEku && !ekuExempt)) {
            require(dsEku?.contains(DS_EKU_OID) == true) { "Document Signer certificate lacks the mdoc DS EKU" }
        }

        val sigStructure = CborEncoding.array(
            CborEncoding.text("Signature1"),
            CborEncoding.bytes(protectedHeader),
            CborEncoding.bytes(ByteArray(0)),
            CborEncoding.bytes(payload),
        )
        require(EcdsaP1363.verify(signerCert.publicKey, sigStructure, signature)) {
            "IssuerAuth COSE_Sign1 signature verification failed"
        }
        return Triple(payload, matchedRoot, signerCert)
    }

    private fun validateCoseHeaderBuckets(
        protectedMap: Map<Int, ByteArray>,
        unprotectedMap: Map<Int, ByteArray>,
        supportedLabels: Set<Int>,
    ) {
        require(protectedMap.keys.intersect(unprotectedMap.keys).isEmpty()) {
            "COSE header parameter appears in both protected and unprotected buckets"
        }
        require(2 !in unprotectedMap) { "COSE crit header is forbidden in unprotected bucket" }
        protectedMap[2]?.let { critRaw ->
            val items = StrictCborReader(critRaw).readEncodedArray()
            require(items.isNotEmpty()) { "COSE crit header must not be empty" }
            val seen = HashSet<Int>()
            for (item in items) {
                val label = StrictCborReader(item).onlyInt()
                require(seen.add(label)) { "Duplicate label in COSE crit header" }
                require(label in supportedLabels && label in protectedMap) {
                    "Unsupported or absent critical COSE header parameter: $label"
                }
            }
        }
    }

    private fun parseX5Chain(encoded: ByteArray): List<X509Certificate> {
        val reader = StrictCborReader(encoded)
        return when (reader.peekMajor()) {
            2 -> {
                val der = reader.readBytes()
                reader.requireEnd()
                val cert = X509Certificates.parse(der)
                require(cert.encoded.contentEquals(der)) { "Non-canonical DS certificate encoding" }
                listOf(cert)
            }
            4 -> {
                val count = reader.readHead(4)
                require(count in 2..8) { "x5chain length out of bounds: $count" }
                val certs = buildList {
                    repeat(count) {
                        val der = reader.readBytes()
                        val cert = X509Certificates.parse(der)
                        require(cert.encoded.contentEquals(der)) { "Non-canonical certificate encoding in x5chain" }
                        add(cert)
                    }
                }
                reader.requireEnd()
                certs
            }
            else -> throw IllegalArgumentException("IssuerAuth x5chain must be bstr or array of bstr")
        }
    }

    /**
     * Validates an end-entity signer chain (Document Signer or Status List signer) against
     * [trustedRoots] at [now]; returns the leaf and the matched trust anchor.
     */
    internal fun validateSignerChain(
        chain: List<X509Certificate>,
        trustedRoots: List<X509Certificate>,
        now: Instant,
    ): Pair<X509Certificate, X509Certificate> {
        require(chain.isNotEmpty()) { "Signer certificate chain is empty" }
        val at = Date.from(now)
        val leaf = chain.first()
        leaf.checkValidity(at)
        require(
            !leaf.hasUnsupportedCriticalExtension() &&
                leaf.criticalExtensionOIDs.orEmpty().all { it in SUPPORTED_LEAF_CRITICAL_EXTENSIONS },
        ) { "DS certificate has unsupported critical extension" }
        require(leaf.basicConstraints < 0) { "DS certificate must not be a CA certificate" }
        require(leaf.keyUsage?.getOrNull(0) == true) { "DS certificate missing digitalSignature key usage" }
        X509Certificates.requireP256(leaf.publicKey)

        for (i in 0 until chain.lastIndex) {
            val subject = chain[i]
            val issuer = chain[i + 1]
            issuer.checkValidity(at)
            require(
                !issuer.hasUnsupportedCriticalExtension() &&
                    issuer.criticalExtensionOIDs.orEmpty().all { it in SUPPORTED_CA_CRITICAL_EXTENSIONS },
            ) { "Intermediate CA has unsupported critical extension" }
            require(issuer.basicConstraints >= i && issuer.keyUsage?.getOrNull(5) == true) {
                "Intermediate certificate is not a valid CA"
            }
            require(subject.issuerX500Principal == issuer.subjectX500Principal) {
                "Certificate chain issuer/subject mismatch"
            }
            subject.verify(issuer.publicKey)
        }

        val top = chain.last()
        val matchedRoot = trustedRoots.firstOrNull { root ->
            runCatching {
                root.checkValidity(at)
                require(root.basicConstraints >= 0 && root.keyUsage?.getOrNull(5) == true)
                require(root.subjectX500Principal == root.issuerX500Principal)
                root.verify(root.publicKey)
                if (top.encoded.contentEquals(root.encoded)) {
                    // Self-signed root included at end of x5chain (must be intermediate+leaf)
                    require(chain.size >= 2)
                } else {
                    require(root.basicConstraints >= chain.size - 1)
                    require(top.issuerX500Principal == root.subjectX500Principal)
                    top.verify(root.publicKey)
                }
                true
            }.getOrDefault(false)
        }
        requireNotNull(matchedRoot) { "Document Signer certificate does not chain to any trusted IACA root" }
        return leaf to matchedRoot
    }

    private data class ParsedMso(
        val valueDigests: Map<String, Map<Int, ByteArray>>,
        val devicePublicKey: PublicKey,
        val status: MsoStatusReference?,
        val signedAt: Instant,
        val validFrom: Instant,
        val validUntil: Instant,
    )

    private fun parseAndValidateMso(
        taggedOrRawMso: ByteArray,
        expectedDocType: String,
        now: Instant,
        signer: X509Certificate,
        matchedRoot: X509Certificate,
    ): ParsedMso {
        val outer = StrictCborReader(taggedOrRawMso)
        val msoBytes = outer.expectTag24Bytes().also { outer.requireEnd() }
        val mso = StrictCborReader(msoBytes).readStringMap()

        val version = StrictCborReader(requireNotNull(mso["version"]) { "MSO missing version" }).onlyText()
        require(version == "1.0") { "Unsupported MSO version: $version" }

        val digestAlg = StrictCborReader(requireNotNull(mso["digestAlgorithm"]) { "MSO missing digestAlgorithm" }).onlyText()
        require(digestAlg == "SHA-256") { "Unsupported MSO digestAlgorithm: $digestAlg" }

        val docType = StrictCborReader(requireNotNull(mso["docType"]) { "MSO missing docType" }).onlyText()
        require(docType == expectedDocType) { "MSO docType mismatch" }

        val validity = StrictCborReader(requireNotNull(mso["validityInfo"]) { "MSO missing validityInfo" }).readStringMap()
        require("expectedUpdate" !in validity) { "MSO expectedUpdate is forbidden" }
        val signed = StrictCborReader(requireNotNull(validity["signed"]) { "MSO missing signed" }).onlyDateTime()
        val validFrom = StrictCborReader(requireNotNull(validity["validFrom"]) { "MSO missing validFrom" }).onlyDateTime()
        val validUntil = StrictCborReader(requireNotNull(validity["validUntil"]) { "MSO missing validUntil" }).onlyDateTime()
        require(!validFrom.isBefore(signer.notBefore.toInstant()) && !validUntil.isAfter(signer.notAfter.toInstant())) {
            "MSO exceeds document signer validity"
        }
        require(!validFrom.isBefore(matchedRoot.notBefore.toInstant()) && !validUntil.isAfter(matchedRoot.notAfter.toInstant())) {
            "MSO exceeds IACA root validity"
        }
        require(signed == validFrom) { "MSO signed must equal validFrom" }
        require(validFrom.isBefore(validUntil)) { "MSO validity window is empty" }
        require(!validUntil.isAfter(validFrom.plusSeconds(MAX_MSO_VALIDITY_SECONDS))) {
            "MSO validity exceeds 30-day maximum"
        }
        require(!now.isBefore(validFrom) && now.isBefore(validUntil)) {
            "MSO validity window invalid at verification time"
        }

        val valueDigestsMap = StrictCborReader(requireNotNull(mso["valueDigests"]) { "MSO missing valueDigests" })
            .readStringMap()
        val parsedDigests = buildMap<String, Map<Int, ByteArray>> {
            for ((ns, digestMapBytes) in valueDigestsMap) {
                val perDigest = StrictCborReader(digestMapBytes).readIntMap().mapValues { (_, digestBytes) ->
                    val hash = StrictCborReader(digestBytes).onlyBytes()
                    require(hash.size == 32) { "SHA-256 digest in MSO must be 32 bytes" }
                    hash
                }
                put(ns, perDigest)
            }
        }

        if (docType == DisclosureMinimizer.AGE_DOCUMENT_TYPE) {
            require(parsedDigests.keys == setOf(docType) && parsedDigests.getValue(docType).keys == setOf(0)) {
                "Proof of age requires exactly one digest in its canonical namespace"
            }
        }

        val deviceKeyInfo = StrictCborReader(requireNotNull(mso["deviceKeyInfo"]) { "MSO missing deviceKeyInfo" })
            .readStringMap()
        require("keyInfo" !in deviceKeyInfo && "keyAuthorizations" !in deviceKeyInfo) { "Forbidden MSO device key fields" }
        val deviceKeyBytes = requireNotNull(deviceKeyInfo["deviceKey"]) { "MSO deviceKeyInfo missing deviceKey" }
        val devicePublicKey = decodeCoseP256PublicKey(deviceKeyBytes)

        val status = mso["status"]?.let { statusBytes ->
            val statusMap = StrictCborReader(statusBytes).readStringMap()
            val list = StrictCborReader(requireNotNull(statusMap["status_list"]) { "MSO status missing status_list" })
                .readStringMap()
            require(list.keys == setOf("idx", "uri")) { "MSO status_list must contain exactly idx and uri" }
            val idx = StrictCborReader(requireNotNull(list["idx"])).onlyInt()
            val uri = StrictCborReader(requireNotNull(list["uri"])).onlyText()
            MsoStatusReference(idx.toLong(), uri)
        }

        return ParsedMso(
            valueDigests = parsedDigests,
            devicePublicKey = devicePublicKey,
            status = status,
            signedAt = signed,
            validFrom = validFrom,
            validUntil = validUntil,
        )
    }

    private fun verifyIssuerSignedItemsAndExtractAge(
        nameSpacesBytes: ByteArray,
        valueDigests: Map<String, Map<Int, ByteArray>>,
        docType: String,
    ): Boolean? {
        val namespaces = StrictCborReader(nameSpacesBytes).readStringMap()
        require(namespaces.keys == setOf(docType)) {
            "IssuerSigned must contain only the namespace equal to the docType"
        }
        var verifiedAge: Boolean? = null

        for ((ns, itemArrayBytes) in namespaces) {
            val expectedForNs = requireNotNull(valueDigests[ns]) { "Namespace $ns missing from MSO valueDigests" }
            val encodedItems = StrictCborReader(itemArrayBytes).readEncodedArray()
            require(encodedItems.size == 1) { "Namespace $ns must contain exactly one IssuerSignedItem" }

            for (itemTag24Bytes in encodedItems) {
                val itemReader = StrictCborReader(itemTag24Bytes)
                val innerItemBytes = itemReader.expectTag24Bytes()
                itemReader.requireEnd()

                val itemMap = StrictCborReader(innerItemBytes).readStringMap()
                require(itemMap.keys == setOf("digestID", "random", "elementIdentifier", "elementValue")) {
                    "IssuerSignedItem has unexpected fields"
                }
                val digestId = StrictCborReader(requireNotNull(itemMap["digestID"]) { "Item missing digestID" }).onlyInt()
                val random = StrictCborReader(requireNotNull(itemMap["random"]) { "Item missing random" }).onlyBytes()
                require(random.size == 32 && digestId == 0) { "Invalid proof-of-age salt or digestID" }
                val identifier = StrictCborReader(
                    requireNotNull(itemMap["elementIdentifier"]) { "Item missing elementIdentifier" },
                ).onlyText()
                val elementValueBytes = requireNotNull(itemMap["elementValue"]) { "Item missing elementValue" }

                val expectedDigest = requireNotNull(expectedForNs[digestId]) {
                    "digestID $digestId in namespace $ns missing from MSO valueDigests"
                }
                val actualDigest = MessageDigest.getInstance("SHA-256").digest(itemTag24Bytes)
                require(MessageDigest.isEqual(expectedDigest, actualDigest)) {
                    "IssuerSignedItem SHA-256 digest mismatch for $identifier"
                }

                require(identifier == DisclosureMinimizer.AGE_ATTRIBUTE) { "Unexpected disclosed element" }
                require(StrictCborReader(elementValueBytes).onlyBoolean()) {
                    "Proof of age requires age_over_18=true"
                }
                verifiedAge = true
            }
        }
        return verifiedAge
    }

    private fun verifyDeviceSigned(
        deviceSignedBytes: ByteArray,
        sessionTranscript: ByteArray,
        docType: String,
        certifiedDeviceKey: PublicKey,
        eReaderPrivateKey: PrivateKey?,
        allowDeviceMac: Boolean,
    ) {
        val deviceSigned = StrictCborReader(deviceSignedBytes).readStringMap()
        val deviceNameSpacesBytes = requireNotNull(deviceSigned["nameSpaces"]) { "DeviceSigned missing nameSpaces" }
        // Validate DeviceNameSpacesBytes is a Tag 24 wrapped CBOR bstr containing strictly an empty CBOR map {}
        val nsReader = StrictCborReader(deviceNameSpacesBytes)
        val innerDeviceNameSpaces = nsReader.expectTag24Bytes()
        nsReader.requireEnd()
        val deviceNameSpacesMap = StrictCborReader(innerDeviceNameSpaces).readStringMap()
        require(deviceNameSpacesMap.isEmpty()) { "DeviceNameSpaces must be empty under the age-only profile" }

        val deviceAuthBytes = requireNotNull(deviceSigned["deviceAuth"]) { "DeviceSigned missing deviceAuth" }
        val deviceAuth = StrictCborReader(deviceAuthBytes).readStringMap()

        val deviceAuthentication = CborEncoding.array(
            CborEncoding.text("DeviceAuthentication"),
            sessionTranscript,
            CborEncoding.text(docType),
            deviceNameSpacesBytes,
        )
        val deviceAuthenticationBytes = tag24(CborEncoding.bytes(deviceAuthentication))

        val deviceSignature = deviceAuth["deviceSignature"]
        val deviceMac = deviceAuth["deviceMac"]
        require(!(deviceSignature != null && deviceMac != null)) {
            "DeviceAuth must not contain both deviceSignature and deviceMac"
        }
        when {
            deviceSignature != null -> verifyDeviceSignature(
                coseSign1Bytes = deviceSignature,
                deviceAuthenticationBytes = deviceAuthenticationBytes,
                certifiedDeviceKey = certifiedDeviceKey,
            )
            deviceMac != null && !allowDeviceMac ->
                throw IllegalArgumentException("DeviceMAC is not admitted by the proximity profile")
            deviceMac != null -> verifyDeviceMac(
                coseMac0Bytes = deviceMac,
                deviceAuthenticationBytes = deviceAuthenticationBytes,
                sessionTranscript = sessionTranscript,
                certifiedDeviceKey = certifiedDeviceKey,
                eReaderPrivateKey = eReaderPrivateKey,
            )
            else -> throw IllegalArgumentException("DeviceAuth must include deviceSignature or deviceMac")
        }
    }

    private fun verifyDeviceSignature(
        coseSign1Bytes: ByteArray,
        deviceAuthenticationBytes: ByteArray,
        certifiedDeviceKey: PublicKey,
    ) {
        val reader = StrictCborReader(coseSign1Bytes)
        reader.skipOptionalTag(18)
        require(reader.readHead(4) == 4) { "deviceSignature COSE_Sign1 must be a 4-element array" }
        val protectedHeader = reader.readBytes()
        val unprotectedHeader = reader.readEncoded()
        reader.expectNull()
        val signature = reader.readBytes()
        reader.requireEnd()

        val protectedMap = StrictCborReader(protectedHeader).readIntMap()
        val unprotectedMap = StrictCborReader(unprotectedHeader).readIntMap()
        validateCoseHeaderBuckets(protectedMap, unprotectedMap, setOf(COSE_HEADER_ALG))
        val alg = StrictCborReader(requireNotNull(protectedMap[COSE_HEADER_ALG]) { "deviceSignature missing alg" }).onlyInt()
        require(alg == COSE_ALG_ES256) { "Unsupported deviceSignature algorithm: $alg" }

        val sigStructure = CborEncoding.array(
            CborEncoding.text("Signature1"),
            CborEncoding.bytes(protectedHeader),
            CborEncoding.bytes(ByteArray(0)),
            CborEncoding.bytes(deviceAuthenticationBytes),
        )
        require(EcdsaP1363.verify(certifiedDeviceKey, sigStructure, signature)) {
            "DeviceAuth deviceSignature verification failed"
        }
    }

    private fun verifyDeviceMac(
        coseMac0Bytes: ByteArray,
        deviceAuthenticationBytes: ByteArray,
        sessionTranscript: ByteArray,
        certifiedDeviceKey: PublicKey,
        eReaderPrivateKey: PrivateKey?,
    ) {
        val readerPrivate = requireNotNull(eReaderPrivateKey) {
            "Ephemeral reader private key required for DeviceAuth deviceMac verification"
        }
        val reader = StrictCborReader(coseMac0Bytes)
        reader.skipOptionalTag(17)
        require(reader.readHead(4) == 4) { "deviceMac COSE_Mac0 must be a 4-element array" }
        val protectedHeader = reader.readBytes()
        val unprotectedHeader = reader.readEncoded()
        reader.expectNull()
        val tag = reader.readBytes()
        reader.requireEnd()

        val protectedMap = StrictCborReader(protectedHeader).readIntMap()
        val unprotectedMap = StrictCborReader(unprotectedHeader).readIntMap()
        validateCoseHeaderBuckets(protectedMap, unprotectedMap, setOf(COSE_HEADER_ALG))
        val alg = StrictCborReader(requireNotNull(protectedMap[COSE_HEADER_ALG]) { "deviceMac missing alg" }).onlyInt()
        require(alg == COSE_ALG_HMAC_256_256) { "Unsupported deviceMac algorithm: $alg" }

        val secret = KeyAgreement.getInstance("ECDH").run {
            init(readerPrivate)
            doPhase(certifiedDeviceKey, true)
            generateSecret()
        }
        val salt = MessageDigest.getInstance("SHA-256").digest(tag24(CborEncoding.bytes(sessionTranscript)))
        var prk: ByteArray? = null
        var eMacKey: ByteArray? = null
        try {
            prk = hmacSha256(salt, secret)
            eMacKey = hmacSha256(prk, EMAC_KEY_INFO)
            val macStructure = CborEncoding.array(
                CborEncoding.text("MAC0"),
                CborEncoding.bytes(protectedHeader),
                CborEncoding.bytes(ByteArray(0)),
                CborEncoding.bytes(deviceAuthenticationBytes),
            )
            val expectedTag = hmacSha256(eMacKey, macStructure)
            try {
                require(MessageDigest.isEqual(expectedTag, tag)) { "DeviceAuth deviceMac verification failed" }
            } finally {
                expectedTag.fill(0)
            }
        } finally {
            secret.fill(0)
            salt.fill(0)
            prk?.fill(0)
            eMacKey?.fill(0)
        }
    }

    private fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray = Mac.getInstance("HmacSHA256").run {
        init(SecretKeySpec(key, "HmacSHA256"))
        doFinal(data)
    }

    private fun tag24(value: ByteArray): ByteArray = byteArrayOf(0xD8.toByte(), 0x18) + value

    private fun decodeCoseP256PublicKey(coseBytes: ByteArray): PublicKey {
        val entries = StrictCborReader(coseBytes).readIntMap()
        val kty = StrictCborReader(requireNotNull(entries[1]) { "COSE_Key missing kty" }).onlyInt()
        val crv = StrictCborReader(requireNotNull(entries[-1]) { "COSE_Key missing crv" }).onlyInt()
        require(kty == 2 && crv == 1) { "MSO deviceKey must be EC2 P-256" }
        val x = StrictCborReader(requireNotNull(entries[-2]) { "COSE_Key missing x" }).onlyBytes()
        val y = StrictCborReader(requireNotNull(entries[-3]) { "COSE_Key missing y" }).onlyBytes()
        require(x.size == 32 && y.size == 32) { "P-256 deviceKey coordinates must be 32 bytes" }
        val params = AlgorithmParameters.getInstance("EC").run {
            init(ECGenParameterSpec("secp256r1"))
            getParameterSpec(ECParameterSpec::class.java)
        }
        return KeyFactory.getInstance("EC").generatePublic(
            ECPublicKeySpec(ECPoint(BigInteger(1, x), BigInteger(1, y)), params),
        )
    }

    private class StrictCborReader(private val src: ByteArray) {
        private var pos = 0

        fun peekMajor(): Int = peek() ushr 5

        fun peekTag24(): Boolean = pos + 1 < src.size &&
            src[pos] == 0xD8.toByte() && src[pos + 1] == 0x18.toByte()

        fun skipOptionalTag(expectedTag: Int) {
            if (pos < src.size && (src[pos].toInt() and 0xE0) == 0xC0) {
                val tag = readHead(6)
                require(tag == expectedTag) { "Unexpected CBOR tag: $tag (expected $expectedTag)" }
            }
        }

        fun expectTag24Bytes(): ByteArray {
            val tag = readHead(6)
            require(tag == 24) { "Expected CBOR Tag 24" }
            return readBytes()
        }

        fun expectNull() {
            require(next() == 0xF6) { "Expected CBOR null" }
        }

        fun readHead(expectedMajor: Int): Int {
            val h = next()
            require(h ushr 5 == expectedMajor) { "Unexpected CBOR major type ${h ushr 5} (expected $expectedMajor)" }
            return readLength(h and 0x1F)
        }

        private fun readLength(ai: Int): Int = when (ai) {
            in 0..23 -> ai
            24 -> next()
            25 -> (next() shl 8) or next()
            26 -> {
                val v = ((next().toLong() and 0xFFL) shl 24) or
                    ((next().toLong() and 0xFFL) shl 16) or
                    ((next().toLong() and 0xFFL) shl 8) or
                    (next().toLong() and 0xFFL)
                require(v in 0L..MAX_DEVICE_RESPONSE_BYTES.toLong()) { "CBOR length out of bounds" }
                v.toInt()
            }
            else -> throw IllegalArgumentException("Unsupported CBOR additional info: $ai")
        }

        fun readInt(): Int = when (peekMajor()) {
            0 -> readHead(0)
            1 -> -1 - readHead(1)
            else -> throw IllegalArgumentException("Expected CBOR integer")
        }

        fun readBytes(): ByteArray {
            val len = readHead(2)
            require(len in 0..(src.size - pos)) { "Truncated CBOR bstr" }
            return src.copyOfRange(pos, pos + len).also { pos += len }
        }

        fun readText(): String {
            val len = readHead(3)
            require(len in 0..(src.size - pos)) { "Truncated CBOR tstr" }
            return src.copyOfRange(pos, pos + len).toString(Charsets.UTF_8).also { pos += len }
        }

        fun readBoolean(): Boolean = when (val b = next()) {
            0xF4 -> false
            0xF5 -> true
            else -> throw IllegalArgumentException("Expected CBOR boolean, got 0x%02x".format(b))
        }

        fun readDateTime(): Instant {
            val tag = readHead(6)
            require(tag == 0) { "Expected CBOR Tag 0 tdate" }
            val text = readText()
            return try {
                Instant.parse(text)
            } catch (e: DateTimeParseException) {
                throw IllegalArgumentException("Invalid MSO date-time", e)
            }
        }

        fun readEncoded(): ByteArray {
            val start = pos
            skipItem(0)
            return src.copyOfRange(start, pos)
        }

        fun readEncodedArray(): List<ByteArray> {
            val count = readHead(4)
            require(count in 0..256) { "CBOR array size out of bounds" }
            val items = ArrayList<ByteArray>(count)
            repeat(count) { items += readEncoded() }
            requireEnd()
            return items
        }

        fun readStringMap(): Map<String, ByteArray> {
            val count = readHead(5)
            require(count in 0..256) { "CBOR map size out of bounds" }
            val map = LinkedHashMap<String, ByteArray>(count)
            repeat(count) {
                val key = readText()
                require(key !in map) { "Duplicate CBOR map key: $key" }
                map[key] = readEncoded()
            }
            requireEnd()
            return map
        }

        fun readIntMap(): Map<Int, ByteArray> {
            val count = readHead(5)
            require(count in 0..256) { "CBOR map size out of bounds" }
            val map = LinkedHashMap<Int, ByteArray>(count)
            repeat(count) {
                val key = readInt()
                require(key !in map) { "Duplicate CBOR int map key: $key" }
                map[key] = readEncoded()
            }
            requireEnd()
            return map
        }

        fun onlyText(): String = readText().also { requireEnd() }
        fun onlyInt(): Int = readInt().also { requireEnd() }
        fun onlyBytes(): ByteArray = readBytes().also { requireEnd() }
        fun onlyBoolean(): Boolean = readBoolean().also { requireEnd() }
        fun onlyDateTime(): Instant = readDateTime().also { requireEnd() }

        fun requireEnd() = require(pos == src.size) { "Trailing CBOR bytes" }

        private fun skipItem(depth: Int) {
            require(depth <= MAX_CBOR_DEPTH) { "CBOR nesting depth exceeded" }
            val h = next()
            val major = h ushr 5
            val ai = h and 0x1F
            when (major) {
                0, 1 -> readLength(ai)
                2, 3 -> {
                    val len = readLength(ai)
                    require(len in 0..(src.size - pos)) { "Truncated CBOR string" }
                    pos += len
                }
                4 -> {
                    val count = readLength(ai)
                    require(count in 0..256) { "CBOR array length out of bounds" }
                    repeat(count) { skipItem(depth + 1) }
                }
                5 -> {
                    val count = readLength(ai)
                    require(count in 0..256) { "CBOR map length out of bounds" }
                    repeat(count) {
                        skipItem(depth + 1)
                        skipItem(depth + 1)
                    }
                }
                6 -> {
                    readLength(ai)
                    skipItem(depth + 1)
                }
                7 -> when (ai) {
                    in 0..23 -> Unit
                    24 -> next()
                    25 -> repeat(2) { next() }
                    26 -> repeat(4) { next() }
                    27 -> repeat(8) { next() }
                    else -> throw IllegalArgumentException("Unsupported CBOR simple value: $ai")
                }
            }
        }

        private fun peek(): Int {
            require(pos < src.size) { "Truncated CBOR" }
            return src[pos].toInt() and 0xFF
        }

        private fun next(): Int = peek().also { pos++ }
    }
}
