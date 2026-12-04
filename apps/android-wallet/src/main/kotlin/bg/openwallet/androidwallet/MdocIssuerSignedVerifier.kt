package bg.openwallet.androidwallet

import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.PublicKey
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.time.Instant
import java.time.format.DateTimeParseException
import java.util.Date

/** Holder-side result of verifying an issued ISO/IEC 18013-5 `IssuerSigned` structure. */
data class VerifiedIssuerSigned(
    val docType: String,
    val validFrom: Instant,
    val validUntil: Instant,
    val deviceKey: PublicKey,
    val elements: Map<String, Set<String>>,
    val statusIndex: Long?,
    val statusUri: String?,
    val issuerSigningCertificate: X509Certificate,
) {
    val issuerSigningKey: PublicKey get() = issuerSigningCertificate.publicKey
}

/**
 * Holder-side admission check for issued mdoc credentials. Before a credential is stored, the
 * wallet verifies:
 *
 * - `issuerAuth` is an ES256 `COSE_Sign1` whose `x5chain` Document Signer chains to one of the
 *   trusted issuer (IACA) roots at [now], carrying the mdoc DS EKU `1.0.18013.5.1.2`,
 * - the MSO (`version 1.0`, `SHA-256`) docType is admitted and `validFrom <= now < validUntil`,
 * - every `IssuerSignedItem` (exact Tag 24 bytes) matches its `valueDigests` entry,
 * - the MSO `deviceKeyInfo.deviceKey` is exactly the hardware key the wallet generated for it.
 */
object MdocIssuerSignedVerifier {
    const val PID_DOC_TYPE = "eu.europa.ec.eudi.pid.1"
    const val AGE_DOC_TYPE = "eu.europa.ec.av.1"
    const val MDL_DOC_TYPE = "org.iso.18013.5.1.mDL"
    const val DS_EKU_OID = "1.0.18013.5.1.2"
    private val pidClaims = setOf("family_name", "given_name", "birth_date", "place_of_birth",
        "nationality", "issuing_authority", "issuing_country", "personal_administrative_number")

    private const val MAX_ISSUER_SIGNED_BYTES = 256 * 1024
    private const val MAX_MSO_VALIDITY_SECONDS = 30L * 86_400L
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

    fun verify(
        issuerSigned: ByteArray,
        trustedIssuerRoots: List<X509Certificate>,
        expectedDeviceKey: PublicKey,
        admittedDocTypes: Set<String>,
        now: Instant = Instant.now(),
        expectedActivation: Instant? = null,
        plannedTeardown: Instant? = null,
    ): VerifiedIssuerSigned {
        require(trustedIssuerRoots.isNotEmpty()) { "No trusted issuer root is configured" }
        require(issuerSigned.isNotEmpty() && issuerSigned.size <= MAX_ISSUER_SIGNED_BYTES) { "IssuerSigned size out of bounds" }
        val top = MdocStrictCbor(issuerSigned).readStringMap()
        require(top.keys == setOf("nameSpaces", "issuerAuth")) { "IssuerSigned must contain exactly nameSpaces and issuerAuth" }
        val (msoBytes, issuerSigningCertificate, matchedRoot) = verifyIssuerAuth(requireNotNull(top["issuerAuth"]), trustedIssuerRoots, now)
        val mso = MdocStrictCbor(msoBytes).readStringMap()
        require(MdocStrictCbor(mso.field("version")).onlyText() == "1.0") { "Unsupported MSO version" }
        require(MdocStrictCbor(mso.field("digestAlgorithm")).onlyText() == "SHA-256") { "Unsupported MSO digest algorithm" }
        val docType = MdocStrictCbor(mso.field("docType")).onlyText()
        require(docType in admittedDocTypes) { "Issued credential has an unexpected docType" }
        val (validFrom, validUntil) = validityWindow(
            mso = mso,
            docType = docType,
            signer = issuerSigningCertificate,
            matchedRoot = matchedRoot,
            now = now,
            expectedActivation = expectedActivation,
            plannedTeardown = plannedTeardown,
        )
        val digests = valueDigests(mso)
        val deviceKey = boundDeviceKey(mso, expectedDeviceKey)
        val elements = disclosedElements(requireNotNull(top["nameSpaces"]), digests, docType)
        val status = statusReference(mso)
        return VerifiedIssuerSigned(
            docType, validFrom, validUntil, deviceKey, elements, status?.first, status?.second, issuerSigningCertificate,
        )
    }

    private fun Map<String, ByteArray>.field(name: String, label: String = name): ByteArray =
        requireNotNull(this[name]) { "MSO $label absent" }

    /**
     * `validityInfo` without `expectedUpdate`, inside the Document Signer and IACA validity, with
     * `signed == validFrom < validUntil`, 30-day maximum lifetime, optional shared activation
     * timestamp and deterministic `validUntil` cap, and [now] in `[validFrom, validUntil)`.
     */
    private fun validityWindow(
        mso: Map<String, ByteArray>,
        docType: String,
        signer: X509Certificate,
        matchedRoot: X509Certificate,
        now: Instant,
        expectedActivation: Instant?,
        plannedTeardown: Instant?,
    ): Pair<Instant, Instant> {
        val validity = MdocStrictCbor(mso.field("validityInfo")).readStringMap()
        require("expectedUpdate" !in validity) { "MSO expectedUpdate is forbidden" }
        val signed = dateTime(validity.field("signed"))
        val validFrom = dateTime(validity.field("validFrom"))
        val validUntil = dateTime(validity.field("validUntil"))
        require(!validFrom.isBefore(signer.notBefore.toInstant()) && !validUntil.isAfter(signer.notAfter.toInstant())) {
            "MSO exceeds document signer validity"
        }
        require(!validFrom.isBefore(matchedRoot.notBefore.toInstant()) && !validUntil.isAfter(matchedRoot.notAfter.toInstant())) {
            "MSO exceeds IACA root validity"
        }
        require(signed == validFrom) { "MSO signed must equal validFrom" }
        require(validFrom.isBefore(validUntil)) { "MSO validity window is empty" }
        if (docType == AGE_DOC_TYPE || expectedActivation != null) {
            require(!validUntil.isAfter(validFrom.plusSeconds(MAX_MSO_VALIDITY_SECONDS))) {
                "MSO validity exceeds 30-day maximum"
            }
        }
        if (expectedActivation != null) {
            require(validFrom == expectedActivation) {
                "MSO validFrom does not match shared document signer activation timestamp"
            }
        }
        if (expectedActivation != null || plannedTeardown != null) {
            val expectedValidUntil = listOfNotNull(
                validFrom.plusSeconds(MAX_MSO_VALIDITY_SECONDS),
                signer.notAfter.toInstant(),
                matchedRoot.notAfter.toInstant(),
                plannedTeardown,
            ).min()
            require(validUntil == expectedValidUntil) {
                "MSO validUntil does not match deterministic validity cap"
            }
        }
        require(!now.isBefore(validFrom) && now.isBefore(validUntil)) { "Issued credential is not valid now" }
        return validFrom to validUntil
    }

    private fun valueDigests(mso: Map<String, ByteArray>): Map<String, Map<Int, ByteArray>> =
        MdocStrictCbor(mso.field("valueDigests")).readStringMap().mapValues { (_, encoded) ->
            MdocStrictCbor(encoded).readIntMap().mapValues { (_, digest) ->
                MdocStrictCbor(digest).readBytes().also { require(it.size == 32) { "MSO digest must be 32 bytes" } }
            }
        }

    /** `deviceKeyInfo` carries only `deviceKey`, and it is exactly the hardware key generated for this credential. */
    private fun boundDeviceKey(mso: Map<String, ByteArray>, expected: PublicKey): PublicKey {
        val deviceKeyInfo = MdocStrictCbor(mso.field("deviceKeyInfo")).readStringMap()
        require("keyInfo" !in deviceKeyInfo && "keyAuthorizations" !in deviceKeyInfo) { "Forbidden MSO device key fields" }
        val deviceKey = coseP256Key(deviceKeyInfo.field("deviceKey"))
        require(deviceKey.encoded.contentEquals(expected.encoded)) { "MSO deviceKey is not the wallet key generated for this credential" }
        return deviceKey
    }

    /**
     * Checks every `IssuerSignedItem` against its MSO digest and returns the disclosed element names
     * per namespace. PID needs its canonical namespace and every mandatory claim; proof of age
     * discloses exactly `age_over_18 = true` as digest 0.
     */
    private fun disclosedElements(
        encodedNamespaces: ByteArray,
        digests: Map<String, Map<Int, ByteArray>>,
        docType: String,
    ): Map<String, Set<String>> {
        val namespaces = MdocStrictCbor(encodedNamespaces).readStringMap()
        require(namespaces.isNotEmpty()) { "IssuerSigned has no namespace" }
        val isPid = docType == PID_DOC_TYPE
        val isAge = docType == AGE_DOC_TYPE
        if (isPid) require(namespaces.keys == setOf(PID_DOC_TYPE) && digests.keys == namespaces.keys) { "PID requires its canonical namespace" }
        if (isAge) require(namespaces.keys == setOf(AGE_DOC_TYPE) && digests.keys == namespaces.keys && digests.getValue(AGE_DOC_TYPE).keys == setOf(0)) {
            "Proof of age requires exactly one digest in its canonical namespace"
        }
        return namespaces.mapValues { (namespace, encodedItems) ->
            val expected = requireNotNull(digests[namespace]) { "Namespace $namespace has no MSO digests" }
            val seenDigestIds = HashSet<Int>()
            val names = mutableSetOf<String>()
            val digestByName = ArrayList<Pair<String, Int>>()
            MdocStrictCbor(encodedItems).readEncodedArray().forEach { tagged ->
                val item = MdocStrictCbor(MdocStrictCbor(tagged).expectTag24Bytes()).readStringMap()
                require(item.keys == setOf("digestID", "random", "elementIdentifier", "elementValue")) { "IssuerSignedItem has unexpected fields" }
                val digestId = MdocStrictCbor(requireNotNull(item["digestID"])).onlyInt()
                require(seenDigestIds.add(digestId)) { "Duplicate digestID" }
                val saltSize = MdocStrictCbor(requireNotNull(item["random"])).readBytes().size
                require(if (isPid || isAge) saltSize == 32 else saltSize >= 16) { "IssuerSignedItem random has invalid length" }
                val digest = requireNotNull(expected[digestId]) { "IssuerSignedItem digestID is not in the MSO" }
                require(java.security.MessageDigest.isEqual(Encoding.sha256(tagged), digest)) { "IssuerSignedItem digest mismatch" }
                val name = MdocStrictCbor(requireNotNull(item["elementIdentifier"])).onlyText()
                val value = requireNotNull(item["elementValue"])
                if (isAge) {
                    require(name == "age_over_18") { "Unexpected proof-of-age claim" }
                    require(MdocStrictCbor(value).onlyBoolean()) { "Proof of age requires age_over_18=true" }
                }
                val unique = names.add(name)
                if (isPid) {
                    require(unique && validPidClaim(name, value)) { "Invalid PID element" }
                    digestByName += name to digestId
                }
            }
            if (isPid) {
                require(names.containsAll(pidClaims) && expected.keys == seenDigestIds) { "PID lacks a mandatory element" }
                val orderedByUtf8 = digestByName.sortedWith { left, right ->
                    Encoding.compareUnsigned(left.first.toByteArray(Charsets.UTF_8), right.first.toByteArray(Charsets.UTF_8))
                }
                require(orderedByUtf8.withIndex().all { (index, entry) -> entry.second == index }) {
                    "PID digestIDs must be contiguous zero-based in ascending UTF-8 elementIdentifier order"
                }
            }
            if (isAge) require(seenDigestIds == setOf(0)) { "Proof of age requires one disclosed item" }
            names
        }
    }

    /** The optional MSO `status.status_list` reference as (`idx`, `uri`). */
    private fun statusReference(mso: Map<String, ByteArray>): Pair<Long, String>? {
        val encoded = mso["status"] ?: return null
        val list = MdocStrictCbor(MdocStrictCbor(encoded).readStringMap().field("status_list")).readStringMap()
        val index = MdocStrictCbor(list.field("idx", "status idx")).onlyInt().toLong()
        val uri = MdocStrictCbor(list.field("uri", "status uri")).onlyText()
        return index to uri
    }

    private fun validPidClaim(name: String, encoded: ByteArray): Boolean {
        val value = MdocStrictCbor(encoded)
        return when (name) {
            "birth_date" -> {
                if (value.readHead(6) != 1004) return false
                val date = value.onlyText()
                date.matches(Regex("[0-9]{4}-[0-9]{2}-[0-9]{2}")) &&
                    runCatching { java.time.LocalDate.parse(date) }.isSuccess
            }
            "place_of_birth" -> {
                val place = value.readStringMap()
                place.isNotEmpty() && place.keys.all { it in setOf("country", "region", "locality") } &&
                    place.values.all { MdocStrictCbor(it).onlyText().isNotBlank() }
            }
            "nationality" -> value.readEncodedArray().let { codes ->
                codes.isNotEmpty() && codes.all { PidClaimValue.isCountryCode(MdocStrictCbor(it).onlyText()) }
            }
            "issuing_country" -> PidClaimValue.isCountryCode(value.onlyText())
            "portrait" -> {
                val jpeg = value.readBytes()
                value.requireEnd()
                PidClaimValue.isJpeg(jpeg)
            }
            in pidClaims -> value.onlyText().isNotBlank()
            else -> false
        }
    }

    private fun verifyIssuerAuth(
        issuerAuth: ByteArray,
        trustedRoots: List<X509Certificate>,
        now: Instant,
    ): Triple<ByteArray, X509Certificate, X509Certificate> {
        val reader = MdocStrictCbor(issuerAuth)
        reader.skipOptionalTag(18)
        require(reader.readHead(4) == 4) { "IssuerAuth COSE_Sign1 must be a 4-element array" }
        val protectedHeader = reader.readBytes()
        val unprotectedHeader = reader.readEncoded()
        val payload = reader.readBytes()
        val signature = reader.readBytes()
        reader.requireEnd()
        val protectedMap = MdocStrictCbor(protectedHeader).readIntMap()
        val unprotectedMap = MdocStrictCbor(unprotectedHeader).readIntMap()
        validateCoseHeaderBuckets(protectedMap, unprotectedMap, setOf(1, 33))
        require(MdocStrictCbor(requireNotNull(protectedMap[1]) { "IssuerAuth alg absent" }).onlyInt() == -7) { "IssuerAuth must be ES256" }
        val chain = MdocDeviceRequestVerifier.parseX5Chain(
            requireNotNull(protectedMap[33] ?: unprotectedMap[33]) { "IssuerAuth x5chain absent" },
        )
        require(chain.size == 1) { "IssuerAuth x5chain must contain one document signer" }
        val (signer, matchedRoot) = validateDocumentSigner(chain, trustedRoots, now)
        val sigStructure = CborEncoding.array(
            CborEncoding.text("Signature1"),
            CborEncoding.bytes(protectedHeader),
            CborEncoding.bytes(ByteArray(0)),
            CborEncoding.bytes(payload),
        )
        require(signature.size == 64 && EcdsaP1363.verify(signer.publicKey, sigStructure, signature)) { "IssuerAuth signature is invalid" }
        val outer = MdocStrictCbor(payload)
        return Triple(outer.expectTag24Bytes().also { outer.requireEnd() }, signer, matchedRoot)
    }

    internal fun validateCoseHeaderBuckets(
        protectedMap: Map<Int, ByteArray>,
        unprotectedMap: Map<Int, ByteArray>,
        supportedLabels: Set<Int>,
    ) {
        require(protectedMap.keys.intersect(unprotectedMap.keys).isEmpty()) {
            "COSE header parameter appears in both protected and unprotected buckets"
        }
        require(2 !in unprotectedMap) { "COSE crit header is forbidden in unprotected bucket" }
        protectedMap[2]?.let { critRaw ->
            val items = MdocStrictCbor(critRaw).readEncodedArray()
            require(items.isNotEmpty()) { "COSE crit header must not be empty" }
            val seen = HashSet<Int>()
            for (item in items) {
                val label = MdocStrictCbor(item).onlyInt()
                require(seen.add(label)) { "Duplicate label in COSE crit header" }
                require(label in supportedLabels && label in protectedMap) {
                    "Unsupported or absent critical COSE header parameter: $label"
                }
            }
        }
    }

    private fun validateDocumentSigner(
        chain: List<X509Certificate>,
        trustedRoots: List<X509Certificate>,
        now: Instant,
    ): Pair<X509Certificate, X509Certificate> {
        val at = Date.from(now)
        val leaf = chain.first()
        leaf.checkValidity(at)
        X509Certificates.requireP256(leaf.publicKey)
        require(leaf.basicConstraints < 0) { "Document Signer must not be a CA" }
        require(leaf.keyUsage?.getOrNull(0) == true) { "Document Signer lacks digitalSignature" }
        require(leaf.extendedKeyUsage?.contains(DS_EKU_OID) == true) { "Document Signer lacks the mdoc DS EKU" }
        require(
            !leaf.hasUnsupportedCriticalExtension() &&
                leaf.criticalExtensionOIDs.orEmpty().all { it in SUPPORTED_LEAF_CRITICAL_EXTENSIONS },
        ) { "Document Signer has an unsupported critical extension" }
        val matchedRoot = trustedRoots.firstOrNull { root ->
            runCatching {
                root.checkValidity(at)
                require(root.basicConstraints >= 0 && root.keyUsage?.getOrNull(5) == true)
                val path = if (chain.size >= 2 && chain.last().encoded.contentEquals(root.encoded)) chain.dropLast(1) else chain
                for (i in 0 until path.lastIndex) {
                    val issuer = path[i + 1]
                    issuer.checkValidity(at)
                    require(
                        !issuer.hasUnsupportedCriticalExtension() &&
                            issuer.criticalExtensionOIDs.orEmpty().all { it in SUPPORTED_CA_CRITICAL_EXTENSIONS },
                    ) { "Intermediate CA has an unsupported critical extension" }
                    require(issuer.basicConstraints >= i && issuer.keyUsage?.getOrNull(5) == true)
                    require(path[i].issuerX500Principal == issuer.subjectX500Principal)
                    path[i].verify(issuer.publicKey)
                }
                val top = path.last()
                require(!top.encoded.contentEquals(root.encoded))
                require(root.basicConstraints >= path.size - 1)
                require(top.issuerX500Principal == root.subjectX500Principal)
                top.verify(root.publicKey)
                true
            }.getOrDefault(false)
        }
        requireNotNull(matchedRoot) { "Document Signer does not chain to a trusted issuer root" }
        return leaf to matchedRoot
    }

    private fun dateTime(encoded: ByteArray): Instant {
        val reader = MdocStrictCbor(encoded)
        require(reader.readHead(6) == 0) { "MSO date must be a Tag 0 tdate" }
        val text = reader.readText()
        reader.requireEnd()
        return try {
            Instant.parse(text)
        } catch (error: DateTimeParseException) {
            throw IllegalArgumentException("MSO date is not RFC 3339", error)
        }
    }

    private fun coseP256Key(encoded: ByteArray): PublicKey {
        val map = MdocStrictCbor(encoded).readIntMap()
        require(MdocStrictCbor(requireNotNull(map[1]) { "COSE_Key kty absent" }).onlyInt() == 2) { "deviceKey must be an EC2 key" }
        require(MdocStrictCbor(requireNotNull(map[-1]) { "COSE_Key crv absent" }).onlyInt() == 1) { "deviceKey must be P-256" }
        val x = MdocStrictCbor(requireNotNull(map[-2]) { "COSE_Key x absent" }).readBytes()
        val y = MdocStrictCbor(requireNotNull(map[-3]) { "COSE_Key y absent" }).readBytes()
        require(x.size == 32 && y.size == 32) { "deviceKey coordinates must be 32 bytes" }
        val params = AlgorithmParameters.getInstance("EC").run {
            init(ECGenParameterSpec("secp256r1"))
            getParameterSpec(ECParameterSpec::class.java)
        }
        return KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(ECPoint(BigInteger(1, x), BigInteger(1, y)), params))
    }
}

object PidClaimValue {
    private val assignedCountryCodes = java.util.Locale.getISOCountries().toSet()
    private val jpegStart = byteArrayOf(0xff.toByte(), 0xd8.toByte(), 0xff.toByte())

    fun isCountryCode(value: String): Boolean = value in assignedCountryCodes

    fun isJpeg(data: ByteArray): Boolean =
        data.size >= 4 && jpegStart.indices.all { data[it] == jpegStart[it] } &&
            data[data.lastIndex - 1] == 0xff.toByte() && data.last() == 0xd9.toByte()
}
