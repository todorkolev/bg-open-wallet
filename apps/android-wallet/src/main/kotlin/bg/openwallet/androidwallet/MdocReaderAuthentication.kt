package bg.openwallet.androidwallet

import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.security.PublicKey
import java.security.cert.CertificateFactory
import java.security.cert.X509CRL
import java.security.cert.X509Certificate
import java.time.Duration
import java.time.Instant
import java.util.Date

/** Signed RP registration projection binding a proximity access certificate to its RP/service/instance/purpose. */
data class SignedProximityRpRegistration(
    val rpId: String,
    val serviceId: String,
    val serviceInstanceId: String,
    val intendedUse: String,
    val policyVersion: String,
    val allowedAttributes: Set<String>,
    val leafDerSha256: String,
    val leafSpkiSha256: String,
    val validFrom: Instant,
    val validUntil: Instant,
    val registrationStatus: String = "REGISTERED",
    val certificateStatus: AccessCertificateStatus = AccessCertificateStatus.CURRENT,
    val signature: ByteArray,
) {
    fun canonicalPayload(): ByteArray = CanonicalJson.encode(
        CanonicalJson.obj(
            "allowed_attributes" to JsonArray(allowedAttributes.sorted().map(::JsonString)),
            "certificate_status" to JsonString(certificateStatus.name),
            "domain" to JsonString(DOMAIN),
            "intended_use" to JsonString(intendedUse),
            "leaf_der_sha256" to JsonString(leafDerSha256),
            "leaf_spki_sha256" to JsonString(leafSpkiSha256),
            "policy_version" to JsonString(policyVersion),
            "registration_status" to JsonString(registrationStatus),
            "rp_id" to JsonString(rpId),
            "service_id" to JsonString(serviceId),
            "service_instance_id" to JsonString(serviceInstanceId),
            "valid_from" to JsonNumber(validFrom.epochSecond),
            "valid_until" to JsonNumber(validUntil.epochSecond),
        ),
    )

    companion object {
        const val DOMAIN = "BGOW_SIGNED_PROXIMITY_RP_PROJECTION_V1"
    }
}

/** Pre-disclosure proximity ReaderAuth CRL and signed RP registration policy. */
data class ProximityReaderAccessPolicy(
    val accessCertificateCrlDer: ByteArray,
    val signedRegistration: SignedProximityRpRegistration,
    val trustedProjectionSigners: List<PublicKey>,
    val expectedRpId: String? = null,
    val expectedServiceId: String? = null,
    val expectedServiceInstanceId: String? = null,
    val expectedIntendedUse: String? = null,
)

/** Fail-closed refusal reasons for an incoming ISO/IEC 18013-5 proximity request. */
enum class MdocRefusalReason {
    MALFORMED,
    MULTIPLE_DOC_REQUESTS,
    INTENT_TO_RETAIN,
    READER_AUTH_ABSENT,
    READER_AUTH_INVALID,
    READER_TRUST_UNCONFIGURED,
    DOCTYPE_MISMATCH,
    ELEMENT_NOT_AVAILABLE,
    CREDENTIAL_UNAVAILABLE,
    SIGNING_FAILED,
    SCREEN_LOCK_REQUIRED,
}

/** Thrown when a request must be refused; the holder terminates the session with status 20. */
class MdocRequestRefused(val reason: MdocRefusalReason, message: String) : IllegalArgumentException(message)

/** Parsed ISO/IEC 18013-5 §8.3.2.1.2.1 `DeviceRequest` with exactly one `DocRequest`. */
data class ParsedMdocDeviceRequest(
    val version: String,
    val docType: String,
    val requestedElements: Map<String, List<String>>,
    val readerAuthPresent: Boolean,
    val readerIdentity: String?,
    val readerAuthVerified: Boolean,
    val intentToRetain: Map<String, Map<String, Boolean>> = emptyMap(),
    val readerAuthFailure: MdocRefusalReason? = null,
) {
    val allElementIdentifiers: List<String>
        get() = requestedElements.values.flatten().distinct()

    val anyIntentToRetain: Boolean
        get() = intentToRetain.values.any { elements -> elements.values.any { it } }
}

/**
 * Strict holder-side `DeviceRequest` parser and ReaderAuth verifier.
 *
 * ReaderAuth is always required: `COSE_Sign1` (ES256) over
 * `ReaderAuthenticationBytes = #6.24(bstr .cbor ["ReaderAuthentication", SessionTranscript, ItemsRequestBytes])`,
 * with an `x5chain` that validates to one of the trusted reader roots, a reader leaf carrying the
 * ISO/IEC 18013-5 reader EKU (or an explicitly admitted profile EKU), currently valid, and a
 * non-blank relying-party identity.
 */
object MdocDeviceRequestVerifier {
    const val MAX_REQUEST_BYTES = 64 * 1024
    private const val COSE_ALG_ES256 = -7
    private const val COSE_HEADER_ALG = 1
    private const val COSE_HEADER_X5CHAIN = 33
    private val DOCUMENT_REQUEST_KEYS = setOf("itemsRequest", "readerAuth")
    private val DEVICE_REQUEST_KEYS = setOf("version", "docRequests")
    private val ITEMS_REQUEST_KEYS = setOf("docType", "nameSpaces", "requestInfo")

    /**
     * Structural parse plus ReaderAuth evaluation without enforcement. Structural problems
     * (malformed CBOR, more than one `DocRequest`) are refused immediately.
     */
    fun inspect(
        deviceRequestCbor: ByteArray,
        sessionTranscript: ByteArray,
        trustedReaderRoots: List<X509Certificate>,
        now: Instant = Instant.now(),
        admittedReaderEkus: Set<String> = setOf(X509Certificates.READER_AUTH_EKU_OID),
        readerAccessPolicy: ProximityReaderAccessPolicy? = null,
    ): ParsedMdocDeviceRequest {
        val structure = try {
            parseStructure(deviceRequestCbor)
        } catch (refused: MdocRequestRefused) {
            throw refused
        } catch (error: RuntimeException) {
            throw MdocRequestRefused(MdocRefusalReason.MALFORMED, "DeviceRequest is malformed: ${error.message}")
        }
        val readerAuth = structure.readerAuth
        var identity: String? = null
        val requestedAttributes = structure.elements.values.flatMap { it.keys }.toSet()
        val failure: MdocRefusalReason? = when {
            readerAuth == null -> MdocRefusalReason.READER_AUTH_ABSENT
            trustedReaderRoots.isEmpty() || readerAccessPolicy == null -> MdocRefusalReason.READER_TRUST_UNCONFIGURED
            else -> {
                identity = verifyReaderAuth(
                    readerAuth,
                    sessionTranscript,
                    structure.itemsRequestTag24,
                    trustedReaderRoots,
                    now,
                    admittedReaderEkus,
                    readerAccessPolicy,
                    requestedAttributes,
                )
                if (identity == null) MdocRefusalReason.READER_AUTH_INVALID else null
            }
        }
        return ParsedMdocDeviceRequest(
            version = structure.version,
            docType = structure.docType,
            requestedElements = structure.elements.mapValues { (_, items) -> items.keys.toList() },
            readerAuthPresent = readerAuth != null,
            readerIdentity = identity,
            readerAuthVerified = failure == null,
            intentToRetain = structure.elements,
            readerAuthFailure = failure,
        )
    }

    /** [inspect] followed by fail-closed enforcement of retention and ReaderAuth policy. */
    fun parse(
        deviceRequestCbor: ByteArray,
        sessionTranscript: ByteArray,
        trustedReaderRoots: List<X509Certificate>,
        now: Instant = Instant.now(),
        admittedReaderEkus: Set<String> = setOf(X509Certificates.READER_AUTH_EKU_OID),
        readerAccessPolicy: ProximityReaderAccessPolicy? = null,
    ): ParsedMdocDeviceRequest {
        val parsed = inspect(
            deviceRequestCbor,
            sessionTranscript,
            trustedReaderRoots,
            now,
            admittedReaderEkus,
            readerAccessPolicy,
        )
        enforce(parsed)
        return parsed
    }

    /** Exact proximity age-check profile: one `eu.europa.ec.av.1` or `eu.europa.ec.eudi.pid.1` DocRequest for only `age_over_18`. */
    fun requireAgeProfile(parsed: ParsedMdocDeviceRequest) {
        if (parsed.docType !in DisclosureMinimizer.AGE_PRESENTABLE_DOCUMENT_TYPES) {
            throw MdocRequestRefused(MdocRefusalReason.DOCTYPE_MISMATCH, "Only the age-verification or PID docType is admitted")
        }
        // Strictly minimal: exactly age_over_18, in the namespace equal to the requested docType.
        val expected = mapOf(parsed.docType to listOf(DisclosureMinimizer.AGE_ATTRIBUTE))
        if (parsed.requestedElements != expected) {
            throw MdocRequestRefused(MdocRefusalReason.ELEMENT_NOT_AVAILABLE, "Only age_over_18 may be requested")
        }
    }

    fun enforce(parsed: ParsedMdocDeviceRequest) {
        if (parsed.anyIntentToRetain) {
            throw MdocRequestRefused(MdocRefusalReason.INTENT_TO_RETAIN, "Reader requested intentToRetain=true")
        }
        parsed.readerAuthFailure?.let { reason ->
            throw MdocRequestRefused(reason, "ReaderAuth refused: $reason")
        }
        if (!parsed.readerAuthVerified || parsed.readerIdentity.isNullOrBlank()) {
            throw MdocRequestRefused(MdocRefusalReason.READER_AUTH_INVALID, "ReaderAuth not verified")
        }
    }

    private class RequestStructure(
        val version: String,
        val docType: String,
        val itemsRequestTag24: ByteArray,
        val elements: Map<String, Map<String, Boolean>>,
        val readerAuth: ByteArray?,
    )

    private fun parseStructure(deviceRequestCbor: ByteArray): RequestStructure {
        require(deviceRequestCbor.isNotEmpty() && deviceRequestCbor.size <= MAX_REQUEST_BYTES) {
            "DeviceRequest size out of bounds"
        }
        val top = MdocStrictCbor(deviceRequestCbor).readStringMap()
        require(top.keys.all { it in DEVICE_REQUEST_KEYS }) { "DeviceRequest has unsupported keys" }
        val version = MdocStrictCbor(requireNotNull(top["version"]) { "missing version" }).onlyText()
        require(version == "1.0") { "unsupported DeviceRequest version" }
        val docRequests = MdocStrictCbor(requireNotNull(top["docRequests"]) { "missing docRequests" }).readEncodedArray()
        require(docRequests.isNotEmpty()) { "no docRequests" }
        if (docRequests.size != 1) {
            throw MdocRequestRefused(
                MdocRefusalReason.MULTIPLE_DOC_REQUESTS,
                "DeviceRequest must contain exactly one DocRequest (got ${docRequests.size})",
            )
        }
        val docRequest = MdocStrictCbor(docRequests.single()).readStringMap()
        require(docRequest.keys.all { it in DOCUMENT_REQUEST_KEYS }) { "DocRequest has unsupported keys" }
        val itemsRequestTag24 = requireNotNull(docRequest["itemsRequest"]) { "missing itemsRequest" }
        val itemsReader = MdocStrictCbor(itemsRequestTag24)
        val itemsRequestCbor = itemsReader.expectTag24Bytes()
        itemsReader.requireEnd()
        val items = MdocStrictCbor(itemsRequestCbor).readStringMap()
        require(items.keys.all { it in ITEMS_REQUEST_KEYS }) { "ItemsRequest has unsupported keys" }
        val docType = MdocStrictCbor(requireNotNull(items["docType"]) { "missing docType" }).onlyText()
        require(docType.isNotBlank()) { "blank docType" }
        val namespaces = MdocStrictCbor(requireNotNull(items["nameSpaces"]) { "missing nameSpaces" }).readStringMap()
        require(namespaces.isNotEmpty()) { "empty nameSpaces" }
        val elements = LinkedHashMap<String, Map<String, Boolean>>()
        for ((namespace, encoded) in namespaces) {
            require(namespace.isNotBlank()) { "blank namespace" }
            val perElement = MdocStrictCbor(encoded).readStringMap()
            require(perElement.isNotEmpty()) { "namespace without elements" }
            elements[namespace] = perElement.mapValues { (name, intent) ->
                require(name.isNotBlank()) { "blank element identifier" }
                MdocStrictCbor(intent).onlyBoolean()
            }
        }
        return RequestStructure(version, docType, itemsRequestTag24.copyOf(), elements, docRequest["readerAuth"])
    }

    /** Returns the verified reader identity, or `null` when any ReaderAuth check fails. */
    private fun verifyReaderAuth(
        readerAuthCoseSign1: ByteArray,
        sessionTranscript: ByteArray,
        itemsRequestTag24: ByteArray,
        trustedReaderRoots: List<X509Certificate>,
        now: Instant,
        admittedReaderEkus: Set<String>,
        accessPolicy: ProximityReaderAccessPolicy,
        requestedAttributes: Set<String>,
    ): String? {
        if (sessionTranscript.isEmpty() || admittedReaderEkus.isEmpty()) return null
        return runCatching {
            val reader = MdocStrictCbor(readerAuthCoseSign1)
            reader.skipOptionalTag(18)
            require(reader.readHead(4) == 4) { "ReaderAuth COSE_Sign1 must be a 4-element array" }
            val protectedHeader = reader.readBytes()
            val unprotectedHeader = reader.readEncoded()
            reader.expectNull()
            val signature = reader.readBytes()
            reader.requireEnd()
            val protectedMap = MdocStrictCbor(protectedHeader).readIntMap()
            val unprotectedMap = MdocStrictCbor(unprotectedHeader).readIntMap()
            MdocIssuerSignedVerifier.validateCoseHeaderBuckets(
                protectedMap,
                unprotectedMap,
                setOf(COSE_HEADER_ALG, COSE_HEADER_X5CHAIN),
            )
            val alg = MdocStrictCbor(requireNotNull(protectedMap[COSE_HEADER_ALG])).onlyInt()
            require(alg == COSE_ALG_ES256) { "unsupported ReaderAuth algorithm" }
            val x5chain = requireNotNull(protectedMap[COSE_HEADER_X5CHAIN] ?: unprotectedMap[COSE_HEADER_X5CHAIN]) {
                "ReaderAuth missing x5chain"
            }
            val chain = parseX5Chain(x5chain)
            val leaf = chain.first()
            val sigStructure = CborEncoding.array(
                CborEncoding.text("Signature1"),
                CborEncoding.bytes(protectedHeader),
                CborEncoding.bytes(ByteArray(0)),
                CborEncoding.bytes(MdocReaderRequestBuilder.readerAuthenticationBytes(sessionTranscript, itemsRequestTag24)),
            )
            X509Certificates.requireP256(leaf.publicKey)
            require(signature.size == 64 && EcdsaP1363.verify(leaf.publicKey, sigStructure, signature)) {
                "ReaderAuth signature invalid"
            }
            val leafIssuer = validateReaderChain(chain, trustedReaderRoots, now, admittedReaderEkus)
                ?: error("reader chain untrusted")
            verifyAccessCertificateCrl(accessPolicy.accessCertificateCrlDer, leaf, leafIssuer, now)
            verifySignedRegistration(accessPolicy, leaf, requestedAttributes, now)
            readerIdentity(leaf)
        }.getOrNull()
    }

    private fun validateReaderChain(
        presented: List<X509Certificate>,
        trustedRoots: List<X509Certificate>,
        now: Instant,
        admittedReaderEkus: Set<String>,
    ): X509Certificate? = runCatching {
        val at = Date.from(now)
        val leaf = presented.first()
        leaf.checkValidity(at)
        require(!leaf.hasUnsupportedCriticalExtension())
        require(leaf.basicConstraints < 0) { "reader leaf must not be a CA" }
        require(leaf.keyUsage?.getOrNull(0) == true) { "reader leaf lacks digitalSignature" }
        val ekus = leaf.extendedKeyUsage.orEmpty()
        require(ekus.any { it in admittedReaderEkus }) { "reader leaf lacks the reader EKU" }
        for (root in trustedRoots) {
            val matched = runCatching {
                root.checkValidity(at)
                require(root.basicConstraints >= 0 && root.keyUsage?.getOrNull(5) == true)
                require(root.subjectX500Principal == root.issuerX500Principal)
                root.verify(root.publicKey)
                // Trust root MUST be omitted from the wire x5chain.
                require(presented.none { it.encoded.contentEquals(root.encoded) })
                for (i in 0 until presented.lastIndex) {
                    val subject = presented[i]
                    val issuer = presented[i + 1]
                    issuer.checkValidity(at)
                    require(!issuer.hasUnsupportedCriticalExtension())
                    require(issuer.basicConstraints >= i && issuer.keyUsage?.getOrNull(5) == true)
                    require(subject.issuerX500Principal == issuer.subjectX500Principal)
                    subject.verify(issuer.publicKey)
                }
                val top = presented.last()
                require(root.basicConstraints >= presented.size - 1)
                require(top.issuerX500Principal == root.subjectX500Principal)
                top.verify(root.publicKey)
                if (presented.size >= 2) presented[1] else root
            }.getOrNull()
            if (matched != null) return@runCatching matched
        }
        null
    }.getOrNull()

    private fun verifyAccessCertificateCrl(
        crlDer: ByteArray,
        leaf: X509Certificate,
        leafIssuer: X509Certificate,
        now: Instant,
    ) {
        require(crlDer.isNotEmpty()) { "Reader access certificate CRL is absent" }
        val factory = CertificateFactory.getInstance("X.509")
        val stream = ByteArrayInputStream(crlDer)
        val crl = factory.generateCRL(stream) as X509CRL
        require(stream.available() == 0 && crl.encoded.contentEquals(crlDer)) { "Non-canonical reader access CRL DER" }
        require(crl.version == 2) { "Reader access CRL must be v2" }
        require(crl.criticalExtensionOIDs.orEmpty().all { it == "2.5.29.28" }) {
            "Reader access CRL has unsupported critical extension"
        }
        require(leafIssuer.keyUsage?.getOrNull(6) == true) { "Reader access CRL issuer lacks cRLSign" }
        require(crl.issuerX500Principal == leafIssuer.subjectX500Principal) { "Reader access CRL issuer mismatch" }
        crl.verify(leafIssuer.publicKey)
        val from = crl.thisUpdate.toInstant()
        val until = requireNotNull(crl.nextUpdate) { "Reader access CRL lacks nextUpdate" }.toInstant()
        require(from.isBefore(until) && Duration.between(from, until) <= Duration.ofHours(24)) {
            "Reader access CRL validity window exceeds 24 hours"
        }
        require(!now.isBefore(from) && now.isBefore(until)) { "Reader access CRL is stale or not yet valid" }
        val numberExt = requireNotNull(crl.getExtensionValue("2.5.29.20")) { "Reader access CRL lacks CRLNumber" }
        val numberOctets = unwrapDerOctetString(numberExt)
        val numberBytes = unwrapDerTag(numberOctets, 0x02)
        val crlNumber = BigInteger(numberBytes)
        require(crlNumber.signum() >= 0 && numberBytes.size <= 20 && numberBytes.contentEquals(crlNumber.toByteArray())) {
            "Invalid CRLNumber extension"
        }
        require(!crl.isRevoked(leaf)) { "Reader access certificate is revoked" }
    }

    private fun verifySignedRegistration(
        policy: ProximityReaderAccessPolicy,
        leaf: X509Certificate,
        requestedAttributes: Set<String>,
        now: Instant,
    ) {
        val reg = policy.signedRegistration
        require(policy.trustedProjectionSigners.isNotEmpty()) { "No trusted RP registration projection signer configured" }
        val payload = reg.canonicalPayload()
        require(
            reg.signature.size == EcdsaP1363.SIGNATURE_BYTES &&
                policy.trustedProjectionSigners.any { key ->
                    runCatching {
                        X509Certificates.requireP256(key)
                        EcdsaP1363.verify(key, payload, reg.signature)
                    }.getOrDefault(false)
                },
        ) { "RP registration projection signature invalid" }
        require(reg.registrationStatus == "REGISTERED") { "RP registration is not active" }
        require(reg.certificateStatus == AccessCertificateStatus.CURRENT) { "RP access certificate is not current in projection" }
        require(reg.validFrom.isBefore(reg.validUntil) && Duration.between(reg.validFrom, reg.validUntil) <= Duration.ofHours(24)) {
            "RP registration projection validity window out of bounds"
        }
        require(!now.isBefore(reg.validFrom) && now.isBefore(reg.validUntil)) { "RP registration projection is stale" }
        require(
            reg.rpId.isNotBlank() && reg.serviceId.isNotBlank() &&
                reg.serviceInstanceId.isNotBlank() && reg.intendedUse.isNotBlank() && reg.policyVersion.isNotBlank(),
        ) { "RP registration projection missing mandatory identity/purpose binding" }
        policy.expectedRpId?.let { require(reg.rpId == it) { "RP ID mismatch" } }
        policy.expectedServiceId?.let { require(reg.serviceId == it) { "RP service ID mismatch" } }
        policy.expectedServiceInstanceId?.let { require(reg.serviceInstanceId == it) { "RP service instance ID mismatch" } }
        policy.expectedIntendedUse?.let { require(reg.intendedUse == it) { "RP intended use mismatch" } }
        val leafDerHash = Encoding.lowercaseHex(Encoding.sha256(leaf.encoded))
        val leafSpkiHash = Encoding.lowercaseHex(Encoding.sha256(leaf.publicKey.encoded))
        require(reg.leafDerSha256 == leafDerHash && reg.leafSpkiSha256 == leafSpkiHash) {
            "Reader access certificate does not match signed RP registration binding"
        }
        require(requestedAttributes.isNotEmpty() && requestedAttributes.all { it in reg.allowedAttributes }) {
            "Requested attributes exceed signed RP registration policy"
        }
    }

    private fun unwrapDerOctetString(bytes: ByteArray): ByteArray = unwrapDerTag(bytes, 0x04)

    private fun unwrapDerTag(bytes: ByteArray, expectedTag: Int): ByteArray {
        require(bytes.size >= 2 && (bytes[0].toInt() and 0xff) == expectedTag) { "Unexpected DER tag" }
        var pos = 1
        val first = bytes[pos++].toInt() and 0xff
        val len = if (first < 128) first else {
            val count = first and 0x7f
            require(count in 1..3 && pos + count <= bytes.size && bytes[pos].toInt() != 0)
            var v = 0
            repeat(count) { v = (v shl 8) or (bytes[pos++].toInt() and 0xff) }
            require(v >= 128)
            v
        }
        require(pos + len == bytes.size) { "Trailing DER bytes" }
        return bytes.copyOfRange(pos, pos + len)
    }

    private fun readerIdentity(cert: X509Certificate): String? {
        val attributes = X500NameAttributes.parse(cert.subjectX500Principal.encoded)
        return attributes.lastOrNull { it.first == X500NameAttributes.COMMON_NAME }?.second
            ?: attributes.lastOrNull { it.first == X500NameAttributes.ORGANIZATION }?.second
    }

    internal fun parseX5Chain(encoded: ByteArray): List<X509Certificate> {
        val factory = CertificateFactory.getInstance("X.509")
        fun cert(der: ByteArray): X509Certificate {
            val stream = ByteArrayInputStream(der)
            val certificate = factory.generateCertificate(stream) as X509Certificate
            require(stream.available() == 0 && certificate.encoded.contentEquals(der)) { "Invalid x5chain DER" }
            return certificate
        }
        val reader = MdocStrictCbor(encoded)
        return when (reader.peekMajor()) {
            2 -> listOf(cert(reader.readBytes())).also { reader.requireEnd() }
            4 -> {
                val count = reader.readHead(4)
                require(count in 2..8) { "x5chain length out of bounds" }
                List(count) { cert(reader.readBytes()) }.also { reader.requireEnd() }
            }
            else -> throw IllegalArgumentException("x5chain must be a bstr or array of bstr")
        }
    }
}

/** Reader-side construction of a signed ISO/IEC 18013-5 `DeviceRequest`. */
object MdocReaderRequestBuilder {
    private val protectedHeader = CborEncoding.map(CborEncoding.integer(1L) to CborEncoding.integer(-7L))

    /** `ItemsRequestBytes = #6.24(bstr .cbor ItemsRequest)`. */
    fun itemsRequestBytes(
        docType: String,
        elements: Map<String, List<String>>,
        intentToRetain: Boolean = false,
    ): ByteArray {
        require(docType.isNotBlank() && elements.isNotEmpty())
        val namespaces = elements.entries.map { (namespace, names) ->
            require(names.isNotEmpty())
            CborEncoding.text(namespace) to CborEncoding.map(
                *names.map { CborEncoding.text(it) to cborBoolean(intentToRetain) }.toTypedArray(),
            )
        }
        val items = CborEncoding.map(
            CborEncoding.text("docType") to CborEncoding.text(docType),
            CborEncoding.text("nameSpaces") to CborEncoding.map(*namespaces.toTypedArray()),
        )
        return tag24(CborEncoding.bytes(items))
    }

    /** `ReaderAuthenticationBytes = #6.24(bstr .cbor ["ReaderAuthentication", SessionTranscript, ItemsRequestBytes])`. */
    fun readerAuthenticationBytes(sessionTranscript: ByteArray, itemsRequestBytes: ByteArray): ByteArray {
        require(sessionTranscript.isNotEmpty() && itemsRequestBytes.isNotEmpty())
        return tag24(
            CborEncoding.bytes(
                CborEncoding.array(CborEncoding.text("ReaderAuthentication"), sessionTranscript, itemsRequestBytes),
            ),
        )
    }

    /** COSE `Sig_structure` that the reader key must sign (ES256, detached payload). */
    fun readerAuthSigStructure(sessionTranscript: ByteArray, itemsRequestBytes: ByteArray): ByteArray =
        CborEncoding.array(
            CborEncoding.text("Signature1"),
            CborEncoding.bytes(protectedHeader),
            CborEncoding.bytes(ByteArray(0)),
            CborEncoding.bytes(readerAuthenticationBytes(sessionTranscript, itemsRequestBytes)),
        )

    /** Detached ES256 `COSE_Sign1` with `x5chain` (label 33) in the unprotected header. */
    fun readerAuthCoseSign1(p1363Signature: ByteArray, x5chainDer: List<ByteArray>): ByteArray {
        require(p1363Signature.size == 64) { "ES256 signature must be 64 bytes" }
        require(x5chainDer.isNotEmpty() && x5chainDer.all { it.isNotEmpty() }) { "x5chain is required" }
        val chain = if (x5chainDer.size == 1) {
            CborEncoding.bytes(x5chainDer.single())
        } else {
            CborEncoding.array(*x5chainDer.map { CborEncoding.bytes(it) }.toTypedArray())
        }
        return CborEncoding.array(
            CborEncoding.bytes(protectedHeader),
            CborEncoding.map(CborEncoding.integer(33L) to chain),
            CborEncoding.nullValue(),
            CborEncoding.bytes(p1363Signature),
        )
    }

    /**
     * Builds `DeviceRequest {version: "1.0", docRequests: [{itemsRequest, readerAuth}]}`.
     * [signDer] signs the `Sig_structure` with the provisioned reader key and returns a DER ECDSA
     * signature; a failure throws so that no unsigned request is ever produced.
     */
    fun signedDeviceRequest(
        sessionTranscript: ByteArray,
        itemsRequestBytes: ByteArray,
        x5chainDer: List<ByteArray>,
        signDer: (sigStructure: ByteArray) -> ByteArray,
    ): ByteArray {
        val der = signDer(readerAuthSigStructure(sessionTranscript, itemsRequestBytes))
        val readerAuth = readerAuthCoseSign1(EcdsaP1363.derToP1363(der), x5chainDer)
        return CborEncoding.map(
            CborEncoding.text("version") to CborEncoding.text("1.0"),
            CborEncoding.text("docRequests") to CborEncoding.array(
                CborEncoding.map(
                    CborEncoding.text("itemsRequest") to itemsRequestBytes,
                    CborEncoding.text("readerAuth") to readerAuth,
                ),
            ),
        )
    }
}

/**
 * Holder-side selective-disclosure `DeviceResponse` builder. It never echoes the reader's docType:
 * the response docType is the issuer-signed MSO docType, which must equal the requested docType.
 * Only requested-and-consented `IssuerSignedItem`s (exact Tag 24 bytes) are released.
 */
object MdocDeviceResponseBuilder {
    private val protectedHeader = CborEncoding.map(CborEncoding.integer(1L) to CborEncoding.integer(-7L))

    /** Reads the MSO docType from an `IssuerSigned` structure's `issuerAuth` payload. */
    fun issuerSignedDocType(issuerSigned: ByteArray): String = try {
        val map = MdocStrictCbor(issuerSigned).readStringMap()
        val auth = MdocStrictCbor(requireNotNull(map["issuerAuth"]) { "missing issuerAuth" })
        auth.skipOptionalTag(18)
        require(auth.readHead(4) == 4)
        auth.readBytes()
        auth.readEncoded()
        val payload = auth.readBytes()
        auth.readBytes()
        auth.requireEnd()
        val outer = MdocStrictCbor(payload)
        val msoBytes = if (outer.peekTag24()) outer.expectTag24Bytes().also { outer.requireEnd() } else payload
        val mso = MdocStrictCbor(msoBytes).readStringMap()
        MdocStrictCbor(requireNotNull(mso["docType"]) { "MSO missing docType" }).onlyText().also {
            require(it.isNotBlank())
        }
    } catch (error: RuntimeException) {
        throw MdocRequestRefused(MdocRefusalReason.CREDENTIAL_UNAVAILABLE, "IssuerSigned is unusable: ${error.message}")
    }

    /** Fails closed unless the credential can satisfy every requested element of [request]. */
    fun requireSatisfiable(request: ParsedMdocDeviceRequest, issuerSigned: ByteArray) {
        val msoDocType = issuerSignedDocType(issuerSigned)
        if (msoDocType != request.docType) {
            throw MdocRequestRefused(MdocRefusalReason.DOCTYPE_MISMATCH, "Requested docType does not match the credential")
        }
        val available = availableElements(issuerSigned)
        request.requestedElements.forEach { (namespace, names) ->
            names.forEach { name ->
                if (available[namespace]?.contains(name) != true) {
                    throw MdocRequestRefused(MdocRefusalReason.ELEMENT_NOT_AVAILABLE, "Element $namespace/$name unavailable")
                }
            }
        }
    }

    fun build(
        request: ParsedMdocDeviceRequest,
        issuerSigned: ByteArray,
        sessionTranscript: ByteArray,
        consentedElements: Map<String, Set<String>> = request.requestedElements.mapValues { it.value.toSet() },
        signDer: (sigStructure: ByteArray) -> ByteArray?,
    ): ByteArray {
        MdocDeviceRequestVerifier.enforce(request)
        requireSatisfiable(request, issuerSigned)
        val docType = issuerSignedDocType(issuerSigned)
        val released = request.requestedElements.mapValues { (namespace, names) ->
            names.filter { consentedElements[namespace]?.contains(it) == true }.toSet()
        }.filterValues { it.isNotEmpty() }
        if (released.isEmpty()) {
            throw MdocRequestRefused(MdocRefusalReason.ELEMENT_NOT_AVAILABLE, "No consented element to release")
        }
        val issuerMap = MdocStrictCbor(issuerSigned).readStringMap()
        val issuerAuth = requireNotNull(issuerMap["issuerAuth"])
        val namespaces = MdocStrictCbor(requireNotNull(issuerMap["nameSpaces"])).readStringMap()
        val filtered = released.entries.map { (namespace, names) ->
            val items = MdocStrictCbor(requireNotNull(namespaces[namespace])).readEncodedArray()
                .filter { elementIdentifier(it) in names }
            require(items.map(::elementIdentifier).toSet() == names) { "released items mismatch" }
            CborEncoding.text(namespace) to CborEncoding.array(*items.toTypedArray())
        }
        val deviceNameSpaces = tag24(CborEncoding.bytes(CborEncoding.map()))
        val deviceAuthentication = tag24(
            CborEncoding.bytes(
                CborEncoding.array(
                    CborEncoding.text("DeviceAuthentication"),
                    sessionTranscript,
                    CborEncoding.text(docType),
                    deviceNameSpaces,
                ),
            ),
        )
        val sigStructure = CborEncoding.array(
            CborEncoding.text("Signature1"),
            CborEncoding.bytes(protectedHeader),
            CborEncoding.bytes(ByteArray(0)),
            CborEncoding.bytes(deviceAuthentication),
        )
        val der = runCatching { signDer(sigStructure) }.getOrNull()
            ?: throw MdocRequestRefused(MdocRefusalReason.SIGNING_FAILED, "DeviceAuthentication signing failed")
        val signature = runCatching { EcdsaP1363.derToP1363(der) }.getOrNull()
            ?: throw MdocRequestRefused(MdocRefusalReason.SIGNING_FAILED, "DeviceAuthentication signature malformed")
        val deviceSignature = CborEncoding.array(
            CborEncoding.bytes(protectedHeader),
            CborEncoding.map(),
            CborEncoding.nullValue(),
            CborEncoding.bytes(signature),
        )
        return CborEncoding.map(
            CborEncoding.text("version") to CborEncoding.text("1.0"),
            CborEncoding.text("documents") to CborEncoding.array(
                CborEncoding.map(
                    CborEncoding.text("docType") to CborEncoding.text(docType),
                    CborEncoding.text("issuerSigned") to CborEncoding.map(
                        CborEncoding.text("nameSpaces") to CborEncoding.map(*filtered.toTypedArray()),
                        CborEncoding.text("issuerAuth") to issuerAuth,
                    ),
                    CborEncoding.text("deviceSigned") to CborEncoding.map(
                        CborEncoding.text("nameSpaces") to deviceNameSpaces,
                        CborEncoding.text("deviceAuth") to CborEncoding.map(
                            CborEncoding.text("deviceSignature") to deviceSignature,
                        ),
                    ),
                ),
            ),
            CborEncoding.text("status") to CborEncoding.integer(0L),
        )
    }

    private fun availableElements(issuerSigned: ByteArray): Map<String, Set<String>> = try {
        val map = MdocStrictCbor(issuerSigned).readStringMap()
        MdocStrictCbor(requireNotNull(map["nameSpaces"])).readStringMap().mapValues { (_, items) ->
            MdocStrictCbor(items).readEncodedArray().map(::elementIdentifier).toSet()
        }
    } catch (error: RuntimeException) {
        throw MdocRequestRefused(MdocRefusalReason.CREDENTIAL_UNAVAILABLE, "IssuerSigned nameSpaces unusable: ${error.message}")
    }

    private fun elementIdentifier(itemTag24: ByteArray): String {
        val reader = MdocStrictCbor(itemTag24)
        val inner = reader.expectTag24Bytes()
        reader.requireEnd()
        val item = MdocStrictCbor(inner).readStringMap()
        return MdocStrictCbor(requireNotNull(item["elementIdentifier"])).onlyText()
    }
}

private fun tag24(value: ByteArray): ByteArray = byteArrayOf(0xd8.toByte(), 0x18) + value
private fun cborBoolean(value: Boolean): ByteArray = byteArrayOf(if (value) 0xf5.toByte() else 0xf4.toByte())

/** Bounded definite-length CBOR reader used for mdoc request/response handling. */
internal class MdocStrictCbor(private val src: ByteArray) {
    private var pos = 0

    fun peekMajor(): Int = peek() ushr 5

    fun peekTag24(): Boolean = pos + 1 < src.size &&
        (src[pos].toInt() and 0xff) == 0xd8 && (src[pos + 1].toInt() and 0xff) == 0x18

    fun skipOptionalTag(expectedTag: Int) {
        if (pos < src.size && (src[pos].toInt() and 0xe0) == 0xc0) {
            require(readHead(6) == expectedTag) { "Unexpected CBOR tag" }
        }
    }

    fun expectTag24Bytes(): ByteArray {
        require(readHead(6) == 24) { "Expected CBOR Tag 24" }
        return readBytes()
    }

    fun expectNull() = require(next() == 0xf6) { "Expected CBOR null" }

    fun readHead(expectedMajor: Int): Int {
        val head = next()
        require(head ushr 5 == expectedMajor) { "Unexpected CBOR major type" }
        return readLength(head and 0x1f)
    }

    private fun readLength(ai: Int): Int = when (ai) {
        in 0..23 -> ai
        24 -> next()
        25 -> (next() shl 8) or next()
        26 -> {
            val value = (next().toLong() shl 24) or (next().toLong() shl 16) or (next().toLong() shl 8) or next().toLong()
            require(value in 0L..(256L * 1024L)) { "CBOR length out of bounds" }
            value.toInt()
        }
        else -> throw IllegalArgumentException("Unsupported CBOR additional info")
    }

    fun readInt(): Int = when (peekMajor()) {
        0 -> readHead(0)
        1 -> -1 - readHead(1)
        else -> throw IllegalArgumentException("Expected CBOR integer")
    }

    fun readBytes(): ByteArray {
        val length = readHead(2)
        require(length in 0..(src.size - pos)) { "Truncated CBOR bstr" }
        return src.copyOfRange(pos, pos + length).also { pos += length }
    }

    fun readText(): String {
        val length = readHead(3)
        require(length in 0..(src.size - pos)) { "Truncated CBOR tstr" }
        return src.copyOfRange(pos, pos + length).toString(Charsets.UTF_8).also { pos += length }
    }

    fun readBoolean(): Boolean = when (next()) {
        0xf4 -> false
        0xf5 -> true
        else -> throw IllegalArgumentException("Expected CBOR boolean")
    }

    fun readEncoded(): ByteArray {
        val start = pos
        skipItem(0)
        return src.copyOfRange(start, pos)
    }

    fun readEncodedArray(): List<ByteArray> {
        val count = readHead(4)
        require(count in 0..64) { "CBOR array too large" }
        return List(count) { readEncoded() }.also { requireEnd() }
    }

    fun readStringMap(): Map<String, ByteArray> {
        val count = readHead(5)
        require(count in 0..64) { "CBOR map too large" }
        val map = LinkedHashMap<String, ByteArray>(count)
        repeat(count) {
            val key = readText()
            require(key !in map) { "Duplicate CBOR map key" }
            map[key] = readEncoded()
        }
        requireEnd()
        return map
    }

    fun readIntMap(): Map<Int, ByteArray> {
        val count = readHead(5)
        require(count in 0..64) { "CBOR map too large" }
        val map = LinkedHashMap<Int, ByteArray>(count)
        repeat(count) {
            val key = readInt()
            require(key !in map) { "Duplicate CBOR map key" }
            map[key] = readEncoded()
        }
        requireEnd()
        return map
    }

    fun onlyText(): String = readText().also { requireEnd() }
    fun onlyInt(): Int = readInt().also { requireEnd() }
    fun onlyBoolean(): Boolean = readBoolean().also { requireEnd() }
    fun requireEnd() = require(pos == src.size) { "Trailing CBOR bytes" }

    private fun skipItem(depth: Int) {
        require(depth <= 16) { "CBOR nesting too deep" }
        val head = next()
        val ai = head and 0x1f
        when (head ushr 5) {
            0, 1 -> readLength(ai)
            2, 3 -> {
                val length = readLength(ai)
                require(length in 0..(src.size - pos)) { "Truncated CBOR string" }
                pos += length
            }
            4 -> repeat(readLength(ai)) { skipItem(depth + 1) }
            5 -> repeat(readLength(ai)) {
                skipItem(depth + 1)
                skipItem(depth + 1)
            }
            6 -> {
                readLength(ai)
                skipItem(depth + 1)
            }
            else -> when (ai) {
                in 0..23 -> Unit
                24 -> next()
                25 -> repeat(2) { next() }
                26 -> repeat(4) { next() }
                27 -> repeat(8) { next() }
                else -> throw IllegalArgumentException("Unsupported CBOR simple value")
            }
        }
    }

    private fun peek(): Int {
        require(pos < src.size) { "Truncated CBOR" }
        return src[pos].toInt() and 0xff
    }

    private fun next(): Int = peek().also { pos++ }
}

/**
 * Strict DER walker for an X.501 `Name` (`SEQUENCE OF SET OF AttributeTypeAndValue`). Attribute
 * values are decoded only from the directory-string types, so escaped commas or `+` inside an
 * RFC 2253 rendering can never be mistaken for an RDN boundary.
 */
internal object X500NameAttributes {
    const val COMMON_NAME = "2.5.4.3"
    const val ORGANIZATION = "2.5.4.10"

    fun parse(der: ByteArray): List<Pair<String, String>> {
        val out = ArrayList<Pair<String, String>>()
        val name = Der(der)
        val rdns = name.expect(0x30)
        name.requireEnd()
        val rdnReader = Der(rdns)
        while (!rdnReader.atEnd()) {
            val set = Der(rdnReader.expect(0x31))
            while (!set.atEnd()) {
                val atv = Der(set.expect(0x30))
                val oid = decodeOid(atv.expect(0x06))
                val (tag, value) = atv.any()
                atv.requireEnd()
                val text = when (tag) {
                    0x0c, 0x13, 0x16, 0x14 -> String(value, Charsets.UTF_8)
                    0x1e -> String(value, Charsets.UTF_16BE)
                    else -> null
                }
                if (text != null) {
                    val trimmed = text.trim()
                    require(trimmed.none { it.isISOControl() }) { "control character in X.500 attribute" }
                    if (trimmed.isNotEmpty()) out += oid to trimmed
                }
            }
        }
        return out
    }

    private fun decodeOid(bytes: ByteArray): String {
        require(bytes.isNotEmpty() && (bytes.last().toInt() and 0x80) == 0) { "malformed OID" }
        val arcs = ArrayList<Long>()
        var acc = 0L
        for (b in bytes) {
            val v = b.toInt() and 0xff
            require(acc < (1L shl 49)) { "OID arc too large" }
            acc = (acc shl 7) or (v and 0x7f).toLong()
            if (v and 0x80 == 0) {
                arcs += acc
                acc = 0
            }
        }
        val first = arcs.first()
        val head = if (first < 40) listOf(0L, first) else if (first < 80) listOf(1L, first - 40) else listOf(2L, first - 80)
        return (head + arcs.drop(1)).joinToString(".")
    }

    private class Der(private val src: ByteArray) {
        private var pos = 0
        fun atEnd() = pos == src.size
        fun requireEnd() = require(atEnd()) { "trailing DER bytes" }
        fun expect(tag: Int): ByteArray = any().let { (actual, value) ->
            require(actual == tag) { "unexpected DER tag" }
            value
        }
        fun any(): Pair<Int, ByteArray> {
            require(pos < src.size) { "truncated DER" }
            val tag = src[pos++].toInt() and 0xff
            require(tag and 0x1f != 0x1f) { "high-tag DER not supported" }
            require(pos < src.size) { "truncated DER" }
            val first = src[pos++].toInt() and 0xff
            val length = when {
                first < 0x80 -> first
                first == 0x81 -> (src.getOrNull(pos++)?.toInt()?.and(0xff) ?: -1).also { require(it >= 0x80) { "non-minimal DER length" } }
                first == 0x82 -> {
                    require(pos + 2 <= src.size) { "truncated DER" }
                    (((src[pos].toInt() and 0xff) shl 8) or (src[pos + 1].toInt() and 0xff)).also {
                        pos += 2
                        require(it >= 0x100) { "non-minimal DER length" }
                    }
                }
                else -> throw IllegalArgumentException("unsupported DER length")
            }
            require(length >= 0 && pos + length <= src.size) { "truncated DER" }
            return tag to src.copyOfRange(pos, pos + length).also { pos += length }
        }
    }
}
