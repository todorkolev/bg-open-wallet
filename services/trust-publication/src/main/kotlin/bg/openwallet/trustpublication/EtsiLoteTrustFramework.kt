package bg.openwallet.trustpublication

import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1Sequence
import tools.jackson.databind.JsonNode
import tools.jackson.databind.node.ArrayNode
import tools.jackson.databind.node.ObjectNode
import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.nio.charset.StandardCharsets
import java.security.PrivateKey
import java.security.Signature
import java.security.cert.CertPathBuilder
import java.security.cert.CertStore
import java.security.cert.CertificateFactory
import java.security.cert.CollectionCertStoreParameters
import java.security.cert.PKIXBuilderParameters
import java.security.cert.PKIXCertPathBuilderResult
import java.security.cert.TrustAnchor
import java.security.cert.X509CertSelector
import java.security.cert.X509Certificate
import java.security.interfaces.ECKey
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAKey
import java.security.interfaces.RSAPublicKey
import java.time.Duration
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.Base64
import java.util.Date
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters

const val LOTE_JWS_TYP: String = "application/lote+jwt"
const val LOTE_MEDIA_TYPE: String = "application/lote+jwt"
const val LOTE_MAX_RESPONSE_BYTES: Int = 4 * 1024 * 1024

object LoteListTypes {
    const val EU_LOTL: String = "http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUlistofthelists"
    const val MEMBER_STATE_LOTE: String = "http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUgeneric"
}

object LoteServiceStatuses {
    const val GRANTED: String = "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted"
    const val WITHDRAWN: String = "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/withdrawn"
    const val REVOKED: String = "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/revoked"
    const val SUSPENDED: String = "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/suspended"
}

/**
 * Trusted entity service types defined for the EUDI Wallet trust framework per
 * ETSI TS 119 602 and Commission Implementing Regulation (EU) 2024/2980.
 */
enum class LoteEntityServiceType(
    val etsiUri: String,
    val loteUri: String,
) {
    PID_PROVIDER(
        etsiUri = "http://uri.etsi.org/TrstSvc/Svctype/PID/Issuance",
        loteUri = "urn:eu:europa:ec:eudi:lote:service:pid-provider",
    ),
    WALLET_PROVIDER(
        etsiUri = "http://uri.etsi.org/TrstSvc/Svctype/WalletProvider",
        loteUri = "urn:eu:europa:ec:eudi:lote:service:wallet-provider",
    ),
    QEAA_PROVIDER(
        etsiUri = "http://uri.etsi.org/TrstSvc/Svctype/EAA/Q",
        loteUri = "urn:eu:europa:ec:eudi:lote:service:qeaa-provider",
    ),
    PUB_EAA_PROVIDER(
        etsiUri = "http://uri.etsi.org/TrstSvc/Svctype/EAA/Pub",
        loteUri = "urn:eu:europa:ec:eudi:lote:service:pub-eaa-provider",
    ),
    EAA_PROVIDER(
        etsiUri = "http://uri.etsi.org/TrstSvc/Svctype/EAA/NonQ",
        loteUri = "urn:eu:europa:ec:eudi:lote:service:eaa-provider",
    ),
    WRPAC_PROVIDER(
        etsiUri = "http://uri.etsi.org/TrstSvc/Svctype/WRPAC/Issuance",
        loteUri = "urn:eu:europa:ec:eudi:lote:service:wrpac-provider",
    ),
    WRPRC_PROVIDER(
        etsiUri = "http://uri.etsi.org/TrstSvc/Svctype/WRPRC/Issuance",
        loteUri = "urn:eu:europa:ec:eudi:lote:service:wrprc-provider",
    );

    companion object {
        fun fromUri(uri: String): LoteEntityServiceType? =
            entries.firstOrNull { it.etsiUri == uri || it.loteUri == uri }
    }
}

class LotePointer(
    val location: String,
    val schemeTerritory: String,
    schemeOperatorCertificatesDer: List<ByteArray>,
    val mimeType: String = LOTE_MEDIA_TYPE,
) {
    private val storedCertificates: List<ByteArray> = schemeOperatorCertificatesDer.map(ByteArray::copyOf)

    val schemeOperatorCertificatesDer: List<ByteArray>
        get() = storedCertificates.map(ByteArray::copyOf)

    init {
        require(location.isNotBlank()) { "pointer location must not be blank" }
        require(schemeTerritory.matches(TERRITORY_PATTERN)) { "invalid scheme territory: $schemeTerritory" }
        require(storedCertificates.isNotEmpty()) { "pointer must pin at least one scheme operator certificate" }
        require(mimeType.isNotBlank()) { "pointer mimeType must not be blank" }
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is LotePointer) return false
        return location == other.location &&
            schemeTerritory == other.schemeTerritory &&
            mimeType == other.mimeType &&
            storedCertificates.size == other.storedCertificates.size &&
            storedCertificates.zip(other.storedCertificates).all { (a, b) -> a.contentEquals(b) }
    }

    override fun hashCode(): Int {
        var result = location.hashCode()
        result = 31 * result + schemeTerritory.hashCode()
        result = 31 * result + mimeType.hashCode()
        storedCertificates.forEach { result = 31 * result + it.contentHashCode() }
        return result
    }
}

data class LoteSchemeInformation(
    val listType: String,
    val schemeTerritory: String,
    val schemeOperatorName: String,
    val listIssueDateTime: Instant,
    val nextUpdate: Instant,
    val sequenceNumber: Long,
    val pointersToOtherLotes: List<LotePointer> = emptyList(),
) {
    init {
        require(listType.isNotBlank()) { "listType must not be blank" }
        require(schemeTerritory.matches(TERRITORY_PATTERN)) { "invalid scheme territory: $schemeTerritory" }
        require(schemeOperatorName.isNotBlank()) { "schemeOperatorName must not be blank" }
        require(sequenceNumber >= 1L) { "sequenceNumber must be >= 1" }
        require(nextUpdate.isAfter(listIssueDateTime)) { "nextUpdate must be strictly after listIssueDateTime" }
    }
}

class LoteTrustedEntity(
    val entityId: String,
    val entityName: String,
    val serviceType: LoteEntityServiceType,
    val serviceStatus: String,
    certificatesDer: List<ByteArray>,
    val statusStartingTime: Instant,
) {
    private val storedCertificates: List<ByteArray> = certificatesDer.map(ByteArray::copyOf)

    val certificatesDer: List<ByteArray>
        get() = storedCertificates.map(ByteArray::copyOf)

    init {
        require(entityId.isNotBlank()) { "entityId must not be blank" }
        require(entityName.isNotBlank()) { "entityName must not be blank" }
        require(serviceStatus.isNotBlank()) { "serviceStatus must not be blank" }
        require(storedCertificates.isNotEmpty()) { "trusted entity must include at least one certificate" }
    }

    fun isGranted(): Boolean =
        serviceStatus == LoteServiceStatuses.GRANTED || serviceStatus.equals("granted", ignoreCase = true)

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is LoteTrustedEntity) return false
        return entityId == other.entityId &&
            entityName == other.entityName &&
            serviceType == other.serviceType &&
            serviceStatus == other.serviceStatus &&
            statusStartingTime == other.statusStartingTime &&
            storedCertificates.size == other.storedCertificates.size &&
            storedCertificates.zip(other.storedCertificates).all { (a, b) -> a.contentEquals(b) }
    }

    override fun hashCode(): Int {
        var result = entityId.hashCode()
        result = 31 * result + entityName.hashCode()
        result = 31 * result + serviceType.hashCode()
        result = 31 * result + serviceStatus.hashCode()
        result = 31 * result + statusStartingTime.hashCode()
        storedCertificates.forEach { result = 31 * result + it.contentHashCode() }
        return result
    }
}

data class LoteDocument(
    val schemeInformation: LoteSchemeInformation,
    val trustedEntities: List<LoteTrustedEntity> = emptyList(),
)

data class VerifiedLote(
    val document: LoteDocument,
    val signerCertificateChain: List<X509Certificate>,
    val algorithm: String,
    val signingTime: Instant?,
    val rawJws: String,
    val sha256DigestHex: String,
)

data class CrossBorderResolutionResult(
    val lotl: VerifiedLote,
    val memberStateLotes: Map<String, VerifiedLote>,
    /** Territories whose fresh LoTE failed to fetch/verify in this resolution, with the refusal reason. */
    val failedTerritories: Map<String, LoteRefusalReason> = emptyMap(),
    /** Territories served from their re-verified last-good LoTE because the fresh fetch/verify failed. */
    val lastGoodTerritories: Set<String> = emptySet(),
)

data class VerifiedEntityTrust(
    val entity: LoteTrustedEntity,
    val schemeTerritory: String,
    val sourceLote: VerifiedLote,
    val verifiedLeafCertificate: X509Certificate,
)

enum class LoteRefusalReason {
    INVALID_JWS_FORMAT,
    UNSUPPORTED_ALGORITHM,
    INVALID_HEADER,
    MISSING_X5C,
    UNTRUSTED_SIGNER_CHAIN,
    INVALID_SIGNATURE,
    NON_CANONICAL_SIGNATURE,
    EXPIRED_NEXT_UPDATE,
    FUTURE_ISSUE_TIME,
    SEQUENCE_NUMBER_ROLLBACK,
    INVALID_PAYLOAD,
    UNTRUSTED_ENTITY_CERTIFICATE,
    WRONG_SERVICE_TYPE,
    INACTIVE_SERVICE_STATUS,
    TERRITORY_MISMATCH,
    POINTER_RESOLUTION_FAILED,
    INSECURE_TRANSPORT,
    RESPONSE_TOO_LARGE,
    HTTP_CLIENT_UNCONFIGURED,
    HTTP_FETCH_FAILED,
    SIGNER_REVOKED,
    SEQUENCE_STATE_UNAVAILABLE,
}

class LoteVerificationException(
    val reason: LoteRefusalReason,
    message: String,
    cause: Throwable? = null,
) : RuntimeException(message, cause)

data class LoteFetchResult(
    val body: String,
    val etag: String?,
    val fromCache: Boolean,
    val statusCode: Int,
)

/**
 * Signed LoTE / LoTL JWS Compact codec per ETSI TS 119 602 & JAdES (TS 119 182-1).
 * Supports ES256 (low-S P-256), ES384 (low-S P-384), and RS256 (RSA >= 2048).
 */
class EtsiLoteCodec(
    private val maxClockSkew: Duration = Duration.ofMinutes(5),
) {
    fun signLote(
        document: LoteDocument,
        signerKey: PrivateKey,
        signerCertChain: List<X509Certificate>,
        signingTime: Instant = document.schemeInformation.listIssueDateTime,
        algorithm: String? = null,
    ): String {
        require(signerCertChain.isNotEmpty()) { "signerCertChain must not be empty" }
        val resolvedAlg = algorithm ?: inferAlgorithm(signerKey)
        validateKeyForAlgorithm(signerKey, signerCertChain.first(), resolvedAlg)

        val header = JSON.createObjectNode()
            .put("alg", resolvedAlg)
            .put("typ", LOTE_JWS_TYP)
            .put("sigT", signingTime.truncatedTo(ChronoUnit.SECONDS).toString())
        val x5cArray = JSON.createArrayNode()
        signerCertChain.forEach { cert ->
            x5cArray.add(STD_B64.encodeToString(cert.encoded))
        }
        header.set("x5c", x5cArray)

        val payload = encodeDocument(document)
        val headerB64 = B64.encodeToString(Jcs.encode(header))
        val payloadB64 = B64.encodeToString(Jcs.encode(payload))
        val signingInput = ascii("$headerB64.$payloadB64")
        val signatureBytes = signBytes(resolvedAlg, signerKey, signingInput)
        return "$headerB64.$payloadB64.${B64.encodeToString(signatureBytes)}"
    }

    /**
     * Verifies a LoTE / LoTL JWS. A signer accepted through CA chaining (rather than an exact pin)
     * must carry the ETSI `id-tsl-kp-tslSigning` EKU and a path of at most [maxSignerPathLength]
     * intermediates; every non-anchor path certificate is checked against [revocationPolicy].
     */
    fun verifyLote(
        jwsCompact: String,
        pinnedOperatorRoots: Collection<X509Certificate>,
        now: Instant,
        revocationPolicy: TrustRevocationPolicy = TrustRevocationPolicy.NONE,
        maxSignerPathLength: Int = DEFAULT_TSL_SIGNER_MAX_PATH_LENGTH,
    ): VerifiedLote {
        if (pinnedOperatorRoots.isEmpty()) {
            throw LoteVerificationException(LoteRefusalReason.UNTRUSTED_SIGNER_CHAIN, "no pinned operator roots configured")
        }
        val segments = jwsCompact.split('.')
        if (segments.size != 3 || segments.any(String::isEmpty)) {
            throw LoteVerificationException(LoteRefusalReason.INVALID_JWS_FORMAT, "JWS compact must have 3 non-empty segments")
        }
        val headerBytes = decodeJwsSegment(segments[0], LoteRefusalReason.INVALID_HEADER)
        val payloadBytes = decodeJwsSegment(segments[1], LoteRefusalReason.INVALID_PAYLOAD)
        val signatureBytes = decodeJwsSegment(segments[2], LoteRefusalReason.INVALID_SIGNATURE)

        val headerNode = parseJsonObject(headerBytes, LoteRefusalReason.INVALID_HEADER)
        validateProtectedHeaderParameters(headerNode)
        val typ = requiredString(headerNode, "typ", LoteRefusalReason.INVALID_HEADER)
        if (typ != LOTE_JWS_TYP) {
            throw LoteVerificationException(LoteRefusalReason.INVALID_HEADER, "unexpected JWS typ: $typ")
        }
        val alg = requiredString(headerNode, "alg", LoteRefusalReason.UNSUPPORTED_ALGORITHM)
        if (alg !in SUPPORTED_ALGORITHMS) {
            throw LoteVerificationException(LoteRefusalReason.UNSUPPORTED_ALGORITHM, "unsupported JWS alg: $alg")
        }
        val signingTime = headerNode["sigT"]?.let { node ->
            if (!node.isString) throw LoteVerificationException(LoteRefusalReason.INVALID_HEADER, "sigT must be a string")
            parseInstant(node.asString(), LoteRefusalReason.INVALID_HEADER)
        }

        val x5cNode = headerNode["x5c"]
        if (x5cNode == null || !x5cNode.isArray || x5cNode.size() == 0) {
            throw LoteVerificationException(LoteRefusalReason.MISSING_X5C, "JWS header must include non-empty x5c chain")
        }
        val x5cChain = (0 until x5cNode.size()).map { idx ->
            val entry = x5cNode[idx]
            if (!entry.isString) {
                throw LoteVerificationException(LoteRefusalReason.MISSING_X5C, "x5c[$idx] must be a base64 string")
            }
            parseX509Certificate(decodeStdBase64(entry.asString(), LoteRefusalReason.UNTRUSTED_SIGNER_CHAIN))
        }

        verifyX5cChain(x5cChain, pinnedOperatorRoots, now, revocationPolicy, maxSignerPathLength)

        val leafCert = x5cChain.first()
        if (signingTime != null) {
            if (signingTime.isAfter(now.plus(maxClockSkew))) {
                throw LoteVerificationException(
                    LoteRefusalReason.FUTURE_ISSUE_TIME,
                    "JWS sigT $signingTime exceeds clock skew at $now",
                )
            }
            if (signingTime.isBefore(leafCert.notBefore.toInstant()) ||
                signingTime.isAfter(leafCert.notAfter.toInstant())
            ) {
                throw LoteVerificationException(
                    LoteRefusalReason.INVALID_HEADER,
                    "JWS sigT $signingTime is outside leaf signing certificate validity window",
                )
            }
        }
        verifySignature(alg, leafCert, ascii("${segments[0]}.${segments[1]}"), signatureBytes)

        val payloadNode = parseJsonObject(payloadBytes, LoteRefusalReason.INVALID_PAYLOAD)
        val document = decodeDocument(payloadNode)

        if (document.schemeInformation.listIssueDateTime.isAfter(now.plus(maxClockSkew))) {
            throw LoteVerificationException(
                LoteRefusalReason.FUTURE_ISSUE_TIME,
                "listIssueDateTime ${document.schemeInformation.listIssueDateTime} exceeds clock skew at $now",
            )
        }
        if (!now.isBefore(document.schemeInformation.nextUpdate)) {
            throw LoteVerificationException(
                LoteRefusalReason.EXPIRED_NEXT_UPDATE,
                "LoTE nextUpdate ${document.schemeInformation.nextUpdate} has expired at $now",
            )
        }

        return VerifiedLote(
            document = document,
            signerCertificateChain = x5cChain,
            algorithm = alg,
            signingTime = signingTime,
            rawJws = jwsCompact,
            sha256DigestHex = sha256Hex(jwsCompact.toByteArray(StandardCharsets.US_ASCII)),
        )
    }

    private fun verifyX5cChain(
        chain: List<X509Certificate>,
        pinnedRoots: Collection<X509Certificate>,
        now: Instant,
        revocationPolicy: TrustRevocationPolicy,
        maxSignerPathLength: Int,
    ) {
        val leaf = chain.first()
        try {
            leaf.checkValidity(Date.from(now))
        } catch (failure: Exception) {
            throw LoteVerificationException(
                LoteRefusalReason.UNTRUSTED_SIGNER_CHAIN,
                "signer leaf certificate is not valid at $now",
                failure,
            )
        }
        leaf.keyUsage?.let { ku ->
            if (!ku[0] && !ku[1]) {
                throw LoteVerificationException(
                    LoteRefusalReason.UNTRUSTED_SIGNER_CHAIN,
                    "signer certificate lacks digitalSignature/contentCommitment keyUsage",
                )
            }
        }

        // Case 1: The leaf certificate itself is directly pinned as the scheme operator certificate.
        if (pinnedRoots.any { it.encoded.contentEquals(leaf.encoded) }) {
            try {
                TrustPathRevocation.checkPinnedCertificate(leaf, chain.drop(1) + pinnedRoots, revocationPolicy, now)
            } catch (failure: TrustRevocationFailure) {
                throw LoteVerificationException(
                    LoteRefusalReason.SIGNER_REVOKED,
                    failure.message ?: "pinned LoTE signer certificate is revoked",
                    failure,
                )
            }
            return
        }

        // Case 2: Validate X.509 certificate path up to one of the pinned operator roots via PKIX.
        // A CA-chained signer must be a dedicated trusted-list signer (id-tsl-kp-tslSigning EKU).
        if (!hasTslSigningEku(leaf)) {
            throw LoteVerificationException(
                LoteRefusalReason.UNTRUSTED_SIGNER_CHAIN,
                "CA-chained LoTE signer certificate lacks the id-tsl-kp-tslSigning EKU ($TSL_SIGNING_EKU_OID)",
            )
        }
        validatePkixPath(
            leaf = leaf,
            intermediates = chain.drop(1),
            trustAnchors = pinnedRoots,
            now = now,
            refusalReason = LoteRefusalReason.UNTRUSTED_SIGNER_CHAIN,
            revocationPolicy = revocationPolicy,
            maxPathLength = maxSignerPathLength,
        )
    }

    private fun encodeDocument(document: LoteDocument): ObjectNode {
        val scheme = document.schemeInformation
        val schemeNode = JSON.createObjectNode()
            .put("list_type", scheme.listType)
            .put("scheme_territory", scheme.schemeTerritory)
            .put("scheme_operator_name", scheme.schemeOperatorName)
            .put("list_issue_date_time", scheme.listIssueDateTime.truncatedTo(ChronoUnit.SECONDS).toString())
            .put("next_update", scheme.nextUpdate.truncatedTo(ChronoUnit.SECONDS).toString())
            .put("sequence_number", scheme.sequenceNumber)

        val pointersArray = JSON.createArrayNode()
        scheme.pointersToOtherLotes.forEach { pointer ->
            val certsArray = JSON.createArrayNode()
            pointer.schemeOperatorCertificatesDer.forEach { der ->
                certsArray.add(STD_B64.encodeToString(der))
            }
            val pointerNode = JSON.createObjectNode()
                .put("location", pointer.location)
                .put("scheme_territory", pointer.schemeTerritory)
                .put("mime_type", pointer.mimeType)
            pointerNode.set("scheme_operator_certificates", certsArray)
            pointersArray.add(pointerNode)
        }
        schemeNode.set("pointers_to_other_lotes", pointersArray)

        val entitiesArray = JSON.createArrayNode()
        document.trustedEntities.forEach { entity ->
            val certsArray = JSON.createArrayNode()
            entity.certificatesDer.forEach { der ->
                certsArray.add(STD_B64.encodeToString(der))
            }
            val entityNode = JSON.createObjectNode()
                .put("entity_id", entity.entityId)
                .put("entity_name", entity.entityName)
                .put("service_type", entity.serviceType.etsiUri)
                .put("service_status", entity.serviceStatus)
                .put("status_starting_time", entity.statusStartingTime.truncatedTo(ChronoUnit.SECONDS).toString())
            entityNode.set("certificates", certsArray)
            entitiesArray.add(entityNode)
        }

        val root = JSON.createObjectNode()
        root.set("list_and_scheme_information", schemeNode)
        root.set("trusted_entities", entitiesArray)
        return root
    }

    private fun decodeDocument(root: ObjectNode): LoteDocument {
        val schemeNode = requiredObject(root, "list_and_scheme_information")
        val listType = requiredString(schemeNode, "list_type", LoteRefusalReason.INVALID_PAYLOAD)
        val schemeTerritory = requiredString(schemeNode, "scheme_territory", LoteRefusalReason.INVALID_PAYLOAD)
        val schemeOperatorName = requiredString(schemeNode, "scheme_operator_name", LoteRefusalReason.INVALID_PAYLOAD)
        val listIssueDateTime = parseInstant(
            requiredString(schemeNode, "list_issue_date_time", LoteRefusalReason.INVALID_PAYLOAD),
            LoteRefusalReason.INVALID_PAYLOAD,
        )
        val nextUpdate = parseInstant(
            requiredString(schemeNode, "next_update", LoteRefusalReason.INVALID_PAYLOAD),
            LoteRefusalReason.INVALID_PAYLOAD,
        )
        val seqNode = schemeNode["sequence_number"]
        // L1: an out-of-range integral (e.g. a BigInteger) must be refused, not silently truncated by asLong().
        if (seqNode == null || !seqNode.isIntegralNumber || !seqNode.canConvertToLong()) {
            throw LoteVerificationException(LoteRefusalReason.INVALID_PAYLOAD, "sequence_number must be a 64-bit integer")
        }
        val sequenceNumber = seqNode.asLong()

        val pointers = mutableListOf<LotePointer>()
        val pointersNode = schemeNode["pointers_to_other_lotes"]
        if (pointersNode != null) {
            if (!pointersNode.isArray) {
                throw LoteVerificationException(LoteRefusalReason.INVALID_PAYLOAD, "pointers_to_other_lotes must be an array")
            }
            for (i in 0 until pointersNode.size()) {
                val pObj = pointersNode[i] as? ObjectNode
                    ?: throw LoteVerificationException(LoteRefusalReason.INVALID_PAYLOAD, "pointer[$i] must be an object")
                val location = requiredString(pObj, "location", LoteRefusalReason.INVALID_PAYLOAD)
                val territory = requiredString(pObj, "scheme_territory", LoteRefusalReason.INVALID_PAYLOAD)
                val mimeType = pObj["mime_type"]?.takeIf(JsonNode::isString)?.asString() ?: LOTE_MEDIA_TYPE
                val certsNode = pObj["scheme_operator_certificates"] as? ArrayNode
                    ?: throw LoteVerificationException(LoteRefusalReason.INVALID_PAYLOAD, "pointer[$i] missing scheme_operator_certificates")
                val certsDer = decodeCertArray(certsNode, LoteRefusalReason.INVALID_PAYLOAD)
                pointers += try {
                    LotePointer(location, territory, certsDer, mimeType)
                } catch (failure: IllegalArgumentException) {
                    throw LoteVerificationException(LoteRefusalReason.INVALID_PAYLOAD, failure.message ?: "invalid pointer", failure)
                }
            }
        }

        val entities = mutableListOf<LoteTrustedEntity>()
        val entitiesNode = root["trusted_entities"]
        if (entitiesNode != null) {
            if (!entitiesNode.isArray) {
                throw LoteVerificationException(LoteRefusalReason.INVALID_PAYLOAD, "trusted_entities must be an array")
            }
            for (i in 0 until entitiesNode.size()) {
                val eObj = entitiesNode[i] as? ObjectNode
                    ?: throw LoteVerificationException(LoteRefusalReason.INVALID_PAYLOAD, "trusted_entities[$i] must be an object")
                val entityId = requiredString(eObj, "entity_id", LoteRefusalReason.INVALID_PAYLOAD)
                val entityName = requiredString(eObj, "entity_name", LoteRefusalReason.INVALID_PAYLOAD)
                val serviceTypeUri = requiredString(eObj, "service_type", LoteRefusalReason.INVALID_PAYLOAD)
                val serviceType = LoteEntityServiceType.fromUri(serviceTypeUri)
                    ?: throw LoteVerificationException(LoteRefusalReason.INVALID_PAYLOAD, "unknown service_type: $serviceTypeUri")
                val serviceStatus = requiredString(eObj, "service_status", LoteRefusalReason.INVALID_PAYLOAD)
                val statusStartingTime = parseInstant(
                    requiredString(eObj, "status_starting_time", LoteRefusalReason.INVALID_PAYLOAD),
                    LoteRefusalReason.INVALID_PAYLOAD,
                )
                val certsNode = eObj["certificates"] as? ArrayNode
                    ?: throw LoteVerificationException(LoteRefusalReason.INVALID_PAYLOAD, "trusted_entities[$i] missing certificates")
                val certsDer = decodeCertArray(certsNode, LoteRefusalReason.INVALID_PAYLOAD)
                entities += try {
                    LoteTrustedEntity(entityId, entityName, serviceType, serviceStatus, certsDer, statusStartingTime)
                } catch (failure: IllegalArgumentException) {
                    throw LoteVerificationException(LoteRefusalReason.INVALID_PAYLOAD, failure.message ?: "invalid entity", failure)
                }
            }
        }

        val schemeInfo = try {
            LoteSchemeInformation(
                listType = listType,
                schemeTerritory = schemeTerritory,
                schemeOperatorName = schemeOperatorName,
                listIssueDateTime = listIssueDateTime,
                nextUpdate = nextUpdate,
                sequenceNumber = sequenceNumber,
                pointersToOtherLotes = pointers,
            )
        } catch (failure: IllegalArgumentException) {
            throw LoteVerificationException(LoteRefusalReason.INVALID_PAYLOAD, failure.message ?: "invalid scheme info", failure)
        }

        return LoteDocument(schemeInfo, entities)
    }

    private fun validateProtectedHeaderParameters(headerNode: ObjectNode) {
        val propNames = headerNode.propertyNames().toSet()
        for (name in propNames) {
            if (name in FORBIDDEN_JWS_HEADER_PARAMS || name !in ALLOWED_JWS_HEADER_PARAMS) {
                throw LoteVerificationException(
                    LoteRefusalReason.INVALID_HEADER,
                    "disallowed or unknown JWS protected header parameter: $name",
                )
            }
        }
        val critNode = headerNode["crit"]
        if (critNode != null) {
            if (!critNode.isArray || critNode.size() == 0) {
                throw LoteVerificationException(
                    LoteRefusalReason.INVALID_HEADER,
                    "JWS crit header must be a non-empty array of strings (RFC 7515 §4.1.11)",
                )
            }
            val seenCrit = mutableSetOf<String>()
            for (i in 0 until critNode.size()) {
                val entry = critNode[i]
                if (!entry.isString || entry.asString().isBlank()) {
                    throw LoteVerificationException(
                        LoteRefusalReason.INVALID_HEADER,
                        "JWS crit[$i] must be a non-blank string",
                    )
                }
                val paramName = entry.asString()
                if (!seenCrit.add(paramName)) {
                    throw LoteVerificationException(
                        LoteRefusalReason.INVALID_HEADER,
                        "duplicate entry '$paramName' in JWS crit header",
                    )
                }
                if (paramName !in UNDERSTOOD_CRIT_EXTENSIONS) {
                    throw LoteVerificationException(
                        LoteRefusalReason.INVALID_HEADER,
                        "unsupported or disallowed JWS crit extension: $paramName",
                    )
                }
                if (!headerNode.has(paramName) || headerNode[paramName].isNull) {
                    throw LoteVerificationException(
                        LoteRefusalReason.INVALID_HEADER,
                        "JWS crit parameter '$paramName' is missing from protected header",
                    )
                }
            }
        }
    }

    private fun inferAlgorithm(key: PrivateKey): String = when (key) {
        is ECKey -> when {
            matchesEcParameterSpec(key.params, TRUST_NIST_P256_SPEC) -> "ES256"
            matchesEcParameterSpec(key.params, TRUST_NIST_P384_SPEC) -> "ES384"
            else -> throw IllegalArgumentException("unsupported EC curve; expected exact NIST P-256 or P-384")
        }
        is RSAKey -> {
            require(key.modulus.bitLength() >= 2048) { "RSA signing key must be >= 2048 bits" }
            "RS256"
        }
        else -> throw IllegalArgumentException("unsupported private key algorithm: ${key.algorithm}")
    }

    private fun validateKeyForAlgorithm(key: PrivateKey, leafCert: X509Certificate, alg: String) {
        when (alg) {
            "ES256" -> {
                val ecPriv = key as? ECKey ?: throw IllegalArgumentException("ES256 requires EC P-256 key")
                val ecPub = leafCert.publicKey as? ECPublicKey ?: throw IllegalArgumentException("ES256 leaf cert must be EC")
                require(
                    matchesEcParameterSpec(ecPriv.params, TRUST_NIST_P256_SPEC) &&
                        matchesEcParameterSpec(ecPub.params, TRUST_NIST_P256_SPEC),
                ) {
                    "ES256 requires exact NIST P-256 curve"
                }
            }
            "ES384" -> {
                val ecPriv = key as? ECKey ?: throw IllegalArgumentException("ES384 requires EC P-384 key")
                val ecPub = leafCert.publicKey as? ECPublicKey ?: throw IllegalArgumentException("ES384 leaf cert must be EC")
                require(
                    matchesEcParameterSpec(ecPriv.params, TRUST_NIST_P384_SPEC) &&
                        matchesEcParameterSpec(ecPub.params, TRUST_NIST_P384_SPEC),
                ) {
                    "ES384 requires exact NIST P-384 curve"
                }
            }
            "RS256" -> {
                val rsaPriv = key as? RSAKey ?: throw IllegalArgumentException("RS256 requires RSA key")
                val rsaPub = leafCert.publicKey as? RSAPublicKey ?: throw IllegalArgumentException("RS256 leaf cert must be RSA")
                require(rsaPriv.modulus.bitLength() >= 2048 && rsaPub.modulus.bitLength() >= 2048) {
                    "RS256 requires RSA >= 2048 bits"
                }
            }
            else -> throw IllegalArgumentException("unsupported JWS algorithm: $alg")
        }
    }

    private fun signBytes(alg: String, key: PrivateKey, signingInput: ByteArray): ByteArray = when (alg) {
        "ES256" -> {
            val der = Signature.getInstance("SHA256withECDSA").run {
                initSign(key)
                update(signingInput)
                sign()
            }
            derToLowSP1363(der, LOTE_P256_ORDER, LOTE_P256_HALF_ORDER, 32)
        }
        "ES384" -> {
            val der = Signature.getInstance("SHA384withECDSA").run {
                initSign(key)
                update(signingInput)
                sign()
            }
            derToLowSP1363(der, LOTE_P384_ORDER, LOTE_P384_HALF_ORDER, 48)
        }
        "RS256" -> Signature.getInstance("SHA256withRSA").run {
            initSign(key)
            update(signingInput)
            sign()
        }
        else -> throw IllegalArgumentException("unsupported algorithm: $alg")
    }

    private fun verifySignature(alg: String, leafCert: X509Certificate, signingInput: ByteArray, signatureBytes: ByteArray) {
        when (alg) {
            "ES256" -> {
                val pub = leafCert.publicKey as? ECPublicKey
                    ?: throw LoteVerificationException(LoteRefusalReason.INVALID_SIGNATURE, "ES256 requires EC public key")
                if (!matchesEcParameterSpec(pub.params, TRUST_NIST_P256_SPEC)) {
                    throw LoteVerificationException(LoteRefusalReason.INVALID_SIGNATURE, "ES256 requires exact NIST P-256 public key")
                }
                checkLowSP1363(signatureBytes, LOTE_P256_ORDER, LOTE_P256_HALF_ORDER, 32)
                verifyJcaSignature("SHA256withECDSAinP1363Format", pub, signingInput, signatureBytes)
            }
            "ES384" -> {
                val pub = leafCert.publicKey as? ECPublicKey
                    ?: throw LoteVerificationException(LoteRefusalReason.INVALID_SIGNATURE, "ES384 requires EC public key")
                if (!matchesEcParameterSpec(pub.params, TRUST_NIST_P384_SPEC)) {
                    throw LoteVerificationException(LoteRefusalReason.INVALID_SIGNATURE, "ES384 requires exact NIST P-384 public key")
                }
                checkLowSP1363(signatureBytes, LOTE_P384_ORDER, LOTE_P384_HALF_ORDER, 48)
                verifyJcaSignature("SHA384withECDSAinP1363Format", pub, signingInput, signatureBytes)
            }
            "RS256" -> {
                val pub = leafCert.publicKey as? RSAPublicKey
                    ?: throw LoteVerificationException(LoteRefusalReason.INVALID_SIGNATURE, "RS256 requires RSA public key")
                if (pub.modulus.bitLength() < 2048) {
                    throw LoteVerificationException(LoteRefusalReason.INVALID_SIGNATURE, "RS256 key too weak")
                }
                verifyJcaSignature("SHA256withRSA", pub, signingInput, signatureBytes)
            }
            else -> throw LoteVerificationException(LoteRefusalReason.UNSUPPORTED_ALGORITHM, "unsupported algorithm: $alg")
        }
    }

    private fun verifyJcaSignature(
        jcaAlgorithm: String,
        publicKey: java.security.PublicKey,
        signingInput: ByteArray,
        signatureBytes: ByteArray,
    ) {
        val valid = try {
            Signature.getInstance(jcaAlgorithm).run {
                initVerify(publicKey)
                update(signingInput)
                verify(signatureBytes)
            }
        } catch (failure: Exception) {
            throw LoteVerificationException(LoteRefusalReason.INVALID_SIGNATURE, "signature verification failed", failure)
        }
        if (!valid) {
            throw LoteVerificationException(LoteRefusalReason.INVALID_SIGNATURE, "JWS cryptographic signature invalid")
        }
    }
}

/**
 * Cross-border trust resolver implementing 2-tier ETSI TS 119 602 resolution:
 * EU LoTL -> PointersToOtherTSL -> Member State LoTEs (BG, DE, IT, FR, NL, etc.) -> Trusted Entity certificates.
 */
class CrossBorderTrustFramework(
    private val codec: EtsiLoteCodec = EtsiLoteCodec(),
    private val httpClient: LoteHttpClient? = null,
    private val sequenceStore: LoteSequenceStore = InMemoryLoteSequenceStore(),
    private val revocationPolicy: TrustRevocationPolicy = TrustRevocationPolicy.NONE,
) {
    private data class SequenceState(val sequenceNumber: Long, val sha256DigestHex: String)

    private val stateLock = Any()

    @Volatile
    private var verifiedLotesByTerritory: Map<String, VerifiedLote> = emptyMap()
    private var highestLotlState: SequenceState? = null
    private val highestSequenceByTerritory = mutableMapOf<String, SequenceState>()

    init {
        val persisted = try {
            sequenceStore.load()
        } catch (failure: Exception) {
            throw LoteVerificationException(
                LoteRefusalReason.SEQUENCE_STATE_UNAVAILABLE,
                "persisted LoTE sequence high-water marks could not be loaded (fail-closed)",
                failure,
            )
        }
        highestLotlState = persisted.lotl?.let { SequenceState(it.sequenceNumber, it.sha256DigestHex) }
        for ((territory, mark) in persisted.territories) {
            highestSequenceByTerritory[territory.uppercase()] = SequenceState(mark.sequenceNumber, mark.sha256DigestHex)
        }
    }

    fun loadedTerritories(): Set<String> = verifiedLotesByTerritory.keys

    fun loadedLote(territory: String): VerifiedLote? = verifiedLotesByTerritory[territory.uppercase()]

    /**
     * Resolves an EU LoTL and all referenced Member State LoTEs using the configured [LoteHttpClient].
     * Fails closed if [httpClient] is not configured.
     */
    fun resolveFromLotl(
        lotlJws: String,
        pinnedEuLotlRoots: Collection<X509Certificate>,
        now: Instant,
    ): CrossBorderResolutionResult {
        val client = httpClient ?: throw LoteVerificationException(
            LoteRefusalReason.HTTP_CLIENT_UNCONFIGURED,
            "LoteHttpClient is not configured for remote LoTE resolution",
        )
        return resolveFromLotl(lotlJws, pinnedEuLotlRoots, now) { pointer ->
            val uri = try {
                URI(pointer.location)
            } catch (failure: Exception) {
                throw LoteVerificationException(
                    LoteRefusalReason.POINTER_RESOLUTION_FAILED,
                    "invalid LoTE pointer URI: ${pointer.location}",
                    failure,
                )
            }
            client.fetch(uri).body
        }
    }

    /**
     * Resolves an EU LoTL -> PointersToOtherTSL -> Member State LoTEs using a custom loader
     * (e.g., cached store, HTTP client, or deterministic test resolver).
     *
     * EU LoTL failures (signature, list type, territory, sequence rollback, duplicate pointers) abort
     * the whole resolution. A single Member State fetch/verify failure does NOT abort the other
     * territories: the territory keeps its last-good LoTE when that LoTE still re-verifies against
     * the new pointer's pinned operator certificates and is still fresh, and is otherwise omitted.
     * Failures are reported in [CrossBorderResolutionResult.failedTerritories].
     */
    fun resolveFromLotl(
        lotlJws: String,
        pinnedEuLotlRoots: Collection<X509Certificate>,
        now: Instant,
        fetchLote: (LotePointer) -> String,
    ): CrossBorderResolutionResult {
        val verifiedLotl = codec.verifyLote(lotlJws, pinnedEuLotlRoots, now, revocationPolicy)
        val lotlInfo = verifiedLotl.document.schemeInformation
        if (lotlInfo.listType != LoteListTypes.EU_LOTL) {
            throw LoteVerificationException(
                LoteRefusalReason.INVALID_PAYLOAD,
                "EU LoTL list_type must be ${LoteListTypes.EU_LOTL}, got ${lotlInfo.listType}",
            )
        }
        if (lotlInfo.schemeTerritory.uppercase() != "EU") {
            throw LoteVerificationException(
                LoteRefusalReason.TERRITORY_MISMATCH,
                "EU LoTL scheme_territory must be EU, got ${lotlInfo.schemeTerritory}",
            )
        }
        val seenTerritories = mutableSetOf<String>()
        for (pointer in lotlInfo.pointersToOtherLotes) {
            if (!seenTerritories.add(pointer.schemeTerritory.uppercase())) {
                throw LoteVerificationException(
                    LoteRefusalReason.INVALID_PAYLOAD,
                    "duplicate LoTE pointer in EU LoTL for territory ${pointer.schemeTerritory.uppercase()}",
                )
            }
        }

        val snapshotLotlState: SequenceState?
        val snapshotTerritoryStates: Map<String, SequenceState>
        val snapshotLoaded: Map<String, VerifiedLote>
        synchronized(stateLock) {
            snapshotLotlState = highestLotlState
            snapshotTerritoryStates = highestSequenceByTerritory.toMap()
            snapshotLoaded = verifiedLotesByTerritory
        }
        checkSequenceMonotonicity(
            label = "EU LoTL",
            previous = snapshotLotlState,
            currentSeq = lotlInfo.sequenceNumber,
            currentDigest = verifiedLotl.sha256DigestHex,
        )

        val resolved = linkedMapOf<String, VerifiedLote>()
        val freshlyVerified = mutableSetOf<String>()
        val failed = linkedMapOf<String, LoteRefusalReason>()
        val lastGoodUsed = linkedSetOf<String>()
        val pinnedByTerritory = mutableMapOf<String, List<X509Certificate>>()
        for (pointer in lotlInfo.pointersToOtherLotes) {
            val expectedTerritory = pointer.schemeTerritory.uppercase()
            // A-M1: pointer certificate parsing happens inside the per-territory isolation boundary so
            // one malformed Member State pointer never aborts resolution of every other territory.
            var pinnedOperatorCerts: List<X509Certificate> = emptyList()
            try {
                pinnedOperatorCerts = pointer.schemeOperatorCertificatesDer.map(::parseX509Certificate)
                val verifiedMsLote = fetchAndVerifyMemberStateLote(
                    pointer = pointer,
                    expectedTerritory = expectedTerritory,
                    pinnedOperatorCerts = pinnedOperatorCerts,
                    previous = snapshotTerritoryStates[expectedTerritory],
                    now = now,
                    fetchLote = fetchLote,
                )
                resolved[expectedTerritory] = verifiedMsLote
                freshlyVerified += expectedTerritory
            } catch (failure: Exception) {
                // L1: any unexpected parse/runtime failure is isolated to its territory as INVALID_PAYLOAD.
                failed[expectedTerritory] = (failure as? LoteVerificationException)?.reason ?: LoteRefusalReason.INVALID_PAYLOAD
                val lastGood = reverifyLastGood(snapshotLoaded[expectedTerritory], pinnedOperatorCerts, now)
                if (lastGood != null) {
                    resolved[expectedTerritory] = lastGood
                    lastGoodUsed += expectedTerritory
                }
            }
            pinnedByTerritory[expectedTerritory] = pinnedOperatorCerts
        }

        synchronized(stateLock) {
            // Re-check under lock in case of concurrent updates
            checkSequenceMonotonicity(
                label = "EU LoTL",
                previous = highestLotlState,
                currentSeq = lotlInfo.sequenceNumber,
                currentDigest = verifiedLotl.sha256DigestHex,
            )
            // L2: a territory whose mark was advanced concurrently (in-memory here, durably below) is moved to
            // `failed` alone, keeps its last-good list, and never aborts the commit of the other territories.
            fun isolateRollback(territory: String) {
                freshlyVerified -= territory
                failed[territory] = LoteRefusalReason.SEQUENCE_NUMBER_ROLLBACK
                val lastGood = reverifyLastGood(verifiedLotesByTerritory[territory], pinnedByTerritory[territory].orEmpty(), now)
                if (lastGood != null) {
                    resolved[territory] = lastGood
                    lastGoodUsed += territory
                } else {
                    resolved.remove(territory)
                    lastGoodUsed -= territory
                }
            }
            for (territory in freshlyVerified.toList()) {
                val lote = resolved.getValue(territory)
                try {
                    checkSequenceMonotonicity(
                        label = "Member State LoTE ($territory)",
                        previous = highestSequenceByTerritory[territory],
                        currentSeq = lote.document.schemeInformation.sequenceNumber,
                        currentDigest = lote.sha256DigestHex,
                    )
                } catch (failure: LoteVerificationException) {
                    if (failure.reason != LoteRefusalReason.SEQUENCE_NUMBER_ROLLBACK) throw failure
                    isolateRollback(territory)
                }
            }
            val newLotlState = SequenceState(lotlInfo.sequenceNumber, verifiedLotl.sha256DigestHex)
            val newTerritoryStates = highestSequenceByTerritory.toMutableMap()
            for (territory in freshlyVerified) {
                val lote = resolved.getValue(territory)
                newTerritoryStates[territory] = SequenceState(
                    lote.document.schemeInformation.sequenceNumber,
                    lote.sha256DigestHex,
                )
            }
            val durableRollbacks = persistState(
                newLotlState, newTerritoryStates, freshlyVerified.toSet(), advancedLotl = true, isolateTerritoryRollbacks = true,
            )
            durableRollbacks.forEach(::isolateRollback)
            // Atomically replace active Member State LoTEs so removed Member States are evicted.
            verifiedLotesByTerritory = resolved.toMap()
        }
        val committedMap = resolved.toMap()
        return CrossBorderResolutionResult(verifiedLotl, committedMap, failed.toMap(), lastGoodUsed.toSet())
    }

    /** Re-verifies a previously accepted LoTE against the current pointer's pinned certificates; `null` when unusable. */
    private fun reverifyLastGood(previous: VerifiedLote?, pinnedOperatorCerts: List<X509Certificate>, now: Instant): VerifiedLote? {
        if (previous == null || pinnedOperatorCerts.isEmpty()) return null
        return runCatching { codec.verifyLote(previous.rawJws, pinnedOperatorCerts, now, revocationPolicy) }.getOrNull()
    }

    private fun fetchAndVerifyMemberStateLote(
        pointer: LotePointer,
        expectedTerritory: String,
        pinnedOperatorCerts: List<X509Certificate>,
        previous: SequenceState?,
        now: Instant,
        fetchLote: (LotePointer) -> String,
    ): VerifiedLote {
        val msLoteJws = try {
            fetchLote(pointer)
        } catch (failure: LoteVerificationException) {
            throw failure
        } catch (failure: Exception) {
            throw LoteVerificationException(
                LoteRefusalReason.POINTER_RESOLUTION_FAILED,
                "failed to fetch LoTE for ${pointer.schemeTerritory} from ${pointer.location}",
                failure,
            )
        }
        val verifiedMsLote = codec.verifyLote(msLoteJws, pinnedOperatorCerts, now, revocationPolicy)
        val msInfo = verifiedMsLote.document.schemeInformation
        if (msInfo.listType != LoteListTypes.MEMBER_STATE_LOTE) {
            throw LoteVerificationException(
                LoteRefusalReason.INVALID_PAYLOAD,
                "Member State LoTE for $expectedTerritory must have list_type ${LoteListTypes.MEMBER_STATE_LOTE}, got ${msInfo.listType}",
            )
        }
        val declaredTerritory = msInfo.schemeTerritory.uppercase()
        if (declaredTerritory != expectedTerritory) {
            throw LoteVerificationException(
                LoteRefusalReason.TERRITORY_MISMATCH,
                "LoTE schemeTerritory $declaredTerritory does not match pointer territory $expectedTerritory",
            )
        }
        checkSequenceMonotonicity(
            label = "Member State LoTE ($expectedTerritory)",
            previous = previous,
            currentSeq = msInfo.sequenceNumber,
            currentDigest = verifiedMsLote.sha256DigestHex,
        )
        return verifiedMsLote
    }

    /**
     * A-M2: atomically re-checks monotonicity against the DURABLE high-water marks (another process
     * sharing the store may have advanced them), merges and commits under the store's lock, then
     * adopts the committed marks in memory. Rollback findings propagate as
     * [LoteRefusalReason.SEQUENCE_NUMBER_ROLLBACK]; storage failures as SEQUENCE_STATE_UNAVAILABLE.
     */
    private fun persistState(
        lotl: SequenceState?,
        territories: Map<String, SequenceState>,
        advancedTerritories: Set<String>,
        advancedLotl: Boolean,
        isolateTerritoryRollbacks: Boolean = false,
    ): Set<String> {
        var rolledBack: Set<String> = emptySet()
        fun SequenceState.mark() = LoteSequenceHighWaterMark(sequenceNumber, sha256DigestHex)
        fun LoteSequenceHighWaterMark.state() = SequenceState(sequenceNumber, sha256DigestHex)
        fun newer(a: LoteSequenceHighWaterMark?, b: LoteSequenceHighWaterMark?) =
            if (a == null) b else if (b == null || a.sequenceNumber >= b.sequenceNumber) a else b
        val committed = try {
            sequenceStore.update { persisted ->
                if (advancedLotl && lotl != null) {
                    checkSequenceMonotonicity("EU LoTL", persisted.lotl?.state(), lotl.sequenceNumber, lotl.sha256DigestHex)
                }
                val rejected = linkedSetOf<String>()
                for (territory in advancedTerritories) {
                    val mine = territories.getValue(territory)
                    try {
                        checkSequenceMonotonicity(
                            "Member State LoTE ($territory)",
                            persisted.territories[territory]?.state(),
                            mine.sequenceNumber,
                            mine.sha256DigestHex,
                        )
                    } catch (failure: LoteVerificationException) {
                        // L2: another process advanced this territory; drop only it from this commit.
                        if (!isolateTerritoryRollbacks || failure.reason != LoteRefusalReason.SEQUENCE_NUMBER_ROLLBACK) throw failure
                        rejected += territory
                    }
                }
                rolledBack = rejected
                val merged = (persisted.territories.keys + territories.keys).associateWith { territory ->
                    val mine = territories[territory]?.mark()?.takeIf { territory !in rejected }
                    requireNotNull(newer(mine, persisted.territories[territory]))
                }
                LoteSequenceSnapshot(lotl = newer(lotl?.mark(), persisted.lotl), territories = merged, version = persisted.version)
            }
        } catch (failure: LoteVerificationException) {
            throw failure
        } catch (failure: Exception) {
            throw LoteVerificationException(
                LoteRefusalReason.SEQUENCE_STATE_UNAVAILABLE,
                "LoTE sequence high-water marks could not be persisted (fail-closed)",
                failure,
            )
        }
        highestLotlState = committed.lotl?.state()
        highestSequenceByTerritory.clear()
        committed.territories.forEach { (territory, mark) -> highestSequenceByTerritory[territory] = mark.state() }
        return rolledBack
    }

    fun loadMemberStateLote(
        loteJws: String,
        pinnedOperatorRoots: Collection<X509Certificate>,
        now: Instant,
    ): VerifiedLote {
        val verified = codec.verifyLote(loteJws, pinnedOperatorRoots, now, revocationPolicy)
        val info = verified.document.schemeInformation
        if (info.listType != LoteListTypes.MEMBER_STATE_LOTE) {
            throw LoteVerificationException(
                LoteRefusalReason.INVALID_PAYLOAD,
                "Member State LoTE must have list_type ${LoteListTypes.MEMBER_STATE_LOTE}, got ${info.listType}",
            )
        }
        val territory = info.schemeTerritory.uppercase()
        synchronized(stateLock) {
            checkSequenceMonotonicity(
                label = "Member State LoTE ($territory)",
                previous = highestSequenceByTerritory[territory],
                currentSeq = info.sequenceNumber,
                currentDigest = verified.sha256DigestHex,
            )
            val newTerritoryStates = highestSequenceByTerritory.toMutableMap()
            newTerritoryStates[territory] = SequenceState(info.sequenceNumber, verified.sha256DigestHex)
            persistState(highestLotlState, newTerritoryStates, setOf(territory), advancedLotl = false)
            verifiedLotesByTerritory = verifiedLotesByTerritory + (territory to verified)
        }
        return verified
    }

    private fun checkSequenceMonotonicity(
        label: String,
        previous: SequenceState?,
        currentSeq: Long,
        currentDigest: String,
    ) {
        if (previous == null) return
        if (currentSeq < previous.sequenceNumber) {
            throw LoteVerificationException(
                LoteRefusalReason.SEQUENCE_NUMBER_ROLLBACK,
                "$label sequence_number rollback: current=$currentSeq < previous=${previous.sequenceNumber}",
            )
        }
        if (currentSeq == previous.sequenceNumber && !currentDigest.equals(previous.sha256DigestHex, ignoreCase = true)) {
            throw LoteVerificationException(
                LoteRefusalReason.SEQUENCE_NUMBER_ROLLBACK,
                "$label conflicting digest at equal sequence_number=$currentSeq",
            )
        }
    }

    /**
     * Validates an entity's X.509 certificate chain against loaded Member State LoTEs,
     * checking certificate validity dates, BasicConstraints, KeyUsage, expected service type,
     * optional scheme territory, LoTE freshness (`nextUpdate`), and active `granted` status.
     */
    fun verifyEntityCertificate(
        leafCert: X509Certificate,
        intermediateCerts: List<X509Certificate> = emptyList(),
        expectedServiceType: LoteEntityServiceType,
        expectedTerritoryOrNull: String? = null,
        now: Instant,
    ): VerifiedEntityTrust {
        try {
            leafCert.checkValidity(Date.from(now))
        } catch (failure: Exception) {
            throw LoteVerificationException(
                LoteRefusalReason.UNTRUSTED_ENTITY_CERTIFICATE,
                "entity leaf certificate is outside validity period at $now",
                failure,
            )
        }
        if (leafCert.basicConstraints >= 0) {
            throw LoteVerificationException(
                LoteRefusalReason.UNTRUSTED_ENTITY_CERTIFICATE,
                "entity leaf certificate must not have CA BasicConstraints=true",
            )
        }
        leafCert.keyUsage?.let { ku ->
            val canSign = ku[0] || ku[1]
            val isCaUsage = ku[5] || ku[6]
            if (!canSign || isCaUsage) {
                throw LoteVerificationException(
                    LoteRefusalReason.UNTRUSTED_ENTITY_CERTIFICATE,
                    "entity leaf certificate has invalid KeyUsage",
                )
            }
        }

        val candidateLotes: List<VerifiedLote> = if (expectedTerritoryOrNull != null) {
            val normalized = expectedTerritoryOrNull.uppercase()
            val lote = verifiedLotesByTerritory[normalized]
                ?: throw LoteVerificationException(
                    LoteRefusalReason.TERRITORY_MISMATCH,
                    "no verified LoTE loaded for territory $normalized",
                )
            listOf(lote)
        } else {
            verifiedLotesByTerritory.values.toList()
        }

        if (candidateLotes.isEmpty()) {
            throw LoteVerificationException(
                LoteRefusalReason.UNTRUSTED_ENTITY_CERTIFICATE,
                "no verified Member State LoTEs are loaded",
            )
        }

        var sawExpiredLote = false
        var sawWrongServiceType = false
        var sawInactiveStatus = false

        for (lote in candidateLotes) {
            if (!now.isBefore(lote.document.schemeInformation.nextUpdate)) {
                sawExpiredLote = true
                continue
            }
            for (entity in lote.document.trustedEntities) {
                // A-M1: one malformed entity certificate must not abort the evaluation of the others.
                val anchorCerts = runCatching { entity.certificatesDer.map(::parseX509Certificate) }.getOrNull() ?: continue
                if (!matchesEntityAnchors(leafCert, intermediateCerts, anchorCerts, now)) {
                    continue
                }
                if (entity.serviceType != expectedServiceType) {
                    sawWrongServiceType = true
                    continue
                }
                if (!entity.isGranted() || now.isBefore(entity.statusStartingTime)) {
                    sawInactiveStatus = true
                    continue
                }
                return VerifiedEntityTrust(
                    entity = entity,
                    schemeTerritory = lote.document.schemeInformation.schemeTerritory,
                    sourceLote = lote,
                    verifiedLeafCertificate = leafCert,
                )
            }
        }

        when {
            sawInactiveStatus -> throw LoteVerificationException(
                LoteRefusalReason.INACTIVE_SERVICE_STATUS,
                "matching trusted entity does not have active granted status at $now",
            )
            sawWrongServiceType -> throw LoteVerificationException(
                LoteRefusalReason.WRONG_SERVICE_TYPE,
                "certificate is trusted for another service type, not $expectedServiceType",
            )
            sawExpiredLote -> throw LoteVerificationException(
                LoteRefusalReason.EXPIRED_NEXT_UPDATE,
                "loaded LoTE has expired nextUpdate at $now",
            )
            else -> throw LoteVerificationException(
                LoteRefusalReason.UNTRUSTED_ENTITY_CERTIFICATE,
                "certificate does not chain to any trusted entity in loaded LoTEs",
            )
        }
    }

    private fun matchesEntityAnchors(
        leafCert: X509Certificate,
        intermediates: List<X509Certificate>,
        anchors: List<X509Certificate>,
        now: Instant,
    ): Boolean {
        // Direct certificate match (leaf cert itself published in the LoTE). A-H2: a directly
        // published leaf is still subject to the revocation policy (its issuer may be supplied as an
        // intermediate, another published certificate or a policy issuer certificate).
        if (anchors.any { it.encoded.contentEquals(leafCert.encoded) }) {
            try {
                TrustPathRevocation.checkPinnedCertificate(leafCert, intermediates + anchors, revocationPolicy, now)
            } catch (failure: TrustRevocationFailure) {
                throw LoteVerificationException(
                    LoteRefusalReason.SIGNER_REVOKED,
                    failure.message ?: "published entity certificate is revoked or lacks revocation evidence",
                    failure,
                )
            }
            return true
        }
        // Full X.509 PKIX path validation against the entity's published CA/trust-anchor certificates.
        return try {
            validatePkixPath(
                leaf = leafCert,
                intermediates = intermediates,
                trustAnchors = anchors,
                now = now,
                refusalReason = LoteRefusalReason.UNTRUSTED_ENTITY_CERTIFICATE,
                revocationPolicy = revocationPolicy,
            )
            true
        } catch (_: LoteVerificationException) {
            false
        }
    }
}

/**
 * TLS 1.3 HTTPS client for fetching EU LoTL and Member State LoTEs.
 * Enforces HTTPS-only transport (unless explicit loopback test override is enabled),
 * strict TLS 1.3, bounded 4 MiB response size, If-None-Match ETag caching, and fail-closed
 * behavior when unconfigured.
 */
class LoteHttpClient private constructor(
    private val httpClient: HttpClient?,
    private val requestTimeout: Duration,
    private val maxResponseBytes: Int,
    private val allowLoopbackHttpForTesting: Boolean,
    private val allowLoopbackForTest: Boolean,
) : AutoCloseable {
    private data class CachedEntry(val etag: String, val body: String)

    private val etagCacheLock = Any()
    private val etagCache: LinkedHashMap<URI, CachedEntry> =
        object : LinkedHashMap<URI, CachedEntry>(MAX_ETAG_CACHE_ENTRIES, 0.75f, true) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<URI, CachedEntry>?): Boolean =
                size > MAX_ETAG_CACHE_ENTRIES
        }

    constructor(
        sslContext: SSLContext,
        connectTimeout: Duration = Duration.ofSeconds(10),
        requestTimeout: Duration = Duration.ofSeconds(15),
        maxResponseBytes: Int = LOTE_MAX_RESPONSE_BYTES,
        allowLoopbackHttpForTesting: Boolean = false,
        allowLoopbackForTest: Boolean = false,
    ) : this(
        httpClient = HttpClient.newBuilder()
            .sslContext(sslContext)
            .sslParameters(
                SSLParameters().apply {
                    protocols = arrayOf("TLSv1.3")
                    endpointIdentificationAlgorithm = "HTTPS"
                },
            )
            .connectTimeout(connectTimeout)
            .followRedirects(HttpClient.Redirect.NEVER)
            .build(),
        requestTimeout = requestTimeout,
        maxResponseBytes = maxResponseBytes,
        allowLoopbackHttpForTesting = allowLoopbackHttpForTesting,
        allowLoopbackForTest = allowLoopbackForTest || allowLoopbackHttpForTesting,
    ) {
        require(maxResponseBytes in 1..LOTE_MAX_RESPONSE_BYTES) {
            "maxResponseBytes must be within 1..$LOTE_MAX_RESPONSE_BYTES"
        }
    }

    companion object {
        internal const val MAX_ETAG_CACHE_ENTRIES: Int = 64
        private val RFC9110_ETAG_PATTERN = Regex("""^(?:W/)?"[\x21\x23-\x7E]{0,250}"$""")

        fun unconfigured(): LoteHttpClient = LoteHttpClient(
            httpClient = null,
            requestTimeout = Duration.ofSeconds(15),
            maxResponseBytes = LOTE_MAX_RESPONSE_BYTES,
            allowLoopbackHttpForTesting = false,
            allowLoopbackForTest = false,
        )

        internal fun isValidRfc9110Etag(etag: String): Boolean =
            etag.length <= 256 && RFC9110_ETAG_PATTERN.matches(etag)
    }

    internal fun etagCacheSize(): Int = synchronized(etagCacheLock) { etagCache.size }

    fun fetch(uri: URI): LoteFetchResult {
        val client = httpClient ?: throw LoteVerificationException(
            LoteRefusalReason.HTTP_CLIENT_UNCONFIGURED,
            "LoteHttpClient is unconfigured (fail-closed)",
        )
        validateTransport(uri)

        val requestBuilder = HttpRequest.newBuilder(uri)
            .GET()
            .timeout(requestTimeout)
            .header("Accept", "$LOTE_MEDIA_TYPE, application/jose;q=0.9")

        val cached = synchronized(etagCacheLock) { etagCache[uri] }
        if (cached != null) {
            requestBuilder.header("If-None-Match", cached.etag)
        }

        val response = try {
            sendWithTotalDeadline(client, requestBuilder.build(), requestTimeout) { deadline ->
                boundedByteArrayBodyHandler(maxResponseBytes, deadline)
            }
        } catch (failure: Exception) {
            evictCache(uri)
            val oversized = findCause<XmlResponseTooLargeException>(failure)
            if (oversized != null) {
                throw LoteVerificationException(
                    LoteRefusalReason.RESPONSE_TOO_LARGE,
                    oversized.message ?: "LoTE response exceeded $maxResponseBytes bytes",
                    oversized,
                )
            }
            throw LoteVerificationException(
                LoteRefusalReason.HTTP_FETCH_FAILED,
                "failed to fetch LoTE from $uri",
                failure,
            )
        }

        if (uri.scheme.equals("https", ignoreCase = true)) {
            val negotiatedProtocol = response.sslSession().orElse(null)?.protocol
            if (negotiatedProtocol != "TLSv1.3") {
                evictCache(uri)
                throw LoteVerificationException(
                    LoteRefusalReason.INSECURE_TRANSPORT,
                    "LoTE server negotiated non-TLSv1.3 protocol: $negotiatedProtocol",
                )
            }
        }

        val status = response.statusCode()
        if (status == 304) {
            if (cached == null) {
                throw LoteVerificationException(
                    LoteRefusalReason.HTTP_FETCH_FAILED,
                    "received HTTP 304 without a cached LoTE for $uri",
                )
            }
            return LoteFetchResult(
                body = cached.body,
                etag = cached.etag,
                fromCache = true,
                statusCode = 304,
            )
        }
        if (status != 200) {
            evictCache(uri)
            throw LoteVerificationException(
                LoteRefusalReason.HTTP_FETCH_FAILED,
                "unexpected HTTP status $status fetching LoTE from $uri",
            )
        }
        val bodyBytes = response.body()
        val bodyText = String(bodyBytes, StandardCharsets.UTF_8)
        val rawEtag = response.headers().firstValue("etag").orElse(null)?.trim()
        val validEtag = rawEtag?.takeIf(::isValidRfc9110Etag)
        synchronized(etagCacheLock) {
            if (validEtag != null) {
                etagCache[uri] = CachedEntry(validEtag, bodyText)
            } else {
                etagCache.remove(uri)
            }
        }
        return LoteFetchResult(
            body = bodyText,
            etag = validEtag,
            fromCache = false,
            statusCode = 200,
        )
    }

    private fun evictCache(uri: URI) {
        synchronized(etagCacheLock) {
            etagCache.remove(uri)
        }
    }

    private fun validateTransport(uri: URI) {
        val scheme = uri.scheme?.lowercase()
        if (uri.userInfo != null || uri.rawQuery != null || uri.rawFragment != null) {
            throw LoteVerificationException(
                LoteRefusalReason.INSECURE_TRANSPORT,
                "LoTE URI must not contain userInfo, query, or fragment: $uri",
            )
        }
        val allowLoopback = allowLoopbackForTest || allowLoopbackHttpForTesting
        val schemeOk = scheme == "https" || (scheme == "http" && allowLoopbackHttpForTesting)
        if (!schemeOk) {
            throw LoteVerificationException(
                LoteRefusalReason.INSECURE_TRANSPORT,
                "LoTE fetch requires HTTPS (TLS 1.3); rejected URI: $uri",
            )
        }
        try {
            validateTrustPublicationHost(uri.host, allowLoopbackForTest = allowLoopback)
        } catch (failure: IllegalArgumentException) {
            throw LoteVerificationException(
                LoteRefusalReason.INSECURE_TRANSPORT,
                failure.message ?: "LoTE fetch rejected disallowed host in URI: $uri",
                failure,
            )
        }
        if (scheme == "http") {
            val bareHost = uri.host?.trim()?.removePrefix("[")?.removeSuffix("]")?.lowercase()
            val isLoopbackHost = bareHost == "127.0.0.1" || bareHost == "localhost" || bareHost == "::1"
            if (!isLoopbackHost) {
                throw LoteVerificationException(
                    LoteRefusalReason.INSECURE_TRANSPORT,
                    "Plain HTTP is only permitted for loopback testing; rejected URI: $uri",
                )
            }
        }
    }

    override fun close() {
        httpClient?.close()
    }
}

private val TERRITORY_PATTERN = Regex("^[A-Z]{2}$")
private val SUPPORTED_ALGORITHMS = setOf("ES256", "ES384", "RS256")
private val ALLOWED_JWS_HEADER_PARAMS = setOf("alg", "typ", "x5c", "sigT", "crit")
private val FORBIDDEN_JWS_HEADER_PARAMS = setOf("jwk", "jku", "x5u", "b64")
private val UNDERSTOOD_CRIT_EXTENSIONS = setOf("sigT")
private val STD_B64: Base64.Encoder = Base64.getEncoder()
private val STD_B64_DECODER: Base64.Decoder = Base64.getDecoder()

private val LOTE_P256_ORDER = BigInteger("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)
private val LOTE_P256_HALF_ORDER = LOTE_P256_ORDER.shiftRight(1)
private val LOTE_P384_ORDER = BigInteger(
    "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
    16,
)
private val LOTE_P384_HALF_ORDER = LOTE_P384_ORDER.shiftRight(1)

internal fun parseX509Certificate(der: ByteArray): X509Certificate = try {
    CertificateFactory.getInstance("X.509")
        .generateCertificate(ByteArrayInputStream(der.copyOf())) as X509Certificate
} catch (failure: Exception) {
    throw LoteVerificationException(LoteRefusalReason.UNTRUSTED_SIGNER_CHAIN, "invalid X.509 DER certificate", failure)
}

private fun validatePkixPath(
    leaf: X509Certificate,
    intermediates: List<X509Certificate>,
    trustAnchors: Collection<X509Certificate>,
    now: Instant,
    refusalReason: LoteRefusalReason,
    revocationPolicy: TrustRevocationPolicy = TrustRevocationPolicy.NONE,
    maxPathLength: Int = DEFAULT_ENTITY_MAX_PATH_LENGTH,
) {
    val anchorEncodedSet = trustAnchors.map { it.encoded.contentHashCode() to it.encoded }
    val isAnchor: (X509Certificate) -> Boolean = { candidate ->
        val hash = candidate.encoded.contentHashCode()
        anchorEncodedSet.any { (h, bytes) -> h == hash && bytes.contentEquals(candidate.encoded) }
    }

    val filteredIntermediates = mutableListOf<X509Certificate>()
    for (intermediate in intermediates) {
        if (isAnchor(intermediate)) continue
        if (intermediate.basicConstraints < 0) {
            throw LoteVerificationException(refusalReason, "intermediate certificate is not a CA")
        }
        intermediate.keyUsage?.let { ku ->
            if (!ku[5]) {
                throw LoteVerificationException(refusalReason, "intermediate CA lacks keyCertSign")
            }
        }
        filteredIntermediates += intermediate
    }

    // Verify every PKIX trust anchor is a valid CA at `now`.
    val effectiveDate = Date.from(now)
    val validAnchors = trustAnchors.filter { anchor ->
        anchor.basicConstraints >= 0 &&
            (anchor.keyUsage == null || anchor.keyUsage[5]) &&
            runCatching { anchor.checkValidity(effectiveDate) }.isSuccess
    }
    if (validAnchors.isEmpty()) {
        throw LoteVerificationException(refusalReason, "no valid CA trust anchor is available at $now")
    }

    val selector = X509CertSelector().apply { certificate = leaf }
    val certStore = CertStore.getInstance(
        "Collection",
        CollectionCertStoreParameters(listOf(leaf) + filteredIntermediates),
    )
    val builder = CertPathBuilder.getInstance("PKIX")
    val pkixParams = PKIXBuilderParameters(validAnchors.map { TrustAnchor(it, null) }.toSet(), selector).apply {
        date = Date.from(now)
        this.maxPathLength = maxPathLength
        addCertStore(certStore)
    }
    TrustPathRevocation.configure(pkixParams, builder, revocationPolicy)
    val built = try {
        builder.build(pkixParams) as PKIXCertPathBuilderResult
    } catch (failure: Exception) {
        throw LoteVerificationException(refusalReason, "PKIX certificate path validation failed", failure)
    }
    try {
        TrustPathRevocation.checkBuiltPath(built, revocationPolicy, now)
    } catch (failure: TrustRevocationFailure) {
        throw LoteVerificationException(
            if (refusalReason == LoteRefusalReason.UNTRUSTED_SIGNER_CHAIN) LoteRefusalReason.SIGNER_REVOKED else refusalReason,
            failure.message ?: "certificate path contains a revoked certificate",
            failure,
        )
    }
}

private const val DEFAULT_ENTITY_MAX_PATH_LENGTH: Int = 5

private fun decodeJwsSegment(segment: String, reason: LoteRefusalReason): ByteArray = try {
    decodeB64(segment)
} catch (failure: Exception) {
    throw LoteVerificationException(reason, "invalid base64url segment", failure)
}

private fun decodeStdBase64(value: String, reason: LoteRefusalReason): ByteArray = try {
    STD_B64_DECODER.decode(value)
} catch (failure: Exception) {
    throw LoteVerificationException(reason, "invalid base64 certificate encoding", failure)
}

private fun parseJsonObject(bytes: ByteArray, reason: LoteRefusalReason): ObjectNode {
    val node = try {
        JSON.readTree(bytes.copyOf())
    } catch (failure: Exception) {
        throw LoteVerificationException(reason, "malformed JSON", failure)
    }
    if (!node.isObject) {
        throw LoteVerificationException(reason, "expected JSON object")
    }
    return node as ObjectNode
}

private fun requiredObject(parent: ObjectNode, field: String): ObjectNode {
    val child = parent[field]
    if (child == null || !child.isObject) {
        throw LoteVerificationException(LoteRefusalReason.INVALID_PAYLOAD, "missing or non-object field: $field")
    }
    return child as ObjectNode
}

private fun requiredString(parent: ObjectNode, field: String, reason: LoteRefusalReason): String {
    val child = parent[field]
    if (child == null || !child.isString || child.asString().isBlank()) {
        throw LoteVerificationException(reason, "missing or blank string field: $field")
    }
    return child.asString()
}

private fun parseInstant(value: String, reason: LoteRefusalReason): Instant = try {
    Instant.parse(value)
} catch (failure: Exception) {
    throw LoteVerificationException(reason, "invalid ISO-8601 timestamp: $value", failure)
}

private fun decodeCertArray(array: ArrayNode, reason: LoteRefusalReason): List<ByteArray> {
    if (array.size() == 0) {
        throw LoteVerificationException(reason, "certificate array must not be empty")
    }
    return (0 until array.size()).map { idx ->
        val item = array[idx]
        if (!item.isString) {
            throw LoteVerificationException(reason, "certificate[$idx] must be a base64 string")
        }
        val der = decodeStdBase64(item.asString(), reason)
        // A-M1: strict DER: the bytes must parse as exactly one X.509 certificate whose canonical
        // re-encoding is byte-identical (no trailing garbage, no BER/indefinite lengths).
        val parsed = try {
            CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(der.copyOf())) as X509Certificate
        } catch (failure: Exception) {
            throw LoteVerificationException(reason, "certificate[$idx] is not a valid X.509 certificate", failure)
        }
        if (!parsed.encoded.contentEquals(der)) {
            throw LoteVerificationException(reason, "certificate[$idx] is not strict DER")
        }
        der
    }
}

private fun derToLowSP1363(der: ByteArray, order: BigInteger, halfOrder: BigInteger, componentBytes: Int): ByteArray {
    val sequence = ASN1Sequence.getInstance(der.copyOf())
    require(sequence.size() == 2) { "invalid ASN.1 ECDSA signature" }
    val r = ASN1Integer.getInstance(sequence.getObjectAt(0)).positiveValue
    var s = ASN1Integer.getInstance(sequence.getObjectAt(1)).positiveValue
    require(r.signum() > 0 && r < order && s.signum() > 0 && s < order) { "ECDSA signature out of curve order range" }
    if (s > halfOrder) {
        s = order.subtract(s)
    }
    return fixedUnsignedBytes(r, componentBytes) + fixedUnsignedBytes(s, componentBytes)
}

private fun checkLowSP1363(signature: ByteArray, order: BigInteger, halfOrder: BigInteger, componentBytes: Int) {
    if (signature.size != componentBytes * 2) {
        throw LoteVerificationException(
            LoteRefusalReason.INVALID_SIGNATURE,
            "expected ${componentBytes * 2}-byte P1363 ECDSA signature, got ${signature.size}",
        )
    }
    val r = BigInteger(1, signature.copyOfRange(0, componentBytes))
    val s = BigInteger(1, signature.copyOfRange(componentBytes, componentBytes * 2))
    if (r.signum() <= 0 || r >= order || s.signum() <= 0 || s >= order) {
        throw LoteVerificationException(LoteRefusalReason.INVALID_SIGNATURE, "ECDSA signature component out of range")
    }
    if (s > halfOrder) {
        throw LoteVerificationException(LoteRefusalReason.NON_CANONICAL_SIGNATURE, "high-S ECDSA signature rejected")
    }
}

private fun fixedUnsignedBytes(value: BigInteger, width: Int): ByteArray {
    val raw = value.toByteArray()
    return when {
        raw.size == width -> raw
        raw.size == width + 1 && raw[0] == 0.toByte() -> raw.copyOfRange(1, raw.size)
        raw.size < width -> ByteArray(width - raw.size) + raw
        else -> throw IllegalArgumentException("integer exceeds $width bytes")
    }
}
