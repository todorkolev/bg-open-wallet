package bg.openwallet.androidwallet

import java.security.cert.X509Certificate
import java.time.Duration
import java.time.Instant
import java.time.format.DateTimeParseException
import java.util.Base64
import java.util.Date

/** CA trust anchors extracted from a verified, current ETSI List of Trusted Entities. */
data class VerifiedLoteTrustList(
    val roots: List<X509Certificate>,
    val rootsByServiceType: Map<String, List<X509Certificate>>,
    val operatorName: String,
    val territory: String,
    val issuedAt: Instant,
    val nextUpdate: Instant,
    val sequenceNumber: Long,
)

/** The signed trust list was refused; the verifier stays (or becomes) "trust unconfigured". */
class LoteTrustListRejected(message: String, cause: Throwable? = null) : IllegalArgumentException(message, cause)

/**
 * Offline verifier for a signed ETSI List of Trusted Entities (shared by the wallet and verifier). The input is the compact JWS
 * (`typ: application/lote+jwt`, ES256) published by the trust-publication service. The loader:
 *
 * - accepts only `alg`, `typ`, `x5c`, `sigT` (and `crit: ["sigT"]`) header parameters,
 * - validates the `x5c` signer chain up to one of the pinned [operatorAnchors] at load time,
 * - verifies the ES256 JWS signature with the signer leaf,
 * - refuses lists issued in the future, past `next_update`, or with a sequence number older than
 *   the last accepted one (rollback),
 * - admits only `granted` trusted entities whose service type is in [admittedServiceTypes] and
 *   whose certificates are self-signed P-256 CA certificates with keyCertSign.
 *
 * An empty or absent operator anchor set never admits anything.
 */
class LoteTrustListVerifier(
    private val operatorAnchors: List<X509Certificate>,
    private val clock: () -> Instant = Instant::now,
    private val maxClockSkew: Duration = Duration.ofMinutes(5),
    private val admittedServiceTypes: Set<String> = DEFAULT_SERVICE_TYPES,
) {
    fun load(compactJws: String, lastAcceptedSequence: Long? = null): VerifiedLoteTrustList = try {
        verify(compactJws.trim(), lastAcceptedSequence)
    } catch (rejected: LoteTrustListRejected) {
        throw rejected
    } catch (error: IllegalArgumentException) {
        throw LoteTrustListRejected(error.message ?: "trust list is malformed", error)
    } catch (error: java.security.GeneralSecurityException) {
        throw LoteTrustListRejected("trust list signature or certificate is invalid", error)
    }

    private fun verify(jws: String, lastAcceptedSequence: Long?): VerifiedLoteTrustList {
        if (operatorAnchors.isEmpty()) throw LoteTrustListRejected("no trust list operator anchor is configured")
        require(jws.length <= MAX_JWS_CHARS) { "trust list exceeds the size limit" }
        val parts = jws.split('.')
        require(parts.size == 3 && parts.all { it.isNotEmpty() && BASE64URL.matches(it) }) { "trust list is not a compact JWS" }
        val header = obj(CanonicalJson.parse(Encoding.decodeBase64Url(parts[0]), "LoTE header"), "header")
        require(header.values.keys.all { it in ALLOWED_HEADER }) { "trust list header has an unsupported parameter" }
        require(text(header, "alg") == "ES256") { "trust list must be ES256-signed" }
        require(text(header, "typ") == LOTE_TYP) { "trust list typ is not $LOTE_TYP" }
        header.values["crit"]?.let { crit ->
            val names = (crit as? JsonArray)?.values?.map { (it as? JsonString)?.value }
            require(names != null && names.isNotEmpty() && names.all { it == "sigT" }) { "trust list crit is not understood" }
        }
        val now = clock()
        header.values["sigT"]?.let { require(!instant(it, "sigT").isAfter(now.plus(maxClockSkew))) { "trust list sigT is in the future" } }
        val x5c = (header.values["x5c"] as? JsonArray)?.values ?: throw LoteTrustListRejected("trust list x5c is absent")
        require(x5c.size in 1..4) { "trust list x5c length is out of bounds" }
        val signerChain = x5c.map { X509Certificates.parse(Base64.getDecoder().decode((it as JsonString).value)) }
        validateSignerChain(signerChain, now)
        val signature = Encoding.decodeBase64Url(parts[2])
        require(signature.size == 64) { "trust list ES256 signature must be 64 bytes" }
        val signingInput = "${parts[0]}.${parts[1]}".toByteArray(Charsets.US_ASCII)
        if (!EcdsaP1363.verify(signerChain.first().publicKey, signingInput, signature)) {
            throw LoteTrustListRejected("trust list signature is invalid")
        }

        val payload = obj(CanonicalJson.parse(Encoding.decodeBase64Url(parts[1]), "LoTE payload"), "payload")
        val scheme = obj(payload.values["list_and_scheme_information"], "list_and_scheme_information")
        val issuedAt = instant(scheme.values["list_issue_date_time"], "list_issue_date_time")
        val nextUpdate = instant(scheme.values["next_update"], "next_update")
        val sequence = (scheme.values["sequence_number"] as? JsonNumber)?.value ?: throw LoteTrustListRejected("sequence_number is absent")
        require(sequence >= 1) { "sequence_number must be positive" }
        require(issuedAt.isBefore(nextUpdate)) { "trust list next_update precedes its issue time" }
        if (issuedAt.isAfter(now.plus(maxClockSkew))) throw LoteTrustListRejected("trust list is issued in the future")
        if (!now.isBefore(nextUpdate)) throw LoteTrustListRejected("trust list is expired (next_update has passed)")
        if (lastAcceptedSequence != null && sequence < lastAcceptedSequence) {
            throw LoteTrustListRejected("trust list sequence_number rolls back")
        }
        val entities = (payload.values["trusted_entities"] as? JsonArray)?.values ?: throw LoteTrustListRejected("trusted_entities is absent")
        require(entities.size <= MAX_ENTITIES) { "trust list has too many entities" }
        val roots = LinkedHashMap<String, X509Certificate>()
        val byType = LinkedHashMap<String, MutableList<X509Certificate>>()
        for (entityValue in entities) {
            val entity = obj(entityValue, "trusted entity")
            if (etsiIdentifier(text(entity, "service_status")) != GRANTED) continue
            val serviceType = etsiIdentifier(text(entity, "service_type")) ?: continue
            if (serviceType !in admittedServiceTypes) continue
            if (instant(entity.values["status_starting_time"], "status_starting_time").isAfter(now.plus(maxClockSkew))) continue
            val certificates = (entity.values["certificates"] as? JsonArray)?.values.orEmpty()
            for (encoded in certificates) {
                val certificate = X509Certificates.parse(Base64.getDecoder().decode((encoded as? JsonString)?.value ?: continue))
                if (isUsableCa(certificate, now)) {
                    val fingerprint = Encoding.lowercaseHex(Encoding.sha256(certificate.encoded))
                    roots[fingerprint] = certificate
                    byType.getOrPut(serviceType) { mutableListOf() }.add(certificate)
                }
            }
        }
        return VerifiedLoteTrustList(
            roots = roots.values.toList(),
            rootsByServiceType = byType.mapValues { it.value.distinct() },
            operatorName = text(scheme, "scheme_operator_name"),
            territory = text(scheme, "scheme_territory"),
            issuedAt = issuedAt,
            nextUpdate = nextUpdate,
            sequenceNumber = sequence,
        )
    }

    private fun validateSignerChain(chain: List<X509Certificate>, now: Instant) {
        val at = Date.from(now)
        val leaf = chain.first()
        leaf.checkValidity(at)
        X509Certificates.requireP256(leaf.publicKey)
        require(leaf.keyUsage?.getOrNull(0) == true) { "trust list signer lacks digitalSignature" }
        for (i in 0 until chain.lastIndex) {
            val issuer = chain[i + 1]
            issuer.checkValidity(at)
            require(issuer.basicConstraints >= 0 && issuer.keyUsage?.getOrNull(5) == true) { "trust list signer chain has a non-CA issuer" }
            require(chain[i].issuerX500Principal == issuer.subjectX500Principal) { "trust list signer chain is broken" }
            chain[i].verify(issuer.publicKey)
        }
        val top = chain.last()
        val anchored = operatorAnchors.any { anchor ->
            runCatching {
                anchor.checkValidity(at)
                if (top.encoded.contentEquals(anchor.encoded)) return@runCatching true
                require(top.issuerX500Principal == anchor.subjectX500Principal)
                require(anchor.basicConstraints >= 0 && anchor.keyUsage?.getOrNull(5) == true)
                top.verify(anchor.publicKey)
                true
            }.getOrDefault(false)
        }
        if (!anchored) throw LoteTrustListRejected("trust list signer does not chain to a pinned operator anchor")
    }

    private fun isUsableCa(certificate: X509Certificate, now: Instant): Boolean = runCatching {
        certificate.checkValidity(Date.from(now))
        X509Certificates.requireP256(certificate.publicKey)
        require(certificate.basicConstraints >= 0 && certificate.keyUsage?.getOrNull(5) == true)
        require(certificate.subjectX500Principal == certificate.issuerX500Principal)
        require(!certificate.hasUnsupportedCriticalExtension())
        certificate.verify(certificate.publicKey)
        true
    }.getOrDefault(false)

    /** ETSI identifiers are `http`-scheme URIs used purely as names; compare them without the scheme. */
    private fun etsiIdentifier(value: String): String? {
        val parts = value.split("://", limit = 2)
        return if (parts.size == 2 && parts[0] == "http") parts[1] else null
    }

    private fun obj(value: JsonValue?, label: String): JsonObject = value as? JsonObject ?: throw LoteTrustListRejected("$label must be a JSON object")

    private fun text(obj: JsonObject, key: String): String =
        (obj.values[key] as? JsonString)?.value ?: throw LoteTrustListRejected("$key must be a string")

    private fun instant(value: JsonValue?, label: String): Instant = try {
        Instant.parse((value as? JsonString)?.value ?: throw LoteTrustListRejected("$label must be a date-time string"))
    } catch (error: DateTimeParseException) {
        throw LoteTrustListRejected("$label is not an RFC 3339 date-time", error)
    }

    companion object {
        const val LOTE_TYP = "application/lote+jwt"
        /** Scheme-less ETSI identifiers (see [etsiIdentifier]). */
        const val GRANTED = "uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted"
        const val PID_ISSUANCE = "uri.etsi.org/TrstSvc/Svctype/PID/Issuance"
        const val EAA_Q = "uri.etsi.org/TrstSvc/Svctype/EAA/Q"
        const val EAA_PUB = "uri.etsi.org/TrstSvc/Svctype/EAA/Pub"
        const val EAA_NON_Q = "uri.etsi.org/TrstSvc/Svctype/EAA/NonQ"
        /** Relying-party access-certificate issuers: the CAs behind ISO/IEC 18013-5 reader certificates. */
        const val WRPAC_ISSUANCE = "uri.etsi.org/TrstSvc/Svctype/WRPAC/Issuance"
        /** Issuers of mdoc credentials (IACA roots for Document Signers). */
        val DEFAULT_SERVICE_TYPES = setOf(PID_ISSUANCE, EAA_Q, EAA_PUB, EAA_NON_Q)
        private const val MAX_JWS_CHARS = 1024 * 1024
        private const val MAX_ENTITIES = 512
        private val ALLOWED_HEADER = setOf("alg", "typ", "x5c", "sigT", "crit")
        private val BASE64URL = Regex("^[A-Za-z0-9_-]+$")

        /** Parses pinned operator anchors (one Base64 DER certificate per line, `#` comments allowed). */
        fun parseAnchors(text: String): List<X509Certificate> = text
                .lineSequence()
                .map { line -> line.filterNot(Char::isWhitespace) }
                .filter { it.isNotEmpty() && !it.startsWith("#") }
                .map { X509Certificates.parse(Base64.getDecoder().decode(it)) }
                .toList()
    }
}
