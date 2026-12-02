package bg.openwallet.trustpublication

import java.io.ByteArrayInputStream
import java.net.URI
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Duration
import java.time.Instant
import javax.net.ssl.SSLContext

/** Why an EU trust-chain resolution failed (B-H2). */
enum class EuTrustChainFailure {
    /** The configured Official Journal URL is not listed in the LOTL SchemeInformationURI: new OJ pins are needed. */
    OJ_URL_NOT_LISTED,
    TOO_MANY_PIVOTS,
    PIVOT_FETCH_FAILED,
    PIVOT_INVALID,
    LOTL_INVALID,
    TERRITORY_POINTER_MISSING,
    TERRITORY_POINTER_AMBIGUOUS,
    MEMBER_STATE_FETCH_FAILED,
    MEMBER_STATE_TSL_INVALID,
}

class EuTrustChainException(
    val failure: EuTrustChainFailure,
    message: String,
    cause: Throwable? = null,
) : RuntimeException("$failure: $message", cause)

/** A pivot LOTL that was verified while walking from the OJ-published keys to the current LOTL keys. */
data class VerifiedLotlPivot(
    val location: String,
    val sequenceNumber: Long,
    val signerSubject: String,
    val sha256DigestHex: String,
)

/** Current EU LOTL verified against the OJ pins (directly or through the pivot chain). */
data class VerifiedEuLotl(
    val lotl: VerifiedXmlTsl,
    val pivots: List<VerifiedLotlPivot>,
    /** Signing certificates announced by the verified LOTL's EU self-pointer (the next trusted key set). */
    val announcedSigningCertificates: List<X509Certificate>,
)

/** EU LOTL → member-state trusted list (e.g. TSL_BG). */
data class ResolvedEuTrustChain(
    val euLotl: VerifiedEuLotl,
    val territory: String,
    val memberStatePointer: XmlTslPointer,
    val memberStateTsl: VerifiedXmlTsl,
)

/**
 * B-H2: ETSI TS 119 615 style trust-chain resolution: EU LOTL authenticated with the keys published in the
 * Official Journal (OJ), following the pivot LOTLs listed in `SchemeInformationURI` when the LOTL signing keys
 * changed after that OJ publication, then the member-state TSL authenticated with the certificates of its
 * LOTL pointer.
 */
object EuTrustChainResolver {
    /** Default pattern of EU pivot LOTL locations. */
    val DEFAULT_PIVOT_PATTERN: Regex = Regex("^https://ec\\.europa\\.eu/tools/lotl/eu-lotl-pivot-(\\d+)\\.xml$")

    /** OJ C/2026/1944 publication of the EU LOTL signing certificates. */
    const val OJ_2026_1944_URL: String = "https://eur-lex.europa.eu/eli/C/2026/1944/oj"

    const val MAX_PIVOTS: Int = 32

    /**
     * Verifies [lotlBytes] as the current EU LOTL.
     *
     * Pivots listed in `SchemeInformationURI` *before* [ojUrl] (newest first) are fetched and verified oldest
     * first: each is verified with the current trusted key set (starting with [ojCertificates]), and its EU
     * self-pointer certificates become the trusted set for the next. The URIs come from the still-unverified
     * LOTL, but nothing derived from them is trusted unless the final signature over [lotlBytes] verifies.
     */
    fun verifyEuLotl(
        lotlBytes: ByteArray,
        ojUrl: String,
        ojCertificates: List<X509Certificate>,
        fetch: (URI) -> ByteArray,
        now: Instant,
        revocationPolicy: TrustRevocationPolicy = TrustRevocationPolicy.NONE,
        pivotPattern: Regex = DEFAULT_PIVOT_PATTERN,
        sequenceStore: XmlTslSequenceStore? = null,
    ): VerifiedEuLotl {
        require(ojCertificates.isNotEmpty()) { "ojCertificates must not be empty" }
        val unverified = try {
            EtsiTs119612XmlLotl.parseXmlTslUnverified(lotlBytes)
        } catch (failure: XmlTslVerificationException) {
            throw EuTrustChainException(EuTrustChainFailure.LOTL_INVALID, "LOTL is not a well-formed ETSI TS 119 612 list", failure)
        }
        val uris = unverified.schemeInformation.schemeInformationUris
        val ojIndex = uris.indexOf(ojUrl)
        if (ojIndex < 0) {
            throw EuTrustChainException(EuTrustChainFailure.OJ_URL_NOT_LISTED, "LOTL does not reference the configured OJ publication")
        }
        val pivotLocations = uris.subList(0, ojIndex).filter { pivotPattern.matches(it) }.reversed()
        if (pivotLocations.size > MAX_PIVOTS) {
            throw EuTrustChainException(EuTrustChainFailure.TOO_MANY_PIVOTS, "LOTL lists ${pivotLocations.size} pivots")
        }

        var trusted = ojCertificates
        var lastSequence = 0L
        val pivots = mutableListOf<VerifiedLotlPivot>()
        for (location in pivotLocations) {
            val bytes = try {
                fetch(URI(location))
            } catch (failure: Exception) {
                throw EuTrustChainException(EuTrustChainFailure.PIVOT_FETCH_FAILED, "failed to fetch pivot $location", failure)
            }
            val pivot = try {
                // Pivots are historical: their NextUpdate has passed, but their signature must still verify.
                EtsiTs119612XmlLotl.verifyXmlTsl(bytes, trusted, now, allowExpiredForInspection = true, revocationPolicy = revocationPolicy)
            } catch (failure: XmlTslVerificationException) {
                throw EuTrustChainException(EuTrustChainFailure.PIVOT_INVALID, "pivot $location failed verification (${failure.reason})", failure)
            }
            requireEuLotl(pivot, EuTrustChainFailure.PIVOT_INVALID, location)
            val sequence = pivot.document.schemeInformation.tslSequenceNumber
            if (sequence <= lastSequence) {
                throw EuTrustChainException(EuTrustChainFailure.PIVOT_INVALID, "pivot $location sequence $sequence is not increasing")
            }
            lastSequence = sequence
            val announced = announcedSigners(pivot)
            if (announced.isEmpty()) {
                throw EuTrustChainException(EuTrustChainFailure.PIVOT_INVALID, "pivot $location announces no LOTL signing certificates")
            }
            pivots += VerifiedLotlPivot(location, sequence, pivot.signerCertificate.subjectX500Principal.name, pivot.sha256DigestHex)
            trusted = announced
        }

        val previous = readHighWaterMark(sequenceStore, XmlTslSequenceStore.EU_LOTL_KEY, EuTrustChainFailure.LOTL_INVALID)
        val lotl = try {
            EtsiTs119612XmlLotl.verifyXmlTsl(
                lotlBytes, trusted, now,
                previousSequenceNumber = previous?.sequenceNumber,
                previousDigestSha256 = previous?.sha256DigestHex,
                revocationPolicy = revocationPolicy,
            )
        } catch (failure: XmlTslVerificationException) {
            throw EuTrustChainException(EuTrustChainFailure.LOTL_INVALID, "EU LOTL failed verification (${failure.reason})", failure)
        }
        requireEuLotl(lotl, EuTrustChainFailure.LOTL_INVALID, "EU LOTL")
        if (lotl.document.schemeInformation.tslSequenceNumber <= lastSequence) {
            throw EuTrustChainException(EuTrustChainFailure.LOTL_INVALID, "EU LOTL sequence is not newer than its last pivot")
        }
        recordHighWaterMark(sequenceStore, XmlTslSequenceStore.EU_LOTL_KEY, lotl, EuTrustChainFailure.LOTL_INVALID)
        return VerifiedEuLotl(lotl, pivots, announcedSigners(lotl))
    }

    /** Fetches and verifies the member-state TSL for [territory] using the certificates of its verified LOTL pointer. */
    fun resolveMemberState(
        euLotl: VerifiedEuLotl,
        territory: String,
        fetch: (URI) -> ByteArray,
        now: Instant,
        revocationPolicy: TrustRevocationPolicy = TrustRevocationPolicy.NONE,
        sequenceStore: XmlTslSequenceStore? = null,
    ): ResolvedEuTrustChain {
        require(territory.matches(Regex("^[A-Z]{2}$")) && territory != "EU") { "territory must be an ISO 3166-1 alpha-2 member-state code" }
        val pointers = euLotl.lotl.document.schemeInformation.pointersForTerritory(territory).filter { it.isXmlTsl() }
        val pointer = when (pointers.size) {
            0 -> throw EuTrustChainException(EuTrustChainFailure.TERRITORY_POINTER_MISSING, "EU LOTL has no XML TSL pointer for $territory")
            1 -> pointers.single()
            else -> throw EuTrustChainException(EuTrustChainFailure.TERRITORY_POINTER_AMBIGUOUS, "EU LOTL has ${pointers.size} XML pointers for $territory")
        }
        val signers = pointer.certificates()
        if (signers.isEmpty()) {
            throw EuTrustChainException(EuTrustChainFailure.TERRITORY_POINTER_MISSING, "pointer for $territory lists no signing certificates")
        }
        val location = try {
            URI(pointer.tslLocation)
        } catch (failure: Exception) {
            throw EuTrustChainException(EuTrustChainFailure.MEMBER_STATE_FETCH_FAILED, "invalid TSLLocation for $territory", failure)
        }
        val bytes = try {
            fetch(location)
        } catch (failure: Exception) {
            throw EuTrustChainException(EuTrustChainFailure.MEMBER_STATE_FETCH_FAILED, "failed to fetch $location", failure)
        }
        val previous = readHighWaterMark(sequenceStore, territory, EuTrustChainFailure.MEMBER_STATE_TSL_INVALID)
        val tsl = try {
            EtsiTs119612XmlLotl.verifyXmlTsl(
                bytes, signers, now,
                previousSequenceNumber = previous?.sequenceNumber,
                previousDigestSha256 = previous?.sha256DigestHex,
                revocationPolicy = revocationPolicy,
            )
        } catch (failure: XmlTslVerificationException) {
            throw EuTrustChainException(EuTrustChainFailure.MEMBER_STATE_TSL_INVALID, "$territory TSL failed verification (${failure.reason})", failure)
        }
        val info = tsl.document.schemeInformation
        if (info.schemeTerritory != territory || info.tslType != LoteListTypes.MEMBER_STATE_LOTE) {
            throw EuTrustChainException(
                EuTrustChainFailure.MEMBER_STATE_TSL_INVALID,
                "$territory TSL has territory ${info.schemeTerritory} and type ${info.tslType}",
            )
        }
        recordHighWaterMark(sequenceStore, territory, tsl, EuTrustChainFailure.MEMBER_STATE_TSL_INVALID)
        return ResolvedEuTrustChain(euLotl, territory, pointer, tsl)
    }

    /** EU LOTL (OJ pins + pivots) → member-state TSL (default `BG`, i.e. TSL_BG). */
    fun resolveEuTrustChain(
        lotlBytes: ByteArray,
        ojUrl: String,
        ojCertificates: List<X509Certificate>,
        fetch: (URI) -> ByteArray,
        now: Instant,
        territory: String = "BG",
        revocationPolicy: TrustRevocationPolicy = TrustRevocationPolicy.NONE,
        pivotPattern: Regex = DEFAULT_PIVOT_PATTERN,
        sequenceStore: XmlTslSequenceStore? = null,
    ): ResolvedEuTrustChain = resolveMemberState(
        verifyEuLotl(lotlBytes, ojUrl, ojCertificates, fetch, now, revocationPolicy, pivotPattern, sequenceStore),
        territory,
        fetch,
        now,
        revocationPolicy,
        sequenceStore,
    )

    /**
     * B-C2: HTTPS fetcher applying TLS 1.3 by default and TLS 1.2 (ECDHE-GCM) only for the allowlisted state
     * hosts such as `crc.bg` (TSL_BG), with SSRF checks, no redirects and a bounded body.
     */
    fun httpsFetcher(
        sslContext: SSLContext = SSLContext.getDefault(),
        requestTimeout: Duration = Duration.ofSeconds(30),
        maxResponseBytes: Int = XML_TSL_MAX_RESPONSE_BYTES,
        allowLoopbackForTest: Boolean = false,
        policyForHost: (String) -> TlsTransportPolicy = ::defaultPolicyForHost,
    ): (URI) -> ByteArray = { uri ->
        val policy = policyForHost(uri.host ?: "")
        EtsiTs119612XmlLotl.createHttpClient(policy, sslContext).use { client ->
            EtsiTs119612XmlLotl.fetchPublicEuLotl(client, uri, requestTimeout, maxResponseBytes, allowLoopbackForTest, policy)
        }
    }

    /** TLS 1.2 AEAD only for allowlisted state hosts; everything else (incl. ec.europa.eu) TLS 1.3 only. */
    fun defaultPolicyForHost(host: String): TlsTransportPolicy =
        if (host.lowercase() in TlsTransportPolicies.TLS12_AEAD_ALLOWED_HOSTS) TlsTransportPolicy.TLS_1_2_AEAD_OR_1_3 else TlsTransportPolicy.TLS_1_3_ONLY

    /** Parses a PEM bundle of OJ-published LOTL signing certificates (strict DER per certificate). */
    fun parsePemCertificates(pem: String): List<X509Certificate> {
        val blocks = Regex("-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\\s]+)-----END CERTIFICATE-----").findAll(pem).toList()
        require(blocks.isNotEmpty()) { "no PEM certificates found" }
        val factory = CertificateFactory.getInstance("X.509")
        return blocks.map { block ->
            val der = java.util.Base64.getMimeDecoder().decode(block.groupValues[1])
            val cert = factory.generateCertificate(ByteArrayInputStream(der)) as X509Certificate
            require(cert.encoded.contentEquals(der)) { "certificate is not strict DER" }
            cert
        }
    }

    /** L3: last accepted mark for [listKey]; an unreadable store fails closed. */
    private fun readHighWaterMark(store: XmlTslSequenceStore?, listKey: String, failure: EuTrustChainFailure): XmlTslHighWaterMark? {
        if (store == null) return null
        return try {
            store.get(listKey)
        } catch (error: Exception) {
            throw EuTrustChainException(failure, "$listKey sequence high-water mark is unavailable (fail-closed)", error)
        }
    }

    /** L3: atomically advances the mark for [listKey]; a concurrent newer acceptance surfaces as a rollback. */
    private fun recordHighWaterMark(store: XmlTslSequenceStore?, listKey: String, verified: VerifiedXmlTsl, failure: EuTrustChainFailure) {
        if (store == null) return
        try {
            store.advance(listKey, XmlTslHighWaterMark(verified.document.schemeInformation.tslSequenceNumber, verified.sha256DigestHex))
        } catch (error: XmlTslVerificationException) {
            throw EuTrustChainException(failure, "$listKey list failed verification (${error.reason})", error)
        } catch (error: Exception) {
            throw EuTrustChainException(failure, "$listKey sequence high-water mark could not be persisted (fail-closed)", error)
        }
    }

    private fun announcedSigners(verified: VerifiedXmlTsl): List<X509Certificate> =
        verified.document.schemeInformation.euLotlPivotPointers().flatMap { it.certificates() }.distinctBy { it.encoded.toList() }

    private fun requireEuLotl(verified: VerifiedXmlTsl, failure: EuTrustChainFailure, what: String) {
        val info = verified.document.schemeInformation
        if (info.schemeTerritory != "EU" || info.tslType != LoteListTypes.EU_LOTL) {
            throw EuTrustChainException(failure, "$what is not an EU list of trusted lists (${info.schemeTerritory}, ${info.tslType})")
        }
    }
}
