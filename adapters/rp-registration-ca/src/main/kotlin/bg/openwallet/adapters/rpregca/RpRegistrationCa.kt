package bg.openwallet.adapters.rpregca

import org.bouncycastle.asn1.ASN1Encodable
import org.bouncycastle.asn1.ASN1InputStream
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1Null
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1OctetString
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.ASN1String
import org.bouncycastle.asn1.DERPrintableString
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.DERUTF8String
import org.bouncycastle.asn1.pkcs.RSASSAPSSparams
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.X500NameBuilder
import org.bouncycastle.asn1.x500.style.BCStyle
import org.bouncycastle.asn1.x500.style.IETFUtils
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.CRLDistPoint
import org.bouncycastle.asn1.x509.CRLNumber
import org.bouncycastle.asn1.x509.DistributionPoint
import org.bouncycastle.asn1.x509.DistributionPointName
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.asn1.x509.qualified.ETSIQCObjectIdentifiers
import org.bouncycastle.asn1.x509.qualified.QCStatement
import org.bouncycastle.cert.X509v2CRLBuilder
import org.bouncycastle.cert.X509v3CertificateBuilder
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.ContentSigner
import org.bouncycastle.operator.DefaultSignatureAlgorithmIdentifierFinder
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder
import org.bouncycastle.pkcs.PKCS10CertificationRequest
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPair
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509CRL
import java.security.cert.X509Certificate
import java.security.interfaces.ECKey
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.time.Duration
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.Date
import java.util.Locale

/**
 * Profile identifier placed in the WRPRC ExtendedKeyUsage. This is a CONFIGURABLE profile OID of
 * this deployment, not an officially registered "WRPRC EKU": `0.4.0.194112.1.4` is the
 * ETSI EN 319 411-2 QCP-w certificate-policy arc and must not be presented as a standardised
 * WRPRC key purpose. Replace it with the officially assigned identifier once ETSI TS 119 411-8 /
 * the Commission implementing acts publish one.
 */
const val WRPRC_EKU_OID: String = "0.4.0.194112.1.4"

/**
 * Profile identifier carried in the ETSI EN 319 412-5 `id-etsi-qcs-QcType` statement to mark a
 * WRPRC. CONFIGURABLE deployment profile OID under the ETSI QcType arc; it is not an officially
 * registered QcType value.
 */
const val WRPRC_QC_TYPE_OID: String = "0.4.0.1862.1.6.4"

/**
 * Private-arc (PEN placeholder) extension OID encoding RP identifier, entitlements, and intended
 * uses. CONFIGURABLE deployment profile identifier; not a standardised extension.
 */
const val WRPRC_ENTITLEMENTS_EXTENSION_OID: String = "1.3.6.1.4.1.55555.25.1"

private const val EC_PUBLIC_KEY_OID = "1.2.840.10045.2.1"
private const val RSA_PUBLIC_KEY_OID = "1.2.840.113549.1.1.1"
private const val RSASSA_PSS_OID = "1.2.840.113549.1.1.10"
private const val ID_MGF1_OID = "1.2.840.113549.1.1.8"
private const val MIN_RSA_KEY_BITS = 3072
private const val MAX_VALIDITY_DAYS = 365L
private val MAX_REVOCATION_CLOCK_SKEW: Duration = Duration.ofMinutes(5)
private const val MAX_CSR_DER_BYTES = 32 * 1024
private const val MAX_REGISTRATION_LIST_ENTRIES = 64
private const val MAX_REGISTRATION_ENTRY_LENGTH = 256
private const val DEFAULT_CRL_DISTRIBUTION_POINT = "https://ca.rpreg.bg-open-wallet.eu/wrprc/crl.der"

private val APPROVED_PSS_HASH_LENGTHS = mapOf(
    "2.16.840.1.101.3.4.2.1" to 32, // SHA-256
    "2.16.840.1.101.3.4.2.2" to 48, // SHA-384
    "2.16.840.1.101.3.4.2.3" to 64, // SHA-512
)

private val ALLOWED_SIGNATURE_ALGORITHM_OIDS = setOf(
    "1.2.840.10045.4.3.2", // ecdsa-with-SHA256
    "1.2.840.10045.4.3.3", // ecdsa-with-SHA384
    "1.2.840.10045.4.3.4", // ecdsa-with-SHA512
    "1.2.840.113549.1.1.11", // sha256WithRSAEncryption
    "1.2.840.113549.1.1.12", // sha384WithRSAEncryption
    "1.2.840.113549.1.1.13", // sha512WithRSAEncryption
    RSASSA_PSS_OID, // id-RSASSA-PSS
)

private val NIST_P256_SPEC: ECParameterSpec = loadNamedEcSpec("secp256r1")
private val NIST_P384_SPEC: ECParameterSpec = loadNamedEcSpec("secp384r1")
private val BC_PROVIDER: BouncyCastleProvider = BouncyCastleProvider()

private fun loadNamedEcSpec(curveName: String): ECParameterSpec =
    AlgorithmParameters.getInstance("EC").apply {
        init(ECGenParameterSpec(curveName))
    }.getParameterSpec(ECParameterSpec::class.java)

private fun matchesEcSpec(actual: ECParameterSpec, expected: ECParameterSpec): Boolean =
    actual.curve == expected.curve &&
        actual.generator == expected.generator &&
        actual.order == expected.order &&
        actual.cofactor == expected.cofactor

private val ISO_COUNTRIES: Set<String> = Locale.getISOCountries().toSet()
private val RP_ID_PATTERN = Regex("^[A-Za-z0-9:._-]{3,128}$")

/**
 * Cryptographic signing backend for the WRPRC Certificate Authority.
 * Production deployments plug in a PKCS#11 HSM implementation; tests use [InMemoryCaSigningBackend].
 */
interface CaSigningBackend {
    fun sign(algorithm: String, data: ByteArray): ByteArray
    fun certificateChain(): List<X509Certificate>
}

/**
 * In-memory CA signing backend suitable for testing and isolated validation.
 * Supports EC P-256, EC P-384, and RSA >= 3072 CA keys.
 */
class InMemoryCaSigningBackend(
    private val privateKey: PrivateKey,
    private val chain: List<X509Certificate>,
) : CaSigningBackend {
    init {
        require(chain.isNotEmpty()) { "CA certificate chain must not be empty" }
        validateKeyStrength(chain.first().publicKey)
    }

    override fun sign(algorithm: String, data: ByteArray): ByteArray =
        Signature.getInstance(algorithm).run {
            initSign(privateKey)
            update(data)
            sign()
        }

    override fun certificateChain(): List<X509Certificate> = chain.toList()

    companion object {
        fun createSelfSigned(
            keyPair: KeyPair,
            subjectDn: String,
            notBefore: Instant,
            notAfter: Instant,
            random: SecureRandom = SecureRandom(),
        ): InMemoryCaSigningBackend {
            validateKeyStrength(keyPair.public)
            val sigAlg = defaultSignatureAlgorithmFor(keyPair.private)
            val issuerName = X500Name(subjectDn)
            val spki = SubjectPublicKeyInfo.getInstance(keyPair.public.encoded)
            val extUtils = JcaX509ExtensionUtils()
            val ski = extUtils.createSubjectKeyIdentifier(spki)
            val builder = X509v3CertificateBuilder(
                issuerName,
                generateSerial(random),
                Date.from(notBefore.truncatedTo(ChronoUnit.SECONDS)),
                Date.from(notAfter.truncatedTo(ChronoUnit.SECONDS)),
                issuerName,
                spki,
            )
            builder.addExtension(Extension.basicConstraints, true, BasicConstraints(0))
            builder.addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign))
            builder.addExtension(Extension.subjectKeyIdentifier, false, ski)
            builder.addExtension(Extension.authorityKeyIdentifier, false, AuthorityKeyIdentifier(ski.keyIdentifier))
            val signer = object : ContentSigner {
                private val out = ByteArrayOutputStream()
                private val algId = DefaultSignatureAlgorithmIdentifierFinder().find(sigAlg)
                override fun getAlgorithmIdentifier(): AlgorithmIdentifier = algId
                override fun getOutputStream(): ByteArrayOutputStream = out
                override fun getSignature(): ByteArray = Signature.getInstance(sigAlg).run {
                    initSign(keyPair.private)
                    update(out.toByteArray())
                    sign()
                }
            }
            val cert = parseCertificate(builder.build(signer).encoded)
            cert.verify(cert.publicKey)
            return InMemoryCaSigningBackend(keyPair.private, listOf(cert))
        }
    }
}

class RpRegistrationRequest(
    val rpIdentifier: String,
    val legalName: String,
    val countryCode: String,
    val entitlements: List<String>,
    val intendedUses: List<String>,
    pkcs10CsrDer: ByteArray,
    val validityDays: Long,
) {
    private val storedCsrDer: ByteArray = pkcs10CsrDer.copyOf()

    val pkcs10CsrDer: ByteArray
        get() = storedCsrDer.copyOf()

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is RpRegistrationRequest) return false
        return rpIdentifier == other.rpIdentifier &&
            legalName == other.legalName &&
            countryCode == other.countryCode &&
            entitlements == other.entitlements &&
            intendedUses == other.intendedUses &&
            validityDays == other.validityDays &&
            storedCsrDer.contentEquals(other.storedCsrDer)
    }

    override fun hashCode(): Int {
        var result = rpIdentifier.hashCode()
        result = 31 * result + legalName.hashCode()
        result = 31 * result + countryCode.hashCode()
        result = 31 * result + entitlements.hashCode()
        result = 31 * result + intendedUses.hashCode()
        result = 31 * result + validityDays.hashCode()
        result = 31 * result + storedCsrDer.contentHashCode()
        return result
    }
}

enum class RevocationReason(val code: Int) {
    UNSPECIFIED(0),
    KEY_COMPROMISE(1),
    CA_COMPROMISE(2),
    AFFILIATION_CHANGED(3),
    SUPERSEDED(4),
    CESSATION_OF_OPERATION(5),
    CERTIFICATE_HOLD(6),
    PRIVILEGE_WITHDRAWN(9),
}

enum class RpCaRefusal {
    INVALID_REQUEST,
    INVALID_COUNTRY_CODE,
    EMPTY_ENTITLEMENTS,
    EMPTY_INTENDED_USES,
    INVALID_VALIDITY_PERIOD,
    INVALID_CSR,
    INVALID_CSR_SIGNATURE,
    WEAK_PUBLIC_KEY,
    CA_KEY_REUSE,
    UNKNOWN_SERIAL,
    ALREADY_REVOKED,
    INVALID_SIGNATURE,
    ISSUER_MISMATCH,
    CERTIFICATE_EXPIRED,
    CERTIFICATE_NOT_YET_VALID,
    CERTIFICATE_REVOKED,
    INVALID_CRL,
    INVALID_EXTENSIONS,
    MISSING_WRPRC_DATA,
    STATE_PERSISTENCE_FAILED,
    CRL_REQUIRED,
}

class RpRegistrationCaException(
    val refusal: RpCaRefusal,
    message: String,
    cause: Throwable? = null,
) : RuntimeException(message, cause)

data class IssuedWrprc(
    val certificate: X509Certificate,
    val serialNumber: BigInteger,
    val rpIdentifier: String,
    val legalName: String,
    val countryCode: String,
    val entitlements: List<String>,
    val intendedUses: List<String>,
    val notBefore: Instant,
    val notAfter: Instant,
    val certificateSha256Hex: String,
) {
    fun der(): ByteArray = certificate.encoded.copyOf()
}

data class VerifiedWrprc(
    val certificate: X509Certificate,
    val serialNumber: BigInteger,
    val rpIdentifier: String,
    val legalName: String,
    val countryCode: String,
    val entitlements: List<String>,
    val intendedUses: List<String>,
    val notBefore: Instant,
    val notAfter: Instant,
)

/**
 * X.509 v3 Relying Party Registration Certificate Authority (WRPRC CA)
 * implementing Commission Implementing Regulation (EU) 2025/848 & ETSI EN 319 412-1.
 *
 * Issued certificates, revocations and the CRL number are persisted through [stateStore]. Every
 * mutating operation loads the persisted state, computes the successor state and commits it
 * atomically BEFORE the in-memory view changes; any load/commit failure refuses the operation
 * with [RpCaRefusal.STATE_PERSISTENCE_FAILED]. The CRL number is committed before the CRL is
 * signed, so a CRLNumber is never reused across restarts.
 *
 * `id-etsi-qcs-QcCompliance` is only asserted when [isQualifiedCa] is explicitly true.
 */
class RpRegistrationCa(
    private val backend: CaSigningBackend,
    private val crlDistributionPointUri: String = DEFAULT_CRL_DISTRIBUTION_POINT,
    private val clock: () -> Instant = Instant::now,
    private val random: SecureRandom = SecureRandom(),
    private val stateStore: RpCaStateStore = InMemoryRpCaStateStore(),
    private val isQualifiedCa: Boolean = false,
) {
    @Volatile
    private var cachedState: RpCaState = RpCaState.EMPTY
    private val extensionUtils = JcaX509ExtensionUtils()

    val caCertificate: X509Certificate
    private val caSignatureAlgorithm: String
    private val caSpki: SubjectPublicKeyInfo
    private val caSpkiSha256: String
    private val issuerX500Name: X500Name

    init {
        require(crlDistributionPointUri.startsWith("https://")) {
            "CRL distribution point URI must use HTTPS"
        }
        val chain = backend.certificateChain()
        require(chain.isNotEmpty()) { "CA certificate chain must not be empty" }
        caCertificate = chain.first()
        require(caCertificate.basicConstraints >= 0) { "CA certificate must have BasicConstraints CA=true" }
        val ku = caCertificate.keyUsage
        require(ku != null && ku[5] && ku[6]) { "CA certificate must have keyCertSign and cRLSign KeyUsage" }
        validateKeyStrength(caCertificate.publicKey)
        caSignatureAlgorithm = defaultSignatureAlgorithmForPublicKey(caCertificate.publicKey)
        caSpki = SubjectPublicKeyInfo.getInstance(caCertificate.publicKey.encoded)
        caSpkiSha256 = sha256Hex(caCertificate.publicKey.encoded)
        issuerX500Name = X500Name.getInstance(caCertificate.subjectX500Principal.encoded)
        // A-H1: never swallow a load failure into the empty state (that would reset CRLNumber to 1
        // and forget every revocation). Corrupt, unreadable, foreign or missing state fails closed.
        cachedState = loadValidatedState()
    }

    fun issuedCertificate(serial: BigInteger): IssuedWrprc? = cachedState.issued[serial]

    fun isRevoked(serial: BigInteger): Boolean = cachedState.revocations.containsKey(serial)

    /** Last committed CRL number (0 when no CRL has been issued). */
    fun currentCrlNumber(): Long = cachedState.crlNumber

    private fun loadValidatedState(): RpCaState {
        val state = try {
            stateStore.load()
        } catch (failure: Exception) {
            throw RpRegistrationCaException(
                RpCaRefusal.STATE_PERSISTENCE_FAILED,
                "persisted WRPRC CA state could not be loaded (fail-closed)",
                failure,
            )
        }
        validateState(state)
        return state
    }

    /**
     * Verifies that [state] belongs to THIS CA: bound to this CA's SPKI hash, every persisted
     * certificate is issued by and cryptographically signed with this CA key, its stored hash matches
     * its DER, and every revocation names a known serial.
     */
    private fun validateState(state: RpCaState) {
        fun refuse(message: String, cause: Throwable? = null): Nothing =
            throw RpRegistrationCaException(RpCaRefusal.STATE_PERSISTENCE_FAILED, message, cause)
        when (val binding = state.caSpkiSha256Hex) {
            null -> if (!state.isPristine) refuse("persisted WRPRC CA state is not bound to a CA key")
            caSpkiSha256 -> Unit
            else -> refuse("persisted WRPRC CA state is bound to a different CA key (${binding.take(16)}...)")
        }
        for ((serial, issued) in state.issued) {
            if (issued.serialNumber != serial || issued.certificate.serialNumber != serial ||
                issued.certificate.issuerX500Principal != caCertificate.subjectX500Principal
            ) {
                refuse("persisted WRPRC CA state contains a certificate not issued by this CA (serial=$serial)")
            }
            try {
                issued.certificate.verify(caCertificate.publicKey)
            } catch (failure: Exception) {
                refuse("persisted WRPRC certificate serial=$serial is not signed by this CA key", failure)
            }
            if (issued.certificateSha256Hex != sha256Hex(issued.certificate.encoded)) {
                refuse("persisted WRPRC certificate serial=$serial has an inconsistent digest")
            }
        }
        for (serial in state.revocations.keys) {
            if (serial !in state.issued) refuse("persisted WRPRC CA state revokes unknown serial $serial")
        }
    }

    /** Signals a business/computation failure raised inside a state transform (not a storage error). */
    private class TransformFailure(val failure: Exception) : RuntimeException(null, null, false, false)

    /**
     * Atomically loads, validates and transforms the persisted state under the store's lock, then
     * durably commits it BEFORE the in-memory view changes. Store failures map to
     * [RpCaRefusal.STATE_PERSISTENCE_FAILED]; failures raised by [transform] propagate unchanged.
     */
    private fun mutateState(transform: (RpCaState) -> RpCaState): RpCaState {
        val committed = try {
            stateStore.update { current ->
                validateState(current)
                val next = try {
                    transform(current)
                } catch (failure: Exception) {
                    throw TransformFailure(failure)
                }
                if (next === current) current else next.copy(caSpkiSha256Hex = caSpkiSha256)
            }
        } catch (wrapped: TransformFailure) {
            throw wrapped.failure
        } catch (failure: RpRegistrationCaException) {
            throw failure
        } catch (failure: Exception) {
            throw RpRegistrationCaException(
                RpCaRefusal.STATE_PERSISTENCE_FAILED,
                "WRPRC CA state could not be committed (fail-closed)",
                failure,
            )
        }
        cachedState = committed
        return committed
    }

    @Synchronized
    fun issueRegistrationCertificate(request: RpRegistrationRequest): IssuedWrprc {
        val now = clock().truncatedTo(ChronoUnit.SECONDS)
        val (entitlements, intendedUses) = validateRequestFields(request)
        var result: IssuedWrprc? = null
        mutateState { state ->
            val csr = parseAndVerifyCsr(request.pkcs10CsrDer)
            val subjectSpki = csr.subjectPublicKeyInfo
            if (sha256Hex(subjectSpki.encoded) == caSpkiSha256) {
                throw RpRegistrationCaException(RpCaRefusal.CA_KEY_REUSE, "RP CSR public key must not match CA key")
            }

            val caNotBefore = caCertificate.notBefore.toInstant()
            val caNotAfter = caCertificate.notAfter.toInstant()
            if (now.isBefore(caNotBefore) || !now.isBefore(caNotAfter)) {
                throw RpRegistrationCaException(RpCaRefusal.INVALID_VALIDITY_PERIOD, "CA certificate is not valid at $now")
            }
            val requestedNotAfter = now.plus(Duration.ofDays(request.validityDays))
            val notAfter = minOf(requestedNotAfter, caNotAfter)
            if (!now.isBefore(notAfter)) {
                throw RpRegistrationCaException(RpCaRefusal.INVALID_VALIDITY_PERIOD, "computed WRPRC validity window is empty")
            }

            val serial = nextUniqueSerial(state)
            // M3: RDN values are encoded explicitly (never via X500NameBuilder.addRDN(oid, String), which
            // interprets a leading '#' as hex-encoded raw ASN.1).
            val subjectName = X500NameBuilder(BCStyle.INSTANCE)
                .addRDN(BCStyle.CN, DERUTF8String(request.legalName))
                .addRDN(BCStyle.O, DERUTF8String(request.legalName))
                .addRDN(BCStyle.ORGANIZATION_IDENTIFIER, DERUTF8String(request.rpIdentifier))
                .addRDN(BCStyle.C, DERPrintableString(request.countryCode))
                .build()

            val builder = X509v3CertificateBuilder(
                issuerX500Name,
                serial,
                Date.from(now),
                Date.from(notAfter),
                subjectName,
                subjectSpki,
            )

            val issuerSki = extensionUtils.createSubjectKeyIdentifier(caSpki)
            val subjectSki = extensionUtils.createSubjectKeyIdentifier(subjectSpki)

            // Critical extensions per EU 2025/848 & RFC 5280
            builder.addExtension(Extension.basicConstraints, true, BasicConstraints(false))
            builder.addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))

            // Non-critical standard extensions
            builder.addExtension(
                Extension.extendedKeyUsage,
                false,
                ExtendedKeyUsage(KeyPurposeId.getInstance(ASN1ObjectIdentifier(WRPRC_EKU_OID))),
            )
            builder.addExtension(Extension.subjectKeyIdentifier, false, subjectSki)
            builder.addExtension(Extension.authorityKeyIdentifier, false, AuthorityKeyIdentifier(issuerSki.keyIdentifier))

            val distPointName = DistributionPointName(
                DistributionPointName.FULL_NAME,
                GeneralNames(GeneralName(GeneralName.uniformResourceIdentifier, crlDistributionPointUri)),
            )
            builder.addExtension(
                Extension.cRLDistributionPoints,
                false,
                CRLDistPoint(arrayOf(DistributionPoint(distPointName, null, null))),
            )

            // ETSI EN 319 412-5 qcStatements: QcType=WRPRC profile identifier always; QcCompliance ONLY when
            // this CA is explicitly configured as a qualified CA (never asserted by default).
            val qcType = QCStatement(
                ETSIQCObjectIdentifiers.id_etsi_qcs_QcType,
                DERSequence(ASN1ObjectIdentifier(WRPRC_QC_TYPE_OID)),
            )
            val qcStatements = if (isQualifiedCa) {
                arrayOf<ASN1Encodable>(QCStatement(ETSIQCObjectIdentifiers.id_etsi_qcs_QcCompliance), qcType)
            } else {
                arrayOf<ASN1Encodable>(qcType)
            }
            builder.addExtension(Extension.qCStatements, false, DERSequence(qcStatements))

            // Custom WRPRC entitlement & intended-use extension
            builder.addExtension(
                ASN1ObjectIdentifier(WRPRC_ENTITLEMENTS_EXTENSION_OID),
                false,
                encodeWrprcEntitlementsExtension(
                    rpIdentifier = request.rpIdentifier,
                    entitlements = entitlements,
                    intendedUses = intendedUses,
                ),
            )

            val der = builder.build(BackendContentSigner(backend, caSignatureAlgorithm)).encoded
            val cert = parseCertificate(der)
            cert.verify(caCertificate.publicKey)

            val issued = IssuedWrprc(
                certificate = cert,
                serialNumber = serial,
                rpIdentifier = request.rpIdentifier,
                legalName = request.legalName,
                countryCode = request.countryCode,
                entitlements = entitlements,
                intendedUses = intendedUses,
                notBefore = cert.notBefore.toInstant(),
                notAfter = cert.notAfter.toInstant(),
                certificateSha256Hex = sha256Hex(der),
            )
            result = issued
            state.copy(issued = state.issued + (serial to issued))
        }
        return checkNotNull(result)
    }

    @Synchronized
    fun revoke(serial: BigInteger, reason: RevocationReason, revokedAt: Instant = clock()) {
        val normalizedTime = revokedAt.truncatedTo(ChronoUnit.SECONDS)
        mutateState { state ->
            val issued = state.issued[serial]
                ?: throw RpRegistrationCaException(RpCaRefusal.UNKNOWN_SERIAL, "unknown WRPRC serial number: $serial")
            // L5: revocationDate must lie within [certificate notBefore, now + skew] (and never before the epoch),
            // so a CRL never back-dates or pre-dates revocation and the persisted state stays decodable.
            val latest = clock().plus(MAX_REVOCATION_CLOCK_SKEW)
            if (normalizedTime.epochSecond < 0L || normalizedTime.isBefore(issued.notBefore) || normalizedTime.isAfter(latest)) {
                throw RpRegistrationCaException(
                    RpCaRefusal.INVALID_REQUEST,
                    "revokedAt must be within [certificate notBefore, now + ${MAX_REVOCATION_CLOCK_SKEW.toSeconds()}s]",
                )
            }
            val existing = state.revocations[serial]
            when {
                existing == null || existing.reason == RevocationReason.CERTIFICATE_HOLD && existing.reason != reason ->
                    state.copy(revocations = state.revocations + (serial to RpCaRevocationRecord(reason, normalizedTime)))
                existing.reason == reason -> state
                else -> throw RpRegistrationCaException(
                    RpCaRefusal.ALREADY_REVOKED,
                    "WRPRC serial $serial is already permanently revoked with reason ${existing.reason}; cannot change to $reason",
                )
            }
        }
    }

    @Synchronized
    fun releaseHold(serial: BigInteger) {
        mutateState { state ->
            if (!state.issued.containsKey(serial)) {
                throw RpRegistrationCaException(RpCaRefusal.UNKNOWN_SERIAL, "unknown WRPRC serial number: $serial")
            }
            val existing = state.revocations[serial]
                ?: throw RpRegistrationCaException(RpCaRefusal.INVALID_REQUEST, "WRPRC serial $serial is not on hold")
            if (existing.reason != RevocationReason.CERTIFICATE_HOLD) {
                throw RpRegistrationCaException(
                    RpCaRefusal.ALREADY_REVOKED,
                    "WRPRC serial $serial is permanently revoked (${existing.reason}) and cannot be released from hold",
                )
            }
            state.copy(revocations = state.revocations - serial)
        }
    }

    @Synchronized
    fun issueCrl(now: Instant = clock(), nextUpdate: Instant): X509CRL {
        val thisUpdate = now.truncatedTo(ChronoUnit.SECONDS)
        val normalizedNextUpdate = nextUpdate.truncatedTo(ChronoUnit.SECONDS)
        if (!normalizedNextUpdate.isAfter(thisUpdate)) {
            throw RpRegistrationCaException(RpCaRefusal.INVALID_CRL, "CRL nextUpdate must be after thisUpdate")
        }
        // H2: load persisted state (refuse on failure) and durably commit the incremented CRLNumber
        // BEFORE signing, so a CRLNumber can never be reissued after a restart.
        // A-H1: the read-increment-commit runs atomically under the store's inter-process lock.
        val state = mutateState { current -> current.copy(crlNumber = Math.addExact(current.crlNumber, 1L)) }
        val crlNumber = BigInteger.valueOf(state.crlNumber)
        val builder = X509v2CRLBuilder(issuerX500Name, Date.from(thisUpdate))
        builder.setNextUpdate(Date.from(normalizedNextUpdate))

        state.revocations.entries.sortedBy { it.key }.forEach { (serial, entry) ->
            builder.addCRLEntry(serial, Date.from(entry.revokedAt), entry.reason.code)
        }

        val issuerSki = extensionUtils.createSubjectKeyIdentifier(caSpki)
        builder.addExtension(Extension.authorityKeyIdentifier, false, AuthorityKeyIdentifier(issuerSki.keyIdentifier))
        builder.addExtension(Extension.cRLNumber, false, CRLNumber(crlNumber))

        val crlDer = builder.build(BackendContentSigner(backend, caSignatureAlgorithm)).encoded
        val crl = parseCrl(crlDer)
        crl.verify(caCertificate.publicKey)
        return crl
    }

    private fun validateRequestFields(request: RpRegistrationRequest): Pair<List<String>, List<String>> {
        if (!request.rpIdentifier.matches(RP_ID_PATTERN)) {
            throw RpRegistrationCaException(
                RpCaRefusal.INVALID_REQUEST,
                "invalid rpIdentifier: ${request.rpIdentifier}",
            )
        }
        if (request.legalName.isBlank() || request.legalName.length > 128) {
            throw RpRegistrationCaException(RpCaRefusal.INVALID_REQUEST, "legalName must be 1..128 non-blank chars")
        }
        rejectUnsafeDnValue("legalName", request.legalName, RpCaRefusal.INVALID_REQUEST)
        rejectUnsafeDnValue("rpIdentifier", request.rpIdentifier, RpCaRefusal.INVALID_REQUEST)
        rejectUnsafeDnValue("countryCode", request.countryCode, RpCaRefusal.INVALID_COUNTRY_CODE)
        if (request.countryCode.length != 2 || request.countryCode != request.countryCode.uppercase() ||
            request.countryCode !in ISO_COUNTRIES
        ) {
            throw RpRegistrationCaException(
                RpCaRefusal.INVALID_COUNTRY_CODE,
                "invalid ISO 3166-1 alpha-2 country code: ${request.countryCode}",
            )
        }
        val entitlements = validatedRegistrationList(request.entitlements, "entitlements", RpCaRefusal.EMPTY_ENTITLEMENTS)
        val intendedUses = validatedRegistrationList(request.intendedUses, "intendedUses", RpCaRefusal.EMPTY_INTENDED_USES)
        if (request.validityDays !in 1L..MAX_VALIDITY_DAYS) {
            throw RpRegistrationCaException(
                RpCaRefusal.INVALID_VALIDITY_PERIOD,
                "validityDays must be within 1..$MAX_VALIDITY_DAYS",
            )
        }
        return entitlements to intendedUses
    }

    private fun validatedRegistrationList(values: List<String>, field: String, emptyRefusal: RpCaRefusal): List<String> {
        val entries = values.take(MAX_REGISTRATION_LIST_ENTRIES + 1)
        if (entries.size > MAX_REGISTRATION_LIST_ENTRIES) {
            throw RpRegistrationCaException(
                RpCaRefusal.INVALID_REQUEST,
                "$field must have at most $MAX_REGISTRATION_LIST_ENTRIES entries",
            )
        }
        if (entries.any { it.length > MAX_REGISTRATION_ENTRY_LENGTH || it.any(Char::isISOControl) }) {
            throw RpRegistrationCaException(
                RpCaRefusal.INVALID_REQUEST,
                "$field entries must have at most $MAX_REGISTRATION_ENTRY_LENGTH characters and no control characters",
            )
        }
        if (entries.isEmpty() || entries.any(String::isBlank)) {
            throw RpRegistrationCaException(emptyRefusal, "$field must have at least one entry and no blank entries")
        }
        return entries
    }

    private fun parseAndVerifyCsr(csrDer: ByteArray): PKCS10CertificationRequest {
        if (csrDer.isEmpty()) {
            throw RpRegistrationCaException(RpCaRefusal.INVALID_CSR, "PKCS#10 CSR DER is empty")
        }
        if (csrDer.size > MAX_CSR_DER_BYTES) {
            throw RpRegistrationCaException(
                RpCaRefusal.INVALID_CSR,
                "PKCS#10 CSR DER size ${csrDer.size} exceeds maximum $MAX_CSR_DER_BYTES bytes",
            )
        }
        val csr = try {
            PKCS10CertificationRequest(csrDer)
        } catch (failure: Exception) {
            throw RpRegistrationCaException(RpCaRefusal.INVALID_CSR, "failed to parse PKCS#10 CSR", failure)
        }
        validateSignatureAlgorithm(
            oid = csr.signatureAlgorithm?.algorithm?.id,
            paramsDerOrAsn1 = csr.signatureAlgorithm?.parameters,
            refusal = RpCaRefusal.INVALID_CSR_SIGNATURE,
            contextLabel = "PKCS#10 CSR",
        )
        val publicKey = extractAndValidatePublicKey(csr.subjectPublicKeyInfo)
        val validSig = try {
            val verifier = JcaContentVerifierProviderBuilder().setProvider(BC_PROVIDER).build(publicKey)
            csr.isSignatureValid(verifier)
        } catch (failure: Exception) {
            throw RpRegistrationCaException(
                RpCaRefusal.INVALID_CSR_SIGNATURE,
                "PKCS#10 CSR signature verification errored",
                failure,
            )
        }
        if (!validSig) {
            throw RpRegistrationCaException(
                RpCaRefusal.INVALID_CSR_SIGNATURE,
                "PKCS#10 CSR proof-of-possession signature is invalid",
            )
        }
        return csr
    }

    private fun nextUniqueSerial(state: RpCaState): BigInteger {
        var serial: BigInteger
        do {
            serial = generateSerial(random)
        } while (state.issued.containsKey(serial))
        return serial
    }

    companion object {
        /**
         * Independently verifies a WRPRC against its issuing CA certificate and a REQUIRED CRL at [now],
         * checking CA authority constraints, cryptographic signature, validity window, non-revocation,
         * critical extensions, WRPRC EKU profile identifier, qcStatements (QcType=WRPRC, plus
         * QcCompliance when [requireQcCompliance]), and extracting the embedded entitlements and
         * intended uses. Verification without revocation status requires the explicitly named
         * [verifyRegistrationCertificateWithoutRevocationCheck].
         */
        fun verifyRegistrationCertificate(
            cert: X509Certificate,
            caCert: X509Certificate,
            crl: X509CRL,
            now: Instant,
            minCrlNumber: BigInteger? = null,
            requireQcCompliance: Boolean = false,
        ): VerifiedWrprc = verifyInternal(cert, caCert, crl, now, minCrlNumber, requireQcCompliance)

        /**
         * Explicit opt-out variant: verifies a WRPRC WITHOUT any revocation status. Callers must use
         * this only where revocation is established by other means (e.g. freshly issued in-process).
         */
        fun verifyRegistrationCertificateWithoutRevocationCheck(
            cert: X509Certificate,
            caCert: X509Certificate,
            now: Instant,
            requireQcCompliance: Boolean = false,
        ): VerifiedWrprc = verifyInternal(cert, caCert, null, now, null, requireQcCompliance)

        private fun verifyInternal(
            cert: X509Certificate,
            caCert: X509Certificate,
            crlOrNull: X509CRL?,
            now: Instant,
            minCrlNumber: BigInteger?,
            requireQcCompliance: Boolean,
        ): VerifiedWrprc {
            // H-6: Verify CA certificate itself has BasicConstraints CA=true and keyCertSign KeyUsage
            if (caCert.basicConstraints < 0) {
                throw RpRegistrationCaException(
                    RpCaRefusal.INVALID_EXTENSIONS,
                    "issuing CA certificate must have BasicConstraints CA=true",
                )
            }
            val caKu = caCert.keyUsage
            if (caKu == null || !caKu[5]) {
                throw RpRegistrationCaException(
                    RpCaRefusal.INVALID_EXTENSIONS,
                    "issuing CA certificate must assert keyCertSign KeyUsage",
                )
            }
            validateKeyStrength(caCert.publicKey)
            validateKeyStrength(cert.publicKey)
            validateSignatureAlgorithm(
                oid = cert.sigAlgOID,
                paramsDerOrAsn1 = parseSigAlgParamsOrNull(cert.sigAlgParams, RpCaRefusal.INVALID_SIGNATURE, "WRPRC"),
                refusal = RpCaRefusal.INVALID_SIGNATURE,
                contextLabel = "WRPRC",
            )

            if (cert.issuerX500Principal != caCert.subjectX500Principal) {
                throw RpRegistrationCaException(
                    RpCaRefusal.ISSUER_MISMATCH,
                    "WRPRC issuer DN does not match CA subject DN",
                )
            }
            try {
                cert.verify(caCert.publicKey)
            } catch (failure: Exception) {
                throw RpRegistrationCaException(
                    RpCaRefusal.INVALID_SIGNATURE,
                    "WRPRC signature verification against CA failed",
                    failure,
                )
            }

            val checkDate = Date.from(now)
            if (now.isBefore(cert.notBefore.toInstant())) {
                throw RpRegistrationCaException(
                    RpCaRefusal.CERTIFICATE_NOT_YET_VALID,
                    "WRPRC is not yet valid at $now (notBefore=${cert.notBefore.toInstant()})",
                )
            }
            if (now.isAfter(cert.notAfter.toInstant())) {
                throw RpRegistrationCaException(
                    RpCaRefusal.CERTIFICATE_EXPIRED,
                    "WRPRC expired at ${cert.notAfter.toInstant()} (now=$now)",
                )
            }
            try {
                caCert.checkValidity(checkDate)
            } catch (failure: Exception) {
                throw RpRegistrationCaException(
                    RpCaRefusal.CERTIFICATE_EXPIRED,
                    "CA certificate is not valid at $now",
                    failure,
                )
            }

            // Critical extensions validation
            val criticalOids = cert.criticalExtensionOIDs ?: emptySet()
            val expectedCriticalOids = setOf(Extension.basicConstraints.id, Extension.keyUsage.id)
            if (!criticalOids.containsAll(expectedCriticalOids)) {
                throw RpRegistrationCaException(
                    RpCaRefusal.INVALID_EXTENSIONS,
                    "WRPRC must mark BasicConstraints and KeyUsage as critical",
                )
            }
            val unexpectedCritical = criticalOids - expectedCriticalOids
            if (unexpectedCritical.isNotEmpty()) {
                throw RpRegistrationCaException(
                    RpCaRefusal.INVALID_EXTENSIONS,
                    "WRPRC contains unrecognized critical extensions: $unexpectedCritical",
                )
            }
            if (cert.basicConstraints >= 0) {
                throw RpRegistrationCaException(
                    RpCaRefusal.INVALID_EXTENSIONS,
                    "WRPRC BasicConstraints must be CA=false",
                )
            }
            val ku = cert.keyUsage
            if (ku == null || !ku[0] || ku[5] || ku[6]) {
                throw RpRegistrationCaException(
                    RpCaRefusal.INVALID_EXTENSIONS,
                    "WRPRC KeyUsage must assert digitalSignature without CA bits",
                )
            }

            // ExtendedKeyUsage must include WRPRC OID
            val ekuOids = cert.extendedKeyUsage ?: emptyList()
            if (WRPRC_EKU_OID !in ekuOids) {
                throw RpRegistrationCaException(
                    RpCaRefusal.INVALID_EXTENSIONS,
                    "WRPRC ExtendedKeyUsage missing required OID $WRPRC_EKU_OID",
                )
            }

            // H-6: Decode qcStatements ASN.1 sequence and verify QcCompliance + QcType(WRPRC)
            val qcExtValue = cert.getExtensionValue(Extension.qCStatements.id)
                ?: throw RpRegistrationCaException(
                    RpCaRefusal.INVALID_EXTENSIONS,
                    "WRPRC missing required qcStatements extension",
                )
            verifyWrprcQcStatements(qcExtValue, requireQcCompliance)

            // Optional CRL verification & revocation check
            if (crlOrNull != null) {
                verifyCrlAndRevocation(cert, caCert, crlOrNull, now, minCrlNumber)
            }

            // Extract embedded entitlements & intended uses
            val extValue = cert.getExtensionValue(WRPRC_ENTITLEMENTS_EXTENSION_OID)
                ?: throw RpRegistrationCaException(
                    RpCaRefusal.MISSING_WRPRC_DATA,
                    "WRPRC missing entitlements/intended-use extension ($WRPRC_ENTITLEMENTS_EXTENSION_OID)",
                )
            val (rpId, entitlements, intendedUses) = decodeWrprcEntitlementsExtension(extValue)

            val subjectX500 = X500Name.getInstance(cert.subjectX500Principal.encoded)
            val countryCode = extractRdnValue(subjectX500, BCStyle.C)
                ?: throw RpRegistrationCaException(RpCaRefusal.MISSING_WRPRC_DATA, "WRPRC subject missing country (C)")
            val legalName = extractRdnValue(subjectX500, BCStyle.O)
                ?: extractRdnValue(subjectX500, BCStyle.CN)
                ?: throw RpRegistrationCaException(RpCaRefusal.MISSING_WRPRC_DATA, "WRPRC subject missing organization (O/CN)")
            val subjectOrgId = extractRdnValue(subjectX500, BCStyle.ORGANIZATION_IDENTIFIER)
            if (subjectOrgId == null || subjectOrgId != rpId) {
                throw RpRegistrationCaException(
                    RpCaRefusal.INVALID_EXTENSIONS,
                    "subject organizationIdentifier ($subjectOrgId) is missing or disagrees with WRPRC extension ($rpId)",
                )
            }

            return VerifiedWrprc(
                certificate = cert,
                serialNumber = cert.serialNumber,
                rpIdentifier = rpId,
                legalName = legalName,
                countryCode = countryCode,
                entitlements = entitlements,
                intendedUses = intendedUses,
                notBefore = cert.notBefore.toInstant(),
                notAfter = cert.notAfter.toInstant(),
            )
        }

        private fun verifyWrprcQcStatements(extValue: ByteArray, requireQcCompliance: Boolean) {
            try {
                val outerOctet = ASN1OctetString.getInstance(ASN1Primitive.fromByteArray(extValue))
                val statements = ASN1Sequence.getInstance(ASN1Primitive.fromByteArray(outerOctet.octets))
                var hasQcCompliance = false
                var hasWrprcQcType = false
                for (i in 0 until statements.size()) {
                    val stmt = QCStatement.getInstance(statements.getObjectAt(i))
                    when (stmt.statementId) {
                        ETSIQCObjectIdentifiers.id_etsi_qcs_QcCompliance -> hasQcCompliance = true
                        ETSIQCObjectIdentifiers.id_etsi_qcs_QcType -> {
                            val typeSeq = ASN1Sequence.getInstance(stmt.statementInfo)
                            for (j in 0 until typeSeq.size()) {
                                val oid = ASN1ObjectIdentifier.getInstance(typeSeq.getObjectAt(j))
                                if (oid.id == WRPRC_QC_TYPE_OID) {
                                    hasWrprcQcType = true
                                }
                            }
                        }
                    }
                }
                if (requireQcCompliance && !hasQcCompliance) {
                    throw RpRegistrationCaException(
                        RpCaRefusal.INVALID_EXTENSIONS,
                        "WRPRC qcStatements missing id-etsi-qcs-QcCompliance (${ETSIQCObjectIdentifiers.id_etsi_qcs_QcCompliance.id})",
                    )
                }
                if (!hasWrprcQcType) {
                    throw RpRegistrationCaException(
                        RpCaRefusal.INVALID_EXTENSIONS,
                        "WRPRC qcStatements missing id-etsi-qcs-QcType containing $WRPRC_QC_TYPE_OID",
                    )
                }
            } catch (failure: RpRegistrationCaException) {
                throw failure
            } catch (failure: Exception) {
                throw RpRegistrationCaException(
                    RpCaRefusal.INVALID_EXTENSIONS,
                    "failed to decode WRPRC qcStatements extension",
                    failure,
                )
            }
        }

        private fun verifyCrlAndRevocation(
            cert: X509Certificate,
            caCert: X509Certificate,
            crl: X509CRL,
            now: Instant,
            minCrlNumber: BigInteger?,
        ) {
            val caKu = caCert.keyUsage
            if (caKu == null || !caKu[6]) {
                throw RpRegistrationCaException(
                    RpCaRefusal.INVALID_CRL,
                    "CA certificate lacks cRLSign KeyUsage required to verify CRL",
                )
            }
            val criticalCrlOids = crl.criticalExtensionOIDs
            if (!criticalCrlOids.isNullOrEmpty()) {
                throw RpRegistrationCaException(
                    RpCaRefusal.INVALID_CRL,
                    "CRL contains unrecognized critical extensions: $criticalCrlOids",
                )
            }
            if (crl.issuerX500Principal != caCert.subjectX500Principal) {
                throw RpRegistrationCaException(RpCaRefusal.INVALID_CRL, "CRL issuer DN does not match CA subject DN")
            }
            validateSignatureAlgorithm(
                oid = crl.sigAlgOID,
                paramsDerOrAsn1 = parseSigAlgParamsOrNull(crl.sigAlgParams, RpCaRefusal.INVALID_CRL, "CRL"),
                refusal = RpCaRefusal.INVALID_CRL,
                contextLabel = "CRL",
            )
            try {
                crl.verify(caCert.publicKey)
            } catch (failure: Exception) {
                throw RpRegistrationCaException(RpCaRefusal.INVALID_CRL, "CRL signature verification failed", failure)
            }
            val thisUpdate = crl.thisUpdate?.toInstant()
                ?: throw RpRegistrationCaException(RpCaRefusal.INVALID_CRL, "CRL missing thisUpdate")
            val nextUpdate = crl.nextUpdate?.toInstant()
                ?: throw RpRegistrationCaException(RpCaRefusal.INVALID_CRL, "CRL missing nextUpdate")
            if (now.isBefore(thisUpdate) || !now.isBefore(nextUpdate)) {
                throw RpRegistrationCaException(
                    RpCaRefusal.INVALID_CRL,
                    "CRL is outside validity window [$thisUpdate, $nextUpdate) at $now",
                )
            }
            if (minCrlNumber != null) {
                val crlNumExt = crl.getExtensionValue(Extension.cRLNumber.id)
                    ?: throw RpRegistrationCaException(RpCaRefusal.INVALID_CRL, "CRL missing required CRLNumber extension")
                val actualCrlNum = try {
                    val oct = ASN1OctetString.getInstance(ASN1Primitive.fromByteArray(crlNumExt))
                    ASN1Integer.getInstance(ASN1Primitive.fromByteArray(oct.octets)).positiveValue
                } catch (failure: Exception) {
                    throw RpRegistrationCaException(RpCaRefusal.INVALID_CRL, "malformed CRLNumber extension", failure)
                }
                if (actualCrlNum < minCrlNumber) {
                    throw RpRegistrationCaException(
                        RpCaRefusal.INVALID_CRL,
                        "CRL rollback detected: CRLNumber $actualCrlNum < minCrlNumber $minCrlNumber",
                    )
                }
            }
            if (crl.isRevoked(cert)) {
                throw RpRegistrationCaException(
                    RpCaRefusal.CERTIFICATE_REVOKED,
                    "WRPRC serial ${cert.serialNumber} is revoked in CRL",
                )
            }
        }
    }
}

private class BackendContentSigner(
    private val backend: CaSigningBackend,
    private val signatureAlgorithm: String,
) : ContentSigner {
    private val output = ByteArrayOutputStream()
    private val algorithmId = DefaultSignatureAlgorithmIdentifierFinder().find(signatureAlgorithm)

    override fun getAlgorithmIdentifier(): AlgorithmIdentifier = algorithmId
    override fun getOutputStream(): ByteArrayOutputStream = output
    override fun getSignature(): ByteArray = backend.sign(signatureAlgorithm, output.toByteArray()).copyOf()
}

private fun extractAndValidatePublicKey(spki: SubjectPublicKeyInfo): PublicKey {
    val keyAlgOid = spki.algorithm.algorithm.id
    val factoryAlg = when (keyAlgOid) {
        EC_PUBLIC_KEY_OID -> "EC"
        RSA_PUBLIC_KEY_OID -> "RSA"
        else -> throw RpRegistrationCaException(
            RpCaRefusal.WEAK_PUBLIC_KEY,
            "unsupported CSR public key algorithm OID: $keyAlgOid",
        )
    }
    val publicKey = try {
        KeyFactory.getInstance(factoryAlg).generatePublic(X509EncodedKeySpec(spki.encoded))
    } catch (failure: Exception) {
        throw RpRegistrationCaException(RpCaRefusal.INVALID_CSR, "unable to decode CSR public key", failure)
    }
    validateKeyStrength(publicKey)
    return publicKey
}

private fun validateKeyStrength(publicKey: PublicKey) {
    when (publicKey) {
        is ECPublicKey -> {
            val params = publicKey.params
            val isApproved = matchesEcSpec(params, NIST_P256_SPEC) || matchesEcSpec(params, NIST_P384_SPEC)
            if (!isApproved) {
                throw RpRegistrationCaException(
                    RpCaRefusal.WEAK_PUBLIC_KEY,
                    "EC public key must use exact NIST P-256 or P-384 (got fieldSize=${params.curve.field.fieldSize})",
                )
            }
        }
        is RSAPublicKey -> {
            val bits = publicKey.modulus.bitLength()
            if (bits < MIN_RSA_KEY_BITS) {
                throw RpRegistrationCaException(
                    RpCaRefusal.WEAK_PUBLIC_KEY,
                    "RSA public key must be >= $MIN_RSA_KEY_BITS bits (got $bits)",
                )
            }
        }
        else -> throw RpRegistrationCaException(
            RpCaRefusal.WEAK_PUBLIC_KEY,
            "unsupported public key type: ${publicKey.algorithm}",
        )
    }
}

private fun parseSigAlgParamsOrNull(
    paramsDer: ByteArray?,
    refusal: RpCaRefusal,
    contextLabel: String,
): ASN1Primitive? {
    if (paramsDer == null || paramsDer.isEmpty()) return null
    return try {
        ASN1InputStream(paramsDer).use { ais ->
            val obj = ais.readObject() ?: return null
            if (ais.readObject() != null) {
                throw RpRegistrationCaException(
                    refusal,
                    "$contextLabel signature algorithm parameters contain trailing ASN.1 bytes",
                )
            }
            obj
        }
    } catch (failure: RpRegistrationCaException) {
        throw failure
    } catch (failure: Exception) {
        throw RpRegistrationCaException(
            refusal,
            "$contextLabel signature algorithm parameters are malformed ASN.1",
            failure,
        )
    }
}

private fun validateSignatureAlgorithm(
    oid: String?,
    paramsDerOrAsn1: ASN1Encodable?,
    refusal: RpCaRefusal,
    contextLabel: String,
) {
    if (oid == null || oid !in ALLOWED_SIGNATURE_ALGORITHM_OIDS) {
        throw RpRegistrationCaException(
            refusal,
            "$contextLabel uses unsupported or weak signature algorithm OID: $oid",
        )
    }
    if (oid != RSASSA_PSS_OID) return

    if (paramsDerOrAsn1 == null || paramsDerOrAsn1 is ASN1Null) {
        throw RpRegistrationCaException(
            refusal,
            "$contextLabel RSASSA-PSS signature missing required RSASSA-PSS-params",
        )
    }
    val pssParams = try {
        RSASSAPSSparams.getInstance(paramsDerOrAsn1)
    } catch (failure: Exception) {
        throw RpRegistrationCaException(
            refusal,
            "$contextLabel RSASSA-PSS parameters are malformed",
            failure,
        )
    }
    val hashOid = pssParams.hashAlgorithm?.algorithm?.id
    val hashBytes = APPROVED_PSS_HASH_LENGTHS[hashOid]
        ?: throw RpRegistrationCaException(
            refusal,
            "$contextLabel RSASSA-PSS uses unsupported or weak hash algorithm OID: $hashOid",
        )
    val mgf = pssParams.maskGenAlgorithm
    if (mgf == null || mgf.algorithm?.id != ID_MGF1_OID) {
        throw RpRegistrationCaException(
            refusal,
            "$contextLabel RSASSA-PSS maskGenAlgorithm must be id-mgf1 ($ID_MGF1_OID), got ${mgf?.algorithm?.id}",
        )
    }
    val mgfParams = mgf.parameters
    if (mgfParams == null || mgfParams is ASN1Null) {
        throw RpRegistrationCaException(
            refusal,
            "$contextLabel RSASSA-PSS MGF1 missing inner hash algorithm parameters",
        )
    }
    val mgfHashOid = try {
        AlgorithmIdentifier.getInstance(mgfParams).algorithm?.id
    } catch (failure: Exception) {
        throw RpRegistrationCaException(
            refusal,
            "$contextLabel RSASSA-PSS MGF1 parameters are malformed",
            failure,
        )
    }
    if (mgfHashOid != hashOid) {
        throw RpRegistrationCaException(
            refusal,
            "$contextLabel RSASSA-PSS MGF1 hash OID ($mgfHashOid) does not match hashAlgorithm OID ($hashOid)",
        )
    }
    val saltLength = pssParams.saltLength
    if (saltLength == null || saltLength < BigInteger.valueOf(hashBytes.toLong())) {
        throw RpRegistrationCaException(
            refusal,
            "$contextLabel RSASSA-PSS saltLength ($saltLength) is below required $hashBytes bytes",
        )
    }
    if (pssParams.trailerField != BigInteger.ONE) {
        throw RpRegistrationCaException(
            refusal,
            "$contextLabel RSASSA-PSS trailerField must be 1 (got ${pssParams.trailerField})",
        )
    }
}

private fun defaultSignatureAlgorithmFor(privateKey: PrivateKey): String = when (privateKey) {
    is ECKey -> when {
        matchesEcSpec(privateKey.params, NIST_P256_SPEC) -> "SHA256withECDSA"
        matchesEcSpec(privateKey.params, NIST_P384_SPEC) -> "SHA384withECDSA"
        else -> throw RpRegistrationCaException(
            RpCaRefusal.WEAK_PUBLIC_KEY,
            "EC private key must use exact NIST P-256 or P-384 (got fieldSize=${privateKey.params.curve.field.fieldSize})",
        )
    }
    is RSAKey -> {
        val bits = privateKey.modulus.bitLength()
        if (bits < MIN_RSA_KEY_BITS) {
            throw RpRegistrationCaException(
                RpCaRefusal.WEAK_PUBLIC_KEY,
                "RSA private key must be >= $MIN_RSA_KEY_BITS bits (got $bits)",
            )
        }
        "SHA256withRSA"
    }
    else -> throw RpRegistrationCaException(
        RpCaRefusal.WEAK_PUBLIC_KEY,
        "unsupported CA private key algorithm: ${privateKey.algorithm}",
    )
}

private fun defaultSignatureAlgorithmForPublicKey(publicKey: PublicKey): String {
    validateKeyStrength(publicKey)
    return when (publicKey) {
        is ECPublicKey -> when {
            matchesEcSpec(publicKey.params, NIST_P256_SPEC) -> "SHA256withECDSA"
            matchesEcSpec(publicKey.params, NIST_P384_SPEC) -> "SHA384withECDSA"
            else -> throw RpRegistrationCaException(
                RpCaRefusal.WEAK_PUBLIC_KEY,
                "EC public key must use exact NIST P-256 or P-384 (got fieldSize=${publicKey.params.curve.field.fieldSize})",
            )
        }
        is RSAPublicKey -> "SHA256withRSA"
        else -> throw RpRegistrationCaException(
            RpCaRefusal.WEAK_PUBLIC_KEY,
            "unsupported CA public key algorithm: ${publicKey.algorithm}",
        )
    }
}

private fun encodeWrprcEntitlementsExtension(
    rpIdentifier: String,
    entitlements: List<String>,
    intendedUses: List<String>,
): DERSequence {
    val entSeq = DERSequence(entitlements.map(::DERUTF8String).toTypedArray())
    val useSeq = DERSequence(intendedUses.map(::DERUTF8String).toTypedArray())
    return DERSequence(
        arrayOf<ASN1Encodable>(
            ASN1Integer(1L),
            DERUTF8String(rpIdentifier),
            entSeq,
            useSeq,
        ),
    )
}

private fun decodeWrprcEntitlementsExtension(extValue: ByteArray): Triple<String, List<String>, List<String>> {
    return try {
        val outerOctet = ASN1OctetString.getInstance(ASN1Primitive.fromByteArray(extValue))
        val seq = ASN1Sequence.getInstance(ASN1Primitive.fromByteArray(outerOctet.octets))
        if (seq.size() != 4) {
            throw RpRegistrationCaException(RpCaRefusal.MISSING_WRPRC_DATA, "unexpected WRPRC extension structure")
        }
        val version = ASN1Integer.getInstance(seq.getObjectAt(0)).intValueExact()
        if (version != 1) {
            throw RpRegistrationCaException(RpCaRefusal.MISSING_WRPRC_DATA, "unsupported WRPRC extension version: $version")
        }
        val rpId = DERUTF8String.getInstance(seq.getObjectAt(1)).string
        val entSeq = ASN1Sequence.getInstance(seq.getObjectAt(2))
        val useSeq = ASN1Sequence.getInstance(seq.getObjectAt(3))
        val entitlements = (0 until entSeq.size()).map { DERUTF8String.getInstance(entSeq.getObjectAt(it)).string }
        val intendedUses = (0 until useSeq.size()).map { DERUTF8String.getInstance(useSeq.getObjectAt(it)).string }
        if (rpId.isBlank() || entitlements.isEmpty() || intendedUses.isEmpty()) {
            throw RpRegistrationCaException(RpCaRefusal.MISSING_WRPRC_DATA, "WRPRC extension contains empty fields")
        }
        Triple(rpId, entitlements, intendedUses)
    } catch (failure: RpRegistrationCaException) {
        throw failure
    } catch (failure: Exception) {
        throw RpRegistrationCaException(RpCaRefusal.MISSING_WRPRC_DATA, "failed to decode WRPRC extension", failure)
    }
}

private fun extractRdnValue(name: X500Name, oid: ASN1ObjectIdentifier): String? {
    val rdns = name.getRDNs(oid)
    if (rdns.isEmpty()) return null
    val value = rdns[0].first.value
    return (value as? ASN1String)?.string ?: IETFUtils.valueToString(value)
}

/**
 * M3: rejects DN attribute values that could be reinterpreted by string-based X.500 builders/parsers
 * (leading `#` = raw hex ASN.1, backslash escapes) or that contain control characters.
 */
private fun rejectUnsafeDnValue(field: String, value: String, refusal: RpCaRefusal) {
    if (value.startsWith("#")) {
        throw RpRegistrationCaException(refusal, "$field must not start with '#'")
    }
    if ('\\' in value) {
        throw RpRegistrationCaException(refusal, "$field must not contain backslash")
    }
    if (value.any { it.code < 0x20 || it.code == 0x7F }) {
        throw RpRegistrationCaException(refusal, "$field must not contain control characters")
    }
}

private fun generateSerial(random: SecureRandom): BigInteger {
    var serial: BigInteger
    do {
        val bytes = ByteArray(16)
        random.nextBytes(bytes)
        serial = BigInteger(1, bytes)
    } while (serial == BigInteger.ZERO)
    return serial
}

private fun parseCertificate(der: ByteArray): X509Certificate =
    CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(der)) as X509Certificate

private fun parseCrl(der: ByteArray): X509CRL =
    CertificateFactory.getInstance("X.509").generateCRL(ByteArrayInputStream(der)) as X509CRL

private fun sha256Hex(bytes: ByteArray): String =
    MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
