package bg.openwallet.pidprovider

import java.net.URI
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.text.Normalizer
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.LocalDate
import java.util.Base64
import java.util.Locale
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import javax.xml.XMLConstants
import javax.xml.parsers.DocumentBuilderFactory
import org.w3c.dom.Element

/**
 * B-C1: how the national PID source is composed. `SYNTHETIC` (default) keeps the test-profile
 * generator; `EAUTH_REGIX` derives the canonical record from a verified eAuth 2.0 identity and the
 * GRAO civil-registry record obtained through RegiX.
 */
enum class PidIdentityMode {
    SYNTHETIC,
    EAUTH_REGIX,
    ;

    companion object {
        const val ENVIRONMENT = "BGOW_PID_IDENTITY_MODE"

        fun fromEnvironment(environment: Map<String, String>): PidIdentityMode {
            val raw = environment[ENVIRONMENT]?.trim()
            when (environment["BGOW_ENVIRONMENT"].orEmpty().trim().lowercase()) {
                "production", "prod" -> check(raw == EAUTH_REGIX.name) { "Production requires $ENVIRONMENT=EAUTH_REGIX" }
                "", "staging", "development", "dev", "synthetic", "test", "local" -> Unit
                else -> error("Unrecognized BGOW_ENVIRONMENT")
            }
            if (raw.isNullOrEmpty()) return SYNTHETIC
            return entries.singleOrNull { it.name == raw }
                ?: throw IllegalStateException("$ENVIRONMENT must be SYNTHETIC or EAUTH_REGIX")
        }
    }
}

/** Startup refusal of an incomplete or malformed EAUTH_REGIX composition; never carries secret values. */
class EAuthRegiXConfigurationException(message: String, cause: Throwable? = null) : IllegalStateException(message, cause)

/**
 * The validated EAUTH_REGIX deployment configuration. Every value is checked at startup so a
 * misconfigured production deployment refuses to start instead of failing on the first citizen.
 */
class EAuthRegiXConfiguration internal constructor(
    val idpEntityId: String,
    val idpSsoLocation: URI,
    val idpSigningCertificate: X509Certificate,
    val regixEndpoint: URI,
    val regixSslContext: SSLContext,
    val regixResultSignerCertificate: X509Certificate,
    val issuingAuthority: String,
    pseudonymKey: ByteArray,
    val maxAuthenticationAge: Duration,
    /** Source-decision freshness: bounds the issuance premises only (at most one hour). */
    val recordValidity: Duration,
    /** Issued-credential validity (SD-JWT `exp`), independent of [recordValidity]; day-granular at issuance. */
    val credentialValidity: Duration = DEFAULT_CREDENTIAL_VALIDITY,
) {
    private val pseudonymKey = pseudonymKey.copyOf()
    val idpSigningCertificateSha256: String = sha256Hex(idpSigningCertificate.encoded)

    /** Stable, non-reversible subject for the national identifier; the identifier itself never leaves this process as `sub`. */
    internal fun subjectFor(nationalIdentifier: String): String {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(pseudonymKey.copyOf(), "HmacSHA256"))
        return "EAUTH-REGIX-" + B64.encodeToString(mac.doFinal(nationalIdentifier.toByteArray(Charsets.US_ASCII)))
    }

    override fun toString(): String =
        "EAuthRegiXConfiguration(idpEntityId=$idpEntityId, regixEndpoint=$regixEndpoint, credentials=[REDACTED])"

    companion object {
        const val IDP_METADATA_FILE = "BGOW_PID_EAUTH_IDP_METADATA_FILE"
        const val IDP_SIGNING_CERT_DER = "BGOW_PID_EAUTH_IDP_SIGNING_CERT_DER"
        const val REGIX_ENDPOINT = "BGOW_PID_REGIX_ENDPOINT"
        const val REGIX_CLIENT_KEYSTORE = "BGOW_PID_REGIX_CLIENT_KEYSTORE"
        const val REGIX_CLIENT_KEYSTORE_PASSWORD_FILE = "BGOW_PID_REGIX_CLIENT_KEYSTORE_PASSWORD_FILE"
        const val REGIX_TRUSTSTORE = "BGOW_PID_REGIX_TRUSTSTORE"
        const val REGIX_TRUSTSTORE_PASSWORD_FILE = "BGOW_PID_REGIX_TRUSTSTORE_PASSWORD_FILE"
        const val REGIX_RESULT_SIGNER_CERT_DER = "BGOW_PID_REGIX_RESULT_SIGNER_CERT_DER"
        const val ISSUING_AUTHORITY = "BGOW_PID_ISSUING_AUTHORITY"
        const val SUBJECT_PSEUDONYM_KEY_FILE = "BGOW_PID_SUBJECT_PSEUDONYM_KEY_FILE"
        const val MAX_AUTHENTICATION_AGE_SECONDS = "BGOW_PID_EAUTH_MAX_AUTHENTICATION_AGE_SECONDS"
        const val RECORD_VALIDITY_SECONDS = "BGOW_PID_REGIX_RECORD_VALIDITY_SECONDS"
        const val CREDENTIAL_VALIDITY_DAYS = "BGOW_PID_CREDENTIAL_VALIDITY_DAYS"
        val DEFAULT_CREDENTIAL_VALIDITY: Duration = Duration.ofDays(30)
        val MAX_CREDENTIAL_VALIDITY: Duration = Duration.ofDays(90)

        private const val SAML_METADATA_NS = "urn:oasis:names:tc:SAML:2.0:metadata"
        private const val XMLDSIG_NS = "http://www.w3.org/2000/09/xmldsig#"
        private const val MAX_METADATA_BYTES = 1L shl 20
        private const val MAX_SECRET_FILE_BYTES = 4096L
        private val DEFAULT_MAX_AUTHENTICATION_AGE: Duration = Duration.ofMinutes(15)
        private val DEFAULT_RECORD_VALIDITY: Duration = Duration.ofMinutes(15)

        fun fromEnvironment(environment: Map<String, String>, clock: Clock): EAuthRegiXConfiguration {
            fun required(name: String): String = environment[name]?.trim()?.takeIf(String::isNotEmpty)
                ?: throw EAuthRegiXConfigurationException("EAUTH_REGIX requires $name")
            val now = clock.instant()
            val metadata = readIdpMetadata(required(IDP_METADATA_FILE))
            val signingCertificate = certificate(required(IDP_SIGNING_CERT_DER), IDP_SIGNING_CERT_DER, now)
            if (metadata.signingCertificates.none { it.contentEquals(signingCertificate.encoded) }) {
                throw EAuthRegiXConfigurationException("$IDP_SIGNING_CERT_DER is not a signing key of the eAuth IdP metadata")
            }
            val endpoint = httpsEndpoint(required(REGIX_ENDPOINT), REGIX_ENDPOINT)
            val keyStore = loadPkcs12(required(REGIX_CLIENT_KEYSTORE), required(REGIX_CLIENT_KEYSTORE_PASSWORD_FILE), REGIX_CLIENT_KEYSTORE)
            val keyAliases = keyStore.store.aliases().toList().filter { keyStore.store.isKeyEntry(it) }
            if (keyAliases.size != 1) {
                throw EAuthRegiXConfigurationException("$REGIX_CLIENT_KEYSTORE must hold exactly one private key entry")
            }
            val clientCertificate = keyStore.store.getCertificate(keyAliases.single()) as? X509Certificate
                ?: throw EAuthRegiXConfigurationException("$REGIX_CLIENT_KEYSTORE key entry has no X.509 certificate")
            requireCurrent(clientCertificate, REGIX_CLIENT_KEYSTORE, now)
            val trustStore = loadPkcs12(required(REGIX_TRUSTSTORE), required(REGIX_TRUSTSTORE_PASSWORD_FILE), REGIX_TRUSTSTORE)
            val anchors = trustStore.store.aliases().toList().filter { trustStore.store.isCertificateEntry(it) }
            if (anchors.isEmpty()) throw EAuthRegiXConfigurationException("$REGIX_TRUSTSTORE holds no trusted certificate")
            val sslContext = try {
                val keyManagers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
                    .apply { init(keyStore.store, keyStore.password.copyOf()) }.keyManagers
                val trustManagers = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
                    .apply { init(trustStore.store) }.trustManagers
                SSLContext.getInstance("TLSv1.3").apply { init(keyManagers, trustManagers, null) }
            } catch (failure: Exception) {
                throw EAuthRegiXConfigurationException("RegiX mutual-TLS context cannot be built", failure)
            } finally {
                keyStore.password.fill('\u0000')
                trustStore.password.fill('\u0000')
            }
            val resultSigner = certificate(required(REGIX_RESULT_SIGNER_CERT_DER), REGIX_RESULT_SIGNER_CERT_DER, now)
            val issuingAuthority = required(ISSUING_AUTHORITY)
            if (issuingAuthority.length > 256 || issuingAuthority.any(Char::isISOControl)) {
                throw EAuthRegiXConfigurationException("$ISSUING_AUTHORITY is malformed")
            }
            val pseudonymKey = readSecretFile(required(SUBJECT_PSEUDONYM_KEY_FILE), SUBJECT_PSEUDONYM_KEY_FILE)
            if (pseudonymKey.size < 32) throw EAuthRegiXConfigurationException("$SUBJECT_PSEUDONYM_KEY_FILE must hold at least 32 bytes")
            return EAuthRegiXConfiguration(
                metadata.entityId, metadata.ssoLocation, signingCertificate, endpoint, sslContext, resultSigner, issuingAuthority,
                pseudonymKey,
                boundedSeconds(environment, MAX_AUTHENTICATION_AGE_SECONDS, DEFAULT_MAX_AUTHENTICATION_AGE, Duration.ofHours(1)),
                boundedSeconds(environment, RECORD_VALIDITY_SECONDS, DEFAULT_RECORD_VALIDITY, Duration.ofHours(1)),
                boundedDays(environment, CREDENTIAL_VALIDITY_DAYS, DEFAULT_CREDENTIAL_VALIDITY, MAX_CREDENTIAL_VALIDITY),
            ).also { pseudonymKey.fill(0) }
        }

        private class IdpMetadata(val entityId: String, val ssoLocation: URI, val signingCertificates: List<ByteArray>)
        internal class LoadedStore(val store: KeyStore, val password: CharArray)

        private fun readIdpMetadata(location: String): IdpMetadata {
            val path = Path.of(location)
            if (!Files.isRegularFile(path) || !Files.isReadable(path)) {
                throw EAuthRegiXConfigurationException("$IDP_METADATA_FILE is not a readable file")
            }
            if (Files.size(path) !in 1..MAX_METADATA_BYTES) throw EAuthRegiXConfigurationException("$IDP_METADATA_FILE has an invalid size")
            val document = try {
                val factory = DocumentBuilderFactory.newInstance().apply {
                    isNamespaceAware = true
                    isXIncludeAware = false
                    isExpandEntityReferences = false
                    setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)
                    setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
                    setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "")
                    setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "")
                }
                Files.newInputStream(path).use { factory.newDocumentBuilder().parse(it) }
            } catch (failure: Exception) {
                throw EAuthRegiXConfigurationException("$IDP_METADATA_FILE is not well-formed SAML metadata", failure)
            }
            val root = document.documentElement
            if (root.namespaceURI != SAML_METADATA_NS || root.localName != "EntityDescriptor") {
                throw EAuthRegiXConfigurationException("$IDP_METADATA_FILE must be a single SAML EntityDescriptor")
            }
            val entityId = root.getAttribute("entityID").trim()
            if (entityId.isEmpty()) throw EAuthRegiXConfigurationException("$IDP_METADATA_FILE has no entityID")
            val idp = children(root, SAML_METADATA_NS, "IDPSSODescriptor").singleOrNull()
                ?: throw EAuthRegiXConfigurationException("$IDP_METADATA_FILE must declare exactly one IDPSSODescriptor")
            val sso = children(idp, SAML_METADATA_NS, "SingleSignOnService")
                .firstOrNull { it.getAttribute("Binding") == "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" }
                ?: throw EAuthRegiXConfigurationException("$IDP_METADATA_FILE has no HTTP-POST SingleSignOnService")
            val ssoLocation = httpsEndpoint(sso.getAttribute("Location").trim(), "$IDP_METADATA_FILE SingleSignOnService")
            val signing = children(idp, SAML_METADATA_NS, "KeyDescriptor")
                .filter { it.getAttribute("use").let { use -> use.isEmpty() || use == "signing" } }
                .flatMap { descriptor ->
                    val certificates = descriptor.getElementsByTagNameNS(XMLDSIG_NS, "X509Certificate")
                    (0 until certificates.length).map { index ->
                        try {
                            Base64.getMimeDecoder().decode(certificates.item(index).textContent.trim())
                        } catch (failure: IllegalArgumentException) {
                            throw EAuthRegiXConfigurationException("$IDP_METADATA_FILE has a malformed signing certificate", failure)
                        }
                    }
                }
            if (signing.isEmpty()) throw EAuthRegiXConfigurationException("$IDP_METADATA_FILE declares no signing certificate")
            return IdpMetadata(entityId, ssoLocation, signing)
        }

        private fun children(parent: Element, namespace: String, name: String): List<Element> {
            val nodes = parent.childNodes
            return (0 until nodes.length).mapNotNull { nodes.item(it) as? Element }
                .filter { it.namespaceURI == namespace && it.localName == name }
        }

        internal fun httpsEndpoint(value: String, name: String): URI {
            val uri = try { URI(value) } catch (failure: Exception) {
                throw EAuthRegiXConfigurationException("$name is not a valid URI", failure)
            }
            if (!uri.isAbsolute || !uri.scheme.equals("https", ignoreCase = false) || uri.host.isNullOrBlank() ||
                uri.rawUserInfo != null || uri.rawFragment != null || uri.rawQuery != null) {
                throw EAuthRegiXConfigurationException("$name must be an absolute https URI without credentials, query or fragment")
            }
            return uri
        }

        private fun certificate(value: String, name: String, now: Instant): X509Certificate {
            val parsed = try {
                CertificateFactory.getInstance("X.509")
                    .generateCertificate(Base64.getDecoder().decode(value).inputStream()) as X509Certificate
            } catch (failure: Exception) {
                throw EAuthRegiXConfigurationException("$name is not a base64 DER X.509 certificate", failure)
            }
            requireCurrent(parsed, name, now)
            return parsed
        }

        internal fun requireCurrent(certificate: X509Certificate, name: String, now: Instant) {
            if (now.isBefore(certificate.notBefore.toInstant()) || !now.isBefore(certificate.notAfter.toInstant())) {
                throw EAuthRegiXConfigurationException("$name certificate is not currently valid")
            }
        }

        private fun readSecretFile(location: String, name: String): ByteArray {
            val path = Path.of(location)
            if (!Files.isRegularFile(path) || !Files.isReadable(path) || Files.size(path) !in 1..MAX_SECRET_FILE_BYTES) {
                throw EAuthRegiXConfigurationException("$name is not a readable non-empty secret file")
            }
            return Files.readAllBytes(path)
        }

        internal fun loadPkcs12(location: String, passwordFile: String, name: String): LoadedStore {
            val path = Path.of(location)
            if (!Files.isRegularFile(path) || !Files.isReadable(path)) throw EAuthRegiXConfigurationException("$name is not a readable file")
            val secret = readSecretFile(passwordFile, "$name password file")
            val password = String(secret, Charsets.UTF_8).trimEnd('\n', '\r').toCharArray()
            secret.fill(0)
            val store = try {
                KeyStore.getInstance("PKCS12").apply { Files.newInputStream(path).use { load(it, password.copyOf()) } }
            } catch (failure: Exception) {
                password.fill('\u0000')
                throw EAuthRegiXConfigurationException("$name cannot be opened as PKCS#12", failure)
            }
            return LoadedStore(store, password)
        }

        private fun boundedDays(environment: Map<String, String>, name: String, default: Duration, maximum: Duration): Duration {
            val raw = environment[name]?.trim()?.takeIf(String::isNotEmpty) ?: return default
            val days = raw.toLongOrNull()?.takeIf { it in 1..maximum.toDays() }
                ?: throw EAuthRegiXConfigurationException("$name must be an integer between 1 and ${maximum.toDays()}")
            return Duration.ofDays(days)
        }

        private fun boundedSeconds(environment: Map<String, String>, name: String, default: Duration, maximum: Duration): Duration {
            val raw = environment[name]?.trim()?.takeIf(String::isNotEmpty) ?: return default
            val seconds = raw.toLongOrNull()?.takeIf { it in 1..maximum.seconds }
                ?: throw EAuthRegiXConfigurationException("$name must be an integer between 1 and ${maximum.seconds}")
            return Duration.ofSeconds(seconds)
        }
    }
}

/**
 * An eAuth 2.0 identity whose SAML response was already verified (signature under
 * [signingCertificateSha256], audience, InResponseTo, conditions) by the identity-proofing adapter.
 */
data class EAuthPidIdentity(
    val issuer: String,
    val assertionId: String,
    val levelOfAssurance: String,
    val identifierType: String,
    val nationalIdentifier: String,
    val familyName: String?,
    val dateOfBirth: LocalDate?,
    val authenticatedAt: Instant,
    val validNotBefore: Instant,
    val validNotOnOrAfter: Instant,
    val signingCertificateSha256: String,
    /** The eAuth full name when no separate family name is asserted; must end with the registry family name. */
    val fullName: String? = null,
) {
    override fun toString(): String =
        "EAuthPidIdentity(issuer=$issuer, levelOfAssurance=$levelOfAssurance, identifierType=$identifierType, identity=[REDACTED])"
}

/** A GRAO (NBD `PersonDataSearch`) civil-registry record with a portrait when supplied by an authentic source. */
class RegiXPersonRecord(
    val egn: String,
    val firstName: String,
    val surName: String?,
    val familyName: String,
    val birthDate: LocalDate,
    val birthCountry: String?,
    val birthRegion: String?,
    val birthLocality: String?,
    val nationalities: List<String>,
    val deathDate: LocalDate?,
    val recordVersion: String,
    portraitJpeg: ByteArray?,
) {
    private val portrait = portraitJpeg?.copyOf()
    fun portraitJpeg(): ByteArray? = portrait?.copyOf()
    override fun toString(): String = "RegiXPersonRecord([REDACTED])"
}

/** Resolves the verified eAuth identity bound to one issuance transaction (single use, transaction bound). */
fun interface EAuthIdentityResolver {
    fun verifiedIdentity(issuanceId: String): EAuthPidIdentity?
}

/** Queries the authentic civil registry through RegiX. Throws [RegiXUnavailable] on transport/registry failure. */
fun interface RegiXPersonRegistry {
    fun personsByEgn(egn: String): List<RegiXPersonRecord>
}

class RegiXUnavailable(message: String, cause: Throwable? = null) : RuntimeException(message, cause)

/** The transport seams that a production EAUTH_REGIX composition must supply. */
class EAuthRegiXBridges(val identities: EAuthIdentityResolver, val registry: RegiXPersonRegistry)

/**
 * B-C1: translates a verified eAuth identity and its exactly matching GRAO/RegiX record into the
 * canonical PID record. Every inconsistency fails closed: only an `EXACT_MATCH` is ever produced.
 */
class EAuthRegiXPidSource(
    private val configuration: EAuthRegiXConfiguration,
    private val bridges: EAuthRegiXBridges,
    private val clock: Clock,
    private val lineage: CanonicalLineageConfiguration = CanonicalLineageConfiguration(null, ReissuanceKind.INITIAL, null, null),
    /** The run's planned teardown: no issued credential outlives it. */
    private val credentialNotAfter: Instant? = null,
) : CanonicalPidSource {
    internal val saml: EAuthSamlIdentityResolver? get() = bridges.identities as? EAuthSamlIdentityResolver
    internal val idpSsoLocation: URI get() = configuration.idpSsoLocation

    override fun exactDecision(issuanceId: String): CanonicalPidDecision {
        val now = clock.instant()
        val identity = try {
            bridges.identities.verifiedIdentity(issuanceId)
        } catch (failure: ProtocolFailure) {
            throw failure
        } catch (_: Exception) {
            throw ProtocolFailure(FailureReason.MATCHING_SOURCE_UNAVAILABLE)
        } ?: throw ProtocolFailure(FailureReason.MATCHING_INSUFFICIENT)
        val egn = verifiedEgn(identity, now)
        val candidates = try {
            bridges.registry.personsByEgn(egn)
        } catch (_: Exception) {
            throw ProtocolFailure(FailureReason.MATCHING_SOURCE_UNAVAILABLE)
        }
        val person = when (candidates.size) {
            0 -> throw ProtocolFailure(FailureReason.MATCHING_NO_MATCH)
            1 -> candidates.single()
            else -> throw ProtocolFailure(FailureReason.MATCHING_AMBIGUOUS)
        }
        return CanonicalPidDecision(translate(identity, egn, person, now), lineage.predecessorPairReference,
            lineage.reissuanceKind, lineage.lostUnitStatusCommitReference, lineage.lostUnitInvalidationProof)
    }

    private fun verifiedEgn(identity: EAuthPidIdentity, now: Instant): String {
        if (identity.issuer != configuration.idpEntityId ||
            identity.signingCertificateSha256 != configuration.idpSigningCertificateSha256) {
            throw ProtocolFailure(FailureReason.MATCHING_SOURCE_NOT_ALLOWLISTED)
        }
        if (identity.levelOfAssurance != EIDAS_LOA_HIGH) throw ProtocolFailure(FailureReason.MATCHING_INSUFFICIENT)
        if (identity.assertionId.isBlank() || now.isBefore(identity.validNotBefore) || !now.isBefore(identity.validNotOnOrAfter) ||
            identity.authenticatedAt.isAfter(now) ||
            identity.authenticatedAt.plus(configuration.maxAuthenticationAge).isBefore(now)) {
            throw ProtocolFailure(FailureReason.MATCHING_STALE)
        }
        // GRAO NBD only registers EGN holders; an LNCh or a foreign eID has no exact civil-registry record here.
        if (identity.identifierType != "EGN") throw ProtocolFailure(FailureReason.MATCHING_INSUFFICIENT)
        val parsed = BulgarianPersonalId.parseEgn(identity.nationalIdentifier)
            ?: throw ProtocolFailure(FailureReason.MATCHING_INSUFFICIENT)
        if (identity.dateOfBirth != null && identity.dateOfBirth != parsed.birthDate) {
            throw ProtocolFailure(FailureReason.MATCHING_NO_MATCH)
        }
        return parsed.value
    }

    private fun translate(identity: EAuthPidIdentity, egn: String, person: RegiXPersonRecord, now: Instant): CanonicalPidRecord {
        if (person.egn != egn) throw ProtocolFailure(FailureReason.MATCHING_NO_MATCH)
        val egnBirthDate = BulgarianPersonalId.parseEgn(egn)?.birthDate
        if (person.birthDate != egnBirthDate || (identity.dateOfBirth != null && identity.dateOfBirth != person.birthDate)) {
            throw ProtocolFailure(FailureReason.MATCHING_NO_MATCH)
        }
        if (person.deathDate != null) throw ProtocolFailure(FailureReason.MATCHING_NO_MATCH)
        if (identity.familyName != null && normalizedName(identity.familyName) != normalizedName(person.familyName)) {
            throw ProtocolFailure(FailureReason.MATCHING_NO_MATCH)
        }
        if (identity.fullName != null &&
            !" ${normalizedName(identity.fullName)}".endsWith(" ${normalizedName(person.familyName)}")) {
            throw ProtocolFailure(FailureReason.MATCHING_NO_MATCH)
        }
        val firstName = requiredText(person.firstName)
        val familyName = requiredText(person.familyName)
        val givenName = listOfNotNull(firstName, person.surName?.trim()?.takeIf(String::isNotEmpty)).joinToString(" ")
        val birthCountry = person.birthCountry?.takeIf(ALPHA2::matches) ?: throw ProtocolFailure(FailureReason.MATCHING_INSUFFICIENT)
        val birthLocality = person.birthLocality?.let(::requiredText)
        val nationalities = person.nationalities
        if (nationalities.isEmpty() || nationalities.any { !ALPHA2.matches(it) } || nationalities.toSet().size != nationalities.size) {
            throw ProtocolFailure(FailureReason.MATCHING_INSUFFICIENT)
        }
        val portrait = person.portraitJpeg()
        if (portrait != null && (portrait.size < 4 || portrait[0] != 0xff.toByte() || portrait[1] != 0xd8.toByte() ||
            portrait[portrait.size - 2] != 0xff.toByte() || portrait[portrait.size - 1] != 0xd9.toByte())) {
            throw ProtocolFailure(FailureReason.MATCHING_INSUFFICIENT)
        }
        val version = requiredText(person.recordVersion)
        val birthPlace = linkedMapOf("country" to birthCountry)
        person.birthRegion?.trim()?.takeIf(String::isNotEmpty)?.let { birthPlace["region"] = requiredText(it) }
        birthLocality?.let { birthPlace["locality"] = it }
        val claims = linkedMapOf<String, Any>(
            "family_name" to familyName,
            "given_name" to givenName,
            "birth_date" to person.birthDate.toString(),
            "birth_place" to birthPlace,
            "nationality" to nationalities.toList(),
            "issuing_authority" to configuration.issuingAuthority,
            "issuing_country" to "BG",
            "personal_administrative_number" to egn,
        )
        fun row(field: String, recordVersion: String = version) = mapOf("source_field" to field, "source_record_version" to recordVersion)
        val provenance = linkedMapOf(
            "family_name" to row("GRAO.PersonData.FamilyName"),
            "given_name" to row("GRAO.PersonData.FirstName+SurName"),
            "birth_date" to row("GRAO.PersonData.BirthDate"),
            "birth_place" to row("GRAO.PersonData.PlaceOfBirth"),
            "nationality" to row("GRAO.PersonData.Nationality"),
            "issuing_authority" to row("CONFIG.$ISSUING_AUTHORITY_FIELD", "1"),
            "issuing_country" to row("CONFIG.issuing_country", "1"),
            "personal_administrative_number" to row("EAUTH.${identity.assertionId.take(64)}+GRAO.PersonData.EGN"),
        )
        if (portrait != null) {
            claims["portrait"] = portrait
            provenance["portrait"] = row("REGIX.Portrait")
        }
        if (!hasPidClaims(claims.keys) || provenance.keys != claims.keys) {
            throw ProtocolFailure(FailureReason.MATCHING_INSUFFICIENT)
        }
        // M2: the source decision stays fresh for minutes only (premises), while the credential's own validity
        // comes from the configured credential-validity period, bounded by the run teardown; SdJwtIssuer further
        // bounds it by the signer certificate notAfter and floors it to a UTC day boundary.
        val credentialValidUntil = listOfNotNull(now.plus(configuration.credentialValidity), credentialNotAfter).min()
        return CanonicalPidRecord(configuration.subjectFor(egn), now, now, now.plus(configuration.recordValidity), "EXACT_MATCH",
            claims, provenance, credentialValidUntil)
    }

    private fun requiredText(value: String?): String {
        val text = value?.trim()?.takeIf(String::isNotEmpty) ?: throw ProtocolFailure(FailureReason.MATCHING_INSUFFICIENT)
        if (text.length > 256 || text.any(Char::isISOControl)) throw ProtocolFailure(FailureReason.MATCHING_INSUFFICIENT)
        return text
    }

    private fun normalizedName(value: String): String =
        Normalizer.normalize(value.trim(), Normalizer.Form.NFC).uppercase(Locale.ROOT).replace(Regex("\\s+"), " ")

    companion object {
        const val EIDAS_LOA_HIGH = "http://eidas.europa.eu/LoA/high"
        private const val ISSUING_AUTHORITY_FIELD = "issuing_authority"
        private val ALPHA2 = Regex("^[A-Z]{2}$")
    }
}

/**
 * B-C1 composition: selects the national PID source from `BGOW_PID_IDENTITY_MODE`. EAUTH_REGIX
 * validates its whole configuration first and then composes the real eAuth/RegiX adapter bridges (unless
 * bridges are supplied); missing or malformed settings refuse startup, never fall back to synthetic PIDs.
 */
internal fun configuredNationalSource(
    environment: Map<String, String>,
    clock: Clock,
    lineage: CanonicalLineageConfiguration,
    bridges: EAuthRegiXBridges?,
    credentialNotAfter: Instant? = null,
    synthetic: () -> CanonicalPidSource,
): CanonicalPidSource = when (PidIdentityMode.fromEnvironment(environment)) {
    PidIdentityMode.SYNTHETIC -> {
        if (bridges != null) throw IllegalStateException("eAuth/RegiX bridges require ${PidIdentityMode.ENVIRONMENT}=EAUTH_REGIX")
        synthetic()
    }
    PidIdentityMode.EAUTH_REGIX -> {
        val configuration = EAuthRegiXConfiguration.fromEnvironment(environment, clock)
        val supplied = bridges ?: configuredEAuthRegiXBridges(environment, configuration, clock)
        EAuthRegiXPidSource(configuration, supplied, clock, lineage, credentialNotAfter)
    }
}
