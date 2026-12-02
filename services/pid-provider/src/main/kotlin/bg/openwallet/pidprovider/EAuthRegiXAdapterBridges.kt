package bg.openwallet.pidprovider

import bg.openwallet.adapters.authenticsources.GraoPersonDataRecord
import bg.openwallet.adapters.authenticsources.RegiXAuthenticSourceAdapter
import bg.openwallet.adapters.authenticsources.RegiXBinding
import bg.openwallet.adapters.authenticsources.RegiXCallContext
import bg.openwallet.adapters.authenticsources.RegiXConfig
import bg.openwallet.adapters.authenticsources.RegiXException
import bg.openwallet.adapters.identityproofing.EAuth2Config
import bg.openwallet.adapters.identityproofing.EAuth2IdentityProofingAdapter
import bg.openwallet.adapters.identityproofing.EAuth2IdpMetadataLoader
import bg.openwallet.adapters.identityproofing.VerifiedEAuthIdentity
import java.nio.file.Files
import java.nio.file.Path
import java.security.PrivateKey
import java.security.cert.X509Certificate
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.util.Locale
import java.util.UUID
import bg.openwallet.adapters.authenticsources.TlsTransportPolicy as RegiXTlsPolicy

/** L1: environment of the real adapter bridges; the shared eAuth/RegiX trust material stays in [EAuthRegiXConfiguration]. */
internal object EAuthRegiXAdapterEnvironment {
    const val SP_ENTITY_ID = "BGOW_EAUTH_SP_ENTITY_ID"
    const val ACS_URL = "BGOW_EAUTH_ACS_URL"
    const val SERVICE_OID = "BGOW_EAUTH_SERVICE_OID"
    const val PROVIDER_OID = "BGOW_EAUTH_PROVIDER_OID"
    const val SP_KEYSTORE = "BGOW_EAUTH_SP_KEYSTORE"
    const val SP_KEYSTORE_PASSWORD_FILE = "BGOW_EAUTH_SP_KEYSTORE_PASSWORD_FILE"
    const val ADMINISTRATION_OID = "BGOW_REGIX_ADMINISTRATION_OID"
    const val ADMINISTRATION_NAME = "BGOW_REGIX_ADMINISTRATION_NAME"
    const val SERVICE_URI = "BGOW_REGIX_SERVICE_URI"
    const val EMPLOYEE_IDENTIFIER = "BGOW_REGIX_EMPLOYEE_IDENTIFIER"
    const val LAW_REASON = "BGOW_REGIX_LAW_REASON"
    const val TLS_POLICY = "BGOW_REGIX_TLS_POLICY"
    const val ALLOW_STATE_PRIVATE_NETWORK = "BGOW_REGIX_ALLOW_STATE_PRIVATE_NETWORK"

    val REQUIRED = listOf(SP_ENTITY_ID, ACS_URL, SERVICE_OID, PROVIDER_OID, SP_KEYSTORE, SP_KEYSTORE_PASSWORD_FILE,
        ADMINISTRATION_OID, ADMINISTRATION_NAME, SERVICE_URI, EMPLOYEE_IDENTIFIER, LAW_REASON)
}

/**
 * Holds eAuth identities verified by [EAuth2IdentityProofingAdapter], each bound to exactly one issuance transaction
 * through the AuthnRequest ID it was requested under. Bounded, short-lived, and consumed by the first read.
 */
internal class EAuthSamlIdentityResolver(
    private val adapter: EAuth2IdentityProofingAdapter,
    private val configuration: EAuthRegiXConfiguration,
    private val clock: Clock,
    private val capacity: Int = 10_000,
) : EAuthIdentityResolver {
    private class Pending(val requestId: String, val expiresAt: Instant)
    private class Verified(val identity: EAuthPidIdentity, val expiresAt: Instant)

    private val lock = Any()
    private val pending = LinkedHashMap<String, Pending>()
    private val verified = LinkedHashMap<String, Verified>()

    /** Signed AuthnRequest (base64, HTTP-POST binding) for [issuanceId]; a newer request replaces an unanswered one. */
    fun authnRequest(issuanceId: String): String {
        val now = clock.instant()
        val requestId = "_" + UUID.randomUUID().toString().replace("-", "")
        val request = adapter.buildAuthnRequestBase64(requestId, now)
        synchronized(lock) {
            prune(now)
            if (issuanceId !in pending && pending.size >= capacity) throw ProtocolFailure(FailureReason.MATCHING_SOURCE_UNAVAILABLE)
            pending[issuanceId] = Pending(requestId, now.plus(REQUEST_LIFETIME))
        }
        return request
    }

    /** Verifies the SAML response to the outstanding request of [issuanceId]; any refusal leaves no identity behind. */
    fun accept(issuanceId: String, samlResponseXml: String) {
        val now = clock.instant()
        val expected = synchronized(lock) { prune(now); pending[issuanceId] } ?: throw ProtocolFailure(FailureReason.MATCHING_INSUFFICIENT)
        val identity = translate(adapter.verifySamlResponse(samlResponseXml, expected.requestId, now))
        synchronized(lock) {
            if (pending[issuanceId] !== expected || (issuanceId !in verified && verified.size >= capacity)) {
                throw ProtocolFailure(FailureReason.MATCHING_INSUFFICIENT)
            }
            pending.remove(issuanceId)
            verified[issuanceId] = Verified(identity,
                minOf(identity.validNotOnOrAfter, identity.authenticatedAt.plus(configuration.maxAuthenticationAge)))
        }
    }

    override fun verifiedIdentity(issuanceId: String): EAuthPidIdentity? = synchronized(lock) {
        prune(clock.instant())
        verified.remove(issuanceId)?.identity
    }

    private fun prune(now: Instant) {
        pending.values.removeIf { !now.isBefore(it.expiresAt) }
        verified.values.removeIf { !now.isBefore(it.expiresAt) }
    }

    private fun translate(source: VerifiedEAuthIdentity) = EAuthPidIdentity(
        issuer = source.issuer, assertionId = source.assertionId,
        levelOfAssurance = source.assuranceLevel?.eidasUri ?: source.levelOfAssurance,
        identifierType = source.identifierType.name, nationalIdentifier = source.nationalIdentifier,
        familyName = null, dateOfBirth = source.dateOfBirth, authenticatedAt = source.authenticatedAt,
        validNotBefore = source.validNotBefore, validNotOnOrAfter = source.validNotOnOrAfter,
        // The adapter is configured with exactly this pinned IdP certificate, so it is the one that verified.
        signingCertificateSha256 = configuration.idpSigningCertificateSha256,
        fullName = source.personName,
    )

    private companion object {
        val REQUEST_LIFETIME: Duration = Duration.ofMinutes(15)
    }
}

/** GRAO PersonDataSearch supplies civil registry attributes. Portraits require a separate source. */
internal class RegiXGraoPersonRegistry(
    private val adapter: RegiXAuthenticSourceAdapter,
    private val callContext: RegiXCallContext,
) : RegiXPersonRegistry, AutoCloseable {
    override fun personsByEgn(egn: String): List<RegiXPersonRecord> {
        val record = try {
            adapter.queryGraoPersonData(egn, callContext)
        } catch (failure: RegiXException) {
            if (failure.code == "REGIX_NO_DATA") return emptyList()
            throw RegiXUnavailable("RegiX refused the query: ${failure.code}", failure)
        }
        return listOf(graoPidRecord(record))
    }

    override fun close() = adapter.close()
}

internal fun graoPidRecord(record: GraoPersonDataRecord): RegiXPersonRecord {
    val nationality = alpha2(record.nationalityCode) ?: alpha2(record.nationalityName)
    val birthplace = record.placeOfBirth
    val country = birthplace?.split(',', ';')?.asReversed()?.firstNotNullOfOrNull(::alpha2)
        ?: nationality?.takeIf { it == "BG" }
    val version = sha256Hex(Jcs.encode(JSON.valueToTree(linkedMapOf(
        "birth_date" to record.birthDate.toString(), "birth_place" to birthplace.orEmpty(),
        "death_date" to record.deathDate?.toString().orEmpty(), "egn" to record.egn,
        "family_name" to record.familyName, "first_name" to record.firstName,
        "nationality_code" to record.nationalityCode.orEmpty(), "nationality_name" to record.nationalityName.orEmpty(),
        "surname" to record.surName.orEmpty(),
    ))))
    return RegiXPersonRecord(
        egn = record.egn, firstName = record.firstName, surName = record.surName, familyName = record.familyName,
        birthDate = record.birthDate, birthCountry = country, birthRegion = null, birthLocality = birthplace,
        nationalities = listOfNotNull(nationality), deathDate = record.deathDate, recordVersion = version, portraitJpeg = null,
    )
}

private fun alpha2(source: String?): String? {
    val value = source?.trim()?.uppercase(Locale.ROOT) ?: return null
    return when {
        value == "100" || value == "РЕПУБЛИКА БЪЛГАРИЯ" -> "BG"
        else -> ISO_COUNTRY_NAMES[value]
    }
}

private val ISO_COUNTRY_NAMES = buildMap {
    val bulgarian = Locale.forLanguageTag("bg")
    for (code in Locale.getISOCountries()) {
        val country = Locale.Builder().setRegion(code).build()
        listOf(code, country.getISO3Country(), country.getDisplayCountry(Locale.ENGLISH), country.getDisplayCountry(bulgarian))
            .forEach { name -> put(name.uppercase(Locale.ROOT), code) }
    }
}

/** L1: the real EAUTH_REGIX bridges. Any missing or malformed setting refuses startup. */
internal fun configuredEAuthRegiXBridges(
    environment: Map<String, String>,
    configuration: EAuthRegiXConfiguration,
    clock: Clock,
): EAuthRegiXBridges {
    fun required(name: String): String = environment[name]?.trim()?.takeIf(String::isNotEmpty)
        ?: throw EAuthRegiXConfigurationException("EAUTH_REGIX requires $name")
    EAuthRegiXAdapterEnvironment.REQUIRED.forEach(::required)
    val (spKey, spCertificate) = serviceProviderKey(required(EAuthRegiXAdapterEnvironment.SP_KEYSTORE),
        required(EAuthRegiXAdapterEnvironment.SP_KEYSTORE_PASSWORD_FILE), clock.instant())
    val eAuth = try {
        // The IdP metadata must carry a valid signature by the out-of-band pinned IdP certificate.
        val metadata = EAuth2IdpMetadataLoader.parseAndVerify(
            Files.readString(Path.of(required(EAuthRegiXConfiguration.IDP_METADATA_FILE))), emptySet(), clock.instant(),
            expectedEntityId = configuration.idpEntityId, pinnedMetadataSigners = listOf(configuration.idpSigningCertificate),
        )
        val acs = EAuthRegiXConfiguration.httpsEndpoint(required(EAuthRegiXAdapterEnvironment.ACS_URL),
            EAuthRegiXAdapterEnvironment.ACS_URL)
        require(acs.rawPath == "/eauth/acs") { "eAuth ACS URL must use the /eauth/acs path" }
        val config: EAuth2Config = metadata.toConfig(
            spEntityId = required(EAuthRegiXAdapterEnvironment.SP_ENTITY_ID),
            assertionConsumerServiceUrl = acs.toASCIIString(),
            requestedServiceOid = required(EAuthRegiXAdapterEnvironment.SERVICE_OID),
            requestedProviderOid = required(EAuthRegiXAdapterEnvironment.PROVIDER_OID),
            spSigningKey = spKey, spCertificate = spCertificate,
        )
        EAuth2IdentityProofingAdapter(config.copy(pinnedIdpCertificates = listOf(configuration.idpSigningCertificate),
            maxAuthnAge = configuration.maxAuthenticationAge))
    } catch (failure: EAuthRegiXConfigurationException) {
        throw failure
    } catch (failure: Exception) {
        throw EAuthRegiXConfigurationException("eAuth identity-proofing adapter (BGOW_EAUTH_*) cannot be configured: " +
            failure.message.orEmpty().take(200), failure)
    }
    val endpoint = configuration.regixEndpoint.toString()
    val binding = RegiXBinding.entries.singleOrNull { endpoint.lowercase().endsWith(it.pathSuffix.lowercase()) }
        ?: throw EAuthRegiXConfigurationException("${EAuthRegiXConfiguration.REGIX_ENDPOINT} is not a RegiXEntryPoint address")
    val policyName = environment[EAuthRegiXAdapterEnvironment.TLS_POLICY]?.trim()?.takeIf(String::isNotEmpty)
    val policy = if (policyName == null) RegiXTlsPolicy.TLS_1_3_ONLY else RegiXTlsPolicy.entries.singleOrNull { it.name == policyName }
        ?: throw EAuthRegiXConfigurationException("${EAuthRegiXAdapterEnvironment.TLS_POLICY} is not a supported policy")
    val privateNetwork = when (environment[EAuthRegiXAdapterEnvironment.ALLOW_STATE_PRIVATE_NETWORK]?.trim().orEmpty()) {
        "", "false" -> false
        "true" -> true
        else -> throw EAuthRegiXConfigurationException("${EAuthRegiXAdapterEnvironment.ALLOW_STATE_PRIVATE_NETWORK} must be true or false")
    }
    val registry = try {
        val adapter = RegiXAuthenticSourceAdapter(RegiXConfig(
            entryPointUrl = endpoint,
            administrationOid = required(EAuthRegiXAdapterEnvironment.ADMINISTRATION_OID),
            administrationName = required(EAuthRegiXAdapterEnvironment.ADMINISTRATION_NAME),
            serviceUri = required(EAuthRegiXAdapterEnvironment.SERVICE_URI),
            employeeIdentifier = required(EAuthRegiXAdapterEnvironment.EMPLOYEE_IDENTIFIER),
            mtlsSslContext = configuration.regixSslContext, binding = binding, tlsTransportPolicy = policy,
            allowStatePrivateNetwork = privateNetwork,
            resultSignerTrustAnchors = listOf(configuration.regixResultSignerCertificate),
        ))
        RegiXGraoPersonRegistry(adapter, adapter.defaultCallContext(required(EAuthRegiXAdapterEnvironment.LAW_REASON)))
    } catch (failure: EAuthRegiXConfigurationException) {
        throw failure
    } catch (failure: Exception) {
        throw EAuthRegiXConfigurationException("RegiX adapter (BGOW_REGIX_*) cannot be configured: " +
            failure.message.orEmpty().take(200), failure)
    }
    return EAuthRegiXBridges(EAuthSamlIdentityResolver(eAuth, configuration, clock), registry)
}

private fun serviceProviderKey(location: String, passwordFile: String, now: Instant): Pair<PrivateKey, X509Certificate> {
    val name = EAuthRegiXAdapterEnvironment.SP_KEYSTORE
    val loaded = EAuthRegiXConfiguration.loadPkcs12(location, passwordFile, name)
    try {
        val alias = loaded.store.aliases().toList().filter(loaded.store::isKeyEntry).singleOrNull()
            ?: throw EAuthRegiXConfigurationException("$name must hold exactly one private key entry")
        val key = loaded.store.getKey(alias, loaded.password.copyOf()) as? PrivateKey
        val certificate = loaded.store.getCertificate(alias) as? X509Certificate
        if (key == null || certificate == null) throw EAuthRegiXConfigurationException("$name must hold a private key with its X.509 certificate")
        EAuthRegiXConfiguration.requireCurrent(certificate, name, now)
        return key to certificate
    } catch (failure: EAuthRegiXConfigurationException) {
        throw failure
    } catch (failure: Exception) {
        throw EAuthRegiXConfigurationException("$name cannot be read", failure)
    } finally {
        loaded.password.fill('\u0000')
    }
}
