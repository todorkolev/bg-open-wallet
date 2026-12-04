package bg.openwallet.pidprovider

import io.r2dbc.spi.ConnectionFactory
import io.r2dbc.spi.ConnectionFactories
import org.flywaydb.core.Flyway
import org.springframework.boot.autoconfigure.SpringBootApplication
import org.springframework.boot.reactor.netty.NettyReactiveWebServerFactory
import org.springframework.boot.reactor.netty.NettyServerCustomizer
import org.springframework.boot.runApplication
import org.springframework.boot.web.server.WebServerFactoryCustomizer
import org.springframework.context.annotation.Bean
import org.springframework.scheduling.annotation.EnableScheduling
import org.springframework.scheduling.annotation.Scheduled
import org.springframework.r2dbc.connection.R2dbcTransactionManager
import org.springframework.r2dbc.core.DatabaseClient
import org.springframework.transaction.reactive.TransactionalOperator
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyFactory
import java.security.KeyPair
import java.security.cert.CertificateFactory
import java.security.cert.X509CRL
import java.security.cert.X509Certificate
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.time.Clock
import java.time.Instant
import java.util.Base64

/**
 * Lite-mode configuration, matching `RpRegistryConfiguration`. Spring requires a non-final
 * configuration class and non-final bean-producing methods only when it has to CGLIB-subclass the
 * class to intercept inter-bean calls. Kotlin makes both final by default and no
 * `allopen`/`kotlin-spring` plugin is applied to any first-party module, so with the
 * `@Configuration` default of `proxyBeanMethods = true` this class could never be parsed and the
 * deployed composition could never start on any machine. Declaring lite mode removes that hazard by
 * construction rather than detecting it: there is no CGLIB subclass to create, so finality is
 * irrelevant.
 *
 * Lite mode is safe here because no bean-producing method below calls another one: every
 * collaborator arrives as a method parameter, and the remaining helpers (`required`, `keyPair`,
 * `publicKey`, `certificate`, `crl`, `decode`, `composePidIssuanceService`,
 * `configuredCanonicalLineage`) produce no beans, so no bean can be built twice.
 */
@SpringBootApplication(proxyBeanMethods = false)
@EnableScheduling
class PidProviderApplication {
    @Bean
    fun clock(): Clock = Clock.systemUTC()

    @Bean
    fun connectionFactory(): ConnectionFactory = ConnectionFactories.get(required("BGOW_PID_R2DBC_URL"))

    @Bean
    fun pidStateStore(connectionFactory: ConnectionFactory, clock: Clock): PidStateStore {
        val database = DatabaseClient.create(connectionFactory)
        return PidStateStore(R2dbcPidPersistence(database, TransactionalOperator.create(R2dbcTransactionManager(connectionFactory)),
            clock, sagaCipher()))
    }

    @Bean
    fun pidIssuanceService(connectionFactory: ConnectionFactory, store: PidStateStore, clock: Clock): PidIssuanceService {
        val runId = required("BGOW_RUN_ID")
        val plannedTeardown = Instant.parse(required("BGOW_PLANNED_TEARDOWN"))
        val walletRoot = publicKey(required("BGOW_PID_WALLET_ROOT_PUBLIC_KEY_X509"))
        val receiptKey = keyPair("BGOW_PID_RECEIPT")
        val poaGrantKey = keyPair("BGOW_PID_POA_GRANT")
        val poaAccessTokenKey = keyPair("BGOW_PID_POA_ACCESS_TOKEN")
        val sdKey = keyPair("BGOW_PID_SD_JWT")
        val sdMaterial = SdJwtSignerMaterial(
            CanonicalPidProfile.sdJwtSignerLogicalKeyId,
            required("BGOW_PID_SD_JWT_SIGNER_KEY_VERSION"),
            sdKey,
            required("BGOW_PID_SD_JWT_CERTIFICATE_CHAIN_DER").split(',').map { decode(it.trim()) },
        )
        val dsKey = keyPair("BGOW_PID_DOCUMENT_SIGNER")
        val dsCertificate = certificate(required("BGOW_PID_DOCUMENT_SIGNER_CERTIFICATE_DER"))
        val material = DocumentSignerMaterial(
            required("BGOW_PID_DOCUMENT_SIGNER_KEY_VERSION"), Instant.parse(required("BGOW_PID_DOCUMENT_SIGNER_ACTIVATED_AT")),
            plannedTeardown, dsKey, dsCertificate.encoded.copyOf(),
            certificate(required("BGOW_PID_IACA_CERTIFICATE_DER")).encoded.copyOf(), crl(required("BGOW_PID_DOCUMENT_SIGNER_CRL_DER")).encoded.copyOf(),
        )
        val statusExpiry = Instant.parse(required("BGOW_PID_ATTESTATION_STATUS_EXPIRES_AT"))
        val attestationProfile = AttestationProfile(
            required("BGOW_WALLET_VERSION"), CanonicalPidProfile.walletCertificationUri, CanonicalPidProfile.keyCertificationUri,
            CanonicalPidProfile.statusUri(CanonicalPidProfile.wiaStatusTemplate, runId, "list-1"),
            CanonicalPidProfile.statusUri(CanonicalPidProfile.kaStatusTemplate, runId, "list-1"), statusExpiry,
            required("BGOW_PID_WIA_STATUS_INDEX").toInt(), required("BGOW_PID_KA_STATUS_INDEX").toInt(),
        )
        val lineage = configuredCanonicalLineage(System.getenv())
        val (attestationTrust, attestationStatus) = configuredAttestationVerification(DatabaseClient.create(connectionFactory), attestationProfile)
        return composePidIssuanceService(
            clock, runId, walletRoot, receiptKey, poaGrantKey, poaAccessTokenKey, MdocIssuer(material, clock), SdJwtIssuer(sdMaterial),
            store, attestationProfile,
            plannedTeardown, lineage,
            publicKey(required("BGOW_PID_WALLET_CLEANUP_AUTHORITY_PUBLIC_KEY_X509")), configuredWalletCleanup(System.getenv(), clock),
            publicKey(required("BGOW_PID_POA_CONSENT_AUTHORITY_PUBLIC_KEY_X509")),
            publicKey(required("BGOW_PID_UNIT_INVALIDATION_AUTHORITY_PUBLIC_KEY_X509")),
            attestationSignerTrust = attestationTrust, attestationStatusResolver = attestationStatus,
            environment = System.getenv(),
            epochTerminalizationKey = System.getenv("BGOW_PID_TERMINALIZATION_BEARER_TOKEN")?.takeIf(String::isNotBlank)?.let {
                keyPair("BGOW_PID_TERMINALIZATION")
            },
            issuerNonceTokens = configuredIssuerNonceTokens(System.getenv()),
        )
    }

    /** The same composition seam is used by the deployed bean and its end-to-end test. */
    internal fun composePidIssuanceService(
        clock: Clock,
        runId: String,
        walletRoot: java.security.PublicKey,
        receiptKey: KeyPair,
        poaGrantKey: KeyPair,
        poaAccessTokenKey: KeyPair,
        mdocIssuer: MdocIssuer,
        sdJwtIssuer: SdJwtIssuer,
        store: PidStateStore,
        attestationProfile: AttestationProfile,
        plannedTeardown: Instant,
        lineage: CanonicalLineageConfiguration,
        cleanupAuthority: java.security.PublicKey,
        cleanupCounterpart: WalletCleanupCounterpart,
        consentAuthority: java.security.PublicKey,
        unitInvalidationAuthority: java.security.PublicKey,
        poaReleaseDelay: java.time.Duration = java.time.Duration.ofMillis(CanonicalPidProfile.poaReleaseMinimumMillis),
        attestationSignerTrust: AttestationSignerTrust? = null,
        attestationStatusResolver: AttestationStatusResolver = unavailableAttestationStatus,
        environment: Map<String, String> = emptyMap(),
        canonicalSource: CanonicalPidSource? = null,
        identityBridges: EAuthRegiXBridges? = null,
        epochTerminalizationKey: KeyPair? = null,
        issuerNonceTokens: IssuerNonceTokens? = null,
    ): PidIssuanceService {
        // B-C1: BGOW_PID_IDENTITY_MODE is validated on every composition, so EAUTH_REGIX with a missing
        // or malformed eAuth/RegiX configuration refuses to start before any request is admitted.
        val publicOrigin = configuredPidPublicOrigin(environment)
        val extendedScopes = ExtendedCredentialScope.parseEnabled(environment["BGOW_PID_EXTENDED_SCOPES"])
        val standaloneMobileEnabled = standaloneMobilePidEnabled(environment, extendedScopes, issuerNonceTokens)
        val identityMode = PidIdentityMode.fromEnvironment(environment)
        if (canonicalSource != null && identityMode != PidIdentityMode.SYNTHETIC) {
            error("an injected canonical PID source requires ${PidIdentityMode.ENVIRONMENT}=SYNTHETIC")
        }
        val nationalSource = canonicalSource ?: configuredNationalSource(environment, clock, lineage, identityBridges, plannedTeardown) {
            CanonicalPidSource { issuanceId ->
                val now = clock.instant()
                CanonicalPidDecision(syntheticCanonicalRecord(issuanceId, now, now, plannedTeardown),
                    lineage.predecessorPairReference, lineage.reissuanceKind, lineage.lostUnitStatusCommitReference,
                    lineage.lostUnitInvalidationProof)
            }
        }
        val minimumAssurance = PidKeyAssurance.configured(environment["BGOW_PID_MIN_KEY_ASSURANCE"])
        val source = configuredPidSource(environment, runId, clock, nationalSource)
        val pidNonceCallback = configuredPidNonceCallback(environment)
        return PidIssuanceService(runId, walletRoot, source, mdocIssuer, sdJwtIssuer, receiptKey, clock, store,
            attestationProfile, poaGrantKey = poaGrantKey, poaTokenKey = poaAccessTokenKey,
            walletCleanup = VerifiedWalletCleanup(cleanupAuthority, clock::instant, cleanupCounterpart),
            consentAuthority = VerifiedPoaConsentAuthority(consentAuthority, clock::instant),
            unitInvalidationAuthority = VerifiedUnitInvalidationAuthority(unitInvalidationAuthority, clock::instant),
            poaReleaseDelay = poaReleaseDelay, attestationSignerTrust = attestationSignerTrust,
            attestationStatusResolver = attestationStatusResolver, plannedTeardown = plannedTeardown,
            extendedScopes = extendedScopes, redirectUris = pidRedirectUris(environment["BGOW_PID_ALLOWED_REDIRECT_URIS"]),
            nationalBrowserSource = nationalSource as? EAuthRegiXPidSource, epochTerminalizationKey = epochTerminalizationKey,
            issuerNonceTokens = issuerNonceTokens, publicOrigin = publicOrigin, minimumKeyAssurance = minimumAssurance,
            standaloneMobileEnabled = standaloneMobileEnabled,
            standaloneMinimumKeyAssurance = environment["BGOW_PID_MIN_KEY_ASSURANCE"]?.let { minimumAssurance }
                ?: PidKeyAssurance.configured(environment["BGOW_PID_STANDALONE_MINIMUM_KEY_ASSURANCE"]),
            pidNonceCallback = pidNonceCallback,
            requirePidNonceCallback = true)
    }

    @Bean
    fun teardownWorker(service: PidIssuanceService): PidTeardownWorker = PidTeardownWorker(service)

    @Bean
    fun jwks(): Map<String, Any> {
        val key = publicKey(required("BGOW_PID_POA_ACCESS_TOKEN_PUBLIC_KEY_X509"))
        val jwk = PublicJwk.fromKey(key)
        require(jwk.crv == "P-256") { "PoA access token signing key must be P-256" }
        return mapOf("keys" to listOf(mapOf(
            "alg" to "ES256", "use" to "sig", "kid" to deriveKeyVersionId(CanonicalPidProfile.poaAccessTokenKeyId, key),
            "kty" to jwk.kty, "crv" to jwk.crv, "x" to jwk.x, "y" to jwk.y,
        )))
    }

    @Bean
    fun nettyIdleTimeoutCustomizer(): WebServerFactoryCustomizer<NettyReactiveWebServerFactory> =
        WebServerFactoryCustomizer { factory ->
            factory.addServerCustomizers(NettyServerCustomizer { httpServer ->
                installPidH2HeaderOrderRecorder(httpServer.idleTimeout(java.time.Duration.ofSeconds(30)))
            })
        }

    /**
     * The schema migration is the only producer in this composition that performs I/O while the
     * context refreshes, and nothing injects the resulting [Flyway]. It is declared last so the
     * container builds every other production bean before the database is contacted; the deployed
     * behaviour is unchanged because the container still creates all singletons and runs the
     * migration before the HTTP server is started, and Spring gives no ordering contract between
     * independent bean-producing methods. Declaring it last is what lets a probe distinguish "the whole
     * production composition was built and only the database was unreachable" from "construction
     * stopped early", so a removed production producer cannot hide behind the database boundary.
     */
    @Bean(initMethod = "migrate")
    fun migrations(): Flyway = Flyway.configure().dataSource(required("BGOW_PID_JDBC_URL"), required("BGOW_PID_DATABASE_USER"),
        required("BGOW_PID_DATABASE_PASSWORD")).locations("classpath:db/migration")
        .javaMigrations(V6__Encrypt_pid_sagas(sagaCipher())).load()

    internal fun configuredPidNonceCallback(environment: Map<String, String>): IssuerNonceCallback {
        val callback = environment["BGOW_WP_INTERNAL_BASE_URL"]?.takeIf(String::isNotBlank)
            ?: error("required environment variable is missing: BGOW_WP_INTERNAL_BASE_URL")
        val secretRaw = environment["BGOW_WP_ISSUER_CALLBACK_SECRET"]?.takeIf(String::isNotBlank)
            ?: error("required environment variable is missing: BGOW_WP_ISSUER_CALLBACK_SECRET")
        return IssuerNonceCallback(
            callback,
            Base64.getUrlDecoder().decode(secretRaw),
            internalTlsHttpClientFromEnvironment(environment),
        )
    }

    private fun configuredIssuerNonceTokens(environment: Map<String, String>): IssuerNonceTokens? {
        val prefix = "BGOW_PID_NONCE_SIGNER"
        val callback = environment["BGOW_WP_INTERNAL_BASE_URL"]?.takeIf(String::isNotBlank)
        if (environment.keys.none { it.startsWith(prefix) }) return null
        return IssuerNonceTokens(
            keyPair(prefix), callback,
            callback?.let { Base64.getUrlDecoder().decode(required("BGOW_WP_ISSUER_CALLBACK_SECRET")) },
            internalTlsHttpClientFromEnvironment(environment),
        )
    }

    private fun sagaCipher() = PidSagaCipher(decode(required("BGOW_PID_SAGA_ENCRYPTION_KEY_BASE64")))

    private fun keyPair(prefix: String): KeyPair = KeyPair(
        publicKey(required("${prefix}_PUBLIC_KEY_X509")),
        KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(decode(required("${prefix}_PRIVATE_KEY_PKCS8")))),
    )
    private fun publicKey(value: String) = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(decode(value)))
    private fun certificate(value: String) = CertificateFactory.getInstance("X.509").generateCertificate(decode(value).inputStream()) as X509Certificate
    private fun crl(value: String) = CertificateFactory.getInstance("X.509").generateCRL(decode(value).inputStream()) as X509CRL
    private fun decode(value: String): ByteArray = Base64.getDecoder().decode(value).copyOf()
    private fun required(name: String): String = System.getenv(name)?.takeIf(String::isNotBlank)
        ?: error("required environment variable is missing: $name")

    private fun configuredAttestationVerification(
        database: DatabaseClient, profile: AttestationProfile,
    ): Pair<AttestationSignerTrust?, AttestationStatusResolver> {
        val settings = listOf(
            "WALLET_ROOT_CERTIFICATE_DER", "WIA_SIGNER_SPKIS", "KA_SIGNER_SPKIS", "STATUS_ROOT_CERTIFICATE_DER",
            "WIA_STATUS_SIGNER_SPKIS", "KA_STATUS_SIGNER_SPKIS", "WIA_STATUS_PROJECTION_FILE", "KA_STATUS_PROJECTION_FILE",
        ).map { "BGOW_PID_$it" }
        if (settings.none { System.getenv(it) != null }) return null to unavailableAttestationStatus
        settings.forEach { required(it) }

        fun admittedKeys(name: String) = required(name).split(',').map { publicKey(it.trim()) }.toSet()
        val attestationTrust = AttestationSignerTrust(
            certificate(required("BGOW_PID_WALLET_ROOT_CERTIFICATE_DER")),
            admittedKeys("BGOW_PID_WIA_SIGNER_SPKIS"), admittedKeys("BGOW_PID_KA_SIGNER_SPKIS"),
        )
        val statusTrust = AttestationSignerTrust(
            certificate(required("BGOW_PID_STATUS_ROOT_CERTIFICATE_DER")),
            admittedKeys("BGOW_PID_WIA_STATUS_SIGNER_SPKIS"), admittedKeys("BGOW_PID_KA_STATUS_SIGNER_SPKIS"),
        )
        val paths = mapOf(
            AttestationSignerRole.WIA to Path.of(required("BGOW_PID_WIA_STATUS_PROJECTION_FILE")),
            AttestationSignerRole.KA to Path.of(required("BGOW_PID_KA_STATUS_PROJECTION_FILE")),
        )
        return attestationTrust to SignedAttestationStatusResolver(statusTrust, R2dbcAttestationStatusHeadStore(database)) { role, uri ->
            val initialUri = when (role) {
                AttestationSignerRole.WIA -> profile.wiaStatusUri
                AttestationSignerRole.KA -> profile.kaStatusUri
            }
            readWalletStatusProjection(role, uri, initialUri, paths.getValue(role))
        }
    }
}

data class CanonicalLineageConfiguration(
    val predecessorPairReference: String?,
    val reissuanceKind: ReissuanceKind,
    val lostUnitStatusCommitReference: String?,
    val lostUnitInvalidationProof: String?,
)

internal fun configuredCanonicalLineage(environment: Map<String, String>): CanonicalLineageConfiguration {
    fun optional(name: String) = environment[name]?.takeIf(String::isNotBlank)
    val predecessor = optional("BGOW_PID_PREDECESSOR_PAIR_REFERENCE")
    val kindText = optional("BGOW_PID_REISSUANCE_KIND")
    val status = optional("BGOW_PID_LOST_UNIT_STATUS_COMMIT_REFERENCE")
    val proof = optional("BGOW_PID_LOST_UNIT_INVALIDATION_PROOF_JWS")
    if (predecessor == null) {
        if (kindText != null || status != null || proof != null) error("initial canonical lineage cannot carry reissuance fields")
        return CanonicalLineageConfiguration(null, ReissuanceKind.INITIAL, null, null)
    }
    val kind = kindText?.let { runCatching { ReissuanceKind.valueOf(it) }.getOrNull() }
        ?: error("canonical predecessor requires BGOW_PID_REISSUANCE_KIND")
    if (kind == ReissuanceKind.INITIAL) error("canonical predecessor cannot use INITIAL")
    if (kind == ReissuanceKind.LOST_UNIT_REPLACEMENT && (status == null || proof == null)) {
        error("lost-unit canonical lineage requires status commit and invalidation proof")
    }
    if (kind == ReissuanceKind.ORDINARY_REISSUANCE && (status != null || proof != null)) {
        error("ordinary canonical lineage cannot carry lost-unit evidence")
    }
    return CanonicalLineageConfiguration(predecessor, kind, status, proof)
}

class PidTeardownWorker(private val service: PidIssuanceService) {
    @Scheduled(fixedDelay = 1000)
    fun purgeExpiredMaterial() { service.purgeAtTeardown() }
}

internal fun syntheticCanonicalRecord(
    issuanceId: String,
    retrievedAt: Instant,
    validFrom: Instant,
    validUntil: Instant,
    birthDate: String = "1990-02-03",
): CanonicalPidRecord {
    val claims = linkedMapOf<String, Any>(
        "family_name" to "Синтетичен", "given_name" to "Тест", "birth_date" to birthDate,
        "birth_place" to linkedMapOf("country" to "BG", "locality" to "Синтетичен град"), "nationality" to listOf("BG"),
        "issuing_authority" to "BGOW synthetic issuer", "issuing_country" to "BG",
        "portrait" to byteArrayOf(0xff.toByte(), 0xd8.toByte(), 0xff.toByte(), 0xd9.toByte()),
        "personal_administrative_number" to "SYN-${sha256Hex(issuanceId.toByteArray()).take(8)}",
    )
    return CanonicalPidRecord("SYN-${sha256Hex(issuanceId.toByteArray()).take(16)}", retrievedAt, validFrom, validUntil, "EXACT_MATCH", claims,
        claims.keys.associateWith { mapOf("source_field" to it, "source_record_version" to "1") })
}

fun main(args: Array<String>) {
    PidIdentityMode.fromEnvironment(System.getenv())
    runApplication<PidProviderApplication>(*args)
}

internal fun standaloneMobilePidEnabled(
    environment: Map<String, String>, scopes: Set<ExtendedCredentialScope>, signer: IssuerNonceTokens?,
): Boolean {
    val production = environment["BGOW_ENVIRONMENT"]?.trim()?.lowercase() in setOf("prod", "production")
    val mobileEnabled = environment["BGOW_PID_MOBILE_ISSUANCE_ENABLED"]?.trim()?.lowercase()?.let {
        it.toBooleanStrictOrNull() ?: error("BGOW_PID_MOBILE_ISSUANCE_ENABLED must be true or false")
    } ?: (signer != null)
    require(!production || (scopes.isEmpty() && !mobileEnabled) || signer != null) {
        "Production mobile issuance requires BGOW_PID_NONCE_SIGNER_{PUBLIC_KEY_X509,PRIVATE_KEY_PKCS8}"
    }
    return mobileEnabled && signer != null
}
