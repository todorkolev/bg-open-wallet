package bg.openwallet.attestationprovider

import java.net.InetAddress
import java.net.http.HttpClient
import java.nio.file.Path
import java.security.KeyFactory
import java.security.KeyPair
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.time.Clock
import java.time.Instant
import java.time.format.DateTimeParseException
import java.util.Base64
import java.util.concurrent.CountDownLatch

internal fun attestationConfigurationFromEnvironment(
    environment: Map<String, String>,
    clock: Clock = Clock.systemUTC(),
    httpClient: HttpClient? = null,
): AttestationConfiguration {
    fun required(name: String): String = environment[name]?.takeIf(String::isNotBlank)
        ?: error("required environment variable is missing: $name")
    fun decoded(name: String): ByteArray = Base64.getDecoder().decode(required(name)).copyOf()
    fun publicKey(name: String) = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(decoded(name)))
    fun keyPair(prefix: String) = KeyPair(publicKey("${prefix}_PUBLIC_KEY_X509"),
        KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(decoded("${prefix}_PRIVATE_KEY_PKCS8"))))

    val pidIssuer = configuredPidPublicOrigin(environment)
    val runId = CanonicalAttestationProfile.requireRunId(required("BGOW_RUN_ID"))
    val teardown = try { Instant.parse(required("BGOW_PLANNED_TEARDOWN")) } catch (failure: DateTimeParseException) {
        throw IllegalArgumentException("BGOW_PLANNED_TEARDOWN must be an ISO-8601 instant", failure)
    }
    val signer = keyPair("BGOW_ATTEST_DOCUMENT_SIGNER")
    val material = DocumentSignerMaterial(required("BGOW_ATTEST_DOCUMENT_SIGNER_KEY_VERSION"),
        teardown, signer,
        decoded("BGOW_ATTEST_DOCUMENT_SIGNER_CERTIFICATE_DER"), decoded("BGOW_ATTEST_IACA_CERTIFICATE_DER"),
        decoded("BGOW_ATTEST_DOCUMENT_SIGNER_CRL_DER"), required("BGOW_TRUST_PROJECTION_COMPACT_JWS"),
        publicKey("BGOW_TRUST_PROJECTION_SIGNER_PUBLIC_KEY_X509"), runId)
    val now = clock.instant()
    val mdlSigner = configuredExtendedSigner(environment, ExtendedSignerPurpose.MDL, teardown, now)
    val ehicSigner = configuredExtendedSigner(environment, ExtendedSignerPurpose.EHIC, teardown, now)
    val recordProvider = extendedRecordProviderFromEnvironment(environment, clock, httpClient)
    require(!(isProductionEnvironment(environment) && (mdlSigner != null || ehicSigner != null) &&
        recordProvider === UnavailableAuthoritativeExtendedRecordProvider)) {
        "production mDL/EHIC issuance requires BGOW_ATTEST_EXTENDED_RECORD_MODE=FILE or HTTP"
    }
    val admittedKaSpkis = environment["BGOW_ADMITTED_KA_SIGNER_SPKI_SHA256"].orEmpty()
        .split(',').map(String::trim).filter(String::isNotEmpty).toSet()
    val nonceSignerPrefix = "BGOW_ATTEST_NONCE_SIGNER"
    val production = isProductionEnvironment(environment)
    val nonceCallback = environment["BGOW_WP_INTERNAL_BASE_URL"]?.takeIf(String::isNotBlank)
    require(!production || nonceCallback != null) {
        "Production PoA nonce handoff requires BGOW_WP_INTERNAL_BASE_URL and BGOW_WP_ISSUER_CALLBACK_SECRET"
    }
    val callbackSecret = nonceCallback?.let { Base64.getUrlDecoder().decode(required("BGOW_WP_ISSUER_CALLBACK_SECRET")) }
    val nonceCallbackClient = httpClient ?: internalTlsHttpClientFromEnvironment(environment)
    val nonceTokens = if (environment.keys.any { it.startsWith(nonceSignerPrefix) }) {
        IssuerNonceTokens(
            keyPair(nonceSignerPrefix), nonceCallback,
            callbackSecret, nonceCallbackClient,
        )
    } else null
    val extendedEnabled = environment["BGOW_ATTEST_EXTENDED_ENABLED"]?.trim()?.equals("true", ignoreCase = true) == true ||
        mdlSigner != null || ehicSigner != null
    require(!production || !extendedEnabled || nonceTokens != null) {
        "Production extended issuance requires BGOW_ATTEST_NONCE_SIGNER_{PUBLIC_KEY_X509,PRIVATE_KEY_PKCS8}"
    }
    return AttestationConfiguration(
        runId = runId,
        clock = clock,
        teardown = teardown,
        grantSigner = publicKey("BGOW_PID_POA_GRANT_PUBLIC_KEY_X509"),
        accessTokenSigner = publicKey("BGOW_PID_PROVIDER_REALM_PUBLIC_KEY_X509"),
        walletAuthority = publicKey("BGOW_WALLET_ROOT_PUBLIC_KEY_X509"),
        statusEvidenceKey = publicKey("BGOW_STATUS_EVIDENCE_PUBLIC_KEY_X509"),
        pidTerminalizationKey = publicKey("BGOW_PID_TERMINALIZATION_PUBLIC_KEY_X509"),
        walletTerminalizationKey = publicKey("BGOW_WALLET_TERMINALIZATION_PUBLIC_KEY_X509"),
        documentSigner = material,
        statePath = Path.of(required("BGOW_ATTEST_STATE_PATH")),
        statusLifecycle = configuredStatusLifecycle(environment, httpClient),
        terminalizer = configuredEpochTerminalizer(environment, httpClient),
        admittedKaSignerSpkiSha256 = admittedKaSpkis,
        upstreamStatusResolver = configuredUpstreamStatusResolver(environment, runId),
        mdlSigner = mdlSigner,
        ehicSigner = ehicSigner,
        extendedRecordProvider = recordProvider,
        statusBaseUri = environment["BGOW_ATTEST_STATUS_BASE_URI"]?.let { value ->
            requireStatusBaseUri(value.trim())
        },
        authority = environment["BGOW_ATTEST_AUTHORITY"]?.let { value -> requireAuthority(value.trim()) }
            ?: DEFAULT_ATTESTATION_AUTHORITY,
        extendedStatusSigner = configuredExtendedStatusSigner(environment),
        extendedStatusPath = environment["BGOW_ATTEST_EXTENDED_STATUS_PATH"]?.let { value ->
            require(value.isNotBlank()) { "BGOW_ATTEST_EXTENDED_STATUS_PATH must not be blank" }
            Path.of(value)
        },
        issuerNonceTokens = nonceTokens,
        poaNonceCallback = nonceCallback?.let {
            IssuerNonceCallback(it, checkNotNull(callbackSecret), nonceCallbackClient)
        },
        requirePoaNonceCallback = production,
        extendedMinimumKeyAssurance = configuredExtendedMinimumAssurance(environment),
        pidIssuer = pidIssuer,
        extendedAuthority = environment["BGOW_ATTEST_EXTENDED_AUTHORITY"]?.trim()?.let(::requireAuthority),
        nonceSources = NonceSourcePolicy.fromEnvironment(environment["BGOW_ATTEST_TRUSTED_PROXY_CIDRS"]),
        maxNoncesPerSource = maxNoncesPerSourceFromEnvironment(environment["BGOW_ATTEST_MAX_NONCES_PER_SOURCE"]),
        statusRootNotAfter = environment["BGOW_ATTEST_STATUS_ROOT_CERTIFICATE_DER"]?.takeIf(String::isNotBlank)?.let { raw ->
            val der = Base64.getDecoder().decode(raw)
            (CertificateFactory.getInstance("X.509").generateCertificate(der.inputStream()) as X509Certificate).notAfter.toInstant()
        } ?: teardown.plusSeconds(31L * 86_400L),
    )
}

internal fun configuredExtendedMinimumAssurance(environment: Map<String, String>): AttestationKeyAssurance {
    val value = (environment["BGOW_ATTEST_EXTENDED_MIN_KEY_ASSURANCE"]
        ?: environment["BGOW_ATTEST_EXTENDED_MINIMUM_KEY_ASSURANCE"])?.trim() ?: return AttestationKeyAssurance.HIGH
    return AttestationKeyAssurance.entries.firstOrNull { it.wireValue == value || it.name == value.uppercase() }
        ?: error("Invalid BGOW_ATTEST_EXTENDED_MIN_KEY_ASSURANCE")
}

private val EXTENDED_SIGNER_SUFFIXES = listOf("SIGNER_PUBLIC_KEY_X509", "SIGNER_PRIVATE_KEY_PKCS8", "SIGNER_CERTIFICATE_DER", "IACA_CERTIFICATE_DER", "SIGNER_CRL_DER")

private fun strictBase64(environment: Map<String, String>, name: String): ByteArray {
    val value = environment[name]?.trim()?.takeIf(String::isNotEmpty)
        ?: throw IllegalArgumentException("required environment variable is missing: $name")
    return try { Base64.getDecoder().decode(value) } catch (failure: IllegalArgumentException) {
        throw IllegalArgumentException("$name must be standard base64", failure)
    }
}

private fun strictKeyPair(environment: Map<String, String>, publicName: String, privateName: String): KeyPair = try {
    val factory = KeyFactory.getInstance("EC")
    val pair = KeyPair(
        factory.generatePublic(X509EncodedKeySpec(strictBase64(environment, publicName))),
        factory.generatePrivate(PKCS8EncodedKeySpec(strictBase64(environment, privateName))),
    )
    require(ecP256KeyPairMatches(pair)) { "$publicName / $privateName private key does not match public key" }
    pair
} catch (failure: java.security.GeneralSecurityException) {
    throw IllegalArgumentException("$publicName / $privateName is not a valid EC key pair", failure)
}

/**
 * Optional purpose-scoped mDL / EHIC document signer, configured all-or-nothing from
 * `BGOW_ATTEST_<MDL|EHIC>_{SIGNER_PUBLIC_KEY_X509,SIGNER_PRIVATE_KEY_PKCS8,SIGNER_CERTIFICATE_DER,IACA_CERTIFICATE_DER,SIGNER_CRL_DER}`
 * and validated (chain, EKU, CRL, key binding) at startup.
 */
internal fun configuredExtendedSigner(
    environment: Map<String, String>,
    purpose: ExtendedSignerPurpose,
    teardown: Instant,
    now: Instant,
): ExtendedDocumentSignerMaterial? {
    val names = EXTENDED_SIGNER_SUFFIXES.map { "BGOW_ATTEST_${purpose.name}_$it" }
    val present = names.filter { !environment[it].isNullOrBlank() }
    if (present.isEmpty()) return null
    require(present.size == names.size) { "${purpose.name} signer configuration is incomplete; missing ${names - present.toSet()}" }
    val material = ExtendedDocumentSignerMaterial(
        purpose = purpose,
        keyPair = strictKeyPair(environment, names[0], names[1]),
        documentSignerDer = strictBase64(environment, names[2]),
        iacaDer = strictBase64(environment, names[3]),
        crlDer = strictBase64(environment, names[4]),
        teardown = teardown,
    )
    try {
        material.validateAt(now)
    } catch (failure: ProtocolFailure) {
        throw IllegalArgumentException("${purpose.name} signer material is not currently valid (${failure.reason})", failure)
    }
    return material
}

/** Optional dedicated `statuslist+jwt` signer: `BGOW_ATTEST_EXTENDED_STATUS_SIGNER_{PUBLIC_KEY_X509,PRIVATE_KEY_PKCS8,CERTIFICATE_DER}`. */
internal fun configuredExtendedStatusSigner(environment: Map<String, String>): ExtendedStatusSigner? {
    val names = listOf("PUBLIC_KEY_X509", "PRIVATE_KEY_PKCS8", "CERTIFICATE_DER").map { "BGOW_ATTEST_EXTENDED_STATUS_SIGNER_$it" }
    val present = names.filter { !environment[it].isNullOrBlank() }
    if (present.isEmpty()) return null
    require(present.size == names.size) { "extended status signer configuration is incomplete; missing ${names - present.toSet()}" }
    val certificate = strictBase64(environment, names[2])
    try {
        (CertificateFactory.getInstance("X.509").generateCertificate(certificate.inputStream()) as X509Certificate).encoded
            .also { require(it.contentEquals(certificate)) { "${names[2]} must be exact DER" } }
    } catch (failure: java.security.cert.CertificateException) {
        throw IllegalArgumentException("${names[2]} is not an X.509 certificate", failure)
    }
    return try {
        ExtendedStatusSigner(strictKeyPair(environment, names[0], names[1]), listOf(certificate))
    } catch (failure: ProtocolFailure) {
        throw IllegalArgumentException("extended status signer key must be EC P-256 (${failure.reason})", failure)
    }
}

/** The listener socket: `BGOW_ATTEST_BIND_HOST` (IP literal or `localhost`, default loopback) and `BGOW_ATTEST_PORT`. */
internal data class AttestationListener(val bindAddress: InetAddress, val port: Int)

internal fun attestationListenerFromEnvironment(environment: Map<String, String>): AttestationListener {
    val rawPort = environment["BGOW_ATTEST_PORT"]?.trim()?.takeIf(String::isNotEmpty)
        ?: throw IllegalArgumentException("required environment variable is missing: BGOW_ATTEST_PORT")
    val port = rawPort.takeIf { it.matches(Regex("^[1-9][0-9]{0,4}$")) }?.toInt()?.takeIf { it in 1..65_535 }
        ?: throw IllegalArgumentException("BGOW_ATTEST_PORT must be an integer within 1..65535")
    val host = environment["BGOW_ATTEST_BIND_HOST"]?.trim()
    val bindAddress = when {
        host == null || host == "localhost" -> InetAddress.getLoopbackAddress()
        host.isEmpty() -> throw IllegalArgumentException("BGOW_ATTEST_BIND_HOST must not be blank")
        else -> try {
            InetAddress.ofLiteral(host.removePrefix("[").removeSuffix("]"))
        } catch (failure: IllegalArgumentException) {
            throw IllegalArgumentException("BGOW_ATTEST_BIND_HOST must be an IP literal or localhost", failure)
        }
    }
    val proxyCidrs = environment["BGOW_ATTEST_TRUSTED_PROXY_CIDRS"]
    require(bindAddress.isLoopbackAddress || proxyCidrs != null) {
        "non-loopback binding requires BGOW_ATTEST_TRUSTED_PROXY_CIDRS"
    }
    NonceSourcePolicy.fromEnvironment(proxyCidrs)
    return AttestationListener(bindAddress, port)
}

fun main() {
    val environment = System.getenv()
    fun required(name: String): String = environment[name]?.takeIf(String::isNotBlank)
        ?: error("required environment variable is missing: $name")
    fun decoded(name: String): ByteArray = Base64.getDecoder().decode(required(name)).copyOf()
    fun publicKey(name: String) = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(decoded(name)))
    fun keyPair(prefix: String) = KeyPair(publicKey("${prefix}_PUBLIC_KEY_X509"),
        KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(decoded("${prefix}_PRIVATE_KEY_PKCS8"))))

    val tlsMaterial = TlsServerMaterial(keyPair("BGOW_TRANSPORT_TLS_EDGE"), listOf(
        decoded("BGOW_TRANSPORT_TLS_EDGE_CERTIFICATE_DER"), decoded("BGOW_TRANSPORT_TLS_ROOT_CERTIFICATE_DER")))
    val configuration = attestationConfigurationFromEnvironment(environment)
    val listener = attestationListenerFromEnvironment(environment)
    val extendedPort = environment["BGOW_ATTEST_EXTENDED_PORT"]?.let { value ->
        requireNotNull(value.trim().toIntOrNull()?.takeIf { it in 1..65535 }) {
            "BGOW_ATTEST_EXTENDED_PORT must be an integer within 1..65535"
        }
    } ?: if (configuration.mdlSigner != null || configuration.ehicSigner != null ||
        environment["BGOW_ATTEST_EXTENDED_ENABLED"]?.trim()?.equals("true", ignoreCase = true) == true) 8444 else null
    require(extendedPort != listener.port) { "Extended and PoA ingress require distinct ports" }
    AttestationApplication.start(configuration, tlsMaterial, bindAddress = listener.bindAddress, port = listener.port,
        extendedPort = extendedPort, retirementSweepInterval = java.time.Duration.ofSeconds(1)).use { application ->
        val shutdown = Thread(application::close, "attestation-shutdown")
        Runtime.getRuntime().addShutdownHook(shutdown)
        try {
            CountDownLatch(1).await()
        } finally {
            runCatching { Runtime.getRuntime().removeShutdownHook(shutdown) }
        }
    }
}
