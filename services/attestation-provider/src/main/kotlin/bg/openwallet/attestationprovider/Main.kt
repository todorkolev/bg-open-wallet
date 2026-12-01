package bg.openwallet.attestationprovider

import java.net.http.HttpClient
import java.nio.file.Path
import java.security.KeyFactory
import java.security.KeyPair
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.time.Clock
import java.time.Instant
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

    val runId = CanonicalAttestationProfile.requireRunId(required("BGOW_RUN_ID"))
    val teardown = Instant.parse(required("BGOW_PLANNED_TEARDOWN"))
    val signer = keyPair("BGOW_ATTEST_DOCUMENT_SIGNER")
    val material = DocumentSignerMaterial(required("BGOW_ATTEST_DOCUMENT_SIGNER_KEY_VERSION"),
        teardown, signer,
        decoded("BGOW_ATTEST_DOCUMENT_SIGNER_CERTIFICATE_DER"), decoded("BGOW_ATTEST_IACA_CERTIFICATE_DER"),
        decoded("BGOW_ATTEST_DOCUMENT_SIGNER_CRL_DER"), required("BGOW_TRUST_PROJECTION_COMPACT_JWS"),
        publicKey("BGOW_TRUST_PROJECTION_SIGNER_PUBLIC_KEY_X509"), runId)
    val admittedKaSpkis = environment["BGOW_ADMITTED_KA_SIGNER_SPKI_SHA256"].orEmpty()
        .split(',').map(String::trim).filter(String::isNotEmpty).toSet()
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
    )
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
    AttestationApplication.start(configuration, tlsMaterial, port = required("BGOW_ATTEST_PORT").toInt()).use {
        CountDownLatch(1).await()
    }
}
