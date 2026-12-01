package bg.openwallet.attestationprovider

import java.nio.file.Path
import java.security.KeyFactory
import java.security.KeyPair
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.time.Clock
import java.time.Instant
import java.util.Base64
import java.util.concurrent.CountDownLatch

private fun required(name: String): String = System.getenv(name)?.takeIf(String::isNotBlank)
    ?: error("required environment variable is missing: $name")
private fun decoded(name: String): ByteArray = Base64.getDecoder().decode(required(name)).copyOf()
private fun publicKey(name: String) = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(decoded(name)))
private fun keyPair(prefix: String) = KeyPair(publicKey("${prefix}_PUBLIC_KEY_X509"),
    KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(decoded("${prefix}_PRIVATE_KEY_PKCS8"))))

fun main() {
    val runId = CanonicalAttestationProfile.requireRunId(required("BGOW_RUN_ID"))
    val signer = keyPair("BGOW_ATTEST_DOCUMENT_SIGNER")
    val material = DocumentSignerMaterial(required("BGOW_ATTEST_DOCUMENT_SIGNER_KEY_VERSION"),
        Instant.parse(required("BGOW_PLANNED_TEARDOWN")), signer,
        decoded("BGOW_ATTEST_DOCUMENT_SIGNER_CERTIFICATE_DER"), decoded("BGOW_ATTEST_IACA_CERTIFICATE_DER"),
        decoded("BGOW_ATTEST_DOCUMENT_SIGNER_CRL_DER"), required("BGOW_TRUST_PROJECTION_COMPACT_JWS"),
        publicKey("BGOW_TRUST_PROJECTION_SIGNER_PUBLIC_KEY_X509"), runId)
    val tlsMaterial = TlsServerMaterial(keyPair("BGOW_TRANSPORT_TLS_EDGE"), listOf(
        decoded("BGOW_TRANSPORT_TLS_EDGE_CERTIFICATE_DER"), decoded("BGOW_TRANSPORT_TLS_ROOT_CERTIFICATE_DER")))
    val admittedKaSpkis = System.getenv("BGOW_ADMITTED_KA_SIGNER_SPKI_SHA256").orEmpty()
        .split(',').map(String::trim).filter(String::isNotEmpty).toSet()
    val configuration = AttestationConfiguration(runId, Clock.systemUTC(), Instant.parse(required("BGOW_PLANNED_TEARDOWN")),
        publicKey("BGOW_PID_POA_GRANT_PUBLIC_KEY_X509"), publicKey("BGOW_PID_PROVIDER_REALM_PUBLIC_KEY_X509"),
        publicKey("BGOW_WALLET_ROOT_PUBLIC_KEY_X509"), publicKey("BGOW_STATUS_EVIDENCE_PUBLIC_KEY_X509"),
        publicKey("BGOW_PID_TERMINALIZATION_PUBLIC_KEY_X509"), publicKey("BGOW_WALLET_TERMINALIZATION_PUBLIC_KEY_X509"),
        material, Path.of(required("BGOW_ATTEST_STATE_PATH")), admittedKaSignerSpkiSha256 = admittedKaSpkis)
    AttestationApplication.start(configuration, tlsMaterial, port = required("BGOW_ATTEST_PORT").toInt()).use {
        CountDownLatch(1).await()
    }
}
