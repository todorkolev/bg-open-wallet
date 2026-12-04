package bg.openwallet.demostack

import bg.openwallet.pidprovider.ATTESTATION_STATUS_RETENTION_SECONDS
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.X509v2CRLBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.util.Date
import java.nio.file.Files
import java.nio.file.Path

// Emit the actual PID main's synthetic settings to the protected Compose env file.
internal fun pidMaterial(walletMaterial: Path, sharedMaterialDir: Path? = null) {
    val horizon = sharedMaterialDir?.let { ensureDemoRunHorizon(it, run) }
        ?: loadDemoRunHorizon()
        ?: DemoRunHorizon(run, now, teardown)
    val certValidFrom = minOf(now, horizon.runStart).minusSeconds(3600)
    val certValidUntil = horizon.plannedTeardown.plusSeconds(31 * 86_400L)
    fun encoded(file: String) = b64Std(Files.readAllBytes(walletMaterial.resolve(file)))
    fun setting(name: String, value: String) = println("BGOW_PID_$name=$value")
    fun keySettings(name: String) = p256().also { key ->
        setting("${name}_PUBLIC_KEY_X509", b64Std(key.public.encoded))
        setting("${name}_PRIVATE_KEY_PKCS8", b64Std(key.private.encoded))
    }
    val ca = p256()
    val caName = "Demo PID issuer CA"
    val caCert = certificate(caName, caName, ca, ca, 40, true, certValidFrom, certValidUntil)
    val sdCa = p256()
    val sdCaName = "Demo PID SD-JWT CA"
    val sdCaCert = certificate(sdCaName, sdCaName, sdCa, sdCa, 43, true, certValidFrom, certValidUntil)
    val document = keySettings("DOCUMENT_SIGNER")
    val sd = keySettings("SD_JWT")
    val dsCert = certificate("Demo PID document signer", caName, document, ca, 41, false, certValidFrom, certValidUntil)
    val sdCert = certificate("Demo PID SD JWT signer", sdCaName, sd, sdCa, 42, false, certValidFrom, certValidUntil)
    val crl = X509v2CRLBuilder(X500Name("CN=$caName"), Date.from(now.minusSeconds(60)))
        .setNextUpdate(Date.from(minOf(horizon.plannedTeardown, now.plusSeconds(23 * 3600L))))
        .build(JcaContentSignerBuilder("SHA256withECDSA").build(ca.private)).encoded

    keySettings("RECEIPT")
    keySettings("POA_GRANT")
    keySettings("POA_ACCESS_TOKEN")
    setting("SAGA_ENCRYPTION_KEY_BASE64", b64Std(ByteArray(32).also(java.security.SecureRandom()::nextBytes)))
    setting("WALLET_ROOT_PUBLIC_KEY_X509", encoded("demo-wallet-root.pub"))
    setting("WALLET_ROOT_CERTIFICATE_DER", encoded("demo-wallet-root.der"))
    setting("WALLET_CLEANUP_AUTHORITY_PUBLIC_KEY_X509", encoded("$cleanupSigner.pub"))
    setting("POA_CONSENT_AUTHORITY_PUBLIC_KEY_X509", encoded("demo-pid-consent.pub"))
    setting("WIA_SIGNER_SPKIS", encoded("$wiaSigner.pub"))
    setting("KA_SIGNER_SPKIS", encoded("$kaSigner.pub"))
    setting("STATUS_ROOT_CERTIFICATE_DER", encoded("demo-wallet-status-root.der"))
    setting("WIA_STATUS_SIGNER_SPKIS", encoded("${walletStatusSigners[0]}.pub"))
    setting("KA_STATUS_SIGNER_SPKIS", encoded("${walletStatusSigners[1]}.pub"))
    setting("WIA_STATUS_PROJECTION_FILE", "/run/wallet-status/wia.jwt")
    setting("KA_STATUS_PROJECTION_FILE", "/run/wallet-status/ka.jwt")
    setting("UNIT_INVALIDATION_AUTHORITY_PUBLIC_KEY_X509", b64Std(p256().public.encoded))
    setting("DOCUMENT_SIGNER_KEY_VERSION", kid("pid-mdoc-document-signer", document.public))
    setting("DOCUMENT_SIGNER_ACTIVATED_AT", horizon.runStart.toString())
    setting("DOCUMENT_SIGNER_CERTIFICATE_DER", b64Std(dsCert.encoded))
    setting("DOCUMENT_SIGNER_CRL_DER", b64Std(crl))
    setting("IACA_CERTIFICATE_DER", b64Std(caCert.encoded))
    setting("SD_JWT_SIGNER_KEY_VERSION", kid("pid-sd-jwt-signer", sd.public))
    setting("SD_JWT_CA_CERTIFICATE_DER", b64Std(sdCaCert.encoded))
    setting("SD_JWT_CERTIFICATE_CHAIN_DER", b64Std(sdCert.encoded))
    setting("ATTESTATION_STATUS_EXPIRES_AT", horizon.plannedTeardown.plusSeconds(ATTESTATION_STATUS_RETENTION_SECONDS).toString())
    setting("WIA_STATUS_INDEX", "1")
    setting("KA_STATUS_INDEX", "2")
    setting("JDBC_URL", "jdbc:postgresql://postgres:5432/pid")
    setting("DATABASE_USER", "pid_runtime")
    setting("R2DBC_URL", "r2dbc:postgresql://pid_runtime:${env("BGOW_PID_DATABASE_PASSWORD")}@postgres:5432/pid")
    println("BGOW_RUN_START=${horizon.runStart}")
    println("BGOW_PLANNED_TEARDOWN=${horizon.plannedTeardown}")
    println("BGOW_WP_INTERNAL_BASE_URL=https://svc-wp:8444")
    val callbackSecret = System.getenv("BGOW_WP_ISSUER_CALLBACK_SECRET")?.takeIf(String::isNotBlank)
        ?: System.getenv("BGOW_DEMO_ISSUER_CALLBACK_SECRET")?.takeIf(String::isNotBlank)
    if (callbackSecret != null) {
        println("BGOW_WP_ISSUER_CALLBACK_SECRET=$callbackSecret")
    }
    println("BGOW_WALLET_VERSION=1.0.0")
}
