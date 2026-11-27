package bg.openwallet.demostack

import bg.openwallet.pidprovider.ATTESTATION_STATUS_RETENTION_SECONDS
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.X509v2CRLBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.util.Date

// Emit the actual PID main's synthetic settings to the protected Compose env file.
internal fun pidMaterial() {
    fun setting(name: String, value: String) = println("BGOW_PID_$name=$value")
    fun keySettings(name: String) = p256().also { key ->
        setting("${name}_PUBLIC_KEY_X509", b64Std(key.public.encoded))
        setting("${name}_PRIVATE_KEY_PKCS8", b64Std(key.private.encoded))
    }
    val ca = p256()
    val caName = "Demo PID issuer CA"
    val caCert = certificate(caName, caName, ca, ca, 40, true)
    val document = keySettings("DOCUMENT_SIGNER")
    val sd = keySettings("SD_JWT")
    val dsCert = certificate("Demo PID document signer", caName, document, ca, 41, false)
    val sdCert = certificate("Demo PID SD JWT signer", caName, sd, ca, 42, false)
    val crl = X509v2CRLBuilder(X500Name("CN=$caName"), Date.from(now.minusSeconds(60)))
        .setNextUpdate(Date.from(now.plusSeconds(43_200)))
        .build(JcaContentSignerBuilder("SHA256withECDSA").build(ca.private)).encoded

    keySettings("RECEIPT")
    keySettings("POA_GRANT")
    keySettings("POA_ACCESS_TOKEN")
    setting("WALLET_ROOT_PUBLIC_KEY_X509", b64Std(p256().public.encoded))
    setting("WALLET_CLEANUP_AUTHORITY_PUBLIC_KEY_X509", b64Std(p256().public.encoded))
    setting("POA_CONSENT_AUTHORITY_PUBLIC_KEY_X509", b64Std(p256().public.encoded))
    setting("UNIT_INVALIDATION_AUTHORITY_PUBLIC_KEY_X509", b64Std(p256().public.encoded))
    setting("DOCUMENT_SIGNER_KEY_VERSION", kid("pid-mdoc-document-signer", document.public))
    setting("DOCUMENT_SIGNER_ACTIVATED_AT", now.toString())
    setting("DOCUMENT_SIGNER_CERTIFICATE_DER", b64Std(dsCert.encoded))
    setting("DOCUMENT_SIGNER_CRL_DER", b64Std(crl))
    setting("IACA_CERTIFICATE_DER", b64Std(caCert.encoded))
    setting("SD_JWT_SIGNER_KEY_VERSION", kid("pid-sd-jwt-signer", sd.public))
    setting("SD_JWT_CERTIFICATE_CHAIN_DER", b64Std(sdCert.encoded))
    setting("ATTESTATION_STATUS_EXPIRES_AT", teardown.plusSeconds(ATTESTATION_STATUS_RETENTION_SECONDS).toString())
    setting("WIA_STATUS_INDEX", "1")
    setting("KA_STATUS_INDEX", "2")
    setting("JDBC_URL", "jdbc:postgresql://postgres:5432/pid")
    setting("DATABASE_USER", "pid_runtime")
    setting("R2DBC_URL", "r2dbc:postgresql://pid_runtime:${env("BGOW_PID_DATABASE_PASSWORD")}@postgres:5432/pid")
    println("BGOW_PLANNED_TEARDOWN=$teardown")
    println("BGOW_WALLET_VERSION=1.0.0")
}
