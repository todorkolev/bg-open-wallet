package bg.openwallet.pidprovider

import io.r2dbc.spi.ConnectionFactory
import io.r2dbc.spi.ConnectionFactories
import org.flywaydb.core.Flyway
import org.springframework.boot.autoconfigure.SpringBootApplication
import org.springframework.boot.runApplication
import org.springframework.context.annotation.Bean
import org.springframework.r2dbc.connection.R2dbcTransactionManager
import org.springframework.r2dbc.core.DatabaseClient
import org.springframework.transaction.reactive.TransactionalOperator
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

@SpringBootApplication
class PidProviderApplication {
    @Bean
    fun connectionFactory(): ConnectionFactory = ConnectionFactories.get(required("BGOW_PID_R2DBC_URL"))

    @Bean(initMethod = "migrate")
    fun migrations(): Flyway = Flyway.configure().dataSource(required("BGOW_PID_JDBC_URL"), required("BGOW_PID_DATABASE_USER"),
        required("BGOW_PID_DATABASE_PASSWORD")).locations("classpath:db/migration").load()

    @Bean
    fun pidStateStore(connectionFactory: ConnectionFactory): PidStateStore {
        val database = DatabaseClient.create(connectionFactory)
        return PidStateStore(R2dbcPidPersistence(database, TransactionalOperator.create(R2dbcTransactionManager(connectionFactory))))
    }

    @Bean
    fun pidIssuanceService(connectionFactory: ConnectionFactory, store: PidStateStore): PidIssuanceService {
        val clock = Clock.systemUTC()
        val runId = required("BGOW_RUN_ID")
        val walletRoot = publicKey(required("BGOW_PID_WALLET_ROOT_PUBLIC_KEY_X509"))
        val receiptKey = keyPair("BGOW_PID_RECEIPT")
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
            Instant.parse(required("BGOW_PLANNED_TEARDOWN")), dsKey, dsCertificate.encoded.copyOf(),
            certificate(required("BGOW_PID_IACA_CERTIFICATE_DER")).encoded.copyOf(), crl(required("BGOW_PID_DOCUMENT_SIGNER_CRL_DER")).encoded.copyOf(),
        )
        val statusExpiry = Instant.parse(required("BGOW_PID_ATTESTATION_STATUS_EXPIRES_AT"))
        val source = CanonicalPidSource { issuanceId ->
            val now = clock.instant()
            CanonicalPidDecision(syntheticCanonicalRecord(issuanceId, now, now, Instant.parse(required("BGOW_PLANNED_TEARDOWN"))), null)
        }
        return PidIssuanceService(runId, walletRoot, source, MdocIssuer(material), SdJwtIssuer(sdMaterial),
            receiptKey, clock, store,
            AttestationProfile(required("BGOW_WALLET_VERSION"), CanonicalPidProfile.walletCertificationUri,
                CanonicalPidProfile.keyCertificationUri,
                CanonicalPidProfile.statusUri(CanonicalPidProfile.wiaStatusTemplate, runId, "list-1"),
                CanonicalPidProfile.statusUri(CanonicalPidProfile.kaStatusTemplate, runId, "list-1"), statusExpiry,
                required("BGOW_PID_WIA_STATUS_INDEX").toInt(), required("BGOW_PID_KA_STATUS_INDEX").toInt()))
    }

    @Bean fun jwks(): Map<String, Any> = mapOf("keys" to emptyList<Any>())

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
}

internal fun syntheticCanonicalRecord(
    issuanceId: String,
    retrievedAt: Instant,
    validFrom: Instant,
    validUntil: Instant,
): CanonicalPidRecord {
    val claims = linkedMapOf<String, Any>(
        "family_name" to "Синтетичен", "given_name" to "Тест", "birth_date" to "1990-02-03",
        "birth_place" to linkedMapOf("country" to "BG", "locality" to "Синтетичен град"), "nationality" to listOf("BG"),
        "issuing_authority" to "BGOW synthetic issuer", "issuing_country" to "BG",
        "portrait" to byteArrayOf(0xff.toByte(), 0xd8.toByte(), 0xff.toByte(), 0xd9.toByte()),
        "personal_administrative_number" to "SYN-${sha256Hex(issuanceId.toByteArray()).take(8)}",
    )
    return CanonicalPidRecord("SYN-${sha256Hex(issuanceId.toByteArray()).take(16)}", retrievedAt, validFrom, validUntil, "EXACT_MATCH", claims,
        claims.keys.associateWith { mapOf("source_field" to it, "source_record_version" to "1") })
}

fun main(args: Array<String>) {
    runApplication<PidProviderApplication>(*args)
}
