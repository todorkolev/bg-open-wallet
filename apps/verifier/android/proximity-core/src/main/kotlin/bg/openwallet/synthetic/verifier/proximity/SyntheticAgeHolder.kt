package bg.openwallet.synthetic.verifier.proximity

import bg.openwallet.androidwallet.DeviceAuthenticationKey
import bg.openwallet.androidwallet.X509Certificates
import java.security.KeyFactory
import java.security.KeyPair
import java.security.cert.X509Certificate
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.time.Instant
import java.util.Base64
import java.util.Properties

/** Holder material for replaying one pre-issued, synthetic SVC-ATTEST credential. */
internal class SyntheticAgeHolder private constructor(
    private val encodedCredential: String,
    val admittedIaca: X509Certificate,
    val deviceKey: DeviceAuthenticationKey,
    val verificationTime: Instant,
) {
    fun issuerSigned(): ByteArray = Base64.getDecoder().decode(encodedCredential)

    companion object {
        fun load(): SyntheticAgeHolder {
            val properties = Properties()
            requireNotNull(SyntheticAgeHolder::class.java.getResourceAsStream("service-age-fixture.properties"))
                .use(properties::load)
            fun property(name: String) = requireNotNull(properties.getProperty(name))
            fun decode(name: String) = Base64.getDecoder().decode(property(name))
            val factory = KeyFactory.getInstance("EC")
            val publicKey = factory.generatePublic(X509EncodedKeySpec(decode("device_public")))
            val encodedKey = decode("device_private")
            val privateKey = try {
                factory.generatePrivate(PKCS8EncodedKeySpec(encodedKey))
            } finally {
                encodedKey.fill(0)
            }
            // The packaged exchange is replayed at the fixture run's time. Wire verification takes an explicit time.
            return SyntheticAgeHolder(
                property("issuer_signed"),
                X509Certificates.parse(decode("admitted_iaca")),
                DeviceAuthenticationKey.fromKeyPair(KeyPair(publicKey, privateKey)),
                Instant.parse(property("verification_time")),
            )
        }
    }
}
