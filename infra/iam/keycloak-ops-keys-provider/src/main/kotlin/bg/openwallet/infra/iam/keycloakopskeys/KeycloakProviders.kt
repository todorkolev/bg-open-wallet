package bg.openwallet.infra.iam.keycloakopskeys

import java.nio.file.Path
import java.security.Signature
import org.keycloak.component.ComponentModel
import org.keycloak.component.ComponentValidationException
import org.keycloak.crypto.ECDSAAlgorithm
import org.keycloak.crypto.ECDSASignatureSignerContext
import org.keycloak.crypto.ECDSASignatureVerifierContext
import org.keycloak.crypto.KeyStatus
import org.keycloak.crypto.KeyUse
import org.keycloak.crypto.KeyWrapper
import org.keycloak.crypto.SignatureException
import org.keycloak.crypto.SignatureProvider
import org.keycloak.crypto.SignatureProviderFactory
import org.keycloak.crypto.SignatureSignerContext
import org.keycloak.crypto.SignatureVerifierContext
import org.keycloak.models.KeycloakSession
import org.keycloak.models.RealmModel
import org.keycloak.keys.KeyProvider
import org.keycloak.keys.KeyProviderFactory
import org.keycloak.common.VerificationException

class OpsKeysProviderFactory : KeyProviderFactory<KeyProvider> {
    private val brokerResource = lazy {
        BrokerHandle(
            requireNotNull(System.getenv("BGOW_WORKFORCE_BROKER_HOST")),
            requireNotNull(System.getenv("BGOW_WORKFORCE_BROKER_PORT")).toInt(),
        )
    }
    internal val workforce by lazy {
        // Deferred transport construction allows the realm and JWKS cache to start during broker downtime.
        WorkforceSigner(WorkforceKeyHandle { brokerResource.value.sign(it) }, {
            readPublicPins(Path.of(requireNotNull(System.getenv("BGOW_WORKFORCE_PUBLIC_PINS"))))
        })
    }

    override fun close() {
        if (brokerResource.isInitialized()) brokerResource.value.close()
    }

    override fun getId() = REALM_KEY_PROVIDER
    override fun getHelpText() = "Publishes pinned public keys for the FULL workforce realm."
    override fun getConfigProperties() = emptyList<org.keycloak.provider.ProviderConfigProperty>()

    override fun validateConfiguration(session: KeycloakSession, realm: RealmModel, model: ComponentModel) {
        if (realm.name != FULL_REALM || model.get("algorithm") != ES256) {
            throw ComponentValidationException("BGOW_WORKFORCE_KEY_PROVIDER_BOUNDARY")
        }
    }

    override fun create(session: KeycloakSession, model: ComponentModel): KeyProvider {
        validateConfiguration(session, requireNotNull(session.context.realm), model)
        return KeyProvider {
            workforce.publicKeys().map { pin ->
                KeyWrapper().apply {
                    providerId = model.id
                    kid = pin.kid
                    algorithm = ES256
                    type = "EC"
                    curve = "P-256"
                    use = KeyUse.SIG
                    // Both keys are verification-only wrappers. Issuance never searches for a local active key.
                    status = KeyStatus.PASSIVE
                    publicKey = pin.key
                }
            }.stream()
        }
    }
}

class OpsKeysEs256Factory : SignatureProviderFactory {
    override fun getId() = ES256
    override fun order() = 100

    override fun create(session: KeycloakSession): SignatureProvider = object : SignatureProvider {
        private val realm get() = session.context.realm
        private val workforce get() = (
            session.keycloakSessionFactory.getProviderFactory(KeyProvider::class.java, REALM_KEY_PROVIDER) as OpsKeysProviderFactory
        ).workforce

        override fun isAsymmetricAlgorithm() = true

        override fun signer(): SignatureSignerContext {
            if (realm.name != FULL_REALM) return signer(session.keys().getActiveKey(realm, KeyUse.SIG, ES256))
            val pin = try {
                val providers = realm.getComponentsStream(realm.id, KeyProvider::class.java.name).toList()
                require(providers.size == 1 && providers.single().providerId == REALM_KEY_PROVIDER)
                workforce.activeForIssuance()
            } catch (failure: Exception) {
                throw SignatureException("WORKFORCE_ISSUANCE_UNAVAILABLE", failure)
            }
            return brokerSigner(pin)
        }

        override fun signer(key: KeyWrapper): SignatureSignerContext {
            if (realm.name != FULL_REALM) return ECDSASignatureSignerContext(key)
            val signer = signer()
            if (key.kid != signer.kid || key.privateKey != null || key.secretKey != null) {
                throw SignatureException("WORKFORCE_SIGNING_CONTEXT_INVALID")
            }
            return signer
        }

        private fun brokerSigner(pin: PublicPin) = object : SignatureSignerContext {
            override fun getKid() = pin.kid
            override fun getAlgorithm() = ES256
            override fun getHashAlgorithm() = "SHA-256"

            override fun sign(data: ByteArray): ByteArray = try {
                ECDSAAlgorithm.asn1derToConcatenatedRS(workforce.sign(pin.kid, data), 64).also { require(it.size == 64) }
            } catch (failure: Exception) {
                throw SignatureException("WORKFORCE_ISSUANCE_UNAVAILABLE", failure)
            }
        }

        override fun verifier(kid: String): SignatureVerifierContext {
            if (realm.name != FULL_REALM) {
                return verifier(session.keys().getKey(realm, kid, KeyUse.SIG, ES256)
                    ?: throw VerificationException("Unknown ES256 key"))
            }
            val pin = workforce.publicKeys().singleOrNull { it.kid == kid }
                ?: throw VerificationException("WORKFORCE_VERIFICATION_KEY_UNKNOWN")
            return object : SignatureVerifierContext {
                override fun getKid() = pin.kid
                override fun getAlgorithm() = ES256
                override fun verify(data: ByteArray, signature: ByteArray): Boolean {
                    if (signature.size != 64 || workforce.publicKeys().none { it == pin }) return false
                    return Signature.getInstance("SHA256withECDSAinP1363Format").run {
                        initVerify(pin.key)
                        update(data)
                        verify(signature)
                    }
                }
            }
        }

        override fun verifier(key: KeyWrapper): SignatureVerifierContext =
            if (realm.name == FULL_REALM) verifier(key.kid) else ECDSASignatureVerifierContext(key)
    }
}
