package bg.openwallet.infra.keys

import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Signature
import java.time.Instant
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicReference
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey

enum class KeyStatus { CURRENT, NEXT, RETIRED_VALIDATION_ONLY, REVOKED, DESTROYED }
enum class OpaqueOperation { SIGN, CA_SIGN, MAC, DERIVE, ENCRYPT, DECRYPT, TLS_SERVER_HANDSHAKE_SIGN }

data class WorkloadIdentity(val spiffeId: String, val runId: String, val serviceOwner: String)
data class Approval(val role: String, val subject: String)
data class OpaqueSignature(val keyVersionId: String, val signature: ByteArray, val publicKeySpki: ByteArray)

private sealed interface KeyMaterial {
    val versionId: String
    data class Asymmetric(override val versionId: String, val pair: KeyPair) : KeyMaterial
    data class Symmetric(override val versionId: String, val key: SecretKey) : KeyMaterial
}

private data class StoredKey(
    val definition: StaticKeyDefinition,
    val material: KeyMaterial,
    val status: AtomicReference<KeyStatus> = AtomicReference(KeyStatus.CURRENT),
)

/**
 * Opaque operation surface.  The private material types are file-private and
 * no public method returns provider/session/PIN/private-handle state.
 */
class TypedKeyBroker(
    private val runId: String,
    private val catalogue: KeyCatalogue,
    private val random: SecureRandom = SecureRandom(),
) {
    private val keys = ConcurrentHashMap<String, StoredKey>()

    fun provisionStaticCatalogue() {
        for (definition in catalogue.staticKeys) {
            if (definition.keyClass == KeyClass.NATIVE_IOS_DISTRIBUTION) continue
            if (definition.keyId in setOf("transport-tls-root-ca", "transport-tls-edge-signer")) continue
            keys.computeIfAbsent(definition.keyId) { createStored(definition) }
        }
    }

    fun sign(identity: WorkloadIdentity, keyId: String, purpose: String, payload: ByteArray): OpaqueSignature {
        val key = authorised(identity, keyId, purpose)
        val material = key.material as? KeyMaterial.Asymmetric ?: throw IllegalStateException("operation refused")
        val algorithm = when (key.definition.keyClass) {
            KeyClass.ONLINE_SIGNER_P256, KeyClass.SYNTHETIC_CA_P256 -> "SHA256withECDSA"
            KeyClass.ONLINE_C2SP_COSIGNER_ED25519 -> "Ed25519"
            else -> throw IllegalStateException("operation refused")
        }
        val signer = Signature.getInstance(algorithm)
        signer.initSign(material.pair.private, random)
        signer.update(payload)
        return OpaqueSignature(material.versionId, signer.sign(), material.pair.public.encoded.clone())
    }

    fun mac(identity: WorkloadIdentity, keyId: String, purpose: String, payload: ByteArray): ByteArray {
        val key = authorised(identity, keyId, purpose)
        val material = key.material as? KeyMaterial.Symmetric ?: throw IllegalStateException("operation refused")
        require(key.definition.keyClass == KeyClass.HMAC_SHA256) { "operation refused" }
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(material.key)
        return mac.doFinal(payload)
    }

    fun revoke(identity: WorkloadIdentity, keyId: String, approvals: Set<Approval>): Boolean {
        val key = keys[keyId] ?: return false
        if (!identityMatches(identity, key.definition) || !distinctApproval(approvals, "MAKER", "CHECKER")) return false
        return key.status.compareAndSet(KeyStatus.CURRENT, KeyStatus.REVOKED)
    }

    fun destroy(identity: WorkloadIdentity, keyId: String, approvals: Set<Approval>): Boolean {
        val key = keys[keyId] ?: return false
        if (!identityMatches(identity, key.definition) || !distinctApproval(approvals, "KEY_CUSTODIAN", "CHECKER")) return false
        while (true) {
            val current = key.status.get()
            if (current == KeyStatus.DESTROYED) return false
            if (key.status.compareAndSet(current, KeyStatus.DESTROYED)) {
                keys.remove(keyId, key)
                return true
            }
        }
    }

    fun status(keyId: String): KeyStatus? = keys[keyId]?.status?.get()

    private fun authorised(identity: WorkloadIdentity, keyId: String, purpose: String): StoredKey {
        val key = keys[keyId] ?: throw IllegalStateException("operation refused")
        if (!identityMatches(identity, key.definition) || key.definition.purpose != purpose) {
            throw IllegalStateException("operation refused")
        }
        if (key.status.get() != KeyStatus.CURRENT) throw IllegalStateException("operation refused")
        return key
    }

    private fun identityMatches(identity: WorkloadIdentity, definition: StaticKeyDefinition): Boolean =
        identity.runId == runId && identity.serviceOwner == definition.serviceOwner &&
            identity.spiffeId.startsWith("spiffe://bg-open-wallet.test/")

    private fun distinctApproval(approvals: Set<Approval>, first: String, second: String): Boolean {
        val left = approvals.filter { it.role == first }.map { it.subject }.toSet()
        val right = approvals.filter { it.role == second }.map { it.subject }.toSet()
        return left.isNotEmpty() && right.isNotEmpty() && left.any { it !in right }
    }

    private fun createStored(definition: StaticKeyDefinition): StoredKey {
        val material = when (definition.keyClass) {
            KeyClass.SYNTHETIC_CA_P256, KeyClass.ONLINE_SIGNER_P256, KeyClass.EPHEMERAL_P256 -> {
                val generator = KeyPairGenerator.getInstance("EC")
                generator.initialize(java.security.spec.ECGenParameterSpec("secp256r1"), random)
                val pair = generator.generateKeyPair()
                KeyMaterial.Asymmetric(versionId(definition.keyId, pair.public.encoded), pair)
            }
            KeyClass.ONLINE_C2SP_COSIGNER_ED25519 -> {
                val pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
                KeyMaterial.Asymmetric(versionId(definition.keyId, pair.public.encoded), pair)
            }
            KeyClass.HMAC_SHA256 -> {
                val generator = KeyGenerator.getInstance("HmacSHA256")
                generator.init(256, random)
                KeyMaterial.Symmetric(symmetricVersionId(definition.keyId), generator.generateKey())
            }
            KeyClass.ENVELOPE_AEAD_AES256, KeyClass.PER_RECORD_AEAD_AES256 -> {
                val generator = KeyGenerator.getInstance("AES")
                generator.init(256, random)
                KeyMaterial.Symmetric(symmetricVersionId(definition.keyId), generator.generateKey())
            }
            KeyClass.NATIVE_IOS_DISTRIBUTION -> error("native iOS custody is external")
        }
        return StoredKey(definition, material)
    }

    private fun versionId(logicalKeyId: String, spki: ByteArray): String =
        "$logicalKeyId.${Base64.getUrlEncoder().withoutPadding().encodeToString(java.security.MessageDigest.getInstance("SHA-256").digest(spki))}"

    private fun symmetricVersionId(logicalKeyId: String): String {
        val nonce = ByteArray(16)
        random.nextBytes(nonce)
        return "$logicalKeyId.${Base64.getUrlEncoder().withoutPadding().encodeToString(nonce)}"
    }
}

data class BootstrapScope(
    val runId: String,
    val profileId: String,
    val audience: String,
    val logicalKeyId: String = "spire-upstream-ca",
    val operation: OpaqueOperation = OpaqueOperation.CA_SIGN,
)

fun interface RaceRendezvous { fun afterValidation() }

private sealed interface BootstrapState {
    data class Active(val digest: String, val scope: BootstrapScope) : BootstrapState
    data object RetiredEndpointDisabled : BootstrapState
}

/** One immutable CAS retires the credential and disables the endpoint. */
class OneUseBootstrapAuthority(credential: ByteArray, scope: BootstrapScope) {
    private val state = AtomicReference<BootstrapState>(BootstrapState.Active(Digests.sha256(credential), scope))

    fun consumeFirstSvid(
        credential: ByteArray,
        suppliedScope: BootstrapScope,
        rendezvous: RaceRendezvous = RaceRendezvous {},
    ): Boolean {
        val active = state.get() as? BootstrapState.Active ?: return false
        if (active.digest != Digests.sha256(credential) || active.scope != suppliedScope) return false
        rendezvous.afterValidation()
        return state.compareAndSet(active, BootstrapState.RetiredEndpointDisabled)
    }

    fun endpointEnabled(): Boolean = state.get() is BootstrapState.Active
}

data class KeyHistoryEntry(
    val logicalKeyId: String,
    val keyVersionId: String,
    val status: KeyStatus,
    val signingNotBefore: Instant,
    val signingNotAfter: Instant,
)
