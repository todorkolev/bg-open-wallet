package bg.openwallet.androidwallet

import java.nio.charset.StandardCharsets
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.util.concurrent.ConcurrentHashMap

enum class AdmissionProfile { SYNTHETIC, NON_SYNTHETIC }
enum class KeyLane { PHYSICAL_ANDROID, SYNTHETIC_TEST }
enum class AssuranceClaim { NONE }

@JvmInline
value class OpaqueKeyHandle(val value: String) {
    init {
        Encoding.requireVisibleAscii(value, 16, 128, "opaque key handle")
    }
}

data class KeyAuthorization(
    val handle: OpaqueKeyHandle,
    val operation: String,
    val sequence: Long,
    val token: String,
)

interface SecureKeyAdapter {
    val lane: KeyLane
    val assuranceClaim: AssuranceClaim
    fun createSigningKey(keyId: String): OpaqueKeyHandle
    fun publicKey(handle: OpaqueKeyHandle): ByteArray
    fun freshAuthorization(handle: OpaqueKeyHandle, operation: String, sequence: Long): KeyAuthorization
    fun sign(handle: OpaqueKeyHandle, authorization: KeyAuthorization, payload: ByteArray): ByteArray
    fun destroy(handle: OpaqueKeyHandle)
}

/**
 * Platform facade only. BGOW-001.48 owns evidence that this bridge binds to
 * Android API 29+ hardware-backed Keystore, uses StrongBox when available and
 * obtains fresh OS-mediated authorization for every operation.
 */
interface PhysicalAndroidKeyBridge : SecureKeyAdapter {
    override val lane: KeyLane get() = KeyLane.PHYSICAL_ANDROID
    override val assuranceClaim: AssuranceClaim get() = AssuranceClaim.NONE
}

data class KeyLaneManifest(
    val signatureVerified: Boolean,
    val selectedLanes: List<KeyLane>,
    val profile: AdmissionProfile,
)

object KeyAdapterSelector {
    fun select(
        manifest: KeyLaneManifest,
        synthetic: SecureKeyAdapter,
        physical: PhysicalAndroidKeyBridge?,
    ): SecureKeyAdapter {
        require(manifest.signatureVerified) { "unsigned key-lane manifest" }
        require(manifest.selectedLanes.size == 1) { "manifest must select exactly one key lane" }
        return when (manifest.selectedLanes.single()) {
            KeyLane.SYNTHETIC_TEST -> {
                require(manifest.profile == AdmissionProfile.SYNTHETIC) { "synthetic adapter rejects non-synthetic admission" }
                require(synthetic.lane == KeyLane.SYNTHETIC_TEST && synthetic.assuranceClaim == AssuranceClaim.NONE) {
                    "synthetic adapter contract mismatch"
                }
                synthetic
            }
            KeyLane.PHYSICAL_ANDROID -> physical ?: throw IllegalArgumentException(
                "physical Android bridge unavailable; runtime fallback is prohibited",
            )
        }
    }
}

class SyntheticOpaqueKeyAdapter(profile: AdmissionProfile) : SecureKeyAdapter {
    override val lane = KeyLane.SYNTHETIC_TEST
    override val assuranceClaim = AssuranceClaim.NONE
    private val keys = ConcurrentHashMap<OpaqueKeyHandle, KeyPair>()
    private val authorizations = ConcurrentHashMap<String, KeyAuthorization>()
    private val issuedAuthorizationTokens = ConcurrentHashMap.newKeySet<String>()

    init {
        require(profile == AdmissionProfile.SYNTHETIC) { "synthetic adapter is prohibited outside synthetic admission" }
    }

    override fun createSigningKey(keyId: String): OpaqueKeyHandle {
        Encoding.requireVisibleAscii(keyId, 1, 96, "key id")
        val handle = OpaqueKeyHandle("synthetic-" + Encoding.lowercaseHex(Encoding.sha256(keyId.toByteArray())).take(32))
        require(keys[handle] == null) { "duplicate key id" }
        val generator = KeyPairGenerator.getInstance("EC")
        generator.initialize(256)
        keys[handle] = generator.generateKeyPair()
        return handle
    }

    override fun publicKey(handle: OpaqueKeyHandle): ByteArray =
        requireNotNull(keys[handle]) { "unknown key handle" }.public.encoded.copyOf()

    override fun freshAuthorization(handle: OpaqueKeyHandle, operation: String, sequence: Long): KeyAuthorization {
        require(keys.containsKey(handle)) { "unknown key handle" }
        Encoding.requireVisibleAscii(operation, 1, 64, "operation")
        require(sequence > 0) { "authorization sequence must be positive" }
        val binding = "BGOW_SYNTHETIC_FRESH_AUTH_V1\u0000${handle.value}\u0000$operation\u0000$sequence"
        val token = Encoding.base64Url(Encoding.sha256(binding.toByteArray(StandardCharsets.UTF_8)))
        val authorization = KeyAuthorization(handle, operation, sequence, token)
        require(issuedAuthorizationTokens.add(token)) { "authorization is not fresh" }
        authorizations[token] = authorization
        return authorization
    }

    override fun sign(handle: OpaqueKeyHandle, authorization: KeyAuthorization, payload: ByteArray): ByteArray {
        require(authorization.handle == handle) { "authorization handle mismatch" }
        require(authorization.operation == "SIGN") { "authorization operation mismatch" }
        require(authorizations.remove(authorization.token) == authorization) { "authorization is stale, invalid or already used" }
        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(requireNotNull(keys[handle]) { "unknown key handle" }.private)
        signer.update(payload)
        return signer.sign()
    }

    override fun destroy(handle: OpaqueKeyHandle) {
        require(keys.remove(handle) != null) { "unknown key handle" }
        authorizations.entries.removeIf { it.value.handle == handle }
    }
}

data class EncryptedStoreContract(
    val encryptedAtRest: Boolean,
    val integrityProtected: Boolean,
    val noBackup: Boolean,
    val noDefaultSync: Boolean,
    val excludedFromPlatformIndexing: Boolean,
    val hasPlaintextSidecar: Boolean,
)

object EncryptedStorePolicy {
    fun requireSecure(contract: EncryptedStoreContract) {
        require(contract.encryptedAtRest) { "device-local store is not encrypted" }
        require(contract.integrityProtected) { "device-local store lacks integrity protection" }
        require(contract.noBackup && contract.noDefaultSync && contract.excludedFromPlatformIndexing) {
            "device-local store can escape through backup, sync or indexing"
        }
        require(!contract.hasPlaintextSidecar) { "plaintext store sidecar is prohibited" }
    }
}
