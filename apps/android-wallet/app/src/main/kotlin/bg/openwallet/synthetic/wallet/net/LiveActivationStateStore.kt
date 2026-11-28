package bg.openwallet.synthetic.wallet.net

import bg.openwallet.synthetic.wallet.json
import bg.openwallet.synthetic.wallet.objectOf
import bg.openwallet.synthetic.wallet.storage.EncryptedWalletStorage
import java.time.Instant
import kotlinx.coroutines.sync.Mutex

internal fun interface LiveRecoveryRegistrar {
    /** Returns verified enrollment for the supplied attempt, transferring ownership of any response buffers. */
    suspend fun enroll(
        attemptId: String,
        accountHandle: String,
        bindingSecret: String,
        unitHandle: String,
        webauthnChallenge: String,
    ): LiveRecoveryEnrollment
}

internal sealed interface LiveRecoveryEnrollment {
    class WebAuthn(val clientDataJson: ByteArray, val attestationObject: ByteArray) : LiveRecoveryEnrollment
    class FullSelfCareConfirmed(val attemptId: String) : LiveRecoveryEnrollment
}

internal data class PendingLiveActivation(
    val attemptId: String,
    val bindingSecret: String,
    val unitHandle: String,
    val accountHandle: String,
    val deviceChallenge: String,
    val webauthnChallenge: String,
    val expiresAt: Instant,
    val fullSelfCareOverlay: Boolean,
    val keyId: String? = null,
    val recoveryConfirmed: Boolean = false,
    val clientDataJsonBase64Url: String? = null,
    val attestationObjectBase64Url: String? = null,
    // The entire canonical payload includes the original DER proof, which can vary between signatures.
    val activationRequest: ByteArray? = null,
    val discard: Boolean = false,
) {
    override fun toString() = "PendingLiveActivation"
}

internal data class OperationalLiveUnit(
    val unitHandle: String,
    val accountHandle: String,
    val keyId: String,
    val sessionHandle: String?,
    val sessionExpiresAt: Instant?,
)

internal class LiveActivationState(
    val pending: PendingLiveActivation? = null,
    val unit: OperationalLiveUnit? = null,
    val revoked: Boolean = false,
) {
    init {
        require(pending == null || unit == null)
        require(!revoked || (unit == null && (pending == null || pending.discard)))
    }
}

internal interface LiveActivationStateStore {
    /** Serializes load, transitions and the in-flight requests for the same wallet provider. */
    val lock: Mutex
    fun load(): LiveActivationState
    fun save(state: LiveActivationState)
}

internal class InMemoryLiveActivationStateStore : LiveActivationStateStore {
    override val lock = Mutex()
    private var state = LiveActivationState()
    override fun load() = state
    override fun save(state: LiveActivationState) { this.state = state }
}

/** Each write replaces the whole sealed state so pending activation and the unit reconcile atomically. */
internal class EncryptedLiveActivationStateStore(
    private val vault: EncryptedWalletStorage,
    scope: String,
) : LiveActivationStateStore {
    override val lock get() = vaultLock
    private val aad = "BGOW live activation v1\n$scope".toByteArray(Charsets.UTF_8)

    override fun load(): LiveActivationState {
        val ciphertext = vault.read() ?: return LiveActivationState()
        val plaintext = vault.open(ciphertext, aad)
        try {
            val state = objectOf(plaintext)
            val pending = (state["pending"] as Map<*, *>?)?.let {
                PendingLiveActivation(
                    it["attempt_id"] as String, it["binding_secret"] as String,
                    it["unit_handle"] as String, it["account_handle"] as String,
                    it["device_challenge"] as String, it["webauthn_challenge"] as String,
                    Instant.parse(it["expires_at"] as String), it["full_self_care"] as Boolean,
                    keyId = it["key_id"] as String?, recoveryConfirmed = it["recovery_confirmed"] as Boolean,
                    clientDataJsonBase64Url = it["client_data_json"] as String?,
                    attestationObjectBase64Url = it["attestation_object"] as String?,
                    activationRequest = (it["activation_request"] as String?)?.toByteArray(Charsets.UTF_8),
                    discard = it["discard"] as Boolean,
                )
            }
            val unit = (state["unit"] as Map<*, *>?)?.let {
                OperationalLiveUnit(
                    it["unit_handle"] as String, it["account_handle"] as String, it["key_id"] as String,
                    it["session_handle"] as String?, (it["session_expires_at"] as String?)?.let(Instant::parse),
                )
            }
            return LiveActivationState(pending, unit, revoked = state["revoked"] == true)
        } finally {
            plaintext.fill(0)
        }
    }

    override fun save(state: LiveActivationState) {
        val plaintext = json(buildMap {
            if (state.revoked) put("revoked", true)
            state.pending?.let { pending ->
                put("pending", buildMap {
                    put("attempt_id", pending.attemptId)
                    put("binding_secret", pending.bindingSecret)
                    put("unit_handle", pending.unitHandle)
                    put("account_handle", pending.accountHandle)
                    put("device_challenge", pending.deviceChallenge)
                    put("webauthn_challenge", pending.webauthnChallenge)
                    put("expires_at", pending.expiresAt.toString())
                    put("full_self_care", pending.fullSelfCareOverlay)
                    put("recovery_confirmed", pending.recoveryConfirmed)
                    put("discard", pending.discard)
                    pending.keyId?.let { put("key_id", it) }
                    pending.clientDataJsonBase64Url?.let { put("client_data_json", it) }
                    pending.attestationObjectBase64Url?.let { put("attestation_object", it) }
                    pending.activationRequest?.let { put("activation_request", it.decodeToString()) }
                })
            }
            state.unit?.let { unit ->
                put("unit", buildMap {
                    put("unit_handle", unit.unitHandle)
                    put("account_handle", unit.accountHandle)
                    put("key_id", unit.keyId)
                    unit.sessionHandle?.let { put("session_handle", it) }
                    unit.sessionExpiresAt?.let { put("session_expires_at", it.toString()) }
                })
            }
        })
        vault.write(vault.seal(plaintext, aad))
    }

    private companion object {
        val vaultLock = Mutex()
    }
}

/** The bearer never enters the durable activation state or a loggable value object. */
internal class LiveProviderSession {
    private var bearer: CharArray? = null
    private var handle: String? = null
    private var closed = false

    @Synchronized
    fun retain(sessionHandle: String, value: String) {
        requireOpen()
        clear()
        handle = sessionHandle
        bearer = value.toCharArray()
    }

    @Synchronized
    fun copyBearer(sessionHandle: String?): CharArray? = bearer?.takeIf { handle == sessionHandle }?.copyOf()

    @Synchronized
    fun hasBearer(sessionHandle: String?) = bearer != null && handle == sessionHandle

    @Synchronized
    fun requireOpen() {
        if (closed) throw LiveRefusal(LiveIssue.FLOW_UNAVAILABLE)
    }

    @Synchronized
    fun clear() {
        bearer?.fill('\u0000')
        bearer = null
        handle = null
    }

    @Synchronized
    fun close() {
        clear()
        closed = true
    }
}
