package bg.openwallet.synthetic.wallet

import android.app.Activity
import android.app.KeyguardManager
import android.content.Context
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.CancellationSignal
import android.os.Looper
import bg.openwallet.androidwallet.KeyAuthorization
import bg.openwallet.androidwallet.OpaqueKeyHandle
import bg.openwallet.androidwallet.PhysicalAndroidKeyBridge
import bg.openwallet.synthetic.wallet.gateway.PaymentDeviceAuthKind
import java.security.Signature
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

internal interface PhysicalSigningKeys {
    fun create(alias: String)
    fun publicKey(alias: String): ByteArray
    fun signer(alias: String): Signature
    fun destroy(alias: String)
}

internal class AndroidKeystorePhysicalBridge(
    private val keys: PhysicalSigningKeys,
    private val authenticate: (Signature) -> Unit,
) : PhysicalAndroidKeyBridge {
    constructor(context: Context, prompt: PlatformSigningPrompt) : this(AndroidSigningKeys.open(context), prompt::authenticate)

    private data class AuthorizedOperation(val authorization: KeyAuthorization, val signature: Signature, val expires: Long)
    private val authenticating = mutableMapOf<OpaqueKeyHandle, Any>()
    private val pending = mutableMapOf<OpaqueKeyHandle, AuthorizedOperation>()
    private val usedSequences = mutableMapOf<OpaqueKeyHandle, MutableSet<Long>>()

    @Synchronized
    override fun createSigningKey(keyId: String): OpaqueKeyHandle {
        require(keyId.length in 1..96 && keyId.all { it in '!'..'~' })
        val handle = OpaqueKeyHandle(SIGNING_ALIAS_PREFIX + digest(keyId.toByteArray(Charsets.UTF_8)))
        keys.create(handle.value)
        usedSequences[handle] = mutableSetOf()
        return handle
    }

    @Synchronized
    override fun publicKey(handle: OpaqueKeyHandle): ByteArray {
        require(handle in usedSequences) { "Unknown signing key" }
        return keys.publicKey(handle.value)
    }

    override fun freshAuthorization(handle: OpaqueKeyHandle, operation: String, sequence: Long): KeyAuthorization {
        val attempt = Any()
        val signature = synchronized(this) {
            val sequences = requireNotNull(usedSequences[handle]) { "Unknown signing key" }
            require(operation == "SIGN" && sequence > 0 && sequence !in sequences)
            check(handle !in authenticating) { "Signing authorization is already in progress" }
            pending.remove(handle)
            keys.signer(handle.value).also { authenticating[handle] = attempt }
        }
        try {
            authenticate(signature)
            return synchronized(this) {
                check(authenticating[handle] === attempt) { "Signing key changed during authorization" }
                val authorization = KeyAuthorization(handle, operation, sequence, reference(32))
                usedSequences.getValue(handle).add(sequence)
                pending[handle] = AuthorizedOperation(authorization, signature, System.nanoTime() + TimeUnit.SECONDS.toNanos(30))
                authorization
            }
        } finally {
            synchronized(this) { authenticating.remove(handle, attempt) }
        }
    }

    @Synchronized
    override fun sign(handle: OpaqueKeyHandle, authorization: KeyAuthorization, payload: ByteArray): ByteArray {
        require(authorization.handle == handle && authorization.operation == "SIGN")
        val active = pending[handle]
        require(active?.authorization == authorization) { "Invalid or already used biometric authorization" }
        pending.remove(handle)
        require(System.nanoTime() - active.expires < 0) { "Biometric authorization expired" }
        active.signature.update(payload)
        return active.signature.sign()
    }

    @Synchronized
    override fun destroy(handle: OpaqueKeyHandle) {
        require(handle in usedSequences) { "Unknown signing key" }
        pending.remove(handle)
        keys.destroy(handle.value)
        authenticating.remove(handle)
        usedSequences.remove(handle)
    }
}

private class AndroidSigningKeys(private val backend: HardwareKeyBackend) : PhysicalSigningKeys {
    override fun create(alias: String) {
        require(!backend.contains(alias)) { "Duplicate signing key" }
        generateHardwareKey(backend, alias, biometric = true, challenge = null) { _, _ -> }
    }

    override fun publicKey(alias: String): ByteArray = backend.publicKey(alias)
    override fun signer(alias: String): Signature = backend.signer(alias)
    override fun destroy(alias: String) = backend.destroy(alias)

    companion object {
        private var reconciled = false

        @Synchronized
        fun open(context: Context): AndroidSigningKeys {
            val backend = AndroidHardwareKeyBackend(context)
            if (!reconciled) {
                // These aliases belong to in-memory signing operations only.
                backend.aliases().filter { it.startsWith(SIGNING_ALIAS_PREFIX) }.forEach(backend::destroy)
                reconciled = true
            }
            return AndroidSigningKeys(backend)
        }
    }
}

internal sealed interface DeviceAuthOutcome {
    data class Authenticated(val kind: PaymentDeviceAuthKind) : DeviceAuthOutcome
    data object Cancelled : DeviceAuthOutcome
    data object LockScreenRequired : DeviceAuthOutcome
}

internal fun paymentDeviceAuthKindFromPlatformType(authenticationType: Int): PaymentDeviceAuthKind =
    when (authenticationType) {
        BiometricPrompt.AUTHENTICATION_RESULT_TYPE_BIOMETRIC -> PaymentDeviceAuthKind.BIOMETRIC
        else -> PaymentDeviceAuthKind.DEVICE_CREDENTIAL
    }

internal class PlatformSigningPrompt(private val context: Context) {
    // Activity and signals are accessed on the main thread.
    private var activity: Activity? = null
    private data class PromptAttempt(val signal: CancellationSignal, val result: CompletableFuture<Unit>) {
        fun cancel() {
            result.completeExceptionally(SecurityException("Biometric authorization cancelled"))
            signal.cancel()
        }
    }

    private data class DeviceAuthAttempt(
        val signal: CancellationSignal,
        val delivered: AtomicBoolean,
        val onResult: (DeviceAuthOutcome) -> Unit,
    ) {
        fun deliver(outcome: DeviceAuthOutcome) {
            if (delivered.compareAndSet(false, true)) onResult(outcome)
        }

        fun cancel() {
            deliver(DeviceAuthOutcome.Cancelled)
            signal.cancel()
        }
    }

    private var current: PromptAttempt? = null
    private var currentDeviceAuth: DeviceAuthAttempt? = null

    fun attach(activity: Activity) {
        this.activity = activity
    }

    fun detach(activity: Activity) {
        if (this.activity !== activity) return
        this.activity = null
        val attempt = current
        current = null
        attempt?.cancel()
        val deviceAttempt = currentDeviceAuth
        currentDeviceAuth = null
        deviceAttempt?.cancel()
    }

    @androidx.annotation.MainThread
    fun foregroundActivity(): Activity? = activity?.takeUnless { it.isFinishing || it.isDestroyed }

    fun authenticateDevice(
        title: String,
        subtitle: String? = null,
        onResult: (DeviceAuthOutcome) -> Unit,
    ) {
        val executor = context.mainExecutor
        executor.execute {
            val host = foregroundActivity()
            if (host == null) {
                onResult(DeviceAuthOutcome.Cancelled)
                return@execute
            }
            val keyguard = host.getSystemService(KeyguardManager::class.java)
            if (keyguard?.isDeviceSecure != true) {
                onResult(DeviceAuthOutcome.LockScreenRequired)
                return@execute
            }
            if (current != null || currentDeviceAuth != null) {
                onResult(DeviceAuthOutcome.Cancelled)
                return@execute
            }
            val signal = CancellationSignal()
            val attempt = DeviceAuthAttempt(signal, AtomicBoolean(false), onResult)
            currentDeviceAuth = attempt
            fun finish(outcome: DeviceAuthOutcome) {
                if (currentDeviceAuth === attempt) currentDeviceAuth = null
                attempt.deliver(outcome)
            }
            try {
                val builder = BiometricPrompt.Builder(host).setTitle(title)
                if (!subtitle.isNullOrBlank()) builder.setSubtitle(subtitle)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    val authenticators = BiometricManager.Authenticators.BIOMETRIC_STRONG or
                        BiometricManager.Authenticators.DEVICE_CREDENTIAL
                    val biometricManager = host.getSystemService(BiometricManager::class.java)
                    if (biometricManager?.canAuthenticate(authenticators) == BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED) {
                        finish(DeviceAuthOutcome.LockScreenRequired)
                        return@execute
                    }
                    builder.setAllowedAuthenticators(authenticators)
                } else {
                    @Suppress("DEPRECATION")
                    builder.setDeviceCredentialAllowed(true)
                }
                builder.build().authenticate(
                    signal,
                    executor,
                    object : BiometricPrompt.AuthenticationCallback() {
                        override fun onAuthenticationSucceeded(authentication: BiometricPrompt.AuthenticationResult) {
                            val kind = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                                paymentDeviceAuthKindFromPlatformType(authentication.authenticationType)
                            } else {
                                PaymentDeviceAuthKind.DEVICE_CREDENTIAL
                            }
                            finish(DeviceAuthOutcome.Authenticated(kind))
                        }

                        override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                            val outcome = when (errorCode) {
                                BiometricPrompt.BIOMETRIC_ERROR_NO_DEVICE_CREDENTIAL,
                                BiometricPrompt.BIOMETRIC_ERROR_NO_BIOMETRICS -> DeviceAuthOutcome.LockScreenRequired
                                else -> DeviceAuthOutcome.Cancelled
                            }
                            finish(outcome)
                        }
                    },
                )
            } catch (_: Exception) {
                finish(if (keyguard.isDeviceSecure) DeviceAuthOutcome.Cancelled else DeviceAuthOutcome.LockScreenRequired)
            }
        }
    }

    fun authenticate(signature: Signature) {
        check(Looper.myLooper() != Looper.getMainLooper()) { "Biometric authorization requires a worker thread" }
        val result = CompletableFuture<Unit>()
        val signal = CancellationSignal()
        val attempt = PromptAttempt(signal, result)
        val executor = context.mainExecutor
        executor.execute {
            try {
                val host = checkNotNull(foregroundActivity()) { "Wallet is outside the foreground" }
                check(!signal.isCanceled && current == null)
                current = attempt
                val prompt = BiometricPrompt.Builder(host)
                    .setTitle(host.getString(R.string.biometric_signing_title))
                    .setNegativeButton(host.getString(android.R.string.cancel), executor) { _, _ ->
                        attempt.cancel()
                    }
                if (Build.VERSION.SDK_INT >= 30) {
                    prompt.setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                }
                prompt.build().authenticate(BiometricPrompt.CryptoObject(signature), signal, executor,
                    object : BiometricPrompt.AuthenticationCallback() {
                        override fun onAuthenticationSucceeded(authentication: BiometricPrompt.AuthenticationResult) {
                            if (authentication.cryptoObject?.signature === signature && !signal.isCanceled) result.complete(Unit)
                            else result.completeExceptionally(SecurityException("Biometric cryptographic operation mismatch"))
                        }

                        override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                            result.completeExceptionally(SecurityException("Biometric authorization failed ($errorCode)"))
                        }
                    },
                )
            } catch (failure: Exception) {
                result.completeExceptionally(failure)
            }
        }
        try {
            result.get(60, TimeUnit.SECONDS)
        } catch (failure: ExecutionException) {
            throw SecurityException("Signing authorization unavailable", failure.cause)
        } finally {
            executor.execute {
                if (current === attempt) current = null
                attempt.cancel()
            }
        }
    }
}
