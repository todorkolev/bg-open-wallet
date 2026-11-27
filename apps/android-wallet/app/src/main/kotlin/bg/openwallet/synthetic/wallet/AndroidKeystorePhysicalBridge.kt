package bg.openwallet.synthetic.wallet

import android.app.Activity
import android.content.Context
import android.content.pm.PackageManager
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.CancellationSignal
import android.os.Looper
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import bg.openwallet.androidwallet.KeyAuthorization
import bg.openwallet.androidwallet.OpaqueKeyHandle
import bg.openwallet.androidwallet.PhysicalAndroidKeyBridge
import bg.openwallet.synthetic.wallet.digest
import bg.openwallet.synthetic.wallet.reference
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit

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

private const val SIGNING_ALIAS_PREFIX = "bgow.physical.sign."

private class AndroidSigningKeys private constructor(context: Context) : PhysicalSigningKeys {
    private val store = KeyStore.getInstance(PROVIDER).apply { load(null) }
    private val hasStrongBox = context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)

    override fun create(alias: String) {
        require(!store.containsAlias(alias)) { "Duplicate signing key" }
        try {
            val strongBox = if (hasStrongBox) {
                try {
                    generate(alias, strongBox = true)
                    true
                } catch (_: StrongBoxUnavailableException) {
                    store.deleteEntry(alias)
                    false
                }
            } else false
            if (!strongBox) generate(alias, strongBox = false)

            val info = KeyFactory.getInstance(KeyProperties.KEY_ALGORITHM_EC, PROVIDER)
                .getKeySpec(privateKey(alias), KeyInfo::class.java)
            requireHardware(info, strongBox)
        } catch (failure: Exception) {
            try {
                store.deleteEntry(alias)
            } catch (cleanup: Exception) {
                failure.addSuppressed(cleanup)
            }
            throw failure
        }
    }

    @Suppress("DEPRECATION")
    private fun generate(alias: String, strongBox: Boolean) {
        val parameters = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setIsStrongBoxBacked(strongBox)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)
        if (Build.VERSION.SDK_INT >= 30) {
            parameters.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        } else {
            parameters.setUserAuthenticationValidityDurationSeconds(-1)
        }
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, PROVIDER).apply {
            initialize(parameters.build())
            generateKeyPair()
        }
    }

    @Suppress("DEPRECATION")
    private fun requireHardware(info: KeyInfo, strongBox: Boolean) {
        val hardware = if (Build.VERSION.SDK_INT >= 31) {
            val expected = if (strongBox) KeyProperties.SECURITY_LEVEL_STRONGBOX else KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT
            info.securityLevel == expected
        } else info.isInsideSecureHardware
        check(hardware && info.isUserAuthenticationRequired && info.isUserAuthenticationRequirementEnforcedBySecureHardware) {
            "Hardware-backed signing with per-use authorization is unavailable"
        }
    }

    override fun publicKey(alias: String): ByteArray = requireNotNull(store.getCertificate(alias)).publicKey.encoded

    override fun signer(alias: String): Signature = Signature.getInstance("SHA256withECDSA").apply {
        initSign(privateKey(alias))
    }

    override fun destroy(alias: String) = store.deleteEntry(alias)

    private fun privateKey(alias: String): PrivateKey = store.getKey(alias, null) as PrivateKey

    companion object {
        private const val PROVIDER = "AndroidKeyStore"
        private var reconciled = false

        @Synchronized
        fun open(context: Context): AndroidSigningKeys = AndroidSigningKeys(context).also { keys ->
            if (!reconciled) {
                // These aliases belong to in-memory signing operations only.
                keys.store.aliases().toList().filter { it.startsWith(SIGNING_ALIAS_PREFIX) }.forEach(keys::destroy)
                reconciled = true
            }
        }
    }
}

internal class PlatformSigningPrompt(private val context: Context) {
    // Activity and signal are accessed on the main thread.
    private var activity: Activity? = null
    private data class PromptAttempt(val signal: CancellationSignal, val result: CompletableFuture<Unit>) {
        fun cancel() {
            result.completeExceptionally(SecurityException("Biometric authorization cancelled"))
            signal.cancel()
        }
    }

    private var current: PromptAttempt? = null

    fun attach(activity: Activity) {
        this.activity = activity
    }

    fun detach(activity: Activity) {
        if (this.activity !== activity) return
        this.activity = null
        val attempt = current
        current = null
        attempt?.cancel()
    }

    fun authenticate(signature: Signature) {
        check(Looper.myLooper() != Looper.getMainLooper()) { "Biometric authorization requires a worker thread" }
        val result = CompletableFuture<Unit>()
        val signal = CancellationSignal()
        val attempt = PromptAttempt(signal, result)
        val executor = context.mainExecutor
        executor.execute {
            try {
                val host = checkNotNull(activity) { "Wallet is outside the foreground" }
                check(!signal.isCanceled && current == null && !host.isFinishing && !host.isDestroyed)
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
