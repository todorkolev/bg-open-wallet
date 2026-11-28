package bg.openwallet.synthetic.wallet

import android.credentials.CreateCredentialException
import android.credentials.CreateCredentialRequest
import android.credentials.CreateCredentialResponse
import android.credentials.CredentialManager
import android.credentials.CredentialOption
import android.credentials.GetCredentialException
import android.credentials.GetCredentialRequest
import android.credentials.GetCredentialResponse
import android.os.Build
import android.os.Bundle
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import androidx.annotation.RequiresApi
import bg.openwallet.androidwallet.WalletWireJson
import bg.openwallet.synthetic.wallet.net.LiveIssue
import bg.openwallet.synthetic.wallet.net.LiveRecoveryEnrollment
import bg.openwallet.synthetic.wallet.net.LiveRecoveryRegistrar
import bg.openwallet.synthetic.wallet.net.LiveRefusal
import bg.openwallet.synthetic.wallet.net.SelfCareEnrollmentTransport
import java.time.Clock
import java.util.Base64
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

internal const val SELF_CARE_RP_ID = "selfcare.bg-open-wallet.test"
internal const val SELF_CARE_ORIGIN = "https://$SELF_CARE_RP_ID"

internal class PlatformRecoveryRegistrar(
    private val passkeys: RecoveryPasskeys,
    private val post: suspend (String, Map<String, String>, Map<String, String>) -> Map<String, Any>,
    private val clock: Clock = Clock.systemUTC(),
) : LiveRecoveryRegistrar {
    constructor(prompt: PlatformSigningPrompt) : this(
        AndroidRecoveryPasskeys(prompt), SelfCareEnrollmentTransport(BuildConfig.SELF_CARE_TLS_SPKI_SHA256)::post,
    )

    override suspend fun enroll(
        attemptId: String,
        accountHandle: String,
        bindingSecret: String,
        unitHandle: String,
        webauthnChallenge: String,
    ): LiveRecoveryEnrollment.WebAuthn {
        passkeys.requireAvailable()
        val registration = register(unitHandle, webauthnChallenge)
        return LiveRecoveryEnrollment.WebAuthn(
            registration.decode("clientDataJSON", 16_384),
            registration.decode("attestationObject", 32_768),
        )
    }

    suspend fun enrollFullSelfCare(
        attemptId: String,
        accountHandle: String,
        bindingSecret: String,
        unitHandle: String,
        webauthnChallenge: String,
    ): LiveRecoveryEnrollment.FullSelfCareConfirmed {
        passkeys.requireAvailable()
        val binding = mapOf("attemptId" to attemptId, "accountReference" to accountHandle)
        val origin = mapOf("Origin" to SELF_CARE_ORIGIN)
        val start = post("/api/selfcare/enrollment/start", binding + ("bindingSecret" to bindingSecret), origin)
        // A committed enrollment can outlive a lost response or a process restart.
        if (start["state"] == "ENROLLED") return LiveRecoveryEnrollment.FullSelfCareConfirmed(attemptId)

        val challenge = start.field("challenge")
        val confirmation = start.field("confirmation")
        val csrf = start.field("csrfToken").takeIf { it.length <= 2048 && it.all { ch -> ch in '!'..'~' } }
            ?: refused()
        val expiresAt = start["expiresAt"] as? Long ?: refused()
        if (clock.millis() >= expiresAt) refused()
        val registration = register(accountHandle, challenge)
        val assertion = passkeys.exchange(PasskeyRequest.GET, json(mapOf(
            "rpId" to SELF_CARE_RP_ID,
            "challenge" to confirmation,
            "userVerification" to "required",
            "allowCredentials" to listOf(mapOf("type" to "public-key", "id" to registration.id)),
        )).decodeToString()).credential()
        if (assertion.id != registration.id || clock.millis() >= expiresAt) refused()
        val receipt = post("/api/selfcare/enrollment/complete", binding + mapOf(
            "challenge" to challenge,
            "credentialId" to registration.id,
            "clientDataJSON" to registration.field("clientDataJSON", 16_384),
            "attestationObject" to registration.field("attestationObject", 32_768),
            "confirmationCredentialId" to assertion.id,
            "confirmationClientDataJSON" to assertion.field("clientDataJSON", 16_384),
            "confirmationAuthenticatorData" to assertion.field("authenticatorData", 1024),
            "confirmationSignature" to assertion.field("signature", 1024),
        ), origin + ("X-CSRF-Token" to csrf))
        if (receipt["state"] != "ENROLLED") refused()
        return LiveRecoveryEnrollment.FullSelfCareConfirmed(attemptId)
    }

    private suspend fun register(userHandle: String, challenge: String): Credential {
        if (!userHandle.matches(Regex("[A-Za-z0-9_-]{2,86}"))) refused()
        val options = json(mapOf(
            "rp" to mapOf("id" to SELF_CARE_RP_ID, "name" to "BG Open Wallet"),
            "user" to mapOf("id" to userHandle, "name" to userHandle, "displayName" to userHandle),
            "challenge" to challenge,
            "pubKeyCredParams" to listOf(mapOf("type" to "public-key", "alg" to -7)),
            "attestation" to "none",
            "authenticatorSelection" to mapOf("residentKey" to "required", "userVerification" to "required"),
        )).decodeToString()
        return passkeys.exchange(PasskeyRequest.CREATE, options).credential()
    }

    private fun String.credential(): Credential {
        if (length > 80_000) refused()
        val bytes = toByteArray(Charsets.UTF_8)
        val (id, response) = try {
            WalletWireJson.decodePasskeyResponse(bytes)
        } catch (_: RuntimeException) {
            refused()
        } finally {
            bytes.fill(0)
        }
        // The credential selector and enrollment API both consume a base64url credential ID.
        id.decodeBase64Url(1023).fill(0)
        return Credential(id, response)
    }

    private class Credential(val id: String, private val response: Map<String, String>) {
        fun field(name: String, maxBytes: Int): String =
            response.field(name).also { it.decodeBase64Url(maxBytes).fill(0) }

        fun decode(name: String, maxBytes: Int): ByteArray = response.field(name).decodeBase64Url(maxBytes)
    }
}

internal enum class PasskeyRequest { CREATE, GET }

internal interface RecoveryPasskeys {
    fun requireAvailable()
    suspend fun exchange(request: PasskeyRequest, options: String): String
}

private class AndroidRecoveryPasskeys(private val prompt: PlatformSigningPrompt) : RecoveryPasskeys {
    override fun requireAvailable() {
        if (Build.VERSION.SDK_INT < 34) unavailable()
    }

    override suspend fun exchange(request: PasskeyRequest, options: String): String {
        if (Build.VERSION.SDK_INT < 34) unavailable()
        return exchangeWithFramework(request, options)
    }

    @RequiresApi(34)
    private suspend fun exchangeWithFramework(request: PasskeyRequest, options: String): String =
        withContext(Dispatchers.Main.immediate) {
            val activity = prompt.foregroundActivity() ?: unavailable()
            val manager = activity.getSystemService(CredentialManager::class.java) ?: unavailable()
            val data = Bundle().apply {
                // Framework providers use the public-key credential bundle format.
                putString("androidx.credentials.BUNDLE_KEY_REQUEST_JSON", options)
                putString("androidx.credentials.BUNDLE_KEY_SUBTYPE", when (request) {
                    PasskeyRequest.CREATE -> "androidx.credentials.BUNDLE_VALUE_SUBTYPE_CREATE_PUBLIC_KEY_CREDENTIAL_REQUEST"
                    PasskeyRequest.GET -> "androidx.credentials.BUNDLE_VALUE_SUBTYPE_GET_PUBLIC_KEY_CREDENTIAL_OPTION"
                })
            }
            when (request) {
                PasskeyRequest.CREATE -> {
                    val create = CreateCredentialRequest.Builder(PUBLIC_KEY_CREDENTIAL, data, Bundle(data))
                        .setAlwaysSendAppInfoToProvider(true)
                        .build()
                    val result = credentialResult<CreateCredentialResponse, CreateCredentialException> { signal, receiver ->
                        manager.createCredential(activity, create, signal, activity.mainExecutor, receiver)
                    }
                    result.data.getString("androidx.credentials.BUNDLE_KEY_REGISTRATION_RESPONSE_JSON") ?: refused()
                }
                PasskeyRequest.GET -> {
                    val option = CredentialOption.Builder(PUBLIC_KEY_CREDENTIAL, data, Bundle(data)).build()
                    val get = GetCredentialRequest.Builder(Bundle()).addCredentialOption(option).build()
                    val result = credentialResult<GetCredentialResponse, GetCredentialException> { signal, receiver ->
                        manager.getCredential(activity, get, signal, activity.mainExecutor, receiver)
                    }
                    if (result.credential.type != PUBLIC_KEY_CREDENTIAL) refused()
                    result.credential.data.getString("androidx.credentials.BUNDLE_KEY_AUTHENTICATION_RESPONSE_JSON") ?: refused()
                }
            }
        }

    private suspend fun <T, E : Exception> credentialResult(
        launch: (CancellationSignal, OutcomeReceiver<T, E>) -> Unit,
    ): T = suspendCancellableCoroutine { continuation ->
        val signal = CancellationSignal()
        continuation.invokeOnCancellation { signal.cancel() }
        if (continuation.isActive) {
            launch(signal, object : OutcomeReceiver<T, E> {
                override fun onResult(result: T) = continuation.resume(result)
                override fun onError(error: E) = continuation.resumeWithException(LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED))
            })
        }
    }

    private companion object {
        const val PUBLIC_KEY_CREDENTIAL = "androidx.credentials.TYPE_PUBLIC_KEY_CREDENTIAL"
    }
}

private fun Map<*, *>.field(name: String): String = (this[name] as? String)?.takeIf(String::isNotEmpty) ?: refused()

private fun String.decodeBase64Url(maxBytes: Int): ByteArray {
    if (length > (maxBytes * 4 + 2) / 3 || !matches(Regex("[A-Za-z0-9_-]+"))) refused()
    val bytes = try {
        Base64.getUrlDecoder().decode(this)
    } catch (_: IllegalArgumentException) {
        refused()
    }
    if (bytes.size !in 1..maxBytes || Base64.getUrlEncoder().withoutPadding().encodeToString(bytes) != this) refused()
    return bytes
}

private fun refused(): Nothing = throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
private fun unavailable(): Nothing = throw LiveRefusal(LiveIssue.FLOW_UNAVAILABLE)
