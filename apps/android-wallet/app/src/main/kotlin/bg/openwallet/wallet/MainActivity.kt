package bg.openwallet.wallet

import android.content.Intent
import android.net.Uri
import bg.openwallet.wallet.net.isAuthorizationCallback
import java.net.URI
import android.Manifest
import android.content.pm.PackageManager
import android.content.res.Configuration
import android.graphics.Color as AndroidColor
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.lifecycle.lifecycleScope
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalResources
import android.view.Surface
import bg.openwallet.androidwallet.MdocDeviceResponseBuilder
import bg.openwallet.androidwallet.MdocRefusalReason
import bg.openwallet.androidwallet.MdocRequestRefused
import bg.openwallet.androidwallet.WalletLocale
import bg.openwallet.androidwallet.WalletOwnedMdocEngagement
import bg.openwallet.wallet.proximity.EngagementMode
import bg.openwallet.wallet.proximity.ParsedMdocDeviceRequest
import bg.openwallet.wallet.proximity.ParsedEngagementUri
import bg.openwallet.wallet.proximity.ProximityRadioController
import bg.openwallet.wallet.proximity.ProximityRadioState
import bg.openwallet.wallet.proximity.ProximityUiHost
import java.util.Locale
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.runInterruptible

class MainActivity : ComponentActivity() {
    private val session by viewModels<WalletSession>()
    private val proximityController by lazy { ProximityRadioController(applicationContext) }
    private var presentationApproval: Job? = null
    private val permissionQueue = ArrayDeque<Pair<Array<String>, (Boolean) -> Unit>>()
    private var permissionRequestInFlight = false
    private var activePermissionRequest: Pair<Array<String>, (Boolean) -> Unit>? = null
    private val proximityPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions(),
    ) { _ ->
        val completed = activePermissionRequest
        activePermissionRequest = null
        permissionRequestInFlight = false
        completed?.let { (requested, callback) ->
            callback(hasAllPermissions(requested))
        }
        drainNextPermissionRequest()
    }

    private fun startHolderRadio(engagement: WalletOwnedMdocEngagement, hasBle: Boolean) {
        if (engagement.isConsumed) return
        session.peer.refusal = null
        val acceptedNow = session.trustedTimeNow()
        if (acceptedNow == null) {
            session.peer.refusal = MdocRefusalReason.READER_TRUST_UNCONFIGURED
            clearPeerPresentationState()
            return
        }
        val readerRoots = try {
            session.admittedReaderTrustRoots(acceptedNow)
        } catch (_: bg.openwallet.wallet.proximity.ReaderTrustAnchors.TooManyRoots) {
            session.peer.refusal = MdocRefusalReason.READER_TRUST_UNCONFIGURED
            clearPeerPresentationState()
            return
        }
        proximityController.startPresentation(
            engagement = engagement,
            hasBlePermissions = hasBle,
            // Real reader trust anchors from the wallet's authenticated trust store; empty fails closed.
            trustedReaderRoots = readerRoots,
            readerAccessPolicy = session.proximityReaderAccessPolicy,
            trustedTime = session::trustedTimeNow,
            engagementMode = session.peer.engagementMode,
            requestGate = { request ->
                val gateNow = session.trustedTimeNow() ?: throw bg.openwallet.androidwallet.MdocRequestRefused(
                    MdocRefusalReason.READER_TRUST_UNCONFIGURED,
                    "Accepted trusted time is unavailable",
                )
                session.requireProximityRequestSatisfiable(request, gateNow)
            },
            onRequestRefused = { reason ->
                runOnUiThread {
                    session.peer.pendingIncomingRequest = null
                    session.peer.refusal = reason
                }
            },
            onIncomingRequestAwaitingConsent = { parsedRequest ->
                // NEVER auto-consume PID or auto-transmit SessionData; surface for explicit user consent!
                runOnUiThread {
                    session.peer.pendingIncomingRequest = parsedRequest
                }
            },
        )
    }

    private fun clearPeerPresentationState() {
        proximityController.clearRefusal()
        session.peer.engagement = null
        session.peer.uri = null
        session.peer.pendingIncomingRequest = null
    }

    private val proximityHost = object : ProximityUiHost {
        override val radioState: StateFlow<ProximityRadioState>
            get() = proximityController.state

        override fun onStartHolderPresentation(engagement: WalletOwnedMdocEngagement) {
            val blePerms = requiredBlePermissions()
            val hasBle = hasAllPermissions(blePerms)
            startHolderRadio(engagement, hasBle)
            if (!hasBle && blePerms.isNotEmpty()) {
                requestProximityPermissions(blePerms) { granted ->
                    if (granted && session.peer.engagement === engagement && !engagement.isConsumed) {
                        startHolderRadio(engagement, hasBle = true)
                    }
                }
            }
        }

        override fun onApproveIncomingRequest(onComplete: (Boolean) -> Unit) {
            if (presentationApproval?.isActive == true) return
            presentationApproval = lifecycleScope.launch {
                val sent = runInterruptible(Dispatchers.IO) {
                    proximityController.approvePreparedPresentation { sessionTranscript, request, encrypt ->
                        // An empty pool or failed signing sends termination instead of a document-less response.
                        session.withSingleUsePidForPresentation(docType = request.docType) { singleUsePid ->
                            val response = buildSignedPidDeviceResponse(
                                sessionTranscript = sessionTranscript,
                                request = request,
                                singleUsePid = singleUsePid,
                                signDeviceAuthentication = session::signDeviceAuthenticationWithAlias,
                            )
                            try { encrypt(response) } finally { response.fill(0) }
                        } ?: throw MdocRequestRefused(MdocRefusalReason.CREDENTIAL_UNAVAILABLE, "No single-use PID is available")
                    }
                }
                if (!sent) {
                    session.peer.refusal = proximityController.state.value.refusalReason ?: MdocRefusalReason.SIGNING_FAILED
                    session.reportError(R.string.operation_failed)
                }
                clearPeerPresentationState()
                onComplete(sent)
            }
        }

        override fun onRefuseIncomingRequest(reason: MdocRefusalReason) {
            proximityController.refusePendingPresentation(reason)
            clearPeerPresentationState()
            session.peer.refusal = reason
        }

        override fun onDenyIncomingRequest(onComplete: () -> Unit) {
            proximityController.denyPendingPresentation()
            clearPeerPresentationState()
            onComplete()
        }

        override fun onSelectEngagementMode(mode: EngagementMode) {
            if (session.peer.engagementMode == mode) return
            session.peer.engagementMode = mode
            val engagement = session.peer.engagement ?: return
            if (!engagement.isConsumed && session.peer.pendingIncomingRequest == null) onStartHolderPresentation(engagement)
        }

        override fun onStopPresentation() {
            presentationApproval?.cancel()
            proximityController.stopPresentation()
            session.peer.pendingIncomingRequest = null
        }

        override fun onTriggerQrScan(previewSurface: Surface?, onScanned: (ParsedEngagementUri) -> Unit) {
            val cameraPerms = arrayOf(Manifest.permission.CAMERA)
            requestProximityPermissions(cameraPerms) { granted ->
                proximityController.startQrScan(
                    hasCameraPermission = granted,
                    previewSurface = previewSurface,
                    onEngagement = onScanned,
                )
            }
        }

        override fun onStopQrScan() {
            proximityController.stopQrScan()
        }
    }

    override fun onStart() {
        super.onStart()
        session.signingPrompt.attach(this)
    }

    override fun onResume() {
        super.onResume()
        val activeEngagement = session.peer.engagement
        if (activeEngagement != null) {
            if (activeEngagement.isConsumed) {
                if (session.peer.pendingIncomingRequest == null) {
                    clearPeerPresentationState()
                }
            } else if (session.peer.pendingIncomingRequest == null) {
                val hasBle = hasAllPermissions(requiredBlePermissions())
                startHolderRadio(activeEngagement, hasBle)
            }
        }
    }

    override fun onPause() {
        proximityController.pauseNfcHandover()
        proximityController.stopQrScan()
        super.onPause()
    }

    override fun onStop() {
        presentationApproval?.cancel()
        proximityController.stopAll()
        session.signingPrompt.detach(this)
        super.onStop()
    }

    private fun requiredBlePermissions(): Array<String> = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
        arrayOf(
            Manifest.permission.BLUETOOTH_ADVERTISE,
            Manifest.permission.BLUETOOTH_CONNECT,
            Manifest.permission.BLUETOOTH_SCAN,
        )
    } else {
        emptyArray()
    }

    private fun hasAllPermissions(permissions: Array<String>): Boolean =
        permissions.all { checkSelfPermission(it) == PackageManager.PERMISSION_GRANTED }

    private fun requestProximityPermissions(
        permissions: Array<String>,
        onReady: (Boolean) -> Unit,
    ) {
        val missing = permissions.filter { checkSelfPermission(it) != PackageManager.PERMISSION_GRANTED }
        if (missing.isEmpty()) {
            onReady(true)
            return
        }
        permissionQueue.addLast(permissions to onReady)
        drainNextPermissionRequest()
    }

    private fun drainNextPermissionRequest() {
        if (permissionRequestInFlight) return
        while (permissionQueue.isNotEmpty()) {
            val next = permissionQueue.removeFirst()
            val missing = next.first.filter { checkSelfPermission(it) != PackageManager.PERMISSION_GRANTED }
            if (missing.isEmpty()) {
                next.second(true)
                continue
            }
            permissionRequestInFlight = true
            activePermissionRequest = next
            proximityPermissionLauncher.launch(missing.toTypedArray())
            return
        }
    }

    private fun openCredentialAuthorization(uri: URI) {
        require(uri.scheme == "https" && !uri.host.isNullOrEmpty() && uri.rawUserInfo == null && uri.rawFragment == null)
        startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(uri.toASCIIString())).addCategory(Intent.CATEGORY_BROWSABLE))
    }

    private fun handleCredentialAuthorization(intent: Intent?) {
        if (intent?.action != Intent.ACTION_VIEW) return
        val callback = intent.dataString?.takeIf { it.length <= 8_192 }
            ?.let { runCatching { URI(it) }.getOrNull() } ?: return
        if (isAuthorizationCallback(callback)) session.completeCredentialAuthorization(callback)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleCredentialAuthorization(intent)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (savedInstanceState == null) handleCredentialAuthorization(intent)
        WalletWindowProtection(this).enforce()
        val captureStatus = windowProtectionStatus()
        enableEdgeToEdge()

        val preferences = getSharedPreferences("appearance", MODE_PRIVATE)
        setContent {
            var locale by remember {
                mutableStateOf(if (preferences.getString("language", null) == "en") WalletLocale.EN else WalletLocale.BG)
            }
            var theme by remember {
                mutableStateOf(ThemePreference.fromKey(preferences.getString("theme", null)))
            }
            val dark = when (theme) {
                ThemePreference.SYSTEM -> isSystemInDarkTheme()
                ThemePreference.LIGHT -> false
                ThemePreference.DARK -> true
            }
            DisposableEffect(dark) {
                val style = if (dark) {
                    SystemBarStyle.dark(AndroidColor.TRANSPARENT)
                } else {
                    SystemBarStyle.light(AndroidColor.TRANSPARENT, AndroidColor.TRANSPARENT)
                }
                enableEdgeToEdge(statusBarStyle = style, navigationBarStyle = style)
                onDispose {}
            }
            val deviceConfiguration = LocalConfiguration.current
            val walletConfiguration = remember(deviceConfiguration, locale) {
                Configuration(deviceConfiguration).apply { setLocale(Locale.forLanguageTag(locale.languageTag)) }
            }
            val walletResources = remember(walletConfiguration) {
                createConfigurationContext(walletConfiguration).resources
            }

            CompositionLocalProvider(
                LocalConfiguration provides walletConfiguration,
                LocalResources provides walletResources,
            ) {
                WalletTheme(theme, locale) {
                    WalletApp(
                        session = session,
                        locale = locale,
                        theme = theme,
                        captureStatus = captureStatus,
                        onLocaleChange = { selected ->
                            preferences.edit().putString("language", selected.languageTag).apply()
                            locale = selected
                        },
                        onThemeChange = { selected ->
                            preferences.edit().putString("theme", selected.key).apply()
                            theme = selected
                        },
                        proximityHost = proximityHost,
                        openCredentialAuthorization = ::openCredentialAuthorization,
                    )
                }
            }
        }
    }
}

private val WalletLocale.languageTag: String
    get() = when (this) {
        WalletLocale.BG -> "bg"
        WalletLocale.EN -> "en"
    }

/**
 * Builds an ISO/IEC 18013-5 §8.3.2.1.2.2 `DeviceResponse` carrying a real detached ES256
 * `COSE_Sign1` `deviceSignature` over `DeviceAuthenticationBytes`. The response docType is the
 * issuer-signed MSO docType (never the reader's echo), `issuerSigned.nameSpaces` contains only the
 * requested-and-consented items, and signing failure throws (no document-less response).
 */
internal fun buildSignedPidDeviceResponse(
    sessionTranscript: ByteArray,
    request: ParsedMdocDeviceRequest,
    singleUsePid: SingleUsePidInstance,
    consentedElements: Map<String, Set<String>> = request.requestedElements.mapValues { it.value.toSet() },
    signDeviceAuthentication: (keyAlias: String, sigStructure: ByteArray) -> ByteArray?,
): ByteArray = MdocDeviceResponseBuilder.build(
    request = request,
    issuerSigned = singleUsePid.encodedCredential,
    sessionTranscript = sessionTranscript,
    consentedElements = consentedElements,
) { sigStructure -> signDeviceAuthentication(singleUsePid.keyAlias, sigStructure) }
