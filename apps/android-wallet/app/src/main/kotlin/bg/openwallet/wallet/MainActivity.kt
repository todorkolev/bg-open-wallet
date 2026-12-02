package bg.openwallet.wallet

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
import bg.openwallet.androidwallet.CborEncoding
import bg.openwallet.androidwallet.ProximityPresentationClient
import bg.openwallet.androidwallet.WalletLocale
import bg.openwallet.androidwallet.WalletOwnedMdocEngagement
import bg.openwallet.wallet.proximity.MdocDeviceRequestParser
import bg.openwallet.wallet.proximity.ParsedEngagementUri
import bg.openwallet.wallet.proximity.ProximityRadioController
import bg.openwallet.wallet.proximity.ProximityRadioState
import bg.openwallet.wallet.proximity.ProximityUiHost
import java.util.Locale
import kotlinx.coroutines.flow.StateFlow

class MainActivity : ComponentActivity() {
    private val session by viewModels<WalletSession>()
    private val proximityController by lazy { ProximityRadioController(applicationContext) }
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
        proximityController.startPresentation(
            engagement = engagement,
            hasBlePermissions = hasBle,
            onIncomingRequestAwaitingConsent = { parsedRequest ->
                // NEVER auto-consume PID or auto-transmit SessionData; surface for explicit user consent!
                runOnUiThread {
                    session.peer.pendingIncomingRequest = parsedRequest
                }
            },
        )
    }

    private fun clearPeerPresentationState() {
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
            val sent = proximityController.approvePendingPresentation { sessionTranscript, request ->
                val signedResponse = session.withSingleUsePidForPresentation { singleUsePid ->
                    buildSignedPidDeviceResponse(
                        sessionTranscript = sessionTranscript,
                        docType = request.docType,
                        singleUsePid = singleUsePid,
                        signDeviceAuthentication = session::signDeviceAuthenticationWithAlias,
                    )
                }
                signedResponse ?: CborEncoding.map(
                    CborEncoding.text("version") to CborEncoding.text("1.0"),
                    CborEncoding.text("status") to CborEncoding.integer(
                        ProximityPresentationClient.DEVICE_RESPONSE_STATUS.toLong(),
                    ),
                )
            }
            if (!sent) {
                session.reportError(R.string.operation_failed)
            }
            clearPeerPresentationState()
            onComplete(sent)
        }

        override fun onDenyIncomingRequest(onComplete: () -> Unit) {
            proximityController.denyPendingPresentation()
            clearPeerPresentationState()
            onComplete()
        }

        override fun onStopPresentation() {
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

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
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
 * `COSE_Sign1` `deviceSignature` over `DeviceAuthenticationBytes`. Fails closed by throwing
 * if signing returns `null` (never emits `issuerSigned` with empty `deviceAuth: {}`).
 */
internal fun buildSignedPidDeviceResponse(
    sessionTranscript: ByteArray,
    docType: String,
    singleUsePid: SingleUsePidInstance,
    signDeviceAuthentication: (keyAlias: String, sigStructure: ByteArray) -> ByteArray?,
): ByteArray {
    val deviceNameSpacesBytes = byteArrayOf(0xD8.toByte(), 0x18) + CborEncoding.bytes(CborEncoding.map())
    val deviceAuthBytes = byteArrayOf(0xD8.toByte(), 0x18) + CborEncoding.bytes(
        CborEncoding.array(
            CborEncoding.text("DeviceAuthentication"),
            sessionTranscript,
            CborEncoding.text(docType),
            deviceNameSpacesBytes,
        ),
    )
    val sigStructure = MdocDeviceRequestParser.es256DetachedSigStructure(deviceAuthBytes)
    val derSig = signDeviceAuthentication(singleUsePid.keyAlias, sigStructure)
        ?: throw IllegalStateException("DeviceAuthentication signing failed for single-use PID key")
    val p1363 = MdocDeviceRequestParser.derToP1363(derSig)
    val coseSign1 = MdocDeviceRequestParser.encodeDetachedEs256CoseSign1(p1363)
    val deviceAuthMap = CborEncoding.map(CborEncoding.text("deviceSignature") to coseSign1)
    return CborEncoding.map(
        CborEncoding.text("version") to CborEncoding.text("1.0"),
        CborEncoding.text("documents") to CborEncoding.array(
            CborEncoding.map(
                CborEncoding.text("docType") to CborEncoding.text(docType),
                CborEncoding.text("issuerSigned") to singleUsePid.encodedCredential,
                CborEncoding.text("deviceSigned") to CborEncoding.map(
                    CborEncoding.text("nameSpaces") to deviceNameSpacesBytes,
                    CborEncoding.text("deviceAuth") to deviceAuthMap,
                ),
            ),
        ),
        CborEncoding.text("status") to CborEncoding.integer(
            ProximityPresentationClient.DEVICE_RESPONSE_STATUS.toLong(),
        ),
    )
}
