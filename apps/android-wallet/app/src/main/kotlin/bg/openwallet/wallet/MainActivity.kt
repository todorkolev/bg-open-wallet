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
import bg.openwallet.androidwallet.WalletLocale
import bg.openwallet.androidwallet.WalletOwnedMdocEngagement
import bg.openwallet.wallet.proximity.ParsedEngagementUri
import bg.openwallet.wallet.proximity.ProximityRadioController
import bg.openwallet.wallet.proximity.ProximityRadioState
import bg.openwallet.wallet.proximity.ProximityUiHost
import java.util.Locale
import kotlinx.coroutines.flow.StateFlow

class MainActivity : ComponentActivity() {
    private val session by viewModels<WalletSession>()
    private val proximityController by lazy { ProximityRadioController(applicationContext) }
    private var pendingPermissionCallback: ((Boolean) -> Unit)? = null
    private val proximityPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions(),
    ) { grants ->
        val callback = pendingPermissionCallback
        pendingPermissionCallback = null
        callback?.invoke(grants.values.all { it })
    }

    private val proximityHost = object : ProximityUiHost {
        override val radioState: StateFlow<ProximityRadioState>
            get() = proximityController.state

        override fun onStartHolderPresentation(engagement: WalletOwnedMdocEngagement) {
            val blePerms = requiredBlePermissions()
            val hasBle = hasAllPermissions(blePerms)
            proximityController.startPresentation(engagement, hasBlePermissions = hasBle)
            if (!hasBle && blePerms.isNotEmpty()) {
                requestProximityPermissions(blePerms) { granted ->
                    if (granted && session.peer.engagement === engagement) {
                        proximityController.startPresentation(engagement, hasBlePermissions = true)
                    }
                }
            }
        }

        override fun onStopPresentation() {
            proximityController.stopPresentation()
        }

        override fun onTriggerQrScan(onScanned: (ParsedEngagementUri) -> Unit) {
            val cameraPerms = arrayOf(Manifest.permission.CAMERA)
            requestProximityPermissions(cameraPerms) { granted ->
                proximityController.startQrScan(hasCameraPermission = granted, onEngagement = onScanned)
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

    override fun onPause() {
        proximityController.stopAll()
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
        pendingPermissionCallback = { _ ->
            onReady(hasAllPermissions(permissions))
        }
        proximityPermissionLauncher.launch(missing.toTypedArray())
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
