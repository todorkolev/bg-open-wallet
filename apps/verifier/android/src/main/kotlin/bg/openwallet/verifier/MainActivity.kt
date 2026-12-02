package bg.openwallet.verifier

import android.Manifest
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.content.res.Configuration
import android.os.Build
import android.os.Bundle
import android.view.WindowManager.LayoutParams.FLAG_SECURE
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalResources
import bg.openwallet.verifier.proximity.VerifierProximityController
import java.util.Locale

class MainActivity : ComponentActivity() {
    private val session by viewModels<VerifierSession>()
    private val proximityController by lazy {
        VerifierProximityController(
            context = applicationContext,
            onResponsePayload = { payload, sessionTranscript, eReaderPrivateKey ->
                val payloadCopy = payload.copyOf()
                val transcriptCopy = sessionTranscript.copyOf()
                runOnUiThread {
                    try {
                        session.onProximityResponse(
                            responsePayload = payloadCopy,
                            sessionTranscript = transcriptCopy,
                            eReaderPrivateKey = eReaderPrivateKey,
                        )
                    } finally {
                        payloadCopy.fill(0)
                        transcriptCopy.fill(0)
                        runCatching { eReaderPrivateKey?.destroy() }
                    }
                }
            },
        )
    }
    private var pendingScanStart = false
    private val proximityPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions(),
    ) { _ ->
        val hasBle = hasAllPermissions(requiredBlePermissions())
        val hasCamera = hasAllPermissions(arrayOf(Manifest.permission.CAMERA))
        proximityController.updateBlePermissions(hasBle)
        proximityController.updateCameraPermission(hasCamera)
        if (pendingScanStart) {
            pendingScanStart = false
            proximityController.startScanning(
                activity = this,
                hasBlePermissions = hasBle,
                hasCameraPermission = hasCamera,
            )
        }
    }

    private fun requiredProximityPermissions(): Array<String> = buildList {
        add(Manifest.permission.CAMERA)
        addAll(requiredBlePermissions())
    }.toTypedArray()

    private fun requiredBlePermissions(): Array<String> = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
        arrayOf(
            Manifest.permission.BLUETOOTH_SCAN,
            Manifest.permission.BLUETOOTH_CONNECT,
        )
    } else {
        arrayOf(Manifest.permission.ACCESS_FINE_LOCATION)
    }

    private fun hasAllPermissions(permissions: Array<String>): Boolean =
        permissions.all { checkSelfPermission(it) == PackageManager.PERMISSION_GRANTED }

    private fun startProximityRadioScan() {
        val needed = requiredProximityPermissions()
        val missing = needed.filter { checkSelfPermission(it) != PackageManager.PERMISSION_GRANTED }
        val hasBle = hasAllPermissions(requiredBlePermissions())
        val hasCamera = hasAllPermissions(arrayOf(Manifest.permission.CAMERA))
        proximityController.startScanning(
            activity = this,
            hasBlePermissions = hasBle,
            hasCameraPermission = hasCamera,
        )
        if (missing.isNotEmpty()) {
            pendingScanStart = true
            proximityPermissionLauncher.launch(missing.toTypedArray())
        }
    }

    private fun stopProximityRadioScan() {
        pendingScanStart = false
        proximityController.stopScanning(this)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        check(applicationInfo.flags and ApplicationInfo.FLAG_ALLOW_BACKUP == 0)
        window.addFlags(FLAG_SECURE)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) setRecentsScreenshotEnabled(false)
        enableSyntheticCaptureIfRequested()
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(android.graphics.Color.TRANSPARENT),
        )

        setContent {
            var language by rememberSaveable { mutableStateOf("bg") }
            val radioState by proximityController.state.collectAsState()
            val deviceConfiguration = LocalConfiguration.current
            val configuration = remember(deviceConfiguration, language) {
                Configuration(deviceConfiguration).apply { setLocale(Locale.forLanguageTag(language)) }
            }
            val resources = remember(configuration) { createConfigurationContext(configuration).resources }
            CompositionLocalProvider(LocalConfiguration provides configuration, LocalResources provides resources) {
                VerifierTheme {
                    VerifierApp(
                        session = session,
                        language = language,
                        setLanguage = { language = it },
                        radioState = radioState,
                        onStartRadioScan = ::startProximityRadioScan,
                        onStopRadioScan = ::stopProximityRadioScan,
                    )
                }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        session.expireResultIfDue()
        proximityController.onActivityResume(this)
    }

    override fun onPause() {
        proximityController.onActivityPause(this)
        super.onPause()
    }

    override fun onDestroy() {
        proximityController.stopScanning(null)
        super.onDestroy()
    }
}
