package bg.openwallet.synthetic.verifier

import android.content.pm.ApplicationInfo
import android.content.res.Configuration
import android.os.Build
import android.os.Bundle
import android.view.WindowManager.LayoutParams.FLAG_SECURE
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalResources
import java.util.Locale

class MainActivity : ComponentActivity() {
    private val session by viewModels<VerifierSession>()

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
            val deviceConfiguration = LocalConfiguration.current
            val configuration = remember(deviceConfiguration, language) {
                Configuration(deviceConfiguration).apply { setLocale(Locale.forLanguageTag(language)) }
            }
            val resources = remember(configuration) { createConfigurationContext(configuration).resources }
            CompositionLocalProvider(LocalConfiguration provides configuration, LocalResources provides resources) {
                VerifierTheme { VerifierApp(session, language) { language = it } }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        session.expireResultIfDue()
    }
}
