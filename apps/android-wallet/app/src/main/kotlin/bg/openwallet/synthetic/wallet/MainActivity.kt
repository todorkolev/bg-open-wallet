package bg.openwallet.synthetic.wallet

import android.content.res.Configuration
import android.graphics.Color as AndroidColor
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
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
import java.util.Locale

class MainActivity : ComponentActivity() {
    private val session by viewModels<WalletSession>()

    override fun onStart() {
        super.onStart()
        session.signingPrompt.attach(this)
    }

    override fun onStop() {
        session.signingPrompt.detach(this)
        super.onStop()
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
