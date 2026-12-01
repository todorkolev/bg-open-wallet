package bg.openwallet.synthetic.wallet

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.intl.LocaleList
import bg.openwallet.androidwallet.WalletLocale

internal val WalletNavy = Color(0xFF13264A)
internal val WalletMint = Color(0xFFB7F1D8)
internal val WalletIce = Color(0xFFE0EAFD)

internal enum class ThemePreference(val key: String) {
    SYSTEM("system"),
    LIGHT("light"),
    DARK("dark"),
    ;

    companion object {
        fun fromKey(value: String?): ThemePreference = entries.firstOrNull { it.key == value } ?: SYSTEM
    }
}

private val Light = lightColorScheme(
    primary = Color(0xFF234477),
    onPrimary = Color.White,
    primaryContainer = Color(0xFFDCE8FF),
    onPrimaryContainer = Color(0xFF132B52),
    secondary = Color(0xFF14604D),
    secondaryContainer = Color(0xFFD8F0E7),
    onSecondaryContainer = Color(0xFF123E33),
    background = Color(0xFFF5F7FC),
    onBackground = Color(0xFF15243B),
    surface = Color(0xFFF5F7FC),
    onSurface = Color(0xFF15243B),
    surfaceVariant = Color(0xFFE4EAF5),
    onSurfaceVariant = Color(0xFF455470),
    surfaceContainer = Color.White,
    surfaceContainerLow = Color(0xFFEDF1F8),
    surfaceContainerHigh = Color(0xFFE7ECF6),
    outline = Color(0xFF657591),
    outlineVariant = Color(0xFFCBD5E6),
    tertiaryContainer = Color(0xFFFFEDD5),
    onTertiaryContainer = Color(0xFF583809),
)

private val Dark = darkColorScheme(
    primary = Color(0xFFB4CDFF),
    onPrimary = Color(0xFF142D54),
    primaryContainer = Color(0xFF233D65),
    onPrimaryContainer = Color(0xFFDAE7FF),
    secondary = Color(0xFF9AD9C3),
    secondaryContainer = Color(0xFF183F37),
    onSecondaryContainer = Color(0xFFB6EDDC),
    background = Color(0xFF101827),
    onBackground = Color(0xFFEDF1FA),
    surface = Color(0xFF101827),
    onSurface = Color(0xFFEDF1FA),
    surfaceVariant = Color(0xFF27354B),
    onSurfaceVariant = Color(0xFFBECAE0),
    surfaceContainer = Color(0xFF192438),
    surfaceContainerLow = Color(0xFF152034),
    surfaceContainerHigh = Color(0xFF22314A),
    outline = Color(0xFF94A3BE),
    outlineVariant = Color(0xFF374965),
    tertiaryContainer = Color(0xFF47351D),
    onTertiaryContainer = Color(0xFFFFDFAF),
)

private fun walletTypography(locale: WalletLocale): Typography {
    val locales = if (locale == WalletLocale.BG) LocaleList("bg-BG") else LocaleList("en")
    val base = Typography()
    return Typography(
        displayLarge = base.displayLarge.copy(localeList = locales),
        displayMedium = base.displayMedium.copy(localeList = locales),
        displaySmall = base.displaySmall.copy(localeList = locales),
        headlineLarge = base.headlineLarge.copy(localeList = locales),
        headlineMedium = base.headlineMedium.copy(localeList = locales),
        headlineSmall = base.headlineSmall.copy(localeList = locales),
        titleLarge = base.titleLarge.copy(localeList = locales),
        titleMedium = base.titleMedium.copy(localeList = locales),
        titleSmall = base.titleSmall.copy(localeList = locales),
        bodyLarge = base.bodyLarge.copy(localeList = locales),
        bodyMedium = base.bodyMedium.copy(localeList = locales),
        bodySmall = base.bodySmall.copy(localeList = locales),
        labelLarge = base.labelLarge.copy(localeList = locales),
        labelMedium = base.labelMedium.copy(localeList = locales),
        labelSmall = base.labelSmall.copy(localeList = locales),
    )
}

@Composable
internal fun WalletTheme(
    preference: ThemePreference = ThemePreference.SYSTEM,
    locale: WalletLocale = WalletLocale.BG,
    content: @Composable () -> Unit,
) {
    val dark = when (preference) {
        ThemePreference.SYSTEM -> isSystemInDarkTheme()
        ThemePreference.LIGHT -> false
        ThemePreference.DARK -> true
    }
    val typography = remember(locale) { walletTypography(locale) }
    MaterialTheme(
        colorScheme = if (dark) Dark else Light,
        typography = typography,
        content = content,
    )
}
