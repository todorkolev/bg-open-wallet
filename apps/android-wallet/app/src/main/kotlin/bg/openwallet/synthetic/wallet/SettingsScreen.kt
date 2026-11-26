package bg.openwallet.synthetic.wallet

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import bg.openwallet.androidwallet.WalletLocale

@Composable
internal fun SettingsScreen(
    modifier: Modifier,
    locale: WalletLocale,
    onLocaleChange: (WalletLocale) -> Unit,
    captureAllowed: Boolean,
) {
    ScreenContent(modifier) {
        ScreenHeading(R.string.tab_settings, R.string.settings_intro)
        Column(verticalArrangement = Arrangement.spacedBy(9.dp)) {
            SectionHeading(R.string.language_heading)
            GroupSurface(Modifier.testTag("locale_selector")) {
                Column(Modifier.selectableGroup()) {
                    LanguageOption(WalletLocale.BG, locale, onLocaleChange)
                    HorizontalDivider()
                    LanguageOption(WalletLocale.EN, locale, onLocaleChange)
                }
            }
        }
        Column(verticalArrangement = Arrangement.spacedBy(9.dp)) {
            SectionHeading(R.string.privacy_heading)
            GroupSurface {
                Column {
                    DetailRow(R.drawable.ic_shield, R.string.backup_title, R.string.backup_body)
                    HorizontalDivider()
                    DetailRow(
                        R.drawable.ic_lock,
                        R.string.capture_title,
                        if (captureAllowed) R.string.capture_qualification else R.string.capture_protected,
                    )
                    HorizontalDivider()
                    DetailRow(R.drawable.ic_device, R.string.diagnostics_title, R.string.diagnostics_body)
                }
            }
        }
        Column(verticalArrangement = Arrangement.spacedBy(5.dp)) {
            SectionHeading(R.string.profile_heading)
            Text(
                stringResource(R.string.profile_body, APP_PROFILE, BuildConfig.VERSION_NAME),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun LanguageOption(option: WalletLocale, selectedLocale: WalletLocale, onSelect: (WalletLocale) -> Unit) {
    val isBulgarian = option == WalletLocale.BG
    val selected = option == selectedLocale
    Row(
        Modifier.fillMaxWidth().heightIn(min = 54.dp)
            .testTag(if (isBulgarian) "locale_bg" else "locale_en")
            .selectable(selected = selected, onClick = { onSelect(option) }, role = Role.RadioButton)
            .padding(horizontal = 14.dp, vertical = 8.dp),
        horizontalArrangement = Arrangement.spacedBy(11.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        RadioButton(selected = selected, onClick = null)
        Text(
            stringResource(if (isBulgarian) R.string.language_bg else R.string.language_en),
            style = MaterialTheme.typography.bodyLarge,
        )
    }
}
