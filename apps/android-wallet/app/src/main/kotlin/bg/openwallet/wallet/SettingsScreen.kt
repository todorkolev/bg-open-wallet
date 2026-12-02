package bg.openwallet.wallet

import android.app.Activity
import android.app.KeyguardManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.annotation.StringRes
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import bg.openwallet.androidwallet.WalletLocale
import bg.openwallet.wallet.net.ConnectionMode
import bg.openwallet.wallet.net.LiveService
import bg.openwallet.wallet.net.LiveSettings
import java.util.Locale

@Composable
internal fun SettingsScreen(
    modifier: Modifier,
    locale: WalletLocale,
    onLocaleChange: (WalletLocale) -> Unit,
    theme: ThemePreference,
    onThemeChange: (ThemePreference) -> Unit,
    @StringRes captureStatus: Int,
    session: WalletSession,
) {
    ScreenContent(modifier.imePadding()) {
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
            SectionHeading(R.string.appearance_heading)
            GroupSurface(Modifier.testTag("theme_selector")) {
                Column(Modifier.selectableGroup()) {
                    ThemeOption(ThemePreference.SYSTEM, R.string.theme_system, "theme_system", theme, onThemeChange)
                    HorizontalDivider()
                    ThemeOption(ThemePreference.LIGHT, R.string.theme_light, "theme_light", theme, onThemeChange)
                    HorizontalDivider()
                    ThemeOption(ThemePreference.DARK, R.string.theme_dark, "theme_dark", theme, onThemeChange)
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
                        captureStatus,
                    )
                    HorizontalDivider()
                    DetailRow(R.drawable.ic_device, R.string.diagnostics_title, R.string.diagnostics_body)
                    HorizontalDivider()
                    DetailRow(
                        R.drawable.ic_key,
                        R.string.signing_key_boundary,
                        if (session.physicalKeyLane) R.string.signing_key_confirmation else R.string.signing_key_synthetic,
                    )
                }
            }
            if (session.physicalKeyLane) TechnicalDetails("privacy_technical_details") {
                InfoField(R.string.signing_key_boundary, stringResource(R.string.signing_key_physical))
            }
        }
        DeviceSecuritySettings()
        ConnectionSettings(session)
        Column(verticalArrangement = Arrangement.spacedBy(5.dp)) {
            SectionHeading(R.string.profile_heading)
            Text(
                stringResource(R.string.profile_body, BuildConfig.VERSION_NAME),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            BodyText(R.string.certification_status)
        }
    }
}

@Composable
private fun ThemeOption(
    option: ThemePreference,
    @StringRes label: Int,
    tag: String,
    selectedTheme: ThemePreference,
    onSelect: (ThemePreference) -> Unit,
) {
    val selected = option == selectedTheme
    Row(
        Modifier.fillMaxWidth().heightIn(min = 54.dp)
            .testTag(tag)
            .selectable(selected = selected, onClick = { onSelect(option) }, role = Role.RadioButton)
            .padding(horizontal = 14.dp, vertical = 8.dp),
        horizontalArrangement = Arrangement.spacedBy(11.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        RadioButton(selected = selected, onClick = null)
        Text(stringResource(label), style = MaterialTheme.typography.bodyLarge)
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

@Composable
private fun DeviceSecuritySettings() {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    var deviceSecure by remember(context) {
        mutableStateOf(context.getSystemService(KeyguardManager::class.java)?.isDeviceSecure == true)
    }
    DisposableEffect(lifecycleOwner, context) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                deviceSecure = context.getSystemService(KeyguardManager::class.java)?.isDeviceSecure == true
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }
    Column(verticalArrangement = Arrangement.spacedBy(9.dp)) {
        SectionHeading(R.string.device_security_heading)
        GroupSurface(Modifier.testTag("settings_device_security")) {
            Column {
                DetailRow(
                    if (deviceSecure) R.drawable.ic_check else R.drawable.ic_shield_alert,
                    if (deviceSecure) R.string.device_security_active else R.string.device_security_inactive,
                    R.string.device_security_body,
                )
                if (!deviceSecure) {
                    HorizontalDivider()
                    DetailRow(
                        R.drawable.ic_lock,
                        R.string.device_security_heading,
                        R.string.device_security_enable_hint,
                    )
                }
            }
        }
    }
}

@Composable
private fun ConnectionSettings(session: WalletSession) {
    val context = LocalContext.current
    val confirmTitle = stringResource(R.string.connection_service_heading)
    val mode = session.connectionMode
    val settings = session.liveSettings
    var draft by remember(mode, settings) { mutableStateOf<LiveSettings?>(null) }
    var verified by remember(mode, settings) { mutableStateOf(false) }
    var connectionLockRequired by remember(mode, settings) { mutableStateOf(false) }
    var connectionConfirmCancelled by remember(mode, settings) { mutableStateOf(false) }
    val confirmConnectionEdit = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { response ->
        if (response.resultCode == Activity.RESULT_OK) {
            connectionConfirmCancelled = false
            draft = settings
        } else {
            connectionConfirmCancelled = true
        }
    }
    Column(verticalArrangement = Arrangement.spacedBy(9.dp)) {
        SectionHeading(if (SYNTHETIC_UI) R.string.connection_mode else R.string.connection_service_heading)
        if (SYNTHETIC_UI) GroupSurface(Modifier.testTag("connection_mode")) {
            Column(Modifier.selectableGroup()) {
                ConnectionOption(R.string.connection_demo, R.string.connection_demo_detail, "connection_demo",
                    mode == ConnectionMode.DEMO, !session.busy) { session.selectConnection(ConnectionMode.DEMO) }
                HorizontalDivider()
                ConnectionOption(R.string.connection_live, R.string.connection_live_detail, "connection_live",
                    mode == ConnectionMode.LIVE, !session.busy) { session.selectConnection(ConnectionMode.LIVE) }
            }
        }
        if (mode == ConnectionMode.LIVE) {
            val currentDraft = draft
            if (connectionLockRequired) BodyText(R.string.connection_device_lock_required)
            if (connectionConfirmCancelled) BodyText(R.string.connection_device_confirm_cancelled)
            TechnicalDetails("connection_technical_details") {
                if (currentDraft != null) {
                    LiveEndpointEditor(currentDraft, session.busy, { draft = it }, { draft = null }) {
                        session.saveConnection(currentDraft) { draft = null }
                    }
                } else {
                    ActionButton(R.string.connection_edit, "connection_edit", !session.busy, secondary = true) {
                        connectionLockRequired = false
                        connectionConfirmCancelled = false
                        if (SYNTHETIC_UI) {
                            draft = settings
                        } else {
                            val prompt = settingsDevicePrompt(context.getSystemService(KeyguardManager::class.java), confirmTitle)
                            if (prompt != null) {
                                confirmConnectionEdit.launch(prompt)
                            } else {
                                connectionLockRequired = true
                            }
                        }
                    }
                }
            }
            if (currentDraft == null) {
                ActionButton(R.string.connection_verify, "connection_verify", !session.busy, secondary = true) {
                    verified = false
                    session.run(onDone = { verified = true }) { full.issuerCatalogue() }
                }
                if (verified) BodyText(R.string.connection_verified)
                var trustRefresh by remember { mutableStateOf<Boolean?>(null) }
                ActionButton(R.string.trust_list_refresh, "trust_list_refresh", !session.busy, secondary = true) {
                    trustRefresh = null
                    session.refreshTrustList { trustRefresh = it }
                }
                trustRefresh?.let { BodyText(if (it) R.string.trust_list_refreshed else R.string.trust_list_refresh_failed) }
            }
        }
    }
}

@Suppress("DEPRECATION")
private fun settingsDevicePrompt(keyguard: KeyguardManager?, title: String) =
    keyguard?.createConfirmDeviceCredentialIntent(title, null)

@Composable
private fun ConnectionOption(title: Int, detail: Int, tag: String, selected: Boolean, enabled: Boolean, onSelect: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().heightIn(min = 54.dp).testTag(tag)
            .selectable(selected = selected, enabled = enabled, role = Role.RadioButton, onClick = onSelect)
            .padding(horizontal = 14.dp, vertical = 10.dp),
        horizontalArrangement = Arrangement.spacedBy(11.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        RadioButton(selected = selected, onClick = null, enabled = enabled)
        Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
            Text(stringResource(title), style = MaterialTheme.typography.bodyLarge)
            BodyText(detail)
        }
    }
}

@Composable
private fun LiveEndpointEditor(
    draft: LiveSettings, busy: Boolean, onChange: (LiveSettings) -> Unit, onCancel: () -> Unit, onSave: () -> Unit,
) {
    Column(verticalArrangement = Arrangement.spacedBy(9.dp)) {
        BodyText(connectionHostInstructions)
        if (!SYNTHETIC_UI || BuildConfig.DEBUG) {
            for (service in LiveService.entries) {
                OutlinedTextField(
                    draft.bases.getValue(service), { address ->
                        if (address.length <= 256) onChange(draft.copy(bases = draft.bases + (service to address)))
                    },
                    Modifier.fillMaxWidth().testTag("connection_url_${service.name.lowercase(Locale.ROOT)}"),
                    label = { Text(stringResource(service.label())) }, singleLine = true, enabled = !busy,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, autoCorrectEnabled = false),
                )
            }
        }
        OutlinedTextField(draft.runId, { if (it.length <= 96) onChange(draft.copy(runId = it)) },
            Modifier.fillMaxWidth().testTag("connection_run"), label = { Text(stringResource(R.string.connection_run)) },
            singleLine = true, enabled = !busy,
        )
        OutlinedTextField(draft.releaseSpki, { if (it.length <= 512) onChange(draft.copy(releaseSpki = it)) },
            Modifier.fillMaxWidth().testTag("connection_release_key"),
            label = { Text(stringResource(R.string.connection_release_key)) }, singleLine = true, enabled = !busy,
        )
        if (SYNTHETIC_UI) {
            OutlinedTextField(draft.tlsRoot, { if (it.length <= 8192) onChange(draft.copy(tlsRoot = it)) },
                Modifier.fillMaxWidth().testTag("connection_tls_root"),
                label = { Text(stringResource(R.string.connection_tls_root)) }, minLines = 2, maxLines = 3, enabled = !busy,
            )
        }
        // Production reader trust anchors come only from the signed trust cache; free-text roots are synthetic-only.
        if (SYNTHETIC_UI) {
            OutlinedTextField(draft.readerRoots, { if (it.length <= 16384) onChange(draft.copy(readerRoots = it)) },
                Modifier.fillMaxWidth().testTag("connection_reader_roots"),
                label = { Text(stringResource(R.string.connection_reader_roots)) }, minLines = 2, maxLines = 4, enabled = !busy,
            )
        }
        ActionButton(R.string.connection_save, "connection_save", !busy, onClick = onSave)
        ActionButton(R.string.cancel, "connection_cancel", !busy, secondary = true, onClick = onCancel)
    }
}

private fun LiveService.label() = when (this) {
    LiveService.CATALOGUE -> R.string.connection_catalogue_url
    LiveService.MEMBERSHIP -> R.string.connection_membership_url
    LiveService.VERIFIER -> R.string.connection_verifier_url
    LiveService.PID -> R.string.connection_pid_url
    LiveService.WALLET_PROVIDER -> R.string.connection_wp_url
}
