package bg.openwallet.synthetic.wallet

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
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import bg.openwallet.androidwallet.WalletLocale
import bg.openwallet.androidwallet.WalletUnitActivationState
import bg.openwallet.synthetic.wallet.gateway.FullIssue
import bg.openwallet.synthetic.wallet.net.ConnectionMode
import bg.openwallet.synthetic.wallet.net.LiveService
import bg.openwallet.synthetic.wallet.net.LiveSettings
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
        if (SYNTHETIC_UI && session.connectionMode == ConnectionMode.DEMO &&
            session.wallet?.activation?.state == WalletUnitActivationState.OPERATIONAL
        ) {
            WalletPinSettings(session)
        }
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
private fun WalletPinSettings(session: WalletSession) {
    val hasPin = session.wallet?.hasPaymentPin == true
    var editing by remember { mutableStateOf(false) }
    var currentPin by remember { mutableStateOf("") }
    var newPin by remember { mutableStateOf("") }
    var confirmPin by remember { mutableStateOf("") }
    var mismatch by remember { mutableStateOf(false) }
    var currentPinError by remember { mutableStateOf<Int?>(null) }
    var newPinError by remember { mutableStateOf<Int?>(null) }
    var saved by remember { mutableStateOf(false) }

    DisposableEffect(Unit) {
        onDispose {
            currentPin = ""
            newPin = ""
            confirmPin = ""
            session.fullActions.clearIssue()
        }
    }

    Column(verticalArrangement = Arrangement.spacedBy(9.dp)) {
        SectionHeading(R.string.full_pin)
        InfoGroup(Modifier.testTag("settings_wallet_pin")) {
            BodyText(if (hasPin) R.string.pin_status_configured else R.string.pin_status_unset)
            FullProblem(session.fullActions)
            if (saved) BodyText(R.string.pin_saved)
            if (!editing) {
                ActionButton(
                    if (hasPin) R.string.pin_change else R.string.pin_setup_action,
                    "settings_pin_edit",
                    !session.busy,
                    secondary = true,
                ) {
                    session.fullActions.clearIssue()
                    saved = false
                    mismatch = false
                    currentPinError = null
                    newPinError = null
                    editing = true
                }
            } else {
                if (hasPin) {
                    PaymentPinField(
                        pin = currentPin,
                        onValue = { currentPin = it; currentPinError = null },
                        tag = "settings_pin_current",
                        label = R.string.pin_current_label,
                        supporting = currentPinError,
                        isError = currentPinError != null,
                        enabled = !session.busy,
                        imeAction = ImeAction.Next,
                    )
                }
                PaymentPinField(
                    pin = newPin,
                    onValue = { newPin = it; mismatch = false; newPinError = null },
                    tag = "settings_pin_new",
                    label = R.string.pin_new_label,
                    supporting = newPinError,
                    isError = newPinError != null,
                    enabled = !session.busy,
                    imeAction = ImeAction.Next,
                )
                PaymentPinField(
                    pin = confirmPin,
                    onValue = { confirmPin = it; mismatch = false },
                    tag = "settings_pin_confirm",
                    label = R.string.pin_confirm_label,
                    supporting = R.string.pin_mismatch.takeIf { mismatch },
                    isError = mismatch,
                    enabled = !session.busy,
                    imeAction = ImeAction.Done,
                )
                val ready = !session.busy && (!hasPin || currentPin.length == 6) && newPin.length == 6 && confirmPin.length == 6
                ActionButton(R.string.pin_save, "settings_pin_save", ready) {
                    if (newPin != confirmPin) {
                        mismatch = true
                        confirmPin = ""
                    } else {
                        val existing = if (hasPin) currentPin.toCharArray() else null
                        val updated = newPin.toCharArray()
                        currentPin = ""
                        mismatch = false
                        currentPinError = null
                        newPinError = null
                        session.fullActions.run(
                            onDone = {
                                newPin = ""
                                confirmPin = ""
                                editing = false
                                saved = true
                            },
                            onProblem = { problem ->
                                val reason = (problem as? FullFlowProblem.Operation)?.reason
                                when (reason) {
                                    FullIssue.MISSING_FACTOR -> {
                                        currentPinError = R.string.pin_current_incorrect
                                        session.fullActions.clearIssue()
                                    }
                                    FullIssue.PIN_LOCKED -> {
                                        currentPinError = R.string.full_pin_locked
                                        session.fullActions.clearIssue()
                                    }
                                    FullIssue.INVALID_PIN -> {
                                        newPinError = R.string.full_pin_invalid
                                        session.fullActions.clearIssue()
                                    }
                                    else -> Unit
                                }
                            },
                        ) {
                            try {
                                configurePaymentPin(existing, updated)
                            } finally {
                                existing?.fill('0')
                                updated.fill('0')
                            }
                        }
                    }
                }
                ActionButton(R.string.cancel, "settings_pin_cancel", !session.busy, secondary = true) {
                    currentPin = ""
                    newPin = ""
                    confirmPin = ""
                    mismatch = false
                    currentPinError = null
                    newPinError = null
                    session.fullActions.clearIssue()
                    editing = false
                }
            }
        }
    }
}

@Composable
private fun ConnectionSettings(session: WalletSession) {
    val mode = session.connectionMode
    val settings = session.liveSettings
    var draft by remember(mode, settings) { mutableStateOf<LiveSettings?>(null) }
    var verified by remember(mode, settings) { mutableStateOf(false) }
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
            TechnicalDetails("connection_technical_details") {
                if (currentDraft != null) {
                    LiveEndpointEditor(currentDraft, session.busy, { draft = it }, { draft = null }) {
                        session.saveConnection(currentDraft) { draft = null }
                    }
                } else {
                    ActionButton(R.string.connection_edit, "connection_edit", !session.busy, secondary = true) { draft = settings }
                }
            }
            if (currentDraft == null) {
                ActionButton(R.string.connection_verify, "connection_verify", !session.busy, secondary = true) {
                    verified = false
                    session.run(onDone = { verified = true }) { full.issuerCatalogue() }
                }
                if (verified) BodyText(R.string.connection_verified)
            }
        }
    }
}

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
