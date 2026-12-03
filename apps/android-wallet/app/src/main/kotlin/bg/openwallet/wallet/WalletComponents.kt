package bg.openwallet.wallet

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.PersistableBundle
import androidx.annotation.DrawableRes
import androidx.annotation.StringRes
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.semantics.testTagsAsResourceId
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import bg.openwallet.androidwallet.BulgarianTransliteration
import bg.openwallet.androidwallet.WalletUnitActivationState
import bg.openwallet.wallet.gateway.CredentialKind

@Composable
internal fun ScreenContent(
    modifier: Modifier,
    verticalSpacing: Dp = 22.dp,
    content: @Composable ColumnScope.() -> Unit,
) {
    Column(
        modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(
            start = 20.dp, end = 20.dp, top = 22.dp, bottom = 24.dp,
        ),
        verticalArrangement = Arrangement.spacedBy(verticalSpacing),
        content = content,
    )
}

@Composable
internal fun ScreenHeading(@StringRes title: Int, @StringRes subtitle: Int) {
    Column(verticalArrangement = Arrangement.spacedBy(5.dp)) {
        Text(
            stringResource(title),
            Modifier.semantics { heading() },
            style = MaterialTheme.typography.headlineMedium,
            fontWeight = FontWeight.Bold,
        )
        BodyText(subtitle)
    }
}

@Composable
internal fun SectionHeading(@StringRes title: Int, modifier: Modifier = Modifier) {
    Text(
        stringResource(title),
        modifier.semantics { heading() },
        style = MaterialTheme.typography.titleMedium,
        fontWeight = FontWeight.Bold,
    )
}

@Composable
internal fun BodyText(@StringRes text: Int) {
    Text(
        stringResource(text),
        style = MaterialTheme.typography.bodyMedium,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
    )
}

@Composable
internal fun DetailRow(@DrawableRes icon: Int, @StringRes title: Int, @StringRes detail: Int) {
    Row(
        Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 13.dp),
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        IconTile(icon)
        Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
            Text(stringResource(title), style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
            BodyText(detail)
        }
    }
}

@Composable
internal fun IconTile(@DrawableRes icon: Int, modifier: Modifier = Modifier) {
    Surface(
        modifier = modifier,
        color = MaterialTheme.colorScheme.primaryContainer,
        contentColor = MaterialTheme.colorScheme.onPrimaryContainer,
        shape = RoundedCornerShape(12.dp),
    ) {
        Box(Modifier.size(40.dp), contentAlignment = Alignment.Center) {
            WalletIcon(icon, modifier = Modifier.size(21.dp))
        }
    }
}

@Composable
internal fun StatusLabel(state: WalletUnitActivationState, tag: String, onDarkPanel: Boolean = false) {
    val scheme = MaterialTheme.colorScheme
    Surface(
        modifier = Modifier.testTag(tag).semantics(mergeDescendants = true) { liveRegion = LiveRegionMode.Polite },
        shape = RoundedCornerShape(10.dp),
        color = if (onDarkPanel) WalletIce else scheme.secondaryContainer,
        contentColor = if (onDarkPanel) WalletNavy else scheme.onSecondaryContainer,
    ) {
        Row(
            Modifier.padding(horizontal = 9.dp, vertical = 6.dp),
            horizontalArrangement = Arrangement.spacedBy(5.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            WalletIcon(
                when (state) {
                    WalletUnitActivationState.INSTALLED -> R.drawable.ic_lock
                    WalletUnitActivationState.OPERATIONAL -> R.drawable.ic_check
                    else -> R.drawable.ic_info
                },
                modifier = Modifier.size(15.dp),
            )
            Text(stringResource(state.label()), style = MaterialTheme.typography.labelMedium)
        }
    }
}

@Composable
internal fun ActionButton(
    @StringRes text: Int,
    tag: String? = null,
    enabled: Boolean = true,
    secondary: Boolean = false,
    destructive: Boolean = false,
    modifier: Modifier = Modifier,
    onClick: () -> Unit,
) {
    val action = modifier.fillMaxWidth().then(if (tag == null) Modifier else Modifier.testTag(tag))
        .then(Modifier.minimumTouch())
    val scheme = MaterialTheme.colorScheme
    if (secondary) {
        if (destructive) {
            androidx.compose.material3.OutlinedButton(
                onClick = onClick,
                modifier = action,
                enabled = enabled,
                colors = ButtonDefaults.outlinedButtonColors(contentColor = scheme.error),
                border = BorderStroke(
                    1.dp,
                    if (enabled) scheme.error else scheme.onSurface.copy(alpha = 0.12f),
                ),
            ) { Text(stringResource(text)) }
        } else {
            androidx.compose.material3.OutlinedButton(onClick, action, enabled) { Text(stringResource(text)) }
        }
    } else {
        if (destructive) {
            androidx.compose.material3.Button(
                onClick = onClick,
                modifier = action,
                enabled = enabled,
                colors = ButtonDefaults.buttonColors(
                    containerColor = scheme.error,
                    contentColor = scheme.onError,
                ),
            ) { Text(stringResource(text)) }
        } else {
            androidx.compose.material3.Button(onClick, action, enabled) { Text(stringResource(text)) }
        }
    }
}

internal fun passphraseCodePoints(value: String): Int {
    val normalized = java.text.Normalizer.normalize(value, java.text.Normalizer.Form.NFC)
    return normalized.codePointCount(0, normalized.length)
}

internal fun isValidPassphrase(value: String): Boolean {
    val normalized = java.text.Normalizer.normalize(value, java.text.Normalizer.Form.NFC)
    return normalized.codePointCount(0, normalized.length) in 14..128 &&
        normalized.none { it in '\u0000'..'\u001f' || it in '\u007f'..'\u009f' }
}

@Composable
internal fun PassphraseField(
    value: String,
    onValueChange: (String) -> Unit,
    tag: String,
    @StringRes label: Int,
    enabled: Boolean = true,
    isError: Boolean = false,
    @StringRes supportingError: Int? = null,
    showCounter: Boolean = true,
    imeAction: ImeAction = ImeAction.Done,
    keyboardActions: KeyboardActions = KeyboardActions.Default,
) {
    var visible by remember { mutableStateOf(false) }
    val codePoints = passphraseCodePoints(value)
    val valid = isValidPassphrase(value)
    val tooLong = codePoints > 128
    val scheme = MaterialTheme.colorScheme
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        modifier = Modifier.fillMaxWidth().testTag(tag),
        label = { Text(stringResource(label)) },
        supportingText = {
            if (supportingError != null) {
                Text(stringResource(supportingError))
            } else if (showCounter) {
                Row(
                    Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        stringResource(
                            if (valid) R.string.passphrase_valid else R.string.history_export_password_help,
                        ),
                        color = if (valid) scheme.primary else if (tooLong) scheme.error else scheme.onSurfaceVariant,
                    )
                    Text(
                        if (valid) "✓ $codePoints / 14+" else "$codePoints / 14+",
                        color = if (valid) scheme.primary else if (tooLong) scheme.error else scheme.onSurfaceVariant,
                        fontWeight = if (valid) FontWeight.SemiBold else FontWeight.Normal,
                    )
                }
            }
        },
        trailingIcon = {
            TextButton(
                onClick = { visible = !visible },
                enabled = enabled,
                modifier = Modifier.testTag("${tag}_toggle"),
            ) {
                Text(stringResource(if (visible) R.string.passphrase_hide else R.string.passphrase_show))
            }
        },
        singleLine = true,
        enabled = enabled,
        isError = isError || (showCounter && tooLong),
        visualTransformation = if (visible) VisualTransformation.None else PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(
            keyboardType = KeyboardType.Password,
            autoCorrectEnabled = false,
            imeAction = imeAction,
        ),
        keyboardActions = keyboardActions,
    )
}

internal fun Modifier.minimumTouch(): Modifier = heightIn(min = 48.dp)

@Composable
internal fun RadioRow(
    title: String,
    subtitle: String = "",
    selected: Boolean,
    tag: String,
    enabled: Boolean = true,
    onClick: () -> Unit,
) {
    Row(
        Modifier.fillMaxWidth().testTag(tag).minimumTouch()
            .selectable(selected = selected, enabled = enabled, role = Role.RadioButton, onClick = onClick)
            .padding(horizontal = 14.dp, vertical = 10.dp),
        horizontalArrangement = Arrangement.spacedBy(12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        RadioButton(selected = selected, onClick = null, enabled = enabled)
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(title, style = MaterialTheme.typography.titleSmall)
            if (subtitle.isNotEmpty()) {
                Text(subtitle, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}

@Composable
internal fun InfoField(@StringRes label: Int, value: String, tag: String? = null) {
    Column(
        Modifier.fillMaxWidth().then(if (tag == null) Modifier else Modifier.testTag(tag))
            .semantics(mergeDescendants = true) {},
        verticalArrangement = Arrangement.spacedBy(2.dp),
    ) {
        Text(stringResource(label), style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(value, style = MaterialTheme.typography.bodyMedium)
    }
}

@Composable
internal fun InfoGroup(modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    GroupSurface(modifier) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp), content = content)
    }
}

@Composable
internal fun TechnicalDetails(tag: String, content: @Composable ColumnScope.() -> Unit) {
    var expanded by rememberSaveable { mutableStateOf(false) }
    val state = stringResource(if (expanded) R.string.details_expanded else R.string.details_collapsed)
    GroupSurface {
        Column {
            Row(
                Modifier.fillMaxWidth().testTag(tag).minimumTouch()
                    .clickable(role = Role.Button) { expanded = !expanded }
                    .semantics { stateDescription = state }
                    .padding(horizontal = 16.dp, vertical = 8.dp),
                horizontalArrangement = Arrangement.spacedBy(12.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(stringResource(R.string.technical_details), Modifier.weight(1f), style = MaterialTheme.typography.titleSmall)
                WalletIcon(R.drawable.ic_arrow_forward, modifier = Modifier.size(18.dp).rotate(if (expanded) -90f else 90f))
            }
            if (expanded) {
                HorizontalDivider(Modifier.padding(horizontal = 16.dp))
                Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp), content = content)
            }
        }
    }
}

@Composable
internal fun Notice(@StringRes title: Int, @StringRes body: Int, tag: String) {
    InfoGroup(Modifier.testTag(tag).semantics { liveRegion = LiveRegionMode.Polite }) {
        SectionHeading(title)
        BodyText(body)
    }
}

internal fun copySensitiveText(context: Context, label: String, value: String) {
    val clipboard = context.getSystemService(ClipboardManager::class.java) ?: return
    val clip = ClipData.newPlainText(label, value).apply {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            description.extras = PersistableBundle().apply {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            }
        }
    }
    clipboard.setPrimaryClip(clip)
}

@OptIn(androidx.compose.ui.ExperimentalComposeUiApi::class)
@Composable
internal fun Confirmation(
    @StringRes title: Int,
    @StringRes body: Int,
    @StringRes action: Int,
    tag: String,
    destructive: Boolean = false,
    confirmEnabled: Boolean = true,
    onDismiss: () -> Unit,
    onConfirm: (String) -> Unit,
) {
    val warning = stringResource(body)
    val confirmColors = if (destructive) ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error)
        else ButtonDefaults.textButtonColors()
    androidx.compose.material3.AlertDialog(
        onDismissRequest = onDismiss,
        modifier = Modifier.semantics { testTagsAsResourceId = true },
        title = { Text(stringResource(title)) },
        text = { Text(warning) },
        confirmButton = {
            androidx.compose.material3.TextButton(
                onClick = { onDismiss(); onConfirm(warning) },
                modifier = Modifier.testTag(tag),
                enabled = confirmEnabled,
                colors = confirmColors,
            ) { Text(stringResource(action)) }
        },
        dismissButton = {
            androidx.compose.material3.TextButton(onClick = onDismiss) { Text(stringResource(R.string.cancel)) }
        },
    )
}

@Composable
internal fun claimName(id: String, kind: CredentialKind? = null): String = when (id) {
    "family_name" -> stringResource(R.string.claim_family)
    "given_name" -> stringResource(R.string.claim_given)
    "personal_administrative_number" -> stringResource(R.string.claim_number)
    "birth_date" -> stringResource(R.string.claim_birth_date)
    "birth_place" -> stringResource(R.string.claim_birth_place)
    "nationality" -> stringResource(R.string.claim_nationality)
    "sex" -> stringResource(R.string.claim_sex)
    "resident_address" -> stringResource(R.string.claim_resident_address)
    "document_number" -> stringResource(when (kind) {
        CredentialKind.MDL -> R.string.claim_licence_number
        CredentialKind.EHIC -> R.string.claim_card_number
        else -> R.string.claim_document_number
    })
    "driving_privileges" -> stringResource(R.string.claim_driving_privileges)
    "issuance_date" -> stringResource(R.string.claim_issuance_date)
    "issue_date" -> stringResource(R.string.claim_issue_date)
    "expiry_date" -> stringResource(R.string.claim_expiry_date)
    "issuing_authority" -> stringResource(R.string.claim_issuing_authority)
    "issuing_country" -> stringResource(if (kind == CredentialKind.EHIC) R.string.claim_country else R.string.claim_issuing_country)
    "un_distinguishing_sign" -> stringResource(R.string.claim_un_distinguishing_sign)
    "starting_date" -> stringResource(R.string.claim_starting_date)
    "ending_date" -> stringResource(R.string.claim_ending_date)
    "authentic_source" -> stringResource(R.string.claim_authentic_source)
    "membership_active", "member" -> stringResource(R.string.full_membership_active)
    "age_over_18", "age_at_least_18_v1" -> stringResource(R.string.claim_age)
    "sca_authentication" -> stringResource(R.string.claim_sca_authentication)
    else -> stringResource(R.string.claim_other)
}

@Composable
internal fun claimValue(value: bg.openwallet.androidwallet.DisclosureValue): String = claimValue("", value)

@Composable
internal fun claimValue(id: String, value: bg.openwallet.androidwallet.DisclosureValue): String = when (value) {
    is bg.openwallet.androidwallet.TextDisclosureValue -> {
        val mappedLabel = claimValueLabel(id, value.value) ?: when {
            id == "authentic_source" && value.value == "BG-NHIF-1000" -> R.string.ehic_institution_display
            id == "sex" && value.value == "M" -> R.string.claim_sex_male
            id == "sex" && value.value == "F" -> R.string.claim_sex_female
            else -> null
        }
        when {
            mappedLabel != null -> stringResource(mappedLabel)
            id == "driving_privileges" ->
                value.value.split(',').map(String::trim).filter(String::isNotEmpty).joinToString(", ")
            LocalConfiguration.current.locales[0].language.equals("bg", ignoreCase = true) -> value.value
            else -> BulgarianTransliteration.projectForEnglish(id, value.value)
        }
    }
    is bg.openwallet.androidwallet.BooleanDisclosureValue ->
        stringResource(if (value.value) R.string.boolean_true else R.string.boolean_false)
}

internal fun rawClaimValue(value: bg.openwallet.androidwallet.DisclosureValue): String = when (value) {
    is bg.openwallet.androidwallet.TextDisclosureValue -> value.value
    is bg.openwallet.androidwallet.BooleanDisclosureValue -> value.value.toString()
}

private const val MIN_DISPLAY_EPOCH_SECONDS = -62_135_596_800L // 0001-01-01T00:00:00Z
private const val MAX_DISPLAY_EPOCH_SECONDS = 253_402_300_799L // 9999-12-31T23:59:59Z

internal fun formatEpochSeconds(
    seconds: Long,
    dateOnly: Boolean = false,
    locale: java.util.Locale = java.util.Locale.getDefault(),
    zoneId: java.time.ZoneId = java.time.ZoneId.systemDefault(),
): String {
    if (seconds !in MIN_DISPLAY_EPOCH_SECONDS..MAX_DISPLAY_EPOCH_SECONDS) return "—"
    return try {
        val instant = java.time.Instant.ofEpochSecond(seconds).atZone(zoneId)
        val style = java.time.format.FormatStyle.MEDIUM
        val format = if (dateOnly) java.time.format.DateTimeFormatter.ofLocalizedDate(style)
        else java.time.format.DateTimeFormatter.ofLocalizedDateTime(style, java.time.format.FormatStyle.SHORT)
        format.withLocale(locale).format(instant)
    } catch (_: java.time.DateTimeException) {
        "—"
    }
}

@Composable
internal fun instantLabel(seconds: Long, dateOnly: Boolean = false): String {
    val language = androidx.compose.ui.platform.LocalConfiguration.current.locales[0]
    return formatEpochSeconds(seconds, dateOnly, language)
}
