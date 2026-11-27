package bg.openwallet.synthetic.wallet

import androidx.annotation.DrawableRes
import androidx.annotation.StringRes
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.rotate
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
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import bg.openwallet.androidwallet.WalletUnitActivationState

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
    modifier: Modifier = Modifier,
    onClick: () -> Unit,
) {
    val action = modifier.fillMaxWidth().then(if (tag == null) Modifier else Modifier.testTag(tag))
        .then(Modifier.minimumTouch())
    if (secondary) {
        androidx.compose.material3.OutlinedButton(onClick, action, enabled) { Text(stringResource(text)) }
    } else {
        androidx.compose.material3.Button(onClick, action, enabled) { Text(stringResource(text)) }
    }
}

internal fun Modifier.minimumTouch(): Modifier = heightIn(min = 48.dp)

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

@OptIn(androidx.compose.ui.ExperimentalComposeUiApi::class)
@Composable
internal fun Confirmation(
    @StringRes title: Int,
    @StringRes body: Int,
    @StringRes action: Int,
    tag: String,
    onDismiss: () -> Unit,
    onConfirm: (String) -> Unit,
) {
    val warning = stringResource(body)
    androidx.compose.material3.AlertDialog(
        onDismissRequest = onDismiss,
        modifier = Modifier.semantics { testTagsAsResourceId = true },
        title = { Text(stringResource(title)) },
        text = { Text(warning) },
        confirmButton = {
            androidx.compose.material3.TextButton(
                onClick = { onDismiss(); onConfirm(warning) }, modifier = Modifier.testTag(tag),
            ) { Text(stringResource(action)) }
        },
        dismissButton = {
            androidx.compose.material3.TextButton(onClick = onDismiss) { Text(stringResource(R.string.cancel)) }
        },
    )
}

@Composable
internal fun claimName(id: String): String = when (id) {
    "family_name" -> stringResource(R.string.claim_family)
    "given_name" -> stringResource(R.string.claim_given)
    "personal_administrative_number" -> stringResource(R.string.claim_number)
    "membership_active", "member" -> stringResource(R.string.full_membership_active)
    "age_over_18", "age_at_least_18_v1" -> stringResource(R.string.claim_age)
    else -> stringResource(R.string.claim_other)
}

@Composable
internal fun claimValue(value: bg.openwallet.androidwallet.DisclosureValue): String = when (value) {
    is bg.openwallet.androidwallet.TextDisclosureValue -> value.value
    is bg.openwallet.androidwallet.BooleanDisclosureValue ->
        stringResource(if (value.value) R.string.boolean_true else R.string.boolean_false)
}

@Composable
internal fun instantLabel(seconds: Long, dateOnly: Boolean = false): String {
    val language = androidx.compose.ui.platform.LocalConfiguration.current.locales[0]
    val instant = java.time.Instant.ofEpochSecond(seconds).atZone(java.time.ZoneId.systemDefault())
    val style = java.time.format.FormatStyle.MEDIUM
    val format = if (dateOnly) java.time.format.DateTimeFormatter.ofLocalizedDate(style)
        else java.time.format.DateTimeFormatter.ofLocalizedDateTime(style, java.time.format.FormatStyle.SHORT)
    return format.withLocale(language).format(instant)
}
