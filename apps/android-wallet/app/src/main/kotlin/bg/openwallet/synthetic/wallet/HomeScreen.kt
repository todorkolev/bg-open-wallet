package bg.openwallet.synthetic.wallet

import androidx.annotation.DrawableRes
import androidx.annotation.StringRes
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.disabled
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import bg.openwallet.androidwallet.CriticalFlow
import bg.openwallet.androidwallet.WalletUnitActivationState
import bg.openwallet.synthetic.wallet.gateway.CredentialKind
import bg.openwallet.synthetic.wallet.gateway.WalletCredential
import bg.openwallet.synthetic.wallet.gateway.WalletSnapshot

@Composable
internal fun HomeScreen(
    modifier: Modifier,
    projection: ShellProjection,
    wallet: WalletSnapshot,
    onActivation: () -> Unit,
    onIssue: () -> Unit,
    onShare: () -> Unit,
    onSign: () -> Unit,
    onFull: () -> Unit,
    onAgeCheck: () -> Unit,
    onDocument: (String) -> Unit,
    onHistoryEntry: (String) -> Unit,
    onHistoryAll: () -> Unit,
    onFlow: (CriticalFlow) -> Unit,
) {
    val state = wallet.activation.state
    val active = state == WalletUnitActivationState.OPERATIONAL
    val documents = wallet.credentials.filter { it.kind != CredentialKind.AGE }
    val ageCredential = wallet.credentials.firstOrNull { it.kind == CredentialKind.AGE }
    val actions = if (active) mapOf(
        PreviewService.ISSUANCE to onIssue,
        PreviewService.DISCLOSURE to onShare,
        PreviewService.SIGNING to onSign,
    ) else emptyMap()
    ScreenContent(modifier) {
        ScreenHeading(R.string.home_title, R.string.home_intro)
        if (active) {
            StatusLabel(state, "wallet_status")
            Column(verticalArrangement = Arrangement.spacedBy(9.dp)) {
                SectionHeading(R.string.active_documents)
                if (documents.isEmpty()) {
                    ActionButton(R.string.add_first_document, onClick = onIssue)
                } else documents.forEach { item ->
                    CredentialCard(item, compact = true) { onDocument(item.id) }
                }
            }
            AgeVerificationPrivacyRow(ageCredential, onAgeCheck)
        } else WalletSetupCard(state, onActivation)
        Column(verticalArrangement = Arrangement.spacedBy(9.dp)) {
            SectionHeading(if (active) R.string.quick_actions else R.string.coming_later)
            BoxWithConstraints {
                if (maxWidth < 345.dp || LocalDensity.current.fontScale > 1.25f) {
                    GroupSurface {
                        Column {
                            PreviewService.entries.forEach { service ->
                                ServicePreview(service, actions[service], horizontal = true)
                            }
                        }
                    }
                } else {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        PreviewService.entries.forEach { service ->
                            GroupSurface(Modifier.weight(1f)) {
                                ServicePreview(service, actions[service])
                            }
                        }
                    }
                }
            }
        }
        FullEntry(onFull)
        if (active && wallet.history.isNotEmpty()) {
            val recent = wallet.history.asReversed().take(2)
            Column(verticalArrangement = Arrangement.spacedBy(9.dp)) {
                Row(
                    Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    SectionHeading(R.string.recent_activity)
                    TextButton(onClick = onHistoryAll, modifier = Modifier.testTag("home_view_all_history")) {
                        Text(stringResource(R.string.view_all))
                    }
                }
                GroupSurface {
                    Column {
                        recent.forEachIndexed { index, record ->
                            if (index > 0) HorizontalDivider(Modifier.padding(horizontal = 16.dp))
                            HistoryRowItem(record, tag = "home_history_entry") {
                                onHistoryEntry(record.envelope.transactionIdentifier)
                            }
                        }
                    }
                }
            }
        }
        FlowOverview(projection, active, onFlow)
    }
}

@Composable
private fun AgeVerificationPrivacyRow(ageCredential: WalletCredential?, onClick: () -> Unit) {
    val remaining = ageCredential?.remainingCount ?: ageCredential?.batchCount ?: 0
    val subtitle = when {
        ageCredential == null -> stringResource(R.string.home_age_check_pending)
        remaining > 0 -> stringResource(R.string.home_age_check_ready, remaining)
        else -> stringResource(R.string.home_age_check_depleted)
    }
    GroupSurface {
        Row(
            Modifier.fillMaxWidth().testTag("home_age_verification").minimumTouch()
                .clickable(role = Role.Button, onClick = onClick)
                .padding(12.dp),
            horizontalArrangement = Arrangement.spacedBy(12.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            IconTile(R.drawable.ic_shield)
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(
                    stringResource(R.string.home_age_check_title),
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                )
                Text(
                    subtitle,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            WalletIcon(R.drawable.ic_arrow_forward)
        }
    }
}

@Composable
private fun WalletSetupCard(state: WalletUnitActivationState, onActivation: (() -> Unit)?) {
    Surface(
        shape = RoundedCornerShape(24.dp),
        color = WalletNavy,
        contentColor = Color.White,
    ) {
        Column(
            Modifier.fillMaxWidth().padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            BoxWithConstraints {
                val showIllustration = maxWidth >= 295.dp && LocalDensity.current.fontScale <= 1.25f
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        StatusLabel(state, "wallet_status", onDarkPanel = true)
                        Text(
                            stringResource(R.string.wallet_setup),
                            Modifier.semantics { heading() },
                            style = MaterialTheme.typography.titleLarge,
                            fontWeight = FontWeight.Bold,
                        )
                        if (onActivation != null) {
                            Text(
                                stringResource(R.string.wallet_setup_body),
                                style = MaterialTheme.typography.bodyMedium,
                                color = WalletIce,
                            )
                        }
                    }
                    if (showIllustration) {
                        WalletIllustration(Modifier.padding(start = 8.dp).size(102.dp))
                    }
                }
            }
            if (onActivation != null) {
                Button(
                    onClick = onActivation,
                    modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag("activation_start"),
                    colors = ButtonDefaults.buttonColors(containerColor = WalletMint, contentColor = WalletNavy),
                ) {
                    Text(stringResource(R.string.activation_cta), Modifier.weight(1f), fontWeight = FontWeight.Bold)
                    WalletIcon(R.drawable.ic_arrow_forward, modifier = Modifier.size(19.dp))
                }
            }
        }
    }
}

@Composable
private fun WalletIllustration(modifier: Modifier) {
    Canvas(modifier) {
        val unit = size.width / 100f
        val corner = CornerRadius(7f * unit)
        rotate(-10f) {
            drawRoundRect(
                color = Color(0xFF294771),
                topLeft = Offset(16f * unit, 20f * unit),
                size = Size(68f * unit, 44f * unit),
                cornerRadius = corner,
            )
            drawRoundRect(
                color = Color(0xFF7CA3D9),
                topLeft = Offset(16f * unit, 20f * unit),
                size = Size(68f * unit, 44f * unit),
                cornerRadius = corner,
                style = Stroke(1.2f * unit),
            )
            drawLine(WalletMint, Offset(24f * unit, 31f * unit), Offset(47f * unit, 31f * unit), 1.6f * unit)
        }
        drawRoundRect(
            color = Color(0xFF1F365D),
            topLeft = Offset(10f * unit, 40f * unit),
            size = Size(77f * unit, 40f * unit),
            cornerRadius = corner,
        )
        drawRoundRect(
            color = Color(0xFFC0D5F7),
            topLeft = Offset(10f * unit, 40f * unit),
            size = Size(77f * unit, 40f * unit),
            cornerRadius = corner,
            style = Stroke(1.25f * unit),
        )
        drawRoundRect(
            color = WalletMint,
            topLeft = Offset(67f * unit, 53f * unit),
            size = Size(24f * unit, 13f * unit),
            cornerRadius = CornerRadius(6.5f * unit),
        )
        drawCircle(WalletNavy, 2.15f * unit, Offset(75f * unit, 59.5f * unit))
    }
}

private enum class PreviewService(@StringRes val label: Int, @DrawableRes val icon: Int, val tag: String) {
    ISSUANCE(R.string.quick_issuance, R.drawable.ic_documents, "quick_issue"),
    DISCLOSURE(R.string.quick_disclosure, R.drawable.ic_share, "quick_share"),
    SIGNING(R.string.quick_signing, R.drawable.ic_sign, "quick_sign"),
}

@Composable
private fun ServicePreview(service: PreviewService, onClick: (() -> Unit)?, horizontal: Boolean = false) {
    val content: @Composable () -> Unit = {
        IconTile(service.icon)
        Text(stringResource(service.label), style = MaterialTheme.typography.labelLarge, fontWeight = FontWeight.Bold)
    }
    val tagged = Modifier.fillMaxWidth().testTag(service.tag)
    val action = if (onClick != null) tagged.clickable(role = Role.Button, onClick = onClick)
        else tagged.alpha(0.52f).semantics(mergeDescendants = true) {
            disabled()
            role = Role.Button
        }
    val modifier = action.heightIn(min = 48.dp).padding(11.dp)
    if (horizontal) {
        Row(modifier, horizontalArrangement = Arrangement.spacedBy(10.dp), verticalAlignment = Alignment.CenterVertically) {
            content()
        }
    } else {
        Column(modifier, verticalArrangement = Arrangement.spacedBy(8.dp)) { content() }
    }
}

@Composable
private fun FlowOverview(projection: ShellProjection, active: Boolean, onFlow: (CriticalFlow) -> Unit) {
    var expanded by rememberSaveable(active) { mutableStateOf(!active) }
    val stateText = stringResource(if (expanded) R.string.details_expanded else R.string.details_collapsed)
    GroupSurface {
        Column {
            Row(
                Modifier.fillMaxWidth().testTag("flow_overview_toggle").minimumTouch()
                    .clickable(role = Role.Button) { expanded = !expanded }
                    .semantics { stateDescription = stateText }
                    .padding(horizontal = 16.dp, vertical = 10.dp),
                horizontalArrangement = Arrangement.spacedBy(12.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                SectionHeading(R.string.flow_overview, Modifier.weight(1f))
                WalletIcon(
                    R.drawable.ic_arrow_forward,
                    modifier = Modifier.size(18.dp).rotate(if (expanded) -90f else 90f),
                )
            }
            if (expanded) {
                HorizontalDivider(Modifier.padding(horizontal = 12.dp))
                CriticalFlow.entries.forEachIndexed { index, flow ->
                    if (index > 0) HorizontalDivider(Modifier.padding(horizontal = 12.dp))
                    val action = projection.action(flow)
                    val enabled = when (flow) {
                        CriticalFlow.PID_ISSUANCE_ACTIVATION, CriticalFlow.ONLINE_AUTHORIZATION, CriticalFlow.PROXIMITY_AUTHORIZATION,
                        CriticalFlow.SYNTHETIC_SIGNING_VALIDATION -> active
                        else -> true
                    }
                    val modifier = Modifier.fillMaxWidth().testTag(flow.testTag)
                    Row(
                        if (enabled) {
                            modifier.clickable(role = Role.Button, onClick = { onFlow(flow) })
                        } else {
                            modifier.semantics(mergeDescendants = true) {
                                role = Role.Button
                                disabled()
                            }
                        }.padding(horizontal = 12.dp, vertical = 10.dp).heightIn(min = 32.dp),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        WalletIcon(
                            if (!enabled) R.drawable.ic_lock else R.drawable.ic_key,
                            modifier = Modifier.size(17.dp),
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        Text(
                            action.text,
                            Modifier.weight(1f).clearAndSetSemantics { contentDescription = action.accessibleName },
                            style = MaterialTheme.typography.bodyMedium,
                        )
                        if (!enabled) {
                            Text(
                                stringResource(R.string.coming_later),
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        } else {
                            WalletIcon(R.drawable.ic_arrow_forward, modifier = Modifier.size(17.dp))
                        }
                    }
                }
            }
        }
    }
}
