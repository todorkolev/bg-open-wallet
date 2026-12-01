package bg.openwallet.synthetic.wallet

import androidx.annotation.DrawableRes
import androidx.annotation.StringRes
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.disabled
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import bg.openwallet.androidwallet.CatalogueAdmissionFailure
import bg.openwallet.androidwallet.MigrationFailure
import bg.openwallet.androidwallet.WalletUnitActivationState
import bg.openwallet.synthetic.wallet.net.ConnectionMode
import bg.openwallet.synthetic.wallet.net.LiveRefusal
import bg.openwallet.synthetic.wallet.gateway.*
import java.util.Locale

internal enum class FullDestination(
    val tag: String, @StringRes val title: Int, @StringRes val summary: Int, @DrawableRes val icon: Int,
) {
    ISSUERS("issuer_picker", R.string.full_issuers, R.string.full_issuers_summary, R.drawable.ic_documents),
    PEER("w2w_proximity", R.string.full_peer, R.string.full_peer_summary, R.drawable.ic_share),
    PREDICATE("zkp_age_predicate", R.string.full_predicate, R.string.full_predicate_summary, R.drawable.ic_shield),
    PAYMENT("payment_sca", R.string.full_payment, R.string.full_payment_summary, R.drawable.ic_lock),
    BROWSER("browser_requests", R.string.full_browser, R.string.full_browser_summary, R.drawable.ic_share),
    DEVICE("second_device", R.string.full_device, R.string.full_device_summary, R.drawable.ic_device),
    MIGRATION("ts10_migration", R.string.full_migration, R.string.full_migration_summary, R.drawable.ic_recovery),
}

@Composable
internal fun FullHub(
    modifier: Modifier,
    wallet: WalletSnapshot,
    isLiveMode: Boolean,
    onActivate: () -> Unit,
    onOpen: (FullDestination) -> Unit,
) {
    val operational = wallet.activation.state == WalletUnitActivationState.OPERATIONAL
    ScreenContent(modifier) {
        ScreenHeading(R.string.full_title, R.string.full_intro)
        if (!operational) {
            InfoGroup {
                BodyText(R.string.full_activation_required)
                ActionButton(R.string.activation_cta, "full_activate", onClick = onActivate)
            }
        }
        GroupSurface {
            Column {
                FullDestination.entries.forEachIndexed { index, destination ->
                    if (index != 0) HorizontalDivider(Modifier.padding(horizontal = 14.dp))
                    val demoOnly = isLiveMode && destination != FullDestination.ISSUERS
                    FullRow(
                        destination.title,
                        destination.summary,
                        destination.icon,
                        "open_${destination.tag}",
                        enabled = operational && !demoOnly,
                        badge = if (demoOnly) R.string.full_demo_only else null,
                    ) { onOpen(destination) }
                }
            }
        }
    }
}

@Composable
internal fun FullRow(
    @StringRes title: Int,
    @StringRes description: Int,
    @DrawableRes icon: Int,
    tag: String,
    enabled: Boolean = true,
    @StringRes badge: Int? = null,
    onClick: () -> Unit,
) {
    val tagged = Modifier.fillMaxWidth().testTag(tag)
    val interactive = if (enabled) tagged.clickable(role = Role.Button, onClick = onClick)
    else tagged.alpha(0.52f).semantics(mergeDescendants = true) {
        disabled()
        role = Role.Button
    }
    Row(
        interactive.padding(12.dp),
        horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically,
    ) {
        IconTile(icon)
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(stringResource(title), Modifier.weight(1f, fill = false), style = MaterialTheme.typography.titleSmall)
                if (badge != null) {
                    Surface(
                        shape = RoundedCornerShape(999.dp),
                        color = MaterialTheme.colorScheme.secondaryContainer,
                        contentColor = MaterialTheme.colorScheme.onSecondaryContainer,
                    ) {
                        Text(
                            stringResource(badge),
                            Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
                            style = MaterialTheme.typography.labelSmall,
                        )
                    }
                }
            }
            BodyText(description)
        }
        WalletIcon(if (enabled) R.drawable.ic_arrow_forward else R.drawable.ic_lock)
    }
}

@Composable
internal fun FullEntry(onClick: () -> Unit) {
    GroupSurface { FullRow(R.string.full_title, R.string.full_entry, R.drawable.ic_wallet, "open_full_hub", onClick = onClick) }
}

internal class FullActions(private val session: WalletSession) {
    val busy: Boolean get() = session.busy
    var problem by mutableStateOf<FullFlowProblem?>(null)
        private set

    fun clearIssue() { problem = null }

    fun <T> run(
        onDone: (T) -> Unit = {},
        onProblem: (FullFlowProblem) -> Unit = {},
        operation: suspend FullFlowGateway.() -> T,
    ): Boolean {
        if (busy) return false
        clearIssue()
        return session.run(onFailure = { failure ->
            problem = when (failure) {
                is FullRefusal -> FullFlowProblem.Operation(failure.issue)
                is CatalogueAdmissionFailure -> FullFlowProblem.Catalogue(failure.reason)
                is MigrationFailure -> FullFlowProblem.Migration(failure.reason)
                is LiveRefusal -> FullFlowProblem.Connection(failure.issue)
                else -> null
            }
            problem?.let(onProblem)
            problem != null
        }, onDone = onDone) { full.operation() }
    }
}

@Composable
internal fun FullProblem(actions: FullActions) {
    actions.problem?.let { Notice(it.title(), it.label(), "full_refusal") }
}

@Composable
internal fun EqualDecision(prefix: String, enabled: Boolean, canAllow: Boolean, onDeny: () -> Unit, onAllow: () -> Unit) {
    Surface(tonalElevation = 2.dp) {
        BoxWithConstraints(Modifier.fillMaxWidth().padding(horizontal = 20.dp, vertical = 8.dp)) {
            if (maxWidth < 230.dp || LocalDensity.current.fontScale > 1.6f) {
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    ActionButton(R.string.consent_deny, "${prefix}_deny", enabled, onClick = onDeny)
                    ActionButton(R.string.consent_allow, "${prefix}_allow", enabled && canAllow, onClick = onAllow)
                }
            } else Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                ActionButton(R.string.consent_deny, "${prefix}_deny", enabled, modifier = Modifier.weight(1f), onClick = onDeny)
                ActionButton(R.string.consent_allow, "${prefix}_allow", enabled && canAllow, modifier = Modifier.weight(1f), onClick = onAllow)
            }
        }
    }
}

@Composable
internal fun IssuerPicker(
    modifier: Modifier,
    wallet: WalletSnapshot,
    actions: FullActions,
    mode: ConnectionMode,
    state: IssuerPickerState,
    onDocuments: () -> Unit,
) {
    fun refreshCatalogue() {
        state.catalogue = emptyList()
        state.picked = null
        state.progress = null
        state.loadedMode = mode
        actions.run({ state.catalogue = it }) { issuerCatalogue() }
    }
    androidx.compose.runtime.LaunchedEffect(mode) {
        if (state.loadedMode != mode) refreshCatalogue()
    }
    ScreenContent(modifier) {
        ScreenHeading(R.string.full_issuers, R.string.full_issuers_intro)
        FullProblem(actions)
        val issuer = state.picked
        if (issuer == null && state.catalogue.isEmpty()) {
            if (!actions.busy) {
                if (actions.problem == null) BodyText(R.string.catalogue_no_issuers)
                ActionButton(R.string.catalogue_refresh, "catalogue_refresh", secondary = true, onClick = ::refreshCatalogue)
            }
        } else if (issuer == null) {
            GroupSurface {
                Column {
                    state.catalogue.forEachIndexed { index, candidate ->
                        if (index > 0) HorizontalDivider(Modifier.padding(horizontal = 14.dp))
                        FullRow(candidate.localizedLabel(), if (candidate.country != "BG") R.string.full_foreign_entry
                            else R.string.full_domestic_entry, R.drawable.ic_documents, "issuer_${candidate.uiId}") {
                            if (candidate.country != "BG") actions.run { startMembership(candidate, MembershipMode.IMMEDIATE) }
                            else {
                                actions.clearIssue()
                                state.picked = candidate
                                actions.run({ state.progress = it.singleOrNull() }) { pendingMembership(candidate) }
                            }
                        }
                    }
                }
            }
            ActionButton(R.string.catalogue_refresh, "catalogue_refresh", !actions.busy, secondary = true, onClick = ::refreshCatalogue)
        } else {
            InfoGroup {
                SectionHeading(issuer.localizedLabel())
                InfoField(R.string.full_issuer_status, stringResource(R.string.full_domestic_entry))
                val result = state.progress
                if (result?.pending == true) {
                    BodyText(R.string.full_membership_pending)
                    ActionButton(R.string.full_issuer_finish, "membership_finish", !actions.busy) {
                        actions.run(onDone = { state.progress = it }, onProblem = {
                            if (it == FullFlowProblem.Operation(FullIssue.REQUEST_EXPIRED)) state.progress = null
                        }) { finishMembership(result.reference) }
                    }
                } else if (result != null) {
                    Text(stringResource(R.string.full_membership_issued, result.count), Modifier.testTag("membership_issued"))
                    ActionButton(R.string.activation_go_documents, "membership_documents", onClick = onDocuments)
                } else {
                    val exists = wallet.credentials.any { it.id == issuer.id }
                    val choices = if (exists) listOf(MembershipMode.REISSUE) else
                        listOf(MembershipMode.IMMEDIATE, MembershipMode.DEFERRED, MembershipMode.BATCH)
                    choices.forEach { choice ->
                        ActionButton(
                            choice.label(),
                            "membership_${choice.name.lowercase(Locale.ROOT)}",
                            !actions.busy,
                            secondary = choice == MembershipMode.DEFERRED || choice == MembershipMode.BATCH,
                        ) {
                            actions.run({ state.progress = it }) { startMembership(issuer, choice) }
                        }
                    }
                }
            }
            ActionButton(R.string.full_issuer_choose, "issuer_choose_another", secondary = true) {
                actions.clearIssue()
                state.picked = null
                state.progress = null
            }
            TechnicalDetails("issuer_technical_details") {
                InfoField(R.string.full_issuer_provenance, issuer.authority)
            }
        }
    }
}

@StringRes
private fun MembershipMode.label() = when (this) {
    MembershipMode.IMMEDIATE -> R.string.full_issuer_immediate
    MembershipMode.DEFERRED -> R.string.full_issuer_deferred
    MembershipMode.BATCH -> R.string.full_issuer_batch
    MembershipMode.REISSUE -> R.string.full_issuer_reissue
}
