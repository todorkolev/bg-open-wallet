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
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import bg.openwallet.androidwallet.CatalogueAdmissionFailure
import bg.openwallet.androidwallet.CatalogueAdmissionReason
import bg.openwallet.androidwallet.MigrationFailure
import bg.openwallet.androidwallet.MigrationReason
import bg.openwallet.androidwallet.WalletUnitActivationState
import bg.openwallet.synthetic.wallet.net.ConnectionMode
import bg.openwallet.synthetic.wallet.net.LiveIssue
import bg.openwallet.synthetic.wallet.net.LiveRefusal
import bg.openwallet.synthetic.wallet.demo.*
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
internal fun FullHub(modifier: Modifier, wallet: WalletSnapshot, onActivate: () -> Unit, onOpen: (FullDestination) -> Unit) {
    ScreenContent(modifier) {
        ScreenHeading(R.string.full_title, R.string.full_intro)
        if (wallet.activation.state != WalletUnitActivationState.OPERATIONAL) {
            InfoGroup {
                BodyText(R.string.full_activation_required)
                ActionButton(R.string.activation_cta, "full_activate", onClick = onActivate)
            }
        }
        GroupSurface {
            Column {
                FullDestination.entries.forEachIndexed { index, destination ->
                    if (index != 0) HorizontalDivider(Modifier.padding(horizontal = 14.dp))
                    FullRow(destination.title, destination.summary, destination.icon, "open_${destination.tag}") { onOpen(destination) }
                }
            }
        }
    }
}

@Composable
internal fun FullRow(@StringRes title: Int, @StringRes description: Int, @DrawableRes icon: Int, tag: String, onClick: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().testTag(tag).clickable(role = Role.Button, onClick = onClick).padding(12.dp),
        horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically,
    ) {
        IconTile(icon)
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(stringResource(title), style = MaterialTheme.typography.titleSmall)
            BodyText(description)
        }
        WalletIcon(R.drawable.ic_arrow_forward)
    }
}

@Composable
internal fun FullEntry(onClick: () -> Unit) {
    GroupSurface { FullRow(R.string.full_title, R.string.full_entry, R.drawable.ic_wallet, "open_full_hub", onClick) }
}

internal class FullActions(private val session: WalletSession) {
    val busy: Boolean get() = session.busy
    var issue by mutableStateOf<FullIssue?>(null)
        private set

    var catalogueIssue by mutableStateOf<CatalogueAdmissionReason?>(null)
        private set
    var migrationIssue by mutableStateOf<MigrationReason?>(null)
        private set
    var liveIssue by mutableStateOf<LiveIssue?>(null)
        private set

    fun clearIssue() {
        issue = null
        catalogueIssue = null
        migrationIssue = null
        liveIssue = null
    }

    fun <T> run(onDone: (T) -> Unit = {}, operation: suspend FullFlowGateway.() -> T) {
        if (busy) return
        clearIssue()
        session.run(onFailure = handleFailure@{
            when (it) {
                is FullRefusal -> issue = it.issue
                is CatalogueAdmissionFailure -> catalogueIssue = it.reason
                is MigrationFailure -> migrationIssue = it.reason
                is LiveRefusal -> liveIssue = it.issue
                else -> return@handleFailure false
            }
            true
        }, onDone = onDone) { full.operation() }
    }
}

@Composable
internal fun FullProblem(actions: FullActions) {
    val issue = actions.issue
    val catalogue = actions.catalogueIssue
    val migration = actions.migrationIssue
    val live = actions.liveIssue
    if (catalogue != null) {
        RefusalCode(catalogue.label(), catalogue.name)
        return
    }
    if (live != null) {
        RefusalCode(live.label(), live.name)
        return
    }
    if (migration != null) {
        val message = when (migration) {
            MigrationReason.OWNER_LOCK_MISMATCH -> R.string.migration_digest_mismatch
            MigrationReason.AUTHENTICATION_FAILED -> R.string.migration_password_incorrect
            MigrationReason.STORAGE_FAILURE -> R.string.vault_failed
            else -> R.string.full_migration_invalid
        }
        RefusalCode(message, migration.name)
        return
    }
    if (issue == null) return
    val message = when (issue) {
        FullIssue.ACTIVATION_REQUIRED -> R.string.full_activation_required
        FullIssue.CROSS_BORDER_ISSUANCE_BLOCKED -> R.string.full_foreign_blocked
        FullIssue.PEER_UNTRUSTED, FullIssue.PEER_REVOKED -> R.string.full_peer_refused
        FullIssue.PEER_QUOTA_EXCEEDED -> R.string.full_peer_quota
        FullIssue.AGE_REQUIRED -> R.string.full_age_required
        FullIssue.PREDICATE_UNAVAILABLE -> R.string.full_predicate_unavailable
        FullIssue.PREDICATE_PROOF_FAILED -> R.string.full_predicate_failed
        FullIssue.PREDICATE_REISSUE_REQUIRED -> R.string.full_predicate_reissue
        FullIssue.PREDICATE_REPLAY, FullIssue.PEER_REPLAY, FullIssue.DUPLICATE_JTI -> R.string.full_already_used
        FullIssue.INVALID_REQUEST_SIGNATURE -> R.string.full_bad_signature
        FullIssue.ALTERED_PAYMENT -> R.string.full_altered_payment
        FullIssue.MISSING_FACTOR, FullIssue.PIN_LOCKED -> R.string.full_factors_failed
        FullIssue.PSP_STATUS_UNAVAILABLE -> R.string.full_psp_unavailable
        FullIssue.MAX_UNITS_EXCEEDED -> R.string.full_units_limit
        FullIssue.KEY_CLONING_FORBIDDEN -> R.string.full_key_cloning
        FullIssue.RECOVERY_REQUIRED -> R.string.full_recovery_required
        FullIssue.MIGRATION_UNSUPPORTED, FullIssue.MIGRATION_UNREADABLE, FullIssue.MIGRATION_TOO_LARGE -> R.string.full_migration_invalid
        else -> R.string.full_request_refused
    }
    RefusalCode(message, issue.name)
}

@Composable
private fun RefusalCode(@StringRes message: Int, code: String) {
    Notice(R.string.refusal_title, message, "full_refusal")
    Text(code, Modifier.testTag("full_refusal_code"), style = MaterialTheme.typography.labelSmall)
}

@StringRes internal fun CatalogueAdmissionReason.label(): Int = when (this) {
    CatalogueAdmissionReason.INVALID_SIGNATURE, CatalogueAdmissionReason.DIGEST_MISMATCH -> R.string.catalogue_integrity_refused
    CatalogueAdmissionReason.EXPIRED, CatalogueAdmissionReason.NOT_YET_EFFECTIVE -> R.string.catalogue_time_refused
    CatalogueAdmissionReason.ROLLBACK, CatalogueAdmissionReason.CONFLICT -> R.string.catalogue_sequence_refused
    else -> R.string.catalogue_unavailable
}

@StringRes internal fun LiveIssue.label(): Int = when (this) {
    LiveIssue.INVALID_CONFIGURATION -> R.string.connection_invalid
    LiveIssue.UNREACHABLE -> R.string.connection_unreachable
    LiveIssue.TLS_REJECTED -> R.string.connection_tls_rejected
    LiveIssue.SERVICE_UNAVAILABLE -> R.string.connection_service_unavailable
    LiveIssue.TRUST_REQUIRED -> R.string.connection_trust_required
    LiveIssue.AUTHORIZATION_REQUIRED -> R.string.connection_authorization_required
    LiveIssue.FLOW_UNAVAILABLE -> R.string.connection_flow_unavailable
    LiveIssue.REQUEST_REFUSED, LiveIssue.MALFORMED_RESPONSE -> R.string.connection_service_refused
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
internal fun IssuerPicker(modifier: Modifier, wallet: WalletSnapshot, actions: FullActions, mode: ConnectionMode) {
    var catalogue by remember { mutableStateOf(emptyList<FullIssuer>()) }
    var picked by remember { mutableStateOf<FullIssuer?>(null) }
    var progress by remember { mutableStateOf<MembershipProgress?>(null) }
    fun refreshCatalogue() {
        catalogue = emptyList()
        picked = null
        progress = null
        actions.run({ catalogue = it }) { issuerCatalogue() }
    }
    androidx.compose.runtime.LaunchedEffect(mode) { refreshCatalogue() }
    ScreenContent(modifier) {
        ScreenHeading(R.string.full_issuers, R.string.full_issuers_intro)
        InfoGroup { InfoField(R.string.full_catalogue_source,
            stringResource(if (mode == ConnectionMode.DEMO) R.string.connection_demo else R.string.connection_live)) }
        FullProblem(actions)
        val issuer = picked
        if (issuer == null && catalogue.isEmpty()) {
            if (!actions.busy) {
                if (actions.catalogueIssue == null && actions.liveIssue == null) BodyText(R.string.catalogue_no_issuers)
                ActionButton(R.string.catalogue_refresh, "catalogue_refresh", secondary = true, onClick = ::refreshCatalogue)
            }
        } else if (issuer == null) {
            GroupSurface {
                Column {
                    catalogue.forEachIndexed { index, candidate ->
                        if (index > 0) HorizontalDivider(Modifier.padding(horizontal = 14.dp))
                        FullRow(candidate.label(), if (candidate == FullIssuer.CROSS_BORDER) R.string.full_foreign_entry
                            else R.string.full_domestic_entry, R.drawable.ic_documents, "issuer_${candidate.name.lowercase(Locale.ROOT)}") {
                            if (candidate == FullIssuer.CROSS_BORDER) actions.run { startMembership(candidate, MembershipMode.IMMEDIATE) }
                            else {
                                actions.clearIssue()
                                picked = candidate
                            }
                        }
                    }
                }
            }
        } else {
            InfoGroup {
                SectionHeading(issuer.displayLabel(mode))
                InfoField(R.string.full_issuer_provenance, issuer.authority)
                InfoField(R.string.full_issuer_status, stringResource(R.string.full_domestic_entry))
                val result = progress
                if (result?.pending == true) {
                    BodyText(R.string.full_membership_pending)
                    ActionButton(R.string.full_issuer_finish, "membership_finish", !actions.busy) {
                        actions.run({ progress = it }) { finishMembership(result.reference) }
                    }
                } else if (result != null) {
                    Text(stringResource(R.string.full_membership_issued, result.count), Modifier.testTag("membership_issued"))
                } else {
                    val exists = wallet.credentials.any { it.id == issuer.id }
                    val choices = if (exists) listOf(MembershipMode.REISSUE) else
                        listOf(MembershipMode.IMMEDIATE, MembershipMode.DEFERRED, MembershipMode.BATCH)
                    choices.forEach { mode ->
                        ActionButton(mode.label(), "membership_${mode.name.lowercase(Locale.ROOT)}", !actions.busy) {
                            actions.run({ progress = it }) { startMembership(issuer, mode) }
                        }
                    }
                }
            }
            ActionButton(R.string.full_issuer_choose, "issuer_choose_another", secondary = true) {
                actions.clearIssue()
                picked = null
                progress = null
            }
        }
    }
}

@StringRes
private fun FullIssuer.displayLabel(mode: ConnectionMode) =
    if (mode == ConnectionMode.LIVE) R.string.catalogue_live_issuer else label()

@StringRes
internal fun FullIssuer.label() = when (this) {
    FullIssuer.MEMBERSHIP_A -> R.string.full_issuer_a
    FullIssuer.MEMBERSHIP_B -> R.string.full_issuer_b
    FullIssuer.CROSS_BORDER -> R.string.full_issuer_foreign
}

@StringRes
private fun MembershipMode.label() = when (this) {
    MembershipMode.IMMEDIATE -> R.string.full_issuer_immediate
    MembershipMode.DEFERRED -> R.string.full_issuer_deferred
    MembershipMode.BATCH -> R.string.full_issuer_batch
    MembershipMode.REISSUE -> R.string.full_issuer_reissue
}
