package bg.openwallet.synthetic.wallet

import android.content.ContentResolver
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.annotation.DrawableRes
import androidx.annotation.StringRes
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import bg.openwallet.androidwallet.*
import bg.openwallet.synthetic.wallet.gateway.*
import java.time.Instant
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private enum class HistoryFilter(@StringRes val label: Int, val tag: String) {
    ALL(R.string.history_filter_all, "history_filter_all"),
    SHARES(R.string.history_filter_shares, "history_filter_shares"),
    SIGNS(R.string.history_filter_signs, "history_filter_signs"),
    DOCUMENTS(R.string.history_filter_documents, "history_filter_issuance"),
    OTHER(R.string.history_filter_other, "history_filter_other"),
    ;

    fun matches(type: TransactionType): Boolean = when (this) {
        ALL -> true
        SHARES -> type == TransactionType.Presentation
        SIGNS -> type == TransactionType.SigningSealing
        DOCUMENTS -> type == TransactionType.CredentialIssuance ||
            type == TransactionType.CredentialReissuance ||
            type == TransactionType.CredentialDeletion
        OTHER -> type != TransactionType.Presentation &&
            type != TransactionType.SigningSealing &&
            type != TransactionType.CredentialIssuance &&
            type != TransactionType.CredentialReissuance &&
            type != TransactionType.CredentialDeletion
    }
}

@Composable
internal fun HistoryScreen(
    modifier: Modifier,
    wallet: WalletSnapshot,
    onEntry: (String) -> Unit,
    onExport: () -> Unit,
    onQuarantine: () -> Unit,
) {
    var filter by rememberSaveable { mutableStateOf(HistoryFilter.ALL) }
    val activeFilter = if (wallet.history.size > 1) filter else HistoryFilter.ALL
    val entries = remember(wallet.history, activeFilter) {
        wallet.history.asReversed().filter { activeFilter.matches(it.envelope.transactionType) }
    }
    ScreenContent(modifier) {
        ScreenHeading(R.string.tab_history, R.string.history_intro)
        if (wallet.quarantine != null) {
            Notice(R.string.history_quarantine, R.string.history_quarantine_body, "history_quarantine_notice")
            ActionButton(R.string.history_quarantine_evidence, "history_recovery_evidence", onClick = onQuarantine)
        }
        if (wallet.history.isEmpty()) {
            InfoGroup {
                IconTile(R.drawable.ic_history)
                SectionHeading(R.string.history_empty)
                BodyText(R.string.history_empty_body)
            }
        } else {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                ActionButton(R.string.history_export, "history_export", secondary = true, onClick = onExport)
                if (wallet.history.size > 1) {
                    Row(
                        Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        HistoryFilter.entries.forEach { choice ->
                            FilterChip(
                                selected = filter == choice,
                                onClick = { filter = choice },
                                label = { Text(stringResource(choice.label)) },
                                modifier = Modifier.testTag(choice.tag),
                            )
                        }
                    }
                }
                if (entries.isEmpty()) {
                    InfoGroup {
                        BodyText(R.string.history_filter_empty)
                    }
                } else {
                    GroupSurface {
                        Column {
                            entries.forEachIndexed { index, record ->
                                if (index > 0) HorizontalDivider(Modifier.padding(horizontal = 16.dp))
                                HistoryRowItem(record, tag = "history_entry") {
                                    onEntry(record.envelope.transactionIdentifier)
                                }
                            }
                        }
                    }
                }
            }
        }
        Retention()
    }
}

@Composable
internal fun HistoryRowItem(record: LocalHistoryRecord, tag: String, onClick: () -> Unit) {
    val entry = record.envelope
    val subject = historyRecordSubject(record)
    Row(
        Modifier.fillMaxWidth().testTag(tag).minimumTouch()
            .clickable(role = Role.Button, onClick = onClick)
            .padding(horizontal = 14.dp, vertical = 11.dp),
        horizontalArrangement = Arrangement.spacedBy(12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        IconTile(entry.transactionType.icon())
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(
                stringResource(entry.transactionType.label()),
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
            )
            if (subject.isNotEmpty()) {
                Text(
                    subject,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurface,
                )
            }
            Text(
                "${historyDate(entry)} · ${stringResource(entry.transactionResult.label())}",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        WalletIcon(R.drawable.ic_arrow_forward)
    }
}

@Composable
private fun historyRecordSubject(record: LocalHistoryRecord): String = when (val payload = record.payload) {
    is PresentationPayload -> {
        val rp = disclosureRequesterLabel(payload.relyingParty.name)?.let { stringResource(it) } ?: payload.relyingParty.name
        val claims = payload.presentedClaimIdentifiers
        when {
            claims == listOf("sca_authentication") -> "$rp · ${claimName("sca_authentication")}"
            claims.isNotEmpty() -> "$rp · ${pluralStringResource(R.plurals.history_claims_count, claims.size, claims.size)}"
            else -> rp
        }
    }
    is SigningSealingPayload -> {
        payload.fileName?.let { name -> signingFileNameLabel(name)?.let { stringResource(it) } ?: name }
            ?: stringResource(payload.finalValidationOutcome.label())
    }
    is CredentialIssuancePayload -> payload.issuedCredentialTypes.map { credentialTypeName(it) }.distinct().joinToString()
    is CredentialDeletionPayload -> credentialTypeName(payload.credentialType)
    is DpaReportPayload -> rightsAuthorityLabel(payload.initiationTarget)?.let { stringResource(it) } ?: payload.initiationTarget
    is OtherTransactionPayload -> {
        val event = payload.projectFields["project_event"]
        if (event?.startsWith(TS10_MIGRATION_PROFILE) == true) stringResource(R.string.full_migration) else ""
    }
    else -> ""
}

@DrawableRes
private fun TransactionType.icon(): Int = when (this) {
    TransactionType.CredentialIssuance, TransactionType.CredentialReissuance, TransactionType.CredentialDeletion -> R.drawable.ic_documents
    TransactionType.Presentation -> R.drawable.ic_share
    TransactionType.SigningSealing -> R.drawable.ic_sign
    TransactionType.DPAReport -> R.drawable.ic_shield_alert
    else -> R.drawable.ic_recovery
}

@Composable
private fun Retention() {
    Column(Modifier.testTag("history_retention"), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        SectionHeading(R.string.history_retention)
        BodyText(R.string.history_retention_unknown)
    }
}

@Composable
internal fun HistoryDetailScreen(
    modifier: Modifier,
    record: LocalHistoryRecord,
    busy: Boolean,
    onDelete: (ConsequenceWarning) -> Unit,
) {
    var confirm by rememberSaveable { mutableStateOf(false) }
    val entry = record.envelope
    ScreenContent(modifier) {
        ScreenHeading(entry.transactionType.label(), R.string.history_detail)
        InfoGroup {
            InfoField(R.string.history_date, historyDate(entry))
            InfoField(R.string.history_result, stringResource(entry.transactionResult.label()))
            when (val payload = record.payload) {
                is PresentationPayload -> {
                    InfoField(R.string.consent_rp, disclosureRequesterLabel(payload.relyingParty.name)?.let { stringResource(it) } ?: payload.relyingParty.name)
                    if (payload.presentedClaimIdentifiers.isNotEmpty()) {
                        InfoField(R.string.claims_heading, payload.presentedClaimIdentifiers.map { claimName(it) }.joinToString())
                    }
                }
                is SigningSealingPayload -> {
                    payload.fileName?.let { name ->
                        InfoField(R.string.history_document, signingFileNameLabel(name)?.let { stringResource(it) } ?: name)
                    }
                    InfoField(R.string.history_signature_validation, stringResource(payload.finalValidationOutcome.label()))
                }
                is CredentialIssuancePayload -> InfoField(R.string.credential_type, payload.issuedCredentialTypes.map { credentialTypeName(it) }.distinct().joinToString())
                is bg.openwallet.androidwallet.OtherTransactionPayload -> {
                    val event = payload.projectFields["project_event"]
                    if (event?.startsWith(bg.openwallet.androidwallet.TS10_MIGRATION_PROFILE) == true) {
                        BodyText(R.string.full_migration)
                    }
                }
                is CredentialDeletionPayload -> InfoField(R.string.credential_type, credentialTypeName(payload.credentialType))
                is DpaReportPayload -> {
                    val authority = rightsAuthorityLabel(payload.initiationTarget)?.let { stringResource(it) }
                        ?: payload.initiationTarget
                    InfoField(R.string.rights_authority, authority)
                }
                else -> Unit
            }
            record.payload.nonCompletionReason?.let { reason ->
                nonCompletionReasonLabel(reason)?.let { label ->
                    InfoField(R.string.history_reason, stringResource(label), "history_non_completion_reason")
                }
            }
        }
        TechnicalDetails("history_technical_details") {
            InfoField(R.string.history_identifier, entry.transactionIdentifier)
            (record.payload as? SigningSealingPayload)?.let { InfoField(R.string.signing_digest, it.dtbsrDigest) }
        }
        Retention()
        ActionButton(R.string.history_delete, "history_delete", enabled = !busy, secondary = true, destructive = true) { confirm = true }
    }
    if (confirm) Confirmation(R.string.history_delete_title, R.string.history_delete_warning, R.string.history_delete,
        "history_delete_confirm", destructive = true, confirmEnabled = !busy, onDismiss = { confirm = false }) { warning -> onDelete(ConsequenceWarning(true, warning)) }
}

@Composable
internal fun HistoryExportScreen(
    modifier: Modifier,
    history: List<LocalHistoryRecord>,
    session: WalletSession,
    onDone: () -> Unit,
) {
    val state = session.historyExport
    var password by remember { mutableStateOf("") }
    var confirmPassword by remember { mutableStateOf("") }
    var passwordMismatch by remember { mutableStateOf(false) }
    val currentResult = state.result
    val save = fileSaver(currentResult?.ciphertext) { ok ->
        if (state.result === currentResult) state.saveStatus = ok
    }
    androidx.compose.runtime.DisposableEffect(Unit) {
        onDispose {
            password = ""
            confirmPassword = ""
        }
    }
    ScreenContent(modifier.imePadding()) {
        when (val export = state.result) {
            null -> {
                ScreenHeading(R.string.history_export, R.string.history_export_intro)
                val allIds = remember(history) { history.map { it.envelope.transactionIdentifier }.toSet() }
                val allSelected = allIds.isNotEmpty() && state.scope.containsAll(allIds)
                Column(Modifier.testTag("history_export_scope"), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(
                        Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        SectionHeading(R.string.history_export_scope)
                        if (history.size > 1) {
                            TextButton(
                                onClick = {
                                    state.scope = if (allSelected) emptySet() else allIds
                                    state.auth = null
                                    password = ""
                                    confirmPassword = ""
                                    passwordMismatch = false
                                },
                                enabled = !session.busy,
                                modifier = Modifier.testTag("history_export_select_all"),
                            ) {
                                Text(stringResource(if (allSelected) R.string.consent_clear_all else R.string.consent_select_all))
                            }
                        }
                    }
                    GroupSurface {
                        Column {
                            history.asReversed().forEachIndexed { index, record ->
                                if (index > 0) HorizontalDivider(Modifier.padding(horizontal = 14.dp))
                                val entry = record.envelope
                                val id = entry.transactionIdentifier
                                val subject = historyRecordSubject(record)
                                val subtitle = if (subject.isNotEmpty()) "$subject · ${historyDate(entry)}" else historyDate(entry)
                                CheckRow(stringResource(entry.transactionType.label()), subtitle, id in state.scope,
                                    "history_export_record", !session.busy) { selected ->
                                    state.scope = if (selected) state.scope + id else state.scope - id
                                    state.auth = null
                                    password = ""
                                    confirmPassword = ""
                                    passwordMismatch = false
                                }
                            }
                        }
                    }
                }
                if (state.auth == null) {
                    BodyText(R.string.history_export_auth_notice)
                    ActionButton(R.string.history_export_reauth, "history_export_reauth", state.scope.isNotEmpty() && !session.busy) {
                        val selectedScope = state.scope
                        session.run(onDone = { state.auth = it }) { reauthenticateExport(selectedScope) }
                    }
                } else {
                    PassphraseField(
                        value = password,
                        onValueChange = { password = it; passwordMismatch = false },
                        tag = "history_export_password",
                        label = R.string.history_export_password,
                        enabled = !session.busy,
                        imeAction = ImeAction.Next,
                    )
                    PassphraseField(
                        value = confirmPassword,
                        onValueChange = { confirmPassword = it; passwordMismatch = false },
                        tag = "history_export_password_confirm",
                        label = R.string.passphrase_confirm_label,
                        enabled = !session.busy,
                        isError = passwordMismatch,
                        supportingError = R.string.passphrase_mismatch.takeIf { passwordMismatch },
                        showCounter = false,
                        imeAction = ImeAction.Done,
                    )
                    val valid = isValidPassphrase(password) && confirmPassword.isNotEmpty()
                    ActionButton(R.string.history_export_make, "history_export_make", valid && !session.busy) {
                        if (session.busy) return@ActionButton
                        if (password != confirmPassword) {
                            passwordMismatch = true
                            confirmPassword = ""
                        } else {
                            val secret = password.toByteArray()
                            val grant = requireNotNull(state.auth)
                            password = ""
                            confirmPassword = ""
                            passwordMismatch = false
                            state.auth = null
                            val launched = session.run(onDone = { state.updateResult(it) }) {
                                try {
                                    exportHistory(grant, secret)
                                } finally {
                                    secret.fill(0)
                                }
                            }
                            if (!launched) secret.fill(0)
                        }
                    }
                }
            }
            else -> {
                InfoGroup(Modifier.testTag("history_export_result").semantics { liveRegion = LiveRegionMode.Polite }) {
                    SectionHeading(R.string.history_export_verified)
                    Text(stringResource(R.string.history_export_verified_body, export.metadata.selectedRecordIds.size))
                }
                ActionButton(R.string.history_export_save, "history_export_save", secondary = state.saveStatus == true) {
                    save("wallet-history.jwe")
                }
                SaveStatus(state.saveStatus)
                ActionButton(R.string.done, "history_export_done", secondary = state.saveStatus != true, onClick = onDone)
                TechnicalDetails("history_export_technical_details") {
                    InfoField(R.string.history_export_encryption, "${SyntheticHistoryExport.ALG} / ${SyntheticHistoryExport.ENC}")
                }
            }
        }
    }
}

@Composable
internal fun HistoryQuarantineScreen(modifier: Modifier, wallet: WalletSnapshot) {
    val evidence = wallet.quarantine ?: return
    var saved by remember { mutableStateOf<Boolean?>(null) }
    val bytes = json(mapOf("ciphertext_sha256" to evidence.ciphertextDigest, "encrypted_bytes" to evidence.byteCount,
        "profile" to if (SYNTHETIC_UI) "synthetic-history-quarantine-v1" else "wallet-history-quarantine-v1"))
    val save = fileSaver(bytes) { saved = it }
    ScreenContent(modifier) {
        ScreenHeading(R.string.history_quarantine, R.string.history_quarantine_body)
        ActionButton(R.string.history_quarantine_export, "history_quarantine_export") { save("wallet-quarantine.json") }
        SaveStatus(saved)
        TechnicalDetails("history_recovery_evidence") {
            Text(stringResource(R.string.history_quarantine_bytes, evidence.byteCount))
            InfoField(R.string.history_quarantine_hash, evidence.ciphertextDigest)
        }
    }
}

@Composable
private fun fileSaver(bytes: ByteArray?, onSaved: (Boolean) -> Unit): (String) -> Unit {
    val resolver = LocalContext.current.contentResolver
    val scope = rememberCoroutineScope()
    val launcher = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        if (uri != null && bytes != null) {
            val copy = bytes.copyOf()
            scope.launch { onSaved(writeTo(resolver, uri, copy)) }.invokeOnCompletion { copy.fill(0) }
        }
    }
    return { name -> launcher.launch(name) }
}

internal suspend fun writeTo(resolver: ContentResolver, uri: Uri, bytes: ByteArray): Boolean = withContext(Dispatchers.IO) {
    try {
        requireNotNull(resolver.openOutputStream(uri, "wt")).use { it.write(bytes) }
        true
    } catch (_: java.io.IOException) {
        false
    } catch (_: SecurityException) {
        false
    } catch (_: IllegalArgumentException) {
        false
    } finally {
        bytes.fill(0)
    }
}

@Composable
internal fun SaveStatus(status: Boolean?) {
    if (status != null) Text(
        stringResource(if (status) R.string.file_saved else R.string.file_save_failed),
        Modifier.semantics { liveRegion = LiveRegionMode.Polite },
        color = if (status) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error,
    )
}

@Composable
internal fun RightsScreen(
    modifier: Modifier,
    session: WalletSession,
    initial: HandoffKind,
    onSubmitted: () -> Unit,
    onDone: () -> Unit,
) {
    val context = LocalContext.current
    val referenceClipboardLabel = stringResource(R.string.rights_reference)
    val state = session.rights
    state.start(initial)
    val kind = state.kind
    var copied by rememberSaveable(state.result?.reference) { mutableStateOf(false) }
    val authorityHost = defaultRightsAuthorityHost(kind)
    val resolvedHost = state.result?.transport?.authority ?: authorityHost
    val authorityDisplay = rightsAuthorityLabel(resolvedHost)?.let { stringResource(it) }
        ?: stringResource(kind.authorityLabel())
    ScreenContent(modifier) {
        ScreenHeading(if (initial == HandoffKind.BLOCKED_REQUEST) R.string.rights_report else R.string.rights_title,
            R.string.rights_simulated)
        if (initial != HandoffKind.BLOCKED_REQUEST) {
            GroupSurface {
                Column(Modifier.selectableGroup()) {
                    val channels = listOf(HandoffKind.SELF_CARE, HandoffKind.SUPPORT, HandoffKind.CONTROLLER)
                    channels.forEachIndexed { index, choice ->
                        if (index > 0) HorizontalDivider(Modifier.padding(horizontal = 14.dp))
                        RadioRow(
                            title = stringResource(choice.label()),
                            selected = kind == choice,
                            tag = "rights_${choice.name.lowercase(java.util.Locale.ROOT)}",
                            enabled = !session.busy,
                        ) {
                            if (state.kind != choice) {
                                state.kind = choice
                                state.result = null
                            }
                        }
                    }
                }
            }
        }
        InfoGroup {
            InfoField(R.string.rights_channel, stringResource(kind.label()))
            InfoField(R.string.rights_authority, authorityDisplay)
            InfoField(R.string.rights_scope, stringResource(when (kind) {
                HandoffKind.SELF_CARE -> R.string.scope_selfcare
                HandoffKind.SUPPORT -> R.string.scope_support
                HandoffKind.CONTROLLER -> R.string.scope_controller
                HandoffKind.BLOCKED_REQUEST -> R.string.rights_report_scope
            }))
            if (kind == HandoffKind.BLOCKED_REQUEST) BodyText(R.string.rights_report_authority)
        }
        val receipts = state.result
        if (receipts == null) {
            ActionButton(R.string.rights_send, "rights_send", !session.busy) {
                val chosenKind = state.kind
                session.run(onDone = {
                    state.result = it
                    onSubmitted()
                }) { handoff(chosenKind) }
            }
        } else {
            InfoGroup(Modifier.testTag("rights_status").semantics { liveRegion = LiveRegionMode.Polite }) {
                Row(
                    Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(Modifier.weight(1f)) {
                        InfoField(R.string.rights_reference, receipts.reference)
                    }
                    TextButton(
                        onClick = {
                            copySensitiveText(context, referenceClipboardLabel, receipts.reference)
                            copied = true
                        },
                        modifier = Modifier.testTag("rights_copy_reference"),
                    ) {
                        Text(stringResource(if (copied) R.string.copied else R.string.copy))
                    }
                }
                InfoField(R.string.rights_transport, stringResource(receipts.transport.transportState.label()))
                if (receipts.controller == null) BodyText(R.string.rights_no_controller)
                else InfoField(R.string.rights_disposition, stringResource(receipts.controller.disposition.label()))
            }
            ActionButton(R.string.done, "rights_done", onClick = onDone)
        }
        if (resolvedHost.isNotEmpty()) {
            TechnicalDetails("rights_technical_details") {
                InfoField(R.string.rights_authority_host, resolvedHost)
            }
        }
    }
}

@Composable
private fun historyDate(entry: HistoryEnvelope): String = instantLabel(Instant.parse(entry.time).epochSecond)

@StringRes private fun TransactionType.label(): Int = when (this) {
    TransactionType.CredentialIssuance, TransactionType.CredentialReissuance -> R.string.history_type_issue
    TransactionType.CredentialDeletion -> R.string.history_type_delete
    TransactionType.Presentation -> R.string.history_type_share
    TransactionType.SigningSealing -> R.string.history_type_sign
    TransactionType.DPAReport -> R.string.history_type_report
    else -> R.string.history_type_other
}

@StringRes private fun TransactionResult.label(): Int =
    if (this == TransactionResult.Completed) R.string.history_completed else R.string.history_not_completed

@StringRes private fun HandoffKind.label(): Int = when (this) {
    HandoffKind.SELF_CARE -> R.string.rights_selfcare
    HandoffKind.SUPPORT -> R.string.rights_support
    HandoffKind.CONTROLLER -> R.string.rights_controller
    HandoffKind.BLOCKED_REQUEST -> R.string.rights_report
}

@StringRes private fun HandoffKind.authorityLabel(): Int = when (this) {
    HandoffKind.SELF_CARE -> R.string.rights_authority_selfcare
    HandoffKind.SUPPORT -> R.string.rights_authority_support
    HandoffKind.CONTROLLER, HandoffKind.BLOCKED_REQUEST -> R.string.rights_authority_dpa
}
