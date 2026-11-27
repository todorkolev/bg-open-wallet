package bg.openwallet.synthetic.wallet

import android.content.ContentResolver
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.annotation.StringRes
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import bg.openwallet.androidwallet.*
import bg.openwallet.synthetic.wallet.gateway.*
import java.time.Instant
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
internal fun HistoryScreen(
    modifier: Modifier,
    wallet: WalletSnapshot,
    onEntry: (String) -> Unit,
    onExport: () -> Unit,
    onQuarantine: () -> Unit,
) {
    ScreenContent(modifier) {
        ScreenHeading(R.string.tab_history, R.string.history_intro)
        Retention()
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
                ActionButton(R.string.history_export, "history_export", onClick = onExport)
                GroupSurface {
                    Column {
                        wallet.history.asReversed().forEachIndexed { index, record ->
                            if (index > 0) HorizontalDivider(Modifier.padding(horizontal = 16.dp))
                            val entry = record.envelope
                            Row(
                                Modifier.fillMaxWidth().testTag("history_entry").minimumTouch()
                                    .clickable(role = Role.Button) { onEntry(entry.transactionIdentifier) }
                                    .padding(horizontal = 14.dp, vertical = 11.dp),
                                horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically,
                            ) {
                                IconTile(R.drawable.ic_history)
                                Column(Modifier.weight(1f)) {
                                    Text(stringResource(entry.transactionType.label()), style = MaterialTheme.typography.titleSmall)
                                    Text("${historyDate(entry)} · ${stringResource(entry.transactionResult.label())}",
                                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                }
                                WalletIcon(R.drawable.ic_arrow_forward)
                            }
                        }
                    }
                }
            }
        }
        if (wallet.history.isNotEmpty() && wallet.quarantine == null) {
            ActionButton(R.string.history_quarantine_test, "history_quarantine_test", secondary = true, onClick = onQuarantine)
        }
    }
}

@Composable
private fun Retention() {
    Column(Modifier.testTag("history_retention"), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        SectionHeading(R.string.history_retention)
        BodyText(R.string.history_retention_unknown)
    }
}

@Composable
internal fun HistoryDetailScreen(modifier: Modifier, record: LocalHistoryRecord, onDelete: (ConsequenceWarning) -> Unit) {
    var confirm by remember { mutableStateOf(false) }
    val entry = record.envelope
    ScreenContent(modifier) {
        ScreenHeading(entry.transactionType.label(), R.string.history_detail)
        InfoGroup {
            InfoField(R.string.history_date, historyDate(entry))
            InfoField(R.string.history_result, stringResource(entry.transactionResult.label()))
            InfoField(R.string.history_identifier, entry.transactionIdentifier)
            when (val payload = record.payload) {
                is PresentationPayload -> {
                    InfoField(R.string.consent_rp, disclosureRequesterLabel(payload.relyingParty.name)?.let { stringResource(it) } ?: payload.relyingParty.name)
                    if (payload.presentedClaimIdentifiers.isNotEmpty()) {
                        InfoField(R.string.claims_heading, payload.presentedClaimIdentifiers.map { claimName(it) }.joinToString())
                    }
                }
                is SigningSealingPayload -> {
                    payload.fileName?.let { InfoField(R.string.signing_title, it) }
                    InfoField(R.string.signing_digest, payload.dtbsrDigest)
                    InfoField(R.string.history_result, stringResource(payload.finalValidationOutcome.label()))
                }
                is CredentialIssuancePayload -> InfoField(R.string.credential_type, payload.issuedCredentialTypes.map { credentialTypeName(it) }.distinct().joinToString())
                is bg.openwallet.androidwallet.OtherTransactionPayload -> {
                    val event = payload.projectFields["project_event"]
                    if (event?.startsWith(bg.openwallet.androidwallet.TS10_MIGRATION_PROFILE) == true) {
                        BodyText(R.string.full_migration)
                        payload.nonCompletionReason?.let { reason ->
                            MigrationReason.entries.firstOrNull { it.name == reason }?.let { BodyText(it.label()) }
                        }
                    }
                }
                is CredentialDeletionPayload -> InfoField(R.string.credential_type, credentialTypeName(payload.credentialType))
                is DpaReportPayload -> InfoField(R.string.rights_authority, payload.initiationTarget)
                else -> Unit
            }
            if (record.payload.nonCompletionReason == "user_denied") BodyText(R.string.refusal_denied)
        }
        Retention()
        ActionButton(R.string.history_delete, "history_delete", secondary = true) { confirm = true }
    }
    if (confirm) Confirmation(R.string.history_delete_title, R.string.history_delete_warning, R.string.history_delete,
        "history_delete_confirm", { confirm = false }) { warning -> onDelete(ConsequenceWarning(true, warning)) }
}

@Composable
internal fun HistoryExportScreen(modifier: Modifier, history: List<LocalHistoryRecord>, session: WalletSession) {
    var scope by remember { mutableStateOf(emptySet<String>()) }
    var auth by remember { mutableStateOf<String?>(null) }
    var password by remember { mutableStateOf("") }
    var result by remember { mutableStateOf<ExportResult?>(null) }
    var saveStatus by remember { mutableStateOf<Boolean?>(null) }
    val save = fileSaver(result?.ciphertext) { saveStatus = it }
    ScreenContent(modifier.imePadding()) {
        when (val export = result) {
            null -> {
                ScreenHeading(R.string.history_export, R.string.history_export_intro)
                Column(Modifier.testTag("history_export_scope"), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    SectionHeading(R.string.history_export_scope)
                    GroupSurface {
                        Column {
                            history.asReversed().forEach { record ->
                                val entry = record.envelope
                                val id = entry.transactionIdentifier
                                CheckRow(stringResource(entry.transactionType.label()), historyDate(entry), id in scope,
                                    "history_export_record", !session.busy) { selected ->
                                    scope = if (selected) scope + id else scope - id
                                    auth = null
                                    password = ""
                                }
                            }
                        }
                    }
                }
                if (auth == null) {
                    BodyText(R.string.history_export_auth_notice)
                    ActionButton(R.string.history_export_reauth, "history_export_reauth", scope.isNotEmpty() && !session.busy) {
                        session.run(onDone = { auth = it }) { reauthenticateExport(scope) }
                    }
                } else {
                    OutlinedTextField(
                        password, { password = it }, Modifier.fillMaxWidth().testTag("history_export_password"),
                        label = { Text(stringResource(R.string.history_export_password)) },
                        supportingText = { Text(stringResource(R.string.history_export_password_help)) },
                        singleLine = true, enabled = !session.busy,
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false),
                    )
                    val normalized = java.text.Normalizer.normalize(password, java.text.Normalizer.Form.NFC)
                    val valid = normalized.codePointCount(0, normalized.length) in 14..128 &&
                        normalized.none { it in '\u0000'..'\u001f' || it in '\u007f'..'\u009f' }
                    ActionButton(R.string.history_export_make, "history_export_make", valid && !session.busy) {
                        val secret = password.toByteArray()
                        val grant = requireNotNull(auth)
                        password = ""
                        auth = null
                        session.run(onDone = { result = it }) { exportHistory(grant, secret) }
                    }
                }
            }
            else -> {
                InfoGroup(Modifier.testTag("history_export_result").semantics { liveRegion = LiveRegionMode.Polite }) {
                    SectionHeading(R.string.history_export_verified)
                    Text(stringResource(R.string.history_export_verified_body, export.metadata.selectedRecordIds.size))
                    Text("${SyntheticHistoryExport.ALG} / ${SyntheticHistoryExport.ENC}", style = MaterialTheme.typography.labelMedium)
                }
                ActionButton(R.string.history_export_save, "history_export_save") { save("wallet-history.jwe") }
                SaveStatus(saveStatus)
            }
        }
    }
}

@Composable
internal fun HistoryQuarantineScreen(modifier: Modifier, wallet: WalletSnapshot, session: WalletSession) {
    var confirm by remember { mutableStateOf(false) }
    var saved by remember { mutableStateOf<Boolean?>(null) }
    val evidence = wallet.quarantine
    val bytes = evidence?.let {
        json(mapOf("ciphertext_sha256" to it.ciphertextDigest, "encrypted_bytes" to it.byteCount, "profile" to if (SYNTHETIC_UI) "synthetic-history-quarantine-v1" else "wallet-history-quarantine-v1"))
    }
    val save = fileSaver(bytes) { saved = it }
    ScreenContent(modifier) {
        if (evidence == null && SYNTHETIC_UI) {
            ScreenHeading(R.string.history_quarantine_test, R.string.history_quarantine_warning)
            ActionButton(R.string.history_quarantine_test, "history_quarantine_trigger", !session.busy) { confirm = true }
        } else if (evidence != null) {
            ScreenHeading(R.string.history_quarantine, R.string.history_quarantine_body)
            InfoGroup(Modifier.testTag("history_recovery_evidence")) {
                SectionHeading(R.string.history_quarantine_evidence)
                Text(stringResource(R.string.history_quarantine_bytes, evidence.byteCount))
                InfoField(R.string.history_quarantine_hash, evidence.ciphertextDigest)
            }
            ActionButton(R.string.history_quarantine_export, "history_quarantine_export") { save("wallet-quarantine.json") }
            SaveStatus(saved)
        }
    }
    if (SYNTHETIC_UI && confirm) Confirmation(R.string.history_quarantine_test, R.string.history_quarantine_warning,
        R.string.history_quarantine_test, "history_quarantine_confirm", { confirm = false }) {
        session.run { quarantineHistory() }
    }
}

@Composable
private fun fileSaver(bytes: ByteArray?, onSaved: (Boolean) -> Unit): (String) -> Unit {
    val resolver = LocalContext.current.contentResolver
    val scope = rememberCoroutineScope()
    val launcher = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        if (uri != null && bytes != null) scope.launch { onSaved(writeTo(resolver, uri, bytes)) }
    }
    return { name -> launcher.launch(name) }
}

private suspend fun writeTo(resolver: ContentResolver, uri: Uri, bytes: ByteArray): Boolean = withContext(Dispatchers.IO) {
    try {
        requireNotNull(resolver.openOutputStream(uri, "wt")).use { it.write(bytes) }
        true
    } catch (_: java.io.IOException) {
        false
    } catch (_: SecurityException) {
        false
    } catch (_: IllegalArgumentException) {
        false
    }
}

@Composable
private fun SaveStatus(status: Boolean?) {
    if (status != null) Text(
        stringResource(if (status) R.string.file_saved else R.string.file_save_failed),
        Modifier.semantics { liveRegion = LiveRegionMode.Polite },
    )
}

@Composable
internal fun RightsScreen(modifier: Modifier, session: WalletSession, initial: HandoffKind, onSubmitted: () -> Unit) {
    var kind by remember(initial) { mutableStateOf(initial) }
    var result by remember(initial) { mutableStateOf<HandoffResult?>(null) }
    ScreenContent(modifier) {
        ScreenHeading(if (initial == HandoffKind.BLOCKED_REQUEST) R.string.rights_report else R.string.rights_title,
            R.string.rights_simulated)
        if (initial != HandoffKind.BLOCKED_REQUEST) {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                listOf(HandoffKind.SELF_CARE, HandoffKind.SUPPORT, HandoffKind.CONTROLLER).forEach { choice ->
                    ActionButton(choice.label(), "rights_${choice.name.lowercase(java.util.Locale.ROOT)}",
                        !session.busy, secondary = kind != choice) {
                        if (kind != choice) {
                            kind = choice
                            result = null
                        }
                    }
                }
            }
        }
        InfoGroup {
            InfoField(R.string.rights_channel, stringResource(kind.label()))
            val authority = when (kind) {
                HandoffKind.SELF_CARE -> "selfcare.bg-open-wallet.test"
                HandoffKind.SUPPORT -> "support.bg-open-wallet.test"
                HandoffKind.CONTROLLER, HandoffKind.BLOCKED_REQUEST -> "rights.bg-open-wallet.test"
            }
            InfoField(R.string.rights_authority, result?.transport?.authority ?: authority)
            InfoField(R.string.rights_scope, stringResource(when (kind) {
                HandoffKind.SELF_CARE -> R.string.scope_selfcare
                HandoffKind.SUPPORT -> R.string.scope_support
                HandoffKind.CONTROLLER -> R.string.scope_controller
                HandoffKind.BLOCKED_REQUEST -> R.string.rights_report_scope
            }))
            if (kind == HandoffKind.BLOCKED_REQUEST) BodyText(R.string.rights_report_authority)
        }
        val receipts = result
        if (receipts == null) ActionButton(R.string.rights_send, "rights_send", !session.busy) {
            session.run(onDone = {
                result = it
                onSubmitted()
            }) { handoff(kind) }
        } else InfoGroup(Modifier.testTag("rights_status").semantics { liveRegion = LiveRegionMode.Polite }) {
            InfoField(R.string.rights_reference, receipts.reference)
            InfoField(R.string.rights_transport, stringResource(receipts.transport.transportState.label()))
            if (receipts.controller == null) BodyText(R.string.rights_no_controller)
            else InfoField(R.string.rights_disposition, stringResource(receipts.controller.disposition.label()))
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
