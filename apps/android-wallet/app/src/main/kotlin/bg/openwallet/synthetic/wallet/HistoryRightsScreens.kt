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
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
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
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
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
    ISSUANCE(R.string.history_filter_issuance, "history_filter_issuance"),
    ;

    fun matches(type: TransactionType): Boolean = when (this) {
        ALL -> true
        SHARES -> type == TransactionType.Presentation
        SIGNS -> type == TransactionType.SigningSealing
        ISSUANCE -> type == TransactionType.CredentialIssuance ||
            type == TransactionType.CredentialReissuance ||
            type == TransactionType.CredentialDeletion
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
        val count = payload.presentedClaimIdentifiers.size
        if (count > 0) "$rp · ${stringResource(R.string.history_claims_count, count)}" else rp
    }
    is SigningSealingPayload -> {
        payload.fileName?.let { name -> signingFileNameLabel(name)?.let { stringResource(it) } ?: name }
            ?: stringResource(payload.finalValidationOutcome.label())
    }
    is CredentialIssuancePayload -> payload.issuedCredentialTypes.map { credentialTypeName(it) }.distinct().joinToString()
    is CredentialDeletionPayload -> credentialTypeName(payload.credentialType)
    is DpaReportPayload -> payload.initiationTarget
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
internal fun HistoryDetailScreen(modifier: Modifier, record: LocalHistoryRecord, onDelete: (ConsequenceWarning) -> Unit) {
    var confirm by remember { mutableStateOf(false) }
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
        TechnicalDetails("history_technical_details") {
            InfoField(R.string.history_identifier, entry.transactionIdentifier)
            (record.payload as? SigningSealingPayload)?.let { InfoField(R.string.signing_digest, it.dtbsrDigest) }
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
    androidx.compose.runtime.DisposableEffect(Unit) {
        onDispose {
            password = ""
            auth = null
        }
    }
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
                        session.run(onDone = { result = it }) {
                            try {
                                exportHistory(grant, secret)
                            } finally {
                                secret.fill(0)
                            }
                        }
                    }
                }
            }
            else -> {
                InfoGroup(Modifier.testTag("history_export_result").semantics { liveRegion = LiveRegionMode.Polite }) {
                    SectionHeading(R.string.history_export_verified)
                    Text(stringResource(R.string.history_export_verified_body, export.metadata.selectedRecordIds.size))
                }
                ActionButton(R.string.history_export_save, "history_export_save") { save("wallet-history.jwe") }
                SaveStatus(saveStatus)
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
