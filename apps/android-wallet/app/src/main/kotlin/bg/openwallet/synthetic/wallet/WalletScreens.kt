package bg.openwallet.synthetic.wallet

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.FilterChip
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
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import bg.openwallet.androidwallet.PidFormat
import bg.openwallet.androidwallet.PidTransactionState
import bg.openwallet.androidwallet.WalletUnitActivationState
import bg.openwallet.synthetic.wallet.demo.*
import java.time.Instant

@Composable
internal fun DocumentsScreen(
    modifier: Modifier,
    wallet: WalletSnapshot,
    onActivation: () -> Unit,
    onIssue: () -> Unit,
    onDetail: (String) -> Unit,
    onFull: () -> Unit,
) {
    ScreenContent(modifier) {
        ScreenHeading(R.string.tab_documents, R.string.documents_intro)
        if (wallet.activation.state != WalletUnitActivationState.OPERATIONAL) {
            InfoGroup {
                IconTile(R.drawable.ic_lock)
                SectionHeading(R.string.documents_locked)
                BodyText(R.string.documents_locked_body)
                ActionButton(R.string.activation_cta, "activation_start", onClick = onActivation)
            }
        } else {
            if (wallet.credentials.isEmpty()) {
                InfoGroup {
                    IconTile(R.drawable.ic_documents)
                    SectionHeading(R.string.documents_empty)
                    BodyText(R.string.documents_empty_body)
                }
            } else Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                wallet.credentials.forEach { item -> CredentialCard(item, compact = false) { onDetail(item.id) } }
            }
            ActionButton(R.string.add_document, "documents_issue", onClick = onIssue)
        }
        FullEntry(onFull)
    }
}

@Composable
internal fun CredentialCard(item: WalletCredential, compact: Boolean, onClick: () -> Unit) {
    val pid = item.kind == CredentialKind.PID
    val navy = if (pid) WalletNavy else Color(0xFF123B36)
    val emerald = if (pid) Color(0xFF154842) else Color(0xFF15564C)
    val expired = Instant.now().epochSecond >= item.validUntil
    Surface(
        onClick = onClick,
        modifier = Modifier.fillMaxWidth().testTag(when (item.kind) {
            CredentialKind.PID -> "credential_pid"
            CredentialKind.AGE -> "credential_age"
            CredentialKind.MEMBERSHIP -> "credential_${item.id}"
        }),
        shape = RoundedCornerShape(22.dp), color = navy, contentColor = Color.White,
    ) {
        Box {
            Canvas(Modifier.matchParentSize()) {
                drawRect(Brush.horizontalGradient(listOf(navy, emerald)))
                val center = Offset(size.width * .97f, size.height * .44f)
                for (radius in listOf(.22f, .31f, .40f)) {
                    drawCircle(WalletMint.copy(alpha = .16f), radius = size.width * radius, center = center,
                        style = Stroke(1.2.dp.toPx()))
                }
            }
            Column(Modifier.padding(if (compact) 14.dp else 18.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        stringResource(item.kind.title()),
                        Modifier.weight(1f).semantics { heading() }, style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold,
                    )
                    if (!compact) CardPill(stringResource(R.string.synthetic_chip))
                }
                if (pid) {
                    val holder = listOf("given_name", "family_name").mapNotNull { item.claims[it] }
                    Text(holder.joinToString(" ") { (it as bg.openwallet.androidwallet.TextDisclosureValue).value },
                        style = if (compact) MaterialTheme.typography.bodyMedium else MaterialTheme.typography.headlineSmall,
                        fontWeight = FontWeight.SemiBold)
                } else if (!compact) {
                    Text(claimValue(item.claims.values.single()), style = MaterialTheme.typography.titleLarge)
                }
                if (!compact) {
                    Text(issuerDisplay(item), color = WalletMint, style = MaterialTheme.typography.bodySmall)
                    if (pid) Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        CardPill(stringResource(R.string.format_mdoc))
                        CardPill(stringResource(R.string.format_sd_jwt))
                    } else Generation(item, Color.White, "poa_generation")
                }
                Text(
                    if (expired) stringResource(R.string.credential_expired)
                    else stringResource(R.string.valid_until, instantLabel(item.validUntil, dateOnly = true)),
                    style = MaterialTheme.typography.bodySmall,
                    color = WalletIce,
                )
            }
        }
    }
}

@Composable
private fun CardPill(label: String) {
    Surface(shape = RoundedCornerShape(20.dp), color = Color(0xFF1B514A), contentColor = WalletMint) {
        Text(label, Modifier.padding(horizontal = 9.dp, vertical = 4.dp), style = MaterialTheme.typography.labelSmall,
            fontWeight = FontWeight.SemiBold)
    }
}

@Composable
private fun issuerDisplay(item: WalletCredential): String = when (item.issuer) {
    PID_ISSUER -> stringResource(R.string.pid_issuer_display)
    AGE_ISSUER -> stringResource(R.string.age_issuer_display)
    else -> FullIssuer.entries.firstOrNull { it.id == item.id }?.let { stringResource(it.label()) } ?: item.issuer
}

internal fun CredentialKind.title() = when (this) {
    CredentialKind.PID -> R.string.pid_card_title
    CredentialKind.AGE -> R.string.poa_card_title
    CredentialKind.MEMBERSHIP -> R.string.full_membership_card
}

@Composable
private fun Generation(item: WalletCredential, color: Color, tag: String) {
    val generation = item.generation ?: return
    Text(
        stringResource(R.string.age_generation, generation.activeGenerationId, requireNotNull(item.batchCount)),
        Modifier.testTag(tag), color = color, style = MaterialTheme.typography.bodySmall,
    )
}

@Composable
internal fun CredentialDetailScreen(modifier: Modifier, item: WalletCredential, onDelete: () -> Unit) {
    var format by remember { mutableStateOf(PidFormat.PID_MDOC) }
    var confirm by remember { mutableStateOf(false) }
    ScreenContent(modifier) {
        ScreenHeading(R.string.document_detail, R.string.document_detail_intro)
        InfoGroup {
            InfoField(R.string.credential_issuer, issuerDisplay(item), "credential_issuer")
            InfoField(R.string.credential_type,
                stringResource(if (item.kind == CredentialKind.PID) R.string.pid_pair_type else item.kind.title()),
                "credential_type")
            InfoField(R.string.credential_validity, stringResource(R.string.validity_dates,
                instantLabel(item.validFrom), instantLabel(item.validUntil)), "credential_validity")
            item.receiptDigest?.let { InfoField(R.string.receipt_digest, it, "pid_receipt_digest") }
            Generation(item, MaterialTheme.colorScheme.onSurface, "poa_generation")
        }
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            SectionHeading(R.string.claims_heading)
            if (item.kind == CredentialKind.PID) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    PidFormat.entries.forEach { choice ->
                        val first = choice == PidFormat.PID_MDOC
                        FilterChip(format == choice, onClick = { format = choice },
                            label = { Text(stringResource(if (first) R.string.format_mdoc else R.string.format_sd_jwt)) },
                            modifier = Modifier.testTag(if (first) "credential_format_mdoc" else "credential_format_sd_jwt"))
                    }
                }
            }
            val claims = if (item.kind == CredentialKind.PID) item.pidFormatClaims.getValue(format) else item.claims
            InfoGroup {
                claims.forEach { (id, value) ->
                    Column(Modifier.testTag("credential_claim_$id").semantics(mergeDescendants = true) {}) {
                        Text(claimName(id), style = MaterialTheme.typography.labelMedium)
                        Text(claimValue(value), style = MaterialTheme.typography.bodyLarge)
                        if (item.kind == CredentialKind.AGE) Text(id, style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
        }
        ActionButton(R.string.delete_local, "credential_delete", secondary = true) { confirm = true }
    }
    if (confirm) Confirmation(R.string.delete_credential_title, R.string.delete_credential_warning, R.string.delete_local,
        "credential_delete_confirm", { confirm = false }) { onDelete() }
}

@Composable
internal fun ActivationScreen(
    modifier: Modifier,
    activation: ActivationProgress,
    session: WalletSession,
    onDocuments: () -> Unit,
) {
    ScreenContent(modifier) {
        ScreenHeading(R.string.activation_title, R.string.demo_provider)
        StatusLabel(activation.state, "activation_state")
        if (activation.receipt != null) {
            InfoGroup(Modifier.testTag("activation_outcome").semantics { liveRegion = LiveRegionMode.Polite }) {
                SectionHeading(R.string.activation_success)
                InfoField(R.string.receipt_digest, activation.receipt.receiptDigest)
            }
            if (activation.issue == ActivationIssue.REPLAY_REJECTED) BodyText(R.string.activation_replay_result)
            ActionButton(R.string.activation_go_documents, "activation_documents", onClick = onDocuments)
            ActionButton(R.string.activation_replay_demo, "activation_replay", !session.busy, secondary = true) {
                session.run { rejectActivationReplay() }
            }
        } else {
            if (activation.issue == ActivationIssue.BOOTSTRAP_FAILED) {
                Notice(R.string.state_failed, R.string.activation_failed_result, "activation_outcome")
            } else if (activation.state == WalletUnitActivationState.CANCELLED_NON_OPERATIONAL) {
                Notice(R.string.state_cancelled, R.string.activation_cancelled_result, "activation_outcome")
            }
            InfoGroup {
                Text(stringResource(R.string.activation_step, activation.step.ordinal + 1),
                    style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.secondary)
                when (activation.step) {
                    ActivationStep.DEVICE -> {
                        SectionHeading(R.string.activation_device)
                        BodyText(R.string.activation_device_body)
                        ActionButton(
                            if (activation.state == WalletUnitActivationState.INSTALLED) R.string.activation_start else R.string.activation_retry,
                            "activation_start", !session.busy,
                        ) { session.run { beginActivation() } }
                    }
                    ActivationStep.RECOVERY -> {
                        SectionHeading(R.string.activation_recovery_title)
                        BodyText(R.string.activation_recovery_demo)
                        ActionButton(R.string.activation_recovery, "recovery_enrol", !session.busy) {
                            session.run { confirmRecovery() }
                        }
                    }
                    ActivationStep.COMPLETE -> {
                        SectionHeading(R.string.activation_finish)
                        BodyText(R.string.activation_finish_body)
                        ActionButton(R.string.activation_finish, "activation_finish", !session.busy) {
                            session.run { finishActivation() }
                        }
                        ActionButton(R.string.activation_failed_demo, "activation_fail_demo", !session.busy, secondary = true) {
                            session.run { finishActivation(failBootstrap = true) }
                        }
                    }
                }
            }
            if (activation.state != WalletUnitActivationState.CANCELLED_NON_OPERATIONAL) {
                ActionButton(R.string.cancel, "activation_cancel", !session.busy, secondary = true) {
                    session.run { cancelActivation() }
                }
            }
        }
    }
}

@Composable
internal fun IssueScreen(
    modifier: Modifier,
    wallet: WalletSnapshot,
    session: WalletSession,
    pid: PidProgress?,
    age: ProofOfAgeResult?,
    onPid: (PidProgress?) -> Unit,
    onAge: (ProofOfAgeResult?) -> Unit,
    onDocuments: () -> Unit,
) {
    var demos by remember { mutableStateOf(false) }
    val hasPid = wallet.credentials.any { it.kind == CredentialKind.PID }
    val hasAge = wallet.credentials.any { it.kind == CredentialKind.AGE }
    fun start(scenario: PidScenario) = session.run(onDone = onPid) { beginPid(scenario) }
    fun next() = session.run(onDone = onPid) { advancePid() }
    ScreenContent(modifier) {
        ScreenHeading(R.string.add_document, R.string.issuance_intro)
        if (pid != null) {
            InfoGroup {
                val state = pid.core?.state
                val issue = pid.issue
                when {
                    issue == PidIssue.DENIED_AUTHORIZATION || issue == PidIssue.EXPIRED_WIA_KA -> {
                        val denied = issue == PidIssue.DENIED_AUTHORIZATION
                        SectionHeading(if (denied) R.string.failure_denied else R.string.failure_expired, Modifier.testTag("issuance_outcome"))
                        BodyText(if (denied) R.string.failure_denied_body else R.string.failure_expired_body)
                        ActionButton(R.string.done, "issuance_done") { onPid(null) }
                    }
                    issue == PidIssue.AUTHENTICATED_INVALID_NONCE -> {
                        SectionHeading(R.string.failure_nonce, Modifier.testTag("issuance_outcome"))
                        BodyText(R.string.failure_nonce_body)
                        ActionButton(R.string.issuance_restart, "issuance_restart", !session.busy, onClick = ::next)
                    }
                    state == PidTransactionState.MDOC_PENDING || state == PidTransactionState.SD_JWT_PENDING -> {
                        val first = state == PidTransactionState.MDOC_PENDING
                        SectionHeading(if (first) R.string.pid_config_mdoc else R.string.pid_config_sd)
                        BodyText(R.string.issuance_step_intro)
                        ActionButton(if (first) R.string.pid_step_mdoc else R.string.pid_step_sd,
                            if (first) "pid_format_mdoc" else "pid_format_sd_jwt_vc", !session.busy, onClick = ::next)
                    }
                    state == PidTransactionState.PAIR_PENDING -> {
                        SectionHeading(R.string.pid_gate_title, Modifier.testTag("pid_activation_pending")
                            .semantics { liveRegion = LiveRegionMode.Polite })
                        BodyText(R.string.pid_gate_body)
                        ActionButton(R.string.pid_activate, "pid_activate", !session.busy && !hasPid, onClick = ::next)
                    }
                    state == PidTransactionState.ACTIVE -> {
                        SectionHeading(R.string.pid_active, Modifier.testTag("pid_activation_result"))
                        ActionButton(R.string.activation_go_documents, "pid_documents", onClick = onDocuments)
                    }
                }
                if (state in setOf(PidTransactionState.MDOC_PENDING, PidTransactionState.SD_JWT_PENDING,
                        PidTransactionState.PAIR_PENDING)) {
                    ActionButton(R.string.cancel, "pid_cancel", !session.busy, secondary = true) {
                        session.run(onDone = { onPid(null) }) { cancelPid() }
                    }
                }
            }
        } else {
            InfoGroup {
                SectionHeading(R.string.pid_title)
                BodyText(R.string.pid_body)
                ActionButton(if (hasPid) R.string.already_issued else R.string.pid_issue,
                    "pid_issue", !session.busy && !hasPid) { start(PidScenario.STANDARD) }
            }
            InfoGroup {
                SectionHeading(R.string.poa_card_title)
                BodyText(R.string.poa_batch_intro)
                if (age != null) {
                    SectionHeading(R.string.poa_issued, Modifier.testTag("poa_issuance_result"))
                    Generation(age.credential, MaterialTheme.colorScheme.onSurface, "poa_generation")
                    ActionButton(R.string.activation_go_documents, "poa_documents", onClick = onDocuments)
                } else {
                    ActionButton(if (hasAge) R.string.already_issued else R.string.poa_issue,
                        "poa_issue", !session.busy && !hasAge) {
                        session.run(onDone = onAge) { issueProofOfAge() }
                    }
                }
            }
            ActionButton(R.string.issuance_failures, "issuance_scenarios", secondary = true) { demos = !demos }
            if (demos) InfoGroup {
                ActionButton(R.string.failure_nonce, "demo_invalid_nonce", !session.busy && !hasPid, secondary = true) {
                    start(PidScenario.INVALID_NONCE)
                }
                ActionButton(R.string.failure_denied, "demo_denied_auth", !session.busy, secondary = true) {
                    start(PidScenario.DENIED_AUTHORIZATION)
                }
                ActionButton(R.string.failure_expired, "demo_expired_attestation", !session.busy, secondary = true) {
                    session.run(onDone = onPid) {
                        beginPid(PidScenario.EXPIRED_WIA_KA)
                        advancePid()
                    }
                }
            }
        }
    }
}
