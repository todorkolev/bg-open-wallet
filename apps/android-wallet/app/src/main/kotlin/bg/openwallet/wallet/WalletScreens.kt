package bg.openwallet.wallet

import java.net.URI
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import bg.openwallet.androidwallet.PidFormat
import bg.openwallet.androidwallet.PidTransactionState
import bg.openwallet.androidwallet.TextDisclosureValue
import bg.openwallet.androidwallet.WalletUnitActivationState
import bg.openwallet.wallet.gateway.*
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
    val documents = wallet.credentials.filter { it.kind != CredentialKind.AGE }
    val ageCredential = wallet.credentials.firstOrNull { it.kind == CredentialKind.AGE }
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
            if (documents.isEmpty() && ageCredential == null) {
                InfoGroup {
                    IconTile(R.drawable.ic_documents)
                    SectionHeading(R.string.documents_empty)
                    BodyText(R.string.documents_empty_body)
                }
            } else if (documents.isNotEmpty()) {
                Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    documents.forEach { item -> CredentialCard(item, compact = false) { onDetail(item.id) } }
                }
            }
            if (ageCredential != null) {
                val remaining = ageCredential.remainingCount ?: ageCredential.batchCount ?: 0
                Column(verticalArrangement = Arrangement.spacedBy(9.dp)) {
                    SectionHeading(R.string.documents_privacy_section)
                    GroupSurface {
                        Row(
                            Modifier.fillMaxWidth().testTag("credential_age").minimumTouch()
                                .clickable(role = Role.Button) { onDetail(ageCredential.id) }
                                .padding(12.dp),
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            IconTile(R.drawable.ic_shield)
                            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                Text(
                                    stringResource(R.string.documents_age_row_title),
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.SemiBold,
                                )
                                Text(
                                    stringResource(R.string.documents_age_row_subtitle, remaining),
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            WalletIcon(R.drawable.ic_arrow_forward)
                        }
                    }
                }
            }
            ActionButton(R.string.add_document, "documents_issue", onClick = onIssue)
        }
        FullEntry(onFull)
    }
}

internal fun isCredentialExpired(validUntilEpochSeconds: Long, nowEpochSeconds: Long = Instant.now().epochSecond): Boolean =
    nowEpochSeconds >= validUntilEpochSeconds

internal enum class CredentialCardStatus { VALID, EXPIRED, EXHAUSTED }

internal fun credentialCardStatus(
    item: WalletCredential,
    nowEpochSeconds: Long = Instant.now().epochSecond,
): CredentialCardStatus = when {
    isCredentialExpired(item.validUntil, nowEpochSeconds) -> CredentialCardStatus.EXPIRED
    item.kind == CredentialKind.PID && item.remainingCount == 0 -> CredentialCardStatus.EXHAUSTED
    else -> CredentialCardStatus.VALID
}

internal fun isCredentialValidForDisplay(
    item: WalletCredential,
    nowEpochSeconds: Long = Instant.now().epochSecond,
): Boolean = credentialCardStatus(item, nowEpochSeconds) == CredentialCardStatus.VALID

internal fun canIssueCredential(
    credentials: List<WalletCredential>,
    kind: CredentialKind,
    live: Boolean,
    pidAvailableCount: Int = 0,
    nowEpochSeconds: Long = Instant.now().epochSecond,
): Boolean = when (kind) {
    CredentialKind.PID -> {
        val pid = credentials.firstOrNull { it.kind == CredentialKind.PID }
        when {
            pid == null -> true
            live -> pidAvailableCount == 0 || !isCredentialValidForDisplay(pid, nowEpochSeconds)
            else -> isCredentialExpired(pid.validUntil, nowEpochSeconds)
        }
    }
    CredentialKind.MDL, CredentialKind.EHIC -> {
        credentials.none { it.kind == kind && !isCredentialExpired(it.validUntil, nowEpochSeconds) }
    }
    else -> false
}

@Composable
internal fun CredentialCard(item: WalletCredential, compact: Boolean, onClick: () -> Unit) {
    val startColor = when (item.kind) {
        CredentialKind.PID -> WalletNavy
        CredentialKind.MDL -> Color(0xFF6B1D4A)
        CredentialKind.EHIC -> Color(0xFF0B4EA2)
        CredentialKind.AGE -> Color(0xFF0E4B3B)
        CredentialKind.MEMBERSHIP -> Color(0xFF24304C)
    }
    val endColor = when (item.kind) {
        CredentialKind.PID -> Color(0xFF1E3E75)
        CredentialKind.MDL -> Color(0xFF9B2C66)
        CredentialKind.EHIC -> Color(0xFF1A6FD1)
        CredentialKind.AGE -> Color(0xFF176E57)
        CredentialKind.MEMBERSHIP -> Color(0xFF3A4B72)
    }
    val ringTint = when (item.kind) {
        CredentialKind.PID -> WalletIce.copy(alpha = .15f)
        CredentialKind.MDL -> Color(0xFFFBCFE8).copy(alpha = .16f)
        CredentialKind.EHIC -> Color(0xFFFEF08A).copy(alpha = .16f)
        CredentialKind.AGE -> WalletMint.copy(alpha = .20f)
        CredentialKind.MEMBERSHIP -> Color(0xFFFDE68A).copy(alpha = .16f)
    }
    val badgeLabel = when (item.kind) {
        CredentialKind.PID -> R.string.credential_badge_pid
        CredentialKind.MDL -> R.string.credential_badge_mdl
        CredentialKind.EHIC -> R.string.credential_badge_ehic
        CredentialKind.AGE -> R.string.credential_badge_age
        CredentialKind.MEMBERSHIP -> R.string.credential_badge_membership
    }
    val cardStatus = credentialCardStatus(item)
    val expired = cardStatus == CredentialCardStatus.EXPIRED
    val exhausted = cardStatus == CredentialCardStatus.EXHAUSTED
    val givenDisplay = if (item.kind in setOf(CredentialKind.PID, CredentialKind.MDL, CredentialKind.EHIC)) {
        item.claims["given_name"]?.let { claimValue("given_name", it) }.orEmpty()
    } else ""
    val familyDisplay = if (item.kind in setOf(CredentialKind.PID, CredentialKind.MDL, CredentialKind.EHIC)) {
        item.claims["family_name"]?.let { claimValue("family_name", it) }.orEmpty()
    } else ""
    val holderName = listOf(givenDisplay, familyDisplay).filter { it.isNotBlank() }.joinToString(" ")
    val initials = listOf(givenDisplay, familyDisplay).filter { it.isNotBlank() }
        .joinToString("") { it.first().uppercaseChar().toString() }
    val mdlCategories = if (item.kind == CredentialKind.MDL) {
        (item.claims["driving_privileges"] as? TextDisclosureValue)?.value
            ?.split(',')?.map(String::trim)?.filter(String::isNotEmpty).orEmpty()
    } else emptyList()
    val ehicInstitution = if (item.kind == CredentialKind.EHIC) {
        item.claims["authentic_source"]?.let { claimValue("authentic_source", it) }.orEmpty()
    } else ""
    Surface(
        onClick = onClick,
        modifier = Modifier.fillMaxWidth().testTag(when (item.kind) {
            CredentialKind.PID -> "credential_pid"
            CredentialKind.MDL -> "credential_mdl"
            CredentialKind.EHIC -> "credential_ehic"
            CredentialKind.AGE -> "credential_age"
            CredentialKind.MEMBERSHIP -> "credential_${item.id}"
        }),
        shape = RoundedCornerShape(22.dp), color = startColor, contentColor = Color.White,
    ) {
        Box {
            Canvas(Modifier.matchParentSize()) {
                drawRect(Brush.horizontalGradient(listOf(startColor, endColor)))
                if (item.kind == CredentialKind.PID) {
                    val stripH = 3.dp.toPx()
                    val third = size.width / 3f
                    drawRect(Color.White.copy(alpha = 0.72f), Offset(0f, 0f), Size(third, stripH))
                    drawRect(Color(0xFF10B981).copy(alpha = 0.85f), Offset(third, 0f), Size(third, stripH))
                    drawRect(Color(0xFFEF4444).copy(alpha = 0.85f), Offset(third * 2f, 0f), Size(third, stripH))
                } else if (item.kind == CredentialKind.EHIC) {
                    val stripH = 3.dp.toPx()
                    drawRect(Color(0xFFFFD100).copy(alpha = 0.88f), Offset(0f, 0f), Size(size.width, stripH))
                }
                val center = Offset(size.width * .97f, size.height * .44f)
                for (radius in listOf(.22f, .31f, .40f)) {
                    drawCircle(ringTint, radius = size.width * radius, center = center,
                        style = Stroke(1.2.dp.toPx()))
                }
            }
            Column(Modifier.padding(if (compact) 15.dp else 18.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        stringResource(item.kind.title()),
                        Modifier.weight(1f).semantics { heading() },
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold,
                    )
                    Surface(
                        shape = RoundedCornerShape(999.dp),
                        color = Color.White.copy(alpha = 0.16f),
                        contentColor = Color.White,
                    ) {
                        Text(
                            stringResource(badgeLabel),
                            Modifier.padding(horizontal = 10.dp, vertical = 3.dp),
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.Bold,
                        )
                    }
                }
                when (item.kind) {
                    CredentialKind.PID -> {
                        Row(
                            Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                holderName,
                                Modifier.weight(1f),
                                style = if (compact) MaterialTheme.typography.bodyLarge else MaterialTheme.typography.headlineSmall,
                                fontWeight = FontWeight.SemiBold,
                            )
                            if (!compact && initials.isNotEmpty()) {
                                Surface(
                                    shape = CircleShape,
                                    color = WalletIce.copy(alpha = 0.22f),
                                    contentColor = Color.White,
                                ) {
                                    Box(Modifier.size(38.dp), contentAlignment = Alignment.Center) {
                                        Text(initials, style = MaterialTheme.typography.labelLarge, fontWeight = FontWeight.Bold)
                                    }
                                }
                            }
                        }
                    }
                    CredentialKind.MDL -> {
                        Row(
                            Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                holderName,
                                Modifier.weight(1f),
                                style = if (compact) MaterialTheme.typography.bodyLarge else MaterialTheme.typography.headlineSmall,
                                fontWeight = FontWeight.SemiBold,
                            )
                            if (mdlCategories.isNotEmpty()) {
                                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    mdlCategories.forEach { category ->
                                        Surface(
                                            shape = RoundedCornerShape(8.dp),
                                            color = Color.White.copy(alpha = 0.20f),
                                            contentColor = Color.White,
                                        ) {
                                            Text(
                                                category,
                                                Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                                                style = MaterialTheme.typography.labelMedium,
                                                fontWeight = FontWeight.Bold,
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }
                    CredentialKind.EHIC -> {
                        Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                            Text(
                                holderName,
                                style = if (compact) MaterialTheme.typography.bodyLarge else MaterialTheme.typography.headlineSmall,
                                fontWeight = FontWeight.SemiBold,
                            )
                            if (ehicInstitution.isNotEmpty()) {
                                Text(
                                    ehicInstitution,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = Color(0xFFFEF08A),
                                    fontWeight = FontWeight.Medium,
                                )
                            }
                        }
                    }
                    CredentialKind.AGE -> {
                        if (!compact) {
                            Text(
                                stringResource(R.string.poa_verified_adult),
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.SemiBold,
                                color = WalletMint,
                            )
                        }
                    }
                    CredentialKind.MEMBERSHIP -> {
                        if (!compact) {
                            Text(
                                stringResource(R.string.full_membership_active),
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.SemiBold,
                                color = WalletIce,
                            )
                        }
                    }
                }
                if (!compact || item.kind == CredentialKind.MEMBERSHIP) {
                    Text(
                        issuerDisplay(item),
                        color = when (item.kind) {
                            CredentialKind.MDL -> Color(0xFFFCE7F3)
                            CredentialKind.EHIC -> Color(0xFFDBEAFE)
                            else -> WalletMint
                        },
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
                Row(
                    Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        when {
                            expired -> stringResource(R.string.expired_on, instantLabel(item.validUntil, dateOnly = true))
                            exhausted -> stringResource(R.string.credential_pid_exhausted_detail)
                            else -> stringResource(R.string.valid_until, instantLabel(item.validUntil, dateOnly = true))
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = WalletIce,
                    )
                    Surface(
                        shape = RoundedCornerShape(999.dp),
                        color = when (cardStatus) {
                            CredentialCardStatus.EXPIRED -> Color(0xFF991B1B)
                            CredentialCardStatus.EXHAUSTED -> Color(0xFF92400E)
                            CredentialCardStatus.VALID -> Color(0xFF065F46).copy(alpha = 0.72f)
                        },
                        contentColor = Color.White,
                    ) {
                        Text(
                            stringResource(
                                when (cardStatus) {
                                    CredentialCardStatus.EXPIRED -> R.string.credential_expired
                                    CredentialCardStatus.EXHAUSTED -> R.string.credential_exhausted
                                    CredentialCardStatus.VALID -> R.string.credential_valid
                                },
                            ),
                            Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
                            style = MaterialTheme.typography.labelSmall,
                            fontWeight = FontWeight.SemiBold,
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun issuerDisplay(item: WalletCredential): String =
    item.localizedIssuerLabel()?.let { stringResource(it) } ?: item.issuer

internal fun CredentialKind.title() = when (this) {
    CredentialKind.PID -> R.string.pid_card_title
    CredentialKind.MDL -> R.string.mdl_card_title
    CredentialKind.EHIC -> R.string.ehic_card_title
    CredentialKind.AGE -> R.string.poa_card_title
    CredentialKind.MEMBERSHIP -> R.string.full_membership_card
}

@Composable
private fun Generation(item: WalletCredential, color: Color, tag: String) {
    val generation = item.generation ?: return
    val batchCount = item.batchCount ?: return
    Text(
        stringResource(R.string.age_generation, generation.activeGenerationId, batchCount),
        Modifier.testTag(tag), color = color, style = MaterialTheme.typography.bodySmall,
    )
}

@Composable
internal fun CredentialDetailScreen(
    modifier: Modifier,
    item: WalletCredential,
    ageCredential: WalletCredential?,
    busy: Boolean,
    onAgeCheck: () -> Unit,
    onReplenishAge: (() -> Unit)?,
    onDelete: () -> Unit,
) {
    var format by rememberSaveable { mutableStateOf(PidFormat.PID_MDOC) }
    var confirm by rememberSaveable { mutableStateOf(false) }
    ScreenContent(modifier) {
        ScreenHeading(R.string.document_detail, R.string.document_detail_intro)
        InfoGroup {
            InfoField(R.string.credential_issuer, issuerDisplay(item), "credential_issuer")
            InfoField(R.string.credential_type, stringResource(item.kind.title()), "credential_type")
            InfoField(R.string.credential_validity, stringResource(R.string.validity_dates,
                instantLabel(item.validFrom), instantLabel(item.validUntil)), "credential_validity")
        }
        if (item.kind == CredentialKind.EHIC) {
            InfoGroup(Modifier.testTag("ehic_offline_notice")) {
                Row(
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    IconTile(R.drawable.ic_shield)
                    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                        SectionHeading(R.string.ehic_offline_title)
                        BodyText(R.string.ehic_offline_body)
                    }
                }
            }
        }
        if (item.kind == CredentialKind.PID) {
            val remaining = ageCredential?.remainingCount ?: ageCredential?.batchCount ?: 0
            val total = ageCredential?.batchCount ?: 30
            InfoGroup(Modifier.testTag("pid_age_info")) {
                SectionHeading(R.string.documents_age_row_title)
                BodyText(R.string.pid_age_description)
                Text(
                    if (ageCredential != null) stringResource(R.string.pid_age_remaining, remaining, total)
                    else stringResource(R.string.pid_age_missing),
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.SemiBold,
                )
                if (ageCredential != null && remaining > 0) {
                    ActionButton(R.string.pid_age_run_check, "pid_run_age_check", !busy, onClick = onAgeCheck)
                } else if (onReplenishAge != null) {
                    ActionButton(R.string.poa_refresh, "pid_replenish_age", !busy, onClick = onReplenishAge)
                }
            }
        }
        if (item.kind == CredentialKind.AGE) {
            val remaining = item.remainingCount ?: item.batchCount ?: 0
            val total = item.batchCount ?: 30
            InfoGroup(Modifier.testTag("age_pool_info")) {
                BodyText(R.string.pid_age_description)
                Text(
                    stringResource(R.string.pid_age_remaining, remaining, total),
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.SemiBold,
                )
                if (remaining > 0) {
                    ActionButton(R.string.pid_age_run_check, "age_run_check", !busy, onClick = onAgeCheck)
                }
                if (remaining < total && onReplenishAge != null) {
                    ActionButton(R.string.poa_refresh, "age_replenish", !busy, secondary = remaining > 0, onClick = onReplenishAge)
                }
            }
        }
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            SectionHeading(R.string.claims_heading)
            InfoGroup {
                item.claims.forEach { (id, value) ->
                    Column(Modifier.testTag("credential_claim_$id").semantics(mergeDescendants = true) {}) {
                        Text(claimName(id, item.kind), style = MaterialTheme.typography.labelMedium)
                        Text(claimValue(id, value), style = MaterialTheme.typography.bodyLarge)
                    }
                }
            }
        }
        TechnicalDetails("credential_technical_details") {
            item.receiptDigest?.let { InfoField(R.string.receipt_digest, it, "pid_receipt_digest") }
            when (item.kind) {
                CredentialKind.MDL -> InfoField(
                    R.string.credential_format_label,
                    stringResource(R.string.credential_format_mdoc),
                    "credential_format_value",
                )
                CredentialKind.EHIC -> InfoField(
                    R.string.credential_format_label,
                    stringResource(R.string.format_sd_jwt),
                    "credential_format_value",
                )
                CredentialKind.AGE -> InfoField(
                    R.string.credential_format_label,
                    stringResource(R.string.credential_format_age_zkp),
                    "credential_format_value",
                )
                else -> Unit
            }
            Generation(item, MaterialTheme.colorScheme.onSurface, "poa_generation")
            val batchCount = item.batchCount
            if (batchCount != null && item.generation == null) {
                InfoField(
                    R.string.membership_batch_count_label,
                    stringResource(R.string.membership_batch_count_value, batchCount),
                    "membership_batch_count",
                )
            }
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
            val claims = if (item.kind == CredentialKind.PID) item.pidFormatClaims[format] ?: item.claims else item.claims
            claims.forEach { (id, value) -> InfoField(R.string.raw_claim_id, id + " · " + rawClaimValue(value)) }
        }
        ActionButton(R.string.delete_local, "credential_delete", enabled = !busy, secondary = true, destructive = true) { confirm = true }
    }
    if (confirm) Confirmation(R.string.delete_credential_title, R.string.delete_credential_warning, R.string.delete_local,
        "credential_delete_confirm", destructive = true, confirmEnabled = !busy, onDismiss = { confirm = false }) { onDelete() }
}

@Composable
internal fun ActivationScreen(
    modifier: Modifier,
    activation: ActivationProgress,
    session: WalletSession,
    @androidx.annotation.StringRes continueLabel: Int = R.string.activation_go_documents,
    onDocuments: () -> Unit,
) {
    ScreenContent(modifier) {
        ScreenHeading(R.string.activation_title, R.string.activation_live_provider)
        StatusLabel(activation.state, "activation_state")
        if (activation.state == WalletUnitActivationState.OPERATIONAL) {
            InfoGroup(Modifier.testTag("activation_outcome").semantics { liveRegion = LiveRegionMode.Polite }) {
                SectionHeading(R.string.activation_success)
                BodyText(R.string.activation_success_body)
            }
            if (activation.issue == ActivationIssue.REPLAY_REJECTED) BodyText(R.string.activation_replay_result)
            ActionButton(continueLabel, "activation_documents", onClick = onDocuments)
            if (SYNTHETIC_UI) ActionButton(R.string.activation_replay_demo, "activation_replay", !session.busy, secondary = true) {
                session.run { rejectActivationReplay() }
            }
            activation.receipt?.let { receipt ->
                TechnicalDetails("activation_technical_details") {
                    InfoField(R.string.receipt_digest, receipt.receiptDigest)
                }
            }
        } else {
            if (activation.issue == ActivationIssue.UNIT_REVOKED) {
                Notice(R.string.activation_revoked_title, R.string.activation_revoked_result, "activation_outcome")
            } else if (activation.issue == ActivationIssue.BOOTSTRAP_FAILED) {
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
                        BodyText(if (SYNTHETIC_UI) R.string.activation_finish_body else R.string.activation_finish_live_body)
                        ActionButton(R.string.activation_finish, "activation_finish", !session.busy) {
                            session.run { finishActivation() }
                        }
                        if (SYNTHETIC_UI && !activation.activationSubmitted) ActionButton(
                            R.string.activation_failed_demo, "activation_fail_demo", !session.busy, secondary = true,
                        ) {
                            session.run { finishActivation(failBootstrap = true) }
                        }
                    }
                }
            }
            if (activation.step != ActivationStep.DEVICE &&
                activation.state != WalletUnitActivationState.CANCELLED_NON_OPERATIONAL &&
                activation.issue != ActivationIssue.UNIT_REVOKED && !activation.activationSubmitted
            ) {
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
    mdl: WalletCredential?,
    ehic: WalletCredential?,
    age: ProofOfAgeResult?,
    onPid: (PidProgress?) -> Unit,
    onMdl: (WalletCredential?) -> Unit,
    onEhic: (WalletCredential?) -> Unit,
    onAge: (ProofOfAgeResult?) -> Unit,
    onDocuments: () -> Unit,
    onIssuers: () -> Unit,
    openAuthorization: (URI) -> Unit,
) {
    var demos by remember { mutableStateOf(false) }
    val live = session.connectionMode == bg.openwallet.wallet.net.ConnectionMode.LIVE
    val nowEpochSeconds = Instant.now().epochSecond
    val hasPid = wallet.credentials.any { it.kind == CredentialKind.PID }
    val hasValidPid = wallet.credentials.any {
        it.kind == CredentialKind.PID && isCredentialValidForDisplay(it, nowEpochSeconds)
    }
    val canIssuePid = canIssueCredential(
        credentials = wallet.credentials,
        kind = CredentialKind.PID,
        live = live,
        pidAvailableCount = session.pidBatchPool.availableCountAt(docType = bg.openwallet.androidwallet.MdocIssuerSignedVerifier.PID_DOC_TYPE),
        nowEpochSeconds = nowEpochSeconds,
    )
    val canIssueMdl = canIssueCredential(
        credentials = wallet.credentials,
        kind = CredentialKind.MDL,
        live = live,
        nowEpochSeconds = nowEpochSeconds,
    )
    val canIssueEhic = canIssueCredential(
        credentials = wallet.credentials,
        kind = CredentialKind.EHIC,
        live = live,
        nowEpochSeconds = nowEpochSeconds,
    )
    val ageCredential = wallet.credentials.firstOrNull { it.kind == CredentialKind.AGE }
    val ageRemaining = ageCredential?.remainingCount ?: ageCredential?.batchCount ?: 0
    val ageTotal = ageCredential?.batchCount ?: 30
    val showAgeRefresh = session.canTriggerManualPoaReplenishment() &&
        (age != null || (hasPid && (ageCredential == null || ageRemaining < ageTotal)))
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
                        BodyText(R.string.pid_active_age_prepared)
                        ActionButton(R.string.activation_go_documents, "pid_documents", onClick = onDocuments)
                        if (canIssueMdl || canIssueEhic) {
                            ActionButton(R.string.add_another_document, "pid_add_another", secondary = true) { onPid(null) }
                        }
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
                ActionButton(if (canIssuePid) R.string.pid_issue else R.string.already_issued,
                    "pid_issue", !session.busy && canIssuePid) {
                    if (live) session.beginCredentialAuthorization(CredentialKind.PID, openAuthorization)
                    else start(PidScenario.STANDARD)
                }
            }
            InfoGroup {
                SectionHeading(R.string.mdl_card_title)
                BodyText(R.string.mdl_issue_body)
                if (mdl != null) {
                    SectionHeading(R.string.mdl_issued, Modifier.testTag("mdl_issuance_result"))
                    ActionButton(R.string.activation_go_documents, "mdl_documents", onClick = onDocuments)
                } else {
                    ActionButton(
                        if (canIssueMdl) R.string.mdl_issue else R.string.already_issued,
                        "mdl_issue",
                        !session.busy && canIssueMdl,
                        secondary = !hasValidPid,
                    ) {
                        if (live) session.beginCredentialAuthorization(CredentialKind.MDL, openAuthorization)
                        else session.run(onDone = onMdl) { issueDrivingLicence() }
                    }
                }
            }
            InfoGroup {
                SectionHeading(R.string.ehic_card_title)
                BodyText(R.string.ehic_issue_body)
                if (ehic != null) {
                    SectionHeading(R.string.ehic_issued, Modifier.testTag("ehic_issuance_result"))
                    ActionButton(R.string.activation_go_documents, "ehic_documents", onClick = onDocuments)
                } else {
                    ActionButton(
                        if (canIssueEhic) R.string.ehic_issue else R.string.already_issued,
                        "ehic_issue",
                        !session.busy && canIssueEhic,
                        secondary = !hasValidPid,
                    ) {
                        if (live) session.beginCredentialAuthorization(CredentialKind.EHIC, openAuthorization)
                        else session.run(onDone = onEhic) { issueHealthCard() }
                    }
                }
            }
            InfoGroup {
                SectionHeading(R.string.full_issuers)
                BodyText(R.string.full_issuers_intro)
                ActionButton(
                    R.string.full_issuers_open,
                    "issue_open_catalogue",
                    !session.busy,
                    secondary = !(hasValidPid && !canIssueMdl && !canIssueEhic),
                    onClick = onIssuers,
                )
            }
            if (showAgeRefresh) {
                InfoGroup {
                    SectionHeading(R.string.poa_refresh_title)
                    BodyText(R.string.poa_batch_intro)
                    if (age != null) {
                        SectionHeading(R.string.poa_issued, Modifier.testTag("poa_issuance_result"))
                        ActionButton(R.string.activation_go_documents, "poa_documents", onClick = onDocuments)
                    } else {
                        ActionButton(
                            R.string.poa_refresh,
                            "poa_issue",
                            !session.busy,
                            secondary = true,
                        ) {
                            session.run(onDone = onAge) { issueProofOfAge() }
                        }
                    }
                }
            }
            if (SYNTHETIC_UI) ActionButton(R.string.issuance_failures, "issuance_scenarios", secondary = true) { demos = !demos }
            if (SYNTHETIC_UI && demos) InfoGroup {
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
