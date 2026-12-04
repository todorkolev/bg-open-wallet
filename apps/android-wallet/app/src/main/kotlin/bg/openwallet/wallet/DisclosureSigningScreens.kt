package bg.openwallet.wallet

import androidx.annotation.StringRes
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Checkbox
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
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
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import bg.openwallet.androidwallet.SyntheticSigningReceipt
import bg.openwallet.androidwallet.TypedValidationResult
import bg.openwallet.androidwallet.WalletLocale
import bg.openwallet.wallet.gateway.*

@Composable
internal fun ShareRequestScreen(
    modifier: Modifier,
    browserOnly: Boolean = false,
    busy: Boolean = false,
    isLiveMode: Boolean = false,
    onRequest: (RequestScenario) -> Unit,
) {
    ScreenContent(modifier) {
        if (browserOnly) {
            ScreenHeading(R.string.full_browser, R.string.full_browser_intro)
            ActionButton(R.string.full_browser_start, "browser_request", enabled = !busy) { onRequest(RequestScenario.BROWSER) }
            if (SYNTHETIC_UI && !isLiveMode) ActionButton(R.string.full_browser_mismatch, "browser_mismatch", enabled = !busy, secondary = true) {
                onRequest(RequestScenario.INTERMEDIARY_MISMATCH)
            }
            return@ScreenContent
        }
        ScreenHeading(R.string.share_title, R.string.share_intro)
        InfoGroup {
            ActionButton(R.string.share_request, "share_request", enabled = !busy) { onRequest(RequestScenario.STANDARD) }
            if (!isLiveMode) {
                ActionButton(R.string.share_request_mdl, "share_request_mdl", enabled = !busy, secondary = true) { onRequest(RequestScenario.MDL) }
                ActionButton(R.string.share_request_ehic, "share_request_ehic", enabled = !busy, secondary = true) { onRequest(RequestScenario.EHIC) }
                ActionButton(R.string.full_browser_start, "browser_request", enabled = !busy, secondary = true) { onRequest(RequestScenario.BROWSER) }
            }
        }
        if (SYNTHETIC_UI && !isLiveMode) {
            SectionHeading(R.string.share_negative)
            InfoGroup {
                val examples = listOf(
                    RequestScenario.OUTSIDE_REGISTRATION to R.string.share_outside,
                    RequestScenario.EXCESSIVE_RETENTION to R.string.share_retention,
                    RequestScenario.DOWNGRADE to R.string.share_downgrade,
                    RequestScenario.UNTRUSTED to R.string.share_untrusted,
                )
                examples.forEach { (scenario, label) ->
                    ActionButton(label, "request_${scenario.name.lowercase(java.util.Locale.ROOT)}", enabled = !busy, secondary = true) {
                        onRequest(scenario)
                    }
                }
            }
        }
    }
}

@Composable
internal fun ConsentScreen(
    modifier: Modifier,
    request: DisclosureRequest.Consent,
    selected: Set<String>,
    busy: Boolean,
    onDeny: () -> Unit,
    onSelection: (Set<String>) -> Unit,
    onAllow: () -> Unit,
) {
    val policy = remember(request.id) { DisclosureSelection(request.claims.keys) }
    var moreDetails by rememberSaveable(request.id) { mutableStateOf(false) }
    val detailsState = stringResource(if (moreDetails) R.string.details_expanded else R.string.details_collapsed)
    val allSelected = request.claims.keys.isNotEmpty() && selected.containsAll(request.claims.keys)
    Column(modifier.fillMaxSize()) {
        ScreenContent(Modifier.weight(1f)) {
            ScreenHeading(R.string.consent_title, R.string.consent_review_intro)
            InfoGroup {
                Column(Modifier.testTag("disclosure_rp"), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        IconTile(R.drawable.ic_shield)
                        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Surface(
                                shape = RoundedCornerShape(999.dp),
                                color = MaterialTheme.colorScheme.secondaryContainer,
                                contentColor = MaterialTheme.colorScheme.onSecondaryContainer,
                            ) {
                                Text(
                                    stringResource(R.string.consent_badge),
                                    Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
                                    style = MaterialTheme.typography.labelSmall,
                                    fontWeight = FontWeight.SemiBold,
                                )
                            }
                            Text(
                                admittedLabel(request.relyingParty, disclosureRequesterLabel(request.relyingParty)),
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.Bold,
                            )
                        }
                    }
                }
                HorizontalDivider()
                ConsentFields(
                    first = {
                        InfoField(R.string.consent_purpose, admittedLabel(request.purpose, disclosurePurposeLabel(request.purpose)), "disclosure_purpose")
                    },
                    second = {
                        val retention = if (request.retentionSeconds == 0L) {
                            stringResource(R.string.consent_no_retention)
                        } else {
                            stringResource(R.string.consent_retention_seconds, request.retentionSeconds)
                        }
                        InfoField(R.string.consent_retention, retention, "disclosure_retention")
                    },
                )
                HorizontalDivider()
                Row(
                    Modifier.fillMaxWidth().testTag("disclosure_more_details").minimumTouch()
                        .clickable(role = Role.Button) { moreDetails = !moreDetails }
                        .semantics { stateDescription = detailsState },
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        stringResource(R.string.consent_more_details),
                        Modifier.weight(1f),
                        style = MaterialTheme.typography.labelLarge,
                        color = MaterialTheme.colorScheme.primary,
                        fontWeight = FontWeight.SemiBold,
                    )
                    WalletIcon(
                        R.drawable.ic_arrow_forward,
                        modifier = Modifier.size(16.dp).rotate(if (moreDetails) -90f else 90f),
                        tint = MaterialTheme.colorScheme.primary,
                    )
                }
                if (moreDetails) {
                    ConsentFields(
                        first = {
                            InfoField(R.string.consent_controller, admittedLabel(request.controller, disclosureControllerLabel(request.controller)), "disclosure_controller")
                        },
                        second = {
                            val recipients = request.recipients.map { admittedLabel(it, disclosureRequesterLabel(it)) }.joinToString()
                            InfoField(R.string.consent_recipients, recipients, "disclosure_recipients")
                        },
                    )
                    InfoField(R.string.consent_lawful, admittedLabel(request.lawfulBasis, disclosureLawfulBasisLabel(request.lawfulBasis)), "disclosure_lawful_basis")
                }
            }
            request.browser?.let { browser ->
                InfoGroup(Modifier.testTag("disclosure_browser_handoff")) {
                    InfoField(R.string.full_end_rp_scope, browser.relyingPartyClaims.map { claimName(it) }.joinToString())
                    HorizontalDivider()
                    SectionHeading(R.string.full_intermediary)
                    Text(admittedLabel(browser.intermediary.name, disclosureRequesterLabel(browser.intermediary.name)), Modifier.testTag("disclosure_intermediary"))
                    InfoField(R.string.full_browser_origin, browser.origin)
                    InfoField(R.string.consent_purpose, admittedLabel(browser.intermediaryPurpose, disclosurePurposeLabel(browser.intermediaryPurpose)))
                    InfoField(R.string.full_intermediary_scope, browser.intermediaryClaims.map { claimName(it) }.joinToString())
                }
            }
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(
                    Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    SectionHeading(R.string.consent_share_details)
                    if (request.claims.size > 1) {
                        TextButton(
                            onClick = {
                                if (!busy) onSelection(if (allSelected) emptySet() else request.claims.keys)
                            },
                            enabled = !busy,
                            modifier = Modifier.testTag("disclosure_select_all"),
                        ) {
                            Text(stringResource(if (allSelected) R.string.consent_clear_all else R.string.consent_select_all))
                        }
                    }
                }
                BodyText(R.string.consent_select)
                GroupSurface {
                    Column {
                        request.claims.entries.forEachIndexed { index, (id, value) ->
                            if (index > 0) HorizontalDivider(Modifier.padding(horizontal = 14.dp))
                            CheckRow(claimName(id), claimValue(id, value), id in selected, "disclosure_claim_$id", !busy) {
                                onSelection(if (it) selected + id else selected - id)
                            }
                        }
                    }
                }
            }
        }
        Surface(tonalElevation = 2.dp) {
            BoxWithConstraints(Modifier.fillMaxWidth().padding(horizontal = 20.dp, vertical = 8.dp)) {
                val allow = !busy && policy.allows(selected)
                if (maxWidth < 230.dp || LocalDensity.current.fontScale > 1.6f) {
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        ActionButton(R.string.consent_deny, "disclosure_deny", !busy, onClick = onDeny)
                        ActionButton(R.string.consent_allow, "disclosure_allow", allow, onClick = onAllow)
                    }
                } else Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    ActionButton(R.string.consent_deny, "disclosure_deny", !busy, modifier = Modifier.weight(1f), onClick = onDeny)
                    ActionButton(R.string.consent_allow, "disclosure_allow", allow, modifier = Modifier.weight(1f), onClick = onAllow)
                }
            }
        }
    }
}

@Composable
private fun admittedLabel(value: String, @StringRes label: Int?): String = label?.let { stringResource(it) } ?: value

@Composable
private fun ConsentFields(first: @Composable () -> Unit, second: @Composable () -> Unit) {
    BoxWithConstraints(Modifier.fillMaxWidth()) {
        if (maxWidth >= 300.dp && LocalDensity.current.fontScale <= 1.15f) {
            Row(horizontalArrangement = Arrangement.spacedBy(14.dp)) {
                Column(Modifier.weight(1f)) { first() }
                Column(Modifier.weight(1f)) { second() }
            }
        } else Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            first()
            second()
        }
    }
}

@Composable
internal fun CheckRow(
    title: String, subtitle: String, checked: Boolean, tag: String, enabled: Boolean = true, onChange: (Boolean) -> Unit,
) {
    Row(
        Modifier.fillMaxWidth().testTag(tag).minimumTouch()
            .toggleable(value = checked, enabled = enabled, role = Role.Checkbox, onValueChange = onChange)
            .padding(horizontal = 14.dp, vertical = 8.dp),
        horizontalArrangement = Arrangement.spacedBy(13.dp), verticalAlignment = Alignment.CenterVertically,
    ) {
        Checkbox(checked, null, enabled = enabled)
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.titleSmall)
            if (subtitle.isNotEmpty()) {
                Text(subtitle, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}

@Composable
internal fun PresentationResultScreen(modifier: Modifier, result: DisclosureResult, onDone: () -> Unit) {
    ScreenContent(modifier) {
        ScreenHeading(R.string.consent_result, R.string.consent_encrypted)
        InfoGroup { result.fields.forEach { Text(claimName(it), style = MaterialTheme.typography.bodyLarge) } }
        ActionButton(R.string.done, onClick = onDone)
    }
}

@Composable
internal fun PresentationRefusalScreen(
    modifier: Modifier,
    refusal: DisclosureRequest.Refusal,
    onReport: (() -> Unit)?,
    onIssue: (() -> Unit)? = null,
    onDone: () -> Unit,
) {
    val title = when (refusal.issue) {
        DisclosureIssue.DENIED -> R.string.refusal_denied_title
        DisclosureIssue.EXPIRED -> R.string.refusal_expired_title
        DisclosureIssue.PID_REQUIRED -> R.string.refusal_pid_title
        DisclosureIssue.MDL_REQUIRED -> R.string.refusal_mdl_title
        DisclosureIssue.EHIC_REQUIRED -> R.string.refusal_ehic_title
        else -> R.string.refusal_title
    }
    val body = when (refusal.issue) {
        DisclosureIssue.CORE_REFUSAL -> refusal.core?.label() ?: R.string.refusal_core
        else -> refusal.issue.label()
    }
    val reportAction = onReport.takeIf {
        refusal.issue in setOf(
            DisclosureIssue.OUTSIDE_REGISTRATION, DisclosureIssue.RETENTION_MISMATCH, DisclosureIssue.CORE_REFUSAL,
        )
    }
    val issueAction = onIssue.takeIf {
        refusal.issue in setOf(DisclosureIssue.PID_REQUIRED, DisclosureIssue.MDL_REQUIRED, DisclosureIssue.EHIC_REQUIRED)
    }
    val issueLabel = when (refusal.issue) {
        DisclosureIssue.MDL_REQUIRED -> R.string.mdl_issue
        DisclosureIssue.EHIC_REQUIRED -> R.string.ehic_issue
        else -> R.string.pid_issue
    }
    val issueTag = when (refusal.issue) {
        DisclosureIssue.MDL_REQUIRED -> "refusal_issue_mdl"
        DisclosureIssue.EHIC_REQUIRED -> "refusal_issue_ehic"
        else -> "refusal_issue_pid"
    }
    ScreenContent(modifier) {
        ScreenHeading(title, body)
        if (reportAction != null) {
            ActionButton(R.string.report_blocked, "report_blocked_request", onClick = reportAction)
        }
        if (issueAction != null) {
            ActionButton(issueLabel, issueTag, onClick = issueAction)
        }
        ActionButton(R.string.done, secondary = reportAction != null || issueAction != null, onClick = onDone)
    }
}

@Composable
internal fun SigningReviewScreen(
    modifier: Modifier, review: SigningReview, busy: Boolean, onCancel: () -> Unit, onAuthorize: () -> Unit,
) {
    val locale = if (LocalConfiguration.current.locales[0].language == "bg") WalletLocale.BG else WalletLocale.EN
    ScreenContent(modifier) {
        ScreenHeading(R.string.signing_title, R.string.signing_intro)
        InfoGroup {
            Row(Modifier.testTag("signing_document"), horizontalArrangement = Arrangement.spacedBy(12.dp),
                verticalAlignment = Alignment.CenterVertically) {
                IconTile(R.drawable.ic_documents)
                Column {
                    Text(admittedLabel(review.fileName, signingFileNameLabel(review.fileName)),
                        style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                }
            }
            HorizontalDivider()
            SectionHeading(R.string.signing_preview)
            Text(review.previewText.inLocale(locale), Modifier.testTag("signing_document_preview"),
                style = MaterialTheme.typography.bodyLarge)
        }
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            ActionButton(R.string.signing_authorize, "signing_authorize", !busy, onClick = onAuthorize)
            BodyText(R.string.signing_no_effect)
            ActionButton(R.string.cancel, "signing_cancel", !busy, secondary = true, onClick = onCancel)
        }
        TechnicalDetails("signing_technical_details") {
            Text(stringResource(R.string.signing_summary, review.fileSize), style = MaterialTheme.typography.bodySmall)
            InfoField(R.string.signing_digest, review.digest, "signing_digest")
            InfoField(R.string.signing_profile, "${review.profile} · ${review.format}", "signing_profile")
        }
    }
}

@Composable
internal fun SigningResultScreen(
    modifier: Modifier, receipt: SyntheticSigningReceipt?, failure: TypedValidationResult?, onDone: () -> Unit,
) {
    ScreenContent(modifier) {
        ScreenHeading(if (receipt == null) R.string.signing_failed else R.string.signing_complete,
            if (receipt == null) R.string.signing_failed_intro else R.string.signing_result_intro)
        InfoGroup {
            Text(stringResource((receipt?.validation ?: requireNotNull(failure)).label()), style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold)
        }
        ActionButton(R.string.done, onClick = onDone)
        if (receipt != null) TechnicalDetails("signing_result_technical_details") {
            InfoField(R.string.signed_pdf_digest, receipt.signedDocumentDigest)
        }
    }
}
