package bg.openwallet.synthetic.wallet

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material3.Checkbox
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
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import bg.openwallet.androidwallet.AssuranceClaim
import bg.openwallet.androidwallet.OpenId4VpRejection
import bg.openwallet.androidwallet.SyntheticDeviceSigningClient
import bg.openwallet.androidwallet.SyntheticSigningReceipt
import bg.openwallet.androidwallet.TypedValidationResult
import bg.openwallet.synthetic.wallet.demo.*

@Composable
internal fun ShareRequestScreen(modifier: Modifier, browserOnly: Boolean = false, onRequest: (RequestScenario) -> Unit) {
    ScreenContent(modifier) {
        if (browserOnly) {
            ScreenHeading(R.string.full_browser, R.string.full_browser_intro)
            ActionButton(R.string.full_browser_start, "browser_request") { onRequest(RequestScenario.BROWSER) }
            ActionButton(R.string.full_browser_mismatch, "browser_mismatch", secondary = true) {
                onRequest(RequestScenario.INTERMEDIARY_MISMATCH)
            }
            return@ScreenContent
        }
        ScreenHeading(R.string.share_title, R.string.share_intro)
        ActionButton(R.string.share_request, "share_request") { onRequest(RequestScenario.STANDARD) }
        ActionButton(R.string.full_browser_start, "browser_request", secondary = true) { onRequest(RequestScenario.BROWSER) }
        SectionHeading(R.string.share_negative)
        InfoGroup {
            val examples = listOf(
                RequestScenario.OUTSIDE_REGISTRATION to R.string.share_outside,
                RequestScenario.EXCESSIVE_RETENTION to R.string.share_retention,
                RequestScenario.DOWNGRADE to R.string.share_downgrade,
                RequestScenario.UNTRUSTED to R.string.share_untrusted,
            )
            examples.forEach { (scenario, label) ->
                ActionButton(label, "request_${scenario.name.lowercase(java.util.Locale.ROOT)}", secondary = true) { onRequest(scenario) }
            }
        }
    }
}

@Composable
internal fun ConsentScreen(
    modifier: Modifier,
    request: DisclosureRequest.Consent,
    busy: Boolean,
    onDeny: () -> Unit,
    onAllow: (Set<String>) -> Unit,
) {
    var selected by remember(request.id) { mutableStateOf(emptySet<String>()) }
    val policy = remember(request.id) { DisclosureSelection(request.claims.keys) }
    Column(modifier.fillMaxSize()) {
        ScreenContent(Modifier.weight(1f)) {
            ScreenHeading(R.string.consent_title, R.string.consent_select)
            InfoGroup {
                Column(Modifier.testTag("disclosure_rp"), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        IconTile(R.drawable.ic_shield)
                        Column {
                            SectionHeading(R.string.consent_rp)
                            Text(stringResource(R.string.consent_badge), color = MaterialTheme.colorScheme.secondary,
                                style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.SemiBold)
                        }
                    }
                    Text(request.relyingParty, style = MaterialTheme.typography.bodyMedium)
                }
                HorizontalDivider()
                ConsentFields(
                    first = {
                        InfoField(R.string.consent_purpose, if (request.purpose == RP_PURPOSE)
                            stringResource(R.string.consent_purpose_value) else request.purpose, "disclosure_purpose")
                    },
                    second = {
                        InfoField(R.string.consent_controller, if (request.controller == RP_CONTROLLER)
                            stringResource(R.string.consent_controller_value) else request.controller, "disclosure_controller")
                    },
                )
                ConsentFields(
                    first = { InfoField(R.string.consent_recipients, request.recipients.joinToString(), "disclosure_recipients") },
                    second = {
                        InfoField(R.string.consent_retention, stringResource(R.string.consent_no_retention, request.retentionSeconds),
                            "disclosure_retention")
                    },
                )
                InfoField(R.string.consent_lawful, request.lawfulBasis, "disclosure_lawful_basis")
            }
            request.browser?.let { browser ->
                InfoGroup(Modifier.testTag("disclosure_browser_handoff")) {
                    InfoField(R.string.full_end_rp_scope, browser.relyingPartyClaims.map { claimName(it) }.joinToString())
                    HorizontalDivider()
                    SectionHeading(R.string.full_intermediary)
                    Text(browser.intermediary.name, Modifier.testTag("disclosure_intermediary"))
                    InfoField(R.string.full_browser_origin, browser.origin)
                    InfoField(R.string.consent_purpose, stringResource(R.string.full_intermediary_purpose))
                    InfoField(R.string.full_intermediary_scope, browser.intermediaryClaims.map { claimName(it) }.joinToString())
                }
            }
            GroupSurface {
                Column {
                    request.claims.entries.forEachIndexed { index, (id, value) ->
                        if (index > 0) HorizontalDivider(Modifier.padding(horizontal = 14.dp))
                        CheckRow(claimName(id), claimValue(value), id in selected, "disclosure_claim_$id", !busy) {
                            selected = if (it) selected + id else selected - id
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
                        ActionButton(R.string.consent_allow, "disclosure_allow", allow) { onAllow(selected) }
                    }
                } else Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    ActionButton(R.string.consent_deny, "disclosure_deny", !busy, modifier = Modifier.weight(1f), onClick = onDeny)
                    ActionButton(R.string.consent_allow, "disclosure_allow", allow, modifier = Modifier.weight(1f)) { onAllow(selected) }
                }
            }
        }
    }
}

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
    modifier: Modifier, refusal: DisclosureRequest.Refusal, onReport: (() -> Unit)?, onDone: () -> Unit,
) {
    val body = when (refusal.issue) {
        DisclosureIssue.OUTSIDE_REGISTRATION -> R.string.refusal_outside
        DisclosureIssue.RETENTION_MISMATCH -> R.string.refusal_retention
        DisclosureIssue.EXPIRED -> R.string.refusal_expired
        DisclosureIssue.DENIED -> R.string.refusal_denied
        DisclosureIssue.INTERMEDIARY_UNVERIFIED -> R.string.full_unverified_intermediary
        DisclosureIssue.PID_REQUIRED -> R.string.refusal_pid
        DisclosureIssue.CORE_REFUSAL -> when (refusal.core) {
            OpenId4VpRejection.RESPONSE_ENCRYPTION_DOWNGRADE -> R.string.refusal_downgrade
            OpenId4VpRejection.X5C_CHAIN_INVALID -> R.string.refusal_untrusted
            else -> R.string.refusal_core
        }
    }
    ScreenContent(modifier) {
        ScreenHeading(R.string.refusal_title, body)
        refusal.core?.let { Text(it.name, style = MaterialTheme.typography.labelMedium) }
        if (onReport != null && refusal.issue in setOf(
                DisclosureIssue.OUTSIDE_REGISTRATION, DisclosureIssue.RETENTION_MISMATCH, DisclosureIssue.CORE_REFUSAL,
            )) {
            ActionButton(R.string.report_blocked, "report_blocked_request", onClick = onReport)
        }
        ActionButton(R.string.done, secondary = true, onClick = onDone)
    }
}

@Composable
internal fun SigningReviewScreen(
    modifier: Modifier, review: SigningReview, busy: Boolean, onCancel: () -> Unit, onAuthorize: () -> Unit,
) {
    ScreenContent(modifier) {
        ScreenHeading(R.string.signing_title, R.string.signing_intro)
        InfoGroup {
            Row(Modifier.testTag("signing_document"), horizontalArrangement = Arrangement.spacedBy(12.dp),
                verticalAlignment = Alignment.CenterVertically) {
                IconTile(R.drawable.ic_documents)
                Column {
                    Text(DEMO_PDF_FILENAME, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                    Text(stringResource(R.string.signing_summary, review.fileSize), style = MaterialTheme.typography.bodySmall)
                }
            }
            HorizontalDivider()
            InfoField(R.string.signing_digest, review.digest, "signing_digest")
            InfoField(R.string.signing_profile, "${review.profile}\n${SyntheticDeviceSigningClient.PADES_PROFILE}\nAssuranceClaim.${AssuranceClaim.NONE}",
                "signing_profile")
        }
        BodyText(R.string.signing_no_effect)
        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            ActionButton(R.string.signing_authorize, "signing_authorize", !busy, onClick = onAuthorize)
            ActionButton(R.string.cancel, "signing_cancel", !busy, secondary = true, onClick = onCancel)
        }
    }
}

@Composable
internal fun SigningResultScreen(
    modifier: Modifier, receipt: SyntheticSigningReceipt?, failure: TypedValidationResult?, onDone: () -> Unit,
) {
    ScreenContent(modifier) {
        ScreenHeading(if (receipt == null) R.string.signing_failed else R.string.signing_complete,
            if (receipt == null) R.string.signing_no_effect else R.string.signing_result_intro)
        InfoGroup {
            Text(stringResource(R.string.synthetic_chip), style = MaterialTheme.typography.labelMedium)
            Text((receipt?.validation ?: requireNotNull(failure)).name, style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold)
            if (receipt != null) InfoField(R.string.signed_pdf_digest, receipt.signedDocumentDigest)
        }
        ActionButton(R.string.done, onClick = onDone)
    }
}
