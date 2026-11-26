package bg.openwallet.synthetic.wallet

import androidx.annotation.DrawableRes
import androidx.annotation.StringRes
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import bg.openwallet.androidwallet.LocalHistoryStore
import bg.openwallet.androidwallet.MinimumRetentionPolicy
import bg.openwallet.androidwallet.WalletUnitActivationState

@Composable
internal fun DocumentsScreen(modifier: Modifier, state: WalletUnitActivationState, onActivation: () -> Unit) {
    val locked = state != WalletUnitActivationState.OPERATIONAL
    ScreenContent(modifier) {
        ScreenHeading(R.string.tab_documents, R.string.documents_intro)
        GroupSurface {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(11.dp)) {
                IconTile(if (locked) R.drawable.ic_lock else R.drawable.ic_documents)
                SectionHeading(if (locked) R.string.documents_locked else R.string.documents_empty)
                BodyText(if (locked) R.string.documents_locked_body else R.string.documents_empty_body)
                if (locked) {
                    Button(
                        onClick = onActivation,
                        modifier = Modifier.heightIn(min = 48.dp).testTag("activation_start"),
                    ) {
                        Text(stringResource(R.string.activation_cta))
                    }
                }
            }
        }
        Column(verticalArrangement = Arrangement.spacedBy(9.dp)) {
            SectionHeading(R.string.document_types)
            GroupSurface {
                Column {
                    DetailRow(R.drawable.ic_documents, R.string.pid_title, R.string.pid_body)
                    HorizontalDivider()
                    DetailRow(R.drawable.ic_shield, R.string.poa_title, R.string.poa_body)
                }
            }
        }
    }
}

@Composable
internal fun HistoryScreen(modifier: Modifier, history: LocalHistoryStore, retention: MinimumRetentionPolicy) {
    val records = history.records()
    ScreenContent(modifier) {
        ScreenHeading(R.string.tab_history, R.string.history_intro)
        GroupSurface {
            Column(
                Modifier.padding(16.dp).semantics(mergeDescendants = true) { liveRegion = LiveRegionMode.Polite },
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                IconTile(R.drawable.ic_history)
                if (records.isEmpty()) {
                    SectionHeading(R.string.history_empty)
                    BodyText(R.string.history_empty_body)
                } else {
                    Text(
                        stringResource(R.string.history_record_count, records.size),
                        Modifier.semantics { heading() },
                        style = MaterialTheme.typography.titleMedium,
                    )
                }
            }
        }
        Column(Modifier.testTag("history_retention"), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            SectionHeading(R.string.history_retention)
            Text(
                when (retention) {
                    MinimumRetentionPolicy.Unknown -> stringResource(R.string.history_retention_unknown)
                    is MinimumRetentionPolicy.Pinned -> stringResource(R.string.history_retention_pinned, retention.seconds)
                },
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
internal fun ActivationScreen(modifier: Modifier, session: WalletSession, onCancel: () -> Unit) {
    val state = session.activationState
    val awaitingEvidence = session.awaitingActivationEvidence
    ScreenContent(modifier) {
        Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
            ScreenHeading(R.string.activation_title, R.string.activation_intro)
            StatusLabel(state, "activation_state")
        }
        if (awaitingEvidence) {
            ActivationNotice(
                R.drawable.ic_info,
                R.string.activation_pending_title,
                R.string.activation_pending_body,
            )
        } else {
            if (state == WalletUnitActivationState.CANCELLED_NON_OPERATIONAL) {
                BodyText(R.string.activation_cancelled_body)
            }
            Column(verticalArrangement = Arrangement.spacedBy(9.dp)) {
                SectionHeading(R.string.activation_requirements)
                GroupSurface {
                    Column {
                        DetailRow(R.drawable.ic_key, R.string.activation_keys_title, R.string.activation_keys_body)
                        HorizontalDivider()
                        DetailRow(R.drawable.ic_recovery, R.string.activation_recovery_title, R.string.activation_recovery_body)
                    }
                }
            }
        }
        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            if (!awaitingEvidence) {
                Button(
                    onClick = session::startActivation,
                    modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag("activation_start"),
                ) {
                    Text(
                        stringResource(
                            if (state == WalletUnitActivationState.CANCELLED_NON_OPERATIONAL) R.string.activation_retry
                            else R.string.activation_start,
                        ),
                    )
                }
            }
            OutlinedButton(
                onClick = onCancel,
                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag("activation_cancel"),
            ) {
                Text(stringResource(R.string.activation_cancel))
            }
        }
    }
}

@Composable
private fun ActivationNotice(@DrawableRes icon: Int, @StringRes title: Int, @StringRes body: Int) {
    GroupSurface(
        Modifier.testTag("activation_outcome").semantics(mergeDescendants = true) {
            liveRegion = LiveRegionMode.Polite
        },
    ) {
        DetailRow(icon, title, body)
    }
}
