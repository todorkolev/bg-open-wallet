package bg.openwallet.wallet

import bg.openwallet.androidwallet.MdocRefusalReason
import android.app.KeyguardManager
import androidx.annotation.StringRes
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.sizeIn
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import bg.openwallet.wallet.gateway.*
import bg.openwallet.wallet.net.ConnectionMode
import bg.openwallet.wallet.proximity.ParsedEngagementUri
import bg.openwallet.wallet.proximity.ProximityUiHost
import bg.openwallet.wallet.proximity.RadioChannelStatus
import bg.openwallet.wallet.zkp.PredicateProofDetails
import java.text.NumberFormat
import java.util.Currency
import java.util.Locale

@Composable
internal fun PeerScreen(
    modifier: Modifier,
    actions: FullActions,
    state: PeerFlowState,
    proximityHost: ProximityUiHost = ProximityUiHost.NoOp,
    signingPrompt: PlatformSigningPrompt? = null,
) {
    val context = LocalContext.current
    val engagement = state.uri
    // Consent is only ever offered for a request whose ReaderAuth verified against trusted roots.
    val pendingIncoming = state.pendingIncomingRequest
        ?.takeIf { it.readerAuthVerified && !it.readerIdentity.isNullOrBlank() }
    val refusal = state.refusal
    val radioState by proximityHost.radioState.collectAsState()
    val confirmTitle = stringResource(R.string.full_peer_incoming_title)
    val confirmSubtitle = stringResource(R.string.full_peer_incoming_confirm_subtitle)
    DisposableEffect(Unit) {
        onDispose {
            proximityHost.onStopPresentation()
            proximityHost.onStopQrScan()
        }
    }
    Column(modifier) {
        ScreenContent(Modifier.weight(1f)) {
            ScreenHeading(R.string.full_peer, R.string.full_peer_intro)
            FullProblem(actions)
            if (engagement == null && !state.verifier) {
                InfoGroup {
                    ActionButton(R.string.full_peer_holder, "peer_holder", !actions.busy) {
                        state.result = null
                        proximityHost.onStopQrScan()
                        actions.run({ started ->
                            state.engagement = started
                            state.uri = started.qrUri
                            proximityHost.onStartHolderPresentation(started)
                        }) { startPeerHolder() }
                    }
                    ActionButton(
                        if (radioState.cameraStatus == RadioChannelStatus.ACTIVE) R.string.full_peer_stop_scan else R.string.full_peer_scan_qr,
                        "peer_qr_scan",
                        !actions.busy,
                        secondary = true,
                    ) {
                        if (radioState.cameraStatus == RadioChannelStatus.ACTIVE) {
                            proximityHost.onStopQrScan()
                        } else {
                            proximityHost.onTriggerQrScan { parsed ->
                                state.scannedEngagement = parsed
                            }
                        }
                    }
                    if (radioState.cameraStatus == RadioChannelStatus.ACTIVE) {
                        BodyText(R.string.full_peer_camera_scanning)
                    } else if (radioState.cameraStatus == RadioChannelStatus.UNAVAILABLE) {
                        BodyText(R.string.full_peer_camera_unavailable)
                    } else if (radioState.cameraStatus == RadioChannelStatus.PERMISSION_REQUIRED) {
                        BodyText(R.string.full_peer_radio_permission_required)
                    } else if (radioState.scannedUri != null) {
                        BodyText(R.string.full_peer_qr_scanned)
                    }
                    when (val scanned = state.scannedEngagement) {
                        is ParsedEngagementUri.MdocDeviceEngagement -> {
                            InfoGroup(Modifier.testTag("peer_scanned_mdoc")) {
                                SectionHeading(R.string.full_peer_scanned_mdoc)
                                BodyText(R.string.full_peer_qr_scanned)
                                ActionButton(R.string.full_peer_scanned_dismiss, "peer_scanned_dismiss", !actions.busy, secondary = true) {
                                    state.scannedEngagement = null
                                }
                            }
                        }
                        is ParsedEngagementUri.OpenId4VpRequest -> {
                            InfoGroup(Modifier.testTag("peer_scanned_openid4vp")) {
                                SectionHeading(R.string.full_peer_scanned_openid4vp)
                                InfoField(R.string.full_peer_scanned_client, scanned.clientId, "peer_scanned_client")
                                ActionButton(R.string.full_peer_scanned_dismiss, "peer_scanned_dismiss", !actions.busy, secondary = true) {
                                    state.scannedEngagement = null
                                }
                            }
                        }
                        null -> Unit
                    }
                    if (SYNTHETIC_UI) ActionButton(R.string.full_peer_verifier, "peer_verifier", !actions.busy, secondary = true) {
                        state.result = null
                        proximityHost.onStopQrScan()
                        state.verifier = true
                    }
                }
                if (state.result != null) {
                    InfoGroup {
                        SectionHeading(
                            if (state.result == true) R.string.full_peer_shared else R.string.full_denied,
                            Modifier.testTag("peer_result"),
                        )
                        BodyText(if (state.result == true) R.string.full_peer_shared_body else R.string.refusal_denied)
                    }
                }
            }
            if (refusal != null && pendingIncoming == null) {
                InfoGroup(Modifier.testTag("peer_incoming_refused")) {
                    SectionHeading(R.string.full_denied)
                    BodyText(proximityRefusalMessage(refusal))
                }
            }
            if (pendingIncoming != null) {
                InfoGroup(Modifier.testTag("peer_incoming_request")) {
                    SectionHeading(R.string.full_peer_incoming_title)
                    InfoField(
                        R.string.full_peer_incoming_reader,
                        pendingIncoming.readerIdentity?.takeIf { pendingIncoming.readerAuthVerified && it.isNotBlank() }
                            ?: stringResource(R.string.full_peer_incoming_unverified_reader),
                        "peer_incoming_reader",
                    )
                    InfoField(
                        R.string.full_peer_incoming_auth_status,
                        stringResource(
                            if (pendingIncoming.readerAuthVerified) {
                                R.string.full_peer_incoming_reader_verified
                            } else {
                                R.string.full_peer_incoming_reader_unverified
                            },
                        ),
                        "peer_incoming_auth_status",
                    )
                    InfoField(R.string.full_peer_incoming_doctype, pendingIncoming.docType, "peer_incoming_doctype")
                    InfoField(
                        R.string.claims_heading,
                        pendingIncoming.allElementIdentifiers.joinToString(", ").ifBlank {
                            stringResource(R.string.claim_age)
                        },
                        "peer_incoming_attributes",
                    )
                    BodyText(R.string.full_peer_incoming_consent_hint)
                }
            } else if (engagement != null) {
                InfoGroup {
                    InfoField(R.string.full_peer_role, stringResource(R.string.full_peer_verifier_role))
                    InfoField(R.string.consent_purpose, stringResource(R.string.full_peer_purpose))
                    InfoField(R.string.claims_heading, stringResource(R.string.claim_age), "peer_disclosed_claim")
                    EngagementModeToggle(state.engagementMode, proximityHost::onSelectEngagementMode)
                    BodyText(
                        if (state.engagementMode == bg.openwallet.wallet.proximity.EngagementMode.NFC) R.string.full_peer_nfc_hint
                        else R.string.full_peer_qr_hint,
                    )
                    val radioStatusLabel = when {
                        radioState.bleStatus == RadioChannelStatus.ACTIVE && radioState.nfcStatus == RadioChannelStatus.ACTIVE ->
                            R.string.full_peer_radio_active
                        radioState.nfcStatus == RadioChannelStatus.ACTIVE -> R.string.full_peer_radio_nfc_only
                        radioState.bleStatus == RadioChannelStatus.ACTIVE -> R.string.full_peer_radio_ble_only
                        radioState.bleStatus == RadioChannelStatus.PERMISSION_REQUIRED -> R.string.full_peer_radio_permission_required
                        else -> R.string.full_peer_radio_qr_only
                    }
                    Text(
                        stringResource(radioStatusLabel),
                        Modifier.testTag("peer_radio_status"),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    if (state.engagementMode == bg.openwallet.wallet.proximity.EngagementMode.QR) {
                        QrPresentation(engagement, Modifier.align(Alignment.CenterHorizontally))
                    }
                }
            }
            if (SYNTHETIC_UI && state.verifier) {
                InfoGroup {
                    SectionHeading(R.string.full_peer_verifier)
                    BodyText(R.string.full_peer_fixture)
                    if (state.result == true) {
                        InfoField(R.string.claim_age, stringResource(R.string.boolean_true), "peer_verified_claim")
                    }
                    PeerTrust.entries.forEach { trust ->
                        ActionButton(trust.label(), "peer_${trust.name.lowercase(Locale.ROOT)}", !actions.busy, secondary = trust != PeerTrust.CURRENT) {
                            state.result = null
                            actions.run({ state.result = it }) { simulatePeer(trust) }
                        }
                    }
                }
                ActionButton(R.string.full_peer_switch_mode, "peer_switch_mode", !actions.busy, secondary = true) {
                    state.verifier = false
                    state.result = null
                    actions.clearIssue()
                }
            }
        }
        if (pendingIncoming != null) EqualDecision("peer_incoming", !actions.busy, true,
            onDeny = {
                state.uri = null
                state.engagement = null
                state.pendingIncomingRequest = null
                proximityHost.onDenyIncomingRequest {
                    state.result = false
                }
            },
            onAllow = {
                val keyguard = context.getSystemService(KeyguardManager::class.java)
                if (keyguard?.isDeviceSecure != true) {
                    // A device screen lock is mandatory before any in-person release.
                    state.pendingIncomingRequest = null
                    proximityHost.onRefuseIncomingRequest(MdocRefusalReason.SCREEN_LOCK_REQUIRED)
                    state.result = false
                } else if (signingPrompt != null) {
                    signingPrompt.authenticateDevice(confirmTitle, confirmSubtitle) { outcome ->
                        if (outcome is DeviceAuthOutcome.Authenticated) {
                            proximityHost.onApproveIncomingRequest { shared ->
                                state.result = shared
                            }
                        }
                    }
                } else {
                    proximityHost.onApproveIncomingRequest { shared ->
                        state.result = shared
                    }
                }
            },
        ) else if (SYNTHETIC_UI && engagement != null) EqualDecision("peer", !actions.busy, true,
            onDeny = {
                state.uri = null
                state.engagement = null
                state.pendingIncomingRequest = null
                proximityHost.onStopPresentation()
                actions.run({ state.result = it }) { authorizePeerHolder(engagement, PeerTrust.CURRENT, false) }
            },
            onAllow = {
                state.uri = null
                state.engagement = null
                state.pendingIncomingRequest = null
                proximityHost.onStopPresentation()
                actions.run({ state.result = it }) { authorizePeerHolder(engagement, PeerTrust.CURRENT, true) }
            },
        )
    }
}

@Composable
private fun QrPresentation(uri: String, modifier: Modifier) {
    val matrix = remember(uri) { runCatching { EngagementQr.encode(uri) }.getOrNull() }
    if (matrix == null) {
        BodyText(R.string.full_peer_qr_unavailable)
        return
    }
    val description = stringResource(R.string.full_peer_qr)
    Canvas(modifier.sizeIn(maxWidth = 216.dp).fillMaxWidth().aspectRatio(1f).testTag("peer_mdoc_qr")
        .semantics { contentDescription = description }) {
        drawRect(Color.White)
        val unit = kotlin.math.floor(size.width / (matrix.size + 8))
        val origin = (size.width - unit * matrix.size) / 2
        matrix.forEachIndexed { y, row ->
            row.forEachIndexed { x, dark ->
                if (dark) drawRect(Color.Black, Offset(origin + x * unit, origin + y * unit), Size(unit, unit))
            }
        }
    }
}

@StringRes
private fun PeerTrust.label() = when (this) {
    PeerTrust.CURRENT -> R.string.full_peer_current
    PeerTrust.UNTRUSTED -> R.string.full_peer_untrusted
    PeerTrust.REVOKED -> R.string.full_peer_revoked
}

@Composable
internal fun PredicateScreen(
    modifier: Modifier,
    actions: FullActions,
    mode: ConnectionMode,
    state: PredicateFlowState,
    onDone: () -> Unit,
) {
    val active = state.request
    fun finish(allow: Boolean) {
        val id = active?.id ?: return
        state.request = null
        state.checked = false
        actions.run({
            state.result = it
            state.finished = true
        }) { finishAgePredicate(id, allow) }
    }
    Column(modifier) {
        ScreenContent(Modifier.weight(1f)) {
            ScreenHeading(R.string.full_predicate, R.string.full_predicate_intro)
            InfoGroup {
                BodyText(R.string.full_predicate_private)
                if (SYNTHETIC_UI && mode == ConnectionMode.DEMO) BodyText(R.string.full_predicate_demo)
            }
            FullProblem(actions)
            if (state.finished) {
                InfoGroup {
                    SectionHeading(
                        if (state.result != null) R.string.full_predicate_result else R.string.full_denied,
                        Modifier.testTag("predicate_result"),
                    )
                    BodyText(if (state.result != null) R.string.full_predicate_result_body else R.string.refusal_denied)
                }
            }
            state.result?.let { proof ->
                TechnicalDetails("predicate_technical_details") {
                    InfoField(R.string.full_predicate_engine, proof.engine)
                    InfoField(R.string.full_predicate_circuit_sha, proof.circuitSha256, "predicate_circuit_sha")
                    Text(stringResource(R.string.full_predicate_timing, proof.proveMillis, proof.verifyMillis))
                }
            }
            if (active == null) {
                if (state.finished) {
                    ActionButton(R.string.done, "predicate_done", onClick = onDone)
                }
                ActionButton(R.string.full_predicate_review, "predicate_review", !actions.busy, secondary = state.finished) {
                    state.result = null
                    state.finished = false
                    actions.run({ state.request = it }) { startAgePredicate() }
                }
            } else GroupSurface {
                CheckRow(stringResource(R.string.full_predicate_consent), "", state.checked, "predicate_checked", !actions.busy) { state.checked = it }
            }
        }
        if (active != null) EqualDecision("predicate", !actions.busy, state.checked, { finish(false) }, { finish(true) })
    }
}

@Composable
internal fun PaymentScreen(
    modifier: Modifier,
    signingPrompt: PlatformSigningPrompt,
    actions: FullActions,
    state: PaymentFlowState,
    onDone: () -> Unit,
) {
    val context = LocalContext.current
    val confirmTitle = stringResource(R.string.full_payment)
    val confirmSubtitle = stringResource(R.string.full_payment_device_subtitle)
    val pending = state.review

    DisposableEffect(Unit) {
        onDispose {
            state.awaitingDeviceAuth = false
            signingPrompt.cancelDeviceAuth()
        }
    }

    fun submitDeviceAuthorization(
        activeReview: PaymentReview,
        authKind: PaymentDeviceAuthKind,
        confirmedUnsigned: Boolean,
    ) {
        actions.run(
            onDone = {
                state.authorization = it
                state.review = null
                state.unsignedConfirmed = false
            },
            onProblem = { problem ->
                val reason = (problem as? FullFlowProblem.Operation)?.reason
                if (reason != FullIssue.MISSING_FACTOR && reason != FullIssue.UNSIGNED_CONFIRMATION_REQUIRED) {
                    state.review = null
                    state.unsignedConfirmed = false
                }
            },
        ) {
            confirmPaymentWithDevice(activeReview, authKind, confirmedUnsigned)
        }
    }

    fun start(scenario: PaymentScenario) {
        state.authorization = null
        state.accepted = false
        state.deviceLockRequired = false
        state.deviceConfirmCancelled = false
        actions.run({ state.review = it }) { startPayment(state.type, scenario) }
    }

    fun resetOutcome() {
        state.authorization = null
        state.accepted = false
        state.deviceLockRequired = false
        state.deviceConfirmCancelled = false
        actions.clearIssue()
    }

    Column(modifier.fillMaxSize()) {
        ScreenContent(Modifier.weight(1f), verticalSpacing = 14.dp) {
            ScreenHeading(R.string.full_payment, R.string.full_payment_intro)
            FullProblem(actions)
            if (state.deviceLockRequired) Notice(R.string.device_security_inactive, R.string.payment_device_lock_required, "payment_device_lock_notice")
            if (state.deviceConfirmCancelled) BodyText(R.string.payment_device_confirm_cancelled)
            val response = state.authorization
            if (response != null || state.accepted) {
                InfoGroup {
                    SectionHeading(R.string.full_payment_authenticated, Modifier.testTag("payment_auth_result"))
                    if (SYNTHETIC_UI) BodyText(R.string.full_payment_boundary)
                    if (SYNTHETIC_UI && state.accepted) BodyText(R.string.full_payment_simulated)
                }
                if (SYNTHETIC_UI && response != null) {
                    ActionButton(R.string.full_payment_simulate, "payment_simulate", !actions.busy) {
                        actions.run({
                            state.accepted = true
                            state.authorization = null
                        }) { acceptPayment(response, PaymentStatus.CURRENT) }
                    }
                }
                val waitingSimulate = SYNTHETIC_UI && response != null && !state.accepted
                ActionButton(R.string.done, "payment_done", !actions.busy, secondary = waitingSimulate, onClick = onDone)
                ActionButton(R.string.payment_new_transaction, "payment_new", !actions.busy, secondary = true) {
                    resetOutcome()
                }
            }
            if (pending == null && response == null && !state.accepted) {
                GroupSurface {
                    Column(Modifier.selectableGroup()) {
                        PaymentType.entries.forEachIndexed { index, candidate ->
                            if (index > 0) HorizontalDivider(Modifier.padding(horizontal = 14.dp))
                            RadioRow(
                                title = stringResource(candidate.label()),
                                selected = state.type == candidate,
                                tag = "payment_type_${candidate.name.lowercase(Locale.ROOT)}",
                                enabled = !actions.busy,
                            ) {
                                state.type = candidate
                                state.accepted = false
                            }
                        }
                    }
                }
                ActionButton(R.string.full_payment_review, "payment_review", !actions.busy) { start(PaymentScenario.SIGNED) }
                if (SYNTHETIC_UI) ActionButton(R.string.full_payment_unsigned, "payment_unsigned", !actions.busy, secondary = true) { start(PaymentScenario.UNSIGNED) }
                if (SYNTHETIC_UI) ActionButton(R.string.full_payment_invalid, "payment_bad_signature", !actions.busy, secondary = true) { start(PaymentScenario.INVALID_SIGNATURE) }
            } else if (pending != null) {
                InfoGroup {
                    SectionHeading(pending.type.label())
                    TransactionFields(pending.payload)
                }
                if (SYNTHETIC_UI) BodyText(R.string.full_payment_boundary)
                if (pending.unsigned) {
                    Notice(R.string.full_payment_unsigned, R.string.full_payment_warning, "payment_unsigned_warning")
                    GroupSurface {
                        CheckRow(
                            stringResource(R.string.full_payment_ack),
                            "",
                            state.unsignedConfirmed,
                            "payment_unsigned_confirm",
                            !state.awaitingDeviceAuth && !actions.busy,
                        ) {
                            state.unsignedConfirmed = it
                        }
                    }
                }
                InfoGroup(Modifier.testTag("payment_device_auth_info")) {
                    DetailRow(R.drawable.ic_lock, R.string.device_security_heading, R.string.full_payment_device_subtitle)
                }
                TechnicalDetails("payment_technical_details") {
                    InfoField(R.string.full_payload_id, pending.id, "payment_transaction_id")
                }
            }
        }
        if (pending != null) Surface(tonalElevation = 2.dp) {
            val canCancel = !state.awaitingDeviceAuth && !actions.busy
            val canConfirm = !state.awaitingDeviceAuth && !actions.busy && (!pending.unsigned || state.unsignedConfirmed)
            fun onCancelClick() {
                if (state.awaitingDeviceAuth || actions.busy) return
                state.unsignedConfirmed = false
                state.deviceLockRequired = false
                state.deviceConfirmCancelled = false
                actions.run({ state.review = null }) { cancelPayment(pending.id) }
            }
            fun onConfirmClick() {
                if (state.awaitingDeviceAuth || actions.busy) return
                val confirmedUnsigned = state.unsignedConfirmed
                if (pending.unsigned && !confirmedUnsigned) return
                state.deviceLockRequired = false
                state.deviceConfirmCancelled = false
                val keyguard = context.getSystemService(KeyguardManager::class.java)
                if (keyguard?.isDeviceSecure == true) {
                    state.awaitingDeviceAuth = true
                    signingPrompt.authenticateDevice(confirmTitle, confirmSubtitle) { outcome ->
                        state.awaitingDeviceAuth = false
                        val activeReview = state.review
                        when (outcome) {
                            is DeviceAuthOutcome.Authenticated -> {
                                if (activeReview != null) submitDeviceAuthorization(activeReview, outcome.kind, confirmedUnsigned)
                            }
                            DeviceAuthOutcome.LockScreenRequired -> {
                                if (SYNTHETIC_UI && activeReview != null) {
                                    submitDeviceAuthorization(activeReview, PaymentDeviceAuthKind.DEVICE_CREDENTIAL, confirmedUnsigned)
                                } else {
                                    state.deviceLockRequired = true
                                }
                            }
                            DeviceAuthOutcome.Cancelled -> {
                                if (activeReview != null) state.deviceConfirmCancelled = true
                            }
                        }
                    }
                } else if (SYNTHETIC_UI) {
                    // Seamless headless emulator fallback without a configured lock screen.
                    submitDeviceAuthorization(pending, PaymentDeviceAuthKind.DEVICE_CREDENTIAL, confirmedUnsigned)
                } else {
                    state.deviceLockRequired = true
                }
            }
            BoxWithConstraints(
                Modifier.fillMaxWidth().navigationBarsPadding().padding(horizontal = 20.dp, vertical = 8.dp),
            ) {
                if (maxWidth < 230.dp || LocalDensity.current.fontScale > 1.6f) {
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        ActionButton(R.string.cancel, "payment_cancel", canCancel, secondary = true, onClick = ::onCancelClick)
                        ActionButton(R.string.full_payment_confirm_device, "payment_authorize", canConfirm, onClick = ::onConfirmClick)
                    }
                } else Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    ActionButton(
                        R.string.cancel, "payment_cancel", canCancel, secondary = true,
                        modifier = Modifier.weight(1f), onClick = ::onCancelClick,
                    )
                    ActionButton(
                        R.string.full_payment_confirm_device, "payment_authorize", canConfirm,
                        modifier = Modifier.weight(1f), onClick = ::onConfirmClick,
                    )
                }
            }
        }
    }
}

@Composable
private fun TransactionFields(fields: Map<*, *>) {
    val amount = fields["amount"]?.toString()?.toBigDecimalOrNull()
    val currency = (fields["currency"] as? String)?.let { runCatching { Currency.getInstance(it) }.getOrNull() }
    val formatted = if (amount != null && currency != null) {
        NumberFormat.getCurrencyInstance(LocalConfiguration.current.locales[0]).apply {
            this.currency = currency
            minimumFractionDigits = currency.defaultFractionDigits.coerceAtLeast(0)
            maximumFractionDigits = maxOf(minimumFractionDigits, amount.stripTrailingZeros().scale())
        }.format(amount)
    } else null
    if (formatted != null) {
        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(16.dp),
            color = MaterialTheme.colorScheme.primaryContainer,
            contentColor = MaterialTheme.colorScheme.onPrimaryContainer,
        ) {
            Column(Modifier.padding(horizontal = 16.dp, vertical = 14.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(
                    stringResource(R.string.full_payload_amount),
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onPrimaryContainer.copy(alpha = 0.8f),
                )
                Text(
                    formatted,
                    Modifier.testTag("payment_amount"),
                    style = MaterialTheme.typography.headlineLarge,
                    fontWeight = FontWeight.Bold,
                )
            }
        }
    }
    fields["payee"]?.let { TransactionField("payee", it) }
    fields.forEach { (key, value) ->
        val name = key as? String ?: return@forEach
        if (name != "payee" && name != "transaction_id" && value != null && (formatted == null || name !in setOf("amount", "currency"))) {
            TransactionField(name, value)
        }
    }
}

@Composable
private fun TransactionField(key: String, value: Any) {
    val label = when (key) {
        "transaction_id" -> R.string.full_payload_id
        "payee" -> R.string.full_payload_payee
        "name", "legal_name" -> R.string.full_payload_name
        "id" -> R.string.full_payload_iban
        "amount" -> R.string.full_payload_amount
        "currency" -> R.string.full_payload_currency
        "service" -> R.string.full_payload_service
        "action" -> R.string.full_payload_action
        "aisp" -> R.string.full_payload_aisp
        "brand_name" -> R.string.full_payload_brand
        "domain_name" -> R.string.full_payload_domain
        "description" -> R.string.full_payload_description
        "reference_number" -> R.string.full_payload_reference
        "purpose" -> R.string.consent_purpose
        "recurrence" -> R.string.full_payload_recurrence
        "frequency" -> R.string.full_payload_frequency
        else -> R.string.full_payload_payment
    }
    if (value is Map<*, *>) {
        val payeeName = if (key == "payee") value["name"] as? String else null
        if (payeeName != null) {
            InfoField(label, transactionValue("name", payeeName), "payment_payee")
            TransactionFields(value.filterKeys { it != "name" })
            return
        }
        SectionHeading(label)
        TransactionFields(value)
    } else InfoField(label, transactionValue(key, value.toString()), "payment_$key")
}

@Composable
private fun transactionValue(key: String, value: String): String {
    val label = when {
        key == "action" && value == "new_device_login" -> R.string.payment_new_device_login
        key == "frequency" && value == "MNTH" -> R.string.payment_monthly
        else -> paymentFixtureLabel(key, value)
    }
    return label?.let { stringResource(it) } ?: value
}

@StringRes
private fun PaymentType.label() = when (this) {
    PaymentType.PAYMENT -> R.string.full_payment_transfer
    PaymentType.LOGIN_RISK -> R.string.full_payment_login
    PaymentType.ACCOUNT_ACCESS -> R.string.full_payment_account
    PaymentType.E_MANDATE -> R.string.full_payment_mandate
}

internal fun proximityRefusalMessage(reason: MdocRefusalReason): Int = when (reason) {
    MdocRefusalReason.READER_AUTH_ABSENT, MdocRefusalReason.READER_AUTH_INVALID -> R.string.full_peer_refused_reader_auth
    MdocRefusalReason.READER_TRUST_UNCONFIGURED -> R.string.full_peer_refused_trust_unconfigured
    MdocRefusalReason.CREDENTIAL_UNAVAILABLE, MdocRefusalReason.SIGNING_FAILED -> R.string.full_peer_refused_unavailable
    MdocRefusalReason.SCREEN_LOCK_REQUIRED -> R.string.full_peer_screen_lock_required
    MdocRefusalReason.MALFORMED, MdocRefusalReason.MULTIPLE_DOC_REQUESTS, MdocRefusalReason.INTENT_TO_RETAIN,
    MdocRefusalReason.DOCTYPE_MISMATCH, MdocRefusalReason.ELEMENT_NOT_AVAILABLE -> R.string.full_peer_refused_request
}

@Composable
private fun EngagementModeToggle(
    mode: bg.openwallet.wallet.proximity.EngagementMode,
    onSelect: (bg.openwallet.wallet.proximity.EngagementMode) -> Unit,
) {
    androidx.compose.foundation.layout.Row(
        Modifier.fillMaxWidth().testTag("peer_engagement_mode"),
        horizontalArrangement = androidx.compose.foundation.layout.Arrangement.spacedBy(8.dp),
    ) {
        for (option in bg.openwallet.wallet.proximity.EngagementMode.entries) {
            androidx.compose.material3.FilterChip(
                selected = mode == option,
                onClick = { onSelect(option) },
                label = {
                    Text(
                        stringResource(
                            if (option == bg.openwallet.wallet.proximity.EngagementMode.QR) R.string.full_peer_mode_qr
                            else R.string.full_peer_mode_nfc,
                        ),
                    )
                },
                modifier = Modifier.testTag("peer_engagement_${option.name.lowercase(java.util.Locale.ROOT)}"),
            )
        }
    }
}
