package bg.openwallet.synthetic.wallet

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
import bg.openwallet.synthetic.wallet.gateway.*
import bg.openwallet.synthetic.wallet.net.ConnectionMode
import bg.openwallet.synthetic.wallet.zkp.PredicateProofDetails
import java.text.NumberFormat
import java.util.Currency
import java.util.Locale

@Composable
internal fun PeerScreen(modifier: Modifier, actions: FullActions) {
    var uri by remember { mutableStateOf<String?>(null) }
    var verifier by remember { mutableStateOf(false) }
    var result by remember { mutableStateOf<Boolean?>(null) }
    val engagement = uri
    Column(modifier) {
        ScreenContent(Modifier.weight(1f)) {
            ScreenHeading(R.string.full_peer, R.string.full_peer_intro)
            FullProblem(actions)
            if (engagement == null && !verifier) {
                InfoGroup {
                    ActionButton(R.string.full_peer_holder, "peer_holder", !actions.busy) {
                        result = null
                        actions.run({ uri = it.qrUri }) { startPeerHolder() }
                    }
                    if (SYNTHETIC_UI) ActionButton(R.string.full_peer_verifier, "peer_verifier", !actions.busy, secondary = true) {
                        result = null
                        verifier = true
                    }
                }
                if (result != null) {
                    InfoGroup {
                        SectionHeading(
                            if (result == true) R.string.full_peer_shared else R.string.full_denied,
                            Modifier.testTag("peer_result"),
                        )
                        BodyText(if (result == true) R.string.full_peer_shared_body else R.string.refusal_denied)
                    }
                }
            }
            if (engagement != null) {
                InfoGroup {
                    InfoField(R.string.full_peer_role, stringResource(R.string.full_peer_verifier_role))
                    InfoField(R.string.consent_purpose, stringResource(R.string.full_peer_purpose))
                    InfoField(R.string.claims_heading, stringResource(R.string.claim_age), "peer_disclosed_claim")
                    BodyText(R.string.full_peer_qr_hint)
                    QrPresentation(engagement, Modifier.align(Alignment.CenterHorizontally))
                }
            }
            if (SYNTHETIC_UI && verifier) {
                InfoGroup {
                    SectionHeading(R.string.full_peer_verifier)
                    BodyText(R.string.full_peer_fixture)
                    if (result == true) {
                        InfoField(R.string.claim_age, stringResource(R.string.boolean_true), "peer_verified_claim")
                    }
                    PeerTrust.entries.forEach { trust ->
                        ActionButton(trust.label(), "peer_${trust.name.lowercase(Locale.ROOT)}", !actions.busy, secondary = trust != PeerTrust.CURRENT) {
                            result = null
                            actions.run({ result = it }) { simulatePeer(trust) }
                        }
                    }
                }
                ActionButton(R.string.full_peer_switch_mode, "peer_switch_mode", !actions.busy, secondary = true) {
                    verifier = false
                    result = null
                    actions.clearIssue()
                }
            }
        }
        if (engagement != null) EqualDecision("peer", !actions.busy, true,
            onDeny = {
                uri = null
                actions.run({ result = it }) { authorizePeerHolder(engagement, PeerTrust.CURRENT, false) }
            },
            onAllow = {
                uri = null
                actions.run({ result = it }) { authorizePeerHolder(engagement, PeerTrust.CURRENT, true) }
            },
        )
    }
}

@Composable
private fun QrPresentation(uri: String, modifier: Modifier) {
    val matrix = remember(uri) { EngagementQr.encode(uri) }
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
    onDone: () -> Unit,
) {
    var request by remember { mutableStateOf<PredicateRequest?>(null) }
    var checked by remember { mutableStateOf(false) }
    var result by remember { mutableStateOf<PredicateProofDetails?>(null) }
    var finished by remember { mutableStateOf(false) }
    val active = request
    fun finish(allow: Boolean) {
        val id = active?.id ?: return
        request = null
        checked = false
        actions.run({
            result = it
            finished = true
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
            if (finished) {
                InfoGroup {
                    SectionHeading(
                        if (result != null) R.string.full_predicate_result else R.string.full_denied,
                        Modifier.testTag("predicate_result"),
                    )
                    BodyText(if (result != null) R.string.full_predicate_result_body else R.string.refusal_denied)
                }
            }
            result?.let { proof ->
                TechnicalDetails("predicate_technical_details") {
                    InfoField(R.string.full_predicate_engine, proof.engine)
                    InfoField(R.string.full_predicate_circuit_sha, proof.circuitSha256, "predicate_circuit_sha")
                    Text(stringResource(R.string.full_predicate_timing, proof.proveMillis, proof.verifyMillis))
                }
            }
            if (active == null) {
                if (finished) {
                    ActionButton(R.string.done, "predicate_done", onClick = onDone)
                }
                ActionButton(R.string.full_predicate_review, "predicate_review", !actions.busy, secondary = finished) {
                    result = null
                    finished = false
                    actions.run({ request = it }) { startAgePredicate() }
                }
            } else GroupSurface {
                CheckRow(stringResource(R.string.full_predicate_consent), "", checked, "predicate_checked", !actions.busy) { checked = it }
            }
        }
        if (active != null) EqualDecision("predicate", !actions.busy, checked, { finish(false) }, { finish(true) })
    }
}

@Composable
internal fun PaymentScreen(
    modifier: Modifier,
    signingPrompt: PlatformSigningPrompt,
    actions: FullActions,
    onDone: () -> Unit,
) {
    val context = LocalContext.current
    val confirmTitle = stringResource(R.string.full_payment)
    val confirmSubtitle = stringResource(R.string.full_payment_device_subtitle)
    var type by remember { mutableStateOf(PaymentType.PAYMENT) }
    var review by remember { mutableStateOf<PaymentReview?>(null) }
    var unsignedConfirmed by remember { mutableStateOf(false) }
    var awaitingDeviceAuth by remember { mutableStateOf(false) }
    var deviceLockRequired by remember { mutableStateOf(false) }
    var deviceConfirmCancelled by remember { mutableStateOf(false) }
    var authorization by remember { mutableStateOf<PaymentAuthorization?>(null) }
    var accepted by remember { mutableStateOf(false) }
    val pending = review

    DisposableEffect(Unit) {
        onDispose { signingPrompt.cancelDeviceAuth() }
    }

    fun submitDeviceAuthorization(
        activeReview: PaymentReview,
        authKind: PaymentDeviceAuthKind,
        confirmedUnsigned: Boolean,
    ) {
        actions.run(
            onDone = {
                authorization = it
                review = null
                unsignedConfirmed = false
            },
            onProblem = { problem ->
                val reason = (problem as? FullFlowProblem.Operation)?.reason
                if (reason != FullIssue.MISSING_FACTOR && reason != FullIssue.UNSIGNED_CONFIRMATION_REQUIRED) {
                    review = null
                    unsignedConfirmed = false
                }
            },
        ) {
            confirmPaymentWithDevice(activeReview, authKind, confirmedUnsigned)
        }
    }

    fun start(scenario: PaymentScenario) {
        authorization = null
        accepted = false
        deviceLockRequired = false
        deviceConfirmCancelled = false
        actions.run({ review = it }) { startPayment(type, scenario) }
    }

    fun resetOutcome() {
        authorization = null
        accepted = false
        deviceLockRequired = false
        deviceConfirmCancelled = false
        actions.clearIssue()
    }

    Column(modifier.fillMaxSize()) {
        ScreenContent(Modifier.weight(1f), verticalSpacing = 14.dp) {
            ScreenHeading(R.string.full_payment, R.string.full_payment_intro)
            FullProblem(actions)
            if (deviceLockRequired) Notice(R.string.device_security_inactive, R.string.payment_device_lock_required, "payment_device_lock_notice")
            if (deviceConfirmCancelled) BodyText(R.string.payment_device_confirm_cancelled)
            val response = authorization
            if (response != null || accepted) {
                InfoGroup {
                    SectionHeading(R.string.full_payment_authenticated, Modifier.testTag("payment_auth_result"))
                    if (SYNTHETIC_UI) BodyText(R.string.full_payment_boundary)
                    if (SYNTHETIC_UI && accepted) BodyText(R.string.full_payment_simulated)
                }
                if (SYNTHETIC_UI && response != null) {
                    ActionButton(R.string.full_payment_simulate, "payment_simulate", !actions.busy) {
                        actions.run({
                            accepted = true
                            authorization = null
                        }) { acceptPayment(response, PaymentStatus.CURRENT) }
                    }
                }
                val waitingSimulate = SYNTHETIC_UI && response != null && !accepted
                ActionButton(R.string.done, "payment_done", !actions.busy, secondary = waitingSimulate, onClick = onDone)
                ActionButton(R.string.payment_new_transaction, "payment_new", !actions.busy, secondary = true) {
                    resetOutcome()
                }
            }
            if (pending == null && response == null && !accepted) {
                GroupSurface {
                    Column(Modifier.selectableGroup()) {
                        PaymentType.entries.forEachIndexed { index, candidate ->
                            if (index > 0) HorizontalDivider(Modifier.padding(horizontal = 14.dp))
                            RadioRow(
                                title = stringResource(candidate.label()),
                                selected = type == candidate,
                                tag = "payment_type_${candidate.name.lowercase(Locale.ROOT)}",
                                enabled = !actions.busy,
                            ) {
                                type = candidate
                                accepted = false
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
                            unsignedConfirmed,
                            "payment_unsigned_confirm",
                            !awaitingDeviceAuth && !actions.busy,
                        ) {
                            unsignedConfirmed = it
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
            val canCancel = !awaitingDeviceAuth && !actions.busy
            val canConfirm = !awaitingDeviceAuth && !actions.busy && (!pending.unsigned || unsignedConfirmed)
            fun onCancelClick() {
                if (awaitingDeviceAuth || actions.busy) return
                unsignedConfirmed = false
                deviceLockRequired = false
                deviceConfirmCancelled = false
                actions.run({ review = null }) { cancelPayment(pending.id) }
            }
            fun onConfirmClick() {
                if (awaitingDeviceAuth || actions.busy) return
                val confirmedUnsigned = unsignedConfirmed
                if (pending.unsigned && !confirmedUnsigned) return
                deviceLockRequired = false
                deviceConfirmCancelled = false
                val keyguard = context.getSystemService(KeyguardManager::class.java)
                if (keyguard?.isDeviceSecure == true) {
                    awaitingDeviceAuth = true
                    signingPrompt.authenticateDevice(confirmTitle, confirmSubtitle) { outcome ->
                        awaitingDeviceAuth = false
                        val activeReview = review
                        when (outcome) {
                            is DeviceAuthOutcome.Authenticated -> {
                                if (activeReview != null) submitDeviceAuthorization(activeReview, outcome.kind, confirmedUnsigned)
                            }
                            DeviceAuthOutcome.LockScreenRequired -> {
                                if (SYNTHETIC_UI && activeReview != null) {
                                    submitDeviceAuthorization(activeReview, PaymentDeviceAuthKind.DEVICE_CREDENTIAL, confirmedUnsigned)
                                } else {
                                    deviceLockRequired = true
                                }
                            }
                            DeviceAuthOutcome.Cancelled -> {
                                if (activeReview != null) deviceConfirmCancelled = true
                            }
                        }
                    }
                } else if (SYNTHETIC_UI) {
                    // Seamless headless emulator fallback without a configured lock screen.
                    submitDeviceAuthorization(pending, PaymentDeviceAuthKind.DEVICE_CREDENTIAL, confirmedUnsigned)
                } else {
                    deviceLockRequired = true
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
