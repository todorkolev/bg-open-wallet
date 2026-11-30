package bg.openwallet.synthetic.wallet

import androidx.annotation.StringRes
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.sizeIn
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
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
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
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
                    SectionHeading(if (result == true) R.string.full_peer_shared else R.string.full_denied, Modifier.testTag("peer_result"))
                }
            }
            if (engagement != null) {
                InfoGroup {
                    InfoField(R.string.full_peer_role, stringResource(R.string.full_peer_verifier))
                    InfoField(R.string.consent_purpose, stringResource(R.string.full_peer_purpose))
                    InfoField(R.string.claims_heading, stringResource(R.string.claim_age), "peer_disclosed_claim")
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
internal fun PredicateScreen(modifier: Modifier, actions: FullActions, mode: ConnectionMode) {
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
            if (finished) SectionHeading(
                if (result != null) R.string.full_predicate_result else R.string.full_denied,
                Modifier.testTag("predicate_result"),
            )
            result?.let { proof ->
                TechnicalDetails("predicate_technical_details") {
                    InfoField(R.string.full_predicate_engine, proof.engine)
                    InfoField(R.string.full_predicate_circuit_sha, proof.circuitSha256, "predicate_circuit_sha")
                    Text(stringResource(R.string.full_predicate_timing, proof.proveMillis, proof.verifyMillis))
                }
            }
            if (active == null) {
                ActionButton(R.string.full_predicate_review, "predicate_review", !actions.busy) {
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
internal fun PaymentScreen(modifier: Modifier, actions: FullActions) {
    var type by remember { mutableStateOf(PaymentType.PAYMENT) }
    var review by remember { mutableStateOf<PaymentReview?>(null) }
    var possession by remember { mutableStateOf(false) }
    var unsignedConfirmed by remember { mutableStateOf(false) }
    var pin by remember { mutableStateOf("") }
    var authorization by remember { mutableStateOf<PaymentAuthorization?>(null) }
    var accepted by remember { mutableStateOf(false) }
    val pending = review
    fun start(scenario: PaymentScenario) {
        authorization = null
        accepted = false
        actions.run({ review = it }) { startPayment(type, scenario) }
    }
    Column(modifier.fillMaxSize()) {
        ScreenContent(Modifier.weight(1f), verticalSpacing = 14.dp) {
            ScreenHeading(R.string.full_payment, R.string.full_payment_intro)
            FullProblem(actions)
            val response = authorization
            if (response != null || accepted) {
                SectionHeading(R.string.full_payment_authenticated, Modifier.testTag("payment_auth_result"))
                BodyText(R.string.full_payment_boundary)
                if (SYNTHETIC_UI && accepted) BodyText(R.string.full_payment_simulated)
                else if (SYNTHETIC_UI && response != null) {
                    ActionButton(R.string.full_payment_simulate, "payment_simulate", !actions.busy) {
                        actions.run({
                            accepted = true
                            authorization = null
                        }) { acceptPayment(response, PaymentStatus.CURRENT) }
                    }
                }
            }
            if (pending == null && response == null) {
                GroupSurface {
                    Column {
                        PaymentType.entries.forEachIndexed { index, candidate ->
                            if (index > 0) HorizontalDivider(Modifier.padding(horizontal = 14.dp))
                            CheckRow(stringResource(candidate.label()), "", type == candidate,
                                "payment_type_${candidate.name.lowercase(Locale.ROOT)}", !actions.busy) {
                                if (it) type = candidate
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
                BodyText(R.string.full_payment_boundary)
                if (pending.unsigned) {
                    Notice(R.string.full_payment_unsigned, R.string.full_payment_warning, "payment_unsigned_warning")
                    GroupSurface {
                        CheckRow(stringResource(R.string.full_payment_ack), "", unsignedConfirmed, "payment_unsigned_confirm", !actions.busy) {
                            unsignedConfirmed = it
                        }
                    }
                }
                GroupSurface {
                    CheckRow(stringResource(R.string.full_payment_possession), "", possession, "payment_possession", !actions.busy) { possession = it }
                }
                androidx.compose.runtime.DisposableEffect(Unit) {
                    onDispose { pin = "" }
                }
                PaymentPinField(pin, { pin = it }, "payment_pin", enabled = !actions.busy)
            }
        }
        if (pending != null) Surface(tonalElevation = 2.dp) {
            Row(
                Modifier.fillMaxWidth().navigationBarsPadding().imePadding().padding(horizontal = 20.dp, vertical = 8.dp),
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                ActionButton(
                    R.string.full_payment_authorize, "payment_authorize",
                    enabled = !actions.busy && possession && pin.length == 6 && (!pending.unsigned || unsignedConfirmed),
                    modifier = Modifier.weight(1f),
                ) {
                    val supplied = pin.toCharArray()
                    pin = ""
                    val confirmedPossession = possession
                    val confirmedUnsigned = unsignedConfirmed
                    actions.run({
                        authorization = it
                        review = null
                        possession = false
                        unsignedConfirmed = false
                    }) {
                        try {
                            authorizePayment(pending, confirmedPossession, supplied, confirmedUnsigned)
                        } finally {
                            supplied.fill('0')
                        }
                    }
                }
                ActionButton(R.string.cancel, "payment_cancel", !actions.busy, secondary = true, modifier = Modifier.weight(1f)) {
                    pin = ""
                    possession = false
                    unsignedConfirmed = false
                    actions.run({ review = null }) { cancelPayment(pending.id) }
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
        if (name != "payee" && value != null && (formatted == null || name !in setOf("amount", "currency"))) {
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

@Composable
internal fun PaymentPinField(pin: String, onValue: (String) -> Unit, tag: String, enabled: Boolean = true) {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Row(
            Modifier.fillMaxWidth().padding(horizontal = 4.dp)
                .clearAndSetSemantics {},
            horizontalArrangement = Arrangement.spacedBy(10.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            repeat(6) { index ->
                val filled = index < pin.length
                Box(
                    Modifier
                        .size(14.dp)
                        .background(
                            if (filled) MaterialTheme.colorScheme.primary else Color.Transparent,
                            CircleShape,
                        )
                        .border(
                            1.5.dp,
                            if (filled) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.outline,
                            CircleShape,
                        ),
                )
            }
        }
        OutlinedTextField(pin, { if (it.length <= 6 && it.all { char -> char in '0'..'9' }) onValue(it) },
            modifier = Modifier.fillMaxWidth().testTag(tag),
            label = { Text(stringResource(R.string.full_pin)) },
            supportingText = paymentPinHint?.let { hint -> { Text(stringResource(R.string.full_pin_hint, hint)) } },
            visualTransformation = PasswordVisualTransformation(), singleLine = true, enabled = enabled,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword, autoCorrectEnabled = false),
        )
    }
}
