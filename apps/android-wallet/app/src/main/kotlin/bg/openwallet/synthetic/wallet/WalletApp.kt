package bg.openwallet.synthetic.wallet

import androidx.activity.compose.BackHandler
import androidx.annotation.DrawableRes
import androidx.annotation.StringRes
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.only
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.testTagsAsResourceId
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import bg.openwallet.androidwallet.CriticalFlow
import bg.openwallet.androidwallet.WalletLocale
import bg.openwallet.androidwallet.WalletUnitActivationState
import bg.openwallet.androidwallet.TypedValidationResult
import bg.openwallet.synthetic.wallet.gateway.*
import bg.openwallet.synthetic.wallet.net.ConnectionMode

private enum class WalletScreen(val tag: String, @StringRes val label: Int, @DrawableRes val icon: Int) {
    HOME("wallet_home", R.string.tab_home, R.drawable.ic_home),
    DOCUMENTS("wallet_documents", R.string.tab_documents, R.drawable.ic_documents),
    HISTORY("history_list", R.string.tab_history, R.drawable.ic_history),
    SETTINGS("wallet_settings", R.string.tab_settings, R.drawable.ic_settings),
    ACTIVATION("unit_activation", R.string.activation_title, R.drawable.ic_key),
    ISSUE("wallet_issuance", R.string.add_document, R.drawable.ic_documents),
    DOCUMENT("credential_detail", R.string.document_detail, R.drawable.ic_documents),
    SHARE("presentation_requests", R.string.share_title, R.drawable.ic_share),
    CONSENT("disclosure_authorization", R.string.consent_title, R.drawable.ic_share),
    SHARED("presentation_result", R.string.consent_result, R.drawable.ic_share),
    REFUSAL("presentation_refusal", R.string.refusal_title, R.drawable.ic_shield_alert),
    SIGN("signing_review", R.string.signing_title, R.drawable.ic_sign),
    SIGNED("signing_result", R.string.signing_complete, R.drawable.ic_sign),
    HISTORY_DETAIL("history_detail", R.string.history_detail, R.drawable.ic_history),
    EXPORT("history_export_screen", R.string.history_export, R.drawable.ic_lock),
    QUARANTINE("history_quarantine", R.string.history_quarantine, R.drawable.ic_shield_alert),
    RIGHTS("rights_handoff", R.string.rights_title, R.drawable.ic_recovery),
    FULL_HUB("full_hub", R.string.full_title, R.drawable.ic_wallet),
    FULL_FLOW("full_flow", R.string.full_title, R.drawable.ic_wallet),
}

private val tabs = listOf(WalletScreen.HOME, WalletScreen.DOCUMENTS, WalletScreen.HISTORY, WalletScreen.SETTINGS)

@OptIn(ExperimentalComposeUiApi::class)
@Composable
internal fun WalletApp(
    session: WalletSession,
    locale: WalletLocale,
    @StringRes captureStatus: Int,
    onLocaleChange: (WalletLocale) -> Unit,
) {
    var screen by remember { mutableStateOf(WalletScreen.HOME) }
    var origin by remember { mutableStateOf(WalletScreen.HOME) }
    var detail by remember { mutableStateOf(CredentialKind.PID.name) }
    var fullDestination by remember { mutableStateOf(FullDestination.ISSUERS) }
    var fullReturn by remember { mutableStateOf(WalletScreen.FULL_HUB) }
    var activationReturn by remember { mutableStateOf<WalletScreen?>(null) }
    var migrationFromDevice by remember { mutableStateOf(false) }
    var shareFromFull by remember { mutableStateOf(false) }
    val sharePage = if (shareFromFull) WalletScreen.FULL_FLOW else WalletScreen.SHARE
    var recordId by remember { mutableStateOf<String?>(null) }
    var pid by remember { mutableStateOf<PidProgress?>(null) }
    var age by remember { mutableStateOf<ProofOfAgeResult?>(null) }
    var consent by remember { mutableStateOf<DisclosureRequest.Consent?>(null) }
    var refusal by remember { mutableStateOf<DisclosureRequest.Refusal?>(null) }
    var shared by remember { mutableStateOf<DisclosureResult?>(null) }
    var signing by remember { mutableStateOf<SigningReview?>(null) }
    var signed by remember { mutableStateOf<bg.openwallet.androidwallet.SyntheticSigningReceipt?>(null) }
    var signingFailure by remember { mutableStateOf<TypedValidationResult?>(null) }
    var blockedReportSubmitted by remember { mutableStateOf(false) }
    var handoffKind by remember { mutableStateOf(HandoffKind.SELF_CARE) }
    val projection = remember(locale) { ShellProjection(locale) }
    val wallet = session.wallet

    fun open(destination: WalletScreen) {
        if (session.busy) return
        if (screen in tabs) origin = screen
        screen = destination
    }
    fun openFull(destination: FullDestination, from: WalletScreen = WalletScreen.FULL_HUB) {
        if (session.busy) return
        migrationFromDevice = destination == FullDestination.MIGRATION && screen == WalletScreen.FULL_FLOW
        fullReturn = from
        shareFromFull = destination == FullDestination.BROWSER
        fullDestination = destination
        open(WalletScreen.FULL_FLOW)
    }
    fun showActivation() {
        activationReturn = if (screen == WalletScreen.FULL_HUB) screen else null
        open(WalletScreen.ACTIVATION)
    }
    fun showShare() {
        shareFromFull = false
        open(WalletScreen.SHARE)
    }
    fun request(scenario: RequestScenario) {
        session.run(onDone = { outcome: DisclosureRequest ->
            when (outcome) {
                is DisclosureRequest.Consent -> {
                    consent = outcome
                    screen = WalletScreen.CONSENT
                }
                is DisclosureRequest.Refusal -> {
                    refusal = outcome
                    blockedReportSubmitted = false
                    screen = WalletScreen.REFUSAL
                }
            }
        }) { requestDisclosure(scenario) }
    }
    fun rights(kind: HandoffKind) {
        handoffKind = kind
        open(WalletScreen.RIGHTS)
    }
    fun issue() {
        pid = null
        age = null
        open(WalletScreen.ISSUE)
    }
    fun openSigning() {
        val from = screen
        session.run(onDone = { review: SigningReview ->
            origin = from
            signing = review
            signed = null
            signingFailure = null
            screen = WalletScreen.SIGN
        }) { reviewSigning() }
    }
    fun deny() {
        val request = consent ?: return
        session.run(onDone = {
            consent = null
            refusal = DisclosureRequest.Refusal(DisclosureIssue.DENIED)
            screen = WalletScreen.REFUSAL
        }) { denyDisclosure(request.id) }
    }
    fun back() {
        if (session.busy) return
        when (screen) {
            WalletScreen.ACTIVATION -> {
                val destination = activationReturn ?: origin
                if (wallet?.activation?.receipt != null || wallet?.activation?.step == ActivationStep.DEVICE) screen = destination
                else session.run(onDone = { screen = destination }) { cancelActivation() }
            }
            WalletScreen.FULL_HUB -> screen = origin
            WalletScreen.FULL_FLOW -> session.run(onDone = {
                if (migrationFromDevice && fullDestination == FullDestination.MIGRATION) {
                    fullDestination = FullDestination.DEVICE
                    migrationFromDevice = false
                } else screen = fullReturn
            }) { full.clearFullSession() }
            WalletScreen.ISSUE -> session.run(onDone = { screen = origin }) { cancelPid() }
            WalletScreen.SIGN -> session.run(onDone = { screen = origin }) { cancelSigning() }
            WalletScreen.CONSENT -> deny()
            WalletScreen.REFUSAL, WalletScreen.SHARED -> screen = sharePage
            WalletScreen.RIGHTS -> screen = if (handoffKind == HandoffKind.BLOCKED_REQUEST) WalletScreen.REFUSAL else origin
            WalletScreen.HISTORY_DETAIL, WalletScreen.EXPORT, WalletScreen.QUARANTINE -> screen = WalletScreen.HISTORY
            WalletScreen.DOCUMENT -> screen = origin
            WalletScreen.SIGNED, WalletScreen.SHARE -> screen = origin
            else -> screen = WalletScreen.HOME
        }
    }
    BackHandler(enabled = screen != WalletScreen.HOME) { back() }

    BoxWithConstraints(
        Modifier.fillMaxSize().semantics { testTagsAsResourceId = true },
    ) {
        val showTabs = screen in tabs
        val showRail = maxWidth >= 600.dp && showTabs
        Scaffold(
            topBar = {
                WalletHeader(
                    projection = projection,
                    connectionMode = session.connectionMode,
                    onBack = if (showTabs) null else ::back,
                )
            },
            bottomBar = {
                if (showTabs && !showRail) {
                    NavigationBar(containerColor = MaterialTheme.colorScheme.surfaceContainerLow) {
                        tabs.forEach { destination ->
                            NavigationBarItem(
                                selected = screen == destination,
                                onClick = { if (!session.busy) screen = destination },
                                modifier = Modifier.testTag("${destination.tag}_tab"),
                                icon = { WalletIcon(destination.icon) },
                                label = { Text(stringResource(destination.label)) },
                            )
                        }
                    }
                }
            },
            contentWindowInsets = WindowInsets.safeDrawing,
        ) { insets ->
            Row(Modifier.fillMaxSize().padding(insets).consumeWindowInsets(insets)) {
                if (showRail) {
                    NavigationRail(containerColor = MaterialTheme.colorScheme.surfaceContainerLow) {
                        tabs.forEach { destination ->
                            NavigationRailItem(
                                selected = screen == destination,
                                onClick = { if (!session.busy) screen = destination },
                                modifier = Modifier.testTag("${destination.tag}_tab"),
                                icon = { WalletIcon(destination.icon) },
                                label = { Text(stringResource(destination.label)) },
                            )
                        }
                    }
                }
                Box(Modifier.weight(1f), contentAlignment = Alignment.TopCenter) {
                    Column(Modifier.fillMaxSize(), horizontalAlignment = Alignment.CenterHorizontally) {
                        if (session.busy) androidx.compose.material3.LinearProgressIndicator(Modifier.fillMaxWidth())
                        session.error?.let {
                            Text(
                                stringResource(it),
                                Modifier.fillMaxWidth().padding(horizontal = 20.dp, vertical = 8.dp).testTag("wallet_error")
                                    .semantics { liveRegion = LiveRegionMode.Assertive },
                                color = MaterialTheme.colorScheme.error,
                            )
                        }
                        val tag = if (screen == WalletScreen.FULL_FLOW) fullDestination.tag else screen.tag
                        val modifier = Modifier.weight(1f).widthIn(max = 620.dp).testTag(tag)
                        if (wallet == null) {
                            ScreenContent(modifier) {
                                if (session.busy) BodyText(R.string.loading_wallet)
                                else ActionButton(R.string.try_again, onClick = session::open)
                            }
                        } else androidx.compose.runtime.key(screen) {
                            when (screen) {
                                WalletScreen.HOME -> HomeScreen(
                                    modifier, projection, wallet, ::showActivation,
                                    ::issue, ::showShare, ::openSigning, { open(WalletScreen.FULL_HUB) },
                                    { detail = it; open(WalletScreen.DOCUMENT) },
                                    { flow ->
                                        when (flow) {
                                            CriticalFlow.UNIT_ACTIVATION -> showActivation()
                                            CriticalFlow.PID_ISSUANCE_ACTIVATION -> issue()
                                            CriticalFlow.ONLINE_AUTHORIZATION -> showShare()
                                            CriticalFlow.SYNTHETIC_SIGNING_VALIDATION -> openSigning()
                                            CriticalFlow.LOST_UNIT_REPLACEMENT, CriticalFlow.SELF_CARE_RECOVERY -> rights(HandoffKind.SELF_CARE)
                                            CriticalFlow.RIGHTS_SUPPORT_HANDOFF -> rights(HandoffKind.CONTROLLER)
                                            CriticalFlow.PROXIMITY_AUTHORIZATION -> openFull(FullDestination.PEER, screen)
                                        }
                                    },
                                )
                                WalletScreen.DOCUMENTS -> DocumentsScreen(
                                    modifier, wallet, ::showActivation, ::issue,
                                    { detail = it; open(WalletScreen.DOCUMENT) }, { open(WalletScreen.FULL_HUB) },
                                )
                                WalletScreen.DOCUMENT -> wallet.credentials.firstOrNull { it.id == detail }?.let { item ->
                                    CredentialDetailScreen(modifier, item) {
                                        session.run(onDone = { screen = origin }) { removeCredential(item.kind, item.id) }
                                    }
                                }
                                WalletScreen.ACTIVATION -> ActivationScreen(
                                    modifier, wallet.activation, session,
                                    { screen = activationReturn ?: WalletScreen.DOCUMENTS },
                                )
                                WalletScreen.ISSUE -> IssueScreen(
                                    modifier, wallet, session, pid, age, { pid = it }, { age = it },
                                    { screen = WalletScreen.DOCUMENTS },
                                )
                                WalletScreen.SHARE -> ShareRequestScreen(modifier, onRequest = ::request)
                                WalletScreen.FULL_HUB -> FullHub(modifier, wallet, ::showActivation) { openFull(it) }
                                WalletScreen.FULL_FLOW -> androidx.compose.runtime.key(fullDestination) {
                                    val actions = remember { FullActions(session) }
                                    when (fullDestination) {
                                        FullDestination.ISSUERS -> IssuerPicker(modifier, wallet, actions, session.connectionMode)
                                        FullDestination.PEER -> PeerScreen(modifier, actions)
                                        FullDestination.PREDICATE -> PredicateScreen(modifier, actions, session.connectionMode)
                                        FullDestination.PAYMENT -> PaymentScreen(modifier, actions)
                                        FullDestination.BROWSER -> ShareRequestScreen(modifier, browserOnly = true, onRequest = ::request)
                                        FullDestination.DEVICE -> SecondUnitScreen(modifier, wallet, actions) {
                                            openFull(FullDestination.MIGRATION, fullReturn)
                                        }
                                        FullDestination.MIGRATION -> MigrationScreen(modifier, actions)
                                    }
                                }
                                WalletScreen.CONSENT -> ConsentScreen(modifier, requireNotNull(consent), session.busy, ::deny) { selected ->
                                    val request = requireNotNull(consent)
                                    session.run(
                                        onFailure = { failure ->
                                            if (failure is DisclosureExpired) {
                                                consent = null
                                                refusal = DisclosureRequest.Refusal(DisclosureIssue.EXPIRED)
                                                screen = WalletScreen.REFUSAL
                                                true
                                            } else false
                                        },
                                        onDone = { result: DisclosureResult ->
                                            shared = result
                                            consent = null
                                            screen = WalletScreen.SHARED
                                        },
                                    ) { allowDisclosure(request.id, selected) }
                                }
                                WalletScreen.SHARED -> PresentationResultScreen(modifier, requireNotNull(shared)) {
                                    shared = null
                                    screen = if (shareFromFull) sharePage else origin
                                }
                                WalletScreen.REFUSAL -> PresentationRefusalScreen(modifier, requireNotNull(refusal),
                                    onReport = if (blockedReportSubmitted) null else { { rights(HandoffKind.BLOCKED_REQUEST) } },
                                    onDone = { screen = sharePage },
                                )
                                WalletScreen.SIGN -> SigningReviewScreen(modifier, requireNotNull(signing), session.busy, ::back) {
                                    val review = requireNotNull(signing)
                                    session.run(
                                        onFailure = { failure ->
                                            if (failure is SigningRejected) {
                                                signingFailure = failure.result
                                                screen = WalletScreen.SIGNED
                                                true
                                            } else false
                                        },
                                        onDone = { receipt: bg.openwallet.androidwallet.SyntheticSigningReceipt ->
                                            signed = receipt
                                            screen = WalletScreen.SIGNED
                                        },
                                    ) { sign(review.id) }
                                }
                                WalletScreen.SIGNED -> SigningResultScreen(modifier, signed, signingFailure, ::back)
                                WalletScreen.HISTORY -> HistoryScreen(
                                    modifier, wallet,
                                    onEntry = { recordId = it; open(WalletScreen.HISTORY_DETAIL) },
                                    onExport = { open(WalletScreen.EXPORT) },
                                    onQuarantine = { open(WalletScreen.QUARANTINE) },
                                )
                                WalletScreen.HISTORY_DETAIL -> wallet.history.firstOrNull {
                                    it.envelope.transactionIdentifier == recordId
                                }?.let { record ->
                                    HistoryDetailScreen(modifier, record) { warning ->
                                        session.run(onDone = { screen = WalletScreen.HISTORY }) {
                                            check(deleteHistory(record.envelope.transactionIdentifier, warning) ==
                                                bg.openwallet.androidwallet.HistoryDeletionOutcome.DELETED)
                                        }
                                    }
                                }
                                WalletScreen.EXPORT -> HistoryExportScreen(modifier, wallet.history, session)
                                WalletScreen.QUARANTINE -> HistoryQuarantineScreen(modifier, wallet, session)
                                WalletScreen.RIGHTS -> RightsScreen(modifier, session, handoffKind) {
                                    if (handoffKind == HandoffKind.BLOCKED_REQUEST) blockedReportSubmitted = true
                                }
                                WalletScreen.SETTINGS -> SettingsScreen(modifier, locale, onLocaleChange, captureStatus, session)
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun WalletHeader(projection: ShellProjection, connectionMode: ConnectionMode, onBack: (() -> Unit)?) {
    val scheme = MaterialTheme.colorScheme
    Surface(color = scheme.surface) {
        Box(
            modifier = Modifier.fillMaxWidth().windowInsetsPadding(
                WindowInsets.safeDrawing.only(WindowInsetsSides.Top + WindowInsetsSides.Horizontal),
            ),
            contentAlignment = Alignment.TopCenter,
        ) {
            Column(
                Modifier.widthIn(max = 620.dp).fillMaxWidth().padding(horizontal = 20.dp),
            ) {
                Row(
                    Modifier.fillMaxWidth().padding(vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    if (onBack != null) {
                        IconButton(onClick = onBack) {
                            WalletIcon(R.drawable.ic_arrow_back, stringResource(R.string.go_back))
                        }
                    } else {
                        Surface(shape = RoundedCornerShape(12.dp), color = WalletNavy, contentColor = WalletMint) {
                            Box(Modifier.size(40.dp), contentAlignment = Alignment.Center) {
                                WalletIcon(R.drawable.ic_wallet)
                            }
                        }
                    }
                    Text(
                        projection.title.text,
                        Modifier.weight(1f).testTag("wallet_title").clearAndSetSemantics {
                            contentDescription = projection.title.accessibleName
                            heading()
                        },
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.Bold,
                    )
                    Surface(
                        shape = CircleShape,
                        color = scheme.secondaryContainer,
                        contentColor = scheme.onSecondaryContainer,
                    ) {
                        Text(
                            stringResource(if (connectionMode == ConnectionMode.DEMO) R.string.demo_mode else R.string.connection_live_badge),
                            Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
                            style = MaterialTheme.typography.labelMedium,
                        )
                    }
                }
                Surface(
                    modifier = Modifier.fillMaxWidth().testTag(if (SYNTHETIC_UI) "synthetic_banner" else "wallet_build_status").semantics {
                        liveRegion = LiveRegionMode.Polite
                    },
                    shape = RoundedCornerShape(12.dp),
                    color = scheme.tertiaryContainer,
                    contentColor = scheme.onTertiaryContainer,
                ) {
                    Row(
                        Modifier.padding(horizontal = 12.dp, vertical = 9.dp),
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        WalletIcon(R.drawable.ic_shield_alert)
                        Column(verticalArrangement = Arrangement.spacedBy(1.dp)) {
                            Text(
                                BUILD_QUALIFICATION,
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = FontWeight.Bold,
                            )
                            if (SYNTHETIC_UI) Text(
                                projection.banner.text,
                                Modifier.clearAndSetSemantics { contentDescription = projection.banner.accessibleName },
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
internal fun WalletIcon(
    @DrawableRes icon: Int,
    description: String? = null,
    modifier: Modifier = Modifier,
    tint: Color = androidx.compose.material3.LocalContentColor.current,
) {
    Icon(painterResource(icon), description, modifier, tint)
}

@Composable
internal fun GroupSurface(modifier: Modifier = Modifier, content: @Composable () -> Unit) {
    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(20.dp),
        color = MaterialTheme.colorScheme.surfaceContainer,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        content = content,
    )
}

@StringRes
internal fun WalletUnitActivationState.label(): Int = when (this) {
    WalletUnitActivationState.INSTALLED -> R.string.state_installed
    WalletUnitActivationState.OPERATIONAL -> R.string.state_operational
    WalletUnitActivationState.CANCELLED_NON_OPERATIONAL -> R.string.state_cancelled
    WalletUnitActivationState.FAILED_NON_OPERATIONAL -> R.string.state_failed
}
