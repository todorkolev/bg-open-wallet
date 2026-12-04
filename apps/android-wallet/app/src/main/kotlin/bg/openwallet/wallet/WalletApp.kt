package bg.openwallet.wallet

import java.net.URI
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
import androidx.compose.runtime.LaunchedEffect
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
import bg.openwallet.wallet.gateway.*
import bg.openwallet.wallet.net.ConnectionMode
import bg.openwallet.wallet.proximity.ProximityUiHost

internal enum class WalletScreen(val tag: String, @StringRes val label: Int, @DrawableRes val icon: Int) {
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
    theme: ThemePreference,
    @StringRes captureStatus: Int,
    onLocaleChange: (WalletLocale) -> Unit,
    onThemeChange: (ThemePreference) -> Unit,
    proximityHost: ProximityUiHost = ProximityUiHost.NoOp,
    openCredentialAuthorization: (URI) -> Unit,
) = with(session.navigation) {
    val sharePage = if (shareFromFull) WalletScreen.FULL_FLOW else WalletScreen.SHARE
    val projection = remember(locale) { ShellProjection(locale) }
    val wallet = session.wallet
    var confirmCancelActivation by remember { mutableStateOf(false) }

    fun open(destination: WalletScreen) {
        if (session.busy) return
        session.clearError()
        if (screen in tabs) origin = screen
        screen = destination
    }
    fun openFull(destination: FullDestination, from: WalletScreen = WalletScreen.FULL_HUB) {
        if (session.busy) return
        migrationFromDevice = destination == FullDestination.MIGRATION && screen == WalletScreen.FULL_FLOW
        fullReturn = from
        shareFromFull = destination == FullDestination.BROWSER
        session.fullActions.clearIssue()
        when (destination) {
            FullDestination.ISSUERS -> session.issuerPicker.reset()
            FullDestination.PEER -> session.peer.reset()
            FullDestination.PREDICATE -> session.predicate.reset()
            FullDestination.PAYMENT -> session.payment.reset()
            FullDestination.DEVICE -> session.secondUnit.reset()
            FullDestination.MIGRATION -> session.migration.reset()
            FullDestination.BROWSER -> Unit
        }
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
                    session.transition(WalletJourney.Consent(outcome))
                    screen = WalletScreen.CONSENT
                }
                is DisclosureRequest.Refusal -> {
                    session.transition(WalletJourney.Refused(outcome))
                    screen = WalletScreen.REFUSAL
                }
            }
        }) { requestDisclosure(scenario) }
    }
    fun rights(kind: HandoffKind) {
        handoffKind = kind
        session.rights.reset()
        session.rights.start(kind)
        open(WalletScreen.RIGHTS)
    }
    fun issue() {
        pid = null
        mdl = null
        ehic = null
        age = null
        open(WalletScreen.ISSUE)
    }
    fun openSigning() {
        val from = screen
        session.run(onDone = { review: SigningReview ->
            origin = from
            session.transition(WalletJourney.Signing(review))
            screen = WalletScreen.SIGN
        }) { reviewSigning() }
    }
    fun deny() {
        val request = (session.journey as? WalletJourney.Consent)?.request ?: return
        session.run(onDone = {
            session.transition(WalletJourney.Refused(DisclosureRequest.Refusal(DisclosureIssue.DENIED)))
            screen = WalletScreen.REFUSAL
        }) { denyDisclosure(request.id) }
    }
    fun back() {
        if (session.busy) return
        session.clearError()
        when (screen) {
            WalletScreen.ACTIVATION -> {
                val destination = activationReturn ?: origin
                val act = wallet?.activation
                if (act?.state == WalletUnitActivationState.OPERATIONAL ||
                    act?.state == WalletUnitActivationState.CANCELLED_NON_OPERATIONAL ||
                    act?.issue == ActivationIssue.UNIT_REVOKED ||
                    act?.activationSubmitted == true ||
                    act?.step == ActivationStep.DEVICE) {
                    screen = destination
                } else {
                    confirmCancelActivation = true
                }
            }
            WalletScreen.FULL_HUB -> screen = origin
            WalletScreen.FULL_FLOW -> session.run(onDone = {
                session.migration.reset()
                session.fullActions.clearIssue()
                if (migrationFromDevice && fullDestination == FullDestination.MIGRATION) {
                    fullDestination = FullDestination.DEVICE
                    migrationFromDevice = false
                } else {
                    session.resetFullScreenStates()
                    screen = fullReturn
                }
            }) { full.clearFullSession() }
            WalletScreen.ISSUE -> session.run(onDone = { screen = origin }) { cancelPid() }
            WalletScreen.SIGN -> session.run(onDone = {
                session.transition(WalletJourney.Idle)
                screen = origin
            }) { cancelSigning() }
            WalletScreen.CONSENT -> deny()
            WalletScreen.REFUSAL, WalletScreen.SHARED -> {
                session.transition(WalletJourney.Idle)
                screen = sharePage
            }
            WalletScreen.RIGHTS -> {
                session.rights.reset()
                screen = if (handoffKind == HandoffKind.BLOCKED_REQUEST) WalletScreen.REFUSAL else origin
            }
            WalletScreen.HISTORY_DETAIL, WalletScreen.QUARANTINE -> screen = WalletScreen.HISTORY
            WalletScreen.EXPORT -> {
                session.historyExport.reset()
                screen = WalletScreen.HISTORY
            }
            WalletScreen.DOCUMENT -> screen = origin
            WalletScreen.SIGNED, WalletScreen.SHARE -> {
                session.transition(WalletJourney.Idle)
                screen = origin
            }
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
                    onBack = if (showTabs) null else ::back,
                )
            },
            bottomBar = {
                if (showTabs && !showRail) {
                    NavigationBar(containerColor = MaterialTheme.colorScheme.surfaceContainerLow) {
                        tabs.forEach { destination ->
                            NavigationBarItem(
                                selected = screen == destination,
                                onClick = {
                                    if (!session.busy) {
                                        session.clearError()
                                        screen = destination
                                    }
                                },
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
                                onClick = {
                                    if (!session.busy) {
                                        session.clearError()
                                        screen = destination
                                    }
                                },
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
                        if (screen == WalletScreen.SETTINGS) {
                            SettingsScreen(modifier, locale, onLocaleChange, theme, onThemeChange, captureStatus, session)
                        } else if (wallet == null) {
                            ScreenContent(modifier) {
                                if (session.busy) BodyText(R.string.loading_wallet)
                                else {
                                    ActionButton(R.string.try_again, onClick = session::open)
                                    ActionButton(R.string.tab_settings, "open_connection_settings", secondary = true) {
                                        session.clearError()
                                        screen = WalletScreen.SETTINGS
                                    }
                                }
                            }
                        } else androidx.compose.runtime.key(screen) {
                            when (screen) {
                                WalletScreen.HOME -> HomeScreen(
                                    modifier, projection, wallet, ::showActivation,
                                    ::issue, ::showShare, ::openSigning, { open(WalletScreen.FULL_HUB) },
                                    { openFull(FullDestination.PREDICATE, WalletScreen.HOME) },
                                    { detail = it; open(WalletScreen.DOCUMENT) },
                                    { recordId = it; open(WalletScreen.HISTORY_DETAIL) },
                                    {
                                        if (!session.busy) {
                                            session.clearError()
                                            screen = WalletScreen.HISTORY
                                        }
                                    },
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
                                WalletScreen.DOCUMENT -> {
                                    val item = wallet.credentials.firstOrNull { it.id == detail }
                                    if (item != null) {
                                        val ageCredential = wallet.credentials.firstOrNull { it.kind == CredentialKind.AGE }
                                        CredentialDetailScreen(
                                            modifier = modifier,
                                            item = item,
                                            ageCredential = ageCredential,
                                            busy = session.busy,
                                            onAgeCheck = { openFull(FullDestination.PREDICATE, WalletScreen.DOCUMENT) },
                                            onReplenishAge = if (session.canTriggerManualPoaReplenishment()) {
                                                { session.run { issueProofOfAge() } }
                                            } else {
                                                null
                                            },
                                            onDelete = {
                                                session.run(onDone = { screen = origin }) { removeCredential(item.kind, item.id) }
                                            },
                                        )
                                    } else {
                                        LaunchedEffect(detail) { screen = origin }
                                    }
                                }
                                WalletScreen.ACTIVATION -> ActivationScreen(
                                    modifier, wallet.activation, session,
                                    continueLabel = if (activationReturn == WalletScreen.FULL_HUB) R.string.activation_continue
                                        else R.string.activation_go_documents,
                                    onDocuments = {
                                        session.clearError()
                                        screen = activationReturn ?: WalletScreen.DOCUMENTS
                                    },
                                )
                                WalletScreen.ISSUE -> IssueScreen(
                                    modifier, wallet, session, pid, mdl, ehic, age,
                                    { pid = it }, { mdl = it }, { ehic = it }, { age = it },
                                    onDocuments = {
                                        session.clearError()
                                        screen = WalletScreen.DOCUMENTS
                                    },
                                    onIssuers = { openFull(FullDestination.ISSUERS, WalletScreen.ISSUE) },
                                    openAuthorization = openCredentialAuthorization,
                                )
                                WalletScreen.SHARE -> ShareRequestScreen(
                                    modifier,
                                    busy = session.busy,
                                    isLiveMode = session.connectionMode == ConnectionMode.LIVE,
                                    onRequest = ::request,
                                )
                                WalletScreen.FULL_HUB -> FullHub(
                                    modifier,
                                    wallet,
                                    isLiveMode = session.connectionMode == ConnectionMode.LIVE,
                                    onActivate = ::showActivation,
                                ) { openFull(it) }
                                WalletScreen.FULL_FLOW -> androidx.compose.runtime.key(fullDestination) {
                                    val actions = session.fullActions
                                    when (fullDestination) {
                                        FullDestination.ISSUERS -> IssuerPicker(
                                            modifier, wallet, actions, session.connectionMode, session.issuerPicker,
                                            onDocuments = {
                                                session.run(onDone = {
                                                    session.issuerPicker.reset()
                                                    session.fullActions.clearIssue()
                                                    screen = WalletScreen.DOCUMENTS
                                                }) { full.clearFullSession() }
                                            },
                                        )
                                        FullDestination.PEER -> PeerScreen(modifier, actions, session.peer, proximityHost, session.signingPrompt)
                                        FullDestination.PREDICATE -> PredicateScreen(modifier, actions, session.connectionMode, session.predicate, ::back)
                                        FullDestination.PAYMENT -> PaymentScreen(modifier, session.signingPrompt, actions, session.payment, ::back)
                                        FullDestination.BROWSER -> ShareRequestScreen(
                                            modifier,
                                            browserOnly = true,
                                            busy = session.busy,
                                            isLiveMode = session.connectionMode == ConnectionMode.LIVE,
                                            onRequest = ::request,
                                        )
                                        FullDestination.DEVICE -> SecondUnitScreen(modifier, wallet, actions, session.secondUnit) {
                                            openFull(FullDestination.MIGRATION, fullReturn)
                                        }
                                        FullDestination.MIGRATION -> MigrationScreen(modifier, actions, session.migration)
                                    }
                                }
                                WalletScreen.CONSENT -> {
                                    val pending = session.journey as? WalletJourney.Consent
                                    if (pending != null) {
                                        ConsentScreen(modifier, pending.request, pending.selected, session.busy, ::deny,
                                            onSelection = { session.transition(pending.copy(selected = it)) },
                                        ) {
                                            session.run(
                                                onFailure = { failure ->
                                                    if (failure is DisclosureExpired) {
                                                        session.transition(WalletJourney.Refused(DisclosureRequest.Refusal(DisclosureIssue.EXPIRED)))
                                                        screen = WalletScreen.REFUSAL
                                                        true
                                                    } else false
                                                },
                                                onDone = { result ->
                                                    session.transition(WalletJourney.Shared(result))
                                                    screen = WalletScreen.SHARED
                                                },
                                            ) { allowDisclosure(pending.request.id, pending.selected) }
                                        }
                                    } else {
                                        LaunchedEffect(session.journey) { screen = sharePage }
                                    }
                                }
                                WalletScreen.SHARED -> {
                                    val shared = session.journey as? WalletJourney.Shared
                                    if (shared != null) {
                                        PresentationResultScreen(modifier, shared.result) {
                                            session.transition(WalletJourney.Idle)
                                            screen = if (shareFromFull) sharePage else origin
                                        }
                                    } else {
                                        LaunchedEffect(session.journey) { screen = sharePage }
                                    }
                                }
                                WalletScreen.REFUSAL -> {
                                    val refusal = session.journey as? WalletJourney.Refused
                                    if (refusal != null) {
                                        PresentationRefusalScreen(modifier, refusal.request,
                                            onReport = if (refusal.reported) null else { { rights(HandoffKind.BLOCKED_REQUEST) } },
                                            onIssue = {
                                                session.transition(WalletJourney.Idle)
                                                issue()
                                            },
                                            onDone = {
                                                session.transition(WalletJourney.Idle)
                                                screen = sharePage
                                            },
                                        )
                                    } else {
                                        LaunchedEffect(session.journey) { screen = sharePage }
                                    }
                                }
                                WalletScreen.SIGN -> {
                                    val review = (session.journey as? WalletJourney.Signing)?.review
                                    if (review != null) {
                                        SigningReviewScreen(modifier, review, session.busy, ::back) {
                                            session.run(
                                                onFailure = { failure ->
                                                    if (failure is SigningRejected) {
                                                        session.transition(WalletJourney.SigningFailed(failure.result))
                                                        screen = WalletScreen.SIGNED
                                                        true
                                                    } else {
                                                        // A cancelled prompt can consume the staged review.
                                                        session.transition(WalletJourney.Idle)
                                                        screen = origin
                                                        false
                                                    }
                                                },
                                                onDone = { receipt ->
                                                    session.transition(WalletJourney.Signed(receipt))
                                                    screen = WalletScreen.SIGNED
                                                },
                                            ) { sign(review.id) }
                                        }
                                    } else {
                                        LaunchedEffect(session.journey) { screen = origin }
                                    }
                                }
                                WalletScreen.SIGNED -> when (val result = session.journey) {
                                    is WalletJourney.Signed -> SigningResultScreen(modifier, result.receipt, null, ::back)
                                    is WalletJourney.SigningFailed -> SigningResultScreen(modifier, null, result.result, ::back)
                                    else -> LaunchedEffect(result) { screen = origin }
                                }
                                WalletScreen.HISTORY -> HistoryScreen(
                                    modifier, wallet,
                                    onEntry = { recordId = it; open(WalletScreen.HISTORY_DETAIL) },
                                    onExport = {
                                        session.historyExport.reset()
                                        open(WalletScreen.EXPORT)
                                    },
                                    onQuarantine = { open(WalletScreen.QUARANTINE) },
                                )
                                WalletScreen.HISTORY_DETAIL -> {
                                    val record = wallet.history.firstOrNull {
                                        it.envelope.transactionIdentifier == recordId
                                    }
                                    if (record != null) {
                                        HistoryDetailScreen(modifier, record, session.busy) { warning ->
                                            session.run(onDone = { screen = WalletScreen.HISTORY }) {
                                                check(deleteHistory(record.envelope.transactionIdentifier, warning) ==
                                                    bg.openwallet.androidwallet.HistoryDeletionOutcome.DELETED)
                                            }
                                        }
                                    } else {
                                        LaunchedEffect(recordId) { screen = WalletScreen.HISTORY }
                                    }
                                }
                                WalletScreen.EXPORT -> HistoryExportScreen(modifier, wallet.history, session, ::back)
                                WalletScreen.QUARANTINE -> HistoryQuarantineScreen(modifier, wallet)
                                WalletScreen.RIGHTS -> RightsScreen(
                                    modifier, session, handoffKind,
                                    onSubmitted = {
                                        val refusal = session.journey as? WalletJourney.Refused
                                        if (handoffKind == HandoffKind.BLOCKED_REQUEST && refusal != null) {
                                            session.transition(refusal.copy(reported = true))
                                        }
                                    },
                                    onDone = ::back,
                                )
                                WalletScreen.SETTINGS -> Unit
                            }
                        }
                    }
                }
            }
        }
        if (confirmCancelActivation) {
            val destination = activationReturn ?: origin
            Confirmation(
                title = R.string.activation_cancel_title,
                body = R.string.activation_cancel_body,
                action = R.string.activation_cancel_confirm,
                tag = "activation_cancel_back_confirm",
                destructive = true,
                onDismiss = { confirmCancelActivation = false },
            ) {
                session.run(onDone = { screen = destination }) { cancelActivation() }
            }
        }
    }
}

@Composable
private fun WalletHeader(projection: ShellProjection, onBack: (() -> Unit)?) {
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
