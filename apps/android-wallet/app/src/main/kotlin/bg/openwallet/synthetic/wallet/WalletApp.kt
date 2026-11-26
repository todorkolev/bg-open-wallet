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
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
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
import bg.openwallet.androidwallet.WalletLocale
import bg.openwallet.androidwallet.WalletUnitActivationState

private enum class WalletScreen(val tag: String, @StringRes val label: Int, @DrawableRes val icon: Int) {
    HOME("wallet_home", R.string.tab_home, R.drawable.ic_home),
    DOCUMENTS("wallet_documents", R.string.tab_documents, R.drawable.ic_documents),
    HISTORY("history_list", R.string.tab_history, R.drawable.ic_history),
    SETTINGS("wallet_settings", R.string.tab_settings, R.drawable.ic_settings),
    ACTIVATION("unit_activation", R.string.activation_title, R.drawable.ic_key),
}

private val tabs = WalletScreen.entries.filter { it != WalletScreen.ACTIVATION }
internal const val SYNTHETIC_BANNER = "SYNTHETIC TEST / NOT CERTIFIED"

@OptIn(ExperimentalComposeUiApi::class)
@Composable
internal fun WalletApp(
    session: WalletSession,
    locale: WalletLocale,
    captureAllowed: Boolean,
    onLocaleChange: (WalletLocale) -> Unit,
) {
    var screen by rememberSaveable { mutableStateOf(WalletScreen.HOME) }
    var activationOrigin by rememberSaveable { mutableStateOf(WalletScreen.HOME) }
    val projection = remember(locale) { ShellProjection(locale) }
    val screenState = rememberSaveableStateHolder()

    val cancelActivation = {
        session.cancelActivation()
        screen = activationOrigin
    }
    val openActivation = {
        activationOrigin = screen
        screenState.removeState(WalletScreen.ACTIVATION.name)
        screen = WalletScreen.ACTIVATION
    }
    BackHandler(enabled = screen != WalletScreen.HOME) {
        if (screen == WalletScreen.ACTIVATION) cancelActivation()
        else screen = WalletScreen.HOME
    }

    BoxWithConstraints(
        Modifier.fillMaxSize().semantics { testTagsAsResourceId = true },
    ) {
        val showTabs = screen != WalletScreen.ACTIVATION
        val showRail = maxWidth >= 600.dp && showTabs
        Scaffold(
            topBar = {
                WalletHeader(
                    projection = projection,
                    onBack = if (showTabs) null else cancelActivation,
                )
            },
            bottomBar = {
                if (showTabs && !showRail) {
                    NavigationBar(containerColor = MaterialTheme.colorScheme.surfaceContainerLow) {
                        tabs.forEach { destination ->
                            NavigationBarItem(
                                selected = screen == destination,
                                onClick = { screen = destination },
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
                                onClick = { screen = destination },
                                modifier = Modifier.testTag("${destination.tag}_tab"),
                                icon = { WalletIcon(destination.icon) },
                                label = { Text(stringResource(destination.label)) },
                            )
                        }
                    }
                }
                Box(Modifier.weight(1f), contentAlignment = Alignment.TopCenter) {
                    screenState.SaveableStateProvider(screen.name) {
                        val modifier = Modifier.widthIn(max = 620.dp).testTag(screen.tag)
                        when (screen) {
                            WalletScreen.HOME -> HomeScreen(modifier, projection, session.activationState, openActivation)
                            WalletScreen.DOCUMENTS -> DocumentsScreen(modifier, session.activationState, openActivation)
                            WalletScreen.HISTORY -> HistoryScreen(modifier, session.history, session.minimumRetention)
                            WalletScreen.SETTINGS -> SettingsScreen(modifier, locale, onLocaleChange, captureAllowed)
                            WalletScreen.ACTIVATION -> ActivationScreen(modifier, session, cancelActivation)
                        }
                    }
                }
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
                    Surface(
                        shape = CircleShape,
                        color = scheme.secondaryContainer,
                        contentColor = scheme.onSecondaryContainer,
                    ) {
                        Text(
                            stringResource(R.string.demo_mode),
                            Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
                            style = MaterialTheme.typography.labelMedium,
                        )
                    }
                }
                Surface(
                    modifier = Modifier.fillMaxWidth().testTag("synthetic_banner").semantics {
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
                                SYNTHETIC_BANNER,
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = FontWeight.Bold,
                            )
                            Text(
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
