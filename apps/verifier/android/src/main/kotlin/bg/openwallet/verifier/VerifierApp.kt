package bg.openwallet.verifier

import androidx.activity.compose.BackHandler
import androidx.annotation.StringRes
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.only
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.testTagsAsResourceId
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import bg.openwallet.verifier.proximity.AgeCheckProfile
import bg.openwallet.verifier.proximity.CheckOutcome
import bg.openwallet.verifier.proximity.CompletedCheck
import bg.openwallet.verifier.proximity.ExchangeStage
import bg.openwallet.verifier.proximity.ProximityFixture
import bg.openwallet.verifier.proximity.RefusalCode
import bg.openwallet.verifier.proximity.VerifierRadioState
import bg.openwallet.verifier.proximity.VerifierRadioStatus

@OptIn(ExperimentalComposeUiApi::class)
@Composable
internal fun VerifierApp(
    session: VerifierSession,
    language: String,
    setLanguage: (String) -> Unit,
    radioState: VerifierRadioState = VerifierRadioState(),
    onStartRadioScan: () -> Unit = {},
    onStopRadioScan: () -> Unit = {},
    setup: VerifierSetupState = VerifierSetupState(),
    onImportTrustList: () -> Unit = {},
    onImportStatusBundle: () -> Unit = {},
    onExportReaderRequest: () -> Unit = {},
    onImportReaderCertificate: () -> Unit = {},
) {
    val screen by session.screen.collectAsState()
    val ageProfile by session.ageProfile.collectAsState()
    BackHandler(enabled = screen !is VerifierScreen.Home, onBack = session::reset)

    Scaffold(
        modifier = Modifier.fillMaxSize().semantics { testTagsAsResourceId = true },
        contentWindowInsets = WindowInsets(0, 0, 0, 0),
    ) { insets ->
        Column(Modifier.fillMaxSize().padding(insets), horizontalAlignment = Alignment.CenterHorizontally) {
            VerifierHeader(language, setLanguage)
            key(screen::class) {
                Column(
                    Modifier
                        .weight(1f)
                        .windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Horizontal + WindowInsetsSides.Bottom))
                        .widthIn(max = 600.dp)
                        .fillMaxWidth()
                        .verticalScroll(rememberScrollState())
                        .padding(horizontal = 24.dp, vertical = 24.dp),
                    verticalArrangement = Arrangement.spacedBy(20.dp),
                ) {
                    when (val page = screen) {
                        is VerifierScreen.Home -> Home(
                            fixture = page.fixture,
                            onSelect = session::select,
                            ageProfile = ageProfile,
                            onSelectAgeProfile = session::selectAgeProfile,
                            onStart = session::start,
                            setup = setup,
                            onImportTrustList = onImportTrustList,
                            onImportStatusBundle = onImportStatusBundle,
                            onExportReaderRequest = onExportReaderRequest,
                            onImportReaderCertificate = onImportReaderCertificate,
                        )
                        is VerifierScreen.Exchange -> Exchange(
                            screen = page,
                            radioState = radioState,
                            onStartRadioScan = onStartRadioScan,
                            onStopRadioScan = onStopRadioScan,
                            onExchange = session::exchange,
                            onBack = {
                                onStopRadioScan()
                                session.reset()
                            },
                        )
                        is VerifierScreen.Result -> Result(page.check, session::reset)
                    }
                }
            }
        }
    }
}

@Composable
private fun VerifierHeader(language: String, setLanguage: (String) -> Unit) {
    Surface(Modifier.fillMaxWidth(), color = VerifierNavy, contentColor = Color.White) {
        Column(
            Modifier
                .statusBarsPadding()
                .windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Horizontal))
                .padding(horizontal = 24.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(
                        stringResource(R.string.brand),
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold,
                    )
                    Surface(
                        shape = RoundedCornerShape(999.dp),
                        color = VerifierMint.copy(alpha = 0.2f),
                        contentColor = VerifierMint,
                    ) {
                        Text(
                            stringResource(R.string.verifier_role),
                            Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
                            style = MaterialTheme.typography.labelSmall,
                            fontWeight = FontWeight.SemiBold,
                        )
                    }
                }
                Row(Modifier.selectableGroup(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    LocaleOption("БГ", "bg", R.string.language_bg, language, setLanguage)
                    LocaleOption("EN", "en", R.string.language_en, language, setLanguage)
                }
            }
        }
    }
}

@Composable
private fun LocaleOption(
    label: String,
    value: String,
    @StringRes name: Int,
    language: String,
    setLanguage: (String) -> Unit,
) {
    val selected = language == value
    val description = stringResource(name)
    Box(
        Modifier.size(48.dp)
            .testTag("verifier_locale_$value")
            .selectable(selected, role = Role.RadioButton) { setLanguage(value) }
            .semantics { contentDescription = description },
        contentAlignment = Alignment.Center,
    ) {
        Surface(
            shape = MaterialTheme.shapes.small,
            color = if (selected) VerifierIce else VerifierNavy,
            contentColor = if (selected) VerifierNavy else VerifierIce,
            border = if (selected) null else BorderStroke(1.dp, VerifierIce.copy(alpha = 0.45f)),
        ) {
            Text(label, Modifier.padding(horizontal = 9.dp, vertical = 5.dp), style = MaterialTheme.typography.labelLarge)
        }
    }
}

@Composable
private fun Home(
    fixture: ProximityFixture,
    onSelect: (ProximityFixture) -> Unit,
    ageProfile: AgeCheckProfile,
    onSelectAgeProfile: (AgeCheckProfile) -> Unit,
    onStart: () -> Unit,
    setup: VerifierSetupState,
    onImportTrustList: () -> Unit,
    onImportStatusBundle: () -> Unit,
    onExportReaderRequest: () -> Unit,
    onImportReaderCertificate: () -> Unit,
) {
    Column(Modifier.fillMaxWidth().testTag("verifier_home"), verticalArrangement = Arrangement.spacedBy(22.dp)) {
        ScreenHeading(R.string.verifier_title, R.string.verifier_intro)
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            SectionHeading(R.string.profile)
            Surface(
                Modifier.fillMaxWidth(),
                shape = MaterialTheme.shapes.large,
                color = MaterialTheme.colorScheme.primaryContainer,
                contentColor = MaterialTheme.colorScheme.onPrimaryContainer,
            ) {
                Row(
                    Modifier.padding(18.dp),
                    horizontalArrangement = Arrangement.spacedBy(14.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Surface(
                        shape = RoundedCornerShape(14.dp),
                        color = VerifierNavy,
                        contentColor = VerifierMint,
                    ) {
                        Text(
                            stringResource(R.string.age_badge),
                            Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold,
                        )
                    }
                    Text(
                        stringResource(R.string.age_check),
                        Modifier.weight(1f),
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
            }
            Text(
                stringResource(R.string.data_limit),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                style = MaterialTheme.typography.bodyMedium,
            )
            // Which credential the wallet answers from: a dedicated age attestation or a PID instance.
            // Either way only age_over_18 is requested, with intentToRetain=false.
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                AgeCheckProfile.entries.forEach { option ->
                    val chosen = option == ageProfile
                    OutlinedButton(
                        onClick = { onSelectAgeProfile(option) },
                        modifier = Modifier.weight(1f).heightIn(min = 48.dp)
                            .testTag("verifier_profile_${option.name.lowercase(java.util.Locale.ROOT)}")
                            .semantics { selected = chosen },
                    ) {
                        if (chosen) Glyph(Symbol.CHECK, Modifier.size(18.dp), MaterialTheme.colorScheme.primary)
                        Text(stringResource(option.label()))
                    }
                }
            }
        }
        // The synthetic fixture picker exists only in debug builds; release builds never offer it.
        if (SyntheticDemo.enabled) {
            Surface(
                Modifier.fillMaxWidth(),
                shape = MaterialTheme.shapes.large,
                color = MaterialTheme.colorScheme.surfaceContainer,
            ) {
                Box(Modifier.padding(16.dp)) {
                    FixturePicker(fixture, onSelect)
                }
            }
        }
        Button(onStart, Modifier.fillMaxWidth().heightIn(min = 54.dp).testTag("verifier_start_age_check")) {
            Text(stringResource(R.string.start), style = MaterialTheme.typography.labelLarge)
        }
        SetupPanel(setup, onImportTrustList, onImportStatusBundle, onExportReaderRequest, onImportReaderCertificate)
    }
}

@OptIn(ExperimentalComposeUiApi::class)
@Composable
private fun FixturePicker(fixture: ProximityFixture, onSelect: (ProximityFixture) -> Unit) {
    var expanded by remember { mutableStateOf(false) }
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        SectionHeading(R.string.demo_scenario)
        Box {
            OutlinedButton(
                { expanded = true },
                Modifier.fillMaxWidth().heightIn(min = 52.dp).testTag("verifier_fixture_picker"),
                shape = MaterialTheme.shapes.medium,
            ) {
                Text(stringResource(fixture.label()), Modifier.weight(1f))
                Spacer(Modifier.width(8.dp))
                Glyph(Symbol.DOWN, Modifier.size(18.dp), MaterialTheme.colorScheme.primary)
            }
            DropdownMenu(
                expanded,
                onDismissRequest = { expanded = false },
                modifier = Modifier.semantics { testTagsAsResourceId = true },
            ) {
                ProximityFixture.entries.forEach { option ->
                    if (option == ProximityFixture.READER_AUTH_UNSET) {
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    }
                    DropdownMenuItem(
                        text = { Text(stringResource(option.label())) },
                        trailingIcon = if (fixture == option) {
                            { Glyph(Symbol.CHECK, Modifier.size(18.dp), MaterialTheme.colorScheme.primary) }
                        } else {
                            null
                        },
                        onClick = {
                            onSelect(option)
                            expanded = false
                        },
                        modifier = Modifier.testTag("verifier_fixture_${option.name.lowercase(java.util.Locale.ROOT)}").semantics {
                            selected = fixture == option
                        },
                    )
                }
            }
        }
    }
}

@Composable
private fun Exchange(
    screen: VerifierScreen.Exchange,
    radioState: VerifierRadioState,
    onStartRadioScan: () -> Unit,
    onStopRadioScan: () -> Unit,
    onExchange: () -> Unit,
    onBack: () -> Unit,
) {
    DisposableEffect(Unit) {
        onDispose { onStopRadioScan() }
    }
    Column(Modifier.fillMaxWidth().testTag("verifier_exchange"), verticalArrangement = Arrangement.spacedBy(20.dp)) {
        ScreenHeading(R.string.exchange_title, R.string.exchange_intro)
        if (SyntheticDemo.enabled) Surface(
            Modifier.fillMaxWidth(),
            shape = MaterialTheme.shapes.large,
            color = MaterialTheme.colorScheme.surfaceContainer,
        ) {
            Column(
                Modifier.padding(16.dp).semantics(mergeDescendants = true) {},
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                Text(
                    stringResource(R.string.selected_scenario),
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Text(
                    stringResource(screen.fixture.label()),
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                )
            }
        }
        if (screen.working) {
            Column(
                Modifier.fillMaxWidth().semantics { liveRegion = LiveRegionMode.Polite },
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Text(stringResource(R.string.exchange_working))
                LinearProgressIndicator(Modifier.fillMaxWidth())
            }
        } else {
            // The in-process synthetic exchange is a debug-only demo; release uses the radios only.
            if (SyntheticDemo.enabled) {
                Button(onExchange, Modifier.fillMaxWidth().heightIn(min = 54.dp).testTag("verifier_exchange_confirm")) {
                    Text(stringResource(R.string.exchange_start))
                }
            }
            OutlinedButton(
                onClick = if (radioState.scanningActive) onStopRadioScan else onStartRadioScan,
                modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp).testTag("verifier_radio_scan"),
            ) {
                Text(stringResource(if (radioState.scanningActive) R.string.radio_scan_stop else R.string.radio_scan_start))
            }
            if (radioState.scanningActive) {
                val statusLabel = when {
                    radioState.bleStatus == VerifierRadioStatus.CONNECTED -> R.string.radio_status_connected
                    radioState.nfcStatus == VerifierRadioStatus.SCANNING && radioState.bleStatus == VerifierRadioStatus.SCANNING ->
                        R.string.radio_status_scanning
                    radioState.bleStatus == VerifierRadioStatus.PERMISSION_REQUIRED -> R.string.radio_status_permission_required
                    else -> R.string.radio_status_unavailable
                }
                Text(
                    stringResource(statusLabel),
                    Modifier.testTag("verifier_radio_status"),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                radioState.cameraLabel()?.let { cameraLabel ->
                    Text(
                        stringResource(cameraLabel),
                        Modifier.testTag("verifier_camera_status"),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                if (radioState.handoverDetected) {
                    Text(
                        stringResource(R.string.radio_handover_detected),
                        Modifier.testTag("verifier_handover_detected"),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
            // A refusal from the live radio exchange (no reader key, holder declined, transport
            // failure) is always shown, even after scanning stopped, so the operator knows why.
            radioState.refusal?.let { code ->
                Surface(
                    Modifier.fillMaxWidth().testTag("verifier_radio_refusal"),
                    shape = MaterialTheme.shapes.large,
                    color = MaterialTheme.colorScheme.errorContainer,
                    contentColor = MaterialTheme.colorScheme.onErrorContainer,
                ) {
                    Column(
                        Modifier.padding(16.dp).semantics(mergeDescendants = true) { liveRegion = LiveRegionMode.Assertive },
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        Text(stringResource(R.string.refused), style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                        Text(stringResource(code.label()), style = MaterialTheme.typography.bodyMedium)
                    }
                }
            }
            TextButton(onBack, Modifier.heightIn(min = 48.dp)) { Text(stringResource(R.string.back)) }
        }
        ProtocolDetails(screen.stage)
    }
}

@Composable
private fun Result(check: CompletedCheck, onReset: () -> Unit) {
    val outcome = check.outcome
    val approved = outcome is CheckOutcome.Verified && outcome.ageOver18
    val refusal = outcome is CheckOutcome.Refused
    val (title, detail) = when (outcome) {
        is CheckOutcome.Refused -> R.string.refused to outcome.code.label()
        is CheckOutcome.Verified -> if (outcome.ageOver18) {
            R.string.adult_confirmed to R.string.adult_confirmed_detail
        } else {
            R.string.adult_unconfirmed to R.string.adult_unconfirmed_detail
        }
    }
    val titleText = stringResource(title)
    val colors = MaterialTheme.colorScheme
    val cardContainer = when {
        approved -> colors.secondaryContainer
        refusal -> colors.errorContainer
        else -> colors.tertiaryContainer
    }
    val cardContent = when {
        approved -> colors.onSecondaryContainer
        refusal -> colors.onErrorContainer
        else -> colors.onTertiaryContainer
    }
    Surface(
        Modifier.fillMaxWidth().testTag(if (refusal) "verifier_refusal" else "verifier_result")
            .semantics { liveRegion = LiveRegionMode.Polite },
        shape = MaterialTheme.shapes.extraLarge,
        color = cardContainer,
        contentColor = cardContent,
    ) {
        Column(Modifier.padding(22.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Surface(
                shape = CircleShape,
                color = cardContent.copy(alpha = 0.14f),
                contentColor = cardContent,
            ) {
                Box(Modifier.size(52.dp), contentAlignment = Alignment.Center) {
                    Glyph(
                        if (approved) Symbol.CHECK else if (refusal) Symbol.REFUSE else Symbol.MINUS,
                        Modifier.size(28.dp),
                        cardContent,
                    )
                }
            }
            Text(
                titleText,
                Modifier.semantics { heading() },
                style = MaterialTheme.typography.headlineSmall,
                fontWeight = FontWeight.Bold,
            )
            Text(stringResource(detail), style = MaterialTheme.typography.bodyMedium)
        }
    }
    val erasureContainer = if (check.sessionBytesErased) colors.surfaceContainerHigh else colors.errorContainer
    val erasureContent = if (check.sessionBytesErased) colors.onSurface else colors.onErrorContainer
    Surface(
        Modifier.fillMaxWidth().testTag("verifier_erasure_status").semantics { liveRegion = LiveRegionMode.Polite },
        shape = MaterialTheme.shapes.medium,
        color = erasureContainer,
        contentColor = erasureContent,
    ) {
        Row(
            Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
            horizontalArrangement = Arrangement.spacedBy(10.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Glyph(if (check.sessionBytesErased) Symbol.CHECK else Symbol.REFUSE, Modifier.size(20.dp), erasureContent)
            Text(
                stringResource(if (check.sessionBytesErased) R.string.erasure else R.string.erasure_failed),
                style = MaterialTheme.typography.labelLarge,
            )
        }
    }
    Button(onReset, Modifier.fillMaxWidth().heightIn(min = 54.dp).testTag("verifier_new_check")) {
        Text(stringResource(R.string.new_check))
    }
    ProtocolDetails(check.stage, outcome as? CheckOutcome.Refused)
}

@Composable
private fun ProtocolDetails(stage: ExchangeStage, refusal: CheckOutcome.Refused? = null) {
    var showDetails by remember { mutableStateOf(false) }
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        TextButton(
            onClick = { showDetails = !showDetails },
            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag("verifier_protocol_details"),
        ) {
            Text(stringResource(if (showDetails) R.string.hide_protocol_details else R.string.show_protocol_details))
        }
        if (showDetails) {
            Surface(shape = MaterialTheme.shapes.large, color = MaterialTheme.colorScheme.surfaceContainer) {
                Column(Modifier.fillMaxWidth().padding(18.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    ExchangeFacts(stage, refusal, isTerminal = refusal != null)
                }
            }
        }
    }
}

@Composable
private fun ExchangeFacts(
    stage: ExchangeStage,
    refusal: CheckOutcome.Refused? = null,
    isTerminal: Boolean = refusal != null,
) {
    val readerStatus = when {
        stage >= ExchangeStage.READER_AUTH_VERIFIED -> R.string.reader_verified
        refusal != null && refusal.code != RefusalCode.EXCHANGE_FAILED -> R.string.reader_refused
        isTerminal -> R.string.stage_not_reached
        else -> R.string.reader_waiting
    }
    Fact(
        R.string.engagement,
        when {
            stage >= ExchangeStage.ENGAGEMENT_PARSED -> R.string.engagement_parsed
            isTerminal -> R.string.stage_not_reached
            else -> R.string.engagement_waiting
        },
    )
    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
    Fact(
        R.string.session,
        when {
            stage >= ExchangeStage.SESSION_ESTABLISHED -> R.string.session_established
            isTerminal -> R.string.stage_not_reached
            else -> R.string.session_waiting
        },
    )
    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
    Fact(R.string.reader_auth, readerStatus)
}

@Composable
private fun Fact(@StringRes title: Int, @StringRes detail: Int) {
    Column(verticalArrangement = Arrangement.spacedBy(3.dp), modifier = Modifier.semantics(mergeDescendants = true) {}) {
        Text(stringResource(title), style = MaterialTheme.typography.titleSmall)
        Text(
            stringResource(detail),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
private fun ScreenHeading(@StringRes title: Int, @StringRes description: Int? = null) {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(
            stringResource(title),
            Modifier.semantics { heading() },
            style = MaterialTheme.typography.headlineMedium,
            fontWeight = FontWeight.SemiBold,
        )
        if (description != null) {
            Text(
                stringResource(description),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                style = MaterialTheme.typography.bodyLarge,
            )
        }
    }
}

@Composable
private fun SectionHeading(@StringRes text: Int) {
    Text(stringResource(text), Modifier.semantics { heading() }, style = MaterialTheme.typography.titleMedium)
}

private enum class Symbol { DOWN, CHECK, REFUSE, MINUS }

@Composable
private fun Glyph(symbol: Symbol, modifier: Modifier, color: Color) {
    Canvas(modifier) {
        val unit = size.minDimension / 24f
        fun line(x1: Int, y1: Int, x2: Int, y2: Int) {
            drawLine(color, Offset(x1 * unit, y1 * unit), Offset(x2 * unit, y2 * unit), 1.8f * unit, StrokeCap.Round)
        }
        when (symbol) {
            Symbol.DOWN -> { line(6, 9, 12, 15); line(12, 15, 18, 9) }
            Symbol.CHECK -> { line(4, 12, 9, 17); line(9, 17, 20, 6) }
            Symbol.REFUSE -> { line(6, 6, 18, 18); line(18, 6, 6, 18) }
            Symbol.MINUS -> line(5, 12, 19, 12)
        }
    }
}

@StringRes
private fun ProximityFixture.label() = when (this) {
    ProximityFixture.ADULT -> R.string.scenario_adult
    ProximityFixture.UNDER_18 -> R.string.scenario_underage
    ProximityFixture.READER_AUTH_UNSET -> R.string.scenario_unset
    ProximityFixture.NULL_CERTIFICATE -> R.string.scenario_null
    ProximityFixture.FOREIGN_ROOT -> R.string.scenario_foreign
    ProximityFixture.EXPIRED_CERTIFICATE -> R.string.scenario_expired
}

@StringRes
internal fun AgeCheckProfile.label(): Int = when (this) {
    AgeCheckProfile.AGE_VERIFICATION -> R.string.profile_age_attestation
    AgeCheckProfile.PID -> R.string.profile_pid
}

/** Camera/QR status for the live scan; `null` while the camera is idle. */
@StringRes
internal fun VerifierRadioState.cameraLabel(): Int? = when (cameraStatus) {
    VerifierRadioStatus.IDLE -> null
    VerifierRadioStatus.SCANNING, VerifierRadioStatus.CONNECTED -> R.string.radio_camera_scanning
    VerifierRadioStatus.PERMISSION_REQUIRED -> R.string.radio_camera_permission
    VerifierRadioStatus.UNAVAILABLE -> R.string.radio_camera_unavailable
}

@StringRes
internal fun RefusalCode.label(): Int = when (this) {
    RefusalCode.READER_AUTH_UNSET -> R.string.refusal_unset
    RefusalCode.READER_CERTIFICATE_MISSING -> R.string.refusal_missing
    RefusalCode.READER_CERTIFICATE_FOREIGN_ROOT -> R.string.refusal_foreign
    RefusalCode.READER_CERTIFICATE_EXPIRED -> R.string.refusal_expired
    RefusalCode.READER_CERTIFICATE_NOT_YET_VALID -> R.string.refusal_future
    RefusalCode.READER_CERTIFICATE_UNREGISTERED -> R.string.refusal_unregistered
    RefusalCode.READER_KEY_UNAVAILABLE -> R.string.refusal_no_key
    RefusalCode.READER_KEY_MISMATCH -> R.string.refusal_wrong_key
    RefusalCode.READER_AUTH_INVALID -> R.string.refusal_invalid
    RefusalCode.HOLDER_DECLINED -> R.string.refusal_holder_declined
    RefusalCode.CREDENTIAL_REVOKED -> R.string.refusal_revoked
    RefusalCode.CREDENTIAL_STATUS_UNKNOWN -> R.string.refusal_status_unknown
    RefusalCode.TRUST_UNCONFIGURED -> R.string.refusal_trust_unconfigured
    RefusalCode.EXCHANGE_FAILED -> R.string.refusal_exchange
}

/** Display-safe trust/provisioning status; only public configuration metadata is shown. */
internal data class VerifierSetupState(
    val trustListSequence: Long? = null,
    val trustListNextUpdate: String? = null,
    val readerValidUntil: String? = null,
    @StringRes val message: Int? = null,
)

@Composable
private fun SetupPanel(
    setup: VerifierSetupState,
    onImportTrustList: () -> Unit,
    onImportStatusBundle: () -> Unit,
    onExportReaderRequest: () -> Unit,
    onImportReaderCertificate: () -> Unit,
) {
    Surface(
        Modifier.fillMaxWidth().testTag("verifier_setup"),
        shape = MaterialTheme.shapes.large,
        color = MaterialTheme.colorScheme.surfaceContainer,
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            SectionHeading(R.string.setup_title)
            Text(
                if (setup.trustListSequence != null && setup.trustListNextUpdate != null) {
                    stringResource(R.string.setup_trust_loaded, setup.trustListSequence, setup.trustListNextUpdate)
                } else {
                    stringResource(R.string.setup_trust_missing)
                },
                Modifier.testTag("verifier_setup_trust"),
                style = MaterialTheme.typography.bodyMedium,
            )
            Text(
                setup.readerValidUntil?.let { stringResource(R.string.setup_reader_ready, it) }
                    ?: stringResource(R.string.setup_reader_missing),
                Modifier.testTag("verifier_setup_reader"),
                style = MaterialTheme.typography.bodyMedium,
            )
            setup.message?.let {
                Text(
                    stringResource(it),
                    Modifier.semantics { liveRegion = LiveRegionMode.Polite },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            OutlinedButton(onImportTrustList, Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag("verifier_import_trust_list")) {
                Text(stringResource(R.string.setup_import_trust))
            }
            OutlinedButton(onImportStatusBundle, Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag("verifier_import_status_bundle")) {
                Text(stringResource(R.string.setup_import_status))
            }
            OutlinedButton(onExportReaderRequest, Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag("verifier_export_csr")) {
                Text(stringResource(R.string.setup_export_request))
            }
            OutlinedButton(onImportReaderCertificate, Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag("verifier_import_reader")) {
                Text(stringResource(R.string.setup_import_reader))
            }
        }
    }
}
