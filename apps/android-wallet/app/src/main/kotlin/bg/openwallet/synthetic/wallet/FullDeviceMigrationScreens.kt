package bg.openwallet.synthetic.wallet

import android.app.Activity
import android.app.KeyguardManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import bg.openwallet.androidwallet.*
import bg.openwallet.synthetic.wallet.gateway.*
import kotlinx.coroutines.launch

@Composable
internal fun SecondUnitScreen(
    modifier: Modifier,
    wallet: WalletSnapshot,
    actions: FullActions,
    state: SecondUnitFlowState,
    onMigration: () -> Unit,
) {
    ScreenContent(modifier) {
        ScreenHeading(R.string.full_device, R.string.full_device_intro)
        InfoGroup {
            SectionHeading(R.string.full_units)
            if (wallet.units.isEmpty()) BodyText(R.string.full_activation_required)
            else Text(stringResource(R.string.full_units_in_use, wallet.units.size))
        }
        if (state.enrolled) {
            Notice(R.string.full_device_enrolled_title, R.string.full_device_enrolled_body, "device_enrolled_notice")
        }
        FullProblem(actions)
        val pending = state.challenge
        if (pending == null) {
            if (wallet.units.size == 1) {
                ActionButton(R.string.full_device_enroll, "device_enroll", !actions.busy) {
                    state.enrolled = false
                    actions.run({ state.challenge = it }) { beginSecondUnit() }
                }
            }
        } else {
            InfoGroup {
                BodyText(R.string.full_recovery_required)
                ActionButton(R.string.full_device_recovery, "device_recovery", !actions.busy) {
                    actions.run({
                        state.challenge = null
                        state.enrolled = true
                    }) { enrollSecondUnit(pending, recoveryVerified = true) }
                }
                ActionButton(R.string.cancel, "device_recovery_cancel", !actions.busy, secondary = true) {
                    actions.run({ state.challenge = null }) { clearFullSession() }
                }
            }
        }
        if (wallet.units.isNotEmpty()) {
            GroupSurface {
                FullRow(R.string.full_migration, R.string.full_migration_intro, R.drawable.ic_recovery, "device_open_migration", onClick = onMigration)
            }
            TechnicalDetails("device_technical_details") {
                wallet.units.forEachIndexed { index, unit ->
                    Text(stringResource(R.string.full_unit_number, index + 1))
                    InfoField(R.string.full_unit_key, unit.keyId, "unit_key_${index + 1}")
                }
                if (SYNTHETIC_UI && pending == null && wallet.units.size >= 2) {
                    ActionButton(R.string.full_device_attempt_third, "device_enroll", !actions.busy, secondary = true) {
                        actions.run({ state.challenge = it }) { beginSecondUnit() }
                    }
                }
            }
        }
    }
}

@Composable
internal fun MigrationScreen(modifier: Modifier, actions: FullActions, journey: MigrationJourney) {
    val context = LocalContext.current
    val resolver = context.contentResolver
    val scope = rememberCoroutineScope()
    val exportFilename = stringResource(R.string.migration_filename)
    val digestClipboardLabel = stringResource(R.string.migration_expected_digest)
    val step = journey.step
    val documents = journey.documents.orEmpty()
    val choices = journey.choices
    val export = step as? MigrationStep.Exported
    val incoming = step as? MigrationStep.Importing
    val result = export?.result ?: incoming?.result
    var passphrase by remember { mutableStateOf("") }
    var confirmPassphrase by remember { mutableStateOf("") }
    var passphraseMismatch by remember { mutableStateOf(false) }
    var expectedDigest by remember { mutableStateOf("") }
    var digestCopied by remember(export?.packet) { mutableStateOf(false) }
    var saveStatus by remember(export?.packet) { mutableStateOf<Boolean?>(null) }
    var sameDeviceExpanded by remember(export?.packet) { mutableStateOf(false) }

    LaunchedEffect(Unit) {
        if (journey.documents == null) actions.run({ journey.documents = it }) { migrationDocuments() }
    }

    DisposableEffect(Unit) {
        onDispose {
            passphrase = ""
            confirmPassphrase = ""
        }
    }

    val authorize = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { response ->
        val confirming = journey.step as? MigrationStep.Confirming ?: return@rememberLauncherForActivityResult
        journey.transition(MigrationStep.Selecting)
        if (response.resultCode == Activity.RESULT_OK) {
            actions.run({ journey.transition(MigrationStep.Authorized(it)) }) { authorizeMigration(confirming.choices) }
        }
    }
    val save = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        val exported = journey.step as? MigrationStep.Exported
        if (uri != null && exported != null) {
            val copy = exported.packet.compact.copyOf()
            scope.launch {
                val ok = writeTo(resolver, uri, copy)
                if (journey.step === exported) {
                    saveStatus = ok
                    if (ok) journey.transition(exported.copy(saved = true))
                }
            }.invokeOnCompletion { copy.fill(0) }
        }
    }
    val load = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            journey.transition(MigrationStep.Importing(uri))
            expectedDigest = ""
            passphrase = ""
            confirmPassphrase = ""
            passphraseMismatch = false
        }
    }

    ScreenContent(modifier.imePadding()) {
        ScreenHeading(R.string.full_migration, R.string.full_migration_intro)
        Notice(R.string.full_migration_keys, R.string.full_migration_keys_excluded, "migration_key_exclusion")
        FullProblem(actions)
        if (journey.deviceLockRequired) BodyText(R.string.migration_device_lock_required)
        val token = (step as? MigrationStep.Authorized)?.token
        val local = export?.packet
        val file = incoming?.uri
        if (step is MigrationStep.Confirming) {
            BodyText(R.string.full_migration_reauth)
        } else if (step is MigrationStep.Selecting) {
            InfoGroup {
                SectionHeading(R.string.full_migration_selection)
                if (documents.isEmpty() && !actions.busy) BodyText(R.string.migration_no_documents)
                documents.forEachIndexed { index, document ->
                    if (index > 0) HorizontalDivider()
                    SectionHeading(document.kind.title())
                    if (document.kind == CredentialKind.MEMBERSHIP) {
                        val issuerText = migrationIssuerLabel(document)?.let { stringResource(it) } ?: document.issuerLabel
                        if (!issuerText.isNullOrBlank()) {
                            Text(issuerText, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                    val current = choices[document.id]
                    Column(Modifier.selectableGroup()) {
                        RadioRow(
                            title = stringResource(R.string.migration_skip),
                            selected = current == null,
                            tag = "migration_skip_${document.id}",
                            enabled = !actions.busy,
                        ) { journey.choices = choices - document.id }
                        RadioRow(
                            title = stringResource(R.string.migration_metadata_reissue),
                            selected = current == MigrationChoice.METADATA_AND_REISSUE,
                            tag = "migration_metadata_${document.id}",
                            enabled = !actions.busy,
                        ) { journey.choices = choices + (document.id to MigrationChoice.METADATA_AND_REISSUE) }
                        if (document.fullTransferAvailable) {
                            RadioRow(
                                title = stringResource(R.string.migration_full_transfer),
                                selected = current == MigrationChoice.FULL_TRANSFER,
                                tag = "migration_full_${document.id}",
                                enabled = !actions.busy,
                            ) { journey.choices = choices + (document.id to MigrationChoice.FULL_TRANSFER) }
                        }
                    }
                }
            }
            val title = stringResource(R.string.full_migration_reauth)
            if (documents.isNotEmpty()) {
                ActionButton(R.string.full_migration_reauth, "migration_reauth", !actions.busy && choices.isNotEmpty()) {
                    val prompt = migrationDevicePrompt(context.getSystemService(KeyguardManager::class.java), title)
                    journey.deviceLockRequired = prompt == null
                    if (prompt != null) {
                        journey.transition(MigrationStep.Confirming(choices.toMap()))
                        authorize.launch(prompt)
                    }
                }
            }
            ActionButton(R.string.full_migration_open, "migration_open", !actions.busy, secondary = documents.isNotEmpty()) {
                load.launch(arrayOf("*/*"))
            }
        } else if (result == null) {
            if (token != null) {
                PassphraseField(
                    value = passphrase,
                    onValueChange = { passphrase = it; passphraseMismatch = false },
                    tag = "migration_passphrase",
                    label = R.string.full_migration_passphrase,
                    enabled = !actions.busy,
                    imeAction = ImeAction.Next,
                )
                PassphraseField(
                    value = confirmPassphrase,
                    onValueChange = { confirmPassphrase = it; passphraseMismatch = false },
                    tag = "migration_passphrase_confirm",
                    label = R.string.passphrase_confirm_label,
                    enabled = !actions.busy,
                    isError = passphraseMismatch,
                    supportingError = R.string.passphrase_mismatch.takeIf { passphraseMismatch },
                    showCounter = false,
                    imeAction = ImeAction.Done,
                )
                val passphraseValid = isValidPassphrase(passphrase) && confirmPassphrase.isNotEmpty()
                ActionButton(R.string.full_migration_create, "migration_create", !actions.busy && passphraseValid) {
                    if (actions.busy) return@ActionButton
                    if (passphrase != confirmPassphrase) {
                        passphraseMismatch = true
                        confirmPassphrase = ""
                    } else {
                        val secret = passphrase.toCharArray()
                        passphrase = ""
                        confirmPassphrase = ""
                        passphraseMismatch = false
                        val launched = actions.run(
                            onDone = { journey.transition(MigrationStep.Exported(it)) },
                            onProblem = { problem ->
                                if (problem == FullFlowProblem.Operation(FullIssue.REAUTH_REQUIRED)) {
                                    journey.transition(MigrationStep.Selecting)
                                }
                            },
                        ) {
                            try {
                                exportMigration(token, secret)
                            } finally {
                                secret.fill('0')
                            }
                        }
                        if (!launched) secret.fill('0')
                    }
                }
            } else if (export != null && file == null) {
                val exportedPacket = export.packet
                InfoGroup {
                    BodyText(R.string.migration_digest_share)
                    Text(
                        stringResource(R.string.migration_expected_digest),
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    SelectionContainer {
                        Text(
                            exportedPacket.ownerLock.objectSha256,
                            Modifier.testTag("migration_export_digest"),
                            style = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
                        )
                    }
                    TextButton(
                        onClick = {
                            copySensitiveText(context, digestClipboardLabel, exportedPacket.ownerLock.objectSha256)
                            digestCopied = true
                        },
                        modifier = Modifier.testTag("migration_copy_digest"),
                    ) {
                        Text(stringResource(if (digestCopied) R.string.copied else R.string.copy))
                    }
                }
                ActionButton(R.string.full_migration_save, "migration_save", !actions.busy, secondary = export.saved) {
                    save.launch(exportFilename)
                }
                if (export.saved) BodyText(R.string.full_migration_saved)
                else SaveStatus(saveStatus)
                if (SYNTHETIC_UI) {
                    val stateText = stringResource(if (sameDeviceExpanded) R.string.details_expanded else R.string.details_collapsed)
                    GroupSurface {
                        Column {
                            Row(
                                Modifier.fillMaxWidth().testTag("migration_same_device_toggle").minimumTouch()
                                    .clickable(role = Role.Button) { sameDeviceExpanded = !sameDeviceExpanded }
                                    .semantics { stateDescription = stateText }
                                    .padding(horizontal = 16.dp, vertical = 8.dp),
                                horizontalArrangement = Arrangement.spacedBy(12.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(
                                    stringResource(R.string.migration_same_device_test),
                                    Modifier.weight(1f),
                                    style = MaterialTheme.typography.titleSmall,
                                )
                                WalletIcon(
                                    R.drawable.ic_arrow_forward,
                                    modifier = Modifier.size(18.dp).rotate(if (sameDeviceExpanded) -90f else 90f),
                                )
                            }
                            if (sameDeviceExpanded) {
                                HorizontalDivider(Modifier.padding(horizontal = 16.dp))
                                Column(
                                    Modifier.fillMaxWidth().padding(16.dp),
                                    verticalArrangement = Arrangement.spacedBy(12.dp),
                                ) {
                                    PassphraseField(
                                        value = passphrase,
                                        onValueChange = { passphrase = it },
                                        tag = "migration_passphrase",
                                        label = R.string.full_migration_passphrase,
                                        enabled = !actions.busy,
                                    )
                                    val passphraseValid = isValidPassphrase(passphrase)
                                    ActionButton(R.string.migration_import, "migration_import", !actions.busy && passphraseValid) {
                                        if (actions.busy) return@ActionButton
                                        val secret = passphrase.toCharArray()
                                        val compactCopy = exportedPacket.compact.copyOf()
                                        passphrase = ""
                                        val launched = actions.run({ imported ->
                                            if (journey.step === export) journey.transition(export.copy(result = imported))
                                        }) {
                                            try {
                                                compactCopy.inputStream().use {
                                                    importMigration(it, exportedPacket.ownerLock, secret)
                                                }
                                            } finally {
                                                secret.fill('0')
                                                compactCopy.fill(0)
                                            }
                                        }
                                        if (!launched) {
                                            secret.fill('0')
                                            compactCopy.fill(0)
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            } else if (incoming != null) {
                val importUri = incoming.uri
                val invalidHex = expectedDigest.isNotEmpty() && !expectedDigest.all {
                    it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F'
                }
                val digestValid = expectedDigest.length == 64 && !invalidHex
                OutlinedTextField(
                    value = expectedDigest,
                    onValueChange = { raw ->
                        expectedDigest = raw.trim().filter { !it.isWhitespace() }.take(64)
                    },
                    modifier = Modifier.fillMaxWidth().testTag("migration_expected_digest"),
                    label = { Text(stringResource(R.string.migration_expected_digest)) },
                    supportingText = {
                        Row(
                            Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                stringResource(
                                    if (invalidHex) R.string.migration_digest_invalid_hex else R.string.migration_digest_import,
                                ),
                            )
                            Text("${expectedDigest.length} / 64")
                        }
                    },
                    isError = invalidHex,
                    singleLine = true,
                    enabled = !actions.busy,
                    keyboardOptions = KeyboardOptions(
                        keyboardType = KeyboardType.Ascii,
                        autoCorrectEnabled = false,
                        imeAction = ImeAction.Next,
                    ),
                )
                PassphraseField(
                    value = passphrase,
                    onValueChange = { passphrase = it },
                    tag = "migration_passphrase",
                    label = R.string.full_migration_passphrase,
                    enabled = !actions.busy,
                )
                val passphraseValid = isValidPassphrase(passphrase)
                ActionButton(R.string.migration_import, "migration_import", !actions.busy && passphraseValid && digestValid) {
                    if (actions.busy) return@ActionButton
                    val digest = expectedDigest.lowercase(java.util.Locale.ROOT)
                    val secret = passphrase.toCharArray()
                    passphrase = ""
                    val launched = actions.run({ imported ->
                        journey.transition(incoming.copy(result = imported))
                    }) {
                        try {
                            val lock = MigrationOwnerLock(TS10_MIGRATION_PROFILE, ts10MigrationSchemaDigest, digest)
                            requireNotNull(resolver.openInputStream(importUri)).use { importMigration(it, lock, secret) }
                        } finally { secret.fill('0') }
                    }
                    if (!launched) secret.fill('0')
                }
            }
        }
        result?.let { imported ->
            InfoGroup {
                SectionHeading(R.string.migration_result, Modifier.testTag("migration_result"))
                BodyText(imported.disposition.label())
                imported.items.forEach { item ->
                    InfoField(item.disposition.label(), credentialTypeName(item.credentialType),
                        "migration_item_${item.position}")
                    item.reason?.let { BodyText(it.label()) }
                }
            }
        }
        if (token != null || local != null || file != null) {
            val isFinished = result != null || export?.saved == true
            ActionButton(
                if (isFinished) R.string.migration_done else R.string.cancel,
                "migration_reset",
                !actions.busy,
                secondary = !isFinished,
            ) {
                actions.run({ refreshed ->
                    journey.reset()
                    journey.documents = refreshed
                    expectedDigest = ""
                    passphrase = ""
                    confirmPassphrase = ""
                    passphraseMismatch = false
                    saveStatus = null
                }) {
                    clearFullSession()
                    migrationDocuments()
                }
            }
        }
    }
}

@Suppress("DEPRECATION")
private fun migrationDevicePrompt(keyguard: KeyguardManager?, title: String) =
    keyguard?.createConfirmDeviceCredentialIntent(title, null)

private fun MigrationDisposition.label() = when (this) {
    MigrationDisposition.PENDING -> R.string.migration_pending
    MigrationDisposition.SUCCESS -> R.string.migration_success
    MigrationDisposition.FAILURE -> R.string.migration_failure
}
