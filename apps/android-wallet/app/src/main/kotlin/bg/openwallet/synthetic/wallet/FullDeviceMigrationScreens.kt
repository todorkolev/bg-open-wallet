package bg.openwallet.synthetic.wallet

import android.app.Activity
import android.app.KeyguardManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import bg.openwallet.androidwallet.*
import bg.openwallet.synthetic.wallet.gateway.*

@Composable
internal fun SecondUnitScreen(modifier: Modifier, wallet: WalletSnapshot, actions: FullActions, onMigration: () -> Unit) {
    var challenge by remember { mutableStateOf<String?>(null) }
    ScreenContent(modifier) {
        ScreenHeading(R.string.full_device, R.string.full_device_intro)
        InfoGroup {
            SectionHeading(R.string.full_units)
            if (wallet.units.isEmpty()) BodyText(R.string.full_activation_required)
            else Text(stringResource(R.string.full_units_in_use, wallet.units.size))
        }
        FullProblem(actions)
        val pending = challenge
        if (pending == null) {
            if (wallet.units.size < 2) {
                ActionButton(R.string.full_device_enroll, "device_enroll", !actions.busy) {
                    actions.run({ challenge = it }) { beginSecondUnit() }
                }
            }
        } else {
            InfoGroup {
                BodyText(R.string.full_recovery_required)
                ActionButton(R.string.full_device_recovery, "device_recovery", !actions.busy) {
                    actions.run({ challenge = null }) { enrollSecondUnit(pending, recoveryVerified = true) }
                }
                ActionButton(R.string.cancel, "device_recovery_cancel", !actions.busy, secondary = true) {
                    actions.run({ challenge = null }) { clearFullSession() }
                }
            }
        }
        GroupSurface {
            FullRow(R.string.full_migration, R.string.full_migration_intro, R.drawable.ic_recovery, "device_open_migration", onMigration)
        }
        if (wallet.units.isNotEmpty()) TechnicalDetails("device_technical_details") {
            wallet.units.forEachIndexed { index, unit ->
                Text(stringResource(R.string.full_unit_number, index + 1))
                InfoField(R.string.full_unit_key, unit.keyId, "unit_key_${index + 1}")
            }
            if (SYNTHETIC_UI && pending == null && wallet.units.size >= 2) {
                ActionButton(R.string.full_device_attempt_third, "device_enroll", !actions.busy, secondary = true) {
                    actions.run({ challenge = it }) { beginSecondUnit() }
                }
            }
        }
    }
}

@Composable
internal fun MigrationScreen(modifier: Modifier, actions: FullActions, journey: MigrationJourney) {
    val context = LocalContext.current
    val resolver = context.contentResolver
    val exportFilename = stringResource(R.string.migration_filename)
    val step = journey.step
    val documents = journey.documents.orEmpty()
    val choices = journey.choices
    val export = step as? MigrationStep.Exported
    val incoming = step as? MigrationStep.Importing
    val result = export?.result ?: incoming?.result
    var passphrase by remember { mutableStateOf("") }
    var expectedDigest by remember { mutableStateOf("") }
    LaunchedEffect(Unit) {
        if (journey.documents == null) actions.run({ journey.documents = it }) { migrationDocuments() }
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
        if (uri != null && exported != null) actions.run({ journey.transition(exported.copy(saved = true)) }) {
            requireNotNull(resolver.openOutputStream(uri, "wt")).use { it.write(exported.packet.compact) }
        }
    }
    val load = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri ->
        if (uri != null) {
            journey.transition(MigrationStep.Importing(uri))
            expectedDigest = ""
            passphrase = ""
        }
    }

    ScreenContent(modifier) {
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
                for (document in documents) {
                    SectionHeading(document.kind.title())
                    CheckRow(stringResource(R.string.migration_metadata_reissue), "",
                        choices[document.id] == MigrationChoice.METADATA_AND_REISSUE,
                        "migration_metadata_${document.id}", !actions.busy) { enabled ->
                        journey.choices = if (enabled) choices + (document.id to MigrationChoice.METADATA_AND_REISSUE)
                        else choices - document.id
                    }
                    if (document.fullTransferAvailable) {
                        CheckRow(stringResource(R.string.migration_full_transfer), "",
                            choices[document.id] == MigrationChoice.FULL_TRANSFER,
                            "migration_full_${document.id}", !actions.busy) { enabled ->
                            journey.choices = if (enabled) choices + (document.id to MigrationChoice.FULL_TRANSFER)
                            else choices - document.id
                        }
                    }
                }
            }
            val title = stringResource(R.string.full_migration_reauth)
            ActionButton(R.string.full_migration_reauth, "migration_reauth", !actions.busy && choices.isNotEmpty()) {
                val prompt = migrationDevicePrompt(context.getSystemService(KeyguardManager::class.java), title)
                journey.deviceLockRequired = prompt == null
                if (prompt != null) {
                    journey.transition(MigrationStep.Confirming(choices.toMap()))
                    authorize.launch(prompt)
                }
            }
            ActionButton(R.string.full_migration_open, "migration_open", !actions.busy, secondary = true) {
                load.launch("application/octet-stream")
            }
        } else if (result == null) {
            if (local != null && file == null) {
                BodyText(R.string.migration_digest_share)
                SelectionContainer {
                    InfoField(R.string.migration_expected_digest, local.ownerLock.objectSha256, "migration_export_digest")
                }
                ActionButton(R.string.full_migration_save, "migration_save", !actions.busy, secondary = true) {
                    save.launch(exportFilename)
                }
                if (export.saved) BodyText(R.string.full_migration_saved)
            }
            if (file != null) {
                OutlinedTextField(expectedDigest, { if (it.length <= 64) expectedDigest = it },
                    modifier = Modifier.fillMaxWidth().testTag("migration_expected_digest"),
                    label = { Text(stringResource(R.string.migration_expected_digest)) },
                    singleLine = true, enabled = !actions.busy,
                )
                BodyText(R.string.migration_digest_import)
            }
            androidx.compose.runtime.DisposableEffect(Unit) {
                onDispose { passphrase = "" }
            }
            OutlinedTextField(passphrase, { passphrase = it },
                modifier = Modifier.fillMaxWidth().testTag("migration_passphrase"),
                label = { Text(stringResource(R.string.full_migration_passphrase)) },
                supportingText = { Text(stringResource(R.string.history_export_password_help)) },
                singleLine = true, enabled = !actions.busy,
                visualTransformation = PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false),
            )
            val normalizedPassphrase = java.text.Normalizer.normalize(passphrase, java.text.Normalizer.Form.NFC)
            val passphraseValid = normalizedPassphrase.codePointCount(0, normalizedPassphrase.length) in 14..128 &&
                normalizedPassphrase.none { it in '\u0000'..'\u001f' || it in '\u007f'..'\u009f' }
            if (token != null) {
                ActionButton(R.string.full_migration_create, "migration_create", !actions.busy && passphraseValid) {
                    val secret = passphrase.toCharArray()
                    passphrase = ""
                    journey.transition(MigrationStep.Selecting)
                    actions.run({ journey.transition(MigrationStep.Exported(it)) }) {
                        try {
                            exportMigration(token, secret)
                        } finally {
                            secret.fill('0')
                        }
                    }
                }
            } else {
                val digest = expectedDigest.lowercase(java.util.Locale.ROOT)
                ActionButton(R.string.migration_import, "migration_import", !actions.busy && passphraseValid &&
                    (file == null || digest.matches(Regex("[0-9a-f]{64}")))) {
                    val secret = passphrase.toCharArray()
                    passphrase = ""
                    actions.run({ imported ->
                        if (export != null) journey.transition(export.copy(result = imported))
                        if (incoming != null) journey.transition(incoming.copy(result = imported))
                    }) {
                        try {
                            val lock = if (file == null) requireNotNull(local).ownerLock else
                                MigrationOwnerLock(TS10_MIGRATION_PROFILE, ts10MigrationSchemaDigest, digest)
                            val input = if (file == null) requireNotNull(local).compact.inputStream() else
                                requireNotNull(resolver.openInputStream(file))
                            input.use { importMigration(it, lock, secret) }
                        } finally { secret.fill('0') }
                    }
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
            ActionButton(if (result == null) R.string.cancel else R.string.migration_done,
                "migration_reset", !actions.busy, secondary = true) {
                actions.run({ refreshed ->
                    journey.reset()
                    journey.documents = refreshed
                    expectedDigest = ""
                    passphrase = ""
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
