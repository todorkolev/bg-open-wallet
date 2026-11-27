package bg.openwallet.synthetic.wallet

import android.app.Activity
import android.app.KeyguardManager
import android.net.Uri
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
            wallet.units.forEachIndexed { index, unit ->
                Text(stringResource(R.string.full_unit_number, index + 1))
                InfoField(R.string.full_unit_key, unit.keyId, "unit_key_${index + 1}")
            }
        }
        FullProblem(actions)
        val pending = challenge
        if (pending == null) {
            ActionButton(
                if (wallet.units.size < 2) R.string.full_device_enroll else R.string.full_device_attempt_third,
                "device_enroll", !actions.busy,
            ) { actions.run({ challenge = it }) { beginSecondUnit() } }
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
    }
}

@Composable
internal fun MigrationScreen(modifier: Modifier, actions: FullActions) {
    val context = LocalContext.current
    val resolver = context.contentResolver
    var documents by remember { mutableStateOf(emptyList<MigrationDocument>()) }
    var choices by remember { mutableStateOf(emptyMap<String, MigrationChoice>()) }
    var authorization by remember { mutableStateOf<String?>(null) }
    var authorizing by remember { mutableStateOf<Map<String, MigrationChoice>?>(null) }
    var passphrase by remember { mutableStateOf("") }
    var packet by remember { mutableStateOf<MigrationPacket?>(null) }
    var selectedFile by remember { mutableStateOf<Uri?>(null) }
    var expectedDigest by remember { mutableStateOf("") }
    var result by remember { mutableStateOf<MigrationImportResult?>(null) }
    var exported by remember { mutableStateOf(false) }
    var deviceLockRequired by remember { mutableStateOf(false) }
    LaunchedEffect(Unit) { actions.run({ documents = it }) { migrationDocuments() } }

    val authorize = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { response ->
        val selection = authorizing
        authorizing = null
        if (response.resultCode == Activity.RESULT_OK && selection != null) {
            actions.run({ authorization = it }) { authorizeMigration(selection) }
        }
    }
    val save = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        val bytes = packet?.compact
        if (uri != null && bytes != null) actions.run({ exported = true }) {
            requireNotNull(resolver.openOutputStream(uri, "wt")).use { it.write(bytes) }
        }
    }
    val load = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri ->
        if (uri != null) {
            selectedFile = uri
            expectedDigest = ""
            passphrase = ""
            result = null
        }
    }

    ScreenContent(modifier) {
        ScreenHeading(R.string.full_migration, R.string.full_migration_intro)
        Notice(R.string.full_migration_keys, R.string.full_migration_keys_excluded, "migration_key_exclusion")
        FullProblem(actions)
        if (deviceLockRequired) BodyText(R.string.migration_device_lock_required)
        val token = authorization
        val local = packet
        val file = selectedFile
        if (token == null && local == null && file == null) {
            InfoGroup {
                SectionHeading(R.string.full_migration_selection)
                if (documents.isEmpty() && !actions.busy) BodyText(R.string.migration_no_documents)
                for (document in documents) {
                    SectionHeading(document.kind.title())
                    if (document.kind == CredentialKind.MEMBERSHIP) Text(document.id)
                    CheckRow(stringResource(R.string.migration_metadata_reissue), "",
                        choices[document.id] == MigrationChoice.METADATA_AND_REISSUE,
                        "migration_metadata_${document.id}", !actions.busy) { enabled ->
                        choices = if (enabled) choices + (document.id to MigrationChoice.METADATA_AND_REISSUE)
                        else choices - document.id
                    }
                    if (document.fullTransferAvailable) {
                        CheckRow(stringResource(R.string.migration_full_transfer), "",
                            choices[document.id] == MigrationChoice.FULL_TRANSFER,
                            "migration_full_${document.id}", !actions.busy) { enabled ->
                            choices = if (enabled) choices + (document.id to MigrationChoice.FULL_TRANSFER)
                            else choices - document.id
                        }
                    }
                }
            }
            val title = stringResource(R.string.full_migration_reauth)
            ActionButton(R.string.full_migration_reauth, "migration_reauth", !actions.busy && choices.isNotEmpty()) {
                val prompt = migrationDevicePrompt(context.getSystemService(KeyguardManager::class.java), title)
                deviceLockRequired = prompt == null
                if (prompt != null) {
                    authorizing = choices.toMap()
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
                    save.launch("bgow-ts10.jwe")
                }
                if (exported) BodyText(R.string.full_migration_saved)
            }
            if (file != null) {
                OutlinedTextField(expectedDigest, { if (it.length <= 64) expectedDigest = it },
                    modifier = Modifier.fillMaxWidth().testTag("migration_expected_digest"),
                    label = { Text(stringResource(R.string.migration_expected_digest)) }, singleLine = true,
                )
                BodyText(R.string.migration_digest_import)
            }
            OutlinedTextField(passphrase, { if (it.length <= 128) passphrase = it },
                modifier = Modifier.fillMaxWidth().testTag("migration_passphrase"),
                label = { Text(stringResource(R.string.full_migration_passphrase)) },
                singleLine = true, visualTransformation = PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
            )
            if (token != null) {
                ActionButton(R.string.full_migration_create, "migration_create", !actions.busy && passphrase.length >= 8) {
                    val secret = passphrase.toCharArray()
                    passphrase = ""
                    authorization = null
                    actions.run({ packet = it }) { exportMigration(token, secret) }
                }
            } else {
                val digest = expectedDigest.lowercase()
                ActionButton(R.string.migration_import, "migration_import", !actions.busy && passphrase.length >= 8 &&
                    (file == null || digest.matches(Regex("[0-9a-f]{64}")))) {
                    val secret = passphrase.toCharArray()
                    passphrase = ""
                    actions.run({ result = it }) {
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
                    InfoField(item.disposition.label(), item.credentialType ?: stringResource(R.string.migration_unknown_type),
                        "migration_item_${item.position}")
                    if (item.reason == MigrationReason.REISSUANCE_REQUIRED) BodyText(R.string.migration_pending_reissue)
                    else item.reason?.let { Text(it.name, style = androidx.compose.material3.MaterialTheme.typography.labelSmall) }
                }
            }
        }
        if (token != null || local != null || file != null) {
            ActionButton(if (result == null) R.string.cancel else R.string.migration_done,
                "migration_reset", !actions.busy, secondary = true) {
                actions.run({ refreshed ->
                    documents = refreshed
                    authorization = null
                    packet = null
                    selectedFile = null
                    result = null
                    expectedDigest = ""
                    passphrase = ""
                    exported = false
                    choices = emptyMap()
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
