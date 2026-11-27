package bg.openwallet.synthetic.wallet

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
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
import bg.openwallet.synthetic.wallet.demo.*
import java.util.Locale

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
        FullProblem(actions.issue)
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
internal fun MigrationScreen(modifier: Modifier, wallet: WalletSnapshot, actions: FullActions) {
    val resolver = LocalContext.current.contentResolver
    var scope by remember { mutableStateOf(emptySet<MigrationScope>()) }
    var token by remember { mutableStateOf<String?>(null) }
    var pin by remember { mutableStateOf("") }
    var passphrase by remember { mutableStateOf("") }
    var packet by remember { mutableStateOf<ByteArray?>(null) }
    var approved by remember { mutableStateOf<MigrationPreview?>(null) }
    var selectedFile by remember { mutableStateOf<Uri?>(null) }
    var exported by remember { mutableStateOf(false) }

    val save = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        val bytes = packet
        if (uri != null && bytes != null) actions.run({ exported = true }) {
            requireNotNull(resolver.openOutputStream(uri)).use { it.write(bytes) }
        }
    }
    val load = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri ->
        if (uri != null) {
            selectedFile = uri
            approved = null
        }
    }

    ScreenContent(modifier) {
        ScreenHeading(R.string.full_migration, R.string.full_migration_intro)
        Notice(R.string.full_migration_keys, R.string.full_migration_keys_excluded, "migration_key_exclusion")
        FullProblem(actions.issue)
        wallet.migrationReceipt?.let { receipt ->
            InfoGroup { InfoField(R.string.full_migration_receipt, receipt, "migration_receipt") }
        }
        val selection = token
        if (selection == null && packet == null && selectedFile == null && approved == null) {
            InfoGroup {
                SectionHeading(R.string.full_migration_selection)
                MigrationScope.entries.forEach { item ->
                    CheckRow(stringResource(item.label()), "", item in scope,
                        "migration_scope_${item.name.lowercase(Locale.ROOT)}", !actions.busy) {
                        scope = if (it) scope + item else scope - item
                    }
                }
                CheckRow(stringResource(R.string.full_migration_reminders), "",
                    wallet.migrationPreferences.reminders, "migration_reminders", !actions.busy) { enabled ->
                    actions.run { setMigrationPreferences(MigrationPreferences(enabled)) }
                }
            }
            DemoPinField(pin, { pin = it }, "migration_pin")
            ActionButton(R.string.full_migration_reauth, "migration_reauth", !actions.busy && scope.isNotEmpty() && pin.length == 6) {
                val supplied = pin.toCharArray()
                pin = ""
                actions.run({ token = it }) { reauthenticateMigration(scope, supplied) }
            }
            ActionButton(R.string.full_migration_open, "migration_open", !actions.busy, secondary = true) {
                load.launch("application/octet-stream")
            }
        } else if (approved == null) {
            if (packet != null && selectedFile == null) {
                ActionButton(R.string.full_migration_save, "migration_save", !actions.busy, secondary = true) {
                    save.launch("bgow-ts10-demo.bgow")
                }
                if (exported) BodyText(R.string.full_migration_saved)
            }
            OutlinedTextField(passphrase, { if (it.length <= 128) passphrase = it },
                modifier = Modifier.fillMaxWidth().testTag("migration_passphrase"),
                label = { Text(stringResource(R.string.full_migration_passphrase)) },
                singleLine = true, visualTransformation = PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
            )
            if (selection != null) {
                ActionButton(R.string.full_migration_create, "migration_create", !actions.busy && passphrase.length >= 8) {
                    val secret = passphrase.toCharArray()
                    passphrase = ""
                    token = null
                    actions.run({ packet = it }) { exportMigration(selection, secret) }
                }
            } else {
                ActionButton(R.string.full_migration_preview, "migration_preview", !actions.busy && passphrase.length >= 8) {
                    val secret = passphrase.toCharArray()
                    val file = selectedFile
                    val local = packet
                    passphrase = ""
                    actions.run({ approved = it }) {
                        try {
                            val bytes = if (file == null) requireNotNull(local) else
                                requireNotNull(resolver.openInputStream(file)).use { input ->
                                    val buffer = ByteArray(DemoMigration.MAX_BYTES + 1)
                                    var length = 0
                                    while (length < buffer.size) {
                                        val read = input.read(buffer, length, buffer.size - length)
                                        if (read <= 0) break
                                        length += read
                                    }
                                    buffer.copyOf(length)
                                }
                            previewMigration(bytes, secret)
                        } finally { secret.fill('0') }
                    }
                }
            }
            ActionButton(R.string.cancel, "migration_cancel", !actions.busy, secondary = true) {
                actions.run({
                    token = null
                    packet = null
                    selectedFile = null
                    passphrase = ""
                    exported = false
                }) { clearFullSession() }
            }
        }
        val preview = approved
        if (preview != null) {
            InfoGroup {
                SectionHeading(R.string.full_migration_verified, Modifier.testTag("migration_verified"))
                preview.scope.forEach { BodyText(it.label()) }
                preview.preferences?.let {
                    InfoField(R.string.full_migration_reminders, stringResource(if (it.reminders) R.string.boolean_true else R.string.boolean_false))
                }
                preview.documentTypes.forEach { BodyText(CredentialKind.valueOf(it).title()) }
                ActionButton(R.string.full_migration_restore, "migration_restore", !actions.busy) {
                    actions.run({
                        approved = null
                        packet = null
                        selectedFile = null
                        exported = false
                    }) { restoreMigration(preview.id) }
                }
                ActionButton(R.string.cancel, "migration_preview_cancel", !actions.busy, secondary = true) {
                    actions.run({ approved = null }) { clearFullSession() }
                }
            }
        }
    }
}

private fun MigrationScope.label() = when (this) {
    MigrationScope.METADATA -> R.string.full_migration_metadata
    MigrationScope.PREFERENCES -> R.string.full_migration_preferences
    MigrationScope.SELECTED_STATE -> R.string.full_migration_state
}
