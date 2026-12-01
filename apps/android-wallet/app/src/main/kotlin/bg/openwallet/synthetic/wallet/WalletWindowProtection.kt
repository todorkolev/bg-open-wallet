package bg.openwallet.synthetic.wallet

import android.content.pm.ApplicationInfo
import android.os.Build
import android.view.View
import android.view.WindowManager.LayoutParams.FLAG_SECURE
import androidx.activity.ComponentActivity
import bg.openwallet.androidwallet.AndroidShellPlatformBridge
import bg.openwallet.androidwallet.EncryptedStoreContract
import bg.openwallet.androidwallet.ShellPlatformContract
import bg.openwallet.androidwallet.WalletShell

internal class WalletWindowProtection(private val activity: ComponentActivity) : AndroidShellPlatformBridge {
    fun enforce() {
        val backupDisabled = activity.applicationInfo.flags and ApplicationInfo.FLAG_ALLOW_BACKUP == 0
        WalletShell.enforcePlatformContract(shellPlatformContract(backupDisabled), this)
    }

    override fun apply(contract: ShellPlatformContract) {
        activity.window.addFlags(WALLET_WINDOW_FLAGS)
        activity.window.decorView.importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            activity.setRecentsScreenshotEnabled(false)
        }

        check(activity.window.attributes.flags and FLAG_SECURE != 0)
    }
}

internal const val WALLET_WINDOW_FLAGS = FLAG_SECURE

internal fun shellPlatformContract(backupDisabled: Boolean) = ShellPlatformContract(
    noBackupApplied = backupDisabled,
    screenshotMitigationApplied = true,
    appSwitcherObscured = true,
    // Sensitive credential and secret screens never offer copy controls; explicit user copy of
    // opaque references (migration digest, handoff reference) uses ClipDescription.EXTRA_IS_SENSITIVE.
    clipboardDisabled = true,
    genericShareDisabled = true,
    sensitiveNotificationsDisabled = true,
    platformIndexingDisabled = true,
    encryptedStoreContract = EncryptedStoreContract(
        encryptedAtRest = true,
        integrityProtected = true,
        noBackup = backupDisabled,
        noDefaultSync = true,
        excludedFromPlatformIndexing = true,
        hasPlaintextSidecar = false,
    ),
)
