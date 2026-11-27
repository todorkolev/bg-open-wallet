package bg.openwallet.synthetic.wallet

import android.content.pm.ApplicationInfo
import android.os.Build
import android.view.WindowManager.LayoutParams.FLAG_SECURE
import androidx.activity.ComponentActivity

/** This demo distribution only processes synthetic fixtures. Keep task previews protected. */
internal fun ComponentActivity.windowProtectionStatus(): Int {
    val allowed = allowsSyntheticCapture(
        supportsProtectedRecents = Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU,
        debuggable = applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0,
        explicitlyRequested = intent.getBooleanExtra("bg.openwallet.debug.ALLOW_SYNTHETIC_CAPTURE", false),
    )
    if (allowed) window.clearFlags(FLAG_SECURE)
    return if (allowed) R.string.capture_qualification else R.string.capture_protected
}

internal fun allowsSyntheticCapture(
    supportsProtectedRecents: Boolean,
    debuggable: Boolean,
    explicitlyRequested: Boolean = false,
): Boolean = supportsProtectedRecents && debuggable && explicitlyRequested

internal val connectionHostInstructions = R.string.connection_dev_hosts
