package bg.openwallet.synthetic.wallet

import android.content.pm.ApplicationInfo
import android.os.Build
import android.view.WindowManager.LayoutParams.FLAG_SECURE
import androidx.activity.ComponentActivity

/** This app's demo shell only renders synthetic copy and empty views. Keep task previews protected. */
internal fun ComponentActivity.enableSyntheticCaptureIfRequested(): Boolean {
    val allowed = allowsSyntheticCapture(
        supportsProtectedRecents = Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU,
        debuggable = applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0,
        explicitlyRequested = intent.getBooleanExtra("bg.openwallet.debug.ALLOW_SYNTHETIC_CAPTURE", false),
    )
    if (allowed) window.clearFlags(FLAG_SECURE)
    return allowed
}

internal fun allowsSyntheticCapture(
    supportsProtectedRecents: Boolean,
    debuggable: Boolean,
    explicitlyRequested: Boolean = false,
): Boolean = supportsProtectedRecents && debuggable && explicitlyRequested
