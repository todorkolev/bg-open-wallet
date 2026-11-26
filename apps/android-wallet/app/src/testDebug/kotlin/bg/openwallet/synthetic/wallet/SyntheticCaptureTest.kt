package bg.openwallet.synthetic.wallet

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SyntheticCaptureTest {
    @Test
    fun captureRequiresExplicitOptInDebuggableAppAndProtectedRecents() {
        assertFalse(allowsSyntheticCapture(supportsProtectedRecents = true, debuggable = true))
        assertFalse(allowsSyntheticCapture(supportsProtectedRecents = false, debuggable = true, explicitlyRequested = true))
        assertFalse(allowsSyntheticCapture(supportsProtectedRecents = true, debuggable = false, explicitlyRequested = true))
        assertTrue(allowsSyntheticCapture(supportsProtectedRecents = true, debuggable = true, explicitlyRequested = true))
    }
}
