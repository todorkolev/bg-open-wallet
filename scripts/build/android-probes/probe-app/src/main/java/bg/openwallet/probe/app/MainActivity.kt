package bg.openwallet.probe.app

import android.os.Bundle
import android.util.Log
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.material3.Text
import bg.openwallet.probe.library.ProbeLibrary

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        Log.i("BGOW_PROBE", ProbeLibrary.marker)
        setContent { Text(ProbeLibrary.marker) }
    }
}
