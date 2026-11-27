package bg.openwallet.synthetic.wallet.net

import java.net.URI

internal fun admitsSyntheticLoopback(uri: URI, host: String): Boolean =
    uri.scheme == "http" && uri.port != -1 && host in setOf("127.0.0.1", "10.0.2.2")
