package bg.openwallet.statusservice

/**
 * The sealed deployment injects [StatusRuntimeInputs] whose signers are
 * [OpsKeysProjectionSigner] instances. There is intentionally no private-key or
 * generic remote-signing environment fallback.
 */
object ProductionStatusRuntime {
    fun load(): StatusRuntimeInputs = error("production composition must inject typed OPS-KEYS StatusRuntimeInputs")
}
