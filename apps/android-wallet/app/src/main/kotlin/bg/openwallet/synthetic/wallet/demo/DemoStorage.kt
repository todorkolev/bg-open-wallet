package bg.openwallet.synthetic.wallet.demo

import bg.openwallet.androidwallet.ActivationReceipt
import bg.openwallet.androidwallet.LocalHistoryRecord
import bg.openwallet.androidwallet.WalletUnitActivationState

internal data class DemoWalletData(
    val activationState: WalletUnitActivationState = WalletUnitActivationState.INSTALLED,
    val receipt: ActivationReceipt? = null,
    val credentials: List<StoredCredential> = emptyList(),
    val full: FullWalletState = FullWalletState(),
)

internal data class DemoData(
    val wallet: DemoWalletData = DemoWalletData(),
    val history: List<LocalHistoryRecord> = emptyList(),
    val quarantine: QuarantineEvidence? = null,
)

internal interface DemoStorage {
    fun load(): DemoData
    fun save(data: DemoData)
    fun simulateCorruption(): DemoData
}
