package bg.openwallet.synthetic.wallet.demo

import bg.openwallet.androidwallet.ActivationReceipt
import bg.openwallet.androidwallet.LocalHistoryRecord
import bg.openwallet.androidwallet.WalletUnitActivationState
import bg.openwallet.synthetic.wallet.gateway.*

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

internal data class StoredPinHash(
    val salt: String,
    val hash: String,
    val iterations: Int = LEGACY_PIN_PBKDF2_ITERATIONS,
)

internal data class FullWalletState(
    val unitKeys: List<String> = emptyList(),
    val account: String? = null,
    val consumedAgeOrdinal: Int = 0,
    val migrationPreferences: MigrationPreferences = MigrationPreferences(),
    val selectedState: List<String> = emptyList(),
    val migrationReceipt: String? = null,
    val paymentReplay: Map<String, Long> = emptyMap(),
    val verifierUses: List<Long> = emptyList(),
    val migrationItems: Map<String, StoredMigrationItem> = emptyMap(),
    val paymentPinFailures: List<Long> = emptyList(),
    val paymentPinHash: StoredPinHash? = null,
)
