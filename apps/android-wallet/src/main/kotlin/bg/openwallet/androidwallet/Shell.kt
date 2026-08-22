package bg.openwallet.androidwallet

enum class WalletLocale { BG, EN }

enum class CriticalFlow {
    UNIT_ACTIVATION,
    PID_ISSUANCE_ACTIVATION,
    ONLINE_AUTHORIZATION,
    PROXIMITY_AUTHORIZATION,
    LOST_UNIT_REPLACEMENT,
    SELF_CARE_RECOVERY,
    SYNTHETIC_SIGNING_VALIDATION,
    RIGHTS_SUPPORT_HANDOFF,
}

enum class ShellSurface { TITLE, SYNTHETIC_BANNER, FLOW_ACTION, STATUS, ERROR }
enum class AccessibilityRole { HEADER, STATUS, BUTTON, ALERT }
enum class CertificationAssertion { ABSENT, SYNTHETIC_NOT_CERTIFIED, SELF_ASSERTED }

data class BilingualText(val bg: String, val en: String) {
    init {
        require(bg.isNotBlank() && en.isNotBlank()) { "both Bulgarian and English text are required" }
    }

    fun inLocale(locale: WalletLocale): String = if (locale == WalletLocale.BG) bg else en
}

data class AccessibleElement(
    val surface: ShellSurface,
    val role: AccessibilityRole,
    val text: String,
    val accessibleName: String,
    val state: String?,
    val error: String?,
    val colorOnlyMeaning: Boolean,
)

data class ShellPlatformContract(
    val noBackupApplied: Boolean,
    val screenshotMitigationApplied: Boolean,
    val appSwitcherObscured: Boolean,
    val clipboardDisabled: Boolean,
    val genericShareDisabled: Boolean,
    val sensitiveNotificationsDisabled: Boolean,
    val platformIndexingDisabled: Boolean,
    val encryptedStoreContract: EncryptedStoreContract,
)

/** BGOW-001.48 owns physical Android evidence for this facade. */
fun interface AndroidShellPlatformBridge {
    fun apply(contract: ShellPlatformContract)
}

object WalletShell {
    private val title = BilingualText("BG Open Wallet", "BG Open Wallet")
    private val banner = BilingualText("Синтетичен тестов профил — не е реален портфейл", "Synthetic test profile — not a real wallet")
    private val flowLabels = mapOf(
        CriticalFlow.UNIT_ACTIVATION to BilingualText("Активиране на портфейл", "Activate wallet"),
        CriticalFlow.PID_ISSUANCE_ACTIVATION to BilingualText("Издаване и активиране на PID", "Issue and activate PID"),
        CriticalFlow.ONLINE_AUTHORIZATION to BilingualText("Разрешаване на онлайн споделяне", "Authorize online disclosure"),
        CriticalFlow.PROXIMITY_AUTHORIZATION to BilingualText("Разрешаване на споделяне наблизо", "Authorize proximity disclosure"),
        CriticalFlow.LOST_UNIT_REPLACEMENT to BilingualText("Замяна на изгубено устройство", "Replace lost device"),
        CriticalFlow.SELF_CARE_RECOVERY to BilingualText("Независимо възстановяване", "Independent recovery"),
        CriticalFlow.SYNTHETIC_SIGNING_VALIDATION to BilingualText("Синтетично подписване и проверка", "Synthetic signing and validation"),
        CriticalFlow.RIGHTS_SUPPORT_HANDOFF to BilingualText("Права и поддръжка", "Rights and support"),
    )

    fun render(
        locale: WalletLocale,
        flow: CriticalFlow,
        certificationAssertion: CertificationAssertion,
    ): List<AccessibleElement> {
        // Certification input is intentionally non-authorizing. The render
        // allowlist has no Trust Mark, certification-information or link type.
        require(certificationAssertion in CertificationAssertion.entries) { "unknown certification assertion" }
        val elements = listOf(
            element(ShellSurface.TITLE, AccessibilityRole.HEADER, title.inLocale(locale)),
            element(ShellSurface.SYNTHETIC_BANNER, AccessibilityRole.ALERT, banner.inLocale(locale)),
            element(ShellSurface.FLOW_ACTION, AccessibilityRole.BUTTON, requireNotNull(flowLabels[flow]).inLocale(locale)),
            element(ShellSurface.STATUS, AccessibilityRole.STATUS, if (locale == WalletLocale.BG) "Готово" else "Ready", state = "READY"),
        )
        require(elements.map { it.surface }.toSet().all { it in ShellSurface.entries })
        return elements
    }

    fun enforcePlatformContract(contract: ShellPlatformContract, bridge: AndroidShellPlatformBridge) {
        require(contract.noBackupApplied && contract.screenshotMitigationApplied && contract.appSwitcherObscured) {
            "backup or capture boundary missing"
        }
        require(contract.clipboardDisabled && contract.genericShareDisabled && contract.sensitiveNotificationsDisabled) {
            "clipboard, share or notification boundary missing"
        }
        require(contract.platformIndexingDisabled) { "platform indexing must be disabled" }
        EncryptedStorePolicy.requireSecure(contract.encryptedStoreContract)
        bridge.apply(contract)
    }

    private fun element(
        surface: ShellSurface,
        role: AccessibilityRole,
        text: String,
        state: String? = null,
        error: String? = null,
    ) = AccessibleElement(surface, role, text, text, state, error, colorOnlyMeaning = false)
}

data class LocalDiagnosticRecord(
    val appId: String,
    val buildId: String,
    val profileId: String,
    val platformMajor: String,
    val deviceClass: String,
    val typedHealthOrExitCode: String,
    val runScopedRotatingReference: String,
    val rawMessage: String?,
    val payload: ByteArray?,
    val ageHours: Int,
    val uploaded: Boolean,
)

object PayloadFreeTelemetryPolicy {
    fun admit(record: LocalDiagnosticRecord) {
        listOf(
            record.appId,
            record.buildId,
            record.profileId,
            record.platformMajor,
            record.deviceClass,
            record.typedHealthOrExitCode,
            record.runScopedRotatingReference,
        ).forEachIndexed { index, value -> Encoding.requireVisibleAscii(value, 1, 128, "diagnostic field $index") }
        require(record.rawMessage == null && record.payload == null) { "diagnostic payload is prohibited" }
        require(record.ageHours in 0..24) { "diagnostic record exceeds local TTL" }
        require(!record.uploaded) { "diagnostic upload is prohibited" }
    }
}
