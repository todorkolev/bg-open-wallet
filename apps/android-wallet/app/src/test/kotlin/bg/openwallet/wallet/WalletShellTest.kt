package bg.openwallet.wallet

import android.view.WindowManager.LayoutParams.FLAG_SECURE
import bg.openwallet.androidwallet.AccessibilityRole
import bg.openwallet.androidwallet.CertificationAssertion
import bg.openwallet.androidwallet.CriticalFlow
import bg.openwallet.androidwallet.ShellSurface
import bg.openwallet.androidwallet.WalletLocale
import bg.openwallet.androidwallet.WalletShell
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.w3c.dom.Element
import org.w3c.dom.Node

class WalletShellTest {
    private val mainSources = File(requireNotNull(System.getProperty("wallet.mainSources")))

    @Test
    fun projectsEveryCriticalFlowWithCoreLabelsAndAccessibility() {
        for (locale in WalletLocale.entries) {
            val shell = ShellProjection(locale)
            assertEquals(CriticalFlow.entries.toSet(), shell.flows.keys)
            assertEquals(AccessibilityRole.HEADER, shell.title.role)
            for (flow in CriticalFlow.entries) {
                val expected = WalletShell.render(locale, flow, CertificationAssertion.SYNTHETIC_NOT_CERTIFIED)
                assertEquals(expected, shell.flows[flow])
                assertEquals(listOf(ShellSurface.TITLE, ShellSurface.FLOW_ACTION, ShellSurface.STATUS),
                    expected.map { it.surface })
                val action = shell.action(flow)
                assertEquals(AccessibilityRole.BUTTON, action.role)
                assertEquals(action.text, action.accessibleName)
                assertFalse(action.colorOnlyMeaning)
                val status = expected.single { it.surface == ShellSurface.STATUS }
                assertEquals("READY", status.state)
                assertNull(status.error)
            }
            assertEquals("flow_unit_activation", CriticalFlow.UNIT_ACTIVATION.testTag)
        }
        assertEquals(if (SYNTHETIC_UI) "SYNTHETIC TEST / NOT CERTIFIED" else "NOT CERTIFIED", BUILD_QUALIFICATION)
    }

    @Test
    fun resourceLocalesHaveMatchingNonemptyIdentifiersAndFormatArguments() {
        val en = localizedStrings("values")
        val bg = localizedStrings("values-bg")
        assertEquals(en.keys, bg.keys)
        val formatArgument = Regex("%[1-9][0-9]*\\$[ds]")
        for ((name, english) in en) {
            val bulgarian = bg.getValue(name)
            assertTrue(name, english.isNotBlank() && bulgarian.isNotBlank())
            assertEquals(name, formatArgument.findAll(english).map { it.value }.toSet(),
                formatArgument.findAll(bulgarian).map { it.value }.toSet())
        }
        assertEquals("Personal ID number", en["claim_number"])
        assertFalse(en.getValue("claim_number").contains("EGN", ignoreCase = true))
        assertFalse(en.getValue("claim_number").contains("LNCh", ignoreCase = true))
        assertEquals("ЕГН / ЛНЧ", bg["claim_number"])
        assertEquals("Confirm with device", en["full_payment_confirm_device"])
        assertEquals("Потвърди с устройството", bg["full_payment_confirm_device"])
        assertEquals("Device security", en["device_security_heading"])
        assertEquals("Защита на устройството", bg["device_security_heading"])
        assertEquals("1000 · NHIF", en["ehic_institution_display"])
        assertEquals("1000 · НЗОК", bg["ehic_institution_display"])
    }

    @Test
    fun disabledPseudonymCapabilityHasNoShellSurface() {
        val prohibited = listOf("CAP-024", "pseudonym", "псевдоним")
        val available = WalletLocale.entries.flatMap { locale ->
            ShellProjection(locale).flows.values.flatten().flatMap { listOf(it.text, it.accessibleName) }
        }
        val appUi = mainSources.walkTopDown().filter { it.isFile && it.extension in setOf("xml", "kt") }
        val controlSurface = available + appUi.map(File::readText).toList()
        assertTrue(controlSurface.none { text -> prohibited.any { text.contains(it, ignoreCase = true) } })
    }

    @Test
    fun coreEnforcesPlatformPolicyAndWindowDefaultsToSecure() {
        val contract = shellPlatformContract(backupDisabled = true)
        var applied = false
        WalletShell.enforcePlatformContract(contract) { actual ->
            assertEquals(contract, actual)
            applied = true
        }
        assertTrue(applied)
        for (invalid in listOf(contract.copy(noBackupApplied = false), contract.copy(screenshotMitigationApplied = false))) {
            assertThrows(IllegalArgumentException::class.java) {
                WalletShell.enforcePlatformContract(invalid) { error("Invalid contract reached the bridge") }
            }
        }
        assertEquals(FLAG_SECURE, WALLET_WINDOW_FLAGS)
    }

    @Test
    fun manifestAndBothBackupRuleVersionsExcludeWalletStorage() {
        val android = "http://schemas.android.com/apk/res/android"
        val manifest = xml("AndroidManifest.xml")
        val application = manifest.children("application").single()
        assertEquals("false", application.getAttributeNS(android, "allowBackup"))
        assertEquals("@xml/backup_rules", application.getAttributeNS(android, "fullBackupContent"))
        assertEquals("@xml/data_extraction_rules", application.getAttributeNS(android, "dataExtractionRules"))
        val tools = "http://schemas.android.com/tools"
        val declaredPermissions = manifest.children("uses-permission")
            .filter { it.getAttributeNS(tools, "node") != "remove" }
        assertEquals(
            listOf(
                "android.permission.INTERNET",
                "android.permission.USE_BIOMETRIC",
                "android.permission.CAMERA",
                "android.permission.NFC",
                "android.permission.BLUETOOTH",
                "android.permission.BLUETOOTH_ADMIN",
                "android.permission.BLUETOOTH_SCAN",
                "android.permission.BLUETOOTH_ADVERTISE",
                "android.permission.BLUETOOTH_CONNECT",
            ),
            declaredPermissions.map { it.getAttributeNS(android, "name") },
        )
        for (legacyPerm in setOf("android.permission.BLUETOOTH", "android.permission.BLUETOOTH_ADMIN")) {
            val element = declaredPermissions.single { it.getAttributeNS(android, "name") == legacyPerm }
            assertEquals("30", element.getAttributeNS(android, "maxSdkVersion"))
        }
        val features = manifest.children("uses-feature").associate {
            it.getAttributeNS(android, "name") to it.getAttributeNS(android, "required")
        }
        assertEquals("false", features["android.hardware.nfc.hce"])
        assertEquals("false", application.getAttributeNS(android, "usesCleartextTraffic"))
        assertEquals("@xml/network_security_config", application.getAttributeNS(android, "networkSecurityConfig"))
        val network = xml("res/xml/network_security_config.xml")
        assertEquals("false", network.children("base-config").single().getAttribute("cleartextTrafficPermitted"))
        assertTrue(network.children("domain-config").isEmpty())
        val expected = setOf(
            "root", "file", "database", "sharedpref", "external",
            "device_root", "device_file", "device_database", "device_sharedpref",
        )
        val modern = xml("res/xml/data_extraction_rules.xml")
        val ruleSets = listOf(
            xml("res/xml/backup_rules.xml"),
            modern.children("cloud-backup").single(),
            modern.children("device-transfer").single(),
        )
        for (rules in ruleSets) {
            val excludes = rules.children("exclude")
            assertEquals(expected, excludes.map { it.getAttribute("domain") }.toSet())
            assertTrue(excludes.all { it.getAttribute("path") == "." })
            assertTrue(rules.children("include").isEmpty())
        }
    }

    @Test
    fun noTrustMarkOrUnapprovedTrackersInAndroidUi() {
        val blocked = listOf("trust_mark", "trust mark", "знак за доверие", "com.google.android.gms", "timber", "firebase")
        val sources = mainSources.walkTopDown().filter { it.isFile && it.extension in setOf("xml", "kt") }
        assertTrue(sources.none { file -> blocked.any { file.readText().contains(it, ignoreCase = true) } })
    }

    @Test
    fun mobileAuditFindingsRegressionChecksOnAndroidSources() {
        val ktRoot = mainSources.resolve("kotlin/bg/openwallet/wallet")
        val components = ktRoot.resolve("WalletComponents.kt").readText()
        val migration = ktRoot.resolve("FullDeviceMigrationScreens.kt").readText()
        val historyRights = ktRoot.resolve("HistoryRightsScreens.kt").readText()
        val walletScreens = ktRoot.resolve("WalletScreens.kt").readText()
        val fullScreens = ktRoot.resolve("FullScreens.kt").readText()
        val session = ktRoot.resolve("WalletSession.kt").readText()
        val journey = ktRoot.resolve("WalletJourney.kt").readText()

        // F-01: Sensitive clipboard helper with EXTRA_IS_SENSITIVE and no LocalClipboardManager
        assertTrue(components.contains("ClipDescription.EXTRA_IS_SENSITIVE"))
        assertTrue(components.contains("fun copySensitiveText("))
        assertFalse(migration.contains("LocalClipboardManager"))
        assertFalse(historyRights.contains("LocalClipboardManager"))
        assertTrue(migration.contains("copySensitiveText("))
        assertTrue(historyRights.contains("copySensitiveText("))
        assertFalse(walletScreens.contains("copySensitiveText"))
        assertFalse(walletScreens.contains("SelectionContainer"))

        // F-05: WalletSession thread safety and post-onCleared refusal
        assertTrue(session.contains("private val gatewayLock = Any()"))
        assertTrue(session.contains("private var cleared = false"))
        assertTrue(session.contains("closeLiveGateway(markCleared = true)"))
        assertTrue(session.contains("private fun gateway(mode: ConnectionMode, settings: LiveSettings)"))

        // F-06: FullHub gates non-issuer destinations in Live mode
        assertTrue(fullScreens.contains("val demoOnly = isLiveMode && destination != FullDestination.ISSUERS"))
        assertTrue(fullScreens.contains("enabled = operational && !demoOnly"))
        assertTrue(fullScreens.contains("R.string.full_demo_only"))

        // F-08: State holders hoisted on WalletSession / WalletJourney for all 7 screens
        for (holder in listOf(
            "class PeerFlowState",
            "class PredicateFlowState",
            "class PaymentFlowState",
            "class SecondUnitFlowState",
            "class IssuerPickerState",
            "class HistoryExportState",
            "class RightsFlowState",
        )) {
            assertTrue(holder, journey.contains(holder))
        }

        // F-09: Delete buttons and confirmation dialogs disabled while busy
        assertTrue(walletScreens.contains("ActionButton(R.string.delete_local, \"credential_delete\", enabled = !busy"))
        assertTrue(historyRights.contains("ActionButton(R.string.history_delete, \"history_delete\", enabled = !busy"))
        assertTrue(historyRights.contains("confirmEnabled = !busy"))
        assertTrue(walletScreens.contains("confirmEnabled = !busy"))

        // F-12: Removed custom 6-digit PIN strings absent from EN and BG
        val en = localizedStrings("values")
        val bg = localizedStrings("values-bg")
        val removedPinStrings = listOf(
            "full_pin", "full_pin_locked", "full_pin_invalid", "pin_setup_title", "pin_setup_body",
            "pin_setup_action", "pin_change", "pin_current_label", "pin_new_label", "pin_confirm_label",
            "pin_save", "pin_saved", "pin_mismatch", "pin_status_configured", "pin_status_unset",
            "pin_digits_entered", "error_pin_title", "pin_current_incorrect", "pin_device_confirm_cancelled",
        )
        for (removed in removedPinStrings) {
            assertNull(removed, en[removed])
            assertNull(removed, bg[removed])
        }
        assertEquals("Sample data only", en["full_demo_only"])
        assertEquals("Само с примерни данни", bg["full_demo_only"])

        // MOB-05: fileSaver & Migration export take a defensive copy on Main and writeTo wipes it in finally.
        assertTrue(historyRights.contains("val copy = bytes.copyOf()"))
        assertTrue(historyRights.contains("bytes.fill(0)"))
        assertTrue(migration.contains("val copy = exported.packet.compact.copyOf()"))
        assertTrue(migration.contains("val compactCopy = exportedPacket.compact.copyOf()"))

        // MOB-06 & REAUDIT-05: selectConnection/saveConnection persist preferences only after session cleanup (and validate first).
        val selectConnectionBlock = session.substringAfter("fun selectConnection(").substringBefore("fun saveConnection(")
        assertTrue(selectConnectionBlock.contains("livePreferences.saveMode(mode)"))
        assertTrue(selectConnectionBlock.contains("ConnectionMode.LIVE -> synchronized(gatewayLock) { liveGateway }"))
        assertTrue(selectConnectionBlock.indexOf("cancelSigning()") < selectConnectionBlock.indexOf("livePreferences.saveMode(mode)"))
        val saveConnectionBlock = session.substringAfter("fun saveConnection(").substringBefore("var wallet by")
        assertTrue(saveConnectionBlock.contains("resetJourneyState()"))
        assertTrue(saveConnectionBlock.indexOf("factory.validate(liveSettings = settings)") < saveConnectionBlock.indexOf("full.clearFullSession()"))
        assertTrue(saveConnectionBlock.indexOf("cancelSigning()") < saveConnectionBlock.indexOf("livePreferences.saveSettings(settings)"))

        // MOB-10: HomeScreen disabled FlowOverview rows merge descendants for TalkBack.
        val homeScreen = ktRoot.resolve("HomeScreen.kt").readText()
        assertTrue(homeScreen.contains("modifier.semantics(mergeDescendants = true)"))

        // Proximity radio wiring in MainActivity & PeerScreen.
        val mainActivity = ktRoot.resolve("MainActivity.kt").readText()
        assertTrue(mainActivity.contains("ProximityRadioController"))
        assertTrue(mainActivity.contains("RequestMultiplePermissions"))
        assertTrue(mainActivity.contains("Manifest.permission.CAMERA"))
        assertTrue(mainActivity.contains("Manifest.permission.BLUETOOTH_ADVERTISE"))
        assertTrue(mainActivity.contains("Manifest.permission.BLUETOOTH_CONNECT"))
        assertTrue(mainActivity.contains("Manifest.permission.BLUETOOTH_SCAN"))
        assertTrue(mainActivity.contains("proximityController.stopAll()"))
    }

    @Test
    fun zeroLegacySyntheticWalletPackageDeclarationsRemain() {
        val srcRoot = requireNotNull(mainSources.parentFile)
        assertTrue(srcRoot.isDirectory)
        val offenders = srcRoot.walkTopDown()
            .filter { it.isFile && it.extension == "kt" }
            .filter { file ->
                file.useLines { lines ->
                    lines.any { it.trimStart().startsWith("package bg.openwallet.synthetic.wallet") }
                }
            }
            .map { it.relativeTo(srcRoot).path }
            .toList()
        assertEquals("Legacy bg.openwallet.synthetic.wallet package declarations found", emptyList<String>(), offenders)
    }

    private fun localizedStrings(directory: String): Map<String, String> =
        xml("res/$directory/strings.xml").children("string").associate { it.getAttribute("name") to it.textContent }

    private fun xml(path: String): Element = DocumentBuilderFactory.newInstance().apply {
        isNamespaceAware = true
    }.newDocumentBuilder().parse(mainSources.resolve(path)).documentElement

    private fun Element.children(name: String): List<Element> = (0 until childNodes.length)
        .map(childNodes::item)
        .filter { it.nodeType == Node.ELEMENT_NODE && it.nodeName == name }
        .filterIsInstance<Element>()
}
