package bg.openwallet.synthetic.wallet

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
        assertEquals(listOf("android.permission.INTERNET", "android.permission.USE_BIOMETRIC"), manifest.children("uses-permission")
            .filter { it.getAttributeNS(tools, "node") != "remove" }
            .map { it.getAttributeNS(android, "name") })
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
