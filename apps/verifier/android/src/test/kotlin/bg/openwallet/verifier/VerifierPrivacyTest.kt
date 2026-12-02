package bg.openwallet.verifier

import bg.openwallet.androidwallet.LocalDiagnosticRecord
import bg.openwallet.androidwallet.PayloadFreeTelemetryPolicy
import bg.openwallet.verifier.proximity.CheckOutcome
import bg.openwallet.verifier.proximity.ExchangeStage
import bg.openwallet.verifier.proximity.ProximityFixture
import bg.openwallet.verifier.proximity.RefusalCode
import java.io.File
import java.security.ProviderException
import javax.xml.parsers.DocumentBuilderFactory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class VerifierPrivacyTest {
    private val sources = File(checkNotNull(System.getProperty("verifier.mainSources")))
    private val canaries = listOf("token", "auth-code", "nonce", "credential", "response", "mdoc-qr", "pii")
        .map { "bgow-canary-$it-ZdP8Q6n" }

    @Test fun allDiagnosticEventsArePayloadFree() {
        val records = mutableListOf<LocalDiagnosticRecord>()
        val diagnostics = VerifierDiagnostics(37) {
            PayloadFreeTelemetryPolicy.admit(it)
            records += it
        }
        VerifierDiagnostics.HealthCode.entries.forEach(diagnostics::admit)
        assertTrue(records.size == 2)
        records.forEach(::checkDiagnosticSurface)
    }

    @Test fun theDiagnosticOracleDetectsEachCanaryWhenAnEventIsMutated() {
        val records = mutableListOf<LocalDiagnosticRecord>()
        VerifierDiagnostics(37, admitRecord = records::add).admit(VerifierDiagnostics.HealthCode.EXCHANGE_COMPLETED)
        val control = records.single()
        assertEquals(VerifierDiagnostics.DEFAULT_PROFILE_ID, control.profileId)
        assertFalse(control.buildId.contains("synthetic", ignoreCase = true))
        checkDiagnosticSurface(control)
        canaries.forEach { canary ->
            assertThrows(AssertionError::class.java) { checkDiagnosticSurface(control.copy(rawMessage = canary)) }
            assertThrows(AssertionError::class.java) { checkDiagnosticSurface(control.copy(payload = canary.toByteArray())) }
            assertThrows(IllegalArgumentException::class.java) {
                PayloadFreeTelemetryPolicy.admit(control.copy(payload = canary.toByteArray()))
            }
        }
    }

    @Test fun localizedDecisionsAndExchangeDetailsHaveMatchingResources() {
        val xml = DocumentBuilderFactory.newInstance().newDocumentBuilder()
        fun strings(folder: String): Map<String, String> {
            val rows = xml.parse(sources.resolve("res/$folder/strings.xml")).getElementsByTagName("string")
            return (0 until rows.length).associate { index ->
                val row = rows.item(index)
                row.attributes.getNamedItem("name").nodeValue to row.textContent
            }
        }
        val bg = strings("values")
        val en = strings("values-en")
        assertEquals(bg.keys, en.keys)
        assertTrue((bg.values + en.values).all(String::isNotBlank))
        assertFalse("banner" in bg)
        assertFalse("demo_mode" in bg)
        for (id in listOf("adult_confirmed", "adult_unconfirmed", "refused", "show_protocol_details", "hide_protocol_details")) {
            assertTrue(bg.getValue(id) != en.getValue(id))
        }
    }

    @Test fun applicationHasNoDataStoreLoggingOrNetworkEntrypoint() {
        val manifest = sources.resolve("AndroidManifest.xml").readText()
        assertTrue(manifest.contains("android:allowBackup=\"false\""))
        assertTrue(manifest.contains("@xml/backup_rules") && manifest.contains("@xml/data_extraction_rules"))
        val manifestDoc = DocumentBuilderFactory.newInstance().apply { isNamespaceAware = true }
            .newDocumentBuilder().parse(sources.resolve("AndroidManifest.xml")).documentElement
        val androidNs = "http://schemas.android.com/apk/res/android"
        val toolsNs = "http://schemas.android.com/tools"
        val nodes = manifestDoc.getElementsByTagName("uses-permission")
        val declaredPermissionElements = (0 until nodes.length)
            .map { nodes.item(it) as org.w3c.dom.Element }
            .filter { it.getAttributeNS(toolsNs, "node") != "remove" }
        val declaredPermissions = declaredPermissionElements.map { it.getAttributeNS(androidNs, "name") }
        assertEquals(
            listOf(
                "android.permission.CAMERA",
                "android.permission.NFC",
                "android.permission.BLUETOOTH",
                "android.permission.BLUETOOTH_ADMIN",
                "android.permission.ACCESS_FINE_LOCATION",
                "android.permission.BLUETOOTH_SCAN",
                "android.permission.BLUETOOTH_CONNECT",
            ),
            declaredPermissions,
        )
        for (legacyPerm in setOf(
            "android.permission.BLUETOOTH",
            "android.permission.BLUETOOTH_ADMIN",
            "android.permission.ACCESS_FINE_LOCATION",
        )) {
            val element = declaredPermissionElements.single { it.getAttributeNS(androidNs, "name") == legacyPerm }
            assertEquals("30", element.getAttributeNS(androidNs, "maxSdkVersion"))
        }
        assertFalse(manifest.contains("android.permission.INTERNET"))
        for (path in listOf("xml/backup_rules.xml", "xml/data_extraction_rules.xml")) {
            val rules = sources.resolve("res/$path").readText()
            for (domain in listOf("root", "file", "database", "sharedpref", "external", "device_root",
                "device_file", "device_database", "device_sharedpref")) {
                assertTrue(rules.contains("exclude domain=\"$domain\" path=\".\""))
            }
        }
        val forbidden = Regex(
            """android\.util\.Log|\bprintln\(|Timber|FileLogger|Crashlytics|Firebase|""" +
                """getSharedPreferences\(|openFileOutput\(|getExternalFilesDir\(|https?://""",
        )
        val roots = listOf(sources, sources.resolve("../../proximity-core/src/main").canonicalFile)
        for (root in roots) {
            assertTrue(root.isDirectory)
            root.walkTopDown().filter { it.extension == "kt" }.forEach {
                assertFalse(it.name, forbidden.containsMatchIn(it.readText()))
            }
        }
    }

    @Test fun preSessionProviderFailureDoesNotReportFalseErasureFailure() {
        val session = VerifierSession()
        val result = session.executeExchange(
            fixture = ProximityFixture.ADULT,
            prepare = { throw ProviderException("keystore unavailable before session start") },
            onStage = {},
        )
        assertEquals(CheckOutcome.Refused(RefusalCode.EXCHANGE_FAILED), result.outcome)
        assertEquals(ExchangeStage.WAITING, result.stage)
        assertTrue(result.sessionBytesErased)
    }

    @Test fun zeroLegacySyntheticVerifierPackageDeclarationsRemain() {
        val roots = listOf(
            requireNotNull(sources.parentFile),
            sources.resolve("../../proximity-core/src").canonicalFile,
        )
        val offenders = roots.flatMap { root ->
            assertTrue(root.isDirectory)
            root.walkTopDown()
                .filter { it.isFile && it.extension == "kt" }
                .filter { file ->
                    file.useLines { lines ->
                        lines.any { it.trimStart().startsWith("package bg.openwallet.synthetic.verifier") }
                    }
                }
                .map { it.relativeTo(root).path }
                .toList()
        }
        assertEquals("Legacy bg.openwallet.synthetic.verifier package declarations found", emptyList<String>(), offenders)

        val mainActivity = sources.resolve("kotlin/bg/openwallet/verifier/MainActivity.kt").readText()
        assertTrue(mainActivity.contains("RequestMultiplePermissions"))
        assertTrue(mainActivity.contains("Manifest.permission.CAMERA"))
        assertTrue(mainActivity.contains("Manifest.permission.BLUETOOTH_SCAN"))
        assertTrue(mainActivity.contains("Manifest.permission.BLUETOOTH_CONNECT"))
        assertTrue(mainActivity.contains("proximityController.onActivityResume(this)"))
        assertTrue(mainActivity.contains("proximityController.onActivityPause(this)"))
    }

    private fun checkDiagnosticSurface(record: LocalDiagnosticRecord) {
        val emitted = record.toString() + record.payload?.decodeToString().orEmpty()
        assertTrue(canaries.none(emitted::contains))
        PayloadFreeTelemetryPolicy.admit(record)
    }
}
