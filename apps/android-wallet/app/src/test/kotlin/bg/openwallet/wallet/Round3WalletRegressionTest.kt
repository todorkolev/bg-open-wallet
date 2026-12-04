package bg.openwallet.wallet

import android.app.Application
import bg.openwallet.androidwallet.DisclosureMinimizer
import bg.openwallet.androidwallet.MdocDeviceRequestVerifier
import bg.openwallet.androidwallet.MdocDeviceResponseBuilder
import bg.openwallet.androidwallet.MdocRefusalReason
import bg.openwallet.androidwallet.MdocRequestRefused
import bg.openwallet.androidwallet.WalletOwnedMdocEngagement
import bg.openwallet.wallet.proximity.ProximityRadioController
import java.io.File
import java.security.Signature
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** Round-3 wallet regressions: L2 peer gating, L3 completed sessions, M2 PID age profile, H2/M1 wiring. */
class Round3WalletRegressionTest {
    private val pki = TestReaderPki()
    private val pidDoc = DisclosureMinimizer.PID_DOCUMENT_TYPE
    private val mainSources = File(requireNotNull(System.getProperty("wallet.mainSources")))

    private fun source(relative: String) = File(mainSources, relative).readText()
    private fun flavourSource(flavour: String, relative: String) = File(mainSources.parentFile, "$flavour/$relative").readText()

    @Test
    fun framesAfterApprovalAreSilentlyIgnoredAndNeverBecomeARefusal() {
        val controller = ProximityRadioController(Application())
        val engagement = WalletOwnedMdocEngagement.start()
        val policy = pki.accessPolicy()
        controller.startPresentation(engagement, hasBlePermissions = false, trustedReaderRoots = listOf(pki.root), readerAccessPolicy = policy)
        assertFalse(controller.shouldIgnoreIncomingFrame())
        val reader = TestReaderSession(engagement)
        val sent = mutableListOf<ByteArray>()
        controller.receiveIncomingSessionEstablishment(
            reader.establishment(reader.signedRequest(pki)),
            trustedReaderRoots = listOf(pki.root),
            sendOverTransport = { sent += it.copyOf(); true },
            trustedTime = { java.time.Instant.now() },
            readerAccessPolicy = policy,
        )
        assertTrue("frames are dropped while consent is pending", controller.shouldIgnoreIncomingFrame())
        val holderKey = testP256()
        val approved = controller.approvePendingPresentation { transcript, request ->
            MdocDeviceResponseBuilder.build(request, TestReaderSession.issuerSigned(), transcript) { message ->
                Signature.getInstance("SHA256withECDSA").run {
                    initSign(holderKey.private)
                    update(message)
                    sign()
                }
            }
        }
        assertTrue(approved)
        assertEquals(1, sent.size)
        assertFalse(controller.hasPendingConsentRequest)
        // L3: a late reader frame after the completed exchange is ignored, not processed as a new
        // SessionEstablishment that would be refused and turn a success into an error.
        assertTrue(controller.shouldIgnoreIncomingFrame())
        assertNull(controller.state.value.refusalReason)
        // A new presentation starts a fresh exchange.
        controller.startPresentation(WalletOwnedMdocEngagement.start(), hasBlePermissions = false, trustedReaderRoots = listOf(pki.root))
        assertFalse(controller.shouldIgnoreIncomingFrame())
        controller.stopPresentation()
    }

    @Test
    fun pidAgeProfileReleasesOnlyAgeOver18FromThePidNamespace() {
        val controller = ProximityRadioController(Application())
        val engagement = WalletOwnedMdocEngagement.start()
        val policy = pki.accessPolicy()
        controller.startPresentation(engagement, hasBlePermissions = false, trustedReaderRoots = listOf(pki.root), readerAccessPolicy = policy)
        val reader = TestReaderSession(engagement)
        val pidCredential = TestReaderSession.issuerSigned(docType = pidDoc, namespace = pidDoc, marker = "pid-family-name")
        val pool = PidBatchPool(lowWaterMark = 1)
        pool.addBatch(listOf(
            SingleUsePidInstance("av-1", "a1", 1, TestReaderSession.issuerSigned()),
            SingleUsePidInstance("pid-1", "a2", 2, pidCredential),
        ))
        val request = controller.receiveIncomingSessionEstablishment(
            reader.establishment(reader.signedRequest(pki, reader.ageItems(docType = pidDoc, namespace = pidDoc))),
            trustedReaderRoots = listOf(pki.root),
            requestGate = { ProximityRequestGate.requireSatisfiable(it, pool) },
            trustedTime = { java.time.Instant.now() },
            readerAccessPolicy = policy,
        )
        assertEquals(pidDoc, request.docType)
        assertEquals(mapOf(pidDoc to listOf("age_over_18")), request.requestedElements)
        assertFalse(request.anyIntentToRetain)
        assertTrue(request.readerAuthVerified)

        // The pool hands out the PID instance for a PID request and leaves the av.1 instance.
        val consumed = pool.consumeNextForPresentation(docType = pidDoc)
        assertEquals("pid-1", consumed.instance.instanceId)
        assertEquals(1, pool.remainingCount)
        val response = MdocDeviceResponseBuilder.build(request, consumed.instance.encodedCredential, reader.transcript) { message ->
            Signature.getInstance("SHA256withECDSA").run {
                initSign(testP256().private)
                update(message)
                sign()
            }
        }
        val text = String(response, Charsets.ISO_8859_1)
        assertTrue(text.contains("age_over_18") && text.contains(pidDoc))
        assertFalse(text.contains("pid-family-name") || text.contains("resident_marker"))
        assertEquals(
            "no PID instance left -> fail closed",
            MdocRefusalReason.CREDENTIAL_UNAVAILABLE,
            assertThrows(MdocRequestRefused::class.java) { ProximityRequestGate.requireSatisfiable(request, pool) }.reason,
        )
    }

    @Test
    fun pidProfileRejectsExtraAttributesAndMismatchedNamespaces() {
        fun refused(items: (TestReaderSession) -> ByteArray): MdocRefusalReason {
            val controller = ProximityRadioController(Application())
            val engagement = WalletOwnedMdocEngagement.start()
            val policy = pki.accessPolicy(allowedAttributes = setOf("age_over_18", "family_name"))
            controller.startPresentation(engagement, hasBlePermissions = false, trustedReaderRoots = listOf(pki.root), readerAccessPolicy = policy)
            val reader = TestReaderSession(engagement)
            val pool = PidBatchPool(lowWaterMark = 1).apply {
                addBatch(listOf(SingleUsePidInstance("pid-1", "a1", 1, TestReaderSession.issuerSigned(docType = pidDoc, namespace = pidDoc))))
            }
            val error = assertThrows(MdocRequestRefused::class.java) {
                controller.receiveIncomingSessionEstablishment(
                    reader.establishment(reader.signedRequest(pki, items(reader))),
                    trustedReaderRoots = listOf(pki.root),
                    requestGate = { ProximityRequestGate.requireSatisfiable(it, pool) },
                    trustedTime = { java.time.Instant.now() },
                    readerAccessPolicy = policy,
                )
            }
            assertEquals("the gate never consumes", 1, pool.remainingCount)
            return error.reason
        }
        assertEquals(MdocRefusalReason.ELEMENT_NOT_AVAILABLE, refused { it.ageItems(docType = pidDoc, namespace = pidDoc, elements = listOf("age_over_18", "family_name")) })
        assertEquals(MdocRefusalReason.ELEMENT_NOT_AVAILABLE, refused { it.ageItems(docType = pidDoc, namespace = DisclosureMinimizer.AGE_DOCUMENT_TYPE) })
        assertEquals(MdocRefusalReason.ELEMENT_NOT_AVAILABLE, refused { it.ageItems(docType = pidDoc, namespace = pidDoc, elements = listOf("family_name")) })
        assertEquals(MdocRefusalReason.DOCTYPE_MISMATCH, refused { it.ageItems(docType = "org.iso.18013.5.1.mDL", namespace = "org.iso.18013.5.1") })
        assertEquals(MdocRefusalReason.INTENT_TO_RETAIN, refused { it.ageItems(docType = pidDoc, namespace = pidDoc, intentToRetain = true) })
        // An av.1 request is not answered from a PID-only pool.
        assertEquals(MdocRefusalReason.CREDENTIAL_UNAVAILABLE, refused { it.ageItems() })
        assertTrue(DisclosureMinimizer.AGE_PRESENTABLE_DOCUMENT_TYPES == setOf(DisclosureMinimizer.AGE_DOCUMENT_TYPE, pidDoc))
        MdocDeviceRequestVerifier.requireAgeProfile(
            bg.openwallet.androidwallet.ParsedMdocDeviceRequest("1.0", pidDoc, mapOf(pidDoc to listOf("age_over_18")), true, "Reader", true),
        )
    }

    @Test
    fun bothFlavoursInjectTheProductionCredentialAuthorizer() {
        for (flavour in listOf("production", "synthetic")) {
            val factory = flavourSource(flavour, "kotlin/bg/openwallet/wallet/WalletGatewayFactory.kt")
            assertTrue("$flavour builds the production authorizer", factory.contains("val authorization = LiveCredentialWiring.authorization("))
            assertTrue("$flavour installs the production authorizer", factory.contains("credentialAuthorization = authorization"))
            assertTrue("$flavour passes the FULL membership authorizer", factory.contains("membershipAuthorization = membership"))
            assertFalse("$flavour never injects a null authorizer", factory.contains("credentialAuthorization = null"))
        }
        val wiring = source("kotlin/bg/openwallet/wallet/net/LiveWalletCredentialAuthorization.kt")
        assertTrue(wiring.contains("LiveWalletCredentialAuthorization(keys, extendedIssuer(settings, transport), REDIRECT_URI"))
    }

    @Test
    fun peerDecisionIsSyntheticOnlyAndTrustRefreshIsWired() {
        val screens = source("kotlin/bg/openwallet/wallet/FullPresentationScreens.kt")
        assertTrue("L2: the simulated peer decision is synthetic-only", screens.contains("SYNTHETIC_UI && engagement != null) EqualDecision(\"peer\""))
        assertFalse(Regex("""else if \(engagement != null\) EqualDecision\("peer"""").containsMatchIn(screens))

        val session = source("kotlin/bg/openwallet/wallet/WalletSession.kt")
        assertTrue("M1: startup refresh", session.contains("refreshTrustList(silent = true)"))
        assertTrue(session.contains("trustStore.import(it)"))
        val settings = source("kotlin/bg/openwallet/wallet/SettingsScreen.kt")
        assertTrue("M1: Settings refresh", settings.contains("\"trust_list_refresh\"") && settings.contains("session.refreshTrustList"))

        val build = File(mainSources.parentFile.parentFile, "build.gradle.kts").readText()
        assertTrue(build.contains("it.name == \"assembleProductionRelease\" || it.name == \"bundleProductionRelease\""))
        assertTrue(build.contains("dependsOn(verifyProductionTrustAnchors)"))
        assertTrue(build.contains("packagePath.set(\"bg/openwallet/wallet/trust\")"))
    }

    @Test
    fun pidKeysRequireRecentDeviceAuthenticationAndReaderAnchorOverflowIsRejected() {
        val prefix = bg.openwallet.wallet.net.AndroidKeystoreCredentialKeys.ALIAS_PREFIX
        val pid = bg.openwallet.wallet.net.AndroidKeystoreCredentialKeys.keyPolicy(prefix + "pid.fresh")
        assertTrue(pid.unlockedDeviceRequired && pid.authWindowSeconds > 0)
        for (alias in listOf("dpop", "instance")) {
            val transport = bg.openwallet.wallet.net.AndroidKeystoreCredentialKeys.keyPolicy(prefix + alias)
            assertFalse(transport.unlockedDeviceRequired)
            assertEquals(0, transport.authWindowSeconds)
        }

        val anchors = bg.openwallet.wallet.proximity.ReaderTrustAnchors
        assertThrows(bg.openwallet.wallet.proximity.ReaderTrustAnchors.TooManyRoots::class.java) {
            anchors.admitDer(List(65) { byteArrayOf() })
        }
        assertThrows(bg.openwallet.wallet.proximity.ReaderTrustAnchors.TooManyRoots::class.java) {
            anchors.admit(List(65) { "a" }.joinToString("\n"))
        }
        assertTrue(anchors.admitDer(List(64) { byteArrayOf() }).isEmpty())
    }

}
