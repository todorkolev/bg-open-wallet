package bg.openwallet.synthetic.wallet

import android.app.Activity
import android.app.Application
import bg.openwallet.synthetic.wallet.gateway.PaymentDeviceAuthKind
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class PlatformSigningPromptTest {
    private fun testSignature(): Signature {
        val pair = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()
        return Signature.getInstance("SHA256withECDSA").apply { initSign(pair.private) }
    }

    @Test
    fun symmetricMutualExclusionAndCancelDeviceAuthCoordinateBothPrompts() {
        val mainThread = Executors.newSingleThreadExecutor()
        val worker = Executors.newSingleThreadExecutor()
        val mainThreadRef = AtomicReference<Thread>()
        mainThread.submit { mainThreadRef.set(Thread.currentThread()) }.get(5, TimeUnit.SECONDS)

        val devicePromptLaunched = CountDownLatch(1)
        val deviceCancelInvoked = AtomicBoolean(false)
        val signingLaunched = CountDownLatch(1)
        val signingCompleteRef = AtomicReference<() -> Unit>()
        val signingLaunchCount = AtomicInteger(0)

        val prompt = PlatformSigningPrompt(
            context = Application(),
            executorProvider = { Executor { command -> mainThread.execute(command) } },
            isMainThread = { Thread.currentThread() === mainThreadRef.get() },
            activityActiveCheck = { true },
            deviceSecureCheck = { true },
            launchDeviceAuthPrompt = { _, _, _, _, _ ->
                devicePromptLaunched.countDown()
                ({ deviceCancelInvoked.set(true) })
            },
            launchSigningPrompt = { _, _, _, onSuccess, _ ->
                signingLaunchCount.incrementAndGet()
                signingCompleteRef.set(onSuccess)
                signingLaunched.countDown()
                ({})
            },
        )
        val host = Activity()
        mainThread.submit { prompt.attach(host) }.get(5, TimeUnit.SECONDS)

        try {
            // 0. cancelDeviceAuth() when idle is a safe no-op.
            prompt.cancelDeviceAuth()

            // 1. Start device auth prompt and wait until it is active.
            val deviceOutcomes = mutableListOf<DeviceAuthOutcome>()
            val deviceOutcomeLatch = CountDownLatch(1)
            prompt.authenticateDevice("Confirm payment", "Verify") { outcome ->
                deviceOutcomes += outcome
                deviceOutcomeLatch.countDown()
            }
            assertTrue(devicePromptLaunched.await(5, TimeUnit.SECONDS))

            // 2. While device auth is active, authenticate(signature) MUST be rejected symmetrically
            // without launching a signing prompt or cancelling the active device auth prompt.
            val concurrentSignFailure = worker.submit<Throwable?> {
                runCatching { prompt.authenticate(testSignature()) }.exceptionOrNull()
            }.get(5, TimeUnit.SECONDS)
            assertTrue("Expected SecurityException, got $concurrentSignFailure", concurrentSignFailure is SecurityException)
            assertEquals(0, signingLaunchCount.get())
            assertFalse(deviceCancelInvoked.get())
            assertTrue(deviceOutcomes.isEmpty())

            // 3. cancelDeviceAuth() cancels the active device auth prompt and delivers Cancelled exactly once.
            prompt.cancelDeviceAuth()
            assertTrue(deviceOutcomeLatch.await(5, TimeUnit.SECONDS))
            assertTrue(deviceCancelInvoked.get())
            assertEquals(listOf(DeviceAuthOutcome.Cancelled), deviceOutcomes)

            // 4. After cancellation, authenticate(signature) is allowed to start.
            val signingFuture = worker.submit { prompt.authenticate(testSignature()) }
            assertTrue(signingLaunched.await(5, TimeUnit.SECONDS))
            assertEquals(1, signingLaunchCount.get())

            // 5. While signing prompt is active, authenticateDevice() MUST immediately deliver Cancelled.
            val blockedDeviceOutcome = AtomicReference<DeviceAuthOutcome>()
            val blockedLatch = CountDownLatch(1)
            prompt.authenticateDevice("Confirm payment", "Verify") { outcome ->
                blockedDeviceOutcome.set(outcome)
                blockedLatch.countDown()
            }
            assertTrue(blockedLatch.await(5, TimeUnit.SECONDS))
            assertEquals(DeviceAuthOutcome.Cancelled, blockedDeviceOutcome.get())

            // 6. Completing the active signing prompt unblocks authenticate(signature) cleanly.
            mainThread.submit { signingCompleteRef.get().invoke() }.get(5, TimeUnit.SECONDS)
            signingFuture.get(5, TimeUnit.SECONDS)
        } finally {
            mainThread.submit { prompt.detach(host) }.get(5, TimeUnit.SECONDS)
            worker.shutdownNow()
            mainThread.shutdownNow()
        }
    }

    @Test
    fun authenticateDeviceDeliversAuthenticatedKindWhenIdle() {
        val directExecutor = Executor { it.run() }
        val prompt = PlatformSigningPrompt(
            context = Application(),
            executorProvider = { directExecutor },
            isMainThread = { true },
            activityActiveCheck = { true },
            deviceSecureCheck = { true },
            launchDeviceAuthPrompt = { _, _, _, _, onOutcome ->
                onOutcome(DeviceAuthOutcome.Authenticated(PaymentDeviceAuthKind.DEVICE_CREDENTIAL))
                ({})
            },
            launchSigningPrompt = { _, _, _, _, _ -> ({}) },
        )
        val host = Activity()
        prompt.attach(host)
        var observed: DeviceAuthOutcome? = null
        prompt.authenticateDevice("Confirm", "Verify") { observed = it }
        assertEquals(DeviceAuthOutcome.Authenticated(PaymentDeviceAuthKind.DEVICE_CREDENTIAL), observed)
        prompt.detach(host)
    }
}
