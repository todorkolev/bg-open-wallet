package bg.openwallet.adapters.providernotifications

import bg.openwallet.services.catalogue.ProviderRole
import bg.openwallet.services.providerregistry.RegistryAction
import bg.openwallet.services.providerregistry.RegistryFixture
import bg.openwallet.services.providerregistry.RegistryRefusal
import java.net.URI
import java.nio.file.Files
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

fun main() {
    mapOf(ProviderRole.WRP_REGISTRAR to "WRPRegistrar", ProviderRole.WALLET_PROVIDER to "WalletProvider",
        ProviderRole.PID_PROVIDER to "PIDProvider", ProviderRole.RP_ACCESS_CA to "WRPAccCertProvider").forEach { (role, type) ->
        positive(role, type)
        println("PASS TS2 $type")
    }
    for (category in listOf("PubEAA", "QTSP", "QEAA", "NON_QUALIFIED_EAA")) {
        val refusal = runCatching { requireTs2Category(category) }.exceptionOrNull() as? NotificationRefusal
        check(refusal?.reason == NotificationReason.CATEGORY_NOT_ADMITTED)
        if (category == "PubEAA") check(refusal.promotionGate == "REGULATION_2025_1569_ARTICLE_5_ANNEX_III_REAL_ACTOR")
        println("PASS TS2 ineligible $category")
    }
    val tests = listOf(
        ::retryAndAmbiguous, ::rejectionAndStaleEtag, ::reconcileDrift, ::unapprovedAndExpired,
        ::slowDeliveryDoesNotBlockOtherAttempts, ::slowReconciliationDoesNotBlockAndDiscardsStaleReply,
        ::payloadExpiryDuringDelivery, ::restartReconcilesCommittedSubmission,
        ::restartPreservesPayloadUntilRegistryConfirmsAuthority, ::idleDurablePurgeAndClose, ::idleInMemoryPurgeAndClose,
    )
    tests.forEach { it(); println("PASS TS2 ${it.name}") }
}

private class Receiver : SyntheticTs2Receiver {
    var calls = 0
    var result: Ts2Reply? = null
    var seen: Ts2Package? = null
    var publication: Ts2Receipt? = null
    var reply: Ts2Receipt? = null

    override fun submit(endpoint: URI, value: Ts2Package, expectedEtag: String): Ts2Reply {
        check(endpoint == SYNTHETIC_TS2_RECEIVER && expectedEtag == "\"initial\"")
        calls++
        if (seen?.version == value.version) check(seen?.idempotencyKey == value.idempotencyKey)
        seen = value
        val receipt = Ts2Receipt("r".repeat(22), value.providerId, value.version, value.digest, "\"accepted\"", false)
        reply = receipt
        return result ?: Ts2Reply.Accepted(receipt)
    }

    override fun current(endpoint: URI, providerId: String): Ts2Receipt? {
        check(endpoint == SYNTHETIC_TS2_RECEIVER)
        return publication
    }
}

private class Case {
    val f = RegistryFixture()
    val receiver = Receiver()
    val adapter = ProviderNotifications(f.registry, receiver, f.fixture.clock, f.fixture.teardown)
    fun event(role: ProviderRole = ProviderRole.PID_PROVIDER) = f.approved(role)
}

private fun positive(role: ProviderRole, type: String) {
    val c = Case()
    val event = c.event(role)
    val (id, version) = event.projection.let { it.providerId to it.version }
    check(c.adapter.queue(event, "\"initial\"").state == DeliveryState.QUEUED)
    check(c.adapter.attempt(id, version).state == DeliveryState.ACCEPTED)
    check(c.adapter.queue(event, "\"initial\"").state == DeliveryState.ACCEPTED)
    val bytes = checkNotNull(c.receiver.seen).bytes().decodeToString()
    check(""""providerType":"$type"""" in bytes)
    check(listOf("maker", "checker", "credential", "private").none { it in bytes })
    c.receiver.publication = c.receiver.reply?.copy(published = true)
    check(c.adapter.reconcile(id, version).state == DeliveryState.SIMULATED_PUBLISHED && c.receiver.calls == 1)
}

private fun retryAndAmbiguous() {
    val c = Case()
    val event = c.event()
    val (id, version) = event.projection.let { it.providerId to it.version }
    c.receiver.result = Ts2Reply.Timeout
    c.adapter.queue(event, "\"initial\"")
    repeat(2) { check(c.adapter.attempt(id, version).state == DeliveryState.SUBMITTED) }
    repeat(2) { check(c.adapter.attempt(id, version).state == DeliveryState.AMBIGUOUS) }
    check(c.receiver.calls == 3)
    c.receiver.publication = c.receiver.reply?.copy(published = true)
    check(c.adapter.reconcile(id, version).state == DeliveryState.SIMULATED_PUBLISHED)
}

private fun rejectionAndStaleEtag() {
    for ((result, state) in listOf(Ts2Reply.Rejected to DeliveryState.REJECTED, Ts2Reply.StaleEtag to DeliveryState.STALE_ETAG)) {
        val c = Case()
        val event = c.event()
        c.receiver.result = result
        c.adapter.queue(event, "\"initial\"")
        check(c.adapter.attempt(event.projection.providerId, event.projection.version).state == state)
        check(c.f.registry.catalogueProjection(c.f.peer, event.projection.providerId) == event.projection)
    }
}

private fun reconcileDrift() {
    val c = Case()
    val event = c.event()
    val (id, version) = event.projection.let { it.providerId to it.version }
    c.adapter.queue(event, "\"initial\"")
    c.adapter.attempt(id, version)
    c.receiver.publication = c.receiver.reply?.copy(digest = "0".repeat(64))
    check(c.adapter.reconcile(id, version).state == DeliveryState.DRIFT)
    val newEvent = c.f.decide(c.f.command(RegistryAction.ROLL_KEY, c.f.application().copy(publicKeySha256 = "b".repeat(64)), version))
    c.adapter.queue(newEvent, "\"initial\"")
    c.adapter.attempt(id, version + 1)
    c.receiver.publication = c.receiver.reply?.copy(version = version + 2)
    check(c.adapter.reconcile(id, version + 1).state == DeliveryState.SUPERSEDED)
}

private fun unapprovedAndExpired() {
    val c = Case()
    val applied = c.f.apply(c.f.application())
    check(runCatching { c.adapter.queue(applied, "\"initial\"") }.exceptionOrNull() is RegistryRefusal)
    check(c.receiver.calls == 0)
    val event = c.f.decide(c.f.command(RegistryAction.APPROVE, c.f.application(), 1))
    c.adapter.queue(event, "\"initial\"")
    c.f.fixture.clock.advance(86_400)
    check(runCatching { c.adapter.attempt(event.projection.providerId, event.projection.version) }.exceptionOrNull() is NotificationRefusal)
    check(c.receiver.calls == 0)
}


private fun slowDeliveryDoesNotBlockOtherAttempts() {
    val registry = RegistryFixture()
    val slow = registry.approved(ProviderRole.PID_PROVIDER)
    val fast = registry.approved(ProviderRole.WRP_REGISTRAR)
    val slowId = slow.projection.providerId
    val started = CountDownLatch(1)
    val release = CountDownLatch(1)
    val slowCalls = AtomicInteger()
    val currentCalls = AtomicInteger()
    val publication = AtomicReference<Ts2Receipt>()
    val receiver = object : SyntheticTs2Receiver {
        override fun submit(endpoint: URI, value: Ts2Package, expectedEtag: String): Ts2Reply {
            val receipt = Ts2Receipt("r".repeat(22), value.providerId, value.version, value.digest, "\"accepted\"", true)
            if (value.providerId != slowId) return Ts2Reply.Accepted(receipt)
            slowCalls.incrementAndGet()
            publication.set(receipt.copy(version = value.version - 1))
            started.countDown()
            check(release.await(5, TimeUnit.SECONDS))
            publication.set(receipt)
            return Ts2Reply.Accepted(receipt)
        }

        override fun current(endpoint: URI, providerId: String): Ts2Receipt? {
            currentCalls.incrementAndGet()
            return publication.get()
        }
    }
    val adapter = ProviderNotifications(registry.registry, receiver, registry.fixture.clock, registry.fixture.teardown)
    val slowVersion = adapter.queue(slow, "\"initial\"").version
    check(slowVersion == 2L)
    Executors.newVirtualThreadPerTaskExecutor().use { executor ->
        try {
            val pending = executor.submit<Delivery> { adapter.attempt(slowId, slowVersion) }
            check(started.await(2, TimeUnit.SECONDS))
            val fastDelivery = executor.submit<Delivery> {
                val queued = adapter.queue(fast, "\"initial\"")
                adapter.attempt(fast.projection.providerId, queued.version)
            }
            check(fastDelivery.get(2, TimeUnit.SECONDS).state == DeliveryState.ACCEPTED)
            val duplicate = adapter.attempt(slowId, slowVersion)
            check(duplicate.state == DeliveryState.SUBMITTED && duplicate.attempts == 1 && slowCalls.get() == 1)
            check(adapter.reconcile(slowId, slowVersion) == duplicate && currentCalls.get() == 0)
            release.countDown()
            val accepted = pending.get(2, TimeUnit.SECONDS)
            check(accepted.state == DeliveryState.ACCEPTED && accepted.receipt?.version == slowVersion)
            check(adapter.reconcile(slowId, slowVersion).state == DeliveryState.SIMULATED_PUBLISHED)
        } finally {
            release.countDown()
        }
    }
}

private fun payloadExpiryDuringDelivery() {
    for (accept in listOf(true, false)) {
        val registry = RegistryFixture()
        val event = registry.approved(ProviderRole.PID_PROVIDER)
        val (id, version) = event.projection.let { it.providerId to it.version }
        val started = CountDownLatch(1)
        val release = CountDownLatch(1)
        val calls = AtomicInteger()
        val receiver = object : SyntheticTs2Receiver {
            override fun submit(endpoint: URI, value: Ts2Package, expectedEtag: String): Ts2Reply {
                calls.incrementAndGet()
                started.countDown()
                check(release.await(5, TimeUnit.SECONDS))
                val receipt = Ts2Receipt("r".repeat(22), value.providerId, value.version, value.digest, "\"accepted\"", false)
                return if (accept) Ts2Reply.Accepted(receipt) else Ts2Reply.Timeout
            }

            override fun current(endpoint: URI, providerId: String) = null
        }
        val metadataHorizon = registry.fixture.teardown.plusSeconds(3600)
        val adapter = ProviderNotifications(registry.registry, receiver, registry.fixture.clock, metadataHorizon)
        val queued = adapter.queue(event, "\"initial\"")
        Executors.newVirtualThreadPerTaskExecutor().use { executor ->
            try {
                val pending = executor.submit<Delivery> { adapter.attempt(id, version) }
                check(started.await(2, TimeUnit.SECONDS))
                registry.fixture.clock.advance(86_401)
                adapter.purge()
                val inFlight = adapter.attempt(id, version)
                check(inFlight.state == DeliveryState.SUBMITTED && inFlight.attempts == 1)
                release.countDown()
                val finished = pending.get(2, TimeUnit.SECONDS)
                if (accept) {
                    check(finished.state == DeliveryState.ACCEPTED)
                    check(finished.receipt == Ts2Receipt("r".repeat(22), id, version, queued.digest, "\"accepted\"", false))
                } else {
                    check(finished.state == DeliveryState.AMBIGUOUS && finished.receipt == null)
                }
                check(adapter.attempt(id, version) == finished && calls.get() == 1)
            } finally {
                release.countDown()
            }
        }
    }
}

private fun slowReconciliationDoesNotBlockAndDiscardsStaleReply() {
    val registry = RegistryFixture()
    val slow = registry.approved(ProviderRole.PID_PROVIDER)
    val fast = registry.approved(ProviderRole.WRP_REGISTRAR)
    val slowId = slow.projection.providerId
    val enteredCurrent = CountDownLatch(1)
    val releaseCurrent = CountDownLatch(1)
    val slowAttempts = AtomicInteger()
    val receiver = object : SyntheticTs2Receiver {
        override fun submit(endpoint: URI, value: Ts2Package, expectedEtag: String): Ts2Reply {
            if (value.providerId == slowId && slowAttempts.incrementAndGet() == 1) return Ts2Reply.Timeout
            return Ts2Reply.Accepted(Ts2Receipt("r".repeat(22), value.providerId, value.version, value.digest, "\"accepted\"", false))
        }

        override fun current(endpoint: URI, providerId: String): Ts2Receipt {
            check(providerId == slowId)
            enteredCurrent.countDown()
            check(releaseCurrent.await(5, TimeUnit.SECONDS))
            return Ts2Receipt("r".repeat(22), providerId, slow.projection.version + 1, "0".repeat(64), "\"observed\"", true)
        }
    }
    val adapter = ProviderNotifications(registry.registry, receiver, registry.fixture.clock, registry.fixture.teardown)
    val version = adapter.queue(slow, "\"initial\"").version
    check(adapter.attempt(slowId, version).state == DeliveryState.SUBMITTED)

    Executors.newVirtualThreadPerTaskExecutor().use { executor ->
        try {
            val pending = executor.submit<Delivery> { adapter.reconcile(slowId, version) }
            check(enteredCurrent.await(2, TimeUnit.SECONDS))
            val completed = executor.submit<Delivery> {
                val fastVersion = adapter.queue(fast, "\"initial\"").version
                adapter.purge()
                check(adapter.attempt(fast.projection.providerId, fastVersion).state == DeliveryState.ACCEPTED)
                adapter.attempt(slowId, version)
            }.get(2, TimeUnit.SECONDS)
            check(completed.state == DeliveryState.ACCEPTED && completed.attempts == 2)

            releaseCurrent.countDown()
            check(pending.get(2, TimeUnit.SECONDS) == completed)
            check(adapter.queue(slow, "\"initial\"") == completed)
        } finally {
            releaseCurrent.countDown()
        }
    }
}


private fun restartReconcilesCommittedSubmission() {
    val root = Files.createTempDirectory("ts2-recovery-")
    val state = root.resolve("notifications")
    val registry = RegistryFixture()
    val event = registry.approved(ProviderRole.PID_PROVIDER)
    val id = event.projection.providerId
    val version = event.projection.version
    var committed: Ts2Receipt? = null
    var submitCalls = 0
    var reconcileCalls = 0
    class LostSubmission : Error()
    val receiver = object : SyntheticTs2Receiver {
        override fun submit(endpoint: URI, value: Ts2Package, expectedEtag: String): Ts2Reply {
            check(endpoint == SYNTHETIC_TS2_RECEIVER && expectedEtag == "\"initial\"")
            check(value.providerId == id && value.version == version)
            submitCalls++
            committed = Ts2Receipt("r".repeat(22), id, version, value.digest, "\"accepted\"", false)
            throw LostSubmission()
        }

        override fun current(endpoint: URI, providerId: String): Ts2Receipt? {
            check(endpoint == SYNTHETIC_TS2_RECEIVER && providerId == id)
            reconcileCalls++
            return committed
        }
    }
    fun open() = ProviderNotifications(registry.registry, receiver, registry.fixture.clock,
        registry.fixture.teardown.plusSeconds(3600), stateFile = state)
    try {
        open().use { adapter ->
            check(adapter.queue(event, "\"initial\"").state == DeliveryState.QUEUED)
        }
        open().use { adapter ->
            check(runCatching { adapter.attempt(id, version) }.exceptionOrNull() is LostSubmission)
        }
        // The receiver committed, and the sender died before recording the receipt. The payload expires.
        registry.fixture.clock.advance(86_401)
        open().use { adapter ->
            val recovered = adapter.attempt(id, version)
            check(recovered.state == DeliveryState.ACCEPTED && recovered.attempts == 1 && recovered.receipt == committed)
        }
        val accepted = checkNotNull(committed)
        committed = null
        open().use { adapter ->
            check(adapter.attempt(id, version).receipt == accepted)
        }
        check(submitCalls == 1 && reconcileCalls == 1)
    } finally {
        Files.deleteIfExists(root.resolve(".notifications.lock"))
        Files.deleteIfExists(state)
        Files.delete(root)
    }
}

private fun restartPreservesPayloadUntilRegistryConfirmsAuthority() {
    for (queuedOnly in listOf(true, false)) {
        val root = Files.createTempDirectory("ts2-authority-")
        val state = root.resolve("notifications")
        val original = RegistryFixture()
        val event = original.approved(ProviderRole.PID_PROVIDER)
        val (id, version) = event.projection.let { it.providerId to it.version }
        val receiver = Receiver().apply { result = Ts2Reply.Timeout }
        fun open(fixture: RegistryFixture) = ProviderNotifications(fixture.registry, receiver, fixture.fixture.clock,
            fixture.fixture.teardown, stateFile = state)
        try {
            val pending = open(original).use { adapter ->
                val queued = adapter.queue(event, "\"initial\"")
                if (queuedOnly) queued else adapter.attempt(id, version)
            }
            val durablePending = Files.readAllBytes(state)
            val recovered = RegistryFixture()
            check(recovered.registry.lifecycleEvents(0, 100).isEmpty())
            val callsBeforeRestart = receiver.calls
            open(recovered).use { adapter ->
                repeat(2) { check(adapter.attempt(id, version) == pending) }
                check(receiver.calls == callsBeforeRestart && Files.readAllBytes(state).contentEquals(durablePending))

                recovered.approved(ProviderRole.PID_PROVIDER)
                receiver.result = null
                val accepted = adapter.attempt(id, version)
                check(accepted.state == DeliveryState.ACCEPTED && accepted.attempts == pending.attempts + 1)
                check(receiver.seen?.digest == pending.digest && receiver.calls == callsBeforeRestart + 1)
            }
        } finally {
            Files.deleteIfExists(root.resolve(".notifications.lock"))
            Files.deleteIfExists(state)
            Files.delete(root)
        }
    }
}

private fun idleDurablePurgeAndClose() {
    val root = Files.createTempDirectory("ts2-idle-purge-")
    val state = root.resolve("notifications")
    val registry = RegistryFixture()
    val event = registry.approved(ProviderRole.PID_PROVIDER)
    val (id, version) = event.projection.let { it.providerId to it.version }
    val now = AtomicReference(registry.fixture.clock.instant())
    val maintenanceThread = AtomicReference<Thread>()
    val swept = CountDownLatch(1)
    val payloadExpiry = event.createdAt.plusSeconds(86_400)
    val clock = object : Clock() {
        override fun getZone(): ZoneId = ZoneOffset.UTC
        override fun withZone(zone: ZoneId): Clock {
            require(zone == ZoneOffset.UTC)
            return this
        }
        override fun instant(): Instant = now.get().also { at ->
            val thread = Thread.currentThread()
            if (at >= payloadExpiry && thread.name == "provider-notifications-purge") {
                maintenanceThread.set(thread)
                swept.countDown()
            }
        }
    }
    val receiver = Receiver()
    val adapter = ProviderNotifications(registry.registry, receiver, clock, registry.fixture.teardown.plusSeconds(3600),
        stateFile = state, purgeInterval = Duration.ofMillis(10))
    try {
        adapter.use {
            check(it.queue(event, "\"initial\"").state == DeliveryState.QUEUED)
            val payloadMarker = "https://provider.bg-open-wallet.test"
            check(payloadMarker in Files.readString(state, Charsets.ISO_8859_1))
            now.set(payloadExpiry)
            check(swept.await(5, TimeUnit.SECONDS))
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
            while (payloadMarker in Files.readString(state, Charsets.ISO_8859_1) && System.nanoTime() < deadline) {
                Thread.sleep(5)
            }
            check(payloadMarker !in Files.readString(state, Charsets.ISO_8859_1))
        }
        val worker = checkNotNull(maintenanceThread.get())
        worker.join(5_000)
        check(worker.isDaemon && !worker.isAlive)
        ProviderNotifications(registry.registry, receiver, clock, registry.fixture.teardown.plusSeconds(3600), stateFile = state)
            .use { check(it.attempt(id, version).state == DeliveryState.REJECTED && receiver.calls == 0) }
    } finally {
        Files.deleteIfExists(root.resolve(".notifications.lock"))
        Files.deleteIfExists(state)
        Files.delete(root)
    }
}

private fun idleInMemoryPurgeAndClose() {
    val registry = RegistryFixture()
    val event = registry.approved(ProviderRole.PID_PROVIDER)
    val projection = event.projection
    val payloadExpiry = minOf(event.createdAt.plusSeconds(86_400), projection.expiresAt)
    val metadataExpiry = payloadExpiry.plusSeconds(60)
    val now = AtomicReference(registry.fixture.clock.instant())
    val maintenanceThread = AtomicReference<Thread>()
    val payloadSweep = CountDownLatch(1)
    val metadataSweep = CountDownLatch(1)
    val clock = object : Clock() {
        override fun getZone(): ZoneId = ZoneOffset.UTC
        override fun withZone(zone: ZoneId): Clock {
            require(zone == ZoneOffset.UTC)
            return this
        }
        override fun instant(): Instant = now.get().also { at ->
            val thread = Thread.currentThread()
            if (thread.name == "provider-notifications-purge") {
                maintenanceThread.set(thread)
                if (at >= payloadExpiry) payloadSweep.countDown()
                if (at >= metadataExpiry) metadataSweep.countDown()
            }
        }
    }

    val adapter = ProviderNotifications(registry.registry, Receiver(), clock, metadataExpiry, purgeInterval = Duration.ofMillis(10))
    // Public queue operations trigger their own purge. Inspect the idle queue under its monitor.
    val entries = ProviderNotifications::class.java.getDeclaredField("entries").apply { isAccessible = true }
    fun row(): NotificationRow? =
        (entries.get(adapter) as Map<*, *>)[projection.providerId to projection.version] as NotificationRow?

    adapter.use {
        check(it.queue(event, "\"initial\"").state == DeliveryState.QUEUED)
        synchronized(it) { check(checkNotNull(row()).payload != null) }
        now.set(payloadExpiry)
        check(payloadSweep.await(5, TimeUnit.SECONDS))
        synchronized(it) {
            val expired = checkNotNull(row())
            check(expired.payload == null && expired.event == null && expired.delivery.state == DeliveryState.REJECTED)
        }
        now.set(metadataExpiry)
        check(metadataSweep.await(5, TimeUnit.SECONDS))
        synchronized(it) { check(row() == null) }
    }
    val worker = checkNotNull(maintenanceThread.get())
    worker.join(5_000)
    check(worker.isDaemon && !worker.isAlive)
}
