package bg.openwallet.infra.keys

import java.net.InetSocketAddress
import java.nio.file.Path
import java.security.KeyFactory
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.X509EncodedKeySpec
import java.time.Instant
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/** Controlled-clock contract over a real isolated SoftHSM token; never a live provider result. */
fun main(args: Array<String>) {
    require(args.size == 2 && args[0] in setOf("trust-bootstrap", "trust", "wia-status", "ka-status",
        "trusted-time", "rp-registry", "pid-status", "run-certificates", "run-certs-wallet"))
    requireImageProductionClasses()
    // The genesis modes chain links a day apart, so their run is five days long; the others use the 25 h run.
    val fixture = if (args[0] in setOf("trusted-time", "rp-registry", "pid-status"))
        temporalFixture(java.time.Duration.ofDays(5)) else temporalFixture()
    val catalogue = KeyCatalogue.load(Path.of(args[1]).resolve("catalogue.json"))
    val issuer = TypedKeyBroker("non-live-temporal-identity", catalogue).provisionStaticCatalogue()
    val root = CertificateFactory.getInstance("X.509")
        .generateCertificate(issuer.trustRootDer().inputStream()) as X509Certificate
    val manager = issuer.issue("spiffe://bg-open-wallet.test/ops-platform")
    val outsider = issuer.issue("spiffe://bg-open-wallet.test/unrelated")
    if (args[0] in setOf("trusted-time", "rp-registry", "pid-status")) {
        genesisMode(args[0], catalogue, root, issuer, fixture)
        return
    }
    if (args[0] == "run-certificates") {
        runCertificates(catalogue, root, issuer, fixture)
        return
    }
    if (args[0] == "run-certs-wallet") {
        runWalletCertificates(catalogue, root, issuer, fixture)
        return
    }
    if (args[0] == "wia-status") {
        finalStatus(catalogue, root, manager, issuer.issue("spiffe://bg-open-wallet.test/svc-status"),
            outsider, fixture)
        return
    }
    if (args[0] == "ka-status") {
        revokedDestroyed(catalogue, root, manager, issuer.issue("spiffe://bg-open-wallet.test/svc-status"),
            fixture)
        return
    }
    if (args[0] == "trust") {
        trustCutover(catalogue, root, manager, issuer.issue("spiffe://bg-open-wallet.test/svc-trust"),
            outsider, fixture)
        return
    }
    val now = AtomicReference(fixture.binding.horizon.generatedAt.minusSeconds(10))
    val certificateTime = Instant.now()
    fun issued(id: String) = issuer.issueTlsIdentity(WorkloadSvidLeafProfile(listOf(id),
        certificateTime.minusSeconds(60), certificateTime.plusSeconds(3600)))
    val remoteManager = issued("spiffe://bg-open-wallet.test/ops-platform")
    val remoteOutsider = issued("spiffe://bg-open-wallet.test/unrelated")
    val remoteBroker = issued("spiffe://bg-open-wallet.test/ops-keys")
    fun token() = SoftHsmToken("bgow-probe-trust-bootstrap", Path.of("/tmp/token.pin"))
    fun broker(token: SoftHsmToken) = Pkcs11KeyBroker(catalogue, "trust-bootstrap", token, root,
        SecureRandom(), Instant::now, now::get, fixture.binding.horizon.runId)
    val firstToken = token()
    broker(firstToken).use { active ->
        val server = BrokerRpcServer(temporalTls(remoteBroker, root),
            InetSocketAddress("127.0.0.1", 0), active)
        val failure = AtomicReference<Throwable?>()
        val thread = Thread {
            try { server.serve() } catch (error: Throwable) { failure.set(error) }
        }.apply { start() }
        try {
            val address = InetSocketAddress("127.0.0.1", server.localPort())
            val client = RemoteKeyBrokerClient(temporalTls(remoteManager, root), address,
                "spiffe://bg-open-wallet.test/ops-keys")
            val untrusted = RemoteKeyBrokerClient(temporalTls(remoteOutsider, root), address,
                "spiffe://bg-open-wallet.test/ops-keys")
            val outsiderRefusal = runCatching {
                untrusted.prepareProspective(remoteOutsider.svid, fixture.binding.horizon,
                    fixture.binding.lockSha256)
            }.exceptionOrNull() as? KeyBrokerRefusalException
            check(outsiderRefusal?.reason == KeyBrokerRefusalReason.WRONG_IDENTITY)
            check(client.prepareProspective(remoteManager.svid, fixture.binding.horizon,
                fixture.binding.lockSha256))
            val prepared = client.preparedPublic(remoteManager.svid, "synthetic-run-bootstrap-signer")
            val (payload, binding) = withPreparedBootstrapSigner(fixture, prepared.spki)
            check(prepared.keyVersionId == binding.signerVersionId)
            check(client.bindBootstrapInputs(remoteManager.svid, BootstrapInputs(binding.signerVersionId,
                binding.signerSpki, binding.trustRootRowsSha256, binding.lockSha256,
                binding.sequenceZeroDigests)))
            val premature = runCatching { client.signBootstrap(remoteManager.svid, payload) }
                .exceptionOrNull() as? KeyBrokerRefusalException
            check(premature?.reason == KeyBrokerRefusalReason.MISSED_EXACT_TIME)
            now.set(fixture.binding.horizon.generatedAt.plusNanos(250_000_000))
            val compact = client.signBootstrap(remoteManager.svid, payload)
            check(RunBootstrapJws.verify(compact, binding).contentEquals(payload))
            val replay = runCatching { client.signBootstrap(remoteManager.svid, payload) }
                .exceptionOrNull() as? KeyBrokerRefusalException
            check(replay?.reason == KeyBrokerRefusalReason.MISSED_EXACT_TIME)
            now.set(fixture.binding.horizon.generatedAt.plusSeconds(1))
            check(client.retireBootstrap(remoteManager.svid, compact))
            check(client.status("synthetic-run-bootstrap-signer") == KeyStatus.RETIRED_VALIDATION_ONLY)
            firstToken.requirePublicRetainedWithoutPrivate("synthetic-run-bootstrap-signer")
            println("NON_LIVE_CONTRACT_ONLY_BOOTSTRAP_REAL_TOKEN_ONE_USE_RETIRE=PASS")
            println("NON_LIVE_CONTRACT_ONLY_BOOTSTRAP_NORMAL_SPIFFE_MTLS=PASS")
        } finally {
            server.close()
            thread.join(5_000)
            check(!thread.isAlive && failure.get() == null)
        }
    }
    val restartedToken = token()
    broker(restartedToken).use { recovered ->
        recovered.provisionStaticCatalogue()
        check(recovered.status("synthetic-run-bootstrap-signer") == KeyStatus.RETIRED_VALIDATION_ONLY)
        restartedToken.requirePublicRetainedWithoutPrivate("synthetic-run-bootstrap-signer")
        val replay = runCatching {
            recovered.signBootstrap(manager, fixture.payload)
        }.exceptionOrNull() as? KeyBrokerRefusalException
        check(replay?.reason == KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS)
        println("NON_LIVE_CONTRACT_ONLY_BOOTSTRAP_RESTART_PRIVATE_ABSENT=PASS")
    }
}

private fun digest(seed: String) = MessageDigest.getInstance("SHA-256").digest(seed.toByteArray())
    .joinToString("") { "%02x".format(it.toInt() and 0xff) }

internal class World(fixture: TemporalFixture, start: Instant) {
    val epoch: Instant = fixture.binding.horizon.generatedAt
    val now = AtomicReference(start)
    val mono: () -> Long = { java.time.temporal.ChronoUnit.NANOS.between(epoch, now.get()) }
}

internal fun refuses(reason: KeyBrokerRefusalReason, call: () -> Any?) {
    val failure = runCatching(call).exceptionOrNull() as? KeyBrokerRefusalException
    check(failure?.reason == reason) { "expected $reason, got $failure" }
}

/** Rows 05, 06, 08 and 20 over a real SoftHSM token: signed anchors, references, NEXT, cutover, restart. */
private fun trustCutover(catalogue: KeyCatalogue, root: X509Certificate, manager: WorkloadSvid,
                         producer: WorkloadSvid, outsider: WorkloadSvid, fixture: TemporalFixture) {
    val horizon = fixture.binding.horizon
    val world = World(fixture, horizon.generatedAt.minusSeconds(10))
    val keyId = "trust-projection-signer"
    val purpose = "TRUST_PROJECTION_SIGNING"
    fun token() = SoftHsmToken("bgow-probe-trust", Path.of("/tmp/token.pin"))
    fun broker(handle: SoftHsmToken) = Pkcs11KeyBroker(catalogue, "trust", handle, root,
        SecureRandom(), Instant::now, world.now::get, horizon.runId, world.mono)
    fun sign(active: Pkcs11KeyBroker, message: ByteArray) = active.sign(producer, keyId, purpose, "trust", message)
    val boundary = horizon.runStart.plus(24, java.time.temporal.ChronoUnit.HOURS)
    val firstToken = token()
    var currentVersion = ""
    var successor = ""
    var bootstrap = ""
    var boundFixture = fixture
    var oldRelease = ""
    var oldTimed = ""
    var anchor1 = ""
    var anchorMid = ""
    var shorterAfter = ""
    var afterRelease = ""
    broker(firstToken).use { active ->
        check(active.prepareProspective(manager, horizon, fixture.binding.lockSha256))
        val current = active.preparedPublic(manager, keyId)
        currentVersion = current.keyVersionId
        boundFixture = withPreparedTrustSigner(fixture, current.spki)
        bootstrap = RunBootstrapJws.sign(boundFixture.payload, fixture.binding) { message ->
            Signature.getInstance("SHA256withECDSA").run { initSign(fixture.key.private); update(message); sign() }
        }
        check(active.bindBootstrapInputs(manager, BootstrapInputs(fixture.binding.signerVersionId,
            fixture.binding.signerSpki, fixture.binding.trustRootRowsSha256, fixture.binding.lockSha256,
            fixture.binding.sequenceZeroDigests)))
        check(active.acceptBootstrap(manager, bootstrap))
        val next = active.stageTrustNext(manager)
        successor = next.keyVersionId
        check(successor != currentVersion)
        // 08 refusal: repeated staging, a NEXT version as a signing target, and unauthenticated time.
        refuses(KeyBrokerRefusalReason.TEMPORAL_REPLAY) { active.stageTrustNext(manager) }
        refuses(KeyBrokerRefusalReason.WRONG_OPERATION) {
            active.finalSign(producer, keyId, successor, purpose, "trust", "next".toByteArray())
        }
        refuses(KeyBrokerRefusalReason.UNAUTHENTICATED_TIME) { sign(active, "before-anchor".toByteArray()) }
        // Time only from a signed anchor: a foreign submitter and a forged anchor cannot seed it.
        world.now.set(horizon.runStart.plusNanos(250_000_000))
        val forged = timeAnchor(fixture, 0, horizon.runStart, exactExpiry(horizon.runStart), null,
            key = fixture.nextKey)
        refuses(KeyBrokerRefusalReason.WRONG_IDENTITY) { active.acceptTimeAnchor(outsider, fixture.anchor0) }
        refuses(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON) { active.acceptTimeAnchor(producer, forged) }
        check(active.acceptTimeAnchor(producer, fixture.anchor0))
        val ordinary = sign(active, "BGOW_TRUST_PUBLICATION_KEY_V1".toByteArray())
        check(ordinary.keyVersionId == currentVersion && !ordinary.publicKeySpki.contentEquals(next.spki))
        refuses(KeyBrokerRefusalReason.WRONG_OPERATION) { sign(active, "current-only".toByteArray()) }
        refuses(KeyBrokerRefusalReason.WRONG_OPERATION) {
            initialProjection(boundFixture, bootstrap, fixture.nextKey.public.encoded) { input ->
                sign(active, input).signature
            }
        }
        val projection = initialProjection(boundFixture, bootstrap, next.spki) { input -> sign(active, input).signature }
        check(active.recordInitialProjection(manager, projection))
        refuses(KeyBrokerRefusalReason.MISSED_EXACT_TIME) { active.recordInitialProjection(manager, projection) }
        refuses(KeyBrokerRefusalReason.MISSED_EXACT_TIME) { active.cutoverTrust(manager, successor) }
        println("NON_LIVE_CONTRACT_ONLY_TRUST_NEXT_PREPUBLISHED_CURRENT_ONLY_SIGN=PASS")

        // 05/06: signed references only. The old key's timed and release references are pre-signed by the
        // real token while it is CURRENT, and ingested after it retires.
        fun proof(digestSeed: String, expiry: Instant?, release: Boolean) = tokenReference(boundFixture,
            currentVersion, digest(digestSeed), expiry, release) { input -> sign(active, input).signature }
        val shortLived = proof("short", horizon.runStart.plusSeconds(3600), false)
        oldTimed = proof("old-timed", boundary.plusSeconds(600), false)
        oldRelease = proof("old-release", null, true)
        shorterAfter = proof("shorter-after", boundary.plusSeconds(300), false)
        afterRelease = proof("after-release", boundary.plusSeconds(700), false)
        check(active.retainSignedReference(producer, shortLived))
        refuses(KeyBrokerRefusalReason.TEMPORAL_REPLAY) { active.retainSignedReference(producer, shortLived) }
        val foreign = tokenReference(boundFixture, currentVersion, digest("foreign"),
            horizon.runStart.plusSeconds(60), false) { input ->
            Signature.getInstance("SHA256withECDSA").run { initSign(fixture.nextKey.private); update(input); sign() }
        }
        refuses(KeyBrokerRefusalReason.INVALID_REFERENCE) { active.retainSignedReference(producer, foreign) }
        refuses(KeyBrokerRefusalReason.WRONG_IDENTITY) { active.retainSignedReference(outsider, oldTimed) }
        refuses(KeyBrokerRefusalReason.REFERENCE_HORIZON_ACTIVE) { active.canRemoveVerification(manager, currentVersion) }
        println("NON_LIVE_CONTRACT_ONLY_ROW_05_REFERENCE_MAX_EXPIRY_RETAINED_FORGED_REFUSED=PASS")
    }
    // Restart preserves NEXT, the accepted head and retained references, but not the time seed.
    var restarted = token()
    broker(restarted).use { recovered ->
        recovered.provisionStaticCatalogue()
        refuses(KeyBrokerRefusalReason.UNAUTHENTICATED_TIME) { sign(recovered, "restart-no-time".toByteArray()) }
        refuses(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON) { recovered.acceptTimeAnchor(producer, fixture.anchor0) }
        refuses(KeyBrokerRefusalReason.REFERENCE_HORIZON_ACTIVE) { recovered.canRemoveVerification(manager, currentVersion) }
        println("NON_LIVE_CONTRACT_ONLY_TRUST_RESTART_KEEPS_STATE_DROPS_TIME_SEED=PASS")
    }

    // 20: exact +24h zero-overlap cutover, driven only by a fresh signed anchor.
    world.now.set(boundary.plusNanos(250_000_000))
    restarted = token()
    broker(restarted).use { active ->
        active.provisionStaticCatalogue()
        refuses(KeyBrokerRefusalReason.UNAUTHENTICATED_TIME) { active.cutoverTrust(manager, successor) }
        anchor1 = timeAnchor(fixture, 1, boundary, exactExpiry(boundary), fixture.anchor0)
        check(active.acceptTimeAnchor(manager, anchor1))
        refuses(KeyBrokerRefusalReason.MISSED_EXACT_TIME) { active.cutoverTrust(manager, "trust-projection-signer.unknown") }
        check(active.cutoverTrust(manager, successor))
        restarted.requirePublicRetainedWithoutPrivate(keyId)
        check(runCatching { restarted.signP256(keyId, "old-private".toByteArray()) }.isFailure)
        val signed = sign(active, "BGOW_TRUST_PUBLICATION_KEY_V1".toByteArray())
        check(signed.keyVersionId == successor)
        refuses(KeyBrokerRefusalReason.MISSED_EXACT_TIME) { active.cutoverTrust(manager, successor) }
        // 05/06 tail: the retired version's timed reference holds removal; release history holds it forever.
        check(active.retainSignedReference(producer, oldTimed))
        refuses(KeyBrokerRefusalReason.REFERENCE_HORIZON_ACTIVE) { active.canRemoveVerification(manager, currentVersion) }
        // 05, shorter after longer: a later but shorter reference never lowers the horizon (+300 s expired, +600 s not).
        check(active.retainSignedReference(producer, shorterAfter))
        world.now.set(boundary.plusSeconds(400).plusNanos(250_000_000))
        anchorMid = timeAnchor(fixture, 2, boundary.plusSeconds(400), exactExpiry(boundary.plusSeconds(400)), anchor1)
        check(active.acceptTimeAnchor(manager, anchorMid))
        refuses(KeyBrokerRefusalReason.REFERENCE_HORIZON_ACTIVE) { active.canRemoveVerification(manager, currentVersion) }
        println("NON_LIVE_CONTRACT_ONLY_ROW_05_SHORTER_REFERENCE_AFTER_LONGER_KEEPS_MAX_EXPIRY=PASS")
        println("NON_LIVE_CONTRACT_ONLY_ROW_20_EXACT_24H_CUTOVER_ZERO_OVERLAP=PASS")
    }
    world.now.set(boundary.plusSeconds(600).plusNanos(500_000_000))
    val later = timeAnchor(fixture, 3, boundary.plusSeconds(600), exactExpiry(boundary.plusSeconds(600)), anchorMid)
    broker(token()).use { recovered ->
        recovered.provisionStaticCatalogue()
        refuses(KeyBrokerRefusalReason.UNAUTHENTICATED_TIME) { sign(recovered, "no-time-after-restart".toByteArray()) }
        check(recovered.acceptTimeAnchor(producer, later))
        check(sign(recovered, "BGOW_TRUST_PUBLICATION_KEY_V1".toByteArray()).keyVersionId == successor)
        // The timed reference has now expired, so removal of the retired version's history is allowed ...
        check(recovered.canRemoveVerification(manager, currentVersion))
        println("NON_LIVE_CONTRACT_ONLY_ROW_05_REMOVAL_ALLOWED_ONLY_AFTER_MAX_REFERENCED_EXPIRY=PASS")
        println("NON_LIVE_CONTRACT_ONLY_ROW_20_RESTART_SUCCESSOR_ONLY=PASS")
        // ... until a release reference makes that history indefinite.
        check(recovered.retainSignedReference(producer, oldRelease))
        refuses(KeyBrokerRefusalReason.REFERENCE_HORIZON_ACTIVE) { recovered.canRemoveVerification(manager, currentVersion) }
    }
    broker(token()).use { again ->
        again.provisionStaticCatalogue()
        val far = timeAnchor(fixture, 4, boundary.plusSeconds(601), exactExpiry(boundary.plusSeconds(601)),
            later).also { world.now.set(boundary.plusSeconds(601).plusNanos(250_000_000)) }
        check(again.acceptTimeAnchor(producer, far))
        refuses(KeyBrokerRefusalReason.REFERENCE_HORIZON_ACTIVE) { again.canRemoveVerification(manager, currentVersion) }
        // 06, ordinary after release: the indefinite flag is sticky, also after the ordinary reference has expired.
        check(again.retainSignedReference(producer, afterRelease))
        val farther = timeAnchor(fixture, 5, boundary.plusSeconds(701), exactExpiry(boundary.plusSeconds(701)), far)
        world.now.set(boundary.plusSeconds(701).plusNanos(250_000_000))
        check(again.acceptTimeAnchor(producer, farther))
        refuses(KeyBrokerRefusalReason.REFERENCE_HORIZON_ACTIVE) { again.canRemoveVerification(manager, currentVersion) }
        println("NON_LIVE_CONTRACT_ONLY_ROW_06_ORDINARY_REFERENCE_AFTER_RELEASE_KEEPS_INDEFINITE_HISTORY=PASS")
        println("NON_LIVE_CONTRACT_ONLY_ROW_06_RELEASE_HISTORY_INDEFINITE_ACROSS_RESTART=PASS")
        println("NON_LIVE_CONTRACT_ONLY_ROW_08_NEXT_PREPUBLICATION_CURRENT_ONLY=PASS")
    }
}

internal fun temporalTls(identity: IssuedWorkloadIdentity, root: X509Certificate,
    onVerifyPeer: (() -> Unit)? = null): SSLContext {
    val password = charArrayOf('t', 'e', 's', 't')
    val leaf = CertificateFactory.getInstance("X.509")
        .generateCertificate(identity.svid.certificateChainDer().single().inputStream()) as X509Certificate
    val keys = KeyStore.getInstance("PKCS12").apply {
        load(null, password)
        setKeyEntry("workload", identity.keyPair.private, password, arrayOf(leaf))
    }
    val anchors = KeyStore.getInstance("PKCS12").apply {
        load(null, password)
        setCertificateEntry("run-root", root)
    }
    val managers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply {
        init(keys, password)
    }
    val trusts = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
        init(anchors)
    }
    val trustManagers = if (onVerifyPeer == null) trusts.trustManagers else {
        val delegate = trusts.trustManagers.filterIsInstance<X509TrustManager>().single()
        arrayOf(object : X509TrustManager by delegate {
            override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
                delegate.checkServerTrusted(chain, authType)
                onVerifyPeer()
            }
        })
    }
    return SSLContext.getInstance("TLSv1.3").apply { init(managers.keyManagers, trustManagers, null) }
}


/** Rows 28, 29 and the expired half of 18: one exact-second final operation, then a durable seal. */
private fun finalStatus(catalogue: KeyCatalogue, root: X509Certificate, manager: WorkloadSvid,
                        producer: WorkloadSvid, outsider: WorkloadSvid, fixture: TemporalFixture) {
    val horizon = fixture.binding.horizon
    val world = World(fixture, horizon.generatedAt.minusSeconds(10))
    fun token() = SoftHsmToken("bgow-probe-wia-status", Path.of("/tmp/token.pin"))
    fun broker(handle: SoftHsmToken) = Pkcs11KeyBroker(catalogue, "wia-status", handle, root,
        SecureRandom(), Instant::now, world.now::get, horizon.runId, world.mono)
    val bootstrap = RunBootstrapJws.sign(fixture.payload, fixture.binding) { message ->
        Signature.getInstance("SHA256withECDSA").run { initSign(fixture.key.private); update(message); sign() }
    }
    val keyId = "wia-status-signer"
    val purpose = "WIA_CLIENT_STATUS_LIST_SIGNING"
    val payload = "non-live-final-status-fixture".toByteArray()
    var retainedVersion = ""
    lateinit var finalInput: ByteArray
    broker(token()).use { active ->
        check(active.prepareProspective(manager, horizon, fixture.binding.lockSha256))
        val prepared = active.preparedPublic(manager, keyId)
        retainedVersion = prepared.keyVersionId
        finalInput = finalStatusInput(horizon, retainedVersion,
            "https://status.bg-open-wallet.test/wia/v1/${horizon.runId}/list-1",
            statusLeafCertificate(keyId, prepared.spki, fixture.key, horizon))
        check(active.bindBootstrapInputs(manager, BootstrapInputs(fixture.binding.signerVersionId,
            fixture.binding.signerSpki, fixture.binding.trustRootRowsSha256,
            fixture.binding.lockSha256, fixture.binding.sequenceZeroDigests)))
        check(active.acceptBootstrap(manager, bootstrap))
        world.now.set(horizon.runStart.plusNanos(250_000_000))
        refuses(KeyBrokerRefusalReason.UNAUTHENTICATED_TIME) {
            active.sign(producer, keyId, purpose, "wia-status", payload)
        }
        check(active.acceptTimeAnchor(manager, fixture.anchor0))
        val ordinary = active.sign(producer, keyId, purpose, "wia-status", payload)
        check(ordinary.keyVersionId == prepared.keyVersionId)
        // 28 refusal: the run's first minutes are not the exact teardown second.
        refuses(KeyBrokerRefusalReason.MISSED_EXACT_TIME) {
            active.finalSign(producer, keyId, prepared.keyVersionId, purpose, "wia-status", finalInput)
        }
        // A fresh anchor one minute before teardown; the monotonic delta then reaches the exact second.
        val head = timeAnchor(fixture, 1, horizon.expiresAt.minusSeconds(60),
            exactExpiry(horizon.expiresAt.minusSeconds(60)), fixture.anchor0)
        world.now.set(horizon.expiresAt.minusSeconds(60).plusNanos(250_000_000))
        check(active.acceptTimeAnchor(manager, head))
        check(active.sign(producer, keyId, purpose, "wia-status", payload).keyVersionId == retainedVersion)
        world.now.set(horizon.expiresAt.plusNanos(250_000_000))
        refuses(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS) {
            active.sign(producer, keyId, purpose, "wia-status", payload)
        }
        println("NON_LIVE_CONTRACT_ONLY_ROW_18_EXPIRED_KEY_REFUSED=PASS")
        for ((reason, call) in listOf<Pair<KeyBrokerRefusalReason, () -> OpaqueSignature>>(
            KeyBrokerRefusalReason.WRONG_OPERATION to
                { active.finalSign(producer, keyId, "wrong-version", purpose, "wia-status", payload) },
            KeyBrokerRefusalReason.WRONG_OPERATION to
                { active.finalSign(producer, keyId, prepared.keyVersionId, "wrong-purpose", "wia-status", payload) },
            KeyBrokerRefusalReason.WRONG_IDENTITY to
                { active.finalSign(outsider, keyId, prepared.keyVersionId, purpose, "wia-status", payload) },
        )) refuses(reason) { call() }
        val final = active.finalSign(producer, keyId, prepared.keyVersionId, purpose, "wia-status", finalInput)
        val public = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(prepared.spki))
        check(Signature.getInstance("SHA256withECDSA").run {
            initVerify(public); update(finalInput); verify(final.signature)
        })
        refuses(KeyBrokerRefusalReason.MISSED_EXACT_TIME) {
            active.finalSign(producer, keyId, prepared.keyVersionId, purpose, "wia-status", finalInput)
        }
        println("NON_LIVE_CONTRACT_ONLY_ROW_28_EXACT_TIME_ONE_SHOT_FINAL_PURPOSE_VERSION_IDENTITY=PASS")
    }
    broker(token()).use { recovered ->
        recovered.provisionStaticCatalogue()
        refuses(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS) {
            recovered.sign(producer, keyId, purpose, "wia-status", payload)
        }
        refuses(KeyBrokerRefusalReason.MISSED_EXACT_TIME) {
            recovered.finalSign(producer, keyId, retainedVersion, purpose, "wia-status", payload)
        }
        println("NON_LIVE_CONTRACT_ONLY_ROW_29_DURABLE_FINAL_SEAL_ACROSS_RESTART=PASS")
    }
}

/** The revoked and destroyed half of row 18 on a second status token, with restart. */
private fun revokedDestroyed(catalogue: KeyCatalogue, root: X509Certificate, manager: WorkloadSvid,
                             producer: WorkloadSvid, fixture: TemporalFixture) {
    val horizon = fixture.binding.horizon
    val world = World(fixture, horizon.generatedAt.minusSeconds(10))
    val approver = TestOperatorApprover()
    fun token() = SoftHsmToken("bgow-probe-ka-status", Path.of("/tmp/token.pin"))
    fun broker(handle: SoftHsmToken) = Pkcs11KeyBroker(catalogue, "ka-status", handle, root,
        SecureRandom(), Instant::now, world.now::get, horizon.runId, world.mono, approver.publicKeys)
    val bootstrap = RunBootstrapJws.sign(fixture.payload, fixture.binding) { message ->
        Signature.getInstance("SHA256withECDSA").run { initSign(fixture.key.private); update(message); sign() }
    }
    val keyId = "ka-status-signer"
    val purpose = "KA_KEY_STORAGE_STATUS_LIST_SIGNING"
    val payload = "non-live-revoke-destroy".toByteArray()
    var keyVersionId = ""
    val handle = token()
    broker(handle).use { active ->
        check(active.prepareProspective(manager, horizon, fixture.binding.lockSha256))
        check(active.bindBootstrapInputs(manager, BootstrapInputs(fixture.binding.signerVersionId,
            fixture.binding.signerSpki, fixture.binding.trustRootRowsSha256,
            fixture.binding.lockSha256, fixture.binding.sequenceZeroDigests)))
        check(active.acceptBootstrap(manager, bootstrap))
        world.now.set(horizon.runStart.plusNanos(250_000_000))
        check(active.acceptTimeAnchor(manager, fixture.anchor0))
        val signed = active.sign(producer, keyId, purpose, "ka-status", payload)
        keyVersionId = signed.keyVersionId
        check(keyVersionId.startsWith("$keyId."))
        check(!active.revoke(producer, keyId, "ka-status", setOf(Approval("MAKER", "same"), Approval("MAKER", "same"))))
        check(active.revoke(producer, keyId, "ka-status",
            approver.makerChecker("REVOKE", "ka-status", keyId, horizon.runId, keyVersionId)))
        check(active.status(keyId) == KeyStatus.REVOKED)
        refuses(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS) { active.sign(producer, keyId, purpose, "ka-status", payload) }
    }
    val revokedToken = token()
    broker(revokedToken).use { recovered ->
        recovered.provisionStaticCatalogue()
        check(recovered.status(keyId) == KeyStatus.REVOKED)
        world.now.set(horizon.runStart.plusSeconds(1).plusNanos(250_000_000))
        check(recovered.acceptTimeAnchor(manager, timeAnchor(fixture, 1, horizon.runStart.plusSeconds(1),
            exactExpiry(horizon.runStart.plusSeconds(1)), fixture.anchor0)))
        refuses(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS) { recovered.sign(producer, keyId, purpose, "ka-status", payload) }
        check(recovered.destroy(producer, keyId, "ka-status",
            approver.custodianChecker("DESTROY", "ka-status", keyId, horizon.runId, keyVersionId)))
        check(recovered.status(keyId) == KeyStatus.DESTROYED)
        revokedToken.requirePublicRetainedWithoutPrivate(keyId)
    }
    val destroyedToken = token()
    broker(destroyedToken).use { again ->
        again.provisionStaticCatalogue()
        check(again.status(keyId) == KeyStatus.DESTROYED)
        destroyedToken.requirePublicRetainedWithoutPrivate(keyId)
        check(runCatching { destroyedToken.signP256(keyId, payload) }.isFailure)
        println("NON_LIVE_CONTRACT_ONLY_ROW_18_REVOKED_DESTROYED_REFUSED_ACROSS_RESTART=PASS")
    }
}

/**
 * AC 1/3/5/6/8 over a real SoftHSM token and the real broker of the status-trust domain (its root and the four
 * cross-domain status leaves, whose keys are controlled here): NON_LIVE_CONTRACT_ONLY with an injected clock.
 */
internal fun runCertificates(catalogue: KeyCatalogue, root: X509Certificate, issuer: WorkloadSvidIssuer, fixture: TemporalFixture) {
    val horizon = fixture.binding.horizon
    val world = World(fixture, horizon.generatedAt.minusSeconds(10))
    val certificateTime = Instant.now()
    fun identity(id: String) = issuer.issueTlsIdentity(WorkloadSvidLeafProfile(listOf("spiffe://bg-open-wallet.test/$id"),
        certificateTime.minusSeconds(60), certificateTime.plusSeconds(3600)))
    val manager = identity("ops-platform")
    val owner = identity("svc-status")
    val outsider = identity("unrelated")
    val server = identity("ops-keys")
    fun token() = SoftHsmToken("bgow-probe-run-certificates", Path.of("/tmp/token.pin"))
    fun broker(handle: SoftHsmToken) = Pkcs11KeyBroker(catalogue, "status-trust", handle, root,
        SecureRandom(), Instant::now, world.now::get, horizon.runId, world.mono)
    val stateDirectory = RUN_STATE.parent
    val stateFile = RUN_STATE
    val rootId = "status-root-ca"
    val leaves = listOf("ka-status-signer", "pid-status-signer", "poa-status-signer", "wia-status-signer")
    val leafKeys = leaves.associateWith { p256() }
    val serials = HashMap<String, java.math.BigInteger>()
    val issued = linkedMapOf<String, Pair<ByteArray, ByteArray>>()
    var rootSpki = ByteArray(0)
    fun spki(subject: String) = if (subject == rootId) rootSpki else leafKeys.getValue(subject).public.encoded
    fun tbs(subject: String, subjectSpki: ByteArray = spki(subject), serial: java.math.BigInteger = runSerial()) =
        RunCertificatePlan.tbs(RunCertificatePlan.row(subject)!!, horizon, rootSpki, subjectSpki, serial)
    fun issue(sign: (String, ByteArray, ByteArray) -> ByteArray, subject: String) {
        val serial = runSerial().also { serials[subject] = it }
        val request = tbs(subject, serial = serial)
        val der = sign(subject, spki(subject), request)
        val certificate = CertificateFactory.getInstance("X.509").generateCertificate(der.inputStream()) as X509Certificate
        certificate.verify(KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(rootSpki)))
        check(certificate.tbsCertificate.contentEquals(request) && certificate.publicKey.encoded.contentEquals(spki(subject)))
        issued[subject] = der to spki(subject)
    }
    val caSign = { active: Pkcs11KeyBroker -> active.sign(owner.svid, rootId, "TOKEN_STATUS_LIST_SYNTHETIC_TRUST_ROOT",
        "status-trust", "ordinary CA use".toByteArray()) }
    broker(token()).use { active ->
        val listener = BrokerRpcServer(temporalTls(server, root), InetSocketAddress("127.0.0.1", 0), active)
        val failure = AtomicReference<Throwable?>()
        val thread = Thread { try { listener.serve() } catch (error: Throwable) { failure.set(error) } }.apply { start() }
        try {
            val address = InetSocketAddress("127.0.0.1", listener.localPort())
            fun client(caller: IssuedWorkloadIdentity) =
                RemoteKeyBrokerClient(temporalTls(caller, root), address, "spiffe://bg-open-wallet.test/ops-keys")
            val remote = client(manager)
            fun op29(subject: String, subjectSpki: ByteArray, request: ByteArray) =
                remote.signRunCertificate(manager.svid, subject, subjectSpki, request)
            unchanged(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON) { op29(rootId, ByteArray(91), ByteArray(64)) }
            check(remote.prepareProspective(manager.svid, horizon, fixture.binding.lockSha256))
            rootSpki = remote.preparedPublic(manager.svid, rootId).spki
            unchanged(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON) { caSign(active) }
            for (caller in listOf(owner, outsider)) unchanged(KeyBrokerRefusalReason.WRONG_IDENTITY) {
                client(caller).signRunCertificate(caller.svid, rootId, rootSpki, tbs(rootId))
            }
            println("NON_LIVE_CONTRACT_ONLY_RUN_CERTIFICATES_MANAGER_ONLY_PRE_RUN_DOOR=PASS")
            for (subject in listOf("spire-upstream-ca", "transport-tls-root-ca", "trust-projection-signer", "unplanned-ca")) {
                unchanged(KeyBrokerRefusalReason.WRONG_OPERATION) { op29(subject, rootSpki, tbs(rootId)) }
            }
            unchanged(KeyBrokerRefusalReason.WRONG_DOMAIN) { op29("wp-wua-root-ca", rootSpki, tbs(rootId)) }
            val ka = leaves[0]
            val onlineIssuer = RunCertificatePlan.tbs(RunCertificateRow(ka, "trust-projection-signer",
                RunCertificateValidity.TEARDOWN_PLUS_31_DAYS), horizon, p256().public.encoded, spki(ka), runSerial())
            unchanged(KeyBrokerRefusalReason.WRONG_OPERATION) { op29(ka, spki(ka), onlineIssuer) }
            println("NON_LIVE_CONTRACT_ONLY_RUN_CERTIFICATES_PLAN_DOMAIN_AND_ISSUER_FIXED=PASS")
            for (subject in listOf(rootId, ka)) {
                for ((_, mutated) in intentMutations(subject, tbs(subject), p256().public.encoded, horizon)) {
                    unchanged(KeyBrokerRefusalReason.WRONG_OPERATION) { active.signRunCertificate(manager.svid, subject, spki(subject), mutated) }
                }
            }
            println("NON_LIVE_CONTRACT_ONLY_RUN_CERTIFICATES_TYPED_INTENT_ONE_ELEMENT_MUTATIONS_REFUSED_UNCHANGED=PASS")
            val offCurve = spki(ka).copyOf().also { it[it.lastIndex] = (it.last().toInt() xor 1).toByte() }
            unchanged(KeyBrokerRefusalReason.WRONG_OPERATION) {
                op29(ka, offCurve, editTbs(tbs(ka)) { tree -> tree.children!![6] = Tlv.parse(offCurve) })
            }
            unchanged(KeyBrokerRefusalReason.WRONG_OPERATION) { op29(ka, rootSpki, tbs(ka, rootSpki)) }
            unchanged(KeyBrokerRefusalReason.WRONG_OPERATION) { op29(rootId, spki(ka), tbs(rootId)) }
            println("NON_LIVE_CONTRACT_ONLY_RUN_CERTIFICATES_CROSS_DOMAIN_SUBJECT_KEY_RULES=PASS")
            issue(::op29, rootId)
            issue(::op29, ka)
            unchanged(KeyBrokerRefusalReason.TEMPORAL_REPLAY) { op29(ka, spki(ka), tbs(ka)) }
            unchanged(KeyBrokerRefusalReason.TEMPORAL_REPLAY) { op29(rootId, rootSpki, tbs(rootId)) }
            println("NON_LIVE_CONTRACT_ONLY_RUN_CERTIFICATES_REAL_TOKEN_ISSUED_VERIFIED_ONCE=PASS")
            val pid = leaves[1]
            unchanged(KeyBrokerRefusalReason.WRONG_OPERATION) { op29(pid, spki(ka), tbs(pid, spki(ka))) }
            unchanged(KeyBrokerRefusalReason.WRONG_OPERATION) { op29(pid, spki(pid), tbs(pid, serial = serials.getValue(ka))) }
            issue(::op29, pid)
            println("NON_LIVE_CONTRACT_ONLY_RUN_CERTIFICATES_SPKI_AND_SERIAL_UNIQUE=PASS")
        } finally {
            listener.close()
            thread.join(5_000)
            check(!thread.isAlive && failure.get() == null)
        }
    }
    val poa = leaves[2]
    val wia = leaves[3]
    broker(token()).use { restarted ->
        restarted.resumeRun()
        for (subject in issued.keys) unchanged(KeyBrokerRefusalReason.TEMPORAL_REPLAY) {
            restarted.signRunCertificate(manager.svid, subject, spki(subject), tbs(subject))
        }
        issue({ subject, key, request -> restarted.signRunCertificate(manager.svid, subject, key, request) }, poa)
        println("NON_LIVE_CONTRACT_ONLY_RUN_CERTIFICATES_RESTART_KEEPS_BURNS_AND_ISSUES_REST=PASS")
        world.now.set(horizon.generatedAt.plusSeconds(1))
        unchanged(KeyBrokerRefusalReason.MISSED_EXACT_TIME) { restarted.signRunCertificate(manager.svid, wia, spki(wia), tbs(wia)) }
        world.now.set(horizon.generatedAt.minusSeconds(10))
        println("NON_LIVE_CONTRACT_ONLY_RUN_CERTIFICATES_GENERATED_AT_IS_THE_LAST_SECOND=PASS")
    }
    val prepared = runStateSnapshot()
    fun restore() = restoreRunState(prepared)
    val (payload, binding) = certificateBootstrap(fixture, issued)
    val compact = rawBootstrap(fixture, payload, binding)
    // A crash after the durable burn and before the token signed: never re-signed, and op 17 fails the run closed.
    TemporalRunState(stateDirectory, horizon.runId, "status-trust", world.now::get, world.mono)
        .beginCertificate(wia, RunCertificatePlan.sha256(spki(wia)), runSerial().toString(16))
    broker(token()).use { recovered ->
        recovered.resumeRun()
        unchanged(KeyBrokerRefusalReason.TEMPORAL_REPLAY) { recovered.signRunCertificate(manager.svid, wia, spki(wia), tbs(wia)) }
        check(recovered.bindBootstrapInputs(manager.svid, BootstrapInputs(binding.signerVersionId, binding.signerSpki,
            binding.trustRootRowsSha256, binding.lockSha256, binding.sequenceZeroDigests)))
        unchanged(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON) { recovered.acceptBootstrap(manager.svid, compact) }
    }
    println("NON_LIVE_CONTRACT_ONLY_RUN_CERTIFICATES_CRASH_INTERRUPTED_BURN_NEVER_RESIGNED_AND_FAILS_OP17_CLOSED=PASS")
    // The old schema fails closed through the strict loader: no read, migration, rewrite or cleanup.
    restore()
    val legacy = StrictJson.parse(prepared.getValue("run-state.json")).objectValue().also {
        it.members.remove("certificates")
        it.members["schema"] = JsonString("BGOW-TEMPORAL-4")
    }
    java.nio.file.Files.write(stateFile, CanonicalJson.bytes(legacy))
    val legacyHandle = token()
    try {
        unchanged(KeyBrokerRefusalReason.AUTHENTICATION_FAILED) { broker(legacyHandle) }
    } finally { legacyHandle.close() }
    check(java.nio.file.Files.list(stateDirectory).use { it.count() } == prepared.size.toLong())
    println("NON_LIVE_CONTRACT_ONLY_RUN_CERTIFICATES_OLD_SCHEMA_FAILS_CLOSED_UNTOUCHED=PASS")
    // Op 17 of the issuing broker: isolated pairs, each the exact accepted bootstrap with one property changed.
    fun bind(active: Pkcs11KeyBroker, inputs: BootstrapBinding) = bindBootstrap(active, manager.svid, inputs)
    op17Pairs(fixture, issued, manager.svid, prepared) { broker(token()) }
    println("NON_LIVE_CONTRACT_ONLY_RUN_CERTIFICATES_OP17_ISOLATED_PAIRS_REFUSED_UNCHANGED=PASS")
    restore()
    broker(token()).use { active ->
        active.resumeRun()
        bind(active, binding)
        unchanged(KeyBrokerRefusalReason.TEMPORAL_REPLAY) { active.signRunCertificate(manager.svid, wia, spki(wia), tbs(wia)) }
        unchanged(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON) { caSign(active) }
        check(active.acceptBootstrap(manager.svid, compact))
        unchanged(KeyBrokerRefusalReason.TEMPORAL_REPLAY) { active.signRunCertificate(manager.svid, wia, spki(wia), tbs(wia)) }
        unchanged(KeyBrokerRefusalReason.UNAUTHENTICATED_TIME) { caSign(active) }
    }
    println("NON_LIVE_CONTRACT_ONLY_RUN_CERTIFICATES_OP17_ACCEPTS_EXACT_ISSUANCE_THEN_DOOR_CLOSED=PASS")
    println("NON_LIVE_CONTRACT_ONLY_RUN_CERTIFICATES_ORDINARY_CA_SIGNING_CLOSED_BEFORE_ANCHOR=PASS")
}

private val RUN_STATE: Path = Path.of("/var/lib/softhsm/tokens/.bgow-temporal/run-state.json")

/** A refusal that leaves the persisted run state byte-identical. */
internal fun unchanged(reason: KeyBrokerRefusalReason, call: () -> Any?) {
    val before = if (java.nio.file.Files.exists(RUN_STATE)) java.nio.file.Files.readAllBytes(RUN_STATE) else null
    refuses(reason, call)
    val after = if (java.nio.file.Files.exists(RUN_STATE)) java.nio.file.Files.readAllBytes(RUN_STATE) else null
    check(before.contentEquals(after)) { "a refused $reason changed the run state" }
}

private fun runStateSnapshot(): Map<String, ByteArray> = java.nio.file.Files.list(RUN_STATE.parent)
    .use { paths -> paths.toList() }.associate { it.fileName.toString() to java.nio.file.Files.readAllBytes(it) }

/** Test isolation only: put the exact PREPARED snapshot back, so each op 17 pair starts from the same issuance. */
private fun restoreRunState(snapshot: Map<String, ByteArray>) {
    java.nio.file.Files.list(RUN_STATE.parent).use { paths -> paths.toList() }.forEach(java.nio.file.Files::delete)
    snapshot.forEach { (name, bytes) ->
        java.nio.file.Files.write(RUN_STATE.parent.resolve(name), bytes)
        java.nio.file.Files.setPosixFilePermissions(RUN_STATE.parent.resolve(name),
            java.nio.file.attribute.PosixFilePermissions.fromString("rw-------"))
    }
}

private fun bindBootstrap(active: Pkcs11KeyBroker, manager: WorkloadSvid, inputs: BootstrapBinding) =
    check(active.bindBootstrapInputs(manager, BootstrapInputs(inputs.signerVersionId, inputs.signerSpki,
        inputs.trustRootRowsSha256, inputs.lockSha256, inputs.sequenceZeroDigests)))

/** Op 17 of the issuing broker: each one-property bootstrap edit refused without change, from the same snapshot. */
private fun op17Pairs(fixture: TemporalFixture, issued: Map<String, Pair<ByteArray, ByteArray>>, manager: WorkloadSvid,
                      snapshot: Map<String, ByteArray>, broker: () -> Pkcs11KeyBroker) {
    for ((_, edit) in bootstrapRowNegatives(fixture.binding.horizon, issued.keys)) {
        restoreRunState(snapshot)
        val (edited, editedBinding) = certificateBootstrap(fixture, issued, edit)
        broker().use { active ->
            active.resumeRun()
            bindBootstrap(active, manager, editedBinding)
            unchanged(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON) {
                active.acceptBootstrap(manager, rawBootstrap(fixture, edited, editedBinding))
            }
        }
    }
}

/** The same-domain half on a real token: the wallet-provider root and its two leaves, both keys of this token. */
internal fun runWalletCertificates(catalogue: KeyCatalogue, root: X509Certificate, issuer: WorkloadSvidIssuer,
                                   fixture: TemporalFixture) {
    val horizon = fixture.binding.horizon
    val world = World(fixture, horizon.generatedAt.minusSeconds(10))
    val manager = issuer.issue("spiffe://bg-open-wallet.test/ops-platform")
    fun broker() = Pkcs11KeyBroker(catalogue, "wallet-provider", SoftHsmToken("bgow-probe-run-certs-wallet",
        Path.of("/tmp/token.pin")), root, SecureRandom(), Instant::now, world.now::get, horizon.runId, world.mono)
    val (rootId, ka, wia) = listOf("wp-wua-root-ca", "wp-ka-signer", "wp-wia-signer")
    val issued = linkedMapOf<String, Pair<ByteArray, ByteArray>>()
    lateinit var snapshot: Map<String, ByteArray>
    broker().use { active ->
        check(active.prepareProspective(manager, horizon, fixture.binding.lockSha256))
        val spkis = listOf(rootId, ka, wia).associateWith { active.preparedPublic(manager, it).spki }
        fun tbs(subject: String, subjectSpki: ByteArray = spkis.getValue(subject)) = RunCertificatePlan.tbs(
            RunCertificatePlan.row(subject)!!, horizon, spkis.getValue(rootId), subjectSpki, runSerial())
        // A same-domain subject is exactly this token's own key for that subject: another of its keys or a foreign one is refused.
        unchanged(KeyBrokerRefusalReason.WRONG_OPERATION) {
            active.signRunCertificate(manager, ka, spkis.getValue(wia), tbs(ka, spkis.getValue(wia)))
        }
        val foreign = p256().public.encoded
        unchanged(KeyBrokerRefusalReason.WRONG_OPERATION) { active.signRunCertificate(manager, ka, foreign, tbs(ka, foreign)) }
        unchanged(KeyBrokerRefusalReason.WRONG_OPERATION) {
            active.signRunCertificate(manager, rootId, spkis.getValue(ka), tbs(rootId))
        }
        println("NON_LIVE_CONTRACT_ONLY_RUN_CERTS_WALLET_SAME_DOMAIN_SUBJECT_KEY_RULES=PASS")
        for (subject in listOf(rootId, ka, wia)) {
            val request = tbs(subject)
            val der = active.signRunCertificate(manager, subject, spkis.getValue(subject), request)
            val certificate = CertificateFactory.getInstance("X.509").generateCertificate(der.inputStream()) as X509Certificate
            certificate.verify(KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spkis.getValue(rootId))))
            check(certificate.tbsCertificate.contentEquals(request))
            issued[subject] = der to spkis.getValue(subject)
        }
        println("NON_LIVE_CONTRACT_ONLY_RUN_CERTS_WALLET_SAME_DOMAIN_ISSUED_VERIFIED=PASS")
        snapshot = runStateSnapshot()
    }
    op17Pairs(fixture, issued, manager, snapshot, ::broker)
    println("NON_LIVE_CONTRACT_ONLY_RUN_CERTS_WALLET_OP17_ISOLATED_PAIRS_REFUSED_UNCHANGED=PASS")
    restoreRunState(snapshot)
    val (payload, binding) = certificateBootstrap(fixture, issued)
    broker().use { active ->
        active.resumeRun()
        bindBootstrap(active, manager, binding)
        check(active.acceptBootstrap(manager, rawBootstrap(fixture, payload, binding)))
    }
    println("NON_LIVE_CONTRACT_ONLY_RUN_CERTS_WALLET_OP17_ACCEPTS_EXACT_ISSUANCE=PASS")
}
