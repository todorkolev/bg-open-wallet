package bg.openwallet.infra.keys

import java.net.InetSocketAddress
import java.nio.file.Path
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.concurrent.atomic.AtomicInteger

/** Real broker, mTLS RPC and temporal state with a test-only in-memory PKCS#11 token. */
class FinalStatusBrokerFixture(
    private val catalogue: KeyCatalogue,
    private val directory: Path,
    private val failSigningAt: Int? = null,
    private val domain: String = "pid-status",
) {
    internal val fixture = temporalFixture()
    val horizon = fixture.binding.horizon
    internal val world = World(fixture, horizon.generatedAt.minusSeconds(1))
    private val issuer = TypedKeyBroker("final-status-fixture", catalogue).provisionStaticCatalogue()
    private val root = CertificateFactory.getInstance("X.509")
        .generateCertificate(issuer.trustRootDer().inputStream()) as X509Certificate
    private val now = Instant.now()
    private fun identity(id: String) = issuer.issueTlsIdentity(
        WorkloadSvidLeafProfile(listOf("spiffe://bg-open-wallet.test/$id"), now.minusSeconds(60), now.plusSeconds(3_600)),
    )
    internal val manager = identity("ops-platform")
    private val serverIdentity = identity("ops-keys")
    private val outsider = identity("svc-verifier")
    internal val outsiderSvid: WorkloadSvid get() = outsider.svid
    private val producer = identity(if (domain in setOf("trust", "trusted-time")) "svc-trust" else "svc-status")
    val svid: WorkloadSvid get() = producer.svid
    val pidKey: KeyPair = KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair()
    val calls = AtomicInteger()

    internal var onSign: (Int) -> Unit = {}
    internal var onClockRead: () -> Unit = {}
    internal var onMonotonicRead: (() -> Long)? = null
    internal var bootId = "00000000-0000-0000-0000-000000000001"
    internal var approver: TestOperatorApprover? = null
    internal val destroyed = java.util.concurrent.ConcurrentHashMap.newKeySet<String>()
    private val statusLeaf by lazy {
        statusLeafCertificate("$domain-signer", pidKey.public.encoded, fixture.key, horizon)
    }
    internal fun leafCertificate() = statusLeaf.copyOf()
    fun leafCertificateDer(): ByteArray = statusLeaf.copyOf()
    var customPidGenesisDigest: String? = null
    val pidGenesisDigest: String get() = customPidGenesisDigest ?: fixture.binding.sequenceZeroDigests.getValue("STATUS_PID_PAIR_SNAPSHOT")

    internal fun token() = object : SoftHsmToken() {
        private fun key(keyId: String) = when (keyId) {
            "trust-projection-signer" -> fixture.currentTrustKey
            "trust-projection-signer#next" -> fixture.nextKey
            "trusted-time-signer" -> fixture.timeKey
            else -> pidKey
        }
        override fun requireAbsent(keyId: String) {}
        override fun provisionP256(keyId: String): ByteArray = key(keyId).public.encoded
        override fun loadExistingP256(keyId: String): ByteArray {
            check(keyId !in destroyed)
            return key(keyId).public.encoded
        }
        override fun requirePublicRetainedWithoutPrivate(keyId: String) {}
        override fun destroyPrivateRetainingPublic(keyId: String) { destroyed.add(keyId) }
        override fun signP256(keyId: String, payload: ByteArray): ByteArray {
            val call = calls.incrementAndGet()
            onSign(call)
            check(call != failSigningAt) { "Injected token signing failure" }
            return Signature.getInstance("SHA256withECDSA").run {
                initSign(key(keyId).private)
                update(payload)
                sign()
            }
        }
        override fun close() {}
    }

    internal fun open() = Pkcs11KeyBroker(catalogue, domain, token(), root, clock = Instant::now,
        lifecycleClock = { onClockRead(); world.now.get() }, runId = horizon.runId,
        monotonicNanos = { onMonotonicRead?.invoke() ?: world.mono() }, tokenStateRoot = directory,
        operatorApprovalKeys = approver?.publicKeys.orEmpty(), operatorApprovalRoles = approver?.roles.orEmpty(),
        retentionClock = { bootId to world.mono() })

    internal fun prepare(broker: Pkcs11KeyBroker, seedTime: Boolean = true): String {
        val binding = fixture.binding
        val effectiveBinding = customPidGenesisDigest?.let {
            binding.copy(sequenceZeroDigests = binding.sequenceZeroDigests + ("STATUS_PID_PAIR_SNAPSHOT" to it))
        } ?: binding
        check(broker.prepareProspective(manager.svid, horizon, effectiveBinding.lockSha256))
        check(broker.bindBootstrapInputs(manager.svid, BootstrapInputs(effectiveBinding.signerVersionId, effectiveBinding.signerSpki,
            effectiveBinding.trustRootRowsSha256, effectiveBinding.lockSha256, effectiveBinding.sequenceZeroDigests)))
        val payload = if (domain.endsWith("-status") || customPidGenesisDigest != null) {
            val body = StrictJson.parse(fixture.payload).objectValue()
            if (domain.endsWith("-status")) {
                val id = "$domain-signer"
                val row = body.members.getValue("key_history").arrayValue().values.map(JsonValue::objectValue)
                    .single { it.members.getValue("logical_key_id").stringValue() == id }
                replacePublic(row, pidKey.public.encoded)
                row.members["certificate_der_sha256"] = JsonString(RunCertificatePlan.sha256(leafCertificate()))
            }
            customPidGenesisDigest?.let {
                body.members.getValue("initial_monotonic_chain_genesis_digests").objectValue()
                    .members["STATUS_PID_PAIR_SNAPSHOT"] = JsonString(it)
            }
            CanonicalJson.bytes(body)
        } else fixture.payload
        val bootstrap = RunBootstrapJws.sign(payload, effectiveBinding) { input ->
            Signature.getInstance("SHA256withECDSA").run {
                initSign(fixture.key.private)
                update(input)
                sign()
            }
        }
        check(broker.acceptBootstrap(manager.svid, bootstrap))
        if (seedTime) acceptInitialAnchor(broker)
        return bootstrap
    }

    internal fun acceptInitialAnchor(broker: Pkcs11KeyBroker) {
        world.now.set(horizon.runStart.plusNanos(250_000_000))
        check(broker.acceptTimeAnchor(manager.svid, fixture.anchor0))
    }

    internal fun approachTeardown(broker: Pkcs11KeyBroker): String {
        val last = horizon.expiresAt.minusSeconds(60)
        val anchor = timeAnchor(fixture, 1, last, exactExpiry(last), fixture.anchor0)
        world.now.set(last.plusNanos(250_000_000))
        check(broker.acceptTimeAnchor(manager.svid, anchor))
        world.now.set(horizon.expiresAt.plusNanos(250_000_000))
        return anchor
    }

    fun <T> serve(restart: Boolean = false, action: (RemoteKeyBrokerClient) -> T): T {
        open().use { broker ->
            if (restart) broker.resumeRun() else {
                prepare(broker)
                approachTeardown(broker)
            }
            return serve(broker, action = action)
        }
    }

    internal fun <T> serve(broker: Pkcs11KeyBroker, onVerifyPeer: (() -> Unit)? = null,
        action: (RemoteKeyBrokerClient) -> T): T {
        return serveListener(broker) { port ->
            action(RemoteKeyBrokerClient(temporalTls(producer, root, onVerifyPeer),
                InetSocketAddress("127.0.0.1", port), "spiffe://bg-open-wallet.test/ops-keys"))
        }
    }

    internal fun clientTls(managerIdentity: Boolean) = temporalTls(if (managerIdentity) manager else producer, root)
    internal fun outsiderTls() = temporalTls(outsider, root)

    internal fun <T> serveListener(broker: Pkcs11KeyBroker, action: (Int) -> T): T {
        val server = BrokerRpcServer(temporalTls(serverIdentity, root), InetSocketAddress("127.0.0.1", 0), broker)
        val thread = Thread(server::serve).apply { start() }
        return try {
            action(server.localPort())
        } finally {
            server.close()
            thread.join(5_000)
            check(!thread.isAlive)
        }
    }
}

internal fun statusLeafCertificate(keyId: String, subjectSpki: ByteArray, issuer: KeyPair, horizon: RunHorizon): ByteArray {
    val tbs = RunCertificatePlan.tbs(requireNotNull(RunCertificatePlan.row(keyId)), horizon, issuer.public.encoded,
        subjectSpki, java.math.BigInteger.ONE.shiftLeft(119))
    val signature = Signature.getInstance("SHA256withECDSA").run {
        initSign(issuer.private)
        update(tbs)
        sign()
    }
    return RunCertificatePlan.certificate(tbs, signature)
}
