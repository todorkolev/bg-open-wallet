package bg.openwallet.trustpublication

import bg.openwallet.infra.keys.FrozenFinalListLayout
import bg.openwallet.infra.keys.RemoteKeyBrokerClient
import bg.openwallet.infra.keys.WorkloadSvid
import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsParameters
import com.sun.net.httpserver.HttpsServer
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.openssl.jcajce.JcaPEMWriter
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.springframework.boot.WebApplicationType
import org.springframework.boot.builder.SpringApplicationBuilder
import org.springframework.boot.web.server.reactive.context.ReactiveWebServerApplicationContext
import org.springframework.context.ApplicationContextInitializer
import org.springframework.context.support.GenericApplicationContext
import tools.jackson.databind.node.ArrayNode
import tools.jackson.databind.node.ObjectNode
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.math.BigInteger
import java.net.InetSocketAddress
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPair
import java.security.KeyStore
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.X509Certificate
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.Date
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory

internal fun runTrustRound24Tests() {
    testRound24Packed2BitLayoutAnd250ListCap()
    testRound24BrokerRestartAutoReseedWithoutManualSeeding()
    testRound24ActiveRuntimeCompositionEndToEnd()
    testRound24BootstrapRootsAndHistoryParity()
    testRound24MissedTeardownCrashAndIoRetry()
    testRound24SyntheticReadApiRefusesRequestTimeEuLotlFetch()
    testRound24SuccessorExactVerificationHorizon()
    println("PROOF trust-round24 packed2bit=250lists<16MiB broker_restart=auto-reseed active_mode=mtls-end-to-end bootstrap_parity=exact missed_teardown=durable+retry eu_lotl_read_api=disabled successor_horizon=exact")
}

private fun Throwable?.isR24Refusal(code: RefusalCode): Boolean = this is TrustRefusal && this.code == code

private fun packLayout2Bit(layout: FrozenFinalListLayout): ObjectNode {
    val packed = ByteArray(4_096)
    fun setSlot(index: Int, value: Int) {
        packed[index / 4] = (packed[index / 4].toInt() or (value shl ((index % 4) * 2))).toByte()
    }
    layout.assignedIndices.forEach { setSlot(it, 1) }
    layout.decoyInvalidIndices.forEach { setSlot(it, 2) }
    layout.decoySuspendedIndices.forEach { setSlot(it, 3) }
    return JSON.createObjectNode()
        .put("encoding", "packed-2bit-v1")
        .put("bitmap", B64.encodeToString(packed))
}

/** Cross-Zone Contract: packed-2bit-v1 AND legacy index-array layouts, plus 250-list manifest < 16 MiB. */
private fun testRound24Packed2BitLayoutAnd250ListCap() {
    val layout1 = FrozenFinalListLayout(
        assignedIndices = (4_096 until 4_200).toSet(),
        decoyValidIndices = emptySet(),
        decoyInvalidIndices = (0 until 4_096).toSet(),
        decoySuspendedIndices = emptySet(),
    )
    val layout2 = FrozenFinalListLayout(
        assignedIndices = (4_096 until 5_000).toSet(),
        decoyValidIndices = emptySet(),
        decoyInvalidIndices = (2_048 until 4_096).toSet(),
        decoySuspendedIndices = (0 until 2_048).toSet(),
    )
    val decoded1 = parseLayout(packLayout2Bit(layout1))
    check(decoded1 == layout1) { "packed-2bit-v1 1-bit round trip mismatch" }
    val decoded2 = parseLayout(packLayout2Bit(layout2))
    check(decoded2 == layout2) { "packed-2bit-v1 2-bit round trip mismatch" }

    // Legacy index-array format continues to parse identically.
    val legacyNode = JSON.createObjectNode().also { node ->
        node.putArray("assigned_indices").also { arr -> layout2.assignedIndices.sorted().forEach(arr::add) }
        node.putArray("decoy_invalid_indices").also { arr -> layout2.decoyInvalidIndices.sorted().forEach(arr::add) }
        node.putArray("decoy_suspended_indices").also { arr -> layout2.decoySuspendedIndices.sorted().forEach(arr::add) }
        node.putArray("decoy_valid_indices")
    }
    check(parseLayout(legacyNode) == layout2)

    // Reject non-canonical base64url (padding), wrong decoded length, unknown encoding, extra fields.
    val padded = JSON.createObjectNode()
        .put("encoding", "packed-2bit-v1")
        .put("bitmap", Base64.getUrlEncoder().encodeToString(ByteArray(4_096)))
    check(runCatching { parseLayout(padded) }.isFailure) { "padded base64url bitmap must fail" }

    val shortBitmap = JSON.createObjectNode()
        .put("encoding", "packed-2bit-v1")
        .put("bitmap", B64.encodeToString(ByteArray(4_095)))
    check(runCatching { parseLayout(shortBitmap) }.isFailure) { "4095-byte bitmap must fail" }

    val longBitmap = JSON.createObjectNode()
        .put("encoding", "packed-2bit-v1")
        .put("bitmap", B64.encodeToString(ByteArray(4_097)))
    check(runCatching { parseLayout(longBitmap) }.isFailure) { "4097-byte bitmap must fail" }

    val wrongEncoding = JSON.createObjectNode()
        .put("encoding", "packed-2bit-v2")
        .put("bitmap", B64.encodeToString(ByteArray(4_096)))
    check(runCatching { parseLayout(wrongEncoding) }.isFailure) { "unknown encoding must fail" }

    val extraField = packLayout2Bit(layout1).put("extra", true)
    check(runCatching { parseLayout(extraField) }.isFailure) { "extra field in packed layout must fail" }

    // 250-list manifest size check (< 16 MiB)!
    val manifest = JSON.createObjectNode()
        .put("schema_version", 1)
        .put("profile_id", "onboarding-synthetic-v1")
        .put("run_id", RUN_ID)
    manifest.putObject("prior_pid_snapshot").put("sequence", 0).put("digest", "a".repeat(64))
    manifest.putObject("final_pid_snapshot").put("compact_jws_sha256", "b".repeat(64)).put("path", "snap.jws")
    val lists = manifest.putArray("status_lists")
    val packedNode = packLayout2Bit(layout2)
    repeat(250) { i ->
        val type = when (i % 5) {
            0 -> "KA_KEY_STORAGE_STATUS"
            1 -> "PID_MDOC"
            2 -> "PID_SD_JWT_VC"
            3 -> "PROOF_OF_AGE_MDOC"
            else -> "WIA_CLIENT_STATUS"
        }
        val lane = when (i % 5) {
            0 -> "ka"; 1 -> "pid-mdoc"; 2 -> "pid-sd-jwt"; 3 -> "poa"; else -> "wia"
        }
        lists.addObject()
            .put("status_type", type)
            .put("list_uri", "https://status.bg-open-wallet.test/$lane/v1/$RUN_ID/list-${i + 1}")
            .put("compact_jwt_sha256", "%064x".format(i + 1))
            .put("path", "list-$i.jwt")
            .set("layout", packedNode.deepCopy())
    }
    val encodedManifest = Jcs.encode(manifest)
    check(encodedManifest.size < 16 * 1024 * 1024) {
        "250-list packed-2bit-v1 manifest must fit well under 16 MiB, got ${encodedManifest.size} bytes"
    }
    check(encodedManifest.size < 2 * 1024 * 1024) {
        "250-list packed-2bit-v1 manifest should be ~1.4 MiB, got ${encodedManifest.size} bytes"
    }
}

private data class SpiffePki(
    val rootCert: X509Certificate,
    val brokerKey: KeyPair,
    val brokerCert: X509Certificate,
    val trustKey: KeyPair,
    val trustCert: X509Certificate,
)

private fun createSpiffeTestPki(): SpiffePki {
    val now = Instant.now()
    val caKey = p256()
    val caName = X500Name("CN=spiffe-test-root")
    val rootCert = JcaX509CertificateConverter().getCertificate(
        JcaX509v3CertificateBuilder(
            caName, BigInteger.ONE, Date.from(now.minus(Duration.ofDays(1))), Date.from(now.plus(Duration.ofDays(7))),
            caName, caKey.public,
        ).addExtension(Extension.basicConstraints, true, BasicConstraints(0))
            .addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign))
            .build(JcaContentSignerBuilder("SHA256withECDSA").build(caKey.private)),
    )
    fun leaf(cn: String, spiffeId: String, serial: Long): Pair<KeyPair, X509Certificate> {
        val pair = p256()
        val cert = JcaX509CertificateConverter().getCertificate(
            JcaX509v3CertificateBuilder(
                caName, BigInteger.valueOf(serial), Date.from(now.minus(Duration.ofHours(1))),
                Date.from(now.plus(Duration.ofDays(1))), X500Name("CN=$cn"), pair.public,
            ).addExtension(Extension.basicConstraints, true, BasicConstraints(false))
                .addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
                .addExtension(
                    Extension.subjectAlternativeName, false,
                    GeneralNames(GeneralName(GeneralName.uniformResourceIdentifier, spiffeId)),
                )
                .build(JcaContentSignerBuilder("SHA256withECDSA").build(caKey.private)),
        )
        return pair to cert
    }
    val (brokerKey, brokerCert) = leaf("ops-keys", "spiffe://bg-open-wallet.test/ops-keys", 2L)
    val (trustKey, trustCert) = leaf("svc-trust", "spiffe://bg-open-wallet.test/svc-trust", 3L)
    return SpiffePki(rootCert, brokerKey, brokerCert, trustKey, trustCert)
}

private fun r24WritePkcs12(path: Path, key: PrivateKey, chain: List<X509Certificate>, password: String) {
    val ks = KeyStore.getInstance("PKCS12").apply {
        load(null, null)
        setKeyEntry("workload", key, password.toCharArray(), chain.toTypedArray())
    }
    Files.newOutputStream(path).use { ks.store(it, password.toCharArray()) }
}

private fun r24MtlsSsl(key: PrivateKey, chain: List<X509Certificate>, trustRoot: X509Certificate): SSLContext {
    val ks = KeyStore.getInstance("PKCS12").apply {
        load(null, null)
        setKeyEntry("tls", key, charArrayOf(), chain.toTypedArray())
    }
    val ts = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
        load(null, null)
        setCertificateEntry("root", trustRoot)
    }
    val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(ks, charArrayOf()) }
    val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(ts) }
    return SSLContext.getInstance("TLSv1.3").apply { init(kmf.keyManagers, tmf.trustManagers, SecureRandom()) }
}

private fun derSign(pair: KeyPair, payload: ByteArray): ByteArray = Signature.getInstance("SHA256withECDSA").run {
    initSign(pair.private)
    update(payload)
    sign()
}

/**
 * Minimal TLS 1.3 mTLS CTR-036 wire broker test server (WIRE_MAGIC 0x42474b31) so svc-trust tests
 * exercise the real RemoteKeyBrokerClient + OpsKeysProjectionSigner + ProductionTrustRuntime.load(active)
 * without crossing the :ops-keys:clientJar compiled boundary.
 */
private class WireBrokerTestServer(
    ssl: SSLContext,
    private val onSign: (keyId: String, purpose: String, domain: String, payload: ByteArray) -> Result<Triple<String, ByteArray, ByteArray>>,
    private val onFinalSign: (keyId: String, version: String, purpose: String, domain: String, payload: ByteArray) -> Result<Triple<String, ByteArray, ByteArray>>,
    private val onAcceptTime: (anchors: List<String>) -> Result<Boolean>,
) : AutoCloseable {
    private val serverSocket = (ssl.serverSocketFactory.createServerSocket() as SSLServerSocket).apply {
        needClientAuth = true
        enabledProtocols = arrayOf("TLSv1.3")
        bind(InetSocketAddress("127.0.0.1", 0))
    }
    private val running = AtomicBoolean(true)
    private val pool = Executors.newVirtualThreadPerTaskExecutor()

    val port: Int get() = serverSocket.localPort

    fun start() {
        pool.execute {
            while (running.get()) {
                val peer = try { serverSocket.accept() as SSLSocket } catch (_: IOException) { break }
                pool.execute { handle(peer) }
            }
        }
    }

    private fun handle(peer: SSLSocket) {
        try {
            peer.use { sock ->
                sock.enabledProtocols = arrayOf("TLSv1.3")
                sock.soTimeout = 10_000
                sock.startHandshake()
                val input = DataInputStream(sock.inputStream)
                val output = DataOutputStream(sock.outputStream)
                if (input.readInt() != 0x42474b31) return
                val op = input.readUnsignedByte()
                fun readBytes(): ByteArray = ByteArray(input.readInt()).also(input::readFully)
                fun writeBytes(b: ByteArray) { output.writeInt(b.size); output.write(b) }
                val response = ByteArrayOutputStream()
                val res = DataOutputStream(response)
                var refusal: String? = null
                when (op) {
                    1 -> {
                        val keyId = input.readUTF(); val purpose = input.readUTF(); val domain = input.readUTF()
                        val payload = readBytes()
                        onSign(keyId, purpose, domain, payload).fold(
                            onSuccess = { (kid, sig, spki) ->
                                res.writeUTF(kid); res.writeInt(sig.size); res.write(sig); res.writeInt(spki.size); res.write(spki)
                            },
                            onFailure = { refusal = it.message ?: "AUTHENTICATION_FAILED" },
                        )
                    }
                    22 -> {
                        val keyId = input.readUTF(); val version = input.readUTF(); val purpose = input.readUTF(); val domain = input.readUTF()
                        val payload = readBytes()
                        onFinalSign(keyId, version, purpose, domain, payload).fold(
                            onSuccess = { (kid, sig, spki) ->
                                res.writeUTF(kid); res.writeInt(sig.size); res.write(sig); res.writeInt(spki.size); res.write(spki)
                            },
                            onFailure = { refusal = it.message ?: "AUTHENTICATION_FAILED" },
                        )
                    }
                    25 -> {
                        val anchor = readBytes().toString(Charsets.US_ASCII)
                        onAcceptTime(listOf(anchor)).fold(
                            onSuccess = { res.writeBoolean(it) },
                            onFailure = { refusal = it.message ?: "WRONG_OPERATION" },
                        )
                    }
                    27 -> {
                        val count = input.readInt()
                        val links = List(count) { readBytes().toString(Charsets.US_ASCII) }
                        onAcceptTime(links).fold(
                            onSuccess = { res.writeBoolean(it) },
                            onFailure = { refusal = it.message ?: "WRONG_OPERATION" },
                        )
                    }
                    else -> refusal = "WRONG_OPERATION"
                }
                if (refusal != null) {
                    output.writeByte(1)
                    output.writeUTF(refusal!!)
                } else {
                    output.writeByte(0)
                    output.write(response.toByteArray())
                }
                output.flush()
            }
        } catch (_: Exception) {
            // closed or test shutdown
        }
    }

    override fun close() {
        running.set(false)
        runCatching { serverSocket.close() }
        pool.close()
    }
}

/**
 * Finding 1: After an acknowledged heartbeat (.broker-ack matches durable head 1), broker restart
 * drops its in-memory anchor while keeping head 1 digest on disk. Without manual seeding,
 * TrustedTimeAnchorService automatically resubmits durable head 1 via acceptTimeAnchor on the
 * UNAUTHENTICATED_TIME refusal and signs head 2 (and live refresh proofs also auto-reseed!).
 */
private fun testRound24BrokerRestartAutoReseedWithoutManualSeeding() {
    val scratch = Files.createTempDirectory("bgow-r24-broker-restart-")
    try {
        val pki = createSpiffeTestPki()
        val brokerSsl = r24MtlsSsl(pki.brokerKey.private, listOf(pki.brokerCert, pki.rootCert), pki.rootCert)
        val clientSsl = r24MtlsSsl(pki.trustKey.private, listOf(pki.trustCert, pki.rootCert), pki.rootCert)
        val trustSvid = WorkloadSvid(listOf(pki.trustCert.encoded, pki.rootCert.encoded))

        val clock = MutableClock(RUN_START)
        val env = TestEnvironment.create(clock = clock)
        val timeNs = ProjectionNamespace(env.profile.trustedTime.artifactId, env.profile.profileId, RUN_ID)
        val genesisObj = requireNotNull(env.timePersistence.load(timeNs)).objects.single()
        val timeChainFile = scratch.resolve("time.chain")
        val timeStore = FileChainPersistence(timeChainFile)
        check(timeStore.compareAndSwap(timeNs, null, null, PersistedChain(listOf(genesisObj))))

        // Broker durable disk head vs process-memory anchor seed.
        val brokerDiskHeadDigest = AtomicReference(sha256Hex(genesisObj.bytes()))
        val brokerMemorySeeded = AtomicBoolean(true)
        val reseedCount = AtomicInteger(0)

        val timeBrokerServer = WireBrokerTestServer(
            ssl = brokerSsl,
            onSign = { _, _, _, payload ->
                if (!brokerMemorySeeded.get()) {
                    Result.failure(IllegalStateException("UNAUTHENTICATED_TIME"))
                } else {
                    Result.success(Triple(
                        env.timeSigner.keyVersionId,
                        derSign(env.timeSigner.pair, payload),
                        env.timeSigner.publicKeySpki(),
                    ))
                }
            },
            onFinalSign = { _, _, _, _, payload ->
                if (!brokerMemorySeeded.get()) {
                    Result.failure(IllegalStateException("UNAUTHENTICATED_TIME"))
                } else {
                    Result.success(Triple(
                        env.timeSigner.keyVersionId,
                        derSign(env.timeSigner.pair, payload),
                        env.timeSigner.publicKeySpki(),
                    ))
                }
            },
            onAcceptTime = { anchors ->
                val last = anchors.last()
                val digest = sha256Hex(last.toByteArray(Charsets.US_ASCII))
                if (!brokerMemorySeeded.get() && digest == brokerDiskHeadDigest.get()) {
                    // Exact TemporalRunState.kt:407 restart re-seed path!
                    brokerMemorySeeded.set(true)
                    reseedCount.incrementAndGet()
                    Result.success(true)
                } else {
                    brokerDiskHeadDigest.set(digest)
                    brokerMemorySeeded.set(true)
                    Result.success(true)
                }
            },
        )
        timeBrokerServer.start()
        try {
            val client = RemoteKeyBrokerClient(
                clientSsl, InetSocketAddress("127.0.0.1", timeBrokerServer.port), "spiffe://bg-open-wallet.test/ops-keys",
            )
            val signer = OpsKeysProjectionSigner(
                client, trustSvid, env.profile.trustedTime.logicalKeyId,
                env.profile.keyPurposes.getValue(env.profile.trustedTime.logicalKeyId),
                "trusted-time", env.timeSigner.keyVersionId, env.timeSigner.publicKeySpki(),
            )
            val anchors = TrustedTimeAnchorService(
                env.profile, env.context, signer, timeStore, clock,
                env.bootstrap.genesisDigests.getValue(env.profile.trustedTime.artifactId),
            )
            // Heartbeat 1 commits & is acknowledged by broker (.broker-ack == head1Digest).
            clock.now = RUN_START.plus(Duration.ofMinutes(15))
            check(anchors.heartbeatIfDue())
            val head1 = anchors.current()
            check(head1.sequence == 1L)
            check(timeStore.acknowledgedTimeDigest(timeNs) == sha256Hex(head1.compact.bytes()))
            check(brokerDiskHeadDigest.get() == sha256Hex(head1.compact.bytes()))

            // Simulate broker restart: disk retains head 1 digest, in-memory anchor is LOST!
            brokerMemorySeeded.set(false)
            // Advance +15m and run heartbeatIfDue() WITHOUT any manual seeding!
            clock.now = RUN_START.plus(Duration.ofMinutes(30))
            check(anchors.heartbeatIfDue()) { "publisher must auto-reseed restarted broker and sign seq 2" }
            val head2 = anchors.current()
            check(head2.sequence == 2L && reseedCount.get() == 1)
            check(timeStore.acknowledgedTimeDigest(timeNs) == sha256Hex(head2.compact.bytes()))

            // Simulate a second broker restart and prove live refresh proof also auto-reseeds cleanly!
            brokerMemorySeeded.set(false)
            val refresh = TrustedTimeRefreshService(env.profile, env.context, anchors, signer, clock)
            clock.now = RUN_START.plus(Duration.ofMinutes(32))
            val req = Jcs.encode(JSON.createObjectNode()
                .put("profile_id", env.profile.profileId)
                .put("run_id", RUN_ID)
                .put("client_challenge", B64.encodeToString(ByteArray(32) { 9 })))
            check(refresh.refresh(req).bytes().isNotEmpty())
            check(reseedCount.get() == 2)
        } finally {
            timeBrokerServer.close()
        }
    } finally {
        Files.walk(scratch).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.deleteIfExists(it) } }
    }
}

/**
 * Finding 2: Complete active runtime composition (BGOW_TRUST_MODE=active) wiring real mTLS
 * RemoteKeyBrokerClients (OpsKeysProjectionSigner), durable FileChainPersistence stores,
 * HttpFinalStatusPublicationSource, TrustedTimeAnchorService, TrustProjectionService,
 * TrustedTimeRefreshService, and TrustSchedulers through startup, heartbeats, refresh, cutover,
 * and teardown finalization!
 */
private fun testRound24ActiveRuntimeCompositionEndToEnd() {
    val scratch = Files.createTempDirectory("bgow-r24-active-mode-")
    try {
        val pki = createSpiffeTestPki()
        val brokerSsl = r24MtlsSsl(pki.brokerKey.private, listOf(pki.brokerCert, pki.rootCert), pki.rootCert)
        val trustKeystorePath = scratch.resolve("svc-trust.p12")
        val trustPasswordPath = scratch.resolve("svc-trust.pass")
        val trustRootDerPath = scratch.resolve("spiffe-root.der")
        Files.writeString(trustPasswordPath, "demo-secret-pass")
        r24WritePkcs12(trustKeystorePath, pki.trustKey.private, listOf(pki.trustCert, pki.rootCert), "demo-secret-pass")
        Files.write(trustRootDerPath, pki.rootCert.encoded)

        val clock = MutableClock(RUN_START)
        val env = TestEnvironment.create(clock = clock)
        val bootstrapPayload = JSON.readTree(env.bootstrap.payload.bytes()) as ObjectNode
        val bootstrapCompact = signCompact(env.profile, env.bootstrapSigner, env.profile.bootstrapTyp, bootstrapPayload)
            .bytes().toString(Charsets.US_ASCII)
        val timeNs = ProjectionNamespace(env.profile.trustedTime.artifactId, env.profile.profileId, RUN_ID)
        val genesisAnchorBytes = requireNotNull(env.timePersistence.load(timeNs)).objects.single().bytes()

        // Start HTTPS status origin serving packed-2bit-v1 final manifest + objects!
        val certNow = Instant.now()
        val statusPair = p256()
        val statusCert = JcaX509CertificateConverter().getCertificate(
            JcaX509v3CertificateBuilder(
                X500Name("CN=127.0.0.1"), BigInteger(160, SecureRandom()).abs().add(BigInteger.ONE),
                Date.from(certNow.minus(Duration.ofDays(1))), Date.from(certNow.plus(Duration.ofDays(7))),
                X500Name("CN=127.0.0.1"), statusPair.public,
            ).addExtension(Extension.subjectAlternativeName, false, GeneralNames(GeneralName(GeneralName.iPAddress, "127.0.0.1")))
                .build(JcaContentSignerBuilder("SHA256withECDSA").build(statusPair.private)),
        )
        val statusCaPath = scratch.resolve("status-ca.pem")
        JcaPEMWriter(Files.newBufferedWriter(statusCaPath)).use { it.writeObject(statusCert) }
        val statusSsl = r24MtlsSsl(statusPair.private, listOf(statusCert), statusCert)
        val statusRoutes = linkedMapOf<String, ByteArray>()
        val statusManifest = JSON.createObjectNode()
            .put("schema_version", 1)
            .put("profile_id", env.profile.profileId)
            .put("run_id", RUN_ID)
        statusManifest.putObject("prior_pid_snapshot")
            .put("sequence", 0)
            .put("digest", env.bootstrap.genesisDigests.getValue("STATUS_PID_PAIR_SNAPSHOT"))
        val listsNode = statusManifest.putArray("status_lists")
        env.finalStatus.rows.forEach { row ->
            val objPath = "/final-publication/v1/$RUN_ID/objects/${row.compactJwtSha256}.jwt"
            statusRoutes[objPath] = requireNotNull(env.finalStatus.fetchList(row.listUri, row.compactJwtSha256))
            listsNode.addObject()
                .put("status_type", row.statusType)
                .put("list_uri", row.listUri)
                .put("compact_jwt_sha256", row.compactJwtSha256)
                .put("path", objPath)
                .set("layout", packLayout2Bit(requireNotNull(env.finalStatus.expectedListLayout(row.listUri))))
        }
        val snapPath = "/pid-pair-snapshot/v1/$RUN_ID/objects/${env.finalStatus.snapshotDigest}.jws"
        statusRoutes[snapPath] = requireNotNull(env.finalStatus.fetchPidSnapshot(env.finalStatus.snapshotDigest))
        statusManifest.putObject("final_pid_snapshot")
            .put("compact_jws_sha256", env.finalStatus.snapshotDigest)
            .put("path", snapPath)
        val manifestReady = AtomicBoolean(false)
        val statusServer = HttpsServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
            httpsConfigurator = object : HttpsConfigurator(statusSsl) {
                override fun configure(params: HttpsParameters) {
                    params.setSSLParameters(SSLParameters().apply { protocols = arrayOf("TLSv1.3") })
                }
            }
            createContext("/") { exchange ->
                val path = exchange.requestURI.rawPath
                val body = if (path == "/final-publication/v1/$RUN_ID/manifest.json") {
                    if (manifestReady.get()) Jcs.encode(statusManifest) else null
                } else statusRoutes[path]
                if (body == null) {
                    exchange.sendResponseHeaders(404, -1)
                } else {
                    exchange.sendResponseHeaders(200, body.size.toLong())
                    exchange.responseBody.use { it.write(body) }
                }
                exchange.close()
            }
            start()
        }

        val cutoverHappened = AtomicBoolean(false)
        val trustBrokerServer = WireBrokerTestServer(
            ssl = brokerSsl,
            onSign = { _, _, _, payload ->
                val signer = if (cutoverHappened.get()) env.successorTrustSigner else env.currentTrustSigner
                Result.success(Triple(signer.keyVersionId, derSign(signer.pair, payload), signer.publicKeySpki()))
            },
            onFinalSign = { _, _, _, _, payload ->
                Result.success(Triple(
                    env.successorTrustSigner.keyVersionId,
                    derSign(env.successorTrustSigner.pair, payload),
                    env.successorTrustSigner.publicKeySpki(),
                ))
            },
            onAcceptTime = { Result.success(true) },
        )
        val timeBrokerServer = WireBrokerTestServer(
            ssl = brokerSsl,
            onSign = { _, _, _, payload ->
                Result.success(Triple(
                    env.timeSigner.keyVersionId,
                    derSign(env.timeSigner.pair, payload),
                    env.timeSigner.publicKeySpki(),
                ))
            },
            onFinalSign = { _, _, _, _, payload ->
                Result.success(Triple(
                    env.timeSigner.keyVersionId,
                    derSign(env.timeSigner.pair, payload),
                    env.timeSigner.publicKeySpki(),
                ))
            },
            onAcceptTime = { Result.success(true) },
        )
        trustBrokerServer.start()
        timeBrokerServer.start()
        try {
            val bootstrapPath = scratch.resolve("bootstrap.jws").also { Files.writeString(it, bootstrapCompact) }
            val spkiPath = scratch.resolve("bootstrap.spki").also { Files.write(it, env.bootstrapSigner.publicKeySpki()) }
            val decisionPath = scratch.resolve("initial-decision.json").also { Files.write(it, Jcs.encode(env.initialDecision)) }
            val timeGenesisPath = scratch.resolve("time-genesis.jws").also { Files.write(it, genesisAnchorBytes) }
            val projChainPath = scratch.resolve("projection.chain")
            val timeChainPath = scratch.resolve("time.chain")

            val activeEnv = mapOf(
                "BGOW_TRUST_MODE" to "active",
                "BGOW_TRUST_RUN_ID" to RUN_ID,
                "BGOW_TRUST_BOOTSTRAP_PATH" to bootstrapPath.toString(),
                "BGOW_TRUST_BOOTSTRAP_SIGNER_SPKI_PATH" to spkiPath.toString(),
                "BGOW_TRUST_BOOTSTRAP_SIGNER_SPKI_SHA256" to sha256Hex(env.bootstrapSigner.publicKeySpki()),
                "BGOW_TRUST_INITIAL_DECISION_PATH" to decisionPath.toString(),
                "BGOW_TRUST_PROJECTION_CHAIN_PATH" to projChainPath.toString(),
                "BGOW_TRUST_TIME_CHAIN_PATH" to timeChainPath.toString(),
                "BGOW_TRUST_TIME_GENESIS_PATH" to timeGenesisPath.toString(),
                "BGOW_TRUST_WORKLOAD_TLS_KEYSTORE" to trustKeystorePath.toString(),
                "BGOW_TRUST_WORKLOAD_TLS_PASSWORD_FILE" to trustPasswordPath.toString(),
                "BGOW_TRUST_WORKLOAD_TRUST_ROOT_DER" to trustRootDerPath.toString(),
                "BGOW_TRUST_BROKER_TRUST_ADDRESS" to "127.0.0.1:${trustBrokerServer.port}",
                "BGOW_TRUST_BROKER_TIME_ADDRESS" to "127.0.0.1:${timeBrokerServer.port}",
                "BGOW_TRUST_FINAL_STATUS_URL" to "https://127.0.0.1:${statusServer.address.port}",
                "BGOW_TRUST_FINAL_STATUS_CA_CERT_PATH" to statusCaPath.toString(),
            )

            // Conflicting BGOW_TRUST_MODE=active + readOnly=true fails closed.
            check(runCatching {
                ProductionTrustRuntime.load(env.profile, activeEnv, readOnly = true, clock = clock)
            }.isFailure)

            // Active mode loads cleanly without rejecting active mode!
            val inputs = ProductionTrustRuntime.load(env.profile, activeEnv, readOnly = false, clock = clock)
            val anchors = TrustedTimeAnchorService(
                env.profile, inputs.bootstrap.context, inputs.trustedTimeSigner, inputs.timePersistence, inputs.clock,
                inputs.bootstrap.genesisDigests.getValue(env.profile.trustedTime.artifactId),
            )
            val projections = TrustProjectionService(
                env.profile, inputs.bootstrap, inputs.currentTrustSigner, inputs.successorTrustSigner,
                inputs.initialTrustDecision, inputs.projectionPersistence, inputs.clock, inputs.finalStatus, anchors,
            )
            val refresh = TrustedTimeRefreshService(
                env.profile, inputs.bootstrap.context, anchors, inputs.trustedTimeSigner, inputs.clock,
            )
            val schedulers = TrustSchedulers(projections, anchors, enabled = true)

            check(projections.current().sequence == 0L)

            // Heartbeats & live refresh via active runtime!
            clock.now = RUN_START.plus(Duration.ofMinutes(15))
            schedulers.trustedTimeHeartbeat()
            schedulers.projectionHeartbeat()
            check(anchors.current().sequence == 1L && projections.current().sequence == 1L)

            val refreshReq = Jcs.encode(JSON.createObjectNode()
                .put("profile_id", env.profile.profileId)
                .put("run_id", RUN_ID)
                .put("client_challenge", B64.encodeToString(ByteArray(32) { 4 })))
            check(refresh.refresh(refreshReq).bytes().isNotEmpty())

            // Advance to 24h cutover second -> rotate projection!
            val cutover = RUN_START.plus(Duration.ofHours(24))
            clock.now = cutover
            cutoverHappened.set(true)
            schedulers.projectionHeartbeat()
            check(projections.current().signerKeyVersionId == env.successorTrustSigner.keyVersionId)

            // Advance to teardown second -> expose final manifest over HTTPS -> finalize cleanly!
            manifestReady.set(true)
            clock.now = TEARDOWN
            schedulers.teardownFinalization()
            check(projections.current().issuedAt == TEARDOWN) { "active runtime must finalize cleanly at teardown" }
            check(!projections.missedTeardownRecorded())
        } finally {
            trustBrokerServer.close()
            timeBrokerServer.close()
            statusServer.stop(0)
        }
    } finally {
        Files.walk(scratch).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.deleteIfExists(it) } }
    }
}

/**
 * Findings 8, 9 & 13 (svc-trust side): BootstrapVerifier enforces exact canonical root_artifact_id,
 * exact canonical purposes, exact activation_sequence == 1, exact CURRENT-only state, exact
 * signing_not_before == valid_from and signing_not_after == valid_until, exact selected overlay
 * catalogue (never accepting FULL-only additions in E2E), and canonical artifact_ids.
 */
private fun testRound24BootstrapRootsAndHistoryParity() {
    val env = TestEnvironment.create()
    val verifier = BootstrapVerifier(env.profile)
    val spkiSha = sha256Hex(env.bootstrapSigner.publicKeySpki())
    val pubKey = env.bootstrapSigner.pair.public

    fun verifyMutated(edit: (ObjectNode) -> Unit) = runCatching {
        val payload = (JSON.readTree(env.bootstrap.payload.bytes()) as ObjectNode).also(edit)
        val compact = signCompact(env.profile, env.bootstrapSigner, env.profile.bootstrapTyp, payload).bytes()
        verifier.verify(compact, spkiSha, pubKey)
    }

    // Finding 8: wrong root_artifact_id, swapped purpose, missing purpose, extra purpose -> BOOTSTRAP_INVALID!
    check(verifyMutated { body ->
        ((body["trust_roots"] as ArrayNode)[0] as ObjectNode).put("root_artifact_id", "ROOT_WRONG")
    }.exceptionOrNull().isR24Refusal(RefusalCode.BOOTSTRAP_INVALID))

    check(verifyMutated { body ->
        val row = (body["trust_roots"] as ArrayNode).filterIsInstance<ObjectNode>()
            .single { it.text("trust_domain_id") == "PID_MDOC" }
        row.putArray("purposes").add("VERIFY_PID_SD_JWT_VC")
    }.exceptionOrNull().isR24Refusal(RefusalCode.BOOTSTRAP_INVALID))

    check(verifyMutated { body ->
        val row = (body["trust_roots"] as ArrayNode).filterIsInstance<ObjectNode>()
            .single { it.text("trust_domain_id") == "RP_ACCESS" }
        row.putArray("purposes").add("VERIFY_REMOTE_JAR_ACCESS_CERTIFICATE")
    }.exceptionOrNull().isR24Refusal(RefusalCode.BOOTSTRAP_INVALID))

    check(verifyMutated { body ->
        val row = (body["trust_roots"] as ArrayNode).filterIsInstance<ObjectNode>()
            .single { it.text("trust_domain_id") == "SPIFFE_WORKLOAD" }
        row.putArray("purposes").add("VERIFY_EXTRA").add("VERIFY_SPIFFE_X509_SVID")
    }.exceptionOrNull().isR24Refusal(RefusalCode.BOOTSTRAP_INVALID))

    // Finding 9a: activation_sequence != 1 -> BOOTSTRAP_INVALID!
    check(verifyMutated { body ->
        (body["key_history"] as ArrayNode).filterIsInstance<ObjectNode>()
            .single { it.text("logical_key_id") == "release-manifest-signer" }
            .put("activation_sequence", 2)
    }.exceptionOrNull().isR24Refusal(RefusalCode.BOOTSTRAP_INVALID))

    // Finding 9b: shortened signing_not_after < valid_until (like old demo Trust.kt!) -> BOOTSTRAP_INVALID!
    check(verifyMutated { body ->
        (body["key_history"] as ArrayNode).filterIsInstance<ObjectNode>()
            .single { it.text("logical_key_id") == "release-manifest-signer" }
            .put("signing_not_after", TEARDOWN.toString())
    }.exceptionOrNull().isR24Refusal(RefusalCode.BOOTSTRAP_INVALID))

    // Finding 9c: FULL-only key addition inside SYNTHETIC_E2E_V1 bootstrap -> BOOTSTRAP_INVALID!
    check(verifyMutated { body ->
        val hist = body["key_history"] as ArrayNode
        val fullRow = bootstrapIssuerKeyRow(
            env.profile, TestSigner("membership-credential-signer"),
            "DEMO_MEMBERSHIP_SD_JWT_VC_SIGNING",
            listOf("CREDENTIAL_DEMO_MEMBERSHIP_SD_JWT_VC"),
        )
        val sorted = buildList<ObjectNode> {
            addAll(hist.filterIsInstance<ObjectNode>())
            add(fullRow)
        }.sortedBy { it.text("logical_key_id") }
        hist.removeAll()
        sorted.forEach(hist::add)
    }.exceptionOrNull().isR24Refusal(RefusalCode.BOOTSTRAP_INVALID))

    // Finding 13: synthetic DEMO_... artifact ID -> BOOTSTRAP_INVALID!
    check(verifyMutated { body ->
        val row = (body["key_history"] as ArrayNode).filterIsInstance<ObjectNode>()
            .single { it.text("logical_key_id") == "release-manifest-signer" }
        row.putArray("artifact_ids").add("DEMO_RELEASE_MANIFEST_SIGNER")
    }.exceptionOrNull().isR24Refusal(RefusalCode.BOOTSTRAP_INVALID))
}

/**
 * Finding 10:
 * 1. Startup with a pending final intent whose exact teardown second has already passed records the
 *    durable MissedTeardownFinding BEFORE attempting replay.
 * 2. Persistence failures when writing MissedTeardownFinding are never swallowed, and in-memory
 *    state is only marked AFTER durable disk write succeeds so retries succeed once storage recovers.
 */
private fun testRound24MissedTeardownCrashAndIoRetry() {
    val scratch = Files.createTempDirectory("bgow-r24-missed-teardown-")
    try {
        val clock = MutableClock(RUN_START)
        val env = TestEnvironment.create(clock = clock)
        val projPath = scratch.resolve("projection.chain")
        val timePath = scratch.resolve("time.chain")
        val projNs = ProjectionNamespace(env.profile.projection.artifactId, env.profile.profileId, RUN_ID)
        val timeNs = ProjectionNamespace(env.profile.trustedTime.artifactId, env.profile.profileId, RUN_ID)
        val genesisAnchor = requireNotNull(env.timePersistence.load(timeNs)).objects.single()
        val timeStore = FileChainPersistence(timePath)
        check(timeStore.compareAndSwap(timeNs, null, null, PersistedChain(listOf(genesisAnchor))))

        // Rotate at +24h and stage a pending final projection at TEARDOWN without committing CAS (simulate crash).
        val projStore = FileChainPersistence(projPath)
        val anchors1 = TrustedTimeAnchorService(
            env.profile, env.context, env.timeSigner, timeStore, clock,
            env.bootstrap.genesisDigests.getValue(env.profile.trustedTime.artifactId),
        )
        val svc1 = TrustProjectionService(
            env.profile, env.bootstrap, env.currentTrustSigner, env.successorTrustSigner,
            env.initialDecision, projStore, clock, env.finalStatus, anchors1,
        )
        clock.now = RUN_START.plus(Duration.ofHours(24))
        check(svc1.rotateIfDue() != null)
        clock.now = TEARDOWN
        val finalTime = anchors1.prepareFinalAtTeardown()
        // Fail the CAS by using a wrapper that stops after prepare() (simulating crash between prepare & CAS).
        val crashingStore = object : ChainPersistence by projStore {
            override fun compareAndSwap(
                namespace: ProjectionNamespace, expectedPriorDigest: String?, expected: PersistedChain?,
                next: PersistedChain, beforeCommit: () -> Unit,
            ): Boolean = throw IOException("simulated crash before final CAS")
        }
        val anchorsCrash = TrustedTimeAnchorService(
            env.profile, env.context, env.timeSigner, timeStore, clock,
            env.bootstrap.genesisDigests.getValue(env.profile.trustedTime.artifactId),
        )
        val svcCrash = TrustProjectionService(
            env.profile, env.bootstrap, env.currentTrustSigner, env.successorTrustSigner,
            env.initialDecision, crashingStore, clock, env.finalStatus, anchorsCrash,
        )
        check(runCatching {
            svcCrash.finalizeAtTeardown(
                env.finalStatus.rows, env.finalStatus.snapshotDigest, sha256Hex(finalTime.compact.bytes()),
            )
        }.isFailure)
        check(projStore.pending(projNs) != null) { "pending final intent must remain on disk after crash" }
        check(projStore.missedTeardownFinding(projNs) == null) { "no missed-teardown finding yet while still at teardown second" }

        // Restart AFTER teardown second: startup fails to replay the expired pending final intent,
        // AND MUST have durably recorded MissedTeardownFinding BEFORE failing!
        clock.now = TEARDOWN.plusSeconds(10)
        val restartResult = runCatching {
            val restartedAnchors = TrustedTimeAnchorService(
                env.profile, env.context, env.timeSigner, FileChainPersistence(timePath), clock,
                env.bootstrap.genesisDigests.getValue(env.profile.trustedTime.artifactId),
            )
            TrustProjectionService(
                env.profile, env.bootstrap, env.currentTrustSigner, env.successorTrustSigner,
                env.initialDecision, FileChainPersistence(projPath), clock, env.finalStatus, restartedAnchors,
            )
        }
        check(restartResult.isFailure) { "replaying missed final pending intent after teardown must fail closed" }
        val durableFinding = FileChainPersistence(projPath).missedTeardownFinding(projNs)
        check(durableFinding != null && durableFinding.plannedTeardown == TEARDOWN) {
            "durable MissedTeardownFinding must be recorded before failing startup replay, got $durableFinding"
        }

        // Case 2: Transient I/O failure on recordMissedTeardownFinding must NOT be swallowed and must retry!
        val clock2 = MutableClock(RUN_START)
        val env2 = TestEnvironment.create(clock = clock2)
        val failWrite = AtomicBoolean(true)
        val backing2 = InMemoryChainPersistence()
        val flakyPersistence = object : ChainPersistence by backing2 {
            override fun recordMissedTeardownFinding(namespace: ProjectionNamespace, finding: MissedTeardownFinding) {
                if (failWrite.get()) throw IOException("transient disk failure")
                backing2.recordMissedTeardownFinding(namespace, finding)
            }
        }
        val anchors2 = TrustedTimeAnchorService(
            env2.profile, env2.context, env2.timeSigner, env2.timePersistence, clock2,
            env2.bootstrap.genesisDigests.getValue(env2.profile.trustedTime.artifactId),
        )
        val svc2 = TrustProjectionService(
            env2.profile, env2.bootstrap, env2.currentTrustSigner, env2.successorTrustSigner,
            env2.initialDecision, flakyPersistence, clock2, env2.finalStatus, anchors2,
        )
        clock2.now = TEARDOWN.plusSeconds(5)
        // First attempt throws IOException and MUST NOT mark missedTeardownRecorded() in memory!
        check(runCatching { svc2.finalizeAtTeardownIfDue() }.exceptionOrNull() is IOException) {
            "persistence I/O failure must propagate, not be swallowed"
        }
        check(!svc2.missedTeardownRecorded()) { "in-memory finding must remain unset after failed disk write" }
        // Storage recovers -> retry succeeds durably!
        failWrite.set(false)
        check(!svc2.finalizeAtTeardownIfDue())
        check(svc2.missedTeardownRecorded()) { "finding must be recorded once disk write succeeds" }
        check(backing2.missedTeardownFinding(ProjectionNamespace(env2.profile.projection.artifactId, env2.profile.profileId, RUN_ID)) != null)
    } finally {
        Files.walk(scratch).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.deleteIfExists(it) } }
    }
}

/**
 * Finding 11: Synthetic read API process refuses request-time external EU LOTL fetches even if
 * bgow.trust.eu-lotl.* properties are configured, returning 503 with zero outbound HTTPS traffic.
 */
private fun testRound24SyntheticReadApiRefusesRequestTimeEuLotlFetch() {
    val scratch = Files.createTempDirectory("bgow-r24-eu-lotl-block-")
    val trapHits = AtomicInteger(0)
    val certNow = Instant.now()
    val trapPair = p256()
    val trapCert = JcaX509CertificateConverter().getCertificate(
        JcaX509v3CertificateBuilder(
            X500Name("CN=127.0.0.1"), BigInteger(160, SecureRandom()).abs().add(BigInteger.ONE),
            Date.from(certNow.minus(Duration.ofDays(1))), Date.from(certNow.plus(Duration.ofDays(7))),
            X500Name("CN=127.0.0.1"), trapPair.public,
        ).addExtension(Extension.subjectAlternativeName, false, GeneralNames(GeneralName(GeneralName.iPAddress, "127.0.0.1")))
            .build(JcaContentSignerBuilder("SHA256withECDSA").build(trapPair.private)),
    )
    val trapSsl = r24MtlsSsl(trapPair.private, listOf(trapCert), trapCert)
    val trapServer = HttpsServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
        httpsConfigurator = object : HttpsConfigurator(trapSsl) {
            override fun configure(params: HttpsParameters) {
                params.setSSLParameters(SSLParameters().apply { protocols = arrayOf("TLSv1.3") })
            }
        }
        createContext("/") { exchange ->
            trapHits.incrementAndGet()
            exchange.sendResponseHeaders(200, 0)
            exchange.close()
        }
        start()
    }
    try {
        val ojCertPem = scratch.resolve("oj.pem")
        JcaPEMWriter(Files.newBufferedWriter(ojCertPem)).use { it.writeObject(trapCert) }
        val env = TestEnvironment.create()
        val app = SpringApplicationBuilder(TrustPublicationApplication::class.java)
            .web(WebApplicationType.REACTIVE)
            .properties(mapOf(
                "server.port" to "0",
                "server.address" to "127.0.0.1",
                "server.ssl.enabled" to "true",
                "server.ssl.enabled-protocols" to "TLSv1.3",
                "server.ssl.certificate" to TestTls.certificatePath.toUri().toString(),
                "server.ssl.certificate-private-key" to TestTls.privateKeyPath.toUri().toString(),
                "spring.main.banner-mode" to "off",
                "logging.level.root" to "ERROR",
                "bgow.trust.read-only" to "false",
                // Even if an operator configures EU LOTL properties on the synthetic read API:
                EuTrustListSettings.PROPERTY_OJ_URL to "https://127.0.0.1:${trapServer.address.port}/oj",
                EuTrustListSettings.PROPERTY_OJ_CERTIFICATES_FILE to ojCertPem.toString(),
                EuTrustListSettings.PROPERTY_LOTL_URL to "https://127.0.0.1:${trapServer.address.port}/eu-lotl.xml",
            ))
            .initializers(ApplicationContextInitializer<GenericApplicationContext> { ctx ->
                ctx.beanFactory.registerSingleton("trustRuntimeInputs", env.runtimeInputs())
            })
            .run()
        try {
            val port = (app as ReactiveWebServerApplicationContext).webServer!!.port
            val client = HttpClient.newBuilder()
                .version(HttpClient.Version.HTTP_1_1)
                .sslContext(TestTls.sslContext)
                .sslParameters(SSLParameters().apply { protocols = arrayOf("TLSv1.3"); endpointIdentificationAlgorithm = "HTTPS" })
                .followRedirects(HttpClient.Redirect.NEVER)
                .build()
            try {
                for (path in listOf("/v1/trust/eu-lotl", "/v1/trust/bg-tsl", "/v1/trust/lote/BG")) {
                    val req = HttpRequest.newBuilder(URI("https://$HOST:$port$path")).GET().header("Host", HOST).build()
                    val resp = client.send(req, HttpResponse.BodyHandlers.ofString())
                    check(resp.statusCode() == 503 && resp.body().contains("EU_TRUST_LIST_NOT_CONFIGURED")) {
                        "expected 503 EU_TRUST_LIST_NOT_CONFIGURED for $path, got ${resp.statusCode()} ${resp.body()}"
                    }
                }
                check(trapHits.get() == 0) {
                    "synthetic read API performed ${trapHits.get()} request-time external EU LOTL fetches!"
                }
            } finally {
                client.close()
            }
        } finally {
            app.close()
        }
    } finally {
        trapServer.stop(0)
        Files.walk(scratch).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.deleteIfExists(it) } }
    }
}

/**
 * Finding 14 (svc-trust side): TrustProjectionService and ChainRecovery enforce exact successor
 * validity endpoints: valid_from == run_start and valid_until == teardown + 31 days.
 */
private fun testRound24SuccessorExactVerificationHorizon() {
    val env = TestEnvironment.create()
    val exactEnd = TEARDOWN.plus(Duration.ofDays(31))

    fun decisionWithNextWindow(validFrom: Instant, validUntil: Instant): ObjectNode =
        env.initialDecision.deepCopy().also { dec ->
            (dec["key_history"] as ArrayNode).filterIsInstance<ObjectNode>()
                .single { it.text("key_version_id") == env.successorTrustSigner.keyVersionId }
                .put("valid_from", validFrom.toString())
                .put("valid_until", validUntil.toString())
        }

    // 1. TrustProjectionService rejects valid_from != run_start and valid_until != teardown + 31d.
    for ((from, until) in listOf(
        RUN_START.minusSeconds(1) to exactEnd,
        RUN_START.plusSeconds(1) to exactEnd,
        RUN_START to exactEnd.minusSeconds(1),
        RUN_START to exactEnd.plusSeconds(1),
    )) {
        val freshAnchors = TrustedTimeAnchorService(
            env.profile, env.context, env.timeSigner, env.timePersistence, env.clock,
            env.bootstrap.genesisDigests.getValue(env.profile.trustedTime.artifactId),
        )
        check(runCatching {
            TrustProjectionService(
                env.profile, env.bootstrap, env.currentTrustSigner, env.successorTrustSigner,
                decisionWithNextWindow(from, until), InMemoryChainPersistence(), env.clock, env.finalStatus, freshAnchors,
            )
        }.exceptionOrNull().isR24Refusal(RefusalCode.RECOVERY_CHAIN_INVALID)) {
            "TrustProjectionService must reject successor window [$from, $until]"
        }
    }

    // 2. ChainRecovery rejects successor with valid_from < run_start or valid_until > teardown + 31d!
    for ((from, until) in listOf(
        RUN_START.minusSeconds(1) to exactEnd,
        RUN_START to exactEnd.plusSeconds(1),
    )) {
        val badDecision = decisionWithNextWindow(from, until)
        val badPayload = JSON.createObjectNode()
            .put("profile_id", env.profile.profileId)
            .put("run_id", RUN_ID)
            .put("sequence", 0)
            .put("issued_at", RUN_START.toString())
            .put("expires_at", RUN_START.plus(Duration.ofHours(24)).toString())
            .put("previous_digest", env.profile.emptyChainValue)
            .put("payload_digest", sha256Hex(Jcs.encode(badDecision)))
            .set("payload", badDecision)
        val badCompact = signCompact(env.profile, env.currentTrustSigner, env.profile.projection.typ, badPayload).bytes()
        val badDigest = sha256Hex(badCompact)
        val page = JSON.createObjectNode()
            .put("schema_version", 1)
            .put("artifact_id", env.profile.projection.artifactId)
            .put("profile_id", env.profile.profileId)
            .put("run_id", RUN_ID)
            .put("first_sequence", 0)
            .put("last_sequence", 0)
            .put("target_head_sequence", 0)
            .put("target_head_digest", badDigest)
            .put("has_more", false)
            .set("objects", JSON.createArrayNode().add(badCompact.toString(Charsets.US_ASCII)))
        val recovery = ChainRecovery(
            env.profile, env.profile.projection, env.context,
            listOf(env.currentTrustSigner, env.successorTrustSigner), badDigest, env.clock,
        )
        check(runCatching { recovery.accept(listOf(Jcs.encode(page)), 0, badDigest) }
            .exceptionOrNull().isR24Refusal(RefusalCode.RECOVERY_CHAIN_INVALID)) {
            "ChainRecovery must reject successor window [$from, $until]"
        }
    }
}
