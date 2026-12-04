package bg.openwallet.trustpublication

import bg.openwallet.infra.keys.FrozenFinalListLayout
import bg.openwallet.infra.keys.KeyCatalogue
import bg.openwallet.infra.keys.KeySelection
import bg.openwallet.infra.keys.RemoteKeyBrokerClient
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.springframework.boot.WebApplicationType
import org.springframework.boot.builder.SpringApplicationBuilder
import org.springframework.boot.web.server.reactive.context.ReactiveWebServerApplicationContext
import tools.jackson.databind.node.ObjectNode
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.math.BigInteger
import java.net.InetSocketAddress
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.security.KeyPair
import java.security.KeyStore
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.X509Certificate
import java.time.Duration
import java.time.Instant
import java.util.Date
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory

internal fun runTrustRound25Tests() {
    testRound25FileFinalSource250ListCachingAndTiming()
    testRound25ReloadingWorkloadSvidRotation()
    testRound25TwoBrokerRestartProjectionRecovery()
    testRound25SpringEntryPointBootsCanonicalE2eAnd50KeyFull()
    println("PROOF trust-round25 file_final_250lists=cached<200ms svid_rotation=live-reloading two_broker_restart=auto-reseed spring_profiles=e2e43+full50")
}

private fun r25PackLayout2Bit(layout: FrozenFinalListLayout): ObjectNode {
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

/**
 * Zone 1 #1: FileFinalStatusPublicationSource parses and caches the immutable manifest once per
 * file identity/digest so 250-list discovery and per-list layout/object lookups complete well
 * inside the single teardown second (and invalidates cleanly when the manifest changes on disk).
 */
private fun testRound25FileFinalSource250ListCachingAndTiming() {
    val dir = Files.createTempDirectory("bgow-r25-file-final-250-")
    try {
        val profile = CanonicalTrustProfile.load()
        val layout = FrozenFinalListLayout(
            assignedIndices = (4_096 until 5_000).toSet(),
            decoyValidIndices = emptySet(),
            decoyInvalidIndices = (2_048 until 4_096).toSet(),
            decoySuspendedIndices = (0 until 2_048).toSet(),
        )
        val packedNode = r25PackLayout2Bit(layout)

        val snapBytes = "final-pid-snapshot-bytes".toByteArray(Charsets.US_ASCII)
        val snapDigest = sha256Hex(snapBytes)
        Files.write(dir.resolve("snap.jws"), snapBytes)

        val manifest = JSON.createObjectNode()
            .put("schema_version", 1)
            .put("profile_id", profile.profileId)
            .put("run_id", RUN_ID)
        manifest.putObject("prior_pid_snapshot").put("sequence", 0).put("digest", "a".repeat(64))
        manifest.putObject("final_pid_snapshot").put("compact_jws_sha256", snapDigest).put("path", "snap.jws")
        val lists = manifest.putArray("status_lists")
        val expectedUris = mutableListOf<String>()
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
            val uri = "https://status.bg-open-wallet.test/$lane/v1/$RUN_ID/list-${i + 1}"
            val fileName = "list-$i.jwt"
            val listBytes = "status-list-object-$i".toByteArray(Charsets.US_ASCII)
            Files.write(dir.resolve(fileName), listBytes)
            expectedUris += uri
            lists.addObject()
                .put("status_type", type)
                .put("list_uri", uri)
                .put("compact_jwt_sha256", sha256Hex(listBytes))
                .put("path", fileName)
                .set("layout", packedNode.deepCopy())
        }
        val manifestPath = dir.resolve("final-publication.json")
        Files.write(manifestPath, Jcs.encode(manifest))

        val source = FileFinalStatusPublicationSource(dir, RUN_ID, profile)
        // Warm up JIT / verify cold discovery + full 250-list lookup cycle is sub-second!
        val startNanos = System.nanoTime()
        val discovered = requireNotNull(source.discoverPreparedFinal()) { "250-list manifest must be discovered" }
        check(discovered.statusDigests.size == 250)
        check(source.expectedLists().size == 250)
        for (row in discovered.statusDigests) {
            check(source.expectedListLayout(row.listUri) == layout)
            check(source.fetchList(row.listUri, row.compactJwtSha256) != null)
        }
        check(source.priorPidSnapshotHead() == PriorPidSnapshotHead(0, "a".repeat(64)))
        val elapsedMillis = (System.nanoTime() - startNanos) / 1_000_000L
        check(elapsedMillis < 800L) {
            "250-list FileFinalStatusPublicationSource full discovery+lookup must fit well inside 1s teardown second, took ${elapsedMillis}ms"
        }

        // Second pass hits cache directly and completes in well under 200ms!
        val warmStart = System.nanoTime()
        check(source.discoverPreparedFinal()?.statusDigests?.size == 250)
        for (uri in expectedUris) {
            check(source.expectedListLayout(uri) == layout)
        }
        val warmMillis = (System.nanoTime() - warmStart) / 1_000_000L
        check(warmMillis < 200L) {
            "cached 250-list FileFinalStatusPublicationSource discovery+layout must take <200ms, took ${warmMillis}ms"
        }

        // Replacing manifest on disk (atomic rename) invalidates the cache immediately!
        val updatedManifest = manifest.deepCopy()
        updatedManifest.putObject("prior_pid_snapshot").put("sequence", 1).put("digest", "c".repeat(64))
        val tmp = dir.resolve("final-publication.json.new")
        Files.write(tmp, Jcs.encode(updatedManifest))
        Files.move(tmp, manifestPath, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
        check(source.priorPidSnapshotHead() == PriorPidSnapshotHead(1, "c".repeat(64))) {
            "replaced manifest must invalidate cached priorPidSnapshotHead"
        }
    } finally {
        Files.walk(dir).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.deleteIfExists(it) } }
    }
}

private data class R25SpiffeCa(
    val caKey: KeyPair,
    val rootCert: X509Certificate,
) {
    fun issueLeaf(cn: String, spiffeId: String, serial: Long): Pair<KeyPair, X509Certificate> {
        val now = Instant.now()
        val pair = p256()
        val cert = JcaX509CertificateConverter().getCertificate(
            JcaX509v3CertificateBuilder(
                X500Name("CN=spiffe-r25-root"), BigInteger.valueOf(serial),
                Date.from(now.minus(Duration.ofHours(1))), Date.from(now.plus(Duration.ofDays(1))),
                X500Name("CN=$cn"), pair.public,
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

    companion object {
        fun create(): R25SpiffeCa {
            val now = Instant.now()
            val caKey = p256()
            val caName = X500Name("CN=spiffe-r25-root")
            val rootCert = JcaX509CertificateConverter().getCertificate(
                JcaX509v3CertificateBuilder(
                    caName, BigInteger.ONE,
                    Date.from(now.minus(Duration.ofDays(1))), Date.from(now.plus(Duration.ofDays(7))),
                    caName, caKey.public,
                ).addExtension(Extension.basicConstraints, true, BasicConstraints(0))
                    .addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign))
                    .build(JcaContentSignerBuilder("SHA256withECDSA").build(caKey.private)),
            )
            return R25SpiffeCa(caKey, rootCert)
        }
    }
}

private fun r25WritePkcs12Atomic(path: Path, key: PrivateKey, chain: List<X509Certificate>, password: String) {
    val tmp = path.resolveSibling("${path.fileName}.tmp.${System.nanoTime()}")
    val ks = KeyStore.getInstance("PKCS12").apply {
        load(null, null)
        setKeyEntry("workload", key, password.toCharArray(), chain.toTypedArray())
    }
    Files.newOutputStream(tmp).use { ks.store(it, password.toCharArray()) }
    Files.move(tmp, path, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
}

private fun r25MtlsServerSsl(key: PrivateKey, chain: List<X509Certificate>, trustRoot: X509Certificate): SSLContext {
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

private fun r25DerSign(pair: KeyPair, payload: ByteArray): ByteArray = Signature.getInstance("SHA256withECDSA").run {
    initSign(pair.private)
    update(payload)
    sign()
}

private class R25WireBrokerServer(
    ssl: SSLContext,
    private val checkClientCert: (X509Certificate) -> String? = { null },
    private val onSign: (keyId: String, purpose: String, domain: String, payload: ByteArray) -> Result<Triple<String, ByteArray, ByteArray>>,
    private val onFinalSign: (keyId: String, version: String, purpose: String, domain: String, payload: ByteArray) -> Result<Triple<String, ByteArray, ByteArray>> =
        { _, _, _, _, _ -> Result.failure(IllegalStateException("WRONG_OPERATION")) },
    private val onAcceptTime: (anchors: List<String>) -> Result<Boolean> = { Result.success(true) },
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
                val peerCert = sock.session.peerCertificates.first() as X509Certificate
                val input = DataInputStream(sock.inputStream)
                val output = DataOutputStream(sock.outputStream)
                if (input.readInt() != 0x42474b31) return
                val op = input.readUnsignedByte()
                fun readBytes(): ByteArray = ByteArray(input.readInt()).also(input::readFully)
                val response = ByteArrayOutputStream()
                val res = DataOutputStream(response)
                var refusal: String? = checkClientCert(peerCert)
                when (op) {
                    1 -> {
                        val keyId = input.readUTF(); val purpose = input.readUTF(); val domain = input.readUTF()
                        val payload = readBytes()
                        if (refusal == null) {
                            onSign(keyId, purpose, domain, payload).fold(
                                onSuccess = { (kid, sig, spki) ->
                                    res.writeUTF(kid); res.writeInt(sig.size); res.write(sig); res.writeInt(spki.size); res.write(spki)
                                },
                                onFailure = { refusal = it.message ?: "AUTHENTICATION_FAILED" },
                            )
                        }
                    }
                    22 -> {
                        val keyId = input.readUTF(); val version = input.readUTF(); val purpose = input.readUTF(); val domain = input.readUTF()
                        val payload = readBytes()
                        if (refusal == null) {
                            onFinalSign(keyId, version, purpose, domain, payload).fold(
                                onSuccess = { (kid, sig, spki) ->
                                    res.writeUTF(kid); res.writeInt(sig.size); res.write(sig); res.writeInt(spki.size); res.write(spki)
                                },
                                onFailure = { refusal = it.message ?: "AUTHENTICATION_FAILED" },
                            )
                        }
                    }
                    25 -> {
                        val anchor = readBytes().toString(Charsets.US_ASCII)
                        if (refusal == null) {
                            onAcceptTime(listOf(anchor)).fold(
                                onSuccess = { res.writeBoolean(it) },
                                onFailure = { refusal = it.message ?: "WRONG_OPERATION" },
                            )
                        }
                    }
                    27 -> {
                        val count = input.readInt()
                        val links = List(count) { readBytes().toString(Charsets.US_ASCII) }
                        if (refusal == null) {
                            onAcceptTime(links).fold(
                                onSuccess = { res.writeBoolean(it) },
                                onFailure = { refusal = it.message ?: "WRONG_OPERATION" },
                            )
                        }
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
            // shutdown
        }
    }

    override fun close() {
        running.set(false)
        runCatching { serverSocket.close() }
        pool.close()
    }
}

/**
 * Zone 1 #2: ReloadingWorkloadMtls seamlessly picks up rotated PKCS#12 SVIDs on disk without
 * restarting RemoteKeyBrokerClient or OpsKeysProjectionSigner, even after the initial SVID expires.
 */
private fun testRound25ReloadingWorkloadSvidRotation() {
    val scratch = Files.createTempDirectory("bgow-r25-svid-rotation-")
    try {
        val ca = R25SpiffeCa.create()
        val (brokerKey, brokerCert) = ca.issueLeaf("ops-keys", "spiffe://bg-open-wallet.test/ops-keys", 2L)
        val (svid1Key, svid1Cert) = ca.issueLeaf("svc-trust", "spiffe://bg-open-wallet.test/svc-trust", 10L)
        val (svid2Key, svid2Cert) = ca.issueLeaf("svc-trust", "spiffe://bg-open-wallet.test/svc-trust", 11L)

        val keystorePath = scratch.resolve("workload.p12")
        val passwordPath = scratch.resolve("workload.pass").also { Files.writeString(it, "rotatable-pass") }
        val trustRootPath = scratch.resolve("spiffe-root.der").also { Files.write(it, ca.rootCert.encoded) }
        r25WritePkcs12Atomic(keystorePath, svid1Key.private, listOf(svid1Cert, ca.rootCert), "rotatable-pass")

        val signingPair = p256()
        val signingKid = "trust-projection-signer.${B64.encodeToString(sha256(signingPair.public.encoded))}"
        val svid1Expired = AtomicBoolean(false)
        val seenSerials = mutableListOf<BigInteger>()

        val brokerServer = R25WireBrokerServer(
            ssl = r25MtlsServerSsl(brokerKey.private, listOf(brokerCert, ca.rootCert), ca.rootCert),
            checkClientCert = { cert ->
                synchronized(seenSerials) { seenSerials += cert.serialNumber }
                if (svid1Expired.get() && cert.serialNumber == svid1Cert.serialNumber) "EXPIRED_CREDENTIAL" else null
            },
            onSign = { _, _, _, payload ->
                Result.success(Triple(signingKid, r25DerSign(signingPair, payload), signingPair.public.encoded))
            },
        )
        brokerServer.start()
        try {
            val reloading = ReloadingWorkloadMtls(keystorePath, passwordPath, trustRootPath)
            val client = RemoteKeyBrokerClient(
                reloading.sslContext,
                InetSocketAddress("127.0.0.1", brokerServer.port),
                "spiffe://bg-open-wallet.test/ops-keys",
            )
            val signer = OpsKeysProjectionSigner(
                broker = client,
                svidProvider = reloading::currentSvid,
                logicalKeyId = "trust-projection-signer",
                purpose = "TRUST_PROJECTION_SIGNING",
                domain = "trust",
                keyVersionId = signingKid,
                publicKeySpki = signingPair.public.encoded,
            )

            // 1. Initial call presents SVID #1 (serial 10) and succeeds.
            check(signer.signP1363("before-rotation".toByteArray()).size == 64)
            check(seenSerials.last() == BigInteger.TEN)

            // 2. Simulate startup SVID #1 expiry: broker refuses with EXPIRED_CREDENTIAL.
            svid1Expired.set(true)
            val expiredFailure = runCatching { signer.signP1363("expired-attempt".toByteArray()) }.exceptionOrNull()
            check(expiredFailure is bg.openwallet.infra.keys.KeyBrokerRefusalException &&
                expiredFailure.reason == bg.openwallet.infra.keys.KeyBrokerRefusalReason.EXPIRED_CREDENTIAL) {
                "expected EXPIRED_CREDENTIAL before rotation, got $expiredFailure"
            }

            // 3. SPIRE rotates PKCS#12 keystore on disk to SVID #2 (serial 11): SAME client immediately succeeds!
            r25WritePkcs12Atomic(keystorePath, svid2Key.private, listOf(svid2Cert, ca.rootCert), "rotatable-pass")
            check(signer.signP1363("after-rotation".toByteArray()).size == 64)
            check(seenSerials.last() == BigInteger.valueOf(11L)) {
                "expected rotated SVID serial 11 on wire, saw ${seenSerials.last()}"
            }
        } finally {
            brokerServer.close()
        }
    } finally {
        Files.walk(scratch).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.deleteIfExists(it) } }
    }
}

/**
 * Zone 1 #3: Two-broker active mode (`timeBroker` + `trustBroker`):
 * - Every committed trusted-time anchor is fanned out to BOTH brokers.
 * - Restarting the `trust` (projection) broker (dropping its in-memory anchor while preserving its
 *   durable disk sequence and rejecting same-sequence reseed just like TemporalRunState!) causes
 *   TrustProjectionService to automatically re-seed `trustBroker` (minting a strictly newer anchor
 *   when needed) and continue projection heartbeats without interruption!
 */
private fun testRound25TwoBrokerRestartProjectionRecovery() {
    val scratch = Files.createTempDirectory("bgow-r25-two-broker-restart-")
    try {
        val ca = R25SpiffeCa.create()
        val (brokerKey, brokerCert) = ca.issueLeaf("ops-keys", "spiffe://bg-open-wallet.test/ops-keys", 2L)
        val (trustKey, trustCert) = ca.issueLeaf("svc-trust", "spiffe://bg-open-wallet.test/svc-trust", 3L)

        val keystorePath = scratch.resolve("svc-trust.p12")
        val passwordPath = scratch.resolve("svc-trust.pass").also { Files.writeString(it, "two-broker-pass") }
        val trustRootPath = scratch.resolve("spiffe-root.der").also { Files.write(it, ca.rootCert.encoded) }
        r25WritePkcs12Atomic(keystorePath, trustKey.private, listOf(trustCert, ca.rootCert), "two-broker-pass")

        val clock = MutableClock(RUN_START)
        val env = TestEnvironment.create(clock = clock)
        val bootstrapPayload = JSON.readTree(env.bootstrap.payload.bytes()) as ObjectNode
        val bootstrapCompact = signCompact(env.profile, env.bootstrapSigner, env.profile.bootstrapTyp, bootstrapPayload)
            .bytes().toString(Charsets.US_ASCII)
        val timeNs = ProjectionNamespace(env.profile.trustedTime.artifactId, env.profile.profileId, RUN_ID)
        val genesisAnchorBytes = requireNotNull(env.timePersistence.load(timeNs)).objects.single().bytes()

        // Track BOTH brokers' independent time state (modeling real TemporalRunState semantics!).
        val timeBrokerAcceptedSeq = AtomicInteger(0)
        val trustBrokerDiskSeq = AtomicInteger(0)
        val trustBrokerMemorySeeded = AtomicBoolean(true)
        val trustBrokerAcceptCount = AtomicInteger(0)

        fun anchorSequence(compact: String): Int {
            val payload = JSON.readTree(decodeB64(compact.split('.')[1])) as ObjectNode
            return payload["sequence"].asInt()
        }

        val brokerSsl = r25MtlsServerSsl(brokerKey.private, listOf(brokerCert, ca.rootCert), ca.rootCert)
        val timeBrokerServer = R25WireBrokerServer(
            ssl = brokerSsl,
            onSign = { _, _, _, payload ->
                Result.success(Triple(
                    env.timeSigner.keyVersionId,
                    r25DerSign(env.timeSigner.pair, payload),
                    env.timeSigner.publicKeySpki(),
                ))
            },
            onAcceptTime = { anchors ->
                val seq = anchorSequence(anchors.last())
                timeBrokerAcceptedSeq.set(seq)
                Result.success(true)
            },
        )
        val trustBrokerServer = R25WireBrokerServer(
            ssl = brokerSsl,
            onSign = { _, _, _, payload ->
                if (!trustBrokerMemorySeeded.get()) {
                    Result.failure(IllegalStateException("UNAUTHENTICATED_TIME"))
                } else {
                    Result.success(Triple(
                        env.currentTrustSigner.keyVersionId,
                        r25DerSign(env.currentTrustSigner.pair, payload),
                        env.currentTrustSigner.publicKeySpki(),
                    ))
                }
            },
            onAcceptTime = { anchors ->
                // Model strict TemporalRunState(domain = "trust"): requires strictly contiguous
                // successor sequence > persisted disk sequence (rejects same-sequence reseed!).
                var expected = trustBrokerDiskSeq.get() + 1
                var valid = true
                for (link in anchors) {
                    val seq = anchorSequence(link)
                    if (seq != expected) {
                        valid = false
                        break
                    }
                    expected++
                }
                if (valid) {
                    trustBrokerDiskSeq.set(expected - 1)
                    trustBrokerMemorySeeded.set(true)
                    trustBrokerAcceptCount.incrementAndGet()
                    Result.success(true)
                } else {
                    Result.failure(IllegalStateException("UNVERIFIED_RUN_HORIZON"))
                }
            },
        )
        timeBrokerServer.start()
        trustBrokerServer.start()
        try {
            val bootstrapPath = scratch.resolve("bootstrap.jws").also { Files.writeString(it, bootstrapCompact) }
            val spkiPath = scratch.resolve("bootstrap.spki").also { Files.write(it, env.bootstrapSigner.publicKeySpki()) }
            val decisionPath = scratch.resolve("initial-decision.json").also { Files.write(it, Jcs.encode(env.initialDecision)) }
            val timeGenesisPath = scratch.resolve("time-genesis.jws").also { Files.write(it, genesisAnchorBytes) }

            val activeEnv = mapOf(
                "BGOW_TRUST_MODE" to "active",
                "BGOW_TRUST_RUN_ID" to RUN_ID,
                "BGOW_TRUST_BOOTSTRAP_PATH" to bootstrapPath.toString(),
                "BGOW_TRUST_BOOTSTRAP_SIGNER_SPKI_PATH" to spkiPath.toString(),
                "BGOW_TRUST_BOOTSTRAP_SIGNER_SPKI_SHA256" to sha256Hex(env.bootstrapSigner.publicKeySpki()),
                "BGOW_TRUST_INITIAL_DECISION_PATH" to decisionPath.toString(),
                "BGOW_TRUST_PROJECTION_CHAIN_PATH" to scratch.resolve("projection.chain").toString(),
                "BGOW_TRUST_TIME_CHAIN_PATH" to scratch.resolve("time.chain").toString(),
                "BGOW_TRUST_TIME_GENESIS_PATH" to timeGenesisPath.toString(),
                "BGOW_TRUST_WORKLOAD_TLS_KEYSTORE" to keystorePath.toString(),
                "BGOW_TRUST_WORKLOAD_TLS_PASSWORD_FILE" to passwordPath.toString(),
                "BGOW_TRUST_WORKLOAD_TRUST_ROOT_DER" to trustRootPath.toString(),
                "BGOW_TRUST_BROKER_TRUST_ADDRESS" to "127.0.0.1:${trustBrokerServer.port}",
                "BGOW_TRUST_BROKER_TIME_ADDRESS" to "127.0.0.1:${timeBrokerServer.port}",
            )

            val inputs = ProductionTrustRuntime.load(env.profile, activeEnv, readOnly = false, clock = clock)
            val anchors = TrustedTimeAnchorService(
                env.profile, inputs.bootstrap.context, inputs.trustedTimeSigner, inputs.timePersistence, inputs.clock,
                inputs.bootstrap.genesisDigests.getValue(env.profile.trustedTime.artifactId),
            )
            val projections = TrustProjectionService(
                env.profile, inputs.bootstrap, inputs.currentTrustSigner, inputs.successorTrustSigner,
                inputs.initialTrustDecision, inputs.projectionPersistence, inputs.clock,
                inputs.finalStatus, anchors,
            )

            // 1. Advance +15m: time heartbeat signs anchor 1 and delivers it to BOTH timeBroker and trustBroker!
            clock.now = clock.now.plus(Duration.ofMinutes(15))
            check(anchors.heartbeatIfDue())
            check(timeBrokerAcceptedSeq.get() == 1)
            check(trustBrokerDiskSeq.get() == 1) {
                "committed time anchor 1 must be delivered to trustBroker as well, got seq ${trustBrokerDiskSeq.get()}"
            }

            // 2. Restart trustBroker (drops in-memory seed while keeping disk seq = 1!).
            //    Now projection heartbeat runs at +15m: trustBroker returns UNAUTHENTICATED_TIME,
            //    rejects same-sequence anchor 1, so anchors mints strictly newer anchor 2, delivers it
            //    to both brokers, and projection heartbeat retries and SUCCEEDS!
            trustBrokerMemorySeeded.set(false)
            clock.now = clock.now.plusSeconds(30)
            check(projections.heartbeatIfDue()) {
                "projection heartbeat must recover seamlessly after trustBroker restart"
            }
            check(projections.current().sequence == 1L)
            check(trustBrokerMemorySeeded.get())
            check(trustBrokerDiskSeq.get() == 2) {
                "trustBroker must be re-seeded with strictly newer anchor seq 2, got ${trustBrokerDiskSeq.get()}"
            }
            check(timeBrokerAcceptedSeq.get() == 2)

            // 3. Also verify catch-up after trustBroker restarts while behind by 1 anchor:
            //    Advance +15m -> time heartbeat commits anchor 3 while trustBroker is down (returns error),
            //    then trustBroker comes back with disk seq = 2 and memory unseeded -> projection heartbeat
            //    delivers anchor 3 (strictly newer than 2) without needing to mint anchor 4!
            clock.now = clock.now.plus(Duration.ofMinutes(15))
            trustBrokerMemorySeeded.set(false)
            check(anchors.heartbeatIfDue())
            check(anchors.current().sequence == 3L)
            check(trustBrokerDiskSeq.get() == 3) // delivered immediately during heartbeatIfDue!
            check(projections.heartbeatIfDue())
            check(projections.current().sequence == 2L)
        } finally {
            timeBrokerServer.close()
            trustBrokerServer.close()
        }
    } finally {
        Files.walk(scratch).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.deleteIfExists(it) } }
    }
}

/**
 * Zone 1 #4: Standard Spring entry point (`TrustPublicationApplication` / `Main.kt`) selects
 * `BGOW_TRUST_PROFILE_ID` (`onboarding-synthetic-v1` vs `synthetic-full-v1`) cleanly and boots +
 * verifies BOTH canonical 43-key E2E AND canonical 50-key FULL bootstraps (refusing mismatches).
 */
private fun testRound25SpringEntryPointBootsCanonicalE2eAnd50KeyFull() {
    val scratch = Files.createTempDirectory("bgow-r25-spring-profiles-")
    try {
        val e2eProfile = CanonicalTrustProfile.load(KeySelection.SYNTHETIC_E2E_V1.profileId)
        val fullProfile = CanonicalTrustProfile.load(KeySelection.SYNTHETIC_FULL_V1.profileId)
        check(e2eProfile.requiredKeyHistoryIds.size == 43) {
            "expected 43 E2E required keys, got ${e2eProfile.requiredKeyHistoryIds.size}"
        }
        check(fullProfile.requiredKeyHistoryIds.size == 50) {
            "expected 50 FULL required keys, got ${fullProfile.requiredKeyHistoryIds.size}"
        }
        check(fullProfile.requiredKeyHistoryIds == e2eProfile.requiredKeyHistoryIds + KeyCatalogue.REQUIRED_FULL_KEY_ADDITIONS)

        // Unknown or conflicting profile env fails closed.
        check(runCatching { CanonicalTrustProfile.loadForEnvironment(mapOf("BGOW_TRUST_PROFILE_ID" to "unknown-v1")) }.isFailure)
        check(runCatching {
            CanonicalTrustProfile.loadForEnvironment(mapOf(
                "BGOW_TRUST_PROFILE_ID" to "synthetic-full-v1",
                "BGOW_PROFILE_ID" to "onboarding-synthetic-v1",
            ))
        }.isFailure)

        // Prepare both a canonical 43-key E2E archive and a canonical 50-key FULL archive,
        // then boot the REAL Spring TrustPublicationApplication with NO injected test beans!
        fun writeFinalizedArchive(subDir: Path, profile: CanonicalTrustProfile): Map<String, String> {
            Files.createDirectories(subDir)
            val clock = MutableClock(RUN_START)
            val env = TestEnvironment.create(profile = profile, clock = clock)
            val bootstrapPayload = JSON.readTree(env.bootstrap.payload.bytes()) as ObjectNode
            val bootstrapCompact = signCompact(profile, env.bootstrapSigner, profile.bootstrapTyp, bootstrapPayload)
                .bytes().toString(Charsets.US_ASCII)
            val bootstrapPath = subDir.resolve("bootstrap.jws").also { Files.writeString(it, bootstrapCompact) }
            val spkiPath = subDir.resolve("bootstrap.spki").also { Files.write(it, env.bootstrapSigner.publicKeySpki()) }

            val projPath = subDir.resolve("projection.chain")
            val timePath = subDir.resolve("time.chain")
            val projStore = FileChainPersistence(projPath)
            val timeStore = FileChainPersistence(timePath)
            val timeNs = ProjectionNamespace(profile.trustedTime.artifactId, profile.profileId, RUN_ID)
            val genesisTime = requireNotNull(env.timePersistence.load(timeNs)).objects.single()
            check(timeStore.compareAndSwap(timeNs, null, null, PersistedChain(listOf(genesisTime))))

            val anchors = TrustedTimeAnchorService(
                profile, env.context, env.timeSigner, timeStore, clock,
                env.bootstrap.genesisDigests.getValue(profile.trustedTime.artifactId),
            )
            val projections = TrustProjectionService(
                profile, env.bootstrap, env.currentTrustSigner, env.successorTrustSigner,
                env.initialDecision, projStore, clock, env.finalStatus, anchors,
            )
            clock.now = RUN_START.plus(Duration.ofHours(24))
            projections.rotateIfDue()
            clock.now = TEARDOWN
            val finalTime = anchors.prepareFinalAtTeardown()
            projections.finalizeAtTeardown(
                env.finalStatus.rows,
                env.finalStatus.snapshotDigest,
                sha256Hex(finalTime.compact.bytes()),
            )
            return mapOf(
                "BGOW_TRUST_PROFILE_ID" to profile.profileId,
                "BGOW_TRUST_MODE" to "archive",
                "BGOW_TRUST_RUN_ID" to RUN_ID,
                "BGOW_TRUST_BOOTSTRAP_PATH" to bootstrapPath.toString(),
                "BGOW_TRUST_BOOTSTRAP_SIGNER_SPKI_PATH" to spkiPath.toString(),
                "BGOW_TRUST_BOOTSTRAP_SIGNER_SPKI_SHA256" to sha256Hex(env.bootstrapSigner.publicKeySpki()),
                "BGOW_TRUST_PROJECTION_CHAIN_PATH" to projPath.toString(),
                "BGOW_TRUST_TIME_CHAIN_PATH" to timePath.toString(),
            )
        }

        val e2eArchiveEnv = writeFinalizedArchive(scratch.resolve("e2e"), e2eProfile)
        val fullArchiveEnv = writeFinalizedArchive(scratch.resolve("full"), fullProfile)

        // Cross-profile mismatch MUST fail closed (zero runtime fallback!).
        val postTeardownClock = MutableClock(TEARDOWN.plusSeconds(60))
        check(runCatching {
            ProductionTrustRuntime.load(e2eProfile, fullArchiveEnv, readOnly = true, clock = postTeardownClock)
        }.isFailure) { "E2E profile must reject 50-key FULL bootstrap" }
        check(runCatching {
            ProductionTrustRuntime.load(fullProfile, e2eArchiveEnv, readOnly = true, clock = postTeardownClock)
        }.isFailure) { "FULL profile must reject 43-key E2E bootstrap" }

        // Boot the real Spring TrustPublicationApplication for BOTH E2E (43-key) and FULL (50-key)!
        // Note: TestEnvironment uses RUN_START=2026-06-01, TEARDOWN=2026-06-03, which is in the past
        // relative to systemUTC() (2026-12-04), so archive clock.instant() >= teardown holds naturally!
        for ((expectedProfile, archiveEnv) in listOf(e2eProfile to e2eArchiveEnv, fullProfile to fullArchiveEnv)) {
            val props = archiveEnv.entries.map { (k, v) -> "--$k=$v" } + listOf(
                "--server.port=0",
                "--server.address=127.0.0.1",
                "--server.ssl.enabled=true",
                "--server.ssl.enabled-protocols=TLSv1.3",
                "--server.ssl.certificate=${TestTls.certificatePath}",
                "--server.ssl.certificate-private-key=${TestTls.privateKeyPath}",
                "--server.forward-headers-strategy=none",
                "--bgow.trust.read-only=true",
            )
            val ctx = SpringApplicationBuilder(TrustPublicationApplication::class.java)
                .web(WebApplicationType.REACTIVE)
                .run(*props.toTypedArray()) as ReactiveWebServerApplicationContext
            try {
                val loadedProfile = ctx.getBean(CanonicalTrustProfile::class.java)
                val inputs = ctx.getBean(TrustRuntimeInputs::class.java)
                check(loadedProfile.profileId == expectedProfile.profileId)
                check(loadedProfile.executionOverlay == expectedProfile.executionOverlay)
                check(inputs.bootstrap.context.profileId == expectedProfile.profileId)
            } finally {
                ctx.close()
            }
        }
    } finally {
        Files.walk(scratch).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.deleteIfExists(it) } }
    }
}
