package bg.openwallet.trustpublication

import bg.openwallet.infra.keys.Approval
import bg.openwallet.infra.keys.BootstrapInputs
import bg.openwallet.infra.keys.FinalJwsDigestTemplate
import bg.openwallet.infra.keys.FinalStatusListDigest
import bg.openwallet.infra.keys.FrozenFinalListLayout
import bg.openwallet.infra.keys.KeyStatus
import bg.openwallet.infra.keys.OpaqueAgreementPublic
import bg.openwallet.infra.keys.OpaqueKeyOperations
import bg.openwallet.infra.keys.OpaqueSignature
import bg.openwallet.infra.keys.OpaqueWrappedObject
import bg.openwallet.infra.keys.PreparedSignerPublic
import bg.openwallet.infra.keys.RunHorizon
import bg.openwallet.infra.keys.TemporalRunOperations
import bg.openwallet.infra.keys.WorkloadSvid
import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsParameters
import com.sun.net.httpserver.HttpsServer
import org.bouncycastle.asn1.ASN1EncodableVector
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import tools.jackson.databind.node.ArrayNode
import tools.jackson.databind.node.ObjectNode
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.math.BigInteger
import java.net.InetSocketAddress
import java.net.URI
import java.net.http.HttpClient
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyStore
import java.security.SecureRandom
import java.security.interfaces.ECPublicKey
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.Date
import java.util.zip.DeflaterOutputStream
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import javax.net.ssl.TrustManagerFactory

internal fun runTrustRound22Tests() {
    testRound22RuntimeTeardownFileAndHttpSources()
    testRound22DemoStackCanonicalNineDomainsElevenLeaves()
    testRound22PerIndexAndPriorPidSnapshotVerification()
    testRound22HeartbeatSynchronizesWithBrokerForRefresh()
    testRound22EarlyShutdownToleranceAndElevatedAnchorAge()
    testRound22CutoverExactSecondAndOnlineSignerPinningAndSuccessorEnd()
    testRound22KubernetesSecretSymlinkCompatibility()
    println("PROOF trust-round22 teardown=file+http+scheduler demo_domains=9_leaves_11 per_index=strict prior_pid=checked heartbeat_sync=broker_refresh seal_tolerance=seconds elevated_age=1h cutover_second=exact online_pinning=strict successor_end=teardown k8s_symlinks=contained")
}

private fun Throwable?.isRefusal(code: RefusalCode): Boolean = this is TrustRefusal && this.code == code

private fun testRound22DemoStackCanonicalNineDomainsElevenLeaves() {
    val env = TestEnvironment.create()
    val domains = env.initialDecision["trust_domains"] as ArrayNode
    check(domains.size() == 9)
    val leafCount = (0 until domains.size()).sumOf { idx ->
        (domains[idx]["leaf_records"] as ArrayNode).size()
    }
    check(leafCount == 11)
    // Deleting leaf_records (the old broken demo-stack behavior) must fail TrustProjectionService startup!
    val stripped = env.initialDecision.deepCopy()
    (stripped["trust_domains"] as ArrayNode).filterIsInstance<ObjectNode>().forEach { domain ->
        domain.remove("leaf_records")
    }
    check(runCatching {
        TrustProjectionService(
            env.profile, env.bootstrap, env.currentTrustSigner, env.successorTrustSigner,
            stripped, InMemoryChainPersistence(), env.clock, env.finalStatus, env.anchors,
        )
    }.exceptionOrNull().isRefusal(RefusalCode.RECOVERY_CHAIN_INVALID))
}

private fun r22PackStatus(bits: Int, assigned: Set<Int>): Pair<String, FrozenFinalListLayout> {
    val entries = IntArray(16_384)
    val decoyValid = (4_096 until 7_168).toSet()
    val decoyInvalid: Set<Int>
    val decoySuspended: Set<Int>
    if (bits == 1) {
        decoyInvalid = (0 until 4_096).toSet()
        decoySuspended = emptySet()
    } else {
        decoySuspended = (0 until 2_048).toSet()
        decoyInvalid = (2_048 until 4_096).toSet()
    }
    decoySuspended.forEach { entries[it] = 2 }
    decoyInvalid.forEach { entries[it] = 1 }
    assigned.forEach { entries[it] = 1 }
    return r22EncodeEntries(bits, entries) to FrozenFinalListLayout(assigned, decoyValid, decoyInvalid, decoySuspended)
}

private fun r22EncodeEntries(bits: Int, entries: IntArray): String {
    val entriesPerByte = 8 / bits
    val packed = ByteArray(16_384 * bits / 8)
    for (i in 0 until 16_384) {
        packed[i / entriesPerByte] = (packed[i / entriesPerByte].toInt() or (entries[i] shl ((i % entriesPerByte) * bits))).toByte()
    }
    val out = ByteArrayOutputStream()
    DeflaterOutputStream(out).use { it.write(packed) }
    return B64.encodeToString(out.toByteArray())
}

private fun r22LayoutJson(layout: FrozenFinalListLayout): ObjectNode = JSON.createObjectNode().also { node ->
    fun addArray(name: String, values: Set<Int>) {
        val arr = node.putArray(name)
        values.sorted().forEach(arr::add)
    }
    addArray("assigned_indices", layout.assignedIndices)
    addArray("decoy_valid_indices", layout.decoyValidIndices)
    addArray("decoy_invalid_indices", layout.decoyInvalidIndices)
    if (layout.decoySuspendedIndices.isNotEmpty()) addArray("decoy_suspended_indices", layout.decoySuspendedIndices)
}

private fun testRound22RuntimeTeardownFileAndHttpSources() {
    // 1. FileFinalStatusPublicationSource (with Kubernetes ..data symlink tree) + TrustSchedulers.teardownFinalization()
    val env = TestEnvironment.create()
    val scratch = Files.createTempDirectory("bgow-r22-final-file-")
    try {
        val dataDir = scratch.resolve("..2026_08_29_12_00_00.000000000").also { Files.createDirectories(it) }
        val manifest = JSON.createObjectNode()
            .put("schema_version", 1)
            .put("profile_id", env.profile.profileId)
            .put("run_id", RUN_ID)
        manifest.putObject("prior_pid_snapshot")
            .put("sequence", 0)
            .put("digest", env.bootstrap.genesisDigests.getValue("STATUS_PID_PAIR_SNAPSHOT"))
        val listsArray = manifest.putArray("status_lists")
        env.finalStatus.rows.forEachIndexed { idx, row ->
            val fileName = "list-$idx.jwt"
            Files.write(dataDir.resolve(fileName), requireNotNull(env.finalStatus.fetchList(row.listUri, row.compactJwtSha256)))
            Files.createSymbolicLink(scratch.resolve(fileName), Path.of("..data").resolve(fileName))
            val entry = listsArray.addObject()
                .put("status_type", row.statusType)
                .put("list_uri", row.listUri)
                .put("compact_jwt_sha256", row.compactJwtSha256)
                .put("path", fileName)
            entry.set("layout", r22LayoutJson(requireNotNull(env.finalStatus.expectedListLayout(row.listUri))))
        }
        val snapshotBytes = requireNotNull(env.finalStatus.fetchPidSnapshot(env.finalStatus.snapshotDigest))
        Files.write(dataDir.resolve("snapshot.jws"), snapshotBytes)
        Files.createSymbolicLink(scratch.resolve("snapshot.jws"), Path.of("..data/snapshot.jws"))
        manifest.putObject("final_pid_snapshot")
            .put("compact_jws_sha256", env.finalStatus.snapshotDigest)
            .put("path", "snapshot.jws")
        Files.write(dataDir.resolve("final-publication.json"), Jcs.encode(manifest))
        Files.createSymbolicLink(scratch.resolve("..data"), dataDir.fileName)
        Files.createSymbolicLink(scratch.resolve("final-publication.json"), Path.of("..data/final-publication.json"))

        val fileSource = RuntimeFinalStatusPublicationSource.fromEnvironmentOrNull(
            env.profile, env.context, mapOf("BGOW_TRUST_FINAL_STATUS_DIR" to scratch.toString()),
        )
        check(fileSource is FileFinalStatusPublicationSource)
        env.bindFinalStatusSource(fileSource)

        val schedulers = TrustSchedulers(env.projections, env.anchors)
        // Before teardown, teardownFinalization is a no-op.
        env.clock.now = RUN_START.plus(Duration.ofHours(24))
        check(env.projections.rotateIfDue() != null)
        schedulers.teardownFinalization()
        check(env.projections.current().issuedAt < TEARDOWN)

        // At exact teardown, TrustSchedulers prepares final time anchor AND executes final trust CAS!
        env.clock.now = TEARDOWN
        schedulers.teardownFinalization()
        val finalTrust = env.projections.current()
        val finalTime = env.anchors.current()
        check(finalTrust.issuedAt == TEARDOWN && finalTrust.expiresAt == TEARDOWN.plus(Duration.ofDays(31)))
        check(finalTime.issuedAt == TEARDOWN && finalTime.expiresAt == TEARDOWN.plus(Duration.ofDays(31)))
    } finally {
        Files.walk(scratch).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.deleteIfExists(it) } }
    }

    // 2. HttpFinalStatusPublicationSource over real TLS 1.3 HTTPS server + TrustSchedulers.teardownFinalization()
    val httpEnv = TestEnvironment.create()
    val serverKeyPair = p256()
    val now = Instant.now()
    val certHolder = JcaX509v3CertificateBuilder(
        X500Name("CN=localhost"), BigInteger(160, SecureRandom()).abs().add(BigInteger.ONE),
        Date.from(now.minus(Duration.ofDays(1))), Date.from(now.plus(Duration.ofDays(7))),
        X500Name("CN=localhost"), serverKeyPair.public,
    ).addExtension(Extension.subjectAlternativeName, false, GeneralNames(GeneralName(GeneralName.iPAddress, "127.0.0.1")))
        .build(JcaContentSignerBuilder("SHA256withECDSA").build(serverKeyPair.private))
    val serverCert = JcaX509CertificateConverter().getCertificate(certHolder)
    val ks = KeyStore.getInstance("PKCS12").apply {
        load(null, null)
        setKeyEntry("server", serverKeyPair.private, charArrayOf(), arrayOf(serverCert))
    }
    val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(ks, charArrayOf()) }
    val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
        val ts = KeyStore.getInstance(KeyStore.getDefaultType()).apply { load(null); setCertificateEntry("server", serverCert) }
        init(ts)
    }
    val ssl = SSLContext.getInstance("TLSv1.3").apply { init(kmf.keyManagers, tmf.trustManagers, SecureRandom()) }
    val server = HttpsServer.create(InetSocketAddress("127.0.0.1", 0), 0)
    server.httpsConfigurator = object : HttpsConfigurator(ssl) {
        override fun configure(params: HttpsParameters) {
            params.setSSLParameters(SSLParameters().apply { protocols = arrayOf("TLSv1.3") })
        }
    }
    val routes = linkedMapOf<String, ByteArray>()
    val manifest = JSON.createObjectNode()
        .put("schema_version", 1)
        .put("profile_id", httpEnv.profile.profileId)
        .put("run_id", RUN_ID)
    manifest.putObject("prior_pid_snapshot")
        .put("sequence", 0)
        .put("digest", httpEnv.bootstrap.genesisDigests.getValue("STATUS_PID_PAIR_SNAPSHOT"))
    val listsArray = manifest.putArray("status_lists")
    httpEnv.finalStatus.rows.forEach { row ->
        val objPath = "/final-publication/v1/$RUN_ID/objects/${row.compactJwtSha256}.jwt"
        routes[objPath] = requireNotNull(httpEnv.finalStatus.fetchList(row.listUri, row.compactJwtSha256))
        val entry = listsArray.addObject()
            .put("status_type", row.statusType)
            .put("list_uri", row.listUri)
            .put("compact_jwt_sha256", row.compactJwtSha256)
            .put("path", objPath)
        entry.set("layout", r22LayoutJson(requireNotNull(httpEnv.finalStatus.expectedListLayout(row.listUri))))
    }
    val snapPath = "/pid-pair-snapshot/v1/$RUN_ID/objects/${httpEnv.finalStatus.snapshotDigest}.jws"
    routes[snapPath] = requireNotNull(httpEnv.finalStatus.fetchPidSnapshot(httpEnv.finalStatus.snapshotDigest))
    manifest.putObject("final_pid_snapshot")
        .put("compact_jws_sha256", httpEnv.finalStatus.snapshotDigest)
        .put("path", snapPath)
    routes["/final-publication/v1/$RUN_ID/manifest.json"] = Jcs.encode(manifest)
    server.createContext("/") { exchange ->
        val body = routes[exchange.requestURI.rawPath]
        if (body == null) {
            exchange.sendResponseHeaders(404, -1)
        } else {
            exchange.sendResponseHeaders(200, body.size.toLong())
            exchange.responseBody.use { it.write(body) }
        }
        exchange.close()
    }
    server.start()
    try {
        val client = HttpClient.newBuilder()
            .followRedirects(HttpClient.Redirect.NEVER)
            .sslContext(ssl)
            .sslParameters(SSLParameters().apply { protocols = arrayOf("TLSv1.3") })
            .build()
        val baseUri = URI("https://127.0.0.1:${server.address.port}")
        val httpSource = HttpFinalStatusPublicationSource(baseUri, RUN_ID, httpEnv.profile, client)
        httpEnv.bindFinalStatusSource(httpSource)
        httpEnv.clock.now = RUN_START.plus(Duration.ofHours(24))
        check(httpEnv.projections.rotateIfDue() != null)
        httpEnv.clock.now = TEARDOWN
        TrustSchedulers(httpEnv.projections, httpEnv.anchors).teardownFinalization()
        check(httpEnv.projections.current().issuedAt == TEARDOWN)
        check(httpEnv.anchors.current().issuedAt == TEARDOWN)
    } finally {
        server.stop(0)
    }
}

private fun testRound22PerIndexAndPriorPidSnapshotVerification() {
    val env = TestEnvironment.create()
    env.clock.now = RUN_START.plus(Duration.ofHours(24))
    check(env.projections.rotateIfDue() != null)
    env.clock.now = TEARDOWN
    val finalTime = env.anchors.prepareFinalAtTeardown()
    val timeDigest = sha256Hex(finalTime.compact.bytes())

    // Finding 5: wrong prior PID snapshot sequence or wrong previous_digest rejects!
    val originalPrior = env.finalStatus.customPriorPidHead
    env.finalStatus.customPriorPidHead = PriorPidSnapshotHead(1L, requireNotNull(originalPrior).digest)
    check(runCatching {
        env.projections.finalizeAtTeardown(env.finalStatus.rows, env.finalStatus.snapshotDigest, timeDigest)
    }.exceptionOrNull().isRefusal(RefusalCode.RECOVERY_CHAIN_INVALID))
    env.finalStatus.customPriorPidHead = PriorPidSnapshotHead(0L, "f".repeat(64))
    check(runCatching {
        env.projections.finalizeAtTeardown(env.finalStatus.rows, env.finalStatus.snapshotDigest, timeDigest)
    }.exceptionOrNull().isRefusal(RefusalCode.RECOVERY_CHAIN_INVALID))
    env.finalStatus.customPriorPidHead = null
    check(runCatching {
        env.projections.finalizeAtTeardown(env.finalStatus.rows, env.finalStatus.snapshotDigest, timeDigest)
    }.exceptionOrNull().isRefusal(RefusalCode.RECOVERY_CHAIN_INVALID))
    env.finalStatus.customPriorPidHead = originalPrior

    // Finding 4: assigned index left VALID while unused index set INVALID (same aggregate count!) rejects!
    val wiaRow = env.finalStatus.rows.single { it.statusType == "WIA_CLIENT_STATUS" }
    val originalWiaLayout = env.finalStatus.customLayouts.getValue(wiaRow.listUri)
    // Actual bitmap has bits 0..4095 = 1, bits 4096..16383 = 0.
    // Claim index 8000 was assigned and index 0 was an unused slot (invalid layout mismatch) -> rejects!
    env.finalStatus.customLayouts[wiaRow.listUri] = FrozenFinalListLayout(
        assignedIndices = setOf(8_000),
        decoyValidIndices = (4_096 until 7_168).toSet(),
        decoyInvalidIndices = (0 until 4_096).toSet(),
    )
    check(runCatching {
        env.projections.finalizeAtTeardown(env.finalStatus.rows, env.finalStatus.snapshotDigest, timeDigest)
    }.exceptionOrNull().isRefusal(RefusalCode.RECOVERY_CHAIN_INVALID))

    // Valid per-index layout with non-empty assigned indices passes!
    val (lst1, layout1) = r22PackStatus(1, setOf(8_000, 8_001))
    val expiry = TEARDOWN.plus(Duration.ofDays(31))
    val (wiaSigner, wiaCert) = env.certificates.getValue("wia-status-signer")
    val wiaWithAssigned = signCompact(env.profile, wiaSigner, "statuslist+jwt",
        JSON.createObjectNode().put("iss", "https://status.bg-open-wallet.test").put("sub", wiaRow.listUri)
            .put("iat", TEARDOWN.epochSecond).put("exp", expiry.epochSecond).put("ttl", 900)
            .put("profile_id", env.profile.profileId).put("run_id", RUN_ID)
            .set("status_list", JSON.createObjectNode().put("bits", 1).put("lst", lst1)),
    ) { it.putArray("x5c").add(Base64.getEncoder().encodeToString(wiaCert)) }.bytes()
    val updatedRows = env.finalStatus.rows.map { row ->
        if (row.listUri == wiaRow.listUri) FinalStatusListDigest(row.statusType, row.listUri, sha256Hex(wiaWithAssigned))
        else row
    }
    env.finalStatus.customLayouts[wiaRow.listUri] = originalWiaLayout
    env.bindFinalStatusSource(object : FinalStatusPublicationSource {
        override val requirePerIndexLayout = true
        override val requirePriorPidSnapshot = true
        override fun expectedLists() = env.finalStatus.expectedLists()
        override fun fetchList(uri: String, digest: String) =
            if (uri == wiaRow.listUri && sha256Hex(wiaWithAssigned) == digest) wiaWithAssigned.copyOf()
            else env.finalStatus.fetchList(uri, digest)
        override fun fetchPidSnapshot(digest: String) = env.finalStatus.fetchPidSnapshot(digest)
        override fun expectedListLayout(uri: String) =
            if (uri == wiaRow.listUri) layout1 else env.finalStatus.expectedListLayout(uri)
        override fun priorPidSnapshotHead() = env.finalStatus.priorPidSnapshotHead()
    })
    val committed = env.projections.finalizeAtTeardown(updatedRows, env.finalStatus.snapshotDigest, timeDigest)
    check(committed.issuedAt == TEARDOWN)
}

private fun testRound22HeartbeatSynchronizesWithBrokerForRefresh() {
    val env = TestEnvironment.create()
    val genesis = env.anchors.current()
    var brokerHeadSequence = genesis.sequence
    var brokerHeadDigest = sha256Hex(genesis.compact.bytes())
    val timePair = env.timeSigner.pair
    val timeKid = env.timeSigner.keyVersionId
    val svid = WorkloadSvid(listOf(byteArrayOf(1)))

    fun derSign(input: ByteArray): ByteArray {
        val raw = env.timeSigner.signP1363(input)
        val r = BigInteger(1, raw.copyOfRange(0, 32))
        val s = BigInteger(1, raw.copyOfRange(32, 64))
        val vec = ASN1EncodableVector().apply { add(ASN1Integer(r)); add(ASN1Integer(s)) }
        return DERSequence(vec).encoded
    }

    val opaqueSigConstructor = OpaqueSignature::class.java.getDeclaredConstructor(
        String::class.java, ByteArray::class.java, ByteArray::class.java,
    ).apply { isAccessible = true }

    val broker = object : OpaqueKeyOperations, TemporalRunOperations {
        override fun sign(svid: WorkloadSvid, keyId: String, purpose: String, domain: String, payload: ByteArray): OpaqueSignature {
            val parts = payload.toString(Charsets.US_ASCII).split('.')
            val header = JSON.readTree(decodeB64(parts[0])) as ObjectNode
            val body = JSON.readTree(decodeB64(parts[1])) as ObjectNode
            if (header.text("typ") == env.profile.refreshTyp) {
                // Broker refuses refresh proof unless its accepted head matches the proof's anchor!
                if (body["anchor_sequence"].asLong() != brokerHeadSequence ||
                    body.text("anchor_digest") != brokerHeadDigest) {
                    throw TrustRefusal(RefusalCode.SIGNER_UNAVAILABLE)
                }
            }
            return opaqueSigConstructor.newInstance(timeKid, derSign(payload), timePair.public.encoded)
        }
        override fun acceptTimeAnchor(svid: WorkloadSvid, compactAnchor: String): Boolean {
            val parts = compactAnchor.split('.')
            val body = JSON.readTree(decodeB64(parts[1])) as ObjectNode
            val seq = body["sequence"].asLong()
            check(seq == brokerHeadSequence + 1L && body.text("previous_digest") == brokerHeadDigest)
            brokerHeadSequence = seq
            brokerHeadDigest = sha256Hex(compactAnchor.toByteArray(Charsets.US_ASCII))
            return true
        }
        override fun mac(svid: WorkloadSvid, keyId: String, purpose: String, domain: String, payload: ByteArray) = error("unused")
        override fun macLookup(svid: WorkloadSvid, keyId: String, purpose: String, domain: String, payload: ByteArray) = error("unused")
        override fun wrap(svid: WorkloadSvid, keyId: String, purpose: String, domain: String, authenticatedData: ByteArray, plaintext: InputStream, expectedPlaintextSha256: String, maximumPlaintextBytes: Long): OpaqueWrappedObject = error("unused")
        override fun unwrap(svid: WorkloadSvid, wrapped: OpaqueWrappedObject, purpose: String, domain: String, authenticatedData: ByteArray, maximumPlaintextBytes: Long) = error("unused")
        override fun agreementPublic(svid: WorkloadSvid, keyId: String, purpose: String, domain: String, expectedPartyV: ByteArray, advertisedEnc: Set<String>): OpaqueAgreementPublic = error("unused")
        override fun decryptAgreement(svid: WorkloadSvid, keyId: String, purpose: String, domain: String, compactJwe: ByteArray) = error("unused")
        override fun finishAgreement(svid: WorkloadSvid, keyId: String, purpose: String, domain: String, ciphertextDigestHex: String) = error("unused")
        override fun destroyForCryptoErasure(svid: WorkloadSvid, keyId: String, purpose: String, domain: String) = error("unused")
        override fun rotateEnvelope(svid: WorkloadSvid, keyId: String, purpose: String, domain: String, approvals: Set<Approval>) = error("unused")
        override fun revoke(svid: WorkloadSvid, keyId: String, domain: String, approvals: Set<Approval>) = error("unused")
        override fun destroy(svid: WorkloadSvid, keyId: String, domain: String, approvals: Set<Approval>) = error("unused")
        override fun status(keyId: String): KeyStatus? = KeyStatus.CURRENT
        override fun prepareProspective(svid: WorkloadSvid, horizon: RunHorizon, lockSha256: String) = error("unused")
        override fun preparedPublic(svid: WorkloadSvid, keyId: String): PreparedSignerPublic = error("unused")
        override fun bindBootstrapInputs(svid: WorkloadSvid, inputs: BootstrapInputs) = error("unused")
        override fun signBootstrap(svid: WorkloadSvid, payload: ByteArray) = error("unused")
        override fun retireBootstrap(svid: WorkloadSvid, compactJws: String) = error("unused")
        override fun acceptBootstrap(svid: WorkloadSvid, compactJws: String) = error("unused")
        override fun stageTrustNext(svid: WorkloadSvid): PreparedSignerPublic = error("unused")
        override fun recordInitialProjection(svid: WorkloadSvid, compactJws: String) = error("unused")
        override fun cutoverTrust(svid: WorkloadSvid, expectedVersionId: String) = error("unused")
        override fun finalSign(svid: WorkloadSvid, keyId: String, keyVersionId: String, purpose: String, domain: String, payload: ByteArray) = error("unused")
        override fun finalSignSet(svid: WorkloadSvid, keyId: String, keyVersionId: String, purpose: String, domain: String, payloads: List<ByteArray>) = error("unused")
        override fun finalSignPidSet(svid: WorkloadSvid, keyId: String, keyVersionId: String, purpose: String, domain: String, payloads: List<ByteArray>, snapshot: FinalJwsDigestTemplate) = error("unused")
        override fun retainSignedReference(svid: WorkloadSvid, compactProof: String) = error("unused")
        override fun canRemoveVerification(svid: WorkloadSvid, keyVersionId: String) = error("unused")
        override fun acceptTimeChain(svid: WorkloadSvid, compactAnchors: List<String>) = error("unused")
        override fun signGenesis(svid: WorkloadSvid, artefactId: String, payload: ByteArray) = error("unused")
        override fun signRunCertificate(svid: WorkloadSvid, subjectKeyId: String, subjectSpki: ByteArray, tbsCertificate: ByteArray) = error("unused")
    }
    val preparedPublicConstructor = PreparedSignerPublic::class.java.getDeclaredConstructor(String::class.java, ByteArray::class.java)
        .apply { isAccessible = true }
    val opsSigner = OpsKeysProjectionSigner(
        broker, svid, env.profile.trustedTime.logicalKeyId, "TRUSTED_TIME_SIGNING", "trusted-time",
        preparedPublicConstructor.newInstance(timeKid, timePair.public.encoded),
    )
    val store = env.preStagedTimePersistence()
    val anchors = TrustedTimeAnchorService(env.profile, env.context, opsSigner, store, env.clock,
        env.bootstrap.genesisDigests.getValue(env.profile.trustedTime.artifactId))
    val refresh = TrustedTimeRefreshService(env.profile, env.context, anchors, opsSigner, env.clock)

    // Advance 15 minutes and trigger heartbeat: anchor #1 must be immediately delivered to broker!
    env.clock.now = RUN_START.plus(Duration.ofMinutes(15))
    check(anchors.heartbeatIfDue())
    val head = anchors.current()
    check(head.sequence == 1L && brokerHeadSequence == 1L && brokerHeadDigest == sha256Hex(head.compact.bytes()))
    // Refresh proof immediately succeeds against the broker with the newly committed anchor #1!
    val challenge = B64.encodeToString(ByteArray(32) { 42 })
    val proof = refresh.refresh(Jcs.encode(JSON.createObjectNode()
        .put("profile_id", env.profile.profileId).put("run_id", RUN_ID).put("client_challenge", challenge)))
    val proofPayload = JSON.readTree(decodeB64(proof.bytes().toString(Charsets.US_ASCII).split('.')[1])) as ObjectNode
    check(proofPayload["anchor_sequence"].asLong() == 1L && proofPayload.text("anchor_digest") == brokerHeadDigest)
}

private fun testRound22EarlyShutdownToleranceAndElevatedAnchorAge() {
    // Finding 11: earlyOperationalShutdown tolerates sub-second differences within the same UTC second.
    val env = TestEnvironment.create()
    val earlySec = RUN_START.plusSeconds(120)
    env.clock.now = earlySec.plusNanos(750_000_000)
    env.projections.earlyOperationalShutdown(earlySec.plusNanos(100_000_000))
    check(env.projections.earlyShutdownAt() == earlySec)
    // Repeated call in the same UTC second with different nanos is idempotent.
    env.projections.earlyOperationalShutdown(earlySec.plusNanos(999_000_000))
    // Call with a different UTC second is refused.
    check(runCatching { env.projections.earlyOperationalShutdown(earlySec.plusSeconds(1)) }
        .exceptionOrNull().isRefusal(RefusalCode.FINALIZED))

    // Finding 12: ELEVATED trustedNow enforces BOTH proof freshness AND trustedNow <= head.issuedAt + 1h!
    val timeEnv = TestEnvironment.create()
    val head = timeEnv.anchors.current()
    val consumer = TrustedTimeConsumer(
        timeEnv.profile, timeEnv.context, timeEnv.timeSigner.keyVersionId,
        mapOf(timeEnv.timeSigner.keyVersionId to publicKey(timeEnv.timeSigner.publicKeySpki())),
        sha256Hex(head.compact.bytes()), timeEnv.clock,
    )
    // Obtain fresh proof 50 minutes after head.issuedAt.
    val proofAt = head.issuedAt.plus(Duration.ofMinutes(50))
    timeEnv.clock.now = proofAt
    val challenge = consumer.freshChallenge()
    val proof = timeEnv.refresh.refresh(Jcs.encode(JSON.createObjectNode()
        .put("profile_id", timeEnv.profile.profileId).put("run_id", RUN_ID).put("client_challenge", challenge)))
    val seed = consumer.verifyAndSeed(proof.bytes(), challenge, head, 100L, 101L, 101L, "boot-1")
    // 10 minutes after proof (= head.issuedAt + 1h exactly): ELEVATED still allowed!
    val atOneHour = seed.monotonicReadingNanos + Duration.ofMinutes(10).toNanos()
    check(consumer.trustedNow(atOneHour, "boot-1", "ELEVATED") == head.issuedAt.plus(Duration.ofHours(1)))
    // 1ns past head.issuedAt + 1h (proof is only 10m old!): ELEVATED refused, LOW still allowed!
    check(runCatching { consumer.trustedNow(atOneHour + 1, "boot-1", "ELEVATED") }
        .exceptionOrNull().isRefusal(RefusalCode.REFRESH_STALE))
    check(consumer.trustedNow(atOneHour + 1, "boot-1", "LOW") == head.issuedAt.plus(Duration.ofHours(1)).plusNanos(1))
}

private fun testRound22CutoverExactSecondAndOnlineSignerPinningAndSuccessorEnd() {
    // Finding 16: early-expiring successor is rejected in TrustProjectionService!
    check(runCatching { TestEnvironment.create(successorNotAfter = TEARDOWN.minusSeconds(1)) }
        .exceptionOrNull().isRefusal(RefusalCode.RECOVERY_CHAIN_INVALID))

    // Finding 15: replacing a non-rotating online signer + leaf_record in TrustProjectionService is rejected!
    val env = TestEnvironment.create()
    val nextAt = RUN_START.plusSeconds(60)
    env.clock.now = nextAt
    val rogueSigner = TestSigner("pid-status-signer")
    val rogueEc = rogueSigner.pair.public as ECPublicKey
    fun coord(v: BigInteger): String {
        val raw = v.toByteArray()
        val fixed = when {
            raw.size == 32 -> raw
            raw.size == 33 && raw[0] == 0.toByte() -> raw.copyOfRange(1, 33)
            else -> ByteArray(32 - raw.size) + raw
        }
        return B64.encodeToString(fixed)
    }
    val mutated = env.initialDecision.deepCopy()
    val historyRow = (mutated["key_history"] as ArrayNode).filterIsInstance<ObjectNode>()
        .single { it.text("logical_key_id") == "pid-status-signer" }
    historyRow.put("key_version_id", rogueSigner.keyVersionId)
        .put("spki_sha256", sha256Hex(rogueSigner.publicKeySpki()))
        .set("public_jwk", JSON.createObjectNode().put("kty", "EC").put("crv", "P-256")
            .put("x", coord(rogueEc.w.affineX)).put("y", coord(rogueEc.w.affineY)))
    val statusDomain = (mutated["trust_domains"] as ArrayNode).filterIsInstance<ObjectNode>()
        .single { it.text("trust_domain_id") == "TOKEN_STATUS_LISTS" }
    val leafRow = (statusDomain["leaf_records"] as ArrayNode).filterIsInstance<ObjectNode>()
        .single { it.text("logical_key_id") == "pid-status-signer" }
    leafRow.put("key_version_id", rogueSigner.keyVersionId)
        .put("leaf_spki_sha256", sha256Hex(rogueSigner.publicKeySpki()))
    check(runCatching { env.projections.publishDecisionChange(nextAt, mutated) }
        .exceptionOrNull().isRefusal(RefusalCode.RECOVERY_CHAIN_INVALID))

    // Finding 14: pending cutover journal cannot be committed late after the cutover second!
    val scratch = Files.createTempDirectory("bgow-r22-cutover-late-")
    try {
        val path = scratch.resolve("projection.chain")
        val store = FileChainPersistence(path)
        val cutover = RUN_START.plus(Duration.ofHours(24))
        val clock = MutableClock(RUN_START)
        val env2 = TestEnvironment.create(clock = clock)
        fun freshAnchors() = TrustedTimeAnchorService(env2.profile, env2.context, env2.timeSigner,
            env2.preStagedTimePersistence(), clock, env2.bootstrap.genesisDigests.getValue(env2.profile.trustedTime.artifactId))
        val initialSvc = TrustProjectionService(env2.profile, env2.bootstrap, env2.currentTrustSigner,
            env2.successorTrustSigner, env2.initialDecision, store, clock, env2.finalStatus, freshAnchors())
        check(initialSvc.current().sequence == 0L)
        // Crash during cutover after staging .pending journal at exact cutover second.
        val failingSuccessor = object : ProjectionSigner by env2.successorTrustSigner {
            override fun signP1363(signingInput: ByteArray): ByteArray = throw IllegalStateException("crash during cutover")
        }
        clock.now = cutover
        val crashingSvc = TrustProjectionService(env2.profile, env2.bootstrap, env2.currentTrustSigner,
            failingSuccessor, env2.initialDecision, store, clock, env2.finalStatus, freshAnchors())
        check(runCatching { crashingSvc.rotateIfDue() }.isFailure)
        val ns = ProjectionNamespace(env2.profile.projection.artifactId, env2.profile.profileId, RUN_ID)
        check(store.pending(ns) != null)
        // Restarting 1 second AFTER cutover MUST refuse to commit the late cutover link!
        clock.now = cutover.plusSeconds(1)
        check(runCatching {
            TrustProjectionService(env2.profile, env2.bootstrap, env2.currentTrustSigner,
                env2.successorTrustSigner, env2.initialDecision, store, clock, env2.finalStatus, freshAnchors())
        }.exceptionOrNull().isRefusal(RefusalCode.RECOVERY_CHAIN_INVALID))
    } finally {
        Files.walk(scratch).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.deleteIfExists(it) } }
    }

    // Finding 16: ChainPageVerifier rejects a teardown head whose successor signing_not_after < teardown!
    val vEnv = TestEnvironment.create()
    val cutover = RUN_START.plus(Duration.ofHours(24))
    val earlyDecision = vEnv.initialDecision.deepCopy()
    (earlyDecision["key_history"] as ArrayNode).filterIsInstance<ObjectNode>()
        .single { it.text("key_version_id") == vEnv.successorTrustSigner.keyVersionId }
        .put("signing_not_after", TEARDOWN.minusSeconds(1).toString())
    val rotatedEarly = earlyDecision.deepCopy()
    (rotatedEarly["key_history"] as ArrayNode).filterIsInstance<ObjectNode>().forEach { row ->
        when (row.text("key_version_id")) {
            vEnv.currentTrustSigner.keyVersionId -> row.put("state", "RETIRED_VALIDATION_ONLY")
            vEnv.successorTrustSigner.keyVersionId -> row.put("state", "CURRENT")
        }
    }
    val codec = ProjectionCodec(vEnv.profile, vEnv.profile.projection, listOf(vEnv.currentTrustSigner, vEnv.successorTrustSigner))
    fun envPayload(seq: Long, issued: Instant, validityHours: Long, prev: String, dec: ObjectNode) =
        JSON.createObjectNode().put("profile_id", vEnv.profile.profileId).put("run_id", RUN_ID)
            .put("sequence", seq).put("issued_at", issued.toString())
            .put("expires_at", issued.plus(Duration.ofHours(validityHours)).toString())
            .put("previous_digest", prev).put("payload_digest", sha256Hex(Jcs.encode(dec))).set("payload", dec)
    val h0 = codec.sign(envPayload(0, RUN_START, 24, vEnv.profile.emptyChainValue, earlyDecision), vEnv.currentTrustSigner)
    val h1 = codec.sign(envPayload(1, cutover, 24, sha256Hex(h0.bytes()), rotatedEarly), vEnv.successorTrustSigner)
    val h2 = codec.sign(envPayload(2, TEARDOWN, 744, sha256Hex(h1.bytes()), rotatedEarly), vEnv.successorTrustSigner)
    val page = JSON.createObjectNode().put("schema_version", 1).put("artifact_id", vEnv.profile.projection.artifactId)
        .put("profile_id", vEnv.profile.profileId).put("run_id", RUN_ID).put("first_sequence", 0).put("last_sequence", 2)
        .put("target_head_sequence", 2).put("target_head_digest", sha256Hex(h2.bytes())).put("has_more", false)
        .set("objects", JSON.createArrayNode()
            .add(h0.bytes().toString(Charsets.US_ASCII))
            .add(h1.bytes().toString(Charsets.US_ASCII))
            .add(h2.bytes().toString(Charsets.US_ASCII)))
    val verifier = ChainPageVerifier(vEnv.profile, vEnv.profile.projection, vEnv.context, sha256Hex(h0.bytes()), codec::verify)
    check(runCatching { verifier.verify(listOf(Jcs.encode(page)), 2, sha256Hex(h2.bytes()), null, TEARDOWN) }
        .exceptionOrNull().isRefusal(RefusalCode.RECOVERY_CHAIN_INVALID))
}

private fun testRound22KubernetesSecretSymlinkCompatibility() {
    val scratch = Files.createTempDirectory("bgow-r22-k8s-symlinks-")
    try {
        val clock = MutableClock(RUN_START)
        val env = TestEnvironment.create(clock = clock)
        val bootstrapCompact = signCompact(env.profile, env.bootstrapSigner, env.profile.bootstrapTyp,
            JSON.readTree(env.bootstrap.payload.bytes()) as ObjectNode).bytes()
        val verifiedBootstrap = BootstrapVerifier(env.profile).verify(
            bootstrapCompact, sha256Hex(env.bootstrapSigner.publicKeySpki()), env.bootstrapSigner.pair.public)
        val decision = env.initialDecision.deepCopy().put("bootstrap_digest", verifiedBootstrap.compactDigest)
        val projPath = scratch.resolve("raw-projection.chain")
        val timePath = scratch.resolve("raw-time.chain")
        val projStore = FileChainPersistence(projPath)
        val timeStore = FileChainPersistence(timePath)
        val timeNs = ProjectionNamespace(env.profile.trustedTime.artifactId, env.profile.profileId, RUN_ID)
        val timeGenesis = requireNotNull(env.timePersistence.load(timeNs)).objects.first()
        check(timeStore.compareAndSwap(timeNs, null, null, PersistedChain(listOf(timeGenesis))))
        val anchors = TrustedTimeAnchorService(env.profile, verifiedBootstrap.context, env.timeSigner, timeStore, clock,
            verifiedBootstrap.genesisDigests.getValue(env.profile.trustedTime.artifactId))
        val projections = TrustProjectionService(env.profile, verifiedBootstrap, env.currentTrustSigner,
            env.successorTrustSigner, decision, projStore, clock, env.finalStatus, anchors)
        clock.now = RUN_START.plus(Duration.ofHours(24))
        check(projections.rotateIfDue() != null)
        clock.now = TEARDOWN
        val finalTime = anchors.prepareFinalAtTeardown()
        projections.finalizeAtTeardown(env.finalStatus.rows, env.finalStatus.snapshotDigest, sha256Hex(finalTime.compact.bytes()))

        // Mount all inputs through Kubernetes Secret atomic-writer symlink layout (file -> ..data/file -> ..timestamp/file)!
        val secretDir = scratch.resolve("secret-mount").also { Files.createDirectories(it) }
        val tsDir = secretDir.resolve("..2026_08_29_12_00_00.123456789").also { Files.createDirectories(it) }
        Files.write(tsDir.resolve("bootstrap.jws"), bootstrapCompact)
        Files.write(tsDir.resolve("bootstrap.spki"), env.bootstrapSigner.publicKeySpki())
        Files.copy(projPath, tsDir.resolve("projection.chain"))
        Files.copy(timePath, tsDir.resolve("time.chain"))
        Files.copy(timePath.resolveSibling("raw-time.chain.prepared-final"), tsDir.resolve("time.chain.prepared-final"))
        Files.createSymbolicLink(secretDir.resolve("..data"), tsDir.fileName)
        for (name in listOf("bootstrap.jws", "bootstrap.spki", "projection.chain", "time.chain", "time.chain.prepared-final")) {
            Files.createSymbolicLink(secretDir.resolve(name), Path.of("..data").resolve(name))
        }
        val envMap = mapOf(
            "BGOW_TRUST_RUN_ID" to RUN_ID,
            "BGOW_TRUST_BOOTSTRAP_PATH" to secretDir.resolve("bootstrap.jws").toString(),
            "BGOW_TRUST_BOOTSTRAP_SIGNER_SPKI_PATH" to secretDir.resolve("bootstrap.spki").toString(),
            "BGOW_TRUST_BOOTSTRAP_SIGNER_SPKI_SHA256" to sha256Hex(env.bootstrapSigner.publicKeySpki()),
            "BGOW_TRUST_PROJECTION_CHAIN_PATH" to secretDir.resolve("projection.chain").toString(),
            "BGOW_TRUST_TIME_CHAIN_PATH" to secretDir.resolve("time.chain").toString(),
        )
        val loaded = ProductionTrustRuntime.load(env.profile, envMap, readOnly = true, clock = clock)
        check(loaded.bootstrap.context.runId == RUN_ID)

        // Symlink escaping outside mount directory MUST be refused!
        val outside = scratch.resolve("outside.jws").also { Files.write(it, bootstrapCompact) }
        Files.delete(secretDir.resolve("bootstrap.jws"))
        Files.createSymbolicLink(secretDir.resolve("bootstrap.jws"), outside)
        check(runCatching { ProductionTrustRuntime.load(env.profile, envMap, readOnly = true, clock = clock) }.isFailure)

        // Symlink to a directory inside mount directory MUST be refused!
        val subDir = secretDir.resolve("subdir").also { Files.createDirectories(it) }
        Files.delete(secretDir.resolve("bootstrap.jws"))
        Files.createSymbolicLink(secretDir.resolve("bootstrap.jws"), subDir)
        check(runCatching { ProductionTrustRuntime.load(env.profile, envMap, readOnly = true, clock = clock) }.isFailure)
    } finally {
        Files.walk(scratch).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.deleteIfExists(it) } }
    }
}
