package bg.openwallet.trustpublication

import bg.openwallet.infra.keys.FrozenFinalListLayout
import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsParameters
import com.sun.net.httpserver.HttpsServer
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import tools.jackson.databind.node.ArrayNode
import tools.jackson.databind.node.ObjectNode
import java.math.BigInteger
import java.net.InetSocketAddress
import java.net.URI
import java.net.http.HttpClient
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyStore
import java.security.SecureRandom
import java.time.Duration
import java.time.Instant
import java.util.Date
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import javax.net.ssl.TrustManagerFactory

internal fun runTrustRound23Tests() {
    testRound23FinalLayoutNoValidDecoys()
    testRound23HttpDiscoveryObjectsAndAcceptHeader()
    testRound23HeartbeatCrashReconciliation()
    testRound23TrustSuccessorValidityAndBootstrapCatalogue()
    testRound23ChainRecoveryTeardownBindingRequired()
    testRound23MissedTeardownDurableFinding()
    println("PROOF trust-round23 decoy_valid=0 http_discovery=objects+accept+cache heartbeat_crash=reconciled successor_end=teardown+31d bootstrap_catalogue=complete teardown_binding=required missed_teardown=durable")
}

private fun Throwable?.isR23Refusal(code: RefusalCode): Boolean = this is TrustRefusal && this.code == code

private fun r23LayoutNode(layout: FrozenFinalListLayout, includeEmptyDecoyValid: Boolean = false): ObjectNode =
    JSON.createObjectNode().also { node ->
        fun addArray(name: String, values: Set<Int>) {
            val arr = node.putArray(name)
            values.sorted().forEach(arr::add)
        }
        addArray("assigned_indices", layout.assignedIndices)
        addArray("decoy_invalid_indices", layout.decoyInvalidIndices)
        if (layout.decoySuspendedIndices.isNotEmpty()) addArray("decoy_suspended_indices", layout.decoySuspendedIndices)
        if (includeEmptyDecoyValid) node.putArray("decoy_valid_indices")
    }

/** Finding 1: parseLayout accepts omitted or empty decoy_valid_indices and rejects non-empty decoy_valid_indices. */
private fun testRound23FinalLayoutNoValidDecoys() {
    val env = TestEnvironment.create()
    val scratch = Files.createTempDirectory("bgow-r23-layout-")
    try {
        fun writeManifest(name: String, mutateLayout: (ObjectNode) -> Unit = {}): Path {
            val dir = scratch.resolve(name).also { Files.createDirectories(it) }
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
                Files.write(dir.resolve(fileName), requireNotNull(env.finalStatus.fetchList(row.listUri, row.compactJwtSha256)))
                val entry = listsArray.addObject()
                    .put("status_type", row.statusType)
                    .put("list_uri", row.listUri)
                    .put("compact_jwt_sha256", row.compactJwtSha256)
                    .put("path", fileName)
                val layoutNode = r23LayoutNode(requireNotNull(env.finalStatus.expectedListLayout(row.listUri)),
                    includeEmptyDecoyValid = (name == "empty-decoy-valid"))
                if (idx == 0) mutateLayout(layoutNode)
                entry.set("layout", layoutNode)
            }
            val snapshotBytes = requireNotNull(env.finalStatus.fetchPidSnapshot(env.finalStatus.snapshotDigest))
            Files.write(dir.resolve("snapshot.jws"), snapshotBytes)
            manifest.putObject("final_pid_snapshot")
                .put("compact_jws_sha256", env.finalStatus.snapshotDigest)
                .put("path", "snapshot.jws")
            Files.write(dir.resolve("final-publication.json"), Jcs.encode(manifest))
            return dir
        }

        // Omitted decoy_valid_indices -> accepted
        val omittedDir = writeManifest("omitted")
        val omittedSource = FileFinalStatusPublicationSource(omittedDir, RUN_ID, env.profile)
        check(requireNotNull(omittedSource.discoverPreparedFinal()).statusDigests.size == env.finalStatus.rows.size)

        // Explicit empty decoy_valid_indices: [] -> accepted
        val emptyDir = writeManifest("empty-decoy-valid")
        val emptySource = FileFinalStatusPublicationSource(emptyDir, RUN_ID, env.profile)
        check(requireNotNull(emptySource.discoverPreparedFinal()).statusDigests.size == env.finalStatus.rows.size)

        // Non-empty decoy_valid_indices -> rejected!
        val nonEmptyDir = writeManifest("non-empty") { layoutNode ->
            layoutNode.putArray("decoy_valid_indices").add(5_000)
        }
        val badSource = FileFinalStatusPublicationSource(nonEmptyDir, RUN_ID, env.profile)
        check(badSource.discoverPreparedFinal() == null)
    } finally {
        Files.walk(scratch).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.deleteIfExists(it) } }
    }
}

/** Finding 2: HTTP final-set discovery caches manifest, fetches objects/{digest}.jwt, sends Accept header on current.jws,
 *  and TestEnvironment.create supports custom pidGenesisDigest. */
private fun testRound23HttpDiscoveryObjectsAndAcceptHeader() {
    val customGenesis = "a".repeat(64)
    val customEnv = TestEnvironment.create(pidGenesisDigest = customGenesis)
    check(customEnv.bootstrap.genesisDigests.getValue("STATUS_PID_PAIR_SNAPSHOT") == customGenesis)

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
    val manifestHits = AtomicInteger()
    val currentPidAccept = AtomicReference<String?>()

    // Manifest WITHOUT prior_pid_snapshot so HttpFinalStatusPublicationSource queries /pid-pair-snapshot/v1/{runId}/current.jws
    val manifest = JSON.createObjectNode()
        .put("schema_version", 1)
        .put("profile_id", httpEnv.profile.profileId)
        .put("run_id", RUN_ID)
    val listsArray = manifest.putArray("status_lists")
    httpEnv.finalStatus.rows.forEachIndexed { idx, row ->
        val objPath = "/final-publication/v1/$RUN_ID/objects/${row.compactJwtSha256}.jwt"
        routes[objPath] = requireNotNull(httpEnv.finalStatus.fetchList(row.listUri, row.compactJwtSha256))
        val entry = listsArray.addObject()
            .put("status_type", row.statusType)
            .put("list_uri", row.listUri)
            .put("compact_jwt_sha256", row.compactJwtSha256)
        // Test BOTH explicit path AND omitted path fallback to /final-publication/v1/{runId}/objects/{digest}.jwt!
        if (idx > 0) entry.put("path", objPath)
        entry.set("layout", r23LayoutNode(requireNotNull(httpEnv.finalStatus.expectedListLayout(row.listUri))))
    }
    val snapPath = "/pid-pair-snapshot/v1/$RUN_ID/objects/${httpEnv.finalStatus.snapshotDigest}.jws"
    routes[snapPath] = requireNotNull(httpEnv.finalStatus.fetchPidSnapshot(httpEnv.finalStatus.snapshotDigest))
    manifest.putObject("final_pid_snapshot")
        .put("compact_jws_sha256", httpEnv.finalStatus.snapshotDigest)
        .put("path", snapPath)
    routes["/final-publication/v1/$RUN_ID/manifest.json"] = Jcs.encode(manifest)

    // Serve sequence-0 prior PID snapshot at /pid-pair-snapshot/v1/{runId}/current.jws!
    val priorSnapPayload = JSON.createObjectNode()
        .put("profile_id", httpEnv.profile.profileId)
        .put("run_id", RUN_ID)
        .put("sequence", 0)
        .put("issued_at", RUN_START.toString())
        .put("expires_at", RUN_START.plus(Duration.ofHours(24)).toString())
        .put("previous_digest", httpEnv.profile.emptyChainValue)
    priorSnapPayload.putArray("pid_mdoc_lists")
    priorSnapPayload.putArray("pid_sd_jwt_vc_lists")
    val pidSigner = TestSigner("pid-status-signer")
    val priorSnapCompact = signCompact(httpEnv.profile, pidSigner, "application/vnd.bg-open-wallet.pid-status-snapshot.v1+jws", priorSnapPayload).bytes()
    routes["/pid-pair-snapshot/v1/$RUN_ID/current.jws"] = priorSnapCompact

    server.createContext("/") { exchange ->
        val path = exchange.requestURI.rawPath
        if (path == "/final-publication/v1/$RUN_ID/manifest.json") manifestHits.incrementAndGet()
        if (path == "/pid-pair-snapshot/v1/$RUN_ID/current.jws") {
            currentPidAccept.set(exchange.requestHeaders.getFirst("Accept"))
        }
        val body = routes[path]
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
        val prepared = requireNotNull(httpSource.discoverPreparedFinal())
        check(prepared.statusDigests.size == httpEnv.finalStatus.rows.size)
        // Fetch every list (including idx=0 whose path was omitted in manifest -> fetched via /objects/{digest}.jwt)
        for (row in prepared.statusDigests) {
            val fetched = httpSource.fetchList(row.listUri, row.compactJwtSha256)
            check(fetched != null && sha256Hex(fetched) == row.compactJwtSha256)
        }
        // Prior PID snapshot must be discovered via /pid-pair-snapshot/v1/{runId}/current.jws with exact Accept header!
        val priorHead = requireNotNull(httpSource.priorPidSnapshotHead())
        check(priorHead.sequence == 0L && priorHead.digest == sha256Hex(priorSnapCompact))
        check(currentPidAccept.get() == "application/vnd.bg-open-wallet.signed-chain-object.v1+jws") {
            "expected Accept header on current.jws but got ${currentPidAccept.get()}"
        }
        // Manifest must be cached (fetched once despite discoverPreparedFinal + fetchList + priorPidSnapshotHead).
        check(manifestHits.get() == 1) { "expected manifest to be cached (1 fetch), got ${manifestHits.get()}" }
    } finally {
        server.stop(0)
    }
}

/** Finding 3: crash/failure between local time heartbeat commit and broker delivery reconciles head N before signing N+1. */
private fun testRound23HeartbeatCrashReconciliation() {
    val scratch = Files.createTempDirectory("bgow-r23-heartbeat-crash-")
    try {
        val clock = MutableClock(RUN_START)
        val env = TestEnvironment.create(clock = clock)
        val chainPath = scratch.resolve("time.chain")
        val timeNs = ProjectionNamespace(env.profile.trustedTime.artifactId, env.profile.profileId, RUN_ID)
        val genesisObj = requireNotNull(env.timePersistence.load(timeNs)).objects.single()
        val store1 = FileChainPersistence(chainPath)
        check(store1.compareAndSwap(timeNs, null, null, PersistedChain(listOf(genesisObj))))

        val delivered = mutableListOf<Pair<Long, String>>()
        var failSeq1Delivery = true
        fun makeSigner() = object : ProjectionSigner by env.timeSigner {
            override fun onCommittedTimeAnchor(compactJws: String) {
                val payload = JSON.readTree(B64D.decode(compactJws.split('.')[1])) as ObjectNode
                val seq = payload["sequence"].asLong()
                if (seq == 1L && failSeq1Delivery) throw IllegalStateException("broker delivery crashed after local commit")
                delivered += seq to sha256Hex(compactJws.toByteArray(Charsets.US_ASCII))
            }
        }

        // First heartbeat at +15m: commits seq 1 locally, then broker delivery throws!
        val svc1 = TrustedTimeAnchorService(env.profile, env.context, makeSigner(), store1, clock,
            env.bootstrap.genesisDigests.getValue(env.profile.trustedTime.artifactId))
        clock.now = RUN_START.plus(Duration.ofMinutes(15))
        check(runCatching { svc1.heartbeatIfDue() }.isFailure)
        val head1 = svc1.current()
        val head1Digest = sha256Hex(head1.compact.bytes())
        check(head1.sequence == 1L)
        check(delivered.isEmpty())
        check(store1.acknowledgedTimeDigest(timeNs) != head1Digest)

        // Simulate process restart + broker back online 20 minutes later (>15m heartbeat interval AND >5m skew!).
        // On startup/retry, service MUST deliver committed head 1 BEFORE signing head 2!
        failSeq1Delivery = false
        clock.now = RUN_START.plus(Duration.ofMinutes(35))
        val store2 = FileChainPersistence(chainPath)
        val svc2 = TrustedTimeAnchorService(env.profile, env.context, makeSigner(), store2, clock,
            env.bootstrap.genesisDigests.getValue(env.profile.trustedTime.artifactId))
        // Startup reconciled seq 1 immediately!
        check(delivered.size == 1 && delivered[0] == (1L to head1Digest))
        check(store2.acknowledgedTimeDigest(timeNs) == head1Digest)
        // Next heartbeat signs seq 2 and delivers seq 2 in exact monotonic order!
        check(svc2.heartbeatIfDue())
        val head2 = svc2.current()
        val head2Digest = sha256Hex(head2.compact.bytes())
        check(head2.sequence == 2L)
        check(delivered.size == 2 && delivered[1] == (2L to head2Digest))
        check(store2.acknowledgedTimeDigest(timeNs) == head2Digest)
    } finally {
        Files.walk(scratch).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.deleteIfExists(it) } }
    }
}

/** Findings 6 & 7: TrustProjectionService/ChainRecovery reject successor valid_until == TEARDOWN, and BootstrapVerifier
 *  enforces complete canonical catalogue, canonical roots, root-to-key_history consistency, and JWK kty. */
private fun testRound23TrustSuccessorValidityAndBootstrapCatalogue() {
    // Finding 6: TrustProjectionService rejects initial decision whose successor valid_until == TEARDOWN (must be >= TEARDOWN + 31d).
    val env = TestEnvironment.create()
    val shortDecision = env.initialDecision.deepCopy()
    (shortDecision["key_history"] as ArrayNode).filterIsInstance<ObjectNode>()
        .single { it.text("key_version_id") == env.successorTrustSigner.keyVersionId }
        .put("valid_until", TEARDOWN.toString())
    check(runCatching {
        TrustProjectionService(
            env.profile, env.bootstrap, env.currentTrustSigner, env.successorTrustSigner,
            shortDecision, InMemoryChainPersistence(), env.clock, env.finalStatus, env.anchors,
        )
    }.exceptionOrNull().isR23Refusal(RefusalCode.RECOVERY_CHAIN_INVALID))

    // Finding 7: BootstrapVerifier rejects incomplete key_history, mismatched root-to-key_history, or wrong JWK kty.
    val verifier = BootstrapVerifier(env.profile)
    val spkiSha = sha256Hex(env.bootstrapSigner.publicKeySpki())
    val pubKey = env.bootstrapSigner.pair.public
    fun verifyMutated(edit: (ObjectNode) -> Unit) = runCatching {
        val payload = (JSON.readTree(env.bootstrap.payload.bytes()) as ObjectNode).also(edit)
        val compact = signCompact(env.profile, env.bootstrapSigner, env.profile.bootstrapTyp, payload).bytes()
        verifier.verify(compact, spkiSha, pubKey)
    }

    // 7a. Missing a canonical signer key_history row -> refused!
    check(verifyMutated { body ->
        val hist = body["key_history"] as ArrayNode
        val idx = (0 until hist.size()).single { (hist[it] as ObjectNode).text("logical_key_id") == "pid-status-signer" }
        hist.remove(idx)
    }.exceptionOrNull().isR23Refusal(RefusalCode.BOOTSTRAP_INVALID))

    // 7b. Missing a canonical CA root in key_history -> refused!
    check(verifyMutated { body ->
        val hist = body["key_history"] as ArrayNode
        val idx = (0 until hist.size()).single { (hist[it] as ObjectNode).text("logical_key_id") == "wp-wua-root-ca" }
        hist.remove(idx)
    }.exceptionOrNull().isR23Refusal(RefusalCode.BOOTSTRAP_INVALID))

    // 7c. Trust root DER digest diverges from key_history -> refused!
    check(verifyMutated { body ->
        val roots = body["trust_roots"] as ArrayNode
        (roots[0] as ObjectNode).put("root_der_sha256", "e".repeat(64))
    }.exceptionOrNull().isR23Refusal(RefusalCode.BOOTSTRAP_INVALID))

    // 7d. Wrong JWK kty (EC on an Ed25519 key) -> refused!
    check(verifyMutated { body ->
        val hist = body["key_history"] as ArrayNode
        val c2sp = hist.filterIsInstance<ObjectNode>().first { it.text("logical_key_id").endsWith("-c2sp") }
        (c2sp["public_jwk"] as ObjectNode).put("kty", "EC").put("crv", "P-256")
    }.exceptionOrNull().isR23Refusal(RefusalCode.BOOTSTRAP_INVALID))
}

/** Finding 10: ChainRecovery rejects teardown head with final_teardown_publication == "NONE" and pre-teardown with object. */
private fun testRound23ChainRecoveryTeardownBindingRequired() {
    val env = TestEnvironment.create()
    val cutover = RUN_START.plus(Duration.ofHours(24))
    val rotated = env.initialDecision.deepCopy()
    (rotated["key_history"] as ArrayNode).filterIsInstance<ObjectNode>().forEach { row ->
        when (row.text("key_version_id")) {
            env.currentTrustSigner.keyVersionId -> row.put("state", "RETIRED_VALIDATION_ONLY")
            env.successorTrustSigner.keyVersionId -> row.put("state", "CURRENT")
        }
    }
    val codec = ProjectionCodec(env.profile, env.profile.projection, listOf(env.currentTrustSigner, env.successorTrustSigner))
    fun envNode(seq: Long, issued: Instant, expiry: Instant, prev: String, dec: ObjectNode) =
        JSON.createObjectNode().put("profile_id", env.profile.profileId).put("run_id", RUN_ID)
            .put("sequence", seq).put("issued_at", issued.toString())
            .put("expires_at", expiry.toString())
            .put("previous_digest", prev).put("payload_digest", sha256Hex(Jcs.encode(dec))).set("payload", dec)

    val h0 = codec.sign(envNode(0, RUN_START, RUN_START.plus(Duration.ofHours(24)), env.profile.emptyChainValue, env.initialDecision), env.currentTrustSigner)
    val h1 = codec.sign(envNode(1, cutover, cutover.plus(Duration.ofHours(24)), sha256Hex(h0.bytes()), rotated), env.successorTrustSigner)

    fun pageOf(objects: List<ByteArray>): ByteArray {
        val last = objects.last()
        val page = JSON.createObjectNode().put("schema_version", 1).put("artifact_id", env.profile.projection.artifactId)
            .put("profile_id", env.profile.profileId).put("run_id", RUN_ID)
            .put("first_sequence", 0).put("last_sequence", objects.size - 1)
            .put("target_head_sequence", objects.size - 1).put("target_head_digest", sha256Hex(last)).put("has_more", false)
        val arr = page.putArray("objects")
        objects.forEach { arr.add(it.toString(Charsets.US_ASCII)) }
        return Jcs.encode(page)
    }

    val verifier = ChainPageVerifier(env.profile, env.profile.projection, env.context, sha256Hex(h0.bytes()), codec::verify)

    // Teardown head with final_teardown_publication == "NONE" MUST be strictly refused!
    val h2None = codec.sign(envNode(2, TEARDOWN, TEARDOWN.plus(Duration.ofDays(31)), sha256Hex(h1.bytes()), rotated), env.successorTrustSigner)
    check(runCatching {
        verifier.verify(listOf(pageOf(listOf(h0.bytes(), h1.bytes(), h2None.bytes()))), 2, sha256Hex(h2None.bytes()), null, TEARDOWN)
    }.exceptionOrNull().isR23Refusal(RefusalCode.RECOVERY_CHAIN_INVALID))

    // Valid teardown binding object on teardown head -> ACCEPTED!
    val finalDecision = rotated.deepCopy()
    val binding = finalDecision.putObject("final_teardown_publication")
        .put("teardown_at", TEARDOWN.toString())
        .put("final_pid_status_snapshot_digest", env.finalStatus.snapshotDigest)
        .put("final_trusted_time_anchor_digest", "9".repeat(64))
    val digests = binding.putArray("final_status_list_digests")
    env.finalStatus.rows.forEach { row ->
        digests.addObject()
            .put("status_type", row.statusType)
            .put("list_uri", row.listUri)
            .put("compact_jwt_sha256", row.compactJwtSha256)
    }
    val h2Valid = codec.sign(envNode(2, TEARDOWN, TEARDOWN.plus(Duration.ofDays(31)), sha256Hex(h1.bytes()), finalDecision), env.successorTrustSigner)
    val verified = verifier.verify(listOf(pageOf(listOf(h0.bytes(), h1.bytes(), h2Valid.bytes()))), 2, sha256Hex(h2Valid.bytes()), null, TEARDOWN)
    check(verified.sequence == 2L && verified.issuedAt == TEARDOWN)

    // Pre-teardown head carrying an object final_teardown_publication -> REFUSED!
    val h1Premature = codec.sign(envNode(1, cutover, cutover.plus(Duration.ofHours(24)), sha256Hex(h0.bytes()), finalDecision), env.successorTrustSigner)
    check(runCatching {
        verifier.verify(listOf(pageOf(listOf(h0.bytes(), h1Premature.bytes()))), 1, sha256Hex(h1Premature.bytes()), null, cutover)
    }.exceptionOrNull().isR23Refusal(RefusalCode.RECOVERY_CHAIN_INVALID))
}

/** Finding 14: missed teardown (late clock OR failed finalization) records a durable MissedTeardownFinding across restarts. */
private fun testRound23MissedTeardownDurableFinding() {
    val scratch = Files.createTempDirectory("bgow-r23-missed-teardown-")
    try {
        // Case A: clock advances past TEARDOWN without finalizing -> durable finding persists across restart!
        val clock = MutableClock(RUN_START)
        val env = TestEnvironment.create(clock = clock)
        fun freshAnchorsA() = TrustedTimeAnchorService(env.profile, env.context, env.timeSigner,
            env.preStagedTimePersistence(), clock, env.bootstrap.genesisDigests.getValue(env.profile.trustedTime.artifactId))
        val projPath = scratch.resolve("proj-a.chain")
        val storeA = FileChainPersistence(projPath)
        val svcA = TrustProjectionService(
            env.profile, env.bootstrap, env.currentTrustSigner, env.successorTrustSigner,
            env.initialDecision, storeA, clock, env.finalStatus, freshAnchorsA(),
        )
        clock.now = RUN_START.plus(Duration.ofHours(24))
        check(svcA.rotateIfDue() != null)
        // Skip right past TEARDOWN without finalizing!
        clock.now = TEARDOWN.plusSeconds(10)
        check(!svcA.finalizeAtTeardownIfDue())
        val findingA = requireNotNull(svcA.missedTeardownFinding())
        check(findingA.plannedTeardown == TEARDOWN && findingA.recordedAt == TEARDOWN.plusSeconds(10))
        // Head was NEVER backdated to TEARDOWN, and current() fails closed after expiry.
        val nsA = ProjectionNamespace(env.profile.projection.artifactId, env.profile.profileId, RUN_ID)
        check(requireNotNull(storeA.load(nsA)).objects.size == 2)
        check(runCatching { svcA.current() }.exceptionOrNull().isR23Refusal(RefusalCode.RECOVERY_CHAIN_INVALID))
        // Survives restart from FileChainPersistence!
        val reloadedA = TrustProjectionService(
            env.profile, env.bootstrap, env.currentTrustSigner, env.successorTrustSigner,
            env.initialDecision, FileChainPersistence(projPath), clock, env.finalStatus, freshAnchorsA(),
        )
        val persistedA = requireNotNull(reloadedA.missedTeardownFinding())
        check(persistedA.plannedTeardown == TEARDOWN && persistedA.reason == findingA.reason)

        // Case B: at exact TEARDOWN, finalizer throws (broken final status source) -> TrustSchedulers records durable finding!
        val clockB = MutableClock(RUN_START)
        val envB = TestEnvironment.create(clock = clockB)
        val anchorsB = TrustedTimeAnchorService(envB.profile, envB.context, envB.timeSigner,
            envB.preStagedTimePersistence(), clockB, envB.bootstrap.genesisDigests.getValue(envB.profile.trustedTime.artifactId))
        val projPathB = scratch.resolve("proj-b.chain")
        val storeB = FileChainPersistence(projPathB)
        val brokenSource = object : FinalStatusPublicationSource {
            override fun expectedLists(): Map<String, String> = emptyMap()
            override fun discoverPreparedFinal(): PreparedFinalStatusPublication =
                throw IllegalStateException("status-service unreachable at teardown")
            override fun fetchList(uri: String, digest: String): ByteArray? = null
            override fun fetchPidSnapshot(digest: String): ByteArray? = null
        }
        val svcB = TrustProjectionService(
            envB.profile, envB.bootstrap, envB.currentTrustSigner, envB.successorTrustSigner,
            envB.initialDecision, storeB, clockB, brokenSource, anchorsB,
        )
        clockB.now = RUN_START.plus(Duration.ofHours(24))
        check(svcB.rotateIfDue() != null)
        clockB.now = TEARDOWN
        val schedulers = TrustSchedulers(svcB, anchorsB)
        schedulers.teardownFinalization()
        val findingB = requireNotNull(svcB.missedTeardownFinding())
        check(findingB.plannedTeardown == TEARDOWN && findingB.reason == "FINALIZATION_FAILED:IllegalStateException")
        // Reloaded from disk!
        val ns = ProjectionNamespace(envB.profile.projection.artifactId, envB.profile.profileId, RUN_ID)
        val onDiskB = requireNotNull(FileChainPersistence(projPathB).missedTeardownFinding(ns))
        check(onDiskB.reason == findingB.reason && onDiskB.plannedTeardown == TEARDOWN)
    } finally {
        Files.walk(scratch).use { paths -> paths.sorted(Comparator.reverseOrder()).forEach { Files.deleteIfExists(it) } }
    }
}
