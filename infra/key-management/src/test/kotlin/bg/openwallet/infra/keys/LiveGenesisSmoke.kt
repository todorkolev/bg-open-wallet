package bg.openwallet.infra.keys

import java.net.InetSocketAddress
import java.nio.file.Path
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.X509Certificate
import java.security.KeyFactory
import java.security.spec.X509EncodedKeySpec
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.concurrent.atomic.AtomicReference

/**
 * Real SoftHSM token behind the public typed mTLS RPC. The token key is the only private signer of
 * the sequence-zero object and of every anchor link it proves; the bootstrap JWS, roots and lock are
 * controlled NON_LIVE_CONTRACT_ONLY fixtures, never the .86 canonical genesis.
 */
internal fun genesisMode(mode: String, catalogue: KeyCatalogue, root: X509Certificate,
                         issuer: WorkloadSvidIssuer, fixture: TemporalFixture) {
    val artefact = when (mode) {
        "trusted-time" -> GenesisJws.Artefact.TRUSTED_TIME_SIGNED_ANCHOR
        "rp-registry" -> GenesisJws.Artefact.PROJECTION_RP_REGISTRY
        else -> GenesisJws.Artefact.STATUS_PID_PAIR_SNAPSHOT
    }
    val definition = requireNotNull(catalogue.static(artefact.keyId))
    val owner = authorisedSpiffeId(definition)
    val h = fixture.binding.horizon
    val world = World(fixture, h.generatedAt.minusSeconds(10))
    val certificateTime = Instant.now()
    fun tls(id: String) = issuer.issueTlsIdentity(WorkloadSvidLeafProfile(listOf(id),
        certificateTime.minusSeconds(60), certificateTime.plusSeconds(3600)))
    val serverTls = tls("spiffe://bg-open-wallet.test/ops-keys")
    val manager = tls("spiffe://bg-open-wallet.test/ops-platform")
    val producer = tls(owner)
    val outsider = tls("spiffe://bg-open-wallet.test/unrelated")
    val label = "bgow-probe-$mode"
    fun token() = SoftHsmToken(label, Path.of("/tmp/token.pin"))
    val lock = fixture.binding.lockSha256
    val tag = "NON_LIVE_CONTRACT_ONLY_"

    fun <T> serving(handle: SoftHsmToken,
                    block: (Pkcs11KeyBroker, (IssuedWorkloadIdentity) -> RemoteKeyBrokerClient, InetSocketAddress) -> T): T {
        val broker = Pkcs11KeyBroker(catalogue, definition.domain, handle, root, SecureRandom(), Instant::now,
            world.now::get, h.runId, world.mono)
        broker.use {
            val server = BrokerRpcServer(temporalTls(serverTls, root), InetSocketAddress("127.0.0.1", 0), it)
            val failure = AtomicReference<Throwable?>()
            val thread = Thread { try { server.serve() } catch (error: Throwable) { failure.set(error) } }.apply { start() }
            try {
                val address = InetSocketAddress("127.0.0.1", server.localPort())
                return block(it, { who -> RemoteKeyBrokerClient(temporalTls(who, root), address,
                    "spiffe://bg-open-wallet.test/ops-keys") }, address)
            } finally {
                server.close(); thread.join(5_000)
                check(!thread.isAlive && failure.get() == null)
            }
        }
    }

    /**
     * Speaks the wire protocol directly, sending exactly what it is told and no more. Returns "REFUSED:<reason>"
     * when the broker answers with a refusal, "CLOSED" when it drops the connection, "TIMEOUT" when it is still
     * waiting for bytes (the outcome of a broker that reads before it decides), "ACCEPTED" otherwise.
     */
    fun raw(who: IssuedWorkloadIdentity, address: InetSocketAddress, operation: Int,
            body: java.io.DataOutputStream.() -> Unit): String {
        val socket = temporalTls(who, root).socketFactory.createSocket() as javax.net.ssl.SSLSocket
        return socket.use {
            it.enabledProtocols = arrayOf("TLSv1.3"); it.soTimeout = 3_000
            it.connect(address, 10_000); it.startHandshake()
            val out = java.io.DataOutputStream(it.outputStream)
            out.writeInt(0x42474b31); out.writeByte(operation)
            out.body(); out.flush()
            try {
                val input = java.io.DataInputStream(it.inputStream)
                if (input.readUnsignedByte() == 1) "REFUSED:" + input.readUTF() else "ACCEPTED"
            } catch (_: java.net.SocketTimeoutException) { "TIMEOUT"
            } catch (_: java.io.IOException) { "CLOSED" }
        }
    }
    fun chain(who: IssuedWorkloadIdentity, address: InetSocketAddress, count: Int, firstLength: Int? = null,
              payload: Int = 0) = raw(who, address, 27) {
        writeInt(count)
        if (firstLength != null) { writeInt(firstLength); if (firstLength <= 16_384) write(ByteArray(payload) { 'A'.code.toByte() }) }
    }

    fun verifies(compact: String, spki: ByteArray): Boolean {
        val parts = compact.split('.')
        val raw = Base64.getUrlDecoder().decode(parts[2])
        val verifier = Signature.getInstance("SHA256withECDSAinP1363Format")
        verifier.initVerify(KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spki)))
        verifier.update("${parts[0]}.${parts[1]}".toByteArray(Charsets.US_ASCII))
        return verifier.verify(raw)
    }
    fun link(client: RemoteKeyBrokerClient, kid: String, sequence: Long, issued: Instant, previous: String): String {
        val expires = exactExpiry(issued)
        val header = CanonicalJson.bytes(JsonObject(linkedMapOf("alg" to JsonString("ES256"),
            "kid" to JsonString(kid), "typ" to JsonString(artefact.typ))))
        val payload = CanonicalJson.bytes(JsonObject(linkedMapOf(
            "profile_id" to JsonString(h.profileId), "run_id" to JsonString(h.runId),
            "sequence" to JsonInteger(sequence), "issued_at" to JsonString(issued.toString()),
            "expires_at" to JsonString(expires.toString()),
            "previous_digest" to JsonString(java.security.MessageDigest.getInstance("SHA-256")
                .digest(previous.toByteArray(Charsets.US_ASCII)).joinToString("") { "%02x".format(it.toInt() and 0xff) }))))
        val enc = Base64.getUrlEncoder().withoutPadding()
        val input = "${enc.encodeToString(header)}.${enc.encodeToString(payload)}"
        val der = client.sign(producer.svid, artefact.keyId, definition.purpose, definition.domain,
            input.toByteArray(Charsets.US_ASCII)).signature
        return "$input.${enc.encodeToString(RunBootstrapJws.derToJose(der))}"
    }

    val firstToken = token()
    var compact0 = ""
    var bootstrap = ""
    var bootstrapBinding: BootstrapBinding? = null
    var spki = ByteArray(0)
    var keyVersionId = ""
    val links = mutableListOf<String>()
    serving(firstToken) { _, client, _ ->
        val mgr = client(manager); val prod = client(producer); val out = client(outsider)
        refuses(KeyBrokerRefusalReason.WRONG_IDENTITY) { out.prepareProspective(outsider.svid, h, lock) }
        check(mgr.prepareProspective(manager.svid, h, lock))
        val prepared = mgr.preparedPublic(manager.svid, artefact.keyId)
        spki = prepared.spki
        keyVersionId = prepared.keyVersionId
        val payload = genesisPayload(fixture, artefact)
        val other = GenesisJws.Artefact.entries.first { it != artefact }
        refuses(KeyBrokerRefusalReason.WRONG_IDENTITY) { out.signGenesis(outsider.svid, artefact.name, payload) }
        refuses(KeyBrokerRefusalReason.WRONG_IDENTITY) { prod.signGenesis(producer.svid, artefact.name, payload) }
        refuses(KeyBrokerRefusalReason.UNKNOWN_KEY) { mgr.signGenesis(manager.svid, other.name, genesisPayload(fixture, other)) }
        refuses(KeyBrokerRefusalReason.INVALID_GENESIS_OBJECT) {
            mgr.signGenesis(manager.svid, artefact.name, genesisPayload(fixture, artefact) { it["sequence"] = JsonInteger(1) })
        }
        refuses(KeyBrokerRefusalReason.INVALID_GENESIS_OBJECT) {
            mgr.signGenesis(manager.svid, "TRUST_SYNTHETIC_RUN_BOOTSTRAP", payload)
        }
        // The validity is decided here, once and irreversibly: exactly issued_at + 24 h or nothing is signed
        // (and nothing is burned: the exact object below still signs after every refusal).
        val day = Duration.ofHours(24)
        for (length in listOf(Duration.ofSeconds(1800), Duration.ofHours(1), day.minusSeconds(1), day.plusSeconds(1),
            Duration.ofDays(31))) {
            refuses(KeyBrokerRefusalReason.INVALID_GENESIS_OBJECT) {
                mgr.signGenesis(manager.svid, artefact.name, genesisPayload(fixture, artefact) {
                    it["expires_at"] = JsonString(h.runStart.plus(length).toString())
                })
            }
        }
        refuses(KeyBrokerRefusalReason.INVALID_GENESIS_OBJECT) {
            mgr.signGenesis(manager.svid, artefact.name, genesisPayload(fixture, artefact) {
                it["issued_at"] = JsonString(h.runStart.plusSeconds(1).toString())
            })
        }
        refuses(KeyBrokerRefusalReason.INVALID_GENESIS_OBJECT) {
            mgr.signGenesis(manager.svid, artefact.name, genesisPayload(fixture, artefact) {
                it["previous_digest"] = JsonString("1".repeat(64))
            })
        }
        println("${tag}GENESIS_${mode.uppercase().replace('-', '_')}_EXACT_24H_SHORT_LONG_ISSUED_PREVIOUS_REFUSED_UNBURNED=PASS")
        refuses(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON) {
            prod.sign(producer.svid, artefact.keyId, definition.purpose, definition.domain, "before-horizon".toByteArray())
        }
        compact0 = mgr.signGenesis(manager.svid, artefact.name, payload)
        check(verifies(compact0, spki) && compact0.split('.').size == 3)
        val signedBody = StrictJson.parse(Base64.getUrlDecoder().decode(compact0.split('.')[1])).objectValue()
        check(Instant.parse(signedBody.members.getValue("expires_at").stringValue()) == exactExpiry(h.runStart))
        refuses(KeyBrokerRefusalReason.TEMPORAL_REPLAY) { mgr.signGenesis(manager.svid, artefact.name, payload) }
        println("${tag}GENESIS_${mode.uppercase().replace('-', '_')}_REAL_TOKEN_SIGNED_ONE_USE_AUTHENTICATED=PASS")

        val (body, binding) = withRealGenesis(fixture, artefact, spki, compact0)
        bootstrapBinding = binding
        bootstrap = RunBootstrapJws.sign(body, binding) { message ->
            Signature.getInstance("SHA256withECDSA").run { initSign(fixture.key.private); update(message); sign() }
        }
        val foreignSpki = java.security.KeyPairGenerator.getInstance("EC").apply {
            initialize(java.security.spec.ECGenParameterSpec("secp256r1"))
        }.generateKeyPair().public.encoded
        fun inputs(b: BootstrapBinding) = BootstrapInputs(b.signerVersionId, b.signerSpki, b.trustRootRowsSha256,
            b.lockSha256, b.sequenceZeroDigests)
        // The bootstrap may bind only the digest that this token really signed.
        refuses(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON) { mgr.bindBootstrapInputs(manager.svid, inputs(fixture.binding)) }
        check(mgr.bindBootstrapInputs(manager.svid, inputs(binding)))
        if (mode == "trusted-time") {
            // Every anchor is signed by this domain's own key: a bootstrap listing another key for it is refused.
            val (foreignBody, foreignBinding) = withRealGenesis(fixture, artefact, foreignSpki, compact0)
            val foreign = RunBootstrapJws.sign(foreignBody, foreignBinding) { message ->
                Signature.getInstance("SHA256withECDSA").run { initSign(fixture.key.private); update(message); sign() }
            }
            refuses(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON) { mgr.acceptBootstrap(manager.svid, foreign) }
            println("${tag}GENESIS_TRUSTED_TIME_BOOTSTRAP_MUST_LIST_THE_DOMAINS_OWN_KEY=PASS")
        }
        check(mgr.acceptBootstrap(manager.svid, bootstrap))
        println("${tag}GENESIS_${mode.uppercase().replace('-', '_')}_DIGEST_BOUND_BY_BOOTSTRAP_ONLY_IF_REAL=PASS")

        world.now.set(h.runStart.plusNanos(250_000_000))
        refuses(KeyBrokerRefusalReason.UNAUTHENTICATED_TIME) {
            prod.sign(producer.svid, artefact.keyId, definition.purpose, definition.domain, "no-time".toByteArray())
        }
        val first = if (mode == "trusted-time") compact0 else fixture.anchor0
        check(mgr.acceptTimeAnchor(manager.svid, first))
        val current = prod.sign(producer.svid, artefact.keyId, definition.purpose, definition.domain, "BGOW_TRUST_PUBLICATION_KEY_V1".toByteArray())
        check(current.keyVersionId == prepared.keyVersionId && current.publicKeySpki.contentEquals(spki))
        println("${tag}GENESIS_${mode.uppercase().replace('-', '_')}_REAL_KEY_ORDINARY_CURRENT_SIGN=PASS")
        if (mode == "trusted-time") {
            // The real key now produces its own successors and pre-signs the links a restart will need.
            links += compact0
            // Exactly 24 h each. Link 1 is accepted now; links 2..201 are 30 minutes apart, so a restart at the last
            // one must recover a complete chain of 200 links (more than the publisher's page size of 120) whose
            // early links are long expired.
            links += link(prod, prepared.keyVersionId, 1, h.runStart.plusSeconds(1), links.last())
            for (k in 2..201) {
                links += link(prod, prepared.keyVersionId, k.toLong(), h.runStart.plus(Duration.ofMinutes(30L * (k - 1))), links.last())
            }
            check(mgr.acceptTimeAnchor(manager.svid, links[1]))
            check(prod.sign(producer.svid, artefact.keyId, definition.purpose, definition.domain, "BGOW_TRUST_PUBLICATION_KEY_V1".toByteArray()).keyVersionId ==
                prepared.keyVersionId)
            println("${tag}GENESIS_TRUSTED_TIME_REAL_SIGNER_CHAINS_ITS_OWN_ANCHORS=PASS")
        }
    }
    if (mode != "trusted-time") return

    // Restart: no time until a catch-up chain re-seeds it, even though the head advanced several links.
    val endOfLinks = h.runStart.plus(Duration.ofHours(100))
    world.now.set(endOfLinks.plusNanos(250_000_000))
    serving(token()) { broker, client, address ->
        val mgr = client(manager); val prod = client(producer)
        broker.resumeRun()   // the same call BrokerMain makes when a broker restarts mid-run
        refuses(KeyBrokerRefusalReason.UNAUTHENTICATED_TIME) {
            prod.sign(producer.svid, artefact.keyId, definition.purpose, definition.domain, "after-restart".toByteArray())
        }
        refuses(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON) { mgr.acceptTimeAnchor(manager.svid, links[1]) }
        refuses(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON) { mgr.acceptTimeChain(manager.svid, links.subList(3, 202)) }
        // One missing link in the middle of an otherwise complete chain breaks it.
        refuses(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON) {
            mgr.acceptTimeChain(manager.svid, links.subList(2, 100) + links.subList(101, 202))
        }
        // Complete or nothing: a stale prefix is already expired (its 24 h are over): no time authority ...
        refuses(KeyBrokerRefusalReason.UNAUTHENTICATED_TIME) { mgr.acceptTimeChain(manager.svid, links.subList(2, 152)) }
        // ... and an unexpired one that is older than the profile skew is a missed exact time.
        world.now.set(h.runStart.plus(Duration.ofMinutes(30L * 150)).plusSeconds(600))
        refuses(KeyBrokerRefusalReason.MISSED_EXACT_TIME) { mgr.acceptTimeChain(manager.svid, links.subList(2, 152)) }
        world.now.set(endOfLinks.plusNanos(250_000_000))
        refuses(KeyBrokerRefusalReason.WRONG_IDENTITY) { client(outsider).acceptTimeChain(outsider.svid, links.subList(2, 5)) }
        // Op 27 spends nothing on a caller who may not deliver a chain, and refuses oversize frames outright.
        // A caller who may not deliver a chain is refused on the count alone (a broker that read first would
        // TIMEOUT here); a producer's oversize or over-long chain is dropped at once, before any buffering.
        // The chain bound is one complete chain (2 882 links, 4 MiB), not the page size of 120.
        check(chain(outsider, address, 2_882) == "REFUSED:WRONG_IDENTITY")
        check(chain(outsider, address, 2_882, 1 shl 24) == "REFUSED:WRONG_IDENTITY")
        check(chain(manager, address, 2_882, 16_385) == "CLOSED")
        check(chain(manager, address, 2_883) == "CLOSED")
        check(chain(manager, address, 0) == "CLOSED")
        // Total bytes are bounded too: 257 frames of 16 KiB exceed 4 MiB (a broker without the bound would wait
        // for the other 2 625 frames, which is a TIMEOUT here).
        check(raw(manager, address, 27) {
            writeInt(2_882)
            repeat(257) { writeInt(16_384); write(ByteArray(16_384) { 'A'.code.toByte() }) }
        } == "CLOSED")
        check(chain(manager, address, 1, 16_384, 16_384) == "REFUSED:UNVERIFIED_RUN_HORIZON")
        // A request whose fields do not parse, and hostile nesting, refuse or drop without stopping the broker.
        check(raw(outsider, address, 13) {
            writeUTF(h.profileId); writeUTF("SYNTHETIC_E2E_V1"); writeUTF(h.runId); writeUTF("not-a-date")
        } == "CLOSED")
        refuses(KeyBrokerRefusalReason.INVALID_GENESIS_OBJECT) {
            mgr.signGenesis(manager.svid, artefact.name, "[".repeat(100_000).toByteArray())
        }
        refuses(KeyBrokerRefusalReason.WRONG_IDENTITY) { client(outsider).prepareProspective(outsider.svid, h, lock) }
        println("${tag}GENESIS_TRUSTED_TIME_OP27_UNAUTHORISED_AND_OVERSIZE_REFUSED_BEFORE_BUFFERING=PASS")
        println("${tag}GENESIS_TRUSTED_TIME_HOSTILE_FIELDS_AND_NESTING_DO_NOT_STOP_THE_BROKER=PASS")
        // The genuine multi-page recovery: 200 links (> the page size of 120), most of them long expired, in one operation.
        check(mgr.acceptTimeChain(manager.svid, links.subList(2, 202)))
        check(prod.sign(producer.svid, artefact.keyId, definition.purpose, definition.domain, "BGOW_TRUST_PUBLICATION_KEY_V1".toByteArray())
            .keyVersionId.startsWith(artefact.keyId + "."))
        refuses(KeyBrokerRefusalReason.UNVERIFIED_RUN_HORIZON) { mgr.acceptTimeChain(manager.svid, links.subList(2, 202)) }
        println("${tag}GENESIS_TRUSTED_TIME_COMPLETE_MULTI_PAGE_RESTART_CHAIN_OVER_120_ACCEPTED_AND_BOUNDED=PASS")
        println("${tag}GENESIS_TRUSTED_TIME_RESTART_CATCH_UP_CHAIN_INTERMEDIATE_TIME_DEFERRED=PASS")
        println("${tag}GENESIS_TRUSTED_TIME_EXPIRED_LAST_LINK_REFUSED_EXPIRED_INTERMEDIATES_ACCEPTED=PASS")

        // The single final anchor: the real token key signs it only as the exact next link, issued at the exact
        // teardown, valid 31 days; then the run is sealed and nothing is accepted or signed any more.
        val version = keyVersionId
        val lastLink = links.last()
        fun finalInput(sequence: Long = 202, expires: Instant = finalHeadExpiry(h.expiresAt), previous: String = lastLink,
                       kid: String = version): ByteArray {
            val header = CanonicalJson.bytes(JsonObject(linkedMapOf("alg" to JsonString("ES256"),
                "kid" to JsonString(kid), "typ" to JsonString(artefact.typ))))
            val payload = CanonicalJson.bytes(JsonObject(linkedMapOf(
                "profile_id" to JsonString(h.profileId), "run_id" to JsonString(h.runId),
                "sequence" to JsonInteger(sequence), "issued_at" to JsonString(h.expiresAt.toString()),
                "expires_at" to JsonString(expires.toString()),
                "previous_digest" to JsonString(java.security.MessageDigest.getInstance("SHA-256")
                    .digest(previous.toByteArray(Charsets.US_ASCII)).joinToString("") { "%02x".format(it.toInt() and 0xff) }))))
            val enc = Base64.getUrlEncoder().withoutPadding()
            return "${enc.encodeToString(header)}.${enc.encodeToString(payload)}".toByteArray(Charsets.US_ASCII)
        }
        world.now.set(h.expiresAt.plusNanos(250_000_000))
        for (bad in listOf(finalInput(expires = exactExpiry(h.expiresAt)), finalInput(sequence = 203),
            finalInput(previous = links[200]), finalInput(kid = "trusted-time-signer.other"), "arbitrary final bytes".toByteArray())) {
            refuses(KeyBrokerRefusalReason.WRONG_OPERATION) {
                prod.finalSign(producer.svid, artefact.keyId, version, definition.purpose, definition.domain, bad)
            }
        }
        val input = finalInput()
        val signed = prod.finalSign(producer.svid, artefact.keyId, version, definition.purpose, definition.domain, input)
        val enc = Base64.getUrlEncoder().withoutPadding()
        val finalCompact = String(input, Charsets.US_ASCII) + "." + enc.encodeToString(RunBootstrapJws.derToJose(signed.signature))
        val binding = requireNotNull(bootstrapBinding)
        val bootstrapBody = StrictJson.parse(RunBootstrapJws.verify(bootstrap, binding)).objectValue()
        val lastDigest = java.security.MessageDigest.getInstance("SHA-256").digest(lastLink.toByteArray(Charsets.US_ASCII))
            .joinToString("") { "%02x".format(it.toInt() and 0xff) }
        val verified = TimeAnchorJws.verify(finalCompact, bootstrapBody, binding, 201, lastDigest, endOfLinks)
        check(verified.sequence == 202L && verified.issuedAt == h.expiresAt && verified.expiresAt == finalHeadExpiry(h.expiresAt))
        refuses(KeyBrokerRefusalReason.WRONG_OPERATION) { mgr.acceptTimeChain(manager.svid, listOf(finalCompact)) }
        refuses(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS) {
            prod.sign(producer.svid, artefact.keyId, definition.purpose, definition.domain, "after-final".toByteArray())
        }
        refuses(KeyBrokerRefusalReason.MISSED_EXACT_TIME) {
            prod.finalSign(producer.svid, artefact.keyId, version, definition.purpose, definition.domain, input)
        }
        println("${tag}GENESIS_TRUSTED_TIME_FINAL_ANCHOR_ONLY_EXACT_REAL_TOKEN_SIGNED_THEN_SEALED=PASS")
    }
}
