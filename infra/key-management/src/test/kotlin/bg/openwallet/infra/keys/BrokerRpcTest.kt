package bg.openwallet.infra.keys

import java.net.InetSocketAddress
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyFactory
import java.security.KeyStore
import java.security.MessageDigest
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.X509EncodedKeySpec
import java.time.Duration
import java.time.Instant
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory

private fun tlsContext(identity: IssuedWorkloadIdentity, root: X509Certificate): SSLContext {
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
    val keyManagers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply {
        init(keys, password)
    }
    val trustManagers = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
        init(anchors)
    }
    return SSLContext.getInstance("TLSv1.3").apply {
        init(keyManagers.keyManagers, trustManagers.trustManagers, null)
    }
}

/** The real broker's wire surface with only the MAC lookup replaced: what the server frames, the client must parse. */
private class MacLookupDouble(
    private val backend: OpaqueKeyOperations,
    private val answer: () -> List<ByteArray>,
) : OpaqueKeyOperations by backend {
    override fun macLookup(svid: WorkloadSvid, keyId: String, purpose: String, domain: String, payload: ByteArray) = answer()
}

/** Every dispatch arm and client call number of BrokerRpc.kt: unique, the same set on both sides, 1..N without a gap. */
private fun testBrokerOpcodeParity(moduleRoot: Path) {
    val source = Files.readString(moduleRoot.resolve("src/main/kotlin/bg/openwallet/infra/keys/BrokerRpc.kt"))
    val server = source.substring(source.indexOf("private fun handle("))
    val numbers = Regex("""\d+""")
    fun opcodes(pattern: Regex, text: String): List<Int> = pattern.findAll(text).flatMap { match ->
        numbers.findAll(match.groupValues[1]).map { it.value.toInt() }
    }.toList()
    val arms = opcodes(Regex("""(?m)^ {16}(\d+(?:, \d+)*) ->"""), server)
    val calls = opcodes(Regex("""call\(\s*(?:svid|null),\s*(\d+|if \([^()\n]*\) \d+ else \d+),"""), source)
    check(arms.size == arms.toSet().size) { "duplicate dispatch arm in $arms" }
    check(calls.size == calls.toSet().size) { "duplicate client call number in $calls" }
    check(arms.toSet() == calls.toSet()) { "server arms $arms differ from client calls $calls" }
    check(arms.toSet() == (1..arms.size).toSet()) { "dispatch arms have a gap: ${arms.sorted()}" }
    check(28 in arms && Regex("28 ->[\\s\\S]*?operations\\.macLookup").containsMatchIn(source)) { "macLookup is opcode 28" }
}

internal fun testBrokerRpc(moduleRoot: Path) {
    testBrokerOpcodeParity(moduleRoot)
    val catalogue = KeyCatalogue.load(moduleRoot.resolve("catalogue.json"))
    val broker = TypedKeyBroker("rpc-test-run", catalogue)
    val issuer = broker.provisionStaticCatalogue()
    val now = Instant.now()
    val profile = { id: String ->
        issuer.issueTlsIdentity(WorkloadSvidLeafProfile(listOf(id), now.minus(Duration.ofMinutes(1)), now.plus(Duration.ofHours(1))))
    }
    val root = CertificateFactory.getInstance("X.509")
        .generateCertificate(issuer.trustRootDer().inputStream()) as X509Certificate
    val serverId = "spiffe://bg-open-wallet.test/ops-keys"
    val serverIdentity = profile(serverId)
    val definition = requireNotNull(catalogue.static("supply-chain-tool-signer"))
    val authorisedId = "spiffe://bg-open-wallet.test/${definition.serviceOwner.lowercase()}"
    val authorised = profile(authorisedId)
    val wrong = profile("spiffe://bg-open-wallet.test/unrelated")
    val listener = BrokerRpcServer(tlsContext(serverIdentity, root), InetSocketAddress("127.0.0.1", 0), broker)
    val failure = AtomicReference<Throwable?>()
    val thread = Thread {
        try { listener.serve() } catch (caught: Throwable) { failure.set(caught) }
    }
    thread.start()
    try {
        val address = InetSocketAddress("127.0.0.1", listener.localPort())
        val client = RemoteKeyBrokerClient(tlsContext(authorised, root), address, serverId)
        val payload = "opaque-key-id over mutual TLS".toByteArray()
        val stalled = tlsContext(authorised, root).socketFactory.createSocket() as SSLSocket
        val signed = stalled.use {
            stalled.connect(address)
            stalled.soTimeout = 3_000
            stalled.startHandshake()
            // Leave the first connection waiting for its RPC request while a second peer completes one.
            CompletableFuture.supplyAsync {
                client.sign(authorised.svid, definition.keyId, definition.purpose, definition.domain, payload)
            }.get(3, TimeUnit.SECONDS)
        }
        println("PROOF a stalled authenticated broker connection does not block another peer")
        // Total request deadline: a peer that sends a partial request and then stalls (each server
        // read well inside its 10 s soTimeout would otherwise keep the admission slot) is closed
        // when the whole-exchange deadline expires, not after the per-read timeout.
        val deadlineListener = BrokerRpcServer(tlsContext(serverIdentity, root), InetSocketAddress("127.0.0.1", 0),
            broker, requestDeadlineMillis = 1_500)
        val deadlineThread = Thread { runCatching { deadlineListener.serve() } }.apply { start() }
        try {
            val drip = tlsContext(authorised, root).socketFactory.createSocket() as SSLSocket
            drip.use {
                it.connect(InetSocketAddress("127.0.0.1", deadlineListener.localPort()))
                it.soTimeout = 6_000
                it.startHandshake()
                val started = System.nanoTime()
                it.outputStream.write(byteArrayOf(0, 0))
                it.outputStream.flush()
                val outcome = runCatching { it.inputStream.read() }
                val elapsed = Duration.ofNanos(System.nanoTime() - started)
                check(outcome.exceptionOrNull() !is java.net.SocketTimeoutException) {
                    "a stalled partial broker request outlived the total request deadline"
                }
                check(outcome.isFailure || outcome.getOrNull() == -1) { "a stalled partial request got a response" }
                check(elapsed < Duration.ofMillis(4_500)) { "the total request deadline was not enforced ($elapsed)" }
            }
            check(runCatching {
                BrokerRpcServer(tlsContext(serverIdentity, root), InetSocketAddress("127.0.0.1", 0), broker,
                    requestDeadlineMillis = RPC_REQUEST_DEADLINE_MILLIS + 1).close()
            }.isFailure) { "a broker request deadline above the bound was accepted" }
        } finally {
            deadlineListener.close()
            deadlineThread.join(5_000)
        }
        println("PROOF a stalled partial broker request is closed at the total request deadline")
        val verifier = Signature.getInstance("SHA256withECDSA")
        verifier.initVerify(KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(signed.publicKeySpki)))
        verifier.update(payload)
        check(verifier.verify(signed.signature)) { "mTLS broker sign/verify" }
        val wrongClient = RemoteKeyBrokerClient(tlsContext(wrong, root), address, serverId)
        val refusal = runCatching {
            wrongClient.sign(wrong.svid, definition.keyId, definition.purpose, definition.domain, payload)
        }.exceptionOrNull() as? KeyBrokerRefusalException
        check(refusal?.reason == KeyBrokerRefusalReason.WRONG_IDENTITY) { "wrong workload accepted" }
        check(runCatching {
            client.sign(wrong.svid, definition.keyId, definition.purpose, definition.domain, payload)
        }.isFailure) { "caller SVID was not bound to its TLS certificate" }
        // Op 29 exists only on the temporal broker: the in-process backend refuses it with a typed reason and signs nothing.
        val manager = profile("spiffe://bg-open-wallet.test/ops-platform")
        val certificate = runCatching {
            RemoteKeyBrokerClient(tlsContext(manager, root), address, serverId)
                .signRunCertificate(manager.svid, "status-root-ca", ByteArray(91), ByteArray(64))
        }.exceptionOrNull() as? KeyBrokerRefusalException
        check(certificate?.reason == KeyBrokerRefusalReason.WRONG_OPERATION) { "op 29 reached a non-temporal backend" }

        val macDefinition = requireNotNull(catalogue.static("pid-provider-abca-mac"))
        val macIdentity = profile("spiffe://bg-open-wallet.test/svc-pid")
        val macClient = RemoteKeyBrokerClient(tlsContext(macIdentity, root), address, serverId)
        val mac = macClient.mac(macIdentity.svid, macDefinition.keyId, macDefinition.purpose,
            macDefinition.domain, payload)
        check(mac.size == 32 && mac.contentEquals(
            macClient.mac(macIdentity.svid, macDefinition.keyId, macDefinition.purpose,
                macDefinition.domain, payload))) { "mTLS broker MAC was unstable" }
        val wrongMacPurpose = runCatching {
            macClient.mac(macIdentity.svid, macDefinition.keyId, "WRONG_PURPOSE", macDefinition.domain, payload)
        }.exceptionOrNull() as? KeyBrokerRefusalException
        check(wrongMacPurpose?.reason == KeyBrokerRefusalReason.WRONG_PURPOSE)

        // macLookup (opcode 28): the lookup form of mac, same transport, a bounded list of one or two 32-octet tags.
        val noLookup = runCatching {
            macClient.macLookup(macIdentity.svid, macDefinition.keyId, macDefinition.purpose, macDefinition.domain, payload)
        }.exceptionOrNull() as? KeyBrokerRefusalException
        check(noLookup?.reason == KeyBrokerRefusalReason.WRONG_OPERATION) { "the in-process backend has no MAC-30 ring" }
        val answer = AtomicReference<() -> List<ByteArray>>({ listOf(ByteArray(32) { 1 }, ByteArray(32) { 2 }) })
        val lookupListener = BrokerRpcServer(tlsContext(serverIdentity, root), InetSocketAddress("127.0.0.1", 0),
            MacLookupDouble(broker) { answer.get()() })
        val lookupThread = Thread { runCatching { lookupListener.serve() } }
        lookupThread.start()
        try {
            val lookupClient = RemoteKeyBrokerClient(tlsContext(macIdentity, root),
                InetSocketAddress("127.0.0.1", lookupListener.localPort()), serverId)
            fun lookup() = lookupClient.macLookup(macIdentity.svid, macDefinition.keyId, macDefinition.purpose,
                macDefinition.domain, payload)
            check(lookup().map { it.toList() } == listOf(ByteArray(32) { 1 }.toList(), ByteArray(32) { 2 }.toList())) {
                "current tag first, then the predecessor's"
            }
            answer.set { listOf(ByteArray(32) { 3 }) }
            check(lookup().map { it.toList() } == listOf(ByteArray(32) { 3 }.toList())) { "a single tag" }
            answer.set { listOf(ByteArray(32), ByteArray(32), ByteArray(32)) }
            check(runCatching { lookup() }.isFailure) { "a third tag crossed the wire" }
            answer.set { listOf(ByteArray(31)) }
            check(runCatching { lookup() }.isFailure) { "a short tag crossed the wire" }
            answer.set { emptyList() }
            check(runCatching { lookup() }.isFailure) { "an empty lookup crossed the wire" }
            answer.set { throw KeyBrokerRefusalException(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS) }
            check((runCatching { lookup() }.exceptionOrNull() as? KeyBrokerRefusalException)?.reason ==
                KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS) { "a refusal keeps its typed reason and returns no tag" }
        } finally {
            lookupListener.close()
            lookupThread.join(5_000)
        }

        val evidenceIdentity = profile("spiffe://bg-open-wallet.test/ops-evidence")
        val evidenceClient = RemoteKeyBrokerClient(tlsContext(evidenceIdentity, root), address, serverId)
        val recordId = "syn-evidence-object-rpc_test"
        val recordPurpose = "SYNTHETIC_EVIDENCE_OBJECT_ENCRYPTION_AND_CRYPTO_ERASURE"
        val aad = "rpc evidence aad".toByteArray()
        val digest = MessageDigest.getInstance("SHA-256").digest(payload)
            .joinToString("") { "%02x".format(it.toInt() and 0xff) }
        val wrapped = evidenceClient.wrap(evidenceIdentity.svid, recordId, recordPurpose, "evidence",
            aad, payload.inputStream(), digest, 1024)
        // The in-process test backend returns its DEK only AES-GCM-wrapped (256-bit key + 128-bit tag, so it
        // can never be the raw 32-byte key) and authenticated; the deployed SoftHSM broker's no-DEK wire
        // shape is asserted live by runtime_smoke.py --focus typed_ops.
        check(wrapped.logicalKeyId == recordId && wrapped.objectNonce.size == 12 &&
            wrapped.ciphertext.size == payload.size + 16) { "remote wrapped object framing" }
        check(wrapped.wrappedDek.size == 32 + 16 && wrapped.wrappingNonce.size == 12) { "remote DEK escaped unwrapped" }
        val flippedDek = wrapped.wrappedDek.also { it[0] = (it[0].toInt() xor 1).toByte() }
        check(runCatching {
            evidenceClient.unwrap(evidenceIdentity.svid, OpaqueWrappedObject(wrapped.logicalKeyId,
                wrapped.keyVersionId, wrapped.objectNonce, wrapped.ciphertext, wrapped.wrappingNonce, flippedDek),
                recordPurpose, "evidence", aad, 1024)
        }.exceptionOrNull().let { (it as? KeyBrokerRefusalException)?.reason ==
            KeyBrokerRefusalReason.AUTHENTICATION_FAILED }) { "a changed wrapped DEK was accepted" }
        check(evidenceClient.unwrap(evidenceIdentity.svid, wrapped, recordPurpose, "evidence", aad, 1024)
            .contentEquals(payload)) { "mTLS broker decrypt failed" }
        val altered = wrapped.ciphertext.also { it[it.lastIndex] = (it.last().toInt() xor 1).toByte() }
        val tampered = OpaqueWrappedObject(wrapped.logicalKeyId, wrapped.keyVersionId,
            wrapped.objectNonce, altered, wrapped.wrappingNonce, wrapped.wrappedDek)
        val wrongTag = runCatching {
            evidenceClient.unwrap(evidenceIdentity.svid, tampered, recordPurpose, "evidence", aad, 1024)
        }.exceptionOrNull() as? KeyBrokerRefusalException
        check(wrongTag?.reason == KeyBrokerRefusalReason.AUTHENTICATION_FAILED)
    } finally {
        listener.close()
        thread.join(5_000)
    }
    check(!thread.isAlive && failure.get() == null) { "mTLS broker listener failed: ${failure.get()}" }
}
