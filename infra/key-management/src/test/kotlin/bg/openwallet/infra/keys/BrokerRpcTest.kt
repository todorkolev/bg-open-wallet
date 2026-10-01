package bg.openwallet.infra.keys

import java.net.InetSocketAddress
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
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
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

internal fun testBrokerRpc(moduleRoot: Path) {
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
        val signed = client.sign(authorised.svid, definition.keyId, definition.purpose, definition.domain, payload)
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
