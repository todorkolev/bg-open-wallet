package bg.openwallet.infra.keys

import java.io.DataInputStream
import java.io.DataOutputStream
import java.math.BigInteger
import java.net.InetSocketAddress
import java.nio.file.Path
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.time.Duration
import java.time.Instant
import java.util.Base64
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory

private fun testTlsContext(identity: IssuedWorkloadIdentity, root: X509Certificate): SSLContext {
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
    val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(keys, password) }
    val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(anchors) }
    return SSLContext.getInstance("TLSv1.3").apply { init(kmf.keyManagers, tmf.trustManagers, null) }
}

internal fun testDistinctFourEyesApprovalsAndCryptographicPins() {
    // Regression: left={alice}, right={alice, bob} MUST succeed because (alice, bob) are distinct.
    val overlappingDistinct = setOf(
        Approval("MAKER", "alice"),
        Approval("CHECKER", "alice"),
        Approval("CHECKER", "bob"),
    )
    check(hasDistinctFourEyesApprovals(overlappingDistinct, "MAKER", "CHECKER", "REVOKE", "evidence", "k1")) {
        "distinctApprovals falsely rejected left={alice}, right={alice, bob}"
    }
    val sameSubjectOnly = setOf(
        Approval("MAKER", "alice"),
        Approval("CHECKER", "alice"),
    )
    check(!hasDistinctFourEyesApprovals(sameSubjectOnly, "MAKER", "CHECKER", "REVOKE", "evidence", "k1")) {
        "distinctApprovals accepted identical single subject"
    }

    // Blank / control-character role and subject rejection.
    for (bad in listOf(
        { Approval("", "alice") },
        { Approval("   ", "alice") },
        { Approval("MAKER\n", "alice") },
        { Approval("MAKER", "") },
        { Approval("MAKER", "   ") },
        { Approval("MAKER", "alice\u0000") },
        { Approval("MAKER", "alice", "bad\nproof") },
    )) {
        val caught = runCatching(bad).exceptionOrNull()
        check(caught is IllegalArgumentException) { "invalid approval was not rejected: $caught" }
    }

    // Pinned operator public-key cryptographic verification.
    val gen = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }
    val aliceKey = gen.generateKeyPair()
    val bobKey = gen.generateKeyPair()
    val attackerKey = gen.generateKeyPair()
    val pins = mapOf("alice" to aliceKey.public, "bob" to bobKey.public)

    fun signApproval(
        subject: String,
        role: String,
        key: java.security.PrivateKey,
        action: String = "REVOKE",
        domain: String = "evidence",
        keyId: String = "k1",
    ): Approval {
        val sig = Signature.getInstance("SHA256withECDSA").apply {
            initSign(key)
            update(approvalSigningPayload(action, domain, keyId, role, subject))
        }.sign()
        return Approval(role, subject, Base64.getUrlEncoder().withoutPadding().encodeToString(sig))
    }

    // Unsigned approvals rejected when operator pins are configured.
    check(!hasDistinctFourEyesApprovals(overlappingDistinct, "MAKER", "CHECKER", "REVOKE", "evidence", "k1", pins)) {
        "unsigned approvals accepted when operator keys were pinned"
    }
    // Forged signature rejected.
    val forged = setOf(
        signApproval("alice", "MAKER", attackerKey.private),
        signApproval("bob", "CHECKER", bobKey.private),
    )
    check(!hasDistinctFourEyesApprovals(forged, "MAKER", "CHECKER", "REVOKE", "evidence", "k1", pins)) {
        "forged operator approval accepted"
    }
    // Wrong action / replay across actions rejected.
    val wrongAction = setOf(
        signApproval("alice", "MAKER", aliceKey.private, action = "ROTATE_ENVELOPE"),
        signApproval("bob", "CHECKER", bobKey.private, action = "REVOKE"),
    )
    check(!hasDistinctFourEyesApprovals(wrongAction, "MAKER", "CHECKER", "REVOKE", "evidence", "k1", pins)) {
        "cross-action approval replay accepted"
    }
    // Valid signed distinct approvals (including overlapping roles) accepted.
    val validSigned = setOf(
        signApproval("alice", "MAKER", aliceKey.private),
        signApproval("alice", "CHECKER", aliceKey.private),
        signApproval("bob", "CHECKER", bobKey.private),
    )
    check(hasDistinctFourEyesApprovals(validSigned, "MAKER", "CHECKER", "REVOKE", "evidence", "k1", pins)) {
        "valid cryptographically signed four-eyes approvals rejected"
    }
}

internal fun testSoftHsmTokenLowSEcdsaNormalization() {
    val order = BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)
    val halfOrder = order.shiftRight(1)

    fun toFixed32(value: BigInteger): ByteArray {
        val raw = value.toByteArray()
        val out = ByteArray(32)
        val srcPos = maxOf(0, raw.size - 32)
        val len = minOf(32, raw.size)
        System.arraycopy(raw, srcPos, out, 32 - len, len)
        return out
    }

    fun decodeDerRS(der: ByteArray): Pair<BigInteger, BigInteger> {
        check(der[0] == 0x30.toByte() && (der[1].toInt() and 0xff) == der.size - 2) { "invalid DER sequence" }
        check(der[2] == 0x02.toByte()) { "missing r INTEGER tag" }
        val rLen = der[3].toInt() and 0xff
        val r = BigInteger(der.copyOfRange(4, 4 + rLen))
        val sOff = 4 + rLen
        check(der[sOff] == 0x02.toByte()) { "missing s INTEGER tag" }
        val sLen = der[sOff + 1].toInt() and 0xff
        check(sOff + 2 + sLen == der.size) { "trailing DER bytes" }
        val s = BigInteger(der.copyOfRange(sOff + 2, sOff + 2 + sLen))
        return r to s
    }

    // 1. High-S raw signature is normalized to low-S valid DER and still verifies cryptographically.
    val kp = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    val payload = "high-s ecdsa normalization check".toByteArray()
    val derOrig = Signature.getInstance("SHA256withECDSA").apply {
        initSign(kp.private)
        update(payload)
    }.sign()
    val (rOrig, sOrig) = decodeDerRS(derOrig)
    val highS = if (sOrig > halfOrder) sOrig else order.subtract(sOrig)
    check(highS > halfOrder && highS < order) { "failed to construct high-S value" }
    val rawHighS = toFixed32(rOrig) + toFixed32(highS)
    val normalizedDer = SoftHsmToken.derEcdsa(rawHighS)
    val (rNorm, sNorm) = decodeDerRS(normalizedDer)
    check(rNorm == rOrig && sNorm == order.subtract(highS) && sNorm <= halfOrder) {
        "high-S was not normalized to low-S"
    }
    val verified = Signature.getInstance("SHA256withECDSA").apply {
        initVerify(kp.public)
        update(payload)
    }.verify(normalizedDer)
    check(verified) { "normalized low-S DER signature failed cryptographic verification" }

    // 2. Out-of-range components (0 or >= N) and wrong lengths are rejected.
    val validOne = toFixed32(BigInteger.ONE)
    val zero32 = ByteArray(32)
    val order32 = toFixed32(order)
    for (bad in listOf(
        zero32 + validOne,
        validOne + zero32,
        order32 + validOne,
        validOne + order32,
        ByteArray(63),
    )) {
        val caught = runCatching { SoftHsmToken.derEcdsa(bad) }.exceptionOrNull()
        check(caught is SecurityException) { "out-of-range ECDSA signature was not rejected: $caught" }
    }
}

internal fun testBrokerRpcPreReadAuthAndWrappedLimits(moduleRoot: Path) {
    val catalogue = KeyCatalogue.load(moduleRoot.resolve("catalogue.json"))
    val broker = TypedKeyBroker("rpc-hardening-run", catalogue)
    val issuer = broker.provisionStaticCatalogue()
    val now = Instant.now()
    val issue = { id: String ->
        issuer.issueTlsIdentity(WorkloadSvidLeafProfile(listOf(id), now.minus(Duration.ofMinutes(1)), now.plus(Duration.ofHours(1))))
    }
    val root = CertificateFactory.getInstance("X.509")
        .generateCertificate(issuer.trustRootDer().inputStream()) as X509Certificate
    val serverIdentity = issue("spiffe://bg-open-wallet.test/ops-keys")
    val evidenceIdentity = issue("spiffe://bg-open-wallet.test/ops-evidence")
    val wrongIdentity = issue("spiffe://bg-open-wallet.test/unrelated")

    val server = BrokerRpcServer(testTlsContext(serverIdentity, root), InetSocketAddress("127.0.0.1", 0), broker)
    val serverThread = Thread { runCatching { server.serve() } }
    serverThread.start()
    try {
        val addr = InetSocketAddress("127.0.0.1", server.localPort())
        val recordId = "syn-evidence-object-hardening_test"
        val recordPurpose = "SYNTHETIC_EVIDENCE_OBJECT_ENCRYPTION_AND_CRYPTO_ERASURE"

        // 1. Pre-read authorization on op 3 (wrap): unauthorized peer gets WRONG_IDENTITY BEFORE sending payload frames.
        (testTlsContext(wrongIdentity, root).socketFactory.createSocket() as SSLSocket).use { sock ->
            sock.enabledProtocols = arrayOf("TLSv1.3")
            sock.soTimeout = 3_000
            sock.connect(addr, 3_000)
            sock.startHandshake()
            val out = DataOutputStream(sock.outputStream)
            out.writeInt(0x42474b31)
            out.writeByte(3)
            out.writeUTF(recordId)
            out.writeUTF(recordPurpose)
            out.writeUTF("evidence")
            out.flush()
            val inp = DataInputStream(sock.inputStream)
            check(inp.readUnsignedByte() == 1 && inp.readUTF() == KeyBrokerRefusalReason.WRONG_IDENTITY.name) {
                "wrap did not refuse unauthorized peer before reading payload frames"
            }
        }

        // 2. Pre-read authorization on op 4 (unwrap): unauthorized peer gets WRONG_IDENTITY BEFORE sending ciphertext.
        (testTlsContext(wrongIdentity, root).socketFactory.createSocket() as SSLSocket).use { sock ->
            sock.enabledProtocols = arrayOf("TLSv1.3")
            sock.soTimeout = 3_000
            sock.connect(addr, 3_000)
            sock.startHandshake()
            val out = DataOutputStream(sock.outputStream)
            out.writeInt(0x42474b31)
            out.writeByte(4)
            out.writeUTF(recordId)
            out.writeUTF("$recordId.v1")
            out.flush()
            val inp = DataInputStream(sock.inputStream)
            check(inp.readUnsignedByte() == 1 && inp.readUTF() == KeyBrokerRefusalReason.WRONG_IDENTITY.name) {
                "unwrap did not refuse unauthorized peer before reading ciphertext frame"
            }
        }

        // 3. Oversized objectNonce (> 64 bytes) on op 4 is rejected immediately by frame bound.
        (testTlsContext(evidenceIdentity, root).socketFactory.createSocket() as SSLSocket).use { sock ->
            sock.enabledProtocols = arrayOf("TLSv1.3")
            sock.soTimeout = 3_000
            sock.connect(addr, 3_000)
            sock.startHandshake()
            val out = DataOutputStream(sock.outputStream)
            out.writeInt(0x42474b31)
            out.writeByte(4)
            out.writeUTF(recordId)
            out.writeUTF("$recordId.v1")
            out.writeInt(65) // exceeds MAX_NONCE_BYTES (64)
            out.flush()
            val first = try { sock.inputStream.read() } catch (_: Exception) { -1 }
            check(first == -1) { "oversized objectNonce frame was not rejected immediately" }
        }

        // 4. Oversized wrappedDek (> 1024 bytes) on op 4 is rejected immediately by frame bound.
        (testTlsContext(evidenceIdentity, root).socketFactory.createSocket() as SSLSocket).use { sock ->
            sock.enabledProtocols = arrayOf("TLSv1.3")
            sock.soTimeout = 3_000
            sock.connect(addr, 3_000)
            sock.startHandshake()
            val out = DataOutputStream(sock.outputStream)
            out.writeInt(0x42474b31)
            out.writeByte(4)
            out.writeUTF(recordId)
            out.writeUTF("$recordId.v1")
            out.writeInt(12); out.write(ByteArray(12)) // objectNonce
            out.writeInt(32); out.write(ByteArray(32)) // ciphertext
            out.writeInt(12); out.write(ByteArray(12)) // wrappingNonce
            out.writeInt(1025) // exceeds MAX_WRAPPED_DEK_BYTES (1024)
            out.flush()
            val first = try { sock.inputStream.read() } catch (_: Exception) { -1 }
            check(first == -1) { "oversized wrappedDek frame was not rejected immediately" }
        }

        // 5. Verify BootstrapCaServer chain count bound constant.
        check(CA_MAX_CERT_CHAIN_COUNT == 8) { "unexpected BootstrapCaServer cert chain cap: $CA_MAX_CERT_CHAIN_COUNT" }
    } finally {
        server.close()
        serverThread.join(5_000)
    }
}
