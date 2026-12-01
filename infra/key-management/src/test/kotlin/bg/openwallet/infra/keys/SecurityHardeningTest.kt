package bg.openwallet.infra.keys

import java.io.DataInputStream
import java.io.DataOutputStream
import java.math.BigInteger
import java.net.InetSocketAddress
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermission
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PublicKey
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory

internal class TestOperatorApprover(
    subjects: List<String> = listOf("maker", "checker", "custodian", "maker-1", "checker-1"),
) {
    private val keyPairs: Map<String, KeyPair> = run {
        val gen = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }
        subjects.associateWith { gen.generateKeyPair() }
    }
    private val counter = AtomicLong(0)

    val publicKeys: Map<String, PublicKey>
        get() = keyPairs.mapValues { it.value.public }

    fun sign(
        subject: String,
        role: String,
        action: String,
        domain: String,
        keyId: String,
        runId: String,
        keyVersionId: String,
        now: Instant = Instant.now(),
        ttlSeconds: Long = 300L,
        jti: String = "jti-${counter.incrementAndGet()}",
    ): Approval {
        val exp = now.epochSecond + ttlSeconds
        val key = keyPairs[subject] ?: error("unknown test operator: $subject")
        val sig = Signature.getInstance("SHA256withECDSA").apply {
            initSign(key.private)
            update(approvalSigningPayload(action, domain, keyId, role, subject, runId, keyVersionId, jti, exp))
        }.sign()
        return Approval(
            role = role,
            subject = subject,
            proof = Base64.getUrlEncoder().withoutPadding().encodeToString(sig),
            jti = jti,
            expiresAtEpochSecond = exp,
        )
    }

    fun makerChecker(
        action: String,
        domain: String,
        keyId: String,
        runId: String,
        keyVersionId: String,
        now: Instant = Instant.now(),
        makerSubject: String = "maker",
        checkerSubject: String = "checker",
    ): Set<Approval> = setOf(
        sign(makerSubject, "MAKER", action, domain, keyId, runId, keyVersionId, now),
        sign(checkerSubject, "CHECKER", action, domain, keyId, runId, keyVersionId, now),
    )

    fun custodianChecker(
        action: String,
        domain: String,
        keyId: String,
        runId: String,
        keyVersionId: String,
        now: Instant = Instant.now(),
        custodianSubject: String = "custodian",
        checkerSubject: String = "checker",
    ): Set<Approval> = setOf(
        sign(custodianSubject, "KEY_CUSTODIAN", action, domain, keyId, runId, keyVersionId, now),
        sign(checkerSubject, "CHECKER", action, domain, keyId, runId, keyVersionId, now),
    )
}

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
    val fixedNow = Instant.ofEpochSecond(1_800_000_000L)
    val runId = "run-hardening-1"
    val keyVersionId = "k1.ver1"

    // Blank / control-character role, subject, proof, jti, and negative expiry rejection.
    for (bad in listOf(
        { Approval("", "alice") },
        { Approval("   ", "alice") },
        { Approval("MAKER\n", "alice") },
        { Approval("MAKER", "") },
        { Approval("MAKER", "   ") },
        { Approval("MAKER", "alice\u0000") },
        { Approval("MAKER", "alice", "bad\nproof") },
        { Approval("MAKER", "alice", "", "bad\njti", fixedNow.epochSecond + 60) },
        { Approval("MAKER", "alice", "", "ok-jti", -1L) },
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
        boundRunId: String = runId,
        boundVersionId: String = keyVersionId,
        jti: String = "jti-$subject-$role",
        exp: Long = fixedNow.epochSecond + 300L,
    ): Approval {
        val sig = Signature.getInstance("SHA256withECDSA").apply {
            initSign(key)
            update(approvalSigningPayload(action, domain, keyId, role, subject, boundRunId, boundVersionId, jti, exp))
        }.sign()
        return Approval(role, subject, Base64.getUrlEncoder().withoutPadding().encodeToString(sig), jti, exp)
    }

    // 1. Fail CLOSED: empty operatorApprovalKeys MUST reject unsigned and signed approvals.
    val unsignedDistinct = setOf(
        Approval("MAKER", "alice", "", "u1", fixedNow.epochSecond + 300L),
        Approval("CHECKER", "bob", "", "u2", fixedNow.epochSecond + 300L),
    )
    check(
        !hasDistinctFourEyesApprovals(
            unsignedDistinct, "MAKER", "CHECKER", "REVOKE", "evidence", "k1",
            runId, keyVersionId, emptyMap(), fixedNow,
        )
    ) { "empty operatorApprovalKeys failed open on unsigned approvals" }

    val validPair = setOf(
        signApproval("alice", "MAKER", aliceKey.private, jti = "jti-a1"),
        signApproval("bob", "CHECKER", bobKey.private, jti = "jti-b1"),
    )
    check(
        !hasDistinctFourEyesApprovals(
            validPair, "MAKER", "CHECKER", "REVOKE", "evidence", "k1",
            runId, keyVersionId, emptyMap(), fixedNow,
        )
    ) { "empty operatorApprovalKeys failed open on signed approvals" }

    // 2. Unsigned approvals rejected when operator keys are pinned.
    check(
        !hasDistinctFourEyesApprovals(
            unsignedDistinct, "MAKER", "CHECKER", "REVOKE", "evidence", "k1",
            runId, keyVersionId, pins, fixedNow,
        )
    ) { "unsigned approvals accepted when operator keys were pinned" }

    // 3. Same-subject-only signed approvals rejected.
    val sameSubjectSigned = setOf(
        signApproval("alice", "MAKER", aliceKey.private, jti = "jti-same-1"),
        signApproval("alice", "CHECKER", aliceKey.private, jti = "jti-same-2"),
    )
    check(
        !hasDistinctFourEyesApprovals(
            sameSubjectSigned, "MAKER", "CHECKER", "REVOKE", "evidence", "k1",
            runId, keyVersionId, pins, fixedNow,
        )
    ) { "distinctApprovals accepted identical single subject" }

    // 4. Forged signature rejected.
    val forged = setOf(
        signApproval("alice", "MAKER", attackerKey.private, jti = "jti-f1"),
        signApproval("bob", "CHECKER", bobKey.private, jti = "jti-f2"),
    )
    check(
        !hasDistinctFourEyesApprovals(
            forged, "MAKER", "CHECKER", "REVOKE", "evidence", "k1",
            runId, keyVersionId, pins, fixedNow,
        )
    ) { "forged operator approval accepted" }

    // 5. Cross-action replay rejected.
    val wrongAction = setOf(
        signApproval("alice", "MAKER", aliceKey.private, action = "ROTATE_ENVELOPE", jti = "jti-wa1"),
        signApproval("bob", "CHECKER", bobKey.private, action = "REVOKE", jti = "jti-wa2"),
    )
    check(
        !hasDistinctFourEyesApprovals(
            wrongAction, "MAKER", "CHECKER", "REVOKE", "evidence", "k1",
            runId, keyVersionId, pins, fixedNow,
        )
    ) { "cross-action approval replay accepted" }

    // 6. Wrong runId rejected.
    val wrongRunId = setOf(
        signApproval("alice", "MAKER", aliceKey.private, boundRunId = "other-run", jti = "jti-wr1"),
        signApproval("bob", "CHECKER", bobKey.private, boundRunId = runId, jti = "jti-wr2"),
    )
    check(
        !hasDistinctFourEyesApprovals(
            wrongRunId, "MAKER", "CHECKER", "REVOKE", "evidence", "k1",
            runId, keyVersionId, pins, fixedNow,
        )
    ) { "wrong runId in signed approval accepted" }

    // 7. Wrong keyVersionId rejected.
    val wrongVersion = setOf(
        signApproval("alice", "MAKER", aliceKey.private, boundVersionId = "k1.ver2", jti = "jti-wv1"),
        signApproval("bob", "CHECKER", bobKey.private, boundVersionId = keyVersionId, jti = "jti-wv2"),
    )
    check(
        !hasDistinctFourEyesApprovals(
            wrongVersion, "MAKER", "CHECKER", "REVOKE", "evidence", "k1",
            runId, keyVersionId, pins, fixedNow,
        )
    ) { "wrong keyVersionId in signed approval accepted" }

    // 8. Expired approvals (exp == now and exp < now) and excessive TTL (> 3600s) rejected.
    for (badExp in listOf(
        fixedNow.epochSecond,
        fixedNow.epochSecond - 1L,
        fixedNow.epochSecond + MAX_APPROVAL_TTL_SECONDS + 1L,
    )) {
        val badExpiryPair = setOf(
            signApproval("alice", "MAKER", aliceKey.private, jti = "jti-exp-a-$badExp", exp = badExp),
            signApproval("bob", "CHECKER", bobKey.private, jti = "jti-exp-b-$badExp", exp = fixedNow.epochSecond + 300L),
        )
        check(
            !hasDistinctFourEyesApprovals(
                badExpiryPair, "MAKER", "CHECKER", "REVOKE", "evidence", "k1",
                runId, keyVersionId, pins, fixedNow,
            )
        ) { "invalid approval expiry ($badExp) was accepted" }
    }

    // 9. Blank jti or identical jti across the two operators rejected.
    val blankJti = setOf(
        signApproval("alice", "MAKER", aliceKey.private, jti = ""),
        signApproval("bob", "CHECKER", bobKey.private, jti = "jti-b-nonblank"),
    )
    check(
        !hasDistinctFourEyesApprovals(
            blankJti, "MAKER", "CHECKER", "REVOKE", "evidence", "k1",
            runId, keyVersionId, pins, fixedNow,
        )
    ) { "blank jti accepted" }

    val duplicateJti = setOf(
        signApproval("alice", "MAKER", aliceKey.private, jti = "same-jti"),
        signApproval("bob", "CHECKER", bobKey.private, jti = "same-jti"),
    )
    check(
        !hasDistinctFourEyesApprovals(
            duplicateJti, "MAKER", "CHECKER", "REVOKE", "evidence", "k1",
            runId, keyVersionId, pins, fixedNow,
        )
    ) { "duplicate jti across both operators accepted" }

    // 10. Valid signed distinct approvals (including overlapping roles left={alice}, right={alice, bob}) accepted once,
    //     and replaying the exact same accepted approval pair MUST be rejected!
    val replayTracker = ApprovalReplayTracker()
    val validSigned = setOf(
        signApproval("alice", "MAKER", aliceKey.private, jti = "jti-ok-1"),
        signApproval("alice", "CHECKER", aliceKey.private, jti = "jti-ok-2"),
        signApproval("bob", "CHECKER", bobKey.private, jti = "jti-ok-3"),
    )
    check(
        hasDistinctFourEyesApprovals(
            validSigned, "MAKER", "CHECKER", "REVOKE", "evidence", "k1",
            runId, keyVersionId, pins, fixedNow, replayTracker,
        )
    ) { "valid cryptographically signed four-eyes approvals rejected" }
    check(
        !hasDistinctFourEyesApprovals(
            validSigned, "MAKER", "CHECKER", "REVOKE", "evidence", "k1",
            runId, keyVersionId, pins, fixedNow.plusSeconds(1), replayTracker,
        )
    ) { "replayed signed four-eyes approval pair was accepted" }

    // 11. BrokerMain pinned operator approval keys file loader checks (0400/0600, regular non-symlink, non-empty, EC + Ed25519).
    val tempDir = Files.createTempDirectory("bgow-operator-keys-test-")
    try {
        val edKey = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
        val json = """{"alice":"${Base64.getEncoder().encodeToString(aliceKey.public.encoded)}","bob":"${Base64.getUrlEncoder().withoutPadding().encodeToString(edKey.public.encoded)}"}"""
        val valid0400 = tempDir.resolve("keys-0400.json")
        Files.writeString(valid0400, json)
        Files.setPosixFilePermissions(valid0400, setOf(PosixFilePermission.OWNER_READ))
        val loaded0400 = loadOperatorApprovalKeys(valid0400)
        check(loaded0400.keys == setOf("alice", "bob")) { "0400 operator keys did not load" }

        val valid0600 = tempDir.resolve("keys-0600.json")
        Files.writeString(valid0600, json)
        Files.setPosixFilePermissions(valid0600, setOf(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE))
        val loaded0600 = loadOperatorApprovalKeys(valid0600)
        check(loaded0600.keys == setOf("alice", "bob")) { "0600 operator keys did not load" }

        val worldReadable = tempDir.resolve("keys-0644.json")
        Files.writeString(worldReadable, json)
        Files.setPosixFilePermissions(
            worldReadable,
            setOf(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE, PosixFilePermission.OTHERS_READ),
        )
        check(runCatching { loadOperatorApprovalKeys(worldReadable) }.isFailure) { "0644 operator keys file was accepted" }

        val emptyJson = tempDir.resolve("keys-empty.json")
        Files.writeString(emptyJson, "{}")
        Files.setPosixFilePermissions(emptyJson, setOf(PosixFilePermission.OWNER_READ))
        check(runCatching { loadOperatorApprovalKeys(emptyJson) }.isFailure) { "empty operator keys object was accepted" }

        val link = tempDir.resolve("keys-link.json")
        Files.createSymbolicLink(link, valid0400)
        check(runCatching { loadOperatorApprovalKeys(link) }.isFailure) { "symlink operator keys file was accepted" }

        check(runCatching { loadOperatorApprovalKeys(tempDir.resolve("missing.json")) }.isFailure) {
            "missing operator keys file was accepted"
        }
    } finally {
        tempDir.toFile().deleteRecursively()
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
    val approver = TestOperatorApprover()
    val runId = "rpc-hardening-run"
    val broker = TypedKeyBroker(runId, catalogue, operatorApprovalKeys = approver.publicKeys)
    val issuer = broker.provisionStaticCatalogue()
    val now = Instant.now()
    val issue = { id: String ->
        issuer.issueTlsIdentity(WorkloadSvidLeafProfile(listOf(id), now.minus(Duration.ofMinutes(1)), now.plus(Duration.ofHours(1))))
    }
    val root = CertificateFactory.getInstance("X.509")
        .generateCertificate(issuer.trustRootDer().inputStream()) as X509Certificate
    val serverIdentity = issue("spiffe://bg-open-wallet.test/ops-keys")
    val evidenceIdentity = issue("spiffe://bg-open-wallet.test/ops-evidence")
    val verifierIdentity = issue("spiffe://bg-open-wallet.test/svc-verifier")
    val signerDefinition = requireNotNull(catalogue.static("supply-chain-tool-signer"))
    val signerIdentity = issue("spiffe://bg-open-wallet.test/${signerDefinition.serviceOwner.lowercase()}")
    val macDefinition = requireNotNull(catalogue.static("pid-provider-abca-mac"))
    val wrongIdentity = issue("spiffe://bg-open-wallet.test/unrelated")

    // Instantiate an agreement key so op 10 (decryptAgreement) targets an existing key.
    val agreementKey = "syn-verifier-response-ecdh-hardening_1"
    val agreementPurpose = "OPENID4VP_RESPONSE_DECRYPTION"
    broker.agreementPublic(
        verifierIdentity.svid,
        agreementKey,
        agreementPurpose,
        "verifier-response",
        "party-v".toByteArray(),
        setOf("A128GCM"),
    )

    val server = BrokerRpcServer(testTlsContext(serverIdentity, root), InetSocketAddress("127.0.0.1", 0), broker)
    val serverThread = Thread { runCatching { server.serve() } }
    serverThread.start()
    try {
        val addr = InetSocketAddress("127.0.0.1", server.localPort())
        val recordId = "syn-evidence-object-hardening_test"
        val recordPurpose = "SYNTHETIC_EVIDENCE_OBJECT_ENCRYPTION_AND_CRYPTO_ERASURE"

        fun expectPreReadRefusal(
            identity: IssuedWorkloadIdentity,
            expected: KeyBrokerRefusalReason,
            label: String,
            writeHeader: DataOutputStream.() -> Unit,
        ) {
            (testTlsContext(identity, root).socketFactory.createSocket() as SSLSocket).use { sock ->
                sock.enabledProtocols = arrayOf("TLSv1.3")
                sock.soTimeout = 3_000
                sock.connect(addr, 3_000)
                sock.startHandshake()
                val out = DataOutputStream(sock.outputStream)
                out.writeInt(0x42474b31)
                out.writeHeader()
                out.flush()
                val inp = DataInputStream(sock.inputStream)
                val status = inp.readUnsignedByte()
                val reason = inp.readUTF()
                check(status == 1 && reason == expected.name) {
                    "$label: expected $expected before payload read, got status=$status reason=$reason"
                }
            }
        }

        // 1. Pre-read authorization on op 3 (wrap): unauthorized peer gets WRONG_IDENTITY BEFORE sending payload frames.
        expectPreReadRefusal(wrongIdentity, KeyBrokerRefusalReason.WRONG_IDENTITY, "op 3 wrap") {
            writeByte(3)
            writeUTF(recordId)
            writeUTF(recordPurpose)
            writeUTF("evidence")
        }

        // 2. Pre-read authorization on op 4 (unwrap): unauthorized peer gets WRONG_IDENTITY BEFORE sending ciphertext.
        expectPreReadRefusal(wrongIdentity, KeyBrokerRefusalReason.WRONG_IDENTITY, "op 4 unwrap wrong identity") {
            writeByte(4)
            writeUTF(recordId)
            writeUTF("$recordId.v1")
        }

        // 3. Pre-read authorization on op 4 (unwrap): unknown logicalKeyId = "nonexistent" is refused BEFORE reading ciphertext.
        expectPreReadRefusal(wrongIdentity, KeyBrokerRefusalReason.UNKNOWN_KEY, "op 4 unwrap unknown key (wrong peer)") {
            writeByte(4)
            writeUTF("nonexistent")
            writeUTF("nonexistent.v1")
        }
        expectPreReadRefusal(evidenceIdentity, KeyBrokerRefusalReason.UNKNOWN_KEY, "op 4 unwrap unknown key (valid peer)") {
            writeByte(4)
            writeUTF("nonexistent")
            writeUTF("nonexistent.v1")
        }

        // 4. Pre-read authorization on ops 1 (sign), 2 (mac), 9 (agreementPublic), 10 (decryptAgreement), 28 (macLookup):
        //    unauthorized peer is refused BEFORE sending payload / partyV / compactJwe frames.
        expectPreReadRefusal(wrongIdentity, KeyBrokerRefusalReason.WRONG_IDENTITY, "op 1 sign") {
            writeByte(1)
            writeUTF(signerDefinition.keyId)
            writeUTF(signerDefinition.purpose)
            writeUTF(signerDefinition.domain)
        }
        expectPreReadRefusal(wrongIdentity, KeyBrokerRefusalReason.WRONG_IDENTITY, "op 2 mac") {
            writeByte(2)
            writeUTF(macDefinition.keyId)
            writeUTF(macDefinition.purpose)
            writeUTF(macDefinition.domain)
        }
        expectPreReadRefusal(wrongIdentity, KeyBrokerRefusalReason.WRONG_IDENTITY, "op 9 agreementPublic") {
            writeByte(9)
            writeUTF("syn-verifier-response-ecdh-unauth_1")
            writeUTF(agreementPurpose)
            writeUTF("verifier-response")
        }
        expectPreReadRefusal(wrongIdentity, KeyBrokerRefusalReason.WRONG_IDENTITY, "op 10 decryptAgreement") {
            writeByte(10)
            writeUTF(agreementKey)
            writeUTF(agreementPurpose)
            writeUTF("verifier-response")
        }
        expectPreReadRefusal(wrongIdentity, KeyBrokerRefusalReason.WRONG_IDENTITY, "op 28 macLookup") {
            writeByte(28)
            writeUTF(macDefinition.keyId)
            writeUTF(macDefinition.purpose)
            writeUTF(macDefinition.domain)
        }

        // 5. Op 9 rejects partyV > 1024 bytes immediately before allocating/buffering oversized frame.
        (testTlsContext(verifierIdentity, root).socketFactory.createSocket() as SSLSocket).use { sock ->
            sock.enabledProtocols = arrayOf("TLSv1.3")
            sock.soTimeout = 3_000
            sock.connect(addr, 3_000)
            sock.startHandshake()
            val out = DataOutputStream(sock.outputStream)
            out.writeInt(0x42474b31)
            out.writeByte(9)
            out.writeUTF("syn-verifier-response-ecdh-oversize_partyv")
            out.writeUTF(agreementPurpose)
            out.writeUTF("verifier-response")
            out.writeInt(1025) // exceeds MAX_PARTY_V_BYTES (1024)
            out.flush()
            val first = try { sock.inputStream.read() } catch (_: Exception) { -1 }
            check(first == -1) { "oversized partyV frame (> 1024 bytes) on op 9 was not rejected immediately" }
        }

        // 6. Oversized objectNonce (> 64 bytes) on op 4 is rejected immediately by frame bound.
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

        // 7. Oversized wrappedDek (> 1024 bytes) on op 4 is rejected immediately by frame bound.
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

        // 8. Live mTLS four-eyes revoke serialization & enforcement (jti + exp + proof + runId + keyVersionId).
        val signerClient = RemoteKeyBrokerClient(
            testTlsContext(signerIdentity, root),
            addr,
            "spiffe://bg-open-wallet.test/ops-keys",
        )
        val signerVersion = broker.signingPublicKeys(signerDefinition.keyId).keys.single()
        check(
            !signerClient.revoke(
                signerIdentity.svid,
                signerDefinition.keyId,
                signerDefinition.domain,
                setOf(Approval("MAKER", "maker"), Approval("CHECKER", "checker")),
            )
        ) { "unsigned revoke accepted over mTLS" }
        check(
            !signerClient.revoke(
                signerIdentity.svid,
                signerDefinition.keyId,
                signerDefinition.domain,
                approver.makerChecker("REVOKE", signerDefinition.domain, signerDefinition.keyId, "wrong-run", signerVersion),
            )
        ) { "wrong-runId revoke accepted over mTLS" }
        check(
            !signerClient.revoke(
                signerIdentity.svid,
                signerDefinition.keyId,
                signerDefinition.domain,
                approver.makerChecker("REVOKE", signerDefinition.domain, signerDefinition.keyId, runId, "wrong-version"),
            )
        ) { "wrong-versionId revoke accepted over mTLS" }
        val expiredNow = Instant.now().minusSeconds(600)
        check(
            !signerClient.revoke(
                signerIdentity.svid,
                signerDefinition.keyId,
                signerDefinition.domain,
                approver.makerChecker("REVOKE", signerDefinition.domain, signerDefinition.keyId, runId, signerVersion, expiredNow),
            )
        ) { "expired revoke accepted over mTLS" }
        check(
            signerClient.revoke(
                signerIdentity.svid,
                signerDefinition.keyId,
                signerDefinition.domain,
                approver.makerChecker("REVOKE", signerDefinition.domain, signerDefinition.keyId, runId, signerVersion),
            )
        ) { "valid cryptographically signed revoke failed over mTLS" }

        // 9. Verify BootstrapCaServer chain count bound constant.
        check(CA_MAX_CERT_CHAIN_COUNT == 8) { "unexpected BootstrapCaServer cert chain cap: $CA_MAX_CERT_CHAIN_COUNT" }
    } finally {
        server.close()
        serverThread.join(5_000)
    }
}

internal fun testPkcs11DestroyOrderingAndRpcCheckedException(moduleRoot: Path) {
    val catalogue = KeyCatalogue.load(moduleRoot.resolve("catalogue.json"))
    val definition = requireNotNull(catalogue.static("supply-chain-tool-signer"))
    val issuerBroker = TypedKeyBroker("infra-01-issuer", catalogue)
    val issuer = issuerBroker.provisionStaticCatalogue()
    val now = Instant.now()
    val root = CertificateFactory.getInstance("X.509")
        .generateCertificate(issuer.trustRootDer().inputStream()) as X509Certificate
    val ownerSpiffe = "spiffe://bg-open-wallet.test/${definition.serviceOwner.lowercase()}"
    val owner = issuer.issueTlsIdentity(
        WorkloadSvidLeafProfile(listOf(ownerSpiffe), now.minusSeconds(60), now.plusSeconds(3600)),
    )
    val approver = TestOperatorApprover()
    val keyPair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    val spki = keyPair.public.encoded
    val expectedVersion = definition.keyId + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(
        java.security.MessageDigest.getInstance("SHA-256").digest(spki),
    )

    var failDestroy = true
    var destroyAttempts = 0
    val fakeToken = object : SoftHsmToken() {
        override fun requireAbsent(keyId: String) {}
        override fun provisionP256(keyId: String): ByteArray = spki.clone()
        override fun destroyPrivateRetainingPublic(keyId: String) {
            destroyAttempts++
            if (failDestroy) {
                throw java.security.GeneralSecurityException("simulated C_DestroyObject PKCS11 failure")
            }
        }
        override fun close() {}
    }

    val stateRoot = Files.createTempDirectory("bgow-infra01-pkcs11-")
    try {
        Pkcs11KeyBroker(
            catalogue = catalogue,
            domain = definition.domain,
            token = fakeToken,
            trustRoot = root,
            runId = null,
            operatorApprovalKeys = approver.publicKeys,
            tokenStateRoot = stateRoot,
        ).use { pkcs11Broker ->
            pkcs11Broker.provisionStaticCatalogue()
            check(pkcs11Broker.status(definition.keyId) == KeyStatus.CURRENT) {
                "provisioned static key must start CURRENT"
            }
            val keyDigest = java.security.MessageDigest.getInstance("SHA-256")
                .digest(definition.keyId.toByteArray(Charsets.UTF_8))
                .joinToString("") { "%02x".format(it.toInt() and 0xff) }
            val stateFile = stateRoot.resolve(".bgow-static").resolve("$keyDigest.state")
            check(Files.readAllLines(stateFile).last() == KeyStatus.CURRENT.name) {
                "persisted static history must start CURRENT"
            }

            // 1. Failing destroyPrivateRetainingPublic must return AUTHENTICATION_FAILED refusal
            //    and MUST NOT prematurely mark status or persisted history DESTROYED.
            val failureApprovals = approver.custodianChecker(
                "DESTROY", definition.domain, definition.keyId, "", expectedVersion, now,
            )
            val refusal = runCatching {
                pkcs11Broker.destroy(owner.svid, definition.keyId, definition.domain, failureApprovals)
            }.exceptionOrNull() as? KeyBrokerRefusalException
            check(refusal?.reason == KeyBrokerRefusalReason.AUTHENTICATION_FAILED) {
                "destroy failure did not produce AUTHENTICATION_FAILED refusal: $refusal"
            }
            check(destroyAttempts == 1) { "expected one token destroy attempt, got $destroyAttempts" }
            check(pkcs11Broker.status(definition.keyId) == KeyStatus.CURRENT) {
                "static key was prematurely marked ${pkcs11Broker.status(definition.keyId)} after token destroy failure"
            }
            check(Files.readAllLines(stateFile).last() == KeyStatus.CURRENT.name) {
                "persisted static history was prematurely overwritten to ${Files.readAllLines(stateFile).last()}"
            }

            // 2. Subsequent retry once token succeeds marks status and persisted history DESTROYED.
            failDestroy = false
            val retryApprovals = approver.custodianChecker(
                "DESTROY", definition.domain, definition.keyId, "", expectedVersion, now,
            )
            check(pkcs11Broker.destroy(owner.svid, definition.keyId, definition.domain, retryApprovals)) {
                "destroy retry did not succeed after token recovered"
            }
            check(destroyAttempts == 2) { "expected second token destroy attempt, got $destroyAttempts" }
            check(pkcs11Broker.status(definition.keyId) == KeyStatus.DESTROYED) {
                "static key must be DESTROYED after successful token destroy"
            }
            check(Files.readAllLines(stateFile).last() == KeyStatus.DESTROYED.name) {
                "persisted static history must record DESTROYED after successful token destroy"
            }
        }

        // 3. BrokerRpcServer must catch checked exceptions from operations without crashing the listener.
        var throwChecked = true
        val serverIdentity = issuer.issueTlsIdentity(
            WorkloadSvidLeafProfile(listOf("spiffe://bg-open-wallet.test/ops-keys"), now.minusSeconds(60), now.plusSeconds(3600)),
        )
        val flakyOperations = object : OpaqueKeyOperations by issuerBroker {
            override fun status(keyId: String): KeyStatus? {
                if (throwChecked) throw java.security.GeneralSecurityException("simulated checked provider failure")
                return issuerBroker.status(keyId)
            }
        }
        val rpcServer = BrokerRpcServer(
            testTlsContext(serverIdentity, root),
            InetSocketAddress("127.0.0.1", 0),
            flakyOperations,
        )
        val serverThread = Thread { runCatching { rpcServer.serve() } }
        serverThread.start()
        try {
            val client = RemoteKeyBrokerClient(
                testTlsContext(owner, root),
                InetSocketAddress("127.0.0.1", rpcServer.localPort()),
                "spiffe://bg-open-wallet.test/ops-keys",
            )
            check(runCatching { client.status(definition.keyId) }.isFailure) {
                "checked exception from backend should fail the current RPC call"
            }
            throwChecked = false
            check(client.status(definition.keyId) == KeyStatus.CURRENT) {
                "BrokerRpcServer stopped serving after a checked exception on an earlier peer"
            }
        } finally {
            rpcServer.close()
            serverThread.join(5_000)
        }
    } finally {
        Files.walk(stateRoot).sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists)
    }
}

internal fun testRunBootstrapShortDerToJose() {
    // 30-byte r and 31-byte low-S s -> total DER length = 2 + (2 + 30) + (2 + 31) = 67 bytes (< 68).
    val rBytes = ByteArray(30) { index -> (index + 1).toByte() }
    val sBytes = ByteArray(31) { index -> (index + 1).toByte() }
    val der67 = byteArrayOf(0x30, (2 + rBytes.size + 2 + sBytes.size).toByte(), 0x02, rBytes.size.toByte()) +
        rBytes + byteArrayOf(0x02, sBytes.size.toByte()) + sBytes
    check(der67.size == 67) { "expected 67-byte DER fixture, got ${der67.size}" }
    val jose67 = RunBootstrapJws.derToJose(der67)
    check(jose67.size == 64) { "expected 64-byte JOSE signature, got ${jose67.size}" }
    val expected67 = ByteArray(2) + rBytes + ByteArray(1) + sBytes
    check(jose67.contentEquals(expected67)) { "67-byte DER did not convert to expected 64-byte P1363" }

    // Minimum valid 8-byte DER signature (r=1, s=1).
    val der8 = byteArrayOf(0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01)
    val jose8 = RunBootstrapJws.derToJose(der8)
    val expected8 = ByteArray(31) + byteArrayOf(1) + ByteArray(31) + byteArrayOf(1)
    check(jose8.contentEquals(expected8)) { "8-byte DER did not convert to expected 64-byte P1363" }

    // Malformed / truncated / mismatched-length DER must still be refused.
    for (bad in listOf(
        byteArrayOf(0x30, 0x05, 0x02, 0x01, 0x01, 0x02, 0x01),
        byteArrayOf(0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01),
        der67 + byteArrayOf(0x00),
    )) {
        check(runCatching { RunBootstrapJws.derToJose(bad) }.isFailure) {
            "malformed DER signature was accepted"
        }
    }
}

internal fun testRotateEnvelopeDoesNotBurnApprovalsBeforeDue(moduleRoot: Path) {
    val catalogue = KeyCatalogue.load(moduleRoot.resolve("catalogue.json"))
    val keyId = "syn-data-wallet-provider"
    val pattern = requireNotNull(catalogue.pattern(keyId))
    val ownerDef = StaticKeyDefinition(keyId, pattern.purpose, pattern.keyClass, pattern.serviceOwner, "wallet-data")
    val t0 = Instant.now()
    val wallClock = java.util.concurrent.atomic.AtomicReference(t0)
    val lifecycleClock = java.util.concurrent.atomic.AtomicReference(t0)
    val issuer = TypedKeyBroker("aud2-05-issuer", catalogue, clock = wallClock::get).provisionStaticCatalogue()
    val root = CertificateFactory.getInstance("X.509")
        .generateCertificate(issuer.trustRootDer().inputStream()) as X509Certificate
    val svid = issuer.issue(authorisedSpiffeId(ownerDef))
    val approver = TestOperatorApprover()
    val aesKeyGen = javax.crypto.KeyGenerator.getInstance("AES").apply { init(256) }
    val fakeToken = object : SoftHsmToken() {
        private val secrets = java.util.concurrent.ConcurrentHashMap<String, javax.crypto.SecretKey>()
        override fun requireAbsent(keyId: String) {
            check(!secrets.containsKey(keyId)) { "duplicate key: $keyId" }
        }
        override fun provisionSecret(keyId: String, hmac: Boolean) {
            secrets[keyId] = aesKeyGen.generateKey()
        }
        override fun encrypt(keyId: String, nonce: ByteArray, aad: ByteArray, plaintext: ByteArray): ByteArray {
            val cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(javax.crypto.Cipher.ENCRYPT_MODE, secrets.getValue(keyId), javax.crypto.spec.GCMParameterSpec(128, nonce))
            cipher.updateAAD(aad)
            return cipher.doFinal(plaintext)
        }
        override fun decrypt(keyId: String, nonce: ByteArray, aad: ByteArray, ciphertext: ByteArray): ByteArray {
            val cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(javax.crypto.Cipher.DECRYPT_MODE, secrets.getValue(keyId), javax.crypto.spec.GCMParameterSpec(128, nonce))
            cipher.updateAAD(aad)
            return cipher.doFinal(ciphertext)
        }
        override fun destroy(keyId: String) {
            secrets.remove(keyId)
        }
        override fun destroyIfPresent(keyId: String): Boolean = secrets.remove(keyId) != null
        override fun close() {}
    }

    val stateRoot = Files.createTempDirectory("bgow-aud2-05-rotate-")
    try {
        Pkcs11KeyBroker(
            catalogue = catalogue,
            domain = "wallet-data",
            token = fakeToken,
            trustRoot = root,
            clock = wallClock::get,
            lifecycleClock = lifecycleClock::get,
            runId = null,
            operatorApprovalKeys = approver.publicKeys,
            tokenStateRoot = stateRoot,
        ).use { broker ->
            val plaintext = "aud2-05-payload".toByteArray()
            val digest = java.security.MessageDigest.getInstance("SHA-256").digest(plaintext)
                .joinToString("") { "%02x".format(it.toInt() and 0xff) }
            val wrapped = broker.wrap(svid, keyId, pattern.purpose, "wallet-data", "aad".toByteArray(), plaintext.inputStream(), digest, 1024)

            // Move lifecycle clock to 60 seconds before ROTATION_DUE_AFTER (day 23).
            lifecycleClock.set(t0.plus(Duration.ofDays(23)).minusSeconds(60))

            // Same-actor / unapproved call before ROTATION_DUE_AFTER still refuses with MISSING_DISTINCT_APPROVAL.
            val unapprovedRefusal = runCatching {
                broker.rotateEnvelope(
                    svid, keyId, pattern.purpose, "wallet-data",
                    setOf(Approval("MAKER", "same"), Approval("CHECKER", "same")),
                )
            }.exceptionOrNull() as? KeyBrokerRefusalException
            check(unapprovedRefusal?.reason == KeyBrokerRefusalReason.MISSING_DISTINCT_APPROVAL) {
                "expected MISSING_DISTINCT_APPROVAL for invalid approvals, got $unapprovedRefusal"
            }

            // Valid approvals submitted too early must fail with ROTATION_NOT_DUE without burning their JTIs.
            val earlyApprovals = approver.makerChecker(
                "ROTATE_ENVELOPE", "wallet-data", keyId, "", wrapped.keyVersionId, wallClock.get(),
            )
            val earlyRefusal = runCatching {
                broker.rotateEnvelope(svid, keyId, pattern.purpose, "wallet-data", earlyApprovals)
            }.exceptionOrNull() as? KeyBrokerRefusalException
            check(earlyRefusal?.reason == KeyBrokerRefusalReason.ROTATION_NOT_DUE) {
                "expected ROTATION_NOT_DUE before day 23, got $earlyRefusal"
            }

            // Once ROTATION_DUE_AFTER is reached, the exact same approvals must still be accepted.
            wallClock.set(t0.plusSeconds(60))
            lifecycleClock.set(t0.plus(Duration.ofDays(23)))
            val rotatedVersion = broker.rotateEnvelope(svid, keyId, pattern.purpose, "wallet-data", earlyApprovals)
            check(rotatedVersion != wrapped.keyVersionId) { "rotation did not produce a new key version" }

            // Replaying those now-consumed approvals must be refused with MISSING_DISTINCT_APPROVAL.
            val replayRefusal = runCatching {
                broker.rotateEnvelope(svid, keyId, pattern.purpose, "wallet-data", earlyApprovals)
            }.exceptionOrNull() as? KeyBrokerRefusalException
            check(replayRefusal?.reason == KeyBrokerRefusalReason.MISSING_DISTINCT_APPROVAL) {
                "replayed consumed approvals were not refused with MISSING_DISTINCT_APPROVAL: $replayRefusal"
            }
        }
    } finally {
        Files.walk(stateRoot).sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists)
    }
}
