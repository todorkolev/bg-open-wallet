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

    /** The role pin of each test operator, derived from its subject name (maker*, checker*, custodian*). */
    val roles: Map<String, Set<String>>
        get() = keyPairs.keys.associateWith { subject ->
            when {
                subject.startsWith("maker") -> setOf("MAKER")
                subject.startsWith("checker") -> setOf("CHECKER")
                subject.startsWith("custodian") -> setOf("KEY_CUSTODIAN")
                else -> error("test operator $subject has no role pin")
            }
        }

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

    // 10b. Role pinning: a subject may assert only the roles pinned to it, and a pin set that
    //      maps one public key to two subjects fails closed.
    val rolePins = mapOf("alice" to setOf("MAKER"), "bob" to setOf("CHECKER"))
    check(
        hasDistinctFourEyesApprovals(
            setOf(
                signApproval("alice", "MAKER", aliceKey.private, jti = "jti-role-ok-a"),
                signApproval("bob", "CHECKER", bobKey.private, jti = "jti-role-ok-b"),
            ),
            "MAKER", "CHECKER", "REVOKE", "evidence", "k1",
            runId, keyVersionId, pins, fixedNow, operatorApprovalRoles = rolePins,
        )
    ) { "role-pinned valid maker/checker pair rejected" }
    check(
        !hasDistinctFourEyesApprovals(
            setOf(
                signApproval("alice", "CHECKER", aliceKey.private, jti = "jti-role-bad-a"),
                signApproval("bob", "MAKER", bobKey.private, jti = "jti-role-bad-b"),
            ),
            "MAKER", "CHECKER", "REVOKE", "evidence", "k1",
            runId, keyVersionId, pins, fixedNow, operatorApprovalRoles = rolePins,
        )
    ) { "validly signed proofs for non-pinned roles were accepted" }
    check(
        !hasDistinctFourEyesApprovals(
            setOf(
                signApproval("alice", "MAKER", aliceKey.private, jti = "jti-role-missing-a"),
                signApproval("bob", "CHECKER", bobKey.private, jti = "jti-role-missing-b"),
            ),
            "MAKER", "CHECKER", "REVOKE", "evidence", "k1",
            runId, keyVersionId, pins, fixedNow, operatorApprovalRoles = mapOf("alice" to setOf("MAKER")),
        )
    ) { "a subject without a role pin satisfied a four-eyes role" }
    check(
        !hasDistinctFourEyesApprovals(
            setOf(
                signApproval("alice", "MAKER", aliceKey.private, jti = "jti-dupkey-a"),
                signApproval("mallory", "CHECKER", aliceKey.private, jti = "jti-dupkey-m"),
            ),
            "MAKER", "CHECKER", "REVOKE", "evidence", "k1",
            runId, keyVersionId, mapOf("alice" to aliceKey.public, "mallory" to aliceKey.public), fixedNow,
        )
    ) { "one private key satisfied both halves of four-eyes via two subjects" }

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

        // 11a. Kubernetes secret volume: mode 0440 (fsGroup) and the atomic-writer projection
        //      (dir/name -> ..data/name, dir/..data -> ..<timestamp>) load; escapes are refused.
        val valid0440 = tempDir.resolve("keys-0440.json")
        Files.writeString(valid0440, json)
        Files.setPosixFilePermissions(valid0440, setOf(PosixFilePermission.OWNER_READ, PosixFilePermission.GROUP_READ))
        check(loadOperatorApprovalKeys(valid0440).keys == setOf("alice", "bob")) { "0440 operator keys did not load" }
        val groupWritable = tempDir.resolve("keys-0460.json")
        Files.writeString(groupWritable, json)
        Files.setPosixFilePermissions(groupWritable,
            setOf(PosixFilePermission.OWNER_READ, PosixFilePermission.GROUP_READ, PosixFilePermission.GROUP_WRITE))
        check(runCatching { loadOperatorApprovalKeys(groupWritable) }.isFailure) { "0460 operator keys file was accepted" }
        val mount = Files.createDirectory(tempDir.resolve("secret-mount"))
        val generation = Files.createDirectory(mount.resolve("..2026_12_02_00_00_00.000000001"))
        val projected = generation.resolve("operator-keys.json")
        Files.writeString(projected, json)
        Files.setPosixFilePermissions(projected, setOf(PosixFilePermission.OWNER_READ, PosixFilePermission.GROUP_READ))
        Files.createSymbolicLink(mount.resolve("..data"), Path.of(generation.fileName.toString()))
        Files.createSymbolicLink(mount.resolve("operator-keys.json"), Path.of("..data", "operator-keys.json"))
        check(loadOperatorApprovalKeys(mount.resolve("operator-keys.json")).keys == setOf("alice", "bob")) {
            "Kubernetes atomic-writer projected operator keys did not load"
        }
        Files.createSymbolicLink(mount.resolve("escape.json"), valid0400)
        check(runCatching { loadOperatorApprovalKeys(mount.resolve("escape.json")) }.isFailure) {
            "a symlink outside the atomic-writer layout was accepted"
        }
        val outside = Files.createDirectory(tempDir.resolve("..outside"))
        val outsideFile = outside.resolve("keys.json")
        Files.writeString(outsideFile, json)
        Files.setPosixFilePermissions(outsideFile, setOf(PosixFilePermission.OWNER_READ))
        val hijacked = Files.createDirectory(tempDir.resolve("hijacked-mount"))
        Files.createSymbolicLink(hijacked.resolve("..data"), Path.of("..", "..outside"))
        Files.createSymbolicLink(hijacked.resolve("keys.json"), Path.of("..data", "keys.json"))
        check(runCatching { loadOperatorApprovalKeys(hijacked.resolve("keys.json")) }.isFailure) {
            "an atomic-writer ..data link escaping its mount directory was accepted"
        }

        // 11b. PKCS#11 module/slot selection is configuration; SoftHSM is the default only outside production.
        val softDefault = SoftHsmToken.ModuleSelection.resolve(mapOf(), "run-domain")
        check(softDefault.library() == SoftHsmToken.SOFTHSM_MODULE && softDefault.slotIndex() == -1 &&
            softDefault.tokenLabel() == "run-domain") { "non-production default is not the pinned SoftHSM module" }
        val vendorSha = "ab".repeat(32)
        val cloudHsm = SoftHsmToken.ModuleSelection.resolve(mapOf(
            "BGOW_ENVIRONMENT" to "production",
            "BGOW_PKCS11_LIBRARY" to "/opt/cloudhsm/lib/libcloudhsm_pkcs11.so",
            "BGOW_PKCS11_LIBRARY_SHA256" to vendorSha,
            "BGOW_PKCS11_SLOT" to "0",
            "BGOW_PKCS11_TOKEN_LABEL" to "hsm1",
        ), "run-domain")
        check(cloudHsm.library() == Path.of("/opt/cloudhsm/lib/libcloudhsm_pkcs11.so") && cloudHsm.slotIndex() == 0 &&
            cloudHsm.tokenLabel() == "hsm1" && cloudHsm.librarySha256() == vendorSha) { "configured vendor module not selected" }
        val fakeSoftHsm = Files.writeString(tempDir.resolve("libsofthsm2.so"), "inert test file")
        val aliasedLibrary = Files.createSymbolicLink(tempDir.resolve("libvendor.so"), fakeSoftHsm)
        for ((expected, selection) in listOf(
            "SoftHSM is prohibited" to mapOf(
                "BGOW_ENVIRONMENT" to "production",
                "BGOW_PKCS11_LIBRARY" to "/opt/cloudhsm/lib/libcloudhsm_pkcs11.so",
                "BGOW_PKCS11_LIBRARY_SHA256" to SoftHsmToken.SOFTHSM_MODULE_SHA256,
            ),
            "outside the production allowlist" to mapOf(
                "BGOW_ENVIRONMENT" to "production",
                "BGOW_PKCS11_LIBRARY" to "/tmp/anything.so",
                "BGOW_PKCS11_LIBRARY_SHA256" to vendorSha,
            ),
            "required in production" to mapOf("BGOW_ENVIRONMENT" to "Production"),
            "SoftHSM is prohibited" to mapOf(
                "BGOW_HSM_FORBID_SOFTHSM" to "true",
                "BGOW_PKCS11_LIBRARY" to aliasedLibrary.toString(),
                "BGOW_PKCS11_LIBRARY_SHA256" to vendorSha,
            ),
        )) {
            val failure = runCatching { SoftHsmToken.ModuleSelection.resolve(selection, "run-domain") }.exceptionOrNull()
            check(failure is SecurityException && failure.message.orEmpty().contains(expected)) {
                "Expected PKCS#11 selection to refuse with '$expected', got $failure"
            }
        }
        for (refused in listOf(
            mapOf("BGOW_ENVIRONMENT" to "production"),
            mapOf("BGOW_ENVIRONMENT" to "production", "BGOW_PKCS11_LIBRARY" to "/usr/lib/softhsm/libsofthsm2.so"),
            mapOf("BGOW_ENVIRONMENT" to "production", "BGOW_PKCS11_LIBRARY" to "/opt/x/libSoftHSM2.so",
                "BGOW_PKCS11_LIBRARY_SHA256" to vendorSha),
            mapOf("BGOW_PKCS11_LIBRARY" to "/opt/cloudhsm/lib/libcloudhsm_pkcs11.so"),
            mapOf("BGOW_PKCS11_LIBRARY" to "/opt/cloudhsm/lib/libcloudhsm_pkcs11.so", "BGOW_PKCS11_LIBRARY_SHA256" to "AB".repeat(32)),
            mapOf("BGOW_PKCS11_LIBRARY" to "relative/lib.so", "BGOW_PKCS11_LIBRARY_SHA256" to vendorSha),
            mapOf("BGOW_PKCS11_LIBRARY" to "/opt/../usr/lib/x.so", "BGOW_PKCS11_LIBRARY_SHA256" to vendorSha),
            mapOf("BGOW_PKCS11_SLOT" to "-1"),
            mapOf("BGOW_PKCS11_SLOT" to "01"),
            mapOf("BGOW_PKCS11_SLOT" to "99999"),
            mapOf("BGOW_PKCS11_TOKEN_LABEL" to "x".repeat(33)),
            // BGOW_HSM_FORBID_SOFTHSM=true (rendered by the chart on every HSM pod) refuses SoftHSM
            // and an absent library even outside production; a malformed flag refuses the start.
            mapOf("BGOW_HSM_FORBID_SOFTHSM" to "true"),
            mapOf("BGOW_HSM_FORBID_SOFTHSM" to "true", "BGOW_PKCS11_LIBRARY" to "/usr/lib/softhsm/libsofthsm2.so"),
            mapOf("BGOW_HSM_FORBID_SOFTHSM" to "true", "BGOW_PKCS11_LIBRARY" to "/opt/x/libSoftHSM2.so",
                "BGOW_PKCS11_LIBRARY_SHA256" to vendorSha),
            mapOf("BGOW_ENVIRONMENT" to "staging", "BGOW_HSM_FORBID_SOFTHSM" to "true"),
            mapOf("BGOW_HSM_FORBID_SOFTHSM" to "TRUE"),
            mapOf("BGOW_HSM_FORBID_SOFTHSM" to "1"),
            mapOf("BGOW_HSM_FORBID_SOFTHSM" to ""),
            mapOf("BGOW_HSM_FORBID_SOFTHSM" to "yes", "BGOW_PKCS11_LIBRARY" to "/opt/cloudhsm/lib/libcloudhsm_pkcs11.so",
                "BGOW_PKCS11_LIBRARY_SHA256" to vendorSha),
            mapOf("BGOW_ENVIRONMENT" to "production", "BGOW_HSM_FORBID_SOFTHSM" to "false",
                "BGOW_PKCS11_LIBRARY" to "/usr/lib/softhsm/libsofthsm2.so"),
        )) {
            check(runCatching { SoftHsmToken.ModuleSelection.resolve(refused, "run-domain") }.exceptionOrNull() is SecurityException) {
                "PKCS#11 module selection accepted $refused"
            }
        }
        val forbiddenVendor = SoftHsmToken.ModuleSelection.resolve(mapOf(
            "BGOW_HSM_FORBID_SOFTHSM" to "true",
            "BGOW_PKCS11_LIBRARY" to "/opt/cloudhsm/lib/libcloudhsm_pkcs11.so",
            "BGOW_PKCS11_LIBRARY_SHA256" to vendorSha,
        ), "run-domain")
        check(forbiddenVendor.library() == Path.of("/opt/cloudhsm/lib/libcloudhsm_pkcs11.so")) {
            "BGOW_HSM_FORBID_SOFTHSM=true refused a certified vendor module"
        }
        check(SoftHsmToken.ModuleSelection.resolve(mapOf("BGOW_HSM_FORBID_SOFTHSM" to "false"), "run-domain").library() ==
            SoftHsmToken.SOFTHSM_MODULE) { "BGOW_HSM_FORBID_SOFTHSM=false outside production must keep the SoftHSM default" }

        // 11c. SPIFFE trust domain: configured, defaulted only outside production, validated.
        check(SpiffeTrustDomain.resolve(mapOf()) == SpiffeTrustDomain.DEFAULT) { "non-production trust domain default" }
        check(SpiffeTrustDomain.resolve(mapOf("BGOW_ENVIRONMENT" to "production",
            "BGOW_SPIFFE_TRUST_DOMAIN" to "prod.bgow.eudi.bg")) == "prod.bgow.eudi.bg") { "configured trust domain ignored" }
        for (refused in listOf(
            mapOf("BGOW_ENVIRONMENT" to "production"),
            mapOf("BGOW_SPIFFE_TRUST_DOMAIN" to "Prod.Example"),
            mapOf("BGOW_SPIFFE_TRUST_DOMAIN" to "a/b"),
            mapOf("BGOW_SPIFFE_TRUST_DOMAIN" to "-bad.example"),
        )) {
            check(runCatching { SpiffeTrustDomain.resolve(refused) }.isFailure) { "trust domain accepted $refused" }
        }
        for (environment in listOf("Production", "PROD", "pRoD")) {
            val env = mapOf("BGOW_ENVIRONMENT" to environment)
            check(runCatching { SpiffeTrustDomain.resolve(env) }.exceptionOrNull()?.message ==
                "BGOW_SPIFFE_TRUST_DOMAIN is required in production")
            check(runCatching { SoftHsmToken.ModuleSelection.resolve(env, "run-domain") }.exceptionOrNull()?.message ==
                "BGOW_PKCS11_LIBRARY is required in production")
        }
        for (environment in listOf("", "prodution")) {
            val env = mapOf("BGOW_ENVIRONMENT" to environment, "BGOW_SPIFFE_TRUST_DOMAIN" to "valid.example")
            check(runCatching { SpiffeTrustDomain.resolve(env) }.exceptionOrNull() is SecurityException)
            check(runCatching { SoftHsmToken.ModuleSelection.resolve(env, "run-domain") }.exceptionOrNull() is SecurityException)
        }

        fun writeKeys(name: String, body: String): Path = tempDir.resolve(name).also {
            Files.writeString(it, body)
            Files.setPosixFilePermissions(it, setOf(PosixFilePermission.OWNER_READ))
        }
        val aliceSpki = Base64.getEncoder().encodeToString(aliceKey.public.encoded)
        val bobSpki = Base64.getEncoder().encodeToString(bobKey.public.encoded)

        // Role-pinned object form loads keys and roles; production requires roles for every subject.
        val pinned = loadPinnedOperatorApprovals(
            writeKeys(
                "keys-roles.json",
                """{"alice":{"spki":"$aliceSpki","roles":["MAKER"]},"bob":{"spki":"$bobSpki","roles":["CHECKER","KEY_CUSTODIAN"]}}""",
            ),
            requireRoles = true,
        )
        check(pinned.keys.keys == setOf("alice", "bob")) { "role-pinned operator keys did not load" }
        check(pinned.roles == mapOf("alice" to setOf("MAKER"), "bob" to setOf("CHECKER", "KEY_CUSTODIAN"))) {
            "operator role pins were not loaded exactly: ${pinned.roles}"
        }
        check(runCatching { loadPinnedOperatorApprovals(valid0400, requireRoles = true) }.isFailure) {
            "legacy key-only pins were accepted where role pins are required"
        }
        for ((name, body) in listOf(
            "keys-role-unknown.json" to """{"alice":{"spki":"$aliceSpki","roles":["ADMIN"]}}""",
            "keys-role-empty.json" to """{"alice":{"spki":"$aliceSpki","roles":[]}}""",
            "keys-role-dup.json" to """{"alice":{"spki":"$aliceSpki","roles":["MAKER","MAKER"]}}""",
            "keys-role-extra.json" to """{"alice":{"spki":"$aliceSpki","roles":["MAKER"],"note":"x"}}""",
            "keys-role-type.json" to """{"alice":{"spki":"$aliceSpki","roles":"MAKER"}}""",
        )) {
            check(runCatching { loadPinnedOperatorApprovals(writeKeys(name, body), requireRoles = true) }.isFailure) {
                "invalid operator role pin was accepted: $name"
            }
        }

        // One public key pinned to two subjects is refused by both loader forms.
        val duplicateLegacy = writeKeys("keys-dup-legacy.json", """{"alice":"$aliceSpki","mallory":"$aliceSpki"}""")
        check(runCatching { loadOperatorApprovalKeys(duplicateLegacy) }.isFailure) {
            "legacy loader accepted one public key pinned to two subjects"
        }
        val duplicateUrlForm = writeKeys(
            "keys-dup-url.json",
            """{"alice":"$aliceSpki","mallory":"${Base64.getUrlEncoder().withoutPadding().encodeToString(aliceKey.public.encoded)}"}""",
        )
        check(runCatching { loadOperatorApprovalKeys(duplicateUrlForm) }.isFailure) {
            "loader accepted one public key pinned twice under different Base64 alphabets"
        }
        val duplicatePinned = writeKeys(
            "keys-dup-roles.json",
            """{"alice":{"spki":"$aliceSpki","roles":["MAKER"]},"mallory":{"spki":"$aliceSpki","roles":["CHECKER"]}}""",
        )
        check(runCatching { loadPinnedOperatorApprovals(duplicatePinned, requireRoles = true) }.isFailure) {
            "role-pinned loader accepted one public key pinned to two subjects"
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
    // Fail closed: pinned operator keys without role pins (or with a non-permitted role) refuse the broker.
    for (badRoles in listOf(
        emptyMap(),
        approver.roles - "checker",
        approver.roles + ("maker" to emptySet()),
        approver.roles + ("maker" to setOf("ADMIN")),
        approver.roles + ("stranger" to setOf("MAKER")),
    )) {
        check(runCatching {
            Pkcs11KeyBroker(
                catalogue = catalogue, domain = definition.domain, token = fakeToken, trustRoot = root, runId = null,
                operatorApprovalKeys = approver.publicKeys, operatorApprovalRoles = badRoles, tokenStateRoot = stateRoot,
            ).close()
        }.exceptionOrNull() is IllegalArgumentException) { "Pkcs11KeyBroker accepted operator keys with role pins $badRoles" }
    }
    try {
        Pkcs11KeyBroker(
            catalogue = catalogue,
            domain = definition.domain,
            token = fakeToken,
            trustRoot = root,
            runId = null,
            operatorApprovalKeys = approver.publicKeys, operatorApprovalRoles = approver.roles,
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
        val flakyOperations = object : OpaqueKeyOperations by issuerBroker, PreReadOperationAuthorizer by issuerBroker {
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

            // 4. Op 8 status requires the caller's SPIFFE identity to own the key (or be the run manager).
            val intruder = issuer.issueTlsIdentity(
                WorkloadSvidLeafProfile(
                    listOf("spiffe://bg-open-wallet.test/svc-unauthorised"), now.minusSeconds(60), now.plusSeconds(3600),
                ),
            )
            val intruderClient = RemoteKeyBrokerClient(
                testTlsContext(intruder, root),
                InetSocketAddress("127.0.0.1", rpcServer.localPort()),
                "spiffe://bg-open-wallet.test/ops-keys",
            )
            val intruderStatus = runCatching { intruderClient.status(definition.keyId) }.exceptionOrNull()
            check((intruderStatus as? KeyBrokerRefusalException)?.reason == KeyBrokerRefusalReason.WRONG_IDENTITY) {
                "a non-owner SPIFFE identity read key status over RPC: $intruderStatus"
            }
            val unknownStatus = runCatching { intruderClient.status("no-such-key-for-status") }.exceptionOrNull()
            check((unknownStatus as? KeyBrokerRefusalException)?.reason == KeyBrokerRefusalReason.UNKNOWN_KEY) {
                "status of an undeclared key was answered over RPC: $unknownStatus"
            }
            val manager = issuer.issueTlsIdentity(
                WorkloadSvidLeafProfile(listOf(OPS_PLATFORM_MANAGER_SPIFFE_ID), now.minusSeconds(60), now.plusSeconds(3600)),
            )
            val managerClient = RemoteKeyBrokerClient(
                testTlsContext(manager, root),
                InetSocketAddress("127.0.0.1", rpcServer.localPort()),
                "spiffe://bg-open-wallet.test/ops-keys",
            )
            check(managerClient.status(definition.keyId) == KeyStatus.CURRENT) { "run manager could not read key status" }
            val serviceOwner = issuer.issueTlsIdentity(
                WorkloadSvidLeafProfile(listOf("spiffe://bg-open-wallet.test/svc-wp"), now.minusSeconds(60), now.plusSeconds(3600)),
            )
            val serviceOwnerClient = RemoteKeyBrokerClient(
                testTlsContext(serviceOwner, root),
                InetSocketAddress("127.0.0.1", rpcServer.localPort()),
                "spiffe://bg-open-wallet.test/ops-keys",
            )
            check(serviceOwnerClient.status("wp-wia-signer") == KeyStatus.CURRENT) {
                "a non-manager key owner could not read its own key status"
            }
            val crossServiceStatus = runCatching { serviceOwnerClient.status(definition.keyId) }.exceptionOrNull()
            check((crossServiceStatus as? KeyBrokerRefusalException)?.reason == KeyBrokerRefusalReason.WRONG_IDENTITY) {
                "a service read another owner's key status over RPC: $crossServiceStatus"
            }
        } finally {
            rpcServer.close()
            serverThread.join(5_000)
        }

        // 5. A listener whose backend has no pre-read authorizer refuses status instead of answering it.
        val unauthorisedOperations = object : OpaqueKeyOperations by issuerBroker {}
        val bareServer = BrokerRpcServer(
            testTlsContext(serverIdentity, root),
            InetSocketAddress("127.0.0.1", 0),
            unauthorisedOperations,
        )
        val bareThread = Thread { runCatching { bareServer.serve() } }
        bareThread.start()
        try {
            val ownerClient = RemoteKeyBrokerClient(
                testTlsContext(owner, root),
                InetSocketAddress("127.0.0.1", bareServer.localPort()),
                "spiffe://bg-open-wallet.test/ops-keys",
            )
            val bareStatus = runCatching { ownerClient.status(definition.keyId) }.exceptionOrNull()
                as? KeyBrokerRefusalException
            check(bareStatus?.reason == KeyBrokerRefusalReason.WRONG_OPERATION) {
                "status was answered without an authorizer: $bareStatus"
            }
        } finally {
            bareServer.close()
            bareThread.join(5_000)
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
            operatorApprovalKeys = approver.publicKeys, operatorApprovalRoles = approver.roles,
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
