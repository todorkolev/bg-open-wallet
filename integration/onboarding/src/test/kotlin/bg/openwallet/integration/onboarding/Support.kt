package bg.openwallet.integration.onboarding

import bg.openwallet.walletprovider.ActivateCommand
import bg.openwallet.walletprovider.ActivationCommitResult
import bg.openwallet.walletprovider.Bootstrap
import bg.openwallet.walletprovider.BootstrapDisposition
import bg.openwallet.walletprovider.CleanupCommand
import bg.openwallet.walletprovider.CleanupCommit
import bg.openwallet.walletprovider.DeviceEvidenceVerifier
import bg.openwallet.walletprovider.DeviceKey
import bg.openwallet.walletprovider.Encoding
import bg.openwallet.walletprovider.IssuanceCommit
import bg.openwallet.walletprovider.IssuanceKind
import bg.openwallet.walletprovider.IssuancePreparation
import bg.openwallet.walletprovider.IssuanceProcess
import bg.openwallet.walletprovider.IssuanceResult
import bg.openwallet.walletprovider.IssueCommand
import bg.openwallet.walletprovider.IssuerNonce
import bg.openwallet.walletprovider.KeyOperations
import bg.openwallet.walletprovider.P256PublicJwk
import bg.openwallet.walletprovider.SignerBinding
import bg.openwallet.walletprovider.StartBootstrapResult
import bg.openwallet.walletprovider.StoredIssuance
import bg.openwallet.walletprovider.TargetKeyDeviceEvidence
import bg.openwallet.walletprovider.UnitRecord
import bg.openwallet.walletprovider.UnitState
import bg.openwallet.walletprovider.WalletLifecycleService
import bg.openwallet.walletprovider.WalletProviderConfig
import bg.openwallet.walletprovider.WalletProviderException
import bg.openwallet.walletprovider.WalletProviderService
import bg.openwallet.walletprovider.WalletRepository
import bg.openwallet.walletprovider.WalletStatusKind
import bg.openwallet.walletprovider.WalletStatusReservations
import bg.openwallet.walletprovider.WalletWorkloadProof
import bg.openwallet.walletprovider.WebAuthnCredential
import bg.openwallet.walletprovider.WebAuthnVerifier
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.CRLReason
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.X509v2CRLBuilder
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.erdtman.jcs.JsonCanonicalizer
import tools.jackson.databind.JsonNode
import tools.jackson.databind.ObjectMapper
import tools.jackson.databind.node.ArrayNode
import tools.jackson.databind.node.ObjectNode
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Security
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509CRL
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset
import java.util.Base64
import java.util.Date
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

internal val JSON = ObjectMapper()
internal val B64 = Base64.getUrlEncoder().withoutPadding()
internal val B64D = Base64.getUrlDecoder()
private val P256_ORDER = BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)

internal class MutableClock(private var value: Instant) : Clock() {
    override fun instant(): Instant = value
    override fun getZone(): ZoneId = ZoneOffset.UTC
    override fun withZone(zone: ZoneId): Clock = this
    fun advance(duration: Duration) { value = value.plus(duration) }
}

internal fun ecKey(): KeyPair = KeyPairGenerator.getInstance("EC").run {
    initialize(ECGenParameterSpec("secp256r1"))
    generateKeyPair()
}

internal fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes.copyOf())
internal fun sha256Hex(bytes: ByteArray): String = sha256(bytes).joinToString("") { "%02x".format(it) }
internal fun sha256B64(value: String): String = B64.encodeToString(sha256(value.toByteArray(StandardCharsets.US_ASCII)))
internal fun canonicalBytes(node: JsonNode): ByteArray = JsonCanonicalizer(JSON.writeValueAsBytes(node)).encodedUTF8.copyOf()

internal fun publicJwk(key: KeyPair): bg.openwallet.pidprovider.PublicJwk =
    bg.openwallet.pidprovider.PublicJwk.fromKey(key.public)

internal fun walletJwk(key: KeyPair): P256PublicJwk {
    val point = (key.public as ECPublicKey).w
    return P256PublicJwk(B64.encodeToString(point.affineX.fixed32()), B64.encodeToString(point.affineY.fixed32()))
}

private fun BigInteger.fixed32(): ByteArray {
    val raw = toByteArray()
    return when {
        raw.size == 32 -> raw
        raw.size == 33 && raw[0] == 0.toByte() -> raw.copyOfRange(1, 33)
        raw.size < 32 -> ByteArray(32 - raw.size) + raw
        else -> error("P-256 coordinate overflow")
    }
}

internal fun signJcs(header: ObjectNode, payload: ObjectNode, key: KeyPair): String =
    signBytes(canonicalBytes(header), canonicalBytes(payload), key)

internal fun signBytes(header: ByteArray, payload: ByteArray, key: KeyPair): String {
    val encodedHeader = B64.encodeToString(header.copyOf())
    val encodedPayload = B64.encodeToString(payload.copyOf())
    val input = "$encodedHeader.$encodedPayload".toByteArray(StandardCharsets.US_ASCII)
    val signer = Signature.getInstance("SHA256withECDSAinP1363Format")
    val signature = generateSequence {
        signer.initSign(key.private)
        signer.update(input)
        signer.sign()
    }.first { BigInteger(1, it.copyOfRange(32, 64)) <= P256_ORDER.shiftRight(1) }
    return "$encodedHeader.$encodedPayload.${B64.encodeToString(signature)}"
}

internal fun decodeJwsPart(compact: String, index: Int): ObjectNode =
    JSON.readTree(B64D.decode(compact.split('.')[index])) as ObjectNode

internal fun deriveKeyVersionId(logicalId: String, key: java.security.PublicKey): String =
    "$logicalId.${B64.encodeToString(sha256(key.encoded))}"

internal data class LeafChain(
    val rootKey: KeyPair,
    val leafKey: KeyPair,
    val root: X509Certificate,
    val leaf: X509Certificate,
)

internal fun leafChain(now: Instant, label: String, root: Pair<KeyPair, X509Certificate>? = null): LeafChain {
    if (Security.getProvider("BC") == null) Security.addProvider(BouncyCastleProvider())
    val rootKey = root?.first ?: ecKey()
    val rootName = X500Name("CN=BGOW Synthetic $label Root")
    val rootCertificate = root?.second ?: JcaX509CertificateConverter().setProvider("BC").getCertificate(
        JcaX509v3CertificateBuilder(
            rootName, BigInteger.valueOf(label.hashCode().toLong().absoluteValue + 100),
            Date.from(now.minusSeconds(3600)), Date.from(now.plusSeconds(61 * 24 * 3600L)), rootName, rootKey.public,
        ).apply {
            addExtension(Extension.basicConstraints, true, BasicConstraints(0))
            addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign))
        }.build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(rootKey.private)),
    )
    val leafKey = ecKey()
    val leafName = X500Name("CN=BGOW Synthetic $label Signer")
    val leaf = JcaX509CertificateConverter().setProvider("BC").getCertificate(
        JcaX509v3CertificateBuilder(
            X500Name(rootCertificate.subjectX500Principal.name), BigInteger.valueOf(label.hashCode().toLong().absoluteValue + 200),
            Date.from(now.minusSeconds(60)), Date.from(now.plusSeconds(30 * 24 * 3600L)), leafName, leafKey.public,
        ).apply {
            addExtension(Extension.basicConstraints, true, BasicConstraints(false))
            addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
        }.build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(rootKey.private)),
    )
    leaf.verify(rootCertificate.publicKey)
    return LeafChain(rootKey, leafKey, rootCertificate, leaf)
}

private val Long.absoluteValue: Long get() = if (this == Long.MIN_VALUE) Long.MAX_VALUE else kotlin.math.abs(this)

internal data class DocumentChain(
    val keyPair: KeyPair,
    val iaca: X509Certificate,
    val documentSigner: X509Certificate,
    val crl: X509CRL,
    val activation: Instant,
    val teardown: Instant,
)

internal fun documentChain(now: Instant): DocumentChain {
    if (Security.getProvider("BC") == null) Security.addProvider(BouncyCastleProvider())
    val activation = now.minusSeconds(5 * 3600 + 37)
    val teardown = Canon.plannedTeardown
    val iacaKey = ecKey()
    val dsKey = ecKey()
    val iacaName = X500Name("CN=BGOW Synthetic PID IACA")
    val dsName = X500Name("CN=BGOW Synthetic PID Document Signer")
    val extensionUtils = JcaX509ExtensionUtils()
    val iacaBuilder = JcaX509v3CertificateBuilder(
        iacaName, BigInteger.ONE, Date.from(activation.minusSeconds(3600)),
        Date.from(activation.plusSeconds(31 * 24 * 3600L)), iacaName, iacaKey.public,
    ).apply {
        addExtension(Extension.basicConstraints, true, BasicConstraints(0))
        addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign))
        addExtension(Extension.subjectKeyIdentifier, false, extensionUtils.createSubjectKeyIdentifier(iacaKey.public))
    }
    val iaca = JcaX509CertificateConverter().setProvider("BC").getCertificate(
        iacaBuilder.build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(iacaKey.private)),
    )
    val dsBuilder = JcaX509v3CertificateBuilder(
        iacaName, BigInteger.TWO, Date.from(activation.minusSeconds(1800)),
        Date.from(activation.plusSeconds(20 * 24 * 3600L)), dsName, dsKey.public,
    ).apply {
        addExtension(Extension.basicConstraints, true, BasicConstraints(false))
        addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
        addExtension(Extension.subjectKeyIdentifier, false, extensionUtils.createSubjectKeyIdentifier(dsKey.public))
        addExtension(Extension.authorityKeyIdentifier, false, extensionUtils.createAuthorityKeyIdentifier(iaca))
    }
    val documentSigner = JcaX509CertificateConverter().setProvider("BC").getCertificate(
        dsBuilder.build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(iacaKey.private)),
    )
    val crlBuilder = X509v2CRLBuilder(iacaName, Date.from(now.minusSeconds(60))).apply {
        setNextUpdate(Date.from(now.plusSeconds(23 * 3600)))
        addExtension(Extension.authorityKeyIdentifier, false, extensionUtils.createAuthorityKeyIdentifier(iaca))
    }
    val crl = CertificateFactory.getInstance("X.509").generateCRL(
        crlBuilder.build(JcaContentSignerBuilder("SHA256withECDSA").setProvider("BC").build(iacaKey.private)).encoded.inputStream(),
    ) as X509CRL
    check(!crl.isRevoked(documentSigner) && CRLReason.keyCompromise >= 0)
    return DocumentChain(dsKey, iaca, documentSigner, crl, activation, teardown)
}

internal class TestKeyOperations(private val keys: Map<String, KeyPair>) : KeyOperations {
    val calls = mutableListOf<String>()
    override fun signEs256(logicalKeyId: String, signingInput: ByteArray): ByteArray {
        calls += logicalKeyId
        val raw = Signature.getInstance("SHA256withECDSAinP1363Format").run {
            initSign(keys.getValue(logicalKeyId).private)
            update(signingInput.copyOf())
            sign()
        }
        val s = BigInteger(1, raw.copyOfRange(32, 64))
        return if (s <= P256_ORDER.shiftRight(1)) raw else raw.copyOfRange(0, 32) + P256_ORDER.subtract(s).fixed32()
    }
    override fun ready(): Boolean = true
}

internal class MemoryWalletRepository : WalletRepository {
    private val bootstraps = linkedMapOf<String, Bootstrap>()
    private val units = linkedMapOf<String, UnitRecord>()
    private val nonces = linkedMapOf<String, IssuerNonce>()
    private val statusIndices = mutableSetOf<Triple<WalletStatusKind, String, Int>>()
    private val processes = linkedMapOf<String, IssuanceProcess>()
    private val issuances = linkedMapOf<Pair<String, IssuanceKind>, StoredIssuance>()
    private val targetKeys = mutableSetOf<String>()
    private val cleanups = linkedMapOf<String, Pair<CleanupCommand, String>>()
    var failActivationOnce = false
    var failIssuanceOnce = false
    override fun ping(): Boolean = true
    @Synchronized override fun findBootstrap(attemptId: String) = bootstraps[attemptId]
    @Synchronized override fun insertBootstrap(bootstrap: Bootstrap): Boolean = bootstraps.putIfAbsent(bootstrap.attemptId, bootstrap) == null
    @Synchronized override fun updateBootstrapDisposition(attemptId: String, disposition: BootstrapDisposition) {
        val current = bootstraps[attemptId] ?: throw WalletProviderException("WUA_REPLAY")
        bootstraps[attemptId] = current.copy(disposition = disposition)
    }
    // This fixture exercises the single-unit onboarding profile. Fail closed
    // if a test routes FULL recovery or verifier provisioning through it.
    override fun findRecoveryEnrollment(attemptId: String): WebAuthnCredential? =
        error("FULL recovery enrollment is outside the onboarding fixture")
    override fun saveRecoveryEnrollment(attemptId: String, credential: WebAuthnCredential, now: Instant): Boolean =
        error("FULL recovery enrollment is outside the onboarding fixture")
    override fun linkAdditionalBootstrap(attemptId: String, accountHandle: String, now: Instant): Boolean =
        error("FULL additional-unit bootstrap is outside the onboarding fixture")
    override fun bindVerifierFixture(runId: String, fixtureDigest: String, keyDigests: Set<String>) {
        error("Verifier provisioning is outside the onboarding fixture")
    }
    override fun reserveVerifierProvisioning(runId: String, unitHandle: String, now: Instant) {
        error("Verifier provisioning is outside the onboarding fixture")
    }
    @Synchronized override fun findUnit(unitHandle: String) = units[unitHandle]
    @Synchronized override fun findUnitByCredentialId(credentialId: String) = units.values.firstOrNull { it.webAuthn.credentialId == credentialId }
    @Synchronized override fun findUnitBySessionTokenHash(sessionTokenHash: String) =
        units.values.firstOrNull { it.sessionTokenHash == sessionTokenHash }
    @Synchronized override fun commitActivation(
        attemptId: String,
        requestDigest: String,
        unit: UnitRecord,
        maximumActiveUnits: Int,
        now: () -> Instant,
    ): ActivationCommitResult {
        check(maximumActiveUnits == 1) { "The onboarding fixture supports only a single active unit" }
        val current = bootstraps[attemptId] ?: throw WalletProviderException("WUA_REPLAY")
        if (current.disposition == BootstrapDisposition.COMMITTED) {
            if (current.activationRequestDigest != requestDigest) throw WalletProviderException("WUA_BINDING_FAILED")
            return ActivationCommitResult(units[current.unitHandle] ?: throw WalletProviderException("WUA_AMBIGUOUS_RESULT"), false)
        }
        if (current.disposition != BootstrapDisposition.OPEN || unit.accountHandle != current.accountHandle || unit.unitHandle != current.unitHandle) {
            throw WalletProviderException("WUA_REPLAY")
        }
        if (!now().isBefore(current.expiresAt)) throw WalletProviderException("WUA_CHALLENGE_EXPIRED")
        if (units.values.any {
                it.accountHandle == unit.accountHandle && it.state in setOf(UnitState.OPERATIONAL, UnitState.VALID)
            }) throw WalletProviderException("MAX_ACTIVE_UNITS_EXCEEDED")
        if (failActivationOnce) { failActivationOnce = false; throw WalletProviderException("WUA_AMBIGUOUS_RESULT") }
        units[unit.unitHandle] = unit
        bootstraps[attemptId] = current.copy(activationRequestDigest = requestDigest, disposition = BootstrapDisposition.COMMITTED)
        return ActivationCommitResult(unit, true)
    }
    @Synchronized override fun saveNonce(nonce: IssuerNonce): Boolean =
        if (nonces.values.any { it.issuer == nonce.issuer && it.nonce == nonce.nonce }) false else { nonces[nonce.receiptId] = nonce; true }
    @Synchronized override fun findNonce(receiptId: String) = nonces[receiptId]
    @Synchronized override fun findNonceByValue(issuer: String, nonce: String) = nonces.values.singleOrNull { it.issuer == issuer && it.nonce == nonce }
    @Synchronized override fun consumeNonce(receiptId: String): Boolean {
        val current = nonces[receiptId] ?: return false
        if (current.consumed) return false
        nonces[receiptId] = current.copy(consumed = true)
        return true
    }
    @Synchronized override fun findProcess(processId: String) = processes[processId]
    @Synchronized override fun findStoredIssuance(processId: String, kind: IssuanceKind) = issuances[processId to kind]
    @Synchronized override fun commitIssuance(
        preparation: IssuancePreparation,
        build: (IssuanceProcess?, WalletStatusReservations) -> IssuanceCommit,
    ): IssuanceResult {
        val key = preparation.processId to preparation.kind
        issuances[key]?.let { existing ->
            if (existing.requestDigest != preparation.requestDigest || existing.invalidated) throw WalletProviderException("WUA_ATTESTATION_REPLAY")
            return existing.result
        }
        val nonce = nonces[preparation.nonce.receiptId] ?: throw WalletProviderException("WUA_NONCE_BINDING_MISMATCH")
        if (nonce != preparation.nonce || nonce.consumed) throw WalletProviderException("WUA_NONCE_BINDING_MISMATCH")
        val canonicalKeys = preparation.targetKeys.map { it.publicKey.canonicalJson() }
        if (canonicalKeys.any { it in targetKeys }) throw WalletProviderException("WUA_KEY_BINDING_MISMATCH")
        val staged = mutableSetOf<Triple<WalletStatusKind, String, Int>>()
        val commit = build(processes[preparation.processId], object : WalletStatusReservations {
            override fun assignmentCount(kind: WalletStatusKind, listUri: String): Int =
                (statusIndices.asSequence() + staged.asSequence()).count { it.first == kind && it.second == listUri }

            override fun reserve(kind: WalletStatusKind, listUri: String, index: Int): Boolean {
                val candidate = Triple(kind, listUri, index)
                return candidate !in statusIndices && staged.add(candidate)
            }
        })
        if (failIssuanceOnce) { failIssuanceOnce = false; throw WalletProviderException("WUA_AMBIGUOUS_RESULT") }
        nonces[nonce.receiptId] = nonce.copy(consumed = true)
        statusIndices += staged
        targetKeys += canonicalKeys
        processes[preparation.processId] = commit.process
        issuances[key] = StoredIssuance(preparation.requestDigest, commit.result)
        return commit.result
    }
    @Synchronized override fun commitCleanup(command: CleanupCommand, compactReceipt: String): CleanupCommit {
        cleanups[command.commandDigest]?.let { (prior, receipt) ->
            if (prior != command) throw WalletProviderException("WUA_BINDING_FAILED")
            return CleanupCommit(receipt, false)
        }
        val matched = issuances.filter { (key, value) ->
            key.first == command.issuanceId && value.result.wia.digest == command.wiaDigest && value.result.ka.digest == command.kaDigest
        }
        if (matched.size != 1) throw WalletProviderException("WUA_BINDING_FAILED")
        issuances.entries.filter { it.key.first == command.issuanceId }.forEach { it.setValue(it.value.copy(invalidated = true)) }
        cleanups[command.commandDigest] = command to compactReceipt
        return CleanupCommit(compactReceipt, true)
    }
    @Synchronized fun stateCounts() = listOf(bootstraps.size, units.size, nonces.size, processes.size, issuances.size, cleanups.size)
    @Synchronized fun persistedUnits(): List<UnitRecord> = units.values.toList()
    @Synchronized fun persistedNonces(): List<IssuerNonce> = nonces.values.toList()
    @Synchronized fun persistedIssuances(): List<StoredIssuance> = issuances.values.toList()
}

internal data class WalletActivation(
    val bootstrap: StartBootstrapResult,
    val command: ActivateCommand,
    val result: bg.openwallet.walletprovider.ActivationResult,
    val wiaPopKey: KeyPair,
)

internal class WalletFixture(
    val clock: MutableClock = MutableClock(Canon.now),
    val repository: MemoryWalletRepository = MemoryWalletRepository(),
    sharedSigners: Pair<LeafChain, LeafChain>? = null,
) {
    private val rootAndWia = sharedSigners?.first ?: leafChain(clock.instant(), "Wallet WIA")
    private val kaChain = sharedSigners?.second ?: leafChain(clock.instant(), "Wallet KA", rootAndWia.rootKey to rootAndWia.root)
    private val callbackSecret = ByteArray(32) { (it + 1).toByte() }
    private val adapterKey = ecKey()
    private val pidCleanupKey = ecKey()
    private val statusSequence = AtomicInteger(0)
    val signingRoot: X509Certificate = rootAndWia.root
    val signingRootKey: KeyPair = rootAndWia.rootKey
    val wiaLeafKey: KeyPair = rootAndWia.leafKey
    val wiaLeaf: X509Certificate = rootAndWia.leaf
    val kaLeafKey: KeyPair = kaChain.leafKey
    val kaLeaf: X509Certificate = kaChain.leaf
    fun sharedSignerChains(): Pair<LeafChain, LeafChain> = rootAndWia to kaChain
    val keyOperations = TestKeyOperations(mapOf("wp-wia-signer" to wiaLeafKey, "wp-ka-signer" to kaLeafKey))
    val config = WalletProviderConfig(
        Canon.profileId, Canon.profileWire.clientId, Canon.runId, Canon.plannedTeardown, Canon.now.plusSeconds(61 * 24 * 3600L),
        "https://status.bg-open-wallet.test/wia/v1/${Canon.runId}/list-1",
        "https://status.bg-open-wallet.test/ka/v1/${Canon.runId}/list-1",
        Canon.keyCertificationUri, Canon.walletCertificationUri, Canon.walletVersion, Canon.walletLink,
        SignerBinding("wp-wia-signer", listOf(Base64.getEncoder().encodeToString(wiaLeaf.encoded)), Base64.getEncoder().encodeToString(signingRoot.encoded)),
        SignerBinding("wp-ka-signer", listOf(Base64.getEncoder().encodeToString(kaLeaf.encoded)), Base64.getEncoder().encodeToString(signingRoot.encoded)),
        SignerBinding("wp-wia-signer", listOf(Base64.getEncoder().encodeToString(wiaLeaf.encoded)), Base64.getEncoder().encodeToString(signingRoot.encoded)),
        mapOf(IssuanceKind.PID_MDOC to Canon.profileWire.issuer, IssuanceKind.PID_SD_JWT_VC to Canon.profileWire.issuer,
            IssuanceKind.PROOF_OF_AGE to "https://attest.bg-open-wallet.test"), callbackSecret,
        pidCleanupWorkloadKey = pidCleanupKey.public,
    )
    fun service(): WalletProviderService = WalletProviderService(
        repository, WebAuthnVerifier(clock), DeviceEvidenceVerifier(adapterKey.public), keyOperations, config, clock,
        statusCandidate = {
            when (statusSequence.getAndIncrement()) { 0 -> 7; 1 -> 11; else -> 12 + statusSequence.get() }
        },
    )
    var currentService = service()

    fun cleanupFromPid(command: CleanupCommand): CleanupCommit {
        val body = canonicalBytes(JSON.createObjectNode()
            .put("command_sha256", command.commandDigest).put("issuance_id", command.issuanceId)
            .put("ka_sha256", command.kaDigest).put("run_id", command.runId).put("wia_sha256", command.wiaDigest))
        val credential = "pid-cleanup-v1"
        val workload = "svc-pid"
        val audience = WalletLifecycleService.EXPECTED_RECIPIENT_AUDIENCE
        val timestamp = clock.instant().epochSecond.toString()
        val prefix = listOf(WalletLifecycleService.WORKLOAD_PROOF_DOMAIN, credential, workload, audience,
            "COMMIT_WIA_KA_CLEANUP", timestamp).joinToString(separator = "\n", postfix = "\n").toByteArray(Charsets.UTF_8)
        val signature = Signature.getInstance("SHA256withECDSA").run {
            initSign(pidCleanupKey.private)
            update(prefix)
            update(body)
            sign()
        }
        return currentService.cleanup(command, WalletWorkloadProof(credential, workload, audience, timestamp, signature), body)
    }

    fun activationCommand(
        start: StartBootstrapResult,
        assurance: String? = Canon.assuranceClaim,
        lane: String = Canon.syntheticLane,
        signEvidence: Boolean = true,
    ): Pair<ActivateCommand, KeyPair> {
        val recoveryKey = ecKey()
        val popKey = ecKey()
        val clientData = JSON.createObjectNode().put("challenge", start.webauthnChallenge).put("crossOrigin", false)
            .put("origin", "https://selfcare.bg-open-wallet.test").put("type", "webauthn.create")
        val jwk = walletJwk(popKey)
        val evidence = JSON.createObjectNode().put("challenge", start.deviceChallenge)
            .set("keys", JSON.createArrayNode().add(JSON.createObjectNode().put("crv", "P-256")
                .put("handle", WalletProviderService.WIA_POP_HANDLE).put("kty", "EC").put("x", jwk.x).put("y", jwk.y)))
            .put("lane", lane).put("unit_handle", start.unitHandle).put("user_control", true)
        assurance?.let { evidence.put("assurance_claim", it) }
        val evidenceBytes = canonicalBytes(evidence)
        val evidenceSignature = if (signEvidence) Signature.getInstance("SHA256withECDSA").run {
            initSign(adapterKey.private); update(evidenceBytes); sign()
        } else ByteArray(0)
        return ActivateCommand(
            start.attemptId, start.bindingSecret, canonicalBytes(clientData),
            webAuthnAttestation(recoveryKey, B64.encodeToString(ByteArray(16) { (it + 17).toByte() })),
            evidenceBytes, evidenceSignature,
        ) to popKey
    }

    fun activate(): WalletActivation {
        val start = currentService.startBootstrap(bg.openwallet.walletprovider.StartBootstrapCommand())
        val (command, popKey) = activationCommand(start)
        return WalletActivation(start, command, currentService.activate(command), popKey)
    }

    fun registerNonce(activation: WalletActivation, kind: IssuanceKind, nonce: String): IssuerNonce =
        registerNonceFromIssuer(activation, kind, nonce, Canon.profileWire.issuer)

    fun registerNonceFromIssuer(
        activation: WalletActivation,
        kind: IssuanceKind,
        nonce: String,
        issuer: String,
    ): IssuerNonce {
        val payload = JSON.createObjectNode().put("account_handle", activation.result.accountHandle)
            .put("issuance_kind", kind.name).put("issuer", issuer)
            .put("maximum_credential_valid_until", clock.instant().plusSeconds(24 * 3600).toString())
            .put("nonce", nonce).put("session_handle", activation.result.sessionHandle).put("unit_handle", activation.result.unitHandle)
        val bytes = canonicalBytes(payload)
        val timestamp = clock.instant().epochSecond.toString()
        val mac = Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(callbackSecret, "HmacSHA256"))
            doFinal(timestamp.toByteArray(StandardCharsets.US_ASCII) + byteArrayOf('.'.code.toByte()) + bytes)
        }
        return currentService.registerIssuerNonce(bytes, timestamp, mac)
    }

    fun issueCommand(
        activation: WalletActivation,
        processId: String,
        kind: IssuanceKind,
        nonce: String,
        targetKeys: List<KeyPair>,
        issuer: String = Canon.profileWire.issuer,
    ): IssueCommand {
        val publicKeys = targetKeys.map(::walletJwk)
        val request = JSON.createObjectNode().put("c_nonce", nonce).put("credential_format", kind.name)
            .put("issuance_process_id", processId).set("ordered_target_public_keys", JSON.createArrayNode().also { keys ->
                publicKeys.forEach { key ->
                    keys.add(JSON.createObjectNode().put("crv", "P-256").put("kty", "EC").put("x", key.x).put("y", key.y))
                }
            }).put("profile_id", Canon.profileId).put("target_issuer", issuer)
        val orderedSpki = MessageDigest.getInstance("SHA-256")
        targetKeys.forEach { orderedSpki.update(it.public.encoded) }
        val payload = canonicalBytes(
            JSON.createObjectNode()
                .put("purpose", "bgow-ka-target-key-evidence-v1")
                .put("run_id", Canon.runId)
                .put("unit_handle", activation.result.unitHandle)
                .put("issuance_process_id", processId)
                .put("c_nonce", nonce)
                .put("ordered_target_spki_sha256", java.util.HexFormat.of().formatHex(orderedSpki.digest()))
                .put("key_storage", "iso_18045_high")
                .put("user_authentication", "iso_18045_high")
                .put("issued_at", clock.instant().toString()),
        )
        val signature = Signature.getInstance("SHA256withECDSA").run {
            initSign(adapterKey.private)
            update(payload)
            sign()
        }
        return IssueCommand(
            checkNotNull(activation.result.sessionToken), processId, kind, issuer, nonce, publicKeys,
            sha256Hex(canonicalBytes(request)), TargetKeyDeviceEvidence(payload, signature),
        )
    }

    fun wrongCallbackSignature(activation: WalletActivation, kind: IssuanceKind, nonce: String) {
        val payload = callbackPayload(activation, kind, nonce, Canon.profileWire.issuer)
        currentService.registerIssuerNonce(payload, clock.instant().epochSecond.toString(), ByteArray(32))
    }

    private fun callbackPayload(activation: WalletActivation, kind: IssuanceKind, nonce: String, issuer: String): ByteArray =
        canonicalBytes(JSON.createObjectNode().put("account_handle", activation.result.accountHandle)
            .put("issuance_kind", kind.name).put("issuer", issuer)
            .put("maximum_credential_valid_until", clock.instant().plusSeconds(24 * 3600).toString())
            .put("nonce", nonce).put("session_handle", activation.result.sessionHandle).put("unit_handle", activation.result.unitHandle))

    private fun webAuthnAttestation(key: KeyPair, credentialId: String): ByteArray {
        val rpHash = sha256("selfcare.bg-open-wallet.test".toByteArray(StandardCharsets.UTF_8))
        val credential = B64D.decode(credentialId)
        val jwk = walletJwk(key)
        val cose = cborMap(
            cborInt(1) to cborInt(2), cborInt(3) to cborInt(-7), cborInt(-1) to cborInt(1),
            cborInt(-2) to cborBytes(B64D.decode(jwk.x)), cborInt(-3) to cborBytes(B64D.decode(jwk.y)),
        )
        val authData = rpHash + byteArrayOf(0x45) + ByteBuffer.allocate(4).putInt(0).array() + ByteArray(16) +
            ByteBuffer.allocate(2).putShort(credential.size.toShort()).array() + credential + cose
        return cborMap(cborText("fmt") to cborText("none"), cborText("attStmt") to cborMap(), cborText("authData") to cborBytes(authData))
    }
}

private fun cborMap(vararg entries: Pair<ByteArray, ByteArray>): ByteArray =
    cborHead(5, entries.size.toLong()) + entries.fold(ByteArray(0)) { result, entry -> result + entry.first + entry.second }
private fun cborText(value: String) = value.toByteArray(StandardCharsets.UTF_8).let { cborHead(3, it.size.toLong()) + it }
private fun cborBytes(value: ByteArray) = cborHead(2, value.size.toLong()) + value
private fun cborInt(value: Long) = if (value >= 0) cborHead(0, value) else cborHead(1, -1 - value)
private fun cborHead(major: Int, value: Long): ByteArray = when {
    value < 24 -> byteArrayOf(((major shl 5) or value.toInt()).toByte())
    value <= 0xff -> byteArrayOf(((major shl 5) or 24).toByte(), value.toByte())
    value <= 0xffff -> byteArrayOf(((major shl 5) or 25).toByte(), (value shr 8).toByte(), value.toByte())
    else -> ByteArrayOutputStream().run { write((major shl 5) or 26); write(ByteBuffer.allocate(4).putInt(value.toInt()).array()); toByteArray() }
}
