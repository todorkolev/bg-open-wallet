package bg.openwallet.adapters.rpregca

import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1OctetString
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.DERUTF8String
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.style.BCStyle
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.qualified.ETSIQCObjectIdentifiers
import org.bouncycastle.asn1.x509.qualified.QCStatement
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.io.IOException
import java.math.BigInteger
import java.nio.file.Files
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.cert.X509CRL
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.time.Duration
import java.time.Instant

private val R1_NOW: Instant = Instant.parse("2026-09-01T12:00:00Z")

/** Round-1 audit regressions for H2, M3, M5 and L7. */
fun rpCaRound1Tests(): Map<String, () -> Unit> = linkedMapOf(
    "r1-h2-durable-state-restart-crl-monotonic" to ::r1DurableStateRestart,
    "r1-h2-persistence-failure-fails-closed" to ::r1PersistenceFailureFailsClosed,
    "r1-m3-dn-injection-rejected" to ::r1DnInjectionRejected,
    "r1-m5-qc-compliance-opt-in" to ::r1QcComplianceOptIn,
    "r1-l7-explicit-no-crl-verification" to ::r1ExplicitNoCrlVerification,
    "r2-ah1-missing-state-file-fails-closed" to ::r2MissingStateFailsClosed,
    "r2-ah1-state-bound-to-ca-spki-and-signatures" to ::r2StateBoundToCaSpki,
    "r2-ah1-shared-store-atomic-versioned-update" to ::r2SharedStoreAtomicUpdate,
    "r3-l5-revoked-at-bounded" to ::r3RevokedAtBounded,
    "r4-file-state-size-bound" to ::fileStateSizeBound,
    "r4-registration-list-bounds" to ::registrationListBounds,
)

private fun r1Backend(): InMemoryCaSigningBackend = InMemoryCaSigningBackend.createSelfSigned(
    keyPair = r1EcPair(),
    subjectDn = "CN=BG WRPRC Round1 CA, C=BG",
    notBefore = R1_NOW.minus(Duration.ofDays(30)),
    notAfter = R1_NOW.plus(Duration.ofDays(730)),
)

private fun r1EcPair() = KeyPairGenerator.getInstance("EC").run {
    initialize(ECGenParameterSpec("secp256r1"), SecureRandom())
    generateKeyPair()
}

private fun r1Csr(): ByteArray {
    val pair = r1EcPair()
    return JcaPKCS10CertificationRequestBuilder(X500Name("CN=Round1 RP, C=BG"), pair.public)
        .build(JcaContentSignerBuilder("SHA256withECDSA").build(pair.private))
        .encoded
}

private fun r1Request(rpId: String, legalName: String = "Round1 RP OOD", countryCode: String = "BG") =
    RpRegistrationRequest(rpId, legalName, countryCode, listOf("eu.europa.ec.eudi.pid.1"), listOf("ONLINE_AUTH"), r1Csr(), 30L)

private fun r1Refusal(expected: RpCaRefusal, block: () -> Unit) {
    try {
        block()
    } catch (failure: RpRegistrationCaException) {
        check(failure.refusal == expected) { "expected $expected, got ${failure.refusal}: ${failure.message}" }
        return
    }
    error("expected RpRegistrationCaException($expected) but succeeded")
}

private fun crlNumberOf(crl: X509CRL): BigInteger {
    val ext = requireNotNull(crl.getExtensionValue(Extension.cRLNumber.id)) { "CRL has no CRLNumber" }
    return org.bouncycastle.asn1.ASN1Integer.getInstance(ASN1OctetString.getInstance(ext).octets).value
}

private fun fileStateSizeBound() {
    val dir = Files.createTempDirectory("bgow-rp-ca-bounded-state")
    try {
        val path = dir.resolve("state.txt")
        val initialStore = FileRpCaStateStore(path, initializeIfMissing = true)
        initialStore.commit(RpCaState(crlNumber = 9))
        val originalBytes = Files.readAllBytes(path)
        val store = FileRpCaStateStore(path, initializeIfMissing = false, maxStateBytes = originalBytes.size.toLong())
        val before = store.load()

        fun checkRefused(write: () -> Unit) {
            val failure = runCatching(write).exceptionOrNull()
            check(failure is IOException && failure.message.orEmpty().contains("exceeds"))
            check(Files.readAllBytes(path).contentEquals(originalBytes))
            check(store.load() == before)
        }
        checkRefused { store.commit(before.copy(crlNumber = 10)) }
        checkRefused { store.update { it.copy(crlNumber = 10) } }

        val accepted = store.update { it.copy() }
        check(accepted.version == before.version + 1)
        check(store.load() == accepted && Files.size(path) == originalBytes.size.toLong())
    } finally {
        dir.toFile().deleteRecursively()
    }
}

private fun registrationListBounds() {
    val ca = RpRegistrationCa(backend = r1Backend(), clock = { R1_NOW })
    val csr = r1Csr()
    fun request(entitlements: List<String> = listOf("pid"), intendedUses: List<String> = listOf("ONLINE_AUTH")) =
        RpRegistrationRequest("NTRBG-R4-BOUNDS", "Round4 RP OOD", "BG", entitlements, intendedUses, csr, 30L)

    val valid = List(64) { index -> "x".repeat(254) + index.toString().padStart(2, '0') }
    for (invalid in listOf(valid + "overflow", listOf("x".repeat(257)), listOf("a\u007fb"), listOf("a\nb"))) {
        r1Refusal(RpCaRefusal.INVALID_REQUEST) { ca.issueRegistrationCertificate(request(entitlements = invalid)) }
        r1Refusal(RpCaRefusal.INVALID_REQUEST) { ca.issueRegistrationCertificate(request(intendedUses = invalid)) }
    }
    val accepted = ca.issueRegistrationCertificate(request(entitlements = valid, intendedUses = valid))
    check(accepted.entitlements == valid && accepted.intendedUses == valid)
}

private fun r1DurableStateRestart() {
    val dir = Files.createTempDirectory("bgow-rp-ca-state")
    try {
        val statePath = dir.resolve("ca-state.txt")
        val backend = r1Backend()
        val now = R1_NOW
        val ca1 = RpRegistrationCa(backend = backend, clock = { now }, stateStore = FileRpCaStateStore(statePath, initializeIfMissing = true))
        val first = ca1.issueRegistrationCertificate(r1Request("NTRBG-R1-FIRST"))
        val second = ca1.issueRegistrationCertificate(r1Request("NTRBG-R1-SECOND", legalName = "Ünïcode, \"Quoted\" + Plus = Eq"))
        ca1.revoke(first.serialNumber, RevocationReason.KEY_COMPROMISE)
        val crl1 = ca1.issueCrl(now = now, nextUpdate = now.plus(Duration.ofHours(24)))
        check(crlNumberOf(crl1) == BigInteger.ONE)
        check(crl1.getRevokedCertificate(first.serialNumber) != null)

        // Restart: a brand-new CA instance over the same durable store.
        val ca2 = RpRegistrationCa(backend = backend, clock = { now }, stateStore = FileRpCaStateStore(statePath))
        check(ca2.currentCrlNumber() == 1L)
        check(ca2.isRevoked(first.serialNumber))
        val restored = requireNotNull(ca2.issuedCertificate(second.serialNumber)) { "issued registry not restored" }
        check(restored.certificate == second.certificate && restored.legalName == second.legalName)
        check(restored.entitlements == second.entitlements && restored.intendedUses == second.intendedUses)
        check(restored.certificateSha256Hex == second.certificateSha256Hex)
        // Revoking a certificate issued BEFORE the restart must work (registry persisted).
        ca2.revoke(second.serialNumber, RevocationReason.CESSATION_OF_OPERATION)
        val crl2 = ca2.issueCrl(now = now.plusSeconds(60), nextUpdate = now.plus(Duration.ofHours(25)))
        check(crlNumberOf(crl2) == BigInteger.TWO) { "CRLNumber must be monotonic across restart: ${crlNumberOf(crl2)}" }
        check(crl2.getRevokedCertificate(first.serialNumber) != null) { "prior revocation lost after restart" }
        check(crl2.getRevokedCertificate(second.serialNumber) != null)
        crl2.verify(backend.certificateChain().first().publicKey)
        r1Refusal(RpCaRefusal.CERTIFICATE_REVOKED) {
            RpRegistrationCa.verifyRegistrationCertificate(second.certificate, backend.certificateChain().first(), crl2, now.plusSeconds(120))
        }
        // A replayed older CRL is refused by the min-CRL-number floor.
        r1Refusal(RpCaRefusal.INVALID_CRL) {
            RpRegistrationCa.verifyRegistrationCertificate(
                first.certificate, backend.certificateChain().first(), crl1, now.plusSeconds(120), minCrlNumber = BigInteger.TWO,
            )
        }
        // DN special characters are stored literally (no string-DN reinterpretation).
        val cn = X500Name.getInstance(second.certificate.subjectX500Principal.encoded).getRDNs(BCStyle.CN)[0].first.value
        check(cn is DERUTF8String && cn.string == "Ünïcode, \"Quoted\" + Plus = Eq")

        // Corrupt store: CA refuses CRL issuance instead of restarting CRL numbering at 1.
        Files.writeString(statePath, "bgow-rp-ca-state v1\ncrl not-a-number\n")
        // A-H1: construction itself fails closed (never swallowed into the empty state).
        r1Refusal(RpCaRefusal.STATE_PERSISTENCE_FAILED) {
            RpRegistrationCa(backend = backend, clock = { now }, stateStore = FileRpCaStateStore(statePath))
        }
    } finally {
        dir.toFile().deleteRecursively()
    }
}

private class FlakyRpCaStateStore : RpCaStateStore {
    private val delegate = InMemoryRpCaStateStore()
    var failCommit = false
    var failLoad = false

    override fun load(): RpCaState {
        if (failLoad) throw IOException("simulated load failure")
        return delegate.load()
    }

    override fun commit(state: RpCaState) {
        if (failCommit) throw IOException("simulated commit failure")
        delegate.commit(state)
    }
}

private fun r1PersistenceFailureFailsClosed() {
    val store = FlakyRpCaStateStore()
    val ca = RpRegistrationCa(backend = r1Backend(), clock = { R1_NOW }, stateStore = store)
    val issued = ca.issueRegistrationCertificate(r1Request("NTRBG-R1-FLAKY"))
    ca.issueCrl(now = R1_NOW, nextUpdate = R1_NOW.plus(Duration.ofHours(1)))
    check(store.load().crlNumber == 1L)

    store.failCommit = true
    r1Refusal(RpCaRefusal.STATE_PERSISTENCE_FAILED) {
        ca.issueCrl(now = R1_NOW, nextUpdate = R1_NOW.plus(Duration.ofHours(1)))
    }
    r1Refusal(RpCaRefusal.STATE_PERSISTENCE_FAILED) { ca.revoke(issued.serialNumber, RevocationReason.KEY_COMPROMISE) }
    r1Refusal(RpCaRefusal.STATE_PERSISTENCE_FAILED) { ca.issueRegistrationCertificate(r1Request("NTRBG-R1-NOPE")) }
    check(!ca.isRevoked(issued.serialNumber)) { "in-memory state advanced despite failed commit" }
    check(ca.currentCrlNumber() == 1L && store.load().crlNumber == 1L)

    store.failCommit = false
    store.failLoad = true
    r1Refusal(RpCaRefusal.STATE_PERSISTENCE_FAILED) {
        ca.issueCrl(now = R1_NOW, nextUpdate = R1_NOW.plus(Duration.ofHours(1)))
    }
    store.failLoad = false
    val crl = ca.issueCrl(now = R1_NOW, nextUpdate = R1_NOW.plus(Duration.ofHours(1)))
    check(crlNumberOf(crl) == BigInteger.TWO)
}

private fun r1DnInjectionRejected() {
    val ca = RpRegistrationCa(backend = r1Backend(), clock = { R1_NOW })
    val hostile = listOf("#1309476f76426720424e42", "#0500", "#3003020101", "#zz")
    for (value in hostile) {
        for (request in listOf(
            r1Request("NTRBG-R1-DN", legalName = value),
            r1Request(value),
        )) {
            try {
                ca.issueRegistrationCertificate(request)
                error("hostile DN value accepted: $value")
            } catch (failure: RpRegistrationCaException) {
                check(failure.refusal == RpCaRefusal.INVALID_REQUEST) { "unexpected refusal ${failure.refusal} for $value" }
            }
        }
        r1Refusal(RpCaRefusal.INVALID_COUNTRY_CODE) {
            ca.issueRegistrationCertificate(r1Request("NTRBG-R1-DN", countryCode = value))
        }
    }
    for (value in listOf("Back\\slash OOD", "Ctrl\u0001 OOD", "Tab\tName", "Del\u007F OOD", "New\nLine")) {
        r1Refusal(RpCaRefusal.INVALID_REQUEST) {
            ca.issueRegistrationCertificate(r1Request("NTRBG-R1-DN", legalName = value))
        }
    }
    // A '#' that is not leading is a literal character and is encoded as UTF8String.
    val ok = ca.issueRegistrationCertificate(r1Request("NTRBG-R1-DN", legalName = "Shop #1 OOD"))
    val verified = RpRegistrationCa.verifyRegistrationCertificateWithoutRevocationCheck(ok.certificate, ca.caCertificate, R1_NOW)
    check(verified.legalName == "Shop #1 OOD") { "legalName round-trip: ${verified.legalName}" }
}

private fun qcStatementIds(cert: X509Certificate): List<ASN1ObjectIdentifier> {
    val ext = requireNotNull(cert.getExtensionValue(Extension.qCStatements.id))
    val seq = ASN1Sequence.getInstance(ASN1OctetString.getInstance(ext).octets)
    return seq.map { QCStatement.getInstance(it).statementId }
}

private fun r1QcComplianceOptIn() {
    val backend = r1Backend()
    val defaultCa = RpRegistrationCa(backend = backend, clock = { R1_NOW })
    val nonQualified = defaultCa.issueRegistrationCertificate(r1Request("NTRBG-R1-NQ"))
    val nqIds = qcStatementIds(nonQualified.certificate)
    check(ETSIQCObjectIdentifiers.id_etsi_qcs_QcCompliance !in nqIds) { "QcCompliance asserted by non-qualified CA" }
    check(ETSIQCObjectIdentifiers.id_etsi_qcs_QcType in nqIds)
    RpRegistrationCa.verifyRegistrationCertificateWithoutRevocationCheck(nonQualified.certificate, backend.certificateChain().first(), R1_NOW)
    r1Refusal(RpCaRefusal.INVALID_EXTENSIONS) {
        RpRegistrationCa.verifyRegistrationCertificateWithoutRevocationCheck(
            nonQualified.certificate, backend.certificateChain().first(), R1_NOW, requireQcCompliance = true,
        )
    }

    val qualifiedCa = RpRegistrationCa(backend = backend, clock = { R1_NOW }, isQualifiedCa = true)
    val qualified = qualifiedCa.issueRegistrationCertificate(r1Request("NTRBG-R1-Q"))
    check(ETSIQCObjectIdentifiers.id_etsi_qcs_QcCompliance in qcStatementIds(qualified.certificate))
    RpRegistrationCa.verifyRegistrationCertificateWithoutRevocationCheck(
        qualified.certificate, backend.certificateChain().first(), R1_NOW, requireQcCompliance = true,
    )
}

private fun r1ExplicitNoCrlVerification() {
    val backend = r1Backend()
    val ca = RpRegistrationCa(backend = backend, clock = { R1_NOW })
    val issued = ca.issueRegistrationCertificate(r1Request("NTRBG-R1-NOCRL"))
    // The revocation-checking entry point takes a non-null CRL; skipping revocation needs the
    // explicitly named opt-out method.
    val crl = ca.issueCrl(now = R1_NOW, nextUpdate = R1_NOW.plus(Duration.ofHours(1)))
    RpRegistrationCa.verifyRegistrationCertificate(issued.certificate, backend.certificateChain().first(), crl, R1_NOW)
    ca.revoke(issued.serialNumber, RevocationReason.KEY_COMPROMISE)
    val revokedCrl = ca.issueCrl(now = R1_NOW, nextUpdate = R1_NOW.plus(Duration.ofHours(1)))
    r1Refusal(RpCaRefusal.CERTIFICATE_REVOKED) {
        RpRegistrationCa.verifyRegistrationCertificate(issued.certificate, backend.certificateChain().first(), revokedCrl, R1_NOW)
    }
    val unchecked = RpRegistrationCa.verifyRegistrationCertificateWithoutRevocationCheck(
        issued.certificate, backend.certificateChain().first(), R1_NOW,
    )
    check(unchecked.serialNumber == issued.serialNumber)
}

private fun r2MissingStateFailsClosed() {
    val dir = Files.createTempDirectory("bgow-rp-ca-missing")
    try {
        val statePath = dir.resolve("ca-state.txt")
        val backend = r1Backend()
        // Missing file without an explicit initialisation opt-in is a lost/mis-mounted volume.
        r1Refusal(RpCaRefusal.STATE_PERSISTENCE_FAILED) {
            RpRegistrationCa(backend = backend, clock = { R1_NOW }, stateStore = FileRpCaStateStore(statePath))
        }
        // A missing parent directory (unmounted volume) fails closed even with the opt-in.
        r1Refusal(RpCaRefusal.STATE_PERSISTENCE_FAILED) {
            RpRegistrationCa(
                backend = backend, clock = { R1_NOW },
                stateStore = FileRpCaStateStore(dir.resolve("absent/ca-state.txt"), initializeIfMissing = true),
            )
        }
        // Explicit initialisation creates the store exactly once.
        val store = FileRpCaStateStore(statePath)
        store.initializeNewStore()
        try {
            store.initializeNewStore()
            error("re-initialisation of an existing CA state must be refused")
        } catch (_: IOException) {
        }
        val ca = RpRegistrationCa(backend = backend, clock = { R1_NOW }, stateStore = store)
        ca.issueRegistrationCertificate(r1Request("NTRBG-R2-INIT"))
        ca.issueCrl(now = R1_NOW, nextUpdate = R1_NOW.plus(Duration.ofHours(1)))
        // The state file is lost after use: restart must refuse rather than restart CRLNumber at 1.
        Files.delete(statePath)
        r1Refusal(RpCaRefusal.STATE_PERSISTENCE_FAILED) {
            RpRegistrationCa(backend = backend, clock = { R1_NOW }, stateStore = FileRpCaStateStore(statePath))
        }
        r1Refusal(RpCaRefusal.STATE_PERSISTENCE_FAILED) {
            ca.issueCrl(now = R1_NOW, nextUpdate = R1_NOW.plus(Duration.ofHours(1)))
        }
    } finally {
        dir.toFile().deleteRecursively()
    }
}

private fun r2StateBoundToCaSpki() {
    val dir = Files.createTempDirectory("bgow-rp-ca-binding")
    try {
        val statePath = dir.resolve("ca-state.txt")
        val backend = r1Backend()
        val ca = RpRegistrationCa(
            backend = backend, clock = { R1_NOW }, stateStore = FileRpCaStateStore(statePath, initializeIfMissing = true),
        )
        val issued = ca.issueRegistrationCertificate(r1Request("NTRBG-R2-BIND"))
        val persisted = Files.readString(statePath)
        check(persisted.contains("\nca ") && !persisted.contains("\nca -")) { "state must be bound to the CA SPKI" }
        // Same DN, different key: a mis-mounted volume from another CA is refused.
        val foreign = InMemoryCaSigningBackend.createSelfSigned(
            keyPair = r1EcPair(),
            subjectDn = "CN=BG WRPRC Round1 CA, C=BG",
            notBefore = R1_NOW.minus(Duration.ofDays(30)),
            notAfter = R1_NOW.plus(Duration.ofDays(730)),
        )
        r1Refusal(RpCaRefusal.STATE_PERSISTENCE_FAILED) {
            RpRegistrationCa(backend = foreign, clock = { R1_NOW }, stateStore = FileRpCaStateStore(statePath))
        }
        // Stripping the binding from non-empty state is refused.
        val unbound = persisted.lines().joinToString("\n") { if (it.startsWith("ca ")) "ca -" else it }
        Files.writeString(statePath, unbound)
        r1Refusal(RpCaRefusal.STATE_PERSISTENCE_FAILED) {
            RpRegistrationCa(backend = backend, clock = { R1_NOW }, stateStore = FileRpCaStateStore(statePath))
        }
        // A certificate signed by another key (same issuer DN and serial) is refused on load.
        val forgedCa = RpRegistrationCa(backend = foreign, clock = { R1_NOW })
        val forged = forgedCa.issueRegistrationCertificate(r1Request("NTRBG-R2-BIND"))
        val b64 = java.util.Base64.getUrlEncoder().withoutPadding()
        val tampered = persisted.lines().joinToString("\n") { line ->
            if (!line.startsWith("issued ")) return@joinToString line
            val parts = line.split(' ').toMutableList()
            parts[1] = forged.serialNumber.toString(16)
            parts[2] = b64.encodeToString(forged.certificate.encoded)
            parts.joinToString(" ")
        }
        Files.writeString(statePath, tampered)
        r1Refusal(RpCaRefusal.STATE_PERSISTENCE_FAILED) {
            RpRegistrationCa(backend = backend, clock = { R1_NOW }, stateStore = FileRpCaStateStore(statePath))
        }
        Files.writeString(statePath, persisted)
        val restored = RpRegistrationCa(backend = backend, clock = { R1_NOW }, stateStore = FileRpCaStateStore(statePath))
        check(restored.issuedCertificate(issued.serialNumber) != null)
    } finally {
        dir.toFile().deleteRecursively()
    }
}

private fun r2SharedStoreAtomicUpdate() {
    val dir = Files.createTempDirectory("bgow-rp-ca-shared")
    try {
        val statePath = dir.resolve("ca-state.txt")
        val backend = r1Backend()
        FileRpCaStateStore(statePath).initializeNewStore()
        // Two CA instances (two store objects, as two processes would have) share one volume.
        val caA = RpRegistrationCa(backend = backend, clock = { R1_NOW }, stateStore = FileRpCaStateStore(statePath))
        val caB = RpRegistrationCa(backend = backend, clock = { R1_NOW }, stateStore = FileRpCaStateStore(statePath))
        val numbers = java.util.concurrent.ConcurrentLinkedQueue<BigInteger>()
        val threads = (0 until 8).map { index ->
            Thread {
                repeat(5) {
                    val ca = if (index % 2 == 0) caA else caB
                    numbers.add(crlNumberOf(ca.issueCrl(now = R1_NOW, nextUpdate = R1_NOW.plus(Duration.ofHours(1)))))
                }
            }.also { it.start() }
        }
        threads.forEach { it.join() }
        check(numbers.size == 40 && numbers.toSet().size == 40) { "CRLNumber reused across instances: $numbers" }
        check(numbers.max() == BigInteger.valueOf(40L))
        val issuedByA = caA.issueRegistrationCertificate(r1Request("NTRBG-R2-SHARED-A"))
        caB.revoke(issuedByA.serialNumber, RevocationReason.KEY_COMPROMISE)
        val crl = caA.issueCrl(now = R1_NOW, nextUpdate = R1_NOW.plus(Duration.ofHours(1)))
        check(crl.getRevokedCertificate(issuedByA.serialNumber) != null) { "revocation from peer instance lost" }
        check(crlNumberOf(crl) == BigInteger.valueOf(41L))
        // Versioned compare-and-swap: a stale snapshot cannot overwrite a newer one.
        val store = FileRpCaStateStore(statePath)
        val stale = store.load()
        store.update { it.copy(crlNumber = it.crlNumber + 1) }
        try {
            store.commit(stale.copy(crlNumber = 1L))
            error("stale compare-and-swap commit accepted")
        } catch (_: RpCaStateConflictException) {
        }
        check(store.load().version == stale.version + 1 && store.load().crlNumber == 42L)
    } finally {
        dir.toFile().deleteRecursively()
    }
}

/** Round-3 L5: revokedAt must lie within [certificate notBefore, now + 5 min] and never before the epoch. */
private fun r3RevokedAtBounded() {
    val dir = Files.createTempDirectory("bgow-rp-ca-r3-revoked-at")
    try {
        val statePath = dir.resolve("ca-state.txt")
        val backend = r1Backend()
        var now = R1_NOW
        val ca = RpRegistrationCa(backend = backend, clock = { now }, stateStore = FileRpCaStateStore(statePath, initializeIfMissing = true))
        val issued = ca.issueRegistrationCertificate(r1Request("NTRBG-R3-REVOKED-AT"))
        val notBefore = issued.certificate.notBefore.toInstant()

        // Pre-epoch, before the certificate's notBefore, and far in the future are all refused, and nothing is persisted.
        r1Refusal(RpCaRefusal.INVALID_REQUEST) { ca.revoke(issued.serialNumber, RevocationReason.KEY_COMPROMISE, Instant.ofEpochSecond(-1L)) }
        r1Refusal(RpCaRefusal.INVALID_REQUEST) { ca.revoke(issued.serialNumber, RevocationReason.KEY_COMPROMISE, Instant.parse("1900-01-01T00:00:00Z")) }
        r1Refusal(RpCaRefusal.INVALID_REQUEST) { ca.revoke(issued.serialNumber, RevocationReason.KEY_COMPROMISE, notBefore.minusSeconds(1)) }
        r1Refusal(RpCaRefusal.INVALID_REQUEST) { ca.revoke(issued.serialNumber, RevocationReason.KEY_COMPROMISE, now.plus(Duration.ofDays(3650))) }
        r1Refusal(RpCaRefusal.INVALID_REQUEST) { ca.revoke(issued.serialNumber, RevocationReason.KEY_COMPROMISE, now.plus(Duration.ofMinutes(5)).plusSeconds(1)) }
        check(!ca.isRevoked(issued.serialNumber)) { "refused revocation must not be persisted" }
        // The durable state stays decodable after the refusals (a negative epoch would brick restarts).
        check(!RpRegistrationCa(backend = backend, clock = { now }, stateStore = FileRpCaStateStore(statePath)).isRevoked(issued.serialNumber))

        // Boundaries are accepted: exactly notBefore (hold), then within the clock skew (permanent).
        ca.revoke(issued.serialNumber, RevocationReason.CERTIFICATE_HOLD, notBefore)
        now = now.plusSeconds(30)
        ca.revoke(issued.serialNumber, RevocationReason.KEY_COMPROMISE, now.plus(Duration.ofMinutes(5)))
        val restarted = RpRegistrationCa(backend = backend, clock = { now }, stateStore = FileRpCaStateStore(statePath))
        check(restarted.isRevoked(issued.serialNumber))
        val crl = restarted.issueCrl(now = now, nextUpdate = now.plus(Duration.ofHours(24)))
        val entry = requireNotNull(crl.getRevokedCertificate(issued.serialNumber))
        check(!entry.revocationDate.toInstant().isBefore(notBefore))
    } finally {
        dir.toFile().deleteRecursively()
    }
}
