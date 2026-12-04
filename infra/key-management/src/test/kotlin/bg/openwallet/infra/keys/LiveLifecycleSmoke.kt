package bg.openwallet.infra.keys

import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.time.Duration
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.Base64
import java.util.concurrent.atomic.AtomicReference
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Runs only in the task-owned SoftHSM2 container, one disposable token volume per mode; never in the portable Gradle
 * target. The real Pkcs11KeyBroker runs over a real token with its own lifecycle clock seam (the SVID clock stays
 * real, so 24 h and 180 d lifetimes are exercised without an expired SVID); an independent token session lists the
 * objects, and a restart closes the broker and opens a new one on the same volume.
 */
fun main(args: Array<String>) {
    require(args.size == 2)
    requireImageProductionClasses()
    liveLifecycle(args[0], Path.of(args[1]))
}

internal fun liveLifecycle(mode: String, moduleRoot: Path) {
    val domain = when (mode) {
        "record-15m" -> "pid-transient"
        "record-24h" -> "notification-handoff"
        "record-180d" -> "evidence"
        "ephemeral-15m" -> "verifier-response"
        "aead30", "aead30-crash", "aead30-corrupt-retired", "aead30-corrupt-current" -> "wallet-data"
        "mac30", "mac30-hardstop", "mac30-unreadable" -> "pid-provider-abca"
        "mac30-nonmac" -> "supply-chain-tooling"
        else -> error("unknown lifecycle mode")
    }
    val lab = LifecycleLab(domain, moduleRoot)
    when (mode) {
        "record-15m" -> rowMatrix(lab, recordRow(lab, Duration.ofMinutes(15)), mode)
        "record-24h" -> rowMatrix(lab, recordRow(lab, Duration.ofHours(24)), mode)
        "record-180d" -> rowMatrix(lab, recordRow(lab, Duration.ofDays(180)), mode)
        "ephemeral-15m" -> rowMatrix(lab, ephemeralRow(lab), mode)
        "aead30" -> aead30(lab)
        "aead30-crash" -> aead30Crash(lab)
        "aead30-corrupt-retired" -> aead30CorruptRetired(lab)
        "aead30-corrupt-current" -> aead30CorruptCurrent(lab)
        "mac30" -> mac30Rotation(lab)
        "mac30-hardstop" -> mac30HardStop(lab)
        "mac30-unreadable" -> mac30Unreadable(lab)
        "mac30-nonmac" -> mac30NonMac(lab)
    }
    println("LIVE_LIFECYCLE_${mode.uppercase().replace('-', '_')}=PASS")
}

private const val TOKEN_VOLUME = "/var/lib/softhsm/tokens"

private fun hex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it.toInt() and 0xff) }

private fun sha256Hex(text: String) = hex(MessageDigest.getInstance("SHA-256").digest(text.toByteArray(Charsets.UTF_8)))

private class LifecycleLab(val domain: String, moduleRoot: Path) {
    val catalogue: KeyCatalogue = KeyCatalogue.load(moduleRoot.resolve("catalogue.json"))
    val approver = TestOperatorApprover()
    private val issuer = TypedKeyBroker("lifecycle-probe", catalogue, SecureRandom(), Instant::now).provisionStaticCatalogue()
    private val root = CertificateFactory.getInstance("X.509")
        .generateCertificate(issuer.trustRootDer().inputStream()) as X509Certificate
    private val label = "bgow-probe-$domain"
    private val pin = Path.of("/tmp/token.pin")
    private var session: SoftHsmToken? = null
    val start: Instant = Instant.now().truncatedTo(ChronoUnit.SECONDS)
    val now = AtomicReference(start)
    val clockRefusal = AtomicReference<KeyBrokerRefusalException?>(null)

    fun svid(spiffeId: String): WorkloadSvid = issuer.issue(spiffeId)

    fun ownerSvid(definition: StaticKeyDefinition): WorkloadSvid = issuer.issue(authorisedSpiffeId(definition))

    fun makerChecker(action: String, keyId: String, keyVersionId: String): Set<Approval> =
        approver.makerChecker(action, domain, keyId, "", keyVersionId)

    fun custodianChecker(action: String, keyId: String, keyVersionId: String): Set<Approval> =
        approver.custodianChecker(action, domain, keyId, "", keyVersionId)

    /** A (re)start: a new token session and a new broker on the same volume, reading the same clock seam. */
    fun open(provision: Boolean = true): Pkcs11KeyBroker {
        val token = SoftHsmToken(label, pin)
        session = token
        val broker = try {
            Pkcs11KeyBroker(catalogue, domain, token, root, SecureRandom(), Instant::now,
                lifecycleClock = { clockRefusal.get()?.let { throw it }; now.get() },
                operatorApprovalKeys = approver.publicKeys, operatorApprovalRoles = approver.roles)
        } catch (failure: Throwable) {
            token.close()  // a start that fails closed must not leave the token logged in
            session = null
            throw failure
        }
        if (provision) broker.provisionStaticCatalogue()
        return broker
    }

    /** A crash leaves the token object gone while the durable state still names it; only with no broker open. */
    fun destroyOutOfBand(objectId: String) {
        check(session == null) { "out-of-band destruction needs the broker closed" }
        SoftHsmToken(label, pin).use { it.destroyIfPresent(objectId) }
    }

    fun close(broker: Pkcs11KeyBroker) {
        broker.close()
        session = null
    }

    /**
     * The object is listed in the real token: a find on the token's own objects, not on the broker's in-memory
     * state (a login is token-wide, so while no broker is open this opens a session of its own).
     */
    fun listed(objectId: String): Boolean {
        val open = session
        return if (open != null) present(open, objectId) else SoftHsmToken(label, pin).use { present(it, objectId) }
    }

    private fun present(token: SoftHsmToken, objectId: String): Boolean =
        try { token.requireAbsent(objectId); false } catch (_: SecurityException) { true }

    /** No request reaches the broker meanwhile: only its own expiry trigger can make the object disappear. */
    fun awaitAbsent(objectId: String): Boolean {
        val deadline = System.nanoTime() + 10_000_000_000L
        while (System.nanoTime() < deadline) {
            if (!listed(objectId)) return true
            Thread.sleep(50)
        }
        return false
    }

    fun life(keyId: String): List<String> =
        Files.readAllLines(Path.of("$TOKEN_VOLUME/.bgow-lifecycle/${sha256Hex(keyId)}.state"))

    fun ring(keyId: String): List<String> =
        Files.readAllLines(Path.of("$TOKEN_VOLUME/.bgow-envelope/${sha256Hex(keyId)}.state"))
}

private class Row(
    val domain: String,
    val lifetime: Duration,
    val keyId: (String) -> String,
    val create: (Pkcs11KeyBroker, String) -> Any,
    val versionOf: (Any) -> String,
    val use: (Pkcs11KeyBroker, String, Any) -> Unit,
    val expired: KeyBrokerRefusalReason,
    val terminal: (Pkcs11KeyBroker, String, Any) -> Unit,
    val owner: (String) -> WorkloadSvid,
)

private fun patternOf(lab: LifecycleLab): PatternKeyDefinition =
    lab.catalogue.patternKeys.single { it.domains == setOf(lab.domain) }

private fun recordRow(lab: LifecycleLab, lifetime: Duration): Row {
    val pattern = patternOf(lab)
    val plaintext = "synthetic record payload".toByteArray()
    val aad = "lifecycle/record".toByteArray()
    val digest = hex(MessageDigest.getInstance("SHA-256").digest(plaintext))
    fun keyId(suffix: String) = pattern.keyIdPattern.replace(Regex("\\{[a-z]+}"), suffix)
    fun owner(id: String) = lab.ownerSvid(StaticKeyDefinition(id, pattern.purpose, pattern.keyClass, pattern.serviceOwner, lab.domain))
    return Row(lab.domain, lifetime, ::keyId,
        { broker, id -> broker.wrap(owner(id), id, pattern.purpose, lab.domain, aad, plaintext.inputStream(), digest, 1024) },
        { handle -> (handle as OpaqueWrappedObject).keyVersionId },
        { broker, id, handle ->
            check(broker.unwrap(owner(id), handle as OpaqueWrappedObject, pattern.purpose, lab.domain, aad, 1024)
                .contentEquals(plaintext))
        },
        KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS,
        { broker, id, _ -> check(broker.destroyForCryptoErasure(owner(id), id, pattern.purpose, lab.domain)) },
        ::owner)
}

private fun ephemeralRow(lab: LifecycleLab): Row {
    val pattern = patternOf(lab)
    val plaintext = "synthetic ECDH-ES response".toByteArray()
    val partyV = "bgow-lifecycle-verifier".toByteArray()
    fun keyId(suffix: String) = pattern.keyIdPattern.replace(Regex("\\{[a-z]+}"), suffix)
    fun owner(id: String) = lab.ownerSvid(StaticKeyDefinition(id, pattern.purpose, pattern.keyClass, pattern.serviceOwner, lab.domain))
    fun digestOf(compact: ByteArray) = hex(MessageDigest.getInstance("SHA-256").digest(compact))
    return Row(lab.domain, Duration.ofMinutes(15), ::keyId,
        { broker, id ->
            val pub = broker.agreementPublic(owner(id), id, pattern.purpose, lab.domain, partyV, setOf("A128GCM"))
            pub.keyVersionId to joseCompact(pub, id, partyV, plaintext)
        },
        { handle -> (handle as Pair<*, *>).first as String },
        { broker, id, handle ->
            val compact = (handle as Pair<*, *>).second as ByteArray
            check(broker.decryptAgreement(owner(id), id, pattern.purpose, lab.domain, compact).contentEquals(plaintext))
        },
        KeyBrokerRefusalReason.AGREEMENT_EXPIRED,
        { broker, id, handle ->
            val compact = (handle as Pair<*, *>).second as ByteArray
            check(broker.decryptAgreement(owner(id), id, pattern.purpose, lab.domain, compact).contentEquals(plaintext))
            check(broker.finishAgreement(owner(id), id, pattern.purpose, lab.domain, digestOf(compact)))
        },
        ::owner)
}

/** A compact direct ECDH-ES / A128GCM response to the broker's public key, exactly as a wallet builds it. */
private fun joseCompact(public: OpaqueAgreementPublic, keyId: String, partyV: ByteArray, plaintext: ByteArray): ByteArray {
    val ephemeral = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    val curve = ephemeral.public as ECPublicKey
    val peer = KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(
        ECPoint(BigInteger(1, public.x), BigInteger(1, public.y)), curve.params))
    val z = KeyAgreement.getInstance("ECDH").apply { init(ephemeral.private); doPhase(peer, true) }.generateSecret()
    val apu = ByteArray(16).also(SecureRandom()::nextBytes)
    val b64: (ByteArray) -> String = { Base64.getUrlEncoder().withoutPadding().encodeToString(it) }
    val coordinate: (BigInteger) -> ByteArray = { value ->
        value.toByteArray().let { encoded -> ByteArray(32 - encoded.size.coerceAtMost(32)) + encoded.takeLast(32) }
    }
    val header = """{"alg":"ECDH-ES","enc":"A128GCM","epk":{"kty":"EC","crv":"P-256","x":"${b64(coordinate(curve.w.affineX))}","y":"${b64(coordinate(curve.w.affineY))}"},"apu":"${b64(apu)}","apv":"${b64(partyV)}","kid":"$keyId"}"""
    val protected = b64(header.toByteArray(Charsets.US_ASCII))
    val length: (ByteArray) -> ByteArray = { value -> ByteBuffer.allocate(4).putInt(value.size).array() + value }
    val otherInfo = length("A128GCM".toByteArray(Charsets.US_ASCII)) + length(apu) + length(partyV) +
        ByteBuffer.allocate(4).putInt(128).array()
    val cek = MessageDigest.getInstance("SHA-256").digest(byteArrayOf(0, 0, 0, 1) + z + otherInfo).copyOf(16)
    val iv = ByteArray(12).also(SecureRandom()::nextBytes)
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(cek, "AES"), GCMParameterSpec(128, iv))
    cipher.updateAAD(protected.toByteArray(Charsets.US_ASCII))
    val encrypted = cipher.doFinal(plaintext)
    return "$protected..${b64(iv)}.${b64(encrypted.copyOfRange(0, encrypted.size - 16))}.${b64(encrypted.copyOfRange(encrypted.size - 16, encrypted.size))}"
        .toByteArray(Charsets.US_ASCII)
}

/**
 * AC 1-4 for one row: the expiry is created_at plus exactly the stated lifetime; a use at expires_at - 1 s works and
 * at expires_at is refused; the token object is listed before and absent after with no request in between; a
 * destroy or terminal event before expiry works and expiry then does nothing further; a destroyed or expired id is
 * never re-instantiated, a restart before expiry neither resets nor extends the lifetime, and a restart after expiry
 * destroys the object before the broker serves.
 */
private fun rowMatrix(lab: LifecycleLab, row: Row, mode: String) {
    val lifetime = row.lifetime
    val domain = row.domain

    // S1: boundary, autonomous destruction, destroy and terminal events.
    val t1 = lab.start
    var broker = lab.open()
    val (a, b, c, d) = listOf("a1", "b1", "c1", "d1").map(row.keyId)
    val handles = listOf(a, b, c, d).associateWith { row.create(broker, it) }
    listOf(a, b, c, d).forEach { check(lab.listed(it)) { "$it was not listed after instantiation" } }
    lab.life(a).let {
        check(it.size == 7 && it[0] == "BGOW-LIFECYCLE-2" && it[1] == a) { "lifecycle record shape $it" }
        check(it[3] == t1.toString() && it[4] == t1.plus(lifetime).toString() && it[5] == "CURRENT") { "record $it" }
        val expectedVersion = if (domain == "verifier-response") "-" else row.versionOf(handles.getValue(a))
        check(it[6] == expectedVersion) { "lifecycle version $it" }
    }
    check(broker.destroy(row.owner(c), c, domain, lab.custodianChecker("DESTROY", c, row.versionOf(handles.getValue(c))))) {
        "the approved destroy of $c was refused"
    }
    check(!lab.listed(c)) { "$c still has a token object after destroy" }
    refuses(KeyBrokerRefusalReason.KEY_REUSE) { row.create(broker, c) }
    row.terminal(broker, d, handles.getValue(d))
    check(!lab.listed(d)) { "$d still has a token object after its terminal event" }
    refuses(KeyBrokerRefusalReason.KEY_REUSE) { row.create(broker, d) }
    lab.now.set(t1.plus(lifetime).minusSeconds(1))
    row.use(broker, a, handles.getValue(a))
    check(lab.listed(a) && lab.listed(b)) { "a key was destroyed before its expiry" }
    lab.now.set(t1.plus(lifetime))
    refuses(row.expired) { row.use(broker, a, handles.getValue(a)) }
    refuses(KeyBrokerRefusalReason.KEY_REUSE) { row.create(broker, a) }
    check(lab.awaitAbsent(b)) { "the unused key $b outlived its expiry" }
    check(!lab.listed(a)) { "$a still has a token object after its expiry" }
    lab.now.set(t1.plus(lifetime).plusSeconds(2))
    Thread.sleep(700)
    listOf(a, b, c, d).forEach { check(broker.status(it) == KeyStatus.DESTROYED) { "$it is not destroyed" } }
    check(lab.life(a)[5] == "EXPIRED" && lab.life(b)[5] == "EXPIRED") { "expired records say ${lab.life(a)[5]}/${lab.life(b)[5]}" }
    check(lab.life(c)[5] == "DESTROYED" && lab.life(d)[5] == "DESTROYED") { "destroyed records say ${lab.life(c)[5]}/${lab.life(d)[5]}" }
    lab.close(broker)

    // S2: restart before expiry.
    val t2 = lab.now.get().plusSeconds(60)
    lab.now.set(t2)
    broker = lab.open()
    val e = row.keyId("e1")
    val g = row.keyId("g1")
    val handleE = row.create(broker, e)
    val handleG = row.create(broker, g)
    check(broker.destroy(row.owner(g), g, domain, lab.custodianChecker("DESTROY", g, row.versionOf(handleG))))
    val recordBefore = lab.life(e)
    lab.now.set(t2.plus(lifetime.dividedBy(2)))
    lab.close(broker)
    broker = lab.open()
    check(lab.life(e) == recordBefore) { "a restart changed the lifetime record" }
    check(lab.listed(e))
    if (domain == "verifier-response") {
        refuses(KeyBrokerRefusalReason.UNKNOWN_KEY) { row.use(broker, e, handleE) }
    } else {
        row.use(broker, e, handleE)
    }
    refuses(KeyBrokerRefusalReason.KEY_REUSE) { row.create(broker, e) }
    refuses(KeyBrokerRefusalReason.KEY_REUSE) { row.create(broker, g) }
    lab.now.set(t2.plus(lifetime).minusSeconds(1))
    Thread.sleep(700)
    check(lab.listed(e)) { "the restarted broker destroyed $e before its original expiry" }
    lab.now.set(t2.plus(lifetime))
    check(lab.awaitAbsent(e)) { "the restarted broker did not destroy $e at its original expiry" }
    check(lab.life(e)[4] == t2.plus(lifetime).toString() && lab.life(e)[5] == "EXPIRED")
    lab.close(broker)

    // S3: restart after expiry.
    val t3 = lab.now.get().plusSeconds(60)
    lab.now.set(t3)
    broker = lab.open()
    val f = row.keyId("f1")
    row.create(broker, f)
    lab.close(broker)
    lab.now.set(t3.plus(lifetime).plusSeconds(1))
    check(lab.listed(f)) { "nothing may have destroyed $f while the broker was down" }
    broker = lab.open()
    check(!lab.listed(f)) { "the restarted broker served before destroying the expired $f" }
    check(lab.life(f)[5] == "EXPIRED")
    refuses(KeyBrokerRefusalReason.KEY_REUSE) { row.create(broker, f) }
    check(broker.status(f) == KeyStatus.DESTROYED)
    lab.close(broker)
    println("LIVE_LIFECYCLE_ROWS_${mode.uppercase().replace('-', '_')}=PASS")
}

/** AC 9 for AEAD-30 (wallet-data: 30 d, successor at day 23, 24 h decrypt-only overlap). */
private fun aead30(lab: LifecycleLab) {
    val keyId = "syn-data-wallet-provider"
    val domain = lab.domain
    val pattern = requireNotNull(lab.catalogue.pattern(keyId))
    val svid = lab.ownerSvid(StaticKeyDefinition(keyId, pattern.purpose, pattern.keyClass, pattern.serviceOwner, domain))
    val plaintext = "synthetic envelope payload".toByteArray()
    val aad = "lifecycle/aead30".toByteArray()
    val digest = hex(MessageDigest.getInstance("SHA-256").digest(plaintext))
    val day = Duration.ofDays(1)
    var broker = lab.open()
    fun wrap() = broker.wrap(svid, keyId, pattern.purpose, domain, aad, plaintext.inputStream(), digest, 1024)
    fun unwrap(wrapped: OpaqueWrappedObject) = broker.unwrap(svid, wrapped, pattern.purpose, domain, aad, 1024)
    fun rotate(approvals: Set<Approval>? = null) = broker.rotateEnvelope(
        svid,
        keyId,
        pattern.purpose,
        domain,
        approvals ?: lab.makerChecker("ROTATE_ENVELOPE", keyId, lab.ring(keyId)[3]),
    )
    fun currentObject() = lab.ring(keyId)[4]
    fun retiredObject() = lab.ring(keyId)[9]
    val t0 = lab.start

    // Cycle 1: successor at seven days remaining, overlap end destroys the superseded key with no request.
    val first = wrap()
    val firstObject = currentObject()
    check(lab.listed(firstObject))
    lab.now.set(t0.plus(day.multipliedBy(23)).minusSeconds(1))
    refuses(KeyBrokerRefusalReason.ROTATION_NOT_DUE) { rotate() }
    check(unwrap(first).contentEquals(plaintext))
    lab.now.set(t0.plus(day.multipliedBy(23)))
    refuses(KeyBrokerRefusalReason.ROTATION_REQUIRED) { wrap() }
    refuses(KeyBrokerRefusalReason.MISSING_DISTINCT_APPROVAL) { rotate(setOf(Approval("MAKER", "same"), Approval("CHECKER", "same"))) }
    val second = rotate()
    val secondWrapped = wrap()
    check(secondWrapped.keyVersionId == second)
    val overlapEnd = t0.plus(day.multipliedBy(23)).plus(Duration.ofHours(24))
    lab.now.set(overlapEnd.minusSeconds(1))
    Thread.sleep(700)
    check(unwrap(first).contentEquals(plaintext) && lab.listed(firstObject))
    lab.now.set(overlapEnd)
    refuses(KeyBrokerRefusalReason.DECRYPT_OVERLAP_EXPIRED) { unwrap(first) }  // the exact instant, before any expiry tick
    check(lab.awaitAbsent(firstObject)) { "the superseded AEAD-30 key outlived its overlap" }
    check(unwrap(secondWrapped).contentEquals(plaintext) && lab.listed(currentObject()))

    // Cycle 2: a rotation at day 29.5 is bounded by the superseded key's own 30 days, not by rotation + 24 h.
    val secondCreated = t0.plus(day.multipliedBy(23))
    val secondObject = currentObject()
    lab.now.set(secondCreated.plus(day.multipliedBy(29)).plus(Duration.ofHours(12)))
    val third = rotate()
    val thirdWrapped = wrap()
    check(thirdWrapped.keyVersionId == third)
    check(lab.ring(keyId)[13] == secondCreated.plus(day.multipliedBy(30)).toString()) { "retired until ${lab.ring(keyId)[13]}" }
    lab.now.set(secondCreated.plus(day.multipliedBy(30)).minusSeconds(1))
    Thread.sleep(700)
    check(unwrap(secondWrapped).contentEquals(plaintext) && lab.listed(secondObject))
    lab.now.set(secondCreated.plus(day.multipliedBy(30)))
    check(lab.awaitAbsent(secondObject)) { "the superseded key outlived its own 30 days" }
    refuses(KeyBrokerRefusalReason.DECRYPT_OVERLAP_EXPIRED) { unwrap(secondWrapped) }
    check(unwrap(thirdWrapped).contentEquals(plaintext))

    // Cycle 3: the schedule survives a restart, before and after the overlap end.
    val thirdCreated = secondCreated.plus(day.multipliedBy(29)).plus(Duration.ofHours(12))
    lab.now.set(thirdCreated.plus(day.multipliedBy(23)))
    val thirdObject = currentObject()
    val fourth = rotate()
    val fourthWrapped = wrap()
    check(fourthWrapped.keyVersionId == fourth)
    val fourthCreated = lab.now.get()
    val thirdEnd = fourthCreated.plus(Duration.ofHours(24))
    check(lab.ring(keyId)[13] == thirdEnd.toString())
    lab.now.set(thirdEnd.minusSeconds(3600))
    lab.close(broker)
    broker = lab.open()
    check(lab.listed(thirdObject) && unwrap(thirdWrapped).contentEquals(plaintext))
    lab.now.set(thirdEnd)
    check(lab.awaitAbsent(thirdObject)) { "the restarted broker did not destroy the superseded key at its original end" }
    refuses(KeyBrokerRefusalReason.DECRYPT_OVERLAP_EXPIRED) { unwrap(thirdWrapped) }

    // Cycle 4: the overlap ends while the broker is down; the restart destroys the key before serving.
    val fourthObject = currentObject()
    lab.now.set(fourthCreated.plus(day.multipliedBy(23)))
    val fifth = rotate()
    val fifthWrapped = wrap()
    check(fifthWrapped.keyVersionId == fifth)
    val fifthCreated = lab.now.get()
    val fourthEnd = fifthCreated.plus(Duration.ofHours(24))
    check(retiredObject() == fourthObject)
    lab.close(broker)
    lab.now.set(fourthEnd.plusSeconds(1))
    check(lab.listed(fourthObject))
    broker = lab.open()
    check(!lab.listed(fourthObject)) { "the restarted broker served before destroying the expired superseded key" }
    refuses(KeyBrokerRefusalReason.DECRYPT_OVERLAP_EXPIRED) { unwrap(fourthWrapped) }
    check(unwrap(fifthWrapped).contentEquals(plaintext))

    // The 30-day maximum life of the current key is unchanged.
    lab.now.set(fifthCreated.plus(day.multipliedBy(23)).minusSeconds(1))
    check(wrap().keyVersionId == fifth)
    lab.now.set(fifthCreated.plus(day.multipliedBy(30)).minusSeconds(1))
    refuses(KeyBrokerRefusalReason.ROTATION_REQUIRED) { wrap() }
    lab.now.set(fifthCreated.plus(day.multipliedBy(30)))
    refuses(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS) { wrap() }
    refuses(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS) { unwrap(fifthWrapped) }
    lab.close(broker)
}

/** One wallet-data AEAD-30 broker with the helpers the crash-window modes share. */
private class AeadProbe(val lab: LifecycleLab) {
    val keyId = "syn-data-wallet-provider"
    val pattern = requireNotNull(lab.catalogue.pattern(keyId))
    private val svid = lab.ownerSvid(StaticKeyDefinition(keyId, pattern.purpose, pattern.keyClass, pattern.serviceOwner, lab.domain))
    val plaintext = "synthetic envelope payload".toByteArray()
    private val aad = "lifecycle/aead30-crash".toByteArray()
    var broker = lab.open()
    fun wrap() = broker.wrap(svid, keyId, pattern.purpose, lab.domain, aad, plaintext.inputStream(),
        hex(MessageDigest.getInstance("SHA-256").digest(plaintext)), 1024)
    fun unwrap(wrapped: OpaqueWrappedObject) = broker.unwrap(svid, wrapped, pattern.purpose, lab.domain, aad, 1024)
    fun rotate() = broker.rotateEnvelope(
        svid,
        keyId,
        pattern.purpose,
        lab.domain,
        lab.makerChecker("ROTATE_ENVELOPE", keyId, lab.ring(keyId)[3]),
    )
    fun restart() { lab.close(broker); broker = lab.open() }
    fun currentObject() = lab.ring(keyId)[4]
    fun retiredObject() = lab.ring(keyId)[9]
}

/**
 * NB-C: the process died after destroying a superseded object and before persisting the ring. The next start reads the
 * destroyed state, keeps the current key usable and drops the predecessor. NB-G: the reason a destroyed predecessor is
 * refused with is DECRYPT_OVERLAP_EXPIRED while its id is remembered and UNKNOWN_KEY after one more restart.
 * J3: while the lifecycle clock refuses nothing is decided and a start fails closed; once it answers the sweep destroys
 * what is due against the original schedule.
 */
private fun aead30Crash(lab: LifecycleLab) {
    val p = AeadProbe(lab)
    val day = Duration.ofDays(1)
    val t0 = lab.start
    val first = p.wrap()
    val firstObject = p.currentObject()
    lab.now.set(t0.plus(day.multipliedBy(23)))
    val second = p.rotate()
    val secondWrapped = p.wrap()
    val overlapEnd = lab.now.get().plus(Duration.ofHours(24))
    check(p.retiredObject() == firstObject && lab.ring(p.keyId)[11] == "RETIRED_VALIDATION_ONLY") { "ring ${lab.ring(p.keyId)}" }
    lab.close(p.broker)
    lab.destroyOutOfBand(firstObject)
    check(!lab.listed(firstObject) && lab.ring(p.keyId)[11] == "RETIRED_VALIDATION_ONLY") { "the crash window was not reproduced" }
    lab.now.set(overlapEnd.plusSeconds(1))
    p.broker = lab.open()
    val survived = runCatching { p.unwrap(secondWrapped) }
    check(survived.getOrNull()?.contentEquals(p.plaintext) == true) { "the current key was lost to the crash window: ${survived.exceptionOrNull()}" }
    val minted = runCatching { p.wrap().keyVersionId }
    check(minted.getOrNull() == second) { "the current key no longer wraps after the crash window: ${minted.exceptionOrNull()}" }
    refuses(KeyBrokerRefusalReason.DECRYPT_OVERLAP_EXPIRED) { p.unwrap(first) }
    check(lab.ring(p.keyId)[8] == "-" && lab.ring(p.keyId)[13] == "-") { "the destroyed predecessor stayed in the ring ${lab.ring(p.keyId)}" }
    p.restart()
    refuses(KeyBrokerRefusalReason.UNKNOWN_KEY) { p.unwrap(first) }
    check(p.unwrap(secondWrapped).contentEquals(p.plaintext)) { "the current key was lost after the second restart" }

    // J3: the next superseded key is due while the clock refuses.
    val secondCreated = t0.plus(day.multipliedBy(23))
    lab.now.set(secondCreated.plus(day.multipliedBy(23)))
    val secondObject = p.currentObject()
    val third = p.rotate()
    val thirdWrapped = p.wrap()
    val thirdEnd = lab.now.get().plus(Duration.ofHours(24))
    check(p.retiredObject() == secondObject && lab.ring(p.keyId)[13] == thirdEnd.toString()) { "ring ${lab.ring(p.keyId)}" }
    lab.now.set(thirdEnd.plusSeconds(1))
    lab.clockRefusal.set(KeyBrokerRefusalException(KeyBrokerRefusalReason.MISSED_EXACT_TIME))
    Thread.sleep(800)
    check(lab.listed(secondObject)) { "the object was destroyed while the lifecycle clock refused" }
    refuses(KeyBrokerRefusalReason.MISSED_EXACT_TIME) { p.wrap() }
    lab.close(p.broker)
    refuses(KeyBrokerRefusalReason.MISSED_EXACT_TIME) { lab.open() }
    check(lab.listed(secondObject) && lab.ring(p.keyId)[13] == thirdEnd.toString()) { "state changed under a refusing clock" }
    lab.clockRefusal.set(null)
    p.broker = lab.open()
    check(!lab.listed(secondObject)) { "the startup sweep did not destroy the due superseded key" }
    check(p.unwrap(thirdWrapped).contentEquals(p.plaintext) && p.wrap().keyVersionId == third)
    lab.close(p.broker)
}

/** NB-C negative: a superseded object missing INSIDE its overlap is corruption; the whole ring refuses. */
private fun aead30CorruptRetired(lab: LifecycleLab) {
    val p = AeadProbe(lab)
    val t0 = lab.start
    p.wrap()
    lab.now.set(t0.plus(Duration.ofDays(23)))
    p.rotate()
    val secondWrapped = p.wrap()
    val retired = p.retiredObject()
    p.restart()
    check(p.unwrap(secondWrapped).contentEquals(p.plaintext)) { "control: the intact ring did not reload" }
    lab.close(p.broker)
    lab.destroyOutOfBand(retired)
    lab.now.set(lab.now.get().plus(Duration.ofHours(24)).minusSeconds(1))
    p.broker = lab.open()
    refuses(KeyBrokerRefusalReason.AUTHENTICATION_FAILED) { p.wrap() }
    refuses(KeyBrokerRefusalReason.AUTHENTICATION_FAILED) { p.unwrap(secondWrapped) }
    lab.close(p.broker)
}

/** NB-C negative: a missing CURRENT object is never tolerated, whatever the clock says. */
private fun aead30CorruptCurrent(lab: LifecycleLab) {
    val p = AeadProbe(lab)
    val wrapped = p.wrap()
    val current = p.currentObject()
    p.restart()
    check(p.unwrap(wrapped).contentEquals(p.plaintext)) { "control: the intact ring did not reload" }
    lab.close(p.broker)
    lab.destroyOutOfBand(current)
    lab.now.set(lab.start.plus(Duration.ofDays(40)))
    p.broker = lab.open()
    refuses(KeyBrokerRefusalReason.AUTHENTICATION_FAILED) { p.wrap() }
    refuses(KeyBrokerRefusalReason.AUTHENTICATION_FAILED) { p.unwrap(wrapped) }
    lab.close(p.broker)
}

/** AC 9 for MAC-30 (pid-provider-abca-mac: 30 d, mint until day 23, rotate at 23, 24 h verify-only predecessor). */
private fun mac30Rotation(lab: LifecycleLab) {
    val keyId = "pid-provider-abca-mac"
    val domain = lab.domain
    val definition = requireNotNull(lab.catalogue.static(keyId))
    val svid = lab.ownerSvid(definition)
    val payload = "association-reference".toByteArray()
    val day = Duration.ofDays(1)
    var broker = lab.open()
    fun mac() = broker.mac(svid, keyId, definition.purpose, domain, payload)
    fun lookup() = broker.macLookup(svid, keyId, definition.purpose, domain, payload)
    fun rotate(approvals: Set<Approval>? = null) = broker.rotateEnvelope(
        svid,
        keyId,
        definition.purpose,
        domain,
        approvals ?: lab.makerChecker("ROTATE_ENVELOPE", keyId, lab.ring(keyId)[3]),
    )
    fun tags(list: List<ByteArray>) = list.map(::hex)
    fun currentObject() = lab.ring(keyId)[4]
    fun retiredObject() = lab.ring(keyId)[9]
    val t0 = lab.start

    // Control: one tag from creation; the lookup is the lookup form of mac.
    val tagA = mac()
    check(tagA.size == 32)
    check(tags(lookup()) == listOf(hex(tagA))) { "macLookup returned ${tags(lookup())}" }
    val objectA = currentObject()
    check(lab.listed(objectA) && !lab.listed(keyId))
    // Refusals (each after the passing control above).
    refuses(KeyBrokerRefusalReason.WRONG_IDENTITY) {
        broker.macLookup(lab.svid("spiffe://bg-open-wallet.test/svc-verifier"), keyId, definition.purpose, domain, payload)
    }
    refuses(KeyBrokerRefusalReason.WRONG_DOMAIN) { broker.macLookup(svid, keyId, definition.purpose, "evidence", payload) }
    refuses(KeyBrokerRefusalReason.WRONG_PURPOSE) { broker.macLookup(svid, keyId, "WRONG_PURPOSE", domain, payload) }
    refuses(KeyBrokerRefusalReason.UNKNOWN_KEY) { broker.macLookup(svid, "pid-provider-abca-mac-other", definition.purpose, domain, payload) }
    lab.clockRefusal.set(KeyBrokerRefusalException(KeyBrokerRefusalReason.MISSED_EXACT_TIME))
    refuses(KeyBrokerRefusalReason.MISSED_EXACT_TIME) { lookup() }
    refuses(KeyBrokerRefusalReason.MISSED_EXACT_TIME) { mac() }
    lab.clockRefusal.set(null)
    check(tags(lookup()) == listOf(hex(tagA))) { "macLookup returned ${tags(lookup())}" }

    // Day 23 minus 1 s: still mintable, no successor; day 23: the mint needs the approved rotation, the lookup stays.
    lab.now.set(t0.plus(day.multipliedBy(23)).minusSeconds(1))
    check(mac().contentEquals(tagA))
    refuses(KeyBrokerRefusalReason.ROTATION_NOT_DUE) { rotate() }
    lab.now.set(t0.plus(day.multipliedBy(23)))
    refuses(KeyBrokerRefusalReason.ROTATION_REQUIRED) { mac() }
    check(tags(lookup()) == listOf(hex(tagA))) { "macLookup returned ${tags(lookup())}" }
    val ringBefore = lab.ring(keyId)
    refuses(KeyBrokerRefusalReason.MISSING_DISTINCT_APPROVAL) { rotate(setOf(Approval("MAKER", "same"), Approval("CHECKER", "same"))) }
    check(lab.ring(keyId) == ringBefore) { "an unapproved rotation changed the ring" }
    val successor = rotate()
    check(successor.startsWith("$keyId.") && lab.ring(keyId)[3] == successor)
    val tagB = mac()
    check(!tagB.contentEquals(tagA))
    // Current first, then the one bounded predecessor; durable across a restart.
    check(tags(lookup()) == listOf(hex(tagB), hex(tagA))) { "macLookup returned ${tags(lookup())}" }
    check(retiredObject() == objectA)
    lab.close(broker)
    broker = lab.open()
    check(tags(lookup()) == listOf(hex(tagB), hex(tagA))) { "macLookup returned ${tags(lookup())}" }
    val overlapEnd = t0.plus(day.multipliedBy(23)).plus(Duration.ofHours(24))
    lab.now.set(overlapEnd.minusSeconds(1))
    Thread.sleep(700)
    check(tags(lookup()) == listOf(hex(tagB), hex(tagA)) && lab.listed(objectA)) { "macLookup returned ${tags(lookup())}" }
    lab.now.set(overlapEnd)
    check(tags(lookup()) == listOf(hex(tagB))) { "the predecessor was offered at the end of its overlap" }
    check(lab.awaitAbsent(objectA)) { "the verify-only predecessor outlived its 24 hours" }

    // A rotation at day 29.5 of the successor: the predecessor is bounded by its own 30 days.
    val bCreated = t0.plus(day.multipliedBy(23))
    val objectB = currentObject()
    lab.now.set(bCreated.plus(day.multipliedBy(29)).plus(Duration.ofHours(12)))
    refuses(KeyBrokerRefusalReason.ROTATION_REQUIRED) { mac() }
    rotate()
    val tagC = mac()
    check(tags(lookup()) == listOf(hex(tagC), hex(tagB))) { "macLookup returned ${tags(lookup())}" }
    check(lab.ring(keyId)[13] == bCreated.plus(day.multipliedBy(30)).toString())
    lab.now.set(bCreated.plus(day.multipliedBy(30)).minusSeconds(1))
    Thread.sleep(700)
    check(tags(lookup()) == listOf(hex(tagC), hex(tagB)) && lab.listed(objectB)) { "macLookup returned ${tags(lookup())}" }
    lab.now.set(bCreated.plus(day.multipliedBy(30)))
    check(lab.awaitAbsent(objectB)) { "the predecessor outlived its own 30 days" }
    check(tags(lookup()) == listOf(hex(tagC))) { "macLookup returned ${tags(lookup())}" }

    // A revoked or destroyed current key refuses the lookup entirely.
    check(broker.revoke(svid, keyId, domain, lab.makerChecker("REVOKE", keyId, lab.ring(keyId)[3])))
    refuses(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS) { lookup() }
    refuses(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS) { mac() }
    check(broker.destroy(svid, keyId, domain, lab.custodianChecker("DESTROY", keyId, lab.ring(keyId)[3])))
    check(!lab.listed(currentObject()))
    refuses(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS) { lookup() }
    lab.close(broker)
}

/** AC 9 MAC-30 day 30: nothing is returned from the current key's day 30, mint or lookup. */
private fun mac30HardStop(lab: LifecycleLab) {
    val keyId = "pid-provider-abca-mac"
    val definition = requireNotNull(lab.catalogue.static(keyId))
    val svid = lab.ownerSvid(definition)
    val payload = "association-reference".toByteArray()
    val day = Duration.ofDays(1)
    val t0 = lab.start
    val broker = lab.open()
    val tag = broker.mac(svid, keyId, definition.purpose, lab.domain, payload)
    lab.now.set(t0.plus(day.multipliedBy(30)).minusSeconds(1))
    check(broker.macLookup(svid, keyId, definition.purpose, lab.domain, payload).map(::hex) == listOf(hex(tag)))
    refuses(KeyBrokerRefusalReason.ROTATION_REQUIRED) { broker.mac(svid, keyId, definition.purpose, lab.domain, payload) }
    lab.now.set(t0.plus(day.multipliedBy(30)))
    refuses(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS) { broker.mac(svid, keyId, definition.purpose, lab.domain, payload) }
    refuses(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS) { broker.macLookup(svid, keyId, definition.purpose, lab.domain, payload) }
    refuses(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS) {
        broker.rotateEnvelope(svid, keyId, definition.purpose, lab.domain,
            lab.makerChecker("ROTATE_ENVELOPE", keyId, lab.ring(keyId)[3]))
    }
    lab.close(broker)
}

/** AC 9: an unreadable durable ring record is a refusal, never a tag. */
private fun mac30Unreadable(lab: LifecycleLab) {
    val keyId = "pid-provider-abca-mac"
    val definition = requireNotNull(lab.catalogue.static(keyId))
    val svid = lab.ownerSvid(definition)
    val payload = "association-reference".toByteArray()
    var broker = lab.open()
    check(broker.macLookup(svid, keyId, definition.purpose, lab.domain, payload).size == 1)
    lab.close(broker)
    broker = lab.open(provision = false)
    check(broker.macLookup(svid, keyId, definition.purpose, lab.domain, payload).size == 1)  // control: state readable
    lab.close(broker)
    val state = Path.of("$TOKEN_VOLUME/.bgow-envelope/${sha256Hex(keyId)}.state")
    Files.writeString(state, "BGOW-ENVELOPE-1\n$keyId\ncorrupt\n")
    broker = lab.open(provision = false)
    refuses(KeyBrokerRefusalReason.AUTHENTICATION_FAILED) { broker.macLookup(svid, keyId, definition.purpose, lab.domain, payload) }
    refuses(KeyBrokerRefusalReason.AUTHENTICATION_FAILED) { broker.mac(svid, keyId, definition.purpose, lab.domain, payload) }
    lab.close(broker)
}

/** AC 9: a key that is not the MAC-30 key is refused by the lookup exactly as by mac. */
private fun mac30NonMac(lab: LifecycleLab) {
    val signer = requireNotNull(lab.catalogue.static("supply-chain-tool-signer"))
    val svid = lab.ownerSvid(signer)
    val payload = "association-reference".toByteArray()
    val broker = lab.open()
    check(broker.sign(svid, signer.keyId, signer.purpose, lab.domain, payload).signature.isNotEmpty())  // control
    refuses(KeyBrokerRefusalReason.WRONG_OPERATION) { broker.mac(svid, signer.keyId, signer.purpose, lab.domain, payload) }
    refuses(KeyBrokerRefusalReason.WRONG_OPERATION) { broker.macLookup(svid, signer.keyId, signer.purpose, lab.domain, payload) }
    lab.close(broker)
}
