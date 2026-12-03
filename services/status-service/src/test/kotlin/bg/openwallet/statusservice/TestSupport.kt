package bg.openwallet.statusservice

import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.cert.X509Certificate
import java.time.Clock
import java.time.Instant
import java.time.ZoneId
import java.util.Date

internal class TestSigner(
    override val logicalKeyId: String,
    val keyPair: KeyPair = KeyPairGenerator.getInstance("EC").also { it.initialize(256) }.generateKeyPair(),
    private val leafDer: ByteArray = ascii("test-leaf-$logicalKeyId"),
) : ProjectionSigner {
    override val keyVersionId = "$logicalKeyId.${B64.encodeToString(sha256(keyPair.public.encoded))}"
    override fun publicKeySpki(): ByteArray = keyPair.public.encoded.copyOf()
    override fun leafCertificateDer(): ByteArray = leafDer.copyOf()
    override fun signP1363(signingInput: ByteArray): ByteArray {
        val signature = Signature.getInstance("SHA256withECDSA")
        signature.initSign(keyPair.private)
        signature.update(signingInput.copyOf())
        return derEcdsaToLowP1363(signature.sign())
    }
}

internal class TestAuthority : TrustProjectionAuthority {
    var available = true
    override fun requireCurrent(logicalKeyId: String, keyVersionId: String) {
        if (!available || !keyVersionId.startsWith("$logicalKeyId.")) throw StatusRefusal(RefusalCode.AUTHORITY_UNAVAILABLE)
    }
}

internal class MutableClock(@Volatile private var now: Instant) : Clock() {
    override fun getZone(): ZoneId = ZoneId.of("UTC")
    override fun withZone(zone: ZoneId): Clock = this
    override fun instant(): Instant = now
    fun advanceSeconds(seconds: Long) { now = now.plusSeconds(seconds) }
    fun advanceMillis(millis: Long) { now = now.plusMillis(millis) }
}

internal fun selfSignedCa(keyPair: KeyPair, notBefore: Instant, notAfter: Instant): X509Certificate {
    val name = X500Name("CN=BGOW Test Status CA")
    val holder = JcaX509v3CertificateBuilder(
        name, BigInteger.ONE, Date.from(notBefore), Date.from(notAfter), name, keyPair.public,
    ).build(JcaContentSignerBuilder("SHA256withECDSA").build(keyPair.private))
    return JcaX509CertificateConverter().getCertificate(holder)
}

internal inline fun expectRefusal(code: RefusalCode, block: () -> Unit) {
    val refusal = try { block(); null } catch (failure: StatusRefusal) { failure }
    check(refusal?.code == code) { "expected $code, got ${refusal?.code}" }
}

internal fun association(created: Instant, rows: Int = 30): LifecycleAssociation {
    val poa = (0 until rows).map { ordinal ->
        PoaStatusReference(ordinal, "https://status.bg-open-wallet.test/poa/run/list", ordinal, created.plusSeconds(172_800))
    }
    return LifecycleAssociation(
        "onboarding-synthetic-v1", "AAAAAAAAAAAAAAAAAAAAAA", B64.encodeToString(ByteArray(16) { 7 }),
        StatusReference("https://status.bg-open-wallet.test/wia/run/list", 4), created.plusSeconds(172_800),
        StatusReference("https://status.bg-open-wallet.test/ka/run/list", 5), created.plusSeconds(172_800),
        poa, created, poa.maxOfOrNull(PoaStatusReference::credentialValidUntil) ?: created,
    )
}

/**
 * Test-only head verifier for chain mechanics tests whose heads are synthetic, unsigned byte strings.
 * Production composition always wires [SignedSnapshotHeadVerifier].
 */
internal val UNSIGNED_TEST_HEADS = SnapshotHeadVerifier { }
