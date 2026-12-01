package bg.openwallet.adapters.rpaccessca

import bg.openwallet.infra.keys.TypedKeyBroker
import bg.openwallet.infra.keys.WorkloadSvid
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.net.URI
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PublicKey
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.X509EncodedKeySpec
import java.time.Duration
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.Date
import java.util.concurrent.ConcurrentHashMap
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.DERUTF8String
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.CRLNumber
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.cert.X509v2CRLBuilder
import org.bouncycastle.cert.X509v3CertificateBuilder
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils
import org.bouncycastle.operator.ContentSigner
import org.bouncycastle.operator.DefaultSignatureAlgorithmIdentifierFinder

const val PROFILE_ID: String = "onboarding-synthetic-v1"
const val FULL_PROFILE_ID: String = "synthetic-full-v1"
const val ACCESS_PROFILE: String = "SYNTHETIC_WRP_ACCESS_P256"
const val CA_KEY_ID: String = "rp-access-ca"
const val CA_PURPOSE: String = "RP_READER_ACCESS_CERTIFICATE_ISSUANCE"
const val CA_DOMAIN: String = "rp-access"
const val ONLINE_KEY_ID: String = "verifier-request-signer"
const val ONLINE_KEY_PURPOSE: String = "REMOTE_JAR_REQUEST_SIGNING"
const val ONLINE_KEY_DOMAIN: String = "verifier-request"
const val READER_AUTH_EKU_OID: String = "1.0.18013.5.1.6"
const val ROOT_ARTEFACT_ID: String = "ROOT_RP_ACCESS_CA_CERTIFICATE"
const val CRL_ARTEFACT_ID: String = "STATUS_RP_ACCESS_CRL"

internal const val ECDSA_SHA256_OID = "1.2.840.10045.4.3.2"
private const val CRL_DP_PREFIX = "https://trust.bg-open-wallet.test/rp-access/"
internal const val ROOT_BINDING_EXTENSION_OID = "1.3.6.1.4.1.55555.24.1"
internal const val LEAF_BINDING_EXTENSION_OID = "1.3.6.1.4.1.55555.24.2"
const val ACTOR_BINDING_EXTENSION_OID: String = "1.3.6.1.4.1.55555.24.3"
internal const val ONLINE_CHANNEL = "ONLINE_OPENID4VP"
internal const val READER_AUTH_CHANNEL = "PROXIMITY_ISO_18013_5"
internal val MAX_LEAF_VALIDITY: Duration = Duration.ofDays(30)
internal val ROOT_PUBLICATION_TAIL: Duration = Duration.ofDays(31)
internal val MAX_CRL_VALIDITY: Duration = Duration.ofHours(24)
private val P256_ORDER = BigInteger("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)

/**
 * One admitted online request-object/JAR signing actor. The actor is the
 * authorization subject: its logical key, catalogue purpose, catalogue
 * namespace and HTTPS authority are bound together and never mixed.
 */
data class OnlineActor(
    val actorId: String,
    val rpId: String,
    val keyId: String,
    val purpose: String,
    val namespace: String,
    val domain: String,
)

/**
 * Build-and-deployment selection for the access CA. The parent selection admits
 * exactly the single verifier-request signer; the FULL selection admits exactly
 * the four actor-specific leaves. There is no runtime fallback between them.
 */
enum class AccessSelection(val profileId: String, val onlineActors: List<OnlineActor>) {
    SYNTHETIC_E2E_V1(
        PROFILE_ID,
        listOf(
            OnlineActor(
                actorId = "RP-SYN-EGOV-LOGIN",
                rpId = "rp-syn-egov-login",
                keyId = ONLINE_KEY_ID,
                purpose = ONLINE_KEY_PURPOSE,
                namespace = ONLINE_KEY_DOMAIN,
                domain = "egov-login.rp.bg-open-wallet.test",
            ),
        ),
    ),
    SYNTHETIC_FULL_V1(
        FULL_PROFILE_ID,
        listOf(
            OnlineActor(
                actorId = "RP-SYN-BROWSER-INTERMEDIARY",
                rpId = "rp-syn-browser-intermediary",
                keyId = "browser-intermediary-request-signer",
                purpose = "BROWSER_INTERMEDIARY_REMOTE_JAR_REQUEST_SIGNING",
                namespace = "browser-intermediary-request",
                domain = "egov-login.rp.bg-open-wallet.test",
            ),
            OnlineActor(
                actorId = "RP-SYN-DEMO-MEMBERSHIP-A",
                rpId = "rp-syn-demo-membership-a",
                keyId = "membership-rp-a-request-signer",
                purpose = "MEMBERSHIP_RP_A_REMOTE_JAR_REQUEST_SIGNING",
                namespace = "membership-rp-a-request",
                domain = "membership.rp.bg-open-wallet.test",
            ),
            OnlineActor(
                actorId = "RP-SYN-DEMO-MEMBERSHIP-B",
                rpId = "rp-syn-demo-membership-b",
                keyId = "membership-rp-b-request-signer",
                purpose = "MEMBERSHIP_RP_B_REMOTE_JAR_REQUEST_SIGNING",
                namespace = "membership-rp-b-request",
                domain = "membership.rp.bg-open-wallet.test",
            ),
            OnlineActor(
                actorId = "RP-SYN-TS12-PAYMENT",
                rpId = "rp-syn-ts12-payment",
                keyId = "payment-rp-request-signer",
                purpose = "TS12_PAYMENT_RP_REMOTE_JAR_REQUEST_SIGNING",
                namespace = "payment-rp-request",
                domain = "payment.rp.bg-open-wallet.test",
            ),
        ),
    );

    fun actor(actorId: String): OnlineActor? = onlineActors.singleOrNull { it.actorId == actorId }

    init {
        require(onlineActors.map { it.actorId }.toSet().size == onlineActors.size)
        require(onlineActors.map { it.keyId }.toSet().size == onlineActors.size)
        require(onlineActors.map { it.purpose }.toSet().size == onlineActors.size)
        require(onlineActors.map { it.namespace }.toSet().size == onlineActors.size)
        require(onlineActors.map { it.rpId }.toSet().size == onlineActors.size)
    }
}

/** The inherited single E2E online actor. */
val E2E_ONLINE_ACTOR: OnlineActor = AccessSelection.SYNTHETIC_E2E_V1.onlineActors.single()

/** Narrow CA operation surface. No method can export private key/provider/session/PIN state. */
interface CaKeyBroker {
    val keyVersionId: String
    fun publicKeySpki(): ByteArray
    fun signCertificateOrCrl(tbsDer: ByteArray): ByteArray
}

/** Adapter over the canonical OPS-KEYS typed broker and exact rp-access catalogue row. */
class OpsKeysCaKeyBroker(
    private val broker: TypedKeyBroker,
    private val svid: WorkloadSvid,
) : CaKeyBroker {
    private val publicProjection by lazy {
        broker.sign(svid, CA_KEY_ID, CA_PURPOSE, CA_DOMAIN, "BGOW_RP_ACCESS_CA_PUBLIC_KEY_V1".toByteArray(Charsets.US_ASCII))
    }

    override val keyVersionId: String
        get() = publicProjection.keyVersionId

    override fun publicKeySpki(): ByteArray = publicProjection.publicKeySpki.clone()

    override fun signCertificateOrCrl(tbsDer: ByteArray): ByteArray =
        broker.sign(svid, CA_KEY_ID, CA_PURPOSE, CA_DOMAIN, tbsDer.clone()).also {
            check(it.keyVersionId == keyVersionId) { "CA key version changed inside a run" }
            check(it.publicKeySpki.contentEquals(publicProjection.publicKeySpki)) { "CA public key changed inside a run" }
        }.signature.clone()
}

/** Online leaf key projection; the private key remains in its separate typed broker domain. */
class OpsKeysOnlineLeafKey(
    private val broker: TypedKeyBroker,
    private val svid: WorkloadSvid,
    private val actor: OnlineActor = E2E_ONLINE_ACTOR,
) {
    private val projection by lazy {
        broker.sign(
            svid,
            actor.keyId,
            actor.purpose,
            actor.namespace,
            "BGOW_ONLINE_LEAF_PUBLIC_KEY_V1".toByteArray(Charsets.US_ASCII),
        )
    }

    fun binding(): OnlineLeafKeyBinding = OnlineLeafKeyBinding(
        keyVersionId = projection.keyVersionId,
        publicKeySpki = projection.publicKeySpki,
        actor = actor,
    )
}

sealed interface LeafKeyBinding {
    val keyId: String
    val publicKeySpki: ByteArray
}

class OnlineLeafKeyBinding(
    val keyVersionId: String,
    publicKeySpki: ByteArray,
    val actor: OnlineActor = E2E_ONLINE_ACTOR,
) : LeafKeyBinding {
    override val keyId: String = keyVersionId
    private val storedPublicKeySpki: ByteArray = publicKeySpki.clone()
    override val publicKeySpki: ByteArray
        get() = storedPublicKeySpki.clone()

    init {
        require(keyVersionId.startsWith("${actor.keyId}.")) { "online leaf is not the brokered actor key" }
        requireP256(storedPublicKeySpki)
    }
}

class ReaderAuthLeafKeyBinding(
    val deviceLocalKeyId: String,
    publicKeySpki: ByteArray,
) : LeafKeyBinding {
    override val keyId: String = deviceLocalKeyId
    private val storedPublicKeySpki: ByteArray = publicKeySpki.clone()
    override val publicKeySpki: ByteArray
        get() = storedPublicKeySpki.clone()

    init {
        require(deviceLocalKeyId.startsWith("reader-device-local:")) { "ReaderAuth key is not device-local" }
        require(!deviceLocalKeyId.startsWith(ONLINE_KEY_ID)) { "ReaderAuth key cannot be the online broker key" }
        requireP256(storedPublicKeySpki)
    }
}

enum class AccessPurpose {
    ONLINE_OPENID4VP,
    PROXIMITY_READER_AUTH,
}

data class RpBinding(
    val rpId: String,
    val serviceId: String,
    val serviceInstanceId: String,
    val intendedUse: String,
    val policyVersion: String,
    val allowedAttributesSha256: String,
) {
    init {
        require(rpId.matches(Regex("^rp-syn-[a-z0-9-]{1,80}$")))
        require(serviceId.startsWith("urn:bgow:synthetic:service:"))
        require(serviceInstanceId.matches(Regex("^[a-z0-9-]{3,96}$")))
        require(intendedUse.matches(Regex("^[A-Z0-9_]{3,96}$")))
        require(policyVersion.matches(Regex("^[A-Za-z0-9._-]{1,64}$")))
        require(allowedAttributesSha256.matches(Regex("^[0-9a-f]{64}$")))
    }
}

class RunHorizon(
    val profileId: String,
    val runId: String,
    runStart: Instant,
    teardown: Instant,
    val selection: AccessSelection = AccessSelection.SYNTHETIC_E2E_V1,
) {
    val runStart: Instant = runStart.truncatedTo(ChronoUnit.SECONDS)
    val teardown: Instant = teardown.truncatedTo(ChronoUnit.SECONDS)

    init {
        require(profileId == selection.profileId)
        require(runId.matches(Regex("^[A-Za-z0-9_-]{16,64}$")))
        val duration = Duration.between(this.runStart, this.teardown)
        require(duration > Duration.ofHours(24) && duration <= Duration.ofDays(30))
    }

    // Canon's 61-day maximum is the composition of the validated 30-day run cap
    // and this 31-day publication tail. There is no independent local horizon.
    val rootNotAfter: Instant = this.teardown.plus(ROOT_PUBLICATION_TAIL)

    override fun equals(other: Any?): Boolean = other is RunHorizon &&
        profileId == other.profileId &&
        runId == other.runId &&
        runStart == other.runStart &&
        teardown == other.teardown &&
        selection == other.selection

    override fun hashCode(): Int {
        var result = profileId.hashCode()
        result = 31 * result + runId.hashCode()
        result = 31 * result + runStart.hashCode()
        result = 31 * result + teardown.hashCode()
        result = 31 * result + selection.hashCode()
        return result
    }

    override fun toString(): String =
        "RunHorizon(profileId=$profileId, runId=$runId, runStart=$runStart, teardown=$teardown, selection=$selection)"
}

data class IssueRequest(
    val requestId: String,
    val profileId: String,
    val runId: String,
    val binding: RpBinding,
    val purpose: AccessPurpose,
    val keyBinding: LeafKeyBinding,
    val notBefore: Instant,
    val requestedNotAfter: Instant,
    /** HTTPS authority the online actor is registered for; unused on the proximity channel. */
    val actorDomain: String = E2E_ONLINE_ACTOR.domain,
)

data class AccessCertificateReference(
    val profileId: String,
    val runId: String,
    val leafDerSha256: String,
    val leafSpkiSha256: String,
    val leafKeyId: String,
    val issuerKeyId: String,
    val serialHex: String,
    val subjectCn: String,
    val notBefore: Instant,
    val notAfter: Instant,
    val crlDistributionPoint: String,
    val purpose: AccessPurpose,
    val binding: RpBinding,
)

class IssuedAccessCertificate(
    storedDer: ByteArray,
    val reference: AccessCertificateReference,
) {
    private val storedDer: ByteArray = storedDer.clone()
    fun der(): ByteArray = storedDer.clone()
}

class CrlArtifact(
    storedDer: ByteArray,
    val artefactId: String,
    val profileId: String,
    val runId: String,
    val number: BigInteger,
    val thisUpdate: Instant,
    val nextUpdate: Instant,
    val publishedAt: Instant,
) {
    private val storedDer: ByteArray = storedDer.clone()
    fun der(): ByteArray = storedDer.clone()
}

enum class Refusal {
    WRONG_PROFILE,
    WRONG_RUN,
    WRONG_KEY_BINDING,
    UNKNOWN_ACTOR,
    WRONG_ACTOR_RP_RECORD,
    WRONG_ACTOR_DOMAIN,
    CROSS_CHANNEL_KEY_REUSE,
    OUTSIDE_RUN_HORIZON,
    REPLAY_CONFLICT,
    UNKNOWN_CERTIFICATE,
    BINDING_MISMATCH,
    REAL_CA_ROUTE_ABSENT,
}

class RequestRefused(val reason: Refusal) : IllegalArgumentException(reason.name)

sealed interface RouteAttempt {
    data class Refused(val reason: Refusal, val attemptedEndpoint: URI) : RouteAttempt
}

/**
 * One run-scoped synthetic CA. The constructor has no HTTP/provider client, so
 * real-CA egress and fallback are absent by construction rather than selected by configuration.
 */
class SyntheticRpAccessCa(
    val horizon: RunHorizon,
    private val caBroker: CaKeyBroker,
    private val clock: () -> Instant,
    private val random: SecureRandom = SecureRandom(),
) {
    private data class KeyOwner(
        val purpose: AccessPurpose,
        val actorId: String?,
        val rpId: String,
    )

    private val issuedByRequest = ConcurrentHashMap<String, Pair<String, IssuedAccessCertificate>>()
    private val issuedBySerial = ConcurrentHashMap<BigInteger, IssuedAccessCertificate>()
    private val ownerBySpki = ConcurrentHashMap<String, KeyOwner>()
    private val revoked = ConcurrentHashMap<BigInteger, Instant>()
    private val issuerName = X500Name("CN=BGOW Synthetic RP Access CA ${horizon.runId}")
    private val issuerSpkiBytes = caBroker.publicKeySpki().clone().also(::requireP256)
    private val issuerSpkiDigest = sha256(issuerSpkiBytes)
    private val issuerSpki = SubjectPublicKeyInfo.getInstance(issuerSpkiBytes)
    private val extensionUtils = JcaX509ExtensionUtils()

    val rootCertificate: IssuedRootCertificate = createRoot()
    @Volatile private var currentCrl: CrlArtifact = createCrl(BigInteger.ZERO, clock(), emptyMap())

    @Synchronized
    fun issue(request: IssueRequest): IssuedAccessCertificate {
        val now = clock().truncatedTo(ChronoUnit.SECONDS)
        val notBefore = request.notBefore.truncatedTo(ChronoUnit.SECONDS)
        val notAfter = request.requestedNotAfter.truncatedTo(ChronoUnit.SECONDS)
        validateRequest(request, now, notBefore)
        val digest = requestDigest(request)
        issuedByRequest[request.requestId]?.let { prior ->
            if (prior.first != digest) throw RequestRefused(Refusal.REPLAY_CONFLICT)
            return prior.second
        }

        val spkiDigest = sha256(request.keyBinding.publicKeySpki)
        if (spkiDigest == issuerSpkiDigest) {
            throw RequestRefused(Refusal.WRONG_KEY_BINDING)
        }
        val keyOwner = KeyOwner(
            purpose = request.purpose,
            actorId = (request.keyBinding as? OnlineLeafKeyBinding)?.actor?.actorId,
            rpId = request.binding.rpId,
        )
        val priorOwner = ownerBySpki[spkiDigest]
        if (priorOwner != null && priorOwner != keyOwner) {
            throw RequestRefused(Refusal.CROSS_CHANNEL_KEY_REUSE)
        }

        val maximumNotAfter = minOf(notBefore.plus(MAX_LEAF_VALIDITY), horizon.teardown, horizon.rootNotAfter)
        if (!notBefore.isBefore(notAfter) || notAfter > maximumNotAfter) {
            throw RequestRefused(Refusal.OUTSIDE_RUN_HORIZON)
        }
        val serial = randomSerial()
        val subjectCn = "${horizon.runId}:${request.binding.rpId}"
        val leafDer = createLeaf(serial, subjectCn, request, notBefore, notAfter)
        val certificate = parseCertificate(leafDer)
        val reference = AccessCertificateReference(
            profileId = request.profileId,
            runId = request.runId,
            leafDerSha256 = sha256(leafDer),
            leafSpkiSha256 = sha256(certificate.publicKey.encoded),
            leafKeyId = request.keyBinding.keyId,
            issuerKeyId = CA_KEY_ID,
            serialHex = serial.toString(16),
            subjectCn = subjectCn,
            notBefore = certificate.notBefore.toInstant(),
            notAfter = certificate.notAfter.toInstant(),
            crlDistributionPoint = crlDistributionPoint(horizon.runId),
            purpose = request.purpose,
            binding = request.binding,
        )
        val issued = IssuedAccessCertificate(leafDer, reference)

        // The synchronized commit point is reached only after every request refusal and
        // every fallible certificate construction/parsing step has completed.
        issuedByRequest[request.requestId] = digest to issued
        issuedBySerial[serial] = issued
        ownerBySpki[spkiDigest] = keyOwner
        return issued
    }

    @Synchronized
    fun revoke(reference: AccessCertificateReference): CrlArtifact {
        if (reference.profileId != horizon.profileId) throw RequestRefused(Refusal.WRONG_PROFILE)
        if (reference.runId != horizon.runId) throw RequestRefused(Refusal.WRONG_RUN)
        val serial = runCatching { BigInteger(reference.serialHex, 16) }
            .getOrElse { throw RequestRefused(Refusal.UNKNOWN_CERTIFICATE) }
        val issued = issuedBySerial[serial] ?: throw RequestRefused(Refusal.UNKNOWN_CERTIFICATE)
        if (issued.reference != reference) throw RequestRefused(Refusal.BINDING_MISMATCH)
        if (revoked.containsKey(serial)) return currentCrl

        val revokedAt = clock()
        val revokedAtWholeSecond = revokedAt.truncatedTo(ChronoUnit.SECONDS)
        val prospectiveRevocations = revoked.toMap() + (serial to revokedAtWholeSecond)
        val publication = createCrl(currentCrl.number.add(BigInteger.ONE), revokedAt, prospectiveRevocations)
        check(Duration.between(revokedAt, publication.publishedAt) <= Duration.ofMinutes(15))

        // Signing, DER construction and the publication-bound check all precede this
        // single commit point. A failed attempt therefore cannot reserve the serial,
        // advance the CRL number or replace the published CRL.
        revoked[serial] = revokedAtWholeSecond
        currentCrl = publication
        return publication
    }

    @Synchronized
    fun refreshCrl(): CrlArtifact {
        val refreshedAt = clock()
        val publication = createCrl(currentCrl.number.add(BigInteger.ONE), refreshedAt, revoked.toMap())
        currentCrl = publication
        return publication
    }

    fun publishedCrl(): CrlArtifact {
        val snapshot = currentCrl
        return CrlArtifact(
            snapshot.der(),
            snapshot.artefactId,
            snapshot.profileId,
            snapshot.runId,
            snapshot.number,
            snapshot.thisUpdate,
            snapshot.nextUpdate,
            snapshot.publishedAt,
        )
    }

    fun attemptRealCa(endpoint: URI): RouteAttempt = RouteAttempt.Refused(Refusal.REAL_CA_ROUTE_ABSENT, endpoint)

    private fun validateRequest(request: IssueRequest, now: Instant, notBefore: Instant) {
        if (request.profileId != horizon.profileId) throw RequestRefused(Refusal.WRONG_PROFILE)
        if (request.runId != horizon.runId) throw RequestRefused(Refusal.WRONG_RUN)
        if (now < horizon.runStart || now >= horizon.teardown || notBefore < horizon.runStart || notBefore >= horizon.teardown) {
            throw RequestRefused(Refusal.OUTSIDE_RUN_HORIZON)
        }
        val correctBinding = when (request.purpose) {
            AccessPurpose.ONLINE_OPENID4VP -> request.keyBinding is OnlineLeafKeyBinding
            AccessPurpose.PROXIMITY_READER_AUTH -> request.keyBinding is ReaderAuthLeafKeyBinding
        }
        if (!correctBinding) throw RequestRefused(Refusal.WRONG_KEY_BINDING)
        val online = request.keyBinding as? OnlineLeafKeyBinding ?: return
        // The actor is admitted by the selected profile only. An unknown actor,
        // the E2E signer under a FULL selection and a FULL actor under the E2E
        // selection all fail here, before any certificate byte is produced.
        val admitted = horizon.selection.actor(online.actor.actorId)
        if (admitted != online.actor) throw RequestRefused(Refusal.UNKNOWN_ACTOR)
        if (request.binding.rpId != admitted.rpId) throw RequestRefused(Refusal.WRONG_ACTOR_RP_RECORD)
        if (request.actorDomain != admitted.domain) throw RequestRefused(Refusal.WRONG_ACTOR_DOMAIN)
    }

    private fun createRoot(): IssuedRootCertificate {
        val serial = randomSerial()
        val builder = X509v3CertificateBuilder(
            issuerName,
            serial,
            Date.from(horizon.runStart),
            Date.from(horizon.rootNotAfter),
            issuerName,
            issuerSpki,
        )
        val ski = extensionUtils.createSubjectKeyIdentifier(issuerSpki)
        builder.addExtension(Extension.basicConstraints, true, BasicConstraints(0))
        builder.addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign))
        builder.addExtension(Extension.subjectKeyIdentifier, false, ski)
        builder.addExtension(Extension.authorityKeyIdentifier, false, AuthorityKeyIdentifier(ski.keyIdentifier))
        builder.addExtension(
            ASN1ObjectIdentifier(ROOT_BINDING_EXTENSION_OID),
            true,
            stringSequence(
                ACCESS_PROFILE,
                horizon.profileId,
                horizon.runId,
                horizon.runStart.toString(),
                horizon.teardown.toString(),
            ),
        )
        val der = builder.build(BrokerContentSigner(caBroker)).encoded
        val parsed = parseCertificate(der)
        parsed.verify(parsed.publicKey)
        return IssuedRootCertificate(der, ROOT_ARTEFACT_ID, horizon.profileId, horizon.runId, caBroker.keyVersionId)
    }

    private fun createLeaf(
        serial: BigInteger,
        subjectCn: String,
        request: IssueRequest,
        notBefore: Instant,
        notAfter: Instant,
    ): ByteArray {
        val spki = SubjectPublicKeyInfo.getInstance(request.keyBinding.publicKeySpki)
        val builder = X509v3CertificateBuilder(
            issuerName,
            serial,
            Date.from(notBefore),
            Date.from(notAfter),
            X500Name("CN=$subjectCn"),
            spki,
        )
        val issuerSki = extensionUtils.createSubjectKeyIdentifier(issuerSpki)
        builder.addExtension(Extension.basicConstraints, true, BasicConstraints(false))
        builder.addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
        builder.addExtension(
            Extension.extendedKeyUsage,
            false,
            ExtendedKeyUsage(KeyPurposeId.getInstance(ASN1ObjectIdentifier(READER_AUTH_EKU_OID))),
        )
        builder.addExtension(Extension.authorityKeyIdentifier, false, AuthorityKeyIdentifier(issuerSki.keyIdentifier))
        builder.addExtension(Extension.subjectKeyIdentifier, false, extensionUtils.createSubjectKeyIdentifier(spki))
        val distributionPoint = GeneralNames(GeneralName(GeneralName.uniformResourceIdentifier, crlDistributionPoint(horizon.runId)))
        val point = org.bouncycastle.asn1.x509.DistributionPoint(
            org.bouncycastle.asn1.x509.DistributionPointName(org.bouncycastle.asn1.x509.DistributionPointName.FULL_NAME, distributionPoint),
            null,
            null,
        )
        builder.addExtension(Extension.cRLDistributionPoints, false, org.bouncycastle.asn1.x509.CRLDistPoint(arrayOf(point)))
        builder.addExtension(
            ASN1ObjectIdentifier(LEAF_BINDING_EXTENSION_OID),
            true,
            stringSequence(
                ACCESS_PROFILE,
                request.profileId,
                request.runId,
                certificateChannel(request.purpose),
                request.keyBinding.keyId,
                request.binding.rpId,
                request.binding.serviceId,
                request.binding.serviceInstanceId,
                request.binding.intendedUse,
                request.binding.policyVersion,
                request.binding.allowedAttributesSha256,
            ),
        )
        // The FULL selection signs the actor, its catalogue namespace and its
        // registered authority into the leaf itself, so a presented certificate
        // cannot be reinterpreted for another admitted actor.
        val online = request.keyBinding as? OnlineLeafKeyBinding
        if (horizon.selection != AccessSelection.SYNTHETIC_E2E_V1 && online != null) {
            builder.addExtension(
                ASN1ObjectIdentifier(ACTOR_BINDING_EXTENSION_OID),
                true,
                stringSequence(online.actor.actorId, online.actor.purpose, online.actor.namespace, request.actorDomain),
            )
        }
        return builder.build(BrokerContentSigner(caBroker)).encoded
    }

    private fun createCrl(
        number: BigInteger,
        now: Instant,
        revocations: Map<BigInteger, Instant>,
    ): CrlArtifact {
        val thisUpdate = now.truncatedTo(ChronoUnit.SECONDS)
        require(thisUpdate < horizon.rootNotAfter) { "CRL publication is outside root validity" }
        val nextUpdate = minOf(thisUpdate.plus(MAX_CRL_VALIDITY), horizon.rootNotAfter)
        val builder = X509v2CRLBuilder(issuerName, Date.from(thisUpdate))
        builder.setNextUpdate(Date.from(nextUpdate))
        revocations.entries.sortedBy { it.key }.forEach { (serial, revokedAt) ->
            builder.addCRLEntry(serial, Date.from(revokedAt.truncatedTo(ChronoUnit.SECONDS)), 0)
        }
        val issuerSki = extensionUtils.createSubjectKeyIdentifier(issuerSpki)
        builder.addExtension(Extension.authorityKeyIdentifier, false, AuthorityKeyIdentifier(issuerSki.keyIdentifier))
        builder.addExtension(Extension.cRLNumber, false, CRLNumber(number))
        val der = builder.build(BrokerContentSigner(caBroker)).encoded
        val publishedAt = clock()
        check(!publishedAt.isBefore(now)) { "CRL publication clock moved backwards" }
        return CrlArtifact(der, CRL_ARTEFACT_ID, horizon.profileId, horizon.runId, number, thisUpdate, nextUpdate, publishedAt)
    }

    private fun randomSerial(): BigInteger {
        var serial: BigInteger
        do {
            val bytes = ByteArray(16)
            random.nextBytes(bytes)
            serial = BigInteger(1, bytes)
        } while (serial == BigInteger.ZERO)
        return serial
    }

    private fun requestDigest(request: IssueRequest): String = sha256(
        listOf(
            request.profileId,
            request.runId,
            request.binding.toString(),
            request.purpose.name,
            request.keyBinding.keyId,
            (request.keyBinding as? OnlineLeafKeyBinding)?.actor?.actorId ?: "NONE",
            request.actorDomain,
            sha256(request.keyBinding.publicKeySpki),
            request.notBefore.toString(),
            request.requestedNotAfter.toString(),
        ).joinToString("\u0000").toByteArray(Charsets.UTF_8),
    )
}

class IssuedRootCertificate(
    storedDer: ByteArray,
    val artefactId: String,
    val profileId: String,
    val runId: String,
    val keyVersionId: String,
) {
    private val storedDer: ByteArray = storedDer.clone()
    fun der(): ByteArray = storedDer.clone()
}

private class BrokerContentSigner(
    private val broker: CaKeyBroker,
    signatureAlgorithm: String = "SHA256withECDSA",
) : ContentSigner {
    private val output = ByteArrayOutputStream()
    private val algorithm = DefaultSignatureAlgorithmIdentifierFinder().find(signatureAlgorithm)

    override fun getAlgorithmIdentifier(): AlgorithmIdentifier = algorithm
    override fun getOutputStream(): ByteArrayOutputStream = output
    override fun getSignature(): ByteArray = broker.signCertificateOrCrl(output.toByteArray()).clone()
}

private fun stringSequence(vararg values: String): DERSequence =
    DERSequence(values.map(::DERUTF8String).toTypedArray())

private fun requireP256(spki: ByteArray) {
    require(isP256(publicKey(spki))) { "leaf key must be P-256" }
}

internal fun isP256(publicKey: PublicKey): Boolean {
    val ec = publicKey as? ECPublicKey ?: return false
    return ec.params.curve.field.fieldSize == 256 && ec.params.order == P256_ORDER && ec.params.cofactor == 1
}

private fun publicKey(spki: ByteArray): PublicKey = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spki))

internal fun parseCertificate(der: ByteArray): X509Certificate =
    CertificateFactory.getInstance("X.509").generateCertificate(der.inputStream()) as X509Certificate

internal fun crlDistributionPoint(runId: String): String = "$CRL_DP_PREFIX$runId/crl.crl"

internal fun sha256(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256")
    .digest(bytes).joinToString("") { "%02x".format(it) }
