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
import java.security.cert.CertPathValidator
import java.security.cert.Certificate
import java.security.cert.CertificateFactory
import java.security.cert.PKIXCertPathChecker
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509CRL
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.X509EncodedKeySpec
import java.time.Duration
import java.time.Instant
import java.util.Date
import java.util.concurrent.ConcurrentHashMap
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1OctetString
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.ASN1Sequence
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
import org.bouncycastle.asn1.x509.SubjectKeyIdentifier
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

private const val ECDSA_SHA256_OID = "1.2.840.10045.4.3.2"
private const val CRL_DP_PREFIX = "https://trust.bg-open-wallet.test/rp-access/"
private const val ROOT_BINDING_EXTENSION_OID = "1.3.6.1.4.1.55555.24.1"
private const val LEAF_BINDING_EXTENSION_OID = "1.3.6.1.4.1.55555.24.2"
const val ACTOR_BINDING_EXTENSION_OID: String = "1.3.6.1.4.1.55555.24.3"
private const val ONLINE_CHANNEL = "ONLINE_OPENID4VP"
private const val READER_AUTH_CHANNEL = "PROXIMITY_ISO_18013_5"
private val MAX_LEAF_VALIDITY: Duration = Duration.ofDays(30)
private val ROOT_PUBLICATION_TAIL: Duration = Duration.ofDays(31)
private val MAX_CRL_VALIDITY: Duration = Duration.ofHours(24)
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

data class RunHorizon(
    val profileId: String,
    val runId: String,
    val runStart: Instant,
    val teardown: Instant,
    val selection: AccessSelection = AccessSelection.SYNTHETIC_E2E_V1,
) {
    init {
        require(profileId == selection.profileId)
        require(runId.matches(Regex("^[A-Za-z0-9_-]{16,64}$")))
        val duration = Duration.between(runStart, teardown)
        require(duration > Duration.ofHours(24) && duration <= Duration.ofDays(30))
    }

    // Canon's 61-day maximum is the composition of the validated 30-day run cap
    // and this 31-day publication tail. There is no independent local horizon.
    val rootNotAfter: Instant = teardown.plus(ROOT_PUBLICATION_TAIL)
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
    private val issuedByRequest = ConcurrentHashMap<String, Pair<String, IssuedAccessCertificate>>()
    private val issuedBySerial = ConcurrentHashMap<BigInteger, IssuedAccessCertificate>()
    private val channelBySpki = ConcurrentHashMap<String, AccessPurpose>()
    private val revoked = ConcurrentHashMap<BigInteger, Instant>()
    private val issuerName = X500Name("CN=BGOW Synthetic RP Access CA ${horizon.runId}")
    private val issuerSpki = SubjectPublicKeyInfo.getInstance(
        caBroker.publicKeySpki().clone().also(::requireP256),
    )
    private val extensionUtils = JcaX509ExtensionUtils()

    val rootCertificate: IssuedRootCertificate = createRoot()
    @Volatile private var currentCrl: CrlArtifact = createCrl(BigInteger.ZERO, clock(), emptyMap())

    @Synchronized
    fun issue(request: IssueRequest): IssuedAccessCertificate {
        validateRequest(request)
        val digest = requestDigest(request)
        issuedByRequest[request.requestId]?.let { prior ->
            if (prior.first != digest) throw RequestRefused(Refusal.REPLAY_CONFLICT)
            return prior.second
        }

        val spkiDigest = sha256(request.keyBinding.publicKeySpki)
        val priorPurpose = channelBySpki[spkiDigest]
        if (priorPurpose != null && priorPurpose != request.purpose) {
            throw RequestRefused(Refusal.CROSS_CHANNEL_KEY_REUSE)
        }

        val maximumNotAfter = minOf(request.notBefore.plus(MAX_LEAF_VALIDITY), horizon.teardown, horizon.rootNotAfter)
        if (!request.notBefore.isBefore(request.requestedNotAfter) || request.requestedNotAfter > maximumNotAfter) {
            throw RequestRefused(Refusal.OUTSIDE_RUN_HORIZON)
        }
        val serial = randomSerial()
        val notAfter = request.requestedNotAfter
        val subjectCn = "${horizon.runId}:${request.binding.rpId}"
        val leafDer = createLeaf(serial, subjectCn, request, notAfter)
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
            notBefore = request.notBefore,
            notAfter = notAfter,
            crlDistributionPoint = crlDistributionPoint(horizon.runId),
            purpose = request.purpose,
            binding = request.binding,
        )
        val issued = IssuedAccessCertificate(leafDer, reference)

        // The synchronized commit point is reached only after every request refusal and
        // every fallible certificate construction/parsing step has completed.
        issuedByRequest[request.requestId] = digest to issued
        issuedBySerial[serial] = issued
        channelBySpki[spkiDigest] = request.purpose
        return issued
    }

    @Synchronized
    fun revoke(reference: AccessCertificateReference): CrlArtifact {
        if (reference.profileId != horizon.profileId) throw RequestRefused(Refusal.WRONG_PROFILE)
        if (reference.runId != horizon.runId) throw RequestRefused(Refusal.WRONG_RUN)
        val serial = BigInteger(reference.serialHex, 16)
        val issued = issuedBySerial[serial] ?: throw RequestRefused(Refusal.UNKNOWN_CERTIFICATE)
        if (issued.reference != reference) throw RequestRefused(Refusal.BINDING_MISMATCH)
        if (revoked.containsKey(serial)) return currentCrl

        val revokedAt = clock()
        val prospectiveRevocations = revoked.toMap() + (serial to revokedAt)
        val publication = createCrl(currentCrl.number.add(BigInteger.ONE), revokedAt, prospectiveRevocations)
        check(Duration.between(revokedAt, publication.publishedAt) <= Duration.ofMinutes(15))

        // Signing, DER construction and the publication-bound check all precede this
        // single commit point. A failed attempt therefore cannot reserve the serial,
        // advance the CRL number or replace the published CRL.
        revoked[serial] = revokedAt
        currentCrl = publication
        return publication
    }

    fun publishedCrl(): CrlArtifact = CrlArtifact(
        currentCrl.der(),
        currentCrl.artefactId,
        currentCrl.profileId,
        currentCrl.runId,
        currentCrl.number,
        currentCrl.thisUpdate,
        currentCrl.nextUpdate,
        currentCrl.publishedAt,
    )

    fun attemptRealCa(endpoint: URI): RouteAttempt = RouteAttempt.Refused(Refusal.REAL_CA_ROUTE_ABSENT, endpoint)

    private fun validateRequest(request: IssueRequest) {
        if (request.profileId != horizon.profileId) throw RequestRefused(Refusal.WRONG_PROFILE)
        if (request.runId != horizon.runId) throw RequestRefused(Refusal.WRONG_RUN)
        if (clock() < horizon.runStart || clock() >= horizon.teardown || request.notBefore < horizon.runStart || request.notBefore >= horizon.teardown) {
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
        notAfter: Instant,
    ): ByteArray {
        val spki = SubjectPublicKeyInfo.getInstance(request.keyBinding.publicKeySpki)
        val builder = X509v3CertificateBuilder(
            issuerName,
            serial,
            Date.from(request.notBefore),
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
        require(now < horizon.rootNotAfter) { "CRL publication is outside root validity" }
        val nextUpdate = minOf(now.plus(MAX_CRL_VALIDITY), horizon.rootNotAfter)
        val builder = X509v2CRLBuilder(issuerName, Date.from(now))
        builder.setNextUpdate(Date.from(nextUpdate))
        revocations.entries.sortedBy { it.key }.forEach { (serial, revokedAt) ->
            builder.addCRLEntry(serial, Date.from(revokedAt), 0)
        }
        val issuerSki = extensionUtils.createSubjectKeyIdentifier(issuerSpki)
        builder.addExtension(Extension.authorityKeyIdentifier, false, AuthorityKeyIdentifier(issuerSki.keyIdentifier))
        builder.addExtension(Extension.cRLNumber, false, CRLNumber(number))
        val der = builder.build(BrokerContentSigner(caBroker)).encoded
        return CrlArtifact(der, CRL_ARTEFACT_ID, horizon.profileId, horizon.runId, number, now, nextUpdate, now)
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

internal data class ValidationEnforcement(
    val rootPin: Boolean = true,
    val rootProfile: Boolean = true,
    val leafSignatureAlgorithm: Boolean = true,
    val leafCurve: Boolean = true,
    val leafValidity: Boolean = true,
    val leafBasicConstraints: Boolean = true,
    val certificateSerial: Boolean = true,
    val keyUsage: Boolean = true,
    val extendedKeyUsage: Boolean = true,
    val authorityKeyIdentifier: Boolean = true,
    val subjectKeyIdentifier: Boolean = true,
    val distributionPoint: Boolean = true,
    val commonName: Boolean = true,
    val keyBinding: Boolean = true,
    val rpBinding: Boolean = true,
    val purpose: Boolean = true,
    val crlSignature: Boolean = true,
    val crlProfile: Boolean = true,
    val crlFreshness: Boolean = true,
    val crlRollback: Boolean = true,
    val status: Boolean = true,
    val time: Boolean = true,
)

enum class ValidationFinding {
    MALFORMED,
    WRONG_ROOT,
    WRONG_ROOT_PROFILE,
    WRONG_CHAIN,
    WRONG_SIGNATURE_ALGORITHM,
    WRONG_CURVE,
    WRONG_VALIDITY,
    WRONG_BASIC_CONSTRAINTS,
    WRONG_SERIAL,
    WRONG_KEY_USAGE,
    WRONG_EKU,
    WRONG_AKI,
    WRONG_SKI,
    WRONG_DISTRIBUTION_POINT,
    WRONG_CN,
    WRONG_KEY,
    WRONG_RP,
    WRONG_PURPOSE,
    WRONG_CRL_SIGNATURE,
    WRONG_CRL_PROFILE,
    STALE_CRL,
    CRL_ROLLBACK,
    REVOKED,
    EXPIRED,
    WRONG_ACTOR,
    WRONG_NAMESPACE,
    WRONG_DOMAIN,
    UNPUBLISHED_CHAIN,
}

data class ValidationResult(val valid: Boolean, val finding: ValidationFinding?) {
    companion object {
        fun valid(): ValidationResult = ValidationResult(true, null)
        fun invalid(finding: ValidationFinding): ValidationResult = ValidationResult(false, finding)
    }
}

/** Local-only verifier. It has no network collaborator and consumes complete signed bytes. */
class RpAccessValidator(
    expectedRootDer: ByteArray,
    /**
     * Published FULL leaf-certificate digests. `null` keeps the inherited
     * behavior, where publication is not part of this boundary. A non-null set
     * makes an unpublished chain a refusal before the request is accepted.
     */
    publishedLeafDerSha256: Set<String>? = null,
) {
    private val expectedRootDer: ByteArray = expectedRootDer.clone()
    private val publishedLeaves: Set<String>? = publishedLeafDerSha256?.toSet()
    private val highestCrl = ConcurrentHashMap<String, Pair<BigInteger, String>>()

    fun validate(
        leafDer: ByteArray,
        presentedRootDer: ByteArray,
        crlDer: ByteArray,
        reference: AccessCertificateReference,
        expectedProfileId: String,
        expectedRunId: String,
        expectedBinding: RpBinding,
        expectedPurpose: AccessPurpose,
        expectedLeafKeyId: String,
        expectedKeySpki: ByteArray,
        now: Instant,
        expectedActor: OnlineActor? = null,
    ): ValidationResult = validateWithEnforcement(
        leafDer,
        presentedRootDer,
        crlDer,
        reference,
        expectedProfileId,
        expectedRunId,
        expectedBinding,
        expectedPurpose,
        expectedLeafKeyId,
        expectedKeySpki,
        now,
        ValidationEnforcement(),
        expectedActor,
    )

    @Synchronized
    internal fun validateWithEnforcement(
        leafDer: ByteArray,
        presentedRootDer: ByteArray,
        crlDer: ByteArray,
        reference: AccessCertificateReference,
        expectedProfileId: String,
        expectedRunId: String,
        expectedBinding: RpBinding,
        expectedPurpose: AccessPurpose,
        expectedLeafKeyId: String,
        expectedKeySpki: ByteArray,
        now: Instant,
        enforcement: ValidationEnforcement,
        expectedActor: OnlineActor? = null,
    ): ValidationResult {
        // Snapshot every caller-owned byte sequence before parsing or comparing it.
        // This keeps mutable arrays from becoming ambient validator state or changing
        // meaning while the validation operation is in progress.
        val leafDerSnapshot = leafDer.clone()
        val presentedRootDerSnapshot = presentedRootDer.clone()
        val crlDerSnapshot = crlDer.clone()
        val expectedKeySpkiSnapshot = expectedKeySpki.clone()
        try {
        val leaf = tryParseCertificate(leafDerSnapshot) ?: return ValidationResult.invalid(ValidationFinding.MALFORMED)
        val presentedRoot = tryParseCertificate(presentedRootDerSnapshot) ?: return ValidationResult.invalid(ValidationFinding.MALFORMED)

        if (enforcement.rootPin && !presentedRootDerSnapshot.contentEquals(expectedRootDer)) return ValidationResult.invalid(ValidationFinding.WRONG_ROOT)
        try {
            leaf.verify(presentedRoot.publicKey)
            presentedRoot.verify(presentedRoot.publicKey)
            val path = CertificateFactory.getInstance("X.509").generateCertPath(listOf(leaf))
            val parameters = PKIXParameters(setOf(TrustAnchor(presentedRoot, null))).apply {
                isRevocationEnabled = false
                date = Date.from(if (enforcement.time) now else leaf.notBefore.toInstant().plusSeconds(1))
                addCertPathChecker(LeafBindingExtensionChecker())
            }
            CertPathValidator.getInstance("PKIX").validate(path, parameters)
        } catch (_: Exception) {
            return ValidationResult.invalid(if (enforcement.time && (now < leaf.notBefore.toInstant() || now > leaf.notAfter.toInstant())) ValidationFinding.EXPIRED else ValidationFinding.WRONG_CHAIN)
        }

        val signedRoot = rootBinding(presentedRoot) ?: return ValidationResult.invalid(ValidationFinding.WRONG_ROOT_PROFILE)
        if (enforcement.rootProfile && !validRootProfile(presentedRoot, signedRoot, expectedProfileId, expectedRunId)) {
            return ValidationResult.invalid(ValidationFinding.WRONG_ROOT_PROFILE)
        }
        val signedLeaf = leafBinding(leaf) ?: return ValidationResult.invalid(ValidationFinding.WRONG_RP)
        val crl = tryParseCrl(crlDerSnapshot) ?: return ValidationResult.invalid(ValidationFinding.MALFORMED)

        if (enforcement.leafSignatureAlgorithm && leaf.sigAlgOID != ECDSA_SHA256_OID) return ValidationResult.invalid(ValidationFinding.WRONG_SIGNATURE_ALGORITHM)
        if (enforcement.leafCurve && !isP256(leaf.publicKey)) return ValidationResult.invalid(ValidationFinding.WRONG_CURVE)
        val certificateDuration = Duration.between(leaf.notBefore.toInstant(), leaf.notAfter.toInstant())
        val maximumLeafNotAfter = minOf(signedRoot.teardown, presentedRoot.notAfter.toInstant())
        if (enforcement.leafValidity && (
                certificateDuration > MAX_LEAF_VALIDITY ||
                    !leaf.notBefore.toInstant().isBefore(leaf.notAfter.toInstant()) ||
                    leaf.notBefore.toInstant() < presentedRoot.notBefore.toInstant() ||
                    leaf.notAfter.toInstant() > maximumLeafNotAfter
                )
        ) {
            return ValidationResult.invalid(ValidationFinding.WRONG_VALIDITY)
        }
        if (enforcement.leafBasicConstraints && !hasRequiredCaFalseBasicConstraints(leaf)) {
            return ValidationResult.invalid(ValidationFinding.WRONG_BASIC_CONSTRAINTS)
        }
        if (enforcement.certificateSerial && !hasPositive128BitSerial(leaf)) {
            return ValidationResult.invalid(ValidationFinding.WRONG_SERIAL)
        }
        if (enforcement.keyUsage && (!exactDigitalSignature(leaf) || Extension.keyUsage.id !in leaf.criticalExtensionOIDs.orEmpty())) return ValidationResult.invalid(ValidationFinding.WRONG_KEY_USAGE)
        if (enforcement.extendedKeyUsage && (!exactEku(leaf) || Extension.extendedKeyUsage.id !in leaf.nonCriticalExtensionOIDs.orEmpty())) return ValidationResult.invalid(ValidationFinding.WRONG_EKU)
        if (enforcement.authorityKeyIdentifier && (!akiMatches(leaf, presentedRoot) || Extension.authorityKeyIdentifier.id !in leaf.nonCriticalExtensionOIDs.orEmpty())) return ValidationResult.invalid(ValidationFinding.WRONG_AKI)
        if (enforcement.subjectKeyIdentifier && (!skiMatchesPublicKey(leaf) || Extension.subjectKeyIdentifier.id !in leaf.nonCriticalExtensionOIDs.orEmpty())) return ValidationResult.invalid(ValidationFinding.WRONG_SKI)
        if (enforcement.distributionPoint && crlDistributionPoint(leaf) != crlDistributionPoint(expectedRunId)) {
            return ValidationResult.invalid(ValidationFinding.WRONG_DISTRIBUTION_POINT)
        }
        val expectedCn = "$expectedRunId:${expectedBinding.rpId}"
        if (enforcement.commonName && commonName(leaf) != expectedCn) return ValidationResult.invalid(ValidationFinding.WRONG_CN)

        if (signedLeaf.accessProfile != ACCESS_PROFILE || signedLeaf.profileId != expectedProfileId || signedLeaf.runId != expectedRunId ||
            reference.profileId != signedLeaf.profileId || reference.runId != signedLeaf.runId || reference.issuerKeyId != CA_KEY_ID ||
            reference.leafDerSha256 != sha256(leafDerSnapshot) || reference.leafSpkiSha256 != sha256(leaf.publicKey.encoded) ||
            reference.serialHex != leaf.serialNumber.toString(16) || reference.subjectCn != commonName(leaf) ||
            reference.notBefore != leaf.notBefore.toInstant() || reference.notAfter != leaf.notAfter.toInstant() ||
            reference.crlDistributionPoint != crlDistributionPoint(expectedRunId) || reference.leafKeyId != signedLeaf.leafKeyId ||
            reference.binding != signedLeaf.binding || certificateChannel(reference.purpose) != signedLeaf.channel) {
            return ValidationResult.invalid(ValidationFinding.WRONG_RP)
        }
        // Actor separation is evaluated on the signed certificate, not on
        // caller-supplied metadata: another admitted actor's leaf, a leaf issued
        // under the parent single-signer branch and a wrong namespace or
        // authority are each refused before an online request may be accepted.
        val actorBinding = actorBinding(leaf)
        if (expectedActor != null && expectedActor != E2E_ONLINE_ACTOR) {
            if (actorBinding == null || actorBinding.actorId != expectedActor.actorId) {
                return ValidationResult.invalid(ValidationFinding.WRONG_ACTOR)
            }
            if (actorBinding.purpose != expectedActor.purpose) return ValidationResult.invalid(ValidationFinding.WRONG_PURPOSE)
            if (actorBinding.namespace != expectedActor.namespace) return ValidationResult.invalid(ValidationFinding.WRONG_NAMESPACE)
            if (actorBinding.domain != expectedActor.domain) return ValidationResult.invalid(ValidationFinding.WRONG_DOMAIN)
        } else if (ACTOR_BINDING_EXTENSION_OID in leaf.criticalExtensionOIDs.orEmpty()) {
            return ValidationResult.invalid(ValidationFinding.WRONG_ACTOR)
        }
        if (!validChannelKeyShape(signedLeaf.channel, signedLeaf.leafKeyId, expectedActor ?: E2E_ONLINE_ACTOR)) {
            return ValidationResult.invalid(ValidationFinding.WRONG_KEY)
        }
        publishedLeaves?.let { published ->
            if (sha256(leafDerSnapshot) !in published) return ValidationResult.invalid(ValidationFinding.UNPUBLISHED_CHAIN)
        }
        if (enforcement.keyBinding && (
                signedLeaf.leafKeyId != expectedLeafKeyId ||
                    !leaf.publicKey.encoded.contentEquals(expectedKeySpkiSnapshot) ||
                    reference.leafSpkiSha256 != sha256(expectedKeySpkiSnapshot)
                )
        ) {
            return ValidationResult.invalid(ValidationFinding.WRONG_KEY)
        }
        if (enforcement.rpBinding && signedLeaf.binding != expectedBinding) return ValidationResult.invalid(ValidationFinding.WRONG_RP)
        if (enforcement.purpose && signedLeaf.channel != certificateChannel(expectedPurpose)) {
            return ValidationResult.invalid(ValidationFinding.WRONG_PURPOSE)
        }

        if (enforcement.crlSignature) {
            try {
                crl.verify(presentedRoot.publicKey)
            } catch (_: Exception) {
                return ValidationResult.invalid(ValidationFinding.WRONG_CRL_SIGNATURE)
            }
        }
        val crlNumber = crlNumber(crl)
        if (enforcement.crlProfile && (crl.version != 2 || crlNumber == null || !crl.issuerX500Principal.equals(presentedRoot.subjectX500Principal))) {
            return ValidationResult.invalid(ValidationFinding.WRONG_CRL_PROFILE)
        }
        if (enforcement.crlFreshness && (crl.nextUpdate == null || Duration.between(crl.thisUpdate.toInstant(), crl.nextUpdate.toInstant()) > MAX_CRL_VALIDITY || now < crl.thisUpdate.toInstant() || now >= crl.nextUpdate.toInstant())) {
            return ValidationResult.invalid(ValidationFinding.STALE_CRL)
        }
        var acceptedCrlHead: Triple<String, BigInteger, String>? = null
        if (crlNumber != null) {
            val namespace = "$expectedProfileId\u0000$expectedRunId\u0000${presentedRoot.subjectX500Principal.name}"
            val digest = sha256(crlDerSnapshot)
            val highest = highestCrl[namespace]
            if (enforcement.crlRollback && highest != null && (crlNumber < highest.first || crlNumber == highest.first && digest != highest.second)) {
                return ValidationResult.invalid(ValidationFinding.CRL_ROLLBACK)
            }
            acceptedCrlHead = Triple(namespace, crlNumber, digest)
        }
        if (enforcement.status && crl.isRevoked(leaf)) return ValidationResult.invalid(ValidationFinding.REVOKED)
        if (enforcement.time && (now < leaf.notBefore.toInstant() || now >= leaf.notAfter.toInstant())) return ValidationResult.invalid(ValidationFinding.EXPIRED)
        acceptedCrlHead?.let { (namespace, number, digest) ->
            highestCrl.compute(namespace) { _, current ->
                if (current == null || number > current.first) number to digest else current
            }
        }
        return ValidationResult.valid()
        } catch (_: Exception) {
            // No semantically malformed presenter-supplied certificate, CRL or extension
            // may escape the typed validation boundary.
            return ValidationResult.invalid(ValidationFinding.MALFORMED)
        }
    }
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

private fun validRootProfile(
    root: X509Certificate,
    binding: RootCertificateBinding,
    expectedProfileId: String,
    expectedRunId: String,
): Boolean = try {
    val runDuration = Duration.between(binding.runStart, binding.teardown)
    val expectedNotAfter = binding.teardown.plus(ROOT_PUBLICATION_TAIL)
    binding.accessProfile == ACCESS_PROFILE && binding.profileId == expectedProfileId && binding.runId == expectedRunId &&
        runDuration > Duration.ofHours(24) && runDuration <= Duration.ofDays(30) &&
        root.notBefore.toInstant() == binding.runStart && root.notAfter.toInstant() == expectedNotAfter &&
        ROOT_BINDING_EXTENSION_OID in root.criticalExtensionOIDs.orEmpty() &&
        root.basicConstraints == 0 && root.sigAlgOID == ECDSA_SHA256_OID && isP256(root.publicKey) &&
        root.subjectX500Principal == root.issuerX500Principal &&
        root.keyUsage?.let { usage ->
            usage.size >= 7 && usage[5] && usage[6] &&
                usage.indices.filter { index -> index != 5 && index != 6 }.none { index -> usage[index] }
        } == true
} catch (_: Exception) {
    false
}

private data class RootCertificateBinding(
    val accessProfile: String,
    val profileId: String,
    val runId: String,
    val runStart: Instant,
    val teardown: Instant,
)

private data class LeafCertificateBinding(
    val accessProfile: String,
    val profileId: String,
    val runId: String,
    val channel: String,
    val leafKeyId: String,
    val binding: RpBinding,
)

private fun rootBinding(root: X509Certificate): RootCertificateBinding? = try {
    if (ROOT_BINDING_EXTENSION_OID !in root.criticalExtensionOIDs.orEmpty()) return null
    val fields = stringSequence(root, ROOT_BINDING_EXTENSION_OID, 5) ?: return null
    RootCertificateBinding(fields[0], fields[1], fields[2], Instant.parse(fields[3]), Instant.parse(fields[4]))
} catch (_: Exception) {
    null
}

private fun leafBinding(leaf: X509Certificate): LeafCertificateBinding? = try {
    if (LEAF_BINDING_EXTENSION_OID !in leaf.criticalExtensionOIDs.orEmpty()) return null
    val fields = stringSequence(leaf, LEAF_BINDING_EXTENSION_OID, 11) ?: return null
    LeafCertificateBinding(
        accessProfile = fields[0],
        profileId = fields[1],
        runId = fields[2],
        channel = fields[3],
        leafKeyId = fields[4],
        binding = RpBinding(fields[5], fields[6], fields[7], fields[8], fields[9], fields[10]),
    )
} catch (_: Exception) {
    null
}

private class LeafBindingExtensionChecker : PKIXCertPathChecker() {
    override fun init(forward: Boolean) {
        require(!forward) { "forward checking is not supported" }
    }

    override fun isForwardCheckingSupported(): Boolean = false

    override fun getSupportedExtensions(): MutableSet<String> =
        mutableSetOf(LEAF_BINDING_EXTENSION_OID, ACTOR_BINDING_EXTENSION_OID)

    override fun check(certificate: Certificate, unresolvedCriticalExtensions: MutableCollection<String>) {
        if (certificate !is X509Certificate) return
        listOf(LEAF_BINDING_EXTENSION_OID, ACTOR_BINDING_EXTENSION_OID).forEach { oid ->
            if (certificate.getExtensionValue(oid) != null) unresolvedCriticalExtensions.remove(oid)
        }
    }
}

private fun exactDigitalSignature(certificate: X509Certificate): Boolean = try {
    val usage = certificate.keyUsage ?: return false
    usage.isNotEmpty() && usage[0] && usage.indices.drop(1).none { usage[it] }
} catch (_: Exception) {
    false
}

private fun hasRequiredCaFalseBasicConstraints(certificate: X509Certificate): Boolean = try {
    val constraints = extensionValue(certificate, Extension.basicConstraints.id)
        ?.let(BasicConstraints::getInstance)
        ?: return false
    !constraints.isCA && certificate.basicConstraints == -1
} catch (_: Exception) {
    false
}

private fun hasPositive128BitSerial(certificate: X509Certificate): Boolean =
    certificate.serialNumber.signum() > 0 && certificate.serialNumber.bitLength() <= 128

private fun exactEku(certificate: X509Certificate): Boolean = try {
    certificate.extendedKeyUsage == listOf(READER_AUTH_EKU_OID)
} catch (_: Exception) {
    false
}

private fun akiMatches(leaf: X509Certificate, root: X509Certificate): Boolean = try {
    val aki = extensionValue(leaf, Extension.authorityKeyIdentifier.id)?.let(AuthorityKeyIdentifier::getInstance) ?: return false
    val ski = extensionValue(root, Extension.subjectKeyIdentifier.id)?.let(SubjectKeyIdentifier::getInstance) ?: return false
    aki.keyIdentifierOctets.contentEquals(ski.keyIdentifier)
} catch (_: Exception) {
    false
}

private fun skiMatchesPublicKey(leaf: X509Certificate): Boolean = try {
    val actual = extensionValue(leaf, Extension.subjectKeyIdentifier.id)?.let(SubjectKeyIdentifier::getInstance) ?: return false
    val expected = JcaX509ExtensionUtils()
        .createSubjectKeyIdentifier(SubjectPublicKeyInfo.getInstance(leaf.publicKey.encoded))
    actual.keyIdentifier.contentEquals(expected.keyIdentifier)
} catch (_: Exception) {
    false
}

private fun extensionValue(certificate: X509Certificate, oid: String): ASN1Primitive? = try {
    val outer = certificate.getExtensionValue(oid) ?: return null
    ASN1Primitive.fromByteArray(ASN1OctetString.getInstance(outer).octets)
} catch (_: Exception) {
    null
}

private fun stringSequence(vararg values: String): DERSequence =
    DERSequence(values.map(::DERUTF8String).toTypedArray())

private fun stringSequence(certificate: X509Certificate, oid: String, expectedSize: Int): List<String>? = try {
    val sequence = ASN1Sequence.getInstance(extensionValue(certificate, oid) ?: return null)
    if (sequence.size() != expectedSize) return null
    sequence.map { element -> DERUTF8String.getInstance(element).string }
} catch (_: Exception) {
    null
}

private fun certificateChannel(purpose: AccessPurpose): String = when (purpose) {
    AccessPurpose.ONLINE_OPENID4VP -> ONLINE_CHANNEL
    AccessPurpose.PROXIMITY_READER_AUTH -> READER_AUTH_CHANNEL
}

private fun validChannelKeyShape(channel: String, leafKeyId: String, actor: OnlineActor): Boolean = when (channel) {
    ONLINE_CHANNEL -> leafKeyId.startsWith("${actor.keyId}.")
    READER_AUTH_CHANNEL -> leafKeyId.startsWith("reader-device-local:") && !leafKeyId.startsWith(actor.keyId)
    else -> false
}

private data class ActorCertificateBinding(
    val actorId: String,
    val purpose: String,
    val namespace: String,
    val domain: String,
)

private fun actorBinding(leaf: X509Certificate): ActorCertificateBinding? = try {
    if (ACTOR_BINDING_EXTENSION_OID !in leaf.criticalExtensionOIDs.orEmpty()) {
        null
    } else {
        stringSequence(leaf, ACTOR_BINDING_EXTENSION_OID, 4)
            ?.let { ActorCertificateBinding(it[0], it[1], it[2], it[3]) }
    }
} catch (_: Exception) {
    null
}

private fun crlNumber(crl: X509CRL): BigInteger? = try {
    val outer = crl.getExtensionValue(Extension.cRLNumber.id) ?: return null
    val inner = ASN1Primitive.fromByteArray(ASN1OctetString.getInstance(outer).octets)
    CRLNumber.getInstance(inner).crlNumber.takeIf { it.signum() >= 0 }
} catch (_: Exception) {
    null
}

private fun crlDistributionPoint(certificate: X509Certificate): String? = try {
    val primitive = extensionValue(certificate, Extension.cRLDistributionPoints.id) ?: return null
    val points = org.bouncycastle.asn1.x509.CRLDistPoint.getInstance(primitive).distributionPoints
    if (points.size != 1) return null
    val names = GeneralNames.getInstance(points.single().distributionPoint.name).names
    if (names.size != 1 || names.single().tagNo != GeneralName.uniformResourceIdentifier) return null
    names.single().name.toString()
} catch (_: Exception) {
    null
}

private fun commonName(certificate: X509Certificate): String? = try {
    X500Name.getInstance(certificate.subjectX500Principal.encoded)
        .getRDNs(org.bouncycastle.asn1.x500.style.BCStyle.CN)
        .singleOrNull()?.first?.value?.toString()
} catch (_: Exception) {
    null
}

private fun requireP256(spki: ByteArray) {
    require(isP256(publicKey(spki))) { "leaf key must be P-256" }
}

private fun isP256(publicKey: PublicKey): Boolean {
    val ec = publicKey as? ECPublicKey ?: return false
    return ec.params.curve.field.fieldSize == 256 && ec.params.order == P256_ORDER && ec.params.cofactor == 1
}

private fun publicKey(spki: ByteArray): PublicKey = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spki))

private fun parseCertificate(der: ByteArray): X509Certificate =
    CertificateFactory.getInstance("X.509").generateCertificate(der.inputStream()) as X509Certificate

private fun tryParseCertificate(der: ByteArray): X509Certificate? = try {
    parseCertificate(der)
} catch (_: Exception) {
    null
}

private fun tryParseCrl(der: ByteArray): X509CRL? = try {
    CertificateFactory.getInstance("X.509").generateCRL(der.inputStream()) as X509CRL
} catch (_: Exception) {
    null
}

private fun crlDistributionPoint(runId: String): String = "$CRL_DP_PREFIX$runId/crl.crl"

internal fun sha256(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256")
    .digest(bytes).joinToString("") { "%02x".format(it) }
