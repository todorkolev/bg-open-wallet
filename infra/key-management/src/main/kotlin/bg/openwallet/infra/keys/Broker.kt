package bg.openwallet.infra.keys

import java.net.URI
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertPathValidator
import java.security.cert.CertificateFactory
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.Date
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicReference
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey

enum class KeyStatus { CURRENT, NEXT, RETIRED_VALIDATION_ONLY, REVOKED, DESTROYED }
enum class OpaqueOperation { SIGN, CA_SIGN, MAC, DERIVE, ENCRYPT, DECRYPT, TLS_SERVER_HANDSHAKE_SIGN }

enum class KeyBrokerRefusalReason {
    UNKNOWN_KEY,
    EMPTY_CERTIFICATE_CHAIN,
    MALFORMED_CERTIFICATE,
    REVERSED_CERTIFICATE_CHAIN,
    SELF_SIGNED_CERTIFICATE,
    EXPIRED_CREDENTIAL,
    NOT_YET_VALID_CREDENTIAL,
    CA_LEAF_CREDENTIAL,
    EXCESSIVE_CREDENTIAL_LIFETIME,
    MISSING_DIGITAL_SIGNATURE_USAGE,
    MISSING_URI_SAN,
    MULTIPLE_URI_SANS,
    INVALID_SPIFFE_ID,
    UNVERIFIABLE_CREDENTIAL,
    WRONG_IDENTITY,
    WRONG_DOMAIN,
    WRONG_PURPOSE,
    NON_CURRENT_KEY_STATUS,
    WRONG_OPERATION,
}

class KeyBrokerRefusalException internal constructor(
    val reason: KeyBrokerRefusalReason,
    cause: Throwable? = null,
) : IllegalStateException("key broker refused: ${reason.name}", cause)

internal data class KeyBrokerEnforcement(val workloadAuthorisation: Boolean = true)

data class Approval(val role: String, val subject: String)

class OpaqueSignature internal constructor(
    val keyVersionId: String,
    signature: ByteArray,
    publicKeySpki: ByteArray,
) {
    private val storedSignature = signature.clone()
    private val storedPublicKeySpki = publicKeySpki.clone()
    val signature: ByteArray get() = storedSignature.clone()
    val publicKeySpki: ByteArray get() = storedPublicKeySpki.clone()
}

private sealed interface KeyMaterial {
    val versionId: String
    data class Asymmetric(override val versionId: String, val pair: KeyPair) : KeyMaterial
    data class Symmetric(override val versionId: String, val key: SecretKey) : KeyMaterial
}

private data class StoredKey(
    val definition: StaticKeyDefinition,
    val material: KeyMaterial,
    val status: AtomicReference<KeyStatus> = AtomicReference(KeyStatus.CURRENT),
)

/**
 * Opaque operation surface.  The private material types are file-private and
 * no public method returns provider/session/PIN/private-handle state. Caller-asserted
 * owner and run fields are absent by construction: authorization starts from a PKIX-
 * validated X.509 SVID issued beneath this broker instance's run root.
 */
class TypedKeyBroker(
    private val runId: String,
    private val catalogue: KeyCatalogue,
    private val random: SecureRandom = SecureRandom(),
    private val clock: () -> Instant = Instant::now,
) {
    private val keys = ConcurrentHashMap<String, StoredKey>()
    private val provisioningLock = Any()
    private var workloadTrustRoot: X509Certificate? = null
    private var workloadIssuer: WorkloadSvidIssuer? = null

    fun provisionStaticCatalogue(): WorkloadSvidIssuer = synchronized(provisioningLock) {
        workloadIssuer?.let { return@synchronized it }
        check(keys.isEmpty()) { "catalogue provisioning already started" }

        // Generate and validate the complete candidate inventory before publishing any state.
        val staged = catalogue.staticKeys
            .filterNot { it.keyClass == KeyClass.NATIVE_IOS_DISTRIBUTION }
            .filterNot { it.keyId in setOf("transport-tls-root-ca", "transport-tls-edge-signer") }
            .associate { it.keyId to createStored(it) }
        val workloadCa = staged["spire-upstream-ca"]
            ?: error("workload identity CA is absent from the catalogue")
        check(workloadCa.definition.purpose == "WORKLOAD_X509_SVID_ISSUANCE") {
            "workload identity CA purpose mismatch"
        }
        val pair = (workloadCa.material as? KeyMaterial.Asymmetric)?.pair
            ?: error("workload identity CA is not asymmetric")
        val issuer = WorkloadSvidIssuer.create(runId, pair, random, clock)
        val root = parseCertificate(issuer.trustRootDer())
        root.verify(pair.public)
        check(root.basicConstraints >= 0) { "workload trust root is not a CA" }

        keys.putAll(staged)
        workloadTrustRoot = root
        workloadIssuer = issuer
        issuer
    }

    fun sign(svid: WorkloadSvid, keyId: String, purpose: String, domain: String, payload: ByteArray): OpaqueSignature {
        return signWithEnforcement(svid, keyId, purpose, domain, payload, KeyBrokerEnforcement())
    }

    internal fun signWithEnforcement(
        svid: WorkloadSvid,
        keyId: String,
        purpose: String,
        domain: String,
        payload: ByteArray,
        enforcement: KeyBrokerEnforcement,
    ): OpaqueSignature {
        val input = payload.clone()
        val key = authorised(svid, keyId, purpose, domain, enforcement)
        val material = key.material as? KeyMaterial.Asymmetric ?: refused(KeyBrokerRefusalReason.WRONG_OPERATION)
        val algorithm = when (key.definition.keyClass) {
            KeyClass.ONLINE_SIGNER_P256, KeyClass.SYNTHETIC_CA_P256 -> "SHA256withECDSA"
            KeyClass.ONLINE_C2SP_COSIGNER_ED25519 -> "Ed25519"
            else -> refused(KeyBrokerRefusalReason.WRONG_OPERATION)
        }
        val signer = Signature.getInstance(algorithm)
        signer.initSign(material.pair.private, random)
        signer.update(input)
        return OpaqueSignature(material.versionId, signer.sign(), material.pair.public.encoded.clone())
    }

    fun mac(svid: WorkloadSvid, keyId: String, purpose: String, domain: String, payload: ByteArray): ByteArray {
        val input = payload.clone()
        val key = authorised(svid, keyId, purpose, domain, KeyBrokerEnforcement())
        val material = key.material as? KeyMaterial.Symmetric ?: refused(KeyBrokerRefusalReason.WRONG_OPERATION)
        if (key.definition.keyClass != KeyClass.HMAC_SHA256) refused(KeyBrokerRefusalReason.WRONG_OPERATION)
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(material.key)
        return mac.doFinal(input).clone()
    }

    fun revoke(svid: WorkloadSvid, keyId: String, domain: String, approvals: Set<Approval>): Boolean {
        val key = keys[keyId] ?: return false
        if (!identityMatches(svid, domain, key.definition) || !distinctApproval(approvals, "MAKER", "CHECKER")) return false
        return key.status.compareAndSet(KeyStatus.CURRENT, KeyStatus.REVOKED)
    }

    fun destroy(svid: WorkloadSvid, keyId: String, domain: String, approvals: Set<Approval>): Boolean {
        val key = keys[keyId] ?: return false
        if (!identityMatches(svid, domain, key.definition) || !distinctApproval(approvals, "KEY_CUSTODIAN", "CHECKER")) return false
        while (true) {
            val current = key.status.get()
            if (current == KeyStatus.DESTROYED) return false
            if (key.status.compareAndSet(current, KeyStatus.DESTROYED)) {
                keys.remove(keyId, key)
                return true
            }
        }
    }

    fun status(keyId: String): KeyStatus? = keys[keyId]?.status?.get()

    private fun authorised(
        svid: WorkloadSvid,
        keyId: String,
        purpose: String,
        domain: String,
        enforcement: KeyBrokerEnforcement,
    ): StoredKey {
        val key = keys[keyId] ?: refused(KeyBrokerRefusalReason.UNKNOWN_KEY)
        val identity = verifiedSpiffeId(svid)
        if (enforcement.workloadAuthorisation && identity != authorisedSpiffeId(key.definition)) {
            refused(KeyBrokerRefusalReason.WRONG_IDENTITY)
        }
        if (domain != key.definition.domain) refused(KeyBrokerRefusalReason.WRONG_DOMAIN)
        if (purpose != key.definition.purpose) refused(KeyBrokerRefusalReason.WRONG_PURPOSE)
        if (key.status.get() != KeyStatus.CURRENT) refused(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS)
        return key
    }

    private fun identityMatches(svid: WorkloadSvid, requestedDomain: String, definition: StaticKeyDefinition): Boolean =
        requestedDomain == definition.domain &&
            runCatching { verifiedSpiffeId(svid) }.getOrNull() == authorisedSpiffeId(definition)

    private fun verifiedSpiffeId(svid: WorkloadSvid): String {
        val root = workloadTrustRoot ?: refused(KeyBrokerRefusalReason.UNVERIFIABLE_CREDENTIAL)
        val encodedChain = svid.certificateChainDer()
        if (encodedChain.isEmpty()) refused(KeyBrokerRefusalReason.EMPTY_CERTIFICATE_CHAIN)
        val certificates = try {
            encodedChain.map(::parseCertificate)
        } catch (failure: Exception) {
            refused(KeyBrokerRefusalReason.MALFORMED_CERTIFICATE, failure)
        }
        val leaf = certificates.first()
        if (certificates.size > 1 && leaf.basicConstraints >= 0) {
            refused(KeyBrokerRefusalReason.REVERSED_CERTIFICATE_CHAIN)
        }
        if (leaf.subjectX500Principal == leaf.issuerX500Principal && runCatching { leaf.verify(leaf.publicKey) }.isSuccess) {
            refused(KeyBrokerRefusalReason.SELF_SIGNED_CERTIFICATE)
        }
        val now = clock()
        if (now.isAfter(leaf.notAfter.toInstant())) refused(KeyBrokerRefusalReason.EXPIRED_CREDENTIAL)
        if (now.isBefore(leaf.notBefore.toInstant())) refused(KeyBrokerRefusalReason.NOT_YET_VALID_CREDENTIAL)
        if (leaf.basicConstraints != -1) refused(KeyBrokerRefusalReason.CA_LEAF_CREDENTIAL)
        if (Duration.between(leaf.notBefore.toInstant(), leaf.notAfter.toInstant()) > Duration.ofHours(24)) {
            refused(KeyBrokerRefusalReason.EXCESSIVE_CREDENTIAL_LIFETIME)
        }
        if (leaf.keyUsage?.getOrNull(0) != true) refused(KeyBrokerRefusalReason.MISSING_DIGITAL_SIGNATURE_USAGE)
        val uriSans = try {
            leaf.subjectAlternativeNames.orEmpty()
                .filter { it.size >= 2 && it[0] == 6 }
                .map { it[1] as? String ?: refused(KeyBrokerRefusalReason.INVALID_SPIFFE_ID) }
        } catch (failure: KeyBrokerRefusalException) {
            throw failure
        } catch (failure: Exception) {
            refused(KeyBrokerRefusalReason.INVALID_SPIFFE_ID, failure)
        }
        if (uriSans.isEmpty()) refused(KeyBrokerRefusalReason.MISSING_URI_SAN)
        if (uriSans.size > 1) refused(KeyBrokerRefusalReason.MULTIPLE_URI_SANS)
        val identity = try {
            URI(uriSans.single())
        } catch (failure: Exception) {
            refused(KeyBrokerRefusalReason.INVALID_SPIFFE_ID, failure)
        }
        if (
            identity.scheme != "spiffe" || identity.host == null || identity.userInfo != null ||
            identity.port != -1 || identity.query != null || identity.fragment != null
        ) {
            refused(KeyBrokerRefusalReason.INVALID_SPIFFE_ID)
        }
        val parameters = PKIXParameters(setOf(TrustAnchor(root, null))).apply {
            isRevocationEnabled = false
            date = Date.from(now)
        }
        try {
            val path = CertificateFactory.getInstance("X.509").generateCertPath(certificates)
            CertPathValidator.getInstance("PKIX").validate(path, parameters)
        } catch (failure: Exception) {
            refused(KeyBrokerRefusalReason.UNVERIFIABLE_CREDENTIAL, failure)
        }
        return identity.toASCIIString()
    }

    private fun authorisedSpiffeId(definition: StaticKeyDefinition): String = when (definition.keyId) {
        "transparency-log-signer", "transparency-log-c2sp-note-signer" ->
            "spiffe://bg-open-wallet.test/transparency/log"
        "witness-release-operator", "witness-release-operator-c2sp" ->
            "spiffe://bg-open-wallet.test/witness/release-operator"
        "witness-independent-review", "witness-independent-review-c2sp" ->
            "spiffe://bg-open-wallet.test/witness/independent-review"
        "witness-audit", "witness-audit-c2sp" ->
            "spiffe://bg-open-wallet.test/witness/audit"
        else -> "spiffe://bg-open-wallet.test/${definition.serviceOwner.lowercase()}"
    }

    private fun distinctApproval(approvals: Set<Approval>, first: String, second: String): Boolean {
        val left = approvals.filter { it.role == first }.map { it.subject }.toSet()
        val right = approvals.filter { it.role == second }.map { it.subject }.toSet()
        return left.isNotEmpty() && right.isNotEmpty() && left.any { it !in right }
    }

    private fun createStored(definition: StaticKeyDefinition): StoredKey {
        val material = when (definition.keyClass) {
            KeyClass.SYNTHETIC_CA_P256, KeyClass.ONLINE_SIGNER_P256, KeyClass.EPHEMERAL_P256 -> {
                val generator = KeyPairGenerator.getInstance("EC")
                generator.initialize(java.security.spec.ECGenParameterSpec("secp256r1"), random)
                val pair = generator.generateKeyPair()
                KeyMaterial.Asymmetric(versionId(definition.keyId, pair.public.encoded), pair)
            }
            KeyClass.ONLINE_C2SP_COSIGNER_ED25519 -> {
                val pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
                KeyMaterial.Asymmetric(versionId(definition.keyId, pair.public.encoded), pair)
            }
            KeyClass.HMAC_SHA256 -> {
                val generator = KeyGenerator.getInstance("HmacSHA256")
                generator.init(256, random)
                KeyMaterial.Symmetric(symmetricVersionId(definition.keyId), generator.generateKey())
            }
            KeyClass.ENVELOPE_AEAD_AES256, KeyClass.PER_RECORD_AEAD_AES256 -> {
                val generator = KeyGenerator.getInstance("AES")
                generator.init(256, random)
                KeyMaterial.Symmetric(symmetricVersionId(definition.keyId), generator.generateKey())
            }
            KeyClass.NATIVE_IOS_DISTRIBUTION -> error("native iOS custody is external")
        }
        return StoredKey(definition, material)
    }

    private fun versionId(logicalKeyId: String, spki: ByteArray): String =
        "$logicalKeyId.${Base64.getUrlEncoder().withoutPadding().encodeToString(java.security.MessageDigest.getInstance("SHA-256").digest(spki))}"

    private fun symmetricVersionId(logicalKeyId: String): String {
        val nonce = ByteArray(16)
        random.nextBytes(nonce)
        return "$logicalKeyId.${Base64.getUrlEncoder().withoutPadding().encodeToString(nonce)}"
    }
}

private fun refused(reason: KeyBrokerRefusalReason, cause: Throwable? = null): Nothing =
    throw KeyBrokerRefusalException(reason, cause)

private fun parseCertificate(der: ByteArray): X509Certificate = CertificateFactory.getInstance("X.509")
    .generateCertificate(der.clone().inputStream()) as X509Certificate

data class BootstrapScope(
    val runId: String,
    val profileId: String,
    val audience: String,
    val logicalKeyId: String = "spire-upstream-ca",
    val operation: OpaqueOperation = OpaqueOperation.CA_SIGN,
)

fun interface RaceRendezvous { fun afterValidation() }

private sealed interface BootstrapState {
    data class Active(val digest: String, val scope: BootstrapScope) : BootstrapState
    data object RetiredEndpointDisabled : BootstrapState
}

/** One immutable CAS retires the credential and disables the endpoint. */
class OneUseBootstrapAuthority(credential: ByteArray, scope: BootstrapScope) {
    private val state = AtomicReference<BootstrapState>(BootstrapState.Active(Digests.sha256(credential), scope))

    fun consumeFirstSvid(
        credential: ByteArray,
        suppliedScope: BootstrapScope,
        rendezvous: RaceRendezvous = RaceRendezvous {},
    ): Boolean {
        val active = state.get() as? BootstrapState.Active ?: return false
        if (active.digest != Digests.sha256(credential) || active.scope != suppliedScope) return false
        rendezvous.afterValidation()
        return state.compareAndSet(active, BootstrapState.RetiredEndpointDisabled)
    }

    fun endpointEnabled(): Boolean = state.get() is BootstrapState.Active
}

data class KeyHistoryEntry(
    val logicalKeyId: String,
    val keyVersionId: String,
    val status: KeyStatus,
    val signingNotBefore: Instant,
    val signingNotAfter: Instant,
)
