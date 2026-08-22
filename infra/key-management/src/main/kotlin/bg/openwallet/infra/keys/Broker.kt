package bg.openwallet.infra.keys

import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.URI
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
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
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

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
    KEY_REUSE,
    INVALID_PLAINTEXT_SIZE,
    PLAINTEXT_DIGEST_MISMATCH,
    MALFORMED_WRAPPED_KEY,
    AUTHENTICATION_FAILED,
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

/**
 * Persistent envelope returned by per-object custody. It contains only
 * ciphertext, nonces and a wrapped DEK; neither the DEK nor the custody key is
 * representable on the public surface.
 */
class OpaqueWrappedObject(
    val logicalKeyId: String,
    val keyVersionId: String,
    objectNonce: ByteArray,
    ciphertext: ByteArray,
    wrappingNonce: ByteArray,
    wrappedDek: ByteArray,
) {
    private val storedObjectNonce = objectNonce.clone()
    private val storedCiphertext = ciphertext.clone()
    private val storedWrappingNonce = wrappingNonce.clone()
    private val storedWrappedDek = wrappedDek.clone()

    val objectNonce: ByteArray get() = storedObjectNonce.clone()
    val ciphertext: ByteArray get() = storedCiphertext.clone()
    val wrappingNonce: ByteArray get() = storedWrappingNonce.clone()
    val wrappedDek: ByteArray get() = storedWrappedDek.clone()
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
    private val destroyedKeys = ConcurrentHashMap.newKeySet<String>()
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

    /**
     * Materialises a unique pattern key and performs envelope encryption wholly
     * inside OPS-KEYS. Plaintext is consumed once from a bounded stream; no DEK
     * or provider key object crosses the broker boundary.
     */
    fun wrap(
        svid: WorkloadSvid,
        keyId: String,
        purpose: String,
        domain: String,
        authenticatedData: ByteArray,
        plaintext: InputStream,
        expectedPlaintextSha256: String,
        maximumPlaintextBytes: Long,
    ): OpaqueWrappedObject {
        if (maximumPlaintextBytes < 1) refused(KeyBrokerRefusalReason.INVALID_PLAINTEXT_SIZE)
        val definition = resolvePerRecordDefinition(keyId, purpose, domain)
        val identity = verifiedSpiffeId(svid)
        if (identity != authorisedSpiffeId(definition)) refused(KeyBrokerRefusalReason.WRONG_IDENTITY)
        if (keyId in destroyedKeys) refused(KeyBrokerRefusalReason.KEY_REUSE)

        val custody = createStored(definition)
        if (keys.putIfAbsent(keyId, custody) != null) refused(KeyBrokerRefusalReason.KEY_REUSE)
        try {
            val custodyMaterial = custody.material as? KeyMaterial.Symmetric
                ?: refused(KeyBrokerRefusalReason.WRONG_OPERATION)
            val dekGenerator = KeyGenerator.getInstance("AES")
            dekGenerator.init(256, random)
            val dek = dekGenerator.generateKey()
            val objectNonce = freshNonce()
            val wrappingNonce = freshNonce(excluding = objectNonce)
            val aad = authenticatedData.clone()

            val encryptor = Cipher.getInstance("AES/GCM/NoPadding")
            encryptor.init(Cipher.ENCRYPT_MODE, dek, GCMParameterSpec(GCM_TAG_BITS, objectNonce))
            encryptor.updateAAD(aad)
            val ciphertext = ByteArrayOutputStream()
            val digest = MessageDigest.getInstance("SHA-256")
            val buffer = ByteArray(STREAM_BUFFER_BYTES)
            var total = 0L
            while (true) {
                val count = plaintext.read(buffer)
                if (count < 0) break
                if (count == 0) continue
                total += count
                if (total > maximumPlaintextBytes) refused(KeyBrokerRefusalReason.INVALID_PLAINTEXT_SIZE)
                digest.update(buffer, 0, count)
                encryptor.update(buffer, 0, count)?.let { ciphertext.write(it) }
            }
            encryptor.doFinal()?.let { ciphertext.write(it) }
            val actualDigest = digest.digest().joinToString("") { "%02x".format(it.toInt() and 0xff) }
            if (actualDigest != expectedPlaintextSha256) {
                refused(KeyBrokerRefusalReason.PLAINTEXT_DIGEST_MISMATCH)
            }

            val wrapper = Cipher.getInstance("AES/GCM/NoPadding")
            wrapper.init(Cipher.ENCRYPT_MODE, custodyMaterial.key, GCMParameterSpec(GCM_TAG_BITS, wrappingNonce))
            wrapper.updateAAD(wrappingAad(aad, keyId, custody.material.versionId))
            val wrappedDek = wrapper.doFinal(dek.encoded)
            return OpaqueWrappedObject(
                logicalKeyId = keyId,
                keyVersionId = custody.material.versionId,
                objectNonce = objectNonce,
                ciphertext = ciphertext.toByteArray(),
                wrappingNonce = wrappingNonce,
                wrappedDek = wrappedDek,
            )
        } catch (failure: KeyBrokerRefusalException) {
            keys.remove(keyId, custody)
            throw failure
        } catch (failure: Exception) {
            keys.remove(keyId, custody)
            throw KeyBrokerRefusalException(KeyBrokerRefusalReason.AUTHENTICATION_FAILED, failure)
        }
    }

    /** Unwraps and decrypts inside OPS-KEYS; only bounded object plaintext leaves. */
    fun unwrap(
        svid: WorkloadSvid,
        wrapped: OpaqueWrappedObject,
        purpose: String,
        domain: String,
        authenticatedData: ByteArray,
        maximumPlaintextBytes: Long,
    ): ByteArray {
        if (maximumPlaintextBytes < 1) refused(KeyBrokerRefusalReason.INVALID_PLAINTEXT_SIZE)
        val key = authorised(svid, wrapped.logicalKeyId, purpose, domain, KeyBrokerEnforcement())
        if (key.definition.keyClass != KeyClass.PER_RECORD_AEAD_AES256) {
            refused(KeyBrokerRefusalReason.WRONG_OPERATION)
        }
        if (wrapped.keyVersionId != key.material.versionId) {
            refused(KeyBrokerRefusalReason.MALFORMED_WRAPPED_KEY)
        }
        val nonce = wrapped.objectNonce
        val wrappingNonce = wrapped.wrappingNonce
        val ciphertext = wrapped.ciphertext
        val wrappedDek = wrapped.wrappedDek
        if (
            nonce.size != GCM_NONCE_BYTES || wrappingNonce.size != GCM_NONCE_BYTES ||
            ciphertext.size < GCM_TAG_BYTES || wrappedDek.size != AES_256_BYTES + GCM_TAG_BYTES ||
            ciphertext.size.toLong() > maximumPlaintextBytes + GCM_TAG_BYTES
        ) {
            refused(KeyBrokerRefusalReason.MALFORMED_WRAPPED_KEY)
        }
        val material = key.material as? KeyMaterial.Symmetric ?: refused(KeyBrokerRefusalReason.WRONG_OPERATION)
        val aad = authenticatedData.clone()
        try {
            val unwrapper = Cipher.getInstance("AES/GCM/NoPadding")
            unwrapper.init(Cipher.DECRYPT_MODE, material.key, GCMParameterSpec(GCM_TAG_BITS, wrappingNonce))
            unwrapper.updateAAD(wrappingAad(aad, wrapped.logicalKeyId, wrapped.keyVersionId))
            val dekBytes = unwrapper.doFinal(wrappedDek)
            if (dekBytes.size != AES_256_BYTES) refused(KeyBrokerRefusalReason.MALFORMED_WRAPPED_KEY)
            val decryptor = Cipher.getInstance("AES/GCM/NoPadding")
            decryptor.init(Cipher.DECRYPT_MODE, SecretKeySpec(dekBytes, "AES"), GCMParameterSpec(GCM_TAG_BITS, nonce))
            decryptor.updateAAD(aad)
            return decryptor.doFinal(ciphertext).also {
                if (it.size.toLong() > maximumPlaintextBytes) refused(KeyBrokerRefusalReason.INVALID_PLAINTEXT_SIZE)
            }
        } catch (failure: KeyBrokerRefusalException) {
            throw failure
        } catch (failure: AEADBadTagException) {
            throw KeyBrokerRefusalException(KeyBrokerRefusalReason.AUTHENTICATION_FAILED, failure)
        } catch (failure: Exception) {
            throw KeyBrokerRefusalException(KeyBrokerRefusalReason.MALFORMED_WRAPPED_KEY, failure)
        }
    }

    /** Validates an SVID against this run's PKIX root for a downstream exact policy. */
    fun verifiedWorkloadIdentity(svid: WorkloadSvid): String = verifiedSpiffeId(svid)

    /** Destroys one resolved per-object custody key without a plaintext fallback. */
    fun destroyForCryptoErasure(
        svid: WorkloadSvid,
        keyId: String,
        purpose: String,
        domain: String,
    ): Boolean {
        val key = authorised(svid, keyId, purpose, domain, KeyBrokerEnforcement())
        if (key.definition.keyClass != KeyClass.PER_RECORD_AEAD_AES256) {
            refused(KeyBrokerRefusalReason.WRONG_OPERATION)
        }
        if (!key.status.compareAndSet(KeyStatus.CURRENT, KeyStatus.DESTROYED)) {
            refused(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS)
        }
        keys.remove(keyId, key)
        destroyedKeys += keyId
        return true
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
                destroyedKeys += keyId
                return true
            }
        }
    }

    fun status(keyId: String): KeyStatus? = keys[keyId]?.status?.get()
        ?: KeyStatus.DESTROYED.takeIf { keyId in destroyedKeys }

    private fun authorised(
        svid: WorkloadSvid,
        keyId: String,
        purpose: String,
        domain: String,
        enforcement: KeyBrokerEnforcement,
    ): StoredKey {
        val key = keys[keyId] ?: if (keyId in destroyedKeys) {
            refused(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS)
        } else {
            refused(KeyBrokerRefusalReason.UNKNOWN_KEY)
        }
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

    private fun resolvePerRecordDefinition(keyId: String, purpose: String, domain: String): StaticKeyDefinition {
        val pattern = catalogue.pattern(keyId) ?: refused(KeyBrokerRefusalReason.UNKNOWN_KEY)
        if (pattern.keyClass != KeyClass.PER_RECORD_AEAD_AES256) refused(KeyBrokerRefusalReason.WRONG_OPERATION)
        if (domain !in pattern.domains || pattern.domains.size != 1) refused(KeyBrokerRefusalReason.WRONG_DOMAIN)
        if (purpose != pattern.purpose) refused(KeyBrokerRefusalReason.WRONG_PURPOSE)
        return StaticKeyDefinition(keyId, pattern.purpose, pattern.keyClass, pattern.serviceOwner, domain)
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

    private fun freshNonce(excluding: ByteArray? = null): ByteArray {
        while (true) {
            val nonce = ByteArray(GCM_NONCE_BYTES)
            random.nextBytes(nonce)
            if (excluding == null || !nonce.contentEquals(excluding)) return nonce
        }
    }

    private fun wrappingAad(authenticatedData: ByteArray, keyId: String, versionId: String): ByteArray =
        authenticatedData + 0.toByte() + keyId.toByteArray(Charsets.UTF_8) + 0.toByte() +
            versionId.toByteArray(Charsets.UTF_8)

    private companion object {
        const val AES_256_BYTES = 32
        const val GCM_NONCE_BYTES = 12
        const val GCM_TAG_BYTES = 16
        const val GCM_TAG_BITS = 128
        const val STREAM_BUFFER_BYTES = 8192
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
