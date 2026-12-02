package bg.openwallet.infra.keys

import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicReference
import javax.crypto.KeyAgreement
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import java.security.spec.X509EncodedKeySpec

enum class OpaqueOperation { SIGN, CA_SIGN, MAC, DERIVE, ENCRYPT, DECRYPT, TLS_SERVER_HANDSHAKE_SIGN }

internal data class KeyBrokerEnforcement(val workloadAuthorisation: Boolean = true)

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
    private val operatorApprovalKeys: Map<String, PublicKey> = emptyMap(),
    /** Roles each pinned subject may assert; null only for legacy key-only callers. */
    private val operatorApprovalRoles: Map<String, Set<String>>? = null,
) : OpaqueKeyOperations, PreReadOperationAuthorizer {
    private val keys = ConcurrentHashMap<String, StoredKey>()
    private val destroyedKeys = ConcurrentHashMap.newKeySet<String>()
    private val agreements = ConcurrentHashMap<String, AgreementLease>()
    private val approvalReplayTracker = ApprovalReplayTracker()
    private val provisioningLock = Any()
    private val keyLifecycleLock = Any()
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

    override fun sign(svid: WorkloadSvid, keyId: String, purpose: String, domain: String, payload: ByteArray): OpaqueSignature {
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

    override fun mac(svid: WorkloadSvid, keyId: String, purpose: String, domain: String, payload: ByteArray): ByteArray {
        val input = payload.clone()
        val key = authorised(svid, keyId, purpose, domain, KeyBrokerEnforcement())
        val material = key.material as? KeyMaterial.Symmetric ?: refused(KeyBrokerRefusalReason.WRONG_OPERATION)
        if (key.definition.keyClass != KeyClass.HMAC_SHA256) refused(KeyBrokerRefusalReason.WRONG_OPERATION)
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(material.key)
        return mac.doFinal(input).clone()
    }

    override fun requireSignAuthorised(svid: WorkloadSvid, keyId: String, purpose: String, domain: String) {
        val key = authorised(svid, keyId, purpose, domain, KeyBrokerEnforcement())
        if (key.definition.keyClass !in setOf(
                KeyClass.ONLINE_SIGNER_P256,
                KeyClass.SYNTHETIC_CA_P256,
                KeyClass.ONLINE_C2SP_COSIGNER_ED25519,
            )
        ) {
            refused(KeyBrokerRefusalReason.WRONG_OPERATION)
        }
    }

    override fun requireMacAuthorised(svid: WorkloadSvid, keyId: String, purpose: String, domain: String) {
        val key = authorised(svid, keyId, purpose, domain, KeyBrokerEnforcement())
        if (key.definition.keyClass != KeyClass.HMAC_SHA256) refused(KeyBrokerRefusalReason.WRONG_OPERATION)
    }

    override fun requireMacLookupAuthorised(svid: WorkloadSvid, keyId: String, purpose: String, domain: String) {
        authorised(svid, keyId, purpose, domain, KeyBrokerEnforcement())
        refused(KeyBrokerRefusalReason.WRONG_OPERATION)
    }

    override fun requireWrapAuthorised(svid: WorkloadSvid, keyId: String, purpose: String, domain: String) {
        val definition = resolvePerRecordDefinition(keyId, purpose, domain)
        if (verifiedSpiffeId(svid) != authorisedSpiffeId(definition)) refused(KeyBrokerRefusalReason.WRONG_IDENTITY)
    }

    override fun requireUnwrapAuthorised(svid: WorkloadSvid, keyId: String) {
        val identity = verifiedSpiffeId(svid)
        val definition = keys[keyId]?.definition ?: run {
            if (keyId in destroyedKeys) refused(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS)
            val pattern = catalogue.pattern(keyId) ?: refused(KeyBrokerRefusalReason.UNKNOWN_KEY)
            if (pattern.keyClass != KeyClass.PER_RECORD_AEAD_AES256) refused(KeyBrokerRefusalReason.WRONG_OPERATION)
            if (pattern.domains.size != 1) refused(KeyBrokerRefusalReason.WRONG_DOMAIN)
            StaticKeyDefinition(keyId, pattern.purpose, pattern.keyClass, pattern.serviceOwner, pattern.domains.single())
        }
        if (definition.keyClass != KeyClass.PER_RECORD_AEAD_AES256) refused(KeyBrokerRefusalReason.WRONG_OPERATION)
        if (identity != authorisedSpiffeId(definition)) refused(KeyBrokerRefusalReason.WRONG_IDENTITY)
    }

    override fun requireAgreementPublicAuthorised(svid: WorkloadSvid, keyId: String, purpose: String, domain: String) {
        val definition = resolveAgreementDefinition(keyId, purpose, domain)
        if (verifiedSpiffeId(svid) != authorisedSpiffeId(definition)) refused(KeyBrokerRefusalReason.WRONG_IDENTITY)
    }

    override fun requireDecryptAgreementAuthorised(svid: WorkloadSvid, keyId: String, purpose: String, domain: String) {
        val key = authorised(svid, keyId, purpose, domain, KeyBrokerEnforcement())
        if (key.definition.keyClass != KeyClass.EPHEMERAL_P256) refused(KeyBrokerRefusalReason.WRONG_OPERATION)
    }

    override fun requireStatusAuthorised(svid: WorkloadSvid, keyId: String) {
        val identity = verifiedSpiffeId(svid)
        if (identity == OPS_PLATFORM_MANAGER_SPIFFE_ID) return
        val definition = keys[keyId]?.definition
            ?: catalogue.static(keyId)
            ?: catalogue.pattern(keyId)?.takeIf { it.domains.size == 1 }?.let {
                StaticKeyDefinition(keyId, it.purpose, it.keyClass, it.serviceOwner, it.domains.single())
            }
            ?: refused(KeyBrokerRefusalReason.UNKNOWN_KEY)
        if (identity != authorisedSpiffeId(definition)) refused(KeyBrokerRefusalReason.WRONG_IDENTITY)
    }

    /**
     * Materialises a unique pattern key and performs envelope encryption wholly
     * inside OPS-KEYS. Plaintext is consumed once from a bounded stream; no DEK
     * or provider key object crosses the broker boundary.
     */
    override fun wrap(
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
        val custody = createStored(definition)
        synchronized(keyLifecycleLock) {
            if (keyId in destroyedKeys || keys.putIfAbsent(keyId, custody) != null) {
                refused(KeyBrokerRefusalReason.KEY_REUSE)
            }
        }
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
    override fun unwrap(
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

    override fun agreementPublic(
        svid: WorkloadSvid, keyId: String, purpose: String, domain: String,
        expectedPartyV: ByteArray, advertisedEnc: Set<String>,
    ): OpaqueAgreementPublic {
        if (expectedPartyV.size !in 1..1024 || advertisedEnc.isEmpty() ||
            !advertisedEnc.all { it in setOf("A128GCM", "A256GCM") }) {
            refused(KeyBrokerRefusalReason.INVALID_AGREEMENT)
        }
        val definition = resolveAgreementDefinition(keyId, purpose, domain)
        if (verifiedSpiffeId(svid) != authorisedSpiffeId(definition)) refused(KeyBrokerRefusalReason.WRONG_IDENTITY)
        val key = synchronized(provisioningLock) {
            if (keyId in destroyedKeys || keys.containsKey(keyId)) refused(KeyBrokerRefusalReason.KEY_REUSE)
            createStored(definition).also {
                keys[keyId] = it
                agreements[keyId] = AgreementLease(expectedPartyV, advertisedEnc.toSet(), clock())
            }
        }
        val pair = (key.material as KeyMaterial.Asymmetric).pair
        val (x, y) = JoseAgreementEnvelope.publicCoordinates(pair.public.encoded)
        return OpaqueAgreementPublic(key.material.versionId, x, y)
    }

    override fun decryptAgreement(
        svid: WorkloadSvid, keyId: String, purpose: String, domain: String, compactJwe: ByteArray,
    ): ByteArray {
        val key = authorised(svid, keyId, purpose, domain, KeyBrokerEnforcement())
        if (key.definition.keyClass != KeyClass.EPHEMERAL_P256) refused(KeyBrokerRefusalReason.WRONG_OPERATION)
        val lease = agreements[keyId] ?: refused(KeyBrokerRefusalReason.INVALID_AGREEMENT)
        synchronized(lease) {
            if (lease.expired(clock())) {
                expireAgreement(keyId, key)
                refused(KeyBrokerRefusalReason.AGREEMENT_EXPIRED)
            }
            val envelope = try {
                JoseAgreementEnvelope.parse(compactJwe, keyId, lease.partyV, lease.advertisedEnc)
            } catch (failure: Exception) { refused(KeyBrokerRefusalReason.INVALID_AGREEMENT, failure) }
            lease.bind(envelope.ciphertextDigestHex)
            return try {
                val material = key.material as KeyMaterial.Asymmetric
                val peer = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(envelope.peerSpki))
                val agreement = KeyAgreement.getInstance("ECDH")
                agreement.init(material.pair.private)
                agreement.doPhase(peer, true)
                val shared = agreement.generateSecret()
                val bits = if (envelope.enc == "A128GCM") 128 else 256
                val algorithm = envelope.enc.toByteArray(Charsets.US_ASCII)
                val info = java.nio.ByteBuffer.allocate(4 + algorithm.size + 4 + envelope.apu.size + 4 + envelope.apv.size + 4)
                    .putInt(algorithm.size).put(algorithm)
                    .putInt(envelope.apu.size).put(envelope.apu)
                    .putInt(envelope.apv.size).put(envelope.apv)
                    .putInt(bits).array()
                val digest = MessageDigest.getInstance("SHA-256")
                digest.update(byteArrayOf(0, 0, 0, 1))
                digest.update(shared)
                digest.update(info)
                shared.fill(0)
                val derived = digest.digest()
                val cek = derived.copyOf(bits / 8)
                derived.fill(0)
                try {
                    val decryptor = Cipher.getInstance("AES/GCM/NoPadding")
                    decryptor.init(Cipher.DECRYPT_MODE, SecretKeySpec(cek, "AES"), GCMParameterSpec(128, envelope.iv))
                    decryptor.updateAAD(envelope.aad)
                    decryptor.doFinal(envelope.ciphertextAndTag)
                } finally { cek.fill(0) }
            } catch (failure: Exception) { refused(KeyBrokerRefusalReason.AUTHENTICATION_FAILED, failure) }
        }
    }

    override fun finishAgreement(
        svid: WorkloadSvid, keyId: String, purpose: String, domain: String, ciphertextDigestHex: String,
    ): Boolean {
        val key = authorised(svid, keyId, purpose, domain, KeyBrokerEnforcement())
        if (key.definition.keyClass != KeyClass.EPHEMERAL_P256) refused(KeyBrokerRefusalReason.WRONG_OPERATION)
        val lease = agreements[keyId] ?: refused(KeyBrokerRefusalReason.INVALID_AGREEMENT)
        synchronized(lease) {
            if (lease.expired(clock())) {
                expireAgreement(keyId, key)
                refused(KeyBrokerRefusalReason.AGREEMENT_EXPIRED)
            }
            if (lease.digest.get() != ciphertextDigestHex || !ciphertextDigestHex.matches(Regex("[0-9a-f]{64}"))) {
                refused(KeyBrokerRefusalReason.CIPHERTEXT_ALREADY_BOUND)
            }
            if (!key.status.compareAndSet(KeyStatus.CURRENT, KeyStatus.DESTROYED)) return false
            keys.remove(keyId, key)
            agreements.remove(keyId, lease)
            destroyedKeys += keyId
            return true
        }
    }

    private fun expireAgreement(keyId: String, key: StoredKey) {
        key.status.set(KeyStatus.DESTROYED)
        keys.remove(keyId, key)
        agreements.remove(keyId)
        destroyedKeys += keyId
    }

    /** Validates an SVID against this run's PKIX root for a downstream exact policy. */
    fun verifiedWorkloadIdentity(svid: WorkloadSvid): String = verifiedSpiffeId(svid)

    /** Destroys one resolved per-object custody key without a plaintext fallback. */
    override fun destroyForCryptoErasure(
        svid: WorkloadSvid,
        keyId: String,
        purpose: String,
        domain: String,
    ): Boolean {
        synchronized(keyLifecycleLock) {
            val key = authorised(svid, keyId, purpose, domain, KeyBrokerEnforcement())
            if (key.definition.keyClass != KeyClass.PER_RECORD_AEAD_AES256) {
                refused(KeyBrokerRefusalReason.WRONG_OPERATION)
            }
            if (!key.status.compareAndSet(KeyStatus.CURRENT, KeyStatus.DESTROYED)) {
                refused(KeyBrokerRefusalReason.NON_CURRENT_KEY_STATUS)
            }
            destroyedKeys += keyId
            keys.remove(keyId, key)
            return true
        }
    }

    /** The MAC-30 replacement ring exists only in the token-backed execution unit. */
    override fun macLookup(svid: WorkloadSvid, keyId: String, purpose: String, domain: String,
                           payload: ByteArray): List<ByteArray> = refused(KeyBrokerRefusalReason.WRONG_OPERATION)

    /** AEAD-30 rotation is admitted only by the token-backed execution unit. */
    override fun rotateEnvelope(
        svid: WorkloadSvid, keyId: String, purpose: String, domain: String,
        approvals: Set<Approval>,
    ): String = refused(KeyBrokerRefusalReason.WRONG_OPERATION)

    override fun revoke(svid: WorkloadSvid, keyId: String, domain: String, approvals: Set<Approval>): Boolean {
        val key = keys[keyId] ?: return false
        if (key.status.get() != KeyStatus.CURRENT) return false
        if (!identityMatches(svid, domain, key.definition) ||
            !distinctApproval(approvals, "MAKER", "CHECKER", "REVOKE", domain, keyId, key.material.versionId)) return false
        return key.status.compareAndSet(KeyStatus.CURRENT, KeyStatus.REVOKED)
    }

    override fun destroy(svid: WorkloadSvid, keyId: String, domain: String, approvals: Set<Approval>): Boolean {
        synchronized(keyLifecycleLock) {
            val key = keys[keyId] ?: return false
            if (key.status.get() == KeyStatus.DESTROYED) return false
            if (!identityMatches(svid, domain, key.definition) ||
                !distinctApproval(approvals, "KEY_CUSTODIAN", "CHECKER", "DESTROY", domain, keyId, key.material.versionId)) return false
            while (true) {
                val current = key.status.get()
                if (current == KeyStatus.DESTROYED) return false
                if (key.status.compareAndSet(current, KeyStatus.DESTROYED)) {
                    destroyedKeys += keyId
                    keys.remove(keyId, key)
                    return true
                }
            }
        }
    }

    /** Public verification material from the provisioned signer, independent of any signed record. */
    fun signingPublicKeys(keyId: String): Map<String, ByteArray> {
        val key = keys[keyId] ?: return emptyMap()
        if (key.definition.keyClass !in setOf(KeyClass.ONLINE_SIGNER_P256, KeyClass.ONLINE_C2SP_COSIGNER_ED25519)) {
            return emptyMap()
        }
        val material = key.material as KeyMaterial.Asymmetric
        return mapOf(material.versionId to material.pair.public.encoded)
    }

    override fun status(keyId: String): KeyStatus? = keys[keyId]?.status?.get()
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

    private fun verifiedSpiffeId(svid: WorkloadSvid): String =
        WorkloadIdentityVerifier(
            workloadTrustRoot ?: refused(KeyBrokerRefusalReason.UNVERIFIABLE_CREDENTIAL),
            clock,
        ).verifiedSpiffeId(svid)

    private fun resolvePerRecordDefinition(keyId: String, purpose: String, domain: String): StaticKeyDefinition {
        val pattern = catalogue.pattern(keyId) ?: refused(KeyBrokerRefusalReason.UNKNOWN_KEY)
        if (pattern.keyClass != KeyClass.PER_RECORD_AEAD_AES256) refused(KeyBrokerRefusalReason.WRONG_OPERATION)
        if (domain !in pattern.domains || pattern.domains.size != 1) refused(KeyBrokerRefusalReason.WRONG_DOMAIN)
        if (purpose != pattern.purpose) refused(KeyBrokerRefusalReason.WRONG_PURPOSE)
        return StaticKeyDefinition(keyId, pattern.purpose, pattern.keyClass, pattern.serviceOwner, domain)
    }

    private fun resolveAgreementDefinition(keyId: String, purpose: String, domain: String): StaticKeyDefinition {
        val pattern = catalogue.pattern(keyId) ?: refused(KeyBrokerRefusalReason.UNKNOWN_KEY)
        if (pattern.keyClass != KeyClass.EPHEMERAL_P256) refused(KeyBrokerRefusalReason.WRONG_OPERATION)
        if (pattern.domains != setOf(domain)) refused(KeyBrokerRefusalReason.WRONG_DOMAIN)
        if (purpose != pattern.purpose) refused(KeyBrokerRefusalReason.WRONG_PURPOSE)
        return StaticKeyDefinition(keyId, purpose, pattern.keyClass, pattern.serviceOwner, domain)
    }

    private fun distinctApproval(
        approvals: Set<Approval>,
        first: String,
        second: String,
        action: String,
        domain: String,
        keyId: String,
        keyVersionId: String,
    ): Boolean = hasDistinctFourEyesApprovals(
        approvals = approvals,
        first = first,
        second = second,
        action = action,
        domain = domain,
        keyId = keyId,
        runId = runId,
        keyVersionId = keyVersionId,
        operatorApprovalKeys = operatorApprovalKeys,
        now = clock(),
        replayTracker = approvalReplayTracker,
        operatorApprovalRoles = operatorApprovalRoles,
    )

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
