package bg.openwallet.services.walletunit

import org.bouncycastle.asn1.ASN1Boolean
import org.bouncycastle.asn1.ASN1EncodableVector
import org.bouncycastle.asn1.ASN1Enumerated
import org.bouncycastle.asn1.ASN1InputStream
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1OctetString
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.ASN1Set
import org.bouncycastle.asn1.ASN1TaggedObject
import org.bouncycastle.asn1.DERSequence
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.KeyPair
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertPathValidator
import java.security.cert.CertificateFactory
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECFieldFp
import java.security.spec.ECPoint
import java.security.spec.X509EncodedKeySpec
import java.time.Instant
import java.util.Date
import java.util.UUID
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

enum class WalletPlatform {
    ANDROID_STRONGBOX,
    ANDROID_TEE,
    IOS_SECURE_ENCLAVE,
}

enum class WalletUnitState {
    REGISTERED,
    ACTIVE,
    SUSPENDED,
    REVOKED,
    WIPED,
}

enum class StatusListEntryState {
    VALID,
    REVOKED,
    SUSPENDED,
}

enum class LifecycleOperatorRole {
    OPERATOR,
    INCIDENT_RESPONDER,
}

open class WalletUnitLifecycleException(
    message: String,
    cause: Throwable? = null,
) : RuntimeException(message, cause)

class UntrustedAttestationException(message: String, cause: Throwable? = null) :
    WalletUnitLifecycleException(message, cause)

class InvalidProofOfPossessionException(message: String, cause: Throwable? = null) :
    WalletUnitLifecycleException(message, cause)

class KeyReuseException(message: String) : WalletUnitLifecycleException(message)

class InvalidStateTransitionException(message: String) : WalletUnitLifecycleException(message)

class WalletUnitNotFoundException(message: String) : WalletUnitLifecycleException(message)

class UnauthorizedActorException(message: String) : WalletUnitLifecycleException(message)

class InvalidChallengeException(message: String) : WalletUnitLifecycleException(message)

class AuthorizedActor(
    val actorId: String,
    val publicKey: PublicKey,
    roles: Set<LifecycleOperatorRole>,
) {
    val roles: Set<LifecycleOperatorRole> = roles.toSet()

    init {
        require(actorId.isNotBlank()) { "actorId must not be blank" }
        require(this.roles.isNotEmpty()) { "AuthorizedActor must hold at least one role" }
        WalletUnitLifecycleService.parseAndValidatePublicKey(publicKey.encoded)
    }
}

class ActorAuthorization(
    val actorId: String,
    val role: LifecycleOperatorRole,
    val nonceHex: String,
    val issuedAt: Instant,
    signature: ByteArray,
) {
    private val signatureBytes = signature.copyOf()
    val signature: ByteArray get() = signatureBytes.copyOf()

    init {
        require(actorId.isNotBlank()) { "actorId must not be blank" }
        require(HEX_64_PATTERN.matches(nonceHex)) { "nonceHex must be 64 lowercase hex characters" }
        require(signatureBytes.isNotEmpty()) { "ActorAuthorization signature must not be empty" }
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is ActorAuthorization) return false
        return actorId == other.actorId &&
            role == other.role &&
            nonceHex == other.nonceHex &&
            issuedAt == other.issuedAt &&
            signatureBytes.contentEquals(other.signatureBytes)
    }

    override fun hashCode(): Int {
        var result = actorId.hashCode()
        result = 31 * result + role.hashCode()
        result = 31 * result + nonceHex.hashCode()
        result = 31 * result + issuedAt.hashCode()
        result = 31 * result + signatureBytes.contentHashCode()
        return result
    }
}

class RegistrationChallenge(
    val challengeId: String,
    challenge: ByteArray,
    val issuedAt: Instant,
    val expiresAt: Instant,
) {
    private val challengeBytes = challenge.copyOf()
    val challenge: ByteArray get() = challengeBytes.copyOf()
    val challengeHex: String get() = WalletUnitLifecycleService.bytesToHex(challengeBytes)

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is RegistrationChallenge) return false
        return challengeId == other.challengeId &&
            challengeBytes.contentEquals(other.challengeBytes) &&
            issuedAt == other.issuedAt &&
            expiresAt == other.expiresAt
    }

    override fun hashCode(): Int {
        var result = challengeId.hashCode()
        result = 31 * result + challengeBytes.contentHashCode()
        result = 31 * result + issuedAt.hashCode()
        result = 31 * result + expiresAt.hashCode()
        return result
    }
}

class KeyRotationChallenge(
    val challengeId: String,
    val walletUnitId: String,
    challenge: ByteArray,
    val issuedAt: Instant,
    val expiresAt: Instant,
) {
    private val challengeBytes = challenge.copyOf()
    val challenge: ByteArray get() = challengeBytes.copyOf()
    val challengeHex: String get() = WalletUnitLifecycleService.bytesToHex(challengeBytes)

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is KeyRotationChallenge) return false
        return challengeId == other.challengeId &&
            walletUnitId == other.walletUnitId &&
            challengeBytes.contentEquals(other.challengeBytes) &&
            issuedAt == other.issuedAt &&
            expiresAt == other.expiresAt
    }

    override fun hashCode(): Int {
        var result = challengeId.hashCode()
        result = 31 * result + walletUnitId.hashCode()
        result = 31 * result + challengeBytes.contentHashCode()
        result = 31 * result + issuedAt.hashCode()
        result = 31 * result + expiresAt.hashCode()
        return result
    }
}

class WalletUnitKeyRecord(
    val keyId: String,
    publicKeyDer: ByteArray,
    val publicKeySha256Hex: String,
    val registeredAt: Instant,
    val retiredAt: Instant? = null,
) {
    private val publicKeyDerBytes = publicKeyDer.copyOf()
    val publicKeyDer: ByteArray get() = publicKeyDerBytes.copyOf()

    fun copy(
        keyId: String = this.keyId,
        publicKeyDer: ByteArray = this.publicKeyDer,
        publicKeySha256Hex: String = this.publicKeySha256Hex,
        registeredAt: Instant = this.registeredAt,
        retiredAt: Instant? = this.retiredAt,
    ): WalletUnitKeyRecord = WalletUnitKeyRecord(
        keyId = keyId,
        publicKeyDer = publicKeyDer.copyOf(),
        publicKeySha256Hex = publicKeySha256Hex,
        registeredAt = registeredAt,
        retiredAt = retiredAt,
    )

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is WalletUnitKeyRecord) return false
        return keyId == other.keyId &&
            publicKeyDerBytes.contentEquals(other.publicKeyDerBytes) &&
            publicKeySha256Hex == other.publicKeySha256Hex &&
            registeredAt == other.registeredAt &&
            retiredAt == other.retiredAt
    }

    override fun hashCode(): Int {
        var result = keyId.hashCode()
        result = 31 * result + publicKeyDerBytes.contentHashCode()
        result = 31 * result + publicKeySha256Hex.hashCode()
        result = 31 * result + registeredAt.hashCode()
        result = 31 * result + (retiredAt?.hashCode() ?: 0)
        return result
    }
}

data class StatusListRevocationInstruction(
    val walletUnitId: String,
    val statusListIndex: Int,
    val revoked: Boolean,
    val reason: String,
    val issuedAt: Instant,
    val targetState: StatusListEntryState = if (revoked) StatusListEntryState.REVOKED else StatusListEntryState.VALID,
)

data class LifecycleStatusTransitionResult(
    val record: WalletUnitRecord,
    val statusListInstruction: StatusListRevocationInstruction,
)

class RemoteWipeDirective(
    val directiveId: String,
    val walletUnitId: String,
    val nonceHex: String,
    val reason: String,
    val issuedAt: Instant,
    canonicalPayload: ByteArray,
    serviceSignature: ByteArray,
) {
    private val canonicalPayloadBytes = canonicalPayload.copyOf()
    private val serviceSignatureBytes = serviceSignature.copyOf()

    val canonicalPayload: ByteArray get() = canonicalPayloadBytes.copyOf()
    val serviceSignature: ByteArray get() = serviceSignatureBytes.copyOf()

    fun copy(
        directiveId: String = this.directiveId,
        walletUnitId: String = this.walletUnitId,
        nonceHex: String = this.nonceHex,
        reason: String = this.reason,
        issuedAt: Instant = this.issuedAt,
        canonicalPayload: ByteArray = this.canonicalPayload,
        serviceSignature: ByteArray = this.serviceSignature,
    ): RemoteWipeDirective = RemoteWipeDirective(
        directiveId = directiveId,
        walletUnitId = walletUnitId,
        nonceHex = nonceHex,
        reason = reason,
        issuedAt = issuedAt,
        canonicalPayload = canonicalPayload.copyOf(),
        serviceSignature = serviceSignature.copyOf(),
    )

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is RemoteWipeDirective) return false
        return directiveId == other.directiveId &&
            walletUnitId == other.walletUnitId &&
            nonceHex == other.nonceHex &&
            reason == other.reason &&
            issuedAt == other.issuedAt &&
            canonicalPayloadBytes.contentEquals(other.canonicalPayloadBytes) &&
            serviceSignatureBytes.contentEquals(other.serviceSignatureBytes)
    }

    override fun hashCode(): Int {
        var result = directiveId.hashCode()
        result = 31 * result + walletUnitId.hashCode()
        result = 31 * result + nonceHex.hashCode()
        result = 31 * result + reason.hashCode()
        result = 31 * result + issuedAt.hashCode()
        result = 31 * result + canonicalPayloadBytes.contentHashCode()
        result = 31 * result + serviceSignatureBytes.contentHashCode()
        return result
    }
}

data class RevocationAndWipeResult(
    val record: WalletUnitRecord,
    val statusListInstruction: StatusListRevocationInstruction,
    val wipeDirective: RemoteWipeDirective,
)

data class LifecycleAuditEntry(
    val sequence: Long,
    val walletUnitId: String,
    val fromState: WalletUnitState?,
    val toState: WalletUnitState,
    val action: String,
    val actorId: String,
    val reason: String?,
    val timestamp: Instant,
)

data class WalletUnitRecord(
    val walletUnitId: String,
    val platform: WalletPlatform,
    val walletVersion: String,
    val state: WalletUnitState,
    val statusListIndex: Int,
    val activeKey: WalletUnitKeyRecord,
    val retiredKeys: List<WalletUnitKeyRecord>,
    val attestationLeafSha256Hex: String,
    val registeredAt: Instant,
    val updatedAt: Instant,
    val suspensionReason: String? = null,
    val revocationReason: String? = null,
    val pendingWipeDirective: RemoteWipeDirective? = null,
    val wipedAt: Instant? = null,
) {
    fun defensiveCopy(): WalletUnitRecord = copy(
        activeKey = activeKey.copy(),
        retiredKeys = retiredKeys.map { it.copy() },
        pendingWipeDirective = pendingWipeDirective?.copy(),
    )
}

private val HEX_64_PATTERN = Regex("^[0-9a-f]{64}$")

/**
 * Orchestrates Wallet Unit Attestation (WUA) and Wallet Secure Cryptographic Application (WSCA)
 * lifecycle transitions: REGISTERED -> ACTIVE -> SUSPENDED <-> ACTIVE -> REVOKED -> WIPED.
 */
class WalletUnitLifecycleService(
    pinnedPlatformRoots: Map<WalletPlatform, Set<X509Certificate>>,
    private val serviceSigningKeyPair: KeyPair,
    private val authorizedActors: Map<String, AuthorizedActor> = emptyMap(),
    private val statusListCapacity: Int = DEFAULT_STATUS_LIST_CAPACITY,
    private val secureRandom: SecureRandom = SecureRandom(),
    private val maxAuditEntries: Int = DEFAULT_MAX_AUDIT_ENTRIES,
    private val maxOutstandingChallenges: Int = DEFAULT_MAX_OUTSTANDING_CHALLENGES,
    private val maxSeenActorNonces: Int = DEFAULT_MAX_SEEN_ACTOR_NONCES,
    allowedAndroidPackageNames: Set<String> = emptySet(),
    allowedAndroidSigningCertDigestsSha256: Set<ByteArray> = emptySet(),
    revokedAttestationSerials: Set<BigInteger> = emptySet(),
) {
    private val trustAnchorsByPlatform: Map<WalletPlatform, Set<X509Certificate>> =
        pinnedPlatformRoots.mapValues { (_, roots) -> roots.toSet() }
    private val actorsById: Map<String, AuthorizedActor> = authorizedActors.toMap()
    private val allowedAndroidPackages: Set<String> = allowedAndroidPackageNames.toSet()
    private val allowedAndroidSigningDigests: List<ByteArray> = allowedAndroidSigningCertDigestsSha256.map(ByteArray::copyOf)
    private val revokedSerials: Set<BigInteger> = revokedAttestationSerials.toSet()

    private val lock = ReentrantLock()
    private val units = LinkedHashMap<String, WalletUnitRecord>()
    private val allSeenKeyFingerprints = HashSet<String>()
    private val allSeenAttestationLeafFingerprints = HashSet<String>()
    private val allocatedStatusIndices = HashSet<Int>()
    private val registrationChallenges = LinkedHashMap<String, RegistrationChallenge>()
    private val rotationChallenges = LinkedHashMap<String, KeyRotationChallenge>()
    private val seenActorNonces = LinkedHashMap<String, Instant>()
    private val auditEntries = ArrayDeque<LifecycleAuditEntry>()
    private var nextAuditSequence: Long = 1L

    init {
        require(trustAnchorsByPlatform.isNotEmpty() && trustAnchorsByPlatform.values.any { it.isNotEmpty() }) {
            "At least one pinned platform hardware attestation root certificate must be configured"
        }
        require(statusListCapacity > 0) { "statusListCapacity must be positive" }
        require(maxAuditEntries > 0) { "maxAuditEntries must be positive" }
        require(maxOutstandingChallenges > 0) { "maxOutstandingChallenges must be positive" }
        require(maxSeenActorNonces > 0) { "maxSeenActorNonces must be positive" }
        require(allowedAndroidPackages.all(String::isNotBlank)) { "allowedAndroidPackageNames entries must not be blank" }
        require(allowedAndroidSigningDigests.all { it.size == 32 }) { "allowedAndroidSigningCertDigestsSha256 entries must be 32-byte SHA-256 digests" }
        if (WalletPlatform.ANDROID_STRONGBOX in trustAnchorsByPlatform || WalletPlatform.ANDROID_TEE in trustAnchorsByPlatform) {
            require(allowedAndroidPackages.isNotEmpty()) {
                "allowedAndroidPackageNames must not be empty when Android platform roots are configured"
            }
            require(allowedAndroidSigningDigests.isNotEmpty()) {
                "allowedAndroidSigningCertDigestsSha256 must not be empty when Android platform roots are configured"
            }
        }
        actorsById.forEach { (id, actor) ->
            require(id == actor.actorId) { "AuthorizedActor map key '$id' must match actorId '${actor.actorId}'" }
        }
        parseAndValidatePublicKey(serviceSigningKeyPair.public.encoded)
    }

    val servicePublicKey: PublicKey
        get() = serviceSigningKeyPair.public

    /**
     * Issues a fresh server-generated single-use registration challenge bound to an expiry window.
     */
    fun issueRegistrationChallenge(
        now: Instant,
        ttlSeconds: Long = DEFAULT_CHALLENGE_TTL_SECONDS,
    ): RegistrationChallenge {
        require(ttlSeconds in 1L..MAX_CHALLENGE_TTL_SECONDS) {
            "Challenge TTL must be between 1 and $MAX_CHALLENGE_TTL_SECONDS seconds"
        }
        val challengeId = "reg-${UUID.randomUUID()}"
        val challengeBytes = ByteArray(32).also { secureRandom.nextBytes(it) }
        val challenge = RegistrationChallenge(
            challengeId = challengeId,
            challenge = challengeBytes,
            issuedAt = now,
            expiresAt = now.plusSeconds(ttlSeconds),
        )
        return lock.withLock {
            pruneExpiredChallengesLocked(registrationChallenges, now) { it.expiresAt }
            while (registrationChallenges.size >= maxOutstandingChallenges) {
                val oldestKey = registrationChallenges.keys.first()
                registrationChallenges.remove(oldestKey)
            }
            registrationChallenges[challengeId] = challenge
            RegistrationChallenge(challenge.challengeId, challenge.challenge, challenge.issuedAt, challenge.expiresAt)
        }
    }

    /**
     * Issues a fresh server-generated single-use key rotation challenge for an ACTIVE wallet unit.
     */
    fun issueKeyRotationChallenge(
        walletUnitId: String,
        now: Instant,
        ttlSeconds: Long = DEFAULT_CHALLENGE_TTL_SECONDS,
    ): KeyRotationChallenge {
        require(ttlSeconds in 1L..MAX_CHALLENGE_TTL_SECONDS) {
            "Challenge TTL must be between 1 and $MAX_CHALLENGE_TTL_SECONDS seconds"
        }
        return lock.withLock {
            val current = units[walletUnitId]
                ?: throw WalletUnitNotFoundException("Wallet unit '$walletUnitId' not found")
            if (current.state != WalletUnitState.ACTIVE) {
                throw InvalidStateTransitionException(
                    "Cannot issue rotation challenge for wallet unit '$walletUnitId' in state ${current.state}; must be ACTIVE",
                )
            }
            pruneExpiredChallengesLocked(rotationChallenges, now) { it.expiresAt }
            while (rotationChallenges.size >= maxOutstandingChallenges) {
                val oldestKey = rotationChallenges.keys.first()
                rotationChallenges.remove(oldestKey)
            }
            val challengeId = "rot-${UUID.randomUUID()}"
            val challengeBytes = ByteArray(32).also { secureRandom.nextBytes(it) }
            val challenge = KeyRotationChallenge(
                challengeId = challengeId,
                walletUnitId = walletUnitId,
                challenge = challengeBytes,
                issuedAt = now,
                expiresAt = now.plusSeconds(ttlSeconds),
            )
            rotationChallenges[challengeId] = challenge
            KeyRotationChallenge(
                challenge.challengeId,
                challenge.walletUnitId,
                challenge.challenge,
                challenge.issuedAt,
                challenge.expiresAt,
            )
        }
    }

    /**
     * Verifies a single-use registration challenge, platform hardware attestation certificate chain
     * and platform security extension (Android Key Attestation or Apple App Attest), exact key binding
     * between initialKeyPublicDer and attestation leaf public key, and holder PoP over the challenge.
     * Assigns a randomized status-list index and transitions the unit through REGISTERED -> ACTIVE.
     */
    fun registerWalletUnit(
        challengeId: String,
        deviceAttestationCertChain: List<X509Certificate>,
        platform: WalletPlatform,
        walletVersion: String,
        initialKeyPublicDer: ByteArray,
        proofOfPossession: ByteArray,
        now: Instant,
    ): WalletUnitRecord {
        require(walletVersion.isNotBlank()) { "walletVersion must not be blank" }
        require(challengeId.isNotBlank()) { "challengeId must not be blank" }

        val initialPublicKey = parseAndValidatePublicKey(initialKeyPublicDer)
        val canonicalKeyDer = initialPublicKey.encoded
        val keyFingerprint = sha256Hex(canonicalKeyDer)

        // Atomically consume the single-use registration challenge before verification so failed
        // attempts cannot replay a challenge.
        val challenge = lock.withLock {
            pruneExpiredChallengesLocked(registrationChallenges, now) { it.expiresAt }
            val stored = registrationChallenges.remove(challengeId)
                ?: throw InvalidChallengeException("Registration challenge '$challengeId' is unknown, expired, or already consumed")
            if (!now.isBefore(stored.expiresAt) || now.isBefore(stored.issuedAt)) {
                throw InvalidChallengeException("Registration challenge '$challengeId' is outside its validity window")
            }
            stored
        }

        val challengeBytes = challenge.challenge
        verifyAttestationChain(deviceAttestationCertChain, platform, challengeBytes, now)

        val leafCert = deviceAttestationCertChain.first()
        if (!canonicalKeyDer.contentEquals(leafCert.publicKey.encoded)) {
            throw UntrustedAttestationException(
                "Initial WUA public key does not match the attested leaf certificate public key",
            )
        }

        val popPayload = buildRegistrationPopPayload(
            challengeId = challenge.challengeId,
            challengeHex = challenge.challengeHex,
            platform = platform,
            walletVersion = walletVersion,
            initialKeyPublicDer = canonicalKeyDer,
        )
        if (!verifySignature(initialPublicKey, popPayload, proofOfPossession)) {
            throw InvalidProofOfPossessionException(
                "Registration proof-of-possession signature verification failed for challenge '$challengeId'",
            )
        }

        val leafCertFingerprint = sha256Hex(leafCert.encoded)

        return lock.withLock {
            if (allSeenAttestationLeafFingerprints.contains(leafCertFingerprint)) {
                throw UntrustedAttestationException(
                    "Attestation leaf certificate ($leafCertFingerprint) has already been used and cannot be replayed",
                )
            }
            if (allSeenKeyFingerprints.contains(keyFingerprint)) {
                throw KeyReuseException(
                    "Initial WUA public key ($keyFingerprint) is already registered or retired and cannot be reused",
                )
            }

            val statusListIndex = allocateRandomizedStatusIndexLocked()
            val walletUnitId = "wua-${UUID.randomUUID()}"
            val initialKeyRecord = WalletUnitKeyRecord(
                keyId = "key-1-${keyFingerprint.take(12)}",
                publicKeyDer = canonicalKeyDer.copyOf(),
                publicKeySha256Hex = keyFingerprint,
                registeredAt = now,
            )

            allSeenKeyFingerprints.add(keyFingerprint)
            allSeenAttestationLeafFingerprints.add(leafCertFingerprint)
            recordAuditLocked(
                walletUnitId = walletUnitId,
                fromState = null,
                toState = WalletUnitState.REGISTERED,
                action = "REGISTER_ATTESTED_UNIT",
                actorId = "wallet-unit-service",
                reason = "Hardware attestation verified for $platform ($walletVersion)",
                timestamp = now,
            )
            recordAuditLocked(
                walletUnitId = walletUnitId,
                fromState = WalletUnitState.REGISTERED,
                toState = WalletUnitState.ACTIVE,
                action = "ACTIVATE_INITIAL_WUA_KEY",
                actorId = "wallet-unit-service",
                reason = "Initial WUA key ${initialKeyRecord.keyId} bound at status index $statusListIndex",
                timestamp = now,
            )

            val record = WalletUnitRecord(
                walletUnitId = walletUnitId,
                platform = platform,
                walletVersion = walletVersion,
                state = WalletUnitState.ACTIVE,
                statusListIndex = statusListIndex,
                activeKey = initialKeyRecord,
                retiredKeys = emptyList(),
                attestationLeafSha256Hex = leafCertFingerprint,
                registeredAt = now,
                updatedAt = now,
            )
            units[walletUnitId] = record
            record.defensiveCopy()
        }
    }

    /**
     * Rotates the active WUA hardware key after verifying:
     * 1. A fresh single-use server-issued rotation challenge for this unit,
     * 2. Proof-of-possession signed by the currently active (old) key,
     * 3. Proof-of-possession signed by the replacement (new) key, and
     * 4. Fresh platform hardware attestation chain bound to newKeyPublicDer and the rotation challenge.
     * Retires the old key permanently so it can never be reused.
     */
    fun rotateUnitKey(
        walletUnitId: String,
        challengeId: String,
        newKeyPublicDer: ByteArray,
        newKeyAttestationCertChain: List<X509Certificate>,
        proofOfPossessionByOldKey: ByteArray,
        proofOfPossessionByNewKey: ByteArray,
        now: Instant,
    ): WalletUnitRecord {
        require(challengeId.isNotBlank()) { "challengeId must not be blank" }
        val newPublicKey = parseAndValidatePublicKey(newKeyPublicDer)
        val canonicalNewKeyDer = newPublicKey.encoded
        val newKeyFingerprint = sha256Hex(canonicalNewKeyDer)

        // Validate unit state and consume single-use rotation challenge atomically.
        val (platform, challenge, activeKeyRecord) = lock.withLock {
            val current = units[walletUnitId]
                ?: throw WalletUnitNotFoundException("Wallet unit '$walletUnitId' not found")
            if (current.state != WalletUnitState.ACTIVE) {
                throw InvalidStateTransitionException(
                    "Cannot rotate key for wallet unit '$walletUnitId' in state ${current.state}; must be ACTIVE",
                )
            }
            pruneExpiredChallengesLocked(rotationChallenges, now) { it.expiresAt }
            val stored = rotationChallenges[challengeId]
                ?: throw InvalidChallengeException("Key rotation challenge '$challengeId' is unknown, expired, or already consumed")
            if (stored.walletUnitId != walletUnitId) {
                throw InvalidChallengeException("Key rotation challenge '$challengeId' is not bound to wallet unit '$walletUnitId'")
            }
            rotationChallenges.remove(challengeId)
            if (!now.isBefore(stored.expiresAt) || now.isBefore(stored.issuedAt)) {
                throw InvalidChallengeException("Key rotation challenge '$challengeId' is outside its validity window")
            }
            Triple(current.platform, stored, current.activeKey.copy())
        }

        // Verify fresh platform hardware attestation chain for the replacement key bound to the challenge.
        verifyAttestationChain(newKeyAttestationCertChain, platform, challenge.challenge, now)
        val newLeafCert = newKeyAttestationCertChain.first()
        if (!canonicalNewKeyDer.contentEquals(newLeafCert.publicKey.encoded)) {
            throw UntrustedAttestationException(
                "Replacement WUA public key does not match the attested leaf certificate public key",
            )
        }
        val newLeafFingerprint = sha256Hex(newLeafCert.encoded)

        val popPayload = buildKeyRotationPopPayload(
            walletUnitId = walletUnitId,
            challengeId = challenge.challengeId,
            challengeHex = challenge.challengeHex,
            oldKeySha256Hex = activeKeyRecord.publicKeySha256Hex,
            newKeyPublicDer = canonicalNewKeyDer,
        )
        val activePublicKey = parseAndValidatePublicKey(activeKeyRecord.publicKeyDer)
        if (!verifySignature(activePublicKey, popPayload, proofOfPossessionByOldKey)) {
            throw InvalidProofOfPossessionException(
                "Key rotation proof-of-possession signature by old key failed for wallet unit '$walletUnitId'",
            )
        }
        if (!verifySignature(newPublicKey, popPayload, proofOfPossessionByNewKey)) {
            throw InvalidProofOfPossessionException(
                "Key rotation proof-of-possession signature by new key failed for wallet unit '$walletUnitId'",
            )
        }

        return lock.withLock {
            val current = units[walletUnitId]
                ?: throw WalletUnitNotFoundException("Wallet unit '$walletUnitId' not found")
            if (current.state != WalletUnitState.ACTIVE) {
                throw InvalidStateTransitionException(
                    "Cannot rotate key for wallet unit '$walletUnitId' in state ${current.state}; must be ACTIVE",
                )
            }
            if (current.activeKey.publicKeySha256Hex != activeKeyRecord.publicKeySha256Hex) {
                throw InvalidStateTransitionException(
                    "Active key for wallet unit '$walletUnitId' changed concurrently during rotation",
                )
            }
            if (allSeenAttestationLeafFingerprints.contains(newLeafFingerprint)) {
                throw UntrustedAttestationException(
                    "Replacement attestation leaf certificate ($newLeafFingerprint) has already been used and cannot be replayed",
                )
            }
            if (allSeenKeyFingerprints.contains(newKeyFingerprint)) {
                throw KeyReuseException(
                    "Replacement key ($newKeyFingerprint) was previously used or retired and cannot be reused",
                )
            }

            val retiredKey = current.activeKey.copy(retiredAt = now)
            val keyGeneration = current.retiredKeys.size + 2
            val promotedKey = WalletUnitKeyRecord(
                keyId = "key-$keyGeneration-${newKeyFingerprint.take(12)}",
                publicKeyDer = canonicalNewKeyDer.copyOf(),
                publicKeySha256Hex = newKeyFingerprint,
                registeredAt = now,
            )
            allSeenKeyFingerprints.add(newKeyFingerprint)
            allSeenAttestationLeafFingerprints.add(newLeafFingerprint)

            val updated = current.copy(
                activeKey = promotedKey,
                retiredKeys = current.retiredKeys + retiredKey,
                attestationLeafSha256Hex = newLeafFingerprint,
                updatedAt = now,
            )
            units[walletUnitId] = updated
            recordAuditLocked(
                walletUnitId = walletUnitId,
                fromState = WalletUnitState.ACTIVE,
                toState = WalletUnitState.ACTIVE,
                action = "ROTATE_WUA_KEY",
                actorId = walletUnitId,
                reason = "Retired ${retiredKey.keyId}, promoted ${promotedKey.keyId}",
                timestamp = now,
            )
            updated.defensiveCopy()
        }
    }

    /**
     * Temporarily suspends an ACTIVE wallet unit after authenticating the operator credential
     * and emits a StatusListRevocationInstruction transitioning the status entry to SUSPENDED.
     */
    fun suspendWalletUnit(
        walletUnitId: String,
        reason: String,
        authorization: ActorAuthorization,
        now: Instant,
    ): LifecycleStatusTransitionResult {
        require(reason.isNotBlank()) { "Suspension reason must not be blank" }

        return lock.withLock {
            verifyActorAuthorizationLocked(
                action = "SUSPEND_WALLET_UNIT",
                walletUnitId = walletUnitId,
                reason = reason,
                authorization = authorization,
                allowedRoles = setOf(LifecycleOperatorRole.OPERATOR, LifecycleOperatorRole.INCIDENT_RESPONDER),
                now = now,
            )
            val current = units[walletUnitId]
                ?: throw WalletUnitNotFoundException("Wallet unit '$walletUnitId' not found")
            if (current.state != WalletUnitState.ACTIVE) {
                throw InvalidStateTransitionException(
                    "Cannot suspend wallet unit '$walletUnitId' from state ${current.state}; must be ACTIVE",
                )
            }
            val updated = current.copy(
                state = WalletUnitState.SUSPENDED,
                suspensionReason = reason,
                updatedAt = now,
            )
            val statusInstruction = StatusListRevocationInstruction(
                walletUnitId = walletUnitId,
                statusListIndex = current.statusListIndex,
                revoked = true,
                reason = reason,
                issuedAt = now,
                targetState = StatusListEntryState.SUSPENDED,
            )
            units[walletUnitId] = updated
            recordAuditLocked(
                walletUnitId = walletUnitId,
                fromState = WalletUnitState.ACTIVE,
                toState = WalletUnitState.SUSPENDED,
                action = "SUSPEND_WALLET_UNIT",
                actorId = authorization.actorId,
                reason = reason,
                timestamp = now,
            )
            LifecycleStatusTransitionResult(
                record = updated.defensiveCopy(),
                statusListInstruction = statusInstruction,
            )
        }
    }

    /**
     * Reinstates a SUSPENDED wallet unit back to ACTIVE after authenticating the operator credential
     * and emits a StatusListRevocationInstruction restoring the status entry to VALID.
     * Strictly refuses reinstatement of REVOKED or WIPED units.
     */
    fun reinstateWalletUnit(
        walletUnitId: String,
        authorization: ActorAuthorization,
        now: Instant,
    ): LifecycleStatusTransitionResult {
        return lock.withLock {
            verifyActorAuthorizationLocked(
                action = "REINSTATE_WALLET_UNIT",
                walletUnitId = walletUnitId,
                reason = "Reinstated from suspension",
                authorization = authorization,
                allowedRoles = setOf(LifecycleOperatorRole.OPERATOR),
                now = now,
            )
            val current = units[walletUnitId]
                ?: throw WalletUnitNotFoundException("Wallet unit '$walletUnitId' not found")
            if (current.state != WalletUnitState.SUSPENDED) {
                throw InvalidStateTransitionException(
                    "Cannot reinstate wallet unit '$walletUnitId' from state ${current.state}; only SUSPENDED units may be reinstated",
                )
            }
            val updated = current.copy(
                state = WalletUnitState.ACTIVE,
                suspensionReason = null,
                updatedAt = now,
            )
            val statusInstruction = StatusListRevocationInstruction(
                walletUnitId = walletUnitId,
                statusListIndex = current.statusListIndex,
                revoked = false,
                reason = "Reinstated from suspension",
                issuedAt = now,
                targetState = StatusListEntryState.VALID,
            )
            units[walletUnitId] = updated
            recordAuditLocked(
                walletUnitId = walletUnitId,
                fromState = WalletUnitState.SUSPENDED,
                toState = WalletUnitState.ACTIVE,
                action = "REINSTATE_WALLET_UNIT",
                actorId = authorization.actorId,
                reason = "Reinstated from suspension",
                timestamp = now,
            )
            LifecycleStatusTransitionResult(
                record = updated.defensiveCopy(),
                statusListInstruction = statusInstruction,
            )
        }
    }

    /**
     * Permanently revokes a wallet unit after authenticating an authorized operator/incident responder,
     * emits a status-list revocation instruction (REVOKED), and issues a service-signed remote-wipe
     * directive for device-loss or compromise mitigation.
     */
    fun revokeAndRequestRemoteWipe(
        walletUnitId: String,
        reason: String,
        authorization: ActorAuthorization,
        now: Instant,
    ): RevocationAndWipeResult {
        require(reason.isNotBlank()) { "Revocation reason must not be blank" }

        return lock.withLock {
            verifyActorAuthorizationLocked(
                action = "REVOKE_AND_REQUEST_REMOTE_WIPE",
                walletUnitId = walletUnitId,
                reason = reason,
                authorization = authorization,
                allowedRoles = setOf(LifecycleOperatorRole.OPERATOR, LifecycleOperatorRole.INCIDENT_RESPONDER),
                now = now,
            )
            val current = units[walletUnitId]
                ?: throw WalletUnitNotFoundException("Wallet unit '$walletUnitId' not found")
            if (current.state == WalletUnitState.REVOKED || current.state == WalletUnitState.WIPED) {
                throw InvalidStateTransitionException(
                    "Wallet unit '$walletUnitId' is already in terminal/revoked state ${current.state}",
                )
            }

            val directiveId = "wipe-${UUID.randomUUID()}"
            val nonceBytes = ByteArray(32).also { secureRandom.nextBytes(it) }
            val nonceHex = bytesToHex(nonceBytes)
            val canonicalPayload = buildRemoteWipeDirectivePayload(
                directiveId = directiveId,
                walletUnitId = walletUnitId,
                nonceHex = nonceHex,
                issuedAt = now,
                reason = reason,
            )
            val directiveSignature = signData(serviceSigningKeyPair.private, serviceSigningKeyPair.public, canonicalPayload)

            val wipeDirective = RemoteWipeDirective(
                directiveId = directiveId,
                walletUnitId = walletUnitId,
                nonceHex = nonceHex,
                reason = reason,
                issuedAt = now,
                canonicalPayload = canonicalPayload,
                serviceSignature = directiveSignature,
            )
            val statusListInstruction = StatusListRevocationInstruction(
                walletUnitId = walletUnitId,
                statusListIndex = current.statusListIndex,
                revoked = true,
                reason = reason,
                issuedAt = now,
                targetState = StatusListEntryState.REVOKED,
            )
            val updated = current.copy(
                state = WalletUnitState.REVOKED,
                revocationReason = reason,
                pendingWipeDirective = wipeDirective,
                updatedAt = now,
            )
            units[walletUnitId] = updated
            recordAuditLocked(
                walletUnitId = walletUnitId,
                fromState = current.state,
                toState = WalletUnitState.REVOKED,
                action = "REVOKE_AND_REQUEST_REMOTE_WIPE",
                actorId = authorization.actorId,
                reason = "$reason (directive=$directiveId, statusIndex=${current.statusListIndex})",
                timestamp = now,
            )
            RevocationAndWipeResult(
                record = updated.defensiveCopy(),
                statusListInstruction = statusListInstruction,
                wipeDirective = wipeDirective.copy(),
            )
        }
    }

    /**
     * Verifies the signed remote-wipe acknowledgement from the wallet unit's last active hardware key
     * and transitions the unit terminally to WIPED.
     */
    fun confirmRemoteWipe(
        walletUnitId: String,
        wipeReceiptSignature: ByteArray,
        now: Instant,
    ): WalletUnitRecord {
        return lock.withLock {
            val current = units[walletUnitId]
                ?: throw WalletUnitNotFoundException("Wallet unit '$walletUnitId' not found")
            if (current.state != WalletUnitState.REVOKED || current.pendingWipeDirective == null) {
                throw InvalidStateTransitionException(
                    "Cannot confirm remote wipe for wallet unit '$walletUnitId' in state ${current.state}; must be REVOKED with pending wipe directive",
                )
            }
            val directive = current.pendingWipeDirective
            val activePublicKey = parseAndValidatePublicKey(current.activeKey.publicKeyDer)
            val receiptPayload = buildWipeReceiptPayload(
                walletUnitId = walletUnitId,
                directiveId = directive.directiveId,
                nonceHex = directive.nonceHex,
            )
            if (!verifySignature(activePublicKey, receiptPayload, wipeReceiptSignature)) {
                throw InvalidProofOfPossessionException(
                    "Remote wipe acknowledgement signature verification failed for wallet unit '$walletUnitId'",
                )
            }

            val retiredFinalKey = current.activeKey.copy(retiredAt = now)
            val updated = current.copy(
                state = WalletUnitState.WIPED,
                activeKey = retiredFinalKey,
                retiredKeys = current.retiredKeys + retiredFinalKey,
                pendingWipeDirective = null,
                wipedAt = now,
                updatedAt = now,
            )
            units[walletUnitId] = updated
            recordAuditLocked(
                walletUnitId = walletUnitId,
                fromState = WalletUnitState.REVOKED,
                toState = WalletUnitState.WIPED,
                action = "CONFIRM_REMOTE_WIPE",
                actorId = walletUnitId,
                reason = "Verified signed wipe receipt for directive ${directive.directiveId}",
                timestamp = now,
            )
            updated.defensiveCopy()
        }
    }

    fun getWalletUnit(walletUnitId: String): WalletUnitRecord =
        lock.withLock {
            (units[walletUnitId] ?: throw WalletUnitNotFoundException("Wallet unit '$walletUnitId' not found")).defensiveCopy()
        }

    fun getAuditLog(walletUnitId: String): List<LifecycleAuditEntry> =
        lock.withLock {
            auditEntries.filter { it.walletUnitId == walletUnitId }
        }

    fun verifyWipeDirectiveSignature(directive: RemoteWipeDirective): Boolean {
        if (directive.directiveId.isBlank() ||
            !directive.directiveId.startsWith("wipe-") ||
            directive.walletUnitId.isBlank() ||
            !directive.walletUnitId.startsWith("wua-") ||
            !HEX_64_PATTERN.matches(directive.nonceHex) ||
            directive.reason.isBlank() ||
            directive.issuedAt.epochSecond <= 0L
        ) {
            return false
        }
        val expectedPayload = buildRemoteWipeDirectivePayload(
            directiveId = directive.directiveId,
            walletUnitId = directive.walletUnitId,
            nonceHex = directive.nonceHex,
            issuedAt = directive.issuedAt,
            reason = directive.reason,
        )
        if (!expectedPayload.contentEquals(directive.canonicalPayload)) {
            return false
        }
        return verifySignature(serviceSigningKeyPair.public, directive.canonicalPayload, directive.serviceSignature)
    }

    private fun allocateRandomizedStatusIndexLocked(): Int {
        if (allocatedStatusIndices.size >= statusListCapacity) {
            throw InvalidStateTransitionException("Status list capacity ($statusListCapacity) exhausted")
        }
        repeat(MAX_STATUS_ALLOCATION_ATTEMPTS) {
            val candidate = secureRandom.nextInt(statusListCapacity)
            if (allocatedStatusIndices.add(candidate)) {
                return candidate
            }
        }
        // Fallback linear scan from a random offset when heavily loaded.
        val start = secureRandom.nextInt(statusListCapacity)
        for (offset in 0 until statusListCapacity) {
            val candidate = (start + offset) % statusListCapacity
            if (allocatedStatusIndices.add(candidate)) {
                return candidate
            }
        }
        throw InvalidStateTransitionException("Status list capacity ($statusListCapacity) exhausted")
    }

    private fun verifyActorAuthorizationLocked(
        action: String,
        walletUnitId: String,
        reason: String,
        authorization: ActorAuthorization,
        allowedRoles: Set<LifecycleOperatorRole>,
        now: Instant,
    ) {
        val registered = actorsById[authorization.actorId]
            ?: throw UnauthorizedActorException("Actor '${authorization.actorId}' is not authorized")
        if (authorization.role !in allowedRoles || authorization.role !in registered.roles) {
            throw UnauthorizedActorException(
                "Actor '${authorization.actorId}' lacks required role for action $action",
            )
        }
        if (authorization.issuedAt.isBefore(now.minusSeconds(ACTOR_AUTH_WINDOW_SECONDS)) ||
            authorization.issuedAt.isAfter(now.plusSeconds(ACTOR_AUTH_CLOCK_SKEW_SECONDS))
        ) {
            throw UnauthorizedActorException("Actor authorization for '${authorization.actorId}' is outside freshness window")
        }
        val payload = buildActorAuthorizationPayload(
            action = action,
            walletUnitId = walletUnitId,
            actorId = authorization.actorId,
            role = authorization.role,
            reason = reason,
            nonceHex = authorization.nonceHex,
            issuedAt = authorization.issuedAt,
        )
        if (!verifySignature(registered.publicKey, payload, authorization.signature)) {
            throw UnauthorizedActorException("Actor authorization signature failed for '${authorization.actorId}'")
        }
        val replayKey = "${authorization.actorId}:${authorization.nonceHex}"
        val cutoff = now.minusSeconds(ACTOR_AUTH_WINDOW_SECONDS + ACTOR_AUTH_CLOCK_SKEW_SECONDS)
        val iter = seenActorNonces.entries.iterator()
        while (iter.hasNext()) {
            if (iter.next().value.isBefore(cutoff)) iter.remove()
        }
        if (replayKey in seenActorNonces) {
            throw UnauthorizedActorException("Replayed actor authorization nonce for '${authorization.actorId}'")
        }
        if (seenActorNonces.size >= maxSeenActorNonces) {
            throw UnauthorizedActorException(
                "Actor authorization nonce replay cache capacity ($maxSeenActorNonces) exhausted; refusing to evict live nonces",
            )
        }
        seenActorNonces[replayKey] = authorization.issuedAt
    }

    private fun verifyAttestationChain(
        chain: List<X509Certificate>,
        platform: WalletPlatform,
        expectedChallenge: ByteArray,
        now: Instant,
    ) {
        if (chain.isEmpty()) {
            throw UntrustedAttestationException("Device attestation certificate chain must not be empty")
        }
        val pinnedRoots = trustAnchorsByPlatform[platform]
        if (pinnedRoots.isNullOrEmpty()) {
            throw UntrustedAttestationException("No pinned attestation root certificates configured for platform $platform")
        }

        val checkDate = Date.from(now)
        val validPinnedRoots = pinnedRoots.filter { root ->
            try {
                root.checkValidity(checkDate)
                root.basicConstraints >= 0 && root.serialNumber !in revokedSerials
            } catch (_: Exception) {
                false
            }
        }
        if (validPinnedRoots.isEmpty()) {
            throw UntrustedAttestationException("No valid pinned attestation root certificates at $now for platform $platform")
        }

        val leaf = chain.first()
        if (leaf.basicConstraints >= 0) {
            throw UntrustedAttestationException("Attestation leaf certificate must be an end-entity certificate (basicConstraints < 0)")
        }
        if (leaf.keyUsage?.getOrNull(0) != true) {
            throw UntrustedAttestationException("Attestation leaf certificate must permit digitalSignature key usage")
        }

        val pinnedRootEncodings = validPinnedRoots.map { sha256Hex(it.encoded) }.toSet()

        // Strip trailing root only if it matches an explicitly pinned valid platform root.
        val pathCertificates = if (chain.size > 1 && pinnedRootEncodings.contains(sha256Hex(chain.last().encoded))) {
            chain.dropLast(1)
        } else {
            chain
        }

        try {
            for (cert in chain) {
                cert.checkValidity(checkDate)
                if (cert.serialNumber in revokedSerials) {
                    throw UntrustedAttestationException(
                        "Attestation certificate serial ${cert.serialNumber.toString(16)} is revoked",
                    )
                }
            }
            val certFactory = CertificateFactory.getInstance("X.509")
            val certPath = certFactory.generateCertPath(pathCertificates)
            val trustAnchors = validPinnedRoots.map { TrustAnchor(it, null) }.toSet()
            val pkixParams = PKIXParameters(trustAnchors).apply {
                isRevocationEnabled = false
                date = checkDate
            }
            val validator = CertPathValidator.getInstance("PKIX")
            validator.validate(certPath, pkixParams)
        } catch (ex: UntrustedAttestationException) {
            throw ex
        } catch (ex: Exception) {
            throw UntrustedAttestationException(
                "Hardware attestation chain failed PKIX verification against pinned $platform roots: ${ex.message}",
                cause = ex,
            )
        }

        verifyPlatformHardwareExtension(leaf, platform, expectedChallenge)
    }

    private fun verifyPlatformHardwareExtension(
        leaf: X509Certificate,
        platform: WalletPlatform,
        expectedChallenge: ByteArray,
    ) {
        when (platform) {
            WalletPlatform.ANDROID_STRONGBOX -> verifyAndroidKeyAttestationExtension(
                leaf = leaf,
                expectedChallenge = expectedChallenge,
                requiredSecurityLevel = ANDROID_SECURITY_LEVEL_STRONGBOX,
            )
            WalletPlatform.ANDROID_TEE -> verifyAndroidKeyAttestationExtension(
                leaf = leaf,
                expectedChallenge = expectedChallenge,
                requiredSecurityLevel = ANDROID_SECURITY_LEVEL_TEE,
            )
            WalletPlatform.IOS_SECURE_ENCLAVE -> verifyAppleAppAttestExtension(
                leaf = leaf,
                expectedChallenge = expectedChallenge,
            )
        }
    }

    private fun parseSingleAsn1Object(der: ByteArray, context: String): ASN1Primitive {
        ASN1InputStream(der).use { stream ->
            val obj = stream.readObject()
                ?: throw UntrustedAttestationException("Empty DER content in $context")
            if (stream.readObject() != null) {
                throw UntrustedAttestationException("Trailing bytes rejected in $context")
            }
            return obj
        }
    }

    private fun parseAuthorizationList(seq: ASN1Sequence, listName: String): Map<Int, ASN1TaggedObject> {
        val result = LinkedHashMap<Int, ASN1TaggedObject>()
        for (i in 0 until seq.size()) {
            val tagged = seq.getObjectAt(i) as? ASN1TaggedObject
                ?: throw UntrustedAttestationException("Non-tagged element in Android $listName authorization list")
            if (tagged.tagNo in result) {
                throw UntrustedAttestationException("Duplicate tag [${tagged.tagNo}] in Android $listName authorization list")
            }
            result[tagged.tagNo] = tagged
        }
        return result
    }

    private fun verifyAndroidApplicationId(tagged: ASN1TaggedObject) {
        val appIdOctet = ASN1OctetString.getInstance(tagged, true)
        val appIdSeq = parseSingleAsn1Object(appIdOctet.octets, "Android AttestationApplicationId") as? ASN1Sequence
            ?: throw UntrustedAttestationException("Malformed Android AttestationApplicationId SEQUENCE")
        if (appIdSeq.size() != 2) {
            throw UntrustedAttestationException("Android AttestationApplicationId must contain exactly 2 elements")
        }
        val packageInfos = appIdSeq.getObjectAt(0) as? ASN1Set
            ?: throw UntrustedAttestationException("Malformed Android AttestationApplicationId package_infos SET")
        if (packageInfos.size() == 0) {
            throw UntrustedAttestationException("Android AttestationApplicationId package_infos must not be empty")
        }
        val packageNames = mutableListOf<String>()
        for (i in 0 until packageInfos.size()) {
            val infoSeq = packageInfos.getObjectAt(i) as? ASN1Sequence
                ?: throw UntrustedAttestationException("Malformed Android AttestationPackageInfo SEQUENCE")
            if (infoSeq.size() != 2) {
                throw UntrustedAttestationException("Android AttestationPackageInfo must contain exactly 2 elements")
            }
            val nameOctets = infoSeq.getObjectAt(0) as? ASN1OctetString
                ?: throw UntrustedAttestationException("Malformed Android package name OCTET STRING")
            if (infoSeq.getObjectAt(1) !is ASN1Integer) {
                throw UntrustedAttestationException("Malformed Android package version INTEGER")
            }
            val packageName = String(nameOctets.octets, StandardCharsets.UTF_8)
            if (packageName.isBlank()) {
                throw UntrustedAttestationException("Android AttestationApplicationId package name must not be blank")
            }
            packageNames.add(packageName)
        }
        val sigDigestsSet = appIdSeq.getObjectAt(1) as? ASN1Set
            ?: throw UntrustedAttestationException("Malformed Android AttestationApplicationId signature_digests SET")
        if (sigDigestsSet.size() == 0) {
            throw UntrustedAttestationException("Android AttestationApplicationId signature_digests must not be empty")
        }
        val sigDigests = mutableListOf<ByteArray>()
        for (i in 0 until sigDigestsSet.size()) {
            val digestOctets = sigDigestsSet.getObjectAt(i) as? ASN1OctetString
                ?: throw UntrustedAttestationException("Malformed Android signing certificate digest OCTET STRING")
            if (digestOctets.octets.size != 32) {
                throw UntrustedAttestationException("Android signing certificate digest must be 32 bytes (SHA-256)")
            }
            sigDigests.add(digestOctets.octets)
        }
        if (allowedAndroidPackages.isEmpty()) {
            throw UntrustedAttestationException("Android attestation package allowlist must not be empty")
        }
        if (allowedAndroidSigningDigests.isEmpty()) {
            throw UntrustedAttestationException("Android attestation APK signing certificate digest allowlist must not be empty")
        }
        if (packageNames.none { it in allowedAndroidPackages }) {
            throw UntrustedAttestationException("Android attestation package name is not allowlisted: $packageNames")
        }
        if (sigDigests.none { digest -> allowedAndroidSigningDigests.any { allowed -> MessageDigest.isEqual(allowed, digest) } }) {
            throw UntrustedAttestationException("Android attestation APK signing certificate digest is not allowlisted")
        }
    }

    private fun verifyAndroidKeyAttestationExtension(
        leaf: X509Certificate,
        expectedChallenge: ByteArray,
        requiredSecurityLevel: Int,
    ) {
        val extDer = leaf.getExtensionValue(ANDROID_KEY_ATTESTATION_OID)
            ?: throw UntrustedAttestationException("Missing Android Key Attestation extension ($ANDROID_KEY_ATTESTATION_OID)")
        try {
            val outerOctet = parseSingleAsn1Object(extDer, "Android Key Attestation extension wrapper") as? ASN1OctetString
                ?: throw UntrustedAttestationException("Malformed Android Key Attestation extension wrapper")
            val seq = parseSingleAsn1Object(outerOctet.octets, "Android KeyDescription") as? ASN1Sequence
                ?: throw UntrustedAttestationException("Malformed Android KeyDescription ASN.1 SEQUENCE")
            if (seq.size() != 8) {
                throw UntrustedAttestationException("Android KeyDescription must contain exactly 8 elements, got ${seq.size()}")
            }
            if (seq.getObjectAt(0) !is ASN1Integer) {
                throw UntrustedAttestationException("Missing attestationVersion in Android KeyDescription")
            }
            val attestationSecurityLevel = (seq.getObjectAt(1) as? ASN1Enumerated)?.intValueExact()
                ?: throw UntrustedAttestationException("Missing attestationSecurityLevel in Android KeyDescription")
            if (seq.getObjectAt(2) !is ASN1Integer) {
                throw UntrustedAttestationException("Missing keymasterVersion in Android KeyDescription")
            }
            val keymasterSecurityLevel = (seq.getObjectAt(3) as? ASN1Enumerated)?.intValueExact()
                ?: throw UntrustedAttestationException("Missing keymasterSecurityLevel in Android KeyDescription")
            val challengeOctet = seq.getObjectAt(4) as? ASN1OctetString
                ?: throw UntrustedAttestationException("Missing attestationChallenge in Android KeyDescription")
            if (seq.getObjectAt(5) !is ASN1OctetString) {
                throw UntrustedAttestationException("Missing uniqueId in Android KeyDescription")
            }
            val softwareSeq = seq.getObjectAt(6) as? ASN1Sequence
                ?: throw UntrustedAttestationException("Missing softwareEnforced in Android KeyDescription")
            val teeSeq = seq.getObjectAt(7) as? ASN1Sequence
                ?: throw UntrustedAttestationException("Missing teeEnforced in Android KeyDescription")

            val validHardwareLevels = setOf(ANDROID_SECURITY_LEVEL_TEE, ANDROID_SECURITY_LEVEL_STRONGBOX)
            if (attestationSecurityLevel !in validHardwareLevels || keymasterSecurityLevel !in validHardwareLevels) {
                throw UntrustedAttestationException(
                    "Android security level invalid: attestation=$attestationSecurityLevel, keymaster=$keymasterSecurityLevel",
                )
            }
            if (attestationSecurityLevel < requiredSecurityLevel || keymasterSecurityLevel < requiredSecurityLevel) {
                throw UntrustedAttestationException(
                    "Android security level insufficient: attestation=$attestationSecurityLevel, " +
                        "keymaster=$keymasterSecurityLevel, required>=$requiredSecurityLevel",
                )
            }
            if (!MessageDigest.isEqual(challengeOctet.octets, expectedChallenge)) {
                throw UntrustedAttestationException("Android Key Attestation challenge mismatch")
            }

            val softwareEnforced = parseAuthorizationList(softwareSeq, "softwareEnforced")
            val teeEnforced = parseAuthorizationList(teeSeq, "teeEnforced")

            // Enforce teeEnforced[702] (origin) == 0 (KM_ORIGIN_GENERATED) to block imported software keys.
            val originTag = teeEnforced[ANDROID_TAG_ORIGIN]
                ?: throw UntrustedAttestationException("Missing hardware-enforced origin tag [702] in Android KeyDescription")
            val origin = ASN1Integer.getInstance(originTag, true).intValueExact()
            if (origin != ANDROID_KM_ORIGIN_GENERATED) {
                throw UntrustedAttestationException("Android key origin must be KM_ORIGIN_GENERATED (0), got $origin")
            }

            // Enforce teeEnforced[1] (purpose) contains 2 (KM_PURPOSE_SIGN).
            val purposeTag = teeEnforced[ANDROID_TAG_PURPOSE]
                ?: throw UntrustedAttestationException("Missing hardware-enforced purpose tag [1] in Android KeyDescription")
            val purposeSet = ASN1Set.getInstance(purposeTag, true)
            val purposes = (0 until purposeSet.size()).map { idx ->
                (purposeSet.getObjectAt(idx) as? ASN1Integer)?.intValueExact()
                    ?: throw UntrustedAttestationException("Malformed purpose integer in Android teeEnforced[1]")
            }
            if (ANDROID_KM_PURPOSE_SIGN !in purposes) {
                throw UntrustedAttestationException("Android hardware-enforced purpose [1] must contain KM_PURPOSE_SIGN (2)")
            }

            // Enforce teeEnforced[704] (RootOfTrust): deviceLocked == true && verifiedBootState == 0 (VERIFIED).
            val rootOfTrustTag = teeEnforced[ANDROID_TAG_ROOT_OF_TRUST]
                ?: throw UntrustedAttestationException("Missing hardware-enforced RootOfTrust tag [704] in Android KeyDescription")
            val rootOfTrust = ASN1Sequence.getInstance(rootOfTrustTag, true)
            if (rootOfTrust.size() !in 3..4) {
                throw UntrustedAttestationException("Malformed Android RootOfTrust SEQUENCE size ${rootOfTrust.size()}")
            }
            if (rootOfTrust.getObjectAt(0) !is ASN1OctetString) {
                throw UntrustedAttestationException("Missing verifiedBootKey in Android RootOfTrust")
            }
            val deviceLocked = (rootOfTrust.getObjectAt(1) as? ASN1Boolean)?.isTrue
                ?: throw UntrustedAttestationException("Missing deviceLocked BOOLEAN in Android RootOfTrust")
            val verifiedBootState = (rootOfTrust.getObjectAt(2) as? ASN1Enumerated)?.intValueExact()
                ?: throw UntrustedAttestationException("Missing verifiedBootState ENUMERATED in Android RootOfTrust")
            if (rootOfTrust.size() == 4 && rootOfTrust.getObjectAt(3) !is ASN1OctetString) {
                throw UntrustedAttestationException("Malformed verifiedBootHash in Android RootOfTrust")
            }
            if (!deviceLocked || verifiedBootState != ANDROID_VERIFIED_BOOT_VERIFIED) {
                throw UntrustedAttestationException(
                    "Android RootOfTrust requires locked verified boot (deviceLocked=$deviceLocked, verifiedBootState=$verifiedBootState)",
                )
            }

            // Enforce tag [709] (attestationApplicationId) in softwareEnforced or teeEnforced.
            val appIdTags = listOfNotNull(softwareEnforced[ANDROID_TAG_ATTESTATION_APPLICATION_ID], teeEnforced[ANDROID_TAG_ATTESTATION_APPLICATION_ID])
            if (appIdTags.isEmpty()) {
                throw UntrustedAttestationException("Missing Android attestationApplicationId tag [709]")
            }
            appIdTags.forEach(::verifyAndroidApplicationId)
        } catch (ex: UntrustedAttestationException) {
            throw ex
        } catch (ex: Exception) {
            throw UntrustedAttestationException("Failed to parse Android Key Attestation extension: ${ex.message}", ex)
        }
    }

    private fun verifyAppleAppAttestExtension(
        leaf: X509Certificate,
        expectedChallenge: ByteArray,
    ) {
        val extDer = leaf.getExtensionValue(APPLE_APP_ATTEST_OID)
            ?: throw UntrustedAttestationException("Missing Apple App Attest extension ($APPLE_APP_ATTEST_OID)")
        try {
            val outerOctet = parseSingleAsn1Object(extDer, "Apple App Attest extension wrapper") as? ASN1OctetString
                ?: throw UntrustedAttestationException("Malformed Apple App Attest extension wrapper")
            val seq = parseSingleAsn1Object(outerOctet.octets, "Apple App Attest extension") as? ASN1Sequence
                ?: throw UntrustedAttestationException("Malformed Apple App Attest ASN.1 SEQUENCE")
            if (seq.size() < 1) {
                throw UntrustedAttestationException("Apple App Attest extension SEQUENCE is empty")
            }
            val tagged = seq.getObjectAt(0) as? ASN1TaggedObject
                ?: throw UntrustedAttestationException("Apple App Attest extension missing tagged nonce")
            if (tagged.tagNo != 1) {
                throw UntrustedAttestationException("Apple App Attest extension expected tag [1], got [${tagged.tagNo}]")
            }
            val nonceOctet = ASN1OctetString.getInstance(tagged, true)
            val expectedNonce = expectedAppleAttestNonce(expectedChallenge)
            if (!MessageDigest.isEqual(nonceOctet.octets, expectedNonce)) {
                throw UntrustedAttestationException("Apple App Attest extension nonce mismatch")
            }
        } catch (ex: UntrustedAttestationException) {
            throw ex
        } catch (ex: Exception) {
            throw UntrustedAttestationException("Failed to parse Apple App Attest extension: ${ex.message}", ex)
        }
    }

    private fun <T> pruneExpiredChallengesLocked(
        map: LinkedHashMap<String, T>,
        now: Instant,
        expiresAt: (T) -> Instant,
    ) {
        val iter = map.entries.iterator()
        while (iter.hasNext()) {
            if (!now.isBefore(expiresAt(iter.next().value))) {
                iter.remove()
            }
        }
    }

    private fun recordAuditLocked(
        walletUnitId: String,
        fromState: WalletUnitState?,
        toState: WalletUnitState,
        action: String,
        actorId: String,
        reason: String?,
        timestamp: Instant,
    ) {
        while (auditEntries.size >= maxAuditEntries) {
            auditEntries.removeFirst()
        }
        auditEntries.addLast(
            LifecycleAuditEntry(
                sequence = nextAuditSequence++,
                walletUnitId = walletUnitId,
                fromState = fromState,
                toState = toState,
                action = action,
                actorId = actorId,
                reason = reason,
                timestamp = timestamp,
            ),
        )
    }

    companion object {
        const val ANDROID_KEY_ATTESTATION_OID = "1.3.6.1.4.1.11129.2.1.17"
        const val APPLE_APP_ATTEST_OID = "1.2.840.113635.100.8.2"
        const val ANDROID_SECURITY_LEVEL_SOFTWARE = 0
        const val ANDROID_SECURITY_LEVEL_TEE = 1
        const val ANDROID_SECURITY_LEVEL_STRONGBOX = 2
        const val ANDROID_TAG_PURPOSE = 1
        const val ANDROID_TAG_ORIGIN = 702
        const val ANDROID_TAG_ROOT_OF_TRUST = 704
        const val ANDROID_TAG_ATTESTATION_APPLICATION_ID = 709
        const val ANDROID_KM_PURPOSE_SIGN = 2
        const val ANDROID_KM_ORIGIN_GENERATED = 0
        const val ANDROID_VERIFIED_BOOT_VERIFIED = 0

        const val DEFAULT_STATUS_LIST_CAPACITY = 16_384
        const val DEFAULT_CHALLENGE_TTL_SECONDS = 300L
        const val MAX_CHALLENGE_TTL_SECONDS = 900L
        private const val DEFAULT_MAX_AUDIT_ENTRIES = 10_000
        private const val DEFAULT_MAX_OUTSTANDING_CHALLENGES = 4_096
        private const val DEFAULT_MAX_SEEN_ACTOR_NONCES = 16_384
        private const val MAX_STATUS_ALLOCATION_ATTEMPTS = 256
        private const val ACTOR_AUTH_WINDOW_SECONDS = 60L
        private const val ACTOR_AUTH_CLOCK_SKEW_SECONDS = 5L

        // NIST P-256, P-384, P-521 curve parameters for strict on-curve validation and low-S enforcement.
        private val P256_P = BigInteger("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", 16)
        private val P256_A = BigInteger("ffffffff00000001000000000000000000000000fffffffffffffffffffffffc", 16)
        private val P256_B = BigInteger("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b", 16)
        private val P256_N = BigInteger("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)

        private val P384_P = BigInteger(
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
            16,
        )
        private val P384_A = BigInteger(
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffc",
            16,
        )
        private val P384_B = BigInteger(
            "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef",
            16,
        )
        private val P384_N = BigInteger(
            "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
            16,
        )

        private val P521_P = BigInteger(
            "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            16,
        )
        private val P521_A = BigInteger(
            "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffc",
            16,
        )
        private val P521_B = BigInteger(
            "0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00",
            16,
        )
        private val P521_N = BigInteger(
            "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409",
            16,
        )

        fun expectedAppleAttestNonce(challenge: ByteArray): ByteArray =
            MessageDigest.getInstance("SHA-256").digest(challenge)

        fun buildRegistrationPopPayload(
            challengeId: String,
            challengeHex: String,
            platform: WalletPlatform,
            walletVersion: String,
            initialKeyPublicDer: ByteArray,
        ): ByteArray = canonicalJsonObject(
            "challenge_hex" to challengeHex,
            "challenge_id" to challengeId,
            "domain" to "BGOW-WUA-REGISTER-V2",
            "initial_key_sha256" to sha256Hex(initialKeyPublicDer),
            "platform" to platform.name,
            "wallet_version" to walletVersion,
        )

        fun buildKeyRotationPopPayload(
            walletUnitId: String,
            challengeId: String,
            challengeHex: String,
            oldKeySha256Hex: String,
            newKeyPublicDer: ByteArray,
        ): ByteArray = canonicalJsonObject(
            "challenge_hex" to challengeHex,
            "challenge_id" to challengeId,
            "domain" to "BGOW-WUA-KEY-ROTATION-V2",
            "new_key_sha256" to sha256Hex(newKeyPublicDer),
            "old_key_sha256" to oldKeySha256Hex,
            "wallet_unit_id" to walletUnitId,
        )

        fun buildRemoteWipeDirectivePayload(
            directiveId: String,
            walletUnitId: String,
            nonceHex: String,
            issuedAt: Instant,
            reason: String,
        ): ByteArray = canonicalJsonObject(
            "directive_id" to directiveId,
            "domain" to "BGOW-WUA-REMOTE-WIPE-V2",
            "issued_at_epoch_sec" to issuedAt.epochSecond.toString(),
            "nonce_hex" to nonceHex,
            "reason" to reason,
            "wallet_unit_id" to walletUnitId,
        )

        fun buildWipeReceiptPayload(
            walletUnitId: String,
            directiveId: String,
            nonceHex: String,
        ): ByteArray = canonicalJsonObject(
            "directive_id" to directiveId,
            "domain" to "BGOW-WUA-WIPE-CONFIRM-V2",
            "nonce_hex" to nonceHex,
            "wallet_unit_id" to walletUnitId,
        )

        fun buildActorAuthorizationPayload(
            action: String,
            walletUnitId: String,
            actorId: String,
            role: LifecycleOperatorRole,
            reason: String,
            nonceHex: String,
            issuedAt: Instant,
        ): ByteArray = canonicalJsonObject(
            "action" to action,
            "actor_id" to actorId,
            "domain" to "BGOW-WUA-OPERATOR-AUTH-V2",
            "issued_at_epoch_sec" to issuedAt.epochSecond.toString(),
            "nonce_hex" to nonceHex,
            "reason" to reason,
            "role" to role.name,
            "wallet_unit_id" to walletUnitId,
        )

        fun parseAndValidatePublicKey(publicKeyDer: ByteArray): ECPublicKey {
            require(publicKeyDer.isNotEmpty()) { "Public key DER bytes must not be empty" }
            val spec = X509EncodedKeySpec(publicKeyDer)
            val ecKey = try {
                KeyFactory.getInstance("EC").generatePublic(spec) as ECPublicKey
            } catch (ex: Exception) {
                throw IllegalArgumentException(
                    "Unsupported or malformed SubjectPublicKeyInfo DER key (expected NIST P-256/P-384/P-521 EC public key)",
                    ex,
                )
            }
            validateNistEcPublicKey(ecKey)
            return ecKey
        }

        fun signLowSEcdsa(privateKey: PrivateKey, publicKey: PublicKey, payload: ByteArray): ByteArray =
            signData(privateKey, publicKey, payload)

        fun sha256Hex(bytes: ByteArray): String =
            bytesToHex(MessageDigest.getInstance("SHA-256").digest(bytes))

        private fun validateNistEcPublicKey(ecKey: ECPublicKey): String {
            val params = ecKey.params
            val field = params.curve.field as? ECFieldFp
                ?: throw IllegalArgumentException("EC WUA public key must use a prime field NIST curve")
            val p = field.p
            val a = params.curve.a
            val b = params.curve.b
            val n = params.order
            val alg = when {
                p == P256_P && a == P256_A && b == P256_B && n == P256_N -> "SHA256withECDSA"
                p == P384_P && a == P384_A && b == P384_B && n == P384_N -> "SHA384withECDSA"
                p == P521_P && a == P521_A && b == P521_B && n == P521_N -> "SHA512withECDSA"
                else -> throw IllegalArgumentException("Unsupported EC curve; only NIST P-256, P-384, and P-521 are permitted")
            }
            val w = ecKey.w
            require(w != ECPoint.POINT_INFINITY) { "EC public key point cannot be infinity" }
            val x = w.affineX
            val y = w.affineY
            require(x.signum() >= 0 && x < p && y.signum() >= 0 && y < p) {
                "EC public key coordinates are out of field range"
            }
            val lhs = y.modPow(BigInteger.TWO, p)
            val rhs = x.modPow(BigInteger.valueOf(3), p).add(a.multiply(x)).add(b).mod(p)
            require(lhs == rhs) { "EC public key point is not on the curve" }
            return alg
        }

        private fun signatureAlgorithmFor(publicKey: PublicKey): String {
            val ecKey = publicKey as? ECPublicKey
                ?: throw IllegalArgumentException("Unsupported signing key type: ${publicKey.algorithm}; expected EC")
            return validateNistEcPublicKey(ecKey)
        }

        private fun signData(privateKey: PrivateKey, publicKey: PublicKey, payload: ByteArray): ByteArray {
            val ecKey = publicKey as? ECPublicKey
                ?: throw IllegalArgumentException("Unsupported signing key type: ${publicKey.algorithm}; expected EC")
            val alg = validateNistEcPublicKey(ecKey)
            val signer = Signature.getInstance(alg)
            signer.initSign(privateKey)
            signer.update(payload)
            return normalizeLowSDer(signer.sign(), ecKey.params.order)
        }

        private fun verifySignature(publicKey: PublicKey, payload: ByteArray, signatureBytes: ByteArray): Boolean {
            if (signatureBytes.isEmpty()) return false
            val ecKey = publicKey as? ECPublicKey ?: return false
            return try {
                val alg = validateNistEcPublicKey(ecKey)
                if (!isCanonicalLowSDer(signatureBytes, ecKey.params.order)) {
                    return false
                }
                val verifier = Signature.getInstance(alg)
                verifier.initVerify(ecKey)
                verifier.update(payload)
                verifier.verify(signatureBytes)
            } catch (_: Exception) {
                false
            }
        }

        private fun parseDerRsStrict(der: ByteArray): Pair<BigInteger, BigInteger>? {
            val stream = ASN1InputStream(der)
            val obj = stream.readObject() ?: return null
            if (stream.readObject() != null) return null // Reject trailing garbage
            val seq = obj as? ASN1Sequence ?: return null
            if (seq.size() != 2) return null
            val rInt = seq.getObjectAt(0) as? ASN1Integer ?: return null
            val sInt = seq.getObjectAt(1) as? ASN1Integer ?: return null
            if (!seq.encoded.contentEquals(der)) return null
            return rInt.value to sInt.value
        }

        private fun isCanonicalLowSDer(der: ByteArray, order: BigInteger): Boolean {
            val (r, s) = parseDerRsStrict(der) ?: return false
            val halfOrder = order.shiftRight(1)
            return r.signum() > 0 && r < order && s.signum() > 0 && s <= halfOrder
        }

        private fun normalizeLowSDer(der: ByteArray, order: BigInteger): ByteArray {
            val (r, s) = parseDerRsStrict(der)
                ?: throw IllegalStateException("Generated ECDSA signature is not valid DER")
            val halfOrder = order.shiftRight(1)
            val lowS = if (s > halfOrder) order.subtract(s) else s
            val vec = ASN1EncodableVector().apply {
                add(ASN1Integer(r))
                add(ASN1Integer(lowS))
            }
            return DERSequence(vec).encoded
        }

        private fun canonicalJsonObject(vararg fields: Pair<String, String>): ByteArray {
            val sorted = fields.sortedBy { it.first }
            val json = buildString {
                append('{')
                sorted.forEachIndexed { idx, (key, value) ->
                    if (idx > 0) append(',')
                    append(jsonQuote(key))
                    append(':')
                    append(jsonQuote(value))
                }
                append('}')
            }
            return json.toByteArray(StandardCharsets.UTF_8)
        }

        private fun jsonQuote(value: String): String = buildString(value.length + 2) {
            append('"')
            for (ch in value) {
                when (ch) {
                    '"' -> append("\\\"")
                    '\\' -> append("\\\\")
                    '\b' -> append("\\b")
                    '\u000C' -> append("\\f")
                    '\n' -> append("\\n")
                    '\r' -> append("\\r")
                    '\t' -> append("\\t")
                    else -> if (ch.code < 0x20) {
                        append("\\u%04x".format(ch.code))
                    } else {
                        append(ch)
                    }
                }
            }
            append('"')
        }

        internal fun bytesToHex(bytes: ByteArray): String {
            val hexChars = "0123456789abcdef"
            val out = CharArray(bytes.size * 2)
            for (i in bytes.indices) {
                val v = bytes[i].toInt() and 0xFF
                out[i * 2] = hexChars[v ushr 4]
                out[i * 2 + 1] = hexChars[v and 0x0F]
            }
            return String(out)
        }
    }
}
