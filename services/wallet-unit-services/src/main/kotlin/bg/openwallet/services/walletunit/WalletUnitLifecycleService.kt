package bg.openwallet.services.walletunit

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
import java.security.interfaces.RSAPublicKey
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

data class WalletUnitKeyRecord(
    val keyId: String,
    val publicKeyDer: ByteArray,
    val publicKeySha256Hex: String,
    val registeredAt: Instant,
    val retiredAt: Instant? = null,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is WalletUnitKeyRecord) return false
        return keyId == other.keyId &&
            publicKeyDer.contentEquals(other.publicKeyDer) &&
            publicKeySha256Hex == other.publicKeySha256Hex &&
            registeredAt == other.registeredAt &&
            retiredAt == other.retiredAt
    }

    override fun hashCode(): Int {
        var result = keyId.hashCode()
        result = 31 * result + publicKeyDer.contentHashCode()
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
)

data class RemoteWipeDirective(
    val directiveId: String,
    val walletUnitId: String,
    val nonceHex: String,
    val reason: String,
    val issuedAt: Instant,
    val canonicalPayload: ByteArray,
    val serviceSignature: ByteArray,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is RemoteWipeDirective) return false
        return directiveId == other.directiveId &&
            walletUnitId == other.walletUnitId &&
            nonceHex == other.nonceHex &&
            reason == other.reason &&
            issuedAt == other.issuedAt &&
            canonicalPayload.contentEquals(other.canonicalPayload) &&
            serviceSignature.contentEquals(other.serviceSignature)
    }

    override fun hashCode(): Int {
        var result = directiveId.hashCode()
        result = 31 * result + walletUnitId.hashCode()
        result = 31 * result + nonceHex.hashCode()
        result = 31 * result + reason.hashCode()
        result = 31 * result + issuedAt.hashCode()
        result = 31 * result + canonicalPayload.contentHashCode()
        result = 31 * result + serviceSignature.contentHashCode()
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
)

/**
 * Orchestrates Wallet Unit Attestation (WUA) and Wallet Secure Cryptographic Application (WSCA)
 * lifecycle transitions: REGISTERED -> ACTIVE -> SUSPENDED <-> ACTIVE -> REVOKED -> WIPED.
 */
class WalletUnitLifecycleService(
    pinnedPlatformRoots: Map<WalletPlatform, Set<X509Certificate>>,
    private val serviceSigningKeyPair: KeyPair,
    initialStatusListIndex: Int = 0,
    private val secureRandom: SecureRandom = SecureRandom(),
) {
    private val trustAnchorsByPlatform: Map<WalletPlatform, Set<X509Certificate>> =
        pinnedPlatformRoots.mapValues { (_, roots) -> roots.toSet() }

    private val lock = ReentrantLock()
    private val units = LinkedHashMap<String, WalletUnitRecord>()
    private val allSeenKeyFingerprints = HashSet<String>()
    private val auditEntries = ArrayList<LifecycleAuditEntry>()
    private var nextStatusListIndex: Int = initialStatusListIndex
    private var nextAuditSequence: Long = 1L

    init {
        require(trustAnchorsByPlatform.isNotEmpty() && trustAnchorsByPlatform.values.any { it.isNotEmpty() }) {
            "At least one pinned platform hardware attestation root certificate must be configured"
        }
        require(initialStatusListIndex >= 0) {
            "initialStatusListIndex must be non-negative"
        }
        signatureAlgorithmFor(serviceSigningKeyPair.public)
    }

    val servicePublicKey: PublicKey
        get() = serviceSigningKeyPair.public

    /**
     * Verifies the hardware attestation X.509 certificate chain against pinned platform roots,
     * assigns a unique walletUnitId and status-list index, binds the initial WUA public key,
     * and transitions the unit through REGISTERED -> ACTIVE.
     */
    fun registerWalletUnit(
        deviceAttestationCertChain: List<X509Certificate>,
        platform: WalletPlatform,
        walletVersion: String,
        initialKeyPublicDer: ByteArray,
        now: Instant,
    ): WalletUnitRecord {
        require(walletVersion.isNotBlank()) { "walletVersion must not be blank" }
        verifyAttestationChain(deviceAttestationCertChain, platform, now)

        val initialPublicKey = parseAndValidatePublicKey(initialKeyPublicDer)
        val canonicalKeyDer = initialPublicKey.encoded
        val keyFingerprint = sha256Hex(canonicalKeyDer)
        val leafCertFingerprint = sha256Hex(deviceAttestationCertChain.first().encoded)

        return lock.withLock {
            if (allSeenKeyFingerprints.contains(keyFingerprint)) {
                throw KeyReuseException(
                    "Initial WUA public key ($keyFingerprint) is already registered or retired and cannot be reused",
                )
            }

            val walletUnitId = "wua-${UUID.randomUUID()}"
            val statusListIndex = nextStatusListIndex++
            val initialKeyRecord = WalletUnitKeyRecord(
                keyId = "key-1-${keyFingerprint.take(12)}",
                publicKeyDer = canonicalKeyDer.copyOf(),
                publicKeySha256Hex = keyFingerprint,
                registeredAt = now,
            )

            allSeenKeyFingerprints.add(keyFingerprint)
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
            record
        }
    }

    /**
     * Rotates the active WUA hardware key after verifying cryptographic proof-of-possession
     * signed by the currently active key. Retires the old key permanently so it can never be reused.
     */
    fun rotateUnitKey(
        walletUnitId: String,
        newKeyPublicDer: ByteArray,
        proofOfPossessionByOldKey: ByteArray,
        now: Instant,
    ): WalletUnitRecord {
        val newPublicKey = parseAndValidatePublicKey(newKeyPublicDer)
        val canonicalNewKeyDer = newPublicKey.encoded
        val newKeyFingerprint = sha256Hex(canonicalNewKeyDer)

        return lock.withLock {
            val current = units[walletUnitId]
                ?: throw WalletUnitNotFoundException("Wallet unit '$walletUnitId' not found")
            if (current.state != WalletUnitState.ACTIVE) {
                throw InvalidStateTransitionException(
                    "Cannot rotate key for wallet unit '$walletUnitId' in state ${current.state}; must be ACTIVE",
                )
            }
            if (allSeenKeyFingerprints.contains(newKeyFingerprint)) {
                throw KeyReuseException(
                    "Replacement key ($newKeyFingerprint) was previously used or retired and cannot be reused",
                )
            }

            val activePublicKey = parseAndValidatePublicKey(current.activeKey.publicKeyDer)
            val popPayload = buildKeyRotationPopPayload(
                walletUnitId = walletUnitId,
                oldKeySha256Hex = current.activeKey.publicKeySha256Hex,
                newKeyPublicDer = canonicalNewKeyDer,
            )
            if (!verifySignature(activePublicKey, popPayload, proofOfPossessionByOldKey)) {
                throw InvalidProofOfPossessionException(
                    "Key rotation proof-of-possession signature verification failed for wallet unit '$walletUnitId'",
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

            val updated = current.copy(
                activeKey = promotedKey,
                retiredKeys = current.retiredKeys + retiredKey,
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
            updated
        }
    }

    /**
     * Temporarily suspends an ACTIVE wallet unit (e.g., suspected theft or temporary lock).
     */
    fun suspendWalletUnit(
        walletUnitId: String,
        reason: String,
        actorId: String,
        now: Instant,
    ): WalletUnitRecord {
        require(reason.isNotBlank()) { "Suspension reason must not be blank" }
        require(actorId.isNotBlank()) { "actorId must not be blank" }

        return lock.withLock {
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
            units[walletUnitId] = updated
            recordAuditLocked(
                walletUnitId = walletUnitId,
                fromState = WalletUnitState.ACTIVE,
                toState = WalletUnitState.SUSPENDED,
                action = "SUSPEND_WALLET_UNIT",
                actorId = actorId,
                reason = reason,
                timestamp = now,
            )
            updated
        }
    }

    /**
     * Reinstates a SUSPENDED wallet unit back to ACTIVE.
     * Strictly refuses reinstatement of REVOKED or WIPED units.
     */
    fun reinstateWalletUnit(
        walletUnitId: String,
        actorId: String,
        now: Instant,
    ): WalletUnitRecord {
        require(actorId.isNotBlank()) { "actorId must not be blank" }

        return lock.withLock {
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
            units[walletUnitId] = updated
            recordAuditLocked(
                walletUnitId = walletUnitId,
                fromState = WalletUnitState.SUSPENDED,
                toState = WalletUnitState.ACTIVE,
                action = "REINSTATE_WALLET_UNIT",
                actorId = actorId,
                reason = "Reinstated from suspension",
                timestamp = now,
            )
            updated
        }
    }

    /**
     * Permanently revokes a wallet unit, emits a status-list revocation instruction, and issues
     * a service-signed remote-wipe directive for device-loss or compromise mitigation.
     */
    fun revokeAndRequestRemoteWipe(
        walletUnitId: String,
        reason: String,
        actorId: String,
        now: Instant,
    ): RevocationAndWipeResult {
        require(reason.isNotBlank()) { "Revocation reason must not be blank" }
        require(actorId.isNotBlank()) { "actorId must not be blank" }

        return lock.withLock {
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
                actorId = actorId,
                reason = "$reason (directive=$directiveId, statusIndex=${current.statusListIndex})",
                timestamp = now,
            )
            RevocationAndWipeResult(
                record = updated,
                statusListInstruction = statusListInstruction,
                wipeDirective = wipeDirective,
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
            updated
        }
    }

    fun getWalletUnit(walletUnitId: String): WalletUnitRecord =
        lock.withLock {
            units[walletUnitId] ?: throw WalletUnitNotFoundException("Wallet unit '$walletUnitId' not found")
        }

    fun getAuditLog(walletUnitId: String): List<LifecycleAuditEntry> =
        lock.withLock {
            auditEntries.filter { it.walletUnitId == walletUnitId }
        }

    fun verifyWipeDirectiveSignature(directive: RemoteWipeDirective): Boolean {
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

    private fun verifyAttestationChain(
        chain: List<X509Certificate>,
        platform: WalletPlatform,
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
        val pinnedRootEncodings = pinnedRoots.map { sha256Hex(it.encoded) }.toSet()

        // Strip trailing root only if it matches an explicitly pinned platform root.
        val pathCertificates = if (chain.size > 1 && pinnedRootEncodings.contains(sha256Hex(chain.last().encoded))) {
            chain.dropLast(1)
        } else {
            chain
        }

        try {
            // Check validity of every supplied cert (including pinned root if supplied) at `now`.
            for (cert in chain) {
                cert.checkValidity(checkDate)
            }
            val certFactory = CertificateFactory.getInstance("X.509")
            val certPath = certFactory.generateCertPath(pathCertificates)
            val trustAnchors = pinnedRoots.map { TrustAnchor(it, null) }.toSet()
            val pkixParams = PKIXParameters(trustAnchors).apply {
                isRevocationEnabled = false
                date = checkDate
            }
            val validator = CertPathValidator.getInstance("PKIX")
            validator.validate(certPath, pkixParams)
        } catch (ex: Exception) {
            throw UntrustedAttestationException(
                "Hardware attestation chain failed PKIX verification against pinned $platform roots: ${ex.message}",
                cause = ex,
            )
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
        auditEntries.add(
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
        fun buildKeyRotationPopPayload(
            walletUnitId: String,
            oldKeySha256Hex: String,
            newKeyPublicDer: ByteArray,
        ): ByteArray {
            val newKeyHash = sha256Hex(newKeyPublicDer)
            return "BGOW-WUA-KEY-ROTATION-V1|$walletUnitId|$oldKeySha256Hex|$newKeyHash"
                .toByteArray(StandardCharsets.UTF_8)
        }

        fun buildRemoteWipeDirectivePayload(
            directiveId: String,
            walletUnitId: String,
            nonceHex: String,
            issuedAt: Instant,
            reason: String,
        ): ByteArray =
            "BGOW-WUA-REMOTE-WIPE-V1|$directiveId|$walletUnitId|$nonceHex|${issuedAt.epochSecond}|$reason"
                .toByteArray(StandardCharsets.UTF_8)

        fun buildWipeReceiptPayload(
            walletUnitId: String,
            directiveId: String,
            nonceHex: String,
        ): ByteArray =
            "BGOW-WUA-WIPE-CONFIRM-V1|$walletUnitId|$directiveId|$nonceHex"
                .toByteArray(StandardCharsets.UTF_8)

        fun parseAndValidatePublicKey(publicKeyDer: ByteArray): PublicKey {
            require(publicKeyDer.isNotEmpty()) { "Public key DER bytes must not be empty" }
            val spec = X509EncodedKeySpec(publicKeyDer)
            val ecKey = try {
                KeyFactory.getInstance("EC").generatePublic(spec) as ECPublicKey
            } catch (_: Exception) {
                null
            }
            if (ecKey != null) {
                val bitLength = ecKey.params.order.bitLength()
                require(bitLength >= 256) { "EC WUA public key must be at least 256 bits, got $bitLength" }
                return ecKey
            }
            val rsaKey = try {
                KeyFactory.getInstance("RSA").generatePublic(spec) as RSAPublicKey
            } catch (_: Exception) {
                null
            }
            if (rsaKey != null) {
                val bitLength = rsaKey.modulus.bitLength()
                require(bitLength >= 2048) { "RSA WUA public key must be at least 2048 bits, got $bitLength" }
                return rsaKey
            }
            throw IllegalArgumentException("Unsupported or malformed SubjectPublicKeyInfo DER key (expected EC >= 256-bit or RSA >= 2048-bit)")
        }

        fun sha256Hex(bytes: ByteArray): String =
            bytesToHex(MessageDigest.getInstance("SHA-256").digest(bytes))

        private fun signatureAlgorithmFor(publicKey: PublicKey): String = when (publicKey) {
            is ECPublicKey -> "SHA256withECDSA"
            is RSAPublicKey -> "SHA256withRSA"
            else -> throw IllegalArgumentException("Unsupported signing key type: ${publicKey.algorithm}")
        }

        private fun signData(privateKey: PrivateKey, publicKey: PublicKey, payload: ByteArray): ByteArray {
            val signer = Signature.getInstance(signatureAlgorithmFor(publicKey))
            signer.initSign(privateKey)
            signer.update(payload)
            return signer.sign()
        }

        private fun verifySignature(publicKey: PublicKey, payload: ByteArray, signatureBytes: ByteArray): Boolean {
            if (signatureBytes.isEmpty()) return false
            return try {
                val verifier = Signature.getInstance(signatureAlgorithmFor(publicKey))
                verifier.initVerify(publicKey)
                verifier.update(payload)
                verifier.verify(signatureBytes)
            } catch (_: Exception) {
                false
            }
        }

        private fun bytesToHex(bytes: ByteArray): String {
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
