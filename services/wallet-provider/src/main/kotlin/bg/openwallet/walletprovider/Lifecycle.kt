package bg.openwallet.walletprovider

import java.io.Serializable
import java.net.URI
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.AlgorithmParameters
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.time.Clock
import java.time.Duration
import java.time.Instant
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

enum class LifecycleRejection {
    UNAUTHENTICATED,
    REPLAYED,
    WRONG_ACCOUNT,
    FACTOR_UNAVAILABLE,
    RATE_LIMITED,
    CONFLICTING_ACTION,
    UNIT_TERMINAL,
    TERMINALIZATION_INCOMPLETE,
    REPLACEMENT_NOT_FRESH,
    REPLACEMENT_NOT_ACCOUNT_APPROVED,
    SAME_UNIT_OR_DEVICE,
    PROJECT_HOLD_REQUIRED,
    DOWNSTREAM_RECEIPT_INVALID,
    ASSOCIATION_INVALID,
    NOTIFICATION_DESTINATION_INVALID,
    POA_ASSOCIATION_NOT_AUTHORIZED,
    CERTIFICATE_HANDLE_NOT_AUTHORIZED,
    RISK_HOLD_NOT_AUTHORIZED,
    NOTIFICATION_STATUS_NOT_AUTHORIZED,
}

class LifecycleRejected(val reason: LifecycleRejection) : RuntimeException(reason.name)

enum class StatusIndexKind { WIA_CLIENT_STATUS, KA_KEY_STORAGE_STATUS, PROOF_OF_AGE_STATUS }
enum class StatusValue { INVALID }
enum class TerminalProgress { PENDING_RETRYABLE, TERMINAL_COMMITTED, COMPLETE }
enum class NotificationDelivery { QUEUED, DELIVERED, FAILED_RETRYABLE, FAILED_FINAL, EXPIRED }
enum class DownstreamReceiptKind { SOURCE_INVALIDATED, POA_INVALIDATED, CERTIFICATE_REVOKED }
enum class LifecycleWorkloadCapability(val rejection: LifecycleRejection) {
    REGISTER_POA_ASSOCIATION(LifecycleRejection.POA_ASSOCIATION_NOT_AUTHORIZED),
    REGISTER_CERTIFICATE_HANDLE(LifecycleRejection.CERTIFICATE_HANDLE_NOT_AUTHORIZED),
    APPLY_RISK_HOLD(LifecycleRejection.RISK_HOLD_NOT_AUTHORIZED),
    READ_NOTIFICATION_STATUS(LifecycleRejection.NOTIFICATION_STATUS_NOT_AUTHORIZED),
}

class LifecycleWorkloadAuthorization(
    val credentialId: String,
    val workloadId: String,
    val audience: String,
    val accountHandle: String,
    val unitHandle: String,
    val publicKey: P256PublicJwk,
    capabilities: Set<LifecycleWorkloadCapability>,
) {
    val capabilities: Set<LifecycleWorkloadCapability> = capabilities.toSet()

    init {
        require(credentialId.isNotBlank() && workloadId.isNotBlank() && audience.isNotBlank())
        require(accountHandle.isNotBlank() && unitHandle.isNotBlank() && this.capabilities.isNotEmpty())
        publicKey.toPublicKey()
    }
}

internal data class LifecycleAuthorizationTarget(val accountHandle: String, val unitHandle: String)
internal sealed interface LifecycleAuthorizationResource {
    data class Unit(val unitHandle: String) : LifecycleAuthorizationResource
    data class TerminalCommand(val commandId: String) : LifecycleAuthorizationResource
}

data class StatusIndexRef(
    val kind: StatusIndexKind,
    val uri: String,
    val index: Int,
    val expiresAt: Instant,
) : Serializable

class PoaStatusAssociation(
    val associationId: String,
    val wia: StatusIndexRef,
    val ka: StatusIndexRef,
    poa: List<StatusIndexRef>,
) : Serializable {
    val poa: List<StatusIndexRef> = poa.toList()

    init {
        require(associationId.isNotBlank())
        require(wia.kind == StatusIndexKind.WIA_CLIENT_STATUS)
        require(ka.kind == StatusIndexKind.KA_KEY_STORAGE_STATUS)
        require(this.poa.size == CANONICAL_POA_CARDINALITY)
        require(this.poa.all { it.kind == StatusIndexKind.PROOF_OF_AGE_STATUS })
        require(this.poa.distinctBy(StatusIndexRef::identity).size == this.poa.size)
        require(this.poa == this.poa.sortedWith(statusComparator))
    }

    internal fun canonicalBinding(): String = listOf(
        wia.identity(), ka.identity(), poa.joinToString(",", transform = StatusIndexRef::identity),
    ).joinToString("|")

    override fun equals(other: Any?): Boolean = other is PoaStatusAssociation &&
        associationId == other.associationId && wia == other.wia && ka == other.ka && poa == other.poa

    override fun hashCode(): Int = listOf(associationId, wia, ka, poa).hashCode()

    companion object { const val CANONICAL_POA_CARDINALITY = 30 }
}

data class AccountApprovedPublicKey(val handle: String, val publicJwk: String) : Serializable
data class AccountApprovedAttestation(val reference: String, val keyHandle: String) : Serializable

class LifecycleUnit(
    val accountHandle: String,
    val unitHandle: String,
    val deviceHandle: String,
    val state: UnitState,
    keys: Set<AccountApprovedPublicKey>,
    attestations: Set<AccountApprovedAttestation>,
    val recoveryCredential: WebAuthnCredential?,
) : Serializable {
    val keys: Set<AccountApprovedPublicKey> = keys.toSet()
    val attestations: Set<AccountApprovedAttestation> = attestations.toSet()

    fun copy(
        accountHandle: String = this.accountHandle,
        unitHandle: String = this.unitHandle,
        deviceHandle: String = this.deviceHandle,
        state: UnitState = this.state,
        keys: Set<AccountApprovedPublicKey> = this.keys,
        attestations: Set<AccountApprovedAttestation> = this.attestations,
        recoveryCredential: WebAuthnCredential? = this.recoveryCredential,
    ) = LifecycleUnit(accountHandle, unitHandle, deviceHandle, state, keys, attestations, recoveryCredential)

    override fun equals(other: Any?): Boolean = other is LifecycleUnit &&
        accountHandle == other.accountHandle && unitHandle == other.unitHandle && deviceHandle == other.deviceHandle &&
        state == other.state && keys == other.keys && attestations == other.attestations &&
        recoveryCredential == other.recoveryCredential

    override fun hashCode(): Int =
        listOf(accountHandle, unitHandle, deviceHandle, state, keys, attestations, recoveryCredential).hashCode()
}

@ConsistentCopyVisibility
data class UserRequestedHold internal constructor(
    val holdId: String,
    val unitHandle: String,
    val authenticatedRequestId: String,
    val authenticationChallengeId: String,
    val appliedAt: Instant,
    val releasedAt: Instant? = null,
) : Serializable

data class EvidenceBasedRiskHold(
    val holdId: String,
    val unitHandle: String,
    val evidenceReference: String,
    val assessingAuthority: String,
    val appliedAt: Instant,
    val releasedAt: Instant? = null,
) : Serializable

data class LifecycleChallengeResult(val challengeId: String, val challenge: String, val expiresAt: Instant)

class HolderAssertion(
    val requestId: String,
    val unitHandle: String,
    val accountHandle: String,
    val credentialId: String,
    val challengeId: String,
    val sourceHandle: String,
    clientDataJson: ByteArray,
    authenticatorData: ByteArray,
    signature: ByteArray,
) {
    private val clientDataJsonBytes = clientDataJson.copyOf()
    private val authenticatorDataBytes = authenticatorData.copyOf()
    private val signatureBytes = signature.copyOf()
    val clientDataJson: ByteArray get() = clientDataJsonBytes.copyOf()
    val authenticatorData: ByteArray get() = authenticatorDataBytes.copyOf()
    val signature: ByteArray get() = signatureBytes.copyOf()
}

data class UserHoldCommand(val holdId: String, val assertion: HolderAssertion)
data class RiskHoldCommand(
    val holdId: String,
    val unitHandle: String,
    val evidenceReference: String,
    val assessingAuthority: String,
)
data class TerminalCommand(val commandId: String, val assertion: HolderAssertion, val binding: String)

data class StatusInvalidation(
    val commandId: String,
    val reference: StatusIndexRef,
    val value: StatusValue,
    val committedAt: Instant,
    val signedPublicationDueAt: Instant,
) : Serializable

data class CertificateRevocation(
    val commandId: String,
    val opaqueCertificateHandle: String,
    val committedAt: Instant,
) : Serializable

data class TerminalResult(
    val commandId: String,
    val progress: TerminalProgress,
    val pendingReasons: Set<String>,
    val sourceOutbox: List<StatusInvalidation>,
    val associatedPoa: List<StatusIndexRef>,
    val certificateOutbox: List<CertificateRevocation>,
    val state: UnitState,
) : Serializable

private const val DOWNSTREAM_RECEIPT_DOMAIN = "BGOW_DOWNSTREAM_RECEIPT_V1"
private const val REPLACEMENT_RECEIPT_DOMAIN = "BGOW_REPLACEMENT_RECEIPT_V1"

internal fun requireNoReceiptControlChars(value: String, field: String) {
    if (value.any { it == '\n' || it == '\r' || it == '\u0000' }) {
        throw IllegalArgumentException("control character in $field")
    }
}

private fun frameAuthenticatedFields(domain: String, fields: List<String>): ByteArray =
    (listOf(domain) + fields).joinToString(separator = "\n") { field ->
        "${field.toByteArray(StandardCharsets.UTF_8).size}:$field"
    }.toByteArray(StandardCharsets.UTF_8)

class AuthenticatedDownstreamReceipt(
    val receiptId: String,
    val commandId: String,
    val kind: DownstreamReceiptKind,
    val subject: String,
    val observedAt: Instant,
    mac: ByteArray,
) {
    init {
        requireNoReceiptControlChars(receiptId, "receiptId")
        requireNoReceiptControlChars(commandId, "commandId")
        requireNoReceiptControlChars(subject, "subject")
    }
    private val macBytes = mac.copyOf()
    val mac: ByteArray get() = macBytes.copyOf()
    internal fun authenticatedBytes(): ByteArray = frameAuthenticatedFields(
        DOWNSTREAM_RECEIPT_DOMAIN,
        listOf(receiptId, commandId, kind.name, subject, observedAt.toString()),
    )
}

class AuthenticatedReplacementReceipt(
    val receiptId: String,
    val accountHandle: String,
    val predecessorUnitHandle: String,
    val successorUnitHandle: String,
    val issuer: String,
    val pidReissuanceReference: String,
    val wia: StatusIndexRef,
    kas: List<StatusIndexRef>,
    approvedKeys: Set<AccountApprovedPublicKey>,
    approvedAttestations: Set<AccountApprovedAttestation>,
    val observedAt: Instant,
    mac: ByteArray,
    val replacementBinding: String? = null,
) {
    val kas: List<StatusIndexRef> = kas.toList()
    val approvedKeys: Set<AccountApprovedPublicKey> = approvedKeys.toSet()
    val approvedAttestations: Set<AccountApprovedAttestation> = approvedAttestations.toSet()
    init {
        requireNoReceiptControlChars(receiptId, "receiptId")
        requireNoReceiptControlChars(accountHandle, "accountHandle")
        requireNoReceiptControlChars(predecessorUnitHandle, "predecessorUnitHandle")
        requireNoReceiptControlChars(successorUnitHandle, "successorUnitHandle")
        requireNoReceiptControlChars(issuer, "issuer")
        requireNoReceiptControlChars(pidReissuanceReference, "pidReissuanceReference")
        requireNoReceiptControlChars(wia.uri, "wia.uri")
        this.kas.forEach { requireNoReceiptControlChars(it.uri, "ka.uri") }
        this.approvedKeys.forEach {
            requireNoReceiptControlChars(it.handle, "approvedKey.handle")
            requireNoReceiptControlChars(it.publicJwk, "approvedKey.publicJwk")
        }
        this.approvedAttestations.forEach {
            requireNoReceiptControlChars(it.reference, "approvedAttestation.reference")
            requireNoReceiptControlChars(it.keyHandle, "approvedAttestation.keyHandle")
        }
        replacementBinding?.let { requireNoReceiptControlChars(it, "replacementBinding") }
    }
    private val macBytes = mac.copyOf()
    val mac: ByteArray get() = macBytes.copyOf()
    internal fun authenticatedBytes(): ByteArray = frameAuthenticatedFields(
        REPLACEMENT_RECEIPT_DOMAIN,
        buildList {
            add(receiptId)
            add(accountHandle)
            add(predecessorUnitHandle)
            add(successorUnitHandle)
            add(issuer)
            add(pidReissuanceReference)
            add(wia.identity())
            add(kas.size.toString())
            kas.forEach { add(it.identity()) }
            val sortedKeys = approvedKeys.sortedBy(AccountApprovedPublicKey::handle)
            add(sortedKeys.size.toString())
            sortedKeys.forEach {
                add(it.handle)
                add(it.publicJwk)
            }
            val sortedAttestations = approvedAttestations.sortedBy(AccountApprovedAttestation::reference)
            add(sortedAttestations.size.toString())
            sortedAttestations.forEach {
                add(it.reference)
                add(it.keyHandle)
            }
            add(observedAt.toString())
            add(replacementBinding.orEmpty())
        },
    )
}

class ReplacementBootstrap(
    val replacementId: String,
    val bootstrapReceiptId: String,
    val predecessorUnitHandle: String,
    val successorUnitHandle: String,
    val successorDeviceHandle: String,
    val accountHandle: String,
    val recoveryCredential: WebAuthnCredential,
    keys: Set<AccountApprovedPublicKey>,
    attestations: Set<AccountApprovedAttestation>,
    val assertion: HolderAssertion,
) {
    val keys: Set<AccountApprovedPublicKey> = keys.toSet()
    val attestations: Set<AccountApprovedAttestation> = attestations.toSet()

    internal fun recoveryBinding(): String = Encoding.sha256Hex(Json.objectOf(
        "account_handle" to Json.quote(accountHandle),
        "bootstrap_receipt_id" to Json.quote(bootstrapReceiptId),
        "predecessor_unit_handle" to Json.quote(predecessorUnitHandle),
        "recovery_credential_id" to Json.quote(recoveryCredential.credentialId),
        "recovery_public_key" to recoveryCredential.publicKey.canonicalJson(),
        "replacement_id" to Json.quote(replacementId),
        "successor_device_handle" to Json.quote(successorDeviceHandle),
        "successor_unit_handle" to Json.quote(successorUnitHandle),
    ).toByteArray(StandardCharsets.UTF_8))
}

data class ReplacementResult(
    val replacementId: String,
    val predecessorUnitHandle: String,
    val successorUnitHandle: String,
    val successorState: UnitState,
) : Serializable

interface SyntheticNotificationSink {
    val endpoint: URI
    val boundary: String
    fun deliver(destination: String, template: String, oneTimeReference: String): Boolean
}

data class NotificationResult(
    val revocationCommandId: String,
    val revocationProgress: TerminalProgress,
    val delivery: NotificationDelivery,
)

enum class TerminalCrashPoint { BEFORE_UNIT_STATE, AFTER_UNIT_STATE, AFTER_SOURCE_OUTBOX, AFTER_NOTIFICATION_OUTBOX, BEFORE_COMMIT }
fun interface TerminalCrashInjector { fun cut(point: TerminalCrashPoint) }
fun interface TerminalOutboxStager { fun stage(rows: List<StatusInvalidation>): List<StatusInvalidation> }

internal data class LifecycleChallenge(
    val challengeId: String,
    val challenge: String,
    val accountHandle: String,
    val unitHandle: String,
    val sourceHandle: String,
    val expiresAt: Instant,
    val used: Boolean = false,
) : Serializable

internal data class TerminalOperation(
    val commandId: String,
    val binding: String,
    val unitHandle: String,
    val userRequestId: String,
    val expectedSources: Set<StatusIndexRef>,
    val outbox: List<StatusInvalidation>,
    val expectedPoa: Set<StatusIndexRef>,
    val expectedCertificateHandles: Set<String>,
    val certificateOutbox: List<CertificateRevocation>,
    val acknowledgedSources: Set<StatusIndexRef> = emptySet(),
    val acknowledgedPoa: Set<StatusIndexRef> = emptySet(),
    val acknowledgedCertificateHandles: Set<String> = emptySet(),
    val notification: NotificationDelivery = NotificationDelivery.QUEUED,
    val notificationAttempts: Int = 0,
    val notificationNextAttemptAt: Instant,
    val notificationDeletedAt: Instant? = null,
) : Serializable {
    fun progress() = if (
        acknowledgedSources.containsAll(expectedSources) && acknowledgedPoa.containsAll(expectedPoa) &&
        acknowledgedCertificateHandles.containsAll(expectedCertificateHandles)
    ) TerminalProgress.COMPLETE else TerminalProgress.TERMINAL_COMMITTED
}

internal data class PendingTerminalOperation(
    val binding: String,
    val unitHandle: String,
    val result: TerminalResult,
) : Serializable

internal data class ReplacementEvidence(
    val receiptId: String,
    val accountHandle: String,
    val predecessorUnitHandle: String,
    val successorUnitHandle: String,
    val issuer: String,
    val pidReissuanceReference: String,
    val wia: StatusIndexRef,
    val kas: List<StatusIndexRef>,
    val approvedKeys: Set<AccountApprovedPublicKey>,
    val approvedAttestations: Set<AccountApprovedAttestation>,
    val observedAt: Instant,
    val replacementBinding: String? = null,
    val spentBy: String? = null,
) : Serializable {
    private companion object {
        const val serialVersionUID = -2360662917750114810L
    }
}

internal data class LifecycleSnapshot(
    val revision: Long = 0,
    val units: Map<String, LifecycleUnit> = emptyMap(),
    val challenges: Map<String, LifecycleChallenge> = emptyMap(),
    val statusSources: Map<String, Set<StatusIndexRef>> = emptyMap(),
    val poaAssociations: Map<String, List<PoaStatusAssociation>> = emptyMap(),
    val certificateHandles: Map<String, Set<String>> = emptyMap(),
    val userHolds: Map<String, UserRequestedHold> = emptyMap(),
    val riskHolds: Map<String, EvidenceBasedRiskHold> = emptyMap(),
    val terminal: Map<String, TerminalOperation> = emptyMap(),
    val pendingTerminal: Map<String, PendingTerminalOperation> = emptyMap(),
    val downstreamReceipts: Map<String, String> = emptyMap(),
    val replacementEvidence: Map<String, ReplacementEvidence> = emptyMap(),
    val replacements: Map<String, ReplacementResult> = emptyMap(),
    val sourceAttempts: Map<String, List<Instant>> = emptyMap(),
    val accountFailures: Map<String, List<Instant>> = emptyMap(),
    val accountLockedUntil: Map<String, Instant> = emptyMap(),
) : Serializable

private val sourceBucketPattern = Regex("^(challenge|unknown):[0-9a-f]{2}$")

private fun lifecycleSourceBucket(lane: String, source: String): String =
    "$lane:${Encoding.sha256Hex(source.toByteArray(StandardCharsets.UTF_8)).take(2)}"

internal fun LifecycleSnapshot.pruneTransientState(now: Instant): LifecycleSnapshot {
    val known = units.values.mapTo(hashSetOf(), LifecycleUnit::accountHandle)
    val sources = linkedMapOf<String, List<Instant>>()
    val sourceCutoff = now.minus(WalletLifecycleService.SOURCE_WINDOW)
    sourceAttempts.forEach { (source, times) ->
        val bucket = if (sourceBucketPattern.matches(source)) source else lifecycleSourceBucket("challenge", source)
        val recent = times.filter { it.isAfter(sourceCutoff) }
        if (recent.isNotEmpty()) {
            sources[bucket] = (sources[bucket].orEmpty() + recent).sorted().takeLast(WalletLifecycleService.SOURCE_ATTEMPT_LIMIT)
        }
    }
    val failureCutoff = now.minus(WalletLifecycleService.ACCOUNT_FAILURE_WINDOW)
    val failures = accountFailures.entries.asSequence().filter { it.key in known }.mapNotNull { (account, times) ->
        val recent = times.filter { it.isAfter(failureCutoff) }.takeLast(WalletLifecycleService.ACCOUNT_FAILURE_LIMIT)
        if (recent.isEmpty()) null else account to recent
    }.toMap()
    return copy(
        sourceAttempts = sources,
        accountFailures = failures,
        accountLockedUntil = accountLockedUntil.filter { (account, until) -> account in known && now.isBefore(until) },
        challenges = challenges.values.asSequence().filter { now.isBefore(it.expiresAt) }
            .sortedByDescending { it.expiresAt }.take(256 * WalletLifecycleService.SOURCE_ATTEMPT_LIMIT)
            .associateBy(LifecycleChallenge::challengeId),
    )
}

internal fun LifecycleSnapshot.registerActivated(unit: UnitRecord): LifecycleSnapshot = registerLifecycleUnit(
    LifecycleUnit(
        unit.accountHandle, unit.unitHandle, unit.unitHandle, unit.state,
        unit.deviceKeys.values.mapTo(linkedSetOf()) { AccountApprovedPublicKey(it.handle, it.publicKey.canonicalJson()) },
        unit.deviceKeys.values.mapTo(linkedSetOf()) { AccountApprovedAttestation("device-evidence:${it.handle}", it.handle) },
        recoveryCredential(unit.accountHandle, unit.webAuthn.credentialId) ?: unit.webAuthn,
    ),
)

private fun LifecycleSnapshot.recoveryCredential(account: String, credentialId: String? = null): WebAuthnCredential? =
    units.values.asSequence().filter { it.accountHandle == account }.mapNotNull { it.recoveryCredential }
        .firstOrNull { credentialId == null || it.credentialId == credentialId }

internal fun LifecycleSnapshot.registerLifecycleUnit(unit: LifecycleUnit): LifecycleSnapshot {
    require(unit.unitHandle.isNotBlank() && unit.accountHandle.isNotBlank() && unit.deviceHandle.isNotBlank())
    require(unit.keys.isNotEmpty() && unit.attestations.isNotEmpty())
    require(unit.attestations.all { attestation -> unit.keys.any { it.handle == attestation.keyHandle } })
    val existing = units[unit.unitHandle]
    if (existing != null) {
        if (existing != unit) throw LifecycleRejected(LifecycleRejection.CONFLICTING_ACTION)
        return this
    }
    return copy(units = units + (unit.unitHandle to unit))
}

internal fun LifecycleSnapshot.requireIssuanceEligible(unitHandle: String) {
    val unit = units[unitHandle] ?: throw LifecycleRejected(LifecycleRejection.WRONG_ACCOUNT)
    if (unit.state == UnitState.REVOKED || terminal.values.any { it.unitHandle == unitHandle }) {
        throw LifecycleRejected(LifecycleRejection.UNIT_TERMINAL)
    }
    if (userHolds.values.any { it.unitHandle == unitHandle && it.releasedAt == null } ||
        riskHolds.values.any { it.unitHandle == unitHandle && it.releasedAt == null }
    ) {
        throw LifecycleRejected(LifecycleRejection.CONFLICTING_ACTION)
    }
}

internal fun LifecycleSnapshot.registerIssued(unitHandle: String, wia: IssuedWia, ka: IssuedKa): LifecycleSnapshot {
    requireIssuanceEligible(unitHandle)
    val issued = setOf(
        StatusIndexRef(StatusIndexKind.WIA_CLIENT_STATUS, wia.status.uri, wia.status.index, wia.status.expiresAt),
        StatusIndexRef(StatusIndexKind.KA_KEY_STORAGE_STATUS, ka.status.uri, ka.status.index, ka.status.expiresAt),
    )
    return copy(statusSources = statusSources + (unitHandle to (statusSources[unitHandle].orEmpty() + issued)))
}

internal interface LifecycleStore {
    fun load(pruneAt: Instant? = null): LifecycleSnapshot
    fun save(snapshot: LifecycleSnapshot, pruneAt: Instant? = null)
}

internal class InMemoryLifecycleStore(private val clock: Clock? = null) : LifecycleStore {
    private var snapshot = LifecycleSnapshot()

    override fun load(pruneAt: Instant?): LifecycleSnapshot = synchronized(this) {
        val now = pruneAt ?: clock?.instant()
        if (now == null) snapshot else snapshot.pruneTransientState(now)
    }

    override fun save(snapshot: LifecycleSnapshot, pruneAt: Instant?) = synchronized(this) {
        if (this.snapshot.revision != snapshot.revision) throw LifecycleRejected(LifecycleRejection.CONFLICTING_ACTION)
        val now = pruneAt ?: clock?.instant()
        val pruned = if (now == null) snapshot else snapshot.pruneTransientState(now)
        this.snapshot = pruned.copy(revision = snapshot.revision + 1)
    }
}

class LifecycleReceiptAuthenticator(secret: ByteArray) {
    private val secretBytes = secret.copyOf()
    init { require(secretBytes.size >= 32) }
    fun verify(receipt: AuthenticatedDownstreamReceipt): Boolean = verify(receipt.authenticatedBytes(), receipt.mac)
    fun verify(receipt: AuthenticatedReplacementReceipt): Boolean = verify(receipt.authenticatedBytes(), receipt.mac)
    private fun verify(value: ByteArray, supplied: ByteArray): Boolean {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(secretBytes, "HmacSHA256"))
        return Encoding.constantTimeEqual(mac.doFinal(value), supplied)
    }
}

class WalletLifecycleService internal constructor(
    private val clock: Clock,
    private val store: LifecycleStore,
    private val receiptAuthenticator: LifecycleReceiptAuthenticator,
    private val secureValues: SecureValues = SecureValues(),
    rateLimitedSources: Set<String> = emptySet(),
    private val crashInjector: TerminalCrashInjector = TerminalCrashInjector {},
    private val outboxStager: TerminalOutboxStager = TerminalOutboxStager { it.toList() },
    workloadAuthorizations: Set<LifecycleWorkloadAuthorization> = emptySet(),
    additionalAndroidOrigins: Set<String> = emptySet(),
    allowedAndroidPackages: Set<String> = emptySet(),
) {
    internal constructor(
        clock: Clock,
        receiptSecret: ByteArray,
        rateLimitedSources: Set<String> = emptySet(),
        crashInjector: TerminalCrashInjector = TerminalCrashInjector {},
        outboxStager: TerminalOutboxStager = TerminalOutboxStager { it.toList() },
        workloadAuthorizations: Set<LifecycleWorkloadAuthorization> = emptySet(),
        additionalAndroidOrigins: Set<String> = emptySet(),
        allowedAndroidPackages: Set<String> = emptySet(),
    ) : this(
        clock, InMemoryLifecycleStore(clock), LifecycleReceiptAuthenticator(receiptSecret), SecureValues(),
        rateLimitedSources, crashInjector, outboxStager, workloadAuthorizations,
        additionalAndroidOrigins, allowedAndroidPackages,
    )

    private val rateLimitedSources = rateLimitedSources.toSet()
    private val assertionVerifier = WebAuthnLifecycleAssertionVerifier(
        clock,
        additionalAndroidOrigins = additionalAndroidOrigins,
        allowedAndroidPackages = allowedAndroidPackages,
    )
    private val workloadAuthorizations = workloadAuthorizations.associateBy { it.credentialId }.also {
        require(it.size == workloadAuthorizations.size) { "duplicate lifecycle workload credential" }
    }

    private fun loadSnapshot(): LifecycleSnapshot = store.load(clock.instant())

    private fun saveSnapshot(snapshot: LifecycleSnapshot) = store.save(snapshot, clock.instant())

    internal fun authorizeInternalCommand(
        proof: WalletWorkloadProof,
        capability: LifecycleWorkloadCapability,
        resource: LifecycleAuthorizationResource,
        body: ByteArray,
    ) {
        val authorization = workloadAuthorizations[proof.credentialId]
            ?: throw LifecycleRejected(LifecycleRejection.UNAUTHENTICATED)
        if (proof.audience != EXPECTED_RECIPIENT_AUDIENCE || authorization.audience != proof.audience ||
            authorization.workloadId != proof.workloadId ||
            !proof.verifies(authorization.publicKey.toPublicKey(), capability.name, body, clock.instant())
        ) throw LifecycleRejected(LifecycleRejection.UNAUTHENTICATED)
        val target = when (resource) {
            is LifecycleAuthorizationResource.Unit -> authorizationTargetForUnit(resource.unitHandle)
            is LifecycleAuthorizationResource.TerminalCommand -> authorizationTargetForCommand(resource.commandId)
        }
        if (capability !in authorization.capabilities || authorization.accountHandle != target.accountHandle ||
            authorization.unitHandle != target.unitHandle
        ) throw LifecycleRejected(capability.rejection)
    }

    @Synchronized
    internal fun registerUnit(unit: LifecycleUnit) {
        val snapshot = loadSnapshot()
        val updated = snapshot.registerLifecycleUnit(unit)
        if (updated !== snapshot) saveSnapshot(updated)
    }

    @Synchronized
    internal fun registerActivatedUnit(unit: UnitRecord) {
        val snapshot = loadSnapshot()
        val updated = snapshot.registerActivated(unit)
        if (updated !== snapshot) saveSnapshot(updated)
    }

    @Synchronized
    fun issueChallenge(accountHandle: String, unitHandle: String, sourceHandle: String): LifecycleChallengeResult {
        var snapshot = loadSnapshot()
        val now = clock.instant()
        val bucket = lifecycleSourceBucket("challenge", sourceHandle)
        val recentAttempts = snapshot.sourceAttempts[bucket].orEmpty()
        if (sourceHandle in rateLimitedSources || recentAttempts.size >= SOURCE_ATTEMPT_LIMIT) {
            throw LifecycleRejected(LifecycleRejection.RATE_LIMITED)
        }
        val id = secureValues.id128()
        val challenge = secureValues.challenge256()
        val expires = now.plus(CHALLENGE_LIFETIME)
        snapshot = snapshot.copy(sourceAttempts = snapshot.sourceAttempts + (bucket to (recentAttempts + now)))
        val unit = snapshot.units[unitHandle]
        if (unit != null && unit.accountHandle == accountHandle) {
            val row = LifecycleChallenge(id, challenge, accountHandle, unitHandle, sourceHandle, expires)
            snapshot = snapshot.copy(challenges = snapshot.challenges + (id to row))
        }
        saveSnapshot(snapshot)
        return LifecycleChallengeResult(id, challenge, expires)
    }

    @Synchronized
    internal fun selfCareUnit(accountHandle: String): String? =
        loadSnapshot().units.values.firstOrNull { it.accountHandle == accountHandle && it.recoveryCredential != null }?.unitHandle

    @Synchronized
    internal fun selfCareUnits(accountHandle: String): Map<String, String> {
        val snapshot = loadSnapshot()
        return snapshot.units.values.filter { it.accountHandle == accountHandle }.associate { unit ->
            unit.unitHandle to snapshot.selfCareState(unit)
        }
    }

    private fun LifecycleSnapshot.selfCareState(unit: LifecycleUnit): String =
        if (unit.state != UnitState.REVOKED &&
            (userHolds.values.any { it.unitHandle == unit.unitHandle && it.releasedAt == null } ||
                riskHolds.values.any { it.unitHandle == unit.unitHandle && it.releasedAt == null })
        ) "HELD" else unit.state.name

    @Synchronized
    internal fun selfCareRecovery(accountHandle: String): WebAuthnCredential? = loadSnapshot().recoveryCredential(accountHandle)

    @Synchronized
    internal fun verifierUnitStates(references: Set<String>): Map<String, String> {
        val snapshot = loadSnapshot()
        return references.associateWith { reference ->
            when (snapshot.units[reference]?.let { snapshot.selfCareState(it) }) {
                "OPERATIONAL", "VALID" -> "ACTIVE"
                "HELD", "INSTALLED" -> "SUSPENDED"
                "REVOKED" -> "REVOKED"
                else -> "UNKNOWN"
            }
        }
    }

    @Synchronized
    internal fun confirmSelfCareAssertion(assertion: HolderAssertion) {
        saveSnapshot(authenticated(loadSnapshot(), assertion, accountScoped = true))
    }

    @Synchronized
    internal fun registerStatusSource(unitHandle: String, reference: StatusIndexRef) {
        var snapshot = loadSnapshot()
        require(reference.kind != StatusIndexKind.PROOF_OF_AGE_STATUS)
        requireAcceptsNewObligations(snapshot, unitHandle)
        snapshot = snapshot.copy(statusSources = snapshot.statusSources + (
            unitHandle to (snapshot.statusSources[unitHandle].orEmpty() + reference)
        ))
        saveSnapshot(snapshot)
    }

    @Synchronized
    internal fun registerIssuedStatus(unitHandle: String, wia: IssuedWia, ka: IssuedKa) {
        saveSnapshot(loadSnapshot().registerIssued(unitHandle, wia, ka))
    }

    @Synchronized
    internal fun requireIssuanceAllowed(unitHandle: String) {
        val snapshot = loadSnapshot()
        val unit = requireAcceptsNewObligations(snapshot, unitHandle)
        if (snapshot.selfCareState(unit) == "HELD") throw LifecycleRejected(LifecycleRejection.CONFLICTING_ACTION)
    }

    @Synchronized
    fun registerPoaAssociation(unitHandle: String, association: PoaStatusAssociation) {
        var snapshot = loadSnapshot()
        requireUnit(snapshot, unitHandle)
        val sources = snapshot.statusSources[unitHandle].orEmpty()
        if (association.wia !in sources || association.ka !in sources) {
            throw LifecycleRejected(LifecycleRejection.ASSOCIATION_INVALID)
        }
        val existing = snapshot.poaAssociations[unitHandle].orEmpty()
        existing.singleOrNull { it.associationId == association.associationId }?.let {
            if (it != association) throw LifecycleRejected(LifecycleRejection.CONFLICTING_ACTION)
            return
        }
        if (existing.any { it.canonicalBinding() == association.canonicalBinding() }) {
            throw LifecycleRejected(LifecycleRejection.ASSOCIATION_INVALID)
        }
        requireAcceptsNewObligations(snapshot, unitHandle)
        snapshot = snapshot.copy(poaAssociations = snapshot.poaAssociations + (unitHandle to (existing + association)))
        saveSnapshot(snapshot)
    }

    @Synchronized
    fun registerOpaqueCertificateHandle(unitHandle: String, opaqueCertificateHandle: String) {
        var snapshot = loadSnapshot()
        require(opaqueCertificateHandle.isNotBlank())
        requireUnit(snapshot, unitHandle)
        if (opaqueCertificateHandle in snapshot.certificateHandles[unitHandle].orEmpty()) return
        requireAcceptsNewObligations(snapshot, unitHandle)
        snapshot = snapshot.copy(certificateHandles = snapshot.certificateHandles + (
            unitHandle to (snapshot.certificateHandles[unitHandle].orEmpty() + opaqueCertificateHandle)
        ))
        saveSnapshot(snapshot)
    }

    @Synchronized
    fun applyUserRequestedHold(command: UserHoldCommand, accountScoped: Boolean = false): UserRequestedHold {
        var snapshot = authenticated(loadSnapshot(), command.assertion, accountScoped)
        if (accountScoped && snapshot.units[command.assertion.unitHandle]?.state == UnitState.REVOKED) {
            throw LifecycleRejected(LifecycleRejection.UNIT_TERMINAL)
        }
        snapshot.userHolds[command.holdId]?.let { existing ->
            if (existing.authenticatedRequestId != command.assertion.requestId) {
                throw LifecycleRejected(LifecycleRejection.CONFLICTING_ACTION)
            }
            saveSnapshot(snapshot)
            return existing
        }
        val hold = UserRequestedHold(
            command.holdId, command.assertion.unitHandle, command.assertion.requestId,
            command.assertion.challengeId, clock.instant(),
        )
        saveSnapshot(snapshot.copy(userHolds = snapshot.userHolds + (hold.holdId to hold)))
        return hold
    }

    @Synchronized
    fun applyEvidenceBasedRiskHold(command: RiskHoldCommand): EvidenceBasedRiskHold {
        var snapshot = loadSnapshot()
        require(command.evidenceReference.isNotBlank() && command.assessingAuthority.isNotBlank())
        snapshot.riskHolds[command.holdId]?.let { existing ->
            if (existing.unitHandle == command.unitHandle && existing.evidenceReference == command.evidenceReference &&
                existing.assessingAuthority == command.assessingAuthority
            ) return existing
            throw LifecycleRejected(LifecycleRejection.CONFLICTING_ACTION)
        }
        requireUnit(snapshot, command.unitHandle)
        val hold = EvidenceBasedRiskHold(
            command.holdId, command.unitHandle, command.evidenceReference, command.assessingAuthority, clock.instant(),
        )
        saveSnapshot(snapshot.copy(riskHolds = snapshot.riskHolds + (hold.holdId to hold)))
        return hold
    }

    @Synchronized
    fun terminalize(command: TerminalCommand, accountScoped: Boolean = false): TerminalResult {
        var snapshot = authenticated(loadSnapshot(), command.assertion, accountScoped)
        snapshot.terminal[command.commandId]?.let { existing ->
            if (existing.binding != command.binding || existing.unitHandle != command.assertion.unitHandle) {
                throw LifecycleRejected(LifecycleRejection.CONFLICTING_ACTION)
            }
            saveSnapshot(snapshot)
            return terminalResult(existing)
        }
        snapshot.pendingTerminal[command.commandId]?.let { pending ->
            if (pending.binding != command.binding || pending.unitHandle != command.assertion.unitHandle) {
                throw LifecycleRejected(LifecycleRejection.CONFLICTING_ACTION)
            }
        }
        val unit = requireUnit(snapshot, command.assertion.unitHandle)
        if (unit.state == UnitState.REVOKED) throw LifecycleRejected(LifecycleRejection.UNIT_TERMINAL)
        if (unit.state !in setOf(UnitState.INSTALLED, UnitState.OPERATIONAL, UnitState.VALID)) {
            throw LifecycleRejected(LifecycleRejection.CONFLICTING_ACTION)
        }
        val now = clock.instant()
        val expectedSources = snapshot.statusSources[unit.unitHandle].orEmpty().filterTo(linkedSetOf()) { now.isBefore(it.expiresAt) }
        val rows = expectedSources.sortedWith(statusComparator).map {
            StatusInvalidation(command.commandId, it, StatusValue.INVALID, now, now.plus(Duration.ofMinutes(15)))
        }
        val stagedRows = outboxStager.stage(rows.toList()).toList()
        val stagedRefs = stagedRows.map(StatusInvalidation::reference).toSet()
        if (stagedRefs != expectedSources || stagedRows.size != expectedSources.size) {
            val pending = TerminalResult(
                command.commandId, TerminalProgress.PENDING_RETRYABLE,
                (expectedSources - stagedRefs).sortedWith(statusComparator).mapTo(linkedSetOf()) { "MISSING_OUTBOX:${it.identity()}" },
                stagedRows, associatedPoa(snapshot, unit.unitHandle, expectedSources, now).sortedWith(statusComparator),
                emptyList(), unit.state,
            )
            saveSnapshot(snapshot.copy(pendingTerminal = snapshot.pendingTerminal + (
                command.commandId to PendingTerminalOperation(command.binding, unit.unitHandle, pending)
            )))
            return pending.detached()
        }
        val expectedPoa = associatedPoa(snapshot, unit.unitHandle, expectedSources, now)
        val certificateHandles = snapshot.certificateHandles[unit.unitHandle].orEmpty()
        val certificateRows = certificateHandles.sorted().map { CertificateRevocation(command.commandId, it, now) }
        crashInjector.cut(TerminalCrashPoint.BEFORE_UNIT_STATE)
        val revokedUnit = unit.copy(state = UnitState.REVOKED)
        crashInjector.cut(TerminalCrashPoint.AFTER_UNIT_STATE)
        val operation = TerminalOperation(
            command.commandId, command.binding, unit.unitHandle, command.assertion.requestId,
            expectedSources, stagedRows, expectedPoa, certificateHandles, certificateRows,
            notificationNextAttemptAt = now,
        )
        crashInjector.cut(TerminalCrashPoint.AFTER_SOURCE_OUTBOX)
        crashInjector.cut(TerminalCrashPoint.AFTER_NOTIFICATION_OUTBOX)
        val committed = snapshot.copy(
            units = snapshot.units + (unit.unitHandle to revokedUnit),
            terminal = snapshot.terminal + (command.commandId to operation),
            pendingTerminal = snapshot.pendingTerminal - command.commandId,
        )
        crashInjector.cut(TerminalCrashPoint.BEFORE_COMMIT)
        saveSnapshot(committed)
        return terminalResult(operation)
    }

    @Synchronized
    fun recordDownstreamReceipt(receipt: AuthenticatedDownstreamReceipt): TerminalResult {
        var snapshot = loadSnapshot()
        if (!receiptAuthenticator.verify(receipt) || receipt.observedAt.isAfter(clock.instant().plusSeconds(30))) {
            throw LifecycleRejected(LifecycleRejection.DOWNSTREAM_RECEIPT_INVALID)
        }
        val operation = snapshot.terminal[receipt.commandId]
            ?: throw LifecycleRejected(LifecycleRejection.DOWNSTREAM_RECEIPT_INVALID)
        val receiptBinding = Encoding.sha256Hex(receipt.authenticatedBytes())
        snapshot.downstreamReceipts[receipt.receiptId]?.let {
            if (it != receiptBinding) throw LifecycleRejected(LifecycleRejection.CONFLICTING_ACTION)
            return terminalResult(operation)
        }
        val updated = when (receipt.kind) {
            DownstreamReceiptKind.SOURCE_INVALIDATED -> {
                val ref = operation.expectedSources.singleOrNull { it.identity() == receipt.subject }
                    ?: throw LifecycleRejected(LifecycleRejection.DOWNSTREAM_RECEIPT_INVALID)
                operation.copy(acknowledgedSources = operation.acknowledgedSources + ref)
            }
            DownstreamReceiptKind.POA_INVALIDATED -> {
                val ref = operation.expectedPoa.singleOrNull { it.identity() == receipt.subject }
                    ?: throw LifecycleRejected(LifecycleRejection.DOWNSTREAM_RECEIPT_INVALID)
                operation.copy(acknowledgedPoa = operation.acknowledgedPoa + ref)
            }
            DownstreamReceiptKind.CERTIFICATE_REVOKED -> {
                if (receipt.subject !in operation.expectedCertificateHandles) {
                    throw LifecycleRejected(LifecycleRejection.DOWNSTREAM_RECEIPT_INVALID)
                }
                operation.copy(acknowledgedCertificateHandles = operation.acknowledgedCertificateHandles + receipt.subject)
            }
        }
        snapshot = snapshot.copy(
            terminal = snapshot.terminal + (receipt.commandId to updated),
            downstreamReceipts = snapshot.downstreamReceipts + (receipt.receiptId to receiptBinding),
        )
        saveSnapshot(snapshot)
        return terminalResult(updated)
    }

    @Synchronized
    fun recordReplacementReceipt(receipt: AuthenticatedReplacementReceipt) {
        val snapshot = loadSnapshot()
        if (!receiptAuthenticator.verify(receipt) || receipt.issuer != PID_ISSUER ||
            receipt.replacementBinding?.matches(Regex("^[0-9a-f]{64}$")) != true ||
            receipt.pidReissuanceReference.isBlank() || receipt.wia.kind != StatusIndexKind.WIA_CLIENT_STATUS ||
            receipt.kas.isEmpty() || receipt.kas.any { it.kind != StatusIndexKind.KA_KEY_STORAGE_STATUS } ||
            receipt.kas.distinctBy(StatusIndexRef::identity).size != receipt.kas.size ||
            !clock.instant().isBefore(receipt.wia.expiresAt) || receipt.kas.any { !clock.instant().isBefore(it.expiresAt) } ||
            receipt.observedAt.isAfter(clock.instant().plusSeconds(30)) ||
            receipt.observedAt.isBefore(clock.instant().minus(REPLACEMENT_RECEIPT_MAX_AGE)) ||
            receipt.approvedKeys.isEmpty() || receipt.approvedAttestations.isEmpty() ||
            receipt.approvedAttestations.any { attestation -> receipt.approvedKeys.none { it.handle == attestation.keyHandle } }
        ) throw LifecycleRejected(LifecycleRejection.DOWNSTREAM_RECEIPT_INVALID)
        val evidence = ReplacementEvidence(
            receipt.receiptId, receipt.accountHandle, receipt.predecessorUnitHandle, receipt.successorUnitHandle,
            receipt.issuer, receipt.pidReissuanceReference, receipt.wia, receipt.kas,
            receipt.approvedKeys, receipt.approvedAttestations, receipt.observedAt, receipt.replacementBinding,
        )
        snapshot.replacementEvidence[receipt.receiptId]?.let {
            if (it.copy(spentBy = null) != evidence) throw LifecycleRejected(LifecycleRejection.CONFLICTING_ACTION)
            return
        }
        saveSnapshot(snapshot.copy(replacementEvidence = snapshot.replacementEvidence + (receipt.receiptId to evidence)))
    }

    @Synchronized
    fun admitSuccessor(command: ReplacementBootstrap): ReplacementResult {
        val snapshot = authenticated(loadSnapshot(), command.assertion)
        val predecessor = requireUnit(snapshot, command.predecessorUnitHandle)
        if (predecessor.accountHandle != command.accountHandle || command.assertion.unitHandle != predecessor.unitHandle) {
            throw LifecycleRejected(LifecycleRejection.WRONG_ACCOUNT)
        }
        val activeProjectHold = snapshot.userHolds.values.any { it.unitHandle == predecessor.unitHandle && it.releasedAt == null } ||
            snapshot.riskHolds.values.any { it.unitHandle == predecessor.unitHandle && it.releasedAt == null }
        if (!activeProjectHold) throw LifecycleRejected(LifecycleRejection.PROJECT_HOLD_REQUIRED)
        if (snapshot.terminal.values.none { it.unitHandle == predecessor.unitHandle && it.progress() == TerminalProgress.COMPLETE }) {
            throw LifecycleRejected(LifecycleRejection.TERMINALIZATION_INCOMPLETE)
        }
        if (command.successorUnitHandle == predecessor.unitHandle || command.successorDeviceHandle == predecessor.deviceHandle) {
            throw LifecycleRejected(LifecycleRejection.SAME_UNIT_OR_DEVICE)
        }
        val evidence = snapshot.replacementEvidence[command.bootstrapReceiptId]
            ?: throw LifecycleRejected(LifecycleRejection.REPLACEMENT_NOT_ACCOUNT_APPROVED)
        if (evidence.accountHandle != command.accountHandle || evidence.predecessorUnitHandle != predecessor.unitHandle ||
            evidence.successorUnitHandle != command.successorUnitHandle ||
            evidence.approvedKeys != command.keys || evidence.approvedAttestations != command.attestations ||
            evidence.replacementBinding != command.recoveryBinding() || command.recoveryCredential.signCount != 0L
        ) throw LifecycleRejected(LifecycleRejection.REPLACEMENT_NOT_ACCOUNT_APPROVED)
        snapshot.replacements[command.replacementId]?.let {
            if (evidence.spentBy != command.replacementId || it.predecessorUnitHandle != command.predecessorUnitHandle ||
                it.successorUnitHandle != command.successorUnitHandle
            ) throw LifecycleRejected(LifecycleRejection.CONFLICTING_ACTION)
            saveSnapshot(snapshot)
            return it
        }
        val now = clock.instant()
        if (evidence.spentBy != null || command.successorUnitHandle in snapshot.units ||
            evidence.observedAt.isBefore(now.minus(REPLACEMENT_RECEIPT_MAX_AGE)) ||
            !now.isBefore(evidence.wia.expiresAt) || evidence.kas.any { !now.isBefore(it.expiresAt) }
        ) throw LifecycleRejected(LifecycleRejection.REPLACEMENT_NOT_FRESH)
        command.recoveryCredential.publicKey.requireValid("WUA_RECOVERY_ENROLLMENT_REQUIRED")
        command.keys.forEach { key ->
            val parsed = Json.parse(key.publicJwk) as? JsonValue.Object
                ?: throw LifecycleRejected(LifecycleRejection.REPLACEMENT_NOT_ACCOUNT_APPROVED)
            if (parsed.fields.keys != setOf("crv", "kty", "x", "y") || parsed.string("crv") != "P-256" ||
                parsed.string("kty") != "EC" || Json.canonical(parsed) != key.publicJwk
            ) throw LifecycleRejected(LifecycleRejection.REPLACEMENT_NOT_ACCOUNT_APPROVED)
            P256PublicJwk(parsed.string("x"), parsed.string("y")).requireValid("WUA_RECOVERY_ENROLLMENT_REQUIRED")
        }
        val oldSources = snapshot.statusSources[predecessor.unitHandle].orEmpty()
        if (command.keys.isEmpty() || command.attestations.isEmpty() ||
            command.attestations.any { a -> command.keys.none { it.handle == a.keyHandle } } ||
            predecessor.recoveryCredential == null || command.recoveryCredential.credentialId == predecessor.recoveryCredential.credentialId ||
            command.recoveryCredential.publicKey == predecessor.recoveryCredential.publicKey ||
            command.keys.any { k -> predecessor.keys.any { it.handle == k.handle || it.publicJwk == k.publicJwk } } ||
            command.attestations.any { a -> predecessor.attestations.any { it.reference == a.reference } } ||
            evidence.wia in oldSources || evidence.kas.any { it in oldSources }
        ) throw LifecycleRejected(LifecycleRejection.REPLACEMENT_NOT_FRESH)
        val successor = LifecycleUnit(
            command.accountHandle, command.successorUnitHandle, command.successorDeviceHandle, UnitState.INSTALLED,
            command.keys, command.attestations, command.recoveryCredential,
        )
        val result = ReplacementResult(command.replacementId, predecessor.unitHandle, successor.unitHandle, successor.state)
        saveSnapshot(snapshot.copy(
            units = snapshot.units + (successor.unitHandle to successor),
            statusSources = snapshot.statusSources + (successor.unitHandle to (setOf(evidence.wia) + evidence.kas)),
            replacements = snapshot.replacements + (command.replacementId to result),
            replacementEvidence = snapshot.replacementEvidence + (evidence.receiptId to evidence.copy(spentBy = command.replacementId)),
        ))
        return result
    }

    @Synchronized
    fun deliverNotification(commandId: String, sink: SyntheticNotificationSink): NotificationResult {
        var snapshot = loadSnapshot()
        if (sink.endpoint != SYNTHETIC_MAILBOX_ENDPOINT || sink.boundary != SYNTHETIC_NOTIFICATION_BOUNDARY) {
            throw LifecycleRejected(LifecycleRejection.NOTIFICATION_DESTINATION_INVALID)
        }
        val operation = snapshot.terminal[commandId] ?: throw LifecycleRejected(LifecycleRejection.CONFLICTING_ACTION)
        if (operation.notification == NotificationDelivery.DELIVERED || operation.notificationDeletedAt != null) {
            return NotificationResult(commandId, operation.progress(), operation.notification)
        }
        val now = clock.instant()
        if (now.isBefore(operation.notificationNextAttemptAt)) {
            return NotificationResult(commandId, operation.progress(), operation.notification)
        }
        val attempt = operation.notificationAttempts
        val delivered = runCatching {
            sink.deliver(notificationDestination(operation), REVOCATION_NOTIFICATION_TEMPLATE, oneTimeNotificationReference(operation))
        }.getOrDefault(false)
        val updated = if (delivered) {
            operation.copy(
                notification = NotificationDelivery.DELIVERED,
                notificationAttempts = attempt + 1,
                notificationDeletedAt = now,
            )
        } else if (attempt + 1 >= NOTIFICATION_RETRY_SECONDS.size) {
            operation.copy(notification = NotificationDelivery.FAILED_FINAL, notificationAttempts = attempt + 1)
        } else {
            operation.copy(
                notification = NotificationDelivery.FAILED_RETRYABLE,
                notificationAttempts = attempt + 1,
                notificationNextAttemptAt = now.plusSeconds(NOTIFICATION_RETRY_SECONDS[attempt + 1]),
            )
        }
        saveSnapshot(snapshot.copy(terminal = snapshot.terminal + (commandId to updated)))
        return NotificationResult(commandId, updated.progress(), updated.notification)
    }

    @Synchronized
    fun notificationStatus(commandId: String): NotificationResult {
        val operation = loadSnapshot().terminal[commandId]
            ?: throw LifecycleRejected(LifecycleRejection.CONFLICTING_ACTION)
        return NotificationResult(commandId, operation.progress(), operation.notification)
    }

    @Synchronized
    internal fun queuedNotificationCommandIds(): List<String> = loadSnapshot().terminal.values.asSequence()
        .filter { it.notificationDeletedAt == null && it.notification !in setOf(NotificationDelivery.DELIVERED, NotificationDelivery.EXPIRED) }
        .map(TerminalOperation::commandId)
        .sorted()
        .toList()

    @Synchronized
    fun terminalStatus(commandId: String): TerminalResult {
        val snapshot = loadSnapshot()
        return snapshot.terminal[commandId]?.let(::terminalResult)
            ?: snapshot.pendingTerminal[commandId]?.result?.detached()
            ?: throw LifecycleRejected(LifecycleRejection.CONFLICTING_ACTION)
    }

    @Synchronized fun unit(unitHandle: String): LifecycleUnit? = loadSnapshot().units[unitHandle]?.copy()
    @Synchronized fun userHold(holdId: String): UserRequestedHold? = loadSnapshot().userHolds[holdId]
    @Synchronized fun riskHold(holdId: String): EvidenceBasedRiskHold? = loadSnapshot().riskHolds[holdId]

    @Synchronized
    internal fun authorizationTargetForUnit(unitHandle: String): LifecycleAuthorizationTarget {
        val unit = requireUnit(loadSnapshot(), unitHandle)
        return LifecycleAuthorizationTarget(unit.accountHandle, unit.unitHandle)
    }

    @Synchronized
    internal fun authorizationTargetForCommand(commandId: String): LifecycleAuthorizationTarget {
        val snapshot = loadSnapshot()
        val operation = snapshot.terminal[commandId]
            ?: throw LifecycleRejected(LifecycleRejection.CONFLICTING_ACTION)
        val unit = requireUnit(snapshot, operation.unitHandle)
        return LifecycleAuthorizationTarget(unit.accountHandle, unit.unitHandle)
    }

    private fun authenticated(
        snapshot: LifecycleSnapshot,
        assertion: HolderAssertion,
        accountScoped: Boolean = false,
    ): LifecycleSnapshot {
        if (assertion.sourceHandle in rateLimitedSources) throw LifecycleRejected(LifecycleRejection.RATE_LIMITED)
        val now = clock.instant()
        if (snapshot.units.values.none { it.accountHandle == assertion.accountHandle }) {
            val bucket = lifecycleSourceBucket("unknown", assertion.sourceHandle)
            val recent = snapshot.sourceAttempts[bucket].orEmpty()
            if (recent.size >= SOURCE_ATTEMPT_LIMIT) throw LifecycleRejected(LifecycleRejection.RATE_LIMITED)
            saveSnapshot(snapshot.copy(sourceAttempts = snapshot.sourceAttempts + (bucket to (recent + now))))
            throw LifecycleRejected(LifecycleRejection.WRONG_ACCOUNT)
        }
        if (snapshot.accountLockedUntil[assertion.accountHandle]?.isAfter(now) == true) {
            throw LifecycleRejected(LifecycleRejection.RATE_LIMITED)
        }
        val unit = snapshot.units[assertion.unitHandle]
            ?: rejectAuthentication(snapshot, assertion.accountHandle, LifecycleRejection.WRONG_ACCOUNT)
        if (unit.accountHandle != assertion.accountHandle) {
            rejectAuthentication(snapshot, assertion.accountHandle, LifecycleRejection.WRONG_ACCOUNT)
        }
        val credential = (if (accountScoped) snapshot.recoveryCredential(assertion.accountHandle, assertion.credentialId)
            else unit.recoveryCredential)
            ?: rejectAuthentication(snapshot, assertion.accountHandle, LifecycleRejection.FACTOR_UNAVAILABLE)
        if (credential.credentialId != assertion.credentialId) {
            rejectAuthentication(snapshot, assertion.accountHandle, LifecycleRejection.UNAUTHENTICATED)
        }
        val challenge = snapshot.challenges[assertion.challengeId]
            ?: rejectAuthentication(snapshot, assertion.accountHandle, LifecycleRejection.UNAUTHENTICATED)
        if (challenge.used) throw LifecycleRejected(LifecycleRejection.REPLAYED)
        if (challenge.accountHandle != assertion.accountHandle || challenge.unitHandle != assertion.unitHandle) {
            rejectAuthentication(snapshot, assertion.accountHandle, LifecycleRejection.WRONG_ACCOUNT)
        }
        if (challenge.sourceHandle != assertion.sourceHandle) {
            rejectAuthentication(snapshot, assertion.accountHandle, LifecycleRejection.UNAUTHENTICATED)
        }
        val signCount = try {
            assertionVerifier.verify(
                challenge, credential, assertion.clientDataJson, assertion.authenticatorData, assertion.signature,
                allowBrowserExtension = accountScoped,
            )
        } catch (_: RuntimeException) {
            rejectAuthentication(snapshot, assertion.accountHandle, LifecycleRejection.UNAUTHENTICATED)
        } catch (_: GeneralSecurityException) {
            rejectAuthentication(snapshot, assertion.accountHandle, LifecycleRejection.UNAUTHENTICATED)
        }
        val updatedCredential = credential.copy(signCount = signCount)
        return snapshot.copy(
            challenges = snapshot.challenges + (challenge.challengeId to challenge.copy(used = true)),
            units = snapshot.units.mapValues { (_, related) ->
                if (related.accountHandle == unit.accountHandle && related.recoveryCredential?.credentialId == credential.credentialId) {
                    related.copy(recoveryCredential = updatedCredential)
                } else related
            },
            accountFailures = snapshot.accountFailures - assertion.accountHandle,
            accountLockedUntil = snapshot.accountLockedUntil - assertion.accountHandle,
        )
    }

    private fun rejectAuthentication(
        snapshot: LifecycleSnapshot,
        accountHandle: String,
        reason: LifecycleRejection,
    ): Nothing {
        val now = clock.instant()
        val failures = snapshot.accountFailures[accountHandle].orEmpty()
            .filter { it.isAfter(now.minus(ACCOUNT_FAILURE_WINDOW)) } + now
        val locked = if (failures.size >= ACCOUNT_FAILURE_LIMIT) {
            snapshot.accountLockedUntil + (accountHandle to now.plus(ACCOUNT_LOCKOUT))
        } else snapshot.accountLockedUntil
        saveSnapshot(snapshot.copy(
            accountFailures = snapshot.accountFailures + (accountHandle to failures),
            accountLockedUntil = locked,
        ))
        throw LifecycleRejected(reason)
    }

    private fun associatedPoa(
        snapshot: LifecycleSnapshot,
        unitHandle: String,
        sources: Set<StatusIndexRef>,
        now: Instant,
    ): Set<StatusIndexRef> = snapshot.poaAssociations[unitHandle].orEmpty().asSequence()
        .filter { it.wia in sources || it.ka in sources }
        .flatMap { it.poa.asSequence() }
        .filter { now.isBefore(it.expiresAt) }
        .toCollection(linkedSetOf())

    private fun terminalResult(operation: TerminalOperation): TerminalResult {
        val pending = linkedSetOf<String>()
        (operation.expectedSources - operation.acknowledgedSources).sortedWith(statusComparator).forEach {
            pending += "SOURCE_PENDING:${it.identity()}"
        }
        (operation.expectedPoa - operation.acknowledgedPoa).sortedWith(statusComparator).forEach {
            pending += "POA_CASCADE_PENDING:${it.identity()}"
        }
        (operation.expectedCertificateHandles - operation.acknowledgedCertificateHandles).sorted().forEach {
            pending += "CERTIFICATE_REVOCATION_PENDING:$it"
        }
        return TerminalResult(
            operation.commandId, operation.progress(), pending, operation.outbox.toList(),
            operation.expectedPoa.sortedWith(statusComparator), operation.certificateOutbox.toList(), UnitState.REVOKED,
        )
    }

    private fun requireUnit(snapshot: LifecycleSnapshot, unitHandle: String): LifecycleUnit = snapshot.units[unitHandle]
        ?: throw LifecycleRejected(LifecycleRejection.WRONG_ACCOUNT)

    private fun requireAcceptsNewObligations(snapshot: LifecycleSnapshot, unitHandle: String): LifecycleUnit =
        requireUnit(snapshot, unitHandle).also {
            if (it.state == UnitState.REVOKED) throw LifecycleRejected(LifecycleRejection.UNIT_TERMINAL)
        }

    private fun notificationDestination(operation: TerminalOperation): String =
        Encoding.sha256Hex("destination:${operation.commandId}:${operation.unitHandle}".toByteArray()).take(32)
    private fun oneTimeNotificationReference(operation: TerminalOperation): String =
        Encoding.sha256Hex("verification:${operation.commandId}:${operation.unitHandle}".toByteArray()).take(32)

    companion object {
        const val REVOCATION_NOTIFICATION_TEMPLATE = "UNIT_REVOKED_BG_EN_V1"
        const val SYNTHETIC_NOTIFICATION_BOUNDARY = "synthetic-notification-sink-v1"
        val SYNTHETIC_MAILBOX_ENDPOINT: URI = URI("https://mailbox.bg-open-wallet.test")
        val CHALLENGE_LIFETIME: Duration = Duration.ofMinutes(5)
        val SOURCE_WINDOW: Duration = Duration.ofMinutes(15)
        const val SOURCE_ATTEMPT_LIMIT = 20
        val ACCOUNT_FAILURE_WINDOW: Duration = Duration.ofMinutes(15)
        const val ACCOUNT_FAILURE_LIMIT = 5
        val ACCOUNT_LOCKOUT: Duration = Duration.ofMinutes(30)
        val REPLACEMENT_RECEIPT_MAX_AGE: Duration = Duration.ofMinutes(5)
        val NOTIFICATION_RETRY_SECONDS = listOf(0L, 60L, 300L, 900L, 3600L)
        const val PID_ISSUER = "https://pid.bg-open-wallet.test"
        const val WORKLOAD_PROOF_DOMAIN = "BGOW_WP_LIFECYCLE_WORKLOAD_V1"
        const val EXPECTED_RECIPIENT_AUDIENCE = "https://wallet-provider.bg-open-wallet.test"
    }
}

internal class WebAuthnLifecycleAssertionVerifier(
    private val clock: Clock,
    private val rpId: String = "selfcare.bg-open-wallet.test",
    private val origin: String = "https://selfcare.bg-open-wallet.test",
    private val additionalAndroidOrigins: Set<String> = emptySet(),
    private val allowedAndroidPackages: Set<String> = emptySet(),
) {
    fun verify(
        challenge: LifecycleChallenge,
        credential: WebAuthnCredential,
        clientDataJson: ByteArray,
        authenticatorData: ByteArray,
        signature: ByteArray,
        allowBrowserExtension: Boolean = false,
        requiredOrigin: String? = null,
    ): Long {
        val clientBytes = clientDataJson.copyOf()
        val authBytes = authenticatorData.copyOf()
        val signatureBytes = signature.copyOf()
        require(clock.instant().isBefore(challenge.expiresAt))
        val client = Json.parse(clientBytes.toString(StandardCharsets.UTF_8)) as? JsonValue.Object ?: error("client")
        require(client.hasWebAuthnClientData(allowBrowserExtension, additionalAndroidOrigins.isNotEmpty()))
        require(client.string("type") == "webauthn.get")
        require(client.string("challenge") == challenge.challenge)
        require(client.verifyWebAuthnOrigin(origin, additionalAndroidOrigins, allowedAndroidPackages))
        if (requiredOrigin != null) require(client.string("origin") == requiredOrigin)
        require(authBytes.size == 37)
        require(Encoding.constantTimeEqual(Encoding.sha256(rpId.toByteArray(StandardCharsets.UTF_8)), authBytes.copyOfRange(0, 32)))
        val flags = authBytes[32].toInt() and 0xff
        require(flags and 0x01 != 0 && flags and 0x04 != 0)
        val signCount = ByteBuffer.wrap(authBytes, 33, 4).int.toLong() and 0xffffffffL
        require(credential.signCount == 0L || signCount > credential.signCount)
        requireSignatureDer(signatureBytes)
        val verified = try {
            val verifier = Signature.getInstance("SHA256withECDSA")
            verifier.initVerify(publicKey(credential.publicKey))
            verifier.update(authBytes + Encoding.sha256(clientBytes))
            verifier.verify(signatureBytes)
        } catch (failure: GeneralSecurityException) {
            throw IllegalArgumentException("invalid WebAuthn signature", failure)
        }
        require(verified)
        return signCount
    }

    private fun publicKey(jwk: P256PublicJwk) = KeyFactory.getInstance("EC").generatePublic(
        ECPublicKeySpec(
            ECPoint(
                java.math.BigInteger(1, Encoding.decodeBase64Url(jwk.x)),
                java.math.BigInteger(1, Encoding.decodeBase64Url(jwk.y)),
            ),
            AlgorithmParameters.getInstance("EC").run {
                init(ECGenParameterSpec("secp256r1"))
                getParameterSpec(java.security.spec.ECParameterSpec::class.java)
            },
        ),
    )
}

internal val statusComparator = compareBy<StatusIndexRef>({ it.kind.name }, { it.uri }, { it.index })
internal fun StatusIndexRef.identity(): String = "${kind.name}:$uri#$index"
private fun TerminalResult.detached() = copy(
    pendingReasons = pendingReasons.toSet(), sourceOutbox = sourceOutbox.toList(),
    associatedPoa = associatedPoa.toList(), certificateOutbox = certificateOutbox.toList(),
)
