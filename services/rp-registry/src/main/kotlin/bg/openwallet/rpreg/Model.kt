package bg.openwallet.rpreg

import java.time.Instant

enum class PublicLifecycle { REGISTERED, SUSPENDED, CANCELLED, UNREGISTERED, PENDING_ACTIVATION }

enum class LookupKind { RIGHTS_TS7, DPA_REPORT_TS8 }

enum class RetrievalRestriction { CREDENTIALS, COOKIES, QUERY, FRAGMENT, REDIRECT, BUSINESS_IDENTIFIER }

enum class RefusalCode {
    WRONG_BODY,
    WRONG_METHOD,
    WRONG_CONTENT_TYPE,
    WRONG_ACCEPT,
    WRONG_ORIGIN,
    REQUEST_CREDENTIALS_PROHIBITED,
    WRONG_RP,
    WRONG_POLICY,
    WRONG_CERTIFICATE_BINDING,
    RP_REVOKED,
    INVALID_TRANSITION,
    IDEMPOTENCY_CONFLICT,
    MISSING_APPROVAL,
    INVALID_APPROVAL,
    APPROVAL_ROLE_CONFLATION,
    LOOKUP_NOT_AUTHORIZED,
    REQUESTED_ATTRIBUTE_NOT_ALLOWED,
    REQUESTED_PREDICATE_NOT_ALLOWED,
    RAW_FOR_DERIVED_PROHIBITED,
    IDENTITY_POLICY_MISMATCH,
    PSEUDONYM_NOT_REGISTERED,
    REQUEST_LAWFUL_BASIS_PROHIBITED,
    ROUTE_ABSENT,
    SIGNER_UNAVAILABLE,
    RECOVERY_CHAIN_INVALID,
}

class RegistryRefusal(val code: RefusalCode, cause: Throwable? = null) : RuntimeException(code.name, cause)

data class Recipient(val id: String, val nameBg: String, val nameEn: String)

/** Immutable copy boundary for the canon-parsed RP record. */
class CanonicalRpRecord(fields: Map<String, Any>) {
    private val stored: Map<String, Any> = deepCopyMap(fields)
    val fields: Map<String, Any> get() = deepCopyMap(stored)
    val useCaseId: String get() = string("use_case_id")
    val rpId: String get() = string("rp_id")
    val channel: String get() = string("channel")
    val intendedUse: String get() = string("intended_use")
    val serviceId: String get() = string("service_id")
    val serviceInstanceId: String get() = string("service_instance_id")
    val policyVersion: String get() = string("policy_version")
    val audience: String get() = string("audience")
    val credentialFormat: String get() = string("credential_format")
    val identityRequired: Boolean get() = stored.getValue("identity_required") as Boolean
    val lawfulBasis: String get() = string("lawful_basis")
    val lawfulBasisSource: String get() = string("lawful_basis_source")
    val status: PublicLifecycle get() = PublicLifecycle.valueOf(string("status"))
    val allowedAttributes: List<String> get() = strings("allowed_attributes")
    val derivedClaimOnly: Boolean get() = stored["derived_claim_only"] as? Boolean ?: false
    val supportUri: String get() = string("support_uri")
    val rightsUri: String get() = string("rights_uri")
    val dpaReportUri: String get() = string("dpa_report_uri")

    private fun string(name: String): String = stored.getValue(name) as String
    @Suppress("UNCHECKED_CAST")
    private fun strings(name: String): List<String> = (stored.getValue(name) as List<String>).toList()

    companion object {
        private fun deepCopyMap(source: Map<String, Any>): Map<String, Any> = source.entries
            .associateTo(linkedMapOf()) { (key, value) -> key to deepCopy(value) }

        private fun deepCopy(value: Any): Any = when (value) {
            is ByteArray -> value.copyOf()
            is Map<*, *> -> value.entries.associateTo(linkedMapOf()) { (key, item) ->
                require(key is String && item != null)
                key to deepCopy(item)
            }
            is List<*> -> value.map { item -> requireNotNull(item); deepCopy(item) }
            is String, is Boolean, is Int, is Long -> value
            else -> error("unsupported immutable record value: ${value::class.qualifiedName}")
        }
    }
}

data class RunContext(
    val profileId: String,
    val runId: String,
    val runStart: Instant,
    val teardown: Instant,
)

class AccessArtifact(
    val useCaseId: String,
    leafDer: ByteArray,
    rootDer: ByteArray,
    crlDer: ByteArray,
    val reference: bg.openwallet.adapters.rpaccessca.AccessCertificateReference,
    val crlSha256: String,
    val crlThisUpdate: Instant,
    val crlNextUpdate: Instant,
    val status: String,
) {
    private val storedLeaf = leafDer.copyOf()
    private val storedRoot = rootDer.copyOf()
    private val storedCrl = crlDer.copyOf()
    fun leafDer(): ByteArray = storedLeaf.copyOf()
    fun rootDer(): ByteArray = storedRoot.copyOf()
    fun crlDer(): ByteArray = storedCrl.copyOf()
}

class ExactBytes(bytes: ByteArray) {
    private val stored = bytes.copyOf()
    fun bytes(): ByteArray = stored.copyOf()
    override fun equals(other: Any?): Boolean = other is ExactBytes && stored.contentEquals(other.stored)
    override fun hashCode(): Int = stored.contentHashCode()
}

data class ProjectionHead(
    val sequence: Long,
    val issuedAt: Instant,
    val expiresAt: Instant,
    val compact: ExactBytes,
    val decisionPayload: ExactBytes,
)

data class ProjectionNamespace(
    val artifactId: String,
    val profileId: String,
    val runId: String,
)

data class LifecycleChangeRecord(
    val requestIdDigest: String,
    val idempotencyKeyDigest: String,
    val requestBodyDigest: String,
    val useCaseId: String,
    val priorStatus: PublicLifecycle,
    val targetStatus: PublicLifecycle,
    val effectiveAt: Instant,
    val makerKeyId: String,
    val makerApprovalDigest: String,
    val checkerKeyId: String,
    val checkerApprovalDigest: String,
    val projectionSequence: Long,
    val compactJwsSha256: String,
    val recordAuthenticationDigest: String,
    val auditEvidenceDigest: String,
    val auditClosureEnvelope: ExactBytes,
)

data class PersistedRegistry(
    val statuses: Map<String, PublicLifecycle>,
    val projections: List<ExactBytes>,
)

data class PersistedSecurityAudit(val lifecycleChanges: List<LifecycleChangeRecord>)

/** Registration status and public projections only; security audit is not part of this store. */
interface RegistryPersistence {
    fun loadRegistry(namespace: ProjectionNamespace): PersistedRegistry?

    fun compareAndSwapRegistry(
        namespace: ProjectionNamespace,
        expectedPriorDigest: String?,
        expectedRegistry: PersistedRegistry?,
        nextRegistry: PersistedRegistry,
    ): Boolean
}

/** Canonical separate protected, payload-free security-audit store. */
interface ProtectedSecurityAuditStore {
    fun loadAudit(namespace: ProjectionNamespace): PersistedSecurityAudit?

    /**
     * Appends/replaces only from the exact expected protected-audit state. The
     * deployed contract is the authenticated CTR-037 OPS-OBS boundary, not the
     * registry persistence credential or backing store.
     */
    fun compareAndSwapAudit(
        namespace: ProjectionNamespace,
        expectedAudit: PersistedSecurityAudit?,
        nextAudit: PersistedSecurityAudit,
    ): Boolean
}

/**
 * Write-ahead intent for one commit spanning the protected audit store and the
 * registry store. Each commit appends exactly one projection and at most one
 * lifecycle change; [priorAuditCount] is null when the protected audit did not
 * yet exist. Startup and conflict recovery deterministically roll an intent
 * forward (or discard one that was never applied), so a crash between the two
 * store writes can never leave a cross-store partial commit.
 */
data class PendingRegistryCommit(
    val priorProjectionCount: Int,
    val priorProjectionDigest: String?,
    val nextStatuses: Map<String, PublicLifecycle>,
    val appendedProjection: ExactBytes,
    val priorAuditCount: Int?,
    val appendedChange: LifecycleChangeRecord?,
) {
    init {
        require(priorProjectionCount >= 0 && (priorProjectionCount == 0) == (priorProjectionDigest == null))
        require(priorAuditCount == null || priorAuditCount >= 0)
    }

    /** True when the protected audit must change for this commit. */
    val hasAuditDelta: Boolean get() = priorAuditCount == null || appendedChange != null
}

/** Durable single-slot commit journal; at most one intent exists per namespace. */
interface RegistryCommitJournal {
    fun loadIntent(namespace: ProjectionNamespace): PendingRegistryCommit?

    /** Records [intent] only when no other intent is pending; false signals a concurrent commit. */
    fun beginIntent(namespace: ProjectionNamespace, intent: PendingRegistryCommit): Boolean

    /** Removes the pending intent only when it is exactly [intent]. */
    fun clearIntent(namespace: ProjectionNamespace, intent: PendingRegistryCommit): Boolean
}

class InMemoryRegistryCommitJournal : RegistryCommitJournal {
    private var namespace: ProjectionNamespace? = null
    private var pending: PendingRegistryCommit? = null

    @Synchronized override fun loadIntent(namespace: ProjectionNamespace): PendingRegistryCommit? {
        check(this.namespace == null || this.namespace == namespace) { "journal namespace mismatch" }
        return pending
    }

    @Synchronized override fun beginIntent(namespace: ProjectionNamespace, intent: PendingRegistryCommit): Boolean {
        if (this.namespace != null && this.namespace != namespace) return false
        if (pending != null) return false
        this.namespace = namespace
        pending = intent
        return true
    }

    @Synchronized override fun clearIntent(namespace: ProjectionNamespace, intent: PendingRegistryCommit): Boolean {
        if (this.namespace != namespace || pending != intent) return false
        pending = null
        return true
    }
}

class InMemoryRegistryPersistence : RegistryPersistence {
    private var namespace: ProjectionNamespace? = null
    @Volatile private var registryState: PersistedRegistry? = null

    @Synchronized override fun loadRegistry(namespace: ProjectionNamespace): PersistedRegistry? {
        check(this.namespace == null || this.namespace == namespace) { "registry namespace mismatch" }
        return registryState?.copied()
    }

    @Synchronized override fun compareAndSwapRegistry(
        namespace: ProjectionNamespace,
        expectedPriorDigest: String?,
        expectedRegistry: PersistedRegistry?,
        nextRegistry: PersistedRegistry,
    ): Boolean {
        if (this.namespace != null && this.namespace != namespace) return false
        val current = registryState
        val currentDigest = current?.projections?.lastOrNull()?.bytes()?.let(::sha256Hex)
        if (currentDigest != expectedPriorDigest || current != expectedRegistry) return false
        this.namespace = namespace
        registryState = nextRegistry.copied()
        return true
    }

    private fun PersistedRegistry.copied() = PersistedRegistry(
        statuses.toMap(), projections.map { ExactBytes(it.bytes()) },
    )

}

class InMemoryProtectedSecurityAuditStore : ProtectedSecurityAuditStore {
    private var namespace: ProjectionNamespace? = null
    @Volatile private var auditState: PersistedSecurityAudit? = null

    @Synchronized override fun loadAudit(namespace: ProjectionNamespace): PersistedSecurityAudit? {
        check(this.namespace == null || this.namespace == namespace) { "audit namespace mismatch" }
        return auditState?.copied()
    }

    @Synchronized override fun compareAndSwapAudit(
        namespace: ProjectionNamespace,
        expectedAudit: PersistedSecurityAudit?,
        nextAudit: PersistedSecurityAudit,
    ): Boolean {
        if (this.namespace != null && this.namespace != namespace) return false
        if (auditState != expectedAudit) return false
        require(nextAudit.lifecycleChanges.size >= (auditState?.lifecycleChanges?.size ?: 0)) {
            "protected security audit is append-only"
        }
        require(nextAudit.lifecycleChanges.take(auditState?.lifecycleChanges?.size ?: 0) == auditState?.lifecycleChanges.orEmpty()) {
            "protected security audit prefix cannot be replaced"
        }
        this.namespace = namespace
        auditState = nextAudit.copied()
        return true
    }

    private fun PersistedSecurityAudit.copied() = PersistedSecurityAudit(lifecycleChanges.toList())
}
