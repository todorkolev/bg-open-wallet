package bg.openwallet.integration.recoverymigrationincidents

import bg.openwallet.androidwallet.HandoffChannel
import bg.openwallet.androidwallet.HandoffPurpose
import bg.openwallet.androidwallet.HandoffTransportState
import bg.openwallet.androidwallet.PurposeBoundHandoffPolicy
import bg.openwallet.androidwallet.PurposeBoundHandoffReceipt
import bg.openwallet.androidwallet.PurposeBoundHandoffRequest
import bg.openwallet.androidwallet.RightsRequestDisposition
import bg.openwallet.androidwallet.RightsRequestReceipt
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.time.Duration
import java.time.Instant
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

enum class ProofCategory { DRIVEN_REAL, BUILT_IN_MODULE, HONEST_REPRESENTATION }

data class PresentationRecord(
    val recordId: String,
    val rpUseCaseId: String,
    val recordDigest: String,
    val claimIdentifiers: Set<String>,
) {
    init {
        require(recordDigest.matches(Regex("^[0-9a-f]{64}$"))) { "presentation record digest is invalid" }
    }
}

data class PresentationSelection(
    val recordId: String,
    val rpUseCaseId: String,
    val recordDigest: String,
    val claimIdentifiers: Set<String>,
)

object PriorPresentationSelector {
    fun select(records: List<PresentationRecord>, recordId: String, claims: Set<String>): PresentationSelection {
        val record = records.singleOrNull { it.recordId == recordId }
            ?: throw IllegalArgumentException("prior presentation record is required")
        require(claims.isNotEmpty() && record.claimIdentifiers.containsAll(claims)) {
            "selected claims are not a subset of the prior presentation"
        }
        return PresentationSelection(record.recordId, record.rpUseCaseId, record.recordDigest, claims.toSet())
    }
}

/** Canon-owned body: Lifecycle.kt emits only the template id/reference, never these bytes. */
object RevokedUnitBilingualPayload {
    const val TEMPLATE = "UNIT_REVOKED_BG_EN_V1"
    val allowedFields = setOf("bg", "en", "one_time_reference", "template")
    val prohibitedIdentifiers = setOf(
        "account_handle", "activity_id", "credential", "device_id", "email", "phone", "pid",
        "private_key", "rp_id", "unit_handle", "wallet_id", "url_token",
    )
    val prohibitedChannels = setOf("browser", "email", "phone", "push", "sms", "webhook")
    const val BG = "Причина: изгубено устройство. Последица: старият портфейл е окончателно отменен. " +
        "Действие: възстановяването създава нов портфейл с нови ключове. Помощ: използвайте еднократната референция."
    const val EN = "Reason: lost device. Consequence: the old wallet is permanently revoked. " +
        "Action: recovery creates a new wallet with new keys. Help: use the one-time reference."

    fun bytes(reference: String): ByteArray {
        require(reference.matches(Regex("^[0-9a-f]{32}$"))) { "one-time reference must be opaque 128-bit hex" }
        val json = "{\"bg\":${quote(BG)},\"en\":${quote(EN)},\"one_time_reference\":${quote(reference)},\"template\":\"$TEMPLATE\"}"
        val lower = json.lowercase()
        require(prohibitedIdentifiers.none { "\"$it\"" in lower }) { "notification payload contains prohibited identifier" }
        return json.toByteArray(StandardCharsets.UTF_8)
    }

    fun validate(fields: Map<String, String>, expectedReference: String): ByteArray {
        require(fields.keys == allowedFields) { "notification payload fields are not exactly allowlisted" }
        require(fields.getValue("template") == TEMPLATE) { "notification template mismatch" }
        require(fields.getValue("one_time_reference") == expectedReference) { "notification reference mismatch" }
        val actual = ("{\"bg\":${quote(fields.getValue("bg"))},\"en\":${quote(fields.getValue("en"))}," +
            "\"one_time_reference\":${quote(fields.getValue("one_time_reference"))},\"template\":${quote(fields.getValue("template"))}}")
            .toByteArray(StandardCharsets.UTF_8)
        require(actual.contentEquals(bytes(expectedReference))) { "notification body differs from digest-bound fixture" }
        return actual
    }

    private fun quote(value: String): String = buildString {
        append('"')
        value.forEach { character ->
            when (character) {
                '"' -> append("\\\"")
                '\\' -> append("\\\\")
                else -> append(character)
            }
        }
        append('"')
    }
}

enum class ControllerDisposition { HAND_OFF, ACCEPTED, PARTIAL, RETAINED, PROCESSOR_PENDING, COMPLETED }

data class ControllerRightSelection(
    val controller: String,
    val recordFamily: String,
    val right: String,
    val presentation: PresentationSelection,
) {
    init {
        require(controller == presentation.rpUseCaseId) { "controller is not the selected presentation RP" }
        require(recordFamily.isNotBlank()) { "record-family selection is required" }
        require(right.isNotBlank()) { "right selection is required" }
    }
}

data class ControllerDispositionReceipt(
    val controller: String,
    val recordFamily: String,
    val right: String,
    val requestDigest: String,
    val disposition: ControllerDisposition,
    val observedAt: Instant,
    val mac: ByteArray,
) {
    fun authenticatedBytes(): ByteArray =
        "BGOW_CONTROLLER_RIGHTS_RECEIPT_V2\n$controller\n$recordFamily\n$right\n$requestDigest\n${disposition.name}\n$observedAt"
            .toByteArray(StandardCharsets.UTF_8)
}

class PerControllerReceiptAuthenticator(secrets: Map<String, ByteArray>) {
    private val keys = secrets.mapValues { (_, value) -> value.copyOf().also { require(it.size >= 32) } }

    fun sign(
        selection: ControllerRightSelection,
        requestDigest: String,
        disposition: ControllerDisposition,
        observedAt: Instant,
    ): ControllerDispositionReceipt {
        val unsigned = ControllerDispositionReceipt(
            selection.controller, selection.recordFamily, selection.right, requestDigest, disposition, observedAt, byteArrayOf(),
        )
        return unsigned.copy(mac = mac(
            keys[selection.controller] ?: error("controller has no authentication key"),
            unsigned.authenticatedBytes(),
        ))
    }

    fun requireAuthenticated(receipt: ControllerDispositionReceipt) {
        val key = keys[receipt.controller] ?: throw IllegalArgumentException("controller receipt is unauthenticated")
        require(MessageDigest.isEqual(mac(key, receipt.authenticatedBytes()), receipt.mac)) {
            "controller receipt is unauthenticated"
        }
    }

    private fun mac(key: ByteArray, bytes: ByteArray): ByteArray = Mac.getInstance("HmacSHA256").run {
        init(SecretKeySpec(key, "HmacSHA256"))
        doFinal(bytes)
    }
}

data class BoundRpEvidence(
    val rpUseCaseId: String,
    val presentationRecordDigest: String,
    val handoffRequestDigest: String,
    val accepted: Boolean,
)

object RightsCompletionGate {
    fun requireCompletionEvidence(
        disposition: ControllerDisposition,
        selection: ControllerRightSelection,
        actualHandoffRequest: PurposeBoundHandoffRequest,
        evidence: BoundRpEvidence?,
    ) {
        val expectedHandoffRequestDigest = RightsHandoffBinding.digest(selection, actualHandoffRequest)
        if (disposition == ControllerDisposition.COMPLETED) {
            require(evidence?.accepted == true &&
                evidence.rpUseCaseId == selection.presentation.rpUseCaseId &&
                evidence.presentationRecordDigest == selection.presentation.recordDigest &&
                evidence.handoffRequestDigest == expectedHandoffRequestDigest
            ) {
                "COMPLETED requires bound RP evidence"
            }
        }
        require(disposition !in setOf(ControllerDisposition.PARTIAL, ControllerDisposition.RETAINED) || evidence == null) {
            "partial or retention-exception disposition cannot be represented as completion"
        }
    }
}

object RightsHandoffBinding {
    fun digest(selection: ControllerRightSelection, request: PurposeBoundHandoffRequest): String = sha256Hex(
        listOf(
            "BGOW_CONTROLLER_RIGHTS_REQUEST_V1",
            selection.controller,
            selection.recordFamily,
            selection.right,
            selection.presentation.recordId,
            selection.presentation.recordDigest,
            selection.presentation.claimIdentifiers.sorted().joinToString(","),
            request.channel.name,
            request.purpose.name,
            request.authority,
            request.oneTimeReference,
            request.selectedScope.sorted().joinToString(","),
        ).joinToString("\n").toByteArray(StandardCharsets.UTF_8),
    )
}

/** Module-owned binding/authentication wrapper; its private policy is the only route to real advanceRights. */
class ControllerRightsOrchestrator(
    private val authenticator: PerControllerReceiptAuthenticator,
    val selection: ControllerRightSelection,
    oneTimeReference: String,
) {
    private val policy = PurposeBoundHandoffPolicy()
    val request = PurposeBoundHandoffRequest(
        HandoffChannel.CONTROLLER_RIGHTS,
        HandoffPurpose.CONTROLLER_RIGHTS_ACTION,
        "rights.bg-open-wallet.test",
        oneTimeReference,
        setOf("action", "controller_reference"),
    )
    val requestDigest: String = RightsHandoffBinding.digest(selection, request)

    fun start(received: Boolean = false): RightsRequestReceipt {
        val admitted = policy.admit(request)
        val handedOff = policy.advanceTransport(admitted, HandoffTransportState.HANDED_OFF)
        val ready = if (received) policy.advanceTransport(handedOff, HandoffTransportState.RECEIVED) else handedOff
        return policy.beginRights(ready)
    }

    fun expireTransport(): PurposeBoundHandoffReceipt =
        policy.advanceTransport(policy.admit(request), HandoffTransportState.EXPIRED)

    fun advance(
        receipt: RightsRequestReceipt,
        disposition: RightsRequestDisposition,
        authenticatedReceipt: ControllerDispositionReceipt?,
    ): RightsRequestReceipt {
        require(authenticatedReceipt != null) { "real rights transition requires an authenticated controller receipt" }
        authenticator.requireAuthenticated(authenticatedReceipt)
        require(authenticatedReceipt.controller == selection.controller &&
            authenticatedReceipt.recordFamily == selection.recordFamily &&
            authenticatedReceipt.right == selection.right &&
            authenticatedReceipt.requestDigest == requestDigest
        ) { "controller receipt is not bound to the selected controller, record family and right" }
        require(authenticatedReceipt.disposition.name == disposition.name) {
            "controller receipt does not authenticate the requested disposition"
        }
        return policy.advanceRights(receipt, disposition)
    }
}

enum class ModuleNoticeState { QUEUED, ACKNOWLEDGED, EXPIRED }

data class ModuleNoticeEnvelope(
    val runId: String,
    val challenge: String,
    val bindingDigest: String,
    val committedRevocationAt: Instant,
    val enqueuedAt: Instant,
    val expiresAt: Instant,
    val state: ModuleNoticeState = ModuleNoticeState.QUEUED,
)

/** Timing/challenge representation absent from the real three-argument notification sink. */
class ModuleNotificationTimingModel {
    companion object {
        const val MAX_ENQUEUE_DELAY_SECONDS = 60L
        const val MAX_ACKNOWLEDGEMENT_DELAY_SECONDS = 30L
    }

    private val consumedChallenges = mutableSetOf<String>()

    fun enqueue(
        runId: String,
        challenge: String,
        bindingDigest: String,
        committedRevocationAt: Instant,
        enqueuedAt: Instant,
    ): ModuleNoticeEnvelope {
        require(runId.matches(Regex("^run-[a-z0-9]{8,64}$"))) { "notification run id is invalid" }
        require(challenge.matches(Regex("^[0-9a-f]{64}$"))) { "notification challenge is not opaque 256-bit hex" }
        require(bindingDigest.matches(Regex("^[0-9a-f]{64}$"))) { "notification binding digest is invalid" }
        require(!enqueuedAt.isBefore(committedRevocationAt)) {
            "notification enqueue precedes committed revocation"
        }
        require(!enqueuedAt.isAfter(committedRevocationAt.plusSeconds(MAX_ENQUEUE_DELAY_SECONDS))) {
            "notification enqueue is later than 60s after committed revocation"
        }
        require(consumedChallenges.add(challenge)) { "notification challenge replayed" }
        return ModuleNoticeEnvelope(
            runId, challenge, bindingDigest, committedRevocationAt, enqueuedAt, enqueuedAt.plus(Duration.ofHours(24)),
        )
    }

    fun observe(envelope: ModuleNoticeEnvelope, now: Instant): ModuleNoticeEnvelope = when {
        envelope.state != ModuleNoticeState.QUEUED -> envelope
        !now.isBefore(envelope.expiresAt) -> envelope.copy(state = ModuleNoticeState.EXPIRED)
        else -> envelope
    }

    fun acknowledge(envelope: ModuleNoticeEnvelope, bindingDigest: String, acknowledgedAt: Instant): ModuleNoticeEnvelope {
        require(envelope.state == ModuleNoticeState.QUEUED) {
            "notification acknowledgement requires a queued envelope"
        }
        require(!acknowledgedAt.isBefore(envelope.enqueuedAt)) {
            "notification acknowledgement precedes enqueue"
        }
        require(!acknowledgedAt.isAfter(envelope.enqueuedAt.plusSeconds(MAX_ACKNOWLEDGEMENT_DELAY_SECONDS))) {
            "notification acknowledgement is later than 30s after enqueue"
        }
        require(bindingDigest == envelope.bindingDigest) { "notification acknowledgement binding mismatch" }
        return envelope.copy(state = ModuleNoticeState.ACKNOWLEDGED)
    }
}

object NotificationChannelPolicy {
    const val SYNTHETIC_MAILBOX = "synthetic-test-mailbox"
    fun requireAllowed(channel: String) {
        require(channel == SYNTHETIC_MAILBOX) { "notification channel is prohibited in the active profile" }
    }
}

enum class SyntheticHandoffOutcome { CONFIRMED, AMBIGUOUS }

object SyntheticHandoffAmbiguity {
    fun requireNoRollbackOrFabrication(
        committedLifecycle: String,
        observedLifecycle: String,
        outcome: SyntheticHandoffOutcome,
        fabricatedDisposition: String?,
    ) {
        require(committedLifecycle == observedLifecycle) { "ambiguous handoff rolled back lifecycle" }
        require(outcome != SyntheticHandoffOutcome.AMBIGUOUS || fabricatedDisposition == null) {
            "ambiguous handoff fabricated a lifecycle result"
        }
    }
}

object PinnedRegistryContact {
    fun requireResolvedNotDelivered(outcome: String, actualUri: String, expectedUri: String) {
        require(outcome == "CONTACT_RESOLVED_NOT_DELIVERED" && actualUri == expectedUri) {
            "rights contact is not the pinned registry result"
        }
    }
}

enum class ExternalDispatch { ABSENT_NO_BROWSER_EMAIL_OR_PHONE_ROUTE }
enum class ErasureCompletion { NOT_CLAIMED_WITHOUT_BOUND_CONTROLLER_EVIDENCE }
enum class IosDrive { ABSENT_SWIFT_BOUNDARY_REPRESENTED_ONLY }

data class AccountIndependentIntake(
    val route: String = "/api/rights",
    val accountRequired: Boolean = false,
    val jvmDriven: Boolean = false,
    val states: Set<String> = setOf("intake", "verification", "scoped", "store", "processor", "backup", "partial", "retained", "completed"),
) {
    init {
        require(!accountRequired) { "rights intake must be account-independent" }
        require(route == "/api/rights" && !jvmDriven) { "Node intake must be represented honestly, not as a JVM drive" }
    }
}

object AccountIndependentIntakeSourceOracle {
    fun requireBound(serverSource: String, applicationSource: String, profileSource: String) {
        val start = serverSource.indexOf("url.pathname === \"/api/rights\"")
        require(start >= 0) { "Node rights intake route is absent" }
        val end = serverSource.indexOf("json(response, 404", start).let { if (it < 0) serverSource.length else it }
        val route = serverSource.substring(start, end)
        require("bearer(request)" !in route && "SESSION_REJECTED" !in route) {
            "Node rights intake requires an account session"
        }
        require("application.rights(value.controller" in route &&
            Regex("rights\\(controller: string, state: RightsState = \\\"intake\\\"\\)\\s*\\{").containsMatchIn(applicationSource)
        ) { "Node rights intake is not bound to the account-independent application call" }
        val requiredStates = AccountIndependentIntake().states
        require(requiredStates.all { "\"$it\"" in profileSource }) { "Node rights state machine is incomplete" }
    }
}

enum class RepresentedRightsAction { SOURCE_CORRECTION, OPTIONAL_CONTACT_REMOVAL, ACCOUNT_CLOSURE }

object SelfcareRightsRepresentation {
    val requiredActions = RepresentedRightsAction.entries.toSet()

    fun requireBound(
        actions: Set<RepresentedRightsAction>,
        selfcareCanon: String,
        acceptanceCanon: String,
    ) {
        require(actions == requiredActions) { "represented rights actions are incomplete" }
        require("intake remains available without wallet/account" in selfcareCanon &&
            "risk-proportionate" in selfcareCanon && "processor-pending" in selfcareCanon
        ) { "rights representation is not bound to APP-SELFCARE canon" }
        require("authoritative-source correction hand-off" in acceptanceCanon &&
            "optional-contact removal" in acceptanceCanon && "account closure" in acceptanceCanon
        ) { "named ACC-068 rights actions are absent from canon" }
    }
}

enum class VerificationPurpose { INSPECTION, DISCLOSURE, MUTATION }

data class ProportionateVerification(
    val purpose: VerificationPurpose,
    val verificationPerformed: Boolean,
    val extraIdentityRequested: Boolean,
    val reasonableDoubtRecorded: Boolean,
) {
    fun validate() {
        require(purpose == VerificationPurpose.INSPECTION || verificationPerformed) {
            "disclosure or mutation lacks proportionate verification"
        }
        require(!extraIdentityRequested || reasonableDoubtRecorded) {
            "extra identity was requested without recorded reasonable doubt"
        }
    }
}

object RestoreRebuildNonResurrection {
    fun requireNoSensitiveContent(restored: Set<*>, rebuilt: Set<*>) {
        require(restored.isEmpty()) { "data resurrected by restore" }
        require(rebuilt.isEmpty()) { "data resurrected by rebuild" }
    }
}

data class NonIdentityTombstone(
    val referenceDigest: String,
    val statusKind: String,
    val expiresAt: Instant,
    val identityFields: Map<String, String> = emptyMap(),
) {
    companion object {
        val allowedStatusKinds = setOf("STATUS_REFERENCE_EXPIRED", "TRUST_REFERENCE_EXPIRED")
    }

    fun validate(now: Instant, maximumReferencedExpiry: Instant) {
        require(referenceDigest.matches(Regex("^[0-9a-f]{64}$"))) { "tombstone reference must be a digest" }
        require(statusKind in allowedStatusKinds) { "tombstone statusKind is not an allowlisted non-identity value" }
        require(identityFields == emptyMap<String, String>()) { "tombstone extra persisted strings are prohibited" }
        require(expiresAt.isAfter(now) && !expiresAt.isAfter(maximumReferencedExpiry)) { "tombstone outlives referenced expiry" }
    }
}

object DeletionPropagation {
    val activeTargets = setOf("store", "queue", "cache")
    fun requireComplete(observed: Set<String>) {
        require(observed == activeTargets) { "deletion missed active store/queue/cache propagation" }
    }
}

enum class MatrixOutcome { SUCCESS, FAILURE }

data class AbsenceObservation(val outcome: MatrixOutcome, val forbiddenFindings: Set<String>)

object ForbiddenSetAbsenceOracle {
    private data class Rule(val id: String, val regex: Regex)
    private val rules = listOf(
        Rule("migration-route", Regex("(?i)(route|post|get|put|delete|pathname)\\s*\\(?\\s*[\\\"']/(?:api/)?migration(?:[\\\"'/])")),
        Rule("simultaneous-multi-unit", Regex("(?i)(SimultaneousMultiUnit|multi[_-]?unit[_-]?(route|session|activation))")),
        Rule("real-notification-route", Regex("(?i)(SendGrid|Twilio|SmtpClient|RealNotificationProvider|EXT_NOTIFY_ROUTE)")),
        Rule("central-rights-history-store", Regex("(?i)(CentralRightsStore|CentralHistoryStore|central[_-](rights|history)[_-]store)")),
        Rule("authority-claim", Regex("(?i)(authorityContacted|memberStateDecisionClaimed|regulatoryDelivery)\\s*[=:]\\s*true")),
    )

    fun inspectSources(sources: Map<String, String>, outcome: MatrixOutcome): AbsenceObservation {
        val findings = linkedSetOf<String>()
        sources.forEach { (path, raw) ->
            val text = stripComments(raw)
            rules.filter { it.regex.containsMatchIn(text) }.forEach { findings += "${it.id}:$path" }
        }
        return AbsenceObservation(outcome, findings)
    }

    fun requireAbsent(observation: AbsenceObservation) {
        require(observation.forbiddenFindings.isEmpty()) {
            "forbidden active capability present: ${observation.forbiddenFindings.sorted().joinToString()}"
        }
    }

    fun repositorySources(root: Path): Map<String, String> {
        val roots = listOf("apps/selfcare-portal", "apps/android-wallet", "apps/ios-wallet", "services/wallet-provider",
            "services/rp-registry", "services/incident-orchestration", "adapters/notifications",
            "adapters/support-reporting", "adapters/incident-notifications")
        val suffixes = setOf("kt", "kts", "ts", "tsx", "swift", "java", "yaml", "yml")
        return roots.asSequence().map(root::resolve).filter(Files::exists).flatMap { base ->
            Files.walk(base).use { stream -> stream.filter(Files::isRegularFile).toList().asSequence() }
        }.filter { it.fileName.toString().substringAfterLast('.', "") in suffixes }
            .associate { root.relativize(it).toString() to Files.readString(it) }
    }

    private fun stripComments(value: String): String = value
        .replace(Regex("(?s)/\\*.*?\\*/"), "")
        .replace(Regex("(?m)//.*$"), "")
        .replace(Regex("(?m)^\\s*#.*$"), "")
}

data class LaneHandle(val lane: String, val structuralType: String, val opaqueDigest: String)

object LaneSeparation {
    val requiredDispositionOutcomes = setOf(
        RightsRequestDisposition.PARTIAL,
        RightsRequestDisposition.RETAINED,
        RightsRequestDisposition.PROCESSOR_PENDING,
    )

    fun requireNonJoin(handles: List<LaneHandle>) {
        require(handles.size == 5 && handles.map { it.lane }.toSet().size == 5) { "five distinct lanes are required" }
        require(handles.map { it.structuralType }.toSet().size == 5) { "lane handle types are not structurally distinct" }
        require(handles.map { it.opaqueDigest }.toSet().size == 5) { "cross-lane reusable join key detected" }
    }

    fun requireDispositionSeparation(observed: Set<RightsRequestDisposition>) {
        require(observed.containsAll(requiredDispositionOutcomes)) {
            "partial, retained and processor-pending outcomes are not all separated"
        }
    }
}

object RetentionProfile {
    val payload: Duration = Duration.ofHours(24)
    val metadata: Duration = Duration.ofDays(30)
    const val backupEnabled: Boolean = false
    fun requireExact(payload: Duration, metadata: Duration, backup: Boolean) {
        require(payload == this.payload && metadata == this.metadata && backup == backupEnabled) {
            "retention must be payload=24h metadata=30d no-backup"
        }
    }
}

fun sha256Hex(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(bytes)
    .joinToString("") { "%02x".format(it) }
