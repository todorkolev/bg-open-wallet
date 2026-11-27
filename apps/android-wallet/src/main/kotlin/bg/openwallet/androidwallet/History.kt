package bg.openwallet.androidwallet

/**
 * The canonical local-history record contract and its user deletion controls.
 *
 * The project contract for these records is
 * docs/architecture/security-and-privacy.md, "Local history и GDPR действия":
 * every record carries the common envelope and exactly one type-specific
 * payload holding that type's whole mandatory set, not a display summary.
 *
 * Four properties are removed by construction rather than detected:
 *
 *  * No attribute value is representable. A payload holds claim IDENTIFIERS
 *    only, each constrained to a lowercase token shape, so a value such as a
 *    name or a birth date cannot be written into one of these lists at all.
 *  * No transport exists. Nothing in this file can reach a socket, a backend
 *    history store, a synchronisation path or a central index: the store is an
 *    in-process structure and the only egress in this module stays the
 *    separately gated, fresh-authorised `SyntheticHistoryExport`.
 *  * `Completed` cannot silently mean delivery. It is defined on the local
 *    operation only, and every hand-off type carries its own dispatch state
 *    beside the envelope result, so the two can never collapse into one.
 *  * The TYPED ASSURANCE SURFACE of a synthetic signing record is closed. Its
 *    marker is pinned by equality to SYNTHETIC TEST, its status is a closed
 *    enum whose every member names the synthetic test lane, its final outcome
 *    is the existing `TypedValidationResult`, and its certificate reference
 *    must be an opaque token. None of those four can state an
 *    УЕП/AdES/QES/QC/qseal/timestamp/legal-effect claim, so there is no prose
 *    to scan on that surface. This is NOT a claim that the whole payload is
 *    closed: `fileName`, `fileIdentifier`, `signingTransactionIdentifier`,
 *    `certificateIdentifier` and `dtbsrDigest` are free text by contract -
 *    ordinary file and transaction metadata must stay free, and a document
 *    named after a qualified decision is a document name, not an assurance
 *    claim. No prose scanner is added for them, because one that could catch a
 *    determined caller would also refuse legitimate metadata.
 *
 * This file adds the baseline types BGOW-001.159 owns. W2W, pseudonym,
 * certificate and the conditional TS12 SCA presentation extension stay with
 * their existing owners and are deliberately absent here.
 */

/** The pinned TS10 transaction types this task owns. */
enum class TransactionType {
    Presentation,
    SigningSealing,
    DataDeletionRequest,
    DPAReport,
    CredentialIssuance,
    CredentialReissuance,
    CredentialDeletion,
    OtherTransaction,
}

/**
 * The pinned TS10 result enum. `Completed` states only that the local wallet
 * operation for this type finished; for an external hand-off it is never
 * recipient delivery, recipient action or completed erasure.
 */
enum class MigrationHistoryAction { EXPORT, IMPORT }

enum class TransactionResult { Completed, NotCompleted }

/** The pinned DPA contact channel vocabulary. */
enum class DpaContactChannel(val wireValue: String) {
    WEB("web"),
    EMAIL("email"),
    PHONE("phone"),
}

/** Local dispatch state of an external hand-off. Never an acknowledgement. */
enum class LocalDispatchState { INITIATED, HANDED_OFF, CANCELLED, FAILED }

/** Who asked for a record to be removed. */
enum class HistoryDeletionActor { USER, CAPACITY_POLICY, AUTOMATIC }

/** The typed answer of the deletion boundary. */
enum class HistoryDeletionOutcome {
    DELETED,
    REFUSED_UNKNOWN_RECORD,
    REFUSED_MISSING_CONSEQUENCE_WARNING,
    REFUSED_NON_USER_DELETION,
    REFUSED_UNCONFIGURED_CAPACITY_POLICY,
    REFUSED_MISSING_ADVANCE_NOTICE,
    REFUSED_MISSING_EXPORT_GUIDANCE,
}

/**
 * A claim identifier. Deliberately narrower than the visible-ASCII bound the
 * disclosure surfaces use: this shape admits `family_name` and rejects
 * `Синтетичен` or `1990-02-03`, which is what makes "no attribute values"
 * a property of the type rather than an instruction to the caller.
 */
internal val CLAIM_IDENTIFIER = Regex("^[a-z][a-z0-9_]{0,63}$")

/** The exact marker active synthetic signing records, and nothing stronger. */
const val SYNTHETIC_SIGNING_MARKER: String = "SYNTHETIC TEST"

/**
 * The closed status vocabulary of the synthetic test certificate.
 *
 * Every member names the synthetic test lane. A legal-effect assertion is not
 * a value this type has, so it cannot be written into a record and does not
 * have to be searched for afterwards. The canonical contract asks a signing
 * record for a test certificate reference and status and a TYPED final
 * validation outcome; this is that status, kept typed.
 */
enum class SyntheticTestCertificateStatus {
    SYNTHETIC_TEST_ACCEPTED,
    SYNTHETIC_TEST_REJECTED,
    SYNTHETIC_TEST_INDETERMINATE,
}

/**
 * The shape a test certificate reference must have: an opaque lowercase token,
 * never prose. Together with the pinned marker, the closed status above and the
 * already typed `TypedValidationResult`, this closes the record's TYPED
 * ASSURANCE SURFACE - the four fields a reader would look to for an assurance
 * level. It does not close the rest of the payload, and is not claimed to:
 * `fileName`, `fileIdentifier`, `signingTransactionIdentifier`,
 * `certificateIdentifier` and `dtbsrDigest` stay free text by contract.
 */
internal val OPAQUE_REFERENCE = Regex("^[a-z0-9][a-z0-9-]{0,63}$")

/** The closed set of project fields an OtherTransaction may carry. */
val APPROVED_OTHER_TRANSACTION_FIELDS: Set<String> = setOf("project_event", "component_id", "run_identifier")

data class HistoryEnvelope(
    val transactionIdentifier: String,
    val time: String,
    val transactionType: TransactionType,
    val transactionResult: TransactionResult,
)

data class HistoryParty(
    val identifier: String,
    val partyType: String,
    val name: String,
    val contact: String,
    val country: String,
)

data class HistoryIntermediary(
    val identifier: String,
    val name: String,
    val contact: String,
)

data class SupervisingAuthority(
    val name: String,
    val country: String,
    val contact: String,
)

sealed interface HistoryPayload {
    val transactionType: TransactionType
    val nonCompletionReason: String?
}

data class PresentationPayload(
    val relyingParty: HistoryParty,
    val intermediaryPresent: Boolean,
    val intermediary: HistoryIntermediary?,
    val registrarUrl: String,
    val intendedPurposes: List<String>,
    val privacyPolicyReferences: List<String>,
    val supervisingAuthority: SupervisingAuthority,
    val credentialTypes: List<String>,
    val requestedClaimIdentifiers: List<String>,
    val presentedClaimIdentifiers: List<String>,
    override val nonCompletionReason: String?,
) : HistoryPayload {
    override val transactionType: TransactionType get() = TransactionType.Presentation
}

data class SigningSealingPayload(
    val provider: HistoryParty,
    val signingTransactionIdentifier: String,
    val certificateIdentifier: String,
    val dtbsrDigest: String,
    val fileIdentifier: String?,
    val fileName: String?,
    val fileSizeBytes: Long?,
    val syntheticMarker: String,
    val testCertificateReference: String,
    val testCertificateStatus: SyntheticTestCertificateStatus,
    val finalValidationOutcome: TypedValidationResult,
    override val nonCompletionReason: String?,
) : HistoryPayload {
    override val transactionType: TransactionType get() = TransactionType.SigningSealing
}

data class DataDeletionRequestPayload(
    val relyingPartyIdentifier: String,
    val relyingPartyName: String,
    val claimIdentifiers: List<String>,
    val destinationChannel: DpaContactChannel,
    val destinationContact: String,
    val localDispatchState: LocalDispatchState,
    override val nonCompletionReason: String?,
) : HistoryPayload {
    override val transactionType: TransactionType get() = TransactionType.DataDeletionRequest
}

data class DpaReportPayload(
    val authorityName: String,
    val authorityCountry: String,
    val channel: DpaContactChannel,
    val initiationTarget: String,
    val subjectRelyingPartyIdentifier: String,
    val subjectIntermediaryIdentifier: String?,
    val requestedClaimIdentifiers: List<String>,
    val localDispatchState: LocalDispatchState,
    val recipientAcknowledgementReference: String?,
    override val nonCompletionReason: String?,
) : HistoryPayload {
    override val transactionType: TransactionType get() = TransactionType.DPAReport
}

/**
 * Which of the two issuance types a record is.
 *
 * Reissuance is a different operation, not a retry: an invalid-nonce recovery
 * inside an issuance flow re-attempts the SAME still-unissued credential and
 * never becomes a reissuance record. `REISSUANCE` is therefore reachable only
 * from the explicit caller-composed writer, because no producer in this core
 * performs a reissuance at all.
 */
enum class CredentialIssuanceKind(val transactionType: TransactionType) {
    ISSUANCE(TransactionType.CredentialIssuance),
    REISSUANCE(TransactionType.CredentialReissuance),
}

/** The shared issuance/reissuance payload. */
data class CredentialIssuancePayload(
    val kind: CredentialIssuanceKind,
    val provider: HistoryParty,
    val requestedCount: Int,
    val issuedCount: Int,
    val requestedCredentialTypes: List<String>,
    val issuedCredentialTypes: List<String>,
    val userTriggered: Boolean,
    val registrarUrl: String,
    override val nonCompletionReason: String?,
) : HistoryPayload {
    init {
        // A record cannot claim more credentials arrived than were asked for.
        if (issuedCount < 0 || issuedCount > requestedCount) {
            throw HistoryContractViolation("IMPOSSIBLE_ISSUED_COUNT", "$issuedCount of $requestedCount")
        }
    }

    override val transactionType: TransactionType get() = kind.transactionType
}

data class CredentialDeletionPayload(
    val credentialType: String,
    val issuerIdentifier: String,
    val issuerName: String,
    override val nonCompletionReason: String?,
) : HistoryPayload {
    override val transactionType: TransactionType get() = TransactionType.CredentialDeletion
}

data class OtherTransactionPayload(
    val description: String,
    val projectFields: Map<String, String>,
    override val nonCompletionReason: String?,
) : HistoryPayload {
    override val transactionType: TransactionType get() = TransactionType.OtherTransaction
}

data class LocalHistoryRecord(val envelope: HistoryEnvelope, val payload: HistoryPayload)

/** A refusal raised by the required-field oracle or the deletion boundary. */
class HistoryContractViolation(val code: String, val detail: String) :
    IllegalArgumentException("$code: $detail")
