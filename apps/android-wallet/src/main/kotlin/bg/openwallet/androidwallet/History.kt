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

/**
 * Flattens a record into canonical name/value pairs. This is the PRODUCER
 * side: it says what a record carries, never what a record must carry. The
 * oracle below holds that second table independently, which is the whole
 * point of keeping them apart.
 */
internal object HistoryProjection {
    fun fields(record: LocalHistoryRecord): Map<String, JsonValue> {
        val envelope = linkedMapOf<String, JsonValue>(
            "transactionIdentifier" to JsonString(record.envelope.transactionIdentifier),
            "time" to JsonString(record.envelope.time),
            "transactionType" to JsonString(record.envelope.transactionType.name),
            "transactionResult" to JsonString(record.envelope.transactionResult.name),
        )
        envelope.putAll(payloadFields(record.payload))
        record.payload.nonCompletionReason?.let { envelope["nonCompletionReason"] = JsonString(it) }
        return envelope
    }

    fun canonicalBytes(record: LocalHistoryRecord): ByteArray =
        CanonicalJson.encode(JsonObject(LinkedHashMap(fields(record))))

    private fun texts(values: List<String>): JsonValue = JsonArray(values.map(::JsonString))

    private fun flag(value: Boolean): JsonValue = JsonString(if (value) "true" else "false")

    private fun party(prefix: String, value: HistoryParty): Map<String, JsonValue> = linkedMapOf(
        "${prefix}Identifier" to JsonString(value.identifier),
        "${prefix}Type" to JsonString(value.partyType),
        "${prefix}Name" to JsonString(value.name),
        "${prefix}Contact" to JsonString(value.contact),
        "${prefix}Country" to JsonString(value.country),
    )

    private fun payloadFields(payload: HistoryPayload): Map<String, JsonValue> = when (payload) {
        is PresentationPayload -> buildMap {
            putAll(party("relyingParty", payload.relyingParty))
            put("intermediaryPresent", flag(payload.intermediaryPresent))
            payload.intermediary?.let {
                put("intermediaryIdentifier", JsonString(it.identifier))
                put("intermediaryName", JsonString(it.name))
                put("intermediaryContact", JsonString(it.contact))
            }
            put("registrarUrl", JsonString(payload.registrarUrl))
            put("intendedPurposes", texts(payload.intendedPurposes))
            put("privacyPolicyReferences", texts(payload.privacyPolicyReferences))
            put("supervisingAuthorityName", JsonString(payload.supervisingAuthority.name))
            put("supervisingAuthorityCountry", JsonString(payload.supervisingAuthority.country))
            put("supervisingAuthorityContact", JsonString(payload.supervisingAuthority.contact))
            put("credentialTypes", texts(payload.credentialTypes))
            put("requestedClaimIdentifiers", texts(payload.requestedClaimIdentifiers))
            put("presentedClaimIdentifiers", texts(payload.presentedClaimIdentifiers))
        }
        is SigningSealingPayload -> buildMap {
            putAll(party("provider", payload.provider))
            put("signingTransactionIdentifier", JsonString(payload.signingTransactionIdentifier))
            put("certificateIdentifier", JsonString(payload.certificateIdentifier))
            put("dtbsrDigest", JsonString(payload.dtbsrDigest))
            payload.fileIdentifier?.let { put("fileIdentifier", JsonString(it)) }
            payload.fileName?.let { put("fileName", JsonString(it)) }
            payload.fileSizeBytes?.let { put("fileSizeBytes", JsonNumber(it)) }
            put("syntheticMarker", JsonString(payload.syntheticMarker))
            put("testCertificateReference", JsonString(payload.testCertificateReference))
            put("testCertificateStatus", JsonString(payload.testCertificateStatus.name))
            put("finalValidationOutcome", JsonString(payload.finalValidationOutcome.name))
        }
        is DataDeletionRequestPayload -> linkedMapOf(
            "relyingPartyIdentifier" to JsonString(payload.relyingPartyIdentifier),
            "relyingPartyName" to JsonString(payload.relyingPartyName),
            "claimIdentifiers" to texts(payload.claimIdentifiers),
            "destinationChannel" to JsonString(payload.destinationChannel.wireValue),
            "destinationContact" to JsonString(payload.destinationContact),
            "localDispatchState" to JsonString(payload.localDispatchState.name),
        )
        is DpaReportPayload -> buildMap {
            put("authorityName", JsonString(payload.authorityName))
            put("authorityCountry", JsonString(payload.authorityCountry))
            put("channel", JsonString(payload.channel.wireValue))
            put("initiationTarget", JsonString(payload.initiationTarget))
            put("subjectRelyingPartyIdentifier", JsonString(payload.subjectRelyingPartyIdentifier))
            payload.subjectIntermediaryIdentifier?.let { put("subjectIntermediaryIdentifier", JsonString(it)) }
            put("requestedClaimIdentifiers", texts(payload.requestedClaimIdentifiers))
            put("localDispatchState", JsonString(payload.localDispatchState.name))
            payload.recipientAcknowledgementReference?.let {
                put("recipientAcknowledgementReference", JsonString(it))
            }
        }
        is CredentialIssuancePayload -> buildMap {
            putAll(party("provider", payload.provider))
            put("requestedCount", JsonNumber(payload.requestedCount.toLong()))
            put("issuedCount", JsonNumber(payload.issuedCount.toLong()))
            put("requestedCredentialTypes", texts(payload.requestedCredentialTypes))
            put("issuedCredentialTypes", texts(payload.issuedCredentialTypes))
            put("userTriggered", flag(payload.userTriggered))
            put("registrarUrl", JsonString(payload.registrarUrl))
        }
        is CredentialDeletionPayload -> linkedMapOf(
            "credentialType" to JsonString(payload.credentialType),
            "issuerIdentifier" to JsonString(payload.issuerIdentifier),
            "issuerName" to JsonString(payload.issuerName),
        )
        is OtherTransactionPayload -> buildMap {
            put("description", JsonString(payload.description))
            payload.projectFields.toSortedMap().forEach { (name, value) -> put(name, JsonString(value)) }
        }
    }
}

/**
 * The independent required-field oracle.
 *
 * It holds its own table of what each type must carry, written from the
 * canonical contract rather than derived from the payload classes, and it
 * decides from the projected name/value pairs alone. Removing a field from a
 * producer therefore makes a record fail here; teaching the producer a new
 * field never teaches the oracle to expect it.
 */
object LocalHistoryFieldOracle {
    private val ENVELOPE = setOf("transactionIdentifier", "time", "transactionType", "transactionResult")

    /**
     * The relying party's canonical minimum, which includes its country.
     */
    private val PARTY = listOf("Identifier", "Type", "Name", "Contact", "Country")

    /**
     * The PROVIDER's canonical minimum, which does not. The contract asks a
     * signing or issuance record for provider identifier, type, name and
     * contact; only the presentation relying party is required to carry a
     * country. The projection still emits `providerCountry`, so nothing is
     * lost - it simply stops being mandatory, which is the difference between
     * enforcing the contract and enforcing more than the contract.
     */
    private val PROVIDER_PARTY = listOf("Identifier", "Type", "Name", "Contact")

    private fun party(prefix: String): Set<String> = PARTY.map { prefix + it }.toSet()

    private fun providerParty(prefix: String): Set<String> = PROVIDER_PARTY.map { prefix + it }.toSet()

    val REQUIRED: Map<TransactionType, Set<String>> = mapOf(
        TransactionType.Presentation to party("relyingParty") + setOf(
            "intermediaryPresent", "registrarUrl", "intendedPurposes", "privacyPolicyReferences",
            "supervisingAuthorityName", "supervisingAuthorityCountry", "supervisingAuthorityContact",
            "credentialTypes", "requestedClaimIdentifiers", "presentedClaimIdentifiers",
        ),
        TransactionType.SigningSealing to providerParty("provider") + setOf(
            "signingTransactionIdentifier", "certificateIdentifier", "dtbsrDigest", "syntheticMarker",
            "testCertificateReference", "testCertificateStatus", "finalValidationOutcome",
        ),
        TransactionType.DataDeletionRequest to setOf(
            "relyingPartyIdentifier", "relyingPartyName", "claimIdentifiers",
            "destinationChannel", "destinationContact", "localDispatchState",
        ),
        TransactionType.DPAReport to setOf(
            "authorityName", "authorityCountry", "channel", "initiationTarget",
            "subjectRelyingPartyIdentifier", "requestedClaimIdentifiers", "localDispatchState",
        ),
        TransactionType.CredentialIssuance to providerParty("provider") + setOf(
            "requestedCount", "issuedCount", "requestedCredentialTypes", "issuedCredentialTypes",
            "userTriggered", "registrarUrl",
        ),
        TransactionType.CredentialReissuance to providerParty("provider") + setOf(
            "requestedCount", "issuedCount", "requestedCredentialTypes", "issuedCredentialTypes",
            "userTriggered", "registrarUrl",
        ),
        TransactionType.CredentialDeletion to setOf("credentialType", "issuerIdentifier", "issuerName"),
        TransactionType.OtherTransaction to setOf("description"),
    )

    private val CLAIM_LISTS = setOf(
        "requestedClaimIdentifiers", "presentedClaimIdentifiers", "claimIdentifiers",
    )

    /**
     * Fields whose emptiness is an outcome rather than an omission: a
     * presentation that never responded presented nothing, and an issuance
     * that did not complete issued nothing. They stay mandatory - the name
     * must be there, and the non-completion cause must be there with it - and
     * they must be non-empty whenever the result is `Completed`, which is what
     * stops this from becoming a hole a completed record could fall through.
     */
    private val OUTCOME_SCOPED = setOf("presentedClaimIdentifiers", "issuedCredentialTypes")

    /** The pinned type names an OtherTransaction may not impersonate. */
    private val PINNED_TYPE_TOKENS: Set<String> =
        TransactionType.entries.filter { it != TransactionType.OtherTransaction }.map { it.name.lowercase() }.toSet()

    fun verify(record: LocalHistoryRecord) {
        val envelope = record.envelope
        val fields = HistoryProjection.fields(record)

        if (envelope.transactionType != record.payload.transactionType) {
            throw HistoryContractViolation(
                "TYPE_WIDENING",
                "envelope ${envelope.transactionType} carries a ${record.payload.transactionType} payload",
            )
        }
        ENVELOPE.forEach { name ->
            if (fields[name] == null) throw HistoryContractViolation("MISSING_ENVELOPE_FIELD", name)
        }
        Encoding.requireVisibleAscii(envelope.transactionIdentifier, 1, 128, "transactionIdentifier")
        Encoding.requireUtcSeconds(envelope.time)

        val required = REQUIRED[envelope.transactionType]
            ?: throw HistoryContractViolation("UNKNOWN_TYPE", envelope.transactionType.name)
        required.forEach { name ->
            val value = fields[name] ?: throw HistoryContractViolation(
                "MISSING_MANDATORY_FIELD", "${envelope.transactionType}.$name",
            )
            val emptinessIsTheOutcome =
                name in OUTCOME_SCOPED && envelope.transactionResult == TransactionResult.NotCompleted
            if (!emptinessIsTheOutcome && isEmpty(value)) {
                throw HistoryContractViolation("EMPTY_MANDATORY_FIELD", "${envelope.transactionType}.$name")
            }
        }

        CLAIM_LISTS.forEach { name ->
            val value = fields[name] ?: return@forEach
            val identifiers = (value as? JsonArray)?.values.orEmpty()
            identifiers.forEach { entry ->
                val text = (entry as? JsonString)?.value
                    ?: throw HistoryContractViolation("CLAIM_IDENTIFIER_NOT_TEXT", name)
                if (!CLAIM_IDENTIFIER.matches(text)) {
                    throw HistoryContractViolation("FORBIDDEN_ATTRIBUTE_VALUE", "$name carries \"$text\"")
                }
            }
        }

        val reason = record.payload.nonCompletionReason
        when (envelope.transactionResult) {
            TransactionResult.NotCompleted -> if (reason.isNullOrBlank()) {
                throw HistoryContractViolation("MISSING_NON_COMPLETION_REASON", envelope.transactionType.name)
            }
            TransactionResult.Completed -> if (reason != null) {
                throw HistoryContractViolation("COMPLETED_CARRIES_A_CAUSE", envelope.transactionType.name)
            }
        }

        verifyTypeSpecific(record, fields)
    }

    private fun verifyTypeSpecific(record: LocalHistoryRecord, fields: Map<String, JsonValue>) {
        when (val payload = record.payload) {
            is PresentationPayload -> {
                if (payload.intermediaryPresent != (payload.intermediary != null)) {
                    throw HistoryContractViolation(
                        "INTERMEDIARY_FLAG_MISMATCH", "flag=${payload.intermediaryPresent}",
                    )
                }
                if (payload.intermediaryPresent) {
                    listOf("intermediaryIdentifier", "intermediaryName", "intermediaryContact").forEach { name ->
                        val value = fields[name]
                        if (value == null || isEmpty(value)) {
                            throw HistoryContractViolation("MISSING_MANDATORY_FIELD", "Presentation.$name")
                        }
                    }
                }
            }
            is SigningSealingPayload -> {
                if (payload.syntheticMarker != SYNTHETIC_SIGNING_MARKER) {
                    throw HistoryContractViolation("SIGNING_MARKER_DRIFT", payload.syntheticMarker)
                }
                // The TYPED assurance surface is closed by the types
                // themselves, so there is nothing to scan there: the status is
                // an enum naming the synthetic test lane and the final outcome
                // is `TypedValidationResult`. The one field on that surface
                // that is still a `String` is the certificate reference, so the
                // only check left is that it really is an opaque token. The
                // payload's free-text metadata fields are deliberately not
                // examined here.
                if (!OPAQUE_REFERENCE.matches(payload.testCertificateReference)) {
                    throw HistoryContractViolation(
                        "NON_OPAQUE_TEST_CERTIFICATE_REFERENCE", payload.testCertificateReference,
                    )
                }
            }
            is OtherTransactionPayload -> {
                val unapproved = payload.projectFields.keys - APPROVED_OTHER_TRANSACTION_FIELDS
                if (unapproved.isNotEmpty()) {
                    throw HistoryContractViolation("UNAPPROVED_PROJECT_FIELD", unapproved.sorted().joinToString(","))
                }
                val haystack = (payload.description + " " + payload.projectFields.values.joinToString(" ")).lowercase()
                PINNED_TYPE_TOKENS.forEach { token ->
                    if (haystack.contains(token)) {
                        throw HistoryContractViolation("OTHER_TRANSACTION_BYPASS", token)
                    }
                }
            }
            else -> Unit
        }
    }

    private fun isEmpty(value: JsonValue): Boolean = when (value) {
        is JsonString -> value.value.isBlank()
        is JsonArray -> value.values.isEmpty()
        is JsonObject -> value.values.isEmpty()
        is JsonNumber, is JsonBoolean -> false
        JsonNull -> true
        is JsonCredential -> throw HistoryContractViolation("CREDENTIAL_VALUE", "local history")
    }
}

/** What the user was shown before an early deletion. */
data class ConsequenceWarning(val shown: Boolean, val text: String)

/** What a capacity deletion must supply before it removes anything. */
data class CapacityDeletionNotice(
    val advanceNoticeShown: Boolean,
    val exportGuidanceShown: Boolean,
)

/**
 * The minimum retention period, which this core does not know.
 *
 * The canonical contract requires a visible minimum retention period and a
 * consequence warning before a deletion inside it. It does not state the
 * length, and no approved profile in this repository states one either, so
 * this core refuses to invent a number: the period is injected by whoever owns
 * the profile, and `Unknown` is what it looks like until someone does.
 *
 * `Unknown` is deliberately not a silent zero. While no period is pinned every
 * deletion counts as early, so the mandated warning is always required. That is
 * the conservative direction: the alternative would let a made-up boundary
 * switch a user protection off.
 */
sealed interface MinimumRetentionPolicy {
    /** No period is pinned, so every user deletion needs its warning. */
    object Unknown : MinimumRetentionPolicy

    /** A period supplied by the caller that owns the profile. */
    data class Pinned(val seconds: Long) : MinimumRetentionPolicy {
        init { require(seconds > 0) { "pinned minimum retention must be positive" } }
    }
}

/**
 * Whether a capacity-driven deletion is authorised at all.
 *
 * Naming `CAPACITY_POLICY` as the actor says who is asking; it does not say
 * that a capacity policy has been approved for this wallet. No capacity profile
 * is pinned anywhere in this repository, so the authorization is a separate
 * decision the trusted in-process caller injects, and its absence refuses.
 * Nothing here consults a service, a signature, a clock or an authentication
 * framework: the caller IS the policy boundary, and this type only records
 * which of its two states that boundary is in.
 */
sealed interface CapacityDeletionAuthorization {
    /** No capacity policy is configured. Every capacity deletion is refused. */
    object Unconfigured : CapacityDeletionAuthorization

    /** An explicitly authorised capacity policy, named by its owner. */
    data class Authorized(val policyLabel: String) : CapacityDeletionAuthorization {
        init { require(policyLabel.isNotBlank()) { "an authorised capacity policy must name itself" } }
    }
}

/**
 * The device-local history store and its deletion boundary.
 *
 * It is in-process by construction: there is no client, no address and no
 * synchronisation hook anywhere on this path, so "no backend history store,
 * sync path or central index" is a property of the type rather than a policy
 * the caller is asked to respect. Records are validated by the independent
 * oracle on write, so an incomplete record cannot enter the store at all.
 */
class LocalHistoryStore(private val minimumRetention: MinimumRetentionPolicy) {
    private val records = LinkedHashMap<String, LocalHistoryRecord>()

    fun write(record: LocalHistoryRecord): LocalHistoryRecord {
        LocalHistoryFieldOracle.verify(record)
        val identifier = record.envelope.transactionIdentifier
        // The containment test comes BEFORE the insertion on purpose. Refusing
        // with `put(...) == null` would already have overwritten the stored
        // record by the time it refused, so a rejected duplicate would silently
        // replace the original history entry it collided with.
        require(!records.containsKey(identifier)) { "duplicate local-history identifier" }
        records[identifier] = record
        return record
    }

    fun record(identifier: String): LocalHistoryRecord? = records[identifier]

    fun records(): List<LocalHistoryRecord> = records.values.toList()

    fun count(): Int = records.size

    /**
     * The identifier list a later export may carry, in the exact shape
     * `SyntheticHistoryExport` requires. A deleted record is absent here, which
     * is what makes it absent from every later export.
     */
    fun exportableIdentifiers(): List<String> = records.keys.sortedWith { left, right ->
        compareUnsignedBytes(left.toByteArray(Charsets.UTF_8), right.toByteArray(Charsets.UTF_8))
    }

    fun deleteByUser(
        identifier: String,
        observedAtEpochSeconds: Long,
        warning: ConsequenceWarning?,
    ): HistoryDeletionOutcome {
        val record = records[identifier] ?: return HistoryDeletionOutcome.REFUSED_UNKNOWN_RECORD
        // With no pinned period every deletion is inside it, so the warning is
        // always required. A blank warning is not a warning: `isBlank` refuses
        // whitespace-only text as well as the empty string.
        val early = when (val policy = minimumRetention) {
            is MinimumRetentionPolicy.Unknown -> true
            is MinimumRetentionPolicy.Pinned -> observedAtEpochSeconds < writtenAt(record) + policy.seconds
        }
        if (early && (warning == null || !warning.shown || warning.text.isBlank())) {
            return HistoryDeletionOutcome.REFUSED_MISSING_CONSEQUENCE_WARNING
        }
        records.remove(identifier)
        return HistoryDeletionOutcome.DELETED
    }

    /**
     * The only admitted non-user deletion: a size-driven capacity policy the
     * caller has explicitly authorised, and only with advance notice and export
     * guidance. Every other non-user actor is refused first, and an
     * unconfigured authorization is refused next - being named
     * `CAPACITY_POLICY` is not itself permission to delete. Nothing is removed
     * before all four gates pass.
     */
    fun deleteWithoutUser(
        identifier: String,
        actor: HistoryDeletionActor,
        authorization: CapacityDeletionAuthorization,
        notice: CapacityDeletionNotice?,
    ): HistoryDeletionOutcome {
        if (!records.containsKey(identifier)) return HistoryDeletionOutcome.REFUSED_UNKNOWN_RECORD
        if (actor != HistoryDeletionActor.CAPACITY_POLICY) return HistoryDeletionOutcome.REFUSED_NON_USER_DELETION
        if (authorization !is CapacityDeletionAuthorization.Authorized) {
            return HistoryDeletionOutcome.REFUSED_UNCONFIGURED_CAPACITY_POLICY
        }
        if (notice == null || !notice.advanceNoticeShown) return HistoryDeletionOutcome.REFUSED_MISSING_ADVANCE_NOTICE
        if (!notice.exportGuidanceShown) return HistoryDeletionOutcome.REFUSED_MISSING_EXPORT_GUIDANCE
        records.remove(identifier)
        return HistoryDeletionOutcome.DELETED
    }

    private fun writtenAt(record: LocalHistoryRecord): Long =
        Encoding.utcSecondsToEpoch(record.envelope.time)

    private fun compareUnsignedBytes(left: ByteArray, right: ByteArray): Int {
        for (index in 0 until minOf(left.size, right.size)) {
            val difference = (left[index].toInt() and 0xff) - (right[index].toInt() and 0xff)
            if (difference != 0) return difference
        }
        return left.size - right.size
    }
}

/**
 * Writers that turn the cores' ACTUAL flow outcomes into records.
 *
 * Each producer-driven writer takes the type its flow already produces and
 * derives the envelope result from that observed output, so the caller cannot
 * declare an outcome the flow did not reach. The presentation writers are the
 * clearest case: they receive the structures that HOLD attribute values -
 * `MinimizedDisclosure` online, `ProximityResponseSnapshot` in proximity - and
 * record only identifiers, so the "no attribute values" property is exercised
 * against structures that could violate it.
 *
 * Four types have no upstream producer anywhere in this core: `DPAReport`,
 * `CredentialDeletion`, `CredentialReissuance` and `OtherTransaction`. Their
 * writers are explicitly caller-composed and say so. They activate no flow, no
 * backend and no application shell, and the real DPA surface and the FULL
 * reissuance producers stay with their existing owners.
 *
 * No flow signature changes here. Seven modules outside this task compile
 * against this core, and widening a flow to carry a store would reach every
 * one of them.
 */
object LocalHistoryWriters {
    /**
     * An online presentation, written from the client's own observable state
     * and the disclosure it actually produced.
     */
    fun onlinePresentation(
        transactionIdentifier: String,
        time: String,
        state: OnlinePresentationState,
        authorization: DisclosureAuthorization,
        minimized: MinimizedDisclosure?,
        relyingParty: HistoryParty,
        intermediary: HistoryIntermediary?,
        registrarUrl: String,
        intendedPurposes: List<String>,
        privacyPolicyReferences: List<String>,
        supervisingAuthority: SupervisingAuthority,
        credentialTypes: List<String>,
        nonCompletionReason: String?,
    ): LocalHistoryRecord {
        val completed = state == OnlinePresentationState.RESPONDED && minimized != null
        return LocalHistoryRecord(
            HistoryEnvelope(
                transactionIdentifier, time, TransactionType.Presentation, result(completed),
            ),
            PresentationPayload(
                relyingParty = relyingParty,
                intermediaryPresent = intermediary != null,
                intermediary = intermediary,
                registrarUrl = registrarUrl,
                intendedPurposes = intendedPurposes,
                privacyPolicyReferences = privacyPolicyReferences,
                supervisingAuthority = supervisingAuthority,
                credentialTypes = credentialTypes,
                // Requested identifiers come from the authorised choice; presented
                // identifiers are the KEYS of what actually left the wallet. The
                // values that key map holds are deliberately not read.
                requestedClaimIdentifiers = authorization.chosenAttributes.sorted(),
                presentedClaimIdentifiers = minimized?.attributes?.keys?.sorted().orEmpty(),
                nonCompletionReason = cause(completed, nonCompletionReason),
            ),
        )
    }

    /**
     * A proximity presentation, written from the reader's request and the
     * device response the client actually returned.
     *
     * It is a separate writer rather than a reuse of the online one: proximity
     * has no `OnlinePresentationState`, its requested identifiers come from the
     * reader's own request instead of an online authorisation, and its
     * credential type is the mdoc document type the exchange named. A refused
     * proximity exchange returns no snapshot at all, which is exactly what a
     * non-completed proximity record is written from.
     */
    fun proximityPresentation(
        transactionIdentifier: String,
        time: String,
        request: ProximityPresentationRequest,
        snapshot: ProximityResponseSnapshot?,
        relyingParty: HistoryParty,
        intermediary: HistoryIntermediary?,
        registrarUrl: String,
        intendedPurposes: List<String>,
        privacyPolicyReferences: List<String>,
        supervisingAuthority: SupervisingAuthority,
        nonCompletionReason: String?,
    ): LocalHistoryRecord {
        val completed = snapshot != null
        return LocalHistoryRecord(
            HistoryEnvelope(
                transactionIdentifier, time, TransactionType.Presentation, result(completed),
            ),
            PresentationPayload(
                relyingParty = relyingParty,
                intermediaryPresent = intermediary != null,
                intermediary = intermediary,
                registrarUrl = registrarUrl,
                intendedPurposes = intendedPurposes,
                privacyPolicyReferences = privacyPolicyReferences,
                supervisingAuthority = supervisingAuthority,
                credentialTypes = listOf(request.documentType),
                requestedClaimIdentifiers = request.requestedAttributes.sorted(),
                // The snapshot names what the device response disclosed. Its
                // values never enter this core's history at all.
                presentedClaimIdentifiers = snapshot?.disclosedAttributes?.sorted().orEmpty(),
                nonCompletionReason = cause(completed, nonCompletionReason),
            ),
        )
    }

    fun signingSealing(
        transactionIdentifier: String,
        time: String,
        state: SyntheticSigningState,
        receipt: SyntheticSigningReceipt?,
        provider: HistoryParty,
        signingTransactionIdentifier: String,
        certificateIdentifier: String,
        dtbsrDigest: String,
        fileIdentifier: String?,
        fileName: String?,
        fileSizeBytes: Long?,
        testCertificateReference: String,
        testCertificateStatus: SyntheticTestCertificateStatus,
        nonCompletionReason: String?,
    ): LocalHistoryRecord {
        val completed = state == SyntheticSigningState.FINALIZED && receipt != null
        return LocalHistoryRecord(
            HistoryEnvelope(
                transactionIdentifier, time, TransactionType.SigningSealing, result(completed),
            ),
            SigningSealingPayload(
                provider = provider,
                signingTransactionIdentifier = signingTransactionIdentifier,
                certificateIdentifier = certificateIdentifier,
                dtbsrDigest = dtbsrDigest,
                fileIdentifier = fileIdentifier,
                fileName = fileName,
                fileSizeBytes = fileSizeBytes,
                syntheticMarker = SYNTHETIC_SIGNING_MARKER,
                testCertificateReference = testCertificateReference,
                testCertificateStatus = testCertificateStatus,
                finalValidationOutcome = receipt?.validation ?: TypedValidationResult.INDETERMINATE,
                nonCompletionReason = cause(completed, nonCompletionReason),
            ),
        )
    }

    /**
     * A data deletion request. The local dispatch state and therefore the
     * envelope result are PRODUCER-DRIVEN: they come from the transport state
     * the purpose-bound hand-off policy actually reached.
     *
     * The claim identifiers are supplied by the caller, and deliberately not
     * read off the receipt. A purpose-bound hand-off carries its own minimum
     * scope - the fields the hand-off itself needs - which is a different set
     * from the claims the user asked a relying party to erase. Recording the
     * one as the other would make the record untruthful, so the two stay apart
     * until a flow that models an erasure scope exists.
     */
    fun dataDeletionRequest(
        transactionIdentifier: String,
        time: String,
        receipt: PurposeBoundHandoffReceipt,
        claimIdentifiers: List<String>,
        relyingPartyIdentifier: String,
        relyingPartyName: String,
        destinationChannel: DpaContactChannel,
        destinationContact: String,
        nonCompletionReason: String?,
    ): LocalHistoryRecord {
        val dispatch = dispatchState(receipt.transportState)
        // Completed is the LOCAL operation finishing, which for a hand-off is
        // the wallet actually handing control to the pinned channel. A request
        // still sitting in the transport queue has been admitted, not handed
        // off, so it is NOT completed. And a hand-off that DID reach the
        // transport is still not delivery, acknowledgement or erasure, which is
        // why the dispatch state is recorded beside the result and never folded
        // into it.
        val completed = dispatch == LocalDispatchState.HANDED_OFF
        return LocalHistoryRecord(
            HistoryEnvelope(
                transactionIdentifier, time, TransactionType.DataDeletionRequest, result(completed),
            ),
            DataDeletionRequestPayload(
                relyingPartyIdentifier = relyingPartyIdentifier,
                relyingPartyName = relyingPartyName,
                claimIdentifiers = claimIdentifiers.sorted(),
                destinationChannel = destinationChannel,
                destinationContact = destinationContact,
                localDispatchState = dispatch,
                nonCompletionReason = cause(completed, nonCompletionReason),
            ),
        )
    }

    /**
     * A DPA report. CALLER-COMPOSED: no core in this repository initiates one,
     * so there is no producer output to derive from and nothing here starts a
     * report, opens a channel or reaches a supervisory authority. The real DPA
     * initiation surface stays with its existing owner.
     */
    fun dpaReport(
        transactionIdentifier: String,
        time: String,
        authorityName: String,
        authorityCountry: String,
        channel: DpaContactChannel,
        initiationTarget: String,
        subjectRelyingPartyIdentifier: String,
        subjectIntermediaryIdentifier: String?,
        requestedClaimIdentifiers: List<String>,
        dispatch: LocalDispatchState,
        recipientAcknowledgementReference: String?,
        nonCompletionReason: String?,
    ): LocalHistoryRecord {
        // Same rule as the hand-off above: only an actually dispatched report
        // has finished its local operation. A report still queued has not.
        val completed = dispatch == LocalDispatchState.HANDED_OFF
        return LocalHistoryRecord(
            HistoryEnvelope(transactionIdentifier, time, TransactionType.DPAReport, result(completed)),
            DpaReportPayload(
                authorityName = authorityName,
                authorityCountry = authorityCountry,
                channel = channel,
                initiationTarget = initiationTarget,
                subjectRelyingPartyIdentifier = subjectRelyingPartyIdentifier,
                subjectIntermediaryIdentifier = subjectIntermediaryIdentifier,
                requestedClaimIdentifiers = requestedClaimIdentifiers.sorted(),
                localDispatchState = dispatch,
                recipientAcknowledgementReference = recipientAcknowledgementReference,
                nonCompletionReason = cause(completed, nonCompletionReason),
            ),
        )
    }

    /**
     * A PID credential issuance, written from what the issuance client's own
     * state says actually happened.
     *
     * Completion is the DELTA in the client's held credentials across the
     * submit, not an outcome word the caller supplies: a credential either
     * arrived or it did not. This is also why there is no `reissuance`
     * parameter. An `AUTHENTICATED_INVALID_NONCE_NO_SIDE_EFFECTS` submit
     * re-attempts the same still-unissued credential, so the recovery submit
     * that follows is the SAME issuance operation reaching its end - never a
     * reissuance of something already issued.
     */
    fun credentialIssuance(
        transactionIdentifier: String,
        time: String,
        before: PidClientSnapshot,
        after: PidClientSnapshot,
        exchange: PidCredentialExchange,
        provider: HistoryParty,
        registrarUrl: String,
        userTriggered: Boolean,
        nonCompletionReason: String?,
    ): LocalHistoryRecord {
        val held = { snapshot: PidClientSnapshot -> snapshot.pendingCredentialCount + snapshot.activeCredentialCount }
        val completed = held(after) > held(before)
        return LocalHistoryRecord(
            HistoryEnvelope(
                transactionIdentifier, time, TransactionType.CredentialIssuance, result(completed),
            ),
            CredentialIssuancePayload(
                kind = CredentialIssuanceKind.ISSUANCE,
                provider = provider,
                requestedCount = exchange.proofCount,
                issuedCount = if (completed) exchange.credentialCount else 0,
                requestedCredentialTypes = listOf(exchange.configurationId),
                issuedCredentialTypes = if (completed) listOf(exchange.configurationId) else emptyList(),
                userTriggered = userTriggered,
                registrarUrl = registrarUrl,
                nonCompletionReason = cause(completed, nonCompletionReason),
            ),
        )
    }

    /**
     * The approved hidden single-use proof-of-age pool issuance, recorded as
     * the ONE batch operation it is.
     *
     * BOTH counts are read off the snapshot the epoch produced, and both are
     * the epoch's ISSUANCE-OPERATION facts rather than its live key inventory.
     * `targetKeyCount` is inventory: retirement and teardown are supposed to
     * empty it, and reading a history count from it would let cleanup rewrite
     * history - an epoch that really sent a 30-key request and got none back
     * would be recorded as having asked for nothing. So the requested count is
     * the epoch's own `requestedCredentialCount`, latched when the operation
     * was stated, and the issued count is its `issuedCredentialCount`, latched
     * when the batch actually committed. Neither survives as key material, and
     * the caller supplies no count at all, so a count the epoch never had is
     * not expressible here.
     *
     * Completion is that same latched fact and not a later lifecycle state: an
     * issuance that committed and was afterwards torn down or cancelled stays
     * completed, because AC1 completion is the local operation finishing, not
     * the absence of a later erasure. An epoch that never committed issued
     * nothing, which is what its `issuedCount` says.
     *
     * Nothing per-credential reaches the record - no ordinal, no status
     * reference, no generation identifier - so the history of this pool exposes
     * no offer, no management surface and no generic credential route.
     */
    fun proofOfAgeIssuance(
        transactionIdentifier: String,
        time: String,
        epoch: PoaEpochSnapshot,
        credentialType: String,
        provider: HistoryParty,
        registrarUrl: String,
        nonCompletionReason: String?,
    ): LocalHistoryRecord {
        val completed = epoch.issuedCredentialCount > 0
        return LocalHistoryRecord(
            HistoryEnvelope(
                transactionIdentifier, time, TransactionType.CredentialIssuance, result(completed),
            ),
            CredentialIssuancePayload(
                kind = CredentialIssuanceKind.ISSUANCE,
                provider = provider,
                requestedCount = epoch.requestedCredentialCount,
                issuedCount = epoch.issuedCredentialCount,
                requestedCredentialTypes = listOf(credentialType),
                issuedCredentialTypes = if (completed) listOf(credentialType) else emptyList(),
                // The pool refills itself on its own schedule; no user asked.
                userTriggered = false,
                registrarUrl = registrarUrl,
                nonCompletionReason = cause(completed, nonCompletionReason),
            ),
        )
    }

    /** TS10 1.2 uses OtherTransaction for local export and import. */
    fun migration(
        transactionIdentifier: String,
        time: String,
        action: MigrationHistoryAction,
        disposition: MigrationDisposition,
        reason: MigrationReason? = null,
    ): LocalHistoryRecord = otherTransaction(
        transactionIdentifier, time, disposition == MigrationDisposition.SUCCESS,
        "$TS10_MIGRATION_PROFILE ${action.name.lowercase()}",
        mapOf("project_event" to "${TS10_MIGRATION_PROFILE}.${action.name.lowercase()}.${disposition.name.lowercase()}"),
        reason?.name ?: disposition.name,
    )

    /** A distinct destination reissuance operation recorded after the issuer flow reports its result. */
    fun credentialReissuance(
        transactionIdentifier: String,
        time: String,
        completed: Boolean,
        provider: HistoryParty,
        requestedCount: Int,
        issuedCount: Int,
        requestedCredentialTypes: List<String>,
        issuedCredentialTypes: List<String>,
        userTriggered: Boolean,
        registrarUrl: String,
        nonCompletionReason: String?,
    ): LocalHistoryRecord = LocalHistoryRecord(
        HistoryEnvelope(transactionIdentifier, time, TransactionType.CredentialReissuance, result(completed)),
        CredentialIssuancePayload(
            kind = CredentialIssuanceKind.REISSUANCE,
            provider = provider,
            requestedCount = requestedCount,
            issuedCount = issuedCount,
            requestedCredentialTypes = requestedCredentialTypes,
            issuedCredentialTypes = issuedCredentialTypes,
            userTriggered = userTriggered,
            registrarUrl = registrarUrl,
            nonCompletionReason = cause(completed, nonCompletionReason),
        ),
    )

    /**
     * A local credential deletion. CALLER-COMPOSED: this core holds no
     * credential store to delete from, and the record is a LOCAL deletion, not
     * issuer revocation.
     */
    fun credentialDeletion(
        transactionIdentifier: String,
        time: String,
        completed: Boolean,
        credentialType: String,
        issuerIdentifier: String,
        issuerName: String,
        nonCompletionReason: String?,
    ): LocalHistoryRecord = LocalHistoryRecord(
        HistoryEnvelope(transactionIdentifier, time, TransactionType.CredentialDeletion, result(completed)),
        CredentialDeletionPayload(
            credentialType = credentialType,
            issuerIdentifier = issuerIdentifier,
            issuerName = issuerName,
            nonCompletionReason = cause(completed, nonCompletionReason),
        ),
    )

    /**
     * A project event with no pinned type. CALLER-COMPOSED, and never a way to
     * record one of the pinned types under another name - the oracle refuses
     * that separately.
     */
    fun otherTransaction(
        transactionIdentifier: String,
        time: String,
        completed: Boolean,
        description: String,
        projectFields: Map<String, String>,
        nonCompletionReason: String?,
    ): LocalHistoryRecord = LocalHistoryRecord(
        HistoryEnvelope(transactionIdentifier, time, TransactionType.OtherTransaction, result(completed)),
        OtherTransactionPayload(
            description = description,
            projectFields = projectFields,
            nonCompletionReason = cause(completed, nonCompletionReason),
        ),
    )

    private fun result(completed: Boolean): TransactionResult =
        if (completed) TransactionResult.Completed else TransactionResult.NotCompleted

    private fun cause(completed: Boolean, reason: String?): String? = if (completed) null else reason

    private fun dispatchState(state: HandoffTransportState): LocalDispatchState = when (state) {
        HandoffTransportState.QUEUED -> LocalDispatchState.INITIATED
        HandoffTransportState.HANDED_OFF, HandoffTransportState.RECEIVED -> LocalDispatchState.HANDED_OFF
        HandoffTransportState.FAILED_RETRYABLE, HandoffTransportState.FAILED_FINAL -> LocalDispatchState.FAILED
        HandoffTransportState.EXPIRED, HandoffTransportState.DELETED -> LocalDispatchState.CANCELLED
    }
}
