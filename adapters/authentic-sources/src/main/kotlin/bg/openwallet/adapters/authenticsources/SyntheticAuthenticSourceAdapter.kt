package bg.openwallet.adapters.authenticsources

import bg.openwallet.services.catalogue.CatalogueEnvelope
import bg.openwallet.services.catalogue.CatalogueRefusal
import java.security.MessageDigest
import java.text.Normalizer
import java.time.Duration
import java.time.Instant
import java.time.LocalDate
import java.time.format.DateTimeFormatter
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap

/** Synthetic-only implementation of the CTR-003 authentic-source boundary. */
class SyntheticAuthenticSourceAdapter private constructor(
    private val clock: () -> Instant,
    records: List<SyntheticRecord>,
    private val store: BoundedResultStore,
    enforceGeneratedRegistry: Boolean,
    private val cataloguePolicy: CatalogueSourcePolicy? = null,
) {
    constructor(clock: () -> Instant) : this(
        clock,
        SyntheticRegistry.generate(),
        BoundedResultStore(clock),
        true,
    )

    constructor(clock: () -> Instant, cataloguePolicy: CatalogueSourcePolicy) : this(
        clock, SyntheticRegistry.generate(), BoundedResultStore(clock), true, cataloguePolicy,
    )

    private val records = records.toList()
    private val registryBytes = Jcs.encode(SyntheticRegistry.document(this.records))
    val registryDigest: String = sha256Hex(registryBytes)

    init {
        require(!enforceGeneratedRegistry || this.records == SyntheticRegistry.generate()) {
            "only the deterministic generated registry is admitted"
        }
        require(this.records.all(SyntheticRecord::isSynthetic)) {
            "registry contains a non-synthetic record"
        }
    }

    fun lookup(request: LookupEnvelope, sourceId: String): AdapterDecision {
        validateLookupEnvelope(request)?.let { return AdapterDecision.refused(it) }
        try {
            cataloguePolicy?.requireSourceProfile(request.payload.sourceProfileId)
        } catch (failure: CatalogueRefusal) {
            return AdapterDecision.refused("CATALOGUE_SNAPSHOT_${failure.reason.name}")
        }
        if (!sourceId.startsWith("SYN-")) {
            return AdapterDecision.refused("SOURCE_IDENTIFIER_NOT_SYNTHETIC")
        }

        val now = clock()
        if (!now.isBefore(request.payload.freshUntil)) {
            return AdapterDecision.refused("SOURCE_RESULT_STALE")
        }
        val candidates = records.filter { it.sourceId == sourceId }
        val outcome = when {
            candidates.isEmpty() -> SourceOutcome.NO_MATCH
            candidates.size > 1 -> SourceOutcome.AMBIGUOUS
            !candidates.single().hasAllMandatoryClaims() -> SourceOutcome.PARTIAL_MATCH
            candidates.single().authority != SyntheticRegistry.AUTHORITY -> SourceOutcome.WRONG_AUTHORITY
            now.isBefore(candidates.single().validFrom) || !now.isBefore(candidates.single().validUntil) ->
                SourceOutcome.STALE
            else -> SourceOutcome.EXACT_MATCH
        }

        if (outcome != SourceOutcome.EXACT_MATCH && outcome != SourceOutcome.NO_MATCH) {
            return AdapterDecision.refused(outcome.refusalCode)
        }

        val record = candidates.singleOrNull()
        val snapshot = record?.let(SyntheticRegistry::snapshot)
        val snapshotBytes = snapshot?.let(Jcs::encode)
        val snapshotDigest = snapshotBytes?.let(::sha256Hex) ?: request.payload.sourceSnapshotDigest
        if (snapshot != null && snapshotDigest != request.payload.sourceSnapshotDigest) {
            return AdapterDecision.refused("SOURCE_SNAPSHOT_BINDING_MISMATCH")
        }
        val provenanceDigest = snapshot
            ?.get("canonical_pid_record")
            ?.let { it as Map<*, *> }
            ?.get("provenance")
            ?.let(Jcs::encode)
            ?.let(::sha256Hex)
            ?: sha256Hex(Jcs.encode(emptyMap<String, Any>()))
        val result = DecisionEnvelope.from(
            request,
            DecisionPayload(
                decision = outcome.contractDecision,
                issuanceBindingDigest = issuanceBindingDigest(request.payload, snapshotDigest),
                provenanceDigest = provenanceDigest,
                reasonCode = if (outcome == SourceOutcome.EXACT_MATCH) {
                    "SYNTHETIC_EXACT_MATCH"
                } else {
                    "SYNTHETIC_NO_MATCH"
                },
                transactionId = request.payload.transactionId,
            ),
        )
        return try {
            store.put(request.payload.transactionId, PersistedResult.from(request.payload, result.payload, now))
            AdapterDecision.accepted(result, snapshotBytes)
        } catch (_: IllegalArgumentException) {
            AdapterDecision.refused("PERSISTENCE_CONFLICTING_REPLAY")
        } catch (_: IllegalStateException) {
            AdapterDecision.refused("PERSISTENCE_CAPACITY_EXCEEDED")
        }
    }

    fun validateResult(request: LookupEnvelope, result: DecisionEnvelope): AdapterDecision {
        validateLookupEnvelope(request)?.let { return AdapterDecision.refused(it) }
        validateDecisionEnvelope(result)?.let { return AdapterDecision.refused(it) }
        if (!clock().isBefore(request.payload.freshUntil)) {
            return AdapterDecision.refused("SOURCE_RESULT_STALE")
        }
        if (result.binding != request.binding) {
            return AdapterDecision.refused("SOURCE_ENVELOPE_BINDING_MISMATCH")
        }
        if (result.messageId != request.messageId) {
            return AdapterDecision.refused("SOURCE_ENVELOPE_BINDING_MISMATCH")
        }
        if (result.payload.transactionId != request.payload.transactionId) {
            return AdapterDecision.refused("SOURCE_TRANSACTION_BINDING_MISMATCH")
        }
        val expected = issuanceBindingDigest(request.payload, request.payload.sourceSnapshotDigest)
        if (result.payload.issuanceBindingDigest != expected) {
            return AdapterDecision.refused("SOURCE_ISSUANCE_BINDING_MISMATCH")
        }
        if (result.payload.decision == "PARTIAL_MATCH") {
            return AdapterDecision.refused("SOURCE_PARTIAL_MATCH")
        }
        if (result.payload.decision == "AMBIGUOUS") {
            return AdapterDecision.refused("SOURCE_AMBIGUOUS_MATCH")
        }
        return AdapterDecision.accepted(result, null)
    }

    /** The inherited E2E endpoint remains disabled. FULL refresh is an independent policy-plane command. */
    fun invokeCatalogue(@Suppress("UNUSED_PARAMETER") request: Any?): AdapterDecision =
        AdapterDecision.refused("CATALOGUE_ROUTE_DISABLED")

    fun refreshCatalogue(envelope: CatalogueEnvelope?) {
        val policy = cataloguePolicy ?: error("CATALOGUE_ROUTE_DISABLED")
        policy.refresh(envelope)
    }

    fun deleteTransaction(transactionId: String): Boolean = store.delete(transactionId)

    fun purgeExpired(): Int = store.purgeExpired()

    fun persisted(transactionId: String): PersistedResult? = store.get(transactionId)

    private fun validateLookupEnvelope(request: LookupEnvelope): String? {
        validateCommonEnvelope(
            request.binding,
            request.contractId,
            request.messageId,
            request.privacyContext,
            request.productionClaim,
            request.protocolVersion,
            request.schemaVersion,
        )?.let { return it }
        if (request.messageType != "lookup_pid_source" || request.operation != "LOOKUP_PID_AUTHENTIC_SOURCE") {
            return "SOURCE_LOOKUP_CONTRACT_MISMATCH"
        }
        val payload = request.payload
        if (!payload.authorizationDigest.matches(LOWER_HEX_64)) return "SOURCE_AUTHORIZATION_MISSING"
        if (payload.sourceProfileId != SyntheticRegistry.PROFILE) return "SOURCE_PROFILE_UNKNOWN"
        if (payload.sourceSchemaVersion != SyntheticRegistry.SCHEMA_VERSION) return "SOURCE_SCHEMA_MISMATCH"
        if (payload.purpose != "PID_ISSUANCE") return "SOURCE_PURPOSE_MISMATCH"
        if (!payload.sourceSnapshotDigest.matches(LOWER_HEX_64)) return "SOURCE_SNAPSHOT_DIGEST_INVALID"
        if (!payload.transactionId.matches(OPAQUE_22)) return "SOURCE_TRANSACTION_BINDING_MISSING"
        return null
    }

    private fun validateDecisionEnvelope(result: DecisionEnvelope): String? {
        validateCommonEnvelope(
            result.binding,
            result.contractId,
            result.messageId,
            result.privacyContext,
            result.productionClaim,
            result.protocolVersion,
            result.schemaVersion,
        )?.let { return it }
        if (result.messageType != "source_decision" || result.operation != "RETURN_SOURCE_DECISION") {
            return "SOURCE_DECISION_CONTRACT_MISMATCH"
        }
        if (result.payload.decision !in DECISIONS) return "SOURCE_DECISION_CONTRACT_MISMATCH"
        if (!result.payload.issuanceBindingDigest.matches(LOWER_HEX_64)) return "SOURCE_ISSUANCE_BINDING_MISMATCH"
        if (!result.payload.provenanceDigest.matches(LOWER_HEX_64)) return "SOURCE_PROVENANCE_INVALID"
        if (!result.payload.reasonCode.matches(REASON_CODE)) return "SOURCE_REASON_CODE_INVALID"
        if (!result.payload.transactionId.matches(OPAQUE_22)) return "SOURCE_TRANSACTION_BINDING_MISSING"
        return null
    }

    companion object {
        private val LOWER_HEX_64 = Regex("^[0-9a-f]{64}$")
        private val OPAQUE_22 = Regex("^[A-Za-z0-9_-]{22}$")
        private val REASON_CODE = Regex("^[A-Za-z0-9_-]{16,128}$")
        private val DECISIONS = setOf("EXACT_MATCH", "NO_MATCH", "PARTIAL_MATCH", "AMBIGUOUS")

        internal fun withTestRecords(
            clock: () -> Instant,
            records: List<SyntheticRecord>,
            store: BoundedResultStore = BoundedResultStore(clock),
        ): SyntheticAuthenticSourceAdapter = SyntheticAuthenticSourceAdapter(clock, records, store, false)

        fun issuanceBindingDigest(request: LookupPayload, snapshotDigest: String): String = sha256Hex(
            Jcs.encode(
                linkedMapOf(
                    "authorization_digest" to request.authorizationDigest,
                    "fresh_until" to DateTimeFormatter.ISO_INSTANT.format(request.freshUntil),
                    "purpose" to request.purpose,
                    "source_profile_id" to request.sourceProfileId,
                    "source_schema_version" to request.sourceSchemaVersion,
                    "source_snapshot_digest" to snapshotDigest,
                    "transaction_id" to request.transactionId,
                ),
            ),
        )

        fun sha256Hex(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256")
            .digest(bytes)
            .joinToString("") { "%02x".format(it) }

        private fun validateCommonEnvelope(
            binding: ContractBinding,
            contractId: String,
            messageId: String,
            privacyContext: PrivacyContext,
            productionClaim: Boolean,
            protocolVersion: String,
            schemaVersion: String,
        ): String? {
            if (!binding.isValid()) return "SOURCE_CONTRACT_BINDING_MISMATCH"
            if (contractId != "CTR-003" || !messageId.matches(OPAQUE_22)) return "SOURCE_CONTRACT_ENVELOPE_MISMATCH"
            if (privacyContext != PrivacyContext()) return "SOURCE_PRIVACY_CONTEXT_MISMATCH"
            if (productionClaim) return "SOURCE_PRODUCTION_CLAIM_FORBIDDEN"
            if (protocolVersion != "synthetic-authentic-source-v1" || schemaVersion != "1.0.0") {
                return "SOURCE_CONTRACT_VERSION_MISMATCH"
            }
            return null
        }
    }
}

data class ContractBinding(
    val canonicalContractRowSha256: String = "63e855f8354019e3dd39ba07419c2ed2eed3ff4c2c66a2dc7e245c18ab02c9e6",
    val canonicalInputSetDigest: String = "eefb8164806a8fe56e4e7718aab84add8bd205ad31bdaf1c99381b2317782262",
    val executionOverlay: String = "SYNTHETIC_E2E_V1",
    val profileId: String = "onboarding-synthetic-v1",
    val profileSha256: String = "544d0e8848e30a2e307f51e970a16cc2a026793394d226d49929e833f3837e01",
    val requestId: String,
    val runId: String,
    val sourceBaseCommit: String = "e448f7a8d6435cc9f47d1c76b99217632a439a9e",
) {
    fun isValid(): Boolean =
        canonicalContractRowSha256 == "63e855f8354019e3dd39ba07419c2ed2eed3ff4c2c66a2dc7e245c18ab02c9e6" &&
            canonicalInputSetDigest == "eefb8164806a8fe56e4e7718aab84add8bd205ad31bdaf1c99381b2317782262" &&
            executionOverlay == "SYNTHETIC_E2E_V1" &&
            profileId == "onboarding-synthetic-v1" &&
            profileSha256 == "544d0e8848e30a2e307f51e970a16cc2a026793394d226d49929e833f3837e01" &&
            requestId.matches(OPAQUE_22) && runId.matches(OPAQUE_22) &&
            sourceBaseCommit == "e448f7a8d6435cc9f47d1c76b99217632a439a9e"

    companion object {
        private val OPAQUE_22 = Regex("^[A-Za-z0-9_-]{22}$")
    }
}

data class PrivacyContext(
    val classification: String = "D3",
    val identifierScope: String = "RUN_LOCAL",
    val telemetry: String = "PROHIBITED",
)

data class LookupPayload(
    val authorizationDigest: String,
    val freshUntil: Instant,
    val purpose: String,
    val sourceProfileId: String,
    val sourceSchemaVersion: String,
    val sourceSnapshotDigest: String,
    val transactionId: String,
)

data class LookupEnvelope(
    val binding: ContractBinding,
    val messageId: String,
    val payload: LookupPayload,
    val contractId: String = "CTR-003",
    val messageType: String = "lookup_pid_source",
    val operation: String = "LOOKUP_PID_AUTHENTIC_SOURCE",
    val privacyContext: PrivacyContext = PrivacyContext(),
    val productionClaim: Boolean = false,
    val protocolVersion: String = "synthetic-authentic-source-v1",
    val schemaVersion: String = "1.0.0",
) {
    fun document(): Map<String, Any> = commonDocument(
        binding,
        contractId,
        messageId,
        messageType,
        operation,
        linkedMapOf(
            "authorization_digest" to payload.authorizationDigest,
            "fresh_until" to DateTimeFormatter.ISO_INSTANT.format(payload.freshUntil),
            "purpose" to payload.purpose,
            "source_profile_id" to payload.sourceProfileId,
            "source_schema_version" to payload.sourceSchemaVersion,
            "source_snapshot_digest" to payload.sourceSnapshotDigest,
            "transaction_id" to payload.transactionId,
        ),
        privacyContext,
        productionClaim,
        protocolVersion,
        schemaVersion,
    )
}

data class DecisionPayload(
    val decision: String,
    val issuanceBindingDigest: String,
    val provenanceDigest: String,
    val reasonCode: String,
    val transactionId: String,
)

data class DecisionEnvelope(
    val binding: ContractBinding,
    val messageId: String,
    val payload: DecisionPayload,
    val contractId: String = "CTR-003",
    val messageType: String = "source_decision",
    val operation: String = "RETURN_SOURCE_DECISION",
    val privacyContext: PrivacyContext = PrivacyContext(),
    val productionClaim: Boolean = false,
    val protocolVersion: String = "synthetic-authentic-source-v1",
    val schemaVersion: String = "1.0.0",
) {
    fun document(): Map<String, Any> = commonDocument(
        binding,
        contractId,
        messageId,
        messageType,
        operation,
        linkedMapOf(
            "decision" to payload.decision,
            "issuance_binding_digest" to payload.issuanceBindingDigest,
            "provenance_digest" to payload.provenanceDigest,
            "reason_code" to payload.reasonCode,
            "transaction_id" to payload.transactionId,
        ),
        privacyContext,
        productionClaim,
        protocolVersion,
        schemaVersion,
    )

    companion object {
        fun from(request: LookupEnvelope, payload: DecisionPayload): DecisionEnvelope = DecisionEnvelope(
            binding = request.binding,
            messageId = request.messageId,
            payload = payload,
        )
    }
}

private fun commonDocument(
    binding: ContractBinding,
    contractId: String,
    messageId: String,
    messageType: String,
    operation: String,
    payload: Map<String, Any>,
    privacyContext: PrivacyContext,
    productionClaim: Boolean,
    protocolVersion: String,
    schemaVersion: String,
): Map<String, Any> = linkedMapOf(
    "binding" to linkedMapOf(
        "canonical_contract_row_sha256" to binding.canonicalContractRowSha256,
        "canonical_input_set_digest" to binding.canonicalInputSetDigest,
        "execution_overlay" to binding.executionOverlay,
        "profile_id" to binding.profileId,
        "profile_sha256" to binding.profileSha256,
        "request_id" to binding.requestId,
        "run_id" to binding.runId,
        "source_base_commit" to binding.sourceBaseCommit,
    ),
    "contract_id" to contractId,
    "message_id" to messageId,
    "message_type" to messageType,
    "operation" to operation,
    "payload" to payload,
    "privacy_context" to linkedMapOf(
        "classification" to privacyContext.classification,
        "identifier_scope" to privacyContext.identifierScope,
        "telemetry" to privacyContext.telemetry,
    ),
    "production_claim" to productionClaim,
    "protocol_version" to protocolVersion,
    "schema_version" to schemaVersion,
)

data class AdapterDecision(
    val accepted: Boolean,
    val refusalReason: String?,
    val envelope: DecisionEnvelope?,
    val snapshotJcs: ByteArray?,
) {
    companion object {
        fun refused(reason: String) = AdapterDecision(false, reason, null, null)
        fun accepted(envelope: DecisionEnvelope, snapshot: ByteArray?) =
            AdapterDecision(true, null, envelope, snapshot)
    }
}

enum class SourceOutcome(val contractDecision: String, val refusalCode: String) {
    EXACT_MATCH("EXACT_MATCH", ""),
    NO_MATCH("NO_MATCH", ""),
    PARTIAL_MATCH("PARTIAL_MATCH", "SOURCE_PARTIAL_MATCH"),
    AMBIGUOUS("AMBIGUOUS", "SOURCE_AMBIGUOUS_MATCH"),
    STALE("NO_MATCH", "SOURCE_RESULT_STALE"),
    WRONG_AUTHORITY("NO_MATCH", "SOURCE_AUTHORITY_MISMATCH"),
}

data class SyntheticRecord(
    val sourceId: String,
    val sourceRecordVersion: String,
    val authority: String,
    val retrievedAt: Instant,
    val validFrom: Instant,
    val validUntil: Instant,
    val claims: Map<String, Any>,
    val provenance: Map<String, Map<String, String>>,
) {
    fun isSynthetic(): Boolean =
        sourceId.startsWith("SYN-") && strings(claims).none(EGN_LNCH_LIKE::matches) &&
            claims["personal_administrative_number"]?.toString()?.startsWith("SYN-") != false

    fun hasAllMandatoryClaims(): Boolean =
        MANDATORY_CLAIMS.all(claims::containsKey) && claims.keys == provenance.keys &&
            strings(claims).all { it == Normalizer.normalize(it, Normalizer.Form.NFC) } &&
            runCatching { LocalDate.parse(claims.getValue("birth_date").toString()) }.isSuccess &&
            claims.getValue("nationality").toString().matches(ISO_ALPHA_2) &&
            claims.getValue("issuing_country").toString().matches(ISO_ALPHA_2)

    companion object {
        val MANDATORY_CLAIMS = setOf(
            "family_name", "given_name", "birth_date", "birth_place", "nationality",
            "issuing_authority", "issuing_country", "portrait",
        )
        private val ISO_ALPHA_2 = Regex("^[A-Z]{2}$")
        private val EGN_LNCH_LIKE = Regex("^[0-9]{10}$")

        private fun strings(value: Any?): Sequence<String> = when (value) {
            is String -> sequenceOf(value)
            is Map<*, *> -> value.asSequence().flatMap { strings(it.value) }
            is Iterable<*> -> value.asSequence().flatMap(::strings)
            else -> emptySequence()
        }
    }
}

object SyntheticRegistry {
    const val PROFILE = "synthetic-registry-v1"
    const val SCHEMA_VERSION = "SYN-PID-SNAPSHOT-V1"
    const val AUTHORITY = "SYNTHETIC_REGISTRY_LOCAL"
    private val RETRIEVED_AT = Instant.parse("2026-08-08T00:00:00Z")
    private val VALID_FROM = Instant.parse("2026-08-08T00:00:00Z")
    private val VALID_UNTIL = Instant.parse("2026-09-07T00:00:00Z")

    fun generate(): List<SyntheticRecord> = (1..3).map { ordinal ->
        val claims: Map<String, Any> = linkedMapOf(
            "family_name" to "Synthetic-Family-$ordinal",
            "given_name" to "Synthetic-Given-$ordinal",
            "birth_date" to "199${ordinal}-01-0${ordinal}",
            "birth_place" to linkedMapOf("country" to "BG", "locality" to "Synthetic-$ordinal"),
            "nationality" to "BG",
            "issuing_authority" to AUTHORITY,
            "issuing_country" to "BG",
            "portrait" to "data:image/jpeg;base64,/9j/20JHT1dfU1lOVEhFVElDX0pQRUf/2Q==",
            "personal_administrative_number" to String.format(Locale.ROOT, "SYN-PAN-%04d", ordinal),
        )
        val version = "SYN-REC-V1-$ordinal"
        SyntheticRecord(
            sourceId = String.format(Locale.ROOT, "SYN-PERSON-%04d", ordinal),
            sourceRecordVersion = version,
            authority = AUTHORITY,
            retrievedAt = RETRIEVED_AT,
            validFrom = VALID_FROM,
            validUntil = VALID_UNTIL,
            claims = claims,
            provenance = claims.keys.associateWith { claim ->
                linkedMapOf("source_field" to "generated.$claim", "source_record_version" to version)
            },
        )
    }

    fun document(records: List<SyntheticRecord>): Map<String, Any> = linkedMapOf(
        "registry_version" to "SYN-REGISTRY-V1",
        "schema_version" to SCHEMA_VERSION,
        "records" to records.map(::recordDocument),
    )

    fun snapshot(record: SyntheticRecord): Map<String, Any> = linkedMapOf(
        "domain" to "BGOW_PID_SOURCE_PROFILE_SNAPSHOT_V1",
        "source_profile" to PROFILE,
        "source_record_version" to record.sourceRecordVersion,
        "canonical_pid_record" to linkedMapOf(
            "source_id" to record.sourceId,
            "retrieved_at" to DateTimeFormatter.ISO_INSTANT.format(record.retrievedAt),
            "valid_from" to DateTimeFormatter.ISO_INSTANT.format(record.validFrom),
            "valid_until" to DateTimeFormatter.ISO_INSTANT.format(record.validUntil),
            "match_result" to "EXACT_MATCH",
            "claims" to record.claims,
            "provenance" to record.provenance,
        ),
    )

    private fun recordDocument(record: SyntheticRecord): Map<String, Any> = linkedMapOf(
        "authority" to record.authority,
        "claims" to record.claims,
        "provenance" to record.provenance,
        "retrieved_at" to DateTimeFormatter.ISO_INSTANT.format(record.retrievedAt),
        "source_id" to record.sourceId,
        "source_record_version" to record.sourceRecordVersion,
        "valid_from" to DateTimeFormatter.ISO_INSTANT.format(record.validFrom),
        "valid_until" to DateTimeFormatter.ISO_INSTANT.format(record.validUntil),
    )
}

data class PersistedResult(
    val transactionId: String,
    val sourceProfileId: String,
    val sourceSchemaVersion: String,
    val authorizationDigest: String,
    val issuanceBindingDigest: String,
    val provenanceDigest: String,
    val createdAt: Instant,
    val expiresAt: Instant,
) {
    companion object {
        fun from(request: LookupPayload, result: DecisionPayload, now: Instant) = PersistedResult(
            transactionId = request.transactionId,
            sourceProfileId = request.sourceProfileId,
            sourceSchemaVersion = request.sourceSchemaVersion,
            authorizationDigest = request.authorizationDigest,
            issuanceBindingDigest = result.issuanceBindingDigest,
            provenanceDigest = result.provenanceDigest,
            createdAt = now,
            expiresAt = minOf(request.freshUntil, now.plus(Duration.ofMinutes(15))),
        )
    }
}

class BoundedResultStore(
    private val clock: () -> Instant,
    private val maxEntries: Int = DEFAULT_MAX_ENTRIES,
) {
    init {
        require(maxEntries > 0) { "maxEntries must be positive" }
    }

    private val values = ConcurrentHashMap<String, PersistedResult>()
    private val capacityLock = Any()

    fun put(key: String, value: PersistedResult) {
        require(value.expiresAt <= value.createdAt.plus(Duration.ofMinutes(15)))
        synchronized(capacityLock) {
            if (!values.containsKey(key) && values.size >= maxEntries) {
                purgeExpired()
                if (values.size >= maxEntries) {
                    throw IllegalStateException("result store capacity exceeded")
                }
            }
            values.compute(key) { _, existing ->
                if (existing == null) {
                    value
                } else {
                    require(
                        existing.transactionId == value.transactionId &&
                            existing.sourceProfileId == value.sourceProfileId &&
                            existing.sourceSchemaVersion == value.sourceSchemaVersion &&
                            existing.authorizationDigest == value.authorizationDigest &&
                            existing.issuanceBindingDigest == value.issuanceBindingDigest &&
                            existing.provenanceDigest == value.provenanceDigest,
                    ) { "conflicting transaction replay" }
                    existing
                }
            }
        }
    }

    fun get(key: String): PersistedResult? = values[key]?.takeUnless { !clock().isBefore(it.expiresAt) }

    fun delete(key: String): Boolean = values.remove(key) != null

    fun purgeExpired(): Int {
        val now = clock()
        var removed = 0
        values.entries.removeIf { entry ->
            if (!now.isBefore(entry.value.expiresAt) && values.remove(entry.key, entry.value)) {
                removed += 1
                true
            } else {
                false
            }
        }
        return removed
    }

    companion object {
        const val DEFAULT_MAX_ENTRIES: Int = 4096
    }
}

/** RFC 8785 serializer for the adapter's integer/string/boolean/null data domain. */
object Jcs {
    fun encode(value: Any?): ByteArray = render(value).toByteArray(Charsets.UTF_8)

    private fun render(value: Any?): String = when (value) {
        null -> "null"
        is Boolean, is Byte, is Short, is Int, is Long -> value.toString()
        is String -> quote(value)
        is Map<*, *> -> value.entries
            .map { require(it.key is String); it.key as String to it.value }
            .sortedBy { it.first }
            .joinToString(separator = ",", prefix = "{", postfix = "}") { (key, item) ->
                "${quote(key)}:${render(item)}"
            }
        is Iterable<*> -> value.joinToString(separator = ",", prefix = "[", postfix = "]") { render(it) }
        else -> error("unsupported JCS value: ${value::class.qualifiedName}")
    }

    private fun quote(value: String): String = buildString {
        append('"')
        value.forEach { char ->
            when (char) {
                '"' -> append("\\\"")
                '\\' -> append("\\\\")
                '\b' -> append("\\b")
                '\u000C' -> append("\\f")
                '\n' -> append("\\n")
                '\r' -> append("\\r")
                '\t' -> append("\\t")
                else -> if (char.code < 0x20) append("\\u%04x".format(char.code)) else append(char)
            }
        }
        append('"')
    }
}
