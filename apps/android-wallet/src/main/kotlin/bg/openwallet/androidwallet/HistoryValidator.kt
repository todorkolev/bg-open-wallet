package bg.openwallet.androidwallet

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
        is JsonResponseNumber -> error("Response number in local history")
        is JsonCredential -> throw HistoryContractViolation("CREDENTIAL_VALUE", "local history")
    }
}
