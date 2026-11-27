package bg.openwallet.androidwallet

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
