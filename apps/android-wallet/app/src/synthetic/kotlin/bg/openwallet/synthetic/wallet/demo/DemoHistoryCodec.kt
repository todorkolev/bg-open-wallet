package bg.openwallet.synthetic.wallet.demo

import bg.openwallet.androidwallet.*
import bg.openwallet.androidwallet.demo.SyntheticCorePrimitives
import bg.openwallet.synthetic.wallet.objectOf

/** Decode only the types this provider writes, then verify the core's canonical round trip. */
internal object DemoHistoryCodec {
    fun decode(bytes: ByteArray): LocalHistoryRecord {
        val fields = objectOf(bytes)
        fun text(name: String) = fields.getValue(name) as String
        fun optional(name: String) = fields[name] as? String
        fun texts(name: String) = (fields.getValue(name) as List<*>).map { it as String }
        fun party(prefix: String) = HistoryParty(
            text("${prefix}Identifier"), text("${prefix}Type"), text("${prefix}Name"),
            text("${prefix}Contact"), text("${prefix}Country"),
        )
        val reason = optional("nonCompletionReason")
        val type = TransactionType.valueOf(text("transactionType"))
        val payload = when (type) {
            TransactionType.Presentation -> PresentationPayload(
                party("relyingParty"), text("intermediaryPresent").toBooleanStrict(),
                optional("intermediaryIdentifier")?.let { HistoryIntermediary(it, text("intermediaryName"), text("intermediaryContact")) },
                text("registrarUrl"), texts("intendedPurposes"), texts("privacyPolicyReferences"),
                SupervisingAuthority(text("supervisingAuthorityName"), text("supervisingAuthorityCountry"), text("supervisingAuthorityContact")),
                texts("credentialTypes"), texts("requestedClaimIdentifiers"), texts("presentedClaimIdentifiers"), reason,
            )
            TransactionType.SigningSealing -> SigningSealingPayload(
                party("provider"), text("signingTransactionIdentifier"), text("certificateIdentifier"), text("dtbsrDigest"),
                optional("fileIdentifier"), optional("fileName"), fields["fileSizeBytes"] as? Long,
                text("syntheticMarker"), text("testCertificateReference"), SyntheticTestCertificateStatus.valueOf(text("testCertificateStatus")),
                TypedValidationResult.valueOf(text("finalValidationOutcome")), reason,
            )
            TransactionType.CredentialIssuance, TransactionType.CredentialReissuance -> CredentialIssuancePayload(
                CredentialIssuanceKind.entries.single { it.transactionType == type }, party("provider"), (fields.getValue("requestedCount") as Long).toInt(),
                (fields.getValue("issuedCount") as Long).toInt(), texts("requestedCredentialTypes"), texts("issuedCredentialTypes"),
                text("userTriggered").toBooleanStrict(), text("registrarUrl"), reason,
            )
            TransactionType.CredentialDeletion -> CredentialDeletionPayload(
                text("credentialType"), text("issuerIdentifier"), text("issuerName"), reason,
            )
            TransactionType.DPAReport -> DpaReportPayload(
                text("authorityName"), text("authorityCountry"),
                DpaContactChannel.entries.first { it.wireValue == text("channel") },
                text("initiationTarget"), text("subjectRelyingPartyIdentifier"), optional("subjectIntermediaryIdentifier"),
                texts("requestedClaimIdentifiers"), LocalDispatchState.valueOf(text("localDispatchState")),
                optional("recipientAcknowledgementReference"), reason,
            )
            TransactionType.OtherTransaction -> OtherTransactionPayload(
                text("description"),
                APPROVED_OTHER_TRANSACTION_FIELDS.mapNotNull { key -> optional(key)?.let { key to it } }.toMap(),
                reason,
            )
            else -> throw IllegalArgumentException("Unsupported demo history type")
        }
        val record = LocalHistoryRecord(HistoryEnvelope(
            text("transactionIdentifier"), text("time"), type, TransactionResult.valueOf(text("transactionResult")),
        ), payload)
        require(SyntheticCorePrimitives.history(record).contentEquals(bytes))
        return record
    }
}
