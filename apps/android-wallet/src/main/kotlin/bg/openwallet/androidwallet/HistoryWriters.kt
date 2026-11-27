package bg.openwallet.androidwallet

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
