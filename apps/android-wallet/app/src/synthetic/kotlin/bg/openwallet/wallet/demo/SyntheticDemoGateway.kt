package bg.openwallet.wallet.demo

import bg.openwallet.androidwallet.*
import bg.openwallet.wallet.gateway.*
import bg.openwallet.wallet.reference
import bg.openwallet.wallet.zkp.AgePredicateProver
import bg.openwallet.wallet.zkp.LongfellowAndroidProver
import java.time.Clock
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * Self-contained synthetic provider. Its fixture authorities, CA, signing tests,
 * recovery assertions and locally simulated handoffs have no external effects.
 */
internal class SyntheticDemoGateway(
    private val storage: DemoStorage,
    private val clock: Clock = Clock.systemUTC(),
    androidSdk: Int = 37,
    abi: String = "x86_64",
    ageProver: AgePredicateProver = LongfellowAndroidProver(abi),
    private val keyLane: KeyLane = KeyLane.SYNTHETIC_TEST,
    private val physicalSigning: PhysicalAndroidKeyBridge? = null,
    private val issueAgeFn: (Long) -> Pair<StoredCredential.Age, PoaEpochSnapshot> = ::issueAge,
) : WalletFlowGateway {
    private val lock = Mutex()
    private var data = storage.load()
    private var activation = DemoActivation(::now, data.wallet.receipt, data.wallet.activationState)
    private var pid: DemoPidTransaction? = null
    private var disclosure: DemoDisclosureSession? = null
    private var signing: DemoSigning? = null
    private val handoffs = PurposeBoundHandoffPolicy()
    private var blockedReference: String? = null
    private var exportGrant: ExportGrant? = null

    override val full: FullFlowGateway = SyntheticFullGateway(lock, clock, { data.wallet }, ::commit, androidSdk, abi, ageProver)

    private data class ExportGrant(val token: String, val scope: List<String>, val expires: Long)

    override suspend fun snapshot() = lock.withLock {
        WalletSnapshot(
            activation.progress, data.wallet.credentials.map(StoredCredential::project), data.history, data.quarantine,
            unitKeys(data.wallet).map(::WalletUnitSummary), data.wallet.full.migrationPreferences, data.wallet.full.migrationReceipt,
        )
    }

    override suspend fun beginActivation() = lock.withLock { activation.begin() }

    override suspend fun confirmRecovery() = lock.withLock { activation.confirm() }

    override suspend fun finishActivation(failBootstrap: Boolean) = lock.withLock {
        persistActivation(activation.finish(failBootstrap))
    }

    override suspend fun rejectActivationReplay() = lock.withLock { activation.replay() }

    override suspend fun cancelActivation() = lock.withLock { persistActivation(activation.cancel()) }

    override suspend fun beginPid(scenario: PidScenario) = lock.withLock {
        operational()
        check(scenario != PidScenario.STANDARD || canIssue(CredentialKind.PID))
        pid?.client?.cancelOrCrash()
        DemoPidTransaction(scenario, ::now).also { pid = it }.progress()
    }

    override suspend fun advancePid() = lock.withLock {
        val transaction = requireNotNull(pid)
        if (transaction.client?.state == PidTransactionState.PAIR_PENDING) {
            check(canIssue(CredentialKind.PID))
            val existingPid = credential(CredentialKind.PID) as? StoredCredential.Pid
            val existingAge = credential(CredentialKind.AGE) as? StoredCredential.Age
            val needsAge = existingAge == null || !hasFullValidAgePool(existingAge)
            val (pair, activatedAt) = transaction.prepareActivation()
            var newAge: StoredCredential.Age? = null
            try {
                val added = mutableListOf<StoredCredential>(pair)
                val records = transaction.history.toMutableList()
                var nextFull = data.wallet.full
                if (needsAge) {
                    val (age, epoch) = issueAgeFn(activatedAt)
                    newAge = age
                    added += age
                    records += poaHistoryRecord(epoch)
                    nextFull = nextFull.copy(consumedAgeOrdinal = 0)
                }
                val replaced = buildList<StoredCredential> {
                    if (existingPid != null) add(existingPid)
                    if (needsAge && existingAge != null) add(existingAge)
                }
                val retained = data.wallet.credentials.filterNot { it in replaced }
                commit(data.wallet.copy(credentials = retained + added, full = nextFull), records)
            } catch (failure: Exception) {
                pair.holderPrivate.fill(0)
                newAge?.privateKeys?.forEach { it.fill(0) }
                throw failure
            }
            if (existingPid != null) {
                existingPid.holderPrivate.fill(0)
                disclosure = null
            }
            if (needsAge && existingAge != null) existingAge.privateKeys.forEach { it.fill(0) }
            transaction.completeActivation(pair.receipt, activatedAt)
            pid = null
            transaction.progress()
        } else transaction.submit()
    }

    override suspend fun cancelPid() {
        lock.withLock {
            pid?.client?.cancelOrCrash()
            pid = null
        }
    }

    override suspend fun issueDrivingLicence() = lock.withLock {
        operational()
        check(canIssue(CredentialKind.MDL))
        val existingMdl = credential(CredentialKind.MDL) as? StoredCredential.Mdl
        val at = now()
        val mdl = issueMdl(at)
        val record = LocalHistoryRecord(
            HistoryEnvelope(reference(), utc(at), TransactionType.CredentialIssuance, TransactionResult.Completed),
            CredentialIssuancePayload(
                CredentialIssuanceKind.ISSUANCE, MDL_PROVIDER, 1, 1,
                listOf(MDL_DOC_TYPE), listOf(MDL_DOC_TYPE), true, "$MDL_AUTHORITY/registration", null,
            ),
        )
        try {
            replaceCredential(existingMdl, mdl, listOf(record))
        } catch (failure: Exception) {
            mdl.holderPrivate.fill(0)
            throw failure
        }
        if (existingMdl != null) {
            existingMdl.holderPrivate.fill(0)
            disclosure = null
        }
        mdl.project()
    }

    override suspend fun issueHealthCard() = lock.withLock {
        operational()
        check(canIssue(CredentialKind.EHIC))
        val existingEhic = credential(CredentialKind.EHIC) as? StoredCredential.Ehic
        val at = now()
        val ehic = issueEhic(at)
        val record = LocalHistoryRecord(
            HistoryEnvelope(reference(), utc(at), TransactionType.CredentialIssuance, TransactionResult.Completed),
            CredentialIssuancePayload(
                CredentialIssuanceKind.ISSUANCE, EHIC_PROVIDER, 1, 1,
                listOf(EHIC_TYPE), listOf(EHIC_TYPE), true, "$EHIC_AUTHORITY/registration", null,
            ),
        )
        try {
            replaceCredential(existingEhic, ehic, listOf(record))
        } catch (failure: Exception) {
            ehic.holderPrivate.fill(0)
            throw failure
        }
        if (existingEhic != null) {
            existingEhic.holderPrivate.fill(0)
            disclosure = null
        }
        ehic.project()
    }

    override suspend fun issueProofOfAge() = lock.withLock {
        operational()
        val existing = credential(CredentialKind.AGE) as? StoredCredential.Age
        if (existing != null && hasFullValidAgePool(existing)) {
            val committed = PoaEpochSnapshot(
                PoaEpochState.COMMITTED, null, ProofOfAgeContract.initialLegs.size, 0, 0, 0,
                ProofOfAgeContract.KEY_COUNT, ProofOfAgeContract.KEY_COUNT,
            )
            return@withLock ProofOfAgeResult(committed, existing.project())
        }
        val (age, epoch) = issueAgeFn(now())
        val record = poaHistoryRecord(epoch)
        val retained = if (existing != null) data.wallet.credentials - existing else data.wallet.credentials
        commit(
            data.wallet.copy(
                credentials = retained + age,
                full = data.wallet.full.copy(consumedAgeOrdinal = 0),
            ),
            listOf(record),
        )
        existing?.privateKeys?.forEach { it.fill(0) }
        ProofOfAgeResult(epoch, age.project())
    }

    override suspend fun removeCredential(kind: CredentialKind, id: String?) {
        lock.withLock {
            val removed = requireNotNull(data.wallet.credentials.singleOrNull { it.kind == kind && (id == null || it.project().id == id) })
            val (type, issuer) = when (removed) {
                is StoredCredential.Pid -> PID_TYPE to PID_PROVIDER.identifier
                is StoredCredential.Mdl -> MDL_DOC_TYPE to MDL_PROVIDER.identifier
                is StoredCredential.Ehic -> EHIC_TYPE to EHIC_PROVIDER.identifier
                is StoredCredential.Age -> AGE_TYPE to "synthetic-bg-age"
                is StoredCredential.Membership -> MEMBERSHIP_TYPE to removed.issuer.id
            }
            val record = LocalHistoryWriters.credentialDeletion(
                reference(), utc(now()), true, type, issuer, removed.project().issuer, null,
            )
            val full = if (kind == CredentialKind.AGE) data.wallet.full.copy(consumedAgeOrdinal = 0) else data.wallet.full
            commit(data.wallet.copy(credentials = data.wallet.credentials - removed, full = full), listOf(record))
            when (removed) {
                is StoredCredential.Pid -> {
                    removed.holderPrivate.fill(0)
                    disclosure = null
                }
                is StoredCredential.Mdl -> {
                    removed.holderPrivate.fill(0)
                    disclosure = null
                }
                is StoredCredential.Ehic -> {
                    removed.holderPrivate.fill(0)
                    disclosure = null
                }
                is StoredCredential.Age -> removed.privateKeys.forEach { it.fill(0) }
                is StoredCredential.Membership -> Unit
            }
        }
    }

    override suspend fun requestDisclosure(scenario: RequestScenario): DisclosureRequest = lock.withLock {
        operational()
        disclosure = null
        blockedReference = null
        if (scenario == RequestScenario.MDL) {
            val activeMdl = credential(CredentialKind.MDL) as? StoredCredential.Mdl
            if (activeMdl == null || now() !in activeMdl.project().validFrom until activeMdl.project().validUntil) {
                return@withLock DisclosureRequest.Refusal(DisclosureIssue.MDL_REQUIRED)
            }
            val attempt = DemoSelectivePresentation(activeMdl, ::now)
            return@withLock attempt.fetch().also { outcome ->
                if (outcome is DisclosureRequest.Consent) disclosure = attempt else blockedReference = attempt.requestReference
            }
        }
        if (scenario == RequestScenario.EHIC) {
            val activeEhic = credential(CredentialKind.EHIC) as? StoredCredential.Ehic
            if (activeEhic == null || now() !in activeEhic.project().validFrom until activeEhic.project().validUntil) {
                return@withLock DisclosureRequest.Refusal(DisclosureIssue.EHIC_REQUIRED)
            }
            val attempt = DemoSelectivePresentation(activeEhic, ::now)
            return@withLock attempt.fetch().also { outcome ->
                if (outcome is DisclosureRequest.Consent) disclosure = attempt else blockedReference = attempt.requestReference
            }
        }
        val activePid = credential(CredentialKind.PID) as? StoredCredential.Pid
        if (activePid == null || now() !in activePid.project().validFrom until activePid.project().validUntil) {
            return@withLock DisclosureRequest.Refusal(DisclosureIssue.PID_REQUIRED)
        }
        val attempt = DemoPresentation(activePid, ::now)
        attempt.fetch(scenario).also { outcome ->
            if (outcome is DisclosureRequest.Consent) disclosure = attempt else blockedReference = attempt.requestReference
            if (outcome is DisclosureRequest.Refusal && outcome.issue == DisclosureIssue.INTERMEDIARY_UNVERIFIED) {
                commit(records = listOf(attempt.intermediaryRefusal()))
            }
        }
    }

    override suspend fun allowDisclosure(requestId: String, claims: Set<String>) = lock.withLock {
        val (result, record) = try {
            requireNotNull(disclosure).submit(requestId, claims)
        } catch (expired: DisclosureExpired) {
            disclosure = null
            throw expired
        }
        disclosure = null
        commit(records = listOf(record))
        result
    }

    override suspend fun denyDisclosure(requestId: String) {
        lock.withLock {
            val record = requireNotNull(disclosure).deny(requestId)
            disclosure = null
            commit(records = listOf(record))
        }
    }

    override suspend fun reviewSigning() = lock.withLock {
        operational()
        val manifest = KeyLaneManifest(true, listOf(keyLane), AdmissionProfile.SYNTHETIC)
        DemoSigning(clock, manifest, physicalSigning).also { signing = it }.review
    }

    override suspend fun sign(reviewId: String) = lock.withLock {
        val attempt = requireNotNull(signing)
        signing = null
        val (receipt, record) = attempt.sign(reviewId)
        commit(records = listOf(record))
        receipt
    }

    override suspend fun cancelSigning() {
        lock.withLock { signing = null }
    }

    override suspend fun deleteHistory(id: String, warning: ConsequenceWarning) = lock.withLock {
        val history = historyStore()
        val result = history.deleteByUser(id, now(), warning)
        if (result == HistoryDeletionOutcome.DELETED) {
            save(data.copy(history = history.records()))
            exportGrant = null
        }
        result
    }

    override suspend fun reauthenticateExport(scope: Set<String>) = lock.withLock {
        val ids = historyStore().exportableIdentifiers().filter { it in scope }
        require(ids.isNotEmpty() && ids.toSet() == scope)
        exportGrant = null
        // The explicit demo reauthentication action is bound to a fresh, signed selection challenge.
        val key = p256()
        val token = reference()
        val expires = now() + 60
        val challenge = mapOf("scope" to ids, "reference" to token, "expires" to expires)
        val proof = signed("synthetic-history-export-reauth", challenge, key)
        check(verifyJws(proof, key.public, "synthetic-history-export-reauth") == challenge)
        token.also { exportGrant = ExportGrant(it, ids, expires) }
    }

    override suspend fun exportHistory(authorization: String, passphrase: ByteArray) = lock.withLock {
        try {
            val grant = requireNotNull(exportGrant)
            exportGrant = null
            require(grant.token == authorization && now() < grant.expires)
            require(historyStore().exportableIdentifiers().containsAll(grant.scope))
            val metadata = HistoryExportMetadata(
                SyntheticHistoryExport.ACTIVE_PROFILE_ID, SyntheticHistoryExport.SCHEMA_VERSION, utc(now()), grant.scope,
            )
            val ciphertext = SyntheticHistoryExport.exportBytes(metadata, passphrase)
            check(SyntheticHistoryExport.importBytes(ciphertext) { passphrase } == metadata)
            ExportResult(metadata, ciphertext)
        } finally {
            passphrase.fill(0)
        }
    }

    override suspend fun quarantineHistory() = lock.withLock {
        require(data.history.isNotEmpty())
        exportGrant = null
        data = storage.simulateCorruption()
        requireNotNull(data.quarantine)
    }

    override suspend fun handoff(kind: HandoffKind) = lock.withLock {
        val channel: HandoffChannel
        val purpose: HandoffPurpose
        val authority: String
        val scope: Set<String>
        when (kind) {
            HandoffKind.SELF_CARE -> {
                channel = HandoffChannel.SELF_CARE
                purpose = HandoffPurpose.LOST_UNIT_RECOVERY
                authority = "selfcare.bg-open-wallet.test"
                scope = setOf("unit_reference")
            }
            HandoffKind.SUPPORT -> {
                channel = HandoffChannel.SUPPORT
                purpose = HandoffPurpose.TECHNICAL_SUPPORT
                authority = "support.bg-open-wallet.test"
                scope = setOf("case_summary")
            }
            HandoffKind.CONTROLLER, HandoffKind.BLOCKED_REQUEST -> {
                channel = HandoffChannel.CONTROLLER_RIGHTS
                purpose = HandoffPurpose.CONTROLLER_RIGHTS_ACTION
                authority = "rights.bg-open-wallet.test"
                scope = setOf("action", "controller_reference")
            }
        }
        val ref = if (kind == HandoffKind.BLOCKED_REQUEST) requireNotNull(blockedReference) else reference()
        val queued = handoffs.admit(PurposeBoundHandoffRequest(channel, purpose, authority, ref, scope))
        val dispatched = handoffs.advanceTransport(queued, HandoffTransportState.HANDED_OFF)
        val received = handoffs.advanceTransport(dispatched, HandoffTransportState.RECEIVED)
        val controller = if (channel == HandoffChannel.CONTROLLER_RIGHTS) handoffs.beginRights(received) else null
        if (kind == HandoffKind.BLOCKED_REQUEST) {
            commit(records = listOf(LocalHistoryWriters.dpaReport(
                ref, utc(now()), REPORT_AUTHORITY, "BG", DpaContactChannel.WEB, "https://$authority",
                RP_ID, null, PID_DISCLOSURE_CLAIMS.toList(), LocalDispatchState.HANDED_OFF, null, null,
            )))
            blockedReference = null
        }
        HandoffResult(ref, received, controller)
    }

    private fun now() = clock.instant().epochSecond

    private fun operational() = check(activation.progress.state == WalletUnitActivationState.OPERATIONAL)

    private fun credential(kind: CredentialKind) = data.wallet.credentials.singleOrNull { it.kind == kind }

    private fun canIssue(kind: CredentialKind): Boolean {
        val existing = credential(kind) ?: return true
        val projected = existing.project()
        if (now() >= projected.validUntil) return true
        if (kind == CredentialKind.PID && projected.remainingCount == 0) return true
        return false
    }

    private fun hasFullValidAgePool(age: StoredCredential.Age): Boolean {
        if (age.privateKeys.size != ProofOfAgeContract.KEY_COUNT || age.privateKeys.any { it.isEmpty() }) return false
        val projected = age.project()
        return now() in projected.validFrom until projected.validUntil
    }

    private fun poaHistoryRecord(epoch: PoaEpochSnapshot) = LocalHistoryWriters.proofOfAgeIssuance(
        reference(), utc(now()), epoch, AGE_TYPE,
        HistoryParty("synthetic-bg-age", "provider", AGE_ISSUER, "https://attest.bg-open-wallet.test", "BG"),
        "https://attest.bg-open-wallet.test/registration", null,
    )

    private fun replaceCredential(
        existing: StoredCredential?,
        item: StoredCredential,
        records: List<LocalHistoryRecord>,
    ) {
        val retained = if (existing != null) data.wallet.credentials - existing else data.wallet.credentials
        commit(data.wallet.copy(credentials = retained + item), records)
    }

    private fun persistActivation(progress: ActivationProgress): ActivationProgress {
        try {
            val identity = activation.committedIdentity
            val full = if (identity == null) data.wallet.full else data.wallet.full.copy(
                account = identity.first, unitKeys = listOf(identity.second),
            )
            commit(data.wallet.copy(
                activationState = progress.state,
                receipt = progress.receipt,
                full = full,
            ))
        } catch (failure: Exception) {
            activation = DemoActivation(::now, data.wallet.receipt, data.wallet.activationState)
            throw failure
        }
        return progress
    }

    private fun historyStore() = LocalHistoryStore(MinimumRetentionPolicy.Unknown).apply {
        data.history.forEach(::write)
    }

    private fun commit(wallet: DemoWalletData = data.wallet, records: List<LocalHistoryRecord> = emptyList()) {
        val history = historyStore().apply { records.forEach(::write) }
        save(data.copy(wallet = wallet, history = history.records()))
    }

    private fun save(next: DemoData) {
        try {
            storage.save(next)
            data = next
        } catch (failure: HistoryQuarantined) {
            data = storage.load()
            exportGrant = null
            throw failure
        }
    }
}
