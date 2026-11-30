package bg.openwallet.synthetic.wallet.demo

import bg.openwallet.androidwallet.*
import bg.openwallet.synthetic.wallet.gateway.*
import bg.openwallet.synthetic.wallet.reference
import bg.openwallet.synthetic.wallet.zkp.AgePredicateProver
import bg.openwallet.synthetic.wallet.zkp.LongfellowAndroidProver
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
) : WalletFlowGateway {
    private val lock = Mutex()
    private var data = storage.load()
    private var activation = DemoActivation(::now, data.wallet.receipt, data.wallet.activationState)
    private var pid: DemoPidTransaction? = null
    private var disclosure: DemoPresentation? = null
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
            hasPaymentPin = data.wallet.full.paymentPinHash != null,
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
        check(scenario != PidScenario.STANDARD || credential(CredentialKind.PID) == null)
        pid?.client?.cancelOrCrash()
        DemoPidTransaction(scenario, ::now).also { pid = it }.progress()
    }

    override suspend fun advancePid() = lock.withLock {
        val transaction = requireNotNull(pid)
        if (transaction.client?.state == PidTransactionState.PAIR_PENDING) {
            check(credential(CredentialKind.PID) == null)
            val pair = transaction.activate()
            updateCredential(pair, transaction.history)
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

    override suspend fun issueProofOfAge() = lock.withLock {
        operational()
        check(credential(CredentialKind.AGE) == null)
        val (age, epoch) = issueAge(now())
        val record = LocalHistoryWriters.proofOfAgeIssuance(
            reference(), utc(now()), epoch, AGE_TYPE,
            HistoryParty("synthetic-bg-age", "provider", AGE_ISSUER, "https://attest.bg-open-wallet.test", "BG"),
            "https://attest.bg-open-wallet.test/registration", null,
        )
        updateCredential(age, listOf(record))
        ProofOfAgeResult(epoch, age.project())
    }

    override suspend fun removeCredential(kind: CredentialKind, id: String?) {
        lock.withLock {
            val removed = requireNotNull(data.wallet.credentials.singleOrNull { it.kind == kind && (id == null || it.project().id == id) })
            val (type, issuer) = when (removed) {
                is StoredCredential.Pid -> PID_TYPE to PID_PROVIDER.identifier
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
                is StoredCredential.Age -> removed.privateKeys.forEach { it.fill(0) }
                is StoredCredential.Membership -> Unit
            }
        }
    }

    override suspend fun requestDisclosure(scenario: RequestScenario): DisclosureRequest = lock.withLock {
        operational()
        disclosure = null
        blockedReference = null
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
                RP_ID, null, PID_CLAIMS.toList(), LocalDispatchState.HANDED_OFF, null, null,
            )))
            blockedReference = null
        }
        HandoffResult(ref, received, controller)
    }

    private fun now() = clock.instant().epochSecond

    private fun operational() = check(activation.progress.state == WalletUnitActivationState.OPERATIONAL)

    private fun credential(kind: CredentialKind) = data.wallet.credentials.singleOrNull { it.kind == kind }

    private fun updateCredential(item: StoredCredential, records: List<LocalHistoryRecord>) =
        commit(data.wallet.copy(credentials = data.wallet.credentials + item), records)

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
