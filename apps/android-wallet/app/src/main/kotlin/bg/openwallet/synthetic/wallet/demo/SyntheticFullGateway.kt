package bg.openwallet.synthetic.wallet.demo

import bg.openwallet.androidwallet.*
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/** In-process FULL demo adapters share the encrypted wallet's commit boundary. */
internal class SyntheticFullGateway(
    private val lock: Mutex,
    private val now: () -> Long,
    private val wallet: () -> DemoWalletData,
    private val commit: (DemoWalletData, List<LocalHistoryRecord>) -> Unit,
) : FullFlowGateway {
    private val issuerKeys = mutableMapOf<FullIssuer, java.security.KeyPair>()
    private val peer = lazy { DemoPeerExchange(now) }
    private val payment = lazy { DemoPayment(now) }
    private val migrationPin by lazy { DemoPin(now) }
    private var deferred: Deferred? = null
    private var holder: WalletOwnedMdocEngagement? = null
    private var predicate: PredicateRequest? = null
    private var recovery: Recovery? = null
    private var grant: Grant? = null
    private var preview: Pair<MigrationPreview, Long>? = null

    private data class Deferred(val id: String, val issuer: FullIssuer, val expires: Long)
    private data class Recovery(val id: String, val evidence: DemoActivationEvidence, val device: Map<String, String>, val expires: Long)
    private data class Grant(val token: String, val scope: Set<MigrationScope>, val expires: Long)

    override suspend fun issuerCatalogue(): List<FullIssuer> = FullIssuer.entries

    override suspend fun startMembership(issuer: FullIssuer, mode: MembershipMode) = lock.withLock {
        // Reject the foreign catalogue entry before allocating a transaction or resolving an issuer key.
        requireFull(issuer.country == "BG", FullIssue.CROSS_BORDER_ISSUANCE_BLOCKED)
        operational()
        val exists = wallet().credentials.any { it is StoredCredential.Membership && it.issuer == issuer }
        requireFull(exists == (mode == MembershipMode.REISSUE), FullIssue.INVALID_ISSUANCE_MODE)
        deferred = null
        val id = reference()
        if (mode == MembershipMode.DEFERRED) {
            deferred = Deferred(id, issuer, now() + 120)
            MembershipProgress(id, pending = true, count = 0)
        } else issueMembership(issuer, mode, id)
    }

    override suspend fun finishMembership(reference: String) = lock.withLock {
        val pending = deferred ?: throw FullRefusal(FullIssue.REQUEST_EXPIRED)
        requireFull(pending.id == reference && now() < pending.expires, FullIssue.REQUEST_EXPIRED)
        val result = issueMembership(pending.issuer, MembershipMode.DEFERRED, pending.id)
        deferred = null
        result
    }

    private fun issueMembership(issuer: FullIssuer, mode: MembershipMode, id: String): MembershipProgress {
        val count = if (mode == MembershipMode.BATCH) 2 else 1
        val at = now()
        val key = issuerKeys.getOrPut(issuer, ::p256)
        val attestation = StoredCredential.Membership(
            issuer, key.public.encoded, List(count) {
                signed(MEMBERSHIP_TYPE, mapOf(
                    "iss" to issuer.id, "vct" to MEMBERSHIP_TYPE, "membership_active" to "true",
                    "iat" to at, "exp" to at + 86_400, "jti" to reference(),
                ), key)
            },
        )
        attestation.project()
        val kind = if (mode == MembershipMode.REISSUE) CredentialIssuanceKind.REISSUANCE else CredentialIssuanceKind.ISSUANCE
        val record = LocalHistoryRecord(
            HistoryEnvelope(id, utc(at), kind.transactionType, TransactionResult.Completed),
            CredentialIssuancePayload(
                kind, HistoryParty(issuer.id, "provider", issuer.issuerName, "https://${issuer.authority}", issuer.country),
                count, count, listOf(MEMBERSHIP_TYPE), listOf(MEMBERSHIP_TYPE), true,
                "https://${issuer.authority}/registration", null,
            ),
        )
        val next = wallet().credentials.filterNot { it is StoredCredential.Membership && it.issuer == issuer } + attestation
        commit(wallet().copy(credentials = next), listOf(record))
        return MembershipProgress(id, pending = false, count = count)
    }

    override suspend fun startPeerHolder() = lock.withLock {
        operational()
        activeAge()
        WalletOwnedMdocEngagement.start().also { holder = it }
    }

    override suspend fun authorizePeerHolder(qrUri: String, trust: PeerTrust, consent: Boolean) = lock.withLock {
        val engagement = holder
        requireFull(engagement?.qrUri == qrUri, FullIssue.PEER_REPLAY)
        holder = null
        recordPresentation(PEER_PARTY, "wallet_to_wallet_holder", AGE_TYPE, DisclosureMinimizer.AGE_ATTRIBUTE, denied = !consent) {
            activeAge()
            peer.value.authorizeHolder(requireNotNull(engagement), trust, consent)
        }
    }

    override suspend fun makeDemoPeer(trust: PeerTrust) = lock.withLock {
        operational()
        val existing = wallet().full.verifierUses
        val at = now()
        requireFull(existing.none { it > at }, FullIssue.PEER_QUOTA_EXCEEDED)
        val recent = existing.filter { it > at - 604_800 }
        requireFull(recent.size < 50 && recent.count { it > at - 86_400 } < 20 && recent.count { it > at - 3600 } < 5,
            FullIssue.PEER_QUOTA_EXCEEDED)
        updateFull { copy(verifierUses = recent + at) }
        peer.value.makeFixture(trust)
    }

    override suspend fun verifyPeer(envelope: ByteArray) = lock.withLock {
        recordPresentation(PEER_PARTY, "wallet_to_wallet_verifier", AGE_TYPE, DisclosureMinimizer.AGE_ATTRIBUTE) {
            peer.value.verify(envelope)
        }
    }

    override suspend fun startAgePredicate() = lock.withLock {
        operational()
        val age = activeAge()
        requireFull(age.holderPublicKeys.size == age.credentials.size, FullIssue.AGE_REQUIRED)
        requireFull(wallet().full.consumedAgeOrdinal < age.credentials.size, FullIssue.PREDICATE_REPLAY)
        PredicateRequest(reference(), now() + 120).also { predicate = it }
    }

    override suspend fun finishAgePredicate(requestId: String, consent: Boolean) = lock.withLock {
        recordPresentation(PREDICATE_PARTY, "verify_age_predicate", AGE_TYPE, AGE_PREDICATE_CLAIM, denied = !consent) {
            val request = predicate
            requireFull(request?.id == requestId, FullIssue.PREDICATE_REPLAY)
            predicate = null
            requireFull(now() < requireNotNull(request).expires, FullIssue.REQUEST_EXPIRED)
            if (!consent) return@recordPresentation false
            val age = activeAge()
            val ordinal = wallet().full.consumedAgeOrdinal
            requireFull(ordinal < age.credentials.size, FullIssue.PREDICATE_REPLAY)
            requireFull(age.holderPublicKeys.size == age.credentials.size, FullIssue.AGE_REQUIRED)
            val next = age.copy(privateKeys = age.privateKeys.toMutableList().apply { set(ordinal, ByteArray(0)) })
            // Persist the terminal reservation before creating any response. A process death burns the key.
            commit(wallet().copy(
                full = wallet().full.copy(consumedAgeOrdinal = ordinal + 1),
                credentials = wallet().credentials.map { if (it === age) next else it },
            ), emptyList())
            try {
                requireFull(demonstrateAgePredicate(age, ordinal, request, now()), FullIssue.AGE_REQUIRED)
                true
            } finally { age.privateKeys[ordinal].fill(0) }
        }
    }

    override suspend fun startPayment(type: PaymentType, scenario: PaymentScenario) = lock.withLock {
        operational()
        try {
            payment.value.start(type, scenario)
        } catch (refusal: FullRefusal) {
            paymentRecord(refusal.issue)
            throw refusal
        }
    }

    override suspend fun authorizePayment(review: PaymentReview, possession: Boolean, pin: CharArray, unsignedConfirmed: Boolean) =
        lock.withLock {
            try {
                payment.value.authorize(review, possession, pin, unsignedConfirmed).also { paymentRecord() }
            } catch (refusal: FullRefusal) {
                paymentRecord(refusal.issue)
                throw refusal
            }
        }

    override suspend fun acceptPayment(response: PaymentAuthorization, status: PaymentStatus) = lock.withLock {
        payment.value.accept(response, status, wallet().full.paymentReplay) { next -> updateFull { copy(paymentReplay = next) } }
    }

    override suspend fun cancelPayment(reviewId: String) {
        lock.withLock { if (payment.value.cancel(reviewId)) paymentRecord(denied = true) }
    }

    override suspend fun beginSecondUnit() = lock.withLock {
        operational()
        requireFull(unitKeys(wallet()).size < 2, FullIssue.MAX_UNITS_EXCEEDED)
        val evidence = DemoActivationEvidence(now(), wallet().full.account ?: requireNotNull(wallet().receipt).activationRequestId)
        val id = reference()
        recovery = Recovery(id, evidence, evidence.freshKeystoreUserControlEvidence(), now() + 120)
        id
    }

    override suspend fun enrollSecondUnit(challenge: String, recoveryVerified: Boolean, clonedKeyId: String?) = lock.withLock {
        operational()
        requireFull(clonedKeyId == null, FullIssue.KEY_CLONING_FORBIDDEN)
        val current = unitKeys(wallet())
        requireFull(current.size < 2, FullIssue.MAX_UNITS_EXCEEDED)
        val attempt = recovery
        requireFull(recoveryVerified && attempt?.id == challenge && now() < attempt.expires, FullIssue.RECOVERY_REQUIRED)
        recovery = null
        val fetched = requireNotNull(attempt).evidence.independentWebAuthnEvidence()
        val activation = WalletUnitActivationClient()
        val request = attempt.evidence.request(attempt.device, fetched)
        val activated = activation.activate(request, now())
        check(activated.state == WalletUnitActivationState.OPERATIONAL)
        val key = attempt.device.getValue("keystore_key_digest")
        requireFull(key !in current, FullIssue.KEY_CLONING_FORBIDDEN)
        updateFull { copy(unitKeys = current + key) }
    }

    override suspend fun setMigrationPreferences(preferences: MigrationPreferences) = lock.withLock {
        operational()
        updateFull { copy(migrationPreferences = preferences) }
    }

    override suspend fun reauthenticateMigration(scope: Set<MigrationScope>, pin: CharArray) = lock.withLock {
        try {
            operational()
            grant = null
            requireFull(scope.isNotEmpty(), FullIssue.REAUTH_REQUIRED)
            migrationPin.check(pin)
            val token = reference()
            grant = Grant(token, scope.toSet(), now() + 60)
            token
        } finally { pin.fill('0') }
    }

    override suspend fun exportMigration(token: String, passphrase: CharArray) = lock.withLock {
        try {
            val selected = grant
            grant = null
            requireFull(selected?.token == token && now() < selected.expires, FullIssue.REAUTH_REQUIRED)
            DemoMigration.export(requireNotNull(selected).scope, wallet(), now(), passphrase)
        } finally { passphrase.fill('0') }
    }

    override suspend fun previewMigration(packet: ByteArray, passphrase: CharArray) = lock.withLock {
        try {
            operational()
            preview = null
            val result = DemoMigration.preview(packet, passphrase)
            preview = result.copy(scope = result.scope.toSet(), documentTypes = result.documentTypes.toList()) to (now() + 120)
            result
        } finally { passphrase.fill('0') }
    }

    override suspend fun restoreMigration(previewId: String) = lock.withLock {
        val pending = preview
        requireFull(pending?.first?.id == previewId && now() < pending.second, FullIssue.REAUTH_REQUIRED)
        val selected = requireNotNull(pending).first
        val receipt = reference()
        updateFull {
            copy(
                migrationPreferences = selected.preferences ?: migrationPreferences,
                selectedState = if (MigrationScope.SELECTED_STATE in selected.scope) selected.documentTypes else selectedState,
                migrationReceipt = receipt,
            )
        }
        preview = null
        receipt
    }

    override suspend fun clearFullSession() {
        lock.withLock {
            predicate?.let { record(fullPresentation(now(), PREDICATE_PARTY, "verify_age_predicate", AGE_TYPE, AGE_PREDICATE_CLAIM, denied = true)) }
            deferred = null
            holder = null
            predicate = null
            recovery = null
            grant = null
            preview = null
            if (peer.isInitialized()) peer.value.clear()
            if (payment.isInitialized()) payment.value.clear()
        }
    }

    private fun activeAge(): StoredCredential.Age {
        val age = wallet().credentials.filterIsInstance<StoredCredential.Age>().singleOrNull()
            ?: throw FullRefusal(FullIssue.AGE_REQUIRED)
        val projected = age.project()
        requireFull(now() in projected.validFrom until projected.validUntil, FullIssue.AGE_REQUIRED)
        return age
    }

    private fun operational() = requireFull(wallet().activationState == WalletUnitActivationState.OPERATIONAL, FullIssue.ACTIVATION_REQUIRED)

    private fun paymentRecord(issue: FullIssue? = null, denied: Boolean = false) =
        record(fullPresentation(now(), PAYMENT_PARTY, "sca_authentication", "urn:bg-open-wallet:synthetic:sca:1",
            "sca_authentication", issue, denied))

    private inline fun <T> recordPresentation(
        party: HistoryParty, purpose: String, type: String, claim: String, denied: Boolean = false, operation: () -> T,
    ): T {
        val result = try {
            operation()
        } catch (refusal: FullRefusal) {
            record(fullPresentation(now(), party, purpose, type, claim, refusal.issue))
            throw refusal
        }
        record(fullPresentation(now(), party, purpose, type, claim, denied = denied))
        return result
    }

    private fun record(record: LocalHistoryRecord) = commit(wallet(), listOf(record))

    private fun updateFull(change: FullWalletState.() -> FullWalletState) =
        commit(wallet().copy(full = wallet().full.change()), emptyList())
}

internal fun unitKeys(wallet: DemoWalletData): List<String> =
    wallet.full.unitKeys.ifEmpty { listOfNotNull(wallet.receipt?.activationBindingDigest) }
