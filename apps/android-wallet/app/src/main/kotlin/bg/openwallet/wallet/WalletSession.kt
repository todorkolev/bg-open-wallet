package bg.openwallet.wallet

import android.app.Application
import androidx.annotation.StringRes
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import bg.openwallet.androidwallet.*
import bg.openwallet.wallet.gateway.*
import bg.openwallet.wallet.net.AndroidKeystoreCredentialKeys
import bg.openwallet.wallet.net.*
import bg.openwallet.wallet.proximity.ReaderTrustAnchors
import bg.openwallet.wallet.storage.EncryptedWalletStorage
import java.io.File
import java.net.URI
import java.security.KeyStore
import java.security.Signature
import java.time.Instant
import java.util.Locale
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlin.coroutines.resume

internal class WalletSession(application: Application) : AndroidViewModel(application) {
    val signingPrompt = PlatformSigningPrompt(application)
    val navigation = WalletNavigation()
    val migration = MigrationJourney()
    val peer = PeerFlowState()
    val predicate = PredicateFlowState()
    val payment = PaymentFlowState()
    val secondUnit = SecondUnitFlowState()
    val issuerPicker = IssuerPickerState()
    val historyExport = HistoryExportState()
    val rights = RightsFlowState()
    val fullActions = FullActions(this)
    val pidBatchPool: PidBatchPool = openPidBatchPool(application)
    /** Signed trust cache (LoTE verified against pinned operator anchors); sole production anchor source. */
    val trustStore: bg.openwallet.wallet.trust.WalletTrustStore by lazy {
        bg.openwallet.wallet.trust.WalletTrustStore.android(application)
    }
    /** Accepted signed-UTC + OS monotonic trusted-time state machine (`synthetic-trusted-time-v1`). */
    internal val walletTrustedTime: WalletTrustedTime? by lazy {
        WalletTrustedTime.fromRelease(BuildConfig.TRUSTED_TIME_PINS, android.os.SystemClock::elapsedRealtime)
    }
    internal var trustedTimeOverride: (() -> Instant?)? = null

    /** Returns accepted signed+monotonic trusted time, or `null` fail-closed (never system wall-clock). */
    fun trustedTimeNow(): Instant? = trustedTimeOverride?.invoke() ?: walletTrustedTime?.now()

    /** Requires accepted signed+monotonic trusted time for proximity consent/disclosure, failing closed when absent or expired. */
    fun requireProximityTrustedTime(): Instant = trustedTimeNow() ?: throw MdocRequestRefused(
        MdocRefusalReason.READER_TRUST_UNCONFIGURED,
        "Accepted trusted time is unavailable",
    )

    var journey by mutableStateOf<WalletJourney>(WalletJourney.Idle)
        private set

    fun <T> withSingleUsePidForPresentation(
        now: Instant = requireProximityTrustedTime(),
        docType: String? = null,
        block: (SingleUsePidInstance) -> T,
    ): T? = if (pidBatchPool.hasAvailableAt(now, docType)) {
        pidBatchPool.withNextForPresentation(now, docType, block)
    } else {
        null
    }

    /**
     * Re-checks accepted trusted time and credential availability immediately upon user consent
     * approval, then signs and encrypts the single-use response; fails closed without consuming a
     * credential if trusted time expired while the consent prompt was on screen.
     */
    internal fun buildApprovedProximityResponse(
        sessionTranscript: ByteArray,
        request: bg.openwallet.wallet.proximity.ParsedMdocDeviceRequest,
        encrypt: (ByteArray) -> ByteArray,
    ): ByteArray {
        val approvedAt = requireProximityTrustedTime()
        requireProximityRequestSatisfiable(request, approvedAt)
        return withSingleUsePidForPresentation(now = approvedAt, docType = request.docType) { singleUsePid ->
            val response = buildSignedPidDeviceResponse(
                sessionTranscript = sessionTranscript,
                request = request,
                singleUsePid = singleUsePid,
                signDeviceAuthentication = ::signDeviceAuthenticationWithAlias,
            )
            try { encrypt(response) } finally { response.fill(0) }
        } ?: throw MdocRequestRefused(MdocRefusalReason.CREDENTIAL_UNAVAILABLE, "No single-use PID is available")
    }

    /**
     * Admitted ISO/IEC 18013-5 reader trust anchors from the wallet's signed trust cache. Only the
     * synthetic build may additionally use the developer-entered roots from Settings. Empty means
     * unconfigured: every proximity request is refused (fail closed).
     */
    /**
     * Active proximity reader access-certificate CRL & canonical RP registry projection policy,
     * backed by bundled/refreshed trust state and encrypted rollback checkpoints (never null; fails closed when unprovisioned).
     */
    var proximityReaderAccessPolicyOverride: ProximityReaderAccessPolicy? = null

    val proximityReaderAccessPolicy: ProximityReaderAccessPolicy
        get() = proximityReaderAccessPolicyOverride
            ?: trustStore.proximityReaderAccessPolicy(liveSettings.runId.takeIf(String::isNotBlank))

    /**
     * Manual UI PoA replenishment is permitted only in synthetic demo mode; live mode executes
     * PoA replenishment strictly under the scheduled daily epoch or durable recovery slots.
     */
    fun canTriggerManualPoaReplenishment(): Boolean = connectionMode == ConnectionMode.DEMO

    fun admittedReaderTrustRoots(now: Instant = Instant.now()): List<java.security.cert.X509Certificate> {
        val configured = runCatching { trustStore.readerRoots().map { it.encoded } }.getOrDefault(emptyList())
        val signed = ReaderTrustAnchors.admitDer(configured, now)
        if (signed.isNotEmpty() || !SYNTHETIC_UI) return signed
        val synthetic = runCatching { livePreferences.settings().readerRoots }.getOrDefault("")
        return ReaderTrustAnchors.admit(synthetic, now)
    }

    /** Public key of the hardware PID key at [keyAlias], or `null` when absent. */
    fun hardwarePublicKey(keyAlias: String): java.security.PublicKey? = runCatching {
        KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.getCertificate(keyAlias)?.publicKey
    }.getOrNull()

    /**
     * Pre-consent gate: refuses (status 20, no consent prompt) when no single-use PID is available or
     * the next credential cannot satisfy the verified request's docType and elements.
     */
    fun requireProximityRequestSatisfiable(
        request: ParsedMdocDeviceRequest,
        now: Instant = requireProximityTrustedTime(),
    ) =
        ProximityRequestGate.requireSatisfiable(request, pidBatchPool, now)

    /** PID issuance/activation hand-off: stores a freshly issued single-use mdoc PID batch. */
    fun storeIssuedPidBatch(
        instances: List<SingleUsePidInstance>,
        now: Instant = Instant.now(),
        issuer: String? = null,
        batchId: String? = null,
        receiptDigest: String? = null,
    ): Int =
        PidBatchIssuance.admitIssuedBatch(
            pool = pidBatchPool,
            instances = instances,
            trustedIssuerRoots = trustStore.pidIssuerRoots(),
            deviceKeyFor = ::hardwarePublicKey,
            now = now,
            issuer = issuer,
            batchId = batchId,
            receiptDigest = receiptDigest,
        )

    fun signDeviceAuthenticationWithAlias(keyAlias: String, deviceAuthenticationBytes: ByteArray): ByteArray? =
        runCatching {
            val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            val privateKey = ks.getKey(keyAlias, null) as? java.security.PrivateKey ?: return@runCatching null
            val der = Signature.getInstance("SHA256withECDSA").run {
                initSign(privateKey)
                if (AndroidKeystoreCredentialKeys.isAttestedHolder(keyAlias)) signingPrompt.authenticate(this)
                update(deviceAuthenticationBytes)
                sign()
            }
            der
        }.getOrNull()

    fun transition(next: WalletJourney) {
        val previous = (journey as? WalletJourney.Shared)?.result
        if (previous != null && previous !== (next as? WalletJourney.Shared)?.result) previous.compactJwe.fill(0)
        journey = next
    }

    fun resetFullScreenStates() {
        migration.reset()
        peer.reset()
        predicate.reset()
        payment.reset()
        secondUnit.reset()
        issuerPicker.reset()
    }

    override fun onCleared() {
        super.onCleared()
        closeLiveGateway(markCleared = true)
        transition(WalletJourney.Idle)
        resetFullScreenStates()
        historyExport.reset()
        rights.reset()
    }

    private val factory = WalletGatewayFactory(
        application = application,
        prompt = signingPrompt,
        trustedTimeClientProvider = { walletTrustedTime },
        trustedTimeNowProvider = ::trustedTimeNow,
    )
    val physicalKeyLane = factory.physicalKeyLane

    init {
        factory.credentialHooks.retryPoolKeyDeletions = pidBatchPool::retryPendingKeyDeletions
        factory.credentialHooks.removeFromPool = pidBatchPool::removeCredentials
        factory.credentialHooks.admitPoa = { instances, epoch, retire, cutoverAt ->
            pidBatchPool.addBatch(instances, agePack = true, epochId = epoch, retirePoaBatch = retire, cutoverAt = cutoverAt)
        }
        factory.credentialHooks.poaCutoverAt = pidBatchPool::poaCutoverAt
        factory.credentialHooks.markPoaRetirementBlocked = pidBatchPool::markPoaRetirementRecoveryBlocked
        factory.credentialHooks.finishPoa = pidBatchPool::finishPoaRetirement
        factory.credentialHooks.admitPid = { instances -> storeIssuedPidBatch(instances) }
        factory.credentialHooks.admitPidWithIssuer = { instances, issuer -> storeIssuedPidBatch(instances, issuer = issuer) }
        factory.credentialHooks.admitPidWithMetadata = { instances, issuer, batchId, receiptDigest ->
            storeIssuedPidBatch(instances, issuer = issuer, batchId = batchId, receiptDigest = receiptDigest)
        }
        factory.credentialHooks.hasActivatedPair = pidBatchPool::hasActivatedPair
        factory.credentialHooks.admitVerifiedPair = { pair, mdoc, issuer, at, supersedePid ->
            pidBatchPool.addBatch(listOf(mdoc), issuer = issuer, issuedAt = at, verifiedPair = pair, supersedePid = supersedePid)
        }
        factory.credentialHooks.pidRemaining = { now -> pidBatchPool.availableCountAt(now, bg.openwallet.androidwallet.MdocIssuerSignedVerifier.PID_DOC_TYPE) }
        factory.credentialHooks.pidValidUntil = { pidBatchPool.latestValidUntilFor(bg.openwallet.androidwallet.MdocIssuerSignedVerifier.PID_DOC_TYPE) }
        factory.credentialHooks.pidLastMetadata = { pidBatchPool.lastAdmittedMetadata }
        factory.credentialHooks.pidIssuerRoots = { trustStore.pidIssuerRoots() }
        factory.credentialHooks.eaaIssuerRoots = { trustStore.eaaIssuerRoots() }
    }

    private val livePreferences = LivePreferences.android(application)
    private val gatewayLock = Any()
    private var liveGateway: WalletFlowGateway? = null
    private var cleared = false

    private fun closeLiveGateway(markCleared: Boolean = false) {
        val existing = synchronized(gatewayLock) {
            if (markCleared) cleared = true
            liveGateway.also { liveGateway = null }
        }
        existing?.close()
    }

    var connectionMode by mutableStateOf(if (SYNTHETIC_UI) livePreferences.mode() else ConnectionMode.LIVE)
        private set
    var liveSettings by mutableStateOf(if (SYNTHETIC_UI) livePreferences.settings() else LiveSettings())
        private set

    private fun gateway(mode: ConnectionMode, settings: LiveSettings): WalletFlowGateway {
        if (mode == ConnectionMode.DEMO) {
            synchronized(gatewayLock) {
                if (cleared) throw CancellationException("WalletSession cleared")
            }
            return factory.gateway(mode, settings, livePreferences)
        }
        synchronized(gatewayLock) {
            if (cleared) throw CancellationException("WalletSession cleared")
            val existing = liveGateway
            if (existing != null) return existing
        }
        val created = factory.gateway(mode, settings, livePreferences)
        synchronized(gatewayLock) {
            if (cleared) {
                created.close()
                throw CancellationException("WalletSession cleared")
            }
            val existing = liveGateway
            if (existing != null) {
                created.close()
                return existing
            }
            liveGateway = created
            (created as? LiveWalletHttpGateway)?.startPoaReplenishmentScheduler(viewModelScope)
            return created
        }
    }

    private fun resetJourneyState() {
        transition(WalletJourney.Idle)
        resetFullScreenStates()
        historyExport.reset()
        rights.reset()
    }

    fun selectConnection(mode: ConnectionMode) {
        if (!SYNTHETIC_UI || busy || connectionMode == mode) return
        val previous = connectionMode
        val settings = liveSettings
        val hadWallet = wallet != null
        execute(onDone = {
            connectionMode = mode
            closeLiveGateway()
            wallet = null
            resetJourneyState()
        }, after = ::open) {
            withContext(Dispatchers.IO) {
                val existing = when (previous) {
                    ConnectionMode.DEMO -> if (hadWallet) gateway(previous, settings) else null
                    ConnectionMode.LIVE -> synchronized(gatewayLock) { liveGateway }
                }
                existing?.apply {
                    full.clearFullSession()
                    cancelPid()
                    cancelSigning()
                }
                livePreferences.saveMode(mode)
            }
        }
    }

    fun saveConnection(settings: LiveSettings, onDone: () -> Unit) {
        if (!SYNTHETIC_UI) return
        execute(onDone = {
            liveSettings = settings
            closeLiveGateway()
            wallet = null
            resetJourneyState()
            onDone()
        }, after = ::open) {
            withContext(Dispatchers.IO) {
                try {
                    factory.validate(liveSettings = settings)
                } catch (_: Exception) {
                    throw LiveRefusal(LiveIssue.INVALID_CONFIGURATION)
                }
                synchronized(gatewayLock) { liveGateway }?.apply {
                    full.clearFullSession()
                    cancelPid()
                    cancelSigning()
                }
                livePreferences.saveSettings(settings)
            }
        }
    }

    var wallet by mutableStateOf<WalletSnapshot?>(null)
        private set
    var busy by mutableStateOf(false)
        private set
    var error by mutableStateOf<Int?>(null)
        private set

    fun clearError() {
        error = null
    }

    fun reportError(@StringRes resId: Int) {
        error = resId
    }

    init {
        open()
        refreshTrustList(silent = true)
    }

    /**
     * Startup and Settings: refreshes the signed trust list over the authenticated live HTTPS
     * session and imports it into [trustStore] (re-verified against the pinned operator anchors,
     * rollback-protected). Best-effort: on failure the current verified list stays in force.
     */
    fun refreshTrustList(silent: Boolean = false, onDone: (Boolean) -> Unit = {}) {
        if (connectionMode != ConnectionMode.LIVE) {
            onDone(false)
            return
        }
        val settings = liveSettings
        viewModelScope.launch {
            val refreshed = withContext(Dispatchers.IO) {
                try {
                    val live = gateway(ConnectionMode.LIVE, settings) as? bg.openwallet.wallet.net.LiveWalletHttpGateway
                    val loteRefreshed = runCatching {
                        live?.refreshTrustList(silent) { trustStore.import(it) } != null
                    }.getOrDefault(false)
                    val rpRefreshed = runCatching {
                        live?.refreshRpRegistryProjection(
                            trustStore = trustStore,
                            expectedRunId = settings.runId.takeIf(String::isNotBlank),
                        ) != null
                    }.getOrDefault(false)
                    loteRefreshed || rpRefreshed
                } catch (cancelled: CancellationException) {
                    throw cancelled
                } catch (_: Exception) {
                    false
                }
            }
            onDone(refreshed)
        }
    }

    fun beginCredentialAuthorization(kind: CredentialKind, openBrowser: (URI) -> Unit) {
        if (connectionMode != ConnectionMode.LIVE) return
        run(onDone = { url: URI? -> url?.let(openBrowser) }) {
            val live = liveIssuanceGateway()
            if (kind == CredentialKind.PID && live.hasPendingPidActivation()) {
                live.beginPid(PidScenario.STANDARD)
                null
            } else {
                live.beginCredentialAuthorization(kind)
            }
        }
    }

    private var queuedAuthorizationCallback: URI? = null

    fun completeCredentialAuthorization(callback: URI) {
        if (!isAuthorizationCallback(callback) || connectionMode != ConnectionMode.LIVE) return
        val current = synchronized(gatewayLock) { liveGateway as? LiveWalletHttpGateway }
        if (current?.completeMembershipBrowser(callback) == true) return
        if (busy) {
            queuedAuthorizationCallback = callback
            return
        }
        run {
            val live = liveIssuanceGateway()
            when (live.completeCredentialAuthorization(callback).singleOrNull()) {
                LiveCredentialWire.PID_MDOC_CONFIGURATION -> {
                    authenticatePidIssuance()
                    live.beginPid(PidScenario.STANDARD)
                }
                LiveCredentialWire.MDL_CONFIGURATION -> live.issueDrivingLicence()
                LiveCredentialWire.EHIC_CONFIGURATION -> live.issueHealthCard()
                else -> throw LiveRefusal(LiveIssue.REQUEST_REFUSED)
            }
        }
    }

    private fun WalletFlowGateway.liveIssuanceGateway(): LiveWalletHttpGateway =
        this as? LiveWalletHttpGateway ?: throw LiveRefusal(LiveIssue.FLOW_UNAVAILABLE)

    private suspend fun authenticatePidIssuance() {
        val authenticated = suspendCancellableCoroutine<Boolean> { completion ->
            completion.invokeOnCancellation { signingPrompt.cancelDeviceAuth() }
            signingPrompt.authenticateDevice(getApplication<Application>().getString(R.string.pid_issue)) {
                if (completion.isActive) completion.resume(it is DeviceAuthOutcome.Authenticated)
            }
        }
        if (!authenticated) throw LiveRefusal(LiveIssue.AUTHORIZATION_REQUIRED)
    }

    fun open() {
        val mode = connectionMode
        val settings = liveSettings
        execute(failure = R.string.vault_failed, onDone = { wallet = it }) {
            withContext(Dispatchers.IO) { gateway(mode, settings).snapshot() }
        }
    }

    fun <T> run(
        @StringRes failure: Int = R.string.operation_failed,
        onFailure: ((Exception) -> Boolean)? = null,
        onDone: (T) -> Unit = {},
        after: (() -> Unit)? = null,
        operation: suspend WalletFlowGateway.() -> T,
    ): Boolean = execute(failure, onFailure, onDone, after, refreshOnFailure = true) {
        val mode = connectionMode
        val settings = liveSettings
        val active = withContext(Dispatchers.IO) { gateway(mode, settings) }
        val result = withContext(Dispatchers.IO) { active.operation() }
        try {
            wallet = withContext(Dispatchers.IO) { active.snapshot() }
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            // A successful gateway action may have created a pending request or consumed a token.
            error = R.string.vault_failed
        }
        result
    }

    private fun <T> execute(
        @StringRes failure: Int = R.string.operation_failed,
        onFailure: ((Exception) -> Boolean)? = null,
        onDone: (T) -> Unit,
        after: (() -> Unit)? = null,
        refreshOnFailure: Boolean = false,
        operation: suspend () -> T,
    ): Boolean {
        if (busy) return false
        busy = true
        error = null
        viewModelScope.launch {
            var succeeded = false
            try {
                onDone(operation())
                succeeded = true
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (exception: Exception) {
                if (onFailure?.invoke(exception) != true) {
                    error = when (exception) {
                        is LiveRefusal -> exception.issue.label()
                        is CatalogueAdmissionFailure -> exception.reason.label()
                        else -> failure
                    }
                }
                if (refreshOnFailure && wallet != null) {
                    val mode = connectionMode
                    val settings = liveSettings
                    try {
                        wallet = withContext(Dispatchers.IO) { gateway(mode, settings).snapshot() }
                    } catch (cancelled: CancellationException) {
                        throw cancelled
                    } catch (_: Exception) {
                        error = R.string.vault_failed
                    }
                }
            } finally {
                busy = false
            }
            if (succeeded) after?.invoke()
            queuedAuthorizationCallback?.let { callback ->
                queuedAuthorizationCallback = null
                completeCredentialAuthorization(callback)
            }
        }
        return true
    }

}

internal fun openPidBatchPool(
    application: Application,
    noBackupDir: File? = runCatching { application.noBackupFilesDir }.getOrNull(),
    openStore: () -> PidBatchPoolStore = {
        EncryptedPidBatchPoolStore(
            EncryptedWalletStorage.android(application, "pid-batch-pool", "bgow.pid.batch.pool.key"),
        )
    },
    onDestroyKeyAlias: (String) -> Unit = { alias ->
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        if (ks.containsAlias(alias)) ks.deleteEntry(alias)
    },
): PidBatchPool {
    val vaultDir = noBackupDir?.let { File(it, "pid-batch-pool") }
    val vaultExists = vaultDir != null &&
        (File(vaultDir, "vault-v1").exists() || File(vaultDir, "vault-v1.bak").exists())
    val store: PidBatchPoolStore? = try {
        openStore()
    } catch (error: Throwable) {
        if (vaultExists) {
            throw IllegalStateException("Encrypted PID batch pool vault exists on disk but failed to open", error)
        }
        if (noBackupDir != null) {
            throw IllegalStateException("Encrypted PID batch pool store unavailable", error)
        }
        null
    }
    return PidBatchPool(store = store, onDestroyKeyAlias = onDestroyKeyAlias).also { it.retryPendingKeyDeletions() }
}

internal class ShellProjection(locale: WalletLocale) {
    val flows: Map<CriticalFlow, List<AccessibleElement>> = CriticalFlow.entries.associateWith { flow ->
        WalletShell.render(locale, flow, CertificationAssertion.ABSENT)
    }
    private val common = flows.getValue(CriticalFlow.UNIT_ACTIVATION)

    val title: AccessibleElement = common.single { it.surface == ShellSurface.TITLE }

    fun action(flow: CriticalFlow): AccessibleElement =
        flows.getValue(flow).single { it.surface == ShellSurface.FLOW_ACTION }
}

internal val CriticalFlow.testTag: String
    get() = "flow_${name.lowercase(Locale.ROOT)}"
