package bg.openwallet.verifier

import android.Manifest
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.content.res.Configuration
import android.os.Build
import android.os.Bundle
import android.view.WindowManager.LayoutParams.FLAG_SECURE
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalResources
import bg.openwallet.verifier.proximity.VerifierProximityController
import bg.openwallet.verifier.proximity.OfflineTokenStatusListChecker
import bg.openwallet.verifier.proximity.CheckOutcome
import bg.openwallet.verifier.proximity.CompletedCheck
import bg.openwallet.verifier.proximity.ExchangeStage
import bg.openwallet.verifier.proximity.RefusalCode
import bg.openwallet.verifier.proximity.ReaderRefused
import java.util.Locale
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

class MainActivity : ComponentActivity() {
    private val session by viewModels<VerifierSession>()
    private val trust by lazy { VerifierTrustConfiguration.create(applicationContext) }
    private var setupState by mutableStateOf(VerifierSetupState())

    /** Cryptographic response verification and snapshot imports run off the UI thread. */
    private val background: ExecutorService = Executors.newSingleThreadExecutor { runnable ->
        Thread(runnable, "verifier-background").apply { isDaemon = true }
    }

    private val importTrustListLauncher = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        uri ?: return@registerForActivityResult
        val message = runCatching {
            val jws = readSmallText(uri)
            trust.importTrustList(jws)
        }.fold({ R.string.setup_trust_imported }, { R.string.setup_trust_rejected })
        refreshSetup(message)
    }
    private val importStatusBundleLauncher = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        uri ?: return@registerForActivityResult
        background.execute {
            val message = runCatching {
                trust.importStatusBundle(readSmallText(uri, VerifierTrustConfiguration.MAX_STATUS_IMPORT_BYTES))
            }.fold({ R.string.setup_status_imported }, { R.string.setup_status_rejected })
            runOnUiThread { refreshSetup(message) }
        }
    }
    private val exportTimeLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/json"),
    ) { uri ->
        uri ?: return@registerForActivityResult
        val message = runCatching {
            val request = checkNotNull(trust.trustedTime).begin()
            checkNotNull(contentResolver.openOutputStream(uri, "wt")).use { it.write(request) }
        }.fold({ R.string.setup_time_request_exported }, { R.string.setup_time_rejected })
        refreshSetup(message)
    }

    private val importTimeLauncher = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        uri ?: return@registerForActivityResult
        val message = runCatching {
            val trustedTime = checkNotNull(trust.trustedTime)
            val text = readSmallText(uri, MAX_TIME_IMPORT_BYTES)
            if (trustedTime.hasPendingRequest()) {
                trustedTime.accept(text)
            } else {
                trustedTime.captureChain(text.lines().map(String::trim).filter(String::isNotEmpty))
            }
        }.fold({ R.string.setup_time_imported }, { R.string.setup_time_rejected })
        refreshSetup(message)
    }

    private val exportRequestLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/pkcs10"),
    ) { uri ->
        uri ?: return@registerForActivityResult
        val message = runCatching {
            val pem = trust.reader.certificationRequestPem(commonName = "BG Open Wallet Age Check Reader")
            checkNotNull(contentResolver.openOutputStream(uri, "wt")).use { it.write(pem.toByteArray(Charsets.US_ASCII)) }
        }.fold({ R.string.setup_request_exported }, { R.string.setup_reader_rejected })
        refreshSetup(message)
    }
    private val importReaderLauncher = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        uri ?: return@registerForActivityResult
        val message = runCatching { trust.reader.importIssuedChainPem(readSmallText(uri)) }
            .fold({ R.string.setup_reader_imported }, { R.string.setup_reader_rejected })
        refreshSetup(message)
    }

    private fun readSmallText(uri: android.net.Uri, limit: Int = MAX_IMPORT_BYTES): String =
        checkNotNull(contentResolver.openInputStream(uri)).use { input ->
            val bytes = input.readBoundedBytes(limit) { "import exceeds the size limit" }
            bytes.toString(Charsets.UTF_8)
        }

    private fun refreshSetup(message: Int? = null) {
        val list = runCatching { trust.currentTrustList() }.getOrNull()
        val readerLeaf = runCatching { trust.reader.provisionedChain()?.first() }.getOrNull()
        val format = java.time.format.DateTimeFormatter.ISO_LOCAL_DATE.withZone(java.time.ZoneOffset.UTC)
        setupState = VerifierSetupState(
            trustListSequence = list?.sequenceNumber,
            trustListNextUpdate = list?.nextUpdate?.let(format::format),
            readerValidUntil = readerLeaf?.notAfter?.toInstant()?.let(format::format),
            message = message,
        )
    }
    private val proximityController by lazy {
        VerifierProximityController(
            context = applicationContext,
            // Every real-radio DeviceRequest is signed with the provisioned reader key (no unsigned fallback).
            readerRequestSigner = { transcript ->
                if (trust.trustedTime?.now() == null) throw ReaderRefused(RefusalCode.TRUST_UNCONFIGURED)
                session.signedReaderRequest(transcript)
            },
            onResponsePayload = { payload, sessionTranscript, eReaderPrivateKey ->
                val payloadCopy = payload.copyOf()
                val transcriptCopy = sessionTranscript.copyOf()
                background.execute {
                    val check = try {
                        session.verifyProximityResponse(
                            responsePayload = payloadCopy,
                            sessionTranscript = transcriptCopy,
                            eReaderPrivateKey = eReaderPrivateKey,
                        )
                    } catch (_: RuntimeException) {
                        CompletedCheck(CheckOutcome.Refused(RefusalCode.EXCHANGE_FAILED), ExchangeStage.SESSION_ESTABLISHED, true)
                    } finally {
                        payloadCopy.fill(0)
                        transcriptCopy.fill(0)
                        runCatching { eReaderPrivateKey?.destroy() }
                    }
                    runOnUiThread { session.publishProximityResult(check) }
                }
            },
        )
    }
    private var pendingScanStart = false
    private val proximityPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions(),
    ) { _ ->
        val hasBle = hasAllPermissions(requiredBlePermissions())
        val hasCamera = hasAllPermissions(arrayOf(Manifest.permission.CAMERA))
        proximityController.updateBlePermissions(hasBle)
        proximityController.updateCameraPermission(hasCamera)
        if (pendingScanStart) {
            pendingScanStart = false
            proximityController.startScanning(
                activity = this,
                hasBlePermissions = hasBle,
                hasCameraPermission = hasCamera,
            )
        }
    }

    private fun requiredProximityPermissions(): Array<String> = buildList {
        add(Manifest.permission.CAMERA)
        addAll(requiredBlePermissions())
    }.toTypedArray()

    private fun requiredBlePermissions(): Array<String> = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
        arrayOf(
            Manifest.permission.BLUETOOTH_SCAN,
            Manifest.permission.BLUETOOTH_CONNECT,
        )
    } else {
        arrayOf(Manifest.permission.ACCESS_FINE_LOCATION)
    }

    private fun hasAllPermissions(permissions: Array<String>): Boolean =
        permissions.all { checkSelfPermission(it) == PackageManager.PERMISSION_GRANTED }

    private fun startProximityRadioScan() {
        val needed = requiredProximityPermissions()
        val missing = needed.filter { checkSelfPermission(it) != PackageManager.PERMISSION_GRANTED }
        val hasBle = hasAllPermissions(requiredBlePermissions())
        val hasCamera = hasAllPermissions(arrayOf(Manifest.permission.CAMERA))
        proximityController.startScanning(
            activity = this,
            hasBlePermissions = hasBle,
            hasCameraPermission = hasCamera,
        )
        if (missing.isNotEmpty()) {
            pendingScanStart = true
            proximityPermissionLauncher.launch(missing.toTypedArray())
        }
    }

    private fun stopProximityRadioScan() {
        pendingScanStart = false
        proximityController.stopScanning(this)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        session.provisionedReaderSigner = { trust.readerSigner() }
        session.trustedIacaSource = { trust.iacaRoots() }
        session.documentTrustSource = { trust.poaTrust }
        session.presentationTimeSource = { trust.trustedTime?.now() }
        val statusChecker = OfflineTokenStatusListChecker({ trust.poaTrust }, bundle = trust::currentStatusBundle)
        session.statusCheckerSource = { statusChecker }
        refreshSetup()
        check(applicationInfo.flags and ApplicationInfo.FLAG_ALLOW_BACKUP == 0)
        window.addFlags(FLAG_SECURE)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) setRecentsScreenshotEnabled(false)
        enableSyntheticCaptureIfRequested()
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(android.graphics.Color.TRANSPARENT),
        )

        setContent {
            var language by rememberSaveable { mutableStateOf("bg") }
            val radioState by proximityController.state.collectAsState()
            val deviceConfiguration = LocalConfiguration.current
            val configuration = remember(deviceConfiguration, language) {
                Configuration(deviceConfiguration).apply { setLocale(Locale.forLanguageTag(language)) }
            }
            val resources = remember(configuration) { createConfigurationContext(configuration).resources }
            CompositionLocalProvider(LocalConfiguration provides configuration, LocalResources provides resources) {
                VerifierTheme {
                    VerifierApp(
                        session = session,
                        language = language,
                        setLanguage = { language = it },
                        radioState = radioState,
                        onStartRadioScan = ::startProximityRadioScan,
                        onStopRadioScan = ::stopProximityRadioScan,
                        setup = setupState,
                        onImportTrustList = { importTrustListLauncher.launch(arrayOf("application/jose", "application/jwt", "text/plain", "application/octet-stream")) },
                        onImportStatusBundle = { importStatusBundleLauncher.launch(arrayOf("application/jose", "text/plain", "application/octet-stream")) },
                        onExportTimeRequest = { exportTimeLauncher.launch("trusted-time-request.json") },
                        onImportTimeReply = { importTimeLauncher.launch(arrayOf("application/jose", "text/plain", "application/octet-stream")) },
                        onExportReaderRequest = { exportRequestLauncher.launch("reader-request.csr") },
                        onImportReaderCertificate = { importReaderLauncher.launch(arrayOf("application/x-pem-file", "application/pkix-cert", "text/plain", "application/octet-stream")) },
                    )
                }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        session.expireResultIfDue()
        proximityController.onActivityResume(this)
    }

    override fun onPause() {
        proximityController.onActivityPause(this)
        super.onPause()
    }

    private companion object {
        const val MAX_IMPORT_BYTES = 1024 * 1024
        const val MAX_TIME_IMPORT_BYTES = 3 * 1024 * 1024
    }

    override fun onDestroy() {
        proximityController.stopScanning(null)
        background.shutdown()
        super.onDestroy()
    }
}
