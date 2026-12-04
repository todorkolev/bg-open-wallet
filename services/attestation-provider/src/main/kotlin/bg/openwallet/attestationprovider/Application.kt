package bg.openwallet.attestationprovider

import io.netty.handler.ssl.SslProvider
import reactor.core.publisher.Mono
import reactor.core.scheduler.Schedulers
import reactor.netty.http.HttpProtocol
import reactor.netty.http.Http2SslContextSpec
import reactor.netty.http.server.HttpServer
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.IOException
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.URI
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.KeyStore
import java.security.PublicKey
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.nio.file.Path
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneOffset
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.Semaphore
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.ExtendedSSLSession
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket

internal data class AttestationConfiguration(
    val runId: String,
    val clock: Clock,
    val teardown: Instant,
    val grantSigner: PublicKey,
    val accessTokenSigner: PublicKey,
    val walletAuthority: PublicKey,
    val statusEvidenceKey: PublicKey,
    val pidTerminalizationKey: PublicKey,
    val walletTerminalizationKey: PublicKey,
    val documentSigner: DocumentSignerMaterial,
    val statePath: Path,
    val statusLifecycle: StatusLifecycleCounterpart = UnavailableStatusLifecycle,
    val terminalizer: EpochTerminalizer = UnavailableEpochTerminalizer,
    val admittedKaSignerSpkiSha256: Set<String> = emptySet(),
    val upstreamStatusResolver: UpstreamStatusResolver = UnavailableUpstreamStatusResolver,
    val minimumKeyAssurance: AttestationKeyAssurance = AttestationKeyAssurance.HIGH,
    val mdlSigner: ExtendedDocumentSignerMaterial? = null,
    val ehicSigner: ExtendedDocumentSignerMaterial? = null,
    val extendedRecordProvider: AuthoritativeExtendedRecordProvider = UnavailableAuthoritativeExtendedRecordProvider,
    /** Origin of the extended status lists; `null` means `https://<authority>` (served by this ingress). */
    val statusBaseUri: String? = null,
    /** Public authority (TLS SNI host and HTTP/2 `:authority`), `host` or `host:port`. */
    val authority: String = DEFAULT_ATTESTATION_AUTHORITY,
    /** Dedicated status list signer; when `null` each list is signed by its credential type's document signer. */
    val extendedStatusSigner: ExtendedStatusSigner? = null,
    /** Durable extended status allocation file; `null` means `<statePath>.extended-status` next to the state file. */
    val extendedStatusPath: Path? = null,
    /** Which peers are the real client for the per-source nonce cap. */
    val nonceSources: NonceSourcePolicy = NonceSourcePolicy.DEFAULT,
    /** Live nonces one direct client may hold. */
    val maxNoncesPerSource: Int = MAX_LIVE_NONCES_PER_SOURCE,
    val issuerNonceTokens: IssuerNonceTokens? = null,
    val extendedMinimumKeyAssurance: AttestationKeyAssurance = minimumKeyAssurance,
    val pidIssuer: String = CanonicalAttestationProfile.pidIssuer,
    val extendedAuthority: String? = null,
    val poaNonceCallback: IssuerNonceCallback? = null,
    val requirePoaNonceCallback: Boolean = false,
    val statusRootNotAfter: Instant = teardown.plusSeconds(31L * 86_400L),
)

private val AUTHORITY_PATTERN = Regex(
    "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*(:([1-9][0-9]{0,4}))?$",
)

/** Validates a public `host` / `host:port` authority (DNS name only, lower case, no IP literals or credentials). */
internal fun requireAuthority(value: String): String {
    val match = AUTHORITY_PATTERN.matchEntire(value) ?: throw IllegalArgumentException("authority must be a lower-case DNS host[:port]")
    require(value.length <= 253 + 6) { "authority is too long" }
    match.groupValues[5].takeIf(String::isNotEmpty)?.let { port ->
        require(port.toInt() in 1..65_535) { "authority port must be within 1..65535" }
    }
    require(!value.substringBefore(':').all { it.isDigit() || it == '.' }) { "authority must not be an IP literal" }
    return value
}

/** Canonical HTTPS authority (`host` or `host:port`, dropping default `:443`), or `null` if malformed. */
private fun String.canonicalHttpsAuthorityOrNull(): String? {
    val uri = try {
        URI("https://$this")
    } catch (_: java.net.URISyntaxException) {
        return null
    }
    if (!hasValidUriAuthority(uri) || !uri.rawPath.isNullOrEmpty() || uri.rawQuery != null || uri.rawFragment != null) {
        return null
    }
    val host = uri.host.lowercase(java.util.Locale.ROOT)
    return if (uri.port == -1 || uri.port == 443) host else "$host:${uri.port}"
}

/** Canonical authority for configured HTTPS issuer identifiers and extended ingress routing. */
private fun String.canonicalHttpsAuthority(): String =
    requireNotNull(canonicalHttpsAuthorityOrNull()) { "invalid HTTPS authority: $this" }

/** The production inner application composition used by the entry point and protocol tests. */
internal class AttestationApplication private constructor(
    val service: AttestationService,
    private val extended: ExtendedIssuanceRuntime,
    poaAuthority: String,
    tlsMaterial: TlsServerMaterial,
    bindAddress: InetAddress = InetAddress.getLoopbackAddress(),
    port: Int = 0,
    onResponseRelease: ((ResponseReleaseTiming) -> Unit)?,
    onBatchFlushed: (() -> Unit)?,
    nonceSources: NonceSourcePolicy,
    extendedPort: Int?,
    retirementSweepInterval: Duration?,
) : AutoCloseable {
    private val ingress = AttestationH2Ingress(
        service = service,
        extended = extended,
        poaAuthority = poaAuthority,
        tlsMaterial = tlsMaterial,
        bindAddress = bindAddress,
        port = port,
        onResponseRelease = onResponseRelease,
        onBatchFlushed = onBatchFlushed,
        nonceSources = nonceSources,
    )
    private val extendedIngress = try {
        extendedPort?.let { ingress.startExtendedIngress(tlsMaterial, bindAddress, it) }
    } catch (failure: Exception) {
        ingress.close()
        throw failure
    }

    private val retirementSweep = retirementSweepInterval?.let { interval ->
        Executors.newSingleThreadScheduledExecutor(Thread.ofPlatform().daemon().name("attestation-retirement").factory()).also { scheduler ->
            scheduler.scheduleWithFixedDelay({
                try {
                    service.retireDueGenerations()
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                } catch (failure: Exception) {
                    if (failure !is ProtocolFailure || failure.reason != FailureReason.TERMINAL_GONE) {
                        System.getLogger(AttestationApplication::class.java.name).log(
                            System.Logger.Level.WARNING, "Scheduled attestation retirement failed", failure,
                        )
                    }
                }
            }, interval.toMillis(), interval.toMillis(), TimeUnit.MILLISECONDS)
        }
    }

    val localPort: Int get() = ingress.localPort
    val extendedLocalPort: Int? get() = extendedIngress?.port()

    override fun close() {
        retirementSweep?.shutdownNow()
        try {
            extendedIngress?.disposeNow()
        } finally {
            ingress.close()
        }
    }

    /** The issuer identifier used for extended endpoints, EHIC `iss` and the proof audience. */
    val extendedIssuerIdentifier: String get() = extended.issuerIdentifier

    /**
     * Revokes an issued mDL / EHIC credential by its embedded status reference (`status_list.uri`, `status_list.idx`)
     * bound to its exact expiry instant ([expectedValidUntil]).
     * The change is durably persisted before it is published. Returns false for an unknown or mismatched reference.
     */
    fun revokeExtendedStatus(uri: String, index: Int, expectedValidUntil: Instant): Boolean =
        extended.allocator.revoke(uri, index, expectedValidUntil)

    /** Revokes an issued mDL / EHIC credential by its exact [StatusReference]. */
    fun revokeExtendedStatus(reference: StatusReference): Boolean = extended.allocator.revoke(reference)

    companion object {
        fun start(
            configuration: AttestationConfiguration,
            tlsMaterial: TlsServerMaterial,
            bindAddress: InetAddress = InetAddress.getLoopbackAddress(),
            port: Int = 0,
            extendedPort: Int? = null,
            onResponseRelease: ((ResponseReleaseTiming) -> Unit)? = null,
            retirementSweepInterval: Duration? = null,
            onBatchFlushed: (() -> Unit)? = null,
        ): AttestationApplication {
            require(retirementSweepInterval == null || retirementSweepInterval.toMillis() > 0)
            val poaPub = configuration.documentSigner.keyPair.public.encoded
            configuration.mdlSigner?.let { mdl ->
                require(mdl.purpose == ExtendedSignerPurpose.MDL) { "mdlSigner must have purpose MDL" }
                require(!mdl.keyPair.public.encoded.contentEquals(poaPub)) {
                    "mDL signer key must be distinct from PoA document signer key"
                }
            }
            configuration.ehicSigner?.let { ehic ->
                require(ehic.purpose == ExtendedSignerPurpose.EHIC) { "ehicSigner must have purpose EHIC" }
                require(!ehic.keyPair.public.encoded.contentEquals(poaPub)) {
                    "EHIC signer key must be distinct from PoA document signer key"
                }
            }
            if (configuration.mdlSigner != null && configuration.ehicSigner != null) {
                require(!configuration.mdlSigner.keyPair.public.encoded.contentEquals(configuration.ehicSigner.keyPair.public.encoded)) {
                    "mDL and EHIC signers must use distinct key material"
                }
            }
            val runId = CanonicalAttestationProfile.requireRunId(configuration.runId)
            val poaAuthority = requireAuthority(configuration.authority)
            val configuredAuthority = configuration.extendedAuthority?.let(::requireAuthority) ?: poaAuthority
            val authority = configuredAuthority.canonicalHttpsAuthority()
            val issuerIdentifier = "https://$authority"
            // Keep the existing status-list URI namespace and persisted bindings.
            val statusBaseUri = requireStatusBaseUri(configuration.statusBaseUri ?: "https://$configuredAuthority")
            configuration.extendedStatusSigner?.let { statusSigner ->
                require(!statusSigner.keyPair.public.encoded.contentEquals(poaPub)) {
                    "extended status signer key must be distinct from PoA document signer key"
                }
            }
            val statusPath = configuration.extendedStatusPath
                ?: configuration.statePath.resolveSibling("${configuration.statePath.fileName}.extended-status")
            val allocator = ExtendedCredentialStatusAllocator(
                runId = runId,
                statusBaseUri = statusBaseUri,
                persistence = FileExtendedStatusStore(statusPath, runId, statusBaseUri),
                clock = configuration.clock,
            )
            val documentSigners = buildMap {
                configuration.mdlSigner?.let { put(ExtendedCredentialKind.MDL, it) }
                configuration.ehicSigner?.let { put(ExtendedCredentialKind.EHIC, it) }
            }
            val extended = ExtendedIssuanceRuntime(
                authority = authority,
                statusAuthority = URI(statusBaseUri).rawAuthority.canonicalHttpsAuthority(),
                issuerIdentifier = issuerIdentifier,
                signers = documentSigners,
                recordProvider = configuration.extendedRecordProvider,
                allocator = allocator,
                publisher = ExtendedStatusListPublisher(
                    runId, issuerIdentifier, allocator, configuration.clock, configuration.teardown,
                    configuration.extendedStatusSigner, documentSigners,
                ),
                clock = configuration.clock,
                teardown = configuration.teardown,
            )
            val service = AttestationService(
                runId, configuration.clock, configuration.teardown,
                configuration.grantSigner, configuration.accessTokenSigner, configuration.walletAuthority,
                configuration.statusEvidenceKey, configuration.pidTerminalizationKey, configuration.walletTerminalizationKey,
                ProofOfAgeMdocIssuer(configuration.documentSigner, configuration.clock),
                AttestationStateStore(
                    configuration.statePath, configuration.clock, configuration.teardown,
                    maxLiveNoncesPerSource = configuration.maxNoncesPerSource,
                ),
                configuration.statusLifecycle, configuration.terminalizer,
                admittedKaSignerSpkiSha256 = configuration.admittedKaSignerSpkiSha256,
                upstreamStatusResolver = configuration.upstreamStatusResolver,
                minimumKeyAssurance = configuration.minimumKeyAssurance,
                issuerNonceTokens = configuration.issuerNonceTokens,
                extendedMinimumKeyAssurance = configuration.extendedMinimumKeyAssurance,
                pidIssuer = configuration.pidIssuer,
                poaNonceCallback = configuration.poaNonceCallback,
                requirePoaNonceCallback = configuration.requirePoaNonceCallback,
                statusRootNotAfter = configuration.statusRootNotAfter,
            )
            return AttestationApplication(
                service = service,
                extended = extended,
                poaAuthority = poaAuthority,
                tlsMaterial = tlsMaterial,
                bindAddress = bindAddress,
                port = port,
                onResponseRelease = onResponseRelease,
                onBatchFlushed = onBatchFlushed,
                nonceSources = configuration.nonceSources,
                extendedPort = extendedPort,
                retirementSweepInterval = retirementSweepInterval,
            )
        }
    }
}

private const val APP_H2_DEFAULT_WINDOW = 65_535
private const val APP_H2_FRAME_BYTES = 16_384
private const val APP_H2_STREAM = 1
private const val APP_MAX_H2_CONTROL_FRAMES = 16
private const val APP_MAX_H2_WINDOW_UPDATE_FRAMES = 256
private const val MAX_EXTENDED_REQUEST_BYTES = 65_536
private const val MAX_EXTENDED_DATA_FRAMES = 16

private val EXTENDED_CREDENTIAL_PATH = Regex("^/openid4vci/([^/?#]+)/extended/credential$")
private val EXTENDED_NONCE_PATH = Regex("^/openid4vci/([^/?#]+)/extended/nonce$")
private val EXTENDED_CONFIG_PATH = Regex("^/openid4vci/([^/?#]+)/extended-credential-configurations$")
private val EXTENDED_MDL_PATH = Regex("^/openid4vci/([^/?#]+)/mdl-credential$")
private val EXTENDED_EHIC_PATH = Regex("^/openid4vci/([^/?#]+)/ehic-credential$")
private val EXTENDED_STATUS_PATH = Regex("^/status/([^/?#]+)/extended/([^/?#]+)/([^/?#]+)$")

/** Composition of the extended (mDL / EHIC) issuance dependencies shared by the application and its ingress. */
private class ExtendedIssuanceRuntime(
    val authority: String,
    val statusAuthority: String,
    val issuerIdentifier: String,
    val signers: Map<ExtendedCredentialKind, ExtendedDocumentSignerMaterial>,
    val recordProvider: AuthoritativeExtendedRecordProvider,
    val allocator: ExtendedCredentialStatusAllocator,
    val publisher: ExtendedStatusListPublisher,
    val clock: Clock,
    val teardown: Instant,
)

/** Everything an extended issuance needs, resolved before any single-use request material is consumed. */
private class PreparedExtendedIssuance<R>(
    val signer: ExtendedDocumentSignerMaterial,
    val signerCertificate: X509Certificate,
    val record: R,
    val issuedAt: Instant,
)

private data class AppHeader(val name: String, val value: String)
private data class AppRawRequest(val headers: List<AppHeader>, val body: ByteArray, val completedAtNanos: Long) {
    fun value(name: String): String? = headers.filter { it.name == name }.singleOrNull()?.value
}
private data class AppWireResponse(
    val status: Int, val headers: List<AppHeader>, val body: ByteArray, val timed: Boolean, val grantJti: String? = null,
    val releaseDeadline: Instant? = null,
)
private class AppRequestWireFailure(
    val requestHeaders: List<AppHeader>,
    val path: String?,
    val completedAtNanos: Long,
    val genericRefusal: Boolean = false,
    val extendedBadRequest: Boolean = false,
) : RuntimeException()

/**
 * Inner HTTP/2 ingress for [AttestationApplication]. Preserves exact canonical PoA padded framing
 * and release timing while additionally exposing non-breaking OpenID4VCI mDL & EHIC endpoints.
 */
private class AttestationH2Ingress(
    private val service: AttestationService,
    private val extended: ExtendedIssuanceRuntime,
    private val poaAuthority: String,
    tlsMaterial: TlsServerMaterial,
    bindAddress: InetAddress = InetAddress.getLoopbackAddress(),
    port: Int = 0,
    private val random: SecureRandom = SecureRandom(),
    private val exchangeTimeout: Duration = Duration.ofSeconds(30),
    maxConcurrentExchanges: Int = 32,
    private val onResponseRelease: ((ResponseReleaseTiming) -> Unit)? = null,
    private val onBatchFlushed: (() -> Unit)? = null,
    private val nonceSources: NonceSourcePolicy = NonceSourcePolicy.DEFAULT,
) : AutoCloseable {
    private val authority = extended.authority
    private val strictSniHosts = setOf(poaAuthority.substringBefore(':'), authority.substringBefore(':'),
        extended.statusAuthority.substringBefore(':'))
    private val tlsSockets = appTlsContext(tlsMaterial).socketFactory
    private val server = ServerSocket(port, 50, bindAddress)
    private val running = AtomicBoolean(true)
    private val executor = Executors.newVirtualThreadPerTaskExecutor()
    private val permits = Semaphore(maxConcurrentExchanges)
    private val deadlines = ScheduledThreadPoolExecutor(1).apply { removeOnCancelPolicy = true }
    private val active = ConcurrentHashMap.newKeySet<Socket>()

    private val acceptor = Thread.ofVirtual().name("svc-attest-app-h2-accept").start {
        while (running.get()) {
            val socket = try { server.accept() } catch (_: java.net.SocketException) { break }
            val deadline = System.nanoTime() + exchangeTimeout.toNanos()
            if (!permits.tryAcquire()) {
                closeSocket(socket)
                continue
            }
            active.add(socket)
            executor.execute {
                val worker = Thread.currentThread()
                val timeout = deadlines.schedule({
                    closeSocket(socket)
                    worker.interrupt()
                }, deadline - System.nanoTime(), TimeUnit.NANOSECONDS)
                try {
                    handle(socket, deadline)
                } catch (_: IOException) {
                    // TLS or transport failure before a request could be attributed.
                } finally {
                    timeout.cancel(false)
                    closeSocket(socket)
                    active.remove(socket)
                    permits.release()
                }
            }
        }
    }
    val localPort: Int get() = server.localPort

    override fun close() {
        if (!running.getAndSet(false)) return
        server.close()
        acceptor.join()
        active.forEach(::closeSocket)
        executor.close()
        deadlines.shutdownNow()
    }

    private fun closeSocket(socket: Socket) {
        try { socket.close() } catch (_: IOException) { }
    }

    private fun handle(socket: Socket, deadline: Long) {
        val nonceSource = nonceSources.source(socket.inetAddress)
        requireExchangeTime(deadline)
        val layered = tlsSockets.createSocket(socket, socket.inetAddress.hostAddress, socket.port, true) as SSLSocket
        layered.use { tls ->
            tls.useClientMode = false
            tls.enabledProtocols = arrayOf("TLSv1.3")
            tls.enabledCipherSuites = arrayOf("TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384")
            tls.sslParameters = tls.sslParameters.apply {
                applicationProtocols = arrayOf("h2")
                useCipherSuitesOrder = true
            }
            tls.soTimeout = 5_000
            tls.startHandshake()
            val sni = (tls.session as? ExtendedSSLSession)?.requestedServerNames?.singleOrNull() as? SNIHostName
            if (tls.applicationProtocol != "h2" || sni?.asciiName !in strictSniHosts || tls.session.protocol != "TLSv1.3") return
            tls.soTimeout = 0
            tls.tcpNoDelay = true
            val input = BufferedInputStream(tls.getInputStream())
            val output = BufferedOutputStream(tls.getOutputStream())
            val flow = FlowControl(input, output, deadline)
            try {
                try {
                    val request = readRequest(flow)
                    flow.writeResponse(route(request, deadline, nonceSource), request.completedAtNanos)
                } catch (failure: AppRequestWireFailure) {
                    val response = when {
                        failure.extendedBadRequest -> jsonError(400, "wrong_body")
                        failure.genericRefusal -> generic(404)
                        else -> attributedFailure(failure.path, failure.requestHeaders)
                    }
                    if (response != null) flow.writeResponse(response, failure.completedAtNanos)
                }
            } catch (_: Exception) {
                // An unframeable or unauthenticated message cannot be attributed; close without an oracle.
            } finally {
                try {
                    requireExchangeTime(deadline)
                    writeFrame(output, 7, 0, 0, ByteBuffer.allocate(8).putInt(1).putInt(0).array())
                    output.flush()
                } catch (_: Exception) { }
                tls.session.invalidate()
            }
        }
    }

    private fun isExtendedPostPath(path: String?): Boolean =
        path != null && (EXTENDED_MDL_PATH.matches(path) || EXTENDED_EHIC_PATH.matches(path) || EXTENDED_NONCE_PATH.matches(path))

    private fun readRequest(flow: FlowControl): AppRawRequest {
        flow.start()
        val headerFrame = flow.readStreamFrame()
        if (headerFrame.type != 1 || headerFrame.stream != 1 || headerFrame.flags and 4 == 0 || headerFrame.flags and (8 or 32) != 0) {
            throw EOFException()
        }
        val headers = try { decodeNeverIndexed(headerFrame.payload) } catch (_: Exception) {
            throw AppRequestWireFailure(emptyList(), null, System.nanoTime())
        }
        val path = headers.singleOrNull { it.name == ":path" }?.value
        try { validateHeaderShape(headers) } catch (_: Exception) {
            throw AppRequestWireFailure(headers, path, System.nanoTime())
        }
        if (headerFrame.flags and 1 != 0) return AppRawRequest(headers, ByteArray(0), System.nanoTime())

        if (isExtendedPostPath(path)) {
            return readExtendedBody(flow, headers, path)
        }

        val declared = when (path) {
            URI(service.nonceEndpoint()).rawPath -> CanonicalAttestationProfile.nonceRequestBytes
            URI(service.credentialEndpoint()).rawPath -> CanonicalAttestationProfile.credentialRequestBytes
            else -> throw AppRequestWireFailure(headers, path, System.nanoTime(), genericRefusal = true)
        }
        if (headers.singleOrNull { it.name == "content-length" }?.value != declared.toString()) {
            throw AppRequestWireFailure(headers, path, System.nanoTime())
        }
        val body = ByteArray(declared)
        var offset = 0
        while (true) {
            val frame = flow.readStreamFrame()
            val receivedAt = System.nanoTime()
            val end = offset + frame.payload.size
            if (frame.type != 0 || frame.stream != 1 || frame.flags and 8 != 0 || frame.payload.size != minOf(APP_H2_FRAME_BYTES, declared - offset) ||
                (frame.flags and 1 != 0) != (end == declared)
            ) {
                throw AppRequestWireFailure(headers, path, receivedAt)
            }
            frame.payload.copyInto(body, offset)
            if (end == declared) return AppRawRequest(headers, body, receivedAt)
            offset = end
        }
    }

    private fun readExtendedBody(flow: FlowControl, headers: List<AppHeader>, path: String?): AppRawRequest {
        val contentLengthHeader = headers.singleOrNull { it.name == "content-length" }?.value
        val declaredLength = if (contentLengthHeader != null) {
            val parsed = contentLengthHeader.toIntOrNull()
            if (parsed == null || parsed < 0 || parsed > MAX_EXTENDED_REQUEST_BYTES) {
                throw AppRequestWireFailure(headers, path, System.nanoTime(), extendedBadRequest = true)
            }
            parsed
        } else {
            null
        }
        val output = ByteArrayOutputStream()
        var dataFrames = 0
        while (true) {
            val frame = flow.readStreamFrame()
            val receivedAt = System.nanoTime()
            if (frame.type != 0 || frame.stream != 1 || frame.flags and 8 != 0) {
                throw AppRequestWireFailure(headers, path, receivedAt, extendedBadRequest = true)
            }
            dataFrames += 1
            if (dataFrames > MAX_EXTENDED_DATA_FRAMES) {
                throw AppRequestWireFailure(headers, path, receivedAt, extendedBadRequest = true)
            }
            if (frame.payload.isEmpty() && frame.flags and 1 == 0) {
                throw AppRequestWireFailure(headers, path, receivedAt, extendedBadRequest = true)
            }
            if (output.size() + frame.payload.size > MAX_EXTENDED_REQUEST_BYTES) {
                throw AppRequestWireFailure(headers, path, receivedAt, extendedBadRequest = true)
            }
            output.write(frame.payload)
            if (frame.flags and 1 != 0) {
                val bytes = output.toByteArray()
                if (declaredLength != null && bytes.size != declaredLength) {
                    throw AppRequestWireFailure(headers, path, receivedAt, extendedBadRequest = true)
                }
                return AppRawRequest(headers, bytes, receivedAt)
            }
        }
    }

    private fun validateHeaderShape(headers: List<AppHeader>) {
        if (headers.map(AppHeader::name).distinct().size != headers.size || headers.any { it.name != it.name.lowercase() } ||
            headers.take(4).map(AppHeader::name) != listOf(":method", ":scheme", ":authority", ":path") ||
            headers.drop(4).any { it.name.startsWith(':') }
        ) {
            throw ProtocolFailure(FailureReason.WRONG_HEADER)
        }
    }

    private fun route(request: AppRawRequest, deadline: Long, nonceSource: String? = null): AppWireResponse {
        val path = request.value(":path") ?: return generic(404)
        if (path == "/.well-known/openid-credential-issuer") {
            if (request.value(":method") != "GET" || request.value(":scheme") != "https" ||
                request.value(":authority") != poaAuthority || request.body.isNotEmpty()
            ) {
                return generic(404)
            }
            return AppWireResponse(
                200,
                listOf(
                    AppHeader("content-type", "application/json"),
                    AppHeader("cache-control", "public, max-age=900, must-revalidate"),
                ),
                service.metadata().bytes(),
                false,
            )
        }
        if (path == URI(service.nonceEndpoint()).rawPath) return timedEndpoint(request, deadline, nonce = true, nonceSource = nonceSource)
        if (path == URI(service.credentialEndpoint()).rawPath) return timedEndpoint(request, deadline, nonce = false)

        return routeExtended(request, path, nonceSource)
    }

    private fun routeExtended(request: AppRawRequest, path: String, nonceSource: String?, standard: Boolean = false): AppWireResponse {
        if (standard) {
            if (path == "/.well-known/openid-credential-issuer") {
                return handleExtendedConfigurations(request, service.runId(), standard = true)
            }
            EXTENDED_CREDENTIAL_PATH.matchEntire(path)?.let { match ->
                return handleExtendedIssuance(request, match.groupValues[1])
            }
        }
        EXTENDED_NONCE_PATH.matchEntire(path)?.let { match ->
            return handleExtendedNonce(request, match.groupValues[1], nonceSource)
        }
        EXTENDED_CONFIG_PATH.matchEntire(path)?.let { match ->
            return handleExtendedConfigurations(request, match.groupValues[1])
        }
        EXTENDED_MDL_PATH.matchEntire(path)?.let { match ->
            return handleMdlIssuance(request, match.groupValues[1])
        }
        EXTENDED_EHIC_PATH.matchEntire(path)?.let { match ->
            return handleEhicIssuance(request, match.groupValues[1])
        }
        EXTENDED_STATUS_PATH.matchEntire(path)?.let { match ->
            return handleExtendedStatusList(request, match.groupValues[1], match.groupValues[2], match.groupValues[3])
        }
        return generic(404)
    }

    fun startExtendedIngress(tlsMaterial: TlsServerMaterial, bindAddress: InetAddress, port: Int): reactor.netty.DisposableServer {
        val tls = Http2SslContextSpec.forServer(appTlsKeyManagers(tlsMaterial))
            .configure { it.sslProvider(SslProvider.JDK).protocols("TLSv1.3") }
        return HttpServer.create().host(bindAddress.hostAddress).port(port)
            .protocol(HttpProtocol.HTTP11, HttpProtocol.H2).secure { it.sslContext(tls.sslContext()) }
            .httpRequestDecoder { it.maxHeaderSize(MAX_EXTENDED_REQUEST_BYTES) }
            .requestTimeout(exchangeTimeout)
            .handle { request, response ->
                val headers = listOf(AppHeader(":method", request.method().name()), AppHeader(":scheme", "https"),
                    AppHeader(":authority", request.requestHeaders().get("host").orEmpty()), AppHeader(":path", request.uri())) +
                    request.requestHeaders().map { AppHeader(it.key.lowercase(java.util.Locale.ROOT), it.value) }
                val singletonNames = setOf("authorization", "dpop", "content-type", "content-length", "content-encoding", "host")
                val duplicates = headers.filter { it.name in singletonNames }.groupingBy(AppHeader::name).eachCount().values.any { it > 1 }
                val source = nonceSources.source(request.remoteAddress()?.address)
                val result = if (duplicates) Mono.just(jsonError(400, "wrong_header")) else request.receive()
                    .asByteArray().reduceWith(::ByteArrayOutputStream) { body, bytes ->
                        if (bytes.size > MAX_EXTENDED_REQUEST_BYTES - body.size()) {
                            throw ProtocolFailure(FailureReason.WRONG_BODY)
                        }
                        body.apply { write(bytes) }
                    }.publishOn(Schedulers.boundedElastic()).map { body ->
                        routeExtended(AppRawRequest(headers, body.toByteArray(), System.nanoTime()), request.uri(), source, standard = true)
                    }.onErrorResume(ProtocolFailure::class.java) { Mono.just(extendedProtocolError(it)) }
                result.flatMap { wire ->
                    response.status(wire.status)
                    wire.headers.forEach { response.header(it.name, it.value) }
                    response.sendByteArray(Mono.just(wire.body)).then()
                }
            }.bindNow()
    }

    /** `GET /status/{runId}/extended/{credentialType}/{listId}`: a signed `statuslist+jwt` for an mDL / EHIC list. */
    private fun handleExtendedStatusList(request: AppRawRequest, pathRunId: String, statusType: String, listId: String): AppWireResponse {
        if (request.value(":method") != "GET" || request.value(":scheme") != "https" ||
            request.value(":authority")?.canonicalHttpsAuthorityOrNull() !in setOf(authority, extended.statusAuthority) || request.body.isNotEmpty()
        ) {
            return generic(404)
        }
        val kind = ExtendedCredentialKind.fromStatusType(statusType)
        if (pathRunId != service.runId() || kind == null || !extended.allocator.isKnownList(statusType, listId)) return generic(404)
        val published = try {
            extended.publisher.publishWithTtl(kind, listId)
        } catch (failure: ProtocolFailure) {
            return when (failure.reason) {
                FailureReason.EXPIRED -> jsonError(410, "expired")
                else -> jsonError(503, "signer_unavailable")
            }
        }
        val bytes = published.compact.toByteArray(StandardCharsets.US_ASCII)
        val maxAge = minOf(60L, published.ttlSeconds)
        val cacheControl = if (maxAge < 1L) "no-store" else "public, max-age=$maxAge"
        return AppWireResponse(
            200,
            listOf(
                AppHeader("content-type", "application/statuslist+jwt"),
                AppHeader("content-length", bytes.size.toString()),
                AppHeader("cache-control", cacheControl),
            ),
            bytes,
            false,
        )
    }

    /**
     * Issuance preconditions evaluated after authentication but BEFORE the c_nonce and DPoP `jti` are consumed:
     * live window, document signer chain/CRL validity, status list signer availability and the
     * authoritative record. Any failure leaves the wallet's single-use material intact.
     */
    private fun <R : Any> prepareExtendedIssuance(kind: ExtendedCredentialKind, resolve: () -> R?): PreparedExtendedIssuance<R> {
        val now = extended.clock.instant()
        if (!now.isBefore(extended.teardown)) throw ProtocolFailure(FailureReason.EXPIRED)
        val signer = extended.signers[kind] ?: throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
        val certificate = signer.validateAt(now)
        extended.publisher.requireAvailable(kind, now)
        val record = try {
            resolve()
        } catch (_: ExtendedRecordSourceUnavailable) {
            throw ExtendedIssuanceRefusal(503, "record_source_unavailable")
        } catch (_: IllegalArgumentException) {
            throw ExtendedIssuanceRefusal(503, "record_source_unavailable")
        } ?: throw ExtendedIssuanceRefusal(403, "credential_record_not_found")
        return PreparedExtendedIssuance(signer, certificate, record, now)
    }

    private fun handleExtendedNonce(request: AppRawRequest, pathRunId: String, nonceSource: String?): AppWireResponse {
        if (request.value(":method") != "POST" || request.value(":scheme") != "https" ||
            request.value(":authority")?.canonicalHttpsAuthorityOrNull() != authority || request.body.isNotEmpty() ||
            request.value("content-encoding") != null || request.value("content-length")?.let { it != "0" } == true
        ) return jsonError(400, "wrong_header")
        if (pathRunId != service.runId()) return jsonError(400, "wrong_run")
        return try {
            jsonOk(JSON.createObjectNode().put("c_nonce", service.extendedNonce(extended.issuerIdentifier, nonceSource)))
        } catch (failure: ProtocolFailure) {
            if (failure.reason == FailureReason.NONCE_CAPACITY) jsonError(429, "nonce_capacity")
            else extendedProtocolError(failure)
        }
    }

    private fun handleExtendedConfigurations(request: AppRawRequest, pathRunId: String, standard: Boolean = false): AppWireResponse {
        if (request.value(":method") != "GET" || request.value(":scheme") != "https" ||
            request.value(":authority")?.canonicalHttpsAuthorityOrNull() != authority || request.body.isNotEmpty()
        ) {
            return jsonError(400, "wrong_header")
        }
        if (pathRunId != service.runId()) {
            return jsonError(400, "wrong_run")
        }
        val payload = Jcs.encode(
            MdlAndEhicIssuer.extendedCredentialConfigurationsMetadata(
                runId = service.runId(),
                issuerIdentifier = extended.issuerIdentifier,
                acceptedAssurances = service.extendedMinimumKeyAssurance().acceptedWireValues(),
            ).also { metadata ->
                if (standard) {
                    metadata.put("credential_endpoint", "${extended.issuerIdentifier}/openid4vci/$pathRunId/extended/credential")
                    metadata.set("authorization_servers", JSON.createArrayNode().add(service.authorizationServerIssuer()))
                }
            },
        )
        return AppWireResponse(
            200,
            listOf(
                AppHeader("content-type", "application/json"),
                AppHeader("content-length", payload.size.toString()),
                AppHeader("cache-control", "public, max-age=900, must-revalidate"),
            ),
            payload,
            false,
        )
    }

    private fun allocateExtendedStatus(
        kind: ExtendedCredentialKind,
        subject: AttestationService.ExtendedIssuanceSubject,
        signer: ExtendedDocumentSignerMaterial,
        signerCertificate: X509Certificate,
        recordExpiryDate: LocalDate,
    ): StatusReference = extended.allocator.allocate(
        kind.statusType,
        minOf(
            extended.teardown,
            signer.teardown,
            subject.kaStatus.expiresAt,
            signerCertificate.notAfter.toInstant(),
            recordExpiryDate.atTime(23, 59, 59).toInstant(ZoneOffset.UTC),
        ),
    )

    private fun handleExtendedIssuance(request: AppRawRequest, pathRunId: String): AppWireResponse {
        validateExtendedPostRequest(request, pathRunId)
        val configuration = MdlAndEhicIssuer.extendedConfigurationId(request.body)
        return when (configuration) {
            MDL_DOC_TYPE -> handleMdlIssuance(request, pathRunId)
            EHIC_VCT -> handleEhicIssuance(request, pathRunId)
            else -> jsonError(400, "wrong_body")
        }
    }

    private fun handleMdlIssuance(request: AppRawRequest, pathRunId: String): AppWireResponse = try {
        val (accessToken, dpop) = validateExtendedPostRequest(request, pathRunId)
        val proofCompact = MdlAndEhicIssuer.parseExtendedCredentialProofRequest(request.body, MDL_DOC_TYPE)
        val endpoint = extended.issuerIdentifier + request.value(":path")
        val (auth, prepared, statusRef) = service.authenticateExtendedCredentialRequest(
            requestRunId = pathRunId,
            endpoint = endpoint,
            expectedScope = MDL_DOC_TYPE,
            accessTokenCompact = accessToken,
            dpopCompact = dpop,
            proofCompact = proofCompact,
            proofAudience = extended.issuerIdentifier,
            reserve = { subject, ready ->
                allocateExtendedStatus(ExtendedCredentialKind.MDL, subject, ready.signer, ready.signerCertificate, ready.record.expiryDate)
            },
            release = extended.allocator::release,
        ) { subject ->
            prepareExtendedIssuance(ExtendedCredentialKind.MDL) {
                extended.recordProvider.resolveMdlRecord(subject.subject, subject.accessTokenJti, service.runId())
            }
        }
        withReservedExtendedStatus(statusRef) {
            val signerMaterial = prepared.signer
            val encoded = MdlAndEhicIssuer.issueMdlMdoc(
                record = prepared.record,
                holderDeviceKey = auth.holderDeviceKey,
                statusRef = statusRef,
                issuedAt = prepared.issuedAt,
                issuerKey = signerMaterial.keyPair,
                issuerCert = prepared.signerCertificate,
                random = random,
            )
            val responseNode = JSON.createObjectNode()
                .put("format", "mso_mdoc")
                .put("doctype", MDL_DOC_TYPE)
                .put("credential", B64.encodeToString(encoded.bytes()))
            responseNode.set(
                "status",
                JSON.createObjectNode().put("idx", statusRef.index).put("uri", statusRef.uri),
            )
            jsonOk(responseNode)
        }
    } catch (failure: ProtocolFailure) {
        extendedProtocolError(failure)
    } catch (refusal: ExtendedIssuanceRefusal) {
        jsonError(refusal.status, refusal.error)
    }

    private fun handleEhicIssuance(request: AppRawRequest, pathRunId: String): AppWireResponse = try {
        val (accessToken, dpop) = validateExtendedPostRequest(request, pathRunId)
        val proofCompact = MdlAndEhicIssuer.parseExtendedCredentialProofRequest(request.body, EHIC_VCT)
        val endpoint = extended.issuerIdentifier + request.value(":path")
        val (auth, prepared, statusRef) = service.authenticateExtendedCredentialRequest(
            requestRunId = pathRunId,
            endpoint = endpoint,
            expectedScope = EHIC_VCT,
            accessTokenCompact = accessToken,
            dpopCompact = dpop,
            proofCompact = proofCompact,
            proofAudience = extended.issuerIdentifier,
            reserve = { subject, ready ->
                allocateExtendedStatus(ExtendedCredentialKind.EHIC, subject, ready.signer, ready.signerCertificate, ready.record.dateOfExpiry)
            },
            release = extended.allocator::release,
        ) { subject ->
            prepareExtendedIssuance(ExtendedCredentialKind.EHIC) {
                extended.recordProvider.resolveEhicRecord(subject.subject, subject.accessTokenJti, service.runId())
            }
        }
        withReservedExtendedStatus(statusRef) {
            val signerMaterial = prepared.signer
            val sdJwt = MdlAndEhicIssuer.issueEhicSdJwt(
                record = prepared.record,
                holderDeviceKey = auth.holderDeviceKey,
                statusRef = statusRef,
                issuedAt = prepared.issuedAt,
                issuerKey = signerMaterial.keyPair,
                issuerCert = prepared.signerCertificate,
                issuerIdentifier = extended.issuerIdentifier,
                random = random,
            )
            val responseNode = JSON.createObjectNode()
                .put("format", EHIC_SD_JWT_TYP)
                .put("vct", EHIC_VCT)
                .put("credential", sdJwt)
            responseNode.set(
                "status",
                JSON.createObjectNode().put("idx", statusRef.index).put("uri", statusRef.uri),
            )
            jsonOk(responseNode)
        }
    } catch (failure: ProtocolFailure) {
        extendedProtocolError(failure)
    } catch (refusal: ExtendedIssuanceRefusal) {
        jsonError(refusal.status, refusal.error)
    }

    private fun withReservedExtendedStatus(reference: StatusReference, issue: () -> AppWireResponse): AppWireResponse =
        try {
            issue()
        } catch (failure: Exception) {
            try {
                extended.allocator.release(reference)
            } catch (secondary: Exception) {
                failure.addSuppressed(secondary)
            }
            throw failure
        }

    private fun validateExtendedPostRequest(request: AppRawRequest, pathRunId: String): Pair<String, String> {
        if (request.value(":method") != "POST" || request.value(":scheme") != "https" ||
            request.value(":authority")?.canonicalHttpsAuthorityOrNull() != authority
        ) {
            throw ProtocolFailure(FailureReason.WRONG_HEADER)
        }
        if (pathRunId != service.runId()) {
            throw ProtocolFailure(FailureReason.WRONG_RUN)
        }
        val contentType = request.value("content-type")?.substringBefore(';')?.trim()?.lowercase()
        if (contentType != "application/json") {
            throw ProtocolFailure(FailureReason.WRONG_HEADER)
        }
        val authorization = request.value("authorization")
            ?: throw ProtocolFailure(FailureReason.WRONG_ATH)
        if (!authorization.startsWith("DPoP ") || authorization.length <= 5) {
            throw ProtocolFailure(FailureReason.WRONG_ATH)
        }
        val accessToken = authorization.substring(5).takeIf(String::isNotBlank)
            ?: throw ProtocolFailure(FailureReason.WRONG_ATH)
        val dpop = request.value("dpop")?.takeIf(String::isNotBlank)
            ?: throw ProtocolFailure(FailureReason.WRONG_ATH)
        if (request.body.isEmpty() || request.body.size > MAX_EXTENDED_REQUEST_BYTES) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
        return accessToken to dpop
    }

    private fun extendedProtocolError(failure: ProtocolFailure): AppWireResponse {
        if (failure is InsufficientKeyAssurance) return jsonError(400, "INSUFFICIENT_KEY_ASSURANCE")
        if (failure is RevokedWia) return jsonError(403, "wia_revoked")
        val status = when (failure.reason) {
            FailureReason.WRONG_ATH, FailureReason.REPLAY -> 401
            FailureReason.SIGNER_UNAVAILABLE, FailureReason.STATUS_UNAVAILABLE -> 503
            else -> 400
        }
        return jsonError(status, failure.reason.name.lowercase())
    }

    private fun jsonOk(node: tools.jackson.databind.node.ObjectNode): AppWireResponse {
        val bytes = Jcs.encode(node)
        return AppWireResponse(
            200,
            listOf(
                AppHeader("content-type", "application/json"),
                AppHeader("content-length", bytes.size.toString()),
                AppHeader("cache-control", "no-store"),
            ),
            bytes,
            false,
        )
    }

    private fun jsonError(status: Int, errorCode: String): AppWireResponse {
        val bytes = Jcs.encode(JSON.createObjectNode().put("error", errorCode))
        return AppWireResponse(
            status,
            listOf(
                AppHeader("content-type", "application/json"),
                AppHeader("content-length", bytes.size.toString()),
                AppHeader("cache-control", "no-store"),
            ),
            bytes,
            false,
        )
    }

    private fun timedEndpoint(request: AppRawRequest, deadline: Long, nonce: Boolean, nonceSource: String? = null): AppWireResponse = try {
        if (nonce) {
            requireHeaders(request, CanonicalAttestationProfile.nonceRequestHeaders, CanonicalAttestationProfile.nonceRequestBytes)
            val result = service.nonceResponse(ExactBytes(request.body), nonceSource)
            padded(200, result.body, CanonicalAttestationProfile.nonceResponseBytes).copy(releaseDeadline = result.expiresAt)
        } else {
            requireHeaders(request, CanonicalAttestationProfile.credentialRequestHeaders, CanonicalAttestationProfile.credentialRequestBytes)
            val authorization = request.value("authorization") ?: throw ProtocolFailure(FailureReason.WRONG_HEADER)
            if (!authorization.startsWith("DPoP ") || authorization.length <= 5) throw ProtocolFailure(FailureReason.WRONG_HEADER)
            val dpop = request.value("dpop") ?: throw ProtocolFailure(FailureReason.WRONG_HEADER)
            val command = CredentialRequest(service.runId(), service.credentialEndpoint(), authorization.substring(5), dpop, ExactBytes(request.body))
            val result = service.credential(command, deadline)
            padded(200, result.response, CanonicalAttestationProfile.credentialResponseBytes).copy(grantJti = result.grantJti, releaseDeadline = result.releaseDeadline)
        }
    } catch (failure: ProtocolFailure) {
        paddedError(failure.reason, if (nonce) CanonicalAttestationProfile.nonceResponseBytes else CanonicalAttestationProfile.credentialResponseBytes)
    }

    private fun requireHeaders(request: AppRawRequest, expected: List<String>, bytes: Int) {
        if (request.headers.map(AppHeader::name) != expected || request.value(":method") != "POST" || request.value(":scheme") != "https" ||
            request.value(":authority") != poaAuthority || request.value("content-encoding") != "bgow-pad-v1" ||
            request.value("accept-encoding") != "bgow-pad-v1" || request.value("cache-control") != "no-store" ||
            request.value("content-length") != bytes.toString() || request.body.size != bytes ||
            (bytes == CanonicalAttestationProfile.credentialRequestBytes && request.value("content-type") != "application/json")
        ) {
            throw ProtocolFailure(FailureReason.WRONG_HEADER)
        }
    }

    private fun attributedFailure(path: String?, headers: List<AppHeader>): AppWireResponse? {
        val authenticated = headers.any { it.name == "authorization" && it.value.startsWith("DPoP ") } && headers.any { it.name == "dpop" }
        return when {
            path == URI(service.credentialEndpoint()).rawPath && authenticated -> paddedError(FailureReason.WRONG_HEADER, CanonicalAttestationProfile.credentialResponseBytes)
            path == URI(service.nonceEndpoint()).rawPath -> paddedError(FailureReason.WRONG_HEADER, CanonicalAttestationProfile.nonceResponseBytes)
            else -> null
        }
    }

    private fun padded(status: Int, body: ExactBytes, size: Int): AppWireResponse = AppWireResponse(
        status,
        listOf(
            AppHeader("content-type", "application/json"),
            AppHeader("content-encoding", "bgow-pad-v1"),
            AppHeader("content-length", size.toString()),
            AppHeader("cache-control", "no-store"),
        ),
        body.bytes(),
        true,
    )

    private fun paddedError(reason: FailureReason, size: Int): AppWireResponse {
        val inner = Jcs.encode(
            JSON.createObjectNode().put(
                "error",
                when (reason) {
                    FailureReason.INVALID_NONCE -> "invalid_nonce"
                    else -> reason.name.lowercase()
                },
            ),
        )
        val status = when (reason) {
            FailureReason.WRONG_ATH, FailureReason.WRONG_KEY -> 401
            FailureReason.NONCE_CAPACITY -> 429
            else -> 400
        }
        return padded(status, BgowPad.encode(inner, size, random), size)
    }

    private fun generic(status: Int): AppWireResponse = AppWireResponse(
        status,
        listOf(AppHeader("content-type", "application/json"), AppHeader("cache-control", "no-store")),
        Jcs.encode(JSON.createObjectNode().put("error", "not_found")),
        false,
    )

    private fun awaitResponseRelease(completedAt: Long) {
        val minimum = TimeUnit.MILLISECONDS.toNanos(CanonicalAttestationProfile.releaseMinimumMillis)
        val maximum = TimeUnit.MILLISECONDS.toNanos(CanonicalAttestationProfile.releaseMaximumMillis)
        var now = System.nanoTime()
        while (now - completedAt < minimum) {
            Thread.sleep(Duration.ofNanos(minimum - (now - completedAt)))
            now = System.nanoTime()
        }
        if (now - completedAt > maximum) throw ReleaseDeadlineExceeded()
    }

    private inner class FlowControl(
        private val input: BufferedInputStream,
        private val output: BufferedOutputStream,
        private val deadline: Long,
    ) {
        private var peerInitialWindow = APP_H2_DEFAULT_WINDOW
        private var outboundStream = APP_H2_DEFAULT_WINDOW.toLong()
        private var outboundConnection = APP_H2_DEFAULT_WINDOW.toLong()
        private val receiveWindow = maxOf(APP_H2_DEFAULT_WINDOW, CanonicalAttestationProfile.credentialRequestBytes)
        private var inboundStream = receiveWindow
        private var inboundConnection = receiveWindow
        private var requestEnded = false
        private var controlFrames = 0
        private var windowUpdateFrames = 0

        fun start() {
            requireExchangeTime(deadline)
            val preface = input.readNBytes(24)
            if (!preface.contentEquals("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".toByteArray(StandardCharsets.US_ASCII))) throw EOFException()
            val settings = nextFrame()
            if (settings.type != 4 || settings.flags != 0) throw EOFException()
            applySettings(settings, initial = true)

            val localSettings = ByteBuffer.allocate(12).putShort(1).putInt(0).putShort(4).putInt(receiveWindow).array()
            writeFrame(output, 4, 0, 0, localSettings)
            if (receiveWindow > APP_H2_DEFAULT_WINDOW) {
                writeFrame(output, 8, 0, 0, ByteBuffer.allocate(4).putInt(receiveWindow - APP_H2_DEFAULT_WINDOW).array())
            }
            writeFrame(output, 4, 1, 0, ByteArray(0))
            output.flush()
        }

        fun readStreamFrame(): Frame {
            while (true) {
                val frame = nextFrame()
                if (handleControl(frame)) continue
                trackRequest(frame)
                return frame
            }
        }

        fun writeResponse(response: AppWireResponse, completedAt: Long) {
            requireExchangeTime(deadline)
            if (response.timed) awaitResponseRelease(completedAt)
            val released = try {
                requireResponseRelease(response, completedAt)
                response
            } catch (failure: ProtocolFailure) {
                service.purgeSuppressedResponse()
                paddedError(failure.reason, response.body.size)
            }
            val headers = listOf(AppHeader(":status", released.status.toString())) + released.headers
            val headerBlock = encodeNeverIndexed(headers)
            try {
                writeResponseFrames(released, headerBlock, completedAt)
            } catch (failure: ProtocolFailure) {
                service.purgeSuppressedResponse()
                throw failure
            }
        }

        private fun requireResponseOpen(response: AppWireResponse) {
            requireExchangeTime(deadline)
            if (response.timed && response.status == 200) service.requireResponseReleaseOpen(response.releaseDeadline)
        }

        private fun requireResponseRelease(response: AppWireResponse, completedAt: Long) {
            requireResponseOpen(response)
            if (response.timed && System.nanoTime() - completedAt >
                TimeUnit.MILLISECONDS.toNanos(CanonicalAttestationProfile.releaseMaximumMillis)) {
                throw ReleaseDeadlineExceeded()
            }
        }

        private fun writeResponseFrames(response: AppWireResponse, headerBlock: ByteArray, completedAt: Long) {
            val releasedAt = System.nanoTime()
            writeFrame(output, 1, 4, APP_H2_STREAM, headerBlock)
            output.flush()
            if (response.timed) onResponseRelease?.invoke(ResponseReleaseTiming(completedAt, releasedAt))
            val grantJti = response.grantJti
            if (grantJti == null) {
                writeResponseData(response)
            } else {
                // Check the first DATA window before recording any dispatch.
                awaitResponseWindow(minOf(APP_H2_FRAME_BYTES, response.body.size))
                // HEADERS opened the response in the cover window. DATA still needs live authorization.
                service.writeBatchResponse(grantJti, { requireResponseOpen(response) }) {
                    writeResponseData(response, firstFrameChecked = true)
                }
                onBatchFlushed?.invoke()
            }
        }

        private fun awaitResponseWindow(count: Int) {
            while (outboundConnection < count || outboundStream < count) {
                val frame = nextFrame()
                if (!handleControl(frame)) {
                    if (frame.type != 0 || requestEnded) throw EOFException()
                    trackRequest(frame)
                }
            }
        }

        private fun writeResponseData(response: AppWireResponse, firstFrameChecked: Boolean = false) {
            val bodySize = response.body.size
            if (bodySize == 0) writeFrame(output, 0, 1, APP_H2_STREAM, ByteArray(0))
            var offset = 0
            while (offset < bodySize) {
                val count = minOf(APP_H2_FRAME_BYTES, bodySize - offset)
                if (offset > 0 || !firstFrameChecked) {
                    awaitResponseWindow(count)
                }
                requireResponseOpen(response)
                val end = offset + count
                writeFrame(output, 0, if (end == bodySize) 1 else 0, APP_H2_STREAM, response.body.copyOfRange(offset, end))
                outboundConnection -= count
                outboundStream -= count
                offset = end
                output.flush()
            }
            output.flush()
        }

        private fun nextFrame(): Frame {
            requireExchangeTime(deadline)
            val frame = readFrame(input)
            requireExchangeTime(deadline)
            return frame
        }

        private fun trackRequest(frame: Frame) {
            if (frame.type == 0) {
                if (frame.stream != APP_H2_STREAM || requestEnded) throw EOFException()
                inboundStream -= frame.payload.size
                inboundConnection -= frame.payload.size
                if (inboundStream < 0 || inboundConnection < 0) throw EOFException()
            }
            if (frame.stream == APP_H2_STREAM && (frame.type == 0 || frame.type == 1) && frame.flags and 1 != 0) {
                requestEnded = true
            }
        }

        private fun handleControl(frame: Frame): Boolean {
            when (frame.type) {
                4 -> {
                    if (++controlFrames > APP_MAX_H2_CONTROL_FRAMES) throw EOFException()
                    if (frame.flags and 1 != 0) {
                        if (frame.stream != 0 || frame.payload.isNotEmpty()) throw EOFException()
                    } else {
                        applySettings(frame)
                        writeFrame(output, 4, 1, 0, ByteArray(0))
                        output.flush()
                    }
                }
                6 -> {
                    if (++controlFrames > APP_MAX_H2_CONTROL_FRAMES) throw EOFException()
                    if (frame.stream != 0 || frame.payload.size != 8) throw EOFException()
                    if (frame.flags and 1 == 0) {
                        writeFrame(output, 6, 1, 0, frame.payload)
                        output.flush()
                    }
                }
                8 -> {
                    if (++windowUpdateFrames > APP_MAX_H2_WINDOW_UPDATE_FRAMES) throw EOFException()
                    if (frame.payload.size != 4 || (frame.stream != 0 && frame.stream != APP_H2_STREAM)) throw EOFException()
                    val increment = ByteBuffer.wrap(frame.payload).int and Int.MAX_VALUE
                    if (increment == 0) throw EOFException()
                    if (frame.stream == 0) {
                        outboundConnection += increment
                        if (outboundConnection > Int.MAX_VALUE) throw EOFException()
                    } else {
                        outboundStream += increment
                        if (outboundStream > Int.MAX_VALUE) throw EOFException()
                    }
                }
                3 -> {
                    if (frame.stream != APP_H2_STREAM || frame.payload.size != 4) throw EOFException("invalid RST_STREAM")
                    throw EOFException()
                }
                7 -> throw EOFException()
                else -> return false
            }
            return true
        }

        private fun applySettings(frame: Frame, initial: Boolean = false) {
            if (frame.stream != 0 || frame.payload.size % 6 != 0) throw EOFException()
            val settings = ByteBuffer.wrap(frame.payload)
            var headerTableSize: Int? = null
            while (settings.hasRemaining()) {
                val id = settings.short.toInt() and 0xffff
                val value = settings.int
                when (id) {
                    1 -> headerTableSize = value
                    2 -> if (value !in 0..1) throw EOFException()
                    4 -> {
                        if (value < 0) throw EOFException()
                        outboundStream += value.toLong() - peerInitialWindow
                        if (outboundStream > Int.MAX_VALUE) throw EOFException()
                        peerInitialWindow = value
                    }
                    5 -> if (value !in APP_H2_FRAME_BYTES..0xffffff) throw EOFException()
                }
            }
            if ((initial || headerTableSize != null) && headerTableSize != 0) throw EOFException()
        }
    }

    private class ReleaseDeadlineExceeded : RuntimeException()

    private data class Frame(val type: Int, val flags: Int, val stream: Int, val payload: ByteArray)

    private fun readFrame(input: BufferedInputStream): Frame {
        val header = input.readNBytes(9); if (header.size != 9) throw EOFException()
        val length = ((header[0].toInt() and 0xff) shl 16) or ((header[1].toInt() and 0xff) shl 8) or (header[2].toInt() and 0xff)
        if (length > APP_H2_FRAME_BYTES) throw EOFException()
        val stream = ByteBuffer.wrap(header, 5, 4).int and 0x7fffffff
        val payload = input.readNBytes(length); if (payload.size != length) throw EOFException()
        return Frame(header[3].toInt() and 0xff, header[4].toInt() and 0xff, stream, payload)
    }

    private fun writeFrame(output: BufferedOutputStream, type: Int, flags: Int, stream: Int, payload: ByteArray) {
        output.write(byteArrayOf((payload.size ushr 16).toByte(), (payload.size ushr 8).toByte(), payload.size.toByte(), type.toByte(), flags.toByte()))
        output.write(ByteBuffer.allocate(4).putInt(stream).array())
        output.write(payload)
    }

    private fun decodeNeverIndexed(block: ByteArray): List<AppHeader> {
        val buffer = ByteBuffer.wrap(block)
        val result = mutableListOf<AppHeader>()
        while (buffer.hasRemaining()) {
            if ((buffer.get().toInt() and 0xff) != 0x10) throw IllegalArgumentException()
            result += AppHeader(readString(buffer), readString(buffer))
        }
        return result
    }

    private fun readString(buffer: ByteBuffer): String {
        val first = buffer.get().toInt() and 0xff
        if (first and 0x80 != 0) throw IllegalArgumentException("Huffman is prohibited")
        var length = first and 0x7f
        if (length == 0x7f) {
            var shift = 0
            while (true) {
                require(buffer.hasRemaining() && shift <= 28) { "invalid HPACK string length" }
                val next = buffer.get().toInt() and 0xff
                val part = next and 0x7f
                require(part <= (Int.MAX_VALUE - length) ushr shift) { "HPACK string length overflow" }
                length += part shl shift
                if (next and 0x80 == 0) break
                shift += 7
            }
        }
        require(length <= buffer.remaining()) { "HPACK string exceeds header block" }
        val bytes = ByteArray(length)
        buffer.get(bytes)
        return bytes.toString(StandardCharsets.US_ASCII).also {
            if (it.any { c -> c.code !in 0x20..0x7e }) throw IllegalArgumentException()
        }
    }

    private fun encodeNeverIndexed(headers: List<AppHeader>): ByteArray {
        val output = ByteArrayOutputStream()
        headers.forEach { output.write(0x10); writeString(output, it.name); writeString(output, it.value) }
        return output.toByteArray()
    }

    private fun writeString(output: ByteArrayOutputStream, value: String) {
        val bytes = value.toByteArray(StandardCharsets.US_ASCII)
        var length = bytes.size
        if (length < 0x7f) {
            output.write(length)
        } else {
            output.write(0x7f)
            length -= 0x7f
            while (length >= 128) {
                output.write((length and 0x7f) or 0x80)
                length = length ushr 7
            }
            output.write(length)
        }
        output.write(bytes)
    }
}

private fun appTlsContext(material: TlsServerMaterial): SSLContext =
    SSLContext.getInstance("TLSv1.3").apply { init(appTlsKeyManagers(material).keyManagers, null, SecureRandom()) }

private fun appTlsKeyManagers(material: TlsServerMaterial): KeyManagerFactory {
    val certificates = material.certificateChainDer().map { der ->
        CertificateFactory.getInstance("X.509").generateCertificate(der.inputStream())
    }.toTypedArray()
    val leaf = certificates.first() as X509Certificate
    val root = certificates.last() as X509Certificate
    try {
        leaf.verify(root.publicKey)
        root.verify(root.publicKey)
    } catch (_: Exception) {
        throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
    }
    if (!leaf.publicKey.encoded.contentEquals(material.keyPair.public.encoded)) {
        throw ProtocolFailure(FailureReason.SIGNER_UNAVAILABLE)
    }
    val password = randomB64(32, SecureRandom()).toCharArray()
    val store = KeyStore.getInstance("PKCS12").apply {
        load(null, null)
        setKeyEntry("transport", material.keyPair.private, password, certificates)
    }
    return KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(store, password) }
}
