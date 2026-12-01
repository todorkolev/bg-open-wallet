package bg.openwallet.attestationprovider

import java.net.InetAddress
import java.nio.file.Path
import java.security.PublicKey
import java.time.Clock
import java.time.Instant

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
)

/** The production inner application composition used by the entry point and protocol tests. */
internal class AttestationApplication private constructor(
    val service: AttestationService,
    tlsMaterial: TlsServerMaterial,
    bindAddress: InetAddress = InetAddress.getLoopbackAddress(),
    port: Int = 0,
    onResponseRelease: ((ResponseReleaseTiming) -> Unit)?,
) : AutoCloseable {
    private val ingress = CanonicalH2Server(service, tlsMaterial, bindAddress, port, onResponseRelease = onResponseRelease)
    val localPort: Int get() = ingress.localPort
    override fun close() = ingress.close()

    companion object {
        fun start(
            configuration: AttestationConfiguration,
            tlsMaterial: TlsServerMaterial,
            bindAddress: InetAddress = InetAddress.getLoopbackAddress(),
            port: Int = 0,
            onResponseRelease: ((ResponseReleaseTiming) -> Unit)? = null,
        ): AttestationApplication {
            val runId = CanonicalAttestationProfile.requireRunId(configuration.runId)
            val service = AttestationService(runId, configuration.clock, configuration.teardown,
                configuration.grantSigner, configuration.accessTokenSigner, configuration.walletAuthority,
                configuration.statusEvidenceKey, configuration.pidTerminalizationKey, configuration.walletTerminalizationKey,
                ProofOfAgeMdocIssuer(configuration.documentSigner, configuration.clock),
                AttestationStateStore(configuration.statePath, configuration.clock),
                configuration.statusLifecycle, configuration.terminalizer,
                admittedKaSignerSpkiSha256 = configuration.admittedKaSignerSpkiSha256,
                upstreamStatusResolver = configuration.upstreamStatusResolver)
            return AttestationApplication(service, tlsMaterial, bindAddress, port, onResponseRelease)
        }
    }
}
