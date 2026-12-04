package bg.openwallet.trustpublication

import org.springframework.beans.factory.SmartInitializingSingleton
import org.springframework.boot.autoconfigure.SpringBootApplication
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty
import org.springframework.boot.cloud.CloudPlatform
import org.springframework.boot.runApplication
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.core.env.Environment
import org.springframework.scheduling.annotation.EnableScheduling
import org.springframework.scheduling.annotation.Scheduled
import org.springframework.web.reactive.function.server.RouterFunction
import org.springframework.web.reactive.function.server.RouterFunctions
import org.springframework.web.reactive.function.server.ServerResponse
import org.springframework.web.reactive.function.server.RequestPredicates.GET
import org.springframework.web.reactive.function.server.RequestPredicates.path
import java.net.InetAddress
import java.time.Clock

data class TrustRuntimeInputs(
    val bootstrap: VerifiedBootstrap,
    val currentTrustSigner: ProjectionSigner,
    val successorTrustSigner: ProjectionSigner,
    val trustedTimeSigner: ProjectionSigner,
    val initialTrustDecision: tools.jackson.databind.node.ObjectNode,
    val projectionPersistence: ChainPersistence,
    val timePersistence: ChainPersistence,
    val clock: Clock,
    val finalStatus: FinalStatusPublicationSource? = null,
)

@SpringBootApplication(proxyBeanMethods = false)
@EnableScheduling
class TrustPublicationApplication

@Configuration(proxyBeanMethods = false)
class TrustPublicationConfiguration {
    @Bean fun canonicalTrustProfile(environment: Environment): CanonicalTrustProfile =
        CanonicalTrustProfile.loadForEnvironment(mergedTrustEnvironment(environment))

    @ConditionalOnMissingBean(TrustRuntimeInputs::class)
    @Bean fun trustRuntimeInputs(profile: CanonicalTrustProfile, environment: Environment): TrustRuntimeInputs {
        val mergedEnv = mergedTrustEnvironment(environment)
        val readOnly = environment.getProperty("bgow.trust.read-only") == "true"
        return ProductionTrustRuntime.load(profile, mergedEnv, readOnly)
    }

    @Bean fun trustProjectionService(profile: CanonicalTrustProfile, inputs: TrustRuntimeInputs,
        anchors: TrustedTimeAnchorService, environment: Environment): TrustProjectionService = TrustProjectionService(
        profile, inputs.bootstrap, inputs.currentTrustSigner, inputs.successorTrustSigner, inputs.initialTrustDecision,
        inputs.projectionPersistence, inputs.clock,
        inputs.finalStatus ?: RuntimeFinalStatusPublicationSource.fromEnvironmentOrNull(
            profile, inputs.bootstrap.context, mergedTrustEnvironment(environment),
        ),
        anchors,
    )

    @Bean fun trustedTimeAnchorService(profile: CanonicalTrustProfile, inputs: TrustRuntimeInputs): TrustedTimeAnchorService = TrustedTimeAnchorService(
        profile, inputs.bootstrap.context, inputs.trustedTimeSigner, inputs.timePersistence, inputs.clock, inputs.bootstrap.genesisDigests.getValue(profile.trustedTime.artifactId),
    )

    @Bean fun trustedTimeRefreshService(profile: CanonicalTrustProfile, inputs: TrustRuntimeInputs, anchors: TrustedTimeAnchorService): TrustedTimeRefreshService =
        TrustedTimeRefreshService(profile, inputs.bootstrap.context, anchors, inputs.trustedTimeSigner, inputs.clock)

    @Bean fun trustHttpHandler(profile: CanonicalTrustProfile, inputs: TrustRuntimeInputs, projections: TrustProjectionService,
        anchors: TrustedTimeAnchorService, refresh: TrustedTimeRefreshService, environment: Environment): TrustPublicationHttpHandler {
        val forwarding = environment.getProperty("server.forward-headers-strategy")
        require(forwarding?.equals("none", ignoreCase = true) ?: (CloudPlatform.getActive(environment)?.isUsingForwardHeaders != true)) {
            "Trusted-time refresh requires the original socket peer; set server.forward-headers-strategy=none"
        }
        val trustedProxy = environment.getProperty("bgow.trust.refresh.trusted-proxy-ip")?.let(InetAddress::ofLiteral)
        return TrustPublicationHttpHandler(profile, inputs.bootstrap.context, projections, anchors, refresh, trustedProxy)
    }

    @Bean fun trustRoutes(profile: CanonicalTrustProfile, handler: TrustPublicationHttpHandler): RouterFunction<ServerResponse> =
        RouterFunctions.route(path("/health"), handler::health)
            .andRoute(path(profile.projection.currentPathTemplate), handler::projectionCurrent)
            .andRoute(path(profile.projection.chainPagePathTemplate), handler::projectionChain)
            .andRoute(path(profile.projection.successorsPagePathTemplate), handler::projectionSuccessors)
            .andRoute(path(profile.trustedTime.currentPathTemplate), handler::timeCurrent)
            .andRoute(path(profile.trustedTime.chainPagePathTemplate), handler::timeChain)
            .andRoute(path(profile.trustedTime.successorsPagePathTemplate), handler::timeSuccessors)
            .andRoute(path(profile.refreshPathTemplate), handler::refresh)

    /**
     * External EU LOTL / member-state TSL retrieval is strictly disabled in the synthetic read API
     * (docs/components/svc-trust.md:19-22). Incoming read API requests never perform outbound HTTPS
     * fetches; external retrieval belongs only to a separate restricted-egress worker process.
     */
    @Bean fun euTrustListService(): EuTrustListService = EuTrustListService.disabled()

    @Bean fun euTrustListRoutes(service: EuTrustListService): RouterFunction<ServerResponse> {
        val handler = EuTrustListHttpHandler(service)
        return RouterFunctions.route(GET("/v1/trust/eu-lotl"), handler::euLotl)
            .andRoute(GET("/v1/trust/bg-tsl"), handler::bgTsl)
            .andRoute(GET("/v1/trust/lote/{territory}"), handler::lote)
    }

    @Bean fun transportBinding(profile: CanonicalTrustProfile, environment: Environment): SmartInitializingSingleton = SmartInitializingSingleton {
        require(profile.retrievalOrigin.scheme == "https" && profile.retrievalTransport == "TLS_1_3_NORMAL_HOSTNAME_VALIDATION")
        require(environment.getProperty("server.ssl.enabled") == "true") { "trust publication requires TLS" }
        require(environment.getProperty("server.ssl.enabled-protocols") == "TLSv1.3") { "trust publication requires TLS 1.3 only" }
    }

    @ConditionalOnProperty(name = ["bgow.trust.read-only"], havingValue = "false", matchIfMissing = true)
    @Bean fun trustSchedulers(
        projections: TrustProjectionService,
        anchors: TrustedTimeAnchorService,
        environment: Environment,
    ): TrustSchedulers {
        val mergedEnv = mergedTrustEnvironment(environment)
        val active = ProductionTrustRuntime.resolveMode(
            mergedEnv,
            readOnly = environment.getProperty("bgow.trust.read-only") == "true",
        ) == TrustRuntimeMode.ACTIVE
        return TrustSchedulers(projections, anchors, active)
    }
}

private val TRUST_ENV_KEYS = listOf(
    "BGOW_TRUST_PROFILE_ID",
    "BGOW_PROFILE_ID",
    "BGOW_TRUST_MODE",
    "BGOW_TRUST_RUN_ID",
    "BGOW_TRUST_BOOTSTRAP_PATH",
    "BGOW_TRUST_BOOTSTRAP_SIGNER_SPKI_PATH",
    "BGOW_TRUST_BOOTSTRAP_SIGNER_SPKI_SHA256",
    "BGOW_TRUST_PROJECTION_CHAIN_PATH",
    "BGOW_TRUST_TIME_CHAIN_PATH",
    "BGOW_TRUST_TIME_GENESIS_PATH",
    "BGOW_TRUST_INITIAL_DECISION_PATH",
    "BGOW_TRUST_WORKLOAD_TLS_KEYSTORE",
    "BGOW_TRUST_WORKLOAD_TLS_PASSWORD_FILE",
    "BGOW_TRUST_WORKLOAD_TRUST_ROOT_DER",
    "BGOW_TRUST_BROKER_SERVER_SPIFFE_ID",
    "BGOW_TRUST_BROKER_TRUST_ADDRESS",
    "BGOW_TRUST_BROKER_TIME_ADDRESS",
    "BGOW_TRUST_FINAL_STATUS_DIR",
    "BGOW_TRUST_FINAL_STATUS_URL",
    "BGOW_TRUST_FINAL_STATUS_CA_CERT_PATH",
)

private fun mergedTrustEnvironment(environment: Environment): Map<String, String> {
    val merged = LinkedHashMap<String, String>(System.getenv())
    for (key in TRUST_ENV_KEYS) {
        val value = environment.getProperty(key)?.takeIf(String::isNotBlank)
            ?: environment.getProperty(key.lowercase().replace('_', '.'))?.takeIf(String::isNotBlank)
        if (value != null) merged[key] = value
    }
    return merged
}

class TrustSchedulers(
    private val projections: TrustProjectionService,
    private val anchors: TrustedTimeAnchorService,
    private val enabled: Boolean = true,
) {
    @Scheduled(fixedDelay = 250) fun projectionHeartbeat() { if (enabled) projections.heartbeatIfDue() }
    @Scheduled(fixedDelay = 250) fun trustedTimeHeartbeat() { if (enabled) anchors.heartbeatIfDue() }
    @Scheduled(fixedDelay = 100) fun teardownFinalization() {
        if (!enabled) return
        try {
            projections.finalizeAtTeardownIfDue()
        } catch (failure: Exception) {
            try {
                projections.recordMissedTeardownFailure(failure)
            } catch (persistFailure: Exception) {
                failure.addSuppressed(persistFailure)
            }
            System.err.println("Teardown finalization failed (run evidence incomplete): ${failure.message ?: failure::class.simpleName}")
        }
    }
}

fun main(args: Array<String>) { runApplication<TrustPublicationApplication>(*args) }
