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
    @Bean fun canonicalTrustProfile(): CanonicalTrustProfile = CanonicalTrustProfile.load()

    @ConditionalOnMissingBean(TrustRuntimeInputs::class)
    @Bean fun trustRuntimeInputs(profile: CanonicalTrustProfile, environment: Environment): TrustRuntimeInputs =
        ProductionTrustRuntime.load(profile, System.getenv(), environment.getProperty("bgow.trust.read-only") == "true")

    @Bean fun trustProjectionService(profile: CanonicalTrustProfile, inputs: TrustRuntimeInputs,
        anchors: TrustedTimeAnchorService): TrustProjectionService = TrustProjectionService(
        profile, inputs.bootstrap, inputs.currentTrustSigner, inputs.successorTrustSigner, inputs.initialTrustDecision,
        inputs.projectionPersistence, inputs.clock,
        inputs.finalStatus ?: RuntimeFinalStatusPublicationSource.fromEnvironmentOrNull(profile, inputs.bootstrap.context, System.getenv()),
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

    /** B-H2: read-only EU LOTL / member-state TSL endpoints; they answer 503 until configured. */
    @Bean fun euTrustListService(environment: Environment): EuTrustListService =
        EuTrustListService(EuTrustListSettings.fromProperties(environment::getProperty), EuTrustChainResolver.httpsFetcher())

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
    @Bean fun trustSchedulers(projections: TrustProjectionService, anchors: TrustedTimeAnchorService): TrustSchedulers = TrustSchedulers(projections, anchors)
}

class TrustSchedulers(private val projections: TrustProjectionService, private val anchors: TrustedTimeAnchorService) {
    @Scheduled(fixedDelay = 250) fun projectionHeartbeat() { projections.heartbeatIfDue() }
    @Scheduled(fixedDelay = 250) fun trustedTimeHeartbeat() { anchors.heartbeatIfDue() }
    @Scheduled(fixedDelay = 100) fun teardownFinalization() {
        try {
            projections.finalizeAtTeardownIfDue()
        } catch (failure: Exception) {
            projections.recordMissedTeardownFailure(failure)
            System.err.println("Teardown finalization failed (run evidence incomplete): ${failure.message ?: failure::class.simpleName}")
        }
    }
}

fun main(args: Array<String>) { runApplication<TrustPublicationApplication>(*args) }
