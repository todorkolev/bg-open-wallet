package bg.openwallet.rpreg

import org.springframework.boot.autoconfigure.SpringBootApplication
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean
import org.springframework.boot.runApplication
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.beans.factory.SmartInitializingSingleton
import org.springframework.core.env.Environment
import org.springframework.scheduling.annotation.EnableScheduling
import org.springframework.scheduling.annotation.Scheduled
import org.springframework.web.reactive.function.server.RouterFunction
import org.springframework.web.reactive.function.server.RouterFunctions
import org.springframework.web.reactive.function.server.ServerResponse
import org.springframework.web.reactive.function.server.RequestPredicates.path
import java.time.Clock

data class RegistryRuntimeInputs(
    val context: RunContext,
    val signer: ProjectionSigner,
    val authorities: RegistryAuthorities,
    val accessArtifacts: List<AccessArtifact>,
    val registryPersistence: RegistryPersistence,
    val auditStore: ProtectedSecurityAuditStore,
    val auditRoute: CanonicalAuditRoute,
    val clock: Clock,
    val commitJournal: RegistryCommitJournal = InMemoryRegistryCommitJournal(),
)

@SpringBootApplication
@EnableScheduling
class RpRegistryApplication

@Configuration(proxyBeanMethods = false)
class RpRegistryConfiguration {
    @Bean fun canonicalRpProfile(): CanonicalRpProfile =
        CanonicalRpProfile.load(System.getenv("BGOW_RPREG_PROFILE_ID") ?: "onboarding-synthetic-v1")

    @ConditionalOnMissingBean(RegistryRuntimeInputs::class)
    @Bean fun registryRuntimeInputs(profile: CanonicalRpProfile): RegistryRuntimeInputs =
        ProductionRegistryRuntime.load(profile, System.getenv())

    @Bean fun rpRegistryService(profile: CanonicalRpProfile, inputs: RegistryRuntimeInputs): RpRegistryService = RpRegistryService(
        profile, inputs.context, inputs.signer, inputs.authorities, inputs.accessArtifacts,
        inputs.registryPersistence, inputs.auditStore, inputs.auditRoute, inputs.clock, inputs.commitJournal,
    )

    @Bean fun rpRegistryHttpHandler(service: RpRegistryService, profile: CanonicalRpProfile, inputs: RegistryRuntimeInputs): RpRegistryHttpHandler =
        RpRegistryHttpHandler(service, profile, inputs.context)

    @Bean fun canonicalTransportBinding(profile: CanonicalRpProfile, environment: Environment): SmartInitializingSingleton = SmartInitializingSingleton {
        require(profile.retrievalOrigin.scheme == "https" && profile.retrievalTransport == "TLS_1_3_NORMAL_HOSTNAME_VALIDATION")
        require(environment.getProperty("server.ssl.enabled") == "true") { "canonical retrieval transport requires TLS" }
        require(environment.getProperty("server.ssl.enabled-protocols") == "TLSv1.3") {
            "canonical retrieval transport requires TLS 1.3 only"
        }
    }

    @Bean fun rpRegistryRoutes(profile: CanonicalRpProfile, handler: RpRegistryHttpHandler): RouterFunction<ServerResponse> {
        fun springPath(template: String): String = template
            .replace("{run_id}", "{run_id}")
            .replace("{first_sequence}", "{first_sequence}")
            .replace("{target_head_sequence}", "{target_head_sequence}")
            .replace("{after_sequence}", "{after_sequence}")
        return RouterFunctions.route(path(springPath(profile.currentPathTemplate)), handler::current)
            .andRoute(path(springPath(profile.chainPagePathTemplate)), handler::chain)
            .andRoute(path(springPath(profile.successorsPagePathTemplate)), handler::successors)
            .andRoute(path("/v1/admin/lifecycle/{use_case_id}"), handler::lifecycle)
            .andRoute(path("/v1/admission"), handler::admission)
            .andRoute(path("/v1/lookups/contact"), handler::lookup)
            .andRoute(path("/readyz"), handler::readiness)
    }

    @Bean fun projectionHeartbeat(service: RpRegistryService): ProjectionHeartbeat = ProjectionHeartbeat(service)
}

class ProjectionHeartbeat(private val service: RpRegistryService) {
    @Scheduled(fixedDelay = 250)
    fun publishDue() { service.heartbeatIfDue() }
}

fun main(args: Array<String>) {
    runApplication<RpRegistryApplication>(*args)
}
