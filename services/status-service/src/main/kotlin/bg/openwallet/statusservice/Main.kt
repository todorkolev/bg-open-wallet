package bg.openwallet.statusservice

import bg.openwallet.infra.keys.FinalStatusListDigest
import io.r2dbc.spi.ConnectionFactories
import io.r2dbc.spi.ConnectionFactory
import org.flywaydb.core.Flyway
import org.springframework.beans.factory.SmartInitializingSingleton
import org.springframework.boot.autoconfigure.SpringBootApplication
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean
import org.springframework.boot.reactor.netty.NettyReactiveWebServerFactory
import org.springframework.boot.reactor.netty.NettyServerCustomizer
import org.springframework.boot.runApplication
import org.springframework.boot.web.server.WebServerFactoryCustomizer
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.context.annotation.DependsOn
import org.springframework.core.env.Environment
import org.springframework.r2dbc.connection.R2dbcTransactionManager
import org.springframework.r2dbc.core.DatabaseClient
import org.springframework.scheduling.annotation.EnableScheduling
import org.springframework.scheduling.annotation.Scheduled
import org.springframework.transaction.reactive.TransactionalOperator
import org.springframework.web.reactive.function.server.RouterFunction
import org.springframework.web.reactive.function.server.RouterFunctions
import org.springframework.web.reactive.function.server.ServerResponse
import org.springframework.web.reactive.function.server.RequestPredicates.GET
import java.time.Clock
import java.time.Duration
import java.time.Instant

data class StatusRuntimeInputs(
    val profileId: String,
    val runId: String,
    val runStart: Instant,
    val plannedTeardown: Instant,
    val signers: List<ProjectionSigner>,
    val authority: TrustProjectionAuthority,
    val snapshotPersistence: SnapshotPersistence,
    val objectStore: PublishedObjectStore,
    val heartbeatPublisher: PairSnapshotHeartbeatPublisher,
    val upstreamStatusReader: UpstreamStatusReader,
    val clock: Clock,
    val poaLifecycleSigner: ProjectionSigner? = null,
    val issuer: String = "https://status.bg-open-wallet.test",
    val finalCoverage: (() -> Map<String, TombstoneCoverage>)? = null,
    val pidSnapshotGenesis: PidSnapshotGenesis? = null,
    val finalTrustCommitted: (String?, List<FinalStatusListDigest>) -> Boolean = { _, _ -> false },
    val statusRootNotAfter: Instant = plannedTeardown.plus(Duration.ofDays(31)),
) {
    val statusReferenceExpiry: Instant get() = minOf(plannedTeardown.plus(Duration.ofDays(31)), statusRootNotAfter)
}

@SpringBootApplication(proxyBeanMethods = false)
@EnableScheduling
class StatusServiceApplication

@Configuration(proxyBeanMethods = false)
class StatusServiceConfiguration {
    @Bean fun canonicalStatusProfile(): CanonicalStatusProfile = CanonicalStatusProfile.load()
    @Bean fun connectionFactory(): ConnectionFactory = ConnectionFactories.get(required("BGOW_STATUS_R2DBC_URL"))
    @Bean fun databaseClient(connectionFactory: ConnectionFactory): DatabaseClient = DatabaseClient.create(connectionFactory)
    @Bean fun transactions(connectionFactory: ConnectionFactory): TransactionalOperator =
        TransactionalOperator.create(R2dbcTransactionManager(connectionFactory))
    @Bean fun statusRepository(databaseClient: DatabaseClient, transactions: TransactionalOperator): R2dbcStatusRepository =
        R2dbcStatusRepository(databaseClient, transactions)
    @Bean
    fun pidStatusListReader(databaseClient: DatabaseClient): PidStatusListReader {
        val url = System.getenv("BGOW_STATUS_PID_ALLOCATION_R2DBC_URL")?.takeIf(String::isNotBlank)
        return PidStatusListReader(url?.let { DatabaseClient.create(ConnectionFactories.get(it)) } ?: databaseClient)
    }

    @Bean fun privateOperationSeal(persistence: R2dbcFinalPublicationPersistence): PrivateOperationSeal =
        PrivateOperationSeal.durable(persistence).also { if (persistence.isSealed()) it.seal() }
    @Bean fun statusStateStore(repository: R2dbcStatusRepository, seal: PrivateOperationSeal): StatusStateStore =
        StatusStateStore(repository, seal)

    @ConditionalOnMissingBean(StatusRuntimeInputs::class)
    @Bean fun statusRuntimeInputs(
        databaseClient: DatabaseClient,
        transactions: TransactionalOperator,
        pidStatusListReader: PidStatusListReader,
    ): StatusRuntimeInputs = ProductionStatusRuntime.load(databaseClient, transactions, pidStatusListReader)

    /** Binds the production heartbeat to the verified chain and durable seal, then ensures a genesis head. */
    @Bean fun productionHeartbeatBinding(
        inputs: StatusRuntimeInputs,
        chain: PairSnapshotChain,
        seal: PrivateOperationSeal,
        walletLists: WalletStatusListService,
    ): SmartInitializingSingleton = SmartInitializingSingleton {
        val heartbeat = inputs.heartbeatPublisher as? ProductionPairSnapshotHeartbeat ?: return@SmartInitializingSingleton
        heartbeat.bind(chain, seal)
        inputs.pidSnapshotGenesis?.install(chain, inputs.objectStore)
        val now = inputs.clock.instant()
        if (!now.isBefore(inputs.runStart) && now.isBefore(inputs.plannedTeardown) && seal.isOpen()) {
            walletLists.ensureGenesisLayouts()
            heartbeat.ensureGenesisPoaList(now)
            heartbeat.publishGenesisIfAbsent(now)
        }
    }

    @DependsOn("migrations")
    @Bean
    fun snapshotChain(inputs: StatusRuntimeInputs): PairSnapshotChain = PairSnapshotChain(
        inputs.profileId, inputs.runId, inputs.snapshotPersistence, inputs.clock,
        SignedSnapshotHeadVerifier(inputs.profileId, inputs.runId, inputs.signers, inputs.pidSnapshotGenesis),
    )
    fun statusHttpHandler(chain: PairSnapshotChain, inputs: StatusRuntimeInputs): StatusHttpHandler =
        StatusHttpHandler(chain, inputs.runId, inputs.objectStore, inputs.issuer, inputs.clock, inputs.plannedTeardown,
            finalTrustCommitted = inputs.finalTrustCommitted)

    @Bean
    fun walletStatusLists(inputs: StatusRuntimeInputs, databaseClient: DatabaseClient, seal: PrivateOperationSeal): WalletStatusListService {
        val walletUrl = System.getenv("BGOW_STATUS_WALLET_READ_R2DBC_URL")?.takeIf(String::isNotBlank)
        val walletDb = walletUrl?.let { DatabaseClient.create(ConnectionFactories.get(it)) }
        val layoutDir = System.getenv("BGOW_STATUS_WALLET_LAYOUT_DIR")?.takeIf(String::isNotBlank)?.let(java.nio.file.Path::of)
        return WalletStatusListService(
            inputs.profileId, inputs.runId, inputs.issuer, inputs.plannedTeardown,
            inputs.signers, inputs.authority, inputs.objectStore,
            statusDatabase = databaseClient, walletDatabase = walletDb, seal = seal, layoutDirectory = layoutDir,
        )
    }

    @Bean("statusHttpHandler")
    fun statusHttpHandlerBean(
        chain: PairSnapshotChain,
        inputs: StatusRuntimeInputs,
        databaseClient: DatabaseClient,
        walletLists: WalletStatusListService,
        pidStatusListReader: PidStatusListReader,
        seal: PrivateOperationSeal,
    ): StatusHttpHandler {
        val finalReader = R2dbcFinalPublicationReader(inputs.profileId, inputs.runId, databaseClient) { statusType, listUri ->
            when (statusType) {
                StatusListType.PID_MDOC.name -> runCatching {
                    pidStatusListReader.loadPairSnapshot(inputs.runId, listOf(listUri), emptyList()).mdoc[listUri]?.finalLayout()
                }.getOrNull()
                StatusListType.PID_SD_JWT_VC.name -> runCatching {
                    pidStatusListReader.loadPairSnapshot(inputs.runId, emptyList(), listOf(listUri)).sdJwt[listUri]?.finalLayout()
                }.getOrNull()
                StatusListType.WIA_CLIENT_STATUS.name -> runCatching {
                    walletLists.reconstructLayout(StatusListType.WIA_CLIENT_STATUS, listUri)
                }.getOrNull()
                StatusListType.KA_KEY_STORAGE_STATUS.name -> runCatching {
                    walletLists.reconstructLayout(StatusListType.KA_KEY_STORAGE_STATUS, listUri)
                }.getOrNull()
                else -> null
            }
        }
        return StatusHttpHandler(
            chain, inputs.runId, inputs.objectStore, inputs.issuer, inputs.clock, inputs.plannedTeardown,
            finalReader, walletLists, seal, inputs.finalTrustCommitted,
        )
    }
    @Bean fun statusRoutes(handler: StatusHttpHandler): RouterFunction<ServerResponse> = RouterFunctions
        .route(GET("/pid-pair-snapshot/v1/{run_id}/current.jws"), handler::current)
        .andRoute(GET("/pid-pair-snapshot/v1/{run_id}/objects/{digest}.jws"), handler::preparedPidSnapshot)
        .andRoute(GET("/final-publication/v1/{run_id}/manifest.json"), handler::finalPublicationManifest)
        .andRoute(GET("/final-publication/v1/{run_id}/objects/{digest}.jwt"), handler::finalPublicationObject)
        .andRoute(GET("/pid-pair-snapshot/v1/{run_id}/chain-page/{first_sequence}/through/{target_head_sequence}.json"), handler::chainPage)
        .andRoute(GET("/pid-pair-snapshot/v1/{run_id}/successors-after/{after_sequence}/through/{target_head_sequence}.json"), handler::successorsPage)
        .andRoute(GET("/pid-mdoc/v1/{run_id}/{list_id}")) { handler.pidStatusList(it, PidStatusLane.MDOC) }
        .andRoute(GET("/pid-sd-jwt/v1/{run_id}/{list_id}")) { handler.pidStatusList(it, PidStatusLane.SD_JWT) }
        .andRoute(GET("/wia/v1/{run_id}/{list_id}")) { handler.walletStatusList(it, StatusListType.WIA_CLIENT_STATUS) }
        .andRoute(GET("/ka/v1/{run_id}/{list_id}")) { handler.walletStatusList(it, StatusListType.KA_KEY_STORAGE_STATUS) }

    @Bean
    fun poaPublicRoutes(
        inputs: StatusRuntimeInputs,
        repository: R2dbcStatusRepository,
        database: DatabaseClient,
        transactions: TransactionalOperator,
        seal: PrivateOperationSeal,
    ): RouterFunction<ServerResponse> = poaPublicRouter(PoaPublicHttp(inputs, repository, database, transactions, seal))

    @Bean
    fun poaLifecycleRoutes(
        inputs: StatusRuntimeInputs, state: StatusStateStore, repository: R2dbcStatusRepository,
        database: DatabaseClient, transactions: TransactionalOperator, seal: PrivateOperationSeal,
    ): RouterFunction<ServerResponse> {
        val token = System.getenv("BGOW_STATUS_POA_WORKLOAD_TOKEN")?.takeIf(String::isNotBlank)
        val service = token?.let {
            require(it.matches(Regex("[A-Za-z0-9._~+/-]{1,2048}={0,2}"))) { "BGOW_STATUS_POA_WORKLOAD_TOKEN is invalid" }
            val wallet = DatabaseClient.create(ConnectionFactories.get(required("BGOW_STATUS_WALLET_READ_R2DBC_URL")))
            val signer = requireNotNull(inputs.poaLifecycleSigner) { "BGOW_STATUS_POA_SIGNER_LEAF_CERT is required" }
            PoaInternalLifecycle(inputs, state, repository, database, transactions, wallet, signer, seal)
        }
        val handler = PoaLifecycleHttp(token, service)
        return poaLifecycleRouter(handler)
    }

    @Bean fun nettyIdleTimeoutCustomizer(): WebServerFactoryCustomizer<NettyReactiveWebServerFactory> =
        WebServerFactoryCustomizer { factory ->
            factory.addServerCustomizers(NettyServerCustomizer { httpServer ->
                installStatusH2HeaderOrderRecorder(httpServer.idleTimeout(Duration.ofSeconds(30)))
            })
        }

    @Bean fun transportBinding(environment: Environment): SmartInitializingSingleton = SmartInitializingSingleton {
        require(environment.getProperty("server.ssl.enabled") == "true") { "status publication requires TLS" }
        require(environment.getProperty("server.ssl.enabled-protocols") == "TLSv1.3") { "status publication requires TLS 1.3 only" }
    }

    @Bean fun heartbeat(
        chain: PairSnapshotChain,
        inputs: StatusRuntimeInputs,
        seal: PrivateOperationSeal,
        persistence: R2dbcFinalPublicationPersistence,
        walletLists: WalletStatusListService,
    ): StatusHeartbeat {
        val production = inputs.heartbeatPublisher as? ProductionPairSnapshotHeartbeat
        val coverage = inputs.finalCoverage
        val finalize = if (production != null && coverage != null) {
            {
                finalizeProductionStatus(inputs, persistence, seal, production, walletLists, coverage)
            }
        } else null
        val onRunOpen: ((Instant) -> Unit)? = production?.let { prod ->
            { openedAt ->
                walletLists.ensureGenesisLayouts()
                prod.ensureGenesisPoaList(openedAt)
                prod.publishGenesisIfAbsent(openedAt)
            }
        }
        return StatusHeartbeat(
            chain, inputs.heartbeatPublisher, inputs.clock, seal, inputs.plannedTeardown, finalize,
            runStart = inputs.runStart, onRunOpen = onRunOpen,
        )
    }

    @Bean fun lifecycleCascade(
        repository: R2dbcStatusRepository,
        inputs: StatusRuntimeInputs,
        seal: PrivateOperationSeal,
    ): LifecycleCascadeService {
        val interval = System.getenv("BGOW_STATUS_CASCADE_CHECK_INTERVAL_SECONDS")
            ?.takeIf(String::isNotBlank)
            ?.let { Duration.ofSeconds(it.toLong()) }
            ?: DEFAULT_CASCADE_CHECK_INTERVAL
        return LifecycleCascadeService(repository, inputs.upstreamStatusReader, seal, interval, clock = inputs.clock)
    }
    @Bean fun lifecycleCascadeScheduler(service: LifecycleCascadeService, inputs: StatusRuntimeInputs): LifecycleCascadeScheduler =
        LifecycleCascadeScheduler(service, inputs.clock)
    @DependsOn("migrations")
    @Bean
    fun finalPublicationPersistence(
        databaseClient: DatabaseClient,
        transactions: TransactionalOperator,
        inputs: StatusRuntimeInputs,
    ): R2dbcFinalPublicationPersistence = R2dbcFinalPublicationPersistence(
        inputs.profileId, inputs.runId, databaseClient, transactions,
    )

    @Bean(initMethod = "migrate")
    fun migrations(): Flyway = Flyway.configure().dataSource(
        required("BGOW_STATUS_JDBC_URL"), required("BGOW_STATUS_DATABASE_USER"), required("BGOW_STATUS_DATABASE_PASSWORD"),
    ).locations("classpath:db/migration").load()

    private fun required(name: String): String = System.getenv(name)?.takeIf(String::isNotBlank)
        ?: error("required environment variable is missing: $name")
}

class StatusHeartbeat(
    private val chain: PairSnapshotChain,
    private val publisher: PairSnapshotHeartbeatPublisher,
    private val clock: Clock,
    private val seal: PrivateOperationSeal,
    private val plannedTeardown: Instant? = null,
    private val finalize: (() -> Unit)? = null,
    private val runStart: Instant? = null,
    private val onRunOpen: ((Instant) -> Unit)? = null,
) {
    private var retryNotBefore: Instant? = null
    private var consecutiveConflicts = 0
    private var finalizationComplete = false
    private var runOpened = false

    @Scheduled(fixedDelay = 250)
    fun observeDue() = synchronized(chain) {
        val now = clock.instant()
        if (runStart != null && now.isBefore(runStart)) return@synchronized
        if (plannedTeardown != null && !now.isBefore(plannedTeardown)) {
            seal.seal()
            if (!finalizationComplete && now.isBefore(plannedTeardown.plus(Duration.ofDays(31)))) {
                if (retryNotBefore?.let(now::isBefore) != true) {
                    retryNotBefore = now.plusSeconds(5)
                    finalize?.invoke()
                    if (finalize != null) chain.resync()
                    finalizationComplete = true
                }
            }
            return@synchronized
        }
        if (!seal.isOpen()) return@synchronized
        if (!runOpened && onRunOpen != null) {
            onRunOpen.invoke(now)
            runOpened = true
        }
        if (retryNotBefore?.let(now::isBefore) == true || (!chain.heartbeatDue() && !publisher.hasPendingChanges())) return@synchronized
        try {
            seal.withOpenPublication { publisher.publish(now) }
            consecutiveConflicts = 0
            retryNotBefore = null
        } catch (failure: StatusRefusal) {
            when (failure.code) {
                RefusalCode.TEARDOWN_SEALED -> seal.seal()
                // Another replica won this epoch (or the prior digest moved under us). Reload the
                // verified durable chain explicitly, then back off exponentially so a conflict that
                // does not converge can never become a silent 4 Hz hot loop against shared storage.
                RefusalCode.SNAPSHOT_CAS_CONFLICT -> {
                    reloadAfterConflict()
                    consecutiveConflicts = minOf(consecutiveConflicts + 1, MAX_CONFLICT_EXPONENT)
                    retryNotBefore = now.plus(CONFLICT_BACKOFF_BASE.multipliedBy(1L shl (consecutiveConflicts - 1)))
                        .let { minOf(it, now.plus(CONFLICT_BACKOFF_MAX)) }
                }
                else -> throw failure
            }
        }
    }

    private fun reloadAfterConflict() {
        try {
            chain.resync()
        } catch (failure: StatusRefusal) {
            // A forked or unverifiable durable head is a fail-closed integrity failure, not contention.
            throw failure
        } catch (_: RuntimeException) {
            // Transient persistence failure: the verified local chain stays served; backoff retries.
        }
    }

    private companion object {
        val CONFLICT_BACKOFF_BASE: Duration = Duration.ofSeconds(1)
        val CONFLICT_BACKOFF_MAX: Duration = Duration.ofSeconds(60)
        const val MAX_CONFLICT_EXPONENT = 7
    }
}

class LifecycleCascadeScheduler(
    private val service: LifecycleCascadeService,
    private val clock: Clock,
) {
    @Scheduled(fixedDelay = 250)
    fun observeDue() {
        if (!service.isOperationOpen()) return
        service.checkDue(clock.instant())
    }
}

fun main(args: Array<String>) { runApplication<StatusServiceApplication>(*args) }
