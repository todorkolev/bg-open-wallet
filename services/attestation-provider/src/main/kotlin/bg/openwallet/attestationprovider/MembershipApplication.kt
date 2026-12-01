package bg.openwallet.attestationprovider

import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsParameters
import com.sun.net.httpserver.HttpsServer
import java.net.InetSocketAddress
import java.time.Duration
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.Semaphore
import javax.net.ssl.SSLContext

/** Standalone ingress for the FULL membership origin. Its TLS and issuer lifetimes are independent of PoA. */
class MembershipApplication private constructor(
    private val server: HttpsServer,
    private val executor: ExecutorService,
    private val deadlines: ScheduledThreadPoolExecutor,
    private val permits: Semaphore,
) : AutoCloseable {
    val localPort: Int get() = server.address.port
    internal fun availablePermits(): Int = permits.availablePermits()

    override fun close() {
        server.stop(0)
        executor.close()
        deadlines.shutdownNow()
    }

    companion object {
        private const val DEFAULT_MAX_REQ_TIME_SECONDS = "30"
        private const val DEFAULT_MAX_RSP_TIME_SECONDS = "30"
        internal const val DEFAULT_MAX_CONCURRENT_REQUESTS = 32
        internal val DEFAULT_REQUEST_TIMEOUT: Duration = Duration.ofSeconds(30)

        internal fun configureServerTimeouts() {
            if (System.getProperty("sun.net.httpserver.maxReqTime") == null) {
                System.setProperty("sun.net.httpserver.maxReqTime", DEFAULT_MAX_REQ_TIME_SECONDS)
            }
            if (System.getProperty("sun.net.httpserver.maxRspTime") == null) {
                System.setProperty("sun.net.httpserver.maxRspTime", DEFAULT_MAX_RSP_TIME_SECONDS)
            }
        }

        init {
            configureServerTimeouts()
        }

        fun start(
            issuer: MembershipIssuer,
            tls: SSLContext,
            address: InetSocketAddress,
            maxConcurrentRequests: Int = DEFAULT_MAX_CONCURRENT_REQUESTS,
            requestTimeout: Duration = DEFAULT_REQUEST_TIMEOUT,
        ): MembershipApplication {
            configureServerTimeouts()
            require(maxConcurrentRequests > 0) { "maxConcurrentRequests must be positive" }
            require(!requestTimeout.isNegative && !requestTimeout.isZero) { "requestTimeout must be positive" }
            val server = HttpsServer.create(address, maxOf(32, maxConcurrentRequests))
            val executor = Executors.newVirtualThreadPerTaskExecutor()
            val deadlines = ScheduledThreadPoolExecutor(1).apply { removeOnCancelPolicy = true }
            val permits = Semaphore(maxConcurrentRequests)
            try {
                server.httpsConfigurator = object : HttpsConfigurator(tls) {
                    override fun configure(parameters: HttpsParameters) {
                        parameters.setSSLParameters(tls.defaultSSLParameters.apply { protocols = arrayOf("TLSv1.3") })
                    }
                }
                server.executor = executor
                server.createContext("/", MembershipHttpApi(issuer, permits, deadlines, requestTimeout))
                server.start()
                return MembershipApplication(server, executor, deadlines, permits)
            } catch (failure: Exception) {
                server.stop(0)
                executor.close()
                deadlines.shutdownNow()
                throw failure
            }
        }
    }
}
