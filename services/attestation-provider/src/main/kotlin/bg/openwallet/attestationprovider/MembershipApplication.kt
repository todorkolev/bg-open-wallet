package bg.openwallet.attestationprovider

import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsParameters
import com.sun.net.httpserver.HttpsServer
import java.net.InetSocketAddress
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import javax.net.ssl.SSLContext

/** Standalone ingress for the FULL membership origin. Its TLS and issuer lifetimes are independent of PoA. */
class MembershipApplication private constructor(
    private val server: HttpsServer,
    private val executor: ExecutorService,
) : AutoCloseable {
    val localPort: Int get() = server.address.port

    override fun close() {
        server.stop(0)
        executor.close()
    }

    companion object {
        fun start(issuer: MembershipIssuer, tls: SSLContext, address: InetSocketAddress): MembershipApplication {
            val server = HttpsServer.create(address, 32)
            val executor = Executors.newVirtualThreadPerTaskExecutor()
            try {
                server.httpsConfigurator = object : HttpsConfigurator(tls) {
                    override fun configure(parameters: HttpsParameters) {
                        parameters.setSSLParameters(tls.defaultSSLParameters.apply { protocols = arrayOf("TLSv1.3") })
                    }
                }
                server.executor = executor
                server.createContext("/", MembershipHttpApi(issuer))
                server.start()
                return MembershipApplication(server, executor)
            } catch (failure: Exception) {
                server.stop(0)
                executor.close()
                throw failure
            }
        }
    }
}
