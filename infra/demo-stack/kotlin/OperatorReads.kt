package bg.openwallet.demostack

import bg.openwallet.apps.operatorportal.OperatorConfig
import bg.openwallet.apps.operatorportal.OperatorModule
import bg.openwallet.apps.operatorportal.OperatorOidcVerifier
import bg.openwallet.apps.operatorportal.OperatorRefusal
import bg.openwallet.apps.operatorportal.parseJson
import com.sun.net.httpserver.HttpExchange
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

internal fun operatorReads() {
    val module = OperatorModule.entries.single { it.id == env("OPERATOR_MODULE") }
    val config = OperatorConfig(module)
    val verifier = OperatorOidcVerifier(env("OPERATOR_ISSUER"), config, clock)
    val authority = DemoOperatorAuthority(module, Path.of("/run/operator-state"))
    val route = "/v1/operator/${module.id}"
    val workload = server()
    workload.createContext("/health") { exchange ->
        if (exchange.requestMethod == "GET" && exchange.requestURI.toString() == "/health") {
            exchange.respond(mapOf("status" to "UP"))
        } else {
            exchange.respond(mapOf("reason" to "ROUTE_REFUSED"), 404)
        }
    }
    if (module == OperatorModule.RP) {
        val rpCurrentRoute = "/rp-registry/$run/current.jws"
        val rpGenesisRoute = "/rp-registry/$run/genesis.jws"
        workload.createContext("/rp-registry/") { exchange ->
            val reqPath = exchange.requestURI.rawPath
            if ((exchange.requestMethod != "GET" && exchange.requestMethod != "HEAD") ||
                exchange.requestURI.rawQuery != null
            ) {
                exchange.respond(mapOf("reason" to "ROUTE_REFUSED"), 405)
                return@createContext
            }
            val body = when (reqPath) {
                rpGenesisRoute -> if (Files.isRegularFile(rpProjectionGenesisPath)) Files.readString(rpProjectionGenesisPath) else null
                rpCurrentRoute -> if (Files.isRegularFile(rpProjectionPath)) {
                    json.readTree(Files.readAllBytes(rpProjectionPath)).lastOrNull()?.asString()
                } else null
                else -> null
            }
            if (body == null) {
                exchange.respond(mapOf("reason" to "ROUTE_REFUSED"), 404)
            } else {
                exchange.send(body, 200, "application/vnd.bg-open-wallet.signed-chain-object.v1+jws")
            }
        }
    }
    workload.createContext("/") { exchange ->
        try {
            val path = exchange.requestURI.rawPath
            val method = exchange.requestMethod
            if (path != route && path != "$route/changes") throw OperatorRefusal("ROUTE_REFUSED", 404)
            val actor = verifier.bearer(exchange.requestHeaders["Authorization"]?.singleOrNull())
            when {
                path == route && method == "GET" -> exchange.respond(authority.read(exchange.requestURI.rawQuery))
                path == "$route/changes" && method == "POST" && exchange.requestURI.rawQuery == null -> {
                    val bytes = exchange.requestBody.readNBytes(16_385)
                    if (bytes.size > 16_384 || exchange.requestHeaders["Content-Type"] != listOf("application/json")) {
                        throw OperatorRefusal("INVALID_INPUT", 400)
                    }
                    val (status, receipt) = authority.write(actor, parseJson(bytes))
                    exchange.respond(receipt, status)
                }
                else -> throw OperatorRefusal("ROUTE_REFUSED", 404)
            }
        } catch (refused: OperatorRefusal) {
            exchange.respond(mapOf("reason" to refused.code), refused.status)
        } catch (_: IllegalArgumentException) {
            exchange.respond(mapOf("reason" to "INVALID_INPUT"), 400)
        } catch (_: Exception) {
            exchange.respond(mapOf("reason" to "BACKEND_UNAVAILABLE"), 503)
        }
    }
    workload.start()
    val refresh = if (module == OperatorModule.RP) Executors.newSingleThreadScheduledExecutor().apply {
        scheduleWithFixedDelay({
            runCatching(authority::refreshRegistry).onFailure { System.err.println("RP registry refresh failed") }
        }, 1, 1, TimeUnit.MINUTES)
    } else null
    awaitShutdown { workload.stop(0); refresh?.shutdownNow(); authority.close() }
}

private fun HttpExchange.respond(body: Any, status: Int = 200) = send(json.writeValueAsString(body), status)
