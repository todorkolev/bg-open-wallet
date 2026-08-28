package bg.openwallet.statusservice

import org.springframework.http.MediaType
import org.springframework.web.reactive.function.server.ServerRequest
import org.springframework.web.reactive.function.server.ServerResponse
import reactor.core.publisher.Mono

class StatusHttpHandler(private val chain: PairSnapshotChain, private val runId: String) {
    fun current(request: ServerRequest): Mono<ServerResponse> {
        if (request.pathVariable("run_id") != runId) return ServerResponse.notFound().build()
        return try {
            ServerResponse.ok().contentType(MediaType.parseMediaType("application/vnd.bg-open-wallet.signed-chain-object.v1+jws"))
                .cacheControl(org.springframework.http.CacheControl.noCache().mustRevalidate())
                .bodyValue(chain.current().compact.bytes())
        } catch (_: StatusRefusal) { ServerResponse.status(503).build() }
    }

    fun chainPage(request: ServerRequest): Mono<ServerResponse> {
        if (request.pathVariable("run_id") != runId) return ServerResponse.notFound().build()
        return try {
            val first = request.pathVariable("first_sequence").toLong()
            val target = request.pathVariable("target_head_sequence").toLong()
            ServerResponse.ok().contentType(MediaType.parseMediaType("application/vnd.bg-open-wallet.signed-chain.v1+jcs"))
                .bodyValue(Jcs.encode(chain.chainPage(first, target)))
        } catch (_: Exception) { ServerResponse.badRequest().build() }
    }
}
