package bg.openwallet.statusservice

import org.springframework.http.CacheControl
import org.springframework.http.MediaType
import org.springframework.web.reactive.function.server.ServerRequest
import org.springframework.web.reactive.function.server.ServerResponse
import reactor.core.publisher.Mono
import reactor.core.scheduler.Schedulers

class StatusHttpHandler(private val chain: PairSnapshotChain, private val runId: String) {
    fun current(request: ServerRequest): Mono<ServerResponse> {
        if (request.pathVariable("run_id") != runId) return ServerResponse.notFound().build()
        return try {
            ServerResponse.ok().contentType(MediaType.parseMediaType("application/vnd.bg-open-wallet.signed-chain-object.v1+jws"))
                .cacheControl(CacheControl.noCache().mustRevalidate())
                .bodyValue(chain.current().compact.bytes())
        } catch (_: StatusRefusal) { ServerResponse.status(503).build() }
    }

    fun chainPage(request: ServerRequest): Mono<ServerResponse> {
        if (request.pathVariable("run_id") != runId) return ServerResponse.notFound().build()
        val first = try {
            request.pathVariable("first_sequence").toLong()
        } catch (_: IllegalArgumentException) {
            return ServerResponse.badRequest().build()
        }
        val target = try {
            request.pathVariable("target_head_sequence").toLong()
        } catch (_: IllegalArgumentException) {
            return ServerResponse.badRequest().build()
        }
        return Mono.fromCallable { Jcs.encode(chain.chainPage(first, target)) }
            .subscribeOn(Schedulers.boundedElastic())
            .flatMap { encoded ->
                ServerResponse.ok()
                    .contentType(MediaType.parseMediaType("application/vnd.bg-open-wallet.signed-chain.v1+jcs"))
                    .cacheControl(CacheControl.noCache().mustRevalidate())
                    .bodyValue(encoded)
            }
            .onErrorResume(StatusRefusal::class.java) { ServerResponse.badRequest().build() }
            .onErrorResume(IllegalArgumentException::class.java) { ServerResponse.badRequest().build() }
    }
}
