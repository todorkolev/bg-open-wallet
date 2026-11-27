package bg.openwallet.demostack

/** Empty synthetic projections for the signed-in workforce portal. */
internal fun operatorReads() {
    val projections = mapOf(
        "/v1/operator/audit" to """{"events":[]}""",
        "/v1/operator/rp-registrar" to """{"relyingParties":[],"changes":[]}""",
        "/v1/operator/provider-registrar" to """{"providers":[],"catalogue":[],"changes":[]}""",
        "/v1/operator/incident" to """{"incidents":[],"changes":[]}""",
        "/v1/operator/approval" to """{"changes":[]}""",
    )
    val workload = server()
    workload.createContext("/") { exchange ->
        val path = exchange.requestURI.normalize().rawPath
        val body = when {
            exchange.requestMethod != "GET" -> null
            path == "/" -> "{}"
            exchange.requestHeaders.getFirst("Authorization").isNullOrEmpty() -> null
            else -> projections[path]
        }
        if (body == null) {
            exchange.use { it.sendResponseHeaders(403, -1) }
        } else {
            exchange.send(body)
        }
    }
    workload.start()
    awaitShutdown { workload.stop(0) }
}
