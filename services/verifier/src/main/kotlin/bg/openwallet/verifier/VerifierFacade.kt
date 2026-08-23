package bg.openwallet.verifier

internal data class RoutePolicy(val claims: Set<String>)

internal val ACTIVE_ROUTE_POLICIES: Map<String, RoutePolicy> = mapOf(
    "ONLINE_OPENID4VP" to RoutePolicy(setOf("family_name", "given_name", "personal_administrative_number")),
    "PROXIMITY_ISO_18013_5" to RoutePolicy(setOf("age_over_18")),
)

class VerifierFacade(
    private val requestBuilder: OnlineRequestBuilder,
    private val store: EphemeralVerifierStore,
) {
    private val routes = ACTIVE_ROUTE_POLICIES

    fun start(intent: PresentationIntent): StartResult {
        val policy = routes[intent.routeId] ?: throw VerifierRefusal(RefusalCode.UNSUPPORTED_ROUTE)
        if ((intent.requestedClaims - policy.claims).isNotEmpty()) {
            throw VerifierRefusal(RefusalCode.CLAIM_NOT_ALLOWED)
        }
        if (intent.requestedClaims != policy.claims) throw VerifierRefusal(RefusalCode.POLICY_MISMATCH)
        return when (intent.routeId) {
            "ONLINE_OPENID4VP" -> requestBuilder.create(intent.requestedClaims).also(store::createSession).let { artifact ->
                StartResult.Remote(artifact.requestId, artifact.requestUri, artifact.clientId)
            }
            "PROXIMITY_ISO_18013_5" -> StartResult.Proximity("eu.europa.ec.av.1", "age_over_18", false)
            else -> throw IllegalStateException("route allowlist and dispatch are inconsistent")
        }
    }

    fun fetch(method: String, requestId: String): FetchResponse = store.fetch(method, requestId)

    fun receive(
        requestId: String,
        presentationDigest: String,
        encryptedRaw: ByteArray,
    ) = store.receiveRaw(requestId, presentationDigest, encryptedRaw)

    fun process(
        requestId: String,
        findingCodes: Set<String>,
        parser: (ByteArray) -> ValidationObservation,
    ): MinimizedResult = store.processRaw(requestId, findingCodes, parser)

    fun deliver(requestId: String): MinimizedResult = store.deliver(requestId)
}
