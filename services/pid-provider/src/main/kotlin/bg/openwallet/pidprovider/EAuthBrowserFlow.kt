package bg.openwallet.pidprovider

import java.net.URI
import java.security.MessageDigest
import java.security.SecureRandom
import java.time.Clock
import java.time.Instant

/** A browser and signed IdP response must both prove possession of the same pending PAR binding. */
internal class EAuthBrowserFlow(
    private val saml: EAuthSamlIdentityResolver,
    private val destination: URI,
    private val clock: Clock,
    private val random: SecureRandom = SecureRandom(),
) {
    data class Start(val destination: URI, val request: String, val relayState: String, val browserSecret: String) {
        fun html(): ByteArray {
            val action = destination.toASCIIString().replace("&", "&amp;").replace("\"", "&quot;")
                .replace("<", "&lt;").replace(">", "&gt;")
            return """
                <!doctype html><html lang="en"><meta charset="utf-8"><title>Identity verification</title>
                <form method="post" action="$action">
                <input type="hidden" name="SAMLRequest" value="$request">
                <input type="hidden" name="RelayState" value="$relayState">
                <button type="submit">Continue to eAuth</button></form></html>
            """.trimIndent().toByteArray(Charsets.UTF_8)
        }
    }

    data class Pending(
        val issuanceId: String,
        val runId: String,
        val requestUri: String,
        val clientId: String,
        val consent: String?,
        val browserSecret: String,
        val expiresAt: Instant,
    )

    private val requests = linkedMapOf<String, Pending>()

    @Synchronized
    fun start(transaction: Transaction, consent: String?): Start {
        val now = clock.instant()
        prune(now)
        val expiresAt = checkNotNull(transaction.requestUriExpiresAt)
        if (!now.isBefore(expiresAt)) throw ProtocolFailure(FailureReason.EXPIRED)
        if (requests.size >= 4096 || requests.values.any { it.issuanceId == transaction.issuanceId }) {
            throw ProtocolFailure(FailureReason.CONFLICT)
        }
        val state = nonce()
        val secret = nonce()
        val request = saml.authnRequest(transaction.issuanceId)
        requests[state] = Pending(transaction.issuanceId, transaction.runId, transaction.requestUri,
            transaction.clientId, consent, secret, expiresAt)
        return Start(destination, request, state, secret)
    }

    fun finish(relayState: String, browserSecret: String, response: String): Pending {
        val pending = synchronized(this) {
            prune(clock.instant())
            val request = requests[relayState] ?: throw ProtocolFailure(FailureReason.MATCHING_INSUFFICIENT)
            if (!isCanonicalB64Octets(browserSecret, 32) || !MessageDigest.isEqual(
                    request.browserSecret.toByteArray(Charsets.US_ASCII), browserSecret.toByteArray(Charsets.US_ASCII),
                )) throw ProtocolFailure(FailureReason.MATCHING_INSUFFICIENT)
            requests.remove(relayState)
            request
        }
        try {
            saml.accept(pending.issuanceId, response)
        } catch (_: Exception) {
            throw ProtocolFailure(FailureReason.MATCHING_INSUFFICIENT)
        }
        return pending
    }

    private fun nonce(): String = B64.encodeToString(ByteArray(32).also(random::nextBytes))

    private fun prune(now: Instant) {
        requests.values.removeIf { !now.isBefore(it.expiresAt) }
    }
}
