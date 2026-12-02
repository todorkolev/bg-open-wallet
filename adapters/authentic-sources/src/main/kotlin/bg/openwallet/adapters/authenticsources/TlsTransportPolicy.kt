package bg.openwallet.adapters.authenticsources

import java.util.Locale
import javax.net.ssl.SSLParameters

/**
 * B-C2: per-endpoint TLS transport policy.
 *
 * - [TLS_1_3_ONLY] (default): only TLS 1.3 is offered and accepted.
 * - [TLS_1_2_AEAD_OR_1_3]: TLS 1.3, or TLS 1.2 restricted to ECDHE + AES-GCM (forward secret AEAD)
 *   suites. Permitted only for the allowlisted Bulgarian state endpoints in
 *   [TlsTransportPolicies.TLS12_AEAD_ALLOWED_HOSTS] that do not yet offer TLS 1.3.
 */
enum class TlsTransportPolicy {
    TLS_1_3_ONLY,
    TLS_1_2_AEAD_OR_1_3,
}

internal object TlsTransportPolicies {
    /** Bulgarian state hosts that currently negotiate only TLS 1.2 (ECDHE-GCM). */
    val TLS12_AEAD_ALLOWED_HOSTS: Set<String> = setOf(
        "crc.bg",
        "eauth.egov.bg",
        "eauth-test.egov.bg",
        "regix-service.egov.bg",
        "regix-service-test.egov.bg",
    )

    val TLS13_SUITES: List<String> = listOf(
        "TLS_AES_256_GCM_SHA384",
        "TLS_AES_128_GCM_SHA256",
        "TLS_CHACHA20_POLY1305_SHA256",
    )

    val TLS12_ECDHE_GCM_SUITES: List<String> = listOf(
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    )

    /** Fails with [IllegalArgumentException] when [policy] is not permitted for [host]. */
    fun requirePermitted(policy: TlsTransportPolicy, host: String, allowLoopbackForTest: Boolean) {
        if (policy == TlsTransportPolicy.TLS_1_3_ONLY) return
        val bare = host.trim().removePrefix("[").removeSuffix("]").lowercase(Locale.ROOT)
        val loopback = bare == "localhost" || bare == "127.0.0.1" || bare == "::1"
        require(bare in TLS12_AEAD_ALLOWED_HOSTS || (allowLoopbackForTest && loopback)) {
            "TLS_1_2_AEAD_OR_1_3 is permitted only for allowlisted state endpoints $TLS12_AEAD_ALLOWED_HOSTS; got '$bare'"
        }
    }

    fun sslParameters(policy: TlsTransportPolicy): SSLParameters = SSLParameters().apply {
        when (policy) {
            TlsTransportPolicy.TLS_1_3_ONLY -> {
                protocols = arrayOf("TLSv1.3")
            }
            TlsTransportPolicy.TLS_1_2_AEAD_OR_1_3 -> {
                protocols = arrayOf("TLSv1.3", "TLSv1.2")
                cipherSuites = (TLS13_SUITES + TLS12_ECDHE_GCM_SUITES).toTypedArray()
            }
        }
        endpointIdentificationAlgorithm = "HTTPS"
    }

    /** True when the negotiated [protocol]/[cipherSuite] satisfy [policy]. */
    fun isNegotiatedAcceptable(policy: TlsTransportPolicy, protocol: String?, cipherSuite: String?): Boolean = when (policy) {
        TlsTransportPolicy.TLS_1_3_ONLY -> protocol == "TLSv1.3"
        TlsTransportPolicy.TLS_1_2_AEAD_OR_1_3 ->
            protocol == "TLSv1.3" || (protocol == "TLSv1.2" && cipherSuite in TLS12_ECDHE_GCM_SUITES)
    }
}
