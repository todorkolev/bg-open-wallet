package bg.openwallet.pidprovider

import java.net.URI

/**
 * B-C2: SYNTHETIC_FULL_V1 extended credential scopes that this authorization server may grant in
 * addition to the canonical PID pair. The resulting access token is consumed by the attestation
 * provider's `/mdl-credential` and `/ehic-credential` endpoints, never by the PID credential issuer.
 *
 * The canonical CORE request (`pid_mdoc pid_sd_jwt_vc proof_of_age_replenishment`, in that order) is
 * unchanged. An extended request carries exactly one extended scope: the attestation provider accepts
 * a token only when its `scope` claim equals the single expected scope, so a combined grant could never
 * be redeemed and is refused at PAR instead.
 */
enum class ExtendedCredentialScope(val wire: String, val mobileAlias: String) {
    MDL("org.iso.18013.5.1.mDL", "bgow_mdl_mdoc"),
    EHIC("eu.europa.ec.eudi.ehic.1", "bgow_ehic_sd_jwt"),
    ;

    companion object {
        fun fromWire(value: String): ExtendedCredentialScope? = entries.singleOrNull { it.wire == value || it.mobileAlias == value }

        /**
         * Parses `BGOW_PID_EXTENDED_SCOPES`: a comma-separated list of wire scopes or enum names. Blank
         * means no extended scope is enabled (the CORE default). Unknown or duplicated values fail
         * startup rather than silently narrowing or widening the grant.
         */
        fun parseEnabled(raw: String?): Set<ExtendedCredentialScope> {
            if (raw.isNullOrBlank()) return emptySet()
            val values = raw.split(',').map(String::trim)
            require(values.none(String::isEmpty)) { "BGOW_PID_EXTENDED_SCOPES contains an empty entry" }
            val parsed = values.map { value ->
                fromWire(value) ?: entries.singleOrNull { it.name == value }
                    ?: throw IllegalArgumentException("BGOW_PID_EXTENDED_SCOPES contains an unsupported scope")
            }
            require(parsed.toSet().size == parsed.size) { "BGOW_PID_EXTENDED_SCOPES contains a duplicate scope" }
            return parsed.toSet()
        }
    }
}

/** The only scope sets the PAR endpoint admits. */
sealed interface ScopeGrant {
    data object PidPair : ScopeGrant
    data class Standalone(val requestedScope: String) : ScopeGrant
}

internal object ScopeGrantPolicy {
    val canonicalPidScopes: List<String> =
        listOf(CanonicalPidProfile.mdoc.scope, CanonicalPidProfile.sdJwt.scope, CanonicalPidProfile.proofOfAgeScope)

    /** Strict allowlist: the exact canonical ordered list, or exactly one enabled extended scope. */
    fun resolve(requested: List<String>, enabled: Set<ExtendedCredentialScope>, standaloneMobileEnabled: Boolean): ScopeGrant? {
        if (requested == canonicalPidScopes) return ScopeGrant.PidPair
        val single = requested.singleOrNull() ?: return null
        if ((single == PID_MDOC_BATCH_SCOPE && standaloneMobileEnabled) || ExtendedCredentialScope.fromWire(single) in enabled) {
            return ScopeGrant.Standalone(single)
        }
        return null
    }
}


internal const val PID_MDOC_BATCH_SCOPE = "bgow_pid_mdoc"

internal fun pidRedirectUris(raw: String?): Set<String> {
    if (raw == null) return setOf(CanonicalPidProfile.androidRedirectUri, CanonicalPidProfile.iosRedirectUri)
    val entries = raw.split(',').map(String::trim)
    val uris = entries.toSet()
    require(uris.size == entries.size && uris.all { value ->
        val uri = runCatching { URI(value) }.getOrNull()
        uri?.scheme == "https" && !uri.host.isNullOrBlank() && uri.rawUserInfo == null &&
            uri.rawQuery == null && uri.rawFragment == null && uri.rawPath.startsWith('/') && uri.rawPath.length > 1
    }) { "BGOW_PID_ALLOWED_REDIRECT_URIS must contain distinct exact HTTPS callback URIs" }
    return uris
}
