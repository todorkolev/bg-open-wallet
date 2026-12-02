package bg.openwallet.pidprovider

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
enum class ExtendedCredentialScope(val wire: String) {
    MDL("org.iso.18013.5.1.mDL"),
    EHIC("eu.europa.ec.eudi.ehic.1"),
    ;

    companion object {
        fun fromWire(value: String): ExtendedCredentialScope? = entries.singleOrNull { it.wire == value }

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
    data class Extended(val scope: ExtendedCredentialScope) : ScopeGrant
}

internal object ScopeGrantPolicy {
    val canonicalPidScopes: List<String> =
        listOf(CanonicalPidProfile.mdoc.scope, CanonicalPidProfile.sdJwt.scope, CanonicalPidProfile.proofOfAgeScope)

    /** Strict allowlist: the exact canonical ordered list, or exactly one enabled extended scope. */
    fun resolve(requested: List<String>, enabled: Set<ExtendedCredentialScope>): ScopeGrant? {
        if (requested == canonicalPidScopes) return ScopeGrant.PidPair
        val single = requested.singleOrNull() ?: return null
        val extended = ExtendedCredentialScope.fromWire(single) ?: return null
        return if (extended in enabled) ScopeGrant.Extended(extended) else null
    }
}
