package bg.openwallet.rpreg

import bg.openwallet.adapters.rpaccessca.AccessSelection

internal const val FULL_PROFILE_ID = "synthetic-full-v1"

internal object FullRegistration {
    const val PAYMENT = "RP-SYN-TS12-PAYMENT"
    const val INTERMEDIARY = "RP-SYN-BROWSER-INTERMEDIARY"
    const val MEMBERSHIP_A = "RP-SYN-DEMO-MEMBERSHIP-A"
    const val MEMBERSHIP_B = "RP-SYN-DEMO-MEMBERSHIP-B"

    val records: List<CanonicalRpRecord> get() = AccessSelection.SYNTHETIC_FULL_V1.onlineActors.map { actor ->
        val purpose = when (actor.actorId) {
            PAYMENT -> "SYNTHETIC_TS12_SCA"
            INTERMEDIARY -> "SYNTHETIC_BROWSER_INTERMEDIARY"
            else -> "SYNTHETIC_DEMO_MEMBERSHIP"
        }
        val origin = "https://${actor.domain}"
        val attributes = when (actor.actorId) {
            PAYMENT -> emptyList()
            INTERMEDIARY -> emptyList()
            MEMBERSHIP_A -> listOf("given_name", "member")
            MEMBERSHIP_B -> listOf("member")
            else -> error("unsupported FULL actor")
        }
        CanonicalRpRecord(buildMap {
            put("use_case_id", actor.actorId)
            put("rp_id", actor.rpId)
            put("channel", "ONLINE_OPENID4VP")
            put("intended_use", purpose)
            put("service_id", "urn:bgow:synthetic:service:${actor.namespace}")
            put("service_instance_id", "${actor.rpId}-v1")
            put("policy_version", "${actor.rpId}-policy-v1")
            put("origin", origin)
            put("audience", origin)
            put("credential_format", "dc+sd-jwt")
            put("identity_required", false)
            put("lawful_basis", "SYNTHETIC_ONLY")
            put("lawful_basis_source", "REGISTERED_POLICY")
            put("status", PublicLifecycle.UNREGISTERED.name)
            put("allowed_attributes", attributes)
            when (actor.actorId) {
                PAYMENT -> put("allowed_transaction_types", listOf(
                    "urn:eudi:sca:payment:1", "urn:eudi:sca:login_risk_transaction:1",
                    "urn:eudi:sca:account_access:1", "urn:eudi:sca:emandate:1",
                ))
                INTERMEDIARY -> put("allowed_downstream_rp", "rp-syn-demo-membership-a")
                MEMBERSHIP_B -> put("allowed_predicates", listOf("age_at_least_18"))
            }
        })
    }
}
