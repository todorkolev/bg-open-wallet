package bg.openwallet.statusservice

import java.io.InputStream

/**
 * The release profile is copied as a resource and checked against independently pinned literals.
 * This service deliberately does not invent a second policy model which could drift from canon.
 */
data class CanonicalStatusProfile(
    val profileId: String = "onboarding-synthetic-v1",
    val entryCount: Int = 16_384,
    val decoyCount: Int = 4_096,
    val allocatableCount: Int = 12_288,
    val rolloverAssignments: Int = 9_216,
    val ttlSeconds: Long = 900,
    val tokenExpirySeconds: Long = 2_678_400,
    val lifecycleMaximumHours: Long = 24,
    val crlPublishMaximumMinutes: Long = 15,
    val crlNextUpdateMaximumMinutes: Long = 1_440,
) {
    companion object {
        fun load(): CanonicalStatusProfile = requireNotNull(
            CanonicalStatusProfile::class.java.classLoader.getResourceAsStream("canonical/onboarding-synthetic-v1.yaml"),
        ).use(::parse)

        internal fun parse(stream: InputStream): CanonicalStatusProfile {
            val text = stream.bufferedReader().readText()
            val required = listOf(
                "entries_per_list: 16384", "fixed_decoy_cardinality_per_list: 4096", "allocatable_cardinality_per_list: 12288",
                "next_list_opening: AT_EXACTLY_9216_ASSIGNED_INDICES_EQUAL_75_PERCENT_OF_12288_ALLOCATABLE_INDICES_SEAL_OLD_LIST_FOR_NEW_ALLOCATION_AND_OPEN_ONE_SUCCESSOR",
                "ttl_seconds: 900", "token_expiry_seconds: 2678400",
                "lifecycle_check_maximum_interval_hours: 24", "publish_max_interval_minutes: 15",
                "next_update_max_minutes: 1440", "person_pid_credential_or_derivation_reference_storage: PROHIBITED",
                "MAXIMUM_30_DAY_RUN_PUBLISHES_A_VALID_FINAL_TOMBSTONE_WHOSE_ROOT_LEAF_KEY_INTERVAL_IAT_AND_EXP_ALL_COVER_THE_FULL_FINAL_31_DAYS",
            )
            required.forEach { literal -> require(literal in text) { "canonical status literal missing: $literal" } }
            return CanonicalStatusProfile()
        }
    }
}
