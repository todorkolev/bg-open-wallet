package bg.openwallet.infra.keys

import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration

enum class KeyClass(val wireName: String) {
    SYNTHETIC_CA_P256("synthetic_ca_p256"),
    ONLINE_SIGNER_P256("online_signer_p256"),
    ONLINE_C2SP_COSIGNER_ED25519("online_c2sp_cosigner_ed25519"),
    ENVELOPE_AEAD_AES256("envelope_aead_aes256"),
    HMAC_SHA256("hmac_sha256"),
    EPHEMERAL_P256("ephemeral_p256"),
    PER_RECORD_AEAD_AES256("per_record_aead_aes256"),
    NATIVE_IOS_DISTRIBUTION("native_ios_distribution");

    companion object {
        fun fromWire(value: String): KeyClass = entries.singleOrNull { it.wireName == value }
            ?: throw IllegalArgumentException("unknown key class")
    }
}

data class StaticKeyDefinition(
    val keyId: String,
    val purpose: String,
    val keyClass: KeyClass,
    val serviceOwner: String,
    val domain: String,
)

data class PatternKeyDefinition(
    val keyIdPattern: String,
    val purpose: String,
    val keyClass: KeyClass,
    val serviceOwner: String,
    val domains: Set<String>,
    val policy: Map<String, JsonValue>,
) {
    /** A row override replaces the 15-minute AEAD-30 default; it never stacks with it. */
    fun decryptOverlapMinutes(): Long {
        require(keyClass == KeyClass.ENVELOPE_AEAD_AES256) { "decrypt overlap applies only to AEAD-30" }
        val minutes = policy["decrypt_overlap_minutes"]
        val hours = policy["decrypt_overlap_hours"]
        require(minutes == null || hours == null) { "ambiguous decrypt overlap" }
        val duration = when {
            minutes != null -> (minutes as? JsonInteger)?.value
                ?: throw IllegalArgumentException("invalid decrypt overlap minutes")
            hours != null -> {
                val value = (hours as? JsonInteger)?.value
                    ?: throw IllegalArgumentException("invalid decrypt overlap hours")
                require(value in 1L..24L) { "excess decrypt overlap" }
                value * 60
            }
            else -> 15L
        }
        require(duration in 1L..1440L) { "excess decrypt overlap" }
        return duration
    }

    /**
     * The lifetime the instantiated key version is bound to (`expires_at = created_at + lifetime`, ops-keys.md):
     * a RECORD-AEAD row's own bounded TTL (exactly one positive `lifetime_minutes`/`_hours`/`_days`), or the
     * EPHEMERAL-P256 class lifetime. The values come only from the catalogue row and the class.
     */
    fun lifetime(): Duration {
        if (keyClass == KeyClass.EPHEMERAL_P256) return Duration.ofMinutes(EPHEMERAL_P256_LIFETIME_MINUTES)
        require(keyClass == KeyClass.PER_RECORD_AEAD_AES256) { "lifetime applies only to record and ephemeral rows" }
        val field = listOf("lifetime_minutes", "lifetime_hours", "lifetime_days").filter { it in policy }
            .also { require(it.size == 1) { "record row needs exactly one lifetime field" } }.single()
        val value = (policy.getValue(field) as? JsonInteger)?.value
        // The bound keeps created_at + lifetime representable; it is not a policy value.
        require(value != null && value in 1L..Int.MAX_VALUE.toLong()) { "invalid record lifetime" }
        return when (field) {
            "lifetime_minutes" -> Duration.ofMinutes(value)
            "lifetime_hours" -> Duration.ofHours(value)
            else -> Duration.ofDays(value)
        }
    }

    fun matches(logicalKeyId: String): Boolean {
        val open = keyIdPattern.indexOf('{')
        if (open < 0) return logicalKeyId == keyIdPattern
        val close = keyIdPattern.indexOf('}', open + 1)
        if (close < 0 || keyIdPattern.indexOf('{', open + 1) >= 0) return false
        val prefix = keyIdPattern.substring(0, open)
        val suffix = keyIdPattern.substring(close + 1)
        if (!logicalKeyId.startsWith(prefix) || !logicalKeyId.endsWith(suffix)) return false
        val token = logicalKeyId.substring(prefix.length, logicalKeyId.length - suffix.length)
        return token.length in 1..128 && token.all { it.isLetterOrDigit() || it == '_' || it == '-' }
    }
}

/** Class lifetimes of the canon (ops-keys.md): EPHEMERAL-P256 "at most 15 minutes"; MAC-30 old key verify-only "at most 24 hours". */
internal const val EPHEMERAL_P256_LIFETIME_MINUTES = 15L
internal const val MAC30_VERIFY_ONLY_OVERLAP_HOURS = 24L

data class ArtefactBinding(val artefactId: String, val keyId: String, val operation: String)

/**
 * Build-and-deployment key selection. The parent E2E selection is the exact
 * inherited catalogue; the FULL selection is that catalogue plus the separately
 * owned SYNTHETIC_FULL_V1 implementation-lock rows. There is no runtime
 * fallback between them: a selection is chosen at load time and never widened.
 */
enum class KeySelection(val profileId: String, val executionOverlay: String) {
    SYNTHETIC_E2E_V1("onboarding-synthetic-v1", "SYNTHETIC_E2E_V1"),
    SYNTHETIC_FULL_V1("synthetic-full-v1", "SYNTHETIC_FULL_V1");

    companion object {
        /**
         * The running broker's only selection input is an explicit build/deployment
         * profile id (DEC-030: `select_at: BUILD_AND_DEPLOYMENT`, `runtime_fallback:
         * PROHIBITED`). A missing, blank or unknown value is refused; there is no
         * default, in particular never the parent E2E selection.
         */
        fun fromProfileId(profileId: String?): KeySelection {
            require(!profileId.isNullOrBlank()) { "missing broker configuration: BGOW_PROFILE_ID" }
            return entries.singleOrNull { it.profileId == profileId }
                ?: throw IllegalArgumentException("synthetic key provider refused outside the synthetic profile")
        }
    }
}

enum class SelectedCatalogueRefusal {
    WRONG_DELTA_PROFILE,
    PARENT_ROW_MUTATED,
    DUPLICATE_LOGICAL_KEY_ID,
    CROSS_PURPOSE_REUSE,
    NAMESPACE_REUSE,
    CROSS_ACTOR_REUSE,
    UNKNOWN_BOUND_KEY,
    DUPLICATE_ARTEFACT_BINDING,
    TRUST_ROOT_SET_EXTENDED,
    MISSING_ACTOR_LEAF,
    EXTRA_ACTOR_LEAF,
    E2E_SIGNER_ON_FULL_ACTOR,
    UNKNOWN_CHAIN_KIND,
    UNPUBLISHED_ROOT_REFERENCE,
    UNKNOWN_OWNER_OR_CLASS,
    EXTRA_SELECTED_KEY_ROW,
    UNBOUND_OR_EXTRA_ARTEFACT_BINDING,
    FULL_ROW_UNDER_E2E_SELECTION,
}

class SelectedCatalogueRefused(val reason: SelectedCatalogueRefusal) : IllegalArgumentException(reason.name)

/** Chain kind a FULL publication row claims for its key. */
enum class PublicationChainKind(val wireName: String) {
    /** Leaf certificate chaining to one already published trust root. */
    X509_UNDER_PUBLISHED_ROOT("X509_UNDER_PUBLISHED_ROOT"),

    /** Key published only through the signed trust-projection key history; no X.509 anchor. */
    SIGNED_TRUST_PROJECTION_KEY_HISTORY("SIGNED_TRUST_PROJECTION_KEY_HISTORY");

    companion object {
        fun fromWire(value: String): PublicationChainKind = entries.singleOrNull { it.wireName == value }
            ?: throw SelectedCatalogueRefused(SelectedCatalogueRefusal.UNKNOWN_CHAIN_KIND)
    }
}

/** One FULL online RP request-object/JAR signing leaf, bound to exactly one registered actor. */
data class OnlineActorLeaf(
    val actorId: String,
    val rpId: String,
    val keyId: String,
    val dnsAuthority: String,
    val trustDomainId: String,
    val issuerRootLogicalKeyId: String,
    val publicationPurpose: String,
    val chainKind: PublicationChainKind,
)

/** One FULL issuer/status signer publication row. */
data class IssuerPublication(
    val actorId: String,
    val keyId: String,
    val dnsAuthority: String,
    val publicationPurpose: String,
    val chainKind: PublicationChainKind,
    val issuerRootLogicalKeyId: String,
)

class KeyCatalogue private constructor(
    val selection: KeySelection,
    val staticKeys: List<StaticKeyDefinition>,
    val patternKeys: List<PatternKeyDefinition>,
    val supplyChainBinding: ArtefactBinding,
    val negativeOracles: List<String>,
    val artefactBindings: List<ArtefactBinding>,
    val onlineActorLeaves: List<OnlineActorLeaf>,
    val issuerPublications: List<IssuerPublication>,
    val publishedTrustRootAdditions: List<String>,
) {
    private val staticById = staticKeys.associateBy { it.keyId }

    fun static(keyId: String): StaticKeyDefinition? = staticById[keyId]

    fun pattern(logicalKeyId: String): PatternKeyDefinition? {
        val matches = patternKeys.filter { it.matches(logicalKeyId) }
        return if (matches.size == 1) matches.single() else null
    }

    /** Static rows inherited unchanged from the parent E2E selection. */
    val parentStaticKeys: List<StaticKeyDefinition> = staticKeys.take(PARENT_STATIC_KEY_COUNT)

    /** Static rows the selected profile adds on top of the parent selection. */
    val selectedStaticKeyAdditions: List<StaticKeyDefinition> = staticKeys.drop(PARENT_STATIC_KEY_COUNT)

    fun onlineActorLeaf(actorId: String): OnlineActorLeaf? = onlineActorLeaves.singleOrNull { it.actorId == actorId }

    /** Whether the selected catalogue declares the token domain; a broker starts only for a declared one. */
    fun declaresDomain(domain: String): Boolean =
        staticKeys.any { it.domain == domain } || patternKeys.any { domain in it.domains }

    /** An E2E-selected catalogue carries no FULL key row and no FULL artefact binding. */
    private fun rejectFullRows() {
        if (staticKeys.any { it.keyId in REQUIRED_FULL_KEY_ADDITIONS } ||
            artefactBindings.any { it.keyId in REQUIRED_FULL_KEY_ADDITIONS }
        ) {
            throw SelectedCatalogueRefused(SelectedCatalogueRefusal.FULL_ROW_UNDER_E2E_SELECTION)
        }
    }

    init {
        // The selected-profile refusals are decided first, so a delta defect is
        // reported with its own typed reason instead of a generic cardinality error.
        if (selection == KeySelection.SYNTHETIC_FULL_V1) validateFullSelection() else rejectFullRows()
        require(staticById.size == staticKeys.size) { "static catalogue cardinality or uniqueness" }
        require(patternKeys.size == 29 && patternKeys.map { it.keyIdPattern }.toSet().size == 29) {
            "pattern catalogue cardinality or uniqueness"
        }
        require(staticKeys.all { it.domain.isNotBlank() && it.serviceOwner.isNotBlank() && it.purpose.isNotBlank() })
        require(patternKeys.all { it.domains.isNotEmpty() && it.serviceOwner.isNotBlank() && it.purpose.isNotBlank() })
        require((staticKeys.map { it.serviceOwner } + patternKeys.map { it.serviceOwner })
            .all { it in KNOWN_SERVICE_OWNERS }) { "unknown service owner" }
        patternKeys.filter { it.keyClass == KeyClass.ENVELOPE_AEAD_AES256 }
            .forEach(PatternKeyDefinition::decryptOverlapMinutes)
        // Catalogue integrity, before any cryptographic operation: every record row states its own lifetime.
        patternKeys.filter { it.keyClass == KeyClass.PER_RECORD_AEAD_AES256 }
            .forEach(PatternKeyDefinition::lifetime)
        val supply = staticById["supply-chain-tool-signer"]
        require(supply?.domain == "supply-chain-tooling") { "supply-chain signer domain" }
        require(supplyChainBinding == ArtefactBinding("RELEASE_SUPPLY_CHAIN_TOOL_IMAGE", "supply-chain-tool-signer", "SIGN")) {
            "supply-chain artifact binding"
        }
        require(artefactBindings.first() == supplyChainBinding) { "supply-chain binding heads the allowlist" }
        when (selection) {
            KeySelection.SYNTHETIC_E2E_V1 -> {
                require(staticKeys.size == PARENT_STATIC_KEY_COUNT) { "static catalogue cardinality or uniqueness" }
                require(negativeOracles.size == 33 && negativeOracles.toSet().size == 33) { "negative oracle registry" }
                require(artefactBindings.size == 1) { "E2E artefact-binding allowlist" }
                require(onlineActorLeaves.isEmpty() && issuerPublications.isEmpty()) { "E2E selection publishes no FULL row" }
            }
            KeySelection.SYNTHETIC_FULL_V1 -> Unit
        }
    }

    /**
     * The FULL additions are implementation-lock rows. Every separation the
     * selected profile depends on is decided here, before any consumer can
     * resolve a key: type, purpose, owner and namespace separation, one leaf
     * per registered actor, and a published trust-root set that the delta
     * cannot extend.
     */
    private fun validateFullSelection() {
        val parentRoots = parentStaticKeys.count { it.keyClass == KeyClass.SYNTHETIC_CA_P256 }
        require(parentRoots == PARENT_TRUST_ROOT_COUNT) { "inherited trust-root cardinality" }
        if (publishedTrustRootAdditions.isNotEmpty() ||
            selectedStaticKeyAdditions.any { it.keyClass == KeyClass.SYNTHETIC_CA_P256 }
        ) {
            throw SelectedCatalogueRefused(SelectedCatalogueRefusal.TRUST_ROOT_SET_EXTENDED)
        }
        val parentIds = parentStaticKeys.map { it.keyId }.toSet()
        val parentDomains = parentStaticKeys.map { it.domain }.toSet()
        val addedDomains = mutableSetOf<String>()
        selectedStaticKeyAdditions.forEach { row ->
            if (row.keyId in parentIds) throw SelectedCatalogueRefused(SelectedCatalogueRefusal.DUPLICATE_LOGICAL_KEY_ID)
            if (row.domain in parentDomains || !addedDomains.add(row.domain)) {
                throw SelectedCatalogueRefused(SelectedCatalogueRefusal.NAMESPACE_REUSE)
            }
            if (row.serviceOwner !in SELECTED_FULL_OWNERS || row.keyClass != KeyClass.ONLINE_SIGNER_P256) {
                throw SelectedCatalogueRefused(SelectedCatalogueRefusal.UNKNOWN_OWNER_OR_CLASS)
            }
            if (staticKeys.count { it.purpose == row.purpose } != 1 || patternKeys.any { it.purpose == row.purpose }) {
                throw SelectedCatalogueRefused(SelectedCatalogueRefusal.CROSS_PURPOSE_REUSE)
            }
        }
        if (artefactBindings.map { it.artefactId }.toSet().size != artefactBindings.size ||
            artefactBindings.map { it.keyId }.toSet().size != artefactBindings.size
        ) {
            throw SelectedCatalogueRefused(SelectedCatalogueRefusal.DUPLICATE_ARTEFACT_BINDING)
        }
        artefactBindings.forEach { binding ->
            if (staticById[binding.keyId] == null) throw SelectedCatalogueRefused(SelectedCatalogueRefusal.UNKNOWN_BOUND_KEY)
        }
        validateFullPublications()
        // The addition set is exactly the seven accepted key rows with exactly one SIGN binding each.
        // An absent row is already refused above (the publication and binding checks name it); an
        // extra or unknown row and any extra, missing or non-SIGN binding are refused here.
        if (selectedStaticKeyAdditions.any { it.keyId !in REQUIRED_FULL_KEY_ADDITIONS }) {
            throw SelectedCatalogueRefused(SelectedCatalogueRefusal.EXTRA_SELECTED_KEY_ROW)
        }
        val added = artefactBindings.drop(1)
        if (added.map { it.keyId }.toSet() != REQUIRED_FULL_KEY_ADDITIONS.toSet() ||
            added.size != REQUIRED_FULL_KEY_ADDITIONS.size || added.any { it.operation != "SIGN" }
        ) {
            throw SelectedCatalogueRefused(SelectedCatalogueRefusal.UNBOUND_OR_EXTRA_ARTEFACT_BINDING)
        }
        require(negativeOracles.size > 33 && negativeOracles.toSet().size == negativeOracles.size) {
            "negative oracle registry"
        }
    }

    private fun validateFullPublications() {
        val actors = onlineActorLeaves.map { it.actorId }
        if (actors.toSet().size != actors.size ||
            onlineActorLeaves.map { it.keyId }.toSet().size != actors.size ||
            onlineActorLeaves.map { it.rpId }.toSet().size != actors.size
        ) {
            throw SelectedCatalogueRefused(SelectedCatalogueRefusal.CROSS_ACTOR_REUSE)
        }
        REQUIRED_FULL_ONLINE_ACTORS.forEach { required ->
            if (required !in actors) throw SelectedCatalogueRefused(SelectedCatalogueRefusal.MISSING_ACTOR_LEAF)
        }
        actors.forEach { actor ->
            if (actor !in REQUIRED_FULL_ONLINE_ACTORS) throw SelectedCatalogueRefused(SelectedCatalogueRefusal.EXTRA_ACTOR_LEAF)
        }
        REQUIRED_FULL_ISSUER_PUBLICATIONS.forEach { required ->
            if (issuerPublications.none { it.actorId == required }) {
                throw SelectedCatalogueRefused(SelectedCatalogueRefusal.MISSING_ACTOR_LEAF)
            }
        }
        issuerPublications.forEach { row ->
            if (row.actorId !in REQUIRED_FULL_ISSUER_PUBLICATIONS) {
                throw SelectedCatalogueRefused(SelectedCatalogueRefusal.EXTRA_ACTOR_LEAF)
            }
        }
        val published = onlineActorLeaves.map { it.keyId to it.publicationPurpose } +
            issuerPublications.map { it.keyId to it.publicationPurpose }
        if (published.map { it.first }.toSet().size != published.size) {
            throw SelectedCatalogueRefused(SelectedCatalogueRefusal.CROSS_ACTOR_REUSE)
        }
        published.forEach { (keyId, _) ->
            val definition = staticById[keyId] ?: throw SelectedCatalogueRefused(SelectedCatalogueRefusal.UNKNOWN_BOUND_KEY)
            if (definition.keyId in parentStaticKeys.map { it.keyId }) {
                throw SelectedCatalogueRefused(SelectedCatalogueRefusal.E2E_SIGNER_ON_FULL_ACTOR)
            }
        }
        onlineActorLeaves.forEach { leaf ->
            if (leaf.chainKind != PublicationChainKind.X509_UNDER_PUBLISHED_ROOT ||
                staticById[leaf.issuerRootLogicalKeyId]?.keyClass != KeyClass.SYNTHETIC_CA_P256
            ) {
                throw SelectedCatalogueRefused(SelectedCatalogueRefusal.UNPUBLISHED_ROOT_REFERENCE)
            }
        }
        issuerPublications.forEach { row ->
            // The accepted demo-membership issuer chain is the signed trust-projection
            // key history bound by CTR-031, so it requires no additional trust anchor.
            // A row that claims an X.509 chain must name an already published root.
            when (row.chainKind) {
                PublicationChainKind.SIGNED_TRUST_PROJECTION_KEY_HISTORY ->
                    if (row.issuerRootLogicalKeyId != "NONE") {
                        throw SelectedCatalogueRefused(SelectedCatalogueRefusal.UNPUBLISHED_ROOT_REFERENCE)
                    }
                PublicationChainKind.X509_UNDER_PUBLISHED_ROOT ->
                    if (staticById[row.issuerRootLogicalKeyId]?.keyClass != KeyClass.SYNTHETIC_CA_P256) {
                        throw SelectedCatalogueRefused(SelectedCatalogueRefusal.UNPUBLISHED_ROOT_REFERENCE)
                    }
            }
        }
    }

    companion object {
        const val PARENT_STATIC_KEY_COUNT: Int = 45
        const val PARENT_TRUST_ROOT_COUNT: Int = 9

        /** Exactly the seven BGOW-001.81 key rows the FULL selection adds, each in its own domain. */
        val REQUIRED_FULL_KEY_ADDITIONS: List<String> = listOf(
            "membership-credential-signer",
            "membership-status-signer",
            "provider-status-signer",
            "browser-intermediary-request-signer",
            "membership-rp-a-request-signer",
            "membership-rp-b-request-signer",
            "payment-rp-request-signer",
        )

        /** Exactly the four FULL online RP request-object/JAR signing actors. */
        val REQUIRED_FULL_ONLINE_ACTORS: List<String> = listOf(
            "RP-SYN-BROWSER-INTERMEDIARY",
            "RP-SYN-DEMO-MEMBERSHIP-A",
            "RP-SYN-DEMO-MEMBERSHIP-B",
            "RP-SYN-TS12-PAYMENT",
        )

        /** Exactly the FULL issuer and status signer publications. */
        val REQUIRED_FULL_ISSUER_PUBLICATIONS: List<String> = listOf(
            "ISS-SYN-DEMO-MEMBERSHIP",
            "ISS-SYN-DEMO-MEMBERSHIP-STATUS",
            "ISS-SYN-PROVIDER-STATUS",
        )

        private val SELECTED_FULL_OWNERS: Set<String> =
            setOf("ADP-SCA", "SVC-ATTEST", "SVC-RPREG", "SVC-STATUS", "SVC-VERIFIER")

        private val KNOWN_SERVICE_OWNERS: Set<String> = setOf(
            "ADP-INCIDENT-NOTIF", "ADP-RP-ACCESS-CA", "ADP-SCA", "ADP-SUPPORT",
            "OPS-EVIDENCE", "OPS-IAM", "OPS-KEYS", "OPS-OBS", "OPS-PLATFORM",
            "PKG-TESTKIT", "SVC-ATTEST", "SVC-INCIDENT", "SVC-PID", "SVC-RPREG",
            "SVC-STATUS", "SVC-TLOG", "SVC-TRUST", "SVC-VAL", "SVC-VERIFIER",
            "SVC-WIT", "SVC-WP",
        )

        /**
         * The broker unit's loader: the catalogue of exactly the explicitly selected profile from the
         * image's catalogue directory. An E2E selection reads `catalogue.json` only; a FULL selection
         * adds `catalogue-full-v1.json`. The running broker never calls the one-argument [load].
         */
        fun loadSelected(directory: Path, profileId: String?): KeyCatalogue =
            load(directory.resolve("catalogue.json"), KeySelection.fromProfileId(profileId))

        /** Parent E2E catalogue for tests and tools; it is not a broker default and no broker path calls it. */
        fun load(path: Path): KeyCatalogue = load(path, KeySelection.SYNTHETIC_E2E_V1)

        fun load(
            path: Path,
            selection: KeySelection,
            deltaPath: Path = path.resolveSibling("catalogue-full-v1.json"),
        ): KeyCatalogue {
            val root = StrictJson.parse(Files.readAllBytes(path)).objectValue()
            val staticKeys = root.members.getValue("key_catalog").arrayValue().values.map { value ->
                val row = value.objectValue()
                StaticKeyDefinition(
                    row.string("key_id"),
                    row.string("purpose"),
                    KeyClass.fromWire(row.string("key_class")),
                    row.string("service_owner"),
                    row.string("domain"),
                )
            }
            val patterns = root.members.getValue("symmetric_and_ephemeral_catalog").arrayValue().values.map { value ->
                val row = value.objectValue()
                val domains = when {
                    "domain" in row.members -> setOf(row.string("domain"))
                    "domains" in row.members -> row.members.getValue("domains").arrayValue().values.map { it.stringValue() }.toSet()
                    else -> emptySet()
                }
                PatternKeyDefinition(
                    row.string("key_id_pattern"),
                    row.string("purpose"),
                    KeyClass.fromWire(row.string("key_class")),
                    row.string("service_owner"),
                    domains,
                    row.members.filterKeys { it !in setOf("key_id_pattern", "purpose", "key_class", "service_owner", "domain", "domains") },
                )
            }
            val bindingRow = root.members.getValue("supply_chain_binding").objectValue()
            val binding = ArtefactBinding(
                bindingRow.string("artefact_id"),
                bindingRow.string("key_id"),
                bindingRow.string("operation"),
            )
            val negatives = root.members.getValue("negative_oracles").arrayValue().values.map { it.stringValue() }
            if (selection == KeySelection.SYNTHETIC_E2E_V1) {
                return KeyCatalogue(
                    selection, staticKeys, patterns, binding, negatives,
                    listOf(binding), emptyList(), emptyList(), emptyList(),
                )
            }
            val delta = StrictJson.parse(Files.readAllBytes(deltaPath)).objectValue()
            if (delta.string("profile_id") != selection.profileId ||
                delta.string("execution_overlay") != selection.executionOverlay ||
                delta.string("parent_profile_id") != KeySelection.SYNTHETIC_E2E_V1.profileId ||
                delta.string("parent_execution_overlay") != KeySelection.SYNTHETIC_E2E_V1.executionOverlay
            ) {
                throw SelectedCatalogueRefused(SelectedCatalogueRefusal.WRONG_DELTA_PROFILE)
            }
            val additions = delta.rows("key_catalog_additions").map { row ->
                StaticKeyDefinition(
                    row.string("key_id"),
                    row.string("purpose"),
                    KeyClass.fromWire(row.string("key_class")),
                    row.string("service_owner"),
                    row.string("domain"),
                )
            }
            val bindings = listOf(binding) + delta.rows("artefact_binding_additions").map { row ->
                ArtefactBinding(row.string("artefact_id"), row.string("key_id"), row.string("operation"))
            }
            val leaves = delta.rows("online_rp_actor_leaves").map { row ->
                OnlineActorLeaf(
                    row.string("actor_id"),
                    row.string("rp_id"),
                    row.string("key_id"),
                    row.string("dns_authority"),
                    row.string("trust_domain_id"),
                    row.string("issuer_root_logical_key_id"),
                    row.string("publication_purpose"),
                    PublicationChainKind.fromWire(row.string("chain_kind")),
                )
            }
            val publications = delta.rows("issuer_publications").map { row ->
                IssuerPublication(
                    row.string("actor_id"),
                    row.string("key_id"),
                    row.string("dns_authority"),
                    row.string("publication_purpose"),
                    PublicationChainKind.fromWire(row.string("chain_kind")),
                    row.string("issuer_root_logical_key_id"),
                )
            }
            val roots = delta.members.getValue("published_trust_root_additions").arrayValue().values
                .map { it.stringValue() }
            if (staticKeys.size != PARENT_STATIC_KEY_COUNT) {
                throw SelectedCatalogueRefused(SelectedCatalogueRefusal.PARENT_ROW_MUTATED)
            }
            return KeyCatalogue(
                selection,
                staticKeys + additions,
                patterns,
                binding,
                negatives + delta.members.getValue("negative_oracle_additions").arrayValue().values.map { it.stringValue() },
                bindings,
                leaves,
                publications,
                roots,
            )
        }

        private fun JsonObject.string(name: String): String = members.getValue(name).stringValue()

        private fun JsonObject.rows(name: String): List<JsonObject> =
            members.getValue(name).arrayValue().values.map { it.objectValue() }
    }
}
