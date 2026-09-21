package bg.openwallet.trustpublication

import tools.jackson.databind.node.ArrayNode
import tools.jackson.databind.node.ObjectNode

/**
 * SYNTHETIC_FULL_V1 trust publication.
 *
 * The publication is a projection of the already verified run bootstrap: its
 * trust-root set is parsed out of the verified bootstrap bytes and is not an
 * input. A publication therefore cannot introduce, replace or drop a root by
 * construction - the hazard is removed rather than detected - and every
 * published chain must resolve inside the inherited nine-root trust set.
 */
enum class PublicationRefusal {
    WRONG_ACTOR,
    WRONG_PURPOSE,
    WRONG_NAMESPACE,
    UNTRUSTED_CHAIN,
    UNPUBLISHED_LEAF,
    WRONG_TRUST_DOMAIN,
    DUPLICATE_PUBLICATION,
    UNVERIFIED_ISSUER_KEY,
}

class PublicationRefused(val reason: PublicationRefusal) : RuntimeException(reason.name)

enum class PublishedChainKind { X509_UNDER_PUBLISHED_ROOT, SIGNED_TRUST_PROJECTION_KEY_HISTORY }

/** One trust root as published by the verified run bootstrap. */
data class PublishedTrustRoot(
    val trustDomainId: String,
    val rootArtifactId: String,
    val rootLogicalKeyId: String,
    val rootDerSha256: String,
    val purposes: List<String>,
)

/** One FULL leaf or issuer key offered for publication. */
data class PublicationRequest(
    val actorId: String,
    val logicalKeyId: String,
    val purpose: String,
    val namespace: String,
    val chainKind: PublishedChainKind,
    val trustDomainId: String?,
    val leafDerSha256: String?,
)

/** One accepted publication row. */
data class PublishedEntry(
    val actorId: String,
    val logicalKeyId: String,
    val purpose: String,
    val namespace: String,
    val chainKind: PublishedChainKind,
    val trustDomainId: String?,
    val leafDerSha256: String?,
    val rootLogicalKeyId: String?,
)

class FullTrustPublication(
    private val profile: CanonicalTrustProfile,
    bootstrap: VerifiedBootstrap,
    requests: List<PublicationRequest>,
) {
    /** Exactly the roots the verified bootstrap published; never an input of this service. */
    val roots: List<PublishedTrustRoot> = parseRoots(bootstrap)

    private val verifiedKeyPurposes: Map<String, String> = parseKeyHistory(bootstrap)

    val entries: List<PublishedEntry> = requests.map(::admit)

    private val byActor: Map<String, PublishedEntry> = entries.associateBy { it.actorId }

    init {
        require(roots.size == profile.rootCardinality) { "publication must project the verified root cardinality" }
        require(roots.map { it.trustDomainId } == profile.activeTrustDomainIds) { "publication root set drift" }
        if (byActor.size != entries.size ||
            entries.map { it.logicalKeyId }.toSet().size != entries.size
        ) {
            throw PublicationRefused(PublicationRefusal.DUPLICATE_PUBLICATION)
        }
    }

    fun entry(actorId: String): PublishedEntry? = byActor[actorId]

    /**
     * Gate an online request before it is accepted. Every rejection here happens
     * before a request object is consumed, not after a business decision.
     */
    fun admitOnlineRequest(actorId: String, logicalKeyId: String, purpose: String, leafDerSha256: String) {
        val entry = byActor[actorId] ?: throw PublicationRefused(PublicationRefusal.WRONG_ACTOR)
        if (entry.logicalKeyId != logicalKeyId) throw PublicationRefused(PublicationRefusal.WRONG_ACTOR)
        if (entry.purpose != purpose) throw PublicationRefused(PublicationRefusal.WRONG_PURPOSE)
        if (entry.chainKind != PublishedChainKind.X509_UNDER_PUBLISHED_ROOT) {
            throw PublicationRefused(PublicationRefusal.UNTRUSTED_CHAIN)
        }
        if (entry.leafDerSha256 != leafDerSha256) throw PublicationRefused(PublicationRefusal.UNPUBLISHED_LEAF)
        val root = roots.singleOrNull { it.trustDomainId == entry.trustDomainId }
            ?: throw PublicationRefused(PublicationRefusal.UNTRUSTED_CHAIN)
        if (root.rootLogicalKeyId != entry.rootLogicalKeyId) throw PublicationRefused(PublicationRefusal.UNTRUSTED_CHAIN)
    }

    /** Canonical publication output. The root rows are copied from the verified bootstrap. */
    fun publishedBytes(): ByteArray {
        val document = JSON.createObjectNode()
            .put("schema_version", 1)
            .put("profile_id", profile.profileId)
            .put("execution_overlay", profile.executionOverlay)
        val rootArray = JSON.createArrayNode()
        roots.forEach { root ->
            rootArray.add(
                JSON.createObjectNode()
                    .put("trust_domain_id", root.trustDomainId)
                    .put("root_artifact_id", root.rootArtifactId)
                    .put("root_logical_key_id", root.rootLogicalKeyId)
                    .put("root_der_sha256", root.rootDerSha256),
            )
        }
        val entryArray = JSON.createArrayNode()
        entries.sortedBy { it.actorId }.forEach { entry ->
            entryArray.add(
                JSON.createObjectNode()
                    .put("actor_id", entry.actorId)
                    .put("logical_key_id", entry.logicalKeyId)
                    .put("purpose", entry.purpose)
                    .put("namespace", entry.namespace)
                    .put("chain_kind", entry.chainKind.name)
                    .put("trust_domain_id", entry.trustDomainId ?: "NONE")
                    .put("leaf_der_sha256", entry.leafDerSha256 ?: "NONE")
                    .put("root_logical_key_id", entry.rootLogicalKeyId ?: "NONE"),
            )
        }
        document.set("trust_roots", rootArray)
        document.set("published_entries", entryArray)
        return Jcs.encode(document)
    }

    private fun admit(request: PublicationRequest): PublishedEntry = when (request.chainKind) {
        PublishedChainKind.X509_UNDER_PUBLISHED_ROOT -> {
            val domain = request.trustDomainId ?: throw PublicationRefused(PublicationRefusal.WRONG_TRUST_DOMAIN)
            val root = roots.singleOrNull { it.trustDomainId == domain }
                ?: throw PublicationRefused(PublicationRefusal.WRONG_TRUST_DOMAIN)
            if (request.purpose !in root.purposes) throw PublicationRefused(PublicationRefusal.WRONG_PURPOSE)
            val digest = request.leafDerSha256?.takeIf { it.matches(Regex("^[0-9a-f]{64}$")) }
                ?: throw PublicationRefused(PublicationRefusal.UNPUBLISHED_LEAF)
            PublishedEntry(
                request.actorId, request.logicalKeyId, request.purpose, request.namespace,
                request.chainKind, domain, digest, root.rootLogicalKeyId,
            )
        }
        PublishedChainKind.SIGNED_TRUST_PROJECTION_KEY_HISTORY -> {
            // The accepted issuer chain is the verified signed key history. The
            // publication may not invent it: the key and its purpose are read
            // from the verified bootstrap bytes, never from the caller's row.
            val verified = verifiedKeyPurposes[request.logicalKeyId]
                ?: throw PublicationRefused(PublicationRefusal.UNVERIFIED_ISSUER_KEY)
            if (verified != request.purpose) throw PublicationRefused(PublicationRefusal.WRONG_PURPOSE)
            if (request.trustDomainId != null || request.leafDerSha256 != null) {
                throw PublicationRefused(PublicationRefusal.UNTRUSTED_CHAIN)
            }
            PublishedEntry(
                request.actorId, request.logicalKeyId, request.purpose, request.namespace,
                request.chainKind, null, null, null,
            )
        }
    }

    private fun parseRoots(bootstrap: VerifiedBootstrap): List<PublishedTrustRoot> {
        val array = JSON.readTree(bootstrap.trustRoots.bytes()) as? ArrayNode
            ?: throw TrustRefusal(RefusalCode.BOOTSTRAP_INVALID)
        return (0 until array.size()).map { index ->
            val row = array[index] as? ObjectNode ?: throw TrustRefusal(RefusalCode.BOOTSTRAP_INVALID)
            val purposes = row["purposes"] as? ArrayNode ?: throw TrustRefusal(RefusalCode.BOOTSTRAP_INVALID)
            PublishedTrustRoot(
                row.text("trust_domain_id"),
                row.text("root_artifact_id"),
                row.text("root_logical_key_id"),
                row.text("root_der_sha256"),
                (0 until purposes.size()).map { purposes[it].asString() },
            )
        }
    }

    private fun parseKeyHistory(bootstrap: VerifiedBootstrap): Map<String, String> {
        val array = JSON.readTree(bootstrap.keyHistory.bytes()) as? ArrayNode
            ?: throw TrustRefusal(RefusalCode.BOOTSTRAP_INVALID)
        return (0 until array.size()).mapNotNull { index ->
            val row = array[index] as? ObjectNode ?: throw TrustRefusal(RefusalCode.BOOTSTRAP_INVALID)
            if (row.text("state") != "CURRENT") null else row.text("logical_key_id") to row.text("purpose")
        }.toMap()
    }
}
