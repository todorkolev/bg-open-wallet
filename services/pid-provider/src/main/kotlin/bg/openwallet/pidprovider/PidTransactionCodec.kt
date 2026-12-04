package bg.openwallet.pidprovider

import tools.jackson.databind.node.ObjectNode
import java.time.Instant

data class NonceState(val value: String, val expiresAt: Instant, val used: Boolean = false, val sourceIp: String? = null)
data class Transaction(
    val runId: String,
    val issuanceId: String,
    var wia: String,
    var wiaDigest: String,
    var wiaJkt: String,
    var dpopJkt: String,
    var poaDpopJkt: String,
    val clientId: String,
    var redirectUri: String,
    var stateValue: String,
    var codeChallenge: String,
    var requestUri: String,
    var authorizationCode: String? = null,
    var predecessor: String?,
    var state: PairState,
    var record: CanonicalPidRecord? = null,
    var accessToken: String? = null,
    var accessTokenExpiresAt: Instant? = null,
    var invalidNonceCount: Int = 0,
    var restartTargetJkt: String? = null,
    val issued: MutableMap<PidConfiguration, IssuedCredential> = linkedMapOf(),
    val targetKeys: MutableMap<PidConfiguration, PublicJwk> = linkedMapOf(),
    val usedTargetKeys: MutableSet<String> = mutableSetOf(),
    var activation: ActivationChallenge? = null,
    var receipt: ActivationResult? = null,
    var activationBinding: String? = null,
    var predecessorDisposition: String? = null,
    var statusOutboxCommit: String? = null,
    var revision: Long = 0,
    var poaParProofDigest: String = "",
    var authorizationCodeCommitment: String? = null,
    var reissuanceKind: ReissuanceKind = if (predecessor == null) ReissuanceKind.INITIAL else ReissuanceKind.ORDINARY_REISSUANCE,
    var pairStatus: PairStatus = PairStatus.VALID,
    var statusDecisionCommit: String? = null,
    var poaFamilyState: PoaFamilyState = PoaFamilyState.INACTIVE,
    var poaCurrentRefreshTokenSha256: String? = null,
    var poaPreviousRefreshTokenSha256: String? = null,
    var poaRefreshAbsoluteExpiry: Instant? = null,
    var poaEpoch: Long = 0,
    var poaRotationBinding: String? = null,
    var poaRotationResponse: ExactBytes? = null,
    var poaAccessToken: String? = null,
    var poaAccessTokenSha256: String? = null,
    var poaAccessTokenExpiresAt: Instant? = null,
    var poaEpochWiaDigest: String? = null,
    var poaEpochWiaExpiresAt: Instant? = null,
    var poaEpochKaExpiresAt: Instant? = null,
    var poaGrantBinding: String? = null,
    var poaGrantResponse: ExactBytes? = null,
    var poaGrantExpiresAt: Instant? = null,
    var poaGrantJti: String? = null,
    var poaAgeOver18: PredicateValue? = null,
    var poaPredicateValidUntil: Instant? = null,
    var poaPredicateEvidenceBinding: String? = null,
    var poaCleanupCommandDigest: String? = null,
    var poaCleanupReceiptDigest: String? = null,
    val poaUsedTargetKeys: MutableSet<String> = mutableSetOf(),
    val poaUsedWiaDigests: MutableSet<String> = mutableSetOf(),
    val credentialKaDigests: MutableSet<String> = mutableSetOf(),
    val poaKaDigests: MutableSet<String> = mutableSetOf(),
    val poaMaterialDigests: MutableSet<String> = mutableSetOf(),
    var poaConsentDecisionDigest: String? = null,
    var browserConsentChallengeDigest: String? = null,
    var browserConsentSecretDigest: String? = null,
    var browserConsentRevision: Long? = null,
    var unitInvalidationEvidenceDigest: String? = null,
    var requestUriExpiresAt: Instant? = null,
    var authorizationCodeExpiresAt: Instant? = null,
    val batchIssuedFormats: MutableSet<PidConfiguration> = mutableSetOf(),
    /** B-C2: the single extended scope of an mDL/EHIC authorization; null for the canonical PID pair. */
    var grantedScope: String? = null,
    var epochTerminalizationDigest: String? = null,
    var epochTerminalizedAt: Instant? = null,
    var poaRestartPending: Boolean = false,
    var poaRestartActive: Boolean = false,
    var poaRestartExhaustedAt: Instant? = null,
) {
    fun deepCopy(): Transaction = fromNode(toNode())

    internal fun rejectIssuance() {
        issued.clear()
        targetKeys.clear()
        usedTargetKeys.clear()
        credentialKaDigests.clear()
        restartTargetJkt = null
        state = PairState.REJECTED
    }

    internal fun hasActivePoaAuthorization(): Boolean =
        state == PairState.ACTIVE && pairStatus == PairStatus.VALID && poaFamilyState == PoaFamilyState.ACTIVE

    internal fun revokePoaAuthorization() {
        if (poaFamilyState != PoaFamilyState.REVOKED_PENDING_CLEANUP) poaFamilyState = PoaFamilyState.REVOKED
        clearPoaEpoch()
    }

    internal fun clearPoaEpoch() {
        poaAccessToken = null
        poaRotationResponse = null
        // The same lookup is needed to finish or recover the separately committed cleanup outcome.
        if (poaCleanupCommandDigest == null || poaGrantJti != null) {
            poaAccessTokenSha256 = null
            poaGrantBinding = null
            poaGrantResponse = null
            poaGrantExpiresAt = null
            poaGrantJti = null
        }
    }

    fun toNode(): ObjectNode {
        val node = JSON.createObjectNode().put("runId", runId).put("issuanceId", issuanceId).put("wia", wia)
            .put("wiaDigest", wiaDigest).put("wiaJkt", wiaJkt).put("dpopJkt", dpopJkt).put("poaDpopJkt", poaDpopJkt)
            .put("clientId", clientId).put("redirectUri", redirectUri).put("stateValue", stateValue)
            .put("codeChallenge", codeChallenge).put("requestUri", requestUri).put("state", state.name)
            .put("revision", revision)
            .put("invalidNonceCount", invalidNonceCount)
            .put("poaParProofDigest", poaParProofDigest)
            .put("reissuanceKind", reissuanceKind.name).put("pairStatus", pairStatus.name)
            .put("poaFamilyState", poaFamilyState.name).put("poaEpoch", poaEpoch)
        fun optional(name: String, value: String?) { if (value == null) node.putNull(name) else node.put(name, value) }
        optional("authorizationCode", authorizationCode); optional("predecessor", predecessor); optional("accessToken", accessToken)
        optional("authorizationCodeCommitment", authorizationCodeCommitment)
        optional("statusDecisionCommit", statusDecisionCommit)
        optional("poaCurrentRefreshTokenSha256", poaCurrentRefreshTokenSha256)
        optional("poaPreviousRefreshTokenSha256", poaPreviousRefreshTokenSha256)
        optional("poaRotationBinding", poaRotationBinding); optional("poaAccessToken", poaAccessToken)
        optional("poaAccessTokenSha256", poaAccessTokenSha256)
        optional("poaEpochWiaDigest", poaEpochWiaDigest); optional("poaGrantBinding", poaGrantBinding)
        optional("poaGrantJti", poaGrantJti); optional("poaCleanupCommandDigest", poaCleanupCommandDigest)
        optional("poaAgeOver18", poaAgeOver18?.name)
        optional("poaPredicateEvidenceBinding", poaPredicateEvidenceBinding)
        optional("poaCleanupReceiptDigest", poaCleanupReceiptDigest)
        optional("poaConsentDecisionDigest", poaConsentDecisionDigest)
        optional("browserConsentChallengeDigest", browserConsentChallengeDigest)
        optional("browserConsentSecretDigest", browserConsentSecretDigest)
        browserConsentRevision?.let { node.put("browserConsentRevision", it) }
        optional("unitInvalidationEvidenceDigest", unitInvalidationEvidenceDigest)
        optional("restartTargetJkt", restartTargetJkt); optional("activationBinding", activationBinding)
        optional("predecessorDisposition", predecessorDisposition); optional("statusOutboxCommit", statusOutboxCommit)
        // Absent for every canonical PID saga, so their stored encoding is unchanged.
        epochTerminalizationDigest?.let { node.put("epochTerminalizationDigest", it) }
        epochTerminalizedAt?.let { node.put("epochTerminalizedAt", it.toString()) }
        if (poaRestartPending) node.put("poaRestartPending", true)
        if (poaRestartActive) node.put("poaRestartActive", true)
        poaRestartExhaustedAt?.let { node.put("poaRestartExhaustedAt", it.toString()) }
        grantedScope?.let { node.put("grantedScope", it) }
        requestUriExpiresAt?.let { node.put("requestUriExpiresAt", it.toString()) }
        authorizationCodeExpiresAt?.let { node.put("authorizationCodeExpiresAt", it.toString()) }
        accessTokenExpiresAt?.let { node.put("accessTokenExpiresAt", it.toString()) }
        poaRefreshAbsoluteExpiry?.let { node.put("poaRefreshAbsoluteExpiry", it.toString()) }
        poaAccessTokenExpiresAt?.let { node.put("poaAccessTokenExpiresAt", it.toString()) }
        poaEpochWiaExpiresAt?.let { node.put("poaEpochWiaExpiresAt", it.toString()) }
        poaEpochKaExpiresAt?.let { node.put("poaEpochKaExpiresAt", it.toString()) }
        poaGrantExpiresAt?.let { node.put("poaGrantExpiresAt", it.toString()) }
        poaPredicateValidUntil?.let { node.put("poaPredicateValidUntil", it.toString()) }
        poaRotationResponse?.let { node.put("poaRotationResponse", B64.encodeToString(it.bytes())) }
        poaGrantResponse?.let { node.put("poaGrantResponse", B64.encodeToString(it.bytes())) }
        record?.let { source ->
            val recordNode = JSON.createObjectNode().put("sourceId", source.sourceId).put("retrievedAt", source.retrievedAt.toString())
                .put("validFrom", source.validFrom.toString()).put("validUntil", source.validUntil.toString()).put("matchResult", source.matchResult)
            if (source.credentialValidUntil != source.validUntil) {
                recordNode.put("credentialValidUntil", source.credentialValidUntil.toString())
            }
            val claims = JSON.createObjectNode()
            source.claims.forEach { (key, value) -> when (value) {
                is ByteArray -> claims.put(key, B64.encodeToString(value.copyOf()))
                else -> claims.set(key, JSON.valueToTree(value))
            } }
            recordNode.set("claims", claims); recordNode.set("provenance", JSON.valueToTree(source.provenance))
            node.set("record", recordNode)
        }
        val issuedNode = JSON.createObjectNode()
        issued.forEach { (configuration, credential) -> issuedNode.set(configuration.name, JSON.createObjectNode()
            .put("targetJkt", credential.targetJkt).put("idx", credential.status.idx).put("uri", credential.status.uri)
            .put("encoded", B64.encodeToString(credential.encoded.bytes()))) }
        node.set("issued", issuedNode)
        val targetNode = JSON.createObjectNode(); targetKeys.forEach { (configuration, key) -> targetNode.set(configuration.name, key.canonicalNode()) }
        node.set("targetKeys", targetNode); node.set("usedTargetKeys", JSON.valueToTree(usedTargetKeys.toList()))
        node.set("poaUsedTargetKeys", JSON.valueToTree(poaUsedTargetKeys.toList()))
        node.set("poaUsedWiaDigests", JSON.valueToTree(poaUsedWiaDigests.toList()))
        node.set("credentialKaDigests", JSON.valueToTree(credentialKaDigests.toList()))
        node.set("poaKaDigests", JSON.valueToTree(poaKaDigests.toList()))
        node.set("poaMaterialDigests", JSON.valueToTree(poaMaterialDigests.toList()))
        node.set("batchIssuedFormats", JSON.valueToTree(batchIssuedFormats.map { it.name }))
        activation?.let { node.set("activation", JSON.createObjectNode().put("requestId", it.requestId).put("challenge", it.challenge)
            .put("orderedPairDigest", it.orderedPairDigest).put("expiresAt", it.expiresAt.toString())) }
        receipt?.let { node.set("receipt", JSON.createObjectNode().put("receipt", it.receipt).put("activatedAt", it.activatedAt.toString())
            .put("expiresAt", it.expiresAt.toString()).put("idempotent", it.idempotent)) }
        return node
    }

    companion object {
        fun fromNode(node: tools.jackson.databind.JsonNode): Transaction {
            fun text(name: String): String = node[name].asString()
            fun optional(name: String): String? = node[name]?.takeUnless { it.isNull }?.asString()
            val record = node["record"]?.let { source ->
                val claims = linkedMapOf<String, Any>()
                source["claims"].properties().forEach { (name, value) -> claims[name] = when (name) {
                    "portrait" -> B64D.decode(value.asString()).copyOf()
                    "nationality" -> (0 until value.size()).map { index -> value[index].asString() }
                    "birth_place" -> value.properties().asSequence().associate { it.key to it.value.asString() }
                    else -> value.asString()
                } }
                val provenance = source["provenance"].properties().asSequence().associate { row ->
                    row.key to row.value.properties().asSequence().associate { it.key to it.value.asString() }
                }
                CanonicalPidRecord(source["sourceId"].asString(), Instant.parse(source["retrievedAt"].asString()),
                    Instant.parse(source["validFrom"].asString()), Instant.parse(source["validUntil"].asString()),
                    source["matchResult"].asString(), claims, provenance,
                    source["credentialValidUntil"]?.takeUnless { it.isNull }?.let { Instant.parse(it.asString()) })
            }
            val transaction = Transaction(text("runId"), text("issuanceId"), text("wia"), text("wiaDigest"), text("wiaJkt"),
                text("dpopJkt"), text("poaDpopJkt"), text("clientId"), text("redirectUri"), text("stateValue"), text("codeChallenge"),
                text("requestUri"), optional("authorizationCode"), optional("predecessor"), PairState.valueOf(text("state")), record,
                optional("accessToken"), optional("accessTokenExpiresAt")?.let(Instant::parse), node["invalidNonceCount"].asInt(),
                optional("restartTargetJkt"), revision = node["revision"]?.longValue() ?: 0,
                poaParProofDigest = optional("poaParProofDigest") ?: "",
                authorizationCodeCommitment = optional("authorizationCodeCommitment"),
                reissuanceKind = optional("reissuanceKind")?.let(ReissuanceKind::valueOf)
                    ?: if (optional("predecessor") == null) ReissuanceKind.INITIAL else ReissuanceKind.ORDINARY_REISSUANCE,
                pairStatus = optional("pairStatus")?.let(PairStatus::valueOf) ?: PairStatus.VALID,
                statusDecisionCommit = optional("statusDecisionCommit"),
                poaFamilyState = optional("poaFamilyState")?.let(PoaFamilyState::valueOf) ?: PoaFamilyState.INACTIVE,
                poaCurrentRefreshTokenSha256 = optional("poaCurrentRefreshTokenSha256"),
                poaPreviousRefreshTokenSha256 = optional("poaPreviousRefreshTokenSha256"),
                poaRefreshAbsoluteExpiry = optional("poaRefreshAbsoluteExpiry")?.let(Instant::parse),
                poaEpoch = node["poaEpoch"]?.longValue() ?: 0,
                poaRotationBinding = optional("poaRotationBinding"),
                poaRotationResponse = optional("poaRotationResponse")?.let { ExactBytes(B64D.decode(it)) },
                poaAccessToken = optional("poaAccessToken"),
                poaAccessTokenSha256 = optional("poaAccessTokenSha256"),
                poaAccessTokenExpiresAt = optional("poaAccessTokenExpiresAt")?.let(Instant::parse),
                poaEpochWiaDigest = optional("poaEpochWiaDigest"),
                poaEpochWiaExpiresAt = optional("poaEpochWiaExpiresAt")?.let(Instant::parse),
                poaEpochKaExpiresAt = optional("poaEpochKaExpiresAt")?.let(Instant::parse),
                poaGrantBinding = optional("poaGrantBinding"),
                poaGrantResponse = optional("poaGrantResponse")?.let { ExactBytes(B64D.decode(it)) },
                poaGrantExpiresAt = optional("poaGrantExpiresAt")?.let(Instant::parse),
                poaGrantJti = optional("poaGrantJti"),
                poaAgeOver18 = optional("poaAgeOver18")?.let(PredicateValue::valueOf),
                poaPredicateValidUntil = optional("poaPredicateValidUntil")?.let(Instant::parse),
                poaPredicateEvidenceBinding = optional("poaPredicateEvidenceBinding"),
                poaCleanupCommandDigest = optional("poaCleanupCommandDigest"),
                poaCleanupReceiptDigest = optional("poaCleanupReceiptDigest"),
                poaConsentDecisionDigest = optional("poaConsentDecisionDigest"),
                browserConsentChallengeDigest = optional("browserConsentChallengeDigest"),
                browserConsentSecretDigest = optional("browserConsentSecretDigest"),
                browserConsentRevision = node["browserConsentRevision"]?.longValue(),
                unitInvalidationEvidenceDigest = optional("unitInvalidationEvidenceDigest"),
                requestUriExpiresAt = optional("requestUriExpiresAt")?.let(Instant::parse),
                authorizationCodeExpiresAt = optional("authorizationCodeExpiresAt")?.let(Instant::parse))
            node["issued"].properties().forEach { (name, value) ->
                val configuration = PidConfiguration.valueOf(name)
                transaction.issued[configuration] = IssuedCredential(configuration, value["targetJkt"].asString(),
                    StatusReference(value["idx"].asInt(), value["uri"].asString()), CredentialBytes(B64D.decode(value["encoded"].asString())))
            }
            node["targetKeys"].properties().forEach { (name, value) -> transaction.targetKeys[PidConfiguration.valueOf(name)] = PublicJwk.from(value) }
            node["usedTargetKeys"].forEach { transaction.usedTargetKeys.add(it.asString()) }
            node["poaUsedTargetKeys"]?.forEach { transaction.poaUsedTargetKeys.add(it.asString()) }
            node["poaUsedWiaDigests"]?.forEach { transaction.poaUsedWiaDigests.add(it.asString()) }
            node["credentialKaDigests"]?.forEach { transaction.credentialKaDigests.add(it.asString()) }
            node["poaKaDigests"]?.forEach { transaction.poaKaDigests.add(it.asString()) }
            node["poaMaterialDigests"]?.forEach { transaction.poaMaterialDigests.add(it.asString()) }
            node["batchIssuedFormats"]?.forEach { transaction.batchIssuedFormats.add(PidConfiguration.valueOf(it.asString())) }
            node["activation"]?.let { transaction.activation = ActivationChallenge(it["requestId"].asString(), it["challenge"].asString(), it["orderedPairDigest"].asString(), Instant.parse(it["expiresAt"].asString())) }
            node["receipt"]?.let { transaction.receipt = ActivationResult(it["receipt"].asString(), Instant.parse(it["activatedAt"].asString()), Instant.parse(it["expiresAt"].asString()), it["idempotent"].asBoolean()) }
            transaction.activationBinding = optional("activationBinding"); transaction.predecessorDisposition = optional("predecessorDisposition")
            transaction.statusOutboxCommit = optional("statusOutboxCommit")
            transaction.grantedScope = optional("grantedScope")
            transaction.epochTerminalizationDigest = optional("epochTerminalizationDigest")
            transaction.epochTerminalizedAt = optional("epochTerminalizedAt")?.let(Instant::parse)
            transaction.poaRestartPending = node["poaRestartPending"]?.takeUnless { it.isNull }?.asBoolean() ?: false
            transaction.poaRestartActive = node["poaRestartActive"]?.takeUnless { it.isNull }?.asBoolean() ?: false
            transaction.poaRestartExhaustedAt = optional("poaRestartExhaustedAt")?.let(Instant::parse)
            return transaction
        }
    }
}
