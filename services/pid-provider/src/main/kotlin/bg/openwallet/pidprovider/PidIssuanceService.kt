package bg.openwallet.pidprovider

import tools.jackson.databind.node.ObjectNode
import tools.jackson.databind.node.StringNode
import java.security.KeyPair
import java.security.SecureRandom
import java.security.InvalidKeyException
import java.security.SignatureException
import java.security.cert.CertificateFactory
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.time.Clock
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneOffset
import java.util.Date

data class ParCommand(
    val runId: String,
    val issuanceId: String,
    val endpoint: String,
    val wia: String,
    val wiaPop: String,
    val dpopJkt: String,
    val poaDpopJkt: String,
    val poaDpopProof: String,
    val scopes: List<String>,
    val clientId: String = CanonicalPidProfile.clientId,
    val codeChallenge: String = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    val codeChallengeMethod: String = "S256",
    val redirectUri: String = CanonicalPidProfile.androidRedirectUri,
    val responseType: String = "code",
    val stateValue: String = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
)
data class TokenCommand(
    val runId: String, val code: String, val endpoint: String, val wia: String, val wiaPop: String, val dpop: String,
    val codeVerifier: String, val clientId: String = CanonicalPidProfile.clientId,
    val redirectUri: String = CanonicalPidProfile.androidRedirectUri, val grantType: String = "authorization_code",
    val poaDpopProof: String = "",
)
data class CredentialCommand(
    val runId: String,
    val issuanceId: String,
    val endpoint: String,
    val accessToken: String,
    val dpop: String,
    val configurations: List<String>,
    val proof: String,
)
data class ActivationChallenge(val requestId: String, val challenge: String, val orderedPairDigest: String, val expiresAt: Instant)
data class ActivationCommand(val runId: String, val issuanceId: String, val endpoint: String, val idempotencyKey: String, val proofs: List<String>)
data class FlowMetrics(val par: Int, val token: Int, val nonce: Int, val mdocCredential: Int, val sdJwtCredential: Int)
data class ParResult(val issuanceId: String, val requestUri: String)

data class NonceState(val value: String, val expiresAt: Instant, val used: Boolean = false)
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
    var poaRotationReplayUntil: Instant? = null,
    var poaAccessToken: String? = null,
    var poaAccessTokenSha256: String? = null,
    var poaAccessTokenExpiresAt: Instant? = null,
    var poaEpochWiaDigest: String? = null,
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
    var unitInvalidationEvidenceDigest: String? = null,
) {
    fun deepCopy(): Transaction = fromNode(toNode())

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
        optional("unitInvalidationEvidenceDigest", unitInvalidationEvidenceDigest)
        optional("restartTargetJkt", restartTargetJkt); optional("activationBinding", activationBinding)
        optional("predecessorDisposition", predecessorDisposition); optional("statusOutboxCommit", statusOutboxCommit)
        accessTokenExpiresAt?.let { node.put("accessTokenExpiresAt", it.toString()) }
        poaRefreshAbsoluteExpiry?.let { node.put("poaRefreshAbsoluteExpiry", it.toString()) }
        poaRotationReplayUntil?.let { node.put("poaRotationReplayUntil", it.toString()) }
        poaAccessTokenExpiresAt?.let { node.put("poaAccessTokenExpiresAt", it.toString()) }
        poaEpochKaExpiresAt?.let { node.put("poaEpochKaExpiresAt", it.toString()) }
        poaGrantExpiresAt?.let { node.put("poaGrantExpiresAt", it.toString()) }
        poaPredicateValidUntil?.let { node.put("poaPredicateValidUntil", it.toString()) }
        poaRotationResponse?.let { node.put("poaRotationResponse", B64.encodeToString(it.bytes())) }
        poaGrantResponse?.let { node.put("poaGrantResponse", B64.encodeToString(it.bytes())) }
        record?.let { source ->
            val recordNode = JSON.createObjectNode().put("sourceId", source.sourceId).put("retrievedAt", source.retrievedAt.toString())
                .put("validFrom", source.validFrom.toString()).put("validUntil", source.validUntil.toString()).put("matchResult", source.matchResult)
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
                    source["matchResult"].asString(), claims, provenance)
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
                poaRotationReplayUntil = optional("poaRotationReplayUntil")?.let(Instant::parse),
                poaAccessToken = optional("poaAccessToken"),
                poaAccessTokenSha256 = optional("poaAccessTokenSha256"),
                poaAccessTokenExpiresAt = optional("poaAccessTokenExpiresAt")?.let(Instant::parse),
                poaEpochWiaDigest = optional("poaEpochWiaDigest"),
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
                unitInvalidationEvidenceDigest = optional("unitInvalidationEvidenceDigest"))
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
            node["activation"]?.let { transaction.activation = ActivationChallenge(it["requestId"].asString(), it["challenge"].asString(), it["orderedPairDigest"].asString(), Instant.parse(it["expiresAt"].asString())) }
            node["receipt"]?.let { transaction.receipt = ActivationResult(it["receipt"].asString(), Instant.parse(it["activatedAt"].asString()), Instant.parse(it["expiresAt"].asString()), it["idempotent"].asBoolean()) }
            transaction.activationBinding = optional("activationBinding"); transaction.predecessorDisposition = optional("predecessorDisposition")
            transaction.statusOutboxCommit = optional("statusOutboxCommit")
            return transaction
        }
    }
}

data class CanonicalPidDecision(
    val record: CanonicalPidRecord,
    val predecessorPairReference: String?,
    val reissuanceKind: ReissuanceKind = if (predecessorPairReference == null) ReissuanceKind.INITIAL else ReissuanceKind.ORDINARY_REISSUANCE,
    val lostUnitStatusCommitReference: String? = null,
    val lostUnitInvalidationProof: String? = null,
)
fun interface CanonicalPidSource { fun exactDecision(issuanceId: String): CanonicalPidDecision }

internal fun deriveAgeOver18(record: CanonicalPidRecord, issuanceInstant: Instant): PredicateValue {
    val birthDate = (record.claims["birth_date"] as? String)?.let { value ->
        runCatching { LocalDate.parse(value) }.getOrNull()
    } ?: return PredicateValue.UNKNOWN
    val issuanceDate = issuanceInstant.atZone(ZoneOffset.UTC).toLocalDate()
    if (birthDate.isAfter(issuanceDate)) return PredicateValue.UNKNOWN
    return if (!birthDate.plusYears(18).isAfter(issuanceDate)) PredicateValue.TRUE else PredicateValue.FALSE
}

data class AttestationProfile(
    val walletVersion: String,
    val walletCertificationUri: String,
    val keyCertificationUri: String,
    val wiaStatusUri: String,
    val kaStatusUri: String,
    val statusExpiresAt: Instant,
    val wiaStatusIndex: Int = 7,
    val kaStatusIndex: Int = 11,
)

class PidIssuanceService(
    private val activeRunId: String,
    private val walletAuthority: java.security.PublicKey,
    private val pidSource: CanonicalPidSource,
    private val mdocIssuer: MdocIssuer,
    private val sdJwtIssuer: SdJwtIssuer,
    private val receiptKey: KeyPair,
    private val clock: Clock,
    private val store: PidStateStore = PidStateStore(MemoryPidPersistence()),
    private val attestationProfile: AttestationProfile = AttestationProfile(
        "synthetic-v1", CanonicalPidProfile.walletCertificationUri,
        CanonicalPidProfile.keyCertificationUri,
        CanonicalPidProfile.statusUri(CanonicalPidProfile.wiaStatusTemplate, activeRunId, "list-1"),
        CanonicalPidProfile.statusUri(CanonicalPidProfile.kaStatusTemplate, activeRunId, "list-1"), Instant.MAX,
    ),
    private val random: SecureRandom = SecureRandom(),
    private val statusIndexRandom: SecureRandom = random,
    private val poaGrantKey: KeyPair = receiptKey,
    private val poaTokenKey: KeyPair = receiptKey,
    private val walletCleanup: WalletCleanup,
    private val consentAuthority: PoaConsentAuthority,
    private val unitInvalidationAuthority: UnitInvalidationAuthority,
    private val poaReleaseDelay: java.time.Duration = java.time.Duration.ofMillis(CanonicalPidProfile.poaReleaseMinimumMillis),
) {
    private var metrics = FlowMetrics(0, 0, 0, 0, 0)

    init {
        val signingKeys = listOf(receiptKey.public, poaGrantKey.public, poaTokenKey.public).map { it.encoded.copyOf() }
        require(signingKeys.indices.all { left -> (left + 1 until signingKeys.size).all { right ->
            !signingKeys[left].contentEquals(signingKeys[right])
        } }) { "PID activation, PoA grant and PoA access-token signers require distinct key material" }
    }

    @Synchronized fun par(command: ParCommand): ParResult {
        requireRun(command.runId)
        if (command.endpoint != oauthEndpoint(command.runId, "par")) throw ProtocolFailure(FailureReason.WRONG_ENDPOINT)
        if (command.scopes != listOf(CanonicalPidProfile.mdoc.scope, CanonicalPidProfile.sdJwt.scope, CanonicalPidProfile.proofOfAgeScope)) throw ProtocolFailure(FailureReason.WRONG_BODY)
        if (command.clientId != CanonicalPidProfile.clientId || command.codeChallengeMethod != "S256" ||
            command.responseType != "code" || command.redirectUri !in setOf(CanonicalPidProfile.androidRedirectUri, CanonicalPidProfile.iosRedirectUri) ||
            !isB64(command.codeChallenge, 32) || !isB64(command.stateValue, 32)) throw ProtocolFailure(FailureReason.WRONG_BODY)
        if (command.dpopJkt == command.poaDpopJkt) throw ProtocolFailure(FailureReason.KEY_REUSE)
        val wia = verifyWia(command.wia, command.runId)
        val popReservation = verifyWiaPop(command.wiaPop, wia.key, command.endpoint)
        val poaProof = verifyPoaDpop(command.poaDpopProof, command.endpoint, command.dpopJkt,
            command.poaDpopJkt, command.runId, command.clientId)
        val digest = sha256Hex(command.wia.toByteArray(Charsets.US_ASCII))
        val requestUri = "urn:ietf:params:oauth:request_uri:${randomB64(32)}"
        val transaction = Transaction(command.runId, command.issuanceId, command.wia,
            digest, wia.key.thumbprint(), command.dpopJkt, command.poaDpopJkt, command.clientId, command.redirectUri, command.stateValue,
            command.codeChallenge, requestUri, null, null, PairState.PROOFING_PENDING,
            poaParProofDigest = poaProof.digest)
        store.createWithWia(transaction, commitPremises(listOf(popReservation, poaProof.reservation), listOf(wia.validUntil)))
        metrics = metrics.copy(par = metrics.par + 1)
        return ParResult(command.issuanceId, requestUri)
    }

    @Synchronized fun authorize(runId: String, requestUri: String, clientId: String, consentDecision: String): Transaction {
        requireRun(runId)
        val transaction = store.findByRequestUri(requestUri) ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        if (transaction.state != PairState.PROOFING_PENDING) throw ProtocolFailure(FailureReason.CONFLICT)
        if (transaction.requestUri != requestUri || transaction.clientId != clientId) throw ProtocolFailure(FailureReason.WRONG_BODY)
        if (transaction.dpopJkt == transaction.poaDpopJkt || transaction.poaParProofDigest.isEmpty()) {
            throw ProtocolFailure(FailureReason.CONFLICT)
        }
        transaction.poaConsentDecisionDigest = consentAuthority.verify(consentDecision, PoaConsentExpectation(
            runId, requestUri, clientId, transaction.dpopJkt, transaction.poaDpopJkt, transaction.poaParProofDigest))
        transaction.authorizationCode = randomB64(32)
        transaction.authorizationCodeCommitment = authorizationCodeCommitment(transaction, transaction.authorizationCode!!)
        transaction.state = PairState.SOURCE_PENDING
        val response = transaction.deepCopy()
        store.save(transaction)
        return response
    }

    @Synchronized fun token(command: TokenCommand): TokenResult {
        requireRun(command.runId)
        if (command.endpoint != oauthEndpoint(command.runId, "token")) throw ProtocolFailure(FailureReason.WRONG_ENDPOINT)
        val transaction = store.findByCode(command.code) ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        if (transaction.state != PairState.SOURCE_PENDING) throw ProtocolFailure(FailureReason.CONFLICT)
        val commitment = transaction.authorizationCodeCommitment ?: throw ProtocolFailure(FailureReason.CONFLICT)
        if (commitment != authorizationCodeCommitment(transaction, command.code)) throw ProtocolFailure(FailureReason.CONFLICT)
        if (command.clientId != transaction.clientId || command.redirectUri != transaction.redirectUri || command.grantType != "authorization_code") throw ProtocolFailure(FailureReason.WRONG_BODY)
        if (command.wia != transaction.wia) throw ProtocolFailure(FailureReason.WRONG_KEY)
        if (sha256B64(command.codeVerifier) != transaction.codeChallenge) throw ProtocolFailure(FailureReason.WRONG_BODY)
        val wia = verifyWia(command.wia, command.runId)
        val popReservation = verifyWiaPop(command.wiaPop, wia.key, command.endpoint)
        val dpopReservation = Jose.verifyDpop(command.dpop, "POST", command.endpoint, clock.instant(), transaction.dpopJkt, null, store::replaySeen)
        if (transaction.poaParProofDigest.isEmpty()) throw ProtocolFailure(FailureReason.CONFLICT)
        val poaDpopReservation = verifyPoaDpop(command.poaDpopProof, command.endpoint, transaction.dpopJkt,
            transaction.poaDpopJkt, transaction.runId, transaction.clientId).reservation
        val issuanceInstant = clock.instant()
        val sourceDecision = pidSource.exactDecision(transaction.issuanceId)
        validateRecord(sourceDecision.record)
        val ageOver18 = deriveAgeOver18(sourceDecision.record, issuanceInstant)
        if ((sourceDecision.predecessorPairReference == null) != (sourceDecision.reissuanceKind == ReissuanceKind.INITIAL)) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
        var lostUnitEvidence: UnitInvalidationEvidence? = null
        val predecessorGuard = sourceDecision.predecessorPairReference?.let { predecessor ->
            val snapshot = store.load(predecessor) ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
            when (sourceDecision.reissuanceKind) {
                ReissuanceKind.ORDINARY_REISSUANCE -> if (snapshot.state != PairState.ACTIVE || snapshot.pairStatus != PairStatus.VALID) {
                    throw ProtocolFailure(FailureReason.WRONG_BODY)
                }
                ReissuanceKind.LOST_UNIT_REPLACEMENT -> {
                    val statusCommit = sourceDecision.lostUnitStatusCommitReference
                        ?: throw ProtocolFailure(FailureReason.PENDING)
                    if (snapshot.state != PairState.REVOKED || snapshot.pairStatus != PairStatus.INVALID ||
                        snapshot.statusDecisionCommit != statusCommit) throw ProtocolFailure(FailureReason.PENDING)
                    val proof = sourceDecision.lostUnitInvalidationProof ?: throw ProtocolFailure(FailureReason.PENDING)
                    lostUnitEvidence = unitInvalidationAuthority.verify(proof, UnitInvalidationExpectation(
                        transaction.runId, predecessor, statusCommit,
                        setOf(snapshot.wiaDigest) + snapshot.poaUsedWiaDigests,
                        snapshot.credentialKaDigests + snapshot.poaKaDigests,
                        snapshot.poaMaterialDigests))
                }
                ReissuanceKind.INITIAL -> throw ProtocolFailure(FailureReason.WRONG_BODY)
            }
            snapshot
        }
        val token = randomB64(32)
        val refreshToken = randomB64(32)
        val expiry = clock.instant().plusSeconds(900)
        transaction.accessToken = token
        transaction.accessTokenExpiresAt = expiry
        transaction.record = sourceDecision.record
        transaction.poaAgeOver18 = ageOver18
        transaction.poaPredicateValidUntil = minOf(sourceDecision.record.validUntil, plannedTeardown())
        transaction.predecessor = sourceDecision.predecessorPairReference
        transaction.reissuanceKind = sourceDecision.reissuanceKind
        transaction.unitInvalidationEvidenceDigest = lostUnitEvidence?.artifactDigest
        transaction.poaFamilyState = PoaFamilyState.INACTIVE
        transaction.poaCurrentRefreshTokenSha256 = sha256Hex(refreshToken.toByteArray(Charsets.US_ASCII))
        transaction.poaUsedWiaDigests.add(transaction.wiaDigest)
        transaction.poaRefreshAbsoluteExpiry = plannedTeardown()
        transaction.state = PairState.READY_TO_ISSUE
        transaction.authorizationCode = null
        store.save(transaction, listOfNotNull(predecessorGuard),
            commitPremises(listOf(popReservation, dpopReservation, poaDpopReservation),
                listOfNotNull(wia.validUntil, lostUnitEvidence?.validUntil)))
        metrics = metrics.copy(token = metrics.token + 1)
        return TokenResult(token, expiry, refreshToken)
    }

    @Synchronized fun nonce(runId: String): NonceResult {
        requireRun(runId)
        val nonce = randomB64(32)
        val expiry = clock.instant().plusSeconds(300)
        store.createNonce(NonceState(nonce, expiry))
        metrics = metrics.copy(nonce = metrics.nonce + 1)
        return NonceResult(nonce, expiry)
    }

    @Synchronized fun credential(command: CredentialCommand): IssuedCredential {
        val transaction = store.findByAccessToken(command.accessToken) ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        val hadCompletedFirstSubflow = transaction.issued.isNotEmpty()
        return try {
            requireRun(command.runId)
            if (command.endpoint != credentialEndpoint(command.runId)) throw ProtocolFailure(FailureReason.WRONG_ENDPOINT)
            if (transaction.issuanceId != command.issuanceId) throw ProtocolFailure(FailureReason.WRONG_BODY)
            if (transaction.state != PairState.READY_TO_ISSUE) throw ProtocolFailure(FailureReason.PENDING)
            val token = transaction.accessToken ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
            if (command.accessToken != token) throw ProtocolFailure(FailureReason.WRONG_ATH)
            if (!clock.instant().isBefore(transaction.accessTokenExpiresAt)) return compensate(transaction, FailureReason.WRONG_TIME)
            val wia = verifyWia(transaction.wia, transaction.runId)
            issueCredential(command, transaction, token, wia)
        } catch (failure: Exception) {
            if (hadCompletedFirstSubflow) {
                val current = store.load(transaction.issuanceId) ?: transaction
                val permittedRestart = failure is ProtocolFailure && failure.reason == FailureReason.INVALID_NONCE &&
                    current.state == PairState.READY_TO_ISSUE && current.invalidNonceCount == 1 && current.issued.isNotEmpty()
                if (!permittedRestart && current.state != PairState.REJECTED) rejectPartial(current)
            }
            throw failure
        }
    }

    @Synchronized fun refreshPoa(command: PoaRefreshCommand): PoaTokenResult {
        requireRun(command.runId)
        if (!clock.instant().isBefore(plannedTeardown())) {
            purgeAtTeardown()
            throw ProtocolFailure(FailureReason.EXPIRED)
        }
        if (command.endpoint != oauthEndpoint(command.runId, "token")) throw ProtocolFailure(FailureReason.WRONG_ENDPOINT)
        if (command.clientId != CanonicalPidProfile.clientId || command.scope != CanonicalPidProfile.proofOfAgeScope) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
        val suppliedDigest = sha256Hex(command.refreshToken.toByteArray(Charsets.US_ASCII))
        val transaction = store.findByPoaRefreshTokenDigest(suppliedDigest) ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        val now = clock.instant()
        val teardown = plannedTeardown()
        val absoluteExpiry = transaction.poaRefreshAbsoluteExpiry ?: throw ProtocolFailure(FailureReason.CONFLICT)
        if (!now.isBefore(teardown) || !now.isBefore(absoluteExpiry) || transaction.poaFamilyState != PoaFamilyState.ACTIVE) {
            throw ProtocolFailure(FailureReason.EXPIRED)
        }
        val wia = verifyWia(command.wia, command.runId)
        val pop = verifyWiaPop(command.wiaPop, wia.key, command.endpoint)
        val dpop = Jose.verifyDpop(command.dpop, "POST", command.endpoint, clock.instant(), transaction.poaDpopJkt, null, store::replaySeen)
        val replay = transaction.poaPreviousRefreshTokenSha256 == suppliedDigest
        val epoch = if (replay) transaction.poaEpoch else transaction.poaEpoch + 1
        val epochWiaDigest = sha256Hex(command.wia.toByteArray(Charsets.US_ASCII))
        val bindingNode = JSON.createObjectNode().put("dpop_jkt", transaction.poaDpopJkt)
            .put("prior_refresh_token_sha256", suppliedDigest).put("profile_id", CanonicalPidProfile.poaProfileId)
            .put("run_id", command.runId).put("server_resolved_epoch_id", epoch)
            .put("wia_sha256", epochWiaDigest)
        val binding = sha256Hex(Jcs.encode(bindingNode))
        if (replay) {
            if (transaction.poaRotationBinding != binding) {
                transaction.poaFamilyState = PoaFamilyState.REVOKED
                transaction.poaAccessToken = null
                transaction.poaRotationResponse = null
                store.save(transaction, premises = commitPremises(listOf(pop, dpop), listOf(wia.validUntil)))
                throw ProtocolFailure(FailureReason.CONFLICT)
            }
            val replayUntil = transaction.poaRotationReplayUntil ?: throw ProtocolFailure(FailureReason.CONFLICT)
            if (!now.isBefore(replayUntil) || transaction.poaEpochKaExpiresAt?.let(now::isBefore) == false) {
                throw ProtocolFailure(FailureReason.EXPIRED)
            }
            val body = transaction.poaRotationResponse ?: throw ProtocolFailure(FailureReason.CONFLICT)
            return PoaTokenResult(checkNotNull(transaction.poaAccessToken), "", checkNotNull(transaction.poaAccessTokenExpiresAt), ExactBytes(body.bytes()))
        }
        if (transaction.poaCurrentRefreshTokenSha256 != suppliedDigest) throw ProtocolFailure(FailureReason.CONFLICT)
        if (epochWiaDigest in transaction.poaUsedWiaDigests) {
            transaction.poaFamilyState = PoaFamilyState.REVOKED
            transaction.poaAccessToken = null
            transaction.poaRotationResponse = null
            store.save(transaction, premises = commitPremises(listOf(pop, dpop), listOf(wia.validUntil)))
            throw ProtocolFailure(FailureReason.WIA_REUSE)
        }
        val successor = randomB64(32)
        val expiresAt = minOf(now.plusSeconds(900), teardown)
        val accessPayload = JSON.createObjectNode().set("aud", JSON.createArrayNode().add("SVC-ATTEST").add("SVC-PID"))
            .set("cnf", JSON.createObjectNode().put("jkt", transaction.poaDpopJkt))
            .put("epoch_id", epoch).put("exp", expiresAt.epochSecond).put("iat", now.epochSecond)
            .put("iss", CanonicalPidProfile.authorizationServerIssuer).put("jti", randomB64(16))
            .put("profile_id", CanonicalPidProfile.poaProfileId).put("run_id", command.runId)
            .put("scope", CanonicalPidProfile.proofOfAgeScope)
        if (accessPayload.propertyNames().toSet() != CanonicalPidProfile.poaAccessTokenClaims) throw ProtocolFailure(FailureReason.WRONG_BODY)
        val accessHeader = JSON.createObjectNode().put("alg", "ES256")
            .put("kid", deriveKeyVersionId(CanonicalPidProfile.poaAccessTokenKeyId, poaTokenKey.public))
            .put("typ", CanonicalPidProfile.poaAccessTokenType)
        val accessToken = Jose.sign(accessHeader, accessPayload, poaTokenKey, CanonicalPidProfile.poaAccessTokenKeyId)
        val responseInner = JSON.writeValueAsBytes(linkedMapOf(
            "access_token" to accessToken,
            "token_type" to "DPoP",
            "expires_in" to java.time.Duration.between(now, expiresAt).seconds,
            "refresh_token" to successor,
            "scope" to CanonicalPidProfile.proofOfAgeScope,
        ))
        val padded = BgowPad.encode(responseInner, CanonicalPidProfile.poaRefreshResponseBytes, random)
        transaction.poaPreviousRefreshTokenSha256 = suppliedDigest
        transaction.poaCurrentRefreshTokenSha256 = sha256Hex(successor.toByteArray(Charsets.US_ASCII))
        transaction.poaEpoch = epoch
        transaction.poaRotationBinding = binding
        transaction.poaRotationResponse = ExactBytes(padded.bytes())
        transaction.poaRotationReplayUntil = minOf(now.plusSeconds(24 * 60 * 60), teardown, absoluteExpiry, wia.validUntil)
        transaction.poaAccessToken = accessToken
        transaction.poaAccessTokenSha256 = sha256Hex(accessToken.toByteArray(Charsets.US_ASCII))
        transaction.poaAccessTokenExpiresAt = expiresAt
        transaction.poaEpochWiaDigest = epochWiaDigest
        transaction.poaUsedWiaDigests.add(epochWiaDigest)
        transaction.poaEpochKaExpiresAt = null
        transaction.poaGrantBinding = null; transaction.poaGrantResponse = null; transaction.poaGrantJti = null
        transaction.poaCleanupCommandDigest = null; transaction.poaCleanupReceiptDigest = null
        store.save(transaction, premises = commitPremises(listOf(pop, dpop), listOf(wia.validUntil, absoluteExpiry, teardown)))
        return PoaTokenResult(accessToken, successor, expiresAt, ExactBytes(padded.bytes()))
    }

    @Synchronized fun grantPoa(command: PoaGrantCommand): PoaGrantResult {
        requireRun(command.runId)
        if (!clock.instant().isBefore(plannedTeardown())) {
            purgeAtTeardown()
            throw ProtocolFailure(FailureReason.EXPIRED)
        }
        if (command.endpoint != poaGrantEndpoint(command.runId)) throw ProtocolFailure(FailureReason.WRONG_ENDPOINT)
        val transaction = store.findByPoaAccessToken(command.accessToken) ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        verifyPoaAccessToken(command.accessToken, transaction)
        val accessExpiry = transaction.poaAccessTokenExpiresAt ?: throw ProtocolFailure(FailureReason.CONFLICT)
        if (!clock.instant().isBefore(accessExpiry) || !clock.instant().isBefore(plannedTeardown())) {
            transaction.poaFamilyState = PoaFamilyState.REVOKED
            transaction.poaAccessToken = null
            transaction.poaRotationResponse = null
            transaction.poaGrantResponse = null
            store.save(transaction)
            throw ProtocolFailure(FailureReason.EXPIRED)
        }
        val dpop = Jose.verifyDpop(command.dpop, "POST", command.endpoint, clock.instant(), transaction.poaDpopJkt,
            command.accessToken, store::replaySeen)
        val request = BgowPad.decodeJcs(command.exactPaddedRequest, CanonicalPidProfile.poaGrantRequestBytes)
        Jose.exact(request, setOf("issuance_request_id", "ka_compact_jwt", "ordered_target_public_keys", "profile_id", "run_id", "wia_compact_jwt"), FailureReason.WRONG_BODY)
        if (request["profile_id"].asString() != CanonicalPidProfile.poaProfileId || request["run_id"].asString() != command.runId ||
            !isB64(request["issuance_request_id"].asString(), 16)) throw ProtocolFailure(FailureReason.WRONG_BODY)
        val wiaCompact = request["wia_compact_jwt"].asString()
        val wia = verifyWia(wiaCompact, command.runId)
        val wiaDigest = sha256Hex(wiaCompact.toByteArray(Charsets.US_ASCII))
        if (wiaDigest != transaction.poaEpochWiaDigest) throw ProtocolFailure(FailureReason.WRONG_KEY)
        val keyNodes = request["ordered_target_public_keys"]
        if (!keyNodes.isArray || keyNodes.size() != 30) throw ProtocolFailure(FailureReason.WRONG_BODY)
        val keys = (0 until keyNodes.size()).map { index ->
            Jose.exact(keyNodes[index] as? ObjectNode ?: throw ProtocolFailure(FailureReason.WRONG_BODY), setOf("crv", "kty", "x", "y"), FailureReason.WRONG_BODY)
            PublicJwk.from(keyNodes[index])
        }
        val keyThumbprints = keys.map(PublicJwk::thumbprint)
        val reservedRoleKeys = setOf(transaction.poaDpopJkt, transaction.dpopJkt, transaction.wiaJkt, wia.key.thumbprint())
        if (keyThumbprints.distinct().size != 30 || keyThumbprints.any { it in reservedRoleKeys }) {
            throw ProtocolFailure(FailureReason.WRONG_KEY)
        }
        val kaCompact = request["ka_compact_jwt"].asString()
        val kaExpiry = verifyPoaKa(kaCompact, command.runId, keys)
        transaction.poaEpochKaExpiresAt = kaExpiry
        transaction.poaRotationReplayUntil = minOf(checkNotNull(transaction.poaRotationReplayUntil), kaExpiry)
        val kaDigest = sha256Hex(kaCompact.toByteArray(Charsets.US_ASCII))
        val keySetDigest = poaTargetKeySetDigest(keys)
        val bindingNode = JSON.createObjectNode().put("issuance_request_id", request["issuance_request_id"].asString())
            .put("ka_sha256", kaDigest).put("ordered_target_key_set_sha256", keySetDigest)
            .put("profile_id", CanonicalPidProfile.poaProfileId).put("run_id", command.runId).put("wia_sha256", wiaDigest)
        val binding = sha256Hex(Jcs.encode(bindingNode))
        if (transaction.poaGrantBinding != null) {
            if (transaction.poaGrantBinding != binding) throw ProtocolFailure(FailureReason.CONFLICT)
            if (transaction.poaFamilyState == PoaFamilyState.REVOKED_PENDING_CLEANUP) {
                return finishPoaCleanup(transaction, request["issuance_request_id"].asString(), wiaDigest, kaDigest)
            }
            val response = transaction.poaGrantResponse ?: throw ProtocolFailure(FailureReason.PENDING)
            val expires = transaction.poaGrantExpiresAt ?: throw ProtocolFailure(FailureReason.CONFLICT)
            if (!clock.instant().isBefore(expires)) throw ProtocolFailure(FailureReason.EXPIRED)
            return PoaGrantResult(ExactBytes(response.bytes()), transaction.poaGrantJti != null)
        }
        if (keyThumbprints.any(transaction.poaUsedTargetKeys::contains)) throw ProtocolFailure(FailureReason.WRONG_KEY)
        if (transaction.poaFamilyState != PoaFamilyState.ACTIVE) throw ProtocolFailure(FailureReason.CONFLICT)
        val predicateValue = transaction.poaAgeOver18 ?: throw ProtocolFailure(FailureReason.CONFLICT)
        val predicateValidUntil = transaction.poaPredicateValidUntil ?: throw ProtocolFailure(FailureReason.CONFLICT)
        if (!clock.instant().isBefore(predicateValidUntil)) throw ProtocolFailure(FailureReason.EXPIRED)
        val predicateEvidenceDigest = localPredicateEvidenceDigest(transaction, predicateValue)
        return run {
            val premises = commitPremises(listOf(dpop), listOf(accessExpiry, wia.validUntil, kaExpiry, predicateValidUntil, plannedTeardown()))
            transaction.poaGrantBinding = binding
            if (predicateValue == PredicateValue.TRUE) {
                val now = clock.instant(); val reference = randomB64(16); val jti = randomB64(16)
                transaction.poaPredicateEvidenceBinding = predicateEvidenceBinding(predicateEvidenceDigest,
                    request["issuance_request_id"].asString(), reference, jti, "GRANTED")
                val payload = JSON.createObjectNode().put("aud", "SVC-ATTEST").put("derivation_reference", reference)
                    .put("domain", CanonicalPidProfile.poaGrantDomain).put("exp", now.plusSeconds(300).epochSecond)
                    .put("iat", now.epochSecond).put("iss", CanonicalPidProfile.authorizationServerIssuer)
                    .put("issuance_request_id", request["issuance_request_id"].asString()).put("jti", jti)
                    .put("ka_sha256", kaDigest).put("ordered_target_key_set_sha256", keySetDigest)
                    .put("predicate", "age_over_18").put("profile_id", CanonicalPidProfile.poaProfileId)
                    .put("run_id", command.runId).put("value", true).put("wia_sha256", wiaDigest)
                if (payload.propertyNames().toSet() != CanonicalPidProfile.poaGrantClaims) {
                    throw ProtocolFailure(FailureReason.WRONG_BODY)
                }
                val header = JSON.createObjectNode().put("alg", "ES256")
                    .put("kid", deriveKeyVersionId(CanonicalPidProfile.poaGrantKeyId, poaGrantKey.public))
                    .put("typ", CanonicalPidProfile.poaGrantType)
                val compact = Jose.sign(header, payload, poaGrantKey, CanonicalPidProfile.poaGrantKeyId)
                val response = BgowPad.encode(Jcs.encode(JSON.createObjectNode().put("derivation_grant", compact)),
                    CanonicalPidProfile.poaGrantResponseBytes, random)
                transaction.poaGrantJti = jti; transaction.poaGrantResponse = ExactBytes(response.bytes())
                transaction.poaUsedTargetKeys.addAll(keyThumbprints)
                transaction.poaKaDigests.add(kaDigest)
                transaction.poaMaterialDigests.add(keySetDigest)
                transaction.poaGrantExpiresAt = now.plusSeconds(300)
                store.save(transaction, premises = premises)
                PoaGrantResult(ExactBytes(response.bytes()), true)
            } else {
                transaction.poaPredicateEvidenceBinding = predicateEvidenceBinding(predicateEvidenceDigest,
                    request["issuance_request_id"].asString(), null, null, "PREDICATE_NOT_SATISFIED")
                val cleanupNode = JSON.createObjectNode().put("issuance_id", transaction.issuanceId).put("ka_sha256", kaDigest)
                    .put("run_id", command.runId).put("wia_sha256", wiaDigest)
                transaction.poaCleanupCommandDigest = sha256Hex(Jcs.encode(cleanupNode))
                transaction.poaFamilyState = PoaFamilyState.REVOKED_PENDING_CLEANUP
                transaction.poaGrantExpiresAt = minOf(clock.instant().plusSeconds(24 * 60 * 60), plannedTeardown())
                store.save(transaction, premises = premises)
                finishPoaCleanup(store.load(transaction.issuanceId) ?: throw ProtocolFailure(FailureReason.CONFLICT),
                    request["issuance_request_id"].asString(), wiaDigest, kaDigest)
            }
        }
    }

    private fun localPredicateEvidenceDigest(transaction: Transaction, value: PredicateValue): String = sha256Hex(Jcs.encode(
        JSON.createObjectNode().put("issuance_id", transaction.issuanceId).put("predicate", "age_over_18")
            .put("profile_id", CanonicalPidProfile.profileId).put("run_id", transaction.runId).put("value", value.name),
    ))

    private fun finishPoaCleanup(transaction: Transaction, requestId: String, wiaDigest: String, kaDigest: String): PoaGrantResult {
        val commandDigest = transaction.poaCleanupCommandDigest ?: throw ProtocolFailure(FailureReason.CONFLICT)
        val receipt = walletCleanup.commit(WalletCleanupCommand(commandDigest, transaction.runId, transaction.issuanceId, wiaDigest, kaDigest))
        if (!receipt.committed || receipt.commandDigest != commandDigest) throw ProtocolFailure(FailureReason.AMBIGUOUS_FAILURE)
        val response = BgowPad.encode(Jcs.encode(JSON.createObjectNode().put("issuance_request_id", requestId)
            .put("outcome", "PREDICATE_NOT_SATISFIED")), CanonicalPidProfile.poaGrantResponseBytes, random)
        transaction.poaCleanupReceiptDigest = sha256Hex(Jcs.encode(JSON.createObjectNode().put("command_digest", receipt.commandDigest).put("committed", true)))
        transaction.poaFamilyState = PoaFamilyState.REVOKED
        transaction.poaAccessToken = null
        transaction.poaRotationResponse = null
        transaction.poaGrantResponse = ExactBytes(response.bytes())
        store.save(transaction, premises = CommitPremises(clock.instant(), transaction.poaGrantExpiresAt))
        return PoaGrantResult(ExactBytes(response.bytes()), false)
    }

    private fun predicateEvidenceBinding(evidenceDigest: String, requestId: String, reference: String?, jti: String?, outcome: String): String {
        val binding = JSON.createObjectNode().put("evidence_sha256", evidenceDigest).put("issuance_request_id", requestId)
            .put("outcome", outcome)
        reference?.let { binding.put("derivation_reference", it) }
        jti?.let { binding.put("jti", it) }
        return sha256Hex(Jcs.encode(binding))
    }

    private fun verifyPoaAccessToken(compact: String, transaction: Transaction) {
        val token = Jose.decodeProjectWire(compact)
        Jose.exact(token.header, setOf("alg", "kid", "typ"), FailureReason.WRONG_HEADER)
        Jose.exact(token.payload, CanonicalPidProfile.poaAccessTokenClaims, FailureReason.WRONG_BODY)
        val expectedKid = deriveKeyVersionId(CanonicalPidProfile.poaAccessTokenKeyId, poaTokenKey.public)
        if (token.header["alg"].asString() != "ES256" || token.header["kid"].asString() != expectedKid ||
            token.header["typ"].asString() != CanonicalPidProfile.poaAccessTokenType) throw ProtocolFailure(FailureReason.SIGNER_REPLACED)
        Jose.verify(token, PublicJwk.fromKey(poaTokenKey.public).publicKey())
        val audience = token.payload["aud"]
        val expiresAt = Instant.ofEpochSecond(token.payload["exp"].longValue())
        val issuedAt = Instant.ofEpochSecond(token.payload["iat"].longValue())
        if (!audience.isArray || (0 until audience.size()).map { audience[it].asString() } != listOf("SVC-ATTEST", "SVC-PID") ||
            token.payload["iss"].asString() != CanonicalPidProfile.authorizationServerIssuer ||
            token.payload["profile_id"].asString() != CanonicalPidProfile.poaProfileId ||
            token.payload["run_id"].asString() != transaction.runId || token.payload["epoch_id"].longValue() != transaction.poaEpoch ||
            token.payload["scope"].asString() != CanonicalPidProfile.proofOfAgeScope ||
            token.payload["cnf"]["jkt"].asString() != transaction.poaDpopJkt || !isB64(token.payload["jti"].asString(), 16) ||
            expiresAt != transaction.poaAccessTokenExpiresAt || issuedAt.isAfter(clock.instant().plusSeconds(5)) ||
            expiresAt.isAfter(issuedAt.plusSeconds(900))) throw ProtocolFailure(FailureReason.WRONG_BODY)
    }

    /**
     * Authenticates a transport-rejected Credential request before applying the same partial-pair
     * compensation as the ordinary service path. An unknown token or invalid DPoP cannot mutate a saga.
     */
    @Synchronized fun rejectCredentialRequest(
        runId: String?,
        endpoint: String,
        method: String,
        accessToken: String,
        dpop: String,
        reason: FailureReason,
    ): Nothing {
        val transaction = store.findByAccessToken(accessToken) ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
        val canonicalEndpoint = credentialEndpoint(transaction.runId)
        try {
            Jose.verifyDpop(dpop, method, endpoint, clock.instant(), transaction.dpopJkt, accessToken, store::replaySeen)
        } catch (failure: ProtocolFailure) {
            if (failure.reason != FailureReason.WRONG_ENDPOINT || endpoint == canonicalEndpoint) throw failure
            Jose.verifyDpop(dpop, method, canonicalEndpoint, clock.instant(), transaction.dpopJkt, accessToken, store::replaySeen)
        }
        val failure = try {
            runId?.let(::requireRun)
            if (endpoint != canonicalEndpoint) throw ProtocolFailure(FailureReason.WRONG_ENDPOINT)
            if (!clock.instant().isBefore(transaction.accessTokenExpiresAt)) throw ProtocolFailure(FailureReason.WRONG_TIME)
            ProtocolFailure(reason)
        } catch (protocol: ProtocolFailure) {
            protocol
        }
        if (transaction.issued.isNotEmpty() && transaction.state != PairState.REJECTED) rejectPartial(transaction)
        throw failure
    }

    private fun issueCredential(
        command: CredentialCommand,
        transaction: Transaction,
        token: String,
        wia: VerifiedWia,
    ): IssuedCredential {
        val dpopReservation = Jose.verifyDpop(command.dpop, "POST", command.endpoint, clock.instant(), transaction.dpopJkt, token, store::replaySeen)
        if (command.configurations.size != 1) throw ProtocolFailure(FailureReason.MIXED_BATCH)
        val configuration = configuration(command.configurations.single())
        val expected = if (transaction.issued.isEmpty()) PidConfiguration.MDOC else PidConfiguration.SD_JWT
        if (configuration != expected) throw ProtocolFailure(FailureReason.WRONG_ORDER)
        val proof = verifyCredentialProof(command.proof, transaction.runId)
        val targetJkt = proof.key.thumbprint()
        if (transaction.restartTargetJkt != null && transaction.restartTargetJkt != targetJkt) throw ProtocolFailure(FailureReason.WRONG_KEY)
        if (targetJkt in transaction.usedTargetKeys ||
            targetJkt == transaction.wiaJkt || targetJkt == transaction.dpopJkt || targetJkt == transaction.poaDpopJkt) {
            return compensate(transaction, FailureReason.KEY_REUSE)
        }
        val artifactDigests = setOf(proof.kaDigest, proof.proofDigest, "KEY:$targetJkt")
        val nonceState = try {
            store.requireCredentialReady(proof.nonce, artifactDigests)
        } catch (failure: ProtocolFailure) {
            if (failure.reason == FailureReason.KEY_REUSE) return compensate(transaction, failure.reason)
            return invalidNonce(transaction, targetJkt, proof.nonce, artifactDigests, dpopReservation)
        }
        if (!clock.instant().isBefore(nonceState.expiresAt)) return invalidNonce(transaction, targetJkt, proof.nonce, artifactDigests, dpopReservation)
        val preCommit = transaction.deepCopy()
        val statusTemplate = if (configuration == PidConfiguration.MDOC) CanonicalPidProfile.mdocStatusTemplate else CanonicalPidProfile.sdJwtStatusTemplate
        var issued: IssuedCredential
        while (true) {
            val statusRef = StatusReference(statusIndexRandom.nextInt(CanonicalPidProfile.statusAllocatableCardinality),
                CanonicalPidProfile.statusUri(statusTemplate, command.runId, "list-1"))
            val encoded = when (configuration) {
                PidConfiguration.MDOC -> mdocIssuer.issue(transaction.record ?: throw ProtocolFailure(FailureReason.WRONG_BODY), proof.key, statusRef, clock.instant())
                PidConfiguration.SD_JWT -> sdJwtIssuer.issue(transaction.record ?: throw ProtocolFailure(FailureReason.WRONG_BODY), proof.key, statusRef, clock.instant())
            }
            issued = IssuedCredential(configuration, targetJkt, statusRef, CredentialBytes(encoded.bytes()))
            transaction.issued[configuration] = issued
            transaction.targetKeys[configuration] = proof.key
            transaction.usedTargetKeys.add(targetJkt)
            transaction.credentialKaDigests.add(proof.kaDigest)
            transaction.restartTargetJkt = null
            if (transaction.issued.size == 2) {
                transaction.state = PairState.ISSUED_PENDING_ACTIVATION
                transaction.activation = ActivationChallenge(randomB64(16), randomB64(32), orderedPairDigest(transaction), clock.instant().plusSeconds(300))
            }
            try {
                if (store.commitCredential(transaction, proof.nonce, artifactDigests,
                        commitPremises(listOf(dpopReservation), listOfNotNull(transaction.accessTokenExpiresAt, wia.validUntil, proof.validUntil)),
                        StatusIndexAllocation(transaction.runId, transaction.issuanceId, configuration, statusRef.idx))) break
                restoreCredentialAttempt(transaction, preCommit)
            } catch (failure: ProtocolFailure) {
                when (failure.reason) {
                    FailureReason.INVALID_NONCE -> return invalidNonce(preCommit, targetJkt, proof.nonce, artifactDigests, dpopReservation)
                    FailureReason.KEY_REUSE, FailureReason.WRONG_TIME -> return compensate(preCommit, failure.reason)
                    else -> throw failure
                }
            }
        }
        metrics = if (configuration == PidConfiguration.MDOC) metrics.copy(mdocCredential = metrics.mdocCredential + 1)
        else metrics.copy(sdJwtCredential = metrics.sdJwtCredential + 1)
        return copyCredential(issued)
    }

    @Synchronized fun activationChallenge(issuanceId: String): ActivationChallenge =
        get(issuanceId).activation?.copy() ?: throw ProtocolFailure(FailureReason.PENDING)

    @Synchronized fun activate(command: ActivationCommand): ActivationResult {
        requireRun(command.runId)
        if (command.endpoint != activationEndpoint(command.runId)) throw ProtocolFailure(FailureReason.WRONG_ENDPOINT)
        if (command.proofs.size != 2) throw ProtocolFailure(FailureReason.PARTIAL_ACTIVATION)
        val transaction = get(command.issuanceId)
        val binding = activationRequestDigest(command)
        val prior = store.receipt(command.idempotencyKey)
        if (transaction.state in setOf(PairState.CREATED, PairState.PROOFING_PENDING, PairState.SOURCE_PENDING, PairState.READY_TO_ISSUE)) {
            throw ProtocolFailure(FailureReason.PENDING)
        }
        if (transaction.state !in setOf(PairState.ISSUED_PENDING_ACTIVATION, PairState.ACTIVE)) throw ProtocolFailure(FailureReason.CONFLICT)
        val challenge = transaction.activation ?: throw ProtocolFailure(FailureReason.PENDING)
        if (!clock.instant().isBefore(challenge.expiresAt)) throw ProtocolFailure(FailureReason.EXPIRED)
        val expectedKeys = listOf(transaction.issued.getValue(PidConfiguration.MDOC).targetJkt,
            transaction.issued.getValue(PidConfiguration.SD_JWT).targetJkt)
        var exactPayload: ByteArray? = null
        command.proofs.forEachIndexed { index, compact ->
            val jws = Jose.decodeProjectWire(compact)
            Jose.exact(jws.header, setOf("alg", "kid", "typ"), FailureReason.WRONG_HEADER)
            if (jws.header["alg"].asString() != "ES256" || jws.header["typ"].asString() != CanonicalPidProfile.activationProofType) throw ProtocolFailure(FailureReason.WRONG_HEADER)
            if (jws.header["kid"].asString() != expectedKeys[index]) throw ProtocolFailure(FailureReason.WRONG_KEY)
            val proofJwk = transaction.targetKeys.getValue(if (index == 0) PidConfiguration.MDOC else PidConfiguration.SD_JWT)
            Jose.verify(jws, proofJwk.publicKey())
            verifyActivationPayload(jws.payload, transaction, challenge)
            val bytes = jws.payloadBytes()
            if (exactPayload?.contentEquals(bytes) == false) throw ProtocolFailure(FailureReason.WRONG_BODY)
            exactPayload = bytes.copyOf()
        }
        if (prior != null) {
            if (prior.issuanceId != transaction.issuanceId || prior.requestDigest != binding) throw ProtocolFailure(FailureReason.CONFLICT)
            if (transaction.activationBinding != binding || transaction.receipt != prior.result) throw ProtocolFailure(FailureReason.CONFLICT)
            if (!clock.instant().isBefore(prior.result.expiresAt)) throw ProtocolFailure(FailureReason.EXPIRED)
            return prior.result.copy(idempotent = true)
        }
        if (transaction.state != PairState.ISSUED_PENDING_ACTIVATION) throw ProtocolFailure(FailureReason.CONFLICT)
        val activatedAt = clock.instant()
        val statusCommit = when (transaction.reissuanceKind) {
            ReissuanceKind.INITIAL -> CanonicalPidProfile.initialStatusOutboxReference
            ReissuanceKind.ORDINARY_REISSUANCE -> randomB64(16)
            ReissuanceKind.LOST_UNIT_REPLACEMENT -> transaction.predecessor?.let(::get)?.statusDecisionCommit
                ?: throw ProtocolFailure(FailureReason.PENDING)
        }
        val predecessorDisposition = if (transaction.predecessor == null) CanonicalPidProfile.initialPredecessorDisposition else "INVALID_BOTH_FORMATS"
        val activationKind = when (transaction.reissuanceKind) {
            ReissuanceKind.INITIAL -> CanonicalPidProfile.initialActivationKind
            ReissuanceKind.ORDINARY_REISSUANCE -> CanonicalPidProfile.ordinaryReissuanceKind
            ReissuanceKind.LOST_UNIT_REPLACEMENT -> CanonicalPidProfile.lostUnitReplacementKind
        }
        val proofDigests = JSON.createArrayNode().add(sha256Hex(command.proofs[0].toByteArray(Charsets.US_ASCII)))
            .add(sha256Hex(command.proofs[1].toByteArray(Charsets.US_ASCII)))
        val receiptPayload = JSON.createObjectNode().put("domain", CanonicalPidProfile.activationReceiptDomain)
            .put("profile_id", CanonicalPidProfile.profileId).put("run_id", command.runId)
            .put("issuance_transaction_id", transaction.issuanceId).put("activation_request_id", challenge.requestId)
            .put("activation_challenge", challenge.challenge).put("activation_kind", activationKind)
            .put("predecessor_pair_reference", transaction.predecessor ?: CanonicalPidProfile.initialStatusOutboxReference)
            .put("ordered_pair_digest", challenge.orderedPairDigest).set("ordered_proof_digests", proofDigests)
            .put("predecessor_disposition", predecessorDisposition)
            .put("predecessor_status_outbox_commit_reference", statusCommit).put("activated_at", activatedAt.toString())
            .put("expires_at", activatedAt.plusSeconds(24 * 60 * 60).toString())
        val receiptHeader = JSON.createObjectNode().put("alg", "ES256")
            .put("kid", deriveKeyVersionId(CanonicalPidProfile.activationReceiptKeyId, receiptKey.public))
            .put("typ", CanonicalPidProfile.activationReceiptType)
        val receipt = Jose.sign(receiptHeader, receiptPayload, receiptKey, CanonicalPidProfile.activationReceiptKeyId)
        val result = ActivationResult(receipt, activatedAt, activatedAt.plusSeconds(24 * 60 * 60), false)
        transaction.receipt = result
        transaction.activationBinding = binding
        transaction.predecessorDisposition = predecessorDisposition
        transaction.statusOutboxCommit = statusCommit
        transaction.state = PairState.ACTIVE
        transaction.pairStatus = PairStatus.VALID
        transaction.poaFamilyState = PoaFamilyState.ACTIVE
        val predecessor = transaction.predecessor?.let { predecessorId ->
            get(predecessorId).also { priorTransaction ->
                when (transaction.reissuanceKind) {
                    ReissuanceKind.ORDINARY_REISSUANCE -> {
                        if (priorTransaction.state != PairState.ACTIVE || priorTransaction.pairStatus != PairStatus.VALID) {
                            throw ProtocolFailure(FailureReason.CONFLICT)
                        }
                        priorTransaction.state = PairState.REVOKED
                        priorTransaction.pairStatus = PairStatus.INVALID
                        priorTransaction.statusDecisionCommit = statusCommit
                        priorTransaction.statusOutboxCommit = statusCommit
                    }
                    ReissuanceKind.LOST_UNIT_REPLACEMENT -> if (priorTransaction.state != PairState.REVOKED ||
                        priorTransaction.pairStatus != PairStatus.INVALID) throw ProtocolFailure(FailureReason.CONFLICT)
                    ReissuanceKind.INITIAL -> throw ProtocolFailure(FailureReason.CONFLICT)
                }
                priorTransaction.poaFamilyState = PoaFamilyState.REVOKED
                priorTransaction.poaAccessToken = null
                priorTransaction.poaRotationResponse = null
            }
        }
        store.activateAtomically(transaction, predecessor, command.idempotencyKey, binding, result,
            CommitPremises(clock.instant(), challenge.expiresAt, PersistenceOutcome.CHALLENGE_EXPIRED))
        return result
    }

    @Synchronized fun ambiguousFailure(issuanceId: String): Nothing = compensate(get(issuanceId), FailureReason.AMBIGUOUS_FAILURE)

    @Synchronized fun view(issuanceId: String): PairView {
        val transaction = get(issuanceId)
        return PairView(transaction.issuanceId, transaction.state, transaction.issued.keys.toSet(),
            transaction.state == PairState.ACTIVE && transaction.pairStatus == PairStatus.VALID,
            transaction.predecessorDisposition, transaction.statusOutboxCommit, transaction.pairStatus, transaction.reissuanceKind)
    }

    @Synchronized fun decideStatus(issuanceId: String, target: PairStatus, commitReference: String): PairView {
        val transaction = get(issuanceId)
        if (transaction.state !in setOf(PairState.ACTIVE, PairState.REVOKED)) throw ProtocolFailure(FailureReason.PENDING)
        if (transaction.pairStatus == PairStatus.INVALID && target != PairStatus.INVALID) throw ProtocolFailure(FailureReason.CONFLICT)
        if (transaction.statusDecisionCommit == commitReference) {
            if (transaction.pairStatus != target) throw ProtocolFailure(FailureReason.CONFLICT)
            return view(issuanceId)
        }
        transaction.pairStatus = target
        transaction.statusDecisionCommit = commitReference
        transaction.statusOutboxCommit = commitReference
        if (target != PairStatus.VALID) {
            transaction.poaFamilyState = PoaFamilyState.REVOKED
            transaction.poaAccessToken = null
            transaction.poaRotationResponse = null
        }
        if (target == PairStatus.INVALID) {
            transaction.state = PairState.REVOKED
        }
        store.commitStatusDecision(transaction, commitReference, target, CommitPremises(clock.instant()))
        return view(issuanceId)
    }

    @Synchronized fun purgeAtTeardown(): Int {
        if (clock.instant().isBefore(plannedTeardown())) return 0
        return store.purgeIdentityMaterial()
    }

    @Synchronized fun metrics(): FlowMetrics = metrics.copy()

    fun activationEndpoint(runId: String): String = "https://pid.bg-open-wallet.test/openid4vci/$runId/pid-pair-activation"
    fun credentialEndpoint(runId: String): String = CanonicalPidProfile.endpoint(CanonicalPidProfile.credentialEndpointTemplate, runId)
    fun nonceEndpoint(runId: String): String = CanonicalPidProfile.endpoint(CanonicalPidProfile.nonceEndpointTemplate, runId)
    fun oauthEndpoint(runId: String, leaf: String): String = when (leaf) {
        "par" -> CanonicalPidProfile.endpoint(CanonicalPidProfile.parEndpointTemplate, runId)
        "authorize" -> CanonicalPidProfile.endpoint(CanonicalPidProfile.authorizationEndpointTemplate, runId)
        "token" -> CanonicalPidProfile.endpoint(CanonicalPidProfile.tokenEndpointTemplate, runId)
        "jwks.json" -> CanonicalPidProfile.endpoint(CanonicalPidProfile.parEndpointTemplate, runId).substringBeforeLast('/') + "/jwks.json"
        else -> throw IllegalArgumentException("unsupported canonical OAuth endpoint: $leaf")
    }
    fun poaGrantEndpoint(runId: String): String = "https://pid.bg-open-wallet.test" +
        CanonicalPidProfile.endpoint(CanonicalPidProfile.poaGrantEndpointTemplate, runId)
    fun poaReleaseDelay(): java.time.Duration = poaReleaseDelay
    fun runId(): String = activeRunId
    fun newTransactionId(): String = randomB64(16)
    fun issuanceIdForToken(accessToken: String): String = store.findByAccessToken(accessToken)?.issuanceId
        ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
    fun issuanceIdForRequestUri(requestUri: String): String = store.findByRequestUri(requestUri)?.issuanceId
        ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
    fun storeView(issuanceId: String): Transaction = get(issuanceId).deepCopy()

    private data class VerifiedWia(val key: PublicJwk, val validUntil: Instant)
    private data class VerifiedPoaDpop(val reservation: ReplayReservation, val digest: String)

    private fun verifyPoaDpop(
        compact: String,
        endpoint: String,
        ordinaryJkt: String,
        dedicatedJkt: String,
        runId: String,
        clientId: String,
    ): VerifiedPoaDpop {
        val jws = Jose.decodeProjectWire(compact)
        Jose.exact(jws.header, setOf("alg", "jwk", "typ"), FailureReason.WRONG_HEADER)
        if (jws.header["alg"].asString() != CanonicalPidProfile.poaDpopAlgorithm ||
            jws.header["typ"].asString() != CanonicalPidProfile.poaDpopProofType) {
            throw ProtocolFailure(FailureReason.WRONG_HEADER)
        }
        val key = try { PublicJwk.from(jws.header["jwk"]) } catch (_: IllegalArgumentException) {
            throw ProtocolFailure(FailureReason.WRONG_HEADER)
        }
        if (key.crv != "P-256" || key.thumbprint() != dedicatedJkt) throw ProtocolFailure(FailureReason.WRONG_JKT)
        Jose.verify(jws, key.publicKey())
        Jose.exact(jws.payload, CanonicalPidProfile.poaDpopPayloadFields, FailureReason.WRONG_BODY)
        if (jws.payload["aud"].asString() != CanonicalPidProfile.authorizationServerIssuer ||
            jws.payload["htm"].asString() != "POST" || jws.payload["htu"].asString() != endpoint) {
            throw ProtocolFailure(FailureReason.WRONG_ENDPOINT)
        }
        if (jws.payload["ordinary_transaction_dpop_jkt"].asString() != ordinaryJkt ||
            jws.payload["proof_of_age_replenishment_dpop_jkt"].asString() != dedicatedJkt) {
            throw ProtocolFailure(FailureReason.WRONG_JKT)
        }
        if (jws.payload["profile_id"].asString() != CanonicalPidProfile.profileId ||
            jws.payload["client_id"].asString() != clientId ||
            jws.payload["scope"].asString() != CanonicalPidProfile.proofOfAgeScope) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
        if (jws.payload["run_id"].asString() != runId) throw ProtocolFailure(FailureReason.WRONG_RUN)
        val issuedAt = Instant.ofEpochSecond(jws.payload["iat"].longValue())
        if (issuedAt.isBefore(clock.instant().minusSeconds(60)) || issuedAt.isAfter(clock.instant().plusSeconds(5))) {
            throw ProtocolFailure(FailureReason.WRONG_TIME)
        }
        val jti = jws.payload["jti"].asString()
        if (!isB64(jti, 16)) throw ProtocolFailure(FailureReason.WRONG_BODY)
        val reservation = ReplayReservation(dedicatedJkt, jti, issuedAt.plusSeconds(60), issuedAt.plusSeconds(65))
        if (store.replaySeen(reservation)) throw ProtocolFailure(FailureReason.REPLAY)
        return VerifiedPoaDpop(reservation, sha256Hex(compact.toByteArray(Charsets.US_ASCII)))
    }

    private fun verifyWia(compact: String, runId: String): VerifiedWia {
        val jws = Jose.decode(compact)
        Jose.exact(jws.header, setOf("alg", "typ", "x5c"), FailureReason.WRONG_HEADER)
        Jose.exact(jws.payload, setOf("client_status", "cnf", "exp", "sub", "wallet_link", "wallet_name", "wallet_solution_certification_information", "wallet_version"), FailureReason.WRONG_BODY)
        if (jws.header["alg"].asString() !in setOf("ES256", "ES384", "ES512") || jws.header["typ"].asString() != CanonicalPidProfile.wiaType) throw ProtocolFailure(FailureReason.WRONG_HEADER)
        Jose.verify(jws, verifyX5c(jws.header))
        if (jws.payload["sub"].asString() != CanonicalPidProfile.clientId) throw ProtocolFailure(FailureReason.WRONG_BODY)
        if (jws.payload["wallet_name"].asString() != CanonicalPidProfile.walletName ||
            jws.payload["wallet_version"].asString() != attestationProfile.walletVersion ||
            jws.payload["wallet_link"].asString() != CanonicalPidProfile.walletLink ||
            jws.payload["wallet_solution_certification_information"].asString() != attestationProfile.walletCertificationUri) throw ProtocolFailure(FailureReason.WRONG_BODY)
        val expires = Instant.ofEpochSecond(jws.payload["exp"].longValue())
        if (!clock.instant().isBefore(expires) || expires.isAfter(clock.instant().plusSeconds(900))) throw ProtocolFailure(FailureReason.WRONG_TIME)
        verifyStatus(jws.payload["client_status"], attestationProfile.wiaStatusUri, { it in 0 until CanonicalPidProfile.statusAllocatableCardinality }, runId)
        Jose.exact(jws.payload["cnf"] as ObjectNode, setOf("jwk"), FailureReason.WRONG_BODY)
        return VerifiedWia(PublicJwk.from(jws.payload["cnf"]["jwk"]), minOf(expires, attestationProfile.statusExpiresAt))
    }

    private fun verifyX5c(header: ObjectNode): java.security.PublicKey {
        val chain = header["x5c"]
        if (!chain.isArray || chain.size() != 1) throw ProtocolFailure(FailureReason.WRONG_HEADER)
        val certificateBytes = try {
            java.util.Base64.getDecoder().decode(chain[0].asString())
        } catch (_: IllegalArgumentException) {
            throw ProtocolFailure(FailureReason.WRONG_KEY)
        }
        val certificate = try {
            CertificateFactory.getInstance("X.509").generateCertificate(certificateBytes.inputStream()) as X509Certificate
        } catch (_: CertificateException) {
            throw ProtocolFailure(FailureReason.WRONG_KEY)
        }
        try {
            certificate.checkValidity(Date.from(clock.instant()))
            certificate.verify(walletAuthority)
        } catch (_: CertificateException) {
            throw ProtocolFailure(FailureReason.WRONG_KEY)
        } catch (_: InvalidKeyException) {
            throw ProtocolFailure(FailureReason.WRONG_KEY)
        } catch (_: SignatureException) {
            throw ProtocolFailure(FailureReason.WRONG_KEY)
        }
        if (certificate.subjectX500Principal == certificate.issuerX500Principal) throw ProtocolFailure(FailureReason.WRONG_KEY)
        return certificate.publicKey
    }

    private fun verifyStatus(node: tools.jackson.databind.JsonNode, expectedUri: String, indexAllowed: (Int) -> Boolean, runId: String) {
        if (!expectedUri.contains("/$runId/")) throw ProtocolFailure(FailureReason.WRONG_RUN)
        Jose.exact(node as ObjectNode, setOf("exp", "status"), FailureReason.WRONG_BODY)
        if (Instant.ofEpochSecond(node["exp"].longValue()) != attestationProfile.statusExpiresAt ||
            !attestationProfile.statusExpiresAt.isAfter(clock.instant().plusSeconds(CanonicalPidProfile.preferredStatusPeriod))) {
            throw ProtocolFailure(FailureReason.WRONG_TIME)
        }
        Jose.exact(node["status"] as ObjectNode, setOf("status_list"), FailureReason.WRONG_BODY)
        val status = node["status"]["status_list"]
        Jose.exact(status as ObjectNode, setOf("idx", "uri"), FailureReason.WRONG_BODY)
        if (!status["uri"].asString().contains("/$runId/")) throw ProtocolFailure(FailureReason.WRONG_RUN)
        if (!indexAllowed(status["idx"].asInt()) || status["uri"].asString() != expectedUri) throw ProtocolFailure(FailureReason.WRONG_BODY)
    }

    private fun verifyKaProfile(payload: ObjectNode, runId: String) {
        val keyStorage = payload["key_storage"]
        val userAuthentication = payload["user_authentication"]
        if (payload["certification"].asString() != attestationProfile.keyCertificationUri ||
            !keyStorage.isArray || keyStorage.size() != 1 || keyStorage[0] !is StringNode ||
            keyStorage[0].asString() != CanonicalPidProfile.keyStorage ||
            !userAuthentication.isArray || userAuthentication.size() != 1 || userAuthentication[0] !is StringNode ||
            userAuthentication[0].asString() != CanonicalPidProfile.userAuthentication) {
            throw ProtocolFailure(FailureReason.WRONG_BODY)
        }
        val issued = Instant.ofEpochSecond(payload["iat"].longValue())
        val expires = Instant.ofEpochSecond(payload["exp"].longValue())
        if (issued.isBefore(clock.instant().minusSeconds(60)) || issued.isAfter(clock.instant().plusSeconds(5)) ||
            !clock.instant().isBefore(expires) || expires.isAfter(issued.plusSeconds(900))) throw ProtocolFailure(FailureReason.WRONG_TIME)
        verifyStatus(payload["key_storage_status"], attestationProfile.kaStatusUri,
            { it in 0 until CanonicalPidProfile.statusAllocatableCardinality }, runId)
    }

    private fun verifyWiaPop(compact: String, jwk: PublicJwk, endpoint: String): ReplayReservation {
        val jws = Jose.decode(compact)
        Jose.exact(jws.header, setOf("alg", "typ"), FailureReason.WRONG_HEADER)
        Jose.exact(jws.payload, setOf("aud", "iat", "iss", "jti"), FailureReason.WRONG_BODY)
        if (jws.header["typ"].asString() != CanonicalPidProfile.wiaPopType || jws.header["alg"].asString() != "ES256") throw ProtocolFailure(FailureReason.WRONG_HEADER)
        if (jws.payload["aud"].asString() != CanonicalPidProfile.authorizationServerIssuer || jws.payload["iss"].asString() != CanonicalPidProfile.clientId) throw ProtocolFailure(FailureReason.WRONG_BODY)
        val iat = Instant.ofEpochSecond(jws.payload["iat"].longValue())
        if (iat.isBefore(clock.instant().minusSeconds(60)) || iat.isAfter(clock.instant().plusSeconds(5))) throw ProtocolFailure(FailureReason.WRONG_TIME)
        Jose.verify(jws, jwk.publicKey())
        val reservation = ReplayReservation(jwk.thumbprint(), "wia:${endpoint}:${jws.payload["jti"].asString()}",
            iat.plusSeconds(60), iat.plusSeconds(65))
        if (store.replaySeen(reservation)) throw ProtocolFailure(FailureReason.REPLAY)
        return reservation
    }

    private data class VerifiedCredentialProof(
        val key: PublicJwk,
        val nonce: String,
        val kaDigest: String,
        val proofDigest: String,
        val validUntil: Instant,
    )
    private fun verifyPoaKa(compact: String, runId: String, keys: List<PublicJwk>): Instant {
        val ka = Jose.decode(compact)
        Jose.exact(ka.header, setOf("alg", "typ", "x5c"), FailureReason.WRONG_HEADER)
        Jose.exact(ka.payload, setOf("attested_keys", "certification", "exp", "iat", "key_storage", "key_storage_status", "nonce", "user_authentication"), FailureReason.WRONG_BODY)
        if (ka.header["alg"].asString() !in setOf("ES256", "ES384", "ES512") || ka.header["typ"].asString() != CanonicalPidProfile.kaType) {
            throw ProtocolFailure(FailureReason.WRONG_HEADER)
        }
        Jose.verify(ka, verifyX5c(ka.header))
        verifyKaProfile(ka.payload, runId)
        val attested = ka.payload["attested_keys"]
        if (!attested.isArray || attested.size() != 30) throw ProtocolFailure(FailureReason.WRONG_KEY)
        (0 until 30).forEach { index ->
            val presented = attested[index] as? ObjectNode ?: throw ProtocolFailure(FailureReason.WRONG_KEY)
            Jose.exact(presented, setOf("crv", "kty", "x", "y"), FailureReason.WRONG_HEADER)
            if (PublicJwk.from(presented) != keys[index]) throw ProtocolFailure(FailureReason.WRONG_KEY)
        }
        if (ka.payload["nonce"].asString().isBlank()) throw ProtocolFailure(FailureReason.WRONG_BODY)
        return minOf(Instant.ofEpochSecond(ka.payload["exp"].longValue()), attestationProfile.statusExpiresAt)
    }

    private fun verifyCredentialProof(compact: String, runId: String): VerifiedCredentialProof {
        val jws = Jose.decode(compact)
        Jose.exact(jws.header, setOf("alg", "jwk", "key_attestation", "typ"), FailureReason.WRONG_HEADER)
        Jose.exact(jws.payload, setOf("aud", "iat", "nonce"), FailureReason.WRONG_BODY)
        if (jws.header["alg"].asString() != "ES256" || jws.header["typ"].asString() != CanonicalPidProfile.credentialProofType) throw ProtocolFailure(FailureReason.WRONG_HEADER)
        if (jws.payload["aud"].asString() != CanonicalPidProfile.credentialIssuer) throw ProtocolFailure(FailureReason.WRONG_ENDPOINT)
        val proofJwk = PublicJwk.from(jws.header["jwk"])
        Jose.verify(jws, proofJwk.publicKey())
        val ka = Jose.decode(jws.header["key_attestation"].asString())
        Jose.exact(ka.header, setOf("alg", "typ", "x5c"), FailureReason.WRONG_HEADER)
        Jose.exact(ka.payload, setOf("attested_keys", "certification", "exp", "iat", "key_storage", "key_storage_status", "nonce", "user_authentication"), FailureReason.WRONG_BODY)
        if (ka.header["alg"].asString() !in setOf("ES256", "ES384", "ES512") || ka.header["typ"].asString() != CanonicalPidProfile.kaType) throw ProtocolFailure(FailureReason.WRONG_HEADER)
        Jose.verify(ka, verifyX5c(ka.header))
        verifyKaProfile(ka.payload, runId)
        if (ka.payload["attested_keys"].size() != 1 || PublicJwk.from(ka.payload["attested_keys"][0]) != proofJwk) throw ProtocolFailure(FailureReason.WRONG_KEY)
        if (ka.payload["nonce"].asString() != jws.payload["nonce"].asString()) throw ProtocolFailure(FailureReason.WRONG_BODY)
        if (Instant.ofEpochSecond(ka.payload["exp"].longValue()).isBefore(clock.instant())) throw ProtocolFailure(FailureReason.WRONG_TIME)
        val iat = Instant.ofEpochSecond(jws.payload["iat"].longValue())
        if (iat.isBefore(clock.instant().minusSeconds(60)) || iat.isAfter(clock.instant().plusSeconds(5))) throw ProtocolFailure(FailureReason.WRONG_TIME)
        return VerifiedCredentialProof(proofJwk, jws.payload["nonce"].asString(),
            sha256Hex(jws.header["key_attestation"].asString().toByteArray(Charsets.US_ASCII)),
            sha256Hex(compact.toByteArray(Charsets.US_ASCII)),
            minOf(Instant.ofEpochSecond(ka.payload["exp"].longValue()), iat.plusSeconds(60), attestationProfile.statusExpiresAt))
    }

    private fun verifyActivationPayload(payload: ObjectNode, transaction: Transaction, challenge: ActivationChallenge) {
        Jose.exact(payload, setOf("activation_kind", "activation_request_id", "activation_challenge", "domain", "issuance_transaction_id", "ordered_pair_digest", "predecessor_pair_reference", "profile_id", "run_id"), FailureReason.WRONG_BODY)
        val expectedKind = when (transaction.reissuanceKind) {
            ReissuanceKind.INITIAL -> CanonicalPidProfile.initialActivationKind
            ReissuanceKind.ORDINARY_REISSUANCE -> CanonicalPidProfile.ordinaryReissuanceKind
            ReissuanceKind.LOST_UNIT_REPLACEMENT -> CanonicalPidProfile.lostUnitReplacementKind
        }
        if (payload["domain"].asString() != CanonicalPidProfile.activationDomain || payload["profile_id"].asString() != CanonicalPidProfile.profileId ||
            payload["run_id"].asString() != transaction.runId || payload["issuance_transaction_id"].asString() != transaction.issuanceId ||
            payload["activation_request_id"].asString() != challenge.requestId || payload["activation_challenge"].asString() != challenge.challenge ||
            payload["activation_kind"].asString() != expectedKind ||
            payload["ordered_pair_digest"].asString() != challenge.orderedPairDigest ||
            payload["predecessor_pair_reference"].asString() != (transaction.predecessor ?: CanonicalPidProfile.initialStatusOutboxReference)) throw ProtocolFailure(FailureReason.WRONG_BODY)
    }

    private fun orderedPairDigest(transaction: Transaction): String {
        val entries = JSON.createArrayNode()
        listOf(PidConfiguration.MDOC, PidConfiguration.SD_JWT).forEach { configuration ->
            val issued = transaction.issued.getValue(configuration)
            entries.add(JSON.createObjectNode().put("credential_configuration", CanonicalPidProfile.orderedCredentialNames[configuration.ordinal])
                .put("credential_digest", sha256Hex(issued.encoded.bytes())).put("wallet_key_thumbprint", issued.targetJkt))
        }
        val root = JSON.createObjectNode().put("domain", CanonicalPidProfile.orderedPairDomain).set("credentials", entries)
        return sha256Hex(Jcs.encode(root))
    }

    private fun activationRequestDigest(command: ActivationCommand): String {
        val proofs = JSON.createArrayNode().also { ordered -> command.proofs.forEach { ordered.add(it) } }
        val aggregate = JSON.createObjectNode()
            .put("domain", CanonicalPidProfile.activationDomain)
            .put("issuance_transaction_id", command.issuanceId)
            .set("proofs", proofs)
            .put("run_id", command.runId)
        return sha256Hex(Jcs.encode(aggregate))
    }

    private fun authorizationCodeCommitment(transaction: Transaction, authorizationCode: String): String {
        val commitment = JSON.createObjectNode()
            .put("authorization_code", authorizationCode)
            .put("ordinary_transaction_dpop_jkt", transaction.dpopJkt)
            .put("proof_of_age_replenishment_dpop_jkt", transaction.poaDpopJkt)
            .put("proof_of_age_replenishment_par_proof_sha256", transaction.poaParProofDigest)
            .put("proof_of_age_replenishment_consent_sha256",
                transaction.poaConsentDecisionDigest ?: throw ProtocolFailure(FailureReason.CONFLICT))
            .put("request_uri", transaction.requestUri)
        return sha256Hex(Jcs.encode(commitment))
    }

    private fun invalidNonce(
        transaction: Transaction,
        targetJkt: String,
        nonce: String,
        artifactDigests: Set<String>,
        replayReservation: ReplayReservation,
    ): Nothing {
        transaction.invalidNonceCount += 1
        if (transaction.invalidNonceCount == 1) {
            transaction.restartTargetJkt = targetJkt
            store.save(transaction, premises = commitPremises(listOf(replayReservation)),
                invalidNoncePremise = InvalidNoncePremise(nonce, artifactDigests))
            throw ProtocolFailure(FailureReason.INVALID_NONCE)
        }
        transaction.issued.clear()
        transaction.targetKeys.clear()
        transaction.usedTargetKeys.clear()
        transaction.credentialKaDigests.clear()
        transaction.restartTargetJkt = null
        transaction.state = PairState.REJECTED
        store.save(transaction, premises = commitPremises(listOf(replayReservation)),
            invalidNoncePremise = InvalidNoncePremise(nonce, artifactDigests))
        throw ProtocolFailure(FailureReason.SECOND_INVALID_NONCE)
    }

    private fun compensate(transaction: Transaction, reason: FailureReason): Nothing {
        rejectPartial(transaction)
        throw ProtocolFailure(reason)
    }

    private fun rejectPartial(transaction: Transaction) {
        transaction.issued.clear()
        transaction.targetKeys.clear()
        transaction.usedTargetKeys.clear()
        transaction.credentialKaDigests.clear()
        transaction.restartTargetJkt = null
        transaction.state = PairState.REJECTED
        store.save(transaction)
    }

    private fun restoreCredentialAttempt(transaction: Transaction, snapshot: Transaction) {
        transaction.issued.clear(); transaction.issued.putAll(snapshot.issued)
        transaction.targetKeys.clear(); transaction.targetKeys.putAll(snapshot.targetKeys)
        transaction.usedTargetKeys.clear(); transaction.usedTargetKeys.addAll(snapshot.usedTargetKeys)
        transaction.credentialKaDigests.clear(); transaction.credentialKaDigests.addAll(snapshot.credentialKaDigests)
        transaction.restartTargetJkt = snapshot.restartTargetJkt
        transaction.activation = snapshot.activation
        transaction.state = snapshot.state
        transaction.revision = snapshot.revision
    }

    private fun configuration(value: String): PidConfiguration = PidConfiguration.entries.find { it.wireId == value }
        ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
    private fun validateRecord(record: CanonicalPidRecord) {
        val required = CanonicalPidProfile.claimMapping.keys
        if (record.matchResult != "EXACT_MATCH" || record.claims.keys != required || record.provenance.keys != required ||
            record.retrievedAt.isAfter(clock.instant()) || record.validFrom.isAfter(clock.instant()) ||
            !clock.instant().isBefore(record.validUntil)) throw ProtocolFailure(FailureReason.WRONG_BODY)
    }
    private fun requireRun(runId: String) {
        if (runId != activeRunId) throw ProtocolFailure(FailureReason.WRONG_RUN)
        if (runId.length != 22 || try { B64D.decode(runId).size != 16 } catch (_: IllegalArgumentException) { true }) throw ProtocolFailure(FailureReason.WRONG_RUN)
    }
    private fun get(issuanceId: String): Transaction = store.load(issuanceId) ?: throw ProtocolFailure(FailureReason.WRONG_BODY)
    private fun randomB64(size: Int): String = B64.encodeToString(ByteArray(size).also(random::nextBytes))
    private fun isB64(value: String, bytes: Int): Boolean = try {
        value.length == (bytes * 8 + 5) / 6 && B64D.decode(value).size == bytes
    } catch (_: IllegalArgumentException) { false }
    private fun commitPremises(
        replayReservations: List<ReplayReservation> = emptyList(),
        expiries: List<Instant> = emptyList(),
    ): CommitPremises {
        val validUntil = (expiries + replayReservations.map { it.validUntil }).minOrNull()
        return CommitPremises(clock.instant(), validUntil, PersistenceOutcome.PREMISE_EXPIRED, replayReservations)
    }
    private fun plannedTeardown(): Instant = attestationProfile.statusExpiresAt.minusSeconds(31L * 24 * 60 * 60)
    private fun copyCredential(value: IssuedCredential): IssuedCredential = value.copy(encoded = CredentialBytes(value.encoded.bytes()))
}
