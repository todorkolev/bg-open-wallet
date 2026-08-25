package bg.openwallet.androidwallet

enum class PidFormat { PID_MDOC, PID_SD_JWT_VC }
enum class PidCredentialOutcome { SUCCESS, AUTHENTICATED_INVALID_NONCE_NO_SIDE_EFFECTS }
enum class PidTransactionState { TOKEN_READY, MDOC_PENDING, SD_JWT_PENDING, PAIR_PENDING, ACTIVE, TERMINATED }

data class PidAuthorizationTokenTransaction(
    val authorizationRequestId: String,
    val issuanceTransactionId: String,
    val runId: String,
    val authorizationBindingDigest: String,
    val wiaDigest: String,
    val accessTokenDigest: String,
    val ordinaryDpopJkt: String,
    val proofOfAgeFamilyDpopJkt: String,
    val parCount: Int,
    val tokenCount: Int,
    val issuedAt: Long,
    val expiresAt: Long,
)

data class PidCredentialExchange(
    val format: PidFormat,
    val formatOrdinal: Int,
    val configurationId: String,
    val credentialEndpoint: String,
    val targetKeyJkt: String,
    val cNonce: String,
    val kaNonce: String,
    val kaTargetKeyJkt: String,
    val proofNonce: String,
    val proofJwkJkt: String,
    val proofCount: Int,
    val wiaDigest: String,
    val accessTokenDigest: String,
    val credentialDpopJkt: String,
    val credentialDigest: String,
    val credentialCount: Int,
    val usableBeforePairActivation: Boolean,
    val observedAt: Long,
)

data class PidPairActivationReceipt(
    val issuanceTransactionId: String,
    val runId: String,
    val mdocCredentialDigest: String,
    val sdJwtCredentialDigest: String,
    val mdocTargetKeyJkt: String,
    val sdJwtTargetKeyJkt: String,
    val pairBindingDigest: String,
    val receiptDigest: String,
    val activatedAt: Long,
    val expiresAt: Long,
    val gateLiftCount: Int,
)

data class PidClientSnapshot(
    val state: PidTransactionState,
    val parCount: Int,
    val tokenCount: Int,
    val invalidNonceRecoveryCount: Int,
    val pendingCredentialCount: Int,
    val activeCredentialCount: Int,
    val compensationCount: Int,
)

object PidContract {
    const val CONTRACT_ID = "CTR-002"
    const val MAX_INVALID_NONCE_RECOVERIES = 1
    val exactFormatOrder = listOf(PidFormat.PID_MDOC, PidFormat.PID_SD_JWT_VC)
    val configurationByFormat = mapOf(
        PidFormat.PID_MDOC to "pid_mdoc_v1",
        PidFormat.PID_SD_JWT_VC to "pid_sd_jwt_vc_v1",
    )
}

class PidIssuanceClient(private val transaction: PidAuthorizationTokenTransaction) {
    private data class PendingCredential(val exchange: PidCredentialExchange)

    private val pending = mutableListOf<PendingCredential>()
    private var activeReceipt: PidPairActivationReceipt? = null
    private var recoveryCount = 0
    private var compensationCount = 0
    private var recoverySource: PidCredentialExchange? = null
    var state: PidTransactionState = PidTransactionState.TOKEN_READY
        private set

    init {
        requireId128(transaction.authorizationRequestId, "authorization request")
        requireId128(transaction.issuanceTransactionId, "issuance transaction")
        requireId128(transaction.runId, "run_id")
        requireDigest(transaction.authorizationBindingDigest, "authorization binding")
        requireDigest(transaction.wiaDigest, "WIA digest")
        requireDigest(transaction.accessTokenDigest, "access token digest")
        requireChallenge256(transaction.ordinaryDpopJkt, "ordinary DPoP JKT")
        requireChallenge256(transaction.proofOfAgeFamilyDpopJkt, "PoA DPoP JKT")
        require(transaction.ordinaryDpopJkt != transaction.proofOfAgeFamilyDpopJkt) { "one DPoP key cannot serve both roles" }
        require(transaction.parCount == 1 && transaction.tokenCount == 1) { "PID requires one PAR/token transaction" }
        require(transaction.issuedAt < transaction.expiresAt) { "invalid token lifetime" }
        state = PidTransactionState.MDOC_PENDING
    }

    fun submit(exchange: PidCredentialExchange, outcome: PidCredentialOutcome) {
        require(state == PidTransactionState.MDOC_PENDING || state == PidTransactionState.SD_JWT_PENDING) {
            "PID format subflow is not pending"
        }
        val expectedFormat = PidContract.exactFormatOrder[pending.size]
        require(exchange.format == expectedFormat) { "PID format order is mdoc then SD-JWT VC" }
        validateExchange(exchange)
        val source = recoverySource
        if (source != null) {
            require(source.format == exchange.format) { "recovery changed affected format" }
            require(source.targetKeyJkt == exchange.targetKeyJkt) { "recovery changed the still-unissued target key" }
            require(source.cNonce != exchange.cNonce && source.kaNonce != exchange.kaNonce && source.proofNonce != exchange.proofNonce) {
                "invalid_nonce recovery must use fresh nonce-bound material"
            }
            require(source.wiaDigest == exchange.wiaDigest && source.accessTokenDigest == exchange.accessTokenDigest) {
                "invalid_nonce recovery repeated or changed the authorization/token transaction"
            }
        }
        if (outcome == PidCredentialOutcome.AUTHENTICATED_INVALID_NONCE_NO_SIDE_EFFECTS) {
            if (recoveryCount >= PidContract.MAX_INVALID_NONCE_RECOVERIES) {
                terminalizeAndCompensate()
                throw IllegalStateException("second invalid_nonce terminates PID issuance")
            }
            recoveryCount++
            recoverySource = exchange
            return
        }
        recoverySource = null
        pending += PendingCredential(exchange)
        state = if (pending.size == 1) PidTransactionState.SD_JWT_PENDING else PidTransactionState.PAIR_PENDING
    }

    fun activate(receipt: PidPairActivationReceipt, trustedNow: Long): PidPairActivationReceipt {
        require(state == PidTransactionState.PAIR_PENDING || activeReceipt != null) { "complete pending PID pair required" }
        val prior = activeReceipt
        if (prior != null) {
            require(prior == receipt) { "conflicting PID activation replay" }
            return prior
        }
        require(pending.size == 2) { "atomic PID activation requires both formats" }
        val mdoc = pending[0].exchange
        val sdJwt = pending[1].exchange
        require(receipt.issuanceTransactionId == transaction.issuanceTransactionId && receipt.runId == transaction.runId) {
            "PID receipt transaction/run mismatch"
        }
        require(receipt.mdocCredentialDigest == mdoc.credentialDigest &&
            receipt.sdJwtCredentialDigest == sdJwt.credentialDigest &&
            receipt.mdocTargetKeyJkt == mdoc.targetKeyJkt && receipt.sdJwtTargetKeyJkt == sdJwt.targetKeyJkt) {
            "PID receipt pair/key binding mismatch"
        }
        requireDigest(receipt.pairBindingDigest, "pair binding")
        requireDigest(receipt.receiptDigest, "pair receipt")
        require(receipt.gateLiftCount == 1) { "PID pair gate must lift exactly once" }
        require(receipt.activatedAt <= trustedNow && trustedNow < receipt.expiresAt && receipt.expiresAt == receipt.activatedAt + 86_400) {
            "PID pair receipt is expired or has wrong lifetime"
        }
        activeReceipt = receipt
        state = PidTransactionState.ACTIVE
        return receipt
    }

    fun cancelOrCrash() {
        terminalizeAndCompensate()
    }

    fun snapshot(): PidClientSnapshot = PidClientSnapshot(
        state,
        transaction.parCount,
        transaction.tokenCount,
        recoveryCount,
        pending.size,
        if (activeReceipt == null) 0 else 2,
        compensationCount,
    )

    private fun validateExchange(exchange: PidCredentialExchange) {
        require(exchange.formatOrdinal == PidContract.exactFormatOrder.indexOf(exchange.format)) { "wrong PID format ordinal" }
        require(exchange.configurationId == PidContract.configurationByFormat[exchange.format]) { "wrong PID configuration" }
        require(exchange.credentialEndpoint == "https://pid.bg-open-wallet.test/openid4vci/${transaction.runId}/credential") {
            "wrong PID Credential Endpoint"
        }
        requireChallenge256(exchange.targetKeyJkt, "PID target key JKT")
        requireChallenge256(exchange.cNonce, "PID c_nonce")
        require(exchange.kaNonce == exchange.cNonce && exchange.proofNonce == exchange.cNonce) { "KA/proof nonce binding mismatch" }
        require(exchange.kaTargetKeyJkt == exchange.targetKeyJkt && exchange.proofJwkJkt == exchange.targetKeyJkt) {
            "KA/proof target key binding mismatch"
        }
        require(exchange.proofCount == 1 && exchange.credentialCount == 1) { "each PID format requires one proof and one credential" }
        require(exchange.wiaDigest == transaction.wiaDigest && exchange.accessTokenDigest == transaction.accessTokenDigest) {
            "PID WIA/token binding mismatch"
        }
        require(exchange.credentialDpopJkt == transaction.ordinaryDpopJkt) { "PID credential request used wrong DPoP key" }
        requireDigest(exchange.credentialDigest, "PID credential")
        require(!exchange.usableBeforePairActivation) { "individual PID format became usable before pair activation" }
        require(exchange.observedAt in transaction.issuedAt until transaction.expiresAt) { "PID token or WIA expired" }
    }

    private fun terminalizeAndCompensate() {
        if (pending.isNotEmpty()) compensationCount += pending.size
        pending.clear()
        recoverySource = null
        activeReceipt = null
        state = PidTransactionState.TERMINATED
    }
}
