package bg.openwallet.synthetic.wallet.gateway

import bg.openwallet.androidwallet.DisclosureMinimizer
import bg.openwallet.synthetic.wallet.zkp.PredicateProofDetails
import bg.openwallet.androidwallet.MigrationChoice
import bg.openwallet.androidwallet.MigrationImportResult
import bg.openwallet.androidwallet.MigrationOwnerLock
import bg.openwallet.androidwallet.WalletOwnedMdocEngagement
import java.io.InputStream

internal interface FullFlowGateway {
    suspend fun issuerCatalogue(): List<FullIssuer>
    suspend fun pendingMembership(issuer: FullIssuer): List<MembershipProgress> = emptyList()
    suspend fun startMembership(issuer: FullIssuer, mode: MembershipMode): MembershipProgress
    suspend fun finishMembership(reference: String): MembershipProgress
    suspend fun startPeerHolder(): WalletOwnedMdocEngagement
    suspend fun authorizePeerHolder(qrUri: String, trust: PeerTrust, consent: Boolean): Boolean
    suspend fun verifyPeer(envelope: ByteArray): Boolean
    suspend fun startAgePredicate(): PredicateRequest
    suspend fun finishAgePredicate(requestId: String, consent: Boolean): PredicateProofDetails?
    suspend fun startPayment(type: PaymentType, scenario: PaymentScenario): PaymentReview
    suspend fun authorizePayment(
        review: PaymentReview, possession: Boolean, pin: CharArray, unsignedConfirmed: Boolean,
    ): PaymentAuthorization
    suspend fun confirmPaymentWithDevice(
        review: PaymentReview, authKind: PaymentDeviceAuthKind, unsignedConfirmed: Boolean,
    ): PaymentAuthorization
    suspend fun acceptPayment(response: PaymentAuthorization, status: PaymentStatus)
    suspend fun cancelPayment(reviewId: String)
    suspend fun configurePaymentPin(currentPin: CharArray?, newPin: CharArray)
    suspend fun beginSecondUnit(): String
    suspend fun enrollSecondUnit(challenge: String, recoveryVerified: Boolean, clonedKeyId: String? = null)
    suspend fun migrationDocuments(): List<MigrationDocument>
    suspend fun authorizeMigration(choices: Map<String, MigrationChoice>): String
    suspend fun exportMigration(token: String, passphrase: CharArray): MigrationPacket
    suspend fun importMigration(input: InputStream, ownerLock: MigrationOwnerLock, passphrase: CharArray): MigrationImportResult
    suspend fun clearFullSession()
}

internal enum class FullIssue {
    ACTIVATION_REQUIRED, CROSS_BORDER_ISSUANCE_BLOCKED, INVALID_ISSUANCE_MODE, REQUEST_EXPIRED,
    PEER_UNTRUSTED, PEER_REVOKED, PEER_REPLAY, INVALID_ENGAGEMENT, PEER_QUOTA_EXCEEDED,
    AGE_REQUIRED, PREDICATE_REPLAY, PREDICATE_UNAVAILABLE, PREDICATE_PROOF_FAILED, PREDICATE_REISSUE_REQUIRED,
    INVALID_REQUEST_SIGNATURE, INVALID_PAYMENT_REQUEST,
    ALTERED_PAYMENT, DUPLICATE_JTI, MISSING_FACTOR, PIN_LOCKED, INVALID_PIN, UNSIGNED_CONFIRMATION_REQUIRED,
    PSP_STATUS_UNAVAILABLE, MAX_UNITS_EXCEEDED, KEY_CLONING_FORBIDDEN, RECOVERY_REQUIRED,
    REAUTH_REQUIRED, MIGRATION_UNREADABLE, MIGRATION_UNSUPPORTED, MIGRATION_TOO_LARGE,
}

internal class FullRefusal(val issue: FullIssue) : IllegalStateException(issue.name)

internal fun requireFull(condition: Boolean, issue: FullIssue) {
    if (!condition) throw FullRefusal(issue)
}

internal data class FullIssuer(
    val id: String,
    val authority: String,
    val country: String,
    val issuerName: String,
    val uiId: String = id,
)

internal enum class MembershipMode { IMMEDIATE, DEFERRED, BATCH, REISSUE }
internal data class MembershipProgress(val reference: String, val pending: Boolean, val count: Int)
internal enum class PeerTrust { CURRENT, UNTRUSTED, REVOKED }
internal data class PredicateRequest(val id: String, val expires: Long)
internal const val AGE_PREDICATE = "AgeAtLeast18V1"
internal const val AGE_PREDICATE_CLAIM = "age_at_least_18_v1"
internal const val AGE_PROFILE = "bg.openwallet.zkp.age-over-18.mdoc"
internal const val AGE_TYPE = DisclosureMinimizer.AGE_DOCUMENT_TYPE

internal enum class PaymentType(val urn: String) {
    PAYMENT("urn:eudi:sca:payment:1"),
    LOGIN_RISK("urn:eudi:sca:login_risk_transaction:1"),
    ACCOUNT_ACCESS("urn:eudi:sca:account_access:1"),
    E_MANDATE("urn:eudi:sca:emandate:1"),
}
internal enum class PaymentScenario { SIGNED, UNSIGNED, INVALID_SIGNATURE }
internal enum class PaymentStatus { CURRENT, STALE, UNKNOWN }
internal enum class PaymentDeviceAuthKind(val amrValue: String) {
    BIOMETRIC("bio"),
    DEVICE_CREDENTIAL("pin"),
}
internal data class PaymentReview(
    val id: String,
    val type: PaymentType,
    val payload: Map<String, Any>,
    val unsigned: Boolean,
)
internal data class PaymentAuthorization(val response: String)

internal data class WalletUnitSummary(val keyId: String)
internal data class MigrationPreferences(val reminders: Boolean = false)
internal data class MigrationDocument(
    val id: String,
    val kind: CredentialKind,
    val fullTransferAvailable: Boolean,
    val issuerLabel: String? = null,
)
internal data class MigrationPacket(val compact: ByteArray, val ownerLock: MigrationOwnerLock)

internal inline fun <T> validated(issue: FullIssue, block: () -> T): T =
    try {
        block()
    } catch (failure: FullRefusal) {
        throw failure
    } catch (_: Exception) {
        throw FullRefusal(issue)
    }
