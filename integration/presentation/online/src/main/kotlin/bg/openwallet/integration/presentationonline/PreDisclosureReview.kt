package bg.openwallet.integration.presentationonline

data class VerifiedRpIdentity(val rpId: String?, val legalNameEn: String?)
data class ReviewPurpose(val intendedUse: String?, val purposeEn: String?)
data class ReviewController(val controllerId: String?, val controllerNameEn: String?)
data class LawfulBasisField(val lawfulBasis: String?, val source: String?)
data class ReviewRecipient(val id: String?, val nameEn: String?)
data class RetentionDeclaration(val rawInput: String?, val result: String?)
data class SyntheticTestMarker(val value: String?, val displayRole: String?)

data class DisclosureReviewAcknowledgement(val policyDigest: String)

/**
 * The eight signed RP-projection elements that must be rendered before a fresh
 * wallet disclosure authorization. The synthetic marker is deliberately a
 * separate display element: it cannot be interpreted as a legal basis.
 */
class PreDisclosureReview(
    val verifiedRpIdentity: VerifiedRpIdentity?,
    val purpose: ReviewPurpose?,
    val exactAttributes: Set<String>,
    val controller: ReviewController?,
    val lawfulBasisField: LawfulBasisField?,
    val recipients: List<ReviewRecipient>,
    val retention: RetentionDeclaration?,
    val syntheticMarker: SyntheticTestMarker?,
    private val policyDigest: String,
) {
    private var acknowledged = false

    fun requireComplete(): PreDisclosureReview {
        val rpIdentity = verifiedRpIdentity
        require(rpIdentity != null && !rpIdentity.rpId.isNullOrBlank() && !rpIdentity.legalNameEn.isNullOrBlank()) {
            "REVIEW_RP_IDENTITY_MISSING"
        }
        val reviewPurpose = purpose
        require(reviewPurpose != null && !reviewPurpose.intendedUse.isNullOrBlank() && !reviewPurpose.purposeEn.isNullOrBlank()) {
            "REVIEW_PURPOSE_MISSING"
        }
        require(exactAttributes.isNotEmpty() && exactAttributes.none(String::isBlank)) { "REVIEW_ATTRIBUTES_MISSING" }
        val reviewController = controller
        require(reviewController != null && !reviewController.controllerId.isNullOrBlank() && !reviewController.controllerNameEn.isNullOrBlank()) {
            "REVIEW_CONTROLLER_MISSING"
        }
        val basisField = lawfulBasisField
        require(basisField != null && !basisField.lawfulBasis.isNullOrBlank() && !basisField.source.isNullOrBlank()) {
            "REVIEW_LAWFUL_BASIS_FIELD_MISSING"
        }
        require(recipients.isNotEmpty() && recipients.all { !it.id.isNullOrBlank() && !it.nameEn.isNullOrBlank() }) {
            "REVIEW_RECIPIENTS_MISSING"
        }
        val retentionDeclaration = retention
        require(retentionDeclaration != null && !retentionDeclaration.rawInput.isNullOrBlank() && !retentionDeclaration.result.isNullOrBlank()) {
            "REVIEW_RETENTION_MISSING"
        }
        require(
            syntheticMarker?.value == "NOT_APPLICABLE_SYNTHETIC" &&
                syntheticMarker.displayRole == "TEST_MARKER_NOT_LEGAL_BASIS",
        ) { "REVIEW_SYNTHETIC_TEST_MARKER_MISSING" }
        require(Regex("^[0-9a-f]{64}$").matches(policyDigest)) { "REVIEW_POLICY_DIGEST_INVALID" }
        return this
    }

    fun acknowledge(disclosureCount: Int): DisclosureReviewAcknowledgement {
        require(disclosureCount == 0) { "DISCLOSURE_PRECEDED_REVIEW" }
        requireComplete()
        acknowledged = true
        return DisclosureReviewAcknowledgement(policyDigest)
    }

    fun requireAcknowledgedBeforeDisclosure(disclosureCount: Int, expectedPolicyDigest: String = policyDigest) {
        require(disclosureCount == 0) { "DISCLOSURE_PRECEDED_REVIEW" }
        require(policyDigest == expectedPolicyDigest) { "REVIEW_POLICY_CHANGED" }
        require(acknowledged) { "PRE_DISCLOSURE_REVIEW_NOT_ACKNOWLEDGED" }
    }
}
