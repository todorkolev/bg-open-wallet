package bg.openwallet.services.catalogue

import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.time.Instant

enum class ApprovalRole { MAKER, CHECKER }
data class ApprovalPrincipal(val id: String, val scope: String, val role: ApprovalRole, val key: ECPublicKey)

class DetachedApproval(val principal: String, val expiresAt: Instant, signature: ByteArray) {
    private val storedSignature = signature.copyOf()
    internal fun signature() = storedSignature.copyOf()
}

/** Verify approved commands using independently configured public keys and registrar roles. */
class FourEyes(private val scope: String, principals: Collection<ApprovalPrincipal>) {
    private val principals = principals.associateBy(ApprovalPrincipal::id)

    init {
        require(this.principals.size == principals.size && opaqueId.matches(scope))
        require(principals.all { opaqueId.matches(it.id) && it.key.params.curve.field.fieldSize == 256 })
    }

    fun verify(
        commandDigest: String, maker: DetachedApproval, checker: DetachedApproval, now: Instant,
    ) {
        if (!hexDigest.matches(commandDigest) || maker.principal == checker.principal) {
            refuse(CatalogueReason.APPROVAL_REQUIRED)
        }
        val makerKey = verifyOne(commandDigest, maker, ApprovalRole.MAKER, now)
        val checkerKey = verifyOne(commandDigest, checker, ApprovalRole.CHECKER, now)
        if (makerKey.encoded.contentEquals(checkerKey.encoded)) refuse(CatalogueReason.APPROVAL_REQUIRED)
    }

    fun verifyMaker(commandDigest: String, maker: DetachedApproval, now: Instant) {
        verifyOne(commandDigest, maker, ApprovalRole.MAKER, now)
    }

    private fun verifyOne(
        digest: String, approval: DetachedApproval, role: ApprovalRole, now: Instant,
    ): ECPublicKey {
        val principal = principals[approval.principal] ?: refuse(CatalogueReason.APPROVAL_REQUIRED)
        if (principal.role != role || principal.scope != scope || now >= approval.expiresAt ||
            approval.expiresAt > now.plusSeconds(900)) refuse(CatalogueReason.APPROVAL_REQUIRED)
        val valid = try {
            hexDigest.matches(digest) && Signature.getInstance("SHA256withECDSAinP1363Format").run {
                initVerify(principal.key)
                update(signingInput(scope, role, principal.id, digest, approval.expiresAt))
                verify(approval.signature())
            }
        } catch (_: java.security.GeneralSecurityException) {
            false
        }
        if (!valid) refuse(CatalogueReason.APPROVAL_REQUIRED)
        return principal.key
    }

    companion object {
        fun signingInput(scope: String, role: ApprovalRole, principal: String, digest: String, expiresAt: Instant) =
            "BGOW_FOUR_EYES_V1\n$scope\n${role.name}\n$principal\n$digest\n$expiresAt".toByteArray(Charsets.US_ASCII)
    }
}
