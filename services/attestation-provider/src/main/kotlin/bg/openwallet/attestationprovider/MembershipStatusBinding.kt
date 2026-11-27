package bg.openwallet.attestationprovider

import bg.openwallet.statusservice.MembershipStatus
import java.time.Instant

/** Compose the synthetic issuer with the isolated SVC-STATUS membership allocator. */
class MembershipStatusBinding(private val status: MembershipStatus) : MembershipStatusCounterpart {
    override fun <T> allocate(count: Int, validUntil: Instant, produce: (List<MembershipStatusReference>) -> T): T =
        status.allocate(count, validUntil) { references ->
            produce(references.map { MembershipStatusReference(it.listUri, it.statusIndex) })
        }
}
