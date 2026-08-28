package bg.openwallet.statusservice

import java.security.SecureRandom
import java.time.Instant

class StatusStateStore(private val repository: R2dbcStatusRepository) {
    fun allocate(listId: String, random: SecureRandom, at: Instant): Int = repository.allocate(
        listId, generateSequence { random.nextInt(STATUS_ENTRY_COUNT) }.take(STATUS_ENTRY_COUNT * 4).asIterable(), at,
    )
    fun register(association: LifecycleAssociation): LifecycleAssociation = repository.register(association)
    fun cascade(association: LifecycleAssociation, at: Instant): CascadeResult = repository.cascade(association, at)
}
