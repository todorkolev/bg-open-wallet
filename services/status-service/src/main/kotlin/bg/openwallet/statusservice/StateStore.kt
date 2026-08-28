package bg.openwallet.statusservice

import java.security.SecureRandom
import java.time.Instant

class StatusStateStore(
    private val repository: R2dbcStatusRepository,
    private val operationSeal: PrivateOperationSeal = PrivateOperationSeal(),
) {
    fun allocate(listId: String, random: SecureRandom, at: Instant): Int {
        operationSeal.requireOpen()
        return repository.allocate(
            listId, generateSequence { random.nextInt(STATUS_ENTRY_COUNT) }.take(STATUS_ENTRY_COUNT * 4).asIterable(), at,
        )
    }
    fun register(association: LifecycleAssociation): LifecycleAssociation {
        operationSeal.requireOpen()
        return repository.register(association)
    }
    fun cascade(association: LifecycleAssociation, at: Instant): CascadeResult {
        operationSeal.requireOpen()
        return repository.cascade(association, at)
    }
}
