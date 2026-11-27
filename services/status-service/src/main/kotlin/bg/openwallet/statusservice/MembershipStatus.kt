package bg.openwallet.statusservice

import java.security.SecureRandom
import java.time.Clock
import java.time.Instant
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit

const val MEMBERSHIP_STATUS_PROFILE = "synthetic-generic-attestation-v1"
private val membershipType = StatusListType.GENERIC_MEMBERSHIP_SD_JWT_VC

private fun membershipUri(runId: String, listId: String): String {
    require(runId.matches(Regex("[A-Za-z0-9_-]{1,96}")) && listId.matches(Regex("[A-Za-z0-9_-]{1,96}")))
    return "https://status.bg-open-wallet.test/membership/$runId/$listId"
}

/** A FULL-only status lane. Assignment, changes and signing have no PoA dependency. */
class MembershipStatus(
    private val clock: Clock,
    private val teardown: Instant,
    runId: String,
    listId: String,
    private val signer: ProjectionSigner,
    private val authority: TrustProjectionAuthority,
    private val random: SecureRandom = SecureRandom(),
) {
    val uri: String = membershipUri(runId, listId)
    private val codec = CompactJwsCodec(signer)
    private var list = StatusList.create(listId, membershipType, random)
    private val expiry = mutableMapOf<Int, Instant>()
    private var published: PublishedStatusList? = null

    init { require(signer.logicalKeyId == membershipType.logicalSigner) }

    @Synchronized
    fun <T> allocate(count: Int, validUntil: Instant, produce: (List<StatusReference>) -> T): T {
        val now = clock.instant()
        require(count in 1..2 && validUntil > now && validUntil <= minOf(teardown, now.plusSeconds(86_400)))
        val staged = list.stagedCopy()
        val indices = List(count) { staged.allocate(random::nextInt) }
        val signed = sign(staged, now)
        val result = produce(indices.map { StatusReference(uri, it) })
        list = staged
        indices.forEach { expiry[it] = validUntil }
        published = signed
        return result
    }

    @Synchronized
    fun set(reference: StatusReference, code: StatusCode) {
        requireKnown(reference)
        val staged = list.stagedCopy()
        if (staged.valueAt(reference.statusIndex) == StatusCode.INVALID.code && code != StatusCode.INVALID) {
            throw StatusRefusal(RefusalCode.INVALID_WIRE)
        }
        staged.set(reference.statusIndex, code)
        published = sign(staged, clock.instant())
        list = staged
    }

    @Synchronized
    fun read(reference: StatusReference): StatusCode {
        requireKnown(reference)
        current()
        return StatusCode.entries.single { it.code == list.valueAt(reference.statusIndex) }
    }

    @Synchronized
    fun refresh(): PublishedStatusList = sign(list, clock.instant()).also { published = it }

    @Synchronized
    fun current(): PublishedStatusList {
        val now = clock.instant()
        val publication = published ?: throw StatusRefusal(RefusalCode.AUTHORITY_UNAVAILABLE)
        if (now >= publication.expiresAt || now >= teardown) throw StatusRefusal(RefusalCode.AUTHORITY_UNAVAILABLE)
        authority.requireCurrent(signer.logicalKeyId, signer.keyVersionId)
        return publication
    }

    /** Supply the run scheduler to refresh publication independently of credential presentation. */
    fun scheduleRefresh(executor: ScheduledExecutorService): AutoCloseable {
        refresh()
        val task = executor.scheduleWithFixedDelay({
            if (clock.instant() < teardown) {
                // A signing outage leaves the existing bounded publication to expire.
                runCatching { refresh() }
            } else {
                clearAfterTeardown()
            }
        }, 300, 300, TimeUnit.SECONDS)
        return AutoCloseable { task.cancel(false) }
    }

    @Synchronized
    fun clearAfterTeardown() {
        check(clock.instant() >= teardown)
        expiry.clear()
        published = null
    }

    private fun requireKnown(reference: StatusReference) {
        val until = expiry[reference.statusIndex]
        if (reference.listUri != uri || until == null || clock.instant() >= until) {
            throw StatusRefusal(RefusalCode.INVALID_WIRE)
        }
    }

    private fun sign(staged: StatusList, now: Instant): PublishedStatusList {
        val expiresAt = minOf(teardown, now.plusSeconds(STATUS_TTL_SECONDS))
        if (expiresAt.epochSecond <= now.epochSecond) throw StatusRefusal(RefusalCode.TEARDOWN_SEALED)
        authority.requireCurrent(signer.logicalKeyId, signer.keyVersionId)
        val status = JSON.createObjectNode().put("bits", 2).put("lst", zlibBase64Url(staged.packed()))
        val payload = JSON.createObjectNode().put("iss", "https://status.bg-open-wallet.test")
            .put("sub", uri).put("iat", now.epochSecond).put("exp", expiresAt.epochSecond)
            .put("ttl", expiresAt.epochSecond - now.epochSecond).set("status_list", status)
        return PublishedStatusList(membershipType, uri, null, Instant.ofEpochSecond(now.epochSecond),
            Instant.ofEpochSecond(expiresAt.epochSecond), codec.sign(payload, "statuslist+jwt", statusHeader = false))
    }
}
