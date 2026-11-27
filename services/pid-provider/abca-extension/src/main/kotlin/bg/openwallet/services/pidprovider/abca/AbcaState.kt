package bg.openwallet.services.pidprovider.abca

import org.keycloak.provider.Provider
import org.keycloak.provider.ProviderFactory
import org.keycloak.provider.Spi
import java.nio.charset.StandardCharsets.US_ASCII
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.time.Instant
import java.time.OffsetDateTime
import java.time.ZoneOffset.UTC
import java.util.Base64
import javax.sql.DataSource

private const val MAC_ARTIFACT = "CONTROL_PID_PROVIDER_ABCA_ASSOCIATION_REFERENCE"
private const val MAC_KEY = "pid-provider-abca-mac"
private const val MAC_PURPOSE = "ABCA_CLIENT_STATUS_ASSOCIATION_REFERENCE"
private const val MAC_DOMAIN = "pid-provider-abca"
private const val INPUT_DOMAIN = "BGOW_ABCA_CLIENT_STATUS_ASSOCIATION_REFERENCE_V1"

data class AbcaBinding(val profileId: String, val realmId: String, val clientId: String) {
    init {
        require(profileId == "onboarding-synthetic-v1")
        require(listOf(realmId, clientId).all { it.matches(Regex("[A-Za-z0-9_.-]{1,128}")) })
    }
}

data class AbcaStatus(val uri: String, val index: Long, val expiresAt: Instant) {
    fun claim(): Map<String, Any> = mapOf("exp" to expiresAt.epochSecond,
        "status" to mapOf("status_list" to mapOf("idx" to index, "uri" to uri)))
}

/** Runtime SPI supplied by the isolated issuer deployment. Trust inputs are verified local snapshots. */
interface AbcaRuntime : Provider {
    val binding: AbcaBinding
    val audience: String
    val state: PostgresAbcaState
    val mac: AbcaMac
    fun admitsIssuer(chain: List<X509Certificate>, now: Instant): Boolean
    fun admitsStatus(status: AbcaStatus, now: Instant): Boolean
}

interface AbcaRuntimeFactory : ProviderFactory<AbcaRuntime>

class AbcaRuntimeSpi : Spi {
    override fun isInternal() = true
    override fun getName() = "bgow-abca-runtime"
    override fun getProviderClass() = AbcaRuntime::class.java
    override fun getProviderFactoryClass() = AbcaRuntimeFactory::class.java
}

/** Implemented by an authenticated, typed broker client in the issuer composition. */
fun interface AbcaMac {
    fun tags(artifact: String, key: String, purpose: String, domain: String, input: ByteArray, lookup: Boolean): List<ByteArray>
}

class PostgresAbcaState(private val database: DataSource) {
    private val random = SecureRandom()

    fun challenge(binding: AbcaBinding, holderSpkiSha256: String, now: Instant): String {
        val value = encode(ByteArray(32).also(random::nextBytes))
        database.connection.use { connection ->
            connection.prepareStatement(
                "INSERT INTO bgow_abca_challenge (realm_id, client_id, digest, expires_at) VALUES (?, ?, ?, ?)",
            ).use {
                it.setString(1, binding.realmId)
                it.setString(2, binding.clientId)
                it.setString(3, challengeDigest(value, holderSpkiSha256))
                it.setObject(4, now.plusSeconds(300).atOffset(UTC))
                check(it.executeUpdate() == 1)
            }
        }
        return value
    }

    fun consume(binding: AbcaBinding, value: String, holderSpkiSha256: String, now: Instant): Boolean {
        if (runCatching { decode(value).size }.getOrNull() != 32) return false
        return database.connection.use { connection ->
            connection.prepareStatement(
                """DELETE FROM bgow_abca_challenge
                   WHERE realm_id = ? AND client_id = ? AND digest = ? AND expires_at > ? RETURNING digest""",
            ).use {
                it.setString(1, binding.realmId)
                it.setString(2, binding.clientId)
                it.setString(3, challengeDigest(value, holderSpkiSha256))
                it.setObject(4, now.atOffset(UTC))
                it.executeQuery().use { rows -> rows.next() }
            }
        }
    }

    private fun challengeDigest(value: String, holderSpkiSha256: String): String {
        require(holderSpkiSha256.matches(Regex("[a-f0-9]{64}")))
        return digest("BGOW_ABCA_CHALLENGE_V1.$holderSpkiSha256.$value")
    }

    fun associate(binding: AbcaBinding, reference: String, status: AbcaStatus, until: Instant) {
        database.connection.use { connection ->
            connection.prepareStatement(
                """INSERT INTO bgow_abca_client_status
                   (realm_id, client_id, reference, status_uri, status_index, status_expires_at, expires_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
            ).use {
                it.setString(1, binding.realmId)
                it.setString(2, binding.clientId)
                it.setString(3, reference)
                it.setString(4, status.uri)
                it.setLong(5, status.index)
                it.setObject(6, status.expiresAt.atOffset(UTC))
                it.setObject(7, until.atOffset(UTC))
                check(it.executeUpdate() == 1)
            }
        }
    }

    fun lookup(binding: AbcaBinding, references: List<String>, now: Instant): AbcaStatus? =
        database.connection.use { connection ->
            val query = """SELECT status_uri, status_index, status_expires_at FROM bgow_abca_client_status
                WHERE realm_id = ? AND client_id = ? AND reference = ANY (?) AND expires_at > ?"""
            connection.prepareStatement(query).use {
                it.setString(1, binding.realmId)
                it.setString(2, binding.clientId)
                val array = connection.createArrayOf("text", references.toTypedArray())
                try {
                    it.setArray(3, array)
                    it.setObject(4, now.atOffset(UTC))
                    it.executeQuery().use { rows ->
                        if (!rows.next()) null else {
                            val status = AbcaStatus(rows.getString(1), rows.getLong(2),
                                rows.getObject(3, OffsetDateTime::class.java).toInstant())
                            check(!rows.next()) { "ABCA_STATUS_ASSOCIATION_AMBIGUOUS" }
                            status
                        }
                    }
                } finally {
                    array.free()
                }
            }
        }
}

/** The signed token never leaves this process. The broker sees only its SHA-256 digest. */
internal fun associationReferences(mac: AbcaMac, binding: AbcaBinding, token: String, lookup: Boolean): List<String> {
    val tokenHash = digest(token)
    val input = """{"access_token_sha256":"$tokenHash","client_id":"${binding.clientId}","domain":"$INPUT_DOMAIN","profile_id":"${binding.profileId}","realm_id":"${binding.realmId}"}"""
    val tags = mac.tags(MAC_ARTIFACT, MAC_KEY, MAC_PURPOSE, MAC_DOMAIN, input.toByteArray(US_ASCII), lookup)
    check(tags.size in 1..(if (lookup) 2 else 1) && tags.all { it.size == 32 }) { "ABCA_BROKER_MAC_REFUSED" }
    return tags.map(::encode).also { check(it.toSet().size == it.size) { "ABCA_BROKER_MAC_REFUSED" } }
}

internal fun associationExpiry(accessTokenExpiry: Instant, status: AbcaStatus, now: Instant): Instant =
    minOf(accessTokenExpiry, status.expiresAt, now.plusSeconds(900)).also {
        check(it > now) { "ABCA_STATUS_ASSOCIATION_EXPIRED" }
    }

private fun digest(text: String): String {
    require(text.isNotEmpty() && text.all { it.code in 0x21..0x7e })
    return java.util.HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(text.toByteArray(US_ASCII)))
}

internal fun encode(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
internal fun decode(value: String): ByteArray = Base64.getUrlDecoder().decode(value).also { require(encode(it) == value) }
