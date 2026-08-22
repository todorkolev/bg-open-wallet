package bg.openwallet.infra.evidence

import java.time.Instant
import java.time.format.DateTimeFormatter
import java.time.temporal.ChronoUnit

/**
 * Every value that may appear in a public evidence payload is one of these
 * types. Each has a private constructor and a bounded restricted-alphabet
 * grammar, so a raw credential, presentation, document, bearer token, identity
 * index or secret has no representable form anywhere in the payload. The
 * rejection of those classes is therefore a consequence of the type system and
 * the grammar, not of a blocklist that a new smuggling shape could walk past.
 */
sealed class EvidenceValue(val value: String) {
    final override fun equals(other: Any?): Boolean =
        other != null && other.javaClass == javaClass && (other as EvidenceValue).value == value

    final override fun hashCode(): Int = javaClass.hashCode() * 31 + value.hashCode()

    final override fun toString(): String = value
}

/** 64 lowercase hex characters that are not the all-zero supersession sentinel. */
class Sha256Digest private constructor(digest: String) : EvidenceValue(digest) {
    companion object {
        private val GRAMMAR = Regex("^[0-9a-f]{64}$")

        fun ofOrNull(candidate: String): Sha256Digest? =
            if (GRAMMAR.matches(candidate) && candidate != EvidenceProfile.NO_SUPERSEDED_OBJECT) {
                Sha256Digest(candidate)
            } else {
                null
            }

        fun of(candidate: String): Sha256Digest =
            ofOrNull(candidate) ?: throw IllegalArgumentException("not a resolved lowercase-hex SHA-256")
    }
}

/** Base64url without padding over exactly sixteen octets: an opaque 128-bit reference. */
class OpaqueReference private constructor(reference: String) : EvidenceValue(reference) {
    companion object {
        private val GRAMMAR = Regex("^[A-Za-z0-9_-]{22}$")

        fun ofOrNull(candidate: String): OpaqueReference? {
            if (!GRAMMAR.matches(candidate)) return null
            val decoded = try {
                java.util.Base64.getUrlDecoder().decode(candidate).also {
                    require(java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(it) == candidate)
                }
            } catch (_: IllegalArgumentException) {
                return null
            }
            return if (decoded.size == 16) OpaqueReference(candidate) else null
        }

        fun of(candidate: String): OpaqueReference =
            ofOrNull(candidate) ?: throw IllegalArgumentException("not a 16-octet base64url reference")
    }
}

/** 40 lowercase hex characters: a Git SHA-1 commit id. */
class GitCommit private constructor(commit: String) : EvidenceValue(commit) {
    companion object {
        private val GRAMMAR = Regex("^[0-9a-f]{40}$")

        fun ofOrNull(candidate: String): GitCommit? =
            if (GRAMMAR.matches(candidate)) GitCommit(candidate) else null

        fun of(candidate: String): GitCommit =
            ofOrNull(candidate) ?: throw IllegalArgumentException("not a lowercase-hex Git commit id")
    }
}

/** A canonical component identifier such as `OPS-EVIDENCE`. */
class ComponentId private constructor(id: String) : EvidenceValue(id) {
    companion object {
        private val GRAMMAR = Regex("^(?:ADP|APP|OPS|PKG|SVC)-[A-Z][A-Z0-9-]{1,31}$")

        fun ofOrNull(candidate: String): ComponentId? =
            if (GRAMMAR.matches(candidate)) ComponentId(candidate) else null

        fun of(candidate: String): ComponentId =
            ofOrNull(candidate) ?: throw IllegalArgumentException("not a canonical component id")
    }
}

/**
 * A typed evidence-class token in the profile's SCREAMING_SNAKE token grammar.
 *
 * Canon fixes the fifteen payload members but does not enumerate a vocabulary
 * for `evidence_type`. Rather than invent one, this type constrains the field
 * so that no prohibited class is representable in it: uppercase, digits and
 * underscore only, at most 64 octets, so no base64url credential, JWT, PEM
 * block, CBOR blob or bearer token fits.
 */
class EvidenceTypeToken private constructor(token: String) : EvidenceValue(token) {
    companion object {
        private val GRAMMAR = Regex("^[A-Z][A-Z0-9_]{2,63}$")

        fun ofOrNull(candidate: String): EvidenceTypeToken? =
            if (GRAMMAR.matches(candidate)) EvidenceTypeToken(candidate) else null

        fun of(candidate: String): EvidenceTypeToken =
            ofOrNull(candidate) ?: throw IllegalArgumentException("not a typed evidence-class token")
    }
}

/** A restricted RFC 6838 media type, bounded so it cannot carry a payload. */
class SubjectMediaType private constructor(mediaType: String) : EvidenceValue(mediaType) {
    companion object {
        private const val TOKEN = "[a-z0-9][a-z0-9!#\$&^_.+-]{0,62}"
        private val GRAMMAR = Regex("^" + TOKEN + "/" + TOKEN + "\$")

        fun ofOrNull(candidate: String): SubjectMediaType? =
            if (GRAMMAR.matches(candidate)) SubjectMediaType(candidate) else null

        fun of(candidate: String): SubjectMediaType =
            ofOrNull(candidate) ?: throw IllegalArgumentException("not a restricted media type")
    }
}

/**
 * The four typed evidence results this project recognises, from
 * `docs/evidence/README.md`: "за всеки control-plan entry точно един typed
 * result: `PASS`, `FAIL`, `DISABLED_GATE_PASS` или `PROMOTION_BLOCKED`".
 */
enum class EvidenceOutcome {
    PASS,
    FAIL,
    DISABLED_GATE_PASS,
    PROMOTION_BLOCKED,
}

/**
 * The five canonical data classes of `docs/architecture/security-and-privacy.md`.
 *
 * Public evidence admits only the two non-identity, non-security-sensitive
 * classes. `D3` is the personal/linkable class and `D2` carries a canonical
 * rule of "encryption, strict RBAC, limited retention" that an unauthenticated,
 * cache-forever content-addressed public object cannot satisfy, so both are
 * refused here together with the secret class `D4`. Canon does not name a
 * single value for this member, so the narrower set is chosen: it can only
 * admit less than the acceptance criterion allows, never more.
 */
enum class PrivacyClassification(val admittedInPublicEvidence: Boolean) {
    D0(true),
    D1(true),
    D2(false),
    D3(false),
    D4(false),
}

/** RFC 3339 UTC instants at second precision, the profile's timestamp encoding. */
object Rfc3339 {
    private val GRAMMAR = Regex("^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}Z$")

    fun format(instant: Instant): String =
        DateTimeFormatter.ISO_INSTANT.format(instant.truncatedTo(ChronoUnit.SECONDS))

    fun parseOrNull(candidate: String): Instant? {
        if (!GRAMMAR.matches(candidate)) return null
        return try {
            Instant.parse(candidate)
        } catch (_: java.time.format.DateTimeParseException) {
            null
        }
    }
}
