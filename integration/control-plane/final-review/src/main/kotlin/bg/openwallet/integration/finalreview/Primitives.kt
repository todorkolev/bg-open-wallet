package bg.openwallet.integration.finalreview

import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PublicKey
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.time.Instant
import java.time.format.DateTimeFormatter
import java.time.temporal.ChronoUnit
import java.util.Base64
import java.util.HexFormat

/**
 * Every way this tooling can refuse an input.
 *
 * There is no `UNKNOWN` or `OTHER` member: a refusal always names the exact
 * rule it enforces, so a rejection can never be reported as an inconclusive or
 * fabricated success.
 */
enum class FinalReviewRejectionReason {
    NOT_EXACT_JCS,
    OVERSIZE_ARTEFACT,
    SCHEMA_VIOLATION,
    WRONG_SCHEMA_SUPPLIED,
    CALLER_PIN_MISSING,
    CALLER_PIN_MISMATCH,
    WRONG_PROFILE,
    WRONG_OVERLAY,
    WRONG_RUN,
    WRONG_SCOPE_SET,
    WRONG_SCOPE_ORDER,
    WRONG_SCOPE_ROW,
    NOT_PAIRWISE_DISTINCT,
    KEY_ID_IS_NOT_THE_SPKI_DIGEST,
    NOT_AN_RFC8410_ED25519_PUBLIC_KEY,
    FORBIDDEN_KEY_PROVENANCE,
    INCOMPLETE_RUN_KEY_REGISTER,
    ROW_VALIDITY_INTERVAL,
    RESERVED_HORIZON_INVALID,
    RESERVED_HORIZON_MISMATCH,
    PROOF_INTERVAL,
    PROOF_OUTSIDE_ROW_VALIDITY,
    VERIFIED_AT_ORDER,
    SIGNATURE_DOES_NOT_VERIFY,
    WRONG_SIGNED_PROJECTION,
    NONCE_NOT_ONE_USE,
    NONCE_REPLAYED,
    CHALLENGE_SLOT_ALREADY_CONSUMED,
    ACTIVATION_ORDER,
    ACTIVATION_AFTER_PROOF_EXPIRY,
    WRONG_OUTCOME,
    MISSING_VERDICT,
    EXTRA_VERDICT,
    DUPLICATE_VERDICT,
    SUPERSEDED_VERDICT,
    STALE_VERDICT,
    UNACCEPTED_LINEAGE,
    WRONG_CANDIDATE_COMMIT,
    WRONG_REQUEST_BINDING,
    WRONG_RETENTION,
    NOT_A_CANONICAL_DSSE_ENVELOPE,
    WRONG_PAYLOAD_TYPE,
    WRONG_SIGNATURE_CARDINALITY,
    UNRESOLVED_KEY_ID,
}

class FinalReviewRejection(val reason: FinalReviewRejectionReason, val detail: String) :
    RuntimeException("final-review input rejected: ${reason.name} ($detail)")

/**
 * The immutable-snapshot boundary.
 *
 * Kotlin's `List`, `Set` and `Map` are read-only *views*, not immutable values:
 * a caller that hands a `MutableList` to a factory keeps a live handle to
 * whatever that factory validated, and a caller that receives one can cast it
 * back. Worse, `List` and `Map` are *interfaces*: a caller can implement one
 * and return different elements on a later read, so a factory that never
 * retains the caller's reference is still unsafe unless it reads that reference
 * exactly once.
 *
 * The rule this module holds to is therefore **copy first, validate the copy,
 * retain that same copy**. Every externally supplied collection goes through one
 * of the three functions below on first contact, and every later read — the
 * validation included — goes to the returned snapshot. [snapshotOf] is the same
 * rule for octets.
 *
 * `List.copyOf`, `Set.copyOf` and `Map.copyOf` are used rather than
 * `Collections.unmodifiable*`, because the two are not interchangeable here.
 * `Collections.unmodifiableMap(callerMap)` is a live *view*: it refuses writes
 * through the wrapper while every change the caller makes shows through it. The
 * JDK `copyOf` factories always copy and always return a distinct
 * `java.util.ImmutableCollections` type, which is what lets
 * `StructureTest.testNoRetainedMutableState` decide from the *value* alone
 * whether a collection is detached, rather than trusting that the source line
 * which produced it still contains a copy.
 *
 * The price is that a frozen `Set` or `Map` has an unspecified iteration order,
 * so nothing may depend on it. Canonical output does not: RFC 8785 member order
 * is produced by sorting inside [Jcs], never by the order a map happens to
 * iterate in.
 *
 * There is deliberately no `frozenArray`: an array has no immutable form, so
 * the hazard is removed rather than wrapped — no type in this module has an
 * array-typed property at all, which `StructureTest` enforces.
 */
internal fun <T : Any> frozenList(values: Collection<T>): List<T> = java.util.List.copyOf(values)

internal fun <T : Any> frozenSet(values: Collection<T>): Set<T> = java.util.Set.copyOf(values)

internal fun <K : Any, V : Any> frozenMap(members: Map<K, V>): Map<K, V> = java.util.Map.copyOf(members)

/**
 * The same first-contact snapshot for octets.
 *
 * An array cannot be frozen, so the copy is the whole of the protection: every
 * entry point that is handed octets takes this snapshot before it reads them,
 * and validates, parses and digests the snapshot. Without it an entry point
 * that checked the caller's array and digested it afterwards would be
 * attesting to something other than what it inspected.
 */
internal fun snapshotOf(octets: ByteArray): ByteArray = octets.copyOf()

internal fun refuse(reason: FinalReviewRejectionReason, detail: String): Nothing =
    throw FinalReviewRejection(reason, detail)

internal fun require(condition: Boolean, reason: FinalReviewRejectionReason, detail: String) {
    if (!condition) refuse(reason, detail)
}

object Digests {
    private val HEX: HexFormat = HexFormat.of().withLowerCase()

    fun sha256(bytes: ByteArray): String =
        HEX.formatHex(MessageDigest.getInstance("SHA-256").digest(bytes))

    fun hex(bytes: ByteArray): String = HEX.formatHex(bytes)

    /** Constant-time comparison of two lowercase-hex digests of equal length. */
    fun digestsMatch(left: String, right: String): Boolean {
        if (left.length != right.length) return false
        var difference = 0
        for (index in left.indices) difference = difference or (left[index].code xor right[index].code)
        return difference == 0
    }
}

object Base64Url {
    private val DECODER: Base64.Decoder = Base64.getUrlDecoder()
    private val ENCODER: Base64.Encoder = Base64.getUrlEncoder().withoutPadding()

    fun encode(bytes: ByteArray): String = ENCODER.encodeToString(bytes)

    fun decodeOrNull(value: String): ByteArray? = try {
        if (value.any { it == '=' || it == '+' || it == '/' }) {
            null
        } else {
            DECODER.decode(value).takeIf { decoded -> ENCODER.encodeToString(decoded) == value }
        }
    } catch (_: IllegalArgumentException) {
        null
    }
}

/** Standard base64 with padding, the DSSE v1 encoding for `payload` and `sig`. */
object Base64Standard {
    private val DECODER: Base64.Decoder = Base64.getDecoder()
    private val ENCODER: Base64.Encoder = Base64.getEncoder()

    fun encode(bytes: ByteArray): String = ENCODER.encodeToString(bytes)

    fun decodeOrNull(value: String): ByteArray? = try {
        DECODER.decode(value).takeIf { decoded -> ENCODER.encodeToString(decoded) == value }
    } catch (_: IllegalArgumentException) {
        null
    }
}

/**
 * An external reviewer's Ed25519 public key.
 *
 * The only constructor takes a SubjectPublicKeyInfo and requires the exact
 * 44-octet RFC 8410 Ed25519 encoding, so no other key type — and in particular
 * no private-key encoding, which is a 48-octet PKCS#8 structure with a
 * different tag sequence — has a representation here. There is no field,
 * parameter or factory anywhere in this module that accepts private key
 * material, so importing a reviewer private key is not a case to detect: it has
 * no representable form.
 *
 * The SubjectPublicKeyInfo octets are consumed by the constructor and never
 * stored. There is no array property to hand out, so the octets cannot be
 * mutated after [Companion.of] derived [spkiSha256] from them: the
 * desynchronisation hazard is removed rather than guarded.
 */
class ReviewerPublicKey private constructor(spkiDer: ByteArray, val spkiSha256: String) {
    private val key: PublicKey = KeyFactory.getInstance("Ed25519")
        .generatePublic(X509EncodedKeySpec(spkiDer.clone()))

    /**
     * Direct Ed25519 over the exact octets, with no prefix and no hash
     * pre-processing, exactly as the profile's `signature_input` requires.
     */
    fun verifies(message: ByteArray, signature: ByteArray): Boolean {
        // Both arrays are the caller's. They are snapshotted before the first
        // read so the octets whose length is checked are the octets verified,
        // and the octets verified are the octets the caller presented as the
        // message rather than whatever they hold by the time Ed25519 reads them.
        val signed = snapshotOf(message)
        val candidate = snapshotOf(signature)
        if (candidate.size != SIGNATURE_OCTETS) return false
        val verifier = Signature.getInstance("Ed25519")
        verifier.initVerify(key)
        verifier.update(signed)
        return try {
            verifier.verify(candidate)
        } catch (_: java.security.SignatureException) {
            false
        }
    }

    companion object {
        const val SIGNATURE_OCTETS = 64
        const val SPKI_OCTETS = 44

        /**
         * RFC 8410 section 4: `SEQUENCE { SEQUENCE { OID 1.3.101.112 }, BIT STRING }`.
         *
         * Held as lowercase hex rather than as a `ByteArray` because a shared
         * mutable array is exactly the hazard this module removes: a constant
         * string cannot be edited by a caller who reaches it.
         */
        private const val RFC8410_ED25519_PREFIX_HEX = "302a300506032b6570032100"

        fun of(spkiDer: ByteArray): ReviewerPublicKey {
            // Snapshot on first contact, then validate the snapshot. The
            // previous order checked the caller's array and cloned it
            // afterwards, so the key that was decoded and digested was not
            // provably the one the size and prefix rules had inspected.
            val octets = snapshotOf(spkiDer)
            require(
                octets.size == SPKI_OCTETS,
                FinalReviewRejectionReason.NOT_AN_RFC8410_ED25519_PUBLIC_KEY,
                "expected $SPKI_OCTETS SubjectPublicKeyInfo octets, got ${octets.size}",
            )
            require(
                Digests.hex(octets.copyOf(RFC8410_ED25519_PREFIX_HEX.length / 2)) ==
                    RFC8410_ED25519_PREFIX_HEX,
                FinalReviewRejectionReason.NOT_AN_RFC8410_ED25519_PUBLIC_KEY,
                "SubjectPublicKeyInfo is not the RFC 8410 Ed25519 encoding",
            )
            return try {
                ReviewerPublicKey(octets, Digests.sha256(octets))
            } catch (failure: java.security.GeneralSecurityException) {
                refuse(
                    FinalReviewRejectionReason.NOT_AN_RFC8410_ED25519_PUBLIC_KEY,
                    "SubjectPublicKeyInfo does not decode: ${failure.javaClass.simpleName}",
                )
            }
        }
    }
}

/** RFC 3339 UTC instants at second precision with a literal `Z`. */
object Rfc3339 {
    private val GRAMMAR = Regex(
        "^[0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])" +
            "T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]Z$",
    )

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

    fun parse(candidate: String, reason: FinalReviewRejectionReason, member: String): Instant =
        parseOrNull(candidate) ?: refuse(reason, "$member is not RFC 3339 UTC seconds: $candidate")
}
