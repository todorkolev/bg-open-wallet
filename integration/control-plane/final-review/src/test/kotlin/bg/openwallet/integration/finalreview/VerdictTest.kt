package bg.openwallet.integration.finalreview

import java.time.Duration
import java.util.Base64

private fun request(trustSet: FinalReviewerTrustSet): FinalReviewRequest =
    FinalReviewRequest.accept(Fixture.requestBytes(trustSet), Fixture.requestSchema(), trustSet, Fixture.horizon())

private fun accept(
    envelopes: List<ByteArray>,
    trustSet: FinalReviewerTrustSet,
    req: FinalReviewRequest,
    candidate: String = Fixture.FINAL_CANDIDATE,
): FinalReviewAcceptance =
    FinalReviewVerdicts.accept(envelopes, Fixture.verdictSchema(), req, trustSet, candidate)

/**
 * Criterion #1, verdict half: one DSSE envelope per scope with exactly one
 * Ed25519 signature whose `keyid` is the digest of the matching row's
 * SubjectPublicKeyInfo.
 */
internal fun testVerdictEnvelopeContract() {
    val trustSet = Fixture.trustSet()
    val req = request(trustSet)
    val envelopes = Fixture.passingEnvelopes(req)
    val acceptance = accept(envelopes, trustSet, req)
    checkThat(
        acceptance.verdictByScope.keys == ReviewScope.entries.toSet(),
        "the acceptance covers ${acceptance.verdictByScope.keys}",
    )
    checkThat(
        acceptance.verdictByScope.values.all { it.outcome == FinalReviewVerdicts.PASS },
        "an accepted verdict is not PASS",
    )
    checkThat(
        acceptance.requestSha256 == req.sha256 && acceptance.finalCandidateCommit == Fixture.FINAL_CANDIDATE,
        "the acceptance does not bind the exact request and candidate",
    )

    // DSSE fixes padded standard base64. Java's decoder accepts omitted
    // padding and non-zero unused bits, so each decoded value is required to
    // round-trip to the exact input spelling. All three probes start from the
    // accepted three-PASS control above and change only that spelling.
    val payloadEnvelopeIndex = envelopes.indexOfFirst { envelope ->
        val candidate = StrictJson.parse(envelope) as JsonObject
        (candidate.members.getValue("payload") as JsonString).value.endsWith("=")
    }
    checkThat(payloadEnvelopeIndex >= 0, "the three-PASS control has no payload padding to remove")
    val canonicalPayloadEnvelope = StrictJson.parse(envelopes[payloadEnvelopeIndex]) as JsonObject
    val canonicalPayload = (canonicalPayloadEnvelope.members.getValue("payload") as JsonString).value
    val payloadWithoutPadding = Jcs.bytes(
        canonicalPayloadEnvelope.with("payload", JsonString(canonicalPayload.dropLast(1))),
    )
    val payloadMutation = envelopes.toMutableList().also { it[payloadEnvelopeIndex] = payloadWithoutPadding }
    expectRejection(FinalReviewRejectionReason.NOT_A_CANONICAL_DSSE_ENVELOPE, "payload without required padding") {
        accept(payloadMutation, trustSet, req)
    }

    val canonical = StrictJson.parse(envelopes[0]) as JsonObject
    val canonicalSignatureRow =
        ((canonical.members.getValue("signatures") as JsonArray).values.single() as JsonObject)
    val canonicalSignature = (canonicalSignatureRow.members.getValue("sig") as JsonString).value
    checkThat(canonicalSignature.endsWith("=="), "the signature control has no double padding to remove")
    fun envelopeWithSignature(encoded: String): ByteArray = Jcs.bytes(
        canonical.with(
            "signatures",
            JsonArray(listOf(canonicalSignatureRow.with("sig", JsonString(encoded)))),
        ),
    )
    expectRejection(FinalReviewRejectionReason.SIGNATURE_DOES_NOT_VERIFY, "signature without required padding") {
        accept(listOf(envelopeWithSignature(canonicalSignature.dropLast(2))) + envelopes.drop(1), trustSet, req)
    }

    val standardAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    val lastSignatureCharacter = canonicalSignature.length - 3
    val canonicalIndex = standardAlphabet.indexOf(canonicalSignature[lastSignatureCharacter])
    checkThat(
        canonicalIndex >= 0 && canonicalIndex % 16 == 0,
        "the signature control's final character does not have four zero unused bits",
    )
    val nonCanonicalSignature = canonicalSignature.replaceRange(
        lastSignatureCharacter,
        lastSignatureCharacter + 1,
        standardAlphabet[(canonicalIndex + 1) % standardAlphabet.length].toString(),
    )
    checkThat(
        Base64.getDecoder().decode(nonCanonicalSignature)
            .contentEquals(Base64.getDecoder().decode(canonicalSignature)),
        "the trailing-bit probe changed the decoded signature octets",
    )
    expectRejection(FinalReviewRejectionReason.SIGNATURE_DOES_NOT_VERIFY, "signature with non-zero unused bits") {
        accept(listOf(envelopeWithSignature(nonCanonicalSignature)) + envelopes.drop(1), trustSet, req)
    }

    // Two signatures on one envelope refuse, even when both are valid.
    val root = canonical
    val signature = (root.members.getValue("signatures") as JsonArray).values.single()
    val twoSignatures = Jcs.bytes(root.with("signatures", JsonArray(listOf(signature, signature))))
    expectRejection(FinalReviewRejectionReason.WRONG_SIGNATURE_CARDINALITY, "two signatures") {
        accept(listOf(twoSignatures) + envelopes.drop(1), trustSet, req)
    }
    val noSignature = Jcs.bytes(root.with("signatures", JsonArray(emptyList())))
    expectRejection(FinalReviewRejectionReason.WRONG_SIGNATURE_CARDINALITY, "no signature") {
        accept(listOf(noSignature) + envelopes.drop(1), trustSet, req)
    }

    // The keyid must be the digest of the matching row's key.
    val wrongKeyId = Fixture.envelope(
        Fixture.verdictPayload(Fixture.keyholders[0], req),
        Fixture.keyholders[0],
        keyId = Fixture.keyholders[1].keyId,
    )
    expectRejection(FinalReviewRejectionReason.UNRESOLVED_KEY_ID, "another row's keyid") {
        accept(listOf(wrongKeyId) + envelopes.drop(1), trustSet, req)
    }

    // A cross-scope signature does not verify against the scope's row.
    val crossScope = Fixture.envelope(
        Fixture.verdictPayload(Fixture.keyholders[0], req),
        Fixture.keyholders[1],
        keyId = Fixture.keyholders[0].keyId,
    )
    expectRejection(FinalReviewRejectionReason.SIGNATURE_DOES_NOT_VERIFY, "SECURITY key signing PRIVACY") {
        accept(listOf(crossScope) + envelopes.drop(1), trustSet, req)
    }

    // The payload type is part of the pre-authentication encoding, so changing
    // it invalidates the signature as well as failing the type check.
    val wrongType = Jcs.bytes(root.with("payloadType", JsonString("application/json")))
    expectRejection(FinalReviewRejectionReason.WRONG_PAYLOAD_TYPE, "wrong payloadType") {
        accept(listOf(wrongType) + envelopes.drop(1), trustSet, req)
    }
    val extraMember = Jcs.bytes(root.with("payloadTypes", JsonString("x")))
    expectRejection(FinalReviewRejectionReason.NOT_A_CANONICAL_DSSE_ENVELOPE, "an extra envelope member") {
        accept(listOf(extraMember) + envelopes.drop(1), trustSet, req)
    }

    val signaturesPerEnvelope = envelopes.map { envelope ->
        ((StrictJson.parse(envelope) as JsonObject).members.getValue("signatures") as JsonArray).values.size
    }.toSet()
    // Read out in scope order rather than in the map's own order: a frozen map
    // has no defined iteration order, so an unordered proof line would record
    // something different on every run.
    val byScope = ReviewScope.entries.map { acceptance.verdictByScope.getValue(it) }
    println(
        "PROOF verdict envelope scopes=${ReviewScope.entries.map { it.name }} " +
            "signatures_per_envelope=$signaturesPerEnvelope " +
            "keyids=${byScope.map { it.keyId.take(8) }} " +
            "payload_type=${FinalReviewVerdicts.PAYLOAD_TYPE}",
    )
}

/** Criterion #1 and #2: exact request, candidate and scope binding. */
internal fun testVerdictBinding() {
    val trustSet = Fixture.trustSet()
    val req = request(trustSet)
    val envelopes = Fixture.passingEnvelopes(req)

    // The request is exactly canon's member set, in canon's scope order, and
    // carries neither its own future commit nor a verdict.
    val requestRoot = StrictJson.parse(Fixture.requestBytes(trustSet)) as JsonObject
    checkThat(
        "final_candidate_commit" !in requestRoot.members && "outcome" !in requestRoot.members,
        "the produced request carries a future candidate or a verdict",
    )
    val forbidden = Jcs.bytes(requestRoot.with("final_candidate_commit", JsonString(Fixture.FINAL_CANDIDATE)))
    expectRejection(FinalReviewRejectionReason.SCHEMA_VIOLATION, "a request naming its own candidate") {
        FinalReviewRequest.accept(forbidden, Fixture.requestSchema(), trustSet, Fixture.horizon())
    }
    checkThat(req.scopes.map { it.name } == Canon.scopeEnum, "the request scopes are ${req.scopes}")

    // A verdict bound to another candidate, request or run refuses.
    val otherCandidate = Fixture.envelope(
        Fixture.verdictPayload(Fixture.keyholders[0], req, candidate = "a".repeat(40)),
        Fixture.keyholders[0],
    )
    expectRejection(FinalReviewRejectionReason.WRONG_CANDIDATE_COMMIT, "another candidate") {
        accept(listOf(otherCandidate) + envelopes.drop(1), trustSet, req)
    }
    val otherRequest = Fixture.envelope(
        Fixture.verdictPayload(Fixture.keyholders[0], req).with(
            "final_review_request_sha256",
            JsonString(sha256Hex("another request".toByteArray())),
        ),
        Fixture.keyholders[0],
    )
    expectRejection(FinalReviewRejectionReason.WRONG_REQUEST_BINDING, "another request") {
        accept(listOf(otherRequest) + envelopes.drop(1), trustSet, req)
    }
    val otherRun = Fixture.envelope(
        Fixture.verdictPayload(Fixture.keyholders[0], req, run = b64u(ByteArray(16) { 2 })),
        Fixture.keyholders[0],
    )
    expectRejection(FinalReviewRejectionReason.WRONG_RUN, "another run") {
        accept(listOf(otherRun) + envelopes.drop(1), trustSet, req)
    }

    // A verdict whose reviewer id is not the scope row's refuses.
    val wrongReviewer = Fixture.envelope(
        Fixture.verdictPayload(Fixture.keyholders[0], req, reviewerId = Fixture.keyholders[2].reviewerId),
        Fixture.keyholders[0],
    )
    expectRejection(FinalReviewRejectionReason.WRONG_SCOPE_ROW, "another reviewer id") {
        accept(listOf(wrongReviewer) + envelopes.drop(1), trustSet, req)
    }

    // Profile and overlay drift: the committed schema pins both with `const`,
    // so a drifted verdict is unrepresentable rather than merely detected. The
    // in-code checks behind it are a deliberate second layer.
    listOf("profile_id" to "onboarding-synthetic-v2", "execution_overlay" to "PILOT_V1")
        .forEach { (member, drifted) ->
            val envelope = Fixture.envelope(
                Fixture.verdictPayload(Fixture.keyholders[0], req).with(member, JsonString(drifted)),
                Fixture.keyholders[0],
            )
            expectRejection(FinalReviewRejectionReason.SCHEMA_VIOLATION, "$member drift") {
                accept(listOf(envelope) + envelopes.drop(1), trustSet, req)
            }
        }

    // The FINAL candidate must be a commit id, not a placeholder.
    expectRejection(FinalReviewRejectionReason.WRONG_CANDIDATE_COMMIT, "a non-commit candidate") {
        accept(envelopes, trustSet, req, candidate = "HEAD")
    }

    // The request itself is anchored by the caller's trust-set pin.
    val otherTrustSet = Fixture.trustSet(
        holders = ReviewScope.entries.map { scope ->
            Keyholder(scope, "urn:bgow-final-review:${scope.name.lowercase()}-substitute")
        },
    )
    expectRejection(FinalReviewRejectionReason.CALLER_PIN_MISMATCH, "a request pinned to another set") {
        FinalReviewRequest.accept(
            Fixture.requestBytes(trustSet),
            Fixture.requestSchema(),
            otherTrustSet,
            Fixture.horizon(),
        )
    }
    println(
        "PROOF verdict binding request=${req.sha256.take(16)} candidate=${Fixture.FINAL_CANDIDATE.take(12)} " +
            "scopes=${req.scopes.map { it.name }} source_commit=${req.sourceCommit.take(12)}",
    )
}

/**
 * Criterion #2: missing, extra, duplicate, stale, superseded, mutated and
 * unaccepted-lineage inputs are detected by name.
 */
internal fun testVerdictLineageAndCardinality() {
    val trustSet = Fixture.trustSet()
    val req = request(trustSet)
    val envelopes = Fixture.passingEnvelopes(req)

    expectRejection(FinalReviewRejectionReason.MISSING_VERDICT, "two of three scopes") {
        accept(envelopes.take(2), trustSet, req)
    }
    expectRejection(FinalReviewRejectionReason.DUPLICATE_VERDICT, "the same envelope twice") {
        accept(envelopes + envelopes[0], trustSet, req)
    }

    // Two independent non-superseding envelopes for one scope: neither is current.
    val second = Fixture.envelope(
        Fixture.verdictPayload(Fixture.keyholders[0], req, createdAt = Fixture.verdictCreatedAt.plusSeconds(60)),
        Fixture.keyholders[0],
    )
    expectRejection(FinalReviewRejectionReason.EXTRA_VERDICT, "two current PRIVACY verdicts") {
        accept(envelopes + second, trustSet, req)
    }

    // A proper supersession chain resolves to exactly one current verdict.
    val superseding = Fixture.envelope(
        Fixture.verdictPayload(
            Fixture.keyholders[0],
            req,
            createdAt = Fixture.verdictCreatedAt.plusSeconds(120),
            supersedes = sha256Hex(envelopes[0]),
        ),
        Fixture.keyholders[0],
    )
    val chained = accept(envelopes + superseding, trustSet, req)
    checkThat(
        chained.verdictByScope.getValue(ReviewScope.PRIVACY).envelopeSha256 == sha256Hex(superseding),
        "the superseded envelope is still current",
    )

    // The SUPERSEDED_VERDICT unreachability argument depends only on the
    // signed envelope-digest graph, never on unrelated request content. An
    // all-zero (but schema-valid) source commit is therefore a positive
    // control: adding it, or any other predicate, to the `live` filter makes
    // the declared-unreachable justification false and must fail here too.
    val zeroSourceBytes = Fixture.requestBytes(trustSet, "0".repeat(40))
    val zeroSourceRequest = FinalReviewRequest.accept(
        zeroSourceBytes,
        Fixture.requestSchema(),
        trustSet,
        Fixture.horizon(),
    )
    val zeroSourceAcceptance = accept(Fixture.passingEnvelopes(zeroSourceRequest), trustSet, zeroSourceRequest)
    checkThat(
        zeroSourceAcceptance.verdictByScope.keys == ReviewScope.entries.toSet(),
        "a schema-valid all-zero source commit made a verdict spuriously superseded",
    )

    // A superseding envelope that names an envelope outside the accepted set is
    // unaccepted lineage.
    val orphan = Fixture.envelope(
        Fixture.verdictPayload(
            Fixture.keyholders[1],
            req,
            createdAt = Fixture.verdictCreatedAt.plusSeconds(120),
            supersedes = sha256Hex("an envelope nobody accepted".toByteArray()),
        ),
        Fixture.keyholders[1],
    )
    expectRejection(FinalReviewRejectionReason.UNACCEPTED_LINEAGE, "an orphaned supersession") {
        accept(envelopes + orphan, trustSet, req)
    }

    // Every presented envelope for a scope being superseded leaves none current.
    val cycleA = Fixture.envelope(
        Fixture.verdictPayload(Fixture.keyholders[2], req, createdAt = Fixture.verdictCreatedAt.plusSeconds(30)),
        Fixture.keyholders[2],
    )
    val cycleB = Fixture.envelope(
        Fixture.verdictPayload(
            Fixture.keyholders[2],
            req,
            createdAt = Fixture.verdictCreatedAt.plusSeconds(60),
            supersedes = sha256Hex(cycleA),
        ),
        Fixture.keyholders[2],
    )
    val cycleC = Fixture.envelope(
        Fixture.verdictPayload(
            Fixture.keyholders[2],
            req,
            createdAt = Fixture.verdictCreatedAt.plusSeconds(90),
            supersedes = sha256Hex(cycleB),
        ),
        Fixture.keyholders[2],
    )
    val allSuperseded = listOf(cycleB, cycleC, Fixture.envelope(
        Fixture.verdictPayload(
            Fixture.keyholders[2],
            req,
            createdAt = Fixture.verdictCreatedAt.plusSeconds(120),
            supersedes = sha256Hex(cycleC),
        ),
        Fixture.keyholders[2],
    ))
    expectRejection(FinalReviewRejectionReason.UNACCEPTED_LINEAGE, "a chain missing its own root") {
        accept(envelopes.take(2) + allSuperseded, trustSet, req)
    }

    // Two envelopes superseding the same predecessor is a fork, not a chain.
    val forkA = Fixture.envelope(
        Fixture.verdictPayload(
            Fixture.keyholders[0],
            req,
            createdAt = Fixture.verdictCreatedAt.plusSeconds(200),
            supersedes = sha256Hex(envelopes[0]),
        ),
        Fixture.keyholders[0],
    )
    expectRejection(FinalReviewRejectionReason.DUPLICATE_VERDICT, "a forked supersession") {
        accept(envelopes + superseding + forkA, trustSet, req)
    }

    // "No current verdict at all" is unreachable rather than guarded. For every
    // presented envelope of a scope to be superseded, the `supersedes_digest`
    // relation would have to be a permutation of the presented set, i.e. contain
    // a cycle; and because `supersedes_digest` sits inside the signed payload,
    // a two-envelope cycle needs each envelope's SHA-256 to depend on the
    // other's. A supersession chain therefore always has a root among the
    // presented envelopes, or its reference is unaccepted lineage — which is
    // what the previous case shows. FinalReviewRejectionReason.SUPERSEDED_VERDICT
    // is kept as a fail-closed backstop and is declared unreachable in
    // FinalReviewTest.

    // Stale: created before the request, or outside the row validity.
    val early = Fixture.envelope(
        Fixture.verdictPayload(Fixture.keyholders[0], req, createdAt = Fixture.requestedAt.minusSeconds(1)),
        Fixture.keyholders[0],
    )
    expectRejection(FinalReviewRejectionReason.STALE_VERDICT, "created before the request") {
        accept(listOf(early) + envelopes.drop(1), trustSet, req)
    }
    val expired = Fixture.envelope(
        Fixture.verdictPayload(Fixture.keyholders[0], req, createdAt = Fixture.rowValidUntil),
        Fixture.keyholders[0],
    )
    expectRejection(FinalReviewRejectionReason.STALE_VERDICT, "created at the exclusive valid_until") {
        accept(listOf(expired) + envelopes.drop(1), trustSet, req)
    }

    // Retention is derived, not declared.
    val wrongRetention = Fixture.envelope(
        Fixture.verdictPayload(Fixture.keyholders[0], req).with(
            "retention_until",
            JsonString(Rfc3339.format(Fixture.verdictCreatedAt.plus(Duration.ofDays(Canon.retentionDays - 1)))),
        ),
        Fixture.keyholders[0],
    )
    expectRejection(FinalReviewRejectionReason.WRONG_RETENTION, "179-day retention") {
        accept(listOf(wrongRetention) + envelopes.drop(1), trustSet, req)
    }

    // A mutated payload no longer verifies.
    val mutated = StrictJson.parse(envelopes[0]) as JsonObject
    val payload = Base64.getDecoder().decode((mutated.members.getValue("payload") as JsonString).value)
    val tampered = Jcs.bytes(
        (StrictJson.parse(payload) as JsonObject).with("outcome", JsonString("FAIL")),
    )
    val relabelled = Jcs.bytes(
        mutated.with("payload", JsonString(Base64.getEncoder().encodeToString(tampered))),
    )
    expectRejection(FinalReviewRejectionReason.SIGNATURE_DOES_NOT_VERIFY, "a relabelled outcome") {
        accept(listOf(relabelled) + envelopes.drop(1), trustSet, req)
    }
    println(
        "PROOF lineage current=${ReviewScope.entries.map {
            "$it=${chained.verdictByScope.getValue(it).envelopeSha256.take(8)}"
        }} presented=${(envelopes + superseding).size} refusals=${refusals()}",
    )
}

/**
 * Criterion #2: success cannot be fabricated.
 *
 * [FinalReviewAcceptance] has a private constructor and one call site, so the
 * only way to obtain one is to satisfy every rule. A `FAIL` is visible to the
 * caller through [FinalReviewVerdicts.current] and refused by
 * [FinalReviewVerdicts.accept].
 */
internal fun testNoFabricatedSuccess() {
    val trustSet = Fixture.trustSet()
    val req = request(trustSet)
    val envelopes = Fixture.passingEnvelopes(req)

    val failing = Fixture.envelope(
        Fixture.verdictPayload(Fixture.keyholders[1], req, outcome = "FAIL"),
        Fixture.keyholders[1],
    )
    val presented = listOf(envelopes[0], failing, envelopes[2])
    val current = FinalReviewVerdicts.current(presented, Fixture.verdictSchema(), req, trustSet, Fixture.FINAL_CANDIDATE)
    checkThat(
        current.getValue(ReviewScope.SECURITY).outcome == "FAIL",
        "the FAIL outcome was laundered into ${current.getValue(ReviewScope.SECURITY).outcome}",
    )
    expectRejection(FinalReviewRejectionReason.WRONG_OUTCOME, "one FAIL among three") {
        accept(presented, trustSet, req)
    }

    // Every rejection reason is a named rule; none of them is a catch-all.
    checkThat(
        FinalReviewRejectionReason.entries.none { it.name == "UNKNOWN" || it.name == "OTHER" },
        "the rejection vocabulary has a catch-all member",
    )

    // The acceptance for the healthy set exists and names exactly one distinct
    // reviewer and key per scope.
    val acceptance = accept(envelopes, trustSet, req)
    checkThat(
        acceptance.verdictByScope.values.map { it.keyId }.toSet().size == ReviewScope.entries.size,
        "the acceptance does not rest on three distinct keys",
    )
    checkThat(
        FinalReviewInputs.finalSummaryBindings(acceptance).values.toSet() ==
            envelopes.map { sha256Hex(it) }.toSet(),
        "the Final Summary bindings are not the exact stored envelope digests",
    )
    println(
        "PROOF no fabricated success reasons=${FinalReviewRejectionReason.entries.size} " +
            "fail_visible=${current.getValue(ReviewScope.SECURITY).outcome} " +
            "accepted_keys=${ReviewScope.entries.map { acceptance.verdictByScope.getValue(it).keyId.take(8) }} " +
            "bindings=${FinalReviewInputs.finalSummaryBindings(acceptance).let { bindings ->
                ReviewScope.entries.map { bindings.getValue(it).take(8) }
            }}",
    )
}
