package bg.openwallet.integration.finalreview

import java.lang.reflect.Modifier
import java.time.Duration
import java.time.Instant
import java.util.concurrent.Callable
import java.util.concurrent.CyclicBarrier
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

private fun accept(bytes: ByteArray, trustSet: FinalReviewerTrustSet): KeyholderChallengeProof =
    KeyholderChallengeVerifier.verify(bytes, Fixture.challengeSchema(), trustSet, Fixture.horizon())

/**
 * Criterion #3, signature half: the duplicate-free exact JCS signed projection
 * verified by a direct Ed25519 signature from the matching row only.
 */
internal fun testChallengeProofContract() {
    val trustSet = Fixture.trustSet()
    val holder = Fixture.keyholders[1]
    val bytes = Fixture.proofBytes(holder, trustSet.sha256)
    val proof = accept(bytes, trustSet)
    checkThat(proof.scope == holder.scope, "the accepted proof is scoped ${proof.scope}")
    checkThat(proof.keyId == holder.keyId, "the accepted proof resolved another key")
    checkThat(proof.sha256 == sha256Hex(bytes), "the recorded proof digest is not the stored octets")

    // The signed projection is exactly the fourteen canon members, and the
    // three unsigned members are outside it.
    val root = StrictJson.parse(bytes) as JsonObject
    checkThat(
        root.members.keys.toList().sorted() == Canon.proofExactFields.sorted(),
        "the proof carries ${root.members.keys}, canon fixes ${Canon.proofExactFields}",
    )
    val projection = KeyholderChallengeVerifier.signedProjection(root)
    val projectionRoot = StrictJson.parse(projection) as JsonObject
    checkThat(
        projectionRoot.members.keys.toList().sorted() == Canon.signedProjectionFields.sorted(),
        "the signed projection is ${projectionRoot.members.keys}",
    )
    checkThat(
        Canon.proofExactFields.toSet() - Canon.signedProjectionFields.toSet() ==
            setOf("signature_b64", "verified_at", "outcome"),
        "canon's unsigned members are not the three this verifier excludes",
    )
    checkThat(
        Jcs.bytes(projectionRoot).contentEquals(projection),
        "the signed projection is not its own canonical form",
    )

    // The signature is over exactly those octets with no prefix and no hash
    // pre-processing: the same key over the whole proof does not verify.
    val overReaching = root.with("signature_b64", JsonString(b64u(holder.sign(bytes))))
    val overReachingBytes = Jcs.bytes(overReaching)
    expectRejection(FinalReviewRejectionReason.SIGNATURE_DOES_NOT_VERIFY, "signature over the whole proof") {
        accept(overReachingBytes, trustSet)
    }
    val prefixed = root.with(
        "signature_b64",
        JsonString(b64u(holder.sign("DSSEv1 ".toByteArray() + projection))),
    )
    val prefixedBytes = Jcs.bytes(prefixed)
    expectRejection(FinalReviewRejectionReason.SIGNATURE_DOES_NOT_VERIFY, "prefixed signature input") {
        accept(prefixedBytes, trustSet)
    }

    // The projection builder is a public entry point of its own, so it is
    // checked directly rather than only through verify(): it refuses to
    // project an object that lacks one of the fourteen members instead of
    // silently producing a shorter projection.
    expectRejection(FinalReviewRejectionReason.WRONG_SIGNED_PROJECTION, "projecting a proof without its nonce") {
        KeyholderChallengeVerifier.signedProjection(root.without("nonce"))
    }

    // One mutated signed member invalidates the signature.
    val mutated = Jcs.bytes(root.with("reviewer_id", JsonString(holder.reviewerId + "x")))
    expectRejection(FinalReviewRejectionReason.WRONG_SCOPE_ROW, "mutated signed member") {
        accept(mutated, trustSet)
    }

    // Criterion #3's "duplicate-free" clause. A member that appears twice has
    // no single meaning: last-wins and first-wins parsers read different proofs
    // out of the same octets, and the signature covers only one of them. The
    // reader refuses such octets outright rather than choosing, so the whole
    // class of parser-disagreement attacks has no representation here.
    val text = bytes.toString(Charsets.UTF_8)
    checkThat(text.startsWith("{\"domain\":"), "the canonical proof no longer begins with its domain member")
    val duplicated = text.replaceFirst(
        "{\"domain\":",
        "{\"domain\":\"${KeyholderChallengeVerifier.DOMAIN}\",\"domain\":",
    ).toByteArray(Charsets.UTF_8)
    checkThat(
        duplicated.size > bytes.size,
        "the duplicate-member proof is not longer than the proof it was built from",
    )
    expectRejection(FinalReviewRejectionReason.NOT_EXACT_JCS, "a proof with a duplicated member") {
        accept(duplicated, trustSet)
    }

    println(
        "PROOF challenge signature scope=${proof.scope} projection_members=${projectionRoot.members.size} " +
            "projection_octets=${projection.size} unsigned=${Canon.proofExactFields.size - Canon.signedProjectionFields.size} " +
            "key=${proof.keyId.take(16)}",
    )
}

/**
 * Criterion #3, horizon half: `reserved_run_start` and `reserved_expires_at`
 * are signed horizon fields distinct from the five-minute proof `expires_at`,
 * and they must equal the horizon later bootstrap-signed and stored in the
 * context.
 */
internal fun testChallengeHorizonBinding() {
    val trustSet = Fixture.trustSet()
    val holder = Fixture.keyholders[0]
    val proof = accept(Fixture.proofBytes(holder, trustSet.sha256), trustSet)
    checkThat(
        proof.reservedRunStart == Fixture.runStart && proof.reservedExpiresAt == Fixture.teardown,
        "the proof did not bind the reserved horizon",
    )
    checkThat(
        Duration.between(proof.issuedAt, proof.expiresAt) == Duration.ofSeconds(Canon.proofWindowSeconds),
        "the proof window is ${Duration.between(proof.issuedAt, proof.expiresAt)}",
    )
    checkThat(
        proof.expiresAt != proof.reservedRunStart && proof.expiresAt != proof.reservedExpiresAt,
        "the proof expiry is not distinct from the signed horizon",
    )

    // The assertion above is made against a fixture built to satisfy the rule,
    // so it survives the rule's deletion and is not coverage. Each half of
    // "expires_at is distinct from both signed horizon fields" is therefore
    // provoked directly: a five-minute proof issued exactly 300 seconds before a
    // horizon endpoint has a valid window, a valid row interval and a valid
    // verified_at, so distinctness is the only rule that can refuse it.
    listOf(Fixture.runStart to "reserved_run_start", Fixture.teardown to "reserved_expires_at")
        .forEach { (endpoint, member) ->
            val collides = Jcs.bytes(
                Fixture.proofObject(
                    holder,
                    trustSet.sha256,
                    issuedAt = endpoint.minusSeconds(Canon.proofWindowSeconds),
                ),
            )
            expectRejection(FinalReviewRejectionReason.PROOF_INTERVAL, "proof expiry equal to $member") {
                accept(collides, trustSet)
            }
        }

    // A proof that binds a horizon other than the reserved one refuses.
    val drifted = Jcs.bytes(
        Fixture.proofObject(
            holder,
            trustSet.sha256,
            reservedEnd = Fixture.teardown.plusSeconds(1),
        ),
    )
    expectRejection(FinalReviewRejectionReason.RESERVED_HORIZON_MISMATCH, "drifted reserved horizon") {
        accept(drifted, trustSet)
    }

    // A window that is not exactly the canon five minutes refuses on both sides.
    listOf(Duration.ofSeconds(Canon.proofWindowSeconds - 1), Duration.ofSeconds(Canon.proofWindowSeconds + 1))
        .forEach { window ->
            val bytes = Jcs.bytes(Fixture.proofObject(holder, trustSet.sha256, window = window))
            expectRejection(FinalReviewRejectionReason.PROOF_INTERVAL, "window $window") {
                accept(bytes, trustSet)
            }
        }

    // The horizon may not change between the challenges and the bootstrap.
    val proofs = Fixture.verifiedProofs(trustSet)
    val transaction = PreactivationTransaction.of(trustSet, Fixture.horizon(), proofs)
    val changed = ReservedRunHorizon.of(
        Fixture.runId,
        Rfc3339.format(Fixture.runStart),
        Rfc3339.format(Fixture.teardown.plusSeconds(3600)),
    )
    expectRejection(FinalReviewRejectionReason.RESERVED_HORIZON_MISMATCH, "horizon changed before bootstrap") {
        transaction.activate(NonceLedger(), Fixture.timeline(), changed)
    }

    // The reserved horizon itself must satisfy canon's run-duration bounds.
    expectRejection(FinalReviewRejectionReason.RESERVED_HORIZON_INVALID, "exactly 24 hours") {
        ReservedRunHorizon.of(
            Fixture.runId,
            Rfc3339.format(Fixture.runStart),
            Rfc3339.format(Fixture.runStart.plus(Duration.ofHours(Canon.minimumRunHours))),
        )
    }
    expectRejection(FinalReviewRejectionReason.RESERVED_HORIZON_INVALID, "beyond 30 days") {
        ReservedRunHorizon.of(
            Fixture.runId,
            Rfc3339.format(Fixture.runStart),
            Rfc3339.format(Fixture.runStart.plus(Duration.ofDays(Canon.maximumRunDays)).plusSeconds(1)),
        )
    }
    println(
        "PROOF horizon reserved=[${proof.reservedRunStart},${proof.reservedExpiresAt}] " +
            "proof=[${proof.issuedAt},${proof.expiresAt}] window=${Duration.between(proof.issuedAt, proof.expiresAt)} " +
            "distinct=${setOf(proof.reservedRunStart, proof.reservedExpiresAt, proof.expiresAt).size}",
    )
}

/** Criterion #3: the 32-octet one-use nonce, consumed atomically, refusing replay. */
internal fun testChallengeNonceOneUse() {
    val trustSet = Fixture.trustSet()
    val proofs = Fixture.verifiedProofs(trustSet)
    checkThat(
        proofs.map { it.nonceSha256 }.toSet().size == proofs.size,
        "the three fixture proofs do not carry distinct nonces",
    )

    val ledger = NonceLedger()
    val transaction = PreactivationTransaction.of(trustSet, Fixture.horizon(), proofs)
    val context = transaction.activate(ledger, Fixture.timeline(), Fixture.horizon())
    checkThat(ledger.consumedCount == proofs.size, "the ledger consumed ${ledger.consumedCount} nonces")
    checkThat(
        context.proofSha256ByScope.keys == ReviewScope.entries.toSet(),
        "the activated context covers ${context.proofSha256ByScope.keys}",
    )

    // Replay: the same proofs cannot activate a second time.
    expectRejection(FinalReviewRejectionReason.NONCE_REPLAYED, "replayed activation") {
        PreactivationTransaction.of(trustSet, Fixture.horizon(), proofs)
            .activate(ledger, Fixture.timeline(), Fixture.horizon())
    }
    checkThat(ledger.consumedCount == proofs.size, "a refused replay changed the ledger")

    // Sequential replay does not prove atomicity: two callers can both pass a
    // check-then-add before either has recorded the batch. Release all callers
    // from one barrier against one ledger and require one activation, with
    // every loser receiving the exact named replay refusal. Repeating the
    // collision makes the behavioural half sensitive to a missing monitor;
    // the modifier assertion makes removal deterministic rather than scheduler
    // dependent.
    val concurrentThreads = 16
    val concurrentRounds = 64
    var concurrentActivations = 0
    var concurrentRefusals = 0
    val executor = Executors.newFixedThreadPool(concurrentThreads)
    try {
        repeat(concurrentRounds) { round ->
            val raceLedger = NonceLedger()
            val barrier = CyclicBarrier(concurrentThreads)
            val outcomes = (0 until concurrentThreads).map {
                executor.submit(
                    Callable<Any> {
                        barrier.await()
                        var activated: ActivatedRunContext? = null
                        val refusal = captureRejection {
                            activated = transaction.activate(raceLedger, Fixture.timeline(), Fixture.horizon())
                        }
                        refusal?.reason ?: requireNotNull(activated)
                    },
                )
            }.map { it.get(30, TimeUnit.SECONDS) }
            val activated = outcomes.filterIsInstance<ActivatedRunContext>()
            val declined = outcomes.filterIsInstance<FinalReviewRejectionReason>()
            checkThat(
                activated.size == 1,
                "round $round activated ${activated.size} simultaneous callers instead of exactly one",
            )
            checkThat(
                declined.size == concurrentThreads - 1 &&
                    declined.all { it == FinalReviewRejectionReason.NONCE_REPLAYED },
                "round $round declined callers as $declined instead of named NONCE_REPLAYED refusals",
            )
            checkThat(
                raceLedger.consumedCount == proofs.size,
                "round $round retained ${raceLedger.consumedCount} nonce rows after the collision",
            )
            concurrentActivations += activated.size
            concurrentRefusals += declined.size
        }
    } finally {
        executor.shutdownNow()
        checkThat(
            executor.awaitTermination(30, TimeUnit.SECONDS),
            "the nonce concurrency executor did not terminate",
        )
    }
    val consumeMethod = NonceLedger::class.java.declaredMethods.single { it.name.startsWith("consumeAtomically") }
    checkThat(
        Modifier.isSynchronized(consumeMethod.modifiers),
        "NonceLedger.consumeAtomically is not synchronized",
    )

    // A nonce of any other length is unrepresentable rather than detected: the
    // committed schema fixes the encoded nonce at exactly the 43 base64url
    // characters that decode to the profile's 32 octets, so a 31- or 33-octet
    // nonce cannot reach the one-use rules at all.
    listOf(Canon.nonceOctets - 1, Canon.nonceOctets + 1).forEach { octets ->
        val bytes = Jcs.bytes(
            Fixture.proofObject(Fixture.keyholders[0], trustSet.sha256, nonce = ByteArray(octets.toInt()) { 1 }),
        )
        expectRejection(FinalReviewRejectionReason.SCHEMA_VIOLATION, "$octets-octet nonce") {
            accept(bytes, trustSet)
        }
    }
    val decoded = java.util.Base64.getUrlDecoder()
        .decode((StrictJson.parse(Fixture.proofBytes(Fixture.keyholders[0], trustSet.sha256)) as JsonObject).let {
            (it.members.getValue("nonce") as JsonString).value
        })
    checkThat(
        decoded.size.toLong() == Canon.nonceOctets,
        "the accepted nonce decodes to ${decoded.size} octets, canon fixes ${Canon.nonceOctets}",
    )

    // A batch that reuses one nonce across two scopes refuses, and the refusal
    // is atomic: a fresh ledger records nothing.
    val sharedNonce = ByteArray(Canon.nonceOctets.toInt()) { 5 }
    val sharedProofs = Fixture.keyholders.map { holder ->
        accept(Jcs.bytes(Fixture.proofObject(holder, trustSet.sha256, nonce = sharedNonce)), trustSet)
    }
    val freshLedger = NonceLedger()
    expectRejection(FinalReviewRejectionReason.NONCE_NOT_ONE_USE, "one nonce for three scopes") {
        PreactivationTransaction.of(trustSet, Fixture.horizon(), sharedProofs)
            .activate(freshLedger, Fixture.timeline(), Fixture.horizon())
    }
    checkThat(freshLedger.consumedCount == 0, "a refused batch consumed ${freshLedger.consumedCount} nonces")

    // A partially conflicting batch also leaves nothing behind.
    val partialLedger = NonceLedger()
    PreactivationTransaction.of(trustSet, Fixture.horizon(), proofs)
        .activate(partialLedger, Fixture.timeline(), Fixture.horizon())
    val replacement = Fixture.keyholders.map { holder ->
        accept(
            Jcs.bytes(
                Fixture.proofObject(
                    holder,
                    trustSet.sha256,
                    nonce = ByteArray(Canon.nonceOctets.toInt()) { (holder.scope.ordinal * 64 + it + 200).toByte() },
                ),
            ),
            trustSet,
        )
    }
    val replacementTransaction = PreactivationTransaction.of(trustSet, Fixture.horizon(), replacement)
    expectRejection(
        FinalReviewRejectionReason.CHALLENGE_SLOT_ALREADY_CONSUMED,
        "fresh nonces into a consumed scope slot",
    ) {
        PreactivationTransaction.of(trustSet, Fixture.horizon(), replacement)
            .activate(partialLedger, Fixture.timeline(), Fixture.horizon())
    }
    checkThat(
        partialLedger.consumedCount == proofs.size,
        "a refused second batch left ${partialLedger.consumedCount} entries",
    )

    // Different nonce batches still compete for the same three run/trust-set/
    // scope slots. Release eight callers for each batch through one barrier:
    // one batch wins once, its seven peers see NONCE_REPLAYED, and all eight
    // callers carrying the other batch see CHALLENGE_SLOT_ALREADY_CONSUMED.
    // This is the other half of atomic consumption; checking identical nonces
    // alone would never prove that slot consumption shares the same monitor.
    val slotRounds = 32
    var slotActivations = 0
    var slotNonceRefusals = 0
    var slotConsumedRefusals = 0
    val slotExecutor = Executors.newFixedThreadPool(concurrentThreads)
    try {
        repeat(slotRounds) { round ->
            val raceLedger = NonceLedger()
            val barrier = CyclicBarrier(concurrentThreads)
            val outcomes = (0 until concurrentThreads).map { caller ->
                slotExecutor.submit(
                    Callable<Any> {
                        barrier.await()
                        var activated: ActivatedRunContext? = null
                        val refusal = captureRejection {
                            val contender = if (caller % 2 == 0) transaction else replacementTransaction
                            activated = contender.activate(raceLedger, Fixture.timeline(), Fixture.horizon())
                        }
                        refusal?.reason ?: requireNotNull(activated)
                    },
                )
            }.map { it.get(30, TimeUnit.SECONDS) }
            val activated = outcomes.filterIsInstance<ActivatedRunContext>()
            val declined = outcomes.filterIsInstance<FinalReviewRejectionReason>()
            val nonceRefusals = declined.count { it == FinalReviewRejectionReason.NONCE_REPLAYED }
            val consumedRefusals = declined.count {
                it == FinalReviewRejectionReason.CHALLENGE_SLOT_ALREADY_CONSUMED
            }
            checkThat(
                activated.size == 1,
                "same-slot round $round activated ${activated.size} callers instead of exactly one",
            )
            checkThat(
                nonceRefusals == concurrentThreads / 2 - 1 && consumedRefusals == concurrentThreads / 2,
                "same-slot round $round refused nonce=$nonceRefusals slot=$consumedRefusals; " +
                    "expected ${concurrentThreads / 2 - 1}/${concurrentThreads / 2}: $declined",
            )
            checkThat(
                raceLedger.consumedCount == proofs.size,
                "same-slot round $round retained ${raceLedger.consumedCount} nonce rows",
            )
            slotActivations += activated.size
            slotNonceRefusals += nonceRefusals
            slotConsumedRefusals += consumedRefusals
        }
    } finally {
        slotExecutor.shutdownNow()
        checkThat(
            slotExecutor.awaitTermination(30, TimeUnit.SECONDS),
            "the same-slot concurrency executor did not terminate",
        )
    }
    println(
        "PROOF nonce octets=${Canon.nonceOctets} decoded=${decoded.size} " +
            "distinct=${proofs.map { it.nonceSha256 }.toSet().size} consumed=${ledger.consumedCount} " +
            "atomic_residue=${freshLedger.consumedCount} concurrent_threads=$concurrentThreads " +
            "concurrent_rounds=$concurrentRounds activations=$concurrentActivations " +
            "concurrent_refusals=$concurrentRefusals slot_rounds=$slotRounds " +
            "slot_activations=$slotActivations slot_nonce_refusals=$slotNonceRefusals " +
            "slot_consumed_refusals=$slotConsumedRefusals refusals=${refusals()}",
    )
}

/**
 * Criterion #3: exactly three ordered `PASS` proofs, and the whole activation
 * transaction strictly before every proof expires.
 */
internal fun testChallengeActivationOrder() {
    val trustSet = Fixture.trustSet()
    val proofs = Fixture.verifiedProofs(trustSet)
    checkThat(
        proofs.map { it.scope.name } == Canon.scopeEnum,
        "the fixture proofs are ${proofs.map { it.scope.name }}",
    )

    // Missing, extra, duplicate and out-of-order sets all refuse.
    expectRejection(FinalReviewRejectionReason.WRONG_SCOPE_ORDER, "two proofs") {
        PreactivationTransaction.of(trustSet, Fixture.horizon(), proofs.take(2))
    }
    expectRejection(FinalReviewRejectionReason.WRONG_SCOPE_ORDER, "four proofs") {
        PreactivationTransaction.of(trustSet, Fixture.horizon(), proofs + proofs[0])
    }
    expectRejection(FinalReviewRejectionReason.WRONG_SCOPE_ORDER, "reversed proofs") {
        PreactivationTransaction.of(trustSet, Fixture.horizon(), proofs.reversed())
    }

    val transaction = PreactivationTransaction.of(trustSet, Fixture.horizon(), proofs)
    val earliestExpiry = proofs.minOf { it.expiresAt }
    val latestVerification = proofs.maxOf { it.verifiedAt }

    // Every step must land strictly before the earliest proof expiry.
    ActivationStep.entries.forEach { late ->
        val instants = LinkedHashMap<ActivationStep, Instant>()
        ActivationStep.entries.forEach { step ->
            instants[step] = if (step.ordinal >= late.ordinal) earliestExpiry else Fixture.timeline().at(step)
        }
        expectRejection(
            FinalReviewRejectionReason.ACTIVATION_AFTER_PROOF_EXPIRY,
            "$late at the expiry instant",
        ) {
            transaction.activate(NonceLedger(), ActivationTimeline.of(instants), Fixture.horizon())
        }
    }

    // Bootstrap signing must be strictly after the last proof verification.
    val early = LinkedHashMap(Fixture.timeline().steps().toMap())
    early[ActivationStep.EXTERNAL_HANDOFF_READINESS_VERIFIED] = latestVerification
    early[ActivationStep.BOOTSTRAP_SIGNED] = latestVerification
    expectRejection(FinalReviewRejectionReason.ACTIVATION_ORDER, "bootstrap at the last verification") {
        transaction.activate(NonceLedger(), ActivationTimeline.of(early), Fixture.horizon())
    }

    // The declared sequence itself must be non-decreasing.
    val swapped = LinkedHashMap(Fixture.timeline().steps().toMap())
    swapped[ActivationStep.TEARDOWN_TRIGGER_INSTALLED] = Fixture.challengeIssuedAt.plusSeconds(90)
    expectRejection(FinalReviewRejectionReason.ACTIVATION_ORDER, "trigger before bootstrap") {
        ActivationTimeline.of(swapped)
    }
    expectRejection(FinalReviewRejectionReason.ACTIVATION_ORDER, "incomplete timeline") {
        ActivationTimeline.of(Fixture.timeline().steps().toMap() - ActivationStep.CONTEXT_LOCK_WRITTEN)
    }

    val context = transaction.activate(NonceLedger(), Fixture.timeline(), Fixture.horizon())
    checkThat(
        ActivationStep.entries.all { context.timeline.at(it).isBefore(earliestExpiry) },
        "an activated step is not strictly before the earliest proof expiry",
    )
    println(
        "PROOF activation steps=${ActivationStep.entries.size} " +
            "last_verification=$latestVerification earliest_expiry=$earliestExpiry " +
            "bootstrap=${context.timeline.at(ActivationStep.BOOTSTRAP_SIGNED)} " +
            "lock=${context.timeline.at(ActivationStep.CONTEXT_LOCK_WRITTEN)} run=${context.runId}",
    )
}

/**
 * Criterion #3: shared, cross-scope, wrong-pin, wrong-identity, wrong-interval
 * and wrong-outcome proofs all refuse.
 */
internal fun testChallengeRefusals() {
    val trustSet = Fixture.trustSet()
    val privacy = Fixture.keyholders[0]
    val security = Fixture.keyholders[1]

    // Cross-scope: the SECURITY keyholder answers the PRIVACY challenge.
    val crossScope = Jcs.bytes(
        Fixture.proofObject(privacy, trustSet.sha256, signer = security),
    )
    expectRejection(FinalReviewRejectionReason.SIGNATURE_DOES_NOT_VERIFY, "SECURITY key for PRIVACY scope") {
        accept(crossScope, trustSet)
    }

    // Claiming another scope's identity in the PRIVACY row's own proof.
    val wrongIdentity = Jcs.bytes(
        Fixture.proofObject(privacy, trustSet.sha256, reviewerId = security.reviewerId),
    )
    expectRejection(FinalReviewRejectionReason.WRONG_SCOPE_ROW, "another row's reviewer id") {
        accept(wrongIdentity, trustSet)
    }
    val wrongKey = Jcs.bytes(Fixture.proofObject(privacy, trustSet.sha256, keyId = security.keyId))
    expectRejection(FinalReviewRejectionReason.WRONG_SCOPE_ROW, "another row's key id") {
        accept(wrongKey, trustSet)
    }

    // A proof bound to a different trust set is not admitted by this pin.
    val otherPin = Jcs.bytes(
        Fixture.proofObject(privacy, sha256Hex("another trust set".toByteArray())),
    )
    expectRejection(FinalReviewRejectionReason.CALLER_PIN_MISMATCH, "another trust set's proof") {
        accept(otherPin, trustSet)
    }

    // A different run's proof is refused.
    val otherRun = Jcs.bytes(
        Fixture.proofObject(privacy, trustSet.sha256, run = b64u(ByteArray(16) { 4 })),
    )
    expectRejection(FinalReviewRejectionReason.WRONG_RUN, "another run's proof") { accept(otherRun, trustSet) }

    // Intervals: issued before the row opens, expiring after it closes, and a
    // verification outside the proof window.
    val early = Jcs.bytes(
        Fixture.proofObject(privacy, trustSet.sha256, issuedAt = Fixture.rowValidFrom.minusSeconds(1)),
    )
    expectRejection(FinalReviewRejectionReason.PROOF_OUTSIDE_ROW_VALIDITY, "issued before valid_from") {
        accept(early, trustSet)
    }
    val late = Jcs.bytes(
        Fixture.proofObject(
            privacy,
            trustSet.sha256,
            issuedAt = Fixture.rowValidUntil.minus(Duration.ofSeconds(Canon.proofWindowSeconds - 1)),
        ),
    )
    expectRejection(FinalReviewRejectionReason.PROOF_OUTSIDE_ROW_VALIDITY, "expiring after valid_until") {
        accept(late, trustSet)
    }
    val lateVerification = Jcs.bytes(
        Fixture.proofObject(
            privacy,
            trustSet.sha256,
            verifiedOffset = Duration.ofSeconds(Canon.proofWindowSeconds),
        ),
    )
    expectRejection(FinalReviewRejectionReason.VERIFIED_AT_ORDER, "verified at the expiry instant") {
        accept(lateVerification, trustSet)
    }

    // Outcome: only PASS is a proof. The committed schema pins `outcome` with
    // `const: "PASS"`, so a `FAIL` proof is refused as a schema violation and
    // the verifier's own WRONG_OUTCOME check below it is never reached. That
    // check is a declared second layer rather than provoked coverage — see
    // `schemaMaskedBranches` — and pinning the exact reason here is what turns
    // a future schema relaxation into a failure instead of silence.
    val failing = Jcs.bytes(Fixture.proofObject(privacy, trustSet.sha256, outcome = "FAIL"))
    expectRejection(FinalReviewRejectionReason.SCHEMA_VIOLATION, "a FAIL challenge outcome") {
        accept(failing, trustSet)
    }

    // The same shape for the proof's signature length: the schema fixes it at
    // exactly the 86 base64url characters that decode to 64 octets, so the
    // verifier's own 64-octet check is a second layer too.
    val shortSignature = Jcs.bytes(
        (StrictJson.parse(Fixture.proofBytes(privacy, trustSet.sha256)) as JsonObject)
            .with("signature_b64", JsonString(b64u(ByteArray(63)))),
    )
    expectRejection(FinalReviewRejectionReason.SCHEMA_VIOLATION, "a 63-octet proof signature") {
        accept(shortSignature, trustSet)
    }

    // A missing signed member cannot be projected.
    val truncated = Jcs.bytes(
        (StrictJson.parse(Fixture.proofBytes(privacy, trustSet.sha256)) as JsonObject).without("nonce"),
    )
    expectRejection(FinalReviewRejectionReason.SCHEMA_VIOLATION, "a proof without its nonce") {
        accept(truncated, trustSet)
    }
    println(
        "PROOF challenge refusals cross_scope=${privacy.scope}/${security.scope} " +
            "row_validity=[${Fixture.rowValidFrom},${Fixture.rowValidUntil}] " +
            "window=${Canon.proofWindowSeconds}s count=${refusals().size} refusals=${refusals()}",
    )
}

/**
 * A `List` that answers honestly while it is inspected and lies afterwards.
 *
 * The first [honestReads] reads return the honest elements and every read after
 * that returns the substitute. No mutation is involved and the caller keeps no
 * handle: `List` is an interface, so the substitution needs nothing but an
 * implementation of it.
 *
 * A factory that snapshots on first contact reads this list exactly once
 * through — [honest].size reads — and never sees the substitute at all, so the
 * outcome is identical to presenting the honest elements as a plain list. Any
 * other ordering reads it again, and what the second read returns is the
 * caller's choice. [honestReads] is varied by the probes so that the second read
 * lands both on a validation pass and on the copy itself.
 */
private class SubstitutingList<T>(
    private val honest: List<T>,
    private val substitute: List<T>,
    private val honestReads: Int = honest.size,
) : AbstractList<T>() {
    var reads: Int = 0
        private set

    override val size: Int get() = honest.size

    override fun get(index: Int): T {
        val source = if (reads < honestReads) honest else substitute
        reads++
        return source[index]
    }
}

/**
 * The same substitution for a `Map`: the first traversal is honest, every later
 * one is not.
 *
 * `size` is answered from the honest map directly rather than inherited.
 * `AbstractMap` derives its size from `entries`, which would spend the one
 * honest traversal on a question nobody asked and make this probe report a
 * substitution the module never suffered.
 */
private class SubstitutingMap<K, V>(
    private val honest: Map<K, V>,
    private val substitute: Map<K, V>,
) : AbstractMap<K, V>() {
    var traversals: Int = 0
        private set

    override val size: Int get() = honest.size

    override val entries: Set<Map.Entry<K, V>>
        get() {
            val source = if (traversals == 0) honest else substitute
            traversals++
            return source.entries
        }
}

/**
 * Criteria #1 and #3: what this module validated is what this module keeps.
 *
 * Two different mechanisms have breached this property in this module, and both
 * are probed here.
 *
 * *Mutation.* Three inputs the module refuses up front were accepted when the
 * caller presented a valid set, kept its `MutableList` or `MutableMap`, and
 * swapped the contents afterwards — a foreign trust set, a changed reserved
 * horizon and a broken step order. `List` and `Map` are read-only *views* in
 * Kotlin, so validating one and storing that same reference validated nothing.
 *
 * *Substitution.* Freezing the collection was not enough on its own, because
 * the freeze happened after the checks. A caller's `List` implementation that
 * returned the honest proofs while every per-proof rule ran, and a substitute
 * once the copy was finally taken, produced an [ActivatedRunContext] binding a
 * proof that was never checked against the caller-pinned trust set. The fix is
 * ordering, not detection: the copy is taken on first contact and every rule
 * reads the copy, so there is no second read to poison.
 *
 * Each probe runs twice. The control presents the bad input up front and must
 * be refused by name, which is what proves the rule exists at all. The escape
 * then presents it the crooked way and requires the validated object to be
 * unchanged.
 */
internal fun testPostValidationMutation() {
    val trustSet = Fixture.trustSet()
    val horizon = Fixture.horizon()
    val proofs = Fixture.verifiedProofs(trustSet)
    val expectedDigests = proofs.map { it.sha256 }

    // A second, genuinely different trust set: same keyholders, different row
    // validity, therefore different octets and a different digest.
    val foreignBytes = Jcs.bytes(
        Fixture.trustSetObject(validFrom = Fixture.rowValidFrom.minusSeconds(3600)),
    )
    val foreignTrustSet = FinalReviewerTrustSet.accept(
        foreignBytes,
        Fixture.trustSetSchema(),
        sha256Hex(foreignBytes),
        horizon,
        Fixture.runKeyRegister(),
    )
    checkThat(foreignTrustSet.sha256 != trustSet.sha256, "the foreign trust set is the pinned one")
    val foreignProof = KeyholderChallengeVerifier.verify(
        Jcs.bytes(Fixture.proofObject(Fixture.keyholders[0], foreignTrustSet.sha256)),
        Fixture.challengeSchema(),
        foreignTrustSet,
        horizon,
    )

    // Probe 1, control: a proof bound to a foreign trust set, presented up front.
    expectRejection(FinalReviewRejectionReason.CALLER_PIN_MISMATCH, "foreign trust set presented up front") {
        PreactivationTransaction.of(trustSet, horizon, listOf(foreignProof) + proofs.drop(1))
    }

    // Probe 1, escape: the same proof swapped in after the pin check passed.
    val liveProofs = proofs.toMutableList()
    val pinnedTransaction = PreactivationTransaction.of(trustSet, horizon, liveProofs)
    liveProofs[0] = foreignProof
    checkThat(
        pinnedTransaction.proofs.map { it.sha256 } == expectedDigests,
        "a post-validation swap changed the validated proofs: " +
            "${pinnedTransaction.proofs.map { it.sha256.take(8) }}",
    )
    checkThat(
        pinnedTransaction.proofs.all { Digests.digestsMatch(it.trustSetSha256, trustSet.sha256) },
        "the transaction now carries a proof bound to another trust set",
    )
    val pinnedContext = pinnedTransaction.activate(NonceLedger(), Fixture.timeline(), horizon)
    checkThat(
        pinnedContext.proofSha256ByScope[ReviewScope.PRIVACY] == expectedDigests[0],
        "the activated context binds ${pinnedContext.proofSha256ByScope[ReviewScope.PRIVACY]}, " +
            "not the verified ${expectedDigests[0]}",
    )
    checkThat(
        pinnedContext.trustSetSha256 == trustSet.sha256,
        "the activated context binds another trust set",
    )

    // Probe 2, control: a proof binding a horizon other than the reserved one.
    val driftedHorizon = ReservedRunHorizon.of(
        Fixture.runId,
        Rfc3339.format(Fixture.runStart),
        Rfc3339.format(Fixture.teardown.plusSeconds(3600)),
    )
    val driftedProof = KeyholderChallengeVerifier.verify(
        Jcs.bytes(
            Fixture.proofObject(
                Fixture.keyholders[1],
                trustSet.sha256,
                reservedEnd = Fixture.teardown.plusSeconds(3600),
            ),
        ),
        Fixture.challengeSchema(),
        trustSet,
        driftedHorizon,
    )
    expectRejection(FinalReviewRejectionReason.RESERVED_HORIZON_MISMATCH, "changed horizon presented up front") {
        PreactivationTransaction.of(trustSet, horizon, listOf(proofs[0], driftedProof, proofs[2]))
    }

    // Probe 2, escape: the horizon changed after the per-proof check passed.
    val liveHorizonProofs = proofs.toMutableList()
    val horizonTransaction = PreactivationTransaction.of(trustSet, horizon, liveHorizonProofs)
    liveHorizonProofs[1] = driftedProof
    checkThat(
        horizonTransaction.proofs.all {
            it.reservedRunStart == Fixture.runStart && it.reservedExpiresAt == Fixture.teardown
        },
        "a post-validation swap changed the reserved horizon the proofs bind: " +
            "${horizonTransaction.proofs.map { it.reservedExpiresAt }}",
    )
    val horizonContext = horizonTransaction.activate(NonceLedger(), Fixture.timeline(), horizon)
    checkThat(
        horizonContext.expiresAt == Fixture.teardown && horizonContext.runStart == Fixture.runStart,
        "the activated context binds [${horizonContext.runStart}, ${horizonContext.expiresAt}]",
    )
    checkThat(
        horizonContext.proofSha256ByScope[ReviewScope.SECURITY] == expectedDigests[1],
        "the activated context binds a proof that was never verified against the reserved horizon",
    )

    // Probe 3, control: a decreasing step sequence, presented up front.
    val validated = Fixture.timeline().steps().toMap()
    val broken = LinkedHashMap(validated)
    broken[ActivationStep.BOOTSTRAP_SIGNED] = Fixture.challengeIssuedAt.plusSeconds(3)
    expectRejection(FinalReviewRejectionReason.ACTIVATION_ORDER, "broken step order presented up front") {
        ActivationTimeline.of(broken)
    }

    // Probe 3, escape: the order broken after `init` validated it.
    val liveInstants = LinkedHashMap(validated)
    val timeline = ActivationTimeline.of(liveInstants)
    liveInstants[ActivationStep.BOOTSTRAP_SIGNED] = Fixture.challengeIssuedAt.plusSeconds(3)
    liveInstants[ActivationStep.CONTEXT_LOCK_WRITTEN] = Fixture.challengeIssuedAt.plusSeconds(2)
    checkThat(
        timeline.steps().toMap() == validated,
        "a post-validation edit changed the validated timeline: ${timeline.steps()}",
    )
    checkThat(
        ActivationStep.entries.zipWithNext().all { (earlier, later) ->
            !timeline.at(earlier).isAfter(timeline.at(later))
        },
        "the timeline sequence is no longer non-decreasing",
    )
    val timelineContext = PreactivationTransaction.of(trustSet, horizon, proofs)
        .activate(NonceLedger(), timeline, horizon)
    checkThat(
        timelineContext.timeline.steps().toMap() == validated,
        "the activated context carries a timeline nobody validated",
    )

    // Probe 4, the substitution escape. The control is probe 1's: the same
    // foreign-trust-set proof presented up front is CALLER_PIN_MISMATCH. Here
    // the caller presents a `List` that returns the honest three proofs for the
    // first `honestReads` reads and the foreign proof afterwards.
    //
    // The property required is that the substitution has no effect whatever: a
    // list read once through cannot be distinguished from a plain list of the
    // same elements, so the outcome must be acceptance with the honest
    // bindings. A refusal counts as a failure here, not as a save — it means
    // the module read the caller's list a second time and merely happened to
    // dislike what it got back.
    //
    // Every threshold from one full traversal upwards is required to hold,
    // rather than one tuned number. Which read a wrong ordering would poison
    // depends on how many passes it makes and even on how many of them build a
    // failure message, so a single threshold would be a guess about the shape of
    // a defect that has not been written yet. Below one full traversal the
    // caller has simply presented different elements, which is a different input
    // and not this property.
    val substitute = listOf(foreignProof) + proofs.drop(1)
    var substitutionReads = 0
    (proofs.size..proofs.size * 4).forEach { honestReads ->
        val substituting = SubstitutingList(proofs, substitute, honestReads)
        var refusal: FinalReviewRejectionReason? = null
        var boundPrivacy: String? = null
        var transactionDigests: List<String> = emptyList()
        val captured = captureRejection {
            val snapshotTransaction = PreactivationTransaction.of(trustSet, horizon, substituting)
            transactionDigests = snapshotTransaction.proofs.map { it.sha256 }
            boundPrivacy = snapshotTransaction
                .activate(NonceLedger(), Fixture.timeline(), horizon)
                .proofSha256ByScope[ReviewScope.PRIVACY]
        }
        refusal = captured?.reason
        substitutionReads = substituting.reads
        checkThat(
            refusal == null,
            "a list substituting after $honestReads reads was refused $refusal, so the module read it " +
                "more than once; a snapshot taken on first contact cannot tell it from a plain list",
        )
        checkThat(
            substituting.reads == proofs.size,
            "the caller's list was read ${substituting.reads} times for ${proofs.size} proofs " +
                "with honestReads=$honestReads; a second read is a second chance to substitute",
        )
        checkThat(
            transactionDigests == expectedDigests,
            "a substituted proof reached the transaction with honestReads=$honestReads: " +
                "${transactionDigests.map { it.take(8) }}",
        )
        checkThat(
            boundPrivacy == expectedDigests[0],
            "the activated context binds ${boundPrivacy?.take(8)} with honestReads=$honestReads, " +
                "which was never checked against the caller-pinned trust set; " +
                "the verified PRIVACY proof is ${expectedDigests[0].take(8)} and the foreign proof " +
                "the caller substituted is ${foreignProof.sha256.take(8)}",
        )
    }

    // Probe 5, criterion #1: the same substitution against the run-key register,
    // whose table is what refuses a run or OPS-KEYS key in a reviewer row. The
    // register is checked for catalogue coverage and then turned into a digest
    // table, so it used to be read twice. Both maps below cover the catalogue,
    // so the coverage check cannot tell them apart; only the table differs.
    val poisonedRows = Fixture.registerRows(
        mapOf("evidence-dsse-signer" to sha256Hex(Fixture.keyholders[0].spki)),
    )
    val blindRows = poisonedRows.mapValues { RunKeyRegister.NO_ASYMMETRIC_PUBLIC_KEY }
    val trustSetBytes = Jcs.bytes(Fixture.trustSetObject())
    val catalogue = Fixture.catalogueBytes()
    fun acceptWith(rows: Map<String, String>) = FinalReviewerTrustSet.accept(
        trustSetBytes,
        Fixture.trustSetSchema(),
        sha256Hex(trustSetBytes),
        horizon,
        RunKeyRegister.of(catalogue, sha256Hex(catalogue), rows),
    )
    // Control A: the poisoned register presented plainly refuses the row.
    expectRejection(FinalReviewRejectionReason.FORBIDDEN_KEY_PROVENANCE, "poisoned register up front") {
        acceptWith(poisonedRows)
    }
    // Control B: the blind register is what the escape would have bought — it
    // covers the catalogue and classifies nothing, so the same row is accepted.
    checkThat(
        acceptWith(blindRows).rows.size == ReviewScope.entries.size,
        "the blind register does not accept the trust set, so probe 5 compares nothing",
    )
    // The escape: honest on the traversal that is copied, blind on every later one.
    val substitutingRows = SubstitutingMap(poisonedRows, blindRows)
    expectRejection(FinalReviewRejectionReason.FORBIDDEN_KEY_PROVENANCE, "substituted register") {
        acceptWith(substitutingRows)
    }
    checkThat(
        substitutingRows.traversals == 1,
        "the caller's register was traversed ${substitutingRows.traversals} times; " +
            "a second traversal is a second chance to substitute",
    )

    // Probe 6: the same substitution against the timeline, which has taken its
    // snapshot before validating since attempt 3 and is required to stay that
    // way. Probe 3's control is this probe's control.
    val substitutingInstants = SubstitutingMap(validated, LinkedHashMap(validated).also {
        it[ActivationStep.BOOTSTRAP_SIGNED] = Fixture.challengeIssuedAt.plusSeconds(3)
    })
    var timelineRefusal: FinalReviewRejectionReason? = null
    var timelineSteps: Map<ActivationStep, Instant> = emptyMap()
    val capturedTimeline = captureRejection {
        timelineSteps = ActivationTimeline.of(substitutingInstants).steps().toMap()
    }
    timelineRefusal = capturedTimeline?.reason
    checkThat(
        timelineRefusal == null,
        "a substituting timeline map was refused $timelineRefusal, so the timeline read it more than " +
            "once; a snapshot taken on first contact cannot tell it from a plain map",
    )
    checkThat(
        timelineSteps == validated,
        "a substituted instant reached the timeline: $timelineSteps",
    )
    checkThat(
        substitutingInstants.traversals == 1,
        "the caller's timeline map was traversed ${substitutingInstants.traversals} times",
    )

    println(
        "PROOF post-validation mutation probes=6 " +
            "pinned=${pinnedContext.proofSha256ByScope[ReviewScope.PRIVACY]?.take(8)} " +
            "horizon=[${horizonContext.runStart},${horizonContext.expiresAt}] " +
            "bootstrap=${timelineContext.timeline.at(ActivationStep.BOOTSTRAP_SIGNED)} " +
            "list_reads=$substitutionReads/${proofs.size} " +
            "register_traversals=${substitutingRows.traversals} " +
            "timeline_traversals=${substitutingInstants.traversals} " +
            "substitution_thresholds=${proofs.size}..${proofs.size * 4} " +
            "controls=${refusals()}",
    )
}
