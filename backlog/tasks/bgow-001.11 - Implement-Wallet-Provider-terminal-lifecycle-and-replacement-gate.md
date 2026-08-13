---
id: BGOW-001.11
title: Implement Wallet Provider terminal lifecycle and replacement gate
status: Done
assignee: []
created_date: '2026-07-22 09:01'
updated_date: '2026-07-27 17:33'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.10
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/components/app-selfcare.md
  - docs/components/svc-wp.md
  - docs/delivery/work-packages.md
  - docs/governance/decisions/DEC-029.md
  - docs/governance/risks.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/services.md
modified_files:
  - services/wallet-provider
parent_task_id: BGOW-001
type: task
ordinal: 12000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-30
Blocking decisions: none

Outcome: implement project hold, authenticated terminal revocation, complete WIA/KA/PoA invalidation outbox and one-for-one replacement without key restoration.
requirement_ids: SRV-005; SRV-017; SRV-020; SRV-029; SRV-033
control_ids: SRV-029-C04; SRV-033-C05
acceptance_ids: ACC-008; ACC-033; ACC-039; ACC-041; ACC-044; ACC-055; ACC-068–ACC-069
contract_ids: CTR-010; CTR-015; CTR-024
journey_ids: J-07; J-21; J-27
risk_ids: R-19; R-22; R-24–R-26; R-29
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Independent authentication distinguishes reversible project hold from terminal unit revocation and rejects unauthenticated, replayed or conflicting action
- [x] #2 Terminal commit atomically records unit state and an outbox for every unexpired WIA, KA and associated PoA status; any omitted or failed row remains retryable and blocks successor admission
- [x] #3 Same-binding retry is idempotent, partial/duplicate/conflicting association fails closed and successor uses all-fresh account-approved keys/attestations only after complete predecessor terminalization
- [x] #4 No private key, credential, history, subject mapping or application-domain backup is restored and lifecycle notifications terminate only at the isolated synthetic sink
- [x] #5 The lifecycle distinguishes an independently authenticated user-requested hold or revocation from an evidence-based security or risk hold, preserves their separate provenance through every transition, and never reports the latter as an accepted user request; a merged provenance, or a risk hold surfaced as user-requested, fails
<!-- AC:END -->

## Authorities and scope, settled before dispatch

**Scope is unchanged.** `services/wallet-provider` already exists from
BGOW-001.10; this task extends it. No new module registration or dependency is
expected. If the attempt believes it needs a path outside `services/wallet-provider`,
it must stop and say so rather than widen the diff.

**The invariant that decides criterion 5.** `docs/components/svc-wp.md:24-25`
states that `PROJECT_LOCAL_HOLD` is **not an ARF unit state**, that `REVOKED` is
terminal, and that solution suspension does not silently imply unit revocation;
`:83` repeats that the hold is an orthogonal project control and is not added to
the unit state machine. A risk or security hold therefore cannot be represented
as a unit-state transition, and it cannot share a field with an authenticated
user request. Enumerate where canon names risk-based or evidence-based holds
before choosing a representation; do not assume the two provenances differ only
by a label.

**The authorities that determine the answers:**

- `docs/components/svc-wp.md:78-80` — the only authorised terminal transitions
  are `INSTALLED`, `OPERATIONAL` and `VALID` to `REVOKED`.
- `docs/components/svc-wp.md:63` (CTR-010) — a terminal transition atomically
  commits an idempotent outbox for **every** unexpired WIA client-status and
  associated per-KA key-storage-status index; `SVC-STATUS` must then atomically
  invalidate every unexpired PoA index associated with either source. Any omitted
  source or index, or a failed cascade, stays visible as pending and retryable,
  **blocks terminal-completion reporting and admits no successor**. External cache
  propagation is not in the transaction; signed publication stays within 15
  minutes.
- `docs/components/svc-wp.md:126-128` — terminal revocation is **not** complete
  merely because its WIA/KA command was issued.
- `docs/components/svc-wp.md:68` (CTR-024) — unauthenticated, replayed,
  wrong-account, factor-unavailable and rate-limited commands are rejected, and
  terminal revocation is never reversed.
- `docs/requirements/services.md:50` (SRV-029-C02) — authentication is
  account-bound phishing-resistant WebAuthn Level 2 with RP-ID and origin
  binding, user verification, a single-use short-lived challenge, anti-enumeration
  and an independent rate limit. SMS, e-mail or a static code alone does not
  complete it.
- `docs/requirements/services.md:50` (SRV-029-C04) — replacement requires
  independent authentication, project hold, terminal predecessor revocation, new
  keys, WIA and KA, and issuer-driven PID reissuance **without private-key
  restore**. A same-unit or same-device method does not satisfy bootstrap.
- `docs/components/svc-wp.md:65` (CTR-015) — lifecycle notifications terminate
  only in the bounded `.test` mailbox, and delivery status is separate from the
  revocation result.
- `docs/components/svc-wp.md:66` (CTR-044) — after terminal revocation the opaque
  certificate handle is revoked idempotently; a timeout stays pending and
  retryable and never reverses the unit state or exposes identity or key
  material.
- `docs/requirements/services.md:54` (SRV-033-C05) — approved deletion has
  tracked propagation, and a later restore must not return it to active
  processing.

**The oracle rule applies.** Every canonical literal a test asserts is read at
test time from `docs/` or `baseline/`, never from a constant the implementation
defines, and refusal is observed as real behaviour rather than as an enum the
implementation chose. Prove it by corrupting one canonical literal and requiring
the suite to fail.

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 5
Worker branch: codex/bgow-001-11-attempt-5
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && git diff --check
<!-- SECTION:NOTES:END -->

## Faults from review 1

Review 1 of candidate `b8a6aea1` confirmed that the enumerations match canon —
the three terminal transitions, the five CTR-024 classes, the WIA/KA source kinds
and downstream PoA kind, and the user-versus-risk hold basis, with no omission or
invention — that both hold representations leave the unit state unchanged and
share no field, that the merge mutation fails the provenance test, that the
omitted-row path stays pending and blocks replacement, that named crash cuts are
idempotent, that a certificate timeout stays pending without reversing `REVOKED`,
and that byte-array isolation holds. Five faults block, and together they share a
cause: the lifecycle was built as a self-contained simulation rather than as
behaviour of the running service, so its proofs were real but what they proved
was not the system.

**1. BLOCKING — the terminal state and outbox are neither durable nor wired in.**
`Lifecycle.kt:286` keeps everything in a process-local `@Volatile
LifecycleSnapshot`. No repository is injected, `Api.kt:15` exposes no lifecycle
endpoints, `Main.kt:76` never constructs the service, and
`V1__wallet_provider.sql` has no lifecycle or outbox tables. After reaching
`TERMINAL_COMMITTED`, a new service instance reported
`restart_terminal_state=missing`. The cut-point tests establish atomic
replacement of one in-memory object, not crash durability and not a durable
outbox. Criterion 2 requires a durable commit; give the lifecycle real persistence
and reachable service surface, and prove durability across process restart.

**2. BLOCKING — authentication is caller-asserted, and idempotent replay skips it.**
`HolderAssertion` at `Lifecycle.kt:114` carries caller-controlled `assertionValid`
and `factorAvailable` booleans, factors are self-registered through `:306`, and
`authenticate` at `:628` performs no RP-ID, origin, user-verification, signature
or expiry check. A self-registered factor with `assertionValid=true` was accepted
as an authenticated user hold. Worse, `applyUserRequestedHold` at `:363` and
`terminalize` at `:435` return their stored result **before** authenticating, so a
replay carrying an unknown unit, wrong account, null credential, invalid assertion
and a different challenge still returned the accepted outcome.

This is the defect BGOW-001.63 removed from the key broker, reappearing here: a
security decision taken on a boolean the caller supplies. `SRV-029-C02` at
`docs/requirements/services.md:50` fixes what authentication must be — account-bound
phishing-resistant WebAuthn Level 2 with RP-ID and origin binding, user
verification, a single-use short-lived challenge, anti-enumeration and an
independent rate limit. Authenticate first, then apply idempotency to the
authenticated request.

**3. BLOCKING — completion can be fabricated by the caller.**
`PoaStatusAssociation` at `Lifecycle.kt:36` accepts any non-empty PoA list rather
than the canonical association, and `registerPoaAssociation` at `:322` admits the
same WIA/KA/PoA association again under a different association ID. `acknowledgeStatus`
at `:519` then treats caller-supplied collections as proof that `SVC-STATUS` and
certificate work completed: feeding the terminal result's own expected source,
PoA and certificate sets straight back produced `COMPLETE` with no authenticated
or durable downstream receipt. CTR-010 requires the cascade to be observed, not
asserted.

**4. BLOCKING — the replacement gate omits the project hold and real bootstrap.**
`admitSuccessor` at `Lifecycle.kt:549` never checks for a project hold and takes
no WIA, KA or issuer-driven PID-reissuance input or result; "account approval" is
an arbitrary string inserted through a public method at `:346`. `SRV-029-C04`
requires independent authentication, project hold, terminal predecessor
revocation, new keys, WIA and KA, and issuer-driven PID reissuance without
private-key restore.

**5. BLOCKING — the notification sink is not isolated.**
`deliverNotification` at `Lifecycle.kt:601` invokes any supplied object
synchronously once it reports the expected boundary string and an HTTPS hostname
ending in `.test`. A sink at `https://attacker-controlled.test/collect` was
invoked and reported `DELIVERED`. Delivery state is correctly separate from
revocation state, but CTR-015 requires the bounded run-scoped `.test` mailbox:
bind the exact destination, and give it a durable queue with a retry schedule and
deletion rather than a synchronous call to whatever the caller passes.

## Faults from review 2

Review 2 of candidate `2b9a67a7` confirmed nearly everything attempt 2 set out to
fix. PostgreSQL durability holds across two JVM processes — a fresh process
observed `REVOKED`, `TERMINAL_COMMITTED`, all 34 outbox rows, 33 pending and
completion still blocked — with the tables declared in the migration.
Authentication precedes idempotency, and changing the account, unit or assertion
does not retrieve the stored result. All five CTR-024 classes keep distinct
implementation-produced reasons. Caller-supplied expected sets do not complete the
operation, invalid receipt MACs are refused, and only authenticated durable
receipts complete it. The canonical PoA cardinality is loaded from
`docs/requirements/services.md`, and changing it from 30 to 31 in a disposable
copy failed `lifecycle-canonical-association` at its comparison. The replacement
gate requires the project hold, complete predecessor terminalisation, fresh
WIA/KA and issuer-driven PID reissuance, with no restoration surface. Every prior
regression held, and an open sweep into JDBC concurrency and deserialisation
found row locking, revision checks and a bounded allowlisted object-input filter.
One fault blocks.

**1. BLOCKING — the running service cannot acquire or execute four obligations.**
Normal issuance registers only WIA and KA status sources at
`WalletProviderService.kt:263`. PoA associations, certificate handles,
evidence-based risk holds and notification delivery exist as callable methods at
`Lifecycle.kt:452`, `:472`, `:501` and `:693`, but **no production code calls
any of them**. The lifecycle route block ends at `Api.kt:293` with no route or
other service boundary for them, and `Main.kt:77` installs no notification worker
or sink. A runtime probe of the candidate API returned 404 for every one.

The suite conceals this by supplying the missing PoA and certificate state
through internal calls at `LifecycleTest.kt:118`, constructing its own in-process
sink at `:405`, and testing reachability by creating a challenge and then
searching source text at `:442`.

The consequence is that CTR-010's completeness rule is vacuous outside the tests:
a running service can never hold a PoA association, so terminalisation has
nothing to be incomplete about. Expose these four capabilities through the
service's own surface and install the notification delivery path in `Main`, then
drive the tests through that surface instead of through internals. Reachability
means the running service can acquire and execute the obligation; it does not
require the eventual upstream producers, which belong to later tasks and must not
be built here.

## Faults from review 3

Review 3 of candidate `83435439` confirmed that all four new routes are reachable
against a running Ktor service and return correct results, that the reachability
test now starts a real server and drives HTTP rather than searching source text,
that removing a route fails `lifecycle-api-reachability`, and that removing
`LifecycleNotificationWorker` from the `Main` wiring fails the same test at its
delivery wait. Two faults block.

**1. BLOCKING — the new routes authenticate but do not authorise.**
All four routes use one helper at `Api.kt:422`, which verifies only a timestamp
and a body HMAC through `Lifecycle.kt:392`, against a single deployment-wide
`BGOW_WP_LIFECYCLE_RECEIPT_SECRET` supplied at `Main.kt:149`. A live probe
created a second account and unit and signed requests targeting them with the
same global secret: all four returned HTTP 200.

```
REVIEW_AUTH missing-hmac=401-all shared-hmac-cross-account=200-all
```

A missing HMAC is refused, but possession of the shared secret authorises
mutation or read against **every** account. None of the four checks the calling
workload, account, unit, role, audience or producer. Attempt 3 added four
mutating endpoints to the service to cure unreachability, and in doing so created
a wider hole than the one it closed.

The property required is that the authorisation decision depend on something
bound both to the calling workload and to the specific account and unit it
targets, not solely on possession of a deployment-wide secret. Determine the
mechanism available within `services/wallet-provider`; if the only sound
mechanism needs a path outside the declared scope, stop and say so in the report
rather than widening the diff.

**2. BLOCKING — obligations acquired after terminal commitment are accepted and
then ignored.** `Lifecycle.kt:462` and `:482` require only that the unit exist;
neither rejects a `REVOKED` unit nor amends its terminal operation, and
terminalisation snapshots the PoA and certificate obligations once at `:567`. A
probe terminalised a unit and then posted a valid PoA association and certificate
handle through the live surface:

```
REVIEW_LATE_OBLIGATION post-terminal-poa=200 post-terminal-certificate=200
completion=COMPLETE tracked-poa=0 tracked-certificate=0
```

After acknowledging only the originally captured rows the operation became
`COMPLETE`, while the late obligations never became pending and never blocked
completion or successor eligibility. Either refuse obligation acquisition after
terminal commitment, or incorporate it durably and return the operation to a
pending and retryable state. Accepting an obligation and discarding it is the one
outcome canon's completeness rule forbids.

## Faults from review 4

Review 4 of candidate `598912d4` confirmed the workload-proof design holds under
independent probing: legitimate callers succeed on all four routes; cross-account
use against another real unit is refused with distinct route-specific reasons;
correct-account-wrong-unit and wrong-capability are refused; cross-route replay,
altered body, stale timestamp, invalid signature and proof-versus-config audience
mismatch are all refused. Post-terminal PoA associations and certificate handles
return `409 UNIT_TERMINAL`, exact pre-commitment retries stay idempotent, and the
same-identifier-different-content case returns `400
WUA_LIFECYCLE_CONFLICTING_ACTION` rather than bypassing the guard. Durability,
authentication-before-idempotency, the five CTR-024 reasons, expected-set and MAC
protection, canonical PoA cardinality, replacement gating, hold provenance,
byte-array isolation and route reachability all held, and every named mutation
turned its test red. Two faults block.

**1. BLOCKING — issuance can add obligations after terminal commitment.**
`WalletProviderService.kt:211` gates issuance on the wallet repository's unit
state, which is still `OPERATIONAL`, rather than on the lifecycle's terminal
state. Issuance then calls `registerIssuedStatus`, reaching `Lifecycle.kt:512`,
which has no terminal guard and appends status sources after the terminal
operation's expected set was fixed at `:618`. A live probe registered an issuer
nonce, terminalised the unit to `REVOKED`/`COMPLETE`, then reused the still-valid
session and pre-terminal nonce against `POST /v1/issuance`: the route returned
`200` and minted WIA and KA, terminal status still reported `COMPLETE` with no
pending reasons, and the wallet repository unit remained `OPERATIONAL`.

The root cause is two sources of truth for unit state. Attempt 3's guard was
placed on the obligation routes only, so the one caller that already existed
walks around it. Make the lifecycle terminal state authoritative for issuance and
guard every path that can append an obligation, not only the four routes added
for reachability.

**2. BLOCKING — the configured audience is not anchored to this recipient.**
`Main.kt:125` accepts any configured audience string and `Lifecycle.kt:455` only
compares the proof's audience with that arbitrary value. A credential otherwise
valid for the correct workload, capability, account and unit but configured with
audience `https://wrong-audience.invalid`, signing a request with that same
audience, was accepted: `POST /internal/v1/lifecycle-risk-holds` returned `200`
and created `wrong-audience-hold`. A proof whose audience differs from the
configured value is correctly refused, so the gap is that the configuration
itself is unchecked. An audience exists to stop a proof minted for one recipient
being replayed at another; anchor it to the Wallet Provider's own expected
recipient identity rather than to whatever configuration supplies.

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Extend the SVC-WP durable lifecycle with hold/revoke/replacement states, complete association/outbox accounting and idempotent cleanup commands. Exercise crash cut points, one omitted historical row, status acknowledgement delay, replay/conflict and clean-replacement tests.
<!-- SECTION:PLAN:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 5
Assigned base: 7f0d9744e8b4c1970e964b25c836e501e228edea
Candidate commit: 4ad8f1e7ab4c8391272aa1b8ee528ff3b270faac
Reviewed candidate: 4ad8f1e7ab4c8391272aa1b8ee528ff3b270faac
Review verdict: PASS
Verification result: PASS
Integration commit: 4ad8f1e7ab4c8391272aa1b8ee528ff3b270faac
<!-- SECTION:SUMMARY:END -->
