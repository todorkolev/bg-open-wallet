---
id: BGOW-001.15
title: 'Implement PID reissuance, status lineage and PoA authorization family'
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
  - BGOW-001.14
  - BGOW-001.11
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/capabilities.md
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/release-profiles.md
  - docs/components/svc-pid.md
  - docs/components/svc-status.md
  - docs/delivery/work-packages.md
  - docs/governance/decisions/DEC-003.md
  - docs/governance/decisions/DEC-006.md
  - docs/governance/risks.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/services.md
modified_files:
  - services/pid-provider
parent_task_id: BGOW-001
type: task
ordinal: 16000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-40
Blocking decisions: none

Outcome: implement ordinary and lost-unit PID reissuance cutovers, pair snapshot/status lineage, dedicated PoA refresh-family rotation, privacy-safe predicate grants and false/unknown cleanup.
requirement_ids: SRV-003; SRV-016; SRV-020–SRV-021
control_ids: SRV-021-C02–C03; SRV-021-C06
acceptance_ids: ACC-003; ACC-008; ACC-030; ACC-032–ACC-033; ACC-039; ACC-041; ACC-046
contract_ids: CTR-002; CTR-010; CTR-026
capability_ids: CAP-009; CAP-018
journey_ids: J-02; J-07; J-14
risk_ids: R-04; R-17; R-19; R-22; R-24–R-26
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Ordinary successor remains pending with predecessor unchanged until atomic pair, status and lineage cutover; lost-unit replacement admits no credential overlap
- [x] #2 Dedicated PoA DPoP refresh family is distinct from ordinary PID, bound through consent/PAR/code/token and atomically rotates to one-time privacy-safe true grants
- [x] #3 False or unknown predicate atomically stores a fixed padded no-grant result, revokes the family, commands complete WIA/KA cleanup and replays byte-identically only for the same binding
- [x] #4 Expiry, conflict, key substitution, ambiguous commit and teardown fail closed without identity-bearing grant/token/status data or credential resurrection
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Authorities and scope, settled before dispatch

This task extends `services/pid-provider`, which BGOW-001.14 completed and an
independent review accepted at `fedd8934`. The issuance, activation, persistence
and JCS machinery it needs already exists and must not be rebuilt.

**Boundaries with tasks that are not done.** Three of this task's contracts are
owned elsewhere, and the implementer must not invent the counterpart service or
its protocol.

- `CTR-010` status publication belongs to **SVC-STATUS**, owned by BGOW-001.20
  (To Do). This task owns the *semantic decision* and the outbox record — canon
  puts SVC-PID in that role at `docs/components/svc-pid.md:48` and `:69`, where
  one owner command must cover both format transitions and a partial or mixed
  command stays pending. It does **not** own list publication, snapshot epochs,
  or the CSPRNG/CAS index allocation handshake. BGOW-001.14 already settled the
  index question the same way: select distinct unused indices, never reuse, and
  leave the CTR-010 handshake to BGOW-001.20.
- `CTR-026` proof-of-age issuance belongs to **SVC-ATTEST**, owned by
  BGOW-001.16 (To Do). This task owns the wallet-facing PoA *grant* side that
  SVC-PID emits — `interfaces.md:151` gives it a random one-time
  `derivation_reference`, an exact release-bound endpoint and 16,384-byte bodies —
  and must not implement the attestation issuer that consumes it.
- Where a counterpart is absent, implement this side against the canonical
  contract and prove it against canon, not against a stub that agrees with the
  producer.

**Reference implementation.** Canon calls SVC-PID a fork of the EUDI PID issuer.
It is populated in the MAIN tree only, never inside a worker worktree:
`/workspaces/bg-open-wallet/upstream/eu-digital-identity-wallet/eudi-srv-pid-issuer/`
and, for status-list handling, `.../eudi-lib-kmp-statium/`. Read them for the
standard parts; canon wins wherever they disagree. Reissuance lineage, run
scoping, the ordered-pair digest and RFC 8785 JCS are BGOW-specific and upstream
is silent on them.

**Canon correction already applied.** `endpoint_templates` now carries
`pid_pair_activation` and `pid_pair_activation_challenge`. The route BGOW-001.14
implements is canonical; do not treat it as an invention.

**Rulings inherited from BGOW-001.14, which still bind.**

- A test acting as a protocol client may use the production JOSE, base64, key and
  wire-id helpers and the endpoint getters to construct its own requests. The
  answer-channel defect is the producer supplying an *expected value*.
- HTTP/1.1 framing errors that Netty rejects before the route are not defects;
  RFC 9112 requires rejecting them and an unframeable message cannot be
  authenticated or attributed.
- Unrecognised top-level and `proofs` members in a credential request are
  ignored without being trusted, persisted or reflected, per
  `onboarding-synthetic-v1.yaml:1590`. Recognised members that are duplicate,
  wrong-typed, null or unsupported still reject, and every JOSE structure keeps
  its exact member set.

**The defect classes this component has actually produced.** BGOW-001.14 took
thirteen attempts, and every round after the third found a new class rather than
a repeat. Audit against all of them, including ones already fixed once, because
new code reintroduces them: a decision committed before its premises hold, for
positive *and* negative premises; the oracle taking its expected answer from the
thing being judged, including agreeing on field order; a canonical value parsed
but not binding on any output; two implementations of one contract that can
diverge in outcome or precedence; a guard another route walks around, including a
framework layer that refuses before compensation-aware code runs; byte arrays
crossing a boundary without a copy at both ends; and an unattributed failure
reported as a definite statement about the request.

**Evidence standard.** Every guard needs a negative control: break it, show the
named test exits 1, restore, show 0. A test that reaches around the transport
cannot see a transport-level defect, so protocol behaviour is proved over HTTP.
Expected values come from canon or an independent computation, never from the
producer.

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Extend the accepted PID provider rather than rebuilding it. Keep an ordinary successor pending with its predecessor untouched until one atomic commit cuts over the pair, the status decision and the lineage together, and admit no credential overlap on lost-unit replacement. Give the proof-of-age refresh family its own DPoP key distinct from the ordinary PID key, bind it through consent, PAR, code and token, and rotate atomically into one-time privacy-safe true grants carrying a random one-time derivation reference. Make a false or unknown predicate store a fixed padded no-grant result, revoke the family, command complete WIA and KA cleanup, and replay byte-identically only for the identical binding. Fail closed on expiry, conflict, key substitution, ambiguous commit and teardown without emitting identity-bearing grant, token or status data and without resurrecting a credential. Own the semantic status decision and its outbox record; leave list publication and index allocation to BGOW-001.20 and the attestation issuer to BGOW-001.16. Prove each guard with a negative control over HTTP.
<!-- SECTION:PLAN:END -->

## Faults from review 1

Review 1 confirmed the candidate boundary, the gate at exit 0 with 37 tests, and
reproduced two negative controls with its own mutations (a 15-byte derivation
reference and a one-character change to `PREDICATE_NOT_SATISFIED`), both 0/1/0.
It proved by execution that the no-grant response is exactly 16,384 bytes and
carries only `issuance_request_id` and `outcome`, and by reading that same-binding
replay returns the stored result without re-evaluation while a different binding
refuses. The upstream comparison found no invented standard element. All four
acceptance criteria are nevertheless unmet.

Seven faults. One is narrowed by the manager; the rest stand.

**1. BLOCKING — the running component substitutes agreeing stubs for its two
hardest decisions.** `PidIssuanceService.kt:278` defaults every predicate to
`TRUE`, and `:282` returns a committed cleanup receipt without commanding
SVC-WP. `Main.kt:65` leaves both defaults in the deployed composition. So the
service can never produce a genuine false or unknown outcome, and can report a
no-grant result as cleaned up while the WIA and every KA remain valid. The suite
passes because the stub agrees with it.

This is the defect class that cost BGOW-001.14 its first three attempts, at
composition level rather than in a test: a self-contained simulation that is
never wired into the running service. The predicate decision and the cleanup
acknowledgement must come from outside this component and must be verifiable;
where the counterpart is unavailable, the component fails closed rather than
manufacturing the answer it wants.

**2. BLOCKING — the runtime can never initiate a reissuance.** `Main.kt:61`
always returns a canonical decision with no predecessor, so every issuance is
`INITIAL`. Ordinary and lost-unit reissuance exist only through injected test
fixtures, and no deployed path can supply lineage or a lost-unit status-commit
reference. AC #1 is therefore unreachable in the service as composed.

Scope: this task must make the component *accept* lineage from its configured
canonical source rather than hardcoding absence. It need not implement the
upstream approval trigger that decides a reissuance is due.

**3. BLOCKING — lost-unit admission treats a PID-pair status decision as proof of
complete unit invalidation.** `PidIssuanceService.kt:353` checks only predecessor
state, pair status and a single status-decision reference, and `:858` records
only the PID semantic and outbox decision without proving that the WIA, every KA
and the associated PoA material were invalidated. A replacement can be admitted
while credentials from the lost unit remain valid, which is exactly the overlap
AC #1 forbids. The oracle repeats the producer: `PidProviderTest.kt:2198` uses
that same incomplete operation as its expected prerequisite.

**4. BLOCKING — the PoA family is issued without a bound consent decision.**
`Api.kt:121` accepts only `client_id` and `request_uri`, and
`PidIssuanceService.kt:316` immediately mints an authorization code, while PAR
already requires the PoA scope at `:296`. CTR-002
(`docs/architecture/interfaces.md:151`) requires the family to be created "with
consented `proof_of_age_replenishment`" and states that "Consent/PAR/code bind
both JKTs and accepted PAR-proof digest". The digest binding was fixed on
BGOW-001.14; the consent decision it is supposed to bind alongside does not
exist.

**5. BLOCKING, NARROWED BY THE MANAGER — the predicate outcome is distinguishable
by timing.** Successful refresh, true-grant and no-grant responses return
directly through `blocking` at `Api.kt:152` and `:172`, while only protocol
failures are delayed at `:323`. A fixed 16,384-byte padded response that arrives
in a different amount of time leaks exactly what the padding exists to hide.

The narrowing: review 1 cited a 5000–5100 ms release window. That figure appears
once in `interfaces.md` and belongs to **CTR-026**, which is SVC-ATTEST's
credential response and owned by BGOW-001.16. CTR-002 requires "exact
padding/headers/framing/timing" for the PoA grant without fixing that number. Do
not import CTR-026's window. Make success and no-grant indistinguishable in
release timing under the rule CTR-002 actually states, and cite the canon line
for whatever window you adopt.

**6. BLOCKING — teardown refuses new work but does not erase the family.**
`PidIssuanceService.kt:430` throws `EXPIRED` at teardown without clearing refresh
and access tokens, rotation responses, grants, or WIA and KA material, and no
teardown worker exists in the runtime composition. Identity-bearing family data
committed before teardown remains recoverable afterwards, which AC #4 forbids.

**7. BLOCKING — the exact-header guard is a partial presence check.**
`Api.kt:312` validates selected cover headers and rejects only cookies and
transfer encoding. It does not reject unrecognised identity, tracing or
connection-pool headers, so a request carrying one reaches refresh or grant
issuance instead of failing closed. Note the contrast with the credential
endpoint, where canon requires unrecognised *body* members to be ignored: that
rule is about the request body, not about headers on this exchange.

**Unconfirmed, not a fault.** Review 1 could not confirm the supplementary
PostgreSQL runs reported by the attempt, since those tests sit outside the sealed
default gate and need external database environment variables. They remain
inspection-only from the reviewer's position. That is a limit on the evidence,
not a defect in the candidate.

## Manager correction to the review-1 timing ruling

**The manager's narrowing of review 1 fault 5 was wrong, and attempt 5 was right
to report it rather than obey silently.**

I ruled that the 5000–5100 ms release window belonged to CTR-026 and did not bind
this component, because the figure appears once in
`docs/architecture/interfaces.md` and that occurrence is in the CTR-026 row. I
searched one file and treated the result as proof of absence. It binds here, in
four places:

- `baseline/test-profiles/onboarding-synthetic-v1.yaml:1167` —
  `error_padding_and_timing:
  SAME_EXACT_ENCODED_BODY_SIZE_DATA_FRAME_PROFILE_AND_5000_TO_5100_MILLISECOND_RELEASE_WINDOW_AS_THE_MESSAGE_CLASS_SUCCESS_RESPONSE`,
  which fixes the window and additionally requires the error response to match
  the success response exactly.
- `docs/governance/decisions/DEC-006.md:121` — the 5000–5100 ms release profile.
- `docs/requirements/acceptance-criteria.md:25` — the same release window.
- `docs/components/svc-pid.md:158`.

Attempt 5 implemented the indistinguishability correctly but applied a 100 ms
boundary described as a synthetic fixture value, because my dispatch forbade the
canonical figure. A hand-chosen constant is exactly the invented-value class this
campaign rejects everywhere else, so it cannot stand either.

**Required.** Adopt the canonical 5000–5100 ms release window for the PoA
exchange. Successful refresh, true-grant, no-grant and protocol-error responses
must all release inside it, so outcome is indistinguishable by timing as well as
by length. Cite `onboarding-synthetic-v1.yaml:1167` as the binding line. Prove it
by measuring the release time of each of the four response classes and showing
every one inside the window, and keep a negative control that removes the delay
and fails.

The rest of review 1's findings and the manager's other rulings are unchanged.

## Faults from review 2, with the manager's scope ruling on the predicate source

Review 2 confirmed by execution that fail-closed behaviour works: predicate
unavailable, cleanup unavailable, absent consent and absent complete-unit
invalidation evidence each refused without producing a grant. The canonical
release window is genuinely parsed and binding, and the four response classes
release inside it.

Two faults block.

**1. BLOCKING — the deployed composition can now never succeed.** `Main.kt:71`
permanently wires `UnavailablePoaPredicateCounterpart` and `:74`
`UnavailableWalletCleanupCounterpart`, both of which throw `AMBIGUOUS_FAILURE`
(`Poa.kt:49`, `:90`). The passing tests substitute signed test counterparts
(`PidProviderTest.kt:293`, `:313`, selected at `:362`). Deployment therefore
refuses every grant evaluation and can never complete a false or unknown cleanup.
The tested composition is still not the deployable one — the same
two-divergent-implementations defect review 1 found, inverted.

**This is my scoping error, not the attempt's.** I told attempt 5 that the
predicate decision must come from outside the component and that it must fail
closed when unavailable. Half of that was wrong.

*The predicate is not external.* `docs/components/svc-pid.md:47` states the PoA
grant carries "No DOB/exact-age/PID/source/person/account data **or source
lookup**", and `docs/architecture/interfaces.md` repeats that "source-snapshot
digest/reference lookup is prohibited". SVC-PID already holds the canonical PID
record from issuance. The `age_over_18` predicate must therefore be derived from
what this component already holds, minimised at issuance time and stored as the
outcome rather than as a date of birth, and evaluated at grant time without any
lookup. Introducing an external predicate counterpart contradicts canon's
prohibition on source lookup. Remove it and derive the predicate from the held
canonical record.

*The cleanup acknowledgement is external and stays external.*
`CAP-SVC-PID-004` requires "committed SVC-WP-owned WIA/KA cleanup", so this
component commands it and requires committed evidence; it must never
self-acknowledge. SVC-WP exists (BGOW-001.10 and BGOW-001.11 are Done), so wire
the command to it over the canonical contract. If the required route is not
available on SVC-WP today, say so with the canon reference rather than inventing
a protocol — BGOW-001.64 already records that SVC-WP's issuance wire diverges
from canon, and a second finding there is more useful than a guess here.

After this change the deployed composition must be able to complete a true grant
and a false or unknown cleanup end to end, and the tests must exercise that same
composition. Keep the fail-closed behaviour for the counterpart that remains
genuinely external.

**2. BLOCKING — teardown leaves identity-bearing data in the database.**
`purgeAtTeardown()` rewrites only the serialised saga (`PidIssuanceService.kt:920`)
and does not clear `unitInvalidationEvidenceDigest` (`:114`). It never deletes
the WIA-admission digest (`StateStore.kt:380`), the KA and proof artifact digests
(`:470`), the exact activation receipt JWS (`:531`), or the immutable
`canonical_request_digest` (`:567`); the update at `:573` touches only state,
revision and encrypted saga. AC #4 requires that no identity-bearing material
survive teardown.

Purge every store that holds run-scoped identity-bearing material, not only the
saga column, and prove it by reading each table back after teardown and showing
the rows and columns are gone or blanked. The current teardown test
(`PidProviderTest.kt:2517`) does not read those tables, which is why it passed.

## Faults from review 3

Review 3 confirmed the teardown purge across both adapters by reading every table
back after teardown, confirmed the release window binds and all four response
classes sit inside it, confirmed byte arrays copy at both ends, and confirmed the
oracle reads canon independently. It also confirmed SVC-WP exposes no cleanup
route and correctly declined to report that absence as a defect here.

Two faults block. Both were proved by execution, and both are repeats of classes
this task already believed closed.

**1. BLOCKING — the predicate is still a configured constant, not a derivation.**
`Main.kt:65` reads an independent `BGOW_PID_SYNTHETIC_AGE_OVER_18` enum that
defaults to `TRUE`, while the same canonical record carries a fixed birth date.
No date calculation exists anywhere. A person one day below the threshold is
granted, and the fixed adult record can be configured to false or unknown.
`PidProviderTest.kt:317` and `:2355` only validate enum parsing and then exercise
a hand-built `Fixture` with an injected predicate; no test ever instantiates
`PidProviderApplication`, so nothing proves a true grant through deployed wiring.

I ruled that the predicate must be "derived from what this component already
holds, minimised at issuance time and stored as the outcome". That was
implemented as reading a configuration value rather than computing the outcome.
The distinction that matters: `age_over_18` must be **computed at issuance from
the canonical record's birth date against the issuance instant**, then stored as
the minimised boolean and never recomputed. A configured enum is a third form of
the same stub review 1 and review 2 each found — it makes the answer an input.

Compute it, cover the boundary cases (one day below, exactly on, one day above),
and prove a true grant end to end through the deployed `PidProviderApplication`
composition rather than through a `Fixture`.

**2. BLOCKING — two escapes from the exact PoA transport, one of which reopens
the timing side channel.** `baseline/test-profiles/onboarding-synthetic-v1.yaml:1170`
fixes `optional_user_device_credential_cookie_tracing_or_pool_specific_header:
PROHIBITED`.

- `Api.kt:173` admits `User-Agent`. The reviewer sent
  `User-Agent: stable-wallet-identity` and received a full 16,384-byte successful
  grant, so a stable per-device value rides the exchange canon declares must
  carry only fixed-length run and cryptographic values.
- Spring's `consumes` guard runs before `requireCoverHeaders` and before the
  padded `ProtocolFailure` recovery at `Api.kt:323`. A wrong `Content-Type` was
  rejected in **12 ms** as an unattributed framework failure instead of the
  canonical 5000–5100 ms padded protocol error, so the outcome is again
  distinguishable by timing.

The second is the framework-escape class BGOW-001.14 fixed three times — the
`consumes` constraint, catchall body binding, then required body presence — and
it has reappeared on this exchange. Take the PoA routes' requests raw as that
task did, enumerate every framework-level rejection reachable for an
authenticated request on these routes, and prove each releases inside the
canonical window.

The existing test checks three hand-selected unknown headers and cannot see
either escape. Replace it with an allowlist assertion: exactly the canonical
header set is accepted and everything else is refused inside the window.

**Bookkeeping, not a defect.** Review 3 could not corroborate finding 10 on
BGOW-001.64 from its checkout, because that entry was committed after its
worktree was created, and it correctly retracted the point while flagging it for
the owner. The entry is present on the campaign branch.

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 8
Worker branch: codex/bgow-001-15-attempt-8
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 8
Assigned base: ef75549131be43530af8eb3edd654b0ca09f4aff
Candidate commit: c9d43232d88d0c15aba7a8743add8832d422d07d
Reviewed candidate: c9d43232d88d0c15aba7a8743add8832d422d07d
Review verdict: PASS
Verification result: PASS
Integration commit: c9d43232d88d0c15aba7a8743add8832d422d07d
<!-- SECTION:SUMMARY:END -->
