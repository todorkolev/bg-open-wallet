---
id: BGOW-001.16
title: Implement narrow single-use Proof-of-Age attestation issuer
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
  - BGOW-001.15
  - BGOW-001.22
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/capabilities.md
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/release-profiles.md
  - docs/components/adp-match.md
  - docs/components/svc-attest.md
  - docs/components/svc-catalog.md
  - docs/delivery/work-packages.md
  - docs/governance/decisions/DEC-003.md
  - docs/governance/decisions/DEC-006.md
  - docs/governance/risks.md
  - docs/integrations/ext-attest-issuer.md
  - docs/integrations/ext-ts11.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/services.md
  - docs/requirements/wallet.md
modified_files:
  - services/attestation-provider
  - settings.gradle.kts
  - gradle/libs.versions.toml
  - gradle/verification-metadata.xml
parent_task_id: BGOW-001
type: task
ordinal: 17000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-40
Blocking decisions: none

Outcome: implement SVC-ATTEST exact 30-credential age_over_18 mdoc batch, WIA/KA/status association, fixed transport/padding/timing, crash recovery, retirement and generic-route absence.
requirement_ids: WAL-033–WAL-034; SRV-020–SRV-021; SRV-025–SRV-027
control_ids: SRV-021-C01–C08; SRV-025-C01–C03; SRV-026-C01–C04; SRV-027-C01–C03
acceptance_ids: ACC-003; ACC-030; ACC-032; ACC-039; ACC-041; ACC-043; ACC-046; ACC-049; ACC-051; ACC-053–ACC-054; ACC-059; ACC-063–ACC-064; ACC-068
contract_ids: CTR-010; CTR-026; CTR-031–CTR-032; CTR-039
capability_ids: CAP-018
component_ids: SVC-ATTEST; SVC-CATALOG; ADP-MATCH
integration_ids: EXT-ATTEST-ISSUER; EXT-TS11
journey_ids: J-14; J-19; J-23–J-24
risk_ids: R-04; R-17; R-19; R-21–R-26
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Fresh nonce, one process WIA, one 30-key nonce-bound KA and one exact proof produce exactly 30 ordered single-use eu.europa.ec.av.1 mdocs containing only boolean age_over_18
- [x] #2 Identity-free WIA plus KA to ordered 30 status references is durable before release and every credential has fresh key/random/status binding with no subject or source lookup, and the stored association contains no person identifier, PID credential reference or derivation reference; presence of any of the three fails
- [x] #3 Exact 5/6 connection, padding, HPACK/framing, 5000–5100ms release, UTC retry slots, invalid_nonce restart, crash ambiguity and all-30 retirement invariants pass
- [x] #4 Generic EAA/PuB-EAA/QEAA, ZKP, representation, catalogue, matching and external issuer routes reject before call, queue, state or qualification claim
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Authorities and scope, settled before dispatch

**A new first-party component.** `services/attestation-provider` does not exist
yet. A new Gradle component must register itself in `settings.gradle.kts`, and
any new dependency must be pinned in `gradle/libs.versions.toml` and
`gradle/verification-metadata.xml` so the sealed offline build resolves it.
`modified_files` is widened accordingly; the task as written declared only the
service directory, which would have made the component unbuildable.

**What this component consumes.** BGOW-001.15 is Done and emits the wallet-facing
proof-of-age grant: a five-minute ES256 grant with `aud=SVC-ATTEST`, bound to
profile, request and run, carrying a random one-time 16-octet base64url
`derivation_reference` plus WIA/KA and ordered-key-set digests. This component
consumes exactly that. `docs/architecture/interfaces.md` CTR-026 is the binding
contract; read it in full before writing anything, together with
`docs/components/svc-attest.md`.

**Boundaries with tasks that are not done.**

- `CTR-010` status publication belongs to **SVC-STATUS**, owned by BGOW-001.20
  (To Do). AC #2 requires the WIA+KA to ordered-30 status association to be
  **durable before release**; that durability and the association record are this
  component's, but list publication, snapshot epochs and CSPRNG/CAS index
  allocation are not. Do not invent that service or its protocol. Where the
  counterpart is absent, define the verifiable artefact required from it and fail
  closed without it — never self-acknowledge. BGOW-001.15 established that
  pattern and BGOW-001.64 records where a missing counterpart route blocked it.
- Generic EAA/PuB-EAA/QEAA, ZKP, representation, catalogue, matching and external
  issuer routes are **out of scope by canon**, and AC #4 requires them to reject
  before any call, queue, state or qualification claim. Retain only schema,
  models and negative no-route fixtures.

**Rulings inherited from BGOW-001.14 and BGOW-001.15, which still bind.**

- A test acting as a protocol client may use production JOSE, base64, key and
  wire-id helpers and endpoint getters to construct its own requests. The
  answer-channel defect is the producer supplying an *expected value*.
- HTTP/1.1 framing errors that the server rejects before routing are not defects;
  an unframeable message cannot be authenticated or attributed.
- The 5000–5100 ms release window is real and binds here explicitly through AC #3.
  `baseline/test-profiles/onboarding-synthetic-v1.yaml:1167` states the error
  response must use the same window and body profile as the success response.
  Parse the window from canon rather than hardcoding it; a hand-chosen constant
  is the invented-value class.
- A framework layer that refuses an authenticated request before the
  padded-response path runs reopens the timing side channel. BGOW-001.14 fixed
  that class three times — `consumes`, catchall body binding, required body
  presence — and BGOW-001.15 found it a fourth time on a new exchange. Take
  requests raw and enumerate every framework-level rejection reachable for an
  authenticated request, proving each releases inside the window.

**The defect classes this campaign has actually produced.** Audit against every
one, including classes already fixed elsewhere, because new code reintroduces
them: a decision committed before its premises hold, for positive *and* negative
premises; the oracle taking its expected answer from the thing being judged,
including agreeing on field order; a canonical value parsed but not binding on
any output; two implementations of one contract that can diverge in outcome or
precedence; a guard another route walks around; byte arrays crossing a boundary
without a copy at both ends; an unattributed failure reported as a definite
refusal; and a decision that is configured rather than computed, which took three
attempts to eliminate on BGOW-001.15.

**Evidence standard.** Every guard needs a negative control: break it, show the
named test exits 1, restore, show 0. Protocol behaviour is proved over HTTP
against the deployed application composition, not a hand-built fixture — that
distinction was the last defect closed on BGOW-001.15. Expected values come from
canon or an independent computation, never from the producer.

**Reference implementation.** `upstream/eu-digital-identity-wallet/eudi-srv-pid-issuer/`
in the MAIN tree only, absent from worker worktrees, for the standard OpenID4VCI
credential-endpoint shape. Canon wins where they disagree; the 30-credential
single-use batch, the derivation grant and run scoping are BGOW-specific.

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Build the narrow attestation issuer as a new first-party component registered in the root build. Accept exactly the BGOW-001.15 grant, issue a fresh five-minute c_nonce, require one one-process WIA and one nonce-bound 30-key KA with a single exact proof, and return exactly 30 ordered single-use eu.europa.ec.av.1 mdocs carrying only boolean age_over_18. Make the identity-free WIA plus KA to ordered-30 status association durable before any credential is released, with fresh key, randomness and status binding per credential and no subject or source lookup, and reject any association carrying a person identifier, PID credential reference or derivation reference. Enforce the exact transport: connection and padding profile, HPACK and framing shape, the canonical 5000-5100ms release window parsed from canon, UTC retry slots, the single invalid_nonce restart, crash ambiguity handling and all-30 retirement. Reject every generic EAA, PuB-EAA, QEAA, ZKP, representation, catalogue, matching and external issuer route before any call, queue, state or qualification claim. Prove each guard with a negative control over HTTP against the deployed composition.
<!-- SECTION:PLAN:END -->


## The carrier gap is resolved — canon corrected in 98bd1d01

The blocker that stopped attempt 1 and invalidated attempt 3's authorization model
is fixed in canon, not worked around.

`baseline/test-profiles/onboarding-synthetic-v1.yaml` credential_request is now
configuration-specific. PID configurations keep exactly
`credential_configuration_id` and `proofs`; `synthetic_proof_of_age_mdoc_v1`
carries exactly `credential_configuration_id`, `proof_of_age_derivation_grant` and
`proofs`, where the new member is the byte-identical compact
`CONTROL_PROOF_OF_AGE_DERIVATION_GRANT` JWS from the immediately preceding
successful SVC-PID grant exchange.

**So the earlier manager ruling is withdrawn in full.** The grant is NOT the
access token. They are two distinct artefacts: a 15-minute DPoP access token
signed by `pid-provider-realm-signer` carrying `scope`, `cnf.jkt` and `epoch_id`
(`:660`), and the five-minute grant signed by `pid-poa-grant-signer` (`:2705`).
`Authorization: DPoP <access token>` carries the token with `ath` over it; the new
body member carries the grant. Verify both, independently, and do not conflate
them — attempt 3 rejected canonical access tokens because it treated
`Authorization` as the grant.


## Faults from review 2 (post-canon-correction)

The carrier correction worked. Review 2 confirmed by execution: the access token
and grant are verified independently in both directions (canonical token + body
grant succeeds; every bad-token and every bad-grant combination fails; grant in
`Authorization` and wrong `ath` fail); TLS 1.3 over HTTP/2; exactly 30 ordered
`eu.europa.ec.av.1` mdocs each carrying only boolean `age_over_18`; both WIA and
KA status URI/index/expiry present with all three prohibited identity fields
independently rejected; one `invalid_nonce` restart per epoch; and all eight
generic route families 404 before any call, queue, state or qualification claim.
Gate exit 0. Two faults block.

**1. BLOCKING — `PREPARED` durability is written after external status effects,
not before.** `AttestationService.kt:102` calls the external status counterpart
for WIA resolution, allocation and association preparation before constructing
and persisting `BatchPhase.PREPARED` at `:116`-`:121`. A crash after allocation
leaves only an allocation intent, not the exact credential/status/padded-response
recovery record canon requires. Proved: a tightened probe required `PREPARED`
when allocation began and failed with "no local PREPARED batch existed when
external allocation began". The committed test at `AttestationProviderTest.kt:471`
explicitly accepts an empty batch state after that crash — the same "state
committed after external effects" class review 1 raised, still open.

Write the durable `PREPARED` record — the exact bytes canon specifies — BEFORE
any external status call, so a crash between them is recoverable from the local
record rather than from an intent. Then strengthen the crash test to REQUIRE
`PREPARED` at the moment external allocation begins, rather than accepting empty
state.

**2. BLOCKING — the authorization control overclaims coverage.**
`AttestationProviderTest.kt:461` prints `scope,cnf.jkt,epoch_id=verified` but
never mutates those claims. Deleting the production scope check at
`AttestationService.kt:176` left the named control green at exit 0, still printing
the same claim. The production guard is correct — the reviewer's independent
wrong-scope probe rejected — but the committed evidence violates the requirement
that each asserted guard have a discriminating negative control.

This is the class that has produced most findings across this campaign: a control
asserting more than it exercises. Give each of `scope`, `cnf.jkt` and `epoch_id`
its own negative case that mutates that exact claim and fails, and apply the same
delete-the-guard sweep to every other control that prints a "verified" claim —
if deleting the guard leaves the control green, the control is not evidence.


## Manager adjudication: review 2 fault 1 is WITHDRAWN

Attempt 7 stopped rather than implement fault 1, reporting that it contradicts
canon. The worker is right and my characterisation was wrong.

Canon fixes the server state order as `PREPARED` exact
credential/**status**/padded-response bytes → durably committed `CTR-010` status
association → one atomic commit (`docs/architecture/interfaces.md:314`-`:318`,
`docs/components/svc-attest.md:200`). PREPARED must therefore already contain the
exact PoA status references, and those references exist only after `SVC-STATUS`
allocates them through its CSPRNG/CAS allocator
(`docs/architecture/interfaces.md:159`, `docs/requirements/services.md:31`,
`baseline/test-profiles/onboarding-synthetic-v1.yaml:4805`) — allocation this task
must NOT implement locally. My instruction to write PREPARED "before any external
status call" is impossible: PREPARED cannot contain references that do not yet
exist.

The crash semantics I read as a defect are in fact canon-conforming. The wallet
lifecycle is `AVAILABLE → RESERVED → CONSUMING → CONSUMED`; `CONSUMING` commits
before the first response byte, and **only failures before `CONSUMING` return
`AVAILABLE`** (`docs/components/svc-attest.md:102`-`:106`). A crash after
allocation but before PREPARED is pre-`CONSUMING`, so returning to a clean empty
state is exactly what canon requires. Any status slots the allocator burned are
SVC-STATUS's concern (BGOW-001.20), not this component's.

Fault 1 is withdrawn. The candidate's existing PREPARED ordering and crash test
are correct and must not change. Only review 2 fault 2 (the authorization control
that overclaims coverage) remains, and it stands.

This is the third time on this task that a worker refusing an instruction it
believed contradicted canon was correct — the first two produced the carrier
canon correction. The refusal is worth more than compliance and is the reason
this was caught before a wrong change landed.


## Faults from review 3

The three per-claim authorization cases are correct and the fix to fault 2 holds.
But the reviewer re-ran the guard sweep with its own guard deletions and found
three controls that survive — attempt 8's sweep deleted only ONE guard per
control, and each of these controls guards more than one thing. One is also a real
production binding gap.

**1. BLOCKING — the canonical status URI template is parsed but not binding.**
`Profile.kt:74` parses `proof_of_age_mdoc`, but `AttestationService.kt:339`
ignores it and accepts any URI carrying the hard-coded prefix. The reviewer's
counterpart returned `.../{run_id}/list-1/extra-segment` and it was persisted and
embedded in issued mdocs, though `baseline/test-profiles/onboarding-synthetic-v1.yaml:4819`
fixes the exact template. `exact-batch-over-http2` exited 0. This is the
parsed-but-not-binding class in production, not just a test gap. Bind the status
URI to the exact canonical template and add a negative case with an
extra-segment, wrong-list and wrong-run URI each rejected.

**2. BLOCKING — the durable-association control never tests a corrupt status
signature.** The scripted counterpart at `AttestationProviderTest.kt:195` always
signs correctly, and the control at `:373` has no corrupt-signature case.
Neutralising the verifier at `AttestationService.kt:413` left it at exit 0 still
printing `status_evidence=verified`. A regression accepting forged CTR-010 commit
evidence escapes this AC #2 control.

**3. BLOCKING — the all-30-retirement control never tests a corrupt retirement
signature.** The retirement double at `AttestationProviderTest.kt:202` always
signs correctly and `:438` never corrupts it. Neutralising the verifier at
`AttestationService.kt:142` left the control at exit 0 still printing
`evidence=signature-verified`. Forged retirement evidence escapes this AC #3
control.

## The lesson for the sweep

Attempt 8's delete-the-guard sweep passed 9/9 because it deleted one representative
guard per control. A control's name often implies SEVERAL guards — output
correctness AND URI binding AND signature verification. The sweep must delete
EVERY distinct guard a control is responsible for, not one. For the next attempt:
enumerate, per control, the complete list of production checks it is meant to
prove, and delete each in turn. A control that survives deletion of ANY of its
guards is incomplete for that guard. Signature verification of externally supplied
evidence (status association, retirement) is a guard class the current controls
never exercise because the test doubles always sign correctly — every such double
needs a corrupt-signature variant.


## Faults from review 4

The status-URI binding for the PoA credential, the corrupt-signature variants and
the per-guard sweep across 20+ guards all hold. Re-running the sweep and probing
validation, the reviewer found three more — two are real production defects, one a
remaining test gap.

**1. BLOCKING (test gap) — the exact-batch control survives deletion of its
30-key cardinality guard.** `AttestationService.kt:240` rejects non-30
`attested_keys`, but `AttestationProviderTest.kt:413` has no SIGNED 29/31-key
negative case, so removing that guard left `exact-batch-over-http2` at exit 0. Add
a signed, grant-bound 29-key and 31-key request, each required to reject, so the
cardinality guard is covered like every other.

**2. BLOCKING (production) — secondary attested keys are not validated as P-256
points.** `Crypto.kt:84` checks only coordinate lengths; `AttestationService.kt:233`
converts only key 0 to a real public key, while keys 1–29 pass through `:241` and
are embedded directly at `MdocIssuer.kt:114`. A signed, grant-bound `x=0,y=0` for
key 1 was accepted and issued instead of `wrong_key`. This is the byte-length-only
validation class that also appeared on the PID document signer: convert EVERY one
of the 30 attested keys to a real P-256 point and reject any that is not on the
curve, with a negative case per key position class (first, middle, last).

**3. BLOCKING (production) — WIA and KA status URIs are prefix-bound, not
template-bound.** Attempt 9 bound the PoA credential status URI to its exact
template but left the WIA and KA URIs on `startsWith`: `AttestationService.kt:270`
and `:393`. Reviewer WIA and KA values ending `/list-1/extra` were accepted and
reached persistence at `StateStore.kt:216`, contrary to the exact templates at
`baseline/test-profiles/onboarding-synthetic-v1.yaml:4820`. Bind WIA and KA status
URIs to their exact canonical templates exactly as the PoA URI now is, with
extra-segment, wrong-list and wrong-run negative cases for each.

## The pattern across findings 2 and 3

Both are the same class already fixed once elsewhere on this component, reappearing
on a DIFFERENT field: the PoA credential URI was template-bound, WIA/KA were not;
key 0 was point-validated, keys 1–29 were not. When a binding or validation rule is
fixed for one field or one element, apply it to EVERY field and element of the same
kind in one pass, and add the negative case for each. The next attempt should
enumerate every URL the component accepts and every key it embeds, and confirm each
is bound and validated identically.


## Faults from review 5

The URL and P-256 key enumerations from review 4 hold. Two faults.

**1. BLOCKING — the run ID is not validated to its canonical shape.** `Main.kt:21`
accepts any nonblank `BGOW_RUN_ID`, and `Profile.kt:89` substitutes it directly
into release-bound endpoints. Proved: `runId="x"` issued all 30 mdocs and
committed the batch under `/openid4vci/x/...`. Canon fixes
`run_id_path_segment: BASE64URL_NO_PADDING_EXACTLY_22_ASCII_CHARACTERS_DECODING_TO_16_OCTETS`
(`baseline/test-profiles/onboarding-synthetic-v1.yaml:1051`). Validate the run ID
to exactly 22 base64url no-padding characters decoding to 16 octets at startup and
fail closed before serving or issuing under an invalid one. Add a negative case
for a short, a long, a non-base64url and a wrong-length-decode run ID.

**2. BLOCKING (reclassified from the reviewer's MINOR) — the candidate drops the
Done `:svc-rpreg` component from the build.** `settings.gradle.kts:57`-`:58`
REPLACES the parent's `:svc-rpreg` registration with `:svc-attest` instead of
adding it. The gate still passes only because an unregistered component's tests
simply do not run — so BGOW-001.25's rp-registry is silently no longer built or
checked. This is a repository regression against a completed task and blocks
regardless of BGOW-001.16's own acceptance criteria.

`settings.gradle.kts` must contain BOTH `:svc-rpreg` (services/rp-registry) AND
`:svc-attest` (services/attestation-provider). Confirm by grepping the file for
both after the change, and confirm the gate builds and checks rp-registry.

## Cause note

Finding 2 came from a stale-file restore: an earlier attempt's `settings.gradle.kts`
predated the `:svc-rpreg` registration, and restoring that whole file over the
current base reintroduced the omission. When reusing prior work, take
`settings.gradle.kts` from the BASE and re-apply only the one new `include`, rather
than restoring the whole file from an old candidate. The attempt-11 worktree has
already been prepared this way, with both registrations present.

## Faults from review 6

Review 6 confirmed the attempt-11 work: the candidate carries all four
registrations, its unmodified gate executed `Task :svc-rpreg:check` and
`PROOF rp-registry tests=21`, `git diff --check` exited 0, and the run-ID guard is
load-bearing — neutralising `Application.kt:42` made `run-id-startup-shape` exit 1
with `invalid run ID reached startup: short`, and restoring it exited 0. The
suite re-exercised artifact separation, signed-evidence corruption, URL and key
bindings, exact 30-document issuance, durable association, TLS/HTTP2 timing,
nonce restart, retirement and disabled-route controls with no further fault.

One blocking fault.

**1. BLOCKING — nothing detects deletion of a component registration.** This is
the mechanism that let attempt 10 silently drop `:svc-rpreg`, and it is still
unguarded. Review 6 proved it by deleting only `settings.gradle.kts:57`-`:58` in a
probe copy:

```text
Component registry OK: 38 manifests (29 active/9 inactive), 53 fixed rows, 3 native locks.
$ ./scripts/build/run-target.sh verify
BUILD SUCCESSFUL in 19m 15s          # no Task :svc-rpreg:check, no PROOF rp-registry
```

An explicit request for the deleted project did fail
(`Cannot locate tasks that match ':svc-rpreg:check' as project 'svc-rpreg' not
found`), but the declared gate does not request it by name, so removal is
invisible. `scripts/build/component_registry.py` validates the 38 `COMPONENT.yaml`
manifests, the common schema and the native locks, and never consults
`settings.gradle.kts`; there is no other check.

**Manager adjudication on scope.** The reviewer located the fix in
`scripts/build/container-entrypoint.sh`, which is outside this task's declared
`modified_files`, and the build foundation is BGOW-001.02's (Done). The fault is
nevertheless this task's to fix, because it is closable entirely within the
declared path `settings.gradle.kts`, and it is the exact regression this task
produced. Do not touch `scripts/build/`, `component_registry.py` or any build
foundation file.

**Required fix — assert the invariant in `settings.gradle.kts` itself.** Every
directory that contains a `build.gradle.kts` must be a registered Gradle project.
The invariant is currently exact, with no exceptions: nine project directories and
nine registrations, plus this task's tenth.

- Scan only the first-party source roots that exist — `services/`, `adapters/`,
  `infra/`, `integration/`, `apps/`, `packages/` — recursively, so the nested
  `adapters/authentic-sources/gradle-project-root-proof` is found. Do not walk the
  repository root, which would descend into `.worktrees/`, `upstream/`,
  `node_modules/` and `build/`.
- Compare that set against the registered `projectDir`s by canonical path and
  fail settings evaluation with a message naming the unregistered directories.
- Exclude the root project and `build-logic` (an `includeBuild`, not a project).

Failing during settings evaluation is deliberate: it breaks every Gradle
invocation, including the declared gate, rather than a single named task.

**Negative control required.** Delete the two `:svc-rpreg` lines exactly as the
reviewer did, then run the declared gate and show it now exits nonzero naming
`services/rp-registry`. Restore and show it exits 0. Do the same for
`:svc-attest`. A control that only fails when a task is requested by name does not
satisfy this — the whole point is that the gate never names it.

Also confirm the guard does not fire in a clean tree: the unmodified candidate
must still pass, in both the main repository layout and a worktree.

## Faults from review 7

Review 7 confirmed the guard does its job. Deleting the `:svc-rpreg` registration
failed the declared gate at settings evaluation with
`Unregistered Gradle project directories: services/rp-registry`, in **both** the
linked-worktree and independent-clone layouts. Deleting the unrelated nested
`:gradle-project-root-proof` also failed, naming its exact directory — so the
guard is general, not fitted to the two services under discussion. Non-vacuity was
established directly: ten first-party Gradle directories, ten registrations, and
the deletion probes prove the discovered set is live. Clean gates passed in both
layouts (21m and 20m 52s), each running `Task :svc-rpreg:check` and
`PROOF rp-registry tests=21`. `services/attestation-provider` is byte-identical to
attempt 11, so attempt 12's production change really is confined to one file. The
run-ID guard was independently re-mutated and holds.

One blocking fault.

**1. BLOCKING — the guard misfires on generated build output.**
`settings.gradle.kts:97` walks the first-party source roots with an unpruned
`walkTopDown()`, so it descends into Gradle's own `build/` output, and `:117`
then rejects what it finds. In an otherwise exact candidate clone, adding only
`services/attestation-provider/build/generated-probe/build.gradle.kts`:

```text
$ ./scripts/build/run-target.sh verify
Unregistered Gradle project directories: services/attestation-provider/build/generated-probe
BUILD FAILED in 18s
exit 1
```

A generated build script is not a component registration.

**Why this is blocking rather than cosmetic**, beyond the reviewer's planted
probe. `build/` directories genuinely appear in this tree — review 5's attempt
already failed a gate because an earlier focused Gradle run had left
`services/attestation-provider/build` and `build-logic/build` behind. And the walk
also descends into `node_modules`, which exists under a repository that runs
`npm ci` at its root and already has `apps/` and `packages/` directories. The next
two tasks, BGOW-001.28 (Android wallet shell) and BGOW-001.31 (iOS wallet shell),
will place Android/React-Native projects under `apps/`; those ship nested
`build.gradle.kts` files in module directories and inside `node_modules`, none of
which are separately registered root projects. As written this guard would fail
the gate for those tasks and invite someone to weaken or delete it — the worst
outcome for a control that exists to stop silent regressions.

**Required fix — prune the walk, do not weaken the assertion.** Treat a directory
as a candidate Gradle project root only if it contains `build.gradle.kts` and no
segment of its path below the source root is `build`, `node_modules` or `.gradle`,
and no segment begins with `.`. Keep everything else exactly as it is: the
detection semantics, the both-layout canonicalization and the failure at settings
evaluation are all confirmed working and must not regress.

Do not stop descending at a registered project root — the nested
`adapters/authentic-sources/gradle-project-root-proof` must still be discovered,
and review 7 proved its deletion is caught today.

**Negative controls required.** Keep the three that already pass and add two:

1. Delete the `:svc-rpreg` registration → declared gate exits nonzero naming
   `services/rp-registry`; restore → exits 0. (Confirmed; must not regress.)
2. Delete the nested `:gradle-project-root-proof` registration → exits nonzero
   naming its directory; restore → 0. (Confirmed; must not regress.)
3. Clean tree → declared gate exits 0 in both the linked-worktree and
   independent-clone layouts. (Confirmed; must not regress.)
4. **New:** plant `services/attestation-provider/build/generated-probe/build.gradle.kts`
   exactly as review 7 did → the declared gate must now exit 0.
5. **New:** plant a `build.gradle.kts` inside a `node_modules` directory under one
   of the scanned roots → the declared gate must exit 0.

Both new cases must be proved through the declared gate, and cases 1–3 re-run
afterwards to show the pruning did not blind the guard.

## Manager adjudication: review 7's fault is DOWNGRADED and my case 4 is WITHDRAWN

Attempt 13's worker refused to implement case 4 and reported a contradiction
instead. It is right, and the fault is mine. This is the fourth time on this task
that a worker's refusal was correct.

**Case 4 was impossible.** I required
`services/attestation-provider/build/generated-probe/build.gradle.kts` to be
present while the declared gate exits 0. The sealed gate cannot succeed with any
`build/` directory in the source tree, for reasons that have nothing to do with
the registration guard:

- `scripts/build/run-target.sh:124` mounts the repository read-only:
  `--mount "type=bind,src=$repository_root,dst=/workspace,readonly"`.
- `scripts/build/container-entrypoint.sh:128`-`:136` mirrors each Gradle module by
  symlinking **every** top-level entry of the source project into the writable
  work root. A source `build/` therefore becomes a symlink into the read-only
  mount, and Gradle fails creating `build/classes`.

Independent corroboration: attempt 11's gate already failed this way, when an
earlier focused Gradle run had left `services/attestation-provider/build` and
`build-logic/build` behind. Removing those directories was what made the gate
green. Fixing the staging would require changing `scripts/build/`, which this task
prohibits and which belongs to the build foundation.

**Consequence for review 7's blocking finding.** Its demonstration — plant a
`build.gradle.kts` under `build/`, observe the gate exit 1 — shows a tree state in
which the gate exits nonzero *either way*. The guard did not introduce a failure
there; it changed which error appears, and made it arrive in 18s instead of after
a later write error. So the finding is **not blocking**: it is unreachable in any
tree the gate can build.

**What remains genuinely worth fixing.** The unpruned walk also descends into
`node_modules` and dot-directories, which the gate *can* stage, and BGOW-001.28
(Android wallet shell) and BGOW-001.31 (iOS wallet shell) will add nested Gradle
module directories under `apps/` that are not root-registered projects. Pruning
strictly reduces false positives and cannot reduce detection, so it is worth doing
now rather than after those tasks trip over it.

## Attempt 14 assignment

Apply the same pruning, with an achievable proof set. A directory is a candidate
Gradle project root only if it contains `build.gradle.kts` and no segment of its
path below the source root is `build`, `node_modules` or `.gradle`, and no segment
begins with `.`. Change nothing else: the detection semantics, both-layout
canonicalization and failure at settings evaluation are all confirmed working by
review 7 and must not regress.

**Negative controls, all through the declared gate
`./scripts/build/run-target.sh verify`, never a named task:**

1. Delete the `:svc-rpreg` registration → gate exits nonzero naming
   `services/rp-registry`; restore → 0. Must not regress.
2. Delete the nested `:gradle-project-root-proof` registration → exits nonzero
   naming its directory; restore → 0. Must not regress.
3. Clean tree → gate exits 0. Must not regress.
4. **Replaces the withdrawn `build/` case.** Plant
   `services/attestation-provider/node_modules/probe/build.gradle.kts` → the gate
   must exit 0. Nothing writes into `node_modules` during a Gradle build, so this
   fixture is stageable; if it nevertheless fails for a staging reason rather than
   the guard, report that instead of working around it.
5. Plant `services/attestation-provider/.probe-fixture/build.gradle.kts` → the
   gate must exit 0. Use exactly that directory name; do not use `.gradle`, which
   Gradle itself writes to.

Run 4 and 5 first, then re-run 1–3 to prove the pruning did not blind the guard.

Do **not** attempt any `build/` fixture, and do not modify `scripts/build/`.

## Manager adjudication: review 8's finding is UPHELD as a task-text defect, and my prescription was incomplete

Review 8 planted `apps/android-wallet/app/build.gradle.kts` and the declared gate
failed with `Unregistered Gradle project directories: apps/android-wallet/app`. It
then made the sharper point: **the task contradicts itself.** The adjudication
before attempt 14 justified pruning partly by the nested Android/React-Native
module directories BGOW-001.28 and BGOW-001.31 will add under `apps/`, but the
prescription that followed excluded only `build`, `node_modules`, `.gradle` and
dot-segments — which does nothing for a nested module. The candidate implements
the prescription faithfully and still misses the stated goal.

That is my error, and it is the third instruction-level error on this task: I
justified a change by a case my own prescription did not cover.

**No current instance exists.** Verified directly: there is no `build.gradle.kts`
and no `settings.gradle.kts` anywhere under `apps/`, `packages/`, or nested inside
the scanned roots. Review 8's probe models a future state, and BGOW-001.28's build
lane is still an open question — the sealed build has no Android compilation lane
today, only `mobile-static-assessment`. So this blocks nothing that exists.

**It is nevertheless worth fixing now, on correctness grounds rather than
forecasting.** Recording the ledger adjudication moves campaign `HEAD` and costs
an attempt cycle regardless, so that cycle should buy the correct rule rather than
a re-commit of identical bytes.

## Attempt 15 assignment

Keep everything confirmed by reviews 7 and 8 — detection semantics, both-layout
canonicalization, failure at settings evaluation, and the existing
`build`/`node_modules`/`.gradle`/dot-segment pruning, all of which are proven
load-bearing. Add exactly one rule:

**A directory containing its own `settings.gradle.kts` is the root of an
independent Gradle build. Exclude that directory and its entire subtree from
discovery.** Its internal modules belong to that build, not to this one, and this
repository's root settings has no authority over them.

This is Gradle's own semantics, not a heuristic. It is also why the rule is safe:
it cannot hide anything this build is responsible for.

**A bare nested `build.gradle.kts` with no enclosing `settings.gradle.kts` must
still be flagged.** That is correct behaviour, not a false positive: such a
directory is part of no build. Review 8's probe planted exactly that, so **that
probe must still fail** after this change. Do not make it pass.

**Negative controls, all through the declared gate
`./scripts/build/run-target.sh verify`, never a named task:**

1. Delete the `:svc-rpreg` registration → nonzero, naming `services/rp-registry`;
   restore → 0. Must not regress.
2. Delete the nested `:gradle-project-root-proof` registration → nonzero, naming
   its directory; restore → 0. Must not regress.
3. Clean tree → 0, in both linked-worktree and independent-clone layouts. Must not
   regress.
4. `services/attestation-provider/node_modules/probe/build.gradle.kts` → 0. Must
   not regress.
5. `services/attestation-provider/.probe-fixture/build.gradle.kts` → 0. Must not
   regress.
6. **New — realistic independent build.** Plant both
   `apps/android-wallet/settings.gradle.kts` and
   `apps/android-wallet/app/build.gradle.kts`, with a `build.gradle.kts` at
   `apps/android-wallet/` too if that is what a real layout carries → the gate
   must exit **0**, because the whole subtree belongs to an independent build.
7. **New — the bare case must still be caught.** Plant only
   `apps/android-wallet/app/build.gradle.kts`, with no `settings.gradle.kts`
   anywhere above it under `apps/` → the gate must exit **nonzero** naming that
   directory.
8. **Load-bearing proof for the new rule.** With fixture 6 in place, remove only
   the new independent-build exclusion → the gate must fail naming the Android
   module. Restore → 0.

Run 6, 7 and 8 first, then re-run 1–5 to prove nothing was blinded.

Do not modify `scripts/build/`, and do not attempt any `build/` fixture — the
sealed runner mounts the source read-only and cannot stage one.

## Faults from review 9

Review 9 confirmed the attempt-15 rule works as intended for legitimate builds:
standalone and nested independent-build fixtures pass the full gate, removing the
exclusion makes them fail naming both the pruned root's own build file and its
children, a bare unregistered module is still caught
(`apps/android-wallet/app`), the clean gate passes with `Task :svc-rpreg:check`
and `PROOF rp-registry tests=21`, and the run-ID guard remains load-bearing.
Candidate shape is exact and `services/attestation-provider` is byte-identical to
attempt 14.

One blocking fault — the one predicted when attempt 15 was dispatched, now
demonstrated.

**1. BLOCKING — the new exclusion can blind the guard entirely.**
`settings.gradle.kts:99` applies the `settings.gradle.kts` exclusion to the
scanned source root itself. Planting `services/settings.gradle.kts` removes the
whole `services/` subtree from discovery, so the difference check passes
vacuously and an omitted registration is never seen. Executed in an independent
clone with that file planted and the `:svc-rpreg` registration deleted:

```text
$ make provision-jvm-dependencies && ./scripts/build/run-target.sh verify
BUILD SUCCESSFUL in 19m 15s
attack_svc_rpreg_task_count=0
attack_rp_registry_proof_count=0
```

Without the planted file, the identical deletion is caught in both layouts:

```text
Unregistered Gradle project directories: services/rp-registry
BUILD FAILED in 17s
```

A control that a single added file switches off is the "guard another route walks
around" class — introduced, ironically, by the fix for review 8's finding.

**Required fix.** A scanned source root is **always** entered. Apply both the
`settings.gradle.kts` exclusion and the name pruning only strictly *below* a
source root:

```kotlin
directory == sourceRoot ||
    (!directory.resolve("settings.gradle.kts").isFile &&
        directory.name.let { segment ->
            segment !in setOf("build", "node_modules", ".gradle") && !segment.startsWith(".")
        })
```

Change nothing else. Everything reviews 7–9 proved must survive unchanged.

**Prefer a loud false positive to a silent blind spot.** If one of the six source
roots ever genuinely becomes an independent build, this guard will fail loudly and
someone will decide deliberately. That is the correct failure direction for a
control whose entire purpose is catching a silent omission.

## Residual limitation — accepted, recorded, not to be re-raised

Planting `settings.gradle.kts` *inside a specific component directory* would still
exclude that one component from discovery. This is inherent to the rule: the rule
means "a directory carrying its own settings file belongs to another build", and
any such rule can be invoked by creating the file.

It is accepted because the threat model is an **accidental** regression — a
candidate that silently drops an `include` line, which is exactly what happened in
attempt 10 — not an adversary. An accidental omission does not also create a
`settings.gradle.kts`. The source-root case is different in kind and must be fixed:
one file there disables the guard for every component at once, and a source root
containing a settings file is not a thing this repository has any reason to have.

Reviewers: do not re-file the per-component residual as a blocking finding. If you
believe the threat model is wrong, argue that with citations.

## Attempt 16 assignment

Apply the source-root fix above. Negative controls, all through the declared gate
`./scripts/build/run-target.sh verify`, never a named task:

1. **New — the blinding attack must now fail.** Plant `services/settings.gradle.kts`,
   delete the `:svc-rpreg` registration → gate must exit **nonzero** naming
   `services/rp-registry`. Remove the planted file, restore the registration → 0.
2. Delete `:svc-rpreg` with no planted file → nonzero naming `services/rp-registry`;
   restore → 0. Both layouts. Must not regress.
3. Delete the nested `:gradle-project-root-proof` registration → nonzero naming its
   directory; restore → 0. Must not regress.
4. Clean tree → 0 in both linked-worktree and independent-clone layouts. Must not
   regress.
5. `node_modules` and `.probe-fixture` fixtures → 0. Must not regress.
6. Realistic independent build (`apps/android-wallet/settings.gradle.kts` plus
   `apps/android-wallet/app/build.gradle.kts`) → 0. Must not regress.
7. Bare `apps/android-wallet/app/build.gradle.kts` with no settings file above it →
   nonzero naming that directory. Must not regress.

Run 1 first, then the rest.

## Faults from review 10 (partial — the review was terminated mid-run)

Review 10 was killed by the Codex provider's security classifier before it issued
a verdict. That is a tooling failure caused by the manager's brief wording, not a
property of the candidate: the brief was phrased as "attack this / try to find a
file that switches the guard off", which reads as offensive tooling. Future review
briefs for this task must be phrased as integrity verification of our own
first-party control. The review must be repeated regardless.

Results it did establish by execution before terminating:

- Clean independent-clone gate: `BUILD SUCCESSFUL in 20m 54s`, exit 0, with both
  attestation and RP-registry checks running.
- The attempt-16 reordering holds against the **symlink** variant of the previous
  bypass: replacing the planted `services/settings.gradle.kts` with a symlink to
  the root settings file still produced
  `Unregistered Gradle project directories: services/rp-registry`, exit 1.
- An unreadable **entire source root** fails closed before Gradle: the component
  registry reports `Permission denied` on tracked manifests and exits 1.

One blocking fault.

**1. BLOCKING — an unreadable project directory is silently skipped.** A planted
first-party directory containing a real `build.gradle.kts` but no tracked
manifest, made unreadable, was passed over without comment: the declared gate ran
`PROOF rp-registry tests=21`, reported `BUILD SUCCESSFUL in 20m 56s` and exited 0.

Kotlin's `FileTreeWalk` swallows directories it cannot read unless an `onFail`
handler is installed, so discovery silently under-reports and the difference check
passes on incomplete data. This breaks the invariant the guard states — *every
directory containing `build.gradle.kts` must be registered* — without anyone
learning that the scan was incomplete.

**This is a different class from the accepted per-component residual and is not
covered by it.** The residual concerns a deliberate `settings.gradle.kts` that
declares "this subtree is another build" — an explicit, greppable statement. This
one is a *silent* failure: the scan cannot see part of the tree and says nothing.
For a control whose entire purpose is to notice something missing, silence is the
one outcome that must never be possible.

**Required fix.** Install an `onFail` handler on the walk that fails settings
evaluation, naming the unreadable path and the underlying exception. Fail closed;
do not skip, do not warn-and-continue. Change nothing else.

## Attempt 17 assignment

Add the `onFail` fail-closed handler. Negative controls, all through the declared
gate `./scripts/build/run-target.sh verify`, never a named task:

1. **New.** Plant a first-party project directory containing `build.gradle.kts`,
   make it unreadable, run the gate → must exit **nonzero** naming that path.
   Restore permissions and remove it → 0.
2. **New — load-bearing.** With that fixture present, remove only the `onFail`
   handler → the gate must return to exiting 0 while silently skipping it.
   Restore → nonzero.
3. Plant `services/settings.gradle.kts` and delete the `:svc-rpreg` registration →
   nonzero naming `services/rp-registry`; restore → 0. Must not regress.
4. Delete `:svc-rpreg` with nothing planted → nonzero naming
   `services/rp-registry`; restore → 0. Both layouts. Must not regress.
5. Delete the nested `:gradle-project-root-proof` registration → nonzero naming
   its directory; restore → 0. Must not regress.
6. Clean tree → 0 in both linked-worktree and independent-clone layouts. Must not
   regress.
7. `node_modules` and `.probe-fixture` fixtures → 0; realistic Android independent
   build → 0; bare `apps/android-wallet/app/build.gradle.kts` → nonzero naming it.
   Must not regress.

Run 1 and 2 first, then the rest.

## Guard scope is capped after attempt 17

This is the fifth consecutive finding about the registration guard rather than
about the proof-of-age issuer, which has been stable and re-confirmed since review
6. After attempt 17 the guard's required behaviour is fixed as: it fails closed on
an unregistered first-party project directory, on a route that would hide one, and
on any part of the tree it cannot read; it does not misfire on generated output,
vendored trees, hidden directories or genuine independent builds; and it carries
one documented residual, a deliberate `settings.gradle.kts` inside a component
directory.

Further hardening of this guard belongs to the build foundation and its owner, not
to BGOW-001.16. Reviewers: additional guard-hardening ideas beyond the behaviour
listed above are non-blocking observations for that owner, not blocking findings
against this task.

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 17
Worker branch: codex/bgow-001-16-attempt-17
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 17
Assigned base: be4ed547895fe0ac10e88237d58b6eb395c7ff9d
Candidate commit: 1efac2e6eded810a47522bff0c89b711f5b3d21b
Reviewed candidate: 1efac2e6eded810a47522bff0c89b711f5b3d21b
Review verdict: PASS
Verification result: PASS
Integration commit: 1efac2e6eded810a47522bff0c89b711f5b3d21b
<!-- SECTION:SUMMARY:END -->

## Blocker from attempt 1, pending manager resolution

Attempt 1 produced no candidate and reported the task blocked on a canon gap. The
manager verified the structural claims but has NOT yet resolved the question.

**Verified.** `CTR-026` (`docs/architecture/interfaces.md:175`) requires the
wallet to present the one-time SVC-PID derivation grant at the Credential
Endpoint. The canonical request body's `exact_fields` are exactly
`credential_configuration_id` and `proofs`
(`baseline/test-profiles/onboarding-synthetic-v1.yaml:1545`). The
`SVC_ATTEST_BATCH_CREDENTIAL` header set (`:1098`-`:1109`) is closed and contains
only `:method`, `:scheme`, `:authority`, `:path`,
`authorization=DPoP_SPACE_EXACT_ACCESS_TOKEN`, `dpop`, `content-type`,
`content-encoding`, `accept-encoding`, `content-length` and `cache-control`. The
credential proof's header may carry only `alg`, `typ`, `jwk` and
`key_attestation`, and its payload only `aud`, `iat` and `nonce` (`:1561`). So no
declared field carries the grant.

**The reading the manager tested and could not confirm.** The grant is an ES256
JWT with `aud=SVC-ATTEST` and a five-minute lifetime, which is the shape of an
access token, and the header set does carry
`authorization=DPoP_SPACE_EXACT_ACCESS_TOKEN`. If the grant *is* that access
token, canon is complete and attempt 1's blocker dissolves. Against that reading,
`docs/components/svc-attest.md:185` destroys "nonce, access token и grant" as
**separate** artefacts, which implies they are distinct. That is suggestive, not
decisive — a destruction list may enumerate one artefact under two names.

**What must be settled before the next dispatch.** Either (a) the grant is the
access token carried in `authorization`, in which case this is an implementation
instruction and no canon change is needed; or (b) they are distinct, SVC-ATTEST
has no token endpoint in this flow, and canon omits a carrier for the grant —
which is the same class as the CTR-002 activation-route omission already
corrected in `1f382536`, and would need a canon fix plus regeneration of the
line-anchored derived artefacts in all four formats.

**Also unresolved.** AC #3's 5/6-connection choreography spans the wallet,
SVC-WP, SVC-PID and SVC-STATUS retirement behaviour, and SVC-STATUS is owned by
BGOW-001.20 (To Do). The extent provable from within SVC-ATTEST's declared paths,
without hand-built peers standing in for real components, needs scoping in the
same pass.

Attempt 1 was correct to stop rather than invent a carrier: adding a header, body
member or local mapping would have violated the exact-field contracts it cites.

## Manager resolution of the attempt-1 blocker: canon is complete

**Ruling: the SVC-PID derivation grant IS the access token, presented in the
`authorization` header. No canon change is needed and no carrier is missing.**

The structural argument is decisive:

- `endpoint_templates` gives SVC-ATTEST exactly three routes — issuer metadata,
  `proof_of_age_nonce` and `proof_of_age_credential`
  (`baseline/test-profiles/onboarding-synthetic-v1.yaml:1258`, `:1267`, `:1268`).
  **There is no SVC-ATTEST token endpoint**, and the set is closed with alternate
  host, path, query, fragment, port and redirect prohibited.
- The credential request nevertheless requires
  `authorization=DPoP_SPACE_EXACT_ACCESS_TOKEN` (`:1103`).
- So the wallet cannot mint or fetch an SVC-ATTEST access token anywhere. The
  only artefact it holds that is scoped to this audience is the derivation grant:
  an ES256 JWT with `aud=SVC-ATTEST`, a five-minute life, bound to profile,
  request and run.
- `CTR-026` states the wallet "presents the one-time SVC-PID grant obtained
  through `CTR-002`" and that SVC-ATTEST "consumes it in one standard OpenID4VCI
  Credential Endpoint request". In standard OpenID4VCI, that request is
  authorized by an access token in the `Authorization` header. The grant is that
  token.

This also explains why the body and proof field sets have no grant member: the
grant is not body content, it is the request's authorization.

**On the counter-evidence.** `docs/components/svc-attest.md:185` destroys "nonce,
access token и grant" as separate items. That is a teardown enumeration listing
the artefact under both the role it plays at SVC-ATTEST and the name SVC-PID
issued it under; it does not establish two distinct credentials, and it cannot
outweigh the absence of any endpoint from which a second token could come.

**Implementation consequence.** Accept the grant as the DPoP-bound access token:
verify its signature against the `pid-poa-grant-signer` key, its `aud`, `iat` and
five-minute expiry, its binding to profile, request and run, and the DPoP `ath`
over it. Its `wia_sha256` binds the WIA by digest, so AC #2's WIA association is
satisfied without ever receiving raw WIA bytes and without the prohibited lookup
— the digest is the identity-free binding canon intends.

**Attempt 1 was right to stop.** Inventing a header or body member would have
violated the exact-field contracts. The correct resolution was a reading it did
not reach, not a canon defect.

## Scope ruling on acceptance criterion 3

AC #3's connection, padding, HPACK/framing, release-window, UTC-retry-slot,
`invalid_nonce`-restart, crash-ambiguity and all-30-retirement invariants are in
scope **as this component observes and enforces them on its own exchanges**.
Retirement behaviour owned by SVC-STATUS belongs to BGOW-001.20 (To Do): command
it and require verifiable committed evidence, fail closed without it, and do not
invent that protocol. Where a peer is absent, prove this side against canon and
record the gap rather than standing up a hand-built peer and calling it evidence.

## Manager correction: the grant-as-access-token ruling was WRONG

Review 1 refuted it with citations and I have verified the decisive one.
`baseline/test-profiles/onboarding-synthetic-v1.yaml:660` defines a distinct
proof-of-age replenishment **access token**: DPoP type, ES256 compact JWS, its own
JOSE `typ`, and a 15-minute expiry — separate from the five-minute derivation
grant at `:2705` signed by `pid-poa-grant-signer`. `docs/components/app-and.md:251`
shows the wallet rotating the token, obtaining the grant, and sending
`Authorization: DPoP <exact access token>` with `ath` over that access token, and
SVC-PID already produces both JWSs.

**My error.** I reasoned that SVC-ATTEST has no token endpoint, therefore no
SVC-ATTEST access token can exist. The access token is issued by **SVC-PID's**
token endpoint, which does exist. I searched the wrong component's endpoint set
and treated that absence as proof. This is the fourth time in this campaign that
I have taken a narrow search for an exhaustive one; the previous three were the
5000–5100 ms window, the "0 shifted" anchor script, and the predicate scoping.

**Consequence.** Attempt 1's blocker stands: canon mandates the wallet present
the derivation grant at the Credential Endpoint but declares no carrier for it,
while the body fields, the header set and the proof fields are all closed. That
is the same class as the CTR-002 activation-route omission corrected in
`1f382536` and it needs a canon fix, not a reinterpretation. Resolving it costs
regeneration of the line-anchored derived artefacts in all four formats — the
condition catalogue, the key-management ledger, the observability ledger's
comma-separated ranges, and the rp-access-ca `path:line` matrix.

The candidate built on my wrong ruling therefore enforces the wrong credential:
it treats `Authorization` as the grant, so a canonical access token is rejected
while an arbitrary DPoP key can present a grant without `cnf.jkt`, scope, epoch
or 15-minute validity checks.

## Faults from review 1

Review 1 returned REWORK with eight blocking findings. Beyond the credential
confusion above, the ones that must shape the next attempt:

- **AC #2 association incomplete and unguarded.** Canon requires WIA *and* KA
  status URI, index and expiry (`profile:825`); the component stores only
  `wiaDigest` plus the KA status and substitutes `wia_sha256` for the required WIA
  status reference. Independent probes injected `person_identifier`,
  `pid_credential_reference` and `derivation_reference` and **each was accepted**,
  though canon requires presence of any of the three to fail.
- **No TLS 1.3 ingress.** The server is a raw `ServerSocket` over cleartext
  HTTP/2, so AC #3's transport contract is not implemented and real framework
  rejections stay outside the padded path.
- **The parsed 5100 ms maximum is not binding.** Both bounds are parsed, but the
  code sleeps only to the minimum and never refuses when processing exceeds the
  ceiling; a probe produced a successful response at **5622 ms**.
- **`invalid_nonce` restart keyed by grant JTI, not epoch**, so two fresh grants
  in one epoch each got a restart where canon permits one.
- **Local `PREPARED` durability written after external status effects**, so a
  crash between them leaves remote allocation with no local recovery record.
- **Document-signer activation configured, not authenticated** — taken from an
  environment variable and written into MSO `signed` and `validFrom`.
- **Positive tests use a hand-built service graph with a self-confirming oracle**
  that mirrors the production digest field-for-field, which is why both sides
  agree on the missing WIA status fields.

The next attempt must not start until the canon carrier gap is resolved, because
the authorization model depends on it.

## Exhaustive canon analysis: conclusion B, canon is incomplete

A dedicated read-only analysis searched all of `docs/` and `baseline/` and
concluded that canon requires the grant to reach SVC-ATTEST but defines no wire
field, embedded claim, prior exchange, shared state or service-to-service route
that carries it. The intent is explicit in four places; only the transport
binding is missing.

**Requirement, unambiguous.** `docs/architecture/interfaces.md:175` (CTR-026),
`docs/governance/decisions/DEC-003.md:147` (the grant is returned only through
CTR-002 and presented only through CTR-026),
`docs/components/svc-attest.md:40` (the grant reaches SVC-ATTEST "via wallet /
CTR-026"), and `baseline/test-profiles/onboarding-synthetic-v1.yaml:965` (the
batch request shape contains "30 fresh target keys and one valid derivation
grant").

**No carrier, with the negatives enumerated.** Body members are exactly
`credential_configuration_id` and `proofs` (`:1545`); `proofs` contains only
`jwt` (`:1550`); the proof header is exactly `alg,jwk,key_attestation,typ` and its
payload exactly `aud,iat,nonce` (`:1561`, `:1571`); the header set carries the
access token and DPoP proof and nothing else (`:1098`). The access token cannot
carry it either: its claims are exactly
`iss,aud,iat,exp,jti,scope,cnf,profile_id,run_id,epoch_id` with no grant, digest
or reference (`:667`, `:2731`), it is minted *before* the grant in the fixed
token→grant→credential order (`:1174`), and its validation performs zero
introspection or lookup (`:679`). Inventing an extra body member in the
implementation would not help, because unrecognised members are ignored without
being trusted or persisted (`:1592`).

**Recommended minimal repair, not yet applied.** Make the credential request
schema configuration-specific and add one recognised PoA-only top-level member
carrying the byte-identical compact grant:

- PID configurations keep exactly `credential_configuration_id, proofs`.
- `synthetic_proof_of_age_mdoc_v1` becomes exactly
  `credential_configuration_id, proof_of_age_derivation_grant, proofs`.

This is preferred over a custom header because it preserves the closed semantic
header profile, stays inside the already padded 65,536-byte body, implements the
existing statement at `:965`, follows canon's existing configuration-specific
"common fields plus extension" style (`:1397`), and mirrors the project extension
already present in the standard batch response, `retirement_authorization_receipt`
(`:1583`).

**Not applied in this session.** The change costs regeneration of the
line-anchored derived artefacts in all four formats, and the two canon edits
already made in this campaign each broke the build until every anchor was
repaired. It should be made deliberately, with the full anchor sweep and the
`scripts/check-docs` protocols digest updated in the same commit, and then
BGOW-001.16 re-dispatched against the corrected contract.

Consumption rules for the implementer already exist:
`docs/components/svc-attest.md:81` for validation, `:2705` for the grant claims,
and `:718` for the atomic consumption boundary.
