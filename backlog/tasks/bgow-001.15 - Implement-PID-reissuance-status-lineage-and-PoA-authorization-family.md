---
id: BGOW-001.15
title: 'Implement PID reissuance, status lineage and PoA authorization family'
status: In Progress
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
- [ ] #1 Ordinary successor remains pending with predecessor unchanged until atomic pair, status and lineage cutover; lost-unit replacement admits no credential overlap
- [ ] #2 Dedicated PoA DPoP refresh family is distinct from ordinary PID, bound through consent/PAR/code/token and atomically rotates to one-time privacy-safe true grants
- [ ] #3 False or unknown predicate atomically stores a fixed padded no-grant result, revokes the family, commands complete WIA/KA cleanup and replays byte-identically only for the same binding
- [ ] #4 Expiry, conflict, key substitution, ambiguous commit and teardown fail closed without identity-bearing grant/token/status data or credential resurrection
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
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

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 4
Worker branch: codex/bgow-001-15-attempt-4
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
<!-- SECTION:SUMMARY:END -->
