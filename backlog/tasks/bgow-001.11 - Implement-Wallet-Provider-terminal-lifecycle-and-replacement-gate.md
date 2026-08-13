---
id: BGOW-001.11
title: Implement Wallet Provider terminal lifecycle and replacement gate
status: To Do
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
- [ ] #1 Independent authentication distinguishes reversible project hold from terminal unit revocation and rejects unauthenticated, replayed or conflicting action
- [ ] #2 Terminal commit atomically records unit state and an outbox for every unexpired WIA, KA and associated PoA status; any omitted or failed row remains retryable and blocks successor admission
- [ ] #3 Same-binding retry is idempotent, partial/duplicate/conflicting association fails closed and successor uses all-fresh account-approved keys/attestations only after complete predecessor terminalization
- [ ] #4 No private key, credential, history, subject mapping or application-domain backup is restored and lifecycle notifications terminate only at the isolated synthetic sink
- [ ] #5 The lifecycle distinguishes an independently authenticated user-requested hold or revocation from an evidence-based security or risk hold, preserves their separate provenance through every transition, and never reports the latter as an accepted user request; a merged provenance, or a risk hold surfaced as user-requested, fails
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

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Extend the SVC-WP durable lifecycle with hold/revoke/replacement states, complete association/outbox accounting and idempotent cleanup commands. Exercise crash cut points, one omitted historical row, status acknowledgement delay, replay/conflict and clean-replacement tests.
<!-- SECTION:PLAN:END -->
