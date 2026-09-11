---
id: BGOW-001.138
title: >-
  Implement destination reissuance and per-item disposition for imported
  credentials
status: To Do
assignee: []
created_date: '2026-09-09 00:58'
updated_date: '2026-09-11 06:37'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.113
  - BGOW-001.133
  - BGOW-001.14
  - BGOW-001.15
  - BGOW-001.16
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/governance/decisions/DEC-027.md
  - docs/components/svc-pid.md
  - docs/components/svc-attest.md
modified_files:
  - services/pid-provider
  - services/attestation-provider
  - services/wallet-provider
parent_task_id: BGOW-001
type: task
ordinal: 138000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-40
Blocking decisions: none

Outcome: SVC-PID and SVC-ATTEST reissue every reissuance-only item into the fresh destination unit with fresh issuer authorization, keys, WIA and KA on their existing CTR-002 and CTR-026 branches, and each reissuance transaction reports one explicit terminal outcome that the destination wallet records as that item's disposition. Local validation of imported entries and the destination inventory itself belong to the wallet cores.
requirement_ids: SRV-001; SRV-003; SRV-020; SRV-021; WAL-017; WAL-023
acceptance_ids: ACC-002; ACC-016; ACC-022; ACC-039; ACC-046
contract_ids: CTR-001; CTR-002; CTR-026
component_ids: SVC-PID; SVC-ATTEST; SVC-WP
journey_ids: J-12
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Every reissuance-only entry results in fresh issuer authorization, fresh keys and fresh WIA and KA on the existing issuance branches, and the destination unit completes a fresh activation before any reissuance; no predecessor key is reused
- [ ] #2 Each reissuance transaction returns exactly one explicit terminal outcome - accepted, refused or explicitly pending - that the destination wallet records as that item's disposition; the issuer never reports a partial reissuance as complete and never rolls back a successful sibling item to report a failed one, and each of those three outcomes has its own test
- [ ] #3 SVC-PID admits the common catalogue as a verified, use-independent policy input for the rulebook, schema and issuer pins it applies to imported and freshly issued items: the release signature and the exact embedded digest are verified before parsing, a missing, expired, unknown, conflicting or rolled-back snapshot blocks the affected decision fail-closed, no presentation-time source fetch or expired-cache fallback exists, and a catalogue entry confers no issuance authority. Each outcome has its own test
- [ ] #4 Parent PID reissuance, atomic pair activation and Proof-of-Age grant and batch semantics are unchanged and their tests still pass unmodified
- [ ] #5 This task delivers no surface of its own; its result becomes human-visible as the reissued credentials appearing in the destination wallet after import in the migration UI task, where a human executes it in the demo environment following the runbook and the reviewer confirms it. One automated smoke drive over this task's own outputs is part of the declared verification
- [ ] #6 Key custody: every signing, MAC, decryption and key-agreement operation of the deployed server-side components this task changes goes only through the typed OPS-KEYS broker of BGOW-001.151 over SPIFFE mTLS with the BGOW-001.152 workload identity, by opaque key ID; an image or process that holds key material, loads a PKCS#11 module or carries a static service credential fails startup, and a test proves that refusal.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Extend the existing PID and attestation reissuance branches to serve imported reissuance-only items after a fresh destination activation, return one explicit terminal outcome per transaction, and admit the catalogue as a verified use-independent policy input. Prove that the parent issuance semantics are untouched. Local validation of imported entries and the destination inventory disposition are owned by the wallet cores.
<!-- SECTION:PLAN:END -->
