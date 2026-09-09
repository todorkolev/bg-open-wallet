---
id: BGOW-001.129
title: >-
  Materialize the SYNTHETIC_FULL_V1 shared contracts, policy model and testkit
  foundation
status: To Do
assignee: []
created_date: '2026-09-09 00:57'
updated_date: '2026-09-09 00:59'
labels:
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.01
  - BGOW-001.02
  - BGOW-001.03
  - BGOW-001.62
  - BGOW-001.80
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/components/pkg-contracts.md
  - docs/components/pkg-policy.md
  - docs/components/pkg-testkit.md
  - docs/architecture/interfaces.md
modified_files:
  - packages/contracts
  - packages/policy-model
  - packages/testkit
  - scripts/contracts
parent_task_id: BGOW-001
type: task
ordinal: 129000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: every FULL execution contract a later task consumes exists as generated, reviewed shared source before its first dependent hermetic build: the FULL branches of the generated contract profiles, the FULL policy-model outputs and control-plan derivation, the CoreDNS field the transport-lock schema is missing, the FULL-profile final-review-request and real-teardown-observation schema variants, the DEC-030 emulator run-context input class, and the shared-root ownership declarations every later Run 2 file needs.
Ownership: Producer for the WP-00-owned shared roots, executed under WP-10 because the ledger admits WP-00 only for the G1/G2 gates.
requirement_ids: GOV-003; GOV-004; SRV-015; SUP-001; SEC-001; DAT-001; DAT-002
acceptance_ids: ACC-014; ACC-032; ACC-036; ACC-041
contract_ids: CTR-018; CTR-019; CTR-020; CTR-008; CTR-010; CTR-011; CTR-015; CTR-024; CTR-026; CTR-027; CTR-028; CTR-030; CTR-031; CTR-032; CTR-033; CTR-034; CTR-035; CTR-037; CTR-038; CTR-039; CTR-040
component_ids: PKG-CONTRACTS; PKG-POLICY; PKG-TESTKIT
journey_ids: J-09; J-11; J-12; J-14; J-15; J-17; J-18; J-19; J-24
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Every generated artefact under packages/contracts, packages/policy-model and packages/testkit equals its generator's output over the canon at the candidate, the canonical-snapshot digest and every generated owner/task attribution are re-derived rather than hand-edited, and the bytes of profiles canon did not change stay byte-identical
- [ ] #2 The generated contract profiles carry the FULL execution disposition of CTR-008, CTR-009, CTR-010, CTR-011, CTR-015, CTR-024, CTR-026, CTR-027, CTR-028, CTR-030, CTR-031, CTR-032, CTR-033, CTR-034, CTR-035, CTR-037, CTR-038, CTR-039 and CTR-040 exactly as docs/architecture/synthetic-full-v1.md, docs/architecture/interfaces.md and docs/architecture/data-and-events.md define their owner, peer, data and failure rows; each disposition is produced by regeneration, never by editing a flag, and the SYNTHETIC_E2E_V1 disposition of the same contract is unchanged
- [ ] #3 The synthetic-run-transport-v1 schema gains the CoreDNS image-digest field its runtime needs; FULL-profile variants of the final-review-request and real-teardown-observation schemas exist with profile_id synthetic-full-v1 and execution_overlay SYNTHETIC_FULL_V1, the request variant carrying no reviewer-trust-set or verdict-envelope member and the observation variant carrying no external-handoff-store or physical-IPA member; and the run-context lock schema admits the DEC-030 emulator qualification input class as a named input class beside the physical one. Every one of these schemas stays closed and still rejects unknown, missing, duplicate and wrong-typed members, proved by a negative fixture per schema, and the SYNTHETIC_E2E_V1 variants stay unchanged
- [ ] #4 scripts/contracts/ownership_specs.py declares every non-generated shared-root file Run 2 adds under packages/contracts, packages/policy-model and packages/testkit; a shared-root file added without a declaration is refused as drift, and that refusal is demonstrated
- [ ] #5 This task delivers no surface of its own; its result becomes human-visible as the mailbox, operator-portal and provider-registry flows built on these contracts in the Tier A demo scenario task, where a human executes it in the demo environment following the runbook and the reviewer confirms it. One automated smoke drive over this task's own outputs is part of the declared verification
- [ ] #6 The sealed gate (run-target.sh verify, verify-build-foundation, git diff --check) is green on the candidate, no test name is removed or weakened, and a negative check proves the generator still fails when one canonical input byte changes
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Run every contract, policy-model and testkit generator over the canon at the base and commit its output. Add the FULL branch of each contract profile from docs/architecture/synthetic-full-v1.md, docs/architecture/interfaces.md and the FULL aggregate/transition tables of docs/architecture/data-and-events.md, leaving the E2E branch untouched. Close the CoreDNS schema gap, add the FULL final-review-request variant and the emulator run-context input class, and extend the shared-root ownership allowlist. Prove every closed schema still rejects unknown members and prove the generator fails on a changed canonical byte.
<!-- SECTION:PLAN:END -->
