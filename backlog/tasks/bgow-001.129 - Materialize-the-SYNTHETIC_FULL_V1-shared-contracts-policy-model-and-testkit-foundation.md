---
id: BGOW-001.129
title: >-
  Materialize the SYNTHETIC_FULL_V1 shared contracts, policy model and testkit
  foundation
status: To Do
assignee: []
created_date: '2026-09-09 00:57'
updated_date: '2026-09-09 22:17'
labels:
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.143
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
  - docs/components/adp-reg.md
  - docs/components/adp-idproof.md
modified_files:
  - packages/contracts
  - packages/policy-model
  - packages/testkit
  - scripts/contracts
  - >-
    adapters/authentic-sources/src/main/kotlin/bg/openwallet/adapters/authenticsources/SyntheticAuthenticSourceAdapter.kt
  - adapters/authentic-sources/scripts/contract_oracle.py
  - >-
    adapters/identity-proofing/src/main/kotlin/bg/openwallet/adapters/identityproofing/SyntheticIdentityProofingAdapter.kt
parent_task_id: BGOW-001
type: task
ordinal: 129000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: every FULL execution contract a later task consumes exists as generated, reviewed shared source before its first dependent hermetic build: the generator's canonical source base advances from the Run 1 commit to the accepted FULL canon, the FULL branches of the generated contract profiles and the FULL policy-model outputs and control-plan derivation are produced by regeneration, and the shared-root ownership declarations every later Run 2 file needs exist.
Ownership: Producer for the WP-00-owned shared roots, executed under WP-10 because the ledger admits WP-00 only for the G1/G2 gates.
requirement_ids: GOV-003; GOV-004; SRV-015; SUP-001; SEC-001; DAT-001; DAT-002
acceptance_ids: ACC-014; ACC-032; ACC-036; ACC-041
contract_ids: CTR-003; CTR-004; CTR-018; CTR-019; CTR-020; CTR-008; CTR-010; CTR-011; CTR-015; CTR-024; CTR-026; CTR-027; CTR-028; CTR-030; CTR-031; CTR-032; CTR-033; CTR-034; CTR-035; CTR-037; CTR-038; CTR-039; CTR-040
component_ids: PKG-CONTRACTS; PKG-POLICY; PKG-TESTKIT; ADP-REG; ADP-IDPROOF
journey_ids: J-09; J-11; J-12; J-14; J-15; J-17; J-18; J-19; J-24
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The generator's canonical source base advances from the Run 1 source-base commit to the accepted FULL canon commit, and every literal that bound the old base moves with it in the same candidate: the source-base commit, the canonical-input-set digest, the record and upstream-gitlink cardinalities and the generator's own tests. The new canonical descriptor contains baseline/test-profiles/synthetic-full-v1.yaml and the current baseline/versions.lock bytes, and a test proves the generator still refuses to produce output when the descriptor and its declared digest disagree The exact adapter consumer allocation is limited to the existing canonical-input-set digest and source-base commit literals in adapters/authentic-sources/src/main/kotlin/bg/openwallet/adapters/authenticsources/SyntheticAuthenticSourceAdapter.kt, the fixture binding values in adapters/authentic-sources/scripts/contract_oracle.py, and the corresponding binding literals in adapters/identity-proofing/src/main/kotlin/bg/openwallet/adapters/identityproofing/SyntheticIdentityProofingAdapter.kt. Those values move with their authoritative generated CTR-003/CTR-004 profile bindings in this candidate; every other adapter behavior, fixture value, validator, test oracle and capability remains unchanged by this allocation. The existing actual-envelope published-schema checks and wrong-binding refusals remain required; functional FULL component changes stay with their existing owners.
- [ ] #2 Every generated artefact under packages/contracts, packages/policy-model and packages/testkit equals its generator's output over that advanced base, every generated owner/task attribution and embedded canonical-input digest is re-derived rather than hand-edited, and the bytes of profiles whose canon did not change stay byte-identical
- [ ] #3 The generated contract profiles carry the FULL execution disposition of CTR-008, CTR-009, CTR-010, CTR-011, CTR-015, CTR-024, CTR-026, CTR-027, CTR-028, CTR-030, CTR-031, CTR-032, CTR-033, CTR-034, CTR-035, CTR-037, CTR-038, CTR-039 and CTR-040 exactly as docs/architecture/synthetic-full-v1.md, docs/architecture/interfaces.md and docs/architecture/data-and-events.md define their owner, peer, data and failure rows; each disposition is produced by regeneration, never by editing a flag, and the SYNTHETIC_E2E_V1 disposition of the same contract is unchanged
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
Advance the generator's canonical source base to the accepted FULL canon commit and move every literal that bound the old base in the same candidate. Run every contract, policy-model and testkit generator over that base and commit its output. Add the FULL branch of each contract profile from docs/architecture/synthetic-full-v1.md, docs/architecture/interfaces.md and the FULL aggregate/transition tables of docs/architecture/data-and-events.md, leaving the E2E branch untouched, and extend the shared-root ownership allowlist. Prove the generator fails on a changed canonical byte. The release-tail and transport schema variants are produced by the following task. Close the existing CTR-003/CTR-004 adapter consumers of the advanced canonical-input-set digest and source-base commit within the exact three-file binding-only allocation. Preserve the independent schema validators, existing positive/negative checks, E2E behavior, and all non-binding adapter/fixture bytes; do not defer a producer-created mandatory gate failure to a later component task.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Manager pre-dispatch assessment at f8d102585a36a263982f7cd82acc09f1058a23ff found three omitted consumers of the source-base/digest values that AC1 already requires to move together. Actual registered CTR-003 and CTR-004 adapter tests send envelopes with those literals to the generated schemas. The current CTR-003 fixture/schema control passes; changing only the generated digest consts in memory makes the unchanged validator reject the old fixture. No source was changed in this assessment. P10 adds only the three exact binding-consumer files, their canonical references and traceability IDs, retaining every existing obligation and limiting this exception to the existing binding values. This is a routine internal allocation of the existing same-candidate closure requirement, not a new feature or canonical change. Evidence: /home/vscode/bgow-scratch/run2/p10-129-consumer-assessment.md and 129-producer-consumer-preflight.json. Before dispatch, independently assess the actual advanced profile and complete consumer closure; the planning counterfactual is not candidate verification. BGOW-001.143 remains the sole next implementation task.
<!-- SECTION:NOTES:END -->
