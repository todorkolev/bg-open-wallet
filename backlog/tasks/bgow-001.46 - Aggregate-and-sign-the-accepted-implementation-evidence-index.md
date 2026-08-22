---
id: BGOW-001.46
title: Aggregate and sign the accepted implementation evidence index
status: To Do
assignee: []
created_date: '2026-07-22 09:11'
updated_date: '2026-07-27 17:33'
labels:
  - feature
  - controlled-change
  - security
milestone: m-0
dependencies:
  - BGOW-001.45
references:
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/interfaces.md
  - docs/architecture/release-profiles.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/evidence/README.md
  - docs/evidence/traceability.csv
  - docs/governance/risks.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/cross-cutting.md
modified_files:
  - docs/evidence/artifacts/synthetic-e2e-v1/implementation-evidence-index.json
  - >-
    docs/evidence/artifacts/synthetic-e2e-v1/implementation-evidence-index.dsse.json
  - >-
    docs/evidence/artifacts/synthetic-e2e-v1/implementation-evidence-release-binding.dsse.json
parent_task_id: BGOW-001
type: task
ordinal: 46000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-90
Blocking decisions: none
Evidence gate: INDEX

Outcome: aggregate only prior accepted task, RC, artifact, transparency and witness results into the canonical unsigned index, detached index DSSE and release-binding DSSE.
requirement_ids: GOV-004; SUP-001
acceptance_ids: ACC-001–ACC-070
control_ids: all canonical atomic controls applicable to SYNTHETIC_E2E_V1
contract_ids: CTR-001–CTR-044
risk_ids: R-01–R-29
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The unsigned index maps every applicable canonical atomic control and ACC-001 through ACC-070 to exact accepted immutable evidence, canonical input-set version/digest/count and prior task lineage
- [ ] #2 The detached DSSE signs the exact unsigned index bytes and the release-binding DSSE binds exact source, release manifest, index and index-DSSE digests with verified manager identity
- [ ] #3 All three and only the three declared files change; stale, missing, duplicate, failed, wrong-profile/run/source or self-referential evidence is rejected and no result is fabricated
- [ ] #4 The accepted RC manifest/artifacts are neither rebuilt nor changed, and fresh exact-candidate review verifies schema, cryptography, coverage, lineage and release binding
- [ ] #5 Generate and sign all three evidence-index files strictly before the immutable BGOW-001.50 expires_at while evidence-dsse-signer and release-provenance-signer are CURRENT. Verify the accepted .45 candidate-cut record/proof, manifest/transparency/archive evidence and six-field identity. No post-teardown signing exception, retry or trusted-time refresh exists; missed horizon invalidates the run and reopens .50-dependent stages.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Before the immutable run horizon, use accepted evidence tooling and current run signers to validate all prior task/RC records, candidate-cut record/proof, external artifact/transparency/witness/archive evidence, then generate exactly the unsigned index and two DSSE siblings. Finish fresh review and Done before automatic teardown. Change no other file; any missed deadline or binding mismatch invalidates the run rather than enabling post-teardown signing.
<!-- SECTION:PLAN:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
<!-- SECTION:SUMMARY:END -->
