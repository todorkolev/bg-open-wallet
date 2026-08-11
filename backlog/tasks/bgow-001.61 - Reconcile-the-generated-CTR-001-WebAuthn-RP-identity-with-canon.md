---
id: BGOW-001.61
title: Reconcile the generated CTR-001 WebAuthn RP identity with canon
status: In Progress
assignee: []
updated_date: '2026-08-11 18:35'
created_date: '2026-08-11 18:14'
labels:
  - feature
  - implementation
  - contracts
milestone: m-0
dependencies:
  - BGOW-001.01
  - BGOW-001.02
  - BGOW-001.03
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/interfaces.md
  - docs/components/app-selfcare.md
  - docs/components/svc-wp.md
  - docs/governance/decisions/DEC-029.md
modified_files:
  - packages/contracts/wallet-provider
parent_task_id: BGOW-001
type: task
ordinal: 61000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-20
Blocking decisions: none

Outcome: make the generated CTR-001 wallet-provider contract state the WebAuthn RP identity canon actually fixes, so a task required to observe schema-fixed values against canonical literals can proceed.
requirement_ids: SRV-001
acceptance_ids: ACC-003
contract_ids: CTR-001
component_ids: PKG-CONTRACTS
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The generated CTR-001 wallet-provider contract fixes the WebAuthn RP identity to the value canon states, and every artefact derived from it agrees: model, wire schema, fragment digests, fixtures and examples
- [ ] #2 The reconciliation is derived from canon rather than asserted: the accepted value is traced to its canonical statements, and CTR-024, which covers the same holder authentication against the same component, continues to state the identical identity
- [ ] #3 Every other CTR-001 field, digest and consumer artefact is unchanged, shown by a diff limited to the WebAuthn identity and the digests that necessarily follow from it
- [ ] #4 Changing the accepted value away from canon makes contract verification fail by name, and restoring it makes it pass
<!-- AC:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Trace the WebAuthn RP identity to its canonical statements, then correct the CTR-001 wallet-provider contract model and regenerate every artefact derived from it so model, wire schema, fragment digests, fixtures and examples agree. Keep the change confined to that identity and the digests that necessarily follow, and prove the accepted value is load-bearing by changing it away from canon, requiring contract verification to fail by name, and restoring it.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 1
Worker branch: codex/bgow-001-61-attempt-1
Verification commands: ./scripts/build/run-target.sh verify && git diff --check
<!-- SECTION:NOTES:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->
