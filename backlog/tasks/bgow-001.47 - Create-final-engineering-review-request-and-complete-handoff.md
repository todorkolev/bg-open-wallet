---
id: BGOW-001.47
title: Create final engineering review request and complete handoff
status: To Do
assignee: []
created_date: '2026-07-22 09:11'
updated_date: '2026-07-22 09:35'
labels:
  - feature
  - controlled-change
  - security
milestone: m-0
dependencies:
  - BGOW-001.46
references:
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/delivery/work-packages.md
  - docs/delivery/quality-gates.md
  - docs/evidence/README.md
  - docs/architecture/release-profiles.md
modified_files:
  - docs/evidence/artifacts/synthetic-e2e-v1/final-review-request.json
parent_task_id: BGOW-001
type: task
ordinal: 47000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-99
Blocking decisions: none
Release gate: FINAL

Outcome: create the exact final-review request bound to the accepted source, manifest and three evidence artefacts, then obtain distinct external privacy, security and technical verdicts before final engineering handoff.
requirement_ids: GOV-004; SUP-001
acceptance_ids: ACC-001–ACC-070
control_ids: all canonical atomic controls applicable to SYNTHETIC_E2E_V1
contract_ids: CTR-001–CTR-044
risk_ids: R-01–R-29
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The one final-review request binds the exact profile/overlay/run/source and SHA-256 digests of release manifest, unsigned index, index DSSE and release-binding DSSE without future candidate SHA or verdict
- [ ] #2 All and only the declared request file changes, passes schema/binding checks and receives a fresh exact-candidate implementation review before any specialist verdict
- [ ] #3 Exactly one current external DSSE PASS from a distinct verified identity for each ordered PRIVACY, SECURITY and TECHNICAL scope binds the exact FINAL candidate and request-file digest; missing, extra, duplicate, stale, different-candidate or FAIL rejects
- [ ] #4 The request, accepted specialist verdicts and task-local handoff cover every applicable control and ACC-001 through ACC-070, preserve exact evidence lineage and label the result synthetic engineering only, never compliance, certification or production approval
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Generate and commit only the derived final-review request from the accepted RC and INDEX bindings. Then collect and verify three distinct external specialist verdicts and complete the task-local evidence and engineering handoff. The fresh whole-campaign zero-residual completion review runs only after FINAL is Done.
<!-- SECTION:PLAN:END -->
