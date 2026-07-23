---
id: BGOW-001.45
title: Materialize and verify the exact SYNTHETIC_E2E_V1 release candidate
status: To Do
assignee: []
created_date: '2026-07-22 09:11'
updated_date: '2026-07-23 13:20'
labels:
  - feature
  - implementation
  - integration
  - security
milestone: m-0
dependencies:
  - BGOW-001.01
  - BGOW-001.02
  - BGOW-001.03
  - BGOW-001.04
  - BGOW-001.05
  - BGOW-001.06
  - BGOW-001.07
  - BGOW-001.08
  - BGOW-001.09
  - BGOW-001.10
  - BGOW-001.11
  - BGOW-001.12
  - BGOW-001.13
  - BGOW-001.14
  - BGOW-001.15
  - BGOW-001.16
  - BGOW-001.17
  - BGOW-001.18
  - BGOW-001.19
  - BGOW-001.20
  - BGOW-001.21
  - BGOW-001.22
  - BGOW-001.23
  - BGOW-001.24
  - BGOW-001.25
  - BGOW-001.26
  - BGOW-001.27
  - BGOW-001.28
  - BGOW-001.29
  - BGOW-001.30
  - BGOW-001.31
  - BGOW-001.32
  - BGOW-001.33
  - BGOW-001.34
  - BGOW-001.35
  - BGOW-001.36
  - BGOW-001.37
  - BGOW-001.38
  - BGOW-001.39
  - BGOW-001.40
  - BGOW-001.41
  - BGOW-001.42
  - BGOW-001.43
  - BGOW-001.44
  - BGOW-001.48
  - BGOW-001.49
references:
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - baseline/change-watch.md
  - baseline/legal-sources.md
  - docs/delivery/work-packages.md
  - docs/delivery/quality-gates.md
  - docs/architecture/release-profiles.md
  - docs/architecture/transparency.md
  - docs/delivery/operations.md
  - docs/evidence/README.md
modified_files:
  - integration/release
parent_task_id: BGOW-001
type: task
ordinal: 45000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-99
Blocking decisions: none
Release gate: RC

Outcome: create the exact integrated source candidate C, then externally build and bind its distributables, SBOM, provenance, manifest, transparency inclusion and witness quorum without storing self-referential source-bound bytes in tree C.
requirement_ids: GOV-003; GOV-004; OPS-001; SEC-001; SUP-001; DAT-001–DAT-003; WAL-001–WAL-036; SRV-001–SRV-033; INC-001–INC-007
acceptance_ids: ACC-001–ACC-070
contract_ids: CTR-001–CTR-044
journey_ids: J-01–J-27
risk_ids: R-01–R-29
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Immediately before candidate C, run and record the mandatory official-source currentness and change-watch preflight; any detected C1/C2 change affecting active synthetic inputs blocks RC until its impact/disposition and resulting canonical changes are integrated, while unresolved production-only applicability remains explicit and cannot become a compliance claim; then C contains the complete source and integration harness, passes every repository/component/profile gate and has no post-candidate source mutation
- [ ] #2 After C exists, reproducibly generate external content-addressed distributables, SBOM, licence/provenance and exact release manifest with source_commit=C; none of those source-bound bytes enters tree C
- [ ] #3 Exercise the accepted transparency and witness services for exact Rekor-v2/project/external proof binding and durable two-of-three witness quorum within 15 minutes, capturing immutable ACC-014 evidence
- [ ] #4 Fresh exact-C review, active signed supply-chain-tool trust-lock verification, release-manifest verification, artifact closure, all acceptance/control outcomes and task Done evidence agree on the same profile, run, source and digests without certification or production claims
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Run the mandatory pre-RC official-source/change-watch currentness check and record exact source identifiers, checked-at time, detected diffs, active-profile impact and disposition; stop for any unintegrated release-affecting change. Then create the final pre-index integration/release harness commit C and run the complete clean build/test/security/profile suite, including verification of the active OPS-KEYS-signed supply-chain-tool trust lock. Only after C exists, generate and retain external source-bound artifacts, manifest, transparency and witness evidence; verify every digest and bind the fresh review/Done record to exact C.
<!-- SECTION:PLAN:END -->
