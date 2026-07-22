---
id: BGOW-001.44
title: Finalize complete synthetic runtime topology and reproducible release pipeline
status: To Do
assignee: []
created_date: '2026-07-22 09:11'
updated_date: '2026-07-22 09:26'
labels:
  - implementation
  - integration
  - security
milestone: m-0
dependencies:
  - BGOW-001.04
  - BGOW-001.09
  - BGOW-001.27
  - BGOW-001.30
  - BGOW-001.33
  - BGOW-001.36
  - BGOW-001.39
  - BGOW-001.43
  - BGOW-001.48
  - BGOW-001.49
references:
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/delivery/work-packages.md
  - docs/delivery/quality-gates.md
  - docs/architecture/deployment.md
  - docs/architecture/implementation-technology-stack.md
  - docs/architecture/release-profiles.md
  - docs/delivery/operations.md
  - docs/delivery/README.md
  - baseline/versions.lock
modified_files:
  - Makefile
  - package.json
  - package-lock.json
  - go.work
  - go.work.sum
  - infra/platform/local
  - infra/platform/release
  - scripts/platform
  - scripts/release
  - .github/workflows/synthetic-e2e.yml
parent_task_id: BGOW-001
type: task
ordinal: 44000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: assemble every active component into the isolated Docker topology and complete reproducible build, verification, artifact, SBOM, provenance and release-controller execution for the exact profile.
requirement_ids: GOV-003; GOV-004; OPS-001; SEC-001; SUP-001; DAT-001–DAT-003; WAL-001–WAL-036; SRV-001–SRV-033; INC-001–INC-007
acceptance_ids: ACC-001–ACC-070
contract_ids: CTR-001–CTR-044
journey_ids: J-01–J-27
risk_ids: R-01–R-29
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Build every active service, adapter, package, web app and mobile artifact reproducibly from pinned inputs and verify the exact 21-row/20-family source-bound artifact set, SBOM, provenance, signatures and digest closure
- [ ] #2 Start the isolated run with verified one-use bootstrap, exact signed horizons, no workload Docker socket, unique networks/volumes/projects and admission rejection for wrong profile/run/material
- [ ] #3 Run contract, smoke, integration, security, privacy, retention, teardown, upgrade/rollback and disabled-route suites through repository-owned Docker Engine 29.6.2 Compose profiles; Apple-only evidence remains bound to exact qualified runner outputs
- [ ] #4 Prove no future/disabled component, production provider, real data, credential, external egress, backup or runtime mock fallback enters the topology or artifact set, and make verify plus diff checks pass cleanly
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Finalize root targets, Compose topology, release-controller scripts and CI workflow around the already implemented components. Build/test all Docker-capable targets, consume exact Android and qualified iOS outputs, run full synthetic integration and negative gates, and emit external content-addressed candidate inputs without committing source-bound release bytes.
<!-- SECTION:PLAN:END -->
