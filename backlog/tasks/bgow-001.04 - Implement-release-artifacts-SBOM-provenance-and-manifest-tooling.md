---
id: BGOW-001.04
title: 'Implement release artifacts, SBOM, provenance and manifest tooling'
status: To Do
assignee: []
created_date: '2026-07-22 08:57'
updated_date: '2026-07-22 08:57'
labels:
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.02
references:
  - docs/components/ops-platform.md
  - docs/architecture/implementation-technology-stack.md
  - docs/architecture/interfaces.md
  - docs/architecture/release-profiles.md
  - docs/integrations/ext-distribution.md
  - docs/delivery/work-packages.md
  - docs/governance/decisions/DEC-017.md
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - baseline/versions.lock
modified_files:
  - infra/platform/release
  - scripts/release
  - .github/workflows/supply-chain.yml
parent_task_id: BGOW-001
type: task
ordinal: 5000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: implement exact artifact-set, OCI/mobile admission, CycloneDX, provenance, signing, release-manifest chain, trust-capsule, heartbeat, kill, rollback and content-addressed closure mechanics.
requirement_ids: GOV-001; SUP-001; OPS-001
acceptance_ids: ACC-012; ACC-014; ACC-026; ACC-036; ACC-043
contract_ids: CTR-013; CTR-014; CTR-021; CTR-036; CTR-038
capability_ids: CAP-001; CAP-052; CAP-055
journey_ids: J-10
risk_ids: R-03; R-04; R-10; R-12; R-17; R-21
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Tooling enforces the exact 21-row/20-family artifact set, platform identity/version rules, one supported OCI manifest shape and Android/iOS byte-level safety constraints
- [ ] #2 CycloneDX 1.6 SBOM, licence disposition, DSSE/in-toto provenance and signatures bind every exact stored artifact and fail on incomplete digest closure
- [ ] #3 Manifest policy implements monotonic chain, immediate change publication, bounded heartbeat, Rekor plus 2-of-3 witnesses, kill/restore and compatible rollback without downgrade
- [ ] #4 Producer can generate source-commit-bound external content-addressed release bytes after candidate C without adding self-referential bytes to Git tree C
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement bounded canonical serializers and validators, artifact/SBOM/provenance builders, OCI/mobile inspectors, manifest/trust-capsule/transparency bundle chain logic and offline closure replay. Pin every tool and add golden and adversarial vectors before wiring the later integrated RC.
<!-- SECTION:PLAN:END -->
