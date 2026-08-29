---
id: BGOW-001.37
title: Implement typed validation service
status: In Progress
assignee: []
created_date: '2026-07-22 09:11'
updated_date: '2026-08-29 11:35'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.30
  - BGOW-001.33
  - BGOW-001.36
references:
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/qes.md
  - docs/architecture/security-and-privacy.md
  - docs/components/svc-val.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/governance/risks.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/services.md
modified_files:
  - services/validation-service
  - settings.gradle.kts
parent_task_id: BGOW-001
type: task
ordinal: 37000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-70
Blocking decisions: none

Outcome: implement SVC-VAL with exact four-outcome, format-separated validation for credentials, wallet attestations, trust/status, release evidence and synthetic device signatures.
requirement_ids: SRV-011; SRV-015; SRV-020–SRV-022; SRV-025; SRV-032
contract_ids: CTR-009–CTR-011; CTR-028; CTR-031; CTR-041; CTR-044
acceptance_ids: ACC-001; ACC-002; ACC-005; ACC-030; ACC-032; ACC-033; ACC-036–ACC-039; ACC-046; ACC-047; ACC-053; ACC-060; ACC-061
component_ids: SVC-VAL
journey_ids: J-14; J-16; J-17; J-23–J-26
risk_ids: R-03; R-04; R-08; R-14; R-17; R-19; R-24
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Return only VALID, INVALID, INDETERMINATE or UNSUPPORTED with stable typed findings; no caller URL fetch, report persistence, reusable signature or boolean coercion exists
- [ ] #2 Use distinct exact policies for PID mdoc, PID SD-JWT, WIA/KA, PoA, status/trust/time, release capsule/transparency and synthetic device signing
- [ ] #3 Apply bounded sandbox/resource controls and exact project-wire JCS/DSSE/JOSE/COSE/X.509/CRL/PDF rules; reject algorithm, key, profile, digest and cross-format downgrade
- [ ] #4 Unknown local release-bound profiles and disabled qualified capabilities are typed non-success, never a certification, legal/business decision or inferred validity
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement the Kotlin validation API, isolated engines, compiled profile policies and typed report schema. Add known-answer, malformed, hostile-parser, SSRF/no-fetch, size/time, stale/revoked, downgrade and no-storage tests in Docker.
<!-- SECTION:PLAN:END -->


## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 1
Worker branch: codex/bgow-001-37-attempt-1
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
<!-- SECTION:SUMMARY:END -->
