---
id: BGOW-001.39
title: 'Prove disabled QES, seal, preservation and payment boundaries'
status: In Progress
assignee: []
created_date: '2026-07-22 09:11'
updated_date: '2026-08-30 00:15'
labels:
  - feature
  - implementation
  - integration
  - security
milestone: m-0
dependencies:
  - BGOW-001.37
  - BGOW-001.38
references:
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/capabilities.md
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/qes.md
  - docs/architecture/qtsp.md
  - docs/components/adp-qtsp.md
  - docs/components/adp-sca.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/governance/risks.md
  - docs/integrations/ext-payment.md
  - docs/integrations/ext-qtsp.md
  - docs/integrations/ext-ts2.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/services.md
  - docs/requirements/wallet.md
modified_files:
  - integration/qes/disabled-capabilities
  - settings.gradle.kts
parent_task_id: BGOW-001
type: task
ordinal: 39000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-70
Blocking decisions: none

Outcome: provide executable absence/no-route evidence for every disabled external QES, qualified seal, timestamp/preservation, device-AdES/QC, payment-SCA and identity-transparency path.
requirement_ids: WAL-011; WAL-015; WAL-027; WAL-032; WAL-035; SRV-031; SRV-032
contract_ids: CTR-012; CTR-033; CTR-041
acceptance_ids: ACC-009; ACC-010; ACC-011; ACC-031; ACC-034; ACC-050; ACC-060; ACC-061
capability_ids: CAP-033; CAP-034; CAP-035; CAP-037; CAP-038; CAP-050
journey_ids: J-15–J-17; J-25
risk_ids: R-02; R-05; R-07; R-10; R-12–R-13; R-20
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Every attempted disabled capability rejects before external call, user authorization, signing, evidence transaction or durable state and cannot fall back to synthetic device signing
- [ ] #2 No QTSP/payment provider credential, route, image, process, queue, database, cache, worker or external egress exists in the build/runtime topology
- [ ] #3 Identity-transparency membership/proof requests make no call, queue, precomputation or proof claim; preservation cannot be simulated by validator or evidence storage
- [ ] #4 Repository/runtime absence scans and negative protocol tests cover Android, iOS, verifier, validator and control-plane entry points without creating future adapter directories
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement negative conformance fixtures and topology/source/runtime absence assertions under integration/qes only. Exercise every future contract/capability entry point and prove fail-before-call/state, no credentials/egress and no semantic fallback.
<!-- SECTION:PLAN:END -->


## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 1
Worker branch: codex/bgow-001-39-attempt-1
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
<!-- SECTION:SUMMARY:END -->
