---
id: BGOW-001.27
title: Implement reference verifier application and verifier-local integration
status: In Progress
assignee: []
created_date: '2026-07-22 09:11'
updated_date: '2026-08-23 21:19'
labels:
  - feature
  - implementation
  - integration
milestone: m-0
dependencies:
  - BGOW-001.24
  - BGOW-001.25
  - BGOW-001.26
references:
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/components/app-verifier.md
  - docs/components/pkg-rp-sdk.md
  - docs/components/svc-verifier.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/governance/risks.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/services.md
  - docs/requirements/wallet.md
modified_files:
  - apps/verifier
  - integration/verifier
  - package.json
  - package-lock.json
  - settings.gradle.kts
parent_task_id: BGOW-001
type: task
ordinal: 27000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-50
Blocking decisions: none

Outcome: implement APP-VERIFIER and verifier-local integration for both registered use cases, mandatory ReaderAuth and an accessible assisted-web alternative.
requirement_ids: WAL-004–WAL-006; WAL-008; WAL-014; WAL-016; WAL-026; SRV-022
contract_ids: CTR-008; CTR-027; CTR-028; CTR-042; CTR-043
acceptance_ids: ACC-003–ACC-007; ACC-024; ACC-025; ACC-029; ACC-036; ACC-047; ACC-063; ACC-064; ACC-067
component_ids: APP-VERIFIER
journey_ids: J-03–J-05; J-15–J-17; J-23–J-24
risk_ids: R-03; R-04; R-14; R-17; R-19
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Render registered request, disclosure purpose and typed result states accessibly for both exact RP fixtures without persisting raw response/result or a stable cross-session identifier
- [ ] #2 The Android verifier fork always supplies a non-exportable ES256 ReaderAuth signer instead of null/unset and the iOS adapter accepts only validated ReaderAuth
- [ ] #3 synthetic-assisted-web-v1 provides an accessible decline-capable route for both fixtures with equivalent purpose and disclosure information
- [ ] #4 Before the first browser accessibility execution, package.json declares and package-lock.json resolves the exact axe-core version and integrity selected for the active profile; runtime selection or floating install rejects. All disabled channels reject before request/state and local Docker browser/API integration tests cover accessibility, expiry, cancellation, replay, malformed input and privacy leakage
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Build the TypeScript verifier UI/BFF integration, exact two RP journeys, accessible assisted-web flow and platform ReaderAuth adapters. Add axe-core once to the task-native root package.json and resolve its exact version/integrity into package-lock.json before browser execution; fail closed on absent, floating or mismatched declaration/lock and do not treat G1 or baseline/versions.lock as the executable tool pin. Register the shared native lock in the active component manifest. Add unit, browser accessibility, API contract and disabled-route tests using only generated synthetic fixtures.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 1
Worker branch: codex/bgow-001-27-attempt-1
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
<!-- SECTION:SUMMARY:END -->
