---
id: BGOW-001.33
title: 'Implement iOS presentation, signing, recovery and rights consumers'
status: Done
assignee: []
created_date: '2026-07-22 09:11'
updated_date: '2026-08-27 17:37'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.18
  - BGOW-001.32
references:
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/qes.md
  - docs/architecture/security-and-privacy.md
  - docs/components/app-ios.md
  - docs/components/app-selfcare.md
  - docs/components/svc-val.md
  - docs/components/svc-verifier.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/governance/risks.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/cross-cutting.md
  - docs/requirements/wallet.md
modified_files:
  - apps/ios-wallet
parent_task_id: BGOW-001
type: task
ordinal: 33000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-21
Blocking decisions: none

Outcome: complete APP-IOS client behavior for remote/proximity disclosure, synthetic device signing, history/rights and lost-unit recovery handoffs using local policy caches only.
requirement_ids: WAL-004–WAL-008; WAL-011–WAL-012; WAL-015–WAL-021; WAL-023–WAL-024; WAL-026–WAL-036; DAT-002
contract_ids: CTR-006; CTR-008–CTR-012; CTR-015–CTR-017; CTR-023–CTR-024; CTR-028; CTR-033; CTR-042–CTR-044
acceptance_ids: ACC-003–ACC-010; ACC-013; ACC-017–ACC-018; ACC-023–ACC-025; ACC-027–ACC-032; ACC-034; ACC-036–ACC-038; ACC-042; ACC-045; ACC-048–ACC-051; ACC-060; ACC-063–ACC-064; ACC-066–ACC-068
component_ids: APP-IOS
journey_ids: J-03–J-13; J-15–J-17; J-20–J-27
risk_ids: R-01–R-04; R-08; R-11; R-14–R-15; R-17–R-19; R-24
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Authorize and minimize online and QR/BLE disclosure from complete signed local caches with fresh user choice, no presentation-triggered network/telemetry and no hidden/disabled channel route
- [x] #2 Implement mandatory validated ReaderAuth, one-use PoA consumption ordering, boolean-only age disclosure, exact transport termination and privacy-preserving local history
- [x] #3 Implement generated-PDF synthetic PAdES signing client with exactly one manifest lane, fresh authorization, non-exportable handle, final typed validation and no timestamp/QES/legal-effect claim
- [x] #4 Expose only purpose-bound self-care, support and controller-rights handoffs; no central history, returned-data cache, key restore, migration or simultaneous-unit behavior is invented
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Complete iOS presentation, signing and recovery/rights domain flows against G2 simulators and signed local-cache contracts. Add offline packet, disclosure, ReaderAuth, transport, rotation, WYSIWYS, failure, accessibility and disabled-feature tests; later WP-60/WP-70/WP-80 tasks replace simulators in end-to-end runs.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 1
Worker branch: codex/bgow-001-33-attempt-1
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 1
Assigned base: 1bb1f0449afc219c0be52571fe767b0b204ae450
Candidate commit: 16a89f15e2b8f17f4fe2f275a6263b8bcdf0ff12
Reviewed candidate: 16a89f15e2b8f17f4fe2f275a6263b8bcdf0ff12
Review verdict: PASS
Verification result: PASS
Integration commit: 16a89f15e2b8f17f4fe2f275a6263b8bcdf0ff12
<!-- SECTION:SUMMARY:END -->
