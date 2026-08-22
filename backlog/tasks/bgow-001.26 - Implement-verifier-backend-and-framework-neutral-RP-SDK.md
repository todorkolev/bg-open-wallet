---
id: BGOW-001.26
title: Implement verifier backend and framework-neutral RP SDK
status: In Progress
assignee: []
created_date: '2026-07-22 09:11'
updated_date: '2026-08-22 22:09'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.03
  - BGOW-001.05
  - BGOW-001.22
  - BGOW-001.24
  - BGOW-001.25
references:
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/security-and-privacy.md
  - docs/components/pkg-rp-sdk.md
  - docs/components/svc-verifier.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/governance/risks.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/cross-cutting.md
  - docs/requirements/services.md
  - docs/requirements/wallet.md
modified_files:
  - services/verifier
  - packages/rp-sdk
  - package-lock.json
  - settings.gradle.kts
  - package.json
parent_task_id: BGOW-001
type: task
ordinal: 26000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-50
Blocking decisions: none

Outcome: implement SVC-VERIFIER and PKG-RP-SDK for exact remote OpenID4VP and proximity request/result semantics with bounded one-time state and typed outcomes.
requirement_ids: WAL-004–WAL-008; WAL-029–WAL-033; SRV-022; SRV-031; DAT-001; DAT-002
contract_ids: CTR-008; CTR-027; CTR-028; CTR-031; CTR-033
acceptance_ids: ACC-003–ACC-007; ACC-020; ACC-027; ACC-030; ACC-032; ACC-036; ACC-047–ACC-051; ACC-053; ACC-063; ACC-064; ACC-067
component_ids: SVC-VERIFIER; PKG-RP-SDK
journey_ids: J-03–J-05; J-15–J-17; J-23–J-24
risk_ids: R-03; R-04; R-14; R-17; R-19; R-24
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Generate exact 300-second byte-idempotent signed request objects and fixed post-terminal GONE behavior with ES256/x5c/client-ID and fresh response-encryption binding
- [ ] #2 Enforce request five-minute, raw response fifteen-minute one-time, typed result fifteen-minute one-time and replay-cache twenty-four-hour limits with no backup or raw-result retention
- [ ] #3 Return distinct typed invalid, indeterminate and unsupported outcomes; the TypeScript SDK has no React runtime dependency and never coerces non-success to valid
- [ ] #4 Browser/DC API, combined, intermediary, ZKP, representation and payment-SCA routes have no entry point, resolver, call or state and fail before request creation
- [ ] #5 RP-pseudonym generation, storage, selection and presentation are absent: no entry point, resolver, call or state exists, a request for a pseudonym rejects before any disclosure, and no PID, account or unit key and no protocol metadata is accepted as a substitute for one
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement the Kotlin verifier request/state/result APIs and framework-neutral TypeScript SDK, exact JAR/encryption/state machines and profile validators. Exercise one-time delivery, expiry, replay, malformed, wrong-key/purpose, privacy, no-backup and disabled-channel tests in Docker.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 1
Worker branch: codex/bgow-001-26-attempt-1
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
<!-- SECTION:SUMMARY:END -->
