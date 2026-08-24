---
id: BGOW-001.27
title: Implement reference verifier application and verifier-local integration
status: In Progress
assignee: []
created_date: '2026-07-22 09:11'
updated_date: '2026-08-24 13:43'
labels:
  - feature
  - implementation
  - integration
milestone: m-0
dependencies:
  - BGOW-001.24
  - BGOW-001.25
  - BGOW-001.26
  - BGOW-001.74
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

## Attempt 1 returned BLOCKED, correctly — AC #4 needs infrastructure that does not exist

Attempt 1 wrote no code. It probed the **exact sealed image** before editing anything and
established by execution that AC #4's browser obligation cannot be met in this task's scope:

- no Chromium, Chrome or Firefox executable present;
- runner npm cache empty — `npm view axe-core version --offline` returns `ENOTCACHED`, rc `1`;
- the runner enforces `NPM_CONFIG_OFFLINE=true` and Docker `--network none`;
- the build-foundation oracle expects component Dockerfiles to remain absent.

It left the worktree clean, removed the temporary probe volume, and reported rather than
fabricating browser evidence or weakening a control. **The report is correct and I verified the
same facts independently.**

### Manager triage — chartered BGOW-001.74 rather than widening this task

The obligation is real: canon mandates the web accessibility gate at
`docs/requirements/wallet.md:33` (WAL-014) and `docs/requirements/acceptance-criteria.md:51`
(ACC-029). And it is **not this task's alone** — three tasks need the same infrastructure:

- **BGOW-001.27** (this task) AC #4 — Docker browser/API integration tests;
- **BGOW-001.40** (independent WebAuthn self-care portal) AC #4 — accessible bilingual browser and
  API tests consuming the axe-core entry accepted here;
- **BGOW-001.53** (bilingual critical-flow accessibility suite) AC #3 — the web gate using that
  same pinned entry.

**BGOW-001.58** (verified offline JVM dependency provisioning) already solved exactly this shape
for the JVM and is `Done`. Rather than bloat this task with build-image work, the same pattern is
chartered as **BGOW-001.74** (verified offline browser and npm provisioning), now a declared
dependency of `.27`, `.40` and `.53`.

**What remains this task's own work is unchanged**: the task-local axe-core pin with exact version
and integrity, rejection of runtime selection and floating installs, APP-VERIFIER itself, ReaderAuth,
the assisted-web route, and the disabled-channel rejections. Only the browser *execution* moved.

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Build the TypeScript verifier UI/BFF integration, exact two RP journeys, accessible assisted-web flow and platform ReaderAuth adapters. Add axe-core once to the task-native root package.json and resolve its exact version/integrity into package-lock.json before browser execution; fail closed on absent, floating or mismatched declaration/lock and do not treat G1 or baseline/versions.lock as the executable tool pin. Register the shared native lock in the active component manifest. Add unit, browser accessibility, API contract and disabled-route tests using only generated synthetic fixtures.
<!-- SECTION:PLAN:END -->


## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 2
Worker branch: codex/bgow-001-27-attempt-2
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
<!-- SECTION:SUMMARY:END -->
