---
id: BGOW-001.40
title: Implement independent WebAuthn self-care portal
status: In Progress
assignee: []
created_date: '2026-07-22 09:11'
updated_date: '2026-08-28 08:10'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.09
  - BGOW-001.11
  - BGOW-001.27
  - BGOW-001.30
  - BGOW-001.33
  - BGOW-001.74
references:
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/security-and-privacy.md
  - docs/components/app-selfcare.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/governance/decisions/DEC-029.md
  - docs/governance/risks.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/services.md
  - docs/requirements/wallet.md
modified_files:
  - apps/selfcare-portal
  - package-lock.json
  - package.json
parent_task_id: BGOW-001
type: task
ordinal: 40000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-80
Blocking decisions: none

Outcome: implement APP-SELFCARE for independent recovery authentication, opaque unit lifecycle, notices/support navigation and controller-scoped rights receipts without becoming a wallet-content hub.
requirement_ids: WAL-001; WAL-010; WAL-023; WAL-024; SRV-005; SRV-017; SRV-029; SRV-033
contract_ids: CTR-015; CTR-016; CTR-024; CTR-035; CTR-042
acceptance_ids: ACC-001; ACC-008; ACC-013; ACC-022; ACC-023; ACC-038; ACC-040; ACC-043; ACC-044; ACC-055; ACC-062; ACC-068; ACC-069
component_ids: APP-SELFCARE
journey_ids: J-21; J-27
risk_ids: R-01; R-06; R-09; R-11; R-16; R-18; R-29
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Enforce exact WebAuthn RP ID/origin, ES256, required user verification, attestation none, single-use 256-bit five-minute challenge, fifteen-minute session and fixed account/source rate limits
- [ ] #2 Authenticate independently of a lost unit and expose only opaque unit status/action receipts without credentials, history, reusable keys, factor secrets or anti-enumeration leakage
- [ ] #3 Route notice, support and controller-specific rights receipts without a cross-controller identity/activity graph, returned-data cache, broad aggregation or hidden analytics/referrer state
- [ ] #4 Migration and simultaneous multi-unit routes remain absent; accessible bilingual browser and API tests consume the already accepted exact axe-core package-lock entry from BGOW-001.27 without floating reselection and cover CSRF, phishing/replay, lockout, expiry, cancellation and payload leakage
- [ ] #5 Factor loss, replacement, revocation and high-risk reset are exercised, and SMS, e-mail, a static code, the lost unit, or any combination lacking the independent WebAuthn credential cannot complete recovery; any path that completes a high-risk reset without that credential fails
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Build the accessible TypeScript portal and short-lived BFF/session boundary, exact WebAuthn ceremonies, lifecycle/receipt views and controller-scoped routing. Consume and verify the accepted exact axe-core package-lock entry established by BGOW-001.27, fail on drift and never select a browser tool at execution time. Add browser/API security, accessibility, privacy, rate-limit and disabled-route tests in Docker.
<!-- SECTION:PLAN:END -->


## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 2
Worker branch: codex/bgow-001-40-attempt-2
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
Attempt 1 (candidate 20f08acb) passed AC1/AC3/AC4 but FAILED review on two runtime-enforcement escapes
(TypeScript type != runtime): AC5 a recovery session can be created WITHOUT any verified WebAuthn
assertion — store is publicly exposed (application.ts:26), createSession(accountReference) is public
(challenge-session-store.ts:120) and carries no verified-assertion provenance, and application.ts:103
converts any store session into authorizeRecovery(request, true), so hasValidIndependentWebAuthn=true is
reachable without a real assertion (reproduced: pre-created session -> HTTP 202 AUTHORIZED). AC2
application.ts:91 Object.freeze({...unit}) spreads the authority runtime object with no allowlist, so
forbidden fields (credential/history/secret) cross the BFF unchanged after a real login. Attempt 2 fixes
exactly these two: session verified-assertion provenance gating recovery, and an explicit output
allowlist (or reject over-broad authority payload), each with an attacked over-broad/unverified negative.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
<!-- SECTION:SUMMARY:END -->
