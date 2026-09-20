---
id: BGOW-001.157
title: Enforce the public support-intake abuse limit without reporter profiling
status: To Do
assignee: []
created_date: '2026-09-20 20:17'
updated_date: '2026-09-20 20:17'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.41
references:
  - docs/components/adp-support.md
  - docs/requirements/wallet.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/cross-cutting.md
  - docs/architecture/capability-crosswalk.md
  - docs/architecture/release-profiles.md
modified_files:
  - adapters/support-reporting
parent_task_id: BGOW-001
type: task
ordinal: 157000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-80
Blocking decisions: none
Implement the component-local public support-intake abuse limit while preserving the existing generated wire contracts and BGOW-001.41 Done evidence. The limit may use an injected clock and coarse short-lived windows; it must not persist precise request timestamps, IP/UA/TLS fingerprints, stable reporter/case correlators, or a new service.
requirement_ids: WAL-024; DAT-003; SEC-001
acceptance_ids: ACC-023; ACC-029
component_ids: ADP-SUPPORT
journey_ids: J-13; J-27
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 At the existing intake entry point, an over-rate submission receives a distinct typed RATE_LIMITED-like refusal; existing replay, oversize, prohibited-content, hidden-attachment, wrong-profile/run, expired-handle, and real-endpoint refusals still fire on their own causal triggers.
- [ ] #2 The limiter uses only an injected clock and coarse purpose-local window state; tests prove no precise timestamp, IP, user-agent, TLS fingerprint, stable case/reporter correlator, or cross-window identifier is persisted.
- [ ] #3 The limiter's own state expires and resets after its shorter configured window; tests do not conflate that TTL with the component's existing 24-hour payload or 30-day metadata retention bounds.
- [ ] #4 The deliberate-preview and selected-attachment authorization flow remains reachable and operable while the limit is active, including an accessible refusal/retry path.
- [ ] #5 The seven BGOW-001.41 handoff states, one-time handle semantics, typed receipts, and payload-free audit remain behaviorally unchanged; causal regression tests cover them without AST/read-set or exact-field-count meta-tests.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Add the decision at the single existing intake entry point after accessible-preview authorization and before one-time handle creation. Reuse the existing typed refusal path, an injected clock, and the component's bounded state/cleanup mechanism. Keep the algorithm deliberately coarse and local; prove privacy and causal refusal/purge/accessibility behavior through meaningful tests.
<!-- SECTION:PLAN:END -->
