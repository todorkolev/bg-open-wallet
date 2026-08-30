---
id: BGOW-001.42
title: Implement synthetic incident orchestration and notification adapter
status: In Progress
assignee: []
created_date: '2026-07-22 09:11'
updated_date: '2026-08-30 08:35'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.06
  - BGOW-001.07
  - BGOW-001.09
  - BGOW-001.22
  - BGOW-001.23
  - BGOW-001.40
references:
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/security-and-privacy.md
  - docs/components/adp-incident-notif.md
  - docs/components/svc-incident.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/governance/risks.md
  - docs/integrations/ext-ciras-spoc.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/cross-cutting.md
  - docs/requirements/incidents.md
  - docs/requirements/services.md
modified_files:
  - services/incident-orchestration
  - adapters/incident-notifications
  - settings.gradle.kts
parent_task_id: BGOW-001
type: task
ordinal: 42000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-80
Blocking decisions: none

Outcome: implement SVC-INCIDENT plus ADP-INCIDENT-NOTIF for deterministic assessment, two-role decision, action journals and synthetic institutional dispatch without inventing authority outcomes.
requirement_ids: INC-001–INC-007; SRV-028; GOV-002; SEC-001; OPS-001
contract_ids: CTR-022; CTR-034; CTR-035; CTR-037; CTR-038
acceptance_ids: ACC-019; ACC-033; ACC-040; ACC-043; ACC-057; ACC-058
component_ids: SVC-INCIDENT; ADP-INCIDENT-NOTIF
journey_ids: J-20; J-22
risk_ids: R-09; R-11; R-16; R-18; R-21–R-23; R-27
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Maintain immutable detection, assessment, deadline, decision and action timelines without treating an alert as a breach or guessing legal/regulatory conclusions
- [ ] #2 Require named distinct-role synthetic decisions, enforce idempotent actions and generate recipient/version-specific minimum packages with exact seven handoff states
- [ ] #3 Run deterministic compressed incident drills, restart/replay and deadline escalation while preserving payload-free audit and immutable evidence lineage
- [ ] #4 Make no real lifecycle mutation, CIRAS/RP/user dispatch, human/authority action or regulatory receipt claim and expose no production provider credentials or fallback
- [ ] #5 The incident timeline records the affected scope and separately typed portability, status, containment and recipient-notice actions, each with actor, deadline and outcome, and never treats a delivery status as an authority decision; a merged action type, a missing deadline or outcome, or a delivery status recorded as a decision fails
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement the incident state machine, maker/checker workflows, durable action/outbox journal, .test dispatch adapter and compressed-clock drills. Add ambiguity, duplicate, deadline, restart, role, payload and no-real-dispatch tests.
<!-- SECTION:PLAN:END -->


## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 1
Worker branch: codex/bgow-001-42-attempt-1
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
<!-- SECTION:SUMMARY:END -->
