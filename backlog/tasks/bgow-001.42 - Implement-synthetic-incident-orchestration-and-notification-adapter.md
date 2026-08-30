---
id: BGOW-001.42
title: Implement synthetic incident orchestration and notification adapter
status: Done
assignee: []
created_date: '2026-07-22 09:11'
updated_date: '2026-08-30 11:15'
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
- [x] #1 Maintain immutable detection, assessment, deadline, decision and action timelines without treating an alert as a breach or guessing legal/regulatory conclusions
- [x] #2 Require named distinct-role synthetic decisions, enforce idempotent actions and generate recipient/version-specific minimum packages with exact seven handoff states
- [x] #3 Run deterministic compressed incident drills, restart/replay and deadline escalation while preserving payload-free audit and immutable evidence lineage
- [x] #4 Make no real lifecycle mutation, CIRAS/RP/user dispatch, human/authority action or regulatory receipt claim and expose no production provider credentials or fallback
- [x] #5 The incident timeline records the affected scope and separately typed portability, status, containment and recipient-notice actions, each with actor, deadline and outcome, and never treats a delivery status as an authority decision; a merged action type, a missing deadline or outcome, or a delivery status recorded as a decision fails
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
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
Attempt: 1
Assigned base: c7cdcc485f35dff47c5c6e1f9bd5db4962ca1de1
Candidate commit: 7774c90faec9539045c9e0be4fb9dad123af49dd
Reviewed candidate: 7774c90faec9539045c9e0be4fb9dad123af49dd
Review verdict: PASS
Verification result: PASS
Integration commit: 7774c90faec9539045c9e0be4fb9dad123af49dd

Candidate == reviewed == integration commit. Two new JDK-only components. SVC-INCIDENT
(services/incident-orchestration): an in-memory clock-driven APPEND-ONLY journal with serialize/restore restart
(attestation-provider StateStore pattern, no Postgres). AC1 immutable detection/assessment/deadline/decision/action
timeline — an alert stays a possible compromise (never auto-promoted to breach; auto-breach mutation reddens the
immutable-timeline test), no guessed legal/regulatory conclusion, authority decisions are SYNTHETIC_ONLY values,
idempotent intake. AC2 named-distinct two-role FOUR-EYES gate (maker≠checker actor+role; same-actor →
FOUR_EYES_ACTOR_COLLISION, removing the guard → Accepted reddens). AC3 deterministic 24h/72h/3-month compressed-
clock drills (no authority contact), serialize/restore restart (removing the snapshot restore → UNKNOWN_CASE),
deadline escalation with NO automated authority outcome, payload-free audit + immutable hash-chained evidence
lineage (tamper detected), payload ≤24h / metadata ≤30d / no backup. AC5 the FOUR separately-typed action kinds
portability/status/containment/recipient-notice each carrying actor+deadline+outcome, proven type-level: a MERGED
action type and a MISSING deadline/outcome fail at COMPILE TIME (sealed-class distinctness + required ctor params,
genuinely not a runtime string check), a delivery status recorded as a decision fails (Check failed), an alert→
breach and maker==checker and associated-unit-revocation-without-separate-decision each redden. ADP-INCIDENT-NOTIF
(adapters/incident-notifications): mirrors ADP-SUPPORT — the exact seven handoff states with a legal transition
matrix, TEST_SINK_PROTOCOL_ACCEPTED_ONLY receipt marker, recipient/version-specific minimum packages (INC-003)
with correction/supplement linkage, typed refusal matrix, per-recipient+version idempotency, payload-free audit;
AC4 no CIRAS/SPOC/RP/user dispatch BY CONSTRUCTION (no HTTP/socket client; in-memory incident.bg-open-wallet.test
sink; REAL_PROVIDER_ROUTE_ABSENT stub — altering it reddens; unseeded in-class SecureRandom; no credentials/
fallback/backup). Full sealed gate green (BUILD SUCCESSFUL 32m44s, component registry 38/29 OK, B10 passed, git
diff --check clean); scope confined to services/incident-orchestration + adapters/incident-notifications +
settings.gradle.kts (both COMPONENT.yaml/compose.yaml/registry/verification-metadata untouched, no Dockerfile, no
new library). Verification is the reviewer's independent full sealed gate on the exact integration commit.
<!-- SECTION:SUMMARY:END -->
