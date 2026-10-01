---
id: BGOW-001.101
title: >-
  Add the incident reviewer and privileged-operation approval modules to the
  operator portal
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-10-01 16:42'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.100
  - BGOW-001.136
  - BGOW-001.42
  - BGOW-001.22
  - BGOW-001.09
  - BGOW-001.153
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/app-operator.md
  - docs/components/svc-incident.md
  - docs/components/ops-keys.md
  - docs/components/ops-iam.md
modified_files:
  - apps/operator-portal
  - services/incident-orchestration
  - infra/iam
  - infra/key-management
  - >-
    integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt
  - >-
    integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json
parent_task_id: BGOW-001
type: task
ordinal: 101000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-80
Blocking decisions: none

Outcome: operators run the incident timeline with four-eyes decisions and the MAKER/CHECKER privileged-operation approval through the portal, each action landing in the immutable audit and the key or service action executing only after a second distinct principal approves.
requirement_ids: INC-001; INC-002; SRV-013; SRV-028; SRV-030; GOV-002; WAL-014
acceptance_ids: ACC-019; ACC-029; ACC-033; ACC-040; ACC-057; ACC-058
contract_ids: CTR-034; CTR-035; CTR-036
component_ids: APP-OPERATOR; SVC-INCIDENT; OPS-IAM; OPS-KEYS
journey_ids: J-20; J-22
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A human records a finding, assessment and containment decision with a second reviewer's approval, and approves a privileged key action as MAKER then CHECKER; both leave immutable audit entries, and finding, named decision, approval, execution and dispatch remain visibly different states. The approval is decided by the running BGOW-001.153 iam-controller unit, and the key action executes in the running BGOW-001.151 key-broker only after the second distinct principal approves.
- [ ] #2 One-person approval, same-role approval, an expired break-glass session, a missing authority and a backend timeout are refused or left pending with the typed reason; delivery status is never shown as an authority decision and a UI receipt never resets a deadline
- [ ] #3 The two modules keep the shell's per-module origin, cookie, audience, store and 15-minute session isolation, and neither shares a case, audit or key object with the audit viewer
- [ ] #4 The pinned axe accessibility gate runs over the incident reviewer and privileged approval modules in Bulgarian and English across its representative states (empty, populated, error, expired and refused) and is part of the declared verification; a violation fails the gate and no state is excluded from the run
- [ ] #5 A human executes recording one four-eyes incident decision and one MAKER then CHECKER privileged approval in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
- [ ] #6 For exactly these selected FULL controls - SRV-028-C01, SRV-028-C02, SRV-028-C03 - this task materialises every required source slot from the candidate's real behaviour, uses selector task/BGOW-001.101/control/<lowercase-control-id>/oracle-v1, runs the accepted BGOW-001.144 FULL evaluator, proves the declared canonical mutation changes the accepted predicate to FAIL, and emits one immutable typed result per control with CANDIDATE_BUILD_SHA256, CANONICAL_INPUT_SET_DIGEST, CONTROL_ID, CONTROL_PLAN_SHA256, EVALUATOR_ANCHOR_SHA256, EXECUTION_ANCHOR_SHA256, EXECUTOR_MANIFEST_SHA256, PREDICATE_SPEC_SHA256, PRODUCER_MANIFEST_SHA256, PROFILE_SHA256 and RUN_ID bound to the exact accepted candidate. At Demo Pending, the worker hands the exact single-line JCS result bytes, selector, urn:sha256 digest and candidate to the manager, who records them verbatim in this task's append-only Demo Pending Final Summary as a staged engineering handoff, not human-demo PASS or final-index evidence; after the final walkthrough, the Done Final Summary preserves the same bytes. Missing slots, stale or cross-profile inputs, a digest mismatch, an unproven mutation or E2E evidence substitution fail the task.
- [ ] #7 Authority ownership: this task is the sole owner of approval.operator.bg-open-wallet.test and incident-review.operator.bg-open-wallet.test on the SYNTHETIC_FULL_V1 exact HTTPS DNS authority list. The operator-portal unit, serving the privileged-operation approval and incident reviewer modules, declares them in its own bounded Compose profile, BGOW-001.86 routes them from that declaration, and this task's smoke drive resolves each by name, completes TLS 1.3 at the edge and receives a live response from that unit. No other task serves them; a later task adds behaviour only inside that unit.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Add two isolated modules over the running incident orchestration and privileged governance services, keep every negative property Run 1 proved, add the missing-authority, deadline-continuity and partial-action cases, and prove the flows with a smoke drive and the runbook.

Execute the accepted BGOW-001.144 FULL controls for SRV-028-C01, SRV-028-C02, SRV-028-C03 against this task's real candidate outputs. Capture every declared slot, run the predicate and mutation, and hand the exact JCS bytes plus selector, content digest and candidate to the manager for staged recording in the append-only Demo Pending Final Summary; preserve those exact bytes in the Done Final Summary after the final walkthrough.

Compose-pin rule (BGOW-001.151 NB-13): if this task changes the bytes of any of the seven control-plane-bound compose files (infra/platform, infra/iam, infra/key-management, infra/observability, infra/evidence, services/transparency-service, services/witness-service compose.yaml), the same candidate also rebinds the matching SHA-256 literal in integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt and in integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json, both declared in this task's modified files; if it changes none of those bytes, the worker records the blob equality of the seven files at A and C. Any change beyond the sole literal per pin file stops for scope review and is never a bypass.
<!-- SECTION:PLAN:END -->
