---
id: BGOW-001.107
title: Assemble and execute the Tier A end-to-end demo scenario
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-10-01 16:42'
labels:
  - feature
  - implementation
  - integration
milestone: m-0
dependencies:
  - BGOW-001.87
  - BGOW-001.91
  - BGOW-001.95
  - BGOW-001.96
  - BGOW-001.97
  - BGOW-001.98
  - BGOW-001.99
  - BGOW-001.101
  - BGOW-001.102
  - BGOW-001.106
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/README.md
modified_files:
  - integration/demo
  - infra/platform
  - >-
    integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt
  - >-
    integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json
parent_task_id: BGOW-001
type: task
ordinal: 107000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-60
Blocking decisions: none

Outcome: the eleven-step Tier A scenario - activation, PID, online presentation, proximity, signing, lost device with mailbox and recovery, rights and support, incident four-eyes, privileged approval with audit, provider registration, and RP suspension refused with RP_REVOKED - is executed by a human from a written runbook against the running composition and by one automated smoke drive.
requirement_ids: WAL-014; WAL-036; OPS-001; SRV-030; GOV-002; DAT-001
acceptance_ids: ACC-013; ACC-029; ACC-033; ACC-042; ACC-043
contract_ids: CTR-021
component_ids: APP-AND; APP-VERIFIER; APP-SELFCARE; APP-OPERATOR; APP-IOS; OPS-PLATFORM; PKG-TESTKIT
journey_ids: J-01; J-02; J-03; J-04; J-06; J-07; J-08; J-13; J-16; J-18; J-20; J-21; J-22; J-27
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The runbook lists the eleven scenario steps with the exact screens, inputs and expected observations, and the same documented bring-up command serves the runbook and the automated drive
- [ ] #2 A human executes all eleven steps and the reviewer executes them independently in the demo environment; every observation matches the runbook and a step whose expected observation is missing fails the scenario
- [ ] #3 The automated smoke drive performs the eleven steps end to end against the running composition and is part of the declared verification; it fails when any step's expected outcome is missing
- [ ] #4 Every visible surface carries SYNTHETIC TEST / NOT CERTIFIED, no Trust Mark is rendered and no production, certification or interoperability claim is made
- [ ] #5 A human executes all eleven Tier A scenario steps from the runbook in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Compose the Tier A surfaces into one scenario, write the runbook, automate it as a smoke drive, and execute it as a human and as the reviewer. A composition defect is fixed here; a component defect reopens its owning task through a new leaf.

Compose-pin rule (BGOW-001.151 NB-13): if this task changes the bytes of any of the seven control-plane-bound compose files (infra/platform, infra/iam, infra/key-management, infra/observability, infra/evidence, services/transparency-service, services/witness-service compose.yaml), the same candidate also rebinds the matching SHA-256 literal in integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt and in integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json, both declared in this task's modified files; if it changes none of those bytes, the worker records the blob equality of the seven files at A and C. Any change beyond the sole literal per pin file stops for scope review and is never a bypass.
<!-- SECTION:PLAN:END -->
