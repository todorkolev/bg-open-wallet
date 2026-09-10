---
id: BGOW-001.125
title: Deliver the Android predicate-proof presentation for AgeAtLeast18V1
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-10 22:26'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.124
  - BGOW-001.93
  - BGOW-001.113
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/app-and.md
modified_files:
  - apps/android-wallet
  - integration/mobile/android-qualification
parent_task_id: BGOW-001
type: task
ordinal: 125000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-20
Blocking decisions: none

Outcome: a human answers the verifier portal's over-18 request from the wallet app with a Longfellow proof generated locally on the emulator by the Multipaz ProofEngine adapter, seeing only the predicate, with local-only witness processing, the negotiation rules and the resource ceilings applied.
requirement_ids: WAL-005; WAL-014; WAL-031; WAL-036; DAT-002; SEC-001
acceptance_ids: ACC-029; ACC-049; ACC-063; ACC-064; ACC-067
contract_ids: CTR-008; CTR-011; CTR-043
component_ids: APP-AND; SVC-VAL
journey_ids: J-24
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The ProofEngine is a local adapter in the app: the witness never leaves the wallet, there is no backend or cloud prover and no private witness API, witness buffers are purged at the terminal proof, and a network capture, a secret and log scan, a no-backend-prover check and a crash-cleanup check prove it
- [ ] #2 ZKP_REQUIRED refuses when no exact common profile exists, ZKP_PREFERRED offers only the pre-signed allowlisted age-only Boolean alternative with a new disclosure preview and separate fresh consent, and ZKP_DISABLED does not invoke the engine; no raw date of birth, exact age, birth year, arbitrary threshold or silent downgrade is possible, and stripped or reordered alternatives are refused
- [ ] #3 Prover ceilings of at most 30 seconds and 512 MiB and one in-flight proof per wallet are enforced before allocation and during execution; a timeout, memory limit or cancellation shows the coarse UNSUPPORTED_IN_CURRENT_CONTEXT and never a fabricated success, and the installed-profile or circuit inventory and the device model, RAM, CPU and battery state are never disclosed
- [ ] #4 The credential moves to CONSUMING before the first response byte, an ambiguous send or crash consumes it, and no retry of that credential is possible; local storage, logs, queues and browser storage are clean after success, failure and teardown, proved by inspection
- [ ] #5 An Espresso smoke drive generates and presents one proof and exercises the required, preferred and disabled negotiation modes, and is part of the declared verification
- [ ] #6 A human executes the over-18 presentation from the wallet app, showing only the predicate in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Integrate the Multipaz prover as a local ProofEngine adapter over the age-only mdoc, implement the three negotiation modes and the prover ceilings, and prove the local-only witness handling, the coarse outward errors, the terminal consumption and the storage cleanliness.

Consume the wallet-core catalogue admission accepted in BGOW-001.113 before resolving any proof profile or alternative; proof negotiation never triggers refresh or turns an invalid snapshot into a downgrade.
<!-- SECTION:PLAN:END -->
