---
id: BGOW-001.83
title: Run the KVM Android emulator lane and admit it as a qualification input class
status: In Progress
assignee:
  - '@codex-manager'
created_date: '2026-09-08 15:03'
updated_date: '2026-09-24 02:07'
labels:
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.130
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/app-and.md
  - docs/architecture/deployment.md
modified_files:
  - scripts/platform
  - integration/mobile/android-qualification
  - infra/platform
parent_task_id: BGOW-001
type: task
ordinal: 83000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: the pinned emulator boots reproducibly for the gate and interactively for the demo, adb is reachable from both, run-scoped client resolution and trust reach the emulator, and the Android qualification harness recognises the DEC-030 emulator input class without changing how physical-device evidence is classified.
requirement_ids: OPS-001; SUP-001; SEC-001; WAL-036
acceptance_ids: ACC-013; ACC-014; ACC-043; ACC-063
contract_ids: CTR-021; CTR-043
component_ids: OPS-PLATFORM; APP-AND; APP-VERIFIER
journey_ids: J-01; J-04; J-10
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 One documented command starts and stops one or two emulator instances with a deterministic ready check, exact recorded SDK, build-tools, platform-tools, emulator and system-image revisions and digests, and recorded KVM acceleration; a non-booted or unreachable instance fails the drive rather than being reported as ready
- [ ] #2 The qualification harness accepts the DEC-030 emulator input class as a named input class with assurance_claim NONE, keeps the physical-device input class and its rows distinct, and still refuses to record a physical-hardware row from an emulator result; that refusal is demonstrated
- [ ] #3 Run-scoped resolver and trust-anchor installation reaches the emulator and is removed at teardown; state surviving teardown fails the drive
- [ ] #4 This task delivers no surface of its own; its result becomes human-visible as the Android wallet activation flow executed on this emulator in the Android wallet application shell task, where a human executes it in the demo environment following the runbook and the reviewer confirms it. One automated smoke drive over this task's own outputs is part of the declared verification
- [ ] #5 With two emulator instances running, the lane probes the emulated Bluetooth stack on the pinned system image - BLE advertise, scan and GATT connect between the two instances - and records the capability with the exact emulator and system-image digests. An unavailable capability is recorded as the exact named blocker for BGOW-001.95 and BGOW-001.112, and no substitute transport is ever enabled.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Add the emulator lifecycle and readiness probe to the platform scripts and the demo composition, extend the qualification harness with the emulator input class beside the physical one, and wire run-scoped DNS and trust into the emulator. Prove readiness and teardown with an adb-driven smoke drive and prove that an emulator result cannot be recorded against a physical-hardware row.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 1
Worker branch: codex/bgow-001-83-attempt-1
Verification commands: pinned KVM emulator smoke for one and two instances; qualification-class positive/negative controls; make verify; git diff --check

The user directs the main manager to implement locally without implementation workers. Only fresh independent review agents are authorized, using Codex gpt-6-sol/max. Work remains serial: BGOW-001.130 is Done at 58d678cefd8717083b84de1ed824488f26b02fc0 and pushed; this task is the only active candidate. Main stays at this task's new checkpoint A while its isolated candidate is built, fully verified and reviewed.

Initial current-source assessment, to verify before relying on it: /dev/kvm is readable/writable inside the devcontainer; the accepted BGOW-001.82 pinned SDK37, emulator and x86_64 image are retained under /home/vscode/bgow-scratch/copies/BGOW-001.82/toolchain-0bd5bed71141a9769d12b999/sdk. Existing Android qualification code admits only a managed physical-device runner; no HARDWARE_ACCELERATED_KVM_EMULATOR input class or complete emulator lifecycle script exists in the declared paths. Use current DEC-030, baseline, and BGOW-001.130 Final Summary directly. Keep physical rows and claims distinct. Add no fallback transport or fake assurance.

Implement only the committed task's scripts/platform, integration/mobile/android-qualification and infra/platform paths. Record exact toolchain/image digests and KVM acceleration; prove one/two emulator boot/readiness, adb, run-scoped DNS/trust installation and teardown; classify emulator evidence as assurance_claim NONE; demonstrate refusal to fill physical-device rows from emulator evidence. Probe BLE advertise/scan/GATT across two instances and record a digest-bound capability or an exact named blocker for BGOW-001.95 and BGOW-001.112, never a substitute transport. Keep real smoke evidence outside the candidate source tree. Before any large operation measure free disk and conserve at least 10 GiB beyond the peak estimate; reuse the pinned SDK rather than downloading or copying it wholesale. Root owns exact gates, independent review, integration and task ledger.
<!-- SECTION:NOTES:END -->
