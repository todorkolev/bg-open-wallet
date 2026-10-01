---
id: BGOW-001.83
title: Run the KVM Android emulator lane and admit it as a qualification input class
status: To Do
assignee:
  - '@codex-manager'
created_date: '2026-09-08 15:03'
updated_date: '2026-10-01 16:42'
labels:
  - implementation
  - revalidation
milestone: m-0
dependencies:
  - BGOW-001.130
  - BGOW-001.86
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
  - docs/components/ops-platform.md
  - docs/components/app-verifier.md
modified_files:
  - scripts/platform
  - integration/mobile/android-qualification
  - infra/platform
  - >-
    integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt
  - >-
    integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json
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

RP-03 dependency/input revalidation: retain the latest accepted source behavior and every unchanged Description/AC/DoD/scope obligation. The newly accepted BGOW-001.144 binding closure is the current base input, not a transferred old PASS. Reuse cached toolchain/input bytes only by verified digest; bind fresh execution receipts to the new exact candidate. Keep the declared product paths `scripts/platform`, `integration/mobile/android-qualification` and `infra/platform` unchanged.

Before task-bound pre-work or doctor, explicitly prepare the registered worker's **own checkout**: materialize the A-pinned gitlinks `upstream/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications` at `b53874f1477a76f00a91c87cfd3f18abea572e65` and `upstream/eu-digital-identity-wallet/eudi-doc-attestation-rulebooks-catalog` at `9b9bd9aa4dc9ef9127ac74f08b644917dce05dfc`, verify that their respectively consumed `docs/technical-specifications/ts3-wallet-unit-attestation.md` and `rulebooks/pid/pid-rulebook.md` are readable UTF-8, and confirm that **that checkout's** `automation/bin/backlog --version` is exactly `1.48.0`. Use supported checkout setup before the receipt; do not substitute a global CLI or fetch, initialize or install ad hoc in preflight. Only then invoke task-bound pre-work, which may run doctor after the input checks.

For AC #4, prove this task's own automated emulator smoke during engineering. BGOW-001.90 supplies the Android application shell and reaches the activation **entry point**; that alone is not completed activation. The human AC is satisfied only when a person follows the runbook in the single final walkthrough and completes the Wallet Unit activation flow owned by BGOW-001.91 **through the .90 shell on this KVM emulator**, with reviewer confirmation. After the other ACs and DoD pass, stage BGOW-001.83 as `Demo Pending` with AC #4 open; close it only on that walkthrough evidence.

Preserve the emulator-lane output and ownership boundary for direct successors BGOW-001.45, .90 and .94, and the AC #5 BLE capability or exact named blocker for indirect consumers .95 and .112. BGOW-001.151, .85 and .86 supply the prerequisite runtime inputs for this revalidation; BGOW-001.152 follows it to retain serial shared-root ownership. This handoff adds no .83 source scope. Use the `revalidation` label only if the existing Description/AC/DoD wording and declared source scope remain byte-identical to the historical accepted contract (ignoring checkbox state) and no task-local source repair is needed; then a distinct empty candidate may receive fresh current checks and independent exact-candidate review. If source repair is needed, return for ordinary revised planning before writing.

Run this revalidation after BGOW-001.151 supplies the real normal-SPIFFE broker/bootstrap boundary, BGOW-001.85 supplies accepted provider/transport locks, and BGOW-001.86 supplies the real DNS/TLS and run-bootstrap producers. Verify a legitimate current run's independent bootstrap pin, exact root and DNS/host bindings, then execute every current automated AC, including the full one/two-AVD smoke, BLE capability probe and teardown. Use the reproducible bring-up route to create fresh valid inputs when a previous run has ended; do not reuse expired run evidence, retain forbidden teardown state, substitute a fixture authority or wait for BGOW-001.128 release acceptance. The only deferrable result is human AC #4 after all engineering checks and independent exact-candidate review pass.

Compose-pin rule (BGOW-001.151 NB-13): if this task changes the bytes of any of the seven control-plane-bound compose files (infra/platform, infra/iam, infra/key-management, infra/observability, infra/evidence, services/transparency-service, services/witness-service compose.yaml), the same candidate also rebinds the matching SHA-256 literal in integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt and in integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json, both declared in this task's modified files; if it changes none of those bytes, the worker records the blob equality of the seven files at A and C. Any change beyond the sole literal per pin file stops for scope review and is never a bypass.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt 2 retired for input-order replanning at A 8ddbd346c7d4c2eb4b199fa868da3376bdecf4bf. No candidate was created; no source/task change or live emulator acceptance was produced. SDK/JDK, KVM and focused checks do not close the missing current-run DNS/root/bootstrap smoke. Final worker report: /home/user/bgow-scratch/evidence/BGOW-001.83/2/bgow83-attempt-2-corrected/FINAL-RESULT.md; SHA-256 5d6708ddd4508342089824db550305b307076f5ffd9fddb8eed5dc6fe9b7478e. Preserve all referenced receipts. The next activation derives its monotonic attempt from Git history; this is no completion or demo assertion.

Superseded dispatch notes, retained verbatim:

`````text
Historical attempt 1
Historical worker branch (attempt 1): codex/bgow-001-83-attempt-1
Historical verification commands (attempt 1): pinned KVM emulator smoke for one and two instances; qualification-class positive/negative controls; make verify; git diff --check

Reopened for RP-03: the deterministic APP-IOS committed-credential replay erratum restores the unchanged CTR-026 and machine-profile single UTC-minute validity rule. Canonical source identities and their affected dependency closure require fresh exact-candidate acceptance; old PASS remains historical only.
Superseded task revision: ae57da690d24b58701842fd1d672f5b28058b859
Superseded task blob SHA256: 3b83a5efd7065d52aeec0891035c1b7c78c45916e2aaca6d3d7393b6f2faacf4
Superseded canonical snapshot: 0c5e127de3fa0252cdefa89cae527d64896ef9c6073788d12dfd26c40bbdd229
Superseded task archive: /home/vscode/bgow-scratch/evidence/recovery-20260926/rp03-reopening/BGOW-001.83.superseded.md

Immutable superseded evidence; not current completion:
````text
Previous implementation notes:
Historical attempt 1
Historical worker branch (attempt 1): codex/bgow-001-83-attempt-1
Historical verification commands (attempt 1): pinned KVM emulator smoke for one and two instances; qualification-class positive/negative controls; make verify; git diff --check

The user directs the main manager to implement locally without implementation workers. Only fresh independent review agents are authorized, using Codex gpt-6-sol/max. Work remains serial: BGOW-001.130 is Done at 58d678cefd8717083b84de1ed824488f26b02fc0 and pushed; this task is the only active candidate. Main stays at this task's new checkpoint A while its isolated candidate is built, fully verified and reviewed.

Initial current-source assessment, to verify before relying on it: /dev/kvm is readable/writable inside the devcontainer; the accepted BGOW-001.82 pinned SDK37, emulator and x86_64 image are retained under /home/vscode/bgow-scratch/copies/BGOW-001.82/toolchain-0bd5bed71141a9769d12b999/sdk. Existing Android qualification code admits only a managed physical-device runner; no HARDWARE_ACCELERATED_KVM_EMULATOR input class or complete emulator lifecycle script exists in the declared paths. Use current DEC-030, baseline, and BGOW-001.130 Final Summary directly. Keep physical rows and claims distinct. Add no fallback transport or fake assurance.

Implement only the committed task's scripts/platform, integration/mobile/android-qualification and infra/platform paths. Record exact toolchain/image digests and KVM acceleration; prove one/two emulator boot/readiness, adb, run-scoped DNS/trust installation and teardown; classify emulator evidence as assurance_claim NONE; demonstrate refusal to fill physical-device rows from emulator evidence. Probe BLE advertise/scan/GATT across two instances and record a digest-bound capability or an exact named blocker for BGOW-001.95 and BGOW-001.112, never a substitute transport. Keep real smoke evidence outside the candidate source tree. Before any large operation measure free disk and conserve at least 10 GiB beyond the peak estimate; reuse the pinned SDK rather than downloading or copying it wholesale. Root owns exact gates, independent review, integration and task ledger.

Previous final summary:
Historical attempt 1
Assigned base: 58d102d6b43b72ef3022d92f704c588affbacc0c
Candidate commit: f93e241cf72159ec3978fb77535f456e41b3cf55
Reviewed candidate: f93e241cf72159ec3978fb77535f456e41b3cf55
Review verdict: PASS
Verification result: PASS
Integration commit: f93e241cf72159ec3978fb77535f456e41b3cf55

Evidence: Exact-C make verify passed, including reproducibility; log SHA256 52df312f4a46cfcbe35567a968fcf74c55842cb15c7f6a797fa150fb3c0ebe73. The docker bash -lc wrapper returned 1 after success because its login-shell exit returns 1 even for set -e; true; exit 0; the non-login control returned 0. Exact-C platform suite passed 96 tests; log SHA256 43a9395bd42774ffbdc324faedb182fb331725a03e55cfed1f538d4ea6e9288c.
Live KVM one-emulator receipt SHA256 8827fa2118e64ea8c5d1ec9ebcdb0e39d801d5455e115362a6be1f91f65d292d; two-emulator BLE/GATT receipt SHA256 321c71ff023c47f5badce59ad2b97cefa2754c64e78663f2c9775da20f0296c2. Both admitted only as HARDWARE_ACCELERATED_KVM_EMULATOR with assurance NONE; physical-row refusal and AVD/adb/CA teardown negatives passed.
Independent Codex 6 Sol Max review report SHA256 4300d508121147143a8963d1e132be23d1c22bfec9a2e6f448b297775dab27bb; zero findings, independent one/two emulator, wrong-DNS, receipt-tamper, teardown and mutation proofs.

Handoff: BGOW-001.86 may wire DNS and OS CA inputs through its declared infra/platform and scripts/platform paths; it must preserve the lane's KVM, digest and teardown checks. BGOW-001.90, BGOW-001.94, BGOW-001.95 and BGOW-001.112 must consume the emulator input class and never treat it as physical-hardware qualification.
````

Attempt: 2
Worker branch: codex/bgow-001-83-attempt-2
Verification commands: pinned KVM emulator smoke for one and two instances; qualification-class positive/negative controls; make verify; git diff --check
CRCP Phase A: TRIGGERED
CRCP Phase A locator: /home/vscode/bgow-scratch/evidence/BGOW-001.83/2/bgow83-phase-a-p2-corrected/CRCP-PHASE-A.md
CRCP Phase A SHA-256: 65a751f2a4e2dc41a1f9cb9dd80d45f462e5a886eb05b302c8a848727c3abf1b
Plan P2: bca2d05120927689d87fc7b7ffef179e612b1bb7; semantic PASS `/home/user/bgow-scratch/evidence/BGOW-001.83/2/bgow83-plan-review-p2/review-summary.md` SHA-256 `6cc91284904124aaa359417975bdfbfaf7c3e6507fa9c3eda2cab6847a5d63d4`
Recovery note: earlier unsubmitted A checkpoints are preserved at `refs/recovery/bgow-001.83-attempt-2-invalid-checkpoint-20260929` and `refs/recovery/bgow-001.83-attempt-2-preflight-binding-20260929`; their no-doctor preflight failures are summarized in `/home/user/bgow-scratch/evidence/BGOW-001.83/2/manager-a-recovery/RECOVERY.md` and `/home/user/bgow-scratch/evidence/BGOW-001.83/2/bgow83-attempt-2/blocker-result.json`.
`````
<!-- SECTION:NOTES:END -->
