---
id: BGOW-001.90
title: >-
  Create the Android Compose wallet application module and boot it on the
  emulator
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-10-01 16:42'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.130
  - BGOW-001.83
  - BGOW-001.86
  - BGOW-001.28
  - BGOW-001.29
  - BGOW-001.64
  - BGOW-001.53
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/app-and.md
  - docs/architecture/implementation-technology-stack.md
  - docs/upstream/README.md
  - docs/upstream/android-ui-refresh-2026-11.md
modified_files:
  - apps/android-wallet
  - integration/mobile/android-qualification
  - integration/accessibility
  - infra/platform
  - >-
    integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt
  - >-
    integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json
parent_task_id: BGOW-001
type: task
ordinal: 90000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-20
Blocking decisions: none

Outcome: a real Android application module inside the APP-AND ownership root (AGP 9.2.1, Kotlin 2.4.0, Jetpack Compose, SDK 37, minSdk 29), forked from the upstream EUDI wallet shell, consumes the existing wallet core library, builds a synthetic-signed APK in the sealed gate and boots on the emulator with the bilingual, accessible shell and the SYNTHETIC TEST labels.
requirement_ids: WAL-001; WAL-013; WAL-014; WAL-017; WAL-022; WAL-036; SUP-001
acceptance_ids: ACC-001; ACC-013; ACC-021; ACC-029; ACC-043; ACC-066
contract_ids: CTR-001; CTR-043
component_ids: APP-AND
journey_ids: J-01; J-10
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The module builds a signed APK hermetically in the gate, installs on the emulator and boots to the wallet home screen in Bulgarian and English with the SYNTHETIC TEST / NOT CERTIFIED marker and no Trust Mark rendering
- [ ] #2 The app consumes the existing wallet core as a library with no duplicated domain logic, the eight critical flows stay the single set frozen in the core, the iOS domain and the accessibility baseline, the upstream fork is recorded with its exact commit and only the shell code actually needed is adopted, and the manifest declares only the permissions the flows need; the canonical WAL-036-C01 through WAL-036-C05 protections (docs/requirements/wallet.md) are implemented in this real fork APK itself, exactly as the canon states them, and are not merely asserted by the qualification, adding no control or scope
- [ ] #3 The Android qualification source-input roots and digests are regenerated to include the new application module rather than leaving a domain-only digest labelled as an APK implementation, and the qualification lock schema still refuses an unknown source root
- [ ] #4 Compose semantics are present on every navigable element so the accessibility lane can run, and an Espresso plus adb smoke drive that installs, upgrades in place, launches the app and reaches the activation entry point is part of the declared verification; a downgrade install is blocked
- [ ] #5 A human executes installing the wallet APK on the emulator and reaching the activation entry point in both languages in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
- [ ] #6 No analytics, crash-reporting or third-party SDK, and privacy-safe diagnostics (R-25; implementation-technology-stack.md section 3 mobile fork obligations; profile synthetic-local-diagnostics-v1). The Android wallet application module declares only dependencies on the sealed dependency allowlist and only the permissions it needs, and contains no analytics, crash-reporting or third-party SDK, tracker or undeclared network endpoint. Logging goes only through the project privacy-safe compile-time logging facade with allowlisted metadata and redaction, in release and debug builds alike: no URL, body or header, access token, credential, transcript, nonce or QR-payload print, no DebugTree, no file logger and no directly shareable raw diagnostic log. Active diagnostics are local only: ApplicationExitInfo is read only locally for an ephemeral test verdict without raw crash message or payload and is deleted within 24 hours or at the end of the test; there is no upload job, HTTPS/OpenAPI telemetry client, queue or ingest route, manual upload, remote support or export, analytics or crash SDK, or stable installation correlation. A dependency/SBOM allowlist check, a manifest check and packet/DNS runtime-egress tests prove zero mobile diagnostic endpoints, and canary token, authorization-code, nonce, credential, presentation, QR and PII tests inspect device logs and files, crash reports, support export and telemetry and fail on payload leakage; a causal negative (an added analytics, crash or third-party SDK dependency, a DebugTree or file logger, a raw shareable log, an undeclared endpoint, or a canary reaching a log, file, crash report or export) fails the same checks after an unmutated control passes. The stable install/device identifier and telemetry allowlist controls stay with DAT-003-C01/C02 as allocated to BGOW-001.127.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Fork the upstream shell into an application module that depends on the core library, using the registrations and coordinates the build producers created. Regenerate the qualification source inputs for the new root and prove boot, labels, semantics and install, upgrade and downgrade behaviour with an Espresso and adb smoke drive. Screens beyond the shell belong to the following tasks.

Compose-pin rule (BGOW-001.151 NB-13): if this task changes the bytes of any of the seven control-plane-bound compose files (infra/platform, infra/iam, infra/key-management, infra/observability, infra/evidence, services/transparency-service, services/witness-service compose.yaml), the same candidate also rebinds the matching SHA-256 literal in integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt and in integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json, both declared in this task's modified files; if it changes none of those bytes, the worker records the blob equality of the seven files at A and C. Any change beyond the sole literal per pin file stops for scope review and is never a bypass.
<!-- SECTION:PLAN:END -->
