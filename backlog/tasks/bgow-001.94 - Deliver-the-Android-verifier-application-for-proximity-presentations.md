---
id: BGOW-001.94
title: Deliver the Android verifier application for proximity presentations
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-10-04 22:58'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.130
  - BGOW-001.83
  - BGOW-001.135
  - BGOW-001.27
  - BGOW-001.79
  - BGOW-001.35
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/app-verifier.md
  - docs/components/svc-verifier.md
  - docs/components/pkg-rp-sdk.md
modified_files:
  - apps/verifier
  - integration/verifier
  - services/verifier
  - integration/mobile/android-qualification
  - infra/platform
  - >-
    integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt
  - >-
    integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json
parent_task_id: BGOW-001
type: task
ordinal: 94000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-50
Blocking decisions: none

Outcome: the second Android application, the synthetic administrative verifier, lives as the Android child of APP-VERIFIER under apps/verifier, scans the wallet QR engagement, performs the ISO 18013-5 proximity-profile session and shows the age_over_18 result on an emulator with its own non-exportable ReaderAuth key.
requirement_ids: SRV-022; WAL-004; WAL-014; WAL-016; DAT-001; DAT-002
acceptance_ids: ACC-004; ACC-005; ACC-029; ACC-036; ACC-047; ACC-064
contract_ids: CTR-008; CTR-028; CTR-043
component_ids: APP-VERIFIER; SVC-VERIFIER; PKG-RP-SDK
journey_ids: J-04; J-16
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The verifier APK builds hermetically, installs on an emulator, and a human drives engagement, request and result screens for the age check with the SYNTHETIC TEST labels and no Trust Mark rendering
- [ ] #2 ReaderAuth uses a distinct non-exportable key bound to the registered RP certificate; a null, unset, foreign or expired ReaderAuth is refused, exactly as the Run 1 proximity tests require, and the existing narrowly frozen fork seam keeps its API
- [ ] #3 The Android qualification source inputs for apps/verifier are regenerated for the new application module, and the qualification lock still refuses an unknown source root
- [ ] #4 A smoke drive exercises engagement parsing, session establishment and result rendering against the recorded proximity fixtures and is part of the declared verification
- [ ] #5 A human executes scanning a wallet engagement and reading the age check result on the verifier emulator in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
- [ ] #6 Proximity reader erasure. After the approved result is committed the reader erases the raw session and response bytes (journeys.md proximity sequence: the reader erases the raw session; app-verifier.md: local proximity erases response/session bytes after the approved result is committed); wallet-side termination is accepted in BGOW-001.35 and is not re-opened. A test inspects the reader process buffers and every app store, file, log and screenshot surface after the result is emitted and finds none, and a causal negative build that retains them fails the same test after an unmutated control passes.
- [ ] #7 No analytics, crash-reporting or third-party SDK, and privacy-safe diagnostics (R-25; implementation-technology-stack.md section 3 mobile fork obligations; profile synthetic-local-diagnostics-v1). The Android verifier application declares only dependencies on the sealed dependency allowlist and only the permissions it needs, and contains no analytics, crash-reporting or third-party SDK, tracker or undeclared network endpoint. Logging goes only through the project privacy-safe compile-time logging facade with allowlisted metadata and redaction, in release and debug builds alike: no URL, body or header, access token, credential, transcript, nonce or QR-payload print, no DebugTree, no file logger and no directly shareable raw diagnostic log. Active diagnostics are local only: ApplicationExitInfo is read only locally for an ephemeral test verdict without raw crash message or payload and is deleted within 24 hours or at the end of the test; there is no upload job, HTTPS/OpenAPI telemetry client, queue or ingest route, manual upload, remote support or export, analytics or crash SDK, or stable installation correlation. A dependency/SBOM allowlist check, a manifest check and packet/DNS runtime-egress tests prove zero mobile diagnostic endpoints, and canary token, authorization-code, nonce, credential, presentation, QR and PII tests inspect device logs and files, crash reports, support export and telemetry and fail on payload leakage; a causal negative (an added analytics, crash or third-party SDK dependency, a DebugTree or file logger, a raw shareable log, an undeclared endpoint, or a canary reaching a log, file, crash report or export) fails the same checks after an unmutated control passes. The stable install/device identifier and telemetry allowlist controls stay with DAT-003-C01/C02 as allocated to BGOW-001.127.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Create the verifier application module over the existing verifier and proximity code, reusing the reader-side session code proven in Run 1 and the registrations the build producer created. Regenerate the qualification source inputs and prove the flow with an emulator smoke drive. The two-emulator transport drive belongs to the proximity task.

Compose-pin rule (BGOW-001.151 NB-13): if this task changes the bytes of any of the seven control-plane-bound compose files (infra/platform, infra/iam, infra/key-management, infra/observability, infra/evidence, services/transparency-service, services/witness-service compose.yaml), the same candidate also rebinds the matching SHA-256 literal in integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt and in integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json, both declared in this task's modified files; if it changes none of those bytes, the worker records the blob equality of the seven files at A and C. Any change beyond the sole literal per pin file stops for scope review and is never a bypass.

Reader bootstrap consumer (BGOW-001.171): consume its real run-scoped public ReaderAuth handoff and retain its reader-device secure-keystore application identity/alias and matching registered leaf. Integrate the minimal provisioning seam into this application without swapping/exporting the private key, uninstalling its keystore or reissuing a bootstrap-bound leaf. A fresh run creates fresh scoped state; the provisioning seam is earlier producer input, while this task retains its own APK/UI/ReaderAuth/proximity/privacy/erasure and qualification ACs and live negatives.
<!-- SECTION:PLAN:END -->
