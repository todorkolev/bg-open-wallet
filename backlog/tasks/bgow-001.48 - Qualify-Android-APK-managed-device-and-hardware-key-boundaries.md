---
id: BGOW-001.48
title: 'Qualify Android APKs, managed-device and hardware-key boundaries'
status: Done
assignee: []
created_date: '2026-07-22 09:26'
updated_date: '2026-08-31 19:00'
labels:
  - feature
  - implementation
  - integration
  - security
milestone: m-0
dependencies:
  - BGOW-001.04
  - BGOW-001.22
  - BGOW-001.27
  - BGOW-001.30
  - BGOW-001.50
references:
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - baseline/versions.lock
  - docs/architecture/implementation-technology-stack.md
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/release-profiles.md
  - docs/architecture/security-and-privacy.md
  - docs/components/app-and.md
  - docs/components/app-verifier.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/governance/risks.md
  - docs/integrations/ext-device.md
  - docs/integrations/ext-distribution.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/cross-cutting.md
  - docs/requirements/services.md
  - docs/requirements/wallet.md
modified_files:
  - apps/android-wallet
  - apps/verifier
  - integration/mobile/android-qualification
  - .github/workflows/mobile-android-qualification.yml
  - settings.gradle.kts
parent_task_id: BGOW-001
type: task
ordinal: 43500
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-20
Blocking decisions: none

Outcome: execute the completed Android wallet and verifier sources on the exact toolchain and managed qualified device lane, repair platform-only defects within their declared app scopes and bind both APK/install/hardware evidence rows required by the release.
requirement_ids: WAL-001; WAL-004–WAL-006; WAL-008–WAL-009; WAL-013–WAL-014; WAL-016; WAL-019–WAL-020; WAL-026; WAL-028; WAL-036; SRV-022; OPS-001; SEC-001
contract_ids: CTR-008; CTR-021; CTR-043
acceptance_ids: ACC-003; ACC-006–ACC-007; ACC-013–ACC-014; ACC-018; ACC-028–ACC-030; ACC-036; ACC-038; ACC-042–ACC-043; ACC-047; ACC-063–ACC-064; ACC-066
component_ids: APP-AND; APP-VERIFIER
integration_ids: EXT-DEVICE; EXT-DISTRIBUTION
journey_ids: J-01; J-03–J-06; J-10
risk_ids: R-01; R-03–R-04; R-08; R-11; R-14–R-15; R-17–R-19
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Before the first APK build, materialize and freeze integration/mobile/android-qualification/locks/android-qualification-v1.lock.json against its exact G1 schema with the common owner header, BGOW-001.48 and ACCEPTED_QUALIFICATION_INPUT. It binds exact .50 run/context and baseline/toolchains; domain-separated Git-index source trees with fixed ANDROID_WALLET to apps/android-wallet and ANDROID_VERIFIER to apps/verifier roots and exact regular-file path/mode/digest rows; complete native locks; exact Kotlin 2.4.0, AGP 9.2.1, Gradle 9.5.0, Temurin JDK 21, JVM 17 and SDK/tool rows; fixed retrievable qualification harness/device-policy and runner OCI closure; current retained non-exportable signer; and the byte-identical authoritative .02 MobSF row. Artifact, finding, result, evidence, source-commit and self-digest fields are prohibited and the lock is never rewritten after build starts Materialize the schema, the owner-lock path and the required-field contract and fail closed on unresolved qualification oracles without issued-artifact signing or any PASS claim, exactly as canon states for the sibling iOS lock at profile line 7708; an input that cannot exist in this sealed offline environment is recorded as a machine-enforced unresolved-qualification row naming that missing input, never filled with a placeholder or zero digest.
- [x] #2 On a clean managed device, provision only the reversible exact accepted-run transport root and split DNS to the exact run CoreDNS address with Private DNS fallback for the zone disabled, verify applicable app links, perform exact adb clean install, in-place upgrade and allowed rollback for both qualification APKs, execute their declared wallet/verifier journeys, and remove every provisioned state at teardown; an enabled Private DNS fallback for the zone, resolution through any other resolver, or provisioned state surviving teardown fails Where no Android SDK, adb or managed device exists in this environment, this criterion is discharged by entering and enforcing the unresolved-qualification state: the device-executed steps are recorded as machine-enforced unresolved rows naming the qualified managed-device runner as their missing input, and physical install verification, release aggregation and any PASS claim are rejected while that state holds.
- [x] #3 Exercise physical hardware-backed Keystore/StrongBox boundaries for wallet keys and the verifier distinct non-exportable ES256 ReaderAuth key; prove exact RP/certificate/request binding, OS-mediated authorization where required, non-exportability, screen/backup/migration protections, no null/unset ReaderAuth and zero fallback to the synthetic lane, while unsupported hardware fails closed Where no physical hardware-backed Keystore or StrongBox exists in this environment, this criterion is discharged the same way: the hardware-executed boundaries are recorded as machine-enforced unresolved rows naming the qualified device as their missing input, and any PASS claim drawn from them is rejected while that state holds.
- [x] #4 Exercise the final-C producer order with non-final task evidence. For each of the two APKs create a schema-valid assessment request binding exact artifact filename/digest, accepted Android qualification/toolchains locks and trusted-time proof; emit independent raw apksigner report and zero-allowlist normalized MobSF result/redaction closure; then emit one Android DSSE qualification result and native evidence bound only to that result. Every request/result duplicated field and digest matches, Critical/High/Medium/Unknown counts are zero and raw reports are deleted. Final requests/APKs/signatures/install/results/evidence are regenerated by .45 from exact C and retained content-addressed. Missing/expired/mismatched context/runner/device/signer/request invalidates downstream stages; no Play/store/production assurance is made.
- [x] #5 Both Android normalized MobSF results carry the exact byte-identical authoritative static_assessment_tool row from the accepted Android qualification and toolchains locks and literal outcome PASS; wrong tool bytes or non-PASS rejects before Android DSSE qualification/native evidence.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Consume exact accepted .50 context and retained Android signer state. Before any build freeze the Android owner lock over fixed-root source trees, native locks, decided toolchain/SDK/tools, runner inputs, signer and the authoritative .02 MobSF row containing both G1 request/result schemas; never rewrite it. Implement both APK/device/journey/hardware paths and the acyclic per-artifact assessment-request plus raw-apksigner plus normalized-result to Android DSSE result to native-evidence producer chain for .45, retaining request/time-proof/result/redaction objects but not raw reports. Repair only Android scope; context/material loss reopens all dependent stages.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 1
Worker branch: codex/bgow-001-48-attempt-1
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 1
Assigned base: 2fad429db6d2aedc987d2d4dd7a57c05630eb46a
Candidate commit: 226986f7b22ea52ef2f3e9993151f1c5b6db89d0
Reviewed candidate: 226986f7b22ea52ef2f3e9993151f1c5b6db89d0
Review verdict: PASS
Verification result: PASS
Integration commit: 226986f7b22ea52ef2f3e9993151f1c5b6db89d0

Ten of the seventeen owner-lock fields are computed from real inputs and were
independently recomputed during review: the baseline and toolchains digests,
both domain-separated source trees, both native locks and the MobSF 4.5.1 row.
The offline lock validator, the two-artifact producer chain through assessment
request, apksigner report, normalized MobSF result, DSSE qualification result
and native evidence, and the byte-identical static-tool PASS ordering are all
executed. Sixteen enforcement points were each removed in isolation and each
turned a named regression red.

The remaining seven inputs cannot exist here: no Android SDK, adb, managed
device or hardware-backed Keystore, and no accepted BGOW-001.50 run context or
ANDROID toolchain row. AC#1 to AC#3 are therefore discharged through the
enforced unresolved-qualification state that canon defines for the sibling iOS
lock at profile line 7708. The state does something: while any row is
unresolved, physical install verification, release aggregation and any PASS
claim are rejected by name. No accepted owner lock is committed and no digest
is zero-filled, which BGOW-001.44 AC#13 requires.

Four review rounds each found the same defect family - a real mechanism whose
binding part was not binding - and each was repaired as a property. A trigger
named an unrelated executable, so every trigger was re-derived from its own
missing input. A trigger named an input rather than evidence, so a new
EXECUTION_EVIDENCE kind was introduced and a schema-valid fixture lock now
clears no execution row. Evidence was accepted unauthenticated, so authenticity
is verified against an authority established independently of the evidence; and
a regression that re-derived its own answer was replaced by one that fails when
the enforcement is deleted. Finally the verification path could only ever
refuse, so the positive path was implemented and executed: a receipt signed by a
configured authority verifies and resolves its row, a wrong key fails for a
signature reason rather than an algorithm one, and the shipped authority set
stays empty so the honest reason is RUNNER_RECEIPT_AUTHORITY_NOT_CONFIGURED.

Two canon defects are reported rather than worked around: no ANDROID row exists
in the accepted toolchains lock although AC#1 requires one, and canon fixes
ANDROID_VERIFIER to apps/verifier while that package is Node/TypeScript with no
Android sources and cannot produce an APK.
<!-- SECTION:SUMMARY:END -->
