---
id: BGOW-001.31
title: 'Implement iOS wallet shell, secure domain core and distribution identity'
status: Done
assignee: []
created_date: '2026-07-22 09:11'
updated_date: '2026-08-25 09:51'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.03
  - BGOW-001.04
  - BGOW-001.05
  - BGOW-001.06
  - BGOW-001.22
references:
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/release-profiles.md
  - docs/architecture/security-and-privacy.md
  - docs/components/app-ios.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/governance/risks.md
  - docs/integrations/ext-device.md
  - docs/integrations/ext-distribution.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/cross-cutting.md
  - docs/requirements/wallet.md
modified_files:
  - apps/ios-wallet
  - scripts/build
  - scripts/release/evidence.py
  - scripts/release/SECURITY-EXIT.json
parent_task_id: BGOW-001
type: task
ordinal: 31000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-21
Blocking decisions: none

Outcome: implement APP-IOS foundation with isolated run-derived bundle identity, Keychain/Secure Enclave abstractions, local history/export and verified simulator/physical packaging policy.
requirement_ids: WAL-001; WAL-009; WAL-013–WAL-014; WAL-016; WAL-019–WAL-020; WAL-028; WAL-036; DAT-001; OPS-001; SEC-001
contract_ids: CTR-021; CTR-043
acceptance_ids: ACC-013; ACC-014; ACC-018; ACC-028–ACC-030; ACC-038; ACC-042–ACC-043; ACC-066
component_ids: APP-IOS
integration_ids: EXT-DEVICE; EXT-DISTRIBUTION
journey_ids: J-01; J-14; J-18; J-24
risk_ids: R-01; R-03; R-08; R-11; R-15; R-18
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Build a bilingual accessible SwiftUI project and portable Swift domain core with encrypted-store boundaries, backup/snapshot/screen/clipboard controls, payload-free telemetry and explicit synthetic profile labelling
- [x] #2 Implement Secure Enclave physical and manifest-selected synthetic opaque key adapters with fresh authorization, non-exportability through contract, NONE assurance for synthetic and no runtime fallback; Apple platform evidence is owned by the late qualification task
- [x] #3 Implement byte-compatible synthetic-history-export-v1 JWE/KDF/bounds plus streamed no-temp import/export and zero Files/share/cache/database residue for all outcomes
- [x] #4 Implement exact run-derived bundle/project configuration and deterministic simulator-app-tar/physical-IPA verification byte contracts with hostile archive fixtures; actual Xcode build, codesign, simctl and device evidence are deferred to the late qualified-runner task
- [x] #5 No official EU Digital Identity Wallet Trust Mark, certification information or live certification status link is rendered anywhere in the shell, and synthetic or self-asserted certification never authorizes rendering one; the certified-solution fixture that would enable it belongs to a separately approved promotion profile and is absent here
- [x] #6 The synthetic build bundles the exact transport root DER and evaluates server trust for the declared authorities through `SecTrustSetAnchorCertificates` with anchors-only true and an SSL host policy naming the requested authority, so no system anchor can satisfy those authorities. Installation of the run-scoped resolver and the OS-level trust lane stays owned by BGOW-001.54. An extra or wrong bundled anchor, anchors-only left false, a missing or mismatched host policy, evaluation succeeding through a system anchor, or any bypass of the evaluation result fails.
- [x] #7 Grade backup and restore, app-switcher and capture limits, default sync, platform indexing, clipboard and share, notification content, crash content and export outcomes, proving reauthenticated scoped encrypted export with no residue, biometric template, category and value invisibility, App Attest and DeviceCheck carrying no assurance claim, and non-synthetic rejection of debug or test entitlements and jailbroken devices; any residue, a visible biometric value, an assurance claim drawn from an attestation API, or acceptance on a debug, test or jailbroken build fails. This is the crash and export content boundary, distinct from the diagnostics SDK absence matrix owned by BGOW-001.44
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Attempt 1 completed the work and BLOCKED on two release-owned files — both legitimate

**Every part of the implementation is done and green**, uncommitted in the worktree:

- Swift 6.2.4 provisioned; foundation image deterministic
  (`sha256:501d35…1e36`); derived enumeration `swift_packages=apps/ios-wallet`; **zero external Swift
  dependencies**.
- All **seven AC tests pass under the sealed `--network none` gate**, each with a mutation probe that
  failed as intended followed by a restored 7/7 green run.
- SBOM carries `swift@6.2.4`; licence evidence carries `SWIFT / Apache-2.0`.
- `./scripts/build/run-target.sh verify`, `make verify-reproducibility`, `git diff --check`: all PASS.
- `xcodebuild`/`codesign`/`simctl` reported `UNAVAILABLE` — **no Apple-native evidence was
  fabricated**; that lane is BGOW-001.49's.

Only `make verify-build-foundation` fails, on two files outside the original scope. I verified both:

**1. `scripts/release/evidence.py:844`** hard-asserts exactly **five** image-licence rows:
```python
if len(rows) != 5:
    raise CanonicalError(f"expected five verified image licence rows, parsed {len(rows)}")
```
Swift correctly makes six. Update the literal to 6. **Keep it an exact literal** — deriving it from
the parsed set would make the assertion vacuous (same reasoning as the `OpsKeysTest` corpus count).
This is the expected maintenance whenever a toolchain is added, exactly as BGOW-001.74 updated the
sibling `verify-image-licenses.mjs`.

**2. `scripts/release/SECURITY-EXIT.json`** binds negative-fixture digests to build-tooling artefacts
the toolchain change invalidates. Recompute the affected `negative_case_id` digests to what the new
closure actually produces — **recompute, do not paste** — exactly as BGOW-001.74 did for this same
file. Do not weaken the fixtures; they must stay bound to real digests.

Both files are now in `modified_files` as **exact file paths** (not their directory), the minimum
that lets the completed work commit and the gate pass.

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Create the Swift/iOS project, portable secure domain/storage abstractions, exact shared history-export fixtures, release-manifest consumer, device-contract adapters and archive verifiers. Run Swift 6.2 portable logic, schema, archive and static project tests in Docker; defer actual Xcode, codesign, simctl and physical-device execution to the late iOS qualification task.
<!-- SECTION:PLAN:END -->


## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 2
Worker branch: codex/bgow-001-31-attempt-2
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 2
Assigned base: a9886565e1e6202dc40d71a8e4454d7b8be7e6dd
Candidate commit: b19f559fb707ce0138f527fc003ef956157e27f4
Reviewed candidate: b19f559fb707ce0138f527fc003ef956157e27f4
Review verdict: PASS
Verification result: PASS
Integration commit: b19f559fb707ce0138f527fc003ef956157e27f4
<!-- SECTION:SUMMARY:END -->
