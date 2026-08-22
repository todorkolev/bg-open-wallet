---
id: BGOW-001.28
title: 'Implement Android wallet shell, secure domain core and distribution identity'
status: In Progress
assignee: []
created_date: '2026-07-22 09:11'
updated_date: '2026-08-22 15:18'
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
  - docs/components/app-and.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/governance/risks.md
  - docs/integrations/ext-device.md
  - docs/integrations/ext-distribution.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/cross-cutting.md
  - docs/requirements/wallet.md
modified_files:
  - apps/android-wallet
  - settings.gradle.kts
  - gradle/libs.versions.toml
  - gradle/verification-metadata.xml
parent_task_id: BGOW-001
type: task
ordinal: 28000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-20
Blocking decisions: none

Outcome: implement APP-AND foundation with isolated synthetic application identity, secure key/storage facades, local history/export and release-policy enforcement.
requirement_ids: WAL-001; WAL-009; WAL-013–WAL-014; WAL-016; WAL-019–WAL-020; WAL-028; WAL-036; DAT-001; OPS-001; SEC-001
contract_ids: CTR-021; CTR-043
acceptance_ids: ACC-013; ACC-014; ACC-018; ACC-028–ACC-030; ACC-038; ACC-042–ACC-043; ACC-066
component_ids: APP-AND
integration_ids: EXT-DEVICE; EXT-DISTRIBUTION
journey_ids: J-01; J-14; J-18; J-24
risk_ids: R-01; R-03; R-08; R-11; R-15; R-18
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Build a bilingual accessible Android shell with encrypted device-local stores, no-backup/screenshot/clipboard controls, payload-free telemetry and explicit synthetic profile labelling
- [ ] #2 Implement physical hardware-backed and manifest-selected synthetic opaque key adapters with fresh authorization, non-exportability through contract, NONE assurance for synthetic and no runtime fallback; platform hardware evidence is owned by the late qualification task
- [ ] #3 Implement exact synthetic-history-export-v1 JWE, KDF fixture, bounded streaming import/export and zero temp/share/cache/WAL residue for success, cancellation and every failure
- [ ] #4 Produce the exact run-derived application ID and signed APK policy consumer under Docker/KVM Android-emulator verification; cross-run upgrade, wrong signer/digest/template, stale/blocked/below-minimum and store/self-update paths reject
- [ ] #5 No official EU Digital Identity Wallet Trust Mark, certification information or live certification status link is rendered anywhere in the shell, and synthetic or self-asserted certification never authorizes rendering one; the certified-solution fixture that would enable it belongs to a separately approved promotion profile and is absent here
- [ ] #6 The synthetic build generates a network security configuration containing only the exact transport root DER for the exact declared authority domains, applied to the synthetic application ID and rejected outside it, with no cleartext permission, no additional or system anchor for those domains and no user-added anchor trust. Installation of the run-scoped resolver and the OS-level trust lane stays owned by BGOW-001.54 and the physical managed-device lane by BGOW-001.48. An extra or wrong anchor, a wider domain scope, a config accepted under another application ID, or any debug or user-store override for the declared domains fails.
- [ ] #7 Grade backup and restore, app-switcher and capture limits, default sync, platform indexing, clipboard and share, notification content, crash content and export outcomes, proving reauthenticated scoped encrypted export with no residue, biometric template, category and value invisibility, Play Integrity carrying no assurance claim, and non-synthetic rejection of debug or test builds and rooted devices; any residue, a visible biometric value, an assurance claim drawn from an attestation API, or acceptance on a debug, test or rooted build fails. This is the crash and export content boundary, distinct from the diagnostics SDK absence matrix owned by BGOW-001.44
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->


## Manager scoping notes, settled before dispatch

**Build wiring is missing from the declared paths.** `apps/android-wallet` does
not exist. A new module must register in the root build and pin any dependency,
so `modified_files` is widened to include `settings.gradle.kts`,
`gradle/libs.versions.toml` and `gradle/verification-metadata.xml`. This omission
has now appeared on three consecutive new-component tasks — BGOW-001.16, BGOW-001.25
and here — so check it on BGOW-001.31 (iOS wallet shell) too.

**There is no Android compilation lane in the sealed build, and one open
question follows.** `scripts/build/` contains a `mobile-static-assessment` lane
built on a pinned MobSF image, with `mobsf-offline-assess.py` and JCS-pinned
command, config and policy contracts, plus `generate-mobile-static-inputs.py`.
That is *static assessment of an artefact*, not a compiler. Nothing in
`scripts/build/` or the Makefile provisions an Android SDK.

Canon nevertheless requires an exact synthetic-signed APK verified, installed and
upgraded by `adb` with `.test` manifest policy
(`docs/architecture/implementation-technology-stack.md:1707`, the APP-AND row),
and CTR-002 requires app-link verification through
`adb shell pm verify-app-links`.

**The question to settle before writing code:** what does this task actually owe
inside the sealed offline gate? Three readings are possible and canon must
decide, not the implementer:

1. The component is source plus manifests and policy, and the sealed gate proves
   only what MobSF's static assessment can prove over a supplied artefact.
2. The gate is expected to build the APK, in which case an Android SDK lane is
   missing from the build image — a repository gap of the same kind as the three
   recorded canon gaps, and it must be reported rather than worked around.
3. The APK is produced outside the sealed gate by the manager's physical lane, and
   this task owes the source, the signing inputs and the assessment wiring only.

Whoever takes this task must answer that from canon first and cite the lines,
exactly as BGOW-001.25 attempt 11 was required to settle its three questions
before implementing. If canon does not decide, report the gap.

**The upstream reference is populated and canon calls this a fork.**
`docs/architecture/implementation-technology-stack.md:1707` says "fork на EUDI
Android UI + EUDI Android wallet/rQES dependencies". Read, read-only, in the MAIN
tree — absent from worker worktrees:
`upstream/eu-digital-identity-wallet/eudi-app-android-wallet-ui/`,
`eudi-lib-android-wallet-core/`, `eudi-lib-android-wallet-document-manager/`,
`eudi-lib-android-iso18013-data-transfer/`, `eudi-lib-android-rqes-core/`,
`eudi-lib-android-rqes-ui/`. Member-state implementations of the same app exist
under `upstream/member-states/` for Sweden, Latvia, Greece and Italy. Canon wins
where any of them disagree.

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Create the Kotlin/Compose Android project, secure domain/storage abstractions, exact history export codec, release-manifest consumer and both device-contract adapters. Run JVM, Robolectric, static and KVM Android-emulator tests in Docker; defer managed physical-device hardware evidence to the late Android qualification task.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 1
Worker branch: codex/bgow-001-28-attempt-1
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
<!-- SECTION:SUMMARY:END -->
