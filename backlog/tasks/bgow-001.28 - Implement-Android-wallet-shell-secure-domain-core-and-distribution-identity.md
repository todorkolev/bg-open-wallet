---
id: BGOW-001.28
title: 'Implement Android wallet shell, secure domain core and distribution identity'
status: Done
assignee: []
created_date: '2026-07-22 09:11'
updated_date: '2026-08-22 19:21'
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
- [x] #1 Build a bilingual accessible Android shell with encrypted device-local stores, no-backup/screenshot/clipboard controls, payload-free telemetry and explicit synthetic profile labelling
- [x] #2 Implement physical hardware-backed and manifest-selected synthetic opaque key adapters with fresh authorization, non-exportability through contract, NONE assurance for synthetic and no runtime fallback; platform hardware evidence is owned by the late qualification task
- [x] #3 Implement exact synthetic-history-export-v1 JWE, KDF fixture, bounded streaming import/export and zero temp/share/cache/WAL residue for success, cancellation and every failure
- [x] #4 Produce the exact run-derived application ID and signed APK policy consumer under Docker/KVM Android-emulator verification; cross-run upgrade, wrong signer/digest/template, stale/blocked/below-minimum and store/self-update paths reject
- [x] #5 No official EU Digital Identity Wallet Trust Mark, certification information or live certification status link is rendered anywhere in the shell, and synthetic or self-asserted certification never authorizes rendering one; the certified-solution fixture that would enable it belongs to a separately approved promotion profile and is absent here
- [x] #6 The synthetic build generates a network security configuration containing only the exact transport root DER for the exact declared authority domains, applied to the synthetic application ID and rejected outside it, with no cleartext permission, no additional or system anchor for those domains and no user-added anchor trust. Installation of the run-scoped resolver and the OS-level trust lane stays owned by BGOW-001.54 and the physical managed-device lane by BGOW-001.48. An extra or wrong anchor, a wider domain scope, a config accepted under another application ID, or any debug or user-store override for the declared domains fails.
- [x] #7 Grade backup and restore, app-switcher and capture limits, default sync, platform indexing, clipboard and share, notification content, crash content and export outcomes, proving reauthenticated scoped encrypted export with no residue, biometric template, category and value invisibility, Play Integrity carrying no assurance claim, and non-synthetic rejection of debug or test builds and rooted devices; any residue, a visible biometric value, an assurance claim drawn from an attestation API, or acceptance on a debug, test or rooted build fails. This is the crash and export content boundary, distinct from the diagnostics SDK absence matrix owned by BGOW-001.44
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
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

## Attempt 1 FAILED review — the production core is sound; three tests cannot fail

Attempt 1 delivered a correct-shaped portable Kotlin domain core: registered as `:app-and` with a
plain relative `projectDir`, **zero external coordinates** (compiled against the build image's own
Gradle lib and `kotlin-stdlib` with `-Werror`), and no change to `gradle/libs.versions.toml` or
`gradle/verification-metadata.xml`. All three declared gates passed, including
`make verify-build-foundation`. The reviewer marked 16 of 19 items PASS.

Accepted outright: the JWE structure and limits, password rules, header canonicalisation, scope
input, the mandatory pre-password validation order with no filesystem or temp API, the 32-nybble
application ID, every distribution rejection path, and the AC2 key adapters with `AssuranceClaim.
NONE` explicitly asserted. **The KDF salt is genuinely constructed** at `HistoryExport.kt:185` from
ASCII `alg ‖ 0x00 ‖ p2s`, and a `0x01` delimiter mutation failed the canonical salt assertion —
that is the standard the other three must reach.

The reviewer re-ran mutations rather than accepting the reported count, and **three stayed green**.
The worker's "18 mutations all red" was true of the 18 it chose; these are three it did not.

### Finding A (BLOCKING) — AC5 is a token denylist, not a closed allowlist

`AndroidWalletTest.kt:171` scans rendered surfaces for the tokens `trust mark`, `certification`,
Bulgarian `сертифик` and HTTP(S). Changing the shell title at `Shell.kt:55` to
**`EU Digital Identity Wallet Mark`** left **all 18 regressions green** — it contains none of those
tokens while being exactly the thing AC5 forbids.

A denylist over a rendering surface cannot converge; this is the campaign's most repeated
structural lesson and the dispatch named it explicitly. **Admit exactly the strings and surfaces
canon permits and reject everything else by construction**, so a newly added surface cannot
introduce a mark by omission.

### Finding B (BLOCKING) — AC6's oracle imports the implementation

The test derives its expected domain set **from the production constant**. Replacing canonical
`wallet.bg-open-wallet.test` with `wrong.bg-open-wallet.test` at `NetworkSecurity.kt:26` left all
18 regressions green, because both sides of the comparison moved together.

This is exactly the defect that cost BGOW-001.08 two attempts, where the C2SP fixture computed its
expected key IDs with the production helper. **The expected 24-domain set and the transport root
DER must come from canon** — the baseline profile — or from an independent literal, never from the
code under test. Prove it by corrupting the production constant and showing the test goes red.

### Finding C (BLOCKING) — AC7 proves residue rejection only for success

`MobileBoundary.kt:68`: narrowing residue rejection to `SUCCESS` only — thereby **permitting
residue after cancellation and failure** — left all 18 regressions green. Cancellation and failure
are exercised only as clean positive observations; their residue negatives are never asserted.

AC7 requires zero residue for **success, cancellation and every failure**. Assert the rejection on
each outcome, not the happy path plus two smoke checks.

### The through-line

All three are the same defect: **a test that cannot fail for the reason its name claims.** The
production logic is right in each case; the evidence does not bind it. A mutation suite proves only
the mutations it contains, so self-selected mutations systematically miss what the author did not
think of.

## Attempt 2 FAILED review — AC5 closed properly; AC6 and AC7 repeat, one defect in two forms

Attempt 2 was an evidence-only repair: the only production-visible difference from attempt 1 is
`AndroidWalletTest.kt`. **AC5 is now genuinely closed** — the reviewer changed the title to
`EU Digital Identity Wallet Mark` *and* added a new rendered `TRUST_MARK` surface, and both failed
the full-render equality. That is the allowlist inversion done correctly.

Everything else re-verified: `:app-and` registration, zero external coordinates, untouched catalog
and verification metadata, the independently recomputed constructed salt
(`bb450600eef5dab9fd561d6ee79d8dd2`, with `0x00 → 0x01` reddening it), JWE structure and limits,
and the password rules.

Two blocking findings remain, and **they are the same defect in two forms**.

### Finding A (BLOCKING) — AC6 checks containment where canon requires equality

The 24-authority literal is correct: it matches `onboarding-synthetic-v1.yaml:83` exactly,
including order, and the fixture SHA recomputes independently. The required domain mutation and an
authority-order swap both redden.

But adding `<domain includeSubdomains="false">extra.bg-open-wallet.test</domain>` to **both**
production XML builders at `NetworkSecurity.kt:60` left **all 18 regressions green**.
`AndroidWalletTest.kt:216-227` proves the model list equals canon and that every expected XML
domain **occurs** — it never proves the XML domain set contains **nothing else**. AC6 explicitly
rejects an extra domain.

**Assert set equality on the emitted XML domains, not containment.**

### Finding B (BLOCKING) — AC7's oracle derives its own completeness from production

Restricting residue rejection to `SUCCESS` reddens, and a failure-only bypass reddens, so the
assertions themselves are live. But **deleting `FAILURE` from `ExportOutcome`
(`MobileBoundary.kt:4`) left all 18 regressions green**, including both tests whose names promise
failure coverage. The loops at `AndroidWalletTest.kt:249` derive their required case inventory from
production `ExportOutcome.entries`, so removing a case removes it from the oracle.

**Enumerate the required outcomes as an independent literal in the test, and separately assert that
production's enum equals that literal.** Hardcoding the list alone is not enough — without the
equality assertion, *adding* an outcome to production would go unchecked instead.

### The unifying rule, which is sharper than what the dispatch said

Attempt 1's AC6 imported an expected **value** from production. Attempt 2's AC7 imports the **set
of cases** from production. Both are the same failure:

> **An oracle must not derive its own completeness from the implementation** — neither the expected
> values nor the inventory of cases it checks. Whenever a test iterates something production
> defines, deleting an element silently shrinks the test.

The dispatch told the worker not to import expected values. It did not say the enumeration counts
too. It does.

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Create the Kotlin/Compose Android project, secure domain/storage abstractions, exact history export codec, release-manifest consumer and both device-contract adapters. Run JVM, Robolectric, static and KVM Android-emulator tests in Docker; defer managed physical-device hardware evidence to the late Android qualification task.
<!-- SECTION:PLAN:END -->



## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 3
Worker branch: codex/bgow-001-28-attempt-3
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 3
Assigned base: 31f18a70f29f413d5723b27e1766cc2f0b440692
Candidate commit: 0bd0e19250734a7b75cc754fd8de90f07f8fbf9d
Reviewed candidate: 0bd0e19250734a7b75cc754fd8de90f07f8fbf9d
Review verdict: PASS
Verification result: PASS
Integration commit: 0bd0e19250734a7b75cc754fd8de90f07f8fbf9d
<!-- SECTION:SUMMARY:END -->
