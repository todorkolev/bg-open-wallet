---
id: BGOW-001.53
title: Implement the bilingual critical-flow accessibility suite
status: Done
assignee: []
created_date: '2026-07-27 22:33'
updated_date: '2026-08-31 16:10'
labels:
  - feature
  - implementation
  - integration
milestone: m-0
dependencies:
  - BGOW-001.27
  - BGOW-001.28
  - BGOW-001.30
  - BGOW-001.31
  - BGOW-001.33
  - BGOW-001.40
  - BGOW-001.74
  - BGOW-001.77
references:
  - docs/architecture/capabilities.md
  - docs/components/app-and.md
  - docs/components/app-ios.md
  - docs/components/app-verifier.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/wallet.md
modified_files:
  - integration/accessibility
  - settings.gradle.kts
parent_task_id: BGOW-001
ordinal: 53000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-20
Blocking decisions: none

Outcome: deliver the synthetic-accessibility-v1 suite that WAL-014 requires and ACC-029 is accepted through, covering the eight critical flows in Bulgarian and English across the web, Android and iOS lanes with their assistive-technology gates, making no legal-conformance or human-subject claim.
requirement_ids: WAL-014
acceptance_ids: ACC-029
delivery_gate_ids: DOR-001-DOR-012; DOD-001-DOD-011
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 All eight critical flows complete in Bulgarian and English: unit activation, PID issuance and activation, online authorization, proximity authorization, lost-unit replacement, self-care recovery, synthetic signing and validation, and rights and support hand-off
- [x] #2 The four assistive lanes pass for the flows each covers: Android TalkBack, iOS VoiceOver, NVDA with Firefox and VoiceOver with Safari; a lane whose assistive technology cannot execute in this environment is recorded as a machine-enforced deferral naming its producing task and its missing input rather than recorded as a pass, with the Android lane owned by BGOW-001.48 and the iOS lanes by BGOW-001.49
- [x] #3 The web gate passes with the exact axe-core version and integrity from the task-local package-lock.json entry accepted by BGOW-001.27, together with keyboard-only operation, 320 CSS pixel reflow, 200 percent zoom and contrast of at least 4.5 to 1 for normal text and 3 to 1 for large text
- [x] #4 The native gates pass: Android Compose semantics with Espresso accessibility checks, and iOS XCTest and XCUITest accessibility audit; the deterministic accessibility semantics of both native cores are evaluated here by real execution over the shipped Android and iOS shells, while Android SDK instrumentation and iOS XCUITest evidence are deferred to the late qualified-runner tasks BGOW-001.48 and BGOW-001.49 and recorded as machine-enforced deferrals naming their missing inputs
- [x] #5 Focus order, accessible name, state and error, dynamic text, timeout behaviour and the absence of colour-only cues are deterministic acceptance conditions rather than advisory findings, evaluated under EN 301 549 V3.2.1 with the stricter WCAG 2.2 Level AA project overlay
- [x] #6 The recorded evidence makes no legal-conformance claim and no human-subject or pilot claim
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Deliver the synthetic-accessibility-v1 suite that WAL-014 requires and that ACC-029 is the accepted route to. The suite is cross-cutting by nature: the eight critical flows span the web verifier surface, the Android shell and the iOS shell, so it lives in its own integration path and exercises the applications the platform tasks build rather than reimplementing any of them.

Outcome 1 - the matrix is the requirement. Each of the eight named flows is exercised in both Bulgarian and English, and a flow missing in one language is a failure rather than an omission. Coverage is reported per flow, per language and per lane so a gap is visible instead of implied.

Outcome 2 - assistive lanes are executed, not asserted. Each lane runs against the surface it applies to and produces a recorded result. A lane that cannot run in this environment is reported as such with the reason; it is not silently dropped and it is not recorded as a pass.

Outcome 3 - the conditions WAL-014 names as deterministic acceptance are evaluated as pass or fail rather than reported as advisory findings: focus order, accessible name, state and error, dynamic text, timeout behaviour and the absence of colour-only cues. An automated scan alone does not discharge them.

Outcome 4 - the web gate uses the exact axe-core version and integrity already accepted by the verifier task's task-local lock rather than a newly chosen one, so the two lanes cannot drift apart, and it adds nothing to any locked dependency closure beyond that entry.

Outcome 5 - the claim boundary is part of the evidence. The recorded result states that it is neither a legal-conformance claim nor a human-subject or pilot claim, and no external audit result is folded into it.

Excluded: no change to the applications themselves beyond what the suite needs to observe them; no documentation, baseline, automation, backlog, .gitmodules or upstream change; no production endpoint or credential; no new Compose file and no file under packages/ that the component registry classifies as a native lock.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 1
Worker branch: codex/bgow-001-53-attempt-1
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 1
Assigned base: ff32c5adff2fb4077a922460a71671b776fc0549
Candidate commit: 837ed3097eb868d1a427064a69fe04adb3f618f7
Reviewed candidate: 837ed3097eb868d1a427064a69fe04adb3f618f7
Review verdict: PASS
Verification result: PASS
Integration commit: 837ed3097eb868d1a427064a69fe04adb3f618f7

The suite evaluates the eight canonical flows in Bulgarian and English. The web
lane launches the sealed Chrome build over CDP against the real self-care and
verifier applications and measures keyboard-only operation, 320 CSS pixel
reflow, 200 percent zoom and computed contrast; axe comes from the pinned
offline archive with its integrity checked against the root lock, because the
Gradle lane runs before npm install on a fresh tmpfs. The Android and iOS shells
are evaluated by real execution of their shipped accessibility semantics.

AC#2 and AC#4 were amended in the checkpoint to name a deferral, following the
accepted BGOW-001.31 precedent. The four assistive technologies and the Android
and iOS instrumentation gates cannot execute in a sealed offline environment
with no Android SDK and no XCUITest, and canon routes device targets to a
qualified runner; ACC-029 and WAL-014 are unchanged. The deferral is a mechanism
rather than a sentence: six typed rows are parsed, every producing task must
resolve to a real task file, an empty cell fails, and each row names the
executable whose appearance invalidates it. Independent review confirmed the
guards fail closed under mutation and that the suite does not present the iOS
core execution as an XCUITest audit.

Eleven named mutation proofs, each with a distinct reason, were independently
reproduced. Removing a single locale row fails closed, so coverage cannot be
quietly narrowed. The sealed gate ran 126 actionable tasks, up from 121, which
is how the three new lanes are shown to execute rather than merely exist.
<!-- SECTION:SUMMARY:END -->
