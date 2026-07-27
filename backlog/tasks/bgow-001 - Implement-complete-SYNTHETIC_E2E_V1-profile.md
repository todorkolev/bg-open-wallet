---
id: BGOW-001
title: Implement complete SYNTHETIC_E2E_V1 profile
status: In Progress
assignee: []
created_date: '2026-07-22 08:56'
updated_date: '2026-07-27 22:24'
labels:
  - campaign
milestone: m-0
dependencies: []
type: feature
ordinal: 1000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Deliver every active synthetic capability, every required disabled/no-route gate, the integrated release candidate, canonical evidence binding and final specialist review.

Blocking decisions: none
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Every planned non-campaign task is independently reviewed, verified, integrated and Done
- [ ] #2 The exact current documentation and baseline have zero unimplemented SYNTHETIC_E2E_V1 obligations
- [ ] #3 The integrated Docker end-to-end suite, release evidence and final completion review pass without production or compliance overclaim
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Manage the exact reviewed task graph serially. For each task, commit its activation checkpoint, implement one candidate in an isolated branch/worktree, verify and obtain an independent exact-commit review, fast-forward only PASS candidates, record a task-only Done checkpoint, and push the completed functionality. Finish with RC, INDEX, FINAL, a fresh whole-system completion review and the repository completion gate.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Coverage audit of ACC-001 to ACC-070 against the acceptance criteria of all tasks, not against declared identifiers. Declaring an identifier is traceability; only an acceptance criterion whose content carries the obligation is coverage. Six tasks declare the whole range as blanket traceability, so declaration counts are not evidence.

Every identifier is declared by at least one task. The gaps are in delivery.

Unowned, needing a home:
- ACC-021 Trust Mark negative gate. The strings Trust Mark and trust mark occur in no task file at all. Declared only by the two wallet-shell tasks whose criteria never touch UI or certification claims. Natural home is the wallet-shell pair that already owns explicit synthetic profile labelling.
- ACC-027 pseudonym fixture. The word appears once in the backlog, in a different sense. The verifier task enumerates the disabled routes it proves absent and pseudonym is not among them. Natural home is that enumeration plus the no-substitute negative in the presentation pair.
- ACC-029 accessibility. No task file contains TalkBack, VoiceOver, NVDA, WCAG, EN 301, reflow or contrast. What exists is a pinned axe-core browser check and the adjective bilingual accessible. The eight-flow, two-language, four-assistive-lane matrix with native Android and iOS gates has no home and spans web and both mobile platforms, so it plausibly needs its own task.

Partial, ranked by the size of the missing part: ACC-044 the revocation notice adapter, whose component ADP-NOTIF is claimed by no implementation task; ACC-041 the GOV-003 repository dossiers for the active components, which also carries the missing abuse-case clause of ACC-035 and the TOE clause of ACC-026; ACC-068 rights and account closure routes; ACC-066 mobile OS boundary fixtures for default sync, platform indexing, notification content, crash and biometric invisibility; ACC-067 disclosure choice integrity including non-preselection, deny parity and policy-digest-only receipts; the shared mobile diagnostics absence clause of ACC-065 and ACC-042; ACC-028 history export re-authentication and user deletion; ACC-045 the Article 17 preview and deletion-request logging; ACC-018 local-history contract fields; ACC-038 iOS Secure Enclave device evidence, which one task defers to another that never picks it up; ACC-062 the synthetic processing manifest register; ACC-043 transactional schema migration on upgrade; ACC-039 the negative that presentation use of WIA or KA fails; ACC-024 embedded disclosure policy resolver absence; ACC-026 justified SBOM exceptions.

Unsure rather than unowned: ACC-010 and ACC-034. Both canonical rows describe an executable matrix against a capability the active profile removes, and no task states the matrix is deferred, so absence may be the intended delivery or a real hole. Settle before completion rather than assuming.

Already closed: ACC-036 now has an owning task; ACC-063 remains unowned and is the observer-collusion matrix that SEC-001-C01 needs, which is why that control cannot be discharged at G2.

This audit is recorded here rather than repaired immediately because the campaign holds its head at the active checkpoint while a candidate is validated. Repair proceeds in batches between integrations, and completion cannot be reported while any item above is open.
<!-- SECTION:NOTES:END -->
