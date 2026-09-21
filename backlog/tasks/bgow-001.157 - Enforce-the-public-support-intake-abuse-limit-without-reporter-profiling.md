---
id: BGOW-001.157
title: Enforce the public support-intake abuse limit without reporter profiling
status: Done
assignee:
  - claude-opus-5-high
created_date: '2026-09-20 20:17'
updated_date: '2026-09-21 11:37'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.41
references:
  - docs/components/adp-support.md
  - docs/requirements/wallet.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/cross-cutting.md
  - docs/architecture/capability-crosswalk.md
  - docs/architecture/release-profiles.md
modified_files:
  - adapters/support-reporting
parent_task_id: BGOW-001
type: task
ordinal: 157000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-80
Blocking decisions: none
Implement the component-local public support-intake abuse limit while preserving the existing generated wire contracts and BGOW-001.41 Done evidence. The limit may use an injected clock and coarse short-lived windows; it must not persist precise request timestamps, IP/UA/TLS fingerprints, stable reporter/case correlators, or a new service.
requirement_ids: WAL-024; DAT-003; SEC-001
acceptance_ids: ACC-023; ACC-029
component_ids: ADP-SUPPORT
journey_ids: J-13; J-27
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 At the existing intake entry point, an over-rate submission receives a distinct typed RATE_LIMITED-like refusal; existing replay, oversize, prohibited-content, hidden-attachment, wrong-profile/run, expired-handle, and real-endpoint refusals still fire on their own causal triggers.
- [x] #2 The limiter uses only an injected clock and coarse purpose-local window state; tests prove no precise timestamp, IP, user-agent, TLS fingerprint, stable case/reporter correlator, or cross-window identifier is persisted.
- [x] #3 The limiter's own state expires and resets after its shorter configured window; tests do not conflate that TTL with the component's existing 24-hour payload or 30-day metadata retention bounds.
- [x] #4 The deliberate-preview and selected-attachment authorization flow remains reachable and operable while the limit is active, including an accessible refusal/retry path.
- [x] #5 The seven BGOW-001.41 handoff states, one-time handle semantics, typed receipts, and payload-free audit remain behaviorally unchanged; causal regression tests cover them without AST/read-set or exact-field-count meta-tests.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Add the decision at the single existing intake entry point after accessible-preview authorization and before one-time handle creation. Reuse the existing typed refusal path, an injected clock, and the component's bounded state/cleanup mechanism. Keep the algorithm deliberately coarse and local; prove privacy and causal refusal/purge/accessibility behavior through meaningful tests.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 1
Worker branch: codex/bgow-001-157-attempt-1
Verification commands: make verify; git diff --check
Provider: Claude Opus 5, high effort, normal host authentication; Luna coordinates and the main manager owns acceptance and campaign mutations.
Assessment: dependency BGOW-001.41 is Done. Existing support intake has no abuse limiter; preserve its seven-stage pipeline, seven handoff states, one-time handles, generated wire contracts, and payload-free audit. Implement only the remaining component-local limiter/refusal and causal regression/privacy/retry tests in adapters/support-reporting; independently verify this assessment before relying on it. No new service, dependency, generator input, or canonical change is needed.
The pending Android package-ID correction does not affect this task. BGOW-001.82 is Blocked with no candidate. Preserve its branch at its checkpoint and all external evidence; the existing clean isolated physical worktree may be reused for this task after checking out the new assigned base on this task's branch. Never alter main or Git registration metadata from the worker; use container Git/build commands and the host provider's normal auth. No credential transfer is authorized.
Focused worker proofs must exercise causal assertions with compiling pass controls, including coarse window reset/expiry, absence of reporter-key partitioning, unchanged 24h/30d retention behavior, accessible retry of an unconsumed request key, and the existing refusal/handle/handoff behavior. Preserve prior coverage; do not add AST/read-set or exact-field-count tests or treat compile errors as refusal evidence. Choose the minimal implementation within the committed contract; the preparation report is advisory.
The manager runs the declared official gates once on the frozen candidate. Do not run the complete repository gate on the unchanged base or duplicate manager gates. Worker may run focused component and direct-consumer tests. One candidate commit with this checkpoint as its sole parent; main remains at that checkpoint through validation/review.
Progress-check deadline: five minutes without meaningful progress, handled by Luna; a quiet interval alone is not failure. Attempt wall deadline: 2026-09-21T12:00:00Z. Return a complete candidate/evidence packet or a real blocker; Luna maintains the same manager claim before lease expiry and reports only meaningful lifecycle outcomes.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Attempt: 1
Assigned base: 14f40f0527307b25e4ab7b7d009d03d7c6eb2a87
Candidate commit: 9cf804eb5277edc0eb15ae8347ae6e63054ca53d
Reviewed candidate: 9cf804eb5277edc0eb15ae8347ae6e63054ca53d
Review verdict: PASS
Verification result: PASS
Integration commit: 9cf804eb5277edc0eb15ae8347ae6e63054ca53d

Accepted the coarse purpose-local support intake limiter and local RATE_LIMITED refusal. All five acceptance criteria and three Definition of Done items are satisfied. The existing seven pipeline stages, seven handoff states, one-time handles, wire schemas, retention bounds and payload-free audit remain covered; preview/authorization and retry after logical window expiry remain usable without reporter profiling.

Manager scope validation and official make verify plus git diff --check passed on the exact candidate; evidence: container fa2385b377cb /home/vscode/bgow-scratch/evidence/BGOW-001.157/1/manager/official-gates.json. Full-gate log SHA-256 10f58221ae19aec68550e05590eafa99d95fc4cbc8e48a5e3f06fb6c21b85f96. Independent Opus 5/high technical/security review: /home/vscode/bgow-scratch/evidence/BGOW-001.157/1/bgow-157-candidate-review-a1/REVIEW.md, SHA-256 6dcf5c7d057d85130b738f0280b81665d0d497178ed244f224e35ebcc2ddcdba. Ten controls and representative compiling mutation/consumer probes independently passed; all worker proofs are retained at /home/vscode/bgow-scratch/evidence/bgow-001.157/attempt-1/claude-opus-5/.

Zero blocking findings; two non-blocking findings, neither repeated. R-1 disposition: the comment/worker wording that every refusal is free is too broad. Only RATE_LIMITED and pre-gateway refusals consume no budget; later pipeline refusals do consume it. This documented correction is accepted, with source-comment hygiene deferred to the next authorized edit of adapters/support-reporting; no behavior change is required. R-2 disposition: one coarse, unlinked window index is overwritten lazily at the next submission; logical expiry/reset is proven, active erasure of idle memory is not claimed. Keep this limitation with this acceptance evidence.

Official manager gates resolve the review's pending repository/Gradle checks. Concurrency is supported by atomic lock discipline inspection, not a stress-test claim; accessibility proof is confined to this adapter API; restart durability, reporter-specific fairness and DoS resistance are not claimed. The global unprofiled budget can be exhausted by any caller. No new successor scope requirement; preserve these bounds if adapters/support-reporting is changed later. Reviewer PASS is procedural and does not certify or approve production use.
<!-- SECTION:FINAL_SUMMARY:END -->
