---
id: BGOW-001.165
title: Fail pre-work on unavailable pinned source and Backlog CLI
status: In Progress
assignee:
  - '@bgow165_native_impl'
created_date: '2026-09-29 09:41'
updated_date: '2026-09-29 11:21'
labels:
  - controlled-change
  - automation
milestone: m-0
dependencies:
  - BGOW-001.02
  - BGOW-001.164
references:
  - baseline/versions.lock
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - .devcontainer/README.md
modified_files:
  - automation/preflight.py
  - automation/tests/test_preflight.py
parent_task_id: BGOW-001
priority: high
type: chore
ordinal: 165000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none
Outcome: the existing task-bound pre-work receipt confirms that the two pinned source gitlinks consumed by the current documentation gate are materialized at the exact commits recorded by checkpoint A, and that the worker checkout's Backlog CLI resolves locally at the pinned version 1.48.0. Missing or mismatched inputs fail before the existing doctor and any chained generation or build; the check does not provision or alter inputs.
requirement_ids: GOV-002; SUP-001
acceptance_ids: ACC-035

Observed in BGOW-001.130 attempt 7: pre-work reported ready at 02:01:28 UTC; verify-docs then rejected two unmaterialized pinned gitlinks at 02:14:23 UTC and verify-automation rejected the missing worktree-local Backlog CLI 1.48.0 at 02:20:12 UTC. Both refusals preceded product build.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The task-bound pre-work receipt verifies these exact source gitlinks in the assigned worker checkout: upstream/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications and upstream/eu-digital-identity-wallet/eudi-doc-attestation-rulebooks-catalog. Each must be materialized at the commit recorded by its mode-160000 entry at A. Missing, uninitialized, non-gitlink or mismatched checkouts return an explicit blocker naming the path; unrelated root submodules are not required.
- [ ] #2 The same receipt verifies that automation/bin/backlog in the assigned worker checkout resolves to the checkout-local Backlog CLI and that --version returns exactly 1.48.0. A missing wrapper/binary, non-zero invocation or different version fails closed with an explicit blocker; no global CLI fallback is accepted.
- [ ] #3 Both checks run before make dev-doctor or any chained generation/build. A rejected receipt does not invoke the doctor or the caller's expensive-operation sentinel, and the preflight never initializes/fetches submodules, installs dependencies or changes pins.
- [ ] #4 Focused positive and causal-negative tests demonstrate a valid receipt and failures for each absent/uninitialized/wrong-pin source checkout and for a missing or wrong-version local CLI; every negative case proves the doctor sentinel was not reached.
- [ ] #5 The existing single pre-work flow, generic plan/dispatch and pre-candidate behavior, required automation gate and fresh independent exact-C review remain in force; no additional service, monitor or full-suite gate is introduced.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
- [ ] #4 Focused receipt controls and their exact inputs/results are recorded with the candidate evidence.
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Keep the existing task-bound pre-work receipt as the single readiness control. It establishes that the two named pinned source checkouts and the worker-local pinned Backlog CLI are usable at the exact assigned checkpoint before the doctor runs; missing or inconsistent inputs make the receipt fail with an actionable blocker. Demonstrate accepted and causal rejected cases in the existing focused fixture, including that rejected cases stop before the doctor sentinel. Do not initialize, fetch or install prerequisites from the check; do not broaden the required submodule set or change the other preflight phases. Preserve make verify-automation, git diff --check, the ordinary candidate lifecycle and fresh exact-C independent review.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt 1 candidate C1 e97891192c3e706744f18ec77e2653fa9591f251 was REWORK for sparse-checkout source readability; C2 closed that finding. Review evidence: /home/user/bgow-scratch/evidence/BGOW-001.165/1/bgow165-exact-c-review/review-summary.md.
Attempt 2 candidate C2 5e23b4c000f76c44ac5a0754440a78b1d58b2317 was REWORK for malformed local CLI version output. Review summary: /home/user/bgow-scratch/evidence/BGOW-001.165/2/bgow165-exact-c2-review/review-summary.md (SHA-256 49868cd3ff86163b84d88aa95cef7432544c88245268813fc81d499280131e95). Blocking: exit-0 CLI stdout byte FF raises UnicodeDecodeError before JSON blocker; doctor and caller sentinel remain absent. C1 findings are closed.
Attempt: 3
Worker identity: /root/bgow165_native_impl (native Codex gpt-6-sol max)
Worker branch: codex/bgow-001.165-attempt-3
Verification commands: focused preflight tests; make verify-automation; git diff --check
CRCP Phase A: TRIGGERED
CRCP Phase A locator: /home/user/bgow-scratch/evidence/BGOW-001.165/3/bgow165-rework-research/CRCP-PHASE-A.md
CRCP Phase A SHA-256: 793a13cc308d9f176a6dc4ea097d27f5c4f0f684c2d1460a4f1972aac8f262e5
Rework scope: catch UnicodeDecodeError at the local Backlog --version check and return existing LOCAL_BACKLOG_CLI_MISSING_OR_WRONG_VERSION blocker; add a same-fixture valid control and causal invalid-UTF8 negative proving JSON refusal before doctor/sentinel. Preserve all C2 controls and Phase B no-provisioning rationale.
<!-- SECTION:NOTES:END -->
