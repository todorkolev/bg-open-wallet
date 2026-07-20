---
name: review-task
description: Independently review one exact BGOW candidate commit against its frozen task contract in a clean context and return PASS, REWORK, or BLOCKED; use after a manager records VERIFYING, never to repair the candidate.
---

# Review Task

## Workflow

1. Read `automation/roles/reviewer.md`; for an explicitly selected security
   review also read `automation/roles/security-reviewer.md`.
2. Verify the run/task/attempt IDs, exact base and candidate commits, ancestry,
   frozen snapshot digest and task-contract digest.
3. Review the actual diff and all affected consumers, not the worker summary.
4. Fail on changes outside owned paths, changes to backlog/frozen policy,
   secrets/PII, weakened tests or unverifiable generated output.
5. Re-run the manifest-owned commands from a clean worktree/context and inspect
   required negative, failure, security and compatibility behavior.
6. Check evidence is bound to the exact candidate and is durable or
   reproducibly regenerable.
7. Return exactly one structured verdict:
   - `PASS` when every applicable criterion is demonstrated;
   - `REWORK` with actionable, reproducible findings inside frozen scope;
   - `BLOCKED` with a precise class when scope/spec/environment cannot satisfy
     the contract.

Do not edit the candidate, task/run state or acceptance criteria. Do not turn a
local green check into a compliance or platform-assurance claim.
