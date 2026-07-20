---
name: implement-task
description: Implement exactly one frozen BGOW backlog task in the manager-assigned branch/worktree and return a candidate commit; use only after dispatch by the active campaign manager, not for task selection or backlog mutation.
---

# Implement Task

## Workflow

1. Read `automation/roles/worker.md` and the immutable task envelope supplied
   by the manager.
2. Verify the exact run/task/attempt IDs, base commit, owned/forbidden paths,
   frozen refs, acceptance IDs and verification commands. Stop on mismatch.
3. Inspect affected code/contracts and existing tests. Do not reinterpret a
   missing requirement; return a spec blocker.
4. Make the smallest complete change within owned paths. Include positive,
   negative and failure-path tests required by the contract.
5. Run all applicable manifest-owned checks. Do not weaken, replace or edit a
   required oracle to obtain a pass.
6. Check the final diff for out-of-scope files, secrets, personal data,
   temporary bypasses and unpinned dependencies.
7. Create one reviewable candidate commit using Conventional Commits.
8. Return a structured result containing the IDs, base/candidate SHA, changed
   paths, commands and exit codes, evidence refs and any blocker. Ask only for
   `READY_FOR_REVIEW`; never claim accepted state.

Never edit `backlog/**`, the campaign branch, frozen docs/acceptance, generated
agent adapters or production credentials/data.
