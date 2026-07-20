---
name: implement-task
description: Implement exactly one frozen BGOW backlog task in the manager-assigned branch/worktree and return a candidate commit; use only after dispatch by the active campaign manager, not for task selection or backlog mutation.
---

# Implement Task

## Workflow

1. Read `automation/roles/worker.md` and the immutable task envelope supplied
   by the manager.
2. Verify the exact run/task/attempt IDs, base commit, owned/forbidden paths,
   frozen snapshot digest, acceptance IDs and verification commands. Stop on
   mismatch.
3. For every referenced ID, load its `sources` locator from the bound snapshot,
   resolve the locator alias through `source_refs`, and inspect that exact Git
   object and anchor. Never infer a source path or substitute working-tree
   prose. For each task input represented by `baseline_artifacts`, require its
   exact path in that manifest, read it from `baseline_ref` and verify its
   recorded digest. A missing/duplicate locator, anchor or baseline artifact is
   a spec blocker.
4. Inspect affected code/contracts and existing tests. Do not reinterpret a
   missing requirement; return a spec blocker.
5. Make the smallest complete change within owned paths. Include positive,
   negative and failure-path tests required by the contract.
6. Run all applicable manifest-owned checks. Do not weaken, replace or edit a
   required oracle to obtain a pass.
7. Check the final diff for out-of-scope files, secrets, personal data,
   temporary bypasses and unpinned dependencies.
8. Create one reviewable candidate commit using Conventional Commits.
9. Return a structured result containing the IDs, base/candidate SHA, changed
   paths, commands and exit codes, evidence refs and any blocker. Ask only for
   `READY_FOR_REVIEW`; never claim accepted state.

Never edit `backlog/**`, the campaign branch, frozen specification/acceptance, generated
agent adapters or production credentials/data.
