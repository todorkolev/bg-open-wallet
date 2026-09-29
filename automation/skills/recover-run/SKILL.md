---
name: recover-run
description: Recover an interrupted BGOW implementation campaign in the main Codex or Claude session from committed Backlog.md and Git state.
---

# Recover the campaign

Use the **Recover** section of
[`manage-campaign`](../manage-campaign/SKILL.md). Reconstruct work only from the
campaign branch, Backlog.md checkpoints and actual commits. Never infer success
from chat, PID, session or worktree survival, and never accept a late result for
an older attempt. Repeat the semantic outstanding-plan review before dispatch
and repeat any interrupted independent candidate review before integration.
For an `In Progress` task, derive checkpoint `A` from the last commit that
changed its exact task path: after a crash campaign `HEAD` can be either `A` or
already-fast-forwarded candidate `C`.

## Recover a control-code/claim circularity

When a committed ledger transition is valid under the authorized policy but a
control-code defect rejects it before claim acquisition, delegate a minimal
forward repair in an isolated worktree based on that exact campaign HEAD.
Preserve the ledger, original candidates, summaries and checks. Do not fabricate
an erratum, remove dependencies, mark a human demo passed or demote accepted
engineering to make the old loader accept it.

Require focused lifecycle and refusal regressions, applicable automation checks
and fresh independent review of the exact repair commit. This explicit recovery
repairs the control implementation; it does not pretend to be an ordinary task
candidate with an activation checkpoint that the broken loader cannot create.
After confirming campaign HEAD is unchanged and no active attempt conflicts,
the manager may run the reviewed checkout's existing `automation/bin/swarm
manager-claim ... --repo <campaign-path>` with its private credentials. The
corrected loader validates the campaign's committed ledger while the existing
lease conflict and ownership rules still apply; no bypass flag is needed.
Only the manager acquires/checks the claim and fast-forwards the campaign to the
reviewed repair commit. Retain exact accepted-candidate evidence; do not rerun
unchanged candidates' gates just because the control code was repaired. Verify
the repaired current state, then continue the next eligible engineering task.
