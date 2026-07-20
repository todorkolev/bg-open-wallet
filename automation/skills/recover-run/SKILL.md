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
