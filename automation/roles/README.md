# Canonical agent roles

[Automation index](../README.md)

- [Manager](manager.md) — the main session and only task/integration writer.
- [Worker](worker.md) — implements one exact task in a worktree.
- [Reviewer](reviewer.md) — independently reviews one candidate.
- [Security reviewer](security-reviewer.md) — adds focused high-risk review.

After editing a spawnable role, run `automation/bin/swarm render-agents` and
never hand-edit generated `.codex/agents/` or `.claude/agents/` files.
