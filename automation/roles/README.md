# Canonical agent roles

[Automation index](../README.md) · [Authority policy](../spec/roles-and-authority.md)

These provider-neutral role prompts are the only hand-maintained role text:

- [Manager](manager.md) — main session and single state writer; not generated
  as a spawnable subagent.
- [Worker](worker.md) — implements one frozen task.
- [Independent reviewer](reviewer.md) — reviews one exact candidate without
  modifying it.
- [Security reviewer](security-reviewer.md) — focused high-risk review.

Run `automation/bin/swarm render-agents` after editing a spawnable role. Never
edit the generated `.codex/agents/` or `.claude/agents/` copies.
