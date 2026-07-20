@AGENTS.md

## Claude Code adapter

- Project subagents under `.claude/agents/` are generated from
  `automation/roles/`.
- Project skills under `.claude/skills/` point to the canonical skills under
  `automation/skills/`.
- The main Claude session may act as manager only after the R0 activation lock
  is replaced by a reviewed implementation and a run is explicitly activated;
  do not delegate the manager role to a subagent.
