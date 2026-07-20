@AGENTS.md

## Claude Code adapter

- The main Claude session follows `automation/skills/manage-campaign/SKILL.md`
  when the user explicitly starts or resumes the full implementation.
- Spawnable project agents under `.claude/agents/` are generated from
  `automation/roles/`; project skills under `.claude/skills/` point to
  `automation/skills/`.
- Keep the manager role in the main session. Use native Claude agents for
  bounded worker and reviewer tasks only.
