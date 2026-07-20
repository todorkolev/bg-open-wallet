# Canonical agent skills

[Automation index](../README.md) · [Roles](../roles/README.md)

The reusable provider-neutral procedures are:

- [`manage-campaign`](manage-campaign/SKILL.md)
- [`implement-task`](implement-task/SKILL.md)
- [`review-task`](review-task/SKILL.md)
- [`recover-run`](recover-run/SKILL.md)
- [`verify-completion`](verify-completion/SKILL.md)

Codex and Claude discover these same directories through repository-local
symlinks. Provider-specific UI metadata may exist under a skill's `agents/`
directory, but workflow semantics stay in `SKILL.md`.
