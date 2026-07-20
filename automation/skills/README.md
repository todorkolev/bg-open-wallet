# Canonical agent skills

[Automation index](../README.md) · [Roles](../roles/README.md)

The three primary provider-neutral procedures are:

- [`manage-campaign`](manage-campaign/SKILL.md)
- [`implement-task`](implement-task/SKILL.md)
- [`review-task`](review-task/SKILL.md)

Recovery and final closure are phases of `manage-campaign`. The old
[`recover-run`](recover-run/SKILL.md) and
[`verify-completion`](verify-completion/SKILL.md) discovery paths remain only as
small compatibility aliases.

Codex and Claude discover these same directories through repository-local
symlinks. Provider-specific UI metadata may exist under a skill's `agents/`
directory, but workflow semantics stay in `SKILL.md`.
