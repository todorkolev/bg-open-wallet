# Canonical workflow skills

[Automation index](../README.md)

- [Manage campaign](manage-campaign/SKILL.md) — main-session start, planning,
  serial execution, recovery and completion loop.
- [Implement task](implement-task/SKILL.md) — one bounded worker assignment.
- [Review task](review-task/SKILL.md) — one exact independent candidate review.
- [Recover run](recover-run/SKILL.md) — interruption recovery entry point.
- [Verify completion](verify-completion/SKILL.md) — independent current-doc
  residual review of the exact final commit.

The manager uses native Codex or Claude agents. These skills do not implement a
provider SDK, daemon or second task store.
