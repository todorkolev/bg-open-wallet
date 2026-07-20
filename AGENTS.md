# Repository agent instructions

- Product requirements, architecture, contracts and evidence policy are
  canonical under `docs/` and `baseline/`.
- `tools/spec_bridge/` is the only producer of the immutable interface under
  `backlog/snapshots/`; automation must consume its digest instead of scanning
  the internal system-document layout.
- The materialized R0 agent-delivery candidate is sourced once under
  `automation/spec/`; its role prompts and procedures live under
  `automation/roles/` and `automation/skills/`.
- `.codex/agents/` and `.claude/agents/` are generated adapters. Do not edit
  them directly.
- When the user says "start implementation", "започни имплементацията", or
  asks to resume it, the main Codex/Claude session follows
  `automation/skills/manage-campaign/SKILL.md`. Preparation and the later
  manager role stay in the main session, not a spawned agent or repository
  service.
- `backlog/**` is the only task/run state. During an activated run, only the
  active manager may change it.
- R0 is activation-locked: do not start an autonomous campaign. Runs may only
  be `PLANNED`, and tasks `PLANNED`/`BLOCKED`; manually edited
  `VALIDATED`/`READY`/active states are invalid until the reviewed activation
  implementation exists.
- A worker changes only its assigned branch/worktree and declared paths. A
  reviewer evaluates the exact candidate commit and never repairs it.
- When no campaign is active, follow the user's explicit request normally;
  these rules do not invent work or authorize product implementation.
- Preserve unrelated user changes. Use Conventional Commits.
- Run `make verify-docs` for system-document changes,
  `make verify-spec-bridge` for boundary/wiring changes and
  `make verify-automation` for automation or backlog changes. Run
  `make verify` before publishing cross-package changes.
