# Automation tests

[Automation index](../README.md)

The focused suite covers:

- the real pinned Backlog.md CLI and its generated Markdown contract;
- duplicate/malformed tasks, unknown dependencies, cycles and incomplete Done
  evidence;
- direct current-document inventory and full-plan coverage;
- stale, non-descendant, protected and out-of-scope worker candidates;
- duplicate managers across worktrees and lease-based crash recovery;
- open P0 preflight blockers;
- final-review and false-`COMPLETE` rejection;
- generated-agent and automation Markdown drift.

These tests validate repository logic. They do not qualify a future container,
provider model, credentials, external platform or production environment.
