# Implementation environment qualification

[Automation index](../README.md) ·
[Environment policy](../spec/environment-and-recovery.md) ·
[Qualification policy](../spec/qualification.md)

The current records are deliberately fail-closed:

- [`qualification.json`](qualification.json) says the environment is not yet
  qualified;
- [`runtime-selection.json`](runtime-selection.json) says no Codex/Claude
  manager runtime is selected;
- [`activation-lock.json`](activation-lock.json) makes `VALIDATED`, `READY` and
  every execution/acceptance state invalid until the separate supervised-trial
  entry decision and its runtime/environment/checkpoint prerequisites are
  reviewed;
- [`provider-capabilities.example.json`](provider-capabilities.example.json)
  is a preflight template, not evidence.

Qualification is two-stage: a separately approved serial supervised trial may
run after basic trial-ready measurements and produces P0 evidence; only later
unattended activation depends on that P0 result. The checked-in records do not
yet approve the trial or claim either stage.

Read-only readiness, Git/record, lifecycle/completion and exact
activation-authorization validation now exist. A valid authorization report
still cannot override the lock. A small atomic cooperative manager claim rejects
a second well-behaved local session across worktrees; it is not authentication,
mutation authority or restart qualification. No selected `Containerfile`, toolchain lock,
trusted manager checkpoint/integration path, qualified provider invocation,
worktree lifecycle or relauncher is committed because
the base image, provider capabilities, resource limits, credentials,
authentication and recovery behavior have not been measured/pinned. Adding
plausible-looking placeholders would create false assurance. Their reviewed,
digest-pinned versions belong here after qualification.

- [Preflight procedure](preflight/README.md)
- [Lifecycle boundary](lifecycle/README.md)
