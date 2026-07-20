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
  every execution/acceptance state invalid until runtime qualification and an
  operational activation/state-mutation path are reviewed;
- [`provider-capabilities.example.json`](provider-capabilities.example.json)
  is a preflight template, not evidence.

Read-only readiness, Git/record, lifecycle/completion and exact
activation-authorization validation now exist. The provider-neutral manager
core additionally composes facts from exact committed records, holds one local
manager `flock`, exposes atomic/checkpoint-before-effect primitives and returns
read-only reconciliation/recovery plans. Its state-write path is deliberately
hard-blocked and no real provider adapter is present. A valid authorization or
manager report still cannot override the lock.

No selected `Containerfile`, toolchain lock, authenticated state-transition
writer, production checkpoint/push/integration implementation,
Codex/Claude dispatcher, worktree lifecycle or relauncher is committed because
the base image, provider capabilities, resource limits, credentials,
authentication and recovery behavior have not been measured/pinned. Adding
plausible-looking placeholders would create false assurance. Their reviewed,
digest-pinned versions belong here after qualification.

- [Preflight procedure](preflight/README.md)
- [Lifecycle boundary](lifecycle/README.md)
