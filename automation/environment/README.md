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
  every execution/acceptance state invalid until the missing controls are
  reviewed;
- [`provider-capabilities.example.json`](provider-capabilities.example.json)
  is a preflight template, not evidence.

No `Containerfile`, toolchain lock or lifecycle executable is committed yet,
because the base image, provider capabilities, resource limits, authentication
and relaunch mechanism have not been measured/pinned. Adding plausible-looking
placeholders would create false assurance. Their reviewed, digest-pinned
versions belong here after preflight.

- [Preflight procedure](preflight/README.md)
- [Lifecycle boundary](lifecycle/README.md)
