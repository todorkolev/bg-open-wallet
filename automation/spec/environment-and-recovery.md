# Environment and recovery

[Automation index](../README.md) · [Environment scaffold](../environment/README.md) ·
[Lifecycle](lifecycle.md)

The baseline assumes one provider-managed machine, one implementation
container and one active manager. Worker and reviewer processes use separate
local Git worktrees in that container.

## Trust boundary

- The provider, host administrator, kernel and outer container boundary are
  trusted for development source and synthetic data.
- A worktree prevents normal write collisions and improves reproducibility; it
  is not a security sandbox against malicious code.
- The container contains no production PII, wallet content, signing keys,
  production write endpoints or production promotion authority.
- Worker write restrictions are enforced by result/diff rejection and any
  configured OS/Git controls; prompts alone are not containment.

No nested Docker scheduler, gVisor, Temporal, coordinator database, agent
OpenBao cluster, custom model proxy or stateful supervisor is required by this
baseline. Any addition needs an observed problem and a separate ADR.

## Durability

The checkout/worktrees live on a persistent mount. Every unattended transition
is pushed to the remote campaign branch before its next external effect. Small
authoritative verdicts are committed; large evidence is either reproducibly
regenerable from the exact commit or stored immutably off-container with a
digest. Lifecycle facts are reconstructed from those canonical records and
qualified-runner outputs; arbitrary caller JSON is diagnostic input only.

The R0 manager core implements the local read/durability primitives without
claiming this target behavior is operational: sanitized exact-commit Git reads,
one nonblocking OS-held `flock`, atomic file replacement, committed-fact
composition and a checkpoint-before-invocation receipt protocol. The production
checkpoint writer, commit/push transaction, candidate integration and
credential/network policy are absent, and the locked state boundary performs
no write.

## Restart

Native agent/container lifecycle is preferred. If it cannot relaunch the main
manager, a thin stateless wrapper may acquire an OS-held local lock, fetch the
exact campaign branch, start a fresh manager with `(remote, run_id,
campaign_branch)`, and apply bounded backoff. It never owns a queue or task
state.

After restart the manager reconstructs the run from pushed Markdown/Git,
continues a valid `VERIFYING` result or opens a new monotonic attempt, rejects
stale results and recomputes readiness. Resuming an old model session is an
optimization, never a correctness dependency.

The checked-in reconciliation/recovery command is a read-only precursor to
that flow. Its current boundary reads only a canonical local-bare branch ref,
requires the ref target in the checkout object database, verifies the immutable
manifest branch and returns recovery actions derived from committed state. It
reports `LOCAL_BARE_REF_SIMULATION` and explicitly does not verify object
availability in durable remote/off-container storage. With the checked-in
`LOCKED`/`UNSELECTED`/`UNQUALIFIED`
records, any active/accepted/terminal checkpoint is reported `BLOCKED`, even if
its lower-level records can be reconstructed. It deliberately does not fetch, check out, clean a
worktree, mutate records, integrate, push or relaunch a manager. Those effects
depend on unresolved provider, credentials and checkpoint policy.

Exact image, UID/capabilities, resource budgets, runtime/client versions,
credential policy and relaunch behavior remain qualification inputs. Missing
evidence blocks the corresponding autonomy level.
