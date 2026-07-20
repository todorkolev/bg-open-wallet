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

One atomic cooperative claim under the Git common directory excludes a second
well-behaved local manager for the same run across linked worktrees. It is
disposable coordination state, not task/run truth, identity authentication or
mutation authority. The claim is held across reconcile, checkpoint and the
following external effect. An interrupted manager leaves a fail-closed claim;
the first supervised trial requires explicit confirmation that the old manager
stopped before exact-owner release. Automatic stale-claim takeover remains a
later measured recovery capability.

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

Exact image, UID/capabilities, resource budgets, runtime/client versions,
credential policy and relaunch behavior remain qualification inputs. Missing
evidence blocks the corresponding autonomy level.
