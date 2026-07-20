# Qualification and activation

[Automation index](../README.md) · [Environment](environment-and-recovery.md) ·
[Verification](verification-and-evidence.md)

> **Current qualification:** none. The R0 specification/tooling scaffold is
> present, but no runtime, container or unattended level is qualified.

| Level | Minimum demonstrated controls | Maximum use |
|---|---|---|
| `P0` | schemas/path checks, manual manager start, serial clean review | 5–10 low-risk supervised tasks |
| `P1` | non-overlapping worktree concurrency, stale-attempt rejection, independent review | bounded parallel supervised pilot |
| `P2` | automatic relaunch, manager/worker failure recovery, container recreation and Git-only reconstruction | overnight unattended run |
| `P3` | multi-day soak, budget circuit breakers, declared failure injection and zero false `COMPLETE` in the qualification corpus | bounded R4 campaign |
| `PLATFORM` | required Rocky/macOS/device runners qualified for the selected claims | corresponding deployable/mobile claims |
| `FAIL` | a required state, recovery, scope, credential or verification control cannot be enforced | no autonomous implementation |

Qualification records measured environment facts; it cannot be granted by
editing a status label alone. At minimum the pilot exercises worker and manager
termination, stale results, overlapping paths, spec contradiction, Git/model
outage, candidate recovery, clean replay and completion-oracle failure on every
injected residual defect.

The checked-in deterministic qualification corpus and manager-core simulations
exercise those control-plane decisions in temporary repositories, including
duplicate-manager, interruption, stale/forged/out-of-scope/missing-evidence,
an actual temporary-local-remote checkpoint push before an injected dispatch
crash, local-bare push/clone/ref recovery simulation and false-`COMPLETE`
rejection. That proves the pure validators and provider-neutral boundaries'
expected behavior only. Fake adapters do not exercise a real Codex/Claude
process, container, worktree dispatcher, restart path, credential boundary or
product toolchain. The local-bare report explicitly leaves durable remote
object verification false; a temporary local remote is not off-container recovery.
These tests therefore earn no qualification level.

## Activation guard

R0 files and empty backlog directories are safe to commit. Creating an
`ACTIVATED` run requires a separate reviewed change containing a validated and
pushed manifest, frozen task/readiness set, exact expiring human authorization,
a selected/pinned agent runtime and current qualification evidence. Git
ancestry/diff/path enforcement, result/review/evidence binding, readiness and
completion evaluation now exist as read-only controls; they do not provide the
missing authenticated producer/runner facts, manager mutation/checkpoint/push,
production provider dispatch/integration/relaunch runtime or measured
end-to-end evidence. The committed-fact composer, local lock/atomic primitive,
provider-neutral dispatch protocol and read-only recovery planner do not close
those gaps.

The current state remains `UNQUALIFIED`, `UNSELECTED` and `LOCKED`. The R0
validator therefore rejects every run state after `PLANNED` and every task
state except `PLANNED`/`BLOCKED`, even if a status label is manually edited.
The first possible P0 evidence must come from a separately authorized,
supervised run of 5–10 small durable-component tasks with declared injected
failures, not from this synthetic corpus. Until that work and the activation
implementation are reviewed, `automation/bin/swarm validate` must report that
there is no active run.
