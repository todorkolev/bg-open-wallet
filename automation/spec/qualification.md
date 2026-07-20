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

## Activation guard

R0 files and empty backlog directories are safe to commit. Creating an
`ACTIVATED` run requires a separate reviewed change containing a validated
manifest, frozen task set, explicit human authorization, a selected/pinned
agent runtime and evidence that the required qualification level is currently
met. The current [`activation-lock.json`](../environment/activation-lock.json)
also records that qualification execution, Git/ref/diff enforcement,
result/review/evidence binding and the completion oracle are not implemented.
The R0 validator therefore rejects every run state after `PLANNED` and every
task state except `PLANNED`/`BLOCKED`, even if a status label is manually
edited. Until the lock is removed by a reviewed
implementation with failure-injection tests, `automation/bin/swarm validate`
must report that there is no active run.
