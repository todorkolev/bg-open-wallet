# Activation-locked manager core

[Automation index](../README.md) · [Lifecycle](../spec/lifecycle.md) ·
[Environment and recovery](../spec/environment-and-recovery.md) ·
[Qualification](../spec/qualification.md)

This package is the provider-neutral, fail-closed operational core for the R0
candidate. It is not a running manager, a provider adapter or an activation
path. It does not create campaigns, mutate `backlog/**`, integrate candidates,
push checkpoints or invoke Codex/Claude. The checked-in environment remains
`UNQUALIFIED`, the runtime remains `UNSELECTED` and activation remains
`LOCKED`.

The implemented boundary is deliberately narrow:

- `repository.py` reads exact committed Git objects through a sanitized,
  read-only command boundary, permits only a canonical local-bare ref read for
  recovery simulation, holds one OS `flock` on the existing shared Git common
  directory and exposes an atomic file-replacement primitive;
- `facts.py` loads only canonical records from one exact commit, replays their
  pinned snapshot/scope/record schemas and digests, rejects unknown/orphan
  durable state files, checks global run/task/record uniqueness, replays the
  reviewed BOOTSTRAP plan, scope coverage and semantic readiness, validates
  candidate or blocking worker results, independent review and task-DoD
  evidence when present, and emits a deterministic composition digest plus
  per-input Git/blob provenance. Stale attempt/candidate records remain durable
  history but are explicitly excluded and reported as rejected;
- `state.py` separates immutable transition proposal, canonical validation and
  the locked write attempt. The write boundary recomposes facts while holding
  the manager lock and always refuses mutation in R0, even if a caller supplies
  a self-consistent `PASS` report or edits status labels;
- `dispatch.py` defines the minimal worker/reviewer invocation protocol and
  requires an exact verified durable-checkpoint receipt before invoking an
  adapter. No production checkpoint writer or Codex/Claude adapter is
  checked in; deterministic fakes exist only in tests.

These controls bind repository facts. They do not authenticate a human,
provider, model session, reviewer identity, recorded command execution or
artifact bytes. The activation-authorization validator observes the current
remote branch head and checks that the reviewed manifest commit is its
ancestor, but the authorization digest does **not** bind that exact remote SHA.
That distinction must remain explicit until a separately reviewed activation
contract closes it.

The composer also does not replay the snapshot producer's source-ref Git
provenance or attest the executing manager/validator/Git binaries. Those remain
the preflight/qualification boundary. RELEASE scope compiler provenance is not
replayed here. Candidate-to-integration ancestry proves lineage only; it does
not prove that an integration commit contains no additional unreviewed changes.
That requires the still-unselected merge/apply policy and manager-only
integrator. These limitations keep every provenance, qualification, activation
and mutation-authority flag false.

## Read-only and locked commands

```bash
automation/bin/swarm manager-compose RUN_ID [--repo REPO] \
  [--commit HEAD_OR_FULL_SHA]
automation/bin/swarm manager-reconcile RUN_ID [--repo REPO] \
  [--commit HEAD_OR_FULL_SHA]
automation/bin/swarm manager-step RUN_ID [--repo REPO]
automation/bin/swarm manager-recover RUN_ID --campaign-branch BRANCH \
  [--remote REMOTE] [--repo REPO]
```

`manager-compose` and `manager-reconcile` read exact committed state; the CLI
returns non-zero when canonical R0 policy or an explicit implementation limit
blocks operational use. Multiple planned/historical runs remain canonically
valid, but currently block target reconciliation because cross-run
snapshot/scope/readiness replay is not implemented.

`manager-recover` reads only a configured canonical absolute local-bare ref,
requires that commit in the checkout object database, verifies the immutable
manifest branch and emits a `LOCAL_BARE_REF_SIMULATION` plan. It does not prove
that the object exists in the bare repository, durable remote storage or an
off-container recovery point; network and helper transports are rejected.
R0-forbidden active/accepted/terminal state is reconstructed only as `BLOCKED`,
never as a consistent recovery checkpoint. `manager-step`
evaluates a same-state proposal after recomposing under the local lock, then
deliberately returns non-zero `BLOCKED` with no write, checkpoint, dispatch or
integration.
Malformed or unavailable committed inputs also fail closed. None of these
commands creates durable campaign state.

## Gap matrix

| Target capability | Current implementation | Missing operational piece | Provider-neutral now? | Human or measured input | Test without activation | False assurance to avoid |
|---|---|---|---|---|---|---|
| Committed fact composition | Exact committed schemas/digests, global backlog uniqueness, BOOTSTRAP plan/scope/readiness replay, state-aware current-attempt validation and deterministic provenance | Snapshot source-ref/release-compiler provenance, authenticated producer/runner facts and a reviewed write consumer | Mostly | Identity, runner and retention policy | Temporary Git repositories with forged, stale, duplicate, missing and semantically invalid records | Treating composition as proof that commands ran, identities are genuine or spec-bridge provenance was replayed |
| State transitions | Proposal/validation/write separation; locked same-state diagnostics recompose under one local manager lock and perform no write | Trusted proposed-record composer, integration policy, authenticated state writer, Git commit/push and activation path | Partly | Governance adoption, activation authority, integration and checkpoint policy | Pure proposals plus locked refusal tests | Treating oracle `PASS`, a pending result or atomic-write availability as mutation authority |
| Single-manager and atomicity | OS-held nonblocking `flock`; atomic file replacement primitive | Measured filesystem semantics and transaction/checkpoint integration | Yes | Container/storage qualification | Competing processes and temporary-file crash tests | Claiming one local lock prevents a hostile same-UID process or provides distributed locking |
| Worker/reviewer dispatch | Provider-neutral exact request/receipt protocol with checkpoint-before-effect ordering | Durable checkpoint writer, selected provider adapter, worktree lifecycle and credentials | Interface only | Codex/Claude selection, invocation/model and credential policy | Deterministic fake adapters in temporary repositories | Calling a fake invocation P0 or provider qualification |
| Reconciliation and recovery | Exact Markdown/Git inputs, state-aware durable-record checks and local-bare-ref simulation; forbidden R0 states and unsupported multi-run replay are `BLOCKED` | Authenticated remote object/fetch proof, cross-run semantic replay, checkout/worktree cleanup, retry/rework, push policy and relaunch | Core logic can be | Persistence/restart contract and remote policy | Temporary local-bare push/clone and interruption scenarios | Calling the local-bare ref read durable/off-container recovery or treating an R0-forbidden checkpoint as consistent |
| Candidate integration | Candidate→integration→committed-state and integration→final→committed-state ancestry checks for already-recorded DONE state | Exact no-extra-change merge/apply proof, manager-only integration, conflict handling, checkpoint push and trusted final-runner evidence | Interface can be | Integration and final-PR policy | Synthetic lineage and divergence rejection | Claiming ancestry alone proves that only the reviewed candidate was integrated |
| Terminal completion | Pure lifecycle/completion oracle plus committed-fact input boundary | Trusted whole-system runner facts, exact final integration lineage and authorized terminal write | Partly | Applicable external runners and assurance policy | Inject every residual and require false `COMPLETE` rejection | Calling validator closure `COMPLETE` or a compliance/certification verdict |
| Runtime and environment | Explicit `UNSELECTED`/`UNQUALIFIED`/`LOCKED` records | Pinned client/model/image/UID/limits/network/credentials and measured P0–P3 evidence | No | Human/provider selection and measured environment | Only contract simulation | Promoting simulation, unit coverage or preflight output to qualification |

## Decision boundaries

### Safe while activation stays locked

Provider-neutral committed reads, deterministic composition, fail-closed
proposal evaluation, local locking/atomic primitives, dispatch interfaces and
temporary-repository failure simulations can evolve while the lock stays in
place. They must continue to report no activation or mutation authority.
The dispatch interface is not itself an activation gate; safety currently also
depends on there being no production adapter or CLI wiring.

### Requires human or provider input

Runtime/provider selection, credentials, retention/data-use, kill switch,
remote checkpoint/final-PR policy, threat-model expansion, real pilot scope and
activation are human decisions.

### Requires measured environment or pilot execution

Real agent invocation, container and resource behavior, process/container
recreation, pushed-Git-only recovery, product toolchains and P0–P3 reliability
require measured execution. Unit and failure-injection tests cannot answer
those questions.
