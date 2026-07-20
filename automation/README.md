# Agent delivery automation

[Project home](../README.md) · [Delivery model](../docs/delivery/README.md) ·
[Mutable backlog](../backlog/README.md)

> **Policy status:** R0 CANDIDATE SPECIFICATION MATERIALIZED — GOVERNANCE
> ADOPTION PENDING
>
> **Operational status:** INACTIVE — no run is active and no unattended
> implementation is authorized by this scaffold alone

This directory is the single implementation source for the candidate
project-specific workflow used by coding agents. It deliberately sits outside
`docs/`: `docs/` specifies the wallet system and its delivery obligations,
while `automation/` specifies how agents would execute already-approved work.
The executable automation package does not parse the internal system-doc layout.
It consumes the content-addressed interface under
[`backlog/snapshots/`](../backlog/README.md).

The earlier drafts under `docs/drafts/` remain design history and rationale.
For the materialized R0 scaffold, this directory is the non-duplicated source;
formal workflow-policy adoption still requires the project's governance path.
Product requirements, architecture, human decisions and compliance claims
remain owned by their existing canonical documents.

## Ownership map

| Path | Purpose | Edit rule |
|---|---|---|
| [`spec/`](spec/lifecycle.md) | lifecycle, state, authority, recovery, evidence and qualification policy | reviewed project policy |
| [`roles/`](roles/README.md) | provider-neutral role prompts, written once | hand-maintained canonical source |
| [`skills/`](skills/README.md) | reusable manager/worker/reviewer procedures | hand-maintained canonical source |
| [`providers/`](providers/README.md) | deterministic mapping to native agent formats | hand-maintained configuration |
| [`manager/`](manager/README.md) | provider-neutral committed-fact, locked-state, dispatch and read-only recovery core | fail-closed implementation; no provider or activation policy |
| [`schemas/`](schemas/README.md) | task, run, readiness, result, review, evidence and DoD-gate contracts | versioned automation-consumer policy |
| [`templates/`](templates/README.md) | inactive examples for new task/run records | copied only by an authorized manager/human |
| [`generators/`](generators/README.md) | renders native agent definitions | deterministic tooling |
| [`validators/`](validators/README.md) | validates layout, state and generated drift | deterministic tooling |
| [`environment/`](environment/README.md) | provider preflight and lifecycle requirements | qualification evidence, not assumed facts |
| [`runners/`](runners/README.md) | contracts for optional non-local verification | empty until a gate requires one |
| [`tests/`](tests/README.md) | validation and qualification fixtures | no product test data |
| [`bin/swarm`](bin/swarm) | stable operator/CI entry point | thin command dispatcher |

Native discovery paths are adapters, not additional sources of truth:

- `.agents/skills/*` and `.claude/skills/*` point to `automation/skills/*`;
- `.codex/agents/*.toml` and `.claude/agents/*.md` are generated from
  `automation/roles/*` plus `automation/providers/*`;
- root [`AGENTS.md`](../AGENTS.md) and [`CLAUDE.md`](../CLAUDE.md) only route
  agents to the canonical policy.

The producer/consumer boundary and mutable execution state are intentionally
separate under [`backlog/`](../backlog/README.md). The shared snapshot schema
lives there; neither `docs/` nor `automation/` privately owns it. There is no
GitHub Issues mirror, workflow database or second task tracker.

## Stable commands

```bash
automation/bin/swarm render-agents
automation/bin/swarm check-generated
automation/bin/swarm check-markdown
automation/bin/swarm test
automation/bin/swarm validate
automation/bin/swarm verify-snapshot SNAPSHOT_DIGEST
automation/bin/swarm compile-scope SNAPSHOT_JSON --release-profile PILOT
automation/bin/swarm export-scope SNAPSHOT_JSON --release-profile PILOT
automation/bin/swarm verify-scope SCOPE_DIGEST_OR_JSON
automation/bin/swarm store-bootstrap-plan PLAN_JSON
automation/bin/swarm verify-bootstrap-plan PLAN_DIGEST_OR_JSON
automation/bin/swarm compile-bootstrap-scope SNAPSHOT_JSON PLAN_JSON
automation/bin/swarm export-bootstrap-scope SNAPSHOT_JSON PLAN_JSON
automation/bin/swarm verify-bootstrap-scope SCOPE_DIGEST_OR_JSON
automation/bin/swarm manager-compose RUN_ID [--repo REPO] \
  [--commit HEAD_OR_FULL_SHA]
automation/bin/swarm manager-reconcile RUN_ID [--repo REPO] \
  [--commit HEAD_OR_FULL_SHA]
automation/bin/swarm manager-step RUN_ID [--repo REPO]
automation/bin/swarm manager-recover RUN_ID --campaign-branch BRANCH \
  [--remote REMOTE] [--repo REPO]
automation/bin/swarm preflight BGOW-RUN-001
automation/bin/swarm check-readiness --task TASK --snapshot SNAPSHOT \
  --scope SCOPE --record RECORD [--peer-task TASK ...]
automation/bin/swarm verify-execution --task TASK --result RESULT \
  --review REVIEW --evidence EVIDENCE [--evidence EVIDENCE ...]
automation/bin/swarm check-transition PREVIOUS_JSON PROPOSED_JSON FACTS_JSON
automation/bin/swarm check-completion STATE_JSON FACTS_JSON
automation/bin/swarm check-activation AUTHORIZATION_JSON RUN_MD
```

`validate` is offline and fail-closed. It validates the R0 layout, canonical
roles/skills, generated adapters, package Markdown and any tasks/runs that
exist. It validates stored artifacts structurally and recomputes exact scope
coverage, content-addressed readiness assessments and environment/runtime
digest bindings. Exact Git-source snapshot/scope replay is performed by
`verify-spec-bridge` and the composite `preflight` command. Neither path
activates a run. The checked-in lock deliberately permits
only `PLANNED` runs and `PLANNED`/`BLOCKED` tasks even though the deterministic
readiness, Git-fact, record-binding, lifecycle and completion checks now exist.
The provider-neutral [manager core](manager/README.md) can compose exact
committed facts with BOOTSTRAP-plan/scope/readiness replay, evaluate proposals,
enforce one local lock, bind
checkpoint-before-invocation receipts and produce read-only reconciliation and
recovery plans. It does not implement the production checkpoint writer,
provider invocation, integration/push/relaunch or authenticated state mutation.
Runtime selection, environment qualification and a successful supervised
end-to-end pilot remain absent.

The boundary commands are read-only except for the explicit content-addressed
`export-scope`, `store-bootstrap-plan` and `export-bootstrap-scope` operations:

- `verify-snapshot` asks the specification bridge to rebuild one exact stored
  snapshot from its pinned Git commits and compare canonical bytes;
- `compile-scope` prints the deterministic closure for one schema-version 2
  snapshot and profile, returning a non-zero status while blockers remain;
- `export-scope` accepts only a canonical, Git-replayed stored snapshot and
  stores its closure under `backlog/scopes/<digest>.json` only when it is
  blocker-free and `READY`;
- `verify-scope` Git-replays the bound snapshot, recompiles one stored scope
  from that exact snapshot/profile and compares the complete canonical
  artifact;
- the bootstrap plan/scope commands store or replay a human-reviewed,
  content-addressed `PREPARATION_ONLY` plan for `WP-00`/`WP-10`; every compiled
  bootstrap scope has `authorizes_release: false` and cannot substitute for a
  release scope;
- `preflight` composes repository structural validation, exact snapshot Git
  replay, exact BOOTSTRAP or RELEASE scope replay, readiness replay and the
  immutable run tuple for one named `PLANNED` run; it pins and rechecks the
  run, every task/readiness record and both environment/runtime records across
  the complete check;
- `check-readiness`, `verify-execution`, `check-transition`,
  `check-completion` and `check-activation` expose the corresponding
  deterministic validators without changing Markdown, Git refs or lifecycle
  state.

The `manager-compose` and `manager-reconcile` commands read one exact committed
state and report deterministic provenance/recovery actions. `manager-recover`
is deliberately limited to a configured canonical local-bare ref and reports
`LOCAL_BARE_REF_SIMULATION`; it neither verifies durable remote object storage
nor permits network/helper transports. R0-forbidden states and unsupported
cross-run semantic replay report `BLOCKED`; `manager-compose` still emits the
diagnostic composition but exits non-zero for either condition. `manager-step` recomposes under the
OS-held manager lock and exits non-zero with `BLOCKED`; it never writes state,
creates a checkpoint or performs an external effect in R0. These reports are
diagnostics, not mutation, activation or qualification authority.

A successful `preflight` reports `PREFLIGHT_OK` with
`activation_authorized: false`. It neither writes state nor creates a
`VALIDATED`, `READY` or active state. That distinction is an enforced R0
boundary, not an operator convention.

Task/run schema version 4 uses one generic `scope_kind` + `scope_digest` tuple.
`RELEASE` remains bound to a release profile and its complete compiled
obligation closure. `BOOTSTRAP` is instead bound to a separately reviewed plan
and compiler, accepts only `WP-00`/`WP-10` preparation obligations and cannot
carry release-authority fields.

Task write ownership is component-bounded: a task must name one snapshot
component and every owned path must be below that component's frozen target
path. Documentation, baseline, backlog and the complete automation/control
plane are protected from worker ownership.

`make verify-automation` validates this package and backlog state without
reading system-spec files. `make verify-docs` validates the system package,
`make verify-spec-bridge` validates their explicit interface, and root
`make verify` aggregates the three independent gates. Product build targets
will be added only with their qualified toolchains.

## Current boundary

This package materializes the R0 candidate control plane only. Its deterministic
tests are not Codex/Claude/container qualification evidence. It does not select
a manager runtime, pin an invocation policy, qualify the implementation
container, create a plan/task/run, activate a campaign, scaffold product
components or claim P0–P3/R4. Those actions require the gates in
[qualification](spec/qualification.md).
