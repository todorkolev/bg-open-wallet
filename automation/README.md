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
| [`schemas/`](schemas/README.md) | task, run and result contracts | versioned automation-consumer policy |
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
automation/bin/swarm preflight BGOW-RUN-001
```

`validate` is offline and fail-closed. It validates the R0 layout, canonical
roles/skills, generated adapters, package Markdown and any tasks/runs that
exist. It does not activate a run. R0 deliberately permits only `PLANNED` runs and
`PLANNED`/`BLOCKED` tasks; even `VALIDATED` and `READY` remain locked because
the complete project Definition of Ready is not yet executable. Qualification,
Git-object/path-diff checks, result/review/evidence binding and the completion
oracle must be implemented and reviewed before that lock can be removed.

The boundary commands are also read-only unless `export-scope` is selected:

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
- `preflight` composes repository structural validation, exact snapshot Git
  replay, exact scope replay and the immutable run tuple for one named
  `PLANNED` run; it pins and rechecks the run plus every task named by that
  manifest across the complete check.

A successful `preflight` reports `PREFLIGHT_OK` with
`activation_authorized: false`. It neither writes state nor creates a
`VALIDATED`, `READY` or active state. That distinction is an enforced R0
boundary, not an operator convention.

Run schema version 3 accepts only `scope_kind: RELEASE`. A `BOOTSTRAP` run is
fail-closed and deferred until a distinct deterministic bootstrap-scope
contract is reviewed; the release-scope compiler is not reused as a label-only
substitute.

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

This commit materializes the R0 candidate control surface only. It does not select a
Codex-versus-Claude manager, pin a model, qualify the implementation container,
create a task, activate a run, scaffold product components or claim P0–P3/R4.
Those actions require the gates in [qualification](spec/qualification.md).
