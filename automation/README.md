# Implementation workflow

[Project home](../README.md) · [Delivery model](../docs/delivery/README.md) ·
[Implementation state](../backlog/README.md)

> **Current status:** no implementation run exists. Unattended execution is
> locked until a runtime and environment have been qualified.

This directory contains the small provider-neutral workflow used by the main
Codex or Claude session. The main session prepares the plan and becomes the
manager only after activation; there is no Python supervisor, workflow service
or provider SDK in the repository.

## How to start

Tell a main Codex or Claude session:

> Start the implementation.

The repository instructions route that request to
[`manage-campaign`](skills/manage-campaign/SKILL.md). The main session first runs:

```bash
automation/bin/swarm status
```

It then either explains the exact blocking prerequisites, prepares the missing
reviewable plan, or points to the exact read-only preflight for a committed
`PLANNED` run. The current status command never recommends dispatch or reports
completion. It never treats chat history as durable state and it never invents
a product, legal, security or institutional decision.

## The whole model

There are four concepts:

1. **Specification.** `docs/` and `baseline/` are the product truth at an exact
   Git commit.
2. **Plan.** A reviewed foundation or release scope is split into bounded tasks
   with dependencies, owned paths and verification commands.
3. **Manager loop.** The main session checkpoints one attempt, invokes one
   native worker, invokes an independent native reviewer, verifies the exact
   candidate and integrates it.
4. **Evidence.** Git commits plus result/review records prove what was accepted.
   A run is complete only when every manifest task and required gate closes.

The first run is intentionally serial. Parallel scheduling, automatic
relaunch, a resident daemon and distributed coordination are deferred until a
measured need exists.

For an activated run, the main session holds one atomic repository-local
cooperative claim across reconciliation, checkpointing and the following agent
effect. It rejects a second well-behaved local manager across worktrees without
adding a daemon. It does not authenticate the holder or authorize activation.

## Foundation scope (formerly described as bootstrap)

`BOOTSTRAP` is a historical machine-readable name for a small
**foundation/preparation scope**. It is not an agent and it does not start the
system. It contains reviewed `WP-00`/`WP-10` tasks such as contracts, test
fixtures and build foundations. It always has `authorizes_release: false`.

The main agent is the Codex or Claude session that receives the user's start
request. Workers and reviewers are short-lived native subagents created by that
session for one exact task and candidate.

## Specification bridge

The bridge under [`tools/spec_bridge/`](../tools/spec_bridge/README.md) converts
the document set at an exact Git commit into an immutable ID/source index. It
exists so deterministic validators do not need to understand the internal
layout of more than one hundred system documents.

The bridge is not part of the normal operator loop. The manager sees a plan and
task files; snapshot and scope digests are internal integrity checks. We keep
the bridge for exact coverage and release closure, but do not add another
manager abstraction around it.

## Normal commands

```bash
# Committed-state orientation; always diagnostic and non-authorizing.
automation/bin/swarm status [RUN_ID]

# Repository and contract validation.
automation/bin/swarm validate

# Exact frozen-input replay for a planned run. This does not activate it.
automation/bin/swarm preflight BGOW-RUN-001

# Main-agent cooperative exclusion for an already activated run.
automation/bin/swarm manager-claim acquire BGOW-RUN-001 --owner SESSION_ID
automation/bin/swarm manager-claim check BGOW-RUN-001
automation/bin/swarm manager-claim release BGOW-RUN-001 --owner SESSION_ID

# Exact worker candidate/result/review/evidence verification.
automation/bin/swarm verify-worker-result --task TASK --result RESULT \
  --evidence EVIDENCE
automation/bin/swarm verify-execution --task TASK --result RESULT \
  --review REVIEW --evidence EVIDENCE

# Final manifest-closure oracle. Caller JSON alone is not authority.
automation/bin/swarm check-completion STATE_JSON FACTS_JSON
```

Low-level snapshot/scope and lifecycle commands remain available for CI and
debugging; see the command usage and the bridge README. They are not separate
workflow steps the user must operate manually.

## Durable and disposable state

Durable state is committed under `backlog/` together with candidate,
integration, result, review and evidence commits. Disposable state includes
chat history, process IDs, worktree paths and provider sessions. Recovery starts
from Git and Markdown, then rejects stale attempts or missing evidence.

Only the main manager changes `backlog/`. A worker changes only its assigned
branch and owned paths. A reviewer evaluates the exact candidate in an
independent context and never repairs it.

## Repository layout

| Path | Purpose |
|---|---|
| [`skills/`](skills/README.md) | canonical main/worker/reviewer procedures |
| [`roles/`](roles/README.md) | provider-neutral role definitions |
| [`providers/`](providers/README.md) | generated Codex/Claude adapter mapping |
| [`schemas/`](schemas/README.md) | portable task, run, result, review and evidence contracts |
| [`validators/`](validators/README.md) | deterministic safety and closure checks |
| [`environment/`](environment/README.md) | runtime, qualification and activation status |
| [`bin/swarm`](bin/swarm) | thin CLI entry point |

`.codex/agents/` and `.claude/agents/` are generated adapters. The canonical
procedures above are shared by both providers.

## Current boundary

The repository is still `UNSELECTED`, `UNQUALIFIED` and activation-locked, and
`backlog/` contains no run. Deterministic tests are simulation, not Codex,
Claude, container or product-toolchain qualification. This workflow therefore
does not claim that an unattended campaign can start today. Its purpose is to
make the next supervised, explicitly approved foundation run simple: one main
session, one task at a time, one independent review, exact Git evidence.
