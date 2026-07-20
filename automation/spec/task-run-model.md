# Task and run model

[Automation index](../README.md) · [Lifecycle](lifecycle.md) ·
[Schemas](../schemas/README.md) · [Backlog](../../backlog/README.md)

Markdown files plus Git are the only durable campaign state. No database,
remote issue tracker or agent session is authoritative.

## Canonical records

```text
backlog/tasks/<task-id>.md       immutable task contract + mutable execution state
backlog/runs/<run-id>.md         immutable manifest + mutable run state
backlog/records/                 small durable result/review/evidence records
backlog/snapshots/<digest>.json  immutable system-spec input contract
backlog/scopes/<digest>.json     immutable compiled READY release scope
Git commits and refs             candidate and integration facts
```

Front matter is JSON-compatible YAML: the content between `---` delimiters is
a JSON object. This remains valid YAML while enabling deterministic validation
with the Python standard library and no additional parser dependency.

The machine-readable contracts live under [`schemas/`](../schemas/README.md);
inactive examples live under [`templates/`](../templates/README.md).

## Immutable task contract

At minimum it binds:

- task/run IDs and campaign branch;
- exact content-addressed specification snapshot digest;
- exact compiled release-scope digest and assigned obligation IDs;
- component, work package, atomic-control, requirement, acceptance, contract,
  disabled-capability and whole-release-gate IDs;
- the exact applicable Definition of Ready and Definition of Done IDs;
- dependencies, declared inputs/outputs, blocking decisions and
  owned/forbidden paths;
- verification commands and required evidence;
- risk class, reviewer role, maximum attempts and model policy reference;
- `task_contract_digest` over the canonical immutable section plus normalized
  Markdown body.

The concrete task file is the only task instance. Work-package documentation
defines policy and readiness but does not repeat instance values.

Every task has one non-null component owner. Each `owned_paths` entry must stay
inside that component's snapshot-pinned `target_path`. Frozen specification,
baseline, backlog and automation/control-plane paths remain protected even if
a malformed task tries to claim them.

## Mutable execution state

Runtime fields include only state, current attempt/ID, exact base/branch,
candidate and integration commits, reviewer verdict, evidence refs and failure
classification. Process handles, worktree paths, heartbeats, live queues,
stream cursors and model thoughts are deliberately disposable.

## Immutable run manifest

The manifest pins the run ID/generation, campaign branch, `scope_kind`, release
profile, one frozen `spec_snapshot_digest`, one derived
`release_scope_digest`, the exact `coverage_digest`, all task IDs and
task-contract digests, maximum budgets, required qualification level and exact
qualification/runtime selection digests. `manifest_digest` covers only that
canonical immutable section and excludes its own field.

Run schema version 3 accepts exactly `scope_kind: RELEASE`, because its only
implemented producer is the deterministic `release-scope` compiler below.
`BOOTSTRAP` is reserved and deliberately rejected until a separately reviewed
`bootstrap-scope` producer defines exact obligations, gates, ownership and
coverage without overloading release-profile semantics.

The schema-version 2 snapshot contains the exact specification, baseline and
assurance-policy commit refs, normalized catalogs for release profiles,
capabilities, components, integrations, risks, atomic controls, traceability,
formal decisions, contracts/questions and versioned Definition of Ready/Done
gates. Every exported ID maps to a source locator containing a ref alias,
repository-relative path, stable Markdown/CSV anchor and exact source-byte
digest. It is produced by the independent specification bridge and stored by
content digest. Automation resolves task references only against that
snapshot; it does not infer identifiers or source paths from mentions in
source documents.

The provider-neutral resolution protocol is: load the file named by
`spec_snapshot_digest`, find each referenced ID in `sources`, resolve its ref
alias through `source_refs`, read the path from that exact Git object and select
the declared anchor (or the whole document when the anchor is null). Missing,
duplicate or mismatched locators are specification blockers. The working-tree
copy of a source page and chat/session recollection are never frozen semantics.
Baseline inputs use the same boundary: a task names a repository-relative
`baseline/...` path in `inputs`, that path must occur in the snapshot's complete
`baseline_artifacts` manifest, and the content is read from `baseline_ref` and
checked against the recorded digest. No unlisted baseline file is a frozen task
input.

The deterministic scope compiler maps one exact snapshot and release profile
to capability dispositions and four obligation kinds:
`IMPLEMENT_CONTROL`, `VERIFY_ACCEPTANCE`, `ENFORCE_DISABLED` and
`WHOLE_RELEASE_GATE`. Only a blocker-free `READY` result may be stored under
`backlog/scopes/`; a blocked compilation is diagnostic output. Conditional
capabilities, missing atomic controls, unresolved decisions/contracts,
missing explicit negative gates for disabled capabilities or snapshot
blockers prevent a `READY` scope rather than being guessed by an agent.

Before a run can be considered structurally valid, every scope obligation has
exactly one task owner, every scope-derived task field agrees exactly with the
union of its assigned obligations, all dependencies stay inside the same run
and the graph is acyclic. Those derived fields are `requirement_ids`,
`acceptance_ids`, `contract_ids`, `control_ids`,
`whole_release_gate_ids`, `enforced_disabled_capability_ids`, and the
`baseline/**` subset of `inputs`. Task-authored owned paths, outputs,
verification commands and evidence outputs remain part of the immutable task
contract but are not invented by the scope compiler. The content-addressed
`coverage_digest` binds that exact
obligation-to-task assignment. Extra, missing or multiply owned obligations
fail closed.

`environment_qualification_digest` and `runtime_selection_digest` are SHA-256
digests of the canonical JSON objects used at activation (UTF-8, keys sorted,
no insignificant whitespace). They prevent a later environment/runtime label
edit from silently changing the substrate of an existing manifest.

The Markdown body is frozen task context and therefore participates in the task
digest; execution fields do not. Mutable run state and current budget usage do
not affect the manifest digest. Every task
must bind to the same `run_id`, `campaign_branch` and `manifest_digest`; a
mismatch is fail-closed drift. The task's `spec_snapshot_digest` and
`release_scope_digest` must also equal the run manifest values.

R0 can prepare only `PLANNED` runs and `PLANNED`/`BLOCKED` tasks. The checked-in
activation lock deliberately rejects even `VALIDATED`/`READY`, because the
complete project DoR is not executable yet, as well as all execution,
acceptance and terminal completion states. Unlocking requires implemented and
tested Git, evidence, qualification and completion controls.

## Single writer

Only the active manager is authorized to change mutable `backlog/**` state and
the campaign branch. Workers return candidate commits; reviewers return
verdict records. This is an acceptance protocol within one shared OS trust
domain, not containment against a hostile process.
