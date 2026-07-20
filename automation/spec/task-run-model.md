# Task and run model

[Automation index](../README.md) · [Lifecycle](lifecycle.md) ·
[Schemas](../schemas/README.md) · [Backlog](../../backlog/README.md)

Markdown files plus Git are the only durable campaign state. No database,
remote issue tracker or agent session is authoritative.

## Canonical records

```text
backlog/tasks/<task-id>.md       immutable task contract + mutable execution state
backlog/runs/<run-id>.md         immutable manifest + mutable run state
backlog/records/                 readiness/result/review/evidence records
backlog/snapshots/<digest>.json  immutable system-spec input contract
backlog/scopes/<digest>.json     immutable compiled READY release scope
backlog/bootstrap-plans/<digest>.json   immutable reviewed preparation plan
backlog/bootstrap-scopes/<digest>.json  immutable compiled READY preparation scope
Git commits and refs             candidate and integration facts
```

Front matter is JSON-compatible YAML: the content between `---` delimiters is
a JSON object. This remains valid YAML while enabling deterministic validation
with the Python standard library and no additional parser dependency.

The machine-readable contracts live under [`schemas/`](../schemas/README.md);
inactive examples live under [`templates/`](../templates/README.md).
Evidence IDs and exact result/review attempt tuples are repository-wide unique;
the structural validator rejects conflicting duplicate records. Git history is
the durable checkpoint. The activation-locked manager composer now derives
lifecycle facts only from canonical records at one exact Git commit, never from
an arbitrary caller-supplied JSON bundle. It emits deterministic per-input
provenance, rejects missing/duplicate/inconsistent tuples, and excludes and
reports stale attempt records rather than accepting them as current. It also
replays BOOTSTRAP reviewed-plan/scope and semantic readiness bindings, but it
does not replay snapshot source-ref Git provenance, authenticate producer
identity or prove that recorded commands ran.

## Immutable task contract

At minimum it binds:

- task/run IDs and campaign branch;
- exact content-addressed specification snapshot digest;
- generic `scope_kind` + exact compiled `scope_digest`, assigned obligation
  IDs and BOOTSTRAP `referenced_ids` where applicable;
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

Runtime fields include only state, the exact manifest-pinned
`readiness_record_digest`, current attempt/ID, exact base/branch, candidate and
integration commits, reviewer verdict, evidence refs and failure
classification. Process handles, worktree paths, heartbeats, live queues,
stream cursors and model thoughts are deliberately disposable.

## Immutable run manifest

The schema-version 4 manifest pins the run ID/generation, campaign branch,
generic `scope_kind` + `scope_digest`, one frozen `spec_snapshot_digest`, the
exact `coverage_digest`, all task IDs, task-contract and readiness-record
digest maps, maximum budgets, required qualification level and exact canonical
qualification/runtime-selection digests. `release_profile_id` is required for
`RELEASE` and null for `BOOTSTRAP`. `manifest_digest` covers only that canonical
immutable section and excludes its own field.

`RELEASE` binds the deterministic release-scope compiler below. `BOOTSTRAP`
binds a distinct reviewed plan and scope compiler: only `WP-00`/`WP-10`,
`PREPARATION_ONLY`, frozen component ownership/dependencies/acceptance checks
and `authorizes_release: false`. A bootstrap plan's review attestation binds
its exact content but does not authenticate the reviewer's external identity.
The two scope kinds cannot be substituted by changing a manifest label.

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

The deterministic RELEASE scope compiler maps one exact snapshot and release
profile to capability dispositions and four obligation kinds:
`IMPLEMENT_CONTROL`, `VERIFY_ACCEPTANCE`, `ENFORCE_DISABLED` and
`WHOLE_RELEASE_GATE`. Only a blocker-free `READY` result may be stored under
`backlog/scopes/`; a blocked compilation is diagnostic output. Conditional
capabilities, missing atomic controls, unresolved decisions/contracts,
missing explicit negative gates for disabled capabilities or snapshot
blockers prevent a `READY` scope rather than being guessed by an agent.

The BOOTSTRAP compiler instead maps one content-addressed reviewed plan to
`PREPARE_COMPONENT` obligations. It rejects unknown snapshot references,
ownership roots outside the frozen component target, cycles and overlapping
roots that are not transitively ordered. Its exact coverage oracle requires
every obligation once, derives task requirement/acceptance/contract/control
and decision fields from `referenced_ids`, and keeps all release-authority
fields empty.

Before a run can be considered structurally valid, every scope obligation has
exactly one task owner, every scope-derived task field agrees exactly with the
union of its assigned obligations, all dependencies stay inside the same run
and the graph is acyclic. For RELEASE, those derived fields are `requirement_ids`,
`acceptance_ids`, `contract_ids`, `control_ids`,
`whole_release_gate_ids`, `enforced_disabled_capability_ids`, and the
`baseline/**` subset of `inputs`. Task-authored owned paths, outputs,
verification commands and evidence outputs remain part of the immutable task
contract but are not invented by the scope compiler. The content-addressed
`coverage_digest` binds that exact
obligation-to-task assignment. Extra, missing or multiply owned obligations
fail closed.

`environment_qualification_digest` and `runtime_selection_digest` are SHA-256
digests of the exact checked-in canonical JSON objects (UTF-8, keys sorted, no
insignificant whitespace). Structural validation and preflight recompute them;
they prevent a later environment/runtime label edit from silently changing the
substrate of an existing manifest.

`readiness_record_digests` exactly covers the manifest task set. Every task
repeats its own digest, and the corresponding content-addressed record under
`backlog/records/<digest>.readiness.json` must replay all `DOR-001` through
`DOR-012` against the exact task, snapshot, scope and peer-task ownership set.
A `PASS` string without that record and replay has no authority. The standalone
readiness command also validates the v4 task shape, but only composite preflight
has already checked the Markdown body digest and all structural invariants; its
standalone report never authorizes a state transition.

`applicable_dor_ids` may be a reviewed subset, but `DOR-011` and `DOR-012` are
always mandatory. `DOR-005`, `DOR-009` and `DOR-010` become mandatory whenever
the frozen task/scope has dependencies, baseline inputs or question/decision
bindings respectively. `applicable_dod_ids` equals the complete snapshot-pinned
DoD catalog. Before `DONE`, the lifecycle evaluator requires one exact green
task-level gate record and durable exact-attempt evidence for every ID in that
set.

The Markdown body is frozen task context and therefore participates in the task
digest; execution fields do not. Mutable run state and current budget usage do
not affect the manifest digest. Every task
must bind to the same `run_id`, `campaign_branch` and `manifest_digest`; a
mismatch is fail-closed drift. The task's `spec_snapshot_digest` and
`scope_kind`, `scope_digest` and readiness digest must also equal the run
manifest values.

R0 can prepare only `PLANNED` runs and `PLANNED`/`BLOCKED` tasks. The checked-in
activation lock deliberately rejects even `VALIDATED`/`READY` although DoR,
Git/result/review/evidence and lifecycle/completion evaluation are now
implemented read-only. The provider-neutral manager core adds committed fact
composition, an OS-held local lock, atomic-write and checkpoint-before-effect
primitives and read-only reconciliation/recovery planning. Unlocking still
requires a selected runtime, measured environment/runtime qualification, an
authenticated manager-only state-mutation/checkpoint/push path, exact human
authorization and successful supervised end-to-end evidence.

## Single writer

Only the active manager is authorized to change mutable `backlog/**` state and
the campaign branch. Workers return candidate commits; reviewers return
verdict records. This is an acceptance protocol within one shared OS trust
domain, not containment against a hostile process. The local `flock` rejects a
second cooperating manager process; it neither supplies authorization nor acts
as a distributed or hostile-process security boundary.
