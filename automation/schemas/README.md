# Automation schemas

[Automation index](../README.md) · [Task/run model](../spec/task-run-model.md) ·
[Templates](../templates/README.md)

The JSON Schema 2020-12 contracts are:

- [`role.schema.json`](role.schema.json) — canonical role front matter;
- [`provider.schema.json`](provider.schema.json) — provider adapter mapping;
- [`task.schema.json`](task.schema.json) — task contract and execution state;
- [`run.schema.json`](run.schema.json) — immutable manifest and run state;
- [`readiness-assessment.schema.json`](readiness-assessment.schema.json) —
  content-addressed Definition-of-Ready assessment;
- [`result.schema.json`](result.schema.json) — v2 worker candidate result;
- [`review.schema.json`](review.schema.json) — v2 independent reviewer verdict;
- [`evidence.schema.json`](evidence.schema.json) — v2 exact-commit evidence;
- [`task-done-gate.schema.json`](task-done-gate.schema.json) — exact task-level
  Definition-of-Done gate result and evidence binding;
- [`activation-authorization.schema.json`](activation-authorization.schema.json)
  — expiring human authorization bound to one reviewed manifest commit.

The producer/consumer snapshot contract is intentionally not owned here. It is
[`backlog/schemas/spec-snapshot.schema.json`](../../backlog/schemas/spec-snapshot.schema.json).
Task/run schema version 4 binds it through `spec_snapshot_digest`, generic
`scope_kind` + `scope_digest`, exact `coverage_digest`, task-contract digests
and readiness-record digests. Derived scope contracts are
[`release-scope.schema.json`](../../backlog/schemas/release-scope.schema.json)
and the preparation-only
[`bootstrap-scope.schema.json`](../../backlog/schemas/bootstrap-scope.schema.json);
the latter is produced from
[`bootstrap-plan.schema.json`](../../backlog/schemas/bootstrap-plan.schema.json).

Markdown front matter contains a JSON object between `---` delimiters. JSON is
a YAML subset, so tickets remain Markdown/YAML compatible while the bootstrap
validator stays dependency-free.

These schemas are executable contracts, not documentation-only examples.
[`tools/json_schema.py`](../../tools/json_schema.py) implements the reviewed
JSON Schema 2020-12 subset used here and rejects unsupported keywords
fail-closed. Domain-specific validators then enforce cross-file digests,
provenance, lifecycle and exact scope semantics that JSON Schema alone cannot
express.
