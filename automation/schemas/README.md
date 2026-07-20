# Automation schemas

[Automation index](../README.md) · [Task/run model](../spec/task-run-model.md) ·
[Templates](../templates/README.md)

The JSON Schema 2020-12 contracts are:

- [`role.schema.json`](role.schema.json) — canonical role front matter;
- [`provider.schema.json`](provider.schema.json) — provider adapter mapping;
- [`task.schema.json`](task.schema.json) — task contract and execution state;
- [`run.schema.json`](run.schema.json) — immutable manifest and run state;
- [`result.schema.json`](result.schema.json) — worker candidate result;
- [`review.schema.json`](review.schema.json) — independent reviewer verdict;
- [`evidence.schema.json`](evidence.schema.json) — exact-commit evidence record.

The producer/consumer snapshot contract is intentionally not owned here. It is
[`backlog/schemas/spec-snapshot.schema.json`](../../backlog/schemas/spec-snapshot.schema.json),
and task/run schema version 3 binds it through `spec_snapshot_digest`, the
compiled `release_scope_digest` and exact `coverage_digest`. The derived scope
contract is
[`backlog/schemas/release-scope.schema.json`](../../backlog/schemas/release-scope.schema.json).

Markdown front matter contains a JSON object between `---` delimiters. JSON is
a YAML subset, so tickets remain Markdown/YAML compatible while the bootstrap
validator stays dependency-free.

These schemas are executable contracts, not documentation-only examples.
[`tools/json_schema.py`](../../tools/json_schema.py) implements the reviewed
JSON Schema 2020-12 subset used here and rejects unsupported keywords
fail-closed. Domain-specific validators then enforce cross-file digests,
provenance, lifecycle and exact scope semantics that JSON Schema alone cannot
express.
