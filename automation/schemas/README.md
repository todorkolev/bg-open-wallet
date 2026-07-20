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
and task/run schema version 2 binds it only through `spec_snapshot_digest`.

Markdown front matter contains a JSON object between `---` delimiters. JSON is
a YAML subset, so tickets remain Markdown/YAML compatible while the bootstrap
validator stays dependency-free.
