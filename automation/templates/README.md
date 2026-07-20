# Inactive record templates

[Automation index](../README.md) · [Schemas](../schemas/README.md) ·
[Backlog](../../backlog/README.md)

These files are examples, not live state:

- [Foundation-plan input](foundation-plan-input.example.json)
- [Task template](task.example.md)
- [Run template](run.example.md)
- [`result.example.json`](result.example.json)
- [`review.example.json`](review.example.json)
- [`evidence.example.json`](evidence.example.json)
- [`task-done-gate.example.json`](task-done-gate.example.json)
- [`readiness-assessment.example.json`](readiness-assessment.example.json)
- [`activation-authorization.example.json`](activation-authorization.example.json)

An authorized human/manager may use them to prepare `PLANNED` records after
replacing every placeholder, selecting an existing content-addressed spec
snapshot/scope and computing every content digest. All-zero digests and
`REPLACE_WITH_...` values are deliberately invalid operational placeholders.
The readiness example is not a PASS until its typed evidence is replayed, and
the authorization example is neither authenticated approval nor an activation
operation. R0 rejects `VALIDATED`, `READY` and all later states; no template can
bypass
[`activation-lock.json`](../environment/activation-lock.json).
