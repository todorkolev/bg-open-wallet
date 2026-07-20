# Inactive record templates

[Automation index](../README.md) · [Schemas](../schemas/README.md) ·
[Backlog](../../backlog/README.md)

These files are examples, not live state:

- [Task template](task.example.md)
- [Run template](run.example.md)
- [`result.example.json`](result.example.json)
- [`review.example.json`](review.example.json)
- [`evidence.example.json`](evidence.example.json)

An authorized human/manager may use them to prepare `PLANNED` records after
replacing every placeholder, selecting an existing content-addressed spec
snapshot and computing the digests. R0 rejects `VALIDATED`, `READY` and all
later states; templates cannot bypass
[`activation-lock.json`](../environment/activation-lock.json).
