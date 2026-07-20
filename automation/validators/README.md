# Automation validators

[Automation index](../README.md) · [Schemas](../schemas/README.md) ·
[Generator](../generators/README.md)

[`validate_automation.py`](validate_automation.py) is the dependency-free R0
validator. It checks canonical role/skill/provider structure, discovery links,
generated adapter drift and every task/run currently present under `backlog/`.
It also enforces controlled-reference, graph, scope-ordering, digest and
pre-activation state invariants that can be checked without executing product
tests.

R0 is intentionally not an execution or completion oracle. The validator
permits only `PLANNED` runs and `PLANNED`/`BLOCKED` tasks. It rejects readiness,
active, accepted and terminal implementation states until full DoR,
qualification evidence, Git object/ancestry/diff checks, durable
result/review/evidence bindings and whole-system completion checks are
implemented and reviewed.

The JSON Schema files remain the portable target contract. The bootstrap
validator implements the safe pre-activation subset directly with Python's
standard library; future activation work must retain the lock until its added
controls have equivalent fail-closed tests.
