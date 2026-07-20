# Automation validators

[Automation index](../README.md) · [Schemas](../schemas/README.md) ·
[Generator](../generators/README.md)

[`validate_automation.py`](validate_automation.py) is the dependency-free R0
validator. It checks canonical role/skill/provider structure, discovery links,
generated adapter drift, immutable spec snapshots and every task/run currently
present under `backlog/`. It resolves controlled references only against the
task-bound snapshot and never scans system-spec source files. It also enforces
graph, scope-ordering, digest and pre-activation state invariants that can be
checked without executing product tests.

[`check_markdown.py`](check_markdown.py) owns generic Markdown quality for
`automation/`, `backlog/`, `AGENTS.md` and `CLAUDE.md`: UTF-8/newlines,
whitespace, fences, tables and local links/anchors. Cross-package links are
checked for target existence without reading another package's Markdown
semantics.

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
