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

[`preflight.py`](preflight.py) is the composite, exact-run operator gate. For
one canonical `backlog/runs/BGOW-RUN-NNN.md` in `PLANNED`, it runs the
repository structural validator, verifies the content-addressed snapshot by
replaying its pinned Git sources, verifies the release scope by deterministic
recompilation and checks that both artifacts match the run's snapshot/profile/
scope tuple. Structural validation also recomputes exact task coverage and its
`coverage_digest`.

Preflight is race-conscious and fail-closed: before structural validation it
pins the exact bytes of the run and every canonical task named by its manifest,
then compares all of them after structural validation and again after replay.
It rejects unsafe run/task IDs, missing, symlinked or non-regular records,
mutation or deletion during either phase, any tuple mismatch and every state
other than `PLANNED`. Its `PREFLIGHT_OK` result always contains
`activation_authorized: false`; it is evidence about an immutable plan, never
an activation transition or authorization.

The exact-run boundary also requires `scope_kind: RELEASE` in schema version 3.
`BOOTSTRAP` remains reserved until a dedicated scope producer and coverage
contract exist, so changing only the manifest label cannot narrow a release
scope.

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
