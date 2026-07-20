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
replaying its pinned Git sources, verifies the selected BOOTSTRAP or RELEASE
scope by deterministic recompilation and checks that all artifacts match the
run's generic scope tuple. Structural validation also recomputes exact task
coverage and every manifest-pinned readiness assessment.

Preflight is race-conscious and fail-closed: before structural validation it
pins the exact bytes of the run, every canonical task/readiness record and the
environment/runtime-selection records named by its manifest, then compares
them after structural validation and replay. It rejects unsafe IDs, missing,
symlinked or non-regular records, mutation or deletion during either phase,
any tuple mismatch and every state other than `PLANNED`. Its `PREFLIGHT_OK`
result always contains
`activation_authorized: false`; it is evidence about an immutable plan, never
an activation transition or authorization.

The remaining validators are also read-only:

- [`readiness.py`](readiness.py) replays exactly `DOR-001` through `DOR-012`
  from a content-addressed assessment and the exact task/snapshot/scope facts;
  standalone PASS is diagnostic and composite preflight remains required;
- [`execution_facts.py`](execution_facts.py) verifies Git ancestry and changed
  tree entries, ownership boundaries and exact result/review/evidence
  bindings for one attempt. Both operational CLI paths bind the canonical task
  to exact committed `HEAD`: `verify-worker-result` permits only the proposed
  `RUNNING → VERIFYING/BLOCKED` delta, while full `verify-execution` consumes a
  committed current `VERIFYING` checkpoint;
- [`lifecycle_oracle.py`](lifecycle_oracle.py) is a pure transition and final
  completion evaluator over an already validated fact bundle, including exact
  evidence for every frozen task-level DoD gate;
- [`activation_authorization.py`](activation_authorization.py) checks an
  expiring claimed human authorization against the exact reviewed PLANNED
  manifest commit, campaign branch and qualification/runtime tuple; it does
  not authenticate that identity. Its default pushed-branch check queries the
  exact `refs/heads/...` SHA from `origin`; a locally forged remote-tracking ref
  is not proof;
- [`lifecycle_cli.py`](lifecycle_cli.py) exposes transition/completion reports
  without writing state.

These controls do not constitute an operational manager, provider runtime or
qualification result. The structural validator still permits only `PLANNED`
runs and `PLANNED`/`BLOCKED` tasks under the checked-in lock. No validator
dispatches an agent, mutates Markdown/Git state or authorizes activation.
Lifecycle CLI fact JSON is caller-supplied and unauthenticated; a future trusted
manager must assemble it from canonical committed records and validated runner
outputs.

The JSON Schema files remain the portable target contract. The validators
implement the reviewed fail-closed subset directly with Python's standard
library. Any future activation/state writer must retain the lock until runtime
qualification and end-to-end failure testing have independently passed.
