# Verification and evidence

[Automation index](../README.md) · [Lifecycle](lifecycle.md) ·
[Qualification](qualification.md)

Correctness is established against a frozen task/run contract, not by an
agent's confidence statement.

## Task acceptance

The manager may record `DONE` only when all of the following hold:

1. the candidate belongs to the current attempt and exact base;
2. its changed paths are within the declared scope and contain no forbidden
   state/spec/credential changes;
3. an independent reviewer evaluated the exact candidate in a clean worktree;
4. all manifest-owned deterministic commands and applicable external gates
   passed;
5. the candidate was applied to the campaign branch and the resulting
   integration SHA was recorded;
6. required evidence is durable or reproducibly regenerable.

Worker verification output is a claim. Reviewer verdicts are `PASS`, `REWORK`
or `BLOCKED`; task states are a separate namespace. Product traceability
statuses such as `IMPLEMENTED`, `VERIFIED` and `COMPLIANT` remain separate and
continue to follow the canonical evidence policy.

## Final completion oracle

This section defines the required future oracle. It is not implemented by R0;
the activation lock prevents a task from becoming `DONE` or a run from
becoming `COMPLETE` until the bindings and executable gates below exist.

`COMPLETE` requires one exact final commit and:

- 100% manifest task/dependency closure;
- no task in a non-terminal or false-`DONE` state;
- all required result, review and evidence bindings present;
- whole-system/integration/security checks selected by the assurance policy;
- no residual scope, unresolved spec blocker or exceeded budget;
- reproducibility from a clean checkout and, where required, a qualified
  external platform runner.

If any predicate is false, the legal outcomes are bounded repair, `BLOCKED` or
`ABORTED`. Partial implementation is never reported as complete.

## Independence levels

A separate role/session and clean worktree provide review-context
independence, not host or provider independence. A different host, model,
provider or human is required only when the frozen assurance policy says so.
