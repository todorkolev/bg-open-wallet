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

In addition, every ID in the immutable task `applicable_dod_ids` set requires
one exact task-level gate record bound to the current attempt and accepted
candidate/integration commit, with non-empty green evidence that resolves to the
same tuple. The IDs are therefore enforced state input, not descriptive task
metadata.

Worker verification output is a claim. Reviewer verdicts are `PASS`, `REWORK`
or `BLOCKED`; task states are a separate namespace. Product traceability
statuses such as `IMPLEMENTED`, `VERIFIED` and `COMPLIANT` remain separate and
continue to follow the canonical evidence policy.

## Final completion oracle

[`lifecycle_oracle.py`](../validators/lifecycle_oracle.py) now implements the
deterministic closure decision over an explicit fact bundle. It is deliberately
pure: it neither reads Git nor executes product/integration/security commands,
and it cannot authenticate arbitrary caller-supplied facts. Exact Git
ancestry/diff/path and result/review/evidence provenance must first pass
[`execution_facts.py`](../validators/execution_facts.py); whole-system gate
facts must come from their declared runners.

`check-completion STATE FACTS` is consequently a diagnostic pure-function
interface. A caller can fabricate a JSON claim; a `PASS` from that command alone
is never durable evidence and never authorizes a write. The checked-in
committed-fact composer loads the complete canonical record set from one exact
Git commit, rejects repository-wide duplicate tuples, excludes/reports stale
attempt records, requires state-appropriate result/review/DoD records, invokes
the readiness and execution validators and binds every consumed blob in
deterministic provenance. Unknown extensions and records without an exact
run/task owner are rejected. A backlog with multiple planned/historical runs is
canonically valid but blocks reconciliation until cross-run
snapshot/scope/readiness replay is implemented. The composer does not replay snapshot source-ref Git provenance,
turn recorded command outputs into authenticated runner facts or checkpoint
accepted state in Git.

The checked-in activation lock still prevents a real task from becoming
`DONE` or a run from becoming `COMPLETE`. The oracle reports whether a proposed
transition is allowed; it is not a lifecycle state writer or qualification
claim.

The manager write boundary recomposes those committed facts under the local
manager lock and refuses every write, checkpoint and external effect in R0.
The separate dispatch protocol checks that a checkpoint receipt exactly binds
the request before an adapter call, but no production checkpoint writer,
provider adapter, candidate integrator or push implementation is present.
Consequently a reviewed worker result is still not an integrated result.
Recorded ancestry for an already-DONE task also cannot prove that the
integration commit contains no additional unreviewed changes; that requires the
future manager's reviewed merge/apply policy.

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
The current record validator distinguishes worker/reviewer producer roles but
does not authenticate provider session identity; the selected runtime must
demonstrate and bind that identity during qualification before autonomous
review can rely on it. Likewise, `execution_facts.py` proves exact Git and record
bindings but does not execute the recorded commands or authenticate the bytes
behind `stdout_digest`, `stderr_digest` or `artifact_digest`; trusted runners and
retained artifacts must establish those facts during qualification.
