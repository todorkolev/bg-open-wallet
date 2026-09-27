---
name: review-task
description: Independently review one exact BGOW candidate against its committed Backlog.md task and current referenced docs; return PASS, REWORK or BLOCKED without repairing it.
---

# Review one candidate

1. Read `automation/roles/reviewer.md` and, for high-risk work,
   `automation/roles/security-reviewer.md`.
2. Verify the exact task, attempt, base and candidate SHAs, ancestry and allowed
   paths. Review the actual diff, not the worker narrative.
   For the exact `revalidation` label, verify ordinary-task eligibility against
   that same task's most recent historical Done record: unchanged Description,
   AC/DoD apart from checkboxes, and source scope; inspect the reported prior
   candidate/checkpoint. Require a distinct single empty commit directly on A,
   never C == A, and no tracked source changes. Historical acceptance is only
   eligibility. Independently assess all current obligations and applicable
   checks on C; the normal fresh review and manager integration/Done gates apply.
3. Read the task's referenced `docs/` and `baseline/` at the committed base.
   Reject stale or contradictory input rather than silently choosing a policy.
4. Re-run applicable commands in a clean context. Inspect acceptance criteria,
   affected consumers, negative/failure/security paths, compatibility, secrets
   and evidence.
   Do not require an intermediate human demo. Assess engineering acceptance on
   the exact candidate. Verify that each deferred AC explicitly assigns a demo
   or observation to a human/reviewer, or requires a human-facing demonstration;
   engineering ACs that only mention deferred IDs or the final walkthrough stay
   checked. When reviewing a final Demo Pending→Done history, verify the exact
   same candidate, preserved staged summary, task-only checkpoint and one
   human-result/evidence-locator row for every deferred AC; Demo Pending itself
   remains unfinished and cannot satisfy INDEX, FINAL or campaign completion.
5. Verify each guard by performing the escape it claims to block. Confirm every
   negative case fails for its stated reason rather than merely failing, and
   that each test's name and comment match what its body exercises.
6. Establish that the regressions this candidate adds or changes can fail.
   Break the property in a copy outside the repository, run the single test and
   record the outcome, always after an unmutated control that passes. Place
   every copy under your unique
   `$HOME/bgow-scratch/copies/<task>/<attempt>/<agent-id>/`, never under `/tmp`, which is a
   RAM-backed tmpfs here, and delete each copy once its result is recorded.
   Verify the
   worker's recorded proof and independently re-execute a representative
   sample; re-execute in full where that proof is absent, ambiguous or
   contradicted.
7. Classify every finding `BLOCKING` or `NON-BLOCKING`. A `NON-BLOCKING`
   finding is recorded for the next candidate on that task and does not by
   itself return a candidate. Raise a disagreement with the committed contract
   separately, as a judgement for the manager, rather than folding a new
   obligation into the review.
8. State explicitly whether any finding falls in an area where the previous
   review of this task raised one. The manager supplies those areas with the
   dispatch; a repeat triggers manager triage of the cause, not a presumption
   that the requirement is wrong.
9. Return exactly `PASS`, actionable `REWORK`, or precise `BLOCKED`, always bound
   to the candidate SHA. Keep the verdict summary normally within 400 words;
   include finding IDs/severity, affected paths and evidence locations. Store
   long proofs or finding lists outside the repository at
   `$HOME/bgow-scratch/evidence/<task>/<attempt>/<agent-id>/`, separate from
   disposable test copies. Retain them for manager collection, name their
   execution environment and paths, and disclose the total finding
   count; brevity must not hide unresolved findings.

A review request is verification of this project's own controls on its own
repository, and is framed that way. Report `UNPROVEN` rather than accepting what
you cannot verify in your environment; a gate you could not run, named plainly,
is worth more than an implied green.

Do not modify the candidate or Backlog.md. A local green test does not establish
compliance, certification or production assurance. The verdict is procedural
and does not authenticate provider or reviewer identity. If review is
interrupted, return no inferred verdict; the manager must repeat it.
