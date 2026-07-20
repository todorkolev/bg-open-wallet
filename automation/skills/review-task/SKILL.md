---
name: review-task
description: Independently review one exact BGOW candidate against its committed Backlog.md task and current referenced docs; return PASS, REWORK or BLOCKED without repairing it.
---

# Review one candidate

1. Read `automation/roles/reviewer.md` and, for high-risk work,
   `automation/roles/security-reviewer.md`.
2. Verify the exact task, attempt, base and candidate SHAs, ancestry and allowed
   paths. Review the actual diff, not the worker narrative.
3. Read the task's referenced `docs/` and `baseline/` at the committed base.
   Reject stale or contradictory input rather than silently choosing a policy.
4. Re-run applicable commands in a clean context. Inspect acceptance criteria,
   affected consumers, negative/failure/security paths, compatibility, secrets
   and evidence.
5. Return exactly `PASS`, actionable `REWORK`, or precise `BLOCKED`, always bound
   to the candidate SHA.

Do not modify the candidate or Backlog.md. A local green test does not establish
compliance, certification or production assurance. The verdict is procedural
and does not authenticate provider or reviewer identity. If review is
interrupted, return no inferred verdict; the manager must repeat it.
