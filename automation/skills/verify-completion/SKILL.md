---
name: verify-completion
description: Evaluate whether an exact BGOW campaign commit has complete manifest closure and required evidence; use only during FINAL_VERIFYING before a manager records COMPLETE, BLOCKED, or ABORTED.
---

# Verify Completion

## Completion oracle

1. Read `automation/spec/verification-and-evidence.md` and the immutable run
   manifest.
2. Validate the manifest/task graph and bind every task to the same run,
   campaign branch, manifest digest and final ancestry.
3. Use `verify-execution` (or its library) to establish exact Git ancestry,
   diff/path and result/review/evidence facts for every accepted attempt; never
   pass agent-authored claims directly to the completion oracle.
4. Require every obligation to be `DONE` with current reviewer `PASS`, recorded
   integration SHA, required durable/regenerable evidence and one exact green
   accepted-commit record for every frozen task-level DoD ID.
5. Re-run all manifest-selected whole-system, integration, security and
   platform gates on the exact final commit.
6. Assemble the independently validated fact bundle and run the deterministic
   completion oracle (`automation/bin/swarm check-completion`). The oracle is a
   pure consumer; it does not execute or authenticate the preceding gates and
   its report never authorizes state mutation. Never substitute arbitrary
   caller JSON for canonical records and qualified-runner evidence.
7. Detect residual scope: unfinished tasks, missing acceptance coverage,
   skipped/changed gates, spec blockers, exhausted budgets or required external
   evidence not bound to the final commit.
8. Return:
   - `COMPLETE` only for 100% closure;
   - a bounded repair plan for repairable findings already inside the manifest;
   - `BLOCKED` for unresolved required scope/gates;
   - `ABORTED` for explicit stop conditions.

Never report partial implementation as complete and never turn engineering
completion into a production, regulatory or compliance approval.
