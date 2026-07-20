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
3. Require every obligation to be `DONE` with current reviewer `PASS`, recorded
   integration SHA and required durable/regenerable evidence.
4. Re-run all manifest-selected whole-system, integration, security and
   platform gates on the exact final commit.
5. Detect residual scope: unfinished tasks, missing acceptance coverage,
   skipped/changed gates, spec blockers, exhausted budgets or required external
   evidence not bound to the final commit.
6. Return:
   - `COMPLETE` only for 100% closure;
   - a bounded repair plan for repairable findings already inside the manifest;
   - `BLOCKED` for unresolved required scope/gates;
   - `ABORTED` for explicit stop conditions.

Never report partial implementation as complete and never turn engineering
completion into a production, regulatory or compliance approval.
