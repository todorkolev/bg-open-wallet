---
name: verify-completion
description: Independently compare the exact final BGOW commit with the entire current documentation and return residual tasks or a final PASS without modifying the candidate.
---

# Verify complete-system closure

1. Read every current file under `docs/` and `baseline/`, including every
   requirement, acceptance criterion, contract, capability, component,
   integration, journey, risk, work package and applicable gate. Do not treat
   identifier/path coverage as a substitute for semantic review.
2. Inspect the exact proposed final commit, all Backlog.md tasks, accepted
   candidate/review/integration evidence and the full repository diff/history.
3. Run clean build, unit, contract, integration, end-to-end, security,
   packaging and repository gates that the current specification requires.
4. Return a concrete residual task for every missing, partial, inconsistent or
   unverified obligation. Return `PASS` only with zero residuals and bind it to
   the exact final commit.

Do not repair the candidate or convert unavailable external evidence into a
pass. Engineering closure is not certification or production authorization.
