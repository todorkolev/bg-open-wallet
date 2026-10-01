---
name: implement-task
description: Implement exactly one manager-assigned BGOW Backlog.md task at an exact Git base in an isolated worktree and return one candidate commit.
---

# Implement one task

1. Read `automation/roles/worker.md` and the exact committed Backlog.md task,
   base SHA, branch and allowed paths supplied by the manager.
   A `controlled-change` assignment permits only its exact declared control or
   derived paths in an isolated worktree. The manager owns state and integration,
   not the worker's substantive implementation or checks.
   Before any generation, build or focused work, create your evidence
   directory DIR (step 9) and run
   `automation/bin/swarm preflight --phase pre-work --task TASK --base A --evidence DIR`
   from your checkout inside the supported devcontainer; keep its report in
   DIR. That checkout is the worktree the manager registered for you, never a
   clone or the campaign root, and campaign `HEAD` must still be A. On a
   non-zero exit report the blockers instead of working around them.
   When the manager asks for a CRCP Phase A before A, prepare it read-only
   against the task path's last commit, naming the task, that commit's full
   SHA and `Next attempt: N`. Record history and contract delta, finding roots
   and dispositions, changed-input consumer and user coverage, required
   relations, the causal-proof plan and worktree, dependency, Demo Pending,
   immutable-section and tool-runtime receipts, plus one compact row per repair
   family, in the Phase A record or in a compact annex linked from it by locator
   and SHA-256: canonical invariant or acceptance citation; frozen AC IDs and
   their old-candidate status; affected callers and sibling source/test/fixture
   paths; proposed mechanism; executed old-candidate counterexample and a
   legitimate positive control; for a trust boundary, a negative control or
   mutation red; declared fence disposition; owner and remaining validation. A
   remedy without an executed red/green is a hypothesis: observe it cheaply only
   in an isolated, explicitly authorized diagnostic scope, never by editing an
   undeclared path or weakening isolation, and check sibling suite and fixture
   identity/lifecycle assumptions before editing a shared invariant. A required
   path outside the declared fence goes to the reviewed plan route before any
   dependent edit. Claim no A identity.
2. Read the task's current `docs/` and `baseline/` references at that base. If
   they are missing, contradictory or stale relative to the campaign branch,
   return `BLOCKED`/`STALE_TASK`; do not reinterpret them.
3. Treat any dispatch statement about what is already true as orientation, not
   fact. Verify anything you rely on before relying on it, and say so if the
   assessment is wrong.
4. For any requirement of the form *prove that X cannot happen*, first establish
   whether X can be made impossible by construction and prefer that to adding a
   guard, saying which hazard you removed rather than detected. Where that would
   need a path the task does not declare, or where a criterion names the guard
   as the mechanism, report it to the manager instead of implementing it.
5. Inspect affected code and tests. Implement the smallest complete result
   within `modified_files`, including required positive, negative and failure
   behavior.
   For an ordinary task explicitly labelled `revalidation`, instead preserve
   every tracked byte and verify the same task's most recent historical Done
   Description, AC/DoD (ignoring checkbox marks) and source scope against the
   assignment. Its prior candidate/checkpoint identify eligibility, not a current
   pass. Execute the current verification and return a distinct single empty
   commit on A using `git commit --allow-empty`. If any source repair or changed
   obligation is needed, return it to the manager for ordinary replanning;
   do not produce a nonempty revalidation candidate or reuse A as C.
6. Prove every regression this candidate adds or changes can fail. Copy the tree
   outside the repository, break the exact property the test names, run that
   single test and record the failure, always after an unmutated control that
   passes. Show the mutation hit the intended site when the string occurs more
   than once. A test that still passes when its property is broken is not
   coverage. No regression may mutate the live working tree. Place every copy
   under your unique `$HOME/bgow-scratch/copies/<task>/<attempt>/<agent-id>/`,
   never under `/tmp`, which is a RAM-backed tmpfs
   here, and delete each copy once its result is recorded.
7. Before costly gates, run cheap focused checks of the changed behavior and
   affected completion/recovery transitions. For workflow changes, cover
   dispatch through candidate and accepted Done or Demo Pending, claim recovery
   and final-gate refusals in existing test fixtures. Record these in the
   existing CRCP, not a new review layer. Fix the complete related finding set.
   Run every applicable task verification command. Never weaken an oracle to
   obtain a pass.
   Do not wait for an intermediate human demo or claim one occurred. Return
   engineering evidence for the exact candidate; the manager can integrate it
   as `Demo Pending` when only named human-demo ACs remain, then close those
   criteria in the single final campaign walkthrough.
8. Inspect the diff for out-of-scope files, secrets, PII, temporary bypasses and
   unpinned dependencies. Stage exactly that diff. When A Notes record
   `CRCP Phase A: TRIGGERED`, first freeze Phase B as `DIR/CRCP-PHASE-B.json`
   with a `CRCP-PHASE-B.json.sha256` sidecar. Its JSON keys are `schema`
   (`bgow.crcp-phase-b.v1`), `task`, `base`, `attempt`, `phase_a` (the Notes
   `locator` and `sha256`), `findings` (`id`, `consumers`, `disposition`),
   `consumers` (each changed path to its consumers), `actors`, `journeys`,
   `evidence` (absolute `locator` and `sha256` of each transferred file),
   `controls` (`id`, `finding`, `kind`, `argv`, `inputs` digests,
   `environment`, `exit`, `log` under DIR and `log_sha256`, plus the intended
   `rule` of each digest-recomputed negative), `changed_paths`,
   `staged_diff_sha256` and `gate_plan`. Give every finding a positive and a
   causal negative control; a negative's log is its unedited preflight JSON
   report, not ready and with `blockers` exactly `[rule]`. Never record
   personal identifiers, credentials or payloads. Then rerun the pre-work
   command with `--phase pre-candidate` from the same worktree and create one
   Conventional Commit candidate only after it exits 0.
9. Return task ID, attempt, base/candidate SHAs, changed paths, command results,
   evidence and blockers. Return `READY_FOR_REVIEW`, never `PASS`, `DONE` or
   `COMPLETE`. Keep the completion message normally within 400 words; retain full
   logs and regression proofs outside the repository at
   `$HOME/bgow-scratch/evidence/<task>/<attempt>/<agent-id>/`, separate from the
   disposable test copies in step 6. Report the execution environment and paths
   for manager collection; do not delete retained evidence with test copies.
   Required committed product evidence still follows task scope. Report
   meaningful changes, questions and blockers during work; do not stream a
   transcript of routine commands to the manager.

Never edit the campaign branch, task state, canonical docs, baseline,
`.gitmodules` or anything below `upstream/`. Automation and derived docs require
their exact controlled-change scope; regenerate agent adapters from the roles
rather than editing generated files directly.
