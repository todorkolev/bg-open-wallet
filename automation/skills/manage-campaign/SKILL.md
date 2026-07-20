---
name: manage-campaign
description: Start, resume, or explain the BGOW implementation from canonical Git and backlog state when the user says “start implementation”, “започни имплементацията”, or asks the main Codex/Claude session to continue the implementation.
---

# Start or resume implementation

Use this procedure only in the main Codex or Claude session. Before activation,
the main session is a preparation coordinator with no mutation authority. After
a valid activation it is the single manager. Never delegate that role to a
subagent and never build or invoke a provider-neutral supervisor.

## Entry point

1. Read root `AGENTS.md`, `automation/README.md`, `backlog/README.md` and the
   exact snapshot/source locators named by the selected plan. Do not guess the
   internal system-document layout.
2. Run `git status -sb`, inspect the current branch and run
   `automation/bin/swarm status`.
3. Treat committed Markdown and Git as durable state. Chat, PIDs, sessions,
   worktree locations and branches not named by the current task are hints.
4. Preserve unrelated changes. For an existing activated run, atomically
   acquire its repository-local cooperative claim with
   `swarm manager-claim acquire <run-id> --owner <opaque-session-id>` before
   reconciliation. A second or malformed claim is an exact blocker; never
   delete or steal it. The claim is shared by local worktrees but is not
   authentication or mutation authority.

`swarm status` is a committed-state orientation command. Every response is
marked `diagnostic_only: true`, `activation_authorized: false` and
`state_mutation_authorized: false`; run the named canonical gate before the
suggested effect.

Under the current lock, status has only two operator outcomes:

- `NEEDS_PLAN`: there is no run. Produce or select the exact specification
  snapshot, then build a small reviewable foundation plan from its controlled
  IDs and source locators. List only unblocked `WP-00`/`WP-10` work,
  dependencies, owned paths and exact checks. Do not implement product features
  or decide open governance questions. Plan approval/activation is a human
  boundary.
- `BLOCKED`: report the listed blocker. Resolve it only when the repository or
  the user already supplies the missing decision/evidence; never manufacture
  authorization, qualification or credentials. A `RUN_PREFLIGHT` hint names a
  read-only gate; it does not mean the run is ready or active. Post-`PLANNED`
  state is rejected until a separately reviewed activation implementation
  updates the canonical validator and this procedure.

## Foundation preparation

When status is `NEEDS_PLAN`, carry out this recipe without asking the user to
operate the low-level tools:

1. Require a clean reviewed specification commit and record its full SHA. If no
   snapshot exists for it, export one with the specification bridge using that
   exact commit for each repository-local source ref.
2. Resolve candidate `WP-00`/`WP-10`, component, requirement, acceptance and
   decision IDs through the snapshot. Exclude every obligation with an open
   blocking decision.
3. Copy `automation/templates/foundation-plan-input.example.json` to a
   temporary draft outside durable backlog state. Fill 5–10 bounded obligations
   with exact source IDs, dependencies, component ownership roots and commands.
4. Show the exact draft and residual decisions to the user. This is the one
   required scope-approval boundary; do not write `APPROVED` on the user's
   behalf.
5. After explicit approval, seal the reviewed content with
   `swarm build-foundation-plan`, store it with `swarm store-bootstrap-plan`,
   then export the deterministic preparation-only scope. The attestation binds
   bytes but does not authenticate real-world identity.
6. Materialize `PLANNED` task/readiness/run records from the templates with
   `max_parallelism: 1`, commit the preparation checkpoint and run
   `swarm preflight <run-id>`.
7. Stop at `PLANNED` unless runtime selection, trial-ready environment evidence,
   the reviewed checkpoint/integration procedure and an explicit supervised
   trial activation are all present. P0 evidence is produced by that trial; it
   is not a prerequisite or a result claimed before the trial.

## Serial manager loop

Run only one task at a time for the first supervised campaign.

Keep the exact cooperative manager claim from reconciliation through each
checkpoint and following worker/reviewer effect. Release it only on explicit
handoff or after the manager has stopped dispatching. An interrupted session
leaves a fail-closed claim; supervised recovery must establish that the old
manager stopped before the exact owner releases it.

1. Select the first `READY` task whose dependencies are `DONE`.
2. Create a monotonic attempt bound to the exact run, task, task-contract
   digest, base commit, branch and owned/forbidden paths.
3. While holding the claim, recheck that campaign `HEAD` equals the commit just
   reconciled; a changed ref means another manager or operator acted, so stop
   and reconcile. Atomically update the manager-owned task/run files, then commit the
   `RUNNING` checkpoint before creating the worker worktree or invoking the
   worker. Push only when the approved run policy explicitly requires it.
4. Invoke one native worker with `$implement-task` and the exact immutable
   envelope. Codex uses native subagents; Claude uses its native agent
   mechanism. The workflow contract is identical.
5. Construct the proposed `VERIFYING` task record from the returned tuple, then
   validate it with `swarm verify-worker-result`: current attempt, exact
   base/candidate, actual diff, owned/forbidden paths, frozen checks and evidence
   must agree.
6. Commit `VERIFYING` before invoking a fresh native reviewer with
   `$review-task`. The reviewer receives the exact candidate and never repairs
   it.
7. Validate the complete worker/review/evidence set with
   `swarm verify-execution` and accept only a current exact `PASS`. Re-run the
   task checks on the candidate, integrate only that reviewed diff, record the
   integration SHA and durable evidence, and set `DONE` only after the task DoD
   bindings replay.
8. On `REWORK`, retain the old attempt and open the next bounded attempt. On an
   unresolved specification issue, exhausted budget, invalid result or missing
   required evidence, record an exact `BLOCKED` reason.
9. Repeat until no eligible task remains.

Never treat worker-authored `PASS`, caller JSON, a branch name or a worktree as
mutation or integration authority.

## Recovery

On a fresh session or after interruption:

1. Start from the exact run ID and campaign branch recorded in Git.
2. Fetch only when the approved repository policy permits it, then reconcile
   every non-terminal task against actual candidate/integration commits and
   committed result/review/evidence records.
   Check the existing cooperative claim first. Never silently replace a claim
   left by a possibly live manager.
3. Continue a complete current `VERIFYING` candidate. A `RUNNING` attempt with
   no usable candidate becomes an interrupted historical attempt; the next
   attempt is monotonic and every late old result is stale.
4. Do not infer success from a surviving process, session or worktree. Missing
   durable facts are either regenerated by re-running the bounded work or
   recorded as a blocker.

## Completion

Before setting or reporting `COMPLETE`:

1. Run the exact manifest/task/dependency validator.
2. Verify every accepted candidate/review/integration/evidence tuple and every
   required task-level and whole-run gate on the exact final commit.
3. Invoke `automation/bin/swarm check-completion` with facts composed from
   canonical records, not agent claims.
4. Report `COMPLETE` only for zero residual tasks and 100% manifest closure;
   otherwise continue bounded in-scope work or report honest `BLOCKED`.

Engineering completion is not regulatory approval, certification or production
authorization.

## Current repository lock

At present there is no run and the checked-in environment remains
`UNSELECTED`, `UNQUALIFIED` and `LOCKED`. In that state, prepare/explain only;
do not create `READY`/active task state or dispatch product work. A successful
preflight is read-only. Actual execution begins only after the repository
contains a reviewed plan, selected runtime, measured trial-ready environment,
reviewed checkpoint/integration procedure and explicit supervised-trial
activation. The first trial is deliberately single-session and human-supervised;
the cooperative claim rejects a second local manager but does not provide
hostile-process containment, unattended stale-claim recovery or P0
qualification before the trial finishes.
