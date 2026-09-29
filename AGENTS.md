# Repository agent instructions

- `docs/` and `baseline/` are the current product, architecture, contract and
  evidence truth. Read them directly; do not copy them into an automation
  snapshot or implement an older document version.
- When the user explicitly says “start implementation”, “започни
  имплементацията”, or asks for the complete system to be implemented, the main
  Codex or Claude session follows `automation/skills/manage-campaign/SKILL.md`.
  That single request authorizes the implementation campaign; normal task,
  plan, review and rework steps do not require further user approval.
- Backlog.md under `backlog/` is the only task ledger. Use
  `automation/bin/backlog` for task mutations. During a campaign only the main
  manager changes task state or the campaign branch. Never use Backlog.md task
  `archive` or `complete`; record the required evidence and use `task edit`.
- The main session is the manager. Delegate substantive investigation, planning
  drafts, implementation, checks and independent review to workers. The manager
  alone owns the lease, ledger, acceptance and integration; never share its
  credentials or delegate overall campaign ownership to a subagent
  or start a repository supervisor service. The first lean runtime is serial:
  at most one implementation task and candidate are active at a time.
- A task labelled `controlled-change` is implemented by an assigned worker on an
  isolated candidate branch, then reviewed in a fresh context. This is the only
  task mode that may touch declared `automation/`, agent adapter, Backlog
  configuration or derived `docs/evidence/artifacts/`, `docs/threat-models/`
  and `docs/data-inventories/` paths. It may never change `baseline/`, canonical
  requirements/governance docs, `backlog/tasks/` or `backlog/milestones/`.
- A worker changes only its assigned branch/worktree and the paths declared by
  its committed task. Only `controlled-change` permits its exact declared
  control/derived paths; canonical docs, baseline and task state stay forbidden.
  A reviewer evaluates the exact candidate commit and never repairs it.
- Before worker dispatch, commit the active-task checkpoint `A`; only then read
  `A` as the attempt base. Keep campaign `HEAD` at `A` while candidate `C` is
  validated and independently reviewed. Fast-forward `A` to exact `C` only
  after `PASS`, then commit the task's `Done` state and evidence. Do not create
  a pre-integration `Review` state commit. If review is interrupted, repeat it.
  During recovery derive `A` from the last commit that changed the task path;
  after a post-fast-forward crash, `HEAD` may already be `C`.
- On every start or recovery, independently compare the outstanding task graph
  with every current file under `docs/` and `baseline/`, including journeys and
  risks. Mechanical ID/path coverage is only a smoke check. If documentation
  changes, update the remaining plan; never fall back to a frozen snapshot.
- Continue the authorized engineering campaign without intermediate human
  demos or routine approvals. An accepted `Demo Pending` predecessor permits
  ordinary engineering, including controlled changes and provisional RC, to
  finish `Done` when that task has no pending demo of its own. INDEX and FINAL
  require every transitive predecessor `Done`; campaign completion remains
  all-Done. Collect human evidence only in the single final walkthrough.
- A technical failure starts bounded worker recovery. Before costly gates,
  exercise changed behavior and affected acceptance/recovery transitions with
  cheap focused checks; consolidate related findings using the existing CRCP.
  Do not repeat valid exact-candidate gates or restart active work on a wakeup.
- Report `COMPLETE` only after every task, acceptance item, Definition of Done,
  current-document coverage check, repository gate and independent final review
  passes on the exact final commit. Otherwise continue or report exact
  `BLOCKED`. Reviewer `PASS` is a procedural, unauthenticated assessment;
  engineering completion is not certification or production approval.
- No campaign exists merely because this automation is present. Outside an
  explicit implementation request, follow the user's requested repository work
  normally and do not create implementation tasks.
- `.codex/agents/` and `.claude/agents/` are generated from
  `automation/roles/`; never edit them directly. Preserve unrelated changes and
  use Conventional Commits.
- Run `make verify-docs` for system-document changes,
  `make verify-automation` for automation or backlog changes, and `make verify`
  plus `git diff --check` for cross-package changes.
  The sole planning exception is the strict
  [To Do Implementation Plan-only route](automation/skills/manage-campaign/SKILL.md#plan-only-validation):
  a worker runs current ledger/history/docs validation and preflight while
  retaining explicitly verified unchanged-input unit evidence. The manager
  collects those receipts; it does not run substantive validation itself.
