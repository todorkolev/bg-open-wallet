# Implementation automation

[Project home](../README.md) · [Task ledger](../backlog/README.md) ·
[Delivery model](../docs/delivery/README.md)

This is a small, provider-neutral workflow for implementing the entire current
repository specification. The main Codex or Claude session is the manager;
there is no supervisor service, workflow database or copied specification.

```text
current docs + baseline
          │
          ▼
 main Codex/Claude manager ──► Backlog.md tasks + Git checkpoints
          │
          ├──► worker worktree ──► exact candidate
          │                         │
          └──────── reviewer ◄──────┘
                    │
              integrate / rework
                    │
          final current-doc review
             COMPLETE | BLOCKED
```

## Entry point

The canonical development shell is the
[`.devcontainer/`](../.devcontainer/README.md) environment accepted by
[ADR-002](../docs/architecture/adr/ADR-002.md). When that environment is used,
the main provider session runs or attaches inside it; application processes use
separate inner containers, while the Git/Backlog.md campaign lifecycle below
remains provider-neutral and unchanged.

The user says only:

> Implement the complete system end to end.

That is the campaign authorization. The main session performs preflight,
creates the full Backlog.md plan, independently reviews coverage, implements,
reviews, repairs and integrates without routine approval questions. It stops
only for an emergency instruction or a real external blocker that cannot be
resolved from the repository or environment.

Repository preflight checks committed repository state, documentation,
governance and the task ledger. It does not prove provider access, credentials,
resources, product toolchains or external test systems; the manager measures
those environment facts separately before dispatch.

“One session” means one user-facing manager campaign. Internally the manager
uses short worker/reviewer contexts one task at a time and can recover after
interruption from committed Backlog.md and Git state.

Foundation work is simply the first dependency layer of normal tasks. There is
no `BOOTSTRAP` agent, scope or lifecycle.

## Durable model

- `docs/` and `baseline/` describe what must be built now.
- Backlog.md stores the milestone, tasks, dependencies, acceptance criteria,
  plans, status and final summaries.
- Git stores checkpoints, candidates, integrations and recovery history.
- Native Codex/Claude agents execute one committed task or one exact review.

If documentation changes during a campaign, remaining work is replanned against
the new current files. The system never selects an old documentation snapshot.

Backlog.md `1.48.0` is pinned under this directory. It is used only as the
Markdown task ledger and optional local board. We do not use its MCP server,
browser service, auto-commit, remote operations or suggested human approval
checkpoints. Task mutations go through the public CLI; deterministic checks
read its documented Markdown format without importing internal JavaScript.
The manager never uses Backlog.md task `archive` or `complete`; those shortcuts
can hide work or bypass the evidence-bearing `task edit` transition.

## Serial task loop

The first lean runtime deliberately executes one implementation task at a time:

```text
task edit → commit checkpoint A → worker creates candidate C from A
             campaign HEAD stays A while C is validated and reviewed
          PASS → fast-forward A to exact C → task edit Done → state commit
        REWORK → keep C unintegrated → new attempt checkpoint → new candidate
```

`A` cannot be written into the task before it exists: it is the commit produced
by the active-task checkpoint. The manager reads the resulting SHA and supplies
it to the worker and reviewer. After integration, the task's Final Summary
records the exact replayable fields:

```text
Attempt: N
Assigned base: A
Candidate commit: C
Reviewed candidate: C
Review verdict: PASS
Verification result: PASS
Integration commit: C
```

The evidence-bearing `Done` checkpoint is exactly one non-merge commit directly
on `C` and changes only that task file. The validator rejects a clean net diff
that hides an intermediate commit or mixes unreviewed work into this state
transition. Headings, checkboxes and evidence-like fields inside Markdown code
fences are treated as examples, never as ledger control data.

There is no Backlog `Review` commit before integration, because that
would move campaign `HEAD` away from `A` and make the exact fast-forward
impossible. If the manager or reviewer is interrupted, the independent review
is repeated before integration. Recovery derives `A` from the last commit at or
before current `HEAD` that changed the exact task path; it never assumes
`HEAD == A`. A crash after fast-forward but before the `Done` commit leaves
`HEAD == C` while the task still says `In Progress`, so the manager replays the
`A → C` checks and review before recording the missing evidence state.

Ordinary tasks use a bounded worker. A task labelled `controlled-change` uses
the same `A → C → review → fast-forward → Done` sequence, but the main manager
creates `C` in an isolated worktree. This narrow mode covers required WP-10 and
WP-90 changes under automation, generated agent paths, Backlog configuration
and the derived evidence/threat-model/data-inventory directories named by the
delivery plan. It still requires an independent reviewer and exact declared
paths, and cannot alter Backlog task/milestone state, baseline, requirements or
governance decisions.

Every campaign start and recovery reruns a semantic planning review before the
next dispatch. It compares outstanding tasks with every current file under
`docs/` and `baseline/`, explicitly including requirements, acceptance criteria,
contracts, capabilities, components, integrations, journeys, risks, work
packages and gates. The deterministic ID/path report is only a smoke check: it
cannot prove correct decomposition or implementation. Reviewer `PASS` records
a procedural independent assessment bound to a commit; it does not authenticate
the reviewer or turn text supplied by the manager into external authority.

## Useful commands

```bash
make install-dev

automation/bin/swarm status
automation/bin/swarm preflight --phase plan
automation/bin/swarm preflight --phase dispatch

automation/bin/backlog task list --plain
automation/bin/backlog task view BGOW-001.01 --plain

automation/bin/swarm manager-claim acquire BGOW-001 \
  --owner SESSION_ID --token RANDOM_TOKEN
automation/bin/swarm manager-claim renew BGOW-001 \
  --owner SESSION_ID --token RANDOM_TOKEN

automation/bin/swarm verify-candidate BGOW-001.01 \
  --base BASE_SHA --candidate CANDIDATE_SHA
automation/bin/swarm check-completion
automation/bin/swarm validate
```

The renewable manager claim rejects a competing acquisition and reduces
accidental dual-manager writes when every manager obeys renew-before-effect.
The check-to-mutation interval is cooperative, not a fencing or security
transaction; the claim does not authenticate identity or contain a hostile
process. Worktrees isolate ordinary diffs, not malicious code.

## Safety that remains

- one manager owns task state and campaign integration;
- execution is serial, with one active implementation task/candidate;
- every worker starts from an exact committed task/base and stays within its
  declared paths;
- required control-path work uses the explicit manager-executed
  `controlled-change` mode and still receives a fresh independent review;
- every candidate gets a fresh independent review before integration;
- task state is checkpointed before agent dispatch;
- stale, non-descendant, protected-path and out-of-scope candidates are
  rejected;
- changed symlink, gitlink and other non-regular tree entries are rejected
  unless a future explicit controlled workflow defines their trust boundary;
- every candidate is exactly one non-merge commit directly on its assigned
  base, so a clean net diff cannot hide forbidden intermediate history;
- every `Done` checkpoint is exactly one non-merge, task-file-only commit
  directly on its reviewed candidate;
- final closure semantically reviews every current `docs/` and `baseline/` file,
  including requirements, acceptance criteria, contracts, capabilities,
  components, integrations, journeys, risks and work packages;
- checked boxes alone never establish completion: the final reviewer binds a
  `PASS` to the exact implementation commit, and the following state-only
  commit may change only the campaign task while recording zero residuals.

No implementation campaign is currently created by this refactor. Current open
P0 governance decisions remain visible in preflight and block the tasks that
declare them. Foundation tasks with `Blocking decisions: none` may remain
runnable within the strictly synthetic/default boundary defined by the current
documentation.
