# Roles and authority

[Automation index](../README.md) · [Lifecycle](lifecycle.md) ·
[Canonical roles](../roles/manager.md)

The policy IDs below are stable references used by canonical role files.
Provider adapters may render the role text but may not change these rights.

| ID | Rule |
|---|---|
| `AE-AUTH-001` | Exactly one main-session manager writes mutable backlog state and the campaign branch. |
| `AE-AUTH-002` | A worker changes only its assigned branch/worktree and declared owned paths. |
| `AE-AUTH-003` | A worker claim cannot establish `PASS`, `DONE`, `COMPLETE` or `COMPLIANT`. |
| `AE-AUTH-004` | An independent reviewer evaluates the exact candidate in a clean context and never repairs it. |
| `AE-AUTH-005` | Only the manager integrates the current reviewed candidate and records the resulting integration SHA. |
| `AE-AUTH-006` | Deterministic schema, graph, path, test, evidence and completion gates fail closed. |
| `AE-AUTH-007` | Agents do not create legal, institutional, trust, cryptographic-profile or compliance decisions. |
| `AE-AUTH-008` | A spec ambiguity/contradiction blocks the affected dependency cone; it is not silently resolved in code. |
| `AE-AUTH-009` | Production credentials, identity-bearing data, signing authority and promotion remain outside an implementation run. |
| `AE-AUTH-010` | Native agent files are generated adapters; canonical role/skill text is edited once under `automation/`. |

## Role matrix

| Role | Produces | Cannot produce |
|---|---|---|
| Human product/governance owner | frozen decisions, activation and final promotion | silent mid-run requirement changes |
| Manager | attempts, dispatch, reconciliation, integration and state transitions | new frozen scope or self-waived gates |
| Worker | candidate commit and structured implementation result | accepted state or compliance verdict |
| Independent reviewer | `PASS`, `REWORK` or `BLOCKED` verdict plus evidence | candidate fixes or task-state edits |
| Security reviewer | focused independent findings/verdict for selected high-risk tasks | product/legal decision or candidate edits |
| Deterministic tooling | reproducible pass/fail facts | interpretation of missing requirements |

The manager is intentionally not a native spawnable subagent. Codex or Claude
main session assumes it only through the `manage-campaign` skill after a valid
run is activated.

The checked-in provider-neutral manager package does not confer that role or
activate the skill. It composes committed facts, evaluates proposals, exposes a
checkpoint-before-invocation protocol and produces read-only reconciliation
plans, but its write attempt is hard-blocked. A local manager lock prevents a
second cooperating process from entering that boundary; it does not
authenticate the holder, select a provider or grant `AE-AUTH-001` authority.
