# Development среда и agent isolation

> **Статус:** SIMPLIFIED DESIGN MATERIALIZED
>
> **Версия:** 1.0
>
> **Дата:** 20.07.2026 г.
>
> **Runtime authority:** [`automation/`](../../automation/README.md)

[← Работни драфтове](README.md) ·
[Canonical technology stack](../architecture/implementation-technology-stack.md) ·
[Implementation workflow](agent-implementation-and-automation-plan.md) ·
[Wiki home](../README.md)

Целевият първи runtime е една implementation машина/container с една главна
Codex сесия; същият договор работи и с Claude. Не са нужни Kubernetes,
Temporal, coordination database, nested Docker или resident supervisor.

## Изолация

Всеки worker и reviewer използва отделен Git worktree/branch. Това предотвратява
случайно смесване на diff-ове, но не е sandbox срещу malicious process в общия
OS/Git trust domain. Ако threat model-ът се промени, отделни UID/credentials,
container или VM са ново архитектурно решение.

Първият runtime е serial: има най-много една active implementation задача и
един candidate. Worktree-ите разделят последователните worker/reviewer контексти;
те не означават parallel scheduler.

Manager-ът е единственият writer на Backlog.md и campaign branch-а. Кратък
renewable repository-wide lease отхвърля competing acquisition и намалява
случайното dual-manager писане, когато всички managers спазват
renew-before-effect. Check-to-mutation интервалът не е fencing/security
transaction и lease-ът не удостоверява човешка/provider identity; стар manager
е длъжен да го renew-не преди mutation и fail-ва, ако ownership вече е сменен.

## Durable recovery

Durable са:

- Backlog.md task status, dependencies, plans, notes и evidence summaries;
- campaign, checkpoint, candidate и integration commits;
- remote Git checkpoints, когато repository policy разрешава push.

Disposable са chat/session history, PID, process handle, worktree path и
provider context. След interruption новата main session чете committed tasks и
Git, повтаря semantic plan review-а, отхвърля late/stale result и повтаря всяко
недоказано candidate review преди integration. За `In Progress` task checkpoint
`A` е последният commit, който е променил exact task path; текущият `HEAD` може
вече да е candidate `C`, ако interruption е настъпил между fast-forward и
`Done` state commit.

## Environment preflight

Преди campaign manager-ът измерва наличните product toolchains, disk/resources,
credentials, required provider sandboxes и external test systems. Repo-local
preflight проверява валидни current docs, clean Git state, pinned Backlog.md CLI,
task graph/coverage и unresolved P0 decisions. Липсващ production credential
или външна platform environment е blocker, не повод за synthetic qualification
claim.

Implementation agents не получават production secrets, signing keys, PII или
право за production promotion по подразбиране. Exact container image,
retention/cost policy и external runners се определят от реалната deployment
среда; repository unit tests не ги обявяват за qualified.
